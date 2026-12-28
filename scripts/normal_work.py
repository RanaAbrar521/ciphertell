"""Does real everyday work in a watched folder and counts false alarms.

Every job runs in its own temporary folder under the live watcher, with real files from the test
collection. The jobs are the ones that look most like ransomware: many files change quickly, names
change, and originals disappear.
"""

from __future__ import annotations

import compileall
import gzip
import io
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import zipfile
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from functools import cache, partial
from pathlib import Path, PurePosixPath

import numpy as np
import pandas as pd
from PIL import Image

from ciphertell.config import load_settings
from ciphertell.entropy_only import EntropyOnlyDetector
from ciphertell.events import Action, Level, Verdict
from ciphertell.inventory import Inventory
from ciphertell.monitor import Monitor
from ciphertell.randomness import whole_file_entropy
from ciphertell.watcher import Watcher
from corpus import read_files

FILES_OF_TYPE = 60
OFFICE = ("docx", "pptx", "xlsx")
WORKERS = 4
QUIET_SECONDS = 2.0
TIMEOUT_SECONDS = 120
Samples = dict[str, list[bytes]]


@dataclass(frozen=True)
class Job:
    """One kind of work. ``prepare`` runs before the inventory is taken, ``work`` after it."""

    title: str
    prepare: Callable[[Path, Samples], None]
    work: Callable[[Path, Samples], None]


@cache
def load_samples(*, test: bool) -> Samples:
    """Read some real files of each needed type into memory."""
    wanted = ("pdf", "jpg", "doc", "xls", "ppt", "html", "txt", "docx", "pptx", "xlsx")
    samples: Samples = {name: [] for name in wanted}
    for _, name, data in read_files(test=test):
        kind = PurePosixPath(name).suffix.lstrip(".").lower()
        usable = kind not in OFFICE or zipfile.is_zipfile(io.BytesIO(data))
        if kind in samples and len(samples[kind]) < FILES_OF_TYPE and usable:
            samples[kind].append(data)
    return samples


def save(folder: Path, samples: Samples, *kinds: str) -> None:
    """Write sample files into a folder."""
    folder.mkdir(parents=True, exist_ok=True)
    for kind in kinds:
        for number, data in enumerate(samples[kind]):
            (folder / f"{kind}-{number:03d}.{kind}").write_bytes(data)


def nothing(_folder: Path, _samples: Samples) -> None:
    """Prepare nothing."""


# -- the jobs --------------------------------------------------------------------------------------


def unpack_archive(folder: Path, samples: Samples) -> None:
    """Unpack an archive with several hundred documents."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for kind, contents in samples.items():
            for number, data in enumerate(contents):
                archive.writestr(f"{kind}/{number}.{kind}", data)
    (folder / "documents.zip").write_bytes(buffer.getvalue())
    with zipfile.ZipFile(folder / "documents.zip") as archive:
        archive.extractall(folder / "documents")


def export_photos(folder: Path, _samples: Samples) -> None:
    """Make all photos smaller and save them over the originals."""
    for path in sorted(folder.glob("*.jpg")):
        with Image.open(path) as photo:
            smaller = photo.convert("RGB")
        smaller.thumbnail((640, 640))
        smaller.save(path, quality=80)


def rename_photos(folder: Path, _samples: Samples) -> None:
    """Give all photos new names."""
    for number, path in enumerate(sorted(folder.glob("*.jpg"))):
        path.rename(folder / f"Holiday 2026 ({number}).jpg")


def edit_office_files(folder: Path, _samples: Samples) -> None:
    """Save documents the way Office does: write a new file, then rename it over the old one."""
    for path in sorted(path for path in folder.iterdir() if path.suffix[1:] in OFFICE):
        try:
            with zipfile.ZipFile(path) as old:
                parts = {member.filename: old.read(member) for member in old.infolist()}
        except zipfile.BadZipFile:
            continue  # A few files of the collection were already broken. Office refuses them.
        draft = path.with_name(f"{path.stem}-A1B2C3.tmp")
        with zipfile.ZipFile(draft, "w", zipfile.ZIP_DEFLATED) as new:
            for name, content in parts.items():
                new.writestr(name, content)
        draft.replace(path)


def convert_to_pictures(folder: Path, _samples: Samples) -> None:
    """Convert photos to PNG and delete the originals."""
    for path in sorted(folder.glob("*.jpg")):
        with Image.open(path) as photo:
            smaller = photo.convert("RGB")
        smaller.thumbnail((800, 800))
        smaller.save(path.with_suffix(".png"))
        path.unlink()


def compress_logs(folder: Path, _samples: Samples) -> None:
    """Compress text files and delete the originals, like a log rotation."""
    for path in sorted(folder.glob("*.txt")):
        Path(f"{path}.gz").write_bytes(gzip.compress(path.read_bytes()))
        path.unlink()


def protect_archive(folder: Path, samples: Samples) -> None:
    """Save password-protected ZIP files. The flag is set by hand, the content is random."""
    noise = np.random.default_rng(1)
    for number, data in enumerate(samples["pdf"]):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("document.pdf", noise.bytes(len(data)))
        raw = bytearray(buffer.getvalue())
        raw[6] |= 1
        raw[raw.rfind(b"PK\x01\x02") + 8] |= 1
        (folder / f"protected-{number}.zip").write_bytes(raw)


def build_software(folder: Path, _samples: Samples) -> None:
    """Copy a Python package, compile it, and pack it."""
    source = Path(pd.__file__).parent
    shutil.copytree(source / "core", folder / "core", ignore=shutil.ignore_patterns("__pycache__"))
    compileall.compile_dir(folder / "core", quiet=2, workers=1)
    shutil.make_archive(str(folder / "release"), "gztar", folder / "core")


def switch_branches(folder: Path, _samples: Samples) -> None:
    """Commit a project with git and move between two versions of it."""

    def git(*arguments: str) -> None:
        identity = ["-c", "user.name=test", "-c", "user.email=test@example.org"]
        command = ["git", "-C", str(folder), *identity, *arguments]
        subprocess.run(command, check=True, capture_output=True)

    git("init", "--quiet", "--initial-branch=main")
    source = Path(pd.__file__).parent / "io"
    shutil.copytree(source, folder / "io", ignore=shutil.ignore_patterns("__pycache__"))
    git("add", ".")
    git("commit", "--quiet", "-m", "first")
    git("switch", "--quiet", "-c", "tidy")
    for path in (folder / "io").rglob("*.py"):
        path.write_text(path.read_text(encoding="utf-8").replace("    ", "\t"), encoding="utf-8")
    git("commit", "--quiet", "-am", "tabs")
    git("switch", "--quiet", "main")
    git("switch", "--quiet", "tidy")
    git("gc", "--quiet")


def use_database(folder: Path, _samples: Samples) -> None:
    """Write to a database again and again."""
    with sqlite3.connect(folder / "app.db") as database:
        database.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
        for number in range(60):
            database.executemany(
                "INSERT INTO notes (body) VALUES (?)", [(f"note {number} {i}",) for i in range(200)]
            )
            database.commit()
            time.sleep(0.05)
    database.close()


def download_slowly(folder: Path, samples: Samples) -> None:
    """Download files in pieces under another name, then rename them."""
    for number, data in enumerate(samples["pdf"][:30] + samples["jpg"][:30]):
        kind = "pdf" if data.startswith(b"%PDF") else "jpg"
        partial = folder / f"download-{number}.{kind}.part"
        with partial.open("wb") as stream:
            for start in range(0, len(data), max(1, len(data) // 4)):
                stream.write(data[start : start + max(1, len(data) // 4)])
                stream.flush()
                time.sleep(0.02)
        partial.rename(folder / f"download-{number}.{kind}")


def encrypt_everything(folder: Path, _samples: Samples) -> None:
    """Encrypt each file for safe keeping and delete the original. Random bytes stand in."""
    noise = np.random.default_rng(1)
    for path in sorted(folder.glob("*.xls")):
        Path(f"{path}.gpg").write_bytes(noise.bytes(path.stat().st_size))
        path.unlink()


def put(*kinds: str) -> Callable[[Path, Samples], None]:
    """Return a preparation that saves files of these types."""
    return lambda folder, samples: save(folder, samples, *kinds)


JOBS = (
    Job("Unpack an archive with documents", nothing, unpack_archive),
    Job("Export photos over the originals", put("jpg"), export_photos),
    Job("Convert photos to PNG, delete the originals", put("jpg"), convert_to_pictures),
    Job("Rename all photos", put("jpg"), rename_photos),
    Job("Save Office files (draft, then rename)", put(*OFFICE), edit_office_files),
    Job("Compress logs, delete the originals", put("txt"), compress_logs),
    Job("Build and pack software", nothing, build_software),
    Job("Switch between git branches", nothing, switch_branches),
    Job("Write to a database", nothing, use_database),
    Job("Download files in pieces", nothing, download_slowly),
    Job("Save password-protected ZIP files", nothing, protect_archive),
    Job("Encrypt a folder file by file on purpose", put("xls"), encrypt_everything),
)


# -- measuring -------------------------------------------------------------------------------------


@dataclass
class _Count:
    changes: int = 0
    called_damaged: int = 0
    top_score: float = 0.0
    alarm: bool = False
    last: float = 0.0


def run_job(number: int, *, test: bool) -> dict[str, object]:
    """Do one job under the live watcher and return what both detectors said."""
    job, samples = JOBS[number], load_samples(test=test)
    root = Path(tempfile.mkdtemp(prefix="ciphertell-work-"))
    count, simple = _Count(last=time.monotonic()), EntropyOnlyDetector()
    seen: dict[str, bytes] = {}

    def note(verdict: Verdict) -> None:
        count.changes += 1
        count.called_damaged += verdict.damaged
        count.top_score = max(count.top_score, verdict.risk)
        count.alarm = count.alarm or verdict.level is Level.ALARM
        count.last = time.monotonic()
        path = root / verdict.event.path
        if verdict.event.action is Action.DELETED or not path.is_file():
            return
        data = path.read_bytes()
        if seen.get(verdict.event.old_path or "") != data:  # a new name alone is no new content
            simple.handle(verdict.event.time, whole_file_entropy(data))
        seen[verdict.event.path] = data

    try:
        job.prepare(root, samples)
        monitor = Monitor(root, Inventory(), load_settings())
        monitor.take_inventory()
        seen.update({name: (root / name).read_bytes() for name in monitor.files_on_disk()})
        stop = threading.Event()
        with Watcher(monitor, note) as watcher:
            thread = threading.Thread(target=watcher.run, args=(stop,))
            thread.start()
            try:
                job.work(root, samples)
                count.last = start = time.monotonic()
                while time.monotonic() - count.last < QUIET_SECONDS:
                    if time.monotonic() - start > TIMEOUT_SECONDS:
                        raise TimeoutError(job.title)
                    time.sleep(0.1)
            finally:
                stop.set()
                thread.join()
    finally:
        shutil.rmtree(root)
    return {
        "Work": job.title,
        "Changes": count.changes,
        "Called damaged": count.called_damaged,
        "Highest score": f"{count.top_score:.0f}%",
        "ciphertell": "ALARM" if count.alarm else "quiet",
        "Entropy check only": "ALARM" if simple.alarm_since is not None else "quiet",
    }


def run_all(*, test: bool) -> pd.DataFrame:
    """Do all jobs, a few at the same time."""
    with ProcessPoolExecutor(WORKERS) as pool:
        return pd.DataFrame(pool.map(partial(run_job, test=test), range(len(JOBS))))


if __name__ == "__main__":
    # The final numbers come from evaluate.py, which uses the test files.
    print(run_all(test=False).to_string(index=False))

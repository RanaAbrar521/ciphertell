"""Places decoy files that nobody has a reason to touch."""

from __future__ import annotations

import random
import time
from dataclasses import dataclass
from pathlib import Path

from ciphertell.dummies import make_docx, sentence
from ciphertell.inventory import Inventory, Record, Status, file_checksum

NOTICE = (
    "This is a decoy file of the program ciphertell. It protects this folder against ransomware.",
    "Please do not change, rename, move or delete it. Doing so starts an alarm.",
)
# Many ransomware programs go through a folder by name, so there is one decoy at each end.
NAMES = ("_Archive overview {year}.docx", "zz_Old payment list {year}.txt")


@dataclass(frozen=True)
class DecoyResult:
    """What happened to the decoys."""

    placed: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    kept: tuple[str, ...] = ()


def place_decoys(folder: Path, inventory: Inventory, *, depth: int = 1) -> DecoyResult:
    """Put two decoys into the folder and into its subfolders, down to ``depth`` levels."""
    folder = folder.resolve()
    year = time.localtime().tm_year - 3
    placed, kept = [], []
    for place in _places(folder, depth):
        for template in NAMES:
            path = place / template.format(year=year)
            relative = path.relative_to(folder).as_posix()
            if path.exists():
                kept.append(relative)
                continue
            path.write_bytes(_content(path))
            inventory.put(_decoy_record(path, relative))
            placed.append(relative)
    return DecoyResult(placed=tuple(placed), kept=tuple(kept))


def remove_decoys(folder: Path, inventory: Inventory) -> DecoyResult:
    """Delete decoys, but only files that this program made and nobody has changed."""
    folder = folder.resolve()
    removed, kept = [], []
    for record in inventory.with_status(Status.DECOY):
        path = folder / record.path
        if path.is_file() and file_checksum(path) != record.sha256:
            kept.append(record.path)
            continue
        path.unlink(missing_ok=True)
        inventory.remove(record.path)
        removed.append(record.path)
    return DecoyResult(removed=tuple(removed), kept=tuple(kept))


def _places(folder: Path, depth: int) -> list[Path]:
    places = [folder]
    level = [folder]
    for _ in range(depth):
        level = [
            child
            for parent in level
            for child in sorted(parent.iterdir())
            if child.is_dir() and not child.is_symlink() and not child.name.startswith(".")
        ]
        places += level
    return places


def _content(path: Path) -> bytes:
    rng = random.Random(str(path))  # noqa: S311 - only filler text
    lines = [*NOTICE, "", *(sentence(rng) for _ in range(120))]
    return make_docx(rng, lines) if path.suffix == ".docx" else "\n".join(lines).encode()


def _decoy_record(path: Path, relative: str) -> Record:
    status = path.stat()
    return Record(
        path=relative,
        size=status.st_size,
        mtime=status.st_mtime,
        sha256=file_checksum(path),
        kind="decoy",
        status=Status.DECOY,
        last_good=status.st_mtime,
    )

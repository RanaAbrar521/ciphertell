"""The public document collections, and how they are measured.

The files are read straight from the downloaded archives and are never opened or unpacked to
disk. That matters, because a few of these real documents carry old malware.
"""

from __future__ import annotations

import hashlib
import time
import zipfile
import zlib
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from itertools import batched
from pathlib import Path, PurePosixPath

import numpy as np
import pandas as pd

from ciphertell.content import inspect_bytes
from ciphertell.damage import METHODS
from ciphertell.model import judge

DOCUMENTS = Path(__file__).resolve().parents[1] / "data" / "external" / "documents"
HEALTHY = "healthy"
MEGABYTE = 1024 * 1024
WORKERS = 4
CHUNK = 8
GROUP = 256
Part = tuple[float, float]


@dataclass(frozen=True)
class Archive:
    """One downloaded archive, and which part of its files is used for what.

    A part such as ``(0, 0.3)`` is a range of a fixed number between 0 and 1 that is made from
    each file name. So every run uses the same files, and two parts never overlap.
    """

    source: str
    sha256: str
    development: Part | None = None
    test: Part | None = None
    largest: int = 8 * MEGABYTE


ALL = (0, 1)
ARCHIVES: dict[str, Archive] = {
    # Development. The checks were written and the model was trained with these files.
    "govdocs1_zipfiles_001.zip": Archive(
        "govdocs1/zipfiles/001.zip",
        "bb3d9c7a68c00b5da108a5614efd2922b53604a6824324f6ab392282d786e384",
        development=(0, 0.3),
    ),
    "govdocs1_zipfiles_002.zip": Archive(
        "govdocs1/zipfiles/002.zip",
        "ebfa5ad237ef8271b92ba043470003ea63464b80f481c1b87e8cc27dfc63de91",
        development=(0, 0.3),
    ),
    "govdocs1_zipfiles_003.zip": Archive(
        "govdocs1/zipfiles/003.zip",
        "d51fa1f5a9182639211609e16dd746d36dec9268068cdf277f0741914456bddb",
        development=(0, 0.3),
    ),
    "govdocs1_by_type_docx.zip": Archive(
        "govdocs1/by_type/docx.zip",
        "9c7ae9229b3bc53478a2399a8262140215548f8ebe5e2bd49e2f3a6a170b1ef6",
        development=ALL,
    ),
    "govdocs1_by_type_xlsx.zip": Archive(
        "govdocs1/by_type/xlsx.zip",
        "058ddd92e78d7c00d9b3ca624ad88b72b5e5a773e08dfbfcb467ccac00fe31da",
        development=ALL,
    ),
    "filetypes1_B64.zip": Archive(
        "filetypes1/B64.zip",
        "0e24248c5641348a91fb435936938787b699936f4ef4a5acff949e3ec4dabc26",
        development=ALL,
    ),
    "filetypes1_BZ2.zip": Archive(
        "filetypes1/BZ2.zip",
        "0dbabacead38774ae0d138aa93bc7dc3b3baca2482a0fec0f39f5c1e83b75a57",
        development=ALL,
    ),
    "filetypes1_JAR.zip": Archive(
        "filetypes1/JAR.zip",
        "af7254e84ad4415d5e1bf78b8b7afc83d707b832fdfd281ff302fb62c1e04a52",
        development=ALL,
    ),
    "filetypes1_M4A.zip": Archive(
        "filetypes1/M4A.zip",
        "b3f6a7bc8264cc92b86c0fb447ce2ac6e8cb311456b71c5a9bb58df8e4dedf94",
        development=ALL,
    ),
    "filetypes1_MP4.zip": Archive(
        "filetypes1/MP4.zip",
        "65d717638b0456c089d6269816a3a355e5fba779a5a2a68a6edf8f4333a6abfe",
        development=ALL,
    ),
    "filetypes1_PST.zip": Archive(
        "filetypes1/PST.zip",
        "29bb3722eec55bb7300827ce93d2cc3a901a0ddd0f079770362b7335a85c23de",
        development=ALL,
    ),
    "filetypes1_TXT.zip": Archive(
        "filetypes1/TXT.zip",
        "f9843118958456db33543f1ad9262264dc27457ce4b207c4f597a74027bc9fa6",
        development=ALL,
    ),
    "filetypes1_ZIP.zip": Archive(
        "filetypes1/ZIP.zip",
        "e0e9485dbbca267c940b6193f4e33c85c5fad1aa0004a0653622313855b88f7f",
        development=ALL,
    ),
    "govdocs1_zipfiles_004.zip": Archive(
        "govdocs1/zipfiles/004.zip",
        "a9a217af7e8069ccb5f4f9df4ee97fb4479e4e880602bdfc91a8003065302a23",
        development=(0, 0.3),
    ),
    "govdocs1_zipfiles_005.zip": Archive(
        "govdocs1/zipfiles/005.zip",
        "14e83d59c359f4e9fce42a954d5f106993c38f1058070b9f69e7c4b9c5e74a66",
        development=(0, 0.3),
    ),
    "filetypes1_AVI.zip": Archive(
        "filetypes1/AVI.zip",
        "3c4b4ae3a31e4d7b2fcffbe3253d27bee67c89e6c73cd4717865cb1d0a4b06e1",
        development=ALL,
    ),
    "filetypes1_WMA.zip": Archive(
        "filetypes1/WMA.zip",
        "b422cf7cf7597f9d98bfc6047a1493f8985c08b33982dd570f89c3099983abbe",
        development=ALL,
    ),
    "filetypes1_RPM.zip": Archive(
        "filetypes1/RPM.zip",
        "317fba13143885c184e6fb776d9f7f028cdbed76f455b61c82386a9f04d112b7",
        development=ALL,
    ),
    "filetypes1_JB2.zip": Archive(
        "filetypes1/JB2.zip",
        "be2b95972f259c0fe24b2b6dea0c4c1db47251fe4d74dc704788cdbe033b5841",
        development=ALL,
    ),
    # Both, with different files.
    "filetypes1_MP3.zip": Archive(
        "filetypes1/MP3.zip",
        "8c4c2f8b6bdf362b90b9cdb03739397916c7da6f4d3ba558843bca232b04e06a",
        development=(0, 0.5),
        test=(0.5, 1),
        largest=32 * MEGABYTE,
    ),
    # Test. Nothing was written, tuned or trained with these files.
    "govdocs1_zipfiles_006.zip": Archive(
        "govdocs1/zipfiles/006.zip",
        "2f3807411eacfe710c2a13d380c71524266d8a1e98ade13862542cb1174ba342",
        test=ALL,
    ),
    "govdocs1_zipfiles_007.zip": Archive(
        "govdocs1/zipfiles/007.zip",
        "57946bc7eee4217a409133a5fd5d3bcafad2abd4f275ca82ba9cea176b32957c",
        test=ALL,
    ),
    "filetypes1_WAV.zip": Archive(
        "filetypes1/WAV.zip",
        "b2400fb7af26bff12d63bfdde3914e9629d55575c5d6a9ac8470e46d6822ba4f",
        test=ALL,
    ),
    "filetypes1_SWF.zip": Archive(
        "filetypes1/SWF.zip",
        "5d7dfb31b5a75ecaee43c6bac921d899a919071d17a294e4efbeecf0be6a1580",
        test=ALL,
    ),
    "govdocs1_by_type_pptx.zip": Archive(
        "govdocs1/by_type/pptx.zip",
        "5474e9f9d91680fe1b30630682142357534b35dc5b1bfe59783a3e6f4dddd043",
        test=(0.5, 1),
    ),
    # Test, measured for the second time. The first round showed no reason to change the checks for
    # these types, and nothing was tuned on them.
    "filetypes1_XLSX.zip": Archive(
        "filetypes1/XLSX.zip",
        "afc859e07aacadca413fd67a88607f28d9c566a4e5482820f510ff7436cc278f",
        test=ALL,
    ),
    "filetypes1_RTF.zip": Archive(
        "filetypes1/RTF.zip",
        "5c766664da308d34ecca8d8c2eb3f57a2a1c0bc748e1cf6d79c6519447ec3774",
        test=ALL,
    ),
    "filetypes1_JS.zip": Archive(
        "filetypes1/JS.zip",
        "a5fd858708dbf24f2cae9001b39d6fa94ecb97b10a58c5184860395001ea73ba",
        test=ALL,
    ),
    "filetypes1_CSS.zip": Archive(
        "filetypes1/CSS.zip",
        "696b7bcfe9edd7931b00d3cfb57c473e19b3b80d89903b8a4474b97ba6849d33",
        test=ALL,
    ),
    "filetypes1_MOV.zip": Archive(
        "filetypes1/MOV.zip",
        "75c95795e610171351589effb20bcabab917146300fd82ae29fafe5eb8db88c7",
        test=ALL,
    ),
}


def _members(archive: zipfile.ZipFile) -> Iterator[zipfile.ZipInfo]:
    for member in archive.infolist():
        hidden = member.filename.startswith("__MACOSX") or "/." in member.filename
        if not member.is_dir() and member.file_size and not hidden:
            yield member


def _inside(name: str, part: Part) -> bool:
    return part[0] <= zlib.crc32(name.encode()) % 1000 / 1000 < part[1]


def read_files(*, test: bool, root: Path = DOCUMENTS) -> Iterator[tuple[str, str, bytes]]:
    """Yield the archive, the name and the content of each chosen file that is not too large."""
    for name, entry in ARCHIVES.items():
        part = entry.test if test else entry.development
        if part is None:
            continue
        with zipfile.ZipFile(root / name) as archive:
            for member in _members(archive):
                if member.file_size <= entry.largest and _inside(member.filename, part):
                    yield name, member.filename, archive.read(member)


def _hashes(path: Path) -> set[str]:
    entry = ARCHIVES[path.name]
    with zipfile.ZipFile(path) as archive:
        return {
            hashlib.sha256(archive.read(member)).hexdigest()
            for member in _members(archive)
            if entry.test is None or not _inside(member.filename, entry.test)
        }


def development_checksums(root: Path = DOCUMENTS) -> set[str]:
    """Return the checksums of all development files, also of those that were not chosen."""
    paths = [root / name for name, entry in ARCHIVES.items() if entry.development]
    with ProcessPoolExecutor(WORKERS) as pool:
        return set().union(*pool.map(_hashes, paths))


def _measure(item: tuple[str, str, bytes]) -> list[dict[str, object]]:
    """Measure one file, healthy and after each kind of damage. The damage stays in memory."""
    archive, name, data = item
    base = PurePosixPath(name).name
    rng = np.random.default_rng(zlib.crc32(name.encode()))
    rows = []
    for method in (HEALTHY, *METHODS):
        content = data if method == HEALTHY else METHODS[method].apply(data, rng)
        start = time.perf_counter()
        verdict = judge(inspect_bytes(base, content))
        seconds = time.perf_counter() - start
        rows.append(
            {
                "file": f"{archive}/{name}",
                "type": PurePosixPath(name).suffix.lower().lstrip(".") or "none",
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "method": method,
                "kind": verdict.report.check.kind,
                "health": verdict.report.check.health.value,
                "detail": verdict.report.check.detail,
                "bits": verdict.report.entropy,
                "probability": verdict.probability,
                "seconds": seconds,
                **verdict.report.features,
            }
        )
    return rows


def measure(items: Iterable[tuple[str, str, bytes]]) -> pd.DataFrame:
    """Return one row for each file and each kind of damage."""
    rows: list[dict[str, object]] = []
    with ProcessPoolExecutor(WORKERS) as pool:
        for group in batched(items, GROUP, strict=False):  # keeps only a part in memory
            for found in pool.map(_measure, group, chunksize=CHUNK):
                rows += found
    table = pd.DataFrame(rows)
    return table.drop_duplicates(["sha256", "type", "method"]).reset_index(drop=True)

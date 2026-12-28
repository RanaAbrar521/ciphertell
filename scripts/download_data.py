"""Downloads the public data for training and evaluation into data/external.

About 4 GB of documents and 4 GB of disk recordings. The program and its tests need none of it.
Every archive is compared with a checksum. See data/README.md for sources and licences.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import urllib.request
from pathlib import Path

from corpus import ARCHIVES, DOCUMENTS
from ransap_study import NORMAL, RANSAP, RANSOMWARE, SETTING, TRACES_PER_PROGRAM

SERVER = "https://digitalcorpora.s3.amazonaws.com/corpora/files"
RANSAP_URL = "https://github.com/manabu-hirano/RanSAP.git"
RANSAP_COMMIT = "a6684bf901c8ba560ed989c8411c39c969eaf5b2"


def checksum(path: Path) -> str:
    """Return the SHA-256 checksum of a file."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def get_documents(folder: Path) -> None:
    """Download the document archives. Finished ones are not downloaded again."""
    folder.mkdir(parents=True, exist_ok=True)
    for name, archive in ARCHIVES.items():
        target = folder / name
        if target.is_file() and checksum(target) == archive.sha256:
            print(f"{name}: already here")
            continue
        partial = target.with_suffix(".part")
        address = f"{SERVER}/{archive.source}"
        with urllib.request.urlopen(address) as source, partial.open("wb") as sink:  # noqa: S310
            shutil.copyfileobj(source, sink)
        if checksum(partial) != archive.sha256:
            partial.unlink()
            raise SystemExit(f"{name}: the checksum is wrong, so the file was deleted.")
        partial.replace(target)
        print(f"{name}: downloaded")


def git(folder: Path, *arguments: str) -> str:
    """Run git in a folder and return its output."""
    command = ["git", "-C", str(folder), *arguments]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def get_recordings(folder: Path) -> None:
    """Get 96 of the RanSAP recordings. The whole data set is much larger."""
    if not (folder / ".git").exists():
        folder.mkdir(parents=True, exist_ok=True)
        git(folder, "init", "--quiet")
        git(folder, "remote", "add", "origin", RANSAP_URL)
        git(folder, "config", "remote.origin.promisor", "true")
        git(folder, "config", "remote.origin.partialclonefilter", "blob:none")
    git(folder, "fetch", "--quiet", "--depth", "1", "--filter=blob:none", "origin", RANSAP_COMMIT)
    wanted = []
    for program in (*RANSOMWARE, *NORMAL):
        listing = git(
            folder, "ls-tree", "-d", "--name-only", RANSAP_COMMIT, f"{SETTING}/{program}/"
        )
        wanted += [f"/{line}/" for line in sorted(listing.splitlines())[:TRACES_PER_PROGRAM]]
    git(folder, "sparse-checkout", "set", "--no-cone", *wanted)
    git(folder, "checkout", "--quiet", RANSAP_COMMIT)
    print(f"RanSAP: {len(wanted)} recordings")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", choices=["documents", "recordings"])
    options = parser.parse_args()
    if options.only != "recordings":
        get_documents(DOCUMENTS)
    if options.only != "documents":
        get_recordings(RANSAP)

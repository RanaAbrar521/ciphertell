"""Makes the small made-up incident in data/sample.

A quiet working day in a shared folder. In the afternoon a harmless test attack from the lab
damages files, renames them and leaves a note. Every file in it is made up.
"""

from __future__ import annotations

import datetime as dt
import random
import shutil
from pathlib import Path

import numpy as np

from ciphertell.config import load_settings
from ciphertell.damage import METHODS
from ciphertell.dummies import MAKERS, paragraphs
from ciphertell.events import Action, FileEvent
from ciphertell.inventory import Inventory
from ciphertell.lab import NOTE_TEXT, Sandbox, fill, sandbox
from ciphertell.monitor import Monitor

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "sample"
INCIDENT = SAMPLE / "incident"
FILES = SAMPLE / "files"
SEED = 7
NORMAL_SAVES = 60
DAMAGED_FILES = 34
MORNING = dt.datetime(2026, 12, 21, 8, 30, tzinfo=dt.UTC).timestamp()
ATTACK = dt.datetime(2026, 12, 21, 14, 5, tzinfo=dt.UTC).timestamp()


def make_incident() -> None:
    """Play the day and keep the inventory and the event log."""
    shutil.rmtree(INCIDENT, ignore_errors=True)
    INCIDENT.mkdir(parents=True)
    inventory = Inventory(INCIDENT / "inventory.db")
    with sandbox() as box:
        names = fill(box, 160, SEED)
        monitor = Monitor(box.root, inventory, load_settings(), event_log=INCIDENT / "events.jsonl")
        monitor.take_inventory(MORNING)
        rng = random.Random(SEED)  # noqa: S311 - only made-up content
        _work(box, monitor, names, rng)
        _attack(box, monitor, names, rng)
    inventory.close()


def _work(box: Sandbox, monitor: Monitor, names: list[str], rng: random.Random) -> None:
    moments = sorted(rng.uniform(MORNING, ATTACK) for _ in range(NORMAL_SAVES))
    for moment in moments:
        name = rng.choice(names)
        box.write(name, MAKERS[name.rpartition(".")[2]](rng))
        monitor.process(FileEvent(moment, Action.MODIFIED, name))


def _attack(box: Sandbox, monitor: Monitor, names: list[str], rng: random.Random) -> None:
    noise = np.random.default_rng(SEED)
    moment = ATTACK
    folders: set[str] = set()
    for name in sorted(names)[:DAMAGED_FILES]:
        moment += rng.uniform(4, 25)
        box.write(name, METHODS["skip-blocks"].apply(box.read(name), noise))
        monitor.process(FileEvent(moment, Action.MODIFIED, name))
        box.rename(name, f"{name}.locked")
        monitor.process(FileEvent(moment + 0.4, Action.RENAMED, f"{name}.locked", name))
        folder = name.rpartition("/")[0]
        if folder not in folders:
            folders.add(folder)
            note = f"{folder}/READ_ME_NOW.txt"
            box.write(note, NOTE_TEXT.encode())
            monitor.process(FileEvent(moment + 0.8, Action.CREATED, note))


def make_files() -> None:
    """Make healthy files to try the file check with."""
    shutil.rmtree(FILES, ignore_errors=True)
    FILES.mkdir(parents=True)
    rng = random.Random(SEED)  # noqa: S311 - only made-up content
    for name in ("letter.docx", "table.xlsx", "photo.png"):
        maker = MAKERS[name.rpartition(".")[2]]
        (FILES / name).write_bytes(max((maker(rng) for _ in range(12)), key=len))
    (FILES / "handbook.txt").write_text("\n\n".join(paragraphs(rng, 320)), encoding="utf-8")


if __name__ == "__main__":
    make_incident()
    make_files()

"""A safe place to test the detector against different kinds of attack.

Safety rules, which the tests check:

- The lab works only in a new temporary folder that it creates itself. There is no option to
  choose another folder.
- It touches only dummy files that it created itself.
- It writes random bytes. There is no encryption code, no key and no network access.
"""

from __future__ import annotations

import random
import shutil
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

import numpy as np

from ciphertell.config import Settings, load_settings
from ciphertell.damage import METHODS
from ciphertell.decoys import place_decoys
from ciphertell.dummies import MAKERS, WORDS
from ciphertell.entropy_only import EntropyOnlyDetector
from ciphertell.events import Action, FileEvent, Level, Verdict
from ciphertell.inventory import Inventory, Status
from ciphertell.monitor import Monitor
from ciphertell.randomness import whole_file_entropy

FOLDERS = ("contracts", "finance", "hr", "photos", "projects/alpha", "projects/beta", "reports")
START_TIME = 1_790_000_000.0
NOTE_TEXT = (
    "This is a harmless test note, made by the ciphertell lab.\n"
    "Your files have been encrypted. To decrypt them, send 1 bitcoin.\n"
)


class Style(StrEnum):
    """What the attack does with file names."""

    IN_PLACE = "in-place"
    RENAME = "rename"
    COPY_DELETE = "copy-delete"


@dataclass(frozen=True)
class Scenario:
    """One attack to try."""

    method: str = "full"
    style: Style = Style.IN_PLACE
    files_per_minute: float = 60
    normal_saves_per_file: int = 0
    note: bool = False
    decoys: bool = True
    files: int = 120
    seed: int = 1


@dataclass(frozen=True)
class LabStep:
    """One moment of the lab run."""

    time: float
    damaged_files: int
    verdict: Verdict


@dataclass
class LabResult:
    """How the detector and the simple comparison did."""

    scenario: Scenario
    total_files: int
    lost_before_alarm: int | None = None
    entropy_only_lost: int | None = None
    entropy_only_false_alarm: bool = False
    steps: list[LabStep] = field(default_factory=list)


class Sandbox:
    """A temporary folder with dummy files. Only its own files can be changed."""

    def __init__(self, root: Path) -> None:
        """Take over a folder that :func:`sandbox` has just made."""
        self.root = root.resolve()
        self.own_files: set[str] = set()

    def write(self, relative: str, data: bytes) -> None:
        """Create or replace one of the sandbox's own files."""
        path = self._inside(relative)
        if path.exists() and relative not in self.own_files:
            raise PermissionError(f"The lab did not create {relative}, so it will not touch it.")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.own_files.add(relative)

    def read(self, relative: str) -> bytes:
        """Read one of the sandbox's own files."""
        return self._own(relative).read_bytes()

    def rename(self, old: str, new: str) -> None:
        """Rename one of the sandbox's own files."""
        self._own(old).rename(self._inside(new))
        self.own_files.remove(old)
        self.own_files.add(new)

    def delete(self, relative: str) -> None:
        """Delete one of the sandbox's own files."""
        self._own(relative).unlink()
        self.own_files.remove(relative)

    def _own(self, relative: str) -> Path:
        if relative not in self.own_files:
            raise PermissionError(f"The lab did not create {relative}, so it will not touch it.")
        return self._inside(relative)

    def _inside(self, relative: str) -> Path:
        path = (self.root / relative).resolve()
        if not path.is_relative_to(self.root):
            raise PermissionError(f"{relative} is outside of the lab folder.")
        return path


@contextmanager
def sandbox() -> Iterator[Sandbox]:
    """Make a new temporary folder and delete it at the end."""
    root = Path(tempfile.mkdtemp(prefix="ciphertell-lab-"))
    try:
        yield Sandbox(root)
    finally:
        shutil.rmtree(root)


def fill(box: Sandbox, count: int, seed: int) -> list[str]:
    """Create dummy files of eight types in seven folders."""
    rng = random.Random(seed)  # noqa: S311 - only made-up content
    names = []
    for number in range(count):
        extension = list(MAKERS)[number % len(MAKERS)]
        name = f"{rng.choice(FOLDERS)}/{rng.choice(WORDS)}-{number:03d}.{extension}"
        box.write(name, MAKERS[extension](rng))
        names.append(name)
    return names


def run_scenario(
    scenario: Scenario,
    settings: Settings | None = None,
    on_step: Callable[[LabStep], None] | None = None,
) -> LabResult:
    """Run one attack on dummy files with a simulated clock."""
    if scenario.method not in METHODS:
        raise ValueError(f"Unknown method '{scenario.method}'. Use one of {sorted(METHODS)}.")
    with sandbox() as box:
        run = _Run(box, scenario, settings or load_settings(), on_step)
        try:
            return run.play()
        finally:
            run.monitor.inventory.close()


class _Run:
    def __init__(
        self,
        box: Sandbox,
        scenario: Scenario,
        settings: Settings,
        on_step: Callable[[LabStep], None] | None,
    ) -> None:
        self.box = box
        self.scenario = scenario
        self.names = fill(box, scenario.files, scenario.seed)
        self.monitor = Monitor(box.root, Inventory(), settings)
        if scenario.decoys:
            decoys = place_decoys(box.root, self.monitor.inventory)
            box.own_files.update(decoys.placed)
            self.names += decoys.placed
        self.monitor.take_inventory(START_TIME)
        self.simple = EntropyOnlyDetector()
        self.simple_without_attack = EntropyOnlyDetector()
        self.noise = np.random.default_rng(scenario.seed)
        self.rng = random.Random(scenario.seed)  # noqa: S311 - only the order of files
        self.result = LabResult(scenario, len(self.names))
        self.clock = START_TIME
        self.damaged = 0
        self.on_step = on_step

    def play(self) -> LabResult:
        """Damage all files in the order of their names, the way many attacks do."""
        targets = sorted(self.names)
        healthy = list(targets)
        pause = 60 / self.scenario.files_per_minute
        parts = self.scenario.normal_saves_per_file + 1
        noted: set[str] = set()
        for target in targets:
            healthy.remove(target)
            for _ in range(self.scenario.normal_saves_per_file):
                self.clock += pause / parts
                self._normal_save(healthy)
            self.clock += pause / parts
            self._damage(target)
            folder = target.rpartition("/")[0]
            if self.scenario.note and folder not in noted:
                noted.add(folder)
                note = f"{folder}/READ_ME_NOW.txt".lstrip("/")
                self.box.write(note, NOTE_TEXT.encode())
                self._tell(Action.CREATED, note)
        return self.result

    def _normal_save(self, healthy: list[str]) -> None:
        usable = [name for name in healthy if name.rpartition(".")[2] in MAKERS]
        records = self.monitor.inventory
        usable = [name for name in usable if records.get(name).status is not Status.DECOY]
        if usable:
            name = self.rng.choice(usable)
            self.box.write(name, MAKERS[name.rpartition(".")[2]](self.rng))
            self._tell(Action.MODIFIED, name)
            if self.simple_without_attack.handle(self.clock, self._entropy(name)):
                self.result.entropy_only_false_alarm = True

    def _damage(self, target: str) -> None:
        data = METHODS[self.scenario.method].apply(self.box.read(target), self.noise)
        self.damaged += 1
        if self.scenario.style is Style.COPY_DELETE:
            copy = f"{target}.locked"
            self.box.write(copy, data)
            self._tell(Action.CREATED, copy)
            self.box.delete(target)
            self._tell(Action.DELETED, target)
            return
        self.box.write(target, data)
        self._tell(Action.MODIFIED, target)
        if self.scenario.style is Style.RENAME:
            new = f"{target}.locked"
            self.box.rename(target, new)
            self._tell(Action.RENAMED, new, target)

    def _tell(self, action: Action, path: str, old_path: str | None = None) -> None:
        event = FileEvent(self.clock, action, path, old_path)
        if action in {Action.CREATED, Action.MODIFIED}:
            self._ask_simple_detector(path)
        verdict = self.monitor.process(event)
        if verdict is None:
            return
        if self.result.lost_before_alarm is None and verdict.level is Level.ALARM:
            self.result.lost_before_alarm = self.damaged
        step = LabStep(self.clock, self.damaged, verdict)
        self.result.steps.append(step)
        if self.on_step:
            self.on_step(step)

    def _ask_simple_detector(self, path: str) -> None:
        alarm = self.simple.handle(self.clock, self._entropy(path))
        if alarm and self.result.entropy_only_lost is None:
            self.result.entropy_only_lost = self.damaged

    def _entropy(self, path: str) -> float:
        return whole_file_entropy(self.box.read(path))

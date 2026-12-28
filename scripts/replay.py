"""Plays attacks and normal work against the detector and counts the files lost before the alarm."""

from __future__ import annotations

import threading
import time
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from functools import partial

import numpy as np
import pandas as pd

from ciphertell.config import load_settings
from ciphertell.content import FEATURES, ContentReport
from ciphertell.damage import METHODS
from ciphertell.detector import Detector, FileNow
from ciphertell.entropy_only import EntropyOnlyDetector
from ciphertell.events import Action, FileEvent, Level, Verdict
from ciphertell.formats import FormatCheck, Health
from ciphertell.inventory import Inventory, Record, Status
from ciphertell.lab import Sandbox, Scenario, Style, fill, run_scenario, sandbox
from ciphertell.model import FileVerdict
from ciphertell.monitor import Monitor
from ciphertell.watcher import Watcher
from corpus import HEALTHY, WORKERS

FOLDER_SIZE = 300
SECONDS_BETWEEN_CHANGES = 1.0
RUNS = 100
SAVES_IN_A_ROW = 5000
LIVE_FILES = 1500
LIVE_TIMEOUT = 60


def _now(row: dict[str, object], version: int) -> FileNow:
    """Turn a measured file into the state that the detector would see on disk."""
    check = FormatCheck(str(row["kind"]), Health(str(row["health"])), str(row["detail"]))
    features = {name: float(row[name]) for name in FEATURES}
    report = ContentReport("", int(row["size"]), check, float(row["bits"]), (), (), None, features)
    verdict = FileVerdict(report, float(row["probability"]))
    return FileNow(int(row["size"]), float(version), f"{row['sha256']}-{version}", verdict)


class _Folder:
    """A folder of real, measured files that exists only as numbers."""

    def __init__(self, table: pd.DataFrame, rng: np.random.Generator) -> None:
        healthy = table[table["method"] == HEALTHY]
        self.rng = rng
        chosen = healthy.sample(FOLDER_SIZE, random_state=int(rng.integers(2**31)))
        self.rows = chosen.to_dict("records")
        self.names = [f"{number}.{row['type']}" for number, row in enumerate(self.rows)]
        self.by_type = {
            kind: group.to_dict("records")
            for kind, group in healthy[healthy["type"].isin(chosen["type"])].groupby("type")
        }
        inventory = Inventory()
        inventory.put(*[self._record(i) for i in range(len(self.rows))])
        self.detector = Detector(load_settings(), inventory)
        self.simple = EntropyOnlyDetector()
        self.version = 0

    def _record(self, number: int) -> Record:
        now = _now(self.rows[number], 0)
        status = Status.UNREADABLE if now.verdict.unreadable else Status.GOOD
        kind = now.verdict.report.check.kind
        return Record(self.names[number], now.size, now.mtime, now.sha256, kind, status, 0.0)

    def change(self, number: int, row: dict[str, object]) -> Verdict:
        """Give a file new content."""
        self.version += 1
        moment = self.version * SECONDS_BETWEEN_CHANGES
        self.simple.handle(moment, float(row["bits"]))
        event = FileEvent(moment, Action.MODIFIED, self.names[number])
        return self.detector.handle(event, _now(row, self.version))

    def save_something(self, among: Sequence[int]) -> Verdict:
        """Save a healthy file. The new content is another real file of the same type."""
        number = int(self.rng.choice(among))
        choices = self.by_type[self.rows[number]["type"]]
        return self.change(number, choices[int(self.rng.integers(len(choices)))])


def attack(table: pd.DataFrame, method: str, saves: int, seed: int) -> tuple[int, int]:
    """Damage a folder file by file. Returns the files lost before each of the two alarms."""
    folder = _Folder(table, np.random.default_rng(seed))
    damaged = table[table["method"] == method].set_index("file").to_dict("index")
    order = [int(number) for number in folder.rng.permutation(FOLDER_SIZE)]
    lost = [FOLDER_SIZE, FOLDER_SIZE]
    for count, number in enumerate(order, start=1):
        for _ in range(saves):
            if order[count:]:
                folder.save_something(order[count:])
        folder.change(number, damaged[folder.rows[number]["file"]])
        for place, alarm in enumerate((folder.detector.alarm_since, folder.simple.alarm_since)):
            if alarm is not None and lost[place] == FOLDER_SIZE:
                lost[place] = count
        if folder.detector.alarm_since is not None and folder.simple.alarm_since is not None:
            break
    return lost[0], lost[1]


def _attacks(table: pd.DataFrame, case: tuple[str, int]) -> dict[str, object]:
    method, saves = case
    ours, simple = zip(*(attack(table, method, saves, seed) for seed in range(RUNS)), strict=True)
    return {
        "method": method,
        "saves": saves,
        "median": float(np.median(ours)),
        "worst": max(ours),
        "missed": sum(lost == FOLDER_SIZE for lost in ours),
        "simple_median": float(np.median(simple)),
        "simple_missed": sum(lost == FOLDER_SIZE for lost in simple),
    }


def all_attacks(table: pd.DataFrame, saves: Sequence[int]) -> pd.DataFrame:
    """Play each kind of damage many times on random folders of real files."""
    cases = [(method, number) for number in saves for method in METHODS]
    with ProcessPoolExecutor(WORKERS) as pool:
        return pd.DataFrame(pool.map(partial(_attacks, table), cases))


def _quiet_period(table: pd.DataFrame, seed: int) -> tuple[bool, float, int]:
    """Return whether an alarm came, the highest score, and the saves until the simple alarm."""
    folder = _Folder(table, np.random.default_rng(1000 + seed))
    everything, top, simple = range(FOLDER_SIZE), 0.0, SAVES_IN_A_ROW
    for count in range(1, SAVES_IN_A_ROW + 1):
        top = max(top, folder.save_something(everything).risk)
        if folder.simple.alarm_since is not None:
            simple = min(simple, count)
        if folder.detector.alarm_since is not None:
            return True, top, simple
    return False, top, simple


def quiet_periods(table: pd.DataFrame, runs: int) -> list[tuple[bool, float, int]]:
    """Save healthy files thousands of times, in several folders."""
    with ProcessPoolExecutor(WORKERS) as pool:
        return list(pool.map(partial(_quiet_period, table), range(runs)))


# -- the lab with made-up files --------------------------------------------------------------------


def _lab(scenario: Scenario) -> dict[str, object]:
    result = run_scenario(scenario)
    return {
        "method": scenario.method,
        "style": scenario.style.value,
        "pace": scenario.files_per_minute,
        "decoys": scenario.decoys,
        "ours": result.lost_before_alarm,
        "simple": result.entropy_only_lost,
    }


def lab_runs(seeds: Sequence[int]) -> pd.DataFrame:
    """Run the lab for every kind of damage and name change, and for several speeds."""
    scenarios = [
        Scenario(method, style, decoys=False, note=True, files=64, seed=seed)
        for method in METHODS
        for style in Style
        for seed in seeds
    ]
    scenarios += [
        Scenario("full", files_per_minute=pace, decoys=decoys, files=64, seed=seed)
        for pace in (600, 10, 1, 0.2)
        for decoys in (False, True)
        for seed in seeds
    ]
    with ProcessPoolExecutor(WORKERS) as pool:
        return pd.DataFrame(pool.map(_lab, scenarios))


# -- a real race against the clock -----------------------------------------------------------------


@dataclass
class _Race:
    damaged: int = 0
    at_alarm: int | None = None
    started: float = 0.0
    seconds: float | None = None


def _damage_all(box: Sandbox, names: list[str], pause: float, race: _Race) -> None:
    noise = np.random.default_rng(0)
    for name in names:
        if race.at_alarm is not None:
            return
        box.write(name, METHODS["full"].apply(box.read(name), noise))
        race.damaged += 1
        if pause:
            time.sleep(pause)


def live_race(files_per_second: float | None) -> dict[str, object]:
    """Damage dummy files at a real speed while the real watcher runs."""
    race = _Race()

    def note(verdict: Verdict) -> None:
        if verdict.level is Level.ALARM and race.at_alarm is None:
            race.at_alarm, race.seconds = race.damaged, time.monotonic() - race.started

    with sandbox() as box:
        names = sorted(fill(box, LIVE_FILES, seed=5))
        monitor = Monitor(box.root, Inventory(), load_settings())
        monitor.take_inventory()
        stop = threading.Event()
        with Watcher(monitor, note) as watcher:
            thread = threading.Thread(target=watcher.run, args=(stop,))
            thread.start()
            race.started = time.monotonic()
            _damage_all(box, names, 1 / files_per_second if files_per_second else 0, race)
            while race.at_alarm is None and time.monotonic() - race.started < LIVE_TIMEOUT:
                time.sleep(0.01)
            stop.set()
            thread.join()
    return {
        "speed": files_per_second,
        "lost": race.at_alarm,
        "seconds": race.seconds,
        "real_speed": race.damaged / race.seconds if race.seconds else None,
    }

"""Settings, inventory, workspace and recovery."""

from __future__ import annotations

import csv
import io
import math
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from ciphertell.config import ConfigError, Settings, load_settings
from ciphertell.inventory import Inventory, Record, Status, file_checksum
from ciphertell.recovery import RestoreState, check_restored, make_plan
from ciphertell.workspace import WorkspaceError, default_home, find_workspace

Make = Callable[..., bytes]


def record(path: str, status: Status = Status.GOOD, **changes: object) -> Record:
    return Record(path, 10, 1.0, "aa", "text", status, 5.0).with_changes(**changes)


# -- settings --------------------------------------------------------------------------------------


def test_defaults(settings: Settings) -> None:
    assert settings.score.alarm_line == pytest.approx(math.log(10_000))
    assert settings.alerts.webhook_url == ""


def test_own_values_replace_only_what_they_name(tmp_path: Path) -> None:
    path = tmp_path / "own.yaml"
    path.write_text("score:\n  warning_percent: 60\n", encoding="utf-8")
    settings = load_settings(path)
    assert settings.score.warning_percent == 60
    assert settings.score.attack_share == load_settings().score.attack_share
    path.write_text("")
    assert load_settings(path) == load_settings()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("scores:\n  a: 1", "Unknown section 'scores'"),
        ("score:\n  a: 1", "Unknown settings in 'score'"),
        ("score: 5", "needs settings below it"),
        ("- a", "needs sections"),
        ("score: [", "not valid YAML"),
        ("score:\n  attack_share: 2", "between 0 and 1"),
        ("score:\n  warning_percent: high", "between 0 and 100"),
        ("score:\n  false_alarm_every: true", "above 10"),
        ("watch:\n  settle_seconds: 9", "at least settle_seconds"),
        ("recovery:\n  priority: [{match: '*', level: top}]", "high, normal or low"),
    ],
)
def test_mistakes_are_explained(tmp_path: Path, text: str, message: str) -> None:
    path = tmp_path / "own.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match=message):
        load_settings(path)


def test_missing_settings_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no settings file"):
        load_settings(tmp_path / "none.yaml")


# -- inventory and workspace -----------------------------------------------------------------------


def test_inventory_keeps_records_on_disk(tmp_path: Path) -> None:
    path = tmp_path / "inventory.db"
    first = Inventory(path)
    moved = record("b", Status.DAMAGED, now_at="b.locked")
    first.put(record("a"), moved)
    first.save_state("score", {"points": 2})
    first.close()
    again = Inventory(path)
    assert [item.path for item in again] == ["a", "b"]
    assert again.find("b.locked") == moved
    assert again.find("c") is None
    assert again.load_state("score") == {"points": 2}
    assert again.load_state("nothing", 7) == 7
    again.remove("a")
    assert len(again) == 1
    again.close()


def test_every_folder_has_its_own_place(tmp_path: Path, private_home: Path) -> None:
    for name in ("a/share", "b/share"):
        (tmp_path / name).mkdir(parents=True)
    first = find_workspace(tmp_path / "a/share")
    second = find_workspace(tmp_path / "b/share")
    assert first.state != second.state
    assert first.state.parent == private_home
    with pytest.raises(WorkspaceError, match="ciphertell init"):
        first.open_inventory()


def test_inventory_must_be_outside(tmp_path: Path) -> None:
    with pytest.raises(WorkspaceError, match="outside"):
        find_workspace(tmp_path, tmp_path / "state")
    with pytest.raises(WorkspaceError, match="no folder"):
        find_workspace(tmp_path / "missing")


def test_default_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CIPHERTELL_HOME")
    monkeypatch.setattr(sys, "platform", "linux")
    assert default_home() == Path.home() / ".local/state/ciphertell"
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", "C:/Local")
    assert default_home() == Path("C:/Local/ciphertell")


# -- recovery --------------------------------------------------------------------------------------


def test_plan(settings: Settings, inventory: Inventory) -> None:
    inventory.put(
        record("photos/a.jpg", Status.DAMAGED, damaged_at=50.0),
        record("Finance/b.xlsx", Status.DAMAGED, damaged_at=90.0, now_at="Finance/b.xlsx.locked"),
        record("scratch.tmp", Status.DAMAGED, damaged_at=40.0),
        record("fine.txt"),
        record("gone.txt", Status.GONE),
    )
    plan = make_plan(inventory, settings.recovery)
    assert [(item.priority, item.path) for item in plan.items] == [
        ("high", "Finance/b.xlsx"),
        ("normal", "photos/a.jpg"),
        ("low", "scratch.tmp"),
    ]
    assert plan.restore_before == "1970-01-01T00:00:40.000+00:00"
    assert (plan.untouched, plan.deleted) == (1, ("gone.txt",))
    rows = list(csv.DictReader(io.StringIO(plan.as_csv())))
    assert rows[0]["now_at"] == "Finance/b.xlsx.locked"


def test_empty_plan(settings: Settings, inventory: Inventory) -> None:
    plan = make_plan(inventory, settings.recovery)
    assert (plan.items, plan.restore_before) == ((), None)


def test_file_names_cannot_become_formulas(settings: Settings, inventory: Inventory) -> None:
    inventory.put(record("=cmd|calc.txt", Status.DAMAGED, damaged_at=1.0))
    rows = list(csv.DictReader(io.StringIO(make_plan(inventory, settings.recovery).as_csv())))
    assert rows[0]["path"] == "'=cmd|calc.txt"


def test_restored_files_are_compared(
    tmp_path: Path, settings: Settings, inventory: Inventory
) -> None:
    (tmp_path / "right.txt").write_text("good")
    (tmp_path / "other.txt").write_text("not the same")
    checksum = file_checksum(tmp_path / "right.txt")
    inventory.put(
        *[
            record(name, Status.DAMAGED, damaged_at=1.0, sha256=checksum)
            for name in ("right.txt", "other.txt", "lost.txt")
        ]
    )
    plan = make_plan(inventory, settings.recovery)
    assert check_restored(tmp_path, plan.items) == {
        "right.txt": RestoreState.RIGHT,
        "other.txt": RestoreState.DIFFERENT,
        "lost.txt": RestoreState.MISSING,
    }

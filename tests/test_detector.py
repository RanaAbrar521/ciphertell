"""Every kind of evidence, and the way it adds up."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from ciphertell.config import Settings
from ciphertell.decoys import place_decoys, remove_decoys
from ciphertell.detector import Detector
from ciphertell.entropy_only import EntropyOnlyDetector
from ciphertell.events import Action, FileEvent, Level, Verdict
from ciphertell.inventory import Inventory, Status
from ciphertell.lab import NOTE_TEXT
from ciphertell.monitor import Monitor

Make = Callable[..., bytes]


class Hands:
    """Changes files on disk and tells the monitor about it."""

    def __init__(self, monitor: Monitor) -> None:
        self.monitor = monitor
        self.folder = monitor.folder
        self.clock = 1000.0

    def _tell(self, action: Action, path: str, old: str | None = None) -> Verdict:
        self.clock += 1
        verdict = self.monitor.process(FileEvent(self.clock, action, path, old))
        assert verdict is not None
        return verdict

    def write(self, path: str, data: bytes) -> Verdict:
        action = Action.MODIFIED if (self.folder / path).exists() else Action.CREATED
        (self.folder / path).write_bytes(data)
        return self._tell(action, path)

    def rename(self, old: str, new: str) -> Verdict:
        (self.folder / old).replace(self.folder / new)
        return self._tell(Action.RENAMED, new, old)

    def delete(self, path: str) -> Verdict:
        (self.folder / path).unlink()
        return self._tell(Action.DELETED, path)

    def read(self, path: str) -> bytes:
        return (self.folder / path).read_bytes()


@pytest.fixture
def hands(monitor: Monitor) -> Hands:
    return Hands(monitor)


def codes(verdict: Verdict) -> list[str]:
    return [item.code for item in verdict.evidence]


def status(hands: Hands, path: str) -> Status | None:
    record = hands.monitor.inventory.get(path)
    return record.status if record else None


def test_healthy_changes_take_a_little_away(hands: Hands, make: Make, damage: Make) -> None:
    hands.write("photos/file-00.docx", damage(make("docx")))
    before = hands.monitor.detector.points
    verdict = hands.write("finance/file-01.xlsx", make("xlsx", 98))
    assert codes(verdict) == ["healthy-change"]
    assert verdict.points < 0
    assert 0 < hands.monitor.detector.points < before


def test_score_never_falls_below_zero(hands: Hands, make: Make) -> None:
    for seed in range(5):
        verdict = hands.write("finance/file-01.xlsx", make("xlsx", 50 + seed))
    assert verdict.risk == 0


def test_four_damaged_files_start_the_alarm(hands: Hands, damage: Make) -> None:
    names = sorted(record.path for record in hands.monitor.inventory)[:4]
    levels = [hands.write(name, damage(hands.read(name))).level for name in names]
    assert levels[-1] is Level.ALARM
    assert Level.ALARM not in levels[:3]
    assert hands.monitor.detector.risk == 100


def test_damage_counts_once_for_each_file(hands: Hands, damage: Make) -> None:
    name = "finance/file-01.xlsx"
    first = hands.write(name, damage(hands.read(name)))
    assert codes(first) == ["damaged"]
    second = hands.write(name, damage(hands.read(name), seed=5))
    assert second.damaged
    assert second.points == 0


def test_a_slow_attack_reaches_the_same_line(monitor: Monitor, damage: Make) -> None:
    hands = Hands(monitor)
    names = sorted(record.path for record in monitor.inventory)[:4]
    for name in names:
        hands.clock += 86_400
        verdict = hands.write(name, damage(hands.read(name)))
    assert verdict.level is Level.ALARM


def test_a_restored_file_is_healthy_again(hands: Hands, damage: Make) -> None:
    name = "photos/file-00.docx"
    good = hands.read(name)
    hands.write(name, damage(good))
    assert status(hands, name) is Status.DAMAGED
    hands.write(name, good)
    assert status(hands, name) is Status.GOOD


def test_rename_after_damage_keeps_the_original_name(hands: Hands, damage: Make) -> None:
    name = "photos/file-00.docx"
    hands.write(name, damage(hands.read(name)))
    verdict = hands.rename(name, f"{name}.locked")
    assert verdict.points == 0
    record = hands.monitor.inventory.find(f"{name}.locked")
    assert record is not None
    assert (record.path, record.status) == (name, Status.DAMAGED)


def test_many_files_with_the_same_unknown_extension(hands: Hands) -> None:
    names = sorted(record.path for record in hands.monitor.inventory)[:4]
    found = [codes(hands.rename(name, f"{name}.xqz")) for name in names]
    assert found == [[], [], ["new-extension"], ["new-extension"]]


def test_a_replaced_extension_is_noticed_too(hands: Hands) -> None:
    names = [record.path for record in hands.monitor.inventory][:3]
    for name in names:
        verdict = hands.rename(name, f"{name.rpartition('.')[0]}.xqz")
    assert codes(verdict) == ["new-extension"]


@pytest.mark.parametrize("delete_first", [False, True])
def test_copy_and_delete(hands: Hands, damage: Make, *, delete_first: bool) -> None:
    name = "finance/file-01.xlsx"
    data = damage(hands.read(name))
    if delete_first:
        assert codes(hands.delete(name)) == []
        verdict = hands.write(f"{name}.locked", data)
    else:
        assert codes(hands.write(f"{name}.locked", data)) == ["unreadable-new"]
        verdict = hands.delete(name)
    assert codes(verdict) == ["replaced"]
    record = hands.monitor.inventory.get(name)
    assert record is not None
    assert (record.status, record.now_at) == (Status.DAMAGED, f"{name}.locked")


def test_copy_and_delete_with_a_new_random_name(hands: Hands, damage: Make) -> None:
    name = "photos/file-02.pdf"
    hands.write("photos/8f3a01c2", damage(hands.read(name)))
    assert codes(hands.delete(name)) == ["replaced"]


def test_pairs_need_to_be_close_in_time(hands: Hands, damage: Make) -> None:
    name = "finance/file-01.xlsx"
    hands.write(f"{name}.locked", damage(hands.read(name)))
    hands.clock += 10_000
    assert codes(hands.delete(name)) == []
    assert status(hands, name) is Status.GONE


def test_new_unreadable_files_alone_are_not_counted(hands: Hands, damage: Make) -> None:
    for number in range(20):
        verdict = hands.write(f"photos/safe-{number}.kdbx", damage(bytes(5000), seed=number))
        assert verdict.points == 0
    assert hands.monitor.detector.level is Level.CALM
    again = hands.write("photos/safe-1.kdbx", damage(bytes(5000), seed=77))
    assert codes(again) == []
    hands.delete("photos/safe-1.kdbx")
    assert status(hands, "photos/safe-1.kdbx") is None


def test_ordinary_delete_and_new_version(hands: Hands, make: Make) -> None:
    name = "finance/file-01.xlsx"
    assert codes(hands.delete(name)) == []
    assert status(hands, name) is Status.GONE
    verdict = hands.write(name, make("xlsx", 61))
    assert codes(verdict) == ["healthy-change"]
    assert status(hands, name) is Status.GOOD


def test_delete_and_write_damaged_under_the_same_name(hands: Hands, damage: Make) -> None:
    name = "finance/file-01.xlsx"
    data = damage(hands.read(name))
    hands.delete(name)
    assert codes(hands.write(name, data)) == ["damaged"]


def test_save_through_a_temporary_file(hands: Hands, make: Make, damage: Make) -> None:
    name = "photos/file-00.docx"
    hands.write("photos/A1B2.tmp", make("docx", 70))
    assert codes(hands.rename("photos/A1B2.tmp", name)) == ["healthy-change"]
    hands.write("photos/A1B3.tmp", damage(make("docx", 71)))
    verdict = hands.rename("photos/A1B3.tmp", name)
    assert codes(verdict) == ["damaged"]
    assert status(hands, name) is Status.DAMAGED
    assert status(hands, "photos/A1B3.tmp") is None


def test_file_without_a_known_name_loses_its_format(monitor: Monitor, damage: Make) -> None:
    text = b"plain words, one after the other, in a file with a strange name\n" * 900
    (monitor.folder / "notes.old").write_bytes(text)
    monitor.take_inventory()
    verdict = Hands(monitor).write("notes.old", damage(text, "thin-stripes"))
    assert codes(verdict) == ["lost-format"]
    assert verdict.damaged


def test_ransom_note(hands: Hands) -> None:
    assert codes(hands.write("photos/READ_ME.txt", NOTE_TEXT.encode())) == ["ransom-note"]
    normal = b"Invoice 17. Payment by bank transfer until the end of the month."
    assert codes(hands.write("photos/invoice.txt", normal)) == []


@pytest.mark.parametrize("what", ["change", "delete", "rename"])
def test_one_touch_of_a_decoy_is_enough(hands: Hands, damage: Make, what: str) -> None:
    placed = place_decoys(hands.folder, hands.monitor.inventory).placed
    assert len(placed) == 6
    name = placed[0]
    if what == "change":
        verdict = hands.write(name, damage(hands.read(name)))
    elif what == "delete":
        verdict = hands.delete(name)
    else:
        verdict = hands.rename(name, f"{name}.locked")
    assert codes(verdict)[0] == "decoy"
    assert verdict.level is Level.ALARM


def test_decoys_are_only_removed_if_unchanged(hands: Hands) -> None:
    inventory = hands.monitor.inventory
    placed = place_decoys(hands.folder, inventory).placed
    assert place_decoys(hands.folder, inventory).kept == placed
    (hands.folder / placed[0]).write_text("my own words")
    result = remove_decoys(hands.folder, inventory)
    assert result.kept == placed[:1]
    assert set(result.removed) == set(placed[1:])
    assert (hands.folder / placed[0]).exists()
    assert not (hands.folder / placed[1]).exists()


def test_score_survives_a_restart(hands: Hands, damage: Make, settings: Settings) -> None:
    name = "finance/file-01.xlsx"
    hands.write(name, damage(hands.read(name)))
    again = Detector(settings, hands.monitor.inventory)
    assert again.points == hands.monitor.detector.points > 0


def test_reset(hands: Hands, damage: Make) -> None:
    for name in sorted(record.path for record in hands.monitor.inventory)[:4]:
        hands.write(name, damage(hands.read(name)))
    detector = hands.monitor.detector
    assert detector.level is Level.ALARM
    detector.reset()
    assert (detector.level, detector.points) == (Level.CALM, 0)
    assert len(hands.monitor.inventory.with_status(Status.DAMAGED)) == 4


def test_unknown_files_can_disappear(settings: Settings, inventory: Inventory) -> None:
    detector = Detector(settings, inventory)
    verdict = detector.handle(FileEvent(1.0, Action.DELETED, "never-seen.txt"), None)
    assert (verdict.evidence, verdict.damaged) == ((), False)


def test_verdict_as_plain_values(hands: Hands, damage: Make) -> None:
    name = "finance/file-01.xlsx"
    plain = hands.write(name, damage(hands.read(name))).as_dict()
    assert plain["path"] == name
    assert plain["damaged"] is True
    assert plain["evidence"][0]["code"] == "damaged"
    assert plain["time"].startswith("1970-01-01T00:16:4")


def test_entropy_only_detector_needs_speed() -> None:
    fast, slow = EntropyOnlyDetector(), EntropyOnlyDetector()
    assert [fast.handle(time, 7.9) for time in (0, 10, 20)] == [False, False, True]
    assert not any(slow.handle(time, 7.9) for time in (0, 100, 200, 300))
    assert not EntropyOnlyDetector().handle(0, 5.0)


def test_paths_of_the_folder_stay_inside(folder: Path, monitor: Monitor) -> None:
    assert monitor.folder == folder.resolve()
    assert all(not record.path.startswith("/") for record in monitor.inventory)

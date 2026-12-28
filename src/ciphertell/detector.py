"""Adds up evidence, one file change after another, until the alarm line is reached.

The score is a CUSUM. Each change to a known file adds the logarithm of how much better "an
attack is going on" explains it than "normal work". Healthy changes take a little away, damaged
files add a lot, and the score never falls below zero. Speed is not needed, so slow attacks
reach the same line as fast ones, only later.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath

from ciphertell.config import Settings
from ciphertell.events import Action, Evidence, FileEvent, Level, Verdict, printable
from ciphertell.formats import expected_kind
from ciphertell.inventory import Inventory, Record, Status
from ciphertell.model import FileVerdict

FULL = 100.0
SIZE_RATIO = (0.9, 1.7)


@dataclass(frozen=True)
class FileNow:
    """The present state of a file on disk."""

    size: int
    mtime: float
    sha256: str
    verdict: FileVerdict
    note_text: str = ""


@dataclass
class _Pending:
    path: str
    size: int
    time: float


class Detector:
    """Decides what each file event means."""

    def __init__(self, settings: Settings, inventory: Inventory) -> None:
        """Continue with the score that was saved last time."""
        self._settings = settings
        self._files = inventory
        self._line = settings.score.alarm_line
        state = inventory.load_state("score", {})
        self.points: float = state.get("points", 0.0)
        self.alarm_since: float | None = state.get("alarm_since")
        self._extensions: dict[str, int] = defaultdict(int, state.get("extensions", {}))
        self._unreadable_new: list[_Pending] = []
        self._vanished: dict[str, tuple[Record, float]] = {}

    @property
    def risk(self) -> float:
        """Return the score as a percentage of the alarm line, at most 100."""
        return min(FULL, FULL * self.points / self._line)

    @property
    def level(self) -> Level:
        """Return the present level. An alarm stays until somebody resets it."""
        if self.alarm_since is not None:
            return Level.ALARM
        if self.risk >= self._settings.score.warning_percent:
            return Level.WARNING
        return Level.CALM

    def reset(self) -> None:
        """Start again from zero, after a person has looked at the case."""
        self.points, self.alarm_since = 0.0, None
        self._extensions.clear()
        self._save()

    def handle(self, event: FileEvent, now: FileNow | None) -> Verdict:
        """Weigh one event. ``now`` is the file after the event, or ``None`` if it is gone."""
        self._forget_old_pairs(event.time)
        if event.action is Action.DELETED or now is None:
            evidence, damaged = self._deleted(event)
        elif event.action is Action.RENAMED and event.old_path is not None:
            evidence, damaged = self._renamed(event, event.old_path, now)
        else:
            evidence, damaged = self._written(event, now)
        points = sum(item.points for item in evidence)
        self.points = max(0.0, self.points + points)
        if self.alarm_since is None and self.points >= self._line:
            self.alarm_since = event.time
        self._save()
        return Verdict(event, self.level, self.risk, points, damaged, tuple(evidence))

    # -- one method for each kind of event -----------------------------------------------------

    def _written(self, event: FileEvent, now: FileNow) -> tuple[list[Evidence], bool]:
        before = self._files.find(event.path)
        if before is not None and before.status is Status.GONE:
            before = self._vanished.pop(event.path, (None, 0.0))[0]
        if before is None:
            return self._new_file(event, now)
        return self._changed(event, before, now)

    def _changed(
        self, event: FileEvent, before: Record, now: FileNow
    ) -> tuple[list[Evidence], bool]:
        if before.sha256 == now.sha256 and before.status is not Status.DAMAGED:
            self._files.put(before.with_changes(path=event.path, mtime=now.mtime, now_at=None))
            return [], False
        if before.status is Status.DECOY:
            self._mark_damaged(before, event, now)
            return [self._decoy(before.path, "was changed")], True
        if not now.verdict.unreadable and not _lost_format(before, now):
            self._files.put(_healthy_record(event, now))
            healthy = Evidence("healthy-change", self._gain(0.0), "Changed, and still readable.")
            return [healthy], False
        if before.status is Status.UNREADABLE:
            changed = before.with_changes(path=event.path, size=now.size, sha256=now.sha256)
            self._files.put(changed)
            return [], False
        self._mark_damaged(before, event, now)
        # Damage counts once for each file, however often the file is written again.
        return ([self._damage(before, now)] if before.status is Status.GOOD else []), True

    def _new_file(self, event: FileEvent, now: FileNow) -> tuple[list[Evidence], bool]:
        if not now.verdict.unreadable:
            self._files.put(_healthy_record(event, now))
            note = self._ransom_note(event.path, now.note_text)
            return ([note] if note else []), False
        original = self._find_vanished(event.path, now.size)
        if original is not None:
            self._vanished.pop(original.path, None)
            self._mark_damaged(original, event, now)
            return [self._replaced(now, original.path)], True
        self._unreadable_new.append(_Pending(event.path, now.size, event.time))
        self._files.put(_healthy_record(event, now).with_changes(status=Status.UNREADABLE))
        text = "New file that cannot be read. This alone is not counted."
        return [Evidence("unreadable-new", 0.0, text)], False

    def _renamed(
        self, event: FileEvent, old_path: str, now: FileNow
    ) -> tuple[list[Evidence], bool]:
        before = self._files.find(old_path)
        if before is None:
            return self._written(event, now)
        if before.status is Status.DECOY and before.sha256 == now.sha256:
            self._mark_damaged(before, event, now)
            return [self._decoy(old_path, "was renamed")], True
        # Many programs save by writing a new file and renaming it over the old one.
        target = self._files.get(event.path)
        judged = target if target is not None and target.status is Status.GOOD else before
        evidence, damaged = self._changed(event, judged, now)
        if not damaged or judged is target:
            self._files.remove(old_path)
        extension = self._new_extension(old_path, event.path)
        return ([*evidence, extension] if extension else evidence), damaged

    def _deleted(self, event: FileEvent) -> tuple[list[Evidence], bool]:
        before = self._files.get(event.path)
        if before is None:
            return [], False
        if before.status is Status.DECOY:
            self._files.put(before.with_changes(status=Status.DAMAGED, damaged_at=event.time))
            return [self._decoy(before.path, "was deleted")], True
        if before.status is Status.UNREADABLE:
            self._files.remove(before.path)
        if before.status is not Status.GOOD:
            return [], before.status is Status.DAMAGED
        copy = self._find_unreadable_copy(before)
        if copy is None:
            self._files.put(before.with_changes(status=Status.GONE))
            self._vanished[before.path] = (before, event.time)
            return [], False
        self._unreadable_new.remove(copy)
        self._files.remove(copy.path)
        self._files.put(
            before.with_changes(status=Status.DAMAGED, damaged_at=copy.time, now_at=copy.path)
        )
        text = f"Deleted right after an unreadable copy appeared: {printable(copy.path)}"
        return [Evidence("replaced", self._gain(self._settings.score.max_ratio), text)], True

    # -- evidence --------------------------------------------------------------------------------

    def _gain(self, ratio: float) -> float:
        """Return the points of a sign that is ``ratio`` times likelier for a damaged file."""
        share = self._settings.score.attack_share
        return math.log(1 - share + share * min(ratio, self._settings.score.max_ratio))

    def _damage(self, before: Record, now: FileNow) -> Evidence:
        if now.verdict.unreadable:
            detail = now.verdict.report.check.detail
            text = f"The file was readable before and is not any more. {detail}"
            return Evidence("damaged", self._gain(now.verdict.ratio), text)
        text = f"The file was a {before.kind} file before, and has no known format any more."
        return Evidence("lost-format", self._gain(self._settings.evidence.lost_format_ratio), text)

    def _replaced(self, now: FileNow, original: str) -> Evidence:
        text = f"Unreadable file that takes the place of {printable(original)}."
        return Evidence("replaced", self._gain(now.verdict.ratio), text)

    def _decoy(self, path: str, what: str) -> Evidence:
        text = f"The decoy file {printable(path)} {what}. Nobody has a reason to touch it."
        return Evidence("decoy", self._line, text)

    def _new_extension(self, old_path: str, new_path: str) -> Evidence | None:
        kind, _ = expected_kind(PurePosixPath(old_path).name)
        _, added = expected_kind(PurePosixPath(new_path).name)
        if added is None:
            suffix = PurePosixPath(new_path).suffix.lstrip(".").lower()
            added = suffix if expected_kind(PurePosixPath(new_path).name)[0] is None else None
        if kind is None or not added:
            return None
        self._extensions[added] += 1
        count = self._extensions[added]
        if count < self._settings.evidence.new_extension_files:
            return None
        text = f"{count} files now end in the unknown extension .{printable(added)}"
        ratio = self._settings.evidence.new_extension_ratio
        return Evidence("new-extension", self._gain(ratio), text)

    def _ransom_note(self, path: str, text: str) -> Evidence | None:
        lowered = text.lower()
        settings = self._settings.ransom_note
        found = [
            name
            for name, phrases in settings.groups.items()
            if any(phrase in lowered for phrase in phrases)
        ]
        if len(found) < settings.min_groups:
            return None
        detail = f"{printable(path)} reads like a ransom note ({', '.join(found)})."
        return Evidence(
            "ransom-note", self._gain(self._settings.evidence.ransom_note_ratio), detail
        )

    # -- pairs of vanished originals and unreadable copies -----------------------------------------

    def _forget_old_pairs(self, time: float) -> None:
        oldest = time - self._settings.evidence.pair_seconds
        self._unreadable_new = [item for item in self._unreadable_new if item.time >= oldest]
        self._vanished = {path: item for path, item in self._vanished.items() if item[1] >= oldest}

    def _find_vanished(self, path: str, size: int) -> Record | None:
        candidates = [record for record, _ in self._vanished.values()]
        for match in (_same_name, _similar_size):
            for original in candidates:
                if match(original, path, size):
                    return original
        return None

    def _find_unreadable_copy(self, original: Record) -> _Pending | None:
        for match in (_same_name, _similar_size):
            for copy in self._unreadable_new:
                if match(original, copy.path, copy.size):
                    return copy
        return None

    # -- memory ------------------------------------------------------------------------------------

    def _mark_damaged(self, before: Record, event: FileEvent, now: FileNow) -> None:
        self._files.put(
            before.with_changes(
                status=Status.DAMAGED,
                damaged_at=before.damaged_at or event.time,
                now_at=event.path if event.path != before.path else None,
                mtime=now.mtime,
            )
        )

    def _save(self) -> None:
        self._files.save_state(
            "score",
            {
                "points": self.points,
                "alarm_since": self.alarm_since,
                "extensions": dict(self._extensions),
            },
        )


def _healthy_record(event: FileEvent, now: FileNow) -> Record:
    return Record(
        path=event.path,
        size=now.size,
        mtime=now.mtime,
        sha256=now.sha256,
        kind=now.verdict.report.check.kind,
        status=Status.GOOD,
        last_good=event.time,
    )


def _lost_format(before: Record, now: FileNow) -> bool:
    """Tell whether a file had a known format before and has none now.

    This is for names such as ``backup.old``, which promise no format. The inventory still knows
    what was inside.
    """
    kind = now.verdict.report.check.kind
    return kind == "unknown" and before.kind not in {"unknown", "empty"}


def _same_name(original: Record, path: str, _size: int) -> bool:
    """Tell whether ``report.docx`` became ``report.docx.locked`` or ``report.locked``."""
    first, second = PurePosixPath(original.path), PurePosixPath(path)
    return first.parent == second.parent and second.name.startswith((first.name, f"{first.stem}."))


def _similar_size(original: Record, path: str, size: int) -> bool:
    """Tell whether two files in one folder have about the same amount of content.

    Text encodings make a file up to 1.6 times larger, so the range is not symmetric.
    """
    same_folder = PurePosixPath(original.path).parent == PurePosixPath(path).parent
    return same_folder and SIZE_RATIO[0] <= size / max(original.size, 1) <= SIZE_RATIO[1]

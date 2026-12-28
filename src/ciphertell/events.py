"""The common format for everything that happens to files, and for what the detector says."""

from __future__ import annotations

import unicodedata
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

UNSAFE_KINDS = frozenset({"Cc", "Cs"})
TURNS_TEXT = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
REPLACEMENT = "\ufffd"


class Action(StrEnum):
    """What happened to a file."""

    CREATED = "created"
    MODIFIED = "modified"
    RENAMED = "renamed"
    DELETED = "deleted"


class Level(StrEnum):
    """How serious the situation is."""

    CALM = "calm"
    WARNING = "warning"
    ALARM = "alarm"


@dataclass(frozen=True)
class FileEvent:
    """One change to one file. Paths are relative to the watched folder and use ``/``."""

    time: float
    action: Action
    path: str
    old_path: str | None = None


@dataclass(frozen=True)
class Evidence:
    """One reason for or against an attack, with its points."""

    code: str
    points: float
    text: str


@dataclass(frozen=True)
class Verdict:
    """The detector's answer to one file event."""

    event: FileEvent
    level: Level
    risk: float
    points: float
    damaged: bool
    evidence: tuple[Evidence, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        """Return plain values for a JSON log."""
        return {
            "time": iso_time(self.event.time),
            "action": self.event.action.value,
            "path": self.event.path,
            "old_path": self.event.old_path,
            "level": self.level.value,
            "risk": round(self.risk, 1),
            "points": round(self.points, 2),
            "damaged": self.damaged,
            "evidence": [
                asdict(item) | {"points": round(item.points, 2)} for item in self.evidence
            ],
        }


def printable(name: str) -> str:
    """Make a file name safe to show.

    An attacker chooses the file names. Control characters could clear the terminal or make one
    name look like another, and names with broken bytes cannot be printed at all.
    """
    return "".join(
        REPLACEMENT if mark in TURNS_TEXT or unicodedata.category(mark) in UNSAFE_KINDS else mark
        for mark in name
    )


def iso_time(seconds: float) -> str:
    """Return a time as text in UTC, such as ``2026-12-28T17:00:00+00:00``."""
    return datetime.fromtimestamp(seconds, tz=UTC).isoformat(timespec="milliseconds")

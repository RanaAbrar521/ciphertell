"""Says what to restore, from which time, and checks the restored files."""

from __future__ import annotations

import csv
import fnmatch
import io
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path

from ciphertell.config import PRIORITY_LEVELS, RecoverySettings
from ciphertell.events import iso_time
from ciphertell.inventory import Inventory, Record, Status, file_checksum


@dataclass(frozen=True)
class RestoreItem:
    """One file that needs its last good version back."""

    priority: str
    path: str
    now_at: str
    kind: str
    size: int
    damaged_at: str
    last_good: str
    sha256: str


@dataclass(frozen=True)
class RecoveryPlan:
    """The whole restore list."""

    restore_before: str | None
    items: tuple[RestoreItem, ...]
    untouched: int
    deleted: tuple[str, ...]

    def as_csv(self) -> str:
        """Return the restore list as CSV text."""
        buffer = io.StringIO()
        names = list(RestoreItem.__dataclass_fields__)
        writer = csv.DictWriter(buffer, names, lineterminator="\n")
        writer.writeheader()
        writer.writerows(
            {key: _plain(value) for key, value in asdict(item).items()} for item in self.items
        )
        return buffer.getvalue()


class RestoreState(StrEnum):
    """Result of the check of one restored file."""

    RIGHT = "restored"
    DIFFERENT = "different"
    MISSING = "missing"


def make_plan(inventory: Inventory, settings: RecoverySettings) -> RecoveryPlan:
    """List all damaged files, the important ones first."""
    damaged = inventory.with_status(Status.DAMAGED)
    items = [_item(record, _priority(record.path, settings)) for record in damaged]
    items.sort(key=lambda item: (PRIORITY_LEVELS.index(item.priority), item.path))
    times = [record.damaged_at for record in damaged if record.damaged_at is not None]
    return RecoveryPlan(
        restore_before=iso_time(min(times)) if times else None,
        items=tuple(items),
        untouched=len(inventory.with_status(Status.GOOD, Status.DECOY)),
        deleted=tuple(record.path for record in inventory.with_status(Status.GONE)),
    )


def check_restored(folder: Path, items: Iterable[RestoreItem]) -> dict[str, RestoreState]:
    """Compare restored files with the checksums of their last good versions."""
    result = {}
    for item in items:
        path = folder / item.path
        if not path.is_file():
            result[item.path] = RestoreState.MISSING
        elif file_checksum(path) == item.sha256:
            result[item.path] = RestoreState.RIGHT
        else:
            result[item.path] = RestoreState.DIFFERENT
    return result


def _priority(path: str, settings: RecoverySettings) -> str:
    for rule in settings.priority:
        if fnmatch.fnmatch(path.lower(), rule["match"].lower()):
            return rule["level"]
    return "normal"


def _item(record: Record, priority: str) -> RestoreItem:
    return RestoreItem(
        priority=priority,
        path=record.path,
        now_at=record.now_at or record.path,
        kind=record.kind,
        size=record.size,
        damaged_at=iso_time(record.damaged_at or 0.0),
        last_good=iso_time(record.last_good),
        sha256=record.sha256,
    )


def _plain(value: object) -> object:
    """Keep a spreadsheet from running a file name as a formula, and write out broken bytes."""
    if not isinstance(value, str):
        return value
    text = value.encode("utf-8", "backslashreplace").decode()
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text

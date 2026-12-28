"""Connects the parts: file events in, verdicts, alerts and an event log out."""

from __future__ import annotations

import fnmatch
import json
import logging
import time
from collections.abc import Iterator, Sequence
from pathlib import Path, PurePosixPath

from ciphertell.alerts import Alert, Sink
from ciphertell.config import Settings
from ciphertell.content import inspect_file
from ciphertell.detector import Detector, FileNow
from ciphertell.events import Action, FileEvent, Level, Verdict, iso_time, printable
from ciphertell.inventory import Inventory, Record, Status, file_checksum
from ciphertell.model import judge

LOGGER = logging.getLogger(__name__)
READ_ATTEMPTS = 4
READ_PAUSE_SECONDS = 0.25
SHOWN_REASONS = 5


class Monitor:
    """Watches over one folder, with the help of its inventory."""

    def __init__(
        self,
        folder: Path,
        inventory: Inventory,
        settings: Settings,
        *,
        event_log: Path | None = None,
        sinks: Sequence[Sink] = (),
    ) -> None:
        """Prepare a monitor. Nothing is read before the first call."""
        self.folder = folder.resolve()
        self.inventory = inventory
        self.settings = settings
        self.detector = Detector(settings, inventory)
        self._event_log = event_log
        self._sinks = tuple(sinks)
        self._announced = self.detector.level
        self._next_reminder = settings.alerts.repeat_factor
        self._reasons: list[str] = []

    # -- first look ------------------------------------------------------------------------------

    def ignored(self, path: str) -> bool:
        """Tell whether a file name is on the ignore list."""
        name = PurePosixPath(path).name
        return any(fnmatch.fnmatch(name, pattern) for pattern in self.settings.watch.ignore)

    def files_on_disk(self) -> Iterator[str]:
        """Go through the files of the folder, without following links."""
        for parent, folders, names in self.folder.walk():
            folders.sort()
            for name in sorted(names):
                path = parent / name
                relative = path.relative_to(self.folder).as_posix()
                if path.is_file() and not path.is_symlink() and not self.ignored(relative):
                    yield relative

    def take_inventory(self, moment: float | None = None) -> int:
        """Record every file. Known records are kept. Returns the number of new records."""
        added = 0
        seen = time.time() if moment is None else moment
        for relative in self.files_on_disk():
            if self.inventory.get(relative) is not None:
                continue
            now = self.look(relative)
            if now is None:
                continue
            status = Status.UNREADABLE if now.verdict.unreadable else Status.GOOD
            kind = now.verdict.report.check.kind
            self.inventory.put(
                Record(relative, now.size, now.mtime, now.sha256, kind, status, seen)
            )
            added += 1
        return added

    # -- changes ---------------------------------------------------------------------------------

    def look(self, relative: str) -> FileNow | None:
        """Read and measure a file. Returns ``None`` if it is gone or stays locked."""
        path = self.folder / relative
        for attempt in range(READ_ATTEMPTS):
            try:
                if path.is_symlink() or not path.is_file():
                    return None
                verdict = judge(inspect_file(path))
                status = path.stat()
                note = self._note_text(path, status.st_size)
                checksum = file_checksum(path)
                return FileNow(status.st_size, status.st_mtime, checksum, verdict, note)
            except FileNotFoundError:
                return None
            except OSError:
                if attempt < READ_ATTEMPTS - 1:
                    time.sleep(READ_PAUSE_SECONDS)
        name = printable(relative)
        LOGGER.warning("Could not read %s. Another program may have locked it.", name)
        return None

    def _note_text(self, path: Path, size: int) -> str:
        if size > self.settings.ransom_note.max_kilobytes * 1024:
            return ""
        return path.read_bytes().decode("utf-8", errors="ignore")

    def process(self, event: FileEvent) -> Verdict | None:
        """Handle one event. Returns ``None`` for files that are ignored."""
        if self.ignored(event.path):
            if event.old_path is None:
                return None
            event = FileEvent(event.time, Action.DELETED, event.old_path)
        now = None if event.action is Action.DELETED else self.look(event.path)
        if now is None and (self.folder / event.path).exists():
            return None
        verdict = self.detector.handle(event, now)
        if self._event_log is not None:
            with self._event_log.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(verdict.as_dict()) + "\n")
        self._announce(verdict)
        return verdict

    def check_folder(self) -> list[Verdict]:
        """Compare the folder with the inventory and handle every difference.

        This works without a live watcher, for example on a network share or a mounted backup.
        """
        known = {
            record.now_at or record.path: record
            for record in self.inventory
            if record.status is not Status.GONE
        }
        present = set(self.files_on_disk())
        moment = time.time()
        events = [
            FileEvent(moment, Action.DELETED, path)
            for path in sorted(set(known) - present)
            if not self.ignored(path)
        ]
        changed = []
        for path in present:
            try:
                status = (self.folder / path).stat()
            except OSError:  # gone since the folder was listed
                continue
            record = known.get(path)
            if record is None:
                changed.append(FileEvent(status.st_mtime, Action.CREATED, path))
            elif _was_touched(record, status.st_size, status.st_mtime):
                changed.append(FileEvent(status.st_mtime, Action.MODIFIED, path))
        events += [
            FileEvent(moment, event.action, event.path)
            for event in sorted(changed, key=lambda event: (event.time, event.path))
        ]
        return [verdict for event in events if (verdict := self.process(event)) is not None]

    # -- alerts ------------------------------------------------------------------------------------

    def _announce(self, verdict: Verdict) -> None:
        name = printable(verdict.event.path)
        self._reasons += [
            item.text if name in item.text else f"{name}: {item.text}"
            for item in verdict.evidence
            if item.points > 0
        ]
        damaged = self.inventory.with_status(Status.DAMAGED) if verdict.damaged else []
        order = list(Level)
        raised = order.index(verdict.level) > order.index(self._announced)
        reminder = verdict.level is Level.ALARM and len(damaged) >= self._next_reminder
        if not raised and not reminder:
            self._announced = verdict.level
            return
        self._announced = verdict.level
        damaged = damaged or self.inventory.with_status(Status.DAMAGED)
        while self._next_reminder <= len(damaged):
            self._next_reminder *= self.settings.alerts.repeat_factor
        times = [record.damaged_at for record in damaged if record.damaged_at is not None]
        alert = Alert(
            level=verdict.level,
            time=iso_time(verdict.event.time),
            risk=verdict.risk,
            damaged_files=len(damaged),
            first_damage=iso_time(min(times)) if times else None,
            reasons=tuple(self._reasons[-SHOWN_REASONS:]),
        )
        for sink in self._sinks:
            sink(alert)


def _was_touched(record: Record, size: int, mtime: float) -> bool:
    # The record of a damaged file keeps the size of its last good version.
    return record.mtime != mtime or (record.status is not Status.DAMAGED and record.size != size)

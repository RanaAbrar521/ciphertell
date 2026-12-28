"""Follows a folder live with the notification service of the operating system."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler, FileSystemMovedEvent
from watchdog.observers import Observer

from ciphertell.config import WatchSettings
from ciphertell.events import Action, FileEvent, Verdict, printable
from ciphertell.monitor import Monitor

LOGGER = logging.getLogger(__name__)
IDLE_SECONDS = 0.05


@dataclass
class _Waiting:
    first: float
    last: float
    origin: str | None = None


class Settler:
    """Joins the many small signals of one file into one event.

    A program writes a file in pieces, and each piece sends a signal. The file is checked once,
    when it has been quiet for a moment. A rename moves the waiting entry to the new name.
    """

    def __init__(self, settings: WatchSettings) -> None:
        """Start with nothing to do."""
        self._settings = settings
        self._waiting: dict[str, _Waiting] = {}
        self._lock = threading.Lock()

    def touch(self, path: str, now: float) -> None:
        """Note a signal for a file."""
        with self._lock:
            entry = self._waiting.setdefault(path, _Waiting(first=now, last=now))
            entry.last = now

    def rename(self, old_path: str, new_path: str, now: float) -> None:
        """Note that a file has a new name."""
        with self._lock:
            earlier = self._waiting.pop(old_path, None)
            origin = earlier.origin if earlier and earlier.origin else old_path
            first = earlier.first if earlier else now
            self._waiting[new_path] = _Waiting(first=first, last=now, origin=origin)

    def ready(self, now: float) -> list[tuple[str, str | None]]:
        """Return and forget the files that are quiet, with their old names, oldest first."""
        with self._lock:
            due = [
                (path, entry)
                for path, entry in self._waiting.items()
                if now - entry.last >= self._settings.settle_seconds
                or now - entry.first >= self._settings.max_wait_seconds
            ]
            for path, _ in due:
                del self._waiting[path]
        return [(path, entry.origin) for path, entry in sorted(due, key=lambda item: item[1].first)]


class _Handler(FileSystemEventHandler):
    def __init__(self, folder: Path, settler: Settler) -> None:
        self._folder = folder
        self._settler = settler

    def _relative(self, raw: str | bytes) -> str:
        text = raw.decode() if isinstance(raw, bytes) else raw
        return Path(text).relative_to(self._folder).as_posix()

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory or event.event_type in {"opened", "closed_no_write"}:
            return
        now = time.monotonic()
        if isinstance(event, FileSystemMovedEvent):
            self._settler.rename(
                self._relative(event.src_path), self._relative(event.dest_path), now
            )
        else:
            self._settler.touch(self._relative(event.src_path), now)


class Watcher:
    """Runs a monitor on live events until it is stopped."""

    def __init__(self, monitor: Monitor, on_verdict: Callable[[Verdict], None]) -> None:
        """Prepare the watcher. Use it in a ``with`` block to start and stop it."""
        self._monitor = monitor
        self._on_verdict = on_verdict
        self._settler = Settler(monitor.settings.watch)
        self._observer = Observer()
        self._observer.schedule(
            _Handler(monitor.folder, self._settler), str(monitor.folder), recursive=True
        )

    def __enter__(self) -> Watcher:
        """Start to listen."""
        self._observer.start()
        return self

    def __exit__(self, *_: object) -> None:
        """Stop to listen."""
        self._observer.stop()
        self._observer.join()

    def run(self, stop: threading.Event) -> None:
        """Handle events until ``stop`` is set."""
        while not stop.is_set():
            if not self.step():
                stop.wait(IDLE_SECONDS)

    def step(self) -> int:
        """Handle all files that are ready now. Returns their number."""
        ready = self._settler.ready(time.monotonic())
        for path, origin in ready:
            try:
                verdict = self._monitor.process(self._event(path, origin))
            except OSError as error:  # one strange file must not stop the watcher
                LOGGER.warning("Could not check %s: %s", printable(path), error.strerror)
                continue
            if verdict is not None:
                self._on_verdict(verdict)
        return len(ready)

    def _event(self, path: str, origin: str | None) -> FileEvent:
        moment = time.time()
        if not (self._monitor.folder / path).exists():
            return FileEvent(moment, Action.DELETED, origin or path)
        if origin is not None and origin != path:
            return FileEvent(moment, Action.RENAMED, path, origin)
        return FileEvent(moment, Action.MODIFIED, path)

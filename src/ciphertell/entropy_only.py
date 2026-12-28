"""The usual simple detector, kept as a fair comparison.

Many small folder watchers raise an alarm when several changed files have a high entropy within
a short time. This is that idea in its plainest form.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

HIGH_ENTROPY = 7.5
FILES_NEEDED = 3
WINDOW_SECONDS = 60.0


@dataclass
class EntropyOnlyDetector:
    """Alarm after a number of high-entropy files within a time window."""

    limit: float = HIGH_ENTROPY
    files_needed: int = FILES_NEEDED
    window_seconds: float = WINDOW_SECONDS
    alarm_since: float | None = None
    _hits: deque[float] = field(default_factory=deque)

    def handle(self, time: float, entropy: float) -> bool:
        """Look at one changed file. Returns whether the alarm is on."""
        while self._hits and time - self._hits[0] > self.window_seconds:
            self._hits.popleft()
        if entropy > self.limit:
            self._hits.append(time)
        if self.alarm_since is None and len(self._hits) >= self.files_needed:
            self.alarm_since = time
        return self.alarm_since is not None

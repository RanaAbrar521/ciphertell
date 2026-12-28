"""Tells people about a warning or an alarm. It never touches files or programs."""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

from ciphertell.events import Level

LOGGER = logging.getLogger(__name__)
WEBHOOK_VARIABLE = "CIPHERTELL_WEBHOOK_URL"
TIMEOUT_SECONDS = 5
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass(frozen=True)
class Alert:
    """A message for people."""

    level: Level
    time: str
    risk: float
    damaged_files: int
    first_damage: str | None
    reasons: tuple[str, ...]

    @property
    def headline(self) -> str:
        """Return the message in one sentence."""
        if self.level is Level.ALARM:
            return (
                f"ALARM: this looks like ransomware. Damaged files so far: {self.damaged_files}. "
                "Disconnect the affected computer from the network and do not delete anything."
            )
        return (
            f"Warning: {self.risk:.0f}% of the way to an alarm. "
            f"Damaged files so far: {self.damaged_files}."
        )

    def as_json(self) -> str:
        """Return the alert as JSON. Chat tools show the ``text`` field."""
        lines = [self.headline, *[f"- {reason}" for reason in self.reasons]]
        return json.dumps(asdict(self) | {"text": "\n".join(lines)})


Sink = Callable[[Alert], None]


def log_sink(path: Path) -> Sink:
    """Return a sink that adds each alert as one JSON line to a file."""

    def write(alert: Alert) -> None:
        with path.open("a", encoding="utf-8") as stream:
            stream.write(alert.as_json() + "\n")

    return write


def webhook_sink(url: str) -> Sink:
    """Return a sink that sends each alert to a web address."""
    parts = urlsplit(url)
    encrypted = parts.scheme == "https"
    if not parts.hostname or not (
        encrypted or (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS)
    ):
        raise ValueError("The webhook address must start with https://")

    def send(alert: Alert) -> None:
        request = urllib.request.Request(  # noqa: S310 - the scheme is checked above
            url,
            data=alert.as_json().encode(),
            headers={"Content-Type": "application/json", "User-Agent": "ciphertell"},
        )
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS):  # noqa: S310
                LOGGER.info("The alert was sent to %s.", parts.hostname)
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            LOGGER.error("The alert could not be sent to %s: %s", parts.hostname, error)

    return send


def webhook_address(configured: str) -> str:
    """Return the webhook address. The environment variable wins over the settings file."""
    return os.environ.get(WEBHOOK_VARIABLE, "") or configured

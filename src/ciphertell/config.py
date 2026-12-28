"""Reads and checks the settings."""

from __future__ import annotations

import math
from dataclasses import dataclass, field, fields
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml

PRIORITY_LEVELS = ("high", "normal", "low")


class ConfigError(ValueError):
    """The settings file has a mistake."""


@dataclass(frozen=True)
class ScoreSettings:
    """Settings of the evidence score."""

    false_alarm_every: float
    attack_share: float
    max_ratio: float
    warning_percent: float

    @property
    def alarm_line(self) -> float:
        """Return the number of points at which the alarm starts."""
        return math.log(self.false_alarm_every)


@dataclass(frozen=True)
class EvidenceSettings:
    """Weights of the signs that are not about file content."""

    new_extension_ratio: float
    new_extension_files: int
    ransom_note_ratio: float
    lost_format_ratio: float
    pair_seconds: float


@dataclass(frozen=True)
class NoteSettings:
    """How to recognise a ransom note."""

    max_kilobytes: int
    min_groups: int
    groups: dict[str, list[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class WatchSettings:
    """Settings of the live watcher."""

    settle_seconds: float
    max_wait_seconds: float
    ignore: list[str]


@dataclass(frozen=True)
class AlertSettings:
    """Where alerts go."""

    webhook_url: str
    repeat_factor: float


@dataclass(frozen=True)
class RecoverySettings:
    """Which files to restore first."""

    priority: list[dict[str, str]]


@dataclass(frozen=True)
class Settings:
    """All settings."""

    score: ScoreSettings
    evidence: EvidenceSettings
    ransom_note: NoteSettings
    watch: WatchSettings
    alerts: AlertSettings
    recovery: RecoverySettings


SECTIONS: dict[str, type] = {
    "score": ScoreSettings,
    "evidence": EvidenceSettings,
    "ransom_note": NoteSettings,
    "watch": WatchSettings,
    "alerts": AlertSettings,
    "recovery": RecoverySettings,
}


def load_settings(path: Path | None = None) -> Settings:
    """Read the default settings and put the user's own values on top."""
    default_text = (files("ciphertell") / "default_config.yaml").read_text(encoding="utf-8")
    merged: dict[str, dict[str, Any]] = yaml.safe_load(default_text)
    if path is not None:
        for section, values in _read_user_file(path).items():
            if section not in merged:
                raise ConfigError(f"Unknown section '{section}'. Use one of {sorted(merged)}.")
            if not isinstance(values, dict):
                raise ConfigError(f"Section '{section}' needs settings below it.")
            merged[section] |= values
    settings = Settings(**{name: _build(name, merged[name]) for name in SECTIONS})
    _check(settings)
    return settings


def _read_user_file(path: Path) -> dict[str, Any]:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError as error:
        raise ConfigError(f"There is no settings file at {path}.") from error
    except (yaml.YAMLError, UnicodeDecodeError) as error:
        raise ConfigError(f"The settings file {path} is not valid YAML: {error}") from error
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"The settings file {path} needs sections such as 'score:'.")
    return raw


def _build(name: str, values: dict[str, Any]) -> object:
    known = {item.name for item in fields(SECTIONS[name])}
    unknown = set(values) - known
    if unknown:
        raise ConfigError(f"Unknown settings in '{name}': {sorted(unknown)}.")
    return SECTIONS[name](**values)


def _check(settings: Settings) -> None:
    score, evidence, watch = settings.score, settings.evidence, settings.watch
    rules = (
        (_is_number(score.false_alarm_every, above=10), "score.false_alarm_every: above 10"),
        (_is_number(score.attack_share, above=0, below=1), "score.attack_share: between 0 and 1"),
        (_is_number(score.max_ratio, above=1), "score.max_ratio: above 1"),
        (
            _is_number(score.warning_percent, above=0, below=100),
            "score.warning_percent: between 0 and 100",
        ),
        (_is_number(evidence.pair_seconds, above=0), "evidence.pair_seconds: above 0"),
        (_is_number(watch.settle_seconds, above=0), "watch.settle_seconds: above 0"),
        (
            _is_number(watch.max_wait_seconds, above=0)
            and watch.max_wait_seconds >= watch.settle_seconds,
            "watch.max_wait_seconds: at least settle_seconds",
        ),
        (_is_number(settings.alerts.repeat_factor, above=1), "alerts.repeat_factor: above 1"),
        (
            all(
                "match" in rule and rule.get("level") in PRIORITY_LEVELS
                for rule in settings.recovery.priority
            ),
            "recovery.priority: every line needs 'match' and a 'level' of high, normal or low",
        ),
    )
    problems = [text for fine, text in rules if not fine]
    if problems:
        raise ConfigError("Please correct these settings: " + "; ".join(problems) + ".")


def _is_number(value: object, above: float, below: float = math.inf) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and above < value < below

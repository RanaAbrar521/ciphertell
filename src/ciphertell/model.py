"""A small logistic regression that turns file measurements into a chance of damage.

The weights are plain numbers in ``model.json``. Nothing is unpickled, and every answer can be
taken apart exactly: each measurement adds its weight times its value.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import Path

from ciphertell.content import FEATURES, ContentReport

UNREADABLE = 0.5
MAX_LOGIT = 30.0


@dataclass(frozen=True)
class Reason:
    """How much one measurement moved the answer."""

    feature: str
    text: str
    value: float
    push: float


@dataclass(frozen=True)
class DamageModel:
    """Weights of the model."""

    intercept: float
    weights: dict[str, float]

    def probability(self, features: dict[str, float]) -> float:
        """Return the chance that a file is damaged, for equal numbers of both kinds."""
        logit = self.intercept + sum(self.weights[name] * features[name] for name in self.weights)
        return 1 / (1 + math.exp(-max(-MAX_LOGIT, min(MAX_LOGIT, logit))))

    def reasons(self, features: dict[str, float]) -> list[Reason]:
        """Return each measurement with its push, the strongest first."""
        found = [
            Reason(name, FEATURES[name], features[name], self.weights[name] * features[name])
            for name in self.weights
        ]
        return sorted(found, key=lambda reason: -abs(reason.push))


@dataclass(frozen=True)
class FileVerdict:
    """Measurements of a file together with the model's answer."""

    report: ContentReport
    probability: float

    @property
    def unreadable(self) -> bool:
        """Whether the file is more likely damaged than healthy."""
        return self.probability >= UNREADABLE

    @property
    def ratio(self) -> float:
        """How many times likelier these measurements are for a damaged than a healthy file."""
        return self.probability / max(1 - self.probability, 1e-12)


def load_model(path: Path | None = None) -> DamageModel:
    """Read weights from a JSON file, or the weights that come with the package."""
    text = (path or files("ciphertell") / "model.json").read_text(encoding="utf-8")
    raw = json.loads(text)
    unknown = set(raw["weights"]) ^ set(FEATURES)
    if unknown:
        raise ValueError(f"The model does not fit this version. Different: {sorted(unknown)}")
    return DamageModel(float(raw["intercept"]), {k: float(v) for k, v in raw["weights"].items()})


@cache
def default_model() -> DamageModel:
    """Return the weights that come with the package."""
    return load_model()


def judge(report: ContentReport, model: DamageModel | None = None) -> FileVerdict:
    """Ask the model about a measured file."""
    return FileVerdict(report, (model or default_model()).probability(report.features))

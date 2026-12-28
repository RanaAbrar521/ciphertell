"""Small helpers for the Markdown reports in docs/."""

from __future__ import annotations

import math
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
SURE = 1.96


def markdown(table: pd.DataFrame) -> str:
    """Return a table as Markdown."""
    lines = [
        "| " + " | ".join(map(str, table.columns)) + " |",
        "|" + "|".join("---" for _ in table.columns) + "|",
    ]
    lines += ["| " + " | ".join(map(str, row)) + " |" for row in table.itertuples(index=False)]
    return "\n".join(lines)


def percent(share: float) -> str:
    """Return a share as a percentage with one decimal. It never rounds up to 100%."""
    if math.isnan(share):
        return "-"
    return "100%" if share == 1 else f"{min(share, 0.999):.1%}"


def interval(hits: int, total: int) -> tuple[float, float]:
    """Return the 95% Wilson interval of a share."""
    if total == 0:
        return 0.0, 1.0
    share, square = hits / total, SURE**2
    middle = (share + square / (2 * total)) / (1 + square / total)
    half = SURE * math.sqrt(share * (1 - share) / total + square / (4 * total**2))
    half /= 1 + square / total
    return max(0.0, middle - half), min(1.0, middle + half)


def write(name: str, text: str) -> None:
    """Write a report into docs/."""
    path = ROOT / "docs" / name
    path.parent.mkdir(exist_ok=True)
    path.write_text(text.strip() + "\n", encoding="utf-8")
    print(f"Wrote docs/{name}")

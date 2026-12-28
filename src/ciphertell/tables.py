"""Prepares tables for the dashboard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from ciphertell.content import MOSTLY, ContentReport
from ciphertell.events import printable
from ciphertell.lab import LabResult
from ciphertell.model import Reason
from ciphertell.randomness import BLOCK_SIZE
from ciphertell.recovery import RecoveryPlan

ACTIONS = {"created": "New", "modified": "Changed", "renamed": "Renamed", "deleted": "Deleted"}
RANDOM_LABEL = "Looks random"
NORMAL_LABEL = "Has structure"
MAX_BARS = 240
SHOWN_REASONS = 6
SMALLEST_PUSH = 0.05


def read_events(path: Path) -> list[dict[str, Any]]:
    """Read the event log. A half-written last line, from a running watcher, is left out."""
    if not path.is_file():
        return []
    events = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError as error:
            if number == len(lines):
                break
            raise ValueError(f"Line {number} of {path.name} is damaged.") from error
    return events


def events_table(events: list[dict[str, Any]]) -> pd.DataFrame:
    """Return one row for each event, with the score and the number of damaged files so far."""
    seen: set[str] = set()
    rows = []
    for event in events:
        if event["damaged"]:
            seen.add(event["old_path"] or event["path"])
        texts = [item["text"] for item in event["evidence"]]
        rows.append(
            {
                "Time (UTC)": event["time"],
                "File": printable(event["path"]),
                "Change": ACTIONS[event["action"]],
                "Damaged": event["damaged"],
                "Points": event["points"],
                "Score": event["risk"],
                "Level": event["level"],
                "Damaged files": len(seen),
                "Reason": " ".join(texts),
            }
        )
    table = pd.DataFrame(rows)
    if not table.empty:
        table["Time (UTC)"] = pd.to_datetime(table["Time (UTC)"], utc=True, format="ISO8601")
    return table


def first_alarm(table: pd.DataFrame) -> pd.Series | None:
    """Return the event that started the alarm."""
    alarms = table[table["Level"] == "alarm"] if not table.empty else table
    return None if alarms.empty else alarms.iloc[0]


def plan_table(plan: RecoveryPlan) -> pd.DataFrame:
    """Return the restore list for display."""
    return pd.DataFrame(
        {
            "Priority": [item.priority for item in plan.items],
            "File": [printable(item.path) for item in plan.items],
            "Name now": [printable(item.now_at) for item in plan.items],
            "Size (KB)": [round(item.size / 1024, 1) for item in plan.items],
            "Damaged at (UTC)": [item.damaged_at[:19].replace("T", " ") for item in plan.items],
        }
    )


def blocks_table(report: ContentReport) -> pd.DataFrame:
    """Return the entropy along a file, in at most 240 parts."""
    blocks = pd.DataFrame({"entropy": report.block_entropy, "random": report.block_random})
    step = max(1, -(-len(blocks) // MAX_BARS))
    grouped = blocks.groupby(blocks.index // step).agg({"entropy": "mean", "random": "mean"})
    size = step * BLOCK_SIZE / 1024
    return pd.DataFrame(
        {
            "From (KB)": grouped.index * size,
            "To (KB)": (grouped.index + 1) * size,
            "Entropy": grouped["entropy"].round(2),
            "Part": [
                RANDOM_LABEL if share > MOSTLY else NORMAL_LABEL for share in grouped["random"]
            ],
        }
    )


def reasons_table(reasons: list[Reason]) -> pd.DataFrame:
    """Return the strongest measurements of the model with their push."""
    useful = [reason for reason in reasons if abs(reason.push) >= SMALLEST_PUSH][:SHOWN_REASONS]
    return pd.DataFrame(
        {
            "Measurement": [reason.text for reason in useful],
            "Push": [round(reason.push, 2) for reason in useful],
            "Direction": ["damaged" if reason.push > 0 else "healthy" for reason in useful],
        }
    )


def lab_table(result: LabResult) -> pd.DataFrame:
    """Compare the files lost with both detectors."""
    names = ("ciphertell", "Entropy check only")
    lost = (result.lost_before_alarm, result.entropy_only_lost)
    return pd.DataFrame(
        {
            "Detector": names,
            "Files lost": [result.total_files if value is None else value for value in lost],
            "Result": [
                "No alarm" if value is None else f"Alarm after {value} files" for value in lost
            ],
        }
    )

"""Asks whether disk activity alone gives away ransomware that the model has never seen.

The data are real recordings of seven ransomware families and five normal programs (RanSAP).
Only the recordings are used here. No malware is needed or included.
"""

from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

RANSOMWARE = ("Cerber", "Darkside", "GandCrab4", "Ryuk", "Sodinokibi", "TeslaCrypt", "WannaCry")
NORMAL = ("AESCrypt", "Excel", "Firefox", "SDelete", "Zip")
SETTING = "dataset/original/win7-250gb-ssd"
RANSAP = Path(__file__).resolve().parents[1] / "data" / "external" / "ransap"
TRACES_PER_PROGRAM = 8
WINDOW_SECONDS = 10
HIGH_ENTROPY = 0.94
MIN_WRITES = 50
SEED = 0
FEATURES = (
    "written_mb",
    "read_mb",
    "high_entropy_share",
    "mean_entropy",
    "entropy_spread",
    "rewritten_share",
    "read_then_rewritten_share",
)


def list_traces(root: Path) -> pd.DataFrame:
    """Return the folders of the first recordings of each program."""
    rows = [
        {"program": program, "folder": folder}
        for program in (*RANSOMWARE, *NORMAL)
        for folder in sorted((root / SETTING / program).iterdir())[:TRACES_PER_PROGRAM]
    ]
    return pd.DataFrame(rows)


def _read(folder: Path, name: str, columns: list[str]) -> pd.DataFrame:
    path = folder / f"{name}.csv"
    path = path if path.is_file() else folder / f"{name}.zip"
    return pd.read_csv(path, header=None, names=columns, usecols=range(len(columns)))


def window_features(folder: Path) -> pd.DataFrame:
    """Summarise a recording in windows of ten seconds."""
    writes = _read(folder, "ata_write", ["s", "ns", "block", "size", "entropy"])
    reads = _read(folder, "ata_read", ["s", "ns", "block", "size"])
    start = min(writes["s"].min(), reads["s"].min())
    for table in (writes, reads):
        table["window"] = (table["s"] - start) // WINDOW_SECONDS
    first_read = reads.groupby("block")["window"].min()
    writes["read_before"] = writes["block"].map(first_read) <= writes["window"]
    writes["rewritten"] = writes.duplicated("block")
    writes["high"] = writes["entropy"] > HIGH_ENTROPY
    grouped = writes.groupby("window")
    table = pd.DataFrame(
        {
            "writes": grouped.size(),
            "written_mb": grouped["size"].sum() / 1e6,
            "high_entropy_share": grouped["high"].mean(),
            "mean_entropy": grouped["entropy"].mean(),
            "entropy_spread": grouped["entropy"].std().fillna(0),
            "rewritten_share": grouped["rewritten"].mean(),
            "read_then_rewritten_share": grouped["read_before"].mean(),
        }
    )
    table["read_mb"] = (reads.groupby("window")["size"].sum() / 1e6).reindex(table.index).fillna(0)
    return table[table["writes"] >= MIN_WRITES].reset_index()


def all_windows(root: Path) -> pd.DataFrame:
    """Return the windows of all recordings."""
    traces = list_traces(root)
    with ProcessPoolExecutor(4) as pool:
        tables = list(pool.map(window_features, traces["folder"]))
    for table, trace in zip(tables, traces.itertuples(), strict=True):
        table["program"] = trace.program
        table["trace"] = trace.folder.name
    windows = pd.concat(tables, ignore_index=True)
    windows["attack"] = windows["program"].isin(RANSOMWARE)
    return windows


def _model() -> HistGradientBoostingClassifier:
    return HistGradientBoostingClassifier(
        max_depth=3, max_iter=100, class_weight="balanced", random_state=SEED
    )


def _entropy_limit(train: pd.DataFrame) -> float:
    """Return the share of high-entropy writes that separates the training data best."""
    limits = np.linspace(0.05, 0.95, 19)
    attack = train[train["attack"]]["high_entropy_share"].to_numpy()
    normal = train[~train["attack"]]["high_entropy_share"].to_numpy()
    quality = [(attack > limit).mean() - (normal > limit).mean() for limit in limits]
    return float(limits[int(np.argmax(quality))])


def leave_one_program_out(windows: pd.DataFrame) -> pd.DataFrame:
    """Test every program with a model that has never seen it."""
    rows = []
    for program in (*RANSOMWARE, *NORMAL):
        train, test = windows[windows["program"] != program], windows[windows["program"] == program]
        model = _model().fit(train[list(FEATURES)], train["attack"])
        flagged = pd.Series(model.predict(test[list(FEATURES)]), index=test.index)
        simple = test["high_entropy_share"] > _entropy_limit(train)
        rows.append(
            {
                "program": program,
                "attack": program in RANSOMWARE,
                "traces": test["trace"].nunique(),
                "windows": len(test),
                "model": flagged.mean(),
                "entropy_rule": simple.mean(),
            }
        )
    return pd.DataFrame(rows)


if __name__ == "__main__":
    print(leave_one_program_out(all_windows(RANSAP)).round(2).to_string(index=False))

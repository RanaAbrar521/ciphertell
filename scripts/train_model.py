"""Trains the damage model on the development files and writes model.json and docs/model.md."""

from __future__ import annotations

import json

import numpy as np
import pandas as pd
from sklearn.base import ClassifierMixin
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold

from ciphertell.content import FEATURES
from ciphertell.damage import METHODS
from corpus import ARCHIVES, HEALTHY, measure, read_files
from report import ROOT, markdown, percent, write

NAMES = list(FEATURES)
FOLDS = 5
DIGITS = 4
SMALL_GROUP = 20
MODELS = {
    "Logistic regression": lambda: LogisticRegression(max_iter=5000),
    "Gradient boosting": lambda: HistGradientBoostingClassifier(
        max_depth=4, max_iter=150, random_state=0
    ),
}


def damaged(table: pd.DataFrame) -> pd.Series:
    """Return the label: True for every damaged copy."""
    return table["method"] != HEALTHY


def weights(table: pd.DataFrame) -> np.ndarray:
    """Give healthy and damaged files the same total weight."""
    label = damaged(table).to_numpy()
    return np.where(label, 0.5 / label.sum(), 0.5 / (~label).sum()) * len(table)


def fit(name: str, table: pd.DataFrame) -> ClassifierMixin:
    """Train one kind of model."""
    return MODELS[name]().fit(table[NAMES], damaged(table), sample_weight=weights(table))


def flag(model: ClassifierMixin, table: pd.DataFrame) -> np.ndarray:
    """Return which rows the model calls damaged."""
    return model.predict_proba(table[NAMES])[:, 1] >= 0.5


def cross_validate(name: str, table: pd.DataFrame) -> pd.Series:
    """Judge every file with a model that has not seen it, in any version."""
    found = pd.Series(data=False, index=table.index)
    for train, test in GroupKFold(FOLDS).split(table, groups=table["file"]):
        found.iloc[test] = flag(fit(name, table.iloc[train]), table.iloc[test])
    return found


def leave_out(name: str, table: pd.DataFrame, column: str, group: str) -> pd.DataFrame:
    """Judge one group with a model that was trained without it."""
    inside = table[column] == group
    test = table[inside]
    return test.assign(found=flag(fit(name, table[~inside]), test))


def compare_models(table: pd.DataFrame) -> pd.DataFrame:
    """Return false alarms and recall for each model, also for damage it has not seen."""
    found = {name: cross_validate(name, table) for name in MODELS}
    rows = []
    for method in (HEALTHY, *METHODS):
        row = {"File": "Healthy (wrongly flagged)" if method == HEALTHY else METHODS[method].title}
        for name in MODELS:
            row[name] = percent(found[name][table["method"] == method].mean())
        for name in MODELS:
            unseen = "-"
            if method != HEALTHY:
                unseen = percent(leave_out(name, table, "method", method)["found"].mean())
            row[f"{name}, damage not in training"] = unseen
        rows.append(row)
    return pd.DataFrame(rows)


def compare_types(table: pd.DataFrame) -> pd.DataFrame:
    """Return how the chosen model does on file types that were not in its training."""
    rows = []
    counts = table[table["method"] == HEALTHY]["type"].value_counts()
    for kind in counts[counts >= SMALL_GROUP].index:
        test = leave_out("Logistic regression", table, "type", kind)
        label = damaged(test)
        rows.append(
            {
                "Type left out": kind,
                "Files": counts[kind],
                "Healthy, wrongly flagged": percent(test[~label]["found"].mean()),
                "Damaged, found": percent(test[label]["found"].mean()),
            }
        )
    return pd.DataFrame(rows)


REPORT = """
# The damage model

Written by `python scripts/train_model.py`. Do not edit by hand.

The model answers one question: is this file more likely damaged or healthy? It is a logistic
regression over ten measurements. Its weights are in `src/ciphertell/model.json`, so anyone can
read them, and nothing has to be unpickled.

## Training data

{files:,} real files of {types} types from {archives} public archives (Govdocs1 and Filetypes1, see
`data/README.md`). Each file is used once healthy and {methods} times with a different kind of
damage. That gives {rows:,} examples. Healthy and damaged examples have the same total weight. The
damage consists of random bytes. No ransomware was run.

These files were also used to write the format checks. So the numbers on this page are optimistic.
The fair numbers, on files that nothing was tuned on, are in [results.md](results.md).

## Why logistic regression

Cross-validation in {folds} parts. All copies of a file are always in the same part. The last two
columns are harder: the model was trained without that kind of damage.

{models}

"All but the start" is the weakest row. Formats without a check of their own, here RPM, JBIG2 and
WMA, can only be caught when their first bytes are damaged too.

The two models are close. The logistic regression was chosen because every answer can be taken apart
exactly, and because its ten weights fit on one screen.

## File types that the model has never seen

Each row is a model that was trained without this type.

{kinds}

## Weights

A positive weight speaks for damage. The push of a measurement is its weight times its value.
Read the weights together. The measurements overlap, so one of them can correct another.

{weights}

Intercept: {intercept}
"""


def main() -> None:
    """Measure, compare, train and write."""
    table = measure(read_files(test=False))
    model = fit("Logistic regression", table)
    found = {
        name: round(float(value), DIGITS) for name, value in zip(NAMES, model.coef_[0], strict=True)
    }
    intercept = round(float(model.intercept_[0]), DIGITS)
    path = ROOT / "src" / "ciphertell" / "model.json"
    text = json.dumps({"intercept": intercept, "weights": found}, indent=2)
    path.write_text(text + "\n", encoding="utf-8")
    listed = pd.DataFrame(
        {
            "Measurement": list(FEATURES.values()),
            "Name in the code": [f"`{name}`" for name in NAMES],
            "Weight": list(found.values()),
        }
    )
    healthy = table[table["method"] == HEALTHY]
    write(
        "model.md",
        REPORT.format(
            files=len(healthy),
            types=healthy["type"].nunique(),
            archives=sum(archive.development is not None for archive in ARCHIVES.values()),
            methods=len(METHODS),
            rows=len(table),
            folds=FOLDS,
            models=markdown(compare_models(table)),
            kinds=markdown(compare_types(table)),
            weights=markdown(listed.sort_values("Weight", ascending=False)),
            intercept=intercept,
        ),
    )


if __name__ == "__main__":
    main()

"""Runs the whole evaluation on files that nothing was tuned on, and writes docs/results.md.

Takes about five minutes on four processor cores. Run scripts/download_data.py first.
"""

from __future__ import annotations

import datetime as dt
import os
import platform

import numpy as np
import pandas as pd

from ciphertell.content import MOSTLY
from ciphertell.damage import METHODS
from ciphertell.entropy_only import HIGH_ENTROPY
from corpus import HEALTHY, MEGABYTE, development_checksums, measure, read_files
from normal_work import run_all
from ransap_study import NORMAL, RANSAP, RANSOMWARE, all_windows, leave_one_program_out
from replay import (
    FOLDER_SIZE,
    LIVE_FILES,
    RUNS,
    SAVES_IN_A_ROW,
    all_attacks,
    lab_runs,
    live_race,
    quiet_periods,
)
from report import interval, markdown, percent, write

SMALL_GROUP = 10
SAVES = (0, 5, 20)
QUIET_RUNS = 20
SEEDS = (1, 2, 3)
WEAK = 0.9
SPEEDS = (10, 50, 250, None)  # None means as fast as this computer can


def load_test() -> tuple[pd.DataFrame, int]:
    """Measure the test files. Files that also exist in the development data are removed."""
    table = measure(read_files(test=True))
    known = table["sha256"].isin(development_checksums())
    kept = table[~known].reset_index(drop=True)
    kept["found"] = kept["probability"] >= MOSTLY
    kept["high_entropy"] = kept["bits"] > HIGH_ENTROPY
    return kept, int(known.sum() // (len(METHODS) + 1))


def by_method(table: pd.DataFrame) -> pd.DataFrame:
    """Return how many files each check flags, for each kind of damage."""
    rows = []
    for method in (HEALTHY, *METHODS):
        part = table[table["method"] == method]
        low, high = interval(int(part["found"].sum()), len(part))
        title = "**Healthy (wrongly flagged)**" if method == HEALTHY else METHODS[method].title
        rows.append(
            {
                "File": title,
                "ciphertell": percent(part["found"].mean()),
                "95% interval": f"{low:.1%} to {high:.1%}",
                "Format check alone": percent(part["broken"].mean()),
                f"Entropy above {HIGH_ENTROPY}": percent(part["high_entropy"].mean()),
            }
        )
    return pd.DataFrame(rows)


def by_type(table: pd.DataFrame) -> pd.DataFrame:
    """Return the same for each file type with enough files."""
    rows = []
    for kind, part in table.groupby("type"):
        healthy, damaged = part[part["method"] == HEALTHY], part[part["method"] != HEALTHY]
        if len(healthy) < SMALL_GROUP:
            continue
        rows.append(
            {
                "Type": kind,
                "Files": len(healthy),
                "Healthy, wrongly flagged": int(healthy["found"].sum()),
                "Healthy, above entropy 7.5": int(healthy["high_entropy"].sum()),
                "Damaged, found": percent(damaged["found"].mean()),
                "Damaged, above entropy 7.5": percent(damaged["high_entropy"].mean()),
            }
        )
    return pd.DataFrame(rows).sort_values("Files", ascending=False)


def weak_spots(table: pd.DataFrame) -> pd.DataFrame:
    """List combinations of type and damage that are often missed."""
    damaged = table[table["method"] != HEALTHY]
    groups = damaged.groupby(["type", "method"])["found"].agg(["size", "mean"]).reset_index()
    weak = groups[(groups["mean"] < WEAK) & (groups["size"] >= 3)].sort_values("mean")
    return pd.DataFrame(
        {
            "Type": weak["type"],
            "Damage": [METHODS[name].title for name in weak["method"]],
            "Files": weak["size"],
            "Found": [percent(value) for value in weak["mean"]],
        }
    )


def false_flags(table: pd.DataFrame) -> pd.DataFrame:
    """List the healthy files that were called damaged, with the reason."""
    wrong = table[(table["method"] == HEALTHY) & table["found"]]
    counts = wrong.groupby(["type", "detail"]).size().sort_values(ascending=False).head(12)
    return (
        counts.rename("Files")
        .reset_index()
        .rename(columns={"type": "Type", "detail": "What the check says"})
    )


def losses(results: pd.DataFrame) -> pd.DataFrame:
    """Return the files lost before the alarm in random folders of real files."""
    rows = []
    for method in METHODS:
        row: dict[str, object] = {"Damage": METHODS[method].title}
        for saves in SAVES:
            case = results[(results["method"] == method) & (results["saves"] == saves)].iloc[0]
            label = "no other work" if saves == 0 else f"{saves} normal saves per damaged file"
            row[f"ciphertell, {label}"] = f"{case['median']:.0f} (worst {case['worst']})"
        first = results[(results["method"] == method) & (results["saves"] == 0)].iloc[0]
        missed = first["simple_missed"] == RUNS
        row["Entropy check only, no other work"] = (
            "never" if missed else f"{first['simple_median']:.0f}"
        )
        rows.append(row)
    return pd.DataFrame(rows)


def lost_text(values: pd.Series) -> str:
    """Return the largest number of lost files, or "never"."""
    return "never" if values.isna().any() else f"{values.max():.0f}"


def lab_by_style(runs: pd.DataFrame) -> pd.DataFrame:
    """Return the lab results for each way to change file names."""
    part = runs[(runs["pace"] == 60) & ~runs["decoys"]]
    rows = []
    for method in METHODS:
        row: dict[str, object] = {"Damage": METHODS[method].title}
        for style, group in part[part["method"] == method].groupby("style", sort=False):
            row[f"{style}"] = lost_text(group["ours"])
        row["Entropy check only"] = lost_text(part[part["method"] == method]["simple"])
        rows.append(row)
    return pd.DataFrame(rows)


def lab_by_speed(runs: pd.DataFrame) -> pd.DataFrame:
    """Return the lab results for each speed, with and without decoys."""
    part = runs[runs["pace"] != 60]
    rows = []
    for pace, group in part.groupby("pace", sort=False):
        plain, helped = group[~group["decoys"]], group[group["decoys"]]
        rows.append(
            {
                "Files per minute": f"{pace:g}",
                "ciphertell": lost_text(plain["ours"]),
                "ciphertell with decoys": lost_text(helped["ours"]),
                "Entropy check only": lost_text(plain["simple"]),
            }
        )
    return pd.DataFrame(rows)


def races() -> pd.DataFrame:
    """Race against the clock at different speeds, three times each."""
    rows = []
    for speed in SPEEDS:
        runs = [live_race(speed) for _ in SEEDS]
        rows.append(
            {
                "Files damaged per second": f"{np.median([run['real_speed'] for run in runs]):.0f}",
                "Lost before the alarm": f"{np.median([run['lost'] for run in runs]):.0f}",
                "Seconds until the alarm": f"{np.median([run['seconds'] for run in runs]):.1f}",
            }
        )
    return pd.DataFrame(rows)


def speed_of_check(table: pd.DataFrame) -> pd.DataFrame:
    """Return how long one file takes."""
    healthy = table[table["method"] == HEALTHY]
    limits = [0, 100 * 1024, MEGABYTE, 8 * MEGABYTE]
    names = ["up to 100 KB", "100 KB to 1 MB", "1 MB to 8 MB"]
    groups = healthy.groupby(pd.cut(healthy["size"], limits, labels=names), observed=True)
    return pd.DataFrame(
        {
            "File size": names,
            "Files": groups.size().to_numpy(),
            "Typical time": [f"{value * 1000:.0f} ms" for value in groups["seconds"].median()],
            "Slowest 5% need more than": [
                f"{value * 1000:.0f} ms" for value in groups["seconds"].quantile(0.95)
            ],
        }
    )


def recordings() -> pd.DataFrame:
    """Return the RanSAP study with readable numbers."""
    found = leave_one_program_out(all_windows(RANSAP))
    return pd.DataFrame(
        {
            "Program (never seen in training)": found["program"],
            "Is ransomware": ["yes" if attack else "no" for attack in found["attack"]],
            "Windows": found["windows"],
            "Model says attack": [f"{value:.0%}" for value in found["model"]],
            "Entropy rule says attack": [f"{value:.0%}" for value in found["entropy_rule"]],
        }
    )


REPORT = """
# Results

Written by `python scripts/evaluate.py` on {today}. Do not edit by hand.
Computer: {cores} processor cores, {system}, Python {python}.

## How to read this page

- Sections 1 to 4 use **real files that nothing was tuned on**. The checks were written and the
  model was trained with other files. {duplicates} test files that also exist in the development
  data were removed before measuring.
- The damage is made with **random bytes in memory**. No ransomware was run. Good encryption and
  random bytes look the same without the key, but real ransomware can differ in other ways.
- Section 5 uses **made-up files**. It shows that the parts work together. It does not show how
  often the tool is right in a real office.
- "Entropy check only" is the usual simple rule: alarm when {rule}.

## 1. One file: damaged or healthy?

{files:,} real files of {types} types, each once healthy and {methods} times damaged.

{by_method}

Two numbers matter most. The entropy rule flags {entropy_false} of all healthy files, because
photos, PDF and Office files are compressed and look random. And it finds none of the files that
hide as Base64 or Base32 text. The gap that the survey papers describe is real.

### By file type

Types with at least {small} files. Damage of all {methods} kinds together.

{by_type}

### Healthy files that were called damaged

{false_flags}

Many of these files are really broken, cut off, or carry the wrong name. A file that is already
unreadable when the inventory is taken never counts against the folder.

### What is missed

Damage behind an untouched start stays hidden in formats without a check of their own, such as Flash
(swf), WMA, RAR or FLAC. In formats that the program does not know at all, such as dBase, a few
damaged stripes stay below the limit. Very small files give little to measure.

Combinations of type and damage where fewer than {weak} of the files were found (at least 3 files).

{weak_spots}

## 2. A whole folder: how many files are lost before the alarm?

Random folders with {folder} of the real test files, {runs} runs for each number. The typical run,
and the worst run in brackets. In the last two columns of ciphertell, people keep saving healthy
files between the damaged ones.

{losses}

## 3. A quiet folder: false alarms

{quiet_runs} random folders of real files, {quiet_saves:,} healthy saves in each.

- ciphertell: {quiet_alarms} alarms in {quiet_total:,} saves. The highest score was {quiet_top}
  of the alarm line.
- Entropy check only: a false alarm in every folder, typically after {simple_saves} saves
  (one save each second).

In these runs, mistakes are spread evenly over the files. In a real folder they can come together,
for example when one program writes many files of an unusual type.

## 4. Everyday work under the live watcher

Real programs change real files on a real disk while the watcher runs.

{normal}

The last line is an honest limit. Encrypting a folder file by file and deleting the originals looks
the same as an attack, because it does the same thing to the files. Only a person can tell the
difference.

## 5. The lab: a functional check on made-up files

Largest number of files lost in {seeds} runs with 64 dummy files, one damaged file each second.
The columns say what happens to the file names.

{styles}

Different speeds, with every file damaged completely:

{speeds}

### A race against the clock

The real watcher runs while up to {live} dummy files are damaged at real speed (median of {seeds}
runs).

{races}

The watcher waits until a file has been quiet for half a second, because a file that is still being
written looks damaged. So a very fast attack damages many more files than four before the alarm.
The number of lost files depends on the speed of the attack, not only on the detector.

For comparison: [Splunk SURGe](https://www.splunk.com/en_us/blog/security/gone-in-52-seconds-and-42-minutes-a-comparative-analysis-of-ransomware-encryption-speed.html)
measured ten ransomware families on 98,561 files. The average family needed about 43 minutes, which
is about 40 files per second. The fastest, LockBit, needed about 6 minutes, or 280 files per second.

## 6. How fast is the check?

{speed}

## 7. Is disk activity alone enough? A negative result

RanSAP holds recordings of the disk activity of real ransomware ({families} families) and normal
programs ({normals}). A gradient boosting model saw all programs but one, and then had to judge the
one it had never seen, in windows of ten seconds.

{ransap}

The model misses whole families and flags normal programs. Five normal programs are few, so this is
a hard test, and a larger data set would help. Still, it fits what the survey papers say: models of
behaviour do not carry over well to programs they have not seen. That is why ciphertell looks at
the files themselves, where the damage has to show.

## Checks against fooling ourselves

- No file is used for both development and test. {duplicates} identical copies were removed.
- This is the second round. The first round used other archives and showed that healthy AVI videos
  were always called damaged. Checks for AVI, WAV, MP3 and XZ files were added, the archives of the
  first round moved to development, and fresh ones took their place. Five small sets (XLSX, RTF, JS,
  CSS, MOV) are in both rounds. Nothing was tuned on them.
- The column "Format check alone" has no trained part at all. Most of the result comes from it, so
  the high numbers are not a trick of the model.
- Damage uses new random bytes for every file.
- The kinds of damage are the same in training and test. For damage that the model has never seen,
  see the last columns in [model.md](model.md).
"""


def main() -> None:
    """Run every part and write the report."""
    table, duplicates = load_test()
    print("Measured the test files")
    healthy = table[table["method"] == HEALTHY]
    attacks = all_attacks(table, SAVES)
    quiet = quiet_periods(table, QUIET_RUNS)
    print("Played attacks and normal work")
    normal = run_all(test=True)
    runs = lab_runs(SEEDS)
    race = races()
    print("Ran the live tests")
    write(
        "results.md",
        REPORT.format(
            today=dt.datetime.now(tz=dt.UTC).date(),
            cores=os.cpu_count(),
            system=platform.system(),
            python=platform.python_version(),
            duplicates=duplicates,
            rule=f"3 changed files within 60 seconds have an entropy above {HIGH_ENTROPY} of 8",
            files=len(healthy),
            types=healthy["type"].nunique(),
            methods=len(METHODS),
            by_method=markdown(by_method(table)),
            entropy_false=percent(healthy["high_entropy"].mean()),
            small=SMALL_GROUP,
            by_type=markdown(by_type(table)),
            false_flags=markdown(false_flags(table)),
            weak=f"{WEAK:.0%}",
            weak_spots=markdown(weak_spots(table)),
            folder=FOLDER_SIZE,
            runs=RUNS,
            losses=markdown(losses(attacks)),
            quiet_runs=QUIET_RUNS,
            quiet_saves=SAVES_IN_A_ROW,
            quiet_alarms=sum(alarm for alarm, _, _ in quiet),
            quiet_total=QUIET_RUNS * SAVES_IN_A_ROW,
            quiet_top=f"{max(top for _, top, _ in quiet):.0f}%",
            simple_saves=f"{np.median([saves for _, _, saves in quiet]):.0f}",
            normal=markdown(normal),
            seeds=len(SEEDS),
            styles=markdown(lab_by_style(runs)),
            speeds=markdown(lab_by_speed(runs)),
            live=LIVE_FILES,
            races=markdown(race),
            speed=markdown(speed_of_check(table)),
            families=len(RANSOMWARE),
            normals=len(NORMAL),
            ransap=markdown(recordings()),
        ),
    )


if __name__ == "__main__":
    main()

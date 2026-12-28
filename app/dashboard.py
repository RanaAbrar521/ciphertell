"""Streamlit dashboard. Start it with: streamlit run app/dashboard.py."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd
import streamlit as st

from charts import (
    DARK,
    LIGHT,
    Look,
    block_map,
    damage_over_time,
    files_lost,
    reasons,
    score_over_time,
)
from ciphertell.config import load_settings
from ciphertell.content import inspect_bytes
from ciphertell.damage import METHODS
from ciphertell.inventory import Inventory, Status
from ciphertell.lab import LabResult, Scenario, Style, run_scenario
from ciphertell.model import default_model, judge
from ciphertell.recovery import RecoveryPlan, make_plan
from ciphertell.tables import (
    blocks_table,
    events_table,
    first_alarm,
    lab_table,
    plan_table,
    read_events,
    reasons_table,
)
from ciphertell.workspace import WorkspaceError, find_workspace

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "sample"
SAMPLE_CHOICE = "Made-up incident"
OWN_CHOICE = "My own folder"
UNDAMAGED = "Leave it healthy"
STYLES = {
    Style.IN_PLACE: "Keep the file names",
    Style.RENAME: "Add .locked to the names",
    Style.COPY_DELETE: "Write a copy, delete the original",
}
REFRESH_SECONDS = 5


def main() -> None:
    """Draw the page."""
    st.set_page_config(page_title="ciphertell", page_icon="🔎", layout="wide")
    st.title("ciphertell")
    st.caption("Notices when ransomware starts to damage files, and lists what to restore.")
    look = DARK if st.context.theme.type == "dark" else LIGHT
    state = _choose_case()
    case, restore, check, lab = st.tabs(
        ["What happened", "What to restore", "Check a file", "Attack lab"]
    )
    if state is None:
        for tab in (case, restore):
            tab.info("Type the path of a folder that you have prepared with `ciphertell init`.")
    else:
        with case:
            _case(state, look)
        with restore:
            _restore(state)
    with check:
        _check_file(look)
    with lab:
        _lab(look)


# -- the case --------------------------------------------------------------------------------------


def _choose_case() -> Path | None:
    with st.sidebar:
        st.header("Folder")
        choice = st.radio(
            "Which folder?", [SAMPLE_CHOICE, OWN_CHOICE], label_visibility="collapsed"
        )
        if choice == SAMPLE_CHOICE:
            st.caption("An invented working day with a harmless test attack at 14:05 UTC.")
            return _sample_state()
        text = st.text_input("Path of the watched folder", key="folder")
        special = st.text_input("Path of its inventory, if you chose one", key="state")
        st.caption("Everything stays on this computer.")
        if not text:
            return None
        try:
            workspace = find_workspace(Path(text), Path(special) if special else None)
        except WorkspaceError as error:
            st.error(str(error))
            return None
        if not workspace.database.is_file():
            st.error(f"No inventory for this folder yet. Run first: ciphertell init {text}")
            return None
        return workspace.state


@st.cache_resource
def _sample_state() -> Path:
    """Copy the sample, because SQLite needs a folder that it can write to."""
    target = Path(tempfile.mkdtemp(prefix="ciphertell-sample-")) / "incident"
    shutil.copytree(SAMPLE / "incident", target)
    return target


def _read_plan(state: Path) -> tuple[RecoveryPlan, int]:
    inventory = Inventory(state / "inventory.db")
    try:
        plan = make_plan(inventory, load_settings().recovery)
        return plan, len(inventory) - len(inventory.with_status(Status.GONE))
    finally:
        inventory.close()


@st.fragment(run_every=REFRESH_SECONDS)
def _case(state: Path, look: Look) -> None:
    events = events_table(read_events(state / "events.jsonl"))
    plan, known = _read_plan(state)
    if events.empty:
        st.success(f"All is quiet. {known} files are known and nothing has changed.", icon="✅")
        return
    alarm = first_alarm(events)
    _banner(events, alarm)
    lost = 0 if alarm is None else int(alarm["Damaged files"])
    columns = st.columns(4)
    columns[0].metric("Known files", f"{known:,}")
    columns[1].metric("Damaged files", len(plan.items))
    columns[2].metric("Damaged before the alarm", lost if alarm is not None else "None")
    columns[3].metric("First damage (UTC)", plan.restore_before[11:19] if plan.items else "None")
    zoom = alarm is not None and st.toggle("Show only the time around the alarm", value=True)
    shown = _around(events, alarm) if zoom else events
    st.altair_chart(score_over_time(shown, look))
    if plan.items:
        st.altair_chart(damage_over_time(shown, look))
    st.subheader("Every change, with the reason")
    only_damage = st.toggle("Only changes that count against the folder", value=True)
    listed = events[events["Points"] > 0] if only_damage else events
    st.dataframe(
        listed[["Time (UTC)", "File", "Change", "Points", "Score", "Reason"]],
        hide_index=True,
        column_config={
            "Time (UTC)": st.column_config.DatetimeColumn(format="YYYY-MM-DD HH:mm:ss"),
            "Score": st.column_config.NumberColumn(format="%.0f%%"),
            "Reason": st.column_config.TextColumn(width="large"),
        },
    )


def _around(events: pd.DataFrame, alarm: pd.Series) -> pd.DataFrame:
    margin = pd.Timedelta(minutes=3)
    near = (events["Time (UTC)"] - alarm["Time (UTC)"]).abs() <= margin
    return events[near]


def _banner(events: pd.DataFrame, alarm: pd.Series | None) -> None:
    score = events["Score"].iloc[-1]
    if alarm is not None:
        moment = alarm["Time (UTC)"].strftime("%Y-%m-%d %H:%M:%S")
        st.error(
            f"**Alarm since {moment} UTC.** This looks like ransomware. Disconnect the affected "
            "computer from the network, and do not delete anything.",
            icon="🚨",
        )
    elif events["Level"].iloc[-1] == "warning":
        st.warning(f"**Warning.** The score is at {score:.0f}% of the alarm line.", icon="⚠️")
    else:
        st.success(f"**Calm.** The score is at {score:.0f}% of the alarm line.", icon="✅")


def _restore(state: Path) -> None:
    plan, _ = _read_plan(state)
    if not plan.items or plan.restore_before is None:
        st.success("No damaged files are known. Nothing to restore.", icon="✅")
        return
    moment = plan.restore_before[:19].replace("T", " ")
    st.info(
        f"Use a backup from **before {moment} UTC**, when the first file was damaged.", icon="🕑"
    )
    st.write(f"{len(plan.items)} files need a restore. {plan.untouched} known files are fine.")
    st.dataframe(plan_table(plan), hide_index=True)
    st.download_button(
        "Download the list with checksums (CSV)",
        plan.as_csv().encode("utf-8-sig"),
        "restore-list.csv",
        "text/csv",
    )
    st.caption(
        "After the restore, `ciphertell verify` compares every file with the checksum of its last "
        "good version."
    )


# -- one file --------------------------------------------------------------------------------------


def _check_file(look: Look) -> None:
    left, right = st.columns(2)
    upload = left.file_uploader("Check your own file", key="upload")
    names = sorted(path.name for path in (SAMPLE / "files").iterdir())
    name = left.selectbox("or use a sample file", names, disabled=upload is not None)
    data = upload.getvalue() if upload else (SAMPLE / "files" / name).read_bytes()
    label = upload.name if upload else name
    choice = right.selectbox(
        "Try a kind of damage on a copy in memory",
        [UNDAMAGED, *METHODS],
        format_func=lambda key: METHODS[key].title if key in METHODS else key,
        index=list(METHODS).index("skip-blocks") + 1,
    )
    if choice in METHODS:
        right.caption(METHODS[choice].idea)
        data = METHODS[choice].apply(data, np.random.default_rng(0))
    if not data:
        st.info("This file is empty.")
        return
    verdict = judge(inspect_bytes(label, data))
    detail = f"{verdict.report.check.detail} Entropy: {verdict.report.entropy:.2f} of 8."
    if verdict.unreadable:
        st.error(f"**{label} looks damaged or encrypted.** {detail}", icon="🚨")
    else:
        st.success(f"**{label} looks healthy.** {detail}", icon="✅")
    first, second = st.columns(2)
    first.subheader("Along the file")
    first.altair_chart(block_map(blocks_table(verdict.report), look))
    second.subheader("Why the model says so")
    table = reasons_table(default_model().reasons(verdict.report.features))
    second.altair_chart(reasons(table, look))


# -- the lab ---------------------------------------------------------------------------------------


@st.cache_data(show_spinner="Running the test on dummy files ...")
def _run_lab(method: str, style: Style, pace: float, saves: int, decoys: bool) -> LabResult:
    return run_scenario(Scenario(method, style, pace, saves, note=True, decoys=decoys))


def _lab(look: Look) -> None:
    st.write(
        "Try a harmless attack. The lab makes dummy files in a new temporary folder, replaces them "
        "with random bytes and deletes the folder again. Your own files are never touched."
    )
    first, second, third = st.columns(3)
    method = first.selectbox(
        "How are the files damaged?",
        list(METHODS),
        format_func=lambda key: METHODS[key].title,
        index=list(METHODS).index("base64"),
    )
    style = second.selectbox("What happens to the names?", list(Style), format_func=STYLES.get)
    pace = third.select_slider("Files per minute", [0.2, 1, 10, 60, 600], value=60)
    saves = first.slider("Normal saves between two damaged files", 0, 10, 0)
    decoys = second.toggle("Use decoy files", value=False)
    result = _run_lab(method, style, pace, saves, decoys)
    st.caption(METHODS[method].idea)
    st.altair_chart(files_lost(lab_table(result), result.total_files, look))
    if result.entropy_only_false_alarm:
        st.warning(
            "The entropy check also raises an alarm on the normal saves alone, because healthy "
            "pictures and Office files have a high entropy too.",
            icon="⚠️",
        )
    st.caption(
        "This is a functional check on made-up files. The measured results are in docs/results.md."
    )


main()

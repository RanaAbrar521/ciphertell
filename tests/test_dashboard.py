"""The tables, the sample data and the dashboard."""

from __future__ import annotations

import json
import random
import shutil
from collections.abc import Callable
from pathlib import Path

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

import make_sample
from ciphertell.cli import main
from ciphertell.content import inspect_bytes
from ciphertell.dummies import paragraphs
from ciphertell.inventory import Inventory, Status
from ciphertell.tables import blocks_table, events_table, first_alarm, read_events
from conftest import ROOT

Make = Callable[..., bytes]
APP = ROOT / "app" / "dashboard.py"
SAMPLE = ROOT / "data" / "sample"
TIMEOUT = 60


# -- tables ----------------------------------------------------------------------------------------


def test_half_written_last_line_is_left_out(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    assert read_events(path) == []
    path.write_text('{"a": 1}\n{"a": 2')
    assert read_events(path) == [{"a": 1}]
    path.write_text('{"a": 1\n{"a": 2}\n')
    with pytest.raises(ValueError, match=r"Line 1 of events\.jsonl"):
        read_events(path)


def test_no_events_and_no_alarm() -> None:
    empty = events_table([])
    assert empty.empty
    assert first_alarm(empty) is None


def test_blocks_of_a_large_file_are_joined() -> None:
    text = "\n".join(paragraphs(random.Random(1), 9000)).encode()
    table = blocks_table(inspect_bytes("a.txt", text))
    assert len(table) <= 240
    assert set(table["Part"]) == {"Has structure"}


# -- sample ----------------------------------------------------------------------------------------


def test_sample_can_be_made_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(make_sample, "INCIDENT", tmp_path / "incident")
    make_sample.make_incident()
    for name in ("time", "path", "level", "damaged"):
        made, kept = (
            [event[name] for event in read_events(root / "incident" / "events.jsonl")]
            for root in (tmp_path, SAMPLE)
        )
        assert made == kept


def test_sample_inventory_holds_no_real_paths() -> None:
    text = (SAMPLE / "incident" / "events.jsonl").read_text(encoding="utf-8")
    assert "/home/" not in text
    assert "ciphertell-lab-" not in text
    assert all(json.loads(line)["time"].startswith("2026-12-21") for line in text.splitlines())


# -- dashboard -------------------------------------------------------------------------------------


@pytest.fixture
def app() -> AppTest:
    return AppTest.from_file(str(APP), default_timeout=TIMEOUT).run()


def metrics(app: AppTest) -> dict[str, str]:
    return {item.label: item.value for item in app.metric}


def test_sample_case(app: AppTest, tmp_path: Path) -> None:
    assert not app.exception
    copy = tmp_path / "incident"
    shutil.copytree(SAMPLE / "incident", copy)
    inventory = Inventory(copy / "inventory.db")
    damaged = len(inventory.with_status(Status.DAMAGED))
    inventory.close()
    assert metrics(app)["Damaged files"] == str(damaged) == "34"
    assert "Alarm since" in app.error[0].value
    assert len(app.dataframe[1].value) == damaged


def test_every_kind_of_damage_can_be_tried(app: AppTest) -> None:
    box = next(item for item in app.selectbox if item.label.startswith("Try a kind"))
    box.select("base64").run()
    assert not app.exception
    assert "looks damaged" in app.error[1].value
    box = next(item for item in app.selectbox if item.label.startswith("Try a kind"))
    box.select("Leave it healthy").run()
    assert any("looks healthy" in item.value for item in app.success)


def test_lab_warns_about_the_entropy_check(app: AppTest) -> None:
    app.slider[0].set_value(5).run()
    assert not app.exception
    assert any("entropy check also raises an alarm" in item.value for item in app.warning)


def test_own_folder(app: AppTest, folder: Path, damage: Make) -> None:
    app.radio[0].set_value("My own folder").run()
    assert any("Type the path" in item.value for item in app.info)
    app.text_input(key="folder").set_value(str(folder)).run()
    assert any("No inventory" in item.value for item in app.error)
    app.text_input(key="folder").set_value(str(folder / "missing")).run()
    assert any("There is no folder" in item.value for item in app.error)

    main(["init", str(folder)])
    app.text_input(key="folder").set_value(str(folder)).run()
    assert not app.exception
    assert any("All is quiet" in item.value for item in app.success)

    path = folder / "finance/file-01.xlsx"
    path.write_bytes(damage(path.read_bytes()))
    main(["check", str(folder)])
    app.run()
    assert not app.exception
    assert metrics(app)["Damaged files"] == "1"
    assert any("Calm" in item.value for item in app.success)


def test_score_table_counts_each_file_once() -> None:
    table = events_table(read_events(SAMPLE / "incident" / "events.jsonl"))
    alarm = first_alarm(table)
    assert isinstance(alarm, pd.Series)
    assert table["Damaged files"].is_monotonic_increasing
    assert table["Damaged files"].iloc[-1] == 34
    assert alarm["Damaged files"] < 6

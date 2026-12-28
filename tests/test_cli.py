"""The commands, from the first inventory to the finished restore."""

from __future__ import annotations

import csv
import json
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from ciphertell import __version__
from ciphertell.cli import main
from ciphertell.workspace import find_workspace

Make = Callable[..., bytes]


def attack(folder: Path, damage: Make, count: int = 6) -> list[Path]:
    """Damage dummy files of the test folder and rename them."""
    paths = sorted(path for path in folder.rglob("*.*") if "decoy" not in path.name)[:count]
    for path in paths:
        path.write_bytes(damage(path.read_bytes()))
        path.rename(f"{path}.locked")
    return paths


def test_the_whole_story(
    folder: Path, tmp_path: Path, damage: Make, capsys: pytest.CaptureFixture[str]
) -> None:
    backup = tmp_path / "backup"
    shutil.copytree(folder, backup)
    assert main(["init", str(folder)]) == 0
    assert "Recorded 24 new files" in capsys.readouterr().out
    assert main(["check", str(folder)]) == 0
    assert main(["recover", str(folder)]) == 0
    assert "Nothing to restore" in capsys.readouterr().out

    paths = attack(folder, damage)
    assert main(["check", str(folder)]) == 1
    output = capsys.readouterr().out
    assert "ALARM: this looks like ransomware" in output
    assert "6 of them damage" in output

    listed = tmp_path / "list.csv"
    assert main(["recover", str(folder), "--out", str(listed)]) == 1
    assert "6 files need a restore" in capsys.readouterr().out
    rows = list(csv.DictReader(listed.read_text(encoding="utf-8-sig").splitlines()))
    assert {row["path"] for row in rows} == {path.relative_to(folder).as_posix() for path in paths}

    assert main(["verify", str(folder), str(backup)]) == 0
    assert "6 of 6 files match" in capsys.readouterr().out
    (backup / rows[0]["path"]).unlink()
    assert main(["verify", str(folder), str(backup)]) == 1
    assert "missing" in capsys.readouterr().out

    assert main(["reset", str(folder)]) == 0
    assert main(["check", str(folder)]) == 0
    alerts = find_workspace(folder).alert_log.read_text(encoding="utf-8").splitlines()
    assert json.loads(alerts[-1])["level"] == "alarm"


def test_long_restore_lists_are_cut(
    folder: Path, damage: Make, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["init", str(folder)])
    attack(folder, damage, count=22)
    for path in sorted(folder.rglob("*.*"))[-1:]:
        path.unlink()
    main(["check", str(folder)])
    capsys.readouterr()
    main(["recover", str(folder)])
    output = capsys.readouterr().out
    assert "... and" in output


def test_decoys(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["init", str(folder), "--decoys"]) == 0
    assert "Placed 6 decoy files" in capsys.readouterr().out
    assert main(["decoys", str(folder), "place"]) == 0
    assert "Left alone" in capsys.readouterr().out
    assert main(["decoys", str(folder), "remove"]) == 0
    assert "Removed 6 decoy files" in capsys.readouterr().out
    assert len(list(folder.rglob("*.*"))) == 24


def test_inspect(folder: Path, damage: Make, capsys: pytest.CaptureFixture[str]) -> None:
    good, bad = folder / "photos/file-00.docx", folder / "finance/file-01.xlsx"
    assert main(["inspect", str(good)]) == 0
    assert "looks healthy" in capsys.readouterr().out
    bad.write_bytes(damage(bad.read_bytes()))
    assert main(["inspect", str(good), str(bad)]) == 1
    assert "looks damaged or encrypted" in capsys.readouterr().out


def test_lab(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["lab", "--method", "base64", "--no-decoys"]) == 0
    output = capsys.readouterr().out
    assert "ciphertell: alarm after" in output
    assert "entropy check only: no alarm, all 120 files lost" in output


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["check", "missing-folder"], "There is no folder"),
        (["check", "."], "Run first: ciphertell init"),
        (["inspect", "missing-file"], "missing-file"),
        (["init", ".", "--state", "./state"], "outside of the watched folder"),
        (["init", ".", "--config", "none.yaml"], "no settings file"),
    ],
)
def test_wrong_calls_are_explained(
    arguments: list[str],
    message: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(arguments) == 2
    assert message in capsys.readouterr().err


def test_unsafe_webhook_is_refused(
    folder: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CIPHERTELL_WEBHOOK_URL", "http://example.org/hook")
    assert main(["init", str(folder)]) == 2
    assert "https://" in capsys.readouterr().err


def test_pace_must_be_positive(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["lab", "--files-per-minute", "0"])
    assert "must be above 0" in capsys.readouterr().err


def test_watch_stops_with_ctrl_c(
    folder: Path, damage: Make, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["init", str(folder)])
    attack(folder, damage)  # While nobody was watching. The start of "watch" must notice it.

    def interrupt(*_: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("ciphertell.cli.Watcher.run", interrupt)
    monkeypatch.setattr("ciphertell.cli.signal.signal", lambda *_: None)
    assert main(["watch", str(folder)]) == 1
    output = capsys.readouterr().out
    assert "Watching 24 files" in output
    assert "ALARM" in output
    assert "Stopped." in output


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no SIGTERM for programs")
def test_watch_as_a_real_program(folder: Path, damage: Make) -> None:
    main(["init", str(folder)])
    command = [sys.executable, "-m", "ciphertell", "watch", str(folder)]
    lines: list[str] = []
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as program:
        assert program.stdout is not None
        output = program.stdout
        reader = threading.Thread(target=lambda: lines.extend(output))
        reader.start()
        try:
            end = time.monotonic() + 20
            while not lines and time.monotonic() < end:
                time.sleep(0.05)
            time.sleep(0.5)
            attack(folder, damage)
            while not any("ALARM" in line for line in lines) and time.monotonic() < end:
                time.sleep(0.05)
        finally:
            program.terminate()
            code = program.wait(timeout=10)
            reader.join(timeout=10)
    assert any("ALARM" in line for line in lines)
    assert code == 1


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        main(["--version"])
    assert stop.value.code == 0
    assert __version__ in capsys.readouterr().out

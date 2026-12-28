"""The monitor, the live watcher and the alerts."""

from __future__ import annotations

import http.server
import json
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from ciphertell.alerts import Alert, log_sink, webhook_address, webhook_sink
from ciphertell.config import Settings
from ciphertell.events import Action, FileEvent, Level, Verdict, printable
from ciphertell.inventory import Inventory, Status
from ciphertell.monitor import Monitor
from ciphertell.recovery import make_plan
from ciphertell.watcher import Settler, Watcher

Make = Callable[..., bytes]
ALERT = Alert(Level.ALARM, "2026-01-01T00:00:00+00:00", 100, 4, None, ("a reason",))


def test_first_inventory(
    folder: Path, settings: Settings, inventory: Inventory, damage: Make
) -> None:
    (folder / "~$open.docx").write_bytes(b"lock file")
    (folder / "vault.pdf").write_bytes(damage(bytes(4000)))
    monitor = Monitor(folder, inventory, settings)
    assert monitor.take_inventory() == 25
    assert monitor.take_inventory() == 0
    assert len(monitor.inventory.with_status(Status.GOOD)) == 24
    assert [record.path for record in monitor.inventory.with_status(Status.UNREADABLE)] == [
        "vault.pdf"
    ]


def test_links_are_not_followed(
    folder: Path, settings: Settings, inventory: Inventory, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("not part of the folder")
    try:
        (folder / "link.txt").symlink_to(outside)
    except OSError:
        pytest.skip("This computer does not allow links.")
    monitor = Monitor(folder, inventory, settings)
    monitor.take_inventory()
    assert monitor.inventory.get("link.txt") is None
    assert monitor.look("link.txt") is None


def test_ignored_files(monitor: Monitor) -> None:
    path = monitor.folder / "Thumbs.db"
    path.write_bytes(b"x")
    assert monitor.process(FileEvent(1, Action.CREATED, "Thumbs.db")) is None
    old = "photos/file-00.docx"
    (monitor.folder / old).rename(monitor.folder / "~$file.docx")
    verdict = monitor.process(FileEvent(2, Action.RENAMED, "~$file.docx", old))
    assert verdict is not None
    assert verdict.event.action is Action.DELETED


def test_locked_files_are_tried_again(monitor: Monitor, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def locked(path: Path) -> None:
        calls.append(path)
        raise PermissionError

    monkeypatch.setattr("ciphertell.monitor.inspect_file", locked)
    monkeypatch.setattr("ciphertell.monitor.READ_PAUSE_SECONDS", 0)
    assert monitor.process(FileEvent(1, Action.MODIFIED, "photos/file-00.docx")) is None
    assert len(calls) == 4
    record = monitor.inventory.get("photos/file-00.docx")
    assert record is not None
    assert record.status is Status.GOOD


def test_one_strange_file_does_not_stop_the_watcher(
    monitor: Monitor, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(event: FileEvent) -> None:
        raise OSError(5, "Input/output error", event.path)

    watcher = Watcher(monitor, lambda _: None)
    monkeypatch.setattr(monitor, "process", broken)
    monkeypatch.setattr("ciphertell.watcher.time.monotonic", lambda: 100.0)
    watcher._settler.touch("a\x1b[2J.txt", 0.0)
    assert watcher.step() == 1
    assert "Could not check a\ufffd[2J.txt: Input/output error" in caplog.text


def test_names_are_safe_to_show() -> None:
    assert printable("Übersicht 你好 😀.txt") == "Übersicht 你好 😀.txt"
    assert printable("a\x1b[2J\n\u202etxt.exe\udcff") == "a\ufffd[2J\ufffd\ufffdtxt.exe\ufffd"


def test_names_with_broken_bytes(monitor: Monitor, make: Make, damage: Make) -> None:
    try:
        path = monitor.folder / os.fsdecode(b"odd-\xff\xfe.txt")
        path.write_bytes(make("txt"))
    except (OSError, UnicodeError):
        pytest.skip("This computer allows only names that are valid text.")
    assert [verdict.event.path for verdict in monitor.check_folder()] == [path.name]
    path.write_bytes(damage(make("txt")))
    os.utime(path, (5, 5))
    assert [verdict.damaged for verdict in monitor.check_folder()] == [True]
    plan = make_plan(monitor.inventory, monitor.settings.recovery)
    assert [item.path for item in plan.items] == [path.name]
    assert b"odd-" in plan.as_csv().encode()
    path.unlink()
    assert monitor.check_folder()[0].event.action is Action.DELETED


def test_check_folder_finds_every_difference(monitor: Monitor, make: Make, damage: Make) -> None:
    folder = monitor.folder
    assert monitor.check_folder() == []
    (folder / "photos/file-00.docx").unlink()
    (folder / "photos/new.txt").write_bytes(make("txt"))
    damaged = folder / "finance/file-01.xlsx"
    damaged.write_bytes(damage(damaged.read_bytes()))
    os.utime(damaged, (5, 5))
    verdicts = {verdict.event.path: verdict for verdict in monitor.check_folder()}
    assert set(verdicts) == {"photos/file-00.docx", "photos/new.txt", "finance/file-01.xlsx"}
    assert verdicts["photos/file-00.docx"].event.action is Action.DELETED
    assert verdicts["photos/new.txt"].event.action is Action.CREATED
    assert verdicts["finance/file-01.xlsx"].damaged
    assert monitor.check_folder() == []  # each change is reported once


def test_check_folder_after_renamed_damage(monitor: Monitor, damage: Make) -> None:
    folder = monitor.folder
    for record in list(monitor.inventory)[:6]:
        path = folder / record.path
        data = damage(path.read_bytes())
        path.unlink()
        Path(f"{path}.locked").write_bytes(data)
    monitor.check_folder()
    assert monitor.detector.level is Level.ALARM
    assert len(monitor.inventory.with_status(Status.DAMAGED)) == 6
    assert monitor.check_folder() == []


def test_alerts_come_once_and_then_as_reminders(
    folder: Path, settings: Settings, inventory: Inventory, damage: Make, tmp_path: Path
) -> None:
    alerts: list[Alert] = []
    log = tmp_path / "events.jsonl"
    monitor = Monitor(folder, inventory, settings, event_log=log, sinks=[alerts.append])
    monitor.take_inventory()
    names = [record.path for record in monitor.inventory][:12]
    for moment, name in enumerate(names):
        path = folder / name
        path.write_bytes(damage(path.read_bytes()))
        monitor.process(FileEvent(moment, Action.MODIFIED, name))
    assert [(alert.level, alert.damaged_files) for alert in alerts] == [
        (Level.WARNING, 2),
        (Level.ALARM, 4),
        (Level.ALARM, 10),
    ]
    assert "Disconnect" in alerts[1].headline
    assert "of the way" in alerts[0].headline
    lines = log.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["path"] for line in lines] == names


# -- alerts ----------------------------------------------------------------------------------------


def test_log_sink(tmp_path: Path) -> None:
    sink = log_sink(tmp_path / "alerts.jsonl")
    sink(ALERT)
    sink(ALERT)
    lines = (tmp_path / "alerts.jsonl").read_text().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["text"].endswith("- a reason")


@pytest.mark.parametrize("url", ["http://example.org/hook", "ftp://example.org", "file:///etc", ""])
def test_webhook_needs_a_safe_address(url: str) -> None:
    with pytest.raises(ValueError, match="https"):
        webhook_sink(url)


def test_webhook_address_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    assert webhook_address("https://a.example") == "https://a.example"
    monkeypatch.setenv("CIPHERTELL_WEBHOOK_URL", "https://b.example")
    assert webhook_address("https://a.example") == "https://b.example"


def test_webhook_sends_json() -> None:
    received: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            received.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_: object) -> None:
            """Stay quiet."""

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.handle_request)
        thread.start()
        webhook_sink(f"http://127.0.0.1:{server.server_port}/hook")(ALERT)
        thread.join(timeout=10)
    assert json.loads(received[0])["damaged_files"] == 4


def test_webhook_failure_does_not_stop_the_program(caplog: pytest.LogCaptureFixture) -> None:
    webhook_sink("http://127.0.0.1:9/hook")(ALERT)
    assert "could not be sent" in caplog.text


# -- live ------------------------------------------------------------------------------------------


def test_settler_waits_until_a_file_is_quiet(settings: Settings) -> None:
    settler = Settler(settings.watch)
    settler.touch("a", 0.0)
    settler.touch("a", 0.4)
    assert settler.ready(0.6) == []
    assert settler.ready(1.0) == [("a", None)]
    assert settler.ready(2.0) == []


def test_settler_does_not_wait_for_ever(settings: Settings) -> None:
    settler = Settler(settings.watch)
    for step in range(40):
        settler.touch("busy.log", step * 0.1)
    assert settler.ready(3.95) == [("busy.log", None)]


def test_settler_follows_renames(settings: Settings) -> None:
    settler = Settler(settings.watch)
    settler.touch("a", 0.0)
    settler.rename("a", "b", 0.1)
    settler.rename("b", "c", 0.2)
    assert settler.ready(1.0) == [("c", "a")]


def wait_for(condition: Callable[[], bool], seconds: float = 15) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(0.05)
    return False


def test_live_watcher(monitor: Monitor, damage: Make, make: Make) -> None:
    verdicts: list[Verdict] = []
    folder = monitor.folder
    names = [record.path for record in monitor.inventory]
    stop = threading.Event()
    with Watcher(monitor, verdicts.append) as watcher:
        thread = threading.Thread(target=watcher.run, args=(stop,))
        thread.start()
        try:
            (folder / "photos/new.txt").write_bytes(make("txt"))
            (folder / names[-1]).unlink()
            assert wait_for(lambda: len(verdicts) >= 2)
            assert monitor.detector.level is Level.CALM
            for name in names[:6]:
                path = folder / name
                path.write_bytes(damage(path.read_bytes()))
                path.rename(f"{path}.locked")
            assert wait_for(lambda: monitor.detector.level is Level.ALARM)
            assert wait_for(lambda: len(monitor.inventory.with_status(Status.DAMAGED)) == 6)
        finally:
            stop.set()
            thread.join()
    actions = {verdict.event.path: verdict.event.action for verdict in verdicts}
    assert actions[names[-1]] is Action.DELETED
    assert actions[f"{names[0]}.locked"] is Action.RENAMED

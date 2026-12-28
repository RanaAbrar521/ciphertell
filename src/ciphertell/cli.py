"""The ``ciphertell`` command."""

from __future__ import annotations

import argparse
import io
import logging
import signal
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from ciphertell import __version__
from ciphertell.alerts import Alert, Sink, log_sink, webhook_address, webhook_sink
from ciphertell.config import ConfigError, Settings, load_settings
from ciphertell.content import inspect_file
from ciphertell.damage import METHODS
from ciphertell.decoys import place_decoys, remove_decoys
from ciphertell.events import Level, Verdict, printable
from ciphertell.lab import LabResult, Scenario, Style, run_scenario
from ciphertell.model import judge
from ciphertell.monitor import Monitor
from ciphertell.recovery import RecoveryPlan, RestoreState, check_restored, make_plan
from ciphertell.watcher import Watcher
from ciphertell.workspace import Workspace, WorkspaceError, find_workspace

EXIT_OK = 0
EXIT_ALARM = 1
EXIT_USAGE = 2
SHOWN_ITEMS = 20


def main(arguments: list[str] | None = None) -> int:
    """Run the command. Returns 0 when all is well, 1 for an alarm, 2 for a wrong call."""
    options = _parser().parse_args(arguments)
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):  # a Windows file may not know every letter
            stream.reconfigure(errors="backslashreplace")
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    try:
        return int(options.run(options))
    except (ConfigError, WorkspaceError) as error:
        print(f"Error: {error}", file=sys.stderr)
    except OSError as error:
        print(f"Error: {error.strerror or error}: {error.filename or ''}", file=sys.stderr)
    return EXIT_USAGE


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ciphertell", description=__doc__)
    parser.add_argument("--version", action="version", version=f"ciphertell {__version__}")
    commands = parser.add_subparsers(required=True, metavar="command")

    def add(
        name: str, run: Callable[[argparse.Namespace], int], text: str
    ) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text, description=text)
        command.set_defaults(run=run)
        return command

    def add_folder(
        name: str, run: Callable[[argparse.Namespace], int], text: str
    ) -> argparse.ArgumentParser:
        command = add(name, run, text)
        command.add_argument("folder", type=Path, help="the folder to protect")
        command.add_argument("--state", type=Path, help="where to keep the inventory")
        command.add_argument("--config", type=Path, help="your own settings file")
        return command

    init = add_folder("init", _init, "Record all files of a folder while they are healthy.")
    init.add_argument("--decoys", action="store_true", help="also place decoy files")
    add_folder("watch", _watch, "Watch a folder live until you press Ctrl+C.")
    add_folder("check", _check, "Compare a folder with its inventory once, without a live watcher.")
    recover = add_folder(
        "recover", _recover, "List the damaged files and the time to restore from."
    )
    recover.add_argument("--out", type=Path, help="write the list to a CSV file")
    verify = add_folder("verify", _verify, "Check restored files against their old checksums.")
    verify.add_argument("restored", type=Path, help="the folder with the restored files")
    decoys = add_folder("decoys", _decoys, "Place or remove decoy files.")
    decoys.add_argument("action", choices=["place", "remove"])
    add_folder("reset", _reset, "Set the score back to zero after you have looked at a case.")

    inspect = add("inspect", _inspect, "Check single files and explain the answer.")
    inspect.add_argument("files", type=Path, nargs="+")
    lab = add("lab", _lab, "Try a harmless attack on dummy files in a temporary folder.")
    lab.add_argument("--method", choices=sorted(METHODS), default="full")
    lab.add_argument("--style", choices=[style.value for style in Style], default="in-place")
    lab.add_argument("--files-per-minute", type=_positive, default=60)
    lab.add_argument("--no-decoys", action="store_true")
    return parser


def _positive(text: str) -> float:
    value = float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be above 0")
    return value


# -- commands for a folder ---------------------------------------------------------------------


@contextmanager
def _open(
    options: argparse.Namespace, *, create: bool = False
) -> Iterator[tuple[Workspace, Monitor]]:
    settings = load_settings(options.config)
    workspace = find_workspace(options.folder, options.state)
    sinks = _sinks(workspace, settings)
    inventory = workspace.open_inventory(create=create)
    try:
        yield (
            workspace,
            Monitor(
                workspace.folder, inventory, settings, event_log=workspace.event_log, sinks=sinks
            ),
        )
    finally:
        inventory.close()


def _sinks(workspace: Workspace, settings: Settings) -> list[Sink]:
    sinks: list[Sink] = [_print_alert, log_sink(workspace.alert_log)]
    address = webhook_address(settings.alerts.webhook_url)
    if address:
        try:
            sinks.append(webhook_sink(address))
        except ValueError as error:
            raise ConfigError(str(error)) from error
    return sinks


def _print_alert(alert: Alert) -> None:
    mark = "!!!" if alert.level is Level.ALARM else " ! "
    print(f"\n{mark} {alert.headline}")
    if alert.first_damage:
        print(f"    First damage: {alert.first_damage}")
    for reason in alert.reasons:
        print(f"    - {reason}")
    print(flush=True)


def _print_verdict(verdict: Verdict) -> None:
    mark = "DAMAGED" if verdict.damaged else "ok"
    name = printable(verdict.event.path)
    print(f"{verdict.risk:5.0f}%  {mark:8}{verdict.event.action.value:9} {name}", flush=True)


def _init(options: argparse.Namespace) -> int:
    with _open(options, create=True) as (workspace, monitor):
        decoys = place_decoys(workspace.folder, monitor.inventory).placed if options.decoys else ()
        added = monitor.take_inventory()
        print(f"Recorded {added} new files, {len(monitor.inventory)} in total.")
        if decoys:
            print(f"Placed {len(decoys)} decoy files.")
        print(f"The inventory is in {workspace.state}")
        return EXIT_OK


def _watch(options: argparse.Namespace) -> int:
    with _open(options) as (_, monitor):
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        print(f"Watching {len(monitor.inventory)} files. Press Ctrl+C to stop.", flush=True)
        try:
            with Watcher(monitor, _print_verdict) as watcher:
                monitor.check_folder()
                watcher.run(stop)
        except KeyboardInterrupt:
            print("Stopped.")
        return EXIT_ALARM if monitor.detector.level is Level.ALARM else EXIT_OK


def _check(options: argparse.Namespace) -> int:
    with _open(options) as (_, monitor):
        verdicts = monitor.check_folder()
        damaged = sum(verdict.damaged for verdict in verdicts)
        level = monitor.detector.level
        print(f"{len(verdicts)} changes since the last check, {damaged} of them damage.")
        print(f"Score: {monitor.detector.risk:.0f}% of the alarm line ({level.value}).")
        return EXIT_ALARM if level is Level.ALARM else EXIT_OK


def _reset(options: argparse.Namespace) -> int:
    with _open(options) as (_, monitor):
        monitor.detector.reset()
        print("The score is back to zero. The list of damaged files is kept.")
        return EXIT_OK


def _plan(options: argparse.Namespace) -> RecoveryPlan:
    with _open(options) as (_, monitor):
        return make_plan(monitor.inventory, monitor.settings.recovery)


def _recover(options: argparse.Namespace) -> int:
    plan = _plan(options)
    if not plan.items:
        print("No damaged files are known. Nothing to restore.")
        return EXIT_OK
    print(f"{len(plan.items)} files need a restore. {plan.untouched} known files are fine.")
    print(f"Use a backup from before {plan.restore_before}")
    for item in plan.items[:SHOWN_ITEMS]:
        print(f"  {item.priority:7} {printable(item.path)}")
    if len(plan.items) > SHOWN_ITEMS:
        print(f"  ... and {len(plan.items) - SHOWN_ITEMS} more. Use --out to get all of them.")
    if plan.deleted:
        print(f"{len(plan.deleted)} other files were deleted. That can be normal work.")
    if options.out:
        options.out.write_text(plan.as_csv(), encoding="utf-8-sig")
        print(f"The full list is in {options.out}")
    return EXIT_ALARM


def _verify(options: argparse.Namespace) -> int:
    plan = _plan(options)
    states = check_restored(options.restored, plan.items)
    for path, state in states.items():
        if state is not RestoreState.RIGHT:
            print(f"  {state.value:10} {printable(path)}")
    right = sum(state is RestoreState.RIGHT for state in states.values())
    print(f"{right} of {len(states)} files match their last good version.")
    return EXIT_OK if right == len(states) else EXIT_ALARM


def _decoys(options: argparse.Namespace) -> int:
    with _open(options) as (workspace, monitor):
        if options.action == "place":
            result = place_decoys(workspace.folder, monitor.inventory)
            print(f"Placed {len(result.placed)} decoy files.")
        else:
            result = remove_decoys(workspace.folder, monitor.inventory)
            print(f"Removed {len(result.removed)} decoy files.")
        for path in result.kept:
            print(f"  Left alone, because it already existed or was changed: {printable(path)}")
        return EXIT_OK


# -- commands without a folder -------------------------------------------------------------------


def _inspect(options: argparse.Namespace) -> int:
    found = False
    for path in options.files:
        verdict = judge(inspect_file(path))
        found = found or verdict.unreadable
        answer = "looks damaged or encrypted" if verdict.unreadable else "looks healthy"
        print(f"{printable(str(path))}: {answer} ({verdict.probability:.1%})")
        print(f"  {verdict.report.check.detail} Entropy {verdict.report.entropy:.2f} of 8.")
    return EXIT_ALARM if found else EXIT_OK


def _lab(options: argparse.Namespace) -> int:
    scenario = Scenario(
        method=options.method,
        style=Style(options.style),
        files_per_minute=options.files_per_minute,
        decoys=not options.no_decoys,
        note=True,
    )
    result = run_scenario(scenario)
    print(f"Attack: {METHODS[scenario.method].title}. {METHODS[scenario.method].idea}")
    print(_lab_line("ciphertell", result.lost_before_alarm, result))
    print(_lab_line("entropy check only", result.entropy_only_lost, result))
    return EXIT_OK


def _lab_line(name: str, lost: int | None, result: LabResult) -> str:
    if lost is None:
        return f"  {name}: no alarm, all {result.total_files} files lost"
    return f"  {name}: alarm after {lost} of {result.total_files} files"

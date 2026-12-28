"""The lab must be useful, and it must be safe."""

from __future__ import annotations

import ast
import inspect
import tempfile
from pathlib import Path

import pytest

from ciphertell import damage, lab
from ciphertell.lab import Sandbox, Scenario, Style, fill, run_scenario, sandbox
from conftest import ROOT

SOURCE = ROOT / "src" / "ciphertell"


def imports(module: object) -> set[str]:
    """Return the names of everything that a module imports."""
    tree = ast.parse(inspect.getsource(module))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name.partition(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add((node.module or "").partition(".")[0])
    return names


# -- safety ----------------------------------------------------------------------------------------


def test_the_lab_has_no_network_and_no_encryption() -> None:
    allowed = {
        "__future__", "base64", "ciphertell", "collections", "contextlib", "dataclasses", "enum",
        "numpy", "pathlib", "random", "shutil", "tempfile",
    }  # fmt: skip
    assert imports(lab) | imports(damage) <= allowed
    for path in SOURCE.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "cryptography" not in text
        assert "Crypto" not in text


def test_the_lab_cannot_be_pointed_at_a_folder() -> None:
    names = {
        name for item in (Scenario, run_scenario) for name in inspect.signature(item).parameters
    }
    assert not names & {"folder", "path", "root", "target", "directory"}
    assert not inspect.signature(sandbox).parameters


def test_sandbox_refuses_files_it_did_not_create() -> None:
    with sandbox() as box:
        (box.root / "guest.txt").write_text("somebody else's file")
        for action in (
            lambda: box.write("guest.txt", b"x"),
            lambda: box.read("guest.txt"),
            lambda: box.delete("guest.txt"),
            lambda: box.rename("guest.txt", "b.txt"),
        ):
            with pytest.raises(PermissionError, match="did not create"):
                action()
        assert (box.root / "guest.txt").read_text() == "somebody else's file"


@pytest.mark.parametrize("name", ["../outside.txt", "/outside.txt", "a/../../outside.txt"])
def test_sandbox_refuses_to_leave_its_folder(name: str) -> None:
    with sandbox() as box:
        with pytest.raises(PermissionError, match="outside"):
            box.write(name, b"x")
        box.write("own.txt", b"x")
        with pytest.raises(PermissionError, match="outside"):
            box.rename("own.txt", name)
    assert not (Path(tempfile.gettempdir()) / "outside.txt").exists()


def test_sandbox_is_deleted_at_the_end() -> None:
    with sandbox() as box:
        fill(box, 8, seed=1)
        root = box.root
        assert root.is_relative_to(Path(tempfile.gettempdir()).resolve())
    assert not root.exists()


def test_sandbox_is_deleted_after_an_error() -> None:
    roots: list[Path] = []

    def fail(box: Sandbox) -> None:
        roots.append(box.root)
        raise RuntimeError

    with pytest.raises(RuntimeError), sandbox() as box:
        fail(box)
    assert not roots[0].exists()


# -- results ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("style", list(Style))
@pytest.mark.parametrize("method", ["full", "base64", "shuffled"])
def test_every_attack_raises_the_alarm(method: str, style: Style) -> None:
    result = run_scenario(Scenario(method, style, decoys=False, note=True, files=24))
    assert result.lost_before_alarm is not None
    assert result.lost_before_alarm <= 6
    assert (result.entropy_only_lost is None) == (method == "base64")


def test_decoys_bring_the_alarm_forward() -> None:
    result = run_scenario(Scenario(files=24, decoys=True))
    assert result.lost_before_alarm == 1


def test_slow_attacks_and_normal_saves() -> None:
    steps = []
    scenario = Scenario(files=24, files_per_minute=0.2, normal_saves_per_file=3, decoys=False)
    result = run_scenario(scenario, on_step=steps.append)
    assert result.lost_before_alarm is not None
    assert result.lost_before_alarm <= 6
    assert steps == result.steps


def test_same_seed_gives_the_same_result() -> None:
    first, second = (run_scenario(Scenario(files=16, seed=4)) for _ in range(2))
    assert [step.verdict for step in first.steps] == [step.verdict for step in second.steps]


def test_unknown_method() -> None:
    with pytest.raises(ValueError, match="Unknown method 'magic'"):
        run_scenario(Scenario(method="magic"))

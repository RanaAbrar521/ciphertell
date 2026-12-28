"""Shared helpers for the tests."""

from __future__ import annotations

import random
from collections.abc import Callable, Iterator
from pathlib import Path

import numpy as np
import pytest

from ciphertell.config import Settings, load_settings
from ciphertell.damage import METHODS
from ciphertell.dummies import MAKERS
from ciphertell.inventory import Inventory
from ciphertell.monitor import Monitor

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def private_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep every inventory of the tests in a temporary folder."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("CIPHERTELL_HOME", str(home))
    monkeypatch.delenv("CIPHERTELL_WEBHOOK_URL", raising=False)
    return home


@pytest.fixture
def settings() -> Settings:
    return load_settings()


@pytest.fixture
def make() -> Callable[..., bytes]:
    """Return a function that makes a healthy dummy file of a type."""

    def _make(kind: str, seed: int = 0) -> bytes:
        return MAKERS[kind](random.Random(seed))

    return _make


@pytest.fixture
def damage() -> Callable[..., bytes]:
    """Return a function that damages bytes in memory."""

    def _damage(data: bytes, method: str = "full", seed: int = 0) -> bytes:
        return METHODS[method].apply(data, np.random.default_rng(seed))

    return _damage


@pytest.fixture
def folder(tmp_path: Path, make: Callable[..., bytes]) -> Path:
    """Return a folder with 24 healthy files of eight types in two subfolders."""
    root = tmp_path / "share"
    for number in range(24):
        kind = list(MAKERS)[number % len(MAKERS)]
        path = root / ("finance" if number % 2 else "photos") / f"file-{number:02d}.{kind}"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(make(kind, number))
    return root


@pytest.fixture
def inventory() -> Iterator[Inventory]:
    """Return an empty inventory in memory."""
    store = Inventory()
    yield store
    store.close()


@pytest.fixture
def monitor(folder: Path, settings: Settings, inventory: Inventory) -> Monitor:
    """Return a monitor that knows the healthy files of the folder."""
    watcher = Monitor(folder, inventory, settings)
    watcher.take_inventory()
    return watcher

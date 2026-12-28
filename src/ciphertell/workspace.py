"""Finds the place where the memory of a watched folder is kept."""

from __future__ import annotations

import hashlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from ciphertell.inventory import Inventory

HOME_VARIABLE = "CIPHERTELL_HOME"


class WorkspaceError(ValueError):
    """The folders do not fit together."""


@dataclass(frozen=True)
class Workspace:
    """A watched folder and the files that belong to it."""

    folder: Path
    state: Path

    @property
    def database(self) -> Path:
        """Return the path of the inventory."""
        return self.state / "inventory.db"

    @property
    def event_log(self) -> Path:
        """Return the path of the log with every verdict."""
        return self.state / "events.jsonl"

    @property
    def alert_log(self) -> Path:
        """Return the path of the log with every alert."""
        return self.state / "alerts.jsonl"

    def open_inventory(self, *, create: bool = False) -> Inventory:
        """Open the inventory. It must exist, unless ``create`` is true."""
        if create:
            self.state.mkdir(parents=True, exist_ok=True)
        elif not self.database.is_file():
            raise WorkspaceError(
                f"No inventory for {self.folder} yet. Run first: ciphertell init {self.folder}"
            )
        return Inventory(self.database)


def default_home() -> Path:
    """Return the folder for all inventories of this user."""
    chosen = os.environ.get(HOME_VARIABLE)
    if chosen:
        return Path(chosen)
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "ciphertell"
    return Path.home() / ".local/state/ciphertell"


def find_workspace(folder: Path, state: Path | None = None) -> Workspace:
    """Return the workspace of a folder. Every folder gets its own place for its memory."""
    if not folder.is_dir():
        raise WorkspaceError(f"There is no folder {folder}")
    folder = folder.resolve()
    if state is None:
        mark = hashlib.sha256(str(folder).encode()).hexdigest()[:8]
        state = default_home() / f"{folder.name or 'root'}-{mark}"
    state = state.resolve()
    if state.is_relative_to(folder):
        raise WorkspaceError(
            "The inventory must be outside of the watched folder. "
            "Otherwise an attack on the folder destroys it too."
        )
    return Workspace(folder, state)

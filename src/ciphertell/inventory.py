"""Remembers every file while it is still healthy.

The inventory is a small SQLite database outside the watched folder, so that an attack on the
folder does not destroy it. It answers two questions: was this file readable before, and which
version must be restored?
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import closing
from dataclasses import asdict, dataclass, fields, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

READ_CHUNK = 1024 * 1024
# Linux allows file names that are not valid text. This keeps them exactly as they are.
ODD_NAMES = "surrogatepass"


class Status(StrEnum):
    """State of a known file."""

    GOOD = "good"
    UNREADABLE = "unreadable"
    DAMAGED = "damaged"
    GONE = "gone"
    DECOY = "decoy"


@dataclass(frozen=True)
class Record:
    """What is known about one file. ``sha256`` belongs to the last good version."""

    path: str
    size: int
    mtime: float
    sha256: str
    kind: str
    status: Status
    last_good: float
    damaged_at: float | None = None
    now_at: str | None = None

    def with_changes(self, **changes: Any) -> Record:  # noqa: ANN401
        """Return a copy with other values."""
        return replace(self, **changes)


COLUMNS = tuple(item.name for item in fields(Record))
NAMES = frozenset({"path", "now_at"})
SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    mtime REAL NOT NULL,
    sha256 TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    last_good REAL NOT NULL,
    damaged_at REAL,
    now_at TEXT
);
CREATE INDEX IF NOT EXISTS files_now_at ON files (now_at);
CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class Inventory:
    """The database of known files."""

    def __init__(self, path: Path | None = None) -> None:
        """Open the database. Without a path it lives in memory only."""
        self._db = sqlite3.connect(path or ":memory:", check_same_thread=False)
        self._db.text_factory = lambda raw: raw.decode("utf-8", ODD_NAMES)
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        self._db.executescript(SCHEMA)
        marks = ", ".join("CAST(? AS TEXT)" if name in NAMES else "?" for name in COLUMNS)
        self._insert = f"INSERT OR REPLACE INTO files ({', '.join(COLUMNS)}) VALUES ({marks})"  # noqa: S608

    def close(self) -> None:
        """Close the database."""
        self._db.close()

    def put(self, *records: Record) -> None:
        """Add or replace records."""
        with self._db:
            self._db.executemany(self._insert, [_row(record) for record in records])

    def get(self, path: str) -> Record | None:
        """Return the record of a path."""
        return self._first("SELECT * FROM files WHERE path = CAST(? AS TEXT)", path)

    def find(self, path: str) -> Record | None:
        """Return the record of a path, or of the original that a damaged file came from."""
        return self.get(path) or self._first(
            "SELECT * FROM files WHERE now_at = CAST(? AS TEXT)", path
        )

    def _first(self, query: str, path: str) -> Record | None:
        with closing(self._db.execute(query, (_raw(path),))) as rows:
            row = rows.fetchone()
        return _record(row) if row else None

    def remove(self, path: str) -> None:
        """Forget a path."""
        with self._db:
            self._db.execute("DELETE FROM files WHERE path = CAST(? AS TEXT)", (_raw(path),))

    def with_status(self, *statuses: Status) -> list[Record]:
        """Return all records with one of these states, sorted by path."""
        marks = ", ".join("?" * len(statuses))
        query = f"SELECT * FROM files WHERE status IN ({marks}) ORDER BY path"  # noqa: S608
        with closing(self._db.execute(query, statuses)) as rows:
            return [_record(row) for row in rows]

    def __iter__(self) -> Iterator[Record]:
        """Go through all records, sorted by path."""
        with closing(self._db.execute("SELECT * FROM files ORDER BY path")) as rows:
            yield from [_record(row) for row in rows]

    def __len__(self) -> int:
        """Return the number of records."""
        with closing(self._db.execute("SELECT COUNT(*) FROM files")) as rows:
            return int(rows.fetchone()[0])

    def save_state(self, name: str, value: object) -> None:
        """Keep a small value for the next start."""
        with self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO state VALUES (?, ?)", (name, json.dumps(value))
            )

    def load_state(self, name: str, default: Any = None) -> Any:  # noqa: ANN401
        """Return a value that was kept with :meth:`save_state`."""
        with closing(self._db.execute("SELECT value FROM state WHERE name = ?", (name,))) as rows:
            row = rows.fetchone()
        return json.loads(row[0]) if row else default


def _raw(path: str | None) -> bytes | None:
    return None if path is None else path.encode("utf-8", ODD_NAMES)


def _row(record: Record) -> tuple[Any, ...]:
    values = asdict(record)
    return tuple(_raw(values[name]) if name in NAMES else values[name] for name in COLUMNS)


def _record(row: Iterable[Any]) -> Record:
    values = dict(zip(COLUMNS, row, strict=True))
    return Record(**values | {"status": Status(values["status"])})


def file_checksum(path: Path) -> str:
    """Return the SHA-256 checksum of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while part := stream.read(READ_CHUNK):
            digest.update(part)
    return digest.hexdigest()

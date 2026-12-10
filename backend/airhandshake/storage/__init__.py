"""Session workspace and private analysis index."""

import json
import os
import shutil
import sqlite3
import tempfile
import time
from collections.abc import Callable, Iterable
from functools import partial
from pathlib import Path
from typing import Any

from airhandshake.core.models import EapolMaterial

WORKSPACE_PREFIX = "airhandshake-"
WORKSPACE_MARKER = ".airhandshake-session-v1"
STALE_SECONDS = 24 * 60 * 60
MAX_INDEX_BYTES = 128 * 1024 * 1024
FILE_LOCK_DELAYS = (0.025, 0.05, 0.1, 0.2, 0.4)


def retry_locked_removal(remove: Callable[[], None]) -> None:
    """Retry transient access or sharing violations after all app handles are closed."""
    for delay in FILE_LOCK_DELAYS:
        try:
            remove()
        except OSError as error:
            if not isinstance(error, PermissionError) and getattr(error, "winerror", None) not in (
                32,
                33,
            ):
                raise
            time.sleep(delay)
        else:
            return
    remove()


def _remove_workspace(directory: Path) -> None:
    try:
        retry_locked_removal(partial(shutil.rmtree, directory))
    except OSError:
        # Restoring the marker lets a later launch retry an incomplete clean-up.
        try:
            (directory / WORKSPACE_MARKER).write_text(str(os.getpid()), encoding="ascii")
        except OSError:
            pass


def _process_is_running(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return ctypes.get_last_error() != 87  # ERROR_INVALID_PARAMETER: no such PID.
        kernel.CloseHandle(handle)
        return True

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _remove_stale_sessions(base: Path) -> None:
    threshold = time.time() - STALE_SECONDS
    for directory in base.glob(f"{WORKSPACE_PREFIX}*"):
        marker = directory / WORKSPACE_MARKER
        try:
            if directory.is_symlink() or not directory.is_dir() or marker.is_symlink():
                continue
            metadata = marker.stat()
            if hasattr(os, "getuid") and directory.stat().st_uid != os.getuid():
                continue
            if not marker.is_file() or metadata.st_size > 32 or metadata.st_mtime >= threshold:
                continue
            pid = int(marker.read_text(encoding="ascii"))
            if 0 < pid < 2**31 and not _process_is_running(pid):
                shutil.rmtree(directory)
        except (OSError, ValueError):
            continue


class SessionIndex:
    """SQLite operations are serialized by the owning job manager."""

    def __init__(self) -> None:
        base = Path(tempfile.gettempdir())
        _remove_stale_sessions(base)
        self.directory = Path(tempfile.mkdtemp(prefix=WORKSPACE_PREFIX, dir=base))
        try:
            (self.directory / WORKSPACE_MARKER).write_text(str(os.getpid()), encoding="ascii")
            self.database = sqlite3.connect(
                self.directory / "index.sqlite3", check_same_thread=False
            )
            try:
                self.database.execute("PRAGMA foreign_keys = ON")
                self.database.execute("PRAGMA journal_mode = DELETE")
                self.database.execute("PRAGMA secure_delete = ON")
                page_size = self.database.execute("PRAGMA page_size").fetchone()[0]
                self.database.execute(f"PRAGMA max_page_count = {MAX_INDEX_BYTES // page_size}")
                self.database.executescript(
                    """
                    CREATE TABLE captures (id TEXT PRIMARY KEY, summary TEXT NOT NULL);
                    CREATE TABLE attempts (
                        id TEXT PRIMARY KEY,
                        capture_id TEXT NOT NULL REFERENCES captures ON DELETE CASCADE,
                        position INTEGER NOT NULL,
                        evidence TEXT NOT NULL
                    );
                    CREATE INDEX attempts_capture ON attempts(capture_id, position);
                    CREATE TABLE frames (
                        capture_id TEXT NOT NULL REFERENCES captures ON DELETE CASCADE,
                        number INTEGER NOT NULL,
                        evidence TEXT NOT NULL,
                        PRIMARY KEY (capture_id, number)
                    );
                    CREATE TABLE reports (
                        id TEXT PRIMARY KEY,
                        capture_id TEXT NOT NULL REFERENCES captures ON DELETE CASCADE,
                        format TEXT NOT NULL,
                        content BLOB NOT NULL
                    );
                    CREATE TABLE materials (
                        capture_id TEXT NOT NULL REFERENCES captures ON DELETE CASCADE,
                        number INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        eapol BLOB,
                        transmitter TEXT,
                        receiver TEXT,
                        PRIMARY KEY (capture_id, number)
                    );
                    CREATE TABLE verifications (
                        id TEXT PRIMARY KEY,
                        capture_id TEXT NOT NULL REFERENCES captures ON DELETE CASCADE,
                        attempt_id TEXT NOT NULL,
                        context_version INTEGER NOT NULL,
                        result TEXT NOT NULL
                    );
                    CREATE INDEX verifications_capture ON verifications(capture_id);
                    """
                )
            except BaseException:
                self.database.close()
                raise
        except BaseException:
            _remove_workspace(self.directory)
            raise

    def close(self) -> None:
        self.database.close()
        _remove_workspace(self.directory)

    def save_analysis(
        self,
        capture_id: str,
        summary: dict,
        attempts: list[dict],
        frames: list[dict],
        materials: Iterable[EapolMaterial] = (),
    ) -> None:
        with self.database:
            self.database.execute(
                "INSERT INTO captures VALUES (?, ?)", (capture_id, _json(summary))
            )
            self.database.executemany(
                "INSERT INTO materials VALUES (?, ?, ?, ?, ?, ?)",
                (
                    (
                        capture_id,
                        item.frame_number,
                        item.status,
                        item.eapol,
                        item.transmitter,
                        item.receiver,
                    )
                    for item in materials
                ),
            )
            self.database.executemany(
                "INSERT INTO attempts VALUES (?, ?, ?, ?)",
                (
                    (attempt["attempt_id"], capture_id, position, _json(attempt))
                    for position, attempt in enumerate(attempts)
                ),
            )
            self.database.executemany(
                "INSERT INTO frames VALUES (?, ?, ?)",
                ((capture_id, frame["frame_number"], _json(frame)) for frame in frames),
            )

    def capture(self, capture_id: str) -> dict | None:
        return self._get_json("SELECT summary FROM captures WHERE id = ?", (capture_id,))

    def attempts(self, capture_id: str, offset: int, limit: int) -> tuple[list[dict], int]:
        total = self.database.execute(
            "SELECT COUNT(*) FROM attempts WHERE capture_id = ?", (capture_id,)
        ).fetchone()[0]
        rows = self.database.execute(
            "SELECT evidence FROM attempts WHERE capture_id = ? ORDER BY position LIMIT ? OFFSET ?",
            (capture_id, limit, offset),
        )
        return [json.loads(row[0]) for row in rows], total

    def attempt(self, attempt_id: str) -> tuple[str, dict] | None:
        row = self.database.execute(
            "SELECT capture_id, evidence FROM attempts WHERE id = ?", (attempt_id,)
        ).fetchone()
        return (row[0], json.loads(row[1])) if row is not None else None

    def update_attempt(self, attempt: dict) -> None:
        with self.database:
            self.database.execute(
                "UPDATE attempts SET evidence = ? WHERE id = ?",
                (_json(attempt), attempt["attempt_id"]),
            )

    def frame(self, capture_id: str, frame_number: int) -> dict | None:
        return self._get_json(
            "SELECT evidence FROM frames WHERE capture_id = ? AND number = ?",
            (capture_id, frame_number),
        )

    def save_report(self, report_id: str, capture_id: str, format_: str, content: bytes) -> None:
        with self.database:
            self.database.execute(
                "INSERT INTO reports VALUES (?, ?, ?, ?)", (report_id, capture_id, format_, content)
            )

    def report(self, report_id: str) -> tuple[str, str, bytes] | None:
        return self.database.execute(
            "SELECT capture_id, format, content FROM reports WHERE id = ?", (report_id,)
        ).fetchone()

    def delete_report(self, report_id: str) -> None:
        with self.database:
            self.database.execute("DELETE FROM reports WHERE id = ?", (report_id,))

    def materials(self, capture_id: str, numbers: Iterable[int]) -> dict[int, EapolMaterial]:
        """Private raw material for verification. Rows are removed with their capture."""
        result = {}
        for number in dict.fromkeys(numbers):
            row = self.database.execute(
                "SELECT status, eapol, transmitter, receiver FROM materials "
                "WHERE capture_id = ? AND number = ?",
                (capture_id, number),
            ).fetchone()
            if row is not None:
                result[number] = EapolMaterial(number, row[0], row[1], row[2], row[3])
        return result

    def save_verification(self, result: dict) -> None:
        with self.database:
            self.database.execute(
                "INSERT INTO verifications VALUES (?, ?, ?, ?, ?)",
                (
                    result["verification_id"],
                    result["capture_id"],
                    result["attempt_id"],
                    result["context_version"],
                    _json(result),
                ),
            )

    def verification(self, verification_id: str) -> dict | None:
        return self._get_json("SELECT result FROM verifications WHERE id = ?", (verification_id,))

    def verifications(self, capture_id: str) -> list[dict]:
        rows = self.database.execute(
            "SELECT result FROM verifications WHERE capture_id = ? ORDER BY rowid",
            (capture_id,),
        )
        return [json.loads(row[0]) for row in rows]

    def delete_verification(self, verification_id: str) -> None:
        with self.database:
            self.database.execute("DELETE FROM verifications WHERE id = ?", (verification_id,))

    def delete_capture(self, capture_id: str) -> None:
        with self.database:
            self.database.execute("DELETE FROM captures WHERE id = ?", (capture_id,))

    def _get_json(self, sql: str, arguments: tuple[Any, ...]) -> dict | None:
        row = self.database.execute(sql, arguments).fetchone()
        return json.loads(row[0]) if row is not None else None


def _json(data: dict) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)

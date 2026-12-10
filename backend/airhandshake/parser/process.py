"""Bound TShark subprocess output and guarantee process reaping."""

from __future__ import annotations

import os
import signal
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path
from queue import Empty, Full, Queue
from time import monotonic

from .capture import ParseCancelled, ParseError

MAX_LINE = 32 * 1024
MAX_STDERR = 1024 * 1024


def environment(profile: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["WIRESHARK_CONFIG_DIR"] = str(profile)
    env["WIRESHARK_EXTCAP_DIR"] = str(profile)
    env["LC_ALL"] = "C"
    return env


def checkpoint(deadline: float, cancelled: threading.Event | None) -> None:
    if cancelled is not None and cancelled.is_set():
        raise ParseCancelled()
    if monotonic() >= deadline:
        raise ParseError("TIME_LIMIT", "解析已达到时间上限。", retryable=True)


class TsharkProcess:
    def __init__(self, command: list[str], profile: Path):
        self.command = command
        self.profile = profile
        self.process: subprocess.Popen[bytes]
        self.output: Queue[bytes | None] = Queue(maxsize=32)
        self.done = threading.Event()
        self.stderr_full = threading.Event()

    def __enter__(self) -> TsharkProcess:
        try:
            self.process = subprocess.Popen(
                self.command,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=environment(self.profile),
                start_new_session=os.name == "posix",
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
        except OSError as exc:
            raise ParseError("TSHARK_UNAVAILABLE", "无法启动本机 TShark。", retryable=True) from exc
        self.stdout_thread = threading.Thread(target=self._read_stdout, daemon=True)
        self.stderr_thread = threading.Thread(target=self._discard_stderr, daemon=True)
        self.stdout_thread.start()
        self.stderr_thread.start()
        return self

    def _offer(self, item: bytes | None) -> None:
        while not self.done.is_set():
            try:
                self.output.put(item, timeout=0.05)
                return
            except Full:
                pass

    def _read_stdout(self) -> None:
        pipe = self.process.stdout
        assert pipe is not None
        try:
            while not self.done.is_set():
                line = pipe.readline(MAX_LINE + 1)
                if not line:
                    break
                self._offer(line)
                if len(line) > MAX_LINE:
                    break
        finally:
            self._offer(None)

    def _discard_stderr(self) -> None:
        pipe = self.process.stderr
        assert pipe is not None
        used = 0
        while not self.done.is_set():
            chunk = pipe.read1(8192)
            if not chunk:
                break
            used += len(chunk)
            if used > MAX_STDERR:
                self.stderr_full.set()
                break

    def _check(self, deadline: float, cancelled: threading.Event | None) -> None:
        checkpoint(deadline, cancelled)
        if self.stderr_full.is_set():
            raise ParseError("OUTPUT_LIMIT", "解析已达到输出上限。")

    def lines(
        self, deadline: float, cancelled: threading.Event | None, max_bytes: int
    ) -> Iterator[bytes]:
        used = 0
        while True:
            self._check(deadline, cancelled)
            try:
                line = self.output.get(timeout=0.05)
            except Empty:
                continue
            if line is None:
                break
            used += len(line)
            if len(line) > MAX_LINE or used > max_bytes:
                raise ParseError("OUTPUT_LIMIT", "解析已达到输出上限。")
            yield line
        while self.process.poll() is None:
            self._check(deadline, cancelled)
            try:
                self.process.wait(timeout=0.05)
            except subprocess.TimeoutExpired:
                continue
        self.stderr_thread.join(timeout=0.1)
        self._check(deadline, cancelled)
        if self.process.returncode:
            raise ParseError("TSHARK_READ_FAILED", "TShark 无法完成抓包解析。")

    def _signal(self, *, force: bool) -> None:
        try:
            if os.name == "posix":
                os.killpg(self.process.pid, signal.SIGKILL if force else signal.SIGTERM)
            elif force:
                self.process.kill()
            else:
                self.process.terminate()
        except ProcessLookupError:
            pass

    def __exit__(self, *_: object) -> None:
        self.done.set()
        if self.process.poll() is None:
            self._signal(force=False)
            try:
                self.process.wait(timeout=0.75)
            except subprocess.TimeoutExpired:
                self._signal(force=True)
                self.process.wait()
        self.stdout_thread.join(timeout=1)
        self.stderr_thread.join(timeout=1)
        for pipe, worker in (
            (self.process.stdout, self.stdout_thread),
            (self.process.stderr, self.stderr_thread),
        ):
            if pipe is not None and not worker.is_alive():
                pipe.close()

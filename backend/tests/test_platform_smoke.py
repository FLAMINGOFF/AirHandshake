import asyncio
import os
import signal
import socket
import subprocess
import sys
from contextlib import contextmanager
from io import BytesIO, TextIOWrapper
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from airhandshake import __main__ as launcher
from airhandshake import parser
from airhandshake.api import create_app
from airhandshake.console import print_status
from airhandshake.jobs import JobManager
from airhandshake.parser.process import TsharkProcess
from capture_fixture import SSID, _frames, _pcap, make_capture
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]


def require_tshark():
    if not parser.probe_capabilities().available:
        if os.environ.get("AIRHANDSHAKE_REQUIRE_TSHARK") == "1":
            pytest.fail("TShark is required for this real parser test")
        pytest.skip("TShark is not installed")


def launcher_env(**settings):
    return {**os.environ, "PYTHONPATH": str(ROOT / "backend"), "PYTHONUTF8": "1", **settings}


@contextmanager
def windows_console():
    """CI workers without an inherited console need one to send CTRL+BREAK."""
    if sys.platform != "win32":
        yield
        return

    import ctypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    has_console = kernel.GetConsoleProcessList((ctypes.c_ulong * 1)(), 1) > 0
    if not has_console and not kernel.AllocConsole():
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield
    finally:
        if not has_console:
            kernel.FreeConsole()


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_for_link(handoff, process):
    deadline = monotonic() + 25
    while monotonic() < deadline and process.poll() is None:
        if handoff.is_file() and (link := handoff.read_text(encoding="ascii").strip()):
            return urlsplit(link)
        sleep(0.02)
    pytest.fail("The local launcher did not publish its startup link")


def start_launcher(handoff, *arguments, env=None):
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "airhandshake",
            "--no-browser",
            "--launch-url-file",
            str(handoff),
            *arguments,
        ],
        cwd=ROOT,
        env=env or launcher_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
    )


def stop_launcher(process, *, stop_signal=None):
    if process.poll() is None:
        if stop_signal is None:
            stop_signal = signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT
        process.send_signal(stop_signal)
    try:
        return process.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        pytest.fail("The local launcher did not stop after the console signal")


def poll_job(client, job_id, token_headers):
    deadline = monotonic() + 20
    while monotonic() < deadline:
        response = client.get(f"/api/v1/jobs/{job_id}", headers=token_headers)
        assert response.status_code == 200, response.text
        job = response.json()
        if job["state"] in {"ready", "partial", "failed", "cancelled"}:
            return job
        sleep(0.02)
    pytest.fail("The local task did not terminate")


def test_launch_upload_report_delete_with_unicode_temp_directory(tmp_path):
    require_tshark()
    temp_location = tmp_path / "中文 临时目录"
    temp_location.mkdir()
    handoff = temp_location / "启动 链接.txt"
    fixture = make_capture(tmp_path / "fixture.pcapng", radiotap=True)
    port = free_port()
    env = launcher_env(TEMP=str(temp_location), TMP=str(temp_location), TMPDIR=str(temp_location))

    with windows_console():
        process = start_launcher(handoff, "--port", str(port), env=env)
        try:
            url = wait_for_link(handoff, process)
            assert url.hostname == "127.0.0.1" and url.port == port and not url.query
            origin = f"{url.scheme}://{url.netloc}"
            (token,) = parse_qs(url.fragment)["token"]
            read = {"Authorization": f"Bearer {token}"}
            write = {**read, "Origin": origin}
            if os.name != "nt":
                assert handoff.stat().st_mode & 0o077 == 0

            with httpx2.Client(base_url=origin, trust_env=False) as client:
                system = client.get("/api/v1/system", headers=read)
                assert system.status_code == 200
                assert system.json()["tshark"]["available"]
                assert list(temp_location.glob("airhandshake-*/index.sqlite3"))
                response = client.post(
                    "/api/v1/captures",
                    headers=write,
                    files={"file": ('无线 "样本" $(name).pcapng', fixture.read_bytes())},
                )
                assert response.status_code == 202, response.text
                receipt = response.json()
                result = poll_job(client, receipt["job_id"], read)
                assert result["state"] == "ready", result
                capture = f"/api/v1/captures/{receipt['capture_id']}"
                attempt = client.get(f"{capture}/attempts", headers=read).json()["items"][0]
                assert [event["role"] for event in attempt["events"]] == ["M1", "M2", "M3", "M4"]

                export = client.post(f"{capture}/reports", headers=write, json={"format": "json"})
                assert export.status_code == 202, export.text
                result = poll_job(client, export.json()["job_id"], read)
                assert result["state"] == "ready", result
                report = f"/api/v1/reports/{result['result_ref']['report_id']}/download"
                assert client.get(report, headers=read).json()["attempts"][0]["ap_alias"] == "AP 01"
                assert client.delete(capture, headers=write).status_code == 204
                assert client.get(report, headers=read).status_code == 404
                assert not list(temp_location.glob("airhandshake-*/*.capture"))
        finally:
            stdout, stderr = stop_launcher(process)

    if token in stdout + stderr:
        pytest.fail("The launch token appeared in service output")
    assert not list(temp_location.iterdir())


def test_implicit_occupied_port_uses_an_authenticated_loopback_fallback(tmp_path):
    handoff = tmp_path / "fallback.txt"
    with socket.create_server(("127.0.0.1", 8765)), windows_console():
        process = start_launcher(handoff)
        try:
            link = wait_for_link(handoff, process)
            assert link.hostname == "127.0.0.1" and link.port not in {None, 8765}
            origin = f"{link.scheme}://{link.netloc}"
            (token,) = parse_qs(link.fragment)["token"]
            read = {"Authorization": f"Bearer {token}"}
            write = {**read, "Origin": origin}
            with httpx2.Client(base_url=origin, trust_env=False) as client:
                assert client.get("/api/v1/system", headers=read).status_code == 200
                assert (
                    client.get(
                        "/api/v1/system", headers={**read, "Host": "127.0.0.1:8765"}
                    ).status_code
                    == 403
                )
                assert client.delete("/api/v1/captures/none", headers=write).status_code == 204
                assert (
                    client.delete(
                        "/api/v1/captures/none", headers={**read, "Origin": "http://127.0.0.1:8765"}
                    ).status_code
                    == 403
                )
        finally:
            stop_launcher(process)
    assert not handoff.exists()


def test_headless_launch_with_legacy_console_encoding(tmp_path):
    handoff = tmp_path / "legacy-console.txt"
    env = launcher_env(
        PYTHONIOENCODING="cp1252", TEMP=str(tmp_path), TMP=str(tmp_path), TMPDIR=str(tmp_path)
    )
    with windows_console():
        process = start_launcher(handoff, "--port", str(free_port()), env=env)
        try:
            link = wait_for_link(handoff, process)
            (token,) = parse_qs(link.fragment)["token"]
            origin = f"{link.scheme}://{link.netloc}"
            with httpx2.Client(base_url=origin, trust_env=False) as client:
                response = client.get(
                    "/api/v1/system", headers={"Authorization": f"Bearer {token}"}
                )
                assert response.status_code == 200
                assert response.json()["tshark"]["security_status"] in {"ok", "outdated", "unknown"}
        finally:
            stdout, stderr = stop_launcher(process)
    assert origin in stdout and "TShark" in stdout
    assert "UnicodeEncodeError" not in stderr and "Traceback" not in stderr
    assert not list(tmp_path.iterdir())


def test_shutdown_unlinks_handoff_before_reraising_the_termination_signal(tmp_path):
    handoff = tmp_path / "shutdown.txt"
    env = launcher_env(TEMP=str(tmp_path), TMP=str(tmp_path), TMPDIR=str(tmp_path))
    stop_signal = signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM
    with windows_console():
        process = start_launcher(handoff, "--port", str(free_port()), env=env)
        try:
            wait_for_link(handoff, process)
        finally:
            stop_launcher(process, stop_signal=stop_signal)
    assert not list(tmp_path.iterdir())


def test_legacy_console_preserves_native_characters_and_escapes_other_input(monkeypatch):
    with (
        BytesIO() as raw,
        TextIOWrapper(raw, encoding="cp1252", newline="\n") as console,
        monkeypatch.context() as patch,
    ):
        patch.setattr(sys, "stdout", console)
        print_status("TShark 中文\u0081 €")
        assert raw.getvalue().decode("cp1252") == "TShark \\u4e2d\\u6587\\x81 €\n"


def test_explicit_occupied_port_exits_with_one_bilingual_message():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        named_port = subprocess.run(
            [sys.executable, "-m", "airhandshake", "--no-browser", "--port", str(port)],
            cwd=ROOT,
            env=launcher_env(),
            capture_output=True,
            encoding="utf-8",
            timeout=15,
        )
    assert named_port.returncode != 0
    (message,) = named_port.stderr.strip().splitlines()
    assert str(port) in message and "--port" in message
    assert "端口" in message and "port" in message
    assert "traceback" not in message.lower()


def test_discovers_64_bit_windows_install_from_32_bit_environment(monkeypatch, tmp_path):
    native = tmp_path / "Program Files" / "Wireshark" / "tshark.exe"
    native.parent.mkdir(parents=True)
    native.write_bytes(b"discovery-only fixture")
    native.chmod(0o700)
    monkeypatch.delenv("AIRHANDSHAKE_TSHARK", raising=False)
    monkeypatch.delenv("TSHARK", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "Program Files (x86)"))
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path / "Program Files (x86)"))
    monkeypatch.setenv("ProgramW6432", str(native.parent.parent))
    monkeypatch.setattr(parser, "platform", "win32")
    mac_app = Path("/Applications/Wireshark.app/Contents/MacOS/tshark")
    is_file = Path.is_file
    access = os.access
    monkeypatch.setattr(Path, "is_file", lambda path: path == mac_app or is_file(path))
    monkeypatch.setattr(
        os, "access", lambda path, *args, **kwargs: path == mac_app or access(path, *args, **kwargs)
    )
    assert parser._discover() == native.resolve()


def test_macos_bundle_fallback_is_only_used_on_macos(monkeypatch, tmp_path):
    mac_app = tmp_path / "Applications" / "Wireshark.app" / "Contents" / "MacOS" / "tshark"
    mac_app.parent.mkdir(parents=True)
    mac_app.write_bytes(b"discovery-only fixture")
    mac_app.chmod(0o700)
    monkeypatch.delenv("AIRHANDSHAKE_TSHARK", raising=False)
    monkeypatch.delenv("TSHARK", raising=False)
    monkeypatch.setattr(parser.shutil, "which", lambda _: None)
    monkeypatch.setattr(parser, "MAC_APP_TSHARK", mac_app)
    monkeypatch.setattr(parser, "platform", "darwin")
    assert parser._discover() == mac_app.resolve()
    monkeypatch.setattr(parser, "platform", "linux")
    assert parser._discover() is None


def test_browser_handoff_passes_the_complete_url(monkeypatch, tmp_path):
    real_server = launcher.uvicorn.Server
    running = []
    received = []

    def new_server(config):
        server = real_server(config)
        running.append(server)
        return server

    def open_in_browser(url):
        received.append(urlsplit(url))
        running[0].should_exit = True
        return True

    port = free_port()
    monkeypatch.setattr(launcher.uvicorn, "Server", new_server)
    monkeypatch.setattr(launcher.webbrowser, "open", open_in_browser)
    options = SimpleNamespace(port=port, web_dir=tmp_path, no_browser=False, launch_url_file=None)

    async def run():
        await asyncio.wait_for(launcher._serve(options), timeout=20)

    asyncio.run(run())
    (link,) = received
    assert link.netloc == f"127.0.0.1:{port}" and not link.query
    assert set(parse_qs(link.fragment)) == {"token"}


def test_retries_locked_handoff_on_shutdown(monkeypatch, tmp_path):
    handoff = tmp_path / "temporarily-locked-startup.txt"
    real_server = launcher.uvicorn.Server
    running = []
    unlink = Path.unlink
    attempts = 0

    def new_server(config):
        server = real_server(config)
        running.append(server)
        return server

    def open_in_browser(_url):
        running[0].should_exit = True
        return True

    def temporarily_locked(path, *args, **kwargs):
        nonlocal attempts
        if path == handoff:
            attempts += 1
            if attempts < 3:
                raise PermissionError("transient test file lock")
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(launcher.uvicorn, "Server", new_server)
    monkeypatch.setattr(launcher.webbrowser, "open", open_in_browser)
    monkeypatch.setattr(Path, "unlink", temporarily_locked)
    options = SimpleNamespace(
        port=free_port(), web_dir=tmp_path, no_browser=False, launch_url_file=handoff
    )

    async def run():
        await asyncio.wait_for(launcher._serve(options), timeout=20)

    asyncio.run(run())
    assert attempts == 3
    assert not handoff.exists()


def test_retries_transient_input_file_lock(monkeypatch, tmp_path):
    path = tmp_path / "blocked.capture"
    path.write_bytes(b"local capture placeholder")
    unlink = Path.unlink
    attempts = 0

    def temporarily_locked(self, *args, **kwargs):
        nonlocal attempts
        if self == path:
            attempts += 1
            if attempts < 3:
                raise PermissionError("transient test file lock")
        return unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", temporarily_locked)
    assert JobManager._remove_input(path)
    assert attempts == 3
    assert not path.exists()


def test_running_real_tshark_is_reaped_on_cancel(tmp_path, monkeypatch):
    require_tshark()
    path = tmp_path / "cancel.pcap"
    frames = _frames("complete", SSID, False)
    _pcap(path, [frames[0]] * 4096 + frames[1:], 105)
    connected = Event()
    monitored = []
    real_lines = TsharkProcess.lines

    def observe_lines(task, deadline, cancelled, max_bytes):
        for line in real_lines(task, deadline, cancelled, max_bytes):
            if cancelled is not None and not monitored:
                monitored.append(task.process)
                connected.set()
                # Pause consumption after a real TShark row. The bounded output pipe keeps
                # the subprocess on a large capture running until the API cancels its job.
                if not cancelled.wait(15):
                    raise AssertionError("Test did not request cancellation")
            yield line

    monkeypatch.setattr(TsharkProcess, "lines", observe_lines)
    origin = "http://127.0.0.1:8765"
    token = "test-cancel-token"
    read = {"Authorization": f"Bearer {token}"}
    write = {**read, "Origin": origin}
    with TestClient(create_app(token=token), base_url=origin) as client:
        response = client.post(
            "/api/v1/captures", headers=write, files={"file": (path.name, path.read_bytes())}
        )
        assert response.status_code == 202
        receipt = response.json()
        try:
            assert connected.wait(12)
            assert monitored[0].poll() is None
            assert (
                client.delete(f"/api/v1/jobs/{receipt['job_id']}", headers=write).status_code == 200
            )
            result = poll_job(client, receipt["job_id"], read)
            assert result["state"] == "cancelled", result
            assert monitored[0].poll() is not None
            assert (
                client.delete(
                    f"/api/v1/captures/{receipt['capture_id']}", headers=write
                ).status_code
                == 204
            )
            assert not list(client.app.state.jobs.index.directory.glob("*.capture"))
        finally:
            client.delete(f"/api/v1/jobs/{receipt['job_id']}", headers=write)

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "apps/web"


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass


@contextmanager
def static_server(directory):
    handler = partial(QuietHandler, directory=directory)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as playwright:
        executable = os.environ.get("AIRHANDSHAKE_CHROMIUM")
        browser = playwright.chromium.launch(executable_path=executable)
        try:
            yield browser
        finally:
            browser.close()


@pytest.fixture
def local_url(tmp_path):
    with static_server(tmp_path) as reservation:
        port = reservation.rsplit(":", 1)[-1]
    launch_file = tmp_path / "launch-url"
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "airhandshake",
            "--port",
            port,
            "--no-browser",
            "--launch-url-file",
            str(launch_file),
        ],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 15
        while (
            not (launch_file.is_file() and launch_file.stat().st_size)
            and time.monotonic() < deadline
        ):
            assert process.poll() is None, "AirHandshake exited before opening the workbench"
            time.sleep(0.05)
        assert launch_file.is_file(), "AirHandshake did not open the workbench in time"
        yield launch_file.read_text(encoding="utf-8").strip()
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


@pytest.mark.parametrize("extension", ["pcap", "pcapng"])
def test_local_capture_to_public_report(browser, local_url, tmp_path, extension):
    assert shutil.which("tshark"), "Install TShark before running the browser tests"
    capture = tmp_path / f"本机测试 + 01.{extension}"
    subprocess.run(
        [sys.executable, str(ROOT / "backend/tests/capture_fixture.py"), str(capture)],
        check=True,
    )
    page = browser.new_page(accept_downloads=True)
    try:
        page.goto(local_url)
        expect(page).to_have_url(re.compile(r"^http://127\.0\.0\.1:\d+/?$"))
        page.locator('input[type="file"]').set_input_files(capture)
        expect(page.get_by_text("本机抓包", exact=True).first).to_be_visible()
        m4 = page.get_by_role("button", name="第 7 帧 M4", exact=True)
        expect(m4).to_be_visible(timeout=20_000)
        m4.click()
        expect(page.get_by_label("帧证据")).to_contain_text("9007199254740995")

        page.get_by_role("button", name="导出报告").click()
        with page.expect_download() as downloaded:
            page.get_by_role("button", name="下载 JSON").click()
        report = json.loads(Path(downloaded.value.path()).read_text(encoding="utf-8"))
        attempt = report["attempts"][0]
        assert [event["role"] for event in attempt["events"]] == ["M1", "M2", "M3", "M4"]
        assert attempt["events"][-1]["replay_counter"] == "9007199254740995"
        public_json = json.dumps(report, ensure_ascii=False)
        for identifier in (capture.name, "AirHandshake Lab", "02:00:00:00:00:02"):
            assert identifier not in public_json
        with page.expect_download() as downloaded_markdown:
            page.get_by_role("button", name="下载 Markdown").click()
        assert "M4" in Path(downloaded_markdown.value.path()).read_text(encoding="utf-8")

        page.keyboard.press("Escape")
        page.get_by_role("button", name="删除抓包").click()
        page.get_by_role("button", name="确认删除").click()
        expect(m4).to_have_count(0)
        expect(page.locator('input[type="file"]')).to_be_attached()
    finally:
        page.close()


@pytest.mark.parametrize("width", [1440, 390], ids=["desktop", "mobile"])
def test_static_demo_works_on_project_path_without_api(browser, tmp_path, width):
    shutil.copytree(WEB / "dist-demo", tmp_path / "AirHandshake")
    page = browser.new_page(viewport={"width": width, "height": 900})
    requests = []
    page.on("request", lambda request: requests.append(request.url))
    try:
        with static_server(tmp_path) as address:
            page.goto(f"{address}/AirHandshake/")
            expect(page.get_by_text("合成演示", exact=True).first).to_be_visible()
            samples = [
                ("完整交换", "第 132 帧 M4"),
                ("不完整捕获", "第 44 帧 M2"),
                ("重传与多轮", "第 217 帧 M3"),
            ]
            for title, event in samples:
                page.get_by_role("button", name=title, exact=True).click()
                expect(page.get_by_text("合成演示", exact=True).first).to_be_visible()
                expect(page.get_by_role("button", name=event, exact=True)).to_be_visible()
            expect(page.locator('input[type="file"]')).to_have_count(0)
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            assert all(url.startswith(f"{address}/AirHandshake/") for url in requests)
            assert all("/api/" not in url for url in requests)
    finally:
        page.close()

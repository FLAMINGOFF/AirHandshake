"""Check the installed wheel serves its own frontend without a source checkout."""

import re
import socket
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser
from importlib.metadata import distribution
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.request import ProxyHandler, build_opener


class Frontend(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[str] = []
        self.styles: list[str] = []

    def handle_starttag(self, tag, attrs) -> None:
        attributes = dict(attrs)
        if tag == "script" and attributes.get("type") == "module" and attributes.get("src"):
            self.scripts.append(attributes["src"])
        if tag == "link" and attributes.get("rel") == "stylesheet" and attributes.get("href"):
            self.styles.append(attributes["href"])


def check_workbench(launch_url: str) -> None:
    page_url = launch_url.split("#", 1)[0]
    opener = build_opener(ProxyHandler({}))

    def fetch(url: str) -> bytes:
        if urlsplit(url).netloc != urlsplit(page_url).netloc:
            raise RuntimeError(f"Frontend asset is not served by the local app: {url}")
        with opener.open(url, timeout=5) as response:
            return response.read()

    homepage = fetch(page_url).decode("utf-8")
    assert "AirHandshake" in homepage and '<div id="root"></div>' in homepage
    frontend = Frontend()
    frontend.feed(homepage)
    assert frontend.scripts, "Built homepage must load a JavaScript module"
    assert frontend.styles, "Built homepage must load a stylesheet"
    for script in frontend.scripts:
        assert fetch(urljoin(page_url, script)), f"Empty JavaScript resource: {script}"

    for stylesheet in frontend.styles:
        stylesheet_url = urljoin(page_url, stylesheet)
        css = fetch(stylesheet_url).decode("utf-8")
        font = re.search(r"url\([\"']?([^)'\"]+\.woff2)[\"']?\)", css)
        if font:
            assert fetch(urljoin(stylesheet_url, font[1])).startswith(b"wOF2")
            break
    else:
        raise RuntimeError("The bundled CSS does not reference a WOFF2 font")


def main() -> None:
    package = distribution("airhandshake")
    assert package.metadata["License-Expression"] == "MIT"
    license_names = {path.name for path in package.files or [] if path.parent.name == "licenses"}
    assert {"LICENSE", "THIRD_PARTY_NOTICES.txt"} <= license_names

    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="airhandshake-wheel-test-") as directory:
        launch_file = Path(directory) / "launch-url"
        with subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-m",
                "airhandshake",
                "--port",
                str(port),
                "--no-browser",
                "--launch-url-file",
                str(launch_file),
            ],
            cwd=directory,
        ) as process:
            try:
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    if launch_file.is_file() and launch_file.stat().st_size:
                        break
                    if process.poll() is not None:
                        raise RuntimeError(
                            f"Installed AirHandshake exited with {process.returncode}"
                        )
                    time.sleep(0.05)
                else:
                    raise RuntimeError("Installed AirHandshake did not start in 30 seconds")
                check_workbench(launch_file.read_text(encoding="ascii").strip())
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
    print("Verified wheel licenses and served the installed homepage, JavaScript, CSS and font.")


if __name__ == "__main__":
    main()

# Testing AirHandshake

## Run the checks

Install the local dependencies and TShark. Run the following from the repository root in a POSIX shell. In PowerShell, use `$env:AIRHANDSHAKE_REQUIRE_TSHARK = "1"` before running the pytest commands. On Windows, leave TShark off `PATH` for a discovery check. [Local setup](../README.md#run-on-your-computer)

```sh
uv sync --locked --dev
uv run ruff check backend e2e scripts
AIRHANDSHAKE_REQUIRE_TSHARK=1 uv run pytest
npm ci --prefix apps/web
npm test --prefix apps/web
npm run build:local --prefix apps/web
npm run build:demo --prefix apps/web -- --outDir dist-demo
uv run playwright install chromium
AIRHANDSHAKE_REQUIRE_TSHARK=1 uv run pytest e2e
```

The browser suite uses the local build in `apps/web/dist` and the demo build in `apps/web/dist-demo`. You can point the runner at an installed Chromium by setting `AIRHANDSHAKE_CHROMIUM` to the executable path.

The browserless platform smoke uses `--no-browser --launch-url-file` and exercises startup, system status, a real TShark parse, an authenticated report download, and deletion through HTTP. The request carries a filename with Chinese text, spaces and punctuation. The workspace path also includes Chinese text and spaces. [Platform smoke test](../backend/tests/test_platform_smoke.py)

A shutdown regression sends Ctrl+Break on Windows or SIGTERM on POSIX. It checks that the temporary workspace and the private startup URL file are gone when the process exits. The launcher removes its link during application shutdown, before Uvicorn restores and re-raises the signal.

The CI backend matrix targets Python 3.11, 3.12 and 3.13 on Ubuntu, and Python 3.12 on Windows and macOS. Ubuntu obtains TShark from the Wireshark stable PPA. Each platform job prints the installed version before running the backend suite.

Regenerate the API, report and frontend contracts together. [Schema commands](API_CHANGES.md#regenerate-contracts)

## Verify an installed wheel

Build the local frontend first and then run `uv build`. Install the resulting wheel in a fresh virtual environment and invoke the smoke script using that environment’s interpreter and Python’s isolated mode.

```sh
uv venv /tmp/airhandshake-wheel-test
uv pip install --python /tmp/airhandshake-wheel-test/bin/python dist/*.whl
/tmp/airhandshake-wheel-test/bin/python -I scripts/smoke_wheel.py
```

The wheel smoke exercises the installed launcher in a temporary working directory and checks the homepage and its bundled JavaScript, CSS, fonts and license notices. The missing-asset build and fresh installation were both exercised on Linux for B5. [Wheel smoke runner](../scripts/smoke_wheel.py)

## Reproduce a capture fixture

Generate a pcap or pcapng in a temporary location with the same fixture builder used by backend tests. The example commands below use a POSIX shell.

```sh
uv run python backend/tests/capture_fixture.py /tmp/airhandshake-example.pcap
uv run python backend/tests/capture_fixture.py /tmp/airhandshake-example.pcapng
```

The fixture models an AP and station using synthetic identities and placeholder integrity fields. It exercises capture reading and handshake evidence, with no credential material. Open each output in the local workbench to compare frame roles and source metadata. [Fixture generator](../backend/tests/capture_fixture.py)

On Debian 13 with TShark 4.4.19, each default fixture yielded seven scanned frames and one complete attempt with no parser limitations. The application preserved the same frame numbers and counters in both formats. Use the following command to inspect the underlying TShark results.

```sh
tshark -n -r /tmp/airhandshake-example.pcap -Y eapol -T fields \
  -e frame.number -e wlan_rsna_eapol.keydes.msgnr -e eapol.keydes.replay_counter
```

| Frame | TShark role hint | Replay counter |
| --- | --- | --- |
| 4 | M1 | `9007199254740993` |
| 5 | M2 | `9007199254740993` |
| 6 | M3 | `9007199254740995` |
| 7 | M4 | `9007199254740995` |

## Audit performance measurement

We compared two fresh processes on Linux 6.18.64 x86_64, AMD EPYC 9V74, Python 3.12 and TShark 4.4.19. Each uploaded the same 5,400,881-byte pcap generated with `make_busy_capture(path, "protected", 50000)`. The capture has three management frames, 50,000 synthetic protected-data records, and a late four-message exchange. Both runs used the real TShark parser through FastAPI `TestClient`. We timed startup, upload, analysis and SQLite indexing, and measured `index.sqlite3` before deleting the temporary session. [Fixture generator](../backend/tests/capture_fixture.py)

| Metric | Baseline `3e8105a` | After A1, A2 and B3 |
| --- | ---: | ---: |
| Processed frames | 50,000 | 50,007 |
| Retained evidence | 50,000 | 8 |
| Complete exchanges | 0 | 1 |
| Job result | `partial` with `RELATED_FRAME_LIMIT` | `ready` |
| Startup and capability probe | 1.547 s | 1.405 s |
| Upload, parse, reconstruction and SQLite | 6.351 s | 1.815 s |
| Total | 7.898 s | 3.220 s |
| Python peak RSS | 474,796 KiB | 53,968 KiB |
| Largest TShark child peak RSS | 160,728 KiB | 160,356 KiB |
| SQLite index file | 70,967,296 bytes | 53,248 bytes |

Peak RSS figures are per-process measurements from Linux `getrusage`. The child measurement includes the capability probe. This comparison is one run per revision on a synthetic input. Keeping the unfiltered TShark record stream preserves frame numbering and progress.

Separate A1 regression fixtures with 60,000 synthetic protected records and 260,000 ACK records scanned 60,007 and 260,007 frames respectively. Each finished `ready` with one complete attempt. The jobs retained eight and seven evidence records respectively. A lowered soft-cap test scans all 19 frames and preserves a complete late exchange while reporting `partial` with 12 omitted evidence records. A separate hard-cap test stops after six frames with `RELATED_FRAME_HARD_LIMIT`. [API regression tests](../backend/tests/test_local_api.py) · [Parser tests](../backend/tests/test_parser.py)

## Historical parser baseline

On the Debian 13 development environment with an AMD EPYC 9V74 CPU, Python 3.12.14 and TShark 4.4.19, the parser and domain analysis took **3.35 s** for a 2,800,928-byte pcapng fixture. The fixture uses 25,000 copies of the default beacon followed by the other six frames in the complete sample. The run scanned 25,006 frames and found four EAPOL events in one complete attempt. Linux `getrusage` reported peak RSS of 147.1 MiB for Python and 155.7 MiB for the largest reaped TShark child. These are per-process peaks. The time covers capability probing, capture parsing and attempt reconstruction.

## Linux verification for this audit

On Debian 13, all 96 backend tests passed with real TShark 4.4.19 under each of CPython 3.11.18, 3.12.14 and 3.13.5. The locked Python and npm installs, Ruff, all 25 frontend tests, both production builds, `actionlint`, and regeneration of both JSON schemas and frontend types passed. A fresh wheel installation served the homepage, JavaScript, CSS and fonts.

The standard `uv run playwright install chromium` command returned HTTP 403 when downloading the pinned Chrome for Testing 159.0.8154.6 (Playwright revision 1255). The published environment network policy also blocked the official Microsoft image layer. The subsequent default browser run reported four setup errors because its headless shell was missing. A separate run with `AIRHANDSHAKE_CHROMIUM=/usr/bin/chromium` and `AIRHANDSHAKE_REQUIRE_TSHARK=1 uv run pytest e2e` passed all four cases on system Chromium 156.0.8078.79. It covered pcap/pcapng import through report download and deletion, and the isolated static demo at desktop and mobile widths.

## Platform status

| Platform | Verification status |
| --- | --- |
| Debian 13 x86_64 | CPython 3.11.18, 3.12.14 and 3.13.5 passed the full backend suite. The system Chromium end-to-end run passed. The pinned browser download remains blocked as described above. |
| Windows 11 x64 | **未验证** on physical Windows hardware. CI is configured to exercise TShark discovery and the browserless executable/API path. Windows default-browser handoff and antivirus behavior on actual hardware require the manual checklist. |
| macOS on Apple Silicon | **未验证** on physical macOS hardware. CI is configured to exercise TShark and the browserless executable/API path. Default-browser handoff on physical Apple Silicon requires the manual checklist. |
| Real wireless hardware | **未验证** here. No private hardware capture was available in the development environment. |

Protocol, parser, API and browser checks use synthetic samples. MIC acceptance is limited to the fixed lesson on client-side and AP-side evidence. The design cases for executable candidate verification are outside this implementation’s scope.

## Windows 11 and macOS manual checklist

Run separately on Windows 11 x64 and macOS on Apple Silicon. Record the OS build, architecture, Python version, TShark version and package source. Use the packaged wheel for one run and keep the capture private.

- [ ] Start AirHandshake normally from a user directory with Chinese characters and spaces. On Windows, install Wireshark to its default location and verify discovery with TShark absent from `PATH`.
- [ ] Verify the default browser opens the authenticated workbench, the fragment disappears after startup, and a fresh launch works after closing the page. This step covers the real default-browser handoff.
- [ ] Import both pcap and pcapng, including a file with Chinese characters, spaces, a single quote, and a literal `$()` in its name. Select frames and compare evidence with Wireshark.
- [ ] Cancel while a longer capture is parsing. Verify the stopped job, the TShark process exit, and removal of the temporary upload. Test deletion and restart after a transient file lock on Windows.
- [ ] Export Markdown and JSON, verify the selected attempt and public aliases, and delete the capture. Open all three synthetic demos and the fixed MIC lesson after testing local mode.
- [ ] Hold the default port open, launch without `--port`, and verify the fallback URL works. Repeat with an explicit occupied port and check the short error message.

## Private hardware capture plan

Use a separate capture per scenario on your own lab AP. Compare the Wireshark `eapol` display-filter results with AirHandshake frame by frame. Record frame numbers, roles, retransmission markers, gaps and any follow-up observation. Compare each station’s frame sequence independently.

1. Reconnect one client using its normal stored Wi-Fi settings and look for a complete M1–M4 attempt.
2. Enter an incorrect password once through that device’s normal Wi-Fi settings. Record the observed sequence and missing stages without using frame completeness to diagnose the password.
3. Reconnect two owned devices around the same time and compare their separate attempt lists.
4. Disconnect and reconnect one device through its normal Wi-Fi settings. Verify the observed disconnect and new attempt stay distinct.

Use synthetic inputs for shared reproductions and report only anonymous observations from physical captures. [Public report contents](PRIVACY.md)

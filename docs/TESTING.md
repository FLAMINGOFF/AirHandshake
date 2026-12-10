# Testing AirHandshake

## Run the checks

Install the local dependencies, put `tshark` on `PATH`, and run these commands from the repository root. [Local setup](../README.md#run-on-your-computer)

```sh
uv sync --locked --dev
uv run ruff check backend e2e scripts
uv run pytest
npm ci --prefix apps/web
npm test --prefix apps/web
npm run build:local --prefix apps/web
npm run build:demo --prefix apps/web -- --outDir dist-demo
uv run playwright install chromium
uv run pytest e2e -q
```

The browser suite uses the local build in `apps/web/dist` and the demo build in `apps/web/dist-demo`. You can point the runner at an installed Chromium by setting `AIRHANDSHAKE_CHROMIUM` to the executable path.

To export the authenticated API schema and the local public report schema from their Python models, run `uv run python scripts/export_schemas.py <output-directory>`.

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

| Metric | Baseline `3e8105a` | Local A1/A2/B3 benchmark snapshot `8308999` |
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

## Platform status

| Platform | Verification status |
| --- | --- |
| Debian 13, Python 3.12.14, Node.js 24.22.3, TShark 4.4.19 | 43 backend, four Vitest, and four Chromium checks passed. The browser checks covered pcap and pcapng import through report download and deletion, plus the isolated static demo at desktop and mobile widths. Both Vite builds and the workflow syntax check passed. |
| Windows 11 x64 | Native install and cancellation verification pending. |
| macOS on Apple Silicon | Native install and cancellation verification pending. |
| Real wireless hardware | Validation with a private hardware capture pending. |

Protocol, parser, API and browser checks use synthetic samples. MIC acceptance is limited to the fixed lesson on client-side and AP-side evidence. The design cases for executable candidate verification are outside this implementation’s scope.

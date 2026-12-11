# AirHandshake

[简体中文](README.zh-CN.md)

AirHandshake is a local-first Wi-Fi handshake visualizer for learning from your own lab captures. Import a saved capture, select an access point and station, and trace handshake observations back to their original frame numbers.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/workbench-dark.png">
  <img alt="AirHandshake workbench with the four-message synthetic exchange and frame 124 selected" src="docs/workbench.png">
</picture>

## Run on your computer

Install Python 3.11 or later and TShark. Use a current Wireshark release. The minimum recommended versions are **4.4.20** on the 4.4 branch and **4.6.10** on the 4.6 branch. On Linux, update through your distribution or the Wireshark stable repository. On Windows, select TShark in the current Wireshark installer. On macOS, update the app bundle or the Homebrew `wireshark` package. [Download Wireshark](https://www.wireshark.org/download.html) · [Wireshark security advisories](https://www.wireshark.org/security/)

### Install from a wheel

Install the `.whl` built for this project in your Python environment. It includes the local workbench assets and needs only Python and TShark at runtime.

```sh
python -m pip install path/to/airhandshake-0.1.0-py3-none-any.whl
python -m airhandshake
```

### Run or build from source

Install uv and Node.js 22.22.2 or a later 22.x, 24.15.0 or a later 24.x, or 26 and later, with npm. Run these commands from the repository root. [Install uv](https://docs.astral.sh/uv/getting-started/installation/)

```sh
uv sync --locked --dev
npm ci --prefix apps/web
npm run build:local --prefix apps/web
uv run airhandshake
```

To produce an installable wheel, run `uv build` after building the local frontend. The wheel appears in `dist/`.

The launcher opens the workbench at `127.0.0.1:8765` or an available loopback port if the default is busy. Import an uncompressed `.pcap` or `.pcapng` of up to 50 MiB, or open a synthetic example. After setup, local capture analysis works offline. If you refresh the page and lose your session, restart AirHandshake to open a new one.

## Explore the workbench

- **Timeline and evidence.** Select an AP, station, and handshake attempt. Step through the observed frames, inspect the classification fields, and review gaps or retry evidence.
- **Protocol learning.** Study a complete exchange, a capture with only M1 and M2, or retries across multiple attempts. A precomputed synthetic MIC trace explains client-side and AP-side evidence.
- **Candidate verification.** For a WPA2-PSK / CCMP attempt from your own lab, check up to 100 candidate passphrases against the captured MICs. Results are listed per frame and side. Candidates stay in page memory and reports omit them.
- **Report export.** Preview and download Markdown or JSON with session aliases, relative timing, evidence frame numbers, and findings.

| Capture or protocol | Analysis |
| --- | --- |
| Uncompressed pcap / pcapng with IEEE 802.11, Radiotap, PPI, or Prism | Wireless management and EAPOL observations |
| Traditional WPA2-Personal with CCMP-128 and Key Descriptor Version 2 | Evidence-based M1–M4 classification, attempt reconstruction and candidate verification |
| Partial, retried, or interleaved observations | Explicit gaps, retry markers, and ambiguous associations |
| Group key exchanges and unsupported or unconfirmed profiles | Scope and evidence details where available |
| Ethernet-only EAPOL, compressed captures, or unsupported link types | Wireless analysis unavailable |

The app observes saved packets. Candidate verification compares MICs that are already in the capture and sends nothing to the network. A client-side match alone does not confirm the AP’s passphrase. Seeing all four messages establishes capture completeness for the attempt. The connection outcome can still be unknown.

## Record a handshake in your own lab

1. In Wireshark, enable monitor mode on a supported wireless adapter and start a passive capture on the channel used by your own lab access point.
2. Use the normal Wi-Fi controls on a device you own to reconnect it to that access point.
3. Stop the capture and save it as `.pcapng`. The `eapol` display filter in Wireshark helps locate handshake observations. Import the saved capture into AirHandshake and compare the frame numbers.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| The local workbench is missing | Use a wheel with bundled assets or run `npm ci --prefix apps/web` and `npm run build:local --prefix apps/web` for a source checkout. |
| TShark is missing | The app checks `PATH` and standard Windows and macOS locations. Set `AIRHANDSHAKE_TSHARK` to the full executable path for a custom installation. |
| The app warns about an older TShark version | Update Wireshark or TShark using the relevant installer or package manager. A distribution may backport fixes without changing the upstream version reported by TShark. |
| The requested port is busy | Omitting `--port` allows the launcher to choose an available port. Use `python -m airhandshake --port 8766` to choose another port explicitly. |
| A handshake has missing, repeated, or unexpected messages | Open **常见疑问** in the workbench alongside the frame evidence. |

## Static demo

Use the same synthetic examples in a browser without Python or TShark.

```sh
npm ci --prefix apps/web
npm run dev --prefix apps/web
```

The development server prints its URL. Build the static version for GitHub Pages with `npm run build:demo --prefix apps/web -- --outDir dist-demo`. It reads its bundled examples and requires no backend.

The **Verify and build AirHandshake** workflow uploads an `airhandshake-demo` artifact after the checks pass. To publish it, a repository administrator can select **GitHub Actions** as the source under **Settings → Pages** and run the workflow on `main`. [Workflow runs](https://github.com/FLAMINGOFF/AirHandshake/actions/workflows/ci.yml)

## Development

- [Testing and platform status](docs/TESTING.md)
- [Protocol and evidence semantics](docs/PROTOCOL.md)
- [Data lifecycle and report contents](docs/PRIVACY.md)
- [API changes](docs/API_CHANGES.md)
- [Audit decisions](docs/DECISIONS.md)
- [Changelog](CHANGELOG.md)
- [Contribution guide](CONTRIBUTING.md)
- [Design specification and implementation status](docs/DESIGN.zh-CN.md)

AirHandshake is an independent learning project for reviewing lab captures. Course and certification names in the design describe its learning context.

## License

AirHandshake is available under the MIT License. [License text](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.txt)

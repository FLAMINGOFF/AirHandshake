# AirHandshake

[简体中文](README.zh-CN.md)

AirHandshake is a local-first Wi-Fi handshake visualizer for learning from your own lab captures. Import a saved capture, select an access point and station, and trace handshake observations back to their original frame numbers.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/workbench-dark.png">
  <img alt="AirHandshake workbench with the four-message synthetic exchange and frame 124 selected" src="docs/workbench.png">
</picture>

## Run on your computer

Install Python 3.11 or later, uv, Node.js 22.12 or later with npm, and Wireshark with TShark. On Linux, use your distribution’s `tshark` package. On Windows, select TShark when installing Wireshark. The app checks `PATH` and standard Windows and macOS installation locations. For a custom installation, set `AIRHANDSHAKE_TSHARK` to the full executable path before starting the app. [Install uv](https://docs.astral.sh/uv/getting-started/installation/) · [Download Wireshark](https://www.wireshark.org/download.html)

```powershell
$env:AIRHANDSHAKE_TSHARK = "$env:ProgramFiles\Wireshark\tshark.exe"
```

Run these commands from the repository root in PowerShell or your shell.

```sh
uv sync --locked --dev
npm ci --prefix apps/web
npm run build:local --prefix apps/web
uv run airhandshake
```

The launcher opens the workbench in your browser at `127.0.0.1:8765`. Import an uncompressed `.pcap` or `.pcapng` file of up to 50 MiB, or open one of the included synthetic examples. After setup, local capture analysis works offline. If you refresh the browser and lose your session, restart AirHandshake to open a new one.

## Explore the workbench

- **Timeline and evidence.** Select an AP, station, and handshake attempt. Step through the observed frames, inspect the classification fields, and review gaps or retry evidence.
- **Protocol learning.** Study a complete exchange, a capture with only M1 and M2, or retries across multiple attempts. A fixed synthetic lesson explains client-side and AP-side MIC evidence.
- **Report export.** Preview and download Markdown or JSON with session aliases, relative timing, evidence frame numbers, and findings.

| Capture or protocol | Analysis |
| --- | --- |
| Uncompressed pcap / pcapng with IEEE 802.11 or Radiotap | Wireless management and EAPOL observations |
| Traditional WPA2-Personal with CCMP-128 and Key Descriptor Version 2 | Evidence-based M1–M4 classification and attempt reconstruction |
| Partial, retried, or interleaved observations | Explicit gaps, retry markers, and ambiguous associations |
| Group key exchanges and unsupported or unconfirmed profiles | Scope and evidence details where available |
| Ethernet-only EAPOL, compressed captures, or unsupported link types | Wireless analysis unavailable |

The app observes saved packets. The MIC lesson uses fixed synthetic outcomes. Seeing all four messages establishes capture completeness for the attempt. The connection outcome can still be unknown.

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
- [Contribution guide](CONTRIBUTING.md)
- [Original design specification](AirHandshake_Project_Design_zh-CN.md)

AirHandshake is an independent learning project for reviewing lab captures. Course and certification names in the design describe its learning context.

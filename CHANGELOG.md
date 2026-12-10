# Changelog

## Unreleased

- Scan dense wireless captures past the soft evidence limit, retain protocol-critical frames, and report omitted evidence separately from scan completion. Deduplicate unchanged broadcasts and count repeated protected data observations.
- Exclude unreliable frames from session state while preserving the evidence and parser diagnostics. Record later SSID sources and ambiguities, handle directly observed pairwise rekeys, and accept PPI and Prism wireless captures.
- Report upstream TShark security advisories in the launcher and workbench. Extend the Linux Python matrix and provide automated Windows and macOS checks.
- Bundle the local workbench in the Python wheel, verify a clean installation, fall back to an available loopback port when the default is busy, and add an MIT license.
- Track local API and report schemas, generate frontend types, align report aliases, and extend browser and component coverage.
- Pin GitHub Actions by commit and track workflow, npm, and uv updates with Dependabot.
- Let an uninstalled source tree report `0+unknown` when package metadata is unavailable.
- Verify up to 100 candidate passphrases against an imported WPA2-PSK / CCMP attempt. Raw EAPOL-Key bytes come from the capture records and must agree with TShark’s fields. Readiness explains missing or ambiguous material, results stay per frame and per side, and reports summarize them without candidates. A public vector generated independently and cross-checked with TShark’s decryption backs the tests.
- Keep separate Markdown report notes outside the event table, resolve every reference in the published OpenAPI document, and export the same contract under every supported Python version.
- Check in the browser suite that the local workbench never leaves the loopback service.

The static demo keeps its precomputed MIC trace and runs no live verification. [Audit decisions](docs/DECISIONS.md) · [API changes](docs/API_CHANGES.md)

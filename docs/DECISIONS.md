# Decisions from the audit

## Scan budget and evidence retention

The 50 MiB upload cap can contain millions of short records. The scan cap is 3,300,000 records, with an additional 60-second deadline and 256 MiB decoded-output budget. The 50,000-record soft evidence limit starts dropping nonessential evidence while scanning continues. A 75,000-record hard limit bounds storage of captures rich in critical events. The job reports both the observed scan scope and omitted evidence. This keeps a late handshake visible even when a busy capture fills the initial evidence budget.

Unchanged Beacon and Probe Response observations use one representative per stream and BSSID. For an AP/STA pair, the first usable protected data frame after a relevant event can serve as follow-up evidence. Later protected frames in that interval only increase the capture-level count. [Measured results](TESTING.md)

## Frame quality and association

Frames with bad FCS, truncation or a malformed dissection remain useful for diagnosing limitations. They are excluded from session state changes and SSID or profile observations. Use the decoder’s FCS status and driver-reported Radiotap Bad FCS information when available.

An SSID can be filled after scanning from good management observations on the same stream and BSSID. Keep the source frame number and its timing relative to the exchange. When observation values disagree, retain the uncertainty. A broadcast capability alone is still insufficient to establish the negotiated profile.

## MIC teaching scope

The workbench explains client-side and AP-side evidence using fixed synthetic outcomes. A3’s proposed raw EAPOL extraction, key derivation and candidate verification of imported captures are outside the implementation. The parser keeps the structured evidence needed to observe and classify frames, and the API retains `verification_readiness: "educational_only"`. Reports of local captures use `candidate_verification: "not_performed"`.

## Dependency and distribution

An upstream TShark version below the recommended branch minimum triggers an advisory. The 4.4 and 4.6 floors are 4.4.20 and 4.6.10. Backported fixes can be present even when the reported upstream version is older. The app continues to run with that advisory displayed. [Wireshark security advisories](https://www.wireshark.org/security/)

The Python wheel includes a production local frontend build. Missing assets fail the build with the source build command. Installed users can run the workbench with Python and TShark.

The launcher binds an available loopback socket before opening the browser. For an unspecified port it uses 8765 when available and can fall back to an OS-selected port. The local Host and Origin checks use the bound port. The optional one-time short code from C9 is deferred. The existing launch fragment and memory-only browser session token remain in use while physical Windows browser handoff is still unverified.

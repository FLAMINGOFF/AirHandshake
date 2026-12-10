# Decisions from the audit

## Scan budget and evidence retention

The 50 MiB upload cap can contain millions of short records. The scan cap is 3,300,000 records, with an additional 60-second deadline and 256 MiB decoded-output budget. The 50,000-record soft evidence limit starts dropping nonessential evidence while scanning continues. A 75,000-record hard limit bounds storage of captures rich in critical events. The job reports both the observed scan scope and omitted evidence. This keeps a late handshake visible even when a busy capture fills the initial evidence budget.

Unchanged Beacon and Probe Response observations use one representative per stream and BSSID. For an AP/STA pair, the first usable protected data frame after a relevant event can serve as follow-up evidence. Later protected frames in that interval only increase the capture-level count. [Measured results](TESTING.md)

## Frame quality and association

Frames with bad FCS, truncation or a malformed dissection remain useful for diagnosing limitations. They are excluded from session state changes and SSID or profile observations. Use the decoder’s FCS status and driver-reported Radiotap Bad FCS information when available.

An SSID can be filled after scanning from good management observations on the same stream and BSSID. Keep the source frame number and its timing relative to the exchange. When observation values disagree, retain the uncertainty. A broadcast capability alone is still insufficient to establish the negotiated profile.

## Candidate verification

Candidate checks use the exact EAPOL-Key bytes from the capture records. TShark output is never reassembled into a packet. After analysis, the parse job walks the stored copy’s pcap or pcapng records in TShark’s frame numbering and skips link, 802.11 and LLC/SNAP headers by their own length fields. Each record must agree with the fields TShark decoded for the same frame. A truncated record, a length or field conflict, a protected frame or an unsupported encapsulation keeps that frame out of verification. The job reads this material before it removes the uploaded copy. The private index stores it with the analysis, and deleting the capture removes both. The TShark dissector allowlist and the production `wlan.enable_decryption:FALSE` setting are unchanged. The allowlisted dissectors do not decode Prism AVS headers, so those records yield no evidence, and the extractor refuses them as unsupported encapsulation.

An attempt is `ready` only when the profile is confirmed as `wpa2_psk_ccmp_v2`, the SSID is known and unambiguous, exactly one ANonce and one SNonce are available, and at least one MIC frame is usable. Otherwise `verification_readiness` reports `missing_material`, `ambiguous` or `unsupported` with reason codes, and no job starts. This replaces `educational_only`. Per-frame results decide each candidate’s status. M2 and M4 are client-side evidence and M3 is AP-side evidence. A candidate that matches one side but not the other is `mixed` and receives a conflict finding. Results keep the context version they used, and a changed SSID marks them stale.

A request carries at most 100 candidates in a 32 KiB body, and a job stops after 30 seconds. Candidates the job never reaches remain `not_tested` and are never counted as misses. Passphrases must have 8–63 printable ASCII characters. A 64-digit hexadecimal PSK receives its own rejection reason. Candidate text stays in the job’s arguments and the browser component’s memory. API results, errors, logs, job records, the index and reports use candidate IDs or aggregate counts. The static demo has no raw EAPOL and keeps its labeled precomputed trace.

The public vector in `fixtures/public` uses a fictitious network, locally administered addresses and a published lab passphrase. A separate generator derives its keys with the `cryptography` package, so the application’s verifier never produces the values that test it. A test enables TShark’s own 802.11 decryption on that file as a third-party check. TShark derives the expected KCK and KEK and unwraps the GTK only for the published passphrase. It derives nothing for a wrong passphrase or an altered M2 MIC. [Vector and commands](TESTING.md#candidate-verification-vector)

## Dependency and distribution

An upstream TShark version below the recommended branch minimum triggers an advisory. The 4.4 and 4.6 floors are 4.4.20 and 4.6.10. Backported fixes can be present even when the reported upstream version is older. The app continues to run with that advisory displayed. [Wireshark security advisories](https://www.wireshark.org/security/)

The Python wheel includes a production local frontend build. Missing assets fail the build with the source build command. Installed users can run the workbench with Python and TShark.

The launcher binds an available loopback socket before opening the browser. For an unspecified port it uses 8765 when available and can fall back to an OS-selected port. The local Host and Origin checks use the bound port. The optional one-time short code from C9 is deferred. The existing launch fragment and memory-only browser session token remain in use while physical Windows browser handoff is still unverified.

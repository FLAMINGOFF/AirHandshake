# Data lifecycle and public reports

The local workbench runs at `127.0.0.1`. Saved captures are uploaded from your browser to the Python process on the same computer. TShark reads each stored copy from a private temporary workspace. The static demo uses bundled synthetic examples and makes no requests to the local API.

Capture decoding uses an isolated TShark configuration directory with wireless decryption and name resolution disabled. TShark can still load installed plugins at startup. The app trusts the installed executable and its plugins.

The analysis indexes selected frame evidence. Unchanged broadcasts and repeated protected data observations can be summarized after representative frames have been retained. The workbench displays capture scope and any limits on retained evidence. For candidate verification, the private index also stores the exact EAPOL-Key bytes of each attempt’s key messages. The API, the workbench and reports never return them.

The launcher provides a one-session token in the browser URL fragment. The page removes the fragment after reading it and uses the token from memory for API calls. The service checks the local Host and requires an allowed Origin for writes. Keep the launcher URL private if you capture or record the browser startup.

Candidate passphrases go from the workbench to the local service once, in the body of the verification request. The page keeps them only in component memory and clears them when you choose another attempt, delete the capture or leave the page. The service keeps them in the running job’s memory and writes none to logs, SQLite, job records, error messages or URLs. Derived keys exist only during the comparison. Results identify candidates by their line IDs, such as `line-3`.

Deleting a capture from the workbench removes the temporary working copy, its analysis, the stored EAPOL-Key bytes and its verification results. Normal shutdown removes session data. On later startup, AirHandshake can remove marked workspaces from exited processes after 24 hours. Downloaded reports remain at the destination chosen in your browser.

Reports are built from a public schema. Typical values include aliased AP and station names, observed message labels, relative times, evidence frame numbers, diagnostic rules, and analysis limitations. The public schema has no fields for SSIDs, device addresses, absolute capture times, interface names, filesystem paths, raw EAPOL, nonces, MICs or keys. A report records whether candidate verification ran for the attempt’s current context, its overall outcome, and the side and frame numbers of any match. It omits candidate text, candidate IDs and derived keys. Preview before publishing. Frame numbers and relative timing can still be correlated with a copy of the original capture.

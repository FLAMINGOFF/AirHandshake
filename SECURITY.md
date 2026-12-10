# Reporting a security issue

If GitHub provides private vulnerability reporting for the repository, use **Security → Report a vulnerability**. Otherwise, ask the maintainer for a private channel using a public issue with a generic title and minimal detail. [AirHandshake security page](https://github.com/FLAMINGOFF/AirHandshake/security)

Include the affected revision, operating system, TShark version, impact, and a minimal synthetic example where possible. Keep private captures, exported reports containing identifying information, original SSIDs, device addresses, secrets, and launcher URLs out of public issues.

## TShark security advisories

AirHandshake flags upstream versions below 4.4.20 on the 4.4 branch and below 4.6.10 on the 4.6 branch. The version warning is advisory so distributions can keep using packages with backported fixes. [Wireshark security advisories](https://www.wireshark.org/security/)

When Wireshark publishes fixes affecting a supported stable branch, confirm the affected and fixed releases in the advisory, update `MINIMUM_PATCH` in the version policy, and update the boundary tests, README versions, and CI package source together. Check the installed version in CI logs after the update. [Version policy](backend/airhandshake/parser/security.py) · [Version tests](backend/tests/test_tshark_version.py)

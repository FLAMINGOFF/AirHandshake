# Contributing to AirHandshake

Set up the local app and run the checks for the components you change. [Local setup](README.md#run-on-your-computer) · [Testing instructions and platform status](docs/TESTING.md)

When changing packet classification or attempt grouping, include both a positive case and a counterexample. Record the relevant frame numbers, expected result, and reason for the expectation. Parser tests should pass through a real capture container and TShark.

Generate public fixtures from synthetic inputs. Record the capture format, generation command, expected observations, and tested TShark version. Keep captures from real lab hardware, private firmware or logs, MAC addresses, SSIDs, and credentials out of commits and issues.

When changing the API or demo data, update the associated TypeScript types and confirm that both builds can open an attempt and export a report. Use anonymous report JSON or synthetic frame references when filing a public bug.

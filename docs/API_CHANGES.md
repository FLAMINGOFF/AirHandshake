# Local API changes

The audit keeps the existing `/api/v1` routes and response fields. New response fields are additive. Requests still use the launcher’s loopback origin and bearer authorization. The checked-in JSON schemas describe the complete contracts. The following examples show the changed fields.

## Parsing scope and limits

`GET /api/v1/system` adds `limits.max_events_hard`. `limits.max_events` is the soft evidence limit and `limits.max_frames` is the maximum number of scanned records. Defaults are 50,000 soft evidence records, 75,000 hard evidence records, and 3,300,000 scanned records. Time and decoded-output limits still apply.

```json
{
  "limits": {
    "max_frames": 3300000,
    "max_events": 50000,
    "max_events_hard": 75000,
    "timeout_seconds": 60
  }
}
```

`GET /api/v1/jobs/{job_id}` adds `dropped_evidence_frames`, `protected_frames`, and `scan_complete` to `progress` and `processed_scope`. `GET /api/v1/captures/{capture_id}` includes the same additions under `processed_scope`. `related_frames` counts retained evidence and `dropped_evidence_frames` counts otherwise relevant noncritical frames omitted after the soft limit. `protected_frames` counts observed protected-data frames without decoded EAPOL. `scan_complete` is `null` when unknown, `true` when scanning reached the end, and `false` when scanning stopped early.

| `stop_reason` | Interpretation |
| --- | --- |
| `RELATED_FRAME_LIMIT` | The job is partial because evidence retention was curtailed. Scanning can still reach the end and find later handshakes. |
| `RELATED_FRAME_HARD_LIMIT` | The job reached the hard evidence cap and stopped scanning. |

```json
{
  "state": "partial",
  "stop_reason": "RELATED_FRAME_LIMIT",
  "processed_scope": {
    "processed_frames": 19,
    "related_frames": 7,
    "dropped_evidence_frames": 12,
    "protected_frames": 0,
    "scan_complete": true
  }
}
```

## Frame evidence

`GET /api/v1/captures/{capture_id}/frames/{frame_number}` reports `malformed` in its `fields` object. A failed checksum or driver Bad FCS indication yields `fcs_status: 0`. Damaged management frames can still be inspected by frame number. Diagnostics include the full affected frame list in the local API. The workbench displays up to 12 clickable references per diagnostic.

The parser also exposes the advertised RSN version, capabilities, group management cipher suites and ordered RSN extension octets. These public fields distinguish changes between Beacon and Probe Response observations. Missing scalar fields are null. Missing lists are empty.

```json
{
  "fields": {
    "malformed": false,
    "rsn_version": 1,
    "rsn_capabilities": 128,
    "rsn_group_management_cipher": ["00:0f:ac:6"],
    "rsn_extension_capabilities": []
  }
}
```

## SSID evidence and wireless link types

Attempt responses from `GET /api/v1/captures/{capture_id}/attempts`, `GET /api/v1/attempts/{attempt_id}`, and `PATCH /api/v1/attempts/{attempt_id}/context` add source details under `peer_context`. `ssid_source_frame_number` is nullable. `ssid_source_after_exchange` is true if that source was captured after the last exchange frame. `ssid_ambiguous` indicates conflicting values. The existing `ssid_source` values are unchanged and include `broadcast` and `user_supplied`.

Attempt findings may include `SSID_OBSERVATION_AMBIGUOUS` or `SSID_SOURCE_AFTER_EXCHANGE`. They point to the original management frame numbers. Updating the SSID context replaces the current source metadata and preserves observations recorded during analysis.

```json
{
  "peer_context": {
    "ssid_source": "broadcast",
    "ssid_source_frame_number": 14,
    "ssid_source_after_exchange": true,
    "ssid_ambiguous": false
  }
}
```

The numeric `interfaces[].link_type` values now include Prism (`119`) and PPI (`192`).

## TShark security status

`GET /api/v1/system` adds `tshark.security_status` with `ok`, `outdated`, or `unknown`, plus `tshark.security_message`. `tshark.available` continues to describe parser availability. The security status reflects the reported upstream version. A package with vendor-backported fixes may still report an older version.

```json
{
  "tshark": {
    "available": true,
    "version": "4.4.19",
    "security_status": "outdated",
    "security_message": "TShark 4.4.19 低于推荐的上游安全版本。发行版可能已回移安全补丁，请检查系统软件包的安全公告，或更新到 Wireshark 稳定版。"
  }
}
```

## Public reports

The report contract is shared with the static demo. Demo reports use `synthetic_demo` provenance and the same public aliases as the backend, such as `AP 01`, `STA 01`, and `捕获流 01`. Local reports retain `local_capture` provenance and `candidate_verification: "not_performed"`. The additive fields include `scope.selected_attempts`, `attempts[].connection_outcome`, and nullable `matching_lesson`.

```json
{
  "provenance": "local_capture",
  "scope": {"selected_attempts": 1},
  "attempts": [{"ap_alias": "AP 01", "sta_alias": "STA 01", "connection_outcome": "unknown"}],
  "candidate_verification": "not_performed",
  "matching_lesson": null
}
```

## MIC teaching and launch behavior

`verification_readiness` retains `educational_only`. The app presents the existing synthetic lesson and has no real-capture candidate verification routes. If the default port is busy, the launcher uses the actual selected port in the startup URL and Host and Origin checks. Clients should use the launcher URL for the current session.

## Regenerate contracts

```sh
uv run python scripts/export_schemas.py schemas
npm run generate:types --prefix apps/web
```

Commit the API schema, report schema, and generated TypeScript after changing a model. [OpenAPI](../schemas/openapi.json) · [Public report schema](../schemas/local-learning-report.schema.json) · [Generated TypeScript](../apps/web/src/generated/openapi.ts)

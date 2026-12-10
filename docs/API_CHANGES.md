# Local API changes

The audit keeps the existing `/api/v1` routes and response fields and adds two routes for candidate verification. New response fields are additive. The values of `verification_readiness` are the only incompatible change. Requests still use the launcher’s loopback origin and bearer authorization. The checked-in JSON schemas describe the complete contracts. The following examples show the changed fields.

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

The report contract is shared with the static demo. Demo reports use `synthetic_demo` provenance and the same public aliases as the backend, such as `AP 01`, `STA 01`, and `捕获流 01`. Local reports retain `local_capture` provenance. `candidate_verification` is `performed` once a candidate was tested for the current context of a reported attempt, and `not_performed` otherwise. The additive fields include `scope.selected_attempts`, `attempts[].connection_outcome`, `attempts[].verification`, and nullable `matching_lesson`. [Verification summary](#candidate-verification)

```json
{
  "provenance": "local_capture",
  "scope": {"selected_attempts": 1},
  "attempts": [{"ap_alias": "AP 01", "sta_alias": "STA 01", "connection_outcome": "unknown"}],
  "candidate_verification": "not_performed",
  "matching_lesson": null
}
```

## Candidate verification

Attempt responses report `verification_readiness` as `ready`, `missing_material`, `ambiguous` or `unsupported`. The former `educational_only` value is gone. The new `verification_detail` object lists reason codes, missing and ambiguous material, and the material status of each key message. It contains no nonces, MICs or raw bytes. Saving an SSID context recomputes both fields and replaces the attempt’s `VERIFY_*` findings.

```json
{
  "context_version": 1,
  "verification_readiness": "missing_material",
  "verification_detail": {
    "profile_id": "wpa2_psk_ccmp_v2",
    "reason_codes": ["VERIFY_MATERIAL_MISSING"],
    "missing": ["snonce"],
    "ambiguous": [],
    "frames": [
      {"frame_number": 4, "role": "M3", "side": "ap", "material": "usable", "uses": ["anonce", "mic"]},
      {"frame_number": 5, "role": "M4", "side": "client", "material": "usable", "uses": ["mic"]}
    ]
  }
}
```

| Field | Values |
| --- | --- |
| `reason_codes` | `VERIFY_PROFILE_UNSUPPORTED`, `VERIFY_PROFILE_UNCONFIRMED`, `VERIFY_MATERIAL_AMBIGUOUS`, `VERIFY_MATERIAL_MISSING`, `VERIFY_FRAME_MATERIAL_LIMITED` |
| `missing`, `ambiguous` | `ssid`, `anonce`, `snonce`, `eapol`, `profile`, `association` |
| `frames[].material` | `usable`, `integrity_limited`, `unmapped`, `unsupported_encapsulation`, `protected`, `truncated`, `length_conflict`, `field_conflict` |
| `frames[].uses` | `anonce`, `snonce`, `mic` |

`POST /api/v1/attempts/{attempt_id}/verification-jobs` starts a verification with the same authorization and Origin checks as other writes. The body carries the attempt’s current `context_version` and 1–100 candidates. The client chooses each `candidate_id` from 1–32 letters, digits, `_` or `-`. A passphrase has 8–63 printable ASCII characters. The JSON body is limited to 32 KiB. The service answers 202 with a `job_id`. Responses, errors, logs, job records, the index and reports never contain candidate text.

```json
{
  "context_version": 1,
  "candidates": [
    {"candidate_id": "line-1", "passphrase": "airhandshake-public-lab"},
    {"candidate_id": "line-2", "passphrase": "airhandshake-wrong-guess"}
  ]
}
```

| Status | `code` | `details` |
| --- | --- | --- |
| 409 | `CONTEXT_CHANGED` | Current `context_version`, `readiness`, `reason_codes`, `missing` and `ambiguous` |
| 409 | `VERIFY_NOT_READY` | The same fields as `CONTEXT_CHANGED` |
| 413 | `REQUEST_SIZE_LIMIT` | Empty |
| 422 | `CANDIDATE_ID_DUPLICATE` | `candidate_ids` |
| 422 | `CANDIDATE_INVALID` | `candidates[]` with `candidate_id` and `reason`: `CANDIDATE_RAW_PSK_UNSUPPORTED`, `CANDIDATE_CHARACTERS` or `CANDIDATE_LENGTH` |
| 422 | `INVALID_INPUT` | Empty, for malformed JSON, unknown fields or a list outside 1–100 |
| 429 | `QUEUE_FULL` | Empty |

```json
{
  "code": "CANDIDATE_INVALID",
  "message": "部分候选不符合输入要求：需为 8–63 个可打印 ASCII 字符，暂不支持 64 位十六进制 PSK。",
  "details": {
    "candidates": [
      {"candidate_id": "line-1", "reason": "CANDIDATE_LENGTH"},
      {"candidate_id": "line-2", "reason": "CANDIDATE_RAW_PSK_UNSUPPORTED"}
    ]
  },
  "retryable": false
}
```

Verification jobs use `kind: "verify"`, the `verifying` state and `verification_progress` with `candidate_count` and `tested_count`. A job ends `ready`, `partial` with `stop_reason: "VERIFY_TIME_LIMIT"` after 30 seconds, or `cancelled`. Each of these sets `result_ref.verification_id`. A job that reaches the time limit before finishing any candidate fails with `VERIFY_TIME_LIMIT`.

`GET /api/v1/verifications/{verification_id}` returns the result. `candidates[].per_frame_results` is authoritative. `status` summarizes it as `matched`, `not_matched`, `mixed`, `not_verifiable`, `not_tested` or `cancelled`. `untested_candidate_ids` lists the candidates the job never reached. `context_current` turns false after the attempt’s SSID context changes. `notice` holds the fixed sentence used when every tested candidate misses.

```json
{
  "context_version": 1,
  "context_current": true,
  "state": "ready",
  "stop_reason": null,
  "selected_frames": [
    {"frame_number": 5, "role": "M2", "side": "client"},
    {"frame_number": 6, "role": "M3", "side": "ap"},
    {"frame_number": 7, "role": "M4", "side": "client"}
  ],
  "candidate_count": 2,
  "tested_count": 2,
  "untested_candidate_ids": [],
  "candidates": [
    {
      "candidate_id": "line-1",
      "status": "matched",
      "evidence_sides": ["client", "ap"],
      "per_frame_results": [
        {"frame_number": 5, "role": "M2", "side": "client", "result": "matched"},
        {"frame_number": 6, "role": "M3", "side": "ap", "result": "matched"},
        {"frame_number": 7, "role": "M4", "side": "client", "result": "matched"}
      ]
    }
  ],
  "notice": null
}
```

Reports add `attempts[].verification`. It summarizes the results for the attempt’s current context and omits candidate IDs and text.

```json
{
  "candidate_verification": "performed",
  "attempts": [
    {
      "verification": {
        "readiness": "ready",
        "performed": true,
        "outcome": "matched",
        "tested_candidates": 2,
        "untested_candidates": 0,
        "matched_sides": ["client", "ap"],
        "matched_frames": [
          {"frame_number": 5, "side": "client"},
          {"frame_number": 6, "side": "ap"},
          {"frame_number": 7, "side": "client"}
        ],
        "missing_material": []
      }
    }
  ]
}
```

## Launch behavior

If the default port is busy, the launcher uses the actual selected port in the startup URL and Host and Origin checks. Clients should use the launcher URL for the current session.

## Regenerate contracts

```sh
uv run python scripts/export_schemas.py schemas
npm run generate:types --prefix apps/web
```

Commit the API schema, report schema, and generated TypeScript after changing a model. Error responses name their descriptions explicitly, so every supported Python version exports the same files. Python 3.13 renamed the standard 413 and 422 reason phrases. [OpenAPI](../schemas/openapi.json) · [Public report schema](../schemas/local-learning-report.schema.json) · [Generated TypeScript](../apps/web/src/generated/openapi.ts)

"""Candidate verification through the local API, using the independently generated vector."""

from __future__ import annotations

import json
import logging
import struct
from itertools import chain, repeat
from pathlib import Path
from threading import Event
from time import monotonic, sleep

import pytest
from airhandshake.api import create_app
from airhandshake.crypto import verify as verifier
from airhandshake.parser import probe_capabilities
from fastapi.testclient import TestClient
from public_vector import CAPTURE, PASSPHRASE, SSID, WRONG_PASSPHRASE, vector

ORIGIN = "http://127.0.0.1:8765"
TOKEN = "private-test-token"
READ = {"Authorization": f"Bearer {TOKEN}"}
WRITE = {**READ, "Origin": ORIGIN}
TERMINAL = {"ready", "partial", "failed", "cancelled"}
MANAGEMENT = ["beacon", "association_request", "association_response"]
ALL_MISSED = "本次测试的候选均未匹配所选报文。该结果不评价其他候选，也不证明口令安全。"


@pytest.fixture
def client():
    if not probe_capabilities().available:
        pytest.skip("TShark is not available")
    with TestClient(create_app(token=TOKEN), base_url=ORIGIN) as local:
        yield local


def poll(client: TestClient, job_id: str, *, timeout: float = 15) -> dict:
    end = monotonic() + timeout
    while monotonic() < end:
        response = client.get(f"/api/v1/jobs/{job_id}", headers=READ)
        assert response.status_code == 200
        if response.json()["state"] in TERMINAL:
            return response.json()
        sleep(0.01)
    pytest.fail("Local job did not terminate")


def capture_bytes(roles, *, client_passphrase=PASSPHRASE, edit=None) -> bytes:
    records = []
    for name, frame in vector.wireless_frames(client_passphrase=client_passphrase):
        if name in roles:
            records.append(vector.radiotap_with_fcs(edit(frame) if edit else frame))
    return vector.pcapng(records)


def upload(client: TestClient, tmp_path: Path, data: bytes, name: str = "lab.pcapng"):
    path = tmp_path / name
    path.write_bytes(data)
    response = client.post(
        "/api/v1/captures", headers=WRITE, files={"file": (name, path.read_bytes())}
    )
    assert response.status_code == 202, response.text
    capture_id, job_id = response.json().values()
    assert poll(client, job_id)["state"] == "ready"
    page = client.get(f"/api/v1/captures/{capture_id}/attempts", headers=READ).json()
    return capture_id, page["items"]


def start(client: TestClient, attempt: dict, candidates, *, version: int | None = None):
    return client.post(
        f"/api/v1/attempts/{attempt['attempt_id']}/verification-jobs",
        headers=WRITE,
        json={
            "context_version": attempt["context_version"] if version is None else version,
            "candidates": [
                {"candidate_id": candidate_id, "passphrase": passphrase}
                for candidate_id, passphrase in candidates
            ],
        },
    )


def finish(client: TestClient, response) -> tuple[dict, dict]:
    assert response.status_code == 202, response.text
    job = poll(client, response.json()["job_id"])
    verification_id = job["result_ref"]["verification_id"]
    result = client.get(f"/api/v1/verifications/{verification_id}", headers=READ)
    assert result.status_code == 200, result.text
    return job, result.json()


def verify(client: TestClient, attempt: dict, candidates) -> dict:
    job, result = finish(client, start(client, attempt, candidates))
    assert job["kind"] == "verify" and job["state"] == "ready", job
    return result


def export(client: TestClient, capture_id: str, format_: str, attempt_id: str) -> str:
    response = client.post(
        f"/api/v1/captures/{capture_id}/reports",
        headers=WRITE,
        json={"format": format_, "attempt_id": attempt_id},
    )
    assert response.status_code == 202, response.text
    job = poll(client, response.json()["job_id"])
    assert job["state"] == "ready", job
    download = client.get(
        f"/api/v1/reports/{job['result_ref']['report_id']}/download", headers=READ
    )
    assert download.status_code == 200
    return download.text


def statuses(result: dict) -> list[str]:
    return [candidate["status"] for candidate in result["candidates"]]


def test_public_vector_matches_only_the_published_passphrase(client, tmp_path):
    """A14 and A30: a fixed independent vector passes and fails as expected."""
    capture_id, (attempt,) = upload(client, tmp_path, CAPTURE.read_bytes())
    assert attempt["observation_status"] == "complete"
    assert attempt["verification_readiness"] == "ready"
    detail = attempt["verification_detail"]
    assert detail["profile_id"] == "wpa2_psk_ccmp_v2"
    assert (detail["reason_codes"], detail["missing"], detail["ambiguous"]) == ([], [], [])
    assert [(item["role"], item["material"], item["uses"]) for item in detail["frames"]] == [
        ("M1", "usable", ["anonce"]),
        ("M2", "usable", ["snonce", "mic"]),
        ("M3", "usable", ["anonce", "mic"]),
        ("M4", "usable", ["mic"]),
    ]
    assert not [item for item in attempt["findings"] if item["rule_id"].startswith("VERIFY_")]

    response = start(
        client, attempt, [("cand-right", PASSPHRASE), ("cand-wrong", WRONG_PASSPHRASE)]
    )
    job, result = finish(client, response)
    assert job["kind"] == "verify" and job["state"] == "ready"
    assert job["verification_progress"] == {"candidate_count": 2, "tested_count": 2}
    assert job["result_ref"] == {"verification_id": result["verification_id"]}
    assert (result["context_version"], result["context_current"]) == (1, True)
    assert statuses(result) == ["matched", "not_matched"]
    assert result["candidates"][0]["evidence_sides"] == ["client", "ap"]
    assert [(item["frame_number"], item["side"]) for item in result["selected_frames"]] == [
        (5, "client"),
        (6, "ap"),
        (7, "client"),
    ]
    assert (result["tested_count"], result["untested_candidate_ids"]) == (2, [])

    report = json.loads(export(client, capture_id, "json", attempt["attempt_id"]))
    assert report["candidate_verification"] == "performed"
    assert report["attempts"][0]["verification"] == {
        "readiness": "ready",
        "performed": True,
        "outcome": "matched",
        "tested_candidates": 2,
        "untested_candidates": 0,
        "matched_sides": ["client", "ap"],
        "matched_frames": [
            {"frame_number": 5, "side": "client"},
            {"frame_number": 6, "side": "ap"},
            {"frame_number": 7, "side": "client"},
        ],
        "missing_material": [],
    }
    markdown = export(client, capture_id, "markdown", attempt["attempt_id"])
    assert "有候选与客户端发出的第 5、7 帧 MIC 匹配。" in markdown
    assert "有候选与 AP 发出的第 6 帧 MIC 匹配。" in markdown
    for text in (json.dumps(result), json.dumps(report), markdown):
        for private in (PASSPHRASE, WRONG_PASSPHRASE):
            assert private not in text
    for text in (json.dumps(report), markdown):
        assert "cand-right" not in text and "cand-wrong" not in text


def test_m1_m2_capture_checks_client_side_and_stays_partial(client, tmp_path):
    """A03."""
    _, (attempt,) = upload(client, tmp_path, capture_bytes([*MANAGEMENT, "M1", "M2"]))
    assert attempt["observation_status"] == "partial"
    assert attempt["verification_readiness"] == "ready"
    result = verify(client, attempt, [("right", PASSPHRASE)])
    (candidate,) = result["candidates"]
    assert candidate["status"] == "matched" and candidate["evidence_sides"] == ["client"]
    assert [item["role"] for item in candidate["per_frame_results"]] == ["M2"]
    assert any("客户端" in item for item in result["limitations"])


def test_client_typed_wrong_passphrase_is_client_side_evidence_only(client, tmp_path):
    """A04: the wrong client passphrase matches M2, without any claim about the AP."""
    data = capture_bytes([*MANAGEMENT, "M1", "M2"], client_passphrase=WRONG_PASSPHRASE)
    capture_id, (attempt,) = upload(client, tmp_path, data)
    result = verify(client, attempt, [("typed", WRONG_PASSPHRASE), ("network", PASSPHRASE)])
    assert statuses(result) == ["matched", "not_matched"]
    assert result["candidates"][0]["evidence_sides"] == ["client"]
    markdown = export(client, capture_id, "markdown", attempt["attempt_id"])
    assert "客户端发出的第 5 帧" in markdown
    assert "不能确认 AP 侧" in markdown
    assert all("恢复" not in text for text in (markdown, json.dumps(result)))


def test_m2_m3_capture_separates_station_and_access_point_evidence(client, tmp_path):
    """A05."""
    _, (attempt,) = upload(client, tmp_path, capture_bytes([*MANAGEMENT, "M2", "M3"]))
    assert [event["role"] for event in attempt["events"]] == ["M2", "M3"]
    assert attempt["verification_readiness"] == "ready"
    result = verify(client, attempt, [("right", PASSPHRASE)])
    (candidate,) = result["candidates"]
    assert [
        (item["role"], item["side"], item["result"]) for item in candidate["per_frame_results"]
    ] == [
        ("M2", "client", "matched"),
        ("M3", "ap", "matched"),
    ]


def test_m3_m4_capture_reports_missing_snonce_not_a_failed_guess(client, tmp_path):
    """A06."""
    _, (attempt,) = upload(client, tmp_path, capture_bytes([*MANAGEMENT, "M3", "M4"]))
    assert attempt["verification_readiness"] == "missing_material"
    assert attempt["verification_detail"]["missing"] == ["snonce"]
    (finding,) = [
        item for item in attempt["findings"] if item["rule_id"] == "VERIFY_MATERIAL_MISSING"
    ]
    assert finding["missing_evidence"] == ["SNonce"]
    refused = start(client, attempt, [("right", PASSPHRASE)])
    assert refused.status_code == 409
    error = refused.json()
    assert error["code"] == "VERIFY_NOT_READY"
    assert error["details"]["readiness"] == "missing_material"
    assert error["details"]["reason_codes"] == ["VERIFY_MATERIAL_MISSING"]
    assert not [job for job in client.app.state.jobs.jobs.values() if job.kind == "verify"]


def test_truncated_key_record_cannot_be_verified(client, tmp_path):
    """A13: a cut M2 never produces a not_matched result."""
    path = tmp_path / "cut-m2.pcap"
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, 127))
        for index, (role, frame) in enumerate(vector.wireless_frames()):
            record = vector.radiotap_with_fcs(frame)
            data = record[:110] if role == "M2" else record
            stream.write(struct.pack("<IIII", 1_800_000_000, index, len(data), len(record)))
            stream.write(data)
    _, attempts = upload(client, tmp_path, path.read_bytes(), "cut-m2.pcap")
    assert attempts and all(item["verification_readiness"] != "ready" for item in attempts)
    for attempt in attempts:
        refused = start(client, attempt, [("right", PASSPHRASE)])
        assert refused.status_code == 409 and refused.json()["code"] == "VERIFY_NOT_READY"
    assert not [job for job in client.app.state.jobs.jobs.values() if job.kind == "verify"]


def test_rewritten_identity_keeps_old_mic_from_matching(client, tmp_path):
    """A15: rewriting the SSID or a MAC without new MICs is a negative case."""
    renamed = SSID[:-1] + b"X"
    data = capture_bytes(
        [*MANAGEMENT, "M1", "M2", "M3", "M4"], edit=lambda frame: frame.replace(SSID, renamed)
    )
    _, (attempt,) = upload(client, tmp_path, data, "renamed.pcapng")
    assert attempt["peer_context"]["ssid_hex"] == renamed.hex()
    result = verify(client, attempt, [("right", PASSPHRASE)])
    assert statuses(result) == ["not_matched"] and result["notice"] == ALL_MISSED

    corrected = client.patch(
        f"/api/v1/attempts/{attempt['attempt_id']}/context",
        headers=WRITE,
        json={"base_context_version": 1, "ssid_hex": SSID.hex()},
    ).json()
    assert corrected["verification_readiness"] == "ready"
    assert statuses(verify(client, corrected, [("right", PASSPHRASE)])) == ["matched"]

    station = bytes.fromhex(vector.STA.hex())
    other = bytes.fromhex("02a14e000009")
    data = capture_bytes(
        [*MANAGEMENT, "M1", "M2", "M3", "M4"], edit=lambda frame: frame.replace(station, other)
    )
    _, (attempt,) = upload(client, tmp_path, data, "rewritten-mac.pcapng")
    assert attempt["peer_context"]["sta"] == other.hex(":")
    assert statuses(verify(client, attempt, [("right", PASSPHRASE)])) == ["not_matched"]


def test_client_match_with_access_point_mismatch_is_reported_as_conflict(client, tmp_path):
    """A28."""
    data = capture_bytes([*MANAGEMENT, "M1", "M2", "M3"], client_passphrase=WRONG_PASSPHRASE)
    capture_id, (attempt,) = upload(client, tmp_path, data)
    result = verify(client, attempt, [("typed", WRONG_PASSPHRASE)])
    (candidate,) = result["candidates"]
    assert candidate["status"] == "mixed"
    assert [(item["side"], item["result"]) for item in candidate["per_frame_results"]] == [
        ("client", "matched"),
        ("ap", "not_matched"),
    ]
    assert candidate["evidence_sides"] == ["client"]
    assert [item["rule_id"] for item in result["findings"]] == ["CANDIDATE_MIC_EVIDENCE_CONFLICT"]
    report = json.loads(export(client, capture_id, "json", attempt["attempt_id"]))
    assert report["attempts"][0]["verification"]["outcome"] == "mixed"
    assert "证据冲突" in export(client, capture_id, "markdown", attempt["attempt_id"])


def test_results_stay_bound_to_their_context_version(client, tmp_path):
    """A29."""
    capture_id, (attempt,) = upload(client, tmp_path, CAPTURE.read_bytes())
    response = start(client, attempt, [("right", PASSPHRASE)])
    changed = client.patch(
        f"/api/v1/attempts/{attempt['attempt_id']}/context",
        headers=WRITE,
        json={"base_context_version": 1, "ssid_hex": b"Other Lab".hex()},
    )
    assert changed.status_code == 200
    updated = changed.json()
    assert updated["context_version"] == 2
    assert updated["verification_readiness"] == "ready"
    job, old = finish(client, response)
    assert job["state"] == "ready"
    assert (old["context_version"], old["context_current"]) == (1, False)
    assert statuses(old) == ["matched"]

    stale = start(client, attempt, [("right", PASSPHRASE)], version=1)
    assert stale.status_code == 409
    assert stale.json()["code"] == "CONTEXT_CHANGED"
    assert stale.json()["details"]["context_version"] == 2
    assert stale.json()["details"]["readiness"] == "ready"

    fresh = verify(client, updated, [("right", PASSPHRASE)])
    assert fresh["context_version"] == 2 and statuses(fresh) == ["not_matched"]
    report = json.loads(export(client, capture_id, "json", attempt["attempt_id"]))
    assert report["attempts"][0]["context_version"] == 2
    assert report["attempts"][0]["verification"]["outcome"] == "not_matched"
    assert report["attempts"][0]["verification"]["tested_candidates"] == 1


def test_time_limit_leaves_the_rest_of_the_list_not_tested(client, tmp_path, monkeypatch):
    """A31."""
    _, (attempt,) = upload(client, tmp_path, CAPTURE.read_bytes())
    clock = chain([0.0, 0.0, 10.0], repeat(31.0))
    monkeypatch.setattr("airhandshake.jobs.monotonic", lambda: next(clock))
    candidates = [(f"c{index}", f"{WRONG_PASSPHRASE}-{index}") for index in range(100)]
    job, result = finish(client, start(client, attempt, candidates))
    assert job["state"] == "partial" and job["stop_reason"] == "VERIFY_TIME_LIMIT"
    assert job["verification_progress"] == {"candidate_count": 100, "tested_count": 2}
    assert result["tested_count"] == 2
    assert result["untested_candidate_ids"] == [f"c{index}" for index in range(2, 100)]
    assert statuses(result) == ["not_matched"] * 2 + ["not_tested"] * 98
    (finding,) = result["findings"]
    assert finding["summary"].startswith("2 个候选")


def test_cancelling_a_running_verification_keeps_finished_results(client, tmp_path, monkeypatch):
    _, (attempt,) = upload(client, tmp_path, CAPTURE.read_bytes())
    entered, release = Event(), Event()
    derive = verifier.derive_pmk

    def held(passphrase: str, ssid: bytes) -> bytes:
        if not entered.is_set():
            entered.set()
            assert release.wait(timeout=5)
        return derive(passphrase, ssid)

    monkeypatch.setattr(verifier, "derive_pmk", held)
    response = start(
        client, attempt, [("a", PASSPHRASE), ("b", WRONG_PASSPHRASE), ("c", WRONG_PASSPHRASE)]
    )
    assert response.status_code == 202
    job_id = response.json()["job_id"]
    try:
        assert entered.wait(timeout=5)
        cancelling = client.delete(f"/api/v1/jobs/{job_id}", headers=WRITE).json()
        assert cancelling["state"] == "verifying" and cancelling["cancel_requested"] is True
    finally:
        release.set()
    job = poll(client, job_id)
    assert job["state"] == "cancelled"
    result = client.get(
        f"/api/v1/verifications/{job['result_ref']['verification_id']}", headers=READ
    ).json()
    assert statuses(result) == ["matched", "cancelled", "cancelled"]
    assert result["untested_candidate_ids"] == ["b", "c"]


def test_invalid_requests_never_echo_candidate_text(client, tmp_path):
    _, (attempt,) = upload(client, tmp_path, CAPTURE.read_bytes())
    secret = "Echo-Probe-81c7d0"
    path = f"/api/v1/attempts/{attempt['attempt_id']}/verification-jobs"
    rejected = [
        start(client, attempt, [("bad", secret + "\t")]),
        start(client, attempt, [("raw", "ab" * 32)]),
        start(client, attempt, [("short", "1234567")]),
        start(client, attempt, [("same", secret), ("same", secret)]),
        start(client, attempt, [("bad id!", secret)]),
        start(client, attempt, [(f"c{index}", secret) for index in range(101)]),
        start(client, attempt, []),
        start(client, attempt, [("zero", secret)], version=0),
        client.post(
            path,
            headers=WRITE,
            json={
                "context_version": 1,
                "candidates": [{"candidate_id": "x", "passphrase": secret}],
                "rules": "mask",
            },
        ),
        client.post(path, headers=WRITE, content=json.dumps({"context_version": 1})),
        client.post(
            path,
            headers=WRITE,
            json={
                "context_version": 1,
                "candidates": [
                    {"candidate_id": f"c{i}", "passphrase": secret * 20} for i in range(120)
                ],
            },
        ),
    ]
    assert [response.status_code for response in rejected] == [422] * 10 + [413]
    codes = [response.json()["code"] for response in rejected]
    assert codes[:4] == [
        "CANDIDATE_INVALID",
        "CANDIDATE_INVALID",
        "CANDIDATE_INVALID",
        "CANDIDATE_ID_DUPLICATE",
    ]
    assert [
        item["details"] for item in (rejected[0].json(), rejected[1].json(), rejected[2].json())
    ] == [
        {"candidates": [{"candidate_id": "bad", "reason": "CANDIDATE_CHARACTERS"}]},
        {"candidates": [{"candidate_id": "raw", "reason": "CANDIDATE_RAW_PSK_UNSUPPORTED"}]},
        {"candidates": [{"candidate_id": "short", "reason": "CANDIDATE_LENGTH"}]},
    ]
    assert all(secret not in response.text and "abab" not in response.text for response in rejected)
    unauthorised = client.post(path, headers=READ, json={"context_version": 1, "candidates": []})
    assert unauthorised.status_code == 403
    assert client.get("/api/v1/verifications/unknown", headers=READ).status_code == 404
    assert not [job for job in client.app.state.jobs.jobs.values() if job.kind == "verify"]


def test_candidate_text_is_absent_from_responses_logs_index_jobs_and_reports(
    client, tmp_path, caplog
):
    caplog.set_level(logging.DEBUG)
    probe = "LeakProbe-5f0c2e7a-AirHandshake"
    capture_id, (attempt,) = upload(client, tmp_path, CAPTURE.read_bytes())
    texts = [start(client, attempt, [("bad", probe + "\n")]).text]
    response = start(client, attempt, [("probe", probe), ("right", PASSPHRASE)])
    job, result = finish(client, response)
    texts += [json.dumps(job), json.dumps(result), response.text]
    for path in (
        f"/api/v1/jobs/{job['job_id']}",
        f"/api/v1/verifications/{result['verification_id']}",
        f"/api/v1/attempts/{attempt['attempt_id']}",
        f"/api/v1/captures/{capture_id}",
        f"/api/v1/captures/{capture_id}/attempts",
        f"/api/v1/captures/{capture_id}/frames/5",
    ):
        texts.append(client.get(path, headers=READ).text)
    texts += [
        export(client, capture_id, format_, attempt["attempt_id"])
        for format_ in ("json", "markdown")
    ]
    manager = client.app.state.jobs
    texts += [repr(manager.jobs), json.dumps([item.snapshot() for item in manager.jobs.values()])]
    assert all(probe not in text for text in texts)
    assert probe not in caplog.text
    index = b"".join(path.read_bytes() for path in manager.index.directory.glob("index.sqlite3*"))
    for secret in (probe, PASSPHRASE):
        assert secret.encode() not in index
        assert secret.encode("utf-16-le") not in index


def test_deleting_the_capture_removes_material_and_results(client, tmp_path):
    capture_id, (attempt,) = upload(client, tmp_path, CAPTURE.read_bytes())
    result = verify(client, attempt, [("right", PASSPHRASE)])
    database = client.app.state.jobs.index.database

    def rows(table: str) -> int:
        return database.execute(
            f"SELECT COUNT(*) FROM {table} WHERE capture_id = ?", (capture_id,)
        ).fetchone()[0]

    assert (rows("materials"), rows("verifications")) == (4, 1)
    assert client.delete(f"/api/v1/captures/{capture_id}", headers=WRITE).status_code == 204
    assert (rows("materials"), rows("verifications")) == (0, 0)
    missing = client.get(f"/api/v1/verifications/{result['verification_id']}", headers=READ)
    assert missing.status_code == 404

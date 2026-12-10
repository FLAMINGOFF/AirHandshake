import http.client
import json
from pathlib import Path
from threading import Event
from time import monotonic, sleep

import pytest
from airhandshake.api import create_app, upload
from airhandshake.jobs import MAX_TASKS
from airhandshake.parser import ParseCancelled, ParseLimits, ParserCapabilities, probe_capabilities
from airhandshake.reports import make_report, render_report
from capture_fixture import AP, REPLAY, SSID, STA, _frames, _pcap, make_busy_capture, make_capture
from fastapi.testclient import TestClient

ORIGIN = "http://127.0.0.1:8765"
TOKEN = "private-test-token"
READ = {"Authorization": f"Bearer {TOKEN}"}
WRITE = {**READ, "Origin": ORIGIN}
TERMINAL = {"ready", "partial", "failed", "cancelled"}


@pytest.fixture
def client():
    with TestClient(create_app(token=TOKEN), base_url=ORIGIN) as local:
        yield local


def poll(client: TestClient, job_id: str, *, timeout: float = 8) -> dict:
    end = monotonic() + timeout
    while monotonic() < end:
        response = client.get(f"/api/v1/jobs/{job_id}", headers=READ)
        assert response.status_code == 200
        job = response.json()
        if job["state"] in TERMINAL:
            return job
        sleep(0.01)
    pytest.fail("Local job did not terminate")


def send_file(client: TestClient, path: Path, name: str | None = None):
    return client.post(
        "/api/v1/captures", headers=WRITE, files={"file": (name or path.name, path.read_bytes())}
    )


def require_tshark() -> None:
    if not probe_capabilities().available:
        pytest.skip("TShark is not available")


@pytest.mark.parametrize(("traffic", "count"), [("protected", 60_000), ("ack", 260_000)])
def test_busy_capture_keeps_late_critical_evidence(client, tmp_path, traffic, count):
    require_tshark()
    capture = make_busy_capture(tmp_path / "busy.pcap", traffic, count)
    response = send_file(client, capture)
    assert response.status_code == 202, response.text
    capture_id, job_id = response.json().values()
    job = poll(client, job_id, timeout=45)
    assert job["state"] == "ready", job
    scope = job["processed_scope"]
    assert scope["processed_frames"] == count + 7
    assert scope["related_frames"] <= 20
    assert scope["protected_frames"] == (count if traffic == "protected" else 0)
    assert scope["scan_complete"] is True
    summary = client.get(f"/api/v1/captures/{capture_id}", headers=READ).json()
    assert "CAPTURE_NO_EAPOL" not in [item["rule_id"] for item in summary["findings"]]
    page = client.get(f"/api/v1/captures/{capture_id}/attempts", headers=READ).json()
    assert page["total"] == 1
    assert page["items"][0]["observation_status"] == "complete"


def test_soft_evidence_limit_does_not_stop_scanning(client, tmp_path, monkeypatch):
    require_tshark()
    monkeypatch.setattr("airhandshake.jobs.PARSE_LIMITS", ParseLimits(max_related_frames=3))
    capture = make_busy_capture(tmp_path / "dense-evidence.pcap", "beacon", 12)
    response = send_file(client, capture)
    assert response.status_code == 202, response.text
    capture_id, job_id = response.json().values()
    job = poll(client, job_id)
    assert job["state"] == "partial", job
    assert job["stop_reason"] == "RELATED_FRAME_LIMIT"
    assert job["processed_scope"] == {
        "processed_frames": 19,
        "related_frames": 7,
        "dropped_evidence_frames": 12,
        "protected_frames": 0,
        "scan_complete": True,
    }
    page = client.get(f"/api/v1/captures/{capture_id}/attempts", headers=READ).json()
    assert page["total"] == 1
    assert page["items"][0]["observation_status"] == "complete"


def test_host_origin_and_authorization_are_independent(client):
    assert client.get("/api/v1/system").status_code == 401
    assert client.get("/api/v1/system", headers=READ).status_code == 200
    assert (
        client.get("/api/v1/system", headers={**READ, "Host": "localhost:8765"}).status_code == 403
    )
    assert client.get("/api/v1/system", headers={**READ, "Origin": "null"}).status_code == 403
    assert (
        client.get(
            "/api/v1/system", headers={**READ, "Origin": "http://127.0.0.1:9000"}
        ).status_code
        == 403
    )
    assert client.delete("/api/v1/captures/none", headers=READ).status_code == 403
    assert client.delete("/api/v1/captures/none", headers=WRITE).status_code == 204
    assert client.get("/", headers={"Host": "malicious.example"}).status_code == 403
    assert "no-store" in client.get("/api/v1/system", headers=READ).headers["cache-control"]


def test_missing_tshark_has_structured_error_and_keeps_workbench(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "airhandshake.jobs.probe_capabilities", lambda: ParserCapabilities(False, reason="未找到")
    )
    (tmp_path / "index.html").write_text("<main>AirHandshake</main>", encoding="utf-8")
    with TestClient(create_app(token=TOKEN, web_dir=tmp_path), base_url=ORIGIN) as local:
        assert "AirHandshake" in local.get("/").text
        assert local.get("/api/v1/system", headers=READ).json()["tshark"]["available"] is False
        failed = local.post("/api/v1/captures", headers=WRITE, files={"file": ("x.pcap", b"any")})
        assert failed.status_code == 503
        assert failed.json()["code"] == "TSHARK_UNAVAILABLE"


def test_upload_magic_and_actual_chunk_count(monkeypatch, client):
    client.app.state.jobs.capabilities = ParserCapabilities(True)
    failed = client.post(
        "/api/v1/captures", headers=WRITE, files={"file": ("x.pcap", b"not a capture")}
    )
    assert failed.status_code == 415
    assert failed.json()["code"] == "UNSUPPORTED_CAPTURE"
    assert not list(client.app.state.jobs.index.directory.glob("*.capture"))

    monkeypatch.setattr(upload, "MAX_UPLOAD_BYTES", 16)
    header = b'--test\r\nContent-Disposition: form-data; name="file"; filename="x.pcap"\r\n\r\n'
    body = iter((header, b"a" * 20, b"\r\n--test--\r\n"))
    response = client.post(
        "/api/v1/captures",
        headers={**WRITE, "Content-Type": "multipart/form-data; boundary=test"},
        content=body,
    )
    assert response.status_code == 413
    assert response.json()["code"] == "UPLOAD_SIZE_LIMIT"
    assert not list(client.app.state.jobs.index.directory.glob("*.capture"))


def test_capture_to_evidence_context_reports_and_delete(client, tmp_path):
    require_tshark()
    private_name = "含 空格 $(test).pcapng"
    private_ssid = b"<script>alert(1)</script>"
    path = make_capture(tmp_path / "fixture.pcapng", ssid=private_ssid)
    response = send_file(client, path, private_name)
    assert response.status_code == 202, response.text
    capture_id, job_id = response.json().values()
    scope = poll(client, job_id)
    assert scope["state"] == "ready", scope
    summary = client.get(f"/api/v1/captures/{capture_id}", headers=READ).json()
    assert summary["filename"] == private_name
    assert summary["processed_scope"]["processed_frames"] == 7
    assert summary["interfaces"][0]["link_type"] == 105
    page = client.get(f"/api/v1/captures/{capture_id}/attempts?limit=1", headers=READ).json()
    assert page["total"] == 1
    (attempt,) = page["items"]
    attempt_id = attempt["attempt_id"]
    assert attempt["peer_context"]["ssid_hex"] == private_ssid.hex()
    assert attempt["observation_status"] == "complete"
    assert attempt["connection_outcome"] == "unknown"
    assert [event["role"] for event in attempt["events"]] == ["M1", "M2", "M3", "M4"]
    event = attempt["events"][1]
    detail = client.get(
        f"/api/v1/captures/{capture_id}/frames/{event['frame_number']}", headers=READ
    )
    assert detail.status_code == 200
    assert detail.json()["fields"]["replay_counter"] == str(REPLAY)
    assert "nonce_fingerprint" not in detail.text

    context = f"/api/v1/attempts/{attempt_id}/context"
    patch = {"base_context_version": 1, "ssid_hex": "ffaa00"}
    updated = client.patch(context, headers=WRITE, json=patch).json()
    assert updated["context_version"] == 2 and updated["peer_context"]["ssid_hex"] == "ffaa00"
    assert updated["peer_context"]["ssid_source"] == "user_supplied"
    assert client.patch(context, headers=WRITE, json=patch).status_code == 409
    assert detail.json()["fields"]["replay_counter"] == str(REPLAY)

    download_paths = []
    for format_, media_type in (("json", "application/json"), ("markdown", "text/markdown")):
        report = client.post(
            f"/api/v1/captures/{capture_id}/reports",
            headers=WRITE,
            json={"format": format_, "attempt_id": attempt_id},
        )
        assert report.status_code == 202, report.text
        report_job = poll(client, report.json()["job_id"])
        assert report_job["state"] == "ready", report_job
        download_path = f"/api/v1/reports/{report_job['result_ref']['report_id']}/download"
        download_paths.append(download_path)
        assert client.get(download_path).status_code == 401
        result = client.get(download_path, headers=READ)
        assert result.status_code == 200
        assert result.headers["content-type"].startswith(media_type)
        assert str(REPLAY) in result.text
        for private in (
            private_ssid.decode(),
            private_name,
            "ffaa00",
            capture_id,
            AP.hex(":"),
            STA.hex(":"),
        ):
            assert private not in result.text
        if format_ == "json":
            assert result.json()["attempts"][0]["context_version"] == 2
            assert result.json()["candidate_verification"] == "not_performed"

    assert client.delete(f"/api/v1/captures/{capture_id}", headers=WRITE).status_code == 204
    assert path.is_file()
    assert client.get(f"/api/v1/captures/{capture_id}", headers=READ).status_code == 404
    assert client.get(f"/api/v1/attempts/{attempt_id}", headers=READ).status_code == 404
    assert all(client.get(path, headers=READ).status_code == 404 for path in download_paths)
    assert not list(client.app.state.jobs.index.directory.glob("*.capture"))


def test_partial_job_preserves_truncation_scope(monkeypatch, client, tmp_path):
    require_tshark()
    monkeypatch.setattr("airhandshake.jobs.PARSE_LIMITS", ParseLimits(max_frames=5))
    response = send_file(client, make_capture(tmp_path / "complete.pcap"))
    assert response.status_code == 202
    job = poll(client, response.json()["job_id"])
    assert job["state"] == "partial", job
    assert job["stop_reason"] == "FRAME_LIMIT"
    assert job["processed_scope"]["processed_frames"] == 5
    analysis = client.get(f"/api/v1/captures/{response.json()['capture_id']}", headers=READ).json()
    assert analysis["job_state"] == "partial"


def test_queue_limit_and_cancellation_waits_for_worker(monkeypatch, client, tmp_path):
    client.app.state.jobs.capabilities = ParserCapabilities(True)
    entered, observed_cancel, release = Event(), Event(), Event()

    def wait_for_cancel(_path, *, cancelled, progress, limits):
        entered.set()
        if cancelled.wait(timeout=5):
            observed_cancel.set()
            release.wait(timeout=5)
            raise ParseCancelled()
        raise AssertionError("synthetic worker did not receive cancellation")

    monkeypatch.setattr("airhandshake.jobs.parse_capture", wait_for_cancel)
    path = make_capture(tmp_path / "queued.pcap")
    try:
        receipts = [send_file(client, path) for _ in range(MAX_TASKS)]
        assert all(response.status_code == 202 for response in receipts)
        assert entered.wait(timeout=2)
        assert send_file(client, path).status_code == 429

        queued_id = receipts[1].json()["job_id"]
        assert (
            client.delete(f"/api/v1/jobs/{queued_id}", headers=WRITE).json()["state"] == "cancelled"
        )
        active_id = receipts[0].json()["job_id"]
        client.delete(f"/api/v1/jobs/{active_id}", headers=WRITE)
        assert observed_cancel.wait(timeout=2)
        active = client.get(f"/api/v1/jobs/{active_id}", headers=READ).json()
        assert active["state"] == "parsing" and active["cancel_requested"] is True
    finally:
        release.set()
    assert poll(client, active_id)["state"] == "cancelled"
    for receipt in receipts:
        capture_id = receipt.json()["capture_id"]
        assert client.delete(f"/api/v1/captures/{capture_id}", headers=WRITE).status_code == 204


def test_report_regenerates_nested_text_from_public_fields():
    private = "<[PRIVATE-NET](https://bad.example)>"
    injected = {
        "rule_id": "HANDSHAKE_PARTIAL",
        "summary": private,
        "observed_facts": [private],
        "field_assertions": [private],
        "possible_explanations": [private],
        "missing_evidence": [private, "M4"],
        "evidence_frame_refs": [{"capture_id": private, "frame_number": 42}],
    }
    summary = {
        "processed_scope": {"processed_frames": 42, "related_frames": 1},
        "job_state": "partial",
        "stop_reason": "OUTPUT_LIMIT",
        "findings": [injected],
        "limitations": [private],
        "filename": private,
    }
    attempt = {
        "peer_context": {"ap": private, "sta": private, "stream_key": private},
        "events": [
            {
                "role": "M1",
                "direction": "ap_to_sta",
                "frame_number": 42,
                "timestamp": private,
                "replay_counter": str(REPLAY),
                "relative_ms": 0.1,
            }
        ],
        "observation_status": "partial",
        "context_version": 1,
        "findings": [injected],
    }
    report = make_report(summary, [attempt])
    markdown = render_report(report, "markdown").decode()
    json_data = render_report(report, "json").decode()
    assert private not in markdown and private not in json_data
    assert "只观察到部分步骤" in markdown and "解析达到输出上限" in markdown
    assert json.loads(json_data)["attempts"][0]["findings"][0]["evidence_frame_numbers"] == [42]


def test_late_ssid_metadata_and_user_context_replacement(client, tmp_path):
    require_tshark()

    frames = _frames("complete", SSID, False)
    path = tmp_path / "ssid-after-exchange.pcap"
    _pcap(path, frames[3:] + frames[:1], 105)
    response = send_file(client, path)
    assert response.status_code == 202, response.text
    receipt = response.json()
    assert poll(client, receipt["job_id"])["state"] == "ready"
    attempts = client.get(f"/api/v1/captures/{receipt['capture_id']}/attempts", headers=READ)
    (attempt,) = attempts.json()["items"]
    peer = attempt["peer_context"]
    assert peer["ssid_hex"] == SSID.hex()
    assert peer["ssid_source_frame_number"] == 5
    assert peer["ssid_source_after_exchange"] is True
    assert peer["ssid_ambiguous"] is False

    updated = client.patch(
        f"/api/v1/attempts/{attempt['attempt_id']}/context",
        headers=WRITE,
        json={"base_context_version": 1, "ssid_hex": b"test override".hex()},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["context_version"] == 2
    peer = updated.json()["peer_context"]
    assert peer["ssid_source"] == "user_supplied"
    assert peer["ssid_source_frame_number"] is None
    assert peer["ssid_source_after_exchange"] is False
    assert peer["ssid_ambiguous"] is False


def _references(node):
    if isinstance(node, dict):
        if isinstance(node.get("$ref"), str):
            yield node["$ref"]
        for value in node.values():
            yield from _references(value)
    elif isinstance(node, list):
        for item in node:
            yield from _references(item)


def test_openapi_references_resolve_inside_the_document():
    """Generated clients resolve every request and response schema from the committed contract."""
    spec = create_app().openapi()
    references = set(_references(spec))
    assert references
    for reference in references:
        assert reference.startswith("#/"), reference
        target = spec
        for part in reference[2:].split("/"):
            assert isinstance(target, dict) and part in target, reference
            target = target[part]
    body = spec["paths"]["/api/v1/attempts/{attempt_id}/verification-jobs"]["post"]["requestBody"]
    candidate = body["content"]["application/json"]["schema"]["properties"]["candidates"]["items"]
    assert set(candidate["properties"]) == {"candidate_id", "passphrase"}


def test_markdown_separates_attempt_notes_from_the_event_table():
    """GitHub Markdown would otherwise read a list line right after a table as one more row."""
    summary = {
        "processed_scope": {"processed_frames": 3, "related_frames": 2},
        "job_state": "ready",
        "stop_reason": None,
        "findings": [],
        "limitations": [],
    }
    event = {
        "role": "M1",
        "direction": "ap_to_sta",
        "frame_number": 1,
        "replay_counter": "1",
        "relative_ms": 0.0,
    }
    attempt = {
        "attempt_id": "attempt",
        "peer_context": {"ap": "ap", "sta": "sta", "stream_key": "stream"},
        "events": [event],
        "observation_status": "partial",
        "context_version": 1,
        "findings": [],
        "followup_observations": [{"kind": "protected_data_seen", "frame_number": 3}],
        "verification_readiness": "missing_material",
        "verification_detail": {"missing": ["snonce"]},
    }
    lines = render_report(make_report(summary, [attempt]), "markdown").decode().splitlines()
    notes = [index for index, line in enumerate(lines) if line.startswith("- ")]
    assert notes
    assert all(not lines[index - 1].startswith("|") for index in notes)
    assert "- 后续观察到受保护的数据帧（第 3 帧）。" in lines
    assert "- 候选验证：缺少验证材料。" in lines


def test_openapi_descriptions_do_not_depend_on_the_python_version(monkeypatch):
    """Python 3.13 renamed the 413 and 422 reason phrases; the committed contract must not move."""

    def descriptions() -> dict[tuple[str, str, str], str]:
        spec = create_app().openapi()
        return {
            (path, method, code): response["description"]
            for path, operations in spec["paths"].items()
            for method, operation in operations.items()
            for code, response in operation["responses"].items()
        }

    current = descriptions()
    monkeypatch.setattr(http.client, "responses", {code: "?" for code in http.client.responses})
    assert descriptions() == current

import pytest
from airhandshake.api import create_app
from airhandshake.parser import ParserCapabilities
from fastapi.testclient import TestClient


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("4.2.2", "outdated"),
        ("4.4.19", "outdated"),
        ("4.4.20", "ok"),
        ("4.6.9", "outdated"),
        ("4.6.10rc1", "outdated"),
        ("4.6.10", "ok"),
        ("4.8.0", "ok"),
        ("unavailable", "unknown"),
        (None, "unknown"),
    ],
)
def test_version_advisory_is_reported_without_blocking(version, expected, monkeypatch, capsys):
    monkeypatch.setattr(
        "airhandshake.jobs.probe_capabilities", lambda: ParserCapabilities(True, version)
    )
    with TestClient(create_app(token="test"), base_url="http://127.0.0.1:8765") as client:
        for _ in range(2):
            parser = client.get("/api/v1/system", headers={"Authorization": "Bearer test"}).json()[
                "tshark"
            ]
            assert parser["available"] is True
            assert parser["security_status"] == expected
            if expected == "outdated":
                assert "回移" in parser["security_message"]
        assert capsys.readouterr().out.count(parser["security_message"]) == 1

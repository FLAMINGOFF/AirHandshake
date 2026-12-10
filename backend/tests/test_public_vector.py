"""The public vector is reproducible and passes TShark's own 802.11 decryption as a third party."""

from __future__ import annotations

import json
import os
import subprocess

import pytest
from airhandshake.parser import _discover, probe_capabilities
from public_vector import (
    ANSWERS,
    CAPTURE,
    METADATA,
    PARAMETERS,
    PASSPHRASE,
    WRONG_PASSPHRASE,
    vector,
)

FIELDS = ("wlan.analysis.kck", "wlan.analysis.kek", "wlan.rsn.ie.gtk_kde.gtk")


@pytest.fixture(scope="module")
def tshark():
    capabilities = probe_capabilities()
    if not capabilities.available:
        if os.environ.get("AIRHANDSHAKE_REQUIRE_TSHARK") == "1":
            pytest.fail(capabilities.reason)
        pytest.skip(capabilities.reason or "TShark unavailable")
    return _discover()


def decrypted_keys(binary, capture, passphrase, config) -> dict[str, set[str]]:
    """Ask TShark, with decryption enabled only here, which keys it derives and unwraps."""
    command = [
        str(binary),
        "-n",
        "-r",
        str(capture),
        "-o",
        "wlan.enable_decryption:TRUE",
        "-o",
        f'uat:80211_keys:"wpa-pwd","{passphrase}:{PARAMETERS["ssid"]}"',
        "-T",
        "fields",
        "-E",
        "separator=/t",
    ]
    for field in FIELDS:
        command.extend(["-e", field])
    environment = {**os.environ, "WIRESHARK_CONFIG_DIR": str(config), "LC_ALL": "C"}
    output = subprocess.run(
        command, capture_output=True, env=environment, timeout=60, check=True
    ).stdout.decode("ascii")
    values: dict[str, set[str]] = {field: set() for field in FIELDS}
    for line in output.splitlines():
        for field, value in zip(FIELDS, line.split("\t"), strict=True):
            values[field].update(item.replace(":", "") for item in value.split(",") if item)
    return values


def test_public_vector_is_reproducible(tmp_path):
    capture, info = vector.write(tmp_path)
    assert capture.read_bytes() == CAPTURE.read_bytes()
    assert json.loads(info.read_text(encoding="utf-8")) == METADATA
    assert [frame["role"] for frame in METADATA["frames"]][3:] == ["M1", "M2", "M3", "M4"]


def test_tshark_derives_the_same_keys_only_for_the_public_passphrase(tshark, tmp_path):
    accepted = decrypted_keys(tshark, CAPTURE, PASSPHRASE, tmp_path)
    assert accepted == {
        "wlan.analysis.kck": {ANSWERS["kck"]},
        "wlan.analysis.kek": {ANSWERS["kek"]},
        "wlan.rsn.ie.gtk_kde.gtk": {PARAMETERS["gtk"]},
    }
    rejected = decrypted_keys(tshark, CAPTURE, WRONG_PASSPHRASE, tmp_path)
    assert rejected == {field: set() for field in FIELDS}


def test_tshark_rejects_the_public_passphrase_when_the_m2_mic_is_altered(tshark, tmp_path):
    records = []
    for role, frame in vector.wireless_frames():
        if role == "M2":
            position = len(frame) - len(vector.eapol_messages()["M2"]) + vector.MIC_OFFSET
            frame = frame[:position] + bytes([frame[position] ^ 1]) + frame[position + 1 :]
        records.append(vector.radiotap_with_fcs(frame))
    altered = tmp_path / "altered-m2-mic.pcapng"
    altered.write_bytes(vector.pcapng(records))
    assert decrypted_keys(tshark, altered, PASSPHRASE, tmp_path) == {
        field: set() for field in FIELDS
    }

"""Exercise key-role decisions through actual TShark for a plaintext rekey."""

import os
import struct

import pytest
from airhandshake.core import analyse_frames
from airhandshake.parser import parse_capture, probe_capabilities
from capture_fixture import SSID, _frames, _pcap


def test_plaintext_rekey_roles_from_capture(tshark_environment, tmp_path):
    frames = _frames("complete", SSID, False)
    second_exchange = []
    for role, original in enumerate(frames[3:], 1):
        frame = bytearray(original)
        struct.pack_into("<H", frame, 22, (16 + role) << 4)
        descriptor = 24 + 8 + 4
        if role in {1, 2}:
            info = struct.unpack_from(">H", frame, descriptor + 1)[0]
            struct.pack_into(">H", frame, descriptor + 1, info | 0x0200)
        replay = struct.unpack_from(">Q", frame, descriptor + 5)[0]
        struct.pack_into(">Q", frame, descriptor + 5, replay + 10)
        # Plaintext role markers with deliberately invalid MICs from the fixture.
        frame[descriptor + 13 : descriptor + 45] = (
            bytes([{1: 0x31, 2: 0x32, 3: 0x31, 4: 0x34}[role]]) * 32
        )
        second_exchange.append(frame)
    path = tmp_path / "plaintext-rekey.pcap"
    _pcap(path, frames + second_exchange, 105)

    result = parse_capture(path)
    final_frame = result.frames[-1]
    assert final_frame.key_data_length == 0
    assert final_frame.nonce_fingerprint is not None
    analysis = analyse_frames(result.frames, capture_id="rekey")
    assert [attempt.observation_status for attempt in analysis.attempts] == ["complete", "complete"]
    assert [[event.role for event in attempt.events] for attempt in analysis.attempts] == [
        ["M1", "M2", "M3", "M4"],
        ["M1", "M2", "M3", "M4"],
    ]
    assert [event.frame_number for event in analysis.attempts[1].events] == [8, 9, 10, 11]


@pytest.fixture
def tshark_environment():
    capabilities = probe_capabilities()
    if not capabilities.available:
        if os.environ.get("AIRHANDSHAKE_REQUIRE_TSHARK") == "1":
            pytest.fail(capabilities.reason)
        pytest.skip(capabilities.reason or "TShark unavailable")

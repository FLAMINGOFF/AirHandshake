from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest
from airhandshake.core.classification import classify, identify_peer
from airhandshake.parser import (
    ParseCancelled,
    ParseError,
    ParseLimits,
    detect_format,
    parse_capture,
    probe_capabilities,
)
from airhandshake.parser.capture import inspect_layout
from capture_fixture import REPLAY, SSID, make_capture, make_ethernet_capture


@pytest.fixture(scope="module")
def tshark():
    capabilities = probe_capabilities()
    if not capabilities.available:
        if os.environ.get("AIRHANDSHAKE_REQUIRE_TSHARK") == "1":
            pytest.fail(capabilities.reason)
        pytest.skip(capabilities.reason or "TShark unavailable")
    return capabilities


def test_invalid_and_truncated_container(tmp_path):
    path = tmp_path / "sample.pcap"
    path.write_bytes(b"PK\0\0arbitrary")
    with pytest.raises(ParseError, match="pcap") as unsupported:
        detect_format(path)
    assert unsupported.value.code == "UNSUPPORTED_CAPTURE"

    path.write_bytes(b"\xd4\xc3\xb2\xa1")
    assert detect_format(path) == "pcap"
    with pytest.raises(ParseError) as damaged:
        inspect_layout(path, lambda: None)
    assert damaged.value.code == "CAPTURE_DAMAGED"


@pytest.mark.parametrize(("suffix", "radiotap"), [("pcap", False), ("pcapng", True)])
def test_full_capture_semantics(tshark, tmp_path, suffix, radiotap):
    path = make_capture(tmp_path / f"中文 ';$() .{suffix}", radiotap=radiotap)
    result = parse_capture(path)
    assert result.format == suffix
    assert result.tshark_version == tshark.version
    assert result.processed_frames == 7
    assert result.stop_reason is None
    assert result.limitations == ()
    assert result.interfaces[0].link_type == (127 if radiotap else 105)
    assert result.frames[0].ssid == SSID
    assert result.frames[0].akm == ("00:0f:ac:2",)
    assert result.frames[1].pairwise == ("00:0f:ac:4",)
    keys = result.frames[3:]
    assert [frame.frame_number for frame in keys] == [4, 5, 6, 7]
    assert [frame.replay_counter for frame in keys] == [str(REPLAY)] * 2 + [str(REPLAY + 2)] * 2
    assert [frame.timestamp for frame in keys] == [f"1700000000.00{i}000000" for i in range(3, 7)]
    assert [frame.tshark_message for frame in keys] == [1, 2, 3, 4]
    assert keys[0].nonce_fingerprint == keys[2].nonce_fingerprint
    assert keys[0].nonce_fingerprint != keys[1].nonce_fingerprint
    assert keys[3].nonce_fingerprint is None
    assert [frame.mic_present for frame in keys] == [False, True, True, True]
    assert [frame.key_length for frame in keys] == [16, 0, 16, 16]
    assert [frame.key_data_length for frame in keys] == [0, 22, 16, 0]
    for index, frame in enumerate(keys, 1):
        peer = identify_peer(frame)
        assert peer is not None
        assert classify(frame, peer[1])[:2] == (f"M{index}", "supported")


def test_section_and_interface_ids_are_namespaced(tshark, tmp_path):
    path = make_capture(tmp_path / "sections.pcapng", multi_stream=True)
    if "pcapng_multi_section" not in tshark.features:
        with pytest.raises(ParseError) as error:
            parse_capture(path)
        assert error.value.code == "CAPTURE_LAYOUT_UNSUPPORTED"
        return
    result = parse_capture(path)
    assert result.processed_frames == 14
    assert [(entry.stream_key, entry.link_type) for entry in result.interfaces] == [
        ("0:0", 105),
        ("0:1", 105),
        ("1:0", 105),
    ]
    assert [frame.stream_key for frame in result.frames] == ["0:0", "0:1"] * 3 + ["0:0"] + [
        "1:0"
    ] * 7
    assert [frame.frame_number for frame in result.frames] == list(range(1, 15))
    assert result.frames[7].timestamp == result.frames[0].timestamp


@pytest.mark.parametrize("ssid", [b"\0\0", b"\xef\xff<svg onload=x>", b" with spaces "])
def test_original_ssid_information_element_bytes(tshark, tmp_path, ssid):
    capture = make_capture(tmp_path / "ssid.pcap", ssid=ssid)
    result = parse_capture(capture)
    assert result.frames[0].ssid == ssid
    assert result.frames[1].ssid == ssid


def test_retry_and_truncated_eapol_are_retained(tshark, tmp_path):
    retry = make_capture(tmp_path / "retry.pcap", scenario="retry")
    result = parse_capture(retry)
    first, repeated = result.frames[3:5]
    assert result.processed_frames == 8
    assert first.sequence == repeated.sequence
    assert first.fragment == repeated.fragment == 0
    assert first.nonce_fingerprint == repeated.nonce_fingerprint
    assert first.retry is False
    assert repeated.retry is True

    truncated = make_capture(tmp_path / "truncated.pcap", scenario="truncated")
    result = parse_capture(truncated)
    frame = result.frames[-1]
    assert result.processed_frames == 7
    assert frame.truncated
    assert frame.mic_present is None
    assert frame.warnings


def test_bounded_and_cancelled_progress(tshark, tmp_path):
    capture = make_capture(tmp_path / "bounds.pcap")
    progress: list[int] = []
    result = parse_capture(capture, progress=progress.append, limits=ParseLimits(max_frames=4))
    assert result.stop_reason == "FRAME_LIMIT"
    assert result.processed_frames == 4
    assert progress == [1, 4]
    assert result.frames[-1].frame_number == 4

    cancelled = threading.Event()
    with pytest.raises(ParseCancelled):
        parse_capture(capture, cancelled=cancelled, progress=lambda _: cancelled.set())


def test_unreadable_tshark_configuration(monkeypatch):
    monkeypatch.setenv("AIRHANDSHAKE_TSHARK", str(Path("missing-airhandshake-tshark-binary")))
    status = probe_capabilities()
    assert not status.available
    assert status.reason


def test_bad_fcs_keeps_observation_ambiguous(tshark, tmp_path):
    capture = make_capture(tmp_path / "bad-fcs.pcap", scenario="bad_fcs")
    first, second = parse_capture(capture).frames[3:5]
    assert first.fcs_status == 1
    assert second.fcs_status == 0
    assert second.warnings
    assert classify(second, "sta_to_ap")[:2] == ("M2", "ambiguous")


def test_ethernet_eapol_has_no_wireless_context(tshark, tmp_path):
    capture = make_ethernet_capture(tmp_path / "ethernet.pcap")
    result = parse_capture(capture)
    assert result.stop_reason is None
    assert result.processed_frames == 4
    assert result.interfaces[0].link_type == 1
    assert any("Ethernet" in limitation for limitation in result.limitations)
    assert [frame.eapol_type for frame in result.frames] == [3, 3, 3, 3]
    assert all(identify_peer(frame) is None for frame in result.frames)


def test_unknown_capture_link_type(tshark, tmp_path):
    capture = make_capture(tmp_path / "unknown-link.pcap")
    with capture.open("r+b") as stream:
        stream.seek(20)
        stream.write(b"\xff\xff\x00\x00")
    with pytest.raises(ParseError) as error:
        parse_capture(capture)
    assert error.value.code == "LINK_TYPE_UNSUPPORTED"

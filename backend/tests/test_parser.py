from __future__ import annotations

import os
import struct
import threading
import zlib
from pathlib import Path

import pytest
from airhandshake.core import analyse_frames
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
from capture_fixture import (
    REPLAY,
    SSID,
    _frames,
    _management_frames,
    _pcap,
    _rsn,
    make_capture,
    make_ethernet_capture,
)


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


def test_repeated_broadcasts_are_not_retained(tshark, tmp_path):
    path = tmp_path / "broadcasts.pcap"
    frames = _frames("complete", SSID, False)
    beacon = frames[0]
    probe_response = b"\x50" + beacon[1:]
    changed = _management_frames(b"changed")[0]
    _pcap(path, [beacon, beacon, probe_response, changed, changed, *frames[1:]], 105)
    result = parse_capture(path)
    assert result.scan_complete
    assert result.stop_reason is None
    assert result.processed_frames == 11
    assert [frame.frame_number for frame in result.frames] == [1, 4, 6, 7, 8, 9, 10, 11]


def test_broadcast_rsn_capability_changes_remain_in_evidence(tshark, tmp_path):
    path = tmp_path / "broadcast-rsn-capabilities.pcap"
    beacon = _frames("complete", SSID, False)[0]
    pmf_capable = beacon[:-2] + b"\x80\x00"
    rsn = _rsn()
    # Include the optional zero PMKID count followed by a BIP-CMAC-128 selector.
    extra = b"\x00\x00\x00\x0f\xac\x06"
    rsn_with_management = bytes([rsn[0], rsn[1] + len(extra)]) + rsn[2:-2] + b"\x80\x00" + extra
    group_management = beacon[: -len(rsn)] + rsn_with_management
    rsn_extension = group_management + b"\xf4\x02\x21\x01"
    changed_extension = group_management + b"\xf4\x02\x21\x02"
    _pcap(
        path,
        [beacon, pmf_capable, pmf_capable, group_management, rsn_extension, changed_extension],
        105,
    )
    parsed = parse_capture(path)
    assert parsed.processed_frames == 6
    assert [frame.frame_number for frame in parsed.frames] == [1, 2, 4, 5, 6]
    evidence = analyse_frames(parsed.frames, capture_id="advertised-rsn-test").frames
    assert [frame.fields["rsn_capabilities"] for frame in evidence] == [0, 128, 128, 128, 128]
    assert evidence[2].fields["rsn_group_management_cipher"] == ["00:0f:ac:6"]
    assert evidence[3].fields["rsn_extension_capabilities"] == ["0x21", "0x01"]
    assert evidence[4].fields["rsn_extension_capabilities"] == ["0x21", "0x02"]
    assert all(not any("pmkid" in key for key in frame.fields) for frame in evidence)


def test_hard_evidence_cap_preserves_reported_scan_prefix(tshark, tmp_path):
    capture = make_capture(tmp_path / "evidence-hard-cap.pcap")
    result = parse_capture(
        capture, limits=ParseLimits(max_related_frames=3, max_related_frames_hard=6)
    )
    assert result.stop_reason == "RELATED_FRAME_HARD_LIMIT"
    assert not result.scan_complete
    assert result.processed_frames == 6
    assert [frame.frame_number for frame in result.frames] == list(range(1, 7))


def test_damaged_management_flood_does_not_exhaust_critical_evidence(tshark, tmp_path):
    path = tmp_path / "damaged-management-flood.pcap"
    frames = _frames("complete", SSID, False)
    _, damaged_request, _ = _management_frames(b"flood")
    prefix = b"\x00\x00\x09\x00\x02\x00\x00\x00\x10"

    def radiotap(frame: bytes, damaged: bool = False) -> bytes:
        return prefix + frame + (zlib.crc32(frame) ^ damaged).to_bytes(4, "little")

    flood = 10
    _pcap(
        path,
        [
            *(radiotap(frame) for frame in frames[:3]),
            *(radiotap(damaged_request, True) for _ in range(flood)),
            *(radiotap(frame) for frame in frames[3:]),
        ],
        127,
    )
    result = parse_capture(
        path, limits=ParseLimits(max_related_frames=3, max_related_frames_hard=7)
    )
    assert result.scan_complete
    assert result.stop_reason == "RELATED_FRAME_LIMIT"
    assert result.processed_frames == flood + 7
    assert result.dropped_evidence_count == flood
    assert [frame.frame_number for frame in result.frames] == [
        1,
        2,
        3,
        *range(flood + 4, flood + 8),
    ]
    (attempt,) = analyse_frames(result.frames, capture_id="damaged-flood-test").attempts
    assert attempt.observation_status == "complete"


@pytest.mark.parametrize("bad_flag_only", [True, False])
def test_bad_radiotap_management_is_evidence_without_reconstruction(
    tshark, tmp_path, bad_flag_only
):
    path = tmp_path / "bad-management.pcap"
    frames = _frames("complete", SSID, False)
    changed_beacon, bad_association, _ = _management_frames(b"foreign-ssid")
    annotated = [*frames[:5], bad_association, changed_beacon, frames[0], *frames[5:]]
    packets = []
    for number, frame in enumerate(annotated, 1):
        bad = number in {6, 7}
        prefix = b"\x00\x00\x09\x00\x02\x00\x00\x00"
        if bad and bad_flag_only:
            packets.append(prefix + b"\x40" + frame)
        else:
            checksum = (zlib.crc32(frame) ^ bad).to_bytes(4, "little")
            packets.append(prefix + b"\x10" + frame + checksum)
    _pcap(path, packets, 127)

    parsed = parse_capture(path)
    assert [
        (frame.frame_number, frame.fcs_status) for frame in parsed.frames if frame.fcs_status == 0
    ] == [(6, 0), (7, 0)]
    assert [frame.frame_number for frame in parsed.frames] == [1, 2, 3, 4, 5, 6, 7, 9, 10]
    analysis = analyse_frames(parsed.frames, capture_id="radiotap-test")
    (attempt,) = analysis.attempts
    assert attempt.observation_status == "complete"
    assert attempt.peer_context.ssid_hex == SSID.hex()
    (diagnostic,) = [
        finding for finding in analysis.findings if finding.rule_id == "PARSER_DATA_LIMITED"
    ]
    assert [reference.frame_number for reference in diagnostic.evidence_frame_refs] == [6, 7]


def test_tshark_malformed_management_frame_keeps_integrity_flag(tshark, tmp_path):
    path = tmp_path / "malformed-management.pcap"
    frames = _frames("complete", SSID, False)
    _pcap(path, [*frames[:5], frames[1][:25], *frames[5:]], 105)
    parsed = parse_capture(path)
    assert parsed.frames[5].malformed
    analysis = analyse_frames(parsed.frames, capture_id="malformed-test")
    (attempt,) = analysis.attempts
    assert attempt.observation_status == "complete"


@pytest.mark.parametrize(
    ("link_type", "encapsulation", "prefix"),
    [
        (192, "ppi", struct.pack("<BBHI", 0, 0, 8, 105)),
        (119, "prism", struct.pack("<II", 0x41, 144) + bytes(136)),
    ],
)
def test_recognizes_ppi_and_prism_encapsulated_keys(
    tshark, tmp_path, link_type, encapsulation, prefix
):
    path = tmp_path / f"{encapsulation}.pcap"
    frames = _frames("complete", SSID, False)
    _pcap(path, (prefix + frame for frame in frames), link_type)
    parsed = parse_capture(path)
    assert parsed.interfaces[0].link_type == link_type
    assert parsed.stop_reason is None
    assert parsed.processed_frames == 7
    assert encapsulation in tshark.features
    analysis = analyse_frames(parsed.frames, capture_id="encapsulation-test")
    (attempt,) = analysis.attempts
    assert attempt.observation_status == "complete"
    assert [event.frame_number for event in attempt.events] == [4, 5, 6, 7]


def test_ppi_invalid_fcs_claim_limits_evidence(tshark, tmp_path):
    path = tmp_path / "ppi-bad-fcs.pcap"
    frames = _frames("complete", SSID, False)
    bare = struct.pack("<BBHI", 0, 0, 8, 105)
    invalid = struct.pack(
        "<BBHIHHQHHHHBBbb", 0, 0, 32, 105, 2, 20, 0, 4, 0, 2412, 0, 0, 0, -42, -80
    )
    _pcap(
        path,
        [
            *(bare + frame for frame in frames[:5]),
            invalid + frames[1],
            *(bare + frame for frame in frames[5:]),
        ],
        192,
    )

    parsed = parse_capture(path)
    assert parsed.frames[5].fcs_status == 0
    (attempt,) = analyse_frames(parsed.frames, capture_id="ppi-integrity-test").attempts
    assert attempt.observation_status == "complete"

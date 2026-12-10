"""Raw EAPOL-Key records come from the capture container and must agree with TShark's view."""

from __future__ import annotations

import os
import struct
import zlib
from dataclasses import replace

import pytest
from airhandshake.core.models import Frame
from airhandshake.parser import parse_capture, probe_capabilities
from airhandshake.parser.material import extract_materials, read_eapol
from capture_fixture import _pcap, _section
from public_vector import ANSWERS, AP, CAPTURE, STA, vector

NUMBERS = {"M1": 4, "M2": 5, "M3": 6, "M4": 7}


@pytest.fixture(scope="module")
def tshark():
    capabilities = probe_capabilities()
    if not capabilities.available:
        if os.environ.get("AIRHANDSHAKE_REQUIRE_TSHARK") == "1":
            pytest.fail(capabilities.reason)
        pytest.skip(capabilities.reason or "TShark unavailable")
    return capabilities


def radiotap_tsft_datapad(role: str, frame: bytes) -> bytes:
    """TSFT forces 8-byte alignment before Flags; DATAPAD aligns QoS headers to 4 bytes."""
    padded = role in {"M1", "M3"}
    flags = 0x10 | (0x20 if padded else 0)
    header = struct.pack("<BBHI", 0, 0, 17, 0x03) + struct.pack("<Q", 1) + bytes([flags])
    body = frame[:26] + b"\x00\x00" + frame[26:] if padded else frame
    return header + body + struct.pack("<I", zlib.crc32(frame))


def ppi_with_fcs(_role: str, frame: bytes) -> bytes:
    common = struct.pack("<QHHHHBBbb", 0, 0x0001, 2, 2437, 0x00A0, 0, 0, -40, -90)
    header = struct.pack("<BBHI", 0, 0, 8 + 4 + len(common), 105)
    return (
        header
        + struct.pack("<HH", 2, len(common))
        + common
        + frame
        + struct.pack("<I", zlib.crc32(frame))
    )


ENCAPSULATIONS = {
    "ieee80211": (105, lambda _role, frame: frame),
    "radiotap-tsft-datapad": (127, radiotap_tsft_datapad),
    "ppi-fcs": (192, ppi_with_fcs),
    "prism": (119, lambda _role, frame: struct.pack("<II", 0x41, 144) + bytes(136) + frame),
}


def materials_for(path):
    parsed = parse_capture(path)
    frames = {
        frame.frame_number: frame
        for frame in parsed.frames
        if frame.frame_number in NUMBERS.values()
    }
    return extract_materials(path, frames)


def assert_exact_messages(materials) -> None:
    for role, number in NUMBERS.items():
        material = materials[number]
        assert material.status == "usable", (role, material.status)
        assert material.eapol is not None and material.eapol.hex() == ANSWERS["eapol"][role]
        sender, recipient = (AP, STA) if role in {"M1", "M3"} else (STA, AP)
        assert (material.transmitter, material.receiver) == (sender, recipient)


def test_committed_pcapng_yields_exact_eapol_records(tshark):
    assert_exact_messages(materials_for(CAPTURE))


@pytest.mark.parametrize("name", ENCAPSULATIONS)
def test_link_headers_are_skipped_by_their_length_fields(tshark, tmp_path, name):
    link_type, wrap = ENCAPSULATIONS[name]
    path = tmp_path / f"{name}.pcap"
    _pcap(path, [wrap(role, frame) for role, frame in vector.wireless_frames()], link_type)
    assert_exact_messages(materials_for(path))


def test_big_endian_pcapng_section(tshark, tmp_path):
    path = tmp_path / "big-endian.pcapng"
    records = [vector.radiotap_with_fcs(frame) for _, frame in vector.wireless_frames()]
    path.write_bytes(_section(records, 127, ">"))
    assert_exact_messages(materials_for(path))


def test_snaplen_truncated_record_is_not_material(tshark, tmp_path):
    """A13: a cut M2 record is never turned into verification material."""
    path = tmp_path / "snaplen.pcap"
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, 105))
        for index, (role, frame) in enumerate(vector.wireless_frames()):
            data = frame[:120] if role == "M2" else frame
            stream.write(struct.pack("<IIII", 1_800_000_000, index, len(data), len(frame)))
            stream.write(data)
    materials = materials_for(path)
    assert materials[NUMBERS["M2"]].status == "truncated"
    assert materials[NUMBERS["M2"]].eapol is None
    assert materials[NUMBERS["M1"]].status == "usable"


def test_declared_length_conflict_is_not_material(tshark, tmp_path):
    """A13: an EAPOL length that disagrees with the Key Data length is rejected."""
    frames = [frame for _, frame in vector.wireless_frames()]
    m4 = frames[6]
    header = len(m4) - len(vector.eapol_messages()["M4"])
    declared = int.from_bytes(m4[header + 2 : header + 4], "big") + 2
    frames[6] = m4[: header + 2] + declared.to_bytes(2, "big") + m4[header + 4 :] + b"\x00\x00"
    path = tmp_path / "length-conflict.pcap"
    _pcap(path, frames, 105)
    materials = materials_for(path)
    assert materials[NUMBERS["M4"]].status in {"integrity_limited", "length_conflict"}
    assert materials[NUMBERS["M4"]].eapol is None


def test_unknown_pcapng_block_stops_record_mapping(tshark, tmp_path):
    data = CAPTURE.read_bytes()
    blocks, offset = [], 0
    while offset < len(data):
        length = struct.unpack_from("<I", data, offset + 4)[0]
        blocks.append(data[offset : offset + length])
        offset += length
    body = struct.pack("<I", 32473) + b"note"
    custom = (
        struct.pack("<II", 0x00000BAD, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))
    )
    path = tmp_path / "custom-block.pcapng"
    path.write_bytes(b"".join([*blocks[:5], custom, *blocks[5:]]))
    parsed = parse_capture(path)
    keys = {frame.frame_number: frame for frame in parsed.frames if frame.eapol_type == 3}
    assert keys
    materials = extract_materials(path, keys)
    assert {material.status for material in materials.values()} == {"unmapped"}


def tshark_view(role: str, record: bytes) -> Frame:
    eapol = vector.eapol_messages()[role]
    sender, recipient = (AP, STA) if role in {"M1", "M3"} else (STA, AP)
    return Frame(
        frame_number=NUMBERS[role],
        stream_key="0:0",
        original_length=len(record),
        captured_length=len(record),
        ta=sender,
        ra=recipient,
        eapol_type=3,
        eapol_version=eapol[0],
        eapol_length=len(eapol) - 4,
        descriptor_type=2,
        key_info=int.from_bytes(eapol[5:7], "big"),
        key_length=int.from_bytes(eapol[7:9], "big"),
        key_data_length=int.from_bytes(eapol[97:99], "big"),
        replay_counter=str(int.from_bytes(eapol[9:17], "big")),
    )


def test_each_cross_checked_field_rejects_disagreement():
    record = dict(vector.wireless_frames())["M2"]
    frame = tshark_view("M2", record)
    assert read_eapol(105, record, len(record), frame).status == "usable"
    for change in (
        {"replay_counter": "2"},
        {"key_info": 0x0109},
        {"key_data_length": 0},
        {"key_length": 16},
        {"eapol_version": 2},
        {"ta": AP},
        {"ra": STA},
    ):
        assert read_eapol(105, record, len(record), replace(frame, **change)).status == (
            "field_conflict"
        ), change
    assert read_eapol(105, record, len(record) + 1, frame).status == "unmapped"
    assert read_eapol(105, record, len(record), replace(frame, fcs_status=0)).status == (
        "integrity_limited"
    )


def test_structural_problems_have_distinct_statuses():
    record = dict(vector.wireless_frames())["M2"]
    frame = tshark_view("M2", record)
    protected = record[:1] + bytes([record[1] | 0x40]) + record[2:]
    assert read_eapol(105, protected, len(protected), frame).status == "protected"
    fragmented = record[:1] + bytes([record[1] | 0x04]) + record[2:]
    assert read_eapol(105, fragmented, len(fragmented), frame).status == (
        "unsupported_encapsulation"
    )
    other_llc = record[:24] + b"\xaa\xaa\x03\x00\x00\xf8\x88\x8e" + record[32:]
    assert read_eapol(105, other_llc, len(other_llc), frame).status == ("unsupported_encapsulation")
    longer = bytearray(record)
    longer[24 + 8 + 2 : 24 + 8 + 4] = (len(record) - 32 - 4 + 1).to_bytes(2, "big")
    longer = bytes(longer) + b"\x00"
    longer_view = replace(
        frame,
        eapol_length=frame.eapol_length + 1,
        captured_length=len(longer),
        original_length=len(longer),
    )
    assert read_eapol(105, longer, len(longer), longer_view).status == "length_conflict"
    cut = record[:-10]
    cut_view = replace(frame, captured_length=len(cut), original_length=len(cut))
    assert read_eapol(105, cut, len(cut), cut_view).status == "truncated"
    assert read_eapol(None, record, len(record), frame).status == "unsupported_encapsulation"


def test_ethernet_records_skip_vlan_tags():
    eapol = vector.eapol_messages()["M2"]
    record = bytes.fromhex(AP.replace(":", "")) + bytes.fromhex(STA.replace(":", ""))
    record += b"\x81\x00\x00\x05" + b"\x88\x8e" + eapol
    frame = replace(tshark_view("M2", record), ta=None, ra=None, sa=STA, da=AP)
    material = read_eapol(1, record, len(record), frame)
    assert material.status == "usable" and material.eapol == eapol


def test_prism_avs_variant_is_not_read_as_a_prism_message_header():
    """The allowlisted dissectors skip AVS headers, so the extractor refuses them as well."""
    record = dict(vector.wireless_frames())["M2"]
    frame = tshark_view("M2", record)
    for cookie in (0x80211001, 0x80211002):
        avs = struct.pack(">II", cookie, 64) + bytes(56) + record
        view = replace(frame, captured_length=len(avs), original_length=len(avs))
        assert read_eapol(119, avs, len(avs), view).status == "unsupported_encapsulation"
    prism = struct.pack("<II", 0x41, 144) + bytes(136) + record
    view = replace(frame, captured_length=len(prism), original_length=len(prism))
    assert read_eapol(119, prism, len(prism), view).status == "usable"

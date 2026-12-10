"""Read exact EAPOL-Key bytes from capture records as private verification material.

TShark output is never reassembled into a packet. Each requested frame is located by walking the
container's packet records in TShark's numbering order. Link, 802.11 and LLC/SNAP headers are
skipped by their own length fields, and the result is cross-checked against the fields TShark
decoded for the same frame. Any disagreement leaves the frame unusable instead of guessing.
"""

from __future__ import annotations

import mmap
import os
import struct
from collections.abc import Iterator, Mapping
from pathlib import Path
from threading import Event

from ..core.models import EapolMaterial, Frame, MaterialStatus
from .capture import BYTE_ORDER, PCAP_MAGIC, SECTION, ParseCancelled

LLC_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
ETHERTYPE_EAPOL = b"\x88\x8e"
VLAN_TAGS = (b"\x81\x00", b"\x88\xa8")
AVS_COOKIES = {0x80211001, 0x80211002}
SECTION_BLOCK = 0x0A0D0D0A
# Interface description, name resolution, interface statistics and decryption secrets blocks.
NON_PACKET_BLOCKS = {1, 4, 5, 10}
ETHERNET, IEEE80211, PRISM, RADIOTAP, PPI = 1, 105, 119, 127, 192
EAPOL_KEY_BODY = 95
CHECK_EVERY = 4096
# (frame number, link type, captured length, original length, data start)
RecordSpan = tuple[int, int | None, int, int, int]


class _Unusable(Exception):
    def __init__(self, status: MaterialStatus):
        super().__init__(status)
        self.status = status


def _mac(data: bytes) -> str:
    return data.hex(":")


def _checkpoint(count: int, cancelled: Event | None) -> None:
    if count % CHECK_EVERY == 0 and cancelled is not None and cancelled.is_set():
        raise ParseCancelled()


def _pcap_records(data: mmap.mmap, cancelled: Event | None) -> Iterator[RecordSpan]:
    endian, _ = PCAP_MAGIC[data[:4]]
    if len(data) < 24:
        return
    link_type = struct.unpack_from(endian + "I", data, 20)[0] & 0xFFFF
    offset, number = 24, 0
    while offset + 16 <= len(data):
        number += 1
        _checkpoint(number, cancelled)
        captured, original = struct.unpack_from(endian + "II", data, offset + 8)
        start = offset + 16
        if start + captured > len(data):
            return
        yield number, link_type, captured, original, start
        offset = start + captured


def _pcapng_records(data: mmap.mmap, cancelled: Event | None) -> Iterator[RecordSpan]:
    offset, number, blocks = 0, 0, 0
    endian: str | None = None
    interfaces: list[tuple[int, int]] = []
    while offset + 12 <= len(data):
        blocks += 1
        _checkpoint(blocks, cancelled)
        if data[offset : offset + 4] == SECTION:
            endian = BYTE_ORDER.get(data[offset + 8 : offset + 12])
            interfaces = []
        if endian is None:
            return
        block_type, length = struct.unpack_from(endian + "II", data, offset)
        end = offset + length
        if length < 12 or length % 4 or end > len(data):
            return
        if struct.unpack_from(endian + "I", data, end - 4)[0] != length:
            return
        if block_type == 1:
            if length < 20:
                return
            link_type, _, snaplen = struct.unpack_from(endian + "HHI", data, offset + 8)
            interfaces.append((link_type, snaplen))
        elif block_type == 6 or block_type == 2:
            if length < 32:
                return
            if block_type == 6:
                interface, _, _, captured, original = struct.unpack_from(
                    endian + "IIIII", data, offset + 8
                )
            else:
                interface, _, _, _, captured, original = struct.unpack_from(
                    endian + "HHIIII", data, offset + 8
                )
            start = offset + 28
            if interface >= len(interfaces) or start + captured > end - 4:
                return
            number += 1
            yield number, interfaces[interface][0], captured, original, start
        elif block_type == 3:
            if length < 16 or not interfaces:
                return
            original = struct.unpack_from(endian + "I", data, offset + 8)[0]
            link_type, snaplen = interfaces[0]
            captured = min(original, length - 16, snaplen or original)
            number += 1
            yield number, link_type, captured, original, offset + 12
        elif block_type not in NON_PACKET_BLOCKS and block_type != SECTION_BLOCK:
            # Unknown blocks may be records for TShark, so numbering is no longer certain.
            return
        offset = end


def _radiotap(data: bytes) -> tuple[int, bool, bool]:
    if len(data) < 8 or data[0] != 0:
        raise _Unusable("unsupported_encapsulation")
    length = int.from_bytes(data[2:4], "little")
    if length < 8 or length > len(data):
        raise _Unusable("unsupported_encapsulation")
    first = present = int.from_bytes(data[4:8], "little")
    offset = 8
    while present & 0x80000000:
        if offset + 4 > length:
            raise _Unusable("unsupported_encapsulation")
        present = int.from_bytes(data[offset : offset + 4], "little")
        offset += 4
    flags = 0
    if first & 0x01:
        offset += -offset % 8 + 8
    if first & 0x02:
        if offset >= length:
            raise _Unusable("unsupported_encapsulation")
        flags = data[offset]
    return length, bool(flags & 0x10), bool(flags & 0x20)


def _ppi(data: bytes) -> tuple[int, bool]:
    if len(data) < 8 or data[0] != 0:
        raise _Unusable("unsupported_encapsulation")
    length = int.from_bytes(data[2:4], "little")
    if int.from_bytes(data[4:8], "little") != IEEE80211 or not 8 <= length <= len(data):
        raise _Unusable("unsupported_encapsulation")
    offset, fcs = 8, False
    while offset + 4 <= length:
        field_type, field_length = struct.unpack_from("<HH", data, offset)
        value = offset + 4
        if value + field_length > length:
            raise _Unusable("unsupported_encapsulation")
        if field_type == 2 and field_length >= 10:
            fcs = bool(int.from_bytes(data[value + 8 : value + 10], "little") & 0x0001)
        offset = value + field_length
    return length, fcs


def _prism(data: bytes) -> int:
    # TShark only dissects the Prism message header here, not the AVS variant.
    if len(data) < 8 or int.from_bytes(data[:4], "big") in AVS_COOKIES:
        raise _Unusable("unsupported_encapsulation")
    length = int.from_bytes(data[4:8], "little")
    if not 8 <= length <= len(data):
        length = int.from_bytes(data[4:8], "big")
    if not 8 <= length <= len(data):
        raise _Unusable("unsupported_encapsulation")
    return length


def _locate(link_type: int | None, data: bytes) -> tuple[int, int, str, str]:
    """Return EAPOL start, end of payload, receiver and transmitter addresses."""
    if link_type == ETHERNET:
        offset = 12
        for _ in range(2):
            if data[offset : offset + 2] in VLAN_TAGS:
                offset += 4
        if len(data) < offset + 2 or data[offset : offset + 2] != ETHERTYPE_EAPOL:
            raise _Unusable("unsupported_encapsulation")
        return offset + 2, len(data), _mac(data[:6]), _mac(data[6:12])
    fcs = datapad = False
    if link_type == IEEE80211:
        body = 0
    elif link_type == RADIOTAP:
        body, fcs, datapad = _radiotap(data)
    elif link_type == PPI:
        body, fcs = _ppi(data)
    elif link_type == PRISM:
        body = _prism(data)
    else:
        raise _Unusable("unsupported_encapsulation")
    end = len(data) - (4 if fcs else 0)
    if body + 24 > end:
        raise _Unusable("truncated")
    control, flags = data[body], data[body + 1]
    if control & 0x03 or (control >> 2) & 0x03 != 2 or (control >> 4) & 0x04:
        raise _Unusable("unsupported_encapsulation")
    if flags & 0x40:
        raise _Unusable("protected")
    if flags & 0x04 or data[body + 22] & 0x0F:
        raise _Unusable("unsupported_encapsulation")
    header = 24 + (6 if flags & 0x03 == 0x03 else 0)
    if control & 0x80:
        if body + header + 2 > end:
            raise _Unusable("truncated")
        if data[body + header] & 0x80:
            raise _Unusable("unsupported_encapsulation")
        header += 2 + (4 if flags & 0x80 else 0)
    if datapad:
        header += -header % 4
    llc = body + header
    if data[llc : llc + 8] != LLC_EAPOL:
        raise _Unusable("unsupported_encapsulation")
    return llc + 8, end, _mac(data[body + 4 : body + 10]), _mac(data[body + 10 : body + 16])


def read_eapol(
    link_type: int | None, data: bytes, original_length: int, frame: Frame
) -> EapolMaterial:
    """Extract one EAPOL-Key frame and require agreement with TShark's decoded fields."""
    number = frame.frame_number
    if frame.captured_length != len(data) or frame.original_length != original_length:
        return EapolMaterial(number, "unmapped")
    if len(data) < original_length:
        return EapolMaterial(number, "truncated")
    if frame.integrity_limited:
        return EapolMaterial(number, "integrity_limited")
    try:
        start, end, receiver, transmitter = _locate(link_type, data)
    except _Unusable as problem:
        return EapolMaterial(number, problem.status)
    if start + 4 > end:
        return EapolMaterial(number, "truncated")
    declared = int.from_bytes(data[start + 2 : start + 4], "big")
    if start + 4 + declared > end:
        return EapolMaterial(number, "truncated")
    eapol = data[start : start + 4 + declared]
    if eapol[1] != 3:
        return EapolMaterial(number, "field_conflict")
    if declared < EAPOL_KEY_BODY:
        return EapolMaterial(number, "length_conflict")
    key_data_length = int.from_bytes(eapol[97:99], "big")
    if declared != EAPOL_KEY_BODY + key_data_length:
        return EapolMaterial(number, "length_conflict")
    observed = (
        eapol[1],
        eapol[0],
        declared,
        eapol[4],
        int.from_bytes(eapol[5:7], "big"),
        key_data_length,
        str(int.from_bytes(eapol[9:17], "big")),
        receiver,
        transmitter,
    )
    decoded = (
        frame.eapol_type,
        frame.eapol_version,
        frame.eapol_length,
        frame.descriptor_type,
        frame.key_info,
        frame.key_data_length,
        frame.replay_counter,
        frame.ra or frame.da,
        frame.ta or frame.sa,
    )
    key_length = int.from_bytes(eapol[7:9], "big")
    if observed != decoded or frame.key_length not in {None, key_length}:
        return EapolMaterial(number, "field_conflict")
    return EapolMaterial(number, "usable", eapol, transmitter, receiver)


def extract_materials(
    path: Path, frames: Mapping[int, Frame], *, cancelled: Event | None = None
) -> dict[int, EapolMaterial]:
    """Read the requested frames in one pass. Frames that cannot be located stay unmapped."""
    result = {number: EapolMaterial(number, "unmapped") for number in frames}
    wanted = iter(sorted(frames))
    target = next(wanted, None)
    if target is None:
        return result
    try:
        with path.open("rb") as stream:
            if os.fstat(stream.fileno()).st_size == 0:
                return result
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                if data[:4] == SECTION:
                    records = _pcapng_records(data, cancelled)
                elif data[:4] in PCAP_MAGIC:
                    records = _pcap_records(data, cancelled)
                else:
                    return result
                try:
                    for number, link_type, captured, original, start in records:
                        if number < target:
                            continue
                        record = data[start : start + captured]
                        result[number] = read_eapol(link_type, record, original, frames[number])
                        target = next(wanted, None)
                        if target is None:
                            break
                finally:
                    records.close()
    except OSError:
        return {number: EapolMaterial(number, "unmapped") for number in frames}
    return result

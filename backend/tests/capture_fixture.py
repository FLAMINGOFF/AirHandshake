"""Generate offline-only synthetic protocol observations for parser integration tests.

The three MIC-bearing messages carry a fixed visible marker in each MIC field.
The packets are synthetic and carry no valid authentication material.
"""

from __future__ import annotations

import argparse
import struct
import zlib
from collections.abc import Iterable
from itertools import chain, repeat
from pathlib import Path

AP = bytes.fromhex("020000000001")
STA = bytes.fromhex("020000000002")
BROADCAST = b"\xff" * 6
SSID = b"AirHandshake Lab"
REPLAY = 9_007_199_254_740_993
EPOCH = 1_700_000_000


def _wlan_header(
    control: int, recipient: bytes, sender: bytes, third: bytes, sequence: int
) -> bytes:
    return (
        struct.pack("<HH", control, 0)
        + recipient
        + sender
        + third
        + struct.pack("<H", sequence << 4)
    )


def _rsn() -> bytes:
    cipher = b"\x00\x0f\xac\x04"
    psk = b"\x00\x0f\xac\x02"
    body = b"\x01\x00" + cipher + b"\x01\x00" + cipher + b"\x01\x00" + psk + b"\x00\x00"
    return bytes([48, len(body)]) + body


def _management_frames(ssid: bytes) -> list[bytes]:
    tags = bytes([0, len(ssid)]) + ssid + b"\x01\x01\x82" + _rsn()
    beacon = _wlan_header(0x80, BROADCAST, AP, AP, 1) + struct.pack("<QHH", 0, 100, 0x11) + tags
    request = _wlan_header(0x00, AP, STA, AP, 1) + struct.pack("<HH", 0x11, 1) + tags
    response = (
        _wlan_header(0x10, STA, AP, AP, 2) + struct.pack("<HHH", 0x11, 0, 0xC001) + b"\x01\x01\x82"
    )
    return [beacon, request, response]


def _key_frame(message: int, sequence: int, *, retry: bool = False) -> bytes:
    ap_sends = message in {1, 3}
    sender, receiver = (AP, STA) if ap_sends else (STA, AP)
    control = 0x0208 if ap_sends else 0x0108
    control |= 0x0800 if retry else 0
    key_info = {1: 0x008A, 2: 0x010A, 3: 0x13CA, 4: 0x030A}[message]
    replay = REPLAY + (2 if message >= 3 else 0)
    nonce = bytes([0x11 if ap_sends else 0x22 if message == 2 else 0]) * 32
    key_data = _rsn() if message == 2 else b"\xee" * 16 if message == 3 else b""
    descriptor = (
        struct.pack(">BHHQ", 2, key_info, 0 if message == 2 else 16, replay)
        + nonce
        + b"\x00" * 32  # Key IV, RSC and key ID.
        + bytes([0 if message == 1 else 0x55]) * 16  # Deliberately invalid MIC marker.
        + struct.pack(">H", len(key_data))
        + key_data
    )
    llc = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
    return (
        _wlan_header(
            control, receiver if ap_sends else AP, sender, AP if ap_sends else receiver, sequence
        )
        + llc
        + struct.pack(">BBH", 2, 3, len(descriptor))
        + descriptor
    )


def _frames(scenario: str, ssid: bytes, radiotap: bool) -> list[bytes]:
    frames = _management_frames(ssid) + [_key_frame(1, 3), _key_frame(2, 2)]
    if scenario == "retry":
        frames.insert(4, _key_frame(1, 3, retry=True))
    if scenario != "partial":
        frames += [_key_frame(3, 4), _key_frame(4, 3)]
    if scenario == "truncated":
        frames[-1] = frames[-1][:-10]
    if scenario == "bad_fcs":
        header = b"\x00\x00\x09\x00\x02\x00\x00\x00\x10"
        frames = [
            header + frame + struct.pack("<I", zlib.crc32(frame) ^ (index == 4))
            for index, frame in enumerate(frames)
        ]
    elif radiotap:
        frames = [b"\x00\x00\x08\x00\x00\x00\x00\x00" + frame for frame in frames]
    return frames


def _pcap(path: Path, frames: Iterable[bytes], link: int) -> None:
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65_535, link))
        for index, frame in enumerate(frames):
            seconds, microseconds = divmod(index * 1000, 1_000_000)
            stream.write(
                struct.pack("<IIII", EPOCH + seconds, microseconds, len(frame), len(frame))
            )
            stream.write(frame)


def _block(block_type: int, body: bytes, endian: str) -> bytes:
    length = len(body) + 12
    return struct.pack(endian + "II", block_type, length) + body + struct.pack(endian + "I", length)


def _section(frames: list[bytes], link: int, endian: str, *, two_interfaces: bool = False) -> bytes:
    section = _block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1), endian)
    option = struct.pack(endian + "HH", 9, 1) + b"\x06\0\0\0" + b"\0\0\0\0"
    description = _block(1, struct.pack(endian + "HHI", link, 0, 65_535) + option, endian)
    packets = []
    for index, frame in enumerate(frames):
        ticks = EPOCH * 1_000_000 + index * 1000
        high, low = divmod(ticks, 2**32)
        padded = frame + b"\x00" * (-len(frame) % 4)
        interface_id = index % 2 if two_interfaces else 0
        body = (
            struct.pack(endian + "IIIII", interface_id, high, low, len(frame), len(frame)) + padded
        )
        packets.append(_block(6, body, endian))
    return section + description * (2 if two_interfaces else 1) + b"".join(packets)


def make_capture(
    path: Path,
    *,
    scenario: str = "complete",
    radiotap: bool = False,
    multi_stream: bool = False,
    ssid: bytes = SSID,
) -> Path:
    if scenario not in {"complete", "partial", "retry", "truncated", "bad_fcs"} or len(ssid) > 32:
        raise ValueError("Unsupported synthetic fixture configuration")
    frames = _frames(scenario, ssid, radiotap)
    link = 127 if radiotap or scenario == "bad_fcs" else 105
    if path.suffix == ".pcapng":
        data = _section(frames, link, "<", two_interfaces=multi_stream)
        if multi_stream:
            data += _section(frames, link, ">")
        path.write_bytes(data)
    else:
        _pcap(path, frames, link)
    return path


def make_ethernet_capture(path: Path) -> Path:
    """Keep only the synthetic key records, with Ethernet link headers."""
    frames = []
    for message, wireless in enumerate(_frames("complete", SSID, False)[3:], 1):
        source, destination = (AP, STA) if message in {1, 3} else (STA, AP)
        frames.append(destination + source + b"\x88\x8e" + wireless[32:])
    _pcap(path, frames, 1)
    return path


def make_busy_capture(path: Path, traffic: str, count: int) -> Path:
    """Prefix the synthetic key exchange with unrelated or repeated observations."""
    frames = _frames("complete", SSID, False)
    if traffic == "protected":
        background = (
            _wlan_header(0x4208, STA, AP, AP, index % 4096)
            + bytes.fromhex("0100002000000000")
            + b"\xa5" * 60
            for index in range(count)
        )
    elif traffic == "ack":
        background = repeat(struct.pack("<HH", 0x00D4, 0) + STA, count)
    elif traffic == "beacon":
        background = (_management_frames(f"changed-{index}".encode())[0] for index in range(count))
    else:
        raise ValueError(f"Unknown synthetic traffic: {traffic}")
    _pcap(path, chain(frames[:3], background, frames[3:]), 105)
    return path


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output", type=Path)
    cli.add_argument(
        "--scenario",
        choices=("complete", "partial", "retry", "truncated", "bad_fcs"),
        default="complete",
    )
    cli.add_argument("--radiotap", action="store_true")
    cli.add_argument("--multi-stream", action="store_true")
    args = cli.parse_args()
    make_capture(
        args.output, scenario=args.scenario, radiotap=args.radiotap, multi_stream=args.multi_stream
    )

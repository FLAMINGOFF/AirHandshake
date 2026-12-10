"""Read capture container metadata without dissecting wireless packets."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Callable


class ParseError(Exception):
    def __init__(self, code: str, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable


class ParseCancelled(ParseError):
    def __init__(self):
        super().__init__("CANCELLED", "分析已取消。")


@dataclass(frozen=True)
class Interface:
    stream_key: str
    section_number: int
    interface_id: int
    link_type: int
    timestamp_resolution: str


@dataclass(frozen=True)
class CaptureLayout:
    format: str
    interfaces: tuple[Interface, ...]
    section_count: int
    damaged: bool = False
    rounding_required: bool = False


PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", "10^-6 s"),
    b"\xa1\xb2\xc3\xd4": (">", "10^-6 s"),
    b"\x4d\x3c\xb2\xa1": ("<", "10^-9 s"),
    b"\xa1\xb2\x3c\x4d": (">", "10^-9 s"),
}
SECTION = b"\x0a\x0d\x0d\x0a"
BYTE_ORDER = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
WIRELESS = frozenset({105, 119, 127, 192})
ETHERNET = 1


def _unsupported() -> ParseError:
    return ParseError("UNSUPPORTED_CAPTURE", "请选择未压缩的 pcap 或 pcapng 抓包。")


def _damaged() -> ParseError:
    return ParseError("CAPTURE_DAMAGED", "抓包容器损坏或包含截断的记录。")


def _file_error() -> ParseError:
    return ParseError("CAPTURE_UNREADABLE", "无法读取本次导入的文件。", retryable=True)


def detect_format(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            magic = stream.read(4)
    except OSError as exc:
        raise _file_error() from exc
    if magic == SECTION:
        return "pcapng"
    if magic in PCAP_MAGIC:
        return "pcap"
    raise _unsupported()


def _resolution(
    stream: BinaryIO, end: int, endian: str, checkpoint: Callable[[], None]
) -> tuple[str, bool]:
    """Interpret the pcapng if_tsresol option where present."""
    count = 0
    while stream.tell() + 4 <= end:
        if count % 256 == 0:
            checkpoint()
        count += 1
        option, length = struct.unpack(endian + "HH", stream.read(4))
        if option == 0:
            break
        padded = (length + 3) & ~3
        if stream.tell() + padded > end:
            break
        if option == 9 and length == 1:
            encoded = stream.read(1)[0]
            base = 2 if encoded & 0x80 else 10
            exponent = encoded & 0x7F
            return f"{base}^-{exponent} s", exponent > 9
        stream.seek(padded, 1)
    return "10^-6 s", False


def _pcapng_layout(stream: BinaryIO, size: int, checkpoint: Callable[[], None]) -> CaptureLayout:
    position = 0
    section = -1
    interface_id = 0
    interfaces: list[Interface] = []
    endian: str | None = None
    damaged = False
    rounding_required = False
    block_count = 0
    while position < size:
        if block_count % 256 == 0:
            checkpoint()
        block_count += 1
        stream.seek(position)
        header = stream.read(12)
        if len(header) < 12:
            damaged = True
            break
        is_section = header[:4] == SECTION
        if is_section:
            endian = BYTE_ORDER.get(header[8:12])
        if endian is None:
            damaged = True
            break
        block_type, length = struct.unpack(endian + "II", header[:8])
        next_position = position + length
        if length < 12 or length % 4 or next_position > size:
            damaged = True
            break
        stream.seek(next_position - 4)
        if stream.read(4) != header[4:8]:
            damaged = True
            break
        if is_section:
            if length < 28:
                damaged = True
                break
            section += 1
            interface_id = 0
        elif block_type == 1:
            if length < 20 or section < 0:
                damaged = True
                break
            link_type = struct.unpack(endian + "H", header[8:10])[0]
            stream.seek(position + 16)
            resolution, rounds = _resolution(stream, next_position - 4, endian, checkpoint)
            rounding_required |= rounds
            interfaces.append(
                Interface(f"{section}:{interface_id}", section, interface_id, link_type, resolution)
            )
            interface_id += 1
            if len(interfaces) > 4096:
                raise ParseError("CAPTURE_LAYOUT_UNSUPPORTED", "抓包包含过多捕获接口。")
        position = next_position
    if damaged and not interfaces:
        raise _damaged()
    return CaptureLayout("pcapng", tuple(interfaces), section + 1, damaged, rounding_required)


def inspect_layout(path: Path, checkpoint: Callable[[], None]) -> CaptureLayout:
    try:
        size = path.stat().st_size
        with path.open("rb") as stream:
            header = stream.read(24)
            if header[:4] == SECTION:
                return _pcapng_layout(stream, size, checkpoint)
            fields = PCAP_MAGIC.get(header[:4])
            if fields is None:
                raise _unsupported()
            if len(header) < 24:
                raise _damaged()
            endian, resolution = fields
            # The upper 16 bits hold additional link metadata, including FCS length.
            link_type = struct.unpack_from(endian + "H", header, 20 if endian == "<" else 22)[0]
            return CaptureLayout("pcap", (Interface("0:0", 0, 0, link_type, resolution),), 1)
    except OSError as exc:
        raise _file_error() from exc

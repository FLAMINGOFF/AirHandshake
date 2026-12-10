"""Passive TShark adapter for saved IEEE 802.11 captures."""

from __future__ import annotations

import functools
import os
import re
import secrets
import shutil
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from sys import platform
from time import monotonic

from ..core.models import Frame
from .capture import (
    ETHERNET,
    WIRELESS,
    Interface,
    ParseCancelled,
    ParseError,
    detect_format,
    inspect_layout,
)
from .fields import FIELD_NAMES, OPTIONAL, check_frame_number, number
from .process import TsharkProcess, checkpoint
from .retention import EvidenceRetention

__all__ = [
    "Interface",
    "ParseCancelled",
    "ParseError",
    "ParseLimits",
    "ParseResult",
    "ParserCapabilities",
    "detect_format",
    "parse_capture",
    "probe_capabilities",
]

ALLOWED_DISSECTORS = "frame,radiotap,ppi,prism,wlan_radio,wlan,llc,eapol,wlan_rsna_eapol,eth,vlan"
SUPPORTED_ENCAPSULATIONS = "支持 IEEE 802.11、Radiotap、PPI、Prism 及仅用于 EAPOL 的 Ethernet。"
MAC_APP_TSHARK = Path("/Applications/Wireshark.app/Contents/MacOS/tshark")


@dataclass(frozen=True)
class ParserCapabilities:
    available: bool
    version: str | None = None
    features: tuple[str, ...] = ()
    reason: str | None = None


@dataclass(frozen=True)
class ParseLimits:
    seconds: float = 60
    max_frames: int = 3_300_000
    max_related_frames: int = 50_000
    max_output_bytes: int = 256 * 1024 * 1024
    max_related_frames_hard: int = 75_000


@dataclass(frozen=True)
class ParseResult:
    frames: list[Frame]
    format: str
    processed_frames: int
    stop_reason: str | None
    limitations: tuple[str, ...]
    interfaces: tuple[Interface, ...]
    tshark_version: str | None
    protected_frame_count: int = 0
    dropped_evidence_count: int = 0
    scan_complete: bool = False


def _discover() -> Path | None:
    configured = os.environ.get("AIRHANDSHAKE_TSHARK") or os.environ.get("TSHARK")
    if configured:
        matches = [shutil.which(configured)]
    else:
        matches = [shutil.which("tshark")]
        if platform == "darwin":
            matches.append(str(MAC_APP_TSHARK))
        elif platform == "win32":
            for variable in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
                directory = os.environ.get(variable)
                if directory:
                    matches.append(str(Path(directory, "Wireshark", "tshark.exe")))
    for match in matches:
        if match:
            path = Path(match)
            if path.is_file() and os.access(path, os.X_OK):
                return path.resolve()
    return None


@functools.lru_cache(maxsize=4)
def _probe(binary: Path, _modified_ns: int) -> tuple[ParserCapabilities, dict[str, str]]:
    version: str | None = None
    requested = {field.encode("ascii") for field in FIELD_NAMES.values()}
    present: set[bytes] = set()
    try:
        with tempfile.TemporaryDirectory(prefix="airhandshake-tshark-") as directory:
            profile = Path(directory)
            deadline = monotonic() + 15
            with TsharkProcess([str(binary), "--version"], profile) as task:
                for row in task.lines(deadline, None, 256 * 1024):
                    if version is None:
                        match = re.match(rb"TShark \(Wireshark\) (\d+\.\d+\.\d+(?:rc\d+)?)", row)
                        if match:
                            version = match[1].decode("ascii")
            with TsharkProcess([str(binary), "-G", "fields"], profile) as task:
                for row in task.lines(deadline, None, 64 * 1024 * 1024):
                    parts = row.split(b"\t", 3)
                    if len(parts) >= 3 and parts[0] == b"F" and parts[2] in requested:
                        present.add(parts[2])
    except (OSError, ParseError):
        return ParserCapabilities(False, version, reason="无法检查本机 TShark 的解析能力。"), {}
    mapped = {key: field for key, field in FIELD_NAMES.items() if field.encode("ascii") in present}
    required = set(FIELD_NAMES) - OPTIONAL
    if not required.issubset(mapped):
        return ParserCapabilities(
            False, version, reason="本机 TShark 缺少必要的 802.11/EAPOL 字段。"
        ), {}
    features = ["pcap", "pcapng", "ieee_80211", "radiotap", "ppi", "prism", "eapol"]
    if {"section", "interface"}.issubset(mapped):
        features.append("pcapng_multi_section")
    return ParserCapabilities(True, version, tuple(features)), mapped


def _local_tshark() -> tuple[Path | None, ParserCapabilities, dict[str, str]]:
    try:
        binary = _discover()
        if binary is not None:
            return binary, *_probe(binary, binary.stat().st_mtime_ns)
    except OSError:
        pass
    return None, ParserCapabilities(False, reason="未找到本机 TShark。"), {}


def probe_capabilities() -> ParserCapabilities:
    _, capabilities, _ = _local_tshark()
    return capabilities


def _frame_interface(
    row: dict[str, str],
    capture_format: str,
    section_count: int,
    interfaces: dict[tuple[int, int], Interface],
) -> Interface:
    section = number(row.get("section", ""))
    interface = number(row.get("interface", ""))
    if capture_format == "pcap":
        return interfaces[(0, 0)]
    if section is None and section_count > 1:
        raise ParseError(
            "CAPTURE_LAYOUT_UNSUPPORTED", "当前 TShark 无法区分抓包中的多个 pcapng section。"
        )
    section_number = section - 1 if section is not None else 0
    if interface is None:
        candidates = [
            entry for entry in interfaces.values() if entry.section_number == section_number
        ]
        if len(candidates) == 1:
            return candidates[0]
    elif (section_number, interface) in interfaces:
        return interfaces[(section_number, interface)]
    raise ParseError("CAPTURE_LAYOUT_UNSUPPORTED", "无法确定捕获帧所属的 pcapng 接口。")


def parse_capture(
    path: Path,
    *,
    cancelled: threading.Event | None = None,
    progress: Callable[[int], None] | None = None,
    limits: ParseLimits | None = None,
) -> ParseResult:
    bounds = limits or ParseLimits()
    deadline = monotonic() + bounds.seconds

    def check() -> None:
        checkpoint(deadline, cancelled)

    check()
    layout = inspect_layout(path, check)
    binary, capabilities, mapped = _local_tshark()
    check()
    if binary is None or not capabilities.available:
        raise ParseError(
            "TSHARK_UNAVAILABLE", capabilities.reason or "TShark 不可用。", retryable=True
        )
    if layout.section_count > 1 and not {"section", "interface"}.issubset(mapped):
        raise ParseError(
            "CAPTURE_LAYOUT_UNSUPPORTED", "当前 TShark 无法区分抓包中的多个 pcapng section。"
        )

    limitations: list[str] = []
    supported_links = WIRELESS | {ETHERNET}
    if layout.interfaces and all(
        item.link_type not in supported_links for item in layout.interfaces
    ):
        raise ParseError(
            "LINK_TYPE_UNSUPPORTED", f"抓包使用无法解析的链路封装。{SUPPORTED_ENCAPSULATIONS}"
        )
    if any(item.link_type not in supported_links for item in layout.interfaces):
        limitations.append(f"抓包包含无法解析的链路封装。{SUPPORTED_ENCAPSULATIONS}")
    if any(item.link_type == ETHERNET for item in layout.interfaces):
        limitations.append("Ethernet 接口仅提供 EAPOL 字段，无线会话需要 802.11 捕获。")
    if layout.rounding_required:
        limitations.append("部分接口的原始时间精度无法用整数纳秒表示，TShark 输出可能发生舍入。")
    interfaces = {(item.section_number, item.interface_id): item for item in layout.interfaces}
    evidence = EvidenceRetention(
        bounds.max_related_frames, bounds.max_related_frames_hard, secrets.token_bytes(16)
    )
    number_seen = 0
    stop_reason: str | None = None

    command = [
        str(binary),
        "-n",
        "-l",
        "-r",
        str(path.resolve()),
        "--only-protocols",
        ALLOWED_DISSECTORS,
        "-o",
        "wlan.enable_decryption:FALSE",
        "-o",
        "wlan.check_checksum:TRUE",
        "-T",
        "fields",
        "-E",
        "separator=/t",
        "-E",
        "occurrence=a",
        "-E",
        "aggregator=,",
    ]
    for field in mapped.values():
        command.extend(["-e", field])

    try:
        with tempfile.TemporaryDirectory(prefix="airhandshake-tshark-") as directory:
            with TsharkProcess(command, Path(directory)) as task:
                for line in task.lines(deadline, cancelled, bounds.max_output_bytes):
                    values = line.rstrip(b"\r\n").decode("ascii", errors="replace").split("\t")
                    if len(values) != len(mapped):
                        raise ParseError(
                            "TSHARK_OUTPUT_INVALID", "TShark 返回了无法识别的字段记录。"
                        )
                    row = dict(zip(mapped, values, strict=True))
                    frame_number = check_frame_number(row, number_seen)
                    if frame_number > bounds.max_frames:
                        raise ParseError("FRAME_LIMIT", "解析已达到扫描帧数上限。")
                    interface = _frame_interface(
                        row, layout.format, layout.section_count, interfaces
                    )
                    if interface.link_type in supported_links:
                        evidence.observe(row, frame_number, interface)
                    number_seen = frame_number
                    if progress is not None and (number_seen == 1 or number_seen % 256 == 0):
                        progress(number_seen)
    except ParseCancelled:
        raise
    except ParseError as exc:
        if not number_seen:
            raise
        stop_reason = exc.code
        limitations.append(exc.message)

    check_cancelled = cancelled is not None and cancelled.is_set()
    if check_cancelled:
        raise ParseCancelled()
    if layout.damaged and stop_reason is None:
        if not number_seen:
            raise ParseError("CAPTURE_DAMAGED", "抓包容器损坏或包含截断的记录。")
        stop_reason = "CAPTURE_DAMAGED"
        limitations.append("抓包容器包含损坏或截断的记录。")
    scan_complete = stop_reason is None
    if evidence.dropped_frames:
        limitations.append(
            f"达到证据软上限，省略 {evidence.dropped_frames} 条非关键证据。"
            "后续仍检查了 EAPOL 和无线管理事件。"
        )
        stop_reason = stop_reason or "RELATED_FRAME_LIMIT"
    if progress is not None:
        progress(number_seen)
    return ParseResult(
        evidence.frames,
        layout.format,
        number_seen,
        stop_reason,
        tuple(limitations),
        layout.interfaces,
        capabilities.version,
        evidence.protected_frames,
        evidence.dropped_frames,
        scan_complete,
    )

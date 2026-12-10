"""Classify key exchanges from observable fields and address direction."""

from .models import Classification, Direction, Frame, Role

KEY_DESCRIPTOR_MASK = 0x0007
PAIRWISE_KEY = 0x0008
INSTALL = 0x0040
ACK = 0x0080
MIC = 0x0100
SECURE = 0x0200
ERROR = 0x0400
REQUEST = 0x0800
ENCRYPTED = 0x1000
MESSAGE_FLAGS = INSTALL | ACK | MIC | SECURE | ENCRYPTED
KeyClassification = tuple[Role, Classification, list[str]]

_PATTERNS: dict[tuple[Direction, int], Role] = {
    ("sta_to_ap", MIC): "M2",
    ("ap_to_sta", INSTALL | ACK | MIC | SECURE): "M3",
    ("ap_to_sta", INSTALL | ACK | MIC | SECURE | ENCRYPTED): "M3",
}


def key_flag(key_info: int | None, mask: int) -> bool | None:
    return None if key_info is None else bool(key_info & mask)


def descriptor_version(frame: Frame) -> int | None:
    return None if frame.key_info is None else frame.key_info & KEY_DESCRIPTOR_MASK


def counter(frame: Frame) -> int | None:
    value = frame.replay_counter
    if (
        value is None
        or not value
        or len(value) > 20
        or not value.isascii()
        or not value.isdecimal()
    ):
        return None
    result = int(value)
    return result if result < 2**64 else None


def counter_text(frame: Frame) -> str | None:
    value = counter(frame)
    return None if value is None else str(value)


def identify_peer(frame: Frame) -> tuple[str, Direction] | None:
    """Use transmitter and receiver addresses where available."""

    ap = frame.bssid
    source = frame.ta or frame.sa
    destination = frame.ra or frame.da
    if not ap or not source or not destination or (frame.to_ds and frame.from_ds):
        return None
    if source == ap and destination != ap and not (int(destination[:2], 16) & 1):
        return destination, "ap_to_sta"
    if destination == ap and source != ap and not (int(source[:2], 16) & 1):
        return source, "sta_to_ap"
    return None


def classify(
    frame: Frame, direction: Direction, matching_ap_roles: frozenset[Role] = frozenset()
) -> KeyClassification:
    info = frame.key_info
    limited = ["捕获截断、解析错误或帧校验异常，字段完整性待复核。"]
    if info is None:
        return (
            "unknown",
            "ambiguous",
            limited if frame.integrity_limited else ["缺少可辨认的 Key Information 字段。"],
        )
    if info & (ERROR | REQUEST):
        if frame.integrity_limited:
            return "unknown", "ambiguous", limited
        return "unknown", "unsupported", ["Key Request 或 Error 置位，属于独立消息类型。"]
    if not info & PAIRWISE_KEY:
        if frame.integrity_limited:
            return "group_key", "ambiguous", limited
        return "group_key", "unsupported", ["Key Type 为 0，属于组密钥消息。"]

    flags = info & MESSAGE_FLAGS
    if direction == "ap_to_sta" and flags & (ACK | MIC) == ACK:
        role: Role = "M1"
        reasons = ["AP 发送且 ACK 置位、MIC 未置位，符合 M1。"]
    elif direction == "sta_to_ap" and flags == MIC | SECURE:
        role, reasons = secure_reply(frame, matching_ap_roles)
    else:
        role = _PATTERNS.get((direction, flags), "unknown")
        reasons = (
            [f"方向及 ACK、MIC、Install、Secure 标志组合符合 {role}。"]
            if role != "unknown"
            else ["报文方向及 ACK、MIC、Install、Secure 标志尚不能唯一识别消息。"]
        )
    if frame.integrity_limited:
        return role, "ambiguous", limited
    if role == "unknown":
        if frame.tshark_message is not None:
            reasons.append(f"TShark 提示该帧为 M{frame.tshark_message}。")
        return role, "ambiguous", reasons

    if frame.tshark_message is not None and role != f"M{frame.tshark_message}":
        reasons.append(f"TShark 的 M{frame.tshark_message} 提示与该组合冲突。")
        return role, "ambiguous", reasons
    if counter(frame) is None:
        reasons.append("缺少有效的 replay counter。")
        return role, "ambiguous", reasons
    if role in {"M1", "M2", "M3"} and frame.nonce_fingerprint is None:
        reasons.append("缺少该阶段预期出现的非零 nonce。")
        return role, "ambiguous", reasons
    if role != "M1" and frame.mic_present is False:
        reasons.append("MIC 标志已置位，但捕获未提供完整的 MIC 字段。")
        return role, "ambiguous", reasons
    if frame.descriptor_type is None:
        reasons.append("缺少 Key Descriptor Type。")
        return role, "ambiguous", reasons
    if frame.descriptor_type != 2 or descriptor_version(frame) != 2:
        reasons.append("Key Descriptor Type 或 Version 超出首版 WPA2 分析范围。")
        return role, "unsupported", reasons
    return role, "supported", reasons


def secure_reply(frame: Frame, matching_ap_roles: frozenset[Role]) -> tuple[Role, list[str]]:
    length = frame.key_data_length
    if length is not None and length >= 0:
        role: Role = "M2" if length > 0 else "M4"
        request = "M1" if role == "M2" else "M3"
        if matching_ap_roles and request not in matching_ap_roles:
            return "unknown", ["Key Data 长度与 Replay Counter 对应的 AP 消息冲突。"]
        return role, [f"客户端 Secure 应答的 Key Data 长度为 {length}，符合 {role}。"]
    if matching_ap_roles == {"M1"} and frame.nonce_fingerprint is not None:
        return "M2", ["客户端应答含非零 nonce，Replay Counter 与前一条 M1 对应。"]
    if matching_ap_roles == {"M3"}:
        return "M4", ["客户端应答的 Replay Counter 与前一条 M3 对应。"]
    return "unknown", ["缺少 Key Data 长度或可唯一对应的 AP 消息，无法区分 M2 与 M4。"]

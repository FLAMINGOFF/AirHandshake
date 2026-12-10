"""Translate TShark's installed field representation into private observations."""

from __future__ import annotations

import hashlib
import re

from ..core.models import Frame
from .capture import Interface, ParseError

FIELD_NAMES = {
    "number": "frame.number",
    "timestamp": "frame.time_epoch",
    "section": "frame.section_number",
    "interface": "frame.interface_id",
    "original": "frame.len",
    "captured": "frame.cap_len",
    "bssid": "wlan.bssid",
    "ta": "wlan.ta",
    "ra": "wlan.ra",
    "sa": "wlan.sa",
    "da": "wlan.da",
    "eth_sa": "eth.src",
    "eth_da": "eth.dst",
    "to_ds": "wlan.fc.tods",
    "from_ds": "wlan.fc.fromds",
    "retry": "wlan.fc.retry",
    "protected": "wlan.fc.protected",
    "sequence": "wlan.seq",
    "fragment": "wlan.frag",
    "fcs_status": "wlan.fcs.status",
    "radiotap_bad_fcs": "radiotap.flags.badfcs",
    "ppi_bad_fcs": "ppi.80211-common.flags.fcs-invalid",
    "channel": "wlan_radio.channel",
    "subtype": "wlan.fc.type_subtype",
    "status_code": "wlan.fixed.status_code",
    "reason_code": "wlan.fixed.reason_code",
    "ssid": "wlan.ssid",
    "akm": "wlan.rsn.akms",
    "pairwise": "wlan.rsn.pcs",
    "group": "wlan.rsn.gcs",
    "rsn_version": "wlan.rsn.version",
    "rsn_capabilities": "wlan.rsn.capabilities",
    "rsn_group_management_cipher": "wlan.rsn.gmcs",
    "rsn_extension_capabilities": "wlan.rsnx",
    "legacy_akm": "wlan.wfa.ie.wpa.akms",
    "legacy_pairwise": "wlan.wfa.ie.wpa.ucs",
    "legacy_group": "wlan.wfa.ie.wpa.mcs",
    "eapol_type": "eapol.type",
    "eapol_version": "eapol.version",
    "eapol_length": "eapol.len",
    "descriptor_type": "eapol.keydes.type",
    "key_info": "wlan_rsna_eapol.keydes.key_info",
    "key_length": "eapol.keydes.key_len",
    "replay_counter": "eapol.keydes.replay_counter",
    "nonce": "wlan_rsna_eapol.keydes.nonce",
    "message": "wlan_rsna_eapol.keydes.msgnr",
    "data_length": "wlan_rsna_eapol.keydes.data_len",
    "malformed": "_ws.malformed.expert",
}
OPTIONAL = {
    "section",
    "interface",
    "eth_sa",
    "eth_da",
    "fcs_status",
    "radiotap_bad_fcs",
    "ppi_bad_fcs",
    "channel",
    "rsn_version",
    "rsn_capabilities",
    "rsn_group_management_cipher",
    "rsn_extension_capabilities",
    "legacy_akm",
    "legacy_pairwise",
    "legacy_group",
    "message",
    "malformed",
    "key_length",
}
MANAGEMENT_SUBTYPES = {0, 1, 2, 3, 5, 8, 10, 11, 12}
MAC_ADDRESS = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE)
TIMESTAMP = re.compile(r"-?\d+(?:\.\d+)?", re.ASCII)


def number(field: str) -> int | None:
    part = field.partition(",")[0]
    try:
        return int(part, 16 if part.lower().startswith("0x") else 10)
    except ValueError:
        return None


def flag(field: str) -> bool | None:
    text = field.partition(",")[0].lower()
    if text in {"false", "true"}:
        return text == "true"
    flag = number(field)
    return bool(flag) if flag in {0, 1} else None


def _address(field: str) -> str | None:
    part = field.partition(",")[0]
    return part.lower() if MAC_ADDRESS.fullmatch(part) else None


def _bytes(field: str) -> bytes | None:
    part = field.partition(",")[0].removeprefix("0x")
    try:
        return bytes.fromhex(part.replace(":", "")) if part else None
    except ValueError:
        return None


def _suites(field: str) -> tuple[str, ...]:
    values: list[str] = []
    for value in field.split(","):
        suite = number(value)
        if suite is not None and 0 <= suite <= 0xFFFFFFFF:
            oui = (suite >> 8).to_bytes(3, "big").hex(":")
            selector = f"{oui}:{suite & 0xFF}"
            if selector not in values:
                values.append(selector)
    return tuple(values)


def _capability_octets(field: str) -> tuple[str, ...]:
    """Normalize the ordered public capability bits of the RSN Extension."""
    octets = []
    for occurrence in field.split(","):
        value = number(occurrence)
        if value is not None and 0 <= value <= 0xFF:
            octets.append(f"0x{value:02x}")
    return tuple(octets)


def decode_frame(
    row: dict[str, str], frame_number: int, interface: Interface, nonce_salt: bytes
) -> Frame | None:
    eapol_type = number(row["eapol_type"])
    subtype = number(row["subtype"])
    protected = flag(row["protected"])
    if eapol_type is None and subtype not in MANAGEMENT_SUBTYPES and not protected:
        return None

    original = number(row["original"])
    captured = number(row["captured"])
    warnings: list[str] = []
    truncated = original is not None and captured is not None and captured < original
    if truncated:
        warnings.append("捕获长度短于原始帧长度。")
    fcs_status = number(row.get("fcs_status", ""))
    if flag(row.get("radiotap_bad_fcs", "")) or flag(row.get("ppi_bad_fcs", "")):
        fcs_status = 0
    if fcs_status == 0:
        warnings.append("帧校验序列（FCS）未通过。")
    malformed = bool(row.get("malformed"))
    if malformed:
        warnings.append("TShark 标记此帧解析异常。")

    key_info = number(row["key_info"])
    descriptor = number(row["descriptor_type"])
    length = number(row["eapol_length"])
    data_length = number(row["data_length"])
    if eapol_type == 3:
        if descriptor is None or malformed:
            truncated = True
        if descriptor == 2 and key_info is not None and key_info & 7 == 2:
            if length is None or data_length is None or length != 95 + data_length:
                truncated = True
                warnings.append("EAPOL-Key 长度不完整或与声明不一致。")

    replay = number(row["replay_counter"])
    nonce = _bytes(row["nonce"])
    nonce_fingerprint = None
    if nonce is not None and len(nonce) == 32 and any(nonce):
        nonce_fingerprint = hashlib.blake2s(nonce, key=nonce_salt, digest_size=16).hexdigest()
    mic_present = None
    if key_info is not None and descriptor == 2 and key_info & 7 == 2 and not truncated:
        # This describes the advertised field in a structurally complete v2 descriptor.
        mic_present = bool(key_info & 0x0100)
    timestamp = row["timestamp"].partition(",")[0]
    ssid = _bytes(row["ssid"])
    if ssid is not None and len(ssid) > 32:
        warnings.append("SSID 字段超过 32 字节。")
        ssid = None

    return Frame(
        frame_number=frame_number,
        stream_key=interface.stream_key,
        timestamp=timestamp if TIMESTAMP.fullmatch(timestamp) else None,
        interface_id=interface.interface_id,
        section_number=interface.section_number,
        link_type=interface.link_type,
        original_length=original,
        captured_length=captured,
        bssid=_address(row["bssid"]),
        ta=_address(row["ta"]),
        ra=_address(row["ra"]),
        sa=_address(row["sa"]) or _address(row.get("eth_sa", "")),
        da=_address(row["da"]) or _address(row.get("eth_da", "")),
        to_ds=flag(row["to_ds"]),
        from_ds=flag(row["from_ds"]),
        retry=flag(row["retry"]),
        protected=protected,
        sequence=number(row["sequence"]),
        fragment=number(row["fragment"]),
        fcs_status=fcs_status,
        channel=number(row.get("channel", "")),
        subtype=subtype,
        status_code=number(row["status_code"]),
        reason_code=number(row["reason_code"]),
        ssid=ssid,
        akm=_suites(row["akm"]) or _suites(row.get("legacy_akm", "")),
        pairwise=_suites(row["pairwise"]) or _suites(row.get("legacy_pairwise", "")),
        group=_suites(row["group"]) or _suites(row.get("legacy_group", "")),
        rsn_version=number(row.get("rsn_version", "")),
        rsn_capabilities=number(row.get("rsn_capabilities", "")),
        rsn_group_management_cipher=_suites(row.get("rsn_group_management_cipher", "")),
        rsn_extension_capabilities=_capability_octets(row.get("rsn_extension_capabilities", "")),
        eapol_type=eapol_type,
        eapol_version=number(row["eapol_version"]),
        eapol_length=length,
        descriptor_type=descriptor,
        key_info=key_info,
        key_length=number(row.get("key_length", "")),
        key_data_length=data_length,
        replay_counter=str(replay) if replay is not None and 0 <= replay < 2**64 else None,
        nonce_fingerprint=nonce_fingerprint,
        mic_present=mic_present,
        tshark_message=number(row.get("message", "")),
        truncated=truncated,
        warnings=tuple(warnings),
        malformed=malformed,
    )


def check_frame_number(row: dict[str, str], seen: int) -> int:
    frame = number(row["number"])
    if frame != seen + 1:
        raise ParseError("TSHARK_OUTPUT_INVALID", "TShark 返回的帧号不连续。")
    return frame

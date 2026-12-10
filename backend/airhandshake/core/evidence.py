"""Build frame details from the explicitly supported field set."""

from .classification import (
    ACK,
    ENCRYPTED,
    INSTALL,
    MIC,
    PAIRWISE_KEY,
    SECURE,
    counter_text,
    descriptor_version,
    key_flag,
)
from .models import Frame, FrameAddresses, FrameEvidence, FrameLengths


def ssid_label(ssid: bytes | None) -> str | None:
    if not ssid or not any(ssid):
        return None
    text = ssid.decode("utf-8", errors="backslashreplace")
    return "".join(
        character if character.isprintable() else repr(character)[1:-1] for character in text
    )


def frame_evidence(capture_id: str, frame: Frame) -> FrameEvidence:
    info = frame.key_info
    warnings = list(frame.warnings)
    if frame.truncated:
        warnings.append("捕获长度或 EAPOL 内容不完整。")
    if frame.fcs_status == 0:
        warnings.append("TShark 报告 FCS 校验异常。")
    if frame.malformed:
        warnings.append("TShark 标记此帧解析异常。")
    return FrameEvidence(
        capture_id=capture_id,
        frame_number=frame.frame_number,
        stream_key=frame.stream_key,
        timestamp=frame.timestamp,
        lengths=FrameLengths(
            original=frame.original_length,
            captured=frame.captured_length,
            truncated=frame.truncated,
        ),
        addresses=FrameAddresses(
            bssid=frame.bssid, ta=frame.ta, ra=frame.ra, sa=frame.sa, da=frame.da
        ),
        fields={
            "interface_id": frame.interface_id,
            "section_number": frame.section_number,
            "link_type": frame.link_type,
            "to_ds": frame.to_ds,
            "from_ds": frame.from_ds,
            "retry": frame.retry,
            "protected": frame.protected,
            "sequence": frame.sequence,
            "fragment": frame.fragment,
            "fcs_status": frame.fcs_status,
            "malformed": frame.malformed,
            "channel": frame.channel,
            "subtype": frame.subtype,
            "status_code": frame.status_code,
            "reason_code": frame.reason_code,
            "ssid_display": ssid_label(frame.ssid),
            "ssid_hex": frame.ssid.hex() if frame.ssid is not None else None,
            "akm": list(frame.akm),
            "pairwise": list(frame.pairwise),
            "group": list(frame.group),
            "rsn_version": frame.rsn_version,
            "rsn_capabilities": frame.rsn_capabilities,
            "rsn_group_management_cipher": list(frame.rsn_group_management_cipher),
            "rsn_extension_capabilities": list(frame.rsn_extension_capabilities),
            "eapol_type": frame.eapol_type,
            "eapol_version": frame.eapol_version,
            "eapol_length": frame.eapol_length,
            "descriptor_type": frame.descriptor_type,
            "descriptor_version": descriptor_version(frame),
            "key_info": info,
            "key_length": frame.key_length,
            "key_data_length": frame.key_data_length,
            "pairwise_key": key_flag(info, PAIRWISE_KEY),
            "ack": key_flag(info, ACK),
            "mic_flag": key_flag(info, MIC),
            "install": key_flag(info, INSTALL),
            "secure": key_flag(info, SECURE),
            "encrypted_key_data": key_flag(info, ENCRYPTED),
            "replay_counter": counter_text(frame),
            "nonce_present": (
                frame.nonce_fingerprint is not None
                if frame.eapol_type == 3 and not frame.truncated
                else None
            ),
            "mic_present": frame.mic_present,
            "tshark_message": frame.tshark_message,
        },
        warnings=list(dict.fromkeys(warnings)),
    )

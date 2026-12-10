"""Decide whether one attempt holds unambiguous material for wpa2_psk_ccmp_v2 MIC checks.

The rules follow the design's material table: M1 + M2 or M2 + M3 can be checked once the SSID,
both nonces and the negotiated profile are clear; M3 + M4 alone lacks the SNonce. Any conflict or
unreadable record keeps verification disabled instead of guessing.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from .models import (
    EapolMaterial,
    EvidenceSide,
    Finding,
    FrameRef,
    HandshakeAttempt,
    HandshakeEvent,
    MaterialItem,
    MaterialStatus,
    MaterialUse,
    ObservationStatus,
    PeerContext,
    VerificationDetail,
    VerificationFrame,
    VerificationReadiness,
)

EAPOL_KEY_MINIMUM = 99
NONCE = slice(17, 49)
KEY_INFORMATION = slice(5, 7)
KEY_MIC_FLAG = 0x0100
SIDES: dict[str, EvidenceSide] = {"M1": "ap", "M2": "client", "M3": "ap", "M4": "client"}
DUPLICATE_KINDS = {"mac_retry", "possible_duplicate"}
MAX_MIC_FRAMES = 16
ITEM_LABELS: dict[str, str] = {
    "ssid": "SSID",
    "anonce": "ANonce",
    "snonce": "SNonce",
    "eapol": "含 MIC 的完整 EAPOL-Key 报文",
    "profile": "已确认的 wpa2_psk_ccmp_v2 协商",
    "association": "唯一的握手关联",
}
VERIFY_RULES = {
    "VERIFY_PROFILE_UNSUPPORTED",
    "VERIFY_MATERIAL_MISSING",
    "VERIFY_MATERIAL_AMBIGUOUS",
}
LAB_CHECK = "对照实验 AP 与客户端日志，并复核原文件中相关帧。"


@dataclass(frozen=True, slots=True)
class MicFrame:
    frame_number: int
    role: str
    side: EvidenceSide
    eapol: bytes


@dataclass(frozen=True, slots=True)
class VerificationPlan:
    """Immutable private inputs bound to one context version. Never serialized."""

    attempt_id: str
    context_version: int
    ssid: bytes
    authenticator: bytes
    supplicant: bytes
    anonce: bytes
    snonce: bytes
    frames: tuple[MicFrame, ...]


@dataclass(frozen=True, slots=True)
class Assessment:
    readiness: VerificationReadiness
    detail: VerificationDetail
    plan: VerificationPlan | None = None


def _mac(text: str | None) -> bytes | None:
    if text is None:
        return None
    try:
        value = bytes.fromhex(text.replace(":", ""))
    except ValueError:
        return None
    return value if len(value) == 6 else None


def _consistent(event: HandshakeEvent, material: EapolMaterial, peer: PeerContext) -> bool:
    eapol = material.eapol
    if eapol is None or len(eapol) < EAPOL_KEY_MINIMUM or eapol[1] != 3 or eapol[4] != 2:
        return False
    if int.from_bytes(eapol[2:4], "big") + 4 != len(eapol):
        return False
    if int.from_bytes(eapol[97:99], "big") + EAPOL_KEY_MINIMUM != len(eapol):
        return False
    key_info = int.from_bytes(eapol[KEY_INFORMATION], "big")
    if key_info & 0x0007 != 2 or bool(key_info & KEY_MIC_FLAG) != (event.role != "M1"):
        return False
    sender, recipient = (peer.ap, peer.sta) if SIDES[event.role] == "ap" else (peer.sta, peer.ap)
    return material.transmitter == sender and material.receiver == recipient


def assess(
    *,
    attempt_id: str,
    context_version: int,
    observation_status: ObservationStatus,
    peer: PeerContext,
    events: Iterable[HandshakeEvent],
    materials: Mapping[int, EapolMaterial],
) -> Assessment:
    frames: list[VerificationFrame] = []
    anonces: set[bytes] = set()
    snonces: set[bytes] = set()
    mic_frames: list[MicFrame] = []
    limited = False
    for event in events:
        if (
            event.role not in SIDES
            or event.classification != "supported"
            or event.retry in DUPLICATE_KINDS
        ):
            continue
        material = materials.get(event.frame_number)
        status: MaterialStatus = material.status if material is not None else "unmapped"
        uses: list[MaterialUse] = []
        if material is not None and status == "usable" and not _consistent(event, material, peer):
            status = "field_conflict"
        if material is not None and status == "usable" and material.eapol is not None:
            eapol = material.eapol
            nonce = eapol[NONCE]
            if event.role in {"M1", "M3"} and any(nonce):
                anonces.add(nonce)
                uses.append("anonce")
            elif event.role == "M2" and any(nonce):
                snonces.add(nonce)
                uses.append("snonce")
            if event.role != "M1" and len(mic_frames) < MAX_MIC_FRAMES:
                mic_frames.append(
                    MicFrame(event.frame_number, event.role, SIDES[event.role], eapol)
                )
                uses.append("mic")
        else:
            limited = True
        frames.append(
            VerificationFrame(
                frame_number=event.frame_number,
                role=event.role,
                side=SIDES[event.role],
                material=status,
                uses=uses,
            )
        )

    reasons: list[str] = []
    missing: list[MaterialItem] = []
    ambiguous: list[MaterialItem] = []
    profile = peer.profile
    if observation_status == "unsupported" or profile.state == "unsupported":
        reasons.append("VERIFY_PROFILE_UNSUPPORTED")
        if limited:
            reasons.append("VERIFY_FRAME_MATERIAL_LIMITED")
        return Assessment("unsupported", VerificationDetail(reason_codes=reasons, frames=frames))

    if observation_status == "ambiguous":
        ambiguous.append("association")
    if profile.state == "ambiguous":
        ambiguous.append("profile")
    elif profile.state == "unknown":
        missing.append("profile")
        reasons.append("VERIFY_PROFILE_UNCONFIRMED")
    ssid = None
    if peer.ssid_ambiguous:
        ambiguous.append("ssid")
    elif peer.ssid_hex is None:
        missing.append("ssid")
    else:
        ssid = bytes.fromhex(peer.ssid_hex)
    for item, values in (("anonce", anonces), ("snonce", snonces)):
        if len(values) > 1:
            ambiguous.append(item)
        elif not values:
            missing.append(item)
    if not mic_frames:
        missing.append("eapol")
    authenticator, supplicant = _mac(peer.ap), _mac(peer.sta)
    if authenticator is None or supplicant is None:
        ambiguous.append("association")
    if ambiguous:
        reasons.append("VERIFY_MATERIAL_AMBIGUOUS")
    if missing:
        reasons.append("VERIFY_MATERIAL_MISSING")
    if limited:
        reasons.append("VERIFY_FRAME_MATERIAL_LIMITED")
    detail = VerificationDetail(
        reason_codes=reasons,
        missing=missing,
        ambiguous=list(dict.fromkeys(ambiguous)),
        frames=frames,
    )
    if ambiguous:
        return Assessment("ambiguous", detail)
    if missing or ssid is None or authenticator is None or supplicant is None:
        return Assessment("missing_material", detail)
    plan = VerificationPlan(
        attempt_id=attempt_id,
        context_version=context_version,
        ssid=ssid,
        authenticator=authenticator,
        supplicant=supplicant,
        anonce=next(iter(anonces)),
        snonce=next(iter(snonces)),
        frames=tuple(mic_frames),
    )
    return Assessment("ready", detail, plan)


def assess_attempt(attempt: HandshakeAttempt, materials: Mapping[int, EapolMaterial]) -> Assessment:
    return assess(
        attempt_id=attempt.attempt_id,
        context_version=attempt.context_version,
        observation_status=attempt.observation_status,
        peer=attempt.peer_context,
        events=attempt.events,
        materials=materials,
    )


def readiness_findings(capture_id: str, attempt: HandshakeAttempt) -> list[Finding]:
    """Explain why candidate verification is unavailable, using only structured facts."""
    detail = attempt.verification_detail
    limited = [
        FrameRef(capture_id=capture_id, frame_number=frame.frame_number)
        for frame in detail.frames
        if frame.material != "usable"
    ]
    if attempt.verification_readiness == "unsupported":
        return [
            Finding(
                rule_id="VERIFY_PROFILE_UNSUPPORTED",
                severity="warning",
                summary="该尝试的协商方式或消息类型超出 wpa2_psk_ccmp_v2，候选验证方法不适用。",
                evidence_frame_refs=[
                    FrameRef(capture_id=capture_id, frame_number=number)
                    for number in attempt.peer_context.profile.evidence_frame_numbers
                ],
                field_assertions=[
                    "只支持 RSN AKM 00-0f-ac:2、CCMP-128 与 Key Descriptor Version 2。"
                ],
            )
        ]
    findings = []
    if detail.missing:
        labels = [ITEM_LABELS[item] for item in detail.missing]
        findings.append(
            Finding(
                rule_id="VERIFY_MATERIAL_MISSING",
                summary="候选验证缺少必要材料：" + "、".join(labels) + "。",
                evidence_frame_refs=limited,
                possible_explanations=[
                    "捕获未包含相应握手消息或网络名称。",
                    "相关帧截断、校验失败或与 TShark 字段不一致。",
                ],
                missing_evidence=labels,
                suggested_lab_check=LAB_CHECK,
            )
        )
    if detail.ambiguous:
        labels = [ITEM_LABELS[item] for item in detail.ambiguous]
        findings.append(
            Finding(
                rule_id="VERIFY_MATERIAL_AMBIGUOUS",
                severity="warning",
                evidence_level="inferred",
                summary="候选验证所需材料存在歧义：" + "、".join(labels) + "。验证保持禁用。",
                evidence_frame_refs=limited,
                missing_evidence=labels,
                suggested_lab_check=LAB_CHECK,
            )
        )
    return findings


def apply_assessment(
    capture_id: str, attempt: HandshakeAttempt, materials: Mapping[int, EapolMaterial]
) -> Assessment:
    """Refresh readiness and replace earlier VERIFY_* findings in place."""
    result = assess_attempt(attempt, materials)
    attempt.verification_readiness = result.readiness
    attempt.verification_detail = result.detail
    attempt.findings = [
        finding for finding in attempt.findings if finding.rule_id not in VERIFY_RULES
    ] + readiness_findings(capture_id, attempt)
    return result

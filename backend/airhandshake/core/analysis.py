"""Reconstruct passive exchanges and emit evidence-scoped diagnostics."""

from collections.abc import Iterable
from decimal import Decimal
from threading import Event
from uuid import NAMESPACE_URL, uuid5

from .association import (
    MAX_ACTIVE_ATTEMPTS,
    ORDER,
    Attempt,
    Peer,
    conflicting,
    selection,
    timestamp,
)
from .classification import MIC, SECURE, classify, counter, identify_peer
from .evidence import frame_evidence, ssid_label
from .models import (
    Analysis,
    Direction,
    Finding,
    FollowupKind,
    FollowupObservation,
    Frame,
    FrameEvidence,
    FrameRef,
    HandshakeAttempt,
    NegotiatedProfile,
    ObservationStatus,
    PeerContext,
    Role,
    SsidSource,
)
from .readiness import assess

BEACONS = {0x05, 0x08}
ASSOCIATION_REQUESTS = {0x00, 0x02}
ASSOCIATION_RESPONSES = {0x01, 0x03}
DISCONNECTS = {0x0A, 0x0C}
AUTHENTICATION = 0x0B
LAB_CHECK = "对照实验 AP 与客户端日志，并复核原文件中相关帧。"


def refs(capture_id: str, numbers: Iterable[int]) -> list[FrameRef]:
    return [FrameRef(capture_id=capture_id, frame_number=number) for number in numbers]


def attempt_output(
    capture_id: str, attempt: Attempt, network_ssids: dict[bytes, Frame]
) -> HandshakeAttempt:
    profile = attempt.profile()
    seen = {event.role for event in attempt.events if event.classification == "supported"}
    missing = [role for role in ORDER if role not in seen]
    ambiguous = attempt.ambiguous or profile.state == "ambiguous"
    outside_scope = profile.state == "unsupported" or all(
        event.classification == "unsupported" for event in attempt.events
    )
    status: ObservationStatus = "partial"
    if outside_scope:
        status = "unsupported"
    elif ambiguous:
        status = "ambiguous"
    elif not missing:
        status = "complete"

    ssid_ambiguous = len(network_ssids) > 1
    source_frame = None if ssid_ambiguous else resolve_ssid(attempt, network_ssids)
    ssid = source_frame.ssid if source_frame else None
    label = ssid_label(ssid)
    source: SsidSource | None = None
    source_number = None
    if label and source_frame:
        source = (
            "association_request" if source_frame.subtype in ASSOCIATION_REQUESTS else "broadcast"
        )
        source_number = source_frame.frame_number
    source_late = source_number is not None and source_number > attempt.events[-1].frame_number
    findings = attempt_findings(capture_id, attempt, profile, missing, ambiguous, outside_scope)
    if ssid_ambiguous:
        findings.append(
            Finding(
                rule_id="SSID_OBSERVATION_AMBIGUOUS",
                severity="warning",
                summary="同一捕获流中，该 BSSID 对应多个不同的 SSID。",
                evidence_frame_refs=refs(
                    capture_id, [frame.frame_number for frame in network_ssids.values()]
                ),
            )
        )
    if source_late and source_number is not None:
        findings.append(
            Finding(
                rule_id="SSID_SOURCE_AFTER_EXCHANGE",
                summary="用于补全 SSID 的捕获证据出现在本次握手之后。",
                evidence_frame_refs=refs(capture_id, [source_number]),
            )
        )
    attempt_id = str(
        uuid5(NAMESPACE_URL, f"airhandshake:{capture_id}:{attempt.first.frame_number}")
    )
    peer = PeerContext(
        stream_key=attempt.first.stream_key,
        ap=attempt.ap,
        sta=attempt.sta,
        ssid_display=label,
        ssid_hex=ssid.hex() if ssid is not None else None,
        ssid_source=source,
        profile=profile,
        ssid_source_frame_number=source_number,
        ssid_source_after_exchange=source_late,
        ssid_ambiguous=ssid_ambiguous,
    )
    # Structured frames carry no raw EAPOL records. The job layer reassesses with them.
    readiness = assess(
        attempt_id=attempt_id,
        context_version=1,
        observation_status=status,
        peer=peer,
        events=attempt.events,
        materials={},
    )
    return HandshakeAttempt(
        attempt_id=attempt_id,
        peer_context=peer,
        events=attempt.events,
        observation_status=status,
        findings=findings,
        followup_observations=list(attempt.followups.values()),
        verification_readiness=readiness.readiness,
        verification_detail=readiness.detail,
    )


def resolve_ssid(attempt: Attempt, network_ssids: dict[bytes, Frame]) -> Frame | None:
    for context in (attempt.association_request, attempt.broadcast):
        if context is not None and ssid_label(context.ssid) is not None:
            return context
    return next(iter(network_ssids.values()), attempt.broadcast or attempt.association_request)


def attempt_findings(
    capture_id: str,
    attempt: Attempt,
    profile: NegotiatedProfile,
    missing: list[str],
    ambiguous: bool,
    outside_scope: bool,
) -> list[Finding]:
    result = []
    if missing and not outside_scope:
        representative = {}
        for item in attempt.events:
            representative.setdefault(item.role, item.frame_number)
        result.append(
            Finding(
                rule_id="HANDSHAKE_PARTIAL",
                summary="本次捕获中尚未观察到可归属的 " + "、".join(missing) + " 帧。",
                observed_facts=[
                    f"第 {number} 帧的候选消息角色为 {role}。"
                    for role, number in representative.items()
                ],
                evidence_frame_refs=refs(capture_id, representative.values()),
                possible_explanations=[
                    "后续消息未被捕获。",
                    "握手未继续或抓包从握手中途开始。",
                    "相关帧的归属仍有歧义。",
                ],
                missing_evidence=missing,
                suggested_lab_check=LAB_CHECK,
            )
        )
    retries = [event for event in attempt.events if event.retry is not None]
    if retries:
        labels = {
            "mac_retry": "链路层重传",
            "handshake_retry": "握手步骤重发",
            "possible_duplicate": "可能重复记录",
        }
        numbers = dict.fromkeys(
            number
            for event in retries
            for number in [*event.related_frame_numbers, event.frame_number]
        )
        result.append(
            Finding(
                rule_id="HANDSHAKE_RETRY",
                evidence_level="inferred",
                summary=f"观察到 {len(retries)} 条重传、重发或可能重复的记录。",
                observed_facts=[
                    f"第 {event.frame_number} 帧标记为{labels[event.retry]}。" for event in retries
                ],
                evidence_frame_refs=refs(capture_id, numbers),
                field_assertions=["使用方向、Replay Counter、Sequence 或 nonce 一致性判断。"],
                possible_explanations=[
                    "无线丢包或应答延误。",
                    "认证流程重发。",
                    "捕获系统重复记录。",
                ],
                missing_evidence=["接收端状态机与本地日志。"],
                suggested_lab_check=LAB_CHECK,
            )
        )
    if ambiguous:
        numbers = dict.fromkeys(
            number
            for event in attempt.events
            for number in [event.frame_number, *event.related_frame_numbers]
        )
        result.append(
            Finding(
                rule_id="SESSION_AMBIGUOUS",
                severity="warning",
                evidence_level="inferred",
                summary="握手关联或报文分类仍有歧义。",
                evidence_frame_refs=refs(capture_id, numbers),
                possible_explanations=[
                    "多个尝试满足现有 Replay Counter 条件。",
                    "字段、方向或协商证据不足。",
                ],
                missing_evidence=["可唯一确定报文归属或协商方式的证据。"],
                suggested_lab_check=LAB_CHECK,
            )
        )
    if outside_scope:
        result.append(
            Finding(
                rule_id="PROFILE_UNSUPPORTED",
                severity="warning",
                summary="部分消息或协商方式超出传统 WPA2-PSK / CCMP 的分析范围。",
                evidence_frame_refs=refs(capture_id, profile.evidence_frame_numbers),
                field_assertions=["检查 Key Type、Key Descriptor 和可见的 RSN 选择。"],
            )
        )
    elif profile.state == "unknown":
        result.append(
            Finding(
                rule_id="PROFILE_UNCONFIRMED",
                severity="warning",
                evidence_level="unknown",
                summary="本次尝试的安全协商方式尚未确认。",
                evidence_frame_refs=refs(capture_id, profile.evidence_frame_numbers),
                missing_evidence=["可定位到客户端的 RSN AKM 与成对加密套件。"],
                suggested_lab_check=LAB_CHECK,
            )
        )
    return result


def management_finding(capture_id: str, frame: Frame) -> Finding | None:
    if frame.subtype in ASSOCIATION_RESPONSES and frame.status_code not in {None, 0}:
        return Finding(
            rule_id="ASSOCIATION_REJECT_OBSERVED",
            severity="warning",
            summary="观察到关联或重新关联响应携带非成功状态。",
            observed_facts=[f"Status Code 为 {frame.status_code}。"],
            evidence_frame_refs=refs(capture_id, [frame.frame_number]),
            missing_evidence=["后续连接尝试与 AP 日志。"],
            suggested_lab_check=LAB_CHECK,
        )
    if frame.subtype in DISCONNECTS:
        return Finding(
            rule_id="DISCONNECT_FRAME_OBSERVED",
            summary="观察到去认证或解除关联帧。",
            observed_facts=[f"Reason Code 为 {frame.reason_code}。"]
            if frame.reason_code is not None
            else [],
            evidence_frame_refs=refs(capture_id, [frame.frame_number]),
            missing_evidence=["发送者的实际身份和设备状态。"],
            suggested_lab_check=LAB_CHECK,
        )
    return None


def analyse_frames(
    frames: Iterable[Frame],
    *,
    capture_id: str,
    window_seconds: int = 30,
    limitations: Iterable[str] = (),
    cancelled: Event | None = None,
    protected_frame_count: int | None = None,
) -> Analysis:
    """Preserve original frame order and retain unresolved observations."""

    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    networks: dict[tuple[str, str], Frame] = {}
    observed_ssids: dict[tuple[str, str], dict[bytes, Frame]] = {}
    peers: dict[tuple[str, str, str], Peer] = {}
    raw_attempts: list[Attempt] = []
    evidence: list[FrameEvidence] = []
    findings: list[Finding] = []
    limits = list(dict.fromkeys(limitations))
    latest_times: dict[str, Decimal] = {}
    nonmonotonic: list[int] = []
    limited_frames: list[int] = []
    unsupported_eapol: list[int] = []
    saw_eapol = False
    protected_eapol_unknown = bool(protected_frame_count)
    candidate_search_limited = False
    for frame in sorted(frames, key=lambda item: item.frame_number):
        if cancelled is not None and cancelled.is_set():
            raise InterruptedError
        evidence.append(frame_evidence(capture_id, frame))
        now = timestamp(frame)
        if now is not None:
            previous = latest_times.get(frame.stream_key)
            if previous is not None and now <= previous:
                nonmonotonic.append(frame.frame_number)
            latest_times[frame.stream_key] = now
        if frame.integrity_limited or frame.warnings:
            limited_frames.append(frame.frame_number)
        if frame.eapol_type is not None or frame.key_info is not None:
            saw_eapol = True
        key_exchange = frame.eapol_type == 3 or frame.key_info is not None
        if frame.integrity_limited and not key_exchange:
            continue
        if (
            protected_frame_count is None
            and protected_data_frame(frame)
            and frame.eapol_type is None
        ):
            protected_eapol_unknown = True
        if not frame.integrity_limited and (finding := management_finding(capture_id, frame)):
            findings.append(finding)

        subtype = None if frame.integrity_limited else frame.subtype
        if frame.bssid and subtype in BEACONS and frame.ssid is not None:
            key = frame.stream_key, frame.bssid
            if key not in networks or ssid_label(frame.ssid) is not None:
                networks[key] = frame
        identity = identify_peer(frame)
        if (
            frame.bssid
            and frame.ssid
            and any(frame.ssid)
            and (
                subtype in BEACONS
                or (
                    subtype in ASSOCIATION_REQUESTS
                    and identity is not None
                    and identity[1] == "sta_to_ap"
                )
            )
        ):
            observations = observed_ssids.setdefault((frame.stream_key, frame.bssid), {})
            # Two distinct values suffice for a diagnostic and bound every attempt's evidence.
            if len(observations) < 2:
                observations.setdefault(frame.ssid, frame)
        if identity is None or not frame.bssid:
            if frame.eapol_type is not None or frame.key_info is not None:
                unsupported_eapol.append(frame.frame_number)
            continue
        sta, direction = identity
        peer_key = frame.stream_key, frame.bssid, sta
        peer = peers.setdefault(peer_key, Peer())
        if subtype in ASSOCIATION_REQUESTS and direction == "sta_to_ap":
            previous_request = peer.association_request
            if not (
                frame.retry
                and previous_request is not None
                and frame.sequence is not None
                and frame.sequence == previous_request.sequence
            ):
                peer.reset(frame)
        elif subtype == AUTHENTICATION and not frame.retry:
            peer.reset()
        elif subtype in ASSOCIATION_RESPONSES and frame.status_code not in {None, 0}:
            peer.reset()
        elif subtype in DISCONNECTS:
            record_followup(peer, frame, "disconnect_frame_seen", window_seconds)
            peer.reset()

        if key_exchange:
            exchange = associate(
                frame, peer, direction, frame.bssid, sta, networks.get(peer_key[:2]), window_seconds
            )
            candidate_search_limited |= peer.overflow
            if exchange is not None:
                raw_attempts.append(exchange)
        elif protected_data_frame(frame):
            record_followup(peer, frame, "protected_data_seen", window_seconds)

    if candidate_search_limited:
        limits.append(
            f"同一客户端的并行候选超过 {MAX_ACTIVE_ATTEMPTS} 个，部分报文关联保持未确定。"
        )
    append_capture_findings(
        capture_id,
        findings,
        limits,
        saw_eapol,
        unsupported_eapol,
        limited_frames,
        nonmonotonic,
        protected_eapol_unknown,
    )
    attempts = []
    for attempt in raw_attempts:
        if cancelled is not None and cancelled.is_set():
            raise InterruptedError
        network_key = attempt.first.stream_key, attempt.ap
        attempts.append(
            attempt_output(
                capture_id,
                attempt,
                {} if attempt.first.integrity_limited else observed_ssids.get(network_key, {}),
            )
        )
    return Analysis(
        attempts=attempts,
        findings=findings,
        frames=evidence,
        limitations=limits,
        window_seconds=window_seconds,
    )


def associate(
    frame: Frame,
    peer: Peer,
    direction: Direction,
    ap: str,
    sta: str,
    broadcast: Frame | None,
    window_seconds: int,
) -> Attempt | None:
    active = [] if frame.integrity_limited else peer.within_window(frame, window_seconds)
    matching_ap_roles: frozenset[Role] = frozenset()
    if (
        direction == "sta_to_ap"
        and frame.key_info is not None
        and frame.key_info & (MIC | SECURE) == MIC | SECURE
        and (replay := counter(frame)) is not None
    ):
        matching_ap_roles = frozenset(
            role
            for candidate in active
            if candidate.matches_descriptor(frame)
            for role in ("M1", "M3")
            if (role, replay) in candidate.counter_frames
        )
    classified = classify(frame, direction, matching_ap_roles)
    role, classification, _ = classified
    selected = selection(frame) if role == "M2" else None
    candidates = []
    if role in ORDER and classification != "ambiguous":
        for attempt in active:
            if not conflicting(attempt.selection, selected) and (
                match := attempt.matches(frame, role)
            ):
                candidates.append((attempt, match))
    if len(candidates) == 1 and not peer.overflow:
        attempt, match = candidates[0]
        attempt.append(frame, classified, direction, match)
        peer.last_seen_attempt = attempt
        return None

    related = []
    for attempt, match in candidates:
        attempt.ambiguous = True
        related.append(match[0].frame_number)
    result = Attempt(
        first=frame,
        ap=ap,
        sta=sta,
        association_request=None if frame.integrity_limited else peer.association_request,
        broadcast=None if frame.integrity_limited else broadcast,
        ambiguous=peer.overflow and role in ORDER,
    )
    result.append(frame, classified, direction, None, related)
    if result.message_latest:
        peer.track(result)
    return result


def protected_data_frame(frame: Frame) -> bool:
    return bool(frame.protected and frame.subtype is not None and frame.subtype & 0x30 == 0x20)


def record_followup(peer: Peer, frame: Frame, kind: FollowupKind, window_seconds: int) -> None:
    attempt = peer.last_seen_attempt
    if (
        attempt is not None
        and any(candidate is attempt for candidate in peer.within_window(frame, window_seconds))
        and kind not in attempt.followups
    ):
        attempt.followups[kind] = FollowupObservation(kind=kind, frame_number=frame.frame_number)


def append_capture_findings(
    capture_id: str,
    findings: list[Finding],
    limits: list[str],
    saw_eapol: bool,
    unsupported_eapol: list[int],
    limited_frames: list[int],
    nonmonotonic: list[int],
    protected_eapol_unknown: bool,
) -> None:
    if not saw_eapol:
        findings.append(
            Finding(
                rule_id="CAPTURE_NO_EAPOL",
                summary="本次扫描范围内未观察到可识别的 EAPOL。",
                possible_explanations=["捕获起止时间、信道或接收范围未覆盖该交换。"],
                missing_evidence=["可定位的 EAPOL 帧。"],
                suggested_lab_check=LAB_CHECK,
            )
        )
    if unsupported_eapol:
        findings.append(
            Finding(
                rule_id="WIRELESS_CONTEXT_UNSUPPORTED",
                severity="warning",
                summary=f"{len(unsupported_eapol)} 条 EAPOL 记录缺少可用的 AP / STA 无线上下文。",
                evidence_frame_refs=refs(capture_id, unsupported_eapol),
                missing_evidence=["802.11 地址与收发角色。"],
            )
        )
    if limited_frames or limits:
        findings.append(
            Finding(
                rule_id="PARSER_DATA_LIMITED",
                severity="warning",
                summary="捕获质量或处理范围限制影响部分分析结果。",
                observed_facts=limits.copy(),
                evidence_frame_refs=refs(capture_id, limited_frames),
                missing_evidence=["原始报文的完整字段或尚未扫描的范围。"],
            )
        )
    if nonmonotonic:
        limits.append("部分同接口时间戳重复或倒退。事件按原文件帧号排序。")
        findings.append(
            Finding(
                rule_id="CAPTURE_CLOCK_LIMITED",
                severity="warning",
                summary=limits[-1],
                evidence_frame_refs=refs(capture_id, nonmonotonic),
            )
        )
    if protected_eapol_unknown:
        limits.append("受保护且无法解析的帧可能包含重协商消息。")

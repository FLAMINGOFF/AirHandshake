"""Run a bounded, cancellable candidate list against one immutable verification plan."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from threading import Event

from ..core.models import (
    CandidateResult,
    CandidateStatus,
    EvidenceSide,
    Finding,
    FrameMicOutcome,
    FrameMicResult,
    FrameRef,
    SelectedFrame,
    VerificationResult,
)
from ..core.readiness import VerificationPlan
from . import KCK_LENGTH, MIC_LENGTH, MIC_OFFSET, derive_pmk, derive_ptk, mic_matches

ALL_MISSED = "本次测试的候选均未匹配所选报文。该结果不评价其他候选，也不证明口令安全。"
SIDE_TEXT: dict[str, str] = {"client": "客户端", "ap": "AP"}
LAB_CHECK = "对照实验 AP 与客户端的配置和日志，并复核原文件中相关帧。"


def _frame_outcome(kck: bytes, eapol: bytes) -> FrameMicOutcome:
    if len(eapol) < MIC_OFFSET + MIC_LENGTH + 2 or int.from_bytes(eapol[2:4], "big") + 4 != len(
        eapol
    ):
        return "not_verifiable"
    return "matched" if mic_matches(kck, eapol) else "not_matched"


def _summary(outcomes: list[FrameMicOutcome]) -> CandidateStatus:
    if "matched" in outcomes and "not_matched" in outcomes:
        return "mixed"
    if not outcomes or "not_verifiable" in outcomes:
        return "not_verifiable"
    return "matched" if outcomes[0] == "matched" else "not_matched"


def _findings(
    capture_id: str, selected: list[SelectedFrame], results: list[CandidateResult]
) -> list[Finding]:
    refs = [FrameRef(capture_id=capture_id, frame_number=item.frame_number) for item in selected]
    frame_list = "、".join(str(item.frame_number) for item in selected)
    findings = []
    missed = [item for item in results if item.status == "not_matched"]
    if missed:
        findings.append(
            Finding(
                rule_id="CANDIDATE_MIC_NOT_MATCHED",
                summary=f"{len(missed)} 个候选与所选报文的 MIC 均不匹配。",
                observed_facts=[
                    f"候选 {item.candidate_id} 与第 {frame_list} 帧的 MIC 均不匹配。"
                    for item in missed
                ],
                evidence_frame_refs=refs,
                field_assertions=["结论只针对这些候选和这些选定帧，不评价其他候选或口令强度。"],
                possible_explanations=["所选报文由其他口令派生的密钥生成。"],
            )
        )
    mixed = [item for item in results if item.status == "mixed"]
    if mixed:
        facts = [
            f"候选 {item.candidate_id} 与{SIDE_TEXT[frame.side]}发出的第 {frame.frame_number} 帧 "
            f"MIC {'匹配' if frame.result == 'matched' else '不匹配'}。"
            for item in mixed
            for frame in item.per_frame_results
            if frame.result != "not_verifiable"
        ]
        findings.append(
            Finding(
                rule_id="CANDIDATE_MIC_EVIDENCE_CONFLICT",
                severity="warning",
                summary="同一候选只与部分所选报文的 MIC 匹配，逐帧结果存在冲突。",
                observed_facts=facts,
                evidence_frame_refs=refs,
                field_assertions=["未匹配的一侧保持未匹配，不升级为双方密钥一致。"],
                possible_explanations=[
                    "客户端输入的口令与 AP 配置的口令不同。",
                    "所选报文的关联或捕获完整性存在问题。",
                ],
                missing_evidence=["AP 与客户端的配置和日志。"],
                suggested_lab_check=LAB_CHECK,
            )
        )
    return findings


def run_verification(
    plan: VerificationPlan,
    candidates: Sequence[tuple[str, str]],
    *,
    verification_id: str,
    capture_id: str,
    deadline: float,
    cancelled: Event,
    clock: Callable[[], float] = time.monotonic,
    progress: Callable[[int], None] | None = None,
) -> VerificationResult:
    """Check candidates in order. Unstarted candidates are never reported as not matched."""
    selected = [
        SelectedFrame(frame_number=frame.frame_number, role=frame.role, side=frame.side)
        for frame in plan.frames
    ]
    results: list[CandidateResult] = []
    stop_reason: str | None = None
    tested = 0
    for candidate_id, passphrase in candidates:
        if stop_reason is None:
            if cancelled.is_set():
                stop_reason = "CANCELLED"
            elif clock() >= deadline:
                stop_reason = "VERIFY_TIME_LIMIT"
        if stop_reason is not None:
            status: CandidateStatus = "cancelled" if stop_reason == "CANCELLED" else "not_tested"
            results.append(CandidateResult(candidate_id=candidate_id, status=status))
            continue
        started = time.perf_counter()
        kck = derive_ptk(
            derive_pmk(passphrase, plan.ssid),
            plan.authenticator,
            plan.supplicant,
            plan.anonce,
            plan.snonce,
        )[:KCK_LENGTH]
        frames = [
            FrameMicResult(
                frame_number=frame.frame_number,
                role=frame.role,
                side=frame.side,
                result=_frame_outcome(kck, frame.eapol),
            )
            for frame in plan.frames
        ]
        del kck
        elapsed = (time.perf_counter() - started) * 1000
        sides: list[EvidenceSide] = list(
            dict.fromkeys(frame.side for frame in frames if frame.result == "matched")
        )
        results.append(
            CandidateResult(
                candidate_id=candidate_id,
                status=_summary([frame.result for frame in frames]),
                elapsed_ms=round(elapsed, 3),
                evidence_sides=sides,
                per_frame_results=frames,
            )
        )
        tested += 1
        if progress is not None:
            progress(tested)

    untested = [item.candidate_id for item in results if item.status in {"not_tested", "cancelled"}]
    limitations = []
    if stop_reason == "VERIFY_TIME_LIMIT":
        limitations.append(
            f"达到验证时限，{len(untested)} 个候选未测试。未测试的候选不计为不匹配。"
        )
    elif stop_reason == "CANCELLED":
        limitations.append(f"验证已取消，{len(untested)} 个候选未测试。")
    if all(item.side == "client" for item in selected):
        limitations.append("所选报文只包含客户端发出的帧，匹配不能确认 AP 侧配置的口令。")
    tested_results = [item for item in results if item.status not in {"not_tested", "cancelled"}]
    return VerificationResult(
        verification_id=verification_id,
        capture_id=capture_id,
        attempt_id=plan.attempt_id,
        context_version=plan.context_version,
        state="cancelled" if stop_reason == "CANCELLED" else "partial" if stop_reason else "ready",
        stop_reason=stop_reason,
        selected_frames=selected,
        candidate_count=len(results),
        tested_count=tested,
        untested_candidate_ids=untested,
        candidates=results,
        notice=ALL_MISSED
        if tested_results and all(item.status == "not_matched" for item in tested_results)
        else None,
        findings=_findings(capture_id, selected, results),
        limitations=limitations,
    )

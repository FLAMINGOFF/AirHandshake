"""Build shareable learning reports using an explicit public schema."""

import math
from typing import Literal

from pydantic import BaseModel

from airhandshake import __version__

_MESSAGES = {"M1", "M2", "M3", "M4", "group_key", "unknown"}
_DIRECTIONS = {"ap_to_sta", "sta_to_ap", "unknown"}
_OBSERVATION_STATES = {"complete", "partial", "ambiguous", "unsupported"}
_FOLLOWUP = {"protected_data_seen", "disconnect_frame_seen"}
_PUBLIC_FINDINGS = {
    "CAPTURE_NO_EAPOL": "已扫描范围内未观察到 EAPOL。",
    "HANDSHAKE_PARTIAL": "本次捕获缺少可归属于该尝试的握手步骤。",
    "HANDSHAKE_RETRY": "捕获到链路层重传或同一握手步骤的重发。",
    "SESSION_AMBIGUOUS": "有多个合理的握手帧关联，归属暂未确定。",
    "ASSOCIATION_REJECT_OBSERVED": "观察到状态码表示拒绝的关联响应。",
    "DISCONNECT_FRAME_OBSERVED": "观察到断开认证或解除关联帧。",
    "PROFILE_UNSUPPORTED": "本次交换的安全配置超出产品的完整解释范围。",
    "PROFILE_UNCONFIRMED": "捕获中用于确认会话协商配置的证据有限。",
    "SSID_OBSERVATION_AMBIGUOUS": "同一捕获流中的网络名称证据存在歧义。",
    "SSID_SOURCE_AFTER_EXCHANGE": "用于补全网络名称的证据出现在本次握手之后。",
    "PARSER_DATA_LIMITED": "输入或解析限制缩小了可分析的范围。",
    "WIRELESS_CONTEXT_UNSUPPORTED": "该捕获流缺少可以重建无线尝试的链路上下文。",
    "CAPTURE_CLOCK_LIMITED": "观察到捕获时钟限制，帧按原始记录顺序呈现。",
}
_STOP_REASONS = {
    "TIME_LIMIT": "解析达到时间上限。",
    "FRAME_LIMIT": "解析达到扫描帧数上限。",
    "RELATED_FRAME_LIMIT": "解析达到相关帧数上限。",
    "RELATED_FRAME_HARD_LIMIT": "解析达到证据硬上限，提前停止扫描。",
    "OUTPUT_LIMIT": "解析达到输出上限。",
    "TSHARK_READ_FAILED": "解析器提前结束。",
    "CAPTURE_DAMAGED": "捕获容器存在损坏或截断。",
}
_LEARNING_POINTS = [
    "四次握手的捕获完整性只能说明观察到的帧。实际连接结果需要独立证据。",
    "重发与缺包有多种可能原因，可对照实验设备日志和捕获范围。",
    "MIC 校验可指向产生校验值的一方，客户端侧观察不足以独立确认 AP 侧的密钥。",
]


class ReportScope(BaseModel):
    processed_frames: int
    related_frames: int
    job_state: Literal["ready", "partial"]
    stop_reason: str | None
    selected_attempts: int = 0


class PublicFinding(BaseModel):
    rule_id: str
    summary: str
    evidence_frame_numbers: list[int]
    missing_steps: list[str]


class PublicEvent(BaseModel):
    role: str
    direction: str
    frame_number: int
    relative_ms: float | None
    replay_counter: str | None
    retry: str | None


class PublicAttempt(BaseModel):
    ap_alias: str
    sta_alias: str
    stream_alias: str
    observation_status: str
    context_version: int
    events: list[PublicEvent]
    findings: list[PublicFinding]
    followup_observations: list["PublicFollowup"]
    connection_outcome: Literal["unknown"] = "unknown"


class PublicFollowup(BaseModel):
    kind: Literal["protected_data_seen", "disconnect_frame_seen"]
    frame_number: int


class PublicLearningReport(BaseModel):
    title: str = "AirHandshake 学习报告"
    schema_version: str = "1"
    software_version: str = __version__
    analysis_version: str = "1"
    rule_version: str = "1"
    provenance: Literal["local_capture", "synthetic_demo"] = "local_capture"
    scope: ReportScope
    limitations: list[str]
    attempts: list[PublicAttempt]
    findings: list[PublicFinding]
    learning_points: list[str]
    candidate_verification: Literal["not_performed"] = "not_performed"
    matching_lesson: str | None = None


def _findings(rows: list[dict]) -> list[PublicFinding]:
    result = []
    for row in rows:
        rule_id = row.get("rule_id")
        if rule_id in _PUBLIC_FINDINGS:
            result.append(
                PublicFinding(
                    rule_id=rule_id,
                    summary=_PUBLIC_FINDINGS[rule_id],
                    evidence_frame_numbers=[
                        ref["frame_number"] for ref in row.get("evidence_frame_refs", [])
                    ],
                    missing_steps=[
                        step for step in row.get("missing_evidence", []) if step in _MESSAGES
                    ],
                )
            )
    return result


def _alias(aliases: dict, value: str | None, prefix: str) -> str:
    if value is None:
        return f"{prefix}（未知）"
    if value not in aliases:
        aliases[value] = f"{prefix} {len(aliases) + 1:02d}"
    return aliases[value]


def _counter(value: str | None) -> str | None:
    if value is not None and 0 < len(value) <= 20 and value.isascii() and value.isdecimal():
        if int(value) < 2**64:
            return value
    return None


def _event(row: dict) -> PublicEvent:
    role, direction, retry = row.get("role"), row.get("direction"), row.get("retry")
    relative = row.get("relative_ms")
    if not isinstance(relative, (int, float)) or not math.isfinite(relative):
        relative = None
    return PublicEvent(
        role=role if role in _MESSAGES else "unknown",
        direction=direction if direction in _DIRECTIONS else "unknown",
        frame_number=row["frame_number"],
        relative_ms=relative,
        replay_counter=_counter(row.get("replay_counter")),
        retry=retry if retry in ("mac_retry", "handshake_retry", "possible_duplicate") else None,
    )


def make_report(summary: dict, attempts: list[dict]) -> PublicLearningReport:
    ap_aliases, sta_aliases, stream_aliases = {}, {}, {}
    public_attempts = []
    for attempt in attempts:
        peer = attempt["peer_context"]
        status = attempt["observation_status"]
        public_attempts.append(
            PublicAttempt(
                ap_alias=_alias(ap_aliases, peer.get("ap"), "AP"),
                sta_alias=_alias(sta_aliases, peer.get("sta"), "STA"),
                stream_alias=_alias(stream_aliases, peer.get("stream_key"), "捕获流"),
                observation_status=status if status in _OBSERVATION_STATES else "unsupported",
                context_version=attempt["context_version"],
                events=[_event(row) for row in attempt["events"]],
                findings=_findings(attempt.get("findings", [])),
                followup_observations=[
                    PublicFollowup(kind=row["kind"], frame_number=row["frame_number"])
                    for row in attempt.get("followup_observations", [])
                    if row["kind"] in _FOLLOWUP
                ],
            )
        )
    scope = summary["processed_scope"]
    stop_reason = summary.get("stop_reason")
    return PublicLearningReport(
        scope=ReportScope(
            processed_frames=scope["processed_frames"],
            related_frames=scope["related_frames"],
            job_state=summary["job_state"],
            stop_reason=_STOP_REASONS.get(stop_reason, "解析提前结束。") if stop_reason else None,
            selected_attempts=len(public_attempts),
        ),
        limitations=["本次捕获或解析存在限制，完整说明可在本机分析中查看。"]
        if summary.get("limitations")
        else [],
        attempts=public_attempts,
        findings=_findings(summary.get("findings", [])),
        learning_points=_LEARNING_POINTS,
    )


def _finding_lines(findings: list[PublicFinding]) -> list[str]:
    rows = []
    for finding in findings:
        evidence = ", ".join(str(number) for number in finding.evidence_frame_numbers)
        missing = ", ".join(finding.missing_steps)
        rows.append(
            f"- {finding.summary}"
            + (f" 证据帧 {evidence}。" if evidence else "")
            + (f" 未观察到 {missing}。" if missing else "")
        )
    return rows


def render_report(report: PublicLearningReport, format_: str) -> bytes:
    if format_ == "json":
        return (report.model_dump_json(indent=2) + "\n").encode("utf-8")
    scope_states = {"ready": "已完成", "partial": "范围受限"}
    attempt_states = {
        "complete": "四步均有观察记录",
        "partial": "只观察到部分步骤",
        "ambiguous": "归属有歧义",
        "unsupported": "安全配置超出解释范围",
    }
    lines = [
        f"# {report.title}",
        "",
        "来源为本机抓包，网络与终端使用公开别名。",
        f"AirHandshake {report.software_version} · 分析版本 {report.analysis_version} · 规则版本 {report.rule_version}",
        "",
        "## 捕获范围",
        "",
        f"{scope_states[report.scope.job_state]}。扫描 {report.scope.processed_frames} 帧，索引 {report.scope.related_frames} 帧。",
    ]
    if report.scope.stop_reason:
        lines.append(report.scope.stop_reason)
    lines.extend(report.limitations)
    if report.findings:
        lines.extend(["", "## 捕获诊断", "", *_finding_lines(report.findings)])
    directions = {"ap_to_sta": "AP → STA", "sta_to_ap": "STA → AP", "unknown": "未知"}
    retries = {
        "mac_retry": "链路层重传",
        "handshake_retry": "握手步骤重发",
        "possible_duplicate": "可能重复记录",
    }
    for attempt in report.attempts:
        lines.extend(
            [
                "",
                f"## {attempt.ap_alias} · {attempt.sta_alias} · {attempt.stream_alias}",
                "",
                f"{attempt_states[attempt.observation_status]}。上下文版本 {attempt.context_version}。",
                "",
                "| 帧号 | 角色 | 方向 | 相对时间 (ms) | Replay counter | 重复关系 |",
                "| ---: | --- | --- | ---: | ---: | --- |",
            ]
        )
        for event in attempt.events:
            relative = f"{event.relative_ms:.3f}" if event.relative_ms is not None else "—"
            lines.append(
                f"| {event.frame_number} | {event.role} | {directions[event.direction]} | {relative} | "
                f"{event.replay_counter or '—'} | {retries.get(event.retry, '—')} |"
            )
        if attempt.findings:
            lines.extend(["", *_finding_lines(attempt.findings)])
        for observation in attempt.followup_observations:
            label = "受保护的数据帧" if observation.kind == "protected_data_seen" else "断连帧"
            lines.append(f"- 后续观察到{label}（第 {observation.frame_number} 帧）。")
    lines.extend(
        [
            "",
            "## 学习要点",
            "",
            "本报告未执行候选口令验证。",
            "",
            *(f"- {point}" for point in report.learning_points),
            "",
        ]
    )
    return "\n".join(lines).encode("utf-8")

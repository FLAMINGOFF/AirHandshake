"""Manage session-local analysis and export work with a single worker."""

import sqlite3
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from functools import partial
from pathlib import Path
from threading import Event, RLock
from time import monotonic
from uuid import uuid4

from airhandshake import __version__
from airhandshake.core import analyse_frames
from airhandshake.core.models import RULE_VERSION, HandshakeAttempt
from airhandshake.core.readiness import VerificationPlan, apply_assessment, assess_attempt
from airhandshake.crypto import candidate_problem
from airhandshake.crypto.verify import run_verification
from airhandshake.parser import (
    ParseCancelled,
    ParseError,
    ParseLimits,
    detect_format,
    parse_capture,
    probe_capabilities,
)
from airhandshake.parser.material import extract_materials
from airhandshake.parser.security import version_advisory
from airhandshake.reports import make_report, render_report
from airhandshake.storage import SessionIndex, retry_locked_removal

MAX_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_CAPTURES = 12
MAX_TASKS = 4
MAX_REPORTS_PER_CAPTURE = 8
MAX_VERIFICATIONS_PER_CAPTURE = 16
VERIFY_SECONDS = 30
KEY_ROLES = frozenset({"M1", "M2", "M3", "M4"})
MAX_REPORT_BYTES = 8 * 1024 * 1024
SCHEMA_VERSION = "1"
ANALYSIS_VERSION = "1"
TERMINAL_STATES = {"ready", "partial", "failed", "cancelled"}
PARSE_LIMITS = ParseLimits()


class ServiceError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        details: dict | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.payload = {
            "code": code,
            "message": message,
            "details": details or {},
            "retryable": retryable,
        }


def _not_found(code: str, message: str) -> ServiceError:
    return ServiceError(404, code, message)


@dataclass
class Capture:
    capture_id: str
    path: Path
    upload_pending: bool = True
    deleting: bool = False
    filename: str = ""
    size: int = 0
    sha256: str = ""
    format: str = ""
    job_ids: list[str] = field(default_factory=list)


@dataclass
class Job:
    job_id: str
    kind: str
    capture_id: str
    state: str = "queued"
    cancelled: Event = field(default_factory=Event)
    future: Future | None = None
    processed_frames: int = 0
    related_frames: int = 0
    dropped_evidence_frames: int = 0
    protected_frames: int = 0
    scan_complete: bool | None = None
    result_ref: dict | None = None
    stop_reason: str | None = None
    error: dict | None = None
    candidate_count: int = 0
    tested_candidates: int = 0

    def scope(self) -> dict:
        return {
            "processed_frames": self.processed_frames,
            "related_frames": self.related_frames,
            "dropped_evidence_frames": self.dropped_evidence_frames,
            "protected_frames": self.protected_frames,
            "scan_complete": self.scan_complete,
        }

    def snapshot(self) -> dict:
        return {
            "job_id": self.job_id,
            "kind": self.kind,
            "state": self.state,
            "progress": self.scope(),
            "cancel_requested": self.cancelled.is_set(),
            "result_ref": self.result_ref,
            "processed_scope": self.scope(),
            "stop_reason": self.stop_reason,
            "error": self.error,
            "verification_progress": {
                "candidate_count": self.candidate_count,
                "tested_count": self.tested_candidates,
            }
            if self.kind == "verify"
            else None,
        }


class JobManager:
    def __init__(self):
        self.capabilities = probe_capabilities()
        self.security_status, self.security_message = version_advisory(self.capabilities.version)
        self.index = SessionIndex()
        self.lock = RLock()
        self.executor = ThreadPoolExecutor(1, thread_name_prefix="airhandshake-jobs")
        self.captures: dict[str, Capture] = {}
        self.jobs: dict[str, Job] = {}
        self.closing = False

    def system(self) -> dict:
        capabilities = asdict(self.capabilities)
        return {
            "version": __version__,
            "tshark": {
                **capabilities,
                "error": capabilities["reason"],
                "security_status": self.security_status,
                "security_message": self.security_message,
            },
            "limits": {
                "max_upload_bytes": MAX_UPLOAD_BYTES,
                "max_frames": PARSE_LIMITS.max_frames,
                "max_events": PARSE_LIMITS.max_related_frames,
                "max_events_hard": PARSE_LIMITS.max_related_frames_hard,
                "timeout_seconds": PARSE_LIMITS.seconds,
                "max_captures": MAX_CAPTURES,
                "max_tasks": MAX_TASKS,
                "max_page_size": 500,
            },
        }

    def _reserve_slot(self) -> None:
        if self.closing:
            raise ServiceError(503, "SERVICE_STOPPING", "本机服务正在关闭。", retryable=True)
        busy = sum(capture.upload_pending for capture in self.captures.values())
        busy += sum(job.state not in TERMINAL_STATES for job in self.jobs.values())
        if busy >= MAX_TASKS:
            raise ServiceError(
                429, "QUEUE_FULL", "任务队列已满，请等当前任务结束后重试。", retryable=True
            )

    def reserve_upload(self) -> Capture:
        with self.lock:
            if not self.capabilities.available:
                raise ServiceError(
                    503, "TSHARK_UNAVAILABLE", "本机缺少可用的 TShark。", retryable=True
                )
            self._reserve_slot()
            if len(self.captures) >= MAX_CAPTURES:
                raise ServiceError(
                    429,
                    "CAPTURE_LIMIT",
                    "本次会话抓包数量已达上限，请先删除旧抓包。",
                    retryable=True,
                )
            capture_id = uuid4().hex
            capture = Capture(capture_id, self.index.directory / f"{capture_id}.capture")
            self.captures[capture_id] = capture
            return capture

    def discard_upload(self, capture: Capture) -> None:
        with self.lock:
            if capture.upload_pending:
                if self._remove_input(capture.path):
                    self.captures.pop(capture.capture_id, None)
                else:
                    capture.upload_pending = False
                    capture.deleting = True

    @staticmethod
    def _remove_input(path: Path) -> bool:
        try:
            retry_locked_removal(partial(path.unlink, missing_ok=True))
        except OSError:
            return False
        return True

    def submit_capture(self, capture: Capture, filename: str, size: int, sha256: str) -> dict:
        try:
            format_ = detect_format(capture.path)
        except ParseError as error:
            status = 415 if error.code == "UNSUPPORTED_CAPTURE" else 422
            raise ServiceError(
                status, error.code, error.message, retryable=error.retryable
            ) from error
        with self.lock:
            if self.closing:
                raise ServiceError(503, "SERVICE_STOPPING", "本机服务正在关闭。", retryable=True)
            capture.filename, capture.size, capture.sha256, capture.format = (
                filename,
                size,
                sha256,
                format_,
            )
            job = Job(uuid4().hex, "parse", capture.capture_id)
            self._submit(capture, job, self._run_parse)
            capture.upload_pending = False
            return {"capture_id": capture.capture_id, "job_id": job.job_id}

    def _submit(self, capture: Capture, job: Job, run, *args) -> None:
        job.future = self.executor.submit(run, capture, job, *args)
        self.jobs[job.job_id] = job
        capture.job_ids.append(job.job_id)

    def _start(self, job: Job, state: str) -> bool:
        with self.lock:
            if job.cancelled.is_set():
                self._mark_cancelled(job)
                return False
            job.state = state
            return True

    @staticmethod
    def _mark_cancelled(job: Job) -> None:
        job.state = "cancelled"
        job.stop_reason = "CANCELLED"

    def _failure(self, job: Job, code: str, message: str, *, retryable: bool = False) -> None:
        with self.lock:
            if job.cancelled.is_set():
                self._mark_cancelled(job)
                return
            job.state = "failed"
            job.stop_reason = code
            job.error = {"code": code, "message": message, "details": {}, "retryable": retryable}

    def _run_parse(self, capture: Capture, job: Job) -> None:
        try:
            if not self._start(job, "parsing"):
                return

            def progress(number: int) -> None:
                with self.lock:
                    job.processed_frames = number

            result = parse_capture(
                capture.path, cancelled=job.cancelled, progress=progress, limits=PARSE_LIMITS
            )
            with self.lock:
                job.processed_frames = result.processed_frames
                job.related_frames = len(result.frames)
                job.dropped_evidence_frames = result.dropped_evidence_count
                job.protected_frames = result.protected_frame_count
                job.scan_complete = result.scan_complete
            if not self._start(job, "analysing"):
                return
            analysis = analyse_frames(
                result.frames,
                capture_id=capture.capture_id,
                limitations=result.limitations,
                cancelled=job.cancelled,
                protected_frame_count=result.protected_frame_count,
            )
            if job.cancelled.is_set():
                raise ParseCancelled()
            # Raw key records are read before the upload copy is removed in the finally block.
            needed = {
                event.frame_number
                for attempt in analysis.attempts
                for event in attempt.events
                if event.role in KEY_ROLES
            }
            materials = extract_materials(
                capture.path,
                {
                    frame.frame_number: frame
                    for frame in result.frames
                    if frame.frame_number in needed
                },
                cancelled=job.cancelled,
            )
            for attempt in analysis.attempts:
                apply_assessment(capture.capture_id, attempt, materials)
            model = analysis.model_dump(mode="json")
            state = "partial" if result.stop_reason is not None else "ready"
            summary = {
                "capture_id": capture.capture_id,
                "provenance": "local_capture",
                "schema_version": SCHEMA_VERSION,
                "analysis_version": ANALYSIS_VERSION,
                "rule_version": RULE_VERSION,
                "filename": capture.filename,
                "format": capture.format,
                "size": capture.size,
                "sha256": capture.sha256,
                "tshark_version": result.tshark_version,
                "parser_version": __version__,
                "observation_count": len(model["attempts"]),
                "job_state": state,
                "stop_reason": result.stop_reason,
                "processed_scope": job.scope(),
                "interfaces": [asdict(interface) for interface in result.interfaces],
                "findings": model["findings"],
                "limitations": model["limitations"],
                "window_seconds": model["window_seconds"],
            }
            with self.lock:
                if job.cancelled.is_set():
                    self._mark_cancelled(job)
                    return
                self.index.save_analysis(
                    capture.capture_id,
                    summary,
                    model["attempts"],
                    model["frames"],
                    materials.values(),
                )
                job.result_ref = {
                    "capture_id": capture.capture_id,
                    "analysis_version": ANALYSIS_VERSION,
                }
                job.stop_reason = result.stop_reason
                job.state = state
        except (ParseCancelled, InterruptedError):
            with self.lock:
                self._mark_cancelled(job)
        except ParseError as error:
            self._failure(job, error.code, error.message, retryable=error.retryable)
        except sqlite3.Error:
            self._failure(
                job,
                "INDEX_UNAVAILABLE",
                "无法保存本次分析索引。清理旧抓包后可重试。",
                retryable=True,
            )
        except Exception:
            self._failure(job, "ANALYSIS_FAILED", "无法完成本次分析。")
        finally:
            # Analysis reads only the private index once the worker has released TShark.
            self._remove_input(capture.path)

    def _capture(self, capture_id: str) -> Capture:
        capture = self.captures.get(capture_id)
        if capture is None or capture.upload_pending or capture.deleting:
            raise _not_found("CAPTURE_NOT_FOUND", "找不到本次抓包。")
        return capture

    def _summary(self, capture_id: str) -> dict:
        capture = self._capture(capture_id)
        result = self.index.capture(capture_id)
        if result is None:
            state = self.jobs[capture.job_ids[0]].state
            raise ServiceError(
                409,
                "ANALYSIS_UNAVAILABLE",
                "本次抓包尚无可读取的分析结果。",
                retryable=state not in TERMINAL_STATES,
                details={"job_state": state},
            )
        return result

    def summary(self, capture_id: str) -> dict:
        with self.lock:
            return self._summary(capture_id)

    def attempts(self, capture_id: str, offset: int, limit: int) -> dict:
        with self.lock:
            self._summary(capture_id)
            items, total = self.index.attempts(capture_id, offset, limit)
            return {"items": items, "total": total, "offset": offset, "limit": limit}

    def _attempt(self, attempt_id: str) -> tuple[str, dict]:
        result = self.index.attempt(attempt_id)
        if result is None:
            raise _not_found("ATTEMPT_NOT_FOUND", "找不到本次握手尝试。")
        self._capture(result[0])
        return result

    def attempt(self, attempt_id: str) -> dict:
        with self.lock:
            return self._attempt(attempt_id)[1]

    def _materials(self, capture_id: str, attempt: HandshakeAttempt):
        return self.index.materials(
            capture_id, (event.frame_number for event in attempt.events if event.role in KEY_ROLES)
        )

    def update_context(self, attempt_id: str, base_version: int, ssid_hex: str) -> dict:
        with self.lock:
            capture_id, attempt = self._attempt(attempt_id)
            if attempt["context_version"] != base_version:
                raise ServiceError(
                    409,
                    "CONTEXT_CHANGED",
                    "握手上下文已更新，请刷新后重试。",
                    retryable=True,
                    details={"context_version": attempt["context_version"]},
                )
            attempt["context_version"] += 1
            supplied = bytes.fromhex(ssid_hex)
            display = supplied.decode("utf-8", errors="replace")
            attempt["peer_context"].update(
                ssid_hex=supplied.hex(),
                ssid_display="".join(c if c.isprintable() else "�" for c in display),
                ssid_source="user_supplied",
                ssid_source_frame_number=None,
                ssid_source_after_exchange=False,
                ssid_ambiguous=False,
            )
            # Readiness is recomputed for the new context. Earlier results keep their version.
            model = HandshakeAttempt.model_validate(attempt)
            apply_assessment(capture_id, model, self._materials(capture_id, model))
            attempt = model.model_dump(mode="json")
            self.index.update_attempt(attempt)
            return attempt

    def start_verification(
        self, attempt_id: str, context_version: int, candidates: list[tuple[str, str]]
    ) -> dict:
        """Queue a bounded candidate list. Candidate text stays in this job's arguments only."""
        with self.lock:
            capture_id, attempt = self._attempt(attempt_id)
        identifiers = [candidate_id for candidate_id, _ in candidates]
        duplicates = sorted({item for item in identifiers if identifiers.count(item) > 1})
        if duplicates:
            raise ServiceError(
                422,
                "CANDIDATE_ID_DUPLICATE",
                "候选编号不能重复。",
                details={"candidate_ids": duplicates},
            )
        problems = [
            {"candidate_id": candidate_id, "reason": reason}
            for candidate_id, passphrase in candidates
            if (reason := candidate_problem(passphrase)) is not None
        ]
        if problems:
            raise ServiceError(
                422,
                "CANDIDATE_INVALID",
                "部分候选不符合输入要求：需为 8–63 个可打印 ASCII 字符，暂不支持 64 位十六进制 PSK。",
                details={"candidates": problems},
            )
        with self.lock:
            capture_id, attempt = self._attempt(attempt_id)
            capture = self._capture(capture_id)
            model = HandshakeAttempt.model_validate(attempt)
            assessment = assess_attempt(model, self._materials(capture_id, model))
            details = {
                "context_version": model.context_version,
                "readiness": assessment.readiness,
                "reason_codes": assessment.detail.reason_codes,
                "missing": assessment.detail.missing,
                "ambiguous": assessment.detail.ambiguous,
            }
            if model.context_version != context_version:
                raise ServiceError(
                    409,
                    "CONTEXT_CHANGED",
                    "握手上下文已更新，请按新的上下文重新验证。",
                    retryable=True,
                    details=details,
                )
            if assessment.plan is None:
                raise ServiceError(
                    409, "VERIFY_NOT_READY", "当前材料不具备候选验证条件。", details=details
                )
            self._reserve_slot()
            self._prune(capture, "verify", MAX_VERIFICATIONS_PER_CAPTURE)
            job = Job(uuid4().hex, "verify", capture_id, candidate_count=len(candidates))
            self._submit(capture, job, self._run_verify, assessment.plan, candidates)
            return {"job_id": job.job_id}

    def _run_verify(
        self,
        capture: Capture,
        job: Job,
        plan: VerificationPlan,
        candidates: list[tuple[str, str]],
    ) -> None:
        try:
            if not self._start(job, "verifying"):
                return

            def progress(tested: int) -> None:
                with self.lock:
                    job.tested_candidates = tested

            result = run_verification(
                plan,
                candidates,
                verification_id=job.job_id,
                capture_id=capture.capture_id,
                deadline=monotonic() + VERIFY_SECONDS,
                cancelled=job.cancelled,
                clock=monotonic,
                progress=progress,
            )
            with self.lock:
                job.tested_candidates = result.tested_count
                if capture.deleting:
                    self._mark_cancelled(job)
                    return
                if result.tested_count == 0 and result.state == "partial":
                    job.state = "failed"
                    job.stop_reason = "VERIFY_TIME_LIMIT"
                    job.error = {
                        "code": "VERIFY_TIME_LIMIT",
                        "message": "验证达到时限，未完成任何候选。",
                        "details": {},
                        "retryable": True,
                    }
                    return
                self.index.save_verification(result.model_dump(mode="json"))
                job.result_ref = {"verification_id": result.verification_id}
                job.stop_reason = result.stop_reason
                job.state = result.state
        except sqlite3.Error:
            self._failure(
                job, "INDEX_UNAVAILABLE", "无法保存验证结果。清理旧抓包后可重试。", retryable=True
            )
        except Exception:
            self._failure(job, "VERIFICATION_FAILED", "无法完成候选验证。")

    def verification(self, verification_id: str) -> dict:
        with self.lock:
            result = self.index.verification(verification_id)
            if result is None:
                raise _not_found("VERIFICATION_NOT_FOUND", "找不到此验证结果。")
            self._capture(result["capture_id"])
            current = self.index.attempt(result["attempt_id"])
            result["context_current"] = (
                current is not None and current[1]["context_version"] == result["context_version"]
            )
            return result

    def frame(self, capture_id: str, number: int) -> dict:
        with self.lock:
            self._summary(capture_id)
            frame = self.index.frame(capture_id, number)
            if frame is None:
                raise _not_found("FRAME_NOT_FOUND", "本次抓包未索引该证据帧。")
            return frame

    def create_report(self, capture_id: str, format_: str, attempt_id: str | None) -> dict:
        with self.lock:
            summary = self._summary(capture_id)
            capture = self._capture(capture_id)
            self._reserve_slot()
            if attempt_id is not None:
                owner, attempt = self._attempt(attempt_id)
                if owner != capture_id:
                    raise _not_found("ATTEMPT_NOT_FOUND", "该握手尝试不属于此抓包。")
                attempts = [attempt]
            else:
                attempts, _ = self.index.attempts(capture_id, 0, summary["observation_count"])
            self._prune(capture, "report", MAX_REPORTS_PER_CAPTURE)
            verifications = self.index.verifications(capture_id)
            job = Job(uuid4().hex, "report", capture_id)
            self._submit(capture, job, self._run_report, format_, summary, attempts, verifications)
            return {"job_id": job.job_id}

    def _prune(self, capture: Capture, kind: str, limit: int) -> None:
        """Drop the oldest finished result of one kind once a capture reaches its limit."""
        owned = [job_id for job_id in capture.job_ids if self.jobs[job_id].kind == kind]
        if len(owned) < limit:
            return
        oldest = next(job_id for job_id in owned if self.jobs[job_id].state in TERMINAL_STATES)
        if kind == "report":
            self.index.delete_report(oldest)
        else:
            self.index.delete_verification(oldest)
        self.jobs.pop(oldest)
        capture.job_ids.remove(oldest)

    def _run_report(
        self,
        capture: Capture,
        job: Job,
        format_: str,
        summary: dict,
        attempts: list[dict],
        verifications: list[dict],
    ) -> None:
        try:
            if not self._start(job, "exporting"):
                return
            content = render_report(make_report(summary, attempts, verifications), format_)
            if len(content) > MAX_REPORT_BYTES:
                self._failure(
                    job, "REPORT_SIZE_LIMIT", "报告超出大小上限，请选择单个握手尝试后重试。"
                )
                return
            with self.lock:
                if job.cancelled.is_set():
                    self._mark_cancelled(job)
                    return
                self.index.save_report(job.job_id, capture.capture_id, format_, content)
                job.result_ref = {"report_id": job.job_id}
                job.state = "ready"
        except Exception:
            self._failure(job, "REPORT_FAILED", "无法生成学习报告。", retryable=True)

    def report(self, report_id: str) -> tuple[str, bytes]:
        with self.lock:
            result = self.index.report(report_id)
            if result is None:
                raise _not_found("REPORT_NOT_FOUND", "找不到此报告。")
            capture_id, format_, content = result
            self._capture(capture_id)
            return format_, content

    def _job(self, job_id: str) -> Job:
        job = self.jobs.get(job_id)
        if job is None:
            raise _not_found("JOB_NOT_FOUND", "找不到本次任务。")
        return job

    def job(self, job_id: str) -> dict:
        with self.lock:
            return self._job(job_id).snapshot()

    def _cancel(self, job: Job) -> None:
        if job.state not in TERMINAL_STATES:
            job.cancelled.set()
            if job.future is not None and job.future.cancel():
                if job.kind == "parse":
                    self._remove_input(self.captures[job.capture_id].path)
                self._mark_cancelled(job)

    def cancel(self, job_id: str) -> dict:
        with self.lock:
            job = self._job(job_id)
            self._cancel(job)
            return job.snapshot()

    def delete(self, capture_id: str) -> None:
        with self.lock:
            capture = self.captures.get(capture_id)
            if capture is None or capture.upload_pending:
                return
            capture.deleting = True
            jobs = [self.jobs[job_id] for job_id in capture.job_ids]
            for job in jobs:
                self._cancel(job)
        for job in jobs:
            if job.future is not None and not job.future.cancelled():
                job.future.result()
        with self.lock:
            if self.captures.get(capture_id) is capture:
                if not self._remove_input(capture.path):
                    raise ServiceError(
                        503,
                        "CAPTURE_CLEANUP_PENDING",
                        "暂时无法清理抓包，请稍后重试。",
                        retryable=True,
                    )
                self.index.delete_capture(capture_id)
                self.captures.pop(capture_id)
                for job_id in capture.job_ids:
                    self.jobs.pop(job_id)

    def close(self) -> None:
        with self.lock:
            self.closing = True
            for job in self.jobs.values():
                self._cancel(job)
        self.executor.shutdown(wait=True)
        self.index.close()

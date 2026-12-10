"""HTTP contracts for the local application."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from airhandshake.core.models import Finding, HandshakeAttempt
from airhandshake.parser.security import SecurityStatus


class ApiError(BaseModel):
    code: str
    message: str
    details: dict
    retryable: bool


class ParserStatus(BaseModel):
    security_status: SecurityStatus
    security_message: str
    available: bool
    version: str | None
    features: list[str]
    reason: str | None
    error: str | None


class ResourceLimits(BaseModel):
    max_upload_bytes: int
    max_frames: int
    max_events: int
    max_events_hard: int
    timeout_seconds: float
    max_captures: int
    max_tasks: int
    max_page_size: int


class SystemResponse(BaseModel):
    version: str
    tshark: ParserStatus
    limits: ResourceLimits


class Scope(BaseModel):
    processed_frames: int
    related_frames: int
    dropped_evidence_frames: int = 0
    protected_frames: int = 0
    scan_complete: bool | None = None


class CaptureReceipt(BaseModel):
    capture_id: str
    job_id: str


class ReportReceipt(BaseModel):
    job_id: str


class CaptureResult(BaseModel):
    capture_id: str
    analysis_version: str


class ReportResult(BaseModel):
    report_id: str


class VerificationRef(BaseModel):
    verification_id: str


class VerificationProgress(BaseModel):
    candidate_count: int
    tested_count: int


class JobResponse(BaseModel):
    job_id: str
    kind: Literal["parse", "verify", "report"]
    state: Literal[
        "queued",
        "parsing",
        "analysing",
        "verifying",
        "exporting",
        "ready",
        "partial",
        "failed",
        "cancelled",
    ]
    progress: Scope
    cancel_requested: bool
    result_ref: CaptureResult | VerificationRef | ReportResult | None
    processed_scope: Scope
    stop_reason: str | None
    error: ApiError | None
    verification_progress: VerificationProgress | None = None


class InterfaceResponse(BaseModel):
    stream_key: str
    section_number: int
    interface_id: int
    link_type: int
    timestamp_resolution: str


class CaptureResponse(BaseModel):
    capture_id: str
    provenance: Literal["local_capture"]
    schema_version: str
    analysis_version: str
    rule_version: str
    parser_version: str
    tshark_version: str | None
    filename: str
    format: Literal["pcap", "pcapng"]
    size: int
    observation_count: int
    job_state: Literal["ready", "partial"]
    stop_reason: str | None
    processed_scope: Scope
    interfaces: list[InterfaceResponse]
    findings: list[Finding]
    limitations: list[str]
    window_seconds: int


class AttemptsPage(BaseModel):
    items: list[HandshakeAttempt]
    total: int
    offset: int
    limit: int


class ContextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    base_context_version: int = Field(ge=1)
    ssid_hex: str = Field(min_length=2, max_length=64, pattern=r"^(?:[a-fA-F0-9]{2})+$")


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    format: Literal["markdown", "json"]
    attempt_id: str | None = Field(default=None, max_length=120)


class CandidateInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    candidate_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,32}$")
    passphrase: str = Field(
        description=(
            "8-63 printable ASCII characters. The service rejects other input with a reason code "
            "and never echoes, logs or stores the text."
        )
    )


class VerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    context_version: int = Field(ge=1)
    candidates: list[CandidateInput] = Field(min_length=1, max_length=100)


class VerificationReceipt(BaseModel):
    job_id: str

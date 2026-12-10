"""Internal observations and the stable, credential-free read model."""

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, Field

Role = Literal["M1", "M2", "M3", "M4", "group_key", "unknown"]
Direction = Literal["ap_to_sta", "sta_to_ap", "unknown"]
Classification = Literal["supported", "ambiguous", "unsupported"]
ProfileState = Literal["supported", "unsupported", "unknown", "ambiguous"]
ObservationStatus = Literal["complete", "partial", "ambiguous", "unsupported"]
RetryKind = Literal["mac_retry", "handshake_retry", "possible_duplicate"]
SsidSource = Literal["broadcast", "association_request", "user_supplied"]
FollowupKind = Literal["protected_data_seen", "disconnect_frame_seen"]
RULE_VERSION = "1"


@dataclass(frozen=True, slots=True, kw_only=True)
class Frame:
    """TShark-independent input. Nonce fingerprints never leave this model."""

    frame_number: int
    stream_key: str
    timestamp: str | None = None
    interface_id: int | None = None
    section_number: int | None = None
    link_type: int | None = None
    original_length: int | None = None
    captured_length: int | None = None
    bssid: str | None = None
    ta: str | None = None
    ra: str | None = None
    sa: str | None = None
    da: str | None = None
    to_ds: bool | None = None
    from_ds: bool | None = None
    retry: bool | None = None
    protected: bool | None = None
    sequence: int | None = None
    fragment: int | None = None
    fcs_status: int | None = None
    channel: int | None = None
    subtype: int | None = None
    status_code: int | None = None
    reason_code: int | None = None
    ssid: bytes | None = None
    akm: tuple[str, ...] = ()
    pairwise: tuple[str, ...] = ()
    group: tuple[str, ...] = ()
    rsn_version: int | None = None
    rsn_capabilities: int | None = None
    rsn_group_management_cipher: tuple[str, ...] = ()
    rsn_extension_capabilities: tuple[str, ...] = ()
    eapol_type: int | None = None
    eapol_version: int | None = None
    eapol_length: int | None = None
    descriptor_type: int | None = None
    key_info: int | None = None
    key_length: int | None = None
    key_data_length: int | None = None
    replay_counter: str | None = None
    nonce_fingerprint: str | None = None
    mic_present: bool | None = None
    tshark_message: int | None = None
    truncated: bool = False
    warnings: tuple[str, ...] = ()
    malformed: bool = False

    @property
    def integrity_limited(self) -> bool:
        return self.truncated or self.malformed or self.fcs_status == 0


NormalizedFrame = Frame


class FrameRef(BaseModel):
    capture_id: str
    frame_number: int


class FrameLengths(BaseModel):
    original: int | None
    captured: int | None
    truncated: bool


class FrameAddresses(BaseModel):
    bssid: str | None
    ta: str | None
    ra: str | None
    sa: str | None
    da: str | None


class FrameEvidence(FrameRef):
    stream_key: str
    timestamp: str | None
    lengths: FrameLengths
    addresses: FrameAddresses
    fields: dict[str, bool | int | str | list[str] | None]
    warnings: list[str]


class NegotiatedProfile(BaseModel):
    state: ProfileState
    akm: list[str] = Field(default_factory=list)
    pairwise: list[str] = Field(default_factory=list)
    descriptor_type: int | None = None
    descriptor_version: int | None = None
    evidence_frame_numbers: list[int] = Field(default_factory=list)


class PeerContext(BaseModel):
    stream_key: str
    ap: str
    sta: str
    ssid_display: str | None
    ssid_hex: str | None
    ssid_source: SsidSource | None
    profile: NegotiatedProfile
    ssid_source_frame_number: int | None = None
    ssid_source_after_exchange: bool = False
    ssid_ambiguous: bool = False


class HandshakeEvent(BaseModel):
    role: Role
    direction: Direction
    frame_number: int
    timestamp: str | None
    relative_ms: float | None
    replay_counter: str | None
    classification: Classification
    classification_reasons: list[str]
    retry: RetryKind | None = None
    related_frame_numbers: list[int] = Field(default_factory=list)


class Finding(BaseModel):
    rule_id: str
    rule_version: str = RULE_VERSION
    severity: Literal["info", "warning"] = "info"
    evidence_level: Literal["observed", "inferred", "unknown"] = "observed"
    summary: str
    observed_facts: list[str] = Field(default_factory=list)
    evidence_frame_refs: list[FrameRef] = Field(default_factory=list)
    field_assertions: list[str] = Field(default_factory=list)
    possible_explanations: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    suggested_lab_check: str | None = None


class FollowupObservation(BaseModel):
    kind: FollowupKind
    frame_number: int


class HandshakeAttempt(BaseModel):
    attempt_id: str
    peer_context: PeerContext
    events: list[HandshakeEvent]
    observation_status: ObservationStatus
    findings: list[Finding]
    followup_observations: list[FollowupObservation]
    connection_outcome: Literal["unknown"] = "unknown"
    context_version: int = 1
    verification_readiness: Literal["educational_only"] = "educational_only"


class Analysis(BaseModel):
    attempts: list[HandshakeAttempt]
    findings: list[Finding]
    frames: list[FrameEvidence]
    limitations: list[str]
    window_seconds: int

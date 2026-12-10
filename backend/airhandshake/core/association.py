"""Track bounded candidate associations within each independently observed peer."""

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

from .classification import KeyClassification, counter, counter_text, descriptor_version
from .models import (
    Direction,
    FollowupKind,
    FollowupObservation,
    Frame,
    HandshakeEvent,
    NegotiatedProfile,
    ProfileState,
    RetryKind,
    Role,
)

ORDER: tuple[Role, ...] = ("M1", "M2", "M3", "M4")
MAX_ACTIVE_ATTEMPTS = 48
PSK = "00:0f:ac:2"
CCMP = "00:0f:ac:4"
Selection = tuple[tuple[str, ...], tuple[str, ...]]


def timestamp(frame: Frame) -> Decimal | None:
    if frame.timestamp is None:
        return None
    try:
        result = Decimal(frame.timestamp)
    except InvalidOperation:
        return None
    return result if result.is_finite() else None


def selection(frame: Frame) -> Selection | None:
    if not (frame.akm or frame.pairwise):
        return None
    return tuple(sorted(set(frame.akm))), tuple(sorted(set(frame.pairwise)))


def conflicting(left: Selection | None, right: Selection | None) -> bool:
    return bool(left and right and any(a and b and a != b for a, b in zip(left, right)))


@dataclass
class Attempt:
    first: Frame
    ap: str
    sta: str
    association_request: Frame | None
    broadcast: Frame | None
    events: list[HandshakeEvent] = field(default_factory=list)
    followups: dict[FollowupKind, FollowupObservation] = field(default_factory=dict)
    message_latest: dict[Role, Frame] = field(default_factory=dict)
    counter_frames: dict[tuple[Role, int], Frame] = field(default_factory=dict)
    minimum_counters: dict[Role, int] = field(default_factory=dict)
    last_timestamp: Decimal | None = None
    m2_selection: Selection | None = None
    m2_selection_frame: int | None = None
    ambiguous: bool = False

    @property
    def selection(self) -> Selection | None:
        from_request = selection(self.association_request) if self.association_request else None
        if from_request and self.m2_selection:
            return (
                tuple(sorted(set(from_request[0] + self.m2_selection[0]))),
                tuple(sorted(set(from_request[1] + self.m2_selection[1]))),
            )
        return self.m2_selection or from_request

    def profile(self) -> NegotiatedProfile:
        if self.first.integrity_limited:
            return NegotiatedProfile(state="unknown")
        requested = selection(self.association_request) if self.association_request else None
        akm, pairwise = self.selection or ((), ())
        version = descriptor_version(self.first)
        evidence = [self.first.frame_number]
        if requested and self.association_request:
            evidence.append(self.association_request.frame_number)
        if self.m2_selection_frame is not None:
            evidence.append(self.m2_selection_frame)
        state: ProfileState = "unknown"
        if conflicting(requested, self.m2_selection) or len(akm) > 1 or len(pairwise) > 1:
            state = "ambiguous"
        elif (
            self.first.descriptor_type not in {None, 2}
            or version not in {None, 2}
            or (akm and akm != (PSK,))
            or (pairwise and pairwise != (CCMP,))
        ):
            state = "unsupported"
        elif akm == (PSK,) and pairwise == (CCMP,) and self.first.descriptor_type == version == 2:
            state = "supported"
        return NegotiatedProfile(
            state=state,
            akm=list(akm),
            pairwise=list(pairwise),
            descriptor_type=self.first.descriptor_type,
            descriptor_version=version,
            evidence_frame_numbers=sorted(set(evidence)),
        )

    def matches_descriptor(self, frame: Frame) -> bool:
        return frame.descriptor_type == self.first.descriptor_type and descriptor_version(
            frame
        ) == descriptor_version(self.first)

    def matches(self, frame: Frame, role: Role) -> tuple[Frame, RetryKind | None] | None:
        if not self.message_latest or not self.matches_descriptor(frame):
            return None
        replay = counter(frame)
        if replay is None:
            return None

        latest = self.message_latest.get(role)
        same_counter = self.counter_frames.get((role, replay))
        if same_counter and link_repeat(same_counter, frame):
            kind: RetryKind = "mac_retry" if frame.retry else "possible_duplicate"
            return same_counter, kind

        if role == "M1":
            if latest and "M4" not in self.message_latest and same_nonce(latest, frame):
                return latest, "handshake_retry"
        elif role == "M2":
            original = self.counter_frames.get(("M1", replay))
            if latest and same_nonce(latest, frame) and (original or same_counter):
                return latest, "handshake_retry"
            if original and not latest and "M3" not in self.message_latest:
                return original, None
        elif role == "M3":
            m1 = self.message_latest.get("M1")
            m2 = self.message_latest.get("M2")
            if latest:
                if same_nonce(latest, frame) and (same_counter or "M4" not in self.message_latest):
                    return latest, "handshake_retry"
            elif m1 and same_nonce(m1, frame) and self.minimum_counters["M1"] < replay:
                if not m2 or self.minimum_counters["M2"] < replay:
                    return m1, None
            elif not m1 and m2 and self.minimum_counters["M2"] < replay:
                selected = self.selection
                if (
                    selected
                    and len(selected[0]) == len(selected[1]) == 1
                    and frame.nonce_fingerprint
                ):
                    return m2, None
        elif role == "M4":
            original = self.counter_frames.get(("M3", replay))
            if original:
                return (same_counter, "handshake_retry") if same_counter else (original, None)
        return None

    def append(
        self,
        frame: Frame,
        classified: KeyClassification,
        direction: Direction,
        match: tuple[Frame, RetryKind | None] | None,
        related: list[int] | None = None,
    ) -> None:
        role, classification, reasons = classified
        now = timestamp(frame)
        start = timestamp(self.first)
        previous, retry = match or (None, None)
        references = related or ([previous.frame_number] if previous else [])
        self.events.append(
            HandshakeEvent(
                role=role,
                direction=direction,
                frame_number=frame.frame_number,
                timestamp=frame.timestamp,
                relative_ms=float((now - start) * 1000)
                if now is not None and start is not None
                else None,
                replay_counter=counter_text(frame),
                classification=classification,
                classification_reasons=reasons,
                retry=retry,
                related_frame_numbers=references,
            )
        )
        if classification == "ambiguous" or related:
            self.ambiguous = True
        if classification == "ambiguous" or role not in ORDER:
            return
        self.last_timestamp = now
        self.message_latest[role] = frame
        replay = counter(frame)
        if replay is not None:
            self.counter_frames[(role, replay)] = frame
            self.minimum_counters[role] = min(self.minimum_counters.get(role, replay), replay)
        if role == "M2" and (selected := selection(frame)):
            if self.m2_selection is not None and self.m2_selection != selected:
                self.ambiguous = True
            else:
                self.m2_selection = selected
                self.m2_selection_frame = frame.frame_number


def same_nonce(left: Frame, right: Frame) -> bool:
    return left.nonce_fingerprint is not None and left.nonce_fingerprint == right.nonce_fingerprint


def link_repeat(left: Frame, right: Frame) -> bool:
    return (
        left.sequence is not None
        and left.sequence == right.sequence
        and left.fragment == right.fragment
        and left.key_info == right.key_info
        and left.eapol_length == right.eapol_length
        and left.nonce_fingerprint == right.nonce_fingerprint
    )


@dataclass
class Peer:
    association_request: Frame | None = None
    last_seen_attempt: Attempt | None = None
    active: list[Attempt] = field(default_factory=list)
    overflow: bool = False

    def reset(self, request: Frame | None = None) -> None:
        self.association_request = request
        self.last_seen_attempt = None
        self.active.clear()
        self.overflow = False

    def within_window(self, frame: Frame, seconds: int) -> list[Attempt]:
        now = timestamp(frame)
        if now is not None:
            self.active = [
                attempt
                for attempt in self.active
                if attempt.last_timestamp is None or abs(now - attempt.last_timestamp) <= seconds
            ]
        if not self.active:
            self.overflow = False
        return self.active

    def track(self, attempt: Attempt) -> None:
        if len(self.active) == MAX_ACTIVE_ATTEMPTS:
            self.active.pop(0)
            self.overflow = True
        self.active.append(attempt)
        self.last_seen_attempt = attempt

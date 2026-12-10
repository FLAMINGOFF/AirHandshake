"""Keep evidence useful for reconstruction while scanning the whole capture."""

from __future__ import annotations

from ..core.classification import identify_peer
from ..core.models import Frame
from .capture import Interface, ParseError
from .fields import MANAGEMENT_SUBTYPES, decode_frame, flag, number

BROADCAST_SUBTYPES = {5, 8}
CONTEXT_SUBTYPES = MANAGEMENT_SUBTYPES - BROADCAST_SUBTYPES
PeerKey = tuple[str, str, str]
BroadcastInfo = tuple[
    bytes | None,
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    int | None,
    int | None,
    tuple[str, ...],
    tuple[str, ...],
]


class EvidenceRetention:
    def __init__(self, soft_limit: int, hard_limit: int, nonce_salt: bytes):
        self.soft_limit = soft_limit
        self.hard_limit = hard_limit
        self.nonce_salt = nonce_salt
        self.frames: list[Frame] = []
        self.protected_frames = 0
        self.dropped_frames = 0
        self.broadcasts: dict[tuple[str, str], BroadcastInfo] = {}
        self.pending_followups: set[PeerKey] = set()

    def _pending_peer(self, row: dict[str, str], interface: Interface) -> PeerKey | None:
        if not self.pending_followups:
            return None
        bssid = row["bssid"].partition(",")[0].lower()
        transmitter = (row["ta"] or row["sa"]).partition(",")[0].lower()
        receiver = (row["ra"] or row["da"]).partition(",")[0].lower()
        peer = interface.stream_key, bssid, receiver if transmitter == bssid else transmitter
        return peer if peer in self.pending_followups else None

    def observe(self, row: dict[str, str], frame_number: int, interface: Interface) -> None:
        subtype = number(row["subtype"])
        eapol = bool(row["eapol_type"] or row["key_info"])
        protected = subtype is not None and subtype & 0x30 == 0x20 and flag(row["protected"])
        pending = None
        if protected and not eapol:
            self.protected_frames += 1
            pending = self._pending_peer(row, interface)
            if pending is None:
                return
        elif not eapol and subtype not in MANAGEMENT_SUBTYPES:
            return

        frame = decode_frame(row, frame_number, interface, self.nonce_salt)
        if frame is None:
            return
        usable = not frame.integrity_limited
        # Damaged management frames stay visible as evidence below the soft limit, but they
        # cannot reconstruct context, so they must not consume the critical evidence budget.
        critical = eapol or (usable and frame.subtype in CONTEXT_SUBTYPES)
        peer = identify_peer(frame) if usable and (critical or pending is not None) else None
        if pending is not None and (peer is None or peer[0] != pending[2]):
            return
        if pending is not None:
            self.pending_followups.discard(pending)

        if frame.subtype in BROADCAST_SUBTYPES and frame.bssid and usable:
            broadcast_key = frame.stream_key, frame.bssid
            info = (
                frame.ssid,
                frame.akm,
                frame.pairwise,
                frame.group,
                frame.rsn_version,
                frame.rsn_capabilities,
                frame.rsn_group_management_cipher,
                frame.rsn_extension_capabilities,
            )
            if self.broadcasts.get(broadcast_key) == info:
                return
            if broadcast_key in self.broadcasts or len(self.broadcasts) < self.soft_limit:
                self.broadcasts[broadcast_key] = info

        if not critical and len(self.frames) >= self.soft_limit:
            self.dropped_frames += 1
            return
        if len(self.frames) >= self.hard_limit:
            raise ParseError("RELATED_FRAME_HARD_LIMIT", "达到证据硬上限，停止扫描。")

        self.frames.append(frame)
        if critical and peer is not None and frame.bssid is not None:
            self.pending_followups.add((frame.stream_key, frame.bssid, peer[0]))

"""Verification readiness follows the design's material table without any TShark dependency."""

from __future__ import annotations

from dataclasses import replace

from airhandshake.core import Frame, analyse_frames
from airhandshake.core.models import EapolMaterial
from airhandshake.core.readiness import apply_assessment, assess_attempt
from public_vector import AP, SSID, STA, vector

STREAM = "0:0"
PSK = "00:0f:ac:2"
CCMP = "00:0f:ac:4"
KEY_INFO = {"M1": 0x008A, "M2": 0x010A, "M3": 0x13CA, "M4": 0x030A}
REPLAY = {"M1": 1, "M2": 1, "M3": 2, "M4": 2}
MESSAGES = vector.eapol_messages()


def association(number: int = 1, **overrides) -> Frame:
    frame = Frame(
        frame_number=number,
        stream_key=STREAM,
        timestamp=f"1800000000.{number:03}",
        bssid=AP,
        ta=STA,
        ra=AP,
        subtype=0,
        akm=(PSK,),
        pairwise=(CCMP,),
        ssid=SSID,
    )
    return replace(frame, **overrides)


def key(number: int, role: str, **overrides) -> Frame:
    from_ap = role in {"M1", "M3"}
    eapol = MESSAGES[role]
    frame = Frame(
        frame_number=number,
        stream_key=STREAM,
        timestamp=f"1800000000.{number:03}",
        bssid=AP,
        ta=AP if from_ap else STA,
        ra=STA if from_ap else AP,
        to_ds=not from_ap,
        from_ds=from_ap,
        subtype=0x28 if from_ap else 0x20,
        sequence=number,
        fragment=0,
        eapol_type=3,
        eapol_version=eapol[0],
        eapol_length=len(eapol) - 4,
        key_data_length=len(eapol) - 99,
        descriptor_type=2,
        key_info=KEY_INFO[role],
        replay_counter=str(REPLAY[role]),
        nonce_fingerprint="anonce" if from_ap else "snonce" if role == "M2" else None,
        mic_present=role != "M1",
        tshark_message=int(role[1]),
        akm=(PSK,) if role == "M2" else (),
        pairwise=(CCMP,) if role == "M2" else (),
    )
    return replace(frame, **overrides)


def material(number: int, role: str, status: str = "usable", **overrides) -> EapolMaterial:
    from_ap = role in {"M1", "M3"}
    item = EapolMaterial(
        frame_number=number,
        status=status,
        eapol=MESSAGES[role] if status == "usable" else None,
        transmitter=AP if from_ap else STA,
        receiver=STA if from_ap else AP,
    )
    return replace(item, **overrides)


def only_attempt(frames):
    (attempt,) = [
        item
        for item in analyse_frames(frames, capture_id="readiness").attempts
        if any(event.role in {"M1", "M2", "M3", "M4"} for event in item.events)
    ]
    return attempt


def test_structured_frames_alone_never_claim_ready():
    attempt = only_attempt([association(), *(key(n, f"M{n - 1}") for n in range(2, 6))])
    assert attempt.observation_status == "complete"
    assert attempt.verification_readiness == "missing_material"
    assert attempt.verification_detail.missing == ["anonce", "snonce", "eapol"]
    assert {frame.material for frame in attempt.verification_detail.frames} == {"unmapped"}


def test_m1_m2_are_ready_for_client_side_evidence_only():
    """A03: the M2 MIC can be checked, and the exchange stays partially observed."""
    attempt = only_attempt([association(), key(2, "M1"), key(3, "M2")])
    assert attempt.observation_status == "partial"
    result = assess_attempt(attempt, {2: material(2, "M1"), 3: material(3, "M2")})
    assert result.readiness == "ready"
    assert result.detail.reason_codes == []
    assert [(frame.role, frame.uses) for frame in result.detail.frames] == [
        ("M1", ["anonce"]),
        ("M2", ["snonce", "mic"]),
    ]
    assert result.plan is not None
    assert [(frame.frame_number, frame.side) for frame in result.plan.frames] == [(3, "client")]
    assert result.plan.ssid == SSID and result.plan.anonce == MESSAGES["M1"][17:49]


def test_m2_m3_take_anonce_from_m3_and_keep_both_sides():
    """A05: the M3 ANonce completes the derivation and gives AP-side evidence."""
    attempt = only_attempt([association(), key(2, "M2"), key(3, "M3")])
    assert [event.role for event in attempt.events] == ["M2", "M3"]
    result = assess_attempt(attempt, {2: material(2, "M2"), 3: material(3, "M3")})
    assert result.readiness == "ready"
    assert [(frame.role, frame.side) for frame in result.plan.frames] == [
        ("M2", "client"),
        ("M3", "ap"),
    ]


def test_m3_m4_report_missing_snonce_instead_of_a_result():
    """A06: without M2 there is no SNonce, so verification stays unavailable."""
    attempt = only_attempt([association(), key(2, "M3"), key(3, "M4")])
    result = assess_attempt(attempt, {2: material(2, "M3"), 3: material(3, "M4")})
    assert result.readiness == "missing_material"
    assert result.detail.missing == ["snonce"]
    assert result.detail.reason_codes == ["VERIFY_MATERIAL_MISSING"]
    assert result.plan is None


def test_unreadable_selected_frame_is_listed_but_other_material_can_be_used():
    """A13: a damaged M3 is excluded and named; M1 + M2 still allow a client-side check."""
    frames = [association(), *(key(n, f"M{n - 1}") for n in range(2, 6))]
    materials = {
        2: material(2, "M1"),
        3: material(3, "M2"),
        4: material(4, "M3", "length_conflict"),
        5: material(5, "M4"),
    }
    result = assess_attempt(only_attempt(frames), materials)
    assert result.readiness == "ready"
    assert result.detail.reason_codes == ["VERIFY_FRAME_MATERIAL_LIMITED"]
    assert [(frame.role, frame.material) for frame in result.detail.frames][2] == (
        "M3",
        "length_conflict",
    )
    assert [frame.role for frame in result.plan.frames] == ["M2", "M4"]


def test_truncated_m2_makes_snonce_and_mic_unavailable():
    frames = [association(), key(2, "M1"), key(3, "M2")]
    result = assess_attempt(
        only_attempt(frames), {2: material(2, "M1"), 3: material(3, "M2", "truncated")}
    )
    assert result.readiness == "missing_material"
    assert result.detail.missing == ["snonce", "eapol"]
    assert result.detail.reason_codes == [
        "VERIFY_MATERIAL_MISSING",
        "VERIFY_FRAME_MATERIAL_LIMITED",
    ]


def test_missing_or_ambiguous_ssid_and_unknown_profile():
    no_ssid = only_attempt([key(1, "M1"), key(2, "M2")])
    result = assess_attempt(no_ssid, {1: material(1, "M1"), 2: material(2, "M2")})
    assert result.readiness == "missing_material" and result.detail.missing == ["ssid"]

    plain_m2 = only_attempt([key(1, "M1"), key(2, "M2", akm=(), pairwise=())])
    result = assess_attempt(plain_m2, {1: material(1, "M1"), 2: material(2, "M2")})
    assert result.detail.missing == ["profile", "ssid"]
    assert result.detail.reason_codes[0] == "VERIFY_PROFILE_UNCONFIRMED"

    beacon = association(subtype=8, ta=AP, ra="ff:ff:ff:ff:ff:ff", akm=(), pairwise=())
    other = replace(beacon, frame_number=2, ssid=b"other lab")
    ambiguous = only_attempt([beacon, other, key(3, "M1"), key(4, "M2")])
    assert ambiguous.peer_context.ssid_ambiguous
    result = assess_attempt(ambiguous, {3: material(3, "M1"), 4: material(4, "M2")})
    assert result.readiness == "ambiguous" and result.detail.ambiguous == ["ssid"]


def test_unsupported_profile_never_reaches_the_verifier():
    sae = "00:0f:ac:8"
    attempt = only_attempt([association(akm=(sae,)), key(2, "M1"), key(3, "M2", akm=(sae,))])
    result = assess_attempt(attempt, {2: material(2, "M1"), 3: material(3, "M2")})
    assert result.readiness == "unsupported"
    assert result.detail.reason_codes == ["VERIFY_PROFILE_UNSUPPORTED"]
    assert result.plan is None


def test_conflicting_nonces_or_addresses_are_not_guessed():
    frames = [association(), *(key(n, f"M{n - 1}") for n in range(2, 6))]
    attempt = only_attempt(frames)
    other_anonce = MESSAGES["M3"][:17] + b"\x01" * 32 + MESSAGES["M3"][49:]
    materials = {
        2: material(2, "M1"),
        3: material(3, "M2"),
        4: material(4, "M3", eapol=other_anonce),
        5: material(5, "M4"),
    }
    result = assess_attempt(attempt, materials)
    assert result.readiness == "ambiguous" and result.detail.ambiguous == ["anonce"]

    materials[4] = material(4, "M3", transmitter=STA)
    result = assess_attempt(attempt, materials)
    assert result.detail.frames[2].material == "field_conflict"
    assert result.readiness == "ready"


def test_assessment_replaces_verification_findings_after_context_changes():
    attempt = only_attempt([key(1, "M1"), key(2, "M2")])
    materials = {1: material(1, "M1"), 2: material(2, "M2")}
    apply_assessment("readiness", attempt, materials)
    (missing,) = [item for item in attempt.findings if item.rule_id == "VERIFY_MATERIAL_MISSING"]
    assert missing.missing_evidence == ["SSID"]
    attempt.peer_context.ssid_hex = SSID.hex()
    apply_assessment("readiness", attempt, materials)
    assert attempt.verification_readiness == "ready"
    assert not [item for item in attempt.findings if item.rule_id.startswith("VERIFY_")]

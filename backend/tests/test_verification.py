"""Candidate verification for wpa2_psk_ccmp_v2, checked against independent known answers."""

from __future__ import annotations

from itertools import chain, repeat
from threading import Event

import pytest
from airhandshake.core.readiness import MicFrame, VerificationPlan
from airhandshake.crypto import (
    MAX_CANDIDATES,
    candidate_problem,
    compute_mic,
    derive_pmk,
    derive_ptk,
)
from airhandshake.crypto.verify import ALL_MISSED, run_verification
from public_vector import (
    ANONCE,
    ANSWERS,
    AP,
    METADATA,
    PASSPHRASE,
    SNONCE,
    SSID,
    STA,
    WRONG_PASSPHRASE,
    vector,
)

NUMBERS = {item["role"]: item["frame_number"] for item in METADATA["frames"]}
SIDES = {"M2": "client", "M3": "ap", "M4": "client"}


def mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def plan(roles=("M2", "M3", "M4"), messages: dict | None = None) -> VerificationPlan:
    messages = messages or vector.eapol_messages()
    return VerificationPlan(
        attempt_id="attempt",
        context_version=1,
        ssid=SSID,
        authenticator=mac(AP),
        supplicant=mac(STA),
        anonce=ANONCE,
        snonce=SNONCE,
        frames=tuple(MicFrame(NUMBERS[role], role, SIDES[role], messages[role]) for role in roles),
    )


def verify(candidates, *, frames=None, clock=None, cancelled=None, progress=None, deadline=30.0):
    return run_verification(
        frames or plan(),
        candidates,
        verification_id="verification",
        capture_id="capture",
        deadline=deadline,
        cancelled=cancelled or Event(),
        clock=clock or (lambda: 0.0),
        progress=progress,
    )


def test_pmk_known_answer_from_hostap():
    assert (
        derive_pmk("password", b"IEEE").hex()
        == "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
    )


def test_ptk_and_mic_match_the_independent_vector():
    pmk = derive_pmk(PASSPHRASE, SSID)
    assert pmk.hex() == ANSWERS["pmk"]
    ptk = derive_ptk(pmk, mac(AP), mac(STA), ANONCE, SNONCE)
    assert (ptk[:16].hex(), ptk[16:32].hex(), ptk[32:48].hex()) == (
        ANSWERS["kck"],
        ANSWERS["kek"],
        ANSWERS["tk"],
    )
    assert ANSWERS["mic_offset"] == 81 and ANSWERS["mic_length"] == 16
    for role, expected in ANSWERS["mic"].items():
        assert compute_mic(ptk[:16], bytes.fromhex(ANSWERS["eapol"][role])).hex() == expected


def test_ptk_orders_addresses_and_nonces_by_raw_bytes():
    pmk = derive_pmk(PASSPHRASE, SSID)
    assert derive_ptk(pmk, mac(STA), mac(AP), SNONCE, ANONCE) == derive_ptk(
        pmk, mac(AP), mac(STA), ANONCE, SNONCE
    )


def test_mic_zeroes_only_the_mic_field():
    kck = bytes.fromhex(ANSWERS["kck"])
    eapol = bytes.fromhex(ANSWERS["eapol"]["M2"])
    other_mic = eapol[:81] + b"\x5a" * 16 + eapol[97:]
    assert compute_mic(kck, other_mic) == compute_mic(kck, eapol)
    changed_body = eapol[:20] + bytes([eapol[20] ^ 1]) + eapol[21:]
    assert compute_mic(kck, changed_body) != compute_mic(kck, eapol)


@pytest.mark.parametrize(
    ("candidate", "problem"),
    [
        ("password", None),
        ("a" * 63, None),
        (" spaces and ~!@#$%^&*() ", None),
        ("a" * 7, "CANDIDATE_LENGTH"),
        ("g" * 64, "CANDIDATE_LENGTH"),
        ("a" * 64, "CANDIDATE_RAW_PSK_UNSUPPORTED"),
        ("", "CANDIDATE_LENGTH"),
        ("ab" * 32, "CANDIDATE_RAW_PSK_UNSUPPORTED"),
        ("AB01" * 16, "CANDIDATE_RAW_PSK_UNSUPPORTED"),
        ("pässword", "CANDIDATE_CHARACTERS"),
        ("pass\tword", "CANDIDATE_CHARACTERS"),
        ("password\n", "CANDIDATE_CHARACTERS"),
    ],
)
def test_candidate_rules(candidate, problem):
    assert candidate_problem(candidate) == problem
    assert MAX_CANDIDATES == 100


def test_correct_and_wrong_candidates_are_scoped_to_selected_frames():
    result = verify([("right", PASSPHRASE), ("wrong", WRONG_PASSPHRASE)])
    assert result.state == "ready" and result.stop_reason is None
    assert (result.candidate_count, result.tested_count) == (2, 2)
    assert result.untested_candidate_ids == []
    right, wrong = result.candidates
    assert right.status == "matched"
    assert right.evidence_sides == ["client", "ap"]
    assert [(item.frame_number, item.side, item.result) for item in right.per_frame_results] == [
        (NUMBERS["M2"], "client", "matched"),
        (NUMBERS["M3"], "ap", "matched"),
        (NUMBERS["M4"], "client", "matched"),
    ]
    assert wrong.status == "not_matched" and wrong.evidence_sides == []
    assert {item.result for item in wrong.per_frame_results} == {"not_matched"}
    assert right.elapsed_ms is not None and right.elapsed_ms > 0
    assert result.notice is None
    (finding,) = result.findings
    assert finding.rule_id == "CANDIDATE_MIC_NOT_MATCHED"
    assert [ref.frame_number for ref in finding.evidence_frame_refs] == [5, 6, 7]


def test_all_missed_list_does_not_judge_other_candidates():
    result = verify([("one", WRONG_PASSPHRASE), ("two", "another-public-guess")])
    assert [item.status for item in result.candidates] == ["not_matched", "not_matched"]
    assert result.notice == ALL_MISSED
    assert ALL_MISSED == "本次测试的候选均未匹配所选报文。该结果不评价其他候选，也不证明口令安全。"


def test_client_side_match_does_not_claim_access_point_secret():
    """A04: the client typed the wrong passphrase, so its M2 matches that wrong candidate."""
    messages = vector.eapol_messages(client_passphrase=WRONG_PASSPHRASE)
    result = verify([("client", WRONG_PASSPHRASE)], frames=plan(("M2",), messages))
    (candidate,) = result.candidates
    assert candidate.status == "matched"
    assert candidate.evidence_sides == ["client"]
    assert [(item.role, item.side) for item in candidate.per_frame_results] == [("M2", "client")]
    assert "恢复" not in result.model_dump_json()


def test_client_match_with_access_point_mismatch_is_mixed_conflict():
    """A28: one candidate matches M2 but not the selected M3."""
    messages = vector.eapol_messages(client_passphrase=WRONG_PASSPHRASE)
    result = verify(
        [("client", WRONG_PASSPHRASE), ("network", PASSPHRASE)],
        frames=plan(("M2", "M3"), messages),
    )
    client, network = result.candidates
    assert client.status == network.status == "mixed"
    assert [(item.side, item.result) for item in client.per_frame_results] == [
        ("client", "matched"),
        ("ap", "not_matched"),
    ]
    assert client.evidence_sides == ["client"]
    assert network.evidence_sides == ["ap"]
    conflicts = [
        item for item in result.findings if item.rule_id == "CANDIDATE_MIC_EVIDENCE_CONFLICT"
    ]
    assert len(conflicts) == 1 and conflicts[0].severity == "warning"
    assert result.notice is None


def test_time_limit_leaves_untested_candidates_unjudged():
    """A31: candidates that never ran are not_tested, never not_matched."""
    clock = chain([0.0, 10.0], repeat(31.0))
    candidates = [(f"c{index}", WRONG_PASSPHRASE) for index in range(5)]
    result = verify(candidates, clock=lambda: next(clock))
    assert result.state == "partial" and result.stop_reason == "VERIFY_TIME_LIMIT"
    assert result.tested_count == 2
    assert [item.status for item in result.candidates] == [
        "not_matched",
        "not_matched",
        "not_tested",
        "not_tested",
        "not_tested",
    ]
    assert result.untested_candidate_ids == ["c2", "c3", "c4"]
    assert all(item.per_frame_results == [] for item in result.candidates[2:])
    assert any("3 个候选未测试" in item for item in result.limitations)
    assert result.notice == ALL_MISSED


def test_cancellation_keeps_finished_results_and_marks_the_rest():
    cancelled = Event()
    result = verify(
        [("a", PASSPHRASE), ("b", WRONG_PASSPHRASE), ("c", WRONG_PASSPHRASE)],
        cancelled=cancelled,
        progress=lambda tested: cancelled.set(),
    )
    assert result.state == "cancelled" and result.stop_reason == "CANCELLED"
    assert [item.status for item in result.candidates] == ["matched", "cancelled", "cancelled"]
    assert result.untested_candidate_ids == ["b", "c"]
    assert result.tested_count == 1


def test_damaged_selected_frame_is_not_verifiable_and_keeps_other_results():
    messages = dict(vector.eapol_messages())
    messages["M4"] = messages["M4"][:90]
    result = verify([("right", PASSPHRASE)], frames=plan(("M2", "M4"), messages))
    (candidate,) = result.candidates
    assert candidate.status == "not_verifiable"
    assert [item.result for item in candidate.per_frame_results] == ["matched", "not_verifiable"]

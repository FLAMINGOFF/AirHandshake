from dataclasses import replace
from threading import Event

import pytest
from airhandshake.core import Frame, analyse_frames
from airhandshake.core.association import MAX_ACTIVE_ATTEMPTS

AP = "02:00:00:00:00:01"
STA = "02:00:00:00:00:02"
STREAM = "section:0/interface:0"
COUNTER = 9_007_199_254_740_993
PSK = "00:0f:ac:2"
CCMP = "00:0f:ac:4"
ROLES = {1: 0x008A, 2: 0x010A, 3: 0x13CA, 4: 0x030A}


def message(
    frame_number: int,
    role: int,
    *,
    sta: str = STA,
    stream: str = STREAM,
    replay: int | None = None,
    **overrides,
) -> Frame:
    outbound = role in {1, 3}
    source, dest = (AP, sta) if outbound else (sta, AP)
    frame = Frame(
        frame_number=frame_number,
        stream_key=stream,
        timestamp=f"1700000000.{frame_number:03}",
        bssid=AP,
        ta=source,
        ra=dest,
        to_ds=not outbound,
        from_ds=outbound,
        subtype=0x20,
        sequence=frame_number,
        fragment=0,
        eapol_type=3,
        eapol_version=2,
        eapol_length=95 + {1: 0, 2: 22, 3: 16, 4: 0}[role],
        key_data_length={1: 0, 2: 22, 3: 16, 4: 0}[role],
        descriptor_type=2,
        key_info=ROLES[role],
        replay_counter=str(replay if replay is not None else COUNTER + (5 if role >= 3 else 0)),
        nonce_fingerprint="internal-anonce"
        if outbound
        else "internal-snonce"
        if role == 2
        else None,
        mic_present=role != 1,
        tshark_message=role,
    )
    return replace(frame, **overrides)


def association(*, akm=PSK, cipher=CCMP, ssid=b" lab\xff ") -> Frame:
    return Frame(
        frame_number=1,
        stream_key=STREAM,
        bssid=AP,
        ta=STA,
        ra=AP,
        subtype=0,
        akm=(akm,),
        pairwise=(cipher,),
        ssid=ssid,
    )


def analyze(frames):
    return analyse_frames(frames, capture_id="core-run")


def test_complete_is_capture_observation_and_preserves_uint64_and_ssid_bytes():
    analysis = analyze([association(), *(message(i + 1, i) for i in range(1, 5))])
    (attempt,) = analysis.attempts
    assert attempt.observation_status == "complete"
    assert attempt.connection_outcome == "unknown"
    # A3 replaces the former educational_only value. Structured frames carry no raw EAPOL.
    assert attempt.verification_readiness == "missing_material"
    assert attempt.verification_detail.missing == ["anonce", "snonce", "eapol"]
    assert attempt.peer_context.profile.state == "supported"
    assert attempt.peer_context.profile.evidence_frame_numbers == [1, 2]
    assert attempt.peer_context.ssid_hex == b" lab\xff ".hex()
    assert attempt.peer_context.ssid_display == r" lab\xff "
    assert [item.role for item in attempt.events] == ["M1", "M2", "M3", "M4"]
    assert [item.frame_number for item in attempt.events] == [2, 3, 4, 5]
    assert attempt.events[0].replay_counter == str(COUNTER)
    assert analysis.frames[1].fields["replay_counter"] == str(COUNTER)
    serialized = analysis.model_dump_json()
    assert "internal-anonce" not in serialized
    assert "nonce_fingerprint" not in serialized


def test_broadcast_capability_does_not_establish_sta_selection():
    beacon = replace(
        association(),
        subtype=8,
        ta=AP,
        ra="ff:ff:ff:ff:ff:ff",
        akm=(PSK, "00:0f:ac:8"),
    )
    (attempt,) = analyze([beacon, message(2, 1), message(3, 2)]).attempts
    assert attempt.observation_status == "partial"
    assert attempt.peer_context.ssid_source == "broadcast"
    assert attempt.peer_context.profile.state == "unknown"
    assert {finding.rule_id for finding in attempt.findings} == {
        "HANDSHAKE_PARTIAL",
        "PROFILE_UNCONFIRMED",
    }
    partial = attempt.findings[0]
    assert partial.missing_evidence == ["M3", "M4"]
    assert [reference.frame_number for reference in partial.evidence_frame_refs] == [2, 3]


def test_m2_can_supply_selected_profile_without_a_beacon():
    frames = [
        message(1, 2, akm=(PSK,), pairwise=(CCMP,)),
        message(2, 3),
        message(3, 4),
    ]
    (attempt,) = analyze(frames).attempts
    assert attempt.observation_status == "partial"
    assert attempt.peer_context.profile.state == "supported"
    assert [item.role for item in attempt.events] == ["M2", "M3", "M4"]
    assert attempt.findings[0].missing_evidence == ["M1"]


def test_m2_and_m3_without_other_context_stay_separate():
    first, second = analyze([message(1, 2), message(2, 3), message(3, 4)]).attempts
    assert [item.role for item in first.events] == ["M2"]
    assert [item.role for item in second.events] == ["M3", "M4"]


def test_link_retry_and_step_retry_keep_their_original_frames():
    frames = [
        message(1, 1),
        message(2, 1, retry=True, sequence=1),
        message(3, 1, replay=COUNTER + 1),
        message(4, 2, replay=COUNTER + 1),
        message(5, 3),
        message(6, 4),
    ]
    (attempt,) = analyze(frames).attempts
    assert attempt.observation_status == "complete"
    assert len(attempt.events) == 6
    assert attempt.events[1].retry == "mac_retry"
    assert attempt.events[2].retry == "handshake_retry"
    assert attempt.events[2].related_frame_numbers == [2]
    assert attempt.events[3].related_frame_numbers == [3]
    assert "HANDSHAKE_RETRY" in {item.rule_id for item in attempt.findings}


def test_multiple_m1_candidates_produce_an_explicit_unresolved_m2():
    attempts = analyze(
        [
            message(1, 1),
            message(2, 1, nonce_fingerprint="different-anonce"),
            message(3, 2),
        ]
    ).attempts
    assert len(attempts) == 3
    assert all(item.observation_status == "ambiguous" for item in attempts)
    assert attempts[-1].events[0].related_frame_numbers == [1, 2]


def test_peers_and_streams_preserve_independent_packet_groups():
    second_sta = "02:00:00:00:00:03"
    second_stream = "section:1/interface:0"
    analysis = analyze(
        [
            message(6, 2, stream=second_stream),
            message(1, 1, timestamp="4.0001"),
            message(2, 1, sta=second_sta),
            message(3, 1, stream=second_stream),
            message(4, 2, timestamp="2.0000"),
            message(5, 2, sta=second_sta),
        ]
    )
    assert [[item.frame_number for item in group.events] for group in analysis.attempts] == [
        [1, 4],
        [2, 5],
        [3, 6],
    ]
    assert analysis.attempts[0].events[1].relative_ms == pytest.approx(-2000.1)
    assert [frame.frame_number for frame in analysis.frames] == list(range(1, 7))
    assert any(item.rule_id == "CAPTURE_CLOCK_LIMITED" for item in analysis.findings)


def test_association_request_starts_a_new_boundary_for_same_peer():
    frames = [
        message(1, 1),
        replace(association(), frame_number=2),
        message(3, 2),
        message(4, 3),
        message(5, 4),
    ]
    first, second = analyze(frames).attempts
    assert [item.frame_number for item in first.events] == [1]
    assert [item.frame_number for item in second.events] == [3, 4, 5]


def test_nonmatching_ap_nonce_keeps_m3_separate():
    frames = [message(1, 1), message(2, 2), message(3, 3, nonce_fingerprint="different")]
    first, second = analyze(frames).attempts
    assert [item.role for item in first.events] == ["M1", "M2"]
    assert [item.role for item in second.events] == ["M3"]


def test_candidate_search_limit_does_not_claim_a_unique_match():
    frames = [
        message(number, 1, nonce_fingerprint=f"unique-{number}", replay=number)
        for number in range(1, MAX_ACTIVE_ATTEMPTS + 2)
    ]
    frames.append(message(MAX_ACTIVE_ATTEMPTS + 2, 2, replay=2))
    result = analyze(frames)
    assert len(result.attempts) == MAX_ACTIVE_ATTEMPTS + 2
    unresolved = result.attempts[-1]
    assert unresolved.events[0].related_frame_numbers == [2]
    assert unresolved.observation_status == "ambiguous"
    assert result.limitations


def test_hidden_ssid_can_preserve_nonempty_all_zero_byte_elements():
    result = analyze([association(ssid=b"\0\0"), message(2, 1)])
    (attempt,) = result.attempts
    assert attempt.peer_context.ssid_display is None
    assert attempt.peer_context.ssid_source is None
    assert attempt.peer_context.ssid_hex == "0000"


@pytest.mark.parametrize(
    ("akm", "cipher"),
    [
        ("00:0f:ac:1", CCMP),  # Enterprise
        ("00:0f:ac:8", CCMP),  # SAE
        ("00:0f:ac:4", CCMP),  # FT/PSK
        ("00:0f:ac:6", CCMP),  # PSK-SHA256
        (PSK, "00:0f:ac:2"),  # TKIP
    ],
)
def test_unsupported_profile_is_never_reported_as_a_supported_exchange(akm, cipher):
    (attempt,) = analyze(
        [association(akm=akm, cipher=cipher), message(2, 1), message(3, 2)]
    ).attempts
    assert attempt.peer_context.profile.state == "unsupported"
    assert attempt.observation_status == "unsupported"
    assert attempt.findings[0].rule_id == "PROFILE_UNSUPPORTED"


def test_group_key_and_ethernet_are_evidence_without_pairwise_claims():
    group = message(1, 1, key_info=0x1382)
    ethernet = message(2, 2, bssid=None, ta=None, ra=None, link_type=1)
    result = analyze([group, ethernet])
    (attempt,) = result.attempts
    assert attempt.events[0].role == "group_key"
    assert attempt.observation_status == "unsupported"
    (diagnostic,) = result.findings
    assert diagnostic.rule_id == "WIRELESS_CONTEXT_UNSUPPORTED"
    assert diagnostic.evidence_frame_refs[0].frame_number == 2


@pytest.mark.parametrize("changes", [{"truncated": True}, {"tshark_message": 2}, {"fcs_status": 0}])
def test_compromised_evidence_cannot_complete_an_exchange(changes):
    first = message(1, 1, **changes)
    attempts = analyze([first, message(2, 2)]).attempts
    assert attempts[0].events[0].classification == "ambiguous"
    assert attempts[0].observation_status == "ambiguous"
    assert not any(item.observation_status == "complete" for item in attempts)


def test_protected_data_and_disconnect_observations_can_coexist():
    protected_data = Frame(
        frame_number=3, stream_key=STREAM, bssid=AP, ta=AP, ra=STA, subtype=0x28, protected=True
    )
    disassociation = replace(protected_data, frame_number=4, subtype=0x0A, reason_code=8)
    response = replace(protected_data, frame_number=5, subtype=1, status_code=17)
    result = analyze([message(1, 1), message(2, 2), protected_data, disassociation, response])
    (attempt,) = result.attempts
    assert [item.kind for item in attempt.followup_observations] == [
        "protected_data_seen",
        "disconnect_frame_seen",
    ]
    assert attempt.connection_outcome == "unknown"
    assert {item.rule_id for item in result.findings} == {
        "DISCONNECT_FRAME_OBSERVED",
        "ASSOCIATION_REJECT_OBSERVED",
    }
    assert result.limitations


def test_empty_capture_and_declared_partial_scope_report_distinct_rules():
    result = analyse_frames([], capture_id="partial", limitations=["扫描达到帧数上限。"])
    assert result.limitations == ["扫描达到帧数上限。"]
    assert {item.rule_id for item in result.findings} == {"CAPTURE_NO_EAPOL", "PARSER_DATA_LIMITED"}


def test_cancellation_interrupts_the_domain_pass():
    cancelled = Event()
    cancelled.set()
    with pytest.raises(InterruptedError):
        analyse_frames([message(1, 1)], capture_id="cancel", cancelled=cancelled)


def test_protected_frame_count_retains_limitation_when_no_sample_is_indexed():
    result = analyse_frames(
        [message(1, 1), message(2, 2)],
        capture_id="protected-count",
        protected_frame_count=10,
    )
    assert len(result.frames) == 2
    assert "受保护且无法解析的帧可能包含重协商消息。" in result.limitations
    assert result.attempts[0].followup_observations == []


@pytest.mark.parametrize(
    ("subtype", "outbound", "status_code", "reason_code"),
    [
        (0x00, False, None, None),
        (0x0B, True, None, None),
        (0x0C, True, None, 7),
        (0x01, True, 17, None),
    ],
)
def test_bad_fcs_management_frame_does_not_interrupt_complete_exchange(
    subtype, outbound, status_code, reason_code
):
    suspect = Frame(
        frame_number=4,
        stream_key=STREAM,
        bssid=AP,
        ta=AP if outbound else STA,
        ra=STA if outbound else AP,
        subtype=subtype,
        status_code=status_code,
        reason_code=reason_code,
        ssid=b"wrong network",
        fcs_status=0,
    )
    result = analyze(
        [association(), message(2, 1), message(3, 2), suspect, message(5, 3), message(6, 4)]
    )
    (attempt,) = result.attempts
    assert attempt.observation_status == "complete"
    assert attempt.followup_observations == []
    assert [item.frame_number for item in attempt.events] == [2, 3, 5, 6]
    assert [item.frame_number for item in result.frames] == list(range(1, 7))
    (finding,) = result.findings
    assert finding.rule_id == "PARSER_DATA_LIMITED"
    assert [item.frame_number for item in finding.evidence_frame_refs] == [4]


@pytest.mark.parametrize("failure", [{"fcs_status": 0}, {"truncated": True}, {"malformed": True}])
def test_unreliable_beacon_never_replaces_an_observed_ssid(failure):
    trusted = Frame(
        frame_number=1,
        stream_key=STREAM,
        bssid=AP,
        ta=AP,
        ra="ff:ff:ff:ff:ff:ff",
        subtype=0x08,
        ssid=b"Air Lab",
    )
    suspect = replace(trusted, frame_number=2, ssid=b"wrong network", **failure)
    result = analyze([trusted, suspect, message(3, 1), message(4, 2)])
    assert result.attempts[0].peer_context.ssid_display == "Air Lab"
    assert result.frames[1].fields["ssid_display"] == "wrong network"
    assert result.findings[0].rule_id == "PARSER_DATA_LIMITED"
    assert result.findings[0].evidence_frame_refs[0].frame_number == 2


def test_invalid_key_frame_cannot_supply_profile_fields():
    untrusted = message(1, 2, fcs_status=0, akm=("00:0f:ac:8",), pairwise=(CCMP,))
    result = analyze([untrusted])
    (attempt,) = result.attempts
    assert attempt.events[0].classification == "ambiguous"
    assert attempt.peer_context.profile.state == "unknown"
    assert attempt.peer_context.profile.descriptor_type is None
    assert attempt.peer_context.profile.evidence_frame_numbers == []
    assert result.frames[0].fields["descriptor_type"] == 2


def test_secure_client_reply_uses_unique_ap_counter_when_key_data_length_is_unknown():
    frames = [message(1, 1), message(2, 2, key_info=0x030A, key_data_length=None)]
    (attempt,) = analyze(frames).attempts
    assert [event.role for event in attempt.events] == ["M1", "M2"]
    assert attempt.events[1].classification == "supported"


def test_secure_client_reply_without_key_data_or_ap_counter_is_ambiguous():
    secure = message(1, 2, key_info=0x030A, key_data_length=None, tshark_message=None)
    (attempt,) = analyze([secure]).attempts
    assert attempt.events[0].role == "unknown"
    assert attempt.events[0].classification == "ambiguous"


def test_secure_client_reply_with_conflicting_key_data_and_ap_counter_is_ambiguous():
    frames = [message(1, 1), message(2, 4, replay=COUNTER, key_data_length=0)]
    _, unclear = analyze(frames).attempts
    assert unclear.events[0].classification == "ambiguous"


def ssid_observation(number: int, subtype: int, value: bytes, **changes) -> Frame:
    base = Frame(
        frame_number=number,
        stream_key=STREAM,
        bssid=AP,
        ta=STA if subtype == 0 else AP,
        ra=AP if subtype == 0 else "ff:ff:ff:ff:ff:ff",
        subtype=subtype,
        ssid=value,
    )
    return replace(base, **changes)


@pytest.mark.parametrize(
    ("subtype", "source"), [(8, "broadcast"), (5, "broadcast"), (0, "association_request")]
)
def test_late_ssid_source_backfills_an_earlier_exchange(subtype, source):
    frames = [message(i, i) for i in range(1, 5)]
    frames.append(ssid_observation(5, subtype, b"later lab"))
    (attempt,) = analyze(frames).attempts
    assert attempt.observation_status == "complete"
    assert attempt.peer_context.ssid_display == "later lab"
    assert attempt.peer_context.ssid_source == source
    assert attempt.peer_context.ssid_source_frame_number == 5
    assert attempt.peer_context.ssid_source_after_exchange is True
    assert attempt.peer_context.ssid_ambiguous is False
    finding = next(d for d in attempt.findings if d.rule_id == "SSID_SOURCE_AFTER_EXCHANGE")
    assert [ref.frame_number for ref in finding.evidence_frame_refs] == [5]


def test_conflicting_ssids_stay_unresolved_on_the_same_capture_stream():
    frames = [message(i, i) for i in range(1, 5)]
    frames += [ssid_observation(5, 8, b"first lab"), ssid_observation(6, 5, b"second lab")]
    (attempt,) = analyze(frames).attempts
    assert attempt.observation_status == "complete"
    assert attempt.peer_context.ssid_display is None
    assert attempt.peer_context.ssid_ambiguous is True
    finding = next(d for d in attempt.findings if d.rule_id == "SSID_OBSERVATION_AMBIGUOUS")
    assert [ref.frame_number for ref in finding.evidence_frame_refs] == [5, 6]


def test_late_unreliable_or_other_stream_ssids_do_not_backfill():
    frames = [message(i, i) for i in range(1, 5)]
    frames += [
        ssid_observation(5, 8, b"bad FCS", fcs_status=0),
        ssid_observation(6, 8, b"other stream", stream_key="section:1/interface:0"),
    ]
    (attempt,) = analyze(frames).attempts
    assert attempt.peer_context.ssid_display is None
    assert attempt.peer_context.ssid_ambiguous is False
    assert attempt.peer_context.ssid_source_frame_number is None


def test_derived_mic_display_flag_does_not_override_frame_integrity():
    first = message(1, 1)
    (supported,) = analyze([first, message(2, 2, mic_present=False)]).attempts
    assert supported.events[-1].role == "M2"
    assert supported.events[-1].classification == "supported"
    limited = analyze([first, message(2, 2, mic_present=True, truncated=True)]).attempts
    assert limited[-1].events[-1].classification == "ambiguous"

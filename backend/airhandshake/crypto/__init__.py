"""Key derivation and MIC checks for the wpa2_psk_ccmp_v2 profile only.

Only standard-library primitives are used: PBKDF2-HMAC-SHA1 from hashlib, HMAC-SHA1 from hmac and
constant-time comparison from hmac.compare_digest. Candidates and derived keys stay in local
variables and are never logged, stored or returned.
"""

from __future__ import annotations

import hashlib
import hmac

PROFILE_ID = "wpa2_psk_ccmp_v2"
PMK_ITERATIONS = 4096
PMK_LENGTH = 32
PTK_LENGTH = 48
KCK_LENGTH = 16
MIC_OFFSET = 81
MIC_LENGTH = 16
MAX_CANDIDATES = 100
MIN_PASSPHRASE = 8
MAX_PASSPHRASE = 63
PAIRWISE_LABEL = b"Pairwise key expansion"
_HEX = frozenset("0123456789abcdefABCDEF")


def candidate_problem(passphrase: str) -> str | None:
    """Return a stable reason code when a candidate is outside the supported input type."""
    if len(passphrase) == 64 and set(passphrase) <= _HEX:
        return "CANDIDATE_RAW_PSK_UNSUPPORTED"
    if any(not " " <= character <= "~" for character in passphrase):
        return "CANDIDATE_CHARACTERS"
    if not MIN_PASSPHRASE <= len(passphrase) <= MAX_PASSPHRASE:
        return "CANDIDATE_LENGTH"
    return None


def derive_pmk(passphrase: str, ssid: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode("ascii"), ssid, PMK_ITERATIONS, PMK_LENGTH)


def derive_ptk(
    pmk: bytes, authenticator: bytes, supplicant: bytes, anonce: bytes, snonce: bytes
) -> bytes:
    """IEEE 802.11 PRF-384: HMAC-SHA1(PMK, label || 0x00 || B || counter), counter from 0."""
    data = (
        min(authenticator, supplicant)
        + max(authenticator, supplicant)
        + min(anonce, snonce)
        + max(anonce, snonce)
    )
    output = bytearray()
    counter = 0
    while len(output) < PTK_LENGTH:
        output += hmac.digest(pmk, PAIRWISE_LABEL + b"\x00" + data + bytes([counter]), "sha1")
        counter += 1
    return bytes(output[:PTK_LENGTH])


def compute_mic(kck: bytes, eapol: bytes) -> bytes:
    """HMAC-SHA1-128 over the exact EAPOL frame with only the Key MIC field zeroed."""
    zeroed = eapol[:MIC_OFFSET] + bytes(MIC_LENGTH) + eapol[MIC_OFFSET + MIC_LENGTH :]
    return hmac.digest(kck, zeroed, "sha1")[:MIC_LENGTH]


def mic_matches(kck: bytes, eapol: bytes) -> bool:
    return hmac.compare_digest(compute_mic(kck, eapol), eapol[MIC_OFFSET : MIC_OFFSET + MIC_LENGTH])

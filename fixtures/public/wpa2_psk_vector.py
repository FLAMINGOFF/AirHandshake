"""Generate the public WPA2-PSK/CCMP lab vector with an implementation independent of AirHandshake.

The vector uses a fictitious network, locally administered addresses and an openly published lab
passphrase. Key derivation uses the ``cryptography`` package for PBKDF2, HMAC-SHA1 and AES Key
Wrap, so the application's own verifier never produces the values that later check it.

Run ``uv run python fixtures/public/wpa2_psk_vector.py fixtures/public`` to rebuild the capture and
its metadata. The output is byte-for-byte reproducible.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

GENERATOR_VERSION = "1"
CAPTURE_NAME = "wpa2-psk-ccmp-public-lab.pcapng"
METADATA_NAME = "wpa2-psk-ccmp-public-lab.json"
SSID = b"AirHandshake Public Lab"
PASSPHRASE = "airhandshake-public-lab"
WRONG_PASSPHRASE = "airhandshake-wrong-guess"
AP = bytes.fromhex("02a14e000001")
STA = bytes.fromhex("02a14e000002")
BROADCAST = b"\xff" * 6
ANONCE = hashlib.sha256(b"AirHandshake public lab ANonce").digest()
SNONCE = hashlib.sha256(b"AirHandshake public lab SNonce").digest()
GTK = hashlib.sha256(b"AirHandshake public lab GTK").digest()[:16]
REPLAY = {"M1": 1, "M2": 1, "M3": 2, "M4": 2}
EPOCH_MICROSECONDS = 1_800_000_000 * 1_000_000
LINKTYPE_RADIOTAP = 127
RADIOTAP_WITH_FCS = b"\x00\x00\x09\x00\x02\x00\x00\x00\x10"
LLC_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
MIC_OFFSET = 81
MIC_LENGTH = 16
OUI_SUITE = b"\x00\x0f\xac"
RSN_PSK_CCMP = bytes([48, 20]) + (
    b"\x01\x00"
    + OUI_SUITE
    + b"\x04"
    + b"\x01\x00"
    + OUI_SUITE
    + b"\x04"
    + b"\x01\x00"
    + OUI_SUITE
    + b"\x02"
    + b"\x00\x00"
)


@dataclass(frozen=True)
class Keys:
    pmk: bytes
    kck: bytes
    kek: bytes
    tk: bytes


def _hmac_sha1(key: bytes, data: bytes) -> bytes:
    digest = HMAC(key, hashes.SHA1())
    digest.update(data)
    return digest.finalize()


def derive_keys(passphrase: str, ssid: bytes = SSID) -> Keys:
    """Derive keys with the IEEE 802.11 PRF-384 as written out in the standard."""
    pmk = PBKDF2HMAC(hashes.SHA1(), 32, ssid, 4096).derive(passphrase.encode("ascii"))
    data = min(AP, STA) + max(AP, STA) + min(ANONCE, SNONCE) + max(ANONCE, SNONCE)
    stream = b"".join(
        _hmac_sha1(pmk, b"Pairwise key expansion" + b"\x00" + data + bytes([counter]))
        for counter in range(3)
    )
    ptk = stream[:48]
    return Keys(pmk, ptk[:16], ptk[16:32], ptk[32:48])


def _header(control: bytes, first: bytes, second: bytes, third: bytes, sequence: int) -> bytes:
    return control + b"\x00\x00" + first + second + third + struct.pack("<H", sequence << 4)


def _ies(*elements: tuple[int, bytes]) -> bytes:
    return b"".join(bytes([tag, len(body)]) + body for tag, body in elements)


def _management() -> list[bytes]:
    rates = (1, bytes.fromhex("8284 8b96 0c12 1824".replace(" ", "")))
    beacon = (
        _header(b"\x80\x00", BROADCAST, AP, AP, 1)
        + struct.pack("<QHH", 0, 100, 0x0011)
        + _ies((0, SSID), rates, (3, b"\x06"))
        + RSN_PSK_CCMP
    )
    request = (
        _header(b"\x00\x00", AP, STA, AP, 1)
        + struct.pack("<HH", 0x0011, 10)
        + _ies((0, SSID), rates)
        + RSN_PSK_CCMP
    )
    response = (
        _header(b"\x10\x00", STA, AP, AP, 2) + struct.pack("<HHH", 0x0011, 0, 0xC001) + _ies(rates)
    )
    return [beacon, request, response]


def _m3_key_data(keys: Keys) -> bytes:
    gtk_kde = b"\xdd" + bytes([6 + len(GTK)]) + OUI_SUITE + b"\x01" + b"\x01\x00" + GTK
    plaintext = RSN_PSK_CCMP + gtk_kde
    if len(plaintext) % 8:
        plaintext += b"\xdd" + b"\x00" * (7 - len(plaintext) % 8)
    return aes_key_wrap(keys.kek, plaintext)


def eapol_messages(client_passphrase: str = PASSPHRASE, ap_passphrase: str = PASSPHRASE) -> dict:
    """Return EAPOL-Key messages. Each side computes its MICs from its own passphrase."""
    client, authenticator = derive_keys(client_passphrase), derive_keys(ap_passphrase)
    layouts = {
        "M1": (2, 0x008A, 16, ANONCE, b"", None),
        "M2": (1, 0x010A, 0, SNONCE, RSN_PSK_CCMP, client),
        "M3": (2, 0x13CA, 16, ANONCE, _m3_key_data(authenticator), authenticator),
        "M4": (1, 0x030A, 0, b"\x00" * 32, b"", client),
    }
    messages = {}
    for role, (version, key_info, key_length, nonce, key_data, keys) in layouts.items():
        body = (
            struct.pack(">BHHQ", 2, key_info, key_length, REPLAY[role])
            + nonce
            + b"\x00" * 32  # Key IV, Key RSC and reserved Key ID.
            + b"\x00" * MIC_LENGTH
            + struct.pack(">H", len(key_data))
            + key_data
        )
        frame = struct.pack(">BBH", version, 3, len(body)) + body
        if keys is not None:
            mic = _hmac_sha1(keys.kck, frame)[:MIC_LENGTH]
            frame = frame[:MIC_OFFSET] + mic + frame[MIC_OFFSET + MIC_LENGTH :]
        messages[role] = frame
    return messages


def wireless_frames(
    client_passphrase: str = PASSPHRASE, ap_passphrase: str = PASSPHRASE
) -> list[tuple[str, bytes]]:
    """Return named IEEE 802.11 frames without link headers or FCS."""
    messages = eapol_messages(client_passphrase, ap_passphrase)
    names = ["beacon", "association_request", "association_response"]
    frames = list(zip(names, _management(), strict=True))
    for index, role in enumerate(("M1", "M2", "M3", "M4")):
        if role in {"M1", "M3"}:
            # QoS Data from the AP: FromDS, then a QoS Control field for TID 7.
            header = _header(b"\x88\x02", STA, AP, AP, 10 + index) + b"\x07\x00"
        else:
            # Non-QoS Data from the client: ToDS.
            header = _header(b"\x08\x01", AP, STA, AP, 20 + index)
        frames.append((role, header + LLC_EAPOL + messages[role]))
    return frames


def radiotap_with_fcs(frame: bytes) -> bytes:
    return RADIOTAP_WITH_FCS + frame + struct.pack("<I", zlib.crc32(frame))


def _block(block_type: int, body: bytes) -> bytes:
    length = 12 + len(body)
    return struct.pack("<II", block_type, length) + body + struct.pack("<I", length)


def pcapng(records: list[bytes], link_type: int = LINKTYPE_RADIOTAP) -> bytes:
    section = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    resolution = struct.pack("<HH", 9, 1) + b"\x06\x00\x00\x00" + b"\x00\x00\x00\x00"
    interface = _block(1, struct.pack("<HHI", link_type, 0, 0) + resolution)
    packets = []
    for index, record in enumerate(records):
        high, low = divmod(EPOCH_MICROSECONDS + index * 2_000, 2**32)
        padded = record + b"\x00" * (-len(record) % 4)
        packets.append(
            _block(6, struct.pack("<IIIII", 0, high, low, len(record), len(record)) + padded)
        )
    return section + interface + b"".join(packets)


def metadata() -> dict:
    keys = derive_keys(PASSPHRASE)
    messages = eapol_messages()
    frames = wireless_frames()
    return {
        "fixture": CAPTURE_NAME,
        "source_type": "synthetic public lab vector",
        "generator": "fixtures/public/wpa2_psk_vector.py",
        "generator_version": GENERATOR_VERSION,
        "license": "MIT, as the rest of the repository. No real network or device is involved.",
        "independence": (
            "Generated with the cryptography package (PBKDF2HMAC, HMAC-SHA1, AES Key Wrap) and "
            "an IEEE 802.11 PRF written in this script. It does not import AirHandshake."
        ),
        "profile": "wpa2_psk_ccmp_v2",
        "link_type": LINKTYPE_RADIOTAP,
        "radiotap_fcs": True,
        "parameters": {
            "ssid": SSID.decode("ascii"),
            "ssid_hex": SSID.hex(),
            "passphrase": PASSPHRASE,
            "wrong_passphrase": WRONG_PASSPHRASE,
            "authenticator_address": AP.hex(":"),
            "supplicant_address": STA.hex(":"),
            "anonce": ANONCE.hex(),
            "snonce": SNONCE.hex(),
            "gtk": GTK.hex(),
            "replay_counters": REPLAY,
        },
        "frames": [
            {"frame_number": number, "role": role, "length_80211": len(frame)}
            for number, (role, frame) in enumerate(frames, 1)
        ],
        "known_answers": {
            "pmk": keys.pmk.hex(),
            "kck": keys.kck.hex(),
            "kek": keys.kek.hex(),
            "tk": keys.tk.hex(),
            "mic_offset": MIC_OFFSET,
            "mic_length": MIC_LENGTH,
            "eapol": {role: frame.hex() for role, frame in messages.items()},
            "mic": {
                role: frame[MIC_OFFSET : MIC_OFFSET + MIC_LENGTH].hex()
                for role, frame in messages.items()
                if role != "M1"
            },
            "expected_with_passphrase": {"M2": "matched", "M3": "matched", "M4": "matched"},
            "expected_with_wrong_passphrase": {
                "M2": "not_matched",
                "M3": "not_matched",
                "M4": "not_matched",
            },
        },
        "third_party_check": {
            "tool": "TShark",
            "method": (
                "With 802.11 decryption enabled and a wpa-pwd key for the published "
                "passphrase, TShark checks the M2 MIC, derives the same PMK, KCK, KEK and TK, "
                "and unwraps the GTK from the M3 Key Data. A wrong passphrase yields none of them."
            ),
            "command": [
                "tshark",
                "-n",
                "-r",
                f"fixtures/public/{CAPTURE_NAME}",
                "-o",
                "wlan.enable_decryption:TRUE",
                "-o",
                f'uat:80211_keys:"wpa-pwd","{PASSPHRASE}:{SSID.decode("ascii")}"',
                "-T",
                "fields",
                "-e",
                "frame.number",
                "-e",
                "wlan.analysis.pmk",
                "-e",
                "wlan.analysis.kck",
                "-e",
                "wlan.analysis.kek",
                "-e",
                "wlan.analysis.tk",
                "-e",
                "wlan.rsn.ie.gtk_kde.gtk",
            ],
        },
    }


def write(directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    capture = directory / CAPTURE_NAME
    capture.write_bytes(pcapng([radiotap_with_fcs(frame) for _, frame in wireless_frames()]))
    info = directory / METADATA_NAME
    info.write_text(json.dumps(metadata(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return capture, info


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    for path in write(cli.parse_args().directory):
        print(path)

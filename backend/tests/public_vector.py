"""Load the independently generated public WPA2-PSK/CCMP lab vector from fixtures/public."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

DIRECTORY = Path(__file__).resolve().parents[2] / "fixtures" / "public"
_spec = importlib.util.spec_from_file_location("wpa2_psk_vector", DIRECTORY / "wpa2_psk_vector.py")
assert _spec is not None and _spec.loader is not None
vector = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("wpa2_psk_vector", vector)
_spec.loader.exec_module(vector)

CAPTURE = DIRECTORY / vector.CAPTURE_NAME
METADATA = json.loads((DIRECTORY / vector.METADATA_NAME).read_text(encoding="utf-8"))
PARAMETERS = METADATA["parameters"]
ANSWERS = METADATA["known_answers"]
SSID = bytes.fromhex(PARAMETERS["ssid_hex"])
PASSPHRASE = PARAMETERS["passphrase"]
WRONG_PASSPHRASE = PARAMETERS["wrong_passphrase"]
AP = PARAMETERS["authenticator_address"]
STA = PARAMETERS["supplicant_address"]
ANONCE = bytes.fromhex(PARAMETERS["anonce"])
SNONCE = bytes.fromhex(PARAMETERS["snonce"])

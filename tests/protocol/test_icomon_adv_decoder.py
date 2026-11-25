"""Unit tests for passive Icomon advertisement & protocol frame helpers."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS_BLE_DIR = PROJECT_ROOT / "tools" / "ble"
if str(TOOLS_BLE_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_BLE_DIR))

from icomon_adv_decoder import (  # noqa: E402
    normalize_ffb0_mfg_data,
    parse_bleak_advertisement,
    parse_icomon_advertisement,
    reconstruct_bleak_mfg_bytes,
    tx_checksum_ac,
    verify_scale_new_frame,
)


def test_normalize_ffb0_swaps_16_byte_ac_26_advertisement() -> None:
    # Unswapped header has [14]=0xAC, [15]=0x26
    raw = bytes.fromhex("1122334455667788aabbccddeeffac26")
    norm, swapped = normalize_ffb0_mfg_data(raw, ["0000ffb0-0000-1000-8000-00805f9b34fb"])
    assert swapped is True
    assert norm == bytes.fromhex("ac26aabbccddeeff1122334455667788")


def test_parse_icomon_advertisement_worker_mapping() -> None:
    # 0xAC, 0x20 (connect, major=2, subtype=0 -> ICWeightScaleNewWorker / ver 105)
    info = parse_icomon_advertisement(bytes.fromhex("ac20aabbccddeeff"))
    assert info is not None
    assert info.communication_type == "connect"
    assert info.candidate_worker == "ICWeightScaleNewWorker"
    assert info.candidate_protocol_ver == 105

    # 0xAC, 0x28 (subtype=8 -> V3Worker) + 8-pole & freq flags at bytes 8..12
    flags = (1 << 24) | (1 << 25) | (1 << 31)
    mfg_v3 = bytes([0xAC, 0x28, 1, 2, 3, 4, 5, 6]) + flags.to_bytes(4, "little")
    info_v3 = parse_icomon_advertisement(mfg_v3)
    assert info_v3 is not None
    assert info_v3.candidate_worker == "ICWeightScaleV3Worker"
    assert info_v3.pole_count == 8
    assert info_v3.freq_count == 2
    assert info_v3.protocol_ver_flag == 1


def test_tx_checksum_and_scale_new_frame_verification() -> None:
    # Matches encodeUnitData: AC <devType> FE 06 <unit> 00 CC <sum(payload[2:8])&0xff>
    tx_no_chk = bytes([0xAC, 0x02, 0xFE, 0x06, 0x01, 0x00, 0xCC, 0x00])
    assert tx_checksum_ac(tx_no_chk) == (0xFE + 0x06 + 0x01 + 0x00 + 0xCC + 0x00) & 0xFF

    # Construct a valid unencrypted (cmd < 0x80) 18-byte body notification frame
    body = bytearray([i for i in range(17)])
    chk = (sum(body) & 0x1F) | (2 << 5)
    frame = bytes([0xAC, 0x10]) + bytes(body) + bytes([chk])
    parsed = verify_scale_new_frame(frame)
    assert parsed["status"] == "perfect"
    assert parsed["trailer_hi3"] == 2


def test_real_captured_ssw526_bleak_advertisement() -> None:
    """Validate decoder against the live SSW526 advertisement captured on 2026-11-25."""
    fixture_file = PROJECT_ROOT / "tests" / "fixtures" / "ssw526_adv_real_sanitized.json"
    entry = json.loads(fixture_file.read_text(encoding="utf-8"))

    scan_file = PROJECT_ROOT / "captures" / "advertisements" / "scan_20261125_094940.json"
    if scan_file.exists():
        scan_data = json.loads(scan_file.read_text(encoding="utf-8"))
        records = scan_data if isinstance(scan_data, list) else scan_data["devices"]
        live_entries = [d for d in records if d.get("name") == "SSW526"]
        assert len(live_entries) == 1
        assert live_entries[0]["manufacturer_data_hex"] == entry["manufacturer_data_hex"]
        assert live_entries[0]["service_uuids"] == entry["service_uuids"]

    reconstructed = reconstruct_bleak_mfg_bytes(10156, entry["manufacturer_data_hex"]["10156"])
    assert reconstructed == bytes.fromhex("ac27903aba16f48001")

    info = parse_bleak_advertisement(entry["manufacturer_data_hex"], service_uuids=entry["service_uuids"])
    assert info is not None
    assert info.magic_hex == "0xac"
    assert info.communication_type == "connect"
    assert info.proto_major == 2
    assert info.device_subtype == 7
    assert info.candidate_worker == "ICWeightScale27Worker"
    assert info.candidate_protocol_ver == 106
    assert info.adv_mac == "80:F4:16:BA:3A:90"
    assert info.adv_protocol_ver_byte == 1

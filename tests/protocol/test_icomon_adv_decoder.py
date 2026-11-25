"""Unit tests for passive Icomon advertisement & protocol frame helpers."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS_BLE_DIR = PROJECT_ROOT / "tools" / "ble"
if str(TOOLS_BLE_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_BLE_DIR))

from icomon_adv_decoder import (  # noqa: E402
    normalize_ffb0_mfg_data,
    parse_icomon_advertisement,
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

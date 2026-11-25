"""Unit tests for the SSW526 Scale27 (ver 106) TX/RX BLE codec."""

from __future__ import annotations

import pytest

from src.protocol.ssw526_codec import (
    CMD_ADC_DATA,
    CMD_USER_INFO,
    CMD_WEIGHT_DATA,
    DEVICE_TYPE_SSW526,
    UserSlot,
    decode_adc_body,
    decode_weight_body,
    decrypt_scale27_frame,
    encode_reply_cmd,
    encode_time_and_user_info,
    encode_user_info,
    encode_wakeup,
    raw_adc_to_impedance,
    tx_checksum_scale27,
)


def _wrap_encrypted_scale27_rx(cmd: int, body16: bytes, unit: int = 0) -> bytes:
    """Wrap a 16-byte decrypted Scale27 body into a 26-byte XOR-obfuscated RX notification."""
    assert len(body16) == 16
    assert cmd >= 0x80
    body17 = body16 + bytes([cmd])
    chk5 = sum(body17) & 0x1F
    trailer = ((unit & 0x7) << 5) | chk5
    plain18 = body17 + bytes([trailer])
    enc18 = bytes(b ^ cmd for b in plain18)
    return bytes([0xAC, cmd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) + enc18


def test_scale27_tx_encoding_and_checksum() -> None:
    pkt = encode_time_and_user_info(
        device_type=DEVICE_TYPE_SSW526,
        epoch_seconds=1795580415,
        utc_offset_seconds=19800,
        unit=0,
        user_index=1,
        height_cm=167,
        weight_kg=106.1,
        age=23,
        sex=1,
        target_weight_kg=75.8,
        enable_imp=True,
    )
    assert len(pkt) == 20
    assert pkt[0] == 0xAC
    assert pkt[1] == 0x27
    assert pkt[18] == 0xD0
    assert pkt[19] == tx_checksum_scale27(pkt[:19])

    ack = encode_reply_cmd(DEVICE_TYPE_SSW526, CMD_ADC_DATA)
    assert len(ack) == 20
    assert ack[2] == 0x04
    assert ack[3] == CMD_ADC_DATA
    assert ack[18] == 0xDF
    assert ack[19] == tx_checksum_scale27(ack[:19])

    wake = encode_wakeup(DEVICE_TYPE_SSW526)
    assert len(wake) == 20
    assert wake[2] == 0x03
    assert wake[18] == 0xDF
    assert wake[19] == tx_checksum_scale27(wake[:19])


def test_scale27_encode_user_info_0xd1() -> None:
    frames = encode_user_info(
        device_type=DEVICE_TYPE_SSW526,
        users=[UserSlot(user_index=1, height_cm=167, weight_kg=70.0, age=23, sex=1)],
    )
    assert len(frames) == 1
    f = frames[0]
    assert len(f) == 20
    assert f[0:4] == bytes([0xAC, 0x27, 0x01, 0x00])
    assert f[11:18] == b"\x00" * 7  # Empty second slot
    assert f[18] == CMD_USER_INFO
    assert f[19] == tx_checksum_scale27(f[:19])


def test_scale27_rx_weight_0xd5_live_observed_values() -> None:
    # Real observed stabilized weight from SSW526 (09:50:15): weight_g=106050, kg_div=3, precision_kg=1 -> 106.1 kg
    packed = (
        106050
        | (3 << 18)
        | (3 << 21)
        | (0 << 24)  # 4 electrodes
        | (1 << 31)  # stabilized
    )
    body16 = (
        bytes([0x01])
        + packed.to_bytes(4, "big")
        + bytes([0x01, 0x00, 90, 0x00])  # mode=1, battery=90%
        + bytes(6)
        + bytes([0x02])  # alg_type=2 (ICBFATypeWLA03)
    )
    raw = _wrap_encrypted_scale27_rx(CMD_WEIGHT_DATA, body16, unit=0)
    assert len(raw) == 26
    frame = decrypt_scale27_frame(raw)
    assert frame.status == "perfect"
    assert frame.decoded is not None
    assert frame.decoded["weight_g"] == 106050
    assert frame.decoded["weight_kg"] == pytest.approx(106.1)
    assert frame.decoded["precision_kg"] == 1
    assert frame.decoded["electrode_count"] == 4
    assert frame.decoded["is_stabilized"] is True
    assert frame.decoded["battery"] == 90
    assert frame.decoded["alg_type"] == 2


def test_scale27_rx_adc_0xd6_live_observed_impedance() -> None:
    # Real observed impedance from SSW526 (09:50:15): imp=513.0 ohm, alg_type=2 (ICBFATypeWLA03)
    body16 = bytearray(16)
    body16[0] = 0x01
    body16[1] = 1  # count=1
    body16[2] = 0x00
    body16[3:5] = int(513).to_bytes(2, "big")
    body16[5] = 0  # mode=0
    body16[15] = 2  # alg_type=2 (ICBFATypeWLA03)

    raw = _wrap_encrypted_scale27_rx(CMD_ADC_DATA, bytes(body16), unit=0)
    frame = decrypt_scale27_frame(raw)
    assert frame.status == "perfect"
    assert frame.decoded is not None
    assert frame.decoded["adcs"] == [513.0]
    assert frame.decoded["alg_type"] == 2
    assert raw_adc_to_impedance(513.0, 106.1) == 513.0

    scaled = raw_adc_to_impedance(6000.0, 70.0)
    assert scaled == pytest.approx((((6000.0 - 1000.0) + (70.0 * 10.0 * -0.4)) / 0.6) / 10.0)

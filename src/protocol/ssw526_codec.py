"""Dr Trust Legend 526 (`SSW526`) BLE `ICBleScale27Protocol` (protocol ver 106) codec.

Derived verbatim from ARM64 disassembly of `libICBleProtocol.so`:
  - `ICBleScale27Protocol::init` (`0x11c01c`)
  - `ICBleScale27Protocol::getProtocolData` (`0x12ca94`)
  - `ICBleScale27Protocol::decodeWeightData` (`0x11d030`)
  - `ICBleScale27Protocol::decodeAdcData` (`0x11ea68`)
  - `ICBleScale27Protocol::decodeOtherData` (`0x11ff94`)
  - `ICBleScale27Protocol::encodeTimeAndUserInfo` (`0x128bf0`)
  - `ICBleScale27Protocol::encodeLightSetting` (`0x12c46c`)
  - `ICBleScale27Protocol::splitData` (`0x12c96c`)
  - `ICWeightScale27Worker.java` (lines 220-645, 892-1424)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

# Observed live GATT attributes for SSW526 (0000ffb0 service, SM-A556E explore log)
SERVICE_FFB0_UUID = "0000ffb0-0000-1000-8000-00805f9b34fb"
CHAR_FFB1_WRITE_UUID = "0000ffb1-0000-1000-8000-00805f9b34fb"
CHAR_FFB2_NOTIFY_UUID = "0000ffb2-0000-1000-8000-00805f9b34fb"
SERVICE_DEVINFO_UUID = "0000180a-0000-1000-8000-00805f9b34fb"

CMD_CENTER_DATA = 0xD0
CMD_WEIGHT_DATA = 0xD5
CMD_ADC_DATA = 0xD6
CMD_OTHER_DATA = 0xD7
CMD_HISTORY_DATA = 0xD8
CMD_BURN_URL = 0xDC
CMD_GET_PARAM = 0xDD
CMD_LIGHT_SETTING = 0xDF


@dataclass
class Scale27Frame:
    """Verified/decrypted frame returned by `decrypt_scale27_frame`."""

    status: str  # "perfect" | "verify_error" | "multipart" | "imperfect"
    cmd: int
    body16: bytes
    unit: int
    checksum_byte: int
    raw_hex: str
    decoded: dict[str, Any] | None = None


def tx_checksum_scale27(frame19: bytes) -> int:
    """Compute outgoing 20B frame checksum (`ICBleScale27Protocol::splitData`: sum(buf[2:19]) & 0xFF)."""
    if len(frame19) < 19:
        raise ValueError(f"Expected >= 19 bytes before checksum, got {len(frame19)}")
    return sum(frame19[2:19]) & 0xFF


def encode_time_and_user_info(
    *,
    device_type: int,
    epoch_seconds: int,
    utc_offset_seconds: int,
    unit: int,
    user_index: int,
    height_cm: int,
    weight_kg: float,
    age: int,
    sex: int,
    target_weight_kg: float = 0.0,
    enable_imp: bool = True,
    enable_little_weight: bool = False,
    enable_baby_mode: bool = False,
    people_type: int = 0,
    protocol_ver: int = 1,
) -> bytes:
    """Build the 20-byte `0xD0` time & user config packet written to `0000FFB1`."""
    weight_x100 = int(round(weight_kg * 100.0)) & 0xFFFF
    if (protocol_ver - 1) < 2 and people_type == 1:
        weight_x100 |= 0x8000
    target_x100 = int(round(target_weight_kg * 100.0)) & 0xFFFF

    if enable_little_weight == 0:
        fun_flags = 1 if enable_imp else 0
    else:
        fun_flags = 3 if enable_imp else 2
    if enable_baby_mode:
        fun_flags |= 0x10

    tz_quarter_hours = (utc_offset_seconds // 900) & 0xFF
    buf = struct.pack(
        ">BBIBBBBHBBHBBB",
        0xAC,
        device_type & 0xFF,
        epoch_seconds & 0xFFFFFFFF,
        tz_quarter_hours,
        unit & 0xFF,
        user_index & 0xFF,
        height_cm & 0xFF,
        weight_x100,
        age & 0xFF,
        sex & 0xFF,
        target_x100,
        fun_flags & 0xFF,
        0x00,
        0xD0,
    )
    assert len(buf) == 19
    return buf + bytes([tx_checksum_scale27(buf)])


def encode_reply_cmd(device_type: int, reply_cmd: int) -> bytes:
    """Build the 20-byte `0xDF` (`operate_type=4`) ACK packet sent after `0xD5`/`0xD6`."""
    buf = bytes([0xAC, device_type & 0xFF, 0x04, reply_cmd & 0xFF]) + (b"\x00" * 14) + bytes([CMD_LIGHT_SETTING])
    return buf + bytes([tx_checksum_scale27(buf)])


def encode_wakeup(device_type: int) -> bytes:
    """Build the 20-byte `0xDF` (`operate_type=3`) wake-up command."""
    buf = bytes([0xAC, device_type & 0xFF, 0x03]) + (b"\x00" * 15) + bytes([CMD_LIGHT_SETTING])
    return buf + bytes([tx_checksum_scale27(buf)])


def _kg_precision_from_div(kg_div: int) -> int:
    return 1 if kg_div <= 2 else 2


def raw_adc_to_impedance(raw_adc: float, weight_kg: float) -> float:
    """Apply `ICWeightScale27Worker.java:611` impedance transform when raw ADC >= 1500."""
    if raw_adc >= 1500.0:
        return (((raw_adc - 1000.0) + ((weight_kg * 10.0) * (-0.4))) / 0.6) / 10.0
    return float(raw_adc)


def decode_weight_body(body16: bytes, unit: int) -> dict[str, Any]:
    """Decode normalized 16-byte `0xD5` weight body (mirrors `ICBleScale27Protocol::decodeWeightData`)."""
    if len(body16) < 16:
        raise ValueError(f"Expected 16-byte Scale27 weight body, got {len(body16)}")

    packed = struct.unpack_from(">I", body16, 1)[0]
    mode = body16[5]

    weight_g = packed & 0x3FFFF
    kg_div = (packed >> 18) & 0x7
    lb_div = (packed >> 21) & 0x7
    dianji = (packed >> 24) & 1
    support_hr = (packed >> 25) & 1
    support_ph = (packed >> 26) & 1
    support_zx = (packed >> 27) & 1
    has_temperature = (packed >> 28) & 1
    state = (packed >> 31) & 1

    precision_kg = _kg_precision_from_div(kg_div)
    precision_lb = _kg_precision_from_div(lb_div)

    out: dict[str, Any] = {
        "package_type": CMD_WEIGHT_DATA,
        "state": state,
        "is_stabilized": bool(state),
        "weight_g": weight_g,
        "weight_kg": round(weight_g / 1000.0, precision_kg),
        "precision_kg": precision_kg,
        "precision_lb": precision_lb,
        "kg_scale_division": kg_div,
        "lb_scale_division": lb_div,
        "dianji": dianji,
        "electrode_count": 8 if dianji == 1 else 4,
        "support_hr": bool(support_hr),
        "support_ph": bool(support_ph),
        "support_zx": bool(support_zx),
        "has_temperature": bool(has_temperature),
        "mode": mode,
        "alg_type": body16[15],
        "unit": unit,
    }
    if mode == 1:
        batt_byte = body16[7]
        out["calibration_mode"] = body16[6]
        out["charging"] = (batt_byte >> 7) & 1
        out["battery"] = batt_byte & 0x7F
        out["over_weight"] = body16[8]
    elif mode == 2:
        mask = struct.unpack_from(">I", body16, 6)[0]
        out["support_funs"] = [bit for bit in range(32) if (mask >> bit) & 1]
    return out


def decode_adc_body(body16: bytes, unit: int) -> dict[str, Any]:
    """Decode normalized 16-byte `0xD6` ADC/impedance body (mirrors `ICBleScale27Protocol::decodeAdcData`)."""
    if len(body16) < 16:
        raise ValueError(f"Expected 16-byte Scale27 ADC body, got {len(body16)}")

    count = body16[1]
    adcs = [float(struct.unpack_from(">H", body16, 3 + 2 * i)[0]) for i in range(count)]
    mode_off = 3 + 2 * count
    mode = body16[mode_off] if mode_off < len(body16) else 0

    out: dict[str, Any] = {
        "package_type": CMD_ADC_DATA,
        "adcs": adcs,
        "mode": mode,
        "alg_type": body16[15],
        "unit": unit,
    }
    if mode == 1 and mode_off + 5 <= len(body16):
        packed = struct.unpack_from(">I", body16, mode_off + 1)[0]
        out["weight_g"] = packed & 0x3FFFF
        out["weight_kg"] = round((packed & 0x3FFFF) / 1000.0, _kg_precision_from_div((packed >> 18) & 0x7))
        out["state"] = (packed >> 31) & 1
    return out


def decode_other_body(body16: bytes, unit: int) -> dict[str, Any]:
    """Decode normalized 16-byte `0xD7` heart-rate/other body."""
    if len(body16) < 16:
        raise ValueError(f"Expected 16-byte Scale27 other body, got {len(body16)}")
    data_type = body16[1]
    out: dict[str, Any] = {"package_type": CMD_OTHER_DATA, "data_type": data_type, "alg_type": body16[15], "unit": unit}
    if data_type == 0:
        out["hr"] = body16[2]
    elif data_type == 1:
        out["state"] = body16[2]
    return out


def decrypt_scale27_frame(frame: bytes) -> Scale27Frame:
    """Decrypt & verify a single `ICBleScale27Protocol` incoming GATT notification frame."""
    if len(frame) < 2:
        raise ValueError("Scale27 frame too short")

    cmd = frame[1]
    signed_cmd = cmd - 256 if cmd >= 128 else cmd
    offset = 8 if signed_cmd < 0 else 2
    if len(frame) < offset + 18:
        return Scale27Frame(
            status="imperfect",
            cmd=cmd,
            body16=b"",
            unit=0,
            checksum_byte=0,
            raw_hex=frame.hex(),
            decoded=None,
        )

    body = bytearray(frame[offset : offset + 18])
    if signed_cmd < 0:
        for i in range(18):
            body[i] ^= cmd

    checksum_byte = body[17]
    if checksum_byte == 0xDC:
        return Scale27Frame(
            status="multipart",
            cmd=cmd,
            body16=bytes(body[:16]),
            unit=0,
            checksum_byte=checksum_byte,
            raw_hex=frame.hex(),
            decoded=None,
        )

    calc_5bit = sum(body[:17]) & 0x1F
    expected_5bit = checksum_byte & 0x1F
    status = "perfect" if calc_5bit == expected_5bit else "verify_error"
    unit = (checksum_byte >> 5) & 0x7
    body16 = bytes(body[:16])

    decoded: dict[str, Any] | None = None
    if status == "perfect":
        if cmd == CMD_WEIGHT_DATA:
            decoded = decode_weight_body(body16, unit)
        elif cmd == CMD_ADC_DATA:
            decoded = decode_adc_body(body16, unit)
        elif cmd == CMD_OTHER_DATA:
            decoded = decode_other_body(body16, unit)

    return Scale27Frame(
        status=status,
        cmd=cmd,
        body16=body16,
        unit=unit,
        checksum_byte=checksum_byte,
        raw_hex=frame.hex(),
        decoded=decoded,
    )

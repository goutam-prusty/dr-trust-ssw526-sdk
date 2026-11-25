#!/usr/bin/env python3
"""Passive Icomon / Dr Trust BLE advertisement & GATT frame helpers.

Derived strictly from:
  - `analysis/jadx/sources/cn/icomon/icdevicemanager/manager/ble/ICBleHandler.java`
  - `analysis/jadx/sources/cn/icomon/icdevicemanager/manager/worker/ICWorkerManager.java`
  - `libICBleProtocol.so` disassembly (`ICBleScaleNewProtocol`, `ICBleScaleProtocol`,
    `ICBleScaleGeneralProtocol`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class IcomonAdvertisementInfo:
    raw_hex: str
    normalized_hex: str
    was_ffb0_swapped: bool
    magic_hex: str
    protocol_byte: int
    communication_type: str  # "connect" | "broadcast"
    proto_major: int
    device_subtype: int
    candidate_worker: str
    candidate_protocol_ver: int
    pole_count: int | None = None
    freq_count: int | None = None
    protocol_ver_flag: int | None = None
    adv_mac: str | None = None
    adv_protocol_ver_byte: int | None = None
    is_inferred_drtrust_526_family: bool = True


def reconstruct_bleak_mfg_bytes(company_id: int | str, payload: bytes | bytearray | str) -> bytes:
    """Reconstruct raw AD Type 0xFF payload bytes from Bleak's split `(company_id, data)` dict.

    Bleak strips the first 2 little-endian Company Identifier bytes into the dict key;
    for SSW526 (`company_id = 10156 = 0x27AC`), prepending `0x27AC` LE restores `ac 27 ...`.
    """
    cid = int(company_id)
    if isinstance(payload, str):
        body = bytes.fromhex(payload.replace(" ", ""))
    else:
        body = bytes(payload)
    return cid.to_bytes(2, "little") + body


def parse_bleak_advertisement(
    manufacturer_data: dict[int | str, str | bytes | bytearray],
    service_uuids: list[str] | None = None,
) -> IcomonAdvertisementInfo | None:
    """Parse Bleak `manufacturer_data` / `manufacturer_data_hex` entries into Icomon header metadata."""
    for cid, payload in (manufacturer_data or {}).items():
        raw = reconstruct_bleak_mfg_bytes(cid, payload)
        info = parse_icomon_advertisement(raw, service_uuids=service_uuids)
        if info is not None:
            return info
    return None


def normalize_ffb0_mfg_data(mfg_data: bytes, service_uuids: list[str] | None = None) -> tuple[bytes, bool]:
    """Reverse the 16-byte FFB0 advertisement byte permutation observed in `ICBleHandler.java:888-895`."""
    has_ffb0 = any("ffb0" in u.lower() for u in (service_uuids or []))
    if has_ffb0 and len(mfg_data) == 16 and mfg_data[14] == 0xAC and mfg_data[15] == 0x26:
        reordered = mfg_data[14:16] + mfg_data[8:14] + mfg_data[0:8]
        return reordered, True
    return mfg_data, False


def parse_icomon_advertisement(
    mfg_data: bytes,
    service_uuids: list[str] | None = None,
) -> IcomonAdvertisementInfo | None:
    """Decode Icomon `0xAC` / `0xCA` manufacturer-specific advertisement header (`ICBleHandler.java:1047-1170`)."""
    if not mfg_data or len(mfg_data) < 2:
        return None
    norm, swapped = normalize_ffb0_mfg_data(bytes(mfg_data), service_uuids)
    b0 = norm[0]
    if b0 not in (0xAC, 0xCA):
        return None

    b1 = norm[1]
    is_broadcast = bool((b1 >> 7) & 1)
    proto_major = (b1 & 0x70) >> 4
    device_subtype = b1 & 0x0F
    comm = "broadcast" if is_broadcast else "connect"

    pole_count: int | None = None
    freq_count: int | None = None
    proto_ver_flag: int | None = None
    adv_mac: str | None = None
    adv_protocol_ver_byte: int | None = None

    if len(norm) >= 8:
        adv_mac = ":".join(f"{b:02X}" for b in reversed(norm[2:8]))
    if len(norm) >= 9 and not (proto_major != 0 and device_subtype in (8, 11, 12, 13)):
        adv_protocol_ver_byte = norm[8]

    if proto_major == 0:
        if is_broadcast and b1 in (0, 1):
            worker = "ICWeightScaleBroadcastBM02Woker"
            pver = 100
        elif b1 in (0, 1):
            worker = "ICWeightScaleBroadcastWoker"
            pver = 101
        else:
            worker = "ICWeightScaleWoker"
            pver = 100
    else:
        if comm == "broadcast":
            if device_subtype in (3, 4, 5, 6):
                worker, pver = "ICWeightScaleA4Worker", 104
            else:
                worker, pver = "ICWeightScaleBroadcastWoker", 101
        elif proto_major == 2 and device_subtype == 0:
            worker, pver = "ICWeightScaleNewWorker", 105
        elif device_subtype in (3, 4, 5, 6):
            worker, pver = "ICWeightScaleA4Worker", 104
        elif device_subtype in (7, 9, 10):
            worker, pver = "ICWeightScale27Worker", 106
        elif device_subtype in (8, 11, 12, 13):
            worker = "ICWeightScaleV3Worker"
            pver = 107
            if len(norm) >= 12:
                flags_le = int.from_bytes(norm[8:12], "little")
                pole_count = 8 if ((flags_le >> 24) & 1) else 4
                freq_count = ((flags_le & 0x0E000000) >> 25) + 1
                proto_ver_flag = (flags_le >> 31) & 1
                if device_subtype in (12, 13):
                    pver = 108
        else:
            worker, pver = "ICWeightScaleWoker", 100

    return IcomonAdvertisementInfo(
        raw_hex=bytes(mfg_data).hex(),
        normalized_hex=norm.hex(),
        was_ffb0_swapped=swapped,
        magic_hex=f"0x{b0:02x}",
        protocol_byte=b1,
        communication_type=comm,
        proto_major=proto_major,
        device_subtype=device_subtype,
        candidate_worker=worker,
        candidate_protocol_ver=pver,
        pole_count=pole_count,
        freq_count=freq_count,
        protocol_ver_flag=proto_ver_flag,
        adv_mac=adv_mac,
        adv_protocol_ver_byte=adv_protocol_ver_byte,
    )


def tx_checksum_ac(payload: bytes) -> int:
    """Compute outgoing TX packet checksum observed in `ICBleScaleProtocol::splitData` and
    `ICBleScaleNewProtocol::splitData` (`sum(payload[2:8]) & 0xFF`).
    """
    if len(payload) < 8:
        raise ValueError("Icomon 0xAC TX payload must be at least 8 bytes before checksum")
    return sum(payload[2:8]) & 0xFF


def verify_scale_new_frame(frame: bytes) -> dict[str, Any]:
    """Decode & verify checksum of an incoming `ICBleScaleNewProtocol` notification frame (`0x173ba0`).

    Wait/Imperfect if length insufficient; checks XOR obfuscation (`cmd >= 0x80`) and 5-bit checksum.
    """
    if len(frame) < 8:
        return {"status": "imperfect", "reason": "frame_too_short", "length": len(frame)}

    cmd = frame[1]
    signed_cmd = cmd - 256 if cmd >= 128 else cmd
    short_mode = cmd in (0xA3, 0xA5)
    body_len = 6 if short_mode else 18
    offset = 8 if signed_cmd < 0 else 2
    if len(frame) < offset + body_len:
        return {"status": "imperfect", "reason": "truncated_body", "cmd": hex(cmd), "length": len(frame)}

    body = bytearray(frame[offset : offset + body_len])
    if signed_cmd < 0:
        if short_mode:
            for i in range(6):
                body[i] ^= cmd
        else:
            for i in range(18):
                body[i] ^= cmd

    checksum_idx = body_len - 1
    if body_len == 6:
        calc_sum = sum(body[:5])
    else:
        calc_sum = sum(body[:17])
    expected_5bit = body[checksum_idx] & 0x1F
    ok = (calc_sum & 0x1F) == expected_5bit
    return {
        "status": "perfect" if ok else "verify_error",
        "cmd": hex(cmd),
        "short_mode": short_mode,
        "trailer_hi3": (body[checksum_idx] >> 5) & 0x7,
        "decrypted_payload_hex": bytes(body[:checksum_idx]).hex(),
    }

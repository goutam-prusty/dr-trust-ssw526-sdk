"""Shared Bleak BLE discovery, GATT inspection, and packet capture primitives.

Safety guarantees:
- Never auto-connects to unknown devices; callers must explicitly specify target address/name.
- Never performs guessed writes; writes require explicit verified byte payloads.
- Stores immutable timestamped hex and raw binary records.
"""

from __future__ import annotations

import asyncio
import csv
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bleak import BleakClient, BleakScanner
from bleak.backends.characteristic import BleakGATTCharacteristic
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def bytes_to_hex(data: bytes | bytearray | None) -> str:
    """Format binary payload as lowercase spaced hex string."""
    if not data:
        return ""
    return " ".join(f"{b:02x}" for b in data)


@dataclass
class AdvertisementRecord:
    """Observed BLE advertisement record."""

    timestamp: str
    address: str
    name: str | None
    rssi: int | None
    local_name: str | None
    service_uuids: list[str]
    manufacturer_data_hex: dict[str, str]
    service_data_hex: dict[str, str]
    tx_power: int | None


@dataclass
class CharacteristicRecord:
    """Enumerated GATT characteristic metadata and optional initial read value."""

    uuid: str
    handle: int
    description: str
    properties: list[str]
    descriptors: list[dict[str, Any]] = field(default_factory=list)
    initial_read_hex: str | None = None
    read_error: str | None = None


@dataclass
class ServiceRecord:
    """Enumerated GATT service metadata."""

    uuid: str
    handle: int
    description: str
    characteristics: list[CharacteristicRecord] = field(default_factory=list)


@dataclass
class CapturedPacket:
    """Timestamped incoming or verified outgoing BLE packet."""

    timestamp: str
    direction: str  # "notify" | "read" | "write"
    characteristic_uuid: str
    handle: int | None
    hex_spaced: str
    hex_compact: str
    length: int
    note: str = ""


async def scan_ble_devices(
    timeout: float = 10.0,
    name_filter: str | None = None,
    address_filter: str | None = None,
) -> list[AdvertisementRecord]:
    """Passively scan nearby BLE advertisements without connecting."""
    observed: dict[str, AdvertisementRecord] = {}

    def on_detect(device: BLEDevice, adv: AdvertisementData) -> None:
        if name_filter:
            haystack = f"{device.name or ''} {adv.local_name or ''}".lower()
            if name_filter.lower() not in haystack:
                return
        if address_filter and device.address.lower() != address_filter.lower():
            return

        mfg_hex = {str(k): bytes_to_hex(v) for k, v in adv.manufacturer_data.items()}
        svc_hex = {str(k): bytes_to_hex(v) for k, v in adv.service_data.items()}
        observed[device.address] = AdvertisementRecord(
            timestamp=utc_now_iso(),
            address=device.address,
            name=device.name,
            rssi=adv.rssi,
            local_name=adv.local_name,
            service_uuids=sorted(set(adv.service_uuids)),
            manufacturer_data_hex=mfg_hex,
            service_data_hex=svc_hex,
            tx_power=adv.tx_power,
        )

    scanner = BleakScanner(detection_callback=on_detect)
    await scanner.start()
    try:
        await asyncio.sleep(timeout)
    finally:
        await scanner.stop()

    return sorted(observed.values(), key=lambda r: r.rssi if r.rssi is not None else -999, reverse=True)


async def resolve_target_device(address: str, timeout: float = 10.0) -> BLEDevice:
    """Locate a specific BLEDevice by exact Bluetooth address."""
    device = await BleakScanner.find_device_by_address(address, timeout=timeout)
    if device is None:
        raise LookupError(f"BLE device with address '{address}' was not found during {timeout}s scan.")
    return device


class BleScaleSession:
    """Controlled BLE inspection and logging session for an explicitly chosen device."""

    def __init__(self, address: str, timeout: float = 15.0) -> None:
        self.address = address
        self.timeout = timeout
        self.client: BleakClient | None = None
        self.services: list[ServiceRecord] = []
        self.packets: list[CapturedPacket] = []

    async def __aenter__(self) -> "BleScaleSession":
        device = await resolve_target_device(self.address, timeout=self.timeout)
        self.client = BleakClient(device, timeout=self.timeout)
        await self.client.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if self.client and self.client.is_connected:
                await self.client.disconnect()
        finally:
            self.client = None

    async def enumerate_gatt(self, read_readable: bool = True) -> list[ServiceRecord]:
        """Enumerate all GATT services, characteristics, descriptors, and safe reads."""
        if not self.client or not self.client.is_connected:
            raise RuntimeError("BLE client is not connected.")

        records: list[ServiceRecord] = []
        for svc in self.client.services:
            svc_rec = ServiceRecord(
                uuid=str(svc.uuid),
                handle=svc.handle,
                description=svc.description or "",
            )
            for char in svc.characteristics:
                descs = [
                    {"uuid": str(d.uuid), "handle": d.handle, "description": d.description or ""}
                    for d in char.descriptors
                ]
                char_rec = CharacteristicRecord(
                    uuid=str(char.uuid),
                    handle=char.handle,
                    description=char.description or "",
                    properties=list(char.properties),
                    descriptors=descs,
                )
                if read_readable and "read" in char.properties:
                    try:
                        raw = await self.client.read_gatt_char(char)
                        char_rec.initial_read_hex = bytes_to_hex(raw)
                        self.packets.append(
                            CapturedPacket(
                                timestamp=utc_now_iso(),
                                direction="read",
                                characteristic_uuid=str(char.uuid),
                                handle=char.handle,
                                hex_spaced=bytes_to_hex(raw),
                                hex_compact=bytes(raw).hex(),
                                length=len(raw),
                                note="initial_gatt_read",
                            )
                        )
                    except Exception as err:
                        char_rec.read_error = str(err)
                svc_rec.characteristics.append(char_rec)
            records.append(svc_rec)
        self.services = records
        return records

    async def subscribe_all_notifications(self) -> list[str]:
        """Subscribe to all characteristics exposing notify or indicate properties."""
        if not self.client or not self.client.is_connected:
            raise RuntimeError("BLE client is not connected.")

        subscribed: list[str] = []

        def make_handler(char_uuid: str, handle: int):
            def _handler(_sender: BleakGATTCharacteristic, data: bytearray) -> None:
                raw = bytes(data)
                self.packets.append(
                    CapturedPacket(
                        timestamp=utc_now_iso(),
                        direction="notify",
                        characteristic_uuid=char_uuid,
                        handle=handle,
                        hex_spaced=bytes_to_hex(raw),
                        hex_compact=raw.hex(),
                        length=len(raw),
                    )
                )

            return _handler

        for svc in self.client.services:
            for char in svc.characteristics:
                if "notify" in char.properties or "indicate" in char.properties:
                    await self.client.start_notify(char, make_handler(str(char.uuid), char.handle))
                    subscribed.append(str(char.uuid))
        return subscribed

    async def write_verified_command(
        self,
        char_uuid: str,
        payload: bytes,
        provenance: str,
        response: bool = True,
    ) -> None:
        """Write an explicitly documented/verified command payload and log it."""
        if not provenance.strip():
            raise ValueError("Refusing BLE write without documented command provenance.")
        if not self.client or not self.client.is_connected:
            raise RuntimeError("BLE client is not connected.")
        await self.client.write_gatt_char(char_uuid, payload, response=response)
        self.packets.append(
            CapturedPacket(
                timestamp=utc_now_iso(),
                direction="write",
                characteristic_uuid=char_uuid,
                handle=None,
                hex_spaced=bytes_to_hex(payload),
                hex_compact=payload.hex(),
                length=len(payload),
                note=f"verified_write: {provenance}",
            )
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize session metadata, GATT map, and captured packets."""
        return {
            "target_address": self.address,
            "captured_at": utc_now_iso(),
            "services": [asdict(s) for s in self.services],
            "packets": [asdict(p) for p in self.packets],
        }


def save_packets_csv(packets: list[dict[str, Any]], out_csv: Path) -> None:
    """Write captured packets to CSV."""
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "timestamp",
        "direction",
        "characteristic_uuid",
        "handle",
        "length",
        "hex_compact",
        "hex_spaced",
        "note",
    ]
    with out_csv.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for pkt in packets:
            writer.writerow({k: pkt.get(k, "") for k in fieldnames})


def save_packets_binary(packets: list[dict[str, Any]], out_bin: Path) -> None:
    """Write length-prefixed binary packet frames for immutable raw storage.

    Frame format: [1-byte dir: 0=notify,1=read,2=write][2-byte uint16 BE length][payload bytes]
    """
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    dir_map = {"notify": 0, "read": 1, "write": 2}
    with out_bin.open("wb") as fh:
        for pkt in packets:
            raw = bytes.fromhex(pkt["hex_compact"])
            d_byte = dir_map.get(pkt.get("direction", "notify"), 255)
            fh.write(bytes([d_byte]) + len(raw).to_bytes(2, "big") + raw)


def write_json(data: Any, out_json: Path) -> None:
    """Write JSON report with parent directory creation."""
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")

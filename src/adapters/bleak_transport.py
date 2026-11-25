"""Windows/Cross-platform Bleak BLE transport adapter implementing `ScaleTransport`."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any, Callable

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS_BLE_DIR = PROJECT_ROOT / "tools" / "ble"
if str(TOOLS_BLE_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_BLE_DIR))

from ble_device import (  # noqa: E402
    BleScaleSession,
    CapturedPacket,
    bytes_to_hex,
    scan_ble_devices,
    utc_now_iso,
)
from icomon_adv_decoder import parse_bleak_advertisement  # noqa: E402

from src.core.exceptions import BleConnectionError, GattServiceError, ScaleNotFoundError
from src.protocol.ssw526_codec import (
    CHAR_FFB1_WRITE_UUID,
    CHAR_FFB2_NOTIFY_UUID,
    SERVICE_FFB0_UUID,
)

LOGGER = logging.getLogger("ssw526.transport.bleak")


class BleakScaleTransport:
    """Bleak-based `ScaleTransport` implementation for Dr Trust Legend 526 (SSW526)."""

    def __init__(self) -> None:
        self._session: BleScaleSession | None = None
        self._notify_char: Any = None
        self._write_char: Any = None
        self._notify_active: bool = False
        self.write_with_response: bool = True
        self.services: list[Any] = []

    async def discover(self, timeout: float = 8.0, preferred_address: str | None = None) -> str:
        """Scan passively for SSW526 and verify its `0xAC 0x27` Scale27 advertisement."""
        if preferred_address:
            recs = await scan_ble_devices(timeout=min(timeout, 5.0), address_filter=preferred_address)
            if recs:
                return recs[0].address
        recs = await scan_ble_devices(timeout=timeout, name_filter="SSW526")
        for rec in recs:
            info = parse_bleak_advertisement(rec.manufacturer_data_hex, rec.service_uuids)
            if info is not None and info.candidate_worker == "ICWeightScale27Worker":
                return rec.address
        if recs:
            return recs[0].address
        if preferred_address:
            raise ScaleNotFoundError(f"SSW526 ({preferred_address}) not observed during {timeout}s BLE scan.")
        raise ScaleNotFoundError(f"SSW526 not observed during {timeout}s BLE scan. Step on the scale to wake it.")

    async def connect(self, address: str, timeout: float = 15.0) -> None:
        """Connect to `address`, enumerate GATT, and resolve FFB0/FFB1/FFB2 characteristics."""
        try:
            session = BleScaleSession(address, timeout=timeout)
            await session.__aenter__()
        except Exception as exc:
            raise BleConnectionError(f"Failed to connect to {address}: {type(exc).__name__}: {exc}") from exc

        self._session = session
        assert session.client is not None
        try:
            self.services = await session.enumerate_gatt(read_readable=True)
            ffb0 = next((s for s in session.client.services if str(s.uuid).lower() == SERVICE_FFB0_UUID), None)
            if ffb0 is None:
                raise GattServiceError(f"Required service {SERVICE_FFB0_UUID} not found on {address}.")
            self._write_char = next(
                (c for c in ffb0.characteristics if str(c.uuid).lower() == CHAR_FFB1_WRITE_UUID), None
            )
            self._notify_char = next(
                (c for c in ffb0.characteristics if str(c.uuid).lower() == CHAR_FFB2_NOTIFY_UUID), None
            )
            if self._write_char is None or self._notify_char is None:
                raise GattServiceError(f"Missing FFB1/FFB2 characteristics inside {SERVICE_FFB0_UUID}.")
            write_props = set(getattr(self._write_char, "properties", []) or [])
            self.write_with_response = not ("write" not in write_props and "write-without-response" in write_props)
        except Exception:
            await self.disconnect()
            raise

    async def subscribe_notifications(self, callback: Callable[[bytes, str, int], None]) -> None:
        """Subscribe exclusively to the discovered `0000FFB2` notify characteristic."""
        if not self._session or not self._session.client or not self._session.client.is_connected:
            raise BleConnectionError("BLE client is not connected.")
        if self._notify_char is None:
            raise GattServiceError("FFB2 notify characteristic is not resolved.")

        char_uuid = str(self._notify_char.uuid)
        handle = int(getattr(self._notify_char, "handle", 0))

        def _cb(_sender: Any, data: bytearray) -> None:
            raw = bytes(data)
            ts = utc_now_iso()
            assert self._session is not None
            self._session.packets.append(
                CapturedPacket(
                    timestamp=ts,
                    direction="notify",
                    characteristic_uuid=char_uuid,
                    handle=handle,
                    hex_spaced=bytes_to_hex(raw),
                    hex_compact=raw.hex(),
                    length=len(raw),
                )
            )
            callback(raw, ts, handle)

        await self._session.client.start_notify(self._notify_char, _cb)
        self._notify_active = True

    async def write_command(self, payload: bytes, provenance: str, response: bool = True) -> None:
        """Write a documented command payload to `0000FFB1`."""
        if not self._session:
            raise BleConnectionError("BLE client is not connected.")
        await self._session.write_verified_command(
            CHAR_FFB1_WRITE_UUID,
            payload,
            provenance=provenance,
            response=response if response is not None else self.write_with_response,
        )

    async def disconnect(self) -> None:
        """Stop FFB2 notifications if active and disconnect cleanly."""
        if self._session is not None:
            try:
                if (
                    self._notify_active
                    and self._notify_char is not None
                    and self._session.client is not None
                    and self._session.client.is_connected
                ):
                    try:
                        await self._session.client.stop_notify(self._notify_char)
                    except Exception as err:
                        LOGGER.warning("stop_notify cleanup warning: %s: %s", type(err).__name__, err)
                await self._session.__aexit__(None, None, None)
            finally:
                self._notify_active = False
                self._notify_char = None
                self._write_char = None
                self._session = None

    @property
    def packets(self) -> list[CapturedPacket]:
        return list(self._session.packets) if self._session else []

    def to_dict(self) -> dict[str, Any]:
        return self._session.to_dict() if self._session else {"target_address": "", "services": [], "packets": []}

"""Independent Bleak GATT controller & measurement workflow for Dr Trust Legend 526 (`SSW526`)."""

from __future__ import annotations

import asyncio
import logging
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS_BLE_DIR = PROJECT_ROOT / "tools" / "ble"
TOOLS_DECODING_DIR = PROJECT_ROOT / "tools" / "decoding"
for _p in (TOOLS_BLE_DIR, TOOLS_DECODING_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from bleak import BleakClient  # noqa: E402
from ble_device import (  # noqa: E402
    BleScaleSession,
    CapturedPacket,
    bytes_to_hex,
    save_packets_binary,
    save_packets_csv,
    scan_ble_devices,
    utc_now_iso,
    write_json,
)
from icomon_adv_decoder import parse_bleak_advertisement  # noqa: E402
from src.adapters.native_bfa_adapter import UnicornNativeBfaAdapter  # noqa: E402
from src.core.models.raw_measurement import RawMeasurement, RawScaleMeasurement  # noqa: E402
from src.core.models.user_profile import UserProfile  # noqa: E402
from src.measurements.session import (  # noqa: E402
    Scale27MeasurementSession,
    build_scale27_init_commands,
)
from src.protocol.ssw526_codec import (  # noqa: E402
    CHAR_FFB1_WRITE_UUID,
    CHAR_FFB2_NOTIFY_UUID,
    CMD_ADC_DATA,
    DEVICE_TYPE_SSW526,
    PROVENANCE_REPLY_CMD,
    SERVICE_FFB0_UUID,
    Scale27Frame,
    encode_reply_cmd,
)
from src.reports.builder import (  # noqa: E402
    build_body_composition_report,
    build_legacy_report_dict,
)

DEFAULT_SSW526_ADDRESS = "00:00:00:00:00:00"
LOGGER = logging.getLogger("ssw526.ble")


def compute_body_composition_report(
    measurement: RawScaleMeasurement,
    user: UserProfile,
    protocol_alg_type: int | None = None,
    alg_type: int | None = None,
    engine: Any = None,
) -> dict[str, Any]:
    """Run the original ARM64 `libICBodyFatAlgorithms.so` harness and assemble legacy report dict."""
    adapted_engine = UnicornNativeBfaAdapter(engine=engine) if engine is not None else None
    report = build_body_composition_report(
        measurement=measurement,
        user=user,
        protocol_alg_type=protocol_alg_type,
        alg_type=alg_type,
        engine=adapted_engine,
    )
    return build_legacy_report_dict(report)


async def discover_ssw526_address(timeout: float = 8.0, preferred_address: str | None = None) -> str:
    """Scan passively for `SSW526` and verify its `0xAC 0x27` Scale27 advertisement."""
    if preferred_address and preferred_address != DEFAULT_SSW526_ADDRESS:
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
        raise LookupError(f"SSW526 ({preferred_address}) not observed during {timeout}s BLE scan.")
    raise LookupError(f"SSW526 not observed during {timeout}s BLE scan. Step on the scale to wake it.")


@dataclass(frozen=True)
class ResolvedFfb0Gatt:
    """Resolved live GATT objects for the Icomon `0000FFB0` service."""

    service: Any
    write_char: Any
    notify_char: Any


def resolve_ffb0_characteristics(services: Any) -> ResolvedFfb0Gatt:
    """Discover `0000FFB0`, `0000FFB1` (write), and `0000FFB2` (notify) from live GATT services."""
    ffb0_service = None
    discovered_service_uuids: list[str] = []
    for svc in services:
        svc_uuid = str(svc.uuid).lower()
        discovered_service_uuids.append(svc_uuid)
        if svc_uuid == SERVICE_FFB0_UUID:
            ffb0_service = svc
            break

    if ffb0_service is None:
        raise RuntimeError(
            f"Required GATT service {SERVICE_FFB0_UUID} not found. Discovered services: {discovered_service_uuids}"
        )

    write_char = None
    notify_char = None
    ffb0_char_summary: list[str] = []
    for ch in ffb0_service.characteristics:
        ch_uuid = str(ch.uuid).lower()
        props = list(getattr(ch, "properties", []) or [])
        ffb0_char_summary.append(f"{ch_uuid} (handle=0x{getattr(ch, 'handle', 0):04X}, props={props})")
        if ch_uuid == CHAR_FFB1_WRITE_UUID:
            write_char = ch
        elif ch_uuid == CHAR_FFB2_NOTIFY_UUID:
            notify_char = ch

    if write_char is None:
        raise RuntimeError(
            f"Required write characteristic {CHAR_FFB1_WRITE_UUID} not found in {SERVICE_FFB0_UUID}. "
            f"Characteristics: {ffb0_char_summary}"
        )
    if notify_char is None:
        raise RuntimeError(
            f"Required notify characteristic {CHAR_FFB2_NOTIFY_UUID} not found in {SERVICE_FFB0_UUID}. "
            f"Characteristics: {ffb0_char_summary}"
        )

    write_props = set(getattr(write_char, "properties", []) or [])
    if not ({"write", "write-without-response"} & write_props):
        raise RuntimeError(
            f"Characteristic {CHAR_FFB1_WRITE_UUID} (handle=0x{getattr(write_char, 'handle', 0):04X}) "
            f"lacks write properties: {sorted(write_props)}"
        )

    notify_props = set(getattr(notify_char, "properties", []) or [])
    if not ({"notify", "indicate"} & notify_props):
        raise RuntimeError(
            f"Characteristic {CHAR_FFB2_NOTIFY_UUID} (handle=0x{getattr(notify_char, 'handle', 0):04X}) "
            f"lacks notify/indicate properties: {sorted(notify_props)}"
        )

    return ResolvedFfb0Gatt(service=ffb0_service, write_char=write_char, notify_char=notify_char)


class SSW526DeviceController:
    """High-level Bleak GATT session controller for SSW526 (`ICWeightScale27Worker` equivalent)."""

    def __init__(
        self,
        address: str = DEFAULT_SSW526_ADDRESS,
        user_profile: UserProfile | None = None,
        timeout: float = 15.0,
        send_init: bool = True,
        on_packet: Callable[[Scale27Frame, CapturedPacket], None] | None = None,
        max_connect_attempts: int = 3,
        retry_delay: float = 1.0,
    ) -> None:
        self.address = address
        self.user_profile = user_profile or UserProfile(height_cm=167, weight_kg=70.0, age=23, bfa_type_code=2)
        self.timeout = timeout
        self.send_init = send_init
        self.on_packet = on_packet
        self.max_connect_attempts = max(1, int(max_connect_attempts))
        self.retry_delay = max(0.0, float(retry_delay))
        self.session = Scale27MeasurementSession(user_profile=self.user_profile)
        self.services: list[Any] = []
        self.packets: list[CapturedPacket] = []
        self.subscribed_chars: list[str] = []
        self.write_with_response: bool = True

    def build_init_commands(self, epoch_seconds: int | None = None, utc_offset_seconds: int | None = None) -> list[tuple[bytes, str]]:
        """Build the exact `ICWeightScale27Worker.onUpdateNotificationState` write commands."""
        return build_scale27_init_commands(
            self.user_profile,
            epoch_seconds=epoch_seconds,
            utc_offset_seconds=utc_offset_seconds,
        )

    def _log_discovered_gatt(self, services: list[Any], resolved: ResolvedFfb0Gatt | None = None) -> None:
        """Log discovered GATT services/characteristics without personal profile data."""
        LOGGER.info("Discovered %d GATT service(s) on %s:", len(services), self.address)
        for svc in services:
            LOGGER.info("  Service %s (handle=0x%04X)", svc.uuid, svc.handle)
            for ch in svc.characteristics:
                LOGGER.info(
                    "    Char %s (handle=0x%04X, props=%s)",
                    ch.uuid,
                    ch.handle,
                    ch.properties,
                )
        if resolved is not None:
            LOGGER.info(
                "Resolved FFB0 service=%s (handle=0x%04X), FFB1 write=%s (handle=0x%04X, props=%s), "
                "FFB2 notify=%s (handle=0x%04X, props=%s)",
                resolved.service.uuid,
                getattr(resolved.service, "handle", 0),
                resolved.write_char.uuid,
                getattr(resolved.write_char, "handle", 0),
                list(getattr(resolved.write_char, "properties", []) or []),
                resolved.notify_char.uuid,
                getattr(resolved.notify_char, "handle", 0),
                list(getattr(resolved.notify_char, "properties", []) or []),
            )

    async def _run_measurement_once(
        self,
        duration: float,
        stop_on_complete: bool,
        attempt: int,
    ) -> dict[str, Any]:
        """Single connect -> discover -> subscribe FFB2 -> optional init/capture attempt."""
        self.subscribed_chars = []
        LOGGER.info(
            "BLE connect attempt %d/%d to %s (timeout=%.1fs)",
            attempt,
            self.max_connect_attempts,
            self.address,
            self.timeout,
        )
        async with BleScaleSession(self.address, timeout=self.timeout) as ble:
            assert ble.client is not None
            LOGGER.info("Connected to %s (is_connected=%s)", self.address, ble.client.is_connected)

            self.services = await ble.enumerate_gatt(read_readable=True)
            resolved = resolve_ffb0_characteristics(ble.client.services)
            self._log_discovered_gatt(self.services, resolved=resolved)

            ffb1_props = list(getattr(resolved.write_char, "properties", []) or [])
            if "write" not in ffb1_props and "write-without-response" in ffb1_props:
                self.write_with_response = False
            else:
                self.write_with_response = True

            ack_sent = False
            notify_active = False

            def _notify_handler(char_uuid: str, handle: int):
                def _cb(_sender: Any, data: bytearray) -> None:
                    raw = bytes(data)
                    ts = utc_now_iso()
                    pkt = CapturedPacket(
                        timestamp=ts,
                        direction="notify",
                        characteristic_uuid=char_uuid,
                        handle=handle,
                        hex_spaced=bytes_to_hex(raw),
                        hex_compact=raw.hex(),
                        length=len(raw),
                    )
                    ble.packets.append(pkt)
                    if char_uuid.lower() == CHAR_FFB2_NOTIFY_UUID:
                        frame = self.session.ingest_notification(raw, timestamp=ts)
                        if self.on_packet:
                            self.on_packet(frame, pkt)

                return _cb

            ffb2_uuid = str(resolved.notify_char.uuid)
            ffb2_handle = getattr(resolved.notify_char, "handle", 0)
            LOGGER.info(
                "Subscribing to FFB2 notify characteristic %s (handle=0x%04X, is_connected=%s)",
                ffb2_uuid,
                ffb2_handle,
                ble.client.is_connected,
            )
            try:
                await ble.client.start_notify(
                    resolved.notify_char,
                    _notify_handler(ffb2_uuid, ffb2_handle),
                )
                notify_active = True
                self.subscribed_chars.append(ffb2_uuid)
                LOGGER.info("Subscribed to %s (handle=0x%04X)", ffb2_uuid, ffb2_handle)

                if self.send_init:
                    # Mirror ICWeightScale27Worker.onUpdateNotificationState (50ms pacing + 1s retry until rx)
                    await asyncio.sleep(0.05)
                    init_cmds = self.build_init_commands()
                    ffb1_uuid = str(resolved.write_char.uuid)
                    for payload, prov in init_cmds:
                        await ble.write_verified_command(
                            ffb1_uuid, payload, provenance=prov, response=self.write_with_response
                        )
                        await asyncio.sleep(0.05)

                    elapsed_retry = 0.0
                    retries = 0
                    cfg_payload, cfg_prov = init_cmds[-1]
                    while elapsed_retry < duration:
                        if stop_on_complete and self.session.is_complete:
                            break
                        if self.session.needs_adc_ack and not ack_sent:
                            ack = encode_reply_cmd(DEVICE_TYPE_SSW526, CMD_ADC_DATA)
                            await ble.write_verified_command(
                                ffb1_uuid, ack, provenance=PROVENANCE_REPLY_CMD, response=self.write_with_response
                            )
                            ack_sent = True
                        if not self.session.first_packet_received and retries < 8:
                            await asyncio.sleep(1.0)
                            elapsed_retry += 1.0
                            if not self.session.first_packet_received:
                                await ble.write_verified_command(
                                    ffb1_uuid,
                                    cfg_payload,
                                    provenance=f"{cfg_prov} [retry {retries + 1}]",
                                    response=self.write_with_response,
                                )
                                retries += 1
                        else:
                            await asyncio.sleep(0.2)
                            elapsed_retry += 0.2
                else:
                    waited = 0.0
                    while waited < duration:
                        if stop_on_complete and self.session.is_complete:
                            break
                        await asyncio.sleep(0.2)
                        waited += 0.2

                data = ble.to_dict()
                self.packets = list(ble.packets)
                data["decoded_frames"] = list(self.session.decoded_frames)
                return data
            finally:
                if notify_active and ble.client and ble.client.is_connected:
                    try:
                        await ble.client.stop_notify(resolved.notify_char)
                        LOGGER.info("Stopped notify on %s (handle=0x%04X)", ffb2_uuid, ffb2_handle)
                    except Exception as stop_err:
                        LOGGER.warning(
                            "Cleanup stop_notify warning on %s (%s: %s)",
                            ffb2_uuid,
                            type(stop_err).__name__,
                            stop_err,
                        )

    async def run_measurement(self, duration: float = 25.0, stop_on_complete: bool = True) -> dict[str, Any]:
        """Connect, enumerate GATT, subscribe `FFB2`, optionally init `FFB1`, and capture packets."""
        last_exc: Exception | None = None
        for attempt in range(1, self.max_connect_attempts + 1):
            try:
                return await self._run_measurement_once(
                    duration=duration,
                    stop_on_complete=stop_on_complete,
                    attempt=attempt,
                )
            except Exception as exc:
                last_exc = exc
                LOGGER.warning(
                    "SSW526 BLE session attempt %d/%d failed for %s (%s: %s)",
                    attempt,
                    self.max_connect_attempts,
                    self.address,
                    type(exc).__name__,
                    exc,
                )
                if attempt < self.max_connect_attempts:
                    if self.retry_delay > 0:
                        await asyncio.sleep(self.retry_delay)
                else:
                    LOGGER.error(
                        "All %d SSW526 BLE session attempt(s) failed for %s; last error: %s: %s",
                        self.max_connect_attempts,
                        self.address,
                        type(exc).__name__,
                        exc,
                    )
                    raise
        assert last_exc is not None
        raise last_exc


def save_session_capture(session_data: dict[str, Any], stem: Path) -> dict[str, Path]:
    """Persist unmodified session JSON, CSV, and immutable raw binary `.bin` files."""
    json_path = Path(f"{stem}.json")
    csv_path = Path(f"{stem}.csv")
    bin_path = Path(f"{stem}.bin")
    write_json(session_data, json_path)
    save_packets_csv(session_data["packets"], csv_path)
    save_packets_binary(session_data["packets"], bin_path)
    return {"json": json_path, "csv": csv_path, "bin": bin_path}

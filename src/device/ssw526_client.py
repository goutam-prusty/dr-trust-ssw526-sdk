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
from native_bfa_harness import BodyFatInput, IcomonNativeBfaEngine  # noqa: E402

from src.algorithms.body_composition import (  # noqa: E402
    DEFAULT_FALLBACK_IMPEDANCE_OHM,
    PROTOCOL_ALG_TO_IC_BFA,
    calculate_obesity_level_app,
    protocol_alg_type_to_native_bfa,
)
from src.models.raw_measurement import RawScaleMeasurement  # noqa: E402
from src.models.user_profile import UserProfile  # noqa: E402
from src.protocol.ssw526_codec import (  # noqa: E402
    CHAR_FFB1_WRITE_UUID,
    CHAR_FFB2_NOTIFY_UUID,
    CMD_ADC_DATA,
    CMD_WEIGHT_DATA,
    DEVICE_TYPE_SSW526,
    PROVENANCE_REPLY_CMD,
    PROVENANCE_TIME_AND_USER_INFO,
    PROVENANCE_USER_INFO,
    SERVICE_FFB0_UUID,
    Scale27Frame,
    UserSlot,
    decrypt_scale27_frame,
    encode_reply_cmd,
    encode_time_and_user_info,
    encode_user_info,
    format_decoded_frame_summary,
    raw_adc_to_impedance,
)

DEFAULT_SSW526_ADDRESS = "80:F4:16:BA:3A:90"
LOGGER = logging.getLogger("ssw526.ble")


@dataclass
class Scale27MeasurementSession:
    """Stateful packet decoder & measurement state machine mirroring `ICWeightScale27Worker.java`."""

    user_profile: UserProfile | None = None
    decoded_frames: list[dict[str, Any]] = field(default_factory=list)
    first_packet_received: bool = False
    is_stabilized: bool = False
    has_impedance: bool = False
    is_complete: bool = False
    raw_weight_g: int = 0
    weight_kg: float = 0.0
    precision_kg: int = 1
    kg_scale_division: int = 3
    lb_scale_division: int = 3
    electrode_count: int = 4
    unit: int = 0
    battery: int | None = None
    support_zx: bool = True
    support_hr: bool = False
    hr_bpm: int | None = None
    adcs_raw: list[float] = field(default_factory=list)
    impedance_ohm: float = 0.0
    alg_type: int | None = None
    needs_adc_ack: bool = False
    last_updated_at: str = ""

    def ingest_notification(self, raw_bytes: bytes, timestamp: str | None = None) -> Scale27Frame:
        """Decode an incoming raw `0000FFB2` notification payload and update session state."""
        ts = timestamp or utc_now_iso()
        frame = decrypt_scale27_frame(raw_bytes)
        entry: dict[str, Any] = {
            "timestamp": ts,
            "raw_hex": frame.raw_hex,
            "status": frame.status,
            "cmd": f"0x{frame.cmd:02X}",
            "unit": frame.unit,
            "decoded": frame.decoded,
            "summary": format_decoded_frame_summary(frame),
        }
        self.decoded_frames.append(entry)
        if frame.status == "perfect":
            self.first_packet_received = True
            self.last_updated_at = ts

        if frame.status == "perfect" and frame.decoded is not None:
            d = frame.decoded
            ptype = d.get("package_type")
            if ptype == CMD_WEIGHT_DATA:
                self.raw_weight_g = d["weight_g"]
                self.weight_kg = d["weight_kg"]
                self.precision_kg = d["precision_kg"]
                self.kg_scale_division = d["kg_scale_division"]
                self.lb_scale_division = d["lb_scale_division"]
                self.electrode_count = d["electrode_count"]
                self.unit = d["unit"]
                self.support_zx = d.get("support_zx", True)
                self.support_hr = d.get("support_hr", False)
                if "battery" in d:
                    self.battery = d["battery"]
                if d.get("alg_type") is not None:
                    self.alg_type = d.get("alg_type")
                if d.get("is_stabilized"):
                    self.is_stabilized = True
            elif ptype == CMD_ADC_DATA:
                adcs = list(d.get("adcs") or [])
                self.adcs_raw = adcs
                if d.get("weight_g"):
                    self.raw_weight_g = d["weight_g"]
                    self.weight_kg = d["weight_kg"]
                    self.is_stabilized = True
                if d.get("alg_type") is not None and d.get("alg_type") != 0:
                    self.alg_type = d.get("alg_type")
                elif self.alg_type is None:
                    self.alg_type = d.get("alg_type")
                if len(adcs) == 5:
                    raw_imp = adcs[4]
                elif adcs:
                    raw_imp = adcs[0]
                else:
                    raw_imp = 0.0
                if raw_imp > 0.0:
                    self.impedance_ohm = raw_adc_to_impedance(raw_imp, self.weight_kg)
                    self.has_impedance = True
                self.needs_adc_ack = True
                self.is_complete = True
            elif ptype == 0xD7 and "hr" in d:
                self.hr_bpm = d["hr"]
        return frame

    def to_raw_measurement(self) -> RawScaleMeasurement:
        """Convert stabilized/decoded session values into a `RawScaleMeasurement`."""
        return RawScaleMeasurement(
            weight_kg=self.weight_kg,
            impedance_ohm=self.impedance_ohm,
            weight_g=self.raw_weight_g,
            heart_rate_bpm=self.hr_bpm,
            electrode_count=self.electrode_count,
            is_stabilized=self.is_stabilized,
            state=1 if self.is_stabilized else 0,
            precision_kg=self.precision_kg,
            kg_scale_division=self.kg_scale_division,
            lb_scale_division=self.lb_scale_division,
            raw_frame_hex=self.decoded_frames[-1]["raw_hex"] if self.decoded_frames else "",
        )


def _resolve_native_alg_metadata(
    protocol_alg_type: int | None,
    fallback_native_alg: int,
) -> tuple[str, int, str]:
    """Map optional raw protocol `alg_type` -> `(android_bfa_type, native_alg_type, native_alg_class)`."""
    if protocol_alg_type is not None:
        return protocol_alg_type_to_native_bfa(protocol_alg_type, user_bfa_type_value=fallback_native_alg)
    for enum_name, native_val, native_cls in PROTOCOL_ALG_TO_IC_BFA.values():
        if native_val == fallback_native_alg:
            return (enum_name, native_val, native_cls)
    return (f"Custom({fallback_native_alg})", fallback_native_alg, "Unknown")


def compute_body_composition_report(
    measurement: RawScaleMeasurement,
    user: UserProfile,
    protocol_alg_type: int | None = None,
    alg_type: int | None = None,
    engine: IcomonNativeBfaEngine | None = None,
) -> dict[str, Any]:
    """Run the original ARM64 `libICBodyFatAlgorithms.so` harness and assemble full report."""
    bfa = engine or IcomonNativeBfaEngine()
    used_imp = measurement.impedance_ohm if measurement.impedance_ohm > 0.0 else DEFAULT_FALLBACK_IMPEDANCE_OHM
    fallback_native_alg = alg_type if alg_type and alg_type > 0 else (user.bfa_type_code or 2)
    android_bfa_type, used_alg, native_alg_class = _resolve_native_alg_metadata(
        protocol_alg_type=protocol_alg_type,
        fallback_native_alg=fallback_native_alg,
    )
    bfa_input = BodyFatInput(
        weight_kg=measurement.weight_kg,
        height_cm=user.height_cm,
        sex=int(user.sex),
        age=user.age,
        alg_type=used_alg,
        people_type=int(user.people_type),
        imp1=used_imp if measurement.impedance_ohm > 0.0 else 0.0,
    )
    native_out = bfa.calc_full(bfa_input)
    if measurement.impedance_ohm <= 0.0 and user.height_cm > 0:
        # Match DrTrust 360 fallback when weight stabilized without impedance
        bfa_fallback = BodyFatInput(
            weight_kg=measurement.weight_kg,
            height_cm=user.height_cm,
            sex=int(user.sex),
            age=user.age,
            alg_type=used_alg,
            people_type=int(user.people_type),
            imp1=used_imp,
        )
        native_out = bfa.calc_full(bfa_fallback)
        imp_source = f"fallback_{DEFAULT_FALLBACK_IMPEDANCE_OHM}"
    else:
        imp_source = "measured"

    bmi_val = native_out["bmi"]
    meas_dict = asdict(measurement)
    meas_dict["protocol_alg_type"] = protocol_alg_type
    return {
        "measurement": meas_dict,
        "user_profile": asdict(user),
        "algorithm": {
            "protocol_alg_type": protocol_alg_type,
            "android_bfa_type": android_bfa_type,
            "native_alg_type": used_alg,
            "native_alg_class": native_alg_class,
            "alg_type": used_alg,
            "impedance_source": imp_source,
            "impedance_ohm_used": used_imp,
            "obesity_level": calculate_obesity_level_app(bmi_val),
        },
        "body_composition": native_out,
    }


async def discover_ssw526_address(timeout: float = 8.0, preferred_address: str | None = None) -> str:
    """Scan passively for `SSW526` and verify its `0xAC 0x27` Scale27 advertisement."""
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
        now_ts = int(time.time()) if epoch_seconds is None else epoch_seconds
        if utc_offset_seconds is None:
            local_now = datetime.now().astimezone()
            tz_off = int(local_now.utcoffset().total_seconds()) if local_now.utcoffset() else 0
        else:
            tz_off = utc_offset_seconds

        u = self.user_profile
        cmds: list[tuple[bytes, str]] = []
        if u.weight_kg >= 1.0:
            user_frames = encode_user_info(
                device_type=DEVICE_TYPE_SSW526,
                users=[
                    UserSlot(
                        user_index=u.user_index,
                        height_cm=u.height_cm,
                        weight_kg=u.weight_kg,
                        age=u.age,
                        sex=int(u.sex),
                        people_type=int(u.people_type),
                    )
                ],
                protocol_ver=1,
            )
            for frm in user_frames:
                cmds.append((frm, PROVENANCE_USER_INFO))

        cfg = encode_time_and_user_info(
            device_type=DEVICE_TYPE_SSW526,
            epoch_seconds=now_ts,
            utc_offset_seconds=tz_off,
            unit=int(u.weight_unit),
            user_index=u.user_index,
            height_cm=u.height_cm,
            weight_kg=u.weight_kg,
            age=u.age,
            sex=int(u.sex),
            target_weight_kg=u.target_weight_kg,
            enable_imp=True,
            people_type=int(u.people_type),
            protocol_ver=1,
        )
        cmds.append((cfg, PROVENANCE_TIME_AND_USER_INFO))
        return cmds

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

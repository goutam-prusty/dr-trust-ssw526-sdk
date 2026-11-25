"""Reusable SSW526 measurement session state machine & transport-agnostic orchestrator."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from src.core.exceptions import MeasurementTimeoutError
from src.core.interfaces import BodyCompositionEngine, ScaleTransport
from src.core.models.raw_measurement import RawMeasurement
from src.core.models.report import BodyCompositionReport
from src.core.models.user_profile import UserProfile
from src.protocol.ssw526_codec import (
    CMD_ADC_DATA,
    CMD_WEIGHT_DATA,
    DEVICE_TYPE_SSW526,
    PROVENANCE_REPLY_CMD,
    PROVENANCE_TIME_AND_USER_INFO,
    PROVENANCE_USER_INFO,
    Scale27Frame,
    UserSlot,
    decrypt_scale27_frame,
    encode_reply_cmd,
    encode_time_and_user_info,
    encode_user_info,
    format_decoded_frame_summary,
    raw_adc_to_impedance,
)
from src.reports.builder import build_body_composition_report


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Scale27MeasurementSession:
    """Stateful packet decoder & measurement state machine mirroring `ICWeightScale27Worker.java`."""

    user_profile: UserProfile | None = None
    device_id: str = ""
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
        ts = timestamp or _utc_now_iso()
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

    def to_raw_measurement(self) -> RawMeasurement:
        """Convert stabilized/decoded session values into a canonical `RawMeasurement`."""
        return RawMeasurement(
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
            timestamp_iso=self.last_updated_at,
            raw_frame_hex=self.decoded_frames[-1]["raw_hex"] if self.decoded_frames else "",
            raw_frames=[f["raw_hex"] for f in self.decoded_frames],
            protocol_alg_type=self.alg_type,
            device_id=self.device_id,
        )


def build_scale27_init_commands(
    profile: UserProfile,
    epoch_seconds: int | None = None,
    utc_offset_seconds: int | None = None,
) -> list[tuple[bytes, str]]:
    """Build the exact `ICWeightScale27Worker.onUpdateNotificationState` write commands."""
    import time

    now_ts = int(time.time()) if epoch_seconds is None else epoch_seconds
    if utc_offset_seconds is None:
        local_now = datetime.now().astimezone()
        tz_off = int(local_now.utcoffset().total_seconds()) if local_now.utcoffset() else 0
    else:
        tz_off = utc_offset_seconds

    cmds: list[tuple[bytes, str]] = []
    if profile.weight_kg >= 1.0:
        user_frames = encode_user_info(
            device_type=DEVICE_TYPE_SSW526,
            users=[
                UserSlot(
                    user_index=profile.user_index,
                    height_cm=profile.height_cm,
                    weight_kg=profile.weight_kg,
                    age=profile.age,
                    sex=int(profile.sex),
                    people_type=int(profile.people_type),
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
        unit=int(profile.weight_unit),
        user_index=profile.user_index,
        height_cm=profile.height_cm,
        weight_kg=profile.weight_kg,
        age=profile.age,
        sex=int(profile.sex),
        target_weight_kg=profile.target_weight_kg,
        enable_imp=True,
        people_type=int(profile.people_type),
        protocol_ver=1,
    )
    cmds.append((cfg, PROVENANCE_TIME_AND_USER_INFO))
    return cmds


class SSW526MeasurementService:
    """Transport-agnostic reusable measurement engine for future applications."""

    def __init__(
        self,
        transport: ScaleTransport,
        engine: BodyCompositionEngine | None = None,
    ) -> None:
        self.transport = transport
        self.engine = engine

    async def measure(
        self,
        profile: UserProfile,
        address: str | None = None,
        scan_timeout: float = 10.0,
        connect_timeout: float = 15.0,
        duration: float = 25.0,
        send_init: bool = True,
        on_frame: Callable[[Scale27Frame], None] | None = None,
    ) -> BodyCompositionReport:
        """Discover (if needed), connect, capture measurement, run BIA, and return `BodyCompositionReport`."""
        target = address or await self.transport.discover(timeout=scan_timeout)
        session = Scale27MeasurementSession(user_profile=profile, device_id=target)

        await self.transport.connect(target, timeout=connect_timeout)
        try:
            def _on_raw(raw_bytes: bytes, ts: str, _handle: int) -> None:
                frame = session.ingest_notification(raw_bytes, timestamp=ts)
                if on_frame:
                    on_frame(frame)

            await self.transport.subscribe_notifications(_on_raw)

            ack_sent = False
            if send_init:
                await asyncio.sleep(0.05)
                init_cmds = build_scale27_init_commands(profile)
                for payload, prov in init_cmds:
                    await self.transport.write_command(payload, provenance=prov, response=True)
                    await asyncio.sleep(0.05)
                cfg_payload, cfg_prov = init_cmds[-1]
                elapsed = 0.0
                retries = 0
                while elapsed < duration:
                    if session.is_complete:
                        break
                    if session.needs_adc_ack and not ack_sent:
                        await self.transport.write_command(
                            encode_reply_cmd(DEVICE_TYPE_SSW526, CMD_ADC_DATA),
                            provenance=PROVENANCE_REPLY_CMD,
                            response=True,
                        )
                        ack_sent = True
                    if not session.first_packet_received and retries < 8:
                        await asyncio.sleep(1.0)
                        elapsed += 1.0
                        if not session.first_packet_received:
                            await self.transport.write_command(
                                cfg_payload, provenance=f"{cfg_prov} [retry {retries + 1}]", response=True
                            )
                            retries += 1
                    else:
                        await asyncio.sleep(0.2)
                        elapsed += 0.2
            else:
                waited = 0.0
                while waited < duration and not session.is_complete:
                    await asyncio.sleep(0.2)
                    waited += 0.2
        finally:
            await self.transport.disconnect()

        if not session.is_stabilized and session.weight_kg <= 0.0:
            raise MeasurementTimeoutError("No stabilized weight measurement received from SSW526.")

        raw_meas = session.to_raw_measurement()
        return build_body_composition_report(
            measurement=raw_meas,
            user=profile,
            protocol_alg_type=session.alg_type,
            engine=self.engine,
            device_id=target,
        )

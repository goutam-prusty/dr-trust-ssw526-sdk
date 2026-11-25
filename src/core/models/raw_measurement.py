"""Canonical versioned raw scale measurement model aligned with `ICWeightData`."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class RawMeasurement:
    """Raw weight, impedance, sensor flags, and captured BLE frame metadata."""

    weight_kg: float
    impedance_ohm: float = 0.0
    weight_g: int = 0
    weight_lb: float = 0.0
    weight_st: int = 0
    weight_st_lb: float = 0.0
    temperature_c: float | None = None
    heart_rate_bpm: int | None = None
    electrode_count: int = 4
    is_stabilized: bool = True
    state: int = 0
    data_calc_type: int = 0
    precision_kg: int = 2
    precision_lb: int = 1
    precision_st_lb: int = 1
    kg_scale_division: int = 1
    lb_scale_division: int = 1
    timestamp_epoch: int | None = None
    timestamp_iso: str = ""
    raw_frame_hex: str = ""
    raw_frames: list[str] = field(default_factory=list)
    protocol_alg_type: int | None = None
    device_id: str = ""
    schema_version: str = "1.0.0"

    def to_dict(self) -> dict[str, Any]:
        """Serialize raw measurement to a JSON-compatible dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RawMeasurement":
        """Reconstruct a `RawMeasurement` from a dictionary."""
        return cls(
            weight_kg=float(data["weight_kg"]),
            impedance_ohm=float(data.get("impedance_ohm", 0.0)),
            weight_g=int(data.get("weight_g", 0)),
            weight_lb=float(data.get("weight_lb", 0.0)),
            weight_st=int(data.get("weight_st", 0)),
            weight_st_lb=float(data.get("weight_st_lb", 0.0)),
            temperature_c=data.get("temperature_c"),
            heart_rate_bpm=data.get("heart_rate_bpm"),
            electrode_count=int(data.get("electrode_count", 4)),
            is_stabilized=bool(data.get("is_stabilized", True)),
            state=int(data.get("state", 0)),
            data_calc_type=int(data.get("data_calc_type", 0)),
            precision_kg=int(data.get("precision_kg", 2)),
            precision_lb=int(data.get("precision_lb", 1)),
            precision_st_lb=int(data.get("precision_st_lb", 1)),
            kg_scale_division=int(data.get("kg_scale_division", 1)),
            lb_scale_division=int(data.get("lb_scale_division", 1)),
            timestamp_epoch=data.get("timestamp_epoch"),
            timestamp_iso=str(data.get("timestamp_iso", "")),
            raw_frame_hex=str(data.get("raw_frame_hex", "")),
            raw_frames=list(data.get("raw_frames") or []),
            protocol_alg_type=data.get("protocol_alg_type"),
            device_id=str(data.get("device_id", "")),
            schema_version=str(data.get("schema_version", "1.0.0")),
        )


# Backward-compatible alias used across existing modules and tests
RawScaleMeasurement = RawMeasurement

"""Raw BLE scale measurement model matching pre-calculation `ICWeightData` fields."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class RawScaleMeasurement:
    """Raw weight, unit/precision, and sensor readings decoded from BLE frames."""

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
    raw_frame_hex: str = ""

"""Canonical versioned body-composition report models."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

from .algorithm import AlgorithmMetadata
from .raw_measurement import RawMeasurement
from .user_profile import UserProfile

REPORT_SCHEMA_VERSION = "1.0.0"


@dataclass
class DeviceMetadata:
    """Scale hardware and protocol identification."""

    model: str = "Dr Trust Legend 526"
    model_identifier: str = "SSW526"
    device_id: str = ""
    protocol_version: str = "ICBleProtocolVerScaleNew2 (106)"
    transport: str = "bleak"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ValidationMetadata:
    """Parity and validation provenance for a generated report."""

    parity_status: str = "validated_wla03_n1"
    reference_app: str = "DrTrust 360 v7.4.9"
    validated_metrics: list[str] = field(
        default_factory=lambda: [
            "weight_kg",
            "bmi",
            "body_fat_percent",
            "muscle_rate_percent",
            "body_water_percent",
            "bone_mass_kg",
            "bmr_kcal",
            "metabolic_age",
            "visceral_fat",
            "subcutaneous_fat_percent",
            "protein_percent",
            "skeletal_muscle_percent",
            "body_score",
        ]
    )
    notes: str = "Native libICBodyFatAlgorithms.so executed via Unicorn ARM64 harness."

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BodyCompositionMetrics:
    """Normalized body-composition metrics with explicit units and derived masses."""

    weight_kg: float
    bmi: float | None = None
    body_fat_percent: float | None = None
    fat_mass_kg: float | None = None
    muscle_rate_percent: float | None = None
    muscle_mass_kg: float | None = None
    skeletal_muscle_mass_kg: float | None = None
    skeletal_muscle_percent: float | None = None
    body_water_percent: float | None = None
    water_mass_kg: float | None = None
    bone_mass_kg: float | None = None
    protein_mass_kg: float | None = None
    protein_percent: float | None = None
    visceral_fat: float | None = None
    subcutaneous_fat_percent: float | None = None
    bmr_kcal: int | None = None
    metabolic_age: int | None = None
    body_score: float | None = None
    weight_without_fat_kg: float | None = None
    obesity_level: str | None = None
    body_type: int | None = None
    target_weight_kg: float | None = None
    standard_weight_kg: float | None = None
    weight_control_kg: float | None = None
    bfm_control_kg: float | None = None
    ffm_control_kg: float | None = None
    obesity_degree: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BodyCompositionReport:
    """Self-contained, versioned JSON-serializable measurement report."""

    schema_version: str
    timestamp: str
    device: DeviceMetadata
    user_profile: UserProfile
    raw_measurement: RawMeasurement
    algorithm: AlgorithmMetadata
    metrics: BodyCompositionMetrics
    native_raw: dict[str, Any] = field(default_factory=dict)
    validation: ValidationMetadata = field(default_factory=ValidationMetadata)
    session: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a clean, versioned dictionary."""
        return {
            "schema_version": self.schema_version,
            "timestamp": self.timestamp,
            "device": self.device.to_dict(),
            "user_profile": self.user_profile.to_dict(),
            "raw_measurement": self.raw_measurement.to_dict(),
            "algorithm": self.algorithm.to_dict(),
            "metrics": self.metrics.to_dict(),
            "native_raw": dict(self.native_raw),
            "validation": self.validation.to_dict(),
            "session": dict(self.session),
        }

    def to_json(self, indent: int = 2) -> str:
        """Serialize report to formatted JSON."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BodyCompositionReport":
        """Reconstruct a `BodyCompositionReport` from a dictionary."""
        dev = data.get("device") or {}
        val = data.get("validation") or {}
        met = data.get("metrics") or {}
        return cls(
            schema_version=str(data.get("schema_version", REPORT_SCHEMA_VERSION)),
            timestamp=str(data.get("timestamp", "")),
            device=DeviceMetadata(
                model=str(dev.get("model", "Dr Trust Legend 526")),
                model_identifier=str(dev.get("model_identifier", "SSW526")),
                device_id=str(dev.get("device_id", "")),
                protocol_version=str(dev.get("protocol_version", "ICBleProtocolVerScaleNew2 (106)")),
                transport=str(dev.get("transport", "bleak")),
            ),
            user_profile=UserProfile.from_dict(data["user_profile"]),
            raw_measurement=RawMeasurement.from_dict(data["raw_measurement"]),
            algorithm=AlgorithmMetadata.from_dict(data["algorithm"]),
            metrics=BodyCompositionMetrics(**met),
            native_raw=dict(data.get("native_raw") or {}),
            validation=ValidationMetadata(
                parity_status=str(val.get("parity_status", "validated_wla03_n1")),
                reference_app=str(val.get("reference_app", "DrTrust 360 v7.4.9")),
                validated_metrics=list(val.get("validated_metrics") or []),
                notes=str(val.get("notes", "")),
            ),
            session=dict(data.get("session") or {}),
        )


@dataclass
class BodyCompositionResult:
    """Legacy compact 4-electrode scale output structure (kept for backward compatibility)."""

    weight_kg: float
    bmi: float | None = None
    body_fat_percent: float | None = None
    muscle_percent: float | None = None
    muscle_mass_kg: float | None = None
    moisture_percent: float | None = None
    water_mass_kg: float | None = None
    bone_mass_kg: float | None = None
    bmr_kcal: int | None = None
    physical_age: float | None = None
    subcutaneous_fat_percent: float | None = None
    visceral_fat: float | None = None
    weight_control_kg: float | None = None
    protein_percent: float | None = None
    protein_mass_kg: float | None = None
    fat_free_mass_kg: float | None = None
    fat_mass_kg: float | None = None
    sm_percent: float | None = None
    weight_standard_kg: float | None = None
    obesity_level: str | None = None
    body_score: float | None = None
    protein_mass_max_kg: float | None = None
    protein_mass_min_kg: float | None = None
    water_mass_max_kg: float | None = None
    water_mass_min_kg: float | None = None
    device_subtype: str = "body_composition_scale_526"
    source_note: str = "derived_from_observed_apk_formulas"

"""Report builder, canonical metric normalization, and JSON schema validation."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from src.adapters.native_bfa_adapter import UnicornNativeBfaAdapter
from src.algorithms.body_composition import (
    DEFAULT_FALLBACK_IMPEDANCE_OHM,
    PROTOCOL_ALG_TO_IC_BFA,
    calculate_obesity_level_app,
    protocol_alg_type_to_native_bfa,
)
from src.core.exceptions import ReportValidationError
from src.core.interfaces import BodyCompositionEngine
from src.core.models.algorithm import AlgorithmMetadata
from src.core.models.raw_measurement import RawMeasurement
from src.core.models.report import (
    REPORT_SCHEMA_VERSION,
    BodyCompositionMetrics,
    BodyCompositionReport,
    DeviceMetadata,
    ValidationMetadata,
)
from src.core.models.user_profile import UserProfile


def resolve_native_alg_metadata(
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


def _r2(val: float | None) -> float | None:
    return round(float(val), 2) if val is not None else None


def _normalize_metrics(weight_kg: float, native_out: dict[str, Any], obesity_level: str) -> BodyCompositionMetrics:
    """Populate canonical metrics with explicit units while preserving `native_raw` separately."""
    bfr = native_out.get("bfr")
    muscle_pct = native_out.get("muscle")
    water_pct = native_out.get("water")
    protein_pct = native_out.get("protein")
    sm_pct = native_out.get("sm")

    fat_mass = round(weight_kg * bfr / 100.0, 2) if bfr is not None else None
    ffm = round(weight_kg - fat_mass, 2) if fat_mass is not None else None
    muscle_mass = round(weight_kg * muscle_pct / 100.0, 2) if muscle_pct is not None else None
    water_mass = round(weight_kg * water_pct / 100.0, 2) if water_pct is not None else None
    protein_mass = round(weight_kg * protein_pct / 100.0, 2) if protein_pct is not None else None
    sm_mass = round(weight_kg * sm_pct / 100.0, 2) if sm_pct is not None else None

    return BodyCompositionMetrics(
        weight_kg=round(weight_kg, 2),
        bmi=_r2(native_out.get("bmi")),
        body_fat_percent=_r2(bfr),
        fat_mass_kg=fat_mass,
        muscle_rate_percent=_r2(muscle_pct),
        muscle_mass_kg=muscle_mass,
        skeletal_muscle_mass_kg=sm_mass,
        skeletal_muscle_percent=_r2(sm_pct),
        body_water_percent=_r2(water_pct),
        water_mass_kg=water_mass,
        bone_mass_kg=_r2(native_out.get("bone")),
        protein_mass_kg=protein_mass,
        protein_percent=_r2(protein_pct),
        visceral_fat=_r2(native_out.get("vfal")),
        subcutaneous_fat_percent=_r2(native_out.get("subcutfat")),
        bmr_kcal=int(native_out["bmr"]) if native_out.get("bmr") is not None else None,
        metabolic_age=int(native_out["age"]) if native_out.get("age") is not None else None,
        body_score=float(native_out["bodyScore"]) if native_out.get("bodyScore") is not None else None,
        weight_without_fat_kg=ffm,
        obesity_level=obesity_level,
        body_type=int(native_out["bodyType"]) if native_out.get("bodyType") is not None else None,
        target_weight_kg=_r2(native_out.get("weightTarget")),
        standard_weight_kg=_r2(native_out.get("weightStandard")),
        weight_control_kg=_r2(native_out.get("weightControl")),
        bfm_control_kg=_r2(native_out.get("bfmControl")),
        ffm_control_kg=_r2(native_out.get("ffmControl")),
        obesity_degree=int(native_out["obesityDegree"]) if native_out.get("obesityDegree") is not None else None,
    )


def build_body_composition_report(
    measurement: RawMeasurement,
    user: UserProfile,
    protocol_alg_type: int | None = None,
    alg_type: int | None = None,
    engine: BodyCompositionEngine | None = None,
    device_id: str = "",
    transport_name: str = "bleak",
    session_info: dict[str, Any] | None = None,
) -> BodyCompositionReport:
    """Run the BIA engine and build a canonical versioned `BodyCompositionReport`."""
    bfa_engine: BodyCompositionEngine = engine or UnicornNativeBfaAdapter()
    used_imp = measurement.impedance_ohm if measurement.impedance_ohm > 0.0 else DEFAULT_FALLBACK_IMPEDANCE_OHM
    fallback_native_alg = alg_type if alg_type and alg_type > 0 else (user.bfa_type_code or 2)
    android_bfa_type, used_alg, native_alg_class = resolve_native_alg_metadata(
        protocol_alg_type=protocol_alg_type,
        fallback_native_alg=fallback_native_alg,
    )

    calc_measurement = measurement
    if measurement.impedance_ohm <= 0.0 and user.height_cm > 0:
        # Match DrTrust 360 fallback when weight stabilized without impedance
        calc_measurement = RawMeasurement.from_dict({**measurement.to_dict(), "impedance_ohm": used_imp})
        imp_source = f"fallback_{DEFAULT_FALLBACK_IMPEDANCE_OHM}"
    else:
        imp_source = "measured"

    native_out = bfa_engine.calculate(calc_measurement, user, used_alg)
    obesity_level = calculate_obesity_level_app(native_out["bmi"])
    metrics = _normalize_metrics(measurement.weight_kg, native_out, obesity_level)

    ts = measurement.timestamp_iso or datetime.now(timezone.utc).isoformat()
    resolved_device_id = device_id or measurement.device_id
    alg_meta = AlgorithmMetadata(
        protocol_alg_type=protocol_alg_type,
        android_bfa_type=android_bfa_type,
        native_alg_type=used_alg,
        native_alg_class=native_alg_class,
        impedance_source=imp_source,
        impedance_ohm_used=used_imp,
        obesity_level=obesity_level,
    )
    return BodyCompositionReport(
        schema_version=REPORT_SCHEMA_VERSION,
        timestamp=ts,
        device=DeviceMetadata(device_id=resolved_device_id, transport=transport_name),
        user_profile=user,
        raw_measurement=measurement,
        algorithm=alg_meta,
        metrics=metrics,
        native_raw=native_out,
        validation=ValidationMetadata(),
        session=dict(session_info or {}),
    )


def build_legacy_report_dict(report: BodyCompositionReport) -> dict[str, Any]:
    """Return the legacy dict shape (`measurement`, `user_profile`, `algorithm`, `body_composition`)."""
    meas_dict = report.raw_measurement.to_dict()
    meas_dict["protocol_alg_type"] = report.algorithm.protocol_alg_type
    out: dict[str, Any] = {
        "schema_version": report.schema_version,
        "measurement": meas_dict,
        "user_profile": report.user_profile.to_dict(),
        "algorithm": report.algorithm.to_dict(),
        "metrics": report.metrics.to_dict(),
        "body_composition": dict(report.native_raw),
        "device": report.device.to_dict(),
        "validation": report.validation.to_dict(),
    }
    if report.session:
        out["session"] = dict(report.session)
    return out


def validate_report_dict(data: dict[str, Any]) -> None:
    """Validate required fields and types of a serialized `BodyCompositionReport` dictionary."""
    required_top = (
        "schema_version",
        "timestamp",
        "device",
        "user_profile",
        "raw_measurement",
        "algorithm",
        "metrics",
        "native_raw",
        "validation",
    )
    for key in required_top:
        if key not in data:
            raise ReportValidationError(f"Missing required top-level report key: '{key}'")

    if not isinstance(data["schema_version"], str) or not data["schema_version"]:
        raise ReportValidationError("Report 'schema_version' must be a non-empty string.")

    for key in ("height_cm", "age", "sex"):
        if key not in data["user_profile"]:
            raise ReportValidationError(f"Missing user_profile.{key}")

    if "weight_kg" not in data["raw_measurement"]:
        raise ReportValidationError("Missing raw_measurement.weight_kg")

    for key in ("android_bfa_type", "native_alg_type", "native_alg_class", "impedance_source"):
        if key not in data["algorithm"]:
            raise ReportValidationError(f"Missing algorithm.{key}")

    for key in ("weight_kg", "bmi", "body_fat_percent", "bmr_kcal"):
        if key not in data["metrics"]:
            raise ReportValidationError(f"Missing metrics.{key}")


class JsonReportSerializer:
    """`ReportSerializer` implementation for `BodyCompositionReport`."""

    def to_json(self, report: BodyCompositionReport, indent: int = 2) -> str:
        payload = report.to_dict()
        validate_report_dict(payload)
        return json.dumps(payload, indent=indent, ensure_ascii=False)

    def from_json(self, payload: str) -> BodyCompositionReport:
        data = json.loads(payload)
        validate_report_dict(data)
        return BodyCompositionReport.from_dict(data)

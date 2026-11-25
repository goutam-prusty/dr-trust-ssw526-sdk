"""Unit tests for canonical SDK models, report schema validation, units, and service orchestration."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Callable

import pytest

from src import (
    REPORT_SCHEMA_VERSION,
    AlgorithmMetadata,
    BleakScaleTransport,
    BodyCompositionEngine,
    BodyCompositionReport,
    JsonReportSerializer,
    PeopleType,
    ProtocolCodec,
    RawMeasurement,
    ReportSerializer,
    ReportValidationError,
    SSW526MeasurementService,
    Scale27ProtocolCodec,
    ScaleTransport,
    SexType,
    UnicornNativeBfaAdapter,
    UserProfile,
    WeightUnit,
    build_body_composition_report,
    validate_report_dict,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_sdk_protocol_conformance() -> None:
    assert isinstance(BleakScaleTransport(), ScaleTransport)
    assert isinstance(Scale27ProtocolCodec(), ProtocolCodec)
    assert isinstance(UnicornNativeBfaAdapter(), BodyCompositionEngine)
    assert isinstance(JsonReportSerializer(), ReportSerializer)


def test_canonical_models_round_trip() -> None:
    prof = UserProfile(height_cm=167, weight_kg=70.0, age=23, sex=SexType.MALE, weight_unit=WeightUnit.KG)
    assert UserProfile.from_dict(prof.to_dict()) == prof

    raw = RawMeasurement(
        weight_kg=106.2,
        impedance_ohm=512.0,
        weight_g=106180,
        electrode_count=4,
        is_stabilized=True,
        state=1,
        protocol_alg_type=3,
        raw_frame_hex="ac2701000200000000000000000000000003d61c",
        raw_frames=["ac27806d9ec4000000000000000000000003d507", "ac2701000200000000000000000000000003d61c"],
    )
    assert RawMeasurement.from_dict(raw.to_dict()) == raw

    alg = AlgorithmMetadata(
        protocol_alg_type=3,
        android_bfa_type="ICBFATypeWLA03",
        native_alg_type=2,
        native_alg_class="ICBodyFatAlgorithmN1",
        impedance_source="measured",
        impedance_ohm_used=512.0,
        obesity_level="Fat",
    )
    assert alg.alg_type == 2
    assert AlgorithmMetadata.from_dict(alg.to_dict()).native_alg_type == 2


def test_example_report_matches_schema_and_serializer() -> None:
    example_path = PROJECT_ROOT / "data" / "examples" / "ssw526_report_example.json"
    schema_path = PROJECT_ROOT / "data" / "schemas" / "ssw526_report.schema.json"
    example_data = json.loads(example_path.read_text(encoding="utf-8"))
    schema_data = json.loads(schema_path.read_text(encoding="utf-8"))

    for req_key in schema_data["required"]:
        assert req_key in example_data

    validate_report_dict(example_data)
    serializer = JsonReportSerializer()
    report = serializer.from_json(example_path.read_text(encoding="utf-8"))
    assert report.schema_version == REPORT_SCHEMA_VERSION
    assert report.algorithm.protocol_alg_type == 3
    assert report.algorithm.android_bfa_type == "ICBFATypeWLA03"
    assert report.algorithm.native_alg_type == 2
    assert report.algorithm.native_alg_class == "ICBodyFatAlgorithmN1"
    assert report.metrics.weight_kg == pytest.approx(106.2)
    assert report.metrics.bmr_kcal == 1804
    # Round-trip JSON
    reparsed = serializer.from_json(serializer.to_json(report))
    assert reparsed.metrics.body_fat_percent == pytest.approx(37.46)


def test_validate_report_dict_rejects_missing_fields() -> None:
    with pytest.raises(ReportValidationError, match="schema_version"):
        validate_report_dict({})


def test_measurement_service_runs_without_cli() -> None:
    class _MockTransport:
        def __init__(self) -> None:
            self._cb: Callable[[bytes, str, int], None] | None = None
            self.disconnected = False

        async def discover(self, timeout: float = 8.0, preferred_address: str | None = None) -> str:
            return "00:00:00:00:00:01"

        async def connect(self, address: str, timeout: float = 15.0) -> None:
            return None

        async def disconnect(self) -> None:
            self.disconnected = True

        async def subscribe_notifications(self, callback: Callable[[bytes, str, int], None]) -> None:
            self._cb = callback

        async def write_command(self, payload: bytes, provenance: str, response: bool = True) -> None:
            if payload[18] == 0xD0 and self._cb is not None:
                self._cb(bytes.fromhex("ac27806d9ec4000000000000000000000003d507"), "2026-11-25T05:29:24Z", 13)
                self._cb(bytes.fromhex("ac2701000200000000000000000000000003d61c"), "2026-11-25T05:29:24Z", 13)

    class _MockEngine:
        def __init__(self) -> None:
            self.seen_native_alg: int | None = None

        def calculate(self, measurement: RawMeasurement, profile: UserProfile, native_alg_type: int) -> dict[str, Any]:
            self.seen_native_alg = native_alg_type
            return {
                "bmi": 38.1,
                "bfr": 37.46,
                "muscle": 59.41,
                "water": 45.15,
                "bone": 3.32,
                "protein": 14.26,
                "sm": 40.40,
                "vfal": 20.09,
                "subcutfat": 31.73,
                "bmr": 1804,
                "age": 30,
                "bodyScore": 64.0,
                "code": 0,
            }

    transport = _MockTransport()
    engine = _MockEngine()
    svc = SSW526MeasurementService(transport=transport, engine=engine)
    profile = UserProfile(height_cm=167, weight_kg=70.0, age=23, sex=SexType.MALE, people_type=PeopleType.NORMAL)
    report = asyncio.run(svc.measure(profile=profile, duration=2.0))

    assert isinstance(report, BodyCompositionReport)
    assert transport.disconnected is True
    assert engine.seen_native_alg == 2  # protocol 3 -> WLA03 -> native 2
    assert report.algorithm.protocol_alg_type == 3
    assert report.algorithm.native_alg_type == 2
    assert report.metrics.fat_mass_kg == pytest.approx(round(106.2 * 37.46 / 100.0, 2))
    assert report.metrics.weight_without_fat_kg == pytest.approx(round(106.2 - report.metrics.fat_mass_kg, 2))
    assert report.native_raw["bfr"] == pytest.approx(37.46)

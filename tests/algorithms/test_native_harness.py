"""Verification tests for the Unicorn ARM64 native `libICBodyFatAlgorithms.so` harness."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DECODING = PROJECT_ROOT / "tools" / "decoding"
if str(TOOLS_DECODING) not in sys.path:
    sys.path.insert(0, str(TOOLS_DECODING))

from native_bfa_harness import (  # noqa: E402
    DEFAULT_SO_PATH,
    BodyFatInput,
    IcomonNativeBfaEngine,
    RESULT_FIELDS,
)


@pytest.fixture(scope="module")
def native_engine() -> IcomonNativeBfaEngine:
    if not DEFAULT_SO_PATH.exists():
        pytest.skip(f"Proprietary native split SO not present at {DEFAULT_SO_PATH}")
    import faulthandler

    was_enabled = faulthandler.is_enabled()
    if was_enabled:
        faulthandler.disable()
    try:
        return IcomonNativeBfaEngine(DEFAULT_SO_PATH)
    finally:
        if was_enabled:
            faulthandler.enable()


def test_result_field_table_matches_77_jni_keys() -> None:
    assert len(RESULT_FIELDS) == 77
    assert RESULT_FIELDS[0] == (0x000, "d", "bmi")
    assert RESULT_FIELDS[-1] == (0x248, "i", "code")
    offsets = [off for off, _, _ in RESULT_FIELDS]
    assert offsets == sorted(offsets) or set(offsets).__len__() == 77
    keys = [key for _, _, key in RESULT_FIELDS]
    assert len(set(keys)) == 77


def test_native_wla02_full_and_scalar_consistency(native_engine: IcomonNativeBfaEngine) -> None:
    params = BodyFatInput(weight_kg=70.0, height_cm=175, sex=1, age=30, alg_type=1, imp1=500.0)
    full_res = native_engine.calc_full(params)
    scalars = native_engine.calc_scalars(params)

    assert full_res["code"] == 0
    assert full_res["bmi"] == pytest.approx(22.9, abs=1e-3)
    assert full_res["bfr"] == pytest.approx(scalars["bfr"], abs=1e-6)
    assert full_res["subcutfat"] == pytest.approx(scalars["subcutfat"], abs=1e-6)
    assert full_res["vfal"] == pytest.approx(scalars["vfal"], abs=1e-6)
    assert full_res["muscle"] == pytest.approx(scalars["muscle"], abs=1e-6)
    assert full_res["water"] == pytest.approx(scalars["water"], abs=1e-6)
    assert full_res["protein"] == pytest.approx(scalars["protein"], abs=1e-6)
    assert full_res["sm"] == pytest.approx(scalars["sm"], abs=1e-6)
    assert full_res["bmr"] == scalars["bmr"]
    assert full_res["age"] == scalars["age"]
    assert 5.0 < full_res["bfr"] < 45.0
    assert full_res["weight_min"] < full_res["weightStandard"] < full_res["weight_max"]


def test_native_weight_only_mode_returns_code_2(native_engine: IcomonNativeBfaEngine) -> None:
    params = BodyFatInput(weight_kg=70.0, height_cm=175, sex=2, age=28, alg_type=1, imp1=0.0)
    full_res = native_engine.calc_full(params)
    assert full_res["code"] == 2
    assert full_res["bmi"] == pytest.approx(22.9, abs=1e-3)
    assert full_res["bfr"] == 0.0
    assert full_res["bmr"] == 0


def test_native_multiple_algorithm_types_execute_cleanly(native_engine: IcomonNativeBfaEngine) -> None:
    for alg_type in (1, 2, 3, 6):
        res = native_engine.calc_full(
            BodyFatInput(weight_kg=65.0, height_cm=168, sex=2, age=28, alg_type=alg_type, imp1=520.0)
        )
        assert res["code"] == 0
        assert res["bmi"] > 10.0
        assert res["bfr"] > 5.0


def test_native_matches_real_live_ssw526_wla03_calculation(native_engine: IcomonNativeBfaEngine) -> None:
    """Validate `libICBodyFatAlgorithms.so` harness against live `ICMeasureStepMeasureOver` values."""
    res = native_engine.calc_full(
        BodyFatInput(
            weight_kg=106.0999984741211,
            height_cm=167,
            sex=1,
            age=23,
            alg_type=2,  # ICBFATypeWLA03
            imp1=513.0,
        )
    )
    assert res["code"] == 0
    assert res["bmi"] == pytest.approx(38.0, abs=1e-6)
    assert res["bfr"] == pytest.approx(37.3143424987793, abs=1e-12)
    assert res["subcutfat"] == pytest.approx(31.609015681233334, abs=1e-12)
    assert res["vfal"] == pytest.approx(19.996931045857657, abs=1e-12)
    assert res["muscle"] == pytest.approx(59.55137462615967, abs=1e-12)
    assert res["bmr"] == 1806
    assert res["bone"] == pytest.approx(3.3254740826143974, abs=1e-12)
    assert res["water"] == pytest.approx(45.259044715881345, abs=1e-12)
    assert res["age"] == 30
    assert res["protein"] == pytest.approx(14.292329910278326, abs=1e-12)
    assert res["sm"] == pytest.approx(40.49493474578858, abs=1e-12)
    assert res["bodyScore"] == pytest.approx(65.0, abs=1e-6)
    assert res["weightTarget"] == pytest.approx(75.79999923706055, abs=1e-12)
    assert res["weightStandard"] == pytest.approx(61.400001525878906, abs=1e-12)
    assert res["bmrStandard"] == 1496

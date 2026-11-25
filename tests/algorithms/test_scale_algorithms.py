"""Unit tests for observed DrTrust 360 and Icomon models and Java helper formulas."""

from __future__ import annotations

import pytest

from src.algorithms import (
    DEFAULT_FALLBACK_IMPEDANCE_OHM,
    calculate_bmi_icomon,
    calculate_obesity_level_app,
    calculate_standard_weight_app,
    calculate_water_watson_app,
    convert_kg_to_lb,
    convert_lb_to_kg,
    format_double_app,
    ic_common_ceil,
)
from src.models import (
    BodyCompositionResult,
    PeopleType,
    RawScaleMeasurement,
    SexType,
    UserProfile,
    WeightUnit,
)


def test_models_defaults() -> None:
    profile = UserProfile(height_cm=175, weight_kg=70.5, age=30, sex=SexType.MALE)
    assert profile.bfa_type_code == 1
    assert profile.people_type == PeopleType.NORMAL
    assert profile.weight_unit == WeightUnit.KG

    raw = RawScaleMeasurement(weight_kg=70.5, impedance_ohm=520.0)
    assert raw.electrode_count == 4
    assert raw.is_stabilized is True

    comp = BodyCompositionResult(weight_kg=70.5, bmi=23.0)
    assert comp.device_subtype == "body_composition_scale_526"
    assert DEFAULT_FALLBACK_IMPEDANCE_OHM == 552.0


def test_ic_common_ceil_truncates_to_one_decimal() -> None:
    # 70 / (1.75^2) = 22.85714... -> ICCommon.ceil truncates to 22.8
    assert ic_common_ceil(22.89) == 22.8
    assert calculate_bmi_icomon(70.0, 175) == 22.8
    with pytest.raises(ValueError):
        calculate_bmi_icomon(70.0, 0)


def test_scale_calculate_utils_water_obesity_and_standard_weight() -> None:
    male_water = calculate_water_watson_app(gender=1, height_cm=175, weight_kg=70.0, age=30)
    expected_male_tbw = (2.447 - (30 * 0.09145)) + (175 * 0.09145) + (0.3362 * 70.0)
    assert male_water == pytest.approx((expected_male_tbw * 100.0) / 70.0)

    female_water = calculate_water_watson_app(gender=2, height_cm=162, weight_kg=58.0, age=28)
    expected_female_tbw = (2.097 - (28 * 0.1069)) + (162 * 0.1069) + (0.2466 * 58.0)
    assert female_water == pytest.approx((expected_female_tbw * 100.0) / 58.0)
    assert calculate_water_watson_app(gender=1, height_cm=170, weight_kg=0.0, age=30) == 0.0

    assert calculate_obesity_level_app(17.9) == "UWT"
    assert calculate_obesity_level_app(22.0) == "Ideal"
    assert calculate_obesity_level_app(27.5) == "OWT"
    assert calculate_obesity_level_app(31.0) == "Fat"

    assert calculate_standard_weight_app(175, 1) == "66.50"
    assert calculate_standard_weight_app(165, 2) == "57.00"


def test_convert_utils_formatting_and_mass_conversions() -> None:
    assert format_double_app(0.0) == -1.0
    assert format_double_app(23.456) == 23.46
    assert convert_kg_to_lb(0.0) == -1.0
    assert convert_kg_to_lb(70.0) == 154.3
    assert convert_lb_to_kg(154.3) == 70.0

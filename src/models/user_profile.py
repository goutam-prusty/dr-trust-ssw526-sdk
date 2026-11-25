"""User profile model corresponding to `cn.icomon.icdevicemanager.model.device.ICUserInfo`."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class SexType(IntEnum):
    """Biological sex enum matching `ICConstant.ICSexType`."""

    UNKNOWN = 0
    MALE = 1
    FEMALE = 2


class WeightUnit(IntEnum):
    """Display weight unit enum matching `ICConstant.ICWeightUnit`."""

    KG = 0
    LB = 1
    ST = 2
    JIN = 3


class PeopleType(IntEnum):
    """Athlete/normal profile mode matching `ICConstant.ICPeopleType`."""

    NORMAL = 0
    SPORTMAN = 1


@dataclass
class UserProfile:
    """User anthropometrics and configuration sent to Icomon algorithms."""

    height_cm: int
    weight_kg: float = 60.0
    age: int = 24
    sex: SexType = SexType.MALE
    people_type: PeopleType = PeopleType.NORMAL
    weight_unit: WeightUnit = WeightUnit.KG
    bfa_type_code: int = 1  # ICConstant.ICBFAType.ICBFATypeWLA02 (default in ICCommon)
    user_index: int = 1
    target_weight_kg: float = 50.0
    last_impedance_ohm: float = 0.0

"""Canonical versioned user profile model aligned with `ICUserInfo`."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import IntEnum
from typing import Any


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
    """User anthropometrics and configuration sent to SSW526 / Icomon BIA algorithms."""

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
    schema_version: str = "1.0.0"

    def to_dict(self) -> dict[str, Any]:
        """Serialize profile to a JSON-compatible dictionary."""
        data = asdict(self)
        data["sex"] = int(self.sex)
        data["people_type"] = int(self.people_type)
        data["weight_unit"] = int(self.weight_unit)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "UserProfile":
        """Reconstruct a `UserProfile` from a dictionary."""
        return cls(
            height_cm=int(data["height_cm"]),
            weight_kg=float(data.get("weight_kg", 60.0)),
            age=int(data.get("age", 24)),
            sex=SexType(int(data.get("sex", SexType.MALE))),
            people_type=PeopleType(int(data.get("people_type", PeopleType.NORMAL))),
            weight_unit=WeightUnit(int(data.get("weight_unit", WeightUnit.KG))),
            bfa_type_code=int(data.get("bfa_type_code", 1)),
            user_index=int(data.get("user_index", 1)),
            target_weight_kg=float(data.get("target_weight_kg", 50.0)),
            last_impedance_ohm=float(data.get("last_impedance_ohm", 0.0)),
            schema_version=str(data.get("schema_version", "1.0.0")),
        )

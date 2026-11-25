"""Body composition result model aligning with `ICWeightData` and `FatScaleDataRequest`."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class BodyCompositionResult:
    """Full 4-electrode scale output structure stored/uploaded by DrTrust 360."""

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

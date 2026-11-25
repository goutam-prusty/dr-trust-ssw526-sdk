"""Canonical versioned data models for the SSW526 SDK."""

from .algorithm import AlgorithmMetadata
from .raw_measurement import RawMeasurement, RawScaleMeasurement
from .report import (
    REPORT_SCHEMA_VERSION,
    BodyCompositionMetrics,
    BodyCompositionReport,
    BodyCompositionResult,
    DeviceMetadata,
    ValidationMetadata,
)
from .user_profile import PeopleType, SexType, UserProfile, WeightUnit

__all__ = [
    "AlgorithmMetadata",
    "BodyCompositionMetrics",
    "BodyCompositionReport",
    "BodyCompositionResult",
    "DeviceMetadata",
    "PeopleType",
    "REPORT_SCHEMA_VERSION",
    "RawMeasurement",
    "RawScaleMeasurement",
    "SexType",
    "UserProfile",
    "ValidationMetadata",
    "WeightUnit",
]

"""Typed exception hierarchy for the independent SSW526 SDK."""

from __future__ import annotations


class SSW526Error(Exception):
    """Base exception for all SSW526 SDK errors."""


class ScaleNotFoundError(SSW526Error):
    """Raised when the SSW526 scale cannot be discovered during BLE scanning."""


class BleConnectionError(SSW526Error):
    """Raised when connecting to or disconnecting from the BLE peripheral fails."""


class GattServiceError(SSW526Error):
    """Raised when required FFB0/FFB1/FFB2 GATT attributes or subscriptions fail."""


class ProtocolDecodeError(SSW526Error):
    """Raised when an incoming Scale27 BLE frame cannot be parsed or verified."""


class MeasurementTimeoutError(SSW526Error):
    """Raised when no stabilized measurement arrives within the capture window."""


class NativeAlgorithmError(SSW526Error):
    """Raised when the native BIA engine is unavailable or fails execution."""


class ReportValidationError(SSW526Error):
    """Raised when a BodyCompositionReport fails structural or schema validation."""

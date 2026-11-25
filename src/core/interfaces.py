"""Abstract interfaces decoupling SSW526 core logic from transport, native engine, and UI/CLI."""

from __future__ import annotations

from typing import Any, Callable, Protocol, runtime_checkable

from .models.raw_measurement import RawMeasurement
from .models.report import BodyCompositionReport
from .models.user_profile import UserProfile


@runtime_checkable
class ScaleTransport(Protocol):
    """Abstract BLE/transport interface so Windows Bleak or future transports can be swapped."""

    async def discover(self, timeout: float = 8.0, preferred_address: str | None = None) -> str:
        """Discover a compatible scale and return its device identifier/address."""

    async def connect(self, address: str, timeout: float = 15.0) -> None:
        """Connect to the target scale and discover GATT services."""

    async def disconnect(self) -> None:
        """Disconnect cleanly and release OS BLE resources."""

    async def subscribe_notifications(self, callback: Callable[[bytes, str, int], None]) -> None:
        """Subscribe to FFB2 notifications, invoking `callback(raw_bytes, timestamp_iso, handle)`."""

    async def write_command(self, payload: bytes, provenance: str, response: bool = True) -> None:
        """Write a documented command frame to FFB1."""


@runtime_checkable
class ProtocolCodec(Protocol):
    """Abstract Scale27 protocol codec interface."""

    def decode_notification(self, raw_bytes: bytes) -> Any:
        """Decode and checksum-verify a raw FFB2 notification frame."""

    def encode_init_sequence(self, profile: UserProfile) -> list[tuple[bytes, str]]:
        """Build documented initialization frames (e.g. 0xD1 + 0xD0) for FFB1."""

    def encode_ack(self, cmd: int) -> bytes:
        """Build a documented 0xDF acknowledgement frame."""


@runtime_checkable
class BodyCompositionEngine(Protocol):
    """Abstract BIA calculation engine interface."""

    def calculate(
        self,
        measurement: RawMeasurement,
        profile: UserProfile,
        native_alg_type: int,
    ) -> dict[str, Any]:
        """Execute body-composition calculation and return raw engine output dictionary."""


@runtime_checkable
class ReportSerializer(Protocol):
    """Abstract serializer for canonical BodyCompositionReport instances."""

    def to_json(self, report: BodyCompositionReport, indent: int = 2) -> str:
        """Serialize a report to a JSON string."""

    def from_json(self, payload: str) -> BodyCompositionReport:
        """Deserialize and validate a report from JSON."""

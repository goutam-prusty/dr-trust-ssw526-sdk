"""Canonical algorithm provenance and dispatch metadata model."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class AlgorithmMetadata:
    """Documents the 3-layer algorithm resolution from BLE protocol to native engine."""

    protocol_alg_type: int | None
    android_bfa_type: str
    native_alg_type: int
    native_alg_class: str
    impedance_source: str
    impedance_ohm_used: float
    obesity_level: str = ""
    engine_name: str = "unicorn_arm64_libICBodyFatAlgorithms"
    library_name: str = "libICBodyFatAlgorithms.so"
    library_version: str = "DrTrust360-7.4.9"
    schema_version: str = "1.0.0"

    @property
    def alg_type(self) -> int:
        """Backward-compatible alias for `native_alg_type`."""
        return self.native_alg_type

    def to_dict(self) -> dict[str, Any]:
        """Serialize metadata to a JSON-compatible dictionary."""
        out = asdict(self)
        out["alg_type"] = self.native_alg_type
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AlgorithmMetadata":
        """Reconstruct `AlgorithmMetadata` from a dictionary."""
        native_id = data.get("native_alg_type", data.get("alg_type", 2))
        return cls(
            protocol_alg_type=data.get("protocol_alg_type"),
            android_bfa_type=str(data.get("android_bfa_type", "ICBFATypeWLA03")),
            native_alg_type=int(native_id),
            native_alg_class=str(data.get("native_alg_class", "ICBodyFatAlgorithmN1")),
            impedance_source=str(data.get("impedance_source", "measured")),
            impedance_ohm_used=float(data.get("impedance_ohm_used", 0.0)),
            obesity_level=str(data.get("obesity_level", "")),
            engine_name=str(data.get("engine_name", "unicorn_arm64_libICBodyFatAlgorithms")),
            library_name=str(data.get("library_name", "libICBodyFatAlgorithms.so")),
            library_version=str(data.get("library_version", "DrTrust360-7.4.9")),
            schema_version=str(data.get("schema_version", "1.0.0")),
        )

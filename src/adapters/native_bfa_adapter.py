"""Native ARM64 `libICBodyFatAlgorithms.so` adapter implementing `BodyCompositionEngine`."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS_DECODING_DIR = PROJECT_ROOT / "tools" / "decoding"
if str(TOOLS_DECODING_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DECODING_DIR))

from native_bfa_harness import BodyFatInput, IcomonNativeBfaEngine  # noqa: E402

from src.core.exceptions import NativeAlgorithmError
from src.core.models.raw_measurement import RawMeasurement
from src.core.models.user_profile import UserProfile

DEFAULT_SO_CANDIDATES = (
    PROJECT_ROOT / "analysis" / "native-libraries" / "arm64-v8a" / "libICBodyFatAlgorithms.so",
    PROJECT_ROOT / "native-libs" / "arm64-v8a" / "libICBodyFatAlgorithms.so",
    PROJECT_ROOT / "native-libs" / "libICBodyFatAlgorithms.so",
)


def resolve_native_so_path(so_path: Path | None = None) -> Path:
    """Locate `libICBodyFatAlgorithms.so` from explicit path, env var, or standard local dirs."""
    if so_path is not None:
        if not so_path.exists():
            raise NativeAlgorithmError(f"Native library not found at {so_path}")
        return so_path

    env_path = os.environ.get("DRTRUST_NATIVE_SO_PATH")
    if env_path:
        p = Path(env_path)
        if p.exists():
            return p
        raise NativeAlgorithmError(f"DRTRUST_NATIVE_SO_PATH does not exist: {p}")

    for candidate in DEFAULT_SO_CANDIDATES:
        if candidate.exists():
            return candidate

    searched = ", ".join(str(p) for p in DEFAULT_SO_CANDIDATES)
    raise NativeAlgorithmError(
        f"libICBodyFatAlgorithms.so not found. Place it in one of [{searched}] or set DRTRUST_NATIVE_SO_PATH."
    )


class UnicornNativeBfaAdapter:
    """`BodyCompositionEngine` backed by the unmodified ARM64 `libICBodyFatAlgorithms.so`."""

    def __init__(self, so_path: Path | None = None, engine: IcomonNativeBfaEngine | None = None) -> None:
        self._so_path = so_path
        self._engine = engine

    def _get_engine(self) -> IcomonNativeBfaEngine:
        if self._engine is None:
            resolved = resolve_native_so_path(self._so_path)
            self._engine = IcomonNativeBfaEngine(so_path=resolved)
        return self._engine

    def calculate(
        self,
        measurement: RawMeasurement,
        profile: UserProfile,
        native_alg_type: int,
    ) -> dict[str, Any]:
        """Execute `ICBodyFatAlgorithms.calc` in-process via ARM64 Unicorn emulation."""
        try:
            engine = self._get_engine()
            bfa_input = BodyFatInput(
                weight_kg=measurement.weight_kg,
                height_cm=profile.height_cm,
                sex=int(profile.sex),
                age=profile.age,
                alg_type=native_alg_type,
                people_type=int(profile.people_type),
                imp1=measurement.impedance_ohm if measurement.impedance_ohm > 0.0 else 0.0,
            )
            return engine.calc_full(bfa_input)
        except NativeAlgorithmError:
            raise
        except Exception as exc:
            raise NativeAlgorithmError(f"Native BIA execution failed: {type(exc).__name__}: {exc}") from exc

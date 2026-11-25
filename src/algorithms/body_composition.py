"""Reconstructed DrTrust 360 & Icomon Java calculation helpers.

Only formulas directly observed in decompiled APK bytecode are implemented here.
The proprietary multi-metric BIA engine (`libICBodyFatAlgorithms.so`) is NOT bundled
inside `base.apk` (`requiredSplitTypes="base__abi,base__density"`) and therefore
raises `NativeBiaLibraryRequiredError` until extracted or empirically verified.
"""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_EVEN

DEFAULT_FALLBACK_IMPEDANCE_OHM = 552.0  # Observed in IcomonRepositoryImp when imp <= 0.0


class NativeBiaLibraryRequiredError(NotImplementedError):
    """Raised for BIA calculations that execute inside native `libICBodyFatAlgorithms.so`."""


def ic_common_ceil(value: float) -> float:
    """Reproduce `cn.icomon.icdevicemanager.common.ICCommon.ceil(double)`.

    Java bytecode performs `((double) ((int) (d * 10.0d))) / 10.0d`, which
    truncates toward zero to 1 decimal place (despite the method name `ceil`).
    """
    return int(value * 10.0) / 10.0


def calculate_bmi_icomon(weight_kg: float, height_cm: int) -> float:
    """Reproduce `ICAlgorithmManager.getBMI(float weightKg, int heightCm)`."""
    if height_cm <= 0:
        raise ValueError("height_cm must be positive.")
    raw_bmi = float(weight_kg) / ((height_cm * height_cm) / 10000.0)
    return ic_common_ceil(raw_bmi)


def calculate_water_watson_app(gender: int, height_cm: int, weight_kg: float, age: int) -> float:
    """Reproduce `ScaleCalculateUtils.CalculateWater(Gender, Height, Weight, Age)`.

    Note: In the decompiled app (`ScaleCalculateUtils.java:20-40`), `gender == 1`
    uses `0.09145` for both `Age` and `Height` multipliers (exact bytecode behavior).
    Returns total body water percentage `(tbw_liters * 100.0) / weight_kg`.
    """
    if weight_kg <= 0.0:
        return 0.0
    if gender == 1:
        tbw = (2.447 - (age * 0.09145)) + (height_cm * 0.09145) + (0.3362 * weight_kg)
    else:
        tbw = (2.097 - (age * 0.1069)) + (height_cm * 0.1069) + (0.2466 * weight_kg)
    return (tbw * 100.0) / weight_kg


def calculate_obesity_level_app(bmi: float) -> str:
    """Reproduce `ScaleCalculateUtils.CalculateObesityLevel(double BMI)`.

    Preserves the exact branching observed in `ScaleCalculateUtils.java:139-153`
    (where values in [1.5, 18.5) also fall through to the final `"UWT"` branch).
    """
    if bmi < 1.5:
        return "UWT"
    if 18.5 <= bmi < 25.0:
        return "Ideal"
    if 25.0 <= bmi < 30.0:
        return "OWT"
    if bmi < 30.0:
        return "UWT"
    return "Fat"


def calculate_standard_weight_app(height_cm: int, gender: int) -> str:
    """Reproduce `ScaleCalculateUtils.CalculateStandardWeight(int Height, int Gender)`."""
    if gender == 1:
        base = float(height_cm - 80)
        factor = 70
    else:
        base = float(height_cm - 70)
        factor = 60
    return f"{(base * factor) / 100.0:.2f}"


def convert_kg_to_lb(kg: float) -> float:
    """Reproduce `ConvertUtils.kgToLbConverter(double)` (multiplier `2.2046226218`)."""
    return _convert_utils_format_1dec(kg * 2.2046226218)


def convert_lb_to_kg(lb: float) -> float:
    """Reproduce `ConvertUtils.lbToKgConverter(double)` (multiplier `0.45359237`)."""
    return _convert_utils_format_1dec(lb * 0.45359237)


def _convert_utils_format_1dec(value: float) -> float:
    """Reproduce private `ConvertUtils.format(double)` (`###.#` DecimalFormat)."""
    if value == 0.0:
        return -1.0
    rounded = Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_HALF_EVEN)
    return float(rounded)


def format_double_app(value: float) -> float:
    """Reproduce `ConvertUtils.formatDouble(double)`: `0.0 -> -1.0`, else 2 decimals."""
    if value == 0.0:
        return -1.0
    rounded = Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)
    return float(rounded)


# Verified from ICCommon.getBFAType(int) -> ICConstant.ICBFAType -> ICBodyFatAlgorithmsType -> native ICBodyFatAlgorithm::calc
PROTOCOL_ALG_TO_IC_BFA: dict[int, tuple[str, int, str]] = {
    2: ("ICBFATypeWLA02", 1, "ICBodyFatAlgorithmInter"),
    3: ("ICBFATypeWLA03", 2, "ICBodyFatAlgorithmN1"),
    4: ("ICBFATypeWLA04", 3, "ICBodyFatAlgorithmN2"),
    7: ("ICBFATypeWLA07", 6, "ICBodyFatAlgorithmWLA07"),
    25: ("ICBFATypeWLA25", 24, "ICBodyFatAlgorithmWLA25"),
    34: ("ICBFATypeWLA34", 33, "ICBodyFatAlgorithmWLA34"),
    35: ("ICBFATypeWLA35", 34, "ICBodyFatAlgorithmWLA35"),
    36: ("ICBFATypeWLA36", 35, "ICBodyFatAlgorithmWLA36"),
    37: ("ICBFATypeWLA37", 36, "ICBodyFatAlgorithmWLA37"),
    43: ("ICBFATypeWLA43", 42, "ICBodyFatAlgorithmWLA43"),
}


def protocol_alg_type_to_native_bfa(
    protocol_alg_type: int,
    user_bfa_type_value: int = 1,
) -> tuple[str, int, str]:
    """Map Scale27 `0xD5`/`0xD6` `alg_type` byte via `ICCommon.getBFAType()` to native `algType`.

    In `ICWeightScale27Worker.java:539-543`:
    - If `protocol_alg_type == 0`, the app retains `userInfo.bfaType` (default `ICBFATypeWLA02` = 1).
    - Otherwise `ICCommon.getBFAType(protocol_alg_type)` selects an `ICBFAType` enum whose
      `.getValue()` has a -1 offset relative to the `WLAxx` / protocol code (e.g. `3 -> WLA03 -> 2`).
    - Unknown non-zero codes fall back to `ICCommon.getDefaultBFAType()` (`ICBFATypeWLA02` = 1).
    """
    if protocol_alg_type == 0:
        for enum_name, native_val, native_cls in PROTOCOL_ALG_TO_IC_BFA.values():
            if native_val == user_bfa_type_value:
                return (enum_name, native_val, native_cls)
        return ("ICBFATypeWLA02", 1, "ICBodyFatAlgorithmInter")
    return PROTOCOL_ALG_TO_IC_BFA.get(
        protocol_alg_type,
        ("ICBFATypeWLA02", 1, "ICBodyFatAlgorithmInter"),
    )

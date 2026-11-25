# SSW526 Metric Definitions & Data Dictionary

This document defines every metric exposed by `BodyCompositionReport` ([report.py](file:///d:/dr-trust-reverse-engineering/src/core/models/report.py)), its unit, data type, source, formula/native mapping, and validation status against **Dr Trust 360 v7.4.9**.

---

## 1. Raw Measurement Fields (`raw_measurement.*`)

| Field | Label | Unit | Type | Source | Formula / Mapping | Kind | Validated |
|---|---|---|---|---|---|---|---|
| `weight_kg` | Weight | `kg` | `float` | `0xD5` (`FFB2`) | `ROUND_HALF_UP(weight_g / 1000, precision_kg)` | Measured | **Yes** |
| `weight_g` | Raw Weight | `g` | `int` | `0xD5` (`FFB2`) | `packed & 0x3FFFF` (`body[0:4]`) | Measured | **Yes** |
| `impedance_ohm` | Bioimpedance | `ohm` | `float` | `0xD6` (`FFB2`) | `adcs[0]` (or scaled if `>= 1500`) | Measured | **Yes** |
| `electrode_count` | Electrodes | `count` | `int` | `0xD5` (`FFB2`) | `8` if `(packed >> 24) & 1 == 1` else `4` | Measured | **Yes** |
| `is_stabilized` | Stabilized | `bool` | `bool` | `0xD5` (`FFB2`) | `bool((packed >> 31) & 1)` | Measured | **Yes** |
| `protocol_alg_type` | Scale Protocol Alg | `enum` | `int \| null` | `0xD5`/`0xD6` | `body[15]` (`3` on physical `SSW526`) | Measured | **Yes** |

---

## 2. Algorithm Metadata (`algorithm.*`)

| Field | Label | Unit | Type | Source | Mapping | Kind | Validated |
|---|---|---|---|---|---|---|---|
| `protocol_alg_type` | Protocol Alg ID | `enum` | `int \| null` | `0xD5`/`0xD6` | Raw `body[15]` (`3` on `SSW526`) | Measured | **Yes** |
| `android_bfa_type` | Android BFA Enum | `string` | `str` | `ICCommon.getBFAType(3)` | `ICBFATypeWLA03` (`value = 2`) | Mapped | **Yes** |
| `native_alg_type` | Native Alg ID | `enum` | `int` | `ICBodyFatAlgorithmsType` | `2` (`ICBodyFatAlgorithmN1`) | Mapped | **Yes** |
| `native_alg_class` | Native C++ Class | `string` | `str` | `libICBodyFatAlgorithms.so` | `ICBodyFatAlgorithmN1` (`0x37014`) | Mapped | **Yes** |
| `impedance_source` | Impedance Source | `string` | `str` | `builder.py` | `"measured"` or `"fallback_552.0"` | Derived | **Yes** |

---

## 3. Body Composition Metrics (`metrics.*`)

| Field | Label | Unit | Type | Source | Formula / Native Field | Kind | Validated |
|---|---|---|---|---|---|---|---|
| `weight_kg` | Weight | `kg` | `float` | `0xD5` | `raw_measurement.weight_kg` | Measured | **Yes** |
| `bmi` | BMI | `kg/m²` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.bmi` | Calculated | **Yes** |
| `body_fat_percent` | Body Fat | `%` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.bfr` | Calculated | **Yes** |
| `fat_mass_kg` | Fat Mass | `kg` | `float` | Derived | `round(weight_kg * bfr / 100, 2)` | Derived | Pending UI |
| `muscle_rate_percent` | Muscle Rate | `%` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.muscle` | Calculated | **Yes** |
| `muscle_mass_kg` | Muscle Mass | `kg` | `float` | Derived | `round(weight_kg * muscle / 100, 2)` | Derived | Pending UI |
| `skeletal_muscle_percent` | Skeletal Muscle Rate | `%` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.sm` | Calculated | **Yes** |
| `skeletal_muscle_mass_kg` | Skeletal Muscle Mass | `kg` | `float` | Derived | `round(weight_kg * sm / 100, 2)` | Derived | Pending UI |
| `body_water_percent` | Body Water | `%` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.water` | Calculated | **Yes** |
| `water_mass_kg` | Water Mass | `kg` | `float` | Derived | `round(weight_kg * water / 100, 2)` | Derived | Pending UI |
| `bone_mass_kg` | Bone Mass | `kg` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.bone` | Calculated | **Yes** |
| `protein_percent` | Protein | `%` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.protein` | Calculated | **Yes** |
| `protein_mass_kg` | Protein Mass | `kg` | `float` | Derived | `round(weight_kg * protein / 100, 2)` | Derived | Pending UI |
| `visceral_fat` | Visceral Fat | `index` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.vfal` | Calculated | **Yes** |
| `subcutaneous_fat_percent` | Subcutaneous Fat | `%` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.subcutfat` | Calculated | **Yes** |
| `bmr_kcal` | BMR | `kcal/day` | `int` | `libICBodyFatAlgorithms.so` | `native_raw.bmr` | Calculated | **Yes** |
| `metabolic_age` | Metabolic Age | `years` | `int` | `libICBodyFatAlgorithms.so` | `native_raw.age` | Calculated | **Yes** |
| `body_score` | Body Score | `score` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.bodyScore` | Calculated | **Yes** |
| `weight_without_fat_kg` | Fat-Free Mass | `kg` | `float` | Derived | `round(weight_kg - fat_mass_kg, 2)` | Derived | Pending UI |
| `obesity_level` | Obesity Level | `category` | `str` | `ScaleCalculateUtils` | `<18.5 UWT, <25 Ideal, <30 OWT, >=30 Fat` | Derived | **Yes** |
| `body_type` | Body Type | `enum` | `int` | `libICBodyFatAlgorithms.so` | `native_raw.bodyType` (`unknown` enum labels) | Calculated | Unverified |
| `target_weight_kg` | Target Weight | `kg` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.weightTarget` | Calculated | Unverified |
| `standard_weight_kg` | Standard Weight | `kg` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.weightStandard` | Calculated | Unverified |
| `weight_control_kg` | Weight Control | `kg` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.weightControl` | Calculated | Unverified |
| `bfm_control_kg` | Fat Mass Control | `kg` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.bfmControl` | Calculated | Unverified |
| `ffm_control_kg` | FFM Control | `kg` | `float` | `libICBodyFatAlgorithms.so` | `native_raw.ffmControl` | Calculated | Unverified |
| `obesity_degree` | Obesity Degree | `%` (inferred) | `int` | `libICBodyFatAlgorithms.so` | `native_raw.obesityDegree` | Calculated | Unverified |

All 77 raw native fields (including segmental 8-electrode fields that remain `0.0` on 4-electrode `SSW526`, plus `*_min` / `*_max` reference bounds) are preserved unmodified in `native_raw`.

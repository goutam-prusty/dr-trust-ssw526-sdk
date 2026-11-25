# SSW526 SDK Data Catalog

Quick-reference index of canonical data models, report fields, units, and validation status for **Dr Trust Legend 526 (`SSW526`)**.

For full field-by-field definitions, formulas, and `Dr Trust 360` parity notes, see [docs/data-dictionary/metric-definitions.md](docs/data-dictionary/metric-definitions.md).

## Canonical Models

| Model | Module | Schema Version | Purpose |
|---|---|---:|---|
| `UserProfile` | [user_profile.py](src/core/models/user_profile.py) | `1.0.0` | User anthropometrics (`height_cm`, `age`, `sex`, `people_type`, `target_weight_kg`) |
| `RawMeasurement` | [raw_measurement.py](src/core/models/raw_measurement.py) | `1.0.0` | Decoded BLE `0xD5` weight, `0xD6` impedance, precision/division, and raw hex frames |
| `AlgorithmMetadata` | [algorithm.py](src/core/models/algorithm.py) | `1.0.0` | 3-layer algorithm resolution (`protocol_alg_type=3` -> `ICBFATypeWLA03` -> `native_alg_type=2` / `ICBodyFatAlgorithmN1`) |
| `BodyCompositionReport` | [report.py](src/core/models/report.py) | `1.0.0` | Self-contained versioned JSON report combining device, profile, raw, algorithm, normalized metrics, and `native_raw` |

## Key Confirmed Units & Validation Status

| Canonical Field (`metrics.*`) | Display Label | Unit | Native Field (`native_raw.*`) | Category | Validated vs Dr Trust 360 |
|---|---|---|---|---|---|
| `weight_kg` | Weight | `kg` | *(BLE `0xD5`)* | Measured | **Validated** |
| `bmi` | BMI | `kg/m²` | `bmi` | Calculated | **Validated** |
| `body_fat_percent` | Body Fat | `%` | `bfr` | Calculated | **Validated** |
| `fat_mass_kg` | Fat Mass | `kg` | — | Derived (`weight_kg * bfr / 100`) | Pending UI check |
| `muscle_rate_percent` | Muscle Rate | `%` | `muscle` | Calculated | **Validated** |
| `muscle_mass_kg` | Muscle Mass | `kg` | — | Derived (`weight_kg * muscle / 100`) | Pending UI check |
| `skeletal_muscle_percent` | Skeletal Muscle Rate | `%` | `sm` | Calculated | **Validated** (see note on UI kg label) |
| `skeletal_muscle_mass_kg` | Skeletal Muscle Mass | `kg` | — | Derived (`weight_kg * sm / 100`) | Pending UI check |
| `body_water_percent` | Body Water | `%` | `water` | Calculated | **Validated** |
| `water_mass_kg` | Water Mass | `kg` | — | Derived (`weight_kg * water / 100`) | Pending UI check |
| `bone_mass_kg` | Bone Mass | `kg` | `bone` | Calculated | **Validated** |
| `protein_percent` | Protein | `%` | `protein` | Calculated | **Validated** (see note on UI kg label) |
| `protein_mass_kg` | Protein Mass | `kg` | — | Derived (`weight_kg * protein / 100`) | Pending UI check |
| `visceral_fat` | Visceral Fat | `index` | `vfal` | Calculated | **Validated** |
| `subcutaneous_fat_percent` | Subcutaneous Fat | `%` | `subcutfat` | Calculated | **Validated** |
| `bmr_kcal` | BMR | `kcal/day` | `bmr` | Calculated | **Validated** |
| `metabolic_age` | Metabolic Age | `years` | `age` | Calculated | **Validated** |
| `body_score` | Body Score | `score (0-100)` | `bodyScore` | Calculated | **Validated** |
| `weight_without_fat_kg` | Fat-Free Mass | `kg` | — | Derived (`weight_kg - fat_mass_kg`) | Pending UI check |
| `obesity_level` | Obesity Level | `category` | — | Derived (`ScaleCalculateUtils`) | **Validated** (from APK) |

> [!NOTE]
> `Dr Trust 360` displays native `protein` (`14.26`) with a `kg` label (`Protein mass: 14.26 kg`) and native `sm` (`40.40`) with a `kg` label (`Skeletal muscle mass: 40.40 kg`), whereas the native `libICBodyFatAlgorithms.so` fields `protein` and `sm` match percentage-of-weight values (`proteinMass_min=9.0, max=11.2` / `~15.1 kg` at `106.2 kg`). Both the native value and derived `kg` mass are preserved explicitly without silent unit conversion.

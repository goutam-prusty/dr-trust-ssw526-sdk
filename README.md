# Dr Trust Legend 526 (`SSW526`) SDK & Reverse Engineering

Independent, authorized reverse-engineering project and reusable Python SDK for the **Dr Trust Legend 526 (`SSW526`)** smart body composition scale.

---

## Project Summary (5-Minute Overview)

- **Verified Hardware & Protocol**: `SSW526` communicates over unbonded BLE (`0000FFB0` service, `0000FFB1` write, `0000FFB2` notify) using `ICBleProtocolVerScaleNew2` (`106`) / `Scale27` 20-byte Big-Endian frames (`0xD1`/`0xD0`/`0xDF` TX, `0xD5`/`0xD6` RX).
- **Verified Algorithm Mapping**: Scale `protocol_alg_type = 3` -> `ICCommon.getBFAType(3)` (`ICBFATypeWLA03`) -> native `algType = 2` (`ICBodyFatAlgorithmN1` in `libICBodyFatAlgorithms.so`).
- **Validated Parity**: Independent Windows Bleak captures (`106.2 kg`, `512 ohm`) executed through the ARM64 Unicorn harness match `Dr Trust 360 v7.4.9` across BMI, body fat %, muscle rate %, body water %, bone mass, BMR, metabolic age, visceral fat, subcutaneous fat %, protein, skeletal muscle, and body score.
- **SDK Ready**: Core models, interfaces, BLE transport adapter, native BIA adapter, measurement service, and versioned JSON report schema (`1.0.0`) are decoupled from CLI/UI code.

---

## Documentation Entry Points

- [ARCHITECTURE.md](ARCHITECTURE.md) — SDK layers, package responsibilities, and decoupling.
- [DATA_CATALOG.md](DATA_CATALOG.md) & [docs/data-dictionary/metric-definitions.md](docs/data-dictionary/metric-definitions.md) — Canonical fields, units, formulas, and validation status.
- [docs/app-integration/FUTURE_APP_GUIDE.md](docs/app-integration/FUTURE_APP_GUIDE.md) — Public Python APIs and integration guide for future apps.
- [docs/DEVELOPMENT_SETUP.md](docs/DEVELOPMENT_SETUP.md) — Local environment setup, native `.so` placement, and test/CLI commands.
- [docs/bluetooth-protocol/PROTOCOL.md](docs/bluetooth-protocol/PROTOCOL.md) — Recovered `SSW526` BLE protocol, GATT map, and `Scale27` framing.
- [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md) & [CHANGELOG.md](CHANGELOG.md) — Current status, verified facts vs. outstanding work, and history.
- [data/schemas/ssw526_report.schema.json](data/schemas/ssw526_report.schema.json) & [data/examples/ssw526_report_example.json](data/examples/ssw526_report_example.json) — Versioned JSON report schema and sanitized example.

---

## Quick Start

```powershell
# 1. Run full automated test suite
python -m pytest tests -v

# 2. Take a live measurement on Windows (close Dr Trust 360 on phone first, then step barefoot onto SSW526)
python -m src.application.measure --device SSW526 --height 167 --age 23 --sex 1 --duration 25
```

---

## Evidence Boundaries (Verified vs. Outstanding)

- **Verified**: `0000FFB0`/`FFB1`/`FFB2` GATT discovery, `0xD5`/`0xD6` 20-byte frame decoding & 5-bit checksums, `protocol_alg_type=3 -> WLA03 -> native algType=2 (N1)`, and `Dr Trust 360` parity on core metrics.
- **Outstanding / Hypotheses**: UI unit labels for `protein` (`14.26` displayed as `kg` in app vs `%` in native engine) and `sm` (`40.40`), plus optional `bodyType`/`weightControl` fields not yet cross-checked across multiple user profiles.
- **Privacy & IP Protection**: Original APKs, proprietary `.so` binaries, raw captures, and personal logs remain local and excluded via `.gitignore`.

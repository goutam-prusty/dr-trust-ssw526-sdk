# Changelog

## [SDK Refactor 1.0.0] - 2026-11-25
- Added `src/core/` with canonical versioned models (`UserProfile`, `RawMeasurement`, `AlgorithmMetadata`, `BodyCompositionReport`), typed exceptions, and `ScaleTransport` / `ProtocolCodec` / `BodyCompositionEngine` / `ReportSerializer` interfaces.
- Extracted reusable `SSW526MeasurementService` and `Scale27MeasurementSession` into `src/measurements/`.
- Extracted `BleakScaleTransport` and `UnicornNativeBfaAdapter` into `src/adapters/`.
- Added `src/reports/` (`build_body_composition_report`, `validate_report_dict`, `JsonReportSerializer`).
- Added JSON Schema (`data/schemas/ssw526_report.schema.json`), sanitized example report (`data/examples/ssw526_report_example.json`), `ARCHITECTURE.md`, `DATA_CATALOG.md`, `docs/data-dictionary/metric-definitions.md`, `docs/DEVELOPMENT_SETUP.md`, and `docs/app-integration/FUTURE_APP_GUIDE.md`.

## [Phase 6 Parity Validation] - 2026-11-25
- Verified `protocol_alg_type=3` -> `ICBFATypeWLA03` -> `native_alg_type=2` (`ICBodyFatAlgorithmN1`) against a controlled `Dr Trust 360` screenshot (`106.30 kg` vs `106.2 kg`, `512 ohm`).
- Integrated `protocol_alg_type_to_native_bfa()` into the production measurement pipeline.

## [Phase 5 Windows Bleak Pipeline] - 2026-11-25
- Implemented `SSW526DeviceController`, `tools/ble/ssw526_capture_decode.py`, and `python -m src.application.measure --device SSW526`.
- Fixed WinRT `Access Denied` on handle `0x0009` (`0x1801/0x2A05`) by subscribing exclusively to discovered `0000FFB2`.
- Fixed `Scale27` unencrypted 20-byte `0xAC 0x27` command extraction (`body[16]`) and `body16` offset `0` parsing.

## [Phases 1–4 Reverse Engineering] - 2026-11-25
- Decompiled `DrTrust 360 v7.4.9`, extracted `libICBleProtocol.so` and `libICBodyFatAlgorithms.so`, built the ARM64 Unicorn BIA harness, and verified `SSW526` advertisements (`0xAC 0x27`) and `0000FFB0` GATT handles.

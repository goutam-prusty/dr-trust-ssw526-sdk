# SSW526 SDK Architecture

This repository is structured as a layered, transport-agnostic Python SDK for communicating with the **Dr Trust Legend 526 (`SSW526`)** scale, decoding `Scale27` (`ver=106`) BLE frames, executing the unmodified ARM64 BIA engine, and producing versioned JSON reports.

## Layer Separation

```text
  [ Future UI / Desktop / Mobile / Web / Existing CLI (src/application/measure.py) ]
                                        |
                                        v
  [ Measurement Orchestration (src/measurements/SSW526MeasurementService) ]
         |                              |                              |
         v                              v                              v
  [ ScaleTransport ]            [ ProtocolCodec ]            [ BodyCompositionEngine ]
  (src/adapters/                (src/protocol/               (src/adapters/
   bleak_transport.py)           ssw526_codec.py)             native_bfa_adapter.py)
         |                                                             |
         v                                                             v
  [ Report Builder & Schema Validator (src/reports/builder.py) ] <-----+
         |
         v
  [ Canonical Models & Exceptions (src/core/models/, src/core/exceptions.py) ]
```

## Directory Responsibilities

| Directory | Responsibility |
|---|---|
| `src/core/models/` | Versioned canonical data models (`UserProfile`, `RawMeasurement`, `AlgorithmMetadata`, `BodyCompositionReport`). |
| `src/core/interfaces.py` | Runtime-checkable `Protocol` interfaces (`ScaleTransport`, `ProtocolCodec`, `BodyCompositionEngine`, `ReportSerializer`). |
| `src/core/exceptions.py` | Typed SDK exceptions (`ScaleNotFoundError`, `BleConnectionError`, `GattServiceError`, `ProtocolDecodeError`, `MeasurementTimeoutError`, `NativeAlgorithmError`, `ReportValidationError`). |
| `src/protocol/` | `Scale27` (`ICBleProtocolVerScaleNew2 = 106`) wire encoder/decoder (`0xD0`, `0xD1`, `0xDF` TX; `0xD5`, `0xD6`, `0xD7` RX). |
| `src/measurements/` | Stateful `Scale27MeasurementSession` and reusable `SSW526MeasurementService` (zero CLI/GUI dependencies). |
| `src/algorithms/` | App-aligned helper formulas and verified `protocol_alg_type -> ICBFAType -> native_alg_type` mapping. |
| `src/adapters/` | Concrete `BleakScaleTransport` (Windows/Cross-platform BLE) and `UnicornNativeBfaAdapter` (ARM64 `.so` runner). |
| `src/reports/` | Canonical report builder, metric normalization, schema validator, and `JsonReportSerializer`. |
| `src/device/` & `src/models/` | Backward-compatible controller facade (`SSW526DeviceController`) and model re-exports. |
| `src/application/` | Standalone CLI (`python -m src.application.measure`) consuming the SDK. |
| `data/schemas/` & `data/examples/` | JSON Schema (`ssw526_report.schema.json`) and sanitized example report (`ssw526_report_example.json`). |
| `tools/` | Developer utilities for APK/ELF/BLE inspection and capture replay. |
| `analysis/` & `captures/` | Local reverse-engineering artifacts, JADX/Apktool outputs, and raw BLE captures (binaries/PII gitignored). |

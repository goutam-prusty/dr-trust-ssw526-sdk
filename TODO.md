# Prioritized TODO

## P0 — Repository & Environment Foundation (Completed)
- [x] Create full directory hierarchy (`input/`, `analysis/`, `tools/`, `src/`, `tests/`, `docs/`, `captures/`)
- [x] Move `DrTrust 360.apk` into `input/apk/DrTrust 360.apk` and verify SHA-256 unchanged
- [x] Initialize Git repository (`git init`) and commit clean baseline (excluding APK, captures, secrets)
- [x] Create `tools/setup/check_environment.ps1`, `tools/setup/install_dependencies.ps1`, `tools/setup/check_android_device.ps1`
- [x] Install JDK 21, JADX 1.5.7, Apktool 3.0.3, Python `bleak 3.1.0`, `pytest 9.2.0`

## P1 — Phase 1: Static APK Analysis (Completed)
- [x] Extract APK metadata, manifest, permissions, components, assets, and strings into `analysis/`
- [x] Decompile APK with JADX (`analysis/jadx/`) and decode with Apktool (`analysis/apktool/`)
- [x] Confirm `SSW526` maps to `ICOMON` (`cn.icomon.icdevicemanager`), distinct from `AI_FIT` & `SENSUN`
- [x] Map all Bluetooth entry points and Icomon scale workers (`analysis/bluetooth/ble_inventory.json`)
- [x] Audit backend endpoints (`analysis/strings/api_endpoints.json`) and confirm local calculation vs cloud sync
- [x] Document BIA JNI interfaces (`analysis/algorithms/algorithms_inventory.json`), `APP_ARCHITECTURE.md`, and `STATIC_ANALYSIS_PHASE1.md`

## P2 — Phase 2: BLE Protocol Discovery & Toolkit (Waiting on Physical Scale)
- [x] Document preliminary SSW526 BLE protocol in `docs/bluetooth-protocol/PROTOCOL.md` with evidence levels
- [x] Build `tools/ble/` Bleak toolkit (`ble_device.py`, `scan_devices.py`, `inspect_gatt.py`, `capture_session.py`, `export_capture.py`)
- [x] Verify Windows host BLE passive scan (`captures/advertisements/smoke_test_scan.json`)
- [ ] **[User Action Required]** Wake/step onto `SSW526` near laptop to capture its live BLE advertisement & GATT table via `tools/ble/`

## P3 — Phase 3: Android Runtime & Split Native Library Extraction (Prep Complete; Waiting on HCI Snoop & Live Weigh-In)
- [x] Create `tools/instrumentation/collect_device_info.ps1`, `capture_logcat.ps1`, `pull_split_apks.ps1`, and `collect_bt_snoop.ps1`
- [x] Connect Android phone `SM-A556E` via USB Debugging and confirm BLE permissions (`ACCESS_FINE_LOCATION`, `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`, `BLUETOOTH_ADVERTISE`)
- [x] Pull base + `arm64-v8a` / `en` / `xxhdpi` split APKs from phone (`input/apk/device_pull/`) and extract all 13 `arm64-v8a` `.so` libraries unchanged
- [x] Map all JNI exports (`jni_mapping.json`), disassemble `libICBleProtocol.so` & `libICBodyFatAlgorithms.so`, recover 14-input / 77-output structs, and build working Unicorn ARM64 harness (`tools/decoding/native_bfa_harness.py`) + passive Icomon decoder (`tools/ble/icomon_adv_decoder.py`)
- [ ] **[User Action Required]** Enable `Enable Bluetooth HCI snoop log` in Developer Options on `SM-A556E` (toggle BT OFF/ON), weigh in on `SSW526` in `Dr Trust 360`, and capture `btsnoop_hci.log` (`tools/instrumentation/collect_bt_snoop.ps1 -CaptureBugreport`) + `logcat`

## P4 — Phase 4 & 5: Protocol & Body-Composition Reconstruction
- [ ] Decode exact `SSW526` BLE framing (from live capture + `libICBleProtocol.so` analysis)
- [ ] Analyze `libICBodyFatAlgorithms.so` / validate BIA formulas against live `DrTrust 360` outputs across controlled trials
- [ ] Implement full `src/protocol/`, `src/device/`, and multi-metric `src/algorithms/` with fixture-based tests

## P5 — Phase 6: Independent Implementation & End-to-End Pipeline (Foundation Ready)
- [x] Implement initial `src/models/` (`UserProfile`, `RawScaleMeasurement`, `BodyCompositionResult`) & verified Java helpers in `src/algorithms/`
- [x] Create `run_investigation.ps1` automation entry point
- [x] Write `tests/protocol/test_ble_capture_export.py` (with immutable binary fixture) & `tests/algorithms/test_scale_algorithms.py`
- [ ] Add live `SSW526` packet decoder, Bleak client controller (`src/device/`), local storage (`src/storage/`), and CLI (`src/application/`) once wire protocol & BIA formulas are confirmed

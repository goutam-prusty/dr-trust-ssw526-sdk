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

## P3 — Phase 3: Android Runtime & Split Native Library Extraction (Waiting on Phone)
- [x] Create `tools/instrumentation/collect_device_info.ps1` and `tools/instrumentation/capture_logcat.ps1`
- [ ] **[User Action Required]** Connect Android phone via USB with USB Debugging enabled
- [ ] Pull ABI split APK from phone (`adb shell pm path com.nurecausa.drtrustscaleconnect` -> `adb pull`) to extract `libICBleProtocol.so` & `libICBodyFatAlgorithms.so` (if present and accessible cleanly without bypassing protections)
- [ ] Capture `adb logcat` and Android Bluetooth HCI snoop log during a real `SSW526` weigh-in

## P4 — Phase 4 & 5: Protocol & Body-Composition Reconstruction
- [ ] Decode exact `SSW526` BLE framing (from live capture + `libICBleProtocol.so` analysis)
- [ ] Analyze `libICBodyFatAlgorithms.so` / validate BIA formulas against live `DrTrust 360` outputs across controlled trials
- [ ] Implement full `src/protocol/`, `src/device/`, and multi-metric `src/algorithms/` with fixture-based tests

## P5 — Phase 6: Independent Implementation & End-to-End Pipeline (Foundation Ready)
- [x] Implement initial `src/models/` (`UserProfile`, `RawScaleMeasurement`, `BodyCompositionResult`) & verified Java helpers in `src/algorithms/`
- [x] Create `run_investigation.ps1` automation entry point
- [x] Write `tests/protocol/test_ble_capture_export.py` (with immutable binary fixture) & `tests/algorithms/test_scale_algorithms.py`
- [ ] Add live `SSW526` packet decoder, Bleak client controller (`src/device/`), local storage (`src/storage/`), and CLI (`src/application/`) once wire protocol & BIA formulas are confirmed

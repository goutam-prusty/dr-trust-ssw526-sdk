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

## P2 — Phase 2: BLE Protocol Discovery & Toolkit (Advertisement Verified; Raw ATT Capture Pending)
- [x] Document preliminary SSW526 BLE protocol in `docs/bluetooth-protocol/PROTOCOL.md` with evidence levels
- [x] Build `tools/ble/` Bleak toolkit (`ble_device.py`, `scan_devices.py`, `inspect_gatt.py`, `capture_session.py`, `export_capture.py`)
- [x] Capture live `SSW526` BLE advertisement (`AA:BB:CC:DD:EE:FF`, `0000ffb0`, company ID `10156 = 0x27AC` -> `ac 27 ff ee dd cc bb aa 01`) in `captures/advertisements/scan_20261125_094940.json`
- [ ] **[User Action Required]** Step onto `SSW526` while running `python tools/ble/capture_session.py AA:BB:CC:DD:EE:FF --duration 25` (or with Android HCI Full snoop enabled) to capture raw wire ATT/GATT frames

## P3 — Phase 3: Android Runtime & Split Native Library Analysis (Protocol & BFA Verified Against Live Weigh-In)
- [x] Create `tools/instrumentation/collect_device_info.ps1`, `capture_logcat.ps1`, `pull_split_apks.ps1`, and `collect_bt_snoop.ps1`
- [x] Connect Android phone `SM-A556E` via USB Debugging and confirm BLE permissions (`ACCESS_FINE_LOCATION`, `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`, `BLUETOOTH_ADVERTISE`)
- [x] Pull base + `arm64-v8a` / `en` / `xxhdpi` split APKs from phone (`input/apk/device_pull/`) and extract all 13 `arm64-v8a` `.so` libraries unchanged
- [x] Map all JNI exports (`jni_mapping.json`), disassemble `libICBleProtocol.so` (`ICBleScale27Protocol`) & `libICBodyFatAlgorithms.so`, recover 14-input / 77-output structs, and build working Unicorn ARM64 harness (`tools/decoding/native_bfa_harness.py`) + passive Icomon decoder (`tools/ble/icomon_adv_decoder.py`)
- [x] Parse Samsung `BTSNOOP_LOG_SUMMARY` (`6,990` records -> verified `0` ACL/ATT payloads under default filtering) and correlate live `bugreport` runtime `ICMeasureStepMeasureOver` weigh-in (`106.1 kg`, `imp=513.0`, `WLA03`) bit-for-bit with `native_bfa_harness.py`
- [ ] **[User Action Required]** Enable `Enable Bluetooth HCI snoop log -> Enabled (All packets)` in Developer Options on `SM-A556E` (toggle BT OFF/ON), weigh in on `SSW526` in `Dr Trust 360`, and re-run `collect_bt_snoop.ps1 -CaptureBugreport`

## P4 — Phase 4 & 5: Protocol & Body-Composition Reconstruction (Complete; Pending Live Windows Raw Fixture)
- [x] Decode exact `SSW526` (`Scale27`, `ver=106`) TX/RX wire framing from `libICBleProtocol.so` (`src/protocol/ssw526_codec.py`, including `0xD0`, `0xD1`, `0xDF`, `0xD5`, `0xD6`, `0xD7`)
- [x] Validate native BIA engine against live `DrTrust 360` outputs (`ICBFATypeWLA03`, `alg_type=2`)
- [x] Implement dedicated `SSW526` capture & decode CLI (`tools/ble/ssw526_capture_decode.py`), Bleak device controller (`src/device/ssw526_client.py`), and end-to-end `python -m src.application.measure --device SSW526` CLI (`src/application/measure.py`)
- [x] Add automated offline replay & pipeline tests (`tests/application/test_measure_pipeline.py`)
- [ ] **[User Physical Scale Action]** Run `python -m src.application.measure --device SSW526` while stepping onto `SSW526` (with `Dr Trust 360` disconnected) and archive real binary wire fixtures into `tests/fixtures/`

## P5 — Phase 6: Independent Implementation & End-to-End Pipeline
- [x] Implement `src/models/`, `src/protocol/`, `src/device/`, `src/algorithms/`, and `src/application/measure.py`
- [x] Create `run_investigation.ps1` automation entry point
- [x] Write comprehensive unit & pipeline tests (`24` tests passing across `tests/algorithms/`, `tests/protocol/`, `tests/application/`)
- [ ] Verify live physical `measure --device SSW526` run directly over Windows Bleak and optionally add local SQLite history storage (`src/storage/`)

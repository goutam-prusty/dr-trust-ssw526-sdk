# Prioritized TODO

## P0 — Repository & Environment Foundation (Automated)
- [ ] Create full directory hierarchy (`input/`, `analysis/`, `tools/`, `src/`, `tests/`, `docs/`, `captures/`)
- [ ] Move `DrTrust 360.apk` into `input/apk/DrTrust 360.apk` and verify SHA-256 unchanged
- [ ] Initialize Git repository (`git init`) and make clean initial commit (without proprietary APK)
- [ ] Create `tools/setup/check_environment.ps1`, `tools/setup/install_dependencies.ps1`, `tools/setup/check_android_device.ps1`
- [ ] Install Java JDK 21, JADX, Apktool, Python `bleak` and `pytest` (and optionally Wireshark/Frida if available without admin or note requirements)

## P1 — Phase 1: Static APK Analysis (Automated)
- [ ] Extract full APK metadata, manifest, permissions, components, assets, and strings into `analysis/`
- [ ] Decompile APK with JADX (`analysis/jadx/`) and decode with Apktool (`analysis/apktool/`)
- [ ] Identify all BLE SDKs, scale device models (search `526`, `SSW526`, `W526`, `Legend`, BLE UUIDs, device name prefixes)
- [ ] Map every Bluetooth entry point (`BluetoothGattCallback`, `ScanCallback`, `BluetoothLeScanner`, vendor SDKs)
- [ ] Generate JSON inventories in `analysis/bluetooth/`, `analysis/algorithms/`, `analysis/apk-metadata/`
- [ ] Locate body-composition calculation classes, formulas, coefficients, and remote API calls

## P2 — Phase 2: BLE Protocol Discovery & Toolkit (Automated + Physical Scale)
- [ ] Document preliminary SSW526 BLE protocol in `docs/bluetooth-protocol/PROTOCOL.md` with evidence levels
- [ ] Implement `tools/ble/` suite (`ble_device.py`, `scan_devices.py`, `inspect_gatt.py`, `capture_session.py`, `export_capture.py`)
- [ ] **[User Action Later]** Turn on / step onto Dr Trust Legend 526 (`SSW526`) to capture live BLE advertisements and GATT services

## P3 — Phase 3: Android Runtime Verification (Requires User Phone)
- [ ] **[User Action Later]** Connect Android phone via USB with USB Debugging enabled
- [ ] Create `tools/instrumentation/collect_device_info.ps1` and `tools/instrumentation/capture_logcat.ps1`
- [ ] Capture `adb logcat` and optionally Bluetooth HCI snoop log during live DrTrust 360 scale measurement

## P4 — Phase 4 & 5: Body-Composition Algorithm Reconstruction & Validation
- [ ] Extract and verify exact calculation pipeline (scale vs APK vs cloud)
- [ ] Build experimental measurement dataset and comparison script (`tests/` & `tools/decoding/`)
- [ ] Validate reconstructed Python formulas against DrTrust 360 outputs across repeated trials

## P5 — Phase 6: Independent Implementation & End-to-End Pipeline
- [ ] Implement `src/protocol/`, `src/models/`, `src/algorithms/`, `src/device/`, `src/storage/`, and CLI
- [ ] Create `run_investigation.ps1` single entry-point automation script
- [ ] Write unit tests with immutable binary fixtures in `tests/`

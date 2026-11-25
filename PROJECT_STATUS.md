# Project Status

**Last Updated**: 2026-11-25 08:48 (+05:30)  
**Current Phase**: Phase 1 Complete -> Ready for Live Physical `SSW526` BLE Capture & ADB Phone Inspection (Phases 2–4)

## Completed Tasks

- [x] Initialized Git repository and committed baseline + tooling scaffolding
- [x] Moved original `DrTrust 360.apk` unchanged to `input/apk/DrTrust 360.apk` (`172,193,263` bytes, SHA-256 `2C9B5D85F7B682E161C7EE5571D9504EA741B29219E081F87685D0CF9E7BDEDC`)
- [x] Verified and installed dependencies (`tools/setup/install_dependencies.ps1`, `tools/setup/check_environment.ps1`): JDK 21, JADX `1.5.7`, Apktool `3.0.3`, Python `3.12.10`, `bleak 3.1.0`, `pytest 9.2.0`, `androguard`, `apkInspector`, `adb`
- [x] Executed full Phase 1 static analysis (`extract_apk_inventory.py`, `decompile_apk.ps1`, `analyze_dex_details.py`, `generate_inventories.py`):
  - Generated JSON inventories: `analysis/apk-metadata/components_inventory.json`, `analysis/bluetooth/ble_inventory.json`, `analysis/strings/api_endpoints.json`, `analysis/algorithms/algorithms_inventory.json`
  - Confirmed `SSW526` (`SCALE526`) uses `BluetoothConnectionProvider.ICOMON` (`cn.icomon.icdevicemanager.ICDeviceManager`, `IcomonRepositoryImp`)
  - Confirmed `base.apk` (`requiredSplitTypes="base__abi,base__density"`) delegates protocol framing to `libICBleProtocol.so` and BIA math to `libICBodyFatAlgorithms.so` (located in the installed ABI split APK on device), while remote API `POST scale/reading/add` (`https://api.drtrust360.com/`) performs sync only
- [x] Built Python Bleak toolkit (`tools/ble/`) and verified passive BLE scanning on Windows host (`Realtek Wireless Bluetooth Adapter`)
- [x] Built ADB diagnostics (`tools/setup/check_android_device.ps1`, `tools/instrumentation/{collect_device_info.ps1,capture_logcat.ps1}`)
- [x] Authored evidence-tagged docs: `docs/bluetooth-protocol/PROTOCOL.md`, `docs/architecture/APP_ARCHITECTURE.md`, `docs/reverse-engineering/STATIC_ANALYSIS_PHASE1.md`
- [x] Implemented typed models (`src/models/`) and directly-observed Java helpers (`src/algorithms/`) with 9/9 passing `pytest` unit tests (including immutable binary fixture `tests/fixtures/synthetic_ble_frames.bin`) and verified `run_investigation.ps1 -SkipDecompile` (exit code 0)

## Outstanding Tasks / Blocked on Physical Hardware

- [ ] **Physical Scale BLE Capture**: Wake/step on Dr Trust Legend 526 (`SSW526`, S/N `W52625020515735`) near the Windows laptop to capture live BLE advertisements (`tools/ble/scan_devices.py`) and GATT structure/notifications (`tools/ble/inspect_gatt.py`, `tools/ble/capture_session.py`)
- [ ] **Android Phone ADB & Split Native Libraries**: Connect Android phone via USB debugging (`tools/setup/check_android_device.ps1`, `tools/instrumentation/collect_device_info.ps1`), pull installed ABI split APK (`libICBleProtocol.so`, `libICBodyFatAlgorithms.so`), and capture `logcat` + Bluetooth HCI snoop during a live `DrTrust 360` weigh-in
- [ ] Decode exact `SSW526` packet framing and reconstruct native multi-metric BIA equations in `src/protocol/`, `src/algorithms/`, `src/device/`, `src/storage/`, and CLI (`src/application/`)
- [ ] Validate independent implementation against real `DrTrust 360` + `SSW526` repeated measurements

## Current Blockers

- **Physical `SSW526` Scale**: Scale must be woken up / stepped on nearby so BLE advertisements and GATT services can be observed live.
- **Android Phone (`adb`)**: `adb devices -l` reports no connected Android device yet. Optional Windows tools (`ghidra`, `frida`, `wireshark`) are not currently installed; native `.so` disassembly / pcap inspection can either install them or use alternative ELF/pcap parsers once the split APK / HCI snoop is obtained.

## Next Actions

1. Connect Android phone via USB with USB Debugging enabled (and optionally enable Bluetooth HCI snoop log in Developer Options).
2. Run passive BLE scan (`python tools/ble/scan_devices.py --timeout 15`) while stepping onto the `SSW526` scale.
3. Capture live `DrTrust 360` measurement logs + pull the installed split APKs containing `libICBleProtocol.so` and `libICBodyFatAlgorithms.so`.

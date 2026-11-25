# Project Status

**Last Updated**: 2026-11-25 09:16 (+05:30)  
**Current Phase**: Phase 3 Native Preparation Complete -> Waiting on BT HCI Snoop Setting & Live Physical `SSW526` Weigh-In

## Completed Tasks

- [x] Initialized Git repository and committed baseline + tooling scaffolding
- [x] Moved original `DrTrust 360.apk` unchanged to `input/apk/DrTrust 360.apk` (`172,193,263` bytes, SHA-256 `2C9B5D85F7B682E161C7EE5571D9504EA741B29219E081F87685D0CF9E7BDEDC`)
- [x] Verified and installed dependencies (`tools/setup/install_dependencies.ps1`, `tools/setup/check_environment.ps1`, plus `pyelftools 0.33`, `capstone 5.0.9`, `unicorn 2.1.4`): JDK 21, JADX `1.5.7`, Apktool `3.0.3`, Python `3.12.10`, `bleak 3.1.0`, `pytest 9.2.0`, `androguard`, `apkInspector`, `adb`
- [x] Executed full Phase 1 static analysis (`extract_apk_inventory.py`, `decompile_apk.ps1`, `analyze_dex_details.py`, `generate_inventories.py`):
  - Generated JSON inventories: `analysis/apk-metadata/components_inventory.json`, `analysis/bluetooth/ble_inventory.json`, `analysis/strings/api_endpoints.json`, `analysis/algorithms/algorithms_inventory.json`
  - Confirmed `SSW526` (`SCALE526`) uses `BluetoothConnectionProvider.ICOMON` (`cn.icomon.icdevicemanager.ICDeviceManager`, `IcomonRepositoryImp`)
- [x] **Detected connected Android phone & pulled split APKs**: `samsung SM-A556E` (`RZCY50G1ZCF`, Android `17`, `SDK 37`, `arm64-v8a`) connected via ADB; pulled `base.apk`, `split_config.arm64_v8a.apk`, `split_config.en.apk`, `split_config.xxhdpi.apk` into gitignored `input/apk/device_pull/`
- [x] **Extracted & analyzed all 13 `arm64-v8a` native `.so` libraries** (`analyze_native_elf.py`, `inspect_icomon_natives.py`, `extract_native_structs_and_plt.py`, `inspect_native_wsl.sh`):
  - Mapped all `1,644` JNI exports (`analysis/native-libraries/jni_mapping.json`) and generated full ARM64 annotated disassembly reports (`analysis/native-libraries/reports/`)
  - Disassembled `libICBleProtocol.so` (`1.1.0_build_615_122fd14_20260907110553`) and `libICBodyFatAlgorithms.so`, recovering exact `0x118`-byte input and 77-field `0x24c`-byte result struct layouts, `algType=1` (`WLA02`/`ICBodyFatAlgorithmInter`) default dispatch, `0xAC`/`0xCA` AD classification, XOR/5-bit RX verification, and `splitData` TX checksums
- [x] **Built & verified independent Unicorn ARM64 native calculation harness (`tools/decoding/native_bfa_harness.py`)**: executes `libICBodyFatAlgorithms.so` directly on Windows (`calc_full` + all 11 scalar `get*` entry points across multiple `algType`s and weight-only fallback) with passing `tests/algorithms/test_native_harness.py`
- [x] Built Python Bleak toolkit (`tools/ble/`, plus `tools/ble/icomon_adv_decoder.py`) and ADB helper scripts (`tools/instrumentation/{pull_split_apks.ps1,collect_bt_snoop.ps1}`)
- [x] Authored evidence-tagged docs: `docs/reverse-engineering/NATIVE_ANALYSIS_PHASE3.md`, updated `docs/bluetooth-protocol/PROTOCOL.md`, `APP_ARCHITECTURE.md`, `STATIC_ANALYSIS_PHASE1.md`
- [x] Passing `pytest` suite covering models, Java math helpers, BLE capture serialization, Icomon AD/frame decoder, and Unicorn ARM64 native engine

## Outstanding Tasks / Blocked on Physical Hardware & Phone Setting

- [ ] **Enable Android BT HCI Snoop Log (User Action on Phone)**: Currently disabled (`settings/secure bluetooth_hci_log = null` on `SM-A556E`). Enable `Enable Bluetooth HCI snoop log` in Developer Options and toggle Bluetooth OFF/ON.
- [ ] **Live Physical `SSW526` Weigh-In & Capture**: Step onto `SSW526` (S/N `W52625020515735`) to capture passive advertisements (`tools/ble/scan_devices.py`), GATT tables/notifications (`tools/ble/inspect_gatt.py`, `capture_session.py`), and Android `btsnoop_hci.log` (`tools/instrumentation/collect_bt_snoop.ps1 -CaptureBugreport`) + `logcat` during a real `DrTrust 360` weigh-in.
- [ ] Pin exact wire `ICBleProtocolVer` and decode captured live notifications (`weight_kg`, `imp`, flags) in `src/protocol/` and `src/device/`, then validate end-to-end BIA outputs against `DrTrust 360`.

## Current Blockers

- **Physical `SSW526` Scale**: Scale must be woken up / stepped on nearby so BLE advertisements and GATT services can be observed live.
- **Android Phone (`adb`)**: `adb devices -l` reports no connected Android device yet. Optional Windows tools (`ghidra`, `frida`, `wireshark`) are not currently installed; native `.so` disassembly / pcap inspection can either install them or use alternative ELF/pcap parsers once the split APK / HCI snoop is obtained.

## Next Actions

1. Connect Android phone via USB with USB Debugging enabled (and optionally enable Bluetooth HCI snoop log in Developer Options).
2. Run passive BLE scan (`python tools/ble/scan_devices.py --timeout 15`) while stepping onto the `SSW526` scale.
3. Capture live `DrTrust 360` measurement logs + pull the installed split APKs containing `libICBleProtocol.so` and `libICBodyFatAlgorithms.so`.

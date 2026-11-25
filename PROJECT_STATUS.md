# Project Status

**Last Updated**: 2026-11-25 10:15 (+05:30)  
**Current Phase**: Phase 4 Live Hardware Validation Partially Verified (Live Advertisement + GATT Explore Handles + Live Weigh-In/BFA Bit-Exact Match Complete; Full Unfiltered HCI ATT Payload / Bleak GATT Capture Pending)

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
  - Disassembled `libICBleProtocol.so` (`1.1.0_build_615_122fd14_20260907110553`, `ICBleScale27Protocol`) and `libICBodyFatAlgorithms.so`, recovering exact `0x118`-byte input and 77-field `0x24c`-byte result struct layouts and Big-Endian `MStreamBuffer` wire codecs
- [x] **Captured Live `SSW526` Advertisement & Identified Exact Protocol**:
  - Physical `SSW526` (`80:F4:16:BA:3A:90`) captured in `captures/advertisements/scan_20261125_094940.json` advertising `0000ffb0-0000-1000-8000-00805f9b34fb` + Bleak manufacturer data `{"10156": "90 3a ba 16 f4 80 01"}` (`0x27AC` LE -> `ac 27 90 3a ba 16 f4 80 01`)
  - Identified protocol version: `proto_major=2`, `device_subtype=7` -> `ICWeightScale27Worker` -> **`ICBleProtocolVerScaleNew2` (`106`)** (`ICBleScale27Protocol`)
- [x] **Correlated Live GATT Sequence & Physical Weigh-In Bit-for-Bit**:
  - Extracted & parsed Samsung `BTSNOOP_LOG_SUMMARY` (`6,990` records, confirmed `0` ACL/ATT packets under default `INIT_gd_hal_snoop_logger_filtering=true`) + Android `logcat` from `bugreport_20261125_095058.zip`
  - Confirmed live GATT handle table (`0x1..0x7` `1800`, `0x8..0xb` `1801`, `0xc..0x11` `0000ffb0` with `0000ffb2` Notify at `0xe` and `0000ffb1` Write at `0x11`), MTU `247`, `length=20` writes, and `ICMeasureStepMeasureOver` live weigh-in (`106050 g` -> `106.1 kg`, `imp=513.0 ohm`, `ICBFATypeWLA03`, `alg_type=2`)
  - Validated `tools/decoding/native_bfa_harness.py` (`libICBodyFatAlgorithms.so`) against Dr Trust 360's live `ICMeasureStepMeasureOver` output to bit-exact IEEE-754 float parity (`delta = 0.0` across all body composition metrics)
- [x] **Implemented Independent `Scale27` Wire Codec (`src/protocol/ssw526_codec.py`)** + upgraded `tools/ble/icomon_adv_decoder.py`, `tools/decoding/parse_samsung_btsnoop.py`, `tools/instrumentation/collect_bt_snoop.ps1`, and added `21` passing unit & live-capture regression tests in `tests/`

## Outstanding Live Capture Task

- [ ] **Capture Unfiltered Raw ATT Notification & Write Hex Payloads from Physical `SSW526`**:
  - Default Samsung `BTSNOOP_LOG_SUMMARY` (`bluetooth_btsnoop_default_mode = empty`, `INIT_gd_hal_snoop_logger_filtering = true`) strips ACL/ATT payloads (`0` ATT packets in `btsnoop_20261125_095058.log`).
  - To capture actual wire hex bytes on handles `0x000e` (`0000FFB2`) and `0x0011` (`0000FFB1`):
    1. On `SM-A556E`, open **Settings -> Developer options -> Enable Bluetooth HCI snoop log -> Enabled (All packets)**, toggle Bluetooth OFF/ON, perform a weigh-in in `Dr Trust 360`, and run `tools/instrumentation/collect_bt_snoop.ps1 -CaptureBugreport`; **OR**
    2. Run `python tools/ble/capture_session.py 80:F4:16:BA:3A:90 --duration 25` from Windows while stepping onto `SSW526`.

## Next Actions

1. Obtain unfiltered raw ATT notification & write frames from physical `SSW526` during a weigh-in.
2. Decode captured raw ATT frames directly with `src/protocol/ssw526_codec.py` and archive a sanitized wire fixture in `tests/fixtures/`.
3. Implement `src/device/` + `src/application/` standalone Bleak controller for end-to-end open weigh-ins.

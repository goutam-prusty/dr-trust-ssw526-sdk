# Project Status

**Last Updated**: 2026-11-25 10:22 (+05:30)  
**Current Phase**: Phase 5 Independent Windows Bleak Pipeline Implemented (`SSW526DeviceController`, `ssw526_capture_decode.py`, `python -m src.application.measure --device SSW526`; Live Physical Step-On Bleak Capture Pending)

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
  - Physical `SSW526` (`AA:BB:CC:DD:EE:FF`) captured in `captures/advertisements/scan_20261125_094940.json` advertising `0000ffb0-0000-1000-8000-00805f9b34fb` + Bleak manufacturer data `{"10156": "ff ee dd cc bb aa 01"}` (`0x27AC` LE -> `ac 27 ff ee dd cc bb aa 01`)
  - Identified protocol version: `proto_major=2`, `device_subtype=7` -> `ICWeightScale27Worker` -> **`ICBleProtocolVerScaleNew2` (`106`)** (`ICBleScale27Protocol`)
- [x] **Correlated Live GATT Sequence & Physical Weigh-In Bit-for-Bit**:
  - Extracted & parsed Samsung `BTSNOOP_LOG_SUMMARY` (`6,990` records, confirmed `0` ACL/ATT packets under default `INIT_gd_hal_snoop_logger_filtering=true`) + Android `logcat` from `bugreport_20261125_095058.zip`
  - Confirmed live GATT handle table (`0x1..0x7` `1800`, `0x8..0xb` `1801`, `0xc..0x11` `0000ffb0` with `0000ffb2` Notify at `0xe` and `0000ffb1` Write at `0x11`), MTU `247`, `length=20` writes, and `ICMeasureStepMeasureOver` live weigh-in (`106050 g` -> `106.1 kg`, `imp=513.0 ohm`, `ICBFATypeWLA03`, `alg_type=2`)
  - Validated `tools/decoding/native_bfa_harness.py` (`libICBodyFatAlgorithms.so`) against Dr Trust 360's live `ICMeasureStepMeasureOver` output to bit-exact IEEE-754 float parity (`delta = 0.0` across all body composition metrics)
- [x] **Implemented Independent `Scale27` Wire Codec (`src/protocol/ssw526_codec.py`)** (Big-Endian `MStreamBuffer`, `0xD0` time/user config, `0xD1` paired user list, `0xDF` reply/wakeup, `0xD5` weight with `kg_div > 2 -> precision_kg = 1` + `ROUND_HALF_UP`, `0xD6` ADC/impedance, `0xD7` HR/other)
- [x] **Implemented Direct Windows Bleak Measurement Pipeline (`24` passing tests)**:
  - Dedicated capture & decode CLI: `tools/ble/ssw526_capture_decode.py`
  - Async Bleak GATT controller & state machine: `src/device/ssw526_client.py` (`SSW526DeviceController`, `Scale27MeasurementSession`, verified `0xD1`/`0xD0`/`0xDF` sequencing from `ICWeightScale27Worker`)
  - End-to-end measurement & BIA CLI: `python -m src.application.measure --device SSW526` (`src/application/measure.py`, supporting both live Bleak weigh-in and `--replay` deterministic offline decoding)
  - Confirmed from `SM-A556E` `dumpsys bluetooth_manager` that `SSW526` uses unencrypted / unbonded LE GATT (`Pairing Algorithm: N/A`, `Encryption status: N/A`) with no background phone lock once `Dr Trust 360` is closed

## Remaining Live Windows Weigh-In Capture Objective

- [ ] **Execute Live Windows Physical Weigh-In Verification**:
  1. Ensure `Dr Trust 360` on the phone is closed (or phone Bluetooth is OFF so Android doesn't race the connection), step onto `SSW526` (`AA:BB:CC:DD:EE:FF`), and run either:
     - `python tools/ble/ssw526_capture_decode.py --init --correlate` (raw capture `.json`/`.csv`/`.bin` + live decode), **OR**
     - `python -m src.application.measure --device SSW526 --height 167 --age 23 --sex 1` (end-to-end report).
  2. Archive a sanitized real wire `.bin`/`.json` fixture from the live Bleak session into `tests/fixtures/` and confirm zero deviations.

# Dr Trust Legend 526 (SSW526) — Preliminary BLE Protocol Specification

**Device Under Test**: Dr Trust Legend 526 (`SSW526`, S/N `<SSW526_SERIAL>`)  
**Companion App**: DrTrust 360 (`com.nurecausa.drtrustscaleconnect` v7.4.9, `versionCode=190`)  
**SHA-256 of Reference APK**: `2C9B5D85F7B682E161C7EE5571D9504EA741B29219E081F87685D0CF9E7BDEDC`  

Every protocol claim in this document is annotated with an evidence level:
- **[Confirmed]**: Directly observed in APK bytecode/resources or live device capture.
- **[Strongly Inferred]**: Supported by multiple independent static/code clues, awaiting live validation.
- **[Hypothesis]**: Plausible based on SDK family behavior, not yet observed on physical `SSW526`.
- **[Unknown]**: Not recoverable from `base.apk` alone; requires live scan/GATT capture and/or ABI split `.so` analysis.

---

## 1. SDK Assignment & Connection Provider

| Aspect | Value / Behavior | Evidence Level | Provenance |
|---|---|---|---|
| Device enum & name | `BluetoothScaleDeviceType.SCALE526` (`bluetoothName="SSW526"`, `friendlyName="DrTrust - Smart Scale 526"`, `shortName="526"`) | **[Confirmed]** | [BluetoothScaleDeviceType.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/models/scale/BluetoothScaleDeviceType.java#L21) |
| BLE Stack Provider | `BluetoothConnectionProvider.ICOMON` (`cn.icomon.icdevicemanager.ICDeviceManager`) | **[Confirmed]** | [BluetoothScaleDeviceType.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/models/scale/BluetoothScaleDeviceType.java#L21), [IcomonRepositoryImp.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/repository/scale/IcomonRepositoryImp.java) |
| App ViewModel scan matching | Matches `ICScanDeviceInfo.name` case-insensitively to `"SSW526"`; routes connection through `connectTo509v2Device` -> `icomonRepository.connectToDevice(...)` | **[Confirmed]** | [SmartScaleMainViewModel$_scannedBluetoothDeviceList$1.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/p100ui/activities/smartScale/SmartScaleMainViewModel$_scannedBluetoothDeviceList$1.java), [SmartScaleMainViewModel.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/p100ui/activities/smartScale/SmartScaleMainViewModel.java#L2389-L2400), [SmartScaleMainViewModel.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/p100ui/activities/smartScale/SmartScaleMainViewModel.java#L3148-L3244) |
| Non-applicable SDKs | `AI_FIT` (`aicare.net.cn` / `WBYService`) only handles `SWAN` (505/509 v1); `SENSUN` (`com.senssun.ssble`) only handles 519/521 | **[Confirmed]** | [BluetoothScaleDeviceType.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/models/scale/BluetoothScaleDeviceType.java#L13-L16) |

---

## 2. BLE Advertisement & Device Discovery

1. **Scan Service UUID Filters [Confirmed]**:  
   `ICDeviceManager` registers four 128-bit Bluetooth SIG base UUIDs with `ICConfigManager` ([ICDeviceManager.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/ICDeviceManager.java#L148-L152)):
   - `0000FFB0-0000-1000-8000-00805F9B34FB`
   - `0000FEB0-0000-1000-8000-00805F9B34FB`
   - `0000C0FF-0000-1000-8000-00805F9B34FB`
   - `0000180D-0000-1000-8000-00805F9B34FB` (Heart Rate Service, shared SDK scanner filter)
2. **Advertisement Parsing [Confirmed]**:  
   `ICDeviceManager.getScanResult` ([ICDeviceManager.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/ICDeviceManager.java#L680-L755)) and `ICBleHandler.onDiscoverPeripheral` parse AD records using `ICScanRecord` (`0x02/0x03` 16-bit Service UUIDs, `0x09` Local Name, `0x16` Service Data, `0xFF` Manufacturer Data).
   - Special manufacturer headers handled include `0xAC` (`-84`) / `0xCA` (`-54`), dual-manufacturer-record packets (promoting index `1` and injecting `0000FFB0-...`), `PPlusOTA`, `wliot.` (`FE95`), and `CMB` prefixes.
3. **Target `SSW526` Advertisement Payload [Confirmed]**:  
   Observed live from physical `SSW526` (`AA:BB:CC:DD:EE:FF`, RSSI `-54`) in [scan_20261125_094940.json](file:///d:/dr-trust-reverse-engineering/captures/advertisements/scan_20261125_094940.json):
   - Local Name: `"SSW526"`
   - Service UUID: `0000ffb0-0000-1000-8000-00805f9b34fb`
   - Bleak Manufacturer Data: `{"10156": "ff ee dd cc bb aa 01"}` (`10156 = 0x27AC` LE -> reconstructed AD payload `ac 27 ff ee dd cc bb aa 01`)
   - Decoded fields: magic `0xAC`, flags `0x27` (`Connect`, `proto_major=2`, `device_subtype=7`), reversed MAC `AA:BB:CC:DD:EE:FF`, `protocol_ver=1` -> **`ICWeightScale27Worker` / `ICBleProtocolVerScaleNew2` (`106`)**.

---

## 3. Live GATT Profile (`SSW526` / `ICWeightScale27Worker`)

Observed live in Android `bta_gattc_display_explore_record` on `SM-A556E` (MTU negotiated `247`):

| Handle(s) | UUID | Properties / Role | Evidence Level |
|---|---|---|---|
| `0x0001..0x0007` | `00001800-...` | Generic Access (`2a01` Read `0x03`, `2a00` Read `0x05`, `2a04` Read `0x07`) | **[Confirmed Live]** |
| `0x0008..0x000B` | `00001801-...` | Generic Attribute (`2a05` Indicate `0x0a`, CCCD `2902` at `0x0b`) | **[Confirmed Live]** |
| `0x000C..0x0011` | `0000FFB0-0000-1000-8000-00805F9B34FB` | Primary Icomon vendor service | **[Confirmed Live]** |
| decl `0x000D`, val `0x000E` | `0000FFB2-0000-1000-8000-00805F9B34FB` | Notify (`prop=0x10`) | **[Confirmed Live]** |
| decl `0x0010`, val `0x0011` | `0000FFB1-0000-1000-8000-00805F9B34FB` | Write (`prop=0x08`) | **[Confirmed Live]** |
| `0x0000180A-...` | Device Information Service (optional) | Not present in `SSW526` `0x01..0x11` explore table; skipped cleanly by `ICWeightScale27Worker` | **[Confirmed Live]** |

*(Full `Scale27` TX `0xD0`/`0xDF` and RX `0xD5`/`0xD6`/`0xD7` Big-Endian `MStreamBuffer` wire codec derived from `libICBleProtocol.so` is implemented in [ssw526_codec.py](file:///d:/dr-trust-reverse-engineering/src/protocol/ssw526_codec.py). Live Samsung `BTSNOOP_LOG_SUMMARY` captured only filtered HCI control/scan records with `0` ACL/ATT packets, so raw ATT hex frames on handles `0x000e`/`0x0011` still await Full HCI snoop or Bleak GATT session capture.)*

---

## 4. Connection Lifecycle, Commands & Packet Encoding (`ICWeightScale27Worker` / `ver=106`)

1. **Non-Bonded Central Connectivity [Confirmed on Android Stack]**:
   - `dumpsys bluetooth_manager` confirms `SSW526` (`AA:BB:CC:DD:EE:FF`) uses unencrypted / unbonded BLE (`Pairing Algorithm LE: N/A`, `Encryption status LE: N/A`), and `DrTrust 360` closes its GATT client after each session (`REASON_UNREGISTER_CLIENT`), allowing Windows/Bleak to connect directly whenever `DrTrust 360` is disconnected.
2. **Initialization & Measurement Sequence in `ICWeightScale27Worker` [Confirmed in Java/Smali + Live Logs]** ([ICWeightScale27Worker.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/manager/worker/scale/ICWeightScale27Worker.java#L885-L1051)):
   - `getDeviceType()` for `Connect` + `deviceSubType = 7` evaluates to **`0x20 | 0x07 = 0x27`**.
   - Upon discovering service `0000FFB0-...` (`FFB1` Write `prop=0x08` -> write-with-response):
     1. Calls `setNotify(true, "0000FFB0-...", "0000FFB2-...")` (CCCD write `0x01 0x00`).
     2. Sleeps `50 ms`, transmits `updateUserList()` (`encodeData(opcode=2)` -> `0xD1` paired 7-byte user slot frames, if any user has `weight >= 1.0 kg`).
     3. Sleeps `50 ms`, transmits `updateInfo()` (`encodeData(opcode=1)` -> `0xD0` 20-byte time, UTC offset in 15-min units, unit, height, weight, age, sex, target weight, feature flags).
     4. Resends `updateInfo()` (`0xD0`) every `1.0 s` (up to `8` retries) until the first `FFB2` notification arrives (`_checkTimer` stopped on first packet).
     5. Upon receiving `0xD6` ADC/impedance frame, calculates body composition via `ICBodyFatAlgorithms.calc` (`ICBFATypeWLA03 = 2`) and sends `sendReplyCMD(0xD6)` (`0xDF`, `operate_type=4`, `reply_cmd=0xD6`).
3. **Wire Framing, Checksums & Big-Endian `MStreamBuffer` [Confirmed in `libICBleProtocol.so`]** ([ble_scale27_disasm.txt](file:///d:/dr-trust-reverse-engineering/analysis/native-libraries/reports/ble_scale27_disasm.txt), implemented in [ssw526_codec.py](file:///d:/dr-trust-reverse-engineering/src/protocol/ssw526_codec.py)):
   - **Endianness**: `MStreamBuffer` defaults `isLittleEndian = 0` (`0xa16e8`), so all multi-byte integers (`WriteShort`, `WriteInt`, `ReadShort`, `ReadInt`) are **Big-Endian**.
   - **TX `splitData` (`0x12c96c`)**: All `0xD0`/`0xD1`/`0xDF` commands are 20 bytes ending in `[cmd, sum(buf[2:19]) & 0xFF]`.
   - **RX `getProtocolData` (`0x12ca94`)**: When `(int8)buf[1] < 0`, skips 6 bytes at `[2:8]`, reads 18 bytes at `[8:26]`, and XORs all 18 bytes with `buf[1]`. When `(int8)buf[1] >= 0` (live `SSW526` `0xAC 0x27` 20-byte frames), reads `[2:20]` unencrypted. In both paths, `body[16]` is `cmd` (`0xD5`/`0xD6`/`0xD7`), `body[17]` holds `(unit << 5) | (sum(body[:17]) & 0x1F)`, and `body[15]` is the scale's protocol `alg_type` (`3` on `SSW526`).
   - **`0xD5` Weight Packing (`decodeWeightData`)**: 32-bit BE integer (`body[0:4]`) holds `weight_g = packed & 0x3FFFF`, `kg_div = (packed >> 18) & 7`, `lb_div = (packed >> 21) & 7`, `dianji` bit 24, `support_hr/ph/zx/temp` bits 25–28, `state` (stabilized) bit 31. Precision is `2 if kg_div <= 2 else 1` (`kg_div=3 -> 0.1 kg` `ROUND_HALF_UP`).

---

## 5. Algorithm Selection Mapping (`protocol alg_type` vs `ICBFAType` vs Native Dispatch)

1. **Three Distinct Enumerations**:
   - **Scale Protocol `alg_type` (`0xD5`/`0xD6` `body[15]`)**: `SSW526` transmits `3`.
   - **Android App Enum (`ICCommon.getBFAType(int)` -> `ICConstant.ICBFAType` -> `ICBodyFatAlgorithmsType`)**:
     - `ICWeightScale27Worker.java:539-543` reads `alg_type = 3` and calls `ICCommon.getBFAType(3)`, returning `ICBFATypeWLA03`, whose `.getValue()` is **`2`** (a `-1` offset from the `WLAxx` / protocol code).
     - If `alg_type == 0`, the app keeps `userInfo.bfaType` (default `ICCommon.getDefaultBFAType() = ICBFATypeWLA02 = 1`).
   - **Native `libICBodyFatAlgorithms.so` Dispatch (`ICBodyFatAlgorithm::calc` at `0x36e98`)**:
     - `algType = 1` (`ICBFATypeWLA02`, protocol `2`) -> `ICBodyFatAlgorithmInter::calc`
     - `algType = 2` (`ICBFATypeWLA03`, protocol `3`) -> `ICBodyFatAlgorithmN1::calc`
     - `algType = 3` (`ICBFATypeWLA04`, protocol `4`) -> `ICBodyFatAlgorithmN2::calc`
2. **Independent Measurement Pipeline**: Implemented in [ssw526_capture_decode.py](file:///d:/dr-trust-reverse-engineering/tools/ble/ssw526_capture_decode.py), [ssw526_client.py](file:///d:/dr-trust-reverse-engineering/src/device/ssw526_client.py), and [measure.py](file:///d:/dr-trust-reverse-engineering/src/application/measure.py) (`python -m src.application.measure --device SSW526`). Live Windows Bleak captures confirmed end-to-end `0xD5` + `0xD6` decoding and native BIA execution.

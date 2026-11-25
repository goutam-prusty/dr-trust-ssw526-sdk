# Dr Trust Legend 526 (SSW526) — Preliminary BLE Protocol Specification

**Device Under Test**: Dr Trust Legend 526 (`SSW526`, S/N `W52625020515735`)  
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
   Observed live from physical `SSW526` (`80:F4:16:BA:3A:90`, RSSI `-54`) in [scan_20261125_094940.json](file:///d:/dr-trust-reverse-engineering/captures/advertisements/scan_20261125_094940.json):
   - Local Name: `"SSW526"`
   - Service UUID: `0000ffb0-0000-1000-8000-00805f9b34fb`
   - Bleak Manufacturer Data: `{"10156": "90 3a ba 16 f4 80 01"}` (`10156 = 0x27AC` LE -> reconstructed AD payload `ac 27 90 3a ba 16 f4 80 01`)
   - Decoded fields: magic `0xAC`, flags `0x27` (`Connect`, `proto_major=2`, `device_subtype=7`), reversed MAC `80:F4:16:BA:3A:90`, `protocol_ver=1` -> **`ICWeightScale27Worker` / `ICBleProtocolVerScaleNew2` (`106`)**.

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

## 4. Connection Lifecycle, Commands & Packet Encoding

1. **Initialization Sequence in `ICWeightScaleNewWorker` [Confirmed in Worker]** ([ICWeightScaleNewWorker.smali](file:///d:/dr-trust-reverse-engineering/analysis/apktool/smali_classes4/cn/icomon/icdevicemanager/manager/worker/scale/ICWeightScaleNewWorker.smali#L4211-L4280)):
   - Checks `communication_type`: if `ICDeviceCommunicationTypeBroadcast`, stays in scan mode; otherwise initiates GATT connect.
   - Upon discovering service `0000FFB0-...`:
     1. Calls `setNotify(true, "0000FFB0-...", "0000FFB2-...")`.
     2. Sleeps `100 ms`.
     3. Calls `updateUnit(userInfo.weightUnit)` (`encodeData({"device_type": 0x20, "unit": weightUnit.getValue()}, opcode=4)` -> writes to `0000FFB1-...` with response).
     4. Calls `updateTime()`.
     5. Fires `ICWUploadEventTypeConnected`.
2. **Protocol Framing & Encryption / Checksums [Unknown — Native Code]**:
   - All low-level encoding/decoding in Icomon workers delegates via JNI to `cn.icomon.icbleprotocol.ICBleProtocol` (`System.loadLibrary("ICBleProtocol")`) ([ICBleProtocol.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icbleprotocol/ICBleProtocol.java)).
   - Supported `ICBleProtocolVer` values include `ICBleProtocolVerScale` (`100`), `BroadcastScale` (`101`), `BroadcastScaleBM15` (`102`), `ScaleAE` (`103`), `ScaleA4` (`104`), `ScaleNew` (`105`), `ScaleNew2` (`106`), `WeightGeneral` (`107`), `WeightGeneralV2` (`108`), `BalanceScale` (`109`).
   - Decoded notification maps inside `ICWeightScaleNewWorker` include packet type IDs (`package_type`: `0xA0`, `0xA4`, `0xA5`, `0xA6`, `0xA8`, `0xA9`, `0xAD`, `0xC0`, `0xC4`) containing weight fields (`weight_kg`, `weight_lb`, `weight_st`, `weight_g`, `precision_*`), `temperature`, `hr`, `adc`/`adc1`, `dianji` (electrode count), and `bfaType` ([ICWeightScaleNewWorker.smali](file:///d:/dr-trust-reverse-engineering/analysis/apktool/smali_classes4/cn/icomon/icdevicemanager/manager/worker/scale/ICWeightScaleNewWorker.smali#L183-L2565)).
3. **Native `libICBleProtocol.so` Framing & Advertisement Classification [Confirmed in Native Binary / Hypothesis for `SSW526`]**:
   - **Extracted Library**: `libICBleProtocol.so` (`arm64-v8a`, `1,886,056` B, SHA-256 `A3AEC3A3C8AEBC3B614F7E5ECA8526D270677243F92F40F3F6251CEABF4B8E7C`), `ICBleProtocolFactory::version()` = `"1.1.0_build_615_122fd14_20260907110553"`.
   - **Advertisement Classification (`ICBleHandler.java:888-895, 1047-1170` + [ICWorkerManager.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/manager/worker/ICWorkerManager.java#L355-L399))**:
     - If `FFB0` service UUID is present and 16-byte mfg data has `mfg[14] == 0xAC && mfg[15] == 0x26`, `ICBleHandler` permutes `[14:16] + [8:14] + [0:8]`.
     - Byte `0` is `0xAC` or `0xCA`; Byte `1` bit 7 selects `Connect` (`0`) vs `Broadcast` (`1`), bits `6..4` (`proto_major`) and bits `3..0` (`device_subtype`) dispatch to `ICWeightScaleWoker` (`ver=100`, `major=0`), `ICWeightScaleNewWorker` (`ver=105`, `major=2, sub=0`), `ICWeightScaleA4Worker` (`ver=104`, `sub in {3..6}`), `ICWeightScale27Worker` (`ver=106`, `sub in {7,9,10}`), or `ICWeightScaleV3Worker` (`ver=107/108`, `sub in {8,11,12,13}`).
   - **TX Framing & Checksums (`ICBleScaleNewProtocol::splitData @ 0x173a6c`, `ICBleScaleProtocol::splitData @ 0x18027c`)**:
     - Outgoing `0xAC` packets append a 1-byte checksum `sum(buf[2:8]) & 0xFF` (verified against `encodeUnitData`: `AC <devType> FE 06 <unit> 00 CC <chk>`).
     - `ICBleScaleGeneralProtocol::checksum @ 0x14e3ac` sums bytes `0..min(16, len-1)` mod 256.
   - **RX Notification Verification (`ICBleScaleNewProtocol::getProtocolData @ 0x173ba0`)**:
     - Reads opcode `cmd = (int8)buf[1]`; when `cmd < 0`, skips 6 bytes, handles `0xA3`/`0xA5` 6-byte short vs 18-byte frames, XOR-deobfuscates body bytes with `(cmd & 0xFF)`, and checks `(sum(body[:-1]) & 0x1F) == (trailer & 0x1F)`.
     - Full protocol disassembly notes live in [NATIVE_ANALYSIS_PHASE3.md](file:///d:/dr-trust-reverse-engineering/docs/reverse-engineering/NATIVE_ANALYSIS_PHASE3.md). Live physical `SSW526` capture is still required to confirm which `ICBleProtocolVer` and AD payload hardware `W52625020515735` emits.

---

## 5. Measurement Data & Calculation Handoff

1. **What the Scale Transmits [Strongly Inferred from SDK]**:
   - Four-electrode Icomon scales transmit stabilized/live weight, unit/precision, electrode count, and raw bioelectrical impedance (`adc` / `imp` in Ohms, and optionally `hr` / `temperature` depending on hardware features). Notice `ICWeightScaleV3Worker` also parses a `calc_type` / `fun_open_imp` capability descriptor (`0xA1`/`0xAA`) ([ICWeightScaleV3Worker.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/manager/worker/scale/ICWeightScaleV3Worker.java#L477-L550)).
   - In `DrTrust 360`, `IcomonRepositoryImp` receives `ICWeightData` and, if `weightData.imp <= 0.0`, falls back to `552.0` before calling `reCalcBodyFatWithWeightData` (`ICBodyFatAlgorithms`) ([IcomonRepositoryImp.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/repository/scale/IcomonRepositoryImp.java#L736-L745)).
   - Furthermore, `IcomonRepositoryImp` populates `SSW526` (`"body_composition_scale_526"`) as a 4-electrode scale (`whr=0.0`, `smi=0.0`, segmental fields `0.0`), unlike `SSW527`/`532`/`533` ([ble_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/bluetooth/ble_inventory.json)).
2. **Next Required Evidence**:
   - Run `tools/ble/scan_devices.py` while stepping on `SSW526` to confirm advertisement MAC, local name, manufacturer payload, and service UUIDs.
   - Connect via `tools/ble/inspect_gatt.py` and `tools/ble/capture_session.py` to log actual GATT handles/properties/notifications.
   - Connect Android phone via ADB to pull the ABI split APK containing `libICBleProtocol.so` and `libICBodyFatAlgorithms.so`, plus capture `logcat` / BT HCI snoop during a live measurement.

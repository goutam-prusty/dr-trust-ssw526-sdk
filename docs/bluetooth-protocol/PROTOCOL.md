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
3. **Target `SSW526` Advertisement Payload [Unknown]**:  
   Exact advertised local name, RSSI/timing, service UUID list, manufacturer company ID, and whether `SSW526` is GATT-connected or broadcast-only have **not yet been observed** on the physical unit (`W52625020515735`). Live passive scanning with `tools/ble/scan_devices.py` is required.

---

## 3. GATT Profile Across Icomon Scale Workers

Static analysis of `cn/icomon/icdevicemanager/manager/worker/scale/` identified **14 scale workers** ([ble_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/bluetooth/ble_inventory.json)).  
Across the primary Icomon scale protocol workers (`ICWeightScaleWoker`, `ICWeightScaleNewWorker`, `ICWeightScale27Worker`, `ICWeightScaleA4Worker`, `ICWeightScaleV3Worker`, `ICWeightScaleBroadcastBM02Woker`), the core vendor service and characteristics are consistently defined as:

| Service / Characteristic UUID | Properties / SDK Role | Workers Observing This UUID | Evidence Level |
|---|---|---|---|
| `0000FFB0-0000-1000-8000-00805F9B34FB` | Primary vendor scale GATT service (`SERVICE_UUID`) | `Woker`, `NewWorker`, `27Worker`, `A4Worker`, `V3Worker`, `BM02Woker` | **[Confirmed in SDK]** / **[Hypothesis for SSW526]** |
| `0000FFB1-0000-1000-8000-00805F9B34FB` | Command Write characteristic (`CHARACTERISTICS_WRITE_UUID`) | `Woker`, `NewWorker`, `27Worker`, `A4Worker`, `V3Worker`, `BM02Woker` | **[Confirmed in SDK]** / **[Hypothesis for SSW526]** |
| `0000FFB2-0000-1000-8000-00805F9B34FB` | Packet Notification characteristic (`CHARACTERISTICS_NOTIFY_UUID`) | `Woker`, `NewWorker`, `27Worker`, `A4Worker`, `V3Worker`, `BM02Woker` | **[Confirmed in SDK]** / **[Hypothesis for SSW526]** |
| `0000FFB3-0000-1000-8000-00805F9B34FB` | `CHARACTERISTICS_READ_UUID` (`Woker`/`BM02`) or `CHARACTERISTICS_INDICATE_UUID` (`V3Worker`) | `Woker`, `V3Worker`, `BM02Woker` | **[Confirmed in SDK]** |
| `0000FFB4-0000-1000-8000-00805F9B34FB` | `CHARACTERISTICS_WRITE_WITHOUTRESP_UUID` | `V3Worker` | **[Confirmed in SDK]** |
| `0000FFB5-0000-1000-8000-00805F9B34FB` | `CHARACTERISTICS_WRITE_WITHUSER_UUID` | `V3Worker` | **[Confirmed in SDK]** |
| `0000180A-0000-1000-8000-00805F9B34FB` | Device Information Service (`2A23` MAC, `2A24` Model, `2A25` SN, `2A26` FW, `2A27` HW, `2A28` SW, `2A29` Manf) | `27Worker`, `V3Worker` | **[Confirmed in SDK]** |

*(Alternative non-`FFB0` Icomon workers exist in the SDK — e.g. `0000FFF0`+`181B` in `Shouba`/`Migu`, `6E400001` Nordic UART in `InbodyH20`, `0000FD7B` in `Wyze`, or pure BLE ad broadcast in `ICWeightScaleBroadcastWoker` — so physical GATT enumeration on `SSW526` is mandatory before assuming `FFB0`.)*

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
   - **Why binary framing is still `[Unknown]`**: `input/apk/DrTrust 360.apk` is an Android App Bundle `base.apk` (`requiredSplitTypes="base__abi,base__density"`), so `libICBleProtocol.so` is stored in the device's ABI split APK rather than inside `base.apk`.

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

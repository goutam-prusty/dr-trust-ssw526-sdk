# DrTrust 360 Application Architecture (Smart Scale Subsystem)

**Target App**: `com.nurecausa.drtrustscaleconnect` v7.4.9 (`versionCode=190`)  
**Evidence Basis**: Decompiled JADX sources ([analysis/jadx/](file:///d:/dr-trust-reverse-engineering/analysis/jadx)), decoded manifest/resources ([analysis/apktool/](file:///d:/dr-trust-reverse-engineering/analysis/apktool)), and structured inventories ([ble_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/bluetooth/ble_inventory.json), [api_endpoints.json](file:///d:/dr-trust-reverse-engineering/analysis/strings/api_endpoints.json), [algorithms_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/algorithms/algorithms_inventory.json)).

---

## 1. End-to-End SSW526 Measurement Pipeline

```mermaid
flowchart LR
    Scale["Dr Trust Legend 526 (SSW526)"] -->|BLE Adv / GATT FFB0| BleHandler["ICBleHandler & ICDeviceManager"]
    BleHandler -->|Raw bytes| ProtoJNI["ICBleProtocol (libICBleProtocol.so)"]
    ProtoJNI -->|weight, unit, imp/adc| Worker["Icomon Worker (ICWeightScale*Worker)"]
    Worker --> AlgMgr["ICAlgorithmManager.calc()"]
    AlgMgr -->|height, weight, age, sex, imp| AlgoJNI["ICBodyFatAlgorithms (libICBodyFatAlgorithms.so)"]
    AlgoJNI -->|76 BIA metrics| Repo["IcomonRepositoryImp"]
    Repo -->|SSW526 mapping + ConvertUtils.formatDouble| VM["SmartScaleMainViewModel"]
    VM -->|POST scale/reading/add| Cloud["api.drtrust360.com (Sync Only)"]
    Cloud -->|FatScaleContent| Realm["Realm DB (fat_scale_data)"]
```

---

## 2. Multi-Vendor Scale Routing

`BluetoothScaleDeviceType` maps 13 Dr Trust scale models across 3 underlying vendor BLE SDKs ([BluetoothScaleDeviceType.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/models/scale/BluetoothScaleDeviceType.java#L13-L26)):

1. **`ICOMON` (`cn.icomon.icdevicemanager`)**: `SSW526` (`SCALE526`), `SSW505`, `SSW509`, `AAA002`, `SSW525`, `SSW527`, `SSW532`, `SSW533`, `SSW530` (kitchen scale).
2. **`SENSUN` (`com.senssun.ssble`)**: `IF_B7` (`519`), `SCALE519`, `Scale521`.
3. **`AI_FIT` (`aicare.net.cn.iweightlibrary.wby.WBYService`)**: `SWAN` (`505/509` legacy).

Note that `SmartScaleMainViewModel.scanCallback` (Android `BluetoothLeScanner`) is only used for `SWAN` (`AI_FIT`); all `ICOMON` models including `SSW526` are discovered exclusively via `ICDeviceManager` / `ICBleHandler` ([SmartScaleMainViewModel$scanCallback$1$onScanResult$1.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/p100ui/activities/smartScale/SmartScaleMainViewModel$scanCallback$1$onScanResult$1.java)).

---

## 3. Where Calculations Execute (Verified Breakdown)

| Layer | Role | Status |
|---|---|---|
| **Scale Firmware (`SSW526`)** | Weight sensing & BIA impedance measurement (transmitted over BLE; exact raw vs precomputed fields pending live capture) | **[Strongly Inferred]** |
| **Native ABI Split (`libICBodyFatAlgorithms.so`)** | Core BIA equations: `native_calc`, `native_calc_other`, and 11 `native_get*` methods populating `ICBodyFatAlgorithmsResult` (76 fields) | **[Confirmed]** ([ICBodyFatAlgorithms.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/icomon/icbodyfatalgorithms/ICBodyFatAlgorithms.java)) |
| **Java SDK (`ICAlgorithmManager`, `ICCommon`)** | Computes truncated 1-decimal BMI (`ICCommon.ceil`), forwards `ICUserInfo` (`height`, `age`, `sex`, `peopleType`, `stanard`, `bfaType=WLA02`) + `ICWeightData` to JNI | **[Confirmed]** ([ICAlgorithmManager.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/common/ICAlgorithmManager.java#L17-L135)) |
| **App Layer (`IcomonRepositoryImp`, `ScaleCalculateUtils`, `ConvertUtils`)** | Fallback `imp <= 0 -> 552.0`; derives `muscleMass`, `fatFreeMass`; provides Watson water / standard weight / obesity category helpers; formats to 2 decimals via `ConvertUtils.formatDouble` | **[Confirmed]** ([ScaleCalculateUtils.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/utils/ScaleCalculateUtils.java)) |
| **Remote API (`https://api.drtrust360.com/`)** | Stores/syncs already-calculated `FatScaleDataRequest` JSON via `POST scale/reading/add` (`CaloriesTrackerApiInterface.saveFatSclaeData`); no server-side BIA calculation occurs during measurement | **[Confirmed]** ([SmartScaleMainViewModel.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/p100ui/activities/smartScale/SmartScaleMainViewModel.java#L2027-L2058), [FatScaleDataRepository.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/repository/FatScaleDataRepository.java#L137-L178)) |

# Research Log

Evidence-driven log of all discoveries, artifacts, and hypotheses.  
Evidence levels: **Confirmed** (directly observed) | **Strongly Inferred** (multiple independent clues) | **Hypothesis** (plausible, unverified) | **Unknown**.

---

## 2026-11-25 08:29 (+05:30) — Initial APK Discovery & Host Environment Audit

- **Investigation**: Inspected `D:\dr-trust-reverse-engineering`, hashed `DrTrust 360.apk`, extracted manifest metadata via Python `androguard 4.1.4`, and probed installed Windows tooling.
- **Evidence**:
  - File: `DrTrust 360.apk`, size `172,193,263` bytes, SHA-256 `2C9B5D85F7B682E161C7EE5571D9504EA741B29219E081F87685D0CF9E7BDEDC`.
  - Package: `com.nurecausa.drtrustscaleconnect` v`7.4.9` (`versionCode: 190`), `minSdk=23`, `targetSdk=35`, 11 DEX files, 9 assets (`Welland Eight-electrode algorithm standard.xlsx`).
  - Host: Git `2.56.1`, Python `3.12.10`, Node/npm, ADB, Eclipse Temurin JDK `21.0.13.1_2`, JADX `1.5.7`, Apktool `3.0.3`, `bleak 3.1.0`, `pytest 9.2.0`; Realtek Bluetooth LE adapter present.
- **Confidence**: **Confirmed**.

---

## 2026-11-25 08:45 (+05:30) — Phase 1 Static APK Deep Dive (`SSW526` SDK, BLE Profile, API & Calculation Architecture)

- **Investigation**: Decompiled all 11 DEX files (33,599 classes) with JADX `1.5.7` (`analysis/jadx/`), decoded manifest/resources/smali with Apktool `3.0.3` (`analysis/apktool/`), and generated structured JSON inventories via [extract_apk_inventory.py](file:///d:/dr-trust-reverse-engineering/tools/apk-analysis/extract_apk_inventory.py), [analyze_dex_details.py](file:///d:/dr-trust-reverse-engineering/tools/apk-analysis/analyze_dex_details.py), and [generate_inventories.py](file:///d:/dr-trust-reverse-engineering/tools/apk-analysis/generate_inventories.py).
- **Evidence**:
  - [BluetoothScaleDeviceType.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/models/scale/BluetoothScaleDeviceType.java#L21): `SCALE526("SSW526", "DrTrust - Smart Scale 526", "526", BluetoothConnectionProvider.ICOMON)`.
  - [SmartScaleMainViewModel.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/p100ui/activities/smartScale/SmartScaleMainViewModel.java#L2389-L2400): `SCALE526` connects via `connectTo509v2Device` -> `icomonRepository.connectToDevice`. (`AI_FIT` is only for legacy `SWAN`, `SENSUN` is only for `519`/`521`).
  - [AndroidManifest.xml](file:///d:/dr-trust-reverse-engineering/analysis/manifest/AndroidManifest.xml): `android:requiredSplitTypes="base__abi,base__density"`, explaining why `lib/` inside `base.apk` is empty while [ICBleProtocol.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icbleprotocol/ICBleProtocol.java) and [ICBodyFatAlgorithms.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/icomon/icbodyfatalgorithms/ICBodyFatAlgorithms.java) load `libICBleProtocol.so` and `libICBodyFatAlgorithms.so` via JNI.
  - [ICDeviceManager.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/ICDeviceManager.java#L148-L152): Registers BLE scan filter UUIDs `FFB0`, `FEB0`, `C0FF`, `180D`. Primary GATT workers (`ICWeightScaleWoker`, `NewWorker`, `27Worker`, `A4Worker`, `V3Worker`) use service `0000FFB0-...`, write `0000FFB1-...`, notify `0000FFB2-...` (with `FFB3`/`FFB4`/`FFB5` and `180A` DIS on some models).
  - [IcomonRepositoryImp.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/repository/scale/IcomonRepositoryImp.java#L736-L745): Populates `SSW526` (`body_composition_scale_526`) as a 4-electrode scale (`whr=0.0`, `smi=0.0`, segmental fields `0.0`), falls back `imp <= 0 -> 552.0`, invokes `ICBodyFatAlgorithms` locally, then uploads already-computed `FatScaleDataRequest` JSON via `POST scale/reading/add` ([CaloriesTrackerApiInterface.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/network/CaloriesTrackerApiInterface.java#L172-L173), [FatScaleDataRepository.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/repository/FatScaleDataRepository.java#L137-L178)) to `https://api.drtrust360.com/`.
  - Java calculation details observed in [ICCommon.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/common/ICCommon.java#L30-L32), [ICAlgorithmManager.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/cn/icomon/icdevicemanager/common/ICAlgorithmManager.java#L17-L135), [ScaleCalculateUtils.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/utils/ScaleCalculateUtils.java#L20-L168), and [ConvertUtils.java](file:///d:/dr-trust-reverse-engineering/analysis/jadx/sources/com/nurecausa/drtrustscaleconnect/ConvertUtils.java#L92-L107): `ICCommon.ceil` truncates to 1 decimal place (`(int)(d*10)/10`); `ScaleCalculateUtils.CalculateWater` applies `0.09145` for both Age and Height when `Gender == 1`; `ConvertUtils.formatDouble(0.0)` returns `-1.0`.
- **Findings**:
  - **Confirmed**: `SSW526` belongs strictly to the Icomon SDK ecosystem (`cn.icomon.icdevicemanager`).
  - **Confirmed**: Body composition calculation runs **locally on Android** (Java + `libICBodyFatAlgorithms.so`), NOT on `api.drtrust360.com`.
  - **Confirmed**: `Welland Eight-electrode algorithm standard.xlsx` applies to 8-electrode scales (`SSW527`/`532`/`533`), whereas `SSW526` is treated as a 4-electrode scale.
  - **Unknown**: Exact `SSW526` BLE advertisement payload, GATT service/characteristic handles on hardware `W52625020515735`, binary packet framing inside `libICBleProtocol.so`, and exact BIA regression equations inside `libICBodyFatAlgorithms.so`.
- **Next Verification**: Live passive BLE scan + GATT inspection with physical `SSW526`, plus ADB phone connection to pull ABI split APK (`libICBleProtocol.so`, `libICBodyFatAlgorithms.so`) and capture live runtime logs / BT HCI snoop.

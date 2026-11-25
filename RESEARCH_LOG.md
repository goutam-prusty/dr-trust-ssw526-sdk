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

---

## 2026-11-25 09:16 (+05:30) — Phase 3 ADB Split APK Pull, Native ELF Disassembly & Unicorn ARM64 Harness

- **Investigation**: Connected Android phone `SM-A556E` (`RZCY50G1ZCF`, Android `17` / `SDK 37`, `arm64-v8a`), pulled all 4 installed split APKs for `com.nurecausa.drtrustscaleconnect` into `input/apk/device_pull/`, extracted all 13 `arm64-v8a` `.so` libraries read-only, analyzed ELF/dynsym/PLT/rodata via [analyze_native_elf.py](file:///d:/dr-trust-reverse-engineering/tools/apk-analysis/analyze_native_elf.py), [inspect_icomon_natives.py](file:///d:/dr-trust-reverse-engineering/tools/apk-analysis/inspect_icomon_natives.py), and [extract_native_structs_and_plt.py](file:///d:/dr-trust-reverse-engineering/tools/apk-analysis/extract_native_structs_and_plt.py), and constructed [native_bfa_harness.py](file:///d:/dr-trust-reverse-engineering/tools/decoding/native_bfa_harness.py).
- **Evidence**:
  - `split_config.arm64_v8a.apk` (`33,142,099` B, SHA-256 `2809179F89FC5449FE5C3ADE3F995C117D53A78B100CFCA04A9EEC4A64B557C5`) contains `libICBleProtocol.so` (`1,886,056` B, SHA-256 `A3AEC3A3C8AEBC3B614F7E5ECA8526D270677243F92F40F3F6251CEABF4B8E7C`, `version()` = `"1.1.0_build_615_122fd14_20260907110553"`) and `libICBodyFatAlgorithms.so` (`690,848` B, SHA-256 `6DA49045FD8E8BB97CE9A5D9B1378601F2B9C2161463370C53701CAAEE30D060`).
  - All `1,644` JNI exports across the 13 `.so` libraries are mapped in [jni_mapping.json](file:///d:/dr-trust-reverse-engineering/analysis/native-libraries/jni_mapping.json); Icomon `.so` `.dynsym` C++ mangled function symbols (`821` in `libICBleProtocol.so`, `298` in `libICBodyFatAlgorithms.so`) are completely unstripped.
  - Disassembly of `Java_...native_1calc` and `ICBodyFatAlgorithm::calc` (`0x36e98`) recovered the exact `0x118`-byte `__ICBodyFatAlgorithmParams__` layout, the 77-field `0x24c`-byte `__ICBodyFatAlgorithmResult__` layout ([bfa_result_struct_layout.json](file:///d:/dr-trust-reverse-engineering/analysis/native-libraries/reports/bfa_result_struct_layout.json)), and `algType` dispatch (`1 -> ICBodyFatAlgorithmInter::calc`, `2 -> N1`, `3 -> N2`, `6 -> WLA07`, `24 -> WLA25`, `33..36 -> WLA34..37`, `42 -> WLA43`).
  - Unicorn ARM64 execution of `libICBodyFatAlgorithms.so` succeeded locally on Windows across `algType` `{1, 2, 3, 6}` and weight-only fallback (`imp1=0.0 -> code=2`), matching all 11 scalar `native_get*` methods (noting `ICBodyFatAlgorithmInter` rounds BMI half-up to 0.1 while Java `ICCommon.ceil` truncates, and `calc` retains 2-decimal `bone` mass `2.94` vs scalar `2.9`).
  - Disassembly of `libICBleProtocol.so` confirmed `ICBleProtocolFactory` parser registry (`100..108`), `ICCommon::decrypt_tea`, `XXTea::decrypt`, `ICBleScaleNewProtocol::getProtocolData` XOR + 5-bit checksum verification, `splitData` `sum(payload[2:8]) & 0xFF` TX checksum, and `ICBleHandler` `0xAC`/`0xCA` + 16-byte `FFB0` permutation.
  - ADB diagnostics showed all runtime BLE permissions granted, while `settings get secure bluetooth_hci_log` returned `null` (HCI snoop disabled).
- **Confidence**: **Confirmed** for native binary internals, structs, and Unicorn execution; **Hypothesis** for exact wire protocol version (`100`/`104`/`105`/`106`/`107`) used by physical `SSW526` until live scan/snoop capture.
- **Next Verification**: User to enable Android Bluetooth HCI snoop log and perform controlled physical weigh-in on `SSW526` (`W52625020515735`) while capturing BLE ads/GATT + `bugreport` HCI log (`collect_bt_snoop.ps1 -CaptureBugreport`).

# Phase 1 Static Analysis Report (`DrTrust 360.apk`)

**Analyzed Binary**: `input/apk/DrTrust 360.apk` (preserved immutable)  
**Size**: `172,193,263` bytes  
**SHA-256**: `2C9B5D85F7B682E161C7EE5571D9504EA741B29219E081F87685D0CF9E7BDEDC`  
**Package / Version**: `com.nurecausa.drtrustscaleconnect` v`7.4.9` (`versionCode=190`, `minSdk=23`, `targetSdk=35`)

---

## 1. Key Discoveries

1. **Android App Bundle Split Explained Absent `.so` Files**:  
   `AndroidManifest.xml` declares `android:requiredSplitTypes="base__abi,base__density"` and `com.android.vending.splits.required=true` ([components_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/apk-metadata/components_inventory.json)). Consequently, `DrTrust 360.apk` is the Play Store `base.apk` containing 11 DEX files and Java/Kotlin code, while the native `.so` libraries loaded via `System.loadLibrary("ICBleProtocol")` and `System.loadLibrary("ICBodyFatAlgorithms")` reside in the ABI split APK on an installed device.
2. **`SSW526` Confirmed Under Icomon SDK**:  
   All references to `"SSW526"` resolve to `BluetoothScaleDeviceType.SCALE526` -> `BluetoothConnectionProvider.ICOMON` (`IcomonRepositoryImp` + `cn.icomon.icdevicemanager.ICDeviceManager`) ([ble_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/bluetooth/ble_inventory.json)).
3. **4-Electrode Scope for `SSW526`**:  
   Although `assets/Welland Eight-electrode algorithm standard.xlsx` is bundled in the APK for 8-electrode scales (`SSW527`/`SSW532`/`SSW533`), `IcomonRepositoryImp` explicitly builds 4-electrode records (`whr=0.0`, `smi=0.0`, segmental fields `0.0`) for `"SSW526"` (`"body_composition_scale_526"`).
4. **Network & API Audit Confirms Local Calculation**:  
   `RetrofitInstance` points to `https://api.drtrust360.com/` (overridable via `SharedPreferences("java_file_access")["new_base_url"]`, e.g. `https://api-uae.drtrust360.com/`), with `network_security_config.xml` setting `cleartextTrafficPermitted="false"`. Measurement uploads (`POST scale/reading/add`) transmit pre-calculated `FatScaleDataRequest` values computed on-device ([api_endpoints.json](file:///d:/dr-trust-reverse-engineering/analysis/strings/api_endpoints.json)).
5. **Notable Implementation Quirks Observed in App Calculation Layer**:
   - `ICCommon.ceil(d)` truncates `(int)(d * 10.0) / 10.0` (floor-like truncation to 1 decimal, used by `ICAlgorithmManager.getBMI`).
   - `ScaleCalculateUtils.CalculateWater` uses `0.09145` for both Age and Height in the male Watson-style equation and returns `(TBW / weight) * 100`.
   - `ScaleCalculateUtils.CalculateObesityLevel` has a non-monotonic threshold (`BMI < 1.5 -> "UWT"`, `18.5..25 -> "Ideal"`, `25..30 -> "OWT"`, `< 30 -> "UWT"`, else `"Fat"`).
   - `IcomonRepositoryImp` defaults `imp <= 0.0` to `552.0` before calling `reCalcBodyFatWithWeightData`.
   - `ConvertUtils.formatDouble(0.0)` returns `-1.0` sentinel.

---

## 2. Generated Machine-Readable Artifacts

- [components_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/apk-metadata/components_inventory.json): 125 activities, 20 services, 14 receivers, 4 providers, 37 permissions (9 BLE/location).
- [ble_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/bluetooth/ble_inventory.json): 14 scale model mappings, 4 Icomon scan UUIDs, 14 Icomon scale workers (including Smali UUID/opcode extraction), 67 BLE API entrypoints.
- [api_endpoints.json](file:///d:/dr-trust-reverse-engineering/analysis/strings/api_endpoints.json): 120 Retrofit endpoints (49 scale/product-related) and filtered DrTrust/SDK URLs.
- [algorithms_inventory.json](file:///d:/dr-trust-reverse-engineering/analysis/algorithms/algorithms_inventory.json): `ICBodyFatAlgorithms` (13 JNI methods, 14 input fields, 76 output fields), `ICBleProtocol` (4 JNI methods, 26 protocol versions), `ICWeightData` (87 fields), `ICUserInfo` (36 fields), and Java calculation helpers.

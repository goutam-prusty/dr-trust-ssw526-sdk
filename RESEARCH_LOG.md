# Research Log

Evidence-driven log of all discoveries, artifacts, and hypotheses.  
Evidence levels: **Confirmed** (directly observed) | **Strongly Inferred** (multiple independent clues) | **Hypothesis** (plausible, unverified) | **Unknown**.

---

## 2026-11-25 08:29 (+05:30) — Initial APK Discovery & Host Environment Audit

- **Investigation**: Inspected `D:\dr-trust-reverse-engineering`, hashed `DrTrust 360.apk`, extracted manifest metadata via Python `androguard 4.1.4`, and probed installed Windows tooling.
- **Evidence**:
  - File: `DrTrust 360.apk`, size `172,193,263` bytes, SHA-256 `2C9B5D85F7B682E161C7EE5571D9504EA741B29219E081F87685D0CF9E7BDEDC`.
  - `androguard.core.apk.APK` output:
    - Package: `com.nurecausa.drtrustscaleconnect`
    - App name: `DrTrust 360`
    - Version: `7.4.9` (`versionCode: 190`)
    - SDK: `minSdkVersion=23`, `targetSdkVersion=35`
    - DEX files: 11 (`classes.dex` through `classes11.dex`)
    - Components: 125 activities, 20 services, 14 receivers, 4 providers
    - BLE permissions declared: `BLUETOOTH`, `BLUETOOTH_ADMIN`, `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`, `BLUETOOTH_ADVERTISE`, `ACCESS_FINE_LOCATION`, `ACCESS_COARSE_LOCATION`, `ACCESS_BACKGROUND_LOCATION`, `FOREGROUND_SERVICE_CONNECTED_DEVICE`
    - Native libraries (`lib/` in APK): none (`[]`)
    - Assets (`assets/`): 9 entries including `assets/Welland Eight-electrode algorithm standard.xlsx`, `assets/10class_ocr_3.tflite`, `assets/scanner_8class_with_metadata.tflite`
  - Host hardware/software:
    - Windows host has `Realtek Wireless Bluetooth Adapter` + `Microsoft Bluetooth LE Enumerator` (Status: `OK`).
    - Installed: Git `2.56.1`, Python `3.12.10` (`androguard 4.1.4`, `apkInspector 1.3.7`, `numpy`, `pandas`, `openpyxl`), Node/npm (fnm), ADB (`Google.PlatformTools`), `winget`.
    - Missing: Java JDK, JADX, Apktool, Ghidra, Frida, Wireshark, Python `bleak`.
    - `adb devices -l`: no Android device attached yet.
- **Findings**:
  - **Confirmed**: `DrTrust 360.apk` v7.4.9 contains zero `.so` native libraries inside its `lib/` directory (note: verify whether any `.so` or native payloads exist elsewhere in the APK or if all BLE/algorithm code is in Dalvik bytecode / assets / remote API).
  - **Confirmed**: APK bundles `assets/Welland Eight-electrode algorithm standard.xlsx`.
  - **Hypothesis**: DrTrust 360 may support multiple OEM scale protocols (e.g., Welland/iComon, QN/Yolanda, Chipsea, etc.), so we must isolate which specific device/model handler corresponds to `SSW526` / `Legend 526` / `W526...` rather than assuming `Welland Eight-electrode` applies to `SSW526`.
- **Confidence**: Confirmed for APK metadata and environment state; Hypothesis for OEM protocol mapping pending DEX analysis.

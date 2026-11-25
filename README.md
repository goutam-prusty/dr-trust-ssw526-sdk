# Dr Trust Legend 526 (SSW526) Reverse Engineering Project

Independent authorized research project to document and re-implement the Bluetooth Low Energy (BLE) communication protocol, packet decoding, and body-composition calculation pipeline for the **Dr Trust Legend 526 (Model: SSW526)** smart body composition scale and its companion Android application (**DrTrust 360**).

## Target Hardware & Software

- **Device**: Dr Trust Legend 526 (`SSW526`)
- **Companion App**: DrTrust 360 (`com.nurecausa.drtrustscaleconnect`)
- **Analyzed APK Version**: `7.4.9` (versionCode `190`)
- **APK SHA-256**: `2C9B5D85F7B682E161C7EE5571D9504EA741B29219E081F87685D0CF9E7BDEDC`
- **APK Size**: `172,193,263` bytes

## Repository Layout

```text
dr-trust-reverse-engineering/
├── input/                  # Immutable original inputs (gitignored binaries)
│   ├── apk/
│   ├── bluetooth-captures/
│   └── reference-material/
├── analysis/               # Static & runtime analysis outputs
│   ├── apk-metadata/
│   ├── jadx/               # Decompiled Java/Kotlin (gitignored)
│   ├── apktool/            # Smali & decoded resources (gitignored)
│   ├── manifest/
│   ├── native-libraries/
│   ├── strings/
│   ├── bluetooth/
│   ├── algorithms/
│   └── runtime/            # ADB / runtime logs (gitignored)
├── tools/                  # Setup, extraction, BLE & diagnostic automation
│   ├── setup/
│   ├── apk-analysis/
│   ├── ble/
│   ├── decoding/
│   └── instrumentation/
├── src/                    # Independent Python implementation
│   ├── protocol/
│   ├── models/
│   ├── algorithms/
│   ├── device/
│   ├── storage/
│   └── application/
├── tests/                  # Automated unit & fixture-based tests
│   ├── fixtures/
│   ├── protocol/
│   └── algorithms/
├── docs/                   # Protocol, architecture & algorithm documentation
│   ├── architecture/
│   ├── bluetooth-protocol/
│   ├── measurements/
│   └── reverse-engineering/
├── captures/               # BLE scan, GATT & session captures (gitignored data)
│   ├── advertisements/
│   ├── gatt/
│   └── sessions/
├── run_investigation.ps1   # Non-interactive automated analysis pipeline
├── PROJECT_STATUS.md
├── RESEARCH_LOG.md
└── TODO.md
```

## Quick Start

1. Verify environment dependencies:
   ```powershell
   .\tools\setup\check_environment.ps1
   ```
2. Install missing dependencies (where practical and authorized):
   ```powershell
   .\tools\setup\install_dependencies.ps1
   ```
3. Run safe automated static analysis:
   ```powershell
   .\run_investigation.ps1
   ```

## Standards & Safety

- The original APK under `input/apk/` is preserved immutable and excluded from Git.
- Every protocol field, UUID, command, and formula must trace directly to observed APK code, asset/library artifacts, or captured BLE packets.
- Unverified BLE writes must never be executed against the physical scale.
- Personal health measurements, private identifiers, and credentials are never committed to Git.

# Development Setup

## 1. Python Environment

- Python `3.12+`
- Core runtime dependencies: `bleak`, `pyelftools`, `unicorn`
- Test dependencies: `pytest`

Verify environment tools:
```powershell
.\tools\setup\check_environment.ps1
```

## 2. Providing the Proprietary Native Library Locally

`libICBodyFatAlgorithms.so` (`arm64-v8a`) is proprietary to the manufacturer's APK and is **never committed to Git** (`.gitignore` excludes `*.so`, `*.apk`, `input/apk/*`, and `captures/**`).

To run the native BIA engine locally, place the `arm64-v8a/libICBodyFatAlgorithms.so` extracted from your authorized APK in **one** of:
1. `analysis/native-libraries/arm64-v8a/libICBodyFatAlgorithms.so` (default)
2. `native-libs/arm64-v8a/libICBodyFatAlgorithms.so`
3. `native-libs/libICBodyFatAlgorithms.so`
4. Any custom path via environment variable `DRTRUST_NATIVE_SO_PATH`

## 3. Running Tests & CLI

Run the full test suite:
```powershell
python -m pytest tests -v
```

Run a live Windows Bleak measurement (ensure `Dr Trust 360` is closed on your phone, then step barefoot onto `SSW526`):
```powershell
python -m src.application.measure --device SSW526 --height 167 --age 23 --sex 1 --duration 25
```

Replay an archived capture offline:
```powershell
python -m src.application.measure --device SSW526 --replay captures/sessions/<capture>.json --height 167 --age 23 --sex 1 --json
```

# Project Status

**Last Updated**: 2026-11-25  
**Current Phase**: SDK Foundation Ready (Verified End-to-End Windows Bleak Measurement + `Dr Trust 360` WLA03/N1 Parity + Clean SDK Architecture)

## Verified Facts
- **Device & Protocol**: `SSW526` uses `ICBleProtocolVerScaleNew2` (`106`) / `ICWeightScale27Worker` over unbonded LE GATT service `0000FFB0`, write `0000FFB1`, notify `0000FFB2`.
- **Live Wire Format**: `0xAC 0x27` 20-byte frames with `body[16]` command (`0xD5` weight, `0xD6` ADC/impedance), Big-Endian fields, and 5-bit trailer checksum.
- **Algorithm Mapping**: Scale `protocol_alg_type = 3` maps via `ICCommon.getBFAType(3)` to `ICBFATypeWLA03`, whose `.getValue()` is `native_alg_type = 2` (`ICBodyFatAlgorithmN1` in `libICBodyFatAlgorithms.so`).
- **Manufacturer Parity**: Controlled back-to-back comparison (`106.2 kg`, `512 ohm`) matched `Dr Trust 360 v7.4.9` (`106.30 kg`) across BMI, BFR, muscle rate, water, bone mass, BMR (within 1 kcal from 0.1 kg weight difference), metabolic age, visceral fat, subcutaneous fat, protein, skeletal muscle, and body score.

## Outstanding / Future Work
- Verify `protein_mass_kg` and `skeletal_muscle_mass_kg` UI label conventions against additional `Dr Trust 360` profiles/weights.
- Add alternative `ScaleTransport` implementations (e.g., Android/iOS/macOS CoreBluetooth) if targeting non-Windows platforms.
- Build the future standalone application consuming `src.SSW526MeasurementService` and `BodyCompositionReport` v`1.0.0`.

# Future Application Integration Guide

This guide explains how a future desktop, mobile, or web-backend application should consume this SDK **without** touching CLI code, raw BLE bytes, or native Unicorn emulation internals.

---

## 1. Recommended Architecture Layers

| Layer | Responsibility | Never Depends On |
|---|---|---|
| **UI Layer** | Views, charts, user profile forms, export buttons | BLE handles, `Scale27` bytes, Unicorn registers |
| **App / Service Layer** | Scheduling, profile storage, calling `SSW526MeasurementService` | Raw GATT UUIDs or `ssw526_codec` |
| **Measurement Core** | `SSW526MeasurementService`, `Scale27MeasurementSession` | GUI frameworks, CLI `argparse`, `print()` |
| **BLE Transport** | `ScaleTransport` (`BleakScaleTransport` or platform-native adapter) | BIA math or UI state |
| **Algorithm Engine** | `BodyCompositionEngine` (`UnicornNativeBfaAdapter`) | BLE transport or UI |
| **Report / Data Layer** | `BodyCompositionReport` v`1.0.0`, `JsonReportSerializer`, schema validation | BLE or Unicorn internals |

---

## 2. Public SDK APIs

Import directly from `src`:

```python
import asyncio
from src import (
    BleakScaleTransport,
    JsonReportSerializer,
    PeopleType,
    SSW526MeasurementService,
    SexType,
    UnicornNativeBfaAdapter,
    UserProfile,
)

async def take_measurement():
    profile = UserProfile(
        height_cm=167,
        weight_kg=70.0,
        age=23,
        sex=SexType.MALE,
        people_type=PeopleType.NORMAL,
    )
    service = SSW526MeasurementService(
        transport=BleakScaleTransport(),
        engine=UnicornNativeBfaAdapter(),
    )
    report = await service.measure(profile=profile, duration=25.0)
    json_payload = JsonReportSerializer().to_json(report)
    return report, json_payload
```

## 3. End-to-End Measurement Flow

1. **Discover the scale**: `BleakScaleTransport.discover()` scans for `SSW526` (`0xAC 0x27` advertisement) and returns its address.
2. **Connect**: `BleakScaleTransport.connect(address)` opens GATT and resolves `0000FFB0` / `0000FFB1` / `0000FFB2` dynamically by UUID.
3. **Subscribe to notifications**: `BleakScaleTransport.subscribe_notifications(callback)` subscribes exclusively to `0000FFB2` (avoiding OS-reserved `0x1801/0x2A05`).
4. **Start measurement**: `SSW526MeasurementService.measure()` transmits `0xD1` (user list) + `0xD0` (time/profile) to `0000FFB1` with `1.0 s` retry until the first `0xD5` packet arrives.
5. **Receive weight & impedance**: `Scale27MeasurementSession` decodes `0xD5` (live/stabilized weight) and `0xD6` (impedance), then sends the `0xDF` (`0xD6`) ACK.
6. **Run native BIA**: `build_body_composition_report()` maps `protocol_alg_type=3` -> `ICBFATypeWLA03` -> `native_alg_type=2` (`ICBodyFatAlgorithmN1`) and calls `UnicornNativeBfaAdapter.calculate()`.
7. **Generate & validate report**: Returns a versioned `BodyCompositionReport` (`schema_version = "1.0.0"`) validated against [ssw526_report.schema.json](file:///d:/dr-trust-reverse-engineering/data/schemas/ssw526_report.schema.json).
8. **Display & export**: UI renders `report.metrics.*` and exports via `JsonReportSerializer().to_json(report)`.

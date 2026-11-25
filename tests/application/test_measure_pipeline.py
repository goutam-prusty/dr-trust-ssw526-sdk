"""End-to-end pipeline tests for SSW526 controller, replay decoding, and native BIA CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from src.application.measure import replay_capture_session
from src.device.ssw526_client import DEFAULT_SSW526_ADDRESS, SSW526DeviceController, Scale27MeasurementSession
from src.models.user_profile import SexType, UserProfile
from src.protocol.ssw526_codec import CHAR_FFB2_NOTIFY_UUID, CMD_ADC_DATA, CMD_WEIGHT_DATA, tx_checksum_scale27

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SO_PATH = PROJECT_ROOT / "analysis" / "native-libraries" / "arm64-v8a" / "libICBodyFatAlgorithms.so"


def _wrap_rx(cmd: int, body16: bytes, unit: int = 0) -> bytes:
    body17 = body16 + bytes([cmd])
    trailer = ((unit & 0x7) << 5) | (sum(body17) & 0x1F)
    plain18 = body17 + bytes([trailer])
    enc18 = bytes(b ^ cmd for b in plain18)
    return bytes([0xAC, cmd, 0, 0, 0, 0, 0, 0]) + enc18


def test_build_init_commands_sequence_matches_worker() -> None:
    profile = UserProfile(height_cm=167, weight_kg=70.0, age=23, sex=SexType.MALE, bfa_type_code=2)
    ctrl = SSW526DeviceController(address=DEFAULT_SSW526_ADDRESS, user_profile=profile)
    cmds = ctrl.build_init_commands(epoch_seconds=1795580415, utc_offset_seconds=19800)
    assert len(cmds) == 2
    p_user, prov_user = cmds[0]
    p_cfg, prov_cfg = cmds[1]
    assert len(p_user) == 20 and p_user[18] == 0xD1 and p_user[19] == tx_checksum_scale27(p_user[:19])
    assert len(p_cfg) == 20 and p_cfg[18] == 0xD0 and p_cfg[19] == tx_checksum_scale27(p_cfg[:19])
    assert "0xD1" in prov_user
    assert "0xD0" in prov_cfg


def test_measure_cli_replay_pipeline_end_to_end(tmp_path: Path) -> None:
    if not DEFAULT_SO_PATH.exists():
        pytest.skip(f"Proprietary native SO not present at {DEFAULT_SO_PATH}")

    # Exact live SSW526 20-byte notify frames captured on Windows Bleak (measure_80-F4-16-BA-3A-90_20261125_103832.json)
    rx_w_live = bytes.fromhex("ac27006d9f3c000000000000000000000003d500")
    rx_w_stable = bytes.fromhex("ac27806d9f3c000000000000000000000003d500")
    rx_adc = bytes.fromhex("ac2701000201000000000000000000000003d61d")

    session_file = tmp_path / "replay_ssw526.json"
    session_file.write_text(
        json.dumps(
            {
                "target_address": DEFAULT_SSW526_ADDRESS,
                "captured_at": "2026-11-25T05:08:31.047433+00:00",
                "services": [],
                "packets": [
                    {
                        "timestamp": "2026-11-25T05:08:05.288163+00:00",
                        "direction": "notify",
                        "characteristic_uuid": CHAR_FFB2_NOTIFY_UUID,
                        "handle": 13,
                        "hex_spaced": rx_w_live.hex(" "),
                        "hex_compact": rx_w_live.hex(),
                        "length": len(rx_w_live),
                    },
                    {
                        "timestamp": "2026-11-25T05:08:05.783839+00:00",
                        "direction": "notify",
                        "characteristic_uuid": CHAR_FFB2_NOTIFY_UUID,
                        "handle": 13,
                        "hex_spaced": rx_w_stable.hex(" "),
                        "hex_compact": rx_w_stable.hex(),
                        "length": len(rx_w_stable),
                    },
                    {
                        "timestamp": "2026-11-25T05:08:06.068178+00:00",
                        "direction": "notify",
                        "characteristic_uuid": CHAR_FFB2_NOTIFY_UUID,
                        "handle": 13,
                        "hex_spaced": rx_adc.hex(" "),
                        "hex_compact": rx_adc.hex(),
                        "length": len(rx_adc),
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    prof = UserProfile(height_cm=167, weight_kg=106.3, age=23, sex=SexType.MALE, bfa_type_code=2)
    state, _ = replay_capture_session(session_file, prof)
    assert isinstance(state, Scale27MeasurementSession)
    assert state.is_stabilized is True
    assert state.has_impedance is True
    assert state.is_complete is True
    assert state.needs_adc_ack is True
    assert state.weight_kg == pytest.approx(106.3)
    assert state.impedance_ohm == pytest.approx(513.0)
    assert state.alg_type == 3

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "src.application.measure",
            "--device",
            "SSW526",
            "--replay",
            str(session_file),
            "--height",
            "167",
            "--age",
            "23",
            "--sex",
            "1",
            "--json",
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    report = json.loads(proc.stdout)
    assert report["measurement"]["weight_kg"] == pytest.approx(106.3)
    assert report["measurement"]["impedance_ohm"] == pytest.approx(513.0)
    assert report["measurement"]["protocol_alg_type"] == 3
    assert report["algorithm"]["protocol_alg_type"] == 3
    assert report["algorithm"]["android_bfa_type"] == "ICBFATypeWLA03"
    assert report["algorithm"]["native_alg_type"] == 2
    assert report["algorithm"]["native_alg_class"] == "ICBodyFatAlgorithmN1"
    assert report["algorithm"]["alg_type"] == 2
    assert report["body_composition"]["bfr"] == pytest.approx(37.466739654541016, abs=1e-4)
    assert report["body_composition"]["bmr"] == 1805


def test_live_capture_105924_wla03_parity_with_drtrust360_screenshot(tmp_path: Path) -> None:
    if not DEFAULT_SO_PATH.exists():
        pytest.skip(f"Proprietary native SO not present at {DEFAULT_SO_PATH}")

    live_capture = PROJECT_ROOT / "captures" / "sessions" / "measure_80-F4-16-BA-3A-90_20261125_105924.json"
    if live_capture.exists():
        capture_path = live_capture
    else:
        # Fallback sanitized copy of exact captured 105924 D5/D6 frames for CI/clean checkouts
        capture_path = tmp_path / "measure_80-F4-16-BA-3A-90_20261125_105924.json"
        capture_path.write_text(
            json.dumps(
                {
                    "target_address": DEFAULT_SSW526_ADDRESS,
                    "packets": [
                        {
                            "timestamp": "2026-11-25T05:29:24.095962+00:00",
                            "direction": "notify",
                            "characteristic_uuid": CHAR_FFB2_NOTIFY_UUID,
                            "handle": 13,
                            "hex_compact": "ac27806d9ec4000000000000000000000003d507",
                            "length": 20,
                        },
                        {
                            "timestamp": "2026-11-25T05:29:24.365274+00:00",
                            "direction": "notify",
                            "characteristic_uuid": CHAR_FFB2_NOTIFY_UUID,
                            "handle": 13,
                            "hex_compact": "ac2701000200000000000000000000000003d61c",
                            "length": 20,
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "src.application.measure",
            "--device",
            "SSW526",
            "--replay",
            str(capture_path),
            "--height",
            "167",
            "--age",
            "23",
            "--sex",
            "1",
            "--json",
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    report = json.loads(proc.stdout)

    assert report["measurement"]["weight_kg"] == pytest.approx(106.2)
    assert report["measurement"]["impedance_ohm"] == pytest.approx(512.0)
    assert report["measurement"]["protocol_alg_type"] == 3
    assert report["algorithm"]["protocol_alg_type"] == 3
    assert report["algorithm"]["android_bfa_type"] == "ICBFATypeWLA03"
    assert report["algorithm"]["native_alg_type"] == 2
    assert report["algorithm"]["native_alg_class"] == "ICBodyFatAlgorithmN1"

    # Compare against Dr Trust 360 screenshot (106.30 kg vs 106.2 kg capture)
    bc = report["body_composition"]
    assert bc["bmi"] == pytest.approx(38.10, abs=0.05)
    assert bc["bfr"] == pytest.approx(37.46, abs=0.10)
    assert bc["muscle"] == pytest.approx(59.41, abs=0.10)
    assert bc["water"] == pytest.approx(45.15, abs=0.10)
    assert bc["bone"] == pytest.approx(3.32, abs=0.02)
    assert abs(bc["bmr"] - 1805) <= 2
    assert bc["age"] == 30
    assert bc["vfal"] == pytest.approx(20.09, abs=0.10)
    assert bc["subcutfat"] == pytest.approx(31.73, abs=0.10)
    assert bc["protein"] == pytest.approx(14.26, abs=0.05)
    assert bc["sm"] == pytest.approx(40.40, abs=0.05)
    assert bc["bodyScore"] == pytest.approx(64.0, abs=1.0)


class _FakeChar:
    def __init__(self, uuid: str, handle: int, properties: list[str], description: str = "") -> None:
        self.uuid = uuid
        self.handle = handle
        self.properties = list(properties)
        self.description = description
        self.descriptors: list[Any] = []


class _FakeService:
    def __init__(self, uuid: str, handle: int, characteristics: list[_FakeChar], description: str = "") -> None:
        self.uuid = uuid
        self.handle = handle
        self.characteristics = characteristics
        self.description = description


def _make_ssw526_services(ffb2_handle: int = 0x0014, ffb1_handle: int = 0x0017) -> list[_FakeService]:
    return [
        _FakeService(
            "00001800-0000-1000-8000-00805f9b34fb",
            0x0001,
            [_FakeChar("00002a00-0000-1000-8000-00805f9b34fb", 0x0005, ["read"])],
        ),
        _FakeService(
            "00001801-0000-1000-8000-00805f9b34fb",
            0x0008,
            [_FakeChar("00002a05-0000-1000-8000-00805f9b34fb", 0x0009, ["indicate"])],
        ),
        _FakeService(
            "0000ffb0-0000-1000-8000-00805f9b34fb",
            0x000C,
            [
                _FakeChar("0000ffb2-0000-1000-8000-00805f9b34fb", ffb2_handle, ["notify"]),
                _FakeChar("0000ffb1-0000-1000-8000-00805f9b34fb", ffb1_handle, ["write", "write-without-response"]),
            ],
        ),
    ]


def test_resolve_ffb0_characteristics_ignores_1801_2a05_and_finds_ffb1_ffb2() -> None:
    from src.device.ssw526_client import resolve_ffb0_characteristics
    from src.protocol.ssw526_codec import CHAR_FFB1_WRITE_UUID, SERVICE_FFB0_UUID

    services = _make_ssw526_services(ffb2_handle=0x0024, ffb1_handle=0x0027)
    resolved = resolve_ffb0_characteristics(services)
    assert resolved.service.uuid.lower() == SERVICE_FFB0_UUID
    assert resolved.write_char.uuid.lower() == CHAR_FFB1_WRITE_UUID
    assert resolved.write_char.handle == 0x0027
    assert resolved.notify_char.uuid.lower() == CHAR_FFB2_NOTIFY_UUID
    assert resolved.notify_char.handle == 0x0024


def test_controller_subscribes_only_ffb2_never_2a05_handle_0009(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    from bleak.exc import BleakError
    import src.device.ssw526_client as client_mod

    events: list[str] = []
    writes: list[tuple[str, bytes]] = []
    notify_targets: list[tuple[str, int]] = []

    rx_w_stable = bytes.fromhex("ac27806d9f3c000000000000000000000003d500")
    rx_adc = bytes.fromhex("ac2701000201000000000000000000000003d61d")

    class _FakeBleakClient:
        def __init__(self) -> None:
            self.is_connected = True
            self.services = _make_ssw526_services(ffb2_handle=0x001E, ffb1_handle=0x0021)
            self._cb = None

        async def start_notify(self, char: Any, cb: Any) -> None:
            notify_targets.append((str(char.uuid).lower(), char.handle))
            if char.handle == 0x0009 or str(char.uuid).lower().startswith("00002a05"):
                raise BleakError("Could not start notify on 0009: Access Denied")
            self._cb = cb
            events.append(f"start_notify:{char.handle:04X}")

        async def stop_notify(self, char: Any) -> None:
            events.append(f"stop_notify:{char.handle:04X}")

        async def disconnect(self) -> None:
            self.is_connected = False
            events.append("disconnect")

    class _FakeSession:
        def __init__(self, address: str, timeout: float = 15.0) -> None:
            self.address = address
            self.timeout = timeout
            self.client = _FakeBleakClient()
            self.packets: list[Any] = []
            self.services: list[Any] = []

        async def __aenter__(self) -> "_FakeSession":
            events.append("connect")
            return self

        async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            await self.client.disconnect()

        async def enumerate_gatt(self, read_readable: bool = True) -> list[Any]:
            return self.client.services

        async def write_verified_command(self, char_uuid: str, payload: bytes, provenance: str, response: bool = True) -> None:
            writes.append((char_uuid, payload))
            if payload[18] == 0xD0 and self.client._cb is not None:
                self.client._cb(None, bytearray(rx_w_stable))
                self.client._cb(None, bytearray(rx_adc))

        def to_dict(self) -> dict[str, Any]:
            return {"target_address": self.address, "services": [], "packets": []}

    monkeypatch.setattr(client_mod, "BleScaleSession", _FakeSession)

    ctrl = SSW526DeviceController(address=DEFAULT_SSW526_ADDRESS, retry_delay=0.0)
    asyncio.run(ctrl.run_measurement(duration=2.0, stop_on_complete=True))

    assert notify_targets == [(CHAR_FFB2_NOTIFY_UUID, 0x001E)]
    assert ctrl.subscribed_chars == [CHAR_FFB2_NOTIFY_UUID]
    assert len(writes) >= 2
    assert "stop_notify:001E" in events
    assert events[-1] == "disconnect"
    assert ctrl.session.is_complete is True
    assert ctrl.session.weight_kg == pytest.approx(106.3)
    assert ctrl.session.impedance_ohm == pytest.approx(513.0)


def test_controller_transient_notify_failure_retries_cleanly_without_premature_writes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    from bleak.exc import BleakError
    import src.device.ssw526_client as client_mod

    attempts = {"count": 0}
    disconnects = {"count": 0}
    writes: list[bytes] = []

    class _FakeBleakClient:
        def __init__(self, attempt_num: int) -> None:
            self.is_connected = True
            self.services = _make_ssw526_services(ffb2_handle=0x000E + attempt_num)

        async def start_notify(self, char: Any, cb: Any) -> None:
            if attempts["count"] == 1:
                raise BleakError("Transient GATT failure")

        async def stop_notify(self, char: Any) -> None:
            return None

        async def disconnect(self) -> None:
            self.is_connected = False
            disconnects["count"] += 1

    class _FakeSession:
        def __init__(self, address: str, timeout: float = 15.0) -> None:
            attempts["count"] += 1
            self.address = address
            self.client = _FakeBleakClient(attempts["count"])
            self.packets: list[Any] = []

        async def __aenter__(self) -> "_FakeSession":
            return self

        async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            await self.client.disconnect()

        async def enumerate_gatt(self, read_readable: bool = True) -> list[Any]:
            return self.client.services

        async def write_verified_command(self, char_uuid: str, payload: bytes, provenance: str, response: bool = True) -> None:
            assert attempts["count"] == 2
            writes.append(payload)

        def to_dict(self) -> dict[str, Any]:
            return {"target_address": self.address, "services": [], "packets": []}

    monkeypatch.setattr(client_mod, "BleScaleSession", _FakeSession)

    ctrl = SSW526DeviceController(
        address=DEFAULT_SSW526_ADDRESS,
        send_init=True,
        max_connect_attempts=3,
        retry_delay=0.0,
    )
    asyncio.run(ctrl.run_measurement(duration=0.0, stop_on_complete=True))

    assert attempts["count"] == 2
    assert disconnects["count"] == 2
    assert len(writes) == 2


def test_controller_does_not_suppress_persistent_access_denied_on_ffb2(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio
    from bleak.exc import BleakError
    import src.device.ssw526_client as client_mod

    attempts = {"count": 0}
    disconnects = {"count": 0}
    writes: list[bytes] = []

    class _FakeBleakClient:
        def __init__(self) -> None:
            self.is_connected = True
            self.services = _make_ssw526_services()

        async def start_notify(self, char: Any, cb: Any) -> None:
            raise BleakError("Could not start notify on 0014: Access Denied")

        async def disconnect(self) -> None:
            self.is_connected = False
            disconnects["count"] += 1

    class _FakeSession:
        def __init__(self, address: str, timeout: float = 15.0) -> None:
            attempts["count"] += 1
            self.address = address
            self.client = _FakeBleakClient()
            self.packets: list[Any] = []

        async def __aenter__(self) -> "_FakeSession":
            return self

        async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            await self.client.disconnect()

        async def enumerate_gatt(self, read_readable: bool = True) -> list[Any]:
            return self.client.services

        async def write_verified_command(self, char_uuid: str, payload: bytes, provenance: str, response: bool = True) -> None:
            writes.append(payload)

        def to_dict(self) -> dict[str, Any]:
            return {"target_address": self.address, "services": [], "packets": []}

    monkeypatch.setattr(client_mod, "BleScaleSession", _FakeSession)

    ctrl = SSW526DeviceController(
        address=DEFAULT_SSW526_ADDRESS,
        max_connect_attempts=2,
        retry_delay=0.0,
    )
    with pytest.raises(BleakError, match="Access Denied"):
        asyncio.run(ctrl.run_measurement(duration=0.2, stop_on_complete=True))

    assert attempts["count"] == 2
    assert disconnects["count"] == 2
    assert writes == []

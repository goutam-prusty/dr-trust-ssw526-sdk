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

    # Reconstruct live-observed unstable -> stabilized weight (106050g -> 106.1kg) + ADC (513 ohm, WLA03)
    packed_live = 106050 | (3 << 18) | (3 << 21) | (1 << 27) | (0 << 31)
    packed_stable = 106050 | (3 << 18) | (3 << 21) | (1 << 27) | (1 << 31)
    rx_w_live = _wrap_rx(CMD_WEIGHT_DATA, bytes([0x01]) + packed_live.to_bytes(4, "big") + bytes([0x01, 0, 88, 0]) + bytes(6) + bytes([2]))
    rx_w_stable = _wrap_rx(CMD_WEIGHT_DATA, bytes([0x01]) + packed_stable.to_bytes(4, "big") + bytes([0x01, 0, 88, 0]) + bytes(6) + bytes([2]))

    adc_body = bytearray(16)
    adc_body[0] = 0x01
    adc_body[1] = 1
    adc_body[3:5] = (513).to_bytes(2, "big")
    adc_body[15] = 2  # WLA03
    rx_adc = _wrap_rx(CMD_ADC_DATA, bytes(adc_body))

    session_file = tmp_path / "replay_ssw526.json"
    session_file.write_text(
        json.dumps(
            {
                "target_address": DEFAULT_SSW526_ADDRESS,
                "captured_at": "2026-11-25T04:20:15+00:00",
                "services": [],
                "packets": [
                    {
                        "timestamp": "2026-11-25T04:20:14.700+00:00",
                        "direction": "notify",
                        "characteristic_uuid": CHAR_FFB2_NOTIFY_UUID,
                        "handle": 14,
                        "hex_spaced": rx_w_live.hex(" "),
                        "hex_compact": rx_w_live.hex(),
                        "length": len(rx_w_live),
                    },
                    {
                        "timestamp": "2026-11-25T04:20:14.920+00:00",
                        "direction": "notify",
                        "characteristic_uuid": CHAR_FFB2_NOTIFY_UUID,
                        "handle": 14,
                        "hex_spaced": rx_w_stable.hex(" "),
                        "hex_compact": rx_w_stable.hex(),
                        "length": len(rx_w_stable),
                    },
                    {
                        "timestamp": "2026-11-25T04:20:15.210+00:00",
                        "direction": "notify",
                        "characteristic_uuid": CHAR_FFB2_NOTIFY_UUID,
                        "handle": 14,
                        "hex_spaced": rx_adc.hex(" "),
                        "hex_compact": rx_adc.hex(),
                        "length": len(rx_adc),
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    prof = UserProfile(height_cm=167, weight_kg=106.1, age=23, sex=SexType.MALE, bfa_type_code=2)
    state, _ = replay_capture_session(session_file, prof)
    assert isinstance(state, Scale27MeasurementSession)
    assert state.is_stabilized is True
    assert state.has_impedance is True
    assert state.is_complete is True
    assert state.needs_adc_ack is True
    assert state.weight_kg == pytest.approx(106.1)
    assert state.impedance_ohm == pytest.approx(513.0)
    assert state.alg_type == 2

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
    assert report["measurement"]["weight_kg"] == pytest.approx(106.1)
    assert report["measurement"]["impedance_ohm"] == pytest.approx(513.0)
    assert report["algorithm"]["alg_type"] == 2
    assert report["body_composition"]["bfr"] == pytest.approx(37.3143424987793, abs=1e-4)
    assert report["body_composition"]["bmr"] == 1806

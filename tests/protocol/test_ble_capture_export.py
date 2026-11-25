"""Unit tests for BLE packet capture serialization and export utilities."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TOOLS_BLE_DIR = PROJECT_ROOT / "tools" / "ble"
FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures"
if str(TOOLS_BLE_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_BLE_DIR))

from ble_device import (  # noqa: E402
    CapturedPacket,
    bytes_to_hex,
    save_packets_binary,
    save_packets_csv,
)


SAMPLE_PACKETS = [
    {
        "timestamp": "2026-11-25T03:00:00+00:00",
        "direction": "notify",
        "characteristic_uuid": "0000ffb2-0000-1000-8000-00805f9b34fb",
        "handle": 19,
        "hex_spaced": "ac 02 01 00 ff",
        "hex_compact": "ac020100ff",
        "length": 5,
        "note": "synthetic_test_fixture",
    },
    {
        "timestamp": "2026-11-25T03:00:01+00:00",
        "direction": "read",
        "characteristic_uuid": "00002a24-0000-1000-8000-00805f9b34fb",
        "handle": 12,
        "hex_spaced": "53 53 57 35 32 36",
        "hex_compact": "535357353236",
        "length": 6,
        "note": "synthetic_initial_gatt_read",
    },
    {
        "timestamp": "2026-11-25T03:00:02+00:00",
        "direction": "write",
        "characteristic_uuid": "0000ffb1-0000-1000-8000-00805f9b34fb",
        "handle": None,
        "hex_spaced": "01 02 03",
        "hex_compact": "010203",
        "length": 3,
        "note": "verified_write: synthetic_fixture",
    },
]


def _decode_binary_frames(raw: bytes) -> list[tuple[int, bytes]]:
    frames: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(raw):
        direction = raw[offset]
        length = int.from_bytes(raw[offset + 1 : offset + 3], "big")
        payload = raw[offset + 3 : offset + 3 + length]
        assert len(payload) == length
        frames.append((direction, payload))
        offset += 3 + length
    assert offset == len(raw)
    return frames


def test_bytes_to_hex() -> None:
    assert bytes_to_hex(b"\xac\x00\xff") == "ac 00 ff"
    assert bytes_to_hex(bytearray([1, 2, 10])) == "01 02 0a"
    assert bytes_to_hex(b"") == ""
    assert bytes_to_hex(None) == ""


def test_save_packets_binary_matches_immutable_fixture(tmp_path: Path) -> None:
    fixture_bin = FIXTURES_DIR / "synthetic_ble_frames.bin"
    assert fixture_bin.exists()
    expected_raw = fixture_bin.read_bytes()

    out_bin = tmp_path / "capture.bin"
    save_packets_binary(SAMPLE_PACKETS, out_bin)
    raw = out_bin.read_bytes()
    assert raw == expected_raw

    frames = _decode_binary_frames(raw)
    assert frames == [
        (0, bytes.fromhex("ac020100ff")),
        (1, b"SSW526"),
        (2, bytes.fromhex("010203")),
    ]


def test_save_packets_csv_contents(tmp_path: Path) -> None:
    out_csv = tmp_path / "capture.csv"
    save_packets_csv(SAMPLE_PACKETS, out_csv)

    with out_csv.open("r", newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    assert len(rows) == 3
    assert rows[0]["direction"] == "notify"
    assert rows[0]["hex_compact"] == "ac020100ff"
    assert rows[1]["characteristic_uuid"] == "00002a24-0000-1000-8000-00805f9b34fb"
    assert rows[2]["note"] == "verified_write: synthetic_fixture"


def test_export_capture_cli(tmp_path: Path) -> None:
    session_json = tmp_path / "session.json"
    session_json.write_text(
        json.dumps(
            {
                "target_address": "00:11:22:33:44:55",
                "captured_at": "2026-11-25T03:00:00+00:00",
                "services": [],
                "packets": SAMPLE_PACKETS,
            }
        ),
        encoding="utf-8",
    )

    out_stem = tmp_path / "exported_session"
    res = subprocess.run(
        [
            sys.executable,
            str(TOOLS_BLE_DIR / "export_capture.py"),
            str(session_json),
            "--out-stem",
            str(out_stem),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Exported 3 packet(s)" in res.stdout
    assert (tmp_path / "exported_session.csv").exists()
    assert (tmp_path / "exported_session.bin").read_bytes() == (FIXTURES_DIR / "synthetic_ble_frames.bin").read_bytes()


def test_captured_packet_dataclass() -> None:
    pkt = CapturedPacket(
        timestamp="2026-11-25T03:00:00+00:00",
        direction="notify",
        characteristic_uuid="0000ffb2-0000-1000-8000-00805f9b34fb",
        handle=1,
        hex_spaced="aa bb",
        hex_compact="aabb",
        length=2,
    )
    assert pkt.length == 2

#!/usr/bin/env python3
"""Dedicated SSW526 live BLE capture & Scale27 decode CLI.

Connects to Dr Trust Legend 526 (`SSW526`), enumerates GATT characteristics,
subscribes to `0000FFB2`, saves raw unmodified packets with timestamps, decodes
frames via `Scale27` (`ICBleProtocolVerScaleNew2 = 106`), and optionally runs
native `libICBodyFatAlgorithms.so` correlation.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.device.ssw526_client import (  # noqa: E402
    DEFAULT_SSW526_ADDRESS,
    SSW526DeviceController,
    compute_body_composition_report,
    discover_ssw526_address,
    save_session_capture,
)
from src.models.user_profile import SexType, UserProfile  # noqa: E402
from src.protocol.ssw526_codec import format_decoded_frame_summary  # noqa: E402


async def _run(args: argparse.Namespace) -> None:
    target = args.address
    if not target:
        print(f"Scanning passively for SSW526 ({args.scan_timeout}s)...")
        target = await discover_ssw526_address(timeout=args.scan_timeout, preferred_address=DEFAULT_SSW526_ADDRESS)
    print(f"Target SSW526: {target}")

    profile = UserProfile(
        height_cm=args.height,
        weight_kg=args.weight,
        age=args.age,
        sex=SexType.MALE if args.sex == 1 else SexType.FEMALE,
        bfa_type_code=args.alg_type,
    )

    def _log_packet(frame, pkt) -> None:
        print(f"[{pkt.timestamp}] {pkt.characteristic_uuid[-8:-4].upper()} len={pkt.length:02d} raw={pkt.hex_spaced}")
        print(f"  -> {format_decoded_frame_summary(frame)}")

    ctrl = SSW526DeviceController(
        address=target,
        user_profile=profile,
        timeout=args.timeout,
        send_init=args.init,
        on_packet=_log_packet,
    )
    session_data = await ctrl.run_measurement(duration=args.duration, stop_on_complete=not args.full_window)

    print(f"\nGATT Services ({len(session_data['services'])}):")
    for svc in session_data["services"]:
        print(f"  Service {svc['uuid']} (handle=0x{svc['handle']:04x})")
        for ch in svc["characteristics"]:
            print(f"    Char {ch['uuid']} (handle=0x{ch['handle']:04x}, props={ch['properties']})")

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_addr = target.replace(":", "-")
    stem = args.out_stem or (PROJECT_ROOT / "captures" / "sessions" / f"ssw526_{safe_addr}_{ts}")
    paths = save_session_capture(session_data, stem)
    print(f"\nSaved {len(session_data['packets'])} unmodified packet(s) -> {paths['json']}, {paths['csv']}, {paths['bin']}")

    if ctrl.session.is_stabilized or ctrl.session.weight_kg > 0:
        meas = ctrl.session.to_raw_measurement()
        print(f"Decoded Measurement: weight={meas.weight_kg} kg ({meas.weight_g} g), imp={meas.impedance_ohm} ohm, stable={meas.is_stabilized}")
        if args.correlate:
            report = compute_body_composition_report(
                meas,
                profile,
                protocol_alg_type=ctrl.session.alg_type,
                alg_type=args.alg_type,
            )
            print("Algorithm Mapping:", json.dumps(report["algorithm"], indent=2))
            print("Native BIA Correlation:", json.dumps(report["body_composition"], indent=2))
    else:
        print("No weight measurement packets decoded within capture window.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Live SSW526 BLE capture and Scale27 decoder.")
    parser.add_argument("--address", default=None, help=f"Explicit MAC address (default: auto-discover or {DEFAULT_SSW526_ADDRESS}).")
    parser.add_argument("--scan-timeout", type=float, default=12.0, help="Passive discovery timeout in seconds.")
    parser.add_argument("--timeout", type=float, default=15.0, help="BLE connection timeout in seconds.")
    parser.add_argument("--duration", type=float, default=25.0, help="Notification capture duration in seconds.")
    parser.add_argument("--init", action="store_true", help="Transmit verified ICWeightScale27Worker 0xD1/0xD0 init & 0xDF ACK sequence.")
    parser.add_argument("--full-window", action="store_true", help="Do not exit early after receiving stabilized weight+ADC.")
    parser.add_argument("--correlate", action="store_true", help="Run libICBodyFatAlgorithms.so Unicorn harness on decoded result.")
    parser.add_argument("--height", type=int, default=167)
    parser.add_argument("--age", type=int, default=23)
    parser.add_argument("--sex", type=int, default=1, choices=[1, 2], help="1=Male, 2=Female")
    parser.add_argument("--weight", type=float, default=70.0)
    parser.add_argument("--alg-type", type=int, default=2, help="BFA algorithm enum (default 2=WLA03)")
    parser.add_argument("--out-stem", type=Path, default=None)
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()

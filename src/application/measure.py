#!/usr/bin/env python3
"""Independent end-to-end measurement & BIA CLI for Dr Trust Legend 526 (`SSW526`).

Usage:
    python -m src.application.measure --device SSW526 --height 167 --age 23 --sex 1
    python -m src.application.measure --device SSW526 --replay <capture.json> --height 167 --age 23 --sex 1
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.device.ssw526_client import (  # noqa: E402
    DEFAULT_SSW526_ADDRESS,
    SSW526DeviceController,
    Scale27MeasurementSession,
    compute_body_composition_report,
    discover_ssw526_address,
    save_session_capture,
)
from src.models.user_profile import PeopleType, SexType, UserProfile, WeightUnit  # noqa: E402
from src.protocol.ssw526_codec import format_decoded_frame_summary  # noqa: E402


def replay_capture_session(capture_json: Path, profile: UserProfile) -> tuple[Scale27MeasurementSession, dict[str, Any]]:
    """Decode an archived Bleak session JSON deterministically without touching live BLE hardware."""
    raw_session = json.loads(capture_json.read_text(encoding="utf-8"))
    state = Scale27MeasurementSession(user_profile=profile)
    for pkt in raw_session.get("packets", []):
        if pkt.get("direction") != "notify":
            continue
        payload = bytes.fromhex(pkt["hex_compact"])
        state.ingest_notification(payload, timestamp=pkt.get("timestamp"))
    return state, raw_session


def run_measure_pipeline(args: argparse.Namespace) -> dict[str, Any]:
    """Execute live BLE measurement or offline capture replay + native BIA calculation."""
    profile = UserProfile(
        height_cm=args.height,
        weight_kg=args.weight,
        age=args.age,
        sex=SexType.MALE if args.sex == 1 else SexType.FEMALE,
        people_type=PeopleType.SPORTMAN if args.athlete else PeopleType.NORMAL,
        weight_unit=WeightUnit.KG,
        bfa_type_code=args.alg_type,
        target_weight_kg=args.target_weight,
    )

    if args.replay:
        state, session_data = replay_capture_session(args.replay, profile)
        capture_paths: dict[str, str] = {"replay_source": str(args.replay)}
    else:
        if args.device.upper() != "SSW526":
            raise ValueError(f"Unsupported device '{args.device}'; only SSW526 is currently implemented.")

        async def _live() -> tuple[Scale27MeasurementSession, dict[str, Any], str]:
            addr = args.address or await discover_ssw526_address(
                timeout=args.scan_timeout,
                preferred_address=DEFAULT_SSW526_ADDRESS,
            )
            if not args.json:
                print(f"[BLE] Connecting to {args.device} ({addr})...")

            def _on_pkt(frame, pkt) -> None:
                if not args.json:
                    print(f"[RX] {pkt.hex_spaced} -> {format_decoded_frame_summary(frame)}")

            ctrl = SSW526DeviceController(
                address=addr,
                user_profile=profile,
                timeout=args.timeout,
                send_init=not args.passive,
                on_packet=_on_pkt,
            )
            data = await ctrl.run_measurement(duration=args.duration, stop_on_complete=True)
            return ctrl.session, data, addr

        state, session_data, addr = asyncio.run(_live())
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_addr = addr.replace(":", "-")
        stem = args.out_dir / f"measure_{safe_addr}_{ts}"
        saved = save_session_capture(session_data, stem)
        capture_paths = {k: str(v) for k, v in saved.items()}

    if not state.is_stabilized and state.weight_kg <= 0.0:
        raise RuntimeError(
            f"No weight measurement received from SSW526 (packets_captured={len(session_data.get('packets', []))})."
        )

    raw_meas = state.to_raw_measurement()
    report = compute_body_composition_report(
        raw_meas,
        profile,
        protocol_alg_type=state.alg_type,
        alg_type=args.alg_type,
    )
    report["session"] = {
        "device": args.device,
        "target_address": session_data.get("target_address"),
        "packets_captured": len(session_data.get("packets", [])),
        "decoded_frames": state.decoded_frames,
        "capture_files": capture_paths,
    }
    return report


def _print_human_report(report: dict[str, Any]) -> None:
    m = report["measurement"]
    bc = report["body_composition"]
    alg = report["algorithm"]
    print("\n=== Dr Trust Legend 526 (SSW526) Measurement Report ===")
    print(f"Weight            : {m['weight_kg']:.2f} kg ({m['weight_g']} g, stabilized={m['is_stabilized']})")
    print(
        f"Impedance         : {m['impedance_ohm']:.1f} ohm ({alg['impedance_source']}, "
        f"protocol_alg_type={alg['protocol_alg_type']}, "
        f"bfa={alg['android_bfa_type']}, native_alg_type={alg['native_alg_type']})"
    )
    print(f"BMI               : {bc['bmi']:.1f} ({alg['obesity_level']})")
    print(f"Body Fat          : {bc['bfr']:.2f} %")
    print(f"Subcutaneous Fat  : {bc['subcutfat']:.2f} %")
    print(f"Visceral Fat      : {bc['vfal']:.2f}")
    print(f"Muscle            : {bc['muscle']:.2f} % (Skeletal Muscle: {bc['sm']:.2f} %)")
    print(f"Body Water        : {bc['water']:.2f} %")
    print(f"Protein           : {bc['protein']:.2f} %")
    print(f"Bone Mass         : {bc['bone']:.2f} kg")
    print(f"BMR               : {bc['bmr']} kcal (Standard: {bc['bmrStandard']} kcal)")
    print(f"Metabolic Age     : {bc['age']} yr | Body Score: {bc['bodyScore']:.0f}")
    print(f"Target Weight     : {bc['weightTarget']:.1f} kg (Standard: {bc['weightStandard']:.1f} kg)")
    print(f"Capture Files     : {report['session']['capture_files']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent Dr Trust Legend 526 (SSW526) measurement CLI.")
    parser.add_argument("--device", default="SSW526", help="Target scale model name (default: SSW526).")
    parser.add_argument("--address", default=None, help="Explicit Bluetooth address override.")
    parser.add_argument("--height", type=int, default=167, help="User height in cm.")
    parser.add_argument("--age", type=int, default=23, help="User age in years.")
    parser.add_argument("--sex", type=int, default=1, choices=[1, 2], help="1=Male, 2=Female.")
    parser.add_argument("--weight", type=float, default=70.0, help="Prior weight hint sent in 0xD0/0xD1 config.")
    parser.add_argument("--target-weight", type=float, default=65.0, help="Target weight hint in kg.")
    parser.add_argument("--athlete", action="store_true", help="Use PeopleType.SPORTMAN.")
    parser.add_argument("--alg-type", type=int, default=2, help="Default BFA algorithm ID if omitted in 0xD6 (2=WLA03).")
    parser.add_argument("--scan-timeout", type=float, default=12.0, help="Discovery scan timeout (s).")
    parser.add_argument("--timeout", type=float, default=15.0, help="BLE connection timeout (s).")
    parser.add_argument("--duration", type=float, default=25.0, help="Weigh-in capture window (s).")
    parser.add_argument("--passive", action="store_true", help="Listen passively without sending 0xD1/0xD0 init commands.")
    parser.add_argument("--replay", type=Path, default=None, help="Replay an archived capture session JSON offline.")
    parser.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "captures" / "sessions", help="Output directory for raw capture logs.")
    parser.add_argument("--json", action="store_true", help="Emit complete machine-readable JSON report.")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )

    try:
        report = run_measure_pipeline(args)
    except Exception as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

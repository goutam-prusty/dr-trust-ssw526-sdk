"""CLI to capture live GATT notifications and verified commands from a selected BLE device."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime
from pathlib import Path

from ble_device import BleScaleSession, save_packets_binary, save_packets_csv, write_json


async def _run(args: argparse.Namespace) -> None:
    async with BleScaleSession(args.address, timeout=args.timeout) as session:
        await session.enumerate_gatt(read_readable=True)
        subs = await session.subscribe_all_notifications()
        print(f"Subscribed to {len(subs)} characteristic(s): {subs}")

        if args.write_char and args.write_hex:
            if not args.provenance:
                raise ValueError("--provenance is required whenever --write-hex is specified.")
            payload = bytes.fromhex(args.write_hex.replace(" ", ""))
            await session.write_verified_command(
                char_uuid=args.write_char,
                payload=payload,
                provenance=args.provenance,
                response=not args.write_without_response,
            )
            print(f"Sent verified write to {args.write_char}: {payload.hex(' ')}")

        print(f"Capturing notifications for {args.duration}s...")
        await asyncio.sleep(args.duration)

        data = session.to_dict()
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_addr = args.address.replace(":", "-")
        stem = args.out_stem or Path(f"captures/sessions/session_{safe_addr}_{ts}")
        write_json(data, Path(f"{stem}.json"))
        save_packets_csv(data["packets"], Path(f"{stem}.csv"))
        save_packets_binary(data["packets"], Path(f"{stem}.bin"))
        print(f"Captured {len(data['packets'])} packet(s) -> {stem}.{{json,csv,bin}}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Capture BLE GATT notifications from an explicitly chosen device.")
    parser.add_argument("address", help="Explicit target Bluetooth address.")
    parser.add_argument("--duration", type=float, default=30.0, help="Capture window in seconds.")
    parser.add_argument("--timeout", type=float, default=15.0, help="Connection timeout in seconds.")
    parser.add_argument("--write-char", type=str, default=None, help="Verified characteristic UUID to write.")
    parser.add_argument("--write-hex", type=str, default=None, help="Verified hex payload to write.")
    parser.add_argument("--provenance", type=str, default="", help="APK/protocol reference justifying the write.")
    parser.add_argument("--write-without-response", action="store_true")
    parser.add_argument("--out-stem", type=Path, default=None, help="Output path stem without extension.")
    args = parser.parse_args()
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()

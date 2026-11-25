"""CLI to connect to an explicitly selected BLE device and enumerate its GATT table."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime
from pathlib import Path

from ble_device import BleScaleSession, write_json


async def _run(args: argparse.Namespace) -> None:
    async with BleScaleSession(args.address, timeout=args.timeout) as session:
        services = await session.enumerate_gatt(read_readable=not args.no_read)
        print(f"Connected to {args.address}. Discovered {len(services)} service(s):")
        for svc in services:
            print(f"  Service {svc.uuid} (handle={svc.handle}) {svc.description}")
            for ch in svc.characteristics:
                props = ",".join(ch.properties)
                extra = f" val={ch.initial_read_hex}" if ch.initial_read_hex else ""
                print(f"    Char {ch.uuid} [{props}]{extra}")

        out_path = args.out
        if out_path is None:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_addr = args.address.replace(":", "-")
            out_path = Path(f"captures/gatt/gatt_{safe_addr}_{ts}.json")
        write_json(session.to_dict(), out_path)
        print(f"Saved GATT inspection to {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Enumerate GATT services/characteristics of a specific BLE device.")
    parser.add_argument("address", help="Explicit target Bluetooth address (MAC or Windows BLE ID).")
    parser.add_argument("--timeout", type=float, default=15.0, help="Connection/scan timeout in seconds.")
    parser.add_argument("--no-read", action="store_true", help="Skip reading readable characteristics.")
    parser.add_argument("--out", type=Path, default=None, help="Output JSON file path.")
    args = parser.parse_args()
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()

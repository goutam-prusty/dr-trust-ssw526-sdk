"""CLI to passively scan nearby BLE devices and record advertisements."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from ble_device import scan_ble_devices, write_json


async def _run(args: argparse.Namespace) -> None:
    records = await scan_ble_devices(
        timeout=args.timeout,
        name_filter=args.name,
        address_filter=args.address,
    )
    print(f"Observed {len(records)} BLE advertisement(s):")
    for r in records:
        print(
            f"  {r.address:18s} RSSI={str(r.rssi):>4s}  name={r.name!r}  "
            f"mfg={r.manufacturer_data_hex}  uuids={r.service_uuids}"
        )

    out_path = args.out
    if out_path is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = Path(f"captures/advertisements/scan_{ts}.json")
    write_json([asdict(r) for r in records], out_path)
    print(f"Saved advertisement scan to {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Passively scan nearby BLE advertisements.")
    parser.add_argument("--timeout", type=float, default=10.0, help="Scan duration in seconds.")
    parser.add_argument("--name", type=str, default=None, help="Case-insensitive device name filter.")
    parser.add_argument("--address", type=str, default=None, help="Exact Bluetooth address filter.")
    parser.add_argument("--out", type=Path, default=None, help="Output JSON file path.")
    args = parser.parse_args()
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()

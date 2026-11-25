"""Export captured BLE session JSON into CSV and length-prefixed binary streams."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ble_device import save_packets_binary, save_packets_csv


def main() -> None:
    parser = argparse.ArgumentParser(description="Export a captured BLE JSON session to CSV and raw binary.")
    parser.add_argument("input_json", type=Path, help="Path to session JSON capture.")
    parser.add_argument("--out-stem", type=Path, default=None, help="Output path stem without extension.")
    args = parser.parse_args()

    payload = json.loads(args.input_json.read_text(encoding="utf-8"))
    packets = payload.get("packets", [])
    stem = args.out_stem or args.input_json.with_suffix("")
    csv_path = Path(f"{stem}.csv")
    bin_path = Path(f"{stem}.bin")
    save_packets_csv(packets, csv_path)
    save_packets_binary(packets, bin_path)
    print(f"Exported {len(packets)} packet(s) to {csv_path} and {bin_path}")


if __name__ == "__main__":
    main()

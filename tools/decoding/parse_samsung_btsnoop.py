#!/usr/bin/env python3
"""Parse Samsung One UI BTSNOOP_LOG_SUMMARY captures and summarize HCI/ATT traffic."""

from __future__ import annotations

import argparse
import json
import struct
from collections import Counter
from pathlib import Path
from typing import Any

ATT_OPCODES = {
    0x01: "ERROR_RSP",
    0x02: "MTU_REQ",
    0x03: "MTU_RSP",
    0x04: "FIND_INFO_REQ",
    0x05: "FIND_INFO_RSP",
    0x06: "FIND_BY_TYPE_REQ",
    0x07: "FIND_BY_TYPE_RSP",
    0x08: "READ_BY_TYPE_REQ",
    0x09: "READ_BY_TYPE_RSP",
    0x0A: "READ_REQ",
    0x0B: "READ_RSP",
    0x0C: "READ_BLOB_REQ",
    0x0D: "READ_BLOB_RSP",
    0x10: "READ_BY_GRP_REQ",
    0x11: "READ_BY_GRP_RSP",
    0x12: "WRITE_REQ",
    0x13: "WRITE_RSP",
    0x16: "PREP_WRITE_REQ",
    0x17: "PREP_WRITE_RSP",
    0x18: "EXEC_WRITE_REQ",
    0x19: "EXEC_WRITE_RSP",
    0x1B: "HANDLE_VALUE_NTF",
    0x1D: "HANDLE_VALUE_IND",
    0x1E: "HANDLE_VALUE_CFM",
    0x52: "WRITE_CMD",
}


def inspect_first_records(raw: bytes, offset: int) -> None:
    """Print raw hex of the start of the stream to verify framing."""
    print(f"[debug] stream_len={len(raw)} start_offset={offset} head_hex={raw[offset:offset+64].hex(' ')}")


def parse_samsung_records(data: bytes) -> dict[str, Any]:
    """Parse Samsung `<HHI` BTSNOOP_LOG_SUMMARY records starting after optional 16B btsnoop header."""
    offset = 0
    header_skipped = False
    if data.startswith(b"btsnoop\x00"):
        offset = 16
        header_skipped = True

    records: list[dict[str, Any]] = []
    pos = offset
    n = len(data)
    parse_error: str | None = None

    while pos + 8 <= n:
        plen, olen, ts_delta = struct.unpack_from("<HHI", data, pos)
        if plen == 0 or plen > 4096 or pos + 8 + plen > n:
            parse_error = f"Stopped at offset {pos}/{n}: plen={plen}, olen={olen}, ts_delta={ts_delta}, next_bytes={data[pos:pos+24].hex(' ')}"
            break
        payload = data[pos + 8 : pos + 8 + plen]
        pos += 8 + plen

        rec: dict[str, Any] = {
            "idx": len(records),
            "offset": pos - 8 - plen,
            "plen": plen,
            "olen": olen,
            "ts_delta": ts_delta,
            "raw_hex": payload.hex(),
        }
        if plen >= 2:
            rec["b0"] = payload[0]
            rec["b1"] = payload[1]
        records.append(rec)

    # Check common layouts: Samsung BTSNOOP_LOG_SUMMARY often prefixes direction/flags + H4 type, OR H4 directly
    b0_counts = Counter(r.get("b0") for r in records)
    b0_b1_counts = Counter((r.get("b0"), r.get("b1")) for r in records)

    # Try locating known target markers across ALL records
    target_mac_rev = bytes.fromhex("903aba16f480")
    target_mac_fwd = bytes.fromhex("80f416ba3a90")
    ssw_hits = []
    acl_att_candidates = []
    non_adv_records = []

    for r in records:
        raw = bytes.fromhex(r["raw_hex"])
        has_ssw = b"SSW526" in raw or target_mac_rev in raw or target_mac_fwd in raw or b"\xb0\xff" in raw
        if has_ssw:
            ssw_hits.append(r)

        # Detect H4 either at raw[0] or raw[1] (e.g., flag byte + H4 type)
        # In standard Samsung summary, let's inspect both raw[0] in (1,2,3,4) and raw[1] in (1,2,3,4),
        # or check if raw[0] is truncated direction/channel.
        h4_type = raw[0] if raw else None
        # Also inspect L2CAP ATT CID (0x0004 LE ATT: length_u16, 0x04, 0x00, opcode, ...)
        # Search for L2CAP CID 0x0004 preceded by valid remaining length inside ACL packet
        att_info = None
        for h4_off in (0, 1, 2):
            if len(raw) >= h4_off + 1 + 4 + 4 and raw[h4_off] == 0x02:
                # ACL header: handle_flags(2), data_len(2), l2cap_len(2), cid(2)
                acl_handle_flags, acl_len, l2cap_len, cid = struct.unpack_from("<HHHH", raw, h4_off + 1)
                if cid == 0x0004 and acl_len == l2cap_len + 4 and l2cap_len >= 1:
                    att_payload = raw[h4_off + 9 : h4_off + 9 + l2cap_len]
                    op = att_payload[0] if att_payload else None
                    att_handle = struct.unpack_from("<H", att_payload, 1)[0] if len(att_payload) >= 3 and op in (0x0A, 0x0B, 0x12, 0x1B, 0x1D, 0x52) else None
                    att_info = {
                        "h4_off": h4_off,
                        "conn_handle": acl_handle_flags & 0x0FFF,
                        "opcode": op,
                        "opcode_name": ATT_OPCODES.get(op, f"0x{op:02x}") if op is not None else None,
                        "att_handle": f"0x{att_handle:04x}" if att_handle is not None else None,
                        "att_hex": att_payload.hex(),
                    }
                    break
        if att_info:
            acl_att_candidates.append({**r, "att": att_info})

        # Also check non-LE-Advertising-Report records (not HCI Event 0x04 subevent 0x3E/0x02 or 0x0D)
        is_adv = False
        for ev_off in (0, 1):
            if len(raw) >= ev_off + 4 and raw[ev_off] == 0x04 and raw[ev_off + 1] == 0x3E and raw[ev_off + 3] in (0x02, 0x0D):
                is_adv = True
                break
        if not is_adv:
            non_adv_records.append(r)

    return {
        "file_size": n,
        "header_skipped": header_skipped,
        "parsed_end_offset": pos,
        "trailing_bytes": n - pos,
        "parse_error": parse_error,
        "total_records": len(records),
        "b0_counts": {f"0x{k:02x}" if k is not None else "None": v for k, v in b0_counts.most_common(20)},
        "b0_b1_top": [(f"0x{k[0]:02x}" if k[0] is not None else None, f"0x{k[1]:02x}" if k[1] is not None else None, v) for k, v in b0_b1_counts.most_common(25)],
        "ssw_hit_count": len(ssw_hits),
        "acl_att_count": len(acl_att_candidates),
        "non_adv_count": len(non_adv_records),
        "sample_records_head": records[:10],
        "ssw_hits_sample": ssw_hits[:10],
        "acl_att_packets": acl_att_candidates,
        "non_adv_sample": non_adv_records[:40],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect Samsung BTSNOOP_LOG_SUMMARY captures.")
    parser.add_argument("path", type=Path, help="Path to extracted btsnoop log")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON summary output")
    args = parser.parse_args()

    data = args.path.read_bytes()
    result = parse_samsung_records(data)

    print(f"File: {args.path} ({result['file_size']} bytes, btsnoop_header_skipped={result['header_skipped']})")
    print(f"Parsed records: {result['total_records']} (end={result['parsed_end_offset']}, trailing={result['trailing_bytes']})")
    if result["parse_error"]:
        print(f"Parse note: {result['parse_error']}")
    print(f"Top b0 counts: {result['b0_counts']}")
    print(f"Top (b0, b1): {result['b0_b1_top'][:15]}")
    print(f"SSW526 marker hits: {result['ssw_hit_count']}")
    print(f"ACL/ATT packets: {result['acl_att_count']}")
    print(f"Non-LE-adv records: {result['non_adv_count']}")

    print("\n--- First 5 records ---")
    for r in result["sample_records_head"][:5]:
        print(f"  #{r['idx']} off={r['offset']} plen={r['plen']} olen={r['olen']} dt={r['ts_delta']} hex={r['raw_hex'][:96]}")

    print("\n--- Non-LE-adv sample (up to 40) ---")
    for r in result["non_adv_sample"]:
        print(f"  #{r['idx']} off={r['offset']} plen={r['plen']} olen={r['olen']} dt={r['ts_delta']} hex={r['raw_hex'][:128]}")

    if result["acl_att_packets"]:
        print("\n--- ACL/ATT packets ---")
        for r in result["acl_att_packets"][:50]:
            print(f"  #{r['idx']} att={r['att']}")

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"\nWrote JSON summary to {args.json_out}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Extract PLT/GOT imports, __ICBodyFatAlgorithmResult__ struct offsets from native_calc,
and key BLE packet framing functions from Icomon native ELF binaries.
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SO_DIR = PROJECT_ROOT / "analysis" / "native-libraries" / "arm64-v8a"
REPORT_DIR = PROJECT_ROOT / "analysis" / "native-libraries" / "reports"

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from inspect_icomon_natives import ElfImage


def decode_native_calc_result_offsets(bfa: ElfImage) -> list[dict[str, Any]]:
    """Decode result struct offsets (relative to sp+0x158) and key strings in native_calc."""
    sym = bfa.name_to_sym["Java_com_icomon_icbodyfatalgorithms_ICBodyFatAlgorithms_native_1calc"]
    start_addr = sym["addr"]
    size = sym["size"]
    code = bfa.vaddr_to_bytes(start_addr, size)
    assert code is not None
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(code, start_addr))

    # Track recent ldr from [sp, #imm] / [xN] around sp+0x158..0x3a7 and ICValue constructors
    # Also resolve adrp+add strings and inline SSO strings written to [sp, #0x30..] or [x29, #...]
    plt_map = bfa.plt_map
    adrp_pages: dict[str, int] = {}

    fields: list[dict[str, Any]] = []
    after_calc = False
    recent_loads: list[tuple[int, int, str]] = []  # (addr, struct_off, load_type)
    last_icval_ctor = None
    buf_bytes: dict[int, int] = {}  # stack offset -> byte (simple tracker for SSO strings around sp+0x30..0x48)

    def _set_imm(sp_off: int, val: int, width: int) -> None:
        for i in range(width):
            buf_bytes[sp_off + i] = (val >> (8 * i)) & 0xFF

    reg_vals: dict[str, int] = {}
    last_rodata_ptr: dict[str, int] = {}

    for idx, insn in enumerate(insns):
        addr = insn.address
        mn = insn.mnemonic
        ops = insn.op_str

        if mn == "bl" and ops.startswith("#0x"):
            tgt = int(ops[1:], 16)
            name = plt_map.get(tgt) or bfa.addr_to_sym.get(tgt, "")
            if "_ZN18ICBodyFatAlgorithm4calcE" in name:
                after_calc = True
                recent_loads.clear()
                continue
            if not after_calc:
                continue
            if "_ZN6icomon9algorithm7ICValueC1E" in name:
                last_icval_ctor = name.split("C1E", 1)[1]
                buf_bytes.clear()
                last_rodata_ptr.clear()
                reg_vals.clear()
            elif "__emplace_unique_key_args" in name:
                # Reconstruct key string from buf_bytes[0x30..]
                sso_len_byte = buf_bytes.get(0x30, 0)
                key_str = None
                if (sso_len_byte & 1) == 0 and sso_len_byte > 0:
                    raw = bytes(buf_bytes.get(0x31 + i, 0) for i in range(sso_len_byte >> 1))
                    key_str = raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                else:
                    # Fallback: try contiguous ASCII starting at 0x31
                    raw_b = []
                    for i in range(22):
                        b = buf_bytes.get(0x31 + i)
                        if b is None or b == 0:
                            break
                        raw_b.append(b)
                    if raw_b:
                        key_str = bytes(raw_b).decode("ascii", errors="replace")
                if not key_str:
                    # Maybe long string loaded from rodata ptr
                    for r, paddr in last_rodata_ptr.items():
                        s = bfa.read_cstring(paddr)
                        if s:
                            key_str = s
                            break
                src_off = recent_loads[-1] if recent_loads else None
                fields.append(
                    {
                        "key": key_str,
                        "icvalue_ctor": last_icval_ctor,
                        "result_offset_hex": hex(src_off[1]) if src_off else None,
                        "result_offset_dec": src_off[1] if src_off else None,
                        "load_kind": src_off[2] if src_off else None,
                        "insn_addr": hex(addr),
                    }
                )
                buf_bytes.clear()
                last_icval_ctor = None
            continue

        if not after_calc:
            continue

        # Track result struct reads at sp + 0x158 .. sp + 0x3a8
        m_ld = re.match(r"^([dxw]\d+),\s*\[sp,\s*#(0x[0-9a-fA-F]+|\d+)\]$", ops)
        if mn in ("ldr", "ldrsb", "ldrsh", "ldrsw", "ldrh", "ldrb") and m_ld:
            sp_off = int(m_ld.group(2), 0)
            if 0x158 <= sp_off < 0x3A8:
                recent_loads.append((addr, sp_off - 0x158, f"{mn} {m_ld.group(1)[0]}"))

        # Track constant moves & stores to sp+0x30..0x48 for SSO key decoding
        if mn == "adrp":
            m = re.match(r"^(x\d+),\s*#(0x[0-9a-fA-F]+)$", ops)
            if m:
                adrp_pages[m.group(1)] = int(m.group(2), 16)
        elif mn == "add":
            m = re.match(r"^(x\d+),\s*(x\d+),\s*#(0x[0-9a-fA-F]+|\d+)$", ops)
            if m and m.group(2) in adrp_pages:
                tgt = adrp_pages[m.group(2)] + int(m.group(3), 0)
                last_rodata_ptr[m.group(1)] = tgt
                adrp_pages[m.group(1)] = tgt
        elif mn == "mov":
            m = re.match(r"^([wx]\d+),\s*#(0x[0-9a-fA-F]+|\d+)$", ops)
            if m:
                reg_vals[m.group(1)] = int(m.group(2), 0)
                reg_vals["x" + m.group(1)[1:]] = reg_vals[m.group(1)]
                reg_vals["w" + m.group(1)[1:]] = reg_vals[m.group(1)] & 0xFFFFFFFF
        elif mn == "movk":
            m = re.match(r"^([wx]\d+),\s*#(0x[0-9a-fA-F]+|\d+),\s*lsl #(0x[0-9a-fA-F]+|\d+)$", ops)
            if m:
                reg = m.group(1)
                imm = int(m.group(2), 0)
                sh = int(m.group(3), 0)
                cur = reg_vals.get(reg, 0) & ~(0xFFFF << sh)
                nv = cur | (imm << sh)
                reg_vals[reg] = nv
                reg_vals["x" + reg[1:]] = nv
                reg_vals["w" + reg[1:]] = nv & 0xFFFFFFFF
        elif mn in ("strb", "sturb", "strh", "sturh", "str", "stur"):
            m_st = re.match(r"^([wx]\d+|wzr|xzr),\s*\[sp,\s*#(0x[0-9a-fA-F]+|\d+)\]$", ops)
            # Note some use xN register holding sp+0x30! Handle [sp, #off] first
            if m_st:
                reg, off_s = m_st.group(1), int(m_st.group(2), 0)
                if 0x30 <= off_s < 0x50:
                    val = 0 if reg in ("wzr", "xzr") else reg_vals.get(reg)
                    if val is not None:
                        w = 1 if mn.endswith("b") else (2 if mn.endswith("h") else (4 if reg.startswith("w") else 8))
                        _set_imm(off_s, val, w)
                    elif reg in last_rodata_ptr and mn.startswith("st") and off_s in (0x31, 0x38, 0x40):
                        pass
            # Also check ldr reg, [rodata_ptr] loading 8 bytes or 4 bytes from rodata string
        elif mn.startswith("ldr"):
            m_ro = re.match(r"^([wxq]\d+),\s*\[(x\d+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]$", ops)
            if m_ro and m_ro.group(2) in last_rodata_ptr:
                paddr = last_rodata_ptr[m_ro.group(2)] + (int(m_ro.group(3), 0) if m_ro.group(3) else 0)
                reg = m_ro.group(1)
                nbytes = 16 if reg.startswith("q") else (8 if reg.startswith("x") else 4)
                raw = bfa.vaddr_to_bytes(paddr, nbytes)
                if raw:
                    val = int.from_bytes(raw, "little")
                    reg_vals[reg] = val
                    reg_vals["x" + reg[1:]] = val
                    reg_vals["w" + reg[1:]] = val & 0xFFFFFFFF

    return fields


def main() -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    bfa = ElfImage(SO_DIR / "libICBodyFatAlgorithms.so")
    ble = ElfImage(SO_DIR / "libICBleProtocol.so")

    # 1. Exact PLT imports needed for Unicorn hooking
    plt_info = {
        "libICBodyFatAlgorithms.so": sorted(set(bfa.plt_map.values())),
        "libICBleProtocol.so": sorted(set(ble.plt_map.values())),
    }
    (REPORT_DIR / "plt_imports.json").write_text(json.dumps(plt_info, indent=2) + "\n", encoding="utf-8")

    # 2. Decode native_calc result struct field offsets
    fields = decode_native_calc_result_offsets(bfa)
    (REPORT_DIR / "bfa_result_struct_layout.json").write_text(json.dumps(fields, indent=2) + "\n", encoding="utf-8")

    # 3. Disassemble splitData & init summaries & decodeNewHistoryData for BLE protocols
    extra_ble_syms = ble.find_symbols([
        r"_ZN6icomon8protocol18ICBleScaleProtocol9splitDataEPcj",
        r"_ZN6icomon8protocol21ICBleScaleNewProtocol9splitDataEPcj",
        r"_ZN6icomon8protocol25ICBleScaleGeneralProtocol9splitDataEPcjjj",
        r"_ZN6icomon8protocol18ICBleScaleProtocol4initEv",
        r"_ZN6icomon8protocol21ICBleScaleNewProtocol4initEv",
        r"_ZN6icomon8protocol20ICBleProtocolFactory4initEv",
    ])
    lines: list[str] = []
    for sym in extra_ble_syms:
        lines.extend(ble.disasm_symbol(sym, max_bytes=8192))
        lines.append("")
    (REPORT_DIR / "ble_split_and_init_disasm.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"BFA PLT imports: {len(plt_info['libICBodyFatAlgorithms.so'])}, BLE PLT imports: {len(plt_info['libICBleProtocol.so'])}")
    print(f"Extracted {len(fields)} result field mappings from native_calc -> bfa_result_struct_layout.json")
    for f in fields[:20]:
        print(" ", f)


if __name__ == "__main__":
    main()

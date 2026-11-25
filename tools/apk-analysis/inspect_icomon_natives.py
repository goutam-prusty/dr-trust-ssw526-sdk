#!/usr/bin/env python3
"""Deep static inspection of Icomon ARM64 native libraries (libICBodyFatAlgorithms.so, libICBleProtocol.so).

Extracts annotated ARM64 disassembly (PLT calls, internal function calls, .rodata C strings,
and .rodata float64/uint32 literal loads) plus .rodata string catalogs into:
  - analysis/native-libraries/reports/bfa_deep_disasm.txt
  - analysis/native-libraries/reports/ble_deep_disasm.txt
  - analysis/native-libraries/reports/native_rodata_strings.txt
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SO_DIR = PROJECT_ROOT / "analysis" / "native-libraries" / "arm64-v8a"
REPORT_DIR = PROJECT_ROOT / "analysis" / "native-libraries" / "reports"


class ElfImage:
    """Read-only ELF64 AArch64 helper for symbol, PLT, GOT, and .rodata resolution."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.raw = path.read_bytes()
        with path.open("rb") as fh:
            self.elf = ELFFile(fh)
            self.sections: dict[str, tuple[int, bytes]] = {}
            for sec in self.elf.iter_sections():
                addr = int(sec["sh_addr"])
                if addr > 0 and sec["sh_type"] != "SHT_NOBITS":
                    self.sections[sec.name] = (addr, sec.data())
            self.dynsym = self.elf.get_section_by_name(".dynsym")
            self.symbols: list[dict[str, Any]] = []
            self.addr_to_sym: dict[int, str] = {}
            self.name_to_sym: dict[str, dict[str, Any]] = {}
            if isinstance(self.dynsym, SymbolTableSection):
                for idx, sym in enumerate(self.dynsym.iter_symbols()):
                    name = sym.name
                    val = int(sym["st_value"])
                    size = int(sym["st_size"])
                    shndx = sym["st_shndx"]
                    entry = {
                        "idx": idx,
                        "name": name,
                        "addr": val,
                        "size": size,
                        "shndx": shndx,
                        "type": sym["st_info"]["type"],
                    }
                    self.symbols.append(entry)
                    if shndx != "SHN_UNDEF" and val:
                        self.addr_to_sym[val] = name
                        self.name_to_sym[name] = entry
            self.plt_map = self._build_plt_map()
            self.got_map = self._build_dyn_reloc_map()

    def _build_plt_map(self) -> dict[int, str]:
        plt = self.elf.get_section_by_name(".plt")
        rela_plt = self.elf.get_section_by_name(".rela.plt")
        if plt is None or rela_plt is None or self.dynsym is None:
            return {}
        plt_addr = int(plt["sh_addr"])
        out: dict[int, str] = {}
        for idx, rel in enumerate(rela_plt.iter_relocations()):
            sym = self.dynsym.get_symbol(rel["r_info_sym"])
            out[plt_addr + 32 + idx * 16] = sym.name or f"plt_{idx}"
        return out

    def _build_dyn_reloc_map(self) -> dict[int, str]:
        out: dict[int, str] = {}
        if self.dynsym is None:
            return out
        for sec_name in (".rela.dyn", ".rela.plt"):
            sec = self.elf.get_section_by_name(sec_name)
            if not isinstance(sec, RelocationSection):
                continue
            for rel in sec.iter_relocations():
                r_offset = int(rel["r_offset"])
                sym_idx = rel["r_info_sym"]
                if sym_idx:
                    sym = self.dynsym.get_symbol(sym_idx)
                    if sym.name:
                        out[r_offset] = sym.name
                elif rel["r_addend"]:
                    out[r_offset] = f"rel_addend_0x{int(rel['r_addend']):x}"
        return out

    def vaddr_to_bytes(self, vaddr: int, length: int) -> bytes | None:
        for _, (start, data) in self.sections.items():
            if start <= vaddr < start + len(data):
                off = vaddr - start
                if off + length <= len(data):
                    return data[off : off + length]
        return None

    def read_cstring(self, vaddr: int, max_len: int = 160) -> str | None:
        for sec_name, (start, data) in self.sections.items():
            if sec_name in (".text", ".plt"):
                continue
            if start <= vaddr < start + len(data):
                off = vaddr - start
                end = data.find(b"\x00", off, min(len(data), off + max_len))
                if end == -1 or end == off:
                    return None
                raw = data[off:end]
                try:
                    s = raw.decode("utf-8")
                    if all(32 <= ord(c) < 127 or c in "\t\n\r" for c in s):
                        return s
                except UnicodeDecodeError:
                    return None
        return None

    def read_rodata_f64(self, vaddr: int) -> float | None:
        if ".rodata" not in self.sections:
            return None
        start, data = self.sections[".rodata"]
        if start <= vaddr and vaddr + 8 <= start + len(data):
            return struct.unpack("<d", data[vaddr - start : vaddr - start + 8])[0]
        return None

    def read_rodata_f32(self, vaddr: int) -> float | None:
        if ".rodata" not in self.sections:
            return None
        start, data = self.sections[".rodata"]
        if start <= vaddr and vaddr + 4 <= start + len(data):
            return struct.unpack("<f", data[vaddr - start : vaddr - start + 4])[0]
        return None

    def extract_rodata_strings(self, min_len: int = 3) -> list[tuple[int, str]]:
        if ".rodata" not in self.sections:
            return []
        start, data = self.sections[".rodata"]
        out: list[tuple[int, str]] = []
        for m in re.finditer(rb"[\x20-\x7e]{%d,}\x00" % min_len, data):
            s = m.group(0)[:-1].decode("ascii", errors="ignore")
            out.append((start + m.start(), s))
        return out

    def find_symbols(self, patterns: list[str]) -> list[dict[str, Any]]:
        matched: list[dict[str, Any]] = []
        seen_addrs: set[int] = set()
        for sym in sorted(self.symbols, key=lambda x: x["addr"]):
            if sym["shndx"] == "SHN_UNDEF" or sym["addr"] == 0 or sym["size"] == 0:
                continue
            if any(re.search(p, sym["name"]) for p in patterns):
                if sym["addr"] not in seen_addrs:
                    matched.append(sym)
                    seen_addrs.add(sym["addr"])
        return matched

    def disasm_symbol(self, sym: dict[str, Any], max_bytes: int = 4096) -> list[str]:
        addr = sym["addr"]
        size = min(sym["size"], max_bytes)
        code = self.vaddr_to_bytes(addr, size)
        if code is None:
            return [f"; unable to read bytes at {hex(addr)}"]
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        hdr = f"=== {self.path.name} :: {sym['name']} @ {hex(addr)} (size={sym['size']}, shown={size}B) ==="
        lines = [hdr]
        adrp_pages: dict[str, int] = {}

        def _norm_reg(r: str) -> str:
            r = r.strip().lower()
            if r.startswith("w"):
                return "x" + r[1:]
            return r

        for insn in md.disasm(code, addr):
            ops = insn.op_str
            comment = ""
            m_adrp = re.match(r"^(x\d+),\s*#(0x[0-9a-fA-F]+)$", ops)
            if insn.mnemonic == "adrp" and m_adrp:
                adrp_pages[m_adrp.group(1)] = int(m_adrp.group(2), 16)
            elif insn.mnemonic == "add":
                m_add = re.match(r"^(x\d+),\s*(x\d+),\s*#(0x[0-9a-fA-F]+|\d+)$", ops)
                if m_add and m_add.group(2) in adrp_pages:
                    imm = int(m_add.group(3), 0)
                    target = adrp_pages[m_add.group(2)] + imm
                    s = self.read_cstring(target)
                    sym_hit = self.addr_to_sym.get(target) or self.got_map.get(target)
                    if s is not None:
                        comment = f"  ; @{hex(target)} str={s!r}"
                    elif sym_hit:
                        comment = f"  ; @{hex(target)} sym={sym_hit}"
                    else:
                        comment = f"  ; @{hex(target)}"
                    adrp_pages[_norm_reg(m_add.group(1))] = target
            elif insn.mnemonic.startswith("ldr"):
                m_ldr = re.match(r"^([wxdsqv]\d+),\s*\[(x\d+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]$", ops)
                if m_ldr and m_ldr.group(2) in adrp_pages:
                    imm = int(m_ldr.group(3), 0) if m_ldr.group(3) else 0
                    target = adrp_pages[m_ldr.group(2)] + imm
                    reg = m_ldr.group(1).lower()
                    if target in self.got_map:
                        comment = f"  ; GOT[{hex(target)}] -> {self.got_map[target]}"
                    elif reg.startswith("d"):
                        val = self.read_rodata_f64(target)
                        if val is not None:
                            comment = f"  ; f64[{hex(target)}] = {val:.15g}"
                    elif reg.startswith("s"):
                        val = self.read_rodata_f32(target)
                        if val is not None:
                            comment = f"  ; f32[{hex(target)}] = {val:.9g}"
                    else:
                        s = self.read_cstring(target)
                        if s:
                            comment = f"  ; ptr[{hex(target)}] str={s!r}"
                        else:
                            comment = f"  ; @{hex(target)}"
            elif insn.mnemonic == "adr":
                m_adr = re.match(r"^(x\d+),\s*#(0x[0-9a-fA-F]+)$", ops)
                if m_adr:
                    target = int(m_adr.group(2), 16)
                    s = self.read_cstring(target)
                    if s:
                        comment = f"  ; str={s!r}"
            elif insn.mnemonic in ("bl", "b") and ops.startswith("#0x"):
                target = int(ops[1:], 16)
                hit = self.plt_map.get(target) or self.addr_to_sym.get(target)
                if hit:
                    comment = f"  ; -> {hit}"

            lines.append(f"  0x{insn.address:06x}: {insn.mnemonic:8s} {ops}{comment}")
        return lines


def main() -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    bfa = ElfImage(SO_DIR / "libICBodyFatAlgorithms.so")
    ble = ElfImage(SO_DIR / "libICBleProtocol.so")

    # 1. Dump .rodata strings catalog for both libraries
    ro_lines: list[str] = ["=== libICBodyFatAlgorithms.so .rodata strings ==="]
    for addr, s in bfa.extract_rodata_strings(min_len=2):
        if len(s) <= 140:
            ro_lines.append(f"  {hex(addr)}: {s!r}")
    ro_lines.append("\n=== libICBleProtocol.so .rodata strings (protocol-relevant filter) ===")
    for addr, s in ble.extract_rodata_strings(min_len=2):
        if len(s) <= 140 and any(
            k in s.lower()
            for k in (
                "weight", "imp", "adc", "scale", "prot", "err", "ver", "cmd", "type",
                "unit", "time", "user", "hist", "temp", "hr", "pole", "icomon", "tea",
                "stabil", "package", "code", "size", "ac", "ffb", "0x", "%", "debug",
            )
        ) or len(s) <= 28:
            ro_lines.append(f"  {hex(addr)}: {s!r}")
    (REPORT_DIR / "native_rodata_strings.txt").write_text("\n".join(ro_lines) + "\n", encoding="utf-8")

    # 2. Disassemble key libICBodyFatAlgorithms.so functions
    bfa_patterns = [
        r"^Java_com_icomon_icbodyfatalgorithms_ICBodyFatAlgorithms_native_1get",
        r"^Java_com_icomon_icbodyfatalgorithms_ICBodyFatAlgorithms_native_1calc$",
        r"^_ZN18ICBodyFatAlgorithm(3get|4calc|10calc_other|11getPhysical|7getBMR)",
        r"^_ZN18ICBodyFatAlgorithm13getBodyFat",
        r"^_ZN23ICBodyFatAlgorithmInter(7getBMI|17getBodyFatPercent|23getSubcutaneousFatPercent|14getVisceralFat|16getMusclePercent|6getBMR|11getBoneMass|18getMoisturePercent|10getProtein|17getSkeletalMuscle|14getPhysicalAge|4calc)",
        r"^_ZN11ICAlgCommon(6getBMI|14getPhysicalAge|8getScore|16getControlWeight|18getWeightDeviation)",
        r"^_ZN20ICBodyFatAlgorithmN1",
        r"^_ZN20ICBodyFatAlgorithmN2",
        r"^_ZN23ICBodyFatAlgorithmWLA07",
    ]
    bfa_syms = bfa.find_symbols(bfa_patterns)
    bfa_out: list[str] = [f"Matched {len(bfa_syms)} symbols in libICBodyFatAlgorithms.so\n"]
    for sym in bfa_syms:
        cap = 8192 if ("calc" in sym["name"] and sym["name"].startswith("Java_")) else 4096
        bfa_out.extend(bfa.disasm_symbol(sym, max_bytes=cap))
        bfa_out.append("")
    (REPORT_DIR / "bfa_deep_disasm.txt").write_text("\n".join(bfa_out) + "\n", encoding="utf-8")

    # 3. Disassemble key libICBleProtocol.so functions
    ble_patterns = [
        r"^Java_cn_icomon_icbleprotocol_ICBleProtocol_",
        r"_ZN6icomon8protocol20ICBleProtocolFactory(4init|6encode|6decode|15getProtocolData|7version)",
        r"_ZN6icomon8ICCommon11decrypt_tea",
        r"_ZN6icomon5XXTea7decrypt",
        r"_ZN6icomon8protocol18ICBleScaleProtocol(4init|15getProtocolData|16decodeWeightData|17decodeMeasureData|14encodeUserData|14encodeUnitData|14encodeTimeData)",
        r"_ZN6icomon8protocol21ICBleScaleNewProtocol(4init|15getProtocolData|16decodeWeightData|13decodeAdcData|14encodeUnitData)",
        r"_ZN6icomon8protocol23ICBleScaleNew20Protocol(4init|15getProtocolData|16decodeWeightData|13decodeAdcData)",
        r"_ZN6icomon8protocol25ICBleScaleGeneralProtocol(4init|15getProtocolData|8checksum|25decodeUnStableWeightData_A2|23decodeStableWeightData_A3|21decodeUploadData_A5A7)",
    ]
    ble_syms = ble.find_symbols(ble_patterns)
    ble_out: list[str] = [f"Matched {len(ble_syms)} symbols in libICBleProtocol.so\n"]
    for sym in ble_syms:
        ble_out.extend(ble.disasm_symbol(sym, max_bytes=4096))
        ble_out.append("")
    (REPORT_DIR / "ble_deep_disasm.txt").write_text("\n".join(ble_out) + "\n", encoding="utf-8")

    print(f"Wrote native_rodata_strings.txt ({len(ro_lines)} lines)")
    print(f"Wrote bfa_deep_disasm.txt ({len(bfa_out)} lines, {len(bfa_syms)} funcs)")
    print(f"Wrote ble_deep_disasm.txt ({len(ble_out)} lines, {len(ble_syms)} funcs)")


if __name__ == "__main__":
    main()

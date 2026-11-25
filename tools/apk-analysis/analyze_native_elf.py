#!/usr/bin/env python3
"""Analyze extracted ARM64 ELF native libraries using pyelftools & capstone.

Produces:
  - analysis/native-libraries/native_elf_summary.json
  - analysis/native-libraries/jni_mapping.json
  - analysis/native-libraries/reports/disassembly_highlights.txt

Preserves all original `.so` binaries strictly read-only.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SO_DIR = PROJECT_ROOT / "analysis" / "native-libraries" / "arm64-v8a"
INVENTORY_PATH = PROJECT_ROOT / "analysis" / "native-libraries" / "extracted_so_inventory.json"
OUT_SUMMARY = PROJECT_ROOT / "analysis" / "native-libraries" / "native_elf_summary.json"
OUT_JNI_MAP = PROJECT_ROOT / "analysis" / "native-libraries" / "jni_mapping.json"
OUT_DISASM = PROJECT_ROOT / "analysis" / "native-libraries" / "reports" / "disassembly_highlights.txt"
JADX_SOURCES = PROJECT_ROOT / "analysis" / "jadx" / "sources"


def unmangle_jni_component(s: str) -> str:
    """Decode JNI standard name mangling tokens (_1 -> _, _2 -> ;, _3 -> [)."""
    s = s.replace("_1", "_").replace("_2", ";").replace("_3", "[")
    # Also handle _0xxxx unicode if present
    return s


def decode_jni_symbol(sym_name: str) -> dict[str, str | None]:
    """Parse Java_<pkg>_<cls>_<method>(__args) into Java class and method."""
    if not sym_name.startswith("Java_"):
        return {"symbol": sym_name, "java_class": None, "java_method": None, "overload": None}
    body = sym_name[5:]
    overload = None
    if "__" in body:
        body, overload = body.split("__", 1)
    # Split carefully preserving _1 sequences by tokenizing on single '_' not followed by '1'/'2'/'3'
    parts = re.split(r"_(?![123])", body)
    if len(parts) < 2:
        return {"symbol": sym_name, "java_class": None, "java_method": body, "overload": overload}
    method_name = unmangle_jni_component(parts[-1])
    java_class = ".".join(unmangle_jni_component(p) for p in parts[:-1])
    return {
        "symbol": sym_name,
        "java_class": java_class,
        "java_method": method_name,
        "overload": overload,
    }


def find_java_native_declarations() -> dict[str, list[dict[str, Any]]]:
    """Scan JADX sources for `native` method declarations."""
    native_re = re.compile(
        r'^\s*(?:public|private|protected)?\s*(?:static\s+)?native\s+([^\(;]+?)\s+([A-Za-z0-9_]+)\(([^)]*)\);'
    )
    loadlib_re = re.compile(r'System\.loadLibrary\("([^"]+)"\)')
    by_class: dict[str, list[dict[str, Any]]] = {}
    for prefix in ("cn/icomon", "com/icomon", "com/nurecausa", "aicare", "cn/net/aicare", "com/senssun"):
        root = JADX_SOURCES / prefix
        if not root.exists():
            continue
        for jf in sorted(root.rglob("*.java")):
            txt = jf.read_text(encoding="utf-8", errors="replace")
            if " native " not in txt:
                continue
            cls_name = jf.relative_to(JADX_SOURCES).with_suffix("").as_posix().replace("/", ".")
            libs = loadlib_re.findall(txt)
            for idx, line in enumerate(txt.splitlines(), 1):
                m = native_re.match(line)
                if m:
                    by_class.setdefault(cls_name, []).append(
                        {
                            "class": cls_name,
                            "method": m.group(2),
                            "return_type": m.group(1).strip(),
                            "params": m.group(3).strip(),
                            "loaded_libraries": libs,
                            "file": jf.relative_to(PROJECT_ROOT).as_posix(),
                            "line": idx,
                        }
                    )
    return by_class


def inspect_elf(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        elf = ELFFile(fh)
        header = elf.header
        needed: list[str] = []
        soname = None
        dyn = elf.get_section_by_name(".dynamic")
        if dyn is not None:
            for tag in dyn.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    needed.append(tag.needed)
                elif tag.entry.d_tag == "DT_SONAME":
                    soname = tag.soname

        defined_syms: list[dict[str, Any]] = []
        undefined_syms: list[str] = []
        for sec in elf.iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue
            for sym in sec.iter_symbols():
                name = sym.name
                if not name:
                    continue
                if sym["st_shndx"] == "SHN_UNDEF":
                    undefined_syms.append(name)
                else:
                    defined_syms.append(
                        {
                            "name": name,
                            "value": hex(sym["st_value"]),
                            "addr_int": int(sym["st_value"]),
                            "size": int(sym["st_size"]),
                            "type": sym["st_info"]["type"],
                            "bind": sym["st_info"]["bind"],
                        }
                    )

        jni_exports = [s for s in defined_syms if s["name"].startswith(("Java_", "JNI_"))]
        return {
            "file": path.name,
            "path": path.relative_to(PROJECT_ROOT).as_posix(),
            "class": header["e_ident"]["EI_CLASS"],
            "endianness": header["e_ident"]["EI_DATA"],
            "machine": header["e_machine"],
            "type": header["e_type"],
            "soname": soname,
            "needed": needed,
            "defined_dynamic_symbols_count": len(defined_syms),
            "undefined_imports_count": len(sorted(set(undefined_syms))),
            "undefined_imports": sorted(set(undefined_syms)),
            "jni_exports": jni_exports,
            "defined_symbols": defined_syms,
        }


def build_plt_map(elf: ELFFile) -> dict[int, str]:
    """Map .plt stub virtual addresses to symbol names via .rela.plt and .got.plt."""
    plt_sec = elf.get_section_by_name(".plt")
    rela_plt = elf.get_section_by_name(".rela.plt")
    dynsym = elf.get_section_by_name(".dynsym")
    if plt_sec is None or rela_plt is None or dynsym is None:
        return {}
    plt_addr = int(plt_sec["sh_addr"])
    # On AArch64 ELF, PLT0 header is 32 bytes, followed by 16-byte stubs in rela.plt order
    mapping: dict[int, str] = {}
    for idx, rel in enumerate(rela_plt.iter_relocations()):
        sym_idx = rel["r_info_sym"]
        sym = dynsym.get_symbol(sym_idx)
        stub_addr = plt_addr + 32 + idx * 16
        mapping[stub_addr] = sym.name or f"plt_{idx}"
    return mapping


def read_cstring(elf: ELFFile, vaddr: int) -> str | None:
    for sec in elf.iter_sections():
        start = int(sec["sh_addr"])
        size = int(sec["sh_size"])
        if start <= vaddr < start + size and sec["sh_type"] == "SHT_PROGBITS":
            data = sec.data()
            off = vaddr - start
            end = data.find(b"\x00", off)
            if end == -1 or end - off > 120:
                return None
            raw = data[off:end]
            try:
                text = raw.decode("utf-8")
                if all(32 <= ord(c) < 127 or c in "\t\n\r" for c in text):
                    return text
            except UnicodeDecodeError:
                return None
    return None


def extract_disasm_highlights(targets: list[tuple[Path, list[str], int]]) -> str:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    lines_out: list[str] = []
    for path, prefixes, max_bytes in targets:
        if not path.exists():
            continue
        with path.open("rb") as fh:
            elf = ELFFile(fh)
            plt_map = build_plt_map(elf)
            text_sec = elf.get_section_by_name(".text")
            if text_sec is None:
                continue
            text_addr = int(text_sec["sh_addr"])
            text_data = text_sec.data()
            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym is None:
                continue
            addr_to_sym: dict[int, str] = {}
            for sym in dynsym.iter_symbols():
                if sym["st_shndx"] != "SHN_UNDEF" and sym["st_value"]:
                    addr_to_sym[int(sym["st_value"])] = sym.name

            for sym in dynsym.iter_symbols():
                if sym["st_shndx"] == "SHN_UNDEF":
                    continue
                if not any(sym.name.startswith(p) for p in prefixes):
                    continue
                addr = int(sym["st_value"])
                size = min(int(sym["st_size"]), max_bytes)
                if addr < text_addr or addr + size > text_addr + len(text_data) or size <= 0:
                    continue
                off = addr - text_addr
                code = text_data[off : off + size]
                lines_out.append(f"\n=== {path.name} :: {sym.name} @ {hex(addr)} (size={sym['st_size']}, showing {size}B) ===")
                adrp_pages: dict[str, int] = {}
                for insn in md.disasm(code, addr):
                    comment = ""
                    ops = insn.op_str
                    if insn.mnemonic == "adrp":
                        parts = [x.strip() for x in ops.split(",")]
                        if len(parts) == 2 and parts[1].startswith("#0x"):
                            adrp_pages[parts[0]] = int(parts[1][1:], 16)
                    elif insn.mnemonic == "add":
                        parts = [x.strip() for x in ops.split(",")]
                        if len(parts) == 3 and parts[1] in adrp_pages and parts[2].startswith("#0x"):
                            target = adrp_pages[parts[1]] + int(parts[2][1:], 16)
                            s = read_cstring(elf, target)
                            if s:
                                comment = f"  ; str={s!r}"
                    elif insn.mnemonic in ("bl", "b") and ops.startswith("#0x"):
                        target = int(ops[1:], 16)
                        sym_hit = plt_map.get(target) or addr_to_sym.get(target)
                        if sym_hit:
                            comment = f"  ; -> {sym_hit}"
                    lines_out.append(f"  0x{insn.address:06x}: {insn.mnemonic:8s} {ops}{comment}")
    return "\n".join(lines_out) + "\n"


def main() -> None:
    inv = json.loads(INVENTORY_PATH.read_text(encoding="utf-8")) if INVENTORY_PATH.exists() else []
    inv_by_name = {x["name"]: x for x in inv}
    java_natives = find_java_native_declarations()

    summaries: list[dict[str, Any]] = []
    jni_mappings: list[dict[str, Any]] = []

    for so_path in sorted(SO_DIR.glob("*.so")):
        info = inspect_elf(so_path)
        meta = inv_by_name.get(so_path.name, {})
        # Keep summary concise for all libs, store full details in dedicated fields for Icomon libs
        is_icomon = so_path.name in ("libICBleProtocol.so", "libICBodyFatAlgorithms.so", "libICLogger.so")
        ic_cxx = []
        if is_icomon:
            ic_cxx = [
                {k: s[k] for k in ("name", "value", "size", "type")}
                for s in info["defined_symbols"]
                if not s["name"].startswith(("_ZTS", "_ZTI", "_ZTV", "_ZNSt", "_ZNKSt", "LZ4_", "__"))
                and s["type"] in ("STT_FUNC", "FUNC")
            ]

        summaries.append(
            {
                "name": so_path.name,
                "size_bytes": meta.get("size_bytes", so_path.stat().st_size),
                "sha256": meta.get("sha256"),
                "machine": info["machine"],
                "class": info["class"],
                "endianness": info["endianness"],
                "soname": info["soname"],
                "dt_needed": info["needed"],
                "defined_dynamic_symbols_count": info["defined_dynamic_symbols_count"],
                "undefined_imports_count": info["undefined_imports_count"],
                "undefined_imports": info["undefined_imports"] if is_icomon else [],
                "jni_exports": [{k: s[k] for k in ("name", "value", "size")} for s in info["jni_exports"]],
                "icomon_func_exports_count": len(ic_cxx),
                "icomon_func_exports": ic_cxx,
            }
        )

        for jexp in info["jni_exports"]:
            dec = decode_jni_symbol(jexp["name"])
            matched_java = None
            if dec["java_class"]:
                for decl in java_natives.get(dec["java_class"], []):
                    if decl["method"] == dec["java_method"]:
                        matched_java = decl
                        break
            jni_mappings.append(
                {
                    "so_file": so_path.name,
                    "elf_symbol": jexp["name"],
                    "elf_vaddr": jexp["value"],
                    "elf_size_bytes": jexp["size"],
                    "decoded_java_class": dec["java_class"],
                    "decoded_java_method": dec["java_method"],
                    "overload_suffix": dec["overload"],
                    "java_declaration": matched_java,
                }
            )

    OUT_SUMMARY.write_text(json.dumps(summaries, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    OUT_JNI_MAP.write_text(
        json.dumps(
            {
                "jni_symbol_to_java_mappings": jni_mappings,
                "unmatched_java_native_classes": {
                    k: v for k, v in java_natives.items()
                    if not any(m["decoded_java_class"] == k for m in jni_mappings)
                },
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    disasm_txt = extract_disasm_highlights(
        [
            (
                SO_DIR / "libICBodyFatAlgorithms.so",
                [
                    "Java_com_icomon_icbodyfatalgorithms_ICBodyFatAlgorithms_native_1get",
                    "Java_com_icomon_icbodyfatalgorithms_ICBodyFatAlgorithms_native_1calc",
                    "_ZN18ICBodyFatAlgorithm",
                    "_ZN11ICAlgCommon14getPhysicalAge",
                    "_ZN23ICBodyFatAlgorithmInter",
                    "_ZN20ICBodyFatAlgorithmN1",
                    "_ZN20ICBodyFatAlgorithmN2",
                ],
                768,
            ),
            (
                SO_DIR / "libICBleProtocol.so",
                [
                    "Java_cn_icomon_icbleprotocol_ICBleProtocol_",
                    "_ZN6icomon8ICCommon11decrypt_tea",
                    "_ZN6icomon8protocol21ICBleScaleNewProtocol",
                    "_ZN6icomon8protocol18ICBleScaleProtocol15getProtocolData",
                ],
                768,
            ),
        ]
    )
    OUT_DISASM.parent.mkdir(parents=True, exist_ok=True)
    OUT_DISASM.write_text(disasm_txt, encoding="utf-8")

    print(f"Analyzed {len(summaries)} .so files -> {OUT_SUMMARY.relative_to(PROJECT_ROOT)}")
    print(f"Mapped {len(jni_mappings)} JNI exports -> {OUT_JNI_MAP.relative_to(PROJECT_ROOT)}")
    for s in summaries:
        if s["name"] in ("libICBleProtocol.so", "libICBodyFatAlgorithms.so"):
            stem = "ble_funcs" if s["name"] == "libICBleProtocol.so" else "bfa_funcs"
            sorted_funcs = sorted(s["icomon_func_exports"], key=lambda x: int(x["value"], 16))
            (PROJECT_ROOT / "analysis/native-libraries/reports" / f"{stem}.txt").write_text(
                "\n".join(f"{f['value']} {f['size']:6d} {f['name']}" for f in sorted_funcs) + "\n",
                encoding="utf-8",
            )
    print("\n=== Icomon JNI Exports -> Java Declarations ===")
    for m in jni_mappings:
        if m["so_file"] in ("libICBleProtocol.so", "libICBodyFatAlgorithms.so", "libICLogger.so"):
            decl = m["java_declaration"] or {}
            print(
                f"  [{m['so_file']}] {m['elf_symbol']} @ {m['elf_vaddr']} ({m['elf_size_bytes']}B)"
                f"\n      -> {m['decoded_java_class']}.{m['decoded_java_method']}"
                f" | decl: {decl.get('return_type')} {decl.get('method')}({decl.get('params')})"
                f" ({decl.get('file')}:{decl.get('line')})"
            )


if __name__ == "__main__":
    main()

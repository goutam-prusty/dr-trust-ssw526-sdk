#!/usr/bin/env python3
"""Independent ARM64 Unicorn execution harness for Dr Trust / Icomon libICBodyFatAlgorithms.so.

Loads the original `arm64-v8a/libICBodyFatAlgorithms.so` strictly read-only into an
in-process Unicorn ARM64 emulator with minimal C/libm/TLS/heap runtime shims and
executes the original native body-composition functions directly on Windows/Linux/macOS.

Evidence basis:
  - ELF symbols & PLT/GOT relocations parsed from `libICBodyFatAlgorithms.so`.
  - `__ICBodyFatAlgorithmParams__` (0x118 = 280B) and `__ICBodyFatAlgorithmResult__`
    (0x24c = 588B) layouts extracted from `Java_...native_1calc` and `ICBodyFatAlgorithm::calc`.
"""

from __future__ import annotations

import argparse
import json
import math
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MODE_ARM,
    UC_PROT_ALL,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_D0,
    UC_ARM64_REG_D1,
    UC_ARM64_REG_D2,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_TPIDR_EL0,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_W1,
    UC_ARM64_REG_W2,
    UC_ARM64_REG_W3,
    UC_ARM64_REG_W4,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X8,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SO_PATH = PROJECT_ROOT / "analysis" / "native-libraries" / "arm64-v8a" / "libICBodyFatAlgorithms.so"

# Complete 77-field layout of C++ struct `__ICBodyFatAlgorithmResult__` (0x24c bytes),
# verified against `Java_com_icomon_icbodyfatalgorithms_ICBodyFatAlgorithms_native_1calc`.
RESULT_FIELDS: list[tuple[int, str, str]] = [
    (0x000, "d", "bmi"),
    (0x008, "d", "bfr"),
    (0x010, "d", "muscle"),
    (0x018, "d", "subcutfat"),
    (0x020, "d", "vfal"),
    (0x028, "d", "bone"),
    (0x030, "d", "water"),
    (0x038, "d", "protein"),
    (0x040, "d", "sm"),
    (0x048, "i", "bmr"),
    (0x04C, "i", "age"),
    (0x050, "d", "leftLegBodyfatPercentage"),
    (0x058, "d", "leftLegBodyfatMass"),
    (0x060, "d", "leftLegMuscle"),
    (0x068, "d", "leftLegMuscleMass"),
    (0x070, "d", "rightLegBodyfatPercentage"),
    (0x078, "d", "rightLegBodyfatMass"),
    (0x080, "d", "rightLegMuscle"),
    (0x088, "d", "rightLegMuscleMass"),
    (0x090, "d", "leftArmBodyfatPercentage"),
    (0x098, "d", "leftArmBodyfatMass"),
    (0x0A0, "d", "leftArmMuscle"),
    (0x0A8, "d", "leftArmMuscleMass"),
    (0x0B0, "d", "rightArmBodyfatPercentage"),
    (0x0B8, "d", "rightArmBodyfatMass"),
    (0x0C0, "d", "rightArmMuscle"),
    (0x0C8, "d", "rightArmMuscleMass"),
    (0x0D0, "d", "trunkBodyfatPercentage"),
    (0x0D8, "d", "trunkBodyfatMass"),
    (0x0E0, "d", "trunkMuscle"),
    (0x0E8, "d", "trunkMuscleMass"),
    (0x0F0, "d", "bodyScore"),
    (0x0F8, "d", "weightTarget"),
    (0x100, "d", "bfmControl"),
    (0x108, "d", "ffmControl"),
    (0x110, "d", "weightControl"),
    (0x118, "i", "bodyType"),
    (0x120, "d", "weightStandard"),
    (0x128, "d", "bfmStandard"),
    (0x130, "d", "bfpStandard"),
    (0x138, "d", "bmiStandard"),
    (0x140, "d", "smmStandard"),
    (0x148, "d", "ffmStandard"),
    (0x150, "i", "bmrStandard"),
    (0x158, "d", "bmi_max"),
    (0x160, "d", "bmi_min"),
    (0x168, "d", "bfm_max"),
    (0x170, "d", "bfm_min"),
    (0x178, "d", "bfp_max"),
    (0x180, "d", "bfp_min"),
    (0x188, "d", "weight_max"),
    (0x190, "d", "weight_min"),
    (0x198, "d", "smm_max"),
    (0x1A0, "d", "smm_min"),
    (0x1A8, "d", "bone_max"),
    (0x1B0, "d", "bone_min"),
    (0x1B8, "i", "bmr_max"),
    (0x1BC, "i", "bmr_min"),
    (0x1C0, "d", "waterMass_max"),
    (0x1C8, "d", "waterMass_min"),
    (0x1D0, "d", "proteinMass_max"),
    (0x1D8, "d", "proteinMass_min"),
    (0x1E0, "d", "muscleMass_max"),
    (0x1E8, "d", "muscleMass_min"),
    (0x1F0, "d", "smi"),
    (0x1F8, "i", "obesityDegree"),
    (0x200, "d", "whr"),
    (0x208, "i", "armBalance"),
    (0x20C, "i", "legBalance"),
    (0x210, "i", "armAndLegBalance"),
    (0x218, "d", "waist"),
    (0x220, "d", "chest"),
    (0x228, "d", "hip"),
    (0x230, "d", "arm"),
    (0x238, "d", "thigh"),
    (0x240, "d", "neck"),
    (0x248, "i", "code"),
]

PARAMS_SIZE = 0x118
RESULT_SIZE = 0x260


@dataclass
class BodyFatInput:
    weight_kg: float
    height_cm: int
    sex: int  # 1=Male, 2=Female (0 treated as Male in Inter)
    age: int
    alg_type: int = 1  # 1=WLA02 (ICBodyFatAlgorithmInter)
    people_type: int = 0  # 0=Normal, 1=SportsMan
    enable_girth: int = 0
    imp1: float = 0.0
    imp2: float = 0.0
    imp3: float = 0.0
    imp4: float = 0.0
    imp5: float = 0.0
    imps: list[float] | None = None
    standard: int = 0  # 0=Standard1


def _align_down(val: int, align: int = 0x1000) -> int:
    return val & ~(align - 1)


def _align_up(val: int, align: int = 0x1000) -> int:
    return (val + align - 1) & ~(align - 1)


class IcomonNativeBfaEngine:
    """In-process Unicorn ARM64 runner for `libICBodyFatAlgorithms.so`."""

    LOAD_BASE = 0x10000000
    TLS_BASE = 0x20000000
    STACK_BASE = 0x30000000
    STACK_SIZE = 0x00200000
    HEAP_BASE = 0x40000000
    HEAP_SIZE = 0x01000000
    SCRATCH_BASE = 0x50000000
    STUB_BASE = 0x60000000
    STUB_SIZE = 0x00010000
    RET_SENTINEL = 0x70000000

    def __init__(self, so_path: Path = DEFAULT_SO_PATH) -> None:
        if not so_path.exists():
            raise FileNotFoundError(f"Native library not found: {so_path}")
        self.so_path = so_path
        self.raw = so_path.read_bytes()
        self.mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self._enable_fp_simd()
        self.exports: dict[str, int] = {}
        self.stub_names: dict[int, str] = {}
        self.heap_ptr = self.HEAP_BASE
        self.alloc_sizes: dict[int, int] = {}
        self.rand_state = 1
        self._load_elf()
        self._setup_runtime()
        self._run_init_array()

    def _enable_fp_simd(self) -> None:
        # Unicorn AArch64 enables NEON/FP at reset in user-space mode; touching CPACR_EL1
        # via uc_reg_write triggers an internal Windows SEH trap in Unicorn 2.1.4.
        return

    def _load_elf(self) -> None:
        with self.so_path.open("rb") as fh:
            elf = ELFFile(fh)
            load_segs = [seg for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"]
            min_v = _align_down(min(int(s["p_vaddr"]) for s in load_segs))
            max_v = _align_up(max(int(s["p_vaddr"]) + int(s["p_memsz"]) for s in load_segs))
            self.mu.mem_map(self.LOAD_BASE + min_v, max_v - min_v, UC_PROT_ALL)

            for seg in load_segs:
                vaddr = int(seg["p_vaddr"])
                data = seg.data()
                self.mu.mem_write(self.LOAD_BASE + vaddr, data)

            dynsym = elf.get_section_by_name(".dynsym")
            assert isinstance(dynsym, SymbolTableSection)
            self.exports = {}
            sym_list: list[Any] = list(dynsym.iter_symbols())
            for sym in sym_list:
                if sym.name and sym["st_shndx"] != "SHN_UNDEF" and sym["st_value"]:
                    self.exports[sym.name] = self.LOAD_BASE + int(sym["st_value"])

            # Map synthetic stub page
            self.mu.mem_map(self.STUB_BASE, self.STUB_SIZE, UC_PROT_ALL)
            ret_insn = b"\xc0\x03\x5f\xd6"  # RET
            self.mu.mem_write(self.STUB_BASE, ret_insn * (self.STUB_SIZE // 4))

            stub_by_name: dict[str, int] = {}
            next_stub = self.STUB_BASE + 0x10

            def get_stub(name: str) -> int:
                nonlocal next_stub
                if name not in stub_by_name:
                    addr = next_stub
                    next_stub += 8
                    stub_by_name[name] = addr
                    self.stub_names[addr] = name
                return stub_by_name[name]

            for sec_name in (".rela.dyn", ".rela.plt"):
                sec = elf.get_section_by_name(sec_name)
                if not isinstance(sec, RelocationSection):
                    continue
                for rel in sec.iter_relocations():
                    r_offset = int(rel["r_offset"])
                    r_type = int(rel["r_info_type"])
                    r_addend = int(rel["r_addend"])
                    sym_idx = int(rel["r_info_sym"])
                    target_slot = self.LOAD_BASE + r_offset

                    if r_type == 1027:  # R_AARCH64_RELATIVE
                        self.mu.mem_write(target_slot, struct.pack("<Q", (self.LOAD_BASE + r_addend) & 0xFFFFFFFFFFFFFFFF))
                    elif r_type in (257, 1025, 1026):  # ABS64 / GLOB_DAT / JUMP_SLOT
                        sym = sym_list[sym_idx]
                        if sym["st_shndx"] != "SHN_UNDEF" and sym["st_value"]:
                            resolved = self.LOAD_BASE + int(sym["st_value"]) + r_addend
                        elif not sym.name:
                            resolved = 0
                        elif sym.name in self.exports:
                            resolved = self.exports[sym.name] + r_addend
                        else:
                            resolved = get_stub(sym.name)
                        self.mu.mem_write(target_slot, struct.pack("<Q", resolved & 0xFFFFFFFFFFFFFFFF))

            # Locate .init_array entries
            init_sec = elf.get_section_by_name(".init_array")
            self.init_funcs: list[int] = []
            if init_sec is not None:
                init_addr = self.LOAD_BASE + int(init_sec["sh_addr"])
                init_len = int(init_sec["sh_size"])
                raw_init = bytes(self.mu.mem_read(init_addr, init_len))
                for off in range(0, init_len, 8):
                    fn_ptr = struct.unpack("<Q", raw_init[off : off + 8])[0]
                    if fn_ptr and fn_ptr != 0xFFFFFFFFFFFFFFFF:
                        self.init_funcs.append(fn_ptr)

    def _setup_runtime(self) -> None:
        # TLS with stack canary at +0x28 and errno word at +0x80
        self.mu.mem_map(self.TLS_BASE, 0x1000, UC_PROT_ALL)
        self.mu.mem_write(self.TLS_BASE + 0x28, struct.pack("<Q", 0xCAFEBABEDEADBEEF))
        self.mu.reg_write(UC_ARM64_REG_TPIDR_EL0, self.TLS_BASE)
        self.errno_ptr = self.TLS_BASE + 0x80

        # Stack, heap, IO scratch, sentinel return page
        self.mu.mem_map(self.STACK_BASE, self.STACK_SIZE, UC_PROT_ALL)
        self.mu.mem_map(self.HEAP_BASE, self.HEAP_SIZE, UC_PROT_ALL)
        self.mu.mem_map(self.SCRATCH_BASE, 0x10000, UC_PROT_ALL)
        self.mu.mem_map(self.RET_SENTINEL, 0x1000, UC_PROT_ALL)
        self.mu.mem_write(self.RET_SENTINEL, b"\x1f\x20\x03\xd5" * 1024)  # NOPs

        self.mu.hook_add(UC_HOOK_CODE, self._stub_hook, begin=self.STUB_BASE, end=self.STUB_BASE + self.STUB_SIZE - 1)
        self.mu.hook_add(
            UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
            self._unmapped_hook,
        )

    def _unmapped_hook(self, uc: Uc, access: int, address: int, size: int, value: int, user_data: Any) -> bool:
        pc = uc.reg_read(UC_ARM64_REG_PC)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        raise RuntimeError(
            f"Unmapped memory access ({access}) at {hex(address)} size={size} "
            f"PC={hex(pc)} (offset={hex(pc - self.LOAD_BASE)}) LR={hex(lr)}"
        )

    def _malloc(self, size: int, align: int = 16) -> int:
        size = max(size, 1)
        ptr = (self.heap_ptr + (align - 1)) & ~(align - 1)
        end = ptr + size
        if end >= self.HEAP_BASE + self.HEAP_SIZE:
            raise MemoryError("Emulated heap exhausted")
        self.heap_ptr = end
        self.alloc_sizes[ptr] = size
        return ptr

    def _read_cstr(self, addr: int, limit: int = 4096) -> bytes:
        out = bytearray()
        for off in range(limit):
            b = self.mu.mem_read(addr + off, 1)[0]
            if b == 0:
                break
            out.append(b)
        return bytes(out)

    @staticmethod
    def _u64_to_f64(u: int) -> float:
        return struct.unpack("<d", struct.pack("<Q", u & 0xFFFFFFFFFFFFFFFF))[0]

    @staticmethod
    def _f64_to_u64(v: float) -> int:
        return struct.unpack("<Q", struct.pack("<d", float(v)))[0]

    @staticmethod
    def _u64_to_f32(u: int) -> float:
        return struct.unpack("<f", struct.pack("<I", u & 0xFFFFFFFF))[0]

    @staticmethod
    def _f32_to_u64(v: float) -> int:
        return struct.unpack("<I", struct.pack("<f", float(v)))[0]

    def _stub_hook(self, uc: Uc, address: int, size: int, user_data: Any) -> None:
        name = self.stub_names.get(address, f"unknown_{hex(address)}")
        lr = uc.reg_read(UC_ARM64_REG_LR)
        ret = 0

        if name in ("malloc", "_Znwm", "_Znam"):
            n = uc.reg_read(UC_ARM64_REG_X0)
            ret = self._malloc(n)
        elif name in ("_ZnwmSt11align_val_t", "_ZnamSt11align_val_t"):
            n = uc.reg_read(UC_ARM64_REG_X0)
            al = max(16, uc.reg_read(UC_ARM64_REG_X1))
            ret = self._malloc(n, align=al)
        elif name == "calloc":
            cnt = uc.reg_read(UC_ARM64_REG_X0)
            sz = uc.reg_read(UC_ARM64_REG_X1)
            ret = self._malloc(cnt * sz)
            uc.mem_write(ret, b"\x00" * (cnt * sz))
        elif name == "realloc":
            old_p = uc.reg_read(UC_ARM64_REG_X0)
            new_sz = uc.reg_read(UC_ARM64_REG_X1)
            if old_p == 0:
                ret = self._malloc(new_sz)
            else:
                ret = self._malloc(new_sz)
                old_sz = self.alloc_sizes.get(old_p, 0)
                if old_sz > 0 and new_sz > 0:
                    uc.mem_write(ret, bytes(uc.mem_read(old_p, min(old_sz, new_sz))))
        elif name in ("free", "_ZdlPv", "_ZdaPv", "_ZdlPvSt11align_val_t", "_ZdaPvSt11align_val_t"):
            ret = 0
        elif name == "posix_memalign":
            memptr = uc.reg_read(UC_ARM64_REG_X0)
            al = max(16, uc.reg_read(UC_ARM64_REG_X1))
            sz = uc.reg_read(UC_ARM64_REG_X2)
            p = self._malloc(sz, align=al)
            uc.mem_write(memptr, struct.pack("<Q", p))
            ret = 0
        elif name in ("memcpy", "memmove"):
            dst = uc.reg_read(UC_ARM64_REG_X0)
            src = uc.reg_read(UC_ARM64_REG_X1)
            n = uc.reg_read(UC_ARM64_REG_X2)
            if n > 0:
                data = bytes(uc.mem_read(src, n))
                uc.mem_write(dst, data)
            ret = dst
        elif name == "memset":
            dst = uc.reg_read(UC_ARM64_REG_X0)
            ch = uc.reg_read(UC_ARM64_REG_W1) & 0xFF
            n = uc.reg_read(UC_ARM64_REG_X2)
            if n > 0:
                uc.mem_write(dst, bytes([ch]) * n)
            ret = dst
        elif name == "memcmp":
            a = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X2)))
            b = bytes(uc.mem_read(uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_X2)))
            ret = (0 if a == b else (-1 if a < b else 1)) & 0xFFFFFFFF
        elif name == "strlen":
            ret = len(self._read_cstr(uc.reg_read(UC_ARM64_REG_X0), 65536))
        elif name == "pow":
            d0 = self._u64_to_f64(uc.reg_read(UC_ARM64_REG_D0))
            d1 = self._u64_to_f64(uc.reg_read(UC_ARM64_REG_D1))
            val = math.pow(d0, d1) if d0 >= 0 or d1.is_integer() else float("nan")
            uc.reg_write(UC_ARM64_REG_D0, self._f64_to_u64(val))
            uc.reg_write(UC_ARM64_REG_PC, lr)
            return
        elif name == "fmod":
            d0 = self._u64_to_f64(uc.reg_read(UC_ARM64_REG_D0))
            d1 = self._u64_to_f64(uc.reg_read(UC_ARM64_REG_D1))
            val = math.fmod(d0, d1) if d1 != 0 else float("nan")
            uc.reg_write(UC_ARM64_REG_D0, self._f64_to_u64(val))
            uc.reg_write(UC_ARM64_REG_PC, lr)
            return
        elif name == "fmodf":
            s0 = self._u64_to_f32(uc.reg_read(UC_ARM64_REG_D0))
            s1 = self._u64_to_f32(uc.reg_read(UC_ARM64_REG_D1))
            val = math.fmod(s0, s1) if s1 != 0 else float("nan")
            uc.reg_write(UC_ARM64_REG_D0, self._f32_to_u64(val))
            uc.reg_write(UC_ARM64_REG_PC, lr)
            return
        elif name == "strcmp":
            a = self._read_cstr(uc.reg_read(UC_ARM64_REG_X0))
            b = self._read_cstr(uc.reg_read(UC_ARM64_REG_X1))
            ret = (0 if a == b else (-1 if a < b else 1)) & 0xFFFFFFFF
        elif name == "strncmp":
            n = uc.reg_read(UC_ARM64_REG_X2)
            a = self._read_cstr(uc.reg_read(UC_ARM64_REG_X0), n)[:n]
            b = self._read_cstr(uc.reg_read(UC_ARM64_REG_X1), n)[:n]
            ret = (0 if a == b else (-1 if a < b else 1)) & 0xFFFFFFFF
        elif name == "memchr":
            ptr = uc.reg_read(UC_ARM64_REG_X0)
            ch = uc.reg_read(UC_ARM64_REG_W1) & 0xFF
            n = uc.reg_read(UC_ARM64_REG_X2)
            buf = bytes(uc.mem_read(ptr, n)) if n > 0 else b""
            idx = buf.find(bytes([ch]))
            ret = (ptr + idx) if idx != -1 else 0
        elif name == "getauxval":
            kind = uc.reg_read(UC_ARM64_REG_X0)
            ret = 4096 if kind in (6, 25) else 0
        elif name in ("dl_iterate_phdr", "__system_property_get", "pthread_key_create", "pthread_key_delete", "pthread_getspecific", "pthread_setspecific", "pthread_rwlock_rdlock", "pthread_rwlock_wrlock", "pthread_rwlock_unlock", "syscall"):
            ret = 0
        elif name in ("__cxa_atexit", "__cxa_finalize", "pthread_once", "pthread_mutex_lock", "pthread_mutex_unlock"):
            ret = 0
        elif name == "__errno":
            ret = self.errno_ptr
        elif name == "time":
            ret = 1700000000
        elif name == "srand":
            self.rand_state = uc.reg_read(UC_ARM64_REG_W0)
            ret = 0
        elif name in ("abort", "__stack_chk_fail", "__cxa_throw"):
            raise RuntimeError(f"Native runtime trapped into {name} from LR={hex(lr)} ({hex(lr - self.LOAD_BASE)})")
        elif name in ("__cxa_get_globals", "__cxa_get_globals_fast"):
            ret = self.TLS_BASE + 0x100
        else:
            raise NotImplementedError(f"Unhandled native import stub: {name} called from LR={hex(lr)}")

        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, lr)

    def _run_init_array(self) -> None:
        for fn in self.init_funcs:
            self._call_void(fn)

    def _call_raw(self, func_addr: int, max_insns: int = 2_000_000) -> None:
        sp = self.STACK_BASE + self.STACK_SIZE - 0x200
        self.mu.reg_write(UC_ARM64_REG_SP, sp)
        self.mu.reg_write(UC_ARM64_REG_LR, self.RET_SENTINEL)
        self.mu.emu_start(func_addr, self.RET_SENTINEL, count=max_insns)
        pc = self.mu.reg_read(UC_ARM64_REG_PC)
        if pc != self.RET_SENTINEL:
            raise RuntimeError(f"Emulation did not reach return sentinel cleanly (PC={hex(pc)})")

    def _call_void(self, func_addr: int) -> None:
        self.mu.reg_write(UC_ARM64_REG_X0, 0)
        self._call_raw(func_addr)

    def get_bmi(self, weight_kg: float, height_cm: int, alg_type: int = 1, standard: int = 0) -> float:
        fn = self.exports["_ZN18ICBodyFatAlgorithm6getBMIEdi26__ICBodyFatAlgorithmType__i"]
        self.mu.reg_write(UC_ARM64_REG_D0, self._f64_to_u64(weight_kg))
        self.mu.reg_write(UC_ARM64_REG_W0, height_cm & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM64_REG_W1, alg_type & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM64_REG_W2, standard & 0xFFFFFFFF)
        self._call_raw(fn)
        return self._u64_to_f64(self.mu.reg_read(UC_ARM64_REG_D0))

    def _call_scalar8(
        self,
        symbol: str,
        weight_kg: float,
        height_cm: int,
        age: int,
        imp1: float,
        imp2: float,
        sex: int,
        alg_type: int,
        standard: int,
        returns_int: bool = False,
    ) -> float | int:
        fn = self.exports[symbol]
        self.mu.reg_write(UC_ARM64_REG_D0, self._f64_to_u64(weight_kg))
        self.mu.reg_write(UC_ARM64_REG_D1, self._f64_to_u64(imp1))
        self.mu.reg_write(UC_ARM64_REG_D2, self._f64_to_u64(imp2))
        self.mu.reg_write(UC_ARM64_REG_W0, height_cm & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM64_REG_W1, age & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM64_REG_W2, sex & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM64_REG_W3, alg_type & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM64_REG_W4, standard & 0xFFFFFFFF)
        self._call_raw(fn)
        if returns_int:
            raw_w0 = self.mu.reg_read(UC_ARM64_REG_W0)
            return struct.unpack("<i", struct.pack("<I", raw_w0 & 0xFFFFFFFF))[0]
        return self._u64_to_f64(self.mu.reg_read(UC_ARM64_REG_D0))

    def calc_scalars(self, params: BodyFatInput) -> dict[str, float | int]:
        """Invoke all 11 scalar native `ICBodyFatAlgorithm::get*` entry points."""
        common = (
            params.weight_kg,
            params.height_cm,
            params.age,
            params.imp1,
            params.imp2,
            params.sex,
            params.alg_type,
            params.standard,
        )
        return {
            "bmi": self.get_bmi(params.weight_kg, params.height_cm, params.alg_type, params.standard),
            "bfr": self._call_scalar8("_ZN18ICBodyFatAlgorithm17getBodyFatPercentEdiiddi26__ICBodyFatAlgorithmType__i", *common),
            "subcutfat": self._call_scalar8("_ZN18ICBodyFatAlgorithm25getSubcutaneousFatPercentEdiiddi26__ICBodyFatAlgorithmType__i", *common),
            "vfal": self._call_scalar8("_ZN18ICBodyFatAlgorithm14getVisceralFatEdiiddi26__ICBodyFatAlgorithmType__i", *common),
            "muscle": self._call_scalar8("_ZN18ICBodyFatAlgorithm16getMusclePercentEdiiddi26__ICBodyFatAlgorithmType__i", *common),
            "bmr": self._call_scalar8("_ZN18ICBodyFatAlgorithm6getBMREdiiddi26__ICBodyFatAlgorithmType__i", *common, returns_int=True),
            "bone": self._call_scalar8("_ZN18ICBodyFatAlgorithm11getBoneMassEdiiddi26__ICBodyFatAlgorithmType__i", *common),
            "water": self._call_scalar8("_ZN18ICBodyFatAlgorithm18getMoisturePercentEdiiddi26__ICBodyFatAlgorithmType__i", *common),
            "age": self._call_scalar8("_ZN18ICBodyFatAlgorithm14getPhysicalAgeEdiiddi26__ICBodyFatAlgorithmType__i", *common, returns_int=True),
            "protein": self._call_scalar8("_ZN18ICBodyFatAlgorithm10getProteinEdiiddi26__ICBodyFatAlgorithmType__i", *common),
            "sm": self._call_scalar8("_ZN18ICBodyFatAlgorithm17getSkeletalMuscleEdiiddi26__ICBodyFatAlgorithmType__i", *common),
        }

    def calc_full(self, params: BodyFatInput) -> dict[str, float | int]:
        """Invoke `ICBodyFatAlgorithm::calc(__ICBodyFatAlgorithmParams__)` and decode all 77 fields."""
        params_ptr = self.SCRATCH_BASE
        result_ptr = self.SCRATCH_BASE + 0x400

        buf = bytearray(PARAMS_SIZE)
        struct.pack_into("<d", buf, 0x00, params.weight_kg)
        struct.pack_into("<I", buf, 0x08, params.height_cm)
        struct.pack_into("<i", buf, 0x0C, params.sex)
        struct.pack_into("<i", buf, 0x10, params.age)
        struct.pack_into("<i", buf, 0x14, params.alg_type)
        struct.pack_into("<i", buf, 0x18, params.people_type)
        struct.pack_into("<i", buf, 0x1C, params.enable_girth)
        struct.pack_into("<i", buf, 0x20, 0)
        struct.pack_into("<5d", buf, 0x28, params.imp1, params.imp2, params.imp3, params.imp4, params.imp5)

        imps = list(params.imps or [])[:24]
        for idx, imp_val in enumerate(imps):
            struct.pack_into("<d", buf, 0x50 + idx * 8, float(imp_val))
        struct.pack_into("<i", buf, 0x110, len(imps))
        struct.pack_into("<i", buf, 0x114, params.standard)

        self.mu.mem_write(params_ptr, bytes(buf))
        self.mu.mem_write(result_ptr, b"\x00" * RESULT_SIZE)

        fn = self.exports["_ZN18ICBodyFatAlgorithm4calcE28__ICBodyFatAlgorithmParams__"]
        self.mu.reg_write(UC_ARM64_REG_X0, params_ptr)
        self.mu.reg_write(UC_ARM64_REG_X8, result_ptr)
        self._call_raw(fn)

        raw_res = bytes(self.mu.mem_read(result_ptr, RESULT_SIZE))
        out: dict[str, float | int] = {}
        for off, typ, key in RESULT_FIELDS:
            if typ == "d":
                out[key] = struct.unpack_from("<d", raw_res, off)[0]
            else:
                out[key] = struct.unpack_from("<i", raw_res, off)[0]
        return out


def main() -> None:
    p = argparse.ArgumentParser(description="Execute Icomon libICBodyFatAlgorithms.so natively via Unicorn ARM64")
    p.add_argument("--weight", type=float, default=70.0)
    p.add_argument("--height", type=int, default=175)
    p.add_argument("--sex", type=int, default=1, help="1=Male, 2=Female")
    p.add_argument("--age", type=int, default=30)
    p.add_argument("--imp1", type=float, default=500.0)
    p.add_argument("--imp2", type=float, default=0.0)
    p.add_argument("--imp3", type=float, default=0.0)
    p.add_argument("--imp4", type=float, default=0.0)
    p.add_argument("--imp5", type=float, default=0.0)
    p.add_argument("--alg-type", type=int, default=1, help="1=WLA02 (Inter default)")
    p.add_argument("--people-type", type=int, default=0, help="0=Normal, 1=SportsMan")
    p.add_argument("--standard", type=int, default=0, help="0..4")
    p.add_argument("--enable-girth", type=int, default=0)
    p.add_argument("--json", action="store_true")
    args = p.parse_args()

    engine = IcomonNativeBfaEngine()
    params = BodyFatInput(
        weight_kg=args.weight,
        height_cm=args.height,
        sex=args.sex,
        age=args.age,
        alg_type=args.alg_type,
        people_type=args.people_type,
        enable_girth=args.enable_girth,
        imp1=args.imp1,
        imp2=args.imp2,
        imp3=args.imp3,
        imp4=args.imp4,
        imp5=args.imp5,
        imps=[v for v in (args.imp1, args.imp2, args.imp3, args.imp4, args.imp5) if v > 0],
        standard=args.standard,
    )
    full_res = engine.calc_full(params)
    scalar_res = engine.calc_scalars(params)
    payload = {"full": full_res, "scalars": scalar_res}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print("=== calc_full (key fields) ===")
        for k in ("code", "bmi", "bfr", "muscle", "subcutfat", "vfal", "bone", "water", "protein", "sm", "bmr", "age", "bodyScore", "bodyType", "weightStandard", "bfpStandard", "smi"):
            print(f"  {k:18s}: {full_res[k]}")
        print("=== calc_scalars comparison ===")
        for k, v in scalar_res.items():
            print(f"  {k:18s}: scalar={v} | calc={full_res.get(k)}")


if __name__ == "__main__":
    main()

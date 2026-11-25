#!/usr/bin/env bash
set -euo pipefail

SO_DIR="/mnt/d/dr-trust-reverse-engineering/analysis/native-libraries/arm64-v8a"
OUT_DIR="/mnt/d/dr-trust-reverse-engineering/analysis/native-libraries/reports"
mkdir -p "$OUT_DIR"

echo "=== Available WSL Tools ==="
for c in file readelf objdump nm strings c++filt aarch64-linux-gnu-objdump aarch64-linux-gnu-readelf aarch64-linux-gnu-g++ qemu-aarch64 qemu-aarch64-static clang gcc gdb-multiarch python3 radare2 r2 ghidra; do
  if command -v "$c" >/dev/null 2>&1; then
    echo "[OK] $c -> $(command -v "$c")"
  else
    echo "[NO] $c"
  fi
done

cd "$SO_DIR"
for lib in libICBleProtocol.so libICBodyFatAlgorithms.so libICLogger.so; do
  REPORT="$OUT_DIR/${lib%.so}_elf.txt"
  {
    echo "========================================="
    echo "FILE: $lib"
    echo "========================================="
    file "$lib" || true
    echo "--- ELF HEADER ---"
    readelf -h "$lib"
    echo "--- PROGRAM HEADERS ---"
    readelf -l -W "$lib"
    echo "--- DYNAMIC SECTION ---"
    readelf -d "$lib"
    echo "--- SECTION HEADERS ---"
    readelf -S -W "$lib"
    echo "--- DEFINED DYNAMIC SYMBOLS ---"
    readelf --dyn-syms -W "$lib" | awk '$7 != "UND"'
    echo "--- UNDEFINED IMPORTS (FIRST 120) ---"
    readelf --dyn-syms -W "$lib" | awk '$7 == "UND"' | head -n 120
    echo "--- DEMANGLED DYNSYMS (DEFINED) ---"
    nm -D --defined-only "$lib" 2>/dev/null | c++filt | head -n 200 || true
    echo "--- STRINGS (FILTERED PROTOCOL/ALGO/JNI/LOG) ---"
    strings -n 4 "$lib" | grep -Ei "Java_|RegisterNatives|ICBle|ICBodyFat|weight|imp|adc|bfr|bmi|bmr|bone|water|muscle|visceral|protein|subcut|ffb|ac|ca|crc|sum|xor|aes|tea|ver|wla|build|error|protocol" | head -n 250 || true
  } > "$REPORT"
  echo "Wrote $REPORT ($(wc -l < "$REPORT") lines)"
done

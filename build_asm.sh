#!/usr/bin/env bash
# build_asm.sh — build the optional NASM fast core (libsocfast.so).
#
#   ./build_asm.sh            assemble + link, install next to fastcore.py
#   ./build_asm.sh --check    also run the fastcore test suite after building
#
# Requirements: nasm (>= 2.15) and gcc. The .so is OPTIONAL: if the
# build fails or the tools are missing, soc-alert-triage keeps working
# on the pure-Python fallback in soc_triage/fastcore.py — nothing
# else in the project depends on this library.
#
# Outputs:
#   build/socfast.o          assembled object (intermediate)
#   soc_triage/libsocfast.so shared library (loaded by fastcore.py)
#   build/libsocfast.so      copy, for reference / inspection

set -euo pipefail
cd "$(dirname "$0")"

ASM_SRC="asm/socfast.asm"
OBJ="build/socfast.o"
LIB="soc_triage/libsocfast.so"

command -v nasm >/dev/null 2>&1 || {
    echo "error: nasm not found — install it (e.g. sudo apt install nasm)" >&2
    echo "The tool still works without it: fastcore.py falls back to pure Python." >&2
    exit 1
}
command -v gcc >/dev/null 2>&1 || {
    echo "error: gcc not found — install it (e.g. sudo apt install gcc)" >&2
    exit 1
}

mkdir -p build soc_triage
echo "assembling $ASM_SRC ..."
nasm -f elf64 "$ASM_SRC" -o "$OBJ"
echo "linking $LIB ..."
gcc -shared -Wl,-z,noexecstack -o "$LIB" "$OBJ"
cp "$LIB" "build/libsocfast.so"

echo "exports:"
nm -D --defined-only "$LIB" | awk '{print "  " $3}'
python3 - <<'PY'
import ctypes
from pathlib import Path
lib = ctypes.CDLL(str(Path("soc_triage/libsocfast.so").resolve()))
lib.socfast_version.restype = ctypes.c_int
assert lib.socfast_version() == 1, "unexpected socfast ABI version"
lib.fnv1a_64.argtypes = [ctypes.c_char_p, ctypes.c_uint64]
lib.fnv1a_64.restype = ctypes.c_uint64
assert lib.fnv1a_64(b"foobar", 6) == 0x85944171F73967E8, "FNV-1a vector mismatch"
print("smoke test OK: socfast_version()=1, fnv1a_64(b'foobar')=0x85944171f73967e8")
PY
echo "built $LIB"

if [ "${1:-}" = "--check" ]; then
    echo "running fastcore tests ..."
    python3 -m unittest tests.test_fastcore -v
fi

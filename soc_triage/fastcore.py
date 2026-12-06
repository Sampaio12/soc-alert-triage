"""Optional native fast core (Assembly x86-64) with a pure-Python fallback.

The fast routines live in ``asm/socfast.asm`` (NASM x86-64, System V
AMD64 ABI, position-independent, no libc). When ``libsocfast.so`` is
present next to this package (or in the project root / ``build/``),
it is loaded with ctypes and used; otherwise — missing file, missing
NASM at build time, non-x86-64 machine, any load error — this module
silently falls back to pure-Python reference implementations that
produce **identical results**. The tool never breaks without the .so.

Public API (same results on both backends):

    fnv1a_64(data: bytes) -> int
        FNV-1a 64-bit hash. Used for fusion bucketing / dedup keys.
    indicator_match(buf: bytes, pattern: bytes) -> int
        First-match byte-pattern scan; offset of the first occurrence,
        or -1. Empty pattern matches at 0.
    ct_equal(a: bytes, b: bytes) -> bool
        Fixed-length compare for digests; True when byte-identical.
        Length mismatch is False. No early exit on mismatch.

    backend() -> str          "asm" when the .so is loaded, else "python"
    is_native() -> bool
    set_backend(name, path=None)   force "asm" / "python" (tests use this)

Build the .so with:  ./build_asm.sh   (or: make asm)
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path

__all__ = [
    "fnv1a_64", "indicator_match", "ct_equal",
    "fnv1a_64_py", "indicator_match_py", "ct_equal_py",
    "backend", "is_native", "set_backend", "load_native",
    "FNV_OFFSET_BASIS", "FNV_PRIME", "SOCFAST_ABI_VERSION",
]

FNV_OFFSET_BASIS = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
_MASK64 = (1 << 64) - 1
SOCFAST_ABI_VERSION = 1

# ----------------------------------------------------------------------
# Pure-Python reference implementations (the ground truth; the asm
# must agree with these byte for byte, and the tests prove it).
# ----------------------------------------------------------------------

def fnv1a_64_py(data: bytes) -> int:
    """FNV-1a 64-bit hash (reference)."""
    h = FNV_OFFSET_BASIS
    for byte in data:
        h ^= byte
        h = (h * FNV_PRIME) & _MASK64
    return h


def indicator_match_py(buf: bytes, pattern: bytes) -> int:
    """First-match byte-pattern scan (reference). -1 when not found."""
    if len(pattern) == 0:
        return 0
    if len(pattern) > len(buf):
        return -1
    # bytes.find is itself a first-match scan with the same contract.
    return buf.find(pattern)


def ct_equal_py(a: bytes, b: bytes) -> bool:
    """Fixed-length compare (reference). No early exit on mismatch."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


# ----------------------------------------------------------------------
# Native library loading (best effort — any failure means fallback).
# ----------------------------------------------------------------------

def _candidate_paths() -> list[Path]:
    """Where libsocfast.so is looked for, in order."""
    here = Path(__file__).resolve().parent
    root = here.parent
    env = os.environ.get("SOC_TRIAGE_FASTCORE")
    paths = []
    if env:
        paths.append(Path(env))
    paths.extend([
        here / "libsocfast.so",   # installed next to this module
        root / "libsocfast.so",   # project root
        root / "build" / "libsocfast.so",
    ])
    return paths


def _bind(lib: ctypes.CDLL) -> None:
    """Declare the C signatures of the exported asm functions."""
    lib.fnv1a_64.argtypes = [ctypes.c_char_p, ctypes.c_uint64]
    lib.fnv1a_64.restype = ctypes.c_uint64
    lib.indicator_match.argtypes = [
        ctypes.c_char_p, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_uint64,
    ]
    lib.indicator_match.restype = ctypes.c_int64
    lib.ct_equal.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint64]
    lib.ct_equal.restype = ctypes.c_int
    lib.socfast_version.argtypes = []
    lib.socfast_version.restype = ctypes.c_int


def _try_load(path: str | Path) -> ctypes.CDLL | None:
    """Load and ABI-check one .so; None on any failure (never raises)."""
    try:
        lib = ctypes.CDLL(str(path))
        _bind(lib)
        if lib.socfast_version() != SOCFAST_ABI_VERSION:
            return None
        return lib
    except (OSError, AttributeError, ValueError):
        return None


_lib: ctypes.CDLL | None = None
_lib_path: Path | None = None


def load_native(path: str | Path | None = None) -> bool:
    """Try to load the native library; True on success.

    With no path, tries the default candidate locations. On failure
    the module stays on (or returns to) the Python fallback.
    """
    global _lib, _lib_path
    candidates = [Path(path)] if path is not None else _candidate_paths()
    for candidate in candidates:
        lib = _try_load(candidate)
        if lib is not None:
            _lib, _lib_path = lib, candidate
            return True
    _lib, _lib_path = None, None
    return False


def set_backend(name: str, path: str | Path | None = None) -> str:
    """Force a backend: "asm" (load the .so, fall back if it fails) or
    "python" (pure-Python reference, unload the .so). Returns the
    backend actually in use. Tests use this to exercise both paths.
    """
    global _lib, _lib_path
    if name == "python":
        _lib, _lib_path = None, None
        return "python"
    if name == "asm":
        return "asm" if load_native(path) else "python"
    raise ValueError("backend must be 'asm' or 'python'")


def backend() -> str:
    """Backend in use: "asm" when the .so is loaded, else "python"."""
    return "asm" if _lib is not None else "python"


def is_native() -> bool:
    """True when the Assembly core is loaded and in use."""
    return _lib is not None


def native_lib_path() -> Path | None:
    """Path of the loaded .so, or None when on the Python fallback."""
    return _lib_path


# Load at import time (best effort; failure is normal and silent).
load_native()


# ----------------------------------------------------------------------
# Public API — dispatches to the loaded backend.
# ----------------------------------------------------------------------

def _cbuf(data: bytes):
    """ctypes buffer argument: None for empty input (the asm never
    dereferences the pointer when the length is 0)."""
    return data if data else None


def fnv1a_64(data: bytes) -> int:
    """FNV-1a 64-bit hash of ``data``."""
    if _lib is not None:
        return _lib.fnv1a_64(_cbuf(data), len(data))
    return fnv1a_64_py(data)


def indicator_match(buf: bytes, pattern: bytes) -> int:
    """Offset of the first occurrence of ``pattern`` in ``buf``, or -1."""
    if _lib is not None:
        return _lib.indicator_match(_cbuf(buf), len(buf),
                                    _cbuf(pattern), len(pattern))
    return indicator_match_py(buf, pattern)


def ct_equal(a: bytes, b: bytes) -> bool:
    """True when ``a`` and ``b`` are byte-identical (equal length)."""
    if _lib is not None:
        if len(a) != len(b):
            return False
        return bool(_lib.ct_equal(_cbuf(a), _cbuf(b), len(a)))
    return ct_equal_py(a, b)

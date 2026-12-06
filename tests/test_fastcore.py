"""Tests for the optional Assembly fast core (asm/socfast.asm).

Run:  python3 -m unittest tests.test_fastcore -v

The tests prove three things:
  1. the asm routines are correct (known FNV-1a vectors, scan cases,
     constant-time compare cases);
  2. the asm and pure-Python paths agree exactly on every input
     (the tool must behave identically with or without the .so);
  3. the fallback works — with the .so "missing", every public
     function still returns the right answer.

Tests that need the native library are skipped (not failed) when
libsocfast.so was not built. The benchmark at the end only prints
numbers; it never asserts on speed.
"""

import os
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_triage import fastcore, fusion, ledger, scoring
from soc_triage.ingest import validate_alert

NATIVE_AVAILABLE = fastcore.is_native()

# Known FNV-1a 64-bit test vectors (from the FNV spec / reference
# implementation — independent of this codebase).
FNV_VECTORS = {
    b"": 0xCBF29CE484222325,
    b"a": 0xAF63DC4C8601EC8C,
    b"foobar": 0x85944171F73967E8,
    b"hello": 0xA430D84680AABD0B,
    b"chongo was here!\n": 0x46810940EFF5F915,  # classic FNV test string
}

SCAN_CASES = [
    # (buffer, pattern, expected offset)
    (b"needle in a haystack", b"needle", 0),       # found at start
    (b"xxneedlezz", b"needle", 2),                 # found in middle
    (b"haystackneedle", b"needle", 8),             # found at end
    (b"abcabcabc", b"abc", 0),                     # repeated pattern
    (b"aaa", b"aa", 0),                            # overlapping pattern
    (b"abc", b"z", -1),                            # not found
    (b"abc", b"abcd", -1),                         # pattern longer than buffer
    (b"", b"a", -1),                               # empty buffer
    (b"abc", b"", 0),                              # empty pattern matches at 0
    (b"", b"", 0),                                 # both empty
    (b"a", b"a", 0),                               # single byte, found
    (b"a", b"b", -1),                              # single byte, not found
    (b"185.220.101.47", b"220", 4),                # indicator-like content
    (b"\x00\x01\x02\x03", b"\x01\x02", 1),          # binary data / NUL bytes
    (b"aaaaab", b"aab", 3),                        # partial matches before hit
]

CT_EQUAL_CASES = [
    # (a, b, expected)
    (b"x" * 32, b"x" * 32, True),                  # identical digests
    (b"x" * 32, b"y" + b"x" * 31, False),          # differ in first byte
    (b"x" * 32, b"x" * 31 + b"y", False),          # differ in last byte
    (b"x" * 32, b"x" * 16 + b"y" + b"x" * 15, False),  # differ in middle
    (b"", b"", True),                              # empty digests
    (b"a", b"a", True),
    (b"a", b"b", False),
    (b"abc", b"abcd", False),                      # different lengths
    (b"abcd", b"abc", False),
    (bytes(range(32)), bytes(range(32)), True),
    (bytes(range(32)), bytes(range(1, 33)), False),
]


def _restore_backend(original):
    if original == "asm":
        fastcore.set_backend("asm")
    else:
        fastcore.set_backend("python")


class FastcoreTestCase(unittest.TestCase):
    """Base: remembers the backend and restores it after each test."""

    def setUp(self):
        self._backend = fastcore.backend()

    def tearDown(self):
        _restore_backend(self._backend)

    def run_both_backends(self, func, *args):
        """Run func on both backends; return (asm_result, py_result).

        Skips the asm side when the .so is not available.
        """
        fastcore.set_backend("python")
        py_result = func(*args)
        asm_result = None
        if NATIVE_AVAILABLE:
            fastcore.set_backend("asm")
            self.assertTrue(fastcore.is_native(), "asm backend did not load")
            asm_result = func(*args)
        return asm_result, py_result


class FnvTests(FastcoreTestCase):
    def test_known_vectors_python_reference(self):
        for data, expected in FNV_VECTORS.items():
            self.assertEqual(fastcore.fnv1a_64_py(data), expected,
                             f"python reference wrong for {data!r}")

    @unittest.skipUnless(NATIVE_AVAILABLE, "libsocfast.so not built")
    def test_known_vectors_asm(self):
        for data, expected in FNV_VECTORS.items():
            self.assertEqual(fastcore.fnv1a_64(data), expected,
                             f"asm wrong for {data!r}")

    def test_long_input_asm_matches_python(self):
        data = b"a" * (1024 * 1024)  # 1 MiB of 'a'
        asm_result, py_result = self.run_both_backends(fastcore.fnv1a_64, data)
        if asm_result is not None:
            self.assertEqual(asm_result, py_result)
        self.assertEqual(py_result, fastcore.fnv1a_64_py(data))

    def test_random_corpus_asm_matches_python(self):
        rng = random.Random(20261205)
        for _ in range(200):
            n = rng.randrange(0, 257)
            data = bytes(rng.randrange(256) for _ in range(n))
            asm_result, py_result = self.run_both_backends(fastcore.fnv1a_64, data)
            if asm_result is not None:
                self.assertEqual(asm_result, py_result, f"input len {n}")
            self.assertEqual(py_result, fastcore.fnv1a_64_py(data))

    def test_hash_is_deterministic_and_64_bit(self):
        for data in (b"", b"edr", b"185.220.101.47"):
            h = fastcore.fnv1a_64(data)
            self.assertEqual(h, fastcore.fnv1a_64(data))
            self.assertGreaterEqual(h, 0)
            self.assertLess(h, 1 << 64)


class IndicatorMatchTests(FastcoreTestCase):
    def test_cases_python_reference(self):
        for buf, pat, expected in SCAN_CASES:
            self.assertEqual(fastcore.indicator_match_py(buf, pat), expected,
                             f"python reference: {pat!r} in {buf!r}")

    @unittest.skipUnless(NATIVE_AVAILABLE, "libsocfast.so not built")
    def test_cases_asm(self):
        for buf, pat, expected in SCAN_CASES:
            self.assertEqual(fastcore.indicator_match(buf, pat), expected,
                             f"asm: {pat!r} in {buf!r}")

    def test_random_corpus_asm_matches_python(self):
        rng = random.Random(42)
        alphabet = b"abc0123456789.:"
        for _ in range(200):
            buf = bytes(rng.choice(alphabet) for _ in range(rng.randrange(0, 64)))
            if buf and rng.random() < 0.7:
                start = rng.randrange(len(buf))
                pat = buf[start:start + rng.randrange(1, 6)]
            else:
                pat = bytes(rng.choice(alphabet) for _ in range(rng.randrange(0, 6)))
            asm_result, py_result = self.run_both_backends(
                fastcore.indicator_match, buf, pat)
            if asm_result is not None:
                self.assertEqual(asm_result, py_result,
                                 f"buf={buf!r} pat={pat!r}")
            self.assertEqual(py_result, fastcore.indicator_match_py(buf, pat))

    def test_no_read_past_end_long_pattern(self):
        # Pattern shares a long prefix with the buffer tail but is
        # longer than the buffer: must return -1, never over-read.
        buf = b"A" * 100
        self.assertEqual(fastcore.indicator_match(buf, b"A" * 101), -1)
        self.assertEqual(fastcore.indicator_match(buf, b"A" * 100), 0)


class CtEqualTests(FastcoreTestCase):
    def test_cases_python_reference(self):
        for a, b, expected in CT_EQUAL_CASES:
            self.assertEqual(fastcore.ct_equal_py(a, b), expected,
                             f"python reference: {a!r} vs {b!r}")

    @unittest.skipUnless(NATIVE_AVAILABLE, "libsocfast.so not built")
    def test_cases_asm(self):
        for a, b, expected in CT_EQUAL_CASES:
            self.assertEqual(fastcore.ct_equal(a, b), expected,
                             f"asm: {a!r} vs {b!r}")

    def test_random_corpus_asm_matches_python(self):
        rng = random.Random(7)
        for _ in range(200):
            n = rng.choice([0, 1, 16, 32, 64])
            a = bytes(rng.randrange(256) for _ in range(n))
            b = bytearray(a)
            if b and rng.random() < 0.5:
                b[rng.randrange(len(b))] ^= 0xFF
            asm_result, py_result = self.run_both_backends(
                fastcore.ct_equal, a, bytes(b))
            if asm_result is not None:
                self.assertEqual(asm_result, py_result)
            self.assertEqual(py_result, fastcore.ct_equal_py(a, bytes(b)))

    def test_length_mismatch_is_false_on_both_backends(self):
        asm_result, py_result = self.run_both_backends(
            fastcore.ct_equal, b"abc", b"abcd")
        self.assertFalse(py_result)
        if asm_result is not None:
            self.assertFalse(asm_result)


class FallbackTests(FastcoreTestCase):
    def test_missing_library_file_loads_nothing(self):
        self.assertIsNone(fastcore._try_load("/tmp/does-not-exist-socfast.so"))
        self.assertFalse(fastcore.load_native("/tmp/does-not-exist-socfast.so"))
        self.assertEqual(fastcore.backend(), "python")

    def test_garbage_file_is_not_a_library(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "libsocfast.so"
            bad.write_bytes(b"this is not an ELF shared object")
            self.assertIsNone(fastcore._try_load(bad))
            self.assertFalse(fastcore.load_native(bad))

    def test_python_fallback_gives_correct_results(self):
        fastcore.set_backend("python")
        self.assertEqual(fastcore.backend(), "python")
        self.assertFalse(fastcore.is_native())
        for data, expected in FNV_VECTORS.items():
            self.assertEqual(fastcore.fnv1a_64(data), expected)
        for buf, pat, expected in SCAN_CASES:
            self.assertEqual(fastcore.indicator_match(buf, pat), expected)
        for a, b, expected in CT_EQUAL_CASES:
            self.assertEqual(fastcore.ct_equal(a, b), expected)

    def test_set_backend_rejects_unknown_name(self):
        with self.assertRaises(ValueError):
            fastcore.set_backend("bogus")

    @unittest.skipUnless(NATIVE_AVAILABLE, "libsocfast.so not built")
    def test_backend_round_trip(self):
        self.assertEqual(fastcore.set_backend("python"), "python")
        self.assertEqual(fastcore.set_backend("asm"), "asm")
        self.assertTrue(fastcore.is_native())
        self.assertEqual(fastcore.fnv1a_64(b"foobar"), 0x85944171F73967E8)


class IntegrationTests(FastcoreTestCase):
    def _alert(self, **overrides):
        data = {
            "id": "ALT-0001",
            "timestamp": "2026-12-05T14:03:00Z",
            "source": "edr",
            "indicator": "185.220.101.47",
            "indicator_type": "ip",
            "alert_type": "malware-detected",
        }
        data.update(overrides)
        return validate_alert(data)

    def test_fusion_dedup_key_stable_across_backends(self):
        a = self._alert()
        asm_result, py_result = self.run_both_backends(fusion.fusion_key, a)
        if asm_result is not None:
            self.assertEqual(asm_result, py_result)
        self.assertEqual(py_result, fusion.fusion_key(a))
        # Same key for the same alert, different key for a different one.
        self.assertEqual(fusion.fusion_key(a), fusion.fusion_key(self._alert()))
        self.assertNotEqual(fusion.fusion_key(a),
                            fusion.fusion_key(self._alert(indicator="10.0.0.1")))

    def test_fusion_grouping_identical_across_backends(self):
        alerts = [
            self._alert(id="A1", timestamp="2026-12-05T14:00:00Z"),
            self._alert(id="A2", timestamp="2026-12-05T14:30:00Z"),
            self._alert(id="A3", timestamp="2026-12-05T16:30:00Z"),
            self._alert(id="A4", source="firewall"),
        ]
        fastcore.set_backend("python")
        py_groups = [(g.dedup_key, g.ids) for g in fusion.fuse_alerts(alerts)]
        if NATIVE_AVAILABLE:
            fastcore.set_backend("asm")
            asm_groups = [(g.dedup_key, g.ids) for g in fusion.fuse_alerts(alerts)]
            self.assertEqual(asm_groups, py_groups)
        # Groups are ordered by first_seen: A4 (14:03, firewall) sorts
        # before A3 (16:30, outside the window).
        self.assertEqual([ids for _, ids in py_groups],
                         [["A1", "A2"], ["A4"], ["A3"]])

    def test_privileged_marker_scan_matches_plain_substring(self):
        # The scoring privileged-user check uses indicator_match; it
        # must agree with `in` for every marker, including non-ASCII
        # surrounding text (markers are ASCII).
        cases = ["admin", "root user", "svc-backup", "DOMAIN ADMIN",
                 "usuário administrador", "sérvice account", "nobody",
                 "admín", "root\x00", "service-account-01", ""]
        for user in cases:
            text = (user + " tag1").lower()
            expected = any(m in text for m in scoring.PRIVILEGED_MARKERS)
            got = any(scoring._contains(text, m)
                      for m in scoring.PRIVILEGED_MARKERS)
            self.assertEqual(got, expected, f"user={user!r}")

    def test_ledger_verification_uses_ct_equal_on_both_backends(self):
        old = os.environ.get(ledger.ENV_VAR)
        os.environ[ledger.ENV_VAR] = "test-key-fastcore-only"
        try:
            for backend in ("python", "asm"):
                if backend == "asm" and not NATIVE_AVAILABLE:
                    continue
                fastcore.set_backend(backend)
                with tempfile.TemporaryDirectory() as td:
                    path = Path(td) / "ledger.jsonl"
                    ledger.append_entry(path, alert_id="ALT-0001",
                                        decision="recommend:high", level="high",
                                        score=70, recommended_action="Investigate.",
                                        rationale="test")
                    ok, problems = ledger.verify_ledger(path)
                    self.assertTrue(ok, f"{backend}: {problems}")
                    # Tamper: verification must still fail closed.
                    import json
                    entry = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
                    entry["score"] = 1
                    path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
                    ok, _ = ledger.verify_ledger(path)
                    self.assertFalse(ok, backend)
        finally:
            if old is None:
                os.environ.pop(ledger.ENV_VAR, None)
            else:
                os.environ[ledger.ENV_VAR] = old


class BenchmarkTests(FastcoreTestCase):
    """Prints asm-vs-Python timings. No speed assertions — the numbers
    are informational (CI machines vary); correctness is asserted by
    the agreement checks above and re-checked here on the same data.
    """

    def _bench(self, func, args, iterations):
        start = time.perf_counter()
        result = None
        for _ in range(iterations):
            result = func(*args)
        return (time.perf_counter() - start), result

    def test_benchmark_print_only(self):
        buf = bytes(range(256)) * 4            # 1 KiB buffer
        needle = b"\xde\xad\xbe\xef"
        haystack = buf * 4 + needle + buf * 4  # ~8 KiB, hit near middle
        digest_a = bytes(range(32))
        digest_b = bytes(range(32))

        rows = []

        fastcore.set_backend("python")
        t, r_py = self._bench(fastcore.fnv1a_64, (buf,), 10_000)
        rows.append(("fnv1a_64 1 KiB x10k", "python", t, r_py))
        t, r_py_scan = self._bench(fastcore.indicator_match,
                                   (haystack, needle), 10_000)
        rows.append(("scan 8 KiB x10k", "python", t, r_py_scan))
        t, r_py_ct = self._bench(fastcore.ct_equal,
                                 (digest_a, digest_b), 100_000)
        rows.append(("ct_equal 32B x100k", "python", t, r_py_ct))

        if NATIVE_AVAILABLE:
            fastcore.set_backend("asm")
            t, r_asm = self._bench(fastcore.fnv1a_64, (buf,), 10_000)
            rows.append(("fnv1a_64 1 KiB x10k", "asm", t, r_asm))
            t, r_asm_scan = self._bench(fastcore.indicator_match,
                                        (haystack, needle), 10_000)
            rows.append(("scan 8 KiB x10k", "asm", t, r_asm_scan))
            t, r_asm_ct = self._bench(fastcore.ct_equal,
                                      (digest_a, digest_b), 100_000)
            rows.append(("ct_equal 32B x100k", "asm", t, r_asm_ct))
            self.assertEqual(r_asm, r_py)
            self.assertEqual(r_asm_scan, r_py_scan)
            self.assertEqual(r_asm_ct, r_py_ct)

        print("\n--- fastcore benchmark (informational, not asserted) ---")
        for name, be, seconds, _ in rows:
            print(f"  {name:<22} {be:<7} {seconds:8.4f}s")
        if NATIVE_AVAILABLE:
            for name in ("fnv1a_64 1 KiB x10k", "scan 8 KiB x10k",
                         "ct_equal 32B x100k"):
                py_t = next(t for n, b, t, _ in rows
                            if n == name and b == "python")
                asm_t = next(t for n, b, t, _ in rows
                             if n == name and b == "asm")
                print(f"  {name:<22} speedup {py_t / asm_t:6.2f}x")
        else:
            print("  (asm backend not built — python timings only)")


if __name__ == "__main__":
    unittest.main()

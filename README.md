# soc-alert-triage

> **Triage SOC alerts like a pro — offline, transparent, and with a human in the loop.**
> A local alert-triage engine for junior analysts: ingest alerts, fuse duplicates, score them with a transparent rule engine, map them to MITRE ATT&CK, and record every decision in a replayable, HMAC-chained ledger — with an optional hand-written **Assembly (NASM x86-64) fast core**.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-59%2F59%20passing-brightgreen.svg)](#tests)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](#quick-start)
[![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](#quick-start)

## Why it matters

A SOC drowns in alerts. Junior analysts need a tool that turns a flood of rows into a prioritised queue — and teaches them *why* each alert matters while it does so. This engine does exactly that, fully offline: no LLM, no cloud, no API keys, no credentials to leak. It runs on an air-gapped laptop, and every decision it makes can be audited, challenged, and replayed.

> **Inspired by [AiSOC](https://github.com/beenuar/AiSOC) by [beenuar](https://github.com/beenuar)** — the original idea. AiSOC is a full AI Security Operations Center (alert fusion, LLM-agent triage, MITRE ATT&CK investigation, replayable decision ledger). This is an **independent, focused re-implementation by Marcelo Sampaio** — no code was copied from AiSOC. The idea is re-implemented in a deliberately smaller, fully offline way: stdlib-only Python, deterministic rule-based triage, no LLM, no API keys, no network calls.

## The one rule that matters

**This tool only RECOMMENDS. It never acts.** It will never isolate a host, block an IP, disable an account, or contain anything. Every containment action needs a human analyst's approval. That gate is a design decision, not a missing feature.

## What it does

| Step | What happens |
| --- | --- |
| **Ingest** | Load alerts from `.json` / `.jsonl`, validate the schema strictly, reject unknown fields and bad lines (and tell you which lines) |
| **Fuse** | Group alerts by `(source, indicator)` inside a time window (default 60 min) — one incident, not ten rows |
| **Score** | Transparent rule-based score 0–100 with every point explained by a named rule (see `soc_triage/scoring.py`) |
| **Map** | Built-in MITRE ATT&CK tactic/technique mapping for every alert type |
| **Queue** | Prioritised triage queue: critical / high / medium / low, with a recommended next action and a junior-friendly explanation for every decision |
| **Ledger** | Every decision appended to a JSONL ledger, HMAC-SHA256 chained; verification replays the chain and fails closed on any tampering |

## Security improvements over the original concept

- **Fully offline, no API keys** — no LLM calls, no cloud, no credentials to leak; it runs on an air-gapped laptop.
- **Transparent scoring** — the original concept relies on an LLM agent; here every point comes from a visible weight table you can audit and challenge.
- **Fail-closed ledger verification** — missing key, tampered line, broken chain, or out-of-order sequence all make verification fail. No silent "probably fine".
- **Junior-friendly explanations** — every decision ships with a plain-language "why" and a concrete next step, so a junior analyst learns while triaging.
- **Strict ingest** — unknown fields are rejected instead of silently ignored, so a severity signal can never be dropped by accident.
- **Human approval gate** — containment is explicitly out of scope; the tool recommends, a human decides.
- **Constant-time digest comparison** — the ledger hash check uses a fixed-length compare with no early exit (`ct_equal`, implemented in Assembly), so timing cannot leak whether a digest matches.

## Quick start

Requires Python 3.10+ and nothing else (stdlib only).

```bash
git clone https://github.com/Sampaio12/soc-alert-triage.git
cd soc-alert-triage

# 1. Validate the example alerts
python -m soc_triage.cli ingest examples/alerts.jsonl

# 2. Build the triage queue
python -m soc_triage.cli triage examples/alerts.jsonl

# 3. Or run the whole demo (ingest -> fuse -> score -> ledger -> verify)
python examples/demo.py
```

Install as a command (optional):

```bash
pip install -e .
soc-triage triage examples/alerts.jsonl
```

## Usage

```bash
# Validate a file (exit code 1 if any alert was rejected)
soc-triage ingest alerts.jsonl
soc-triage ingest alerts.jsonl --json        # print valid alerts as JSON

# Triage: queue on screen, JSON output, and a signed decision ledger
export SOC_TRIAGE_LEDGER_KEY="$(openssl rand -hex 32)"   # keep it secret, never commit it
soc-triage triage alerts.jsonl --window 60 --output queue.json --ledger decisions.jsonl

# Verify a ledger (fails closed on tampering)
soc-triage ledger decisions.jsonl
```

## Alert format

One JSON object per line (`.jsonl`) or a single object / list (`.json`):

```json
{"id": "ALT-0001", "timestamp": "2026-12-05T14:03:00Z", "source": "edr",
 "indicator": "185.220.101.47", "indicator_type": "ip",
 "alert_type": "malware-detected", "raw_severity": "high",
 "asset": "WS-FIN-04", "description": "EDR quarantined a trojan dropper."}
```

Required: `id`, `timestamp` (ISO-8601), `source`, `indicator`,
`indicator_type` (`ip`, `domain`, `url`, `hash`, `user`, `host`, `file`),
`alert_type` (one of the 14 known types — see `soc_triage/ingest.py`).
Optional: `description`, `asset`, `user`, `raw_severity`
(`low`/`medium`/`high`/`critical`), `tags`. **Any other field is rejected.**

## Scoring (the whole policy, in one place)

Base score by alert type (e.g. ransomware-behavior 70, port-scan 20),
then modifiers: source severity (±), fused repeats ≥ 3 (+10), privileged
user (+10), external indicator (+5), internal-only indicator (−5).
Levels: ≥ 80 critical, ≥ 60 high, ≥ 40 medium, else low. See
`soc_triage/scoring.py` — the weights are the policy, and they are all
visible there.

## Decision ledger

Each entry is one JSON line with `seq`, `timestamp`, `alert_id`,
`decision`, `level`, `score`, `recommended_action`, `rationale`,
`analyst`, `prev_hash`, and `hash` = HMAC-SHA256(key, canonical entry),
chained to the previous entry's hash. The key comes **only** from the
`SOC_TRIAGE_LEDGER_KEY` environment variable — never from a file, never
with a default. If the key is missing, appending and verifying refuse
to run.

## Assembly core (optional, NASM x86-64)

`asm/socfast.asm` is a small, self-contained NASM module (System V AMD64
ABI, position-independent, no libc calls) that speeds up the hot paths:

| Function | What it does | Where it is used |
| --- | --- | --- |
| `fnv1a_64` | FNV-1a 64-bit hash over a byte buffer | fusion bucketing / dedup keys (`fusion.py`) |
| `indicator_match` | first-match byte-pattern scan, never reads past the end | privileged-marker scan in scoring (`scoring.py`) |
| `ct_equal` | fixed-length compare for 32-byte digests, no early exit on mismatch | ledger hash verification (`ledger.py`) |

Build it (needs `nasm` and `gcc`):

```bash
./build_asm.sh        # or: make asm
```

This assembles with `nasm -f elf64` and links `soc_triage/libsocfast.so`
with `gcc -shared`. `soc_triage/fastcore.py` loads it with `ctypes` when
present and checks its ABI version (`socfast_version() == 1`).

**The .so is optional.** If it is missing, fails to load, or the machine
is not x86-64, `fastcore.py` falls back to pure-Python reference
implementations with identical results — the tool never breaks without
it. `tests/test_fastcore.py` proves the two paths agree on every input
(known FNV-1a vectors, scan cases, compare cases, random corpora) and
tests the fallback by simulating a missing .so.

Benchmarks (this machine, `tests/test_fastcore.py`, informational only —
never asserted on speed):

| Operation | Python | Assembly | Speedup |
| --- | --- | --- | --- |
| `fnv1a_64`, 1 KiB × 10 000 | 1.91 s | 0.032 s | ~59× |
| `indicator_match`, 8 KiB × 10 000 | 0.015 s | 0.063 s | ~0.24× |
| `ct_equal`, 32 B × 100 000 | 0.237 s | 0.110 s | ~2.2× |

The pattern scan is deliberately naive (a first-match byte loop) and is
slower than CPython's C-optimised `bytes.find` on large buffers — it is
kept as a small, auditable, self-contained reference, not as a speed
win. The hash is the real win (~60×), which is what fusion bucketing
uses on every alert.

## Tests

```bash
python -m unittest discover -s tests -v
```

**59/59 tests passing**: 36 for the triage pipeline (`tests/test_soc_triage.py`) and 23
for the Assembly core (`tests/test_fastcore.py`, including the benchmark
above). The fastcore tests skip the asm-only cases (they do not fail)
when `libsocfast.so` was not built.

## Project layout

```
asm/             socfast.asm (NASM x86-64 fast core)
soc_triage/      cli.py ingest.py scoring.py mitre.py ledger.py fusion.py fastcore.py
build_asm.sh     builds libsocfast.so (optional)
Makefile         asm / test / demo / clean targets
examples/        alerts.jsonl (10 example alerts), demo.py
tests/           test_soc_triage.py, test_fastcore.py
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## Credits

- **Original idea:** [AiSOC](https://github.com/beenuar/AiSOC) by beenuar (MIT)
- **Re-implementation, Assembly core:** [Marcelo Sampaio](https://github.com/Sampaio12)

## License

MIT — see [LICENSE](LICENSE). The original AiSOC project by beenuar is also MIT licensed.

## Author

**Marcelo Sampaio** ([@Sampaio12](https://github.com/Sampaio12)) — 3rd Sergeant, Brazilian Army · IT / Cybersecurity · Ethical hacking, Python, Linux, Assembly.

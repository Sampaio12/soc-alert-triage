"""Replayable, HMAC-SHA256 chained decision ledger.

Every triage decision is appended as one JSON line:

    seq, timestamp, alert_id, decision, level, score,
    recommended_action, rationale, analyst, prev_hash, hash

``hash`` = HMAC-SHA256(key, canonical_json(entry_without_hash)),
chained through ``prev_hash`` (the previous entry's hash, or a
genesis value for the first entry). Verification replays the whole
chain and fails closed: any missing key, tampered line, broken
chain, or out-of-order sequence makes verification FAIL.

The key comes ONLY from the environment variable
``SOC_TRIAGE_LEDGER_KEY``. It is never read from a file, never
logged, and never given a default — if it is absent, appending
and verifying refuse to run. (For the demo, examples/demo.py sets
a throwaway demo key explicitly and says so.)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .fastcore import ct_equal

ENV_VAR = "SOC_TRIAGE_LEDGER_KEY"
GENESIS_PREV_HASH = "GENESIS"


class LedgerError(ValueError):
    """Raised when the ledger cannot be written or verified."""


def _hashes_equal(stored, recomputed: str) -> bool:
    """Compare two hex digests without leaking where they differ.

    Uses the fast core's fixed-length compare (no early exit on the
    first differing byte). A non-string stored value or a length
    mismatch is a mismatch by definition — verification fails closed.
    """
    if not isinstance(stored, str) or len(stored) != len(recomputed):
        return False
    return ct_equal(stored.encode("utf-8"), recomputed.encode("utf-8"))


def get_key() -> bytes:
    """Read the ledger key from the environment only. Fail closed."""
    key = os.environ.get(ENV_VAR)
    if not key:
        raise LedgerError(
            f"ledger key missing: set the {ENV_VAR} environment variable "
            "(never commit a key to the repo)"
        )
    return key.encode("utf-8")


def _canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _entry_hash(key: bytes, entry_without_hash: dict) -> str:
    return hmac.new(key, _canonical(entry_without_hash), hashlib.sha256).hexdigest()


def append_entry(
    ledger_path: str | Path,
    *,
    alert_id: str,
    decision: str,
    level: str,
    score: int,
    recommended_action: str,
    rationale: str,
    analyst: str = "triage-engine",
) -> dict:
    """Append one decision entry and return it (including its hash)."""
    key = get_key()
    ledger_path = Path(ledger_path)
    entries = read_entries(ledger_path) if ledger_path.exists() else []
    prev_hash = entries[-1]["hash"] if entries else GENESIS_PREV_HASH
    entry = {
        "seq": len(entries) + 1,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "alert_id": alert_id,
        "decision": decision,
        "level": level,
        "score": score,
        "recommended_action": recommended_action,
        "rationale": rationale,
        "analyst": analyst,
        "prev_hash": prev_hash,
    }
    entry["hash"] = _entry_hash(key, entry)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    return entry


def read_entries(ledger_path: str | Path) -> list[dict]:
    """Read all ledger entries. Raises LedgerError on malformed lines."""
    ledger_path = Path(ledger_path)
    if not ledger_path.exists():
        return []
    entries = []
    for line_no, line in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LedgerError(f"ledger line {line_no}: invalid JSON: {exc}") from None
        if not isinstance(entry, dict) or "hash" not in entry:
            raise LedgerError(f"ledger line {line_no}: not a ledger entry")
        entries.append(entry)
    return entries


def verify_ledger(ledger_path: str | Path) -> tuple[bool, list[str]]:
    """Replay the whole chain. Returns (ok, problems); ok is False on any problem."""
    key = get_key()
    problems: list[str] = []
    try:
        entries = read_entries(ledger_path)
    except LedgerError as exc:
        return False, [str(exc)]
    if not entries:
        return False, ["ledger is empty or missing"]
    expected_prev = GENESIS_PREV_HASH
    for i, entry in enumerate(entries, start=1):
        if entry.get("seq") != i:
            problems.append(f"entry {i}: seq is {entry.get('seq')!r}, expected {i}")
        if entry.get("prev_hash") != expected_prev:
            problems.append(f"entry {i}: prev_hash does not match previous entry hash (chain broken)")
        stored = entry.get("hash")
        recomputed = _entry_hash(key, {k: v for k, v in entry.items() if k != "hash"})
        if not _hashes_equal(stored, recomputed):
            problems.append(f"entry {i}: hash mismatch — entry was tampered with or key is wrong")
        expected_prev = stored
    return (not problems), problems

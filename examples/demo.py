"""Demo for soc-alert-triage: ingest -> fuse -> score -> MITRE -> ledger.

Run:  python examples/demo.py

The demo sets a THROWAWAY ledger key in the environment for this
process only (``SOC_TRIAGE_LEDGER_KEY=demo-key-do-not-use-in-prod``).
Real use: set your own key outside the program, e.g.
``export SOC_TRIAGE_LEDGER_KEY="$(openssl rand -hex 32)"`` and never
commit it. The demo ledger is written to /tmp and deleted afterwards
unless you pass --keep.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Demo-only key, set only if the user has not set a real one.
os.environ.setdefault("SOC_TRIAGE_LEDGER_KEY", "demo-key-do-not-use-in-prod")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_triage.cli import run_triage  # noqa: E402
from soc_triage.ledger import verify_ledger  # noqa: E402

HERE = Path(__file__).resolve().parent


def main() -> int:
    ledger = Path("/tmp/soc-triage-demo-ledger.jsonl")
    if ledger.exists():
        ledger.unlink()
    print("=== soc-alert-triage demo ===")
    print("Ledger key: throwaway demo key (this process only).")
    print()
    code = run_triage(str(HERE / "alerts.jsonl"), 60, None, str(ledger), "demo-analyst")
    if code != 0:
        return code
    ok, problems = verify_ledger(ledger)
    print("Ledger verification:", "OK — chain intact." if ok else f"FAILED: {problems}")
    print(f"Ledger file: {ledger}")
    if "--keep" not in sys.argv:
        ledger.unlink(missing_ok=True)
        print("(demo ledger deleted; re-run with --keep to inspect it)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

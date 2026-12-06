"""Command-line interface for soc-alert-triage.

Subcommands:
    ingest  validate a JSON/JSONL alert file and report valid vs rejected
    triage  build the prioritised triage queue (optionally write a ledger)
    ledger  verify a decision ledger (fail closed)
    demo    run the built-in demo on examples/alerts.jsonl

The tool only RECOMMENDS. It never contains, isolates, blocks, or
otherwise acts on any asset — a human approves every containment
action. That is deliberate, not a missing feature.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .fusion import fuse_alerts
from .ingest import load_alerts
from .ledger import append_entry, verify_ledger, LedgerError, ENV_VAR
from .mitre import map_alert
from .scoring import score_alert, triage_queue

HUMAN_GATE = (
    "HUMAN GATE: this tool only RECOMMENDS actions. "
    "A human analyst must approve every containment action."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc-triage",
        description="Local, offline SOC alert triage for junior analysts. "
                    "Recommends only — a human approves every containment action.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ingest", help="Validate an alert file (.json / .jsonl)")
    p.add_argument("file", help="Path to the alert file")
    p.add_argument("--json", action="store_true", help="Print valid alerts as JSON")

    p = sub.add_parser("triage", help="Build the prioritised triage queue")
    p.add_argument("file", help="Path to the alert file")
    p.add_argument("--window", type=int, default=60,
                   help="Fusion window in minutes (default: 60)")
    p.add_argument("--output", help="Write the queue as JSON to this file")
    p.add_argument("--ledger", help=f"Append decisions to this ledger file (requires {ENV_VAR})")
    p.add_argument("--analyst", default="triage-engine", help="Analyst name recorded in the ledger")

    p = sub.add_parser("ledger", help="Verify a decision ledger")
    p.add_argument("file", help="Path to the ledger file")

    sub.add_parser("demo", help="Run the built-in demo on examples/alerts.jsonl")
    return parser


def _print_queue(scored) -> None:
    print(f"\n{HUMAN_GATE}\n")
    print(f"{'LEVEL':<9} {'SCORE':<6} {'ALERT':<12} {'TYPE':<24} INDICATOR")
    print("-" * 90)
    for s in scored:
        print(f"{s.level:<9} {s.score:<6} {s.alert.id:<12} {s.alert.alert_type:<24} "
              f"{s.alert.indicator}  (x{s.fused_count})")
    print()
    for s in scored:
        print(f"[{s.level.upper()} {s.score}] {s.alert.id} — {s.alert.alert_type}")
        print(f"  Indicator: {s.alert.indicator} ({s.alert.indicator_type}) from {s.alert.source}")
        tactics = map_alert(s.alert.alert_type)
        if tactics:
            print("  MITRE ATT&CK: " + "; ".join(
                f"{m.tactic} — {m.technique_id} {m.technique}" for m in tactics))
        print(f"  Score: {' + '.join(f'{b.rule} {b.points:+d}' for b in s.breakdown)} = {s.score}")
        print(f"  Next step: {s.recommended_action}")
        print(f"  Why: {s.explanation}")
        print()


def run_triage(file: str, window: int, output: str | None,
               ledger: str | None, analyst: str) -> int:
    try:
        result = load_alerts(file)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if result.errors:
        print(f"warning: {len(result.errors)} alert(s) rejected:", file=sys.stderr)
        for line_no, msg in result.errors:
            print(f"  line {line_no}: {msg}", file=sys.stderr)
    if not result.alerts:
        print("no valid alerts to triage.", file=sys.stderr)
        return 1
    fused = fuse_alerts(result.alerts, window_minutes=window)
    scored = triage_queue([score_alert(g.representative, fused_count=g.count) for g in fused])
    _print_queue(scored)
    if output:
        Path(output).write_text(
            json.dumps([s.to_dict() for s in scored], indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        print(f"Queue written to {output}")
    if ledger:
        try:
            for s in scored:
                append_entry(
                    ledger, alert_id=s.alert.id, decision="recommend:" + s.level,
                    level=s.level, score=s.score,
                    recommended_action=s.recommended_action,
                    rationale=s.explanation, analyst=analyst)
        except LedgerError as exc:
            print(f"error: cannot write ledger: {exc}", file=sys.stderr)
            return 2
        print(f"Decisions appended to ledger {ledger} (verify with: soc-triage ledger {ledger})")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "ingest":
        try:
            result = load_alerts(args.file)
        except (FileNotFoundError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"valid: {len(result.alerts)}  rejected: {len(result.errors)}")
        for line_no, msg in result.errors:
            print(f"  line {line_no}: {msg}")
        if args.json:
            print(json.dumps([a.to_dict() for a in result.alerts], indent=2, ensure_ascii=False))
        return 0 if not result.errors else 1

    if args.command == "triage":
        return run_triage(args.file, args.window, args.output, args.ledger, args.analyst)

    if args.command == "ledger":
        try:
            ok, problems = verify_ledger(args.file)
        except LedgerError as exc:
            print(f"LEDGER VERIFICATION FAILED: {exc}", file=sys.stderr)
            return 2
        if ok:
            print(f"LEDGER OK: {args.file} — chain intact, all hashes valid.")
            return 0
        print("LEDGER VERIFICATION FAILED:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1

    if args.command == "demo":
        here = Path(__file__).resolve().parent.parent
        demo_file = here / "examples" / "alerts.jsonl"
        print(f"Demo: triaging {demo_file}")
        return run_triage(str(demo_file), 60, None, None, "demo")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

# Contributing to soc-alert-triage

Thanks for helping. This is a small, defensive, offline tool — contributions
should keep it that way.

## Ground rules

1. **Stdlib only.** No new dependencies, no network calls, no LLM calls.
   The whole point is that it runs anywhere, offline.
2. **The tool only recommends.** Never add code that isolates a host, blocks
   an IP, disables an account, or takes any containment action. A human
   approves every containment action — that gate is not negotiable.
3. **Transparent scoring.** Any change to scoring weights must be visible
   in `soc_triage/scoring.py` and explained in the PR (what changed, why,
   and what it does to the example queue).
4. **Fail closed.** Validation and ledger verification reject rather than
   guess. If a new input can't be validated, reject it with a clear error.
5. **No secrets in the repo.** No keys, tokens, real IPs from real incidents,
   real usernames, or real personal data — in code, tests, or examples.
   The example alerts use documentation IPs (`203.0.113.x`) and fictional names.
6. **Credit the inspiration.** This project is an independent
   re-implementation inspired by AiSOC by beenuar
   (https://github.com/beenuar/AiSOC). Do not copy code from AiSOC or any
   other project; write original code and keep the credit in the READMEs.

## How to contribute

1. Fork the repo and create a branch from `main`.
2. Make your change, keeping it focused (one thing per PR).
3. Add or update tests in `tests/test_soc_triage.py` for any behaviour change.
4. Run the full test suite and the demo:
   ```bash
   python -m unittest discover -s tests -v
   python examples/demo.py
   ```
5. Open a pull request describing what changed and why, with the test output.

## Reporting bugs

Open an issue with: what you ran, the alert file (sanitised — no real
indicators), the expected result, and the actual result. For security
issues, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a vulnerability

**Do not open a public issue for a security problem.**

Email the maintainer (Marcelo Sampaio) via the address on the GitHub
profile [@Sampaio12](https://github.com/Sampaio12) with:

- a description of the issue,
- steps to reproduce it (with sanitised data only — no real indicators,
  credentials, or personal data),
- the impact you see.

You will get a reply as soon as possible, and a fix will be released
before any public disclosure.

## Scope and design notes

This tool is deliberately defensive and offline:

- **No network calls, no LLM calls, no API keys.** There is no credential
  to steal from the tool itself.
- **Ledger key handling.** The HMAC key for the decision ledger comes only
  from the `SOC_TRIAGE_LEDGER_KEY` environment variable. Never commit a key,
  never put one in a file the tool reads, and never share a ledger key with
  the ledger file itself — anyone with the key can forge entries.
  Rotate the key if it is ever exposed; old ledgers will then fail
  verification against the new key, which is the fail-closed behaviour.
- **No containment actions.** The tool cannot isolate hosts, block IPs, or
  disable accounts, by design. A human approves every containment action.
- **Input is untrusted.** Alert files are validated strictly: unknown fields,
  unknown alert types, and malformed timestamps are rejected. If you find
  an input that bypasses validation or crashes the parser, that is a
  security-relevant bug — please report it.
- **Example data is fictional.** The example alerts use documentation IPs
  (`203.0.113.x`) and fictional users; do not replace them with real data.

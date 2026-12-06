"""Alert ingestion and schema validation.

An alert is a JSON object with exactly these fields:

Required:
    id             str   unique alert identifier, e.g. "ALT-0001"
    timestamp      str   ISO-8601, e.g. "2026-12-05T14:03:00Z"
    source         str   sensor / product that raised it, e.g. "edr"
    indicator      str   the observed indicator value, e.g. an IP or hash
    indicator_type str   one of ip, domain, url, hash, user, host, file
    alert_type     str   one of the known types in KNOWN_ALERT_TYPES

Optional:
    description    str   free-text summary from the source
    asset          str   affected host / asset name
    user           str   affected username, if any
    raw_severity   str   low | medium | high | critical (source's opinion)
    tags           list[str]  extra labels, e.g. ["external", "finance"]

Any unknown field is rejected (fail closed): a silently ignored field
could hide a severity signal, so strict validation is a feature, not
a limitation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

REQUIRED_FIELDS = ("id", "timestamp", "source", "indicator", "indicator_type", "alert_type")
OPTIONAL_FIELDS = ("description", "asset", "user", "raw_severity", "tags")
ALLOWED_FIELDS = frozenset(REQUIRED_FIELDS + OPTIONAL_FIELDS)

INDICATOR_TYPES = ("ip", "domain", "url", "hash", "user", "host", "file")
RAW_SEVERITIES = ("low", "medium", "high", "critical")

# Alert types the scorer and the MITRE mapper understand. Unknown
# types are rejected at ingest so nothing is triaged blind.
KNOWN_ALERT_TYPES = (
    "malware-detected",
    "ransomware-behavior",
    "phishing",
    "credential-stuffing",
    "brute-force",
    "anomalous-login",
    "impossible-travel",
    "privilege-escalation",
    "lateral-movement",
    "suspicious-powershell",
    "port-scan",
    "dns-tunneling",
    "beaconing",
    "data-exfiltration",
)


class AlertValidationError(ValueError):
    """Raised when one alert fails schema validation."""


@dataclass(frozen=True)
class Alert:
    id: str
    timestamp: datetime
    source: str
    indicator: str
    indicator_type: str
    alert_type: str
    description: str = ""
    asset: str = ""
    user: str = ""
    raw_severity: str = ""
    tags: tuple = ()

    def to_dict(self) -> dict:
        data = {
            "id": self.id,
            "timestamp": self.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source": self.source,
            "indicator": self.indicator,
            "indicator_type": self.indicator_type,
            "alert_type": self.alert_type,
        }
        if self.description:
            data["description"] = self.description
        if self.asset:
            data["asset"] = self.asset
        if self.user:
            data["user"] = self.user
        if self.raw_severity:
            data["raw_severity"] = self.raw_severity
        if self.tags:
            data["tags"] = list(self.tags)
        return data


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO-8601 timestamp; naive values are treated as UTC."""
    if not isinstance(value, str) or not value.strip():
        raise AlertValidationError("timestamp must be a non-empty ISO-8601 string")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise AlertValidationError(f"timestamp is not valid ISO-8601: {value!r}") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def validate_alert(raw: dict) -> Alert:
    """Validate one raw dict and return an Alert. Raises AlertValidationError."""
    if not isinstance(raw, dict):
        raise AlertValidationError(f"alert must be a JSON object, got {type(raw).__name__}")
    unknown = sorted(set(raw) - ALLOWED_FIELDS)
    if unknown:
        raise AlertValidationError(f"unknown field(s): {', '.join(unknown)}")
    missing = [f for f in REQUIRED_FIELDS if f not in raw or raw[f] in (None, "")]
    if missing:
        raise AlertValidationError(f"missing required field(s): {', '.join(missing)}")
    for f in ("id", "source", "indicator", "alert_type", "indicator_type"):
        if not isinstance(raw[f], str):
            raise AlertValidationError(f"{f} must be a string")
    if raw["indicator_type"] not in INDICATOR_TYPES:
        raise AlertValidationError(
            f"indicator_type must be one of {', '.join(INDICATOR_TYPES)}, got {raw['indicator_type']!r}"
        )
    if raw["alert_type"] not in KNOWN_ALERT_TYPES:
        raise AlertValidationError(
            f"alert_type must be one of {', '.join(KNOWN_ALERT_TYPES)}, got {raw['alert_type']!r}"
        )
    for f in ("description", "asset", "user"):
        if f in raw and raw[f] is not None and not isinstance(raw[f], str):
            raise AlertValidationError(f"{f} must be a string")
    raw_severity = raw.get("raw_severity") or ""
    if raw_severity and raw_severity not in RAW_SEVERITIES:
        raise AlertValidationError(
            f"raw_severity must be one of {', '.join(RAW_SEVERITIES)}, got {raw_severity!r}"
        )
    tags = raw.get("tags") or ()
    if not isinstance(tags, (list, tuple)) or any(not isinstance(t, str) for t in tags):
        raise AlertValidationError("tags must be a list of strings")
    return Alert(
        id=raw["id"],
        timestamp=parse_timestamp(raw["timestamp"]),
        source=raw["source"],
        indicator=raw["indicator"],
        indicator_type=raw["indicator_type"],
        alert_type=raw["alert_type"],
        description=raw.get("description") or "",
        asset=raw.get("asset") or "",
        user=raw.get("user") or "",
        raw_severity=raw_severity,
        tags=tuple(tags),
    )


@dataclass
class IngestResult:
    alerts: list = field(default_factory=list)
    errors: list = field(default_factory=list)  # (line_no, message)

    @property
    def rejected(self) -> int:
        return len(self.errors)


def load_alerts(path: str | Path) -> IngestResult:
    """Load alerts from a .json (single alert or list) or .jsonl file.

    Invalid lines are collected in ``errors`` and skipped; valid
    alerts are still returned. Duplicate ids are rejected as errors.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"alert file not found: {path}")
    text = path.read_text(encoding="utf-8")
    result = IngestResult()
    seen_ids: set = set()

    def _add(raw, line_no):
        try:
            alert = validate_alert(raw)
        except AlertValidationError as exc:
            result.errors.append((line_no, str(exc)))
            return
        if alert.id in seen_ids:
            result.errors.append((line_no, f"duplicate alert id: {alert.id!r}"))
            return
        seen_ids.add(alert.id)
        result.alerts.append(alert)

    if path.suffix.lower() == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AlertValidationError(f"invalid JSON: {exc}") from None
        items = data if isinstance(data, list) else [data]
        for i, raw in enumerate(items, start=1):
            _add(raw, i)
    elif path.suffix.lower() == ".jsonl":
        for line_no, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                result.errors.append((line_no, f"invalid JSON: {exc}"))
                continue
            _add(raw, line_no)
    else:
        raise AlertValidationError(f"unsupported file type {path.suffix!r}; use .json or .jsonl")
    return result

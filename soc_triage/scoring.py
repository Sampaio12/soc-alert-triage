"""Transparent, rule-based severity scoring.

No black box, no model, no network: every point is explained by a
named rule with its weight, so a junior analyst can audit the score
by reading the breakdown. Weights live in WEIGHTS below — change
them deliberately, never silently.

Score range is 0-100 (clamped). Levels:
    >= 80  critical
    >= 60  high
    >= 40  medium
    else   low
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .fastcore import indicator_match
from .ingest import Alert

# --- Weights (the whole scoring policy, in one visible place) --------
# Base score per alert type: what the behaviour itself is worth.
BASE_SCORES = {
    "ransomware-behavior": 70,
    "data-exfiltration": 65,
    "malware-detected": 55,
    "privilege-escalation": 55,
    "lateral-movement": 55,
    "credential-stuffing": 50,
    "phishing": 45,
    "dns-tunneling": 45,
    "beaconing": 40,
    "brute-force": 40,
    "suspicious-powershell": 40,
    "anomalous-login": 35,
    "impossible-travel": 35,
    "port-scan": 20,
}

# Source's own severity opinion, as a modifier (not the decision).
RAW_SEVERITY_POINTS = {"low": -10, "medium": 0, "high": 10, "critical": 20}

# Context modifiers.
FUSED_COUNT_POINTS = 10      # alert was fused from >= 3 duplicates
FUSED_COUNT_MIN = 3
PRIVILEGED_USER_POINTS = 10  # user tag/field suggests admin / root / service account
PRIVILEGED_MARKERS = ("admin", "root", "svc-", "service", "domain admin")
EXTERNAL_INDICATOR_POINTS = 5  # external ip/domain/url indicator
INTERNAL_ONLY_POINTS = -5      # internal host/user indicator only

LEVELS = ((80, "critical"), (60, "high"), (40, "medium"), (0, "low"))

RECOMMENDED_ACTIONS = {
    "critical": "Isolate the affected asset and escalate to the on-call responder NOW. "
                "Do NOT contain anything yourself until a human approves it.",
    "high": "Investigate within 1 hour: confirm the indicator, check the asset, "
            "and prepare a containment plan for human approval.",
    "medium": "Investigate within one business day: verify the indicator and "
              "look for related alerts before deciding.",
    "low": "Monitor: log it, watch for repeats, and close it if nothing else shows up.",
}


@dataclass
class ScoreBreakdown:
    rule: str
    points: int
    reason: str


@dataclass
class ScoredAlert:
    alert: Alert
    score: int
    level: str
    breakdown: list = field(default_factory=list)
    fused_count: int = 1
    recommended_action: str = ""
    explanation: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.alert.id,
            "alert_type": self.alert.alert_type,
            "indicator": self.alert.indicator,
            "indicator_type": self.alert.indicator_type,
            "source": self.alert.source,
            "timestamp": self.alert.to_dict()["timestamp"],
            "score": self.score,
            "level": self.level,
            "fused_count": self.fused_count,
            "recommended_action": self.recommended_action,
            "explanation": self.explanation,
            "breakdown": [
                {"rule": b.rule, "points": b.points, "reason": b.reason} for b in self.breakdown
            ],
        }


def level_for_score(score: int) -> str:
    for threshold, level in LEVELS:
        if score >= threshold:
            return level
    return "low"


def _contains(haystack: str, needle: str) -> bool:
    """Substring test via the fast core's byte-pattern scan.

    All needles used here are ASCII, and a byte-substring search for
    an ASCII pattern in UTF-8 bytes is exactly equivalent to ``in``
    on the str — same result on the asm and the Python fallback.
    """
    return indicator_match(haystack.encode("utf-8"),
                           needle.encode("utf-8")) >= 0


def score_alert(alert: Alert, fused_count: int = 1) -> ScoredAlert:
    """Score one alert, returning the full transparent breakdown."""
    breakdown: list[ScoreBreakdown] = []
    base = BASE_SCORES[alert.alert_type]
    breakdown.append(ScoreBreakdown(
        "base:" + alert.alert_type, base,
        f"Alert type {alert.alert_type!r} starts at {base} points.",
    ))
    score = base

    if alert.raw_severity:
        pts = RAW_SEVERITY_POINTS[alert.raw_severity]
        breakdown.append(ScoreBreakdown(
            "raw_severity:" + alert.raw_severity, pts,
            f"The source rated this {alert.raw_severity} ({pts:+d} points).",
        ))
        score += pts

    if fused_count >= FUSED_COUNT_MIN:
        breakdown.append(ScoreBreakdown(
            "fused_repeats", FUSED_COUNT_POINTS,
            f"The same indicator fired {fused_count} times — a pattern, not a fluke "
            f"(+{FUSED_COUNT_POINTS} points).",
        ))
        score += FUSED_COUNT_POINTS

    user_text = (alert.user + " " + " ".join(alert.tags)).lower()
    if any(_contains(user_text, m) for m in PRIVILEGED_MARKERS):
        breakdown.append(ScoreBreakdown(
            "privileged_user", PRIVILEGED_USER_POINTS,
            f"A privileged account ({alert.user or 'tagged'}) is involved "
            f"(+{PRIVILEGED_USER_POINTS} points).",
        ))
        score += PRIVILEGED_USER_POINTS

    if alert.indicator_type in ("ip", "domain", "url"):
        breakdown.append(ScoreBreakdown(
            "external_indicator", EXTERNAL_INDICATOR_POINTS,
            f"Indicator is external ({alert.indicator_type}) "
            f"(+{EXTERNAL_INDICATOR_POINTS} points).",
        ))
        score += EXTERNAL_INDICATOR_POINTS
    elif alert.indicator_type in ("host", "user"):
        breakdown.append(ScoreBreakdown(
            "internal_only", INTERNAL_ONLY_POINTS,
            f"Indicator is internal only ({alert.indicator_type}) "
            f"({INTERNAL_ONLY_POINTS:+d} points).",
        ))
        score += INTERNAL_ONLY_POINTS

    score = max(0, min(100, score))
    level = level_for_score(score)
    action = RECOMMENDED_ACTIONS[level]
    parts = [b.reason for b in breakdown]
    explanation = (
        f"This alert scored {score}/100 ({level}). " + " ".join(parts) +
        f" Recommended next step: {action} "
        "A human must approve any containment action — this tool only recommends."
    )
    return ScoredAlert(
        alert=alert, score=score, level=level, breakdown=breakdown,
        fused_count=fused_count, recommended_action=action, explanation=explanation,
    )


def triage_queue(scored: list[ScoredAlert]) -> list[ScoredAlert]:
    """Order the queue: highest score first, then earliest timestamp."""
    return sorted(scored, key=lambda s: (-s.score, s.alert.timestamp))

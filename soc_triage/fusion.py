"""Alert deduplication / fusion.

Alerts from the same source about the same indicator within a time
window are almost always one incident seen many times. Fusion groups
them so the triage queue shows one fused alert with a repeat count
instead of N identical rows — and the scorer rewards repeats, so a
fused alert scores higher than a one-off.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta

from .fastcore import fnv1a_64
from .ingest import Alert

DEFAULT_WINDOW_MINUTES = 60


def fusion_key(alert: Alert) -> int:
    """Stable 64-bit dedup/bucket key for an alert.

    FNV-1a over the canonical ``source\\0indicator\\0indicator_type``
    bytes (via the optional Assembly fast core, with a pure-Python
    fallback — identical result either way). The key is used for
    bucketing below; the full tuple is kept alongside it so a hash
    collision can never merge two different indicators.
    """
    canonical = f"{alert.source}\0{alert.indicator}\0{alert.indicator_type}"
    return fnv1a_64(canonical.encode("utf-8"))


@dataclass
class FusedAlert:
    representative: Alert  # earliest alert in the group
    alerts: list = field(default_factory=list)
    count: int = 1

    @property
    def first_seen(self):
        return min(a.timestamp for a in self.alerts)

    @property
    def last_seen(self):
        return max(a.timestamp for a in self.alerts)

    @property
    def ids(self) -> list[str]:
        return [a.id for a in self.alerts]

    @property
    def dedup_key(self) -> int:
        """FNV-1a bucket key of this group's (source, indicator, type)."""
        return fusion_key(self.representative)


def fuse_alerts(alerts: list[Alert], window_minutes: int = DEFAULT_WINDOW_MINUTES) -> list[FusedAlert]:
    """Group alerts by (source, indicator, indicator_type) within a time window.

    Groups are formed in timestamp order; an alert joins the latest
    open group for its key if it falls within ``window_minutes`` of
    that group's last alert, otherwise it starts a new group.
    """
    if window_minutes <= 0:
        raise ValueError("window_minutes must be positive")
    window = timedelta(minutes=window_minutes)
    groups: dict[tuple, list[FusedAlert]] = {}
    for alert in sorted(alerts, key=lambda a: a.timestamp):
        # Bucket by the FNV-1a dedup key, with the full tuple kept in
        # the key so a hash collision can never merge distinct alerts.
        key = (fusion_key(alert), alert.source, alert.indicator, alert.indicator_type)
        bucket = groups.setdefault(key, [])
        placed = False
        if bucket and alert.timestamp - bucket[-1].last_seen <= window:
            bucket[-1].alerts.append(alert)
            bucket[-1].count += 1
            placed = True
        if not placed:
            bucket.append(FusedAlert(representative=alert, alerts=[alert], count=1))
    fused = [g for bucket in groups.values() for g in bucket]
    return sorted(fused, key=lambda g: g.first_seen)

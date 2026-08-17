"""Global digest ledger for 6-hour cluster alert summaries.

Tracks alerts actually posted to customer and internal Slack channels
(SLACK_WEBHOOK_URL and SLACK_INTERNAL_WEBHOOK_URL) across all monitored
clusters. One shared state file is used so a single digest message can
aggregate every cluster.
"""

from __future__ import annotations

import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import Finding, Severity

logger = logging.getLogger("watchdog.digest_state")


@dataclass
class DigestWorkloadRow:
    """Aggregated row for one workload within a cluster + category."""

    workload: str
    times: int
    last_seen: str
    severity: str


@dataclass
class DigestCategorySection:
    """All workloads for one alert category within a cluster."""

    category: str
    severity: str
    label: str
    workloads: list[DigestWorkloadRow] = field(default_factory=list)
    total_times: int = 0


@dataclass
class DigestClusterSection:
    """All alert categories for one cluster."""

    cluster_id: str
    cluster_name: str
    total_notifications: int
    categories: list[DigestCategorySection] = field(default_factory=list)


@dataclass
class DigestAggregation:
    """Full digest payload ready for Slack formatting."""

    clusters: list[DigestClusterSection]
    total_notifications: int
    cluster_count: int
    window_start: str
    window_end: str


CATEGORY_LABELS: dict[str, str] = {
    "oomkill": "OOMKill",
    "crashloop": "CrashLoop",
    "mismatch": "Recommendation Mismatch",
    "unschedulable": "Unschedulable Pods",
    "agent": "Agent Down",
    "data_gap": "Data Gap",
    "memory_leak": "Memory Leaks",
    "absurd_recommendation": "Absurd Recommendations",
    "agent_restart": "Agent Restarts",
    "webhook_failure": "Webhook Failure",
    "cascading_scaling": "Cascading Scaling",
    "unhealthy_deployment": "Unhealthy Deployments",
    "config": "Config",
    "other": "Other",
}


class DigestStateManager:
    """Persisted ledger of cluster alert posts for digest summaries."""

    def __init__(self, state_file: str) -> None:
        self.state_file = Path(state_file)
        self._state: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.state_file.exists():
            return {"events": [], "last_digest_posted_at": "", "digest_anchor_at": ""}
        try:
            data = json.loads(self.state_file.read_text())
            data.setdefault("events", [])
            data.setdefault("last_digest_posted_at", "")
            data.setdefault("digest_anchor_at", "")
            return data
        except (json.JSONDecodeError, OSError) as e:
            logger.warning("Digest state file corrupted (%s), resetting: %s", self.state_file, e)
            return {"events": [], "last_digest_posted_at": "", "digest_anchor_at": ""}

    def save(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._state, indent=2))
        tmp.replace(self.state_file)

    @property
    def event_count(self) -> int:
        return len(self._state.get("events", []))

    def record_alert_post(
        self,
        findings: list[Finding],
        cluster_id: str,
        cluster_name: str,
        channel: str = "customer",
        posted_at: datetime | None = None,
    ) -> None:
        """Append one ledger entry per finding posted to a cluster alert channel."""
        if not findings:
            return
        ts = (posted_at or datetime.now(timezone.utc)).isoformat()
        events = self._state.setdefault("events", [])
        for finding in findings:
            if finding.severity == Severity.INFO:
                continue
            events.append({
                "posted_at": ts,
                "cluster_id": cluster_id,
                "cluster_name": cluster_name or cluster_id[:8],
                "category": finding.category.value,
                "channel": channel,
                "workload": finding.workload,
                "severity": finding.severity.value,
                "what": finding.what,
            })
        self.save()

    def record_customer_post(
        self,
        findings: list[Finding],
        cluster_id: str,
        cluster_name: str,
        posted_at: datetime | None = None,
    ) -> None:
        """Backward-compatible alias for customer-channel digest recording."""
        self.record_alert_post(
            findings,
            cluster_id=cluster_id,
            cluster_name=cluster_name,
            channel="customer",
            posted_at=posted_at,
        )

    def should_post_digest(self, cadence_minutes: int) -> bool:
        """True when at least `cadence_minutes` have elapsed since the last digest."""
        now = datetime.now(timezone.utc)
        last = self._state.get("last_digest_posted_at") or ""
        if not last:
            anchor = self._state.get("digest_anchor_at") or ""
            if not anchor:
                self._state["digest_anchor_at"] = now.isoformat()
                self.save()
                return False
            reference = anchor
        else:
            reference = last
        try:
            ref_time = datetime.fromisoformat(reference)
            elapsed_min = (now - ref_time).total_seconds() / 60
            return elapsed_min >= cadence_minutes
        except (ValueError, TypeError):
            return True

    def aggregate_for_digest(self) -> DigestAggregation:
        """Group events by cluster, then category, then workload."""
        now = datetime.now(timezone.utc)
        window_end = now.isoformat()
        window_start = (
            self._state.get("last_digest_posted_at")
            or self._state.get("digest_anchor_at")
            or window_end
        )

        # cluster_id -> category -> workload -> {times, last_seen, severity, channel}
        nested: dict[str, dict[str, dict[str, dict[str, Any]]]] = defaultdict(
            lambda: defaultdict(lambda: defaultdict(dict))
        )
        cluster_names: dict[str, str] = {}
        cluster_totals: dict[str, int] = defaultdict(int)
        category_channels: dict[str, dict[str, str]] = defaultdict(dict)

        for ev in self._state.get("events", []):
            cid = ev.get("cluster_id", "unknown")
            cluster_names[cid] = ev.get("cluster_name", cid[:8])
            cat = ev.get("category", "other")
            wl = ev.get("workload", "unknown")
            posted_at = ev.get("posted_at", "")
            severity = ev.get("severity", "warning")
            channel = ev.get("channel", "customer")
            category_channels[cid][cat] = channel

            bucket = nested[cid][cat].setdefault(
                wl,
                {"times": 0, "last_seen": posted_at, "severity": severity},
            )
            bucket["times"] += 1
            cluster_totals[cid] += 1
            if posted_at >= bucket.get("last_seen", ""):
                bucket["last_seen"] = posted_at
            if severity == Severity.CRITICAL.value:
                bucket["severity"] = severity

        cluster_sections: list[DigestClusterSection] = []
        for cid in sorted(cluster_totals, key=lambda c: cluster_totals[c], reverse=True):
            cat_sections: list[DigestCategorySection] = []
            for cat, workloads in nested[cid].items():
                rows: list[DigestWorkloadRow] = []
                cat_total = 0
                dominant_sev = Severity.WARNING.value
                for wl, data in sorted(
                    workloads.items(),
                    key=lambda kv: kv[1]["times"],
                    reverse=True,
                ):
                    cat_total += data["times"]
                    if data["severity"] == Severity.CRITICAL.value:
                        dominant_sev = Severity.CRITICAL.value
                    rows.append(DigestWorkloadRow(
                        workload=wl,
                        times=data["times"],
                        last_seen=_format_ts_short(data["last_seen"]),
                        severity=data["severity"],
                    ))
                base_label = CATEGORY_LABELS.get(cat, cat.replace("_", " ").title())
                channel = category_channels[cid].get(cat, "customer")
                if channel == "internal":
                    base_label = f"{base_label} (CAST AI Monitor)"
                cat_sections.append(DigestCategorySection(
                    category=cat,
                    severity=dominant_sev,
                    label=base_label,
                    workloads=rows,
                    total_times=cat_total,
                ))
            cat_sections.sort(key=lambda s: s.total_times, reverse=True)
            cluster_sections.append(DigestClusterSection(
                cluster_id=cid,
                cluster_name=cluster_names.get(cid, cid[:8]),
                total_notifications=cluster_totals[cid],
                categories=cat_sections,
            ))

        total = sum(cluster_totals.values())
        return DigestAggregation(
            clusters=cluster_sections,
            total_notifications=total,
            cluster_count=len(cluster_sections),
            window_start=_format_ts_short(window_start),
            window_end=_format_ts_short(window_end),
        )

    def clear_events(self) -> None:
        """Drop all pending events after a successful digest post."""
        self._state["events"] = []

    def record_digest_posted(self) -> None:
        """Mark digest as posted and reset the cadence anchor."""
        now = datetime.now(timezone.utc).isoformat()
        self._state["last_digest_posted_at"] = now
        self._state["digest_anchor_at"] = now
        self.clear_events()
        self.save()


def _format_ts_short(iso_ts: str) -> str:
    if not iso_ts:
        return ""
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        return dt.strftime("%H:%M UTC")
    except (ValueError, AttributeError):
        return iso_ts

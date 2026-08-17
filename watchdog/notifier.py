"""Notifier module — posts findings to Slack.

Formats evaluation results into Slack Block Kit messages and posts via
incoming webhook. Implements deduplication (same category + workload
within 30 minutes) to prevent alert fatigue.

Handles: webhook failures (log + retry next cycle), daily summary
posting at 08:00 UTC, and message truncation for Slack's limits.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx

from .config import (
    AlertChannel,
    AlertRoute,
    DISABLED_CATEGORIES,
    WatchdogConfig,
)
from .digest_state import (
    DigestAggregation,
    DigestCategorySection,
    DigestClusterSection,
    DigestStateManager,
    DigestWorkloadRow,
)
from .models import (
    DedupKey,
    EvaluationResult,
    Finding,
    FindingCategory,
    Severity,
    Verdict,
)
from .state import StateManager

logger = logging.getLogger("watchdog.notifier")

CONSOLE_BASE = "https://console.cast.ai/external-clusters"

# Slack message size limit (3000 chars for text blocks)
SLACK_TEXT_LIMIT = 2900
SLACK_BLOCK_LIMIT = 50
SLACK_HEADER_TEXT_LIMIT = 150
# Digest multi-message packing — stay under Slack's 50-block limit per webhook POST
DIGEST_BLOCKS_BUDGET = 46
DIGEST_FIRST_PART_OVERHEAD = 3   # header, summary, divider
DIGEST_CONT_PART_OVERHEAD = 2    # part header, divider
DIGEST_FOOTER_BLOCKS = 1
DIGEST_POST_INTERVAL_SEC = 1.1   # ~1 msg/sec Slack webhook rate limit
DIGEST_POST_MAX_RETRIES = 3

# Verdict → emoji mapping
VERDICT_EMOJI = {
    Verdict.CRITICAL: "\U0001f6a8",   # rotating light
    Verdict.WARNING: "⚠️",  # warning sign
    Verdict.HEALTHY: "✅",        # green check
}

SEVERITY_EMOJI = {
    Severity.CRITICAL: "\U0001f534",  # red circle
    Severity.WARNING: "\U0001f7e0",   # orange circle
    Severity.INFO: "\U0001f535",      # blue circle
}

# Human-readable one-liner for each finding category shown in Slack alerts
# Static fallback — used only if _category_description() isn't called.
CATEGORY_DESCRIPTION: dict[str, str] = {}


class Notifier:
    """Posts evaluation results to Slack with per-category dedup + cadence routing.

    Each finding category is routed to a (channel, cadence_minutes) "group"
    via config.alert_routing.build_routes() — e.g. OOMKill/absurd-recommendation
    findings go to the internal channel, buffered and flushed once per hour;
    agent-restart/cascading-scaling findings go to the internal channel every
    15 min; unschedulable-pod findings stay on the customer channel every
    15 min (unchanged); memory-leak findings stay on the customer channel but
    now flush hourly. Categories not explicitly routed fall back to the
    customer channel at the legacy WATCHDOG_NOTIFY_BATCH_CYCLES cadence.

    process() is called every eval cycle:
        1. Handles the daily summary (bypasses routing entirely).
        2. Drops disabled categories (DISABLED_CATEGORIES) and INFO findings.
        3. Buffers each remaining finding into its route group, applying
           within-buffer dedup and cross-window dedup (state.should_notify).
        4. For every route group with a non-empty buffer that is "due"
           (state.should_flush_group), flushes that group to its channel as
           a single Slack message, then records dedup keys + the group's
           flush timestamp — but ONLY on successful delivery. If posting
           fails, the buffer is preserved (untouched) and retried next cycle.

    Daily summary and app-execution-failure alerts (notify_app_error) always
    bypass all routing/buffering — they post immediately on their own channel.
    """

    def __init__(
        self,
        config: WatchdogConfig,
        state: StateManager,
        digest_state: DigestStateManager | None = None,
    ) -> None:
        self.config = config
        self.state = state
        self.digest_state = digest_state
        self.webhook_url = config.slack.webhook_url
        self.internal_webhook_url = config.slack.internal_webhook_url
        self.dedup_minutes = config.slack.dedup_window_minutes

        # Legacy/default cadence for categories not explicitly routed —
        # preserves pre-existing behavior (WATCHDOG_NOTIFY_BATCH_CYCLES).
        self.default_cadence_minutes = max(
            1, (config.notify_batch_cycles * config.run_interval_seconds) // 60
        )
        self._default_route = AlertRoute(self.default_cadence_minutes, AlertChannel.CUSTOMER)
        self._routes: dict[FindingCategory, AlertRoute] = config.alert_routing.build_routes()

        # ── Per-route-group buffers ──
        # Keyed by group_key (e.g. "internal:60") so that all categories
        # sharing a (channel, cadence) combo post as one merged Slack message.
        self._buffers: dict[str, list[Finding]] = {}
        self._dedup_keys: dict[str, list[DedupKey]] = {}
        self._keys_seen: dict[str, set[str]] = {}
        self._group_route: dict[str, AlertRoute] = {}
        self._group_verdict: dict[str, Verdict] = {}
        self._group_summary: dict[str, str] = {}
        self._group_eval_at: dict[str, str] = {}

        # Build config-aware descriptions so alerts explain the exact trigger condition
        self._build_category_descriptions()

    def _build_category_descriptions(self) -> None:
        """Build alert descriptions that include the exact trigger condition."""
        t = self.config.thresholds
        self._cat_descs: dict[str, str] = {
            FindingCategory.OOMKILL.value: (
                f"Triggered when a pod is OOMKilled ≥{t.oomkill_critical_per_hour} times "
                f"within the last hour"
            ),
            FindingCategory.CRASHLOOP.value: (
                "Triggered when a pod is stuck in CrashLoopBackOff"
            ),
            # NOTE: MISMATCH and DATA_GAP are DISABLED (config.DISABLED_CATEGORIES)
            # and intentionally have no description entries here.
            FindingCategory.UNSCHEDULABLE.value: (
                f"Triggered when a pod is stuck in Pending for >{t.pending_pod_minutes} min"
            ),
            FindingCategory.AGENT.value: (
                "Triggered when CAST AI agent pod is not Running or heartbeat is stale (>10 min)"
            ),
            FindingCategory.MEMORY_LEAK.value: (
                "Triggered when memory usage is monotonically increasing across "
                "3+ consecutive snapshots (>5% growth)"
            ),
            FindingCategory.ABSURD_RECOMMENDATION.value: (
                f"Triggered when WOOP recommendation exceeds {t.absurd_memory_gib} GiB memory "
                f"or {t.absurd_cpu_cores} CPU cores"
            ),
            FindingCategory.AGENT_RESTART.value: (
                f"Triggered when CAST AI agent pod restarts "
                f">{t.agent_restart_critical_per_hour} times/hour"
            ),
            FindingCategory.WEBHOOK_FAILURE.value: (
                "Triggered when workload autoscaler admission webhook is not responding"
            ),
            FindingCategory.CASCADING_SCALING.value: (
                "Triggered when node or pod count spikes >50% in 30 min "
                "without a matching deployment change"
            ),
            FindingCategory.UNHEALTHY_DEPLOYMENT.value: (
                "Triggered when a deployment has pods in CrashLoopBackOff or failing readiness"
            ),
        }
        # Update the module-level dict for backward compatibility
        CATEGORY_DESCRIPTION.update(self._cat_descs)

    def _cat_desc(self, category: str) -> str:
        """Get category description with trigger condition."""
        return self._cat_descs.get(category, "")

    # ── Alert routing helpers ──────────────────────────────────────────

    def _route_for(self, category: FindingCategory) -> AlertRoute:
        """Return the (cadence, channel) route for a finding category."""
        return self._routes.get(category, self._default_route)

    @staticmethod
    def _group_key(route: AlertRoute) -> str:
        """Stable key identifying a (channel, cadence) notification group."""
        return f"{route.channel.value}:{route.cadence_minutes}"

    def _webhook_for(self, channel: AlertChannel) -> str:
        """Resolve the destination webhook URL for a channel.

        Falls back to the customer webhook (with a warning) if the internal
        webhook isn't configured, so internal alerts are never silently lost.
        """
        if channel == AlertChannel.INTERNAL:
            if self.internal_webhook_url:
                return self.internal_webhook_url
            logger.warning(
                "SLACK_INTERNAL_WEBHOOK_URL not configured — routing internal "
                "alert to the customer webhook instead"
            )
        return self.webhook_url

    def _ensure_group(self, group_key: str, route: AlertRoute) -> None:
        self._buffers.setdefault(group_key, [])
        self._dedup_keys.setdefault(group_key, [])
        self._keys_seen.setdefault(group_key, set())
        self._group_route.setdefault(group_key, route)
        self._group_verdict.setdefault(group_key, Verdict.HEALTHY)
        self._group_summary.setdefault(group_key, "")
        self._group_eval_at.setdefault(group_key, "")

    async def process(self, result: EvaluationResult, dry_run: bool = False) -> None:
        """Buffer this cycle's findings into their routed groups, then flush
        any group that is due for a notification.

        - Disabled categories (DISABLED_CATEGORIES) and INFO-severity
          findings are dropped entirely — never buffered, never notified.
        - Daily summary posting bypasses all routing (unchanged behavior,
          customer channel).
        - Each route group flushes independently once its own cadence has
          elapsed (state.should_flush_group), regardless of the other
          groups' timers — this is the per-alert-type notification cadence.
        """
        if not self.webhook_url and not self.internal_webhook_url and not dry_run:
            logger.warning("No Slack webhook URL configured, skipping notification")
            return

        # Daily summary fires immediately regardless of routing/cadence
        now = datetime.now(timezone.utc)
        if (now.hour == self.config.slack.daily_summary_hour_utc
                and now.minute < 6
                and self.state.should_post_daily_summary()):
            await self._post_daily_summary(result, dry_run)
            self.state.record_daily_summary()

        if result.has_actionable_findings():
            self._buffer_result(result)
        else:
            logger.info("Verdict: %s — nothing new to buffer", result.verdict.value)

        await self._flush_due_groups(dry_run=dry_run)

    def _buffer_result(self, result: EvaluationResult) -> None:
        """Sort one eval cycle's findings into their route-group buffers."""
        added_by_group: dict[str, int] = {}
        for finding in result.findings:
            if finding.severity == Severity.INFO:
                continue  # don't post info-level findings
            if finding.category in DISABLED_CATEGORIES:
                continue  # never evaluated/notified — safety net

            route = self._route_for(finding.category)
            group_key = self._group_key(route)
            self._ensure_group(group_key, route)

            key = DedupKey.from_finding(finding)
            key_str = f"{key.category}:{key.workload}"

            # Within-buffer dedup: don't add the same finding twice before flush
            if key_str in self._keys_seen[group_key]:
                logger.debug("Buffer dedup (within-window) [%s]: %s", group_key, key_str)
                continue

            # Cross-window dedup via state (shared dedup window across all groups)
            if not self.state.should_notify(key, self.dedup_minutes):
                logger.info("Deduplicated (cross-window): %s on %s", finding.category, finding.workload)
                continue

            self._buffers[group_key].append(finding)
            self._dedup_keys[group_key].append(key)
            self._keys_seen[group_key].add(key_str)
            added_by_group[group_key] = added_by_group.get(group_key, 0) + 1

        # Track worst verdict + latest summary per group (only groups touched
        # this cycle — an untouched group's verdict shouldn't regress to HEALTHY
        # just because this cycle had no findings for it).
        _VERDICT_RANK = {Verdict.HEALTHY: 0, Verdict.WARNING: 1, Verdict.CRITICAL: 2}
        for group_key in added_by_group:
            if _VERDICT_RANK.get(result.verdict, 0) >= _VERDICT_RANK.get(self._group_verdict[group_key], 0):
                self._group_verdict[group_key] = result.verdict
                self._group_summary[group_key] = result.summary
            self._group_eval_at[group_key] = result.evaluated_at

        if added_by_group:
            logger.info("Buffered findings by group: %s", added_by_group)

    async def _flush_due_groups(self, dry_run: bool = False) -> None:
        """Flush every route group whose cadence has elapsed and has pending findings."""
        for group_key, route in list(self._group_route.items()):
            if not self._buffers.get(group_key):
                continue  # nothing pending — never advances the flush timer
            if not self.state.should_flush_group(group_key, route.cadence_minutes):
                logger.debug(
                    "Group %s not due yet (cadence=%dm) — %d finding(s) pending",
                    group_key, route.cadence_minutes, len(self._buffers[group_key]),
                )
                continue
            await self._flush_group(group_key, dry_run=dry_run)

    async def _flush_group(self, group_key: str, dry_run: bool = False) -> None:
        """Post one route group's buffered findings as a single Slack message."""
        findings = self._buffers.get(group_key, [])
        if not findings:
            return

        route = self._group_route[group_key]
        verdict = self._group_verdict.get(group_key, Verdict.HEALTHY)
        summary = self._group_summary.get(group_key, "")
        evaluated_at = self._group_eval_at.get(group_key, "")

        logger.info(
            "Flushing group %s (%d finding(s), verdict=%s)",
            group_key, len(findings), verdict.value,
        )

        message = self._format_message(
            verdict, summary, findings, evaluated_at,
            cadence_minutes=route.cadence_minutes,
        )
        webhook_url = self._webhook_for(route.channel)

        if dry_run:
            logger.info("[DRY RUN] Would flush group %s to Slack:\n%s", group_key, json.dumps(message, indent=2))
            for key in self._dedup_keys.get(group_key, []):
                self.state.record_notification(key)
            self.state.record_group_flush(group_key)
            self._record_digest_post(findings, route)
            self._reset_group(group_key)
            return

        posted = await self._post_to_slack(message, webhook_url=webhook_url)
        if posted:
            for key in self._dedup_keys.get(group_key, []):
                self.state.record_notification(key)
            self.state.record_group_flush(group_key)
            self._record_digest_post(findings, route)
            self._reset_group(group_key)
            logger.info("Flush: group %s posted successfully, buffer cleared", group_key)
        else:
            logger.warning(
                "Flush failed for group %s — %d finding(s) preserved for retry",
                group_key, len(findings),
            )
            # Do NOT clear buffer, record keys, or record the flush timestamp —
            # retry on the next due check.

    async def flush_all(self, dry_run: bool = False) -> None:
        """Force-flush every group with pending findings, ignoring cadence.

        Used for graceful shutdown (--once mode) so buffered findings aren't
        silently lost when the process exits before a group's cadence elapses.
        """
        for group_key in list(self._buffers.keys()):
            if self._buffers.get(group_key):
                await self._flush_group(group_key, dry_run=dry_run)

    def _reset_group(self, group_key: str) -> None:
        """Clear one route group's buffer state after a successful flush."""
        self._buffers[group_key] = []
        self._dedup_keys[group_key] = []
        self._keys_seen[group_key] = set()
        self._group_verdict[group_key] = Verdict.HEALTHY
        self._group_summary[group_key] = ""
        self._group_eval_at[group_key] = ""

    @property
    def buffer_size(self) -> int:
        """Total number of findings currently buffered across all groups."""
        return sum(len(v) for v in self._buffers.values())

    @property
    def has_pending(self) -> bool:
        """True if any route group has unflushed findings."""
        return any(self._buffers.values())

    def buffer_size_for(self, channel: AlertChannel, cadence_minutes: int) -> int:
        """Number of findings currently buffered for a specific (channel, cadence) group."""
        return len(self._buffers.get(f"{channel.value}:{cadence_minutes}", []))

    def _cluster_header(self) -> str:
        """Return a formatted cluster identifier: name + short ID."""
        name = self.config.cluster.cluster_name
        cid = self.config.cluster.cluster_id
        short_id = cid[:8] if cid else "unknown"
        if name and name != cid[:8]:
            return f"{name} (`{short_id}`)"
        return f"`{cid}`"

    def _console_link(self) -> str:
        """Return a CAST AI console link for the cluster."""
        cid = self.config.cluster.cluster_id
        org = self.config.castai.organization_id
        if cid and org:
            return f"{CONSOLE_BASE}/{cid}/dashboard?{urlencode({'org': org})}"
        return ""

    def _workload_console_link(self, woop_id: str | None = None) -> str:
        """Deep-link to a workload in the CAST AI console."""
        cid = self.config.cluster.cluster_id
        org = self.config.castai.organization_id
        if not (cid and org and woop_id):
            return self._console_link()
        return (
            f"{CONSOLE_BASE}/{cid}/workload-optimization/workloads/{woop_id}"
            f"?{urlencode({'org': org})}"
        )

    @staticmethod
    def _slack_link(url: str, label: str) -> str:
        """Format a Slack mrkdwn hyperlink (required for URLs with query params)."""
        if not url:
            return f"`{label}`"
        return f"<{url}|{label}>"

    _ANALYSIS_MARKER = "\n*Analysis:*\n"

    def _section_to_blocks(self, text: str) -> list[str]:
        """Split an oversized section into Slack-safe chunks without breaking links."""
        if len(text) <= SLACK_TEXT_LIMIT:
            return [text]

        if self._ANALYSIS_MARKER not in text:
            # No analysis subsection — truncate at last complete line
            return [self._truncate_at_line(text, SLACK_TEXT_LIMIT)]

        table_part, analysis_part = text.split(self._ANALYSIS_MARKER, 1)
        blocks: list[str] = []

        if table_part.strip():
            if len(table_part) > SLACK_TEXT_LIMIT:
                table_part = self._truncate_at_line(table_part, SLACK_TEXT_LIMIT)
            blocks.append(table_part)

        cause_lines = [ln for ln in analysis_part.split("\n") if ln.strip()]
        if not cause_lines:
            return blocks or [self._truncate_at_line(text, SLACK_TEXT_LIMIT)]

        header = "*Analysis:*"
        fitted: list[str] = []
        for i, line in enumerate(cause_lines):
            body = header + "\n" + "\n".join(fitted + [line])
            if len(body) > SLACK_TEXT_LIMIT:
                remaining = len(cause_lines) - i
                if remaining > 0:
                    fitted.append(
                        f"_+{remaining} more finding(s) — use Console link below_"
                    )
                break
            fitted.append(line)

        if fitted:
            blocks.append(header + "\n" + "\n".join(fitted))
        return blocks or [self._truncate_at_line(text, SLACK_TEXT_LIMIT)]

    @staticmethod
    def _truncate_at_line(text: str, limit: int) -> str:
        """Truncate at a line boundary, never mid-Slack-link."""
        suffix = "\n_…truncated_"
        if len(text) <= limit:
            return text
        cut = text[: limit - len(suffix)]
        last_nl = cut.rfind("\n")
        if last_nl > 0:
            cut = cut[:last_nl]
        # Drop a partial mrkdwn link if the cut left '<' unclosed
        if cut.count("<") > cut.count(">"):
            last_bullet = cut.rfind("\n• ")
            if last_bullet > 0:
                cut = cut[:last_bullet]
        return cut + suffix

    @staticmethod
    def _sanitize_slack_message(message: dict) -> dict:
        """Ensure blocks comply with Slack incoming-webhook limits."""
        blocks = message.get("blocks", [])
        safe: list[dict] = []
        for block in blocks[:SLACK_BLOCK_LIMIT]:
            btype = block.get("type")
            if btype == "header":
                text_obj = block.get("text", {})
                text = text_obj.get("text", "")
                if len(text) > SLACK_HEADER_TEXT_LIMIT:
                    block = {
                        **block,
                        "text": {**text_obj, "text": text[: SLACK_HEADER_TEXT_LIMIT - 1] + "…"},
                    }
            elif btype == "section":
                text_obj = block.get("text", {})
                if text_obj.get("type") == "mrkdwn":
                    text = text_obj.get("text", "")
                    if len(text) > SLACK_TEXT_LIMIT:
                        block = {
                            **block,
                            "text": {
                                **text_obj,
                                "text": Notifier._truncate_at_line(text, SLACK_TEXT_LIMIT),
                            },
                        }
            elif btype == "context":
                elements = []
                for el in block.get("elements", []):
                    if el.get("type") == "mrkdwn":
                        text = el.get("text", "")
                        if len(text) > SLACK_TEXT_LIMIT:
                            el = {**el, "text": text[: SLACK_TEXT_LIMIT - 1] + "…"}
                    elements.append(el)
                block = {**block, "elements": elements}
            safe.append(block)
        out = dict(message)
        out["blocks"] = safe
        return out

    def _analysis_line(self, finding: Finding, ev: dict | None = None) -> str:
        """Render one analysis bullet with a workload deep-link when WOOP id is known."""
        wl = finding.workload
        if isinstance(ev, list):
            ev = ev[0] if ev and isinstance(ev[0], dict) else {}
        elif not isinstance(ev, dict):
            ev = {}

        if wl in ("cluster-level", "org-level"):
            return f"• {self._slack_link(self._console_link(), 'cluster')}: {finding.what}"

        woop_id = ev.get("woop_id") or ""
        if woop_id:
            link = self._workload_console_link(woop_id)
            return f"• {self._slack_link(link, wl)}: {finding.what}"

        # UNMANAGED / unknown workloads have no WOOP UUID — plain label, no link
        return f"• `{wl}`: {finding.what}"

    async def _post_daily_summary(
        self, result: EvaluationResult, dry_run: bool
    ) -> None:
        """Post a daily summary at 08:00 UTC regardless of verdict."""
        emoji = VERDICT_EMOJI[result.verdict]
        m = result.metrics
        cluster = self._cluster_header()
        console = self._console_link()

        blocks = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": f"{emoji} Daily Summary — {self.config.cluster.cluster_name or self.config.cluster.cluster_id[:8]}"}
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Cluster:* {cluster}\n"
                        f"*Verdict:* {result.verdict.value}\n"
                        f"*Summary:* {result.summary}"
                    ),
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Pods:* {m.total_pods} total"},
                    {"type": "mrkdwn", "text": f"*Nodes:* {m.node_count} ({m.node_count_delta_pct:+.1f}%)"},
                    {"type": "mrkdwn", "text": f"*OOMKilled:* {m.oomkilled_pods}"},
                    {"type": "mrkdwn", "text": f"*Pending:* {m.pending_pods}"},
                    {"type": "mrkdwn", "text": f"*CrashLoop:* {m.crashloop_pods}"},
                    {"type": "mrkdwn", "text": f"*Agent restarts:* {m.agent_restarts_last_hour}/hr"},
                    {"type": "mrkdwn", "text": f"*WOOP mismatches:* {m.recommendation_mismatches}"},
                    {"type": "mrkdwn", "text": f"*Absurd recs:* {m.absurd_recommendations}"},
                ],
            },
        ]

        if result.findings:
            finding_lines = []
            for f in result.findings[:5]:
                finding_lines.append(f"{SEVERITY_EMOJI[f.severity]} `{f.category.value}` — {f.what}")
            blocks.append({
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Active findings ({len(result.findings)}):*\n" + "\n".join(finding_lines)},
            })

        if console:
            blocks.append({
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"<{console}|Open in CAST AI Console> · {result.evaluated_at}"}],
            })
        else:
            blocks.append({
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"Snapshot at {result.evaluated_at}"}],
            })

        message = {"blocks": blocks, "text": f"{emoji} Daily Summary — {self.config.cluster.cluster_name}"}

        if dry_run:
            logger.info("[DRY RUN] Daily summary:\n%s", json.dumps(message, indent=2))
            return

        await self._post_to_slack(message)

    def _format_message(
        self,
        verdict: Verdict,
        summary: str,
        findings: list[Finding],
        evaluated_at: str = "",
        cadence_minutes: int | None = None,
    ) -> dict:
        """Format findings into a compact Slack Block Kit message with tabular findings."""
        emoji = VERDICT_EMOJI[verdict]
        cluster = self._cluster_header()
        console = self._console_link()
        cluster_label = self.config.cluster.cluster_name or self.config.cluster.cluster_id[:8]

        # Format timestamp with full date (e.g. "2026-06-08 15:14 UTC")
        ts_short = ""
        if evaluated_at:
            try:
                dt = datetime.fromisoformat(evaluated_at.replace("Z", "+00:00"))
                ts_short = dt.strftime("%Y-%m-%d %H:%M UTC")
            except (ValueError, AttributeError):
                ts_short = ""

        title = f"{emoji} {verdict.value} — {cluster_label}"
        if ts_short:
            title += f" · {ts_short}"

        blocks = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": title},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Cluster:* {cluster}"},
            },
            {"type": "divider"},
        ]

        # Sort findings: CRITICAL first, then WARNING; within each severity,
        # use a fixed category priority so the most actionable alerts appear first.
        _SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.WARNING: 1, Severity.INFO: 2}
        _CATEGORY_ORDER = {
            # Critical-tier (appear first)
            FindingCategory.OOMKILL.value: 0,
            FindingCategory.CRASHLOOP.value: 1,
            FindingCategory.ABSURD_RECOMMENDATION.value: 2,
            FindingCategory.MISMATCH.value: 3,
            FindingCategory.CASCADING_SCALING.value: 4,
            FindingCategory.AGENT.value: 5,
            FindingCategory.AGENT_RESTART.value: 6,
            FindingCategory.UNSCHEDULABLE.value: 7,
            FindingCategory.WEBHOOK_FAILURE.value: 8,
            # Warning-tier
            FindingCategory.UNHEALTHY_DEPLOYMENT.value: 9,
            FindingCategory.MEMORY_LEAK.value: 10,
            FindingCategory.DATA_GAP.value: 11,
        }
        sorted_findings = sorted(
            [f for f in findings if f.severity != Severity.INFO],
            key=lambda f: (
                _SEVERITY_ORDER.get(f.severity, 9),
                _CATEGORY_ORDER.get(f.category.value, 99),
            ),
        )

        # Group consecutive findings by (category, severity) for compact display
        groups: list[tuple[str, str, list[Finding]]] = []
        for finding in sorted_findings:
            cat_key = finding.category.value
            sev_key = finding.severity.value
            if groups and groups[-1][0] == cat_key and groups[-1][1] == sev_key:
                groups[-1][2].append(finding)
            else:
                groups.append((cat_key, sev_key, [finding]))

        rows = []
        cluster_name = self.config.cluster.cluster_name or self.config.cluster.cluster_id[:8]
        for cat_key, sev_key, group_findings in groups:
            sev_emoji = SEVERITY_EMOJI[Severity(sev_key)]

            # Route each category to its dedicated table renderer
            if cat_key in (
                FindingCategory.ABSURD_RECOMMENDATION.value,
                FindingCategory.MISMATCH.value,
            ):
                cat_desc = CATEGORY_DESCRIPTION.get(cat_key, "")
                desc_line = f"\n_{cat_desc}_" if cat_desc else ""
                rows.extend(
                    self._format_woop_table(
                        cat_key, sev_emoji, desc_line, group_findings
                    )
                )
            elif cat_key == FindingCategory.OOMKILL.value:
                rows.append(self._render_oomkill_table(sev_emoji, cluster_name, group_findings))
            elif cat_key == FindingCategory.CRASHLOOP.value:
                rows.append(self._render_crashloop_table(sev_emoji, cluster_name, group_findings))
            elif cat_key == FindingCategory.UNSCHEDULABLE.value:
                rows.append(self._render_unschedulable_table(sev_emoji, cluster_name, group_findings))
            elif cat_key in (FindingCategory.AGENT.value, FindingCategory.AGENT_RESTART.value):
                rows.append(self._render_agent_table(sev_emoji, cluster_name, cat_key, group_findings))
            elif cat_key == FindingCategory.DATA_GAP.value:
                rows.append(self._render_data_gap_table(sev_emoji, cluster_name, group_findings))
            elif cat_key == FindingCategory.MEMORY_LEAK.value:
                rows.append(self._render_memory_leak_table(sev_emoji, cluster_name, group_findings))
            elif cat_key == FindingCategory.CASCADING_SCALING.value:
                rows.append(self._render_cascading_table(sev_emoji, cluster_name, group_findings))
            elif cat_key == FindingCategory.WEBHOOK_FAILURE.value:
                rows.append(self._render_webhook_table(sev_emoji, cluster_name, group_findings))
            elif cat_key == FindingCategory.UNHEALTHY_DEPLOYMENT.value:
                rows.append(self._render_unhealthy_table(sev_emoji, cluster_name, group_findings))
            else:
                rows.append(self._render_generic_table(sev_emoji, cluster_name, cat_key, group_findings))

        if rows:
            # Slack limit: 50 blocks per message. Reserve 5 for header/summary/divider/footer.
            max_finding_blocks = 45
            for i in range(0, min(len(rows), max_finding_blocks)):
                for part in self._section_to_blocks(rows[i]):
                    if len(part) > SLACK_TEXT_LIMIT:
                        part = self._truncate_at_line(part, SLACK_TEXT_LIMIT)
                    blocks.append({
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": part},
                    })
            if len(rows) > max_finding_blocks:
                blocks.append({
                    "type": "context",
                    "elements": [{"type": "mrkdwn", "text": f"_+{len(rows) - max_finding_blocks} more finding groups not shown (Slack block limit)_"}],
                })

        # Footer
        footer_parts = []
        if console:
            footer_parts.append(f"<{console}|Console>")
        footer_parts.append(datetime.now(timezone.utc).strftime("%H:%M UTC"))
        interval_min = (
            cadence_minutes if cadence_minutes is not None
            else (self.config.notify_batch_cycles * self.config.run_interval_seconds) // 60
        )
        footer_parts.append(f"Next in {interval_min}m")

        blocks.append({
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": " · ".join(footer_parts)}],
        })

        return {
            "blocks": blocks,
            "text": f"{emoji} {verdict.value} — {cluster_label}",
        }

    @staticmethod
    def _extract_affected_workloads(evidence: str) -> str:
        """Extract workload names from evidence JSON for cluster-level findings."""
        try:
            data = json.loads(evidence)
        except (json.JSONDecodeError, TypeError):
            return ""
        if not isinstance(data, list):
            return ""
        names = []
        for item in data[:5]:
            if isinstance(item, dict):
                # Try common keys: workload, namespace/name
                wl = item.get("workload", "")
                if not wl:
                    ns = item.get("namespace", "")
                    name = item.get("name", "")
                    wl = f"{ns}/{name}" if ns and name else name or ns
                if wl:
                    names.append(f"`{wl}`")
        if not names:
            return ""
        result = ", ".join(names)
        total = len(data)
        if total > 5:
            result += f" _+{total - 5} more_"
        return result

    @staticmethod
    def _fmt_gib(gib: float) -> str:
        """Format GiB value as human-readable GiB or MiB."""
        if gib >= 1.0:
            return f"{round(gib, 1)} GiB"
        return f"{round(gib * 1024, 1)} MiB"

    @staticmethod
    def _make_table(headers: list[str], rows: list[list[str]], max_col: int = 120) -> str:
        """Build a monospace-aligned table inside a Slack code block.

        Each column is auto-sized to fit the widest value (capped at max_col).
        Returns a string wrapped in triple backticks.
        """
        if not rows:
            return "```\n(no data)\n```"

        # Ensure all rows have the same number of columns as headers
        n = len(headers)
        safe_rows = []
        for r in rows:
            padded = list(r) + [""] * (n - len(r))
            safe_rows.append(padded[:n])

        # Calculate column widths — auto-fit to content
        widths = [min(max(len(headers[i]), max(len(r[i]) for r in safe_rows)), max_col)
                  for i in range(n)]

        def _row(cells: list[str]) -> str:
            parts = []
            for i, cell in enumerate(cells):
                text = cell[:widths[i]]
                parts.append(text.ljust(widths[i]))
            return " │ ".join(parts)

        separator = "─┼─".join("─" * w for w in widths)
        lines = [_row(headers), separator]
        for r in safe_rows:
            lines.append(_row(r))
        return "```\n" + "\n".join(lines) + "\n```"

    @staticmethod
    def _trunc(text: str, max_len: int = 40) -> str:
        """Truncate a string for table cells."""
        if len(text) <= max_len:
            return text
        return text[:max_len - 2] + ".."

    @staticmethod
    def _workload_name(full: str) -> str:
        """Extract workload name from 'namespace/name', returns name part."""
        return full.split("/", 1)[1] if "/" in full else full

    @staticmethod
    def _workload_ns(full: str) -> str:
        """Extract namespace from 'namespace/name'."""
        return full.split("/", 1)[0] if "/" in full else ""

    @staticmethod
    def _fmt_ns_list(namespaces: list[str], limit: int = 5) -> str:
        """Format namespace list with overflow (for mrkdwn outside code blocks)."""
        shown = namespaces[:limit]
        text = ", ".join(f"`{ns}`" for ns in shown)
        if len(namespaces) > limit:
            text += f" _+{len(namespaces) - limit} more_"
        return text

    @staticmethod
    def _fmt_ns_col(namespaces: list[str], limit: int = 3) -> str:
        """Format namespace list for a monospace table column.

        Shows up to `limit` names comma-separated, with +N more overflow.
        """
        if not namespaces:
            return "?"
        shown = namespaces[:limit]
        text = ", ".join(shown)
        if len(namespaces) > limit:
            text += f" +{len(namespaces) - limit}"
        return text

    def _format_woop_table(
        self,
        cat_key: str,
        sev_emoji: str,
        desc_line: str,
        findings: list[Finding],
    ) -> list[str]:
        """Render absurd/mismatch findings aggregated by workload type.

        Instead of listing every namespace/workload individually (417 lines),
        groups by workload name across namespaces and shows:
          - Workload type, how many namespaces affected
          - Key metrics (rec, applied, ratio, divergence)
          - List of affected namespaces
        """
        cluster_name = (
            self.config.cluster.cluster_name
            or self.config.cluster.cluster_id[:8]
        )

        # Parse evidence JSON from each finding and ensure display fields exist
        parsed: list[tuple[Finding, dict]] = []
        for f in findings:
            try:
                ev = json.loads(f.evidence) if f.evidence else {}
            except (json.JSONDecodeError, TypeError):
                ev = {}
            # Backfill rec_display / applied_display from raw fields if missing
            if "rec_display" not in ev:
                if ev.get("recommended_memory_gib"):
                    ev["rec_display"] = self._fmt_gib(ev["recommended_memory_gib"])
                elif ev.get("recommended_cpu_cores"):
                    ev["rec_display"] = f"{ev['recommended_cpu_cores']} CPU"
            if "applied_display" not in ev:
                if ev.get("actual_memory_gib"):
                    ev["applied_display"] = self._fmt_gib(ev["actual_memory_gib"])
                elif ev.get("applied_memory_gib"):
                    ev["applied_display"] = self._fmt_gib(ev["applied_memory_gib"])
                elif ev.get("actual_cpu_cores"):
                    ev["applied_display"] = f"{ev['actual_cpu_cores']} CPU"
                elif ev.get("applied_cpu_cores"):
                    ev["applied_display"] = f"{ev['applied_cpu_cores']} CPU"
            parsed.append((f, ev))

        rows: list[str] = []

        if cat_key == FindingCategory.ABSURD_RECOMMENDATION.value:
            cap_findings = [(f, ev) for f, ev in parsed if ev.get("sub_type") == "cap_breach"]
            ratio_findings = [(f, ev) for f, ev in parsed if ev.get("sub_type") == "ratio_breach"]
            baseline_findings = [(f, ev) for f, ev in parsed if ev.get("sub_type") == "baseline_ratio_breach"]

            if cap_findings:
                rows.append(self._render_cap_breaches(sev_emoji, cluster_name, cap_findings))
            if ratio_findings:
                rows.append(self._render_ratio_breaches(sev_emoji, cluster_name, ratio_findings))
            if baseline_findings:
                rows.append(self._render_baseline_breaches(sev_emoji, cluster_name, baseline_findings))

        elif cat_key == FindingCategory.MISMATCH.value:
            rows.append(self._render_mismatches(sev_emoji, cluster_name, parsed))

        return rows

    def _render_cap_breaches(
        self, sev_emoji: str, cluster: str,
        items: list[tuple[Finding, dict]],
    ) -> str:
        header = (
            f"{sev_emoji} *Absolute Cap Breaches* "
            f"(≥ {self.config.thresholds.absurd_memory_gib:.0f} GiB) "
            f"— {len(items)} finding(s) on `{cluster}`"
            f"\n_Recommendation or applied value is unreasonably large_\n"
        )
        groups = self._group_by_workload_name(items)
        rows = []
        for wl_name, group in list(groups.items())[:10]:
            nss = sorted(set(self._workload_ns(f.workload) for f, _ in group))
            ns_str = self._fmt_ns_col(nss)
            sample_ev = group[0][1]
            rec_d = sample_ev.get("rec_display", "?")
            app_d = sample_ev.get("applied_display", "?")
            woop = sample_ev.get("woop", "")
            rows.append([
                wl_name,
                ns_str,
                rec_d,
                app_d,
                woop,
            ])
        table = self._make_table(
            ["Workload", "Namespace(s)", "Recommended", "Applied", "WOOP"],
            rows,
        )
        remaining = len(groups) - 10
        overflow = f"\n_+{remaining} more workload types_" if remaining > 0 else ""
        return f"{header}{table}{overflow}"

    def _render_ratio_breaches(
        self, sev_emoji: str, cluster: str,
        items: list[tuple[Finding, dict]],
    ) -> str:
        header = (
            f"{sev_emoji} *Ratio Breaches* "
            f"(recommendation ≥ {self.config.thresholds.outlier_median_ratio:.0f}x current request "
            f"AND ≥ {self.config.thresholds.absurd_memory_gib:.0f} GiB) "
            f"— {len(items)} finding(s) on `{cluster}`"
            f"\n_WOOP recommending far more than the pod currently requests_\n"
        )
        groups = self._group_by_workload_name(items)
        rows = []
        for wl_name, group in list(groups.items())[:10]:
            nss = sorted(set(self._workload_ns(f.workload) for f, _ in group))
            ns_str = self._fmt_ns_col(nss)
            ratios = [ev.get("limit_request_ratio", 0) for _, ev in group]
            min_r, max_r = min(ratios), max(ratios)
            ratio_str = f"{min_r}x" if min_r == max_r else f"{min_r}-{max_r}x"
            sample_ev = group[0][1]
            rec_d = sample_ev.get("rec_display", "?")
            app_d = sample_ev.get("applied_display", "?")
            rows.append([
                wl_name,
                ns_str,
                rec_d,
                app_d,
                ratio_str,
            ])
        table = self._make_table(
            ["Workload", "Namespace(s)", "Recommended", "Request", "Ratio"],
            rows,
        )
        remaining = len(groups) - 10
        overflow = f"\n_+{remaining} more workload types_" if remaining > 0 else ""
        return f"{header}{table}{overflow}"

    def _render_baseline_breaches(
        self, sev_emoji: str, cluster: str,
        items: list[tuple[Finding, dict]],
    ) -> str:
        header = (
            f"{sev_emoji} *Baseline Drift* "
            f"(applied ≥ {self.config.thresholds.outlier_median_ratio:.0f}x original baseline "
            f"AND ≥ {self.config.thresholds.absurd_memory_gib:.0f} GiB) "
            f"— {len(items)} finding(s) on `{cluster}`"
            f"\n_Current resources have drifted far from the original workload spec_\n"
        )
        groups = self._group_by_workload_name(items)
        rows = []
        for wl_name, group in list(groups.items())[:10]:
            nss = sorted(set(self._workload_ns(f.workload) for f, _ in group))
            ns_str = self._fmt_ns_col(nss)
            ratios = [ev.get("limit_request_ratio", 0) for _, ev in group]
            min_r, max_r = min(ratios), max(ratios)
            ratio_str = f"{min_r}x" if min_r == max_r else f"{min_r}-{max_r}x"
            sample_ev = group[0][1]
            app_d = sample_ev.get("rec_display", "?")  # rec_display holds current applied for baseline
            orig_d = sample_ev.get("applied_display", "?")  # applied_display holds original baseline
            rows.append([
                wl_name,
                ns_str,
                app_d,
                orig_d,
                ratio_str,
            ])
        table = self._make_table(
            ["Workload", "Namespace(s)", "Current", "Original", "Drift"],
            rows,
        )
        remaining = len(groups) - 10
        overflow = f"\n_+{remaining} more workload types_" if remaining > 0 else ""
        return f"{header}{table}{overflow}"

    def _render_mismatches(
        self, sev_emoji: str, cluster: str,
        items: list[tuple[Finding, dict]],
    ) -> str:
        pct_thresh = self.config.thresholds.recommendation_mismatch_pct
        header = (
            f"{sev_emoji} *Unapplied Recommendations* "
            f"(>{pct_thresh:.0f}% gap) "
            f"— {len(items)} finding(s) on `{cluster}`"
            f"\n_WOOP computed new resource values but the pod is still running "
            f"the old ones — rollout may be pending or stuck_\n"
        )
        groups = self._group_by_workload_name(items)
        rows = []
        for wl_name, group in list(groups.items())[:10]:
            nss = sorted(set(self._workload_ns(f.workload) for f, _ in group))
            ns_str = self._fmt_ns_col(nss)
            pcts = [ev.get("diff_pct", 0) for _, ev in group]
            min_p, max_p = min(pcts), max(pcts)
            pct_str = f"{min_p}%" if min_p == max_p else f"{min_p}-{max_p}%"
            sample_ev = group[0][1]
            rec_d = sample_ev.get("rec_display", "?")
            app_d = sample_ev.get("applied_display", "?")
            apply_type = sample_ev.get("apply_type", "")
            apply_str = apply_type if apply_type else "-"
            rows.append([
                wl_name,
                ns_str,
                rec_d,
                app_d,
                pct_str,
                apply_str,
            ])
        table = self._make_table(
            ["Workload", "Namespace(s)", "Recommended", "Running", "Gap%", "Apply"],
            rows,
        )
        remaining = len(groups) - 10
        overflow = f"\n_+{remaining} more workload types_" if remaining > 0 else ""
        return f"{header}{table}{overflow}"

    # ── Per-category table renderers ────────────────────────────────
    # Each parses evidence JSON (enriched from snapshot in evaluator)
    # and renders a code-block table. LLM `what` serves as cause below the table.

    def _parse_evidence(self, finding: Finding) -> dict | list:
        """Parse evidence JSON from a finding, returning dict/list or empty dict."""
        try:
            return json.loads(finding.evidence) if finding.evidence else {}
        except (json.JSONDecodeError, TypeError):
            return {}

    @staticmethod
    def _workload_tag(ev: dict) -> str:
        """Build a compact tag like 'StatefulSet · UNMANAGED' from evidence metadata."""
        parts = []
        kind = ev.get("workload_kind", "")
        if kind:
            parts.append(kind)
        status = ev.get("woop_status", "")
        if status:
            parts.append(status)
        return " · ".join(parts)

    @staticmethod
    def _workload_kind(ev: dict) -> str:
        """Extract workload kind from evidence metadata."""
        return ev.get("workload_kind", "-")

    @staticmethod
    def _woop_status(ev: dict) -> str:
        """Extract WOOP status from evidence metadata."""
        return ev.get("woop_status", "-")

    @staticmethod
    def _fmt_bytes(val, field_name: str = "") -> str:
        """Format a byte or MiB value to human-readable string."""
        if not val and val != 0:
            return "?"
        if isinstance(val, (int, float)) and val > 1_000_000:
            return f"{round(val / 1048576)} MiB"
        if isinstance(val, (int, float)):
            return f"{val} MiB"
        return str(val)

    def _render_oomkill_table(
        self, sev_emoji: str, cluster: str, findings: list[Finding],
    ) -> str:
        desc = CATEGORY_DESCRIPTION[FindingCategory.OOMKILL.value]
        header = (
            f"{sev_emoji} *OOMKill Spiral* — {len(findings)} finding(s) on `{cluster}`\n"
            f"_{desc}_\n"
        )
        rows = []
        causes = []
        for f in findings[:15]:
            ev = self._parse_evidence(f)
            if isinstance(ev, list):
                ev = ev[0] if ev else {}

            # Trend finding (cluster-level, no pod data) — skip table row
            if ev.get("is_trend"):
                causes.append(self._analysis_line(f, ev if isinstance(ev, dict) else {}))
                continue

            # OOM rate: prefer _oom_rate_1h (computed by evaluator),
            # then oom_events_1h (WOOP events API), then restart_count (raw)
            oom_rate = ev.get("_oom_rate_1h")
            oom_1h = ev.get("oom_events_1h")
            if oom_rate is not None:
                restarts = f"~{oom_rate}"
            elif oom_1h is not None:
                restarts = str(oom_1h)
            else:
                restarts = str(ev.get("restart_count", "?"))

            # Memory limit from pod spec
            mem_limit = ev.get("mem_limit", "")
            # WOOP recommendation
            woop_rec_mem = ev.get("woop_rec_mem")
            if woop_rec_mem and isinstance(woop_rec_mem, (int, float)):
                if woop_rec_mem >= 1.0:
                    rec_str = f"{round(woop_rec_mem, 1)} GiB"
                else:
                    rec_str = f"{round(woop_rec_mem * 1024)} MiB"
            else:
                rec_str = ""

            # Build context column: "limit 128Mi → rec 512 MiB"
            context_parts = []
            if mem_limit:
                context_parts.append(f"limit {mem_limit}")
            if rec_str:
                context_parts.append(f"rec {rec_str}")
            context = " → ".join(context_parts) if context_parts else "-"

            rows.append([
                f.workload,
                self._workload_kind(ev),
                self._woop_status(ev),
                ev.get("container", "-"),
                restarts,
                context,
            ])
            causes.append(self._analysis_line(f, ev))

        table = self._make_table(
            ["Workload", "Kind", "WOOP", "Container", "OOMs/1h", "Limit → Rec"],
            rows,
        ) if rows else ""
        if len(findings) > 15:
            causes.append(f"_+{len(findings) - 15} more_")
        cause_text = "\n".join(causes[:5])
        if len(causes) > 5:
            cause_text += f"\n_+{len(causes) - 5} more causes_"
        table_section = f"{table}\n" if table else ""
        return f"{header}{table_section}*Analysis:*\n{cause_text}"

    def _render_crashloop_table(
        self, sev_emoji: str, cluster: str, findings: list[Finding],
    ) -> str:
        desc = CATEGORY_DESCRIPTION[FindingCategory.CRASHLOOP.value]
        header = (
            f"{sev_emoji} *CrashLoopBackOff* — {len(findings)} finding(s) on `{cluster}`\n"
            f"_{desc}_\n"
        )
        rows = []
        for f in findings[:15]:
            ev = self._parse_evidence(f)
            if isinstance(ev, dict) and ev:
                container = ev.get("container", "-")
                restarts = str(ev.get("restart_count", "?"))
            else:
                container = "-"
                restarts = "?"
            ev_dict = ev if isinstance(ev, dict) else {}
            rows.append([
                f.workload,
                self._workload_kind(ev_dict),
                self._woop_status(ev_dict),
                container,
                restarts,
            ])

        table = self._make_table(["Workload", "Kind", "WOOP", "Container", "Restarts"], rows)
        extra = f"\n_+{len(findings) - 15} more_" if len(findings) > 15 else ""
        return f"{header}{table}{extra}"

    def _render_unschedulable_table(
        self, sev_emoji: str, cluster: str, findings: list[Finding],
    ) -> str:
        desc = CATEGORY_DESCRIPTION[FindingCategory.UNSCHEDULABLE.value]
        header = (
            f"{sev_emoji} *Unschedulable Pods* — {len(findings)} finding(s) on `{cluster}`\n"
            f"_{desc}_\n"
        )
        rows = []
        causes = []
        for f in findings[:15]:
            ev = self._parse_evidence(f)
            if isinstance(ev, list):
                ev = ev[0] if ev else {}
            # Evidence is a single pending pod dict: {namespace, name, reason}
            ns = ev.get("namespace", "")
            name = ev.get("name", "")
            pod_label = f"{ns}/{name}" if ns and name else f.workload
            reason = ev.get("reason", ev.get("message", ""))
            rows.append([pod_label, reason or "(no reason recorded)"])
            causes.append(self._analysis_line(f, ev))

        table = self._make_table(["Pod", "Reason"], rows)
        cause_text = "\n".join(causes[:5])
        return f"{header}{table}\n*Analysis:*\n{cause_text}"

    def _render_agent_table(
        self, sev_emoji: str, cluster: str, cat_key: str, findings: list[Finding],
    ) -> str:
        is_restart = cat_key == FindingCategory.AGENT_RESTART.value
        title = "Agent Restart Loop" if is_restart else "Agent Down"
        desc = CATEGORY_DESCRIPTION.get(cat_key, "")
        header = (
            f"{sev_emoji} *{title}* — {len(findings)} finding(s) on `{cluster}`\n"
            f"_{desc}_\n"
        )
        rows = []
        causes = []
        seen_pods = set()
        for f in findings[:10]:
            ev = self._parse_evidence(f)
            if isinstance(ev, list):
                ev = {"agent_pods": ev}

            agent_pods = ev.get("agent_pods", [])
            restarts_hr = ev.get("restarts_last_hour") or ev.get("agent_restarts_delta")

            if agent_pods:
                for pod in agent_pods[:5]:
                    name = pod.get("name", "?")
                    if name in seen_pods:
                        continue
                    seen_pods.add(name)
                    phase = pod.get("phase", "?")
                    rc = str(pod.get("restart_count", 0))
                    rate = f"{restarts_hr}/hr" if restarts_hr is not None else f"{rc}/hr"
                    rows.append([name, phase, rc, rate])
            elif ev.get("name") or ev.get("phase"):
                # Single agent pod dict (phase-check or ExitCode:0 finding)
                name = ev.get("name", f.workload)
                if name not in seen_pods:
                    seen_pods.add(name)
                    phase = ev.get("phase", "?")
                    rc = str(ev.get("restart_count", 0))
                    rows.append([name, phase, rc, "-"])
            elif ev.get("stale_minutes") is not None:
                # Stale heartbeat finding
                stale = ev.get("stale_minutes", "?")
                hb = ev.get("last_heartbeat", "?")
                rows.append([f.workload, f"stale {stale:.0f}m" if isinstance(stale, (int, float)) else str(stale), "-", "-"])
            elif restarts_hr is not None:
                # Restart delta finding (no pod detail)
                rows.append([f.workload, "-", "-", f"{restarts_hr}/hr"])
            else:
                rows.append([f.workload, "?", "?", "?"])
            causes.append(self._analysis_line(f, ev if isinstance(ev, dict) else {}))

        table = self._make_table(["Pod", "Phase", "Restarts", "Rate"], rows)
        cause_text = "\n".join(causes[:3])
        return f"{header}{table}\n*Analysis:*\n{cause_text}"

    def _render_data_gap_table(
        self, sev_emoji: str, cluster: str, findings: list[Finding],
    ) -> str:
        desc = CATEGORY_DESCRIPTION.get(FindingCategory.DATA_GAP.value, "")
        header = (
            f"{sev_emoji} *Data Gaps* — {len(findings)} finding(s) on `{cluster}`\n"
            f"_{desc}_\n"
        )
        rows = []
        seen_wl = set()
        for f in findings[:15]:
            ev = self._parse_evidence(f)
            if isinstance(ev, list):
                items = ev[:5]
            else:
                items = [ev]
            for g in items:
                wl = g.get("workload", f.workload)
                if wl in seen_wl:
                    continue
                seen_wl.add(wl)
                kind = g.get("kind", "-")
                pods = str(g.get("pod_count", "-"))
                rec_st = g.get("rec_status", "-")
                # Clean up STATUS_ prefix for readability
                if isinstance(rec_st, str) and rec_st.startswith("STATUS_"):
                    rec_st = rec_st[7:]  # e.g. STATUS_NO_RECOMMENDATION → NO_RECOMMENDATION
                age = g.get("age_hours")
                age_str = f"{age}h" if age else "new"
                # Show when WOOP was enabled for this workload
                enabled = g.get("enabled_since", "")
                if enabled and len(enabled) > 10:
                    enabled = enabled[:10]  # just the date
                enabled_str = enabled if enabled else ">7d"
                rows.append([wl, kind, pods, rec_st, age_str, enabled_str])

        table = self._make_table(["Workload", "Kind", "Pods", "Rec Status", "Age", "Enabled"], rows)
        if len(findings) > 15:
            table += f"\n_+{len(findings) - 15} more_"
        return f"{header}{table}"

    def _render_memory_leak_table(
        self, sev_emoji: str, cluster: str, findings: list[Finding],
    ) -> str:
        desc = CATEGORY_DESCRIPTION[FindingCategory.MEMORY_LEAK.value]
        header = (
            f"{sev_emoji} *Memory Leak Suspected* — {len(findings)} finding(s) on `{cluster}`\n"
            f"_{desc}_\n"
        )
        rows = []
        causes = []
        for f in findings[:15]:
            ev = self._parse_evidence(f)
            if isinstance(ev, list):
                ev = ev[0] if ev else {}
            wl = f.workload
            trend = ev.get("trend_mib", [])
            growth = ev.get("growth_pct", "?")
            current_mib = f"{trend[-1]:.0f} MiB" if trend else "?"
            trend_str = " → ".join(f"{v:.0f}" for v in trend[-4:]) if trend else "?"
            rows.append([
                wl,
                self._workload_kind(ev),
                self._woop_status(ev),
                current_mib,
                f"+{growth}%" if isinstance(growth, (int, float)) else str(growth),
                trend_str,
            ])
            causes.append(self._analysis_line(f, ev))

        table = self._make_table(["Workload", "Kind", "WOOP", "Current", "Growth", "Trend (MiB)"], rows)
        cause_text = "\n".join(causes)
        if len(findings) > 15:
            cause_text += f"\n_+{len(findings) - 15} more in table above_"
        return f"{header}{table}{self._ANALYSIS_MARKER}{cause_text}"

    def _render_cascading_table(
        self, sev_emoji: str, cluster: str, findings: list[Finding],
    ) -> str:
        desc = CATEGORY_DESCRIPTION[FindingCategory.CASCADING_SCALING.value]
        header = (
            f"{sev_emoji} *Cascading Scaling* on `{cluster}`\n"
            f"_{desc}_\n"
        )
        rows = []
        causes = []
        for f in findings[:5]:
            ev = self._parse_evidence(f)
            rows.append([
                str(ev.get("node_count", "?")),
                f"{ev.get('node_count_delta_pct', '?')}%",
                str(ev.get("total_pods", "?")),
                f"{ev.get('pod_count_delta_pct', '?')}%",
            ])
            causes.append(self._analysis_line(f, ev))

        table = self._make_table(["Nodes", "Node Δ%", "Pods", "Pod Δ%"], rows)
        cause_text = "\n".join(causes[:3])
        return f"{header}{table}\n*Analysis:*\n{cause_text}"

    def _render_webhook_table(
        self, sev_emoji: str, cluster: str, findings: list[Finding],
    ) -> str:
        desc = CATEGORY_DESCRIPTION[FindingCategory.WEBHOOK_FAILURE.value]
        header = (
            f"{sev_emoji} *Webhook / Exporter Failure* — {len(findings)} finding(s) on `{cluster}`\n"
            f"_{desc}_\n"
        )
        rows = []
        causes = []
        has_signal_type = False  # tracks whether any finding has a signal type vs just workload errors
        for f in findings[:10]:
            ev = self._parse_evidence(f)
            if isinstance(ev, list):
                has_signal_type = True
                for sig in ev[:5]:
                    signal = sig.get("signal", "?")
                    detail = sig.get("message", sig.get("detail", "-"))
                    rows.append([signal, str(detail)])
            elif isinstance(ev, dict) and ev:
                # WOOP workload error: {"workload": "...", "error": "..."}
                error_msg = ev.get("error", ev.get("message", "-"))
                # Use short workload name (strip namespace) to leave room for error text
                wl_short = f.workload.rsplit("/", 1)[-1] if "/" in f.workload else f.workload
                rows.append([wl_short, str(error_msg)])
            else:
                rows.append([f.workload, "-"])
            causes.append(self._analysis_line(f, ev if isinstance(ev, dict) else {}))

        col1 = "Signal" if has_signal_type else "Workload"
        col2 = "Detail" if has_signal_type else "Error"
        table = self._make_table([col1, col2], rows)
        cause_text = "\n".join(causes[:3])
        return f"{header}{table}\n*Analysis:*\n{cause_text}"

    def _render_unhealthy_table(
        self, sev_emoji: str, cluster: str, findings: list[Finding],
    ) -> str:
        desc = CATEGORY_DESCRIPTION[FindingCategory.UNHEALTHY_DEPLOYMENT.value]
        header = (
            f"{sev_emoji} *Unhealthy Deployments* — {len(findings)} finding(s) on `{cluster}`\n"
            f"_{desc}_\n"
        )
        rows = []
        causes = []
        for f in findings[:15]:
            ev = self._parse_evidence(f)
            if isinstance(ev, dict) and ev:
                # STARTUP_FAILURE evidence has "workload" + "count" but no desired/ready/available
                if "desired" in ev or "ready" in ev or "namespace" in ev:
                    ns = ev.get("namespace", "")
                    name = ev.get("name", "")
                    label = f"{ns}/{name}" if ns and name else f.workload
                    desired = ev.get("desired", "?")
                    ready = ev.get("ready", ev.get("readyReplicas", "?"))
                    avail = ev.get("available", ev.get("availableReplicas", "?"))
                    rows.append([label, str(desired), str(ready), str(avail)])
                else:
                    # Startup failure or other event-based finding — skip table row,
                    # it will show in the Analysis section via f.what
                    pass
            elif isinstance(ev, list):
                for p in ev[:5]:
                    ns = p.get("namespace", "")
                    name = p.get("name", "")
                    label = f"{ns}/{name}" if ns and name else f.workload
                    rows.append([label, str(p.get("desired", "?")), str(p.get("ready", "?")), str(p.get("available", "?"))])
            else:
                rows.append([f.workload, "?", "?", "?"])
            causes.append(self._analysis_line(f, ev))

        table = self._make_table(["Deployment", "Desired", "Ready", "Available"], rows) if rows else ""
        if len(findings) > 15:
            causes.append(f"_+{len(findings) - 15} more_")
        cause_text = "\n".join(causes[:5])
        if len(causes) > 5:
            cause_text += f"\n_+{len(causes) - 5} more_"
        table_section = f"{table}\n" if table else ""
        return f"{header}{table_section}*Analysis:*\n{cause_text}"

    def _render_generic_table(
        self, sev_emoji: str, cluster: str, cat_key: str, findings: list[Finding],
    ) -> str:
        """Fallback table renderer for CONFIG, OTHER, and any future categories."""
        desc = CATEGORY_DESCRIPTION.get(cat_key, "")
        title = cat_key.replace("_", " ").title()
        header = (
            f"{sev_emoji} *{title}* — {len(findings)} finding(s) on `{cluster}`"
            + (f"\n_{desc}_" if desc else "")
            + "\n"
        )
        rows = []
        for f in findings[:15]:
            rows.append([f.workload, f.what])
        table = self._make_table(["Workload", "Issue"], rows)
        overflow = f"\n_+{len(findings) - 15} more_" if len(findings) > 15 else ""
        return f"{header}{table}{overflow}"

    @staticmethod
    def _group_by_workload_name(
        items: list[tuple[Finding, dict]],
    ) -> dict[str, list[tuple[Finding, dict]]]:
        """Group findings by workload name (stripping namespace).

        Returns ordered dict sorted by group size descending.
        """
        groups: dict[str, list[tuple[Finding, dict]]] = {}
        for f, ev in items:
            wl_name = f.workload.split("/", 1)[1] if "/" in f.workload else f.workload
            groups.setdefault(wl_name, []).append((f, ev))
        # Sort by count descending so worst offenders show first
        return dict(sorted(groups.items(), key=lambda kv: len(kv[1]), reverse=True))

    def _record_digest_post(
        self,
        findings: list[Finding],
        route: AlertRoute,
    ) -> None:
        """Append successfully posted cluster findings to the digest ledger."""
        if not self.digest_state:
            return
        if route.channel not in (AlertChannel.CUSTOMER, AlertChannel.INTERNAL):
            return
        actionable = [f for f in findings if f.severity != Severity.INFO]
        if not actionable:
            return
        self.digest_state.record_alert_post(
            actionable,
            cluster_id=self.config.cluster.cluster_id,
            cluster_name=self.config.cluster.cluster_name,
            channel=route.channel.value,
        )

    async def post_customer_digest(
        self,
        digest_state: DigestStateManager,
        dry_run: bool = False,
    ) -> bool:
        """Post the 6-hour digest to SLACK_DIGEST_WEBHOOK_URL if due.

        Large digests are split across multiple webhook messages so each part
        stays within Slack block and section size limits. The ledger is cleared
        only after every part posts successfully.

        Returns True if a digest was posted (or dry-run logged), False if skipped.
        """
        digest_url = self.config.slack.digest_webhook_url
        cadence = self.config.slack.customer_digest_cadence_minutes
        if not digest_url and not dry_run:
            return False
        if not digest_state.should_post_digest(cadence):
            return False

        agg = digest_state.aggregate_for_digest()
        messages = [
            self._sanitize_slack_message(m)
            for m in self._format_digest_messages(agg)
        ]

        if dry_run:
            for i, message in enumerate(messages, 1):
                logger.info(
                    "[DRY RUN] Would post customer digest part %d/%d:\n%s",
                    i, len(messages), json.dumps(message, indent=2),
                )
            digest_state.record_digest_posted()
            return True

        for i, message in enumerate(messages):
            if i > 0:
                await asyncio.sleep(DIGEST_POST_INTERVAL_SEC)
            posted = await self._post_to_slack_digest_part(message, digest_url)
            if not posted:
                logger.warning(
                    "Customer digest part %d/%d failed — %d event(s) preserved for retry",
                    i + 1, len(messages), digest_state.event_count,
                )
                return False

        digest_state.record_digest_posted()
        logger.info(
            "Customer digest posted in %d part(s) (%d cluster(s), %d notification(s))",
            len(messages), agg.cluster_count, agg.total_notifications,
        )
        return True

    def _format_digest_messages(self, agg: DigestAggregation) -> list[dict]:
        """Build one or more digest Slack messages (split when block budget exceeded)."""
        if agg.total_notifications == 0:
            return [self._format_digest_all_clear(agg)]

        content_blocks = self._build_digest_content_blocks(agg)
        raw_parts = self._pack_digest_content_parts(content_blocks)
        total = len(raw_parts)
        date_str = datetime.now(timezone.utc).strftime("%b %d, %Y")
        messages: list[dict] = []

        for part_num, part_blocks in enumerate(raw_parts, 1):
            blocks: list[dict] = []
            if part_num == 1:
                blocks.extend(self._digest_intro_blocks(agg, part_num, total))
            else:
                blocks.extend(self._digest_continuation_blocks(agg, part_num, total))
            blocks.extend(part_blocks)
            if part_num == total:
                blocks.append(self._digest_footer_block())

            part_label = f" ({part_num}/{total})" if total > 1 else ""
            messages.append({
                "blocks": blocks,
                "text": (
                    f"6-Hour Alert Digest{part_label} · {agg.cluster_count} cluster(s) · "
                    f"{agg.total_notifications} notification(s) · {date_str}"
                ),
            })
        return messages

    def _format_digest_message(self, agg: DigestAggregation) -> dict:
        """Return the first digest message (backward-compatible helper for tests)."""
        return self._format_digest_messages(agg)[0]

    def _format_digest_all_clear(self, agg: DigestAggregation) -> dict:
        """Single-message digest when nothing fired in the window."""
        window = f"{agg.window_start} – {agg.window_end}"
        date_str = datetime.now(timezone.utc).strftime("%b %d, %Y")
        blocks = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": "✅ 6-Hour Alert Digest"},
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Window:* {window} · {date_str}\n\n"
                        f"All clear — no cluster alerts were triggered "
                        f"in the last 6 hours."
                    ),
                },
            },
        ]
        return {
            "blocks": blocks,
            "text": f"6-Hour Alert Digest · All clear · {date_str}",
        }

    def _digest_intro_blocks(
        self, agg: DigestAggregation, part: int, total: int,
    ) -> list[dict]:
        window = f"{agg.window_start} – {agg.window_end}"
        date_str = datetime.now(timezone.utc).strftime("%b %d, %Y")
        title = (
            "📋 6-Hour Alert Digest"
            if total == 1
            else f"📋 6-Hour Alert Digest ({part}/{total})"
        )
        return [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": title[:SLACK_HEADER_TEXT_LIMIT]},
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Window:* {window} · {date_str}\n"
                        f"*Summary:* {agg.cluster_count} cluster(s) · "
                        f"{agg.total_notifications} alert(s) triggered "
                        f"(customer + CAST AI Monitor)"
                    ),
                },
            },
            {"type": "divider"},
        ]

    def _digest_continuation_blocks(
        self, agg: DigestAggregation, part: int, total: int,
    ) -> list[dict]:
        return [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"📋 6-Hour Alert Digest ({part}/{total})"[:SLACK_HEADER_TEXT_LIMIT],
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"_Continued — part {part} of {total}_",
                },
            },
            {"type": "divider"},
        ]

    @staticmethod
    def _digest_footer_block() -> dict:
        return {
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": (
                    "Source: alerts actually posted during this window "
                    "(customer proactive + CAST AI Monitor). "
                    "Real-time alerts continue unchanged."
                ),
            }],
        }

    def _build_digest_content_blocks(
        self, agg: DigestAggregation,
    ) -> list[tuple[str, str, int, str, dict]]:
        """Flatten digest body into packable items."""
        items: list[tuple[str, str, int, str, dict]] = []
        for cluster in agg.clusters:
            cid = cluster.cluster_id or "unknown"
            cname = cluster.cluster_name or cid[:8]
            total = cluster.total_notifications
            items.append((
                cid, cname, total, "cluster_header",
                self._digest_cluster_header_block(cluster),
            ))
            for cat in cluster.categories:
                for block in self._digest_category_blocks(cat):
                    items.append((cid, cname, total, "category", block))
            items.append((cid, cname, total, "divider", {"type": "divider"}))
        return items

    def _digest_cluster_header_block(
        self, cluster: DigestClusterSection, *, continued: bool = False,
    ) -> dict:
        short_id = cluster.cluster_id[:8] if cluster.cluster_id else "unknown"
        suffix = " _(continued)_" if continued else ""
        return {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": (
                    f"🖥 *Cluster:* {cluster.cluster_name} (`{short_id}`){suffix} · "
                    f"{cluster.total_notifications} notification(s)"
                ),
            },
        }

    def _digest_category_blocks(self, cat: DigestCategorySection) -> list[dict]:
        """One or more section blocks for a category; splits wide tables by char budget."""
        sev_emoji = SEVERITY_EMOJI.get(
            Severity(cat.severity), SEVERITY_EMOJI[Severity.WARNING],
        )
        if not cat.workloads:
            return [{
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"{sev_emoji} *{cat.label}*\n_(no workloads)_",
                },
            }]

        blocks: list[dict] = []
        row_chunks = self._chunk_digest_workload_rows(cat.workloads, cat.label, sev_emoji)
        for idx, rows in enumerate(row_chunks):
            label = cat.label if idx == 0 else f"{cat.label} (continued)"
            table = self._make_table(
                ["Workload", "Times", "Last seen"],
                [[w.workload, str(w.times), w.last_seen] for w in rows],
            )
            section_text = f"{sev_emoji} *{label}*\n{table}"
            blocks.append({
                "type": "section",
                "text": {"type": "mrkdwn", "text": section_text},
            })
        return blocks

    def _chunk_digest_workload_rows(
        self,
        workloads: list[DigestWorkloadRow],
        label: str,
        sev_emoji: str,
    ) -> list[list[DigestWorkloadRow]]:
        """Split workload rows so each table section stays under SLACK_TEXT_LIMIT."""
        chunks: list[list[DigestWorkloadRow]] = []
        current: list[DigestWorkloadRow] = []

        for workload in workloads:
            trial = current + [workload]
            table = self._make_table(
                ["Workload", "Times", "Last seen"],
                [[w.workload, str(w.times), w.last_seen] for w in trial],
            )
            section_text = f"{sev_emoji} *{label}*\n{table}"
            if len(section_text) > SLACK_TEXT_LIMIT and current:
                chunks.append(current)
                current = [workload]
            else:
                current = trial

        if current:
            chunks.append(current)
        return chunks

    def _pack_digest_content_parts(
        self, items: list[tuple[str, str, int, str, dict]],
    ) -> list[list[dict]]:
        """Pack flattened digest items into block lists, one list per webhook message."""
        if not items:
            return [[]]

        parts: list[list[dict]] = []
        current: list[dict] = []
        budget = self._digest_part_content_budget(is_first_part=True)
        active_cluster: tuple[str, str, int] | None = None

        def start_new_part() -> None:
            nonlocal current, budget, active_cluster
            if current:
                parts.append(current)
            current = []
            budget = self._digest_part_content_budget(is_first_part=len(parts) > 0)
            active_cluster = None

        def append_block(block: dict) -> None:
            nonlocal budget
            if budget <= 0 and current:
                start_new_part()
            current.append(block)
            budget -= 1

        def append_continued_cluster_header(cid: str, cname: str, total: int) -> None:
            stub = DigestClusterSection(
                cluster_id=cid,
                cluster_name=cname,
                total_notifications=total,
                categories=[],
            )
            append_block(self._digest_cluster_header_block(stub, continued=True))

        for cid, cname, total, kind, block in items:
            if kind == "cluster_header":
                active_cluster = (cid, cname, total)
                append_block(block)
            elif kind == "category":
                if active_cluster != (cid, cname, total):
                    append_continued_cluster_header(cid, cname, total)
                    active_cluster = (cid, cname, total)
                append_block(block)
            else:
                append_block(block)
                active_cluster = None

        if current:
            parts.append(current)
        return parts or [[]]

    @staticmethod
    def _digest_part_content_budget(*, is_first_part: bool) -> int:
        overhead = (
            DIGEST_FIRST_PART_OVERHEAD if is_first_part else DIGEST_CONT_PART_OVERHEAD
        )
        return DIGEST_BLOCKS_BUDGET - overhead - DIGEST_FOOTER_BLOCKS

    async def _post_to_slack_digest_part(
        self, message: dict, webhook_url: str,
    ) -> bool:
        """POST one digest part with 429 retry (Slack ~1 msg/sec webhook limit)."""
        for attempt in range(DIGEST_POST_MAX_RETRIES):
            try:
                async with httpx.AsyncClient(timeout=10) as client:
                    resp = await client.post(webhook_url, json=message)
                    if resp.status_code == 200:
                        return True
                    if resp.status_code == 429:
                        retry_after = float(resp.headers.get("Retry-After", "1"))
                        logger.warning(
                            "Digest webhook rate-limited (429), retry in %.1fs (attempt %d/%d)",
                            retry_after, attempt + 1, DIGEST_POST_MAX_RETRIES,
                        )
                        await asyncio.sleep(retry_after)
                        continue
                    logger.error(
                        "Digest webhook returned %d: %s",
                        resp.status_code, resp.text[:200],
                    )
                    return False
            except httpx.TimeoutException:
                logger.error("Digest webhook timed out (attempt %d/%d)", attempt + 1, DIGEST_POST_MAX_RETRIES)
            except Exception as e:
                logger.error("Digest webhook failed: %s", e)
                return False
        return False

    async def _post_to_slack(self, message: dict, webhook_url: str | None = None) -> bool:
        """POST message to a Slack webhook with error handling.

        Defaults to the customer webhook (self.webhook_url) when no explicit
        `webhook_url` is given — used by daily summary and any other caller
        that doesn't need internal-channel routing.

        Returns True on success, False on failure (timeout, HTTP error, etc.).
        """
        url = webhook_url or self.webhook_url
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.post(url, json=message)
                if resp.status_code != 200:
                    logger.error(
                        "Slack webhook returned %d: %s",
                        resp.status_code,
                        resp.text[:200],
                    )
                    return False
                logger.info("Posted to Slack successfully")
                return True
        except httpx.TimeoutException:
            logger.error("Slack webhook timed out — will retry next cycle")
            return False
        except Exception as e:
            logger.error("Failed to post to Slack: %s", e)
            return False

    # ── App execution failure alerts (admin channel) ─────────────

    async def notify_app_error(
        self,
        phase: str,
        error: Exception | str,
        *,
        cluster_id: str = "",
        cluster_name: str = "",
        context: str = "",
        dry_run: bool = False,
    ) -> None:
        """Post an app execution failure to the admin Slack channel.

        Called when the watchdog pipeline itself fails — collector crash,
        evaluator exception, LLM unavailability, auth expiry, etc.
        These go to a separate admin-only channel so operators see them
        without cluttering the general findings channel.

        Args:
            phase: Pipeline phase that failed (e.g. "collector", "evaluator", "notifier")
            error: The exception or error message
            cluster_id: Cluster ID (for context)
            cluster_name: Cluster name (for context)
            context: Additional context string (optional)
            dry_run: If True, log instead of posting
        """
        # Dedup admin alerts: same phase + cluster within dedup window
        dedup_key = DedupKey(category=f"APP_ERROR_{phase.upper()}", workload=cluster_id or "global")
        if not self.state.should_notify(dedup_key, self.dedup_minutes):
            logger.info("Admin alert deduplicated: %s on %s", phase, cluster_id or "global")
            return
        # NOTE: dedup recorded AFTER successful post (below), not here

        admin_url = self.config.slack.admin_webhook_url
        if not admin_url and not dry_run:
            logger.warning("No admin Slack webhook configured, skipping app error notification")
            return

        cluster_label = cluster_name or cluster_id[:8] if cluster_id else "unknown"
        error_str = str(error)
        # Truncate very long tracebacks
        if len(error_str) > 1500:
            error_str = error_str[:1500] + "… (truncated)"

        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"\U0001f6a8 Watchdog App Failure — {phase.upper()}",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Cluster:*\n{cluster_label}"},
                    {"type": "mrkdwn", "text": f"*Phase:*\n`{phase}`"},
                    {
                        "type": "mrkdwn",
                        "text": f"*Time:*\n{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
                    },
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Error:*\n```{error_str}```",
                },
            },
        ]

        if context:
            if len(context) > 500:
                context = context[:500] + "… (truncated)"
            blocks.append({
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Context:*\n{context}"},
            })

        blocks.append({
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": "This alert is from the watchdog application itself, not a cluster finding. "
                            "Check watchdog pod logs for full traceback.",
                },
            ],
        })

        message = {"blocks": blocks}

        if dry_run:
            logger.info("[DRY RUN] Would post app error to admin Slack:\n%s", json.dumps(message, indent=2))
            self.state.record_notification(dedup_key)
            return

        posted = await self._post_to_admin_slack(message)
        if posted:
            self.state.record_notification(dedup_key)
        else:
            logger.warning("Admin Slack post failed — app error alert will be retried next cycle")

    async def _post_to_admin_slack(self, message: dict) -> bool:
        """POST message to admin Slack webhook with error handling.

        Returns True on success, False on failure.
        """
        admin_url = self.config.slack.admin_webhook_url
        if not admin_url:
            return False
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.post(admin_url, json=message)
                if resp.status_code != 200:
                    logger.error(
                        "Admin Slack webhook returned %d: %s",
                        resp.status_code,
                        resp.text[:200],
                    )
                    return False
                logger.info("Posted app error to admin Slack successfully")
                return True
        except httpx.TimeoutException:
            logger.error("Admin Slack webhook timed out")
            return False
        except Exception as e:
            logger.error("Failed to post to admin Slack: %s", e)
            return False

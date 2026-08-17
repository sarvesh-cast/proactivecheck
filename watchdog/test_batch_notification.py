"""Principal-level E2E test suite for the per-category alert routing layer.

Tests the routed-notification-cadence design added for the "per-alert
notification cadence" ticket:
  - disabled categories (MISMATCH, DATA_GAP) never buffered / never Slacked
  - hourly-internal group (OOMKill, absurd recommendation)
  - 15-min-internal group (agent restart, cascading scaling)
  - 15-min-customer group (unschedulable — unchanged)
  - hourly-customer group (memory leak — cadence changed, channel unchanged)
  - default/legacy group (categories not explicitly routed) — unchanged cadence
  - dedup (within-buffer + cross-window), flush failure/retry, --once flush_all,
    daily summary bypass, app error bypass (admin untouched), multi-cluster
    isolation, verdict escalation per group, Slack block limits.

Run: python -m watchdog.test_batch_notification
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

# ── Env setup (must come before imports) ──
os.environ.setdefault("CASTAI_API_KEY", "fake-key")
os.environ.setdefault("SLACK_WEBHOOK_URL", "https://hooks.slack.com/test")
os.environ.setdefault("SLACK_INTERNAL_WEBHOOK_URL", "https://hooks.slack.com/internal-test")
os.environ.setdefault("SLACK_ADMIN_WEBHOOK_URL", "https://hooks.slack.com/admin-test")
os.environ.setdefault("WATCHDOG_CLUSTER_ID", "test-cluster-id-12345678")
os.environ.setdefault("WATCHDOG_CLUSTER_NAME", "test-cluster")
os.environ["WATCHDOG_NOTIFY_BATCH_CYCLES"] = "3"
os.environ["WATCHDOG_DRY_RUN"] = "true"
os.environ["WATCHDOG_LOG_LEVEL"] = "ERROR"

from watchdog.config import AlertChannel, DISABLED_CATEGORIES, WatchdogConfig
from watchdog.digest_state import DigestStateManager
from watchdog.models import (
    DedupKey,
    EvaluationResult,
    Finding,
    FindingCategory,
    Severity,
    Verdict,
)
from watchdog.notifier import CONSOLE_BASE, Notifier
from watchdog.state import StateManager

logging.basicConfig(level=logging.ERROR, stream=sys.stderr)

# Use a unique state file per test run to avoid cross-run pollution
import tempfile
_TEST_STATE_DIR = tempfile.mkdtemp(prefix="watchdog_test_")
_test_counter = [0]


def _test_state_file() -> str:
    """Return a unique state file path for each test that creates a Watchdog."""
    _test_counter[0] += 1
    return os.path.join(_TEST_STATE_DIR, f"test_state_{_test_counter[0]}.json")


PASS_COUNT = 0
FAIL_COUNT = 0
FAILURES: list[str] = []


def check(condition: bool, msg: str):
    global PASS_COUNT, FAIL_COUNT
    if condition:
        PASS_COUNT += 1
        print(f"  ✓ {msg}")
    else:
        FAIL_COUNT += 1
        FAILURES.append(msg)
        print(f"  ✗ FAIL: {msg}")


def make_finding(
    severity=Severity.CRITICAL,
    category=FindingCategory.OOMKILL,
    workload="ns/wl-A",
    what="Test finding",
    evidence: str | None = None,
) -> Finding:
    return Finding(
        severity=severity,
        category=category,
        workload=workload,
        what=what,
        evidence=evidence or json.dumps({"test": True, "workload": workload}),
        suggested_action="Investigate",
    )


def make_result(
    verdict=Verdict.WARNING,
    findings: list[Finding] | None = None,
    evaluated_at="2026-06-08T12:00:00Z",
) -> EvaluationResult:
    return EvaluationResult(
        verdict=verdict,
        summary=f"Test summary ({verdict.value})",
        findings=findings or [],
        evaluated_at=evaluated_at,
    )


def fresh_digest_state() -> DigestStateManager:
    path = os.path.join(_TEST_STATE_DIR, f"digest_{_test_counter[0]}.json")
    _test_counter[0] += 1
    return DigestStateManager(path)


def fresh_notifier(
    digest_state: DigestStateManager | None = None,
) -> tuple[Notifier, StateManager]:
    config = WatchdogConfig()
    state = StateManager(_test_state_file(), 12)
    return Notifier(config, state, digest_state=digest_state), state


# ═══════════════════════════════════════════════════════════════════
# TEST 1: Disabled categories are never buffered
# ═══════════════════════════════════════════════════════════════════
async def test_1_disabled_categories_never_buffered():
    print("\n═══ TEST 1: Disabled categories never buffered ═══")
    n, state = fresh_notifier()

    for cat in (
        FindingCategory.MISMATCH,
        FindingCategory.DATA_GAP,
        FindingCategory.CRASHLOOP,
        FindingCategory.UNHEALTHY_DEPLOYMENT,
        FindingCategory.WEBHOOK_FAILURE,
        FindingCategory.CONFIG,
        FindingCategory.OTHER,
    ):
        check(cat in DISABLED_CATEGORIES, f"{cat.value} is in DISABLED_CATEGORIES")

    r = make_result(Verdict.CRITICAL, [
        make_finding(Severity.CRITICAL, FindingCategory.MISMATCH, "ns/wl-mismatch"),
        make_finding(Severity.WARNING, FindingCategory.DATA_GAP, "ns/wl-gap"),
        make_finding(Severity.CRITICAL, FindingCategory.CRASHLOOP, "ns/wl-crash"),
        make_finding(Severity.WARNING, FindingCategory.UNHEALTHY_DEPLOYMENT, "ns/wl-unhealthy"),
        make_finding(Severity.WARNING, FindingCategory.WEBHOOK_FAILURE, "castai-agent/workload-autoscaler"),
        make_finding(Severity.WARNING, FindingCategory.CONFIG, "ns/wl-config"),
        make_finding(Severity.WARNING, FindingCategory.OTHER, "ns/wl-other"),
    ])
    await n.process(r, dry_run=True)
    check(n.buffer_size == 0, f"Disabled-category findings never buffered (got {n.buffer_size})")


# ═══════════════════════════════════════════════════════════════════
# TEST 2: Hourly-internal group (OOMKill, absurd recommendation)
# ═══════════════════════════════════════════════════════════════════
async def test_2_hourly_internal_group():
    print("\n═══ TEST 2: Hourly-internal group (OOMKill + absurd recommendation) ═══")
    n, state = fresh_notifier()

    posted = []
    n._post_to_slack = AsyncMock(side_effect=lambda msg, webhook_url=None: posted.append(webhook_url) or True)

    r = make_result(Verdict.CRITICAL, [
        make_finding(Severity.CRITICAL, FindingCategory.OOMKILL, "ns/wl-oom"),
        make_finding(Severity.CRITICAL, FindingCategory.ABSURD_RECOMMENDATION, "ns/wl-absurd"),
    ])
    # dry_run=False so _post_to_slack (mocked) actually gets called
    await n.process(r, dry_run=False)

    check(len(posted) == 1, f"One Slack post made for the hourly-internal group (got {len(posted)})")
    if posted:
        check(posted[0] == n.internal_webhook_url, "Posted to the internal webhook")
    check(n.buffer_size_for(AlertChannel.INTERNAL, 60) == 0, "Hourly-internal buffer cleared after first flush (never-flushed groups flush immediately)")

    # A second finding right after should NOT flush again (cadence not elapsed)
    r2 = make_result(Verdict.CRITICAL, [make_finding(Severity.CRITICAL, FindingCategory.OOMKILL, "ns/wl-oom-2")])
    await n.process(r2, dry_run=False)
    check(len(posted) == 1, f"Second finding within the hour does NOT flush again (got {len(posted)} posts)")
    check(n.buffer_size_for(AlertChannel.INTERNAL, 60) == 1, "New finding stays buffered until the hourly cadence elapses")


# ═══════════════════════════════════════════════════════════════════
# TEST 3: 15-min-internal group (agent restart, cascading scaling)
# ═══════════════════════════════════════════════════════════════════
async def test_3_quarter_hour_internal_group():
    print("\n═══ TEST 3: 15-min-internal group (agent restart + cascading scaling) ═══")
    n, state = fresh_notifier()

    posted = []
    n._post_to_slack = AsyncMock(side_effect=lambda msg, webhook_url=None: posted.append(webhook_url) or True)

    r = make_result(Verdict.WARNING, [
        make_finding(Severity.WARNING, FindingCategory.AGENT_RESTART, "castai-agent/pod-a"),
        make_finding(Severity.CRITICAL, FindingCategory.CASCADING_SCALING, "cluster-level"),
    ])
    await n.process(r, dry_run=False)

    check(len(posted) == 1, f"One Slack post for the 15-min-internal group (got {len(posted)})")
    if posted:
        check(posted[0] == n.internal_webhook_url, "Posted to the internal webhook")


# ═══════════════════════════════════════════════════════════════════
# TEST 4: 15-min-customer group (unschedulable) — unchanged channel/cadence
# ═══════════════════════════════════════════════════════════════════
async def test_4_customer_unschedulable_unchanged():
    print("\n═══ TEST 4: Customer channel unchanged for UNSCHEDULABLE ═══")
    n, state = fresh_notifier()

    posted = []
    n._post_to_slack = AsyncMock(side_effect=lambda msg, webhook_url=None: posted.append(webhook_url) or True)

    r = make_result(Verdict.CRITICAL, [
        make_finding(Severity.CRITICAL, FindingCategory.UNSCHEDULABLE, "ns/wl-pending"),
    ])
    await n.process(r, dry_run=False)

    check(len(posted) == 1, "One post made for unschedulable pods")
    if posted:
        check(posted[0] == n.webhook_url, "Posted to the customer (unchanged) webhook")


# ═══════════════════════════════════════════════════════════════════
# TEST 5: Memory leak stays on customer channel, cadence now hourly
# ═══════════════════════════════════════════════════════════════════
async def test_5_memory_leak_customer_hourly():
    print("\n═══ TEST 5: Memory leak — customer channel, hourly cadence ═══")
    n, state = fresh_notifier()

    route = n._route_for(FindingCategory.MEMORY_LEAK)
    check(route.channel == AlertChannel.CUSTOMER, "Memory leak routed to customer channel (detection/channel unchanged)")
    check(route.cadence_minutes == 60, f"Memory leak cadence is 60 min (got {route.cadence_minutes})")

    posted = []
    n._post_to_slack = AsyncMock(side_effect=lambda msg, webhook_url=None: posted.append(webhook_url) or True)

    r = make_result(Verdict.WARNING, [
        make_finding(Severity.WARNING, FindingCategory.MEMORY_LEAK, "ns/wl-leak"),
    ])
    await n.process(r, dry_run=False)
    check(len(posted) == 1, "First memory-leak finding flushes immediately (never flushed before)")
    if posted:
        check(posted[0] == n.webhook_url, "Memory leak posted to the customer webhook")

    # Second finding within the hour should NOT flush again
    r2 = make_result(Verdict.WARNING, [make_finding(Severity.WARNING, FindingCategory.MEMORY_LEAK, "ns/wl-leak-2")])
    await n.process(r2, dry_run=False)
    check(len(posted) == 1, f"Second memory-leak finding within the hour buffered, not flushed (got {len(posted)} posts)")


# ═══════════════════════════════════════════════════════════════════
# TEST 6: Agent-down routes to the internal channel
# ═══════════════════════════════════════════════════════════════════
async def test_6_agent_routes_internal():
    print("\n═══ TEST 6: Agent down → internal channel ═══")
    n, state = fresh_notifier()

    # Default (legacy) infrastructure still exists for any future unrouted category
    check(n.default_cadence_minutes == 15, f"Default cadence == 15 min (3 cycles × 5 min) (got {n.default_cadence_minutes})")

    agent_route = n._route_for(FindingCategory.AGENT)
    check(agent_route.channel == AlertChannel.INTERNAL, "Agent down routed to internal channel")
    check(agent_route.cadence_minutes == 15, f"Agent down cadence == 15 min (got {agent_route.cadence_minutes})")

    posted = []
    n._post_to_slack = AsyncMock(side_effect=lambda msg, webhook_url=None: posted.append(webhook_url) or True)

    r = make_result(Verdict.CRITICAL, [
        make_finding(Severity.CRITICAL, FindingCategory.AGENT, "castai-agent/castai-agent"),
    ])
    await n.process(r, dry_run=False)
    check(len(posted) == 1, "Agent-down flushes to one internal-channel post")
    if posted:
        check(posted[0] == n.internal_webhook_url, "Posted to the internal webhook")


# ═══════════════════════════════════════════════════════════════════
# TEST 7: Admin alerts (notify_app_error) are completely untouched
# ═══════════════════════════════════════════════════════════════════
async def test_7_admin_alerts_untouched():
    print("\n═══ TEST 7: Admin alerts bypass all routing/buffering ═══")
    n, state = fresh_notifier()

    admin_posted = []
    n._post_to_admin_slack = AsyncMock(side_effect=lambda msg: admin_posted.append(True) or True)

    await n.notify_app_error(
        "collector", "Test error",
        cluster_id="test-12345678",
        cluster_name="test-cluster",
        context="Test context",
        dry_run=False,
    )

    check(len(admin_posted) == 1, "Admin alert posted immediately")
    check(n.buffer_size == 0, "Admin alert never touches any route-group buffer")


# ═══════════════════════════════════════════════════════════════════
# TEST 8: Within-buffer + cross-window dedup (per group)
# ═══════════════════════════════════════════════════════════════════
async def test_8_dedup_within_and_across_windows():
    print("\n═══ TEST 8: Within-buffer + cross-window dedup ═══")
    n, state = fresh_notifier()
    n._post_to_slack = AsyncMock(return_value=True)

    # Same OOMKill finding twice in one cycle-equivalent batch → within-buffer dedup
    r1 = make_result(Verdict.CRITICAL, [make_finding(workload="ns/wl-A")])
    r1b = make_result(Verdict.CRITICAL, [make_finding(workload="ns/wl-A")])
    n._buffer_result(r1)
    n._buffer_result(r1b)
    check(n.buffer_size_for(AlertChannel.INTERNAL, 60) == 1, "Within-buffer dedup collapsed duplicate OOMKill on same workload")

    await n._flush_due_groups(dry_run=False)
    check(n.buffer_size == 0, "Flushed after buffering")

    # Same finding again — should be cross-window deduped (dedup window 30 min)
    r2 = make_result(Verdict.CRITICAL, [make_finding(workload="ns/wl-A")])
    n._buffer_result(r2)
    check(n.buffer_size == 0, "Cross-window dedup rejects the same finding shortly after")

    # A different workload should pass
    r3 = make_result(Verdict.CRITICAL, [make_finding(workload="ns/wl-NEW")])
    n._buffer_result(r3)
    check(n.buffer_size == 1, "Different workload passes cross-window dedup")


# ═══════════════════════════════════════════════════════════════════
# TEST 9: Flush failure preserves buffer + dedup keys; retry succeeds
# ═══════════════════════════════════════════════════════════════════
async def test_9_flush_failure_retry():
    print("\n═══ TEST 9: Flush failure → preserve → retry ═══")
    n, state = fresh_notifier()

    n._post_to_slack = AsyncMock(return_value=False)
    r = make_result(Verdict.CRITICAL, [make_finding(workload="ns/wl-RETRY")])
    await n.process(r, dry_run=False)

    check(n.buffer_size == 1, "Buffer PRESERVED on failed flush")
    key = DedupKey(category="oomkill", workload="ns/wl-RETRY")
    check(state.should_notify(key, 30), "Dedup key NOT recorded after failed flush")

    # Retry with success — should flush immediately since group never
    # successfully flushed before (should_flush_group still True)
    n._post_to_slack = AsyncMock(return_value=True)
    await n._flush_due_groups(dry_run=False)
    check(n.buffer_size == 0, "Buffer CLEARED after successful retry")
    check(not state.should_notify(key, 30), "Dedup key recorded after successful flush")


# ═══════════════════════════════════════════════════════════════════
# TEST 10: --once mode force-flushes all pending groups via flush_all()
# ═══════════════════════════════════════════════════════════════════
async def test_10_flush_all_forces_pending_groups():
    print("\n═══ TEST 10: flush_all() force-flushes regardless of cadence ═══")
    n, state = fresh_notifier()
    n._post_to_slack = AsyncMock(return_value=True)

    # Flush once so the group's cadence timer is fresh (not due again soon)
    r1 = make_result(Verdict.CRITICAL, [make_finding(workload="ns/wl-A")])
    await n.process(r1, dry_run=False)
    check(n.buffer_size == 0, "First flush succeeds immediately (never flushed before)")

    # New finding on a different workload — buffered but not due (cadence=60m)
    r2 = make_result(Verdict.CRITICAL, [make_finding(workload="ns/wl-B")])
    n._buffer_result(r2)
    check(n.has_pending, "Group has pending findings")
    await n._flush_due_groups(dry_run=False)
    check(n.has_pending, "Normal due-check does NOT flush before cadence elapses")

    # flush_all() should force it through regardless
    await n.flush_all(dry_run=False)
    check(not n.has_pending, "flush_all() force-flushed the pending group")


# ═══════════════════════════════════════════════════════════════════
# TEST 11: Daily summary bypasses all routing/buffering
# ═══════════════════════════════════════════════════════════════════
async def test_11_daily_summary_bypass():
    print("\n═══ TEST 11: Daily summary bypasses routing ═══")
    n, state = fresh_notifier()

    daily_posted = []

    async def track_daily(result, dry_run):
        daily_posted.append(True)

    n._post_daily_summary = track_daily

    fake_now = datetime(2026, 6, 8, 8, 2, tzinfo=timezone.utc)
    with patch("watchdog.notifier.datetime") as mock_dt:
        mock_dt.now.return_value = fake_now
        mock_dt.fromisoformat = datetime.fromisoformat
        mock_dt.side_effect = lambda *a, **kw: datetime(*a, **kw)

        r = make_result(Verdict.HEALTHY, [])
        await n.process(r, dry_run=True)

    check(len(daily_posted) == 1, f"Daily summary fired immediately (got {len(daily_posted)} calls)")
    check(n.buffer_size == 0, "Buffer still empty (daily summary doesn't add findings)")


# ═══════════════════════════════════════════════════════════════════
# TEST 12: Multi-cluster / multi-notifier isolation
# ═══════════════════════════════════════════════════════════════════
async def test_12_multi_cluster_isolation():
    print("\n═══ TEST 12: Multi-cluster notifier isolation ═══")
    from watchdog.main import Watchdog, _config_for_cluster

    os.environ["WATCHDOG_STATE_FILE"] = _test_state_file()
    base = WatchdogConfig()
    cfg_a = _config_for_cluster(base, "aaaa-1111-aaaa", "cluster-A")
    cfg_b = _config_for_cluster(base, "bbbb-2222-bbbb", "cluster-B")

    w_a = Watchdog(cfg_a)
    w_b = Watchdog(cfg_b)
    w_a.notifier._post_to_slack = AsyncMock(return_value=True)
    w_b.notifier._post_to_slack = AsyncMock(return_value=True)

    r_a = make_result(Verdict.CRITICAL, [make_finding(workload="ns/wl-A-only")])
    r_b = make_result(Verdict.WARNING, [make_finding(Severity.WARNING, FindingCategory.AGENT_RESTART, "ns/wl-B-only")])

    w_a.notifier._buffer_result(r_a)
    w_b.notifier._buffer_result(r_b)

    check(w_a.notifier.buffer_size == 1, f"Cluster A buffer == 1 (got {w_a.notifier.buffer_size})")
    check(w_b.notifier.buffer_size == 1, f"Cluster B buffer == 1 (got {w_b.notifier.buffer_size})")

    await w_a.notifier.flush_all(dry_run=False)
    check(w_a.notifier.buffer_size == 0, "Cluster A flushed")
    check(w_b.notifier.buffer_size == 1, f"Cluster B UNAFFECTED (got {w_b.notifier.buffer_size})")

    await w_b.notifier.flush_all(dry_run=False)


# ═══════════════════════════════════════════════════════════════════
# TEST 13: Verdict escalation is tracked per route group
# ═══════════════════════════════════════════════════════════════════
async def test_13_verdict_escalation_per_group():
    print("\n═══ TEST 13: Verdict escalation tracked per group ═══")
    n, state = fresh_notifier()

    # Internal-hourly group: WARNING then CRITICAL
    n._buffer_result(make_result(Verdict.WARNING, [make_finding(Severity.WARNING, FindingCategory.OOMKILL, "ns/wl-1")]))
    check(n._group_verdict["internal:60"] == Verdict.WARNING, "After first: WARNING")

    n._buffer_result(make_result(Verdict.CRITICAL, [make_finding(Severity.CRITICAL, FindingCategory.OOMKILL, "ns/wl-2")]))
    check(n._group_verdict["internal:60"] == Verdict.CRITICAL, "After second: CRITICAL (escalated)")

    # A separate group (customer/15) should be unaffected
    n._buffer_result(make_result(Verdict.WARNING, [make_finding(Severity.WARNING, FindingCategory.UNSCHEDULABLE, "ns/wl-3")]))
    check(n._group_verdict.get("customer:15") == Verdict.WARNING, "Customer group tracked independently of internal group")

    n._post_to_slack = AsyncMock(return_value=True)
    await n.flush_all(dry_run=False)


# ═══════════════════════════════════════════════════════════════════
# TEST 14: Slack block count under limit with a large buffer
# ═══════════════════════════════════════════════════════════════════
async def test_14_slack_block_limits():
    print("\n═══ TEST 14: Slack block count under 50 ═══")
    n, state = fresh_notifier()

    findings = [
        make_finding(Severity.CRITICAL if i < 10 else Severity.WARNING,
                     FindingCategory.OOMKILL, f"ns-{i}/wl-{i}", f"Finding #{i}")
        for i in range(20)
    ]
    r = make_result(Verdict.CRITICAL, findings)
    n._buffer_result(r)
    check(n.buffer_size_for(AlertChannel.INTERNAL, 60) == 20, f"Buffered 20 findings (got {n.buffer_size_for(AlertChannel.INTERNAL, 60)})")

    msg = n._format_message(
        n._group_verdict["internal:60"],
        n._group_summary["internal:60"],
        n._buffers["internal:60"],
        n._group_eval_at["internal:60"],
        cadence_minutes=60,
    )
    blocks = msg.get("blocks", [])
    check(len(blocks) <= 50, f"Block count <= 50 (got {len(blocks)})")

    footer_block = blocks[-1] if blocks else {}
    footer_text = footer_block.get("elements", [{}])[0].get("text", "") if footer_block.get("type") == "context" else ""
    check("60m" in footer_text, f"Footer shows hourly cadence 'Next in 60m': '{footer_text}'")

    n._post_to_slack = AsyncMock(return_value=True)
    await n.flush_all(dry_run=False)


# ═══════════════════════════════════════════════════════════════════
# TEST 15: Customer and internal flushes record digest events
# ═══════════════════════════════════════════════════════════════════
async def test_15_digest_records_customer_and_internal():
    print("\n═══ TEST 15: Digest records customer + internal channel posts ═══")
    ds = fresh_digest_state()
    n, state = fresh_notifier(digest_state=ds)

    posted = []
    n._post_to_slack = AsyncMock(side_effect=lambda msg, webhook_url=None: posted.append(webhook_url) or True)

    r = make_result(Verdict.CRITICAL, [
        make_finding(Severity.CRITICAL, FindingCategory.UNSCHEDULABLE, "ns/wl-pending"),
    ])
    await n.process(r, dry_run=False)
    check(ds.event_count == 1, f"Customer flush recorded 1 digest event (got {ds.event_count})")
    check(ds._state["events"][0].get("channel") == "customer", "Customer event tagged with channel=customer")

    ds2 = fresh_digest_state()
    n2, _ = fresh_notifier(digest_state=ds2)
    n2._post_to_slack = AsyncMock(return_value=True)
    r2 = make_result(Verdict.CRITICAL, [
        make_finding(Severity.CRITICAL, FindingCategory.AGENT, "castai-agent/castai-agent"),
    ])
    await n2.process(r2, dry_run=False)
    check(ds2.event_count == 1, f"Internal flush recorded in digest (got {ds2.event_count})")
    check(ds2._state["events"][0].get("channel") == "internal", "Internal event tagged with channel=internal")


# ═══════════════════════════════════════════════════════════════════
# TEST 16: Digest aggregates by cluster (same workload on 2 clusters)
# ═══════════════════════════════════════════════════════════════════
async def test_16_digest_cross_cluster_sections():
    print("\n═══ TEST 16: Digest — same workload on 2 clusters → 2 sections ═══")
    ds = fresh_digest_state()
    ds.record_customer_post(
        [make_finding(Severity.CRITICAL, FindingCategory.UNSCHEDULABLE, "ns/shared-app")],
        cluster_id="cluster-aaaa-1111",
        cluster_name="prod-east",
    )
    ds.record_customer_post(
        [make_finding(Severity.CRITICAL, FindingCategory.UNSCHEDULABLE, "ns/shared-app")],
        cluster_id="cluster-bbbb-2222",
        cluster_name="prod-west",
    )
    agg = ds.aggregate_for_digest()
    check(agg.cluster_count == 2, f"Two cluster sections (got {agg.cluster_count})")
    check(agg.total_notifications == 2, f"Two notifications total (got {agg.total_notifications})")
    workloads = [
        cat.workloads[0].workload
        for cl in agg.clusters
        for cat in cl.categories
    ]
    check(workloads.count("ns/shared-app") == 2, "Same workload appears under each cluster section")


# ═══════════════════════════════════════════════════════════════════
# TEST 17: Digest collapses repeated posts (times=N within cluster)
# ═══════════════════════════════════════════════════════════════════
async def test_17_digest_times_within_cluster():
    print("\n═══ TEST 17: Digest — same workload/cluster aggregated to times=N ═══")
    ds = fresh_digest_state()
    finding = make_finding(Severity.CRITICAL, FindingCategory.UNSCHEDULABLE, "ns/wl-A")
    for _ in range(3):
        ds.record_customer_post(
            [finding],
            cluster_id="cluster-aaaa-1111",
            cluster_name="prod-east",
        )
    agg = ds.aggregate_for_digest()
    row = agg.clusters[0].categories[0].workloads[0]
    check(row.times == 3, f"times=3 for repeated posts (got {row.times})")
    check(row.workload == "ns/wl-A", "Workload preserved in aggregation")


# ═══════════════════════════════════════════════════════════════════
# TEST 17b: Internal categories labeled in digest aggregation
# ═══════════════════════════════════════════════════════════════════
async def test_17b_digest_internal_category_label():
    print("\n═══ TEST 17b: Internal categories labeled (CAST AI Monitor) ═══")
    ds = fresh_digest_state()
    ds.record_alert_post(
        [make_finding(Severity.WARNING, FindingCategory.OOMKILL, "ns/app")],
        cluster_id="cluster-aaaa-1111",
        cluster_name="prod-east",
        channel="internal",
    )
    ds.record_alert_post(
        [make_finding(Severity.CRITICAL, FindingCategory.UNSCHEDULABLE, "ns/app")],
        cluster_id="cluster-aaaa-1111",
        cluster_name="prod-east",
        channel="customer",
    )
    agg = ds.aggregate_for_digest()
    labels = {cat.label for cat in agg.clusters[0].categories}
    check(
        any("OOMKill" in lbl and "CAST AI Monitor" in lbl for lbl in labels),
        f"Internal category labeled (got {labels})",
    )
    check(
        any(lbl == "Unschedulable Pods" for lbl in labels),
        f"Customer category unlabeled (got {labels})",
    )


# ═══════════════════════════════════════════════════════════════════
# TEST 18: Digest cadence, all-clear, and failed post retry
# ═══════════════════════════════════════════════════════════════════
async def test_18_digest_cadence_and_retry():
    print("\n═══ TEST 18: Digest cadence, all-clear, failed post retry ═══")
    ds = fresh_digest_state()
    os.environ["SLACK_DIGEST_WEBHOOK_URL"] = "https://hooks.slack.com/digest-test"
    n, _ = fresh_notifier(digest_state=ds)

    # Not due yet (anchor just set)
    check(not ds.should_post_digest(360), "Digest not due immediately on first run")

    # Force due by backdating last post
    ds._state["digest_anchor_at"] = "2020-01-01T00:00:00+00:00"
    ds._state["last_digest_posted_at"] = "2020-01-01T00:00:00+00:00"
    ds.save()

    posted = []
    n._post_to_slack_digest_part = AsyncMock(
        side_effect=lambda msg, url: posted.append(msg) or True,
    )
    result = await n.post_customer_digest(ds, dry_run=False)
    check(result, "Digest posted when due")
    check(len(posted) == 1, "One digest Slack post for all-clear window")
    check("All clear" in posted[0].get("text", "") or any(
        "All clear" in str(b) for b in posted[0].get("blocks", [])
    ), "Empty window produces all-clear message")
    check(ds.event_count == 0, "Ledger cleared after successful digest")

    # Record event, fail post, events preserved
    ds.record_customer_post(
        [make_finding(Severity.CRITICAL, FindingCategory.UNSCHEDULABLE, "ns/wl-retry")],
        cluster_id="cluster-aaaa-1111",
        cluster_name="prod-east",
    )
    ds._state["last_digest_posted_at"] = "2020-01-01T00:00:00+00:00"
    ds.save()
    n._post_to_slack_digest_part = AsyncMock(return_value=False)
    await n.post_customer_digest(ds, dry_run=False)
    check(ds.event_count == 1, "Failed digest preserves ledger events")


# ═══════════════════════════════════════════════════════════════════
# TEST 19: Console links use encoded query params (Slack-safe)
# ═══════════════════════════════════════════════════════════════════
async def test_19_console_links_encoded():
    print("\n═══ TEST 19: Console links encoded for Slack ═══")
    os.environ["WATCHDOG_CLUSTER_ID"] = "83479dcd-da21-46ce-9bcd-e6e7019492a6"
    os.environ["CASTAI_ORG_ID"] = "a31775a4-dfd0-4645-b1af-2e2c2605bbed"
    n, _ = fresh_notifier()

    cluster_url = n._console_link()
    check(
        cluster_url == (
            "https://console.cast.ai/external-clusters/83479dcd-da21-46ce-9bcd-e6e7019492a6"
            "/dashboard?org=a31775a4-dfd0-4645-b1af-2e2c2605bbed"
        ),
        f"Cluster link uses dashboard path (got {cluster_url})",
    )
    check("org=a31775a4" in cluster_url, "Cluster link uses org= query param")
    check("/automation/" not in cluster_url, "Cluster link avoids /automation/ prefix")
    check("organizationId=" not in cluster_url, "Cluster link avoids legacy organizationId param")

    wl_url = n._workload_console_link("777e5487-119f-4542-b37c-11964456300d")
    check(
        wl_url == (
            "https://console.cast.ai/external-clusters/83479dcd-da21-46ce-9bcd-e6e7019492a6"
            "/workload-optimization/workloads/777e5487-119f-4542-b37c-11964456300d"
            "?org=a31775a4-dfd0-4645-b1af-2e2c2605bbed"
        ),
        f"Workload link uses cluster id + workload id + org (got {wl_url})",
    )
    check("/automation/" not in wl_url, "Workload link avoids /automation/ prefix")
    check("rightsizing_chart" not in wl_url, "Workload link omits long chart params")
    check("/dashboard" not in wl_url, "Workload link is not the cluster dashboard")

    finding = make_finding(
        Severity.WARNING,
        FindingCategory.MEMORY_LEAK,
        "monitoring/grafana-dev-us-1-alloy-logs",
        evidence=json.dumps({"woop_id": "777e5487-119f-4542-b37c-11964456300d"}),
    )
    line = n._analysis_line(finding, json.loads(finding.evidence))
    check(line.startswith("• <http"), f"Analysis line uses Slack mrkdwn link (got {line[:60]})")
    check("|monitoring/grafana" in line, "Analysis line includes linked workload label")
    check("/workload-optimization/workloads/777e5487" in line, "Analysis links to workload page")
    check("/dashboard" not in line, "Analysis does not use dashboard URL")

    no_id = make_finding(
        Severity.WARNING,
        FindingCategory.MEMORY_LEAK,
        "airbyte/replication-job-262-attempt-0",
        evidence=json.dumps({}),
    )
    plain = n._analysis_line(no_id, {})
    check(plain.startswith("• `airbyte/"), f"No woop_id → plain backticks (got {plain[:50]})")


# ═══════════════════════════════════════════════════════════════════
# TEST 20: Oversized sections split without breaking Slack links
# ═══════════════════════════════════════════════════════════════════
async def test_20_section_split_avoids_broken_links():
    print("\n═══ TEST 20: Section split preserves mrkdwn links ═══")
    os.environ["WATCHDOG_CLUSTER_ID"] = "4e48ada8-9193-4832-bf79-4eaf086259f9"
    os.environ["CASTAI_ORG_ID"] = "a31775a4-dfd0-4645-b1af-2e2c2605bbed"
    n, _ = fresh_notifier()

    wl_id = "777e5487-119f-4542-b37c-11964456300d"
    wl_link = n._workload_console_link(wl_id)
    causes = [
        f"• <{wl_link}|retool/retool>: Memory request increasing (+97.1%)",
        f"• <{wl_link}|outline/outline>: Memory request increasing (+33.8%)",
        f"• <{wl_link}|airbyte/airbyte-server>: Memory request increasing (+11.7%)",
        f"• <{wl_link}|default/grip-saaspicious>: Memory request increasing (+25.5%)",
        f"• <{wl_link}|argocd/argocd-application-controller>: Memory request increasing (+15.5%)",
        f"• <{wl_link}|data/activities-dbt-worker>: Memory request increasing (+73.0%)",
    ]
    table = "```\n" + ("Workload │ Kind\n" + "x" * 2000) + "\n```"
    section = f"*Memory Leak*\n{table}{n._ANALYSIS_MARKER}" + "\n".join(causes)

    parts = n._section_to_blocks(section)
    check(len(parts) >= 2, f"Oversized section split into {len(parts)} blocks")
    combined = "".join(parts)
    check("<" not in combined or combined.count("<") == combined.count(">"),
          "No unclosed Slack link markers after split")
    check("automation/" not in combined, "No automation prefix in links")
    check(all("…truncated" not in p or p.count("<") == p.count(">") for p in parts),
          "Truncation does not leave broken link syntax")


# ═══════════════════════════════════════════════════════════════════
# TEST 21: Large digest stays within Slack block limits
# ═══════════════════════════════════════════════════════════════════
async def test_21_large_digest_slack_safe():
    print("\n═══ TEST 21: Large digest split across Slack-safe parts ═══")
    from watchdog.digest_state import DigestAggregation, DigestCategorySection, DigestClusterSection, DigestWorkloadRow

    n, _ = fresh_notifier()
    clusters = []
    for c in range(15):
        workloads = [
            DigestWorkloadRow(
                workload=f"ns-{w}/{'workload-name-with-a-long-prefix-' * 3}{w}",
                times=50 - w,
                last_seen="08:00 UTC",
                severity="warning",
            )
            for w in range(40)
        ]
        cat = DigestCategorySection(
            category="memory_leak",
            severity="warning",
            label="Memory Leaks",
            workloads=workloads,
            total_times=sum(w.times for w in workloads),
        )
        clusters.append(DigestClusterSection(
            cluster_id=f"cluster-{c:04d}-aaaa-bbbb-cccc-dddddddddddd",
            cluster_name=f"prod-{c}",
            total_notifications=cat.total_times,
            categories=[cat],
        ))
    agg = DigestAggregation(
        clusters=clusters,
        total_notifications=sum(c.total_notifications for c in clusters),
        cluster_count=len(clusters),
        window_start="02:00 UTC",
        window_end="08:00 UTC",
    )
    messages = [n._sanitize_slack_message(m) for m in n._format_digest_messages(agg)]
    check(len(messages) > 1, f"Large digest split into multiple parts (got {len(messages)})")
    total_section_blocks = 0
    for part_num, msg in enumerate(messages, 1):
        blocks = msg.get("blocks", [])
        check(len(blocks) <= 50, f"Part {part_num} block count {len(blocks)} <= 50")
        for i, block in enumerate(blocks):
            if block.get("type") == "section":
                text = block.get("text", {}).get("text", "")
                check(len(text) <= 3000, f"Part {part_num} section block {i} len {len(text)} <= 3000")
                total_section_blocks += 1
        joined = str(blocks).lower()
        check("truncated" not in joined or "continued" in joined,
              f"Part {part_num} has no digest-truncation footer")
    check(total_section_blocks >= 15, "All cluster sections represented across parts")


# ═══════════════════════════════════════════════════════════════════
# TEST 22: Multi-part digest posts sequentially
# ═══════════════════════════════════════════════════════════════════
async def test_22_digest_multi_part_post():
    print("\n═══ TEST 22: Multi-part digest posts each webhook part ═══")
    from watchdog.digest_state import DigestAggregation, DigestCategorySection, DigestClusterSection, DigestWorkloadRow

    ds = fresh_digest_state()
    os.environ["SLACK_DIGEST_WEBHOOK_URL"] = "https://hooks.slack.com/digest-test"
    n, _ = fresh_notifier(digest_state=ds)

    clusters = []
    for c in range(15):
        workloads = [
            DigestWorkloadRow(
                workload=f"ns-{c}/workload-{w}",
                times=2,
                last_seen="08:00 UTC",
                severity="warning",
            )
            for w in range(25)
        ]
        cat = DigestCategorySection(
            category="memory_leak",
            severity="warning",
            label="Memory Leaks",
            workloads=workloads,
            total_times=sum(w.times for w in workloads),
        )
        clusters.append(DigestClusterSection(
            cluster_id=f"cluster-{c:04d}-aaaa-bbbb-cccc-dddddddddddd",
            cluster_name=f"prod-{c}",
            total_notifications=cat.total_times,
            categories=[cat],
        ))
    large_agg = DigestAggregation(
        clusters=clusters,
        total_notifications=sum(c.total_notifications for c in clusters),
        cluster_count=len(clusters),
        window_start="02:00 UTC",
        window_end="08:00 UTC",
    )
    messages = n._format_digest_messages(large_agg)
    check(len(messages) >= 2, f"Large digest split into >=2 parts (got {len(messages)})")

    ds._state["digest_anchor_at"] = "2020-01-01T00:00:00+00:00"
    ds._state["last_digest_posted_at"] = "2020-01-01T00:00:00+00:00"
    ds.record_customer_post(
        [make_finding(Severity.WARNING, FindingCategory.MEMORY_LEAK, "ns/x")],
        cluster_id="cluster-0000-aaaa-bbbb-cccc-dddddddddddd",
        cluster_name="prod-0",
    )
    ds.save()

    posted = []
    n._post_to_slack_digest_part = AsyncMock(
        side_effect=lambda msg, url: posted.append(msg) or True,
    )
    n._format_digest_messages = lambda _agg: messages
    result = await n.post_customer_digest(ds, dry_run=False)
    check(result, "Multi-part digest completed")
    check(len(posted) == len(messages), f"Posted {len(messages)} part(s) (got {len(posted)})")
    check(ds.event_count == 0, "Ledger cleared after all parts succeed")


# ═══════════════════════════════════════════════════════════════════
# RUNNER
# ═══════════════════════════════════════════════════════════════════
async def main():
    await test_1_disabled_categories_never_buffered()
    await test_2_hourly_internal_group()
    await test_3_quarter_hour_internal_group()
    await test_4_customer_unschedulable_unchanged()
    await test_5_memory_leak_customer_hourly()
    await test_6_agent_routes_internal()
    await test_7_admin_alerts_untouched()
    await test_8_dedup_within_and_across_windows()
    await test_9_flush_failure_retry()
    await test_10_flush_all_forces_pending_groups()
    await test_11_daily_summary_bypass()
    await test_12_multi_cluster_isolation()
    await test_13_verdict_escalation_per_group()
    await test_14_slack_block_limits()
    await test_15_digest_records_customer_and_internal()
    await test_16_digest_cross_cluster_sections()
    await test_17_digest_times_within_cluster()
    await test_17b_digest_internal_category_label()
    await test_18_digest_cadence_and_retry()
    await test_19_console_links_encoded()
    await test_20_section_split_avoids_broken_links()
    await test_21_large_digest_slack_safe()
    await test_22_digest_multi_part_post()

    print("\n" + "=" * 60)
    print(f"  RESULTS: {PASS_COUNT} passed, {FAIL_COUNT} failed")
    print("=" * 60)

    if FAILURES:
        print("\n  FAILURES:")
        for f in FAILURES:
            print(f"    ✗ {f}")
        sys.exit(1)
    else:
        print("  ALL TESTS PASSED ✓")
        sys.exit(0)


if __name__ == "__main__":
    asyncio.run(main())

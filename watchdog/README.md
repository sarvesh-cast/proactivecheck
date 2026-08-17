# Cluster Watchdog

Proactive monitoring agent for CAST AI-managed Kubernetes clusters. Runs every 5 minutes, collects cluster state, evaluates anomalies deterministically, and posts actionable findings to Slack.

Silence means healthy — notifications only fire when something needs attention.

## Architecture

Each run executes three phases:

```
Collect → Evaluate → Notify
```

**Collect** — Two-tier data collection with automatic cascade:

- **Tier 1 (MCP):** Calls the CAST AI MCP server (`analyze_snapshot_with_code`, `woop_analyze_with_code`, `woop_get_oom_summary`, `woop_get_workload_resource_ratios`, `loki_query`) for pod health, WOOP recommendations, agent status, and log signals.
- **Tier 2 (Hybrid):** Falls back to snapshot-cli (reads GCS snapshots directly via `--environment`) + lightweight WOOP/OOM public API calls. Used when MCP is unavailable. Supplements with 4 paginated API calls for WOOP enrichment (management map, OOM summary, workload errors, resource ratios).

No kubectl or kubeconfig required — MCP handles auth via JWT/IAP, hybrid tier uses API key or JWT.

**Evaluate** — Detection scenarios run deterministically via threshold-based rules in `_raw_metrics_fallback` (no LLM required). Recommendation-mismatch, data-gap, CrashLoopBackOff, unhealthy-deployment, webhook/exporter-failure, config and other detection are permanently **disabled** (see `DISABLED_CATEGORIES` in `config.py`) — they never run and never notify, on any channel.

**Notify** — Each finding category is routed to a destination channel + notification cadence via `config.AlertRoutingConfig` (see [Alert Routing](#alert-routing--notification-cadence) below), instead of one global batch window. Within a route group, findings are deduplicated within a 30-minute cross-window plus an in-buffer dedup before flush. Slack messages show the finding tables only — the LLM natural-language summary and the per-finding "→" guidance lines are intentionally omitted. Daily summary at 08:00 UTC (customer channel, unaffected by routing). App execution failures post to a separate admin Slack channel, also unaffected by routing.

## Detection Scenarios

| # | Scenario | Signal | Cadence / Channel |
|---|----------|--------|--------------------|
| 1 | OOMKill spiral | Cross-snapshot delta rate ≥5/h, recency gate (last OOM <1h), window-based count (not total restartCount), minimum count ≥2 | Hourly · internal |
| 2 | ~~Recommendation/actual mismatch~~ | **Disabled** — never evaluated, never notified | — |
| 3 | Unschedulable workloads | Pods Pending >15 min with insufficient resource events, resolved to workload name via ownerRef | 15 min · customer (unchanged) |
| 4 | Agent down | CAST AI agent pod not Running or `agentSnapshotReceivedAt` >10 min stale | 15 min · internal |
| 5 | ~~Data gap / no recommendation~~ | **Disabled** — never evaluated, never notified | — |
| 6 | Memory leak | Memory usage monotonically increasing across 3+ snapshots (>5% growth), filtered against live podList to avoid stale metrics | Hourly · customer (detection unchanged, cadence now hourly) |
| 7 | Absurd recommendation | Cap breach: WOOP recommends/applies >100 GiB memory or >100 CPU cores. Ratio/baseline breach: ≥10× AND absolute value also ≥100 GiB. Skips READ_ONLY/UNMANAGED | Hourly · internal |
| 8 | Agent restart loop | Agent restartCount >3/hour or ExitCode:0 with >5 restarts | 15 min · internal |
| 9 | ~~Webhook / exporter failure~~ | **Disabled** — never evaluated, never notified | — |
| 10 | Cascading scaling | Node or pod count spikes >50% in 30 min without matching deployment | 15 min · internal |
| 11 | Cluster-level OOM trend | Strictly increasing OOMKilled pod count across 3 consecutive snapshots, minimum threshold ≥5 in latest | Hourly · internal (OOMKill category) |
| 12 | ~~CrashLoopBackOff~~ | **Disabled** — never evaluated, never notified | — |
| 13 | ~~Unhealthy deployment~~ | **Disabled** — never evaluated, never notified | — |

### Alert Routing & Notification Cadence

Findings route to one of two Slack webhooks with a per-category cadence, configured in `config.AlertRoutingConfig.build_routes()`:

| Group | Categories | Cadence | Channel |
|-------|-----------|---------|---------|
| CAST AI Monitor (hourly) | OOMKill, absurd recommendation | 60 min | Internal (`SLACK_INTERNAL_WEBHOOK_URL` → `#cs-gripsecurity-internal-alerts`) |
| CAST AI Monitor (15-min) | Agent restart, cascading scaling, agent down | 15 min | Internal |
| Customer Monitor | Unschedulable pods | 15 min (unchanged) | Customer (`SLACK_WEBHOOK_URL`) |
| Memory leak | Memory leak | 60 min (cadence changed only) | Customer (unchanged) |
| Default (legacy) | _(no active category — safety-net fallback for future categories)_ | `WATCHDOG_NOTIFY_BATCH_CYCLES` (default 15 min) | Customer |
| Disabled | Mismatch, data gap, CrashLoop, unhealthy deployment, webhook/exporter failure, config, other | Never evaluated or notified | — |

Each route group buffers and flushes independently — a group only posts once its own cadence has elapsed (`StateManager.should_flush_group`), regardless of other groups' timers. If `SLACK_INTERNAL_WEBHOOK_URL` is unset, internal alerts fall back to the customer webhook (with a warning) rather than being silently dropped. Admin alerts (`notify_app_error`, app execution failures) always bypass routing entirely.

### 6-hour alert digest

When `SLACK_DIGEST_WEBHOOK_URL` is set, the watchdog posts **one consolidated digest every 6 hours** to a separate Slack channel. The digest summarizes **all cluster alerts actually posted** during that window — both customer-facing alerts (`SLACK_WEBHOOK_URL`) and CAST AI Monitor alerts (`SLACK_INTERNAL_WEBHOOK_URL`) — grouped **cluster-first**, then by alert category and workload (with occurrence counts). Internal categories are labeled *(CAST AI Monitor)* in the digest. Real-time alerts to both channels are unchanged. If nothing was triggered in the window, the digest posts an "All clear" message. Large digests are **automatically split into multiple webhook messages** (e.g. `1/2`, `2/2`) so every cluster and workload is included without Slack block-limit truncation.

## Project Structure

```
watchdog/
├── __main__.py          # Entry point (python -m watchdog)
├── main.py              # Orchestrator — CLI parsing, run loop, multi-cluster dispatch
├── config.py            # All configuration dataclasses and thresholds
├── collector.py         # Phase 1: two-tier collection (MCP → Hybrid cascade)
├── evaluator.py         # Phase 2: raw-metrics detection + optional LLM summary
├── notifier.py          # Phase 3: Slack posting with per-category routing, cadence + dedup
├── state.py             # Rolling window, trend detection, staleness eviction, dedup log
├── models.py            # Data models (SnapshotData, Finding, EvaluationResult)
├── mcp_client.py        # MCP Streamable HTTP transport (JSON-RPC 2.0)
├── snapshot_analyzer.py # Tier 2: snapshot-cli wrapper (GCS snapshot reader)
├── snapshot_health.py   # Tier 2: local analysis (pod/node/deployment health from raw snapshot)
└── deploy/
    ├── Dockerfile           # Container image with snapshot-cli binary
    ├── deployment.yaml      # K8s Deployment manifest
    ├── configmap.yaml       # Environment variables
    ├── secret.yaml          # API keys, tokens, webhooks
    ├── pvc.yaml             # Persistent state file storage
    ├── serviceaccount.yaml  # GCS access for snapshot-cli
    ├── pdb.yaml             # Pod disruption budget
    ├── namespace.yaml       # castai-watchdog namespace
    ├── kustomization.yaml   # Kustomize overlay
    ├── proactive-monitor.service  # systemd unit (VM deployment)
    └── VM_SYSTEMD_DEPLOY.md       # VM deployment guide
```

## Setup

### Prerequisites

- Python 3.11+
- CAST AI API credentials (JWT token or API key)
- IAP token for MCP server access (`~/.castai/iap_token.json`)
- LLM API key (CASTAI_API_KEY or LLM_API_KEY)
- Slack incoming webhook URL

### Install dependencies

```bash
pip install -r watchdog/requirements.txt
```

| Package | Used by | Purpose |
|---------|---------|---------|
| `httpx` | mcp_client, collector, notifier | Async HTTP for MCP JSON-RPC, CAST AI API, Slack webhooks |
| `openai` | evaluator | OpenAI-compatible chat completions (any LLM endpoint) |

### Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `CASTAI_JWT_TOKEN` | Yes* | JWT token (auto-loaded from `~/.castai/credentials.json`) |
| `CASTAI_API_KEY` | Yes* | Alternative: CAST AI API key (preferred — no expiry) |
| `CASTAI_ORG_ID` | Yes | Organization UUID |
| `CASTAI_MCP_URL` | Tier 1 | MCP endpoint, e.g. `https://castai-mcp.prod-master.cast.ai/mcp` |
| `CASTAI_IAP_TOKEN` | Tier 1 | IAP cookie (auto-loaded from `~/.castai/iap_token.json`) |
| `SNAPSHOT_CLI_PATH` | Tier 2 | Path to snapshot-cli binary (for hybrid fallback) |
| `SNAPSHOT_ENVIRONMENT` | No | Snapshot-cli environment (default: `prod-master`) |
| `SNAPSHOT_FALLBACK_ENABLED` | No | Enable hybrid fallback (default: `true`) |
| `LLM_API_KEY` | No | LLM API key (falls back to `CASTAI_API_KEY`) |
| `LLM_BASE_URL` | No | OpenAI-compatible endpoint (default: `https://llm.kimchi.dev/openai/v1`) |
| `SLACK_WEBHOOK_URL` | Yes | Slack incoming webhook (customer findings channel) |
| `SLACK_INTERNAL_WEBHOOK_URL` | No | Slack webhook for internal-only findings (OOMKill, absurd recommendations, agent restarts, cascading scaling) — `#cs-gripsecurity-internal-alerts`. Falls back to `SLACK_WEBHOOK_URL` if unset |
| `SLACK_ADMIN_WEBHOOK_URL` | No | Slack webhook for app execution failures (admin channel) |
| `SLACK_DIGEST_WEBHOOK_URL` | No | Slack webhook for the 6-hour unified alert digest (quieter channel). If unset, digest is disabled |
| `SLACK_DIGEST_CHANNEL` | No | Label for the digest channel (webhook binds channel server-side) |
| `WATCHDOG_CUSTOMER_DIGEST_CADENCE_MINUTES` | No | Digest interval in minutes (default: `360` = 6 hours) |
| `WATCHDOG_DIGEST_STATE_FILE` | No | Global ledger for digest events (default: `watchdog_digest_state.json`) |
| `WATCHDOG_CLUSTER_ID` | No | Single cluster UUID |
| `WATCHDOG_CLUSTER_IDS` | No | Comma-separated cluster UUIDs (multi-cluster) |
| `WATCHDOG_MODEL` | No | LLM model (default: `minimax-m2.7`) |
| `WATCHDOG_FALLBACK_MODEL` | No | Fallback LLM model if primary fails |
| `WATCHDOG_DRY_RUN` | No | `true` to evaluate without posting to Slack |
| `WATCHDOG_STATE_FILE` | No | State file path (default: `watchdog_state.json`) |
| `WATCHDOG_LOG_LEVEL` | No | `DEBUG` / `INFO` / `WARNING` |
| `WATCHDOG_NOTIFY_BATCH_CYCLES` | No | Default cadence (in cycles) for categories NOT explicitly routed below (default: `3` = 15 min) |
| `WATCHDOG_INTERNAL_HOURLY_CADENCE_MINUTES` | No | Cadence for OOMKill / absurd recommendation (internal channel, default: `60`) |
| `WATCHDOG_INTERNAL_CADENCE_MINUTES` | No | Cadence for agent restarts / cascading scaling (internal channel, default: `15`) |
| `WATCHDOG_CUSTOMER_CADENCE_MINUTES` | No | Cadence for unschedulable pods (customer channel, unchanged, default: `15`) |
| `WATCHDOG_CUSTOMER_MEMORY_LEAK_CADENCE_MINUTES` | No | Cadence for memory leak (customer channel, default: `60`) |
| `SLACK_CHANNEL` | No | Slack channel override (customer webhook) |
| `SLACK_INTERNAL_CHANNEL` | No | Slack channel label for the internal webhook (default: `#cs-gripsecurity-internal-alerts`) |
| `SLACK_DEDUP_MINUTES` | No | Dedup window in minutes (default: `30`) |
| `CASTAI_API_URL` | No | API base URL (default: `https://api.cast.ai`) |

\* One of `CASTAI_JWT_TOKEN` or `CASTAI_API_KEY` is required. Credentials auto-load from `~/.castai/` with prod-master fallback if primary file is missing or expired.

## Usage

```bash
# Continuous loop (every 5 minutes)
python -m watchdog

# Single run
python -m watchdog --once

# Dry-run (evaluate but don't post to Slack)
WATCHDOG_DRY_RUN=true python -m watchdog --once

# ── Per-module test flags ──────────────────────────────

# Collector only — fetch snapshot, print JSON
python -m watchdog --collector-only

# Evaluator only — run LLM against last snapshot in state
python -m watchdog --evaluator-only

# Evaluator with raw-metrics fallback (no LLM)
python -m watchdog --evaluator-only --raw-fallback

# Notifier only — format + post last evaluation
python -m watchdog --notifier-only

# State dump — print rolling window and dedup log
python -m watchdog --state-dump

# Collect + evaluate, skip notify
python -m watchdog --skip-notify --once

# Offline testing with a fixture file
python -m watchdog --evaluator-only --fixture snapshot_fixture.json

# ── Tier testing flags (hybrid flow verification) ─────

# Force a specific collector tier — no cascade
python -m watchdog --collector-only --force-tier=hybrid
python -m watchdog --collector-only --force-tier=mcp

# Print tier diagnostics (which tier ran, timing, field coverage)
python -m watchdog --collector-only --tier-report

# Compare MCP vs hybrid tiers side-by-side
python -m watchdog --compare-tiers

# Full pipeline with tier report
python -m watchdog --once --force-tier=hybrid --tier-report
```

## State Management

The watchdog maintains a rolling window of the last 12 snapshots (1 hour) in `watchdog_state.json`. This enables trend detection across runs:

- **OOMKill escalation** — cross-snapshot delta rate (window-based OOM count, not total restartCount) with recency gating
- **Cluster-level OOM trend** — strictly increasing OOMKilled pod counts across 3+ consecutive snapshots
- **Memory leaks** — monotonically increasing memory across 3+ snapshots with >5% growth
- **Cascading scaling** — node/pod count delta vs. trailing average
- **Agent restart rate** — restartCount diffs between first and last snapshot in window
- **Webhook failure persistence** — recommendation timeouts require 2 consecutive snapshots before alerting
- **Per-category notification cadence** — `last_group_flush` timestamps track when each (channel, cadence) route group last posted, independent of the rolling snapshot window

> Data gap tracking (`data_gap_first_seen`) is still maintained in state for backward compatibility, but the DATA_GAP finding category is disabled and never generates a notification (see Detection Scenarios above).

Staleness eviction: snapshots older than 2× the rolling window age are automatically evicted to prevent stale data from distorting trends. State file corruption is handled gracefully (reset to empty, log warning). Dedup entries are pruned every cycle (expire after 24 hours).

## How the Evaluator Works

All 12 detection scenarios run deterministically via `_raw_metrics_fallback` using threshold-based rules from `config.py`. No LLM is required for detection — every scenario is covered by the raw path.

An optional LLM pass (any OpenAI-compatible endpoint) generates a natural-language summary overlaid on the raw findings. The snapshot is compacted before sending — bulk WOOP data (can exceed 10M chars) is stripped to pre-computed findings (~8K chars). If the LLM fails, raw findings still post and an admin alert is sent. Use `--raw-fallback` to skip the LLM entirely.

Findings are enriched with workload metadata: `workload_kind` (Deployment/StatefulSet/DaemonSet) from ownerRef resolution, and `woop_status` (MANAGED/READ_ONLY/UNMANAGED) from the WOOP management map. READ_ONLY and UNMANAGED workloads are skipped for absurd recommendation checks (mismatch and data gap checks are disabled entirely — see below).

### Verdicts

- **HEALTHY** — No actionable findings. Nothing posted to Slack.
- **WARNING** — Non-urgent issues detected (e.g. memory trend, 1-3 agent restarts, recommendation timeout).
- **CRITICAL** — Immediate attention needed (e.g. OOMKill spiral, absurd recommendation, agent down).

## Data Collection Tiers

### Tier 1: MCP (primary)

Communicates via Streamable HTTP (JSON-RPC 2.0). Authentication uses JWT + IAP cookie headers. The MCP client in `mcp_client.py` handles session initialization, tool discovery, and tool invocation. Some MCP tools reject `organization_id` — the client selectively omits it for those tools.

MCP tools used: `analyze_snapshot_with_code` (pod/node/agent health), `woop_analyze_with_code` (absurd recommendation detection only — mismatch/data-gap detection is disabled), `woop_get_oom_summary`, `woop_get_workload_resource_ratios`, `loki_query` (log signals), `get_cluster_details` (agent heartbeat).

### Tier 2: Hybrid (fallback)

When MCP is unavailable, the collector falls back to snapshot-cli (reads GCS snapshots directly via `--environment`) plus 4 public API calls for WOOP enrichment:

1. `GET /v1/workload-autoscaling/clusters/{id}/workloads` — management map + workload errors (paginated, max_pages=50 for clusters with 4500+ workloads)
2. `GET /v1/workload-autoscaling/clusters/{id}/oom-kills/summary` — OOM kill summary
3. `GET /v1/workload-autoscaling/clusters/{id}/workloads?workload_has_error=true` — workload errors
4. `GET /v1/workload-autoscaling/clusters/{id}/resource-ratios` — limit/request ratios

Local analysis functions in `snapshot_health.py` process raw GCS snapshot data (pods, nodes, deployments, recommendations, pod metrics, events) to produce the same SnapshotData shape as the MCP path.

`_paginated_get` includes retry with exponential backoff (HTTP 429/503 and timeouts, 2 retries per page) and partial-result tolerance — if a page fails after retries, items collected so far are returned rather than raising.

"""Configuration and constants for the Grip Security Cluster Watchdog."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

from .models import FindingCategory


def _load_dotenv() -> None:
    """Load .env file from watchdog/ dir or repo root into os.environ (won't override existing vars)."""
    for candidate in [Path(__file__).parent / ".env", Path.cwd() / ".env"]:
        if candidate.exists():
            for line in candidate.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                key, value = key.strip(), value.strip()
                if not os.environ.get(key):  # don't override existing
                    os.environ[key] = value
            break  # only load the first .env found


_load_dotenv()


def _is_token_expired(data: dict) -> bool:
    """Check if a credential file contains an expired token.

    Looks for common expiry fields: 'expires_at' (epoch), 'expiry' (ISO 8601).
    Returns False (not expired) if no expiry field is found.
    """
    from datetime import datetime, timezone

    expires_at = data.get("expires_at")
    if isinstance(expires_at, (int, float)):
        return datetime.now(timezone.utc).timestamp() > expires_at

    expiry = data.get("expiry", data.get("expires"))
    if isinstance(expiry, str):
        try:
            exp_dt = datetime.fromisoformat(expiry.replace("Z", "+00:00"))
            return datetime.now(timezone.utc) > exp_dt
        except ValueError:
            pass

    return False  # no expiry info — assume valid


def _load_castai_credential(env_var: str, file_path: str, json_key: str) -> str:
    """Load a credential from env var first, then fall back to ~/.castai/ files.

    File resolution order:
      1. env var (if set, used immediately)
      2. ~/.castai/<file_path>  (e.g. credentials.json, iap_token.json)
      3. ~/.castai/<prod-master variant>  (e.g. credentials-prod-master.json)

    Falls through to the prod-master variant if the primary file is missing
    or contains an expired token.
    """
    val = os.getenv(env_var, "")
    if val:
        return val

    castai_dir = Path.home() / ".castai"

    # Build fallback filename: credentials.json → credentials-prod-master.json
    stem = Path(file_path).stem        # e.g. "credentials" or "iap_token"
    suffix = Path(file_path).suffix    # e.g. ".json"
    fallback_path = f"{stem}-prod-master{suffix}"

    for candidate in [file_path, fallback_path]:
        p = castai_dir / candidate
        if not p.exists():
            continue
        try:
            data = json.loads(p.read_text())
        except (json.JSONDecodeError, OSError):
            continue
        if _is_token_expired(data):
            continue  # expired — try next candidate
        token = data.get(json_key, "")
        if token:
            return token

    return ""


@dataclass(frozen=True)
class CastAIConfig:
    """CAST AI API connection settings.

    JWT and IAP tokens are auto-loaded from ~/.castai/ if env vars are not set:
      - ~/.castai/credentials.json  → "token" field → CASTAI_JWT_TOKEN
      - ~/.castai/iap_token.json    → "token" field → CASTAI_IAP_TOKEN

    If the primary file is missing or contains an expired token, falls back to:
      - ~/.castai/credentials-prod-master.json
      - ~/.castai/iap_token-prod-master.json
    """

    api_url: str = field(default_factory=lambda: os.getenv("CASTAI_API_URL", "https://api.cast.ai"))
    api_key: str = field(default_factory=lambda: os.getenv("CASTAI_API_KEY", ""))
    jwt_token: str = field(default_factory=lambda: _load_castai_credential("CASTAI_JWT_TOKEN", "credentials.json", "token"))
    organization_id: str = field(default_factory=lambda: os.getenv("CASTAI_ORG_ID", ""))
    iap_token: str = field(default_factory=lambda: _load_castai_credential("CASTAI_IAP_TOKEN", "iap_token.json", "cookie_value"))
    mcp_url: str = field(default_factory=lambda: os.getenv("CASTAI_MCP_URL", "").strip())
    request_timeout: int = 30  # seconds per API call

    @property
    def uses_api_key(self) -> bool:
        """True when an API key is available (org-scoped, no expiry)."""
        return bool(self.api_key)

    @property
    def auth_headers(self) -> dict[str, str]:
        """Headers for direct CAST AI API calls (hybrid/api tier).

        Always prefers the non-expiring API key over JWT tokens, which
        can silently expire. The MCP client handles its own auth
        separately (JWT/IAP) and does not use this property.
        """
        if self.api_key:
            return {"X-API-Key": self.api_key}
        if self.jwt_token:
            return {"Authorization": f"Bearer {self.jwt_token}"}
        raise RuntimeError("No CAST AI credentials configured (set CASTAI_API_KEY or CASTAI_JWT_TOKEN)")


@dataclass(frozen=True)
class LLMConfig:
    """LLM API settings for the evaluator.

    Supports any OpenAI-compatible endpoint via LLM_BASE_URL.
    Default: CAST AI internal LLM proxy (https://llm.kimchi.dev/openai/v1).
    Auth: uses CASTAI_API_KEY by default, or LLM_API_KEY if set.
    """

    api_key: str = field(default_factory=lambda: os.getenv("LLM_API_KEY", "") or os.getenv("CASTAI_API_KEY", ""))
    base_url: str = field(default_factory=lambda: os.getenv("LLM_BASE_URL", "https://llm.kimchi.dev/openai/v1"))
    model: str = field(default_factory=lambda: os.getenv("WATCHDOG_MODEL", "minimax-m2.7"))
    fallback_model: str = field(default_factory=lambda: os.getenv("WATCHDOG_FALLBACK_MODEL", "minimax-m2.7"))
    max_tokens: int = 4096
    temperature: float = 0.0  # deterministic for consistency


@dataclass(frozen=True)
class SlackConfig:
    """Slack notification settings.

    Three independent webhooks are supported:
      - webhook_url: customer-facing findings (unschedulable pods, memory
        leaks, and any category not explicitly routed elsewhere)
      - internal_webhook_url: internal-only findings (OOMKill, absurd
        recommendations, agent restarts, cascading scaling) — routed to
        internal_channel (label only; Slack incoming webhooks are bound
        to a fixed channel server-side, so the *_WEBHOOK_URL determines
        the actual destination)
      - admin_webhook_url: watchdog app execution failures (unrelated to
        cluster findings; never touched by alert-routing logic)
    """

    webhook_url: str = field(default_factory=lambda: os.getenv("SLACK_WEBHOOK_URL", ""))
    admin_webhook_url: str = field(default_factory=lambda: os.getenv("SLACK_ADMIN_WEBHOOK_URL", ""))
    channel: str = field(default_factory=lambda: os.getenv("SLACK_CHANNEL", ""))
    # Internal alerts channel (CAST AI Monitor): OOMKill, absurd recommendations,
    # agent restarts, cascading scaling. Falls back to the customer webhook
    # (with a warning) if unset, so internal alerts are never silently dropped.
    internal_webhook_url: str = field(default_factory=lambda: os.getenv("SLACK_INTERNAL_WEBHOOK_URL", ""))
    internal_channel: str = field(default_factory=lambda: os.getenv("SLACK_INTERNAL_CHANNEL", "#cs-gripsecurity-internal-alerts"))
    dedup_window_minutes: int = field(default_factory=lambda: int(os.getenv("SLACK_DEDUP_MINUTES", "30")))
    daily_summary_hour_utc: int = field(default_factory=lambda: int(os.getenv("SLACK_DAILY_SUMMARY_HOUR_UTC", "8")))
    # 6-hour digest channel — consolidated summary of alerts posted to the
    # customer proactive channel (SLACK_WEBHOOK_URL). Separate from real-time
    # alerts; does not replace them.
    digest_webhook_url: str = field(default_factory=lambda: os.getenv("SLACK_DIGEST_WEBHOOK_URL", ""))
    digest_channel: str = field(default_factory=lambda: os.getenv("SLACK_DIGEST_CHANNEL", ""))
    customer_digest_cadence_minutes: int = field(
        default_factory=lambda: int(os.getenv("WATCHDOG_CUSTOMER_DIGEST_CADENCE_MINUTES", "360"))
    )


@dataclass(frozen=True)
class ClusterContext:
    """Cluster-specific baseline context for false-positive reduction.

    Configure via environment variables or override in code.
    Must be tuned during the 24-hour dry-run period per cluster.
    """

    cluster_id: str = field(default_factory=lambda: os.getenv(
        "WATCHDOG_CLUSTER_ID", ""
    ))
    # Comma-separated list of cluster IDs for multi-cluster mode.
    # If set, overrides cluster_id. Use "auto" to discover all clusters from org.
    cluster_ids: list[str] = field(default_factory=lambda: [
        cid.strip() for cid in os.getenv("WATCHDOG_CLUSTER_IDS", "").split(",")
        if cid.strip()
    ])
    cluster_name: str = field(default_factory=lambda: os.getenv(
        "WATCHDOG_CLUSTER_NAME", ""
    ))
    namespaces: list[str] = field(
        default_factory=lambda: [
            "cengage", "williamsmullen", "oscarhealth",
            "ensemblehealthpartners", "athenahealth",
        ]
    )
    # Known baseline behaviors (DO NOT flag these as anomalies)
    known_scale_to_zero_workloads: list[str] = field(
        default_factory=lambda: ["aggregator"]
    )
    discovery_puller_memory_range_mb: tuple[int, int] = (800, 1500)
    woop_memory_limit_multiplier: float = 1.5
    woop_recommendation_strategy: str = "Max Usage"
    cni: str = "cilium"  # transient agent-not-ready taints are normal
    uses_keda: bool = True  # rapid replica changes are expected


@dataclass(frozen=True)
class SnapshotConfig:
    """Snapshot-cli configuration for Tier 2 fallback.

    When the MCP server is unavailable, the watchdog can read snapshots
    via the snapshot-cli binary using --environment (internal auth,
    no GCS SA permissions needed on the caller).
    """

    environment: str = field(default_factory=lambda: os.getenv(
        "SNAPSHOT_ENVIRONMENT",
        "prod-master",
    ))
    cli_path: str = field(default_factory=lambda: os.getenv("SNAPSHOT_CLI_PATH", ""))
    enabled: bool = field(default_factory=lambda: os.getenv(
        "SNAPSHOT_FALLBACK_ENABLED", "true"
    ).lower() == "true")


@dataclass(frozen=True)
class Thresholds:
    """Detection thresholds — maps to the classification rules in the design doc."""

    # CRITICAL thresholds
    # OOMKill Spiral: was 3, raised to 5 per request for >5 OOMKills/hour.
    # NOTE: the comparison in evaluator._raw_metrics_fallback is `oom_rate >=
    # oomkill_critical_per_hour`, so this triggers at >=5/hour (not strictly
    # >5, i.e. 6+). Kept the existing `>=` operator rather than changing
    # comparison semantics cluster-wide; see PR description for details.
    oomkill_critical_per_hour: int = 5
    absurd_memory_gib: float = 100.0
    absurd_cpu_cores: int = 100
    pending_pod_minutes: int = 15
    agent_restart_critical_per_hour: int = 3
    agent_restart_count_critical: int = 5
    node_count_spike_pct: float = 50.0

    # ── DISABLED — MISMATCH category (recommendation_mismatch_pct,
    # mismatch_min_memory_gib, mismatch_min_cpu_cores) is never evaluated or
    # notified (see FindingCategory.MISMATCH in DISABLED_CATEGORIES below).
    # Fields kept (unused) for reference / easy re-enable.
    recommendation_mismatch_pct: float = 200.0
    mismatch_min_memory_gib: float = 1.0  # minimum absolute delta to flag mismatch
    mismatch_min_cpu_cores: float = 2.0   # minimum absolute delta to flag mismatch

    # WARNING thresholds
    memory_leak_snapshots: int = 3  # consecutive upward trend
    memory_usage_over_request_ratio: float = 2.0
    agent_restart_warning_per_hour: int = 1
    workload_autoscaler_replicas_expected: int = 2

    # ── DISABLED — DATA_GAP category is never evaluated or notified
    # (see FindingCategory.DATA_GAP in DISABLED_CATEGORIES below).
    data_gap_hours: float = 2.0

    # ── DISABLED — node memory utilization was LLM-prompt-only (never
    # produced an actual finding in the raw-metrics evaluator) and is now
    # fully removed from the LLM classification rules as well.
    node_memory_utilization_pct: float = 90.0

    # Outlier detection (Max Usage strategy vulnerability)
    outlier_median_ratio: float = 10.0


# ── Alert routing: per-category notification cadence + destination ────
#
# Categories NOT listed in ALERT_ROUTES fall back to the "default" route
# (customer channel, cadence derived from WATCHDOG_NOTIFY_BATCH_CYCLES) —
# i.e. unchanged legacy behavior for CRASHLOOP, AGENT, WEBHOOK_FAILURE,
# UNHEALTHY_DEPLOYMENT, CONFIG, OTHER.
#
# Categories in DISABLED_CATEGORIES are never evaluated (evaluator skips
# generating findings for them) and therefore never buffered or notified.

class AlertChannel(str, Enum):
    """Destination Slack webhook for a category of findings."""

    CUSTOMER = "customer"  # existing customer-facing webhook (SLACK_WEBHOOK_URL)
    INTERNAL = "internal"  # #cs-gripsecurity-internal-alerts (SLACK_INTERNAL_WEBHOOK_URL)


@dataclass(frozen=True)
class AlertRoute:
    """Notification cadence + destination channel for a finding category."""

    cadence_minutes: int
    channel: AlertChannel


# Categories fully disabled per requirements — never evaluated, never Slacked,
# on ANY channel. Enforced in evaluator._raw_metrics_fallback (skips finding
# generation) and at the collector level (WOOP analysis no longer computes
# these — see collector.py / snapshot_health.py). The notifier also drops any
# finding in this set as a defensive safety net (see notifier._buffer_result).
DISABLED_CATEGORIES: frozenset[FindingCategory] = frozenset({
    FindingCategory.MISMATCH,
    FindingCategory.DATA_GAP,
    FindingCategory.CRASHLOOP,
    FindingCategory.UNHEALTHY_DEPLOYMENT,
    FindingCategory.WEBHOOK_FAILURE,
    FindingCategory.CONFIG,
    FindingCategory.OTHER,
})


@dataclass(frozen=True)
class AlertRoutingConfig:
    """Env-configurable cadences for the explicit alert routes below.

    Defaults match the requested behavior:
      - CAST AI Monitor (internal, hourly): OOMKill, absurd recommendations
      - CAST AI Monitor (internal, 15-min): agent restarts, cascading scaling,
        agent down
      - Customer Monitor (customer, 15-min): unschedulable pods (unchanged)
      - Customer Monitor (customer, hourly): memory leak (cadence changed,
        detection logic and channel unchanged)
    """

    internal_hourly_minutes: int = field(default_factory=lambda: int(os.getenv("WATCHDOG_INTERNAL_HOURLY_CADENCE_MINUTES", "60")))
    internal_quarter_hour_minutes: int = field(default_factory=lambda: int(os.getenv("WATCHDOG_INTERNAL_CADENCE_MINUTES", "15")))
    customer_quarter_hour_minutes: int = field(default_factory=lambda: int(os.getenv("WATCHDOG_CUSTOMER_CADENCE_MINUTES", "15")))
    customer_hourly_minutes: int = field(default_factory=lambda: int(os.getenv("WATCHDOG_CUSTOMER_MEMORY_LEAK_CADENCE_MINUTES", "60")))

    def build_routes(self) -> dict[FindingCategory, AlertRoute]:
        """Build the category → AlertRoute mapping from configured cadences."""
        return {
            # ── CAST AI Monitor (internal channel) — hourly ──
            FindingCategory.OOMKILL: AlertRoute(self.internal_hourly_minutes, AlertChannel.INTERNAL),
            FindingCategory.ABSURD_RECOMMENDATION: AlertRoute(self.internal_hourly_minutes, AlertChannel.INTERNAL),
            # ── CAST AI Monitor (internal channel) — every 15 min ──
            FindingCategory.AGENT_RESTART: AlertRoute(self.internal_quarter_hour_minutes, AlertChannel.INTERNAL),
            FindingCategory.CASCADING_SCALING: AlertRoute(self.internal_quarter_hour_minutes, AlertChannel.INTERNAL),
            # Agent down — operational, urgent → internal channel at the same
            # 15-min cadence as the other CAST AI Monitor alerts (was
            # previously customer/default). NOTE: webhook/exporter failure is
            # now in DISABLED_CATEGORIES — never evaluated or routed.
            FindingCategory.AGENT: AlertRoute(self.internal_quarter_hour_minutes, AlertChannel.INTERNAL),
            # ── Customer Monitor (customer channel) — unchanged cadence ──
            FindingCategory.UNSCHEDULABLE: AlertRoute(self.customer_quarter_hour_minutes, AlertChannel.CUSTOMER),
            # ── Customer Monitor (customer channel) — cadence now hourly ──
            FindingCategory.MEMORY_LEAK: AlertRoute(self.customer_hourly_minutes, AlertChannel.CUSTOMER),
        }


@dataclass
class WatchdogConfig:
    """Top-level configuration combining all sub-configs."""

    castai: CastAIConfig = field(default_factory=CastAIConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    slack: SlackConfig = field(default_factory=SlackConfig)
    cluster: ClusterContext = field(default_factory=ClusterContext)
    thresholds: Thresholds = field(default_factory=Thresholds)
    snapshot: SnapshotConfig = field(default_factory=SnapshotConfig)
    alert_routing: AlertRoutingConfig = field(default_factory=AlertRoutingConfig)

    run_interval_seconds: int = 300  # 5 minutes
    rolling_window_size: int = 12  # 12 snapshots = 1 hour
    state_file: str = field(default_factory=lambda: os.getenv("WATCHDOG_STATE_FILE", "watchdog_state.json"))
    dry_run: bool = field(default_factory=lambda: os.getenv("WATCHDOG_DRY_RUN", "false").lower() == "true")
    log_level: str = field(default_factory=lambda: os.getenv("WATCHDOG_LOG_LEVEL", "INFO"))

    # Default (legacy) notification cadence for categories NOT explicitly
    # listed in AlertRoutingConfig.build_routes() — e.g. CRASHLOOP, AGENT,
    # WEBHOOK_FAILURE, UNHEALTHY_DEPLOYMENT. Default 3 cycles × 5 min = 15 min,
    # matching pre-existing behavior. Set to 1 to post every cycle.
    notify_batch_cycles: int = field(default_factory=lambda: max(1, int(os.getenv("WATCHDOG_NOTIFY_BATCH_CYCLES", "3"))))
    digest_state_file: str = field(
        default_factory=lambda: os.getenv("WATCHDOG_DIGEST_STATE_FILE", "watchdog_digest_state.json")
    )

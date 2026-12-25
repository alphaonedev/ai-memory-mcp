// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Configuration, constants, status/trip types, and pure formatting helpers
//! for the automated swarm circuit breaker (`#10646 G-01`).

use serde::{Deserialize, Serialize};

/// Structured error code returned on HTTP `429 Too Many Requests` / MCP refusal
/// when the swarm circuit breaker is tripped.
pub const CODE_SWARM_GUARD_TRIPPED: &str = "SWARM_GUARD_TRIPPED";

/// Tracing target for swarm circuit breaker state transitions.
pub const TRACE_TARGET: &str = "swarm.guard";

/// Environment variable overrides for [`SwarmGuardConfig`].
pub const ENV_ENABLED: &str = "AI_MEMORY_SWARM_GUARD_ENABLED";
pub const ENV_WINDOW_SECS: &str = "AI_MEMORY_SWARM_GUARD_WINDOW_SECS";
pub const ENV_MAX_WRITES: &str = "AI_MEMORY_SWARM_GUARD_MAX_WRITES";
pub const ENV_MAX_RECALLS_PER_MEMORY: &str = "AI_MEMORY_SWARM_GUARD_MAX_RECALLS_PER_MEMORY";
pub const ENV_MAX_DISTINCT_READERS: &str = "AI_MEMORY_SWARM_GUARD_MAX_DISTINCT_READERS";
pub const ENV_MAX_CONTRADICTIONS: &str = "AI_MEMORY_SWARM_GUARD_MAX_CONTRADICTIONS";
pub const ENV_MAX_TOKENS: &str = "AI_MEMORY_SWARM_GUARD_MAX_TOKENS";
pub const ENV_COOLDOWN_SECS: &str = "AI_MEMORY_SWARM_GUARD_COOLDOWN_SECS";
pub const ENV_AUTO_RECORD_STOP: &str = "AI_MEMORY_SWARM_GUARD_AUTO_RECORD_STOP";

const DEFAULT_WINDOW_SECS: u64 = 60;
const DEFAULT_MAX_WRITES: usize = 500;
const DEFAULT_MAX_RECALLS_PER_MEMORY: usize = 200;
const DEFAULT_MAX_DISTINCT_READERS: usize = 100;
const DEFAULT_MAX_CONTRADICTIONS: usize = 20;
const DEFAULT_MAX_TOKENS: u64 = 500_000;
const DEFAULT_COOLDOWN_SECS: u64 = 300;

/// Configuration for the automated swarm circuit breaker (`[swarm_guard]` TOML
/// and `AI_MEMORY_SWARM_GUARD_*` environment variables).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default)]
pub struct SwarmGuardConfig {
    /// Master switch. Default `false` for singleton/dev; `true` in
    /// [`Self::enterprise_defaults`].
    pub enabled: bool,
    /// Sliding observation window length in seconds.
    pub window_secs: u64,
    /// Maximum cross-agent writes per namespace within `window_secs`.
    pub max_writes_per_window: usize,
    /// Maximum recalls of a single memory within `window_secs`.
    pub max_recalls_per_memory_window: usize,
    /// Maximum distinct readers recalling a single memory within `window_secs`.
    pub max_distinct_readers_burst: usize,
    /// Maximum contradictions recorded in a namespace within `window_secs`.
    pub max_contradictions_per_window: usize,
    /// Maximum write + recall tokens consumed in a namespace within `window_secs`.
    pub max_tokens_per_window: u64,
    /// Cooldown duration (seconds) before a `Tripped` breaker enters `HalfOpen`.
    pub cooldown_secs: u64,
    /// Optional escalation: when `true`, a trip also engages `record_stop`
    /// where a DB connection is available.
    pub auto_record_stop: bool,
}

impl Default for SwarmGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_secs: DEFAULT_WINDOW_SECS,
            max_writes_per_window: DEFAULT_MAX_WRITES,
            max_recalls_per_memory_window: DEFAULT_MAX_RECALLS_PER_MEMORY,
            max_distinct_readers_burst: DEFAULT_MAX_DISTINCT_READERS,
            max_contradictions_per_window: DEFAULT_MAX_CONTRADICTIONS,
            max_tokens_per_window: DEFAULT_MAX_TOKENS,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
            auto_record_stop: false,
        }
    }
}

impl SwarmGuardConfig {
    /// Protective defaults for `enterprise-federation` / `hive` / `production`
    /// deployments.
    #[must_use]
    pub fn enterprise_defaults() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    /// Build configuration from environment variables layered over [`Self::default`].
    #[must_use]
    pub fn from_env() -> Self {
        Self::resolve(None, crate::security_profile::is_asi_hard())
    }

    /// Resolve configuration with strict `env > TOML > posture` precedence
    /// (`#10830` `STD5-P1-8`):
    /// 1. Base posture default: [`Self::enterprise_defaults`] when `asi_hard`
    ///    is `true`, else [`Self::default`].
    /// 2. Optional `[swarm_guard]` TOML block overlays the base.
    /// 3. Any set `AI_MEMORY_SWARM_GUARD_*` environment variable overrides
    ///    TOML (so `[swarm_guard]` can never clobber
    ///    `AI_MEMORY_SWARM_GUARD_ENABLED=1`).
    #[must_use]
    pub fn resolve(toml_cfg: Option<&Self>, asi_hard: bool) -> Self {
        Self::resolve_with_env(toml_cfg, asi_hard, |k| {
            crate::effective_policy::EffectivePolicy::with_current(|p| {
                p.effective_env(k).map(str::to_owned)
            })
            .unwrap_or_else(|| {
                if k == ENV_ENABLED {
                    std::env::var(ENV_ENABLED).ok()
                } else if k == ENV_WINDOW_SECS {
                    std::env::var(ENV_WINDOW_SECS).ok()
                } else if k == ENV_MAX_WRITES {
                    std::env::var(ENV_MAX_WRITES).ok()
                } else if k == ENV_MAX_RECALLS_PER_MEMORY {
                    std::env::var(ENV_MAX_RECALLS_PER_MEMORY).ok()
                } else if k == ENV_MAX_DISTINCT_READERS {
                    std::env::var(ENV_MAX_DISTINCT_READERS).ok()
                } else if k == ENV_MAX_CONTRADICTIONS {
                    std::env::var(ENV_MAX_CONTRADICTIONS).ok()
                } else if k == ENV_MAX_TOKENS {
                    std::env::var(ENV_MAX_TOKENS).ok()
                } else if k == ENV_COOLDOWN_SECS {
                    std::env::var(ENV_COOLDOWN_SECS).ok()
                } else if k == ENV_AUTO_RECORD_STOP {
                    std::env::var(ENV_AUTO_RECORD_STOP).ok()
                } else {
                    None
                }
            })
        })
    }

    /// Pure env-injected twin of [`Self::resolve`] (zero `std::env` mutation
    /// in unit tests).
    #[must_use]
    pub fn resolve_with_env(
        toml_cfg: Option<&Self>,
        asi_hard: bool,
        get_env: impl Fn(&str) -> Option<String>,
    ) -> Self {
        let mut cfg = toml_cfg.cloned().unwrap_or_else(|| {
            if asi_hard {
                Self::enterprise_defaults()
            } else {
                Self::default()
            }
        });
        if let Some(v) = get_env(ENV_ENABLED) {
            cfg.enabled = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        if let Some(v) = parse_u64_opt(get_env(ENV_WINDOW_SECS)) {
            cfg.window_secs = v.max(1);
        }
        if let Some(v) = parse_usize_opt(get_env(ENV_MAX_WRITES)) {
            cfg.max_writes_per_window = v.max(1);
        }
        if let Some(v) = parse_usize_opt(get_env(ENV_MAX_RECALLS_PER_MEMORY)) {
            cfg.max_recalls_per_memory_window = v.max(1);
        }
        if let Some(v) = parse_usize_opt(get_env(ENV_MAX_DISTINCT_READERS)) {
            cfg.max_distinct_readers_burst = v.max(1);
        }
        if let Some(v) = parse_usize_opt(get_env(ENV_MAX_CONTRADICTIONS)) {
            cfg.max_contradictions_per_window = v.max(1);
        }
        if let Some(v) = parse_u64_opt(get_env(ENV_MAX_TOKENS)) {
            cfg.max_tokens_per_window = v.max(1);
        }
        if let Some(v) = parse_u64_opt(get_env(ENV_COOLDOWN_SECS)) {
            cfg.cooldown_secs = v;
        }
        if let Some(v) = get_env(ENV_AUTO_RECORD_STOP) {
            cfg.auto_record_stop = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        cfg
    }
}

fn parse_u64_opt(raw: Option<String>) -> Option<u64> {
    raw?.trim().parse::<u64>().ok()
}

fn parse_usize_opt(raw: Option<String>) -> Option<usize> {
    raw?.trim().parse::<usize>().ok()
}

/// Specific anomaly sensor that tripped the circuit breaker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TripReason {
    /// Cross-agent write velocity exceeded `max_writes_per_window`.
    WriteBurst { count: usize, limit: usize },
    /// Cumulative token burn exceeded `max_tokens_per_window`.
    TokenBurnVelocity { tokens: u64, limit: u64 },
    /// Single-memory recall fanout exceeded `max_recalls_per_memory_window`.
    RecallFanout {
        memory_id: String,
        recalls: usize,
        limit: usize,
    },
    /// Distinct-reader monoculture convergence exceeded `max_distinct_readers_burst`.
    MonocultureConvergence {
        memory_id: String,
        distinct_readers: usize,
        limit: usize,
    },
    /// Contradiction storm exceeded `max_contradictions_per_window`.
    ContradictionStorm { count: usize, limit: usize },
    /// Tracked namespace table is saturated with active (`Tripped`/`HalfOpen`)
    /// entries and cannot safely track a new namespace (`#10830` `SEC-P1-4`).
    NamespaceCapacityExhausted { tracked: usize, limit: usize },
}

impl TripReason {
    /// Stable short tag for logs, metrics, and audit payloads.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::WriteBurst { .. } => "write_burst",
            Self::TokenBurnVelocity { .. } => "token_burn_velocity",
            Self::RecallFanout { .. } => "recall_fanout",
            Self::MonocultureConvergence { .. } => "monoculture_convergence",
            Self::ContradictionStorm { .. } => "contradiction_storm",
            Self::NamespaceCapacityExhausted { .. } => "namespace_capacity_exhausted",
        }
    }
}

/// Hard cap on simultaneously tracked namespaces in memory (prevents OOM DoS
/// from adversarial unique-namespace floods). `Tripped` and `HalfOpen` entries
/// are never silently evicted.
pub const MAX_TRACKED_NAMESPACES: usize = 4096;

/// Hard cap on simultaneously tracked `memory_id` recall windows per namespace.
pub const MAX_TRACKED_MEMORIES_PER_NS: usize = 4096;

/// Hard cap on per-window event deque length (prevents unbounded deque growth
/// under extreme burst rates before window expiry).
pub const MAX_WINDOW_EVENTS: usize = 8192;

/// Maximum lease duration (seconds) a `HalfOpen` probe may remain in flight
/// before another caller may reclaim the probe slot.
pub const DEFAULT_PROBE_LEASE_SECS: u64 = 30;

/// Snapshot of an active or newly-triggered circuit breaker trip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TripSnapshot {
    pub namespace: String,
    pub reason: TripReason,
    pub triggered_at_secs: u64,
    pub cooldown_until_secs: u64,
    pub root_id: Option<String>,
    pub auto_record_stop: bool,
}

/// Circuit breaker state for a single namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Tripped {
        reason: TripReason,
        triggered_at_secs: u64,
        namespace: String,
        root_id: Option<String>,
        cooldown_until_secs: u64,
    },
    HalfOpen {
        prior_reason: TripReason,
        probe_in_flight: bool,
        probe_started_at_secs: u64,
    },
}

/// Operator-facing status snapshot of the swarm guard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmGuardStatus {
    pub enabled: bool,
    pub tripped_count: usize,
    pub half_open_count: usize,
    pub namespaces: Vec<NamespaceGuardStatus>,
}

/// Per-namespace status entry in [`SwarmGuardStatus`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceGuardStatus {
    pub namespace: String,
    pub state: BreakerState,
    pub window_writes: usize,
    pub window_tokens: u64,
    pub window_contradictions: usize,
}

/// Estimate token count for a text payload (~4 bytes per token, minimum 1).
#[must_use]
pub fn estimate_tokens(text_bytes: usize) -> u64 {
    let bytes = u64::try_from(text_bytes).unwrap_or(u64::MAX);
    bytes.div_ceil(4).max(1)
}

/// Build the JSON error body returned with HTTP `429 Too Many Requests` when
/// a namespace circuit breaker is tripped.
#[must_use]
pub fn tripped_http_error_body(snap: &TripSnapshot) -> serde_json::Value {
    serde_json::json!({
        "error": format!("swarm circuit breaker tripped for namespace '{}'", snap.namespace),
        "code": CODE_SWARM_GUARD_TRIPPED,
        "reason": snap.reason,
        "namespace": snap.namespace,
        "cooldown_until_secs": snap.cooldown_until_secs,
    })
}

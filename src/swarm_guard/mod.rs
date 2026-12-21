// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 G-01 — Automated Swarm Circuit Breakers & LLM-Free Anomaly Sensors.
//!
//! Stops runaway multi-agent cascades ("the $50,000 swarm problem") automatically
//! BEFORE human intervention, using four deterministic, LLM-free sliding-window
//! sensors per namespace / lineage root:
//!
//! 1. **Write-velocity burst** (`max_writes_per_window`): catches 500 agents
//!    hammering shared memory even when every individual agent stays below its
//!    per-agent daily quota.
//! 2. **Token-burn / cost velocity ceiling** (`max_tokens_per_window`): caps
//!    cumulative write + recall token volume per window per namespace.
//! 3. **Recall-fanout & monoculture convergence** (`max_recalls_per_memory_window`,
//!    `max_distinct_readers_burst`): catches a single belief rapidly convincing
//!    a fleet within one window.
//! 4. **Contradiction storm** (`max_contradictions_per_window`): catches rapid
//!    adversarial oscillation / belief wars on a namespace or lineage root.
//!
//! ## State machine
//! `Closed -> Tripped { reason, triggered_at, namespace, root_id, cooldown_until } -> HalfOpen -> Closed`
//!
//! - When `Tripped`, write ingress fails closed (`429 Too Many Requests` on HTTP,
//!   typed refusal on MCP) until either `cooldown_until` elapses (transitioning
//!   to `HalfOpen` for a single probe) or an operator calls [`SwarmGuard::reset`].
//! - Safe by default (`enabled = false` unless configured via `[swarm_guard]`
//!   TOML, `AI_MEMORY_SWARM_GUARD_ENABLED=1`, or [`SwarmGuardConfig::enterprise_defaults`])
//!   so existing single-node/unit-test workloads never trip unexpectedly.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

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
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var(ENV_ENABLED) {
            cfg.enabled = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        if let Some(v) = parse_u64_env(std::env::var(ENV_WINDOW_SECS)) {
            cfg.window_secs = v.max(1);
        }
        if let Some(v) = parse_usize_env(std::env::var(ENV_MAX_WRITES)) {
            cfg.max_writes_per_window = v.max(1);
        }
        if let Some(v) = parse_usize_env(std::env::var(ENV_MAX_RECALLS_PER_MEMORY)) {
            cfg.max_recalls_per_memory_window = v.max(1);
        }
        if let Some(v) = parse_usize_env(std::env::var(ENV_MAX_DISTINCT_READERS)) {
            cfg.max_distinct_readers_burst = v.max(1);
        }
        if let Some(v) = parse_usize_env(std::env::var(ENV_MAX_CONTRADICTIONS)) {
            cfg.max_contradictions_per_window = v.max(1);
        }
        if let Some(v) = parse_u64_env(std::env::var(ENV_MAX_TOKENS)) {
            cfg.max_tokens_per_window = v.max(1);
        }
        if let Some(v) = parse_u64_env(std::env::var(ENV_COOLDOWN_SECS)) {
            cfg.cooldown_secs = v;
        }
        if let Ok(v) = std::env::var(ENV_AUTO_RECORD_STOP) {
            cfg.auto_record_stop = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        cfg
    }
}

fn parse_u64_env(raw: Result<String, std::env::VarError>) -> Option<u64> {
    raw.ok()?.trim().parse::<u64>().ok()
}

fn parse_usize_env(raw: Result<String, std::env::VarError>) -> Option<usize> {
    raw.ok()?.trim().parse::<usize>().ok()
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

#[derive(Default)]
struct NamespaceWindow {
    state: Option<BreakerState>,
    last_activity_secs: u64,
    writes: VecDeque<u64>,
    tokens: VecDeque<(u64, u64)>,
    token_sum: u64,
    contradictions: VecDeque<u64>,
    /// Per-`memory_id` sliding window of `(timestamp_secs, optional_reader_id)`.
    recalls_by_memory: HashMap<String, VecDeque<(u64, Option<String>)>>,
}

impl NamespaceWindow {
    fn breaker_state(&self) -> &BreakerState {
        self.state.as_ref().unwrap_or(&BreakerState::Closed)
    }

    fn is_closed(&self) -> bool {
        matches!(self.breaker_state(), BreakerState::Closed)
    }

    fn is_idle(&self) -> bool {
        self.writes.is_empty()
            && self.tokens.is_empty()
            && self.contradictions.is_empty()
            && self.recalls_by_memory.is_empty()
    }

    fn prune(&mut self, cutoff: u64) {
        while self.writes.front().is_some_and(|&t| t < cutoff) {
            self.writes.pop_front();
        }
        while self.tokens.front().is_some_and(|&(t, _)| t < cutoff) {
            if let Some((_, tok)) = self.tokens.pop_front() {
                self.token_sum = self.token_sum.saturating_sub(tok);
            }
        }
        while self.contradictions.front().is_some_and(|&t| t < cutoff) {
            self.contradictions.pop_front();
        }
        self.recalls_by_memory.retain(|_, q| {
            while q.front().is_some_and(|(t, _)| *t < cutoff) {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    fn push_write(&mut self, now: u64) {
        self.last_activity_secs = now;
        if self.writes.len() >= MAX_WINDOW_EVENTS {
            self.writes.pop_front();
        }
        self.writes.push_back(now);
    }

    fn push_contradiction(&mut self, now: u64) {
        self.last_activity_secs = now;
        if self.contradictions.len() >= MAX_WINDOW_EVENTS {
            self.contradictions.pop_front();
        }
        self.contradictions.push_back(now);
    }

    fn record_tokens(&mut self, now: u64, tokens: u64) -> u64 {
        self.last_activity_secs = now;
        if tokens > 0 {
            if self.tokens.len() >= MAX_WINDOW_EVENTS
                && let Some((_, old_tok)) = self.tokens.pop_front()
            {
                self.token_sum = self.token_sum.saturating_sub(old_tok);
            }
            self.tokens.push_back((now, tokens));
            self.token_sum = self.token_sum.saturating_add(tokens);
        }
        self.token_sum
    }

    fn push_recall(
        &mut self,
        memory_id: &str,
        now: u64,
        reader_id: Option<&str>,
    ) -> (usize, usize) {
        self.last_activity_secs = now;
        if !self.recalls_by_memory.contains_key(memory_id)
            && self.recalls_by_memory.len() >= MAX_TRACKED_MEMORIES_PER_NS
            && let Some(evict_key) = self
                .recalls_by_memory
                .iter()
                .min_by_key(|(_, q)| q.back().map_or(0, |(t, _)| *t))
                .map(|(k, _)| k.clone())
        {
            self.recalls_by_memory.remove(&evict_key);
        }
        let q = self
            .recalls_by_memory
            .entry(memory_id.to_string())
            .or_default();
        if q.len() >= MAX_WINDOW_EVENTS {
            q.pop_front();
        }
        q.push_back((now, reader_id.map(str::to_string)));
        let readers: HashSet<&str> = q
            .iter()
            .filter_map(|(_, r)| r.as_deref())
            .filter(|r| !r.is_empty())
            .collect();
        (q.len(), readers.len())
    }
}

struct GuardInner {
    cfg: SwarmGuardConfig,
    namespaces: HashMap<String, NamespaceWindow>,
}

impl GuardInner {
    fn evict_closed_if_at_cap(&mut self, cutoff: u64) {
        if self.namespaces.len() < MAX_TRACKED_NAMESPACES {
            return;
        }
        for win in self.namespaces.values_mut() {
            if win.is_closed() {
                win.prune(cutoff);
            }
        }
        self.namespaces
            .retain(|_, win| !win.is_closed() || !win.is_idle());
        if self.namespaces.len() >= MAX_TRACKED_NAMESPACES
            && let Some(oldest_closed) = self
                .namespaces
                .iter()
                .filter(|(_, win)| win.is_closed())
                .min_by_key(|(_, win)| win.last_activity_secs)
                .map(|(k, _)| k.clone())
        {
            self.namespaces.remove(&oldest_closed);
        }
    }

    fn get_or_insert_namespace(
        &mut self,
        namespace: &str,
        cutoff: u64,
    ) -> Option<&mut NamespaceWindow> {
        if !self.namespaces.contains_key(namespace) {
            self.evict_closed_if_at_cap(cutoff);
            if self.namespaces.len() >= MAX_TRACKED_NAMESPACES {
                return None;
            }
        }
        Some(self.namespaces.entry(namespace.to_string()).or_default())
    }

    fn sync_state_gauge(&self) {
        let mut max_state: i64 = 0;
        for w in self.namespaces.values() {
            match w.breaker_state() {
                BreakerState::Tripped { .. } => {
                    max_state = 2;
                    break;
                }
                BreakerState::HalfOpen { .. } => {
                    max_state = max_state.max(1);
                }
                BreakerState::Closed => {}
            }
        }
        crate::metrics::set_swarm_guard_state(max_state);
    }

    fn trip(
        &mut self,
        namespace: &str,
        reason: TripReason,
        root_id: Option<String>,
        now: u64,
    ) -> TripSnapshot {
        let cooldown_until_secs = now.saturating_add(self.cfg.cooldown_secs);
        let snap = TripSnapshot {
            namespace: namespace.to_string(),
            reason: reason.clone(),
            triggered_at_secs: now,
            cooldown_until_secs,
            root_id: root_id.clone(),
            auto_record_stop: self.cfg.auto_record_stop,
        };
        let cutoff = now.saturating_sub(self.cfg.window_secs);
        if let Some(entry) = self.get_or_insert_namespace(namespace, cutoff) {
            entry.last_activity_secs = now;
            entry.state = Some(BreakerState::Tripped {
                reason,
                triggered_at_secs: now,
                namespace: namespace.to_string(),
                root_id,
                cooldown_until_secs,
            });
        }
        crate::metrics::inc_swarm_guard_trips();
        self.sync_state_gauge();
        tracing::warn!(
            target: TRACE_TARGET,
            namespace = %snap.namespace,
            reason = snap.reason.tag(),
            root_id = snap.root_id.as_deref().unwrap_or(""),
            cooldown_until_secs = snap.cooldown_until_secs,
            auto_record_stop = snap.auto_record_stop,
            "swarm circuit breaker TRIPPED (#10646 G-01)"
        );
        snap
    }
}

/// RAII guard for a `HalfOpen` probe slot acquired via
/// [`SwarmGuard::acquire_write_probe`].
///
/// If dropped without calling [`Self::disarm`] (for example when a write fails
/// validation, authorization, or storage execution), the `HalfOpen` probe slot
/// is immediately released so the namespace can never permanently wedge.
pub struct ProbeGuard<'a> {
    guard: &'a SwarmGuard,
    namespace: String,
    acquired_half_open: bool,
    disarmed: bool,
}

impl ProbeGuard<'_> {
    /// Mark the write as completed so `Drop` does not release the probe slot.
    pub fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        if self.acquired_half_open && !self.disarmed {
            self.guard.release_half_open_probe(&self.namespace);
        }
    }
}

/// Thread-safe, LLM-free automated swarm circuit breaker.
pub struct SwarmGuard {
    inner: Mutex<GuardInner>,
    test_serial: tokio::sync::Mutex<()>,
}

impl SwarmGuard {
    /// Construct an isolated guard instance with the supplied configuration.
    #[must_use]
    pub fn new(cfg: SwarmGuardConfig) -> Self {
        Self {
            inner: Mutex::new(GuardInner {
                cfg,
                namespaces: HashMap::new(),
            }),
            test_serial: tokio::sync::Mutex::new(()),
        }
    }

    /// Serialize async tests that reconfigure [`global_guard`].
    pub async fn lock_for_test(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.test_serial.lock().await
    }

    /// Replace configuration and clear all in-memory windows/states.
    pub fn reconfigure(&self, cfg: SwarmGuardConfig) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.cfg = cfg;
        guard.namespaces.clear();
        guard.sync_state_gauge();
    }

    /// Current configuration snapshot.
    #[must_use]
    pub fn config(&self) -> SwarmGuardConfig {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cfg
            .clone()
    }

    /// Release an in-flight `HalfOpen` probe slot after a failed write attempt.
    pub fn release_half_open_probe(&self, namespace: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(win) = guard.namespaces.get_mut(namespace)
            && let Some(BreakerState::HalfOpen {
                probe_in_flight, ..
            }) = win.state.as_mut()
        {
            *probe_in_flight = false;
        }
    }

    /// Acquire a write admission guard for `namespace`.
    ///
    /// # Errors
    ///
    /// Returns [`TripSnapshot`] when the breaker is `Tripped` (or a `HalfOpen`
    /// probe is already in flight within its lease).
    pub fn acquire_write_probe(&self, namespace: &str) -> Result<ProbeGuard<'_>, TripSnapshot> {
        self.acquire_write_probe_at(namespace, now_unix_secs())
    }

    /// Deterministic-clock twin of [`Self::acquire_write_probe`].
    ///
    /// # Errors
    ///
    /// Returns [`TripSnapshot`] when the breaker refuses the write.
    pub fn acquire_write_probe_at(
        &self,
        namespace: &str,
        now: u64,
    ) -> Result<ProbeGuard<'_>, TripSnapshot> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.cfg.enabled {
            return Ok(ProbeGuard {
                guard: self,
                namespace: namespace.to_string(),
                acquired_half_open: false,
                disarmed: true,
            });
        }
        let auto_record_stop = guard.cfg.auto_record_stop;
        let Some(win) = guard.namespaces.get_mut(namespace) else {
            return Ok(ProbeGuard {
                guard: self,
                namespace: namespace.to_string(),
                acquired_half_open: false,
                disarmed: true,
            });
        };
        let acquired_half_open = match win.breaker_state().clone() {
            BreakerState::Closed => false,
            BreakerState::Tripped {
                reason,
                triggered_at_secs,
                namespace: ns,
                root_id,
                cooldown_until_secs,
            } => {
                if now >= cooldown_until_secs {
                    win.state = Some(BreakerState::HalfOpen {
                        prior_reason: reason,
                        probe_in_flight: true,
                        probe_started_at_secs: now,
                    });
                    true
                } else {
                    return Err(TripSnapshot {
                        namespace: ns,
                        reason,
                        triggered_at_secs,
                        cooldown_until_secs,
                        root_id,
                        auto_record_stop,
                    });
                }
            }
            BreakerState::HalfOpen {
                prior_reason,
                probe_in_flight,
                probe_started_at_secs,
            } => {
                let lease_expired =
                    now.saturating_sub(probe_started_at_secs) >= DEFAULT_PROBE_LEASE_SECS;
                if probe_in_flight && !lease_expired {
                    return Err(TripSnapshot {
                        namespace: namespace.to_string(),
                        reason: prior_reason,
                        triggered_at_secs: now,
                        cooldown_until_secs: probe_started_at_secs
                            .saturating_add(DEFAULT_PROBE_LEASE_SECS),
                        root_id: None,
                        auto_record_stop,
                    });
                }
                win.state = Some(BreakerState::HalfOpen {
                    prior_reason,
                    probe_in_flight: true,
                    probe_started_at_secs: now,
                });
                true
            }
        };
        if acquired_half_open {
            guard.sync_state_gauge();
        }
        Ok(ProbeGuard {
            guard: self,
            namespace: namespace.to_string(),
            acquired_half_open,
            disarmed: !acquired_half_open,
        })
    }

    /// Check whether a write to `namespace` is permitted right now.
    ///
    /// # Errors
    ///
    /// Returns [`TripSnapshot`] when the breaker is `Tripped` (or a `HalfOpen`
    /// probe is already in flight).
    pub fn check_write_allowed(&self, namespace: &str) -> Result<(), TripSnapshot> {
        self.check_write_allowed_at(namespace, now_unix_secs())
    }

    /// Deterministic-clock twin of [`Self::check_write_allowed`].
    ///
    /// # Errors
    ///
    /// Returns [`TripSnapshot`] when the breaker refuses the write.
    pub fn check_write_allowed_at(&self, namespace: &str, now: u64) -> Result<(), TripSnapshot> {
        let mut probe = self.acquire_write_probe_at(namespace, now)?;
        probe.disarm();
        Ok(())
    }

    /// Record a write to `namespace` with estimated token cost `tokens`.
    /// Returns `Some(TripSnapshot)` if this write tripped the breaker.
    pub fn record_write(&self, namespace: &str, tokens: u64) -> Option<TripSnapshot> {
        self.record_write_at(namespace, tokens, now_unix_secs())
    }

    /// Deterministic-clock twin of [`Self::record_write`].
    pub fn record_write_at(&self, namespace: &str, tokens: u64, now: u64) -> Option<TripSnapshot> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.cfg.enabled {
            return None;
        }
        let cutoff = now.saturating_sub(guard.cfg.window_secs);
        let max_writes = guard.cfg.max_writes_per_window;
        let max_tokens = guard.cfg.max_tokens_per_window;

        let (write_count, token_sum, was_half_open) = {
            let Some(win) = guard.get_or_insert_namespace(namespace, cutoff) else {
                return None;
            };
            win.prune(cutoff);
            win.push_write(now);
            let tsum = win.record_tokens(now, tokens);
            let ho = matches!(win.breaker_state(), BreakerState::HalfOpen { .. });
            (win.writes.len(), tsum, ho)
        };

        if write_count > max_writes {
            return Some(guard.trip(
                namespace,
                TripReason::WriteBurst {
                    count: write_count,
                    limit: max_writes,
                },
                None,
                now,
            ));
        }
        if token_sum > max_tokens {
            return Some(guard.trip(
                namespace,
                TripReason::TokenBurnVelocity {
                    tokens: token_sum,
                    limit: max_tokens,
                },
                None,
                now,
            ));
        }
        if was_half_open {
            if let Some(win) = guard.namespaces.get_mut(namespace) {
                win.state = Some(BreakerState::Closed);
            }
            guard.sync_state_gauge();
        }
        None
    }

    /// Record a recall of `memory_id` in `namespace` by `reader_id` with
    /// estimated token cost `tokens`. Returns `Some(TripSnapshot)` if recall
    /// fanout, monoculture convergence, or token-burn velocity tripped.
    pub fn record_recall(
        &self,
        namespace: &str,
        memory_id: &str,
        reader_id: Option<&str>,
        tokens: u64,
    ) -> Option<TripSnapshot> {
        self.record_recall_at(namespace, memory_id, reader_id, tokens, now_unix_secs())
    }

    /// Deterministic-clock twin of [`Self::record_recall`].
    pub fn record_recall_at(
        &self,
        namespace: &str,
        memory_id: &str,
        reader_id: Option<&str>,
        tokens: u64,
        now: u64,
    ) -> Option<TripSnapshot> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.cfg.enabled {
            return None;
        }
        let cutoff = now.saturating_sub(guard.cfg.window_secs);
        let max_recalls = guard.cfg.max_recalls_per_memory_window;
        let max_readers = guard.cfg.max_distinct_readers_burst;
        let max_tokens = guard.cfg.max_tokens_per_window;

        let (recalls, distinct_readers, token_sum) = {
            let Some(win) = guard.get_or_insert_namespace(namespace, cutoff) else {
                return None;
            };
            win.prune(cutoff);
            let tsum = win.record_tokens(now, tokens);
            let (rec_cnt, reader_cnt) = win.push_recall(memory_id, now, reader_id);
            (rec_cnt, reader_cnt, tsum)
        };

        if distinct_readers > max_readers {
            return Some(guard.trip(
                namespace,
                TripReason::MonocultureConvergence {
                    memory_id: memory_id.to_string(),
                    distinct_readers,
                    limit: max_readers,
                },
                Some(memory_id.to_string()),
                now,
            ));
        }
        if recalls > max_recalls {
            return Some(guard.trip(
                namespace,
                TripReason::RecallFanout {
                    memory_id: memory_id.to_string(),
                    recalls,
                    limit: max_recalls,
                },
                Some(memory_id.to_string()),
                now,
            ));
        }
        if token_sum > max_tokens {
            return Some(guard.trip(
                namespace,
                TripReason::TokenBurnVelocity {
                    tokens: token_sum,
                    limit: max_tokens,
                },
                Some(memory_id.to_string()),
                now,
            ));
        }
        None
    }

    /// Record a contradiction detected/linked in `namespace` (optionally tied
    /// to `root_id`). Returns `Some(TripSnapshot)` if the contradiction-storm
    /// threshold was exceeded.
    pub fn record_contradiction(
        &self,
        namespace: &str,
        root_id: Option<&str>,
    ) -> Option<TripSnapshot> {
        self.record_contradiction_at(namespace, root_id, now_unix_secs())
    }

    /// Deterministic-clock twin of [`Self::record_contradiction`].
    pub fn record_contradiction_at(
        &self,
        namespace: &str,
        root_id: Option<&str>,
        now: u64,
    ) -> Option<TripSnapshot> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.cfg.enabled {
            return None;
        }
        let cutoff = now.saturating_sub(guard.cfg.window_secs);
        let max_contradictions = guard.cfg.max_contradictions_per_window;

        let count = {
            let Some(win) = guard.get_or_insert_namespace(namespace, cutoff) else {
                return None;
            };
            win.prune(cutoff);
            win.push_contradiction(now);
            win.contradictions.len()
        };

        if count > max_contradictions {
            return Some(guard.trip(
                namespace,
                TripReason::ContradictionStorm {
                    count,
                    limit: max_contradictions,
                },
                root_id.map(str::to_string),
                now,
            ));
        }
        None
    }

    /// Operator manual reset: clears `Tripped` / `HalfOpen` state and sliding
    /// windows for `namespace` (or all namespaces when `None`). Returns the
    /// number of namespaces reset.
    pub fn reset(&self, namespace: Option<&str>) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let reset_count = if let Some(ns) = namespace {
            usize::from(guard.namespaces.remove(ns).is_some())
        } else {
            let n = guard.namespaces.len();
            guard.namespaces.clear();
            n
        };
        guard.sync_state_gauge();
        if reset_count > 0 {
            tracing::info!(
                target: TRACE_TARGET,
                namespace = namespace.unwrap_or("*"),
                reset_count,
                "swarm circuit breaker manually reset (#10646 G-01)"
            );
        }
        reset_count
    }

    /// Operator-facing status snapshot across all tracked namespaces.
    #[must_use]
    pub fn status(&self) -> SwarmGuardStatus {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut tripped_count = 0;
        let mut half_open_count = 0;
        let mut namespaces: Vec<NamespaceGuardStatus> = guard
            .namespaces
            .iter()
            .map(|(ns, win)| {
                let state = win.breaker_state().clone();
                match state {
                    BreakerState::Tripped { .. } => tripped_count += 1,
                    BreakerState::HalfOpen { .. } => half_open_count += 1,
                    BreakerState::Closed => {}
                }
                NamespaceGuardStatus {
                    namespace: ns.clone(),
                    state,
                    window_writes: win.writes.len(),
                    window_tokens: win.token_sum,
                    window_contradictions: win.contradictions.len(),
                }
            })
            .collect();
        namespaces.sort_by(|a, b| a.namespace.cmp(&b.namespace));
        SwarmGuardStatus {
            enabled: guard.cfg.enabled,
            tripped_count,
            half_open_count,
            namespaces,
        }
    }
}

/// Process-global swarm circuit breaker (configured from `AI_MEMORY_SWARM_GUARD_*`
/// at first access, or updated at daemon boot via [`SwarmGuard::reconfigure`]).
#[must_use]
pub fn global_guard() -> &'static SwarmGuard {
    static GLOBAL: OnceLock<SwarmGuard> = OnceLock::new();
    GLOBAL.get_or_init(|| SwarmGuard::new(SwarmGuardConfig::from_env()))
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

/// Append a signed `swarm.circuit_breaker.tripped` audit event to SQLite
/// `signed_events`, invoking `actuate_stop` when `snap.auto_record_stop` is
/// armed (best-effort; never leaks memory content or secrets).
///
/// Production SQLite callers use
/// [`crate::storage::swarm_guard_stop::emit_trip_audit_sqlite`], which wires
/// `crate::storage::record_stop::actuate_sqlite` at L3.
pub(crate) fn emit_trip_audit_sqlite_with<E: std::fmt::Display>(
    conn: &rusqlite::Connection,
    snap: &TripSnapshot,
    actuate_stop: impl FnOnce(&rusqlite::Connection) -> Result<(), E>,
) {
    let payload = serde_json::json!({
        "action": "swarm_circuit_breaker_tripped",
        "namespace": snap.namespace,
        "reason": snap.reason,
        "root_id": snap.root_id,
        "triggered_at_secs": snap.triggered_at_secs,
        "cooldown_until_secs": snap.cooldown_until_secs,
    });
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return;
    };
    let event = crate::signed_events::SignedEvent::with_daemon_signature(
        crate::signed_events::payload_hash(&bytes),
        "system:swarm-guard".to_string(),
        crate::signed_events::event_types::SWARM_CIRCUIT_BREAKER_TRIPPED.to_string(),
        chrono::Utc::now().to_rfc3339(),
        None,
    );
    if let Err(e) = crate::signed_events::append_signed_event(conn, &event) {
        tracing::warn!(
            target: TRACE_TARGET,
            namespace = %snap.namespace,
            error = %e,
            "failed to append swarm.circuit_breaker.tripped audit event"
        );
    }
    if snap.auto_record_stop
        && let Err(e) = actuate_stop(conn)
    {
        tracing::warn!(
            target: TRACE_TARGET,
            namespace = %snap.namespace,
            error = %e,
            "failed to engage auto_record_stop on sqlite"
        );
    }
}

/// Emit a structured audit log for a PostgreSQL-path circuit breaker trip
/// (best-effort; never leaks memory content or secrets).
pub fn emit_trip_audit_pg(snap: &TripSnapshot) {
    tracing::warn!(
        target: TRACE_TARGET,
        event_type = crate::signed_events::event_types::SWARM_CIRCUIT_BREAKER_TRIPPED,
        namespace = %snap.namespace,
        reason = snap.reason.tag(),
        root_id = snap.root_id.as_deref().unwrap_or(""),
        cooldown_until_secs = snap.cooldown_until_secs,
        auto_record_stop = snap.auto_record_stop,
        "swarm.circuit_breaker.tripped (postgres path)"
    );
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::swarm_guard_stop::emit_trip_audit_sqlite;

    fn active_cfg() -> SwarmGuardConfig {
        SwarmGuardConfig {
            enabled: true,
            window_secs: 60,
            max_writes_per_window: 3,
            max_recalls_per_memory_window: 3,
            max_distinct_readers_burst: 2,
            max_contradictions_per_window: 2,
            max_tokens_per_window: 1_000,
            cooldown_secs: 10,
            auto_record_stop: false,
        }
    }

    #[test]
    fn disabled_guard_is_noop() {
        let g = SwarmGuard::new(SwarmGuardConfig::default());
        assert!(!g.config().enabled);
        for i in 0..10 {
            assert!(g.check_write_allowed_at("ns/a", 100 + i).is_ok());
            assert!(g.record_write_at("ns/a", 10_000_000, 100 + i).is_none());
            assert!(
                g.record_recall_at("ns/a", "m1", Some("a1"), 10_000_000, 100 + i)
                    .is_none()
            );
            assert!(
                g.record_contradiction_at("ns/a", Some("m1"), 100 + i)
                    .is_none()
            );
        }
        assert_eq!(g.status().tripped_count, 0);
    }

    #[test]
    fn write_burst_trips_cooldown_half_open_and_closes_on_clean_probe() {
        let g = SwarmGuard::new(active_cfg());
        let ns = "ns/burst";
        assert!(g.record_write_at(ns, 10, 100).is_none());
        assert!(g.record_write_at(ns, 10, 101).is_none());
        assert!(g.record_write_at(ns, 10, 102).is_none());
        let trip = g
            .record_write_at(ns, 10, 103)
            .expect("4th write exceeds max_writes=3");
        assert_eq!(trip.reason.tag(), "write_burst");
        assert_eq!(trip.cooldown_until_secs, 113);

        // During cooldown, writes are refused.
        let err = g
            .check_write_allowed_at(ns, 110)
            .expect_err("tripped during cooldown");
        assert_eq!(err.namespace, ns);
        assert_eq!(g.status().tripped_count, 1);

        // After cooldown (t=170, old window pruned), first check enters HalfOpen.
        assert!(g.check_write_allowed_at(ns, 170).is_ok());
        assert_eq!(g.status().half_open_count, 1);
        // Concurrent second write while probe is in flight is refused.
        assert!(g.check_write_allowed_at(ns, 170).is_err());
        // Clean probe write closes the breaker.
        assert!(g.record_write_at(ns, 10, 170).is_none());
        assert_eq!(g.status().tripped_count, 0);
        assert_eq!(g.status().half_open_count, 0);
    }

    #[test]
    fn token_burn_velocity_trips_breaker_and_reset_restores() {
        let g = SwarmGuard::new(active_cfg());
        let ns = "ns/tokens";
        assert!(g.record_write_at(ns, 600, 200).is_none());
        let trip = g
            .record_write_at(ns, 500, 201)
            .expect("1100 tokens > 1000 limit");
        assert_eq!(trip.reason.tag(), "token_burn_velocity");
        assert!(g.check_write_allowed_at(ns, 202).is_err());

        assert_eq!(g.reset(Some(ns)), 1);
        assert!(g.check_write_allowed_at(ns, 202).is_ok());
    }

    #[test]
    fn monoculture_convergence_and_recall_fanout_trip_breaker() {
        let g = SwarmGuard::new(active_cfg());
        // Monoculture: 3 distinct readers > max_distinct_readers_burst=2
        assert!(
            g.record_recall_at("ns/mono", "m-bad", Some("a1"), 10, 300)
                .is_none()
        );
        assert!(
            g.record_recall_at("ns/mono", "m-bad", Some("a2"), 10, 301)
                .is_none()
        );
        let trip = g
            .record_recall_at("ns/mono", "m-bad", Some("a3"), 10, 302)
            .expect("3 distinct readers > 2");
        assert_eq!(trip.reason.tag(), "monoculture_convergence");
        assert_eq!(trip.root_id.as_deref(), Some("m-bad"));

        // Recall fanout: 4 recalls by same reader > max_recalls_per_memory_window=3
        assert!(
            g.record_recall_at("ns/fan", "m-hot", Some("a1"), 10, 300)
                .is_none()
        );
        assert!(
            g.record_recall_at("ns/fan", "m-hot", Some("a1"), 10, 301)
                .is_none()
        );
        assert!(
            g.record_recall_at("ns/fan", "m-hot", Some("a1"), 10, 302)
                .is_none()
        );
        let fan_trip = g
            .record_recall_at("ns/fan", "m-hot", Some("a1"), 10, 303)
            .expect("4 recalls > 3");
        assert_eq!(fan_trip.reason.tag(), "recall_fanout");
    }

    #[test]
    fn contradiction_storm_trips_breaker_and_emits_signed_audit_event() {
        let g = SwarmGuard::new(active_cfg());
        let ns = "ns/storm";
        assert!(g.record_contradiction_at(ns, Some("r1"), 400).is_none());
        assert!(g.record_contradiction_at(ns, Some("r1"), 401).is_none());
        let trip = g
            .record_contradiction_at(ns, Some("r1"), 402)
            .expect("3 contradictions > 2");
        assert_eq!(trip.reason.tag(), "contradiction_storm");

        let dir = tempfile::tempdir().expect("tempdir");
        let conn = crate::db::open(&dir.path().join("sg.db")).expect("open sqlite");
        emit_trip_audit_sqlite(&conn, &trip);
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
                rusqlite::params![crate::signed_events::event_types::SWARM_CIRCUIT_BREAKER_TRIPPED],
                |r| r.get(0),
            )
            .expect("count signed_events");
        assert_eq!(
            count, 1,
            "signed swarm.circuit_breaker.tripped event emitted"
        );
    }

    #[test]
    fn enterprise_defaults_and_token_estimator() {
        let cfg = SwarmGuardConfig::enterprise_defaults();
        assert!(cfg.enabled);
        assert_eq!(estimate_tokens(0), 1);
        assert_eq!(estimate_tokens(400), 100);
    }

    #[test]
    fn bounded_memory_under_adversarial_namespace_and_memory_flood() {
        let g = SwarmGuard::new(active_cfg());
        // Trip one namespace first and verify it is NEVER evicted under flood.
        let tripped_ns = "ns/must-stay-tripped";
        for i in 0..4_u64 {
            let _ = g.record_write_at(tripped_ns, 5, 100 + i);
        }
        assert!(g.check_write_allowed_at(tripped_ns, 104).is_err());

        // Flood > MAX_TRACKED_NAMESPACES unique namespaces.
        for i in 0..(MAX_TRACKED_NAMESPACES + 250) {
            let ns = format!("ns/flood-{i}");
            let _ = g.record_write_at(&ns, 1, 200 + (i as u64));
        }
        let tracked_ns = g.status().namespaces.len();
        assert!(
            tracked_ns <= MAX_TRACKED_NAMESPACES,
            "tracked namespaces ({tracked_ns}) must stay <= {MAX_TRACKED_NAMESPACES}"
        );
        // The tripped namespace must still be present and tripped.
        assert!(
            g.check_write_allowed_at(tripped_ns, 104).is_err(),
            "tripped namespace must never be evicted by closed-namespace flood"
        );

        // Flood > MAX_TRACKED_MEMORIES_PER_NS unique memory IDs in one namespace.
        let hot_ns = "ns/hot-recalls";
        for i in 0..(MAX_TRACKED_MEMORIES_PER_NS + 200) {
            let mid = format!("mem-{i}");
            let _ = g.record_recall_at(hot_ns, &mid, Some("a1"), 1, 500 + (i as u64));
        }
        let guard = g.inner.lock().unwrap_or_else(|e| e.into_inner());
        let win = guard.namespaces.get(hot_ns).expect("hot_ns present");
        assert!(
            win.recalls_by_memory.len() <= MAX_TRACKED_MEMORIES_PER_NS,
            "recalls_by_memory ({}) must stay <= {MAX_TRACKED_MEMORIES_PER_NS}",
            win.recalls_by_memory.len()
        );
    }

    #[test]
    fn half_open_probe_guard_releases_on_failed_write_and_lease_timeout() {
        let g = SwarmGuard::new(active_cfg());
        let ns = "ns/probe-recovery";
        for i in 0..4_u64 {
            let _ = g.record_write_at(ns, 5, 100 + i);
        }
        // Cooldown expires at 113; acquire a probe and drop it WITHOUT disarming
        // (simulating a failed/refused write).
        {
            let _probe = g
                .acquire_write_probe_at(ns, 113)
                .expect("first probe admitted after cooldown");
            // Concurrent second caller is refused while probe is held.
            assert!(g.acquire_write_probe_at(ns, 113).is_err());
        }
        // Probe dropped without disarm -> immediately released; next caller succeeds!
        {
            let mut probe = g
                .acquire_write_probe_at(ns, 114)
                .expect("probe slot must be released after failed write");
            probe.disarm();
        }
        // Simulate a leaked/stalled probe (disarmed without record_write):
        // within lease it blocks, after DEFAULT_PROBE_LEASE_SECS it is reclaimed!
        assert!(g.acquire_write_probe_at(ns, 120).is_err());
        let mut reclaimed = g
            .acquire_write_probe_at(ns, 114 + DEFAULT_PROBE_LEASE_SECS)
            .expect("stalled probe lease must be reclaimed after timeout");
        reclaimed.disarm();
        assert!(g.record_write_at(ns, 5, 200).is_none());
        assert!(g.check_write_allowed_at(ns, 201).is_ok());
    }

    #[test]
    fn auto_record_stop_engages_sqlite_record_stop_on_trip() {
        let mut cfg = active_cfg();
        cfg.auto_record_stop = true;
        let g = SwarmGuard::new(cfg);
        let ns = "ns/auto-stop";
        let mut trip = None;
        for i in 0..4_u64 {
            trip = g.record_write_at(ns, 5, 300 + i);
        }
        let snap = trip.expect("write burst trips");
        assert!(snap.auto_record_stop);

        let dir = tempfile::tempdir().expect("tempdir");
        let conn = crate::db::open(&dir.path().join("autostop.db")).expect("open sqlite");
        emit_trip_audit_sqlite(&conn, &snap);
        let st = crate::storage::record_stop::status_sqlite(&conn).expect("record_stop status");
        assert!(
            st.stopped,
            "auto_record_stop=true must engage sqlite record_stop on trip"
        );
    }
}

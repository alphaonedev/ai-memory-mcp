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

mod config;
pub use config::*;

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
    /// probe is already in flight within its lease, or tracked namespace
    /// capacity is saturated with tripped/half-open slots).
    pub fn acquire_write_probe(&self, namespace: &str) -> Result<ProbeGuard<'_>, TripSnapshot> {
        self.acquire_write_probe_for_batch_at(namespace, 1, now_unix_secs())
    }

    /// Acquire a write admission guard for a bulk write of `batch_count` items
    /// targeting `namespace` (`#10830` `SEC-P1-4`).
    ///
    /// When `namespace` is `Tripped` (past cooldown) or `HalfOpen`, a batch
    /// with `batch_count > 1` is refused fail-closed without consuming the
    /// single-probe slot so bulk writes cannot bypass `HalfOpen` single-probe
    /// admission.
    ///
    /// # Errors
    ///
    /// Returns [`TripSnapshot`] when the breaker refuses the write.
    pub fn acquire_write_probe_for_batch(
        &self,
        namespace: &str,
        batch_count: usize,
    ) -> Result<ProbeGuard<'_>, TripSnapshot> {
        self.acquire_write_probe_for_batch_at(namespace, batch_count, now_unix_secs())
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
        self.acquire_write_probe_for_batch_at(namespace, 1, now)
    }

    /// Deterministic-clock twin of [`Self::acquire_write_probe_for_batch`].
    ///
    /// # Errors
    ///
    /// Returns [`TripSnapshot`] when the breaker refuses the write.
    pub fn acquire_write_probe_for_batch_at(
        &self,
        namespace: &str,
        batch_count: usize,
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
        let cooldown_secs = guard.cfg.cooldown_secs;
        let cutoff = now.saturating_sub(guard.cfg.window_secs);
        if !guard.namespaces.contains_key(namespace) {
            if guard.namespaces.len() >= MAX_TRACKED_NAMESPACES {
                guard.evict_closed_if_at_cap(cutoff);
            }
            if guard.namespaces.len() >= MAX_TRACKED_NAMESPACES {
                // `#10830` (`SEC-P1-4`) — fail closed when every tracked slot
                // is saturated with active `Tripped`/`HalfOpen` breakers.
                let tracked = guard.namespaces.len();
                return Err(TripSnapshot {
                    namespace: namespace.to_string(),
                    reason: TripReason::NamespaceCapacityExhausted {
                        tracked,
                        limit: MAX_TRACKED_NAMESPACES,
                    },
                    triggered_at_secs: now,
                    cooldown_until_secs: now.saturating_add(cooldown_secs),
                    root_id: None,
                    auto_record_stop,
                });
            }
            return Ok(ProbeGuard {
                guard: self,
                namespace: namespace.to_string(),
                acquired_half_open: false,
                disarmed: true,
            });
        }
        let Some(win) = guard.namespaces.get_mut(namespace) else {
            return Ok(ProbeGuard {
                guard: self,
                namespace: namespace.to_string(),
                acquired_half_open: false,
                disarmed: true,
            });
        };
        use ai_memory_core::trust_kernel::swarm_fsm::{
            SwarmAdmission, SwarmFsmState, evaluate_swarm_admission,
        };
        let fsm_state = match win.breaker_state() {
            BreakerState::Closed => SwarmFsmState::Closed,
            BreakerState::Tripped {
                cooldown_until_secs,
                ..
            } => SwarmFsmState::Tripped {
                cooldown_until_secs: *cooldown_until_secs,
            },
            BreakerState::HalfOpen {
                probe_in_flight,
                probe_started_at_secs,
                ..
            } => SwarmFsmState::HalfOpen {
                probe_in_flight: *probe_in_flight,
                probe_started_at_secs: *probe_started_at_secs,
            },
        };
        let acquired_half_open = match (
            win.breaker_state().clone(),
            evaluate_swarm_admission(fsm_state, batch_count, now, DEFAULT_PROBE_LEASE_SECS),
        ) {
            (_, SwarmAdmission::AllowClosed) => false,
            (BreakerState::Tripped { reason, .. }, SwarmAdmission::AllowHalfOpenProbe { .. }) => {
                win.state = Some(BreakerState::HalfOpen {
                    prior_reason: reason,
                    probe_in_flight: true,
                    probe_started_at_secs: now,
                });
                true
            }
            (
                BreakerState::HalfOpen { prior_reason, .. },
                SwarmAdmission::AllowHalfOpenProbe { .. },
            ) => {
                win.state = Some(BreakerState::HalfOpen {
                    prior_reason,
                    probe_in_flight: true,
                    probe_started_at_secs: now,
                });
                true
            }
            (
                BreakerState::Tripped {
                    reason,
                    triggered_at_secs,
                    namespace: ns,
                    root_id,
                    cooldown_until_secs,
                },
                SwarmAdmission::Deny { .. },
            ) => {
                let effective_cooldown = if now >= cooldown_until_secs {
                    now.saturating_add(DEFAULT_PROBE_LEASE_SECS)
                } else {
                    cooldown_until_secs
                };
                return Err(TripSnapshot {
                    namespace: ns,
                    reason,
                    triggered_at_secs,
                    cooldown_until_secs: effective_cooldown,
                    root_id,
                    auto_record_stop,
                });
            }
            (
                BreakerState::HalfOpen { prior_reason, .. },
                SwarmAdmission::Deny { retry_after_secs },
            ) => {
                return Err(TripSnapshot {
                    namespace: namespace.to_string(),
                    reason: prior_reason,
                    triggered_at_secs: now,
                    cooldown_until_secs: retry_after_secs,
                    root_id: None,
                    auto_record_stop,
                });
            }
            (_, SwarmAdmission::AllowHalfOpenProbe { .. } | SwarmAdmission::Deny { .. }) => false,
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
                let tracked = guard.namespaces.len();
                return Some(guard.trip(
                    namespace,
                    TripReason::NamespaceCapacityExhausted {
                        tracked,
                        limit: MAX_TRACKED_NAMESPACES,
                    },
                    None,
                    now,
                ));
            };
            win.prune(cutoff);
            win.push_write(now);
            let tsum = win.record_tokens(now, tokens);
            let ho = matches!(win.breaker_state(), BreakerState::HalfOpen { .. });
            (win.writes.len(), tsum, ho)
        };

        use ai_memory_core::trust_kernel::swarm_fsm::{
            SwarmPostWriteOutcome, SwarmTripTrigger, evaluate_swarm_thresholds,
        };
        match evaluate_swarm_thresholds(
            write_count,
            max_writes,
            token_sum,
            max_tokens,
            0,
            usize::MAX,
            was_half_open,
            now,
            guard.cfg.cooldown_secs,
        ) {
            SwarmPostWriteOutcome::Trip {
                trigger: SwarmTripTrigger::WriteBurst,
                ..
            } => Some(guard.trip(
                namespace,
                TripReason::WriteBurst {
                    count: write_count,
                    limit: max_writes,
                },
                None,
                now,
            )),
            SwarmPostWriteOutcome::Trip {
                trigger: SwarmTripTrigger::TokenBurnVelocity,
                ..
            } => Some(guard.trip(
                namespace,
                TripReason::TokenBurnVelocity {
                    tokens: token_sum,
                    limit: max_tokens,
                },
                None,
                now,
            )),
            SwarmPostWriteOutcome::Trip {
                trigger: SwarmTripTrigger::ContradictionStorm,
                ..
            } => None,
            SwarmPostWriteOutcome::CloseFromHalfOpen => {
                if let Some(win) = guard.namespaces.get_mut(namespace) {
                    win.state = Some(BreakerState::Closed);
                }
                guard.sync_state_gauge();
                None
            }
            SwarmPostWriteOutcome::RemainClosed => None,
        }
    }

    /// `#10830` (`PERF-P2-1`) — batched twin of [`Self::record_recall`]:
    /// records a slice of `(namespace, memory_id, reader_id, tokens)` recall
    /// events under a SINGLE lock acquisition of `self.inner` instead of N
    /// mutex lock/unlock cycles per recall response.
    #[must_use]
    pub fn record_recall_batch(
        &self,
        items: &[(&str, &str, Option<&str>, u64)],
    ) -> Vec<TripSnapshot> {
        self.record_recall_batch_at(items, now_unix_secs())
    }

    /// Deterministic-clock twin of [`Self::record_recall_batch`].
    #[must_use]
    pub fn record_recall_batch_at(
        &self,
        items: &[(&str, &str, Option<&str>, u64)],
        now: u64,
    ) -> Vec<TripSnapshot> {
        if items.is_empty() {
            return Vec::new();
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.cfg.enabled {
            return Vec::new();
        }
        let cutoff = now.saturating_sub(guard.cfg.window_secs);
        let max_recalls = guard.cfg.max_recalls_per_memory_window;
        let max_readers = guard.cfg.max_distinct_readers_burst;
        let max_tokens = guard.cfg.max_tokens_per_window;
        let mut trips = Vec::new();

        for &(namespace, memory_id, reader_id, tokens) in items {
            let (recalls, distinct_readers, token_sum) = {
                let Some(win) = guard.get_or_insert_namespace(namespace, cutoff) else {
                    let tracked = guard.namespaces.len();
                    trips.push(guard.trip(
                        namespace,
                        TripReason::NamespaceCapacityExhausted {
                            tracked,
                            limit: MAX_TRACKED_NAMESPACES,
                        },
                        Some(memory_id.to_string()),
                        now,
                    ));
                    continue;
                };
                win.prune(cutoff);
                let tsum = win.record_tokens(now, tokens);
                let (rec_cnt, reader_cnt) = win.push_recall(memory_id, now, reader_id);
                (rec_cnt, reader_cnt, tsum)
            };

            let token_step = ai_memory_core::trust_kernel::swarm_fsm::evaluate_swarm_thresholds(
                0,
                1,
                token_sum,
                max_tokens,
                0,
                1,
                false,
                now,
                guard.cfg.cooldown_secs,
            );
            if distinct_readers > max_readers {
                trips.push(guard.trip(
                    namespace,
                    TripReason::MonocultureConvergence {
                        memory_id: memory_id.to_string(),
                        distinct_readers,
                        limit: max_readers,
                    },
                    Some(memory_id.to_string()),
                    now,
                ));
            } else if recalls > max_recalls {
                trips.push(guard.trip(
                    namespace,
                    TripReason::RecallFanout {
                        memory_id: memory_id.to_string(),
                        recalls,
                        limit: max_recalls,
                    },
                    Some(memory_id.to_string()),
                    now,
                ));
            } else if matches!(
                token_step,
                ai_memory_core::trust_kernel::swarm_fsm::SwarmPostWriteOutcome::Trip {
                    trigger:
                        ai_memory_core::trust_kernel::swarm_fsm::SwarmTripTrigger::TokenBurnVelocity,
                    ..
                }
            ) {
                trips.push(guard.trip(
                    namespace,
                    TripReason::TokenBurnVelocity {
                        tokens: token_sum,
                        limit: max_tokens,
                    },
                    Some(memory_id.to_string()),
                    now,
                ));
            }
        }
        trips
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
                let tracked = guard.namespaces.len();
                return Some(guard.trip(
                    namespace,
                    TripReason::NamespaceCapacityExhausted {
                        tracked,
                        limit: MAX_TRACKED_NAMESPACES,
                    },
                    Some(memory_id.to_string()),
                    now,
                ));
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
        let step = ai_memory_core::trust_kernel::swarm_fsm::evaluate_swarm_thresholds(
            0,
            usize::MAX,
            token_sum,
            max_tokens,
            0,
            usize::MAX,
            false,
            now,
            guard.cfg.cooldown_secs,
        );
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
        if matches!(
            step,
            ai_memory_core::trust_kernel::swarm_fsm::SwarmPostWriteOutcome::Trip {
                trigger:
                    ai_memory_core::trust_kernel::swarm_fsm::SwarmTripTrigger::TokenBurnVelocity,
                ..
            }
        ) {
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
                let tracked = guard.namespaces.len();
                return Some(guard.trip(
                    namespace,
                    TripReason::NamespaceCapacityExhausted {
                        tracked,
                        limit: MAX_TRACKED_NAMESPACES,
                    },
                    root_id.map(str::to_string),
                    now,
                ));
            };
            win.prune(cutoff);
            win.push_contradiction(now);
            win.contradictions.len()
        };

        let step = ai_memory_core::trust_kernel::swarm_fsm::evaluate_swarm_thresholds(
            0,
            usize::MAX,
            0,
            u64::MAX,
            count,
            max_contradictions,
            false,
            now,
            guard.cfg.cooldown_secs,
        );
        if matches!(
            step,
            ai_memory_core::trust_kernel::swarm_fsm::SwarmPostWriteOutcome::Trip {
                trigger:
                    ai_memory_core::trust_kernel::swarm_fsm::SwarmTripTrigger::ContradictionStorm,
                ..
            }
        ) {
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

/// Append a signed `swarm.circuit_breaker.tripped` audit event to SQLite
/// `signed_events`, invoking `actuate_stop` when `snap.auto_record_stop` is
/// armed (best-effort; never leaks memory content or secrets).
///
/// Production SQLite callers use
/// [`crate::storage::swarm_guard_stop::emit_trip_audit_sqlite`], which wires
/// Actor principal stamped on `swarm.circuit_breaker.tripped` audit events and
/// auto-engaged `record_stop` rows across SQLite and PostgreSQL.
pub const SWARM_GUARD_ACTOR_ID: &str = "system:swarm-guard";

/// Serialize the canonical audit payload for a [`TripSnapshot`] so SQLite and
/// PostgreSQL emit byte-identical `payload_hash` commitments.
///
/// # Errors
///
/// Propagates `serde_json::Error` if serialization fails.
pub fn trip_audit_payload_bytes(snap: &TripSnapshot) -> Result<Vec<u8>, serde_json::Error> {
    let payload = serde_json::json!({
        "action": "swarm_circuit_breaker_tripped",
        "namespace": snap.namespace,
        "reason": snap.reason,
        "root_id": snap.root_id,
        "triggered_at_secs": snap.triggered_at_secs,
        "cooldown_until_secs": snap.cooldown_until_secs,
    });
    serde_json::to_vec(&payload)
}

/// `crate::storage::record_stop::actuate_sqlite` at L3.
pub fn emit_trip_audit_sqlite_with<E: std::fmt::Display>(
    conn: &rusqlite::Connection,
    snap: &TripSnapshot,
    actuate_stop: impl FnOnce(&rusqlite::Connection) -> Result<(), E>,
) {
    let Ok(bytes) = trip_audit_payload_bytes(snap) else {
        return;
    };
    let event = crate::signed_events::with_daemon_signature(
        crate::signed_events::payload_hash(&bytes),
        SWARM_GUARD_ACTOR_ID.to_string(),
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
mod swarm_guard_tests;

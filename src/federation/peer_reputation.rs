// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 2D (`G-14` / `#6049` / `#9099` / `#9150` / `#6162`) —
//! Peer-reputation quarantine weighting, content-hash helper for `#9150`
//! quarantine release binding, and `#6162`/`#9099` federation hardening toggles.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::models::{LifecycleState, Memory};

/// Metadata key recording why a row was quarantined by peer-reputation weighting.
pub const QUARANTINE_REASON_KEY: &str = "quarantine_reason";
/// Quarantine reason stamped when a peer has exceeded the sliding-window violation threshold.
pub const REASON_PEER_REPUTATION_DEGRADED: &str = "peer_reputation_degraded";

/// Env var controlling the sliding-window violation threshold before a peer's
/// subsequent inbound writes are auto-quarantined (`0` disables; default `10`).
pub const ENV_PEER_QUARANTINE_THRESHOLD: &str = "AI_MEMORY_FED_PEER_QUARANTINE_THRESHOLD";
/// Env var controlling the sliding-window duration in seconds (default `3600`).
pub const ENV_PEER_REPUTATION_WINDOW_SECS: &str = "AI_MEMORY_FED_PEER_REPUTATION_WINDOW_SECS";
/// `#6162` — when set to `1`/`true`, disables automatic dequarantine-on-attest
/// so explicit operator release (`operator_dequarantine`) is the sole route out.
pub const ENV_DISABLE_AUTO_DEQUARANTINE: &str = "AI_MEMORY_FED_DISABLE_AUTO_DEQUARANTINE";
/// `#9099` / `#3928` — when set to `1`/`true`, suppresses outbound push
/// replication of `scope = 'private'` rows in `broadcast_store_quorum`.
pub const ENV_SKIP_PRIVATE_PUSH: &str = "AI_MEMORY_FED_SKIP_PRIVATE_PUSH";

/// Default violation threshold per sliding window before peer degradation.
pub const DEFAULT_PEER_QUARANTINE_THRESHOLD: usize = 10;
/// Default sliding window duration (1 hour).
pub const DEFAULT_PEER_REPUTATION_WINDOW_SECS: u64 = 3_600;
/// Hard ceiling on simultaneously tracked peers to prevent spoofed-peer OOM DoS.
pub const MAX_TRACKED_PEERS: usize = 4_096;
/// Hard ceiling on violation timestamps retained per peer.
pub const MAX_VIOLATIONS_PER_PEER: usize = 1_024;

/// Categories of inbound federation security violations tracked per peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViolationKind {
    /// Inbound memory carried a forged or unverifiable write signature (`#9136`).
    ForgedSignature,
    /// Inbound memory lacked valid attribution and was quarantined (`#1948`).
    UnattributedQuarantine,
}

impl ViolationKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForgedSignature => "forged_signature",
            Self::UnattributedQuarantine => "unattributed_quarantine",
        }
    }
}

/// Thread-safe sliding-window per-peer violation tracker.
#[derive(Debug, Default)]
pub struct PeerReputationTracker {
    windows: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl PeerReputationTracker {
    /// Create a fresh tracker (useful for isolated unit/integration tests).
    #[must_use]
    pub fn new() -> Self {
        Self {
            windows: Mutex::new(HashMap::new()),
        }
    }

    fn prune(queue: &mut VecDeque<Instant>, now: Instant, window: Duration) {
        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) > window {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    /// Record a violation for `peer_id` at `now` with `window` and return the
    /// peer's active violation count inside the window. Enforces hard bounds
    /// (`MAX_TRACKED_PEERS`, `MAX_VIOLATIONS_PER_PEER`) and prunes expired
    /// empty entries to prevent spoofed-peer OOM DoS.
    pub fn record_violation_at(
        &self,
        peer_id: &str,
        kind: ViolationKind,
        now: Instant,
        window: Duration,
    ) -> usize {
        self.record_violation_bounded(
            peer_id,
            kind,
            now,
            window,
            MAX_TRACKED_PEERS,
            MAX_VIOLATIONS_PER_PEER,
            configured_threshold(),
        )
    }

    /// Bounded variant allowing tests to exercise peer/deque caps directly.
    #[allow(clippy::too_many_arguments)]
    pub fn record_violation_bounded(
        &self,
        peer_id: &str,
        kind: ViolationKind,
        now: Instant,
        window: Duration,
        max_peers: usize,
        max_per_peer: usize,
        degraded_threshold: usize,
    ) -> usize {
        let key = peer_id.trim();
        if key.is_empty() || max_peers == 0 || max_per_peer == 0 {
            return 0;
        }
        let mut guard = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.contains_key(key) && guard.len() >= max_peers {
            // First reclaim expired entries across all peers.
            guard.retain(|_, q| {
                Self::prune(q, now, window);
                !q.is_empty()
            });
            // If still at capacity, evict the oldest non-degraded peer first
            // (preserving actively degraded peers); fall back to oldest peer.
            if guard.len() >= max_peers {
                let victim = guard
                    .iter()
                    .filter(|(_, q)| degraded_threshold == 0 || q.len() < degraded_threshold)
                    .min_by_key(|(_, q)| q.back().copied())
                    .or_else(|| guard.iter().min_by_key(|(_, q)| q.back().copied()))
                    .map(|(k, _)| k.clone());
                if let Some(v) = victim {
                    guard.remove(&v);
                }
            }
        }
        let queue = guard.entry(key.to_string()).or_default();
        Self::prune(queue, now, window);
        while queue.len() >= max_per_peer {
            queue.pop_front();
        }
        queue.push_back(now);
        let count = queue.len();
        tracing::warn!(
            peer_id = %key,
            violation = %kind.as_str(),
            window_count = count,
            "federation::peer_reputation: recorded peer violation"
        );
        count
    }

    /// Record a violation using the current wall-clock `Instant` and configured window.
    pub fn record_violation(&self, peer_id: &str, kind: ViolationKind) -> usize {
        self.record_violation_at(peer_id, kind, Instant::now(), configured_window())
    }

    /// Active violation count for `peer_id` within `window` at `now`.
    /// Removes expired empty entries so stale peers do not accumulate.
    #[must_use]
    pub fn violation_count_at(&self, peer_id: &str, now: Instant, window: Duration) -> usize {
        let key = peer_id.trim();
        if key.is_empty() {
            return 0;
        }
        let mut guard = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(queue) = guard.get_mut(key) else {
            return 0;
        };
        Self::prune(queue, now, window);
        let count = queue.len();
        if count == 0 {
            guard.remove(key);
        }
        count
    }

    /// Number of peer entries currently retained in memory.
    #[must_use]
    pub fn tracked_peer_count(&self) -> usize {
        self.windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Whether `peer_id` is currently degraded (`count >= threshold` and `threshold > 0`).
    #[must_use]
    pub fn is_peer_degraded_with(
        &self,
        peer_id: &str,
        now: Instant,
        window: Duration,
        threshold: usize,
    ) -> bool {
        if threshold == 0 {
            return false;
        }
        self.violation_count_at(peer_id, now, window) >= threshold
    }

    /// Whether `peer_id` is currently degraded under env-configured threshold & window.
    #[must_use]
    pub fn is_peer_degraded(&self, peer_id: &str) -> bool {
        self.is_peer_degraded_with(
            peer_id,
            Instant::now(),
            configured_window(),
            configured_threshold(),
        )
    }

    /// Clear all recorded violations for `peer_id` (operator remediation).
    /// Returns `true` if the peer had recorded violations.
    pub fn clear_peer(&self, peer_id: &str) -> bool {
        let key = peer_id.trim();
        if key.is_empty() {
            return false;
        }
        let mut guard = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(key).is_some()
    }
}

/// Process-wide peer-reputation tracker used by `/sync/push` receive funnels.
pub fn global_peer_reputation() -> &'static PeerReputationTracker {
    static TRACKER: OnceLock<PeerReputationTracker> = OnceLock::new();
    TRACKER.get_or_init(PeerReputationTracker::new)
}

fn parse_bool_val(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Configured sliding-window violation threshold (`0` disables).
#[must_use]
pub fn configured_threshold() -> usize {
    std::env::var(ENV_PEER_QUARANTINE_THRESHOLD)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_PEER_QUARANTINE_THRESHOLD)
}

/// Configured sliding-window duration.
#[must_use]
pub fn configured_window() -> Duration {
    let secs = std::env::var(ENV_PEER_REPUTATION_WINDOW_SECS)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or(DEFAULT_PEER_REPUTATION_WINDOW_SECS);
    Duration::from_secs(secs)
}

/// `#6162` — whether automatic dequarantine-on-attest is disabled.
#[must_use]
pub fn disable_auto_dequarantine_enabled() -> bool {
    std::env::var(ENV_DISABLE_AUTO_DEQUARANTINE).is_ok_and(|raw| parse_bool_val(&raw))
}

/// `#9099` / `#3928` — whether outbound push of `scope = 'private'` rows is suppressed.
#[must_use]
pub fn skip_private_push_enabled() -> bool {
    std::env::var(ENV_SKIP_PRIVATE_PUSH).is_ok_and(|raw| parse_bool_val(&raw))
}

/// Whether `mem` is `scope = 'private'` (including absent `metadata.scope`,
/// which defaults to private per `#910`).
#[must_use]
pub fn is_private_scope(mem: &Memory) -> bool {
    mem.metadata
        .get("scope")
        .and_then(serde_json::Value::as_str)
        .is_none_or(|s| s.trim().is_empty() || s.trim().eq_ignore_ascii_case("private"))
}

/// Whether `mem` carries a peer-reputation quarantine hold that must NOT be
/// auto-released by `dequarantine_if_verified_unit` (`#6162`).
#[must_use]
pub fn is_peer_reputation_quarantined(mem: &Memory) -> bool {
    mem.metadata
        .get(QUARANTINE_REASON_KEY)
        .and_then(serde_json::Value::as_str)
        == Some(REASON_PEER_REPUTATION_DEGRADED)
}

/// Stamp `mem` as `Quarantined` with `metadata.quarantine_reason = "peer_reputation_degraded"`
/// if `peer_id` is degraded in `tracker`. Returns `true` when stamped.
pub fn apply_peer_reputation_quarantine_with(
    tracker: &PeerReputationTracker,
    mem: &mut Memory,
    peer_id: Option<&str>,
    now: Instant,
    window: Duration,
    threshold: usize,
) -> bool {
    let Some(pid) = peer_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if !tracker.is_peer_degraded_with(pid, now, window, threshold) {
        return false;
    }
    mem.lifecycle_state = LifecycleState::Quarantined;
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert(
            QUARANTINE_REASON_KEY.to_string(),
            serde_json::Value::String(REASON_PEER_REPUTATION_DEGRADED.to_string()),
        );
    }
    true
}

/// Global-tracker wrapper for `/sync/push` receive funnels.
pub fn apply_peer_reputation_quarantine(mem: &mut Memory, peer_id: Option<&str>) -> bool {
    apply_peer_reputation_quarantine_with(
        global_peer_reputation(),
        mem,
        peer_id,
        Instant::now(),
        configured_window(),
        configured_threshold(),
    )
}

/// `#9150` — lowercase hex SHA-256 digest of a memory's `content`, used to bind
/// quarantine release to the exact content the operator reviewed.
#[must_use]
pub fn sha256_content_hex(content: &str) -> String {
    let digest = Sha256::digest(content.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// `#9150` — constant-time case-insensitive comparison of an operator's
/// `expected_content_hash` against the stored row's content SHA-256 hex.
#[must_use]
pub fn content_hash_matches(content: &str, expected_hex: &str) -> bool {
    let actual = sha256_content_hex(content);
    let expected = expected_hex.trim().to_ascii_lowercase();
    bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 Wave 2D (`G-14` / `#6049` / `#9099` / `#9150` / `#6162`) + `#10830`
//! (`STD2-NHI-P1-7`) — Peer-reputation quarantine weighting with:
//! - dual short + long decay windows (burst + slow-drip protection),
//! - durable atomic JSON persistence across daemon restarts,
//! - fail-closed saturation on `MAX_TRACKED_PEERS` (never evicts actively
//!   degraded peers; untracked peers auto-quarantine while capacity is full),
//! - authenticated-peer-only violation attribution (anti-eclipse),
//! - content-hash helper for `#9150` quarantine release binding.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::models::dequarantine::parse_bool_val;
pub use crate::models::dequarantine::{
    ENV_DISABLE_AUTO_DEQUARANTINE, QUARANTINE_REASON_KEY, REASON_PEER_REPUTATION_DEGRADED,
    disable_auto_dequarantine_enabled, is_peer_reputation_quarantined,
};
use crate::models::{LifecycleState, Memory};

/// Env var controlling the sliding-window violation threshold before a peer's
/// subsequent inbound writes are auto-quarantined (`0` disables; default `10`).
pub const ENV_PEER_QUARANTINE_THRESHOLD: &str = "AI_MEMORY_FED_PEER_QUARANTINE_THRESHOLD";
/// Env var controlling the sliding-window duration in seconds (default `3600`).
pub const ENV_PEER_REPUTATION_WINDOW_SECS: &str = "AI_MEMORY_FED_PEER_REPUTATION_WINDOW_SECS";
/// `#9099` / `#3928` — when set to `1`/`true`, suppresses outbound push
/// replication of `scope = 'private'` rows in `broadcast_store_quorum`.
pub const ENV_SKIP_PRIVATE_PUSH: &str = "AI_MEMORY_FED_SKIP_PRIVATE_PUSH";

/// Default short-window violation threshold before peer degradation.
pub const DEFAULT_PEER_QUARANTINE_THRESHOLD: usize = 10;
/// Default short sliding window duration (1 hour).
pub const DEFAULT_PEER_REPUTATION_WINDOW_SECS: u64 = 3_600;
/// `#10830` (`STD2-NHI-P1-7`) — long-window multiplier relative to the short
/// window (24x short window; 24 hours by default) so slow-drip attackers who
/// stay just under the hourly threshold still accumulate into degradation.
pub const LONG_WINDOW_MULTIPLIER: u32 = 24;
/// `#10830` (`STD2-NHI-P1-7`) — long-window threshold multiplier relative to
/// the short threshold (2x short threshold; 20 violations per 24h by default).
pub const LONG_THRESHOLD_MULTIPLIER: usize = 2;
/// Hard ceiling on simultaneously tracked peers to prevent spoofed-peer OOM DoS.
pub const MAX_TRACKED_PEERS: usize = 4_096;
/// Hard ceiling on violation timestamps retained per peer.
pub const MAX_VIOLATIONS_PER_PEER: usize = 1_024;
/// Hard ceiling on persisted `peer_reputation.json` size read from disk (4 MiB).
pub const MAX_PERSIST_BYTES: u64 = 4 * 1024 * 1024;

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

/// On-disk JSON representation of persisted peer violations (`#10830` `STD2-NHI-P1-7`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PersistedReputationState {
    version: u32,
    #[serde(default)]
    saturated_degraded: bool,
    peers: HashMap<String, Vec<u64>>,
}

#[derive(Debug, Clone, Copy)]
enum ViolationStamp {
    /// Recorded in-process: expires against monotonic `now: Instant` (preserving
    /// deterministic `Instant`-based tests) while carrying `unix_secs` for disk.
    Live { mono: Instant, unix_secs: u64 },
    /// Loaded from durable disk state across restart/reboot: expires strictly
    /// against wall-clock `unix_secs` (never `Instant::checked_sub`), so bans
    /// survive host reboots even when uptime < violation age.
    Persisted { unix_secs: u64 },
}

impl ViolationStamp {
    const fn unix_secs(self) -> u64 {
        match self {
            Self::Live { unix_secs, .. } | Self::Persisted { unix_secs } => unix_secs,
        }
    }

    fn age_at(self, now: Instant, loaded_at: Option<(Instant, u64)>) -> Duration {
        match self {
            Self::Live { mono, .. } => now.saturating_duration_since(mono),
            Self::Persisted { unix_secs } => {
                let wall_now = match loaded_at {
                    Some((l_mono, l_unix)) => current_unix_secs().max(
                        l_unix.saturating_add(now.saturating_duration_since(l_mono).as_secs()),
                    ),
                    None => current_unix_secs(),
                };
                Duration::from_secs(wall_now.saturating_sub(unix_secs))
            }
        }
    }
}

#[derive(Debug, Default)]
struct TrackerInner {
    windows: HashMap<String, VecDeque<ViolationStamp>>,
    /// Fail-closed flag set when `max_peers` capacity is completely occupied
    /// by actively degraded peers (`#10830` `STD2-NHI-P1-7`). While set and
    /// capacity remains full of degraded peers, untracked peers (and `None`
    /// peer calls) are treated as degraded rather than evicting a known-bad peer.
    saturated_degraded: bool,
    /// Sticky fail-closed flag set if `peer_reputation.json` is corrupt or
    /// unreadable on load (`#10830` `STD2-NHI-P1-7`). Never silently clears
    /// when `windows` is empty.
    corrupt_fail_closed: bool,
    /// Monotonic + wall-clock anchor captured when durable state was loaded.
    loaded_at: Option<(Instant, u64)>,
    /// Optional durable state file path for crash-safe persistence across
    /// daemon restarts.
    persist_path: Option<PathBuf>,
}

fn quarantine_corrupt_file(path: &std::path::Path, now_unix: u64) {
    let Some(parent) = path.parent() else {
        return;
    };
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("peer_reputation.json");
    let quarantined = parent.join(format!("{stem}.corrupt.{now_unix}"));
    if let Err(e) = std::fs::rename(path, &quarantined) {
        tracing::warn!(
            path = %path.display(),
            quarantined = %quarantined.display(),
            error = %e,
            "federation::peer_reputation: failed to quarantine corrupt state file"
        );
    } else {
        tracing::warn!(
            path = %path.display(),
            quarantined = %quarantined.display(),
            "federation::peer_reputation: quarantined corrupt state file and engaged fail-closed mode"
        );
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn long_window_for(short_window: Duration) -> Duration {
    short_window.saturating_mul(LONG_WINDOW_MULTIPLIER)
}

fn long_threshold_for(short_threshold: usize) -> usize {
    if short_threshold == 0 {
        0
    } else {
        short_threshold.saturating_mul(LONG_THRESHOLD_MULTIPLIER)
    }
}

/// Thread-safe dual-window (short + long decay), durable, fail-closed per-peer
/// violation tracker (`#10830` `STD2-NHI-P1-7`).
#[derive(Debug, Default)]
pub struct PeerReputationTracker {
    inner: Mutex<TrackerInner>,
}

impl PeerReputationTracker {
    /// Create a fresh in-memory tracker (useful for isolated unit/integration tests).
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(TrackerInner::default()),
        }
    }

    /// `#10830` (`STD2-NHI-P1-7`) — open or create a durably backed tracker at
    /// `path`. Any non-expired persisted violations are loaded immediately so
    /// peer degradation survives daemon restarts.
    ///
    /// # Errors
    /// Propagates filesystem / JSON decode errors when `path` exists but is
    /// unreadable or malformed.
    pub fn open_durable(path: PathBuf) -> std::io::Result<Self> {
        let tracker = Self::new();
        tracker.bind_persistence_path_checked(path)?;
        Ok(tracker)
    }

    /// Attach a durable backing path to an existing tracker (e.g. the global
    /// singleton at daemon boot), loading any existing violations from disk.
    /// Best-effort: logs a WARN on I/O failure without panicking.
    pub fn bind_persistence_path(&self, path: PathBuf) {
        if let Err(e) = self.bind_persistence_path_checked(path.clone()) {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "federation::peer_reputation: failed to bind durable persistence path"
            );
        }
    }

    fn bind_persistence_path_checked(&self, path: PathBuf) -> std::io::Result<()> {
        let now_mono = Instant::now();
        let now_unix = current_unix_secs();
        let long_win = long_window_for(configured_window());
        let read_res = ai_memory_security::models::fs_durability::read_regular_nofollow_capped(
            &path,
            MAX_PERSIST_BYTES,
        );
        let loaded = match read_res {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Ok(bytes) => match serde_json::from_slice::<PersistedReputationState>(&bytes) {
                Ok(parsed) if parsed.version == 1 => Some(parsed),
                Ok(parsed) => {
                    quarantine_corrupt_file(&path, now_unix);
                    let mut guard = self
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.persist_path = Some(path);
                    guard.corrupt_fail_closed = true;
                    guard.saturated_degraded = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "unsupported peer_reputation state version {}",
                            parsed.version
                        ),
                    ));
                }
                Err(e) => {
                    quarantine_corrupt_file(&path, now_unix);
                    let mut guard = self
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.persist_path = Some(path);
                    guard.corrupt_fail_closed = true;
                    guard.saturated_degraded = true;
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e));
                }
            },
            Err(e) => {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    quarantine_corrupt_file(&path, now_unix);
                }
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.persist_path = Some(path);
                guard.corrupt_fail_closed = true;
                guard.saturated_degraded = true;
                return Err(e);
            }
        };

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.persist_path = Some(path);
        guard.loaded_at = Some((now_mono, now_unix));
        if let Some(state) = loaded {
            let max_age_secs = long_win.as_secs();
            let mut overflowed = false;
            for (peer, stamps) in state.peers {
                let key = peer.trim().to_string();
                if key.is_empty() {
                    continue;
                }
                if !guard.windows.contains_key(&key) && guard.windows.len() >= MAX_TRACKED_PEERS {
                    overflowed = true;
                    break;
                }
                let q = guard.windows.entry(key.clone()).or_default();
                for ts in stamps {
                    // Evaluate decay strictly from wall-clock `unix_secs`
                    // (never `Instant::checked_sub`) so bans survive host reboots.
                    let age = now_unix.saturating_sub(ts);
                    if age > max_age_secs {
                        continue;
                    }
                    if q.len() < MAX_VIOLATIONS_PER_PEER {
                        q.push_back(ViolationStamp::Persisted { unix_secs: ts });
                    }
                }
                if q.is_empty() {
                    guard.windows.remove(&key);
                }
            }
            let short_win = configured_window();
            let short_thr = configured_threshold();
            let full_degraded = guard.windows.len() >= MAX_TRACKED_PEERS
                && short_thr > 0
                && guard.windows.values().all(|q| {
                    Self::is_queue_degraded(q, now_mono, guard.loaded_at, short_win, short_thr)
                });
            guard.saturated_degraded = state.saturated_degraded || overflowed || full_degraded;
        }
        Ok(())
    }

    fn persist_locked(guard: &TrackerInner) {
        let Some(ref path) = guard.persist_path else {
            return;
        };
        let Some(parent) = path.parent() else {
            return;
        };
        if let Err(e) = std::fs::create_dir_all(parent) {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "federation::peer_reputation: create_dir_all failed"
            );
            return;
        }
        let state = PersistedReputationState {
            version: 1,
            saturated_degraded: guard.saturated_degraded || guard.corrupt_fail_closed,
            peers: guard
                .windows
                .iter()
                .map(|(k, q)| (k.clone(), q.iter().map(|s| s.unix_secs()).collect()))
                .collect(),
        };
        let Ok(bytes) = serde_json::to_vec(&state) else {
            return;
        };
        // Atomic write via sibling temp file in the SAME directory (never /tmp!),
        // hardened with `0o600` + `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`.
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("peer_reputation"),
            uuid::Uuid::new_v4()
        );
        let tmp_path = parent.join(tmp_name);
        let write_res = (|| -> std::io::Result<()> {
            use std::io::Write as _;
            let mut file =
                ai_memory_security::models::fs_durability::open_new_private_io(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp_path, path)?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "federation::peer_reputation: durable persist failed"
            );
        }
    }

    fn prune_long(
        queue: &mut VecDeque<ViolationStamp>,
        now: Instant,
        loaded_at: Option<(Instant, u64)>,
        short_window: Duration,
    ) {
        let long_win = long_window_for(short_window);
        while let Some(front) = queue.front() {
            if front.age_at(now, loaded_at) > long_win {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    fn short_count(
        queue: &VecDeque<ViolationStamp>,
        now: Instant,
        loaded_at: Option<(Instant, u64)>,
        short_window: Duration,
    ) -> usize {
        queue
            .iter()
            .filter(|s| s.age_at(now, loaded_at) <= short_window)
            .count()
    }

    fn is_queue_degraded(
        queue: &VecDeque<ViolationStamp>,
        now: Instant,
        loaded_at: Option<(Instant, u64)>,
        short_window: Duration,
        short_threshold: usize,
    ) -> bool {
        if short_threshold == 0 {
            return false;
        }
        let short_hits = Self::short_count(queue, now, loaded_at, short_window);
        if short_hits >= short_threshold {
            return true;
        }
        let long_thr = long_threshold_for(short_threshold);
        queue.len() >= long_thr
    }

    /// Record a violation for `peer_id` at `now` with `window` and return the
    /// peer's active short-window violation count. Enforces hard bounds
    /// (`MAX_TRACKED_PEERS`, `MAX_VIOLATIONS_PER_PEER`) fail-closed and
    /// persists durably when a backing path is bound.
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

    /// Bounded variant allowing tests to exercise peer/deque caps and
    /// fail-closed saturation directly (`#10830` `STD2-NHI-P1-7`).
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
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let loaded_at = guard.loaded_at;
        if !guard.windows.contains_key(key) && guard.windows.len() >= max_peers {
            // First reclaim entries expired past the long decay window.
            guard.windows.retain(|_, q| {
                Self::prune_long(q, now, loaded_at, window);
                !q.is_empty()
            });
            // If still at capacity, evict ONLY an oldest non-degraded peer.
            // NEVER evict an actively degraded peer (#10830 `STD2-NHI-P1-7`):
            // if all slots hold degraded peers, fail closed (mark saturated).
            if guard.windows.len() >= max_peers {
                let victim = guard
                    .windows
                    .iter()
                    .filter(|(_, q)| {
                        !Self::is_queue_degraded(q, now, loaded_at, window, degraded_threshold)
                    })
                    .max_by_key(|(_, q)| q.back().map(|s| s.age_at(now, loaded_at)))
                    .map(|(k, _)| k.clone());
                if let Some(v) = victim {
                    guard.windows.remove(&v);
                    guard.saturated_degraded = false;
                } else {
                    guard.saturated_degraded = true;
                    Self::persist_locked(&guard);
                    tracing::warn!(
                        peer_id = %key,
                        violation = %kind.as_str(),
                        max_peers,
                        "federation::peer_reputation: MAX_TRACKED_PEERS saturated by degraded peers; failing closed (auto-quarantining untracked peers)"
                    );
                    return degraded_threshold.max(1);
                }
            } else {
                guard.saturated_degraded = false;
            }
        }
        let queue = guard.windows.entry(key.to_string()).or_default();
        Self::prune_long(queue, now, loaded_at, window);
        while queue.len() >= max_per_peer {
            queue.pop_front();
        }
        queue.push_back(ViolationStamp::Live {
            mono: now,
            unix_secs: current_unix_secs(),
        });
        let short_count = Self::short_count(queue, now, loaded_at, window);
        let long_count = queue.len();
        tracing::warn!(
            peer_id = %key,
            violation = %kind.as_str(),
            window_count = short_count,
            long_window_count = long_count,
            "federation::peer_reputation: recorded peer violation"
        );
        Self::persist_locked(&guard);
        short_count
    }

    /// Record a violation using the current wall-clock `Instant` and configured window.
    pub fn record_violation(&self, peer_id: &str, kind: ViolationKind) -> usize {
        self.record_violation_at(peer_id, kind, Instant::now(), configured_window())
    }

    /// Active short-window violation count for `peer_id` within `window` at `now`.
    /// Removes entries expired past the long decay window so stale peers do not accumulate.
    #[must_use]
    pub fn violation_count_at(&self, peer_id: &str, now: Instant, window: Duration) -> usize {
        let key = peer_id.trim();
        if key.is_empty() {
            return 0;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let loaded_at = guard.loaded_at;
        let Some(queue) = guard.windows.get_mut(key) else {
            return 0;
        };
        Self::prune_long(queue, now, loaded_at, window);
        let short_hits = Self::short_count(queue, now, loaded_at, window);
        if queue.is_empty() {
            guard.windows.remove(key);
            if !guard.corrupt_fail_closed {
                guard.saturated_degraded = false;
            }
        }
        short_hits
    }

    /// Active long-window violation count for `peer_id` at `now` (`#10830` `STD2-NHI-P1-7`).
    #[must_use]
    pub fn long_window_violation_count_at(
        &self,
        peer_id: &str,
        now: Instant,
        short_window: Duration,
    ) -> usize {
        let key = peer_id.trim();
        if key.is_empty() {
            return 0;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let loaded_at = guard.loaded_at;
        let Some(queue) = guard.windows.get_mut(key) else {
            return 0;
        };
        Self::prune_long(queue, now, loaded_at, short_window);
        let count = queue.len();
        if count == 0 {
            guard.windows.remove(key);
            if !guard.corrupt_fail_closed {
                guard.saturated_degraded = false;
            }
        }
        count
    }

    /// Number of peer entries currently retained in memory.
    #[must_use]
    pub fn tracked_peer_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .windows
            .len()
    }

    /// Whether the tracker is currently in fail-closed posture due to corrupt
    /// durable state or `MAX_TRACKED_PEERS` saturation (`#10830` `STD2-NHI-P1-7`).
    #[must_use]
    pub fn is_saturated_degraded_with(
        &self,
        now: Instant,
        window: Duration,
        threshold: usize,
    ) -> bool {
        if threshold == 0 {
            return false;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.corrupt_fail_closed {
            return true;
        }
        if !guard.saturated_degraded {
            return false;
        }
        let loaded_at = guard.loaded_at;
        guard.windows.retain(|_, q| {
            Self::prune_long(q, now, loaded_at, window);
            !q.is_empty()
        });
        let still_all_degraded = !guard.windows.is_empty()
            && guard
                .windows
                .values()
                .all(|q| Self::is_queue_degraded(q, now, loaded_at, window, threshold));
        if !still_all_degraded {
            guard.saturated_degraded = false;
        }
        guard.saturated_degraded
    }

    /// Whether a durable persistence path is bound (preserved even after a
    /// corrupt-file quarantine so future writes remain durable).
    #[must_use]
    pub fn has_persist_path(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .persist_path
            .is_some()
    }

    /// Whether `peer_id` is currently degraded (`short >= threshold`,
    /// `long >= long_threshold`, corrupt-file fail-closed, or capacity is
    /// saturated fail-closed by degraded peers).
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
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.corrupt_fail_closed {
            return true;
        }
        let key = peer_id.trim();
        if key.is_empty() {
            return guard.saturated_degraded;
        }
        let loaded_at = guard.loaded_at;
        if let Some(queue) = guard.windows.get_mut(key) {
            Self::prune_long(queue, now, loaded_at, window);
            let degraded = Self::is_queue_degraded(queue, now, loaded_at, window, threshold);
            if queue.is_empty() {
                guard.windows.remove(key);
                guard.saturated_degraded = false;
            }
            return degraded;
        }
        // Fail closed when `MAX_TRACKED_PEERS` is saturated by degraded peers:
        // first prune to see if any degraded slot has decayed; if all tracked
        // peers remain degraded, treat any untracked peer as degraded too.
        if guard.saturated_degraded {
            guard.windows.retain(|_, q| {
                Self::prune_long(q, now, loaded_at, window);
                !q.is_empty()
            });
            let still_all_degraded = !guard.windows.is_empty()
                && guard
                    .windows
                    .values()
                    .all(|q| Self::is_queue_degraded(q, now, loaded_at, window, threshold));
            if !still_all_degraded {
                guard.saturated_degraded = false;
            }
            return guard.saturated_degraded;
        }
        false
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
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = guard.windows.remove(key).is_some();
        if removed {
            guard.saturated_degraded = false;
            Self::persist_locked(&guard);
        }
        removed
    }
}

/// Process-wide peer-reputation tracker used by `/sync/push` receive funnels.
pub fn global_peer_reputation() -> &'static PeerReputationTracker {
    static TRACKER: OnceLock<PeerReputationTracker> = OnceLock::new();
    TRACKER.get_or_init(PeerReputationTracker::new)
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

/// Stamp `mem` as `Quarantined` with `metadata.quarantine_reason = "peer_reputation_degraded"`
/// if `peer_id` is degraded in `tracker`, OR if `tracker` is in fail-closed
/// saturation / corrupt-state mode (even when `peer_id` is `None`). Returns `true` when stamped.
pub fn apply_peer_reputation_quarantine_with(
    tracker: &PeerReputationTracker,
    mem: &mut Memory,
    peer_id: Option<&str>,
    now: Instant,
    window: Duration,
    threshold: usize,
) -> bool {
    let degraded = match peer_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pid) => tracker.is_peer_degraded_with(pid, now, window, threshold),
        None => tracker.is_saturated_degraded_with(now, window, threshold),
    };
    if !degraded {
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

#[cfg(test)]
mod std2_nhi_p1_7_tests {
    use super::*;

    #[test]
    fn dual_window_long_decay_catches_slow_drip() {
        let tracker = PeerReputationTracker::new();
        let t0 = Instant::now();
        let short_window = Duration::from_secs(60);
        let threshold = 3; // long window = 24*60s, long threshold = 2*3 = 6
        // Drip 1 violation every 70s (never >= 3 in any 60s short window).
        for i in 0..6u64 {
            let at = t0 + Duration::from_secs(i * 70);
            tracker.record_violation_at(
                "slow-drip-peer",
                ViolationKind::ForgedSignature,
                at,
                short_window,
            );
        }
        let check_at = t0 + Duration::from_secs(6 * 70);
        assert!(
            tracker.is_peer_degraded_with("slow-drip-peer", check_at, short_window, threshold),
            "slow-drip below short window must still trip long-window degradation"
        );
    }

    #[test]
    fn saturation_fails_closed_without_evicting_degraded_peers() {
        let tracker = PeerReputationTracker::new();
        let t0 = Instant::now();
        let window = Duration::from_secs(300);
        let threshold = 2;
        let max_peers = 4;
        // Fill all 4 slots with degraded peers (2 violations each).
        for i in 0..max_peers {
            let p = format!("peer-degraded-{i}");
            tracker.record_violation_bounded(
                &p,
                ViolationKind::ForgedSignature,
                t0,
                window,
                max_peers,
                MAX_VIOLATIONS_PER_PEER,
                threshold,
            );
            tracker.record_violation_bounded(
                &p,
                ViolationKind::ForgedSignature,
                t0,
                window,
                max_peers,
                MAX_VIOLATIONS_PER_PEER,
                threshold,
            );
        }
        // Trigger overflow with an untracked peer: none of the degraded peers
        // may be evicted, and the tracker must fail closed (`saturated_degraded`).
        tracker.record_violation_bounded(
            "peer-overflow",
            ViolationKind::ForgedSignature,
            t0,
            window,
            max_peers,
            MAX_VIOLATIONS_PER_PEER,
            threshold,
        );

        assert!(tracker.is_peer_degraded_with("peer-degraded-0", t0, window, threshold));
        assert!(tracker.is_peer_degraded_with("peer-untracked-new", t0, window, threshold));
    }

    #[test]
    fn durable_persistence_survives_reload() {
        let base = std::env::var("TMPDIR").unwrap_or_else(|_| ".".to_string());
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let path = dir.path().join("peer_reputation.json");
        let window = Duration::from_secs(300);
        {
            let tracker = PeerReputationTracker::open_durable(path.clone()).expect("open_durable");
            let now = Instant::now();
            tracker.record_violation_at("bad-peer", ViolationKind::ForgedSignature, now, window);
            tracker.record_violation_at("bad-peer", ViolationKind::ForgedSignature, now, window);
            tracker.record_violation_at("bad-peer", ViolationKind::ForgedSignature, now, window);
            assert!(tracker.is_peer_degraded_with("bad-peer", now, window, 3));
        }
        let reloaded = PeerReputationTracker::open_durable(path).expect("reload");
        assert!(
            reloaded.is_peer_degraded_with("bad-peer", Instant::now(), window, 3),
            "degraded peer state must survive restart via durable JSON persistence"
        );
    }

    #[test]
    fn persisted_violations_survive_simulated_reboot_via_unix_secs() {
        let base = std::env::var("TMPDIR").unwrap_or_else(|_| ".".to_string());
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let path = dir.path().join("peer_reputation.json");
        // Write violations from 6 hours ago (21600s) — far older than a fresh
        // reboot's CLOCK_MONOTONIC uptime, yet well within the 24h long window.
        let six_hours_ago = current_unix_secs().saturating_sub(6 * 3_600);
        let state = serde_json::json!({
            "version": 1,
            "saturated_degraded": false,
            "peers": {
                "reboot-peer": [six_hours_ago, six_hours_ago + 1, six_hours_ago + 2, six_hours_ago + 3]
            }
        });
        std::fs::write(&path, serde_json::to_vec(&state).expect("json")).expect("write");
        let reloaded = PeerReputationTracker::open_durable(path).expect("reload");
        let short_window = Duration::from_secs(3_600);
        assert!(
            reloaded.is_peer_degraded_with("reboot-peer", Instant::now(), short_window, 2),
            "6h-old persisted violations must not be dropped on reload and must satisfy 24h long window"
        );
    }

    #[test]
    fn corrupt_state_file_quarantines_preserves_path_and_fails_closed() {
        let base = std::env::var("TMPDIR").unwrap_or_else(|_| ".".to_string());
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let path = dir.path().join("peer_reputation.json");
        std::fs::write(&path, b"{corrupt-not-json!!!").expect("write corrupt");

        let tracker = PeerReputationTracker::new();
        tracker.bind_persistence_path(path.clone());
        assert!(
            tracker.has_persist_path(),
            "persist_path must remain bound after corrupt-file load"
        );
        assert!(
            !path.exists(),
            "corrupt file must be quarantined out of the active path"
        );
        let has_quarantined = std::fs::read_dir(dir.path())
            .expect("readdir")
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("peer_reputation.json.corrupt.")
            });
        assert!(has_quarantined, "corrupt file evidence must be preserved");

        let now = Instant::now();
        let window = Duration::from_secs(300);
        assert!(
            tracker.is_peer_degraded_with("any-peer", now, window, 10),
            "corrupt state must fail closed for all peers"
        );
        let mut mem = Memory::default();
        assert!(
            apply_peer_reputation_quarantine_with(&tracker, &mut mem, None, now, window, 10),
            "corrupt fail-closed mode must quarantine even when peer_id is None"
        );
        assert_eq!(mem.lifecycle_state, LifecycleState::Quarantined);
    }

    #[test]
    fn saturated_degraded_quarantines_none_peer_and_persists_mode_0600() {
        let base = std::env::var("TMPDIR").unwrap_or_else(|_| ".".to_string());
        let dir = tempfile::tempdir_in(base).expect("disk-backed tempdir");
        let path = dir.path().join("peer_reputation.json");
        let window = Duration::from_secs(300);
        let now = Instant::now();
        {
            let tracker = PeerReputationTracker::open_durable(path.clone()).expect("open");
            for _ in 0..2 {
                tracker.record_violation_bounded(
                    "sat-peer",
                    ViolationKind::ForgedSignature,
                    now,
                    window,
                    1,
                    MAX_VIOLATIONS_PER_PEER,
                    2,
                );
            }
            tracker.record_violation_bounded(
                "overflow-peer",
                ViolationKind::ForgedSignature,
                now,
                window,
                1,
                MAX_VIOLATIONS_PER_PEER,
                2,
            );
            let mut mem = Memory::default();
            assert!(
                apply_peer_reputation_quarantine_with(&tracker, &mut mem, None, now, window, 2),
                "saturated_degraded must quarantine even when peer_id is None"
            );
            assert_eq!(mem.lifecycle_state, LifecycleState::Quarantined);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "persisted peer_reputation.json must be 0o600");
        }
        let reloaded = PeerReputationTracker::open_durable(path).expect("reload");
        let mut mem = Memory::default();
        assert!(
            apply_peer_reputation_quarantine_with(
                &reloaded,
                &mut mem,
                None,
                Instant::now(),
                window,
                2
            ),
            "saturated_degraded must survive restart"
        );
    }
}

#[cfg(test)]
#[path = "peer_reputation_extra_tests.rs"]
mod extra_tests;

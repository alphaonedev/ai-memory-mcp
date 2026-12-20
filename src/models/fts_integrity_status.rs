// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 lock-free cached FTS5 integrity verdict shared between
//! `runtime_context` (L1), `/health` (L5), and `background::fts_integrity` (L4).
//!
//! Zero IO, zero SQL, zero L1+ imports — only `std::sync::atomic`.

use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU64, Ordering};

/// How many intervals an `Ok` verdict may age before it degrades to
/// [`Verdict::Stale`]. Three tolerates one missed run plus scheduling
/// slack without letting a dead checker present a pass indefinitely.
pub const STALE_INTERVAL_MULTIPLIER: i64 = 3;

// Discriminants for the `AtomicU8` state. Kept as consts (not a repr(u8)
// enum + transmute) so a corrupt/unexpected byte can never be UB.
const STATE_PENDING: u8 = 0;
const STATE_OK: u8 = 1;
const STATE_FAILED: u8 = 2;

/// Wire tag for [`Verdict::Pending`] — no check has completed yet.
pub const VERDICT_PENDING: &str = "pending";
/// Wire tag for [`Verdict::Ok`].
pub const VERDICT_OK: &str = "ok";
/// Wire tag for [`Verdict::Stale`] — an `Ok` that aged out.
pub const VERDICT_STALE: &str = "stale";
/// Wire tag for [`Verdict::Failed`] — the index disagrees with its content.
pub const VERDICT_FAILED: &str = "failed";
/// Wire tag for [`Verdict::Disabled`] — the operator turned the check off.
pub const VERDICT_DISABLED: &str = "disabled";

/// The verdict `/health` renders for the FTS5 index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The checker has not completed a pass yet in this process. NOT a
    /// failure — `/health` stays `200` — but it is not a pass either.
    Pending,
    /// The last completed check verified the index against its content.
    Ok,
    /// An `Ok` verdict older than [`STALE_INTERVAL_MULTIPLIER`] intervals.
    /// The checker is not running; the node is not asserting integrity.
    Stale,
    /// The check ran and the index disagreed with the content table.
    /// `/health` answers `503` — the pre-#2579 fail-closed contract.
    Failed,
    /// The operator set the cadence to `0`. Reported so an absent control
    /// is never mistaken for a passing one.
    Disabled,
}

impl Verdict {
    /// Stable wire tag rendered into the `/health` body.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => VERDICT_PENDING,
            Self::Ok => VERDICT_OK,
            Self::Stale => VERDICT_STALE,
            Self::Failed => VERDICT_FAILED,
            Self::Disabled => VERDICT_DISABLED,
        }
    }

    /// Whether this verdict takes the node out of rotation. ONLY a
    /// confirmed corruption does; `Pending` / `Stale` / `Disabled` are
    /// "no assertion", not "failed assertion", and 503-ing on those would
    /// deadlock a rolling restart across a whole fleet.
    #[must_use]
    pub fn is_unhealthy(self) -> bool {
        matches!(self, Self::Failed)
    }
}

/// Cached FTS5 integrity verdict shared between the background checker and
/// the `/health` handler. Lock-free: the handler pays three relaxed atomic
/// loads, so the probe path stays O(1) under any scrape rate.
#[derive(Debug)]
pub struct IntegrityStatus {
    state: AtomicU8,
    /// UNIX seconds of the last COMPLETED check; `0` = never.
    checked_at_unix: AtomicI64,
    /// Configured cadence in seconds; `0` = disabled.
    interval_secs: AtomicU64,
}

impl IntegrityStatus {
    /// Build a status carrying the configured cadence. `interval_secs == 0`
    /// means the checker is disabled.
    #[must_use]
    pub fn new(interval_secs: u64) -> Self {
        Self {
            state: AtomicU8::new(STATE_PENDING),
            checked_at_unix: AtomicI64::new(0),
            interval_secs: AtomicU64::new(interval_secs),
        }
    }

    /// A status for a process that runs no checker at all (tests, the MCP
    /// stdio surface, any router built without the daemon loop).
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(0)
    }

    /// Record a completed, passing check.
    pub fn record_ok(&self, now_unix: i64) {
        self.checked_at_unix.store(now_unix, Ordering::Relaxed);
        self.state.store(STATE_OK, Ordering::Relaxed);
    }

    /// Record a completed check that found the index inconsistent with its
    /// content table.
    pub fn record_failure(&self, now_unix: i64) {
        self.checked_at_unix.store(now_unix, Ordering::Relaxed);
        self.state.store(STATE_FAILED, Ordering::Relaxed);
    }

    /// UNIX seconds of the last completed check, or `None` if none has
    /// completed.
    #[must_use]
    pub fn checked_at_unix(&self) -> Option<i64> {
        let v = self.checked_at_unix.load(Ordering::Relaxed);
        (v != 0).then_some(v)
    }

    /// Configured cadence in seconds (`0` = disabled).
    #[must_use]
    pub fn interval_secs(&self) -> u64 {
        self.interval_secs.load(Ordering::Relaxed)
    }

    /// Publish the resolved cadence at daemon boot.
    ///
    /// The status is reached through the process-wide
    /// `runtime_context::RuntimeContext`, which is `Default`-constructed —
    /// i.e. DISABLED — before any config is read. `bootstrap_serve` calls
    /// this once, with the resolved interval, immediately before spawning
    /// the checker, so the staleness ceiling in [`Self::verdict_at`] is
    /// computed against the cadence that is actually running.
    pub fn set_interval_secs(&self, secs: u64) {
        self.interval_secs.store(secs, Ordering::Relaxed);
    }

    /// Resolve the verdict as of `now_unix`.
    ///
    /// Order matters and is the whole safety argument:
    /// 1. A recorded FAILURE wins unconditionally — including when the
    ///    checker is later disabled or the verdict ages out. Fail closed.
    /// 2. A disabled checker with no verdict is `Disabled`, never `Ok`.
    /// 3. No completed check is `Pending`, never `Ok`.
    /// 4. An `Ok` older than `STALE_INTERVAL_MULTIPLIER` intervals is
    ///    `Stale` — a dead checker cannot re-present its last pass.
    #[must_use]
    pub fn verdict_at(&self, now_unix: i64) -> Verdict {
        let state = self.state.load(Ordering::Relaxed);
        if state == STATE_FAILED {
            return Verdict::Failed;
        }
        let interval = self.interval_secs();
        if state == STATE_PENDING {
            return if interval == 0 {
                Verdict::Disabled
            } else {
                Verdict::Pending
            };
        }
        // state == STATE_OK
        if interval == 0 {
            // Disabled AFTER a pass: the pass is a historical fact, not a
            // live control. Report the absent control, not the old pass.
            return Verdict::Disabled;
        }
        let checked_at = self.checked_at_unix.load(Ordering::Relaxed);
        let max_age = i64::try_from(interval)
            .unwrap_or(i64::MAX)
            .saturating_mul(STALE_INTERVAL_MULTIPLIER);
        if now_unix.saturating_sub(checked_at) > max_age {
            Verdict::Stale
        } else {
            Verdict::Ok
        }
    }
}

impl Default for IntegrityStatus {
    fn default() -> Self {
        Self::disabled()
    }
}

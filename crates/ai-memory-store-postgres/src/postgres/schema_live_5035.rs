// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #5035 (5-agent vote `4d3ea1c5` = A) — hold the #2445 schema-ahead
//! refusal for the LIFETIME of a postgres pool, not only at connect.
//!
//! The schema of a postgres cluster is shared by every daemon on it, so a
//! newer binary on another node can migrate the cluster while this pool is
//! live. The connect-time guard never re-runs, and this binary's writes then
//! hit tables whose shape it does not know (a raw `ON CONFLICT` mismatch at
//! best, rows the newer schema owns silently rewritten at worst).
//!
//! # Cadence
//!
//! The re-probe rides the #3276 record-stop refresh: the single writer that
//! wins the per-window compare-exchange in
//! `PostgresStore::refresh_record_stop_if_stale` also re-reads
//! `MAX(schema_version)` and publishes it here; every other write evaluates
//! the cached version with one atomic load. A remote migration is therefore
//! refused within one `RECORD_STOP_REFRESH_TTL_MS` window, with no per-write
//! round-trip.
//!
//! # Fail-closed
//!
//! A probe that cannot complete keeps the LAST observed version (an ahead
//! verdict is never downgraded by a transient read failure; the next window's
//! winner retries). The verdict itself is the shared
//! [`crate::storage::schema_guard::live_write_verdict`] the sqlite gate uses,
//! so the two backends refuse with one rendering and one hatch rule.
//!
//! # Why it is its own module
//!
//! `src/store/postgres.rs` sits near its `qual_10_module_size_ceiling` budget;
//! the `forensic_outage_4199.rs` precedent.

use std::sync::atomic::{AtomicI64, Ordering};

use super::{CURRENT_SCHEMA_VERSION, PostgresStore, SELECT_SCHEMA_VERSION_BIGINT_SQL};
use ai_memory_core::models::vocab::LIVE_TARGET_LABEL;
use ai_memory_sal::sal_schema::BACKEND_POSTGRES;
use ai_memory_sal::sal_schema::live_write_verdict;
use ai_memory_sal::{StoreError, StoreResult};

/// The shared, pool-clone-wide cache of the last observed schema version.
pub(super) type SchemaObserved = std::sync::Arc<AtomicI64>;

/// Seed the cache with the version the connect-time guard just read.
pub(super) fn seed(observed: i64) -> SchemaObserved {
    std::sync::Arc::new(AtomicI64::new(observed))
}

/// STD2-P1-1 (#10830) — ahead-latching monotonic update for `schema_observed`.
///
/// Both `observed < 1` (zeroed/dropped stamp) and `observed > MAX_SCHEMA_VERSION`
/// (poisoned stamp) are unconditionally unhatchable absorbing states that a
/// hatchable ahead version can never override:
/// - `prev > MAX_SCHEMA_VERSION`: only advance on `observed > prev`.
/// - `prev < 1`: only advance on `observed > MAX_SCHEMA_VERSION`.
/// - `prev > supported`: accept `observed > prev || observed < 1`.
/// - `1..=supported`: accept `observed < 1 || observed > prev`.
pub(super) fn update_schema_observed_monotonic(cell: &AtomicI64, observed: i64, supported: i64) {
    let max_schema = ai_memory_core::models::vocab::MAX_SCHEMA_VERSION;
    let _ = cell.try_update(Ordering::AcqRel, Ordering::Acquire, |prev| {
        if prev > max_schema {
            (observed > prev).then_some(observed)
        } else if prev < 1 {
            (observed > max_schema).then_some(observed)
        } else if prev > supported {
            (observed > prev || observed < 1).then_some(observed)
        } else if observed < 1 || observed > prev {
            Some(observed)
        } else {
            None
        }
    });
}

impl PostgresStore {
    /// #5035 — re-read the recorded schema version and publish it to the
    /// shared cache. Called only by the elected refresher of a TTL window.
    /// A read error keeps the last value (fail-closed, see module docs),
    /// except `42P01` (`undefined_table`) when `memories` still exists, which
    /// latches `0` fail-closed (`STD2-P1-1`).
    pub(super) async fn refresh_schema_observed(&self) {
        let supported = i64::from(CURRENT_SCHEMA_VERSION);
        match sqlx::query_scalar::<_, i64>(SELECT_SCHEMA_VERSION_BIGINT_SQL)
            .fetch_one(&self.pool)
            .await
        {
            Ok(v) => update_schema_observed_monotonic(&self.schema_observed, v, supported),
            Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42P01") => {
                let memories_exists =
                    sqlx::query_scalar::<_, bool>("SELECT to_regclass('memories') IS NOT NULL")
                        .fetch_one(&self.pool)
                        .await
                        .unwrap_or(true);
                if memories_exists {
                    tracing::warn!(
                        target: ai_memory_core::models::vocab::SCHEMA_GUARD_TRACE_TARGET,
                        "schema lifetime re-probe: schema_version table dropped while memories exists; latching 0 fail-closed (#10830)"
                    );
                    update_schema_observed_monotonic(&self.schema_observed, 0, supported);
                }
            }
            Err(e) => tracing::debug!(
                target: ai_memory_core::models::vocab::SCHEMA_GUARD_TRACE_TARGET,
                error = %e,
                "schema lifetime re-probe failed; keeping the last observed version"
            ),
        }
    }

    /// #5035 — evaluate the cached schema version for a write. One atomic
    /// load; no I/O.
    ///
    /// # Errors
    ///
    /// [`StoreError::SchemaAheadOfBinary`] (path-free, rendered against
    /// [`LIVE_TARGET_LABEL`]) when the cluster schema moved past this
    /// binary's tip and no exact-version hatch authorises it.
    pub(super) fn gate_schema_live(&self) -> StoreResult<()> {
        let observed = self.schema_observed.load(Ordering::Acquire);
        let supported = i64::from(CURRENT_SCHEMA_VERSION);
        live_write_verdict(observed, supported, BACKEND_POSTGRES).map_err(|refusal| {
            tracing::warn!(
                target: ai_memory_core::models::vocab::SCHEMA_GUARD_TRACE_TARGET,
                observed,
                supported,
                target_label = LIVE_TARGET_LABEL,
                "schema-downgrade guard REFUSED a write on a live postgres pool — the \
                 cluster schema moved ahead of this binary after connect (#5035)"
            );
            StoreError::SchemaAheadOfBinary {
                detail: refusal.detail,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_observed_ahead_latching_monotonic_truth_table_10830() {
        let supported = 109_i64;
        // 1. Normal progression: advances monotonically, never regresses.
        let cell = AtomicI64::new(100);
        update_schema_observed_monotonic(&cell, 105, supported);
        assert_eq!(cell.load(Ordering::Acquire), 105);
        update_schema_observed_monotonic(&cell, 102, supported);
        assert_eq!(cell.load(Ordering::Acquire), 105);

        // 2. Moving ahead latches and refuses any regression to 1..=prev.
        update_schema_observed_monotonic(&cell, 112, supported);
        assert_eq!(cell.load(Ordering::Acquire), 112);
        for regressed in [111_i64, 109, 100, 1] {
            update_schema_observed_monotonic(&cell, regressed, supported);
            assert_eq!(
                cell.load(Ordering::Acquire),
                112,
                "ahead-latched cell must never regress to {regressed}"
            );
        }
        // Moving from hatchable ahead (112) to zeroed/dropped (0) MUST latch 0
        // so AI_MEMORY_ALLOW_SCHEMA_AHEAD=112 cannot bypass a live table drop.
        let cell_ahead_to_zero = AtomicI64::new(112);
        update_schema_observed_monotonic(&cell_ahead_to_zero, 0, supported);
        assert_eq!(
            cell_ahead_to_zero.load(Ordering::Acquire),
            0,
            "112 -> 0 must latch unhatchable 0"
        );
        // Advancing even higher while ahead is allowed (e.g. poisoned stamp).
        update_schema_observed_monotonic(&cell, 200_000, supported);
        assert_eq!(cell.load(Ordering::Acquire), 200_000);
        // Poisoned (> MAX_SCHEMA_VERSION) is absorbing except strictly higher poisoned.
        for ignored in [0_i64, -5, 109, 112, 199_999] {
            update_schema_observed_monotonic(&cell, ignored, supported);
            assert_eq!(
                cell.load(Ordering::Acquire),
                200_000,
                "poisoned cell must ignore {ignored}"
            );
        }
        update_schema_observed_monotonic(&cell, 200_001, supported);
        assert_eq!(cell.load(Ordering::Acquire), 200_001);

        // 3. Live zeroed/negative stamp from normal state latches fail-closed
        //    and CANNOT be overridden by a hatchable ahead version (0 -> 112 stays 0).
        let cell_zero = AtomicI64::new(109);
        update_schema_observed_monotonic(&cell_zero, 0, supported);
        assert_eq!(cell_zero.load(Ordering::Acquire), 0);
        for blocked in [1_i64, 109, 110, 112, 100_000] {
            update_schema_observed_monotonic(&cell_zero, blocked, supported);
            assert_eq!(
                cell_zero.load(Ordering::Acquire),
                0,
                "zeroed latch must not be overridden by {blocked}"
            );
        }
        // Only poisoned (> MAX_SCHEMA_VERSION) can advance past zeroed latch.
        update_schema_observed_monotonic(&cell_zero, 200_000, supported);
        assert_eq!(cell_zero.load(Ordering::Acquire), 200_000);
    }
}

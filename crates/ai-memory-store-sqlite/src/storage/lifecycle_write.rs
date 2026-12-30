// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! The caller-facing lifecycle transition writer ([`set_lifecycle_state`]),
//! kept out of `storage/mod.rs` for its `qual_10` budget (f1 goal4 FC, #3266).

use rusqlite::{Connection, params};

use super::{InvalidTransition, Result};

/// The read-under-the-write-lock of [`set_lifecycle_state`] (also used to name
/// the state a lost CAS moved to).
pub(super) const SQL_SELECT_LIFECYCLE_STATE_BY_ID: &str =
    "SELECT lifecycle_state FROM memories WHERE id = ?1";

/// v0.8.0 Pillar 2 (#1709 / #1726) — persist a lifecycle-state transition
/// on a single memory, ENFORCING the transition machine
/// ([`crate::models::LifecycleState::can_transition_to`]). The current
/// state is read and an illegal edge (`open → done`, a move out of a
/// terminal state, a self-loop) is rejected with a typed
/// [`InvalidTransition`] BEFORE any write — #1726 wired this gate, which
/// the v64 column previously left inert. Bumps the Gap-1 `version` counter
/// because a lifecycle advance IS a mutation observable to
/// optimistic-concurrency callers.
///
/// f1 goal4 FC (#3266, GOD ruling): the read, the validation and the write run
/// in ONE `BEGIN IMMEDIATE` transaction (the sqlite write lock is held from the
/// read), and the UPDATE carries the validated `from` as a compare-and-set
/// (`AND lifecycle_state = from`). A route-IN quarantine or a contamination
/// stamp can therefore never be silently overwritten by a caller transition
/// validated against the state before it. A CAS miss (unreachable under the
/// write lock, kept as the structural guard) is a typed [`InvalidTransition`]
/// naming the state the row moved to — NEVER the `Ok(false)` of an absent row.
///
/// #3152 — the transaction is [`super::in_write_txn`]: standalone it opens and
/// commits its own `BEGIN IMMEDIATE`; inside a caller's transaction (the
/// `memory_update` / SAL update funnels) it JOINS it instead of nesting, so the
/// transition commits or rolls back WITH the content patch. There is no
/// intermediate COMMIT between the patch and the transition.
///
/// Returns `true` when a row was updated, `false` when `id` did not match
/// a row (no transition to validate).
///
/// # Errors
///
/// * [`InvalidTransition`] — the `current → state` edge is not permitted.
/// * Propagates rusqlite errors from the SELECT / UPDATE.
pub fn set_lifecycle_state(
    conn: &Connection,
    id: &str,
    state: crate::models::LifecycleState,
) -> Result<bool> {
    use crate::models::LifecycleState;
    use rusqlite::OptionalExtension;
    super::record_stop::gate_storage_conn(conn)?;
    // #3957 / #3152 — transaction-aware: the SAL `update` funnel runs its
    // ownership gate, the content write and this transition in ONE
    // caller-owned `BEGIN IMMEDIATE`, so `in_write_txn` JOINS the caller's
    // transaction when one is open instead of failing on a nested BEGIN, and
    // opens (and commits or rolls back) its own otherwise.
    super::in_write_txn(conn, || -> Result<bool> {
        // #1726 — read the current state (under the write lock) and validate.
        // S3-P0-3 (#10830) — also read metadata so a real lifecycle_state
        // mutation invalidates any stale `agent_attested` / `write_signature`
        // covering the previous lifecycle_state.
        let current: Option<(String, String)> = conn
            .query_row(
                "SELECT lifecycle_state, metadata FROM memories WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((current_str, current_meta_str)) = current else {
            return Ok(false);
        };
        let from = LifecycleState::from_str(&current_str).unwrap_or_default();
        // A no-op (requested == current) is idempotent success, not a
        // self-loop error — mirrors the `memory_update` handler contract.
        if from == state {
            return Ok(true);
        }
        if !from.can_transition_to(state) {
            return Err(InvalidTransition {
                id: id.to_string(),
                from,
                to: state,
            }
            .into());
        }
        let meta_val: serde_json::Value =
            serde_json::from_str(&current_meta_str).unwrap_or_else(|_| serde_json::json!({}));
        let had_attest = meta_val
            .get(crate::models::field_names::WRITE_SIGNATURE)
            .is_some()
            || meta_val
                .get(crate::models::field_names::ATTEST_LEVEL)
                .and_then(serde_json::Value::as_str)
                == Some(crate::identity::verify::AttestLevel::AgentAttested.as_str());
        let updated_meta = if had_attest {
            let downgraded = crate::identity::attest::EntitledAttestation {
                attest_level: Some(
                    crate::identity::verify::AttestLevel::Claimed
                        .as_str()
                        .to_string(),
                ),
                write_signature: None,
            };
            crate::identity::attest::apply_entitled_attestation(&meta_val, &downgraded)
                .and_then(|v| serde_json::to_string(&v).ok())
        } else {
            None
        };
        let now_str = crate::models::write_clock::WriteClock::now()?.canonical();
        let n = if let Some(ref meta_json) = updated_meta {
            conn.execute(
                "UPDATE memories SET lifecycle_state = ?1, metadata = ?2, updated_at = ?3, \
                 version = MIN(version, 9223372036854775806) + 1 \
                 WHERE id = ?4 AND lifecycle_state = ?5",
                params![state.as_str(), meta_json, now_str, id, current_str],
            )?
        } else {
            conn.execute(
                "UPDATE memories SET lifecycle_state = ?1, updated_at = ?2, \
                 version = MIN(version, 9223372036854775806) + 1 \
                 WHERE id = ?3 AND lifecycle_state = ?4",
                params![state.as_str(), now_str, id, current_str],
            )?
        };
        if n == 0 {
            let moved_to: Option<String> = conn
                .query_row(SQL_SELECT_LIFECYCLE_STATE_BY_ID, params![id], |r| r.get(0))
                .optional()?;
            return Err(InvalidTransition {
                id: id.to_string(),
                from: moved_to
                    .as_deref()
                    .and_then(LifecycleState::from_str)
                    .unwrap_or(from),
                to: state,
            }
            .into());
        }
        Ok(true)
    })
}

#[cfg(test)]
mod write_clock_10416_tests {
    use super::*;

    fn fresh_conn(tag: &str) -> (tempfile::TempDir, Connection) {
        let root = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(".local-runs")
            .join("w1-write-clock-10416");
        std::fs::create_dir_all(&root).ok();
        let dir = tempfile::Builder::new()
            .prefix(tag)
            .tempdir_in(&root)
            .expect("tempdir");
        let conn = crate::storage::connection::open(&dir.path().join("db.sqlite")).expect("open");
        (dir, conn)
    }

    #[test]
    fn server_minted_lifecycle_updated_at_is_microsecond_utc_10416() {
        let (_dir, conn) = fresh_conn("lc-");
        let mut mem = crate::models::Memory {
            id: "m-10416".into(),
            namespace: "global".into(),
            title: "t".into(),
            content: "c".into(),
            created_at: "2026-07-14T00:00:00+00:00".into(),
            updated_at: "2026-07-14T00:00:00+00:00".into(),
            ..crate::models::Memory::default()
        };
        mem.lifecycle_state = crate::models::LifecycleState::Open;
        crate::storage::insert(&conn, &mem).expect("insert");
        assert!(
            set_lifecycle_state(&conn, "m-10416", crate::models::LifecycleState::Active)
                .expect("update")
        );
        let stored: String = conn
            .query_row(
                "SELECT updated_at FROM memories WHERE id = 'm-10416'",
                [],
                |r| r.get(0),
            )
            .expect("select updated_at");
        assert!(stored.ends_with("+00:00"), "expected +00:00, got {stored}");
        let body = stored.strip_suffix("+00:00").expect("suffix");
        if let Some((_, frac)) = body.split_once('.') {
            assert!(
                frac.len() <= 6,
                "expected <= 6 fraction digits, got {stored}"
            );
        }
    }

    #[test]
    fn fixed_10416_storage_sites_do_not_call_raw_now_to_rfc3339() {
        let needle_utc = concat!("Utc::now().", "to_rfc3339()");
        let needle_now = concat!("now.", "to_rfc3339()");
        let needle_real = concat!("real.", "to_rfc3339()");
        let needle_release = concat!("release_now().", "to_rfc3339()");
        for (name, src) in [
            (
                "versioned_update_txn.rs",
                include_str!("versioned_update_txn.rs"),
            ),
            ("decontaminate.rs", include_str!("decontaminate.rs")),
            ("lifecycle_write.rs", include_str!("lifecycle_write.rs")),
            ("update_delete.rs", include_str!("update_delete.rs")),
            ("crud_read.rs", include_str!("crud_read.rs")),
            ("archive_restore.rs", include_str!("archive_restore.rs")),
            ("archive_undo.rs", include_str!("archive_undo.rs")),
            ("forget_ops.rs", include_str!("forget_ops.rs")),
            (
                "namespace_standards.rs",
                include_str!("namespace_standards.rs"),
            ),
            ("gc_stats.rs", include_str!("gc_stats.rs")),
            (
                "merge_inbound_authorized_4023.rs",
                include_str!("merge_inbound_authorized_4023.rs"),
            ),
            (
                "pending_approve_execute_4025.rs",
                include_str!("pending_approve_execute_4025.rs"),
            ),
            ("links.rs", include_str!("links.rs")),
            (
                "merge_barrier_9147.rs",
                include_str!("merge_barrier_9147.rs"),
            ),
            ("reflect.rs", include_str!("reflect.rs")),
            ("entities.rs", include_str!("entities.rs")),
            ("lineage_rewind.rs", include_str!("lineage_rewind.rs")),
            ("embeddings_space.rs", include_str!("embeddings_space.rs")),
        ] {
            for (idx, line) in src.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                assert!(
                    !line.contains(needle_utc)
                        && !line.contains(needle_now)
                        && !line.contains(needle_real)
                        && !line.contains(needle_release),
                    "#10416/#10637 regression: {name}:{} must use WriteClock::now()?.canonical(): {line}",
                    idx + 1
                );
            }
        }
    }
}

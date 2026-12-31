// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Boids item 3 R2.5 (#3266, ruling tmux-22 item 3) + Epic #10646 (`G-13`, `G-17`) —
//! DECONTAMINATE (single-row + atomic subtree), optional operator Ed25519
//! attestation, and auto-discovery of routines referencing contaminated
//! memories during `swarm_rewind`.
//!
//! * **Target state (ruling 3a):** the marker's recorded
//!   `prior_lifecycle_state` when it parses to a recall-VISIBLE state; any
//!   other value (absent, malformed, or itself a hidden state) restores `open`.
//! * **Marker (ruling 3b):** `metadata.contamination` is removed on release
//!   with an atomic SQL key delete (`json_remove` on SQLite, `jsonb -` on
//!   Postgres), never by writing back a stale metadata copy.
//! * **Atomic subtree decontamination (`G-13b`):** walks contaminated rows
//!   rooted at `root_id` via both `derives_from` lineage and
//!   `metadata.contamination.contaminated_from`, restores every contaminated
//!   row's `prior_lifecycle_state`, strips `metadata.contamination`, leaves
//!   `quarantined` / `tombstoned` rows untouched, and appends ONE signed
//!   `swarm.decontaminate` audit event binding all released ids in the SAME
//!   transaction. Idempotent on already-open rows.
//! * **Optional operator-key attestation (`G-13c`):** when an operator supplies
//!   an Ed25519 signing key (`--operator-key <path>` / `OperatorDecontaminateKey`),
//!   the `swarm.decontaminate` event is signed with a domain-separated
//!   preimage, verified immediately before commit, and records the operator key
//!   fingerprint (`operator:<16-hex>`) in both the signed payload and report.
//!   When omitted, falls back cleanly to the daemon key.
//! * **Auto-discover routine freeze (`G-17`):** linear-time JSON/token walker
//!   discovering `draft`/`active` routines whose `template`, `parameters`, or
//!   `metadata` references any contaminated memory id in the rewind set.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use super::Result;
use super::contamination_marker::CONTAMINATED_FROM_KEY;
#[cfg(test)]
use crate::models::AttestLevel;
use crate::models::{LifecycleState, RoutineState};

pub use crate::models::sal_pure::clamp_subtree_depth;
pub use crate::models::vocab::AUTO_FREEZE_ELIGIBLE_STATES;
pub use crate::store::sal_quarantine::{
    DAEMON_SIGNER_KEY_ID, OPERATOR_DECONTAMINATE_DOMAIN, OPERATOR_KEY_ID_PREFIX,
    OperatorDecontaminateKey, SubtreeDecontaminateReport, UNSIGNED_SIGNER_KEY_ID,
    operator_decontaminate_signing_preimage, pubkey_fingerprint,
    verify_operator_decontaminate_event,
};
pub use crate::store::sal_quarantine::{
    ReleasePlan, SIGNER_KEY_ID_KEY, build_decontaminate_signed_event,
    decontaminate_audit_payload_with_signer, decontaminate_subtree_audit_payload, plan_release,
    release_now, routine_references_any_memory, warn_released, warn_subtree_released,
};

/// Shared SQLite SELECT of `(lifecycle_state, metadata)` by memory id.
const SELECT_STATE_META_SQL: &str = "SELECT lifecycle_state, metadata FROM memories WHERE id = ?1";

/// Load an operator Ed25519 signing key from `path` using the hardened
/// single-handle `0600` + 32-byte seed loader (`operator_key_load::load_operator_signing_key`).
/// Free function so `OperatorDecontaminateKey` stays orphan-impl-free (#10749 Wave 3).
///
/// # Errors
///
/// Fails closed when the file is missing, unreadable, has permissions
/// looser than `0600` on Unix, or is not exactly 32 bytes.
pub fn load_operator_decontaminate_key(path: &Path) -> Result<OperatorDecontaminateKey> {
    let signing_key = crate::storage::operator_key_load::load_operator_signing_key(path)?;
    Ok(OperatorDecontaminateKey::from_signing_key(signing_key))
}

/// Lenient parse of the sqlite `metadata` TEXT column (malformed → `None`).
pub fn parse_metadata(metadata: Option<&str>) -> Option<serde_json::Value> {
    metadata.and_then(|s| serde_json::from_str(s).ok())
}

/// What the sqlite release primitive observed under its `BEGIN IMMEDIATE`
/// write lock (the event kind is decided from THIS, never from the caller).
pub enum Observed {
    /// The row is quarantined: the caller runs the unchanged #2402 release.
    /// The row is quarantined (not contaminated). `has_contamination` is true
    /// when `metadata.contamination` is also stamped (`#10830` `SEC-P1-7`), so
    /// releasing quarantine MUST land in `Contaminated` rather than `Open`.
    Quarantined { has_contamination: bool },
    /// The row was contaminated and is now released to this state (written +
    /// `swarm.decontaminate` appended; the caller commits, THEN warns). The
    /// pending audit anchor of that append is emitted after the commit (#7241).
    Decontaminated(LifecycleState, crate::governance::audit::PendingAuditAnchor),
    /// Absent, or neither contaminated nor quarantined: nothing was written.
    NotContained,
}

/// The sqlite half of R2.5, inside `operator_dequarantine`'s `BEGIN IMMEDIATE`
/// transaction (which holds the database write lock, so the read below and
/// the write are one atomic step).
pub fn observe_and_release_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    agent_id: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
) -> Result<Observed> {
    use rusqlite::OptionalExtension;
    super::record_stop::gate_storage_conn(tx)?;
    let row: Option<(String, Option<String>)> = tx
        .query_row(SELECT_STATE_META_SQL, rusqlite::params![id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((state, meta)) = row else {
        return Ok(Observed::NotContained);
    };
    match LifecycleState::from_str(&state) {
        Some(LifecycleState::Quarantined) => {
            let has_contamination = parse_metadata(meta.as_deref())
                .and_then(|m| m.get(super::CONTAMINATION_METADATA_KEY).cloned())
                .is_some_and(|v| !v.is_null());
            return Ok(Observed::Quarantined { has_contamination });
        }
        Some(LifecycleState::Contaminated) => {}
        _ => return Ok(Observed::NotContained),
    }
    let plan = plan_release(parse_metadata(meta.as_deref()).as_ref());
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let changed = tx.execute(
        "UPDATE memories SET lifecycle_state = ?1, \
         metadata = CASE WHEN json_valid(metadata) THEN CASE WHEN json_type(metadata) = 'object' \
         THEN json_remove(metadata, '$.' || ?2) ELSE '{}' END ELSE '{}' END, \
         updated_at = ?3, version = MIN(version, 9223372036854775806) + 1 WHERE id = ?4 AND lifecycle_state = ?5",
        rusqlite::params![
            plan.target.as_str(),
            super::CONTAMINATION_METADATA_KEY,
            now,
            id,
            LifecycleState::Contaminated.as_str(),
        ],
    )?;
    if changed == 0 {
        return Ok(Observed::NotContained);
    }
    let kind = crate::signed_events::event_types::SWARM_DECONTAMINATE;
    let payload = decontaminate_audit_payload_with_signer(id, &plan, agent_id, operator_key, &now)?;
    let cause = crate::signed_events::compute_cause_hash(agent_id, kind, id, id);
    let (event, _signer_key_id, _verified) = build_decontaminate_signed_event(
        crate::signed_events::payload_hash(&payload),
        agent_id.to_string(),
        now,
        &cause,
        operator_key,
    )?;
    let anchor = crate::signed_events::append_signed_event_no_tx(tx, &event)?;
    Ok(Observed::Decontaminated(plan.target, anchor))
}

/// SQLite operator release of one quarantined or contaminated memory with an
/// optional Ed25519 operator signing key (`G-13c`) for `swarm.decontaminate`.
///
/// # Errors
///
/// Propagates record-stop refusals, transaction/SQL errors, or signing errors.
pub fn operator_dequarantine_with_key_sqlite(
    conn: &mut rusqlite::Connection,
    id: &str,
    agent_id: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
) -> Result<bool> {
    super::record_stop::gate_storage_conn(conn)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let has_contamination = match observe_and_release_sqlite(&tx, id, agent_id, operator_key)? {
        Observed::Quarantined { has_contamination } => has_contamination,
        Observed::Decontaminated(target, anchor) => {
            crate::signed_events::commit_and_emit(tx, anchor)?;
            warn_released(id, agent_id, target);
            return Ok(true);
        }
        Observed::NotContained => return Ok(false),
    };
    let target_state = if has_contamination {
        LifecycleState::Contaminated
    } else {
        LifecycleState::Open
    };
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let changed = tx.execute(
        "UPDATE memories SET lifecycle_state = ?1, updated_at = ?2, version = MIN(version, 9223372036854775806) + 1 \
         WHERE id = ?3 AND lifecycle_state = ?4",
        rusqlite::params![
            target_state.as_str(),
            &now,
            id,
            LifecycleState::Quarantined.as_str(),
        ],
    )?;
    if changed == 0 {
        return Ok(false);
    }
    let action_kind = crate::signed_events::event_types::MEMORY_DEQUARANTINED;
    let ph =
        crate::signed_events::payload_hash(format!("{action_kind}|{id}|{agent_id}").as_bytes());
    let cause = crate::signed_events::compute_cause_hash(agent_id, action_kind, id, id);
    let event = crate::signed_events::with_daemon_signature(
        ph,
        agent_id.to_string(),
        action_kind.to_string(),
        now,
        Some(&cause),
    );
    let anchor = crate::signed_events::append_signed_event_no_tx(&tx, &event)?;
    crate::signed_events::commit_and_emit(tx, anchor)?;
    tracing::warn!(
        target: QUARANTINE_TRACE_TARGET,
        memory_id = %id,
        operator = %agent_id,
        target_state = target_state.as_str(),
        "quarantine.operator_release: an operator RELEASED a quarantined memory to \
         lifecycle_state={}, overriding the #1948 federation containment decision; a \
         memory.dequarantined signed-chain row was appended in the same transaction (#2402)",
        target_state.as_str()
    );
    crate::metrics::inc_operator_dequarantined();
    Ok(true)
}

/// Discover all candidate memory ids belonging to a contaminated subtree rooted
/// at `root_id`: `{root_id}` ∪ `derives_from` lineage descendants up to
/// `max_depth` ∪ every contaminated row whose `metadata.contamination.contaminated_from`
/// equals `root_id`. Returned in sorted deterministic order (`BTreeSet`).
fn collect_subtree_candidates_sqlite(
    conn: &rusqlite::Connection,
    root_id: &str,
    max_depth: usize,
) -> Result<Vec<String>> {
    let mut ids = BTreeSet::new();
    ids.insert(root_id.to_string());
    let descendants = super::lineage_descendants(conn, root_id, max_depth)?;
    for node in descendants {
        ids.insert(node.id);
    }
    let marker_path = format!(
        "$.{}.{CONTAMINATED_FROM_KEY}",
        super::CONTAMINATION_METADATA_KEY
    );
    let mut stmt = conn.prepare(
        "SELECT id FROM memories \
         WHERE lifecycle_state = ?1 \
           AND json_valid(metadata) \
           AND json_type(metadata) = 'object' \
           AND json_extract(metadata, ?2) = ?3",
    )?;
    let rows = stmt.query_map(
        rusqlite::params![LifecycleState::Contaminated.as_str(), marker_path, root_id],
        |r| r.get::<_, String>(0),
    )?;
    for row in rows {
        ids.insert(row?);
    }
    Ok(ids.into_iter().collect())
}

/// Read-only preview of an atomic subtree decontamination (`G-13b`). Zero
/// writes and zero audit rows.
fn decontaminate_subtree_preview_sqlite(
    conn: &rusqlite::Connection,
    root_id: &str,
    max_depth: usize,
) -> Result<SubtreeDecontaminateReport> {
    use rusqlite::OptionalExtension;
    let candidates = collect_subtree_candidates_sqlite(conn, root_id, max_depth)?;
    let mut report = SubtreeDecontaminateReport {
        root_id: root_id.to_string(),
        dry_run: true,
        ..SubtreeDecontaminateReport::default()
    };
    let mut stmt = conn.prepare(SELECT_STATE_META_SQL)?;
    for id in &candidates {
        let row: Option<(String, Option<String>)> = stmt
            .query_row(rusqlite::params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let Some((state_str, meta)) = row else {
            continue;
        };
        report.candidates_inspected += 1;
        match LifecycleState::from_str(&state_str) {
            Some(LifecycleState::Contaminated) => {
                let plan = plan_release(parse_metadata(meta.as_deref()).as_ref());
                report.released_count += 1;
                report.released_ids.push(id.clone());
                report
                    .restored_states
                    .insert(id.clone(), plan.target.as_str().to_string());
            }
            Some(s) if s.is_system_only() => {
                report.skipped_system_only += 1;
            }
            Some(_) => {
                report.already_open += 1;
            }
            None => {}
        }
    }
    Ok(report)
}

/// Mutating half of atomic subtree decontamination on SQLite (`G-13b` + `G-13c`).
/// Runs inside ONE `BEGIN IMMEDIATE` transaction so every row restore and the
/// single `swarm.decontaminate` signed audit event commit or roll back together.
fn decontaminate_subtree_write_sqlite(
    conn: &mut rusqlite::Connection,
    root_id: &str,
    max_depth: usize,
    agent_id: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
) -> Result<SubtreeDecontaminateReport> {
    use rusqlite::OptionalExtension;
    // Unconditional record-stop gate at line 1 (B7 dominance).
    super::record_stop::gate_storage_conn(conn)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let candidates = collect_subtree_candidates_sqlite(&tx, root_id, max_depth)?;
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let mut report = SubtreeDecontaminateReport {
        root_id: root_id.to_string(),
        dry_run: false,
        ..SubtreeDecontaminateReport::default()
    };
    let mut released_entries: Vec<(String, ReleasePlan)> = Vec::new();
    {
        let mut read_stmt = tx.prepare(SELECT_STATE_META_SQL)?;
        let mut upd_stmt = tx.prepare(
            "UPDATE memories SET lifecycle_state = ?1, \
             metadata = CASE WHEN json_valid(metadata) THEN CASE WHEN json_type(metadata) = 'object' \
             THEN json_remove(metadata, '$.' || ?2) ELSE '{}' END ELSE '{}' END, \
             updated_at = ?3, version = MIN(version, 9223372036854775806) + 1 \
             WHERE id = ?4 AND lifecycle_state = ?5",
        )?;
        for id in &candidates {
            let row: Option<(String, Option<String>)> = read_stmt
                .query_row(rusqlite::params![id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            let Some((state_str, meta)) = row else {
                continue;
            };
            report.candidates_inspected += 1;
            match LifecycleState::from_str(&state_str) {
                Some(LifecycleState::Contaminated) => {
                    let plan = plan_release(parse_metadata(meta.as_deref()).as_ref());
                    let changed = upd_stmt.execute(rusqlite::params![
                        plan.target.as_str(),
                        super::CONTAMINATION_METADATA_KEY,
                        now,
                        id,
                        LifecycleState::Contaminated.as_str(),
                    ])?;
                    if changed == 1 {
                        report.released_count += 1;
                        report.released_ids.push(id.clone());
                        report
                            .restored_states
                            .insert(id.clone(), plan.target.as_str().to_string());
                        released_entries.push((id.clone(), plan));
                    }
                }
                Some(s) if s.is_system_only() => {
                    report.skipped_system_only += 1;
                }
                Some(_) => {
                    report.already_open += 1;
                }
                None => {}
            }
        }
    }
    if released_entries.is_empty() {
        // Idempotent no-op: write nothing and append no audit event.
        drop(tx);
        return Ok(report);
    }
    let kind = crate::signed_events::event_types::SWARM_DECONTAMINATE;
    let payload = decontaminate_subtree_audit_payload(
        root_id,
        &released_entries,
        agent_id,
        operator_key,
        &now,
    )?;
    let cause = crate::signed_events::compute_cause_hash(agent_id, kind, root_id, root_id);
    let (event, signer_key_id, verified) = build_decontaminate_signed_event(
        crate::signed_events::payload_hash(&payload),
        agent_id.to_string(),
        now,
        &cause,
        operator_key,
    )?;
    let anchor = crate::signed_events::append_signed_event_no_tx(&tx, &event)?;
    crate::signed_events::commit_and_emit(tx, anchor)?;
    warn_subtree_released(
        root_id,
        agent_id,
        report.released_count,
        &signer_key_id,
        &event.attest_level,
    );
    report.signed_event_id = Some(event.id);
    report.attest_level = Some(event.attest_level);
    report.signer_key_id = Some(signer_key_id);
    report.signature_verified = verified;
    Ok(report)
}

/// Atomically decontaminate a contaminated subtree rooted at `root_id` on
/// SQLite (`G-13b` + `G-13c`).
///
/// # Errors
///
/// Propagates record-stop refusals, lineage/SQL errors, and signing failures.
pub fn decontaminate_subtree_sqlite(
    conn: &mut rusqlite::Connection,
    root_id: &str,
    max_depth: usize,
    agent_id: &str,
    dry_run: bool,
    operator_key: Option<&OperatorDecontaminateKey>,
) -> Result<SubtreeDecontaminateReport> {
    let depth = clamp_subtree_depth(Some(max_depth));
    if dry_run {
        return decontaminate_subtree_preview_sqlite(conn, root_id, depth);
    }
    decontaminate_subtree_write_sqlite(conn, root_id, depth, agent_id, operator_key)
}

// ---------------------------------------------------------------------------
// G-17 — Auto-Discover Routine Freeze (shared pure matcher + SQLite helpers)
// ---------------------------------------------------------------------------

/// Discover all routine ids on SQLite whose `template`, `parameters`, or
/// `metadata` references any id in `contaminated_ids`. Returned sorted.
pub fn discover_referencing_routines_sqlite(
    conn: &rusqlite::Connection,
    contaminated_ids: &HashSet<&str>,
) -> Result<Vec<String>> {
    if contaminated_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt =
        conn.prepare("SELECT id, template, parameters, metadata FROM routines ORDER BY id ASC")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut matched = Vec::new();
    for row in rows {
        let (id, template, parameters, metadata) = row?;
        if routine_references_any_memory(&template, &parameters, &metadata, contaminated_ids) {
            matched.push(id);
        }
    }
    Ok(matched)
}

/// Read-only preview of routines that would be frozen (or are already frozen)
/// for `swarm_rewind --dry-run` (`G-17`). Returns `(frozen_ids, auto_discovered_ids)`.
pub fn preview_routines_to_freeze_sqlite(
    conn: &rusqlite::Connection,
    rewind_ids: &HashSet<&str>,
    explicit_ids: &[String],
    auto_freeze: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    use rusqlite::OptionalExtension;
    let should_discover = auto_freeze || !explicit_ids.is_empty();
    let discovered = if should_discover {
        discover_referencing_routines_sqlite(conn, rewind_ids)?
    } else {
        Vec::new()
    };
    let discovered_set: HashSet<&str> = discovered.iter().map(String::as_str).collect();
    let mut all_ids: BTreeSet<String> = explicit_ids.iter().cloned().collect();
    for id in &discovered {
        all_ids.insert(id.clone());
    }
    let mut frozen_ids = Vec::new();
    let mut auto_frozen_ids = Vec::new();
    let frozen_state = RoutineState::Frozen.as_str();
    let mut stmt = conn.prepare("SELECT state FROM routines WHERE id = ?1")?;
    for rid in all_ids {
        let st: Option<String> = stmt
            .query_row(rusqlite::params![rid], |r| r.get(0))
            .optional()?;
        if let Some(state) = st
            && (state == frozen_state || AUTO_FREEZE_ELIGIBLE_STATES.contains(&state.as_str()))
        {
            if discovered_set.contains(rid.as_str()) {
                auto_frozen_ids.push(rid.clone());
            }
            frozen_ids.push(rid);
        }
    }
    Ok((frozen_ids, auto_frozen_ids))
}

/// Atomically discover and freeze routines inside an open `swarm_rewind`
/// SQLite `BEGIN IMMEDIATE` transaction (`G-17`). Transitions `draft` /
/// `active` routines to `frozen` (setting `frozen_at`), keeps already-`frozen`
/// routines idempotently frozen, and returns `(frozen_ids, auto_discovered_ids)`.
pub fn freeze_routines_in_tx_sqlite(
    tx: &rusqlite::Transaction<'_>,
    rewind_ids: &HashSet<&str>,
    explicit_ids: &[String],
    auto_freeze: bool,
    frozen_at: i64,
) -> Result<(Vec<String>, Vec<String>)> {
    use rusqlite::OptionalExtension;
    // Unconditional record-stop gate at line 1 (B7 dominance).
    super::record_stop::gate_storage_conn(tx)?;
    let should_discover = auto_freeze || !explicit_ids.is_empty();
    let discovered = if should_discover {
        discover_referencing_routines_sqlite(tx, rewind_ids)?
    } else {
        Vec::new()
    };
    let discovered_set: HashSet<&str> = discovered.iter().map(String::as_str).collect();
    let mut all_ids: BTreeSet<String> = explicit_ids.iter().cloned().collect();
    for id in &discovered {
        all_ids.insert(id.clone());
    }
    let frozen_state = RoutineState::Frozen.as_str();
    let mut upd = tx.prepare(
        "UPDATE routines SET state = ?1, frozen_at = ?2 \
         WHERE id = ?3 AND state IN (?4, ?5)",
    )?;
    let mut check = tx.prepare("SELECT state FROM routines WHERE id = ?1")?;
    let mut frozen_ids = Vec::new();
    let mut auto_frozen_ids = Vec::new();
    for rid in all_ids {
        upd.execute(rusqlite::params![
            frozen_state,
            frozen_at,
            rid,
            AUTO_FREEZE_ELIGIBLE_STATES[0],
            AUTO_FREEZE_ELIGIBLE_STATES[1],
        ])?;
        let st: Option<String> = check
            .query_row(rusqlite::params![rid], |r| r.get(0))
            .optional()?;
        if st.as_deref() == Some(frozen_state) {
            if discovered_set.contains(rid.as_str()) {
                auto_frozen_ids.push(rid.clone());
            }
            frozen_ids.push(rid);
        }
    }
    Ok((frozen_ids, auto_frozen_ids))
}

/// `tracing` target of the operator route-OUT WARNs (#2402 release and the
/// R2.5 decontaminate) on both backends — one name, so a log filter set for
/// one catches both.
pub use crate::models::vocab::QUARANTINE_TRACE_TARGET;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_a_visible_prior_else_open_and_reads_the_marker() {
        let key = super::super::CONTAMINATION_METADATA_KEY;
        let meta = serde_json::json!({
            "k": 1,
            key: {
                "prior_lifecycle_state": "done",
                "contaminated_from": "root-1",
                "stamped_at": "2026-09-24T00:00:00+00:00",
            }
        })
        .to_string();
        let plan = plan_release(parse_metadata(Some(&meta)).as_ref());
        assert_eq!(plan.target, LifecycleState::Done);
        assert_eq!(plan.prior.as_deref(), Some("done"));
        assert_eq!(plan.contaminated_from.as_deref(), Some("root-1"));
        assert_eq!(
            plan.stamped_at.as_deref(),
            Some("2026-09-24T00:00:00+00:00")
        );
        for prior in [
            serde_json::json!("tombstoned"),
            serde_json::json!("quarantined"),
            serde_json::json!("contaminated"),
            serde_json::json!("nonsense"),
            serde_json::json!(7),
        ] {
            let m = serde_json::json!({ key: { "prior_lifecycle_state": prior } }).to_string();
            assert_eq!(
                plan_release(parse_metadata(Some(&m)).as_ref()).target,
                LifecycleState::Open
            );
        }
        assert_eq!(plan_release(None).target, LifecycleState::Open);
        assert_eq!(
            plan_release(parse_metadata(Some("not json")).as_ref()).target,
            LifecycleState::Open
        );
    }

    #[test]
    fn audit_payload_binds_the_released_marker() {
        let meta = serde_json::json!({
            super::super::CONTAMINATION_METADATA_KEY: {
                "prior_lifecycle_state": "blocked",
                "contaminated_from": "root-9",
                "stamped_at": "t0",
            }
        })
        .to_string();
        let plan = plan_release(parse_metadata(Some(&meta)).as_ref());
        let bytes = decontaminate_audit_payload_with_signer("m1", &plan, "op", None, "t1")
            .expect("payload");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(v["action"], "swarm.decontaminate");
        assert_eq!(v["memory_id"], "m1");
        assert_eq!(v["restored_to"], "blocked");
        assert_eq!(v["prior_lifecycle_state"], "blocked");
        assert_eq!(v["contaminated_from"], "root-9");
        assert_eq!(v["stamped_at"], "t0");
        assert_eq!(v["released_by"], "op");
        assert_eq!(v["timestamp"], "t1");
        assert!(v.get("signer_key_id").is_none());
    }

    #[test]
    fn operator_key_attestation_signs_verifies_and_rejects_wrong_key_or_tamper() {
        let key_a = OperatorDecontaminateKey::from_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]),
        );
        let key_b = OperatorDecontaminateKey::from_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[22u8; 32]),
        );
        let debug_str = format!("{key_a:?}");
        assert!(
            debug_str.contains(&key_a.signer_key_id()),
            "Debug must show signer_key_id"
        );
        assert!(
            !debug_str.contains("0b0b0b0b"),
            "Debug must never expose raw key bytes"
        );

        let payload_hash = crate::signed_events::payload_hash(b"subtree-payload");
        let cause = crate::signed_events::compute_cause_hash(
            "ai:op",
            crate::signed_events::event_types::SWARM_DECONTAMINATE,
            "root-1",
            "root-1",
        );
        let (event, key_id, verified) = build_decontaminate_signed_event(
            payload_hash,
            "ai:op".to_string(),
            "2026-12-06T00:00:00Z".to_string(),
            &cause,
            Some(&key_a),
        )
        .expect("build event");
        assert!(verified);
        assert_eq!(key_id, key_a.signer_key_id());
        assert_eq!(event.attest_level, AttestLevel::SelfSigned.as_str());
        assert!(verify_operator_decontaminate_event(
            &event,
            &key_a.verifying_key()
        ));
        assert!(!verify_operator_decontaminate_event(
            &event,
            &key_b.verifying_key()
        ));

        let mut tampered = event.clone();
        tampered.payload_hash[0] ^= 0xff;
        assert!(!verify_operator_decontaminate_event(
            &tampered,
            &key_a.verifying_key()
        ));

        let mut wrong_type = event.clone();
        wrong_type.event_type = "swarm.rewind".to_string();
        assert!(!verify_operator_decontaminate_event(
            &wrong_type,
            &key_a.verifying_key()
        ));
    }

    #[test]
    fn routine_reference_matcher_is_exact_linear_and_avoids_prefix_collisions() {
        let targets: HashSet<&str> = ["mem-1", "root-abc", "ns.id:42"].into_iter().collect();
        // Exact JSON string match
        assert!(routine_references_any_memory(
            r#"{"steps":[{"memory_id":"mem-1"}]}"#,
            "[]",
            "{}",
            &targets
        ));
        // Token-bounded URI/prose match in metadata trigger
        assert!(routine_references_any_memory(
            "{}",
            "[]",
            r#"{"trigger":"memory:root-abc"}"#,
            &targets
        ));
        // Map key reference
        assert!(routine_references_any_memory(
            "{}",
            "[]",
            r#"{"sources":{"mem-1":true}}"#,
            &targets
        ));
        // Custom id containing `.` and `:`
        assert!(routine_references_any_memory(
            "{}",
            "[]",
            r#"{"ref":"see ns.id:42 please"}"#,
            &targets
        ));
        // Malformed JSON raw fallback
        assert!(routine_references_any_memory(
            "not-json mem-1 tail",
            "[]",
            "{}",
            &targets
        ));
        // Prefix collision must NOT match (`mem-1` must not match `mem-10` or `mem-1a`)
        assert!(!routine_references_any_memory(
            r#"{"steps":[{"memory_id":"mem-10"},{"memory_id":"mem-1a"}]}"#,
            r#"["root-abcd"]"#,
            r#"{"note":"my-mem-1"}"#,
            &targets
        ));
        // Linear-time guard on 120K input
        let big = format!(r#"{{"pad":"{}","end":"other"}}"#, "x".repeat(120_000));
        let start = std::time::Instant::now();
        assert!(!routine_references_any_memory(&big, "[]", "{}", &targets));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "linear scan must finish quickly"
        );
    }

    #[test]
    fn clamp_subtree_depth_enforces_bounds() {
        assert_eq!(clamp_subtree_depth(None), super::super::LINEAGE_MAX_DEPTH);
        assert_eq!(
            clamp_subtree_depth(Some(0)),
            super::super::LINEAGE_MAX_DEPTH
        );
        assert_eq!(clamp_subtree_depth(Some(2)), 2);
        assert_eq!(
            clamp_subtree_depth(Some(999_999)),
            super::super::LINEAGE_MAX_DEPTH
        );
    }
}

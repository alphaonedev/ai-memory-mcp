// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Row-locking read of an action's current state: the compare-and-swap window
/// opener shared by `action_transition`, `action_transition_cas` and the
/// #4024 `action_transition_cas_once` (one spelling, one lock discipline).
pub(super) const PG_ACTION_STATE_FOR_UPDATE: &str =
    "SELECT state FROM actions WHERE id = $1 FOR UPDATE";

/// #1709 Pillar 1 — `actions` by-id SELECT (canonical column order matching
/// [`pg_row_to_action`]). One definition shared by the by-id reads.
pub(super) const PG_ACTION_SELECT_BY_ID: &str = "SELECT id, namespace, kind, state, title, payload, \
     priority, agent_id, claimed_by, vector_clock, metadata, created_at, updated_at \
     FROM actions WHERE id = $1";

/// Map a postgres row (the action column order) to an
/// [`crate::models::Action`]. JSON columns are TEXT (parity with sqlite).
/// Shared by `action_get` / `action_transition` / `action_list`.
pub(super) fn pg_row_to_action(
    r: &sqlx::postgres::PgRow,
) -> StoreResult<ai_memory_core::models::Action> {
    use sqlx::Row;
    let g = |k: &str, e: sqlx::Error| to_store_err(k, e);
    let state: String = r.try_get("state").map_err(|e| g("action.state", e))?;
    let payload: String = r.try_get("payload").map_err(|e| g("action.payload", e))?;
    let vector_clock: String = r
        .try_get("vector_clock")
        .map_err(|e| g("action.vector_clock", e))?;
    let metadata: String = r.try_get("metadata").map_err(|e| g("action.metadata", e))?;
    Ok(ai_memory_core::models::Action {
        id: r.try_get("id").map_err(|e| g("action.id", e))?,
        namespace: r
            .try_get("namespace")
            .map_err(|e| g("action.namespace", e))?,
        kind: r.try_get("kind").map_err(|e| g("action.kind", e))?,
        state: ai_memory_core::models::ActionState::from_str(&state).unwrap_or_default(),
        title: r.try_get("title").map_err(|e| g("action.title", e))?,
        payload: serde_json::from_str(&payload).unwrap_or(serde_json::Value::Null),
        priority: r.try_get("priority").map_err(|e| g("action.priority", e))?,
        agent_id: r.try_get("agent_id").ok(),
        claimed_by: r
            .try_get(ai_memory_core::models::mcp_names::CLAIMED_BY)
            .ok(),
        vector_clock: serde_json::from_str(&vector_clock).unwrap_or(serde_json::Value::Null),
        metadata: serde_json::from_str(&metadata).unwrap_or(serde_json::Value::Null),
        created_at: r
            .try_get(ai_memory_core::models::field_names::CREATED_AT)
            .map_err(|e| g("action.created_at", e))?,
        updated_at: r
            .try_get("updated_at")
            .map_err(|e| g("action.updated_at", e))?,
    })
}

/// v1.0.0 #3180 — the `pending_actions` projection shared by `get_pending`
/// and [`pg_get_pending_in_tx`]. Extracted (not duplicated) so the row that
/// the governance audit hashes is projected by the SAME code the read
/// surface returns.
pub(super) const PG_PENDING_ACTION_SELECT: &str = "SELECT id, action_type, memory_id, namespace, payload, \
     requested_by, requested_at, status, decided_by, decided_at, approvals, \
     decision_sig, decision_sig_version \
     FROM pending_actions WHERE id = $1";

/// #1709 Pillar 1 — `leases` by-action-id SELECT (canonical order for
/// [`pg_row_to_lease`]).
pub(super) const PG_LEASE_SELECT_BY_ID: &str = "SELECT action_id, holder, acquired_at, expires_at, heartbeat_at FROM leases WHERE action_id = $1";

/// Map a postgres row to a [`crate::models::Lease`].
pub(super) fn pg_row_to_lease(
    r: &sqlx::postgres::PgRow,
) -> StoreResult<ai_memory_core::models::Lease> {
    use sqlx::Row;
    let g = |k: &str, e: sqlx::Error| to_store_err(k, e);
    Ok(ai_memory_core::models::Lease {
        action_id: r
            .try_get("action_id")
            .map_err(|e| g("lease.action_id", e))?,
        holder: r.try_get("holder").map_err(|e| g("lease.holder", e))?,
        acquired_at: r
            .try_get("acquired_at")
            .map_err(|e| g("lease.acquired_at", e))?,
        expires_at: r
            .try_get("expires_at")
            .map_err(|e| g("lease.expires_at", e))?,
        heartbeat_at: r
            .try_get("heartbeat_at")
            .map_err(|e| g("lease.heartbeat_at", e))?,
    })
}

/// #1709 Pillar 1 — `signals` by-id SELECT (canonical column order matching
/// [`pg_row_to_signal`]). One definition shared by the by-id reads.
pub(super) const PG_SIGNAL_SELECT_BY_ID: &str = "SELECT id, namespace, from_agent, to_agent, subject, body, signal_type, in_reply_to, \
     correlation_id, reference_ids, created_at, expires_at, delivered_at, read_at, \
     acknowledged_at, signature, sender_pubkey FROM signals WHERE id = $1";

/// Map a postgres row (the signal column order) to a [`crate::models::Signal`].
/// JSON columns (`body`, `reference_ids`) are TEXT (parity with sqlite); the
/// Ed25519 `signature` / `sender_pubkey` columns are BYTEA → `Vec<u8>`; epoch
/// columns are BIGINT → `i64` / `Option<i64>`. Shared by `signal_get` /
/// `signal_inbox` / `signal_thread`.
pub(super) fn pg_row_to_signal(
    r: &sqlx::postgres::PgRow,
) -> StoreResult<ai_memory_core::models::Signal> {
    use sqlx::Row;
    let g = |k: &str, e: sqlx::Error| to_store_err(k, e);
    let signal_type: String = r
        .try_get("signal_type")
        .map_err(|e| g("signal.signal_type", e))?;
    let body: String = r.try_get("body").map_err(|e| g("signal.body", e))?;
    let reference_ids: String = r
        .try_get("reference_ids")
        .map_err(|e| g("signal.reference_ids", e))?;
    Ok(ai_memory_core::models::Signal {
        id: r.try_get("id").map_err(|e| g("signal.id", e))?,
        namespace: r
            .try_get("namespace")
            .map_err(|e| g("signal.namespace", e))?,
        from_agent: r
            .try_get("from_agent")
            .map_err(|e| g("signal.from_agent", e))?,
        to_agent: r.try_get("to_agent").ok(),
        subject: r.try_get("subject").map_err(|e| g("signal.subject", e))?,
        body: serde_json::from_str(&body).unwrap_or(serde_json::Value::Null),
        signal_type: ai_memory_core::models::SignalType::from_str(&signal_type).unwrap_or_default(),
        in_reply_to: r.try_get("in_reply_to").ok(),
        correlation_id: r
            .try_get(ai_memory_core::models::field_names::CORRELATION_ID)
            .ok(),
        reference_ids: serde_json::from_str(&reference_ids).unwrap_or(serde_json::Value::Null),
        created_at: r
            .try_get(ai_memory_core::models::field_names::CREATED_AT)
            .map_err(|e| g("signal.created_at", e))?,
        expires_at: r.try_get("expires_at").ok(),
        delivered_at: r.try_get("delivered_at").ok(),
        read_at: r.try_get("read_at").ok(),
        acknowledged_at: r.try_get("acknowledged_at").ok(),
        signature: r
            .try_get("signature")
            .map_err(|e| g("signal.signature", e))?,
        sender_pubkey: r
            .try_get("sender_pubkey")
            .map_err(|e| g("signal.sender_pubkey", e))?,
    })
}

/// #1709 Pillar 1 — `checkpoints` by-id SELECT (canonical column order
/// matching [`pg_row_to_checkpoint`]). One definition shared by the by-id
/// reads.
pub(super) const PG_CHECKPOINT_SELECT_BY_ID: &str = "SELECT id, namespace, title, condition_type, condition, state, created_by, resolved_by, \
     resolution, resolution_note, signature, resolver_pubkey, created_at, deadline_at, \
     resolved_at, metadata FROM checkpoints WHERE id = $1";

/// Map a postgres row (the checkpoint column order) to a
/// [`crate::models::Checkpoint`]. JSON columns (`condition`, `metadata`) are
/// TEXT (parity with sqlite); the Ed25519 `signature` / `resolver_pubkey`
/// columns are nullable BYTEA → `Vec<u8>` (NULL collapses to an empty vec
/// for an unattested row); epoch columns are BIGINT → `i64` / `Option<i64>`.
/// Shared by `checkpoint_get` / `checkpoint_list` / `checkpoint_query` /
/// `checkpoint_resolve`.
pub(super) fn pg_row_to_checkpoint(
    r: &sqlx::postgres::PgRow,
) -> StoreResult<ai_memory_core::models::Checkpoint> {
    use sqlx::Row;
    let g = |k: &str, e: sqlx::Error| to_store_err(k, e);
    let condition_type: String = r
        .try_get("condition_type")
        .map_err(|e| g("checkpoint.condition_type", e))?;
    let condition: String = r
        .try_get("condition")
        .map_err(|e| g("checkpoint.condition", e))?;
    let state: String = r.try_get("state").map_err(|e| g("checkpoint.state", e))?;
    let metadata: String = r
        .try_get("metadata")
        .map_err(|e| g("checkpoint.metadata", e))?;
    Ok(ai_memory_core::models::Checkpoint {
        id: r.try_get("id").map_err(|e| g("checkpoint.id", e))?,
        namespace: r
            .try_get("namespace")
            .map_err(|e| g("checkpoint.namespace", e))?,
        title: r.try_get("title").map_err(|e| g("checkpoint.title", e))?,
        condition_type: ai_memory_core::models::ConditionType::from_str(&condition_type)
            .unwrap_or_default(),
        condition: serde_json::from_str(&condition).unwrap_or(serde_json::Value::Null),
        state: ai_memory_core::models::CheckpointState::from_str(&state).unwrap_or_default(),
        created_by: r
            .try_get(ai_memory_core::models::field_names::CREATED_BY)
            .map_err(|e| g("checkpoint.created_by", e))?,
        resolved_by: r.try_get("resolved_by").ok(),
        resolution: r.try_get("resolution").ok(),
        resolution_note: r.try_get("resolution_note").ok(),
        signature: r
            .try_get::<Option<Vec<u8>>, _>("signature")
            .map_err(|e| g("checkpoint.signature", e))?
            .unwrap_or_default(),
        resolver_pubkey: r
            .try_get::<Option<Vec<u8>>, _>("resolver_pubkey")
            .map_err(|e| g("checkpoint.resolver_pubkey", e))?
            .unwrap_or_default(),
        created_at: r
            .try_get(ai_memory_core::models::field_names::CREATED_AT)
            .map_err(|e| g("checkpoint.created_at", e))?,
        deadline_at: r.try_get("deadline_at").ok(),
        resolved_at: r.try_get("resolved_at").ok(),
        metadata: serde_json::from_str(&metadata).unwrap_or(serde_json::Value::Null),
    })
}

/// #1709 Pillar 1 — `routines` by-id SELECT (canonical column order matching
/// [`pg_row_to_routine`]). One definition shared by the by-id reads.
pub(super) const PG_ROUTINE_SELECT_BY_ID: &str = "SELECT id, namespace, name, template, parameters, state, created_by, created_at, \
     frozen_at, signature, signer_pubkey, metadata FROM routines WHERE id = $1";

/// Map a postgres row (the routine column order) to a
/// [`crate::models::Routine`]. JSON columns (`template`, `parameters`,
/// `metadata`) are TEXT (parity with sqlite); the Ed25519 `signature` /
/// `signer_pubkey` columns are nullable BYTEA → `Vec<u8>` (NULL collapses to
/// an empty vec for an unfrozen row); epoch columns are BIGINT → `i64` /
/// `Option<i64>`. Shared by `routine_get` / `routine_list` / `routine_freeze`.
pub(super) fn pg_row_to_routine(
    r: &sqlx::postgres::PgRow,
) -> StoreResult<ai_memory_core::models::Routine> {
    use sqlx::Row;
    let g = |k: &str, e: sqlx::Error| to_store_err(k, e);
    let template: String = r
        .try_get("template")
        .map_err(|e| g("routine.template", e))?;
    let parameters: String = r
        .try_get("parameters")
        .map_err(|e| g("routine.parameters", e))?;
    let state: String = r.try_get("state").map_err(|e| g("routine.state", e))?;
    let metadata: String = r
        .try_get("metadata")
        .map_err(|e| g("routine.metadata", e))?;
    Ok(ai_memory_core::models::Routine {
        id: r.try_get("id").map_err(|e| g("routine.id", e))?,
        namespace: r
            .try_get("namespace")
            .map_err(|e| g("routine.namespace", e))?,
        name: r.try_get("name").map_err(|e| g("routine.name", e))?,
        template: serde_json::from_str(&template).unwrap_or(serde_json::Value::Null),
        parameters: serde_json::from_str(&parameters).unwrap_or(serde_json::Value::Null),
        state: ai_memory_core::models::RoutineState::from_str(&state).unwrap_or_default(),
        created_by: r
            .try_get(ai_memory_core::models::field_names::CREATED_BY)
            .map_err(|e| g("routine.created_by", e))?,
        created_at: r
            .try_get(ai_memory_core::models::field_names::CREATED_AT)
            .map_err(|e| g("routine.created_at", e))?,
        frozen_at: r.try_get("frozen_at").ok(),
        signature: r
            .try_get::<Option<Vec<u8>>, _>("signature")
            .map_err(|e| g("routine.signature", e))?
            .unwrap_or_default(),
        signer_pubkey: r
            .try_get::<Option<Vec<u8>>, _>("signer_pubkey")
            .map_err(|e| g("routine.signer_pubkey", e))?
            .unwrap_or_default(),
        metadata: serde_json::from_str(&metadata).unwrap_or(serde_json::Value::Null),
    })
}

/// #1709 Pillar 1 — `routine_runs` by-id SELECT (canonical column order
/// matching [`pg_row_to_routine_run`]). One definition shared by the by-id
/// reads.
pub(super) const PG_ROUTINE_RUN_SELECT_BY_ID: &str = "SELECT id, routine_id, namespace, arguments, state, created_action_ids, \
     started_at, finished_at, error, metadata FROM routine_runs WHERE id = $1";

/// Map a postgres row (the routine-run column order) to a
/// [`crate::models::RoutineRun`]. JSON columns (`arguments`,
/// `created_action_ids`, `metadata`) are TEXT (parity with sqlite); epoch
/// columns are BIGINT → `i64` / `Option<i64>`. Shared by `routine_run_get` /
/// `routine_runs_for` / `routine_run_set_state`.
pub(super) fn pg_row_to_routine_run(
    r: &sqlx::postgres::PgRow,
) -> StoreResult<ai_memory_core::models::RoutineRun> {
    use sqlx::Row;
    let g = |k: &str, e: sqlx::Error| to_store_err(k, e);
    let arguments: String = r
        .try_get("arguments")
        .map_err(|e| g("routine_run.arguments", e))?;
    let state: String = r.try_get("state").map_err(|e| g("routine_run.state", e))?;
    let created_action_ids: String = r
        .try_get("created_action_ids")
        .map_err(|e| g("routine_run.created_action_ids", e))?;
    let metadata: String = r
        .try_get("metadata")
        .map_err(|e| g("routine_run.metadata", e))?;
    Ok(ai_memory_core::models::RoutineRun {
        id: r.try_get("id").map_err(|e| g("routine_run.id", e))?,
        routine_id: r
            .try_get("routine_id")
            .map_err(|e| g("routine_run.routine_id", e))?,
        namespace: r
            .try_get("namespace")
            .map_err(|e| g("routine_run.namespace", e))?,
        arguments: serde_json::from_str(&arguments).unwrap_or(serde_json::Value::Null),
        state: ai_memory_core::models::RoutineRunState::from_str(&state).unwrap_or_default(),
        created_action_ids: serde_json::from_str(&created_action_ids)
            .unwrap_or(serde_json::Value::Null),
        started_at: r
            .try_get("started_at")
            .map_err(|e| g("routine_run.started_at", e))?,
        finished_at: r.try_get("finished_at").ok(),
        error: r.try_get("error").ok(),
        metadata: serde_json::from_str(&metadata).unwrap_or(serde_json::Value::Null),
    })
}

/// v1.0.0 #2167 (#2183) — env knob for the OPT-IN postgres FOREIGN-space
/// heal. When truthy, the serve-boot embedding-backfill sweep's
/// `list_unembedded` scan ALSO returns rows stamped with a non-active
/// `embedding_space` (the post-same-dim-model-swap state [G2] refuses to
/// auto-adopt), so they are re-derived from durable text under the live
/// embedder and re-stamped into the active space. Default OFF
/// (byte-identical): re-embedding a large foreign corpus is a paced,
/// opt-in operation — not a silent boot cost. The `ai-memory reembed` CLI
/// is sqlite-only; this is the postgres-native heal path.
pub(super) const PG_HEAL_FOREIGN_SPACE_ENV: &str = "AI_MEMORY_PG_HEAL_FOREIGN_SPACE";

/// Resolve the opt-in [`PG_HEAL_FOREIGN_SPACE_ENV`] knob (default `false`).
/// Truthy tokens: `1`/`true`/`yes`/`on` (case-insensitive, trimmed) —
/// mirrors the direct-read boolean-knob grammar used across the federation
/// knobs.
pub(super) fn pg_heal_foreign_space_enabled() -> bool {
    std::env::var(PG_HEAL_FOREIGN_SPACE_ENV).is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Exclusive upper bound for a byte-ordered prefix range: the smallest
/// string strictly greater than every string starting with `prefix`.
///
/// Increments the last byte that is `< 0xFF`, dropping any trailing
/// `0xFF` bytes. Returns `None` when no such bound exists (empty prefix,
/// or all-`0xFF`), in which case the caller uses an open-ended `>=`
/// lower bound only. Valid for the database's byte-ordered (C) collation.
pub(super) fn prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut bytes = prefix.as_bytes().to_vec();
    while let Some(&last) = bytes.last() {
        if last < 0xFF {
            // ERRORS-07 — provably infallible: the `while let Some(&last) =
            // bytes.last()` guard two lines above proves the vec is non-empty,
            // so `last_mut()` is `Some`. The message records the invariant so a
            // future refactor that breaks it is self-diagnosing.
            *bytes
                .last_mut()
                .expect("bytes.last() matched Some in the while-let guard above") = last + 1;
            // Bytes before the incremented one stay valid UTF-8; the
            // incremented tail byte keeps any multi-byte sequence's lead
            // bytes intact for ASCII prefixes (our namespaces are ASCII).
            return String::from_utf8(bytes).ok();
        }
        bytes.pop();
    }
    None
}

pub(super) fn parse_rfc3339_opt(s: Option<&str>) -> Option<DateTime<Utc>> {
    s.and_then(|raw| DateTime::parse_from_rfc3339(raw).ok().map(Into::into))
}

pub(super) fn parse_rfc3339_required(s: &str) -> StoreResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(Into::into)
        .map_err(|e| StoreError::IntegrityFailed {
            detail: format!("invalid rfc3339 timestamp {s}: {e}"),
        })
}

/// v0.7.0.1 G3 — clamp a `DateTime<Utc>` to microsecond precision.
///
/// PostgreSQL's `TIMESTAMPTZ` column stores microseconds since epoch
/// as int8; sub-microsecond digits are silently dropped by the type's
/// input function. Pre-fix, the `link_internal` sign path committed to
/// a `chrono::Utc::now()`-derived RFC3339 string with whatever
/// sub-second precision chrono emitted (nanoseconds when non-zero on
/// Linux), then INSERT'd that nanosecond-resolution
/// `chrono::DateTime<Utc>` into the `valid_from` TIMESTAMPTZ column.
/// On `verify_link`, the round-tripped value came back at microsecond
/// precision — the canonical CBOR re-derivation produced different
/// bytes than what was signed, and Ed25519 rejected the signature
/// (HALT R1b finding G3 / S52).
///
/// Truncating to microseconds on both sign and verify paths makes the
/// CBOR shape stable across the storage boundary. We use
/// `with_nanosecond` rather than `Duration` arithmetic because chrono
/// guarantees `with_nanosecond(_)` is total within `[0, 2_000_000_000)`
/// — `(self.nanosecond() / 1000) * 1000` is always in range, so the
/// `unwrap_or(self)` here is purely a typing convenience.
pub(super) fn truncate_to_microseconds(t: DateTime<Utc>) -> DateTime<Utc> {
    use chrono::Timelike;
    let micros = t.nanosecond() / 1_000;
    t.with_nanosecond(micros * 1_000).unwrap_or(t)
}

/// v0.7.0 Continuation 6 — adapter row-to-`QuotaStatus` projection.
/// Lifted to a free function so both `quota_status` and
/// `quota_status_list` can reuse the same shape.
pub(super) fn row_to_quota_status(row: &sqlx::postgres::PgRow) -> StoreResult<QuotaStatus> {
    let agent_id: String = row
        .try_get("agent_id")
        .map_err(|e| to_store_err("read quota agent_id", e))?;
    // v0.7.0 #1156 — namespace column added in schema v50. Tolerate
    // its absence (returns `_global` sentinel) so rollup queries that
    // synthesise columns can reuse this helper.
    let namespace: String = row
        .try_get("namespace")
        .unwrap_or_else(|_| ai_memory_security::quotas::GLOBAL_NAMESPACE.to_string());
    let max_memories_per_day: i64 = row
        .try_get("max_memories_per_day")
        .map_err(|e| to_store_err("read max_memories_per_day", e))?;
    let max_storage_bytes: i64 = row
        .try_get("max_storage_bytes")
        .map_err(|e| to_store_err("read max_storage_bytes", e))?;
    let max_links_per_day: i64 = row
        .try_get("max_links_per_day")
        .map_err(|e| to_store_err("read max_links_per_day", e))?;
    let current_memories_today: i64 = row
        .try_get("current_memories_today")
        .map_err(|e| to_store_err("read current_memories_today", e))?;
    let current_storage_bytes: i64 = row
        .try_get("current_storage_bytes")
        .map_err(|e| to_store_err("read current_storage_bytes", e))?;
    let current_links_today: i64 = row
        .try_get("current_links_today")
        .map_err(|e| to_store_err("read current_links_today", e))?;
    let day_started_at: DateTime<Utc> = row
        .try_get("day_started_at")
        .map_err(|e| to_store_err("read day_started_at", e))?;
    let created_at: DateTime<Utc> = row
        .try_get(field_names::CREATED_AT)
        .map_err(|e| to_store_err(READ_CREATED_AT, e))?;
    let updated_at: DateTime<Utc> = row
        .try_get(field_names::UPDATED_AT)
        .map_err(|e| to_store_err("read updated_at", e))?;
    Ok(QuotaStatus {
        agent_id,
        namespace,
        max_memories_per_day,
        max_storage_bytes,
        max_links_per_day,
        current_memories_today,
        current_storage_bytes,
        current_links_today,
        day_started_at: day_started_at.to_rfc3339(),
        created_at: created_at.to_rfc3339(),
        updated_at: updated_at.to_rfc3339(),
    })
}

impl PostgresStore {
    /// Map a `memories` row into a [`Memory`], FAIL-CLOSED on an undecryptable
    /// at-rest envelope. Postgres twin of `crate::storage::row_to_memory`; use
    /// it for TARGETED reads (`get` by id) and completeness-critical egress.
    /// Discovery scans use [`Self::row_to_memory_scan`].
    pub(super) fn row_to_memory(row: &sqlx::postgres::PgRow) -> StoreResult<Memory> {
        match Self::row_to_memory_with_policy(
            row,
            ai_memory_sal::sal_types::DecryptFailurePolicy::FailClosed,
        )? {
            Some(memory) => Ok(memory),
            // Unreachable by construction: `FailClosed` converts an
            // undecryptable envelope into `Err` inside the mapper.
            None => Err(StoreError::IntegrityFailed {
                detail: "row_to_memory: fail-closed policy yielded no row".to_string(),
            }),
        }
    }

    /// v1.0.0 #2383 (N1) — scan-flavoured row mapper: `Ok(None)` means "this
    /// row could not be decrypted and was SKIPPED" (WARN + metric already
    /// emitted). `Err` still signals a REAL read failure, so a schema problem
    /// is never mistaken for a skippable poison row. Postgres twin of
    /// `crate::storage::row_to_memory_scan` — see
    /// `crate::storage::DecryptFailurePolicy` for why targeted reads stay
    /// fail-closed while bulk scans degrade.
    pub(super) fn row_to_memory_scan(row: &sqlx::postgres::PgRow) -> StoreResult<Option<Memory>> {
        Self::row_to_memory_with_policy(
            row,
            ai_memory_sal::sal_types::DecryptFailurePolicy::SkipRow,
        )
    }

    pub(super) fn row_to_memory_with_policy(
        row: &sqlx::postgres::PgRow,
        policy: ai_memory_sal::sal_types::DecryptFailurePolicy,
    ) -> StoreResult<Option<Memory>> {
        let created_at: DateTime<Utc> = row
            .try_get(field_names::CREATED_AT)
            .map_err(|e| to_store_err(READ_CREATED_AT, e))?;
        let updated_at: DateTime<Utc> = row
            .try_get(field_names::UPDATED_AT)
            .map_err(|e| to_store_err("read updated_at", e))?;
        let last_accessed_at: Option<DateTime<Utc>> = row
            .try_get(field_names::LAST_ACCESSED_AT)
            .map_err(|e| to_store_err("read last_accessed_at", e))?;
        let expires_at: Option<DateTime<Utc>> = row
            .try_get(field_names::EXPIRES_AT)
            .map_err(|e| to_store_err("read expires_at", e))?;

        let tier_str: String = row
            .try_get("tier")
            .map_err(|e| to_store_err("read tier", e))?;
        let tier = Tier::from_str(&tier_str).ok_or_else(|| StoreError::IntegrityFailed {
            detail: format!("invalid tier value: {tier_str}"),
        })?;

        // #1636 — pre-read the id so corrupt-provenance warns can name
        // the row (parity with the sqlite mapper's COR-3 hardening).
        let row_id: String = row.try_get("id").map_err(|e| to_store_err("read id", e))?;

        let tags_json: serde_json::Value = row
            .try_get("tags")
            .map_err(|e| to_store_err("read tags", e))?;
        let tags: Vec<String> = serde_json::from_value(tags_json).unwrap_or_default();

        let metadata: serde_json::Value = row
            .try_get("metadata")
            .map_err(|e| to_store_err("read metadata", e))?;

        // v0.7.0 Task 1/8 — read the v31 column; tolerate pre-v31 reads
        // (column missing on a freshly-restored backup, for instance) by
        // falling back to 0, which matches the SQL-side `DEFAULT 0`.
        let reflection_depth: i32 = row.try_get(field_names::REFLECTION_DEPTH).unwrap_or(0);
        // L1-1 — read the Postgres-side memory_kind column. Falls back to
        // Observation on pre-v30 rows and on any unrecognised value.
        let memory_kind: ai_memory_core::models::MemoryKind = row
            .try_get::<String, _>(field_names::MEMORY_KIND)
            .ok()
            .and_then(|s| ai_memory_core::models::MemoryKind::from_str(&s))
            .unwrap_or_default();

        let mut memory = Memory {
            id: row_id.clone(),
            tier,
            namespace: row
                .try_get("namespace")
                .map_err(|e| to_store_err(READ_NAMESPACE, e))?,
            title: row
                .try_get("title")
                .map_err(|e| to_store_err(READ_TITLE, e))?,
            content: row
                .try_get("content")
                .map_err(|e| to_store_err("read content", e))?,
            tags,
            priority: row
                .try_get("priority")
                .map_err(|e| to_store_err("read priority", e))?,
            confidence: row
                .try_get(field_names::CONFIDENCE)
                .map_err(|e| to_store_err("read confidence", e))?,
            source: row
                .try_get("source")
                .map_err(|e| to_store_err("read source", e))?,
            access_count: row
                .try_get(field_names::ACCESS_COUNT)
                .map_err(|e| to_store_err("read access_count", e))?,
            created_at: created_at.to_rfc3339(),
            updated_at: updated_at.to_rfc3339(),
            last_accessed_at: last_accessed_at.map(|t| t.to_rfc3339()),
            // #2515 / C1/#2462 — TIMESTAMPTZ → string must be micros+Z
            // (canonical RFC3339), not chrono's default `+00:00`.
            // Sqlite stores TEXT already canonicalized; a pg get() that
            // emitted `+00:00` broke lexical TTL compare + sqlite↔pg
            // parity (`tests/expiry_floor_restore_2515.rs`).
            expires_at: expires_at.map(ai_memory_core::validate::render_canonical_utc),
            metadata,
            reflection_depth,
            memory_kind,
            // v0.7.0 QW-2 — pre-v36 rows lack these columns; tolerate the
            // missing-column error and fall back to NULL (matches SQLite
            // path behaviour for backups predating the persona migration).
            entity_id: row
                .try_get::<Option<String>, _>("entity_id")
                .unwrap_or(None),
            persona_version: row
                .try_get::<Option<i32>, _>(field_names::PERSONA_VERSION)
                .unwrap_or(None),
            // v0.7.0 Form 4 — Postgres v37 fact-provenance columns. The
            // SQL DEFAULT '[]' on `citations` keeps legacy rows visible
            // as the empty vec; pre-v37 backups missing the column hit
            // the `.unwrap_or_default()` fallthrough below.
            citations: match row.try_get::<String, _>("citations") {
                // Pre-v37 backup: column absent — silent empty is correct.
                Err(_) => Vec::new(),
                Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
                    // #1636 — corrupt CONTENT is observable (COR-3
                    // parity with the sqlite mapper), not silently
                    // defaulted.
                    tracing::warn!(memory_id = %row_id, "corrupt citations JSON in postgres row: {e}");
                    ai_memory_security::metrics::record_corrupt_provenance("citations");
                    Vec::new()
                }),
            },
            source_uri: row
                .try_get::<Option<String>, _>(field_names::SOURCE_URI)
                .unwrap_or(None),
            source_span: row
                .try_get::<Option<String>, _>(COL_SOURCE_SPAN)
                .unwrap_or(None)
                .and_then(|s| match serde_json::from_str(&s) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        // #1636 — COR-3 observability parity.
                        tracing::warn!(memory_id = %row_id, "corrupt source_span JSON in postgres row: {e}");
                        ai_memory_security::metrics::record_corrupt_provenance(field_names::SOURCE_SPAN);
                        None
                    }
                }),
            // v0.7.0 Form 5 — Postgres v38 confidence-provenance columns.
            // Pre-v38 backups missing the column hit the `.ok()`
            // fallthrough; legacy rows resolve to `CallerProvided`
            // (the SQL DEFAULT on the v38 column).
            confidence_source: row
                .try_get::<String, _>(field_names::CONFIDENCE_SOURCE)
                .ok()
                .and_then(|s| ai_memory_core::models::ConfidenceSource::from_str(&s))
                .unwrap_or_default(),
            confidence_signals: row
                .try_get::<Option<String>, _>(COL_CONFIDENCE_SIGNALS)
                .unwrap_or(None)
                .and_then(|s| match serde_json::from_str(&s) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        // #1636 — COR-3 observability parity.
                        tracing::warn!(memory_id = %row_id, "corrupt confidence_signals JSON in postgres row: {e}");
                        ai_memory_security::metrics::record_corrupt_provenance(COL_CONFIDENCE_SIGNALS);
                        None
                    }
                }),
            confidence_decayed_at: row
                .try_get::<Option<String>, _>(field_names::CONFIDENCE_DECAYED_AT)
                .unwrap_or(None),
            // v0.7.0 Provenance Gap 1 (#884) — read the v42 column.
            // Pre-v42 rows / backups missing the column fall back to
            // the SQL DEFAULT (1) via `default_memory_version()`.
            version: row
                .try_get::<i64, _>("version")
                .unwrap_or_else(|_| ai_memory_core::models::default_memory_version()),
            // v0.8.0 Pillar 2 (#1709) — read the v64 column. Pre-v64 rows /
            // backups missing the column fall back to `Open` (SQL DEFAULT)
            // and any unrecognised future value reads as `Open`.
            lifecycle_state: row
                .try_get::<String, _>(field_names::LIFECYCLE_STATE)
                .ok()
                .and_then(|s| ai_memory_core::models::LifecycleState::from_str(&s))
                .unwrap_or_default(),
            // v0.9.0 G8 (#1825) — read the v74 additive content-id. `None`
            // on pre-v74 rows (column absent) and rows the backfill left
            // NULL. `cid_genesis` is read on demand by the verify path only.
            cid: row.try_get::<Option<String>, _>(field_names::CID).unwrap_or(None),
            // v1.0.0 #1834 — claim-bitemporal VALID-TIME columns (schema v79).
            // `None` on pre-v79 rows / rows the caller never time-bounded.
            valid_from: row
                .try_get::<Option<String>, _>(field_names::VALID_FROM)
                .unwrap_or(None),
            valid_until: row
                .try_get::<Option<String>, _>(field_names::VALID_UNTIL)
                .unwrap_or(None),
            // v1.1.0 #10838 — schema v110 AuthorityOrigin provenance.
            authority_origin: row
                .try_get::<String, _>(field_names::AUTHORITY_ORIGIN)
                .ok()
                .and_then(|s| ai_memory_core::models::AuthorityOrigin::parse_str(&s))
                .unwrap_or_default(),
            // v1.1.0 #10835 — schema v110 per-record falsifiers JSON array.
            falsifiers: match row.try_get::<String, _>(field_names::FALSIFIERS) {
                Err(_) => Vec::new(),
                Ok(s) => serde_json::from_str(&s).unwrap_or_else(|e| {
                    tracing::warn!(memory_id = %row_id, "corrupt falsifiers JSON in postgres row: {e}");
                    ai_memory_security::metrics::record_corrupt_provenance(field_names::FALSIFIERS);
                    Vec::new()
                }),
            },
        };

        // #228 Commit B — at-rest content decryption (postgres parity).
        // Gated on envelope PRESENCE (a non-NULL BYTEA), NOT on
        // `encryption_enabled`, so rows written while encryption was on stay
        // readable after the flag is toggled off. NULL on every legacy row +
        // every encryption-off row → no-op, so the default path is
        // byte-identical (content keeps the plaintext read above). A missing
        // column on a pre-v68 backup surfaces as a try_get error → None.
        //
        // #2303 — this decrypt is LOAD-BEARING for `apply_remote_memory`
        // receive-seal safety wherever `row_to_memory` backs a federation
        // SEND path (`list_memories_updated_since`, the `GET
        // /api/v1/sync/since` peer-pull surface): a sealed row's `content`
        // is a `""` sentinel (see `encryption::seal_content`), and if this
        // decrypt were ever skipped the send path would ship that
        // placeholder, and the receiver would re-seal an empty string
        // under its own key — content='' + a fresh envelope, an
        // unrecoverable silent content loss with no error anywhere in the
        // pipe. Do not remove. Pinned by
        // `tests/store_parity_gaps.rs::pg_list_memories_updated_since_decrypts_for_send_2303`.
        //
        // #4133 — only a column ABSENT from the result set (a pre-v68 backup)
        // reads as "no envelope". Any other decode error on a PRESENT column
        // is NOT folded into `None` (the old `.unwrap_or(None)` would then
        // have surfaced the plaintext `content` column — fail OPEN); it takes
        // the same fail-closed disposition as an undecryptable envelope.
        let opened: Option<std::result::Result<String, String>> =
            match row.try_get::<Option<Vec<u8>>, _>(field_names::ENCRYPTED_ENVELOPE) {
                Ok(None) | Err(sqlx::Error::ColumnNotFound(_)) => None,
                Ok(Some(bytes)) => {
                    let agent_id = memory
                        .metadata
                        .get("agent_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    // #3718 — an ABSENT key renders as its class, never as a
                    // wrong-recipient "decrypt failed", never with a path.
                    Some(
                        ai_memory_security::encryption::open_content_bound(
                            &bytes,
                            agent_id,
                            ai_memory_security::encryption::RecordBinding::new(
                                &memory.id,
                                &memory.namespace,
                            ),
                        )
                        .map_err(|e| ai_memory_security::encryption::read_failure_detail(&e)),
                    )
                }
                Err(_) => Some(Err(
                    ai_memory_core::models::sal_pure::malformed_envelope_detail("undecodable"),
                )),
            };
        match opened {
            None => {}
            Some(Ok(plaintext)) => memory.content = plaintext,
            Some(Err(detail)) => {
                // NEVER surface the empty placeholder (or the raw plaintext
                // column) as if it were the content. The only two legal
                // dispositions are "error" and "omit";
                // `crate::storage::DecryptFailurePolicy` documents which read
                // takes which.
                //
                // v1.0.0 #2383 (N1) — SkipRow keeps ONE poisoned row from
                // denying an entire namespace's list/search/recall. The row
                // is NOT modified or deleted; it becomes readable again the
                // moment the correct keypair is restored.
                if policy == ai_memory_sal::sal_types::DecryptFailurePolicy::SkipRow
                    && !ai_memory_sal::sal_types::strict_decrypt_reads_enabled()
                {
                    let agent_id = memory
                        .metadata
                        .get("agent_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    tracing::warn!(
                        target: ai_memory_core::models::vocab::UNDECRYPTABLE_ROW_TRACE_TARGET,
                        row_id = %memory.id,
                        namespace = %memory.namespace,
                        agent_id = %agent_id,
                        error = %detail,
                        "{}", ai_memory_core::models::vocab::UNDECRYPTABLE_ROW_SKIPPED_MSG
                    );
                    ai_memory_security::metrics::record_corrupt_provenance(
                        field_names::ENCRYPTED_ENVELOPE,
                    );
                    return Ok(None);
                }
                return Err(StoreError::IntegrityFailed {
                    detail: format!("{detail} for memory {}", memory.id),
                });
            }
        }

        Ok(Some(memory))
    }
    /// FX-C5 — load a row from `archived_memories` shaped as a
    /// [`Memory`] so the substrate
    /// [`crate::storage::GOVERNANCE_PRE_WRITE`] hook can inspect the
    /// restore candidate BEFORE the live INSERT lands. The archived
    /// table shares the v0.7.0 column shape with `memories` (#1025)
    /// so the same [`PostgresStore::row_to_memory`] mapper applies;
    /// columns absent on legacy pre-#1025 archived rows fall through
    /// to the same defaults the mapper already applies. The
    /// `original_tier` column wins over the archive-time `tier` so
    /// the candidate hook sees the row at the tier it will land at
    /// post-restore (matches the SQL the caller is about to execute).
    pub(super) async fn load_archived_as_memory_pg(
        executor: &mut sqlx::PgConnection,
        id: &str,
    ) -> StoreResult<Memory> {
        let row = sqlx::query(
            "SELECT id, COALESCE(original_tier, tier) AS tier, namespace, title, content,
                    tags, priority, confidence, source, access_count, created_at,
                    updated_at, last_accessed_at,
                    COALESCE(original_expires_at, expires_at) AS expires_at, metadata,
                    embedding, embedding_dim,
                    COALESCE(reflection_depth, 0) AS reflection_depth,
                    atomised_into, atom_of,
                    COALESCE(memory_kind, 'observation') AS memory_kind,
                    entity_id, persona_version,
                    COALESCE(citations, '[]') AS citations,
                    source_uri, source_span,
                    COALESCE(confidence_source, 'caller_provided') AS confidence_source,
                    confidence_signals, confidence_decayed_at,
                    mentioned_entity_id,
                    COALESCE(version, 1) AS version,
                    COALESCE(lifecycle_state, 'open') AS lifecycle_state,
                    -- v1.0.0 #1834 / #2035 — carry the claim-bitemporal
                    -- VALID-time columns on restore (v82 mirrored them onto
                    -- archived_memories). NULL on legacy pre-v82 archived rows.
                    valid_from, valid_until
             FROM archived_memories WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(executor)
        .await
        .map_err(|e| to_store_err("load archived as memory", e))?;
        let row = row.ok_or_else(|| StoreError::NotFound { id: id.to_string() })?;
        // #228 Commit B — DELIBERATELY does NOT select `encrypted_envelope`.
        // This Memory feeds only the GOVERNANCE_PRE_WRITE hook (inspects
        // namespace / tier / title, never content). Selecting the envelope
        // would make `row_to_memory` fail-closed on a key-rotated / absent
        // key and block an otherwise-restorable row; the restore INSERT-
        // SELECT carries the ciphertext verbatim (Commit A) regardless.
        Self::row_to_memory(&row)
    }
}

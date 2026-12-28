// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3075 lane L-PGP — postgres SAL implementations for the federation
//! `/sync/push` subcollections that were bucketed `unsupported_on_postgres`.
//!
//! These live in their own module rather than in `src/store/postgres.rs`
//! because that file sits at its `qual_10_module_size_ceiling` budget; the lane
//! brief mandates a submodule over a private ceiling bump. The wiring mirrors
//! `postgres/parity_3064.rs` and `postgres/pubkey_history.rs`: an
//! `impl PostgresStore` block whose methods the trait arms in `postgres.rs`
//! forward to.
//!
//! ## Authorization model on these lanes (read this before adding a method)
//!
//! Every method here is a FEDERATION-RECEIVE apply, reached only after the
//! `/sync/push` funnel has rendered the lane's `receive_auth` verdict on the
//! attested peer's scope. That verdict — not a local owner/tenant predicate —
//! IS the authorization, exactly as on the sqlite receiver, whose inline loops
//! apply these lanes through owner-BLIND `db::*` free functions. An adapter
//! that added a tenant predicate here would make the postgres receiver refuse
//! rows the sqlite receiver applies: a SILENT cross-backend divergence of the
//! #2488 shape, whose symptom is two peers disagreeing about what exists.
//!
//! The bypass is therefore forced STRUCTURALLY (`op_ctx.bypass_visibility =
//! true`) rather than trusted from the caller, so no present or future call
//! site can make one of these lanes owner-scoped on one backend only. It grants
//! no reach a peer did not already have — the peer-scope gate has already run,
//! and nothing here returns a row to the peer.
//!
//! Every write reuses the EXISTING gated funnel (`archive_by_ids` /
//! `archive_restore`), so the link snapshot (#1771/#3161), the namespace-meta
//! sever (#3272), the governance pre-write hook, the cid re-mint (#1825), the
//! AGE unprojection and the record-stop gate all still run. There is no
//! duplicated archive/restore SQL in this module to drift from them.

use super::{PostgresStore, StoreResult, to_store_err};
// `archive_by_ids` / `archive_restore` are TRAIT methods — the trait must be in
// scope to compose them, which is the point: these federated applies reuse the
// already-gated local funnels rather than duplicating archive/restore SQL.
use ai_memory_sal::{CallerContext, MemoryStoreCoordination};

/// The #1821 / G30 forget-tombstone existence probe.
///
/// One SSOT for the three postgres sites that ask it (`apply_remote_memory`'s
/// and `merge_inbound`'s LWW resurrection guards, and the `restores[]` gate
/// below). Hoisted per pm-v3.1: the identical predicate was previously spelled
/// as a literal at each site, and a tombstone probe that drifted between the
/// inbound-write guard and the restore guard would re-open the resurrection
/// vector on whichever site was missed.
pub(super) const SQL_FORGET_TOMBSTONE_EXISTS: &str =
    "SELECT EXISTS(SELECT 1 FROM forget_tombstones WHERE memory_id = $1)";

/// `SELECT namespace FROM archived_memories WHERE id = $1` — the SCALAR
/// projection behind the `restores[]` scope gate. Never a full-row read: the
/// full-row archive mapper is pinned to a fail-closed at-rest decrypt, so a
/// gate built on it would make a row with an unopenable envelope permanently
/// un-restorable by federation (#2488, applied to the archive table).
const SQL_ARCHIVED_NAMESPACE_BY_ID: &str = "SELECT namespace FROM archived_memories WHERE id = $1";

impl PostgresStore {
    /// #3075 — see [`crate::store::MemoryStore::archived_namespace_by_id`].
    ///
    /// FAIL-CLOSED contract: a query error PROPAGATES. Folding it into
    /// `Ok(None)` would report an unresolvable row as "provably no archived
    /// row", which is exactly the input the stored-vs-claimed bypass needs.
    pub(super) async fn archived_namespace_by_id_pg(
        &self,
        id: &str,
    ) -> StoreResult<Option<String>> {
        let row: Option<(String,)> = sqlx::query_as(SQL_ARCHIVED_NAMESPACE_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("archived_namespace_by_id", e))?;
        Ok(row.map(|(namespace,)| namespace))
    }

    /// #3075 — see [`crate::store::MemoryStore::apply_remote_archive`].
    ///
    /// Composes the already-gated [`PostgresStore::archive_by_ids`] on a
    /// forced-bypass context with the shared `sync_push` reason marker, so the
    /// federated archive is byte-for-byte the local archive minus the #3193
    /// caller-owns predicate (which this lane must not apply — see the module
    /// doc). `archive_by_ids` counts ONLY ids whose live row was actually
    /// moved, so `moved > 0` is exactly the sqlite `db::archive_memory` boolean:
    /// `false` for an id with no live row, which the receive loop reports as the
    /// lane's documented `noop`.
    pub(super) async fn apply_remote_archive_pg(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<bool> {
        self.apply_remote_archive_pg_with(ctx, id, None).await
    }

    /// #4447 — [`Self::apply_remote_archive_pg`] with the optional in-transaction
    /// peer-scope re-check (`Some` from the `*_authorized` trait arm).
    pub(super) async fn apply_remote_archive_pg_with(
        &self,
        ctx: &CallerContext,
        id: &str,
        authorize_stored: Option<ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>>,
    ) -> StoreResult<bool> {
        let mut op_ctx = ctx.clone();
        op_ctx.bypass_visibility = true;
        let moved = self
            .archive_by_ids_inner(
                &op_ctx,
                std::slice::from_ref(&id.to_string()),
                Some(ai_memory_core::models::field_names::ARCHIVE_REASON_SYNC_PUSH),
                authorize_stored,
            )
            .await?;
        Ok(moved > 0)
    }

    /// #3075 — see [`crate::store::MemoryStore::apply_remote_restore`].
    ///
    /// The #1848 / G30 forget-tombstone gate runs FIRST and reports a
    /// tombstoned id as the lane's no-op, so a peer cannot undo a local forget
    /// by pushing a restore. That gate lives HERE and NOT in
    /// [`PostgresStore::archive_restore`], which is the OPERATOR un-forget path
    /// (an authorized restore per the #1771 recoverable-delete contract) —
    /// the same split the sqlite twin makes.
    ///
    /// A read fault on the tombstone probe PROPAGATES: treating an unresolvable
    /// probe as "not tombstoned" would resurrect a forgotten row on a storage
    /// hiccup, which is the one outcome this gate exists to prevent.
    pub(super) async fn apply_remote_restore_pg(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<bool> {
        self.apply_remote_restore_pg_with(ctx, id, None).await
    }

    /// #4447 + #4029 — [`Self::apply_remote_restore_pg`] with BOTH the
    /// in-transaction peer-scope re-check (`Some` from the `*_authorized` trait
    /// arm) AND the in-transaction G30 forget-tombstone gate (`federated=true`).
    pub(super) async fn apply_remote_restore_pg_with(
        &self,
        ctx: &CallerContext,
        id: &str,
        authorize_stored: Option<ai_memory_sal::sal_types::ByIdNamespaceAuthorizer<'_>>,
    ) -> StoreResult<bool> {
        let mut op_ctx = ctx.clone();
        op_ctx.bypass_visibility = true;
        self.archive_restore_inner(&op_ctx, id, authorize_stored, true)
            .await
    }
}

/// The pending->resolved COMPARE-AND-SWAP behind
/// [`PostgresStore::apply_remote_checkpoint_resolution_pg`] — the postgres twin
/// of `checkpoints::APPLY_INBOUND_RESOLUTION_CAS_SQL`.
///
/// The `AND state = $9` guard is what makes first-resolution-wins hold under
/// concurrency: without it the read that decided "local is pending" and the
/// write that acts on that decision are a TOCTOU window in which a
/// concurrently-committed local resolution is silently overwritten (#2396) —
/// and the row being overwritten is a separation-of-duties freeze anchor.
const SQL_APPLY_INBOUND_RESOLUTION_CAS: &str = "UPDATE checkpoints SET state = $1, resolved_by = $2, resolution = $3, \
        resolution_note = $4, resolved_at = $5, signature = $6, resolver_pubkey = $7 \
     WHERE id = $8 AND state = $9 AND condition = $10";

/// `#10830` (`DIST-P1-4` + `S3-P2-2`) — guarded compare-and-swap for commutative
/// conflict convergence when `incoming` strictly beats an already-resolved
/// `local` row, preserving the stored `condition` guard.
const SQL_APPLY_INBOUND_RESOLUTION_COMMUTATIVE_CAS: &str = "UPDATE checkpoints SET state = $1, resolved_by = $2, resolution = $3, \
        resolution_note = $4, resolved_at = $5, signature = $6, resolver_pubkey = $7 \
     WHERE id = $8 AND state = $9 \
       AND resolved_at IS NOT DISTINCT FROM $10 \
       AND resolved_by IS NOT DISTINCT FROM $11 \
       AND resolution IS NOT DISTINCT FROM $12 \
       AND condition = $13";

/// `#10830` (`S3-P2-2`) — fetch the raw stored `condition` JSON string for a
/// checkpoint id so inbound resolution verifies canonical condition equality
/// and guards the CAS `WHERE` clause.
const SQL_CHECKPOINT_RAW_CONDITION_BY_ID: &str = "SELECT condition FROM checkpoints WHERE id = $1";

fn pg_checkpoint_raw_condition_matches(raw_cond: &str, incoming: &serde_json::Value) -> bool {
    serde_json::from_str::<serde_json::Value>(raw_cond).is_ok_and(|stored| {
        ai_memory_security::identity::sign::checkpoint_condition_sha256(&stored)
            == ai_memory_security::identity::sign::checkpoint_condition_sha256(incoming)
    })
}

/// The by-id STORED `(condition_type, namespace)` probe feeding the L5
/// reserved-anchor gate. Scalar-ish (two columns, no JSON/attestation mapping)
/// and FAIL-CLOSED at the call site.
const SQL_CHECKPOINT_KIND_NS_BY_ID: &str =
    "SELECT condition_type, namespace FROM checkpoints WHERE id = $1";

impl PostgresStore {
    /// #3075 / FED-RQ-01 (#1936) — see
    /// [`crate::store::MemoryStore::apply_remote_checkpoint_resolution`].
    ///
    /// Step-for-step the sqlite `checkpoints::apply_inbound_resolution`:
    ///
    /// 0. L5 reserved-anchor refusal on the CLAIMED wire kind AND the STORED
    ///    by-id kind, through the SHARED backend-blind
    ///    `receive_auth::inbound_checkpoint_kind_authorized`. The stored probe
    ///    runs UNCONDITIONALLY (not only when namespace-scope is armed) and
    ///    PROPAGATES a read error, because a peer must not be able to present a
    ///    benign wire kind to resolve a stored `_audit_witness` anchor by id.
    /// 1. CAS the locally-PENDING row.
    /// 2. On a CAS miss: INSERT verbatim when no local row exists, treating a
    ///    lost INSERT race (PRIMARY KEY violation) as the same
    ///    first-resolution-wins disposition; otherwise classify against the
    ///    local row with the SHARED `checkpoints::classify_against_local`.
    ///
    /// The receiver NEVER re-signs: `signature` / `resolver_pubkey` travel on
    /// `incoming` and are written verbatim by both the CAS and the INSERT.
    pub(super) async fn apply_remote_checkpoint_resolution_pg(
        &self,
        ctx: &CallerContext,
        incoming: &ai_memory_core::models::Checkpoint,
    ) -> StoreResult<ai_memory_sal::sal_workflows::InboundResolutionOutcome> {
        use ai_memory_sal::sal_workflows::InboundResolutionOutcome;

        self.gate_record_stop().await?;

        // Step 0 — reserved-anchor gate on claimed AND stored kind.
        let stored_kind_ns = self.checkpoint_kind_ns_by_id_pg(&incoming.id).await?;
        let stored_ref = stored_kind_ns
            .as_ref()
            .map(|(kind, ns)| (*kind, ns.as_str()));
        if !ai_memory_sal::sal_reflect::fed_helpers::inbound_checkpoint_kind_authorized(
            incoming.condition_type,
            &incoming.namespace,
            stored_ref,
        ) {
            return Ok(InboundResolutionOutcome::RefusedReservedKind);
        }

        // Step 0.5 — `#10830` (`S3-P2-2`): verify canonical `condition` equality
        // against any existing local row and bind the raw stored `condition` in
        // the CAS `WHERE` clause so a valid v2 signature over a swapped
        // `condition` can never resolve a local checkpoint.
        let stored_raw_cond: Option<String> =
            sqlx::query_scalar(SQL_CHECKPOINT_RAW_CONDITION_BY_ID)
                .bind(&incoming.id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    to_store_err("apply_remote_checkpoint_resolution read condition", e)
                })?;
        if let Some(ref raw_cond) = stored_raw_cond {
            if !pg_checkpoint_raw_condition_matches(raw_cond, &incoming.condition) {
                return Ok(InboundResolutionOutcome::Conflict);
            }

            // Step 1 — CAS the locally-PENDING row.
            let updated = sqlx::query(SQL_APPLY_INBOUND_RESOLUTION_CAS)
                .bind(incoming.state.as_str())
                .bind(&incoming.resolved_by)
                .bind(&incoming.resolution)
                .bind(&incoming.resolution_note)
                .bind(incoming.resolved_at)
                .bind(&incoming.signature)
                .bind(&incoming.resolver_pubkey)
                .bind(&incoming.id)
                .bind(ai_memory_core::models::CheckpointState::Pending.as_str())
                .bind(raw_cond)
                .execute(&self.pool)
                .await
                .map_err(|e| to_store_err("apply_remote_checkpoint_resolution cas", e))?
                .rows_affected();
            if updated > 0 {
                return Ok(InboundResolutionOutcome::Applied);
            }
        }

        // Step 2 — no local row, or already resolved (possibly by a racer).
        // `#10830` (`DIST-P1-4`) — commutative conflict resolution: if
        // `incoming` strictly beats `local` in `checkpoint_resolution_beats`,
        // guarded-CAS replace it so both backends converge regardless of order.
        let mut local = match self.checkpoint_row_by_id_pg(&incoming.id).await? {
            Some(local) => local,
            None => match self.insert_checkpoint_verbatim_pg(ctx, incoming).await {
                Ok(()) => return Ok(InboundResolutionOutcome::Applied),
                Err(e) if is_unique_violation(&e) => {
                    match self.checkpoint_row_by_id_pg(&incoming.id).await? {
                        Some(existing) => existing,
                        None => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            },
        };
        const MAX_COMMUTATIVE_CAS_RETRIES: usize = 16;
        for _ in 0..MAX_COMMUTATIVE_CAS_RETRIES {
            let Some(raw_cond): Option<String> =
                sqlx::query_scalar(SQL_CHECKPOINT_RAW_CONDITION_BY_ID)
                    .bind(&incoming.id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|e| {
                        to_store_err("apply_remote_checkpoint_resolution reread condition", e)
                    })?
            else {
                return Ok(InboundResolutionOutcome::Conflict);
            };
            if !pg_checkpoint_raw_condition_matches(&raw_cond, &incoming.condition)
                || ai_memory_security::identity::sign::checkpoint_condition_sha256(&local.condition)
                    != ai_memory_security::identity::sign::checkpoint_condition_sha256(
                        &incoming.condition,
                    )
            {
                return Ok(InboundResolutionOutcome::Conflict);
            }
            if local.state == ai_memory_core::models::CheckpointState::Pending {
                let updated = sqlx::query(SQL_APPLY_INBOUND_RESOLUTION_CAS)
                    .bind(incoming.state.as_str())
                    .bind(&incoming.resolved_by)
                    .bind(&incoming.resolution)
                    .bind(&incoming.resolution_note)
                    .bind(incoming.resolved_at)
                    .bind(&incoming.signature)
                    .bind(&incoming.resolver_pubkey)
                    .bind(&incoming.id)
                    .bind(ai_memory_core::models::CheckpointState::Pending.as_str())
                    .bind(&raw_cond)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| to_store_err("apply_remote_checkpoint_resolution retry cas", e))?
                    .rows_affected();
                if updated > 0 {
                    return Ok(InboundResolutionOutcome::Applied);
                }
            } else {
                if !ai_memory_sal::sal_workflows::checkpoint_resolution_beats(incoming, &local) {
                    return Ok(ai_memory_sal::sal_workflows::classify_against_local(
                        &local, incoming,
                    ));
                }
                let swapped = sqlx::query(SQL_APPLY_INBOUND_RESOLUTION_COMMUTATIVE_CAS)
                    .bind(incoming.state.as_str())
                    .bind(&incoming.resolved_by)
                    .bind(&incoming.resolution)
                    .bind(&incoming.resolution_note)
                    .bind(incoming.resolved_at)
                    .bind(&incoming.signature)
                    .bind(&incoming.resolver_pubkey)
                    .bind(&incoming.id)
                    .bind(local.state.as_str())
                    .bind(local.resolved_at)
                    .bind(&local.resolved_by)
                    .bind(&local.resolution)
                    .bind(&raw_cond)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| {
                        to_store_err("apply_remote_checkpoint_resolution commutative cas", e)
                    })?
                    .rows_affected();
                if swapped > 0 {
                    return Ok(InboundResolutionOutcome::Applied);
                }
            }
            match self.checkpoint_row_by_id_pg(&incoming.id).await? {
                Some(reloaded) => local = reloaded,
                None => return Ok(InboundResolutionOutcome::Conflict),
            }
        }
        Ok(ai_memory_sal::sal_workflows::classify_against_local(
            &local, incoming,
        ))
    }

    /// The STORED `(condition_type, namespace)` probe. FAIL-CLOSED: an
    /// unresolvable read PROPAGATES rather than being reported as "provably no
    /// local row", which is the input the stored-vs-claimed bypass needs.
    async fn checkpoint_kind_ns_by_id_pg(
        &self,
        id: &str,
    ) -> StoreResult<Option<(ai_memory_core::models::ConditionType, String)>> {
        let row: Option<(String, String)> = sqlx::query_as(SQL_CHECKPOINT_KIND_NS_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("checkpoint_kind_ns_by_id", e))?;
        let Some((kind, namespace)) = row else {
            return Ok(None);
        };
        // An unparseable stored `condition_type` is a CORRUPT row, not an
        // absent one: refuse rather than silently treating it as a benign kind
        // the reserved-anchor gate would wave through.
        let condition_type =
            ai_memory_core::models::ConditionType::from_str(&kind).ok_or_else(|| {
                super::StoreError::Backend(ai_memory_sal::BoxBackendError::new(format!(
                    "checkpoint {id} has an unrecognised stored condition_type {kind:?}"
                )))
            })?;
        Ok(Some((condition_type, namespace)))
    }

    /// Full-row read used by the first-resolution-wins classification. A
    /// checkpoint carries no at-rest envelope, so — unlike the memories lane
    /// (#2488) — a full-row map here cannot fail for a decrypt reason.
    async fn checkpoint_row_by_id_pg(
        &self,
        id: &str,
    ) -> StoreResult<Option<ai_memory_core::models::Checkpoint>> {
        sqlx::query(super::PG_CHECKPOINT_SELECT_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| to_store_err("checkpoint_row_by_id", e))?
            .as_ref()
            .map(super::pg_row_to_checkpoint)
            .transpose()
    }

    /// The FIRST-LANDING arm: the subject and its resolution arrive together,
    /// so the whole wire row is inserted VERBATIM — attestation columns
    /// included, never re-signed.
    ///
    /// Composes [`PostgresStore::checkpoint_create`], which already binds all
    /// sixteen columns verbatim (including `state` / `resolved_*` /
    /// `signature` / `resolver_pubkey`) and is already record-stop gated. A
    /// second hand-written INSERT here would be a column list to keep in sync
    /// with that one forever — the drift hazard #3075 is deliberately not
    /// creating — and it would need its own gate, which is exactly the class
    /// `tests/record_stop_structural_b7.rs` exists to catch.
    async fn insert_checkpoint_verbatim_pg(
        &self,
        ctx: &CallerContext,
        cp: &ai_memory_core::models::Checkpoint,
    ) -> StoreResult<()> {
        self.checkpoint_create(ctx, cp).await.map(|_id| ())
    }
}

/// Whether a `StoreError` carries a postgres UNIQUE / PRIMARY-KEY violation —
/// the shape a losing concurrent INSERT of the same checkpoint id takes
/// (`checkpoints.id` is the PRIMARY KEY, and the table has no other unique
/// index, so SQLSTATE `23505` from the single `checkpoint_create` INSERT can
/// only be that key). The sqlite twin asks the same question of
/// `rusqlite::ErrorCode::ConstraintViolation`; both turn a lost insert race
/// into the documented first-resolution-wins disposition instead of a hard
/// error.
///
/// #4370 — classified on the STRUCTURED SQLSTATE `to_store_err` preserves on
/// `BackendUnavailable`. The previous body matched only `StoreError::Backend`
/// and searched its rendered message, but this adapter never builds that
/// variant for a database error, so the arm was unreachable and a lost race
/// surfaced as a hard error (counted `skipped`).
fn is_unique_violation(err: &super::StoreError) -> bool {
    matches!(
        err,
        super::StoreError::BackendUnavailable { sqlstate: Some(code), .. }
            if code == PG_UNIQUE_VIOLATION_SQLSTATE
    )
}

/// SQLSTATE `23505` — `unique_violation`.
const PG_UNIQUE_VIOLATION_SQLSTATE: &str = "23505";

/// The federated pending-action UPSERT — the postgres twin of
/// `db::upsert_pending_action`, clause for clause.
///
/// The three properties that make it safe are all in the SQL, not in the
/// caller, so no future call site can drop one:
///
/// * the INSERT hard-codes `status = 'pending'`, `decided_by`/`decided_at` NULL
///   and `approvals = '[]'` — a wire row can never inject a pre-DECIDED
///   governance action (#2529), independently of the funnel's own status check;
/// * the `ON CONFLICT` arm updates ONLY while the LOCAL row is still `pending`,
///   so a peer replay cannot clobber a decision this node already made;
/// * and only when `requested_by` matches, so one peer cannot rewrite another
///   requester's queued action by id.
const SQL_UPSERT_REMOTE_PENDING_ACTION: &str = concat!(
    "INSERT INTO pending_actions \
        (id, action_type, memory_id, namespace, payload, requested_by, \
         requested_at, status, decided_by, decided_at, approvals) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', NULL, NULL, '[]'::jsonb) \
     ON CONFLICT (id) DO UPDATE SET \
        action_type  = EXCLUDED.action_type, \
        memory_id    = EXCLUDED.memory_id, \
        namespace    = EXCLUDED.namespace, \
        payload      = CASE WHEN ",
    ai_memory_sal::sal_sql_consts::marker_present_pg!("pending_actions.payload"),
    " \
            THEN jsonb_set(EXCLUDED.payload, '{__effect_applied_at}', \
                           pending_actions.payload -> '__effect_applied_at') \
            ELSE EXCLUDED.payload END, \
        requested_by = EXCLUDED.requested_by, \
        requested_at = EXCLUDED.requested_at \
     WHERE pending_actions.status = 'pending' \
       AND pending_actions.requested_by = EXCLUDED.requested_by"
);

impl PostgresStore {
    /// #3075 — see [`crate::store::MemoryStore::apply_remote_pending_action`].
    ///
    /// `pending_actions.requested_at` is `TIMESTAMPTZ` on postgres while the
    /// wire (and sqlite) carry an RFC3339 string, so it is PARSED here. An
    /// unparseable stamp is REFUSED (`InvalidInput`, counted `skipped` by the
    /// funnel) rather than silently replaced with `now()`: substituting a
    /// timestamp would make the two backends disagree about when a governance
    /// request was raised, and `requested_at` is what the K2 timeout sweep and
    /// every audit reading of the queue order by.
    pub(super) async fn apply_remote_pending_action_pg(
        &self,
        pa: &ai_memory_core::models::PendingAction,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        let requested_at = chrono::DateTime::parse_from_rfc3339(&pa.requested_at)
            .map(|dt| dt.with_timezone(&chrono::Utc))
            .map_err(|e| super::StoreError::InvalidInput {
                detail: format!(
                    "federated pending action {} carries an unparseable requested_at {:?}: {e}",
                    pa.id, pa.requested_at
                ),
            })?;
        // #4416 — the wire never carries the server-only execution marker.
        let mut payload = pa.payload.clone();
        ai_memory_core::models::sal_pure::strip_reserved_payload_keys(&mut payload);
        if let Some(rt) = self.row_attest_runtime() {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| to_store_err("apply_remote_pending_action begin", e))?;
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            let old_pa = super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                super::row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                &[&pa.id],
            )
            .await?;
            let res = sqlx::query(SQL_UPSERT_REMOTE_PENDING_ACTION)
                .bind(&pa.id)
                .bind(&pa.action_type)
                .bind(&pa.memory_id)
                .bind(&pa.namespace)
                .bind(&payload)
                .bind(&pa.requested_by)
                .bind(requested_at)
                .execute(&mut *tx)
                .await
                .map_err(|e| to_store_err("apply_remote_pending_action", e))?;
            if res.rows_affected() > 0 {
                super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    &rt,
                    &mut tx,
                    super::row_attest_pg_helpers::TABLE_PENDING_ACTIONS,
                    old_pa,
                    &[&pa.id],
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|e| to_store_err("apply_remote_pending_action commit", e))?;
            return Ok(());
        }
        sqlx::query(SQL_UPSERT_REMOTE_PENDING_ACTION)
            .bind(&pa.id)
            .bind(&pa.action_type)
            .bind(&pa.memory_id)
            .bind(&pa.namespace)
            .bind(&payload)
            .bind(&pa.requested_by)
            .bind(requested_at)
            .execute(&self.pool)
            .await
            .map_err(|e| to_store_err("apply_remote_pending_action", e))?;
        Ok(())
    }
}

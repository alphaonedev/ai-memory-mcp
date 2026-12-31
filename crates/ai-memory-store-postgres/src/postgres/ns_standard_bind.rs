// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4478 — the ONE postgres `set_namespace_standard` body, shared by the SAL
//! trait method (a tenant / admin caller, #3758 + #4356 via
//! `ns_standard_ancestor_4356::set_gate_in_tx`) and the federated
//! `namespace_meta[]` apply, which must NOT ride the admin bypass: it runs the
//! #4356 ancestor-owner gate for the agent the pushing peer is authenticated
//! to act for (`crate::federation::ns_meta_ancestor_gate`). Both gates read
//! inside the bind's transaction after the bind advisory lock, so the two
//! funnels serialise against each other and against local binds. Moved out of
//! `postgres.rs` verbatim apart from the gate dispatch (qual_10 budget).

use super::{
    PostgresStore, SQL_SELECT_MEMORY_ID_BY_ID, StoreResult, governance_chain_4477,
    ns_standard_ancestor_4356, pg_advisory_xact_lock_key, pg_auto_detect_parent,
    pg_namespace_standard_binding, to_store_err,
};
use ai_memory_sal::{CallerContext, StoreError};
use ai_memory_security::ns_standard_ancestor::{GoverningAncestor, PG_STANDARD_BIND_LOCK_KEY};

/// The federated actor resolver: the bound standard memory's stored owner in,
/// the authenticated acting agent out (`None` = cannot be established).
pub(crate) type ActorFor<'a> = &'a (dyn Fn(Option<&str>) -> Option<String> + Sync);

/// Which authorization the SET runs.
pub(crate) enum BindGate<'a> {
    /// A SAL caller: #3758 rebind gate + #4356 ancestor gate (admin bypasses).
    Caller(&'a CallerContext),
    /// #4478 — a federated apply: the #4356 ancestor gate on a first bind for
    /// the peer's authenticated actor; never bypassed.
    Federated(ActorFor<'a>),
}

/// #4478 / #4495 — the federated gate inside `tx`: lock, then the shared
/// #3758 + #4356 verdict for the authenticated actor in EVERY binding state.
/// Returns the actor and the governing ancestor BEFORE the write, for the
/// detaching re-parent post-check. `actor_for` is pure (it runs inside the
/// transaction; it must never do I/O).
async fn federated_gate_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor_for: ActorFor<'_>,
    namespace: &str,
    standard_id: &str,
) -> StoreResult<(Option<String>, GoverningAncestor)> {
    pg_advisory_xact_lock_key(tx, PG_STANDARD_BIND_LOCK_KEY)
        .await
        .map_err(|e| to_store_err("federated set_namespace_standard bind lock", e))?;
    let binding = pg_namespace_standard_binding(tx, namespace).await?;
    let before: GoverningAncestor =
        ns_standard_ancestor_4356::governing_ancestor_in_tx(tx, namespace).await?;
    let owner: Option<Option<String>> =
        sqlx::query_scalar("SELECT m.metadata->>'agent_id' FROM memories m WHERE m.id = $1")
            .bind(standard_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| to_store_err("federated set_namespace_standard owner", e))?;
    let actor = actor_for(owner.flatten().as_deref());
    ai_memory_sal::sal_reflect::fed_helpers::federated_bind_admission(
        actor.as_deref(),
        namespace,
        &binding,
        &before,
    )
    .map_err(|r| ai_memory_sal::set_refusal_to_store_err(r, namespace))?;
    Ok((actor, before))
}

/// The SET body (see the module docs).
///
/// # Errors
///
/// `NotFound` for an absent standard memory, `InvalidInput` for a
/// self-parent, `PermissionDenied` for a gate refusal, or the storage fault.
pub(crate) async fn set_namespace_standard_gated(
    store: &PostgresStore,
    gate: BindGate<'_>,
    namespace: &str,
    standard_id: &str,
    parent: Option<&str>,
) -> StoreResult<()> {
    // Wave-2 B7' — sqlite twin `db::set_namespace_standard` gates (ERRORS-09).
    store.gate_record_stop().await?;
    // Require the standard memory to exist first (parity with
    // sqlite db::set_namespace_standard).
    let exists: Option<(String,)> = sqlx::query_as(SQL_SELECT_MEMORY_ID_BY_ID)
        .bind(standard_id)
        .fetch_optional(&store.pool)
        .await
        .map_err(|e| to_store_err("set_namespace_standard verify memory", e))?;
    if exists.is_none() {
        return Err(StoreError::NotFound {
            id: standard_id.to_string(),
        });
    }
    if parent.is_some_and(|p| p == namespace) {
        return Err(StoreError::InvalidInput {
            detail: "namespace cannot be its own parent".to_string(),
        });
    }
    // #3188 — CROSS-BACKEND PARITY. When the caller declares no parent,
    // resolve the '-'-prefix ancestor EXACTLY as the sqlite twin
    // (`db::set_namespace_standard` → `db::auto_detect_parent`) so both
    // backends bind the SAME `parent_namespace`. `pg_auto_detect_parent`
    // FAILS CLOSED on a DB fault (it does not swallow the error into "no
    // parent"), matching the sqlite `auto_detect_parent` contract.
    let resolved_parent: Option<String> = match parent {
        Some(p) => Some(p.to_string()),
        None => pg_auto_detect_parent(&store.pool, namespace).await?,
    };
    // #3758 rebind gate + #4356 bind lock and ancestor-owner gate (or the
    // #4478 federated gate), read in THIS transaction with the upsert (#3237
    // item 5 TOCTOU discipline).
    let mut tx = store
        .pool
        .begin()
        .await
        .map_err(|e| to_store_err("set_namespace_standard begin", e))?;
    let federated = match gate {
        BindGate::Caller(ctx) => {
            ns_standard_ancestor_4356::set_gate_in_tx(&mut tx, ctx, namespace).await?;
            None
        }
        BindGate::Federated(actor_for) => {
            Some(federated_gate_in_tx(&mut tx, actor_for, namespace, standard_id).await?)
        }
    };
    // #4492 — the bind-time chain-depth admission, for every gate (the
    // federated apply included), under the same lock and in the same tx.
    governance_chain_4477::admit_bind_in_tx(&mut tx, namespace, resolved_parent.as_deref()).await?;
    let pg_ra_rt = store.row_attest_runtime();
    let ra_old_ns = if pg_ra_rt.is_some() {
        PostgresStore::mark_tx_row_attest_armed(&mut tx).await?;
        super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
            &mut tx,
            ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
            &[namespace],
        )
        .await?
    } else {
        None
    };
    sqlx::query(
        "INSERT INTO namespace_meta (namespace, standard_id, updated_at, parent_namespace)
         VALUES ($1, $2, NOW(), $3)
         ON CONFLICT (namespace) DO UPDATE
            SET standard_id = EXCLUDED.standard_id,
                updated_at = EXCLUDED.updated_at,
                parent_namespace = EXCLUDED.parent_namespace",
    )
    .bind(namespace)
    .bind(standard_id)
    .bind(resolved_parent.as_deref())
    .execute(&mut *tx)
    .await
    .map_err(|e| to_store_err(ai_memory_core::OP_SET_NAMESPACE_STANDARD, e))?;
    if let Some(ref rt) = pg_ra_rt {
        super::row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
            rt,
            &mut tx,
            ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
            ra_old_ns,
            &[namespace],
        )
        .await?;
    }
    // #4495 — a federated re-parent must not have detached the target from a
    // governing ancestor the actor does not own (read after the write, in the
    // same tx; a refusal drops the tx, rolling the write back).
    let mut fed_actor_owned: Option<String> = None;
    if let Some((actor, before)) = federated {
        let after = ns_standard_ancestor_4356::governing_ancestor_in_tx(&mut tx, namespace).await?;
        ai_memory_sal::sal_reflect::fed_helpers::federated_reparent_admission(
            actor.as_deref(),
            &before,
            &after,
        )
        .map_err(|r| ai_memory_sal::set_refusal_to_store_err(r, namespace))?;
        fed_actor_owned = actor;
    }
    // #10830 (`S3-P1-2`) — atomic in-tx `namespace_meta.standard_set` audit row.
    let audit_actor = match gate {
        BindGate::Caller(ctx) => ctx.effective_principal(),
        BindGate::Federated(_) => fed_actor_owned
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(ai_memory_security::identity::sentinels::DAEMON_PRINCIPAL),
    };
    let anchor = super::lease_audit_7098::append_op_audit_in_tx(
        &mut tx,
        ai_memory_security::signed_events::event_types::NAMESPACE_STANDARD_SET,
        audit_actor,
        &[
            namespace,
            standard_id,
            resolved_parent.as_deref().unwrap_or(""),
        ],
    )
    .await
    .map_err(|e| to_store_err("set_namespace_standard audit", e))?;
    super::pg_commit_and_emit(tx, anchor)
        .await
        .map_err(|e| to_store_err("set_namespace_standard commit", e))?;
    Ok(())
}

impl PostgresStore {
    /// #4478 — the federated `namespace_meta[]` apply: the same SET body,
    /// gated by the #4356 ancestor-owner check for the agent the pushing peer
    /// is authenticated to act for (`actor_for`), never by the admin bypass.
    ///
    /// # Errors
    ///
    /// As [`set_namespace_standard_gated`]; a gate refusal is
    /// `PermissionDenied` with the shared fixed refusal text.
    pub async fn set_namespace_standard_federated(
        &self,
        actor_for: ActorFor<'_>,
        namespace: &str,
        standard_id: &str,
        parent: Option<&str>,
    ) -> StoreResult<()> {
        self.gate_record_stop().await?;
        set_namespace_standard_gated(
            self,
            BindGate::Federated(actor_for),
            namespace,
            standard_id,
            parent,
        )
        .await
    }
}

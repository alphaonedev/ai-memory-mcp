// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite adapter ownership-gate, link-owner read, and batch-quota helpers.

use rusqlite::OptionalExtension;

use crate::db;
use crate::models::Memory;
use crate::quotas;
use crate::storage::execute_owner_8577 as execute_owner;
use crate::store::{CallerContext, StoreError, StoreResult};

use super::errors::box_err;

/// #9466 — the one `delete_link` owner read: the raw `metadata` column of
/// row `id`, unfiltered by lifecycle (a tombstoned endpoint is still
/// owner-checked). `None` = no such row. A query error is returned as
/// `what: <error>`, the same context words the postgres adapter uses.
pub(super) const DELETE_LINK_METADATA_SQL: &str = crate::storage::MEMORY_METADATA_BY_ID_SQL;

/// #9466 — the decoded `metadata` of a present endpoint row, or `None` when
/// the column is not JSON text (never folded to `{}`: that would read the
/// row as unstamped and could take the legacy-unowned admission).
pub(super) fn delete_link_metadata(
    conn: &rusqlite::Connection,
    id: &str,
    what: &str,
) -> StoreResult<Option<Option<serde_json::Value>>> {
    let raw: Option<rusqlite::types::Value> = conn
        .query_row(
            crate::store::delete_link_owner_sql(id, DELETE_LINK_METADATA_SQL),
            rusqlite::params![id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| box_err(format!("{what}: {e}")))?;
    Ok(raw.map(|value| match value {
        rusqlite::types::Value::Text(text) => serde_json::from_str(&text).ok(),
        _ => None,
    }))
}

/// Parity finding #4 (2026-08) — SAL-level caller-owns mutation gate for
/// the sqlite adapter's `update` / `delete`.
///
/// Pre-fix this adapter discarded `ctx` entirely: the ownership check
/// existed ONLY in the sqlite HTTP handler
/// (`handlers::parity::require_caller_owns_memory`) and the MCP mutate
/// tools, so any OTHER SAL caller — CLI, internal surfaces, federation,
/// any future code path — could rewrite or delete another tenant's row by
/// id. The gate belongs at the SAL layer so every `MemoryStore` trait
/// caller is owner-checked uniformly, not at handlers each new caller must
/// remember to re-implement.
///
/// SCOPE — this arm covers `MemoryStore` trait callers ONLY, so "every
/// surface" is not literal: the MCP paths that bypass the trait and mutate
/// a bare `rusqlite::Connection` never reach it, and their posture is
/// whatever their own call site applies. `mcp::tools::delete` re-applies
/// this very same lenient [`crate::identity::owner_stamp::caller_owns_for_mutation`]
/// predicate before `db::delete`, so it matches this arm exactly. The
/// `mcp::tools::store::synthesis` merge still bypasses this SAL arm
/// (bare `rusqlite::Connection`, never a `SqliteStore`) — but #3173
/// closed the owner-check gap **on that MCP path**: it filters
/// `db::find_synthesis_candidates` to rows the caller may mutate
/// before the curator sees them, and re-checks ownership at every
/// `update`/`delete` verdict (refuse, never silent skip). The
/// candidate probe itself stays NAMESPACE-scoped; the gate is the
/// MCP caller, not this adapter. That split is recorded here
/// deliberately — a SAL gate cannot cover a caller that never
/// constructs a store — so a future reader does not mistake this arm
/// for a whole-crate chokepoint.
///
/// SEMANTICS — the ONE cross-backend unstamped-row policy (#3124).
/// This delegates to the canonical, shared
/// [`crate::identity::owner_stamp::caller_owns_for_mutation`] predicate — the same
/// one every MCP mutate tool uses (`mcp::tools::{update, delete, promote,
/// link, kg_invalidate}`) and the twin of the HTTP
/// `require_caller_owns_memory` gate (src/handlers/parity.rs). An
/// UNSTAMPED row (no / null / `""` `metadata.agent_id`: legacy /
/// pre-v0.6.3 / migrated) is decided by `AI_MEMORY_UNSTAMPED_MUTATION`:
/// admitted with a WARN + counter under `warn` (the default, and this
/// arm's pre-#3124 outcome — refusing outright would turn today-writable
/// legacy rows into inaccessible ones, the data-loss mode the #3115 panel
/// rejected), refused under `refuse`. A MALFORMED (non-string) owner is
/// never matched. Postgres's own #1412/#1628 funnels keep refusing an
/// unstamped row in both postures — `warn` never loosens a funnel that
/// already refused; under `refuse` the two backends agree on every funnel.
///
/// `allow_inbox` mirrors the established per-verb convention exactly:
/// `false` for update/promote (an inbox recipient must not rewrite the
/// sender's row) and `true` for delete (the recipient MAY delete a message
/// addressed to it after consuming it).
///
/// Admin/operator paths (`bypass_visibility = true`, i.e.
/// `CallerContext::for_admin`) skip the gate, same as the SAL-level
/// scope=private read filter. Tenant-facing handlers MUST NOT pass a
/// bypass context.
///
/// Synchronous by design (rust-1.98 CONCURRENCY-24: no `.await` in the
/// body, and `rusqlite::Connection` is `!Sync`, so an `async fn` holding
/// `&Connection` would produce a non-`Send` future the `#[async_trait]`
/// boxing rejects). Callers already hold the connection guard.
pub(super) fn assert_caller_owns_for_mutation(
    conn: &rusqlite::Connection,
    ctx: &CallerContext,
    id: &str,
    action: &str,
    allow_inbox: bool,
    funnel: &'static str,
) -> StoreResult<()> {
    if ctx.bypass_visibility {
        return Ok(());
    }
    let Some(target) = db::get(conn, id).map_err(box_err)? else {
        return Err(StoreError::NotFound { id: id.to_string() });
    };
    let caller = ctx.effective_principal();
    if crate::identity::owner_stamp::caller_owns_for_mutation(
        &target,
        caller,
        allow_inbox,
        crate::identity::owner_stamp::MutationSite::sqlite(funnel),
    ) {
        return Ok(());
    }
    let stamp = crate::identity::owner_stamp::OwnerStamp::of(&target.metadata);
    let reason = if stamp.is_unstamped() {
        // #3124 — `AI_MEMORY_UNSTAMPED_MUTATION=refuse`: the same stable
        // reason the postgres twin carries for an unstamped row.
        crate::identity::owner_stamp::REASON_UNSTAMPED_REFUSED.to_string()
    } else {
        // #3426 — the refusal reason is the bare SSOT message. Pre-fix it
        // interpolated the ROW OWNER's agent id, which
        // `store_err_to_response` renders straight into the 403 body (the
        // sanitizer only redacts URLs and filesystem paths, not
        // principals), so a refused cross-tenant caller learned WHO holds
        // the row. The owner is emitted only to the structured AUTHZ trace
        // below. Matches the postgres link gate, which already refused
        // with the bare const.
        let owner = stamp.owner_for_display();
        tracing::warn!(
            target: crate::models::layer_consts::AUTHZ_TRACE_TARGET,
            "sal owner-gate refusal on {action}: caller {caller} != owner {owner} (id={id})"
        );
        crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.to_string()
    };
    Err(StoreError::PermissionDenied {
        action: action.to_string(),
        target: id.to_string(),
        reason,
    })
}

/// #8564 — the owner gate of an approved delete / tier-bump execute: the
/// row must be stamped and owned by the agent that REQUESTED the action
/// (the approver only admits it). An unstamped row is refused in every
/// posture, matching the Postgres arms; the inbox carve-out is off.
pub(super) fn execute_owner_gate(
    conn: &rusqlite::Connection,
    ctx: &CallerContext,
    pa: &crate::models::PendingAction,
    mid: &str,
    arm: db::ExecuteArm,
) -> StoreResult<()> {
    // #8495 r4 Option C, 3-agent vote (6def5ab6): the caller's context
    // decides. A bypass context (federated decide, after its peer-scope
    // check; parity doc federation_signing_check.rs:86-112) keeps its
    // bypass; only a tenant context is gated on the row owner.
    if ctx.bypass_visibility {
        return Ok(());
    }
    let (action, _) = execute_owner::arm_labels(arm);
    let Some(target) = db::get(conn, mid).map_err(box_err)? else {
        return Err(StoreError::NotFound {
            id: mid.to_string(),
        });
    };
    execute_owner::check_execute_owner(&target, pa.requested_by.as_str(), arm)
        .map_err(|refusal| owner_refusal_error(&refusal, action, mid))
}

/// The `PermissionDenied` envelope of an [`execute_owner::ExecuteOwnerRefusal`].
/// The row owner goes only to the structured AUTHZ trace, never the reason
/// that `store_err_to_response` renders into the 403 body (#3426).
pub(super) fn owner_refusal_error(
    refusal: &execute_owner::ExecuteOwnerRefusal,
    action: &str,
    mid: &str,
) -> StoreError {
    if let execute_owner::ExecuteOwnerRefusal::NotOwner { owner } = refusal {
        tracing::warn!(
            target: crate::models::layer_consts::AUTHZ_TRACE_TARGET,
            "sal owner-gate refusal on {action}: requester != owner {owner} (id={mid})"
        );
    }
    StoreError::PermissionDenied {
        action: action.to_string(),
        target: mid.to_string(),
        reason: refusal.reason().to_string(),
    }
}

/// #8577 — the owner rule as a precondition of the approval vote: run on a
/// tenant decide entry AFTER the eligibility refusals and BEFORE the vote is
/// written, so a refusal writes the forensic row and leaves the pending row
/// `pending`. A missing target is left to the execute step.
pub(super) fn approve_owner_precondition(
    conn: &rusqlite::Connection,
    pa: &crate::models::PendingAction,
) -> anyhow::Result<()> {
    let Some((arm, mid)) = execute_owner::execute_arm_target(pa) else {
        return Ok(());
    };
    let Some(target) = db::get(conn, mid)? else {
        return Ok(());
    };
    if let Err(refusal) = execute_owner::check_execute_owner(&target, pa.requested_by.as_str(), arm)
    {
        execute_owner::record_owner_refusal(conn, pa);
        let (action, _) = execute_owner::arm_labels(arm);
        return Err(anyhow::Error::new(owner_refusal_error(
            &refusal, action, mid,
        )));
    }
    Ok(())
}

/// #8577 — `db::approve_with_approver_type` for a SAL decide entry: a tenant
/// context runs the owner precondition before the vote, a bypass context
/// (federation) does not.
pub(super) fn approve_for_ctx(
    conn: &rusqlite::Connection,
    ctx: &CallerContext,
    pending_id: &str,
    approver_agent_id: &str,
) -> StoreResult<db::ApproveOutcome> {
    let precondition: Option<db::ApprovePrecondition<'_>> = if ctx.bypass_visibility {
        None
    } else {
        Some(&approve_owner_precondition)
    };
    db::approve_with_approver_type_gated(
        conn,
        pending_id,
        approver_agent_id,
        db::ApproveSurface::Http,
        precondition,
    )
    .map_err(|e| e.downcast::<StoreError>().unwrap_or_else(box_err))
}

/// #7090 — group a batch by `(quota agent, namespace)` and record one quota
/// increment per group inside the caller's open transaction. Mirrors the
/// postgres `store_batch` grouping: every input row counts (in-batch
/// duplicates included, each was a caller-requested write); the agent is the
/// row's `metadata.agent_id`, else the caller's; bytes are title + content.
/// Tenant callers get the in-transaction ceiling guard, admin contexts stay
/// record-only (per ERRORS-15 the typed quota refusal maps to
/// `StoreError::QuotaExceeded`).
pub(super) fn record_batch_quota(
    conn: &rusqlite::Connection,
    ctx: &CallerContext,
    memories: &[Memory],
) -> StoreResult<()> {
    let mut groups: std::collections::BTreeMap<(String, String), (i64, i64)> =
        std::collections::BTreeMap::new();
    for memory in memories {
        let owner = match crate::storage::memory_agent_id(memory) {
            "" => ctx.agent_id.clone(),
            claimed => claimed.to_string(),
        };
        let bytes = crate::quotas::memory_charge_bytes(memory);
        let entry = groups
            .entry((owner, memory.namespace.clone()))
            .or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(bytes);
    }
    for ((agent_id, namespace), (count, bytes)) in &groups {
        crate::storage::quotas_sqlite::record_memory_batch_in_tx(
            conn,
            agent_id,
            namespace,
            *count,
            *bytes,
            !ctx.bypass_visibility,
        )
        .map_err(|e| match e {
            quotas::QuotaCheckError::Quota(q) => StoreError::QuotaExceeded {
                agent_id: q.agent_id,
                namespace: q.namespace,
                limit: q.limit.as_str().to_string(),
                current: q.current,
                max: q.max,
            },
            quotas::QuotaCheckError::Sql(e) => box_err(e),
        })?;
    }
    Ok(())
}

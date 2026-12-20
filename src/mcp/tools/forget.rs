// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_forget` and `memory_stats` handlers.

use crate::db;
use crate::models::Tier;
use serde_json::{Value, json};
use std::path::Path;

/// #1602 — cap on the per-response forget listing (`rows` on dry-run,
/// `deleted_ids` on a live run). Bounds the response payload on huge
/// match sets; `truncated: true` signals the listing was cut here
/// while the `would_delete` / `deleted` counts stay exact.
pub(crate) const DRY_RUN_PREVIEW_CAP: usize = 50;

/// #1602 — fetch the matched rows for a forget preview / audit
/// listing: up to [`DRY_RUN_PREVIEW_CAP`] rows plus the `truncated`
/// flag (computed by over-fetching one row past the cap).
fn forget_preview(
    conn: &rusqlite::Connection,
    namespace: Option<&str>,
    pattern: Option<&str>,
    tier: Option<&Tier>,
    owner: Option<&str>,
) -> Result<(Vec<db::ForgetMatch>, bool), String> {
    // #1772 — owner-scope the preview when the multi-tenant opt-in is on so
    // the dry-run / live-run match listing reflects exactly what
    // `forget_for_caller` would delete; `None` preserves trust-all default.
    let mut rows = match owner {
        Some(c) => db::forget_matches_for_caller(
            conn,
            namespace,
            pattern,
            tier,
            DRY_RUN_PREVIEW_CAP + 1,
            c,
        ),
        None => db::forget_matches(conn, namespace, pattern, tier, DRY_RUN_PREVIEW_CAP + 1),
    }
    .map_err(|e| crate::mcp::error_text::mcp_foreign_err("forget_preview", e))?;
    let truncated = rows.len() > DRY_RUN_PREVIEW_CAP;
    rows.truncate(DRY_RUN_PREVIEW_CAP);
    Ok((rows, truncated))
}

/// #1772 / #1849 — run the per-namespace delete-governance gate for ONE
/// namespace under the multi-tenant owner opt-in. Returns `Ok(())` when the
/// namespace permits the bulk forget (ungoverned / `delete:Any`, or
/// `delete:Owner` where the owner-scope guarantees `caller == owner`), or
/// `Err(refusal)` when the namespace is `delete:Approve` (refused up front
/// under Enforce — a bulk pattern cannot coherently queue ONE pending row) or
/// `enforce_governance` denies/pends. Factored out of the single-namespace
/// path (#1772) so the #1849 `namespace = None` cross-namespace branch can run
/// the IDENTICAL gate for every matched namespace.
fn forget_governance_gate_one_ns(
    conn: &rusqlite::Connection,
    ns: &str,
    caller: &str,
    pattern: Option<&str>,
    tier: Option<&Tier>,
    // v0.9.0 G10.1 (#1827) — the edge-parsed capability token (or None).
    capability: Option<&crate::governance::capability::CapabilityToken>,
) -> Result<(), String> {
    use crate::models::{GovernanceDecision, GovernanceLevel, GovernedAction};
    let payload = json!({
        "namespace": ns,
        "pattern": pattern,
        "tier": tier.map(Tier::as_str),
        "bulk": true,
    });
    // A `delete: Approve` namespace cannot coherently queue ONE pending row
    // for a pattern matching an unbounded set, so refuse it up front (under
    // Enforce) BEFORE `enforce_governance` would queue a stray
    // `pending_actions` row — direct the caller to per-memory `memory_delete`,
    // which queues a single reviewable action.
    if crate::config::active_permissions_mode() == crate::config::PermissionsMode::Enforce
        && db::resolve_governance_policy(conn, ns)
            // #4043 — an unreadable policy refuses the bulk forget.
            .map_err(|e| {
                crate::mcp::error_text::mcp_foreign_err(
                    crate::storage::GOVERNANCE_POLICY_UNREADABLE,
                    e,
                )
            })?
            .is_some_and(|p| matches!(p.core.delete, GovernanceLevel::Approve))
    {
        return Err(crate::governance::deny_message(
            "forget",
            crate::governance::DenyGate::Governance,
            crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
        ));
    }
    // Task-1.9 governance (namespace-standard delete level). memory_owner =
    // caller is correct: the owner-scope restricts the match set to
    // caller-owned rows, so the Owner level resolves caller == owner;
    // Registered + signed-rule levels gate here too.
    // #2356 (W1A6-03) — `pre_governance_decision` mandatory-hook-presence
    // consult BEFORE the governance decision dispatches.
    crate::mcp::governance_gates::consult_pre_governance_decision_gate(ns, "delete", caller, None)?;
    match db::enforce_governance(
        conn,
        GovernedAction::Delete,
        ns,
        caller,
        None,
        Some(caller),
        &payload,
        capability,
    )
    .map_err(|e| e.to_string())?
    {
        GovernanceDecision::Allow => Ok(()),
        GovernanceDecision::Deny(refusal) => Err(crate::governance::deny_message(
            "forget",
            crate::governance::DenyGate::Governance,
            &refusal.reason,
        )),
        // Approve was refused above under Enforce; under Advisory/Off
        // enforce_governance returns Allow, so a Pending here is defensive.
        GovernanceDecision::Pending(_) => Err(crate::governance::deny_message(
            "forget",
            crate::governance::DenyGate::Governance,
            crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
        )),
    }
}

pub(super) fn handle_forget(
    conn: &rusqlite::Connection,
    params: &Value,
    archive: bool,
    // v0.8.1 W2.2 (#1821 / gap G30) — the live HNSW index so the forgotten
    // vectors can be evicted from RAM (the embedding survives the row DELETE
    // in the in-memory graph and keeps answering recall until the next
    // rebuild). `None` on paths with no index (CLI, tests).
    vector_index: Option<&dyn crate::hnsw::VectorSearchIndex>,
) -> Result<Value, String> {
    let namespace = params["namespace"].as_str();
    let pattern = params["pattern"].as_str();
    // v1.0.0 #3130 — FAIL CLOSED on an unrecognised `tier`. This was
    // `.and_then(Tier::from_str)`: an unparseable value became `None`,
    // which `db::forget` reads as "no tier constraint", so a typo'd
    // `memory_forget` erased EVERY tier in scope and answered success.
    // Refused before the governance gate, before the dry-run preview and
    // before any delete, so nothing is touched.
    let tier = Tier::parse_optional(params["tier"].as_str())?;
    // #3171 — `dry_run` is the SAFETY flag on a bulk DELETE, and there is no
    // runtime JSON-Schema validation on the MCP path: pre-fix
    // `.as_bool().unwrap_or(false)` turned `dry_run: "true"` / `dry_run: 1`
    // (the shapes a hand-rolled or weakly-typed client emits) into a REAL,
    // irreversible delete when a PREVIEW was requested. Refuse a
    // present-but-non-boolean value; ABSENT still defaults to `false`.
    let dry_run = crate::mcp::param_guard::optional_bool(params, crate::mcp::param_names::DRY_RUN)?
        .unwrap_or(false);

    // #1772 — owner gate: when the multi-tenant opt-in is on
    // (`AI_MEMORY_AGENT_ID` set), bulk forget only ever touches the CALLER's
    // own rows (+ legacy unstamped rows). The MCP forget path calls raw
    // `db::*` directly (bypassing the HTTP owner gate), so the scoping is
    // applied here by resolving the ENFORCED-read caller. `None` (unset) =
    // single-tenant trust-all default → byte-unchanged behaviour. Mirrors the
    // #1786 promote keying.
    let owner = crate::identity::resolve_read_visibility_caller();

    // #1772 / #1849 — namespace-conditional governance gate (5-agent vote
    // 4d3ea1c5). Single-id `handle_delete` runs the K9 permission pipeline +
    // Task-1.9 `enforce_governance(Delete)` on its one resolved memory; this
    // bulk path bypassed both. `enforce_governance` / `PermissionContext` are
    // single-namespace + single-owner BY SIGNATURE, so the gate runs ONLY
    // under the multi-tenant owner opt-in (`owner = Some(caller)`), where the
    // owner-scope below guarantees every matched row is caller-owned, so the
    // Owner level resolves `caller == owner` instead of false-denying on a None
    // owner (`evaluate_level`: Delete+Owner+None => Deny "no resolvable owner").
    // The single-operator trust-all default (owner None) skips the gate
    // entirely, keeping bulk cleanup BYTE-UNCHANGED (the unanimous
    // no-regression finding). `enforce_governance` is allow-on-silence + honours
    // AI_MEMORY_PERMISSIONS_MODE, so an un-governed namespace is always Allow
    // and this is a no-op there. Runs before the dry_run branch so the preview
    // surfaces the same refusal as a live run.
    //
    // #1849 (CWE-862) — a SPECIFIC namespace is gated directly; a
    // cross-namespace forget (`namespace = None`) is NOT exempt: it would let
    // an owner under a `delete:Approve` legal-hold erase the gated rows by
    // simply omitting the namespace. The None branch resolves the matched
    // namespaces from the UNCAPPED `forget_distinct_namespaces_for_caller`
    // (NEVER the #1602 preview, which caps at DRY_RUN_PREVIEW_CAP and would
    // hide a governed namespace sorting past the cap — the load-bearing vote
    // objection) and runs the SAME single-namespace gate for each, refusing the
    // whole forget on the FIRST namespace that denies.
    // v0.9.0 G10.1 (#1827) — edge-parse the optional `capability` param
    // ONCE (inert unless `[capabilities].enabled`); the same token gates
    // every namespace the bulk pattern touches.
    let capability = crate::governance::capability::parse_presented_token(
        params[crate::mcp::param_names::CAPABILITY].as_str(),
        owner.as_deref().unwrap_or_default(),
    )
    .map_err(|rej| crate::governance::capability::edge_reject_message(&rej))?;
    match (namespace, owner.as_deref()) {
        (Some(ns), Some(caller)) => {
            forget_governance_gate_one_ns(
                conn,
                ns,
                caller,
                pattern,
                tier.as_ref(),
                capability.as_ref(),
            )?;
        }
        (None, Some(caller)) => {
            // Skip when neither pattern nor tier is set — there is no forget
            // scope, so the downstream FORGET_FILTER_REQUIRED error must
            // surface instead of a governance refusal.
            if pattern.is_some() || tier.is_some() {
                let namespaces =
                    db::forget_distinct_namespaces_for_caller(conn, pattern, tier.as_ref(), caller)
                        .map_err(|e| {
                            crate::mcp::error_text::mcp_foreign_err(
                                "forget_distinct_namespaces_for_caller",
                                e,
                            )
                        })?;
                for ns in &namespaces {
                    forget_governance_gate_one_ns(
                        conn,
                        ns,
                        caller,
                        pattern,
                        tier.as_ref(),
                        capability.as_ref(),
                    )?;
                }
            }
        }
        // owner None (trust-all default) — byte-unchanged, gate never fires.
        _ => {}
    }

    if dry_run {
        let count = match owner {
            Some(ref c) => db::forget_count_for_caller(conn, namespace, pattern, tier.as_ref(), c),
            None => db::forget_count(conn, namespace, pattern, tier.as_ref()),
        }
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("forget_count", e))?;
        // #1602 — sighted preview: the matched rows (id/title/
        // namespace/tier) ride along with the count so callers can see
        // WHAT a destructive pattern is about to remove. The
        // `would_delete` count stays byte-compatible (exact, uncapped).
        let (rows, truncated) =
            forget_preview(conn, namespace, pattern, tier.as_ref(), owner.as_deref())?;
        let rows_json = serde_json::to_value(rows).map_err(|e| e.to_string())?;
        return Ok(json!({
            "would_delete": count,
            "dry_run": true,
            "rows": rows_json,
            "truncated": truncated,
        }));
    }

    // #1602 — capture the matched ids BEFORE deletion so the live-run
    // response can carry `deleted_ids`; when `archive` is true (wired from
    // archive_on_gc) the rows are archived on forget, so recovery via
    // memory_archive_restore becomes one call instead of an archive-list
    // expedition — but with archive_on_gc=false (`archive` false) this is a
    // permanent hard-delete (#1772). Same connection, synchronous dispatch —
    // the set cannot drift between the SELECT and DELETE.
    let (matched, truncated) =
        forget_preview(conn, namespace, pattern, tier.as_ref(), owner.as_deref())?;
    let deleted_ids: Vec<String> = matched.into_iter().map(|m| m.id).collect();
    // v1.0.0 #2446 — the FULL matched id set for the federated erasure
    // outbox, collected BEFORE the delete commits (same connection,
    // synchronous dispatch, so the set cannot drift). Deliberately NOT
    // `deleted_ids` above: that rides the #1602 preview, capped at
    // `DRY_RUN_PREVIEW_CAP` (50), so reusing it would silently propagate
    // only the first 50 erasures of a bulk forget. Resolved only when the
    // deployment is actually drainable, so an unfederated MCP server pays
    // nothing.
    let outbox_ids = crate::federation::erasure_outbox::collect_forget_ids(
        conn,
        namespace,
        pattern,
        tier.as_ref(),
        owner.as_deref(),
    );
    let deleted = match owner {
        Some(ref c) => db::forget_for_caller(conn, namespace, pattern, tier.as_ref(), archive, c),
        None => db::forget(conn, namespace, pattern, tier.as_ref(), archive),
    }
    .map_err(|e| crate::mcp::error_text::mcp_foreign_err("forget", e))?;
    // v1.0.0 #2446 — queue the erasures for federated fan-out (best-effort;
    // never fails the forget, writes nothing when undrainable).
    crate::federation::erasure_outbox::enqueue_erasures(
        conn,
        &outbox_ids,
        crate::federation::erasure_outbox::surfaces::MCP_FORGET,
    );
    // v0.8.1 W2.2 (#1821 / gap G30) — evict the forgotten vectors from the
    // in-memory HNSW graph so semantic recall returns zero hits immediately
    // (not only after the next rebuild). `VectorIndex::remove` is `&self`
    // (interior `Mutex`), so a shared `Arc<VectorIndex>` ref suffices.
    if let Some(idx) = vector_index {
        for id in &deleted_ids {
            idx.remove(id);
        }
    }
    Ok(json!({
        "deleted": deleted,
        "archived": archive,
        "deleted_ids": deleted_ids,
        "truncated": truncated,
    }))
}

pub(super) fn handle_stats(conn: &rusqlite::Connection, db_path: &Path) -> Result<Value, String> {
    let stats = db::stats(conn, db_path)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("stats", e))?;
    serde_json::to_value(stats).map_err(|e| e.to_string())
}

// --- D1.5 (#986): per-tool McpTool impl for memory_stats ---
// --- D1.6 (#987): per-tool McpTool impl for memory_forget ---
//
// `memory_forget` belongs to Family::Lifecycle. D1.4 (#985) did not migrate
// it; D1.6 (#987) closes the coverage gap here, alongside `memory_stats`
// (already in this file from D1.5).

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.6 (#987) — request body for `memory_forget`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ForgetRequest {
    #[serde(default)]
    pub namespace: Option<String>,

    /// Full-text pattern; every whitespace-separated token must match
    /// (AND semantics — #1601).
    #[serde(default)]
    pub pattern: Option<String>,

    #[serde(default)]
    pub tier: Option<String>,

    /// Preview without deleting.
    #[serde(default)]
    pub dry_run: Option<bool>,

    // v0.9.0 G10.1 (#1827) — optional macaroon capability token. Plain `//`
    // so schemars emits only the concise attribute description.
    #[serde(default)]
    #[schemars(
        description = "#1827 capability token (cap1:..) — may flip a governance Deny/Pending on this bulk forget to Allow within its caveats."
    )]
    pub capability: Option<String>,
}

/// v0.7.0 #972 D1.6 (#987) — `McpTool` impl for `memory_forget`.
#[allow(dead_code)]
pub struct ForgetTool;

impl McpTool for ForgetTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_FORGET
    }
    fn description() -> &'static str {
        "Bulk delete memories matching a pattern, namespace, or tier (archived first when archive-on-gc is on, else permanent)."
    }
    fn docs() -> &'static str {
        // #1601 — pattern matching is conservative AND, not fuzzy OR.
        // #1602 — dry_run lists the matched rows; live runs list ids.
        // #1772 — archive is conditional on archive_on_gc; the response's
        // `archived` field reports the actual disposition per call.
        "Bulk delete by pattern/namespace/tier. Pattern uses AND semantics: every \
         whitespace-separated token must match (#1601). When archive-on-gc is enabled \
         (the default) matched rows are archived first, so recovery via \
         memory_archive_restore is one call; when archive-on-gc is disabled this is a \
         permanent hard-delete with no recoverable copy (the response's `archived` \
         field reports which happened). dry_run previews the matched rows \
         (id/title/namespace/tier, capped + truncated flag); live runs return \
         deleted_ids (same cap of 50 — a live run that deleted more reports only the \
         first 50 ids). #3171: when AI_MEMORY_AGENT_ID is set the delete is silently \
         OWNER-SCOPED, and the owner predicate ALSO matches UNOWNED rows \
         (legacy/unstamped memories are erasable by any caller). Pattern tokens must be \
         literal search terms: an FTS5 boolean operator (AND/OR/NOT/NEAR), a token that \
         sanitises to nothing, or more than 128 tokens is REFUSED rather than dropped, \
         because dropping a token would widen the DELETE beyond the pattern you wrote."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<ForgetRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Lifecycle.name()
    }
}

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_stats`. The
/// legacy schema is `properties: {}` — empty struct.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct StatsRequest {}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_stats`.
#[allow(dead_code)]
pub struct StatsTool;

impl McpTool for StatsTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_STATS
    }
    fn description() -> &'static str {
        "Get memory store statistics (counts, tier breakdown, sizes)."
    }
    fn docs() -> &'static str {
        "Totals (physical `total` vs live `live` vs `expired_pending_gc`), per-tier + \
         per-namespace tallies, `expiring_soon`, `links_count`, `db_size_bytes`, \
         `dim_violations`, `index_evictions_total`, `action_transition_nonces`. #3171: NO archive counts — use \
         memory_archive_stats for those."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<StatsRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Meta.name()
    }
}

#[cfg(test)]
mod tests {
    //! Env-mutating tests for `handle_forget` (retained in `forget.rs` so the
    //! test env-mutation baseline stays untouched).

    use super::forget_tests::{fresh_conn, insert_meta, install_delete_policy};
    use super::*;
    use crate::storage as db;

    // #1772 — with AI_MEMORY_AGENT_ID set (multi-tenant opt-in), a bulk forget
    // deletes ONLY the caller's own rows + legacy unstamped rows; a different
    // named owner's row SURVIVES. Dry-run reports the same matched set (parity).
    #[test]
    fn forget_owner_scoped_1772() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();
        let ns = "forget-own-1772";
        let id_alice = insert_meta(&conn, ns, "alice row", json!({"agent_id": "ai:alice"}));
        let id_bob = insert_meta(&conn, ns, "bob row", json!({"agent_id": "ai:bob"}));
        let id_unstamped = insert_meta(&conn, ns, "unstamped row", json!({}));

        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };

        // Dry-run parity: must report exactly alice's + the unstamped row.
        let preview = handle_forget(
            &conn,
            &json!({"namespace": ns, "dry_run": true}),
            true,
            None,
        )
        .expect("dry-run ok");
        assert_eq!(preview["would_delete"].as_u64(), Some(2), "dry-run count");
        let preview_ids: Vec<&str> = preview["rows"]
            .as_array()
            .expect("rows array")
            .iter()
            .filter_map(|r| r["id"].as_str())
            .collect();
        assert!(preview_ids.contains(&id_alice.as_str()));
        assert!(preview_ids.contains(&id_unstamped.as_str()));
        assert!(
            !preview_ids.contains(&id_bob.as_str()),
            "bob's row must not appear in alice's preview"
        );

        // Live run (archive=true): deletes alice's + unstamped; bob survives.
        let resp = handle_forget(&conn, &json!({"namespace": ns}), true, None).expect("live ok");
        assert_eq!(resp["deleted"].as_u64(), Some(2), "live deleted count");

        assert!(
            db::get(&conn, &id_bob).expect("get bob").is_some(),
            "bob's row must SURVIVE a cross-owner forget"
        );
        assert!(
            db::get(&conn, &id_alice).expect("get alice").is_none(),
            "alice's own row must be gone"
        );
        assert!(
            db::get(&conn, &id_unstamped)
                .expect("get unstamped")
                .is_none(),
            "the legacy unstamped row must be gone (unstamped-inclusive)"
        );

        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
    }

    // #1772 — namespace-conditional governance gate (5-agent vote 4d3ea1c5 → C).
    // When a SPECIFIC namespace carries a delete policy AND the multi-tenant
    // owner opt-in is on, bulk forget honours the same Task-1.9
    // `enforce_governance(Delete)` gate single-id `memory_delete` runs; the
    // single-operator trust-all default (env unset → owner None) skips it
    // (the unanimous no-regression finding).
    #[test]
    fn forget_governance_gate_1772() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let _modeg = crate::config::lock_permissions_mode_for_test();
        crate::config::override_active_permissions_mode_for_test(
            crate::config::PermissionsMode::Enforce,
        );
        let conn = fresh_conn();

        // (1) delete:Approve under Enforce + multi-tenant opt-in → REFUSED
        //     (bulk cannot coherently pend a per-row approval), dry-run too.
        let ns_appr = "gov-forget-approve-1772";
        install_delete_policy(
            &conn,
            ns_appr,
            crate::models::GovernanceLevel::Approve,
            "ai:alice",
        );
        let id_appr = insert_meta(&conn, ns_appr, "appr row", json!({"agent_id": "ai:alice"}));
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };
        let err = handle_forget(&conn, &json!({"namespace": ns_appr}), true, None).unwrap_err();
        assert!(
            err.contains("approval") || err.contains("governance"),
            "approve-policy bulk forget must be refused; got: {err}"
        );
        assert!(
            db::get(&conn, &id_appr).expect("get appr").is_some(),
            "row must survive a refused forget"
        );
        assert!(
            handle_forget(
                &conn,
                &json!({"namespace": ns_appr, "dry_run": true}),
                true,
                None
            )
            .is_err(),
            "dry-run must surface the same governance refusal"
        );

        // (2) delete:Owner, caller IS the owner → ALLOWED (owner-scope
        //     guarantees caller owns matched rows → Owner resolves caller==owner).
        let ns_own = "gov-forget-owner-1772";
        install_delete_policy(
            &conn,
            ns_own,
            crate::models::GovernanceLevel::Owner,
            "ai:alice",
        );
        let id_own = insert_meta(&conn, ns_own, "own row", json!({"agent_id": "ai:alice"}));
        let ok = handle_forget(&conn, &json!({"namespace": ns_own}), true, None)
            .expect("owner forget ok");
        assert_eq!(ok["deleted"].as_u64(), Some(1), "owner may forget own rows");
        assert!(
            db::get(&conn, &id_own).expect("get own").is_none(),
            "owner's row must be deleted"
        );

        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };

        // (3) NO REGRESSION: same Approve namespace, single-operator default
        //     (env unset → owner None) → gate SKIPPED, forget proceeds.
        let id_appr2 = insert_meta(&conn, ns_appr, "appr row2", json!({"agent_id": "ai:alice"}));
        let ok2 = handle_forget(&conn, &json!({"namespace": ns_appr}), true, None)
            .expect("single-operator forget must not be governance-gated");
        assert!(
            ok2["deleted"].as_u64().unwrap_or(0) >= 1,
            "single-operator forget proceeds despite the Approve policy"
        );
        assert!(
            db::get(&conn, &id_appr2).expect("get appr2").is_none(),
            "single-operator forget deleted the row"
        );

        crate::config::clear_permissions_mode_override_for_test();
    }

    // #1849 (CWE-862) — THE KEY TEST. A match set LARGER than the #1602
    // preview cap where the delete:Approve (legal-hold) namespace's rows sort
    // AFTER position 50 by rowid: a `namespace = None` bulk forget is REFUSED
    // because the gate consults the UNCAPPED
    // `forget_distinct_namespaces_for_caller` — the capped preview (first 50
    // rows by rowid) would never see the governed rows and would silently
    // leak. 5-agent vote 4d3ea1c5.
    #[test]
    fn forget_namespace_none_gate_sees_past_preview_cap_1849() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let _modeg = crate::config::lock_permissions_mode_for_test();
        crate::config::override_active_permissions_mode_for_test(
            crate::config::PermissionsMode::Enforce,
        );
        let conn = fresh_conn();

        // > DRY_RUN_PREVIEW_CAP ungoverned rows FIRST (lowest rowids) so they
        // fill the entire preview window; the governed rows then land past it.
        let open_ns = "bulk-open-1849";
        for i in 0..(DRY_RUN_PREVIEW_CAP + 5) {
            let _ = insert_meta(
                &conn,
                open_ns,
                &format!("legaltoken open {i}"),
                json!({"agent_id": "ai:alice"}),
            );
        }
        // A delete:Approve legal-hold namespace whose rows sort AFTER pos 50.
        let hold_ns = "legal-hold-1849";
        install_delete_policy(
            &conn,
            hold_ns,
            crate::models::GovernanceLevel::Approve,
            "ai:alice",
        );
        let id_held = insert_meta(
            &conn,
            hold_ns,
            "legaltoken held row",
            json!({"agent_id": "ai:alice"}),
        );

        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };

        // Load-bearing precondition: the legal-hold namespace sorts PAST the
        // preview cap in the owner-scoped match set, so a CAPPED preview would
        // never include it — proving the uncapped query is what catches it.
        let preview = db::forget_matches_for_caller(
            &conn,
            None,
            Some("legaltoken"),
            None,
            DRY_RUN_PREVIEW_CAP + 1,
            "ai:alice",
        )
        .expect("preview");
        assert!(
            preview
                .iter()
                .take(DRY_RUN_PREVIEW_CAP)
                .all(|m| m.namespace == open_ns),
            "the legal-hold namespace must sort PAST the preview cap for this \
             test to be load-bearing"
        );

        // namespace OMITTED + pattern: the uncapped gate sees legal-hold → REFUSE.
        let err = handle_forget(&conn, &json!({"pattern": "legaltoken"}), true, None).unwrap_err();
        assert!(
            err.contains("approval") || err.contains("governance"),
            "namespace=None forget touching a delete:Approve ns must be refused; got: {err}"
        );
        assert!(
            db::get(&conn, &id_held).expect("get held").is_some(),
            "the legal-hold row must survive the refused forget"
        );
        // Dry-run surfaces the same refusal (gate runs before the dry_run branch).
        assert!(
            handle_forget(
                &conn,
                &json!({"pattern": "legaltoken", "dry_run": true}),
                true,
                None
            )
            .is_err(),
            "dry-run must surface the same refusal"
        );

        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
        crate::config::clear_permissions_mode_override_for_test();
    }

    // #1849 — delete:Owner caller-owned rows are STILL ALLOWED under a
    // namespace=None forget (no over-refusal): the owner-scope guarantees
    // caller == owner so the Owner level resolves Allow.
    #[test]
    fn forget_namespace_none_owner_level_allowed_1849() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let _modeg = crate::config::lock_permissions_mode_for_test();
        crate::config::override_active_permissions_mode_for_test(
            crate::config::PermissionsMode::Enforce,
        );
        let conn = fresh_conn();
        let ns = "owner-bulk-1849";
        install_delete_policy(&conn, ns, crate::models::GovernanceLevel::Owner, "ai:alice");
        let id = insert_meta(&conn, ns, "ownertoken row", json!({"agent_id": "ai:alice"}));
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };
        let ok = handle_forget(&conn, &json!({"pattern": "ownertoken"}), true, None)
            .expect("owner-level namespace=None forget must be allowed");
        assert_eq!(ok["deleted"].as_u64(), Some(1), "owner may forget own rows");
        assert!(
            db::get(&conn, &id).expect("get").is_none(),
            "owner's row deleted under namespace=None forget"
        );
        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
        crate::config::clear_permissions_mode_override_for_test();
    }

    // #1849 — NO REGRESSION: owner=None (single-operator trust-all default,
    // AI_MEMORY_AGENT_ID unset) keeps the namespace=None bulk forget
    // BYTE-UNCHANGED — the new None-branch stays behind owner=Some.
    #[test]
    fn forget_namespace_none_trust_all_byte_unchanged_1849() {
        let _envg = crate::identity::agent_id_env_test_lock();
        let _modeg = crate::config::lock_permissions_mode_for_test();
        crate::config::override_active_permissions_mode_for_test(
            crate::config::PermissionsMode::Enforce,
        );
        // Single-operator trust-all default: env unset → owner None.
        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
        let conn = fresh_conn();
        let ns = "trust-all-bulk-1849";
        install_delete_policy(
            &conn,
            ns,
            crate::models::GovernanceLevel::Approve,
            "ai:alice",
        );
        let id = insert_meta(&conn, ns, "trusttoken row", json!({"agent_id": "ai:alice"}));
        let ok = handle_forget(&conn, &json!({"pattern": "trusttoken"}), true, None)
            .expect("trust-all namespace=None forget must proceed despite the Approve policy");
        assert!(
            ok["deleted"].as_u64().unwrap_or(0) >= 1,
            "single-operator namespace=None forget proceeds (gate never fires)"
        );
        assert!(
            db::get(&conn, &id).expect("get").is_none(),
            "single-operator forget deleted the row"
        );
        crate::config::clear_permissions_mode_override_for_test();
    }
}

#[cfg(test)]
#[path = "forget/forget_tests.rs"]
mod forget_tests;

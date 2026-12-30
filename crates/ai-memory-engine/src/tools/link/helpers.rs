// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Private non-`params`-reading helpers for MCP `memory_link`.

use crate::db;
use crate::models::Memory;

/// Relation string for the recursive-learning reflection edge.
pub(super) const REFLECTS_ON: &str = "reflects_on";

/// Relation string for the directed supersedes edge (winner → loser).
/// v0.7.0 L2-3 (#668): a `supersedes` edge whose source AND target are
/// both `MemoryKind::Reflection` triggers the invalidation-notification
/// walker — see `crate::notification::invalidation`.
pub(super) const SUPERSEDES: &str = "supersedes";

/// #1929 — refusal when the caller does not OWN a state-changing link
/// target (e.g. `supersedes`, which mutates the target's lineage / fires
/// cross-namespace invalidation writes).
const TARGET_NOT_OWNED_FOR_MUTATION: &str =
    "caller does not own the link target for a state-changing relation";

/// #1929 — refusal when the caller cannot even SEE the link target.
const TARGET_NOT_VISIBLE: &str = "caller cannot see the link target";

/// #9466 sibling — operator-log context when the TARGET row exists but
/// cannot be read; the caller gets the public class text (pre-fix the #1929
/// target gate was skipped on a read error).
const TARGET_LOOKUP_FAILED: &str = "memory_link target lookup failed";

/// Zero-sized marker returned when a pre-link gate admits the request
/// (avoids adding new stringly-typed unit `Result` signatures counted by
/// the QUAL-7 ceiling while preserving `Result<_, String>` propagation
/// for Gate 7 derived `MCP_FNS` tracking).
#[must_use]
pub(crate) struct GatePassed;

/// v0.7.0 L1-2 (#659) — anti-cycle guard for `reflects_on` edges.
///
/// Adding a `reflects_on` edge that closes a cycle in the reflection
/// graph is a logical contradiction (A derived from B which was derived
/// from A) and is refused here before any quota is charged.  The cycle
/// check walks backward from `target_id` via existing `reflects_on`
/// edges, bounded by `max_reflection_depth` so it can't spin forever
/// on a pathological graph.  On hit, a refusal row is appended to
/// `signed_events` (audit-chain obligation) before returning the error.
pub(super) fn check_reflection_cycle(
    conn: &rusqlite::Connection,
    source_id: &str,
    target_id: &str,
    agent_id_hint: Option<&str>,
) -> Result<GatePassed, String> {
    use crate::models::GovernancePolicy;
    use ai_memory_store_sqlite::kg::cycle_check::would_create_reflection_cycle;

    let source_ns = match db::get(conn, source_id) {
        Ok(Some(m)) => m.namespace,
        _ => crate::DEFAULT_NAMESPACE.to_string(),
    };
    // #4043 — an unreadable policy refuses the link; it never falls back to
    // the default depth cap (which would lift an operator cap of 0).
    let policy = db::resolve_governance_policy(conn, &source_ns)
        .map_err(|e| {
            crate::error_text::mcp_foreign_err(crate::storage::GOVERNANCE_POLICY_UNREADABLE, e)
        })?
        .unwrap_or_else(GovernancePolicy::default);
    let max_depth = policy.effective_max_reflection_depth();

    // v0.7.0 #1090 (SR-2 #5, MEDIUM) — fail-CLOSED on SQL errors
    // during the cycle walk. Propagate the rusqlite err as a
    // refusal envelope so the caller surfaces the failure instead
    // of silently landing a possibly-cycle-creating edge.
    let check =
        would_create_reflection_cycle(conn, source_id, target_id, max_depth).map_err(|e| {
            crate::error_text::mcp_foreign_err(
                "reflection cycle check failed (#1090 fail-CLOSED)",
                e,
            )
        })?;
    if check.would_cycle {
        // Append refusal to signed_events (best-effort; log on failure).
        let refusal_payload = serde_json::json!({
            "event": "reflects_on.cycle_refused",
            "source_id": source_id,
            "target_id": target_id,
            "cycle_path": check.cycle_path,
        });
        let cbor_bytes = refusal_payload.to_string().into_bytes();
        let audit_event = crate::signed_events::SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: agent_id_hint.unwrap_or("anonymous").to_string(),
            event_type: crate::signed_events::event_types::REFLECTS_ON_CYCLE_REFUSED.to_string(),
            payload_hash: crate::signed_events::payload_hash(&cbor_bytes),
            signature: None,
            attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            ..crate::signed_events::SignedEvent::default()
        };
        // #10830 (`S3-P1-2`) — fail-closed audit append on cycle refusal.
        if let Err(e) = crate::signed_events::append_signed_event(conn, &audit_event) {
            tracing::warn!(
                target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                source_id, target_id,
                "failed to append reflects_on.cycle_refused audit row: {e}"
            );
            return Err(crate::error_text::mcp_foreign_err(
                "reflects_on.cycle_refused audit append failed",
                e,
            ));
        }

        let err = crate::errors::MemoryError::ReflectionCycleDetected {
            source: source_id.to_string(),
            target: target_id.to_string(),
            cycle_path: check.cycle_path,
        };
        return Err(err.message());
    }
    Ok(GatePassed)
}

/// #1786 + #1929 — owner/visibility gates, keyed on the ENFORCED-read
/// caller (resolved in `handle_link` via `resolve_read_visibility_caller`,
/// env-only) so they fire ONLY when `AI_MEMORY_AGENT_ID` is set (multi-tenant
/// opt-in); the single-operator trust-all default is byte-unchanged.
///
/// #1929 (CWE-862) — TARGET gate. The #1786 gate checked ownership on
/// the SOURCE only; `target_id` was never authorized. A caller who
/// owns a reflection could point a `supersedes` edge at a VICTIM's
/// reflection (any cross-namespace target), driving
/// `propagate_reflection_invalidation` to write invalidation notices
/// into the victim's `_invalidations` namespace and pollute their
/// lineage — a cross-tenant integrity/DoS write the victim never
/// authorized. Gate the TARGET too: for a STATE-CHANGING relation
/// (`supersedes`) the caller must OWN the target; for any other
/// relation it must at least be able to SEE it. A missing target is
/// left to `db::create_link_signed`'s FK error (more actionable).
/// #9466 sibling — a FAILED target read refuses; it is never "no
/// target row" (which skipped this gate).
pub(crate) fn check_link_owner_and_target_gates(
    conn: &rusqlite::Connection,
    target_id: &str,
    relation: &str,
    link_owner: Option<&Memory>,
    caller: &str,
) -> Result<GatePassed, String> {
    // #1786 — SOURCE gate: refuse forging a link ROOTED at a source
    // memory owned by a DIFFERENT agent (the MCP link path bypasses the
    // HTTP source-owner gate, leaving a graph-forge primitive).
    if let Some(src) = link_owner
        && !crate::identity::owner_stamp::caller_owns_for_mutation(
            src,
            caller,
            false,
            crate::identity::owner_stamp::MutationSite::sqlite(
                crate::identity::owner_stamp::funnel::LINK,
            ),
        )
    {
        return Err(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into());
    }
    let target_mem = db::get(conn, target_id)
        .map_err(|e| crate::error_text::mcp_foreign_err(TARGET_LOOKUP_FAILED, e))?;
    if let Some(tgt) = target_mem {
        if relation == SUPERSEDES {
            if !crate::identity::owner_stamp::caller_owns_for_mutation(
                &tgt,
                caller,
                false,
                crate::identity::owner_stamp::MutationSite::sqlite(
                    crate::identity::owner_stamp::funnel::LINK,
                ),
            ) {
                return Err(TARGET_NOT_OWNED_FOR_MUTATION.into());
            }
        } else if !crate::visibility::is_readable_on_query(&tgt, Some(caller), Some(&tgt.namespace))
        {
            return Err(TARGET_NOT_VISIBLE.into());
        }
    }
    Ok(GatePassed)
}

/// v0.7.0 L2-3 (#668) — Reflection invalidation propagation
/// (notification, not cascade), contradiction swarm-guard recording, and
/// v1.0.0 #3324 (#3266 MVG) + G-09b (#10646) `contaminated` auto-stamp.
///
/// When a `supersedes` edge lands whose source AND target are
/// both `memory_kind = 'reflection'`, walk every memory that
/// `reflects_on` the now-invalidated reflection (the target of
/// the supersedes) and write one notification memory per
/// dependent under `<dependent.namespace>/_invalidations`. The
/// dependents are NOT auto-superseded — operators and the
/// curator decide per-dependent. See the module-level doc in
/// `crate::notification::invalidation` for the contract.
///
/// Best-effort: a substrate error here does NOT roll back the
/// supersedes edge (which has already committed). The walker
/// logs and continues so a single malformed dependent row can't
/// block the rest of the fan-out. Test coverage lives in
/// `tests/notification.rs` and the module's `#[cfg(test)]`.
pub(crate) fn run_post_link_hooks(
    conn: &rusqlite::Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    agent_id_hint: Option<&str>,
    event_agent_id: Option<&str>,
    resolve_stamp_caller: impl FnOnce() -> Option<String>,
) -> (Vec<String>, usize) {
    let src_mem = db::get(conn, source_id).ok().flatten();
    let tgt_mem = db::get(conn, target_id).ok().flatten();
    run_post_link_hooks_with_endpoints(
        conn,
        source_id,
        target_id,
        relation,
        agent_id_hint,
        event_agent_id,
        src_mem.as_ref(),
        tgt_mem.as_ref(),
        resolve_stamp_caller,
    )
}

/// `#10816` — variant of [`run_post_link_hooks`] accepting pre-captured
/// endpoint rows so `ResolveMode::Archive` still runs `#668` invalidation and
/// `#3324`/`#10646` contamination hooks after deleting the live loser row.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_post_link_hooks_with_endpoints(
    conn: &rusqlite::Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    agent_id_hint: Option<&str>,
    event_agent_id: Option<&str>,
    src_mem: Option<&Memory>,
    tgt_mem: Option<&Memory>,
    resolve_stamp_caller: impl FnOnce() -> Option<String>,
) -> (Vec<String>, usize) {
    run_post_link_hooks_with_snapshot(
        conn,
        source_id,
        target_id,
        relation,
        agent_id_hint,
        event_agent_id,
        src_mem,
        tgt_mem,
        None,
        None,
        resolve_stamp_caller,
    )
}

/// `#10816` (`TB-R2-S1`) — variant of [`run_post_link_hooks_with_endpoints`]
/// accepting pre-captured `reflects_on` dependents and downstream lineage
/// descendant IDs so `ResolveMode::Archive` still emits `#668` invalidation
/// notifications and `#3324`/`#10646` contamination stamps after `ON DELETE
/// CASCADE` removes live edges anchored at `target_id`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_post_link_hooks_with_snapshot(
    conn: &rusqlite::Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    agent_id_hint: Option<&str>,
    event_agent_id: Option<&str>,
    src_mem: Option<&Memory>,
    tgt_mem: Option<&Memory>,
    pre_dependents: Option<Vec<(String, String)>>,
    pre_descendants: Option<&[String]>,
    resolve_stamp_caller: impl FnOnce() -> Option<String>,
) -> (Vec<String>, usize) {
    let mut invalidation_notified: Vec<String> = Vec::new();
    let mut contaminated_stamped: usize = 0;
    if relation != SUPERSEDES && relation != crate::models::MemoryLinkRelation::Contradicts.as_str()
    {
        return (invalidation_notified, contaminated_stamped);
    }
    if relation == crate::models::MemoryLinkRelation::Contradicts.as_str() {
        let ns = src_mem.as_ref().map_or("default", |m| m.namespace.as_str());
        if let Some(snap) =
            crate::swarm_guard::global_guard().record_contradiction(ns, Some(source_id))
        {
            crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(conn, &snap);
        }
    }
    let source_is_reflection = matches!(
        src_mem.as_ref().map(|m| m.memory_kind),
        Some(crate::models::MemoryKind::Reflection)
    );
    let target_is_reflection = matches!(
        tgt_mem.as_ref().map(|m| m.memory_kind),
        Some(crate::models::MemoryKind::Reflection)
    );
    if relation == SUPERSEDES && source_is_reflection && target_is_reflection {
        let signing_agent_id = agent_id_hint
            .unwrap_or(event_agent_id.unwrap_or("system"))
            .to_string();
        let inv_res = match pre_dependents {
            Some(deps) => {
                crate::notification::invalidation::propagate_reflection_invalidation_for_dependents(
                    conn,
                    target_id,
                    source_id,
                    &signing_agent_id,
                    deps,
                )
            }
            None => crate::notification::invalidation::propagate_reflection_invalidation(
                conn,
                target_id,
                source_id,
                &signing_agent_id,
            ),
        };
        match inv_res {
            Ok(ids) => invalidation_notified = ids,
            Err(e) => {
                tracing::warn!(
                    target: crate::notification::invalidation::TRACE_TARGET,
                    invalidated_id = target_id,
                    invalidating_id = source_id,
                    "reflection invalidation walker failed: {e}"
                );
            }
        }
    }

    // v1.0.0 #3324 (#3266 MVG) + G-09b (#10646) — AUTO-PROPAGATE the
    // `contaminated` lifecycle taint downstream of `target_id`.
    if crate::storage::contamination_marker::AutoContaminatePolicy::from_env().should_stamp(
        relation,
        source_is_reflection,
        target_is_reflection,
    ) {
        let stamp_caller = resolve_stamp_caller();
        let authority = stamp_caller.as_deref().map_or(
            crate::storage::StampAuthority::Admin,
            crate::storage::StampAuthority::Caller,
        );
        let target_admitted = authority == crate::storage::StampAuthority::Admin
            || tgt_mem.as_ref().is_some_and(|t| {
                authority.admits(
                    &t.metadata,
                    &t.id,
                    crate::identity::owner_stamp::MutationSite::sqlite(
                        crate::identity::owner_stamp::funnel::LINK,
                    ),
                )
            });
        if target_admitted {
            let stamp_res = match pre_descendants {
                Some(ids) => {
                    crate::storage::stamp_contaminated_ids_as(conn, target_id, ids, authority)
                }
                None => crate::storage::stamp_contaminated_descendants_as(
                    conn,
                    target_id,
                    crate::db::LINEAGE_MAX_DEPTH,
                    authority,
                ),
            };
            match stamp_res {
                Ok(report) => contaminated_stamped = report.stamped,
                Err(e) => {
                    tracing::warn!(
                        target: crate::notification::invalidation::TRACE_TARGET,
                        invalidated_id = target_id,
                        invalidating_id = source_id,
                        "contaminated auto-stamp failed: {e}"
                    );
                }
            }
        }
    }
    (invalidation_notified, contaminated_stamped)
}

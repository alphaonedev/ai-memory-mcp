// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_link` and `memory_get_links` handlers.

use crate::mcp::param_names;
use crate::mcp::tool_schema::McpTool;
use crate::models::field_names;
use crate::{db, validate};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

// --- D1.4 (#985): per-tool McpTool impls for `memory_link` and
// `memory_get_links` (graph family) ---

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_link`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct LinkRequest {
    /// Source memory ID.
    pub source_id: String,

    /// Target memory ID.
    pub target_id: String,

    #[serde(default)]
    pub relation: Option<String>,

    /// #3171 — operator-as-actor: the id recorded as the ACTOR of this
    /// operation (audit / provenance). Honoured since before v1.0.0 but
    /// undeclared until the tool-contract audit. Under the multi-tenant
    /// posture (`AI_MEMORY_AGENT_ID` set) it is BOUND to the caller.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_link`.
#[allow(dead_code)]
pub struct LinkTool;

impl McpTool for LinkTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_LINK
    }
    fn description() -> &'static str {
        "Create a typed link between two memories."
    }
    fn docs() -> &'static str {
        "Directional link. 9 relations: related_to | supersedes | contradicts | derived_from | reflects_on | derives_from | decomposes_into | depends_on | advances. Note derived_from (N->1 consolidation-merge) and derives_from (1->N atomisation-split) point in OPPOSITE directions. Unknown values are rejected. H-track signs with active Ed25519 (verify via memory_verify)."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<LinkRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Graph.name()
    }
}

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_get_links`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct GetLinksRequest {
    /// Memory ID.
    pub id: String,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_get_links`.
#[allow(dead_code)]
pub struct GetLinksTool;

impl McpTool for GetLinksTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_GET_LINKS
    }
    fn description() -> &'static str {
        "Get all links for a memory (both directions)."
    }
    fn docs() -> &'static str {
        "In + outbound links with relation, attest_level (unsigned/self_signed/peer_attested), valid_from/until/observed_by."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<GetLinksRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Graph.name()
    }
}

/// Relation string for the recursive-learning reflection edge.
const REFLECTS_ON: &str = "reflects_on";

/// Relation string for the directed supersedes edge (winner → loser).
/// v0.7.0 L2-3 (#668): a `supersedes` edge whose source AND target are
/// both `MemoryKind::Reflection` triggers the invalidation-notification
/// walker — see `crate::notification::invalidation`.
const SUPERSEDES: &str = "supersedes";

/// #1929 — refusal when the caller does not OWN a state-changing link
/// target (e.g. `supersedes`, which mutates the target's lineage / fires
/// cross-namespace invalidation writes).
const TARGET_NOT_OWNED_FOR_MUTATION: &str =
    "caller does not own the link target for a state-changing relation";

/// #1929 — refusal when the caller cannot even SEE the link target.
const TARGET_NOT_VISIBLE: &str = "caller cannot see the link target";

/// #9466 sibling — operator-log context when the SOURCE row exists but
/// cannot be read. The caller is refused with the public class text
/// ([`crate::mcp::error_text::mcp_foreign_err`]); the read error stays on the operator log. A failed
/// read is never folded into "no source row" (which skipped the #1786
/// source-owner gate and the quota charge).
const SOURCE_LOOKUP_FAILED: &str = "memory_link source lookup failed";

/// #9466 sibling — operator-log context when the TARGET row exists but
/// cannot be read; the caller gets the public class text (pre-fix the #1929
/// target gate was skipped on a read error).
const TARGET_LOOKUP_FAILED: &str = "memory_link target lookup failed";

pub(super) fn handle_link(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<Value, String> {
    let source_id = params["source_id"]
        .as_str()
        .ok_or(crate::errors::msg::SOURCE_ID_REQUIRED)?;
    let target_id = params["target_id"]
        .as_str()
        .ok_or(crate::errors::msg::TARGET_ID_REQUIRED)?;
    let relation = params["relation"]
        .as_str()
        .unwrap_or(crate::models::MemoryLinkRelation::RelatedTo.as_str());

    validate::RequestValidator::validate_link_triple(source_id, target_id, relation)
        .map_err(|e| e.to_string())?;

    // v0.7.0 K9 — unified permission pipeline (link-side), Ask
    // short-circuit only.
    //
    // v0.7.0 fix-campaign A3 (LINK-PARITY, #690): the Allow/Deny gate
    // has migrated to `storage::validate_link_pre_create` so the
    // HTTP, SAL, and federation-receive paths enforce the same K9
    // rules the MCP path does — closing the S5-H2 finding. The MCP
    // path retains a thin pre-call evaluate here for ONE reason: it
    // is the only entry point with a structured `Ask` channel back
    // to the operator (the `{"status":"ask", ...}` envelope). The
    // storage helper has no Ask channel and would surface Ask as
    // Deny; doing the Ask translation here keeps the MCP wire
    // contract unchanged. Allow / Deny outcomes ALSO get enforced
    // again by the storage layer, which is idempotent under the
    // registry's deny-first semantics.
    {
        use crate::permissions::{Op, PermissionContext, Permissions};
        let link_ns = match db::get(conn, source_id) {
            Ok(Some(m)) => m.namespace,
            _ => crate::DEFAULT_NAMESPACE.to_string(),
        };
        // #3171 — bind the K9 permission SUBJECT to the enforced-read caller;
        // single-operator default unchanged.
        let agent_id = crate::identity::resolve_governance_subject(
            params[param_names::AGENT_ID].as_str(),
            None,
            "link",
        )
        .map_err(|e| e.to_string())?;
        let ctx = PermissionContext {
            op: Op::MemoryLink,
            namespace: link_ns,
            agent_id,
            payload: json!({
                "source_id": source_id,
                "target_id": target_id,
                "relation": relation,
            }),
        };
        if let crate::permissions::Decision::Ask(prompt) = Permissions::evaluate(&ctx, &[]) {
            return Ok(json!({
                "status": "ask",
                "reason": prompt,
                "action": "link",
                "source_id": source_id,
                "target_id": target_id,
            }));
        }
        // Allow / Deny / Modify fall through; the storage layer
        // (via create_link_signed → validate_link_pre_create) is the
        // authoritative gate for those outcomes.
    }

    // v0.7.0 L1-2 (#659) — anti-cycle guard for `reflects_on` edges.
    //
    // Adding a `reflects_on` edge that closes a cycle in the reflection
    // graph is a logical contradiction (A derived from B which was derived
    // from A) and is refused here before any quota is charged.  The cycle
    // check walks backward from `target_id` via existing `reflects_on`
    // edges, bounded by `max_reflection_depth` so it can't spin forever
    // on a pathological graph.  On hit, a refusal row is appended to
    // `signed_events` (audit-chain obligation) before returning the error.
    if relation == REFLECTS_ON {
        use crate::kg::cycle_check::would_create_reflection_cycle;
        use crate::models::GovernancePolicy;

        let source_ns = match db::get(conn, source_id) {
            Ok(Some(m)) => m.namespace,
            _ => crate::DEFAULT_NAMESPACE.to_string(),
        };
        // #4043 — an unreadable policy refuses the link; it never falls back to
        // the default depth cap (which would lift an operator cap of 0).
        let policy = db::resolve_governance_policy(conn, &source_ns)
            .map_err(|e| {
                crate::mcp::error_text::mcp_foreign_err(
                    crate::storage::GOVERNANCE_POLICY_UNREADABLE,
                    e,
                )
            })?
            .unwrap_or_else(GovernancePolicy::default);
        let max_depth = policy.effective_max_reflection_depth();

        // v0.7.0 #1090 (SR-2 #5, MEDIUM) — fail-CLOSED on SQL errors
        // during the cycle walk. Propagate the rusqlite err as a
        // refusal envelope so the caller surfaces the failure instead
        // of silently landing a possibly-cycle-creating edge.
        let check =
            would_create_reflection_cycle(conn, source_id, target_id, max_depth).map_err(|e| {
                crate::mcp::error_text::mcp_foreign_err(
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
                agent_id: params["agent_id"]
                    .as_str()
                    .unwrap_or("anonymous")
                    .to_string(),
                event_type: crate::signed_events::event_types::REFLECTS_ON_CYCLE_REFUSED
                    .to_string(),
                payload_hash: crate::signed_events::payload_hash(&cbor_bytes),
                signature: None,
                attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
                ..crate::signed_events::SignedEvent::default()
            };
            if let Err(e) = crate::signed_events::append_signed_event(conn, &audit_event) {
                tracing::warn!(
                    target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                    source_id, target_id,
                    "failed to append reflects_on.cycle_refused audit row: {e}"
                );
            }

            let err = crate::errors::MemoryError::ReflectionCycleDetected {
                source: source_id.to_string(),
                target: target_id.to_string(),
                cycle_path: check.cycle_path,
            };
            return Err(err.message());
        }
    }

    // v0.7 K8 — per-agent quota gate. The link is charged against the
    // SOURCE memory's owner so a single agent fanning out links from
    // their own memories pays for them. If we can't resolve the owner
    // (source memory not found) the quota check is skipped:
    // db::create_link_signed will surface its own FK error in that
    // case, which is the more actionable failure.
    //
    // v0.7.0 #1156 — also resolve the source memory's namespace so
    // the link is charged against the correct per-namespace
    // accounting row. Falls back to `_global` (the v50 backwards-compat
    // sentinel) when the source memory can't be resolved.
    // #9466 sibling — a FAILED read is an error, never "no source row".
    let link_owner = db::get(conn, source_id)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err(SOURCE_LOOKUP_FAILED, e))?;
    let link_agent_id = link_owner.as_ref().and_then(|mem| {
        mem.metadata
            .get(param_names::AGENT_ID)
            .and_then(|v| v.as_str())
            .map(str::to_string)
    });
    let link_namespace = link_owner.as_ref().map_or_else(
        || crate::quotas::GLOBAL_NAMESPACE.to_string(),
        |mem| mem.namespace.clone(),
    );
    // #1786 + #1929 — owner/visibility gates, keyed on the ENFORCED-read
    // caller (`resolve_read_visibility_caller`, env-only) so they fire ONLY
    // when `AI_MEMORY_AGENT_ID` is set (multi-tenant opt-in); the single-
    // operator trust-all default is byte-unchanged.
    if let Some(caller) = crate::identity::resolve_read_visibility_caller() {
        // #1786 — SOURCE gate: refuse forging a link ROOTED at a source
        // memory owned by a DIFFERENT agent (the MCP link path bypasses the
        // HTTP source-owner gate, leaving a graph-forge primitive).
        if let Some(src) = link_owner.as_ref()
            && !crate::visibility::caller_owns_for_mutation(
                src,
                &caller,
                false,
                crate::identity::owner_stamp::MutationSite::sqlite(
                    crate::identity::owner_stamp::funnel::LINK,
                ),
            )
        {
            return Err(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into());
        }
        // #1929 (CWE-862) — TARGET gate. The #1786 gate checked ownership on
        // the SOURCE only; `target_id` was never authorized. A caller who
        // owns a reflection could point a `supersedes` edge at a VICTIM's
        // reflection (any cross-namespace target), driving
        // `propagate_reflection_invalidation` to write invalidation notices
        // into the victim's `_invalidations` namespace and pollute their
        // lineage — a cross-tenant integrity/DoS write the victim never
        // authorized. Gate the TARGET too: for a STATE-CHANGING relation
        // (`supersedes`) the caller must OWN the target; for any other
        // relation it must at least be able to SEE it. A missing target is
        // left to `db::create_link_signed`'s FK error (more actionable).
        // #9466 sibling — a FAILED target read refuses; it is never "no
        // target row" (which skipped this gate).
        let target_mem = db::get(conn, target_id)
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err(TARGET_LOOKUP_FAILED, e))?;
        if let Some(tgt) = target_mem {
            if relation == SUPERSEDES {
                if !crate::visibility::caller_owns_for_mutation(
                    &tgt,
                    &caller,
                    false,
                    crate::identity::owner_stamp::MutationSite::sqlite(
                        crate::identity::owner_stamp::funnel::LINK,
                    ),
                ) {
                    return Err(TARGET_NOT_OWNED_FOR_MUTATION.into());
                }
            } else if !crate::visibility::is_readable_on_query(
                &tgt,
                Some(&caller),
                Some(&tgt.namespace),
            ) {
                return Err(TARGET_NOT_VISIBLE.into());
            }
        }
    }
    // H12 (#628 blocker): combine the link quota check + counter
    // increment in a single atomic transaction. The check + record
    // pair was previously a TOCTOU window; `check_and_record` closes
    // it.
    if let Some(ref aid) = link_agent_id {
        if let Err(e) = crate::quotas::check_and_record(
            conn,
            aid,
            &link_namespace,
            crate::quotas::QuotaOp::Link,
        ) {
            return Err(crate::mcp::error_text::mcp_foreign_err("handle_link", e));
        }
    }

    // v0.7 H2 — sign with active keypair when present; falls through
    // to attest_level="unsigned" otherwise. The chosen attest_level is
    // surfaced in the wire response so callers can tell signed vs
    // unsigned without re-querying.
    let attest_level =
        match db::create_link_signed(conn, source_id, target_id, relation, active_keypair) {
            Ok(v) => v,
            Err(e) => {
                // Refund the link counter we already committed: insert
                // failed downstream of the quota commit. Refund lands
                // on the same `(agent_id, namespace)` row the
                // check_and_record above incremented (v50, #1156).
                if let Some(ref aid) = link_agent_id {
                    if let Err(re) = crate::quotas::refund_op(
                        conn,
                        aid,
                        &link_namespace,
                        crate::quotas::QuotaOp::Link,
                    ) {
                        crate::quotas::log_refund_op_failed(aid, &re);
                    }
                }
                return Err(crate::mcp::error_text::mcp_foreign_err("handle_link", e));
            }
        };

    // P5 (G9): fire `memory_link_created` webhook AFTER the link is
    // persisted. Resolve the source memory to populate `namespace` /
    // `agent_id` for the dispatch envelope; if it's somehow gone (race
    // with delete) fall back to "global"/None and let the webhook
    // reflect the link metadata only.
    // #3403 — the SHARED source-origin resolver, so the CLI link path
    // attributes the event to the same namespace/owner this one does.
    let (event_namespace, event_agent_id) = crate::write_events::link_event_origin(conn, source_id);
    // #3403 — through the shared write-event funnel (see `crate::write_events`).
    crate::write_events::link_created(
        conn,
        db_path,
        source_id,
        &event_namespace,
        event_agent_id.as_deref(),
        &crate::subscriptions::LinkCreatedEventDetails {
            target_id: target_id.to_string(),
            relation: relation.to_string(),
        },
    );

    // v0.7.0 L2-3 (#668) — Reflection invalidation propagation
    // (notification, not cascade).
    //
    // When a `supersedes` edge lands whose source AND target are
    // both `memory_kind = 'reflection'`, walk every memory that
    // `reflects_on` the now-invalidated reflection (the target of
    // the supersedes) and write one notification memory per
    // dependent under `<dependent.namespace>/_invalidations`. The
    // dependents are NOT auto-superseded — operators and the
    // curator decide per-dependent. See the module-level doc in
    // `crate::notification::invalidation` for the contract.
    //
    // Best-effort: a substrate error here does NOT roll back the
    // supersedes edge (which has already committed). The walker
    // logs and continues so a single malformed dependent row can't
    // block the rest of the fan-out. Test coverage lives in
    // `tests/notification.rs` and the module's `#[cfg(test)]`.
    let mut invalidation_notified: Vec<String> = Vec::new();
    let mut contaminated_stamped: usize = 0;
    if relation == SUPERSEDES || relation == crate::models::MemoryLinkRelation::Contradicts.as_str()
    {
        let src_mem = db::get(conn, source_id).ok().flatten();
        let tgt_mem = db::get(conn, target_id).ok().flatten();
        if relation == crate::models::MemoryLinkRelation::Contradicts.as_str() {
            let ns = src_mem.as_ref().map_or("default", |m| m.namespace.as_str());
            if let Some(snap) =
                crate::swarm_guard::global_guard().record_contradiction(ns, Some(source_id))
            {
                crate::swarm_guard::emit_trip_audit_sqlite(conn, &snap);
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
            let signing_agent_id = params["agent_id"]
                .as_str()
                .unwrap_or(event_agent_id.as_deref().unwrap_or("system"))
                .to_string();
            match crate::notification::invalidation::propagate_reflection_invalidation(
                conn,
                target_id,
                source_id,
                &signing_agent_id,
            ) {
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
        // `contaminated` lifecycle taint downstream of `target_id` according
        // to `AI_MEMORY_AUTO_CONTAMINATE_LINKS` (default: reflection-to-
        // reflection `supersedes`; configurable to `supersedes`, `all`, or
        // `off`). Runs under the CALLER's authority (f1-review F1): trust-all
        // (no `AI_MEMORY_AGENT_ID`) is Admin, else only descendants the caller
        // owns (and only when the caller also owns `target_id`).
        if crate::storage::contamination_marker::AutoContaminatePolicy::from_env().should_stamp(
            relation,
            source_is_reflection,
            target_is_reflection,
        ) {
            let stamp_caller = crate::identity::resolve_read_visibility_caller();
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
                match crate::storage::stamp_contaminated_descendants_as(
                    conn,
                    target_id,
                    crate::db::LINEAGE_MAX_DEPTH,
                    authority,
                ) {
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
    }

    // v0.7.0 Gap 3 (#886) — recall-consumption hook.
    //
    // When the request body cites a prior `recall_id` plus a list
    // of `cited_memory_ids` the caller used to compose this link
    // request, flip the matching `recall_observations` rows to
    // `consumed = TRUE` with `consumed_by_memory_id = source_id`
    // (the link's owner memory). Best-effort; substrate errors do
    // NOT roll back the link write — the audit ledger is
    // subordinate to the underlying graph mutation.
    crate::observations::try_mark_consumed_from_params(conn, params, source_id);

    Ok(json!({
        "linked": true,
        "source_id": source_id,
        "target_id": target_id,
        "relation": relation,
        // v0.7.0 L2-3 (#668) — when this is a Reflection→Reflection
        // supersedes edge, surfaces the list of dependent memory ids
        // that had a `_invalidations` notification written. Empty for
        // every other relation, and for supersedes between non-
        // reflection memories. Callers can use this to log/UI the
        // size of the operator-review queue this edge created.
        "invalidation_notified": invalidation_notified,
        // v1.0.0 #3324 (#3266 MVG) — count of downstream records this edge
        // auto-stamped `contaminated` (0 for every non-invalidating edge, and
        // for a re-invalidation whose subtree was already tainted — the stamp
        // is idempotent). Lets callers log/UI the size of the taint cascade.
        "contaminated_stamped": contaminated_stamped,
        // v0.7 H2 — wire-level visibility into whether the link was
        // signed by an Ed25519 keypair on this writer. "self_signed"
        // when active_keypair was Some + signing succeeded;
        // "unsigned" when no keypair was loaded.
        (field_names::ATTEST_LEVEL): attest_level,
    }))
}

pub(super) fn handle_get_links(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    let id = params["id"]
        .as_str()
        .ok_or(crate::errors::msg::ID_REQUIRED)?;
    validate::validate_id(id).map_err(|e| e.to_string())?;
    // #1553 — visibility gate. `memory_get_links` is both an id-leak primitive
    // (neighbor ids) and a relationship oracle for a row's existence. Resolve
    // the anchor row and, in the multi-tenant posture, return the same empty
    // shape an unknown id yields when the caller cannot see the anchor — so it
    // cannot confirm a private row's existence or enumerate its neighbors.
    // #3498: the anchor is explicit; other endpoints are ambient reads.
    let resolved = db::resolve_id(conn, id).map_err(|e| {
        crate::mcp::error_text::mcp_foreign_err(crate::mcp::error_text::site::RESOLVE_ID, e)
    })?;
    if let Some(mem) = resolved.as_ref() {
        if !crate::visibility::is_readable_on_query(mem, caller, Some(&mem.namespace)) {
            return Ok(json!({"links": [], "count": 0}));
        }
    }
    let anchor = resolved.as_ref().map_or(id, |m| m.id.as_str());
    let mut links = db::get_links(conn, anchor)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("get_links", e))?;
    links.retain(|link| {
        [&link.source_id, &link.target_id].into_iter().all(|id| {
            matches!(db::get_any(conn, id), Ok(Some(mem))
            if crate::visibility::is_readable_on_query(&mem, caller, (id == anchor).then_some(mem.namespace.as_str())))
        })
    });
    Ok(json!({"links": links, "count": links.len()}))
}

/// v0.7 H4 — parse the composite link_id form
/// `"<source_id>--<relation>-->\<target_id>"` into the three components
/// the SQL composite primary key uses. Returns `None` if the shape does
/// not match — callers fall back to the explicit `source_id`/`target_id`
/// parameter form.
///
/// Why this shape: `memory_links` has no synthetic surrogate key (the PK
/// is the composite tuple). H4's MCP tool needs *some* string-shaped
/// link identifier so a caller can name a link in one argument; this
/// form reads naturally in logs and is unambiguous because `--` and
/// `-->` are not valid characters inside a memory id (memory ids are
/// validated by `validate::validate_id`).
pub(super) fn parse_link_id(s: &str) -> Option<(String, String, String)> {
    // Returns `(source_id, target_id, relation)` to match the
    // destructuring shape `handle_verify` uses below.
    //
    // Split on the relation marker first (the only multi-char arrow in
    // the form) so a relation containing `--` would still parse — none
    // of the four valid relations contain it, but we keep the parser
    // permissive against future relation additions.
    let (left, target) = s.split_once("-->")?;
    let (source, relation) = left.split_once("--")?;
    if source.is_empty() || target.is_empty() || relation.is_empty() {
        return None;
    }
    Some((source.to_string(), target.to_string(), relation.to_string()))
}

#[cfg(test)]
mod tests {
    //! L0.7-3 Tier B chunk-A — coverage tests for `handle_link`,
    //! `handle_get_links`, and `parse_link_id`.
    //!
    //! Six-category template:
    //! A. happy path — link created, attest_level surfaced, webhook path
    //! B. validation — missing/invalid ids, bad relation
    //! D. state-dependent — source or target absent (FK error from substrate)
    //! E. idempotency — second create errors via PK collision
    //! F. audit chain — signed_events grows on each link (via storage layer)

    use super::*;
    use crate::models::{Memory, Tier};
    use crate::storage as db;

    fn fresh_conn() -> rusqlite::Connection {
        db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    fn db_path() -> std::path::PathBuf {
        std::path::PathBuf::from(":memory:")
    }

    fn make_mem(title: &str) -> Memory {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "test".to_string(),
            title: title.to_string(),
            content: format!("body {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": "ai:alice"}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    fn insert_two(conn: &rusqlite::Connection) -> (String, String) {
        let a = make_mem("a");
        let b = make_mem("b");
        let a_id = db::insert(conn, &a).unwrap();
        let b_id = db::insert(conn, &b).unwrap();
        (a_id, b_id)
    }

    // A. happy path — unsigned attest level when no keypair
    #[test]
    fn happy_path_creates_unsigned_link() {
        // #1874 — this test DEPENDS on `AI_MEMORY_AGENT_ID` being unset
        // (trust-all default skips the #1786 owner gate). Hold the crate-wide
        // RAII unset-guard so a sibling owner-gate test's process-global
        // `set_var("AI_MEMORY_AGENT_ID", ...)` can never leak into this
        // test's `resolve_read_visibility_caller()` window.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let (a, b) = insert_two(&conn);
        let db_path = db_path();
        let out = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": a, "target_id": b, "relation": "related_to"}),
            None,
        )
        .expect("ok");
        assert_eq!(out["linked"].as_bool(), Some(true));
        assert_eq!(out["relation"].as_str(), Some("related_to"));
        assert_eq!(out["attest_level"].as_str(), Some("unsigned"));
    }

    // A. happy path — default relation (omitted) → "related_to"
    #[test]
    fn default_relation_when_omitted() {
        // #1874 — depends-on-unset AI_MEMORY_AGENT_ID; see the first guarded test.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let (a, b) = insert_two(&conn);
        let db_path = db_path();
        let out = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": a, "target_id": b}),
            None,
        )
        .expect("ok");
        assert_eq!(out["relation"].as_str(), Some("related_to"));
    }

    // B. missing source_id
    #[test]
    fn missing_source_id_errors() {
        let conn = fresh_conn();
        let db_path = db_path();
        let err = handle_link(&conn, &db_path, &json!({"target_id": "x"}), None).unwrap_err();
        assert!(err.contains("source_id"));
    }

    // B. missing target_id
    #[test]
    fn missing_target_id_errors() {
        let conn = fresh_conn();
        let db_path = db_path();
        let err = handle_link(&conn, &db_path, &json!({"source_id": "x"}), None).unwrap_err();
        assert!(err.contains("target_id"));
    }

    // B. invalid relation
    #[test]
    fn invalid_relation_errors() {
        let conn = fresh_conn();
        let (a, b) = insert_two(&conn);
        let db_path = db_path();
        // #1812 — use a well-formed-but-off-taxonomy label (plain lowercase
        // letters, NOT a hyphen). The pre-fix test used "weird-relation",
        // which was rejected only by the `[a-z0-9_]+` charset check, so it
        // passed for the WRONG reason and masked the bug where a label like
        // `frobnicate` slipped past validation and was then silently dropped
        // by the DB CHECK under `INSERT OR IGNORE` (false `linked:true`).
        // The relation taxonomy is closed; this must error loudly.
        let err = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": a, "target_id": b, "relation": "frobnicate"}),
            None,
        )
        .unwrap_err();
        assert!(
            err.contains("invalid relation"),
            "#1812: off-taxonomy relation must be rejected at validation, got: {err}"
        );
    }

    // D. state-dependent — source missing → storage rejects (FK violation)
    #[test]
    fn missing_source_memory_errors() {
        let conn = fresh_conn();
        let (_, b) = insert_two(&conn);
        let db_path = db_path();
        let bad_src = uuid::Uuid::new_v4().to_string();
        let err = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": bad_src, "target_id": b, "relation": "related_to"}),
            None,
        )
        .unwrap_err();
        assert!(!err.is_empty());
    }

    // E. idempotency — second insert of same (src, tgt, rel) is a no-op
    // (storage uses INSERT OR IGNORE on the composite PK). Confirms the
    // operation is safe under retry without producing a duplicate row.
    #[test]
    fn duplicate_link_is_idempotent() {
        // #1874 — depends-on-unset AI_MEMORY_AGENT_ID; see the first guarded test.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let (a, b) = insert_two(&conn);
        let db_path = db_path();
        let _ = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": a.clone(), "target_id": b.clone(), "relation": "related_to"}),
            None,
        )
        .expect("first");
        // Second call returns linked=true again; row count remains 1.
        let _ = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": a.clone(), "target_id": b.clone(), "relation": "related_to"}),
            None,
        )
        .expect("second is idempotent");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
                rusqlite::params![&a, &b],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    // F. audit — signed_events table is populated (best-effort via storage).
    #[test]
    fn signed_events_records_link() {
        // #1874 — depends-on-unset AI_MEMORY_AGENT_ID; see the first guarded test.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let (a, b) = insert_two(&conn);
        let db_path = db_path();
        let _ = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": a, "target_id": b, "relation": "related_to"}),
            None,
        )
        .expect("ok");
        // Best-effort: signed_events table presence depends on schema;
        // count rows where event_type relates to memory_link.
        let cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type LIKE 'memory_link%'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert!(
            cnt >= 1,
            "expected at least one signed_event row, got {cnt}"
        );
    }

    // handle_get_links — happy
    #[test]
    fn handle_get_links_returns_links() {
        // #1874 — depends-on-unset AI_MEMORY_AGENT_ID; see the first guarded test.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let (a, b) = insert_two(&conn);
        db::create_link(&conn, &a, &b, "related_to").unwrap();
        let out = handle_get_links(&conn, &json!({"id": a}), None).expect("ok");
        assert_eq!(out["count"].as_u64(), Some(1));
        let links = out["links"].as_array().unwrap();
        assert_eq!(links.len(), 1);
    }

    #[test]
    fn get_links_substrate_anchor_and_neighbor_3498() {
        let conn = fresh_conn();
        let (a, b) = insert_two(&conn);
        db::create_link(&conn, &a, &b, "related_to").unwrap();
        for caller in [None, Some("ai:alice")] {
            let allowed = handle_get_links(&conn, &json!({"id": a}), caller).unwrap();
            assert_eq!(allowed["count"], 1, "ordinary link remains readable");
        }
        for namespace in [
            "_inbox/alice",
            "_messages/alice",
            "_agents",
            "_agent_sessions",
            "_standards",
        ] {
            conn.execute(
                "UPDATE memories SET namespace = ?1 WHERE id = ?2",
                [namespace, &b],
            )
            .unwrap();
            for caller in [None, Some("ai:alice")] {
                let denied = handle_get_links(&conn, &json!({"id": a}), caller).unwrap();
                assert_eq!(denied["count"], 0, "substrate neighbor withheld");
                let denied = handle_get_links(&conn, &json!({"id": b}), caller).unwrap();
                assert_eq!(denied["count"], 1, "explicit readable anchor admitted");
            }
        }
    }

    // handle_get_links — missing id
    #[test]
    fn handle_get_links_missing_id_errors() {
        let conn = fresh_conn();
        let err = handle_get_links(&conn, &json!({}), None).unwrap_err();
        assert!(err.contains("id"));
    }

    // handle_get_links — invalid id
    #[test]
    fn handle_get_links_invalid_id_errors() {
        let conn = fresh_conn();
        let err = handle_get_links(&conn, &json!({"id": ""}), None).unwrap_err();
        assert!(!err.is_empty());
    }

    // #1553 — visibility gate: a caller who cannot see the anchor row gets the
    // same empty shape an unknown id yields (no neighbor-id leak / existence oracle).
    #[test]
    fn handle_get_links_masks_other_agents_private_anchor() {
        // #1874 — depends-on-unset AI_MEMORY_AGENT_ID; see the first guarded test.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let (a, b) = insert_two(&conn);
        db::create_link(&conn, &a, &b, "related_to").unwrap();
        // Both endpoints belong to alice; #3498 also filters the neighbor.
        conn.execute(
            "UPDATE memories SET metadata = json_object('agent_id','alice','scope','private') WHERE id IN (?1, ?2)",
            [&a, &b],
        )
        .unwrap();
        // Bob sees the empty shape; alice (owner) and None (trust-all) see the edge.
        let bob = handle_get_links(&conn, &json!({"id": a}), Some("bob")).expect("ok");
        assert_eq!(
            bob["count"].as_u64(),
            Some(0),
            "neighbor ids must be hidden"
        );
        let alice = handle_get_links(&conn, &json!({"id": &a}), Some("alice")).expect("ok");
        assert_eq!(alice["count"].as_u64(), Some(1), "owner still sees edges");
        let trust_all = handle_get_links(&conn, &json!({"id": &a}), None).expect("ok");
        assert_eq!(
            trust_all["count"].as_u64(),
            Some(1),
            "single-tenant unchanged"
        );
    }

    // parse_link_id — happy
    #[test]
    fn parse_link_id_happy() {
        let parsed = parse_link_id("src-id--related_to-->tgt-id").expect("some");
        assert_eq!(parsed.0, "src-id");
        assert_eq!(parsed.1, "tgt-id");
        assert_eq!(parsed.2, "related_to");
    }

    // parse_link_id — wrong shape
    #[test]
    fn parse_link_id_wrong_shape_returns_none() {
        assert!(parse_link_id("plain-string").is_none());
        assert!(parse_link_id("src-id-->tgt-id").is_none(), "missing -- ");
        assert!(parse_link_id("--rel-->tgt").is_none(), "empty source");
        assert!(parse_link_id("src--rel-->").is_none(), "empty target");
        assert!(parse_link_id("src---->tgt").is_none(), "empty relation");
    }

    // C. K9 Ask path — only path the MCP layer evaluates locally (Allow/Deny
    // are deferred to storage). Drive an Ask rule and assert envelope shape.
    // The scope holds BOTH the rules and mode locks (see delete.rs docs).
    fn lock_rules() -> std::sync::MutexGuard<'static, ()> {
        crate::mcp::SHARED_PERMISSION_RULES_GUARD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    struct RulesScope {
        _rules: std::sync::MutexGuard<'static, ()>,
        _mode: std::sync::MutexGuard<'static, ()>,
    }
    impl Drop for RulesScope {
        fn drop(&mut self) {
            crate::permissions::clear_active_permission_rules_for_test();
            crate::config::clear_permissions_mode_override_for_test();
        }
    }
    fn rules_scope() -> RulesScope {
        let mode = crate::config::lock_permissions_mode_for_test();
        let rules = lock_rules();
        crate::permissions::clear_active_permission_rules_for_test();
        crate::config::override_active_permissions_mode_for_test(
            crate::config::PermissionsMode::Advisory,
        );
        RulesScope {
            _rules: rules,
            _mode: mode,
        }
    }

    #[test]
    fn k9_ask_returns_ask_envelope() {
        // #1874 — depends-on-unset AI_MEMORY_AGENT_ID; see the first guarded test.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        use crate::permissions::{PermissionRule, RuleDecision, set_active_permission_rules};
        let _g = rules_scope();
        let conn = fresh_conn();
        // Insert two memories in a unique namespace
        let now = chrono::Utc::now().to_rfc3339();
        let mut a = make_mem("a");
        a.namespace = "k9-ask-link".to_string();
        a.created_at = now.clone();
        a.updated_at = now.clone();
        let mut b = make_mem("b");
        b.namespace = "k9-ask-link".to_string();
        b.created_at = now.clone();
        b.updated_at = now;
        let a_id = db::insert(&conn, &a).expect("ins");
        let b_id = db::insert(&conn, &b).expect("ins");
        let db_path = db_path();
        set_active_permission_rules(vec![PermissionRule {
            namespace_pattern: "k9-ask-link".to_string(),
            op: "memory_link".to_string(),
            agent_pattern: "*".to_string(),
            decision: RuleDecision::Ask,
            reason: Some("operator approval required".to_string()),
        }]);
        let out = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": a_id, "target_id": b_id, "relation": "related_to"}),
            None,
        )
        .expect("ask returns Ok");
        assert_eq!(out["status"].as_str(), Some("ask"));
        assert_eq!(out["action"].as_str(), Some("link"));
    }

    // ─────────────────────────────────────────────────────────────────
    // Coverage C-2 — additional tests added for the cycle-refusal
    // (L1-2) and supersedes-invalidation (L2-3) paths, plus quota
    // refund-on-failure and event_namespace fallback when the source
    // disappears mid-call.

    fn make_reflection(title: &str, ns: &str) -> Memory {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: format!("reflection body {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": "ai:reflective"}),
            reflection_depth: 1,
            memory_kind: crate::models::MemoryKind::Reflection,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        }
    }

    // L1-2 cycle refusal — a reflects_on edge that closes a cycle is
    // refused before any quota charge. Sets up A → B existing reflects_on
    // edge then attempts B → A which closes the cycle.
    #[test]
    fn reflects_on_cycle_refused() {
        let _lineage = crate::test_support::no_lineage_dag_guard();
        // #1874 — depends-on-unset AI_MEMORY_AGENT_ID; see the first guarded test.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        // #3577 — pin created_at so a --reflects_on--> b is strictly
        // newer→older (Pass 0 admits it even if LINEAGE_DAG leaked ON).
        let mut b = make_reflection("ref-b", "cycle-ns");
        let mut a = make_reflection("ref-a", "cycle-ns");
        b.created_at = crate::test_support::LINEAGE_FIXTURE_OLDER_AT.to_string();
        b.updated_at = b.created_at.clone();
        a.created_at = crate::test_support::LINEAGE_FIXTURE_NEWER_AT.to_string();
        a.updated_at = a.created_at.clone();
        let b_id = db::insert(&conn, &b).unwrap();
        let a_id = db::insert(&conn, &a).unwrap();
        // Existing edge: a (newer) reflects_on b (older)
        db::create_link(&conn, &a_id, &b_id, REFLECTS_ON)
            .expect("pre-seed newer→older reflects_on must be admitted");
        let db_path = db_path();
        // Attempting b reflects_on a closes the cycle.
        let err = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": b_id, "target_id": a_id, "relation": REFLECTS_ON}),
            None,
        )
        .unwrap_err();
        // The error string comes from MemoryError::ReflectionCycleDetected.
        assert!(!err.is_empty());
        // An audit row was appended for the cycle-refused event.
        let cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM signed_events WHERE event_type = 'reflects_on.cycle_refused'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        assert!(cnt >= 1, "expected one cycle_refused audit row, got {cnt}");
    }

    // L2-3 invalidation propagation — supersedes edge between two
    // reflections triggers the invalidation walker. Without dependent
    // memories the notified list is empty but the path is exercised.
    #[test]
    fn supersedes_between_reflections_walks_invalidation() {
        // #1874 — depends-on-unset AI_MEMORY_AGENT_ID; see the first guarded test.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let winner = make_reflection("win", "sup-ns");
        let loser = make_reflection("lose", "sup-ns");
        let w_id = db::insert(&conn, &winner).unwrap();
        let l_id = db::insert(&conn, &loser).unwrap();
        let db_path = db_path();
        let out = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": w_id, "target_id": l_id, "relation": SUPERSEDES, "agent_id": "ai:supersede"}),
            None,
        )
        .expect("ok");
        assert_eq!(out["linked"], true);
        assert_eq!(out["relation"].as_str(), Some(SUPERSEDES));
        // invalidation_notified is always an array on this path.
        assert!(out["invalidation_notified"].is_array());
    }

    /// #1929 (CWE-862) adversarial — an attacker who owns the SOURCE
    /// reflection cannot forge a `supersedes` edge onto a VICTIM-owned
    /// reflection they neither own nor can see. Fail-before/pass-after:
    /// pre-fix only the SOURCE owner was checked, so this drove
    /// `propagate_reflection_invalidation` into the victim's `_invalidations`
    /// namespace. Post-fix the TARGET owner gate refuses it and no
    /// cross-tenant write lands.
    #[test]
    fn cross_owner_supersede_target_refused_1929() {
        // Crate-wide env lock — excludes all other AI_MEMORY_AGENT_ID
        // readers/mutators for this test's window.
        let _envg = crate::identity::agent_id_env_test_lock();
        let conn = fresh_conn();

        let mut attacker_src = make_reflection("attacker-src", "attacker-ns");
        attacker_src.metadata = json!({"agent_id": "ai:attacker"});
        let mut victim_tgt = make_reflection("victim-tgt", "victim-ns");
        victim_tgt.metadata = json!({"agent_id": "ai:victim"});
        let src_id = db::insert(&conn, &attacker_src).unwrap();
        let tgt_id = db::insert(&conn, &victim_tgt).unwrap();
        let db_path = db_path();

        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:attacker") };
        let err = handle_link(
            &conn,
            &db_path,
            &json!({
                "source_id": src_id,
                "target_id": tgt_id,
                "relation": SUPERSEDES,
                "agent_id": "ai:attacker",
            }),
            None,
        )
        .expect_err("cross-owner supersede onto a victim target must be refused");
        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };

        assert!(
            err.contains("does not own the link target"),
            "expected the TARGET owner-gate refusal, got: {err}"
        );
        // BLOCKED: no supersedes edge was created …
        let links: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
                [&src_id, &tgt_id],
                |r| r.get(0),
            )
            .unwrap_or(-1);
        assert_eq!(links, 0, "no link row must be created on refusal");
        // … and no invalidation notice was written into the victim's tree.
        let inval: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memories WHERE namespace LIKE '%_invalidations%'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(-1);
        assert_eq!(inval, 0, "no cross-tenant invalidation write may occur");
    }

    /// Store a row's `tags` as a BLOB so `db::get` fails decoding it (a real
    /// read error on a row that exists).
    fn corrupt_row_9466(conn: &rusqlite::Connection, id: &str) {
        let changed = conn
            .execute(
                "UPDATE memories SET tags = X'00' WHERE id = ?1",
                rusqlite::params![id],
            )
            .unwrap();
        assert_eq!(changed, 1);
        assert!(db::get(conn, id).is_err(), "the row must give a read error");
    }

    fn link_count_9466(conn: &rusqlite::Connection, src: &str, tgt: &str) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
            [src, tgt],
            |r| r.get(0),
        )
        .unwrap_or(-1)
    }

    /// #9466 sibling (#1929 target gate) — a failed TARGET read refuses
    /// with the named lookup error and creates no edge. Pre-fix the read
    /// error was folded into "no target row" and the owner gate skipped.
    #[test]
    fn link_target_read_error_refuses_9466() {
        let conn = fresh_conn();
        let mut src = make_reflection("attacker-src-9466", "attacker-ns");
        src.metadata = json!({"agent_id": "ai:attacker"});
        let mut tgt = make_reflection("victim-tgt-9466", "victim-ns");
        tgt.metadata = json!({"agent_id": "ai:victim"});
        let src_id = db::insert(&conn, &src).unwrap();
        let tgt_id = db::insert(&conn, &tgt).unwrap();
        corrupt_row_9466(&conn, &tgt_id);
        let caller = crate::identity::test_agent_id::AgentIdOverride::set("ai:attacker");
        let res = handle_link(
            &conn,
            &db_path(),
            &json!({"source_id": src_id, "target_id": tgt_id, "relation": SUPERSEDES, "agent_id": "ai:attacker"}),
            None,
        );
        drop(caller);
        let err = res.expect_err("a failed target read must refuse");
        assert_eq!(err, crate::mcp::error_text::DB_ERROR_TEXT);
        assert_eq!(link_count_9466(&conn, &src_id, &tgt_id), 0);
    }

    /// #9466 sibling (#1786 source gate) — a failed SOURCE read refuses with
    /// the named lookup error and creates no edge.
    #[test]
    fn link_source_read_error_refuses_9466() {
        let conn = fresh_conn();
        let mut src = make_reflection("victim-src-9466", "victim-ns");
        src.metadata = json!({"agent_id": "ai:victim"});
        let mut tgt = make_reflection("attacker-tgt-9466", "attacker-ns");
        tgt.metadata = json!({"agent_id": "ai:attacker"});
        let src_id = db::insert(&conn, &src).unwrap();
        let tgt_id = db::insert(&conn, &tgt).unwrap();
        corrupt_row_9466(&conn, &src_id);
        let caller = crate::identity::test_agent_id::AgentIdOverride::set("ai:attacker");
        let res = handle_link(
            &conn,
            &db_path(),
            &json!({"source_id": src_id, "target_id": tgt_id, "relation": "related_to", "agent_id": "ai:attacker"}),
            None,
        );
        drop(caller);
        let err = res.expect_err("a failed source read must refuse");
        assert_eq!(err, crate::mcp::error_text::DB_ERROR_TEXT);
        assert_eq!(link_count_9466(&conn, &src_id, &tgt_id), 0);
    }

    // Supersedes between an observation and a reflection skips the
    // invalidation walker entirely (no Reflection on both sides).
    #[test]
    fn supersedes_between_observations_skips_invalidation() {
        // #1874 — depends-on-unset AI_MEMORY_AGENT_ID; see the first guarded test.
        let _agent_env = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let (a, b) = insert_two(&conn);
        let db_path = db_path();
        let out = handle_link(
            &conn,
            &db_path,
            &json!({"source_id": a, "target_id": b, "relation": SUPERSEDES}),
            None,
        )
        .expect("ok");
        let arr = out["invalidation_notified"].as_array().unwrap();
        assert_eq!(arr.len(), 0);
    }
}

#[cfg(test)]
mod d1_4_985_tests {
    //! D1.4 (#985) — schema-parity for `memory_link` and `memory_get_links`.
    use super::*;
    use crate::mcp::d1_4_985_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn memory_link_parity_985() {
        let derived = derived_props_for::<LinkRequest>();
        assert_property_set_parity("memory_link", &derived);
        assert_descriptions_match("memory_link", &derived);
    }

    #[test]
    fn memory_link_tool_metadata_985() {
        assert_eq!(LinkTool::name(), "memory_link");
        assert_eq!(LinkTool::family(), "graph");
    }

    #[test]
    fn memory_get_links_parity_985() {
        let derived = derived_props_for::<GetLinksRequest>();
        assert_property_set_parity("memory_get_links", &derived);
        assert_descriptions_match("memory_get_links", &derived);
    }

    #[test]
    fn memory_get_links_tool_metadata_985() {
        assert_eq!(GetLinksTool::name(), "memory_get_links");
        assert_eq!(GetLinksTool::family(), "graph");
    }
}

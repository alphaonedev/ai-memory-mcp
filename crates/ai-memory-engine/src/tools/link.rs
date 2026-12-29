// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_link` and `memory_get_links` handlers.

#[path = "link/helpers.rs"]
mod helpers;

use crate::models::field_names;
use crate::param_names;
use crate::tool_schema::McpTool;
use crate::{db, validate};
use helpers::REFLECTS_ON;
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

    // #10803 — recall-consumption feedback loop (`observations::parse_cite_batch`).
    // Plain `//` (not `///`) so schemars emits only the concise description.
    #[serde(default)]
    #[schemars(
        description = "#10803 Prior memory_recall recall_id (alias: consumed_from_recall_id); pair with cited_memory_ids."
    )]
    pub recall_id: Option<String>,

    #[serde(default)]
    #[schemars(
        description = "#10803 Memory IDs from recall_id used by this link; marks matching recall_observations consumed."
    )]
    pub cited_memory_ids: Option<Vec<String>>,

    #[serde(default)]
    #[schemars(description = "Auto-close target claim when relation=supersedes.")]
    pub auto_close_superseded: Option<bool>,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_link`.
#[allow(dead_code)]
pub struct LinkTool;

impl McpTool for LinkTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_LINK
    }
    fn description() -> &'static str {
        "Create a typed link between two memories."
    }
    fn docs() -> &'static str {
        "Directional link. 9 relations: related_to | supersedes | contradicts | derived_from | reflects_on | derives_from | decomposes_into | depends_on | advances. Note derived_from (N->1 consolidation-merge) and derives_from (1->N atomisation-split) point in OPPOSITE directions. Unknown values are rejected. H-track signs with active Ed25519 (verify via memory_verify). Pass recall_id (alias consumed_from_recall_id) + cited_memory_ids (#10803) to mark recall_observations consumed for the server-resolved caller."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<LinkRequest>()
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
        crate::tool_schema::tool_names::MEMORY_GET_LINKS
    }
    fn description() -> &'static str {
        "Get all links for a memory (both directions)."
    }
    fn docs() -> &'static str {
        "In + outbound links with relation, attest_level (unsigned/self_signed/peer_attested), valid_from/until/observed_by."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<GetLinksRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Graph.name()
    }
}

/// #9466 sibling — operator-log context when the SOURCE row exists but
/// cannot be read. The caller is refused with the public class text
/// ([`crate::error_text::mcp_foreign_err`]); the read error stays on the operator log. A failed
/// read is never folded into "no source row" (which skipped the #1786
/// source-owner gate and the quota charge).
const SOURCE_LOOKUP_FAILED: &str = "memory_link source lookup failed";

pub fn handle_link(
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
    let agent_id_hint = params["agent_id"].as_str();
    let auto_close_superseded = params[field_names::AUTO_CLOSE_SUPERSEDED]
        .as_bool()
        .unwrap_or(false);

    validate::RequestValidator::validate_link_triple(source_id, target_id, relation)
        .map_err(|e| e.to_string())?;

    // v0.7.0 K9 — unified permission pipeline (Ask short-circuit only;
    // Allow/Deny are enforced authoritatively by storage::validate_link_pre_create).
    {
        use crate::permissions::{Op, PermissionContext};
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
        if let crate::permissions::Decision::Ask(prompt) =
            crate::hooks::permission_eval::evaluate_permissions(&ctx, &[])
        {
            return Ok(json!({
                "status": "ask",
                "reason": prompt,
                "action": "link",
                "source_id": source_id,
                "target_id": target_id,
            }));
        }
    }

    if relation == REFLECTS_ON {
        let _ = helpers::check_reflection_cycle(conn, source_id, target_id, agent_id_hint)?;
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
        .map_err(|e| crate::error_text::mcp_foreign_err(SOURCE_LOOKUP_FAILED, e))?;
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
    let consuming_caller = crate::identity::resolve_read_visibility_caller();
    if let Some(ref caller) = consuming_caller {
        let _ = helpers::check_link_owner_and_target_gates(
            conn,
            target_id,
            relation,
            link_owner.as_ref(),
            caller,
        )?;
    }
    // H12 (#628 blocker): combine the link quota check + counter
    // increment in a single atomic transaction. The check + record
    // pair was previously a TOCTOU window; `check_and_record` closes
    // it.
    #[allow(clippy::collapsible_if)]
    if let Some(ref aid) = link_agent_id {
        if let Err(e) = crate::storage::quotas_sqlite::check_and_record(
            conn,
            aid,
            &link_namespace,
            crate::quotas::QuotaOp::Link,
        ) {
            return Err(crate::error_text::mcp_foreign_err("handle_link", e));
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
                if let Some(ref aid) = link_agent_id
                    && let Err(re) = crate::quotas::refund_op(
                        conn,
                        aid,
                        &link_namespace,
                        crate::quotas::QuotaOp::Link,
                    )
                {
                    crate::quotas::log_refund_op_failed(aid, &re);
                }
                return Err(crate::error_text::mcp_foreign_err("handle_link", e));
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

    let (invalidation_notified, contaminated_stamped) = helpers::run_post_link_hooks(
        conn,
        source_id,
        target_id,
        relation,
        agent_id_hint,
        event_agent_id.as_deref(),
        crate::identity::resolve_read_visibility_caller,
    );

    // v0.7.0 Gap 3 (#886) — recall-consumption hook.
    //
    // When the request body cites a prior `recall_id` plus a list
    // of `cited_memory_ids` the caller used to compose this link
    // request, flip the matching `recall_observations` rows to
    // `consumed = TRUE` with `consumed_by_memory_id = source_id`
    // (the link's owner memory). Best-effort; substrate errors do
    // NOT roll back the link write — the audit ledger is
    // subordinate to the underlying graph mutation.
    crate::observations::try_mark_consumed_from_params(
        conn,
        params,
        source_id,
        consuming_caller.as_deref(),
    );

    let mut receipt = json!({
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
    });
    if relation == crate::models::MemoryLinkRelation::Supersedes.as_str() {
        if auto_close_superseded {
            let closed_at = chrono::Utc::now().to_rfc3339();
            let closed = db::close_superseded_memory(conn, target_id, &closed_at)
                .map_err(|e| crate::error_text::mcp_foreign_err("close_superseded_memory", e))?;
            if closed {
                receipt[field_names::SUPERSEDED_CLOSED] = json!(true);
                receipt[field_names::SUPERSEDED_VALID_UNTIL] = json!(closed_at);
            }
        } else if let Ok(Some(target)) = db::get(conn, target_id)
            && consuming_caller.as_deref().is_none_or(|c| {
                c == crate::models::sentinels::DAEMON_PRINCIPAL
                    || crate::visibility::is_readable_on_query(
                        &target,
                        Some(c),
                        Some(&target.namespace),
                    )
            })
        {
            crate::models::MemoryLinkRelation::insert_target_active_warning(
                &mut receipt,
                target.priority,
                target.confidence,
                target.expires_at.as_deref(),
                chrono::Utc::now(),
            );
        }
    }
    Ok(receipt)
}

pub fn handle_get_links(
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
    let resolved = db::resolve_id(conn, id)
        .map_err(|e| crate::error_text::mcp_foreign_err(crate::error_text::site::RESOLVE_ID, e))?;
    if let Some(mem) = resolved.as_ref()
        && !crate::visibility::is_readable_on_query(mem, caller, Some(&mem.namespace))
    {
        return Ok(json!({"links": [], "count": 0}));
    }
    let anchor = resolved.as_ref().map_or(id, |m| m.id.as_str());
    let mut links = db::get_links(conn, anchor)
        .map_err(|e| crate::error_text::mcp_foreign_err("get_links", e))?;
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
pub fn parse_link_id(s: &str) -> Option<(String, String, String)> {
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
#[path = "link/link_tests.rs"]
mod link_tests;

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::helpers::SUPERSEDES;
    use super::link_tests::{
        db_path, fresh_conn, insert_two, make_mem, make_reflection, rules_scope,
    };
    use super::*;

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
        assert!(out.get("warning").is_none());
        // Run #10816 bare-supersedes advisory checks under the same unset-env
        // lock (fresh DB) to avoid adding a helper-routed env mutation (#3523).
        verify_supersedes_warning_10816();
    }

    fn verify_supersedes_warning_10816() {
        let conn = fresh_conn();
        let db_path = db_path();

        let mut src = make_mem("src-active-10816");
        src.id = "src-active-10816".into();
        let mut active_target = make_mem("tgt-active-10816");
        active_target.id = "tgt-active-10816".into();
        active_target.priority = 3;
        active_target.confidence = 0.8;
        let mut demoted_target = make_mem("tgt-demoted-10816");
        demoted_target.id = "tgt-demoted-10816".into();
        demoted_target.priority = 1;
        demoted_target.confidence = 0.1;
        db::insert(&conn, &src).expect("insert src");
        db::insert(&conn, &active_target).expect("insert active target");
        db::insert(&conn, &demoted_target).expect("insert demoted target");

        let warned = handle_link(
            &conn,
            &db_path,
            &json!({
                "source_id": "src-active-10816",
                "target_id": "tgt-active-10816",
                "relation": SUPERSEDES,
            }),
            None,
        )
        .expect("supersedes active ok");
        assert_eq!(warned["linked"].as_bool(), Some(true));
        assert_eq!(
            warned["warning"].as_str(),
            Some(crate::models::MemoryLinkRelation::SUPERSEDES_TARGET_ACTIVE_WARNING)
        );
        assert_eq!(warned["target_priority"].as_i64(), Some(3));
        assert_eq!(warned["target_confidence"].as_f64(), Some(0.8));

        let quiet = handle_link(
            &conn,
            &db_path,
            &json!({
                "source_id": "src-active-10816",
                "target_id": "tgt-demoted-10816",
                "relation": SUPERSEDES,
            }),
            None,
        )
        .expect("supersedes demoted ok");
        assert_eq!(quiet["linked"].as_bool(), Some(true));
        assert!(quiet.get("warning").is_none());
        assert!(quiet.get("target_priority").is_none());
        assert!(quiet.get("target_confidence").is_none());

        // Expired target awaiting GC must NOT emit target_still_active.
        let mut expired_target = make_mem("tgt-expired-10816");
        expired_target.id = "tgt-expired-10816".into();
        expired_target.priority = 5;
        expired_target.confidence = 0.95;
        expired_target.expires_at = Some("2020-01-01T00:00:00+00:00".into());
        db::insert(&conn, &expired_target).expect("insert expired target");
        let expired_out = handle_link(
            &conn,
            &db_path,
            &json!({
                "source_id": "src-active-10816",
                "target_id": "tgt-expired-10816",
                "relation": SUPERSEDES,
            }),
            None,
        )
        .expect("supersedes expired ok");
        assert_eq!(expired_out["linked"].as_bool(), Some(true));
        assert!(expired_out.get("warning").is_none());
        assert!(expired_out.get("target_priority").is_none());
        assert!(expired_out.get("target_confidence").is_none());

        // Cross-owner scope=private target must not be readable to caller and
        // therefore must never leak warning / target_priority / target_confidence.
        let mut private_target = make_mem("tgt-private-10816");
        private_target.id = "tgt-private-10816".into();
        private_target.priority = 4;
        private_target.confidence = 0.9;
        private_target.metadata = json!({"scope": "private", "agent_id": "alice"});
        assert!(!crate::visibility::is_readable_on_query(
            &private_target,
            Some("bob"),
            Some(&private_target.namespace),
        ));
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

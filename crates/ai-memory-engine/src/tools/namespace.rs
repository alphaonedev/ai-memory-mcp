// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP namespace standard-policy handlers and governance helpers.

use crate::identity::sentinels;
use crate::models::field_names;
use crate::param_names;
use crate::{db, validate};
use serde_json::{Value, json};

#[path = "namespace/auth.rs"]
mod auth;
#[path = "namespace/governance.rs"]
mod governance;
#[path = "namespace/schema.rs"]
mod schema;

pub use auth::{
    AUDIT_KIND_NAMESPACE_CLEAR_STANDARD, authorize_namespace_standard_bind,
    authorize_namespace_standard_parent,
};
#[doc(hidden)]
pub use governance::{auto_register_path_hierarchy, extract_governance};
// `corrupt_governance_response` preserves the pre-split `pub(crate)` surface;
// `merge_governance_for_response` is used by `postgres_paths.rs` and `mcp::mod`.
#[allow(unused_imports)]
pub(crate) use governance::corrupt_governance_response;
#[allow(unused_imports)]
pub use governance::{merge_governance_for_response, severed_governance_response};
#[allow(unused_imports)]
pub use schema::{
    NamespaceClearStandardRequest, NamespaceClearStandardTool, NamespaceGetStandardRequest,
    NamespaceGetStandardTool, NamespaceSetStandardRequest, NamespaceSetStandardTool,
};

/// #2721 / CB-19 — resolve the caller for a namespace-standard mutation,
/// distinguishing an INTERNALLY-SYNTHESIZED trusted principal from a
/// SELF-ASSERTED wire `agent_id`.
///
/// `out_of_band_caller` is supplied OUT OF BAND by an in-process operator
/// surface (the CLI) that legitimately acts as the reserved
/// [`sentinels::DAEMON_PRINCIPAL`]; it is used verbatim.
///
/// Otherwise the caller is resolved from the (untrusted) WIRE
/// `params.agent_id` via the wire-strict [`crate::identity::resolve_agent_id`],
/// which runs `validate_agent_id` and therefore REJECTS every
/// [`crate::validate::RESERVED_AGENT_IDS`] sentinel (#977). A wire caller
/// presenting a reserved id (e.g. `agent_id="daemon"`) fails resolution and
/// falls to [`sentinels::ANONYMOUS_INVALID`] — a non-owning principal the
/// ownership gate refuses on any owned row — so a self-asserted wire field can
/// never obtain the daemon/reserved authority the internal producers carve out
/// of the cross-tenant gates. Closes the #2706/#2541 hole where `daemon` was
/// special-cased BEFORE the strict validator.
/// #3171 — this string is not attribution: it is the LEFT-HAND SIDE of the
/// ownership predicate itself (`authorize_namespace_standard_owner` refuses
/// only when `recorded_owner != caller`). Taking it from a self-asserted wire
/// field meant a caller could satisfy the gate for ANY owned standard simply by
/// naming that owner — the gate compared a value the attacker supplied against
/// a value the attacker could read. Under the multi-tenant posture the caller
/// is therefore the enforced-read caller and a disagreeing wire `agent_id` is
/// REFUSED (the [`crate::identity::resolve_governance_subject`] rule, inlined
/// here because the single-operator fallback must stay byte-identical to
/// #2721: an unresolvable wire id still degrades to
/// [`sentinels::ANONYMOUS_INVALID`] rather than erroring).
///
/// # Errors
/// A wire `agent_id` that disagrees with the enforced-read caller.
fn resolve_namespace_standard_caller(
    params: &Value,
    out_of_band_caller: Option<&str>,
) -> Result<String, String> {
    if let Some(oob_caller) = out_of_band_caller {
        return Ok(oob_caller.to_string());
    }
    let wire = params.get(param_names::AGENT_ID).and_then(|v| v.as_str());
    if let Some(caller) = crate::identity::resolve_read_visibility_caller() {
        if let Some(requested) = wire.filter(|s| !s.is_empty())
            && requested != caller
        {
            return Err(format!(
                "agent_id mismatch: caller '{caller}' may only bind or clear a \
                 namespace standard as itself (requested '{requested}')"
            ));
        }
        return Ok(caller);
    }
    Ok(crate::identity::resolve_agent_id(wire, None)
        .unwrap_or_else(|_| sentinels::ANONYMOUS_INVALID.to_string()))
}

/// MCP wire entry for `memory_namespace_set_standard`. Caller identity is
/// resolved ONLY from the untrusted wire `params.agent_id`; a reserved
/// sentinel is never honored (#2721 / CB-19). Trusted in-process operators
/// call [`handle_namespace_set_standard_trusted`] instead.
pub fn handle_namespace_set_standard(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    handle_namespace_set_standard_inner(conn, params, None)
}

/// Trusted in-process entry — the CLI operator surface supplies the daemon
/// principal OUT OF BAND via `out_of_band_caller`, never through the wire
/// `params.agent_id` (#2721 / CB-19). Not reachable from any wire surface, so
/// the reserved principal it carries cannot be self-asserted by a wire caller.
pub fn handle_namespace_set_standard_trusted(
    conn: &rusqlite::Connection,
    params: &Value,
    out_of_band_caller: &str,
) -> Result<Value, String> {
    handle_namespace_set_standard_inner(conn, params, Some(out_of_band_caller))
}

/// Error context for the #4356 set-standard write transaction (begin / commit).
const SET_STANDARD_TXN_CONTEXT: &str = "set-standard write transaction";

fn handle_namespace_set_standard_inner(
    conn: &rusqlite::Connection,
    params: &Value,
    out_of_band_caller: Option<&str>,
) -> Result<Value, String> {
    // #4356 — the owner gates (#3758 rebind, #4356 ancestor) and every write
    // of a SET run inside ONE `BEGIN IMMEDIATE` transaction (joined when the
    // caller already holds one), so the gate reads the chain under the single
    // sqlite write lock: a concurrent ancestor bind from another connection or
    // process is either committed before this read or ordered after this bind,
    // never interleaved between check and write (#4023/#4447 TOCTOU class).
    // Every early return (a refusal or an error) drops `txn`, which rolls back,
    // so nothing partial lands; only the success path below commits.
    let txn = if conn.is_autocommit() {
        Some(
            crate::storage::connection::WriteTxn::begin(conn)
                .map_err(|e| crate::error_text::mcp_foreign_err(SET_STANDARD_TXN_CONTEXT, e))?,
        )
    } else {
        None
    };
    let namespace = params["namespace"]
        .as_str()
        .ok_or(crate::errors::msg::NAMESPACE_REQUIRED)?;
    validate::validate_namespace(namespace).map_err(|e| e.to_string())?;
    let id = params["id"]
        .as_str()
        .ok_or(crate::errors::msg::ID_REQUIRED)?;
    validate::validate_id(id).map_err(|e| e.to_string())?;
    let parent = params["parent"].as_str();
    if let Some(p) = parent {
        validate::validate_namespace(p).map_err(|e| e.to_string())?;
    }

    // #913 (security-medium / SOC2, 2026-05-19) — admin governance
    // audit. Namespace-standard mutations gate every downstream write;
    // the forensic-chain row MUST land before the storage write so the
    // audit trail captures intent even on validate/storage failure
    // downstream.
    //
    // #2721 / CB-19 — the caller is resolved via
    // `resolve_namespace_standard_caller`: a reserved sentinel (e.g.
    // `daemon`) is honored ONLY when supplied OUT OF BAND by a trusted
    // in-process surface (`out_of_band_caller`), never from the self-asserted wire
    // `params.agent_id`, which the wire-strict `validate_agent_id` rejects
    // (#977). A wire caller spoofing a reserved id downgrades to
    // `anonymous:invalid` and is refused by the ownership gate below.
    let caller = resolve_namespace_standard_caller(params, out_of_band_caller)?;
    // #929 SECURITY-high (Track A P6, 2026-05-20) — ownership gate on
    // the MCP entry. Mirrors the HTTP handler gate at
    // `handlers/hook_subscribers.rs::set_namespace_standard_inner`.
    //
    // #2541 — the gate must NOT be caller-opt-in via `params.agent_id`.
    // Pre-fix, omitting agent_id skipped the gate entirely (any MCP
    // caller could bind any memory as any namespace's standard). Apply
    // the check for every non-daemon principal. Daemon principal is the
    // explicit bypass (tests / internal bootstrap), not the absence of
    // a field.
    //
    // #2541 hole 2 — never silently claim unowned rows (rewrite agent_id
    // + stamp scope=shared). That was an irreversible confidentiality
    // downgrade + ownership transfer. Unowned / system rows may only be
    // bound when already explicitly scope=shared; otherwise refuse and
    // tell the operator to re-scope.
    //
    // #2634 / CB-24 — run the ownership gate FIRST so the forensic-chain
    // row records the TRUE verdict. Pre-fix the `record_decision("allow")`
    // fired UNCONDITIONALLY before this gate, so a refused bind was chained
    // as "allow" (a tamper-evident audit lying about the outcome). The row
    // is still emitted BELOW BEFORE the `db::update` storage write, so the
    // #913 intent-capture guarantee (evidence survives a failed write on
    // the allowed path) holds; a refused bind now chains "refuse".
    // #2542 — resolve the DECLARED parent's currently-bound standard memory so
    // the bind gate can refuse a graft onto a parent chain the caller does not
    // own. A parent with no standard (or no parent declared) is UNOWNED and thus
    // allowed; a read FAULT resolving the parent REFUSES the bind (fail-closed,
    // review Finding 3) — an unverifiable parent owner must never be treated as
    // unowned.
    let parent_standard: Result<Option<crate::models::Memory>, String> = match parent {
        Some(p) => auth::resolve_namespace_standard_memory(conn, p),
        None => Ok(None),
    };
    // #3758 — the REBIND gate FIRST: the standard CURRENTLY bound to the
    // namespace decides, through the same predicate CLEAR uses (`crate::
    // visibility::namespace_standard_mutation_admission`). Pre-fix the SET
    // funnels authorized only the memory being bound (below), so any caller
    // could REPLACE another tenant's governance standard with a memory of
    // their own. A read FAULT refuses (fail-closed): an unverifiable current
    // owner must never be treated as unowned.
    // #4356 — the SAME shared verdict also gates the FIRST bind (and the
    // severed-pointer repair) under a governed ancestor: only the nearest
    // governing ancestor's owner may open a child standard that opts the
    // subtree out of the ancestor's policy.
    let rebind_refusal: Option<String> = crate::storage::ns_standard_ancestor::set_admission_conn(
        conn,
        &caller,
        caller == sentinels::DAEMON_PRINCIPAL,
        namespace,
    )
    .err()
    .map(|r| crate::ns_standard_ancestor::refusal_reason(r).to_string());
    let bind_refusal: Option<String> = match (rebind_refusal, parent_standard) {
        (Some(refusal), _) => Some(refusal),
        (None, Err(err)) => {
            tracing::error!(
                target: crate::error_text::TRACE_TARGET,
                error = %err,
                parent = parent.unwrap_or(""),
                "namespace_set_standard: cannot verify the declared parent owner; refusing the bind",
            );
            Some(format!(
                "cannot verify declared parent namespace ownership (parent={}); refusing \
                 the bind rather than treating the parent as unowned",
                parent.unwrap_or("")
            ))
        }
        (None, Ok(parent_standard)) => match db::get(conn, id) {
            Ok(Some(existing_mem)) => {
                authorize_namespace_standard_bind(&caller, &existing_mem, parent_standard.as_ref())
                    .err()
            }
            // #2542 — the bound memory is absent (first-write / non-existent id),
            // so the #929 bound-owner gate is a no-op; but a declared parent must
            // STILL be entitled, else a graft onto a foreign parent slips through.
            _ => authorize_namespace_standard_parent(&caller, parent_standard.as_ref()).err(),
        },
    };
    crate::governance::audit::record_decision(
        &caller,
        if bind_refusal.is_some() {
            "refuse"
        } else {
            "allow"
        },
        "namespace_set_standard",
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident_or_commit("namespace", namespace)
            .ident(field_names::STANDARD_ID, id)
            .opt_ident("parent", parent)
            .flag(
                "has_governance",
                params
                    .get(param_names::GOVERNANCE)
                    .is_some_and(|v| !v.is_null()),
            ),
    );
    if let Some(msg) = bind_refusal {
        return Err(msg);
    }

    // Task 1.8: optional governance policy merged into the standard memory's
    // metadata.governance. Policy is deserialized + validated before write.
    //
    // v0.7.0 G-PHASE-E-2 (#707) — DO NOT strip "extra" fields from the
    // governance blob. The pre-#707 path round-tripped the incoming
    // governance JSON through the typed `GovernancePolicy` struct, which
    // only carries the whitelist (write/promote/delete/approver/inherit/
    // max_reflection_depth). Any other key — most notably
    // `require_approval_above_depth`, which is a free-function look-up
    // (`storage::resolve_require_approval_above_depth`) outside the
    // typed struct — was silently dropped on re-serialisation. Operators
    // who set `require_approval_above_depth` on a memory and later
    // touched `memory_namespace_set_standard` for any reason lost that
    // gate without any error or log.
    //
    // The fix: take the existing standard memory's `metadata.governance`
    // (if any) as the base, layer the incoming `g` on top key-by-key,
    // validate the merged blob's typed shape, and write the FULL merged
    // JSON back — so unknown-to-the-struct fields on either side survive
    // the round-trip.
    let governance_val = params.get(param_names::GOVERNANCE).filter(|v| !v.is_null());
    if let Some(g) = governance_val {
        // Load the standard memory first so we can read its existing
        // governance blob and merge.
        let mut mem = db::get(conn, id)
            .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
            .ok_or_else(|| crate::errors::msg::memory_not_found(id))?;
        // Compute the merged governance JSON: existing fields preserved,
        // incoming overrides applied per-key.
        let merged =
            governance::merge_governance_fields(mem.metadata.get(param_names::GOVERNANCE), g);
        // Validate the typed shape of the result. Deserialising drops
        // unknown fields but the typed sub-set must still parse + pass
        // policy validation — this catches operator typos in known
        // fields without rejecting extras like
        // `require_approval_above_depth`.
        let policy: crate::models::GovernancePolicy = serde_json::from_value(merged.clone())
            .map_err(|e| crate::errors::msg::invalid(param_names::GOVERNANCE, e))?;
        validate::validate_governance_policy(&policy).map_err(|e| e.to_string())?;

        let mut metadata = if mem.metadata.is_object() {
            mem.metadata.clone()
        } else {
            serde_json::json!({})
        };
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(crate::META_KEY_GOVERNANCE.to_string(), merged);
        }
        let (found, _) = db::update(
            conn,
            &mem.id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&metadata),
        )
        .map_err(|e| {
            crate::error_text::mcp_foreign_err("handle_namespace_set_standard_inner", e)
        })?;
        if !found {
            return Err(format!("memory not found during governance merge: {id}"));
        }
        mem.metadata = metadata;
    }

    db::set_namespace_standard(conn, namespace, id, parent)
        .map_err(|e| crate::error_text::mcp_foreign_err("set_namespace_standard", e))?;
    let mut resp = json!({"set": true, "namespace": namespace, (field_names::STANDARD_ID): id});
    if let Some(p) = parent {
        resp["parent"] = json!(p);
    }
    if let Some(g) = governance_val {
        resp[field_names::GOVERNANCE] = g.clone();
    }
    if let Some(txn) = txn {
        txn.commit()
            .map_err(|e| crate::error_text::mcp_foreign_err(SET_STANDARD_TXN_CONTEXT, e))?;
    }
    Ok(resp)
}

/// Read the standard bound at `namespace` (optionally the whole inherited
/// chain).
///
/// v1.0.0 #2537 — `caller` is the read-visibility principal (see
/// [`crate::identity::resolve_read_visibility_caller`]). This surface reads
/// the SAME standard bodies `inject_namespace_standard` serves, so it routes
/// through the SAME chokepoint ([`super::lookup_namespace_standard`]) and
/// therefore the SAME canonical
/// `crate::visibility::is_visible_to_caller` predicate — an
/// injection-only fix would have left an equivalent tool call open. A
/// withheld standard yields a body-free
/// [`field_names::STANDARDS_WITHHELD`] count and NO id / title / content /
/// governance.
///
/// `None` preserves the trust-all posture (single-tenant MCP stdio, and the
/// `ai-memory namespace get-standard` CLI, which is operator-as-actor — a
/// caller with shell access to the DB file is not a security boundary, and
/// the CLI is the operator's remediation path for a mis-scoped standard).
pub fn handle_namespace_get_standard(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    governance::get_standard_inner(conn, params, caller)
        .map_err(governance::NamespaceGetError::into_string)
}

/// MCP wire entry for `memory_namespace_clear_standard`. Caller identity is
/// resolved ONLY from the untrusted wire `params.agent_id`; a reserved
/// sentinel is never honored (#2721 / CB-19, via
/// [`resolve_namespace_standard_caller`]). Trusted in-process operators call
/// [`handle_namespace_clear_standard_trusted`] instead.
///
/// # Errors
/// Returns a message when `namespace` is missing/invalid, when the caller does
/// not own the bound standard, or when the bound standard is unresolvable
/// (#2545) — plus the stringified storage error on write failure.
pub fn handle_namespace_clear_standard(
    conn: &rusqlite::Connection,
    params: &Value,
) -> Result<Value, String> {
    handle_namespace_clear_standard_inner(conn, params, None)
}

/// Trusted in-process entry — the CLI operator surface supplies the daemon
/// principal OUT OF BAND via `out_of_band_caller`, never through the wire
/// `params.agent_id` (#2721 / CB-19). The exact mirror of
/// [`handle_namespace_set_standard_trusted`]: #3171 made the CLEAR owner gate
/// unconditional, so the operator remediation path (clearing a standard bound
/// to a row owned by an agent that is gone) needs the same out-of-band
/// daemon-principal entry SET already had.
///
/// # Errors
/// Same as [`handle_namespace_clear_standard`]; the daemon principal bypasses
/// the ownership + unresolvable gates.
pub fn handle_namespace_clear_standard_trusted(
    conn: &rusqlite::Connection,
    params: &Value,
    out_of_band_caller: &str,
) -> Result<Value, String> {
    handle_namespace_clear_standard_inner(conn, params, Some(out_of_band_caller))
}

fn handle_namespace_clear_standard_inner(
    conn: &rusqlite::Connection,
    params: &Value,
    out_of_band_caller: Option<&str>,
) -> Result<Value, String> {
    let namespace = params["namespace"]
        .as_str()
        .ok_or(crate::errors::msg::NAMESPACE_REQUIRED)?;
    validate::validate_namespace(namespace).map_err(|e| e.to_string())?;

    // #913 (security-medium / SOC2, 2026-05-19) — admin governance audit.
    // #3171 — single-sourced with the SET twin via
    // `resolve_namespace_standard_caller`, so a reserved sentinel is honored
    // only when supplied OUT OF BAND by a trusted in-process surface.
    let caller = resolve_namespace_standard_caller(params, out_of_band_caller)?;

    // #1777 / #2545 / #3171 — unconditional owner gate and unresolvable-binding
    // refusal (mirrors the #929 SET gate above). See
    // `auth::check_clear_standard_owner_gate` for the full invariant history.
    auth::check_clear_standard_owner_gate(conn, namespace, &caller)
        .map_err(auth::ClearGateError::into_string)?;

    // #913 + #2634 / CB-24 — the ownership gate above has PASSED (the standard
    // is unowned/`system`, the caller owns it, or the caller is the trusted
    // daemon principal): this clear is ALLOWED. Record
    // "allow" here, still BEFORE the `db::clear_namespace_standard` write so
    // the #913 intent capture holds. Refused clears chain "refuse" at the
    // gate above via `auth::check_clear_standard_owner_gate`.
    crate::governance::audit::record_decision(
        &caller,
        "allow",
        AUDIT_KIND_NAMESPACE_CLEAR_STANDARD,
        "",
        crate::governance::audit::ForensicPayload::new().ident_or_commit("namespace", namespace),
    );

    let cleared = db::clear_namespace_standard(conn, namespace)
        .map_err(|e| crate::error_text::mcp_foreign_err("clear_namespace_standard", e))?;
    Ok(json!({"cleared": cleared, "namespace": namespace}))
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    //! Pinned caller-resolution and env-mutation tests kept directly in
    //! `src/mcp/tools/namespace.rs` for the #9616 and env-mutation ratchets.

    use super::*;
    use crate::models::{Memory, Tier};
    use crate::storage as db;
    use serde_json::json;

    fn fresh_conn() -> rusqlite::Connection {
        db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    fn insert_owned(conn: &rusqlite::Connection, ns: &str, title: &str, owner: &str) -> String {
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: format!("body for {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({ "agent_id": owner }),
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
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        db::insert(conn, &mem).expect("insert")
    }

    /// #2721 / CB-19 — a WIRE-asserted `agent_id` equal to a reserved sentinel
    /// (`DAEMON_PRINCIPAL`, or any other `RESERVED_AGENT_IDS` member) MUST NOT
    /// be honored as that reserved principal: it downgrades to
    /// `anonymous:invalid` and is refused by the #929 ownership gate on an
    /// owned row. The daemon principal is producible ONLY out-of-band via the
    /// trusted entry, which the internal producers (CLI operator surface) use.
    #[test]
    fn set_standard_wire_reserved_sentinel_is_not_honored_2721() {
        // Single-operator posture: `resolve_namespace_standard_caller` takes
        // the #3171 multi-tenant mismatch arm when `AI_MEMORY_AGENT_ID` is
        // set. A sibling test (`*_3171`) sets `ai:bob` under the crate-wide
        // env lock; without this guard we race that window and get
        // "agent_id mismatch: caller 'ai:bob' … (requested 'daemon')"
        // instead of the #2721 anonymous:invalid ownership refusal
        // (required Check macos-fed,sqlite on b537e274).
        let _g = crate::identity::agent_id_env_unset_guard();
        let conn = fresh_conn();
        let id = insert_owned(&conn, "ns-2721", "std", "ai:alice");

        // (1) Wire caller spoofing DAEMON_PRINCIPAL is refused on alice's row,
        // and is attributed to `anonymous:invalid` — NOT honored as `daemon`.
        let err = handle_namespace_set_standard(
            &conn,
            &json!({
                "namespace": "ns-2721",
                "id": id,
                "agent_id": sentinels::DAEMON_PRINCIPAL,
            }),
        )
        .expect_err("wire agent_id=daemon must not bypass the ownership gate");
        // #3407 — the refusal is the bare SSOT const: it names neither the
        // caller nor the owner, so the proof that the wire daemon was NOT
        // honoured is the refusal itself (a real daemon principal bypasses
        // this gate) plus the unchanged binding asserted below.
        assert_eq!(
            err,
            crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD,
            "wire daemon must downgrade to anonymous:invalid and be refused by the bare const"
        );
        assert!(
            db::get_namespace_standard(&conn, "ns-2721")
                .unwrap()
                .is_none(),
            "a refused spoof must not have bound the standard"
        );

        // (2) A second reserved sentinel on the wire is likewise refused.
        let err_sys = handle_namespace_set_standard(
            &conn,
            &json!({
                "namespace": "ns-2721",
                "id": id,
                "agent_id": sentinels::SYSTEM_PRINCIPAL,
            }),
        )
        .expect_err("wire agent_id=system must not bypass the ownership gate");
        assert!(err_sys.contains("does not own"), "got: {err_sys}");

        // (3) HTTP ingest boundary: the strict header resolver rejects a wire
        // `X-Agent-Id: daemon` before it can ever reach `params.agent_id`.
        assert!(
            crate::identity::resolve_http_agent_id(None, Some(sentinels::DAEMON_PRINCIPAL))
                .is_err(),
            "HTTP header resolver must reject a wire daemon claim"
        );

        // (4) CONTROL — a legitimate internal daemon self-write via the trusted
        // OUT-OF-BAND entry STILL succeeds (the daemon principal bypasses the
        // ownership gate; the internal producers are not tightened by CB-19).
        handle_namespace_set_standard_trusted(
            &conn,
            &json!({"namespace": "ns-2721", "id": id}),
            sentinels::DAEMON_PRINCIPAL,
        )
        .expect("trusted daemon self-write must still succeed");
        assert_eq!(
            db::get_namespace_standard(&conn, "ns-2721")
                .unwrap()
                .as_deref(),
            Some(id.as_str()),
            "trusted daemon self-write binds the standard"
        );
    }

    /// #2763 / CB-19 — focused branch coverage for the trusted-handler split
    /// helper `resolve_namespace_standard_caller`. The end-to-end 2721 test
    /// above exercises the handlers, but the Per-Module Coverage gate dips on
    /// the two branches of this pure resolver, so pin them directly:
    ///   (a) an `out_of_band_caller` is returned VERBATIM (the out-of-band operator
    ///       surface — the daemon/reserved principal it carries is honored);
    ///   (b) a wire `agent_id` equal to a reserved sentinel (`daemon`) falls to
    ///       `ANONYMOUS_INVALID` — the security-critical CB-19 branch a wire
    ///       spoofer downgrades to;
    ///   (c) a legitimate wire `agent_id` resolves to itself (the `Ok` arm of
    ///       the `unwrap_or_else`).
    #[test]
    fn resolve_namespace_standard_caller_branches_2763() {
        // #3171 — every branch below asserts the SINGLE-OPERATOR posture
        // (`AI_MEMORY_AGENT_ID` unset). Pin it: a sibling test that leaks the
        // var would otherwise flip these into the multi-tenant arm.
        let _envg = crate::identity::agent_id_env_unset_guard();
        // (a) Trusted caller wins verbatim, regardless of any wire agent_id —
        // even a reserved sentinel present on the wire cannot displace the
        // out-of-band trusted principal.
        let params_with_wire = json!({ "agent_id": sentinels::SYSTEM_PRINCIPAL });
        assert_eq!(
            resolve_namespace_standard_caller(&params_with_wire, Some(sentinels::DAEMON_PRINCIPAL))
                .expect("trusted caller never refuses"),
            sentinels::DAEMON_PRINCIPAL,
            "an out_of_band_caller must be returned verbatim (out-of-band operator surface)"
        );

        // (b) Wire agent_id spoofing the reserved daemon sentinel, with NO
        // trusted caller, downgrades to anonymous:invalid (CB-19 security branch).
        let params_daemon = json!({ "agent_id": sentinels::DAEMON_PRINCIPAL });
        assert_eq!(
            resolve_namespace_standard_caller(&params_daemon, None).expect("resolves"),
            sentinels::ANONYMOUS_INVALID,
            "a wire daemon claim must never be honored — it falls to anonymous:invalid"
        );

        // (c) A legitimate wire agent_id (non-reserved) resolves to itself.
        let params_alice = json!({ "agent_id": "ai:alice" });
        assert_eq!(
            resolve_namespace_standard_caller(&params_alice, None).expect("resolves"),
            "ai:alice",
            "a non-reserved wire agent_id must resolve to itself"
        );
    }

    /// #3171 — under the MULTI-TENANT posture the namespace-standard caller
    /// is the ENFORCED-READ caller, and a disagreeing wire `agent_id` is
    /// REFUSED.
    ///
    /// This string is the left-hand side of the ownership predicate itself
    /// (`authorize_namespace_standard_owner` refuses only when
    /// `recorded_owner != caller`), so reading it from the wire let a caller
    /// satisfy the gate for ANY owned standard by simply naming that owner —
    /// the gate compared a value the attacker supplied against a value the
    /// attacker could read. Binding/clearing a standard is the op that arms or
    /// DISARMS the delete/write/promote gates for every memory in the
    /// namespace, so this was the highest-value forgery on the surface.
    #[test]
    fn namespace_standard_caller_refuses_wire_mismatch_under_posture_3171() {
        let _envg = crate::identity::agent_id_env_test_lock();
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:bob") };

        // A wire agent_id naming a DIFFERENT principal is refused outright.
        let err = resolve_namespace_standard_caller(&json!({ "agent_id": "ai:alice" }), None)
            .expect_err("cross-principal wire agent_id must be refused");
        assert!(err.contains("agent_id mismatch"), "got: {err}");

        // Naming yourself, or omitting it, both resolve to the caller.
        assert_eq!(
            resolve_namespace_standard_caller(&json!({ "agent_id": "ai:bob" }), None)
                .expect("self-naming is honoured"),
            "ai:bob"
        );
        assert_eq!(
            resolve_namespace_standard_caller(&json!({}), None).expect("omitted resolves"),
            "ai:bob"
        );

        // The out-of-band trusted operator entry is unaffected by the posture.
        assert_eq!(
            resolve_namespace_standard_caller(
                &json!({ "agent_id": "ai:alice" }),
                Some(sentinels::DAEMON_PRINCIPAL)
            )
            .expect("trusted caller never refuses"),
            sentinels::DAEMON_PRINCIPAL
        );

        // END-TO-END: the same forgery through the real handler. ai:alice owns
        // the standard; ai:bob claims to be her and is refused, and the
        // standard survives.
        let conn = fresh_conn();
        let id = insert_owned(&conn, "ns-3171-forge", "std", "ai:alice");
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:alice") };
        handle_namespace_set_standard(
            &conn,
            &json!({"namespace": "ns-3171-forge", "id": id, "agent_id": "ai:alice"}),
        )
        .expect("alice binds her own standard");
        unsafe { std::env::set_var("AI_MEMORY_AGENT_ID", "ai:bob") };
        let err = handle_namespace_clear_standard(
            &conn,
            &json!({"namespace": "ns-3171-forge", "agent_id": "ai:alice"}),
        )
        .expect_err("bob must not clear alice's standard by naming her");
        assert!(err.contains("agent_id mismatch"), "got: {err}");
        assert!(
            db::get_namespace_standard(&conn, "ns-3171-forge")
                .unwrap()
                .is_some(),
            "the standard must survive the refused forged clear"
        );

        unsafe { std::env::remove_var("AI_MEMORY_AGENT_ID") };
    }
}

#[cfg(test)]
#[path = "namespace/tests_handlers.rs"]
mod tests_handlers;

#[cfg(test)]
#[path = "namespace/tests_schema.rs"]
mod d1_4_985_tests;

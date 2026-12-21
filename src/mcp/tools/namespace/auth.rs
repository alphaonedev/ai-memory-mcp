// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Ownership authorization, parent-graft resolution, and clear-gate audit
//! helpers for namespace-standard MCP handlers.

use crate::db;
use crate::identity::sentinels;
use crate::mcp::param_names;

/// Typed error carrier for split clear-gate helper; unwrapped to `String` at
/// the `handle_namespace_clear_standard_inner` entry point in `namespace.rs`
/// so `QUAL_6_CEILING` stays unchanged.
#[derive(Debug)]
pub(super) struct ClearGateError(pub(super) String);

impl ClearGateError {
    pub(super) fn into_string(self) -> String {
        self.0
    }
}

impl std::fmt::Display for ClearGateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ClearGateError {}

/// #2541 / #929 — authorize binding an existing memory as a namespace standard.
///
/// Returns `Ok(())` when the bind may proceed, `Err(message)` to refuse.
/// Daemon principal always passes. Does **not** mutate the memory.
///
/// Rules:
/// - **Owned by someone else** → refuse for every non-daemon caller (including
///   when `agent_id` was omitted — hole 1; pre-fix omitted identity skipped
///   the gate entirely).
/// - **Unowned / system** → allow bind **without mutation**. Claimed callers
///   who would previously have silently stamped `agent_id` + `scope=shared`
///   (hole 2) no longer get that rewrite; they must re-scope privately owned
///   rows themselves. Unowned private rows may still be *bound* as a standard
///   (no ownership transfer, no scope stamp) so library/HTTP first-bind and
///   integration fixtures keep working; the confidentiality downgrade path
///   was the claim rewrite, not the pointer write.
///
/// #2542 — the bind also authorizes the DECLARED `parent`. Binding a standard
/// with `parent: victim-ns` splices the victim namespace above the caller's in
/// the chain that [`crate::storage::resolve_governance_policy`] layers governance
/// over, so an unentitled parent graft installs the caller as (or pulls in) a
/// foreign tenant's governance/approver authority — a tenant-isolation +
/// approval-bypass hazard. `declared_parent_standard` is the parent namespace's
/// currently-bound standard memory (`None` when no parent is declared OR the
/// declared parent has no standard — both UNOWNED, both allowed); when it is
/// owned by a DIFFERENT principal the bind is refused. This brings the LOCAL
/// `set_standard` funnels to parity with the federation edge
/// ([`crate::federation::receive_auth::inbound_namespace_meta_authorized`]),
/// which already authorizes the declared parent (via peer scope, #2479/#2536);
/// the local funnels previously authorized only the bound memory, never the
/// declared parent.
pub(crate) fn authorize_namespace_standard_bind(
    caller: &str,
    existing_mem: &crate::models::Memory,
    declared_parent_standard: Option<&crate::models::Memory>,
) -> Result<(), String> {
    if caller == sentinels::DAEMON_PRINCIPAL {
        return Ok(());
    }
    authorize_namespace_standard_owner(
        caller,
        existing_mem,
        crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD,
    )?;
    // #2542 — the declared parent must be entitled too (unowned or same owner).
    authorize_namespace_standard_parent(caller, declared_parent_standard)
}

/// #2542 — authorize the DECLARED `parent` of a namespace-standard bind,
/// independently of the bound memory. Used by the funnels on the FIRST-WRITE /
/// absent-bound-memory arm (where the #929 bound-owner gate is a no-op but a
/// declared parent must STILL be entitled). `parent_standard` is `None` — and
/// the bind is allowed — when no parent was declared OR the declared parent has
/// no standard bound (both are UNOWNED). A parent whose standard is owned by a
/// different principal is refused loudly (fail-closed).
pub(crate) fn authorize_namespace_standard_parent(
    caller: &str,
    parent_standard: Option<&crate::models::Memory>,
) -> Result<(), String> {
    if caller == sentinels::DAEMON_PRINCIPAL {
        return Ok(());
    }
    match parent_standard {
        None => Ok(()),
        Some(mem) => authorize_namespace_standard_owner(
            caller,
            mem,
            crate::errors::msg::CALLER_DOES_NOT_OWN_PARENT_NAMESPACE_STANDARD,
        ),
    }
}

/// #2541 / #929 / #2542 — the shared ownership predicate applied to a
/// namespace-standard memory (the bound standard, or the declared parent's
/// standard). `refusal` is the SSOT text for the memory being judged
/// (`errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD` /
/// `CALLER_DOES_NOT_OWN_PARENT_NAMESPACE_STANDARD`) so the two call sites
/// produce distinct, operator-actionable errors while sharing ONE ownership
/// rule: an UNOWNED owner passes — that is an EMPTY string, the exact literal
/// `system`, or [`sentinels::SYSTEM_PRINCIPAL`] (also `"system"`); any other
/// named owner that differs from the caller refuses. (Review Finding 5: there is
/// no `system:`-PREFIX match — only these exact values pass.)
///
/// #3407 — the refusal names NEITHER the caller NOR the recorded owner. The
/// pre-#3407 text `(caller=…, owner=…)` reached the refused caller on the MCP
/// surface verbatim and on HTTP inside the 403 body: an identity oracle (the
/// same class #3426 closed for the memory owner gates). The owner is
/// server-side evidence and goes to the authz trace at the gate.
fn authorize_namespace_standard_owner(
    caller: &str,
    mem: &crate::models::Memory,
    refusal: &'static str,
) -> Result<(), String> {
    let recorded_owner = mem
        .metadata
        .get(param_names::AGENT_ID)
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let is_unowned = recorded_owner.is_empty()
        || recorded_owner == "system"
        || recorded_owner == sentinels::SYSTEM_PRINCIPAL;
    if !is_unowned && recorded_owner != caller {
        tracing::warn!(
            target: crate::models::layer_consts::AUTHZ_TRACE_TARGET,
            standard = %mem.id,
            "namespace-standard owner-gate refusal: {refusal}: caller {caller} != owner {recorded_owner}"
        );
        return Err(refusal.to_string());
    }
    Ok(())
}

/// #2542 — resolve a namespace's currently-bound standard MEMORY (not just its
/// id), used to authorize a declared `parent` graft.
///
/// FAIL-CLOSED (review Finding 3): a DB error is NOT swallowed into "no standard"
/// (which would treat an unverifiable owner as UNOWNED and ALLOW the graft — fail
/// OPEN). A read fault returns `Err`, and the funnel refuses the bind, matching
/// the postgres twin. `Ok(None)` is returned ONLY for the two genuinely-unowned
/// states — no standard bound, or a severed / dangling pointer (parity with the
/// pg twin, where a `NotFound` on the standard memory maps to `None`).
pub(super) fn resolve_namespace_standard_memory(
    conn: &rusqlite::Connection,
    namespace: &str,
) -> Result<Option<crate::models::Memory>, String> {
    let Some(standard_id) = db::get_namespace_standard(conn, namespace)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("namespace_standard", e))?
    else {
        return Ok(None); // no standard bound → unowned
    };
    // A severed / dangling pointer (`Ok(None)`) is a genuinely-unowned state
    // (parity with the pg twin's `NotFound → None`); a read FAULT is not, and
    // must refuse rather than allow.
    db::get(conn, &standard_id).map_err(|e| crate::mcp::error_text::mcp_foreign_err("get", e))
}

/// #2634 / CB-24 — emit the forensic-chain "refuse" row for a REFUSED
/// `namespace_clear_standard` at the ownership gate. Mirrors the allowed
/// path's `record_decision(..., "allow", ...)` payload shape so the two
/// verdicts are indistinguishable except for the decision token.
/// #2634 (CB-24) — audit `kind` for the `clear_namespace_standard` governance
/// decision, shared by the refuse gate + the allow path + the HTTP handler
/// so the pm-v3.1 no-scattered-literal rule holds.
pub(crate) const AUDIT_KIND_NAMESPACE_CLEAR_STANDARD: &str = "namespace_clear_standard";

fn record_clear_refusal(caller: &str, namespace: &str) {
    crate::governance::audit::record_decision(
        caller,
        "refuse",
        AUDIT_KIND_NAMESPACE_CLEAR_STANDARD,
        "",
        crate::governance::audit::ForensicPayload::new().ident_or_commit("namespace", namespace),
    );
}

/// #1777 / #2545 / #3171 — enforce the unconditional owner gate and
/// unresolvable-binding refusal before clearing a namespace standard.
pub(super) fn check_clear_standard_owner_gate(
    conn: &rusqlite::Connection,
    namespace: &str,
    caller: &str,
) -> Result<(), ClearGateError> {
    let meta_row_exists: bool = conn
        .query_row(
            "SELECT 1 FROM namespace_meta WHERE namespace = ?1",
            rusqlite::params![namespace],
            |_| Ok(1i32),
        )
        .is_ok();
    if meta_row_exists {
        let resolved = match db::get_namespace_standard(conn, namespace) {
            Ok(Some(standard_id)) => db::get(conn, &standard_id)
                .map_err(|e| ClearGateError(crate::mcp::error_text::mcp_foreign_err("get", e)))?,
            Ok(None) => None,
            Err(e) => return Err(ClearGateError(e.to_string())),
        };
        match resolved {
            Some(existing_mem) => {
                let recorded_owner = existing_mem
                    .metadata
                    .get(param_names::AGENT_ID)
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let is_unowned = recorded_owner.is_empty() || recorded_owner == "system";
                if !is_unowned && recorded_owner != caller && caller != sentinels::DAEMON_PRINCIPAL
                {
                    // #2634 / CB-24 — record the TRUE verdict of a
                    // REFUSED clear. Pre-fix the ownership gate returned
                    // BEFORE the `record_decision` below, so a refused
                    // clear left NO forensic-chain row at all (the
                    // opposite-ordering half of the #2634 class). Chain
                    // "refuse" here so the refusal is audited.
                    record_clear_refusal(caller, namespace);
                    // #3407 — the owner is server-side evidence only; the
                    // refusal the caller reads is the bare SSOT const (the
                    // same one the SAL adapters put in `PermissionDenied`).
                    tracing::warn!(
                        target: crate::models::layer_consts::AUTHZ_TRACE_TARGET,
                        "namespace-standard owner-gate refusal: {} on {namespace}: caller {caller} != owner {recorded_owner}",
                        crate::OP_CLEAR_NAMESPACE_STANDARD
                    );
                    return Err(ClearGateError(
                        crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD.to_string(),
                    ));
                }
            }
            None => {
                if caller != sentinels::DAEMON_PRINCIPAL {
                    // #2634 / CB-24 — audit the refused clear (see above).
                    record_clear_refusal(caller, namespace);
                    return Err(ClearGateError(
                        "cannot clear namespace standard: the bound standard memory is \
                         unresolvable (severed or dangling). Re-point the standard with \
                         memory_namespace_set_standard first, then clear — or use a \
                         daemon/admin surface."
                            .to_string(),
                    ));
                }
            }
        }
    }
    Ok(())
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared SAL authorization helpers (link deletion owner gate, namespace standard gates).

use crate::store::caller_context::CallerContext;
use crate::store::error::{StoreError, StoreResult};

/// #9466 — `IntegrityFailed` detail prefix of the `delete_link` refusal for
/// a present endpoint whose owner cannot be read. The endpoint follows.
pub(crate) const DELETE_LINK_UNREADABLE_OWNER: &str =
    "delete_link refused: unreadable owner metadata on the";
/// #9466 — the endpoint names the refusal detail carries (the shared
/// predicate's names, so the HTTP log and the SAL error agree).
pub(crate) const DELETE_LINK_ENDPOINT_SOURCE: &str =
    crate::identity::owner_stamp::UNLINK_ENDPOINT_SOURCE;
/// #9466 — see [`DELETE_LINK_ENDPOINT_SOURCE`].
pub(crate) const DELETE_LINK_ENDPOINT_TARGET: &str =
    crate::identity::owner_stamp::UNLINK_ENDPOINT_TARGET;
/// #9466 — `to_store_err` / `box_err` context of the two owner reads, the
/// same words on both backends.
pub(crate) const DELETE_LINK_SOURCE_LOOKUP: &str = "delete_link source owner lookup";
/// #9466 — see [`DELETE_LINK_SOURCE_LOOKUP`].
pub(crate) const DELETE_LINK_TARGET_LOOKUP: &str = "delete_link target owner lookup";

/// v1.0.0 #3275 / #9466 — the SAL `delete_link` caller-owns gate both
/// adapters call, over the endpoint rows AS READ (each
/// [`LinkEndpoint::Absent`] or present with its owner stamps; a FAILED read
/// never reaches here — the adapter returns that error and deletes nothing).
///
/// The decision is [`crate::identity::owner_stamp::unlink_verdict`], the ONE
/// predicate the HTTP `DELETE /api/v1/links` gate also takes, so the SAL and
/// the handler refuse exactly the same set:
///
///   * the `daemon` sentinel, the stamped owner of EITHER endpoint, or the
///     addressee of a source that is not unstamped → `Ok(true)` (sever);
///   * an absent endpoint row → `Ok(false)`, the same "no edge removed" a
///     non-owner gets (#9466 E-1: no `NotFound`, no distinct text). An
///     absent row is never read as an unstamped one;
///   * both rows present and an owner stamp malformed →
///     [`StoreError::IntegrityFailed`] naming the endpoint;
///   * both rows present and unstamped with NO source addressee (or the
///     caller is the addressee of an unstamped source) →
///     [`crate::identity::owner_stamp::admit_unstamped`] (UNLINK funnel), so
///     `AI_MEMORY_UNSTAMPED_MUTATION=refuse` refuses it (#9466 E-3/E-4);
///   * anything else → `Ok(false)`.
///
/// `agent_id` is a CLAIMED identity, so this gate's strength is bounded by
/// caller attestation (#48) — it closes the cross-id gap, not impersonation.
///
/// # Errors
///
/// [`StoreError::IntegrityFailed`] as described above.
pub(crate) fn delete_link_gate(
    source: LinkEndpoint<'_>,
    target: LinkEndpoint<'_>,
    source_id: &str,
    caller: &str,
    site: crate::identity::owner_stamp::MutationSite,
) -> StoreResult<bool> {
    delete_link_gate_with_mode(
        source,
        target,
        source_id,
        caller,
        site,
        crate::identity::owner_stamp::mode(),
    )
}

/// [`delete_link_gate`] under an explicit #3124 `mode`, so a cell pins the
/// `refuse` posture without mutating the process environment.
pub(crate) fn delete_link_gate_with_mode(
    source: LinkEndpoint<'_>,
    target: LinkEndpoint<'_>,
    source_id: &str,
    caller: &str,
    site: crate::identity::owner_stamp::MutationSite,
    mode: crate::identity::owner_stamp::UnstampedMutationMode,
) -> StoreResult<bool> {
    use crate::identity::owner_stamp::{UnlinkVerdict, unlink_verdict_with_mode};
    match unlink_verdict_with_mode(source, target, source_id, caller, site, mode) {
        UnlinkVerdict::Admit => Ok(true),
        UnlinkVerdict::Refuse => Ok(false),
        UnlinkVerdict::Unreadable(endpoint) => Err(StoreError::IntegrityFailed {
            detail: format!("{DELETE_LINK_UNREADABLE_OWNER} {endpoint}"),
        }),
    }
}

pub(crate) use crate::identity::owner_stamp::LinkEndpoint;

// ---------------------------------------------------------------------------
// #3176 — backend-blind `clear_namespace_standard` authorization core
// ---------------------------------------------------------------------------

/// #3176 — the resolved state of a namespace's governance standard, as read
/// by an adapter immediately BEFORE it decides whether a
/// `clear_namespace_standard` may proceed.
///
/// The three states are what the #1777 owner gate + the #2545 fail-closed
/// unresolvable-standard arm actually discriminate on, and they are the ONLY
/// backend-specific part of that decision: postgres reads them with
/// `EXISTS(...)` + a `JOIN … metadata->>'agent_id'`, sqlite with
/// `SELECT 1 …` + a `JOIN … json_extract(metadata, '$.agent_id')`. Everything
/// downstream of the read — who may clear, and with exactly which refusal
/// text — lives once in [`authorize_clear_namespace_standard`] so the two
/// adapters cannot drift apart again (they had: pg enforced both arms, the
/// sqlite SAL adapter enforced neither).
///
/// Keeping row-presence and owner-nullness SEPARABLE is load-bearing (#2704-F2):
/// collapsing them makes an UNOWNED standard look UNRESOLVABLE and refuses a
/// clear that must be allowed.
pub(crate) use crate::visibility::{NamespaceStandardBinding, NamespaceStandardOp};

/// #2545 — wire-pinned refusal text for a clear against an UNRESOLVABLE
/// standard. ONE declaration site (pm-v3.1 no-scattered-literal rule) shared
/// by both adapters so the refusal is byte-identical whichever backend serves
/// the request. Lifted verbatim from `store::postgres` when the sqlite SAL
/// adapter gained the mirror gate (#3176).
pub(crate) const REASON_CLEAR_STANDARD_UNRESOLVABLE: &str = "cannot clear namespace standard: the bound standard memory is \
     unresolvable (severed or dangling). Re-point the standard \
     first, then clear — or use an admin/bypass surface.";

/// #1777 — wire-pinned refusal text for a clear by a caller who is not the
/// bound standard's owner. Sibling of [`REASON_CLEAR_STANDARD_UNRESOLVABLE`].
pub(crate) fn reason_clear_standard_not_owner() -> String {
    // #3407 — the recorded owner is NOT part of the reason: the reason is
    // what the refused caller reads (via `StoreError::PermissionDenied` on
    // both adapters and `postgres_gate::store_err_to_response`), and naming
    // the owner there is the identity oracle #3426 closed for memories.
    crate::errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD.to_string()
}

/// #3176 / #3758 — the ONE authorization decision for mutating a namespace's
/// standard binding, SET and CLEAR alike, on both adapters, mapped to the SAL
/// error type. The decision itself is
/// [`crate::visibility::namespace_standard_mutation_admission`] (ungated, so
/// the MCP / HTTP sqlite funnels that hold the connection directly run the
/// same predicate on a default-features build).
///
/// # Errors
///
/// [`StoreError::PermissionDenied`] with the `action` = the op's label and
/// the reason = `errors::msg::CALLER_DOES_NOT_OWN_NAMESPACE_STANDARD` (a
/// foreign named owner) or `REASON_CLEAR_STANDARD_UNRESOLVABLE` (CLEAR on an
/// unresolvable binding).
pub(crate) fn authorize_namespace_standard_mutation_for(
    caller: &str,
    bypass: bool,
    namespace: &str,
    binding: &NamespaceStandardBinding,
    op: NamespaceStandardOp,
) -> StoreResult<()> {
    use crate::visibility::NamespaceStandardRefusal;
    crate::visibility::namespace_standard_mutation_admission(caller, bypass, namespace, binding, op)
        .map_err(|refusal| StoreError::PermissionDenied {
            action: op.label().to_string(),
            target: namespace.to_string(),
            reason: match refusal {
                NamespaceStandardRefusal::NotOwner => reason_clear_standard_not_owner(),
                NamespaceStandardRefusal::Unresolvable => {
                    REASON_CLEAR_STANDARD_UNRESOLVABLE.to_string()
                }
            },
        })
}

/// [`authorize_namespace_standard_mutation_for`] over a [`CallerContext`].
///
/// # Errors
///
/// As [`authorize_namespace_standard_mutation_for`].
pub(crate) fn authorize_namespace_standard_mutation(
    ctx: &CallerContext,
    namespace: &str,
    binding: &NamespaceStandardBinding,
    op: NamespaceStandardOp,
) -> StoreResult<()> {
    authorize_namespace_standard_mutation_for(
        ctx.effective_principal(),
        ctx.bypass_visibility,
        namespace,
        binding,
        op,
    )
}

/// #4356 — map the shared SET verdict's refusal to the SAL error type.
pub(crate) fn set_refusal_to_store_err(
    refusal: crate::ns_standard_ancestor::SetRefusal,
    namespace: &str,
) -> StoreError {
    StoreError::PermissionDenied {
        action: NamespaceStandardOp::Set.label().to_string(),
        target: namespace.to_string(),
        reason: crate::ns_standard_ancestor::refusal_reason(refusal).to_string(),
    }
}

/// #3176 — the CLEAR arm of [`authorize_namespace_standard_mutation`].
///
/// # Errors
///
/// As [`authorize_namespace_standard_mutation_for`].
pub(crate) fn authorize_clear_namespace_standard(
    ctx: &CallerContext,
    namespace: &str,
    binding: &NamespaceStandardBinding,
) -> StoreResult<()> {
    authorize_namespace_standard_mutation(ctx, namespace, binding, NamespaceStandardOp::Clear)
}

/// #9466 — the SQL of one `delete_link` owner read. In a test build a cell
/// can arm a read fault for ONE row id (so concurrent cells never see it):
/// the read then runs against a relation that does not exist, which fails
/// on both backends through the real error path.
#[must_use]
pub(crate) fn delete_link_owner_sql(id: &str, sql: &'static str) -> &'static str {
    #[cfg(test)]
    if crate::store::delete_link_owner_9466::take_read_fault(id) {
        return crate::store::delete_link_owner_9466::READ_FAULT_SQL;
    }
    let _ = id;
    sql
}

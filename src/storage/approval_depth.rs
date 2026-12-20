// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 L1-8 / #4357 — the `require_approval_above_depth` threshold
//! resolver and its shared per-level decision. Split out of `storage/mod.rs`
//! (QUAL-10); re-exported there so every existing path
//! (`db::resolve_require_approval_above_depth`, `storage::ApprovalDepthWalk`,
//! ...) is unchanged.

use anyhow::Context as _;

use super::{
    CTX_READ_NAMESPACE_STANDARD, Connection, Result, build_namespace_governance_chain, get,
    governance_read, try_get_namespace_standard,
};

/// v0.7.0 L1-8 — read `governance.require_approval_above_depth` from the
/// namespace's most-specific governance metadata blob, leaf-first.
///
/// This is intentionally a free function (not a field on
/// [`GovernancePolicy`]) to avoid introducing a new required struct field
/// that would need updating at every `GovernancePolicy { … }` literal
/// in the codebase. The existing `GovernancePolicy` struct represents
/// the resolved enforcement policy; this field is a pre-write interception
/// threshold that lives beside it, not inside it.
///
/// Leaf-first, per level (GOD final ruling; #2542 leaf-first-wins): an explicit
/// integer decides; a missing standard, an absent `governance` blob or an
/// explicit `null` key keeps walking; a well-formed policy that OMITS the key
/// means no gate and the walk stops. A corrupt level keeps walking and, if
/// nothing explicit follows, resolves to `Some(0)`.
///
/// Returns `None` when no level states a threshold (no standard anywhere, or a
/// well-formed policy that omits the key ended the walk).
///
/// Returns `Some(threshold)` when a level's key is an unsigned integer.
/// Callers in `memory_reflect` compare `proposed_depth > threshold` and
/// queue a `pending_actions` row when the condition is true.
///
/// # Errors
///
/// #4043 — any read fault on the governance chain walk (a fail-closed decrypt
/// included): the reflect is refused, never "no approval required".
pub fn resolve_require_approval_above_depth(
    conn: &Connection,
    namespace: &str,
) -> Result<Option<u32>> {
    // #2542 — governance/approver LAYERING follows only explicitly-declared
    // parents; a `-`-inferred ancestor must not inject an approval threshold.
    let chain = build_namespace_governance_chain(conn, namespace)?;
    let mut walk = ApprovalDepthWalk::default();
    for level in chain.into_iter().rev() {
        // #4357 — classify the level, then let the ONE shared walk act on the
        // state. #4043 — a read fault is an `Err` (refuse), never a skipped
        // level; only an unbound/vanished standard is Missing. #4285 — the RAW
        // metadata column is classified (the row mapper would default an
        // unparseable cell to `{}`): a corrupt or non-object level is SEVERED
        // (continue to the ancestor, no raw key); the walk accumulator then
        // fails closed to Threshold(0) if nothing explicit is found.
        let state = match try_get_namespace_standard(conn, &level)? {
            Some(standard_id) => {
                match get(conn, &standard_id).context(CTX_READ_NAMESPACE_STANDARD)? {
                    Some(_) => {
                        governance_read::classify_bound_standard(conn, &level, &standard_id)?
                            .map_or(ApprovalDepthLevelState::Missing, |c| {
                                approval_depth_level_state(&c)
                            })
                    }
                    None => ApprovalDepthLevelState::Missing,
                }
            }
            None => ApprovalDepthLevelState::Missing,
        };
        if let Some(n) = walk.step(state) {
            return Ok(Some(n));
        }
        if walk.is_done() {
            break;
        }
    }
    Ok(walk.finish())
}

pub use crate::store::sal_types::{
    ApprovalDepthLevel, ApprovalDepthLevelState, ApprovalDepthWalk, approval_depth_level_decision,
    approval_depth_level_state,
};

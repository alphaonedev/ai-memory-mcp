// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite object-owner lookup helpers lifted out of `crate::identity::object_owner`
//! so `identity` (L1) carries zero upward dependency on `actions` (L3).

use crate::identity::object_owner::{
    MutationPrincipal, authorize_owner_mutation, funnel, optional_owner_metadata,
};

/// #8790 — the owner gate for a new dependency edge on the SQLite action
/// DAG: the principal must own BOTH existing endpoints. A missing endpoint
/// is left to `actions::add_edge`, which keeps its shipped answer.
///
/// decision: both endpoints over the `from` endpoint only, because every
/// edge type changes the frontier of one end or the other.
///
/// # Errors
/// The owner refusal (see [`crate::identity::object_owner::is_owner_refusal`])
/// for a non-owned endpoint; the storage error when an endpoint read fails.
pub fn authorize_action_edge(
    conn: &rusqlite::Connection,
    principal: &MutationPrincipal,
    from_action: &str,
    to_action: &str,
) -> anyhow::Result<()> {
    if matches!(
        principal,
        MutationPrincipal::Unbound | MutationPrincipal::Granted
    ) {
        return Ok(());
    }
    for id in [from_action, to_action] {
        if let Some(action) = crate::actions::get(conn, id)? {
            authorize_owner_mutation(
                principal,
                &optional_owner_metadata(action.agent_id.as_deref()),
                id,
                funnel::ACTION_ADD_EDGE,
            )
            .map_err(crate::errors::refusal)?;
        }
    }
    Ok(())
}

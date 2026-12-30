// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10816` (`TB-C4`) — `SqliteStore::resolve_link_atomic_impl` extracted from
//! `sqlite/kg.rs` to keep `kg.rs <= 1,000` LOC and enforce `CallerContext`
//! visibility/ownership parity with `PostgresStore::resolve_link_atomic_inner`.

use crate::db;
use crate::models::Memory;
use crate::store::{CallerContext, StoreError, StoreResult};

use super::SqliteStore;
use super::errors::box_err;

impl SqliteStore {
    pub(super) async fn resolve_link_atomic_impl(
        &self,
        ctx: &CallerContext,
        winner_id: &str,
        loser_id: &str,
        mode: crate::models::ResolveMode,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
        short_extend: i64,
        mid_extend: i64,
    ) -> StoreResult<crate::models::ResolveOutcome> {
        let ctx = ctx.clone();
        let winner_id = winner_id.to_string();
        let loser_id = loser_id.to_string();
        let keypair = keypair.cloned();
        self.with_write(move |conn| {
            if !ctx.bypass_visibility {
                let caller = ctx.effective_principal();
                let load_visible = |id: &str, role: &str| -> StoreResult<Memory> {
                    match db::get(conn, id).map_err(box_err)? {
                        Some(m)
                            if caller == crate::identity::sentinels::DAEMON_PRINCIPAL
                                || crate::visibility::is_readable_on_query(
                                    &m,
                                    Some(caller),
                                    Some(&m.namespace),
                                ) =>
                        {
                            Ok(m)
                        }
                        Some(_) | None => Err(StoreError::NotFound {
                            id: format!("{role} memory not found: {id}"),
                        }),
                    }
                };
                let winner = load_visible(&winner_id, "winner")?;
                let loser = load_visible(&loser_id, "loser")?;
                if caller != crate::identity::sentinels::DAEMON_PRINCIPAL {
                    if !crate::identity::owner_stamp::metadata_admits_mutation(
                        &winner.metadata,
                        &winner_id,
                        caller,
                        true,
                        crate::identity::owner_stamp::MutationSite::sqlite(
                            crate::identity::owner_stamp::funnel::LINK,
                        ),
                    ) {
                        return Err(StoreError::PermissionDenied {
                            action: crate::identity::object_owner::OWNER_GATE_ACTION.to_string(),
                            target: winner.namespace,
                            reason: crate::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER.to_string(),
                        });
                    }
                    if !crate::identity::owner_stamp::metadata_admits_mutation(
                        &loser.metadata,
                        &loser_id,
                        caller,
                        false,
                        crate::identity::owner_stamp::MutationSite::sqlite(
                            crate::identity::owner_stamp::funnel::LINK,
                        ),
                    ) {
                        return Err(StoreError::PermissionDenied {
                            action: crate::identity::object_owner::OWNER_GATE_ACTION.to_string(),
                            target: loser.namespace,
                            reason: crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.to_string(),
                        });
                    }
                }
            }
            db::resolve_link_atomic_signed(
                conn,
                &winner_id,
                &loser_id,
                mode,
                keypair.as_ref(),
                short_extend,
                mid_extend,
            )
            .map_err(box_err)
        })
        .await
    }
}

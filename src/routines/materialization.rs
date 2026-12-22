// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQLite routine template materialisation (#3359).
//!
//! Pure template planning and run authorization live in
//! [`crate::store::sal_routine_plan`] (#10749 Phase 3C) and are re-exported
//! here for compatibility.

use crate::models::Routine;
use serde_json::Value;

pub use crate::store::sal_routine_plan::ROUTINE_OWNER_UNKNOWN;
pub(crate) use crate::store::sal_routine_plan::{authorize_run, plan};

/// Materialise actions and edges with the direct-create guard/quota funnel.
///
/// # Errors
/// Invalid templates, action guards, quota refusals and persistence errors roll
/// back the entire DAG and every charge.
pub fn materialize_template(
    conn: &rusqlite::Connection,
    routine: &Routine,
    arguments: &Value,
    now: i64,
) -> Result<Vec<String>, String> {
    materialize_template_for_caller(conn, routine, arguments, now, None)
}

pub(crate) fn materialize_template_for_caller(
    conn: &rusqlite::Connection,
    routine: &Routine,
    arguments: &Value,
    now: i64,
    caller: Option<&str>,
) -> Result<Vec<String>, String> {
    let plan = plan(routine, arguments, now, caller)?;
    // BEGIN IMMEDIATE (#5084, the #2250 class): create_guarded_in_transaction
    // reads (record-stop gate, quota row) before it writes.
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| e.to_string())?;
    let mut ids = Vec::with_capacity(plan.actions.len());
    for action in plan.actions {
        ids.push(
            crate::actions::create_guarded_in_transaction(&tx, action)
                .map_err(|e| e.message())?
                .id,
        );
    }
    for (from, to, edge_type) in plan.edges {
        match crate::actions::add_edge(&tx, &from, &to, edge_type, now)
            .map_err(|e| e.to_string())?
        {
            crate::actions::AddEdgeOutcome::Added => {}
            crate::actions::AddEdgeOutcome::SelfEdge => {
                return Err("template edge is a self-edge (from == to)".to_string());
            }
            crate::actions::AddEdgeOutcome::WouldCycle => {
                return Err(
                    "template edge would close a cycle in the action ordering DAG".to_string(),
                );
            }
        }
    }
    tx.commit().map_err(|e| e.to_string())?;
    Ok(ids)
}

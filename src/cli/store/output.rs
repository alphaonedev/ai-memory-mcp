// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! JSON and human-readable output formatting for `cli::store`.

use crate::cli::CliOutput;
use crate::hooks::pre_store::AtomiseDisposition;
use crate::models;
use anyhow::Result;

/// Emit the persisted store outcome in JSON or human-readable form.
#[allow(clippy::too_many_arguments)]
pub(super) fn write_response(
    conn: &rusqlite::Connection,
    json_out: bool,
    persisted: &models::Memory,
    actual_id: &str,
    requested_id: &str,
    contradictions: &[models::Memory],
    atomise_disposition: &AtomiseDisposition,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if json_out {
        // #3025 — serialize the PERSISTED row so tier/version/expiry are the
        // DB's truth. Unconditional: an unverified write never reaches here.
        let mut j = serde_json::to_value(persisted)?;
        j["id"] = serde_json::json!(actual_id);
        crate::storage::connection::synchronous::sqlite_write_durability(conn)?.attach(&mut j)?;
        let filtered: Vec<&String> = contradictions
            .iter()
            .filter(|c| c.id != actual_id)
            .map(|c| &c.id)
            .collect();
        if !filtered.is_empty() {
            j["potential_contradictions"] = serde_json::json!(filtered);
        }
        // #3402 — the SAME `atomise_mode` / `atomise_outcome` envelope
        // keys the MCP twin emits, produced by the SAME merge helper, so
        // a scripting caller reads one contract on both surfaces.
        atomise_disposition.merge_into_response(&mut j);
        writeln!(out.stdout, "{}", serde_json::to_string(&j)?)?;
    } else {
        let filtered: Vec<&String> = contradictions
            .iter()
            .filter(|c| c.id != requested_id && c.id != actual_id)
            .map(|c| &c.id)
            .collect();
        // #3025 — echo the PERSISTED tier/namespace, not the requested ones.
        let tier = &persisted.tier;
        let namespace = persisted.namespace.as_str();
        let durability = crate::storage::connection::synchronous::sqlite_write_durability(conn)?;
        writeln!(
            out.stdout,
            "stored: {actual_id} [{tier}] (ns={namespace}) {durability}"
        )?;
        // #3402 — an operator whose namespace standard asked for
        // atomisation is told what actually happened. Silent only when
        // the namespace never opted in, so no existing output changes.
        if atomise_disposition.mode_configured != crate::models::AutoAtomiseMode::Off {
            writeln!(
                out.stderr,
                "auto_atomise: mode={} outcome={}",
                atomise_disposition.mode_ran.as_str(),
                atomise_disposition.outcome
            )?;
        }
        if !filtered.is_empty() {
            writeln!(
                out.stderr,
                "warning: {} similar memories found in same namespace (potential contradictions)",
                filtered.len()
            )?;
        }
    }
    Ok(())
}

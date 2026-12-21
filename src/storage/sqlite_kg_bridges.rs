// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite KG query bridges (extracted from `notification::invalidation`
//! and `mcp::tools::recall_decorate` for layering parity under Epic #10749).

use anyhow::Result;
use rusqlite::{Connection, params};

#[cfg(feature = "sal")]
use crate::models::AttestLevel;

/// List the dependents of an invalidated reflection — every memory
/// whose row writes `(self → invalidated_id, "reflects_on")` into
/// `memory_links`. Returned as `(dependent_id, dependent_namespace)`
/// so the caller can shape the notification's target namespace
/// without a second DB round-trip.
///
/// Public via `crate::notification::invalidation` so the
/// `memory_dependents_of_invalidated` MCP tool can call it directly
/// without re-running the walker.
///
/// # Errors
///
/// Bubbles up rusqlite errors from the inner JOIN.
pub fn list_dependents_of_invalidated(
    conn: &Connection,
    invalidated_id: &str,
) -> Result<Vec<DependentRecord>> {
    let rows = list_dependents_of_invalidated_internal(conn, invalidated_id)?;
    Ok(rows
        .into_iter()
        .map(|(id, namespace)| DependentRecord { id, namespace })
        .collect())
}

/// Wire shape for the `memory_dependents_of_invalidated` MCP tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependentRecord {
    pub id: String,
    pub namespace: String,
}

/// SQL helper: pull `(dependent_id, dependent_namespace)` for every
/// inbound `reflects_on` edge pointed at `invalidated_id`.
pub(crate) fn list_dependents_of_invalidated_internal(
    conn: &Connection,
    invalidated_id: &str,
) -> Result<Vec<(String, String)>> {
    let sql = format!(
        "SELECT m.id, m.namespace
           FROM memory_links l
           JOIN memories m ON m.id = l.source_id
          WHERE l.target_id = ?1 AND l.relation = 'reflects_on' {}",
        crate::models::quarantine_hidden_clause("m"),
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![invalidated_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut out: Vec<(String, String)> = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Ordinal trust rank for recall attestation decoration.
#[cfg(feature = "sal")]
pub(crate) const fn attest_rank(level: AttestLevel) -> u8 {
    // v0.7.0 #1430 fix: new SignedByPeer (L4 capture_turn) + DaemonSigned
    // (governance audit) variants ranked alongside the original 3.
    // Ranking semantics:
    //   - Unsigned     (0) — no signature, lowest trust
    //   - SelfSigned   (1) — writer-local signature
    //   - DaemonSigned (1) — substrate-self signature on its own
    //                        audit emission (semantically equivalent
    //                        rank to SelfSigned — daemon writing about
    //                        its own actions)
    //   - SignedByPeer (2) — host-supplied signature, allowlist-verified
    //                        (equivalent rank to PeerAttested: both
    //                        require an external pubkey enrollment +
    //                        signature verification)
    //   - PeerAttested (2) — federation H3 inbound, allowlist-verified
    match level {
        AttestLevel::Unsigned => 0,
        // RecorderSigned (v0.9.0 G9 #1826) — the substrate's own recorder-role
        // signature on its own governance-audit emission; same rank as
        // DaemonSigned (substrate self-signature, distinct role key).
        // LineageSigned (v0.9.0 G13 #1828) — an identity-lineage witness
        // row's succession signature: signed by the agent's own retiring
        // key over its own handoff, so it ranks with the writer-local
        // self-signature class (it never appears on recall rows in
        // practice — the level is exclusive to signed_events witnesses).
        AttestLevel::SelfSigned
        | AttestLevel::DaemonSigned
        | AttestLevel::RecorderSigned
        | AttestLevel::LineageSigned => 1,
        AttestLevel::PeerAttested | AttestLevel::SignedByPeer => 2,
    }
}

/// FX-4 / PERF-2 (2026-05-26) — batched lookup of the strongest
/// attestation level across every link incident on each `memory_id`
/// in `ids`. v0.8.0 #1709 §2.5 T0 — this is now the SOLE attestation
/// decoration path; the per-row `latest_link_attest_level` lookup it
/// replaced (one round-trip per row × N rows = N round-trips under
/// the lock) was removed once the MCP recall path joined the HTTP
/// path on the batched decorator.
/// One `IN(...)` SQL emit covers the batch; the map is keyed by
/// `memory_id` and only entries with a non-`None` level land in it.
/// Best-effort: a SQL error returns an empty map so the recall
/// response keeps its remaining decoration.
#[cfg(feature = "sal")]
pub(crate) fn latest_link_attest_level_many(
    conn: &rusqlite::Connection,
    ids: &[&str],
) -> std::collections::HashMap<String, String> {
    let mut out: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if ids.is_empty() {
        return out;
    }
    // Chunk to keep the SQL parameter count well below sqlite's
    // default `SQLITE_LIMIT_VARIABLE_NUMBER` (999 on the standard
    // build); each row contributes 2 placeholders (source_id +
    // target_id) so 250 ids per chunk = 500 params, comfortable
    // headroom. The recall handler caps `limit` at 50 today so the
    // typical batch is one chunk; the cap is defensive only.
    const CHUNK: usize = 250;
    // Track best attestation per id across both the `source_id` and
    // `target_id` columns. A link with `target_id = id` still
    // contributes to `id`'s attestation rank because `get_links`
    // surfaces incident edges in either direction.
    let mut best_by_id: std::collections::HashMap<String, AttestLevel> =
        std::collections::HashMap::new();
    for chunk in ids.chunks(CHUNK) {
        let placeholders = std::iter::repeat("?")
            .take(chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT source_id, target_id, attest_level \
             FROM memory_links \
             WHERE source_id IN ({placeholders}) OR target_id IN ({placeholders})"
        );
        // Bind ids twice — once for the `source_id IN (...)` clause
        // and once for the `target_id IN (...)` clause. Allocation
        // is a single `Vec<&str>` of length 2 × chunk.len().
        let mut params: Vec<&str> = Vec::with_capacity(chunk.len() * 2);
        params.extend_from_slice(chunk);
        params.extend_from_slice(chunk);
        let Ok(mut stmt) = conn.prepare(&sql) else {
            // Prepare error — return what we have. The decorator
            // already treats `None` as a degraded-best-effort signal.
            return out;
        };
        let Ok(rows) = stmt.query_map(rusqlite::params_from_iter(params.iter()), |row| {
            let source_id: String = row.get(0)?;
            let target_id: String = row.get(1)?;
            let level: Option<String> = row.get(2)?;
            Ok((source_id, target_id, level))
        }) else {
            return out;
        };
        // `chunk` is &[&str] — convert to a HashSet<&str> for O(1)
        // membership tests across both columns.
        let in_batch: std::collections::HashSet<&str> = chunk.iter().copied().collect();
        for r in rows {
            let Ok((source_id, target_id, level_opt)) = r else {
                continue;
            };
            let Some(level_str) = level_opt else { continue };
            let Some(level) = AttestLevel::from_str(&level_str) else {
                continue;
            };
            let rank = attest_rank(level);
            // Apply to whichever endpoint(s) of the link are in our
            // batch — both directions count as "incident" per the
            // per-row implementation above.
            for endpoint in [&source_id, &target_id] {
                if !in_batch.contains(endpoint.as_str()) {
                    continue;
                }
                match best_by_id.get(endpoint) {
                    None => {
                        best_by_id.insert(endpoint.clone(), level);
                    }
                    Some(curr) if rank > attest_rank(*curr) => {
                        best_by_id.insert(endpoint.clone(), level);
                    }
                    _ => {}
                }
            }
        }
    }
    for (id, level) in best_by_id {
        out.insert(id, level.as_str().to_string());
    }
    out
}

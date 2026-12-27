// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Reflection-chain graph walk and Ed25519 edge verification.

use std::collections::{HashMap, HashSet, VecDeque};

use anyhow::Result;
use rusqlite::{Connection, params};

use crate::identity::sign::SignableLink;

use super::report::{ChainReport, EdgeResult, SignedEventSummary};

// ─────────────────────────────────────────────────────────────────────
// Helpers — package-private (pub(crate) keeps the R7 surface clean)
// ─────────────────────────────────────────────────────────────────────

/// Encode bytes as a lowercase hexadecimal string. Used instead of the
/// `hex` crate (which is not a direct dependency) to keep the
/// dependency surface flat per repo convention.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Fetch a single memory's (id, namespace, reflection_depth) tuple.
/// Returns `None` when not found.
pub fn fetch_memory_meta(conn: &Connection, id: &str) -> Result<Option<(String, String, i32)>> {
    let mut stmt =
        conn.prepare("SELECT id, namespace, reflection_depth FROM memories WHERE id = ?1")?;
    let mut rows = stmt.query(params![id])?;
    if let Some(row) = rows.next()? {
        Ok(Some((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            // #9505: a depth that does not decode is an error, never depth 0
            // (which would read an over-cap chain as within its cap).
            row.get::<_, i32>(2)?,
        )))
    } else {
        Ok(None)
    }
}

/// One `reflects_on` edge row as returned by the DB.
struct EdgeRow {
    target_id: String,
    signature: Option<Vec<u8>>,
    observed_by: Option<String>,
    attest_level: Option<String>,
    created_at: Option<String>,
    valid_from: Option<String>,
    valid_until: Option<String>,
    source_cid: Option<String>,
    target_cid: Option<String>,
}

/// Fetch all `reflects_on` edges whose `source_id = memory_id`,
/// including the temporal-validity and CID columns that are part of the
/// signed bundle (`SignableLinkV2`).
fn fetch_reflects_on_edges(conn: &Connection, source_id: &str) -> Result<Vec<EdgeRow>> {
    let mut stmt = conn.prepare(
        "SELECT target_id, signature, observed_by, attest_level, created_at, \
                valid_from, valid_until, source_cid, target_cid \
         FROM memory_links \
         WHERE source_id = ?1 AND relation = 'reflects_on'",
    )?;
    let rows = stmt.query_map(params![source_id], |row| {
        Ok(EdgeRow {
            target_id: row.get::<_, String>(0)?,
            signature: row.get::<_, Option<Vec<u8>>>(1)?,
            observed_by: row.get::<_, Option<String>>(2)?,
            attest_level: row.get::<_, Option<String>>(3)?,
            created_at: row.get::<_, Option<String>>(4)?,
            valid_from: row.get::<_, Option<String>>(5)?,
            valid_until: row.get::<_, Option<String>>(6)?,
            source_cid: row.get::<_, Option<String>>(7)?,
            target_cid: row.get::<_, Option<String>>(8)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Fetch up to 1000 `signed_events` rows whose `agent_id` matches any
/// of the supplied memory ids (by convention the audit rows for a
/// reflect use the agent_id field as the actor's identifier; the
/// memory_id is embedded in the payload). #9505: a query failure is an
/// error, never an empty list presented as "no events".
pub fn fetch_signed_events_for(
    conn: &Connection,
    ids: &[String],
) -> Result<Vec<SignedEventSummary>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    // Build positional params manually — rusqlite's `params!` macro
    // cannot splat a runtime-length slice, so we construct the SQL
    // placeholder string ourselves and pass a slice of `&dyn ToSql`.
    let placeholders: String = ids
        .iter()
        .enumerate()
        .map(|(i, _)| format!("?{}", i + 1))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, timestamp \
         FROM signed_events \
         WHERE agent_id IN ({placeholders}) \
         ORDER BY timestamp ASC, id ASC \
         LIMIT 1000"
    );
    let mut stmt = conn.prepare(&sql)?;
    let param_refs: Vec<&dyn rusqlite::ToSql> =
        ids.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
    let rows = stmt.query_map(param_refs.as_slice(), |row| {
        Ok(SignedEventSummary {
            event_id: row.get::<_, String>(0)?,
            memory_id: row.get::<_, String>(1)?,
            event_type: row.get::<_, String>(2)?,
            // col 3 = payload_hash (unused in summary)
            signature_present: row.get::<_, Option<Vec<u8>>>(4)?.is_some(),
            attest_level: row.get::<_, String>(5)?,
            timestamp: row.get::<_, String>(6)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// Look up the governance `max_reflection_depth` for a namespace.
///
/// Delegates to the existing [`crate::db::resolve_governance_policy`]
/// chain-walker which reads `metadata.governance` from namespace
/// standard memories (walking leaf-first up to the global `*`
/// standard). Returns `None` when no policy with a
/// `max_reflection_depth` exists anywhere in the chain.
///
/// # Errors
///
/// #4043 — an unreadable policy is an error, never "no cap" (which would
/// report an over-cap chain as clean).
fn governance_cap_for_namespace(conn: &Connection, namespace: &str) -> Result<Option<u32>> {
    // #880 — `max_reflection_depth` lives on `CorePolicy` after the
    // governance decomposition; wire format unchanged.
    Ok(crate::db::resolve_governance_policy(conn, namespace)?
        .and_then(|p| p.core.max_reflection_depth))
}

// ─────────────────────────────────────────────────────────────────────
// Core chain-walk + verify logic
// ─────────────────────────────────────────────────────────────────────

/// Walk the `reflects_on` ancestry tree from `root_id`, verify every
/// edge, and return the [`ChainReport`].
///
/// # Errors
///
/// Propagates database read errors.
pub fn build_chain_report(
    conn: &Connection,
    root_id: &str,
    include_signed_events: bool,
) -> Result<ChainReport> {
    build_chain_report_at(conn, root_id, include_signed_events, None)
}

/// Variant of [`build_chain_report`] that lets the caller pin the
/// `generated_at` timestamp. Used by `forensic::bundle` so the
/// embedded `verification.json` is byte-stable across rebuilds (the
/// bundle's own `manifest.generated_at` is the *only* legitimate
/// non-deterministic field). `None` falls back to `Utc::now()`.
///
/// # Errors
///
/// Propagates database read errors.
pub fn build_chain_report_at(
    conn: &Connection,
    root_id: &str,
    include_signed_events: bool,
    generated_at_override: Option<&str>,
) -> Result<ChainReport> {
    let generated_at = generated_at_override
        .map(ToString::to_string)
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());

    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    queue.push_back((root_id.to_string(), 0));

    let mut edges: Vec<EdgeResult> = Vec::new();
    let mut max_depth_per_ns: HashMap<String, i32> = HashMap::new();
    let mut chain_depth: usize = 0;
    let mut all_ids: Vec<String> = Vec::new();
    let mut any_governance_row = false;
    let mut cap_exceeded = false;

    while let Some((current_id, hop)) = queue.pop_front() {
        if visited.contains(&current_id) {
            continue;
        }
        visited.insert(current_id.clone());
        all_ids.push(current_id.clone());

        if hop > chain_depth {
            chain_depth = hop;
        }

        // Fetch memory meta to track namespace depths and check cap.
        if let Some((_id, ns, rd)) = fetch_memory_meta(conn, &current_id)? {
            let entry = max_depth_per_ns.entry(ns.clone()).or_insert(0_i32);
            if rd > *entry {
                *entry = rd;
            }
            if let Some(cap) = governance_cap_for_namespace(conn, &ns)? {
                any_governance_row = true;
                #[allow(clippy::cast_sign_loss)]
                if rd > 0 && rd as u32 > cap {
                    cap_exceeded = true;
                }
            }
        }

        // Walk outbound `reflects_on` edges.
        let out_edges = fetch_reflects_on_edges(conn, &current_id)?;
        for row in out_edges {
            let attest_level = row
                .attest_level
                .clone()
                .unwrap_or_else(|| crate::models::AttestLevel::Unsigned.as_str().to_string());

            let (verified, failure_reason, signature_hex) = verify_edge_with_cids(
                &current_id,
                &row.target_id,
                row.signature.as_deref(),
                row.observed_by.as_deref(),
                row.valid_from.as_deref(),
                row.valid_until.as_deref(),
                row.created_at.as_deref(),
                &attest_level,
                row.source_cid.as_deref(),
                row.target_cid.as_deref(),
            );

            let target_id = row.target_id.clone();
            edges.push(EdgeResult {
                source_id: current_id.clone(),
                target_id: target_id.clone(),
                signature_hex,
                attest_level,
                verified,
                failure_reason,
            });

            if !visited.contains(&target_id) {
                queue.push_back((target_id, hop + 1));
            }
        }
    }

    let edges_failed = edges.iter().filter(|e| !e.verified).count();
    let edges_verified = edges.len() - edges_failed;

    let bounded_status = if cap_exceeded {
        "exceeded_cap"
    } else if any_governance_row {
        "within_cap"
    } else {
        "no_cap_configured"
    }
    .to_string();

    let signed_events = if include_signed_events {
        fetch_signed_events_for(conn, &all_ids)?
    } else {
        Vec::new()
    };

    // v0.7.0 G-PHASE-E-4 (#709) — derive the top-line `ok` flag from
    // the same predicate the exit code uses (`edges_failed == 0 &&
    // bounded_status != "exceeded_cap"`). Kept here so callers reading
    // the JSON wire shape don't have to re-derive it.
    let ok = edges_failed == 0 && bounded_status != "exceeded_cap";
    Ok(ChainReport {
        ok,
        root_id: root_id.to_string(),
        n_memories: visited.len(),
        chain_depth,
        edges_verified,
        edges_failed,
        edges,
        max_reflection_depth_per_namespace: max_depth_per_ns,
        bounded_status,
        root_cid: None,
        cid_sweep: None,
        signed_events,
        generated_at,
    })
}

/// Attempt to verify a single `reflects_on` edge's Ed25519 signature.
///
/// Returns `(verified, failure_reason, signature_hex)`. An unsigned
/// edge (no signature blob) is always considered "verified" — absence
/// of a signature is not a failure; it means the edge was written
/// before attestation was enabled.
/// Verify a single `reflects_on` edge's Ed25519 signature.
///
/// `created_at`, `valid_from` and `valid_until` must be the raw values
/// stored in `memory_links` — they are part of the signed canonical
/// CBOR bundle (H2 commits to all seven `SignableLink` fields at sign
/// time). Passing the wrong values causes the re-derived payload to
/// diverge from what the signer committed to, which makes Ed25519
/// reject the signature even for an otherwise honest edge.
///
/// Returns `(verified, failure_reason, signature_hex)`.
#[allow(clippy::too_many_arguments)] // #3291 adds created_at; signature is the checklist
pub fn verify_edge(
    source_id: &str,
    target_id: &str,
    sig_blob: Option<&[u8]>,
    observed_by: Option<&str>,
    valid_from: Option<&str>,
    valid_until: Option<&str>,
    created_at: Option<&str>,
    attest_level: &str,
) -> (bool, Option<String>, Option<String>) {
    verify_edge_with_cids(
        source_id,
        target_id,
        sig_blob,
        observed_by,
        valid_from,
        valid_until,
        created_at,
        attest_level,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_edge_with_cids(
    source_id: &str,
    target_id: &str,
    sig_blob: Option<&[u8]>,
    observed_by: Option<&str>,
    valid_from: Option<&str>,
    valid_until: Option<&str>,
    created_at: Option<&str>,
    attest_level: &str,
    source_cid: Option<&str>,
    target_cid: Option<&str>,
) -> (bool, Option<String>, Option<String>) {
    let signature_hex = sig_blob.map(bytes_to_hex);

    // Unsigned edge — presence-confirmed; no signature to verify.
    let Some(sig) = sig_blob else {
        return (true, None, None);
    };

    let Some(agent_id) = observed_by else {
        return (
            false,
            Some(
                "signature present but observed_by is NULL — \
                 cannot resolve public key"
                    .to_string(),
            ),
            signature_hex,
        );
    };

    if agent_id.is_empty() {
        return (
            false,
            Some("observed_by is empty — cannot resolve public key".to_string()),
            signature_hex,
        );
    }

    let at_ts = created_at.and_then(crate::identity::verify::parse_rfc3339_unix_secs);
    let keys = crate::identity::verify::lookup_verifying_keys_at(agent_id, at_ts);
    if keys.is_empty() {
        return (
            false,
            Some(format!(
                "no public key enrolled for '{agent_id}' \
                 (attest_level={attest_level})"
            )),
            signature_hex,
        );
    }

    let link_v2 = crate::identity::sign::SignableLinkV2 {
        v1: SignableLink {
            src_id: source_id,
            dst_id: target_id,
            relation: crate::models::MemoryLinkRelation::ReflectsOn.as_str(),
            observed_by: Some(agent_id),
            created_at,
            valid_from,
            valid_until,
        },
        source_cid,
        target_cid,
    };

    match crate::identity::verify::verify_link_v2_with_any_key(&keys, &link_v2, sig) {
        Ok(_) => (true, None, signature_hex),
        Err(e) => (false, Some(e.to_string()), signature_hex),
    }
}

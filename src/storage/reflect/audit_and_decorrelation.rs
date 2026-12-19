// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Reflection depth-exceeded / decorrelation-refused audit encoders and write gate.

use crate::models::field_names;
use anyhow::Context;
use chrono::Utc;
use rusqlite::Connection;

use super::ReflectError;

/// v0.7.0 recursive-learning Task 5/8 — canonical-CBOR encoding of the
/// `reflection.depth_exceeded` audit payload.
///
/// Mirrors the deterministic encoding contract used by
/// [`crate::identity::sign::canonical_cbor`] — map keys sorted
/// lexicographically (`BTreeMap` iteration order), `Option::None`
/// encoded as `Null`, integers in shortest-form. The same payload
/// hashes to the same bytes on every host so a downstream auditor can
/// re-derive the `payload_hash` from the four structured fields below.
///
/// Note that we deliberately do NOT include the rejected reflection's
/// `content` body in the payload — that would balloon the audit row
/// (and risk leaking PII into the chain). Title + source ids is the
/// provenance hook; the body is not the audit's job.
///
/// v0.7.0 L2-2 — when `peer_origin` is `Some`, the encoded payload
/// includes a `peer_origin` field naming the federation peer that
/// delivered the imported source memory whose depth drove the cap
/// breach. When `None` (purely local-source refusal) the field is
/// omitted so existing-row payload hashes are unchanged on the
/// pre-L2-2 codepath. The conditional-inclusion-vs-`Null` distinction
/// matters: a presence-encoded `Null` would silently mutate every
/// pre-L2-2 hash on every host the moment L2-2 ships, even where no
/// federation is configured.
///
/// # Errors
///
/// Returns the underlying CBOR encoder error if encoding fails — in
/// practice unreachable for the fixed-shape input above, surfaced as
/// a `Result` so callers don't have to choose between panicking and
/// silently logging an incomplete payload.
pub fn canonical_cbor_reflection_depth_exceeded(
    agent_id: &str,
    attempted: u32,
    cap: u32,
    namespace: &str,
    source_ids: &[String],
    proposed_title: &str,
    created_at: &str,
    peer_origin: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
    map.insert("agent_id", ciborium::Value::Text(agent_id.to_string()));
    map.insert("attempted", ciborium::Value::Integer(attempted.into()));
    map.insert("cap", ciborium::Value::Integer(cap.into()));
    map.insert(
        field_names::CREATED_AT,
        ciborium::Value::Text(created_at.to_string()),
    );
    map.insert("namespace", ciborium::Value::Text(namespace.to_string()));
    // v0.7.0 L2-2 — conditional inclusion preserves pre-L2-2 payload
    // hashes on the purely-local refusal path (no `peer_origin` key
    // present at all in the encoded map). Cross-peer refusals carry the
    // peer claim as a tamper-evident structured field.
    if let Some(peer) = peer_origin {
        map.insert(
            field_names::PEER_ORIGIN,
            ciborium::Value::Text(peer.to_string()),
        );
    }
    map.insert(
        "proposed_title",
        ciborium::Value::Text(proposed_title.to_string()),
    );
    map.insert(
        field_names::SOURCE_IDS,
        ciborium::Value::Array(
            source_ids
                .iter()
                .map(|s| ciborium::Value::Text(s.clone()))
                .collect(),
        ),
    );
    let entries: Vec<(ciborium::Value, ciborium::Value)> = map
        .into_iter()
        .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
        .collect();
    let value = ciborium::Value::Map(entries);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out)
        .context("CBOR encode reflection_depth_exceeded audit payload")?;
    Ok(out)
}

/// v0.7.0 recursive-learning Task 5/8 — append a
/// `reflection.depth_exceeded` row to `signed_events` for an in-flight
/// cap refusal.
///
/// Mirrors the [`invalidate_link`] audit-emit pattern: best-effort —
/// audit-write failure is logged via `tracing::warn!(target:
/// "signed_events", ...)` but does NOT crater the refusal path. The
/// refusal still propagates to the caller regardless of audit-write
/// success, because (a) the refusal already happened and (b) crashing
/// the legitimate caller for a substrate problem they cannot fix would
/// be worse than a missed audit row.
///
/// `attest_level` is `"unsigned"` because the substrate emits this row
/// itself (the caller did not sign it with their keypair). The
/// `signature` column is `None`. The `payload_hash` is SHA-256 over
/// the canonical-CBOR encoding of the structured fields, so a future
/// auditor can re-derive the same hash from any honest source of the
/// same fields.
pub(crate) fn emit_reflection_depth_exceeded_audit(
    conn: &Connection,
    agent_id: &str,
    attempted: u32,
    cap: u32,
    namespace: &str,
    source_ids: &[String],
    proposed_title: &str,
    peer_origin: Option<&str>,
) {
    let created_at = Utc::now().to_rfc3339();
    let cbor = match canonical_cbor_reflection_depth_exceeded(
        agent_id,
        attempted,
        cap,
        namespace,
        source_ids,
        proposed_title,
        &created_at,
        peer_origin,
    ) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(
                target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                agent_id, attempted, cap, namespace,
                "failed to encode canonical CBOR for reflection_depth_exceeded audit: {e}"
            );
            return;
        }
    };
    // v0.7.0 L2-2 — distinguish the audit row's `event_type` so
    // operators (and downstream tooling) can filter the cross-peer
    // refusal stream from the local-only stream without re-decoding
    // the CBOR payload. The two-variant `event_type` does not change
    // the audit-chain contract: payload_hash + signature + timestamp
    // semantics remain identical; only the textual label differs.
    let event_type = if peer_origin.is_some() {
        "reflection.depth_exceeded.cross_peer"
    } else {
        "reflection.depth_exceeded"
    };
    let event = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.to_string(),
        event_type: event_type.to_string(),
        payload_hash: crate::signed_events::payload_hash(&cbor),
        signature: None,
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        timestamp: created_at,
        ..crate::signed_events::SignedEvent::default()
    };
    if let Err(e) = crate::signed_events::append_signed_event(conn, &event) {
        tracing::warn!(
            target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
            agent_id, attempted, cap, namespace,
            "failed to append reflection_depth_exceeded audit row: {e}"
        );
    }
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — `tracing` target for decorrelation
/// advisories (shared with the curator visibility probe).
const DECORRELATION_ADVISORY_TARGET: &str = "reflection.decorrelation.advisory";

/// v0.9.0 §25.3 S2 (D3-021, #1767) — the write-time attested-model-family
/// decorrelation gate, run at the sqlite reflect chokepoint BETWEEN
/// validation/cap and the atomic insert.
///
/// Posture (compiled default ADVISORY at v1.0.0 — #1952 flipped Off->Advisory;
/// the postgres twin carries the matching "ADVISORY at v1.0.0" note):
/// - `off`: early return; the write is byte-identical. This is the ONLY
///   byte-identical posture — an UNSET env resolves to Advisory, not Off.
/// - `advisory` (default): WARN (`reflection.decorrelation.advisory`) ONLY on
///   an actual attested decorrelation signal (an attested monoculture, or a
///   partial below-floor attested corpus). A zero-attestation corpus — the
///   common deployment — is SILENT (no per-write WARN), then proceed.
/// - `enforce`: REFUSE **only on attested evidence** (attested rows
///   `>= MIN_REFLECTIONS_FLOOR` AND distinct attested families
///   `< quorum_n`) with a signed `reflection.decorrelation_refused` row;
///   a CLAIMED-only monoculture is advised, never refused (anti-theater).
///
/// The corpus is the reflection-kind memories in `target_namespace`, read
/// by a DIRECT namespace-scoped SQL query (never `recall`/`recall_hybrid`);
/// attested families are resolved via the S1 attested-read predicate
/// ([`crate::storage::model_attest::attested_family_of`]), so CLAIMED
/// rows contribute nothing to the distinct-family count.
pub(super) fn run_decorrelation_write_gate(
    conn: &Connection,
    target_namespace: &str,
    incoming_metadata: &serde_json::Value,
    agent_id: &str,
    proposed_title: &str,
    source_ids: &[String],
) -> std::result::Result<(), ReflectError> {
    use crate::curator::decorrelation_probe::{
        WriteGateAction, decorrelation_write_action, evaluate_write_quorum,
    };

    let mode = crate::config::reflect_decorrelation_mode();
    if !mode.is_active() {
        return Ok(()); // off → byte-identical (inertness pin).
    }
    let quorum_n = crate::config::reflect_decorrelation_quorum_n();

    // Empty-attestation short-circuit (M-THROUGHPUT): the write-gate can only
    // ever REFUSE/ADVISE on an ATTESTED-family signal, and `attested_family_of`
    // resolves a family ONLY from a `model_attestations` row. With that table
    // empty (the default posture), every row's attested lookup is `None`, so
    // `attested_rows == 0` and `decorrelation_write_action` returns `Proceed`
    // UNCONDITIONALLY (decorrelation_probe.rs — `InsufficientAttested { 0 } =>
    // Proceed`, silent, mode-independent). Skip the up-to-`LIST_MAX_LIMIT`
    // corpus scan + per-row JSON parse in that case — provably the same
    // observable outcome (a bare `Ok(())`, no advisory emitted) at O(1).
    let any_attested: bool = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM model_attestations)", [], |r| {
            r.get(0)
        })
        .map_err(|e| ReflectError::Database(e.to_string()))?;
    if !any_attested {
        return Ok(());
    }

    // #2028 — Full corpus size is an UNCAPPED `COUNT(*)`, distinct from the
    // bounded attested-candidate scan below. `total_reflections` only feeds the
    // advisory-message denominator ("N ATTESTED of M corpus"); it must reflect
    // the true corpus size, not the scan window.
    let total_reflections: usize = conn
        .query_row(
            "SELECT COUNT(*) FROM memories \
             WHERE namespace = ?1 AND memory_kind = 'reflection'",
            [target_namespace],
            |r| r.get::<_, i64>(0),
        )
        .map_err(|e| ReflectError::Database(e.to_string()))?
        .try_into()
        .unwrap_or(usize::MAX);

    // #2028 — Scan the ATTESTED-CANDIDATE set, NOT the whole corpus. Only a row
    // whose metadata carries the loader-observed attest marker can EVER resolve
    // an attested family (`model_attest::attested_family_candidate` requires
    // `model_family_attest = "loader_observed"` + a non-empty `model_family`),
    // so marker-filtering IS the security-correct population. The prior
    // unordered `LIMIT LIST_MAX_LIMIT` over the FULL corpus could push the
    // attested rows OUTSIDE the window whenever a namespace held more than
    // `LIST_MAX_LIMIT` CLAIMED reflections — undercounting `attested_rows` below
    // `MIN_REFLECTIONS_FLOOR` so an attested monoculture silently PROCEEDED
    // (`InsufficientAttested`) instead of being REFUSED under `enforce`. The
    // candidate set is naturally bounded by the attest-marked reflection count;
    // `LIST_MAX_LIMIT` still caps the hot-path scan and is security-safe here
    // (more candidates only push toward Refuse, never toward the bypass). The
    // per-row `attested_family_of` (SSOT) still applies the forgery gate
    // (stamp without a backing `model_attestations` row → CLAIMED).
    let attest_path = format!("$.{}", crate::identity::META_KEY_MODEL_FAMILY_ATTEST);
    let scan_limit = i64::try_from(crate::storage::LIST_MAX_LIMIT).unwrap_or(i64::MAX);
    let mut corpus_attested: Vec<String> = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT metadata FROM memories \
                 WHERE namespace = ?1 AND memory_kind = 'reflection' \
                   AND json_extract(metadata, ?2) = ?3 \
                 LIMIT ?4",
            )
            .map_err(|e| ReflectError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(
                (
                    target_namespace,
                    &attest_path,
                    crate::identity::ATTEST_MODEL_LOADER_OBSERVED,
                    scan_limit,
                ),
                |row| row.get::<_, String>(0),
            )
            .map_err(|e| ReflectError::Database(e.to_string()))?;
        for r in rows {
            let raw = r.map_err(|e| ReflectError::Database(e.to_string()))?;
            let meta: serde_json::Value =
                serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null);
            if let Some(fam) = crate::storage::model_attest::attested_family_of(conn, &meta)
                .map_err(|e| ReflectError::Database(e.to_string()))?
            {
                corpus_attested.push(fam);
            }
        }
    }

    let incoming = crate::storage::model_attest::attested_family_of(conn, incoming_metadata)
        .map_err(|e| ReflectError::Database(e.to_string()))?;
    let outcome = evaluate_write_quorum(&corpus_attested, incoming.as_deref(), quorum_n);

    match decorrelation_write_action(mode, &outcome, quorum_n, total_reflections) {
        WriteGateAction::Proceed => Ok(()),
        WriteGateAction::Advise(detail) => {
            tracing::warn!(target: DECORRELATION_ADVISORY_TARGET, namespace = %target_namespace, "{detail}");
            Ok(())
        }
        WriteGateAction::Refuse {
            distinct_attested_families,
            attested_rows,
        } => {
            emit_reflection_decorrelation_refused_audit(
                conn,
                agent_id,
                target_namespace,
                distinct_attested_families,
                attested_rows,
                quorum_n,
                proposed_title,
                source_ids,
            );
            Err(ReflectError::DecorrelationRefused {
                distinct_attested_families,
                attested_rows,
                quorum_n,
                namespace: target_namespace.to_string(),
            })
        }
    }
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — canonical-CBOR encoding of the
/// `reflection.decorrelation_refused` audit payload. Same deterministic
/// `BTreeMap`-keyed discipline as
/// [`canonical_cbor_reflection_depth_exceeded`], so an auditor can
/// re-derive `payload_hash` from the structured fields. No content body
/// (title + source ids are the provenance hook).
///
/// # Errors
/// Returns the CBOR encoder error (unreachable for the fixed shape).
pub fn canonical_cbor_reflection_decorrelation_refused(
    agent_id: &str,
    namespace: &str,
    distinct_attested_families: u64,
    attested_rows: u64,
    quorum_n: u64,
    source_ids: &[String],
    proposed_title: &str,
    created_at: &str,
) -> anyhow::Result<Vec<u8>> {
    use std::collections::BTreeMap;
    let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
    map.insert("agent_id", ciborium::Value::Text(agent_id.to_string()));
    map.insert(
        "attested_rows",
        ciborium::Value::Integer(attested_rows.into()),
    );
    map.insert(
        field_names::CREATED_AT,
        ciborium::Value::Text(created_at.to_string()),
    );
    map.insert(
        "distinct_attested_families",
        ciborium::Value::Integer(distinct_attested_families.into()),
    );
    map.insert("namespace", ciborium::Value::Text(namespace.to_string()));
    map.insert(
        "proposed_title",
        ciborium::Value::Text(proposed_title.to_string()),
    );
    map.insert("quorum_n", ciborium::Value::Integer(quorum_n.into()));
    map.insert(
        field_names::SOURCE_IDS,
        ciborium::Value::Array(
            source_ids
                .iter()
                .map(|s| ciborium::Value::Text(s.clone()))
                .collect(),
        ),
    );
    let entries: Vec<(ciborium::Value, ciborium::Value)> = map
        .into_iter()
        .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
        .collect();
    let value = ciborium::Value::Map(entries);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    ciborium::ser::into_writer(&value, &mut out)
        .context("CBOR encode reflection_decorrelation_refused audit payload")?;
    Ok(out)
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — append a signed
/// `reflection.decorrelation_refused` row to `signed_events`. Best-effort
/// (mirrors [`emit_reflection_depth_exceeded_audit`]): audit-write
/// failure is logged but does NOT crater the refusal path.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_reflection_decorrelation_refused_audit(
    conn: &Connection,
    agent_id: &str,
    namespace: &str,
    distinct_attested_families: usize,
    attested_rows: usize,
    quorum_n: usize,
    proposed_title: &str,
    source_ids: &[String],
) {
    let created_at = Utc::now().to_rfc3339();
    let cbor = match canonical_cbor_reflection_decorrelation_refused(
        agent_id,
        namespace,
        distinct_attested_families as u64,
        attested_rows as u64,
        quorum_n as u64,
        source_ids,
        proposed_title,
        &created_at,
    ) {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(
                target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
                agent_id, namespace,
                "failed to encode canonical CBOR for reflection_decorrelation_refused audit: {e}"
            );
            return;
        }
    };
    let event = crate::signed_events::SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.to_string(),
        event_type: crate::signed_events::event_types::REFLECTION_DECORRELATION_REFUSED.to_string(),
        payload_hash: crate::signed_events::payload_hash(&cbor),
        signature: None,
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        timestamp: created_at,
        ..crate::signed_events::SignedEvent::default()
    };
    if let Err(e) = crate::signed_events::append_signed_event(conn, &event) {
        tracing::warn!(
            target: crate::signed_events::SIGNED_EVENTS_TRACE_TARGET,
            agent_id, namespace,
            "failed to append reflection_decorrelation_refused audit row: {e}"
        );
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_verify` handler.

use crate::models::field_names;
use crate::param_names;
use crate::tool_schema::McpTool;
use crate::{db, validate};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

// --- D1.4 (#985): per-tool McpTool impl for `memory_verify` (graph family) ---

/// v0.7.0 #972 D1.4 (#985) — request body for `memory_verify`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct VerifyRequest {
    /// Composite id 'source_id--relation-->target_id'.
    #[serde(default)]
    pub link_id: Option<String>,

    /// Required when link_id omitted.
    #[serde(default)]
    pub source_id: Option<String>,

    /// Required when link_id omitted.
    #[serde(default)]
    pub target_id: Option<String>,

    /// Default related_to.
    #[serde(default)]
    pub relation: Option<String>,
}

/// v0.7.0 #972 D1.4 (#985) — `McpTool` impl for `memory_verify`.
#[allow(dead_code)]
pub struct VerifyTool;

impl McpTool for VerifyTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_VERIFY
    }
    fn description() -> &'static str {
        "Re-verify a stored memory_links row's Ed25519 signature on demand."
    }
    fn docs() -> &'static str {
        "H4: re-verify link signature. Returns {signature_verified, attest_level, signed_by, signed_at}. Pass link_id composite ('source--relation-->target') or explicit triple."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<VerifyRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Graph.name()
    }
}

/// v0.7 H4 — `memory_verify` MCP tool handler.
///
/// Looks up the named link by composite PK, re-derives the canonical
/// CBOR payload via [`crate::identity::sign::canonical_cbor`], looks up
/// the `observed_by` public key via
/// [`crate::identity::verify::lookup_peer_public_key`], and re-checks
/// the stored signature with [`crate::identity::verify::verify`].
///
/// Wire shape (always returned, even on the unsigned path):
///
/// ```json
/// {
///   "signature_verified": bool,
///   "attest_level": "unsigned" | "self_signed" | "peer_attested",
///   //   ^ the STORED level; on a failed re-verify it is preserved
///   //     (#3021) so tamper evidence is not erased. Trust
///   //     `signature_verified`, never `attest_level`, for the verdict.
///   "signed_by": <observed_by string or null>,
///   "signed_at": <valid_from string or null>
/// }
/// ```
///
/// `signed_by` and `signed_at` are sourced from the `observed_by` and
/// `valid_from` columns respectively — the same columns the H2/H3
/// signature commits to. They are returned `null` on the unsigned path
/// so callers can drop them without a None-check.
///
/// `pub` so the H4 integration test in `tests/memory_verify.rs` can
/// drive the handler directly without standing up the JSON-RPC
/// envelope or spawning the daemon binary. Other handlers in this
/// module stay private because the dispatcher is their sole caller.
///
/// # Errors
///
/// Returned as plain error strings. #3171 — the previous claim that the
/// dispatcher wraps these as JSON-RPC `-32602 invalid params` was FALSE:
/// per the MCP 2025-03-26 tool-result convention (documented on
/// `crate::tools::atomise`), a handler-level error collapses to a
/// SUCCESSFUL JSON-RPC result carrying `isError: true` and a text body.
/// `-32602`/`-32601` are reserved for envelope-level faults (unknown tool,
/// malformed request), never for a handler refusal — a client that
/// switches on the JSON-RPC error code would never see these. Causes:
/// - missing required arguments (no `link_id` and no
///   `source_id`+`target_id`)
/// - `link_id` shape doesn't match the composite form
/// - link tuple does not exist in `memory_links`
pub fn handle_verify(
    conn: &rusqlite::Connection,
    params: &Value,
    caller: Option<&str>,
) -> Result<Value, String> {
    // Two callable shapes:
    //   1. link_id="<src>--<rel>-->\<dst>"
    //   2. source_id=… target_id=… [relation="related_to"]
    let (source_id, target_id, relation): (String, String, String) =
        if let Some(lid) = params.get(param_names::LINK_ID).and_then(Value::as_str) {
            super::link::parse_link_id(lid).ok_or_else(|| {
                format!(
                    "link_id '{lid}' is not in the expected form \
                         'source_id--relation-->target_id'"
                )
            })?
        } else {
            let src = params
                .get(param_names::SOURCE_ID)
                .and_then(Value::as_str)
                .ok_or(crate::errors::msg::MEMORY_VERIFY_ARGS_REQUIRED)?;
            let dst = params
                .get(param_names::TARGET_ID)
                .and_then(Value::as_str)
                .ok_or(crate::errors::msg::MEMORY_VERIFY_ARGS_REQUIRED)?;
            let rel = params
                .get(param_names::RELATION)
                .and_then(Value::as_str)
                .unwrap_or(crate::models::MemoryLinkRelation::RelatedTo.as_str());
            (src.to_string(), dst.to_string(), rel.to_string())
        };

    // Validate the IDs / relation through the same gate `memory_link`
    // uses on the write path — keeps the verify surface from being a
    // back-door past the validator.
    validate::RequestValidator::validate_link_triple(&source_id, &target_id, &relation)
        .map_err(|e| e.to_string())?;

    // v1.0.0 #3601 — BOTH endpoints must be readable by the caller BEFORE the
    // link is looked up: otherwise `link not found` vs a verdict confirms the
    // existence of an edge between rows the caller cannot read, and the
    // verdict discloses `observed_by` / attest facts. A hidden endpoint
    // answers the SAME not-found text a missing link does (no existence
    // oracle). The predicate names the row's OWN namespace (the #3549
    // read-funnel contract); an unfetchable row is HIDDEN (fail closed).
    // The endpoints are read UNFILTERED (`get_any`, the #3270 authz-read
    // rule): a link whose endpoint is tombstoned / contaminated was
    // verifiable before #3601 and stays verifiable for a caller who may read
    // the row — the gate decides scope, never lifecycle disclosure.
    let link_not_found = || format!("link not found: ({source_id}, {relation}, {target_id})");
    let mut endpoint_mems: Vec<crate::models::Memory> = Vec::with_capacity(2);
    for id in [source_id.as_str(), target_id.as_str()] {
        match db::get_any(conn, id) {
            Ok(Some(mem))
                if crate::visibility::is_readable_on_query(
                    &mem,
                    caller,
                    Some(mem.namespace.as_str()),
                ) =>
            {
                endpoint_mems.push(mem);
            }
            _ => return Err(link_not_found()),
        }
    }

    let record = db::get_link_for_verify(conn, &source_id, &target_id, &relation)
        .map_err(|e| crate::error_text::mcp_foreign_err("get_link_for_verify", e))?
        .ok_or_else(link_not_found)?;

    // Decision matrix mirrors `decide_attest_level` from the H3 tests:
    //   - signature is None → unsigned, signature_verified=false
    //   - signature is Some + observed_by is None → unsigned (no claim
    //     to verify against)
    //   - signature is Some + observed_by is Some + no enrolled
    //     pubkey on this host → return the column's stored attest_level
    //     (which the inbound path already wrote as either "unsigned" on
    //     enrolled-but-tampered, or whatever it landed as) but report
    //     `signature_verified = false` because *we* cannot verify
    //     without the public key.
    //   - signature is Some + observed_by is Some + pubkey enrolled →
    //     verify and report the actual outcome. We deliberately recheck
    //     here even when the column already says "self_signed" or
    //     "peer_attested": the whole point of `memory_verify` is on-
    //     demand re-validation, not a stored-flag readback. On a verify
    //     FAILURE (#3021) the STORED level is preserved — the row is
    //     "signed and INVALID", not "never signed"; only
    //     `signature_verified` carries the verdict.
    let stored_attest = record
        .attest_level
        .as_deref()
        .and_then(crate::models::AttestLevel::from_str)
        .unwrap_or(crate::models::AttestLevel::Unsigned);

    let (verified, attest_out): (bool, crate::models::AttestLevel) =
        match (record.signature.as_deref(), record.observed_by.as_deref()) {
            (None, _) | (_, None) => (false, crate::models::AttestLevel::Unsigned),
            (Some(sig_bytes), Some(observed_by)) => {
                let signable_v2 = crate::identity::sign::SignableLinkV2 {
                    v1: crate::identity::sign::SignableLink {
                        src_id: &record.source_id,
                        dst_id: &record.target_id,
                        relation: &record.relation,
                        observed_by: Some(observed_by),
                        created_at: record.created_at.as_deref(),
                        valid_from: record.valid_from.as_deref(),
                        valid_until: record.valid_until.as_deref(),
                    },
                    source_cid: record.source_cid.as_deref(),
                    target_cid: record.target_cid.as_deref(),
                };
                let at_ts = record
                    .created_at
                    .as_deref()
                    .and_then(crate::identity::verify::parse_rfc3339_unix_secs);
                let pubkeys = db::lookup_verifying_keys_at_sqlite(conn, observed_by, at_ts)
                    .map_err(|e| {
                        crate::error_text::mcp_foreign_err("lookup_verifying_keys_at_sqlite", e)
                    })?;
                if pubkeys.is_empty() {
                    // Signature is present but we can't look up the
                    // pubkey on this host — surface as not-verified.
                    // Keep the stored attest_level so callers can see
                    // what the inbound path originally decided.
                    (false, stored_attest)
                } else {
                    let ok = crate::identity::verify::verify_link_v2_with_any_key(
                        &pubkeys,
                        &signable_v2,
                        sig_bytes,
                    )
                    .is_ok();
                    if ok {
                        // On a successful re-verify, prefer the stored
                        // attest_level — it distinguishes self_signed
                        // (this host wrote+signed) from peer_attested
                        // (a peer signed and we accepted on inbound).
                        // If the column drifted to None on a very old
                        // row, fall back to PeerAttested (the only
                        // attestation we can re-derive without
                        // knowing whether the signing key is our own).
                        let level = match stored_attest {
                            crate::models::AttestLevel::Unsigned => {
                                crate::models::AttestLevel::PeerAttested
                            }
                            other => other,
                        };
                        (true, level)
                    } else {
                        // #3021 — a FORGED signature must NOT be relabelled
                        // `unsigned`. Collapsing "signature present but
                        // INVALID" into "never signed" ERASES the tamper
                        // evidence: an auditor sweeping
                        // `attest_level != 'unsigned'` for signed edges to
                        // re-check would skip exactly the forged rows. Report
                        // the STORED level (what the inbound path recorded)
                        // alongside `signature_verified: false` — the same
                        // posture the adjacent pubkey-not-found arm already
                        // takes. `signed_by` / `signed_at` stay `null`
                        // because nothing was proven.
                        (false, stored_attest)
                    }
                }
            }
        };

    let signed_by: Value = if verified {
        record
            .observed_by
            .as_deref()
            .map_or(Value::Null, |s| Value::String(s.to_string()))
    } else {
        Value::Null
    };
    let signed_at: Value = if verified {
        record
            .valid_from
            .as_deref()
            .map_or(Value::Null, |s| Value::String(s.to_string()))
    } else {
        Value::Null
    };

    let mut out = json!({
        (field_names::SIGNATURE_VERIFIED): verified,
        (field_names::ATTEST_LEVEL): attest_out.as_str(),
        "signed_by": signed_by,
        "signed_at": signed_at,
    });
    // v1.1.0 (#10835) — surface triggered / stale falsifier signals on the
    // verified link's readable endpoints (strictly additive: omitted when 0).
    if let (Some(src_mem), Some(dst_mem)) = (endpoint_mems.first(), endpoint_mems.get(1)) {
        let mut combined_falsifiers =
            Vec::with_capacity(src_mem.falsifiers.len() + dst_mem.falsifiers.len());
        combined_falsifiers.extend_from_slice(&src_mem.falsifiers);
        combined_falsifiers.extend_from_slice(&dst_mem.falsifiers);
        if !combined_falsifiers.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            let live_refs = crate::models::resolve_live_source_refs(&combined_falsifiers);
            crate::models::attach_falsifier_signals(obj, &combined_falsifiers, &live_refs);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod d1_4_985_tests {
    //! D1.4 (#985) — schema-parity for `memory_verify`.
    use super::*;
    use crate::d1_4_985_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn memory_verify_parity_985() {
        let derived = derived_props_for::<VerifyRequest>();
        assert_property_set_parity("memory_verify", &derived);
        assert_descriptions_match("memory_verify", &derived);
    }

    #[test]
    fn memory_verify_tool_metadata_985() {
        assert_eq!(VerifyTool::name(), "memory_verify");
        assert_eq!(VerifyTool::family(), "graph");
    }
}

#[cfg(test)]
mod authority_gate_3601_tests {
    //! v1.0.0 #3601 — DENIED / ALLOWED matrix for the `memory_verify` read
    //! gate: a triple between another owner's private rows answers the SAME
    //! `link not found` text a missing link does; the owner gets a verdict.
    use super::*;
    use crate::models::{Memory, Tier};
    use crate::storage as db;

    fn fresh_conn() -> rusqlite::Connection {
        db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    fn private_mem(title: &str, owner: &str) -> Memory {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "test".to_string(),
            title: title.to_string(),
            content: format!("body {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": owner, "scope": "private"}),
            reflection_depth: 0,
            memory_kind: crate::models::MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        }
    }

    fn seed_linked_pair(conn: &rusqlite::Connection, owner: &str) -> (String, String) {
        let src = db::insert(conn, &private_mem("src", owner)).unwrap();
        let dst = db::insert(conn, &private_mem("dst", owner)).unwrap();
        db::create_link(conn, &src, &dst, "related_to").unwrap();
        (src, dst)
    }

    #[test]
    fn foreign_owner_private_triple_is_link_not_found_for_another_caller_3601() {
        let conn = fresh_conn();
        let (src, dst) = seed_linked_pair(&conn, "ai:alice");
        let err = handle_verify(
            &conn,
            &json!({"source_id": src, "target_id": dst}),
            Some("ai:bob"),
        )
        .unwrap_err();
        assert_eq!(
            err,
            format!("link not found: ({src}, related_to, {dst})"),
            "byte-identical to the missing-link text (no existence oracle)"
        );
    }

    #[test]
    fn owner_gets_a_verdict_on_their_own_link_3601() {
        let conn = fresh_conn();
        let (src, dst) = seed_linked_pair(&conn, "ai:alice");
        let out = handle_verify(
            &conn,
            &json!({"source_id": src, "target_id": dst}),
            Some("ai:alice"),
        )
        .expect("owner reads the verdict");
        assert_eq!(out["signature_verified"], false, "unsigned link: {out}");
        assert_eq!(out["attest_level"], "unsigned");
    }
}

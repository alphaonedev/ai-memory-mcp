// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Canonical rule serialization and strict Ed25519 signature verification (L1-6).

use super::types::Rule;
use crate::models::field_names;
use anyhow::{Context, Result};

/// Canonical byte encoding of a rule for signature input. Stable
/// across versions: the field order is fixed; the wire format is
/// `serde_json` compact (no whitespace). A future signature-format
/// migration recomputes the bytes via a different canonicalizer
/// without touching the CLI call sites.
///
/// # Note on `enabled`
///
/// This historical helper (used by `ai-memory rules add --sign`)
/// does NOT include `enabled` in the canonical payload — it pre-dates
/// the L1-6 bypass-prevention design. Use
/// [`canonical_bytes_for_signing`] for L1-6 sign + verify call sites;
/// that variant commits to `enabled` so direct
/// `UPDATE governance_rules SET enabled = 1` after signing fails
/// verification at load time.
///
/// # Errors
///
/// Propagates `serde_json` encoding errors.
pub fn canonical_bytes(rule: &Rule) -> Result<Vec<u8>> {
    let canonical = serde_json::json!({
        "id": rule.id,
        "kind": rule.kind,
        "matcher": rule.matcher,
        "severity": rule.severity,
        "reason": rule.reason,
        "namespace": rule.namespace,
        (field_names::CREATED_BY): rule.created_by,
        (field_names::CREATED_AT): rule.created_at,
    });
    serde_json::to_vec(&canonical).context("rules_store::canonical_bytes: serialize")
}

/// v0.7.0 L1-6 — canonical byte encoding for the substrate-rules
/// signing pipeline. Commits to the same row fields as
/// [`canonical_bytes`] PLUS `enabled`. The latter is the
/// bypass-prevention property: a direct
/// `UPDATE governance_rules SET enabled = 1` between sign and load
/// changes the canonical bytes → the recorded signature no longer
/// verifies → the rule is skipped at enforcement time
/// (no panic, audit-row logged at `error!`).
///
/// `created_at` is intentionally OMITTED so a re-signing pass (idempotent
/// `ai-memory rules sign-seed` invocations) produces the same bytes
/// regardless of whether the operator re-ran the migration that seeded
/// `created_at = 0`. The signed property is "what the rule does", not
/// "when the seed row landed". A future rotation-policy verb can layer
/// timestamp commitments on top without changing this primitive.
///
/// # NSA CSI MCP Security mapping
///
/// Addresses **NSA recommendation (e) Sign and verify MCP messages** and
/// **NSA concern (b) Insecure context or data serialization** per the
/// NSA Cybersecurity Information document on MCP security
/// (U/OO/6030316-26 \| PP-26-1834, May 2026, Version 1.0). The canonical
/// bytes discipline is the substrate's primary cryptographic-integrity
/// primitive — every signed governance rule traces back to this
/// function. The mapping is documented in
/// [`docs/compliance/nsa-csi-mcp.html`](../../docs/compliance/nsa-csi-mcp.html)
/// §3.2 (NSA concern b) and §4.5 (NSA recommendation e); the
/// capability inventory anchor is `form_7_canonical_bytes_signing` in
/// [`docs/compliance/_inventory/v1.0.0-capabilities.json`](../../docs/compliance/_inventory/v1.0.0-capabilities.json).
///
/// # Errors
///
/// Propagates `serde_json` encoding errors.
pub fn canonical_bytes_for_signing(rule: &Rule) -> Result<Vec<u8>> {
    // v1.1.0 (#10837) — injective extension: omit `"pinned"` when `false` so
    // all pre-v110 signed rules keep identical verification bytes, and ALWAYS
    // commit `"pinned": true` when `pinned == true` so an attacker flipping
    // `UPDATE governance_rules SET pinned = 1` in SQL invalidates the signature.
    let mut map = serde_json::Map::new();
    map.insert("id".to_string(), serde_json::json!(rule.id));
    map.insert("kind".to_string(), serde_json::json!(rule.kind));
    map.insert("matcher".to_string(), serde_json::json!(rule.matcher));
    map.insert("severity".to_string(), serde_json::json!(rule.severity));
    map.insert("reason".to_string(), serde_json::json!(rule.reason));
    map.insert("namespace".to_string(), serde_json::json!(rule.namespace));
    map.insert(
        field_names::CREATED_BY.to_string(),
        serde_json::json!(rule.created_by),
    );
    map.insert("enabled".to_string(), serde_json::json!(rule.enabled));
    if rule.pinned {
        map.insert(field_names::PINNED.to_string(), serde_json::json!(true));
    }
    serde_json::to_vec(&serde_json::Value::Object(map))
        .context("rules_store::canonical_bytes_for_signing: serialize")
}

/// v1.1.0 (#10837) — fail-closed check for `operator_verified` on pinned rules
/// surfaced by `memory_session_start`. Returns `true` ONLY when an operator
/// public key is configured, `attest_level == "operator_signed"`, and the
/// strict Ed25519 signature verifies over [`canonical_bytes_for_signing`].
#[must_use]
pub fn rule_is_operator_verified(
    rule: &Rule,
    operator_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> bool {
    let Some(pk) = operator_pubkey else {
        return false;
    };
    rule.attest_level == super::types::ATTEST_OPERATOR_SIGNED
        && verify_rule_signature(rule, pk).is_ok()
}

/// v0.7.0 L1-6 — verify the operator signature recorded on `rule`
/// against `operator_pubkey`. Returns `Ok(())` when the signature is
/// present, well-formed, and verifies against
/// [`canonical_bytes_for_signing`] of the row.
///
/// # Errors
///
/// - Returns a `SignatureError` when `rule.signature` is absent.
/// - Returns a `SignatureError` when the signature is not 64 bytes.
/// - Returns a `SignatureError` when the Ed25519 verify call fails
///   (tampered row, wrong operator key, or post-signing direct SQL
///   mutation — which is exactly the bypass attempt this catches).
pub fn verify_rule_signature(
    rule: &Rule,
    operator_pubkey: &ed25519_dalek::VerifyingKey,
) -> Result<(), ed25519_dalek::SignatureError> {
    use ed25519_dalek::Signature;

    let Some(sig_bytes) = rule.signature.as_ref() else {
        return Err(ed25519_dalek::SignatureError::new());
    };
    if sig_bytes.len() != ed25519_dalek::SIGNATURE_LENGTH {
        return Err(ed25519_dalek::SignatureError::new());
    }
    let mut sig_arr = [0u8; ed25519_dalek::SIGNATURE_LENGTH];
    sig_arr.copy_from_slice(sig_bytes);
    let signature = Signature::from_bytes(&sig_arr);
    // canonical_bytes_for_signing can only fail on a serde_json
    // internal error, which does not happen for the field shapes
    // here. Map any such failure to a verification error rather than
    // a panic — the caller is in the load-time enforcement path and
    // must NOT crash the daemon.
    let canonical =
        canonical_bytes_for_signing(rule).map_err(|_| ed25519_dalek::SignatureError::new())?;
    // #1898 — verify_strict (not the malleable `Verifier::verify`) so this
    // load-time rule-signature gate rejects non-canonical / small-order
    // Ed25519 signatures exactly like every other verifier in the
    // substrate (identity::verify, governance::capability, forensic
    // bundle). Using the non-strict path here made the single most
    // security-critical governance verifier the odd one out and weakened
    // non-repudiation (two distinct-but-valid signatures over the same
    // canonical bytes). `verify_strict` is an inherent method on
    // `VerifyingKey`, so the `Verifier` trait import is no longer needed.
    operator_pubkey.verify_strict(&canonical, &signature)
}

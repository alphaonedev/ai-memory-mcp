// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for canonical signing bytes, Ed25519 verification, and L1-6 gating.

use super::tests::{make_rule, signed_rule};
use super::*;

#[test]
fn canonical_bytes_excludes_signature_fields() {
    let mut rule = make_rule("R1", "bash", true);
    rule.signature = Some(vec![9, 9, 9]);
    rule.attest_level = "operator_signed".to_string();
    let bytes = canonical_bytes(&rule).unwrap();
    let s = std::str::from_utf8(&bytes).unwrap();
    // The signature itself must NOT appear in the canonical
    // input (otherwise we'd be signing the signature).
    assert!(!s.contains("signature"));
    assert!(!s.contains("attest_level"));
    assert!(s.contains("\"id\":\"R1\""));
    assert!(s.contains("\"kind\":\"bash\""));
}

#[test]
fn rule_serde_roundtrip() {
    let rule = make_rule("R1", "bash", true);
    let v = serde_json::to_value(&rule).unwrap();
    let back: Rule = serde_json::from_value(v).unwrap();
    assert_eq!(back, rule);
}

// -----------------------------------------------------------------
// L1-6 — canonical_bytes_for_signing + verify_rule_signature
// -----------------------------------------------------------------

#[test]
fn canonical_bytes_for_signing_includes_enabled() {
    let mut rule = make_rule("R1", "bash", true);
    let bytes_enabled = canonical_bytes_for_signing(&rule).unwrap();
    rule.enabled = false;
    let bytes_disabled = canonical_bytes_for_signing(&rule).unwrap();
    assert_ne!(
        bytes_enabled, bytes_disabled,
        "flipping `enabled` must change canonical bytes"
    );
    // Both encodings must literally contain the `"enabled"` field.
    for b in [&bytes_enabled, &bytes_disabled] {
        let s = std::str::from_utf8(b).unwrap();
        assert!(s.contains("\"enabled\""), "missing enabled in: {s}");
    }
}

#[test]
fn canonical_bytes_for_signing_excludes_signature_and_attest_level() {
    let mut rule = make_rule("R1", "bash", true);
    rule.signature = Some(vec![1, 2, 3, 4]);
    rule.attest_level = "operator_signed".to_string();
    let bytes = canonical_bytes_for_signing(&rule).unwrap();
    let s = std::str::from_utf8(&bytes).unwrap();
    assert!(!s.contains("signature"), "got: {s}");
    assert!(!s.contains("attest_level"), "got: {s}");
    // created_at is also excluded so a re-sign on the same row
    // (even after a migration replay that wrote a fresh `now()`
    // timestamp) produces stable bytes.
    assert!(!s.contains("created_at"), "got: {s}");
}

#[test]
fn verify_rule_signature_round_trips_under_correct_key() {
    use ed25519_dalek::Signer;
    let mut rule = make_rule("R1", "bash", false);
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let verifying = signing.verifying_key();
    let canonical = canonical_bytes_for_signing(&rule).unwrap();
    let sig = signing.sign(&canonical);
    rule.signature = Some(sig.to_bytes().to_vec());
    assert!(verify_rule_signature(&rule, &verifying).is_ok());
}

#[test]
fn verify_rule_signature_rejects_corrupted_signature_1898() {
    use ed25519_dalek::Signer;
    let mut rule = make_rule("R1", "bash", false);
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let verifying = signing.verifying_key();
    let canonical = canonical_bytes_for_signing(&rule).unwrap();
    let sig = signing.sign(&canonical);
    let mut sig_bytes = sig.to_bytes().to_vec();
    // #1898 — corrupt the SIGNATURE itself (not the payload): flip a
    // bit in the S-scalar half. The strict gate (`verify_strict`) must
    // reject a signature that does not canonically verify over the
    // row's canonical bytes, matching every other Ed25519 verifier in
    // the substrate. Length stays 64 so this exercises the verify path,
    // not the length guard.
    sig_bytes[40] ^= 0x01;
    rule.signature = Some(sig_bytes);
    assert!(
        verify_rule_signature(&rule, &verifying).is_err(),
        "a corrupted signature must not verify under the strict gate"
    );
}

#[test]
fn verify_rule_signature_fails_on_enabled_flip() {
    use ed25519_dalek::Signer;
    let mut rule = make_rule("R1", "bash", false);
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let verifying = signing.verifying_key();
    let canonical = canonical_bytes_for_signing(&rule).unwrap();
    let sig = signing.sign(&canonical);
    rule.signature = Some(sig.to_bytes().to_vec());
    // Now flip `enabled` after signing — verify must fail.
    rule.enabled = true;
    assert!(
        verify_rule_signature(&rule, &verifying).is_err(),
        "signature must not verify after `enabled` flip"
    );
}

#[test]
fn verify_rule_signature_fails_on_matcher_tamper() {
    use ed25519_dalek::Signer;
    let mut rule = make_rule("R1", "bash", false);
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let verifying = signing.verifying_key();
    let canonical = canonical_bytes_for_signing(&rule).unwrap();
    let sig = signing.sign(&canonical);
    rule.signature = Some(sig.to_bytes().to_vec());
    // Tamper with matcher.
    rule.matcher = r#"{"k":"tampered"}"#.to_string();
    assert!(verify_rule_signature(&rule, &verifying).is_err());
}

#[test]
fn verify_rule_signature_fails_under_wrong_key() {
    use ed25519_dalek::Signer;
    let mut rule = make_rule("R1", "bash", false);
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let other = ed25519_dalek::SigningKey::generate(&mut csprng);
    let canonical = canonical_bytes_for_signing(&rule).unwrap();
    let sig = signing.sign(&canonical);
    rule.signature = Some(sig.to_bytes().to_vec());
    // Verify under the wrong public key.
    assert!(verify_rule_signature(&rule, &other.verifying_key()).is_err());
}

#[test]
fn verify_rule_signature_fails_on_missing_signature() {
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let rule = make_rule("R1", "bash", false);
    assert!(rule.signature.is_none());
    assert!(verify_rule_signature(&rule, &signing.verifying_key()).is_err());
}

#[test]
fn verify_rule_signature_fails_on_wrong_length_signature() {
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let mut rule = make_rule("R1", "bash", false);
    rule.signature = Some(vec![0u8; 8]); // not 64
    assert!(verify_rule_signature(&rule, &signing.verifying_key()).is_err());
}

// -----------------------------------------------------------------
// L1-6 — enforced_rule_passes
// -----------------------------------------------------------------

#[test]
fn enforced_rule_passes_when_no_pubkey_configured() {
    // Pre-L1-6 compat: every enabled rule passes through when no
    // operator pubkey is configured.
    let rule = make_rule("R1", "bash", true);
    assert!(enforced_rule_passes(&rule, None));
    // Even a row marked operator_signed but without a real
    // signature passes through when there is no key to verify
    // against — the substrate is in pre-L1-6 mode.
    let mut signed_ish = make_rule("R2", "bash", true);
    signed_ish.attest_level = "operator_signed".to_string();
    assert!(enforced_rule_passes(&signed_ish, None));
}

#[test]
fn enforced_rule_passes_signed_under_correct_key() {
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let pk = signing.verifying_key();
    let rule = signed_rule("R1", false, &signing);
    assert!(enforced_rule_passes(&rule, Some(&pk)));
}

#[test]
fn enforced_rule_passes_rejects_tampered_signed_row() {
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let pk = signing.verifying_key();
    let mut rule = signed_rule("R1", false, &signing);
    // Direct enabled-flip bypass attempt — sig no longer verifies.
    rule.enabled = true;
    assert!(!enforced_rule_passes(&rule, Some(&pk)));
}

#[test]
fn enforced_rule_passes_rejects_unsigned_with_pubkey_configured() {
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let pk = signing.verifying_key();
    let rule = make_rule("R1", "bash", true); // attest_level = unsigned
    assert!(!enforced_rule_passes(&rule, Some(&pk)));
}

// -----------------------------------------------------------------
// v1.0.0 #3430 — enforcement_state / set_enabled fail-closed
// -----------------------------------------------------------------

#[test]
fn enforcement_state_names_every_reason_a_rule_is_dead_3430() {
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let pk = signing.verifying_key();

    // Disabled dominates: the SQL filter never loads the row.
    let disabled = signed_rule("R1", false, &signing);
    assert_eq!(
        enforcement_state(&disabled, Some(&pk)),
        RuleEnforcement::Disabled
    );
    assert!(!enforcement_state(&disabled, Some(&pk)).is_enforced());

    // Enabled + signature over the post-state: enforced.
    let enabled = signed_rule("R1", true, &signing);
    assert_eq!(
        enforcement_state(&enabled, Some(&pk)),
        RuleEnforcement::Enforced
    );
    assert!(enforcement_state(&enabled, Some(&pk)).is_enforced());

    // THE #3430 SHAPE: signed while disabled, then `enabled` flipped
    // underneath the signature. The raw column says on; the engine
    // drops it.
    let mut flipped = signed_rule("R1", false, &signing);
    flipped.enabled = true;
    assert_eq!(
        enforcement_state(&flipped, Some(&pk)),
        RuleEnforcement::SkippedSignatureInvalid
    );

    // Enabled + unsigned under a resolved pubkey.
    let unsigned = make_rule("R1", "bash", true);
    assert_eq!(
        enforcement_state(&unsigned, Some(&pk)),
        RuleEnforcement::SkippedUnsigned
    );

    // Pre-L1-6 posture: no pubkey resolved, enabled rows enforce.
    assert_eq!(
        enforcement_state(&unsigned, None),
        RuleEnforcement::Enforced
    );

    // Stable wire tokens (projected by `rules list`, MCP
    // `memory_rule_list`, doctor and install-defaults).
    assert_eq!(RuleEnforcement::Disabled.as_str(), "disabled");
    assert_eq!(RuleEnforcement::Enforced.as_str(), "enforced");
    assert_eq!(
        RuleEnforcement::SkippedUnsigned.as_str(),
        "skipped_unsigned"
    );
    assert_eq!(
        RuleEnforcement::SkippedSignatureInvalid.as_str(),
        "skipped_signature_invalid"
    );
    assert_eq!(RuleEnforcement::Enforced.to_string(), "enforced");
}

#[test]
fn enforced_rule_passes_rejects_signed_under_wrong_key() {
    let mut csprng = rand_core::OsRng;
    let signing = ed25519_dalek::SigningKey::generate(&mut csprng);
    let other = ed25519_dalek::SigningKey::generate(&mut csprng);
    let rule = signed_rule("R1", false, &signing);
    assert!(!enforced_rule_passes(&rule, Some(&other.verifying_key())));
}

#[test]
fn log_missing_operator_pubkey_once_is_idempotent() {
    // The once-guard means repeat invocations are silent no-ops.
    // Drive it twice and confirm neither panics. The tracing
    // emission goes to the global subscriber; the assertion here
    // is that the once-cell mechanic works (no panic on second
    // call).
    log_missing_operator_pubkey_once(7);
    log_missing_operator_pubkey_once(99);
    // Reaching this line is the assertion: the second call did
    // not panic and returned cleanly via the `OnceLock::set` early
    // return.
}

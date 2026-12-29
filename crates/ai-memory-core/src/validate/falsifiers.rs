// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (`#10835` / `#10838`) — validators for `Memory::falsifiers` and
//! `Memory::authority_origin`.

use anyhow::{Result, bail};

use crate::models::{
    AuthorityOrigin, Falsifier, MAX_FALSIFIER_CHECK_URI_BYTES, MAX_FALSIFIER_CONDITION_BYTES,
    MAX_FALSIFIER_EVIDENCE_KIND_BYTES, MAX_FALSIFIER_SOURCE_REF_BYTES, MAX_FALSIFIERS_PER_MEMORY,
};

use super::is_clean_string;

/// Allowlisted URI schemes for [`Falsifier::check_uri`].
pub const VALID_FALSIFIER_CHECK_URI_SCHEMES: &[&str] =
    &["https://", "http://", "uri:", "doc:", "file:"];

/// Validate a single [`Falsifier`] entry (bounded lengths, clean UTF-8,
/// allowlisted `check_uri` scheme, and caller secret screening).
///
/// # Errors
/// Returns an explicit refusal message describing the exact violated invariant.
pub fn validate_falsifier(f: &Falsifier) -> Result<()> {
    let cond = f.condition.trim();
    if cond.is_empty() {
        bail!("falsifier.condition cannot be empty");
    }
    if cond.len() > MAX_FALSIFIER_CONDITION_BYTES {
        bail!("falsifier.condition exceeds max length of {MAX_FALSIFIER_CONDITION_BYTES} bytes");
    }
    if !is_clean_string(cond) {
        bail!("falsifier.condition contains invalid control characters");
    }
    super::screen::screen_for_caller(cond).map_err(|r| anyhow::anyhow!("{r}"))?;

    if let Some(ref kind) = f.evidence_kind {
        let trimmed = kind.trim();
        if trimmed.is_empty() {
            bail!("falsifier.evidence_kind cannot be empty when set");
        }
        if trimmed.len() > MAX_FALSIFIER_EVIDENCE_KIND_BYTES {
            bail!(
                "falsifier.evidence_kind exceeds max length of {MAX_FALSIFIER_EVIDENCE_KIND_BYTES} bytes"
            );
        }
        if !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/' | b' ')
        }) {
            bail!("falsifier.evidence_kind contains invalid characters");
        }
        super::screen::screen_for_caller(trimmed).map_err(|r| anyhow::anyhow!("{r}"))?;
    }

    if let Some(ref uri) = f.check_uri {
        validate_falsifier_check_uri(uri)?;
    }

    if let Some(ref source_ref) = f.source_ref {
        let trimmed = source_ref.trim();
        if trimmed.is_empty() {
            bail!("falsifier.source_ref cannot be empty when set");
        }
        if trimmed.len() > MAX_FALSIFIER_SOURCE_REF_BYTES {
            bail!(
                "falsifier.source_ref exceeds max length of {MAX_FALSIFIER_SOURCE_REF_BYTES} bytes"
            );
        }
        if !is_clean_string(trimmed) {
            bail!("falsifier.source_ref contains invalid control characters");
        }
        super::screen::screen_for_caller(trimmed).map_err(|r| anyhow::anyhow!("{r}"))?;
    }

    Ok(())
}

/// Validate [`Falsifier::check_uri`] against [`VALID_FALSIFIER_CHECK_URI_SCHEMES`]
/// and run caller secret screening.
///
/// # Errors
/// Returns an explicit error for empty, oversized, control-char, disallowed-scheme,
/// empty-payload, or credential-bearing URIs.
pub fn validate_falsifier_check_uri(s: &str) -> Result<()> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        bail!("falsifier.check_uri cannot be empty when set");
    }
    if trimmed.len() > MAX_FALSIFIER_CHECK_URI_BYTES {
        bail!("falsifier.check_uri exceeds max length of {MAX_FALSIFIER_CHECK_URI_BYTES} bytes");
    }
    if !is_clean_string(trimmed) {
        bail!("falsifier.check_uri contains invalid control characters");
    }
    let matched = VALID_FALSIFIER_CHECK_URI_SCHEMES
        .iter()
        .find(|prefix| trimmed.starts_with(*prefix));
    match matched {
        Some(prefix) => {
            let payload = &trimmed[prefix.len()..];
            if payload.trim().is_empty() {
                bail!("falsifier.check_uri scheme '{prefix}' has empty payload");
            }
            super::screen::screen_for_caller(trimmed).map_err(|r| anyhow::anyhow!("{r}"))?;
            Ok(())
        }
        None => bail!(
            "falsifier.check_uri must start with one of: {}",
            VALID_FALSIFIER_CHECK_URI_SCHEMES.join(", ")
        ),
    }
}

/// Validate a slice of [`Falsifier`] entries (count cap + per-entry validation).
///
/// # Errors
/// Returns the first violated invariant.
pub fn validate_falsifiers(falsifiers: &[Falsifier]) -> Result<()> {
    if falsifiers.len() > MAX_FALSIFIERS_PER_MEMORY {
        bail!(
            "too many falsifiers: {} exceeds cap of {MAX_FALSIFIERS_PER_MEMORY}",
            falsifiers.len()
        );
    }
    for f in falsifiers {
        validate_falsifier(f)?;
    }
    Ok(())
}

/// Validate an optional wire `authority_origin` string token (used by MCP/CLI surfaces).
///
/// # Errors
/// Returns an explicit error naming the allowed variants when `Some` is not valid.
pub fn validate_authority_origin_str(origin: Option<&str>) -> Result<Option<AuthorityOrigin>> {
    let Some(raw) = origin else {
        return Ok(None);
    };
    raw.parse::<AuthorityOrigin>()
        .map(Some)
        .map_err(anyhow::Error::msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::FalsifierStatus;

    fn sample_falsifier() -> Falsifier {
        Falsifier {
            condition: "Latency p99 exceeds 50ms on benchmark".to_string(),
            evidence_kind: Some("benchmark".to_string()),
            check_uri: Some("https://ci.example.com/bench/1".to_string()),
            status: FalsifierStatus::Active,
            source_ref: Some("git:deadbeef".to_string()),
        }
    }

    #[test]
    fn valid_falsifiers_pass_at_cap() {
        let items = vec![sample_falsifier(); MAX_FALSIFIERS_PER_MEMORY];
        assert!(validate_falsifiers(&items).is_ok());
    }

    #[test]
    fn falsifier_cap_plus_one_refused() {
        let items = vec![sample_falsifier(); MAX_FALSIFIERS_PER_MEMORY + 1];
        let err = validate_falsifiers(&items).unwrap_err().to_string();
        assert!(err.contains("exceeds cap of 16"), "got: {err}");
    }

    #[test]
    fn falsifier_rejects_bad_inputs_and_schemes() {
        let mut f = sample_falsifier();
        f.condition = "   ".to_string();
        assert!(validate_falsifier(&f).is_err());

        let mut f = sample_falsifier();
        f.condition = "a".repeat(MAX_FALSIFIER_CONDITION_BYTES + 1);
        assert!(validate_falsifier(&f).is_err());

        let mut f = sample_falsifier();
        f.check_uri = Some("javascript:alert(1)".to_string());
        let err = validate_falsifier(&f).unwrap_err().to_string();
        assert!(err.contains("must start with one of"), "got: {err}");

        let mut f = sample_falsifier();
        f.check_uri = Some("data:text/plain,abc".to_string());
        assert!(validate_falsifier(&f).is_err());

        let mut f = sample_falsifier();
        f.check_uri = Some("https://".to_string());
        assert!(validate_falsifier(&f).is_err());

        let mut f = sample_falsifier();
        f.source_ref = Some("".to_string());
        assert!(validate_falsifier(&f).is_err());

        let mut f = sample_falsifier();
        f.source_ref = Some("x".repeat(MAX_FALSIFIER_SOURCE_REF_BYTES + 1));
        assert!(validate_falsifier(&f).is_err());

        // Secret screening blocks embedded credentials in condition/source_ref.
        let prev = crate::validate::screen::swap_thread_screen_mode_override(Some(
            crate::validate::screen::SecretScreenMode::Refuse,
        ));
        let mut f = sample_falsifier();
        f.condition = "leaked AKIAIOSFODNN7EXAMPLE in condition".to_string();
        let res = validate_falsifier(&f);
        crate::validate::screen::swap_thread_screen_mode_override(prev);
        assert!(res.is_err());
    }

    #[test]
    fn validate_authority_origin_str_works() {
        assert_eq!(validate_authority_origin_str(None).unwrap(), None);
        assert_eq!(
            validate_authority_origin_str(Some("operator_directive")).unwrap(),
            Some(AuthorityOrigin::OperatorDirective)
        );
        assert!(validate_authority_origin_str(Some("bogus")).is_err());
    }

    #[test]
    fn redacting_signed_falsifier_clears_write_signature_and_downgrades_attest() {
        let mut mem = crate::models::Memory {
            id: "mem-redact-falsifier".to_string(),
            title: "Clean title".to_string(),
            content: "Clean content".to_string(),
            metadata: serde_json::json!({
                "agent_id": "ai:test",
                "attest_level": "agent_attested",
                "write_signature": "dGVzdC1zaWduYXR1cmU=",
            }),
            falsifiers: vec![Falsifier {
                condition: "Leaked AKIAIOSFODNN7EXAMPLE in falsifier".to_string(),
                evidence_kind: Some("audit".to_string()),
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("git:1234567".to_string()),
            }],
            ..crate::models::Memory::default()
        };
        let redacted = crate::validate::screen::redact_memory_for_storage_forced(&mem)
            .expect("secret in falsifier condition must trigger redaction");
        assert!(
            redacted.falsifiers[0]
                .condition
                .contains(crate::validate::screen::REDACTION_PLACEHOLDER)
        );
        assert!(
            redacted.metadata.get("write_signature").is_none(),
            "write_signature must be cleared when redaction mutates signed falsifier"
        );
        assert_eq!(redacted.metadata["attest_level"], "claimed");
        assert_eq!(
            redacted.metadata["attest_reset_reason"],
            "falsifier_redacted"
        );
        // Clean falsifier does not mutate memory or clear signature.
        mem.falsifiers[0].condition = "Benchmark p99 > 50ms".to_string();
        assert!(crate::validate::screen::redact_memory_for_storage_forced(&mem).is_none());
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure Ed25519 public-key base64 decoder hoisted to L0 (`models`) so
//! `validate` (L0) shares the single audited decoder with `identity::keypair`
//! (L1) and `wake_hub` without an upward edge (#3578, #10749 Phase 3C).
//!
//! `identity::keypair` re-exports [`decode_public_base64`] so callers keep
//! their existing import path.

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;

/// Length of an Ed25519 public key in bytes.
const PUBLIC_KEY_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

/// Decode a base64-encoded public key (URL-safe-no-pad **or** standard
/// padded) into a [`VerifyingKey`]. Used by `identity import` so
/// operators can paste either flavor of base64 they were sent.
pub fn decode_public_base64(s: &str) -> Result<VerifyingKey> {
    let trimmed = s.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .with_context(|| "decoding base64 public key".to_string())?;
    if bytes.len() != PUBLIC_KEY_LEN {
        bail!(
            "decoded public key has {} bytes, expected {PUBLIC_KEY_LEN}",
            bytes.len()
        );
    }
    let mut arr = [0u8; PUBLIC_KEY_LEN];
    arr.copy_from_slice(&bytes);
    // COVERAGE: with_context closure (line 326+) reachable when the
    //           32-byte base64-decoded payload is an invalid Edwards-
    //           curve point. Same class as load() line 218 — coverage
    //           depends on the dalek 2.x decode policy for specific
    //           inputs. Documented per L0.7 playbook §3c.
    VerifyingKey::from_bytes(&arr).with_context(|| "decoding public key bytes".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_public_base64_accepts_url_safe_and_standard_padded() {
        let seed = [7_u8; ed25519_dalek::SECRET_KEY_LENGTH];
        let expected = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let url_safe = URL_SAFE_NO_PAD.encode(expected.to_bytes());
        let padded = base64::engine::general_purpose::STANDARD.encode(expected.to_bytes());

        assert_eq!(
            decode_public_base64(&url_safe)
                .expect("decode url-safe")
                .to_bytes(),
            expected.to_bytes()
        );
        assert_eq!(
            decode_public_base64(&format!("  {padded}\n"))
                .expect("decode padded")
                .to_bytes(),
            expected.to_bytes()
        );
    }

    #[test]
    fn decode_public_base64_rejects_bad_base64_and_wrong_length() {
        assert!(
            decode_public_base64("not-valid-base64!!!")
                .unwrap_err()
                .to_string()
                .contains("decoding base64")
        );
        let short = URL_SAFE_NO_PAD.encode([0_u8; 8]);
        assert!(
            decode_public_base64(&short)
                .unwrap_err()
                .to_string()
                .contains("expected 32")
        );
    }
}

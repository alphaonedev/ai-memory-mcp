// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use sha2::{Digest, Sha256};

use super::types::DeliveryOutcome;
use super::{RETRY_BACKOFFS, SUBSCRIPTIONS_TRACE_TARGET, dlq_reason, send};

pub(super) fn deliver_with_retry(
    url: &str,
    body: &str,
    timestamp: &str,
    signature: Option<&str>,
    correlation_id: &str,
) -> DeliveryOutcome {
    let mut attempts: i64 = 0;
    let mut first_failed_at = String::new();
    let mut last_failed_at = String::new();
    let mut last_error = String::new();
    // Total attempts = 1 (initial) + RETRY_BACKOFFS.len() (retries).
    for attempt_idx in 0..=RETRY_BACKOFFS.len() {
        if attempt_idx > 0 {
            std::thread::sleep(RETRY_BACKOFFS[attempt_idx - 1]);
        }
        attempts += 1;
        match send(url, body, timestamp, signature, correlation_id) {
            Ok(()) => {
                return DeliveryOutcome {
                    success: true,
                    attempts,
                    last_error: String::new(),
                    first_failed_at,
                    last_failed_at,
                };
            }
            Err(e) => {
                let now = chrono::Utc::now().to_rfc3339();
                if first_failed_at.is_empty() {
                    first_failed_at = now.clone();
                }
                last_failed_at = now;
                let terminal = refusal_is_terminal(&e);
                last_error = e;
                // #3790 — a refusal that is a pure function of the STORED URL
                // cannot change between attempts: dead-letter it on the first
                // one instead of sleeping the whole ladder on a bounded
                // dispatch worker for the same verdict three more times.
                if terminal {
                    break;
                }
            }
        }
    }
    DeliveryOutcome {
        success: false,
        attempts,
        last_error,
        first_failed_at,
        last_failed_at,
    }
}

/// #3790 — is this `send` refusal TERMINAL for the retry ladder, i.e. a
/// pure function of the stored subscription URL and the process posture
/// that no later attempt can change?
///
/// Only [`dlq_reason::SSRF_REJECTED`] qualifies today: the syntactic guard
/// (`validate_url`) reads the URL bytes and the loopback knob, nothing
/// else. [`dlq_reason::DNS_SSRF_REJECTED`] is NOT terminal — it carries
/// both the address-class violation (deterministic) and a resolver
/// FAILURE under the fail-closed posture (transient), and the two share
/// one reason token; splitting them is a guard change, not a ladder
/// change. Every ACK / HTTP / client-build reason stays retryable.
#[must_use]
pub(super) fn refusal_is_terminal(reason: &str) -> bool {
    reason == dlq_reason::SSRF_REJECTED
}

/// Hash a plaintext secret (SHA-256 hex).
pub fn sha256_hex(s: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// HMAC-SHA256 is expensive to implement from scratch; do the simple
/// construction manually using the hashed secret as key material.
/// Matches the RFC-2104 HMAC construction with SHA-256 as the
/// primitive.
pub fn hmac_sha256_hex(key_hex: &str, body: &str) -> String {
    const BLOCK: usize = 64;
    // v0.7.0 #1048 (Agent-5 #8) — decode the operator-supplied
    // `hmac_secret` as hex. The pre-#1048 behaviour silently fell
    // back to using the raw config bytes as HMAC key material when
    // the hex decode failed, which produced a stable-but-WEAK key
    // (`HMAC(b"not-a-hex-key!!", body)` instead of the intended
    // hex-decoded bytes). The fallback is preserved for wire
    // compatibility because both sender and receiver are typically
    // configured from the same secret string — flipping the
    // fallback would silently break running federations — but
    // every invalid-hex compute emits a WARN so an operator
    // running with a misconfigured secret sees the diagnostic on
    // every webhook dispatch. The boot-time validator
    // [`validate_hmac_secret_hex`] surfaces this BEFORE the daemon
    // accepts traffic; operators who want strict hex enforcement
    // call the validator at startup.
    let mut key = match hex_decode(key_hex) {
        Some(k) => k,
        None => {
            tracing::warn!(
                target: SUBSCRIPTIONS_TRACE_TARGET,
                "hmac_sha256_hex: hmac_secret is not valid hex (len={}); falling back to raw \
                 bytes as key material — this produces a STABLE BUT WEAK key. Re-encode the \
                 secret as hex (e.g. `openssl rand -hex 32`) and restart the daemon. \
                 See #1048.",
                key_hex.len(),
            );
            key_hex.as_bytes().to_vec()
        }
    };
    if key.len() > BLOCK {
        let mut h = Sha256::new();
        h.update(&key);
        key = h.finalize().to_vec();
    }
    key.resize(BLOCK, 0);
    let mut opad = [0x5cu8; BLOCK];
    let mut ipad = [0x36u8; BLOCK];
    for i in 0..BLOCK {
        opad[i] ^= key[i];
        ipad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(body.as_bytes());
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    format!("{:x}", outer.finalize())
}

/// `#10521` Phase 3 — compute a webhook HMAC hex digest under an explicit
/// [`crate::identity::hash_alg::HashAlgorithm`] (`Sha256`, `Sha384`, or
/// `Sha512`), decoding `key_hex` identically to [`hmac_sha256_hex`].
#[must_use]
pub fn hmac_with_alg_hex(
    alg: crate::identity::hash_alg::HashAlgorithm,
    key_hex: &str,
    body: &str,
) -> String {
    let key = hex_decode(key_hex).unwrap_or_else(|| key_hex.as_bytes().to_vec());
    alg.hmac_hex(&key, body.as_bytes())
}

/// `#10521` Phase 3 — format an algorithm-tagged `X-Ai-Memory-Signature`
/// header value (`sha256=<hex>`, `sha384=<hex>`, or `sha512=<hex>`).
#[must_use]
pub fn format_webhook_signature(
    alg: crate::identity::hash_alg::HashAlgorithm,
    key_hex: &str,
    body: &str,
) -> String {
    let key = hex_decode(key_hex).unwrap_or_else(|| key_hex.as_bytes().to_vec());
    alg.hmac_header_value(&key, body.as_bytes())
}

/// `#10521` Phase 3 — verify a received `X-Ai-Memory-Signature` header value
/// (`sha256=<hex>`, `sha384=<hex>`, or `sha512=<hex>`) in constant time,
/// refusing any algorithm weaker than `min_alg` (anti-downgrade).
///
/// # Errors
/// Returns [`crate::identity::hash_alg::HashTagError`] fail-closed on
/// malformed header, unknown algorithm, downgrade below `min_alg`, or MAC mismatch.
pub fn verify_webhook_signature(
    header: &str,
    key_hex: &str,
    body: &str,
    min_alg: crate::identity::hash_alg::HashAlgorithm,
) -> Result<crate::identity::hash_alg::HashAlgorithm, crate::identity::hash_alg::HashTagError> {
    let key = hex_decode(key_hex).unwrap_or_else(|| key_hex.as_bytes().to_vec());
    crate::identity::hash_alg::verify_hmac_header(header, &key, body.as_bytes(), min_alg)
}

pub(super) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// v0.7.0 #1048 (Agent-5 #8) — boot-time hex validator for the
/// operator-supplied `hmac_secret`. Returns `Ok(())` when the value
/// is `None` (no secret configured) OR is valid hex; returns
/// `Err(String)` with a descriptive operator-facing message when
/// the value is non-hex. Callers MUST surface the error before the
/// daemon accepts traffic; the runtime `hmac_sha256_hex` will
/// otherwise silently degrade to a stable-but-WEAK key (raw bytes
/// of the misconfigured secret) on every dispatch.
///
/// # Errors
///
/// Returns the validation error string when the input is
/// `Some(secret)` and `secret` fails the hex parse. The message
/// includes recommended remediation (`openssl rand -hex 32`).
pub fn validate_hmac_secret_hex(secret: Option<&str>) -> Result<(), String> {
    let Some(secret) = secret else {
        return Ok(());
    };
    if hex_decode(secret).is_some() {
        return Ok(());
    }
    Err(format!(
        "[hooks.subscription] hmac_secret is not valid hex (len={}): expected an even-length \
         hex string. Generate a fresh secret with `openssl rand -hex 32` and update the \
         config. The runtime still computes a (weak) HMAC under the misconfigured value for \
         wire compatibility, but the boot validator refuses to start so the operator sees \
         the diagnostic immediately. See #1048.",
        secret.len(),
    ))
}

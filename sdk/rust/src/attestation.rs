// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Ed25519 write-attestation signing (`#626` / `#2455` / `#10040`).
//!
//! Produces RFC 8949 §4.2.1 deterministic CBOR envelopes byte-identical to the
//! daemon's `canonical_cbor_write`, pinned by `sdk/fixtures/write_attestation_vector.json`.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, FixedOffset, Timelike as _, Utc};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use sha2::{Digest as _, Sha256};
use zeroize::ZeroizeOnDrop;

use crate::error::SdkError;

/// Domain-separation tag (`_dst`) for `SignableWrite` envelopes.
pub const DOMAIN_SEPARATION_TAG: &str = "ai-memory/write/v1";

/// Length in bytes of an Ed25519 seed, public key, or SHA-256 digest.
pub const KEY_OR_DIGEST_LEN: usize = 32;

/// Owned Ed25519 signing key seed with [`ZeroizeOnDrop`] and secret-safe `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct AgentSigningKey {
    seed: [u8; KEY_OR_DIGEST_LEN],
}

impl fmt::Debug for AgentSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgentSigningKey(<redacted>)")
    }
}

impl AgentSigningKey {
    /// Construct from a raw 32-byte Ed25519 seed.
    #[must_use]
    pub const fn from_seed(seed: [u8; KEY_OR_DIGEST_LEN]) -> Self {
        Self { seed }
    }

    /// Construct from a slice that must be exactly 32 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SdkError::Attestation`] if `bytes.len() != 32`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SdkError> {
        let seed: [u8; KEY_OR_DIGEST_LEN] = bytes.try_into().map_err(|_| {
            SdkError::Attestation(format!(
                "ed25519 seed must be {KEY_OR_DIGEST_LEN} bytes, got {}",
                bytes.len()
            ))
        })?;
        Ok(Self { seed })
    }

    /// Derive the corresponding Ed25519 verifying (public) key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        SigningKey::from_bytes(&self.seed).verifying_key()
    }

    /// Sign arbitrary bytes deterministically (RFC 8032 Ed25519).
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        SigningKey::from_bytes(&self.seed).sign(message).to_bytes()
    }

    /// Sign arbitrary bytes and encode the 64-byte signature as standard base64.
    #[must_use]
    pub fn sign_base64(&self, message: &[u8]) -> String {
        STANDARD.encode(self.sign(message))
    }

    /// Public key encoded as standard base64.
    #[must_use]
    pub fn public_key_base64(&self) -> String {
        STANDARD.encode(self.verifying_key().to_bytes())
    }
}

/// Verify a raw 64-byte Ed25519 signature against a 32-byte public key.
///
/// # Errors
///
/// Returns [`SdkError::Attestation`] if the public key or signature is invalid.
pub fn verify_signature(
    public_key_bytes: &[u8; KEY_OR_DIGEST_LEN],
    message: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), SdkError> {
    let vk = VerifyingKey::from_bytes(public_key_bytes)
        .map_err(|_| SdkError::Attestation("invalid ed25519 public key".into()))?;
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify(message, &sig)
        .map_err(|_| SdkError::Attestation("ed25519 signature verification failed".into()))
}

/// SHA-256 digest of `content`'s UTF-8 bytes.
#[must_use]
pub fn content_sha256(content: &str) -> [u8; KEY_OR_DIGEST_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hasher.finalize().into()
}

fn cbor_head(out: &mut Vec<u8>, major: u8, len: usize) {
    let prefix = major << 5;
    if len < 24 {
        let low = u8::try_from(len).expect("len < 24 fits in u8");
        out.push(prefix | low);
    } else if len < 0x100 {
        let low = u8::try_from(len).expect("len < 256 fits in u8");
        out.push(prefix | 0x18);
        out.push(low);
    } else if len < 0x1_0000 {
        let low = u16::try_from(len).expect("len < 65536 fits in u16");
        out.push(prefix | 0x19);
        out.extend_from_slice(&low.to_be_bytes());
    } else if len < 0x1_0000_0000 {
        let low = u32::try_from(len).expect("len < 2^32 fits in u32");
        out.push(prefix | 0x1a);
        out.extend_from_slice(&low.to_be_bytes());
    } else {
        out.push(prefix | 0x1b);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
}

fn cbor_text(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    cbor_head(out, 3, bytes.len());
    out.extend_from_slice(bytes);
}

fn cbor_bytes(out: &mut Vec<u8>, value: &[u8]) {
    cbor_head(out, 2, value.len());
    out.extend_from_slice(value);
}

/// Deterministic RFC 8949 §4.2.1 CBOR encoding of `SignableWrite`.
///
/// Map keys are emitted in encoded-byte order (length first, then bytewise):
/// `_dst`, `kind`, `title`, `agent_id`, `namespace`, `created_at`, `content_sha256`.
#[must_use]
pub fn canonical_cbor_write(
    agent_id: &str,
    namespace: &str,
    title: &str,
    kind: &str,
    created_at: &str,
    content_hash: &[u8; KEY_OR_DIGEST_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        128 + agent_id.len() + namespace.len() + title.len() + kind.len() + created_at.len(),
    );
    cbor_head(&mut out, 5, 7);

    cbor_text(&mut out, "_dst");
    cbor_text(&mut out, DOMAIN_SEPARATION_TAG);

    cbor_text(&mut out, "kind");
    cbor_text(&mut out, kind);

    cbor_text(&mut out, "title");
    cbor_text(&mut out, title);

    cbor_text(&mut out, "agent_id");
    cbor_text(&mut out, agent_id);

    cbor_text(&mut out, "namespace");
    cbor_text(&mut out, namespace);

    cbor_text(&mut out, "created_at");
    cbor_text(&mut out, created_at);

    cbor_text(&mut out, "content_sha256");
    cbor_bytes(&mut out, content_hash);

    out
}

/// Canonicalize an RFC 3339 timestamp to the storage-stable form required by
/// both SQLite and PostgreSQL (`#3422`): UTC with `+00:00` offset and
/// microsecond truncation.
///
/// # Errors
///
/// Returns [`SdkError::Attestation`] if `value` is not valid RFC 3339.
pub fn canonicalize_created_at(value: &str) -> Result<String, SdkError> {
    let parsed: DateTime<FixedOffset> = DateTime::parse_from_rfc3339(value).map_err(|_| {
        SdkError::Attestation("created_at must be a valid RFC 3339 timestamp".into())
    })?;
    let utc = parsed.to_utc();
    let micros = utc.nanosecond() / 1_000;
    if micros == 0 {
        Ok(utc.format("%Y-%m-%dT%H:%M:%S+00:00").to_string())
    } else {
        let trimmed = format!("{micros:06}");
        let trimmed = trimmed.trim_end_matches('0');
        Ok(format!(
            "{}.{}{}",
            utc.format("%Y-%m-%dT%H:%M:%S"),
            trimmed,
            "+00:00"
        ))
    }
}

/// Current UTC timestamp formatted via [`canonicalize_created_at`].
#[must_use]
pub fn rfc3339_now() -> String {
    let utc = Utc::now();
    let micros = utc.nanosecond() / 1_000;
    if micros == 0 {
        utc.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
    } else {
        let trimmed = format!("{micros:06}");
        let trimmed = trimmed.trim_end_matches('0');
        format!("{}.{}+00:00", utc.format("%Y-%m-%dT%H:%M:%S"), trimmed)
    }
}

/// Sign a `SignableWrite` envelope and return `(canonical_created_at, signature_b64)`.
///
/// # Errors
///
/// Returns [`SdkError::Attestation`] if `created_at` (when provided) is invalid.
pub fn attestation_fields(
    key: &AgentSigningKey,
    agent_id: &str,
    namespace: &str,
    title: &str,
    kind: &str,
    content: &str,
    created_at: Option<&str>,
) -> Result<(String, String), SdkError> {
    let ts = match created_at {
        Some(raw) => canonicalize_created_at(raw)?,
        None => rfc3339_now(),
    };
    let hash = content_sha256(content);
    let cbor = canonical_cbor_write(agent_id, namespace, title, kind, &ts, &hash);
    let sig_b64 = key.sign_base64(&cbor);
    Ok((ts, sig_b64))
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` Phase 3 — Algorithm-tagged hash & HMAC versioning (`SHA-256`,
//! `SHA-384`, `SHA-512`) for audit chain links, webhook signatures, and
//! capability MACs.
//!
//! # Backward compatibility & CNSA 2.0 posture
//! - Legacy untagged 64-hex digests remain parseable as [`HashAlgorithm::Sha256`]
//!   so existing `signed_events` chains, forensic logs, and webhook/capability
//!   tokens verify without history rewrites.
//! - CNSA 2.0 deployments configure `AI_MEMORY_HASH_ALGORITHM=sha384` or
//!   `sha512` (both approved by NSA CNSA 2.0 Table 1) and emit explicit
//!   algorithm-tagged values (`sha384:<hex>` / `sha512:<hex>`, HTTP header
//!   `sha384=<hex>` / `sha512=<hex>`).
//! - Unknown algorithm prefixes (`md5:`, `sha1:`, etc.), truncated/oversize
//!   digests, and algorithm downgrades below a caller-specified floor all fail
//!   closed with typed [`HashTagError`].

use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq as _;

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

/// Environment variable selecting the active hash algorithm for new
/// algorithm-tagged chain hashes, webhook HMACs, and capability MACs.
/// Valid values: `sha256` (default), `sha384` (CNSA 2.0), `sha512` (CNSA 2.0).
pub const HASH_ALGORITHM_ENV: &str = "AI_MEMORY_HASH_ALGORITHM";

/// Supported cryptographic hash algorithms for algorithm-tagged digests & MACs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HashAlgorithm {
    /// SHA-256 (32-byte digest, legacy/interop default).
    Sha256,
    /// SHA-384 (48-byte digest, CNSA 2.0 approved).
    Sha384,
    /// SHA-512 (64-byte digest, CNSA 2.0 approved).
    Sha512,
}

impl HashAlgorithm {
    /// All supported hash algorithms in ascending strength order.
    pub const ALL: [Self; 3] = [Self::Sha256, Self::Sha384, Self::Sha512];

    /// Canonical lowercase algorithm identifier (`"sha256"`, `"sha384"`, `"sha512"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// Colon-delimited tag prefix (`"sha256:"`, `"sha384:"`, `"sha512:"`) for
    /// audit chain links and stored digest tags.
    #[must_use]
    pub const fn tag_prefix(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256:",
            Self::Sha384 => "sha384:",
            Self::Sha512 => "sha512:",
        }
    }

    /// Equals-delimited header prefix (`"sha256="`, `"sha384="`, `"sha512="`)
    /// for webhook `X-Ai-Memory-Signature` headers.
    #[must_use]
    pub const fn header_prefix(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256=",
            Self::Sha384 => "sha384=",
            Self::Sha512 => "sha512=",
        }
    }

    /// Raw digest length in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// True for CNSA 2.0 approved hash algorithms (`SHA-384` and `SHA-512`).
    #[must_use]
    pub const fn is_cnsa2_approved(self) -> bool {
        matches!(self, Self::Sha384 | Self::Sha512)
    }

    /// Parse a canonical algorithm name (`"sha256"`, `"sha384"`, `"sha512"`,
    /// ASCII case-insensitive). Unknown names return `None` (fail closed).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => Some(Self::Sha256),
            "sha384" | "sha-384" => Some(Self::Sha384),
            "sha512" | "sha-512" => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Compute the raw digest bytes of `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    /// Compute the lowercase hex digest (untagged).
    #[must_use]
    pub fn digest_hex(self, data: &[u8]) -> String {
        hex::encode(self.digest(data))
    }

    /// Compute the algorithm-tagged digest string (`sha256:<hex>`, `sha384:<hex>`,
    /// or `sha512:<hex>`).
    #[must_use]
    pub fn digest_tagged_hex(self, data: &[u8]) -> String {
        format!("{}{}", self.tag_prefix(), self.digest_hex(data))
    }

    /// Compute raw HMAC bytes of `data` under `key`.
    #[must_use]
    pub fn hmac_bytes(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut mac = <HmacSha256 as hmac::Mac>::new_from_slice(key)
                    .expect("HMAC-SHA256 accepts any key length");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            Self::Sha384 => {
                let mut mac = <HmacSha384 as hmac::Mac>::new_from_slice(key)
                    .expect("HMAC-SHA384 accepts any key length");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
            Self::Sha512 => {
                let mut mac = <HmacSha512 as hmac::Mac>::new_from_slice(key)
                    .expect("HMAC-SHA512 accepts any key length");
                mac.update(data);
                mac.finalize().into_bytes().to_vec()
            }
        }
    }

    /// Compute lowercase hex HMAC of `data` under `key`.
    #[must_use]
    pub fn hmac_hex(self, key: &[u8], data: &[u8]) -> String {
        hex::encode(self.hmac_bytes(key, data))
    }

    /// Compute the tagged webhook signature header value (`<alg>=<hex>`).
    #[must_use]
    pub fn hmac_header_value(self, key: &[u8], data: &[u8]) -> String {
        format!("{}{}", self.header_prefix(), self.hmac_hex(key, data))
    }
}

/// Errors from parsing or verifying an algorithm-tagged hash or HMAC header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashTagError {
    /// Input was empty or missing an expected prefix/payload.
    Malformed,
    /// Prefix named an unsupported or legacy-weak hash algorithm (e.g. `md5:`).
    UnknownAlgorithm(String),
    /// Decoded byte length did not match the algorithm's digest size.
    WrongLength {
        algorithm: HashAlgorithm,
        expected: usize,
        actual: usize,
    },
    /// Presented algorithm is weaker than the caller's required minimum floor.
    DowngradeRefused {
        minimum: HashAlgorithm,
        presented: HashAlgorithm,
    },
    /// Constant-time HMAC comparison failed.
    MacMismatch,
}

impl HashTagError {
    /// Stable machine-readable tag for logs and JSON error envelopes.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Malformed => "hash_tag_malformed",
            Self::UnknownAlgorithm(_) => "hash_tag_unknown_algorithm",
            Self::WrongLength { .. } => "hash_tag_wrong_length",
            Self::DowngradeRefused { .. } => "hash_tag_downgrade_refused",
            Self::MacMismatch => "hash_tag_mac_mismatch",
        }
    }
}

impl std::fmt::Display for HashTagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownAlgorithm(alg) => write!(f, "{} ({alg})", self.tag()),
            Self::WrongLength {
                algorithm,
                expected,
                actual,
            } => write!(
                f,
                "{} (alg={}, expected={expected}, actual={actual})",
                self.tag(),
                algorithm.as_str()
            ),
            Self::DowngradeRefused { minimum, presented } => write!(
                f,
                "{} (minimum={}, presented={})",
                self.tag(),
                minimum.as_str(),
                presented.as_str()
            ),
            Self::Malformed | Self::MacMismatch => f.write_str(self.tag()),
        }
    }
}

impl std::error::Error for HashTagError {}

/// Parse an algorithm-tagged digest (`sha256:<hex>`, `sha384:<hex>`,
/// `sha512:<hex>`) OR a legacy untagged 64-hex SHA-256 string.
///
/// # Errors
/// Fails closed on unknown prefixes, non-hex characters, or wrong lengths.
pub fn parse_tagged_hex(input: &str) -> Result<(HashAlgorithm, Vec<u8>), HashTagError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(HashTagError::Malformed);
    }
    let (alg, hex_part) = if let Some((prefix, rest)) = trimmed.split_once(':') {
        let alg = HashAlgorithm::from_name(prefix)
            .ok_or_else(|| HashTagError::UnknownAlgorithm(prefix.to_string()))?;
        (alg, rest)
    } else {
        (HashAlgorithm::Sha256, trimmed)
    };
    let bytes = hex::decode(hex_part).map_err(|_| HashTagError::Malformed)?;
    if bytes.len() != alg.digest_len() {
        return Err(HashTagError::WrongLength {
            algorithm: alg,
            expected: alg.digest_len(),
            actual: bytes.len(),
        });
    }
    Ok((alg, bytes))
}

/// Parse and verify a tagged HMAC header (`sha256=<hex>`, `sha384=<hex>`, or
/// `sha512=<hex>`) in constant time, enforcing a minimum [`HashAlgorithm`]
/// floor (`min_alg`) to prevent algorithm-downgrade attacks.
///
/// # Errors
/// Fails closed on malformed header, unknown algorithm, wrong length,
/// algorithm downgrade below `min_alg`, or MAC mismatch.
pub fn verify_hmac_header(
    header: &str,
    key: &[u8],
    data: &[u8],
    min_alg: HashAlgorithm,
) -> Result<HashAlgorithm, HashTagError> {
    let trimmed = header.trim();
    let (prefix, hex_part) = trimmed.split_once('=').ok_or(HashTagError::Malformed)?;
    let alg = HashAlgorithm::from_name(prefix)
        .ok_or_else(|| HashTagError::UnknownAlgorithm(prefix.to_string()))?;
    if alg < min_alg {
        return Err(HashTagError::DowngradeRefused {
            minimum: min_alg,
            presented: alg,
        });
    }
    let presented = hex::decode(hex_part).map_err(|_| HashTagError::Malformed)?;
    if presented.len() != alg.digest_len() {
        return Err(HashTagError::WrongLength {
            algorithm: alg,
            expected: alg.digest_len(),
            actual: presented.len(),
        });
    }
    let expected = alg.hmac_bytes(key, data);
    if expected.ct_eq(presented.as_slice()).unwrap_u8() != 1 {
        return Err(HashTagError::MacMismatch);
    }
    Ok(alg)
}

/// Resolve the active hash algorithm from `AI_MEMORY_HASH_ALGORITHM`.
///
/// Defaults to [`HashAlgorithm::Sha256`] when unset for backward compatibility.
/// Recognised values: `sha256`, `sha384`, `sha512`. An unrecognised non-empty
/// value logs a warning and fails safe to [`HashAlgorithm::Sha384`] (stronger
/// CNSA 2.0 floor rather than silently downgrading).
#[must_use]
pub fn active_hash_algorithm() -> HashAlgorithm {
    match std::env::var(HASH_ALGORITHM_ENV) {
        Ok(raw) if !raw.trim().is_empty() => match HashAlgorithm::from_name(&raw) {
            Some(alg) => alg,
            None => {
                tracing::warn!(
                    env = HASH_ALGORITHM_ENV,
                    value = %raw,
                    "unrecognised AI_MEMORY_HASH_ALGORITHM; failing safe to sha384"
                );
                HashAlgorithm::Sha384
            }
        },
        _ => HashAlgorithm::Sha256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged_digests_round_trip_and_preserve_legacy_untagged_sha256() {
        let payload = b"ai-memory-audit-link";
        for alg in HashAlgorithm::ALL {
            let tagged = alg.digest_tagged_hex(payload);
            assert!(tagged.starts_with(alg.tag_prefix()));
            let (parsed_alg, bytes) = parse_tagged_hex(&tagged).expect("parse tagged");
            assert_eq!(parsed_alg, alg);
            assert_eq!(bytes.len(), alg.digest_len());
            assert_eq!(bytes, alg.digest(payload));
        }

        // Legacy untagged 64-hex SHA-256 still parses cleanly.
        let untagged = HashAlgorithm::Sha256.digest_hex(payload);
        let (parsed_alg, bytes) = parse_tagged_hex(&untagged).expect("parse untagged sha256");
        assert_eq!(parsed_alg, HashAlgorithm::Sha256);
        assert_eq!(bytes, HashAlgorithm::Sha256.digest(payload));

        // Unknown / weak algorithms fail closed.
        assert_eq!(
            parse_tagged_hex("md5:0123456789abcdef0123456789abcdef"),
            Err(HashTagError::UnknownAlgorithm("md5".to_string()))
        );
        assert_eq!(
            parse_tagged_hex("sha1:0123456789abcdef0123456789abcdef01234567"),
            Err(HashTagError::UnknownAlgorithm("sha1".to_string()))
        );
        // Truncated sha384 fails closed with exact WrongLength.
        assert_eq!(
            parse_tagged_hex(&format!("sha384:{}", "aa".repeat(32))),
            Err(HashTagError::WrongLength {
                algorithm: HashAlgorithm::Sha384,
                expected: 48,
                actual: 32,
            })
        );
        assert_eq!(parse_tagged_hex(""), Err(HashTagError::Malformed));
    }

    #[test]
    fn hmac_headers_verify_and_refuse_downgrade_and_tamper() {
        let key = b"super-secret-webhook-key-material";
        let body = br#"{"event":"memory.created"}"#;

        for alg in HashAlgorithm::ALL {
            let header = alg.hmac_header_value(key, body);
            assert!(header.starts_with(alg.header_prefix()));
            assert_eq!(
                verify_hmac_header(&header, key, body, HashAlgorithm::Sha256),
                Ok(alg)
            );
            assert_eq!(
                verify_hmac_header(&header, key, b"tampered", HashAlgorithm::Sha256),
                Err(HashTagError::MacMismatch)
            );
        }

        // CNSA 2.0 floor (Sha384) accepts Sha384 & Sha512, refuses Sha256 downgrade.
        let h256 = HashAlgorithm::Sha256.hmac_header_value(key, body);
        let h384 = HashAlgorithm::Sha384.hmac_header_value(key, body);
        let h512 = HashAlgorithm::Sha512.hmac_header_value(key, body);
        assert_eq!(
            verify_hmac_header(&h256, key, body, HashAlgorithm::Sha384),
            Err(HashTagError::DowngradeRefused {
                minimum: HashAlgorithm::Sha384,
                presented: HashAlgorithm::Sha256,
            })
        );
        assert_eq!(
            verify_hmac_header(&h384, key, body, HashAlgorithm::Sha384),
            Ok(HashAlgorithm::Sha384)
        );
        assert_eq!(
            verify_hmac_header(&h512, key, body, HashAlgorithm::Sha384),
            Ok(HashAlgorithm::Sha512)
        );

        // Unknown algorithm prefix refused.
        assert_eq!(
            verify_hmac_header("sha1=deadbeef", key, body, HashAlgorithm::Sha256),
            Err(HashTagError::UnknownAlgorithm("sha1".to_string()))
        );
    }

    #[test]
    fn cnsa2_approval_table() {
        assert!(!HashAlgorithm::Sha256.is_cnsa2_approved());
        assert!(HashAlgorithm::Sha384.is_cnsa2_approved());
        assert!(HashAlgorithm::Sha512.is_cnsa2_approved());
    }
}

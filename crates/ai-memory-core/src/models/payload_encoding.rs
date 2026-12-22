// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B2` (#10765) — typed [`MemoryPayload`], closed
//! [`PayloadEncoding`] vocabulary, BLAKE3 payload digest, and `#10040`
//! attestation-fold helpers.
//!
//! Per the ratified `3-0` `CV-B2` decision, `memories.content` stays
//! `TEXT NOT NULL DEFAULT ''` (`#228` precedent — zero SQLite 12-step rebuild
//! `ON DELETE CASCADE` wipe, zero FTS5 `SQLITE_CORRUPT_VTAB`, zero PostgreSQL
//! `ACCESS EXCLUSIVE` `tsv` rewrite). Non-text payloads live in the 1:1
//! `memory_payloads` BLOB/`BYTEA` sidecar added in Wave 2 (`v111`), and
//! [`MemoryPayload::content_column_projection`] returns `""` for them.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Domain-separation prefix for BLAKE3 payload digests.
pub const PAYLOAD_DIGEST_DOMAIN: &[u8] = b"ai-memory/payload/v1";

/// Domain-separation prefix for `#10040` attestation folding over
/// `(payload_encoding, payload_blake3_digest)`.
pub const PAYLOAD_ATTEST_FOLD_DOMAIN: &[u8] = b"ai-memory/payload-attest-fold/v1";

/// Length of a BLAKE3-256 payload digest in bytes.
pub const PAYLOAD_DIGEST_LEN: usize = 32;

/// Closed vocabulary of payload encodings committed in `memories.payload_encoding`
/// and folded into `#10040` row attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadEncoding {
    /// Standard UTF-8 text stored in `memories.content`.
    Utf8Text,
    /// Structured JSON payload stored as canonical UTF-8 bytes in sidecar.
    TypedJson,
    /// Structured CBOR payload stored as raw bytes in sidecar.
    StructuredCbor,
    /// Opaque binary payload stored as raw bytes in sidecar.
    BinaryBlob,
    /// Apache Arrow IPC binary tensor stream (Wave 2+ sidecar).
    ArrowIpc,
    /// FlatBuffers tensor buffer (Wave 2+ sidecar).
    FlatbufTensor,
    /// Little-endian IEEE-754 binary16 tensor buffer.
    RawF16Le,
    /// Little-endian bfloat16 tensor buffer.
    RawBf16Le,
    /// FP8 E4M3 quantized tensor buffer.
    RawF8E4m3,
    /// Signed INT8 quantized tensor buffer.
    RawI8Quant,
    /// Bit-packed binary vector/tensor buffer.
    RawBitPacked,
}

/// Errors returned by [`PayloadEncoding`] parsing or [`MemoryPayload`] digest checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadError {
    /// Encoding token is not a member of the closed [`PayloadEncoding`] enum.
    UnknownEncoding(String),
    /// Supplied digest did not match the computed BLAKE3 payload digest.
    DigestMismatch {
        /// Expected digest bytes.
        expected: [u8; PAYLOAD_DIGEST_LEN],
        /// Computed digest bytes.
        actual: [u8; PAYLOAD_DIGEST_LEN],
    },
    /// JSON serialization failed while hashing a [`MemoryPayload::TypedJson`].
    JsonEncode(String),
}

impl PayloadError {
    /// Stable machine-readable tag for logs and wire envelopes.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::UnknownEncoding(_) => "payload_unknown_encoding",
            Self::DigestMismatch { .. } => "payload_digest_mismatch",
            Self::JsonEncode(_) => "payload_json_encode",
        }
    }
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEncoding(s) => write!(f, "{} (encoding={s})", self.tag()),
            Self::DigestMismatch { .. } => f.write_str(self.tag()),
            Self::JsonEncode(msg) => write!(f, "{}: {msg}", self.tag()),
        }
    }
}

impl std::error::Error for PayloadError {}

impl PayloadEncoding {
    /// Every supported encoding in canonical registry order.
    pub const ALL: [Self; 11] = [
        Self::Utf8Text,
        Self::TypedJson,
        Self::StructuredCbor,
        Self::BinaryBlob,
        Self::ArrowIpc,
        Self::FlatbufTensor,
        Self::RawF16Le,
        Self::RawBf16Le,
        Self::RawF8E4m3,
        Self::RawI8Quant,
        Self::RawBitPacked,
    ];

    /// Stable snake_case SQL/wire token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Utf8Text => "utf8_text",
            Self::TypedJson => "typed_json",
            Self::StructuredCbor => "structured_cbor",
            Self::BinaryBlob => "binary_blob",
            Self::ArrowIpc => "arrow_ipc",
            Self::FlatbufTensor => "flatbuf_tensor",
            Self::RawF16Le => "raw_f16_le",
            Self::RawBf16Le => "raw_bf16_le",
            Self::RawF8E4m3 => "raw_f8_e4m3",
            Self::RawI8Quant => "raw_i8_quant",
            Self::RawBitPacked => "raw_bit_packed",
        }
    }

    /// Strict fail-closed parser for `memories.payload_encoding`.
    ///
    /// # Errors
    /// Returns [`PayloadError::UnknownEncoding`] for any unrecognized or blank value.
    pub fn from_str_strict(raw: &str) -> Result<Self, PayloadError> {
        match raw.trim() {
            "utf8_text" => Ok(Self::Utf8Text),
            "typed_json" => Ok(Self::TypedJson),
            "structured_cbor" => Ok(Self::StructuredCbor),
            "binary_blob" => Ok(Self::BinaryBlob),
            "arrow_ipc" => Ok(Self::ArrowIpc),
            "flatbuf_tensor" => Ok(Self::FlatbufTensor),
            "raw_f16_le" => Ok(Self::RawF16Le),
            "raw_bf16_le" => Ok(Self::RawBf16Le),
            "raw_f8_e4m3" => Ok(Self::RawF8E4m3),
            "raw_i8_quant" => Ok(Self::RawI8Quant),
            "raw_bit_packed" => Ok(Self::RawBitPacked),
            other => Err(PayloadError::UnknownEncoding(other.to_string())),
        }
    }

    /// Whether this encoding stores bytes in the 1:1 `memory_payloads` sidecar
    /// rather than `memories.content`.
    #[must_use]
    pub const fn uses_sidecar_blob(self) -> bool {
        !matches!(self, Self::Utf8Text)
    }
}

/// Typed memory payload separating UTF-8 text from structured/binary payloads
/// (`CV-B2`, ratified `3-0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryPayload {
    /// Standard UTF-8 text persisted in `memories.content`.
    Text(String),
    /// Structured JSON value persisted in `memory_payloads.payload_bytes`.
    TypedJson(serde_json::Value),
    /// Structured CBOR byte buffer persisted in `memory_payloads.payload_bytes`.
    StructuredCbor(Vec<u8>),
    /// Arbitrary binary blob persisted in `memory_payloads.payload_bytes`.
    BinaryBlob(Vec<u8>),
}

impl MemoryPayload {
    /// Declared [`PayloadEncoding`] matching this variant.
    #[must_use]
    pub const fn encoding(&self) -> PayloadEncoding {
        match self {
            Self::Text(_) => PayloadEncoding::Utf8Text,
            Self::TypedJson(_) => PayloadEncoding::TypedJson,
            Self::StructuredCbor(_) => PayloadEncoding::StructuredCbor,
            Self::BinaryBlob(_) => PayloadEncoding::BinaryBlob,
        }
    }

    /// Projection stored in `memories.content TEXT NOT NULL DEFAULT ''`.
    ///
    /// Keeps the existing `memories.content` contract untouched (`CV-B2`):
    /// non-text variants project to `""`.
    #[must_use]
    pub fn content_column_projection(&self) -> &str {
        match self {
            Self::Text(s) => s.as_str(),
            Self::TypedJson(_) | Self::StructuredCbor(_) | Self::BinaryBlob(_) => "",
        }
    }

    /// Compute the canonical raw byte representation used for BLAKE3 digesting
    /// and sidecar persistence.
    ///
    /// # Errors
    /// Returns [`PayloadError::JsonEncode`] only if `serde_json::to_vec` fails.
    pub fn to_digest_bytes(&self) -> Result<Vec<u8>, PayloadError> {
        match self {
            Self::Text(s) => Ok(s.as_bytes().to_vec()),
            Self::TypedJson(v) => {
                serde_json::to_vec(v).map_err(|e| PayloadError::JsonEncode(e.to_string()))
            }
            Self::StructuredCbor(b) | Self::BinaryBlob(b) => Ok(b.clone()),
        }
    }

    /// Compute the domain-separated BLAKE3-256 digest of this payload.
    ///
    /// # Errors
    /// Returns [`PayloadError::JsonEncode`] if a JSON value cannot be encoded.
    pub fn blake3_digest(&self) -> Result<[u8; PAYLOAD_DIGEST_LEN], PayloadError> {
        let bytes = self.to_digest_bytes()?;
        Ok(compute_payload_blake3_digest(&bytes))
    }

    /// Compute the `#10040` attestation-fold digest binding BOTH
    /// [`PayloadEncoding`] and the payload's BLAKE3 digest so identical raw
    /// bytes tagged with different encodings never collide.
    ///
    /// # Errors
    /// Returns [`PayloadError::JsonEncode`] if a JSON value cannot be encoded.
    pub fn attestation_fold(&self) -> Result<[u8; PAYLOAD_DIGEST_LEN], PayloadError> {
        let digest = self.blake3_digest()?;
        Ok(payload_attestation_fold_bytes(self.encoding(), &digest))
    }
}

/// Compute the domain-separated BLAKE3-256 digest for raw payload bytes.
#[must_use]
pub fn compute_payload_blake3_digest(bytes: &[u8]) -> [u8; PAYLOAD_DIGEST_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PAYLOAD_DIGEST_DOMAIN);
    hasher.update(bytes);
    hasher.finalize().into()
}

/// Deterministically fold `(payload_encoding, payload_blake3_digest)` into a
/// single 32-byte commitment for `#10040` row attestation.
///
/// The encoding label is length-prefixed (`u32` big-endian) before the fixed
/// 32-byte digest so concatenation ambiguity is impossible.
#[must_use]
pub fn payload_attestation_fold_bytes(
    encoding: PayloadEncoding,
    payload_digest: &[u8; PAYLOAD_DIGEST_LEN],
) -> [u8; PAYLOAD_DIGEST_LEN] {
    let label = encoding.as_str().as_bytes();
    let label_len = u32::try_from(label.len()).expect("encoding label fits u32");
    let mut hasher = blake3::Hasher::new();
    hasher.update(PAYLOAD_ATTEST_FOLD_DOMAIN);
    hasher.update(&label_len.to_be_bytes());
    hasher.update(label);
    hasher.update(payload_digest);
    hasher.finalize().into()
}

/// Verify that `payload` matches `expected_digest` (constant-time equality).
///
/// # Errors
/// Returns [`PayloadError::DigestMismatch`] on mismatch or
/// [`PayloadError::JsonEncode`] if JSON serialization fails.
pub fn verify_payload_digest(
    payload: &MemoryPayload,
    expected_digest: &[u8; PAYLOAD_DIGEST_LEN],
) -> Result<(), PayloadError> {
    let actual = payload.blake3_digest()?;
    if blake3::Hash::from(actual) == blake3::Hash::from(*expected_digest) {
        Ok(())
    } else {
        Err(PayloadError::DigestMismatch {
            expected: *expected_digest,
            actual,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encoding_round_trips_and_fails_closed() {
        for enc in PayloadEncoding::ALL {
            assert_eq!(PayloadEncoding::from_str_strict(enc.as_str()), Ok(enc));
            assert_eq!(enc.uses_sidecar_blob(), enc != PayloadEncoding::Utf8Text);
        }
        for bad in ["", "   ", "utf16", "json", "BINARY_BLOB"] {
            let err = PayloadEncoding::from_str_strict(bad).unwrap_err();
            assert_eq!(err.tag(), "payload_unknown_encoding");
            assert!(err.to_string().contains("payload_unknown_encoding"));
        }
    }

    #[test]
    fn content_column_projection_preserves_cv_b2_contract() {
        let text = MemoryPayload::Text("hello".to_string());
        assert_eq!(text.encoding(), PayloadEncoding::Utf8Text);
        assert_eq!(text.content_column_projection(), "hello");

        let json_p = MemoryPayload::TypedJson(json!({"k": 1}));
        assert_eq!(json_p.encoding(), PayloadEncoding::TypedJson);
        assert_eq!(json_p.content_column_projection(), "");

        let cbor_p = MemoryPayload::StructuredCbor(vec![0x81, 0x01]);
        assert_eq!(cbor_p.encoding(), PayloadEncoding::StructuredCbor);
        assert_eq!(cbor_p.content_column_projection(), "");

        let blob_p = MemoryPayload::BinaryBlob(vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(blob_p.encoding(), PayloadEncoding::BinaryBlob);
        assert_eq!(blob_p.content_column_projection(), "");
    }

    #[test]
    fn attestation_fold_separates_encodings_for_identical_bytes() {
        let raw = vec![0x81, 0x00];
        let cbor_p = MemoryPayload::StructuredCbor(raw.clone());
        let blob_p = MemoryPayload::BinaryBlob(raw);
        let d_cbor = cbor_p.blake3_digest().unwrap();
        let d_blob = blob_p.blake3_digest().unwrap();
        assert_eq!(d_cbor, d_blob);
        assert_ne!(
            cbor_p.attestation_fold().unwrap(),
            blob_p.attestation_fold().unwrap()
        );
    }

    #[test]
    fn verify_payload_digest_accepts_match_and_rejects_tamper() {
        let p = MemoryPayload::Text("immutable".to_string());
        let expected = p.blake3_digest().unwrap();
        assert!(verify_payload_digest(&p, &expected).is_ok());

        let tampered = MemoryPayload::Text("immutabl3".to_string());
        let err = verify_payload_digest(&tampered, &expected).unwrap_err();
        assert_eq!(err.tag(), "payload_digest_mismatch");
        assert!(err.to_string().contains("payload_digest_mismatch"));
    }

    #[test]
    fn typed_json_digest_is_deterministic() {
        let p = MemoryPayload::TypedJson(json!({"alpha": 1, "beta": [2, 3]}));
        assert_eq!(p.blake3_digest().unwrap(), p.blake3_digest().unwrap());
        assert_eq!(p.attestation_fold().unwrap(), p.attestation_fold().unwrap());
    }
}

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
    /// Little-endian IEEE-754 binary32 tensor buffer.
    RawF32Le,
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
    /// Tensor byte buffer failed encoding/alignment validation.
    InvalidTensorPayload(String),
}

impl PayloadError {
    /// Stable machine-readable tag for logs and wire envelopes.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::UnknownEncoding(_) => "payload_unknown_encoding",
            Self::DigestMismatch { .. } => "payload_digest_mismatch",
            Self::JsonEncode(_) => "payload_json_encode",
            Self::InvalidTensorPayload(_) => "payload_invalid_tensor",
        }
    }
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEncoding(s) => write!(f, "{} (encoding={s})", self.tag()),
            Self::DigestMismatch { .. } => f.write_str(self.tag()),
            Self::JsonEncode(msg) | Self::InvalidTensorPayload(msg) => {
                write!(f, "{}: {msg}", self.tag())
            }
        }
    }
}

impl std::error::Error for PayloadError {}

impl PayloadEncoding {
    /// Every supported encoding in canonical registry order.
    pub const ALL: [Self; 12] = [
        Self::Utf8Text,
        Self::TypedJson,
        Self::StructuredCbor,
        Self::BinaryBlob,
        Self::ArrowIpc,
        Self::FlatbufTensor,
        Self::RawF32Le,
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
            Self::RawF32Le => "raw_f32_le",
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
            "raw_f32_le" => Ok(Self::RawF32Le),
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

    /// Whether this encoding is a typed dense, quantized, or framed tensor buffer.
    #[must_use]
    pub const fn is_tensor_encoding(self) -> bool {
        matches!(
            self,
            Self::ArrowIpc
                | Self::FlatbufTensor
                | Self::RawF32Le
                | Self::RawF16Le
                | Self::RawBf16Le
                | Self::RawF8E4m3
                | Self::RawI8Quant
                | Self::RawBitPacked
        )
    }
}

/// Typed memory payload separating UTF-8 text from structured/binary/tensor
/// payloads (`CV-B2`, ratified `3-0`).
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
    /// Validated tensor byte buffer persisted in `memory_payloads.payload_bytes`
    /// (`raw_f32_le`, `raw_f16_le`, `raw_bf16_le`, `raw_f8_e4m3`, `raw_i8_quant`,
    /// `raw_bit_packed`, `arrow_ipc`, `flatbuf_tensor`).
    Tensor {
        /// Closed tensor payload encoding tag.
        encoding: PayloadEncoding,
        /// Validated raw tensor bytes.
        bytes: Vec<u8>,
    },
}

impl MemoryPayload {
    /// Construct a validated tensor payload for any tensor [`PayloadEncoding`].
    ///
    /// # Errors
    /// Returns [`PayloadError::InvalidTensorPayload`] if `encoding` is not a
    /// tensor encoding or if `bytes` fails alignment/framing validation.
    pub fn from_tensor_bytes(
        encoding: PayloadEncoding,
        bytes: Vec<u8>,
    ) -> Result<Self, PayloadError> {
        validate_tensor_bytes(encoding, &bytes)?;
        Ok(Self::Tensor { encoding, bytes })
    }

    /// Declared [`PayloadEncoding`] matching this variant.
    #[must_use]
    pub const fn encoding(&self) -> PayloadEncoding {
        match self {
            Self::Text(_) => PayloadEncoding::Utf8Text,
            Self::TypedJson(_) => PayloadEncoding::TypedJson,
            Self::StructuredCbor(_) => PayloadEncoding::StructuredCbor,
            Self::BinaryBlob(_) => PayloadEncoding::BinaryBlob,
            Self::Tensor { encoding, .. } => *encoding,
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
            Self::TypedJson(_)
            | Self::StructuredCbor(_)
            | Self::BinaryBlob(_)
            | Self::Tensor { .. } => "",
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
            Self::StructuredCbor(b) | Self::BinaryBlob(b) | Self::Tensor { bytes: b, .. } => {
                Ok(b.clone())
            }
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

/// Validate raw byte alignment and framing for a typed tensor [`PayloadEncoding`].
///
/// # Errors
/// Returns [`PayloadError::InvalidTensorPayload`] if `encoding` is not a tensor
/// encoding, if `bytes` is empty, or if element width / framing constraints fail.
pub fn validate_tensor_bytes(encoding: PayloadEncoding, bytes: &[u8]) -> Result<(), PayloadError> {
    if !encoding.is_tensor_encoding() {
        return Err(PayloadError::InvalidTensorPayload(format!(
            "{} is not a tensor encoding",
            encoding.as_str()
        )));
    }
    if bytes.is_empty() {
        return Err(PayloadError::InvalidTensorPayload(format!(
            "{} payload must not be empty",
            encoding.as_str()
        )));
    }
    match encoding {
        PayloadEncoding::RawF32Le => {
            if !bytes.len().is_multiple_of(4) {
                return Err(PayloadError::InvalidTensorPayload(format!(
                    "raw_f32_le byte length {} is not a multiple of 4",
                    bytes.len()
                )));
            }
        }
        PayloadEncoding::RawF16Le | PayloadEncoding::RawBf16Le => {
            if !bytes.len().is_multiple_of(2) {
                return Err(PayloadError::InvalidTensorPayload(format!(
                    "{} byte length {} is not a multiple of 2",
                    encoding.as_str(),
                    bytes.len()
                )));
            }
        }
        PayloadEncoding::RawF8E4m3
        | PayloadEncoding::RawI8Quant
        | PayloadEncoding::RawBitPacked => {}
        PayloadEncoding::ArrowIpc => {
            // Arrow IPC stream/file messages carry at least the 4-byte continuation
            // marker (0xFFFFFFFF) or legacy length + 4-byte metadata length (>= 8 bytes).
            if bytes.len() < 8 {
                return Err(PayloadError::InvalidTensorPayload(
                    "arrow_ipc payload requires at least 8 header bytes".to_string(),
                ));
            }
        }
        PayloadEncoding::FlatbufTensor => {
            if bytes.len() < 8 {
                return Err(PayloadError::InvalidTensorPayload(
                    "flatbuf_tensor payload requires at least 8 bytes".to_string(),
                ));
            }
            let root_off = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let root_off_usize = usize::try_from(root_off).unwrap_or(usize::MAX);
            if root_off_usize < 4 || root_off_usize >= bytes.len() {
                return Err(PayloadError::InvalidTensorPayload(format!(
                    "flatbuf_tensor root table offset {root_off} out of bounds (len={})",
                    bytes.len()
                )));
            }
        }
        PayloadEncoding::Utf8Text
        | PayloadEncoding::TypedJson
        | PayloadEncoding::StructuredCbor
        | PayloadEncoding::BinaryBlob => {}
    }
    Ok(())
}

/// Encode `f32` elements into little-endian `raw_f32_le` bytes.
#[must_use]
pub fn encode_raw_f32_le(values: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len().saturating_mul(4));
    for &v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Decode little-endian `raw_f32_le` bytes into `f32` elements.
///
/// # Errors
/// Returns [`PayloadError::InvalidTensorPayload`] if `bytes` is empty or misaligned.
pub fn decode_raw_f32_le(bytes: &[u8]) -> Result<Vec<f32>, PayloadError> {
    validate_tensor_bytes(PayloadEncoding::RawF32Le, bytes)?;
    let mut out = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.as_chunks::<4>().0 {
        out.push(f32::from_le_bytes(*chunk));
    }
    Ok(out)
}

/// Convert one `f32` value to IEEE-754 binary16 bits (round-to-nearest-even).
#[must_use]
fn f32_to_f16_bits(val: f32) -> u16 {
    let bits = val.to_bits();
    let sign = u16::try_from((bits >> 16) & 0x8000).unwrap_or(0);
    let exp = (bits >> 23) & 0xFF;
    let frac = bits & 0x007F_FFFF;

    if exp == 0xFF {
        // Inf or NaN
        return if frac == 0 {
            sign | 0x7C00
        } else {
            sign | 0x7E00
        };
    }
    let unbiased = i32::try_from(exp).unwrap_or(0) - 127;
    if unbiased > 15 {
        return sign | 0x7C00; // overflow -> Inf
    }
    if unbiased < -24 {
        return sign; // underflow -> signed zero
    }
    if unbiased < -14 {
        // Subnormal binary16
        let mant = frac | 0x0080_0000;
        let shift = u32::try_from(-14 - unbiased + 13).unwrap_or(24);
        let half_mant = u16::try_from(mant >> shift).unwrap_or(0);
        return sign | half_mant;
    }
    let half_exp = u16::try_from(unbiased + 15).unwrap_or(0);
    let half_frac = u16::try_from(frac >> 13).unwrap_or(0);
    sign | (half_exp << 10) | half_frac
}

/// Convert one IEEE-754 binary16 bit pattern back to `f32`.
#[must_use]
fn f16_bits_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = u32::from((bits >> 10) & 0x1F);
    let frac = u32::from(bits & 0x03FF);

    let f32_bits = if exp == 0 {
        if frac == 0 {
            sign
        } else {
            // Subnormal binary16 -> normalized f32
            let mut m = frac;
            let mut e: u32 = 127 - 14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e = e.saturating_sub(1);
            }
            m &= 0x03FF;
            sign | (e << 23) | (m << 13)
        }
    } else if exp == 0x1F {
        if frac == 0 {
            sign | 0x7F80_0000
        } else {
            sign | 0x7FC0_0000 | (frac << 13)
        }
    } else {
        sign | ((exp + (127 - 15)) << 23) | (frac << 13)
    };
    f32::from_bits(f32_bits)
}

/// Encode `f32` values into little-endian IEEE-754 binary16 (`raw_f16_le`) bytes.
#[must_use]
pub fn encode_raw_f16_le(values: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len().saturating_mul(2));
    for &v in values {
        out.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes());
    }
    out
}

/// Decode little-endian IEEE-754 binary16 (`raw_f16_le`) bytes into `f32` values.
///
/// # Errors
/// Returns [`PayloadError::InvalidTensorPayload`] if `bytes` is empty or misaligned.
pub fn decode_raw_f16_le(bytes: &[u8]) -> Result<Vec<f32>, PayloadError> {
    validate_tensor_bytes(PayloadEncoding::RawF16Le, bytes)?;
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        out.push(f16_bits_to_f32(u16::from_le_bytes(*chunk)));
    }
    Ok(out)
}

/// Encode `f32` values into little-endian `bfloat16` (`raw_bf16_le`) bytes.
#[must_use]
pub fn encode_raw_bf16_le(values: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len().saturating_mul(2));
    for &v in values {
        let top = u16::try_from(v.to_bits() >> 16).unwrap_or(0);
        out.extend_from_slice(&top.to_le_bytes());
    }
    out
}

/// Decode little-endian `bfloat16` (`raw_bf16_le`) bytes into `f32` values.
///
/// # Errors
/// Returns [`PayloadError::InvalidTensorPayload`] if `bytes` is empty or misaligned.
pub fn decode_raw_bf16_le(bytes: &[u8]) -> Result<Vec<f32>, PayloadError> {
    validate_tensor_bytes(PayloadEncoding::RawBf16Le, bytes)?;
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let top = u32::from(u16::from_le_bytes(*chunk));
        out.push(f32::from_bits(top << 16));
    }
    Ok(out)
}

/// Encode signed INT8 quantized values into `raw_i8_quant` bytes.
#[must_use]
pub fn encode_raw_i8_quant(values: &[i8]) -> Vec<u8> {
    values.iter().map(|&v| v.to_le_bytes()[0]).collect()
}

/// Decode `raw_i8_quant` bytes into signed INT8 values.
///
/// # Errors
/// Returns [`PayloadError::InvalidTensorPayload`] if `bytes` is empty.
pub fn decode_raw_i8_quant(bytes: &[u8]) -> Result<Vec<i8>, PayloadError> {
    validate_tensor_bytes(PayloadEncoding::RawI8Quant, bytes)?;
    Ok(bytes.iter().map(|&b| i8::from_le_bytes([b])).collect())
}

/// Encode binary flags (LSB-first per byte) into `raw_bit_packed` bytes.
#[must_use]
pub fn encode_raw_bit_packed(bits: &[bool]) -> Vec<u8> {
    let byte_len = bits.len().div_ceil(8);
    let mut out = vec![0u8; byte_len];
    for (idx, &bit) in bits.iter().enumerate() {
        if bit {
            out[idx / 8] |= 1u8 << (idx % 8);
        }
    }
    out
}

/// Decode `bit_count` LSB-first bits from `raw_bit_packed` bytes.
///
/// # Errors
/// Returns [`PayloadError::InvalidTensorPayload`] if `bytes` is empty or shorter
/// than `bit_count.div_ceil(8)`.
pub fn decode_raw_bit_packed(bytes: &[u8], bit_count: usize) -> Result<Vec<bool>, PayloadError> {
    validate_tensor_bytes(PayloadEncoding::RawBitPacked, bytes)?;
    let needed = bit_count.div_ceil(8);
    if bytes.len() < needed {
        return Err(PayloadError::InvalidTensorPayload(format!(
            "raw_bit_packed has {} bytes, need at least {needed} for {bit_count} bits",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(bit_count);
    for idx in 0..bit_count {
        out.push((bytes[idx / 8] & (1u8 << (idx % 8))) != 0);
    }
    Ok(out)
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

    #[test]
    fn tensor_encodings_round_trip_and_reject_misaligned_buffers() {
        let f32_vals = [1.5_f32, -0.25_f32, 0.0_f32, 42.0_f32];
        let f32_bytes = encode_raw_f32_le(&f32_vals);
        assert_eq!(decode_raw_f32_le(&f32_bytes).unwrap(), f32_vals);
        assert!(decode_raw_f32_le(&[1, 2, 3]).is_err());

        let f16_bytes = encode_raw_f16_le(&f32_vals);
        let f16_back = decode_raw_f16_le(&f16_bytes).unwrap();
        for (a, b) in f32_vals.iter().zip(f16_back.iter()) {
            assert!((a - b).abs() < 1e-2, "f16 mismatch: {a} vs {b}");
        }
        assert!(decode_raw_f16_le(&[0x00]).is_err());

        let bf16_bytes = encode_raw_bf16_le(&f32_vals);
        let bf16_back = decode_raw_bf16_le(&bf16_bytes).unwrap();
        for (a, b) in f32_vals.iter().zip(bf16_back.iter()) {
            assert!((a - b).abs() < 0.5, "bf16 mismatch: {a} vs {b}");
        }

        let i8_vals = [-128_i8, -1, 0, 7, 127];
        let i8_bytes = encode_raw_i8_quant(&i8_vals);
        assert_eq!(decode_raw_i8_quant(&i8_bytes).unwrap(), i8_vals);
        assert!(decode_raw_i8_quant(&[]).is_err());

        let bits = [true, false, true, true, false, false, false, true, true];
        let packed = encode_raw_bit_packed(&bits);
        assert_eq!(decode_raw_bit_packed(&packed, bits.len()).unwrap(), bits);

        let p_f32 = MemoryPayload::from_tensor_bytes(PayloadEncoding::RawF32Le, f32_bytes).unwrap();
        let p_i8 =
            MemoryPayload::from_tensor_bytes(PayloadEncoding::RawI8Quant, vec![0; 16]).unwrap();
        assert_eq!(p_f32.encoding(), PayloadEncoding::RawF32Le);
        assert_eq!(p_f32.content_column_projection(), "");
        assert_ne!(
            p_f32.attestation_fold().unwrap(),
            p_i8.attestation_fold().unwrap()
        );
    }

    #[test]
    fn error_tags_display_and_tensor_framing_validation() {
        let je = PayloadError::JsonEncode("boom".to_string());
        assert_eq!(je.tag(), "payload_json_encode");
        assert_eq!(je.to_string(), "payload_json_encode: boom");

        let te = PayloadError::InvalidTensorPayload("bad".to_string());
        assert_eq!(te.tag(), "payload_invalid_tensor");
        assert_eq!(te.to_string(), "payload_invalid_tensor: bad");

        // Non-tensor encodings fail validate_tensor_bytes.
        for enc in [
            PayloadEncoding::Utf8Text,
            PayloadEncoding::TypedJson,
            PayloadEncoding::StructuredCbor,
            PayloadEncoding::BinaryBlob,
        ] {
            let err = validate_tensor_bytes(enc, &[1, 2, 3, 4, 5, 6, 7, 8])
                .expect_err("non-tensor must fail");
            assert_eq!(err.tag(), "payload_invalid_tensor");
        }

        // Arrow IPC requires >= 8 header bytes.
        assert!(validate_tensor_bytes(PayloadEncoding::ArrowIpc, &[0u8; 7]).is_err());
        assert!(validate_tensor_bytes(PayloadEncoding::ArrowIpc, &[0u8; 8]).is_ok());

        // FlatbufTensor requires >= 8 bytes and valid root_off in [4, len).
        assert!(validate_tensor_bytes(PayloadEncoding::FlatbufTensor, &[0u8; 7]).is_err());
        let mut bad_small_off = [0u8; 8];
        bad_small_off[..4].copy_from_slice(&3u32.to_le_bytes());
        assert!(validate_tensor_bytes(PayloadEncoding::FlatbufTensor, &bad_small_off).is_err());
        let mut bad_oob_off = [0u8; 8];
        bad_oob_off[..4].copy_from_slice(&8u32.to_le_bytes());
        assert!(validate_tensor_bytes(PayloadEncoding::FlatbufTensor, &bad_oob_off).is_err());
        let mut valid_fb = [0u8; 8];
        valid_fb[..4].copy_from_slice(&4u32.to_le_bytes());
        assert!(validate_tensor_bytes(PayloadEncoding::FlatbufTensor, &valid_fb).is_ok());

        // decode_raw_bit_packed rejects buffers shorter than bit_count.div_ceil(8).
        let err = decode_raw_bit_packed(&[0xFF], 9).expect_err("short bit-packed buffer");
        assert!(err.to_string().contains("need at least 2"));
    }

    #[test]
    fn f16_edge_cases_inf_nan_overflow_and_subnormals() {
        let special_f32 = [
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
            1e6_f32,
            -1e6_f32,
            1e-10_f32,
            3.0e-5_f32,
            -3.0e-5_f32,
        ];
        let encoded = encode_raw_f16_le(&special_f32);
        let decoded = decode_raw_f16_le(&encoded).expect("decode f16 special values");
        assert_eq!(decoded.len(), special_f32.len());
        assert!(decoded[0].is_infinite() && decoded[0].is_sign_positive());
        assert!(decoded[1].is_infinite() && decoded[1].is_sign_negative());
        assert!(decoded[2].is_nan());
        assert!(decoded[3].is_infinite() && decoded[3].is_sign_positive());
        assert!(decoded[4].is_infinite() && decoded[4].is_sign_negative());
        assert_eq!(decoded[5], 0.0);
        assert!(decoded[6] > 0.0 && decoded[6] < 1e-4);
        assert!(decoded[7] < 0.0 && decoded[7] > -1e-4);

        // Explicit binary16 subnormal, +/-Inf, and NaN bit patterns.
        let mut raw = Vec::new();
        for bits in [0x0001u16, 0x8001u16, 0x7C00u16, 0xFC00u16, 0x7E01u16] {
            raw.extend_from_slice(&bits.to_le_bytes());
        }
        let vals = decode_raw_f16_le(&raw).expect("decode explicit f16 bit patterns");
        assert!(vals[0] > 0.0 && vals[0] < 1e-6);
        assert!(vals[1] < 0.0 && vals[1] > -1e-6);
        assert!(vals[2].is_infinite() && vals[2].is_sign_positive());
        assert!(vals[3].is_infinite() && vals[3].is_sign_negative());
        assert!(vals[4].is_nan());
    }
}

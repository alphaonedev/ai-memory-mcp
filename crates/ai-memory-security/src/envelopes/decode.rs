// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared profile-restricted structural CBOR decoder for v1.1.0 `D7`/`D10`/
//! `D11`/`D12` envelopes (`CV-B3`, `CV-B4`).
//!
//! Mirrors [`crate::identity::re_anchor`]'s pinned profile: definite-length
//! arrays of `{uint, nint, bytes, text}` with shortest-form lengths/integers
//! only. Rejects floats, maps, tags, `null`, indefinite lengths, non-minimal
//! integers, invalid UTF-8, and trailing bytes.

use std::fmt;

/// CBOR major type 0 — unsigned integer.
const MT_UINT: u8 = 0;
/// CBOR major type 1 — negative integer.
const MT_NINT: u8 = 1;
/// CBOR major type 2 — byte string.
const MT_BYTES: u8 = 2;
/// CBOR major type 3 — UTF-8 text string.
const MT_TEXT: u8 = 3;
/// CBOR major type 4 — array.
const MT_ARRAY: u8 = 4;

/// Number of bits a CBOR major type occupies at the top of the head byte.
const MAJOR_SHIFT: u8 = 5;
/// Largest inline argument value (`0..=23`).
const ARG_INLINE_MAX: u64 = 23;

/// Structural decode error for profile-restricted CBOR envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeDecodeError {
    /// Input ended before a complete item could be read.
    Truncated,
    /// Additional-information code was reserved / indefinite (`28..=31`).
    ReservedAdditionalInfo,
    /// Integer or length was not encoded in shortest form.
    NonMinimalInt,
    /// Major type did not match the expected position schema.
    WrongMajorType,
    /// Signed integer value did not fit in `i64`.
    IntOverflow,
    /// Outer array element count did not match the frozen schema.
    WrongElementCount {
        /// Expected element count.
        expected: usize,
        /// Actual decoded count.
        actual: usize,
    },
    /// Element `[0]` domain tag did not match the envelope's Appendix A.5 tag.
    WrongDomainTag,
    /// Text element was not valid UTF-8.
    InvalidUtf8,
    /// Presence-encoded optional array had an invalid discriminator/length.
    InvalidPresence,
    /// Boolean encoded as a value other than `0` or `1`.
    InvalidBool,
    /// Unrecognized `VerifierKind` integer value (`1..=4`; full `u64` preserved).
    UnknownVerifierKind(u64),
    /// Unrecognized `ClassificationLevel` token.
    UnknownClassification(String),
    /// Unconsumed trailing bytes remained after the record.
    TrailingBytes,
}

impl EnvelopeDecodeError {
    /// Stable machine-readable tag for logs and wire envelopes.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Truncated => "envelope_decode_truncated",
            Self::ReservedAdditionalInfo => "envelope_decode_reserved_ai",
            Self::NonMinimalInt => "envelope_decode_non_minimal_int",
            Self::WrongMajorType => "envelope_decode_wrong_major_type",
            Self::IntOverflow => "envelope_decode_int_overflow",
            Self::WrongElementCount { .. } => "envelope_decode_wrong_element_count",
            Self::WrongDomainTag => "envelope_decode_wrong_domain_tag",
            Self::InvalidUtf8 => "envelope_decode_invalid_utf8",
            Self::InvalidPresence => "envelope_decode_invalid_presence",
            Self::InvalidBool => "envelope_decode_invalid_bool",
            Self::UnknownVerifierKind(_) => "envelope_decode_unknown_verifier_kind",
            Self::UnknownClassification(_) => "envelope_decode_unknown_classification",
            Self::TrailingBytes => "envelope_decode_trailing_bytes",
        }
    }
}

impl fmt::Display for EnvelopeDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.tag())
    }
}

impl std::error::Error for EnvelopeDecodeError {}

/// Cursor over canonical profile-restricted CBOR bytes.
pub struct CborReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> CborReader<'a> {
    /// Create a reader starting at byte offset `0`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Read one shortest-form CBOR head `(major_type, argument)`.
    fn read_head(&mut self) -> Result<(u8, u64), EnvelopeDecodeError> {
        let head = *self
            .buf
            .get(self.pos)
            .ok_or(EnvelopeDecodeError::Truncated)?;
        self.pos += 1;
        let major = head >> MAJOR_SHIFT;
        let info = head & 0x1f;
        let arg = match info {
            0..=23 => u64::from(info),
            24 => {
                let v = self.take_be(1)?;
                if v <= ARG_INLINE_MAX {
                    return Err(EnvelopeDecodeError::NonMinimalInt);
                }
                v
            }
            25 => {
                let v = self.take_be(2)?;
                if v <= u64::from(u8::MAX) {
                    return Err(EnvelopeDecodeError::NonMinimalInt);
                }
                v
            }
            26 => {
                let v = self.take_be(4)?;
                if v <= u64::from(u16::MAX) {
                    return Err(EnvelopeDecodeError::NonMinimalInt);
                }
                v
            }
            27 => {
                let v = self.take_be(8)?;
                if v <= u64::from(u32::MAX) {
                    return Err(EnvelopeDecodeError::NonMinimalInt);
                }
                v
            }
            _ => return Err(EnvelopeDecodeError::ReservedAdditionalInfo),
        };
        Ok((major, arg))
    }

    fn take_be(&mut self, n: usize) -> Result<u64, EnvelopeDecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(EnvelopeDecodeError::Truncated)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(EnvelopeDecodeError::Truncated)?;
        let mut val: u64 = 0;
        for &b in slice {
            val = (val << 8) | u64::from(b);
        }
        self.pos = end;
        Ok(val)
    }

    fn read_payload(&mut self, len: u64) -> Result<&'a [u8], EnvelopeDecodeError> {
        let len = usize::try_from(len).map_err(|_| EnvelopeDecodeError::Truncated)?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or(EnvelopeDecodeError::Truncated)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(EnvelopeDecodeError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    /// Expect an array header with exact length `expected`.
    ///
    /// # Errors
    /// Returns [`EnvelopeDecodeError`] on truncation, wrong major type, or length mismatch.
    pub fn expect_array(&mut self, expected: usize) -> Result<(), EnvelopeDecodeError> {
        let (major, arg) = self.read_head()?;
        if major != MT_ARRAY {
            return Err(EnvelopeDecodeError::WrongMajorType);
        }
        let actual = usize::try_from(arg).map_err(|_| EnvelopeDecodeError::WrongElementCount {
            expected,
            actual: usize::MAX,
        })?;
        if actual != expected {
            return Err(EnvelopeDecodeError::WrongElementCount { expected, actual });
        }
        Ok(())
    }

    /// Expect the Appendix A.5 domain tag string at element `[0]`.
    ///
    /// # Errors
    /// Returns [`EnvelopeDecodeError::WrongDomainTag`] if element `[0]` does not match.
    pub fn expect_domain(&mut self, expected: &str) -> Result<(), EnvelopeDecodeError> {
        let tag = self.read_text()?;
        if tag != expected {
            return Err(EnvelopeDecodeError::WrongDomainTag);
        }
        Ok(())
    }

    /// Read an unsigned integer (`mt0`).
    ///
    /// # Errors
    /// Returns [`EnvelopeDecodeError`] on truncation, non-minimal int, or wrong major type.
    pub fn read_uint(&mut self) -> Result<u64, EnvelopeDecodeError> {
        let (major, arg) = self.read_head()?;
        if major != MT_UINT {
            return Err(EnvelopeDecodeError::WrongMajorType);
        }
        Ok(arg)
    }

    /// Read a signed `i64` integer (`mt0` or `mt1`).
    ///
    /// # Errors
    /// Returns [`EnvelopeDecodeError::IntOverflow`] if outside `i64::MIN..=i64::MAX`.
    pub fn read_i64(&mut self) -> Result<i64, EnvelopeDecodeError> {
        let (major, arg) = self.read_head()?;
        match major {
            MT_UINT => i64::try_from(arg).map_err(|_| EnvelopeDecodeError::IntOverflow),
            MT_NINT => {
                // Encoded value is -1 - arg.
                let positive = i64::try_from(arg).map_err(|_| EnvelopeDecodeError::IntOverflow)?;
                (-1i64)
                    .checked_sub(positive)
                    .ok_or(EnvelopeDecodeError::IntOverflow)
            }
            _ => Err(EnvelopeDecodeError::WrongMajorType),
        }
    }

    /// Read a boolean encoded strictly as `Uint(0)` or `Uint(1)`.
    ///
    /// # Errors
    /// Returns [`EnvelopeDecodeError::InvalidBool`] for any integer other than `0` or `1`.
    pub fn read_bool(&mut self) -> Result<bool, EnvelopeDecodeError> {
        match self.read_uint()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(EnvelopeDecodeError::InvalidBool),
        }
    }

    /// Read a definite-length UTF-8 text string (`mt3`).
    ///
    /// # Errors
    /// Returns [`EnvelopeDecodeError`] on invalid UTF-8 or wrong major type.
    pub fn read_text(&mut self) -> Result<String, EnvelopeDecodeError> {
        let (major, len) = self.read_head()?;
        if major != MT_TEXT {
            return Err(EnvelopeDecodeError::WrongMajorType);
        }
        let bytes = self.read_payload(len)?;
        std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| EnvelopeDecodeError::InvalidUtf8)
    }

    /// Read a definite-length byte string (`mt2`).
    ///
    /// # Errors
    /// Returns [`EnvelopeDecodeError`] on truncation or wrong major type.
    pub fn read_bytes(&mut self) -> Result<Vec<u8>, EnvelopeDecodeError> {
        let (major, len) = self.read_head()?;
        if major != MT_BYTES {
            return Err(EnvelopeDecodeError::WrongMajorType);
        }
        Ok(self.read_payload(len)?.to_vec())
    }

    /// Read a presence-encoded optional text element (`[0]` or `[1, text]`).
    ///
    /// # Errors
    /// Returns [`EnvelopeDecodeError::InvalidPresence`] for invalid flags/lengths.
    pub fn read_optional_text(&mut self) -> Result<Option<String>, EnvelopeDecodeError> {
        let (major, len) = self.read_head()?;
        if major != MT_ARRAY {
            return Err(EnvelopeDecodeError::WrongMajorType);
        }
        match len {
            1 => {
                if self.read_uint()? != 0 {
                    return Err(EnvelopeDecodeError::InvalidPresence);
                }
                Ok(None)
            }
            2 => {
                if self.read_uint()? != 1 {
                    return Err(EnvelopeDecodeError::InvalidPresence);
                }
                Ok(Some(self.read_text()?))
            }
            _ => Err(EnvelopeDecodeError::InvalidPresence),
        }
    }

    /// Ensure zero trailing bytes remain in the input buffer.
    ///
    /// # Errors
    /// Returns [`EnvelopeDecodeError::TrailingBytes`] when bytes remain.
    pub fn finish(&self) -> Result<(), EnvelopeDecodeError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(EnvelopeDecodeError::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_reserved_ai_non_minimal_ints_and_truncation() {
        assert_eq!(
            CborReader::new(&[]).read_uint(),
            Err(EnvelopeDecodeError::Truncated)
        );
        // Indefinite array (major 4, info 31 -> 0x9f).
        assert_eq!(
            CborReader::new(&[0x9f]).expect_array(1),
            Err(EnvelopeDecodeError::ReservedAdditionalInfo)
        );
        // Non-minimal 1-byte uint for 5 (0x18 0x05).
        assert_eq!(
            CborReader::new(&[0x18, 0x05]).read_uint(),
            Err(EnvelopeDecodeError::NonMinimalInt)
        );
        // Non-minimal 2-byte uint for 100 (0x19 0x00 0x64).
        assert_eq!(
            CborReader::new(&[0x19, 0x00, 0x64]).read_uint(),
            Err(EnvelopeDecodeError::NonMinimalInt)
        );
        // Non-minimal 4-byte uint for 1000.
        assert_eq!(
            CborReader::new(&[0x1a, 0x00, 0x00, 0x03, 0xe8]).read_uint(),
            Err(EnvelopeDecodeError::NonMinimalInt)
        );
        // Non-minimal 8-byte uint for 70_000.
        assert_eq!(
            CborReader::new(&[0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x11, 0x70]).read_uint(),
            Err(EnvelopeDecodeError::NonMinimalInt)
        );
    }

    #[test]
    fn rejects_wrong_types_invalid_bool_utf8_presence_and_overflow() {
        assert_eq!(
            CborReader::new(&[0x01]).expect_array(1),
            Err(EnvelopeDecodeError::WrongMajorType)
        );
        assert_eq!(
            CborReader::new(&[0x82]).expect_array(1),
            Err(EnvelopeDecodeError::WrongElementCount {
                expected: 1,
                actual: 2
            })
        );
        let mut dom = CborReader::new(&[0x61, b'x']);
        assert_eq!(
            dom.expect_domain("y"),
            Err(EnvelopeDecodeError::WrongDomainTag)
        );
        assert_eq!(
            CborReader::new(&[0x61, b'x']).read_uint(),
            Err(EnvelopeDecodeError::WrongMajorType)
        );
        assert_eq!(
            CborReader::new(&[0x61, b'x']).read_i64(),
            Err(EnvelopeDecodeError::WrongMajorType)
        );
        assert_eq!(
            CborReader::new(&[0x00]).read_text(),
            Err(EnvelopeDecodeError::WrongMajorType)
        );
        assert_eq!(
            CborReader::new(&[0x61, 0xff]).read_text(),
            Err(EnvelopeDecodeError::InvalidUtf8)
        );
        assert_eq!(
            CborReader::new(&[0x00]).read_bytes(),
            Err(EnvelopeDecodeError::WrongMajorType)
        );
        assert_eq!(
            CborReader::new(&[0x02]).read_bool(),
            Err(EnvelopeDecodeError::InvalidBool)
        );
        // Uint > i64::MAX overflows read_i64.
        assert_eq!(
            CborReader::new(&[0x1b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).read_i64(),
            Err(EnvelopeDecodeError::IntOverflow)
        );
        // Invalid presence encodings.
        assert_eq!(
            CborReader::new(&[0x00]).read_optional_text(),
            Err(EnvelopeDecodeError::WrongMajorType)
        );
        assert_eq!(
            CborReader::new(&[0x81, 0x01]).read_optional_text(),
            Err(EnvelopeDecodeError::InvalidPresence)
        );
        assert_eq!(
            CborReader::new(&[0x82, 0x00, 0x60]).read_optional_text(),
            Err(EnvelopeDecodeError::InvalidPresence)
        );
        assert_eq!(
            CborReader::new(&[0x83, 0x01, 0x60, 0x60]).read_optional_text(),
            Err(EnvelopeDecodeError::InvalidPresence)
        );
        assert!(
            EnvelopeDecodeError::TrailingBytes
                .to_string()
                .contains("trailing_bytes")
        );
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) protocol enums and classification types shared
//! across `mcp` and `http` without introducing `http <-> mcp` cross-edges.
//!
//! Zero SQL, zero `rusqlite`/`sqlx`/`axum`/`tokio`, zero L1+ imports.

use crate::errors::msg;

/// Sanitized caller-facing text for storage/DB failures.
pub const DB_ERROR_TEXT: &str = "internal storage error";

/// The closed class of a skill read failure. A resource-path variant borrows
/// the caller's request path, never the store's text (#9174 R2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillReadClass<'a> {
    NotFound,
    DigestMismatch,
    SignatureInvalid,
    SignerKeyUnavailable,
    /// A row names a signer but carries no signature (#8834).
    SignatureMissing,
    /// Every other integrity-family text: fixed skill-level text.
    ResourceIntegrity,
    ResourcePathRequired,
    ResourceNotFound(&'a str),
    ResourceReferenceOnly(&'a str),
    /// A stored blob failed to decode (`ZSTD_DECOMPRESS_PREFIX` family).
    Decode,
    /// The store failed (the sanitized [`DB_ERROR_TEXT`] class).
    Substrate,
    /// Text outside this vocabulary.
    Internal,
}

impl<'a> SkillReadClass<'a> {
    /// Classify `e` by exact comparison with our own builders' text for this
    /// request; only the integrity family is matched by its fixed prefix.
    #[must_use]
    pub fn classify(e: &str, skill_id: &str, resource_path: Option<&'a str>) -> Self {
        if e == msg::skill_not_found(skill_id) {
            return Self::NotFound;
        }
        if e == msg::skill_digest_mismatch(skill_id) {
            return Self::DigestMismatch;
        }
        if e == msg::skill_signature_invalid(skill_id) {
            return Self::SignatureInvalid;
        }
        if e == msg::skill_signer_key_unavailable(skill_id) {
            return Self::SignerKeyUnavailable;
        }
        if e == msg::skill_signature_missing(skill_id) {
            return Self::SignatureMissing;
        }
        if e.starts_with(msg::SKILL_INTEGRITY_FAILED) {
            return Self::ResourceIntegrity;
        }
        if e == msg::SKILL_RESOURCE_PATH_REQUIRED {
            return Self::ResourcePathRequired;
        }
        if e.starts_with(msg::ZSTD_DECOMPRESS_PREFIX) {
            return Self::Decode;
        }
        if e == DB_ERROR_TEXT {
            return Self::Substrate;
        }
        if let Some(path) = resource_path {
            if e == msg::skill_resource_not_found(skill_id, path) {
                return Self::ResourceNotFound(path);
            }
            if e == msg::skill_resource_reference_only(path) {
                return Self::ResourceReferenceOnly(path);
            }
        }
        Self::Internal
    }

    /// `true` for classes whose raw text is operator detail.
    #[must_use]
    pub const fn is_sanitized(self) -> bool {
        matches!(self, Self::Decode | Self::Substrate | Self::Internal)
    }

    /// The caller text of this class, rebuilt from our own builders.
    #[must_use]
    pub fn caller_text(self, skill_id: &str) -> String {
        match self {
            Self::NotFound => msg::skill_not_found(skill_id),
            Self::DigestMismatch => msg::skill_digest_mismatch(skill_id),
            Self::SignatureInvalid => msg::skill_signature_invalid(skill_id),
            Self::SignerKeyUnavailable => msg::skill_signer_key_unavailable(skill_id),
            Self::SignatureMissing => msg::skill_signature_missing(skill_id),
            Self::ResourceIntegrity => msg::skill_integrity_failed(skill_id),
            Self::ResourcePathRequired => msg::SKILL_RESOURCE_PATH_REQUIRED.to_owned(),
            Self::ResourceNotFound(path) => msg::skill_resource_not_found(skill_id, path),
            Self::ResourceReferenceOnly(path) => msg::skill_resource_reference_only(path),
            Self::Decode | Self::Substrate | Self::Internal => {
                msg::INTERNAL_SERVER_ERROR.to_owned()
            }
        }
    }
}

/// Negotiated response shape version for `memory_capabilities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilitiesAccept {
    V1,
    V2,
    V3,
}

impl CapabilitiesAccept {
    /// Parse the wire value sent by the client. Unknown / missing values fall
    /// back to `V3` (the default since v0.7.0 A5).
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "v1" | "1" => Self::V1,
            "v2" | "2" => Self::V2,
            _ => Self::V3,
        }
    }
}

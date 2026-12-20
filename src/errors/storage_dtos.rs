// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 typed error/refusal DTOs downcast by [`crate::errors::MemoryError`].
//!
//! Lifted out of `crate::storage`, `crate::export_sealed`, and `crate::mcp`
//! so `From<anyhow::Error> for MemoryError` downcasts each typed root inside
//! L0 with zero upward edges. Re-exported verbatim from each originating
//! module so all callers keep their historical paths.

use std::fmt;

use crate::errors::{error_codes, msg};

/// v0.7.0 Provenance Gap 1 (issue #884) — typed optimistic-concurrency
/// error returned by `update_with_expected_version` when the caller
/// passed `expected_version` and the stored row's current `version`
/// has drifted. Carries both expected + current so the caller can
/// surface a useful diagnostic and choose between re-read+re-apply
/// or bubbling CONFLICT upstream.
#[derive(Debug, Clone)]
pub struct VersionConflict {
    pub id: String,
    pub expected: i64,
    pub current: i64,
}

impl fmt::Display for VersionConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CONFLICT: memory {} expected_version={} but stored version={}",
            self.id, self.expected, self.current
        )
    }
}

impl std::error::Error for VersionConflict {}

/// The export refused because the source holds rows sealed at rest (#10061).
///
/// The message names the table, the number of sealed rows and the first row
/// id; it never carries content (the content was never decrypted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedExportRefused {
    /// The table the sealed rows are in.
    pub table: &'static str,
    /// How many rows of the read were sealed.
    pub count: usize,
    /// The id of the first sealed row met.
    pub first_id: String,
}

impl fmt::Display for SealedExportRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{code}: {count} row(s) of {table} are sealed at rest (first id {id}); \
             no export format carries the at-rest envelope, so the export is refused \
             and nothing was written. Move an encrypted store with backup/restore (#10028)",
            code = error_codes::SEALED_EXPORT_REFUSED,
            count = self.count,
            table = self.table,
            id = self.first_id,
        )
    }
}

impl std::error::Error for SealedExportRefused {}

/// #8832 — why `memory_skill_register` refused caller-supplied metadata.
/// A type, so each refusal class maps to one fixed message and one wire code
/// (ERRORS-09), and no message ever echoes a principal id back to the caller.
/// The HTTP register route downcasts it to pick the status and `code`
/// (the `AGENT_ID_MISMATCH` pattern of `src/handlers/create.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegisterMetadataRefusal {
    /// A substrate-reserved key other than the top-level scope binding, at
    /// any depth (a nested `_visibility` included).
    ReservedKey,
    /// The top-level scope binding is not exactly the shape promote stamps:
    /// an object with exactly the keys `scope` and `agent_id`, both strings.
    MalformedBinding,
    /// The binding scope is not a canonical `MemoryScope::as_str()` token
    /// (unknown, differently cased, or the legacy-broad federation token).
    ScopeInvalid,
    /// The scope binding names a principal other than the registering one.
    ForeignBinding,
    /// The binding scope is one the registering principal is not a member
    /// of in the skill's namespace (it could not read its own skill).
    ScopeNotMember,
    /// No resolved principal (anonymous, unset/host default, or a reserved
    /// identity): no binding is accepted at all.
    UnresolvedPrincipal,
    /// A bound register would supersede a current skill of the same
    /// namespace and name that is not bound to the same principal.
    ShadowsExisting,
}

impl RegisterMetadataRefusal {
    /// The fixed caller-facing refusal text for this class.
    #[must_use]
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::ReservedKey => msg::SKILL_RESERVED_METADATA_KEY,
            Self::MalformedBinding => msg::SKILL_VISIBILITY_BINDING_MALFORMED,
            Self::ScopeInvalid => msg::SKILL_VISIBILITY_SCOPE_INVALID,
            Self::ForeignBinding => msg::SKILL_VISIBILITY_BINDING_FOREIGN,
            Self::ScopeNotMember => msg::SKILL_VISIBILITY_SCOPE_NOT_MEMBER,
            Self::UnresolvedPrincipal => msg::SKILL_VISIBILITY_PRINCIPAL_UNRESOLVED,
            Self::ShadowsExisting => msg::SKILL_VISIBILITY_SHADOWS_EXISTING,
        }
    }

    /// The typed wire code for this class (`error_codes::*`).
    #[must_use]
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::ForeignBinding => error_codes::AGENT_ID_MISMATCH,
            Self::UnresolvedPrincipal => error_codes::IDENTITY_REQUIRED,
            Self::ShadowsExisting => error_codes::CONFLICT,
            Self::ReservedKey
            | Self::MalformedBinding
            | Self::ScopeInvalid
            | Self::ScopeNotMember => error_codes::VALIDATION_FAILED,
        }
    }
}

impl fmt::Display for RegisterMetadataRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for RegisterMetadataRefusal {}

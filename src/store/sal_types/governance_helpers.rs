// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic governance standard corruption classifiers and warnings
//! lifted from `crate::storage::governance_read` (`ai-memory-sal` L3 leaf).

pub(crate) use crate::models::standard_metadata::corrupt_standard_of;
pub use crate::models::standard_metadata::{
    classify_standard_metadata, classify_standard_metadata_text, classify_standard_metadata_value,
};
use crate::models::vocab::TRACE_TARGET_GOVERNANCE_POLICY_READ;
use crate::store::sal_types::{CorruptReason, CorruptStandard};

/// Structured WARN for one corrupt standard met while resolving (#4285).
pub(crate) fn warn_corrupt_standard(
    backend: &str,
    namespace: &str,
    standard_id: &str,
    reason: &CorruptReason,
) {
    tracing::warn!(
        target: TRACE_TARGET_GOVERNANCE_POLICY_READ,
        backend = %backend,
        namespace = %namespace,
        standard_id = %standard_id,
        reason = %reason,
        "stored governance standard is corrupt — treated as a SEVERED \
         standard (#2503): the walk continues and write/promote/delete resolve to at \
         least the Owner floor (#4285). A policy that meant stricter than Owner \
         (approve/consensus) is degraded to Owner until repaired. Re-run \
         `memory_namespace_set_standard` for this namespace to restore the typed shape."
    );
}

/// Boot WARN naming every corrupt standard (#4285).
pub fn warn_corrupt_governance_standards(backend: &str, corrupt: &[CorruptStandard]) {
    if corrupt.is_empty() {
        return;
    }
    let listing = corrupt
        .iter()
        .map(|c| format!("{} (standard {}: {})", c.namespace, c.standard_id, c.error))
        .collect::<Vec<_>>()
        .join("; ");
    tracing::warn!(
        target: TRACE_TARGET_GOVERNANCE_POLICY_READ,
        backend = %backend,
        count = corrupt.len(),
        namespaces = %listing,
        "{} namespace governance standard(s) are CORRUPT (metadata.governance does not \
         deserialize) and resolve as SEVERED (Owner floor, #4285) — repair each with \
         `memory_namespace_set_standard`; `ai-memory doctor` reports this as Critical",
        corrupt.len()
    );
}

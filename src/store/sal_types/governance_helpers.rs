// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic governance standard corruption classifiers and warnings
//! lifted from `crate::storage::governance_read` (`ai-memory-sal` L3 leaf).

use crate::models::GovernancePolicy;
use crate::models::vocab::TRACE_TARGET_GOVERNANCE_POLICY_READ;
use crate::store::sal_types::{CorruptReason, CorruptStandard, StandardMetadata};

/// Classify a parsed `metadata` value for a bound governance standard (#4285).
#[must_use]
pub fn classify_standard_metadata_value(metadata: &serde_json::Value) -> StandardMetadata {
    if !metadata.is_object() {
        return StandardMetadata::Corrupt(CorruptReason::MetadataNotObject);
    }
    match GovernancePolicy::from_metadata(metadata) {
        None => StandardMetadata::NoGovernance,
        Some(Ok(p)) => {
            let raw = metadata
                .get(crate::META_KEY_GOVERNANCE)
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            StandardMetadata::Policy(Box::new(p), raw)
        }
        Some(Err(e)) => StandardMetadata::Corrupt(CorruptReason::from_governance_error(&e)),
    }
}

/// Classify the raw stored `metadata` text of a bound standard (#4285).
#[must_use]
pub fn classify_standard_metadata_text(raw: &str) -> StandardMetadata {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(v) => classify_standard_metadata_value(&v),
        Err(e) => StandardMetadata::Corrupt(CorruptReason::from_metadata_error(&e)),
    }
}

/// Census projection of [`classify_standard_metadata_value`]: `Some` iff corrupt.
#[must_use]
pub fn classify_standard_metadata(
    namespace: &str,
    standard_id: &str,
    metadata: &serde_json::Value,
) -> Option<CorruptStandard> {
    corrupt_standard_of(
        namespace,
        standard_id,
        classify_standard_metadata_value(metadata),
    )
}

/// Project a [`StandardMetadata`] into a [`CorruptStandard`] when corrupt.
#[must_use]
pub(crate) fn corrupt_standard_of(
    namespace: &str,
    standard_id: &str,
    class: StandardMetadata,
) -> Option<CorruptStandard> {
    match class {
        StandardMetadata::Corrupt(reason) => Some(CorruptStandard {
            namespace: namespace.to_string(),
            standard_id: standard_id.to_string(),
            error: reason.to_string(),
        }),
        StandardMetadata::NoGovernance | StandardMetadata::Policy(..) => None,
    }
}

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

/// Optional governance pre-write hook. When `Some`, every substrate
/// `INSERT` path consults the closure BEFORE the SQL write; an
/// `Err(reason)` short-circuits the write with no row touched.
///
/// Installation is one-shot (`OnceLock::set`); the daemon `serve`
/// bootstrap is the only caller in production. Re-exported from
/// `crate::storage::GOVERNANCE_PRE_WRITE`.
pub static GOVERNANCE_PRE_WRITE: std::sync::OnceLock<
    Box<dyn Fn(&crate::models::memory::Memory) -> std::result::Result<(), String> + Send + Sync>,
> = std::sync::OnceLock::new();

/// Internal helper consulted by every substrate write path BEFORE
/// the SQL write. When [`GOVERNANCE_PRE_WRITE`] is unset, this is a
/// zero-cost no-op `Ok(())`.
///
/// # Errors
///
/// Wraps a hook refusal reason in [`crate::errors::governance_refusal::GovernanceRefusal`].
#[inline]
pub(crate) fn consult_governance_pre_write(
    mem: &crate::models::memory::Memory,
) -> anyhow::Result<()> {
    if let Some(hook) = GOVERNANCE_PRE_WRITE.get()
        && let Err(reason) = hook(mem)
    {
        return Err(anyhow::Error::new(
            crate::errors::governance_refusal::GovernanceRefusal { reason },
        ));
    }
    Ok(())
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) classification types and parsers for bound
//! namespace-standard `metadata.governance` blobs (#4285 / #4356 / #10749).
//!
//! Zero SQL, zero storage dependencies; shared by `ns_standard_ancestor` (L1),
//! `store::sal_types` (L3), and `storage` (L3) so all layers classify corrupt
//! and unconfigured governance standards identically.

use crate::models::GovernancePolicy;

/// One namespace whose bound standard has corrupt `metadata.governance` (#4285).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorruptStandard {
    pub namespace: String,
    pub standard_id: String,
    pub error: String,
}

/// Value-free reason why a bound standard's metadata is corrupt (#4285).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorruptReason {
    MetadataNotJson {
        category: &'static str,
        line: usize,
        column: usize,
    },
    MetadataNotObject,
    GovernanceShape {
        category: &'static str,
        line: usize,
        column: usize,
    },
}

fn serde_category(e: &serde_json::Error) -> &'static str {
    use serde_json::error::Category;
    match e.classify() {
        Category::Io => "io",
        Category::Syntax => "syntax",
        Category::Data => "data",
        Category::Eof => "eof",
    }
}

impl CorruptReason {
    #[must_use]
    pub fn from_governance_error(e: &serde_json::Error) -> Self {
        Self::GovernanceShape {
            category: serde_category(e),
            line: e.line(),
            column: e.column(),
        }
    }

    #[must_use]
    pub(crate) fn from_metadata_error(e: &serde_json::Error) -> Self {
        Self::MetadataNotJson {
            category: serde_category(e),
            line: e.line(),
            column: e.column(),
        }
    }
}

impl std::fmt::Display for CorruptReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MetadataNotJson {
                category,
                line,
                column,
            } => write!(
                f,
                "metadata is not valid JSON ({category} error, line {line}, column {column})"
            ),
            Self::MetadataNotObject => f.write_str("metadata is not a JSON object"),
            Self::GovernanceShape {
                category,
                line,
                column,
            } => write!(
                f,
                "metadata.governance does not deserialize ({category} error, line {line}, \
                 column {column})"
            ),
        }
    }
}

/// Classification of a bound standard's metadata (#4285).
#[derive(Debug, Clone, PartialEq)]
pub enum StandardMetadata {
    NoGovernance,
    Policy(Box<GovernancePolicy>, serde_json::Value),
    Corrupt(CorruptReason),
}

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

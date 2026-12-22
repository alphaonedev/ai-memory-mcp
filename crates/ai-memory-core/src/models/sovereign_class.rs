// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B5` (#10765) — classification lattice dominance and monotonic
//! inheritance across reflections, atoms, and trajectories.
//!
//! # Fail-closed defaults
//!
//! - Unrecognized, empty, or misspelled classification levels fail closed to
//!   [`ClassificationLevel::Restricted`] (aliased as
//!   [`ClassificationLevel::SOVEREIGN`]).
//! - Default jurisdiction is [`LOCAL_ONLY_JURISDICTION`] (`"LOCAL-ONLY"`).
//! - Derived artifacts (reflections, atoms, trajectories) inherit the
//!   monotonic lattice join (`max` data class, `LOCAL-ONLY` on any mismatch,
//!   stricter retention class). Empty source sets fail closed to
//!   [`ClassificationTuple::local_only_default`].

use std::fmt;

use serde::{Deserialize, Serialize};

/// Fail-closed default jurisdiction blocking cross-domain export.
pub const LOCAL_ONLY_JURISDICTION: &str = "LOCAL-ONLY";

/// Default retention class token.
pub const DEFAULT_RETENTION_CLASS: &str = "standard";

/// Ordered confidentiality/sovereignty classification lattice:
/// `Public < Internal < Confidential < Restricted (Sovereign)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ClassificationLevel {
    /// Publicly distributable data.
    Public = 0,
    /// Internal org-only data.
    Internal = 1,
    /// Confidential data requiring elevated clearance.
    Confidential = 2,
    /// Restricted / Sovereign data — highest lattice element.
    Restricted = 3,
}

/// Errors from strict [`ClassificationLevel`] parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassificationError {
    /// Token did not match any known classification level.
    UnknownLevel(String),
}

impl ClassificationError {
    /// Stable machine-readable tag for logs and wire envelopes.
    #[must_use]
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::UnknownLevel(_) => "classification_unknown_level",
        }
    }
}

impl fmt::Display for ClassificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownLevel(raw) => write!(f, "{} (level={raw})", self.tag()),
        }
    }
}

impl std::error::Error for ClassificationError {}

impl ClassificationLevel {
    /// Alias matching the `Sovereign` terminology in `CV-B5`.
    pub const SOVEREIGN: Self = Self::Restricted;

    /// All lattice elements from lowest to highest.
    pub const ALL: [Self; 4] = [
        Self::Public,
        Self::Internal,
        Self::Confidential,
        Self::Restricted,
    ];

    /// Numeric lattice rank (`0..=3`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// Stable wire/SQL token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
            Self::Restricted => "restricted",
        }
    }

    /// Strict parser rejecting any unknown or empty token.
    ///
    /// Accepts `"sovereign"` as an alias for [`Self::Restricted`].
    ///
    /// # Errors
    /// Returns [`ClassificationError::UnknownLevel`] for unrecognized tokens.
    pub fn from_str_strict(raw: &str) -> Result<Self, ClassificationError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "internal" => Ok(Self::Internal),
            "confidential" => Ok(Self::Confidential),
            "restricted" | "sovereign" => Ok(Self::Restricted),
            other => Err(ClassificationError::UnknownLevel(other.to_string())),
        }
    }

    /// Canonical wire parser matching ONLY the exact lowercase tokens
    /// (`"public"`, `"internal"`, `"confidential"`, `"restricted"`) with zero
    /// trimming, case-folding, or aliases (`W1-S4/C4`, `D11`).
    ///
    /// # Errors
    /// Returns [`ClassificationError::UnknownLevel`] for any non-canonical input.
    pub fn from_str_canonical(raw: &str) -> Result<Self, ClassificationError> {
        Self::ALL
            .into_iter()
            .find(|lvl| lvl.as_str() == raw)
            .ok_or_else(|| ClassificationError::UnknownLevel(raw.to_string()))
    }

    /// Fail-closed parser mapping unknown/empty/typo tokens to
    /// [`Self::Restricted`] (`CV-B5`).
    #[must_use]
    pub fn from_str_fail_closed(raw: &str) -> Self {
        Self::from_str_strict(raw).unwrap_or(Self::Restricted)
    }

    /// Returns `true` when `self` dominates `other` (`self >= other`).
    #[must_use]
    pub const fn dominates(self, other: Self) -> bool {
        self.rank() >= other.rank()
    }

    /// Least upper bound (monotonic join) in the classification lattice.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

/// Rank a retention-class token so joins pick the stricter retention posture.
/// Unknown tokens rank highest (fail-closed to preserve).
fn retention_strictness(retention: &str) -> u8 {
    match retention.trim().to_ascii_lowercase().as_str() {
        "ephemeral" => 0,
        "standard" => 1,
        "extended" => 2,
        "legal_hold" => 3,
        _ => 4,
    }
}

/// Immutable classification tuple attached to memories and derived artifacts
/// (`CV-B5`, `v110`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationTuple {
    /// Jurisdiction or trust-domain token (`LOCAL-ONLY` default).
    pub jurisdiction: String,
    /// Confidentiality/sovereignty lattice level.
    pub data_class: ClassificationLevel,
    /// Retention policy label.
    pub retention_class: String,
}

impl ClassificationTuple {
    /// Construct a new tuple, normalizing empty/blank jurisdiction to
    /// [`LOCAL_ONLY_JURISDICTION`] and empty retention to
    /// [`DEFAULT_RETENTION_CLASS`].
    #[must_use]
    pub fn new(
        jurisdiction: impl Into<String>,
        data_class: ClassificationLevel,
        retention_class: impl Into<String>,
    ) -> Self {
        let j = jurisdiction.into();
        let j_trim = j.trim();
        let r = retention_class.into();
        let r_trim = r.trim();
        Self {
            jurisdiction: if j_trim.is_empty() {
                LOCAL_ONLY_JURISDICTION.to_string()
            } else {
                j_trim.to_string()
            },
            data_class,
            retention_class: if r_trim.is_empty() {
                DEFAULT_RETENTION_CLASS.to_string()
            } else {
                r_trim.to_string()
            },
        }
    }

    /// Fail-closed default tuple (`LOCAL-ONLY`, `restricted`, `standard`).
    #[must_use]
    pub fn local_only_default() -> Self {
        Self {
            jurisdiction: LOCAL_ONLY_JURISDICTION.to_string(),
            data_class: ClassificationLevel::Restricted,
            retention_class: DEFAULT_RETENTION_CLASS.to_string(),
        }
    }

    /// Returns `true` when this tuple is confined to `LOCAL-ONLY` (including
    /// blank/malformed tokens treated fail-closed as `LOCAL-ONLY`).
    #[must_use]
    pub fn is_local_only(&self) -> bool {
        let j = self.jurisdiction.trim();
        j.is_empty() || j.eq_ignore_ascii_case(LOCAL_ONLY_JURISDICTION)
    }

    /// Monotonic lattice join of two tuples.
    ///
    /// - `data_class` joins upward (`max`).
    /// - `jurisdiction` stays identical only when both match case-insensitively
    ///   and neither is `LOCAL-ONLY`; otherwise collapses fail-closed to
    ///   [`LOCAL_ONLY_JURISDICTION`].
    /// - `retention_class` picks the stricter retention posture.
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        let jurisdiction = if self.is_local_only()
            || other.is_local_only()
            || !self
                .jurisdiction
                .trim()
                .eq_ignore_ascii_case(other.jurisdiction.trim())
        {
            LOCAL_ONLY_JURISDICTION.to_string()
        } else {
            self.jurisdiction.trim().to_string()
        };
        let retention_class = if retention_strictness(&self.retention_class)
            >= retention_strictness(&other.retention_class)
        {
            self.retention_class.clone()
        } else {
            other.retention_class.clone()
        };
        Self {
            jurisdiction,
            data_class: self.data_class.join(other.data_class),
            retention_class,
        }
    }
}

impl Default for ClassificationTuple {
    fn default() -> Self {
        Self::local_only_default()
    }
}

/// Compute the monotonically inherited [`ClassificationTuple`] for a derived
/// artifact (reflection, atom, or trajectory) from its source rows (`CV-B5`).
///
/// Empty `sources` fails closed to [`ClassificationTuple::local_only_default`].
#[must_use]
pub fn inherit_derived_classification(sources: &[ClassificationTuple]) -> ClassificationTuple {
    let Some((first, rest)) = sources.split_first() else {
        return ClassificationTuple::local_only_default();
    };
    let mut acc = first.clone();
    for s in rest {
        acc = acc.join(s);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lattice_ordering_dominance_and_join() {
        assert!(ClassificationLevel::Public < ClassificationLevel::Internal);
        assert!(ClassificationLevel::Internal < ClassificationLevel::Confidential);
        assert!(ClassificationLevel::Confidential < ClassificationLevel::Restricted);
        assert_eq!(
            ClassificationLevel::SOVEREIGN,
            ClassificationLevel::Restricted
        );

        assert!(ClassificationLevel::Restricted.dominates(ClassificationLevel::Public));
        assert!(ClassificationLevel::Confidential.dominates(ClassificationLevel::Confidential));
        assert!(!ClassificationLevel::Internal.dominates(ClassificationLevel::Confidential));

        assert_eq!(
            ClassificationLevel::Public.join(ClassificationLevel::Confidential),
            ClassificationLevel::Confidential
        );
        assert_eq!(
            ClassificationLevel::Restricted.join(ClassificationLevel::Internal),
            ClassificationLevel::Restricted
        );
    }

    #[test]
    fn parse_strict_vs_fail_closed() {
        for lvl in ClassificationLevel::ALL {
            assert_eq!(ClassificationLevel::from_str_strict(lvl.as_str()), Ok(lvl));
            assert_eq!(ClassificationLevel::from_str_fail_closed(lvl.as_str()), lvl);
        }
        assert_eq!(
            ClassificationLevel::from_str_strict("Sovereign"),
            Ok(ClassificationLevel::Restricted)
        );
        let err = ClassificationLevel::from_str_strict("publc").unwrap_err();
        assert_eq!(err.tag(), "classification_unknown_level");
        assert!(err.to_string().contains("classification_unknown_level"));
        assert_eq!(
            ClassificationLevel::from_str_fail_closed("publc"),
            ClassificationLevel::Restricted
        );
        assert_eq!(
            ClassificationLevel::from_str_fail_closed(""),
            ClassificationLevel::Restricted
        );
    }

    #[test]
    fn tuple_defaults_and_monotonic_inheritance() {
        let def = ClassificationTuple::default();
        assert_eq!(def.jurisdiction, LOCAL_ONLY_JURISDICTION);
        assert_eq!(def.data_class, ClassificationLevel::Restricted);
        assert_eq!(def.retention_class, DEFAULT_RETENTION_CLASS);
        assert!(def.is_local_only());

        let blank = ClassificationTuple::new("  ", ClassificationLevel::Public, "");
        assert_eq!(blank.jurisdiction, LOCAL_ONLY_JURISDICTION);
        assert_eq!(blank.retention_class, DEFAULT_RETENTION_CLASS);

        // Empty derived sources fail closed.
        assert_eq!(inherit_derived_classification(&[]), def);

        // Same org joins upward on data_class and retention.
        let a = ClassificationTuple::new("org:acme", ClassificationLevel::Internal, "ephemeral");
        let b =
            ClassificationTuple::new("org:acme", ClassificationLevel::Confidential, "legal_hold");
        let joined = inherit_derived_classification(&[a.clone(), b]);
        assert_eq!(joined.jurisdiction, "org:acme");
        assert_eq!(joined.data_class, ClassificationLevel::Confidential);
        assert_eq!(joined.retention_class, "legal_hold");

        // Differing jurisdictions collapse fail-closed to LOCAL-ONLY.
        let c = ClassificationTuple::new("org:beta", ClassificationLevel::Public, "standard");
        let cross = a.join(&c);
        assert_eq!(cross.jurisdiction, LOCAL_ONLY_JURISDICTION);
        assert_eq!(cross.data_class, ClassificationLevel::Internal);

        // Unknown retention token ranks stricter than legal_hold.
        let d = ClassificationTuple::new("org:acme", ClassificationLevel::Internal, "custom_hold");
        assert_eq!(a.join(&d).retention_class, "custom_hold");
    }
}

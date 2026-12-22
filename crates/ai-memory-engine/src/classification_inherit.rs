// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B5` (#10765) — monotonic classification lattice inheritance
//! helper for derived memories (reflections, atoms, trajectories).
//!
//! Reads optional `metadata.sovereign_class`, `metadata.jurisdiction`, and
//! `metadata.retention_class` from one or more source rows and stamps the
//! monotonic lattice join onto derived row metadata — never downgrading.

use serde_json::{Map, Value};

use ai_memory_core::models::sovereign_class::{
    ClassificationLevel, ClassificationTuple, DEFAULT_RETENTION_CLASS, LOCAL_ONLY_JURISDICTION,
    inherit_derived_classification,
};

/// Metadata key storing the row's classification lattice level.
pub const META_SOVEREIGN_CLASS: &str = "sovereign_class";
/// Metadata key storing the row's jurisdiction / trust domain.
pub const META_JURISDICTION: &str = "jurisdiction";
/// Metadata key storing the row's retention class.
pub const META_RETENTION_CLASS: &str = "retention_class";

/// Extract a [`ClassificationTuple`] from a memory's JSON metadata.
///
/// Any unknown or invalid `sovereign_class` fails closed to
/// [`ClassificationLevel::Restricted`]; blank/missing `jurisdiction` fails
/// closed to [`LOCAL_ONLY_JURISDICTION`].
#[must_use]
pub fn tuple_from_metadata(metadata: &Value) -> ClassificationTuple {
    let data_class = metadata
        .get(META_SOVEREIGN_CLASS)
        .and_then(Value::as_str)
        .map_or(
            ClassificationLevel::Restricted,
            ClassificationLevel::from_str_fail_closed,
        );
    let jurisdiction = metadata
        .get(META_JURISDICTION)
        .and_then(Value::as_str)
        .unwrap_or(LOCAL_ONLY_JURISDICTION);
    let retention_class = metadata
        .get(META_RETENTION_CLASS)
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_RETENTION_CLASS);
    ClassificationTuple::new(jurisdiction, data_class, retention_class)
}

/// Stamp the monotonic lattice join of `sources` onto `target_metadata`
/// (creating/updating only when an object map is present).
///
/// If `target_metadata` already carries a stricter classification than the
/// join, it is joined upward too so a caller cannot downgrade via inheritance.
#[must_use]
pub fn stamp_inherited_classification(
    target_metadata: &mut Value,
    sources: &[&Value],
) -> ClassificationTuple {
    let source_tuples: Vec<ClassificationTuple> =
        sources.iter().map(|m| tuple_from_metadata(m)).collect();
    let mut joined = inherit_derived_classification(&source_tuples);
    if target_metadata.get(META_SOVEREIGN_CLASS).is_some()
        || target_metadata.get(META_JURISDICTION).is_some()
    {
        joined = joined.join(&tuple_from_metadata(target_metadata));
    }
    if let Some(obj) = target_metadata.as_object_mut() {
        write_tuple(obj, &joined);
    }
    joined
}

fn write_tuple(obj: &mut Map<String, Value>, tuple: &ClassificationTuple) {
    obj.insert(
        META_SOVEREIGN_CLASS.to_string(),
        Value::String(tuple.data_class.as_str().to_string()),
    );
    obj.insert(
        META_JURISDICTION.to_string(),
        Value::String(tuple.jurisdiction.clone()),
    );
    obj.insert(
        META_RETENTION_CLASS.to_string(),
        Value::String(tuple.retention_class.clone()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inherits_highest_class_and_local_only_on_mismatch() {
        let s1 = json!({
            "sovereign_class": "internal",
            "jurisdiction": "org:acme",
            "retention_class": "standard"
        });
        let s2 = json!({
            "sovereign_class": "confidential",
            "jurisdiction": "org:acme",
            "retention_class": "legal_hold"
        });
        let mut out = json!({});
        let joined = stamp_inherited_classification(&mut out, &[&s1, &s2]);
        assert_eq!(joined.data_class, ClassificationLevel::Confidential);
        assert_eq!(joined.jurisdiction, "org:acme");
        assert_eq!(joined.retention_class, "legal_hold");
        assert_eq!(out[META_SOVEREIGN_CLASS], "confidential");

        let s3 = json!({
            "sovereign_class": "public",
            "jurisdiction": "org:beta",
            "retention_class": "ephemeral"
        });
        let mut cross = json!({});
        let cross_j = stamp_inherited_classification(&mut cross, &[&s1, &s3]);
        assert_eq!(cross_j.jurisdiction, LOCAL_ONLY_JURISDICTION);
        assert_eq!(cross_j.data_class, ClassificationLevel::Internal);

        // Missing/invalid class fails closed to restricted/LOCAL-ONLY.
        let mut empty = json!({});
        let def = stamp_inherited_classification(&mut empty, &[]);
        assert_eq!(def.data_class, ClassificationLevel::Restricted);
        assert_eq!(def.jurisdiction, LOCAL_ONLY_JURISDICTION);

        // Existing stricter target class is never downgraded by a lower source.
        let mut strict_target =
            json!({ "sovereign_class": "restricted", "jurisdiction": "org:acme" });
        let preserved = stamp_inherited_classification(&mut strict_target, &[&s1]);
        assert_eq!(preserved.data_class, ClassificationLevel::Restricted);
    }
}

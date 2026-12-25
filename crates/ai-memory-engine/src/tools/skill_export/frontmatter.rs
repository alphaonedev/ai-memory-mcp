// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4065 YAML frontmatter serialization for `memory_skill_export`.

use crate::models::field_names;

/// #4065 — the exported frontmatter fields, borrowed from the skill row.
pub(super) struct FrontmatterFields<'a> {
    pub(super) namespace: &'a str,
    pub(super) name: &'a str,
    pub(super) description: Option<&'a str>,
    pub(super) license: Option<&'a str>,
    pub(super) compatibility: Option<&'a str>,
    pub(super) allowed_tools: Option<&'a [String]>,
    pub(super) metadata: Option<&'a serde_json::Map<String, serde_json::Value>>,
}

/// Keys owned by the typed frontmatter; a metadata key of the same name is
/// never allowed to shadow them on export.
const CORE_FRONTMATTER_KEYS: [&str; 6] = [
    field_names::NAMESPACE,
    "name",
    field_names::DESCRIPTION,
    "license",
    field_names::COMPATIBILITY,
    field_names::ALLOWED_TOOLS,
];

/// #4065 — serialize the SKILL.md frontmatter with the YAML serializer.
///
/// Every scalar is emitted in a style `serde_yaml_ng` reads back to the SAME
/// string (backslashes, quotes, `:`/`#`, newlines, leading/trailing space),
/// and extra metadata keeps its JSON structure (arrays / objects / numbers /
/// booleans / null), so export → re-register reproduces both the digest
/// inputs and the metadata.
///
/// # Errors
/// A metadata value the YAML serializer cannot represent (not expected for
/// JSON-sourced values) — refused rather than silently dropped.
pub(super) fn build_frontmatter_yaml(
    f: &FrontmatterFields<'_>,
    is_reserved_meta_key: fn(&str) -> bool,
    visibility_meta_key: &str,
) -> Result<String, String> {
    use serde_yaml_ng::{Mapping, Value as Yaml};
    let mut map = Mapping::new();
    map.insert(Yaml::from(field_names::NAMESPACE), Yaml::from(f.namespace));
    map.insert(Yaml::from("name"), Yaml::from(f.name));
    if let Some(d) = f.description {
        map.insert(Yaml::from(field_names::DESCRIPTION), Yaml::from(d));
    }
    if let Some(l) = f.license {
        map.insert(Yaml::from("license"), Yaml::from(l));
    }
    if let Some(c) = f.compatibility {
        map.insert(Yaml::from(field_names::COMPATIBILITY), Yaml::from(c));
    }
    if let Some(tools) = f.allowed_tools {
        map.insert(
            Yaml::from(field_names::ALLOWED_TOOLS),
            Yaml::Sequence(tools.iter().map(|t| Yaml::from(t.as_str())).collect()),
        );
    }
    if let Some(meta) = f.metadata {
        for (k, v) in meta {
            // #8832 — the scope binding (`_visibility`) is exported: it is part
            // of the digest, and register accepts it back for the principal it
            // names, so the round trip keeps the identical digest and the
            // binding. Every other `_`-prefixed key is substrate-stamped
            // state register refuses, so an exported SKILL.md never carries it.
            if CORE_FRONTMATTER_KEYS.contains(&k.as_str())
                || (is_reserved_meta_key(k) && k != visibility_meta_key)
            {
                continue;
            }
            let value = serde_yaml_ng::to_value(v)
                .map_err(|e| format!("skill metadata key {k:?} is not YAML-representable: {e}"))?;
            map.insert(Yaml::from(k.as_str()), value);
        }
    }
    let text = serde_yaml_ng::to_string(&Yaml::Mapping(map))
        .map_err(|e| format!("frontmatter YAML serialization failed: {e}"))?;
    let text = text.strip_prefix("---\n").unwrap_or(&text);
    Ok(text.trim_end_matches('\n').to_string())
}

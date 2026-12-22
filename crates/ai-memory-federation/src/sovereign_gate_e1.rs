// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `CV-B5` (#10765) — `E1` sovereign export gate for federation
//! `/sync/push` and outbound broadcast, delegating strictly to
//! [`ai_memory_security::sovereign_export::sovereign_export_allowed`].
//!
//! Includes the `AI_MEMORY_SOVEREIGN_E1_SHADOW_MODE` rolling-upgrade toggle:
//! when enabled (`"1"` / `"true"`), denials return
//! `Ok(ExportPermit { shadow_would_deny: true, .. })` for telemetry without
//! blocking rolling upgrades (never relaxes `E2`, `E3`, or `E4`).

use ai_memory_core::models::Memory;
use ai_memory_core::models::sovereign_class::{
    ClassificationLevel, ClassificationTuple, DEFAULT_RETENTION_CLASS, LOCAL_ONLY_JURISDICTION,
};
use ai_memory_security::sovereign_export::{
    CrossOrgAgreementGrant, ExportChannel, ExportPermit, ExportRefusal, ExportTarget,
    sovereign_export_allowed,
};

/// Env toggle for `E1` rolling-upgrade shadow mode (default: disabled / fail-closed).
pub const ENV_E1_SHADOW_MODE: &str = "AI_MEMORY_SOVEREIGN_E1_SHADOW_MODE";

/// Metadata key storing classification level on federated memory JSON.
const META_SOVEREIGN_CLASS: &str = "sovereign_class";
/// Metadata key storing jurisdiction / trust domain on federated memory JSON.
const META_JURISDICTION: &str = "jurisdiction";
/// Metadata key storing retention class on federated memory JSON.
const META_RETENTION_CLASS: &str = "retention_class";

/// Parse the `AI_MEMORY_SOVEREIGN_E1_SHADOW_MODE` env flag value cleanly.
#[must_use]
pub fn parse_shadow_mode(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes")
    })
}

/// Read the active `E1` shadow-mode setting from the process environment.
#[must_use]
pub fn e1_shadow_mode_enabled() -> bool {
    let val = std::env::var(ENV_E1_SHADOW_MODE).ok();
    parse_shadow_mode(val.as_deref())
}

/// Extract the [`ClassificationTuple`] carried by `mem.metadata`, failing
/// closed to `LOCAL-ONLY` / `restricted` on missing or unknown tokens.
#[must_use]
pub fn classification_of_memory(mem: &Memory) -> ClassificationTuple {
    let data_class = mem
        .metadata
        .get(META_SOVEREIGN_CLASS)
        .and_then(serde_json::Value::as_str)
        .map_or(
            ClassificationLevel::Restricted,
            ClassificationLevel::from_str_fail_closed,
        );
    let jurisdiction = mem
        .metadata
        .get(META_JURISDICTION)
        .and_then(serde_json::Value::as_str)
        .unwrap_or(LOCAL_ONLY_JURISDICTION);
    let retention_class = mem
        .metadata
        .get(META_RETENTION_CLASS)
        .and_then(serde_json::Value::as_str)
        .unwrap_or(DEFAULT_RETENTION_CLASS);
    ClassificationTuple::new(jurisdiction, data_class, retention_class)
}

/// Returns `true` when `mem` explicitly carries `sovereign_class` or
/// `jurisdiction` metadata (opt-in enforcement gate for legacy fixtures).
#[must_use]
pub fn has_explicit_sovereign_classification(mem: &Memory) -> bool {
    mem.metadata.get(META_SOVEREIGN_CLASS).is_some()
        || mem.metadata.get(META_JURISDICTION).is_some()
}

/// Evaluate `E1` federation export for `mem` through the single shared
/// [`sovereign_export_allowed`] chokepoint (`CV-B5`).
///
/// # Errors
/// Returns [`ExportRefusal`] when strict mode denies export (or
/// `Ok(ExportPermit { shadow_would_deny: true, .. })` when `shadow_mode` is
/// `true`).
pub fn evaluate_e1_memory_export(
    mem: &Memory,
    origin_domain: &str,
    target_domain: &str,
    target_clearance: ClassificationLevel,
    agreement: Option<&CrossOrgAgreementGrant<'_>>,
    now_epoch_secs: u64,
    shadow_mode: bool,
) -> Result<ExportPermit, ExportRefusal> {
    let row_class = classification_of_memory(mem);
    let target = ExportTarget {
        channel: ExportChannel::E1Sync,
        origin_domain,
        target_domain,
        target_clearance,
        shadow_mode,
    };
    sovereign_export_allowed(&row_class, &target, agreement, now_epoch_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mem_with_meta(metadata: serde_json::Value) -> Memory {
        Memory {
            id: "m-e1".to_string(),
            namespace: "global".to_string(),
            metadata,
            ..Memory::default()
        }
    }

    #[test]
    fn shadow_mode_parser_handles_truthy_and_falsy() {
        assert!(!parse_shadow_mode(None));
        assert!(!parse_shadow_mode(Some("")));
        assert!(!parse_shadow_mode(Some("0")));
        assert!(!parse_shadow_mode(Some("false")));
        assert!(parse_shadow_mode(Some("1")));
        assert!(parse_shadow_mode(Some("TRUE")));
        assert!(parse_shadow_mode(Some(" yes ")));
    }

    #[test]
    fn e1_gate_blocks_local_only_and_supports_shadow_mode_toggle() {
        let local = mem_with_meta(json!({
            "sovereign_class": "restricted",
            "jurisdiction": "LOCAL-ONLY"
        }));
        assert!(has_explicit_sovereign_classification(&local));
        assert_eq!(
            evaluate_e1_memory_export(
                &local,
                "org:acme",
                "org:beta",
                ClassificationLevel::Restricted,
                None,
                1_800_000_000,
                false,
            ),
            Err(ExportRefusal::LocalOnlyBlocked)
        );

        // Shadow mode allows with shadow_would_deny = true for rolling upgrades.
        let shadow = evaluate_e1_memory_export(
            &local,
            "org:acme",
            "org:beta",
            ClassificationLevel::Restricted,
            None,
            1_800_000_000,
            true,
        )
        .unwrap();
        assert!(shadow.shadow_would_deny);
        assert_eq!(shadow.channel, ExportChannel::E1Sync);

        // Intra-org migration clearance passes strictly.
        let same_org = evaluate_e1_memory_export(
            &local,
            "org:acme",
            "org:acme",
            ClassificationLevel::Restricted,
            None,
            1_800_000_000,
            false,
        )
        .unwrap();
        assert!(same_org.intra_org);
        assert!(!same_org.shadow_would_deny);

        // Unclassified legacy row fails closed if evaluated directly.
        let legacy = mem_with_meta(json!({}));
        assert!(!has_explicit_sovereign_classification(&legacy));
        assert_eq!(
            evaluate_e1_memory_export(
                &legacy,
                "org:acme",
                "org:beta",
                ClassificationLevel::Restricted,
                None,
                1_800_000_000,
                false,
            ),
            Err(ExportRefusal::LocalOnlyBlocked)
        );
    }
}

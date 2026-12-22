// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;
use serde_json::json;

#[test]
fn governance_policy_default_resolves_form_fields_to_none_and_compiled_defaults() {
    let p = GovernancePolicy::default();
    assert_eq!(p.core.write, GovernanceLevel::Any);
    assert_eq!(p.core.promote, GovernanceLevel::Any);
    assert_eq!(p.core.delete, GovernanceLevel::Owner);
    assert_eq!(p.core.approver, ApproverType::Human);
    assert!(p.core.inherit);
    // Every Form / Cluster field defaults to None.
    assert!(p.core.max_reflection_depth.is_none());
    assert!(p.export.auto_export_reflections_to_filesystem.is_none());
    assert!(p.atomisation.auto_atomise.is_none());
    assert!(p.atomisation.auto_atomise_threshold_cl100k.is_none());
    assert!(p.atomisation.auto_atomise_max_atom_tokens.is_none());
    assert!(p.atomisation.auto_atomise_max_retries.is_none());
    assert!(p.persona.auto_persona_trigger_every_n_memories.is_none());
    assert!(p.persona.auto_export_personas_to_filesystem.is_none());
    assert!(p.atomisation.auto_atomise_mode.is_none());
    assert!(p.synthesis.legacy_per_pair_classifier.is_none());
    assert!(p.kind_class.auto_classify_kind.is_none());
    assert!(p.synthesis.synthesis_failure_mode.is_none());
    assert!(p.synthesis.synthesis_max_deletes_per_call.is_none());
    assert!(p.synthesis.synthesis_max_candidate_chars.is_none());
    assert!(p.multistep.multistep_max_content_chars.is_none());
}

#[test]
fn default_for_managed_namespace_tightens_write_to_owner() {
    let p = GovernancePolicy::default_for_managed_namespace();
    assert_eq!(p.core.write, GovernanceLevel::Owner);
    assert!(p.core.inherit);
    // All Form fields remain None — managed namespaces inherit
    // compiled defaults explicitly.
    assert!(p.core.max_reflection_depth.is_none());
    assert!(p.atomisation.auto_atomise.is_none());
    assert!(p.atomisation.auto_atomise_mode.is_none());
    assert!(p.synthesis.synthesis_failure_mode.is_none());
    assert!(p.multistep.multistep_max_content_chars.is_none());
}

#[test]
fn effective_max_reflection_depth_defaults_to_three_when_none() {
    let p = GovernancePolicy::default();
    assert_eq!(p.effective_max_reflection_depth(), 3);
}

#[test]
fn effective_max_reflection_depth_returns_override_when_set() {
    let mut p = GovernancePolicy::default();
    p.core.max_reflection_depth = Some(7);
    assert_eq!(p.effective_max_reflection_depth(), 7);
}

#[test]
fn effective_max_reflection_depth_returns_zero_kill_switch() {
    let mut p = GovernancePolicy::default();
    p.core.max_reflection_depth = Some(0);
    assert_eq!(p.effective_max_reflection_depth(), 0);
}

#[test]
fn effective_auto_export_reflections_to_filesystem_defaults_false() {
    let p = GovernancePolicy::default();
    assert!(!p.effective_auto_export_reflections_to_filesystem());
}

#[test]
fn effective_auto_export_reflections_to_filesystem_returns_override() {
    let mut p = GovernancePolicy::default();
    p.export.auto_export_reflections_to_filesystem = Some(true);
    assert!(p.effective_auto_export_reflections_to_filesystem());
    p.export.auto_export_reflections_to_filesystem = Some(false);
    assert!(!p.effective_auto_export_reflections_to_filesystem());
}

#[test]
fn effective_auto_atomise_defaults_false() {
    let p = GovernancePolicy::default();
    assert!(!p.effective_auto_atomise());
}

#[test]
fn effective_auto_atomise_returns_override() {
    let mut p = GovernancePolicy::default();
    p.atomisation.auto_atomise = Some(true);
    assert!(p.effective_auto_atomise());
}

#[test]
fn effective_auto_atomise_threshold_cl100k_defaults_to_500() {
    let p = GovernancePolicy::default();
    assert_eq!(p.effective_auto_atomise_threshold_cl100k(), 500);
}

#[test]
fn effective_auto_atomise_threshold_cl100k_returns_override() {
    let mut p = GovernancePolicy::default();
    p.atomisation.auto_atomise_threshold_cl100k = Some(1000);
    assert_eq!(p.effective_auto_atomise_threshold_cl100k(), 1000);
}

#[test]
fn effective_auto_atomise_max_atom_tokens_defaults_to_200() {
    let p = GovernancePolicy::default();
    assert_eq!(p.effective_auto_atomise_max_atom_tokens(), 200);
}

#[test]
fn effective_auto_atomise_max_atom_tokens_returns_override() {
    let mut p = GovernancePolicy::default();
    p.atomisation.auto_atomise_max_atom_tokens = Some(50);
    assert_eq!(p.effective_auto_atomise_max_atom_tokens(), 50);
}

#[test]
fn effective_auto_atomise_max_retries_returns_none_by_default() {
    let p = GovernancePolicy::default();
    assert_eq!(p.effective_auto_atomise_max_retries(), None);
}

#[test]
fn effective_auto_atomise_max_retries_returns_override() {
    let mut p = GovernancePolicy::default();
    p.atomisation.auto_atomise_max_retries = Some(3);
    assert_eq!(p.effective_auto_atomise_max_retries(), Some(3));
}

#[test]
fn effective_auto_persona_trigger_returns_none_by_default() {
    let p = GovernancePolicy::default();
    assert_eq!(p.effective_auto_persona_trigger_every_n_memories(), None);
}

#[test]
fn effective_auto_persona_trigger_returns_override() {
    let mut p = GovernancePolicy::default();
    p.persona.auto_persona_trigger_every_n_memories = Some(5);
    assert_eq!(p.effective_auto_persona_trigger_every_n_memories(), Some(5));
}

#[test]
fn effective_auto_export_personas_to_filesystem_defaults_false() {
    let p = GovernancePolicy::default();
    assert!(!p.effective_auto_export_personas_to_filesystem());
}

#[test]
fn effective_auto_export_personas_to_filesystem_returns_override() {
    let mut p = GovernancePolicy::default();
    p.persona.auto_export_personas_to_filesystem = Some(true);
    assert!(p.effective_auto_export_personas_to_filesystem());
}

#[test]
fn effective_auto_atomise_mode_off_when_disabled() {
    let p = GovernancePolicy::default();
    assert_eq!(p.effective_auto_atomise_mode(), AutoAtomiseMode::Off);
}

#[test]
fn effective_auto_atomise_mode_explicit_off_wins_over_enabled_flag() {
    let mut p = GovernancePolicy::default();
    p.atomisation.auto_atomise = Some(true);
    p.atomisation.auto_atomise_mode = Some(AutoAtomiseMode::Off);
    assert_eq!(p.effective_auto_atomise_mode(), AutoAtomiseMode::Off);
}

#[test]
fn effective_auto_atomise_mode_legacy_flag_implies_deferred() {
    let mut p = GovernancePolicy::default();
    p.atomisation.auto_atomise = Some(true);
    // No explicit mode → implicit Deferred (legacy WT-1-D behaviour).
    assert_eq!(p.effective_auto_atomise_mode(), AutoAtomiseMode::Deferred);
}

#[test]
fn effective_auto_atomise_mode_explicit_synchronous() {
    let mut p = GovernancePolicy::default();
    p.atomisation.auto_atomise = Some(true);
    p.atomisation.auto_atomise_mode = Some(AutoAtomiseMode::Synchronous);
    assert_eq!(
        p.effective_auto_atomise_mode(),
        AutoAtomiseMode::Synchronous
    );
}

#[test]
fn effective_auto_atomise_mode_explicit_deferred_when_flag_absent() {
    let mut p = GovernancePolicy::default();
    p.atomisation.auto_atomise_mode = Some(AutoAtomiseMode::Deferred);
    // Explicit mode wins regardless of the boolean flag.
    assert_eq!(p.effective_auto_atomise_mode(), AutoAtomiseMode::Deferred);
}

#[test]
fn auto_atomise_mode_as_str_labels() {
    assert_eq!(AutoAtomiseMode::Off.as_str(), "off");
    assert_eq!(AutoAtomiseMode::Deferred.as_str(), "deferred");
    assert_eq!(AutoAtomiseMode::Synchronous.as_str(), "synchronous");
}

#[test]
fn effective_legacy_per_pair_classifier_defaults_false() {
    let p = GovernancePolicy::default();
    assert!(!p.effective_legacy_per_pair_classifier());
}

#[test]
fn effective_legacy_per_pair_classifier_returns_override() {
    let mut p = GovernancePolicy::default();
    p.synthesis.legacy_per_pair_classifier = Some(true);
    assert!(p.effective_legacy_per_pair_classifier());
}

#[test]
fn effective_synthesis_failure_mode_defaults_to_fall_through() {
    let p = GovernancePolicy::default();
    assert_eq!(
        p.effective_synthesis_failure_mode(),
        SynthesisFailureMode::FallThrough
    );
}

#[test]
fn effective_synthesis_failure_mode_returns_override() {
    let mut p = GovernancePolicy::default();
    p.synthesis.synthesis_failure_mode = Some(SynthesisFailureMode::BlockWrite);
    assert_eq!(
        p.effective_synthesis_failure_mode(),
        SynthesisFailureMode::BlockWrite
    );
}

#[test]
fn synthesis_failure_mode_as_str_labels() {
    assert_eq!(SynthesisFailureMode::FallThrough.as_str(), "fall_through");
    assert_eq!(SynthesisFailureMode::BlockWrite.as_str(), "block_write");
}

#[test]
fn synthesis_failure_mode_default_is_fall_through() {
    let v: SynthesisFailureMode = SynthesisFailureMode::default();
    assert_eq!(v, SynthesisFailureMode::FallThrough);
}

#[test]
fn effective_synthesis_max_deletes_per_call_defaults_to_one() {
    let p = GovernancePolicy::default();
    assert_eq!(p.effective_synthesis_max_deletes_per_call(), 1);
}

#[test]
fn effective_synthesis_max_deletes_per_call_returns_override() {
    let mut p = GovernancePolicy::default();
    p.synthesis.synthesis_max_deletes_per_call = Some(8);
    assert_eq!(p.effective_synthesis_max_deletes_per_call(), 8);
}

#[test]
fn effective_synthesis_max_candidate_chars_defaults_to_1500() {
    let p = GovernancePolicy::default();
    assert_eq!(p.effective_synthesis_max_candidate_chars(), 1500);
}

#[test]
fn effective_synthesis_max_candidate_chars_returns_override() {
    let mut p = GovernancePolicy::default();
    p.synthesis.synthesis_max_candidate_chars = Some(2_500);
    assert_eq!(p.effective_synthesis_max_candidate_chars(), 2_500);
}

#[test]
fn effective_multistep_max_content_chars_defaults_to_1500() {
    let p = GovernancePolicy::default();
    assert_eq!(p.effective_multistep_max_content_chars(), 1500);
}

#[test]
fn effective_multistep_max_content_chars_returns_override() {
    let mut p = GovernancePolicy::default();
    p.multistep.multistep_max_content_chars = Some(3_000);
    assert_eq!(p.effective_multistep_max_content_chars(), 3_000);
}

#[test]
fn memory_kind_auto_classify_default_is_off() {
    let v: MemoryKindAutoClassify = MemoryKindAutoClassify::default();
    assert_eq!(v, MemoryKindAutoClassify::Off);
}

#[test]
fn memory_kind_auto_classify_serde_round_trip() {
    for v in [
        MemoryKindAutoClassify::Off,
        MemoryKindAutoClassify::RegexOnly,
        MemoryKindAutoClassify::RegexThenLlm,
    ] {
        let s = serde_json::to_value(v).unwrap();
        let back: MemoryKindAutoClassify = serde_json::from_value(s).unwrap();
        assert_eq!(back, v);
    }
}

#[test]
fn auto_atomise_mode_serde_round_trip() {
    for v in [
        AutoAtomiseMode::Off,
        AutoAtomiseMode::Deferred,
        AutoAtomiseMode::Synchronous,
    ] {
        let s = serde_json::to_value(v).unwrap();
        let back: AutoAtomiseMode = serde_json::from_value(s).unwrap();
        assert_eq!(back, v);
    }
}

#[test]
fn synthesis_failure_mode_serde_round_trip() {
    for v in [
        SynthesisFailureMode::FallThrough,
        SynthesisFailureMode::BlockWrite,
    ] {
        let s = serde_json::to_value(v).unwrap();
        let back: SynthesisFailureMode = serde_json::from_value(s).unwrap();
        assert_eq!(back, v);
    }
}

#[test]
fn governance_policy_serde_round_trip_with_all_v070_fields() {
    let mut p = GovernancePolicy::default();
    p.core.max_reflection_depth = Some(5);
    p.atomisation.auto_atomise = Some(true);
    p.atomisation.auto_atomise_mode = Some(AutoAtomiseMode::Synchronous);
    p.atomisation.auto_atomise_threshold_cl100k = Some(750);
    p.atomisation.auto_atomise_max_atom_tokens = Some(150);
    p.atomisation.auto_atomise_max_retries = Some(2);
    p.persona.auto_persona_trigger_every_n_memories = Some(10);
    p.persona.auto_export_personas_to_filesystem = Some(true);
    p.export.auto_export_reflections_to_filesystem = Some(true);
    p.synthesis.legacy_per_pair_classifier = Some(false);
    p.kind_class.auto_classify_kind = Some(MemoryKindAutoClassify::RegexOnly);
    p.synthesis.synthesis_failure_mode = Some(SynthesisFailureMode::BlockWrite);
    p.synthesis.synthesis_max_deletes_per_call = Some(4);
    p.synthesis.synthesis_max_candidate_chars = Some(2_000);
    p.multistep.multistep_max_content_chars = Some(3_000);
    let v = serde_json::to_value(&p).unwrap();
    let back: GovernancePolicy = serde_json::from_value(v).unwrap();
    assert_eq!(back.core.max_reflection_depth, Some(5));
    assert_eq!(
        back.atomisation.auto_atomise_mode,
        Some(AutoAtomiseMode::Synchronous)
    );
    assert_eq!(back.atomisation.auto_atomise_threshold_cl100k, Some(750));
    assert_eq!(back.persona.auto_persona_trigger_every_n_memories, Some(10));
    assert_eq!(
        back.synthesis.synthesis_failure_mode,
        Some(SynthesisFailureMode::BlockWrite)
    );
    assert_eq!(back.synthesis.synthesis_max_deletes_per_call, Some(4));
    assert_eq!(back.multistep.multistep_max_content_chars, Some(3_000));
}

#[test]
fn from_metadata_returns_none_when_governance_key_absent() {
    let meta = json!({"unrelated": 42});
    assert!(GovernancePolicy::from_metadata(&meta).is_none());
}

#[test]
fn from_metadata_returns_none_when_governance_key_is_null() {
    let meta = json!({"governance": null});
    assert!(GovernancePolicy::from_metadata(&meta).is_none());
}

#[test]
fn from_metadata_parses_governance_blob() {
    let meta = json!({
        "governance": {
            "write": "owner",
            "max_reflection_depth": 4,
        },
    });
    let parsed = GovernancePolicy::from_metadata(&meta).unwrap().unwrap();
    assert_eq!(parsed.core.write, GovernanceLevel::Owner);
    assert_eq!(parsed.core.max_reflection_depth, Some(4));
}

#[test]
fn from_metadata_propagates_parse_error_for_malformed_payload() {
    let meta = json!({"governance": {"write": 42}});
    let res = GovernancePolicy::from_metadata(&meta).unwrap();
    assert!(res.is_err());
}

// ---- #1720 C: required_scope serde round-trip ---------------------------

#[test]
fn core_policy_required_scope_some_serializes_and_round_trips() {
    let p = GovernancePolicy {
        core: CorePolicy {
            required_scope: Some(MemoryScope::Collective),
            ..CorePolicy::default()
        },
        ..GovernancePolicy::default()
    };
    let json = serde_json::to_string(&p).unwrap();
    // The key is present on the wire with the snake_case scope value.
    assert!(
        json.contains("required_scope"),
        "required_scope key missing on wire: {json}"
    );
    assert!(
        json.contains("collective"),
        "scope value missing on wire: {json}"
    );
    let back: GovernancePolicy = serde_json::from_str(&json).unwrap();
    assert_eq!(back.core.required_scope, Some(MemoryScope::Collective));
    assert_eq!(back, p);
}

#[test]
fn core_policy_required_scope_none_is_omitted_on_wire() {
    // skip_serializing_if = "Option::is_none" keeps the absent shape so
    // pre-#1720 federation peers see no payload drift.
    let p = GovernancePolicy::default();
    assert_eq!(p.core.required_scope, None);
    let json = serde_json::to_string(&p).unwrap();
    assert!(
        !json.contains("required_scope"),
        "required_scope key must be omitted when None: {json}"
    );
}

#[test]
fn legacy_governance_blob_without_required_scope_deserializes_to_none() {
    // A pre-#1720 metadata.governance blob carries no required_scope key;
    // #[serde(default)] must resolve it to None (no migration needed).
    let meta = json!({
        "governance": {
            "write": "owner",
            "max_reflection_depth": 4,
        },
    });
    let parsed = GovernancePolicy::from_metadata(&meta).unwrap().unwrap();
    assert_eq!(parsed.core.required_scope, None);
}

#[test]
fn from_metadata_parses_required_scope_from_governance_blob() {
    let meta = json!({
        "governance": {
            "write": "any",
            "required_scope": "private",
        },
    });
    let parsed = GovernancePolicy::from_metadata(&meta).unwrap().unwrap();
    assert_eq!(parsed.core.required_scope, Some(MemoryScope::Private));
}

// ---- MemoryScope coverage tests (FX-F3, 2026-05-31) ---------------------
//
// Closes the 98.73% < 99% per-module coverage floor regression
// introduced by 6f7a00963 (MemoryScope enum + parity test). The
// external parity test at tests/memory_scope_count_invariant.rs
// exercises round-trip + the trait FromStr error path, but those
// run as a separate test binary and are NOT measured by `cargo
// llvm-cov --lib` which the Per-Module Coverage Thresholds
// workflow uses for per-module coverage. Mirroring the tests
// inline into the lib unit suite below brings the new code paths
// into the per-module measurement.

use super::MemoryScope;
use std::str::FromStr;

#[test]
fn memory_scope_inherent_from_str_known_variants() {
    assert_eq!(MemoryScope::from_str("private"), Some(MemoryScope::Private));
    assert_eq!(MemoryScope::from_str("team"), Some(MemoryScope::Team));
    assert_eq!(MemoryScope::from_str("unit"), Some(MemoryScope::Unit));
    assert_eq!(MemoryScope::from_str("org"), Some(MemoryScope::Org));
    assert_eq!(
        MemoryScope::from_str("collective"),
        Some(MemoryScope::Collective)
    );
}

#[test]
fn memory_scope_inherent_from_str_unknown_returns_none() {
    assert_eq!(MemoryScope::from_str("bogus"), None);
    assert_eq!(MemoryScope::from_str(""), None);
    assert_eq!(MemoryScope::from_str("Private"), None); // case-sensitive
}

#[test]
fn memory_scope_as_str_canonical_strings() {
    assert_eq!(MemoryScope::Private.as_str(), "private");
    assert_eq!(MemoryScope::Team.as_str(), "team");
    assert_eq!(MemoryScope::Unit.as_str(), "unit");
    assert_eq!(MemoryScope::Org.as_str(), "org");
    assert_eq!(MemoryScope::Collective.as_str(), "collective");
}

#[test]
fn memory_scope_display_matches_as_str() {
    // Display impl delegates to as_str; tested explicitly so the
    // fmt branch shows up in coverage.
    assert_eq!(format!("{}", MemoryScope::Private), "private");
    assert_eq!(format!("{}", MemoryScope::Collective), "collective");
}

#[test]
fn memory_scope_default_is_private() {
    assert_eq!(MemoryScope::default(), MemoryScope::Private);
}

#[test]
fn memory_scope_fromstr_trait_round_trips_known() {
    // The trait FromStr (vs the inherent from_str) wraps the None
    // case in a helpful error string. Exercises BOTH the Ok arm
    // and the Err arm.
    assert_eq!(
        <MemoryScope as FromStr>::from_str("team").unwrap(),
        MemoryScope::Team
    );
}

#[test]
fn memory_scope_fromstr_trait_error_message_lists_valid_scopes() {
    let err =
        <MemoryScope as FromStr>::from_str("unknown_scope").expect_err("unknown scope must error");
    assert!(
        err.contains("'unknown_scope'"),
        "error names the input: {err}"
    );
    // Error message names the canonical set so callers know what's valid.
    assert!(err.contains("private"), "error lists private: {err}");
    assert!(err.contains("collective"), "error lists collective: {err}");
}

#[test]
fn memory_scope_all_strs_matches_valid_scopes_const() {
    // VALID_SCOPES is the byte-canonical string slice; assert
    // MemoryScope::all_strs() returns the same sequence in the
    // same declaration order.
    let enum_strs: &[&str] = MemoryScope::all_strs();
    assert_eq!(enum_strs, VALID_SCOPES, "all_strs must match VALID_SCOPES");
}

#[test]
fn memory_scope_all_round_trips_through_serde() {
    // Each variant serialises to the snake_case string and
    // deserialises back to the same variant. Exercises serde
    // rename_all = "snake_case" on both directions.
    for variant in MemoryScope::all() {
        let json = serde_json::to_string(variant).unwrap();
        let parsed: MemoryScope = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, *variant, "serde round-trip for {variant:?}");
    }
}

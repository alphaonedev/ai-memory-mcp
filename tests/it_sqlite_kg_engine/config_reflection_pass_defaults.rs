// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::config::resolve_embed_tests` (#10749 Phase 3c security
//! test-ref reduction): exercises `AppConfig::reflection_namespace_enabled`
//! against `ai_memory::curator::reflection_pass::ReflectionPassConfig`.

use std::collections::HashMap;

use ai_memory::config::{AppConfig, CuratorSection};
use ai_memory::curator::reflection_pass::ReflectionPassConfig;

#[test]
fn curator_reflection_namespace_enabled_1671() {
    // No [curator] section → conservative default false (the
    // pre-#1671 inert-but-safe --all-namespaces posture).
    let bare = AppConfig::default();
    assert!(!bare.reflection_namespace_enabled("team/eng"));

    let mut ns_map = HashMap::new();
    ns_map.insert(
        "team/eng".to_string(),
        ReflectionPassConfig {
            enabled: true,
            max_depth: None,
        },
    );
    ns_map.insert(
        "team/ops".to_string(),
        ReflectionPassConfig {
            enabled: false,
            max_depth: None,
        },
    );
    let cfg = AppConfig {
        curator: Some(CuratorSection {
            transcript_classify_enabled: None,
            reflection_namespaces: Some(ns_map),
            confidence_decay_half_life_days: None,
            compaction: None,
        }),
        ..AppConfig::default()
    };
    assert!(
        cfg.reflection_namespace_enabled("team/eng"),
        "#1671: enabled=true namespace participates"
    );
    assert!(
        !cfg.reflection_namespace_enabled("team/ops"),
        "#1671: enabled=false namespace is skipped"
    );
    assert!(
        !cfg.reflection_namespace_enabled("team/unlisted"),
        "#1671: namespace with no entry is skipped"
    );
}

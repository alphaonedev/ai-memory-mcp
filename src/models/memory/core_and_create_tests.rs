// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// -----------------------------------------------------------------
// L0.7-2 Tier A — memory.rs unit coverage
// Covers serde defaults (default_tier/default_namespace/etc.), Tier
// ↔ string round-trips, Memory::default, Tier::default_ttl_secs,
// RecallBody::resolved_query precedence, and priority normalization.
// -----------------------------------------------------------------
use super::*;

#[test]
fn in_band_values_pass_through() {
    for p in PRIORITY_MIN..=PRIORITY_MAX {
        assert_eq!(
            normalize_priority(i64::from(p)),
            p,
            "in-band priority {p} must pass through unchanged"
        );
    }
    assert_eq!(
        normalize_priority(i64::from(DEFAULT_PRIORITY)),
        DEFAULT_PRIORITY
    );
}

#[test]
fn out_of_band_and_out_of_i32_saturate_to_the_band() {
    assert_eq!(
        normalize_priority(0),
        PRIORITY_MIN,
        "0 clamps up to the floor"
    );
    assert_eq!(
        normalize_priority(-9_000),
        PRIORITY_MIN,
        "negatives clamp to the floor"
    );
    assert_eq!(
        normalize_priority(50),
        PRIORITY_MAX,
        "in-i32 but out-of-band clamps down"
    );
    assert_eq!(
        normalize_priority(3_000_000_000),
        PRIORITY_MAX,
        "an i64 beyond i32::MAX saturates to the ceiling, never drops to the default"
    );
    // DIRECTIONAL saturation at the extremes. The pre-SSOT inline
    // expression saturated `i64::MIN` UPWARD to the ceiling (10) — a
    // hugely NEGATIVE caller priority became the HIGHEST priority.
    assert_eq!(
        normalize_priority(i64::MIN),
        PRIORITY_MIN,
        "a value below the band must land on the FLOOR, never invert to the ceiling"
    );
    assert_eq!(normalize_priority(i64::MAX), PRIORITY_MAX);
}

/// #3690 — the conflict target is the index predicate, verbatim: the two
/// consts cannot drift apart (an upsert that spells a different predicate
/// than the partial index carries fails at runtime, on every store).
#[test]
fn title_slot_conflict_target_repeats_the_index_predicate_3690() {
    assert_eq!(
        TITLE_SLOT_CONFLICT_TARGET,
        format!("ON CONFLICT (title, namespace) WHERE {TITLE_SLOT_INDEX_PREDICATE}")
    );
    assert!(title_slot_merge_backstop("memories").contains("memories.lifecycle_state IN ("));
}

/// #3690 — the ONE admission predicate: visible → Occupied, tombstoned →
/// Free, every hidden or unknown state → Refused (fail-closed).
#[test]
fn title_slot_admission_partitions_every_state_3690() {
    for state in RECALL_VISIBLE_LIFECYCLE_STATES {
        assert_eq!(
            state.title_slot_admission(),
            TitleSlotAdmission::Occupied,
            "{state:?}"
        );
        assert_eq!(
            LifecycleState::title_slot_admission_for(state.as_str()),
            TitleSlotAdmission::Occupied
        );
    }
    assert_eq!(
        LifecycleState::Tombstoned.title_slot_admission(),
        TitleSlotAdmission::Free
    );
    assert_eq!(
        LifecycleState::Quarantined.title_slot_admission(),
        TitleSlotAdmission::Refused
    );
    assert_eq!(
        LifecycleState::Contaminated.title_slot_admission(),
        TitleSlotAdmission::Refused
    );
    assert_eq!(
        LifecycleState::title_slot_admission_for("some-future-state"),
        TitleSlotAdmission::Refused,
        "an unreadable hiding reason is never a merge target"
    );
}

/// #2894 - the ONE re-open predicate: only (stored tombstone, incoming
/// visible) re-opens. A stored visible row never re-opens (the #1709
/// stored-wins rule); a stored quarantined / contaminated row never
/// re-opens (hidden stays hidden); a hidden incoming snapshot never
/// re-opens (even onto a tombstone - the row stays hidden).
#[test]
fn restore_reopens_row_only_for_tombstone_to_visible_2894() {
    for incoming in RECALL_VISIBLE_LIFECYCLE_STATES {
        assert!(
            LifecycleState::restore_reopens_row(LifecycleState::Tombstoned, incoming),
            "stored tombstone + visible {incoming:?} re-opens"
        );
    }
    for stored in RECALL_VISIBLE_LIFECYCLE_STATES {
        for incoming in LifecycleState::all() {
            assert!(
                !LifecycleState::restore_reopens_row(stored, *incoming),
                "stored visible {stored:?} never re-opens (stored wins)"
            );
        }
    }
    for stored in [LifecycleState::Quarantined, LifecycleState::Contaminated] {
        for incoming in LifecycleState::all() {
            assert!(
                !LifecycleState::restore_reopens_row(stored, *incoming),
                "stored hidden {stored:?} is never re-opened"
            );
        }
    }
    for incoming in [
        LifecycleState::Tombstoned,
        LifecycleState::Quarantined,
        LifecycleState::Contaminated,
    ] {
        assert!(
            !LifecycleState::restore_reopens_row(LifecycleState::Tombstoned, incoming),
            "hidden incoming {incoming:?} never re-opens, even onto a tombstone"
        );
    }
}

/// #2894 - the statement-level twin renders the same decision both
/// adapters execute: the stored-tombstone guard names the tombstone
/// literal (never a second copy of the decision), the incoming arm
/// reuses the shared visible allow-list, and the fallback keeps the
/// stored lifecycle. Mutating this rendering to keep the stored state
/// must turn the funnel re-open pins red (the seam-mutation proof).
#[test]
fn restore_reopen_assignment_renders_the_one_predicate_2894() {
    let sql = restore_reopen_lifecycle_assignment("memories");
    assert!(
        sql.contains("memories.lifecycle_state = 'tombstoned'"),
        "the stored-tombstone guard is the predicate's stored arm: {sql}"
    );
    assert!(
        sql.contains("excluded.lifecycle_state IN ("),
        "the incoming arm reuses the shared visible allow-list: {sql}"
    );
    assert!(
        sql.contains("ELSE memories.lifecycle_state END"),
        "the fallback keeps the stored lifecycle: {sql}"
    );
}

#[test]
fn tier_round_trips_strings() {
    for (s, v) in [
        ("short", Tier::Short),
        ("mid", Tier::Mid),
        ("long", Tier::Long),
    ] {
        assert_eq!(Tier::from_str(s), Some(v.clone()));
        assert_eq!(v.as_str(), s);
        assert_eq!(format!("{v}"), s);
    }
}

#[test]
fn tier_from_str_returns_none_for_unknown() {
    assert_eq!(Tier::from_str("unknown"), None);
    assert_eq!(Tier::from_str(""), None);
    assert_eq!(Tier::from_str("SHORT"), None); // case-sensitive
}

#[test]
fn tier_default_ttl_secs_short_is_six_hours() {
    assert_eq!(
        Tier::Short.default_ttl_secs(),
        Some(6 * crate::SECS_PER_HOUR)
    );
}

#[test]
fn tier_default_ttl_secs_mid_is_seven_days() {
    assert_eq!(Tier::Mid.default_ttl_secs(), Some(crate::SECS_PER_WEEK));
}

#[test]
fn tier_default_ttl_secs_long_is_none() {
    assert_eq!(Tier::Long.default_ttl_secs(), None);
}

#[test]
fn tier_rank_orders_short_mid_long() {
    assert!(Tier::Short.rank() < Tier::Mid.rank());
    assert!(Tier::Mid.rank() < Tier::Long.rank());
}

// #1466 — `effective_expires_at` is the single SSOT backfill used by
// every store path. These pin the immortal-row regression: a non-Long
// memory with `expires_at: None` must come back stamped at
// `created_at + Tier::default_ttl_secs()`, Long stays None, and an
// explicit value is preserved verbatim.

#[test]
fn effective_expires_at_backfills_mid_at_created_plus_one_week() {
    let mut m = Memory::default();
    m.tier = Tier::Mid;
    m.created_at = "2026-01-01T00:00:00+00:00".to_string();
    m.expires_at = None;
    let got = m.effective_expires_at().expect("mid must backfill");
    let parsed = chrono::DateTime::parse_from_rfc3339(&got).unwrap();
    let base = chrono::DateTime::parse_from_rfc3339(&m.created_at).unwrap();
    assert_eq!(
        (parsed - base).num_seconds(),
        crate::SECS_PER_WEEK,
        "mid backfill must equal created_at + SECS_PER_WEEK"
    );
}

#[test]
fn effective_expires_at_backfills_short_at_created_plus_six_hours() {
    let mut m = Memory::default();
    m.tier = Tier::Short;
    m.created_at = "2026-01-01T00:00:00+00:00".to_string();
    m.expires_at = None;
    let got = m.effective_expires_at().expect("short must backfill");
    let parsed = chrono::DateTime::parse_from_rfc3339(&got).unwrap();
    let base = chrono::DateTime::parse_from_rfc3339(&m.created_at).unwrap();
    assert_eq!(
        (parsed - base).num_seconds(),
        6 * crate::SECS_PER_HOUR,
        "short backfill must equal created_at + 6h"
    );
}

#[test]
fn effective_expires_at_long_stays_none() {
    let mut m = Memory::default();
    m.tier = Tier::Long;
    m.created_at = "2026-01-01T00:00:00+00:00".to_string();
    m.expires_at = None;
    assert_eq!(
        m.effective_expires_at(),
        None,
        "long has no TTL — must stay immortal"
    );
}

#[test]
fn effective_expires_at_preserves_explicit_value() {
    let explicit = "2027-06-15T12:00:00+00:00".to_string();
    // v1.0.0 #2399 — Long is DELIBERATELY excluded: the long-tier gate
    // overrides a caller expiry (see
    // `effective_expires_at_long_forces_none_over_explicit_caller_expiry`).
    for tier in [Tier::Short, Tier::Mid] {
        let mut m = Memory::default();
        m.tier = tier;
        m.created_at = "2026-01-01T00:00:00+00:00".to_string();
        m.expires_at = Some(explicit.clone());
        assert_eq!(
            m.effective_expires_at(),
            Some(explicit.clone()),
            "an explicit expiry must win over the tier default"
        );
    }
}

/// v1.0.0 #2399 — a FRESH long-tier row carrying a caller-supplied
/// `expires_at` must come back immortal. Pre-#2399 the explicit value was
/// preserved verbatim and the TIER-BLIND GC reap predicate
/// (`expires_at IS NOT NULL AND expires_at < now`) then destroyed a
/// documented-permanent row at the caller's deadline, while the SAME
/// logical write through the upsert / update lanes survived forever.
#[test]
fn effective_expires_at_long_forces_none_over_explicit_caller_expiry() {
    let mut m = Memory::default();
    m.tier = Tier::Long;
    m.created_at = "2026-01-01T00:00:00+00:00".to_string();
    m.expires_at = Some("2026-01-01T01:00:00+00:00".to_string());
    assert_eq!(
        m.effective_expires_at(),
        None,
        "long-tier permanence must override a caller-supplied expiry \
         (#2399): the GC reap predicate is tier-blind"
    );
}

#[test]
fn effective_expires_at_output_is_rfc3339_for_lexical_gc_compare() {
    // gc() compares `expires_at < now` as rfc3339 STRINGS, so the
    // backfill must emit the same `...THH:MM:SS+00:00` shape
    // `Utc::now().to_rfc3339()` produces — never a space-separated
    // SQLite datetime() form (which would sort wrong).
    let mut m = Memory::default();
    m.tier = Tier::Mid;
    m.created_at = "2026-01-01T00:00:00+00:00".to_string();
    m.expires_at = None;
    let got = m.effective_expires_at().unwrap();
    assert!(got.contains('T'), "must be ISO 'T'-separated: {got}");
    assert!(!got.contains(' '), "must not contain a space: {got}");
    assert!(
        chrono::DateTime::parse_from_rfc3339(&got).is_ok(),
        "must round-trip through rfc3339 parse: {got}"
    );
}

#[test]
fn tier_serializes_to_snake_case() {
    let v = serde_json::to_value(Tier::Short).unwrap();
    assert_eq!(v, serde_json::Value::String("short".to_string()));
    let v = serde_json::to_value(Tier::Mid).unwrap();
    assert_eq!(v, serde_json::Value::String("mid".to_string()));
    let v = serde_json::to_value(Tier::Long).unwrap();
    assert_eq!(v, serde_json::Value::String("long".to_string()));
}

#[test]
fn memory_default_uses_mid_tier_and_global_namespace() {
    let m = Memory::default();
    assert_eq!(m.tier, Tier::Mid);
    assert_eq!(m.namespace, "global");
    assert_eq!(m.priority, 5);
    assert!((m.confidence - 1.0).abs() < f64::EPSILON);
    assert_eq!(m.source, "api");
    assert_eq!(m.access_count, 0);
    assert_eq!(m.reflection_depth, 0);
    assert!(m.last_accessed_at.is_none());
    assert!(m.expires_at.is_none());
}

#[test]
fn memory_round_trips_through_serde_with_reflection_depth() {
    let mut m = Memory::default();
    m.id = "mem-1".to_string();
    m.title = "test".to_string();
    m.content = "body".to_string();
    m.created_at = "2026-01-01T00:00:00Z".to_string();
    m.updated_at = "2026-01-01T00:00:00Z".to_string();
    m.reflection_depth = 3;
    let s = serde_json::to_string(&m).unwrap();
    let back: Memory = serde_json::from_str(&s).unwrap();
    assert_eq!(back.id, "mem-1");
    assert_eq!(back.reflection_depth, 3);
}

#[test]
fn memory_deserialises_pre_v070_payload_without_reflection_depth() {
    // Pre-v0.7.0 payloads have no reflection_depth field. serde
    // default must populate it as 0.
    let json = serde_json::json!({
        "id": "old-mem",
        "tier": Tier::Mid.as_str(),
        "namespace": "ns",
        "title": "t",
        "content": "c",
        "tags": [],
        "priority": 5,
        "confidence": 1.0,
        "source": "api",
        "access_count": 0,
        "created_at": "2024-01-01T00:00:00Z",
        "updated_at": "2024-01-01T00:00:00Z",
        "metadata": {},
    });
    let m: Memory = serde_json::from_value(json).unwrap();
    assert_eq!(m.reflection_depth, 0);
}

fn cm_minimal() -> serde_json::Value {
    serde_json::json!({
        "title": "t",
        "content": "c",
    })
}

#[test]
fn create_memory_defaults_tier_to_mid() {
    // Lines 175-177: default_tier returns Tier::Mid via #[serde(default)].
    let cm: CreateMemory = serde_json::from_value(cm_minimal()).unwrap();
    assert_eq!(cm.tier, Tier::Mid);
}

#[test]
fn create_memory_defaults_namespace_to_global() {
    // #1590 — the serde default now consults the process-wide
    // operator-configured default namespace; hold the test gate so
    // a concurrently-running #1590 seeding test can't bleed into
    // this unconfigured-deployment assertion.
    let _gate = crate::config::lock_configured_default_namespace_for_test();
    crate::config::set_configured_default_namespace(None);
    let cm: CreateMemory = serde_json::from_value(cm_minimal()).unwrap();
    assert_eq!(cm.namespace, "global");
}

/// #1590 regression — with an operator-configured
/// `[storage].default_namespace` seeded at boot, an HTTP
/// `CreateMemory` body that omits `namespace` lands in the
/// configured namespace instead of the compiled `"global"`.
/// An explicit body `namespace` still wins.
#[test]
fn create_memory_namespace_default_honours_configured_1590() {
    let _gate = crate::config::lock_configured_default_namespace_for_test();
    crate::config::set_configured_default_namespace(Some("alphaone".to_string()));
    let cm: CreateMemory = serde_json::from_value(cm_minimal()).unwrap();
    assert_eq!(cm.namespace, "alphaone", "#1590: configured default wins");
    let mut v = cm_minimal();
    v["namespace"] = serde_json::json!("explicit-ns");
    let cm: CreateMemory = serde_json::from_value(v).unwrap();
    assert_eq!(cm.namespace, "explicit-ns", "explicit body value wins");
    crate::config::set_configured_default_namespace(None);
}

#[test]
fn create_memory_defaults_priority_to_5() {
    // Lines 181-183.
    let cm: CreateMemory = serde_json::from_value(cm_minimal()).unwrap();
    assert_eq!(cm.priority, 5);
}

#[test]
fn create_memory_defaults_confidence_to_one() {
    // #1591 — the field is now `Option<f64>` so omission is
    // observable; the RESOLVED value still defaults to the
    // compiled DEFAULT_CONFIDENCE (1.0) with truthful
    // `confidence_source = "default"` provenance.
    let cm: CreateMemory = serde_json::from_value(cm_minimal()).unwrap();
    assert_eq!(cm.confidence, None, "omitted confidence must be None");
    assert!((cm.resolved_confidence() - DEFAULT_CONFIDENCE).abs() < f64::EPSILON);
    assert_eq!(
        cm.resolved_confidence_source(),
        ConfidenceSource::Default,
        "#1591: omitted confidence must stamp source=default"
    );
}

/// #1591 regression — an EXPLICIT caller `confidence` keeps the
/// historical `caller_provided` provenance.
#[test]
fn create_memory_explicit_confidence_is_caller_provided_1591() {
    let mut v = cm_minimal();
    v["confidence"] = serde_json::json!(0.8);
    let cm: CreateMemory = serde_json::from_value(v).unwrap();
    assert_eq!(cm.confidence, Some(0.8));
    assert!((cm.resolved_confidence() - 0.8).abs() < f64::EPSILON);
    assert_eq!(
        cm.resolved_confidence_source(),
        ConfidenceSource::CallerProvided
    );
}

#[test]
fn create_memory_defaults_source_to_api() {
    // Lines 187-189.
    let cm: CreateMemory = serde_json::from_value(cm_minimal()).unwrap();
    assert_eq!(cm.source, "api");
}

#[test]
fn create_memory_defaults_metadata_to_empty_object() {
    let cm: CreateMemory = serde_json::from_value(cm_minimal()).unwrap();
    assert_eq!(cm.metadata, serde_json::json!({}));
}

#[test]
fn recall_body_resolved_query_prefers_context() {
    let body: RecallBody = serde_json::from_value(serde_json::json!({
        "context": "c-value",
        "query": "q-value",
        "q": "qq-value",
    }))
    .unwrap();
    assert_eq!(body.resolved_query(), "c-value");
}

#[test]
fn recall_body_resolved_query_falls_back_to_query_then_q() {
    let body: RecallBody =
        serde_json::from_value(serde_json::json!({"query": "q-value", "q": "qq"})).unwrap();
    assert_eq!(body.resolved_query(), "q-value");
    let body: RecallBody = serde_json::from_value(serde_json::json!({"q": "qq"})).unwrap();
    assert_eq!(body.resolved_query(), "qq");
}

#[test]
fn recall_body_resolved_query_empty_when_all_absent() {
    let body: RecallBody = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(body.resolved_query(), "");
}

#[test]
fn recall_body_resolved_query_trims_whitespace() {
    let body: RecallBody =
        serde_json::from_value(serde_json::json!({"context": "  spaced  "})).unwrap();
    assert_eq!(body.resolved_query(), "spaced");
}

#[test]
fn search_query_defaults_limit_to_20() {
    // default_limit() returns Some(20)
    let q: SearchQuery = serde_json::from_value(serde_json::json!({"q": "x"})).unwrap();
    assert_eq!(q.limit, Some(20));
}

#[test]
fn recall_query_defaults_limit_to_10() {
    // default_recall_limit() returns Some(10)
    let q: RecallQuery = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(q.limit, Some(10));
}

#[test]
fn list_query_defaults_limit_to_20() {
    let q: ListQuery = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(q.limit, Some(20));
}

// -----------------------------------------------------------------
// v0.7-polish coverage recovery (issue #767) — Forms 4/5/6 surface.
// Covers the new MemoryKind variants, ConfidenceSource enum, the
// Form 4 Citation / SourceSpan structs, and the v0.7.0 Memory
// serde round-trip with every new field populated.
// -----------------------------------------------------------------

#[test]
fn memory_kind_round_trips_every_variant_string() {
    for (s, v) in [
        ("observation", MemoryKind::Observation),
        ("reflection", MemoryKind::Reflection),
        ("persona", MemoryKind::Persona),
        ("concept", MemoryKind::Concept),
        ("entity", MemoryKind::Entity),
        ("claim", MemoryKind::Claim),
        ("relation", MemoryKind::Relation),
        ("event", MemoryKind::Event),
        ("conversation", MemoryKind::Conversation),
        ("decision", MemoryKind::Decision),
        ("goal", MemoryKind::Goal),
        ("plan", MemoryKind::Plan),
        ("step", MemoryKind::Step),
        ("told", MemoryKind::Told),
        ("instruction", MemoryKind::Instruction),
        ("intervention", MemoryKind::Intervention),
    ] {
        assert_eq!(MemoryKind::from_str(s), Some(v));
        assert_eq!(v.as_str(), s);
        assert_eq!(format!("{v}"), s);
    }
}

#[test]
fn memory_kind_pillar2_goal_plan_step_round_trip() {
    // v0.8.0 Pillar 2 (#1709) — the typed-cognition cluster
    // round-trips as_str ↔ from_str and is covered by all().
    for (s, v) in [
        ("goal", MemoryKind::Goal),
        ("plan", MemoryKind::Plan),
        ("step", MemoryKind::Step),
    ] {
        assert_eq!(MemoryKind::from_str(s), Some(v));
        assert_eq!(v.as_str(), s);
        assert!(MemoryKind::all().contains(&v));
    }
}

#[test]
fn memory_kind_from_str_returns_none_for_unknown() {
    assert_eq!(MemoryKind::from_str("unknown"), None);
    assert_eq!(MemoryKind::from_str(""), None);
    assert_eq!(MemoryKind::from_str("OBSERVATION"), None); // case-sensitive
}

#[test]
fn memory_kind_all_enumerates_in_declaration_order() {
    let all = MemoryKind::all();
    assert_eq!(all.len(), 16);
    assert_eq!(all[0], MemoryKind::Observation);
    assert_eq!(all[1], MemoryKind::Reflection);
    assert_eq!(all[2], MemoryKind::Persona);
    assert_eq!(all[9], MemoryKind::Decision);
    // v0.8.0 Pillar 2 (#1709) — the typed-cognition cluster lands
    // after the Form-6 vocabulary, in declaration order.
    assert_eq!(all[10], MemoryKind::Goal);
    assert_eq!(all[11], MemoryKind::Plan);
    assert_eq!(all[12], MemoryKind::Step);
    // v1.0.0 epistemic typing (#1945, spec §4) — the told /
    // instruction / intervention cluster appends after Pillar-2,
    // in declaration order (never reordered — the slugs are
    // T4-frozen signed genesis bytes).
    assert_eq!(all[13], MemoryKind::Told);
    assert_eq!(all[14], MemoryKind::Instruction);
    assert_eq!(all[15], MemoryKind::Intervention);
}

#[test]
fn memory_kind_epistemic_vocab_round_trips() {
    // v1.0.0 (#1945) — the three epistemic kinds round-trip through
    // the signed-byte wire slug exactly.
    for (k, slug) in [
        (MemoryKind::Told, "told"),
        (MemoryKind::Instruction, "instruction"),
        (MemoryKind::Intervention, "intervention"),
    ] {
        assert_eq!(k.as_str(), slug);
        assert_eq!(MemoryKind::from_str(slug), Some(k));
    }
}

#[test]
fn kind_provenance_round_trips_and_defaults_declared() {
    assert_eq!(KindProvenance::default(), KindProvenance::Declared);
    assert_eq!(KindProvenance::all().len(), 4);
    for p in KindProvenance::all() {
        assert_eq!(KindProvenance::from_str(p.as_str()), Some(*p));
    }
    assert_eq!(
        KindProvenance::from_str("channel_derived"),
        Some(KindProvenance::ChannelDerived)
    );
    assert_eq!(KindProvenance::from_str("unknown"), None);
}

#[test]
fn memory_kind_default_is_observation() {
    let k: MemoryKind = MemoryKind::default();
    assert_eq!(k, MemoryKind::Observation);
}

#[test]
fn memory_kind_parse_csv_empty_string_returns_none() {
    // Whitespace-only / empty → "no filter declared" → None.
    assert_eq!(MemoryKind::parse_csv(""), None);
    assert_eq!(MemoryKind::parse_csv("   "), None);
    assert_eq!(MemoryKind::parse_csv(",,, "), None);
}

#[test]
fn memory_kind_parse_csv_all_unknown_returns_empty_vec() {
    // Non-empty input with only-unknown tokens → "intentional zero
    // filter" → Some(vec![]). Distinct from None per COR-4.
    let parsed = MemoryKind::parse_csv("reflektion,observetion");
    assert_eq!(parsed, Some(Vec::new()));
}

#[test]
fn memory_kind_parse_csv_mixed_known_and_unknown_drops_unknown() {
    let parsed = MemoryKind::parse_csv("reflection,bogus,concept");
    assert_eq!(
        parsed,
        Some(vec![MemoryKind::Reflection, MemoryKind::Concept])
    );
}

#[test]
fn memory_kind_parse_csv_dedups_repeated_tokens() {
    let parsed = MemoryKind::parse_csv("claim,claim,event,claim");
    assert_eq!(parsed, Some(vec![MemoryKind::Claim, MemoryKind::Event]));
}

#[test]
fn memory_kind_parse_csv_trims_whitespace() {
    let parsed = MemoryKind::parse_csv("  concept ,  entity ");
    assert_eq!(parsed, Some(vec![MemoryKind::Concept, MemoryKind::Entity]));
}

#[test]
fn memory_kind_serialises_to_snake_case() {
    let v = serde_json::to_value(MemoryKind::Conversation).unwrap();
    assert_eq!(v, serde_json::Value::String("conversation".to_string()));
}

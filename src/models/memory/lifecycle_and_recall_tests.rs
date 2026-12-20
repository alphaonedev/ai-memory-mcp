// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

// --- v0.8.0 Pillar 2 (#1709) LifecycleState (schema v64) ---

#[test]
fn lifecycle_state_round_trips_every_variant_string() {
    for s in [
        LifecycleState::Open,
        LifecycleState::Active,
        LifecycleState::Blocked,
        LifecycleState::Done,
        LifecycleState::Abandoned,
        LifecycleState::Tombstoned,
        LifecycleState::Quarantined,
        LifecycleState::Contaminated,
    ] {
        assert_eq!(LifecycleState::from_str(s.as_str()), Some(s));
    }
}

#[test]
fn lifecycle_state_from_str_returns_none_for_unknown() {
    assert_eq!(LifecycleState::from_str("bogus"), None);
    assert_eq!(LifecycleState::from_str(""), None);
    assert_eq!(LifecycleState::from_str("OPEN"), None);
}

#[test]
fn lifecycle_state_default_is_open() {
    assert_eq!(LifecycleState::default(), LifecycleState::Open);
}

#[test]
fn lifecycle_state_all_enumerates_in_declaration_order() {
    assert_eq!(
        LifecycleState::all(),
        &[
            LifecycleState::Open,
            LifecycleState::Active,
            LifecycleState::Blocked,
            LifecycleState::Done,
            LifecycleState::Abandoned,
            LifecycleState::Tombstoned,
            LifecycleState::Quarantined,
            LifecycleState::Contaminated,
        ]
    );
}

#[test]
fn lifecycle_state_is_terminal_only_done_and_abandoned() {
    assert!(LifecycleState::Done.is_terminal());
    assert!(LifecycleState::Abandoned.is_terminal());
    // v0.9.0 G13-mem (#1859) — the consolidation logical-delete state
    // is terminal too.
    assert!(LifecycleState::Tombstoned.is_terminal());
    // v1.0.0 R19/A3 (#1948) — the system-only quarantine state is terminal.
    assert!(LifecycleState::Quarantined.is_terminal());
    // v1.0.0 #3324 — the auto-propagated contamination taint is terminal.
    assert!(LifecycleState::Contaminated.is_terminal());
    assert!(!LifecycleState::Open.is_terminal());
    assert!(!LifecycleState::Active.is_terminal());
    assert!(!LifecycleState::Blocked.is_terminal());
}

#[test]
fn lifecycle_quarantined_is_system_only_and_unreachable_by_transition() {
    // Quarantined is absent from `can_transition_to` for every source
    // (no caller path reaches it), and flagged system-only.
    for from in LifecycleState::all() {
        assert!(
            !from.can_transition_to(LifecycleState::Quarantined),
            "{from} -> Quarantined must be an illegal caller transition"
        );
    }
    assert!(LifecycleState::Quarantined.is_system_only());
    assert!(LifecycleState::Tombstoned.is_system_only());
    // v1.0.0 #3324 — the auto-propagated contamination taint is system-only.
    assert!(LifecycleState::Contaminated.is_system_only());
    assert!(!LifecycleState::Open.is_system_only());
    assert!(!LifecycleState::Done.is_system_only());
}

#[test]
fn lifecycle_recall_visible_allowlist_is_fail_closed() {
    // Exactly the RECALL_VISIBLE_LIFECYCLE_STATES set is visible; the
    // system-only states are hidden (fail-closed).
    assert!(LifecycleState::Open.is_recall_visible());
    assert!(LifecycleState::Active.is_recall_visible());
    assert!(LifecycleState::Blocked.is_recall_visible());
    assert!(LifecycleState::Done.is_recall_visible());
    assert!(LifecycleState::Abandoned.is_recall_visible());
    assert!(!LifecycleState::Tombstoned.is_recall_visible());
    assert!(!LifecycleState::Quarantined.is_recall_visible());
    // v1.0.0 #3324 — the contamination taint is hidden (fail-closed).
    assert!(!LifecycleState::Contaminated.is_recall_visible());
    // Every allow-list member is non-system-only, and vice-versa.
    for st in LifecycleState::all() {
        assert_eq!(st.is_recall_visible(), !st.is_system_only());
    }
}

#[test]
fn lifecycle_dequarantine_target_only_for_quarantined() {
    assert_eq!(
        LifecycleState::Quarantined.dequarantine_target(),
        Some(LifecycleState::Open)
    );
    for st in LifecycleState::all() {
        if *st != LifecycleState::Quarantined {
            assert_eq!(st.dequarantine_target(), None);
        }
    }
}

#[test]
fn lifecycle_visible_clause_builds_fail_closed_allowlist() {
    // The SQL twin: an allow-list IN(...) over the visible vocabulary,
    // with the NULL-legacy escape, derived from the const (not literals).
    let bare = lifecycle_visible_clause("");
    assert!(bare.contains("lifecycle_state IS NULL"));
    assert!(bare.contains("lifecycle_state IN ("));
    for st in RECALL_VISIBLE_LIFECYCLE_STATES {
        assert!(bare.contains(&format!("'{}'", st.as_str())), "missing {st}");
    }
    // System-only states are NOT in the clause (fail-closed).
    assert!(!bare.contains("'tombstoned'"));
    assert!(!bare.contains("'quarantined'"));
    // Alias-qualified form.
    let aliased = lifecycle_visible_clause("m");
    assert!(aliased.contains("m.lifecycle_state IN ("));
}

#[test]
fn lifecycle_state_transition_matrix_is_enforced() {
    use LifecycleState::{Abandoned, Active, Blocked, Done, Open};
    // Legal edges.
    assert!(Open.can_transition_to(Active));
    assert!(Open.can_transition_to(Abandoned));
    assert!(Active.can_transition_to(Blocked));
    assert!(Active.can_transition_to(Done));
    assert!(Active.can_transition_to(Abandoned));
    assert!(Blocked.can_transition_to(Active));
    assert!(Blocked.can_transition_to(Abandoned));
    // Illegal: skipping active.
    assert!(!Open.can_transition_to(Done));
    assert!(!Open.can_transition_to(Blocked));
    // Illegal: no self-loops.
    assert!(!Open.can_transition_to(Open));
    assert!(!Active.can_transition_to(Active));
    assert!(!Blocked.can_transition_to(Blocked));
    // Illegal: terminals go nowhere.
    for to in LifecycleState::all() {
        assert!(!Done.can_transition_to(*to), "done -> {to} must be illegal");
        assert!(
            !Abandoned.can_transition_to(*to),
            "abandoned -> {to} must be illegal"
        );
    }
    // Illegal: blocked cannot jump straight to done (must re-activate).
    assert!(!Blocked.can_transition_to(Done));
}

#[test]
fn lifecycle_state_serialises_to_snake_case() {
    let v = serde_json::to_value(LifecycleState::Abandoned).unwrap();
    assert_eq!(v, serde_json::Value::String("abandoned".to_string()));
}

#[test]
fn memory_default_lifecycle_state_is_open() {
    let m = Memory::default();
    assert_eq!(m.lifecycle_state, LifecycleState::Open);
}

#[test]
fn confidence_source_round_trips_every_variant_string() {
    for (s, v) in [
        ("caller_provided", ConfidenceSource::CallerProvided),
        ("auto_derived", ConfidenceSource::AutoDerived),
        ("calibrated", ConfidenceSource::Calibrated),
        ("decayed", ConfidenceSource::Decayed),
        // v0.7.0 issue #1242 — curator-engine output bucket
        // (atom rows + persona rows). Distinct from
        // `auto_derived` (which is the Form 5 engine's
        // signal-based derivation).
        ("curator_derived", ConfidenceSource::CuratorDerived),
        // v0.7.x issue #1591 — caller omitted `confidence`; the
        // compiled DEFAULT_CONFIDENCE fallback was stamped.
        ("default", ConfidenceSource::Default),
    ] {
        assert_eq!(ConfidenceSource::from_str(s), Some(v));
        assert_eq!(v.as_str(), s);
        assert_eq!(format!("{v}"), s);
    }
}

/// #1600 regression — `EditSource` wire vocabulary round-trips
/// every variant (incl. the new `agent`), `ALL` covers the closed
/// set, and `agent` keeps Human's in-place mutation semantics
/// (does NOT route append-and-archive).
#[test]
fn edit_source_agent_variant_wire_and_semantics_1600() {
    for v in EditSource::ALL {
        assert_eq!(
            EditSource::from_str(v.as_str()),
            Some(v),
            "EditSource wire string must round-trip"
        );
    }
    assert_eq!(EditSource::from_str("agent"), Some(EditSource::Agent));
    assert_eq!(EditSource::Agent.as_str(), "agent");
    assert!(
        !EditSource::Agent.appends_and_archives(),
        "#1600: Agent mutates in place exactly like Human"
    );
    assert!(EditSource::Llm.appends_and_archives());
    assert!(EditSource::Hook.appends_and_archives());
    // serde wire compat: snake_case rename matches as_str.
    assert_eq!(
        serde_json::to_value(EditSource::Agent).unwrap(),
        serde_json::Value::String("agent".to_string())
    );
    assert_eq!(EditSource::from_str("robot"), None, "unknown stays None");
}

/// #1600 regression — omitted `edit_source` derives from the
/// resolved caller id: `ai:`-prefixed NHI ids default to `Agent`,
/// every other shape keeps the historical `Human` default.
#[test]
fn edit_source_default_for_agent_id_matrix_1600() {
    assert_eq!(
        EditSource::default_for_agent_id("ai:claude-code@host:pid-1"),
        EditSource::Agent
    );
    assert_eq!(
        EditSource::default_for_agent_id("host:box:pid-2-abcd1234"),
        EditSource::Human
    );
    assert_eq!(
        EditSource::default_for_agent_id("anonymous:pid-3-ffff0000"),
        EditSource::Human
    );
    assert_eq!(EditSource::default_for_agent_id("alice"), EditSource::Human);
}

#[test]
fn confidence_source_from_str_returns_none_for_unknown() {
    assert_eq!(ConfidenceSource::from_str("unknown"), None);
    assert_eq!(ConfidenceSource::from_str(""), None);
}

#[test]
fn confidence_source_default_is_caller_provided() {
    let v: ConfidenceSource = ConfidenceSource::default();
    assert_eq!(v, ConfidenceSource::CallerProvided);
}

#[test]
fn confidence_source_serialises_to_snake_case() {
    let v = serde_json::to_value(ConfidenceSource::AutoDerived).unwrap();
    assert_eq!(v, serde_json::Value::String("auto_derived".to_string()));
}

#[test]
fn confidence_signals_default_has_expected_values() {
    let s = ConfidenceSignals::default();
    assert!((s.source_age_days - 0.0).abs() < f64::EPSILON);
    assert!(!s.atom_derivation);
    assert_eq!(s.prior_corroboration_count, 0);
    assert!((s.freshness_factor - 1.0).abs() < f64::EPSILON);
    assert!((s.baseline_per_source - 0.5).abs() < f64::EPSILON);
}

#[test]
fn confidence_signals_round_trips_through_serde() {
    let s = ConfidenceSignals {
        source_age_days: 12.5,
        atom_derivation: true,
        prior_corroboration_count: 3,
        freshness_factor: 0.75,
        baseline_per_source: 0.62,
    };
    let v = serde_json::to_value(&s).unwrap();
    let back: ConfidenceSignals = serde_json::from_value(v).unwrap();
    assert_eq!(back, s);
}

#[test]
fn source_span_round_trips_through_serde() {
    let span = SourceSpan { start: 12, end: 34 };
    let v = serde_json::to_value(span).unwrap();
    let back: SourceSpan = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(back, span);
    // JSON shape: {"start": 12, "end": 34}.
    assert_eq!(v["start"], 12);
    assert_eq!(v["end"], 34);
}

#[test]
fn citation_round_trips_through_serde_with_optional_fields_unset() {
    let c = Citation {
        uri: "doc:abc123".to_string(),
        accessed_at: "2026-01-01T00:00:00Z".to_string(),
        hash: None,
        span: None,
    };
    let s = serde_json::to_string(&c).unwrap();
    // skip_serializing_if drops the None fields entirely.
    assert!(!s.contains("hash"));
    assert!(!s.contains("span"));
    let back: Citation = serde_json::from_str(&s).unwrap();
    assert_eq!(back, c);
}

#[test]
fn citation_round_trips_with_hash_and_span_set() {
    let c = Citation {
        uri: "uri:https://example.com/paper".to_string(),
        accessed_at: "2026-02-03T04:05:06Z".to_string(),
        hash: Some("a".repeat(64)),
        span: Some(SourceSpan { start: 0, end: 100 }),
    };
    let v = serde_json::to_value(&c).unwrap();
    let back: Citation = serde_json::from_value(v).unwrap();
    assert_eq!(back, c);
}

#[test]
fn memory_default_populates_form4_and_form5_defaults() {
    let m = Memory::default();
    assert!(m.citations.is_empty());
    assert!(m.source_uri.is_none());
    assert!(m.source_span.is_none());
    assert_eq!(m.confidence_source, ConfidenceSource::CallerProvided);
    assert!(m.confidence_signals.is_none());
    assert!(m.confidence_decayed_at.is_none());
    assert_eq!(m.memory_kind, MemoryKind::Observation);
    assert!(m.entity_id.is_none());
    assert!(m.persona_version.is_none());
}

#[test]
fn memory_round_trips_with_all_v070_form_fields_populated() {
    let mut m = Memory::default();
    m.id = "mem-form".to_string();
    m.title = "fact-bearer".to_string();
    m.content = "the build broke at 14:32".to_string();
    m.created_at = "2026-05-01T00:00:00Z".to_string();
    m.updated_at = "2026-05-01T00:00:00Z".to_string();
    m.memory_kind = MemoryKind::Claim;
    m.entity_id = Some("entity-xyz".to_string());
    m.persona_version = Some(7);
    m.citations = vec![Citation {
        uri: "doc:src-1".to_string(),
        accessed_at: "2026-05-01T00:00:00Z".to_string(),
        hash: None,
        span: None,
    }];
    m.source_uri = Some("uri:https://example.com".to_string());
    m.source_span = Some(SourceSpan { start: 5, end: 10 });
    m.confidence_source = ConfidenceSource::Calibrated;
    m.confidence_signals = Some(ConfidenceSignals::default());
    m.confidence_decayed_at = Some("2026-04-01T00:00:00Z".to_string());

    let s = serde_json::to_string(&m).unwrap();
    let back: Memory = serde_json::from_str(&s).unwrap();
    assert_eq!(back.id, m.id);
    assert_eq!(back.memory_kind, MemoryKind::Claim);
    assert_eq!(back.entity_id.as_deref(), Some("entity-xyz"));
    assert_eq!(back.persona_version, Some(7));
    assert_eq!(back.citations.len(), 1);
    assert_eq!(back.citations[0].uri, "doc:src-1");
    assert_eq!(back.source_uri.as_deref(), Some("uri:https://example.com"));
    assert_eq!(back.source_span, Some(SourceSpan { start: 5, end: 10 }));
    assert_eq!(back.confidence_source, ConfidenceSource::Calibrated);
    assert!(back.confidence_signals.is_some());
    assert_eq!(
        back.confidence_decayed_at.as_deref(),
        Some("2026-04-01T00:00:00Z")
    );
}

#[test]
fn memory_deserialises_pre_form4_payload_without_form4_fields() {
    // A pre-Form-4 payload omits citations / source_uri / source_span /
    // confidence_source / confidence_signals / confidence_decayed_at.
    // serde defaults must populate them.
    let json = serde_json::json!({
        "id": "old-mem",
        "tier": Tier::Long.as_str(),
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
    assert!(m.citations.is_empty());
    assert!(m.source_uri.is_none());
    assert!(m.source_span.is_none());
    assert_eq!(m.confidence_source, ConfidenceSource::CallerProvided);
    assert!(m.confidence_signals.is_none());
    assert!(m.confidence_decayed_at.is_none());
    assert!(m.entity_id.is_none());
    assert!(m.persona_version.is_none());
    assert_eq!(m.memory_kind, MemoryKind::Observation);
}

#[test]
fn recall_body_resolved_kinds_handles_all_keyword() {
    let body: RecallBody = serde_json::from_value(serde_json::json!({
        "kinds": "ALL",
    }))
    .unwrap();
    assert_eq!(body.resolved_kinds(), None);
}

#[test]
fn recall_body_resolved_kinds_csv_parses_known_tokens() {
    let body: RecallBody = serde_json::from_value(serde_json::json!({
        "kinds": "concept,claim",
    }))
    .unwrap();
    let kinds = body.resolved_kinds().unwrap();
    assert!(kinds.contains(&MemoryKind::Concept));
    assert!(kinds.contains(&MemoryKind::Claim));
}

#[test]
fn recall_body_resolved_kinds_array_parses_known_tokens() {
    let body: RecallBody = serde_json::from_value(serde_json::json!({
        "kinds": ["event", "entity", "bogus", "entity"],
    }))
    .unwrap();
    let kinds = body.resolved_kinds().unwrap();
    // Deduped + unknown dropped.
    assert_eq!(kinds, vec![MemoryKind::Event, MemoryKind::Entity]);
}

#[test]
fn recall_body_resolved_kinds_empty_array_returns_none() {
    let body: RecallBody = serde_json::from_value(serde_json::json!({
        "kinds": [],
    }))
    .unwrap();
    assert_eq!(body.resolved_kinds(), None);
}

#[test]
fn recall_body_resolved_kinds_only_unknown_array_returns_empty_vec() {
    // COR-4 distinction: explicit array with only unknowns returns
    // Some(vec![]) (intentional zero-match) — not None.
    let body: RecallBody = serde_json::from_value(serde_json::json!({
        "kinds": ["reflektion"],
    }))
    .unwrap();
    assert_eq!(body.resolved_kinds(), Some(Vec::new()));
}

#[test]
fn recall_body_resolved_kinds_absent_returns_none() {
    let body: RecallBody = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(body.resolved_kinds(), None);
}

#[test]
fn recall_body_resolved_kinds_non_string_non_array_returns_none() {
    // A number, object, bool etc. is neither string nor array → None.
    let body: RecallBody = serde_json::from_value(serde_json::json!({
        "kinds": 42,
    }))
    .unwrap();
    assert_eq!(body.resolved_kinds(), None);
}

#[test]
fn recall_query_resolved_kinds_handles_all_keyword() {
    let q: RecallQuery = serde_json::from_value(serde_json::json!({
        "kinds": "all",
    }))
    .unwrap();
    assert_eq!(q.resolved_kinds(), None);
}

#[test]
fn recall_query_resolved_kinds_parses_csv() {
    let q: RecallQuery = serde_json::from_value(serde_json::json!({
        "kinds": "decision,relation",
    }))
    .unwrap();
    let kinds = q.resolved_kinds().unwrap();
    assert!(kinds.contains(&MemoryKind::Decision));
    assert!(kinds.contains(&MemoryKind::Relation));
}

#[test]
fn recall_query_resolved_kinds_absent_returns_none() {
    let q: RecallQuery = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(q.resolved_kinds(), None);
}

#[test]
fn create_memory_accepts_form4_fields_when_present() {
    let cm: CreateMemory = serde_json::from_value(serde_json::json!({
        "title": "t",
        "content": "c",
        "citations": [{
            "uri": "doc:abc",
            "accessed_at": "2026-01-01T00:00:00Z",
        }],
        "source_uri": "uri:https://example.com",
        "source_span": {"start": 0, "end": 5},
    }))
    .unwrap();
    assert_eq!(cm.citations.len(), 1);
    assert_eq!(cm.source_uri.as_deref(), Some("uri:https://example.com"));
    assert_eq!(cm.source_span, Some(SourceSpan { start: 0, end: 5 }));
}

// ─────────────────────────────────────────────────────────────────────
// #1385 — CreateMemory now honours caller-supplied `kind`. Pre-fix
// the field did not exist on the struct, so HTTP `POST
// /api/v1/memories` silently dropped it and every HTTP-created row
// landed as `Observation`. That made the Form 6 recall `kinds`
// filter useless against the HTTP write surface (a v3 NHI
// assessment defect; live alice repro returned 0 rows for
// kinds=["claim","decision"] against rows the caller had stored
// with those exact kind tokens).
// ─────────────────────────────────────────────────────────────────────

#[test]
fn create_memory_kind_field_deserialises_known_tokens() {
    for token in [
        "observation",
        "reflection",
        "persona",
        "concept",
        "entity",
        "claim",
        "relation",
        "event",
        "conversation",
        "decision",
    ] {
        let cm: CreateMemory = serde_json::from_value(serde_json::json!({
            "title": "t",
            "content": "c",
            "kind": token,
        }))
        .unwrap();
        assert_eq!(
            cm.kind.as_deref(),
            Some(token),
            "kind={token} must round-trip on the wire"
        );
        // And the handler parses it back into the typed enum on
        // assembly. Mirror the exact pattern the handler uses.
        let parsed = cm.kind.as_deref().and_then(MemoryKind::from_str);
        assert_eq!(
            parsed.map(|k| k.as_str()),
            Some(token),
            "kind={token} must parse back into MemoryKind",
        );
    }
}

#[test]
fn create_memory_kind_field_absent_defaults_to_none() {
    let cm: CreateMemory = serde_json::from_value(serde_json::json!({
        "title": "t",
        "content": "c",
    }))
    .unwrap();
    assert_eq!(cm.kind, None);
    // Handler-side: absent → falls through to `Observation`.
    let resolved = cm
        .kind
        .as_deref()
        .and_then(MemoryKind::from_str)
        .unwrap_or_default();
    assert_eq!(resolved, MemoryKind::Observation);
}

#[test]
fn create_memory_kind_field_unknown_token_silently_falls_through_to_observation() {
    // Matches MCP `memory_store` forward-compat posture
    // (`src/mcp/tools/store/validation.rs:207-213`): an unknown
    // kind token is treated as omission so a newer-client variant
    // landing on an older daemon still writes, just without the
    // typed discriminator. Distinct from the COR-4 invariant on
    // recall `kinds` filters where an explicit zero-match filter
    // must NOT collapse into "match all".
    let cm: CreateMemory = serde_json::from_value(serde_json::json!({
        "title": "t",
        "content": "c",
        "kind": "future_variant_v100",
    }))
    .unwrap();
    assert_eq!(cm.kind.as_deref(), Some("future_variant_v100"));
    let resolved = cm
        .kind
        .as_deref()
        .and_then(MemoryKind::from_str)
        .unwrap_or_default();
    assert_eq!(
        resolved,
        MemoryKind::Observation,
        "unknown kind token must silently fall through to Observation \
         for forward-compat with future-variant clients",
    );
}

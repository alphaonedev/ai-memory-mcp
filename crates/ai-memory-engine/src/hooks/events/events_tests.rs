// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// ---------------------------------------------------------------------------
// Tests — JSON round-trip per representative variant
// ---------------------------------------------------------------------------
//
// Per the G2 prompt: aim for ~5-10 representative tests, not 20
// individual ones. We cover (a) the `HookEvent` tag itself for
// every variant in one pass and (b) a JSON round-trip per payload
// *family*: store / recall / search / delete / promote / link /
// consolidate / governance / eviction / transcript.

use super::*;

/// Every `HookEvent` variant must round-trip through JSON
/// with snake_case spelling. A single table-driven test keeps
/// the assertion surface compact.
#[test]
fn hook_event_all_variants_round_trip() {
    let table = [
        (HookEvent::PreStore, "\"pre_store\""),
        (HookEvent::PostStore, "\"post_store\""),
        (HookEvent::PostRecall, "\"post_recall\""),
        (HookEvent::PostSearch, "\"post_search\""),
        (HookEvent::PreDelete, "\"pre_delete\""),
        (HookEvent::PostDelete, "\"post_delete\""),
        (HookEvent::PrePromote, "\"pre_promote\""),
        (HookEvent::PostPromote, "\"post_promote\""),
        (HookEvent::PreLink, "\"pre_link\""),
        (HookEvent::PostLink, "\"post_link\""),
        (HookEvent::PreConsolidate, "\"pre_consolidate\""),
        (HookEvent::PostConsolidate, "\"post_consolidate\""),
        (
            HookEvent::PreGovernanceDecision,
            "\"pre_governance_decision\"",
        ),
        (
            HookEvent::PostGovernanceDecision,
            "\"post_governance_decision\"",
        ),
        (HookEvent::OnIndexEviction, "\"on_index_eviction\""),
        (HookEvent::PreRecallExpand, "\"pre_recall_expand\""),
        (HookEvent::PreReflect, "\"pre_reflect\""),
        (HookEvent::PostReflect, "\"post_reflect\""),
        // v0.7.0 L1-7: compaction pipeline events.
        (HookEvent::PreCompaction, "\"pre_compaction\""),
        (
            HookEvent::OnCompactionRollback,
            "\"on_compaction_rollback\"",
        ),
        // v0.8.0 Pillar-1 #1709: signed-signal events.
        (HookEvent::PreSignalSend, "\"pre_signal_send\""),
        (HookEvent::PostSignalAck, "\"post_signal_ack\""),
    ];

    // Pin the count at the type boundary so adding a 24th
    // variant without updating the table fails this test. G2
    // shipped 20; G10 added the 21st (`pre_recall_expand`);
    // v0.7.0 recursive-learning Task 6/8 added the 22nd +
    // 23rd (`pre_reflect`, `post_reflect`); L1-7 added the
    // 24th + 25th (`pre_compaction`, `on_compaction_rollback`);
    // v0.8.0 #1709 added `pre_signal_send` + `post_signal_ack`;
    // v1.0.0 #2637 REMOVED the never-fired `pre_archive` (27 -> 26);
    // v1.0.0 #2758 REMOVED the never-fired `pre_recall` + `pre_search`
    // (read-path, no op to gate) + the whole transcript hook family
    // `pre_transcript_store` + `post_transcript_store` (no production
    // transcript-write path at all), so the count is 22.
    assert_eq!(
        table.len(),
        22,
        "v1.0.0 #2758 removed pre_recall + pre_search + the transcript hook \
         family (pre_transcript_store + post_transcript_store), \
         dropping the HookEvent count 26 -> 22"
    );

    for (variant, expected_json) in table {
        let encoded = serde_json::to_string(&variant).expect("variant encodes");
        assert_eq!(encoded, expected_json, "variant {variant:?} mis-encoded");
        let decoded: HookEvent = serde_json::from_str(&encoded).expect("variant decodes");
        assert_eq!(decoded, variant, "variant {variant:?} did not round-trip");
    }
}

#[test]
fn memory_delta_partial_serialization_omits_none_fields() {
    let delta = MemoryDelta {
        tags: Some(vec!["urgent".into(), "v0.7".into()]),
        priority: Some(80),
        ..Default::default()
    };
    let v: Value = serde_json::to_value(&delta).expect("encode");
    // Only the fields the hook touched should appear on the wire.
    assert_eq!(v["tags"], serde_json::json!(["urgent", "v0.7"]));
    assert_eq!(v["priority"], serde_json::json!(80));
    assert!(v.get("title").is_none());
    assert!(v.get("content").is_none());
    assert!(v.get("metadata").is_none());

    // And the partial round-trips.
    let back: MemoryDelta = serde_json::from_value(v).expect("decode");
    assert_eq!(
        back.tags.as_deref(),
        Some(&["urgent".into(), "v0.7".into()][..])
    );
    assert_eq!(back.priority, Some(80));
    assert!(back.title.is_none());
}

// #2758 — `recall_query_round_trips` was REMOVED with the `RecallQuery`
// payload struct + the `PreRecall` variant it backed.

#[test]
fn recall_expand_query_round_trips() {
    // G10 hot-path payload: the wire shape MUST stay narrow
    // (just `query`, `namespace`, `k`) so daemon-mode hooks can
    // round-trip inside the 50ms recall budget.
    let q = RecallExpandQuery {
        query: "auht tokn".into(),
        namespace: "team/security".into(),
        k: 10,
    };
    let json = serde_json::to_string(&q).expect("encode");
    let back: RecallExpandQuery = serde_json::from_str(&json).expect("decode");
    assert_eq!(back.query, "auht tokn");
    assert_eq!(back.namespace, "team/security");
    assert_eq!(back.k, 10);
    // Sanity: no unexpected fields snuck onto the wire.
    let v: Value = serde_json::from_str(&json).expect("parse");
    let obj = v.as_object().expect("object");
    assert_eq!(obj.len(), 3, "RecallExpandQuery is exactly 3 wire fields");
}

#[test]
fn search_result_round_trips() {
    // #2758 — the `SearchQuery` half was REMOVED with the `PreSearch`
    // variant; only the retained `post_search` payload is exercised here.
    let sr = SearchResult {
        query: "postgres".into(),
        memories: vec![],
    };
    let json = serde_json::to_string(&sr).expect("encode SearchResult");
    let back: SearchResult = serde_json::from_str(&json).expect("decode SearchResult");
    assert_eq!(back.query, "postgres");
    assert!(back.memories.is_empty());
}

#[test]
fn memory_ref_round_trips() {
    let r = MemoryRef {
        id: "01HZX0R5GZ8R3KJYV1Y3M9YW2T".into(),
    };
    let json = serde_json::to_string(&r).expect("encode");
    let back: MemoryRef = serde_json::from_str(&json).expect("decode");
    assert_eq!(back.id, r.id);

    // Same payload backs PreDelete / PostDelete.
    // The variant tag is independent so it's fine to reuse.
    assert_eq!(
        serde_json::to_string(&HookEvent::PostDelete).unwrap(),
        "\"post_delete\""
    );
}

#[test]
fn promote_delta_and_result_round_trip() {
    let d = PromoteDelta {
        id: "abc".into(),
        from_tier: Tier::Short,
        to_tier: Tier::Long,
    };
    let json = serde_json::to_string(&d).expect("encode");
    let back: PromoteDelta = serde_json::from_str(&json).expect("decode");
    assert_eq!(back.from_tier, Tier::Short);
    assert_eq!(back.to_tier, Tier::Long);

    let r = PromoteResult {
        id: "abc".into(),
        from_tier: Tier::Short,
        to_tier: Tier::Mid,
    };
    let back: PromoteResult =
        serde_json::from_str(&serde_json::to_string(&r).unwrap()).expect("decode");
    assert_eq!(back.to_tier, Tier::Mid);
}

#[test]
fn link_delta_and_post_link_round_trip() {
    let d = LinkDelta {
        source_id: "src".into(),
        target_id: "tgt".into(),
        relation: "related_to".into(),
    };
    let json = serde_json::to_string(&d).expect("encode");
    let back: LinkDelta = serde_json::from_str(&json).expect("decode");
    assert_eq!(back.relation, "related_to");

    // Link is a re-export of MemoryLink — exercise its serde path.
    let post = Link {
        source_id: "src".into(),
        target_id: "tgt".into(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: "2026-05-05T00:00:00Z".into(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let json = serde_json::to_string(&post).expect("encode Link");
    let back: Link = serde_json::from_str(&json).expect("decode Link");
    assert_eq!(back.source_id, "src");
    assert_eq!(back.created_at, "2026-05-05T00:00:00Z");
}

#[test]
fn consolidation_payloads_round_trip() {
    let d = ConsolidationDelta {
        namespace: "team/ops".into(),
        candidate_ids: vec!["a".into(), "b".into(), "c".into()],
    };
    let back: ConsolidationDelta =
        serde_json::from_str(&serde_json::to_string(&d).unwrap()).expect("decode");
    assert_eq!(back.candidate_ids.len(), 3);

    let r = ConsolidationResult {
        namespace: "team/ops".into(),
        merged_ids: vec!["a".into(), "b".into()],
        result_id: Some("merged-1".into()),
    };
    let json = serde_json::to_string(&r).expect("encode");
    let v: Value = serde_json::from_str(&json).expect("parse");
    assert_eq!(v["result_id"], serde_json::json!("merged-1"));

    // Verify the skip-if-none bites.
    let r_no_result = ConsolidationResult {
        namespace: "team/ops".into(),
        merged_ids: vec![],
        result_id: None,
    };
    let v: Value = serde_json::to_value(&r_no_result).expect("encode");
    assert!(v.get("result_id").is_none());
}

#[test]
fn governance_payloads_round_trip() {
    let ctx = GovernanceContext {
        namespace: "team/security".into(),
        action: "memory_store".into(),
        agent_id: "agent-1".into(),
        memory_id: None,
    };
    let back: GovernanceContext =
        serde_json::from_str(&serde_json::to_string(&ctx).unwrap()).expect("decode");
    assert_eq!(back.action, "memory_store");
    assert!(back.memory_id.is_none());

    let dec = GovernanceDecision {
        namespace: "team/security".into(),
        action: "memory_store".into(),
        agent_id: "agent-1".into(),
        outcome: GovernanceOutcome::Ask,
        reason: Some("requires human review".into()),
        pending_id: Some("pending-1".into()),
    };
    let json = serde_json::to_string(&dec).expect("encode");
    let v: Value = serde_json::from_str(&json).expect("parse");
    assert_eq!(v["outcome"], serde_json::json!("ask"));
    let back: GovernanceDecision = serde_json::from_value(v).expect("decode");
    assert!(matches!(back.outcome, GovernanceOutcome::Ask));
    assert_eq!(back.pending_id.as_deref(), Some("pending-1"));
}

#[test]
fn eviction_event_round_trips() {
    // G8 widened the payload to carry the namespace, the
    // RFC-3339 wall-clock eviction time, and a machine-tag
    // for the reason. The full wire shape must round-trip
    // verbatim.
    let ev = EvictionEvent {
        memory_id: "m-1".into(),
        namespace: "team/ops".into(),
        evicted_at: "2026-05-05T12:34:56Z".into(),
        reason: "max_entries_reached".into(),
    };
    let json = serde_json::to_string(&ev).expect("encode");
    let back: EvictionEvent = serde_json::from_str(&json).expect("decode");
    assert_eq!(back.memory_id, "m-1");
    assert_eq!(back.namespace, "team/ops");
    assert_eq!(back.evicted_at, "2026-05-05T12:34:56Z");
    assert_eq!(back.reason, "max_entries_reached");
}

#[test]
fn eviction_event_decodes_legacy_memory_id_only_payload() {
    // G2 shipped `EvictionEvent { memory_id }`; G8 widened it.
    // Backward compatibility: a legacy `{ memory_id }`-only
    // fixture must still parse so any v0.7-rc on-disk hook
    // payloads keep loading. `serde(default)` on the new fields
    // gives empty-string defaults.
    let legacy = r#"{"memory_id":"m-legacy"}"#;
    let back: EvictionEvent = serde_json::from_str(legacy).expect("decode legacy");
    assert_eq!(back.memory_id, "m-legacy");
    assert!(back.namespace.is_empty());
    assert!(back.evicted_at.is_empty());
    assert!(back.reason.is_empty());
}

#[test]
fn eviction_event_new_stamps_rfc3339_timestamp() {
    let ev = EvictionEvent::new("m-1", "team/ops", "max_entries_reached");
    assert_eq!(ev.memory_id, "m-1");
    assert_eq!(ev.namespace, "team/ops");
    assert_eq!(ev.reason, "max_entries_reached");
    // RFC-3339 second-precision UTC: `YYYY-MM-DDTHH:MM:SSZ`.
    // The cheapest invariant to assert without freezing the
    // clock: trailing `Z`, length 20, all ASCII.
    assert_eq!(ev.evicted_at.len(), 20, "got {:?}", ev.evicted_at);
    assert!(
        ev.evicted_at.ends_with('Z'),
        "expected trailing Z, got {:?}",
        ev.evicted_at
    );
}

#[test]
fn reflect_delta_partial_serialization_omits_none_fields() {
    // v0.7.0 Task 6/8 — ReflectDelta wire shape sanity. Only
    // hook-touched fields should surface on the wire.
    let delta = ReflectDelta {
        tags: Some(vec!["rate-limited".into(), "policy".into()]),
        priority: Some(2),
        ..Default::default()
    };
    let v: Value = serde_json::to_value(&delta).expect("encode");
    assert_eq!(v["tags"], serde_json::json!(["rate-limited", "policy"]));
    assert_eq!(v["priority"], serde_json::json!(2));
    assert!(v.get("title").is_none());
    assert!(v.get("content").is_none());
    assert!(v.get("metadata").is_none());

    let back: ReflectDelta = serde_json::from_value(v).expect("decode");
    assert_eq!(back.priority, Some(2));
    assert_eq!(
        back.tags.as_deref(),
        Some(&["rate-limited".to_string(), "policy".to_string()][..])
    );
}

#[test]
fn reflect_result_round_trips() {
    // v0.7.0 Task 6/8 — ReflectResult is the post-commit envelope
    // a post_reflect hook receives. Mirrors db::ReflectOutcome
    // (id, reflection_depth, reflects_on, namespace) field-for-
    // field so a hook author doesn't have to learn a second shape.
    let r = ReflectResult {
        id: "01HZX0R5GZ8R3KJYV1Y3M9YW2T".into(),
        reflection_depth: 2,
        reflects_on: vec!["src-a".into(), "src-b".into()],
        namespace: "team/ops".into(),
    };
    let json = serde_json::to_string(&r).expect("encode");
    let back: ReflectResult = serde_json::from_str(&json).expect("decode");
    assert_eq!(back.id, r.id);
    assert_eq!(back.reflection_depth, 2);
    assert_eq!(back.reflects_on, vec!["src-a".to_string(), "src-b".into()]);
    assert_eq!(back.namespace, "team/ops");
}

// #2758 — `transcript_payloads_round_trip_and_project_from_internal` was
// REMOVED with the whole transcript hook family (both variants + the
// `TranscriptDelta`/`Transcript` payload structs it exercised).

#[test]
fn signal_payloads_round_trip() {
    // v0.8.0 Pillar-1 #1729 — SignalDelta (pre) + SignalAck (post) wire shapes.
    let delta = SignalDelta {
        namespace: "_sig".into(),
        to_agent: Some("agent-to".into()),
        subject: "subj".into(),
        body: serde_json::json!({"k": "v"}),
        signal_type: crate::models::SignalType::Request,
        in_reply_to: None,
        correlation_id: Some("corr-1".into()),
        reference_ids: serde_json::json!(["m-1"]),
    };
    let v = serde_json::to_value(&delta).expect("encode delta");
    assert_eq!(v["signal_type"], serde_json::json!("request"));
    let back: SignalDelta = serde_json::from_value(v).expect("decode delta");
    assert_eq!(back.subject, "subj");
    assert_eq!(back.to_agent.as_deref(), Some("agent-to"));
    assert_eq!(back.signal_type, crate::models::SignalType::Request);

    let ack = SignalAck {
        id: "s-1".into(),
        namespace: "_sig".into(),
        from_agent: "agent-from".into(),
        to_agent: None,
        subject: "subj".into(),
        signal_type: crate::models::SignalType::Notify,
        acknowledged_at: 1_700_000_000,
    };
    let av = serde_json::to_value(&ack).expect("encode ack");
    let ackback: SignalAck = serde_json::from_value(av).expect("decode ack");
    assert_eq!(ackback.id, "s-1");
    assert!(ackback.to_agent.is_none());
    assert_eq!(ackback.acknowledged_at, 1_700_000_000);
}

#[test]
fn governance_outcome_as_str_matches_serde_labels() {
    assert_eq!(GovernanceOutcome::Allow.as_str(), "allow");
    assert_eq!(GovernanceOutcome::Deny.as_str(), "deny");
    assert_eq!(GovernanceOutcome::Ask.as_str(), "ask");
}

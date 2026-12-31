// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated L0 (`ai-memory-core`) cross-crate unit tests (#10749 Phase 3C).
//!
//! Each test below exercises an L0 module together with an L1-L5 module
//! (`config`, `governance`, `identity`, `storage`, `cli`) and therefore lives
//! in the root integration suite to keep `ai-memory-core` dev-dependency
//! cycle-free.

use ai_memory::claim::refusal::RefusalClaim;
use ai_memory::durability::{DurabilityModel, resolve_durability_model};
use ai_memory::governance::refusal::GovernanceRefusal;
use ai_memory::models::crdt_merge::{
    NODE_LOCAL_LIFECYCLE_STATES, merge_memory, normalise_inbound_node_local_overlay,
};
use ai_memory::models::namespace::GovernanceLevel;
use ai_memory::models::recall_request::KindsFilter;
use ai_memory::models::{
    ConfidenceSource, CreateMemory, GovernanceDecision, GovernedAction, LifecycleState, Memory,
    MemoryKind, Tier, UpdateMemory,
};
use ai_memory::storage::DEFAULT_DB_SYNCHRONOUS;
use ai_memory::validate::retention_days::RetentionDays;
use ai_memory::validate::{validate_agent_pubkey_b64, validate_create, validate_update};
use serde_json::json;

fn cm_minimal() -> serde_json::Value {
    serde_json::json!({
        "title": "t",
        "content": "c",
    })
}

fn cm_valid() -> CreateMemory {
    serde_json::from_value(serde_json::json!({
        "title": "ok title",
        "content": "ok content body",
        "namespace": "validate-test",
        "tags": ["one", "two"],
        "priority": 5,
        "confidence": 0.9,
        "source": "api",
        "metadata": {"k": "v"},
    }))
    .expect("fixture deserialises")
}

fn upd() -> UpdateMemory {
    serde_json::from_value(serde_json::json!({})).expect("empty UpdateMemory deserialises")
}

fn base(id: &str, updated_at: &str) -> Memory {
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier: Tier::Short,
        namespace: "ns".to_string(),
        title: "t".to_string(),
        content: "c".to_string(),
        tags: vec![],
        priority: 1,
        confidence: 0.1,
        source: "user".to_string(),
        access_count: 0,
        created_at: "2026-06-16T00:00:00+00:00".to_string(),
        updated_at: updated_at.to_string(),
        last_accessed_at: None,
        expires_at: None,
        metadata: json!({}),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: vec![],
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: LifecycleState::Open,
        authority_origin: ai_memory::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

fn sample() -> GovernanceRefusal {
    GovernanceRefusal::new(
        GovernedAction::Store,
        GovernanceLevel::Owner,
        "ai:bob",
        "caller 'ai:bob' is not the owner ('ai:alice')",
    )
    .with_namespace("team/eng")
    .with_owner("ai:alice")
}

#[test]
fn default_config_resolves_local_single_node() {
    // The compiled default posture: NORMAL sync, no quorum, no peers,
    // erasure cold tier OFF (opt-in).
    let m = resolve_durability_model(DEFAULT_DB_SYNCHRONOUS, 0, false, false);
    assert_eq!(m, DurabilityModel::LocalSingleNode);
    assert!(!m.is_multi_node(), "default posture is single-node");
}

#[test]
fn from_cli_args_round_trips_all_fields() {
    // Pin the CLI surface: clap-derived `RecallArgs` collapses
    // into the canonical DTO via `from_cli_args`. Adding a new
    // CLI flag means extending this round-trip.
    let cli_args = ai_memory::cli::recall::RecallArgs {
        context: "hello".to_string(),
        namespace: Some("ns".to_string()),
        limit: 7,
        tags: Some("rust".to_string()),
        since: Some("2026-01-01T00:00:00Z".to_string()),
        until: Some("2026-12-31T00:00:00Z".to_string()),
        valid_at: None,
        tier: Some("keyword".to_string()),
        as_agent: Some("ai:viewer".to_string()),
        budget_tokens: Some(50),
        context_tokens: Some(vec!["alpha".to_string()]),
        session_default: true,
        include_archived: true,
        has_citations: true,
        source_uri_prefix: Some("doc:".to_string()),
        kind: Some("concept,claim".to_string()),
        // v0.7.0 #1098 — three new CLI parity flags.
        confidence_tier: Some("high".to_string()),
        verbose_provenance: true,
        format: "toon".to_string(),
        // v0.7.0 #1257 — CLI parity for session_id (DTO C2 #967).
        session_id: Some("sess-1".to_string()),
        min_score: Some(0.35),
        retracted_only: true,
    };
    let req = ai_memory::cli::recall_request_from_cli_args(&cli_args);
    assert_eq!(req.context, "hello");
    assert_eq!(req.namespace.as_deref(), Some("ns"));
    assert_eq!(req.limit, Some(7));
    assert_eq!(req.tags.as_deref(), Some("rust"));
    assert_eq!(req.budget_tokens, Some(50));
    assert_eq!(req.session_default, Some(true));
    assert_eq!(req.include_archived, Some(true));
    assert_eq!(req.has_citations, Some(true));
    assert_eq!(req.source_uri_prefix.as_deref(), Some("doc:"));
    assert!(matches!(req.kinds, Some(KindsFilter::Csv(ref s)) if s == "concept,claim"));
    // v0.7.0 #1098 — pin the three flags wired through.
    assert_eq!(
        req.confidence_tier.as_deref(),
        Some("high"),
        "#1098: --confidence-tier marshals into DTO.confidence_tier"
    );
    assert_eq!(
        req.verbose_provenance,
        Some(true),
        "#1098: --verbose-provenance marshals into DTO.verbose_provenance"
    );
    assert_eq!(
        req.format.as_deref(),
        Some("toon"),
        "#1098: --format marshals into DTO.format"
    );
    // #1257: pin --session-id round-trip into DTO.session_id.
    assert_eq!(
        req.session_id.as_deref(),
        Some("sess-1"),
        "#1257: --session-id marshals into DTO.session_id"
    );
    assert_eq!(
        req.min_score,
        Some(0.35),
        "#10741: --min-score marshals into DTO.min_score"
    );
    // CLI `tier` has no DTO field — it's a CLI-only knob that
    // drives embedder construction, not a wire-level filter.
}

#[allow(deprecated)]
fn config(section: Option<i64>, flat: Option<i64>) -> ai_memory::config::AppConfig {
    ai_memory::config::AppConfig {
        archive_max_days: flat,
        storage: Some(ai_memory::config::StorageSection {
            archive_max_days: section,
            ..ai_memory::config::StorageSection::default()
        }),
        ..ai_memory::config::AppConfig::default()
    }
}

/// `[storage].archive_max_days` wins over the flat key; the flat key
/// alone still applies; neither set is no bound. Hand-written table:
/// (section, flat, effective days, retention days).
#[test]
fn config_precedence_and_retention_table_9945() {
    type RetentionRow = (Option<i64>, Option<i64>, Option<i64>, Option<u32>);
    let table: [RetentionRow; 9] = [
        (None, None, None, None),
        (Some(7), None, Some(7), Some(7)),
        (None, Some(9), Some(9), Some(9)),
        (Some(7), Some(9), Some(7), Some(7)),
        (Some(0), Some(9), Some(0), None),
        (Some(-1), None, Some(-1), None),
        (None, Some(0), Some(0), None),
        (Some(36_501), None, Some(36_501), None),
        (Some(36_500), Some(1), Some(36_500), Some(36_500)),
    ];
    for (section, flat, effective, retention) in table {
        let cfg = config(section, flat);
        let row = format!("section={section:?} flat={flat:?}");
        assert_eq!(cfg.effective_archive_max_days(), effective, "{row}");
        assert_eq!(
            cfg.archive_retention().map(RetentionDays::get),
            retention,
            "{row}"
        );
    }
    assert_eq!(
        ai_memory::config::AppConfig::default().archive_retention(),
        None
    );
}

#[test]
fn create_memory_defaults_namespace_to_global() {
    // #1590 — the serde default now consults the process-wide
    // operator-configured default namespace; hold the test gate so
    // a concurrently-running #1590 seeding test can't bleed into
    // this unconfigured-deployment assertion.
    let _gate = ai_memory::config::lock_configured_default_namespace_for_test();
    ai_memory::config::set_configured_default_namespace(None);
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
    let _gate = ai_memory::config::lock_configured_default_namespace_for_test();
    ai_memory::config::set_configured_default_namespace(Some("alphaone".to_string()));
    let cm: CreateMemory = serde_json::from_value(cm_minimal()).unwrap();
    assert_eq!(cm.namespace, "alphaone", "#1590: configured default wins");
    let mut v = cm_minimal();
    v["namespace"] = serde_json::json!("explicit-ns");
    let cm: CreateMemory = serde_json::from_value(v).unwrap();
    assert_eq!(cm.namespace, "explicit-ns", "explicit body value wins");
    ai_memory::config::set_configured_default_namespace(None);
}

// --- v1.0.0 R22 (#1947) — reserved-namespace write refusal (CI-pinned) --

/// A normal caller memory write to the reserved
/// `_peer_head_entanglement` namespace is REFUSED (the entanglement lane
/// owns it; a caller may never author rows under it). This is the
/// mechanical pin for the spec §5.2 "reserved namespace write-reserved
/// (CI-pinned)" requirement.
#[test]
fn validate_create_refuses_reserved_entanglement_namespace() {
    let mut m = cm_valid();
    m.namespace = ai_memory::identity::equivocation::PEER_HEAD_ENTANGLEMENT_NAMESPACE.to_string();
    let err = validate_create(&m).unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("reserved") && msg.contains("_peer_head_entanglement"),
        "refusal must name the reserved namespace; got: {msg}"
    );
}

/// #2357 (W1A4-08) — an update that MOVES a row into the write-reserved
/// namespace is refused at the shared `validate_update` funnel (covers
/// the HTTP PUT surface via `RequestValidator::validate_update`).
#[test]
fn validate_update_rejects_reserved_namespace_move() {
    let mut u = upd();
    u.namespace = Some(ai_memory::identity::equivocation::PEER_HEAD_ENTANGLEMENT_NAMESPACE.into());
    let err = validate_update(&u).expect_err("reserved namespace move must be refused");
    assert!(err.to_string().contains("reserved"), "got: {err}");
}

/// A freshly generated keypair's exported base64 (the URL-safe-no-pad
/// flavor) must pass the wire validator — this is the exact string an
/// agent-registration request carries.
#[test]
fn test_agent_pubkey_b64_accepts_generated_key() {
    let kp = ai_memory::identity::keypair::generate("ai:curator").expect("generate");
    let b64 = kp.public_base64();
    assert!(
        validate_agent_pubkey_b64(&b64).is_ok(),
        "exported pubkey base64 must validate; got: {b64}",
    );
    // Surrounding whitespace (paste artifact) is tolerated.
    let padded = format!("  {b64}\n");
    assert!(validate_agent_pubkey_b64(&padded).is_ok());
}

/// Standard-padded base64 (the other flavor an operator might paste)
/// must also validate — `decode_public_base64` accepts both.
#[test]
fn test_agent_pubkey_b64_accepts_standard_padded() {
    use base64::Engine as _;
    let kp = ai_memory::identity::keypair::generate("ai:curator").expect("generate");
    let padded = base64::engine::general_purpose::STANDARD.encode(kp.public.to_bytes());
    assert!(
        validate_agent_pubkey_b64(&padded).is_ok(),
        "standard-padded pubkey base64 must validate; got: {padded}",
    );
}

#[test]
fn merge_memory_contamination_marker_is_node_local_3266() {
    // Boids item 3 R2.3 — the local marker (the restore anchor) survives a
    // newer remote clean row; a remote marker is never adopted.
    let key = ai_memory::storage::CONTAMINATION_METADATA_KEY;
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.lifecycle_state = LifecycleState::Contaminated;
    local.metadata = json!({ key: { "prior_lifecycle_state": "done" } });
    let mut remote = base("a", "2026-06-16T09:00:00+00:00");
    remote.metadata = json!({ "note": "peer" });
    let merged = merge_memory(&local, &remote);
    assert_eq!(merged.metadata[key]["prior_lifecycle_state"], "done");
    assert_eq!(merged.metadata["note"], "peer");

    let clean_local = base("a", "2026-06-16T00:00:00+00:00");
    let mut marked_remote = base("a", "2026-06-16T09:00:00+00:00");
    marked_remote.metadata = json!({ key: { "prior_lifecycle_state": "open" } });
    assert!(
        merge_memory(&clean_local, &marked_remote)
            .metadata
            .get(key)
            .is_none(),
        "a remote contamination marker must never be adopted"
    );
}

#[test]
fn normalise_inbound_node_local_overlay_3266() {
    // Boids item 3 R2.3 — the receive gate: a wire taint / quarantine lands
    // `open` with no marker; a wire tombstone and ordinary states pass
    // through untouched (variant B).
    let key = ai_memory::storage::CONTAMINATION_METADATA_KEY;
    for st in NODE_LOCAL_LIFECYCLE_STATES {
        let mut m = base("a", "2026-06-16T00:00:00+00:00");
        m.lifecycle_state = st;
        m.metadata = json!({ key: { "prior_lifecycle_state": "done" }, "k": 1 });
        assert!(normalise_inbound_node_local_overlay(&mut m));
        assert_eq!(m.lifecycle_state, LifecycleState::Open);
        assert!(m.metadata.get(key).is_none());
        assert_eq!(m.metadata["k"], 1);
    }
    for st in [
        LifecycleState::Tombstoned,
        LifecycleState::Done,
        LifecycleState::Open,
    ] {
        let mut m = base("a", "2026-06-16T00:00:00+00:00");
        m.lifecycle_state = st;
        assert!(!normalise_inbound_node_local_overlay(&mut m));
        assert_eq!(m.lifecycle_state, st);
    }
    // A marker alone (on a visible row) is still stripped.
    let mut m = base("a", "2026-06-16T00:00:00+00:00");
    m.metadata = json!({ key: {} });
    assert!(normalise_inbound_node_local_overlay(&mut m));
    assert!(m.metadata.get(key).is_none());
}

/// The projection is the live constructor behind `GovernanceRefusal`'s
/// `Display`, so the rendered error is byte-identical whether or not it
/// routes through the projection (the anchor is wired, not floating).
#[test]
fn display_is_byte_identical_through_the_projection() {
    let r = sample();
    let c = RefusalClaim::of_refusal(&r);
    let via_projection = ai_memory::governance::deny_message(
        &c.action,
        ai_memory::governance::DenyGate::Governance,
        &c.reason,
    );
    assert_eq!(via_projection, r.to_string());
}

#[test]
fn governance_decision_equality() {
    use ai_memory::governance::GovernanceRefusal;
    assert_eq!(GovernanceDecision::Allow, GovernanceDecision::Allow);
    // #963 Phase 2 — `Deny` carries the typed
    // `GovernanceRefusal` envelope; equality reduces to struct equality
    // so two refusals with different `reason` still compare unequal.
    assert_ne!(
        GovernanceDecision::Deny(GovernanceRefusal::new(
            GovernedAction::Store,
            GovernanceLevel::Owner,
            "ai:x",
            "a",
        )),
        GovernanceDecision::Deny(GovernanceRefusal::new(
            GovernedAction::Store,
            GovernanceLevel::Owner,
            "ai:x",
            "b",
        )),
    );
    assert_eq!(
        GovernanceDecision::Pending("p1".into()),
        GovernanceDecision::Pending("p1".into())
    );
}

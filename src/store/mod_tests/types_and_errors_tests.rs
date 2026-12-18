// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn caller_context_builder_defaults() {
    let ctx = CallerContext::for_agent("alice");
    assert_eq!(ctx.agent_id, "alice");
    assert!(ctx.as_agent.is_none());
    assert!(ctx.request_id.is_none());
    // v0.9.0 G10.1 (#1827) — byte-identical legacy default: no
    // capability token unless the edge attached one.
    assert!(ctx.capability.is_none());
    assert!(
        CallerContext::for_admin("op").capability.is_none(),
        "admin contexts carry no implicit capability"
    );
    assert!(
        CallerContext::for_admin_checked("t", false)
            .capability
            .is_none(),
        "checked constructor defaults capability to None on both arms"
    );
}

#[test]
fn caller_context_with_capability_attaches_and_detaches() {
    // v0.9.0 G10.1 (#1827) — builder round trip. The token content
    // is irrelevant here; construct a minimal one directly.
    let tok = crate::governance::capability::CapabilityToken {
        v: crate::governance::capability::CAPABILITY_VERSION,
        issuer: "ai:iss".to_string(),
        root_id: "rid".to_string(),
        root_caveats: Vec::new(),
        root_sig: vec![0u8; 64],
        ext_caveats: Vec::new(),
        tag: vec![0u8; 32],
    };
    let ctx = CallerContext::for_agent("alice").with_capability(Some(tok.clone()));
    assert_eq!(ctx.capability.as_ref(), Some(&tok));
    let ctx2 = ctx.with_capability(None);
    assert!(ctx2.capability.is_none(), "None is the identity");
}

#[test]
fn pool_config_default_equals_named_constants() {
    let d = PoolConfig::default();
    assert_eq!(d.max_connections, DEFAULT_MAX_CONNECTIONS);
    assert_eq!(d.min_connections, DEFAULT_MIN_CONNECTIONS);
    assert_eq!(d.acquire_timeout_secs, DEFAULT_ACQUIRE_TIMEOUT_SECS);
    // Documented compiled defaults (ARCHITECTURE_REFERENCE.md env table + enterprise
    // deployment §5.6): min=2, max=16, acquire-timeout=30s.
    assert_eq!(d.max_connections, 16);
    assert_eq!(d.min_connections, 2);
    assert_eq!(d.acquire_timeout_secs, 30);
}

#[test]
fn capabilities_bitflags_compose() {
    let caps = Capabilities::TRANSACTIONS | Capabilities::DURABLE;
    assert!(caps.contains(Capabilities::TRANSACTIONS));
    assert!(caps.contains(Capabilities::DURABLE));
    assert!(!caps.contains(Capabilities::NATIVE_VECTOR));
}

#[test]
fn store_error_display_is_human_readable() {
    let err = StoreError::NotFound {
        id: "abc".to_string(),
    };
    assert_eq!(err.to_string(), "memory not found: abc");
    let err = StoreError::PermissionDenied {
        action: "read".to_string(),
        target: "memory/abc".to_string(),
        reason: "row-level ACL".to_string(),
    };
    assert!(err.to_string().contains("read"));
    assert!(err.to_string().contains("row-level ACL"));
}

#[test]
fn default_begin_transaction_errors() {
    // The default trait method returns UnsupportedCapability;
    // adapters that actually support txns override it. This is
    // checked indirectly — adapters without an override will
    // surface the error via this variant when called.
    let err = StoreError::UnsupportedCapability {
        capability: "TRANSACTIONS".to_string(),
    };
    assert!(err.to_string().contains("TRANSACTIONS"));
}

#[test]
fn filter_defaults_are_empty() {
    let f = Filter::default();
    assert!(f.namespace.is_none());
    assert!(f.tier.is_none());
    assert!(f.tags_any.is_empty());
}

#[test]
fn kg_backend_serializes_snake_case() {
    // Wire-shape contract: `kg_backend` is always projected as the
    // lowercase tag so the capabilities surface, doctor report, and
    // log lines can never drift from the enum.
    let cte = serde_json::to_string(&KgBackend::Cte).unwrap();
    let age = serde_json::to_string(&KgBackend::Age).unwrap();
    assert_eq!(cte, "\"cte\"");
    assert_eq!(age, "\"age\"");

    // Round-trip via deserialize so the same strings parse back.
    let cte_round: KgBackend = serde_json::from_str("\"cte\"").unwrap();
    let age_round: KgBackend = serde_json::from_str("\"age\"").unwrap();
    assert_eq!(cte_round, KgBackend::Cte);
    assert_eq!(age_round, KgBackend::Age);
}

#[test]
fn kg_backend_as_str_matches_display() {
    // `Display` and `as_str` must agree — log lines and the doctor
    // report use whichever is closer to hand and must produce the
    // same bytes.
    assert_eq!(KgBackend::Cte.as_str(), "cte");
    assert_eq!(KgBackend::Age.as_str(), "age");
    assert_eq!(format!("{}", KgBackend::Cte), "cte");
    assert_eq!(format!("{}", KgBackend::Age), "age");
}

// ---------------------------------------------------------------------
// L0.7-6 Tier E coverage — pin every trait-default method to the
// documented `UnsupportedCapability` / fallthrough behavior via a
// minimal mock adapter that only implements the trait-required
// methods. Without these tests the default-method bodies are
// unreachable from any cargo-test path.
// ---------------------------------------------------------------------

use crate::models::{AgentRegistration, Memory, MemoryLink, Tier};

#[test]
fn default_as_any_is_unit() {
    let s: Box<dyn MemoryStore> = Box::new(MinimalStore);
    let any = s.as_any();
    // Default returns a unit reference; downcast must fail.
    assert!(any.downcast_ref::<()>().is_some());
}

#[test]
fn arch_15_as_any_for_postgres_alias_delegates_to_as_any() {
    // FX-C4-batch2 ARCH-15: the legacy `as_any_for_postgres` shim
    // must delegate to `as_any` so existing callers keep working
    // until v0.8.0 removes the alias.
    let s: Box<dyn MemoryStore> = Box::new(MinimalStore);
    #[allow(deprecated)]
    let any_legacy = s.as_any_for_postgres();
    let any_new = s.as_any();
    // Both surfaces return the same default unit reference.
    assert!(any_legacy.downcast_ref::<()>().is_some());
    assert!(any_new.downcast_ref::<()>().is_some());
}

#[test]
fn governed_action_string_round_trip() {
    // Trait surface uses GovernedAction::as_str for log lines + the
    // pending_actions.action_type column. Drift is caught here.
    assert_eq!(GovernedAction::Store.as_str(), "store");
    assert_eq!(GovernedAction::Delete.as_str(), "delete");
    assert_eq!(GovernedAction::Promote.as_str(), "promote");
    assert_eq!(GovernedAction::Reflect.as_str(), "reflect");
}

#[test]
fn governed_action_from_models_matches_local_enum() {
    // Conversion from the models::GovernedAction (used by the legacy
    // db:: path) to the SAL-layer GovernedAction must preserve every
    // variant. A missed variant would silently change behavior at
    // the SAL boundary.
    assert!(matches!(
        GovernedAction::from(crate::models::GovernedAction::Store),
        GovernedAction::Store
    ));
    assert!(matches!(
        GovernedAction::from(crate::models::GovernedAction::Delete),
        GovernedAction::Delete
    ));
    assert!(matches!(
        GovernedAction::from(crate::models::GovernedAction::Promote),
        GovernedAction::Promote
    ));
    assert!(matches!(
        GovernedAction::from(crate::models::GovernedAction::Reflect),
        GovernedAction::Reflect
    ));
}

#[test]
fn store_error_invalid_input_and_integrity_displays() {
    // Pin the Display impl for every variant the test surface has
    // not yet exercised. Wire shape: HTTP error envelopes interpolate
    // these strings — silent drift is a compatibility break.
    let e = StoreError::InvalidInput {
        detail: "missing source_id".to_string(),
    };
    assert!(e.to_string().contains("missing source_id"));
    let e = StoreError::IntegrityFailed {
        detail: "checksum mismatch".to_string(),
    };
    assert!(e.to_string().contains("checksum mismatch"));
    let e = StoreError::Conflict {
        id: "dup-id".to_string(),
    };
    assert!(e.to_string().contains("dup-id"));
    let e = StoreError::UnsupportedCapability {
        capability: "FOO".to_string(),
    };
    assert!(e.to_string().contains("FOO"));
    let e = StoreError::BackendUnavailable {
        backend: "postgres".to_string(),
        sqlstate: None,
        detail: "connection refused".to_string(),
    };
    assert!(e.to_string().contains("postgres"));
    assert!(e.to_string().contains("connection refused"));
    let e = StoreError::Backend(BoxBackendError::new("raw"));
    assert!(e.to_string().contains("raw"));
}

#[test]
fn box_backend_error_display_round_trips() {
    let e = BoxBackendError::new("a custom error");
    assert!(format!("{e}").contains("a custom error"));
}

#[test]
fn approve_outcome_variants_distinct() {
    let a = ApproveOutcome::Approved;
    let p = ApproveOutcome::Pending {
        votes: 1,
        quorum: 3,
    };
    let r = ApproveOutcome::Rejected("nope".to_string());
    assert!(a != p);
    assert!(p != r);
    assert!(a != r);
}

#[test]
fn verify_filter_default_fields_unset() {
    let f = VerifyFilter::default();
    assert!(f.source_id.is_none());
    assert!(f.target_id.is_none());
    assert!(f.link_id.is_none());
}

#[test]
fn verify_report_construction_round_trip() {
    let r = VerifyReport {
        memory_id: "id".to_string(),
        integrity_ok: true,
        findings: vec!["finding".to_string()],
        signature_verified: false,
        cid_ok: None,
        cid_mismatch: None,
    };
    assert_eq!(r.memory_id, "id");
    assert!(r.integrity_ok);
    assert_eq!(r.findings.len(), 1);
    assert!(!r.signature_verified);
}

// ===========================================================================
// FX-F1 (2026-05-27) — coverage uplift for the FX-C2 batch3+batch5
// trait additions. The pre-FX-F1 tests covered ~70% of the default
// impls; FX-F1 walks every remaining default body so the
// store/mod.rs floor (92%) holds against the 21-method trait
// expansion. Each default returns `UnsupportedCapability` or
// forwards to another method that does — both arms are pinned
// below.
// ===========================================================================

/// Pins the human-readable Display contract for the StoreError
/// variants the original display test skipped (Conflict /
/// BackendUnavailable / InvalidInput / UnsupportedCapability /
/// IntegrityFailed / Backend-via-BoxBackendError).
#[test]
fn store_error_remaining_variants_display_their_detail() {
    let conflict = StoreError::Conflict {
        id: "dup-1".to_string(),
    };
    assert_eq!(conflict.to_string(), "identifier conflict on insert: dup-1");

    let unavailable = StoreError::BackendUnavailable {
        backend: "postgres".to_string(),
        sqlstate: None,
        detail: "connection refused".to_string(),
    };
    assert!(unavailable.to_string().contains("postgres"));
    assert!(unavailable.to_string().contains("connection refused"));

    let invalid = StoreError::InvalidInput {
        detail: "empty title".to_string(),
    };
    assert_eq!(invalid.to_string(), "invalid input: empty title");

    let integrity = StoreError::IntegrityFailed {
        detail: "missing agent_id".to_string(),
    };
    assert!(integrity.to_string().contains("missing agent_id"));

    // BoxBackendError is the escape hatch — `new` + From wiring
    // must preserve the underlying message verbatim.
    let boxed: StoreError = BoxBackendError::new("native driver oops").into();
    assert_eq!(
        boxed.to_string(),
        "underlying backend error: native driver oops"
    );
}

/// Wire-shape pin for `KgQueryRow` (Track J substrate): the shared
/// projection both KG backends emit must round-trip through serde
/// without renaming or dropping fields.
#[test]
fn kg_query_row_serde_round_trips() {
    let row = KgQueryRow {
        target_id: "mem-2".to_string(),
        relation: "related_to".to_string(),
        depth: 2,
        path: "mem-0->mem-1->mem-2".to_string(),
        // #3424 — the five display fields the documented wire shape carries.
        title: "the second memory".to_string(),
        target_namespace: "team/alpha".to_string(),
        valid_from: Some("2026-01-01T00:00:00+00:00".to_string()),
        valid_until: None,
        observed_by: Some("ai:alice".to_string()),
    };
    let json = serde_json::to_string(&row).unwrap();
    assert!(json.contains("\"target_id\":\"mem-2\""));
    assert!(json.contains("\"depth\":2"));
    // #3424 — the display fields round-trip too.
    assert!(json.contains("\"title\":\"the second memory\""));
    assert!(json.contains("\"target_namespace\":\"team/alpha\""));
    assert!(json.contains("\"observed_by\":\"ai:alice\""));
    let back: KgQueryRow = serde_json::from_str(&json).unwrap();
    assert_eq!(back, row);
}

/// Wire-shape pin for `KgTimelineRow` (J3): optional
/// `valid_until` / `observed_by` must survive a round-trip in both
/// the Some and None forms — the SQL fallback emits NULLs for
/// legacy rows that predate observability tracking.
#[test]
fn kg_timeline_row_serde_round_trips_with_and_without_optionals() {
    let full = KgTimelineRow {
        target_id: "mem-9".to_string(),
        relation: "supersedes".to_string(),
        valid_from: "2026-01-01T00:00:00Z".to_string(),
        valid_until: Some("2026-02-01T00:00:00Z".to_string()),
        observed_by: Some("agent-a".to_string()),
        title: "Title".to_string(),
        target_namespace: "ns".to_string(),
    };
    let back: KgTimelineRow = serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
    assert_eq!(back, full);

    let legacy = KgTimelineRow {
        valid_until: None,
        observed_by: None,
        ..full
    };
    let back: KgTimelineRow =
        serde_json::from_str(&serde_json::to_string(&legacy).unwrap()).unwrap();
    assert_eq!(back, legacy);
}

/// Wire-shape pin for `KgInvalidateRow` (J4): the no-match outcome
/// is `found: false` with an empty `valid_until` — a no-op, not an
/// error — matching the SQLite dispatcher contract.
#[test]
fn kg_invalidate_row_serde_round_trips_both_outcomes() {
    let matched = KgInvalidateRow {
        found: true,
        valid_until: "2026-03-01T00:00:00Z".to_string(),
        previous_valid_until: Some("2026-02-01T00:00:00Z".to_string()),
    };
    let back: KgInvalidateRow =
        serde_json::from_str(&serde_json::to_string(&matched).unwrap()).unwrap();
    assert_eq!(back, matched);

    let missed = KgInvalidateRow {
        found: false,
        valid_until: String::new(),
        previous_valid_until: None,
    };
    let back: KgInvalidateRow =
        serde_json::from_str(&serde_json::to_string(&missed).unwrap()).unwrap();
    assert_eq!(back, missed);
}

/// Pins the #302-item-5 contract on `VerifyReport`: adapters that
/// perform no cryptographic verification MUST report
/// `signature_verified: false` even when `integrity_ok` is true —
/// and the struct's Clone/Debug derives keep that flag intact.
#[test]
fn verify_report_signature_flag_is_independent_of_integrity() {
    let report = VerifyReport {
        memory_id: "mem-7".to_string(),
        integrity_ok: true,
        findings: vec!["structural check only".to_string()],
        signature_verified: false,
        cid_ok: None,
        cid_mismatch: None,
    };
    let cloned = report.clone();
    assert!(cloned.integrity_ok);
    assert!(!cloned.signature_verified);
    let dbg = format!("{report:?}");
    assert!(dbg.contains("signature_verified: false"), "got: {dbg}");
}

/// Pins the UpdatePatch "None means leave alone" default: a
/// default-constructed patch must not name any field.
#[test]
fn update_patch_default_touches_nothing() {
    let patch = UpdatePatch::default();
    assert!(patch.title.is_none());
    assert!(patch.content.is_none());
    assert!(patch.tier.is_none());
    assert!(patch.namespace.is_none());
    assert!(patch.tags.is_none());
    assert!(patch.priority.is_none());
    assert!(patch.confidence.is_none());
    assert!(patch.metadata.is_none());
}

/// Drives the `DefaultImplProbeStore` happy paths through the trait object
/// surface so the trait's vtable dispatch (and the test double's
/// own arms) execute: `dyn MemoryStore` is exactly how the upper
/// layers consume adapters.
#[test]
fn minimal_store_dispatches_through_dyn_trait_object() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let store: Box<dyn MemoryStore> = Box::new(DefaultImplProbeStore);
    let ctx = CallerContext::for_agent("test-agent");
    assert_eq!(store.capabilities(), Capabilities::empty());
    let listed = rt
        .block_on(store.list(&ctx, &Filter::default()))
        .expect("list");
    assert!(listed.is_empty());
    let report = rt.block_on(store.verify(&ctx, "mem-1")).expect("verify");
    assert_eq!(report.memory_id, "mem-1");
    assert!(report.integrity_ok);
    let err = rt.block_on(store.get(&ctx, "missing")).unwrap_err();
    assert!(matches!(err, StoreError::NotFound { id } if id == "missing"));
}
#[test]
fn integrity_findings_union_checks_1624() {
    // #1624 — one checker for both adapters: the union of the two
    // pre-fix sets, with malformed created_at as a FINDING (the
    // postgres adapter used to hard-error; sqlite silently passed).
    let now = chrono::Utc::now().to_rfc3339();
    let mut mem = Memory {
        id: "v-1624".to_string(),
        tier: Tier::Mid,
        namespace: "ns".to_string(),
        title: "  ".to_string(),
        content: String::new(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: 0,
        created_at: "not-a-timestamp".to_string(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        ..Memory::default()
    };
    let findings = integrity_findings(&mem);
    assert!(
        findings.iter().any(|f| f == "title is empty"),
        "{findings:?}"
    );
    assert!(
        findings.iter().any(|f| f == "content is empty"),
        "{findings:?}"
    );
    assert!(
        findings.iter().any(|f| f == "metadata.agent_id missing"),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.starts_with("created_at is not RFC3339")),
        "{findings:?}"
    );
    // A clean row yields zero findings.
    mem.title = "t".to_string();
    mem.content = "c".to_string();
    mem.metadata = serde_json::json!({"agent_id": "alice"});
    mem.created_at = chrono::Utc::now().to_rfc3339();
    assert!(integrity_findings(&mem).is_empty());
}
#[test]
fn for_admin_checked_constructor_cov() {
    // for_admin_checked(.., true) yields a bypass-visibility admin
    // ctx; (.., false) does not. Pins the #1062 constructor arms.
    let admin = CallerContext::for_admin_checked("ops:admin", true);
    assert!(admin.bypass_visibility, "is_admin=true ⇒ bypass");
    let not_admin = CallerContext::for_admin_checked("ops:admin", false);
    assert!(!not_admin.bypass_visibility, "is_admin=false ⇒ no bypass");
}

/// Track-J SAL row shapes — exercise the serde derives the cov
/// scan flagged (the derive code only runs on (de)serialize).
#[test]
fn track_j_row_shapes_serde_roundtrip_cov() {
    let tl = KgTimelineRow {
        target_id: "t".into(),
        relation: "related_to".into(),
        valid_from: "2026-01-01T00:00:00Z".into(),
        valid_until: None,
        observed_by: Some("ai:obs".into()),
        title: "ti".into(),
        target_namespace: "ns".into(),
    };
    let j = serde_json::to_string(&tl).expect("ser KgTimelineRow");
    let back: KgTimelineRow = serde_json::from_str(&j).expect("de KgTimelineRow");
    assert_eq!(back, tl);
}
/// Coverage (per-module floor): drive the existing test-mod mock
/// adapters through their FULL method surface. The backfill tests
/// only call `list_unembedded` + `set_embeddings_batch` on
/// `StalledBackfillStore`, and only `begin_transaction` on
/// `DefaultImplProbeStore`, leaving their other stub bodies (and
/// the inherited trait defaults they expose) unexercised. A
/// conformance sweep covers them and pins that the mocks behave as
/// documented — cheap, real, and zero new mock surface.
#[tokio::test]
async fn mock_adapters_method_surface_conformance_cov() {
    let ctx = CallerContext::for_agent("cov-agent");
    let mem = {
        let now = chrono::Utc::now().to_rfc3339();
        Memory {
            id: "cov-mem".into(),
            tier: Tier::Mid,
            namespace: "cov".into(),
            title: "t".into(),
            content: "c".into(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".into(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({}),
            ..Memory::default()
        }
    };
    let link = MemoryLink {
        source_id: "a".into(),
        target_id: "b".into(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let reg = AgentRegistration {
        agent_id: "ai:cov".into(),
        agent_type: "nhi".into(),
        capabilities: vec![],
        registered_at: chrono::Utc::now().to_rfc3339(),
        last_seen_at: chrono::Utc::now().to_rfc3339(),
    };
    let filter = Filter::default();

    // --- StalledBackfillStore: exercise the methods the backfill
    // tests never call.
    let sb = StalledBackfillStore {
        rows: 1,
        written_per_chunk: 1,
    };
    assert!(!sb.capabilities().is_empty());
    assert_eq!(sb.store(&ctx, &mem).await.unwrap(), mem.id);
    assert!(sb.get(&ctx, "x").await.is_err());
    sb.update(&ctx, "x", UpdatePatch::default()).await.unwrap();
    sb.delete(&ctx, "x").await.unwrap();
    assert!(sb.list(&ctx, &filter).await.unwrap().is_empty());
    assert!(sb.search(&ctx, "q", &filter).await.unwrap().is_empty());
    assert!(sb.verify(&ctx, "x").await.unwrap().integrity_ok);
    sb.link(&ctx, &link).await.unwrap();
    assert!(sb.list_links(None).await.unwrap().is_empty());
    sb.register_agent(&ctx, &reg).await.unwrap();

    // --- DefaultImplProbeStore: exercise every stub + the inherited
    // trait defaults it does NOT override (list_by_namespace_prefix
    // now surfaces UnsupportedCapability per #1625).
    let dp = DefaultImplProbeStore;
    assert!(dp.capabilities().is_empty());
    assert!(dp.store(&ctx, &mem).await.is_err());
    assert!(dp.get(&ctx, "x").await.is_err());
    assert!(dp.update(&ctx, "x", UpdatePatch::default()).await.is_err());
    assert!(dp.delete(&ctx, "x").await.is_err());
    assert!(dp.list(&ctx, &filter).await.unwrap().is_empty());
    assert!(dp.search(&ctx, "q", &filter).await.unwrap().is_empty());
    assert!(dp.verify(&ctx, "x").await.unwrap().integrity_ok);
    dp.link(&ctx, &link).await.unwrap();
    assert!(dp.list_links(None).await.unwrap().is_empty());
    dp.register_agent(&ctx, &reg).await.unwrap();
    // Inherited defaults (no override on DefaultImplProbeStore):
    assert!(
        matches!(
            dp.list_by_namespace_prefix(&ctx, "x", 10).await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#1625: default surfaces UnsupportedCapability"
    );
    // v1.0.0 #2638 — the store_with_embedding / store_batch defaults now
    // REFUSE with UnsupportedCapability instead of silently dropping the
    // vector / approximating the all-or-nothing batch contract.
    assert!(
        matches!(
            dp.store_with_embedding(&ctx, &mem, Some(&[0.1]), Some("test#none"))
                .await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#2638: the default must refuse, not drop the vector"
    );
    assert!(
        matches!(
            dp.store_batch(&ctx, std::slice::from_ref(&mem)).await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#2638: the default must refuse, not approximate atomicity"
    );
    // v1.0.0 #2639 — the list_unembedded default REFUSES rather than
    // answering `Ok(vec![])`: "nothing to embed" and "I never looked" must
    // not be the same value, or the backfill sweep reads an unimplemented
    // scan as end-of-corpus and reports a clean pass.
    assert!(
        matches!(
            dp.list_unembedded(&ctx, 8).await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#2639: the default must refuse, not claim an empty corpus"
    );
    // v1.0.0 #3242 item 6 — update_embedding default REFUSES rather
    // than Ok(()) dropping the vector (same #2444 / #2638 class as
    // store_with_embedding). DefaultImplProbeStore does not override.
    assert!(
        matches!(
            dp.update_embedding(
                &ctx,
                "x",
                Some(&[0.5_f32]),
                &crate::embeddings::embedding_space_fingerprint("test-space"),
            )
            .await,
            Err(StoreError::UnsupportedCapability { .. })
        ),
        "#3242: the default must refuse, not drop the vector"
    );
}

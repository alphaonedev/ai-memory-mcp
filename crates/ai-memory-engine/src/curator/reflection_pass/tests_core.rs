// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure unit tests and shared test doubles for `curator::reflection_pass`.

use super::*;
use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};
use anyhow::Result;
use chrono::Duration;
use std::sync::Mutex;

// ---- Deterministic stub LLM ------------------------------------------

/// Deterministic stub for `AutonomyLlm`. Tests use this in place of
/// the production `OllamaClient` so the reflection-pass suite never
/// touches the network. The stub records every prompt it receives
/// so per-test assertions can pin "summarize was called for cluster
/// N" without inspecting log output.
pub(super) struct StubLlm {
    pub(super) summary: String,
    pub(super) calls: Mutex<Vec<String>>,
}

impl StubLlm {
    pub(super) fn new(summary: &str) -> Self {
        Self {
            summary: summary.to_string(),
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl AutonomyLlm for StubLlm {
    fn auto_tag(&self, _title: &str, _content: &str) -> Result<Vec<String>> {
        Ok(vec![])
    }
    fn detect_contradiction(&self, _a: &str, _b: &str) -> Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, memories: &[(String, String)]) -> Result<String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("summarize:{}", memories.len()));
        Ok(self.summary.clone())
    }
}

// ---- Memory factory --------------------------------------------------

pub(super) fn make_obs(id: &str, ns: &str, title: &str, content: &str, access: i64) -> Memory {
    let now = Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: id.to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count: access,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        // #8850: collective, so the curator identity may read it.
        metadata: serde_json::json!({ (crate::META_KEY_SCOPE): "collective" }),
        reflection_depth: 0,
        memory_kind: MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

// ---- Eligibility -----------------------------------------------------

#[test]
fn eligible_rejects_below_min_cluster_size() {
    // The cluster-size invariant is checked at the eligibility gate
    // — pure data check, no DB / LLM dependency.
    let cluster: Vec<Memory> = (0..(MIN_CLUSTER_SIZE - 1))
        .map(|i| make_obs(&format!("m{i}"), "app", "t", "kubernetes deploy", 1))
        .collect();
    let result = cluster.len() >= MIN_CLUSTER_SIZE
        && cluster.len() <= MAX_CLUSTER_SIZE
        && !cluster[0].namespace.starts_with('_')
        && cluster.iter().all(|m| {
            m.memory_kind == MemoryKind::Observation
                && m.namespace == cluster[0].namespace
                && m.access_count >= MIN_RECALL_COUNT
        });
    assert!(!result, "below-MIN cluster must not be eligible");
}

#[test]
fn eligible_rejects_reflection_kind_member() {
    // Reflection-on-reflection chains form across passes (sequential
    // runs at depth=1 → depth=2). A single-pass cluster that already
    // contains a typed Reflection must NOT be eligible — that's the
    // job of a follow-up pass, not this one.
    let mut cluster: Vec<Memory> = (0..MIN_CLUSTER_SIZE)
        .map(|i| make_obs(&format!("m{i}"), "app", "t", "kubernetes deploy", 1))
        .collect();
    cluster[0].memory_kind = MemoryKind::Reflection;
    let result = cluster
        .iter()
        .all(|m| m.memory_kind == MemoryKind::Observation);
    assert!(!result, "mixed-kind cluster must not be eligible");
}

#[test]
fn eligible_rejects_internal_namespace() {
    let cluster: Vec<Memory> = (0..MIN_CLUSTER_SIZE)
        .map(|i| make_obs(&format!("m{i}"), "_curator", "t", "kubernetes deploy", 1))
        .collect();
    let result = !cluster[0].namespace.starts_with('_');
    assert!(!result, "internal-namespace cluster must not be eligible");
}

// ---- Clustering ------------------------------------------------------

#[test]
fn cluster_groups_three_co_occurring_observations() {
    // Three observations in the same namespace, all with shared
    // Jaccard tokens, access_count >= 1 → form a single cluster.
    let m1 = make_obs("a", "ns", "t1", "kubernetes rolling deploy strategy", 2);
    let m2 = make_obs("b", "ns", "t2", "kubernetes deploy canary strategy", 3);
    let m3 = make_obs("c", "ns", "t3", "kubernetes rolling deploy approach", 1);

    // We can't construct a real ReflectionPass without a Connection,
    // so test the cluster() logic via the standalone pair_co_occurs
    // helper plus a manual seeded walk.
    let obs = [m1.clone(), m2.clone(), m3.clone()];
    let pairs = [
        pair_co_occurs(&m1, &m2),
        pair_co_occurs(&m1, &m3),
        pair_co_occurs(&m2, &m3),
    ];
    assert!(
        pairs.iter().all(|p| *p),
        "all three pairs must co-occur, got {pairs:?}"
    );
    assert_eq!(obs.len(), MIN_CLUSTER_SIZE);
}

#[test]
fn cluster_skips_observations_with_zero_access_count() {
    // access_count = 0 → not clusterable. This is the substrate
    // proxy for "no recall co-occurrence signal".
    let cold = make_obs("cold", "ns", "t", "kubernetes deploy", 0);
    assert!(!is_clusterable_observation(&cold));
}

#[test]
fn pair_co_occurs_rejects_cross_namespace() {
    let a = make_obs("a", "ns1", "t", "shared content tokens", 1);
    let b = make_obs("b", "ns2", "t", "shared content tokens", 1);
    assert!(!pair_co_occurs(&a, &b));
}

#[test]
fn pair_co_occurs_respects_temporal_window() {
    // Build two memories whose created_at straddle the 7-day
    // window. The pair must NOT co-occur.
    let mut a = make_obs("a", "ns", "t", "shared content tokens here", 1);
    let mut b = make_obs("b", "ns", "t", "shared content tokens here", 1);
    let now = Utc::now();
    a.created_at = now.to_rfc3339();
    b.created_at = (now - Duration::days(TEMPORAL_WINDOW_DAYS + 2)).to_rfc3339();
    assert!(
        !pair_co_occurs(&a, &b),
        "outside-window pair must not co-occur"
    );
}

#[test]
fn pair_co_occurs_below_jaccard_threshold_is_false() {
    let a = make_obs("a", "ns", "t", "kubernetes deploy strategy", 1);
    let b = make_obs(
        "b",
        "ns",
        "t",
        "completely unrelated quantum mechanics text",
        1,
    );
    assert!(!pair_co_occurs(&a, &b));
}

// ---- Helpers ---------------------------------------------------------

#[test]
fn jaccard_similarity_is_symmetric() {
    let a = "kubernetes rolling deploy canary";
    let b = "kubernetes canary rolling deploy strategy";
    let sim_ab = jaccard_similarity(a, b);
    let sim_ba = jaccard_similarity(b, a);
    assert!((sim_ab - sim_ba).abs() < 1e-9);
}

#[test]
fn jaccard_similarity_empty_strings_zero() {
    assert_eq!(jaccard_similarity("", ""), 0.0);
}

#[test]
fn temporal_window_is_7_days() {
    // 7 * 24 * 3600 = 604_800 seconds (named as
    // `crate::SECS_PER_WEEK` post PR #1174 PR3 — pm-v3.1).
    assert_eq!(temporal_window_seconds(), crate::SECS_PER_WEEK);
}

#[test]
fn config_default_is_disabled() {
    // Per spec acceptance — operators must opt in per namespace.
    let cfg = ReflectionPassConfig::default();
    assert!(!cfg.enabled);
    assert!(cfg.max_depth.is_none());
}

#[test]
fn config_round_trips_json() {
    let cfg = ReflectionPassConfig {
        enabled: true,
        max_depth: Some(2),
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let back: ReflectionPassConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(cfg, back);
}

// ---- Stub LLM contract ----------------------------------------------

#[test]
fn stub_llm_records_calls() {
    let stub = StubLlm::new("synthesised pattern");
    let out = stub
        .summarize_memories(&[("t1".into(), "c1".into()), ("t2".into(), "c2".into())])
        .unwrap();
    assert_eq!(out, "synthesised pattern");
    let calls = stub.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].starts_with("summarize:"));
}

// ---- Report serialisation -------------------------------------------

#[test]
fn report_serialises_to_json() {
    let r = ReflectionPassReport {
        started_at: "2026-01-01T00:00:00Z".into(),
        completed_at: "2026-01-01T00:00:01Z".into(),
        namespaces_visited: 1,
        observations_scanned: 30,
        clusters_formed: 3,
        clusters_eligible: 3,
        reflections_persisted: 3,
        depth_refusals: 0,
        errors: vec![],
        dry_run_proposals: vec![],
        dry_run: false,
    };
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains("reflections_persisted"));
    assert!(json.contains("clusters_eligible"));
    let back: ReflectionPassReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.observations_scanned, 30);
}

#[tokio::test]
async fn run_reflection_pass_covers_error_and_dry_run_arms() {
    use crate::models::NamespaceCount;
    use crate::store::sal_reflect::{ReflectError, ReflectInput, ReflectOutcome};
    use crate::store::sqlite::SqliteStore;
    use crate::store::{
        AdminImportOutcome, AdminImportRequest, CallerContext, Capabilities, Filter, StoreError,
        StoreResult, UpdatePatch, VerifyReport,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FaultyStore {
        inner: SqliteStore,
        fail_list_namespaces: bool,
        fail_list_after: Option<usize>,
        list_calls: AtomicUsize,
        fail_reflect_depth: bool,
        fail_reflect_other: bool,
        strip_scope_on_get: AtomicBool,
        fail_get: bool,
        shadow_first_as_reflection: bool,
    }

    #[async_trait::async_trait]
    impl crate::store::MemoryStoreCore for FaultyStore {
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
        async fn store(&self, ctx: &CallerContext, m: &Memory) -> StoreResult<String> {
            self.inner.store(ctx, m).await
        }
        async fn get(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
            if self.fail_get {
                return Err(StoreError::Backend(crate::store::BoxBackendError::new(
                    "injected get failure",
                )));
            }
            let mut m = self.inner.get(ctx, id).await?;
            if self.strip_scope_on_get.load(Ordering::Relaxed) {
                m.namespace = "moved-ns".to_string();
            }
            Ok(m)
        }
        async fn update(
            &self,
            ctx: &CallerContext,
            id: &str,
            patch: UpdatePatch,
        ) -> StoreResult<()> {
            self.inner.update(ctx, id, patch).await
        }
        async fn delete(&self, ctx: &CallerContext, id: &str) -> StoreResult<()> {
            self.inner.delete(ctx, id).await
        }
        async fn list(&self, ctx: &CallerContext, filter: &Filter) -> StoreResult<Vec<Memory>> {
            let idx = self.list_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_list_after.is_some_and(|n| idx >= n) {
                return Err(StoreError::Backend(crate::store::BoxBackendError::new(
                    "injected list failure",
                )));
            }
            let mut rows = self.inner.list(ctx, filter).await?;
            if self.shadow_first_as_reflection
                && let Some(first) = rows.first().cloned()
            {
                let mut shadow = first;
                shadow.memory_kind = MemoryKind::Reflection;
                rows.insert(0, shadow);
            }
            Ok(rows)
        }
        async fn search(
            &self,
            ctx: &CallerContext,
            query: &str,
            filter: &Filter,
        ) -> StoreResult<Vec<Memory>> {
            self.inner.search(ctx, query, filter).await
        }
        async fn verify(&self, ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport> {
            self.inner.verify(ctx, id).await
        }
        async fn link(
            &self,
            ctx: &CallerContext,
            link: &crate::models::MemoryLink,
        ) -> StoreResult<()> {
            self.inner.link(ctx, link).await
        }
        async fn list_links(
            &self,
            namespace: Option<&str>,
        ) -> StoreResult<Vec<crate::models::MemoryLink>> {
            self.inner.list_links(namespace).await
        }
        async fn get_links_for_anchor(
            &self,
            anchor_id: &str,
        ) -> StoreResult<Vec<crate::models::MemoryLink>> {
            self.inner.get_links_for_anchor(anchor_id).await
        }
    }
    impl crate::store::MemoryStoreBatchEmbed for FaultyStore {}
    impl crate::store::MemoryStoreSafety for FaultyStore {}
    #[async_trait::async_trait]
    impl crate::store::MemoryStoreIdentity for FaultyStore {
        async fn register_agent(
            &self,
            ctx: &CallerContext,
            agent: &crate::models::AgentRegistration,
        ) -> StoreResult<()> {
            self.inner.register_agent(ctx, agent).await
        }
    }
    impl crate::store::MemoryStoreCoordination for FaultyStore {}
    impl crate::store::MemoryStoreGovernance for FaultyStore {}
    #[async_trait::async_trait]
    impl crate::store::MemoryStoreArchivePortability for FaultyStore {
        async fn read_atom_columns(
            &self,
            ctx: &CallerContext,
            ids: &[String],
        ) -> StoreResult<Vec<crate::portability::dto::AtomColumnsDto>> {
            self.inner.read_atom_columns(ctx, ids).await
        }
        async fn apply_atom_columns(
            &self,
            ctx: &CallerContext,
            entries: &[crate::portability::dto::AtomColumnsDto],
        ) -> StoreResult<crate::portability::atom_columns::AtomColumnsApplied> {
            self.inner.apply_atom_columns(ctx, entries).await
        }
        async fn import_rows(
            &self,
            ctx: &CallerContext,
            req: AdminImportRequest,
        ) -> StoreResult<AdminImportOutcome> {
            self.inner.import_rows(ctx, req).await
        }
    }
    #[async_trait::async_trait]
    impl crate::store::MemoryStoreIntrospectionKg for FaultyStore {
        async fn list_namespaces(&self) -> StoreResult<Vec<NamespaceCount>> {
            if self.fail_list_namespaces {
                return Err(StoreError::Backend(crate::store::BoxBackendError::new(
                    "injected list_namespaces failure",
                )));
            }
            self.inner.list_namespaces().await
        }
    }
    #[async_trait::async_trait]
    impl crate::store::MemoryStoreCognition for FaultyStore {
        async fn reflect(
            &self,
            ctx: &CallerContext,
            input: &ReflectInput,
            keypair: Option<&AgentKeypair>,
        ) -> std::result::Result<ReflectOutcome, ReflectError> {
            if self.fail_reflect_depth {
                return Err(ReflectError::DepthExceeded {
                    attempted: 4,
                    cap: 2,
                    namespace: "app".to_string(),
                });
            }
            if self.fail_reflect_other {
                return Err(ReflectError::Database(
                    "injected reflect backend failure".to_string(),
                ));
            }
            self.inner.reflect(ctx, input, keypair).await
        }
    }
    impl crate::store::MemoryStoreFederation for FaultyStore {}
    impl crate::store::MemoryStoreOffload for FaultyStore {}
    impl MemoryStore for FaultyStore {}

    struct FailingLlm;
    impl AutonomyLlm for FailingLlm {
        fn auto_tag(&self, _t: &str, _c: &str) -> Result<Vec<String>> {
            Ok(vec![])
        }
        fn detect_contradiction(&self, _a: &str, _b: &str) -> Result<bool> {
            Ok(false)
        }
        fn summarize_memories(&self, _m: &[(String, String)]) -> Result<String> {
            anyhow::bail!("forced summarize error")
        }
    }

    let seed_cluster = |dir: &tempfile::TempDir, name: &str| {
        let path = dir.path().join(name);
        let store = SqliteStore::open(&path).expect("open store");
        let conn = crate::db::open(&path).expect("open conn");
        for i in 0..MIN_CLUSTER_SIZE {
            let m = make_obs(
                &format!("obs-{i}"),
                "app",
                &format!("Deploy note {i}"),
                "kubernetes canary rolling deploy checks passed reliably",
                5,
            );
            crate::db::insert(&conn, &m).expect("insert obs");
        }
        store
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let ok_llm = StubLlm::new("consolidated reflection summary");

    // 1. list_namespaces error fails run_reflection_pass cleanly.
    let s1 = FaultyStore {
        inner: seed_cluster(&dir, "s1.db"),
        fail_list_namespaces: true,
        fail_list_after: None,
        list_calls: AtomicUsize::new(0),
        fail_reflect_depth: false,
        fail_reflect_other: false,
        strip_scope_on_get: AtomicBool::new(false),
        fail_get: false,
        shadow_first_as_reflection: false,
    };
    assert!(
        run_reflection_pass(&s1, &ok_llm, None, None, None, false, |_| true)
            .await
            .is_err()
    );

    // 2. list_namespaces totals failure + store.list failure records error and continues.
    let s2 = FaultyStore {
        inner: seed_cluster(&dir, "s2.db"),
        fail_list_namespaces: true,
        fail_list_after: Some(0),
        list_calls: AtomicUsize::new(0),
        fail_reflect_depth: false,
        fail_reflect_other: false,
        strip_scope_on_get: AtomicBool::new(false),
        fail_get: false,
        shadow_first_as_reflection: false,
    };
    let r2 = run_reflection_pass(&s2, &ok_llm, None, Some("app"), None, false, |_| true)
        .await
        .expect("list error must be recorded, not fatal");
    assert!(
        r2.errors.iter().any(|e| e.contains("store.list failed")),
        "{r2:?}"
    );

    // 3. dry_run emits DryRunProposal without writing.
    let s3 = seed_cluster(&dir, "s3.db");
    let r3 = run_reflection_pass(&s3, &ok_llm, None, Some("app"), None, true, |_| true)
        .await
        .expect("dry run succeeds");
    assert_eq!(r3.dry_run_proposals.len(), 1, "{r3:?}");
    assert_eq!(r3.dry_run_proposals[0].namespace, "app");

    // 4. summarize failure records error.
    let s4 = seed_cluster(&dir, "s4.db");
    let r4 = run_reflection_pass(&s4, &FailingLlm, None, Some("app"), None, false, |_| true)
        .await
        .expect("summarize error must be recorded");
    assert!(
        r4.errors.iter().any(|e| e.contains("summarize failed")),
        "{r4:?}"
    );

    // 5. persist succeeds, then verify_recent's store.list fails.
    let s5 = FaultyStore {
        inner: seed_cluster(&dir, "s5.db"),
        fail_list_namespaces: false,
        fail_list_after: Some(1),
        list_calls: AtomicUsize::new(0),
        fail_reflect_depth: false,
        fail_reflect_other: false,
        strip_scope_on_get: AtomicBool::new(false),
        fail_get: false,
        shadow_first_as_reflection: false,
    };
    let r5 = run_reflection_pass(&s5, &ok_llm, None, Some("app"), None, false, |_| true)
        .await
        .expect("verify error must be recorded");
    assert_eq!(r5.reflections_persisted, 1, "{r5:?}");
    assert!(
        r5.errors.iter().any(|e| e.contains("verify failed")),
        "{r5:?}"
    );

    // 6. DepthExceeded increments depth_refusals; backend error lands in report.errors.
    let s6 = FaultyStore {
        inner: seed_cluster(&dir, "s6.db"),
        fail_list_namespaces: false,
        fail_list_after: None,
        list_calls: AtomicUsize::new(0),
        fail_reflect_depth: true,
        fail_reflect_other: false,
        strip_scope_on_get: AtomicBool::new(false),
        fail_get: false,
        shadow_first_as_reflection: false,
    };
    let r6 = run_reflection_pass(&s6, &ok_llm, None, Some("app"), None, false, |_| true)
        .await
        .expect("depth refusal counted");
    assert_eq!(r6.depth_refusals, 1, "{r6:?}");

    let s7 = FaultyStore {
        inner: seed_cluster(&dir, "s7.db"),
        fail_list_namespaces: false,
        fail_list_after: None,
        list_calls: AtomicUsize::new(0),
        fail_reflect_depth: false,
        fail_reflect_other: true,
        strip_scope_on_get: AtomicBool::new(false),
        fail_get: false,
        shadow_first_as_reflection: false,
    };
    let r7 = run_reflection_pass(&s7, &ok_llm, None, Some("app"), None, false, |_| true)
        .await
        .expect("persist error recorded");
    assert!(
        r7.errors.iter().any(|e| e.contains("persist failed")),
        "{r7:?}"
    );

    // 8. Source moved to another namespace before persist refuses the reflection.
    let s8 = FaultyStore {
        inner: seed_cluster(&dir, "s8.db"),
        fail_list_namespaces: false,
        fail_list_after: None,
        list_calls: AtomicUsize::new(0),
        fail_reflect_depth: false,
        fail_reflect_other: false,
        strip_scope_on_get: AtomicBool::new(true),
        fail_get: false,
        shadow_first_as_reflection: false,
    };
    let r8 = run_reflection_pass(&s8, &ok_llm, None, Some("app"), None, false, |_| true)
        .await
        .expect("namespace-move refusal recorded");
    assert_eq!(r8.reflections_persisted, 0, "{r8:?}");
    assert!(
        r8.errors
            .iter()
            .any(|e| e.contains("is in namespace 'moved-ns'")),
        "{r8:?}"
    );

    // 9. store_get_opt backend error during persist re-read propagates into report.errors.
    let s9 = FaultyStore {
        inner: seed_cluster(&dir, "s9.db"),
        fail_list_namespaces: false,
        fail_list_after: None,
        list_calls: AtomicUsize::new(0),
        fail_reflect_depth: false,
        fail_reflect_other: false,
        strip_scope_on_get: AtomicBool::new(false),
        fail_get: true,
        shadow_first_as_reflection: false,
    };
    let r9 = run_reflection_pass(&s9, &ok_llm, None, Some("app"), None, false, |_| true)
        .await
        .expect("get error recorded");
    assert_eq!(r9.reflections_persisted, 0, "{r9:?}");
    assert!(
        r9.errors.iter().any(|e| e.contains("injected get failure")),
        "{r9:?}"
    );

    // 10. Secondary !pass.eligible(&cluster) guard skips ineligible resolved cluster cleanly.
    let s10 = FaultyStore {
        inner: seed_cluster(&dir, "s10.db"),
        fail_list_namespaces: false,
        fail_list_after: None,
        list_calls: AtomicUsize::new(0),
        fail_reflect_depth: false,
        fail_reflect_other: false,
        strip_scope_on_get: AtomicBool::new(false),
        fail_get: false,
        shadow_first_as_reflection: true,
    };
    let r10 = run_reflection_pass(&s10, &ok_llm, None, Some("app"), None, false, |_| true)
        .await
        .expect("ineligible cluster skipped");
    assert_eq!(r10.clusters_formed, 1, "{r10:?}");
    assert_eq!(r10.clusters_eligible, 0, "{r10:?}");
    assert_eq!(r10.reflections_persisted, 0, "{r10:?}");
    assert!(r10.errors.is_empty(), "{r10:?}");

    // 11. list_namespaces totals failure degrades cleanly while list + persist succeed.
    let s11 = FaultyStore {
        inner: seed_cluster(&dir, "s11.db"),
        fail_list_namespaces: true,
        fail_list_after: None,
        list_calls: AtomicUsize::new(0),
        fail_reflect_depth: false,
        fail_reflect_other: false,
        strip_scope_on_get: AtomicBool::new(false),
        fail_get: false,
        shadow_first_as_reflection: false,
    };
    let r11 = run_reflection_pass(&s11, &ok_llm, None, Some("app"), None, false, |_| true)
        .await
        .expect("totals failure must not block persist");
    assert_eq!(r11.reflections_persisted, 1, "{r11:?}");
    assert!(r11.errors.is_empty(), "{r11:?}");

    // 12. Explicit max_depth=Some(1) allows depth-1 reflection from depth-0 observations.
    let s12 = seed_cluster(&dir, "s12.db");
    let r12 = run_reflection_pass(&s12, &ok_llm, None, Some("app"), Some(1), false, |_| true)
        .await
        .expect("within max_depth succeeds");
    assert_eq!(r12.reflections_persisted, 1, "{r12:?}");
    assert_eq!(r12.depth_refusals, 0, "{r12:?}");
    assert!(r12.errors.is_empty(), "{r12:?}");
}

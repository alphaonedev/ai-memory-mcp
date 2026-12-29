// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SAL-backed `ReflectionPass` and `run_reflection_pass` unit tests.
//!
//! Issue #1548 — the reflection pass operates over the SAL `MemoryStore`
//! trait rather than a raw `rusqlite::Connection`. Tests open a `SqliteStore`
//! (which thin-wraps `crate::db::open`) and pass `&store` into the pass.
//! Seeding + assertions go through the `crate::db::*` free functions over a
//! raw connection opened at the same path (`conn_of`), exercising the SAME
//! underlying SQLite file the store reads.

use std::sync::Mutex;

use anyhow::Result;

use super::tests_core::{StubLlm, make_obs};
use super::*;
use crate::models::{ConfidenceSource, Memory, MemoryKind, Tier};
use crate::store::sqlite::SqliteStore;

fn open_db() -> (SqliteStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("test.db");
    let store = SqliteStore::open(&path).expect("SqliteStore::open");
    (store, dir)
}

/// Open a raw `rusqlite::Connection` at the store's backing file for
/// seeding + assertions via the legacy `crate::db::*` free functions.
fn conn_of(store: &SqliteStore) -> rusqlite::Connection {
    crate::db::open(store.path()).expect("db::open at store path")
}

fn insert_observation(
    conn: &rusqlite::Connection,
    ns: &str,
    title: &str,
    content: &str,
    access_count: i64,
) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = crate::models::default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String("test-agent".to_string()),
        );
        // #8850: the pass reads as the curator identity, so a row
        // another agent owns must be collective for it to be read.
        obj.insert(
            crate::META_KEY_SCOPE.to_string(),
            serde_json::Value::String("collective".to_string()),
        );
    }
    let mem = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "test".to_string(),
        access_count,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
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
    };
    crate::db::insert(conn, &mem).unwrap()
}

#[test]
fn pass_name_is_reflection() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    assert_eq!(pass.name(), "reflection");
}

#[test]
fn agent_id_falls_back_to_ai_curator_without_keypair() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    assert_eq!(pass.agent_id(), "ai:curator");
}

#[test]
fn agent_id_uses_keypair_when_provided() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    use ed25519_dalek::{SigningKey, VerifyingKey};
    let mut rng = rand_core::OsRng;
    let sk = SigningKey::generate(&mut rng);
    let vk: VerifyingKey = (&sk).into();
    let kp = AgentKeypair {
        agent_id: "test:agent-x".to_string(),
        public: vk,
        private: Some(sk),
    };
    let pass = ReflectionPass::new(&store, &llm, Some(&kp), None, false);
    assert_eq!(pass.agent_id(), "test:agent-x");
}

#[test]
fn cluster_excludes_zero_access_observations() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let m1 = make_obs("a", "ns", "t", "shared keyword tokens here", 0); // 0 access → skipped
    let m2 = make_obs("b", "ns", "t", "shared keyword tokens here", 5);
    let m3 = make_obs("c", "ns", "t", "shared keyword tokens here", 5);
    let m4 = make_obs("d", "ns", "t", "shared keyword tokens here", 5);
    let clusters = pass.cluster(&[m1, m2, m3, m4]);
    assert_eq!(clusters.len(), 1);
    assert_eq!(clusters[0].len(), 3);
}

#[test]
fn cluster_caps_at_max_cluster_size() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    // 15 mems with shared tokens → cluster capped at MAX_CLUSTER_SIZE = 12.
    let mems: Vec<Memory> = (0..15)
        .map(|i| {
            make_obs(
                &format!("m{i:02}"),
                "ns",
                "t",
                "shared keyword tokens here pattern",
                1,
            )
        })
        .collect();
    let clusters = pass.cluster(&mems);
    // First-seed cluster grows up to MAX_CLUSTER_SIZE.
    for c in &clusters {
        assert!(c.len() <= MAX_CLUSTER_SIZE);
    }
}

#[test]
fn eligible_pass_method_accepts_valid() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let cluster: Vec<Memory> = (0..MIN_CLUSTER_SIZE)
        .map(|i| make_obs(&format!("m{i}"), "ns", "t", "c", 1))
        .collect();
    assert!(pass.eligible(&cluster));
}

#[test]
fn eligible_pass_method_rejects_oversize() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let cluster: Vec<Memory> = (0..(MAX_CLUSTER_SIZE + 1))
        .map(|i| make_obs(&format!("m{i:02}"), "ns", "t", "c", 1))
        .collect();
    assert!(!pass.eligible(&cluster));
}

#[test]
fn eligible_pass_method_rejects_reflection_member() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let mut cluster: Vec<Memory> = (0..MIN_CLUSTER_SIZE)
        .map(|i| make_obs(&format!("m{i}"), "ns", "t", "c", 1))
        .collect();
    cluster[0].memory_kind = MemoryKind::Reflection;
    assert!(!pass.eligible(&cluster));
}

#[test]
fn eligible_pass_method_rejects_zero_access() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let mut cluster: Vec<Memory> = (0..MIN_CLUSTER_SIZE)
        .map(|i| make_obs(&format!("m{i}"), "ns", "t", "c", 1))
        .collect();
    cluster[1].access_count = 0;
    assert!(!pass.eligible(&cluster));
}

#[test]
fn summarize_below_min_errors() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let cluster: Vec<Memory> = (0..(MIN_CLUSTER_SIZE - 1))
        .map(|i| make_obs(&format!("m{i}"), "ns", "t", "c", 1))
        .collect();
    let err = pass.summarize(&cluster).unwrap_err().to_string();
    assert!(err.contains("< MIN_CLUSTER_SIZE"));
}

#[test]
fn summarize_returns_reflection_typed_memory() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("synth pattern");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let cluster: Vec<Memory> = (0..MIN_CLUSTER_SIZE)
        .map(|i| {
            let mut m = make_obs(&format!("m{i}"), "ns", "Title-A", "shared content", 2);
            m.tier = if i == 0 { Tier::Long } else { Tier::Mid };
            m.priority = 5 + i32::try_from(i).unwrap();
            m
        })
        .collect();
    let summary = pass.summarize(&cluster).unwrap();
    assert_eq!(summary.memory_kind, MemoryKind::Reflection);
    assert!(summary.title.starts_with("[reflection]"));
    assert_eq!(summary.content, "synth pattern");
    assert_eq!(summary.tier, Tier::Long);
    assert_eq!(summary.source, "system");
    assert_eq!(summary.namespace, "ns");
    // Priority = max of source priorities.
    assert_eq!(
        summary.priority,
        5 + i32::try_from(MIN_CLUSTER_SIZE - 1).unwrap()
    );
}

#[tokio::test]
async fn persist_dry_run_is_noop() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, true);
    let summary = make_obs("s", "ns", "[reflection]", "c", 1);
    pass.persist(&summary, &["x".to_string()]).await.unwrap();
}

#[tokio::test]
async fn persist_empty_sources_is_noop() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let summary = make_obs("s", "ns", "[reflection]", "c", 1);
    pass.persist(&summary, &[]).await.unwrap();
}

#[tokio::test]
async fn persist_refuses_when_max_depth_exceeded() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    // Pass max_depth=1; insert source at reflection_depth=1 → new depth = 2 → refused.
    let pass = ReflectionPass::new(&store, &llm, None, Some(1), false);
    let mut source = make_obs("src", "ns", "t", "c", 1);
    source.reflection_depth = 1;
    let src_id = crate::db::insert(&conn_of(&store), &source).unwrap();
    let summary = make_obs("s", "ns", "[reflection]", "c", 0);
    let err = pass
        .persist(&summary, &[src_id])
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("exceeds"));
    assert!(err.contains("--max-depth"));
}

#[tokio::test]
async fn persist_writes_reflection_into_db() {
    // Full happy-path: real sources, real reflect insert.
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("synthesised pattern");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    // Seed three observations in namespace 'app'.
    let s1 = insert_observation(&conn, "app", "T1", "kubernetes deploy strategy notes", 2);
    let s2 = insert_observation(&conn, "app", "T2", "kubernetes rolling deploy approach", 3);
    let s3 = insert_observation(&conn, "app", "T3", "kubernetes canary deploy strategy", 1);
    let summary = pass
        .summarize(&[
            crate::db::get(&conn, &s1).unwrap().unwrap(),
            crate::db::get(&conn, &s2).unwrap().unwrap(),
            crate::db::get(&conn, &s3).unwrap().unwrap(),
        ])
        .unwrap();
    pass.persist(&summary, &[s1.clone(), s2.clone(), s3.clone()])
        .await
        .unwrap();

    // Find the freshly-written reflection in the 'app' namespace.
    let listed = crate::db::list(
        &conn,
        Some("app"),
        None,
        32,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .unwrap();
    let refl = listed
        .iter()
        .find(|m| m.memory_kind == MemoryKind::Reflection)
        .expect("expected one reflection");
    // verify() should succeed on it.
    pass.verify(refl.id.clone()).await.unwrap();
    // #1720 D2 + #8850 — the persisted reflection carries an
    // EXPLICIT scope, the narrowest of its sources: all three
    // sources are collective, so the reflection is collective. It
    // stays attributed to the curator via metadata.agent_id.
    assert_eq!(
        refl.metadata.get("scope").and_then(|v| v.as_str()),
        Some(crate::models::MemoryScope::Collective.as_str()),
        "curator reflection over collective sources is collective (#8850); got {:?}",
        refl.metadata.get("scope")
    );
    assert_eq!(
        refl.metadata.get("agent_id").and_then(|v| v.as_str()),
        Some(crate::identity::sentinels::AI_CURATOR),
        "curator reflection must stay attributed to the curator"
    );
}

#[tokio::test]
async fn verify_missing_id_errors() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let err = pass
        .verify("no-such".to_string())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not found in DB"));
}

#[tokio::test]
async fn verify_wrong_kind_errors() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    // Insert an Observation and verify against its id — must error.
    let id = insert_observation(&conn, "ns", "T", "c", 1);
    let err = pass.verify(id).await.unwrap_err().to_string();
    assert!(err.contains("expected Reflection"));
}

#[tokio::test]
async fn verify_reflection_without_edges_errors() {
    // Insert a Reflection directly via db::insert (no reflects_on links)
    // and verify against it — must error with "no reflects_on edge".
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let now = chrono::Utc::now().to_rfc3339();
    let mut metadata = crate::models::default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String("test-agent".to_string()),
        );
        // #8850: the pass reads as the curator identity, so a row
        // another agent owns must be collective for it to be read.
        obj.insert(
            crate::META_KEY_SCOPE.to_string(),
            serde_json::Value::String("collective".to_string()),
        );
    }
    let m = Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: "ns".to_string(),
        title: "[reflection] orphan".to_string(),
        content: "c".to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "system".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 1,
        memory_kind: MemoryKind::Reflection,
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
    };
    let id = crate::db::insert(&conn, &m).unwrap();
    let err = pass.verify(id).await.unwrap_err().to_string();
    assert!(err.contains("no reflects_on edge"));
}

// ---- run_reflection_pass driver -------------------------------------

#[tokio::test]
async fn run_reflection_pass_empty_db_dry_run_namespace() {
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let report = run_reflection_pass(&store, &llm, None, Some("nope"), None, true, |_| true)
        .await
        .unwrap();
    assert!(report.dry_run);
    assert_eq!(report.namespaces_visited, 1);
    assert_eq!(report.clusters_formed, 0);
    assert_eq!(report.reflections_persisted, 0);
}

#[tokio::test]
async fn run_reflection_pass_all_namespaces_with_disabled_check() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    // Seed an observation so list_namespaces sees one ns.
    insert_observation(&conn, "ns1", "t", "shared content tokens here", 2);
    let report = run_reflection_pass(&store, &llm, None, None, None, true, |_| false)
        .await
        .unwrap();
    // namespace is enumerated but enabled_check returns false → no work.
    assert_eq!(report.observations_scanned, 0);
}

#[tokio::test]
async fn run_reflection_pass_dry_run_reports_proposals() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("synth");
    // Seed three observations that should cluster.
    insert_observation(
        &conn,
        "app",
        "T1",
        "kubernetes rolling deploy strategy notes",
        2,
    );
    insert_observation(
        &conn,
        "app",
        "T2",
        "kubernetes rolling deploy strategy canary",
        3,
    );
    insert_observation(
        &conn,
        "app",
        "T3",
        "kubernetes canary deploy strategy rolling",
        1,
    );
    let report = run_reflection_pass(&store, &llm, None, Some("app"), None, true, |_| true)
        .await
        .unwrap();
    assert!(report.dry_run);
    assert!(report.observations_scanned >= 3);
    assert!(report.clusters_eligible >= 1);
    assert!(!report.dry_run_proposals.is_empty());
    assert_eq!(report.reflections_persisted, 0);
}

#[tokio::test]
async fn run_reflection_pass_persists_reflections() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("persisted pattern");
    insert_observation(&conn, "app", "T1", "shared keyword token strategy notes", 2);
    insert_observation(&conn, "app", "T2", "shared keyword token strategy plan", 3);
    insert_observation(
        &conn,
        "app",
        "T3",
        "shared keyword token strategy canary",
        1,
    );
    let report = run_reflection_pass(&store, &llm, None, Some("app"), None, false, |_| true)
        .await
        .unwrap();
    assert_eq!(report.dry_run, false);
    assert!(report.reflections_persisted >= 1);
}

/// #8443 code M1: records the owner hint and labelled inputs.
struct GroundingProbe {
    seen: Mutex<Vec<(Option<String>, Vec<(String, String)>)>>,
}

impl AutonomyLlm for GroundingProbe {
    fn auto_tag(&self, _t: &str, _c: &str) -> Result<Vec<String>> {
        Ok(vec![])
    }
    fn detect_contradiction(&self, _a: &str, _b: &str) -> Result<bool> {
        Ok(false)
    }
    fn summarize_memories(&self, _m: &[(String, String)]) -> Result<String> {
        Ok("probe".to_string())
    }
    fn summarize_memories_grounded(
        &self,
        owner: Option<&str>,
        memories: &[(String, String)],
    ) -> Result<String> {
        self.seen
            .lock()
            .unwrap()
            .push((owner.map(str::to_string), memories.to_vec()));
        Ok("probe".to_string())
    }
}

fn authored_obs(id: &str, author: &str) -> Memory {
    let mut m = make_obs(id, "app", id, "shared keyword token strategy", 2);
    m.metadata = serde_json::json!({"agent_id": author});
    m
}

#[test]
fn summarize_for_uses_the_namespace_owner_not_the_curator_8443() {
    let (store, _dir) = open_db();
    let run = |authors: [&str; 3]| {
        let llm = GroundingProbe {
            seen: Mutex::new(Vec::new()),
        };
        let pass = ReflectionPass::new(&store, &llm, None, None, false);
        let cluster: Vec<Memory> = authors
            .iter()
            .enumerate()
            .map(|(i, a)| authored_obs(&format!("m{i}"), a))
            .collect();
        let proposal = pass
            .summarize_for(&cluster, Some("ai:owner"))
            .expect("summarize");
        let seen = llm.seen.lock().unwrap().first().cloned().expect("ran");
        (
            crate::role_grounding::content_principal(&proposal.metadata).map(str::to_string),
            seen,
        )
    };
    let (principal, (owner, inputs)) = run(["ai:owner", "ai:owner", "ai:owner"]);
    assert_eq!(principal, None, "owner-authored cluster is owner content");
    assert_eq!(owner.as_deref(), Some("ai:owner"));
    assert!(inputs.iter().all(|(_, c)| !c.contains("source principal")));
    let (principal, (_, inputs)) = run(["ai:eve", "ai:eve", "ai:eve"]);
    assert_eq!(principal.as_deref(), Some("ai:eve"));
    assert!(inputs.iter().all(|(_, c)| c.contains("ai:eve")));
    let (principal, _) = run(["ai:owner", "ai:eve", "ai:eve"]);
    assert_eq!(principal.as_deref(), Some("mixed"));
}

#[tokio::test]
async fn run_reflection_pass_depth_refusal_increments_counter() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("synth");
    // Seed observations at depth=2 so a new reflection (depth=3)
    // would exceed our curator max_depth=2.
    let now = chrono::Utc::now().to_rfc3339();
    for i in 0..3 {
        let mut metadata = crate::models::default_metadata();
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                "agent_id".to_string(),
                serde_json::Value::String("test-agent".to_string()),
            );
            // #8850: the pass reads as the curator identity, so a row
            // another agent owns must be collective for it to be read.
            obj.insert(
                crate::META_KEY_SCOPE.to_string(),
                serde_json::Value::String("collective".to_string()),
            );
        }
        let m = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Long,
            namespace: "deep".to_string(),
            title: format!("Tdeep-{i}"),
            content: "shared keyword token deep strategy".to_string(),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "test".to_string(),
            access_count: 2,
            created_at: now.clone(),
            updated_at: now.clone(),
            last_accessed_at: None,
            expires_at: None,
            metadata,
            reflection_depth: 2,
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
        };
        crate::db::insert(&conn, &m).unwrap();
    }
    let report = run_reflection_pass(
        &store,
        &llm,
        None,
        Some("deep"),
        Some(2), // cap=2; new depth would be 3 → refuse
        false,
        |_| true,
    )
    .await
    .unwrap();
    assert!(report.depth_refusals >= 1);
    // No reflection persisted.
    assert_eq!(report.reflections_persisted, 0);
}

#[test]
fn dry_run_proposal_serialises() {
    let p = DryRunProposal {
        namespace: "ns".into(),
        proposed_title: "[reflection] x".into(),
        source_ids: vec!["a".into(), "b".into()],
    };
    let j = serde_json::to_string(&p).unwrap();
    assert!(j.contains("source_ids"));
    let back: DryRunProposal = serde_json::from_str(&j).unwrap();
    assert_eq!(back.namespace, "ns");
}

// ---- pair_co_occurs unparseable timestamps fall through ----

#[test]
fn pair_co_occurs_unparseable_timestamps_still_checks_jaccard() {
    let mut a = make_obs("a", "ns", "t", "shared content tokens here", 1);
    let mut b = make_obs("b", "ns", "t", "shared content tokens here", 1);
    a.created_at = "not-a-timestamp".to_string();
    b.created_at = "also-invalid".to_string();
    // With invalid timestamps, the temporal check is skipped — Jaccard
    // alone decides. These share tokens → co-occur returns true.
    assert!(pair_co_occurs(&a, &b));
}

// ---- Additional coverage: trait impls + edge branches ----

#[test]
fn stub_llm_auto_tag_and_contradiction_paths() {
    let stub = StubLlm::new("S");
    let tags = stub.auto_tag("t", "c").unwrap();
    assert!(tags.is_empty());
    let conflict = stub.detect_contradiction("a", "b").unwrap();
    assert!(!conflict);
}

#[test]
fn eligible_pass_rejects_internal_namespace_directly() {
    // Drives the internal-namespace early-return.
    let (store, _dir) = open_db();
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let cluster: Vec<Memory> = (0..MIN_CLUSTER_SIZE)
        .map(|i| make_obs(&format!("m{i}"), "_curator", "t", "c", 1))
        .collect();
    assert!(!pass.eligible(&cluster));
}

#[test]
fn jaccard_similarity_zero_union_returns_zero() {
    // The else-branch where `union == 0`: ta non-empty but tb is — no.
    // Actually if either has >=3 chars words there will be union.
    // Build inputs where tokens are stripped to nothing.
    let a = "a b c"; // every token <3 chars → tokens set is empty
    let b = "x";
    assert_eq!(jaccard_similarity(a, b), 0.0);
}

#[test]
fn tier_rank_all_variants() {
    // Drives all three match arms.
    assert_eq!(tier_rank(&Tier::Short), 0);
    assert_eq!(tier_rank(&Tier::Mid), 1);
    assert_eq!(tier_rank(&Tier::Long), 2);
}

#[test]
fn parse_rfc3339_invalid_returns_none() {
    assert!(parse_rfc3339("garbage").is_none());
    assert!(parse_rfc3339("2026-01-01T00:00:00Z").is_some());
}

#[tokio::test]
async fn verify_skips_inbound_links() {
    // verify() walks all links but `continue`s when source_id != summary_id.
    // This exercises the inbound-link `continue` branch.
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    // Seed the reflection target via the full persist path.
    let s1 = insert_observation(&conn, "vrf", "T1", "shared keyword pattern tokens here", 2);
    let s2 = insert_observation(&conn, "vrf", "T2", "shared keyword pattern tokens here", 2);
    let s3 = insert_observation(&conn, "vrf", "T3", "shared keyword pattern tokens here", 2);
    let summary = pass
        .summarize(&[
            crate::db::get(&conn, &s1).unwrap().unwrap(),
            crate::db::get(&conn, &s2).unwrap().unwrap(),
            crate::db::get(&conn, &s3).unwrap().unwrap(),
        ])
        .unwrap();
    pass.persist(&summary, &[s1.clone(), s2.clone(), s3.clone()])
        .await
        .unwrap();
    let listed = crate::db::list(
        &conn,
        Some("vrf"),
        None,
        32,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )
    .unwrap();
    let refl_id = listed
        .iter()
        .find(|m| m.memory_kind == MemoryKind::Reflection)
        .unwrap()
        .id
        .clone();
    // Create a foreign link with this reflection as TARGET (not source).
    // verify() should still succeed because it ignores inbound links.
    let _ = crate::db::create_link(&conn, &s1, &refl_id, "related_to");
    pass.verify(refl_id).await.unwrap();
}

#[tokio::test]
async fn run_reflection_pass_summarize_error_recorded() {
    // Drive the summarize failure path. Use a StubLlm that
    // fails summarize. We need it implementing AutonomyLlm with an
    // error return.
    struct FailingLlm;
    impl AutonomyLlm for FailingLlm {
        fn auto_tag(&self, _t: &str, _c: &str) -> Result<Vec<String>> {
            Ok(vec![])
        }
        fn detect_contradiction(&self, _a: &str, _b: &str) -> Result<bool> {
            Ok(false)
        }
        fn summarize_memories(&self, _m: &[(String, String)]) -> Result<String> {
            anyhow::bail!("forced llm failure")
        }
    }
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = FailingLlm;
    insert_observation(&conn, "ns", "T1", "shared keyword pattern tokens here", 2);
    insert_observation(&conn, "ns", "T2", "shared keyword pattern tokens here", 2);
    insert_observation(&conn, "ns", "T3", "shared keyword pattern tokens here", 2);
    let report = run_reflection_pass(&store, &llm, None, Some("ns"), None, false, |_| true)
        .await
        .unwrap();
    // Summarize error was caught and recorded.
    assert!(report.errors.iter().any(|e| e.contains("summarize failed")));
    assert_eq!(report.reflections_persisted, 0);
}

#[tokio::test]
async fn persist_refuses_source_in_different_namespace_9185() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let src_id = insert_observation(&conn, "other-ns", "T1", "content moved", 2);
    let summary = make_obs("s", "app", "[reflection] moved", "body", 0);
    let err = pass
        .persist(&summary, &[src_id])
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("is in namespace 'other-ns', not 'app'"),
        "{err}"
    );
}

#[tokio::test]
async fn persist_refuses_unreadable_or_missing_source_8850() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);

    // Missing source id fails closed.
    let summary = make_obs("s", "app", "[reflection] missing", "body", 0);
    let err = pass
        .persist(&summary, &["no-such-source".to_string()])
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not readable by curator"), "{err}");

    // Private source owned by another agent also fails closed.
    let mut private = make_obs("priv-1", "app", "T", "secret content", 2);
    private.metadata = serde_json::json!({
        "agent_id": "ai:alice",
        (crate::META_KEY_SCOPE): "private",
    });
    let priv_id = crate::db::insert(&conn, &private).unwrap();
    let err = pass
        .persist(&summary, &[priv_id])
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not readable by curator"), "{err}");
}

#[tokio::test]
async fn persist_handles_non_object_summary_metadata() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let s1 = insert_observation(&conn, "meta-app", "T1", "alpha beta gamma delta", 2);
    let s2 = insert_observation(&conn, "meta-app", "T2", "alpha beta gamma epsilon", 2);
    let s3 = insert_observation(&conn, "meta-app", "T3", "alpha beta gamma zeta", 2);
    let mut summary = pass
        .summarize(&[
            crate::db::get(&conn, &s1).unwrap().unwrap(),
            crate::db::get(&conn, &s2).unwrap().unwrap(),
            crate::db::get(&conn, &s3).unwrap().unwrap(),
        ])
        .unwrap();
    summary.metadata = serde_json::Value::Null;
    pass.persist(&summary, &[s1, s2, s3]).await.unwrap();
}

#[tokio::test]
async fn persist_reports_substrate_depth_exceeded() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    // Curator cap is None, so the substrate's default max_reflection_depth (3)
    // enforces the refusal and returns ReflectError::DepthExceeded.
    let pass = ReflectionPass::new(&store, &llm, None, None, false);
    let mut source = make_obs("deep-src", "app", "T", "deep content", 2);
    source.reflection_depth = 3;
    source.metadata = serde_json::json!({
        "agent_id": "test-agent",
        (crate::META_KEY_SCOPE): "collective",
    });
    let src_id = crate::db::insert(&conn, &source).unwrap();
    let mut summary = make_obs("s", "app", "[reflection] deep", "body", 0);
    summary.source = "system".to_string();
    let err = pass
        .persist(&summary, &[src_id])
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("substrate refused") && err.contains("exceeds namespace cap"),
        "{err}"
    );
}

#[tokio::test]
async fn run_reflection_pass_logs_visibility_skipped_private_rows() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("S");
    insert_observation(&conn, "vis-ns", "T1", "shared keyword pattern notes", 2);
    let mut hidden = make_obs("vis-priv", "vis-ns", "Hidden", "private observation", 2);
    hidden.metadata = serde_json::json!({
        "agent_id": "ai:other-owner",
        (crate::META_KEY_SCOPE): "private",
    });
    crate::db::insert(&conn, &hidden).unwrap();
    let report = run_reflection_pass(&store, &llm, None, Some("vis-ns"), None, true, |_| true)
        .await
        .unwrap();
    assert_eq!(report.observations_scanned, 1);
}

#[tokio::test]
async fn run_reflection_pass_records_persist_non_depth_error() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    // Reject reflection INSERTs at the substrate layer to exercise the non-depth
    // persist error branch in run_reflection_pass.
    conn.execute_batch(
        "CREATE TRIGGER block_refl_insert BEFORE INSERT ON memories
         WHEN NEW.memory_kind = 'reflection'
         BEGIN
             SELECT RAISE(ABORT, 'synthetic reflect failure');
         END;",
    )
    .unwrap();
    let llm = StubLlm::new("synth pattern");
    insert_observation(&conn, "err-ns", "T1", "shared keyword pattern strategy", 2);
    insert_observation(&conn, "err-ns", "T2", "shared keyword pattern strategy", 2);
    insert_observation(&conn, "err-ns", "T3", "shared keyword pattern strategy", 2);
    let report = run_reflection_pass(&store, &llm, None, Some("err-ns"), None, false, |_| true)
        .await
        .unwrap();
    assert!(
        report.errors.iter().any(|e| e.contains("persist failed")),
        "expected persist failed in {:?}",
        report.errors
    );
    assert_eq!(report.reflections_persisted, 0);
}

// ---------------------------------------------------------------------------
// Coverage top-up (#10779 / cov-topup-i): reflection_pass.rs error/edge paths
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cov_i_run_reflection_pass_enabled_false_keypair_and_store_errors() {
    let (store, dir) = open_db();
    let conn = conn_of(&store);
    let llm = StubLlm::new("cov-i reflection");

    let mut rng = rand_core::OsRng;
    let sk = ed25519_dalek::SigningKey::generate(&mut rng);
    let vk: ed25519_dalek::VerifyingKey = (&sk).into();
    let kp = AgentKeypair {
        agent_id: "ai:curator-cov-i".to_string(),
        public: vk,
        private: Some(sk),
    };
    let _ = dir.path();

    // Seed normal and internal namespaces.
    insert_observation(&conn, "cov-skip", "T1", "shared alpha beta gamma", 2);
    insert_observation(&conn, "cov-skip", "T2", "shared alpha beta gamma", 2);
    insert_observation(&conn, "_sys", "T1", "shared alpha beta gamma", 2);

    // enabled_check=false skips namespace cleanly; keypair exercises agent_id clone.
    let skipped = run_reflection_pass(&store, &llm, Some(&kp), None, Some(1), true, |_| false)
        .await
        .expect("skip ok");
    assert_eq!(skipped.observations_scanned, 0);

    // Trigger depth refusal inside run_reflection_pass via max_depth=Some(0).
    let depth_r = run_reflection_pass(
        &store,
        &llm,
        Some(&kp),
        Some("cov-skip"),
        Some(0),
        false,
        |_| true,
    )
    .await
    .expect("depth refusal ok");
    assert_eq!(depth_r.reflections_persisted, 0);

    // Drop memories table to exercise list_namespaces Err (None), namespace totals Err, and list Err.
    conn.execute_batch("DROP TABLE memories;").expect("drop");
    assert!(
        run_reflection_pass(&store, &llm, None, None, None, false, |_| true)
            .await
            .is_err()
    );
    let list_err = run_reflection_pass(&store, &llm, None, Some("cov-skip"), None, false, |_| true)
        .await
        .expect("list err collected");
    assert!(
        list_err
            .errors
            .iter()
            .any(|e| e.contains("store.list failed")),
        "expected store.list failed in {:?}",
        list_err.errors
    );
}

#[tokio::test]
async fn cov_m_reflection_pass_logs_skipped_private_row() {
    let (store, _dir) = open_db();
    let conn = conn_of(&store);
    let mut priv_mem = make_obs("cov-priv", "cov-vis", "T", "private obs", 2);
    priv_mem.metadata = serde_json::json!({
        "agent_id": "ai:alice",
        (crate::META_KEY_SCOPE): "private",
    });
    crate::db::insert(&conn, &priv_mem).expect("insert private");
    let llm = StubLlm::new("S");
    let r = run_reflection_pass(&store, &llm, None, Some("cov-vis"), None, false, |_| true)
        .await
        .expect("pass ok");
    assert_eq!(r.observations_scanned, 0);
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Source-admission (#3380) and post-commit vector-index (#4063) tests for `handle_consolidate`.

use super::fixtures_tests::{fresh_db, make_unowned, seed_observation, seed_owned};
use super::handle_consolidate;
use crate::embeddings::Embed;
use crate::embeddings::test_support::MockEmbedder;
use crate::storage as db;
use serde_json::{Value, json};

#[test]
fn consolidate_read_and_owner_matrix_3380() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let own = seed_owned(&conn, "cn-3380-matrix", "owner", "ai:bob");
    for (namespace, metadata, requested, expected) in [
        (
            "cn-3380-matrix",
            json!({"agent_id": "ai:alice", "scope": "collective"}),
            Some("cn-3380-matrix"),
            "owner",
        ),
        (
            "cn-3380-matrix",
            json!({}),
            Some("cn-3380-matrix"),
            "hidden",
        ),
        (
            "_agents",
            json!({"agent_id": "ai:bob", "scope": "private"}),
            None,
            "hidden",
        ),
        (
            "_agents",
            json!({"agent_id": "ai:bob", "scope": "private"}),
            Some("cn-3380-matrix"),
            "hidden",
        ),
        (
            "_messages/ai:bob",
            json!({"agent_id": "ai:alice", "target_agent_id": "ai:bob", "scope": "private"}),
            Some("_messages/ai:bob"),
            "owner",
        ),
    ] {
        let id = seed_owned(&conn, namespace, "matrix source", "ai:bob");
        conn.execute(
            "UPDATE memories SET metadata = ?1 WHERE id = ?2",
            rusqlite::params![metadata.to_string(), id],
        )
        .expect("fixture metadata");
        for supplied in [false, true] {
            let mut params = json!({"ids": [own, id], "title": "matrix consolidation"});
            if let Some(ns) = requested {
                params["namespace"] = json!(ns);
            }
            if supplied {
                params["summary"] = json!("A summary long enough for consolidation validation.");
            }
            let before: Vec<(String, String)> = conn
                .prepare("SELECT id, lifecycle_state FROM memories ORDER BY id")
                .expect("snapshot")
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .expect("rows")
                .collect::<Result<_, _>>()
                .expect("snapshot rows");
            let error = handle_consolidate(
                &conn,
                tmp.path(),
                &params,
                None,
                None,
                None,
                None,
                Some("ai:bob"),
            )
            .expect_err("must refuse before summary or writes");
            assert_eq!(
                error,
                if expected == "owner" {
                    crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into()
                } else {
                    crate::errors::msg::memory_not_found(&id)
                }
            );
            let after: Vec<(String, String)> = conn
                .prepare("SELECT id, lifecycle_state FROM memories ORDER BY id")
                .expect("snapshot")
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .expect("rows")
                .collect::<Result<_, _>>()
                .expect("snapshot rows");
            assert_eq!(before, after, "no output or source disposition on refusal");
        }
    }
    let a = seed_owned(&conn, "_agents", "explicit substrate a", "ai:bob");
    let b = seed_owned(&conn, "_agents", "explicit substrate b", "ai:bob");
    let response = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({"ids": [a, b], "title": "explicit substrate", "namespace": "_agents", "summary": "An explicit substrate namespace permits owned sources."}),
        None,
        None,
        None,
        None,
        Some("ai:bob"),
    )
    .expect("explicit substrate owner");
    assert_eq!(response["consolidated"], 2);
}

/// v1.0.0 #3380 (DENIED direction) — a caller cannot consolidate a source
/// they cannot read. Pre-fix `ai:bob` naming `ai:alice`'s `scope=private`
/// id got her content back as the summary AND had her row tombstoned,
/// while `memory_get` refused him the same id.
#[test]
fn consolidate_refuses_non_owner_source_3380() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let alice = seed_owned(&conn, "cn-3380", "alice-private", "ai:alice");
    let bob = seed_owned(&conn, "cn-3380", "bob-own", "ai:bob");
    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [alice.clone(), bob.clone()],
            "title": "stolen consolidation",
            "summary": "a summary long enough to satisfy content validation",
            "namespace": "cn-3380",
        }),
        None,
        None,
        None,
        None,
        Some("ai:bob"),
    )
    .expect_err("non-owner consolidation must be refused");
    assert!(err.contains("not found"), "got: {err}");
    // Fail CLOSED: BOTH source rows survive untouched — the victim's row is
    // neither consumed nor tombstoned, and no merged row was minted.
    assert!(db::get(&conn, &alice).expect("get").is_some());
    assert!(db::get(&conn, &bob).expect("get").is_some());
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
        .expect("count");
    assert_eq!(rows, 2, "a refused consolidation must not write anything");
}

/// #3380 — the refusal for a source that EXISTS but is invisible is
/// byte-identical to the refusal for an ABSENT id, so the surface is not a
/// cross-tenant presence oracle.
#[test]
fn consolidate_refusal_is_not_a_presence_oracle_3380() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let alice = seed_owned(&conn, "cn-3380b", "alice-private", "ai:alice");
    let bob = seed_owned(&conn, "cn-3380b", "bob-own", "ai:bob");
    let absent = uuid::Uuid::new_v4().to_string();
    let call = |first: &str| {
        handle_consolidate(
            &conn,
            tmp.path(),
            &json!({
                "ids": [first, bob.clone()],
                "title": "probe",
                "summary": "a summary long enough to satisfy content validation",
                "namespace": "cn-3380b",
            }),
            None,
            None,
            None,
            None,
            Some("ai:bob"),
        )
        .expect_err("must refuse")
    };
    assert_eq!(
        call(&alice),
        crate::errors::msg::memory_not_found(&alice),
        "hidden source must render the not-found template"
    );
    assert_eq!(call(&absent), crate::errors::msg::memory_not_found(&absent));
}

/// Readable unowned legacy rows retain the mutation carve-out.
#[test]
fn consolidate_allows_unowned_legacy_source_3380() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let a = make_unowned(&conn, "cn-3380f", "legacy-a");
    let b = make_unowned(&conn, "cn-3380f", "legacy-b");
    handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a, b],
            "title": "legacy merge",
            "summary": "a summary long enough to satisfy content validation",
            "namespace": "cn-3380f",
        }),
        None,
        None,
        None,
        None,
        Some("ai:bob"),
    )
    .expect("an unowned legacy row must stay consolidatable");
}

/// #3380 (ALLOWED direction) — the OWNER still consolidates their own
/// sources. The gate must not cost the legitimate path.
#[test]
fn consolidate_allows_owner_3380() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let a = seed_owned(&conn, "cn-3380c", "bob-a", "ai:bob");
    let b = seed_owned(&conn, "cn-3380c", "bob-b", "ai:bob");
    let resp = handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [a, b],
            "title": "bobs consolidation",
            "summary": "a summary long enough to satisfy content validation",
            "namespace": "cn-3380c",
        }),
        None,
        None,
        None,
        None,
        Some("ai:bob"),
    )
    .expect("owner consolidation must succeed");
    assert_eq!(resp["consolidated"], json!(2));
    assert!(resp["id"].as_str().is_some());
}

/// #3380 — an invalid request is refused BEFORE any (paid) LLM call. The
/// wiremock server mounts ONLY the `/api/tags` health probe: had the
/// handler reached the model, the error would be an upstream failure
/// rather than the id-count refusal asserted here.
#[tokio::test(flavor = "multi_thread")]
async fn under_two_ids_refused_before_llm_3380() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models": []})))
        .mount(&server)
        .await;
    let uri = server.uri();
    let err = tokio::task::spawn_blocking(move || {
        let _agent_env = crate::identity::agent_id_env_test_lock();
        let (conn, tmp) = fresh_db();
        let client = crate::llm::OllamaClient::new_with_url(&uri, "test-model").unwrap();
        handle_consolidate(
            &conn,
            tmp.path(),
            &json!({"ids": [], "title": "empty", "namespace": "cn-3380d"}),
            Some(&client),
            None,
            None,
            None,
            None,
        )
        .err()
        .unwrap_or_default()
    })
    .await
    .unwrap();
    assert!(err.contains("at least 2 memory IDs"), "got: {err}");
}

/// #3380 — the single-operator default (`caller == None`, no
/// `AI_MEMORY_AGENT_ID`) is byte-for-byte unchanged: cross-owner sources
/// still merge, because there is no tenant boundary to enforce.
#[test]
fn consolidate_single_operator_posture_unchanged_3380() {
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let alice = seed_owned(&conn, "cn-3380e", "alice", "ai:alice");
    let bob = seed_owned(&conn, "cn-3380e", "bob", "ai:bob");
    handle_consolidate(
        &conn,
        tmp.path(),
        &json!({
            "ids": [alice, bob],
            "title": "operator merge",
            "summary": "a summary long enough to satisfy content validation",
            "namespace": "cn-3380e",
        }),
        None,
        None,
        None,
        None,
        None,
    )
    .expect("trust-all posture still consolidates");
}

// -----------------------------------------------------------------------
// #4063 — a REFUSED or FAILED consolidation must not touch the vector
// index. Pre-fix every source id was removed from the index before the
// quota check and the storage write, so an error left live rows missing
// from semantic recall for the rest of the process.
// -----------------------------------------------------------------------

const QUOTA_AGENT_4063: &str = "ai:test";

/// Two indexed sources in `ns`, plus the warm index holding them.
fn warm_index_4063(
    conn: &rusqlite::Connection,
    ns: &str,
    embedder: &MockEmbedder,
) -> (Vec<String>, crate::hnsw::VectorIndex) {
    let index = crate::hnsw::VectorIndex::empty();
    let ids: Vec<String> = ["alpha source", "beta source"]
        .iter()
        .map(|t| seed_observation(conn, ns, t))
        .collect();
    for id in &ids {
        let mem = db::get(conn, id).expect("get").expect("seeded");
        let v = embedder.embed(&mem.title).expect("embed");
        db::set_embedding(conn, id, &v, &embedder.space_fingerprint()).expect("set emb");
        index.insert(id.clone(), v);
    }
    (ids, index)
}

/// Every source is still a semantic-recall hit for its own vector.
fn assert_sources_indexed_4063(
    conn: &rusqlite::Connection,
    index: &crate::hnsw::VectorIndex,
    ids: &[String],
    embedder: &MockEmbedder,
    cell: &str,
) {
    assert_eq!(index.len(), ids.len(), "{cell}: index membership changed");
    for id in ids {
        let mem = db::get(conn, id)
            .expect("get")
            .unwrap_or_else(|| panic!("{cell}: source row {id} must stay live"));
        let q = embedder.embed(&mem.title).expect("embed");
        let hits = index.search(&q, 10);
        assert!(
            hits.iter().any(|h| &h.id == id),
            "{cell}: live source {id} vanished from semantic recall: {hits:?}"
        );
    }
}

fn consolidate_args_4063(ids: &[String], ns: &str) -> Value {
    json!({
        "ids": ids,
        "title": "merged 4063",
        "summary": "explicit summary 4063",
        "namespace": ns,
        "agent_id": QUOTA_AGENT_4063,
    })
}

#[test]
fn quota_refused_consolidation_leaves_the_vector_index_intact_4063() {
    // Serialize against sibling tests that install AI_MEMORY_AGENT_ID (the
    // consolidator / quota key must be the explicit `agent_id`).
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let ns = "cons-4063-quota";
    let embedder = MockEmbedder::new_local().expect("mock embedder");
    let (ids, index) = warm_index_4063(&conn, ns, &embedder);
    // Exhaust the consolidator's daily write quota.
    crate::storage::quotas_sqlite::get_status(&conn, QUOTA_AGENT_4063, ns).expect("quota row");
    conn.execute(
        "UPDATE agent_quotas SET max_memories_per_day = 0 WHERE agent_id = ?1 AND namespace = ?2",
        rusqlite::params![QUOTA_AGENT_4063, ns],
    )
    .expect("exhaust quota");

    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &consolidate_args_4063(&ids, ns),
        None,
        Some(&embedder as &dyn Embed),
        Some(&index),
        None,
        None,
    )
    .expect_err("an exhausted quota must refuse the consolidation");
    assert!(err.to_lowercase().contains("quota"), "quota refusal: {err}");
    assert_sources_indexed_4063(&conn, &index, &ids, &embedder, "quota refusal");
}

#[test]
fn storage_failed_consolidation_leaves_the_vector_index_intact_4063() {
    // Serialize against sibling tests that install AI_MEMORY_AGENT_ID (the
    // consolidator / quota key must be the explicit `agent_id`).
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let ns = "cons-4063-storage";
    let embedder = MockEmbedder::new_local().expect("mock embedder");
    let (ids, index) = warm_index_4063(&conn, ns, &embedder);
    // Inject a storage failure at the consolidated-row insert.
    conn.execute_batch(
        "CREATE TEMP TRIGGER fail_consolidate_4063 BEFORE INSERT ON memories \
         WHEN NEW.title = 'merged 4063' \
         BEGIN SELECT RAISE(ABORT, 'injected storage failure 4063'); END;",
    )
    .expect("failure trigger");

    let err = handle_consolidate(
        &conn,
        tmp.path(),
        &consolidate_args_4063(&ids, ns),
        None,
        Some(&embedder as &dyn Embed),
        Some(&index),
        None,
        None,
    )
    .expect_err("the injected storage failure must surface");
    assert!(!err.is_empty());
    assert_sources_indexed_4063(&conn, &index, &ids, &embedder, "storage failure");
}

#[test]
fn successful_consolidation_swaps_source_vectors_for_the_new_row_4063() {
    // Serialize against sibling tests that install AI_MEMORY_AGENT_ID (the
    // consolidator / quota key must be the explicit `agent_id`).
    let _agent_env = crate::identity::agent_id_env_test_lock();
    let (conn, tmp) = fresh_db();
    let ns = "cons-4063-ok";
    let embedder = MockEmbedder::new_local().expect("mock embedder");
    let (ids, index) = warm_index_4063(&conn, ns, &embedder);

    let out = handle_consolidate(
        &conn,
        tmp.path(),
        &consolidate_args_4063(&ids, ns),
        None,
        Some(&embedder as &dyn Embed),
        Some(&index),
        None,
        None,
    )
    .expect("consolidation succeeds");
    let new_id = out["id"].as_str().expect("new id").to_string();
    assert_eq!(index.len(), 1, "sources retired, new row published");
    let q = embedder
        .embed("merged 4063 explicit summary 4063")
        .expect("embed");
    let hits = index.search(&q, 10);
    assert!(hits.iter().any(|h| h.id == new_id), "{hits:?}");
    assert!(
        hits.iter().all(|h| !ids.contains(&h.id)),
        "retired sources must not be hits: {hits:?}"
    );
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::tests_support::*;
use super::*;
use ai_memory_sal::MemoryStoreBatchEmbed;

/// #1608 — `store_with_embedding` (the postgres HTTP-create anchor
/// hot path) must persist the FULL Form-4 / Form-5 / QW-2 column
/// set. Pre-fix its INSERT listed 19 columns, so citations /
/// source_uri / source_span / confidence_source /
/// confidence_signals / confidence_decayed_at / entity_id /
/// persona_version were silently dropped and the schema default
/// `confidence_source = 'caller_provided'` contradicted the wire
/// response (the #1588 DO-leg lived finding: anchor row lied while
/// the federation receivers — fed via the #1029-fixed
/// `apply_remote_memory` — were correct).
#[tokio::test]
async fn live_store_with_embedding_persists_full_provenance_1608() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("prov-1608-{unique}");

    let mut mem = sample_memory(&format!("prov-{unique}"), &ns, "prov-1608", "body");
    mem.confidence_source = ConfidenceSource::Default;
    mem.citations = vec![ai_memory_core::models::Citation {
        uri: "doc:rerun-evidence".to_string(),
        accessed_at: "2026-06-11T00:00:00Z".to_string(),
        hash: None,
        span: None,
    }];
    mem.source_uri = Some("doc:1608-source".to_string());
    mem.entity_id = Some("entity-1608".to_string());
    mem.persona_version = Some(3);

    // Dim matches the test schema's `vector(384)` column (the
    // MiniLM default the AGE test harness provisions).
    let embedding = vec![0.5_f32; 384];
    let id = store
        .store_with_embedding(&ctx, &mem, Some(&embedding), Some("test-space#none"))
        .await
        .expect("store_with_embedding");

    let got = store.get(&ctx, &id).await.expect("get back");
    assert_eq!(
        got.confidence_source,
        ConfidenceSource::Default,
        "persisted confidence_source must match the handler-stamped value, \
         not the schema default (#1608)"
    );
    assert_eq!(got.citations.len(), 1, "citation must round-trip");
    assert_eq!(got.citations[0].uri, "doc:rerun-evidence");
    assert_eq!(got.source_uri.as_deref(), Some("doc:1608-source"));
    assert_eq!(got.entity_id.as_deref(), Some("entity-1608"));
    assert_eq!(got.persona_version, Some(3));

    // store() parity for the two QW-2 columns it previously dropped.
    let mut mem2 = sample_memory(&format!("prov2-{unique}"), &ns, "prov-1608-b", "body");
    mem2.entity_id = Some("entity-1608-b".to_string());
    mem2.persona_version = Some(7);
    let id2 = store.store(&ctx, &mem2).await.expect("plain store");
    let got2 = store.get(&ctx, &id2).await.expect("get back 2");
    assert_eq!(got2.entity_id.as_deref(), Some("entity-1608-b"));
    assert_eq!(got2.persona_version, Some(7));
}

/// #2267 — the postgres HTTP-create hot path must carry the same
/// claim-bitemporal columns as plain `store()`, including v86's canonical
/// UTC rendering. Before the fix both values were silently dropped.
#[tokio::test]
async fn live_store_with_embedding_round_trips_valid_time_2267() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("valid-time-2267-{unique}");
    let mut mem = sample_memory(&format!("valid-{unique}"), &ns, "valid-2267", "body");
    mem.valid_from = Some("2026-07-19T12:34:56.123456+05:00".to_string());
    mem.valid_until = Some("2026-07-20T12:34:56Z".to_string());

    let embedding = vec![0.5_f32; 384];
    let id = store
        .store_with_embedding(&ctx, &mem, Some(&embedding), Some("test-space#none"))
        .await
        .expect("store_with_embedding");
    let got = store.get(&ctx, &id).await.expect("get back");

    assert_eq!(
        got.valid_from.as_deref(),
        Some("2026-07-19T07:34:56.123456Z")
    );
    assert_eq!(
        got.valid_until.as_deref(),
        Some("2026-07-20T12:34:56.000000Z")
    );

    // The conflict arm must preserve the claim's genesis while allowing
    // a later write to close its upper bound. A regression here would
    // make the embedded hot path disagree with plain `store()` even
    // though the initial insert above still passed.
    mem.id = uuid::Uuid::new_v4().to_string();
    mem.valid_from = Some("2030-01-01T00:00:00Z".to_string());
    mem.valid_until = Some("2026-07-19T18:45:01.654321-04:00".to_string());
    let upserted_id = store
        .store_with_embedding(&ctx, &mem, Some(&embedding), Some("test-space#none"))
        .await
        .expect("upsert store_with_embedding");
    assert_eq!(
        upserted_id, id,
        "title/namespace upsert must keep row identity"
    );

    let upserted = store.get(&ctx, &id).await.expect("get upserted row");
    assert_eq!(
        upserted.valid_from.as_deref(),
        Some("2026-07-19T07:34:56.123456Z"),
        "upsert must preserve the original valid_from genesis"
    );
    assert_eq!(
        upserted.valid_until.as_deref(),
        Some("2026-07-19T22:45:01.654321Z"),
        "upsert may close the claim with a canonical upper bound"
    );

    store
        .archive_by_ids(&ctx, std::slice::from_ref(&id), Some("valid-time-2267"))
        .await
        .expect("archive valid-time row");
    assert!(
        store
            .archive_restore(&ctx, &id)
            .await
            .expect("restore valid-time row")
    );
    let restored = store.get(&ctx, &id).await.expect("get restored row");
    assert_eq!(
        restored.valid_from.as_deref(),
        Some("2026-07-19T07:34:56.123456Z")
    );
    assert_eq!(
        restored.valid_until.as_deref(),
        Some("2026-07-19T22:45:01.654321Z")
    );
}

/// Isolate the conflict arm from the initial embedded insert so a partial
/// fix that binds the columns but omits the ON CONFLICT policy still fails.
#[tokio::test]
async fn live_store_with_embedding_conflict_preserves_valid_time_2267() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("valid-time-conflict-2267-{unique}");
    let title = format!("valid-conflict-{unique}");
    let mut original = sample_memory(&title, &ns, "valid-conflict-2267", "body");
    original.valid_from = Some("2026-07-19T12:34:56.123456+05:00".to_string());
    let id = store
        .store(&ctx, &original)
        .await
        .expect("seed plain store");

    let mut conflict = sample_memory(&title, &ns, "valid-conflict-2267", "updated");
    conflict.valid_from = Some("2030-01-01T00:00:00Z".to_string());
    conflict.valid_until = Some("2026-07-19T18:45:01.654321-04:00".to_string());
    let embedding = vec![0.5_f32; 384];
    let upserted_id = store
        .store_with_embedding(&ctx, &conflict, Some(&embedding), Some("test-space#none"))
        .await
        .expect("embedded conflict");
    assert_eq!(upserted_id, id);

    let got = store.get(&ctx, &id).await.expect("get conflicted row");
    assert_eq!(
        got.valid_from.as_deref(),
        Some("2026-07-19T07:34:56.123456Z"),
        "embedded conflict must preserve the plain-store genesis"
    );
    assert_eq!(
        got.valid_until.as_deref(),
        Some("2026-07-19T22:45:01.654321Z"),
        "embedded conflict may close the claim"
    );

    let mut non_clearing = sample_memory(&title, &ns, "valid-conflict-2267", "updated again");
    non_clearing.valid_from = Some("2040-01-01T00:00:00Z".to_string());
    non_clearing.valid_until = None;
    store
        .store_with_embedding(
            &ctx,
            &non_clearing,
            Some(&embedding),
            Some("test-space#none"),
        )
        .await
        .expect("embedded NULL-bound conflict");
    let retained = store
        .get(&ctx, &id)
        .await
        .expect("get retained close bound");
    assert_eq!(
        retained.valid_from.as_deref(),
        Some("2026-07-19T07:34:56.123456Z"),
        "a later embedded conflict must still preserve genesis"
    );
    assert_eq!(
        retained.valid_until.as_deref(),
        Some("2026-07-19T22:45:01.654321Z"),
        "incoming NULL must not erase an existing close bound"
    );
}

/// #2280 — the `store_batch` upsert-merge arm was the ONE write
/// funnel missing the #1834 claim-bitemporal `valid_from` /
/// `valid_until` arms that `store()` / `store_with_embedding`
/// already carry. Pins: (1) valid_from set on the FIRST batch write
/// survives a conflicting SECOND batch write asserting a DIFFERENT
/// valid_from (genesis immutable); (2) a valid_until supplied on the
/// conflicting write CLOSES the claim; (3) a THIRD upsert with
/// valid_until = NULL does NOT reopen it (COALESCE keeps the stored
/// close bound). Models on `live_store_with_embedding_conflict_preserves_valid_time_2267`.
#[tokio::test]
async fn live_store_batch_conflict_preserves_valid_time_2280() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("valid-time-batch-2280-{unique}");
    let title = format!("valid-batch-{unique}");

    // First batch write: valid_from set, valid_until NULL (open claim).
    let mut original = sample_memory(&title, &ns, "valid-batch-2280", "body");
    original.valid_from = Some("2026-07-19T12:34:56.123456+05:00".to_string());
    original.valid_until = None;
    let first_ids = store
        .store_batch(&ctx, std::slice::from_ref(&original))
        .await
        .expect("seed batch store");
    assert_eq!(first_ids.len(), 1);
    let id = first_ids[0].clone();

    let seeded = store.get(&ctx, &id).await.expect("get seeded row");
    assert_eq!(
        seeded.valid_from.as_deref(),
        Some("2026-07-19T07:34:56.123456Z"),
        "first batch write must canonicalize + persist valid_from"
    );
    assert_eq!(
        seeded.valid_until.as_deref(),
        None,
        "first batch write leaves the claim open"
    );

    // Second batch write on the SAME (title, namespace): a DIFFERENT
    // valid_from (must NOT overwrite genesis) + a valid_until (must
    // CLOSE the claim).
    let mut conflict = sample_memory(&title, &ns, "valid-batch-2280", "updated");
    conflict.valid_from = Some("2030-01-01T00:00:00Z".to_string());
    conflict.valid_until = Some("2026-07-19T18:45:01.654321-04:00".to_string());
    let second_ids = store
        .store_batch(&ctx, std::slice::from_ref(&conflict))
        .await
        .expect("conflicting batch store");
    assert_eq!(second_ids, vec![id.clone()], "upsert resolves to same id");

    let got = store.get(&ctx, &id).await.expect("get conflicted row");
    assert_eq!(
        got.valid_from.as_deref(),
        Some("2026-07-19T07:34:56.123456Z"),
        "batch conflict must preserve the first-write genesis valid_from"
    );
    assert_eq!(
        got.valid_until.as_deref(),
        Some("2026-07-19T22:45:01.654321Z"),
        "batch conflict may close the claim via a fresh valid_until"
    );

    // Third batch write with valid_until = NULL must NOT reopen the
    // now-closed claim (COALESCE keeps the stored close bound).
    let mut non_clearing = sample_memory(&title, &ns, "valid-batch-2280", "updated again");
    non_clearing.valid_from = Some("2040-01-01T00:00:00Z".to_string());
    non_clearing.valid_until = None;
    store
        .store_batch(&ctx, std::slice::from_ref(&non_clearing))
        .await
        .expect("NULL-bound batch conflict");
    let retained = store.get(&ctx, &id).await.expect("get retained bound");
    assert_eq!(
        retained.valid_from.as_deref(),
        Some("2026-07-19T07:34:56.123456Z"),
        "a later batch conflict must still preserve genesis"
    );
    assert_eq!(
        retained.valid_until.as_deref(),
        Some("2026-07-19T22:45:01.654321Z"),
        "incoming NULL must not reopen an existing close bound"
    );
}

/// #1607 — postgres twin of the sqlite #1596 touch-TTL extension
/// FLOOR. Pre-fix `touch_after_recall` REPLACED `expires_at` with
/// `NOW() + window`, so recalling a fresh mid-tier row pulled its
/// +7d create-time backstop in to now+1d. Pins: a mid-tier row
/// whose expiry is ~7 days out keeps that expiry across a touch
/// (`GREATEST` floor), while a row whose expiry is nearer than the
/// 1-day window is extended out to ~now+1d.
#[tokio::test]
async fn live_touch_after_recall_expiry_is_extension_floor_1607() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("floor-1607-{unique}");

    let expiry_secs = |id: &str| {
        let pool = store.pool.clone();
        let id = id.to_string();
        async move {
            let row: (Option<f64>,) = sqlx::query_as(
                "SELECT EXTRACT(EPOCH FROM (expires_at - NOW()))::float8 \
                 FROM memories WHERE id = $1",
            )
            .bind(&id)
            .fetch_one(&pool)
            .await
            .expect("read expiry");
            row.0.expect("expires_at must be set")
        }
    };

    // Far-expiry row: +7d backstop must SURVIVE the touch.
    let mut far = sample_memory(&format!("floor-far-{unique}"), &ns, "floor-far", "body");
    far.tier = ai_memory_core::models::Tier::Mid;
    let far_id = store.store(&ctx, &far).await.expect("store far");
    sqlx::query("UPDATE memories SET expires_at = NOW() + INTERVAL '7 days' WHERE id = $1")
        .bind(&far_id)
        .execute(&store.pool)
        .await
        .expect("set far expiry");
    store
        .touch_after_recall(&[far_id.clone()])
        .await
        .expect("touch far");
    let day_secs = f64::from(u32::try_from(ai_memory_core::SECS_PER_DAY).expect("fits u32"));
    let far_secs = expiry_secs(&far_id).await;
    assert!(
        far_secs > 6.0 * day_secs,
        "touch must NOT pull a +7d expiry in (floor semantics, #1607); \
         remaining secs = {far_secs}"
    );

    // Near-expiry row: +1h remaining must be EXTENDED to ~now+1d.
    let mut near = sample_memory(&format!("floor-near-{unique}"), &ns, "floor-near", "body");
    near.tier = ai_memory_core::models::Tier::Mid;
    let near_id = store.store(&ctx, &near).await.expect("store near");
    sqlx::query("UPDATE memories SET expires_at = NOW() + INTERVAL '1 hour' WHERE id = $1")
        .bind(&near_id)
        .execute(&store.pool)
        .await
        .expect("set near expiry");
    store
        .touch_after_recall(&[near_id.clone()])
        .await
        .expect("touch near");
    let near_secs = expiry_secs(&near_id).await;
    assert!(
        (near_secs - day_secs).abs() < 300.0,
        "touch must extend a near expiry out to ~now+1d; remaining secs = {near_secs}"
    );
}

/// #1542 — a failing AGE projection must NOT poison the link
/// transaction. Reproduces the fleet posture: a NON-superuser role
/// (PostgreSQL refuses `LOAD 'age'` for it, and it has no
/// `ag_catalog` USAGE so the MERGE fails too) writes a link via
/// `link_signed`. Pre-#1542 the aborted tx made the final COMMIT a
/// silent ROLLBACK: the handler returned 201 while `memory_links`
/// persisted nothing (lived on do-1461: 201 + linked:true + zero
/// rows). Post-fix the projection rides a SAVEPOINT and the
/// canonical relational row must be readable afterwards.
#[tokio::test]
async fn live_link_persists_when_age_projection_refused_1542() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let admin = PostgresStore::connect(&url).await.expect("connect admin");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4().simple().to_string();
    let ns = format!("link-1542-{unique}");

    // Two anchor rows, written as the privileged test role.
    let a = sample_memory(&format!("l42a-{unique}"), &ns, "l42-a", "src");
    let b = sample_memory(&format!("l42b-{unique}"), &ns, "l42-b", "dst");
    let a_id = admin.store(&ctx, &a).await.expect("store a");
    let b_id = admin.store(&ctx, &b).await.expect("store b");

    // Provision a LOAD-refused role mirroring the fleet daemon
    // posture: full DML on the public schema, NO superuser, NO
    // ag_catalog access. Idempotent across runs.
    let role = format!("age_refused_1542_{unique}");
    let pw = uuid::Uuid::new_v4().simple().to_string();
    // Membership in the admin role confers object OWNERSHIP rights
    // (so `connect()`'s idempotent schema-init passes) WITHOUT the
    // SUPERUSER attribute — `LOAD` checks the current role's own
    // attribute, which is exactly the fleet daemon posture.
    let admin_role: String = sqlx::query_scalar("SELECT current_user")
        .fetch_one(&admin.pool)
        .await
        .expect("resolve admin role");
    for stmt in [
        format!("CREATE ROLE {role} LOGIN PASSWORD '{pw}'"),
        format!("GRANT {admin_role} TO {role}"),
    ] {
        // CONNECT grant references whatever db the URL names; the
        // ai_memory literal arm is best-effort for shared harness
        // DBs — failures here only matter if the final connect
        // fails, which the assert below surfaces.
        let _ = sqlx::query(&stmt).execute(&admin.pool).await;
    }
    let restricted_url = {
        // Splice the restricted credentials into the test URL.
        let rest = url
            .split_once('@')
            .map(|(_, tail)| tail.to_string())
            .expect("test URL must carry credentials");
        format!("postgres://{role}:{pw}@{rest}")
    };
    let restricted = match PostgresStore::connect(&restricted_url).await {
        Ok(s) => s,
        Err(e) => {
            // Local pg_hba may forbid password auth for ad-hoc
            // roles; that environment cannot exercise this pin.
            eprintln!("skip: restricted-role connect failed ({e})");
            return;
        }
    };

    // Precondition pin: LOAD 'age' must actually be REFUSED for
    // this role — otherwise the test silently stops exercising the
    // #1542 poisoned-tx path.
    let load_err = sqlx::query("LOAD 'age'").execute(&restricted.pool).await;
    assert!(
        load_err.is_err(),
        "test precondition: LOAD 'age' must be refused for the              non-superuser role (got Ok — role attributes drifted)"
    );

    let link = MemoryLink {
        source_id: a_id.clone(),
        target_id: b_id.clone(),
        relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
        created_at: String::new(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    restricted
        .link_signed(&ctx, &link, None)
        .await
        .expect("link_signed must succeed for the restricted role");

    // THE pin: the canonical relational row must actually exist.
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM memory_links WHERE source_id = $1 AND target_id = $2",
    )
    .bind(&a_id)
    .bind(&b_id)
    .fetch_one(&admin.pool)
    .await
    .expect("count link rows");
    assert_eq!(
        n, 1,
        "the relational memory_links row must persist even when the \
         AGE projection is refused for the writing role (#1542)"
    );
}

#[tokio::test]
async fn live_invalidate_link_returns_not_found_for_unknown_triple() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let row = store
        .invalidate_link("nope-src", "nope-dst", "related_to", None, None)
        .await
        .expect("invalidate_link miss");
    assert!(!row.found);
    assert!(row.valid_until.is_empty());
}

#[tokio::test]
async fn live_check_duplicate_with_text_hash_short_circuit() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b4-dup-{unique}");
    let mem = sample_memory(
        &format!("dup-{unique}"),
        &ns,
        "dup-test-title",
        "dup-test body content",
    );
    store.store(&ctx, &mem).await.expect("store");
    let query_text = format!("{} {}", mem.title, mem.content);
    // Empty embedding — phase 1 hash short-circuit doesn't need
    // pgvector and must surface similarity=1.0 byte-equal.
    let check = store
        .check_duplicate_with_text(&[], &query_text, Some(&ns), 0.8)
        .await
        .expect("check_duplicate_with_text");
    assert!(
        check.is_duplicate,
        "byte-equal text must short-circuit as duplicate"
    );
    let n = check.nearest.expect("nearest must be populated");
    assert!((n.similarity - 1.0).abs() < f32::EPSILON);
}

#[tokio::test]
async fn fx_c2_batch5_live_kg_query_trait_method_works() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b5-kgq-{unique}");
    let src = sample_memory(&format!("src-{unique}"), &ns, "kg-query-src", "source body");
    let dst = sample_memory(&format!("dst-{unique}"), &ns, "kg-query-dst", "target body");
    let src_id = store.store(&ctx, &src).await.expect("store src");
    let dst_id = store.store(&ctx, &dst).await.expect("store dst");
    let link = ai_memory_core::models::MemoryLink {
        source_id: src_id.clone(),
        target_id: dst_id.clone(),
        relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("create link");
    // Call the SAL trait method (3-arg form) — verifies the trait
    // entry point reaches PostgresStore::kg_query_with_history.
    let rows = <PostgresStore as ai_memory_sal::MemoryStoreIntrospectionKg>::kg_query(
        &store, &src_id, 2, false,
    )
    .await
    .expect("kg_query trait");
    assert!(
        rows.iter().any(|r| r.target_id == dst_id),
        "kg_query trait method must surface the linked neighbor"
    );
}

#[tokio::test]
async fn fx_c2_batch5_live_kg_timeline_trait_method_works() {
    let Some(url) = postgres_url() else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let store = PostgresStore::connect(&url).await.expect("connect");
    let ctx = CallerContext::for_agent("ai:sal-test");
    let unique = uuid::Uuid::new_v4();
    let ns = format!("fxc2b5-tl-{unique}");
    let src = sample_memory(&format!("tl-src-{unique}"), &ns, "tl-src", "src body");
    let dst = sample_memory(&format!("tl-dst-{unique}"), &ns, "tl-dst", "dst body");
    let src_id = store.store(&ctx, &src).await.expect("store src");
    let dst_id = store.store(&ctx, &dst).await.expect("store dst");
    // #2511 — create the link through the SAL `link` trait method, the
    // ONLY production path that writes an edge. It sets `valid_from` on
    // BOTH representations coherently: the relational `memory_links`
    // bind AND, in sync mode, the AGE `memory_graph` projection
    // (`project_link_into_age(.., Some(valid_from_str), ..)`, #2377
    // FIX #9). `MemoryLink.valid_from` is honoured verbatim when
    // supplied and defaults to now otherwise.
    //
    // The prior fixture raw-INSERTed into `memory_links` ONLY, on the
    // stale premise that "the SAL `link` trait method does not surface
    // valid_from" — false since #2377. That produced state NO
    // production path can produce (a relational edge with no AGE
    // projection), which was invisible while the AGE cypher was
    // rejected at parse time and every kg_timeline silently fell back
    // to the CTE. Once #2511 made the AGE statement execute, AGE
    // correctly reported no such edge and the assertion failed — the
    // fixture was the defect, not the product.
    let link = ai_memory_core::models::MemoryLink {
        source_id: src_id.clone(),
        target_id: dst_id.clone(),
        relation: ai_memory_core::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        // Explicit (the original fixture's stamp) so the assertion does
        // not lean on the default-to-now arm.
        valid_from: Some("2030-01-01T00:00:00Z".to_string()),
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("create timeline link");
    let events = <PostgresStore as ai_memory_sal::MemoryStoreIntrospectionKg>::kg_timeline(
        &store, &src_id, None, None, None,
    )
    .await
    .expect("kg_timeline trait");
    assert!(
        events.iter().any(|e| e.target_id == dst_id),
        "kg_timeline trait method must surface the assertion"
    );
}

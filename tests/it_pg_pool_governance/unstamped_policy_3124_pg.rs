// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3124 — postgres twin of `tests/unstamped_policy_3124.rs`: the ONE
//! cross-backend unstamped-row policy on the postgres SAL adapter.
//!
//! * the #1412 / #1628 funnels (trait `update` / `delete`) REFUSE an unstamped
//!   row in BOTH postures — `warn` never loosens a funnel that already refused
//!   (R1);
//! * the funnels that admitted an unstamped row before #3124 (link create,
//!   archive restore) keep admitting it under `warn` (and report it) and
//!   refuse it under `refuse`;
//! * a MALFORMED (non-string) owner is never matched — `->>` renders a JSON
//!   number as text, which let a caller of the same spelling match it pre-#3124;
//! * the doctor census query counts the same three classes as sqlite.
//!
//! Live-postgres gated via the SKIP-IF-URL-UNSET convention of the shipped
//! `*_pg` suite: each test self-skips (with a `skip:` line) when
//! `AI_MEMORY_TEST_POSTGRES_URL` is unset and runs the real assertions when
//! it points at a live database.

// consolidated: promoted inner attribute to parent module
// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
use ai_memory::store::{MemoryStoreArchivePortability, MemoryStoreBatchEmbed, MemoryStoreCore};

use ai_memory::identity::owner_stamp::{
    ENV_UNSTAMPED_MUTATION, MODE_REFUSE, MODE_WARN, PG_CENSUS_SQL,
};
use ai_memory::models::{Memory, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::store::postgres::PostgresStore;
use ai_memory::store::{CallerContext, StoreError, UpdatePatch};
use common::EnvVarGuard;
use serde_json::{Value, json};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

async fn live_pg() -> Option<PostgresStore> {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return None;
    };
    match PostgresStore::connect(&url).await {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("skip: PostgresStore::connect failed: {e}");
            None
        }
    }
}

fn posture(mode: &str) -> EnvVarGuard {
    common::ensure_no_config_env();
    EnvVarGuard::set(ENV_UNSTAMPED_MUTATION, mode.to_string())
}

/// Store a row through the admin lane, then force its `metadata` to exactly
/// `metadata` (the store funnel stamps provenance; the legacy shapes under
/// test are the ones it no longer produces). Returns the id.
async fn seed(store: &PostgresStore, ns: &str, title: &str, metadata: &Value) -> String {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: format!("{title}-{}", uuid::Uuid::new_v4()),
        content: format!("{title} content"),
        priority: 5,
        confidence: 1.0,
        source: "unstamped-3124".to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({}),
        version: 1,
        ..Memory::default()
    };
    let id = store
        .store(&CallerContext::for_admin("ai:operator"), &mem)
        .await
        .expect("seed store");
    sqlx::query("UPDATE memories SET metadata = $2::jsonb WHERE id = $1")
        .bind(&id)
        .bind(metadata.to_string())
        .execute(store.pool())
        .await
        .expect("force metadata");
    id
}

async fn content_of(store: &PostgresStore, id: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT content FROM memories WHERE id = $1")
        .bind(id)
        .fetch_optional(store.pool())
        .await
        .expect("content probe")
}

fn ns() -> String {
    format!("unstamped-3124-pg-{}", uuid::Uuid::new_v4())
}

fn patch(content: &str) -> UpdatePatch {
    UpdatePatch {
        content: Some(content.to_string()),
        ..UpdatePatch::default()
    }
}

/// R1 — the #1628 funnels refuse an unstamped row in BOTH postures, and an
/// owned row stays mutable (ALLOWED control).
#[test]
fn pg_update_and_delete_refuse_unstamped_in_both_postures() {
    for mode in [MODE_WARN, MODE_REFUSE] {
        pg_update_and_delete_refuse_unstamped_in_both_postures_cell(mode);
    }
}

/// One `pg_update_and_delete_refuse_unstamped_in_both_postures` cell: the canonical #7347 env binding (`let _p = posture(mode);` at the top
/// of the fn, never mentioned again), so each cell takes and drops the env lock on its own.
fn pg_update_and_delete_refuse_unstamped_in_both_postures_cell(mode: &str) {
    let _p = posture(mode);
    runtime().block_on(pg_update_and_delete_refuse_unstamped_in_both_postures_cell_body(mode));
}

/// Async body of `pg_update_and_delete_refuse_unstamped_in_both_postures_cell` (an `async fn`, so the env gate sees a named call).
async fn pg_update_and_delete_refuse_unstamped_in_both_postures_cell_body(mode: &str) {
    let Some(store) = live_pg().await else { return };
    let ns = ns();
    let unstamped = seed(&store, &ns, "pg-unstamped", &json!({})).await;
    let empty = seed(&store, &ns, "pg-empty", &json!({"agent_id": ""})).await;
    let owned = seed(&store, &ns, "pg-owned", &json!({"agent_id": "ai:bob"})).await;
    let bob = CallerContext::for_agent("ai:bob");
    for id in [&unstamped, &empty] {
        let err = store
            .update(&bob, id, patch("must not land"))
            .await
            .expect_err("DENIED: pg refuses an unstamped row in every posture");
        assert!(
            matches!(err, StoreError::PermissionDenied { .. }),
            "{mode}: {err:?}"
        );
        let err = store.delete(&bob, id).await.expect_err("DENIED delete");
        assert!(
            matches!(err, StoreError::PermissionDenied { .. }),
            "{mode}: {err:?}"
        );
    }
    store
        .update(&bob, &owned, patch("owner edit"))
        .await
        .expect("ALLOWED: an owned row stays mutable");
    assert_eq!(
        content_of(&store, &unstamped).await.as_deref(),
        Some("pg-unstamped content")
    );
    assert_eq!(
        content_of(&store, &owned).await.as_deref(),
        Some("owner edit")
    );
}

/// R2 — a malformed (non-string) owner is never matched, even by a caller
/// spelled like its text rendering.
#[test]
fn pg_malformed_owner_is_never_matched() {
    let _p = posture(MODE_WARN);
    runtime().block_on(pg_malformed_owner_is_never_matched_body());
}

/// Async body of `pg_malformed_owner_is_never_matched` (an `async fn`, so the env gate sees a named call).
async fn pg_malformed_owner_is_never_matched_body() {
    let Some(store) = live_pg().await else { return };
    let ns = ns();
    let id = seed(&store, &ns, "pg-malformed", &json!({"agent_id": 123})).await;
    let caller = CallerContext::for_agent("123");
    let err = store
        .update(&caller, &id, patch("x"))
        .await
        .expect_err("DENIED: a malformed owner is never matched");
    assert!(
        matches!(err, StoreError::PermissionDenied { .. }),
        "{err:?}"
    );
}

/// The lenient pg funnel (link create) follows the knob: `warn` admits and
/// reports; `refuse` refuses; an owned source stays linkable.
#[test]
fn pg_link_create_follows_the_posture() {
    for mode in [MODE_WARN, MODE_REFUSE] {
        pg_link_create_follows_the_posture_cell(mode);
    }
}

/// One `pg_link_create_follows_the_posture` cell: the canonical #7347 env binding (`let _p = posture(mode);` at the top
/// of the fn, never mentioned again), so each cell takes and drops the env lock on its own.
fn pg_link_create_follows_the_posture_cell(mode: &str) {
    let _p = posture(mode);
    runtime().block_on(pg_link_create_follows_the_posture_cell_body(mode));
}

/// Async body of `pg_link_create_follows_the_posture_cell` (an `async fn`, so the env gate sees a named call).
async fn pg_link_create_follows_the_posture_cell_body(mode: &str) {
    let Some(store) = live_pg().await else { return };
    let ns = ns();
    let src = seed(&store, &ns, "pg-link-src", &json!({})).await;
    let dst = seed(&store, &ns, "pg-link-dst", &json!({})).await;
    let owned = seed(&store, &ns, "pg-link-own", &json!({"agent_id": "ai:bob"})).await;
    let bob = CallerContext::for_agent("ai:bob");
    let link = |source: &str| MemoryLink {
        source_id: source.to_string(),
        target_id: dst.clone(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    let before = ai_memory::metrics::unstamped_mutation_allowed_count("postgres", "link");
    let result = store.link(&bob, &link(&src)).await;
    store
        .link(&bob, &link(&owned))
        .await
        .expect("ALLOWED: an owned source stays linkable");
    if mode == MODE_WARN {
        result.expect("warn keeps the pre-#3124 pg link outcome");
        assert!(ai_memory::metrics::unstamped_mutation_allowed_count("postgres", "link") > before);
    } else {
        let err = result.expect_err("DENIED: refuse refuses the unstamped source");
        assert!(
            matches!(err, StoreError::PermissionDenied { .. }),
            "{err:?}"
        );
    }
}

/// The lenient pg archive-restore funnel follows the knob.
#[test]
fn pg_archive_restore_follows_the_posture() {
    for mode in [MODE_WARN, MODE_REFUSE] {
        pg_archive_restore_follows_the_posture_cell(mode);
    }
}

/// One `pg_archive_restore_follows_the_posture` cell: the canonical #7347 env binding (`let _p = posture(mode);` at the top
/// of the fn, never mentioned again), so each cell takes and drops the env lock on its own.
fn pg_archive_restore_follows_the_posture_cell(mode: &str) {
    let _p = posture(mode);
    runtime().block_on(pg_archive_restore_follows_the_posture_cell_body(mode));
}

/// Async body of `pg_archive_restore_follows_the_posture_cell` (an `async fn`, so the env gate sees a named call).
async fn pg_archive_restore_follows_the_posture_cell_body(mode: &str) {
    let Some(store) = live_pg().await else { return };
    let ns = ns();
    let id = seed(&store, &ns, "pg-restore", &json!({})).await;
    let admin = CallerContext::for_admin("ai:operator");
    let moved = store
        .archive_by_ids(&admin, std::slice::from_ref(&id), Some("3124"))
        .await
        .expect("admin archive");
    assert_eq!(moved, 1);
    let restored = store
        .archive_restore(&CallerContext::for_agent("ai:bob"), &id)
        .await
        .expect("restore");
    assert_eq!(
        restored,
        mode == MODE_WARN,
        "{mode}: restore of an unstamped row"
    );
    assert_eq!(content_of(&store, &id).await.is_some(), mode == MODE_WARN);
}

/// Condition 2 of the Conductor ruling: the pg #1628 refusal on an unstamped
/// row is BYTE-IDENTICAL to today in both postures (the wire-pinned reason
/// text is unchanged, and `warn` does not turn it into an admission).
#[test]
fn pg_unstamped_refusal_reason_is_byte_identical_in_both_postures() {
    for mode in [MODE_WARN, MODE_REFUSE] {
        pg_unstamped_refusal_reason_is_byte_identical_in_both_postures_cell(mode);
    }
}

/// One `pg_unstamped_refusal_reason_is_byte_identical_in_both_postures` cell: the canonical #7347 env binding (`let _p = posture(mode);` at the top
/// of the fn, never mentioned again), so each cell takes and drops the env lock on its own.
fn pg_unstamped_refusal_reason_is_byte_identical_in_both_postures_cell(mode: &str) {
    let _p = posture(mode);
    runtime()
        .block_on(pg_unstamped_refusal_reason_is_byte_identical_in_both_postures_cell_body(mode));
}

/// Async body of `pg_unstamped_refusal_reason_is_byte_identical_in_both_postures_cell` (an `async fn`, so the env gate sees a named call).
async fn pg_unstamped_refusal_reason_is_byte_identical_in_both_postures_cell_body(mode: &str) {
    let Some(store) = live_pg().await else { return };
    let ns = ns();
    let id = seed(&store, &ns, "pg-reason", &json!({})).await;
    let bob = CallerContext::for_agent("ai:bob");
    let err = store
        .update(&bob, &id, patch("x"))
        .await
        .expect_err("DENIED");
    let StoreError::PermissionDenied { reason, .. } = err else {
        panic!("expected PermissionDenied");
    };
    assert_eq!(
        reason, "memory has no agent_id stamp; tenant writes refused (use admin path)",
        "{mode}"
    );
    let err = store.delete(&bob, &id).await.expect_err("DENIED");
    let StoreError::PermissionDenied { reason, .. } = err else {
        panic!("expected PermissionDenied");
    };
    assert_eq!(
        reason, "memory has no agent_id stamp; tenant deletes refused (use admin path)",
        "{mode}"
    );
}

/// The doctor census query counts unstamped / malformed / archived-unstamped
/// rows with the same definition as sqlite.
#[test]
fn pg_census_counts_the_three_classes() {
    // Serialise with the other tests in this binary (they seed rows too).
    let _p = posture(MODE_WARN);
    runtime().block_on(pg_census_counts_the_three_classes_body());
}

/// Async body of `pg_census_counts_the_three_classes` (an `async fn`, so the env gate sees a named call).
async fn pg_census_counts_the_three_classes_body() {
    let Some(store) = live_pg().await else { return };
    let before: (i64, i64, i64) = sqlx::query_as(PG_CENSUS_SQL)
        .fetch_one(store.pool())
        .await
        .expect("census");
    let ns = ns();
    seed(&store, &ns, "c-missing", &json!({})).await;
    seed(&store, &ns, "c-null", &json!({"agent_id": null})).await;
    seed(&store, &ns, "c-empty", &json!({"agent_id": ""})).await;
    seed(&store, &ns, "c-number", &json!({"agent_id": 7})).await;
    seed(&store, &ns, "c-owned", &json!({"agent_id": "ai:bob"})).await;
    let arch = seed(&store, &ns, "c-archived", &json!({})).await;
    store
        .archive_by_ids(
            &CallerContext::for_admin("ai:operator"),
            std::slice::from_ref(&arch),
            Some("3124"),
        )
        .await
        .expect("archive");
    let after: (i64, i64, i64) = sqlx::query_as(PG_CENSUS_SQL)
        .fetch_one(store.pool())
        .await
        .expect("census");
    assert_eq!(after.0 - before.0, 3, "unstamped");
    assert_eq!(after.1 - before.1, 1, "malformed");
    assert_eq!(after.2 - before.2, 1, "archived unstamped");
}

/// #3124 R4 (Conductor condition 4) — the postgres reown: `OnlyUnowned`
/// #3694 — the postgres twin of the CLI default pin, driven through the CLI
/// entry point the dispatcher uses for a `postgres://` store
/// (`cli::reown::run_store`), with NO selection flag. One owned row (alice)
/// and one unstamped row: the bare default adopts the unstamped row and
/// leaves the owned row untouched, and the report names the set. Then the
/// explicit seizing path: refused without `--yes` (nothing written), moved
/// with it. Fails on the pre-#3694 tree, where the bare command seized the
/// owned row and skipped the unstamped one on this backend too.
#[test]
fn pg_reown_bare_default_adopts_unowned_and_never_touches_owned_3694() {
    let _p = posture(MODE_WARN);
    runtime().block_on(pg_reown_bare_default_adopts_unowned_and_never_touches_owned_3694_body());
}

/// Async body of `pg_reown_bare_default_adopts_unowned_and_never_touches_owned_3694` (an `async fn`, so the env gate sees a named call).
async fn pg_reown_bare_default_adopts_unowned_and_never_touches_owned_3694_body() {
    let Some(store) = live_pg().await else { return };
    let ns = ns();
    let unowned = seed(&store, &ns, "r-unowned-3694", &json!({})).await;
    let owned = seed(
        &store,
        &ns,
        "r-owned-3694",
        &json!({"agent_id": "ai:alice"}),
    )
    .await;
    let agent_of = |id: String| {
        let pool = store.pool().clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT metadata->>'agent_id' FROM memories WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("owner")
        }
    };
    let bare = |json: bool| ai_memory::cli::reown::ReownArgs {
        namespace: Some(ns.clone()),
        all_namespaces: false,
        to: "ai:bob".to_string(),
        dry_run: false,
        claim_unowned: false,
        only_unowned: false,
        take_owned: false,
        yes: false,
        store_url: None,
        json,
        signing_key_file: None,
    };
    let run = |args: ai_memory::cli::reown::ReownArgs| {
        let store = &store;
        async move {
            let mut out_buf = Vec::<u8>::new();
            let mut err_buf = Vec::<u8>::new();
            let code = {
                let mut out = ai_memory::cli::CliOutput::from_std(&mut out_buf, &mut err_buf);
                ai_memory::cli::reown::run_store(
                    store,
                    &args,
                    Some("ai:reown-operator-3694"),
                    &mut out,
                )
                .await
            };
            (code, String::from_utf8(out_buf).expect("utf-8"))
        }
    };

    // P1 — the bare default.
    let (code, out) = run(bare(true)).await;
    assert_eq!(code.expect("bare default runs"), 0);
    let report: ai_memory::storage::ReownReport = serde_json::from_str(&out).expect("report json");
    assert_eq!(report.select, ai_memory::storage::ReownSelect::OnlyUnowned);
    assert_eq!(report.matched, 1, "{report:?}");
    assert_eq!(report.rewritten, 1, "{report:?}");
    assert_eq!(
        agent_of(owned.clone()).await.as_deref(),
        Some("ai:alice"),
        "#3694: the bare default must NEVER touch a row that has an owner"
    );
    assert_eq!(
        agent_of(unowned.clone()).await.as_deref(),
        Some("ai:bob"),
        "#3694: the bare default must adopt the unstamped row"
    );
    assert!(report.owners.is_empty(), "{report:?}");
    assert_eq!(report.changes.len(), 1, "{report:?}");
    assert_eq!(report.changes[0].id, unowned);
    assert_eq!(report.changes[0].from, None);

    // P2 — the seizing path: refused without --yes, nothing written. After
    // P1 the namespace holds TWO owned rows (alice's, and the adopted row
    // now bob's), so the plan names both owners.
    let mut take = bare(true);
    take.take_owned = true;
    let (code, _out) = run(take).await;
    let err = code.expect_err("--take-owned without --yes must refuse");
    let text = format!("{err:#}");
    assert!(text.contains("refusing to take 2 row(s)"), "{text}");
    assert!(text.contains("from 2 owner(s)"), "{text}");
    assert!(
        text.contains("ai:alice (1)") && text.contains("ai:bob (1)"),
        "the refusal must NAME the owners: {text}"
    );
    assert_eq!(
        agent_of(owned.clone()).await.as_deref(),
        Some("ai:alice"),
        "refusal wrote nothing"
    );

    // ... and the allowed path, confirmed, names what it took and from whom.
    let mut take = bare(true);
    take.take_owned = true;
    take.yes = true;
    let (code, out) = run(take).await;
    assert_eq!(code.expect("confirmed take runs"), 0);
    let report: ai_memory::storage::ReownReport = serde_json::from_str(&out).expect("report json");
    assert_eq!(report.select, ai_memory::storage::ReownSelect::Owned);
    assert_eq!(report.rewritten, 2, "{report:?}");
    assert_eq!(report.owners.get("ai:alice"), Some(&1), "{report:?}");
    assert_eq!(report.owners.get("ai:bob"), Some(&1), "{report:?}");
    assert_eq!(report.changes.len(), 2, "{report:?}");
    let taken_from_alice = report
        .changes
        .iter()
        .find(|c| c.id == owned)
        .expect("the owned row is in the change set");
    assert_eq!(taken_from_alice.from.as_deref(), Some("ai:alice"));
    assert_eq!(agent_of(owned.clone()).await.as_deref(), Some("ai:bob"));

    // P3 — the removed flag is a hard error on this backend too.
    let mut claim = bare(false);
    claim.claim_unowned = true;
    let (code, _out) = run(claim).await;
    let err = code.expect_err("--claim-unowned must be a hard error");
    assert!(
        format!("{err:#}").contains("--claim-unowned was removed"),
        "{err:#}"
    );
}

/// rewrites ONLY unstamped rows (never an owned one), bumps `version`, and
/// appends exactly one `memory.reowned` chain row naming the operator; a dry
/// run writes nothing.
#[test]
fn pg_reown_only_unowned_is_audited_and_never_touches_owned_rows() {
    let _p = posture(MODE_WARN);
    runtime().block_on(pg_reown_only_unowned_is_audited_and_never_touches_owned_rows_body());
}

/// Async body of `pg_reown_only_unowned_is_audited_and_never_touches_owned_rows` (an `async fn`, so the env gate sees a named call).
async fn pg_reown_only_unowned_is_audited_and_never_touches_owned_rows_body() {
    let Some(store) = live_pg().await else { return };
    let ns = ns();
    let unowned = seed(&store, &ns, "r-unowned", &json!({})).await;
    let owned = seed(&store, &ns, "r-owned", &json!({"agent_id": "ai:alice"})).await;
    let operator = CallerContext::for_admin("ai:reown-operator-3124");
    let audit = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM signed_events WHERE event_type = $1 AND agent_id = $2",
        )
        .bind(ai_memory::signed_events::event_types::MEMORY_REOWNED)
        .bind("ai:reown-operator-3124")
        .fetch_one(store.pool())
        .await
        .expect("audit count")
    };
    let before_audit = audit().await;
    let version_of = |id: String| {
        let pool = store.pool().clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT version FROM memories WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("version")
        }
    };
    let v0 = version_of(unowned.clone()).await;
    let dry = store
        .reown(
            &operator,
            Some(&ns),
            "ai:bob",
            ai_memory::storage::ReownSelect::OnlyUnowned,
            true,
        )
        .await
        .expect("dry run");
    assert_eq!(dry.matched, 1);
    assert_eq!(audit().await, before_audit, "a dry run writes no audit row");
    let live = store
        .reown(
            &operator,
            Some(&ns),
            "ai:bob",
            ai_memory::storage::ReownSelect::OnlyUnowned,
            false,
        )
        .await
        .expect("live run");
    assert_eq!(live.rewritten, 1);
    assert_eq!(
        audit().await,
        before_audit + 1,
        "one audit row per live run"
    );
    assert_eq!(version_of(unowned.clone()).await, v0 + 1);
    let agent_of = |id: String| {
        let pool = store.pool().clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT metadata->>'agent_id' FROM memories WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("owner")
        }
    };
    assert_eq!(agent_of(unowned).await.as_deref(), Some("ai:bob"));
    assert_eq!(
        agent_of(owned).await.as_deref(),
        Some("ai:alice"),
        "owned row untouched"
    );
}

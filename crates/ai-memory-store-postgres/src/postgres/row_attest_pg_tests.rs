// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! S3-P0-4 (`#10830`) live PostgreSQL tests for `row_attest_pg`: arming,
//! `ENABLE ORIGIN` per-table (`INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`) and
//! self-table (`row_attestations`) guard triggers, real `PostgresStore`
//! writes (`store`/`link`/`reclassify_memory_kind`/`delete_link`/`delete`),
//! out-of-DB PG seal advance & rollback detection, `verify_row_attestations`
//! Clean verdict, and replica tamper detection.

use super::row_attest_pg::{advance_pg_seal, pg_seal_path, read_pg_seal};
use super::{PostgresStore, dsn};
use ai_memory_core::models::{LifecycleState, Memory, MemoryKind, MemoryLink, MemoryLinkRelation};
use ai_memory_sal::row_attest::anchor::{AnchorLoad, TrustAnchor};
use ai_memory_sal::row_attest::seal_types::{SealRecord, SealState};
use ai_memory_sal::row_attest::{
    Outcome, STORE_ROW_TABLE, TABLE_RECALL_OBSERVATIONS, tables_for_postgres,
};
use ai_memory_sal::{CallerContext, MemoryStoreCore, UpdatePatch};
use chrono::Utc;
use ed25519_dalek::SigningKey;

/// S3-P0-4 (#10830) — live PostgreSQL end-to-end test:
/// 1. Unarmed store reports `is_row_attest_active() == false` and fails verification.
/// 2. Arming installs `ENABLE ORIGIN` per-table + self-table triggers, locks
///    tables in deterministic order, signs `FORMAT_VERSION = 2` cutovers across
///    all 23 PG attested tables, writes the out-of-DB PG seal, and verifies `Clean`.
/// 3. Direct unattested `INSERT`, `TRUNCATE memories`, `TRUNCATE row_attestations`,
///    and `DELETE FROM row_attestations WHERE op = 'cutover'` are ALL REFUSED!
/// 4. Real `PostgresStore` writes (`store`, `link`, `reclassify_memory_kind`,
///    `delete_link`, `delete`) succeed on the armed store AND verify `Outcome::Clean`!
/// 5. Out-of-band replica tamper is caught as `Outcome::Defective`.
#[tokio::test]
async fn pg_row_attestations_arm_guard_write_and_verify_10830() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let schema = format!("ra10830_{}", uuid::Uuid::new_v4().simple());
    let admin_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(dsn::floored_connect_options(&url).expect("parse admin url"))
        .await
        .expect("admin rw pool");
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(&admin_pool)
        .await
        .expect("create isolated schema");
    let sep = if url.contains('?') { "&" } else { "?" };
    let scoped_url = format!("{url}{sep}options=-c%20search_path%3D{schema}%2Cpublic");
    let store = PostgresStore::connect(&scoped_url)
        .await
        .expect("connect scoped schema");

    assert!(
        !store.is_row_attest_active().await.expect("probe active"),
        "fresh PG store must report row_attest inactive before arming"
    );
    let scratch_base = std::env::var_os("TMPDIR").map_or_else(
        || {
            let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.local-runs/ra-pg-10830");
            let _ = std::fs::create_dir_all(&p);
            p
        },
        std::path::PathBuf::from,
    );
    let key_dir = tempfile::Builder::new()
        .prefix("pg-ra-keys-")
        .tempdir_in(&scratch_base)
        .expect("key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(key_dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let signing = SigningKey::from_bytes(&[77_u8; 32]);
    let agent_id = "ai:pg-attester-10830";
    std::fs::write(
        key_dir.path().join(format!("{agent_id}.pub")),
        signing.verifying_key().to_bytes(),
    )
    .expect("write pubkey");
    let anchor_load = TrustAnchor::load_dir(key_dir.path());
    let AnchorLoad::Anchored(ref anchor) = anchor_load else {
        panic!("expected anchored test key dir: {anchor_load:?}");
    };

    let pre_report = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify before arm");
    assert!(
        matches!(pre_report.outcome(), Outcome::Defective { .. }),
        "unarmed PG store must verify defective, got {:?}",
        pre_report.outcome()
    );

    store
        .arm_row_attestations(agent_id, &signing, anchor)
        .await
        .expect("arm PG row attestations");
    assert!(
        store.is_row_attest_active().await.expect("probe active"),
        "armed PG store must report row_attest active"
    );
    let counts = store
        .pg_signed_cutover_counts()
        .await
        .expect("cutover counts");
    assert_eq!(counts.len(), tables_for_postgres().len());
    let clean = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify armed");
    assert_eq!(clean.outcome(), Outcome::Clean, "{:?}", clean.defects);

    // Out-of-DB PG seal file must have been written inside the anchor directory.
    let store_id: String =
        sqlx::query_scalar("SELECT store_id FROM row_attestations WHERE table_name = $1 LIMIT 1")
            .bind(STORE_ROW_TABLE)
            .fetch_one(store.pool())
            .await
            .expect("read store_id");
    let seal_path = pg_seal_path(&anchor_load, &store_id).expect("seal path");
    assert!(
        matches!(read_pg_seal(&seal_path), SealState::Sealed(_)),
        "arming PG must write an out-of-DB anchored seal at {}",
        seal_path.display()
    );

    // 3. Direct unattested writes AND TRUNCATE AND cutover deletion MUST all be refused!
    let direct_err = sqlx::query(
        "INSERT INTO agent_api_keys (token_sha256, agent_id, bound_at) \
         VALUES ('deadbeef', 'ai:rogue', '2026-12-24T00:00:00Z')",
    )
    .execute(store.pool())
    .await
    .expect_err("direct unattested write on armed PG table must be refused");
    assert!(
        direct_err.to_string().contains("row attestation refused"),
        "expected trigger refusal, got: {direct_err}"
    );

    let trunc_mem_err = sqlx::query("TRUNCATE memories CASCADE")
        .execute(store.pool())
        .await
        .expect_err("TRUNCATE on armed PG table must be refused");
    assert!(
        trunc_mem_err
            .to_string()
            .contains("row attestation refused"),
        "expected TRUNCATE refusal on memories, got: {trunc_mem_err}"
    );

    let trunc_ra_err = sqlx::query("TRUNCATE row_attestations")
        .execute(store.pool())
        .await
        .expect_err("TRUNCATE on row_attestations must be refused");
    assert!(
        trunc_ra_err.to_string().contains("row attestation refused"),
        "expected TRUNCATE refusal on row_attestations, got: {trunc_ra_err}"
    );

    let del_cut_err = sqlx::query("DELETE FROM row_attestations WHERE op = 'cutover'")
        .execute(store.pool())
        .await
        .expect_err("DELETE signed cutover on row_attestations must be refused");
    assert!(
        del_cut_err.to_string().contains("row attestation refused"),
        "expected cutover delete refusal, got: {del_cut_err}"
    );

    // 4. Real PostgresStore writes (`store`, `link`, `reclassify`, `delete_link`, `delete`)
    //    succeed on the armed PG store and keep `verify_row_attestations` Clean!
    let ctx = CallerContext::for_admin(agent_id);
    let now = Utc::now().to_rfc3339();
    let mut m1 = Memory::default();
    m1.id = "pg-ra-m1".to_string();
    m1.namespace = "ns-pg-ra".to_string();
    m1.title = "pg-ra-title-1".to_string();
    m1.content = "attested pg memory 1".to_string();
    m1.created_at = now.clone();
    m1.updated_at = now.clone();
    let mut m2 = Memory::default();
    m2.id = "pg-ra-m2".to_string();
    m2.namespace = "ns-pg-ra".to_string();
    m2.title = "pg-ra-title-2".to_string();
    m2.content = "attested pg memory 2".to_string();
    m2.created_at = now.clone();
    m2.updated_at = now.clone();

    store.store(&ctx, &m1).await.expect("armed PG store m1");
    store.store(&ctx, &m2).await.expect("armed PG store m2");
    let link = MemoryLink {
        source_id: m1.id.clone(),
        target_id: m2.id.clone(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: now,
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    };
    store.link(&ctx, &link).await.expect("armed PG link");
    store
        .reclassify_memory_kind_inner(&ctx, &m1.id, MemoryKind::Decision)
        .await
        .expect("armed PG reclassify");
    let post_writes = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify after real PostgresStore writes");
    assert_eq!(
        post_writes.outcome(),
        Outcome::Clean,
        "{:?}",
        post_writes.defects
    );
    assert_eq!(post_writes.tables["memories"].verified, 2);
    assert_eq!(post_writes.tables["memory_links"].verified, 1);

    assert!(
        store
            .delete_link(&ctx, &m1.id, &m2.id)
            .await
            .expect("armed PG delete_link")
    );
    store
        .delete(&ctx, &m2.id)
        .await
        .expect("armed PG delete m2");
    let post_del = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify after delete_link + delete");
    assert_eq!(post_del.outcome(), Outcome::Clean, "{:?}", post_del.defects);
    assert_eq!(post_del.tables["memories"].verified, 1);
    assert_eq!(post_del.tables["memory_links"].verified, 0);
    assert_eq!(post_del.tables["forget_tombstones"].verified, 1);

    // 5. Out-of-band replica tamper MUST be caught as Outcome::Defective!
    let mut tamper_tx = store.pool().begin().await.expect("begin tamper tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tamper_tx)
        .await
        .expect("set replica");
    sqlx::query("UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = 'pg-ra-m1'")
        .execute(&mut *tamper_tx)
        .await
        .expect("tamper lifecycle_state");
    tamper_tx.commit().await.expect("commit tamper");

    let tampered = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify tampered");
    assert!(
        matches!(tampered.outcome(), Outcome::Defective { .. }),
        "tampered PG memories.lifecycle_state must verify defective, got {:?}",
        tampered.outcome()
    );

    store.pool().close().await;
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&admin_pool)
        .await;
    admin_pool.close().await;
}

/// R3-1 & R3-2 (#10830) — live PostgreSQL regression tests covering:
/// 1. `store.update(...)` (content + metadata + lifecycle patch touching both
///    `memories` and `archived_memories`) and `store.update_with_expected_version(...)`
///    on an armed PG store pass full `verify_row_attestations` (`Outcome::Clean`).
/// 2. `store.delete(...)` on a memory referenced by `recall_observations` via
///    both `memory_id` and `consumed_by_memory_id` (`ON DELETE CASCADE`) emits
///    delete attestations for every cascaded `recall_observations` row and
///    passes full `verify_row_attestations` (`Outcome::Clean`).
#[tokio::test]
async fn pg_update_and_delete_cascade_recall_observations_verify_clean_10830() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let schema = format!("ra10830_r3_{}", uuid::Uuid::new_v4().simple());
    let admin_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(dsn::floored_connect_options(&url).expect("parse admin url"))
        .await
        .expect("admin rw pool");
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(&admin_pool)
        .await
        .expect("create isolated schema");
    let sep = if url.contains('?') { "&" } else { "?" };
    let scoped_url = format!("{url}{sep}options=-c%20search_path%3D{schema}%2Cpublic");
    let store = PostgresStore::connect(&scoped_url)
        .await
        .expect("connect scoped schema");

    let scratch_base = std::env::var_os("TMPDIR").map_or_else(
        || {
            let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.local-runs/ra-pg-10830");
            let _ = std::fs::create_dir_all(&p);
            p
        },
        std::path::PathBuf::from,
    );
    let key_dir = tempfile::Builder::new()
        .prefix("pg-ra-r3-keys-")
        .tempdir_in(&scratch_base)
        .expect("key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(key_dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let signing = SigningKey::from_bytes(&[88_u8; 32]);
    let agent_id = "ai:pg-attester-r3-10830";
    std::fs::write(
        key_dir.path().join(format!("{agent_id}.pub")),
        signing.verifying_key().to_bytes(),
    )
    .expect("write pubkey");
    let anchor_load = TrustAnchor::load_dir(key_dir.path());
    let AnchorLoad::Anchored(ref anchor) = anchor_load else {
        panic!("expected anchored test key dir: {anchor_load:?}");
    };

    store
        .arm_row_attestations(agent_id, &signing, anchor)
        .await
        .expect("arm PG row attestations");

    let ctx = CallerContext::for_admin(agent_id);
    let now = Utc::now().to_rfc3339();
    let mut m1 = Memory::default();
    m1.id = "pg-ra-r3-m1".to_string();
    m1.namespace = "ns-pg-ra-r3".to_string();
    m1.title = "r3-title-1".to_string();
    m1.content = "initial content v1".to_string();
    m1.created_at = now.clone();
    m1.updated_at = now.clone();

    let mut m2 = Memory::default();
    m2.id = "pg-ra-r3-m2".to_string();
    m2.namespace = "ns-pg-ra-r3".to_string();
    m2.title = "r3-title-2".to_string();
    m2.content = "consumer memory".to_string();
    m2.created_at = now.clone();
    m2.updated_at = now;

    store.store(&ctx, &m1).await.expect("store m1");
    store.store(&ctx, &m2).await.expect("store m2");

    // 1. Exercise `store.update(...)` with content change (creates archived_memories + updates memories).
    store
        .update(
            &ctx,
            &m1.id,
            UpdatePatch {
                content: Some("updated content v2".to_string()),
                ..UpdatePatch::default()
            },
        )
        .await
        .expect("armed PG update v2");
    let after_u1 = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify after update v2");
    assert_eq!(after_u1.outcome(), Outcome::Clean, "{:?}", after_u1.defects);
    assert_eq!(after_u1.tables["memories"].verified, 2);
    assert_eq!(after_u1.tables["archived_memories"].verified, 1);

    // 2. Exercise a second `store.update(...)` (replaces existing archived_memories + updates memories)
    //    followed by `update_with_expected_version(...)` (If-Match + lifecycle transition).
    store
        .update(
            &ctx,
            &m1.id,
            UpdatePatch {
                content: Some("updated content v3".to_string()),
                ..UpdatePatch::default()
            },
        )
        .await
        .expect("armed PG update v3");
    let new_ver = store
        .update_with_expected_version(
            &ctx,
            &m1.id,
            UpdatePatch {
                content: Some("updated content v4".to_string()),
                lifecycle_state: Some(LifecycleState::Active),
                ..UpdatePatch::default()
            },
            Some(3),
        )
        .await
        .expect("armed PG update_with_expected_version v4");
    assert!(new_ver >= 4);
    let after_u2 = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify after update_with_expected_version");
    assert_eq!(after_u2.outcome(), Outcome::Clean, "{:?}", after_u2.defects);
    assert_eq!(after_u2.tables["memories"].verified, 2);
    assert_eq!(after_u2.tables["archived_memories"].verified, 1);

    // 3. Insert attested `recall_observations` rows referencing both `m1` (as memory_id)
    //    and `m2` (as consumed_by_memory_id), then delete `m2` and `m1` via `store.delete`.
    let rt = store.row_attest_runtime().expect("armed runtime");
    let mut tx = store.pool().begin().await.expect("begin obs tx");
    PostgresStore::mark_tx_row_attest_armed(&mut tx)
        .await
        .expect("arm obs tx");
    sqlx::query(
        "INSERT INTO recall_observations \
         (recall_id, memory_id, retriever, rank, score, consumed, consumed_by_memory_id) \
         VALUES ('rec-1', $1, 'fts', 1, 0.9, TRUE, $2), \
                ('rec-2', $1, 'fts', 2, 0.7, FALSE, NULL)",
    )
    .bind(&m1.id)
    .bind(&m2.id)
    .execute(&mut *tx)
    .await
    .expect("insert recall_observations");
    for rec_id in ["rec-1", "rec-2"] {
        let cells = super::row_attest_pg::read_pg_row_by_text_pk_in_tx(
            &mut tx,
            TABLE_RECALL_OBSERVATIONS,
            &[rec_id, &m1.id],
        )
        .await
        .expect("read obs row")
        .expect("obs row present");
        PostgresStore::attest_pg_row_upsert_in_tx(
            &rt,
            &mut tx,
            TABLE_RECALL_OBSERVATIONS,
            None,
            &cells,
        )
        .await
        .expect("attest obs insert");
    }
    tx.commit().await.expect("commit obs tx");

    let after_obs = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify with recall_observations");
    assert_eq!(
        after_obs.outcome(),
        Outcome::Clean,
        "{:?}",
        after_obs.defects
    );
    assert_eq!(after_obs.tables[TABLE_RECALL_OBSERVATIONS].verified, 2);

    // Deleting `m2` cascades rec-1 via `consumed_by_memory_id`.
    store.delete(&ctx, &m2.id).await.expect("delete m2");
    let after_del_m2 = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify after delete m2 (consumed_by_memory_id cascade)");
    assert_eq!(
        after_del_m2.outcome(),
        Outcome::Clean,
        "{:?}",
        after_del_m2.defects
    );
    assert_eq!(after_del_m2.tables[TABLE_RECALL_OBSERVATIONS].verified, 1);

    // Deleting `m1` cascades rec-2 via `memory_id`.
    store.delete(&ctx, &m1.id).await.expect("delete m1");
    let after_del_m1 = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify after delete m1 (memory_id cascade)");
    assert_eq!(
        after_del_m1.outcome(),
        Outcome::Clean,
        "{:?}",
        after_del_m1.defects
    );
    assert_eq!(after_del_m1.tables[TABLE_RECALL_OBSERVATIONS].verified, 0);
    assert_eq!(after_del_m1.tables["memories"].verified, 0);

    store.pool().close().await;
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&admin_pool)
        .await;
    admin_pool.close().await;
}

/// R3-5 (#10830) — `advance_pg_seal` locks `<seal>.lock` with `0600`
/// `O_NOFOLLOW | O_CLOEXEC`, checks the anchor directory chain, preserves
/// monotonic marks, and refuses a planted symlink or world-writable directory.
#[cfg(unix)]
#[test]
fn pg_seal_advance_locks_checks_chain_and_refuses_symlink_10830() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;

    let scratch_base = std::env::var_os("TMPDIR").map_or_else(
        || {
            let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.local-runs/ra-pg-10830");
            let _ = std::fs::create_dir_all(&p);
            p
        },
        std::path::PathBuf::from,
    );
    let anchor_dir = tempfile::Builder::new()
        .prefix("pg-seal-r3-")
        .tempdir_in(&scratch_base)
        .expect("anchor dir");
    std::fs::set_permissions(anchor_dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 anchor");

    let seal_path = anchor_dir.path().join(".row-attest-seals").join("pg-test");
    let rec1 = SealRecord {
        high_water: 10,
        heads: BTreeMap::from([("memories".to_string(), 3)]),
    };
    advance_pg_seal(&seal_path, &rec1).expect("first seal advance");

    let lock_path = anchor_dir
        .path()
        .join(".row-attest-seals")
        .join("pg-test.lock");
    let lock_meta = std::fs::symlink_metadata(&lock_path).expect("lock metadata");
    assert!(lock_meta.file_type().is_file());
    assert_eq!(lock_meta.permissions().mode() & 0o777, 0o600);

    // Lower record must not regress the stored marks.
    let lower = SealRecord {
        high_water: 2,
        heads: BTreeMap::from([("memories".to_string(), 1)]),
    };
    advance_pg_seal(&seal_path, &lower).expect("idempotent lower advance");
    assert_eq!(read_pg_seal(&seal_path), SealState::Sealed(rec1));

    // Planted symlink at `<seal>.lock` MUST be refused.
    let outside = anchor_dir.path().join("outside-target");
    std::fs::write(&outside, b"sentinel").expect("outside");
    std::fs::remove_file(&lock_path).expect("remove lock");
    std::os::unix::fs::symlink(&outside, &lock_path).expect("symlink lock");
    let higher = SealRecord {
        high_water: 20,
        heads: BTreeMap::from([("memories".to_string(), 5)]),
    };
    let sym_err = advance_pg_seal(&seal_path, &higher).expect_err("symlink lock must refuse");
    assert!(
        sym_err.to_string().contains("ATTESTATION_FAILED"),
        "expected refusal, got: {sym_err}"
    );
    assert_eq!(
        std::fs::read(&outside).expect("outside intact"),
        b"sentinel"
    );

    // Group-writable anchor directory MUST be refused by `enforce_key_path_chain_secure`.
    std::fs::remove_file(&lock_path).expect("remove symlink");
    std::fs::set_permissions(anchor_dir.path(), std::fs::Permissions::from_mode(0o770))
        .expect("chmod 0770");
    let perm_err =
        advance_pg_seal(&seal_path, &higher).expect_err("group-writable anchor must refuse");
    assert!(
        perm_err.to_string().contains("ATTESTATION_FAILED"),
        "expected refusal on lax perms, got: {perm_err}"
    );
    // Restore 0700 so TempDir cleanup is tidy.
    let _ = std::fs::set_permissions(anchor_dir.path(), std::fs::Permissions::from_mode(0o700));
}

/// #10830 (`S3-P0-4`) — live PostgreSQL full-surface regression test proving:
/// 1. Zero-row `UPDATE`/`DELETE` statements on armed tables do NOT false-fire
///    the `FOR EACH ROW` trigger (including `revoke_agent_api_key` on an agent
///    with 0 keys, 0-row `UPDATE archived_memories`, 0-row `DELETE FROM leases`).
/// 2. Production writes across ALL remaining attested PostgreSQL tables
///    (`agent_api_keys`, `memories`, `recall_observations`, `actions`,
///    `action_edges`, `leases`, `offloaded_blobs`, `entity_aliases`,
///    `agent_quotas`, `pending_actions`, `subscription_dlq`, `namespace_meta`,
///    `memory_transcripts`, `memory_transcript_links`, `archived_memories`,
///    `forget_tombstones`) all succeed on an armed store AND verify
///    `Outcome::Clean`.
/// 3. Raw unattested SQL `INSERT`, `UPDATE`, `DELETE`, and `TRUNCATE` on armed
///    tables ALL still fail closed with `row attestation refused`.
#[tokio::test]
#[ignore = "requires live PostgreSQL via AI_MEMORY_TEST_POSTGRES_URL"]
async fn pg_row_attestations_all_tables_and_zero_row_guard_10830() {
    use ai_memory_core::models::{Action, ActionState, EdgeType};
    use ai_memory_sal::{
        GovernedAction, MemoryStoreCognition, MemoryStoreCoordination, MemoryStoreGovernance,
        MemoryStoreIdentity, MemoryStoreIntrospectionKg, MemoryStoreOffload, OffloadPutRequest,
    };

    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let schema = format!("ra10830_full_{}", uuid::Uuid::new_v4().simple());
    let admin_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect_with(dsn::floored_connect_options(&url).expect("parse admin url"))
        .await
        .expect("admin rw pool");
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(&admin_pool)
        .await
        .expect("create isolated schema");
    let sep = if url.contains('?') { "&" } else { "?" };
    let scoped_url = format!("{url}{sep}options=-c%20search_path%3D{schema}%2Cpublic");
    let store = PostgresStore::connect(&scoped_url)
        .await
        .expect("connect scoped schema");

    let scratch_base = std::env::var_os("TMPDIR").map_or_else(
        || {
            let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../.local-runs/ra-pg-10830");
            let _ = std::fs::create_dir_all(&p);
            p
        },
        std::path::PathBuf::from,
    );
    let key_dir = tempfile::Builder::new()
        .prefix("pg-ra-full-keys-")
        .tempdir_in(&scratch_base)
        .expect("key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(key_dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    let signing = SigningKey::from_bytes(&[99_u8; 32]);
    let agent_id = "ai:pg-attester-full-10830";
    std::fs::write(
        key_dir.path().join(format!("{agent_id}.pub")),
        signing.verifying_key().to_bytes(),
    )
    .expect("write pubkey");
    let anchor_load = TrustAnchor::load_dir(key_dir.path());
    let AnchorLoad::Anchored(ref anchor) = anchor_load else {
        panic!("expected anchored test key dir: {anchor_load:?}");
    };

    store
        .arm_row_attestations(agent_id, &signing, anchor)
        .await
        .expect("arm PG row attestations");

    let ctx = CallerContext::for_admin(agent_id);
    let now_dt = Utc::now();
    let now = now_dt.to_rfc3339();
    let now_ts = now_dt.timestamp();

    // 1. Zero-row UPDATE / DELETE on armed tables MUST NOT false-fire!
    let zero_upd =
        sqlx::query("UPDATE archived_memories SET archive_reason = 'noop' WHERE id = 'missing-id'")
            .execute(store.pool())
            .await
            .expect("0-row UPDATE on armed table must not false-fire");
    assert_eq!(zero_upd.rows_affected(), 0);
    let zero_del = sqlx::query("DELETE FROM leases WHERE expires_at <= 0")
        .execute(store.pool())
        .await
        .expect("0-row DELETE on armed table must not false-fire");
    assert_eq!(zero_del.rows_affected(), 0);
    let zero_revoke = store
        .revoke_agent_api_key(&ctx, "ai:no-such-key-holder")
        .await
        .expect("revoke_agent_api_key with 0 keys must succeed on armed store");
    assert_eq!(zero_revoke, 0);

    // 2. Exercise production writes across all remaining attested PG tables.
    let tok_hash = "a".repeat(64);
    let bound = store
        .bind_agent_api_key(&ctx, agent_id, &tok_hash)
        .await
        .expect("armed bind_agent_api_key");
    assert_eq!(bound, ai_memory_sal::sal_types::BindApiKeyOutcome::Bound);
    let revoked = store
        .revoke_agent_api_key(&ctx, agent_id)
        .await
        .expect("armed revoke_agent_api_key");
    assert_eq!(revoked, 1);

    // Store two memories (one for standard binding + recall/transcript, one for forget).
    let mut m_std = Memory::default();
    m_std.id = "pg-ra-full-std".to_string();
    m_std.namespace = "ns-pg-full".to_string();
    m_std.title = "pg-ra-full-standard".to_string();
    m_std.content = "standard policy memory".to_string();
    m_std.created_at = now.clone();
    m_std.updated_at = now.clone();
    store.store(&ctx, &m_std).await.expect("store m_std");

    let mut m_forget = Memory::default();
    m_forget.id = "pg-ra-full-forget".to_string();
    m_forget.namespace = "ns-pg-forget".to_string();
    m_forget.title = "pg-ra-full-forget-title".to_string();
    m_forget.content = "forgettable memory body".to_string();
    m_forget.created_at = now.clone();
    m_forget.updated_at = now.clone();
    store.store(&ctx, &m_forget).await.expect("store m_forget");

    // Recall observations + fold.
    let rec_n = store
        .record_recall_observation(
            "rec-full-1",
            &[(m_std.id.clone(), "fts".to_string(), 1, 0.95)],
            Some(agent_id),
            Some("ns-pg-full"),
        )
        .await
        .expect("armed record_recall_observation");
    assert_eq!(rec_n, 1);
    let _ = store
        .fold_recall_accesses()
        .await
        .expect("armed fold_recall_accesses");

    // Actions + edges + leases (acquire, renew, release).
    let act1 = Action {
        id: "act-full-1".to_string(),
        namespace: "ns-pg-full".to_string(),
        kind: "task".to_string(),
        state: ActionState::Pending,
        title: "action one".to_string(),
        payload: serde_json::json!({"step": 1}),
        priority: 5,
        agent_id: Some(agent_id.to_string()),
        claimed_by: None,
        vector_clock: serde_json::json!({}),
        metadata: serde_json::json!({}),
        created_at: now_ts,
        updated_at: now_ts,
    };
    let act2 = Action {
        id: "act-full-2".to_string(),
        title: "action two".to_string(),
        ..act1.clone()
    };
    store
        .action_create(&ctx, &act1)
        .await
        .expect("armed action_create 1");
    store
        .action_create(&ctx, &act2)
        .await
        .expect("armed action_create 2");
    store
        .action_add_edge(&ctx, &act2.id, &act1.id, EdgeType::Requires, now_ts)
        .await
        .expect("armed action_add_edge");
    let _lease = store
        .lease_acquire(&ctx, &act1.id, agent_id, now_ts, now_ts + 300)
        .await
        .expect("armed lease_acquire");
    let _renewed = store
        .lease_renew(&ctx, &act1.id, agent_id, now_ts + 10, now_ts + 600)
        .await
        .expect("armed lease_renew");
    assert!(
        store
            .lease_release(&ctx, &act1.id, agent_id)
            .await
            .expect("armed lease_release")
    );

    // Offloaded blob.
    let raw_blob = "offloaded payload body for armed PG verification";
    let zstd_blob = zstd::stream::encode_all(raw_blob.as_bytes(), 3).expect("zstd encode");
    let sha_blob = {
        use sha2::{Digest as _, Sha256};
        hex::encode(Sha256::digest(raw_blob.as_bytes()))
    };
    store
        .offload_put(&OffloadPutRequest {
            namespace: "ns-pg-full".to_string(),
            content: raw_blob.to_string(),
            agent_id: agent_id.to_string(),
            ttl_seconds: Some(3600),
            max_blob_bytes: 1024 * 1024,
            signature_b64: String::new(),
            stored_at: now_ts,
            ref_id: "offload-full-1".to_string(),
            content_sha256: sha_blob,
            content_zstd: zstd_blob,
            audit_payload: b"offload-full-1".to_vec(),
        })
        .await
        .expect("armed offload_put");

    // Entity alias registration.
    let reg = store
        .entity_register(
            &ctx,
            "Canonical Entity",
            "ns-pg-full",
            &["alias-one".to_string()],
            &serde_json::json!({}),
            None,
        )
        .await
        .expect("armed entity_register");
    assert!(!reg.aliases.is_empty());

    // Agent quotas (ensure _global + per-ns rows).
    let _ = store
        .quota_status(agent_id)
        .await
        .expect("armed quota_status");
    let _ = store
        .quota_status_ns(agent_id, "ns-pg-quota")
        .await
        .expect("armed quota_status_ns");

    // Pending action.
    let pending_id = store
        .queue_pending_action(
            &ctx,
            GovernedAction::Store,
            "ns-pg-full",
            Some(&m_std.id),
            agent_id,
            &serde_json::json!({"op": "store"}),
        )
        .await
        .expect("armed queue_pending_action");
    assert!(!pending_id.is_empty());

    // Subscription DLQ.
    let dlq_ok = store
        .record_subscription_dlq(
            &ctx,
            "sub-full-1",
            "corr-full-1",
            "memory.stored",
            "{\"ok\":true}",
            1,
            "timeout",
            &now,
            &now,
        )
        .await
        .expect("armed record_subscription_dlq");
    assert!(dlq_ok);

    // Namespace standard binding.
    store
        .set_namespace_standard(&ctx, "ns-pg-full", &m_std.id, None)
        .await
        .expect("armed set_namespace_standard");

    // Transcript + transcript link.
    let transcript = store
        .store_transcript("ns-pg-full", "full transcript text")
        .await
        .expect("armed store_transcript");
    store
        .link_memory_transcript(&m_std.id, &transcript.id, Some(0), Some(10))
        .await
        .expect("armed link_memory_transcript");

    // Forget with archive=true (writes archived_memories + forget_tombstones + deletes memories).
    let forgotten = store
        .forget(&ctx, Some("ns-pg-forget"), None, None, true)
        .await
        .expect("armed forget");
    assert_eq!(forgotten, 1);

    // Full verification MUST return Outcome::Clean across ALL 23 PG tables!
    let report = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify armed full-surface PG store");
    assert_eq!(
        report.outcome(),
        Outcome::Clean,
        "expected Clean after full-surface PG writes, got defects: {:?}",
        report.defects
    );

    // 3. Raw unattested SQL INSERT, UPDATE, DELETE, and TRUNCATE MUST ALL FAIL CLOSED!
    let raw_ins = sqlx::query(
        "INSERT INTO agent_api_keys (token_sha256, agent_id, bound_at) \
         VALUES ('cafebabe', 'ai:rogue', '2026-12-27T00:00:00Z')",
    )
    .execute(store.pool())
    .await
    .expect_err("raw unattested INSERT must fail closed");
    assert!(
        raw_ins.to_string().contains("row attestation refused"),
        "expected refusal on raw INSERT, got: {raw_ins}"
    );

    let raw_upd = sqlx::query("UPDATE memories SET title = 'tampered' WHERE id = $1")
        .bind(&m_std.id)
        .execute(store.pool())
        .await
        .expect_err("raw unattested UPDATE must fail closed");
    assert!(
        raw_upd.to_string().contains("row attestation refused"),
        "expected refusal on raw UPDATE, got: {raw_upd}"
    );

    let raw_del = sqlx::query("DELETE FROM memories WHERE id = $1")
        .bind(&m_std.id)
        .execute(store.pool())
        .await
        .expect_err("raw unattested DELETE must fail closed");
    assert!(
        raw_del.to_string().contains("row attestation refused"),
        "expected refusal on raw DELETE, got: {raw_del}"
    );

    let raw_trunc = sqlx::query("TRUNCATE memories CASCADE")
        .execute(store.pool())
        .await
        .expect_err("raw unattested TRUNCATE must fail closed");
    assert!(
        raw_trunc.to_string().contains("row attestation refused"),
        "expected refusal on raw TRUNCATE, got: {raw_trunc}"
    );

    // Even TRUNCATE on an empty armed table (0 rows) MUST fail closed!
    let raw_trunc_empty = sqlx::query("TRUNCATE leases")
        .execute(store.pool())
        .await
        .expect_err("raw TRUNCATE on empty armed table must fail closed");
    assert!(
        raw_trunc_empty
            .to_string()
            .contains("row attestation refused"),
        "expected refusal on empty-table TRUNCATE, got: {raw_trunc_empty}"
    );

    // Verify Clean is preserved after all refused tamper attempts.
    let post_refusal = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify after refused tamper attempts");
    assert_eq!(
        post_refusal.outcome(),
        Outcome::Clean,
        "{:?}",
        post_refusal.defects
    );

    store.pool().close().await;
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&admin_pool)
        .await;
    admin_pool.close().await;
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! S3-P0-4 (`#10830`) live PostgreSQL tests for `row_attest_pg`: arming,
//! `ENABLE ORIGIN` write-guard trigger enforcement, transactional attested
//! writes, `verify_row_attestations` Clean verdict, and tamper detection.

use super::*;
use ai_memory_sal::row_attest::Outcome;

/// S3-P0-4 (#10830) — live PostgreSQL end-to-end test:
/// 1. Unarmed store reports `is_row_attest_active() == false` and fails verification.
/// 2. Arming installs `ENABLE ORIGIN` triggers + signed `FORMAT_VERSION = 2`
///    cutovers across all 23 PG attested tables, and `verify_row_attestations`
///    returns `Outcome::Clean`.
/// 3. Direct unattested SQL write on an armed table is REFUSED by the PG trigger!
/// 4. Attested write via `attest_pg_row_change_in_tx` succeeds AND verifies `Outcome::Clean`.
/// 5. Out-of-band replica tamper is caught as `Outcome::Defective`.
#[tokio::test]
async fn pg_row_attestations_arm_guard_write_and_verify_10830() {
    let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
        eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        return;
    };
    let schema = format!("ra10830_{}", uuid::Uuid::new_v4().simple());
    let admin = PostgresStore::connect_unmigrated(&url)
        .await
        .expect("admin connect");
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(admin.pool())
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

    let mut tx = store.pool().begin().await.expect("begin attested tx");
    PostgresStore::mark_tx_row_attest_armed(&mut tx)
        .await
        .expect("mark armed");
    sqlx::query(
        "INSERT INTO agent_api_keys (token_sha256, agent_id, bound_at) \
         VALUES ($1, $2, $3)",
    )
    .bind("cafe10830")
    .bind(agent_id)
    .bind("2026-12-24T00:00:00Z")
    .execute(&mut *tx)
    .await
    .expect("insert attested api key");
    PostgresStore::attest_pg_row_change_in_tx(
        &mut tx,
        agent_id,
        &signing,
        "agent_api_keys",
        Op::Insert,
        None,
        Some(&[
            Cell::Text("cafe10830".to_string()),
            Cell::Text(agent_id.to_string()),
            Cell::Text("2026-12-24T00:00:00Z".to_string()),
        ]),
    )
    .await
    .expect("attest api key insert");
    tx.commit().await.expect("commit attested tx");

    let post = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify post-write");
    assert_eq!(post.outcome(), Outcome::Clean, "{:?}", post.defects);
    assert_eq!(post.tables["agent_api_keys"].verified, 1);

    let mut tamper_tx = store.pool().begin().await.expect("begin tamper tx");
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tamper_tx)
        .await
        .expect("set replica");
    sqlx::query(
        "UPDATE agent_api_keys SET agent_id = 'ai:tampered' WHERE token_sha256 = 'cafe10830'",
    )
    .execute(&mut *tamper_tx)
    .await
    .expect("tamper row");
    tamper_tx.commit().await.expect("commit tamper");

    let tampered = store
        .verify_row_attestations(&anchor_load)
        .await
        .expect("verify tampered");
    assert!(
        matches!(tampered.outcome(), Outcome::Defective { .. }),
        "tampered PG row must verify defective, got {:?}",
        tampered.outcome()
    );

    store.pool().close().await;
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(admin.pool())
        .await;
    admin.pool().close().await;
}

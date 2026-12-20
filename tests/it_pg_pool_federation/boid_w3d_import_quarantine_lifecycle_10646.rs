// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Boids Epic Wave 3D (`G-16`, #10646):
//! 1. Portability import `--quarantine-unverified` / `quarantine_unverified: true`
//!    quarantines unverified (`attest_level != "agent_attested"`) rows with
//!    `metadata.quarantine_reason = "import_unverified"` while admitting validly
//!    Ed25519-signed rows as `open`, and strips untrusted inbound
//!    `contaminated`/`quarantined` overlays across SQLite, CLI, and PostgreSQL.
//! 2. Non-overlay federation lifecycle `can_federation_transition_to` validation
//!    holds local state on invalid backward/terminal regressions (`done -> *`,
//!    `abandoned -> *`, `active -> open`, `blocked -> open`) while permitting
//!    valid forward transitions and preserving `#3750` local-wins taint across
//!    Rust CRDT merge, SQLite, and PostgreSQL.

// consolidated: promoted inner attribute to parent module

use ai_memory::cli::CliOutput;
use ai_memory::cli::io::{ImportArgs, OnConflict, import_from_str};
use ai_memory::db;
use ai_memory::identity::attest;
use ai_memory::models::{LifecycleState, Memory, MemoryKind, Tier};
use ai_memory::portability::emit::{ExportEnvelope, SPEC_VERSION_V2};
use ai_memory::portability::import::{
    IMPORT_QUARANTINE_REASON_KEY, IMPORT_QUARANTINE_REASON_UNVERIFIED, ImportOptions,
    import_full_envelope,
};
use serde_json::json;
use std::collections::BTreeMap;

#[allow(unused_imports)]
use crate::common;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

const FIXTURE_ROOT: &str = ".local-runs/boid-w3d-10646";
const TEST_NAMESPACE: &str = "boid-w3d";
const AUTHOR: &str = "ai:alice-w3d";
const CALLER: &str = "ai:operator-w3d";

fn scratch_dir(tag: &str) -> tempfile::TempDir {
    let root = std::env::current_dir().expect("cwd").join(FIXTURE_ROOT);
    std::fs::create_dir_all(&root).expect("create fixture root");
    tempfile::Builder::new()
        .prefix(&format!("{tag}-"))
        .tempdir_in(&root)
        .expect("tempdir under .local-runs")
}

fn envelope_with(memories: Vec<Memory>) -> ExportEnvelope {
    let count = memories.len();
    ExportEnvelope {
        spec_version: SPEC_VERSION_V2.to_string(),
        db_schema_version: 0,
        source: "boid-w3d-10646".into(),
        exported_at: "2026-07-20T00:00:00Z".into(),
        memories,
        links: Vec::new(),
        signed_events: Vec::new(),
        memory_revisions: Vec::new(),
        forget_tombstones: Vec::new(),
        agent_lineage: Vec::new(),
        model_attestations: Vec::new(),
        governance_rules: Vec::new(),
        trust_anchors: Vec::new(),
        archived_memories: Vec::new(),
        namespace_meta: Vec::new(),
        archived_memory_links: Vec::new(),
        memory_atom_columns: Vec::new(),
        portability_complete: false,
        conformance_level: "L1".into(),
        conformance_by_class: BTreeMap::new(),
        count,
    }
}

fn make_bundle_memory(id: &str, title: &str, author: &str) -> Memory {
    let now = attest::now_attestable_rfc3339();
    Memory {
        id: id.into(),
        tier: Tier::Mid,
        namespace: TEST_NAMESPACE.into(),
        title: title.into(),
        content: format!("content for {title}"),
        source: "system".into(),
        created_at: now.clone(),
        updated_at: now,
        expires_at: Some("2099-01-01T00:00:00Z".into()),
        memory_kind: MemoryKind::Observation,
        metadata: json!({ "agent_id": author }),
        ..Memory::default()
    }
}

fn sign_for_author(mut mem: Memory, kp: &ai_memory::identity::keypair::AgentKeypair) -> Memory {
    let sig = attest::sign_memory_write(kp, &mem, AUTHOR).expect("sign write");
    attest::persist_write_signature(&mut mem, &sig);
    mem
}

#[test]
fn v2_import_quarantine_unverified_isolates_unsigned_and_admits_signed_sqlite() {
    let _env = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("v2-quarantine");
    let db_path = dir.path().join("dest.db");
    let conn = db::open(&db_path).expect("open db");

    db::register_agent(&conn, AUTHOR, "ai:generic", &[]).expect("register author");
    let kp = ai_memory::identity::keypair::generate(AUTHOR).expect("keypair");
    db::bind_agent_pubkey_with_keypair(&conn, AUTHOR, &kp).expect("bind pubkey");

    let unsigned = make_bundle_memory("w3d-unsigned-1", "unsigned-claim", AUTHOR);
    let signed = sign_for_author(
        make_bundle_memory("w3d-signed-1", "signed-claim", AUTHOR),
        &kp,
    );

    let env = envelope_with(vec![unsigned, signed]);
    let opts = ImportOptions {
        trust_source: true,
        caller_agent_id: CALLER.into(),
        quarantine_unverified: true,
        ..ImportOptions::default()
    };
    let report = import_full_envelope(&conn, &env, &opts).expect("import v2");
    assert_eq!(report.memories, 2);
    assert_eq!(report.quarantined_unverified, 1);

    let row_unsigned = db::get_any(&conn, "w3d-unsigned-1")
        .expect("get_any unsigned")
        .expect("unsigned exists");
    assert_eq!(row_unsigned.lifecycle_state, LifecycleState::Quarantined);
    assert_eq!(
        row_unsigned.metadata[IMPORT_QUARANTINE_REASON_KEY],
        json!(IMPORT_QUARANTINE_REASON_UNVERIFIED)
    );

    let row_signed = db::get_any(&conn, "w3d-signed-1")
        .expect("get_any signed")
        .expect("signed exists");
    assert_eq!(row_signed.lifecycle_state, LifecycleState::Open);
    assert_eq!(row_signed.metadata["attest_level"], json!("agent_attested"));
    assert!(
        row_signed
            .metadata
            .get(IMPORT_QUARANTINE_REASON_KEY)
            .is_none()
    );
}

#[test]
fn v2_import_strips_untrusted_overlay_and_keeps_default_backward_compat_sqlite() {
    let _env = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("v2-overlay-strip");
    let db_path = dir.path().join("dest.db");
    let conn = db::open(&db_path).expect("open db");

    let mut forged_overlay = make_bundle_memory("w3d-overlay-1", "forged-taint", AUTHOR);
    forged_overlay.lifecycle_state = LifecycleState::Contaminated;
    forged_overlay.metadata = json!({
        "agent_id": AUTHOR,
        "contamination": { "prior_lifecycle_state": "open" },
    });

    let env = envelope_with(vec![forged_overlay]);
    let opts = ImportOptions {
        trust_source: false,
        caller_agent_id: CALLER.into(),
        quarantine_unverified: false,
        ..ImportOptions::default()
    };
    let report = import_full_envelope(&conn, &env, &opts).expect("import v2 default");
    assert_eq!(report.memories, 1);
    assert_eq!(report.quarantined_unverified, 0);

    let row = db::get_any(&conn, "w3d-overlay-1")
        .expect("get_any overlay")
        .expect("row exists");
    assert_eq!(
        row.lifecycle_state,
        LifecycleState::Open,
        "untrusted inbound contaminated overlay must be stripped to open"
    );
    assert!(
        row.metadata.get("contamination").is_none(),
        "untrusted inbound contamination marker must be stripped"
    );
}

#[test]
fn cli_import_quarantine_unverified_flag_quarantines_unsigned_v2_bundle() {
    let _env = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("cli-quarantine");
    let db_path = dir.path().join("cli.db");
    let unsigned = make_bundle_memory("w3d-cli-1", "cli-unsigned", AUTHOR);
    let env = envelope_with(vec![unsigned]);
    let payload = serde_json::to_string_pretty(&env).expect("serialize envelope");

    let args = ImportArgs {
        trust_source: false,
        store_url: None,
        on_conflict: OnConflict::Version,
        allow_dangling: false,
        quarantine_unverified: true,
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    {
        let mut out = CliOutput {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        let code = import_from_str(&payload, &db_path, &args, true, Some(CALLER), &mut out)
            .expect("import_from_str --quarantine-unverified");
        assert_eq!(code, 0);
    }

    let conn = db::open(&db_path).expect("reopen db");
    let row = db::get_any(&conn, "w3d-cli-1")
        .expect("get_any cli row")
        .expect("cli row exists");
    assert_eq!(row.lifecycle_state, LifecycleState::Quarantined);
    assert_eq!(
        row.metadata[IMPORT_QUARANTINE_REASON_KEY],
        json!(IMPORT_QUARANTINE_REASON_UNVERIFIED)
    );
}

#[test]
fn sqlite_federation_sql_rejects_invalid_non_overlay_lifecycle_transitions() {
    let _env = common::MultiEnvVarGuard::apply(&[]);
    let _ = key_dir_sandbox::pin();
    let dir = scratch_dir("sqlite-lifecycle");
    let db_path = dir.path().join("fed.db");
    let conn = db::open(&db_path).expect("open db");

    let cases = [
        // Forbidden backward / terminal regressions (must hold local even when remote is newer)
        (
            "done-to-open",
            LifecycleState::Done,
            LifecycleState::Open,
            LifecycleState::Done,
        ),
        (
            "done-to-active",
            LifecycleState::Done,
            LifecycleState::Active,
            LifecycleState::Done,
        ),
        (
            "abandoned-to-open",
            LifecycleState::Abandoned,
            LifecycleState::Open,
            LifecycleState::Abandoned,
        ),
        (
            "active-to-open",
            LifecycleState::Active,
            LifecycleState::Open,
            LifecycleState::Active,
        ),
        (
            "blocked-to-open",
            LifecycleState::Blocked,
            LifecycleState::Open,
            LifecycleState::Blocked,
        ),
        // Valid forward transitions (must adopt newer remote)
        (
            "open-to-active",
            LifecycleState::Open,
            LifecycleState::Active,
            LifecycleState::Active,
        ),
        (
            "open-to-done",
            LifecycleState::Open,
            LifecycleState::Done,
            LifecycleState::Done,
        ),
        (
            "active-to-done",
            LifecycleState::Active,
            LifecycleState::Done,
            LifecycleState::Done,
        ),
        (
            "blocked-to-done",
            LifecycleState::Blocked,
            LifecycleState::Done,
            LifecycleState::Done,
        ),
        // #3750 local-wins containment overlay still holds
        (
            "contaminated-to-open",
            LifecycleState::Contaminated,
            LifecycleState::Open,
            LifecycleState::Contaminated,
        ),
        (
            "quarantined-to-open",
            LifecycleState::Quarantined,
            LifecycleState::Open,
            LifecycleState::Quarantined,
        ),
    ];

    for (tag, initial, remote_state, expected) in cases {
        let mut local =
            make_bundle_memory(&format!("w3d-sq-{tag}"), &format!("title-{tag}"), AUTHOR);
        local.created_at = "2026-06-16T00:00:00+00:00".into();
        local.updated_at = "2026-06-16T00:00:00+00:00".into();
        local.lifecycle_state = initial;
        db::insert(&conn, &local).expect("insert local");

        let mut remote = local.clone();
        remote.updated_at = "2026-06-16T09:00:00+00:00".into();
        remote.lifecycle_state = remote_state;
        db::insert_if_newer(&conn, &remote).expect("insert_if_newer remote");

        let stored = db::get_any(&conn, &local.id)
            .expect("get_any")
            .expect("stored exists");
        assert_eq!(
            stored.lifecycle_state, expected,
            "SQLite federation SQL mismatch for {tag}: {initial:?} -> {remote_state:?}"
        );
    }
}

#[cfg(feature = "sal-postgres")]
mod pg {
    use super::{
        AUTHOR, CALLER, IMPORT_QUARANTINE_REASON_KEY, IMPORT_QUARANTINE_REASON_UNVERIFIED,
        make_bundle_memory,
    };
    use crate::common::{pg_barrier, pg_isolate};
    use ai_memory::models::LifecycleState;
    use ai_memory::store::postgres::PostgresStore;
    use ai_memory::store::{AdminImportRequest, CallerContext};
    use ai_memory::store::{
        MemoryStoreArchivePortability, MemoryStoreCore, MemoryStoreFederation, MemoryStoreIdentity,
    };
    use serde_json::json;

    const SCRATCH_PREFIX: &str = "boidw3d";
    const EXTENSIONS: &[&str] = &["age", "vector"];
    const EMBEDDING_DIM: u32 = 768;

    fn admin_url() -> Option<String> {
        let url = pg_isolate::isolated_url();
        if url.is_none() {
            assert_ne!(
                std::env::var("AI_MEMORY_TEST_PG_ISOLATE").ok().as_deref(),
                Some("1"),
                "AI_MEMORY_TEST_PG_ISOLATE=1 but no Postgres URL resolved"
            );
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
        }
        url
    }

    async fn scratch_pg(admin: &str) -> (pg_barrier::ScratchDb, PostgresStore) {
        let db = pg_barrier::ScratchDb::create(admin, SCRATCH_PREFIX)
            .await
            .expect("create scratch database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&db.url())
            .await
            .expect("connect scratch database");
        for ext in EXTENSIONS {
            sqlx::raw_sql(&format!("CREATE EXTENSION IF NOT EXISTS {ext}"))
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("CREATE EXTENSION {ext}: {e}"));
        }
        pool.close().await;
        let store = PostgresStore::connect_with_dim(&db.url(), EMBEDDING_DIM)
            .await
            .expect("connect store");
        (db, store)
    }

    #[test]
    fn pg_import_quarantine_unverified_and_federation_lifecycle_parity() {
        let _env = crate::common::MultiEnvVarGuard::apply(&[]);
        let Some(admin) = admin_url() else { return };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(async move {
                let (db, store) = scratch_pg(&admin).await;
                let admin_ctx = CallerContext::for_admin(CALLER);

                // 1. PG import_rows with quarantine_unverified: true
                // Enroll CALLER key via PoP so a row authored + signed by CALLER verifies to
                // agent_attested after restamp (import_rows restamps to caller).
                let now = chrono::Utc::now().to_rfc3339();
                let reg = ai_memory::models::AgentRegistration {
                    agent_id: CALLER.into(),
                    agent_type: "ai:generic".into(),
                    capabilities: Vec::new(),
                    registered_at: now.clone(),
                    last_seen_at: now,
                };
                store
                    .register_agent(&admin_ctx, &reg)
                    .await
                    .expect("register caller on PG");
                let kp = ai_memory::identity::keypair::generate(CALLER).expect("keypair");
                let pubkey_b64 = kp.public_base64();
                let proof = ai_memory::store::prove_possession_via_store(
                    &store,
                    &admin_ctx,
                    CALLER,
                    kp.private.as_ref().expect("generated private key"),
                )
                .await
                .expect("prove possession on PG");
                store
                    .bind_agent_pubkey(&admin_ctx, CALLER, &pubkey_b64, proof)
                    .await
                    .expect("bind caller pubkey on PG");

                let mut signed_row = make_bundle_memory("w3d-pg-signed", "pg-signed", CALLER);
                let sig = ai_memory::identity::attest::sign_memory_write(&kp, &signed_row, CALLER)
                    .expect("sign pg row");
                ai_memory::identity::attest::persist_write_signature(&mut signed_row, &sig);

                let unsigned_row = make_bundle_memory("w3d-pg-unsigned", "pg-unsigned", AUTHOR);
                let mut overlay_row =
                    make_bundle_memory("w3d-pg-overlay", "pg-forged-overlay", AUTHOR);
                overlay_row.lifecycle_state = LifecycleState::Contaminated;

                let outcome = store
                    .import_rows(
                        &admin_ctx,
                        AdminImportRequest {
                            caller: CALLER.into(),
                            memories: vec![signed_row, unsigned_row, overlay_row],
                            links: Vec::new(),
                            atom_entries: Vec::new(),
                            agent_lineage: Vec::new(),
                            signed_events: Vec::new(),
                            quarantine_unverified: true,
                        },
                    )
                    .await
                    .expect("pg import_rows");
                assert_eq!(outcome.imported, 3);
                assert_eq!(outcome.quarantined_unverified, 2);

                let got_signed = store
                    .get_any("w3d-pg-signed")
                    .await
                    .expect("get_any signed")
                    .expect("signed exists");
                assert_eq!(got_signed.lifecycle_state, LifecycleState::Open);
                assert_eq!(got_signed.metadata["attest_level"], json!("agent_attested"));

                let got_unsigned = store
                    .get_any("w3d-pg-unsigned")
                    .await
                    .expect("get_any unsigned")
                    .expect("unsigned exists");
                assert_eq!(got_unsigned.lifecycle_state, LifecycleState::Quarantined);
                assert_eq!(
                    got_unsigned.metadata[IMPORT_QUARANTINE_REASON_KEY],
                    json!(IMPORT_QUARANTINE_REASON_UNVERIFIED)
                );

                let got_overlay = store
                    .get_any("w3d-pg-overlay")
                    .await
                    .expect("get_any overlay")
                    .expect("overlay exists");
                assert_eq!(
                    got_overlay.lifecycle_state,
                    LifecycleState::Quarantined,
                    "untrusted contaminated overlay stripped, then unverified row quarantined"
                );

                // 2. PG federation apply_remote_memory lifecycle transition parity
                let cases = [
                    (
                        "done-to-open",
                        LifecycleState::Done,
                        LifecycleState::Open,
                        LifecycleState::Done,
                    ),
                    (
                        "abandoned-to-active",
                        LifecycleState::Abandoned,
                        LifecycleState::Active,
                        LifecycleState::Abandoned,
                    ),
                    (
                        "active-to-open",
                        LifecycleState::Active,
                        LifecycleState::Open,
                        LifecycleState::Active,
                    ),
                    (
                        "open-to-done",
                        LifecycleState::Open,
                        LifecycleState::Done,
                        LifecycleState::Done,
                    ),
                    (
                        "contaminated-to-open",
                        LifecycleState::Contaminated,
                        LifecycleState::Open,
                        LifecycleState::Contaminated,
                    ),
                ];
                for (tag, initial, remote_state, expected) in cases {
                    let mut local = make_bundle_memory(
                        &format!("w3d-pg-{tag}"),
                        &format!("pg-title-{tag}"),
                        CALLER,
                    );
                    local.created_at = "2026-06-16T00:00:00+00:00".into();
                    local.updated_at = "2026-06-16T00:00:00+00:00".into();
                    local.lifecycle_state = initial;
                    store
                        .store(&admin_ctx, &local)
                        .await
                        .expect("store local pg");

                    let mut remote = local.clone();
                    remote.updated_at = "2026-06-16T09:00:00+00:00".into();
                    remote.lifecycle_state = remote_state;
                    store
                        .apply_remote_memory(&admin_ctx, &remote)
                        .await
                        .expect("apply_remote_memory pg");

                    let stored = store
                        .get_any(&local.id)
                        .await
                        .expect("get_any pg")
                        .expect("stored pg exists");
                    assert_eq!(
                        stored.lifecycle_state, expected,
                        "PG federation SQL mismatch for {tag}: {initial:?} -> {remote_state:?}"
                    );
                }

                store.pool().close().await;
                drop(store);
                drop(db);
            });
    }
}

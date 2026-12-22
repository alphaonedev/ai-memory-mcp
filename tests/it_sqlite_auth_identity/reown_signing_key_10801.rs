// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10801` — explicit `--signing-key-file <PATH>` on `ai-memory reown` for
//! `#10040`-attested SQLite stores.
//!
//! Proves:
//! 1. Bare `reown` (no `--signing-key-file`) STILL fails closed on an armed
//!    `#10040` store (`REFUSE_NO_SIGNER`) and writes nothing.
//! 2. Lax permissions (`0644`) fail closed (`REFUSE_MODE`).
//! 3. Symlinked key path fails closed (`REFUSE_SYMLINK`).
//! 4. Wrong / mismatched signing key fails closed (`REFUSE_KEY_MISMATCH`) and
//!    writes nothing.
//! 5. Valid `0600` bound + anchored signing key:
//!    - `--dry-run` validates key + anchor and writes nothing;
//!    - live `--only-unowned` rewrites unstamped rows, records signed
//!      `row_attestations` `U` rows, appends `memory.reowned` to the verified
//!      `signed_events` hash chain, leaves `verify_sqlite_with` clean, AND
//!      reconciles the connection funnel so a subsequent bare `reown` STILL
//!      refuses with `REFUSE_NO_SIGNER`;
//!    - live `--take-owned --yes` rewrites owned rows and stays
//!      `verify_sqlite_with` clean.

#[allow(unused_imports)]
use crate::common;

use std::fs;
use std::path::{Path, PathBuf};

use ai_memory::cli::CliOutput;
use ai_memory::cli::reown::{ReownArgs, run as run_reown};
use ai_memory::db;
use ai_memory::identity::keypair::{self, AgentKeypair};
use ai_memory::models::Memory;
use ai_memory::storage::WriteTxn;
use ai_memory::storage::row_attest::sqlite::{BoundArmProof, REFUSE_NO_SIGNER, TxnArmed};
use tempfile::TempDir;

const NAMESPACE: &str = "migrate-10801";
const TARGET_OWNER: &str = "ai:bot-target";

struct ArmedFixture {
    #[cfg(unix)]
    root: TempDir,
    #[cfg(not(unix))]
    _root: TempDir,
    db_path: PathBuf,
    operator: String,
    key_file: PathBuf,
    unstamped_id: String,
    #[cfg(unix)]
    owned_id: String,
}

fn private_dir() -> TempDir {
    let mut b = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        b.permissions(fs::Permissions::from_mode(0o700));
    }
    b.tempdir().expect("create 0700 tempdir")
}

fn write_raw_key(path: &Path, key: &AgentKeypair, mode: u32) {
    let secret = key.private.as_ref().expect("private key bytes");
    fs::write(path, secret.to_bytes()).expect("write raw signing key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod key file");
    }
    #[cfg(not(unix))]
    let _ = mode;
}

fn make_mem(title: &str, metadata: serde_json::Value) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: NAMESPACE.to_string(),
        title: title.to_string(),
        content: format!("content {title}"),
        created_at: now.clone(),
        updated_at: now,
        metadata,
        ..Memory::default()
    }
}

fn setup_armed_store() -> ArmedFixture {
    // Use the shared process-wide keystore sandbox (isolates both key dir and
    // witness dir without touching host state or tripping #9730/#10421).
    let anchor_dir = crate::key_dir_sandbox::pin();
    let root = private_dir();
    let db_path = root.path().join("store.db");
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let operator = format!("ai:op-10801-{suffix}");
    let cold_id = format!("cold-10801-{suffix}");

    let op_key = keypair::generate(&operator).expect("operator key");
    keypair::save(&op_key, anchor_dir).expect("save operator key");
    let key_file = root.path().join("operator-raw.key");
    write_raw_key(&key_file, &op_key, 0o600);
    let cold = keypair::generate(&cold_id).expect("cold key");

    let conn = db::open(&db_path).expect("open db");
    db::register_agent(&conn, &operator, "ai:test", &[]).expect("register operator");
    db::enroll_lineage(&conn, &operator, &op_key, Some(&cold.public_base64())).expect("enroll");

    let (unstamped_id, owned_id) = {
        let txn = WriteTxn::begin(&conn).expect("begin arm tx");
        let proof =
            BoundArmProof::verify_in_tx(&txn, &operator, op_key.private.as_ref().expect("op priv"))
                .expect("verify proof");
        let armed = TxnArmed::arm_with_bound_proof(txn, proof).expect("arm store");
        let unstamped = make_mem("unstamped-row", serde_json::json!({}));
        let owned = make_mem("owned-row", serde_json::json!({ "agent_id": "ai:alice" }));
        let u_id = unstamped.id.clone();
        let o_id = owned.id.clone();
        ai_memory::storage::insert(armed.conn(), &unstamped).expect("insert unstamped");
        ai_memory::storage::insert(armed.conn(), &owned).expect("insert owned");
        armed
            .commit()
            .expect("commit")
            .into_result()
            .expect("clean commit");
        (u_id, o_id)
    };

    #[cfg(not(unix))]
    let _ = owned_id;

    ArmedFixture {
        #[cfg(unix)]
        root,
        #[cfg(not(unix))]
        _root: root,
        db_path,
        operator,
        key_file,
        unstamped_id,
        #[cfg(unix)]
        owned_id,
    }
}

fn base_args(signing_key_file: Option<PathBuf>) -> ReownArgs {
    ReownArgs {
        namespace: Some(NAMESPACE.to_string()),
        all_namespaces: false,
        to: TARGET_OWNER.to_string(),
        dry_run: false,
        claim_unowned: false,
        only_unowned: false,
        take_owned: false,
        yes: false,
        store_url: None,
        json: true,
        signing_key_file,
    }
}

fn run_capture(db_path: &Path, operator: &str, args: &ReownArgs) -> (anyhow::Result<i32>, String) {
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let res = {
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        run_reown(db_path, args, Some(operator), &mut out)
    };
    (res, String::from_utf8(out_buf).expect("utf-8 stdout"))
}

fn owner_of(db_path: &Path, id: &str) -> Option<String> {
    let conn = db::open(db_path).expect("open db");
    conn.query_row(
        "SELECT json_extract(metadata, '$.agent_id') FROM memories WHERE id = ?1",
        [id],
        |row| row.get(0),
    )
    .expect("read owner")
}

#[test]
fn bare_reown_still_refuses_on_armed_store_10801() {
    let fx = setup_armed_store();
    let (res, _) = run_capture(&fx.db_path, &fx.operator, &base_args(None));
    let err = format!("{:#}", res.expect_err("bare reown must fail closed"));
    assert!(
        err.contains(REFUSE_NO_SIGNER),
        "expected REFUSE_NO_SIGNER, got: {err}"
    );
    assert_eq!(owner_of(&fx.db_path, &fx.unstamped_id), None);
}

#[cfg(not(unix))]
#[test]
fn reown_signing_key_file_refuses_unsupported_platform_10801() {
    use ai_memory::identity::session_signer::REFUSE_UNSUPPORTED_PLATFORM;
    let fx = setup_armed_store();
    let (res, _) = run_capture(&fx.db_path, &fx.operator, &base_args(Some(fx.key_file)));
    let err = format!("{:#}", res.expect_err("non-unix key file must refuse"));
    assert!(
        err.contains(REFUSE_UNSUPPORTED_PLATFORM),
        "expected REFUSE_UNSUPPORTED_PLATFORM, got: {err}"
    );
}

#[cfg(unix)]
#[test]
fn reown_refuses_lax_perms_symlink_and_wrong_key_10801() {
    use ai_memory::identity::session_signer::{REFUSE_MODE, REFUSE_SYMLINK};
    use ai_memory::storage::row_attest::sqlite::REFUSE_KEY_MISMATCH;

    let fx = setup_armed_store();

    // Lax permissions (0644) refused before touching the store.
    let lax_path = fx.root.path().join("lax.key");
    let dummy = keypair::generate("ai:wrong").expect("wrong key");
    write_raw_key(&lax_path, &dummy, 0o644);
    let (res, _) = run_capture(&fx.db_path, &fx.operator, &base_args(Some(lax_path)));
    let err = format!("{:#}", res.expect_err("0644 key must be refused"));
    assert!(
        err.contains(REFUSE_MODE),
        "expected REFUSE_MODE, got: {err}"
    );

    // Symlink refused via O_NOFOLLOW.
    let sym_path = fx.root.path().join("sym.key");
    std::os::unix::fs::symlink(&fx.key_file, &sym_path).expect("symlink");
    let (res, _) = run_capture(&fx.db_path, &fx.operator, &base_args(Some(sym_path)));
    let err = format!("{:#}", res.expect_err("symlink key must be refused"));
    assert!(
        err.contains(REFUSE_SYMLINK),
        "expected REFUSE_SYMLINK, got: {err}"
    );

    // Wrong (unbound/mismatched) 0600 key refused with REFUSE_KEY_MISMATCH.
    let wrong_path = fx.root.path().join("wrong.key");
    write_raw_key(&wrong_path, &dummy, 0o600);
    let (res, _) = run_capture(&fx.db_path, &fx.operator, &base_args(Some(wrong_path)));
    let err = format!("{:#}", res.expect_err("mismatched key must be refused"));
    assert!(
        err.contains(REFUSE_KEY_MISMATCH),
        "expected REFUSE_KEY_MISMATCH, got: {err}"
    );
    assert_eq!(owner_of(&fx.db_path, &fx.unstamped_id), None);
}

#[cfg(unix)]
#[test]
fn reown_with_valid_signing_key_attests_rows_and_reconciles_funnel_10801() {
    use ai_memory::storage::row_attest::anchor::TrustAnchor;
    use ai_memory::storage::row_attest::sqlite::verify_sqlite_with;

    let fx = setup_armed_store();

    // Dry run validates key & anchor without writing.
    let mut dry = base_args(Some(fx.key_file.clone()));
    dry.dry_run = true;
    let (res, out) = run_capture(&fx.db_path, &fx.operator, &dry);
    assert_eq!(res.expect("dry-run"), 0);
    assert!(out.contains("\"matched\": 1"), "got: {out}");
    assert!(out.contains("\"rewritten\": 0"), "got: {out}");
    assert_eq!(owner_of(&fx.db_path, &fx.unstamped_id), None);

    // Live --only-unowned rewrites unstamped row with signed row_attestation + memory.reowned.
    let (res, out) = run_capture(
        &fx.db_path,
        &fx.operator,
        &base_args(Some(fx.key_file.clone())),
    );
    assert_eq!(res.expect("live reown"), 0);
    assert!(out.contains("\"rewritten\": 1"), "got: {out}");
    assert_eq!(
        owner_of(&fx.db_path, &fx.unstamped_id).as_deref(),
        Some(TARGET_OWNER)
    );
    assert_eq!(
        owner_of(&fx.db_path, &fx.owned_id).as_deref(),
        Some("ai:alice")
    );

    let conn = db::open(&fx.db_path).expect("reopen");
    let update_attest_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM row_attestations \
             WHERE table_name = 'memories' AND op = 'update' AND agent_id = ?1 \
             AND signature IS NOT NULL",
            [&fx.operator],
            |r| r.get(0),
        )
        .expect("count update attestations");
    assert_eq!(update_attest_count, 1);

    let reowned_event_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            [
                ai_memory::signed_events::event_types::MEMORY_REOWNED,
                fx.operator.as_str(),
            ],
            |r| r.get(0),
        )
        .expect("count memory.reowned events");
    assert_eq!(reowned_event_count, 1);
    let chain = ai_memory::signed_events::verify_chain(&conn, None, None).expect("verify_chain");
    assert!(chain.rows_checked >= 1, "expected checked signed_events");
    assert_eq!(chain.chain_break, None, "unexpected chain break");
    assert!(
        chain.signature_failures.is_empty(),
        "unexpected signature failures: {:?}",
        chain.signature_failures
    );

    let anchor = TrustAnchor::from_key_dir();
    let report = verify_sqlite_with(&conn, &anchor).expect("verify_sqlite_with");
    assert!(
        report.defects.is_empty(),
        "expected zero attestation defects after reown, got: {:?}",
        report.defects
    );

    // Bare reown targeting an existing row MUST STILL refuse after an attested
    // run (no global signer leak).
    let mut bare_take = base_args(None);
    bare_take.take_owned = true;
    bare_take.yes = true;
    let (res, _) = run_capture(&fx.db_path, &fx.operator, &bare_take);
    let err = format!("{:#}", res.expect_err("bare reown must still fail closed"));
    assert!(
        err.contains(REFUSE_NO_SIGNER),
        "expected REFUSE_NO_SIGNER after attested run, got: {err}"
    );

    // Live --take-owned --yes also attests owned row rewrites cleanly.
    let mut take = base_args(Some(fx.key_file));
    take.take_owned = true;
    take.yes = true;
    let (res, out) = run_capture(&fx.db_path, &fx.operator, &take);
    assert_eq!(res.expect("take-owned reown"), 0);
    assert!(out.contains("\"rewritten\": 2"), "got: {out}");
    assert_eq!(
        owner_of(&fx.db_path, &fx.owned_id).as_deref(),
        Some(TARGET_OWNER)
    );
    let report2 = verify_sqlite_with(&conn, &TrustAnchor::from_key_dir()).expect("verify #2");
    assert!(
        report2.defects.is_empty(),
        "expected zero attestation defects after take-owned, got: {:?}",
        report2.defects
    );
}

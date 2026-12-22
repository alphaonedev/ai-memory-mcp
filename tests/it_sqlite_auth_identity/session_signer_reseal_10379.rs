// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::identity::session_signer::reseal_10379_tests`
//! (#10749 Phase 3c): #10379 refusal branches of `reseal_with` and
//! `reseal_row_sync`.

use ai_memory::identity::attest;
use ai_memory::identity::keypair::AgentKeypair;
use ai_memory::identity::session_signer::test_support::{
    Resealed, SessionSigner, install_for_test, new_signer, reseal_with, signer_keypair,
};
use ai_memory::identity::session_signer::{
    MERGE_RESEAL_REFUSAL, MERGE_UNSEALED_PRIOR_REFUSAL, SEAL_REFUSAL_PREFIX, session_signer,
};
use ai_memory::identity::verify::AttestError;
use ai_memory::models::Memory;
use rusqlite::Connection;
use serde_json::{Value, json};

const AGENT_10379: &str = "reseal-agent-10379";
const OTHER_AGENT_10379: &str = "reseal-other-10379";
const UNCOVERED_AGENT_10379: &str = "reseal-uncovered-10379";
const NAMESPACE_10379: &str = "reseal-10379";
const TITLE_10379: &str = "reseal row 10379";
const BODY_10379: &str = "merged body 10379";
const SECRET_10379: &str = "sk-proj-AbCdEf0123456789AbCdEf0123";
const MISSING_ID_10379: &str = "00000000-0000-4000-8000-000000010379";
const AGENT_ATTESTED_10379: &str = "agent_attested";
const ATTEST_LEVEL_KEY_10379: &str = "attest_level";
const WRITE_SIGNATURE_KEY_10379: &str = "write_signature";
const REGISTRATION_NAMESPACE_10379: &str = "_agents";
const REGISTRATION_TITLE_10379: &str = "agent:reseal-agent-10379";
const PROJECTION_GUARD_TRIGGERS_10379: [&str; 1] = ["agent_pubkey_history_projection_guard_update"];
const TITLE_OWNED_10379: &str = "reseal owned row 10379";
const SEAL_BLOCK_MESSAGE_10379: &str = "seal blocked 10379";

const REASON_READ_FAILED_10379: &str = "merged row read failed";
const REASON_GONE_10379: &str = "the merged row is gone";
const REASON_NOT_OWNED_10379: &str = "the merged row is not owned by the session agent";
const REASON_UNSTABLE_10379: &str = "the merged row created_at is not storage-stable";
const REASON_REDACTED_10379: &str = "the merged row bytes differ from their redacted form";
const REASON_PUBLIC_ONLY_10379: &str = "signing failed";
const REASON_LOOKUP_FAILED_10379: &str = "bound key lookup failed";
const REASON_SEAL_BLOCKED_10379: &str = "persisting the seal failed";
const REASON_SEAL_ZERO_ROWS_10379: &str = "persisting the seal failed";

const UNSTABLE_CREATED_AT_10379: [&str; 5] = [
    "2026-09-01T12:00:00Z",
    "2026-09-01T14:00:00+02:00",
    "2026-09-01T12:00:00.123456789+00:00",
    "not-a-timestamp",
    "",
];

#[derive(Debug, Clone)]
enum Fault {
    MissingId,
    Quarantined,
    Owner(Option<Value>),
    CreatedAt(&'static str),
    Unbound,
    Unregistered,
    OtherKeyBound,
    BoundKey(Value),
    PublicOnly,
    LedgerDropped,
    SealBlocked,
    SealSkipped,
}

fn keypair_10379() -> AgentKeypair {
    ai_memory::identity::keypair::generate(AGENT_10379).expect("keypair")
}

fn signer_10379(keypair: AgentKeypair) -> SessionSigner {
    new_signer(AGENT_10379, keypair)
}

fn owner_metadata(owner: Option<&Value>) -> Value {
    owner.map_or_else(
        || json!({}),
        |owner| json!({ ai_memory::models::mcp_names::AGENT_ID: owner }),
    )
}

fn seed_row(conn: &Connection, owner: Option<&Value>) -> String {
    seed_titled(conn, owner, TITLE_10379)
}

fn seed_titled(conn: &Connection, owner: Option<&Value>, title: &str) -> String {
    let now = attest::now_attestable_rfc3339();
    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: NAMESPACE_10379.to_string(),
        title: title.to_string(),
        content: BODY_10379.to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: owner_metadata(owner),
        ..Memory::default()
    };
    ai_memory::db::insert(conn, &mem).expect("seed merged row")
}

fn open_bound(agent: &str, keypair: &AgentKeypair) -> Connection {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open in-memory db");
    ai_memory::db::register_agent(&conn, agent, "nhi", &[]).expect("register");
    ai_memory::db::bind_agent_pubkey_with_keypair(&conn, agent, keypair).expect("bind");
    conn
}

fn exec(conn: &Connection, sql: &str, params: &[&dyn rusqlite::ToSql]) {
    conn.execute(sql, params).expect(sql);
}

fn stored_seal(conn: &Connection, id: &str) -> (Option<String>, Option<String>) {
    conn.query_row(
        "SELECT json_extract(metadata, '$.attest_level'), json_extract(metadata, '$.write_signature') FROM memories WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .expect("read stored seal")
}

fn refusal_rows() -> Vec<(Fault, String)> {
    let required = format!(
        "agent attestation failed: {}",
        AttestError::AttestationRequired
    );
    let mut rows = vec![
        (Fault::MissingId, REASON_GONE_10379.to_string()),
        (Fault::Owner(None), REASON_NOT_OWNED_10379.to_string()),
        (
            Fault::Owner(Some(json!(OTHER_AGENT_10379))),
            REASON_NOT_OWNED_10379.to_string(),
        ),
        (
            Fault::Owner(Some(json!("RESEAL-AGENT-10379"))),
            REASON_NOT_OWNED_10379.to_string(),
        ),
        (
            Fault::Owner(Some(json!("reseal-agent-10379 "))),
            REASON_NOT_OWNED_10379.to_string(),
        ),
        (
            Fault::Owner(Some(json!(""))),
            REASON_NOT_OWNED_10379.to_string(),
        ),
        (
            Fault::Owner(Some(json!(10379))),
            REASON_NOT_OWNED_10379.to_string(),
        ),
        (
            Fault::Owner(Some(Value::Null)),
            REASON_NOT_OWNED_10379.to_string(),
        ),
        (
            Fault::Owner(Some(json!([AGENT_10379]))),
            REASON_NOT_OWNED_10379.to_string(),
        ),
    ];
    rows.extend(
        UNSTABLE_CREATED_AT_10379
            .iter()
            .map(|raw| (Fault::CreatedAt(raw), REASON_UNSTABLE_10379.to_string())),
    );
    rows.extend([
        (Fault::PublicOnly, REASON_PUBLIC_ONLY_10379.to_string()),
        (
            Fault::BoundKey(json!(10379)),
            REASON_LOOKUP_FAILED_10379.to_string(),
        ),
        (Fault::Unbound, required.clone()),
        (Fault::Unregistered, required),
        (
            Fault::OtherKeyBound,
            format!("agent attestation failed: {}", AttestError::Forged),
        ),
        (
            Fault::BoundKey(json!("not-a-key")),
            format!("agent attestation failed: {}", AttestError::BadBoundKey),
        ),
        (
            Fault::LedgerDropped,
            attest::ATTESTED_WRITE_LEDGER_UNAVAILABLE.to_string(),
        ),
        (Fault::SealBlocked, REASON_SEAL_BLOCKED_10379.to_string()),
        (Fault::SealSkipped, REASON_SEAL_ZERO_ROWS_10379.to_string()),
    ]);
    rows
}

fn arrange(fault: &Fault) -> (Connection, SessionSigner, String) {
    let keypair = keypair_10379();
    let conn = match fault {
        Fault::Unregistered => {
            ai_memory::db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
        }
        Fault::Unbound => {
            let conn =
                ai_memory::db::open(std::path::Path::new(":memory:")).expect("open in-memory db");
            ai_memory::db::register_agent(&conn, AGENT_10379, "nhi", &[]).expect("register");
            conn
        }
        Fault::OtherKeyBound => open_bound(AGENT_10379, &keypair_10379()),
        _ => open_bound(AGENT_10379, &keypair),
    };
    let owner = match fault {
        Fault::Owner(owner) => owner.clone(),
        _ => Some(json!(AGENT_10379)),
    };
    let id = seed_row(&conn, owner.as_ref());
    let signer = match fault {
        Fault::PublicOnly => signer_10379(AgentKeypair {
            agent_id: AGENT_10379.to_string(),
            public: keypair.public,
            private: None,
        }),
        _ => signer_10379(keypair),
    };
    match fault {
        Fault::MissingId => return (conn, signer, MISSING_ID_10379.to_string()),
        Fault::Quarantined => exec(
            &conn,
            "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = ?1",
            &[&id],
        ),
        Fault::CreatedAt(raw) => exec(
            &conn,
            "UPDATE memories SET created_at = ?1 WHERE id = ?2",
            &[raw, &id],
        ),
        Fault::BoundKey(value) => {
            for trigger in PROJECTION_GUARD_TRIGGERS_10379 {
                exec(&conn, &format!("DROP TRIGGER {trigger}"), &[]);
            }
            exec(
                &conn,
                "UPDATE memories SET metadata = json_set(metadata, '$.agent_pubkey', json(?1)) WHERE namespace = ?2 AND title = ?3",
                &[
                    &value.to_string(),
                    &REGISTRATION_NAMESPACE_10379,
                    &REGISTRATION_TITLE_10379,
                ],
            );
        }
        Fault::LedgerDropped => exec(&conn, "DROP TABLE attested_write_ledger", &[]),
        Fault::SealBlocked => exec(
            &conn,
            &format!(
                "CREATE TEMP TRIGGER seal_block_10379 BEFORE UPDATE OF metadata ON memories BEGIN SELECT RAISE(ABORT, '{SEAL_BLOCK_MESSAGE_10379}'); END"
            ),
            &[],
        ),
        Fault::SealSkipped => exec(
            &conn,
            "CREATE TEMP TRIGGER seal_skip_10379 BEFORE UPDATE OF metadata ON memories BEGIN SELECT RAISE(IGNORE); END",
            &[],
        ),
        Fault::Owner(_)
        | Fault::Unbound
        | Fault::Unregistered
        | Fault::OtherKeyBound
        | Fault::PublicOnly => {}
    }
    (conn, signer, id)
}

fn assert_sealed(conn: &Connection, id: &str, keypair: &AgentKeypair, agent: &str, what: &str) {
    use base64::Engine as _;
    let row = ai_memory::db::get(conn, id).expect("read").expect("row");
    assert_eq!(
        row.metadata[ATTEST_LEVEL_KEY_10379].as_str(),
        Some(AGENT_ATTESTED_10379),
        "{what}: attest_level"
    );
    let stored = row.metadata[WRITE_SIGNATURE_KEY_10379]
        .as_str()
        .expect("write_signature");
    let stored = base64::engine::general_purpose::STANDARD
        .decode(stored)
        .expect("base64 signature");
    let expected = attest::sign_memory_write(keypair, &row, agent).expect("re-sign stored row");
    assert_eq!(stored, expected, "{what}: signature over the stored row");
}

#[test]
fn reseal_with_refuses_each_fault_with_exact_reason_10379() {
    for (fault, expected) in refusal_rows() {
        let (conn, signer, id) = arrange(&fault);
        let got = ai_memory::storage::session_signer::reseal_with_sqlite(&conn, &id, &signer);
        assert_eq!(got, Err(expected), "{fault:?}");
        if let Err(ref msg) = got {
            for forbidden in [
                "no such table",
                SEAL_BLOCK_MESSAGE_10379,
                "0 rows",
                "AgentKeypair",
            ] {
                assert!(
                    !msg.contains(forbidden),
                    "{fault:?}: raw diagnostic `{forbidden}` leaked in `{msg}`"
                );
            }
        }
        if !matches!(fault, Fault::MissingId) {
            let (level, signature) = stored_seal(&conn, &id);
            assert_ne!(
                level.as_deref(),
                Some(AGENT_ATTESTED_10379),
                "{fault:?}: no seal persisted"
            );
            assert_eq!(signature, None, "{fault:?}: no signature persisted");
        }
    }
    let (q_conn, q_signer, q_id) = arrange(&Fault::Quarantined);
    assert_eq!(
        ai_memory::storage::session_signer::reseal_with_sqlite(&q_conn, &q_id, &q_signer),
        Ok(Resealed),
        "#10012: quarantined owned row reseals via get_any"
    );
}

#[test]
fn reseal_with_refuses_unreadable_store_10379() {
    let conn = Connection::open_in_memory().expect("bare connection");
    let got = ai_memory::storage::session_signer::reseal_with_sqlite(
        &conn,
        MISSING_ID_10379,
        &signer_10379(keypair_10379()),
    );
    assert_eq!(got, Err(REASON_READ_FAILED_10379.to_string()));
    if let Err(msg) = got {
        assert!(
            !msg.contains("no such table"),
            "raw SQLite text leaked: {msg}"
        );
    }
}

#[test]
fn reseal_with_seals_owned_row_and_admits_replay_10379() {
    let keypair = keypair_10379();
    let conn = open_bound(AGENT_10379, &keypair);
    let id = seed_row(&conn, Some(&json!(AGENT_10379)));
    let signer = signer_10379(keypair.clone());
    assert_eq!(
        ai_memory::storage::session_signer::reseal_with_sqlite(&conn, &id, &signer),
        Ok(Resealed),
        "first"
    );
    assert_sealed(&conn, &id, &keypair, AGENT_10379, "first");
    assert_eq!(
        ai_memory::storage::session_signer::reseal_with_sqlite(&conn, &id, &signer),
        Ok(Resealed),
        "replay"
    );
    assert_sealed(&conn, &id, &keypair, AGENT_10379, "replay");
}

#[test]
fn reseal_with_refuses_bytes_redaction_would_change_10379() {
    if crate::session_signer_sqlite::run_isolated_child_or_spawn(
        "session_signer_reseal_10379::reseal_with_refuses_bytes_redaction_would_change_10379",
    ) {
        return;
    }
    ai_memory::secret_screen::set_screen_mode(ai_memory::secret_screen::SecretScreenMode::Redact);
    let secret_tags = json!([SECRET_10379]).to_string();
    let secret_body = format!("{BODY_10379} {SECRET_10379}");
    let rows: [(&str, &str); 3] = [
        ("UPDATE memories SET title = ?1 WHERE id = ?2", SECRET_10379),
        (
            "UPDATE memories SET content = ?1 WHERE id = ?2",
            &secret_body,
        ),
        ("UPDATE memories SET tags = ?1 WHERE id = ?2", &secret_tags),
    ];
    for (sql, value) in rows {
        let keypair = keypair_10379();
        let conn = open_bound(AGENT_10379, &keypair);
        let id = seed_row(&conn, Some(&json!(AGENT_10379)));
        exec(&conn, sql, &[&value, &id]);
        let got = ai_memory::storage::session_signer::reseal_with_sqlite(
            &conn,
            &id,
            &signer_10379(keypair),
        );
        assert_eq!(got, Err(REASON_REDACTED_10379.to_string()), "{sql}");
        assert_eq!(stored_seal(&conn, &id).1, None, "{sql}: no signature");
    }
    let keypair = keypair_10379();
    let conn = open_bound(AGENT_10379, &keypair);
    let id = seed_row(&conn, Some(&json!(AGENT_10379)));
    assert_eq!(
        ai_memory::storage::session_signer::reseal_with_sqlite(
            &conn,
            &id,
            &signer_10379(keypair.clone())
        ),
        Ok(Resealed),
        "clean row under Redact"
    );
    assert_sealed(&conn, &id, &keypair, AGENT_10379, "clean row under Redact");
}

#[test]
fn reseal_row_sync_maps_refusals_and_seals_10379() {
    if crate::session_signer_sqlite::run_isolated_child_or_spawn(
        "session_signer_reseal_10379::reseal_row_sync_maps_refusals_and_seals_10379",
    ) {
        return;
    }
    let kp = keypair_10379();
    let anchor_dir =
        ai_memory::identity::session_signer::test_support::resolved_default_key_dir_path()
            .expect("child key dir");
    ai_memory::identity::keypair::save(&kp, &anchor_dir).expect("anchor keypair");
    let conn = open_bound(AGENT_10379, &kp);
    let installed = install_for_test(AGENT_10379, kp);
    assert_eq!(
        installed, AGENT_10379,
        "isolated child installs AGENT_10379"
    );
    let signer = session_signer().expect("installed signer");
    assert_eq!(signer.agent_id(), installed);
    assert_ne!(installed, UNCOVERED_AGENT_10379);
    assert_eq!(
        ai_memory::storage::session_signer::reseal_row_sync(
            &conn,
            MISSING_ID_10379,
            UNCOVERED_AGENT_10379
        ),
        Err(MERGE_RESEAL_REFUSAL.to_string()),
        "uncovered agent"
    );
    assert_eq!(
        ai_memory::storage::session_signer::reseal_row_sync(&conn, MISSING_ID_10379, installed),
        Err(format!("{SEAL_REFUSAL_PREFIX}: the written row is gone")),
        "covered agent, missing row"
    );
    let foreign = seed_row(&conn, Some(&json!(OTHER_AGENT_10379)));
    assert_eq!(
        ai_memory::storage::session_signer::reseal_row_sync(&conn, &foreign, installed),
        Err(MERGE_UNSEALED_PRIOR_REFUSAL.to_string()),
        "covered agent, foreign row"
    );
    let owned = seed_titled(&conn, Some(&json!(installed)), TITLE_OWNED_10379);
    assert_eq!(
        ai_memory::storage::session_signer::reseal_row_sync(&conn, &owned, installed),
        Err(MERGE_UNSEALED_PRIOR_REFUSAL.to_string()),
        "covered agent, unsealed owned row"
    );
    assert_eq!(
        ai_memory::storage::session_signer::reseal_with_sqlite(&conn, &owned, signer),
        Ok(Resealed),
        "seal owned row"
    );
    assert_eq!(
        ai_memory::storage::session_signer::reseal_row_sync(&conn, &owned, installed),
        Ok(Resealed)
    );
    assert_sealed(
        &conn,
        &owned,
        signer_keypair(signer),
        installed,
        "reseal_row_sync",
    );
}

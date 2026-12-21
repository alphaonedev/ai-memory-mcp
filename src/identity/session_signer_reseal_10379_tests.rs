// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10379 - every refusal branch of [`super::reseal_with`] (and of
//! [`super::reseal_row_sync`], which wraps it) is driven by a test that asserts
//! the exact reason, so a mutant that removes the branch turns that test red.
//!
//! Each table row builds a fresh in-memory database, seeds one merged row the
//! session agent owns, applies ONE fault and calls the real function. The
//! expected reasons are written out here, never derived from the code under
//! test. The branch that redaction would change runs in an isolated child,
//! because the secret-screen mode is a process-wide first-writer `OnceLock`.

use super::*;
use crate::identity::attest;
use crate::identity::keypair::AgentKeypair;
use crate::identity::verify::AttestError;
use crate::models::Memory;
use rusqlite::Connection;
use serde_json::{Value, json};

/// The session agent every table row signs for.
const AGENT_10379: &str = "reseal-agent-10379";
/// Another agent: owns rows the session agent must not re-seal.
const OTHER_AGENT_10379: &str = "reseal-other-10379";
/// An agent no installed signer covers.
const UNCOVERED_AGENT_10379: &str = "reseal-uncovered-10379";
const NAMESPACE_10379: &str = "reseal-10379";
const TITLE_10379: &str = "reseal row 10379";
const BODY_10379: &str = "merged body 10379";
/// A credential-shaped token the secret screen redacts.
const SECRET_10379: &str = "sk-proj-AbCdEf0123456789AbCdEf0123";
/// An id no row carries.
const MISSING_ID_10379: &str = "00000000-0000-4000-8000-000000010379";
const AGENT_ATTESTED_10379: &str = "agent_attested";
const ATTEST_LEVEL_KEY_10379: &str = "attest_level";
const WRITE_SIGNATURE_KEY_10379: &str = "write_signature";
/// Registration row of [`AGENT_10379`] (`_agents` / `agent:<id>`).
const REGISTRATION_NAMESPACE_10379: &str = "_agents";
const REGISTRATION_TITLE_10379: &str = "agent:reseal-agent-10379";
/// The schema triggers that keep the `_agents` projection equal to the key
/// history on update (migration 0086, which replaced the 0081 trigger).
const PROJECTION_GUARD_TRIGGERS_10379: [&str; 1] = ["agent_pubkey_history_projection_guard_update"];
/// Title of the owned row in the `reseal_row_sync` test; distinct from
/// [`TITLE_10379`] so the insert does not merge it into the foreign row.
const TITLE_OWNED_10379: &str = "reseal owned row 10379";
/// Temp-trigger message that blocks the seal write.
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

/// `created_at` renderings that are not byte-identical to their
/// storage-stable form (or not a timestamp at all).
const UNSTABLE_CREATED_AT_10379: [&str; 5] = [
    "2026-09-01T12:00:00Z",
    "2026-09-01T14:00:00+02:00",
    "2026-09-01T12:00:00.123456789+00:00",
    "not-a-timestamp",
    "",
];

/// The one fault a table row applies before calling `reseal_with`.
#[derive(Debug, Clone)]
enum Fault {
    /// The id names no row.
    MissingId,
    /// The row exists but its lifecycle state hides it from `db::get`.
    Quarantined,
    /// The row's `agent_id` metadata: `None` removes the key.
    Owner(Option<Value>),
    /// The stored `created_at`.
    CreatedAt(&'static str),
    /// The agent is registered but no key is bound.
    Unbound,
    /// The agent is not registered at all.
    Unregistered,
    /// A different key than the signer's is bound to the agent.
    OtherKeyBound,
    /// The registration's `agent_pubkey` is replaced by this JSON value.
    BoundKey(Value),
    /// The signer holds only the public half of its key.
    PublicOnly,
    /// The replay ledger table is gone.
    LedgerDropped,
    /// A temp trigger aborts the seal write.
    SealBlocked,
    /// A temp trigger silently skips the seal write (zero rows touched).
    SealSkipped,
}

fn keypair_10379() -> AgentKeypair {
    crate::identity::keypair::generate(AGENT_10379).expect("keypair")
}

fn signer_10379(keypair: AgentKeypair) -> SessionSigner {
    SessionSigner {
        agent_id: AGENT_10379.to_string(),
        keypair,
    }
}

fn owner_metadata(owner: Option<&Value>) -> Value {
    owner.map_or_else(
        || json!({}),
        |owner| json!({ crate::models::mcp_names::AGENT_ID: owner }),
    )
}

/// Seed one merged row owned by `owner` and return its id.
fn seed_row(conn: &Connection, owner: Option<&Value>) -> String {
    seed_titled(conn, owner, TITLE_10379)
}

/// [`seed_row`] with an explicit title.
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
    crate::db::insert(conn, &mem).expect("seed merged row")
}

/// A fresh database with `agent` registered and `keypair` bound.
fn open_bound(agent: &str, keypair: &AgentKeypair) -> Connection {
    let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open in-memory db");
    crate::db::register_agent(&conn, agent, "nhi", &[]).expect("register");
    crate::db::bind_agent_pubkey_with_keypair(&conn, agent, keypair).expect("bind");
    conn
}

fn exec(conn: &Connection, sql: &str, params: &[&dyn rusqlite::ToSql]) {
    conn.execute(sql, params).expect(sql);
}

/// The row's persisted `(attest_level, write_signature)`.
fn stored_seal(conn: &Connection, id: &str) -> (Option<String>, Option<String>) {
    conn.query_row(
        "SELECT json_extract(metadata, '$.attest_level'), json_extract(metadata, '$.write_signature') FROM memories WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .expect("read stored seal")
}

/// Every refusal row of `reseal_with`, with its exact expected reason.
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

/// Build the database for `fault`, apply it and return `(conn, signer, id)`.
fn arrange(fault: &Fault) -> (Connection, SessionSigner, String) {
    let keypair = keypair_10379();
    let conn = match fault {
        Fault::Unregistered => {
            crate::db::open(std::path::Path::new(":memory:")).expect("open in-memory db")
        }
        Fault::Unbound => {
            let conn =
                crate::db::open(std::path::Path::new(":memory:")).expect("open in-memory db");
            crate::db::register_agent(&conn, AGENT_10379, "nhi", &[]).expect("register");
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
            // A corrupt registration projection, as a store written before the
            // projection guards existed can hold: drop the guards on this
            // throwaway in-memory fixture so the corrupt value can be planted.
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

/// The row carries an `agent_attested` seal that is the session key's
/// signature over the row as stored.
fn assert_sealed(conn: &Connection, id: &str, keypair: &AgentKeypair, agent: &str, what: &str) {
    use base64::Engine as _;
    let row = crate::db::get(conn, id).expect("read").expect("row");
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

/// Every refusal branch of `reseal_with` refuses with its exact closed-vocabulary
/// reason, leaks zero raw DB/trigger diagnostics (#9953 F5), and persists no seal.
#[test]
fn reseal_with_refuses_each_fault_with_exact_reason_10379() {
    for (fault, expected) in refusal_rows() {
        let (conn, signer, id) = arrange(&fault);
        let got = reseal_with(&conn, &id, &signer, SessionAuthored(()));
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
    // #10012: quarantined rows are still readable via `db::get_any` and
    // reseal cleanly when owned by the session agent.
    let (q_conn, q_signer, q_id) = arrange(&Fault::Quarantined);
    assert_eq!(
        reseal_with(&q_conn, &q_id, &q_signer, SessionAuthored(())),
        Ok(Resealed),
        "#10012: quarantined owned row reseals via get_any"
    );
}

/// A row read failure refuses with the closed-vocabulary read refusal (no raw
/// SQLite table diagnostic leaked, #9953 F5), not as a missing row.
#[test]
fn reseal_with_refuses_unreadable_store_10379() {
    let conn = Connection::open_in_memory().expect("bare connection");
    let got = reseal_with(
        &conn,
        MISSING_ID_10379,
        &signer_10379(keypair_10379()),
        SessionAuthored(()),
    );
    assert_eq!(got, Err(REASON_READ_FAILED_10379.to_string()));
    if let Err(msg) = got {
        assert!(
            !msg.contains("no such table"),
            "raw SQLite text leaked: {msg}"
        );
    }
}

/// The control row: an owned, stable, clean row is re-sealed, and a second
/// re-seal of the same bytes (a ledger replay) is admitted.
#[test]
fn reseal_with_seals_owned_row_and_admits_replay_10379() {
    let keypair = keypair_10379();
    let conn = open_bound(AGENT_10379, &keypair);
    let id = seed_row(&conn, Some(&json!(AGENT_10379)));
    let signer = signer_10379(keypair.clone());
    assert_eq!(
        reseal_with(&conn, &id, &signer, SessionAuthored(())),
        Ok(Resealed),
        "first"
    );
    assert_sealed(&conn, &id, &keypair, AGENT_10379, "first");
    assert_eq!(
        reseal_with(&conn, &id, &signer, SessionAuthored(())),
        Ok(Resealed),
        "replay"
    );
    assert_sealed(&conn, &id, &keypair, AGENT_10379, "replay");
}

/// Stored bytes that redaction would change refuse (title, content and tags
/// each), so a signature is never minted over bytes other than the stored
/// ones; a clean row still re-seals under the same mode.
#[test]
fn reseal_with_refuses_bytes_redaction_would_change_10379() {
    if crate::config::run_env_isolated_child_or_spawn(
        "identity::session_signer::reseal_10379_tests::reseal_with_refuses_bytes_redaction_would_change_10379",
    ) {
        return;
    }
    crate::secret_screen::set_screen_mode(crate::secret_screen::SecretScreenMode::Redact);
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
        let got = reseal_with(&conn, &id, &signer_10379(keypair), SessionAuthored(()));
        assert_eq!(got, Err(REASON_REDACTED_10379.to_string()), "{sql}");
        assert_eq!(stored_seal(&conn, &id).1, None, "{sql}: no signature");
    }
    let keypair = keypair_10379();
    let conn = open_bound(AGENT_10379, &keypair);
    let id = seed_row(&conn, Some(&json!(AGENT_10379)));
    assert_eq!(
        reseal_with(
            &conn,
            &id,
            &signer_10379(keypair.clone()),
            SessionAuthored(())
        ),
        Ok(Resealed),
        "clean row under Redact"
    );
    assert_sealed(&conn, &id, &keypair, AGENT_10379, "clean row under Redact");
}

/// `reseal_row_sync`: an uncovered agent gets the merge refusal; a covered
/// one gets every `reseal_with` reason behind the seal prefix, and a clean
/// owned row re-seals. Runs in an isolated child process so the process-global
/// `SESSION_SIGNER` `OnceLock` never collides with sibling lib tests (#9953 F4).
#[test]
fn reseal_row_sync_maps_refusals_and_seals_10379() {
    if crate::config::run_env_isolated_child_or_spawn(
        "identity::session_signer::reseal_10379_tests::reseal_row_sync_maps_refusals_and_seals_10379",
    ) {
        return;
    }
    let kp = keypair_10379();
    // #10171: provision the agent's public key in the child's isolated
    // out-of-database trust anchor (empty key dir is now refused fail-closed).
    let anchor_dir =
        crate::identity::keypair::resolved_default_key_dir_path().expect("child key dir");
    crate::identity::keypair::save(&kp, &anchor_dir).expect("anchor keypair");
    // #10012: register and bind BEFORE installing the session signer, matching
    // stdio boot order (REFUSE_UNBOUND).
    let conn = open_bound(AGENT_10379, &kp);
    let installed = install_for_lib_test(AGENT_10379, kp);
    assert_eq!(
        installed, AGENT_10379,
        "isolated child installs AGENT_10379"
    );
    let signer = session_signer().expect("installed signer");
    assert_eq!(signer.agent_id(), installed);
    assert_ne!(installed, UNCOVERED_AGENT_10379);
    assert_eq!(
        reseal_row_sync(&conn, MISSING_ID_10379, UNCOVERED_AGENT_10379),
        Err(MERGE_RESEAL_REFUSAL.to_string()),
        "uncovered agent"
    );
    assert_eq!(
        reseal_row_sync(&conn, MISSING_ID_10379, installed),
        Err(format!("{SEAL_REFUSAL_PREFIX}: the written row is gone")),
        "covered agent, missing row"
    );
    let foreign = seed_row(&conn, Some(&json!(OTHER_AGENT_10379)));
    assert_eq!(
        reseal_row_sync(&conn, &foreign, installed),
        Err(MERGE_UNSEALED_PRIOR_REFUSAL.to_string()),
        "covered agent, foreign row"
    );
    let owned = seed_titled(&conn, Some(&json!(installed)), TITLE_OWNED_10379);
    assert_eq!(
        reseal_row_sync(&conn, &owned, installed),
        Err(MERGE_UNSEALED_PRIOR_REFUSAL.to_string()),
        "covered agent, unsealed owned row"
    );
    assert_eq!(
        reseal_with(&conn, &owned, signer, SessionAuthored(())),
        Ok(Resealed),
        "seal owned row"
    );
    assert_eq!(reseal_row_sync(&conn, &owned, installed), Ok(Resealed));
    assert_sealed(&conn, &owned, &signer.keypair, installed, "reseal_row_sync");
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::identity::session_signer::attested_10379_tests`
//! (#10749 Phase 3c): #10379 `require_attested` truth table and caller checks.

use ai_memory::identity::attest;
use ai_memory::identity::keypair::AgentKeypair;
use ai_memory::identity::session_signer::test_support::{
    Resealed, SealSiteForTest, SessionSigner, new_signer, require_attested, reseal_with_stamp,
    seal_with_stamp,
};
use ai_memory::identity::verify::AttestLevel;
use ai_memory::models::Memory;
use rusqlite::Connection;
use serde_json::json;

const AGENT_ATTESTED_10379: &str = "reseal-attested-10379";
const NAMESPACE_ATTESTED_10379: &str = "attested-10379";
const TITLE_ATTESTED_10379: &str = "attested row 10379";
const BODY_ATTESTED_10379: &str = "attested body 10379";
const CLAIMED_STAMP_10379: &str = "claimed";

const SEAL_REASON_10379: &str = "the signed write did not verify as agent_attested";
const RESEAL_REASON_10379: &str = "the re-signed row did not verify as agent_attested";

const ALL_LEVELS_10379: [AttestLevel; 2] = [AttestLevel::Claimed, AttestLevel::AgentAttested];
const ALL_SITES_10379: [SealSiteForTest; 2] = [SealSiteForTest::Seal, SealSiteForTest::Reseal];

const TABLE_10379: [(AttestLevel, SealSiteForTest, Result<(), &str>); 4] = [
    (AttestLevel::AgentAttested, SealSiteForTest::Seal, Ok(())),
    (AttestLevel::AgentAttested, SealSiteForTest::Reseal, Ok(())),
    (
        AttestLevel::Claimed,
        SealSiteForTest::Seal,
        Err(SEAL_REASON_10379),
    ),
    (
        AttestLevel::Claimed,
        SealSiteForTest::Reseal,
        Err(RESEAL_REASON_10379),
    ),
];

const fn level_is_listed(level: AttestLevel) -> bool {
    match level {
        AttestLevel::Claimed | AttestLevel::AgentAttested => true,
    }
}

const fn site_is_listed(site: SealSiteForTest) -> bool {
    match site {
        SealSiteForTest::Seal | SealSiteForTest::Reseal => true,
    }
}

#[test]
fn require_attested_table_covers_every_outcome_and_site_10379() {
    for level in ALL_LEVELS_10379 {
        assert!(level_is_listed(level));
        for site in ALL_SITES_10379 {
            assert!(site_is_listed(site));
            let rows = TABLE_10379
                .iter()
                .filter(|(l, s, _)| *l == level && *s == site)
                .count();
            assert_eq!(rows, 1, "exactly one table row for {level:?} at {site:?}");
        }
    }
    for (level, site, expected) in TABLE_10379 {
        assert_eq!(
            require_attested(level, site),
            expected,
            "{level:?} at {site:?}"
        );
    }
}

static STAMP_REQUIRE_SEEN_10379: std::sync::Mutex<Vec<bool>> = std::sync::Mutex::new(Vec::new());

fn stamp_claimed_10379(
    mem: &mut Memory,
    _agent_id: &str,
    _bound: Option<&str>,
    _signature: Option<&[u8]>,
    require: bool,
) -> anyhow::Result<AttestLevel> {
    STAMP_REQUIRE_SEEN_10379
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(require);
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert("attest_level".to_string(), json!(CLAIMED_STAMP_10379));
    }
    Ok(AttestLevel::Claimed)
}

fn keypair_attested_10379() -> AgentKeypair {
    ai_memory::identity::keypair::generate(AGENT_ATTESTED_10379).expect("keypair")
}

fn signer_attested_10379(keypair: AgentKeypair) -> SessionSigner {
    new_signer(AGENT_ATTESTED_10379, keypair)
}

fn open_bound_10379(keypair: &AgentKeypair) -> Connection {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open in-memory db");
    ai_memory::db::register_agent(&conn, AGENT_ATTESTED_10379, "nhi", &[]).expect("register");
    ai_memory::db::bind_agent_pubkey_with_keypair(&conn, AGENT_ATTESTED_10379, keypair)
        .expect("bind");
    conn
}

fn memory_10379() -> Memory {
    let now = attest::now_attestable_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: NAMESPACE_ATTESTED_10379.to_string(),
        title: TITLE_ATTESTED_10379.to_string(),
        content: BODY_ATTESTED_10379.to_string(),
        created_at: now.clone(),
        updated_at: now,
        metadata: json!({ ai_memory::models::mcp_names::AGENT_ID: AGENT_ATTESTED_10379 }),
        ..Memory::default()
    }
}

fn ledger_rows(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM attested_write_ledger", [], |r| {
        r.get(0)
    })
    .expect("count ledger rows")
}

fn stored_seal_10379(conn: &Connection, id: &str) -> (Option<String>, Option<String>) {
    conn.query_row(
        "SELECT json_extract(metadata, '$.attest_level'), json_extract(metadata, '$.write_signature') FROM memories WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .expect("read stored seal")
}

fn take_require_seen() -> Vec<bool> {
    std::mem::take(
        &mut *STAMP_REQUIRE_SEEN_10379
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

#[test]
fn seal_with_refuses_claimed_outcome_10379() {
    let _serial = SERIAL_10379
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let keypair = keypair_attested_10379();
    let conn = open_bound_10379(&keypair);
    let signer = signer_attested_10379(keypair);

    take_require_seen();
    let mut mem = memory_10379();
    let got = ai_memory::storage::session_signer::seal_with_stamp_sqlite(
        &conn,
        &mut mem,
        &signer,
        stamp_claimed_10379,
    );
    assert_eq!(got.err().as_deref(), Some(SEAL_REASON_10379));
    assert_eq!(
        take_require_seen(),
        [true],
        "the seal stamp step requires attestation"
    );
    assert_eq!(ledger_rows(&conn), 0, "a refused seal admits nothing");
    assert!(
        mem.metadata
            .get(ai_memory::models::field_names::WRITE_SIGNATURE)
            .is_none(),
        "a refused seal persists no signature"
    );

    let mut control = memory_10379();
    assert!(
        ai_memory::storage::session_signer::seal_with_stamp_sqlite(
            &conn,
            &mut control,
            &signer,
            attest::stamp_attestation
        )
        .is_ok(),
        "the real stamp step seals the same input"
    );
    assert_eq!(ledger_rows(&conn), 1);
}

#[test]
fn reseal_with_refuses_claimed_outcome_10379() {
    let _serial = SERIAL_10379
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let keypair = keypair_attested_10379();
    let conn = open_bound_10379(&keypair);
    let signer = signer_attested_10379(keypair);
    let id = ai_memory::db::insert(&conn, &memory_10379()).expect("seed row");

    take_require_seen();
    let got = ai_memory::storage::session_signer::reseal_with_stamp_sqlite(
        &conn,
        &id,
        &signer,
        stamp_claimed_10379,
    );
    assert_eq!(got.err().as_deref(), Some(RESEAL_REASON_10379));
    assert_eq!(
        take_require_seen(),
        [true],
        "the reseal stamp step requires attestation"
    );
    assert_eq!(ledger_rows(&conn), 0, "a refused reseal admits nothing");
    assert_eq!(
        stored_seal_10379(&conn, &id).1,
        None,
        "a refused reseal persists no signature"
    );

    assert_eq!(
        ai_memory::storage::session_signer::reseal_with_stamp_sqlite(
            &conn,
            &id,
            &signer,
            attest::stamp_attestation
        ),
        Ok(Resealed),
        "the real stamp step re-seals the same row"
    );
    assert_eq!(ledger_rows(&conn), 1);
}

static SERIAL_10379: std::sync::Mutex<()> = std::sync::Mutex::new(());

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10379 - the attestation outcome check of [`super::seal_with`] and
//! [`super::reseal_with`] is ONE pure function, [`super::require_attested`],
//! pinned over every [`AttestLevel`] variant at both sites.
//!
//! `attest_write` never returns `Claimed` when attestation is required, so no
//! real input reaches the refusal. Two layers prove it anyway:
//! 1. a table over every `(variant, site)` pair, with the expected result
//!    written out here (never derived from the code under test);
//! 2. both callers run with an injected stamp step that returns `Claimed`, so
//!    a caller that skips the check (or swaps the reasons) turns a test red.

use super::*;
use crate::identity::attest;
use crate::identity::keypair::AgentKeypair;
use crate::identity::verify::AttestLevel;
use crate::models::Memory;
use rusqlite::Connection;
use serde_json::json;

const AGENT_ATTESTED_10379: &str = "reseal-attested-10379";
const NAMESPACE_ATTESTED_10379: &str = "attested-10379";
const TITLE_ATTESTED_10379: &str = "attested row 10379";
const BODY_ATTESTED_10379: &str = "attested body 10379";
const CLAIMED_STAMP_10379: &str = "claimed";

/// The exact refusal of the seal site (written out, not read from the code).
const SEAL_REASON_10379: &str = "the signed write did not verify as agent_attested";
/// The exact refusal of the reseal site.
const RESEAL_REASON_10379: &str = "the re-signed row did not verify as agent_attested";

/// Every [`AttestLevel`] variant. [`level_is_listed`] has no wildcard arm, so
/// a new variant fails to compile until it is added here and to the table.
const ALL_LEVELS_10379: [AttestLevel; 2] = [AttestLevel::Claimed, AttestLevel::AgentAttested];
/// Every [`SealSite`] variant (same rule, [`site_is_listed`]).
const ALL_SITES_10379: [SealSite; 2] = [SealSite::Seal, SealSite::Reseal];

/// The full truth table: `(outcome, site, expected)`.
const TABLE_10379: [(AttestLevel, SealSite, Result<(), &str>); 4] = [
    (AttestLevel::AgentAttested, SealSite::Seal, Ok(())),
    (AttestLevel::AgentAttested, SealSite::Reseal, Ok(())),
    (AttestLevel::Claimed, SealSite::Seal, Err(SEAL_REASON_10379)),
    (
        AttestLevel::Claimed,
        SealSite::Reseal,
        Err(RESEAL_REASON_10379),
    ),
];

const fn level_is_listed(level: AttestLevel) -> bool {
    match level {
        AttestLevel::Claimed | AttestLevel::AgentAttested => true,
    }
}

const fn site_is_listed(site: SealSite) -> bool {
    match site {
        SealSite::Seal | SealSite::Reseal => true,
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

/// What the injected stamp step saw, so a test can pin `require = true`.
static STAMP_REQUIRE_SEEN_10379: std::sync::Mutex<Vec<bool>> = std::sync::Mutex::new(Vec::new());

/// A stamp step standing in for a future `attest_write` that answers
/// `Claimed` under `require = true`: it stamps `claimed` and returns it.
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
    crate::identity::keypair::generate(AGENT_ATTESTED_10379).expect("keypair")
}

fn signer_attested_10379(keypair: AgentKeypair) -> SessionSigner {
    SessionSigner {
        agent_id: AGENT_ATTESTED_10379.to_string(),
        keypair,
    }
}

fn open_bound_10379(keypair: &AgentKeypair) -> Connection {
    let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open in-memory db");
    crate::db::register_agent(&conn, AGENT_ATTESTED_10379, "nhi", &[]).expect("register");
    crate::db::bind_agent_pubkey_with_keypair(&conn, AGENT_ATTESTED_10379, keypair).expect("bind");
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
        metadata: json!({ crate::mcp::param_names::AGENT_ID: AGENT_ATTESTED_10379 }),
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

/// The seal site refuses a `Claimed` outcome with its own exact reason,
/// admits nothing to the replay ledger and persists no signature. The real
/// stamp step seals the same input, so the refusal is the outcome check.
#[test]
fn seal_with_refuses_claimed_outcome_10379() {
    attest::permissive_attestation_for_lib_tests();
    let _serial = SERIAL_10379
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let keypair = keypair_attested_10379();
    let conn = open_bound_10379(&keypair);
    let signer = signer_attested_10379(keypair);

    take_require_seen();
    let mut mem = memory_10379();
    let got = seal_with_stamp(&conn, &mut mem, &signer, stamp_claimed_10379);
    assert_eq!(got.err().as_deref(), Some(SEAL_REASON_10379));
    assert_eq!(
        take_require_seen(),
        [true],
        "the seal stamp step requires attestation"
    );
    assert_eq!(ledger_rows(&conn), 0, "a refused seal admits nothing");
    assert!(
        mem.metadata
            .get(crate::models::field_names::WRITE_SIGNATURE)
            .is_none(),
        "a refused seal persists no signature"
    );

    let mut control = memory_10379();
    assert!(
        seal_with_stamp(&conn, &mut control, &signer, attest::stamp_attestation).is_ok(),
        "the real stamp step seals the same input"
    );
    assert_eq!(ledger_rows(&conn), 1);
}

/// The reseal site refuses a `Claimed` outcome with its own exact reason,
/// admits nothing and leaves the stored row unsealed. The real stamp step
/// re-seals the same row.
#[test]
fn reseal_with_refuses_claimed_outcome_10379() {
    attest::permissive_attestation_for_lib_tests();
    let _serial = SERIAL_10379
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let keypair = keypair_attested_10379();
    let conn = open_bound_10379(&keypair);
    let signer = signer_attested_10379(keypair);
    let id = crate::db::insert(&conn, &memory_10379()).expect("seed row");

    take_require_seen();
    let got = reseal_with_stamp(&conn, &id, &signer, stamp_claimed_10379);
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
        reseal_with_stamp(&conn, &id, &signer, attest::stamp_attestation),
        Ok(Resealed),
        "the real stamp step re-seals the same row"
    );
    assert_eq!(ledger_rows(&conn), 1);
}

/// The two caller tests share [`STAMP_REQUIRE_SEEN_10379`].
static SERIAL_10379: std::sync::Mutex<()> = std::sync::Mutex::new(());

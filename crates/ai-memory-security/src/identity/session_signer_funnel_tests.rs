// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `identity::session_signer_funnel` covering all `SealDefect`,
//! `StoredSealCheck`, `classify_seal`, `decide_update`, `decide_insert`,
//! `with_ledger`, `read_row`, and SQLite TEMP trigger funnel branches.

use super::*;
use crate::identity::attest::{ReownKind, now_attestable_rfc3339, sign_memory_write};
use crate::identity::keypair::{AgentKeypair, generate};
use crate::identity::row_attest_anchor::{AnchorLoad, TrustAnchor, Unanchored};
use crate::identity::verify::AttestLevel;
use crate::models::{Memory, MemoryKind, Tier, field_names, mcp_names};
use base64::Engine as _;
use serde_json::json;

fn make_memory(id: &str, owner: Option<&str>, created_at: &str) -> Memory {
    let mut meta = serde_json::Map::new();
    if let Some(agent) = owner {
        meta.insert(mcp_names::AGENT_ID.to_string(), json!(agent));
    }
    Memory {
        id: id.to_string(),
        tier: Tier::Mid,
        namespace: "funnel-cov".to_string(),
        title: format!("title-{id}"),
        content: format!("content-{id}"),
        memory_kind: MemoryKind::Observation,
        created_at: created_at.to_string(),
        updated_at: created_at.to_string(),
        metadata: serde_json::Value::Object(meta),
        ..Memory::default()
    }
}

fn sign_row(mem: &mut Memory, kp: &AgentKeypair, agent_id: &str) {
    let sig = sign_memory_write(kp, mem, agent_id).expect("sign memory write");
    let obj = mem.metadata.as_object_mut().expect("metadata object");
    obj.insert(mcp_names::AGENT_ID.to_string(), json!(agent_id));
    obj.insert(
        field_names::ATTEST_LEVEL.to_string(),
        json!(AttestLevel::AgentAttested.as_str()),
    );
    obj.insert(
        field_names::WRITE_SIGNATURE.to_string(),
        json!(base64::engine::general_purpose::STANDARD.encode(sig)),
    );
}

fn make_signer(agent_id: &str, keypair: AgentKeypair) -> SessionSigner {
    SessionSigner {
        agent_id: agent_id.to_string(),
        keypair,
    }
}

fn setup_mem_db() -> rusqlite::Connection {
    let conn = crate::identity::owner_stamp::tests::open_test_in_memory_db();
    conn.execute_batch(
        "CREATE TABLE memories (
            id TEXT PRIMARY KEY,
            namespace TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            memory_kind TEXT NOT NULL,
            created_at TEXT NOT NULL,
            metadata TEXT NOT NULL
        );
        CREATE TABLE archived_memories (
            id TEXT PRIMARY KEY
        );",
    )
    .expect("create schema");
    conn
}

fn insert_mem_row(conn: &rusqlite::Connection, mem: &Memory) {
    conn.execute(
        "INSERT INTO memories (id, namespace, title, content, memory_kind, created_at, metadata) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![
            mem.id,
            mem.namespace,
            mem.title,
            mem.content,
            mem.memory_kind.as_str(),
            mem.created_at,
            mem.metadata.to_string(),
        ],
    )
    .expect("insert memory row");
}

fn read_mem_from_db(conn: &rusqlite::Connection, id: &str) -> Result<Option<Memory>> {
    let mut stmt = conn.prepare(
        "SELECT id, namespace, title, content, memory_kind, created_at, metadata \
         FROM memories WHERE id = ?1",
    )?;
    let mut rows = stmt.query(rusqlite::params![id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let kind_raw: String = row.get(4)?;
    let meta_raw: String = row.get(6)?;
    Ok(Some(Memory {
        id: row.get(0)?,
        tier: Tier::Mid,
        namespace: row.get(1)?,
        title: row.get(2)?,
        content: row.get(3)?,
        memory_kind: MemoryKind::from_str(&kind_raw).unwrap_or_default(),
        created_at: row.get(5)?,
        updated_at: row.get(5)?,
        metadata: serde_json::from_str(&meta_raw).unwrap_or_else(|_| json!({})),
        ..Memory::default()
    }))
}

fn read_mem_always_err(_conn: &rusqlite::Connection, _id: &str) -> Result<Option<Memory>> {
    anyhow::bail!("simulated db read error")
}

fn reseal_in_mem_db(
    conn: &rusqlite::Connection,
    id: &str,
    signer: &SessionSigner,
    _proof: SessionAuthored,
) -> std::result::Result<Resealed, String> {
    let mut mem = read_mem_from_db(conn, id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing row".to_string())?;
    sign_row(&mut mem, &signer.keypair, signer.agent_id());
    conn.execute(
        "UPDATE memories SET metadata = ?1 WHERE id = ?2",
        rusqlite::params![mem.metadata.to_string(), id],
    )
    .map_err(|e| e.to_string())?;
    Ok(Resealed)
}

#[test]
fn seal_defect_display_and_stored_seal_check_cover_all_variants() {
    let unanchored = Unanchored::NotConfigured {
        why: "no key dir".to_string(),
    };
    let defects = [
        (SealDefect::Unanchored(unanchored), "write seal unanchored:"),
        (SealDefect::MalformedSignature, "missing or malformed"),
        (
            SealDefect::UnknownAgent {
                agent_id: "ai:ghost".to_string(),
            },
            "no key in the trust anchor",
        ),
        (
            SealDefect::UnknownKey {
                agent_id: "ai:bob".to_string(),
            },
            "does not match any key",
        ),
        (
            SealDefect::OtherAgent {
                key_id: "kid-1".to_string(),
                agent_id: "ai:alice".to_string(),
                anchored_agent: "ai:bob".to_string(),
            },
            "anchored to agent ai:bob, not ai:alice",
        ),
        (
            SealDefect::BadTime {
                key_id: "kid-2".to_string(),
                timestamp: "not-a-time".to_string(),
            },
            "invalid write timestamp",
        ),
        (
            SealDefect::OutOfRange {
                key_id: "kid-3".to_string(),
                valid_from: Some(100),
                valid_to: Some(200),
            },
            "outside its anchored validity",
        ),
    ];
    for (defect, needle) in defects {
        let rendered = defect.to_string();
        assert!(
            rendered.contains(needle),
            "expected `{needle}` in `{rendered}`"
        );
        assert!(!StoredSealCheck::Defect(defect).is_verified());
    }
    assert!(!StoredSealCheck::Unsealed.is_verified());
    assert!(
        StoredSealCheck::Verified {
            key_id: "kid-ok".to_string()
        }
        .is_verified()
    );
}

#[test]
fn verify_row_seal_with_covers_every_span_refusal_and_unsealed_path() {
    let kp_alice = generate("ai:alice").expect("gen alice");
    let kp_bob = generate("ai:bob").expect("gen bob");
    let kp_other = generate("ai:other").expect("gen other");
    let ts = now_attestable_rfc3339();
    let ts_ref = ts.as_str();

    // No owner -> Unsealed.
    let no_owner = make_memory("m0", None, ts_ref);
    let anchor_alice = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test",
        &[("ai:alice", kp_alice.public, None, None)],
    ));
    assert_eq!(
        verify_row_seal_with(&no_owner, &anchor_alice),
        StoredSealCheck::Unsealed
    );
    assert!(!carries_seal(&no_owner));

    // Owner present, attest_level != agent_attested -> Unsealed.
    let mut claimed = make_memory("m1", Some("ai:alice"), ts_ref);
    claimed.metadata["attest_level"] = json!("claimed");
    assert_eq!(
        verify_row_seal_with(&claimed, &anchor_alice),
        StoredSealCheck::Unsealed
    );
    assert!(!carries_seal(&claimed));

    // Non-null write_signature counts as carries_seal even without agent_attested.
    let mut stray_sig = make_memory("m1b", Some("ai:alice"), ts_ref);
    stray_sig.metadata[field_names::WRITE_SIGNATURE] = json!("AAAA");
    assert!(carries_seal(&stray_sig));

    // Malformed signature (missing, bad base64, short length).
    let mut bad_sig = make_memory("m2", Some("ai:alice"), ts_ref);
    bad_sig.metadata[field_names::ATTEST_LEVEL] = json!(AttestLevel::AgentAttested.as_str());
    bad_sig.metadata[field_names::WRITE_SIGNATURE] = json!("not-valid-base64!!!");
    assert_eq!(
        verify_row_seal_with(&bad_sig, &anchor_alice),
        StoredSealCheck::Defect(SealDefect::MalformedSignature)
    );
    assert!(carries_seal(&bad_sig));

    // Unanchored -> Defect(Unanchored).
    let mut signed_alice = make_memory("m3", Some("ai:alice"), ts_ref);
    sign_row(&mut signed_alice, &kp_alice, "ai:alice");
    let unanchored = AnchorLoad::Unanchored(Unanchored::NotConfigured {
        why: "unset".to_string(),
    });
    assert!(matches!(
        verify_row_seal_with(&signed_alice, &unanchored),
        StoredSealCheck::Defect(SealDefect::Unanchored(_))
    ));

    // Verified happy path.
    assert!(verify_row_seal_with(&signed_alice, &anchor_alice).is_verified());

    // UnknownAgent: anchor only knows bob.
    let anchor_bob = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test",
        &[("ai:bob", kp_bob.public, None, None)],
    ));
    assert!(matches!(
        verify_row_seal_with(&signed_alice, &anchor_bob),
        StoredSealCheck::Defect(SealDefect::UnknownAgent { .. })
    ));

    // UnknownKey: anchor knows alice with a DIFFERENT key.
    let anchor_wrong_key = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test",
        &[("ai:alice", kp_other.public, None, None)],
    ));
    assert!(matches!(
        verify_row_seal_with(&signed_alice, &anchor_wrong_key),
        StoredSealCheck::Defect(SealDefect::UnknownKey { .. })
    ));

    // OtherAgent: row claims ai:alice, signed by kp_bob which is anchored to ai:bob.
    let mut cross_agent = make_memory("m4", Some("ai:alice"), ts_ref);
    sign_row(&mut cross_agent, &kp_bob, "ai:alice");
    let anchor_both = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test",
        &[
            ("ai:alice", kp_alice.public, None, None),
            ("ai:bob", kp_bob.public, None, None),
        ],
    ));
    assert!(matches!(
        verify_row_seal_with(&cross_agent, &anchor_both),
        StoredSealCheck::Defect(SealDefect::OtherAgent { .. })
    ));

    // BadTime: invalid RFC3339 timestamp with a valid v2 signature over the row.
    let mut bad_time = make_memory("m5", Some("ai:alice"), "not-rfc3339");
    bad_time.tier = Tier::Long;
    let c_hash = crate::identity::attest::content_sha256(&bad_time.content);
    let m_hash = crate::identity::sign::canonical_user_metadata_sha256(&bad_time.metadata);
    let (exp, vf, vu) = crate::identity::attest::canonical_write_temporal_fields(&bad_time);
    let attrs = crate::identity::attest::build_write_v2_attrs(
        &bad_time,
        "ai:alice",
        &c_hash,
        &m_hash,
        exp.as_deref(),
        vf.as_deref(),
        vu.as_deref(),
        None,
    );
    let bad_time_sig = crate::identity::sign::sign_write_v2(&kp_alice, &attrs).expect("sign v2");
    bad_time.metadata[field_names::ATTEST_LEVEL] = json!(AttestLevel::AgentAttested.as_str());
    bad_time.metadata[field_names::WRITE_SIGNATURE] =
        json!(base64::engine::general_purpose::STANDARD.encode(bad_time_sig));
    let anchor_bounded = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test",
        &[("ai:alice", kp_alice.public, Some(100), Some(200))],
    ));
    assert!(matches!(
        verify_row_seal_with(&bad_time, &anchor_bounded),
        StoredSealCheck::Defect(SealDefect::BadTime { .. })
    ));

    // OutOfRange: key valid_to is before row.created_at (2026-06-01).
    let anchor_expired = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test",
        &[("ai:alice", kp_alice.public, Some(100), Some(200))],
    ));
    assert!(matches!(
        verify_row_seal_with(&signed_alice, &anchor_expired),
        StoredSealCheck::Defect(SealDefect::OutOfRange { .. })
    ));

    // Smoke `verify_row_seal` wrapper (reads process key dir; returns Verified or Defect/Unsealed).
    let _ = verify_row_seal(&no_owner);
}

#[test]
fn classify_seal_and_decide_update_cover_every_branch() {
    let kp_alice = generate("ai:alice").expect("gen alice");
    let kp_bob = generate("ai:bob").expect("gen bob");
    let signer = make_signer("ai:alice", kp_alice.clone());
    let ts_owned = now_attestable_rfc3339();
    let ts = ts_owned.as_str();
    let anchor = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test",
        &[
            ("ai:alice", kp_alice.public, None, None),
            ("ai:bob", kp_bob.public, None, None),
        ],
    ));
    let unanchored_why = Unanchored::NotConfigured {
        why: "missing".to_string(),
    };
    let unanchored = AnchorLoad::Unanchored(unanchored_why.clone());

    let mut intact = make_memory("u1", Some("ai:alice"), ts);
    sign_row(&mut intact, &kp_alice, "ai:alice");
    assert_eq!(classify_seal(&signer, &intact, &anchor), PriorSeal::Intact);
    assert!(matches!(
        classify_seal(&signer, &intact, &unanchored),
        PriorSeal::AnchorFault(_)
    ));

    let mut foreign = make_memory("u2", Some("ai:bob"), ts);
    sign_row(&mut foreign, &kp_bob, "ai:bob");
    assert_eq!(
        classify_seal(&signer, &foreign, &anchor),
        PriorSeal::VerifiesForeign
    );

    let mut broken = make_memory("u3", Some("ai:alice"), ts);
    broken.metadata[field_names::ATTEST_LEVEL] = json!(AttestLevel::AgentAttested.as_str());
    broken.metadata[field_names::WRITE_SIGNATURE] = json!("broken");
    assert_eq!(
        classify_seal(&signer, &broken, &anchor),
        PriorSeal::SignatureBroken
    );

    let mut stray_sig = make_memory("u4", Some("ai:alice"), ts);
    stray_sig.metadata[field_names::WRITE_SIGNATURE] = json!("leftover");
    assert_eq!(
        classify_seal(&signer, &stray_sig, &anchor),
        PriorSeal::SignatureBroken
    );

    let unsigned_alice = make_memory("u5", Some("ai:alice"), ts);
    assert_eq!(
        classify_seal(&signer, &unsigned_alice, &anchor),
        PriorSeal::Unsigned
    );
    let unsigned_bob = make_memory("u6", Some("ai:bob"), ts);

    // decide_update: AlreadySealed & AnchorFault from verify.
    assert!(matches!(
        decide_update(&signer, &intact, &PriorSeal::Unsigned, &anchor),
        SealDecision::AlreadySealed
    ));
    assert!(matches!(
        decide_update(&signer, &intact, &PriorSeal::Intact, &unanchored),
        SealDecision::AnchorFault(_)
    ));

    // decide_update: every PriorSeal arm on an unsealed updated row.
    assert!(matches!(
        decide_update(
            &signer,
            &unsigned_alice,
            &PriorSeal::AnchorFault(unanchored_why),
            &anchor
        ),
        SealDecision::AnchorFault(_)
    ));
    assert!(matches!(
        decide_update(&signer, &unsigned_alice, &PriorSeal::Fresh, &anchor),
        SealDecision::Seal(_)
    ));
    assert!(matches!(
        decide_update(&signer, &unsigned_alice, &PriorSeal::Intact, &anchor),
        SealDecision::Seal(_)
    ));
    assert!(matches!(
        decide_update(&signer, &unsigned_bob, &PriorSeal::Fresh, &anchor),
        SealDecision::NotSessionBytes(RowRefusal::Foreign)
    ));
    assert!(matches!(
        decide_update(&signer, &unsigned_bob, &PriorSeal::Intact, &anchor),
        SealDecision::NotSessionBytes(RowRefusal::Foreign)
    ));
    assert!(matches!(
        decide_update(
            &signer,
            &unsigned_alice,
            &PriorSeal::SignatureBroken,
            &anchor
        ),
        SealDecision::Refuse(RowRefusal::Tampered)
    ));
    assert!(matches!(
        decide_update(
            &signer,
            &unsigned_alice,
            &PriorSeal::VerifiesForeign,
            &anchor
        ),
        SealDecision::Refuse(RowRefusal::ForeignSeal)
    ));
    assert!(matches!(
        decide_update(&signer, &unsigned_alice, &PriorSeal::Unsigned, &anchor),
        SealDecision::NotSessionBytes(RowRefusal::Unsealed)
    ));
    assert!(matches!(
        decide_update(&signer, &unsigned_bob, &PriorSeal::Unsigned, &anchor),
        SealDecision::NotSessionBytes(RowRefusal::Foreign)
    ));
}

#[test]
fn decide_insert_read_row_and_ledger_cover_all_paths() {
    let conn = setup_mem_db();
    let kp_alice = generate("ai:alice").expect("gen alice");
    let signer = make_signer("ai:alice", kp_alice.clone());
    let ts_owned = now_attestable_rfc3339();
    let ts = ts_owned.as_str();
    let anchor = AnchorLoad::Anchored(TrustAnchor::for_test(
        "test",
        &[("ai:alice", kp_alice.public, None, None)],
    ));
    let unanchored = AnchorLoad::Unanchored(Unanchored::NotConfigured {
        why: "none".to_string(),
    });

    // 1. AlreadySealed.
    let mut sealed = make_memory("ins-sealed", Some("ai:alice"), ts);
    sign_row(&mut sealed, &kp_alice, "ai:alice");
    assert!(matches!(
        decide_insert(&conn, &signer, &sealed, &anchor, read_mem_from_db).expect("ok"),
        SealDecision::AlreadySealed
    ));

    // 2. AnchorFault from verify (signed row + unanchored) and from unanchored on unsigned row.
    assert!(matches!(
        decide_insert(&conn, &signer, &sealed, &unanchored, read_mem_from_db).expect("ok"),
        SealDecision::AnchorFault(_)
    ));
    let fresh_unsigned = make_memory("ins-fresh", Some("ai:alice"), ts);
    assert!(matches!(
        decide_insert(
            &conn,
            &signer,
            &fresh_unsigned,
            &unanchored,
            read_mem_from_db
        )
        .expect("ok"),
        SealDecision::AnchorFault(_)
    ));

    // 3. Foreign owner -> NotSessionBytes(Foreign).
    let foreign = make_memory("ins-foreign", Some("ai:bob"), ts);
    assert!(matches!(
        decide_insert(&conn, &signer, &foreign, &anchor, read_mem_from_db).expect("ok"),
        SealDecision::NotSessionBytes(RowRefusal::Foreign)
    ));

    // 4. Restored row (id exists in archived_memories): sealed -> Tampered, unsigned -> Unsealed.
    conn.execute(
        "INSERT INTO archived_memories (id) VALUES ('ins-restored-1'), ('ins-restored-2')",
        [],
    )
    .expect("seed archive");
    let mut restored_tampered = make_memory("ins-restored-1", Some("ai:alice"), ts);
    restored_tampered.metadata[field_names::WRITE_SIGNATURE] = json!("broken");
    assert!(matches!(
        decide_insert(
            &conn,
            &signer,
            &restored_tampered,
            &anchor,
            read_mem_from_db
        )
        .expect("ok"),
        SealDecision::Refuse(RowRefusal::Tampered)
    ));
    let restored_unsigned = make_memory("ins-restored-2", Some("ai:alice"), ts);
    assert!(matches!(
        decide_insert(
            &conn,
            &signer,
            &restored_unsigned,
            &anchor,
            read_mem_from_db
        )
        .expect("ok"),
        SealDecision::NotSessionBytes(RowRefusal::Unsealed)
    ));

    // 5. Fresh insert with no attest_reset_reason -> Seal.
    assert!(matches!(
        decide_insert(&conn, &signer, &fresh_unsigned, &anchor, read_mem_from_db).expect("ok"),
        SealDecision::Seal(_)
    ));

    // 6. ReownKind::Consolidate -> Seal; unknown reason -> Unsealed.
    let mut consolidated = make_memory("ins-cons", Some("ai:alice"), ts);
    consolidated.metadata[field_names::ATTEST_RESET_REASON] =
        json!(ReownKind::Consolidate.reason());
    assert!(matches!(
        decide_insert(&conn, &signer, &consolidated, &anchor, read_mem_from_db).expect("ok"),
        SealDecision::Seal(_)
    ));
    let mut unknown_reason = make_memory("ins-unk", Some("ai:alice"), ts);
    unknown_reason.metadata[field_names::ATTEST_RESET_REASON] = json!("unknown_reason");
    assert!(matches!(
        decide_insert(&conn, &signer, &unknown_reason, &anchor, read_mem_from_db).expect("ok"),
        SealDecision::NotSessionBytes(RowRefusal::Unsealed)
    ));

    // 7. Clone (Share) from intact source -> Seal; unsigned source -> Unsealed; missing -> Unsealed; read err -> Err.
    let mut src_intact = make_memory("src-intact", Some("ai:alice"), ts);
    sign_row(&mut src_intact, &kp_alice, "ai:alice");
    insert_mem_row(&conn, &src_intact);
    let src_unsigned = make_memory("src-unsigned", Some("ai:alice"), ts);
    insert_mem_row(&conn, &src_unsigned);

    let mut clone_intact = make_memory("clone-1", Some("ai:alice"), ts);
    clone_intact.metadata[field_names::ATTEST_RESET_REASON] = json!(ReownKind::Share.reason());
    clone_intact.metadata[field_names::SHARED_FROM] = json!("src-intact");
    assert!(matches!(
        decide_insert(&conn, &signer, &clone_intact, &anchor, read_mem_from_db).expect("ok"),
        SealDecision::Seal(_)
    ));

    let mut clone_unsigned = make_memory("clone-2", Some("ai:alice"), ts);
    clone_unsigned.metadata[field_names::ATTEST_RESET_REASON] = json!(ReownKind::Share.reason());
    clone_unsigned.metadata[field_names::SHARED_FROM] = json!("src-unsigned");
    assert!(matches!(
        decide_insert(&conn, &signer, &clone_unsigned, &anchor, read_mem_from_db).expect("ok"),
        SealDecision::NotSessionBytes(RowRefusal::Unsealed)
    ));

    assert!(decide_insert(&conn, &signer, &clone_intact, &anchor, read_mem_always_err).is_err());

    // 8. read_row missing + error arms.
    assert!(read_row(&conn, "does-not-exist", read_mem_from_db).is_err());
    assert!(read_row(&conn, "src-intact", read_mem_always_err).is_err());

    // 9. with_ledger poisoned mutex arm.
    let ledger = SharedLedger::default();
    let ledger_clone = std::sync::Arc::clone(&ledger);
    let _ = std::thread::spawn(move || {
        let _g = ledger_clone.lock().expect("lock");
        panic!("poison ledger");
    })
    .join();
    assert!(with_ledger(&ledger, |_| ()).is_err());
}

#[test]
fn funnel_trigger_lifecycle_handles_uninstalled_and_installed_paths() {
    let conn = setup_mem_db();
    let ledger = SharedLedger::default();

    // Exercise the no-signer fast-returns when SESSION_SIGNER is unset, or
    // the installed trigger path when another test in the process installed one.
    if session_signer().is_none() {
        assert_eq!(
            install_write_seal_funnel_with(&conn, read_mem_from_db, reseal_in_mem_db)
                .expect("install no signer"),
            FunnelState::NoSigner
        );
        assert_eq!(
            record_prior_seal(&conn, &ledger, "x", read_mem_from_db).expect("no signer"),
            None
        );
        assert_eq!(
            pending_seal_refusal(&conn, &ledger, "x", read_mem_from_db).expect("no signer"),
            None
        );
        assert_eq!(
            seal_stored_row(
                &conn,
                &ledger,
                "x",
                RowWrite::Inserted,
                read_mem_from_db,
                reseal_in_mem_db,
            )
            .expect("no signer"),
            StoredSeal::LeftAsWritten
        );
    }

    // Install a dedicated test signer covering ONLY `ai:funnel-unit-10832`.
    let kp = generate("ai:funnel-unit-10832").expect("gen signer");
    let active_agent = super::install_for_lib_test("ai:funnel-unit-10832", kp);
    assert_eq!(
        install_write_seal_funnel_with(&conn, read_mem_from_db, reseal_in_mem_db)
            .expect("install funnel"),
        FunnelState::Installed
    );

    // Pending peek with no update in flight returns None.
    let peek_none: Option<String> = conn
        .query_row(
            "SELECT ai_memory_session_seal_peek_10012('nope')",
            [],
            |r| r.get(0),
        )
        .expect("peek none");
    assert_eq!(peek_none, None);

    // seal_stored_row(Updated) without prior entry refuses cleanly.
    let err = seal_stored_row(
        &conn,
        &ledger,
        "missing-prior",
        RowWrite::Updated,
        read_mem_from_db,
        reseal_in_mem_db,
    )
    .expect_err("missing prior must refuse");
    assert!(err.contains("no prior seal state"));

    // Triggering INSERT for a foreign owner hits the AFTER INSERT trigger.
    // Depending on whether the host key dir has an anchor, either the write is
    // left as written (foreign, permissive) or refused with an anchor/strict error.
    let foreign = make_memory(
        "trig-foreign",
        Some("ai:some-other-agent"),
        &now_attestable_rfc3339(),
    );
    let _ = conn.execute(
        "INSERT INTO memories (id, namespace, title, content, memory_kind, created_at, metadata) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![
            foreign.id,
            foreign.namespace,
            foreign.title,
            foreign.content,
            foreign.memory_kind.as_str(),
            foreign.created_at,
            foreign.metadata.to_string(),
        ],
    );

    // Exercise pending_seal_refusal directly with a pre-seeded ledger entry for
    // SignatureBroken -> Tampered refusal, AnchorFault -> anchor refusal, and Intact -> None.
    let conn_peek = setup_mem_db();
    let mut row = make_memory("peek-row", Some(active_agent), &now_attestable_rfc3339());
    row.metadata[field_names::WRITE_SIGNATURE] = json!("broken");
    insert_mem_row(&conn_peek, &row);
    let empty_anchor = AnchorLoad::Anchored(TrustAnchor::for_test("test", &[]));
    with_ledger(&ledger, |st| {
        st.prior
            .entry("peek-row".to_string())
            .or_default()
            .push((PriorSeal::SignatureBroken, empty_anchor.clone()));
    })
    .expect("seed prior");
    let tampered = pending_seal_refusal(&conn_peek, &ledger, "peek-row", read_mem_from_db)
        .expect("peek ok")
        .expect("must refuse tampered");
    assert!(tampered.contains("peek-row"));

    with_ledger(&ledger, |st| {
        st.prior.entry("peek-row".to_string()).or_default().push((
            PriorSeal::AnchorFault(Unanchored::NotConfigured {
                why: "test-fault".to_string(),
            }),
            empty_anchor.clone(),
        ));
    })
    .expect("seed anchor fault");
    let fault = pending_seal_refusal(&conn_peek, &ledger, "peek-row", read_mem_from_db)
        .expect("peek ok")
        .expect("must refuse anchor fault");
    assert!(fault.contains("test-fault"));

    with_ledger(&ledger, |st| {
        st.prior
            .entry("peek-row".to_string())
            .or_default()
            .push((PriorSeal::Intact, empty_anchor));
    })
    .expect("seed intact");
    assert_eq!(
        pending_seal_refusal(&conn_peek, &ledger, "peek-row", read_mem_from_db)
            .expect("peek intact"),
        None
    );
}

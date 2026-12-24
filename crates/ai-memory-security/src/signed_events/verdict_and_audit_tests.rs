//! Unit tests for audit-trail verdict computers and witness pin verification.

use super::*;

// v1.0.0 #1873 (CWE-354) — pure-fn coverage for the audit-head hash verdict.
#[test]
fn head_hash_verdict_withholds_without_anchor_or_row() {
    // No anchor → withhold (never a false alarm).
    assert_eq!(
        compute_head_hash_verdict(None, Some("abc123"), "signed_events"),
        HeadHashCheck::Unknown
    );
    // Head row absent → withhold.
    assert_eq!(
        compute_head_hash_verdict(Some("abc123"), None, "signed_events"),
        HeadHashCheck::Unknown
    );
}

#[test]
fn head_hash_verdict_matches_are_clean_case_insensitive() {
    assert_eq!(
        compute_head_hash_verdict(Some("DEADBEEF"), Some("deadbeef"), "signed_events"),
        HeadHashCheck::NotDetected,
        "hex case difference must never be a false Mismatch"
    );
}

#[test]
fn head_hash_verdict_flags_same_length_rewrite() {
    // Equal-sequence, differing head hash = a same-length suffix rewrite.
    let v = compute_head_hash_verdict(
        Some("aaaaaaaaaaaaaaaa"),
        Some("bbbbbbbbbbbbbbbb"),
        "signed_events",
    );
    match v {
        HeadHashCheck::Mismatch { chain, detail } => {
            assert_eq!(chain, "signed_events");
            assert!(
                detail.contains("same-length suffix rewrite"),
                "detail: {detail}"
            );
        }
        other => panic!("expected Mismatch, got {other:?}"),
    }
}

#[test]
fn fold_head_hash_verdicts_precedence() {
    use HeadHashCheck::{Mismatch, NotDetected, Unknown};
    let mm = || Mismatch {
        chain: "signed_events".to_string(),
        detail: "x".to_string(),
    };
    // Empty → Unknown (withhold).
    assert_eq!(fold_head_hash_verdicts(vec![]), Unknown);
    // Any Unknown-only → Unknown.
    assert_eq!(fold_head_hash_verdicts(vec![Unknown, Unknown]), Unknown);
    // A verified match with no mismatch → NotDetected.
    assert_eq!(
        fold_head_hash_verdicts(vec![Unknown, NotDetected]),
        NotDetected
    );
    // ANY mismatch wins over matches/withholds (dirty).
    assert_eq!(
        fold_head_hash_verdicts(vec![NotDetected, mm(), Unknown]),
        mm()
    );
    assert_eq!(fold_head_hash_verdicts(vec![mm()]), mm());
}

#[test]
fn head_hash_mismatch_dirties_is_clean() {
    // A clean report is is_clean(); flipping ONLY head_hash to Mismatch
    // must dirty it (the exit-code gate must fire on the rewrite).
    let mut report = AuditTrailReport {
        total_events: 1,
        chain_intact: true,
        first_break_sequence: None,
        sequence_gaps: Vec::new(),
        head_sequence: 1,
        since: None,
        truncation: TruncationCheck::NotDetected,
        witness: WitnessCheck::Unknown,
        head_hash: HeadHashCheck::NotDetected,
        cause_binding: CauseBinding::Unknown,
        signature_failures: Vec::new(),
        agent_signed_rows_not_verified: 0,
        role_separation: RoleSeparationCheck::Unknown,
        lineage: crate::identity::lineage::LineageCheck::Unknown,
        rollback: RollbackCheck::Unknown,
        signature_check: SignatureCheck::Unenforced {
            checked: 1,
            unverified: 0,
        },
        revisions_chain: crate::revisions::RevisionChainReport::empty_clean(),
    };
    assert!(report.is_clean(), "baseline report must be clean");
    report.head_hash = HeadHashCheck::Mismatch {
        chain: "signed_events".to_string(),
        detail: "x".to_string(),
    };
    assert!(
        !report.is_clean(),
        "a head-hash Mismatch must dirty is_clean (exit-1 on same-length rewrite)"
    );
}

#[test]
fn s3_p0_2_is_clean_fails_on_signature_failures() {
    let report = AuditTrailReport {
        total_events: 1,
        chain_intact: true,
        first_break_sequence: None,
        sequence_gaps: Vec::new(),
        head_sequence: 1,
        since: None,
        truncation: TruncationCheck::Unknown,
        witness: WitnessCheck::Unknown,
        head_hash: HeadHashCheck::Unknown,
        cause_binding: CauseBinding::Unknown,
        signature_failures: vec![1],
        agent_signed_rows_not_verified: 0,
        role_separation: RoleSeparationCheck::Unknown,
        lineage: crate::identity::lineage::LineageCheck::Unknown,
        rollback: RollbackCheck::Unknown,
        signature_check: SignatureCheck::Unenforced {
            checked: 1,
            unverified: 1,
        },
        revisions_chain: crate::revisions::RevisionChainReport::empty_clean(),
    };
    assert!(
        !report.is_clean(),
        "S3-P0-2: non-empty signature_failures must make AuditTrailReport::is_clean() return false"
    );
}

#[test]
fn s3_p0_2_verify_chain_rejects_null_and_nonpositive_sequences() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE signed_events (
            id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, event_type TEXT NOT NULL,
            payload_hash BLOB NOT NULL, signature BLOB, attest_level TEXT NOT NULL,
            timestamp TEXT NOT NULL, prev_hash BLOB, sequence INTEGER, cause_hash BLOB
        );",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO signed_events (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, prev_hash, sequence)
         VALUES ('null-seq', 'alice', 'memory.store', ?1, NULL, 'unsigned', '2026-06-01T00:00:00+00:00', ?2, NULL)",
        rusqlite::params![payload_hash(b"a"), ZERO_HASH.to_vec()],
    )
    .unwrap();
    let res = verify_chain(&conn, None, None);
    let broken = match res {
        Err(_) => true,
        Ok(ref rep) => !rep.chain_holds(),
    };
    assert!(
        broken,
        "S3-P0-2: verify_chain must reject NULL sequence rows (got {res:?})"
    );
}

#[test]
fn s3_p0_2_verify_chain_refuses_missing_since_boundary() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE signed_events (
            id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, event_type TEXT NOT NULL,
            payload_hash BLOB NOT NULL, signature BLOB, attest_level TEXT NOT NULL,
            timestamp TEXT NOT NULL, prev_hash BLOB, sequence INTEGER, cause_hash BLOB
        );",
    )
    .unwrap();
    let res = verify_chain(&conn, Some(5), None);
    assert!(
        res.is_err(),
        "S3-P0-2: verify_chain with --since=5 when boundary row 5 is missing must fail closed, got {res:?}"
    );
}

#[test]
fn s3_p0_1_signed_events_chain_is_transitive() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE signed_events (
            id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, event_type TEXT NOT NULL,
            payload_hash BLOB NOT NULL, signature BLOB, attest_level TEXT NOT NULL,
            timestamp TEXT NOT NULL, prev_hash BLOB, sequence INTEGER, cause_hash BLOB
        );",
    )
    .unwrap();
    let make_ev = |id: &str, body: &[u8]| SignedEvent {
        id: id.to_string(),
        agent_id: "alice".to_string(),
        event_type: "memory.store".to_string(),
        payload_hash: payload_hash(body),
        signature: None,
        attest_level: "unsigned".to_string(),
        timestamp: "2026-06-01T00:00:00+00:00".to_string(),
        ..SignedEvent::default()
    };
    // Chain A: row1("a") -> row2("b") -> row3("c")
    append_signed_event(&conn, &make_ev("e1", b"a")).unwrap();
    append_signed_event(&conn, &make_ev("e2", b"b")).unwrap();
    append_signed_event(&conn, &make_ev("e3", b"c")).unwrap();
    let ph3_a: Vec<u8> = conn
        .query_row(
            "SELECT prev_hash FROM signed_events WHERE sequence = 3",
            [],
            |r| r.get(0),
        )
        .unwrap();

    // Chain B: row1("TAMPERED") -> row2("b") (identical row2 fields!) -> row3("c")
    let conn_b = rusqlite::Connection::open_in_memory().unwrap();
    conn_b
        .execute_batch(
            "CREATE TABLE signed_events (
            id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, event_type TEXT NOT NULL,
            payload_hash BLOB NOT NULL, signature BLOB, attest_level TEXT NOT NULL,
            timestamp TEXT NOT NULL, prev_hash BLOB, sequence INTEGER, cause_hash BLOB
        );",
        )
        .unwrap();
    append_signed_event(&conn_b, &make_ev("e1", b"TAMPERED")).unwrap();
    append_signed_event(&conn_b, &make_ev("e2", b"b")).unwrap();
    append_signed_event(&conn_b, &make_ev("e3", b"c")).unwrap();
    let ph3_b: Vec<u8> = conn_b
        .query_row(
            "SELECT prev_hash FROM signed_events WHERE sequence = 3",
            [],
            |r| r.get(0),
        )
        .unwrap();

    assert_ne!(
        ph3_a, ph3_b,
        "S3-P0-1: row 3's prev_hash must transitively commit to row 1 via row 2's prev_hash"
    );
}

#[test]
fn s3_p0_1_v1_backward_compat_and_v2_to_v1_downgrade_refused() {
    use sha2::{Digest, Sha256};

    let make_db = || {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE signed_events (
                id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, event_type TEXT NOT NULL,
                payload_hash BLOB NOT NULL, signature BLOB, attest_level TEXT NOT NULL,
                timestamp TEXT NOT NULL, prev_hash BLOB, sequence INTEGER, cause_hash BLOB
            );",
        )
        .unwrap();
        conn
    };
    let insert_row = |conn: &rusqlite::Connection, ev: &SignedEvent| {
        conn.execute(
            "INSERT INTO signed_events (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, prev_hash, sequence, cause_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                ev.id, ev.agent_id, ev.event_type, ev.payload_hash, ev.signature,
                ev.attest_level, ev.timestamp, ev.prev_hash, ev.sequence, ev.cause_hash,
            ],
        )
        .unwrap();
    };
    let row = |seq: i64, prev: Vec<u8>| SignedEvent {
        id: format!("ev-{seq}"),
        agent_id: "alice".to_string(),
        event_type: "memory.store".to_string(),
        payload_hash: payload_hash(format!("p-{seq}").as_bytes()),
        signature: None,
        attest_level: "unsigned".to_string(),
        timestamp: "2026-06-01T00:00:00+00:00".to_string(),
        prev_hash: prev,
        sequence: seq,
        cause_hash: None,
    };

    // 1. Pure v1 chain verifies cleanly (rolling upgrade).
    let conn_v1 = make_db();
    let r1 = row(1, ZERO_HASH.to_vec());
    let r2 = row(2, Sha256::digest(canonical_chain_bytes(&r1)).to_vec());
    let r3 = row(3, Sha256::digest(canonical_chain_bytes(&r2)).to_vec());
    insert_row(&conn_v1, &r1);
    insert_row(&conn_v1, &r2);
    insert_row(&conn_v1, &r3);
    assert!(verify_chain(&conn_v1, None, None).unwrap().chain_holds());

    // 2. Mixed v1 -> v2 chain verifies cleanly (rolling upgrade cutover).
    let conn_mix = make_db();
    let r3_v2 = row(3, Sha256::digest(canonical_chain_bytes_v2(&r2)).to_vec());
    let r4_v2 = row(4, Sha256::digest(canonical_chain_bytes_v2(&r3_v2)).to_vec());
    insert_row(&conn_mix, &r1);
    insert_row(&conn_mix, &r2);
    insert_row(&conn_mix, &r3_v2);
    insert_row(&conn_mix, &r4_v2);
    assert!(verify_chain(&conn_mix, None, None).unwrap().chain_holds());

    // 3. Downgrade v2 -> v1 mid-chain MUST fail as a chain break!
    let conn_down = make_db();
    let r4_downgrade = row(4, Sha256::digest(canonical_chain_bytes(&r3_v2)).to_vec());
    insert_row(&conn_down, &r1);
    insert_row(&conn_down, &r2);
    insert_row(&conn_down, &r3_v2);
    insert_row(&conn_down, &r4_downgrade);
    let rep = verify_chain(&conn_down, None, None).unwrap();
    assert!(!rep.chain_holds(), "v2->v1 downgrade must break chain");
    assert_eq!(rep.chain_break, Some(4));
}

#[test]
fn s3_p0_1_daemon_row_signing_input_v2_commits_to_prev_hash() {
    let mut ev = SignedEvent {
        id: "ev-1".to_string(),
        agent_id: "alice".to_string(),
        event_type: "memory.store".to_string(),
        payload_hash: payload_hash(b"body"),
        signature: None,
        attest_level: "daemon_signed".to_string(),
        timestamp: "2026-06-01T00:00:00+00:00".to_string(),
        prev_hash: vec![0xAA; 32],
        sequence: 2,
        cause_hash: None,
    };
    let in_a = daemon_row_signing_input_v2(&ev);
    ev.prev_hash = vec![0xBB; 32];
    let in_b = daemon_row_signing_input_v2(&ev);
    assert_ne!(
        in_a, in_b,
        "S3-P0-1: daemon_row_signing_input_v2 must commit to prev_hash"
    );
}

#[test]
#[allow(unsafe_code)]
fn s3_p0_1_chain_hash_v1_compat_refused_under_asi_hard() {
    struct RestoreEnv(&'static str, Option<String>);
    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            // SAFETY: held under `crate::config::test_env_lock()` for the test lifetime.
            unsafe {
                match &self.1 {
                    Some(v) => std::env::set_var(self.0, v),
                    None => std::env::remove_var(self.0),
                }
            }
        }
    }

    let _lock = crate::config::test_env_lock();
    let prev_compat = std::env::var(CHAIN_HASH_V1_COMPAT_ENV).ok();
    let prev_profile = std::env::var(crate::security_profile::ENV_SECURITY_PROFILE).ok();
    let _restore_compat = RestoreEnv(CHAIN_HASH_V1_COMPAT_ENV, prev_compat);
    let _restore_profile = RestoreEnv(crate::security_profile::ENV_SECURITY_PROFILE, prev_profile);

    // SAFETY: `crate::config::test_env_lock()` is held.
    unsafe {
        std::env::set_var(CHAIN_HASH_V1_COMPAT_ENV, "1");
        std::env::set_var(crate::security_profile::ENV_SECURITY_PROFILE, "asi-hard");
    }
    assert!(
        chain_hash_v2_enabled(),
        "S3-P0-1: asi-hard must refuse AI_MEMORY_CHAIN_HASH_V1_COMPAT=1"
    );

    // SAFETY: `crate::config::test_env_lock()` is held.
    unsafe {
        std::env::remove_var(crate::security_profile::ENV_SECURITY_PROFILE);
    }
    assert!(
        !chain_hash_v2_enabled(),
        "S3-P0-1: default profile honors explicit AI_MEMORY_CHAIN_HASH_V1_COMPAT=1 for rolling upgrades"
    );
}

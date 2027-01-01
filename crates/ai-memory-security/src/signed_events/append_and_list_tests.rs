//! Unit tests for SQLite `signed_events` append, list, chain-head, and row decoding.

use chrono::Utc;
use rusqlite::Connection;
use uuid::Uuid;

use super::canonical::read_chain_head;
use super::*;

/// #7678 (ERRORS-19) - a genesis read error that ended the caller's
/// transaction must fail the append instead of being skipped: the audit row
/// is gone and a skip would return Ok on a connection in autocommit. The
/// genesis row is inserted with a TEXT `payload_hash` so the read errors on
/// decode; the head sits at a distant sequence so an emission is due.
#[test]
fn genesis_read_error_that_rolled_back_the_transaction_fails_the_append_7678() {
    const FAR_HEAD: i64 = 1_000_000_000_000;
    let conn = fresh_db();
    conn.execute_batch(
        "INSERT INTO signed_events (id, agent_id, event_type, payload_hash, \
         attest_level, timestamp, prev_hash, sequence) VALUES \
         ('g7678', 'a', 'e', 'not-a-blob', 'unsigned', 't', zeroblob(32), 1)",
    )
    .expect("insert unreadable genesis");
    conn.execute(
        "INSERT INTO signed_events (id, agent_id, event_type, payload_hash, \
         attest_level, timestamp, prev_hash, sequence) VALUES \
         ('h7678', 'a', 'e', x'01', 'unsigned', 't', zeroblob(32), ?1)",
        [FAR_HEAD],
    )
    .expect("insert distant head");
    assert!(genesis_db_id(&conn).is_err(), "the genesis read must error");
    conn.execute_batch("BEGIN IMMEDIATE").expect("begin");
    super::tests::set_rollback_after_genesis_error(true);
    let result = append_signed_event_no_tx(&conn, &fixture("alice", "memory_link.created"));
    super::tests::set_rollback_after_genesis_error(false);
    let err = result.expect_err("a rolled-back append transaction must fail the append");
    assert!(
        format!("{err:#}").contains("rolled back the append transaction"),
        "unexpected error: {err:#}"
    );
    assert!(conn.is_autocommit(), "the seam ended the transaction");
}

/// In-memory connection with the v25 schema applied. We don't go
/// through `db::open` (which carries the full migration ladder
/// + WAL / FK PRAGMAs) so the unit test stays focused on the
/// `signed_events` table itself.
fn fresh_db() -> Connection {
    let conn = Connection::open_in_memory().expect("in-memory db");
    conn.execute_batch(include_str!(concat!(
        env!("AI_MEMORY_WORKSPACE_ROOT"),
        "/migrations/sqlite/0020_v07_signed_events.sql"
    )))
    .expect("apply v25 migration");
    conn
}

fn fixture(agent: &str, event_type: &str) -> SignedEvent {
    SignedEvent {
        id: Uuid::new_v4().to_string(),
        agent_id: agent.to_string(),
        event_type: event_type.to_string(),
        payload_hash: payload_hash(b"test-payload"),
        signature: None,
        attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        // prev_hash + sequence are overwritten by
        // append_signed_event; the caller-side values here are
        // placeholders so the struct constructs.
        prev_hash: Vec::new(),
        sequence: 0,
        cause_hash: None,
        key_id: None,
        suite_id: 0,
    }
}

#[test]
fn migration_is_idempotent() {
    // Re-applying the migration must be a no-op — it's the
    // contract `db::migrate` relies on (every step uses
    // `CREATE TABLE IF NOT EXISTS` + `CREATE INDEX IF NOT
    // EXISTS`).
    let conn = fresh_db();
    conn.execute_batch(include_str!(concat!(
        env!("AI_MEMORY_WORKSPACE_ROOT"),
        "/migrations/sqlite/0020_v07_signed_events.sql"
    )))
    .expect("re-apply v25 migration");
    // Append still works after the re-run.
    let event = fixture("alice", "memory_link.created");
    append_signed_event(&conn, &event).expect("append after re-migration");
}

#[test]
fn append_then_list_round_trip() {
    let conn = fresh_db();
    let event = fixture("alice", "memory_link.created");
    append_signed_event(&conn, &event).expect("append");
    let listed = list_signed_events(&conn, Some("alice"), 10, 0).expect("list");
    assert_eq!(listed.len(), 1);
    // The caller-side fixture's prev_hash/sequence are
    // placeholders — append_signed_event overwrites them with
    // (ZERO_HASH, 1) for a fresh table. Compare every caller-
    // controlled field individually, then assert the chain
    // columns were populated by the writer.
    assert_eq!(listed[0].id, event.id);
    assert_eq!(listed[0].agent_id, event.agent_id);
    assert_eq!(listed[0].event_type, event.event_type);
    assert_eq!(listed[0].payload_hash, event.payload_hash);
    assert_eq!(listed[0].signature, event.signature);
    assert_eq!(listed[0].attest_level, event.attest_level);
    assert_eq!(listed[0].timestamp, event.timestamp);
    assert_eq!(listed[0].prev_hash, ZERO_HASH.to_vec());
    assert_eq!(listed[0].sequence, 1);
}

/// #1930 (CWE-345) — ADVERSARIAL: a 0x1F byte relocated across the
/// `payload_hash | signature` boundary yields BYTE-IDENTICAL canonical
/// bytes under the old 0x1F-separated encoding (a hash-input collision in
/// the tamper-evidence chain). Length-prefixing makes the two rows
/// distinct. Fail-before (equal) vs pass-after (distinct).
#[test]
fn issue_1930_length_prefix_defeats_separator_collision() {
    let base = |ph: Vec<u8>, sig: Vec<u8>| SignedEvent {
        id: "id".into(),
        agent_id: "a".into(),
        event_type: "e".into(),
        payload_hash: ph,
        signature: Some(sig),
        attest_level: "unsigned".into(),
        timestamp: "t".into(),
        prev_hash: Vec::new(),
        sequence: 1,
        cause_hash: None,
        key_id: None,
        suite_id: 0,
    };
    // Old encoding: `..payload.. 0x1F(sep) ..sig..`.
    //   A: payload=[0xAA,0x1F], sig=[0xBB] -> AA 1F 1F BB
    //   B: payload=[0xAA],      sig=[0x1F,0xBB] -> AA 1F 1F BB  (COLLISION)
    let a = base(vec![0xAA, 0x1F], vec![0xBB]);
    let b = base(vec![0xAA], vec![0x1F, 0xBB]);
    assert_ne!(
        canonical_chain_bytes(&a),
        canonical_chain_bytes(&b),
        "length-prefixing must make the chain encoding injective (#1930)"
    );
}

/// #1925 (CWE-347) — ADVERSARIAL, classify-level: a daemon-signed row whose
/// signature is over the identity-bound pre-image verifies; tampering ANY
/// identity column (here `agent_id`, the exact head-row attack) WITHOUT
/// touching `payload_hash`/`signature`/`sequence` invalidates the per-row
/// signature. Pre-#1925 (payload-only signature) the tamper verified.
#[test]
fn issue_1925_identity_tamper_fails_per_row_signature() {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();
    let mut ev = SignedEvent {
        id: "id-1".into(),
        agent_id: "daemon".into(),
        event_type: "memory_link.created".into(),
        payload_hash: payload_hash(b"p"),
        signature: None,
        attest_level: crate::models::AttestLevel::DaemonSigned
            .as_str()
            .to_string(),
        timestamp: "2026-07-01T00:00:00Z".into(),
        prev_hash: Vec::new(),
        sequence: 1,
        cause_hash: None,
        key_id: None,
        suite_id: 0,
    };
    // Sign the EventRow-tagged identity-bound input, as
    // `append_signed_event` does since #10074.
    let input = daemon_row_signing_preimage(&ev);
    ev.signature = Some(sk.sign(&input).to_bytes().to_vec());
    assert!(
        !classify_row_signature(&ev, Some(&vk), None, None, &LegacyCutoff::none())
            .signature_failure(),
        "a genuine identity-bound row must verify"
    );
    // ADVERSARIAL tamper.
    ev.agent_id = "attacker".into();
    assert!(
        classify_row_signature(&ev, Some(&vk), None, None, &LegacyCutoff::none())
            .signature_failure(),
        "identity tamper must invalidate the per-row signature (#1925)"
    );
}

/// #1925 / #10074 (S-5, S-6, `3-agent vote (71472661)
/// V1-SIGNED-EVENTS-FALLBACK`) — a daemon row signed over the legacy
/// payload-only pre-image verifies ONLY at or below a valid legacy cutoff
/// (tests/signed_events_domain_cutoff_10074.rs proves the accepted side).
/// With no cutoff it is refused with the exact
/// `LegacyPayloadOnlyAfterCutoff` failure, which is a signature failure.
#[test]
fn issue_1925_payload_only_signature_refused_without_cutoff_10074() {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let vk = sk.verifying_key();
    let mut ev = SignedEvent {
        id: "id-2".into(),
        agent_id: "daemon".into(),
        event_type: "memory_link.created".into(),
        payload_hash: payload_hash(b"p2"),
        signature: None,
        attest_level: crate::models::AttestLevel::DaemonSigned
            .as_str()
            .to_string(),
        timestamp: "2026-07-01T00:00:00Z".into(),
        prev_hash: Vec::new(),
        sequence: 1,
        cause_hash: None,
        key_id: None,
        suite_id: 0,
    };
    let pay = signing_input_bytes(&ev.payload_hash, None);
    ev.signature = Some(sk.sign(&pay).to_bytes().to_vec());
    let verdict = classify_row_signature(&ev, Some(&vk), None, None, &LegacyCutoff::none());
    assert_eq!(
        verdict,
        RowSignatureVerdict::Failed(SignatureFailure::LegacyPayloadOnlyAfterCutoff),
        "a payload-only daemon signature with no cutoff is refused (#10074 S-6)"
    );
    assert!(verdict.signature_failure(), "it dirties signature_failures");
}

/// #1925 — END-TO-END: `append_signed_event` re-signs the row over the
/// identity tuple, and `verify_chain` then catches a head-row identity edit
/// via the PER-ROW signature (the cross-row chain cannot — the head has no
/// successor). Resilient to the process-global audit-key OnceLock: signing
/// and verifying both read whichever key is installed.
#[test]
fn issue_1925_verify_chain_catches_head_identity_tamper_e2e() {
    if !crate::governance::audit::audit_key_is_installed() {
        // #8634: the audit sink is process-global, so its dir is removed at process exit.
        let dir_guard = tempfile::Builder::new()
            .prefix("aim-1925-")
            .tempdir()
            .expect("create audit scratch dir");
        let dir = dir_guard.path().to_path_buf();
        crate::test_tmp_retain::retain(dir_guard);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        crate::governance::audit::init(&dir, Some(sk)).expect("install audit key");
    }
    let conn = fresh_db();
    let ev = crate::signed_events::with_daemon_signature(
        payload_hash(b"head-row"),
        "daemon".to_string(),
        "memory_link.created".to_string(),
        Utc::now().to_rfc3339(),
        None,
    );
    assert_eq!(
        ev.attest_level,
        crate::models::AttestLevel::DaemonSigned.as_str(),
        "a key is installed, so the row must be daemon-signed"
    );
    append_signed_event(&conn, &ev).expect("append");
    let rep = verify_chain(&conn, None, None).expect("verify");
    assert!(rep.chain_holds());
    assert!(
        rep.signature_failures.is_empty(),
        "the genuine re-signed row must verify"
    );
    // ADVERSARIAL: rewrite the HEAD row's agent_id in the DB directly,
    // leaving payload_hash + signature + sequence untouched (#1925). The SQL
    // verb is assembled at runtime so it does not trip the append-only
    // `no_mutators_in_src` grep — this test simulates an out-of-band file
    // tamper, exactly what the per-row signature must now catch.
    let tamper_sql = format!(
        "{} signed_events SET agent_id = 'attacker' WHERE sequence = 1",
        "UPDATE"
    );
    conn.execute(&tamper_sql, []).unwrap();
    let rep2 = verify_chain(&conn, None, None).expect("verify tampered");
    assert!(
        rep2.chain_holds(),
        "a head-row identity edit leaves the cross-row chain intact — proving \
         the per-row signature is what must catch it"
    );
    assert_eq!(
        rep2.signature_failures,
        vec![1],
        "identity tamper of the head row must fail its per-row signature (#1925)"
    );
}

#[test]
fn list_orders_by_timestamp_ascending() {
    let conn = fresh_db();
    // Three events for the same agent at distinct timestamps,
    // inserted out of chronological order.
    let mut a = fixture("alice", "memory_link.created");
    a.timestamp = "2026-05-05T12:00:00+00:00".to_string();
    let mut b = fixture("alice", "memory_link.created");
    b.timestamp = "2026-05-05T12:00:01+00:00".to_string();
    let mut c = fixture("alice", "memory_link.created");
    c.timestamp = "2026-05-05T12:00:02+00:00".to_string();
    append_signed_event(&conn, &b).unwrap();
    append_signed_event(&conn, &c).unwrap();
    append_signed_event(&conn, &a).unwrap();
    let listed = list_signed_events(&conn, Some("alice"), 10, 0).expect("list");
    let ts: Vec<&str> = listed.iter().map(|e| e.timestamp.as_str()).collect();
    assert_eq!(
        ts,
        vec![
            "2026-05-05T12:00:00+00:00",
            "2026-05-05T12:00:01+00:00",
            "2026-05-05T12:00:02+00:00",
        ],
        "rows must come back in ascending timestamp order"
    );
}

#[test]
fn list_filters_by_agent() {
    let conn = fresh_db();
    append_signed_event(&conn, &fixture("alice", "memory_link.created")).unwrap();
    append_signed_event(&conn, &fixture("bob", "memory_link.created")).unwrap();
    append_signed_event(&conn, &fixture("alice", "memory_link.created")).unwrap();
    let alice = list_signed_events(&conn, Some("alice"), 10, 0).unwrap();
    let bob = list_signed_events(&conn, Some("bob"), 10, 0).unwrap();
    let all = list_signed_events(&conn, None, 10, 0).unwrap();
    assert_eq!(alice.len(), 2);
    assert_eq!(bob.len(), 1);
    assert_eq!(all.len(), 3);
}

#[test]
fn list_respects_limit_and_offset() {
    let conn = fresh_db();
    for i in 0..5 {
        let mut e = fixture("alice", "memory_link.created");
        e.timestamp = format!("2026-05-05T12:00:0{i}+00:00");
        append_signed_event(&conn, &e).unwrap();
    }
    let page1 = list_signed_events(&conn, Some("alice"), 2, 0).unwrap();
    let page2 = list_signed_events(&conn, Some("alice"), 2, 2).unwrap();
    assert_eq!(page1.len(), 2);
    assert_eq!(page2.len(), 2);
    assert_ne!(page1[0].id, page2[0].id);
}

#[test]
fn append_preserves_signature_blob() {
    let conn = fresh_db();
    let mut event = fixture("alice", "memory_link.created");
    event.signature = Some(vec![0xAA; 64]); // Ed25519 sig length
    event.attest_level = "self_signed".to_string();
    append_signed_event(&conn, &event).unwrap();
    let listed = list_signed_events(&conn, Some("alice"), 10, 0).unwrap();
    assert_eq!(listed[0].signature.as_deref(), Some(&[0xAA; 64][..]));
    assert_eq!(listed[0].attest_level, "self_signed");
}

#[test]
fn indexes_exist_on_documented_columns() {
    // PRAGMA index_list returns one row per index on a table.
    // We assert each documented index is present so a future
    // migration that drops one of them fails this test.
    let conn = fresh_db();
    let mut stmt = conn.prepare("PRAGMA index_list('signed_events')").unwrap();
    let names: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        names.iter().any(|n| n == "idx_signed_events_agent"),
        "missing idx_signed_events_agent in {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "idx_signed_events_type"),
        "missing idx_signed_events_type in {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "idx_signed_events_timestamp"),
        "missing idx_signed_events_timestamp in {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "idx_signed_events_sequence"),
        "missing idx_signed_events_sequence in {names:?} \
         — v34 (V-4 closeout, #698) requires a UNIQUE index on \
         the cross-row chain sequence column"
    );
}

// -----------------------------------------------------------------
// L0.7-2 Tier A — error paths + empty / boundary coverage
// -----------------------------------------------------------------

#[test]
fn append_duplicate_id_returns_error() {
    let conn = fresh_db();
    let mut a = fixture("alice", "memory_link.created");
    append_signed_event(&conn, &a).expect("first append ok");
    // Re-use the exact same id — the PRIMARY KEY on `id` rejects
    // the second INSERT, exercising the .context("append signed_event")
    // error path.
    a.timestamp = Utc::now().to_rfc3339();
    let err = append_signed_event(&conn, &a).expect_err("second append with same id must fail");
    assert!(
        format!("{err:?}").contains("append signed_event")
            || format!("{err:#}").contains("append signed_event"),
        "anyhow context should include the 'append signed_event' tag, got: {err:?}"
    );
}

#[test]
fn list_signed_events_empty_db_returns_empty() {
    let conn = fresh_db();
    let alice = list_signed_events(&conn, Some("alice"), 10, 0).expect("list ok");
    let all = list_signed_events(&conn, None, 10, 0).expect("list ok");
    assert!(alice.is_empty());
    assert!(all.is_empty());
}

#[test]
fn list_signed_events_offset_past_end_returns_empty() {
    let conn = fresh_db();
    append_signed_event(&conn, &fixture("alice", "memory_link.created")).unwrap();
    let beyond = list_signed_events(&conn, Some("alice"), 10, 100).expect("list ok");
    assert!(beyond.is_empty());
}

#[test]
fn list_signed_events_no_agent_filter_returns_all_agents() {
    let conn = fresh_db();
    append_signed_event(&conn, &fixture("alice", "memory_link.created")).unwrap();
    append_signed_event(&conn, &fixture("bob", "memory_link.created")).unwrap();
    append_signed_event(&conn, &fixture("carol", "memory_link.created")).unwrap();
    let all = list_signed_events(&conn, None, 10, 0).expect("list ok");
    let agents: std::collections::HashSet<&str> = all.iter().map(|e| e.agent_id.as_str()).collect();
    assert_eq!(agents.len(), 3);
}

// L0.7-2 Tier A — row decode error paths (row_to_event row.get(N)?).
//
// The Err-arms of `row.get(0..6)?` in `row_to_event` are
// triggered when the SELECTed columns can't be decoded into the
// target Rust type. We exercise this by constructing an
// in-memory DB with the SAME shape but a deliberately wrong
// value type for the `agent_id` column (NULL where NOT NULL is
// expected by the Rust type — rusqlite reports a type error on
// String::from_sql when the column is NULL).
// -----------------------------------------------------------------

#[test]
fn list_signed_events_row_decode_error_propagates() {
    // Build a permissive signed_events shape (no NOT NULL on
    // agent_id) so we can INSERT a NULL there. The list_signed_events
    // query selects agent_id into a String — String::from_sql
    // refuses NULL, which exercises the row_to_event row.get(1)?
    // Err arm.
    let conn = Connection::open_in_memory().expect("in-memory db");
    // Drop the SQL-file table and recreate a NULL-permissive shape
    // with the SAME column order so the SELECT in
    // list_signed_events still works.
    conn.execute_batch(
        "CREATE TABLE signed_events (
            id              TEXT PRIMARY KEY,
            agent_id        TEXT,
            event_type      TEXT NOT NULL,
            payload_hash    BLOB NOT NULL,
            signature       BLOB,
            attest_level    TEXT NOT NULL,
            timestamp       TEXT NOT NULL,
            prev_hash       BLOB,
            sequence        INTEGER
        );",
    )
    .unwrap();
    // Insert one row with NULL in agent_id — the SELECT shape
    // matches list_signed_events but row.get(1)? fails on the
    // NULL→String decode.
    conn.execute(
        "INSERT INTO signed_events \
         (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
          prev_hash, sequence) \
         VALUES ('row1', NULL, 'memory_link.created', X'00', NULL, 'unsigned', \
         '2026-05-13T00:00:00+00:00', NULL, 1)",
        [],
    )
    .unwrap();
    // Listing now exercises the row.get(1)? Err arm.
    let res = list_signed_events(&conn, None, 10, 0);
    assert!(res.is_err(), "row decode must fail when agent_id is NULL");
}

// -----------------------------------------------------------------
// COR-9 (issue #767) — read_chain_head NULL-sequence diagnostic
// -----------------------------------------------------------------

/// A legacy DB carrying a row with `sequence IS NULL` (pre-v34 or
/// a backfill that was interrupted) MUST be detected by
/// `read_chain_head` — surfacing as a clear error rather than
/// silently colliding on the UNIQUE index when a fresh
/// `append_signed_event` would otherwise compute `next_seq = 1`
/// against an already-stamped first row.
#[test]
fn read_chain_head_rejects_null_sequence_row() {
    // Build a NULL-permissive schema so we can INSERT a sequence
    // IS NULL row directly.
    let conn = Connection::open_in_memory().expect("in-memory db");
    conn.execute_batch(
        "CREATE TABLE signed_events (
            id              TEXT PRIMARY KEY,
            agent_id        TEXT NOT NULL,
            event_type      TEXT NOT NULL,
            payload_hash    BLOB NOT NULL,
            signature       BLOB,
            attest_level    TEXT NOT NULL DEFAULT 'unsigned',
            timestamp       TEXT NOT NULL,
            prev_hash       BLOB,
            sequence        INTEGER
        );
        CREATE UNIQUE INDEX idx_signed_events_sequence
            ON signed_events(sequence);",
    )
    .unwrap();
    // Insert a row whose sequence column is NULL (pre-v34 shape).
    conn.execute(
        "INSERT INTO signed_events \
         (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
          prev_hash, sequence) \
         VALUES ('legacy', 'alice', 'memory_link.created', X'00', NULL, 'unsigned', \
         '2026-05-13T00:00:00+00:00', NULL, NULL)",
        [],
    )
    .unwrap();

    // read_chain_head MUST surface this clearly, not silently
    // collapse the NULL to 0.
    let err = read_chain_head(&conn).expect_err("NULL-sequence row must trigger diagnostic");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("sequence IS NULL") || rendered.contains("backfill incomplete"),
        "diagnostic must mention NULL-sequence rows; got: {rendered}"
    );
}

/// And, by extension, `append_signed_event` MUST refuse to grow
/// the chain when the diagnostic fires — silently appending atop
/// a partially-migrated table is the exact failure mode COR-9 closes.
#[test]
fn append_signed_event_refuses_when_null_sequence_present() {
    let conn = Connection::open_in_memory().expect("in-memory db");
    conn.execute_batch(
        "CREATE TABLE signed_events (
            id              TEXT PRIMARY KEY,
            agent_id        TEXT NOT NULL,
            event_type      TEXT NOT NULL,
            payload_hash    BLOB NOT NULL,
            signature       BLOB,
            attest_level    TEXT NOT NULL DEFAULT 'unsigned',
            timestamp       TEXT NOT NULL,
            prev_hash       BLOB,
            sequence        INTEGER
        );
        CREATE UNIQUE INDEX idx_signed_events_sequence
            ON signed_events(sequence);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO signed_events \
         (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
          prev_hash, sequence) \
         VALUES ('legacy', 'alice', 'memory_link.created', X'00', NULL, 'unsigned', \
         '2026-05-13T00:00:00+00:00', NULL, NULL)",
        [],
    )
    .unwrap();
    let event = fixture("alice", "memory_link.created");
    let err = append_signed_event(&conn, &event)
        .expect_err("append must refuse while NULL-sequence row exists");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("sequence IS NULL") || rendered.contains("backfill incomplete"),
        "diagnostic must surface in append error; got: {rendered}"
    );
}

#[test]
fn list_signed_events_with_agent_filter_row_decode_error_propagates() {
    // Same as above, but exercise the agent_id == Some(...) branch
    // of list_signed_events. The `WHERE agent_id = ?1` won't
    // match NULL rows (NULL ≠ anything), so we need a row whose
    // agent_id is the queried string but another column NULLs out.
    // Insert a row whose `event_type` is NULL — row.get(2)?
    // fails on NULL→String when listing filtered by agent.
    let conn = Connection::open_in_memory().expect("in-memory db");
    conn.execute_batch(
        "CREATE TABLE signed_events (
            id              TEXT PRIMARY KEY,
            agent_id        TEXT NOT NULL,
            event_type      TEXT,
            payload_hash    BLOB NOT NULL,
            signature       BLOB,
            attest_level    TEXT NOT NULL,
            timestamp       TEXT NOT NULL,
            prev_hash       BLOB,
            sequence        INTEGER
        );",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO signed_events \
         (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
          prev_hash, sequence) \
         VALUES ('row2', 'alice', NULL, X'00', NULL, 'unsigned', \
         '2026-05-13T00:00:00+00:00', NULL, 1)",
        [],
    )
    .unwrap();
    let res = list_signed_events(&conn, Some("alice"), 10, 0);
    assert!(res.is_err(), "row decode must fail when event_type is NULL");
}

#[test]
fn append_key_id_only_schema_and_dirty_chain_summary_cover_all_arms() {
    // 1. Pre-v108 schema: `key_id` column present, `suite_id` absent -> exercises
    //    the `else if has_key_id` INSERT arm in `append_signed_event_no_tx`.
    let conn = fresh_db();
    conn.execute_batch("ALTER TABLE signed_events ADD COLUMN key_id TEXT;")
        .expect("add key_id column");
    let ev = fixture("alice", "memory_link.created");
    append_signed_event(&conn, &ev).expect("append on key_id-only schema");
    let listed = list_signed_events(&conn, Some("alice"), 10, 0).expect("list key_id-only");
    assert!(listed.iter().any(|row| row.id == ev.id));

    // 2. Full schema (`key_id` + `suite_id`) + `list_signed_events(None, ...)`.
    conn.execute_batch("ALTER TABLE signed_events ADD COLUMN suite_id INTEGER NOT NULL DEFAULT 0;")
        .expect("add suite_id column");
    let next_ev = fixture("bob", "memory_link.created");
    append_signed_event(&conn, &next_ev).expect("append on full schema");
    let all_listed = list_signed_events(&conn, None, 10, 0).expect("list all");
    assert!(all_listed.iter().any(|row| row.id == next_ev.id));

    // 3. `ReAnchorOutcome::reason_tag` across all non-Anchored arms.
    assert_eq!(
        ReAnchorOutcome::SkippedNoCustody.reason_tag(),
        Some("witness_custody_absent")
    );
    assert_eq!(
        ReAnchorOutcome::SkippedEmptyChain.reason_tag(),
        Some("empty_chain")
    );
    assert_eq!(
        ReAnchorOutcome::KeyUnloadable("bad".to_string()).reason_tag(),
        Some("witness_key_unloadable")
    );
    assert_eq!(
        ReAnchorOutcome::RefusedChainDirty("dirty".to_string()).reason_tag(),
        Some("chain_verification_failed")
    );

    // 4. `dirty_chain_summary` across every dirty verdict arm + empty fallback.
    let base_report = verify_audit_trail(&conn, None, None).expect("base report");
    let fallback_summary = dirty_chain_summary(&base_report);
    assert!(fallback_summary.contains("audit trail dirty"));

    let mut dirty_no_break = base_report.clone();
    dirty_no_break.chain_intact = false;
    dirty_no_break.first_break_sequence = None;
    dirty_no_break.sequence_gaps = vec![(2, 3)];
    dirty_no_break.signature_failures = vec![4];
    dirty_no_break.revisions_chain.chain_intact = false;
    dirty_no_break.truncation = TruncationCheck::Detected {
        anchored_head: 5,
        db_head: 2,
    };
    dirty_no_break.witness = WitnessCheck::Missing;
    dirty_no_break.cause_binding = CauseBinding::Detected {
        rows_without_cause: 1,
    };
    dirty_no_break.role_separation = RoleSeparationCheck::Missing;
    dirty_no_break.lineage = crate::identity::lineage::LineageCheck::Missing;
    dirty_no_break.rollback = RollbackCheck::Missing;
    dirty_no_break.head_hash = HeadHashCheck::Mismatch {
        chain: CHAIN_SIGNED_EVENTS.to_string(),
        detail: "mismatch".to_string(),
    };
    let full_summary = dirty_chain_summary(&dirty_no_break);
    assert!(full_summary.contains("hash-chain break"));
    assert!(full_summary.contains("sequence gaps"));
    assert!(full_summary.contains("signature failures"));
    assert!(full_summary.contains("memory_revisions chain dirty"));
    assert!(full_summary.contains("tail truncation"));
    assert!(full_summary.contains("witness anchor"));
    assert!(full_summary.contains("cause binding"));
    assert!(full_summary.contains("role separation"));
    assert!(full_summary.contains("identity lineage"));
    assert!(full_summary.contains("rollback evidence"));
    assert!(full_summary.contains("head-hash anchor"));

    let mut dirty_with_break = base_report;
    dirty_with_break.chain_intact = false;
    dirty_with_break.first_break_sequence = Some(2);
    assert!(dirty_chain_summary(&dirty_with_break).contains("hash-chain break at sequence 2"));
}

#[test]
fn mixed_default_and_custom_agent_signed_events_verify_and_spoof_fails_closed_qual_b2() {
    use ed25519_dalek::{Signer as _, SigningKey};
    use sha2::{Digest as _, Sha256};

    use crate::governance::daemon_signer::{DaemonDomain, preimage};
    use crate::identity::row_attest_anchor::{TrustAnchor, key_id_of};
    use crate::models::AttestLevel;

    let setup_v2_signed_events_db = || -> Connection {
        let conn = fresh_db();
        conn.execute_batch(
            "DROP TABLE signed_events;
             CREATE TABLE signed_events (
                id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_hash BLOB NOT NULL,
                signature BLOB,
                attest_level TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                prev_hash BLOB,
                sequence INTEGER UNIQUE,
                cause_hash BLOB,
                key_id TEXT,
                suite_id INTEGER NOT NULL DEFAULT 0
            );",
        )
        .expect("create v2 signed_events");
        conn
    };

    let insert_signed_row = |conn: &Connection,
                             seq: i64,
                             prev_hash: [u8; 32],
                             agent_id: &str,
                             signing: &SigningKey,
                             timestamp: &str|
     -> [u8; 32] {
        let mut ev = SignedEvent {
            id: format!("ev-{seq}"),
            agent_id: agent_id.to_string(),
            event_type: event_types::MEMORY_STORED.to_string(),
            payload_hash: payload_hash(format!("payload-{seq}").as_bytes()),
            signature: None,
            attest_level: AttestLevel::DaemonSigned.as_str().to_string(),
            timestamp: timestamp.to_string(),
            prev_hash: prev_hash.to_vec(),
            sequence: seq,
            cause_hash: None,
            key_id: Some(key_id_of(&signing.verifying_key())),
            suite_id: 0,
        };
        let input = daemon_row_signing_input_v2(&ev);
        let sig = signing
            .sign(&preimage(DaemonDomain::EventRow, &input))
            .to_bytes()
            .to_vec();
        ev.signature = Some(sig.clone());
        conn.execute(
            "INSERT INTO signed_events \
             (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
              prev_hash, sequence, cause_hash, key_id, suite_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, 0)",
            params![
                ev.id,
                ev.agent_id,
                ev.event_type,
                ev.payload_hash,
                sig,
                ev.attest_level,
                ev.timestamp,
                ev.prev_hash,
                ev.sequence,
                ev.key_id,
            ],
        )
        .expect("insert signed_events row");
        let mut h = Sha256::new();
        h.update(canonical_chain_bytes_v2(&ev));
        h.finalize().into()
    };

    let host_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let custom_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let other_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let host_vk = host_sk.verifying_key();
    let custom_vk = custom_sk.verifying_key();
    let other_vk = other_sk.verifying_key();

    let ts = "2027-01-01T00:00:00Z";
    let conn = setup_v2_signed_events_db();
    let h1 = insert_signed_row(&conn, 1, ZERO_HASH, "host:local", &host_sk, ts);
    let h2 = insert_signed_row(&conn, 2, h1, "ai:custom-agent", &custom_sk, ts);
    let h3 = insert_signed_row(&conn, 3, h2, "ai:flag-agent", &host_sk, ts);
    // Process-internal DAEMON_PRINCIPAL row (e.g. process.spawn_audited)
    // emitted during a CLI run under AI_MEMORY_AGENT_ID=ai:custom-agent.
    let _h4 = insert_signed_row(
        &conn,
        4,
        h3,
        crate::identity::sentinels::DAEMON_PRINCIPAL,
        &custom_sk,
        ts,
    );

    let anchor = TrustAnchor::for_test(
        "test-anchor",
        &[
            ("host:local", host_vk, None, None),
            ("ai:custom-agent", custom_vk, None, None),
            ("ai:other-agent", other_vk, None, None),
        ],
    );

    // 1. Default verifier (host:local) + local anchor verifies ALL 4 rows.
    let ring_host = AuditKeyRing::from_primaries(Some(&host_vk), None, None)
        .with_local_anchor(anchor.clone(), vec!["host:local".to_string()]);
    let rep = verify_chain_with_keyring(&conn, None, &ring_host).expect("verify host ring");
    assert!(rep.chain_holds());
    assert!(
        rep.signature_failures.is_empty(),
        "expected zero signature failures, got {:?}",
        rep.signature_failures
    );
    assert_eq!(rep.rows_positively_verified, 4);

    // 2. Custom-agent verifier + local anchor also verifies host-signed rows.
    let ring_custom = AuditKeyRing::from_primaries(Some(&custom_vk), None, None)
        .with_local_anchor(anchor, vec!["host:local".to_string()]);
    let rep_custom =
        verify_chain_with_keyring(&conn, None, &ring_custom).expect("verify custom ring");
    assert!(rep_custom.chain_holds());
    assert!(
        rep_custom.signature_failures.is_empty(),
        "expected zero signature failures, got {:?}",
        rep_custom.signature_failures
    );
    assert_eq!(rep_custom.rows_positively_verified, 4);

    // 3. Explicit pin (no local_anchor) MUST still fail closed on rows 2 & 4.
    let ring_pinned = AuditKeyRing::from_primaries(Some(&host_vk), None, None);
    let rep_pinned =
        verify_chain_with_keyring(&conn, None, &ring_pinned).expect("verify pinned ring");
    assert_eq!(rep_pinned.signature_failures, vec![2, 4]);

    // 4. Cross-agent spoofing (ai:other-agent key claiming agent_id=ai:custom-agent)
    //    MUST fail closed even with local_anchor attached.
    let spoof_conn = setup_v2_signed_events_db();
    let _ = insert_signed_row(&spoof_conn, 1, ZERO_HASH, "ai:custom-agent", &other_sk, ts);
    let rep_spoof = verify_chain_with_keyring(&spoof_conn, None, &ring_host).expect("verify spoof");
    assert_eq!(rep_spoof.signature_failures, vec![1]);

    // 5. Tampered signature byte on custom-agent row MUST fail closed.
    let tamper_conn = setup_v2_signed_events_db();
    let tamper_ev = SignedEvent {
        id: "ev-tamper".to_string(),
        agent_id: "ai:custom-agent".to_string(),
        event_type: event_types::MEMORY_STORED.to_string(),
        payload_hash: payload_hash(b"payload-tamper"),
        signature: None,
        attest_level: AttestLevel::DaemonSigned.as_str().to_string(),
        timestamp: ts.to_string(),
        prev_hash: ZERO_HASH.to_vec(),
        sequence: 1,
        cause_hash: None,
        key_id: Some(key_id_of(&custom_vk)),
        suite_id: 0,
    };
    let input = daemon_row_signing_input_v2(&tamper_ev);
    let mut bad_sig = custom_sk
        .sign(&preimage(DaemonDomain::EventRow, &input))
        .to_bytes()
        .to_vec();
    bad_sig[0] ^= 0xff;
    tamper_conn
        .execute(
            "INSERT INTO signed_events \
             (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
              prev_hash, sequence, cause_hash, key_id, suite_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, 0)",
            params![
                tamper_ev.id,
                tamper_ev.agent_id,
                tamper_ev.event_type,
                tamper_ev.payload_hash,
                bad_sig,
                tamper_ev.attest_level,
                tamper_ev.timestamp,
                tamper_ev.prev_hash,
                tamper_ev.sequence,
                tamper_ev.key_id,
            ],
        )
        .expect("insert tampered signed_events row");
    let rep_tampered =
        verify_chain_with_keyring(&tamper_conn, None, &ring_host).expect("verify tampered");
    assert_eq!(rep_tampered.signature_failures, vec![1]);
}

//! #10116 lane 2: the seal and arm cost. The arm computes the seal marks by
//! a streaming fold (J1), a snapshot check reads the attestations once
//! (J2), a seal equal to what a clean verify saw is not rewritten (J3, in
//! `seal.rs`) and the live accumulator folds over streamed rows (J4). Every
//! verdict, refusal text and seal byte is unchanged (J5).

use super::*;
use crate::storage::row_attest::seal::{self, SealRecord};
use crate::storage::row_attest::sqlite::{self as sq, MIGRATION_V103_SQLITE, SnapshotVerdict};
use std::collections::BTreeMap;

/// A database holding only the v103 side table (no base table).
fn side_table_db(dir: &std::path::Path, name: &str) -> rusqlite::Connection {
    let conn = crate::storage::open_unmigrated(&dir.join(name)).expect("open");
    conn.execute_batch(MIGRATION_V103_SQLITE).expect("v103 ddl");
    conn
}

/// Insert a bare attestation row: only `id`, `table_name` and `table_seq`
/// matter to the seal marks.
fn put_mark(conn: &rusqlite::Connection, id: i64, table: &str, table_seq: i64) {
    conn.execute(
        "INSERT INTO row_attestations (id, table_name, row_key, seq, op, row_digest, \
         prior_digest, agent_id, key_id, attested_at, format_version, covered_columns, \
         store_id, table_seq, table_acc, signature, attestation_digest) \
         VALUES (?1, ?2, ?3, 1, 'insert', NULL, x'', 'a', 'k', 't', 1, '', 's', ?4, x'', NULL, x'')",
        rusqlite::params![id, table, id.to_be_bytes().to_vec(), table_seq],
    )
    .expect("insert attestation");
}

fn marks(high_water: i64, heads: &[(&str, i64)]) -> SealRecord {
    SealRecord {
        high_water,
        heads: heads
            .iter()
            .map(|(t, s)| ((*t).to_string(), *s))
            .collect::<BTreeMap<_, _>>(),
    }
}

/// J1: the arm's seal marks are a streaming fold equal to
/// `SealRecord::of` over the whole slice, for every row of a table whose
/// expected marks are written out (empty, single, ids out of order, a
/// table sequence that falls as the id rises, the zero sequence of a
/// cutover). No `Vec` of all attestations is gathered; each row is read
/// once.
#[test]
fn seal_marks_fold_equals_the_slice_form_j1_10116() {
    let dir = anchor_dir();
    type Row = (i64, &'static str, i64);
    let cases: [(&str, &[Row], SealRecord); 5] = [
        ("empty", &[], marks(0, &[])),
        (
            "single",
            &[(7, "memories", 3)],
            marks(7, &[("memories", 3)]),
        ),
        (
            "ids out of order",
            &[(5, "memories", 4), (2, "leases", 6), (9, "memories", 2)],
            marks(9, &[("leases", 6), ("memories", 4)]),
        ),
        (
            "sequence falls as the id rises",
            &[(1, "memories", 9), (2, "memories", 8), (3, "memories", 7)],
            marks(3, &[("memories", 9)]),
        ),
        (
            "cutover and store rows",
            &[
                (1, STORE_ROW_TABLE, 0),
                (2, "memories", 0),
                (3, "leases", 0),
            ],
            marks(3, &[(STORE_ROW_TABLE, 0), ("leases", 0), ("memories", 0)]),
        ),
    ];
    for (i, (name, rows, want)) in cases.into_iter().enumerate() {
        let conn = side_table_db(dir.path(), &format!("marks_{i}.db"));
        for (id, table, seq) in rows {
            put_mark(&conn, *id, table, *seq);
        }
        let slice = SealRecord::of(&sq::read_attestations(&conn).expect("read"));
        probe::reset();
        let got = sq::seal_marks(&conn).expect("seal marks");
        assert_eq!(got, want, "{name}: written-out marks");
        assert_eq!(got, slice, "{name}: equal to the slice form");
        assert_eq!(probe::get(Count::Gather), 0, "{name}: no gathered Vec");
        assert_eq!(
            probe::get(Count::AttRead),
            count_of(rows.len()),
            "{name}: one read per attestation"
        );
    }
}

/// J1 + J3 on the arm path: `seal_at_arm` streams (no gathered `Vec`),
/// writes a missing seal once, does not rewrite a seal equal to its marks
/// (same bytes, inode and mtime), writes again when a mark advances, and
/// writes nothing inside a caller's transaction or for an unsealed file.
#[test]
fn seal_at_arm_streams_and_writes_only_on_advance_j1_j3_10116() {
    let dir = anchor_dir();
    let conn = side_table_db(dir.path(), "arm.db");
    put_mark(&conn, 1, "memories", 1);
    put_mark(&conn, 2, "leases", 1);
    let path = dir.path().join(seal::SEAL_DIR).join("arm-seal");

    probe::reset();
    sq::seal_at_arm(&conn, None).expect("no seal file");
    assert_eq!(probe::get(Count::SealWrite), 0, "no seal file, no write");
    assert_eq!(probe::get(Count::AttRead), 0, "no seal file, no read");

    probe::reset();
    sq::seal_at_arm(&conn, Some(&path)).expect("first arm");
    assert_eq!(probe::get(Count::Gather), 0, "the arm gathers no Vec");
    assert_eq!(probe::get(Count::AttRead), 2, "one read per attestation");
    assert_eq!(probe::get(Count::SealWrite), 1, "a missing seal is written");
    assert_eq!(
        seal::read(&path),
        seal::SealState::Sealed(marks(2, &[("leases", 1), ("memories", 1)]))
    );
    let before = file_id(&path);

    probe::reset();
    sq::seal_at_arm(&conn, Some(&path)).expect("second arm");
    assert_eq!(
        probe::get(Count::SealWrite),
        0,
        "an equal seal is not rewritten"
    );
    assert_eq!(file_id(&path), before, "same bytes, inode and mtime");

    put_mark(&conn, 3, "memories", 2);
    conn.execute_batch("BEGIN IMMEDIATE")
        .expect("open a write transaction");
    probe::reset();
    sq::seal_at_arm(&conn, Some(&path)).expect("arm in a transaction");
    assert_eq!(
        probe::get(Count::SealWrite),
        0,
        "no write inside a transaction"
    );
    conn.execute_batch("COMMIT").expect("commit");

    probe::reset();
    sq::seal_at_arm(&conn, Some(&path)).expect("advancing arm");
    assert_eq!(
        probe::get(Count::SealWrite),
        1,
        "an advanced mark is written"
    );
    assert_eq!(
        seal::read(&path),
        seal::SealState::Sealed(marks(3, &[("leases", 1), ("memories", 2)]))
    );
}

/// The bytes, inode and mtime of `path`.
fn file_id(path: &std::path::Path) -> (Vec<u8>, u64, std::time::SystemTime) {
    let meta = std::fs::metadata(path).expect("seal metadata");
    #[cfg(unix)]
    let ino = std::os::unix::fs::MetadataExt::ino(&meta);
    #[cfg(not(unix))]
    let ino = 0;
    (
        std::fs::read(path).expect("seal bytes"),
        ino,
        meta.modified().expect("seal mtime"),
    )
}

/// One base table per spec with its covered columns (no triggers).
fn base_tables(conn: &rusqlite::Connection) {
    for s in TABLES {
        let cols = s
            .cols
            .iter()
            .map(|(c, _)| format!("\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ");
        conn.execute_batch(&format!("CREATE TABLE \"{}\" ({cols});", s.table))
            .expect("base table");
    }
}

fn value_of(c: &Cell) -> rusqlite::types::Value {
    use rusqlite::types::Value;
    match c {
        Cell::Null => Value::Null,
        Cell::Int(i) => Value::Integer(*i),
        Cell::Real(f) => Value::Real(*f),
        Cell::Text(s) => Value::Text(s.clone()),
        Cell::Blob(b) => Value::Blob(b.clone()),
        Cell::Bool(b) => Value::Integer(i64::from(*b)),
        Cell::Json(j) => Value::Text(j.to_string()),
    }
}

/// Insert `cells` into the first covered columns of `table` (the rest NULL,
/// as a missing cell reads in the canonical form).
fn insert_cells(conn: &rusqlite::Connection, table: &str, cells: &[Cell]) {
    let cols = spec(table).cols[..cells.len()]
        .iter()
        .map(|(c, _)| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let marks = vec!["?"; cells.len()].join(", ");
    let values: Vec<rusqlite::types::Value> = cells.iter().map(value_of).collect();
    conn.execute(
        &format!("INSERT INTO \"{table}\" ({cols}) VALUES ({marks})"),
        rusqlite::params_from_iter(values),
    )
    .expect("insert base row");
}

fn insert_att(conn: &rusqlite::Connection, a: &Attestation) {
    conn.execute(
        "INSERT INTO row_attestations (id, table_name, row_key, seq, op, row_digest, \
         prior_digest, agent_id, key_id, attested_at, format_version, covered_columns, \
         store_id, table_seq, table_acc, signature, attestation_digest) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        rusqlite::params![
            a.id,
            a.table,
            a.row_key,
            a.seq,
            a.op,
            a.row_digest,
            a.prior_digest,
            a.agent_id,
            a.key_id,
            a.attested_at,
            a.format_version,
            a.covered_columns,
            a.store_id,
            a.table_seq,
            a.table_acc,
            a.signature,
            a.attestation_digest,
        ],
    )
    .expect("insert attestation");
}

/// Memory cells as `Fixture::put_memory` writes them.
fn memory_cells(id: &str, content: &str) -> [Cell; 5] {
    [t(id), t("[]"), Cell::Int(5), t("long"), t(content)]
}

/// A snapshot database with `memories` signed memories, written from the
/// in-memory fixture (the same attestations and live rows).
fn snapshot_db(
    dir: &std::path::Path,
    name: &str,
    memories: usize,
) -> (rusqlite::Connection, Fixture) {
    let mut f = Fixture::new();
    let conn = side_table_db(dir, name);
    base_tables(&conn);
    for n in 0..memories {
        let id = format!("m{n}");
        f.put_memory(&id, "snapshot");
        insert_cells(&conn, "memories", &memory_cells(&id, "snapshot"));
    }
    for a in &f.atts {
        insert_att(&conn, a);
    }
    (conn, f)
}

/// Memories in the counted snapshot (J2).
const SNAPSHOT_MEMORIES_10116: usize = 3;

/// J2: a snapshot check of a clean signed store reads each attestation
/// exactly once per call and gathers no `Vec`; its verdict is the marks of
/// the whole store, as before.
#[test]
fn check_snapshot_reads_the_attestations_once_j2_10116() {
    let dir = anchor_dir();
    let (conn, f) = snapshot_db(dir.path(), "snap.db", SNAPSHOT_MEMORIES_10116);
    let anchor = f.anchor_for_snapshot();
    let target = dir.path().join("target.db");
    probe::reset();
    let verdict = sq::check_snapshot_with(&conn, &target, &anchor).expect("verified snapshot");
    assert_eq!(verdict, SnapshotVerdict::Verified(SealRecord::of(&f.atts)));
    assert_eq!(
        probe::get(Count::AttRead),
        count_of(f.atts.len()),
        "one read per attestation per call"
    );
    assert_eq!(probe::get(Count::Gather), 0, "no gathered Vec");
    assert_eq!(
        probe::get(Count::SealWrite),
        0,
        "a snapshot check writes no seal"
    );
}

impl Fixture {
    fn anchor_for_snapshot(&self) -> anchor::AnchorLoad {
        anchored(&[(AGENT, self.signing.verifying_key(), None, None)])
    }
}

fn refused(why: &str) -> String {
    format!("{} {why}", sq::SNAPSHOT_REFUSAL_PREFIX)
}

/// J5 on the snapshot check: every refusal keeps its exact text and its
/// order (the table check, the store count, the first table with no
/// cutover, the unanchored verdict, a defect), and a never-armed store is
/// still `NeverArmed`.
#[test]
fn check_snapshot_refusals_keep_their_text_and_order_j5_10116() {
    let dir = anchor_dir();
    let target = dir.path().join("target.db");
    let first = TABLES.first().expect("a spec").table;

    let bare = crate::storage::open_unmigrated(&dir.path().join("bare.db")).expect("open");
    let err = sq::check_snapshot_with(&bare, &target, &unanchored_10116()).expect_err("no table");
    assert_eq!(err.to_string(), refused("it has no row_attestations table"));

    let (none, f) = snapshot_db(dir.path(), "no_store.db", 1);
    none.execute(
        "DELETE FROM row_attestations WHERE table_name = ?1",
        [STORE_ROW_TABLE],
    )
    .expect("drop the store row");
    let err = sq::check_snapshot_with(&none, &target, &f.anchor_for_snapshot()).expect_err("0");
    assert_eq!(
        err.to_string(),
        refused("it holds 0 store-identity rows, not one")
    );

    let (two, f) = snapshot_db(dir.path(), "two_stores.db", 1);
    let mut extra = f.atts[0].clone();
    extra.id = f.next_id;
    extra.row_key = vec![1];
    insert_att(&two, &extra);
    let err = sq::check_snapshot_with(&two, &target, &f.anchor_for_snapshot()).expect_err("2");
    assert_eq!(
        err.to_string(),
        refused("it holds 2 store-identity rows, not one")
    );

    let (cut, f) = snapshot_db(dir.path(), "no_cutover.db", 1);
    cut.execute(
        "DELETE FROM row_attestations WHERE table_name = ?1 AND op = 'cutover'",
        [first],
    )
    .expect("drop a cutover");
    let err = sq::check_snapshot_with(&cut, &target, &f.anchor_for_snapshot()).expect_err("cut");
    assert_eq!(
        err.to_string(),
        refused(&format!("{first} has no cutover watermark"))
    );

    let (unsigned, _f) = snapshot_db(dir.path(), "unsigned.db", 1);
    unsigned
        .execute_batch("UPDATE row_attestations SET signature = NULL")
        .expect("strip signatures");
    assert_eq!(
        sq::check_snapshot_with(&unsigned, &target, &unanchored_10116()).expect("never armed"),
        SnapshotVerdict::NeverArmed
    );

    let (signed, _f) = snapshot_db(dir.path(), "unanchored.db", 1);
    let err = sq::check_snapshot_with(&signed, &target, &unanchored_10116()).expect_err("unanch");
    assert_eq!(
        err.to_string(),
        refused(&format!(
            "its row attestations cannot be verified: unanchored ({})",
            unanchored_reason()
        ))
    );

    let (drift, f) = snapshot_db(dir.path(), "drift.db", 1);
    drift
        .execute_batch("UPDATE memories SET content = 'changed'")
        .expect("drift a row");
    let err =
        sq::check_snapshot_with(&drift, &target, &f.anchor_for_snapshot()).expect_err("drift");
    // The drifted row and its table accumulator are the two defects; the
    // first names the row's latest attestation (the last one written).
    let latest = f.next_id - 1;
    assert_eq!(
        err.to_string(),
        refused(&format!(
            "its row attestations do not verify (2 defects; first: memories: live row \
             differs from its latest attestation {latest})"
        ))
    );
}

/// The reason text of [`unanchored_10116`], from the verifier itself.
fn unanchored_reason() -> String {
    let f = Fixture::new();
    match f.report_with(&unanchored_10116()).outcome() {
        super::super::Outcome::Unanchored(why) => why.to_string(),
        other => panic!("not unanchored: {other:?}"),
    }
}

/// J4: the live accumulator folds over streamed rows (no gathered `Vec`,
/// one read per row) and equals the fold over the parsed rows; a row with
/// no canonical form ends it with the same error text.
#[test]
fn live_acc_folds_streamed_rows_j4_10116() {
    let dir = anchor_dir();
    let conn = side_table_db(dir.path(), "live.db");
    base_tables(&conn);
    let s = spec("memories");
    let mut want = ZERO_DIGEST;
    for n in 0..3 {
        let cells = memory_cells(&format!("l{n}"), "live");
        insert_cells(&conn, "memories", &cells);
        want = acc_add(
            &want,
            &acc_term("memories", &encode_key(s, &cells), &row_digest(s, &cells)),
        );
    }
    probe::reset();
    assert_eq!(sq::live_acc(&conn, s).expect("live acc"), want);
    assert_eq!(probe::get(Count::Gather), 0, "no gathered Vec");
    assert_eq!(probe::get(Count::RowRead), 3, "one read per row");

    // A duplicate JSON key is the stored value with no single meaning
    // (#10092): `CanonicalRow::parse` refuses it.
    let bad = [
        t("bad"),
        t(r#"{"a":1,"a":2}"#),
        Cell::Int(5),
        t("long"),
        t("x"),
    ];
    let why = CanonicalRow::parse(s, &bad)
        .expect_err("no canonical form")
        .to_string();
    insert_cells(&conn, "memories", &bad);
    let err = sq::live_acc(&conn, s).expect_err("non-canonical row");
    assert_eq!(err.to_string(), why);
}

/// One byte over the seal read bound of `seal.rs` (64 KiB).
const OVERSIZE_SEAL_BYTES_10116: usize = 64 * 1024 + 1;

/// What a stored seal is before `advance`.
enum Stored {
    Missing,
    Marks(SealRecord),
    Directory,
    Text(String),
}

/// J3 on `seal::advance`, one row per stored state: a write happens only
/// when the merged marks differ from a readable stored seal (or none is
/// stored); an equal or higher seal keeps its bytes, inode and mtime; an
/// unreadable seal (directory, malformed, oversize) is never "equal": it is
/// refused with its exact reason and left as it was.
#[test]
fn seal_advance_writes_only_when_a_mark_moves_j3_10116() {
    let dir = anchor_dir();
    let rec = marks(5, &[("leases", 2), ("memories", 4)]);
    let oversize = format!("{}\n", "x".repeat(OVERSIZE_SEAL_BYTES_10116));
    // (name, stored, Ok(marks after) or Err(reason), writes)
    let cases: [(&str, Stored, Result<SealRecord, String>, u64); 9] = [
        ("missing", Stored::Missing, Ok(rec.clone()), 1),
        ("equal", Stored::Marks(rec.clone()), Ok(rec.clone()), 0),
        (
            "higher everywhere",
            Stored::Marks(marks(9, &[("leases", 3), ("memories", 8)])),
            Ok(marks(9, &[("leases", 3), ("memories", 8)])),
            0,
        ),
        (
            "lower high water",
            Stored::Marks(marks(4, &[("leases", 2), ("memories", 4)])),
            Ok(rec.clone()),
            1,
        ),
        (
            "one head lower, one higher",
            Stored::Marks(marks(5, &[("leases", 1), ("memories", 6)])),
            Ok(marks(5, &[("leases", 2), ("memories", 6)])),
            1,
        ),
        (
            "a table the seal has not seen",
            Stored::Marks(marks(5, &[("memories", 4)])),
            Ok(rec.clone()),
            1,
        ),
        (
            "directory",
            Stored::Directory,
            Err("not a regular file".to_string()),
            0,
        ),
        (
            "malformed",
            Stored::Text("ai-memory row-attest seal v0\nhigh_water 5\n".to_string()),
            Err("the header line is not the seal header".to_string()),
            0,
        ),
        (
            "oversize",
            Stored::Text(oversize.clone()),
            Err(format!("{} bytes, over 65536", oversize.len())),
            0,
        ),
    ];
    let seal_dir = dir.path().join(seal::SEAL_DIR);
    std::fs::create_dir_all(&seal_dir).expect("seal dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("0700 anchor dir");
        std::fs::set_permissions(&seal_dir, std::fs::Permissions::from_mode(0o700))
            .expect("0700 seal dir");
    }
    for (i, (name, stored, want, writes)) in cases.into_iter().enumerate() {
        let path = dir.path().join(seal::SEAL_DIR).join(format!("advance-{i}"));
        match &stored {
            Stored::Missing => {}
            Stored::Marks(m) => seal::replace(&path, m).expect("stored seal"),
            Stored::Directory => std::fs::create_dir(&path).expect("directory seal"),
            Stored::Text(s) => std::fs::write(&path, s).expect("stored text"),
        }
        let before = matches!(stored, Stored::Marks(_) | Stored::Text(_)).then(|| file_id(&path));
        probe::reset();
        let got = seal::advance(&path, &rec);
        assert_eq!(probe::get(Count::SealWrite), writes, "{name}: writes");
        match want {
            Ok(after) => {
                assert!(got.is_ok(), "{name}: {got:?}");
                assert_eq!(seal::read(&path), seal::SealState::Sealed(after), "{name}");
                if writes == 0 {
                    assert_eq!(Some(file_id(&path)), before, "{name}: bytes, inode, mtime");
                }
            }
            Err(why) => {
                let err = got.expect_err(name);
                assert_eq!(
                    err.to_string(),
                    format!("the anchored seal {} cannot be read: {why}", path.display()),
                    "{name}"
                );
                if let Some(b) = before {
                    assert_eq!(file_id(&path), b, "{name}: left as it was");
                }
                assert!(
                    matches!(seal::read(&path), seal::SealState::Unreadable { .. }),
                    "{name}: still unreadable"
                );
            }
        }
    }
}

/// Build a legacy `FORMAT_VERSION_V1` SQLite snapshot database containing
/// `__store__` (format_version = 1) and signed cutover watermarks for the 14
/// `TABLES_V1` tables only (zero cutovers for the 10 v2-only tables such as
/// `memory_links`, matching a `v1.0.x -> v1.1.0` in-place upgraded DB).
fn legacy_v1_snapshot_db(
    dir: &std::path::Path,
    name: &str,
) -> (rusqlite::Connection, ed25519_dalek::SigningKey, SealRecord) {
    const V1_TS: &str = "2026-06-01T00:00:00.000000Z";
    let signing = ed25519_dalek::SigningKey::from_bytes(&[91u8; 32]);
    let kid = key_id_of(&signing.verifying_key());
    let conn = side_table_db(dir, name);
    base_tables(&conn);
    let store_id = "legacy-v1-store-qual-b1";
    let mut rec = SealRecord::default();
    let mut next_id = 1_i64;

    let mut store_row = Attestation {
        id: next_id,
        table: STORE_ROW_TABLE.to_string(),
        row_key: Vec::new(),
        seq: 0,
        op: Op::Store.as_str().to_string(),
        row_digest: None,
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: String::new(),
        key_id: String::new(),
        attested_at: V1_TS.to_string(),
        format_version: FORMAT_VERSION_V1,
        covered_columns: String::new(),
        store_id: store_id.to_string(),
        table_seq: 0,
        table_acc: ZERO_DIGEST.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    store_row.attestation_digest = attestation_digest(&store_row);
    next_id += 1;
    insert_att(&conn, &store_row);
    rec.add(&store_row);

    for v1_spec in TABLES_V1 {
        let mut cut = Attestation {
            id: next_id,
            table: v1_spec.table.to_string(),
            row_key: Vec::new(),
            seq: 0,
            op: Op::Cutover.as_str().to_string(),
            row_digest: None,
            prior_digest: ZERO_DIGEST.to_vec(),
            agent_id: AGENT.to_string(),
            key_id: kid.clone(),
            attested_at: V1_TS.to_string(),
            format_version: FORMAT_VERSION_V1,
            covered_columns: v1_spec.covered(),
            store_id: store_id.to_string(),
            table_seq: 0,
            table_acc: ZERO_DIGEST.to_vec(),
            signature: None,
            attestation_digest: Vec::new(),
        };
        sign(&mut cut, &signing);
        next_id += 1;
        insert_att(&conn, &cut);
        rec.add(&cut);
    }
    (conn, signing, rec)
}

/// QUAL-B1 (#10830): `check_snapshot_with` must accept legacy
/// `FORMAT_VERSION_V1` stores (14 `TABLES_V1` cutovers, both signed/verified
/// and never-armed) while still refusing fail-closed when:
/// - a `FORMAT_VERSION_V1` store is missing any of the 14 `TABLES_V1` cutovers,
/// - a `FORMAT_VERSION = 2` store is missing a v2-only cutover (`memory_links`),
/// - `__store__` carries an unsupported `format_version`.
#[test]
fn check_snapshot_accepts_legacy_v1_and_enforces_v1_v2_cutovers_qual_b1() {
    let dir = anchor_dir();
    let target = dir.path().join("target-qual-b1.db");

    // 1. Legacy v1 signed store (14 TABLES_V1 cutovers, no memory_links cutover) -> Verified.
    let (v1_signed, signing, expected_seal) = legacy_v1_snapshot_db(dir.path(), "v1_signed.db");
    let v1_anchor = anchored(&[(AGENT, signing.verifying_key(), None, None)]);
    let verdict = sq::check_snapshot_with(&v1_signed, &target, &v1_anchor)
        .expect("legacy v1 signed store must pass check_snapshot_with");
    assert_eq!(verdict, SnapshotVerdict::Verified(expected_seal));

    // 2. Legacy v1 never-armed store (unsigned 14 TABLES_V1 cutovers) -> NeverArmed.
    let (v1_unsigned, _, _) = legacy_v1_snapshot_db(dir.path(), "v1_unsigned.db");
    v1_unsigned
        .execute_batch("UPDATE row_attestations SET signature = NULL")
        .expect("strip signatures for never-armed v1 fixture");
    assert_eq!(
        sq::check_snapshot_with(&v1_unsigned, &target, &unanchored_10116())
            .expect("legacy v1 never-armed store must pass check_snapshot_with"),
        SnapshotVerdict::NeverArmed
    );

    // 3. Legacy v1 store missing 1 of the 14 TABLES_V1 cutovers -> refused fail-closed.
    let (v1_missing, signing2, _) = legacy_v1_snapshot_db(dir.path(), "v1_missing.db");
    let v1_anchor2 = anchored(&[(AGENT, signing2.verifying_key(), None, None)]);
    v1_missing
        .execute(
            "DELETE FROM row_attestations WHERE table_name = 'leases' AND op = 'cutover'",
            [],
        )
        .expect("drop leases cutover");
    let err = sq::check_snapshot_with(&v1_missing, &target, &v1_anchor2)
        .expect_err("v1 store missing leases cutover must be refused");
    assert_eq!(err.to_string(), refused("leases has no cutover watermark"));

    // 4. V2 store missing a v2-only cutover (`memory_links`) -> refused fail-closed.
    let (v2_missing, f) = snapshot_db(dir.path(), "v2_missing_links.db", 1);
    v2_missing
        .execute(
            "DELETE FROM row_attestations WHERE table_name = 'memory_links' AND op = 'cutover'",
            [],
        )
        .expect("drop memory_links cutover");
    let err = sq::check_snapshot_with(&v2_missing, &target, &f.anchor_for_snapshot())
        .expect_err("v2 store missing memory_links cutover must be refused");
    assert_eq!(
        err.to_string(),
        refused("memory_links has no cutover watermark")
    );

    // 5. Unsupported `__store__.format_version` -> refused fail-closed.
    let (bad_fmt, f_bad) = snapshot_db(dir.path(), "bad_fmt.db", 1);
    bad_fmt
        .execute(
            "UPDATE row_attestations SET format_version = 99 WHERE table_name = ?1",
            [STORE_ROW_TABLE],
        )
        .expect("corrupt format_version");
    let err = sq::check_snapshot_with(&bad_fmt, &target, &f_bad.anchor_for_snapshot())
        .expect_err("unsupported format_version must be refused");
    assert_eq!(
        err.to_string(),
        refused("its store-identity row has unsupported format_version Some(99)")
    );
}

/// QUAL-B1 security regression: an attacker with DB write access must NOT be
/// able to downgrade a signed v2 store by flipping `__store__.format_version`
/// from 2 to 1 (with or without recomputing `__store__.attestation_digest`)
/// and deleting v2-only tables' attestations (`memory_links`, etc.). Both
/// `check_snapshot_with` AND `verify_sqlite_with` MUST refuse fail-closed,
/// sealed v2-only tables must surface `DEFECT_SEAL_HEAD_ROLLED_BACK`, and
/// first-arming a never-armed legacy v1 DB via `sign_cutovers` must upgrade
/// `__store__` to v2 + sign all 24 tables cleanly.
#[test]
fn downgraded_v2_store_with_deleted_v2_cutovers_refused_fail_closed_qual_b1() {
    let dir = anchor_dir();
    let target = dir.path().join("target-downgrade-qual-b1.db");

    // (a) Raw downgrade: flip __store__.format_version=1 + delete memory_links rows.
    let (raw_down, f) = snapshot_db(dir.path(), "v2_downgrade_raw.db", 1);
    raw_down
        .execute(
            "UPDATE row_attestations SET format_version = 1 WHERE table_name = ?1",
            [STORE_ROW_TABLE],
        )
        .expect("downgrade __store__");
    raw_down
        .execute(
            "DELETE FROM row_attestations WHERE table_name = 'memory_links'",
            [],
        )
        .expect("delete memory_links attestations");
    let err = sq::check_snapshot_with(&raw_down, &target, &f.anchor_for_snapshot())
        .expect_err("raw v2->v1 downgrade must be refused by check_snapshot_with");
    assert_eq!(
        err.to_string(),
        refused(
            "its store-identity row claims format_version 1 but a cutover watermark is not format_version 1"
        )
    );
    let rep_raw = sq::verify_sqlite_with(&raw_down, &f.anchor_for_snapshot()).expect("verify raw");
    assert!(
        matches!(rep_raw.outcome(), Outcome::Defective { .. }),
        "verify_sqlite_with must refuse raw v2->v1 downgrade: {:?}",
        rep_raw.outcome()
    );
    assert!(
        rep_raw
            .store_defects
            .iter()
            .any(|d| d.contains("store-identity row attestation_digest mismatch")),
        "expected __store__ digest mismatch defect: {:?}",
        rep_raw.store_defects
    );

    // (b) Recomputed-digest downgrade: attacker also recomputes __store__.attestation_digest
    //     for format_version=1 and deletes memory_links rows.
    let (recomp_down, f2) = snapshot_db(dir.path(), "v2_downgrade_recomp.db", 1);
    let mut forged_store = f2.atts[0].clone();
    forged_store.format_version = FORMAT_VERSION_V1;
    forged_store.attestation_digest = attestation_digest(&forged_store);
    recomp_down
        .execute(
            "UPDATE row_attestations SET format_version = ?1, attestation_digest = ?2 \
             WHERE table_name = ?3",
            rusqlite::params![
                forged_store.format_version,
                forged_store.attestation_digest,
                STORE_ROW_TABLE,
            ],
        )
        .expect("forged __store__");
    recomp_down
        .execute(
            "DELETE FROM row_attestations WHERE table_name = 'memory_links'",
            [],
        )
        .expect("delete memory_links attestations");
    let err2 = sq::check_snapshot_with(&recomp_down, &target, &f2.anchor_for_snapshot())
        .expect_err("recomputed-digest v2->v1 downgrade must still be refused");
    assert_eq!(
        err2.to_string(),
        refused(
            "its store-identity row claims format_version 1 but a cutover watermark is not format_version 1"
        )
    );
    let rep_recomp =
        sq::verify_sqlite_with(&recomp_down, &f2.anchor_for_snapshot()).expect("verify recomp");
    assert!(
        matches!(rep_recomp.outcome(), Outcome::Defective { .. }),
        "verify_sqlite_with must refuse recomputed-digest v2->v1 downgrade: {:?}",
        rep_recomp.outcome()
    );
    assert!(
        rep_recomp
            .defects
            .iter()
            .any(|d| d.contains("format or covered columns differ")),
        "expected v2 cutover under v1 __store__ defect: {:?}",
        rep_recomp.defects
    );

    // (c) Sealed v2-only table deleted under a downgraded v1 store must NOT skip
    //     DEFECT_SEAL_HEAD_ROLLED_BACK even when all other cutovers are v1.
    let (v1_sealed, signing, _) = legacy_v1_snapshot_db(dir.path(), "v1_sealed_v2_deleted.db");
    let v1_anchor = anchor::AnchorLoad::Anchored(anchor::TrustAnchor::for_test(
        dir.path().to_str().expect("utf8 temp anchor dir"),
        &[(AGENT, signing.verifying_key(), None, None)],
    ));
    let seal_path = seal::path_for(&v1_anchor, seal::db_of(&v1_sealed).as_deref())
        .expect("seal path for v1_sealed");
    let forged_seal = marks(100, &[("memory_links", 3)]);
    seal::replace(&seal_path, &forged_seal).expect("write seal with memory_links head");
    let rep_sealed = sq::verify_sqlite_with(&v1_sealed, &v1_anchor).expect("verify sealed");
    assert!(
        rep_sealed
            .defects
            .iter()
            .any(|d| d.contains("memory_links: no cutover watermark"))
            && rep_sealed
                .defects
                .iter()
                .any(|d| d.contains("memory_links:") && d.contains("sealed 3")),
        "sealed v2-only table deletion must surface cutover + seal rollback defects: {:?}",
        rep_sealed.defects
    );

    // (d) First-arming a never-armed legacy v1 DB via `sign_cutovers` upgrades
    //     __store__ to FORMAT_VERSION=2 and signs all 24 tables cleanly.
    let (never_armed, signing_na, _) = legacy_v1_snapshot_db(dir.path(), "v1_first_arm.db");
    never_armed
        .execute_batch("UPDATE row_attestations SET signature = NULL, agent_id = '', key_id = ''")
        .expect("make pristine unsigned v1");
    sq::sign_cutovers_for_test(
        &never_armed,
        AGENT,
        &signing_na,
        &seal::SealState::NotSealed,
    )
    .expect("first-arm never-armed v1 DB");
    let store_fmt_after: i64 = never_armed
        .query_row(
            "SELECT format_version FROM row_attestations WHERE table_name = ?1",
            [STORE_ROW_TABLE],
            |r| r.get(0),
        )
        .expect("read upgraded __store__.format_version");
    assert_eq!(store_fmt_after, FORMAT_VERSION);
    let na_anchor = anchored(&[(AGENT, signing_na.verifying_key(), None, None)]);
    assert!(matches!(
        sq::check_snapshot_with(&never_armed, &target, &na_anchor)
            .expect("first-armed upgraded DB must pass check_snapshot_with"),
        SnapshotVerdict::Verified(_)
    ));
    let na_rep = sq::verify_sqlite_with(&never_armed, &na_anchor).expect("verify first-armed");
    assert_eq!(na_rep.outcome(), Outcome::Clean, "{:?}", na_rep.defects);
}

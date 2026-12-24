// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// The fixture's attestation instant, unix seconds.
fn fixture_at() -> i64 {
    chrono::DateTime::parse_from_rfc3339("2026-11-23T00:00:00.000000Z")
        .expect("fixture timestamp")
        .timestamp()
}

pub(super) fn anchored(
    keys: &[(&str, ed25519_dalek::VerifyingKey, Option<i64>, Option<i64>)],
) -> anchor::AnchorLoad {
    anchor::AnchorLoad::Anchored(anchor::TrustAnchor::for_test("test-anchor", keys))
}

pub(super) fn other_key() -> ed25519_dalek::VerifyingKey {
    ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key()
}

/// A-3: no anchor is the distinct `Unanchored` outcome, never clean, and
/// a defect still outranks it.
#[test]
fn unanchored_is_never_clean_and_defects_outrank_it_10086() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    let why = anchor::Unanchored::Missing {
        path: "/nonexistent-10086".into(),
    };
    let r = f.report_with(&anchor::AnchorLoad::Unanchored(why.clone()));
    assert_eq!(r.outcome(), Outcome::Unanchored(why.clone()));
    assert_eq!(r.outcome().kind(), "unanchored");
    assert!(!r.ok(), "unanchored is never ok");
    assert_eq!(r.anchor, AnchorStatus::Unanchored(why.clone()));
    // An unsigned attestation is a defect even without an anchor.
    let i = f.atts.len() - 1;
    f.atts[i].signature = None;
    let r = f.report_with(&anchor::AnchorLoad::Unanchored(why));
    assert_eq!(r.outcome().kind(), "defective");
    // Control: anchored and untouched is Clean.
    let mut g = Fixture::new();
    g.put_memory("m1", "one");
    assert_eq!(g.report().outcome(), Outcome::Clean);
}

/// A-6: a retired key verifies inside its validity window and is a named
/// defect outside it.
#[test]
fn retired_key_verifies_only_inside_its_window_10086() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    let key = f.signing.verifying_key();
    let at = fixture_at();
    let inside = f.report_with(&anchored(&[
        (AGENT, key, None, Some(at + 1)),
        (AGENT, other_key(), Some(at + 1), None),
    ]));
    assert_eq!(inside.outcome(), Outcome::Clean, "{:?}", inside.defects);
    let after = f.report_with(&anchored(&[
        (AGENT, key, None, Some(at - 1)),
        (AGENT, other_key(), Some(at - 1), None),
    ]));
    assert_defect(&after, "used outside its anchored validity");
    let before = f.report_with(&anchored(&[(AGENT, key, Some(at + 1), None)]));
    assert_defect(&before, "used outside its anchored validity");
}

/// A-7: a key missing from the anchor is a named defect, with no fallback;
/// a key anchored to another agent is a named defect.
#[test]
fn key_missing_from_anchor_or_owned_by_another_agent_is_named_10086() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    let key = f.signing.verifying_key();
    let missing = f.report_with(&anchored(&[(AGENT, other_key(), None, None)]));
    let kid = key_id_of(&key);
    assert_defect(
        &missing,
        &format!("key_id {kid} of agent {AGENT} is not in the trust anchor"),
    );
    let foreign = f.report_with(&anchored(&[("ai:other", key, None, None)]));
    assert_defect(
        &foreign,
        &format!("key_id {kid} is anchored to agent ai:other, not {AGENT}"),
    );
}

/// Scratch directory for the loader tests (never /tmp).
pub(super) fn anchor_dir() -> tempfile::TempDir {
    let scratch = crate::workspace_paths::workspace_local_runs().join("anchor_10086");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let mut b = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        b.permissions(std::fs::Permissions::from_mode(0o700));
    }
    b.prefix("anchor-")
        .tempdir_in(&scratch)
        .expect("anchor dir")
}

fn write_key(dir: &std::path::Path, name: &str, seed: u8) -> ed25519_dalek::VerifyingKey {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
    std::fs::write(dir.join(name), key.to_bytes()).expect("write key");
    key
}

fn unanchored_kind(load: &anchor::AnchorLoad) -> &'static str {
    match load {
        anchor::AnchorLoad::Anchored(_) => "anchored",
        anchor::AnchorLoad::Unanchored(why) => why.kind(),
    }
}

/// A-3: every unusable anchor is its own reason, never a fallback.
#[test]
fn unusable_anchor_dirs_are_each_a_named_unanchored_reason_10086() {
    let d = anchor_dir();
    let missing = d.path().join("absent");
    assert_eq!(
        anchor::TrustAnchor::load_dir(&missing),
        anchor::AnchorLoad::Unanchored(anchor::Unanchored::Missing { path: missing })
    );
    assert_eq!(
        unanchored_kind(&anchor::TrustAnchor::load_dir(d.path())),
        "empty"
    );
    let cases: [(&str, &[u8]); 4] = [
        ("ai:a.pub", b"short"),
        ("ai:a.pub.notatime", &[1; 32]),
        ("ai:a.pub.100-x", &[1; 32]),
        ("ai:a.pub.-1", &[1; 32]),
    ];
    for (name, bytes) in cases {
        let d = anchor_dir();
        std::fs::write(d.path().join(name), bytes).expect("write");
        assert_eq!(
            unanchored_kind(&anchor::TrustAnchor::load_dir(d.path())),
            "malformed",
            "{name}"
        );
    }
    let d = anchor_dir();
    write_key(d.path(), "ai:a.pub", 1);
    std::fs::write(d.path().join(anchor::ANCHOR_MARKER_FILE), "2\n").expect("marker");
    assert_eq!(
        unanchored_kind(&anchor::TrustAnchor::load_dir(d.path())),
        "malformed",
        "marker 2"
    );
    let d = anchor_dir();
    write_key(d.path(), "ai:a.pub", 1);
    write_key(d.path(), "ai:a.pub.100", 1);
    assert_eq!(
        unanchored_kind(&anchor::TrustAnchor::load_dir(d.path())),
        "malformed",
        "duplicate"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let d = anchor_dir();
        write_key(d.path(), "ai:a.pub", 1);
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).expect("chmod");
        assert_eq!(
            unanchored_kind(&anchor::TrustAnchor::load_dir(d.path())),
            "unreadable",
            "0777"
        );
    }
}

/// A-5: a real deployment's key directory also holds the governance
/// operator key (`rules keygen`, base64 text), X25519 escrow keys and
/// private keys. They are not row signers: the directory loads anchored
/// with exactly the agent's key, and a corrupt agent `.pub` stays a
/// malformed anchor (fail closed).
#[test]
fn populated_key_dir_with_non_signer_files_loads_anchored_10086() {
    let d = anchor_dir();
    let agent = write_key(d.path(), "ai:a.pub", 1);
    std::fs::write(
        d.path()
            .join(crate::governance::rules_store::OPERATOR_PUBKEY_KEYGEN_FILE),
        "bm90IGEgcmF3IGVkMjU1MTkga2V5IGF0IGFsbA==\n",
    )
    .expect("operator key");
    std::fs::write(d.path().join("recovery.x25519.pub"), [7u8; 32]).expect("x25519");
    std::fs::write(d.path().join("daemon.x25519.pub"), b"short").expect("x25519 short");
    std::fs::write(d.path().join("ai:a.priv"), [9u8; 32]).expect("priv");
    let anchor::AnchorLoad::Anchored(a) = anchor::TrustAnchor::load_dir(d.path()) else {
        panic!("a populated key dir must load anchored");
    };
    assert_eq!(
        a.fingerprints(),
        vec![("ai:a".to_string(), key_id_of(&agent), false)],
        "only the agent key is anchored"
    );
    let d = anchor_dir();
    write_key(d.path(), "ai:a.pub", 1);
    std::fs::write(d.path().join("ai:b.pub"), "not raw\n").expect("corrupt");
    assert_eq!(
        unanchored_kind(&anchor::TrustAnchor::load_dir(d.path())),
        "malformed",
        "a corrupt agent key is never skipped"
    );
}

/// A-6, A-9: archives become retired keys with validity windows, the
/// output names the source, the layout version and every fingerprint, and
/// a nested (slashed) agent id is followed.
#[test]
fn key_dir_archives_load_as_retired_windows_10086() {
    let d = anchor_dir();
    let first = write_key(d.path(), "ai:a.pub.100", 1);
    let second = write_key(d.path(), "ai:a.pub.200-1", 2);
    let current = write_key(d.path(), "ai:a.pub", 3);
    std::fs::create_dir(d.path().join("ns")).expect("nested");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(d.path().join("ns"), std::fs::Permissions::from_mode(0o700))
            .expect("chmod nested");
    }
    let nested = write_key(&d.path().join("ns"), "b.pub", 4);
    std::fs::write(d.path().join(anchor::ANCHOR_MARKER_FILE), "1\n").expect("marker");
    std::fs::write(d.path().join("ai:a.priv"), [9; 32]).expect("private file ignored");
    let a = match anchor::TrustAnchor::load_dir(d.path()) {
        anchor::AnchorLoad::Anchored(a) => a,
        anchor::AnchorLoad::Unanchored(why) => panic!("anchored, got {why}"),
    };
    assert_eq!(a.source(), d.path());
    let mut want = vec![
        ("ai:a".to_string(), key_id_of(&first), true),
        ("ai:a".to_string(), key_id_of(&second), true),
        ("ai:a".to_string(), key_id_of(&current), false),
        ("ns/b".to_string(), key_id_of(&nested), false),
    ];
    want.sort_by(|x, y| x.1.cmp(&y.1));
    assert_eq!(a.fingerprints(), want);
    let at = |s: i64| {
        chrono::DateTime::from_timestamp(s, 0)
            .expect("ts")
            .to_rfc3339()
    };
    assert_eq!(a.key_for("ai:a", &key_id_of(&first), &at(50)), Ok(&first));
    assert_eq!(a.key_for("ai:a", &key_id_of(&first), &at(100)), Ok(&first));
    assert_eq!(
        a.key_for("ai:a", &key_id_of(&first), &at(101)),
        Err(anchor::KeyRefusal::OutOfRange {
            valid_from: None,
            valid_to: Some(100)
        })
    );
    assert_eq!(
        a.key_for("ai:a", &key_id_of(&second), &at(150)),
        Ok(&second)
    );
    assert_eq!(
        a.key_for("ai:a", &key_id_of(&second), &at(99)),
        Err(anchor::KeyRefusal::OutOfRange {
            valid_from: Some(100),
            valid_to: Some(200)
        })
    );
    assert_eq!(
        a.key_for("ai:a", &key_id_of(&current), &at(300)),
        Ok(&current)
    );
    assert_eq!(
        a.key_for("ai:a", &key_id_of(&current), &at(150)),
        Err(anchor::KeyRefusal::OutOfRange {
            valid_from: Some(200),
            valid_to: None
        })
    );
    assert_eq!(a.key_for("ns/b", &key_id_of(&nested), &at(1)), Ok(&nested));
    assert_eq!(
        a.key_for("ai:a", &key_id_of(&nested), &at(1)),
        Err(anchor::KeyRefusal::OtherAgent("ns/b".to_string()))
    );
    assert_eq!(
        a.key_for("ai:a", &key_id_of(&other_key()), &at(1)),
        Err(anchor::KeyRefusal::UnknownKey)
    );
    assert_eq!(
        a.key_for("ai:z", &key_id_of(&other_key()), &at(1)),
        Err(anchor::KeyRefusal::UnknownAgent)
    );
    assert_eq!(
        a.key_for("ai:a", &key_id_of(&current), "not a time"),
        Err(anchor::KeyRefusal::BadTime)
    );
    let r = Fixture::new().report_with(&anchor::AnchorLoad::Anchored(a));
    let AnchorStatus::Anchored {
        source,
        layout_version,
        keys,
    } = r.anchor
    else {
        panic!("anchored status");
    };
    assert_eq!(source, d.path());
    assert_eq!(layout_version, anchor::ANCHOR_LAYOUT_VERSION);
    assert_eq!(keys.len(), 4);
}

/// A-2 source ratchet (allowlist over the whole source tree): `VerifyInput`
/// is built only in the allowlisted files, and nothing under
/// `src/storage/row_attest/` reads a key from the database except the
/// allowlisted arm-time identity check (which compares the session key it
/// signs with; it is not a verify path).
#[test]
fn no_verify_path_reads_a_key_from_the_database_ratchet_10086() {
    const CONSTRUCTS_VERIFY_INPUT: &[&str] = &[
        "src/postgres/row_attest_pg.rs",
        "src/storage/row_attest/sqlite.rs",
        "src/storage/row_attest/tests.rs",
        "src/storage/row_attest/tests/anchor_and_canonical_tests.rs",
        "src/storage/row_attest/tests/digest_and_verify_tests.rs",
        "src/storage/row_attest/tests/oracle_and_ratchet_tests.rs",
        "src/storage/row_attest/tests/streaming_cost_tests.rs",
    ];
    /// The DB key readers: `agent_pubkey` (both backends), the base64 key
    /// decoder and the key history table reader.
    const DB_KEY_READERS: &[&str] = &["agent_pubkey", "decode_public_base64", "pubkey_history"];
    /// `(file, reader, count)` allowed under row_attest/: the arm-time
    /// `session_identity`, plus the `"agent_pubkey_history"` table-name literal
    /// in `tables.rs` (substring match only; never a DB key reader).
    const ARM_SITE: &[(&str, &str, usize)] = &[
        ("src/row_attest/tables.rs", "agent_pubkey", 1),
        ("src/row_attest/tables.rs", "pubkey_history", 1),
        ("src/storage/row_attest/sqlite.rs", "agent_pubkey", 1),
        (
            "src/storage/row_attest/sqlite.rs",
            "decode_public_base64",
            1,
        ),
    ];
    let root = crate::workspace_paths::workspace_root();
    let src_roots = crate::workspace_paths::workspace_source_roots(&root);
    assert!(
        !src_roots.is_empty(),
        "workspace_source_roots must not be empty"
    );
    let mut files = Vec::new();
    let mut stack = src_roots;
    stack.extend([
        root.join("tests"),
        root.join("benches"),
        root.join("examples"),
    ]);
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                files.push(path);
            }
        }
    }
    assert!(
        files.len() > 100,
        "the scan saw the tree ({} files)",
        files.len()
    );
    let mut builders = Vec::new();
    let mut readers = Vec::new();
    for path in &files {
        let repo_rel = path
            .strip_prefix(&root)
            .expect("under root")
            .to_string_lossy()
            .replace('\\', "/");
        let logical = crate::workspace_paths::normalize_workspace_src_rel(&repo_rel);
        let text = std::fs::read_to_string(path).expect("read source");
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("VerifyInput{") && !CONSTRUCTS_VERIFY_INPUT.contains(&logical) {
            builders.push(repo_rel.clone());
        }
        if (logical.starts_with("src/storage/row_attest/")
            || logical.starts_with("src/row_attest/")
            || logical == "src/postgres/row_attest_pg.rs")
            && logical != "src/storage/row_attest/tests.rs"
            && !logical.starts_with("src/storage/row_attest/tests/")
        {
            for reader in DB_KEY_READERS {
                let n = compact.matches(reader).count();
                let allowed = ARM_SITE
                    .iter()
                    .find(|(f, r, _)| *f == logical && r == reader)
                    .map_or(0, |(_, _, c)| *c);
                if n != allowed {
                    readers.push(format!("{repo_rel}: {reader} x{n} (allowed {allowed})"));
                }
            }
        }
    }
    assert!(
        builders.is_empty(),
        "VerifyInput built outside the allowlist: {builders:?}"
    );
    assert!(
        readers.is_empty(),
        "DB key reader in row_attest: {readers:?}"
    );
}

// ---------------------------------------------------------------------------
// #10092 (class C): one canonical preimage, the bytes the product acts on
// ---------------------------------------------------------------------------

/// The exact reason a duplicated `scope` key is refused for (#10092).
const DUP_SCOPE_REASON: &str = "duplicate JSON key \"scope\"";

/// One expected canonical cell: tag byte, then the big-endian u32 length
/// and the bytes, all WRITTEN OUT here from the format description, never
/// produced by the encoder under test.
fn framed(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("short").to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

/// #10092: the canonical encoding of each logical type, as bytes. A
/// timestamp keeps its exact stored spelling (`SQLite` compares `expires_at`
/// as text, so two spellings of one instant are two different values to the
/// product); JSON keys are sorted and whitespace dropped; a duplicated JSON
/// key has no canonical form and is refused with its exact reason.
#[test]
fn canonical_cell_bytes_are_written_out_10092() {
    let ok: [(Ty, Cell, Vec<u8>); 12] = [
        (Ty::Text, Cell::Null, vec![0x00]),
        (Ty::Text, t("hi"), vec![0x03, 0, 0, 0, 2, b'h', b'i']),
        (Ty::Int, Cell::Int(5), vec![0x01, 0, 0, 0, 0, 0, 0, 0, 5]),
        (
            Ty::Real,
            Cell::Int(1),
            vec![0x02, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0],
        ),
        (
            Ty::Ts,
            t("2026-11-23T10:00:00+02:00"),
            framed(0x05, b"2026-11-23T10:00:00+02:00"),
        ),
        (
            Ty::Ts,
            t("2026-11-23T08:00:00Z"),
            framed(0x05, b"2026-11-23T08:00:00Z"),
        ),
        (
            Ty::Ts,
            t("2026-11-23 08:00:00"),
            framed(0x05, b"2026-11-23 08:00:00"),
        ),
        (Ty::Ts, t("soon"), framed(0x09, b"t:soon")),
        (
            Ty::Json,
            t(r#"{ "scope" : "team", "b" : [1, 2.5, null] }"#),
            framed(0x06, br#"{"b":[1,2.5,null],"scope":"team"}"#),
        ),
        (Ty::Json, t("{not json"), framed(0x09, b"t:{not json")),
        (
            Ty::Tags,
            t(r#"[ "b", "a" ]"#),
            framed(0x07, br#"["a","b"]"#),
        ),
        (Ty::Tags, t(r#"{"a":1}"#), framed(0x09, br#"t:{"a":1}"#)),
    ];
    for (ty, cell, want) in ok {
        let mut got = Vec::new();
        let r = encode_cell(ty, &cell, &mut got);
        assert_eq!(r, Ok(()), "{ty:?} {cell:?}");
        assert_eq!(hex::encode(&got), hex::encode(&want), "{ty:?} {cell:?}");
    }
    let refused: [(Ty, Cell, &str); 4] = [
        (
            Ty::Json,
            t(r#"{"scope":"org","scope":"team"}"#),
            DUP_SCOPE_REASON,
        ),
        (
            Ty::Json,
            t(r#"{"a":{"scope":1,"b":2,"scope":3}}"#),
            DUP_SCOPE_REASON,
        ),
        (
            Ty::Json,
            t(r#"[{"k":1},{"k":2,"k":2}]"#),
            "duplicate JSON key \"k\"",
        ),
        (
            Ty::Tags,
            t(r#"[{"k":1,"k":2}]"#),
            "duplicate JSON key \"k\"",
        ),
    ];
    for (ty, cell, want) in refused {
        let mut got = Vec::new();
        assert_eq!(
            encode_cell(ty, &cell, &mut got).map_err(|e| e.0),
            Err(want.to_string()),
            "{ty:?} {cell:?}"
        );
    }
}

/// #10092: a row whose metadata repeats `scope` has no canonical form: the
/// canonicalising parser refuses it naming the table, column and reason, so
/// no digest (and no signature) can ever be computed over it.
#[test]
fn duplicate_key_row_has_no_canonical_row_10092() {
    let s = spec("memories");
    let mut row: Vec<Cell> = vec![Cell::Null; s.cols.len()];
    row[0] = t("m1");
    let at = s.index_of("metadata").expect("metadata covered");
    row[at] = t(r#"{"scope":"org","agent_id":"ai:a","scope":"team"}"#);
    let err = CanonicalRow::parse(s, &row).expect_err("a duplicated key is refused");
    assert_eq!(
        err,
        NonCanonical {
            table: "memories",
            column: "metadata",
            reason: DUP_SCOPE_REASON.to_string(),
        }
    );
    assert_eq!(
        err.to_string(),
        "memories.metadata is not canonical: duplicate JSON key \"scope\""
    );
    row[at] = t(r#"{"agent_id":"ai:a","scope":"team"}"#);
    let ok = CanonicalRow::parse(s, &row).expect("canonical");
    assert_eq!(ok.key(), encode_key(s, &row).as_slice());
}

/// L-3 (PR 10083): the `EXPLAIN QUERY PLAN` detail rows of `sql` on `conn`.
fn query_plan(conn: &rusqlite::Connection, sql: &str) -> Vec<String> {
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .expect("prepare plan");
    let mut rows = stmt.raw_query();
    let mut out = Vec::new();
    while let Some(r) = rows.next().expect("plan row") {
        out.push(r.get::<_, String>(3).expect("plan detail"));
    }
    out
}

/// L-3 (PR 10083): every statement that filters `row_attestations` on `op`
/// is an index search on the v103 schema, never a scan of the side table
/// (the Supersede prunes run on every attested write, the cutover probes on
/// every arm). The expected plans are written out, not derived.
#[test]
fn query_plans_of_op_filters_are_index_searches_l3() {
    use super::sqlite::{
        MIGRATION_V103_SQLITE, PRUNE_SUPERSEDED_SQL, PRUNE_TOMBSTONES_SQL, SIGNED_CUTOVER_SQL,
        TABLE_UNSIGNED_CUTOVER_SQL, UNSIGNED_CUTOVER_SQL,
    };
    const AUTO: &str = "sqlite_autoindex_row_attestations_1";
    const OP_TABLE: &str = "idx_row_attestations_op_table";
    let dir = anchor_dir();
    let conn = crate::storage::open_unmigrated(&dir.path().join("plan_l3.db")).expect("open");
    conn.execute_batch(MIGRATION_V103_SQLITE).expect("v103 ddl");
    let cases: [(&str, &str, Vec<String>); 5] = [
        (
            "prune superseded",
            PRUNE_SUPERSEDED_SQL,
            vec![format!(
                "SEARCH row_attestations USING INDEX {AUTO} (table_name=? AND row_key=? AND seq<?)"
            )],
        ),
        (
            "prune tombstones",
            PRUNE_TOMBSTONES_SQL,
            vec![format!(
                "SEARCH row_attestations USING INDEX {OP_TABLE} (op=? AND table_name=?)"
            )],
        ),
        (
            "signed cutover",
            SIGNED_CUTOVER_SQL,
            vec![format!(
                "SEARCH row_attestations USING INDEX {OP_TABLE} (op=?)"
            )],
        ),
        (
            "unsigned cutover",
            UNSIGNED_CUTOVER_SQL,
            vec![
                format!("SEARCH row_attestations USING INDEX {OP_TABLE} (op=?)"),
                "USE TEMP B-TREE FOR ORDER BY".to_string(),
            ],
        ),
        (
            "table unsigned cutover",
            TABLE_UNSIGNED_CUTOVER_SQL,
            vec![format!(
                "SEARCH row_attestations USING INDEX {OP_TABLE} (op=? AND table_name=?)"
            )],
        ),
    ];
    let mut wrong = Vec::new();
    for (name, sql, want) in cases {
        let got = query_plan(&conn, sql);
        if got.iter().any(|d| d.starts_with("SCAN row_attestations")) || got != want {
            wrong.push(format!("{name}: got {got:?}, want {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "plans: {wrong:#?}");
}

// ---------------------------------------------------------------------------
// #10116: the verifier handles each attestation, live row and signature
// once (I2), its row-local filter is a set lookup, and its verdicts equal
// the base verdicts (I3).
// ---------------------------------------------------------------------------

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn every_attested_table_has_a_spec_and_its_key_columns() {
    let expected = [
        "memories",
        "entity_aliases",
        "namespace_meta",
        "pending_actions",
        "subscriptions",
        "subscription_events",
        "subscription_dlq",
        "memory_transcripts",
        "memory_transcript_links",
        "recall_observations",
        "actions",
        "action_edges",
        "leases",
        "routine_runs",
        "memory_links",
        "agent_api_keys",
        "offloaded_blobs",
        "governance_rules",
        "agent_quotas",
        "agent_pubkey_history",
        "agent_subkey_certs",
        "forget_tombstones",
        "archived_memories",
        "archived_memory_links",
    ];
    let names: Vec<&str> = TABLES.iter().map(|s| s.table).collect();
    assert_eq!(names, expected);
    assert_eq!(FORMAT_VERSION, 2);
    assert_eq!(FORMAT_VERSION_V1, 1);
    assert_eq!(TABLES_V1.len(), 14);
    assert_eq!(tables_for_postgres().len(), 23);
    for s in TABLES {
        for k in s.key {
            assert!(s.index_of(k).is_some(), "{}: key {k} not covered", s.table);
        }
        if let Some(col) = s.transition {
            assert!(s.index_of(col).is_some(), "{}: transition {col}", s.table);
        }
    }
}

#[test]
fn retention_rule_per_table_c8() {
    // Hand-written: operational counter tables supersede; security/audit tables append.
    let supersede = [
        "subscription_dlq",
        "recall_observations",
        "leases",
        "agent_quotas",
    ];
    for s in TABLES {
        let want = if supersede.contains(&s.table) {
            Retention::Supersede
        } else {
            Retention::Append
        };
        assert_eq!(s.retention, want, "{}", s.table);
    }
}

#[test]
fn golden_memories_digest_sqlite_and_pg_forms_c2() {
    // Pin the historical FORMAT_VERSION_V1 golden digest (backward compatibility)
    // AND verify SQLite vs PostgreSQL parity on the expanded FORMAT_VERSION = 2 spec.
    let s_v1 = v1_spec_for("memories").expect("v1 memories spec");
    let sqlite_v1 = [
        t("m1"),
        t(r#"["b","a"]"#),
        Cell::Int(5),
        t("long"),
        t("hello"),
        t(r#"{"scope": "team", "b": 1}"#),
        t("2026-11-23T10:00:00+02:00"),
        Cell::Real(0.5),
    ];
    let pg_v1 = [
        t("m1"),
        Cell::Json(serde_json::json!(["a", "b"])),
        Cell::Int(5),
        t("long"),
        t("hello"),
        Cell::Json(serde_json::json!({"b": 1, "scope": "team"})),
        t("2026-11-23T10:00:00+02:00"),
        Cell::Real(0.5),
    ];
    assert_eq!(hex::encode(row_digest(s_v1, &sqlite_v1)), GOLDEN_MEMORIES);
    assert_eq!(hex::encode(row_digest(s_v1, &pg_v1)), GOLDEN_MEMORIES);

    let s_v2 = spec("memories");
    let sqlite_v2 = [
        t("m1"),
        t(r#"["b","a"]"#),
        Cell::Int(5),
        t("long"),
        t("hello"),
        t(r#"{"scope": "team", "b": 1}"#),
        t("2026-11-23T10:00:00+02:00"),
        Cell::Real(0.5),
        t("open"),
        t("ns-a"),
        t("title-1"),
        t("api"),
        t("observation"),
        Cell::Null,
        Cell::Null,
        Cell::Null,
        t("b3:deadbeef"),
        Cell::Null,
        Cell::Null,
        Cell::Int(1),
        Cell::Int(0),
    ];
    let pg_v2 = [
        t("m1"),
        Cell::Json(serde_json::json!(["a", "b"])),
        Cell::Int(5),
        t("long"),
        t("hello"),
        Cell::Json(serde_json::json!({"b": 1, "scope": "team"})),
        t("2026-11-23T10:00:00+02:00"),
        Cell::Real(0.5),
        t("open"),
        t("ns-a"),
        t("title-1"),
        t("api"),
        t("observation"),
        Cell::Null,
        Cell::Null,
        Cell::Null,
        t("b3:deadbeef"),
        Cell::Null,
        Cell::Null,
        Cell::Int(1),
        Cell::Int(0),
    ];
    assert_eq!(row_digest(s_v2, &sqlite_v2), row_digest(s_v2, &pg_v2));
    assert_eq!(
        v1_row_digest_from_v2_cells(s_v2, &sqlite_v2).map(hex::encode),
        Some(GOLDEN_MEMORIES.to_string())
    );
}

#[test]
fn golden_composite_key_nulls_timestamps_bools_c2() {
    let s = spec("recall_observations");
    let sqlite = [
        t("r1"),
        t("m1"),
        t("fts"),
        Cell::Int(1),
        Cell::Real(0.5),
        Cell::Int(0),
        t("2026-11-23T10:00:00+02:00"),
        Cell::Null,
        Cell::Null,
        Cell::Int(1),
        t("ai:a"),
        t("ns"),
    ];
    let pg = [
        t("r1"),
        t("m1"),
        t("fts"),
        Cell::Int(1),
        Cell::Real(0.5),
        Cell::Bool(false),
        t("2026-11-23T10:00:00+02:00"),
        Cell::Null,
        Cell::Null,
        Cell::Bool(true),
        t("ai:a"),
        t("ns"),
    ];
    assert_eq!(hex::encode(row_digest(s, &sqlite)), GOLDEN_RECALL_OBS);
    assert_eq!(hex::encode(row_digest(s, &pg)), GOLDEN_RECALL_OBS);
}

#[test]
fn golden_three_column_key_c2() {
    let s = spec("action_edges");
    let row = [t("a1"), t("a2"), t("blocks"), Cell::Int(1_700_000_000)];
    assert_eq!(hex::encode(encode_key(s, &row)), GOLDEN_ACTION_EDGES_KEY);
    assert_eq!(hex::encode(row_digest(s, &row)), GOLDEN_ACTION_EDGES);
}

#[test]
fn null_differs_from_empty_and_tags_order_is_canonical_e4() {
    let s = spec("memories");
    let base = [t("m1"), t("[]"), Cell::Int(5), t("long"), t("x")];
    let null_tags = [t("m1"), Cell::Null, Cell::Int(5), t("long"), t("x")];
    let empty_text = [t("m1"), t(""), Cell::Int(5), t("long"), t("x")];
    assert_ne!(row_digest(s, &base), row_digest(s, &null_tags));
    assert_ne!(row_digest(s, &base), row_digest(s, &empty_text));
    assert_ne!(row_digest(s, &null_tags), row_digest(s, &empty_text));
    let ab = [t("m1"), t(r#"["a","b"]"#), Cell::Int(5), t("long"), t("x")];
    let ba = [
        t("m1"),
        t(r#"[ "b", "a" ]"#),
        Cell::Int(5),
        t("long"),
        t("x"),
    ];
    assert_eq!(row_digest(s, &ab), row_digest(s, &ba));
}

#[test]
fn each_memory_field_changes_the_digest_e1() {
    let s = spec("memories");
    // Expected covered set written out (FORMAT_VERSION=2): not derived from TABLES.
    let base = [
        t("m1"),
        t(r#"["a"]"#),
        Cell::Int(5),
        t("long"),
        t("x"),
        t(r#"{"scope":"team"}"#),
        t("2099-01-01T00:00:00Z"),
        Cell::Real(1.0),
        t("open"),
        t("default"),
        t("title"),
        t("api"),
        t("observation"),
        t("caller"),
        t("2026-01-01T00:00:00Z"),
        t("2099-01-01T00:00:00Z"),
        t("b3:abc"),
        Cell::Blob(vec![1, 2, 3]),
        Cell::Blob(vec![4, 5, 6]),
        Cell::Int(1),
        Cell::Int(0),
    ];
    let mutants: [(&str, Cell); 23] = [
        ("id", t("m2")),
        ("tags", t(r#"["a","c"]"#)),
        ("priority", Cell::Int(6)),
        ("tier", t("mid")),
        ("content", t("y")),
        ("metadata", t(r#"{"scope":"other"}"#)),
        ("metadata", t(r#"{"scope":"team","k":1}"#)),
        ("expires_at", t("2098-01-01T00:00:00Z")),
        ("expires_at", Cell::Null),
        ("confidence", Cell::Real(0.5)),
        ("lifecycle_state", t("tombstoned")),
        ("namespace", t("other-ns")),
        ("title", t("other-title")),
        ("source", t("federation")),
        ("memory_kind", t("decision")),
        ("kind_provenance", t("inferred")),
        ("valid_from", t("2025-01-01T00:00:00Z")),
        ("valid_until", Cell::Null),
        ("cid", t("b3:def")),
        ("cid_genesis", Cell::Blob(vec![9, 9])),
        ("encrypted_envelope", Cell::Blob(vec![7, 8])),
        ("version", Cell::Int(2)),
        ("reflection_depth", Cell::Int(3)),
    ];
    for (name, cell) in mutants {
        let i = s
            .index_of(name)
            .unwrap_or_else(|| panic!("memories: {name} is not a covered column"));
        let mut row = base.clone();
        row[i] = cell;
        assert_ne!(row_digest(s, &row), row_digest(s, &base), "{name}");
    }
}

/// S3-P0-4 (#10830): a store written under FORMAT_VERSION_V1 (14 tables,
/// 8-column memories) must verify `Outcome::Clean` under the v2 verifier.
#[test]
fn v1_store_verifies_clean_under_v2_verifier_10830() {
    let signing = keypair();
    let key_id = key_id_of(&signing.verifying_key());
    let mut atts = Vec::new();
    let mut next_id = 1_i64;
    let mut push_signed = |mut a: Attestation| {
        a.id = next_id;
        next_id += 1;
        sign(&mut a, &signing);
        atts.push(a);
    };
    push_signed(Attestation {
        id: 0,
        table: STORE_ROW_TABLE.to_string(),
        row_key: Vec::new(),
        seq: 0,
        op: Op::Store.as_str().to_string(),
        row_digest: None,
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: AGENT.to_string(),
        key_id: key_id.clone(),
        attested_at: "2026-11-23T00:00:00.000000Z".to_string(),
        format_version: FORMAT_VERSION_V1,
        covered_columns: String::new(),
        store_id: STORE.to_string(),
        table_seq: 0,
        table_acc: ZERO_DIGEST.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    });
    for s in TABLES_V1 {
        push_signed(Attestation {
            id: 0,
            table: s.table.to_string(),
            row_key: Vec::new(),
            seq: 0,
            op: Op::Cutover.as_str().to_string(),
            row_digest: None,
            prior_digest: ZERO_DIGEST.to_vec(),
            agent_id: AGENT.to_string(),
            key_id: key_id.clone(),
            attested_at: "2026-11-23T00:00:00.000000Z".to_string(),
            format_version: FORMAT_VERSION_V1,
            covered_columns: s.covered(),
            store_id: STORE.to_string(),
            table_seq: 0,
            table_acc: ZERO_DIGEST.to_vec(),
            signature: None,
            attestation_digest: Vec::new(),
        });
    }
    let s_v1 = v1_spec_for("memories").expect("v1 memories");
    let s_v2 = spec("memories");
    let v2_cells = [
        t("m-v1"),
        t("[]"),
        Cell::Int(5),
        t("long"),
        t("legacy-content"),
        t("{}"),
        Cell::Null,
        Cell::Real(1.0),
        t("open"),
        t("default"),
        t("title"),
        t("api"),
        t("observation"),
    ];
    let v1_d = v1_row_digest_from_v2_cells(s_v2, &v2_cells).expect("v1 digest");
    let v2_d = row_digest(s_v2, &v2_cells);
    let key = encode_key(s_v2, &v2_cells);
    let acc = acc_add(&ZERO_DIGEST, &acc_term("memories", &key, &v1_d));
    push_signed(Attestation {
        id: 0,
        table: "memories".to_string(),
        row_key: key.clone(),
        seq: 1,
        op: Op::Insert.as_str().to_string(),
        row_digest: Some(v1_d.to_vec()),
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: AGENT.to_string(),
        key_id,
        attested_at: "2026-11-23T00:00:00.000000Z".to_string(),
        format_version: FORMAT_VERSION_V1,
        covered_columns: s_v1.covered(),
        store_id: STORE.to_string(),
        table_seq: 1,
        table_acc: acc.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    });
    let live = [LiveRow {
        table: "memories".to_string(),
        key,
        digest: v2_d,
        v1_digest: Some(v1_d),
    }];
    let anchor = anchored(&[(AGENT, signing.verifying_key(), None, None)]);
    let high = atts.iter().map(|a| a.id).max();
    let report = verify(&VerifyInput {
        live: &live,
        attestations: &atts,
        anchor: &anchor,
        id_high_water: high,
        memory_id_of_key: &memory_id_of_key,
        non_canonical: &[],
        seal: &super::seal::SealState::NotSealed,
    });
    assert_eq!(report.outcome(), Outcome::Clean, "{:?}", report.defects);
}

/// NOTICE 4a / E-4: NULL is distinct from empty for every added field, and
/// metadata has one canonical byte form (sorted keys, no whitespace).
#[test]
fn added_fields_null_differs_from_empty_and_metadata_is_canonical_4a() {
    let s = spec("memories");
    let at = |col: &str| {
        s.index_of(col)
            .unwrap_or_else(|| panic!("{col} not covered"))
    };
    let mut row: Vec<Cell> = vec![Cell::Null; s.cols.len()];
    row[0] = t("m1");
    for (col, empty) in [
        ("metadata", t("{}")),
        ("expires_at", t("")),
        ("confidence", Cell::Real(0.0)),
    ] {
        let mut null = row.clone();
        null[at(col)] = Cell::Null;
        let mut filled = row.clone();
        filled[at(col)] = empty;
        assert_ne!(row_digest(s, &null), row_digest(s, &filled), "{col}");
    }
    let mut a = row.clone();
    a[at("metadata")] = t(r#"{ "scope" : "team", "b" : [1, 2] }"#);
    let mut b = row.clone();
    b[at("metadata")] = Cell::Json(serde_json::json!({"b": [1, 2], "scope": "team"}));
    assert_eq!(row_digest(s, &a), row_digest(s, &b));
}

#[test]
fn mistyped_cell_never_collides_with_well_typed() {
    let s = spec("memories");
    let int_prio = [t("m1"), t("[]"), Cell::Int(5), t("long"), t("x")];
    let text_prio = [t("m1"), t("[]"), t("5"), t("long"), t("x")];
    assert_ne!(row_digest(s, &int_prio), row_digest(s, &text_prio));
}

#[test]
fn json_key_order_and_whitespace_are_canonical() {
    let s = spec("pending_actions");
    let mut a: Vec<Cell> = vec![Cell::Null; s.cols.len()];
    a[0] = t("p1");
    let mut b = a.clone();
    a[4] = t(r#"{"b":1,"a":[1,2]}"#);
    b[4] = Cell::Json(serde_json::json!({"a": [1, 2], "b": 1}));
    assert_eq!(row_digest(s, &a), row_digest(s, &b));
}

#[test]
fn accumulator_add_sub_inverse_and_wrap() {
    let a = [0xff_u8; 32];
    let mut one = [0_u8; 32];
    one[31] = 1;
    assert_eq!(acc_add(&a, &one), ZERO_DIGEST);
    assert_eq!(acc_sub(&ZERO_DIGEST, &one), a);
    let x = acc_term("memories", b"k1", &[7_u8; 32]);
    let y = acc_term("memories", b"k2", &[9_u8; 32]);
    let sum = acc_add(&acc_add(&ZERO_DIGEST, &x), &y);
    assert_eq!(acc_sub(&sum, &x), y);
    assert_eq!(acc_add(&x, &y), acc_add(&y, &x));
    assert_ne!(
        acc_term("memories", b"k1", &[7_u8; 32]),
        acc_term("leases", b"k1", &[7_u8; 32])
    );
}

#[test]
fn op_spelling_table() {
    let want = [
        (Op::Insert, "insert"),
        (Op::Update, "update"),
        (Op::Transition, "transition"),
        (Op::Delete, "delete"),
        (Op::Cutover, "cutover"),
        (Op::Baseline, "baseline"),
        (Op::Store, "store"),
    ];
    assert_eq!(want.len(), 7);
    for (op, s) in want {
        assert_eq!(op.as_str(), s);
        assert_eq!(Op::parse(s), Some(op));
    }
    assert_eq!(Op::parse("INSERT"), None);
    assert_eq!(Op::parse(""), None);
}

#[test]
fn memory_id_of_key_round_trip() {
    let s = spec("memories");
    let key = encode_key(s, &[t("abc-1")]);
    assert_eq!(memory_id_of_key(&key).as_deref(), Some("abc-1"));
    assert_eq!(memory_id_of_key(&[]), None);
    assert_eq!(memory_id_of_key(&[TAG_INT, 0, 0, 0, 1, b'a']), None);
    assert_eq!(memory_id_of_key(&[TAG_TEXT, 0, 0, 0, 5, b'a']), None);
}

// ---- verifier fixtures -------------------------------------------------

#[test]
fn verify_clean_store_passes_c5() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    f.put_memory("m2", "two");
    f.put_memory("m1", "one-b");
    let r = f.report();
    assert!(r.ok(), "{:?}", r.defects);
    assert_eq!(r.tables["memories"].verified, 2);
    assert_eq!(r.tables["memories"].attestations, 4);
    assert!(r.unverified_memories.is_empty());
}

#[test]
fn verify_append_keeps_every_attestation_e2() {
    let mut f = Fixture::new();
    for n in 0..5 {
        f.put_memory("m1", &format!("v{n}"));
    }
    let r = f.report();
    assert!(r.ok(), "{:?}", r.defects);
    // 1 cutover + 5 changes of one row: append retention keeps all.
    assert_eq!(r.tables["memories"].attestations, 6);
}

#[test]
fn verify_detects_deleted_attestation_c5() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    f.put_memory("m2", "two");
    // Raw delete of m1's attestation (id is not the newest, so the
    // high-water check alone cannot be what fails).
    let idx = f
        .atts
        .iter()
        .position(|a| a.table == "memories" && a.op == "insert")
        .unwrap_or(usize::MAX);
    f.atts.remove(idx);
    let r = f.report();
    assert!(!r.ok());
    assert_defect(&r, "memories: live row has no attestation");
    assert_defect(&r, "table sequence breaks");
    assert!(r.unverified_memories.contains("m1"));
}

#[test]
fn verify_detects_mutated_base_row_c5_e1() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    let s = spec("memories");
    f.live[0].digest = row_digest(
        s,
        &[t("m1"), t(r#"["evil"]"#), Cell::Int(5), t("long"), t("one")],
    );
    let r = f.report();
    assert_defect(&r, "memories: live row differs from its latest attestation");
    assert_defect(&r, "memories: live rows do not match the signed table head");
    assert!(r.unverified_memories.contains("m1"));
}

/// #10094: a row drift fails only the row it names; an unexplained or
/// store-wide defect, or no anchor, fails every row.
#[test]
fn row_drift_fails_only_its_row_store_defects_fail_all_10094() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    f.put_memory("m2", "two");
    let s = spec("memories");
    let key = encode_key(s, &[t("m1")]);
    let i = f
        .live
        .iter()
        .position(|r| r.key == key)
        .unwrap_or(usize::MAX);
    f.live[i].digest = row_digest(
        s,
        &[t("m1"), t(r#"["evil"]"#), Cell::Int(5), t("long"), t("one")],
    );
    let r = f.report();
    assert_defect(&r, "memories: live rows do not match the signed table head");
    assert!(r.store_defects.is_empty(), "{:?}", r.store_defects);
    assert!(!r.memory_verified("m1"), "the drifted row fails");
    assert!(r.memory_verified("m2"), "the untouched row verifies");
    // No anchor: no row verifies.
    let why = anchor::Unanchored::Missing {
        path: "/nonexistent-10094".into(),
    };
    let r = f.report_with(&anchor::AnchorLoad::Unanchored(why));
    assert!(!r.memory_verified("m2"), "no signature was checked");
    // A store-wide defect (an unsigned attestation) fails every row.
    let last = f.atts.len() - 1;
    f.atts[last].signature = None;
    let r = f.report();
    assert!(!r.store_defects.is_empty(), "{:?}", r.defects);
    assert!(!r.memory_verified("m2"), "a store defect fails every row");
}

/// #10094: a table-head mismatch is row-local only when the signed head
/// equals the attested state of the live rows. A row drift alongside a
/// signed head that matches neither the live rows nor their attested state
/// leaves the head mismatch unexplained, so it stays store-wide and fails
/// every row, the untouched one included.
#[test]
fn unexplained_head_mismatch_beside_a_row_drift_fails_every_row_10094() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    f.put_memory("m2", "two");
    let s = spec("memories");
    let key_m2 = encode_key(s, &[t("m2")]);
    let m2_digest = f
        .live
        .iter()
        .find(|r| r.key == key_m2)
        .map_or(ZERO_DIGEST, |r| r.digest);
    // A signed head for m2 (its row digest is right) whose accumulator also
    // counts a row that never existed: matches neither acc nor attested_acc.
    let ghost = acc_term("memories", b"ghost-10094", &[7_u8; 32]);
    let bogus = acc_add(&f.head_acc("memories"), &ghost);
    let seq = f.next_seq("memories", &key_m2);
    let table_seq = f.head_seq("memories") + 1;
    let head = f.att(
        "memories",
        key_m2,
        seq,
        Op::Update,
        Some(m2_digest),
        table_seq,
        bogus,
    );
    f.atts.push(head);
    // Row drift on m1.
    let key_m1 = encode_key(s, &[t("m1")]);
    let i = f
        .live
        .iter()
        .position(|r| r.key == key_m1)
        .unwrap_or(usize::MAX);
    f.live[i].digest = row_digest(
        s,
        &[t("m1"), t(r#"["evil"]"#), Cell::Int(5), t("long"), t("one")],
    );
    let r = f.report();
    let head_defect =
        format!("memories: live rows do not match the signed table head (table_seq {table_seq})");
    assert_eq!(
        r.store_defects,
        vec![head_defect],
        "only the unexplained head mismatch is store-wide: {:?}",
        r.defects
    );
    assert!(!r.memory_verified("m1"), "the drifted row fails");
    assert!(
        !r.memory_verified("m2"),
        "an unexplained head mismatch fails the untouched row too"
    );
}

#[test]
fn verify_detects_row_and_attestations_deleted_together_c5() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    f.put_memory("m2", "two");
    f.live
        .retain(|r| memory_id_of_key(&r.key).as_deref() != Some("m1"));
    let k = encode_key(spec("memories"), &[t("m1")]);
    f.atts
        .retain(|a| !(a.table == "memories" && a.row_key == k));
    let r = f.report();
    assert!(!r.ok());
    assert_defect(&r, "table sequence breaks");
}

#[test]
fn verify_detects_tail_truncation_e2() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    f.put_memory("m1", "two");
    let public = f.signing.verifying_key();
    let high = f.atts.iter().map(|a| a.id).max();
    f.atts.pop();
    // Roll the live row back too: only the high-water mark can tell.
    let s = spec("memories");
    f.live[0].digest = row_digest(s, &[t("m1"), t("[]"), Cell::Int(5), t("long"), t("one")]);
    let anchor = anchored(&[(AGENT, public, None, None)]);
    let r = verify(&VerifyInput {
        live: &f.live,
        attestations: &f.atts,
        anchor: &anchor,
        id_high_water: high,
        memory_id_of_key: &memory_id_of_key,
        non_canonical: &[],
        seal: &super::seal::SealState::NotSealed,
    });
    assert_defect(&r, "row_attestations tail truncated");
}

/// #10087: the anchored seal catches a self-consistent rollback (counter
/// lowered with the tail) and a per-table head moved back; a seal at the
/// current marks adds no defect; an unreadable seal is a defect.
#[test]
fn verify_checks_the_anchored_seal_10087() {
    use super::seal::{SealRecord, SealState};
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    let public = f.signing.verifying_key();
    let anchor = anchored(&[(AGENT, public, None, None)]);
    let current = SealRecord::of(&f.atts);
    let run = |seal: &SealState| {
        verify(&VerifyInput {
            live: &f.live,
            attestations: &f.atts,
            anchor: &anchor,
            id_high_water: f.atts.iter().map(|a| a.id).max(),
            memory_id_of_key: &memory_id_of_key,
            non_canonical: &[],
            seal,
        })
    };
    assert!(
        run(&SealState::Sealed(current.clone())).ok(),
        "current seal"
    );
    let mut ahead = current.clone();
    ahead.high_water += 1;
    assert_defect(
        &run(&SealState::Sealed(ahead)),
        super::DEFECT_SEAL_ROLLED_BACK,
    );
    let mut head = current;
    *head.heads.get_mut("memories").expect("memories head") += 1;
    assert_defect(
        &run(&SealState::Sealed(head)),
        &format!("memories: {}", super::DEFECT_SEAL_HEAD_ROLLED_BACK),
    );
    assert_defect(
        &run(&SealState::Unreadable {
            path: std::path::PathBuf::from("seal-x"),
            why: "bad".to_string(),
        }),
        "the anchored seal seal-x cannot be read: bad",
    );
}

#[test]
fn verify_detects_replay_of_older_attestation_c1_e2() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    f.put_memory("m1", "two");
    // Restore the old row content: the latest attestation names "two".
    let s = spec("memories");
    f.live[0].digest = row_digest(s, &[t("m1"), t("[]"), Cell::Int(5), t("long"), t("one")]);
    let r = f.report();
    assert_defect(&r, "memories: live row differs from its latest attestation");
}

#[test]
fn verify_detects_transplant_to_other_row_table_store_c1() {
    let cases: [(&str, fn(&mut Attestation)); 3] = [
        ("row", |a| {
            a.row_key = encode_key(spec("memories"), &[t("m9")])
        }),
        ("table", |a| a.table = "leases".to_string()),
        ("store", |a| a.store_id = "store-b".to_string()),
    ];
    for (name, mutate) in cases {
        let mut f = Fixture::new();
        f.put_memory("m1", "one");
        let i = f.atts.len() - 1;
        mutate(&mut f.atts[i]);
        let r = f.report();
        assert_defect(&r, "signature does not verify");
        assert!(!r.ok(), "{name}");
    }
}

#[test]
fn verify_detects_unsigned_and_unknown_agent() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    let i = f.atts.len() - 1;
    f.atts[i].signature = None;
    assert_defect(&f.report(), "is unsigned");
    let mut g = Fixture::new();
    g.put_memory("m1", "one");
    let j = g.atts.len() - 1;
    g.atts[j].agent_id = "ai:other".to_string();
    assert_defect(
        &g.report(),
        "is anchored to agent ai:attester, not ai:other",
    );
    g.atts[j].key_id = key_id_of(&other_key());
    assert_defect(
        &g.report(),
        "names agent ai:other with no key in the trust anchor",
    );
}

#[test]
fn verify_detects_missing_store_and_cutover_c6() {
    let mut f = Fixture::new();
    f.atts.retain(|a| a.table != STORE_ROW_TABLE);
    assert_defect(&f.report(), "no store-identity row");
    let mut g = Fixture::new();
    g.atts
        .retain(|a| !(a.table == "leases" && a.op == "cutover"));
    assert_defect(&g.report(), "leases: no cutover watermark");
}

/// #10095: a live row of a side table (Supersede retention) whose
/// attestation was removed is a defect with the exact reason, never a
/// silent `legacy` count: attribution of every attested row is checked.
#[test]
fn stripped_non_head_supersede_attestation_is_a_defect_10095() {
    let mut f = Fixture::new();
    let s = spec("leases");
    let mut acc = f.head_acc("leases");
    for (n, act) in ["act1", "act2"].into_iter().enumerate() {
        let cells = [t(act), t("h"), Cell::Int(1), Cell::Int(2), Cell::Int(1)];
        let key = encode_key(s, &cells);
        let digest = row_digest(s, &cells);
        acc = acc_add(&acc, &acc_term("leases", &key, &digest));
        let table_seq = i64::try_from(n).unwrap_or(i64::MAX) + 1;
        let a = f.att(
            "leases",
            key.clone(),
            1,
            Op::Insert,
            Some(digest),
            table_seq,
            acc,
        );
        f.atts.push(a);
        f.live.push(LiveRow {
            table: "leases".to_string(),
            key,
            digest,
            v1_digest: None,
        });
    }
    assert!(f.report().ok(), "{:?}", f.report().defects);
    // The attacker deletes the first (non-head) lease attestation.
    let first = f
        .atts
        .iter()
        .position(|a| a.table == "leases" && a.op == Op::Insert.as_str())
        .unwrap_or(usize::MAX);
    f.atts.remove(first);
    let r = f.report();
    assert_eq!(
        r.defects,
        vec!["leases: live row has no attestation".to_string()],
        "{r:?}"
    );
    assert!(!r.ok());
}

/// #10095: a side-table row with no attestation of its own is a defect
/// even when the cutover accumulator covers it (the arm baselines every
/// pre-existing row of every attested table, so none is left `legacy`).
#[test]
fn a_side_row_covered_only_by_the_cutover_is_a_defect_10095() {
    let mut f = Fixture::new();
    // A pre-existing leases row: covered by the cutover accumulator.
    let s = spec("leases");
    let cells = [t("act1"), t("h"), Cell::Int(1), Cell::Int(2), Cell::Int(1)];
    let key = encode_key(s, &cells);
    let digest = row_digest(s, &cells);
    let acc = acc_add(&ZERO_DIGEST, &acc_term("leases", &key, &digest));
    let idx = f
        .atts
        .iter()
        .position(|a| a.table == "leases")
        .unwrap_or(usize::MAX);
    let id = f.atts[idx].id;
    let mut c = f.att("leases", Vec::new(), 0, Op::Cutover, None, 0, acc);
    c.id = id;
    sign(&mut c, &keypair());
    f.atts[idx] = c;
    f.live.push(LiveRow {
        table: "leases".to_string(),
        key,
        digest,
        v1_digest: None,
    });
    let r = f.report();
    assert_eq!(
        r.defects,
        vec!["leases: live row has no attestation".to_string()],
        "{r:?}"
    );
}

#[test]
fn preimage_binds_every_field_c1() {
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    let base = f.atts[f.atts.len() - 1].clone();
    let mutants: [(&str, fn(&mut Attestation)); 14] = [
        ("format_version", |a| a.format_version += 1),
        ("covered_columns", |a| a.covered_columns.push('x')),
        ("store_id", |a| a.store_id.push('x')),
        ("table", |a| a.table.push('x')),
        ("row_key", |a| a.row_key.push(0)),
        ("op", |a| a.op = "update".to_string()),
        ("row_digest", |a| a.row_digest = None),
        ("agent_id", |a| a.agent_id.push('x')),
        ("key_id", |a| a.key_id.push('x')),
        ("attested_at", |a| a.attested_at.push('x')),
        ("seq", |a| a.seq += 1),
        ("prior_digest", |a| a.prior_digest[0] ^= 1),
        ("table_seq", |a| a.table_seq += 1),
        ("table_acc", |a| a.table_acc[0] ^= 1),
    ];
    for (name, mutate) in mutants {
        let mut a = base.clone();
        mutate(&mut a);
        assert_ne!(preimage(&a), preimage(&base), "{name} not bound");
    }
}

/// NOTICE 4b: the verifier uses `verify_strict`. A small-order bound key
/// (the identity point) with `R` = identity and `S` = 0 passes the plain
/// cofactorless `verify` for every message; the strict check refuses it.
#[test]
fn small_order_key_signature_is_refused_by_strict_verify_10040() {
    // The identity point, compressed: y = 1, sign bit 0.
    let mut identity = [0_u8; 32];
    identity[0] = 1;
    let weak = ed25519_dalek::VerifyingKey::from_bytes(&identity).expect("identity decompresses");
    let mut f = Fixture::new();
    f.put_memory("m1", "one");
    let honest = f.atts[f.atts.len() - 1].clone();
    let mut a = honest.clone();
    a.key_id = key_id_of(&weak);
    let mut forged = [0_u8; 64];
    forged[0] = 1; // R = identity, S = 0
    a.signature = Some(forged.to_vec());
    a.attestation_digest = attestation_digest(&a);
    let expected = format!("attestation {} signature does not verify", a.id);
    assert_eq!(
        sig_defect(&a, &anchored(&[(AGENT, weak, None, None)])).as_deref(),
        Some(expected.as_str()),
        "a small-order key signature must be refused"
    );
    // Control: the honest signature by the fixture key still verifies.
    let good = f.signing.verifying_key();
    assert_eq!(
        sig_defect(&honest, &anchored(&[(AGENT, good, None, None)])),
        None
    );
}

/// S3-P0-4 (#10830) — FORMAT_VERSION = 2 covers 24 SQLite tables (23 PG tables,
/// excluding sqlite-only `governance_rules`), includes `memories.lifecycle_state`
/// as a transition column, and preserves backward-compatible verification of
/// `FORMAT_VERSION_V1 = 1` stores (14 tables, 8 `memories` columns).
#[test]
fn v2_covers_all_24_tables_and_verifies_v1_backward_compat_10830() {
    assert_eq!(FORMAT_VERSION, 2);
    assert_eq!(FORMAT_VERSION_V1, 1);
    assert_eq!(TABLES.len(), 24);
    assert_eq!(TABLES_V1.len(), 14);
    assert_eq!(tables_for_postgres().len(), 23);

    let mem_spec = spec_for("memories").expect("memories spec");
    assert_eq!(mem_spec.transition, Some("lifecycle_state"));
    assert_eq!(mem_spec.cols.len(), 21);

    // Construct a legacy FORMAT_VERSION = 1 store (14 tables, 8 memories cols)
    // and verify it returns Outcome::Clean under the v2 verifier.
    let signing = keypair();
    let key_id = key_id_of(&signing.verifying_key());
    let mut atts = Vec::new();
    let mut next_id = 1_i64;
    let store_id = "store-v1-compat-10830".to_string();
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
        attested_at: "2026-12-24T00:00:00.000000Z".to_string(),
        format_version: FORMAT_VERSION_V1,
        covered_columns: String::new(),
        store_id: store_id.clone(),
        table_seq: 0,
        table_acc: ZERO_DIGEST.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    store_row.attestation_digest = attestation_digest(&store_row);
    atts.push(store_row);
    next_id += 1;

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
            key_id: key_id.clone(),
            attested_at: "2026-12-24T00:00:01.000000Z".to_string(),
            format_version: FORMAT_VERSION_V1,
            covered_columns: v1_spec.covered(),
            store_id: store_id.clone(),
            table_seq: 0,
            table_acc: ZERO_DIGEST.to_vec(),
            signature: None,
            attestation_digest: Vec::new(),
        };
        sign(&mut cut, &signing);
        atts.push(cut);
        next_id += 1;
    }

    // Add one v1-attested memory row (digested over the 8 v1 columns) while
    // presenting the full 21-column live row via `v1_digest`.
    let v2_cells = vec![
        Cell::Text("m-v1".to_string()),
        Cell::Text("[]".to_string()),
        Cell::Int(5),
        Cell::Text("long".to_string()),
        Cell::Text("v1-body".to_string()),
        Cell::Text("{}".to_string()),
        Cell::Null,
        Cell::Real(1.0),
        Cell::Text("active".to_string()),
        Cell::Text("default".to_string()),
        Cell::Text("title".to_string()),
        Cell::Text("test".to_string()),
        Cell::Text("fact".to_string()),
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Int(1),
        Cell::Int(0),
    ];
    let v1_d = v1_row_digest_from_v2_cells(mem_spec, &v2_cells).expect("v1 digest");
    let v2_d = row_digest(mem_spec, &v2_cells);
    let key = encode_key(mem_spec, &v2_cells);
    let acc = acc_add(&ZERO_DIGEST, &acc_term("memories", &key, &v1_d));
    let v1_mem_spec = TABLES_V1
        .iter()
        .find(|s| s.table == "memories")
        .expect("v1 memories spec");
    let mut ins = Attestation {
        id: next_id,
        table: "memories".to_string(),
        row_key: key.clone(),
        seq: 1,
        op: Op::Insert.as_str().to_string(),
        row_digest: Some(v1_d.to_vec()),
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: AGENT.to_string(),
        key_id,
        attested_at: "2026-12-24T00:00:02.000000Z".to_string(),
        format_version: FORMAT_VERSION_V1,
        covered_columns: v1_mem_spec.covered(),
        store_id,
        table_seq: 1,
        table_acc: acc.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    sign(&mut ins, &signing);
    atts.push(ins);

    let live = vec![LiveRow {
        table: "memories".to_string(),
        key,
        digest: v2_d,
        v1_digest: Some(v1_d),
    }];
    let anchor = anchored(&[(AGENT, signing.verifying_key(), None, None)]);
    let report = verify(&VerifyInput {
        live: &live,
        attestations: &atts,
        anchor: &anchor,
        id_high_water: Some(next_id),
        memory_id_of_key: &memory_id_of_key,
        non_canonical: &[],
        seal: &super::seal::SealState::NotSealed,
    });
    assert_eq!(report.outcome(), Outcome::Clean, "{:?}", report.defects);
    assert_eq!(report.tables["memories"].verified, 1);
}

/// S3-P0-4 (#10830) — updating `memories.lifecycle_state` on an armed SQLite
/// store emits an `Op::Transition` attestation and verifies Clean; tampering
/// `lifecycle_state` out-of-band is detected as a defect.
#[test]
fn memories_lifecycle_state_transition_emits_transition_op_10830() {
    let sandbox = crate::test_support::TestSandbox::new();
    let anchor_dir = sandbox.root().join("keys");
    let db_path = sandbox.root().join("lifecycle.db");
    let agent = "ai:lifecycle-10830";
    let k0 = crate::identity::keypair::generate(agent).expect("k0");
    let cold = crate::identity::keypair::generate("cold-lc-10830").expect("cold");
    crate::identity::keypair::save(&k0, &anchor_dir).expect("save k0");
    let conn = crate::db::open(&db_path).expect("open db");
    crate::db::register_agent(&conn, agent, "ai:test", &[]).expect("register");
    crate::db::enroll_lineage(&conn, agent, &k0, Some(&cold.public_base64())).expect("enroll");

    let txn = crate::storage::connection::WriteTxn::begin(&conn).expect("begin");
    let armed = super::sqlite::TxnArmed::arm_for_recovery(
        txn,
        agent,
        k0.private.as_ref().expect("priv"),
        &anchor_dir,
        "2026-12-24T00:00:10.000000Z",
    )
    .expect("arm");
    let now = chrono::Utc::now().to_rfc3339();
    let mem = crate::models::Memory {
        id: "m-lc-10830".to_string(),
        namespace: "ns-lc".to_string(),
        title: "lc-title".to_string(),
        content: "lc-body".to_string(),
        created_at: now.clone(),
        updated_at: now,
        ..crate::models::Memory::default()
    };
    crate::db::insert(armed.conn(), &mem).expect("insert memory");
    armed
        .conn()
        .execute(
            "UPDATE memories SET lifecycle_state = 'archived' WHERE id = 'm-lc-10830'",
            [],
        )
        .expect("transition lifecycle_state");
    let op: String = armed
        .conn()
        .query_row(
            "SELECT op FROM row_attestations WHERE table_name = 'memories' \
             ORDER BY table_seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .expect("latest op");
    assert_eq!(op, Op::Transition.as_str());
    armed
        .commit()
        .expect("commit")
        .into_result()
        .expect("clean commit");
    drop(conn);

    let ro = rusqlite::Connection::open(&db_path).expect("reopen");
    let anchor = anchor::TrustAnchor::load_dir(&anchor_dir);
    let clean = super::sqlite::verify_sqlite_with(&ro, &anchor).expect("verify clean");
    assert_eq!(clean.outcome(), Outcome::Clean, "{:?}", clean.defects);

    // Out-of-band tamper of lifecycle_state (raw connection without triggers).
    ro.execute(
        "UPDATE memories SET lifecycle_state = 'active' WHERE id = 'm-lc-10830'",
        [],
    )
    .expect("raw tamper");
    let tampered = super::sqlite::verify_sqlite_with(&ro, &anchor).expect("verify tampered");
    assert!(
        matches!(tampered.outcome(), Outcome::Defective { .. }),
        "tampering memories.lifecycle_state must fail verification, got {:?}",
        tampered.outcome()
    );
}

/// S3-P0-4 (#10830) — a legacy v1-armed SQLite store (`__store__.format_version = 1`,
/// 14 signed v1 cutovers, v1-attested memory row) upgrades cleanly on subsequent
/// `UPDATE` and `DELETE` under v2 (no `REFUSE_ROW_DRIFT`) and verifies `Outcome::Clean`.
#[test]
fn v1_armed_sqlite_store_upgrades_cleanly_on_update_and_delete_10830() {
    let sandbox = crate::test_support::TestSandbox::new();
    let anchor_dir = sandbox.root().join("keys");
    let db_path = sandbox.root().join("v1-upgrade.db");
    let agent = "ai:v1-upgrade-10830";
    let k0 = crate::identity::keypair::generate(agent).expect("k0");
    let cold = crate::identity::keypair::generate("cold-v1-10830").expect("cold");
    crate::identity::keypair::save(&k0, &anchor_dir).expect("save k0");
    let signing = k0.private.as_ref().expect("priv");
    let key_id = key_id_of(&signing.verifying_key());

    let conn = crate::db::open(&db_path).expect("open db");
    crate::db::register_agent(&conn, agent, "ai:test", &[]).expect("register");
    crate::db::enroll_lineage(&conn, agent, &k0, Some(&cold.public_base64())).expect("enroll");

    // Seed one memory row, then replace row_attestations with a pristine
    // legacy FORMAT_VERSION = 1 armed state (14 v1 cutovers + 1 v1 baseline).
    let now = "2026-12-24T00:00:05.000000Z".to_string();
    let mem = crate::models::Memory {
        id: "m-v1-live".to_string(),
        namespace: "ns-v1".to_string(),
        title: "v1-title".to_string(),
        content: "v1-content".to_string(),
        created_at: now.clone(),
        updated_at: now,
        ..crate::models::Memory::default()
    };
    crate::db::insert(&conn, &mem).expect("seed memory");

    conn.execute("DELETE FROM row_attestations", [])
        .expect("clear v2 cutovers");
    let store_id = "store-legacy-v1-10830".to_string();
    let insert_att = |a: &Attestation| {
        conn.execute(
            "INSERT INTO row_attestations (table_name, row_key, seq, op, row_digest, prior_digest, \
             agent_id, key_id, attested_at, format_version, covered_columns, store_id, table_seq, \
             table_acc, signature, attestation_digest) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            rusqlite::params![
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
        .expect("insert legacy att");
    };

    let mut store_row = Attestation {
        id: 0,
        table: STORE_ROW_TABLE.to_string(),
        row_key: Vec::new(),
        seq: 0,
        op: Op::Store.as_str().to_string(),
        row_digest: None,
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: String::new(),
        key_id: String::new(),
        attested_at: "2026-12-24T00:00:00.000000Z".to_string(),
        format_version: FORMAT_VERSION_V1,
        covered_columns: String::new(),
        store_id: store_id.clone(),
        table_seq: 0,
        table_acc: ZERO_DIGEST.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    store_row.attestation_digest = attestation_digest(&store_row);
    insert_att(&store_row);

    let v1_mem_spec = v1_spec_for("memories").expect("v1 memories spec");
    let v1_cols = v1_mem_spec
        .cols
        .iter()
        .map(|(c, _)| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut stmt = conn
        .prepare(&format!("SELECT {v1_cols} FROM memories"))
        .expect("prepare v1 mem query");
    let mem_rows: Vec<Vec<Cell>> = stmt
        .query_map([], |r| {
            let mut cells = Vec::with_capacity(v1_mem_spec.cols.len());
            for i in 0..v1_mem_spec.cols.len() {
                let v = match r.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => Cell::Null,
                    rusqlite::types::ValueRef::Integer(n) => Cell::Int(n),
                    rusqlite::types::ValueRef::Real(f) => Cell::Real(f),
                    rusqlite::types::ValueRef::Text(t) => {
                        Cell::Text(String::from_utf8_lossy(t).into_owned())
                    }
                    rusqlite::types::ValueRef::Blob(b) => Cell::Blob(b.to_vec()),
                };
                cells.push(v);
            }
            Ok(cells)
        })
        .expect("query v1 mem rows")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect v1 mem rows");
    drop(stmt);
    let mut mem_acc = ZERO_DIGEST;
    let mut mem_baselines: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
    for cells in &mem_rows {
        let d = row_digest(v1_mem_spec, cells);
        let k = encode_key(v1_mem_spec, cells);
        mem_acc = acc_add(&mem_acc, &acc_term("memories", &k, &d));
        mem_baselines.push((k, d));
    }

    for v1_spec in TABLES_V1 {
        let mut cut = Attestation {
            id: 0,
            table: v1_spec.table.to_string(),
            row_key: Vec::new(),
            seq: 0,
            op: Op::Cutover.as_str().to_string(),
            row_digest: None,
            prior_digest: ZERO_DIGEST.to_vec(),
            agent_id: agent.to_string(),
            key_id: key_id.clone(),
            attested_at: "2026-12-24T00:00:01.000000Z".to_string(),
            format_version: FORMAT_VERSION_V1,
            covered_columns: v1_spec.covered(),
            store_id: store_id.clone(),
            table_seq: 0,
            table_acc: if v1_spec.table == "memories" {
                mem_acc.to_vec()
            } else {
                ZERO_DIGEST.to_vec()
            },
            signature: None,
            attestation_digest: Vec::new(),
        };
        sign(&mut cut, signing);
        insert_att(&cut);
        if v1_spec.table == "memories" {
            for (idx, (k, d)) in mem_baselines.iter().enumerate() {
                let mut base = Attestation {
                    id: 0,
                    table: "memories".to_string(),
                    row_key: k.clone(),
                    seq: 1,
                    op: Op::Baseline.as_str().to_string(),
                    row_digest: Some(d.to_vec()),
                    prior_digest: ZERO_DIGEST.to_vec(),
                    agent_id: agent.to_string(),
                    key_id: key_id.clone(),
                    attested_at: "2026-12-24T00:00:01.000000Z".to_string(),
                    format_version: FORMAT_VERSION_V1,
                    covered_columns: v1_spec.covered(),
                    store_id: store_id.clone(),
                    table_seq: i64::try_from(idx + 1).expect("seq"),
                    table_acc: mem_acc.to_vec(),
                    signature: None,
                    attestation_digest: Vec::new(),
                };
                sign(&mut base, signing);
                insert_att(&base);
            }
        }
    }

    let anchor = anchor::TrustAnchor::load_dir(&anchor_dir);
    let pre = super::sqlite::verify_sqlite_with(&conn, &anchor).expect("verify legacy v1");
    assert_eq!(pre.outcome(), Outcome::Clean, "{:?}", pre.defects);

    // Arm under v2 and run UPDATE + lifecycle_state transition + DELETE on the v1 row!
    let txn = crate::storage::connection::WriteTxn::begin(&conn).expect("begin");
    let armed = super::sqlite::TxnArmed::arm_for_recovery(
        txn,
        agent,
        signing,
        &anchor_dir,
        "2026-12-24T00:00:10.000000Z",
    )
    .expect("arm legacy v1 store");
    armed
        .conn()
        .execute(
            "UPDATE memories SET content = 'v2-upgraded', lifecycle_state = 'archived' \
             WHERE id = 'm-v1-live'",
            [],
        )
        .expect("v1 -> v2 update must succeed without REFUSE_ROW_DRIFT");
    armed
        .commit()
        .expect("commit upgrade")
        .into_result()
        .expect("clean commit");

    let mid = super::sqlite::verify_sqlite_with(&conn, &anchor).expect("verify post-update");
    assert_eq!(mid.outcome(), Outcome::Clean, "{:?}", mid.defects);

    let txn2 = crate::storage::connection::WriteTxn::begin(&conn).expect("begin delete");
    let armed2 = super::sqlite::TxnArmed::arm_for_recovery(
        txn2,
        agent,
        signing,
        &anchor_dir,
        "2026-12-24T00:00:11.000000Z",
    )
    .expect("arm for delete");
    armed2
        .conn()
        .execute("DELETE FROM memories WHERE id = 'm-v1-live'", [])
        .expect("delete upgraded row");
    armed2
        .commit()
        .expect("commit delete")
        .into_result()
        .expect("clean delete commit");

    let post = super::sqlite::verify_sqlite_with(&conn, &anchor).expect("verify post-delete");
    assert_eq!(post.outcome(), Outcome::Clean, "{:?}", post.defects);
    assert_eq!(
        post.tables["memories"].verified,
        u64::try_from(mem_rows.len().saturating_sub(1)).expect("verified count")
    );
}

/// S3-P0-4 (#10830) — a `FORMAT_VERSION = 2` store MUST reject any
/// `FORMAT_VERSION_V1 = 1` attestation fail-closed (prevents v1 downgrade
/// bypassing `memories.lifecycle_state` or the 12 new columns).
#[test]
fn v2_store_refuses_v1_downgraded_attestation_10830() {
    let mut f = Fixture::new();
    let v1_mem = v1_spec_for("memories").expect("v1 memories spec");
    let v2_mem = spec_for("memories").expect("v2 memories spec");
    let v2_cells = vec![
        Cell::Text("m-down".to_string()),
        Cell::Text("[]".to_string()),
        Cell::Int(5),
        Cell::Text("long".to_string()),
        Cell::Text("body".to_string()),
        Cell::Text("{}".to_string()),
        Cell::Null,
        Cell::Real(1.0),
        Cell::Text("active".to_string()),
        Cell::Text("default".to_string()),
        Cell::Text("title".to_string()),
        Cell::Text("test".to_string()),
        Cell::Text("fact".to_string()),
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Null,
        Cell::Int(1),
        Cell::Int(0),
    ];
    let v1_d = v1_row_digest_from_v2_cells(v2_mem, &v2_cells).expect("v1 digest");
    let key = encode_key(v2_mem, &v2_cells);
    let acc = acc_add(&ZERO_DIGEST, &acc_term("memories", &key, &v1_d));
    let next_id = f.atts.last().map_or(1, |a| a.id + 1);
    let mut downgraded = Attestation {
        id: next_id,
        table: "memories".to_string(),
        row_key: key.clone(),
        seq: 1,
        op: Op::Insert.as_str().to_string(),
        row_digest: Some(v1_d.to_vec()),
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: AGENT.to_string(),
        key_id: key_id_of(&f.signing.verifying_key()),
        attested_at: "2026-12-24T00:00:05.000000Z".to_string(),
        format_version: FORMAT_VERSION_V1,
        covered_columns: v1_mem.covered(),
        store_id: f.atts[0].store_id.clone(),
        table_seq: 1,
        table_acc: acc.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    sign(&mut downgraded, &f.signing);
    f.atts.push(downgraded);
    f.live.push(LiveRow {
        table: "memories".to_string(),
        key,
        digest: row_digest(v2_mem, &v2_cells),
        v1_digest: Some(v1_d),
    });
    let r = f.report();
    assert!(
        matches!(r.outcome(), Outcome::Defective { .. }),
        "v2 store must reject v1-downgraded attestation, got {:?}",
        r.outcome()
    );
    assert!(
        r.defects
            .iter()
            .any(|d| d.contains("format or covered columns differ")),
        "expected format mismatch defect, got {:?}",
        r.defects
    );
}

// ---------------------------------------------------------------------------
// #10086: the out-of-database trust anchor (3-agent vote (71472661)
// V2-ROW-ATTEST-ANCHOR, conditions A-3, A-6, A-7, A-9)
// ---------------------------------------------------------------------------

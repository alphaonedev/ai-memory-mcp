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
    ];
    let names: Vec<&str> = TABLES.iter().map(|s| s.table).collect();
    assert_eq!(names, expected);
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
    // Hand-written: only the three operational tables supersede.
    let supersede = ["subscription_dlq", "recall_observations", "leases"];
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
    let s = spec("memories");
    let sqlite = [
        t("m1"),
        t(r#"["b","a"]"#),
        Cell::Int(5),
        t("long"),
        t("hello"),
        t(r#"{"scope": "team", "b": 1}"#),
        t("2026-11-23T10:00:00+02:00"),
        Cell::Real(0.5),
    ];
    let pg = [
        t("m1"),
        Cell::Json(serde_json::json!(["a", "b"])),
        Cell::Int(5),
        t("long"),
        t("hello"),
        Cell::Json(serde_json::json!({"b": 1, "scope": "team"})),
        t("2026-11-23T10:00:00+02:00"),
        Cell::Real(0.5),
    ];
    assert_eq!(hex::encode(row_digest(s, &sqlite)), GOLDEN_MEMORIES);
    assert_eq!(hex::encode(row_digest(s, &pg)), GOLDEN_MEMORIES);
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
    // Expected covered set written out (NOTICE 4a): not derived from TABLES.
    let base = [
        t("m1"),
        t(r#"["a"]"#),
        Cell::Int(5),
        t("long"),
        t("x"),
        t(r#"{"scope":"team"}"#),
        t("2099-01-01T00:00:00Z"),
        Cell::Real(1.0),
    ];
    let mutants: [(&str, Cell); 10] = [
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

// ---------------------------------------------------------------------------
// #10086: the out-of-database trust anchor (3-agent vote (71472661)
// V2-ROW-ATTEST-ANCHOR, conditions A-3, A-6, A-7, A-9)
// ---------------------------------------------------------------------------

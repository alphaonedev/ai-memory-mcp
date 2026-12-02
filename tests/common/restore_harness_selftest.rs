// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #10382 — a self-test for EVERY check of the restore-fidelity
//! harness ([`crate::restore_snapshot`]), so that disabling any one check
//! turns exactly its self-test red.
//!
//! Each check is fed a deliberately degraded input built here, in memory, from
//! a two-table fixture: `kept` (carried `Exact`, with one lossy column and two
//! re-derived columns) and `skipped` (`NotCarried`). Every expected refusal and
//! difference is written out as a literal below, never computed from the code
//! under test. Each table also holds the positive rows (an intact input the
//! check must accept), so a check that refuses everything is red too.
//!
//! Included with `#[path]` by both restore-fidelity binaries; the fixture
//! needs no database, so the PostgreSQL binary runs it without a server.

use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::restore_snapshot::{
    Carry, Classification, ColumnEntry, Expect, Rederived, Row, SchemaBaseline, SchemaObject,
    SourceStore, SqlValue, StoreSnapshot, TableSnapshot, assert_restored, compare,
    reason_is_tracked, source_store,
};

/// The path name every fixture classification reports.
const PATH: &str = "selftest-10382";
const KEPT: &str = "kept";
const SKIPPED: &str = "skipped";
/// The columns of `kept`, in snapshot order.
const KEPT_COLUMNS: [&str; 5] = ["id", "note", "level", "stamp", "gone"];
/// The value the destination writes into `kept.level` on every row.
const UNSIGNED: &str = "unsigned";
/// `kept.stamp` on the two source rows, and on the two restored rows.
const SOURCE_STAMPS: [&str; 2] = ["2031-01-01T00:00:00+00:00", "2031-01-02T00:00:00+00:00"];
const RESTORED_STAMPS: [&str; 3] = [
    "2032-01-01T00:00:00+00:00",
    "2032-01-02T00:00:00+00:00",
    "2032-01-03T00:00:00+00:00",
];
const KEPT_SQL: &str = "CREATE TABLE kept";

const TRACKED_LOSSY: &str = "#10382: the self-test path drops this column";
const TRACKED_STAMP: &str = "#10382: the self-test destination restamps this column";
const TRACKED_LEVEL: &str = "#10382: the self-test destination rewrites this column";
const TRACKED_ENTRY: &str = "#10382: a tracked entry";
const TRACKED_NOT_CARRIED: &str = "by design: the self-test path never carries this table";

// ── the fixture classifications ─────────────────────────────────────────────

const TABLES: &[(&str, Carry)] = &[
    (KEPT, Carry::Exact),
    (SKIPPED, Carry::NotCarried(TRACKED_NOT_CARRIED)),
];
const LOSSY: &[ColumnEntry] = &[(KEPT, "gone", TRACKED_LOSSY)];
const STAMP: Rederived = Rederived {
    table: KEPT,
    column: "stamp",
    reason: TRACKED_STAMP,
    expect: Expect::Restamped,
};
const LEVEL: Rederived = Rederived {
    table: KEPT,
    column: "level",
    reason: TRACKED_LEVEL,
    expect: Expect::Text(UNSIGNED),
};

/// The intact classification: the fixture source and restored store pass it.
const GOOD: Classification = Classification {
    path: PATH,
    tables: TABLES,
    lossy: LOSSY,
    rederived: &[STAMP, LEVEL],
    sparse: &[],
    null_columns: &[],
    schema: SchemaBaseline::Source,
};
const GOOD_DESTINATION: Classification = Classification {
    schema: SchemaBaseline::Destination,
    ..GOOD
};
const NO_SKIPPED: Classification = Classification {
    tables: &[(KEPT, Carry::Exact)],
    ..GOOD
};
const TWICE: Classification = Classification {
    tables: &[
        (KEPT, Carry::Exact),
        (KEPT, Carry::Exact),
        (SKIPPED, Carry::NotCarried(TRACKED_NOT_CARRIED)),
    ],
    ..GOOD
};
const STALE_TABLE: Classification = Classification {
    tables: &[
        (KEPT, Carry::Exact),
        (SKIPPED, Carry::NotCarried(TRACKED_NOT_CARRIED)),
        ("ghost", Carry::NotCarried(TRACKED_NOT_CARRIED)),
    ],
    ..GOOD
};
const UNTRACKED_NOT_CARRIED: Classification = Classification {
    tables: &[
        (KEPT, Carry::Exact),
        (SKIPPED, Carry::NotCarried("no tracked reason here")),
    ],
    ..GOOD
};
const LOSSY_AND_REDERIVED: Classification = Classification {
    lossy: &[
        (KEPT, "gone", TRACKED_LOSSY),
        (KEPT, "stamp", TRACKED_ENTRY),
    ],
    ..GOOD
};
const UNTRACKED_LOSSY: Classification = Classification {
    lossy: &[(KEPT, "gone", "an untracked lossy reason")],
    ..GOOD
};
const UNTRACKED_NULL_COLUMN: Classification = Classification {
    null_columns: &[(KEPT, "note", "an untracked null reason")],
    ..GOOD
};
const UNTRACKED_REDERIVED: Classification = Classification {
    rederived: &[
        Rederived {
            reason: "an untracked re-derived reason",
            ..STAMP
        },
        LEVEL,
    ],
    ..GOOD
};
const NO_LIVE_COLUMN: Classification = Classification {
    lossy: &[
        (KEPT, "gone", TRACKED_LOSSY),
        (KEPT, "nosuch", TRACKED_ENTRY),
    ],
    ..GOOD
};
const ENTRY_NOT_CARRIED: Classification = Classification {
    lossy: &[
        (KEPT, "gone", TRACKED_LOSSY),
        (SKIPPED, "id", TRACKED_ENTRY),
    ],
    ..GOOD
};
const UNTRACKED_SPARSE: Classification = Classification {
    sparse: &[(KEPT, "an untracked sparse reason")],
    ..GOOD
};
const SPARSE_NOT_CARRIED: Classification = Classification {
    sparse: &[(SKIPPED, TRACKED_ENTRY)],
    ..GOOD
};
const SPARSE_KEPT: Classification = Classification {
    sparse: &[(KEPT, TRACKED_ENTRY)],
    ..GOOD
};
const NULL_NOTE: Classification = Classification {
    null_columns: &[(KEPT, "note", TRACKED_ENTRY)],
    ..GOOD
};
const NULL_STAMP: Classification = Classification {
    null_columns: &[(KEPT, "stamp", TRACKED_ENTRY)],
    ..GOOD
};

// ── the fixture stores ──────────────────────────────────────────────────────

fn kept_row(id: i64, note: &str, level: &str, stamp: &str, gone: SqlValue) -> Row {
    [
        ("id", SqlValue::Integer(id)),
        ("note", SqlValue::text(note)),
        ("level", SqlValue::text(level)),
        ("stamp", SqlValue::text(stamp)),
        ("gone", gone),
    ]
    .into_iter()
    .map(|(c, v)| (c.to_string(), v))
    .collect()
}

fn id_row(id: i64) -> Row {
    std::iter::once(("id".to_string(), SqlValue::Integer(id))).collect()
}

fn table(columns: &[&str], rows: Vec<Row>) -> TableSnapshot {
    TableSnapshot {
        columns: columns.iter().map(ToString::to_string).collect(),
        rows,
    }
}

fn schema_object(kind: &str, name: &str, sql: &str) -> SchemaObject {
    SchemaObject {
        kind: kind.to_string(),
        name: name.to_string(),
        table: KEPT.to_string(),
        sql: SqlValue::text(sql),
    }
}

fn store(kept: Vec<Row>, skipped: Vec<Row>) -> StoreSnapshot {
    StoreSnapshot {
        tables: [
            (KEPT.to_string(), table(&KEPT_COLUMNS, kept)),
            (SKIPPED.to_string(), table(&["id"], skipped)),
        ]
        .into_iter()
        .collect(),
        schema: vec![schema_object("table", KEPT, KEPT_SQL)],
    }
}

/// The source store: two `kept` rows, every compared column set.
fn source() -> StoreSnapshot {
    store(
        vec![
            kept_row(1, "a", "signed-a", SOURCE_STAMPS[0], SqlValue::text("x")),
            kept_row(2, "b", "signed-b", SOURCE_STAMPS[1], SqlValue::text("y")),
        ],
        vec![id_row(1), id_row(2)],
    )
}

/// The exact restore of [`source`] under [`GOOD`]: `gone` lost, `stamp`
/// restamped, `level` rewritten, and `skipped` (not carried) different.
fn restored() -> StoreSnapshot {
    store(
        vec![
            kept_row(1, "a", UNSIGNED, RESTORED_STAMPS[0], SqlValue::Null),
            kept_row(2, "b", UNSIGNED, RESTORED_STAMPS[1], SqlValue::Null),
        ],
        vec![id_row(99)],
    )
}

fn kept(s: &mut StoreSnapshot) -> &mut Vec<Row> {
    &mut s.tables.get_mut(KEPT).expect("the fixture holds kept").rows
}

fn set(s: &mut StoreSnapshot, row: usize, column: &str, value: SqlValue) {
    kept(s)[row].insert(column.to_string(), value);
}

fn null_on_every_row(s: &mut StoreSnapshot, column: &str) {
    for r in kept(s) {
        r.insert(column.to_string(), SqlValue::Null);
    }
}

fn no_edit(_: &mut StoreSnapshot) {}

fn owned(lines: &[&str]) -> Vec<String> {
    lines.iter().map(ToString::to_string).collect()
}

/// The panic message `f` raises, or `None` when it returns.
pub(crate) fn panic_message(f: impl FnOnce()) -> Option<String> {
    let payload = catch_unwind(AssertUnwindSafe(f)).err()?;
    Some(match payload.downcast::<String>() {
        Ok(s) => *s,
        Err(other) => other
            .downcast::<&str>()
            .map_or_else(|_| "<non-text panic>".to_string(), |s| (*s).to_string()),
    })
}

// ── reason_is_tracked ───────────────────────────────────────────────────────

/// `(reason, tracked)`, written out.
const REASONS: &[(&str, bool)] = &[
    ("#1", true),
    ("see #10382", true),
    ("x#9", true),
    ("by design: ten chars.", true),
    ("by design:0123456789", true),
    ("by design:   0123456789   ", true),
    ("by design: 復元復元復元復元復元", true),
    ("", false),
    (" ", false),
    ("#", false),
    ("# 1", false),
    ("#a", false),
    ("10382#", false),
    ("issue 10382", false),
    ("＃10382", false),
    ("by design:", false),
    ("by design:          ", false),
    ("by design: 012345678", false),
    ("by design: 復元復元", false),
    ("by design no colon here", false),
    ("By design: a capital letter is not the prefix", false),
    ("by design: #1", false),
];

#[test]
fn reason_is_tracked_accepts_only_an_issue_or_a_by_design_text_10382() {
    let wrong: Vec<String> = REASONS
        .iter()
        .filter(|(reason, want)| reason_is_tracked(reason) != *want)
        .map(|(reason, want)| format!("{reason:?}: want tracked={want}"))
        .collect();
    assert!(wrong.is_empty(), "reason_is_tracked: {wrong:?}");
}

// ── Classification::ratchet ─────────────────────────────────────────────────

/// `(case, classification, every problem the ratchet reports on [`source`])`.
const RATCHET_CASES: &[(&str, &Classification, &[&str])] = &[
    ("intact", &GOOD, &[]),
    (
        "classified twice",
        &TWICE,
        &["selftest-10382: a table is classified twice"],
    ),
    (
        "live table not classified",
        &NO_SKIPPED,
        &["selftest-10382: live table skipped is not classified (columns [\"id\"])"],
    ),
    (
        "stale table",
        &STALE_TABLE,
        &["selftest-10382: classified table ghost is not in the live schema"],
    ),
    (
        "untracked NotCarried reason",
        &UNTRACKED_NOT_CARRIED,
        &[
            "selftest-10382: skipped: reason \"no tracked reason here\" names no issue (#<n>) and is not `by design:`",
        ],
    ),
    (
        "lossy and re-derived",
        &LOSSY_AND_REDERIVED,
        &["selftest-10382: kept.stamp is listed both lossy and re-derived"],
    ),
    (
        "untracked lossy reason",
        &UNTRACKED_LOSSY,
        &[
            "selftest-10382: kept.gone: reason \"an untracked lossy reason\" names no issue (#<n>) and is not `by design:`",
        ],
    ),
    (
        "untracked null_columns reason",
        &UNTRACKED_NULL_COLUMN,
        &[
            "selftest-10382: kept.note: reason \"an untracked null reason\" names no issue (#<n>) and is not `by design:`",
        ],
    ),
    (
        "untracked re-derived reason",
        &UNTRACKED_REDERIVED,
        &[
            "selftest-10382: kept.stamp: reason \"an untracked re-derived reason\" names no issue (#<n>) and is not `by design:`",
        ],
    ),
    (
        "column entry names no live column",
        &NO_LIVE_COLUMN,
        &["selftest-10382: column entry kept.nosuch names no live column"],
    ),
    (
        "column entry on a table not carried",
        &ENTRY_NOT_CARRIED,
        &["selftest-10382: column entry skipped.id is on a table the path does not carry"],
    ),
    (
        "untracked sparse reason",
        &UNTRACKED_SPARSE,
        &[
            "selftest-10382: sparse kept: reason \"an untracked sparse reason\" names no issue (#<n>) and is not `by design:`",
        ],
    ),
    (
        "sparse entry on a table not carried",
        &SPARSE_NOT_CARRIED,
        &["selftest-10382: sparse entry skipped is on a table the path does not carry"],
    ),
];

#[test]
fn the_ratchet_refuses_every_degraded_classification_10382() {
    let live = source();
    let wrong: Vec<String> = RATCHET_CASES
        .iter()
        .filter_map(|(case, class, want)| {
            let got = class.ratchet(&live);
            (got != owned(want)).then(|| format!("{case}: got {got:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "ratchet: {wrong:?}");
}

// ── SourceStore::new ────────────────────────────────────────────────────────

/// One `SourceStore::new` row: the classification, the edit that degrades
/// [`source`], and every refusal (empty = accepted).
struct SourceCase {
    case: &'static str,
    class: &'static Classification,
    edit: fn(&mut StoreSnapshot),
    refusals: &'static [&'static str],
}

const SOURCE_CASES: &[SourceCase] = &[
    SourceCase {
        case: "intact",
        class: &GOOD,
        edit: no_edit,
        refusals: &[],
    },
    SourceCase {
        case: "one row in an Exact table",
        class: &GOOD,
        edit: |s| kept(s).truncate(1),
        refusals: &[
            "selftest-10382: kept: 1 source rows; an Exact table needs at least 2 (seed it, or list it sparse with a tracked reason)",
        ],
    },
    SourceCase {
        case: "no row in an Exact table",
        class: &GOOD,
        edit: |s| kept(s).clear(),
        refusals: &[
            "selftest-10382: kept: 0 source rows; an Exact table needs at least 2 (seed it, or list it sparse with a tracked reason)",
        ],
    },
    SourceCase {
        case: "one row in a sparse table",
        class: &SPARSE_KEPT,
        edit: |s| kept(s).truncate(1),
        refusals: &[],
    },
    SourceCase {
        case: "sparse entry on a full table",
        class: &SPARSE_KEPT,
        edit: no_edit,
        refusals: &[
            "selftest-10382: kept: listed sparse but the corpus holds 2 rows; drop the entry",
        ],
    },
    SourceCase {
        case: "compared column NULL on every row",
        class: &GOOD,
        edit: |s| null_on_every_row(s, "note"),
        refusals: &[
            "selftest-10382: kept.note: NULL on every source row; a compared column must be set on some row (seed it, or list it in null_columns with a tracked reason)",
        ],
    },
    SourceCase {
        case: "compared column NULL on one row",
        class: &GOOD,
        edit: |s| set(s, 0, "note", SqlValue::Null),
        refusals: &[],
    },
    SourceCase {
        case: "lossy column NULL on every row",
        class: &GOOD,
        edit: |s| null_on_every_row(s, "gone"),
        refusals: &[],
    },
    SourceCase {
        case: "null_columns entry on a set column",
        class: &NULL_NOTE,
        edit: no_edit,
        refusals: &[
            "selftest-10382: kept.note: listed in null_columns but the corpus sets it; drop the entry",
        ],
    },
    SourceCase {
        case: "null_columns entry on a NULL column",
        class: &NULL_NOTE,
        edit: |s| null_on_every_row(s, "note"),
        refusals: &[],
    },
    SourceCase {
        case: "the ratchet's refusal",
        class: &NO_SKIPPED,
        edit: no_edit,
        refusals: &["selftest-10382: live table skipped is not classified (columns [\"id\"])"],
    },
    SourceCase {
        case: "Exact table absent",
        class: &GOOD,
        edit: |s| drop(s.tables.remove(KEPT)),
        refusals: &[
            "selftest-10382: classified table kept is not in the live schema",
            "selftest-10382: column entry kept.gone names no live column",
            "selftest-10382: column entry kept.stamp names no live column",
            "selftest-10382: column entry kept.level names no live column",
        ],
    },
];

#[test]
fn the_source_store_refuses_every_vacuous_corpus_10382() {
    let wrong: Vec<String> = SOURCE_CASES
        .iter()
        .filter_map(|c| {
            let mut s = source();
            (c.edit)(&mut s);
            let got = SourceStore::new(c.class, s).map(|_| ());
            let want = if c.refusals.is_empty() {
                Ok(())
            } else {
                Err(owned(c.refusals))
            };
            (got != want).then(|| format!("{}: got {got:?}", c.case))
        })
        .collect();
    assert!(wrong.is_empty(), "SourceStore::new: {wrong:?}");
}

// ── compare (and check_rederived, compare_schema, describe_row_diff) ────────

/// The schema the destination held before the import.
#[derive(Clone, Copy)]
enum Destination {
    Empty,
    SourceSchema,
}

/// One `compare` row: the classification that builds the source, the one the
/// comparison runs under, the edits to [`source`] and [`restored`], and every
/// difference (empty = exact).
struct CompareCase {
    case: &'static str,
    source_class: &'static Classification,
    class: &'static Classification,
    source_edit: fn(&mut StoreSnapshot),
    restored_edit: fn(&mut StoreSnapshot),
    destination: Destination,
    diffs: &'static [&'static str],
}

const fn restored_case(
    case: &'static str,
    restored_edit: fn(&mut StoreSnapshot),
    diffs: &'static [&'static str],
) -> CompareCase {
    CompareCase {
        case,
        source_class: &GOOD,
        class: &GOOD,
        source_edit: no_edit,
        restored_edit,
        destination: Destination::Empty,
        diffs,
    }
}

const COMPARE_CASES: &[CompareCase] = &[
    // A NotCarried table that differs is not compared.
    restored_case("intact", no_edit, &[]),
    CompareCase {
        destination: Destination::SourceSchema,
        class: &GOOD_DESTINATION,
        ..restored_case("intact, destination baseline", no_edit, &[])
    },
    CompareCase {
        class: &GOOD_DESTINATION,
        ..restored_case(
            "empty schema baseline",
            no_edit,
            &[
                "selftest-10382: the schema baseline is empty",
                "schema: table kept on kept only in the restored store (selftest-10382)",
            ],
        )
    },
    restored_case(
        "schema object missing",
        |s| s.schema.clear(),
        &["schema: table kept on kept missing from the restored store (selftest-10382)"],
    ),
    restored_case(
        "schema object differs",
        |s| s.schema[0].sql = SqlValue::text("CREATE TABLE kept (changed)"),
        &[
            "schema: table kept differs (selftest-10382): source table kept sql TEXT \"CREATE TABLE kept\" restored table kept sql TEXT \"CREATE TABLE kept (changed)\"",
        ],
    ),
    restored_case(
        "schema object only restored",
        |s| {
            s.schema
                .push(schema_object("index", "kept_idx", "CREATE INDEX kept_idx"));
        },
        &["schema: index kept_idx on kept only in the restored store (selftest-10382)"],
    ),
    restored_case(
        "table only restored",
        |s| {
            s.tables
                .insert("extra".to_string(), table(&["id"], vec![id_row(1)]));
        },
        &["extra: table only in the restored store"],
    ),
    CompareCase {
        class: &NO_SKIPPED,
        ..restored_case(
            "source table not classified",
            no_edit,
            &["selftest-10382: live table skipped is not classified"],
        )
    },
    restored_case(
        "Exact table missing",
        |s| drop(s.tables.remove(KEPT)),
        &["kept: missing from the restored store"],
    ),
    restored_case(
        "column list differs",
        |s| {
            let t = s.tables.get_mut(KEPT).expect("the fixture holds kept");
            t.columns.push("added".to_string());
        },
        &[
            "kept: column list differs: [\"id\", \"note\", \"level\", \"stamp\", \"gone\"] vs [\"id\", \"note\", \"level\", \"stamp\", \"gone\", \"added\"]",
        ],
    ),
    restored_case(
        "one value altered",
        |s| set(s, 1, "note", SqlValue::text("B")),
        &[
            "kept: 2 source rows, 2 restored rows, 1 source rows not reproduced, 1 restored rows not in the source\n      note: source TEXT \"b\" restored TEXT \"B\"\n      --",
            "kept.stamp: listed re-derived for selftest-10382 as an RFC 3339 stamp other than the source value; a restored row holds TEXT \"2032-01-02T00:00:00+00:00\" (source row absent)",
            "kept.level: listed re-derived for selftest-10382 as TEXT \"unsigned\"; a restored row holds TEXT \"unsigned\" (source row absent)",
        ],
    ),
    restored_case(
        "one row dropped",
        |s| drop(kept(s).remove(1)),
        &[
            "kept: 2 source rows, 1 restored rows, 1 source rows not reproduced, 0 restored rows not in the source\n      id: source INTEGER 2 restored INTEGER 1\n      note: source TEXT \"b\" restored TEXT \"a\"\n      --",
        ],
    ),
    restored_case(
        "one row added",
        |s| {
            kept(s).push(kept_row(
                3,
                "c",
                UNSIGNED,
                RESTORED_STAMPS[2],
                SqlValue::Null,
            ));
        },
        &[
            "kept: 2 source rows, 3 restored rows, 0 source rows not reproduced, 1 restored rows not in the source\n      extra restored row: id=INTEGER 3 note=TEXT \"c\"",
            "kept.stamp: listed re-derived for selftest-10382 as an RFC 3339 stamp other than the source value; a restored row holds TEXT \"2032-01-03T00:00:00+00:00\" (source row absent)",
            "kept.level: listed re-derived for selftest-10382 as TEXT \"unsigned\"; a restored row holds TEXT \"unsigned\" (source row absent)",
        ],
    ),
    CompareCase {
        source_class: &NULL_STAMP,
        class: &NULL_STAMP,
        source_edit: |s| null_on_every_row(s, "stamp"),
        ..restored_case(
            "re-derived column never set",
            no_edit,
            &["kept.stamp: re-derived entry is vacuous: the corpus never sets it"],
        )
    },
    restored_case(
        "restamped column carried",
        |s| set(s, 0, "stamp", SqlValue::text(SOURCE_STAMPS[0])),
        &[
            "kept.stamp: listed re-derived for selftest-10382 as an RFC 3339 stamp other than the source value; a restored row holds TEXT \"2031-01-01T00:00:00+00:00\" (source TEXT \"2031-01-01T00:00:00+00:00\")",
        ],
    ),
    restored_case(
        "restamped column not a stamp",
        |s| set(s, 0, "stamp", SqlValue::text("not a stamp")),
        &[
            "kept.stamp: listed re-derived for selftest-10382 as an RFC 3339 stamp other than the source value; a restored row holds TEXT \"not a stamp\" (source TEXT \"2031-01-01T00:00:00+00:00\")",
        ],
    ),
    restored_case(
        "restamped column NULL",
        |s| set(s, 0, "stamp", SqlValue::Null),
        &[
            "kept.stamp: listed re-derived for selftest-10382 as an RFC 3339 stamp other than the source value; a restored row holds NULL (source TEXT \"2031-01-01T00:00:00+00:00\")",
        ],
    ),
    restored_case(
        "rewritten column carried",
        |s| set(s, 0, "level", SqlValue::text("signed-a")),
        &[
            "kept.level: listed re-derived for selftest-10382 as TEXT \"unsigned\"; a restored row holds TEXT \"signed-a\" (source TEXT \"signed-a\")",
        ],
    ),
    CompareCase {
        source_edit: |s| null_on_every_row(s, "gone"),
        ..restored_case(
            "lossy column never set",
            no_edit,
            &["kept.gone: lossy entry is vacuous: the corpus never sets it"],
        )
    },
    restored_case(
        "lossy column carried",
        |s| set(s, 0, "gone", SqlValue::text("x")),
        &[
            "kept.gone: listed lossy for selftest-10382 but the restore carried it; drop the lossy entry",
        ],
    ),
];

fn run_compare(c: &CompareCase) -> Vec<String> {
    let mut src = source();
    (c.source_edit)(&mut src);
    let src = SourceStore::new(c.source_class, src)
        .unwrap_or_else(|p| panic!("{}: the fixture source is refused: {p:?}", c.case));
    let mut dst = restored();
    (c.restored_edit)(&mut dst);
    let destination_schema = match c.destination {
        Destination::Empty => Vec::new(),
        Destination::SourceSchema => src.snapshot().schema.clone(),
    };
    compare(c.class, &src, &dst, &destination_schema)
}

#[test]
fn the_comparison_reports_every_degraded_restore_exactly_10382() {
    let wrong: Vec<String> = COMPARE_CASES
        .iter()
        .filter_map(|c| {
            let got = run_compare(c);
            (got != owned(c.diffs)).then(|| format!("{}: got {got:?}", c.case))
        })
        .collect();
    assert!(wrong.is_empty(), "compare: {wrong:?}");
}

// ── the two panicking wrappers every cell calls ─────────────────────────────

#[test]
fn source_store_and_assert_restored_panic_with_every_refusal_10382() {
    let mut thin = source();
    kept(&mut thin).truncate(1);
    assert_eq!(
        panic_message(|| drop(source_store(&GOOD, thin))).as_deref(),
        Some(
            "selftest-10382: the corpus cannot prove this path (#10014/#10015):\n  selftest-10382: kept: 1 source rows; an Exact table needs at least 2 (seed it, or list it sparse with a tracked reason)"
        ),
        "source_store on a thin corpus"
    );
    let src = source_store(&GOOD, source());
    let mut carried = restored();
    set(&mut carried, 0, "gone", SqlValue::text("x"));
    assert_eq!(
        panic_message(|| assert_restored(&GOOD, &src, &carried, &[])).as_deref(),
        Some(
            "selftest-10382 did not restore its source exactly:\n  kept.gone: listed lossy for selftest-10382 but the restore carried it; drop the lossy entry"
        ),
        "assert_restored on a lossy column the restore carried"
    );
    assert_eq!(
        panic_message(|| assert_restored(&GOOD, &src, &restored(), &[])),
        None,
        "assert_restored on the exact restore"
    );
}

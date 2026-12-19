// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `cli::verify::print` and `GenesisReadErrorClass`.

use super::print::{MAX_PRINTED_FIELD_CHARS, Printed, json_for_terminal, needs_escape};
use super::report::GenesisReadErrorClass;

/// #9635 — every branch of the read-error classifier, by error type,
/// including a decode error wrapped in `anyhow` context.
#[test]
fn genesis_read_error_class_labels_every_branch_9635() {
    use crate::storage::schema_guard::ProvenanceReadFault;
    use anyhow::Context as _;
    use rusqlite::types::Type;
    let decode_in_context: anyhow::Error = Err::<(), _>(rusqlite::Error::InvalidColumnType(
        2,
        "cid_genesis".into(),
        Type::Text,
    ))
    .context("read cid_genesis")
    .expect_err("err by construction");
    let cases: Vec<(&str, anyhow::Error, GenesisReadErrorClass, &str)> = vec![
        (
            "provenance fault",
            anyhow::Error::new(ProvenanceReadFault::ColumnMissingPreV74 {
                column: "cid_genesis",
                source: rusqlite::Error::InvalidQuery,
            }),
            GenesisReadErrorClass::SchemaFault,
            "schema_fault",
        ),
        (
            "invalid column type",
            anyhow::Error::new(rusqlite::Error::InvalidColumnType(
                2,
                "cid_genesis".into(),
                Type::Text,
            )),
            GenesisReadErrorClass::DecodeError,
            "decode_error",
        ),
        (
            "from-sql conversion",
            anyhow::Error::new(rusqlite::Error::FromSqlConversionFailure(
                2,
                Type::Integer,
                Box::new(std::fmt::Error),
            )),
            GenesisReadErrorClass::DecodeError,
            "decode_error",
        ),
        (
            "decode error in context",
            decode_in_context,
            GenesisReadErrorClass::DecodeError,
            "decode_error",
        ),
        (
            "no rows",
            anyhow::Error::new(rusqlite::Error::QueryReturnedNoRows),
            GenesisReadErrorClass::StorageError,
            "storage_error",
        ),
        (
            "sqlite io error",
            anyhow::Error::new(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR),
                None,
            )),
            GenesisReadErrorClass::StorageError,
            "storage_error",
        ),
        (
            "plain error",
            anyhow::anyhow!("plain"),
            GenesisReadErrorClass::StorageError,
            "storage_error",
        ),
    ];
    for (name, err, want, label) in &cases {
        let got = GenesisReadErrorClass::of(err);
        assert_eq!(got, *want, "{name}");
        assert_eq!(got.label(), *label, "{name}");
    }
}

/// #9636 — the funnel escapes every control and hidden character, keeps
/// ordinary text (multi-byte included) as is, and cuts on the output
/// bound with an exact marker.
#[test]
fn printed_escapes_and_bounds_stored_values_9636() {
    let cases: &[(&str, &str)] = &[
        ("b3:abc", "b3:abc"),
        ("a\nb", "a\\u{a}b"),
        ("a\rb", "a\\u{d}b"),
        ("\u{1b}[2J", "\\u{1b}[2J"),
        ("\u{9b}2J", "\\u{9b}2J"),
        ("\u{7f}", "\\u{7f}"),
        ("x\0y", "x\\u{0}y"),
        ("\u{202e}ab\u{2066}", "\\u{202e}ab\\u{2066}"),
        ("\u{200b}\u{feff}\u{2028}", "\\u{200b}\\u{feff}\\u{2028}"),
        ("héllo ✓ 日本", "héllo ✓ 日本"),
    ];
    for (value, want) in cases {
        assert_eq!(Printed::field(value).to_string(), *want, "{value:?}");
    }

    let long = "x".repeat(MAX_PRINTED_FIELD_CHARS + 10);
    assert_eq!(
        Printed::field(&long).to_string(),
        format!("{}...(+10 chars)", "x".repeat(MAX_PRINTED_FIELD_CHARS))
    );
    let exact = "y".repeat(MAX_PRINTED_FIELD_CHARS);
    assert_eq!(Printed::field(&exact).to_string(), exact);
    // An escape that would cross the bound is not split.
    let edge = format!("{}\n", "z".repeat(MAX_PRINTED_FIELD_CHARS - 2));
    assert_eq!(
        Printed::field(&edge).to_string(),
        format!("{}...(+1 chars)", "z".repeat(MAX_PRINTED_FIELD_CHARS - 2))
    );

    // Abbreviated ids cut on a char boundary, unmarked (OWNERSHIP-15).
    assert_eq!(
        Printed::prefix("日本語のメモリーです", 8).to_string(),
        "日本語のメモリー"
    );
    assert_eq!(Printed::prefix("ab", 8).to_string(), "ab");
}

/// #9636 — the JSON terminal filter keeps the document's value and
/// prints no raw control or hidden character.
#[test]
fn json_for_terminal_keeps_the_value_and_escapes_9636() {
    let value = serde_json::json!({
        "cid": "a\u{9b}b\u{202e}c\u{7f}d\u{feff}\n😀",
        "plain": "héllo",
    });
    let pretty = serde_json::to_string_pretty(&value).expect("serialise");
    let safe = json_for_terminal(&pretty).expect("filter");
    assert!(
        safe.chars().all(|c| c == '\n' || !needs_escape(c)),
        "{safe:?}"
    );
    let back: serde_json::Value = serde_json::from_str(&safe).expect("parse");
    assert_eq!(back, value);
}

/// #9636 — an oversized value is printed in linear time and bounded.
#[test]
fn printed_large_value_is_bounded_and_fast_9636() {
    const LARGE_CHARS: usize = 1_000_000;
    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
    let large = "\u{1b}".repeat(LARGE_CHARS);
    let started = std::time::Instant::now();
    let shown = Printed::field(&large).to_string();
    assert!(started.elapsed() < DEADLINE, "{:?}", started.elapsed());
    assert!(
        shown.chars().count() <= MAX_PRINTED_FIELD_CHARS + 32,
        "{}",
        shown.len()
    );
    assert!(shown.ends_with(" chars)"), "{shown}");
}

/// Unicode 18 `General_Category=Cf` (170 scalars) plus U+2028/U+2029.
const HIDDEN_LIST_CODE_POINTS: usize = 172;

pub(super) fn hidden_list() -> Vec<char> {
    ('\0'..=char::MAX)
        .filter(|&c| crate::yaml_frontmatter::is_hidden_text_char(c))
        .collect()
}

/// #9636 — every code point of the one hidden-character list leaves the
/// text funnel as an escape, and the JSON filter keeps none of them raw.
#[test]
fn printed_escapes_every_hidden_list_code_point_9636() {
    let list = hidden_list();
    assert_eq!(list.len(), HIDDEN_LIST_CODE_POINTS);
    let mut raw = Vec::new();
    for c in list {
        let cp = u32::from(c);
        let shown = Printed::field(&format!("a{c}b")).to_string();
        if shown != format!("a\\u{{{cp:x}}}b") {
            raw.push(format!("U+{cp:04X} -> {shown:?}"));
        }
        let value = serde_json::json!({ "v": format!("a{c}b") });
        let doc = serde_json::to_string(&value).expect("serialise");
        let safe = json_for_terminal(&doc).expect("filter");
        if safe.contains(c) {
            raw.push(format!("U+{cp:04X} raw in JSON"));
        }
        let back: serde_json::Value = serde_json::from_str(&safe).expect("parse");
        assert_eq!(back, value, "U+{cp:04X}");
    }
    assert!(
        raw.is_empty(),
        "{} reach the terminal raw: {raw:?}",
        raw.len()
    );
}

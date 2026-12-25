// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::behind_and_provenance::{SCHEMA_BEHIND_REPAIR, SCHEMA_BEHIND_REPAIR_DAEMON};
use super::*;

/// #8679 F2 - the copy-advice clause names the selector of the backend
/// that produced the refusal. `--db` selects a sqlite file only; a
/// postgres store is selected with `--store-url`.
#[test]
fn remediation_names_the_selector_of_the_refusing_backend_8679() {
    with_hatch(None, || {
        let sqlite = evaluate(92, 87, BACKEND_SQLITE, "/db").unwrap_err().detail;
        assert!(
            sqlite.contains("open a backup copy with --db <copy>"),
            "{sqlite}"
        );
        assert!(!sqlite.contains("--store-url"), "{sqlite}");
        let pg = evaluate(92, 87, BACKEND_POSTGRES, "pg").unwrap_err().detail;
        assert!(
            pg.contains("open a backup copy with --store-url <copy-url>"),
            "{pg}"
        );
        assert!(!pg.contains("--db <copy>"), "{pg}");
    });
}

#[test]
fn equal_or_older_is_always_permitted() {
    with_hatch(None, || {
        assert!(evaluate(87, 87, BACKEND_SQLITE, "/db").is_ok());
        assert!(evaluate(1, 87, BACKEND_SQLITE, "/db").is_ok());
        assert!(evaluate(0, 87, BACKEND_POSTGRES, "pg").is_ok());
    });
}

#[test]
fn strictly_newer_is_refused_and_names_both_versions() {
    with_hatch(None, || {
        let err = evaluate(92, 87, BACKEND_SQLITE, "/tmp/x.db")
            .expect_err("a newer database must be refused");
        assert_eq!(err.observed, 92);
        assert_eq!(err.supported, 87);
        assert!(err.detail.contains("v92"), "{}", err.detail);
        assert!(err.detail.contains("v87"), "{}", err.detail);
        assert!(err.detail.contains("/tmp/x.db"), "{}", err.detail);
    });
}

#[test]
fn exact_version_hatch_permits_and_nothing_else_does() {
    with_hatch(Some("92"), || {
        assert!(evaluate(92, 87, BACKEND_SQLITE, "/db").is_ok());
    });
    // A DIFFERENT version does not authorise this database.
    with_hatch(Some("91"), || {
        let err = evaluate(92, 87, BACKEND_SQLITE, "/db").expect_err("mismatch refuses");
        assert!(err.detail.contains("does not authorise"), "{}", err.detail);
    });
    // Malformed fails CLOSED, and so does the boolean an operator would
    // reach for by habit.
    for bad in ["1", "true", "yes", "", "  ", "92x", "-92"] {
        with_hatch(Some(bad), || {
            assert!(
                evaluate(92, 87, BACKEND_SQLITE, "/db").is_err(),
                "value {bad:?} must fail closed"
            );
        });
    }
}

#[test]
fn hatch_does_not_leak_across_versions_after_the_db_moves() {
    // The self-expiry property that justifies the exact-version shape:
    // a unit file pinned at 92 stops authorising once the DB reaches 93.
    with_hatch(Some("92"), || {
        assert!(evaluate(93, 87, BACKEND_SQLITE, "/db").is_err());
    });
}

#[test]
fn live_verdict_is_path_free_and_fails_closed_5035() {
    with_hatch(None, || {
        assert!(live_write_verdict(87, 87, BACKEND_SQLITE).is_ok());
        assert!(live_write_verdict(0, 87, BACKEND_POSTGRES).is_err());
        assert!(live_write_verdict(-1, 87, BACKEND_POSTGRES).is_err());
        let err = live_write_verdict(92, 87, BACKEND_POSTGRES)
            .expect_err("a schema that moved ahead must be refused");
        assert_eq!((err.observed, err.supported), (92, 87));
        assert_eq!(err.target, LIVE_TARGET_LABEL);
        assert!(err.detail.contains(LIVE_TARGET_LABEL), "{}", err.detail);
        assert!(!err.detail.contains('/'), "no path: {}", err.detail);
    });
    with_hatch(Some("92"), || {
        assert!(live_write_verdict(92, 87, BACKEND_SQLITE).is_ok());
        assert!(live_write_verdict(93, 87, BACKEND_SQLITE).is_err());
    });
    for bad in ["1", "true", "  ", "92x", "-92"] {
        with_hatch(Some(bad), || {
            assert!(
                live_write_verdict(92, 87, BACKEND_SQLITE).is_err(),
                "value {bad:?} must fail closed"
            );
        });
    }
}

#[test]
fn live_verdict_refuses_a_poisoned_stamp_even_under_a_matching_hatch_5035() {
    let poisoned = crate::storage::migrations::MAX_SCHEMA_VERSION + 1;
    with_hatch(Some(&poisoned.to_string()), || {
        let err = live_write_verdict(poisoned, 87, BACKEND_POSTGRES)
            .expect_err("a poisoned ledger is never operable");
        assert_eq!(err.observed, poisoned);
        assert_eq!(
            err.detail,
            SchemaVersionPoisoned::new(poisoned, BACKEND_POSTGRES, LIVE_TARGET_LABEL).detail
        );
    });
}

#[test]
fn stamp_fresh_is_version_zero() {
    assert_eq!(SchemaStamp::Fresh.version(), 0);
    assert_eq!(SchemaStamp::Known(87).version(), 87);
}

#[test]
fn schema_behind_read_only_names_both_versions_and_the_repair() {
    let supported = crate::storage::migrations::current_schema_version();
    let observed = supported - 1;
    let err = SchemaBehindReadOnly::new(observed, BACKEND_SQLITE, "/db");
    assert_eq!(err.observed, observed);
    assert_eq!(err.supported, supported);
    assert!(
        err.detail.contains(&format!("v{observed}")),
        "{}",
        err.detail
    );
    assert!(
        err.detail.contains(&format!("v{supported}")),
        "{}",
        err.detail
    );
    assert!(
        err.detail.contains(SCHEMA_BEHIND_READ_ONLY_REFUSAL),
        "{}",
        err.detail
    );
    assert!(
        err.detail
            .contains(&schema_behind_repair_clause(BACKEND_SQLITE)),
        "{}",
        err.detail
    );
}

/// The repair clause of the sqlite schema-behind refusal, built from the
/// two constants (the verb word is pinned as an exact text in the 9435
/// provenance cells and by the CLI parse cell, not here).
fn want_repair_sqlite_9504() -> String {
    format!("Repair: `{SCHEMA_BEHIND_REPAIR}` or {SCHEMA_BEHIND_REPAIR_DAEMON}")
}
/// The repair clause of the postgres schema-behind refusal.
const WANT_REPAIR_POSTGRES_9504: &str =
    "Repair: `ai-memory schema-init --store-url <url>` or start the daemon";
/// The repair clause for a backend label this binary does not know: it names
/// no repair command and says the backend is not known.
const WANT_REPAIR_UNKNOWN_9504: &str =
    "Repair: the backend is not known, so no repair command is named; start the daemon";

/// Which repair clause a backend label must get.
#[derive(Clone, Copy)]
enum Want9504 {
    Sqlite,
    Postgres,
    Unknown,
}

/// v1.0.0 #9504 / #9557 B2 B3 — the schema-behind refusal text for EVERY
/// backend value: the two real labels, near-miss spellings of each (case,
/// spaces, prefix, suffix) and the empty and foreign labels. Only the exact
/// label gets its backend's verb; anything else gets the neutral text. The
/// postgres arm is proved at the renderer only (the one production
/// constructor, `open_existing_read_only`, passes the sqlite label).
#[test]
fn schema_behind_remedy_text_is_per_backend_9504() {
    const TABLE: &[(&str, Want9504)] = &[
        (BACKEND_SQLITE, Want9504::Sqlite),
        (BACKEND_POSTGRES, Want9504::Postgres),
        ("SQLite", Want9504::Unknown),
        ("SQLITE", Want9504::Unknown),
        (" sqlite", Want9504::Unknown),
        ("sqlite ", Want9504::Unknown),
        ("sqlite3", Want9504::Unknown),
        ("sqlit", Want9504::Unknown),
        ("xsqlite", Want9504::Unknown),
        ("Postgres", Want9504::Unknown),
        ("POSTGRES", Want9504::Unknown),
        ("postgresql", Want9504::Unknown),
        ("postgres ", Want9504::Unknown),
        (" postgres", Want9504::Unknown),
        ("postgre", Want9504::Unknown),
        ("pg", Want9504::Unknown),
        ("", Want9504::Unknown),
        ("mysql", Want9504::Unknown),
    ];
    let supported = crate::storage::migrations::current_schema_version();
    let observed = supported - 1;
    let bin = crate::PKG_VERSION;
    for (label, want) in TABLE {
        let repair = match want {
            Want9504::Sqlite => want_repair_sqlite_9504(),
            Want9504::Postgres => WANT_REPAIR_POSTGRES_9504.to_string(),
            Want9504::Unknown => WANT_REPAIR_UNKNOWN_9504.to_string(),
        };
        let got = SchemaBehindReadOnly::new(observed, *label, "/db").detail;
        assert_eq!(
            got,
            format!(
                "{SCHEMA_BEHIND_READ_ONLY_REFUSAL}: database schema is BEHIND this binary: \
                 /db ({label}) is on schema v{observed}, but ai-memory {bin} is at \
                 v{supported}. This read-only verb will not migrate. {repair}, then \
                 re-run."
            ),
            "label {label:?}"
        );
    }
}

/// #9435 alerts 905-907 (A-3) - the `Display` text of every
/// `ProvenanceReadFault` variant, byte for byte. The arms bind `column` /
/// `stamp` and read them only through the format string, so a rewrite of
/// the format arguments must leave every one of these strings unchanged.
fn fault_source() -> rusqlite::Error {
    rusqlite::Error::QueryReturnedNoRows
}

#[test]
fn provenance_fault_display_column_missing_pre_v74_exact_text_9435() {
    let fault = ProvenanceReadFault::ColumnMissingPreV74 {
        column: "cid_genesis",
        source: fault_source(),
    };
    assert_eq!(
        fault.to_string(),
        "provenance column memories.cid_genesis is missing: this database is on a schema \
         older than v74 (the content-id columns). Repair: `ai-memory --db <path> stats` or \
         start the daemon, then re-run."
    );
}

#[test]
fn provenance_fault_display_column_missing_at_stamp_exact_text_9435() {
    let fault = ProvenanceReadFault::ColumnMissingAtStamp {
        column: "cid",
        stamp: 91,
        source: fault_source(),
    };
    assert_eq!(
        fault.to_string(),
        "provenance column memories.cid is missing, but this database is stamped \
         schema v91, which has it (added at v74): the stamp and the table shape \
         disagree, and a migrating open does not re-add the column. Repair: restore the \
         database from a backup, then re-run."
    );
}

#[test]
fn provenance_fault_display_memories_table_missing_exact_text_9435() {
    let fault = ProvenanceReadFault::MemoriesTableMissing {
        column: "cid",
        source: fault_source(),
    };
    assert_eq!(
        fault.to_string(),
        "provenance read of memories.cid failed: the memories table does not exist \
         in this database. Check the database path."
    );
}

#[test]
fn provenance_fault_display_stamp_unreadable_exact_text_9435() {
    let fault = ProvenanceReadFault::StampUnreadable {
        column: "cid_genesis",
        source: anyhow::anyhow!("probe failed"),
    };
    assert_eq!(
        fault.to_string(),
        "provenance column memories.cid_genesis is missing and the recorded schema version \
         cannot be read, so the cause is not established. Inspect the database before \
         any repair."
    );
}

#[test]
fn provenance_fault_display_stamp_invalid_exact_text_9435() {
    let fault = ProvenanceReadFault::StampInvalid {
        column: "cid",
        stamp: -3,
        source: fault_source(),
    };
    assert_eq!(
        fault.to_string(),
        "provenance column memories.cid is missing and the recorded schema version \
         is v-3, which no migration writes, so the cause is not established. \
         Inspect the database before any repair."
    );
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `pg_extensions_verdict_3264`.

#![cfg(feature = "sal-postgres")]

use super::*;

use crate::store::postgres::PgvectorPreflight;
use crate::store::postgres::age_version::{AGE_VERSION_CANONICAL, AGE_VERSION_FLOOR};

const DB: &str = "aimemory";

/// #3756 — the doctor JUDGES the AGE version through the probe seam
/// (no live cluster): below the floor is CRITICAL (RED, doctor exit 2)
/// and the note is the named remedy — the version, the floor and the
/// canonical pin all appear, so the operator knows what to install.
#[test]
fn age_below_floor_is_critical_with_the_named_remedy_3756() {
    for age_usage in [false, true] {
        let (sev, note) =
            pg_extensions_verdict_3264(PgvectorPreflight::Installed, DB, Some("1.5.0"), age_usage);
        assert_eq!(
            sev,
            Severity::Critical,
            "AGE 1.5.0 is an unsupported substrate"
        );
        let note = note.expect("RED carries the remedy");
        for needle in ["1.5.0", AGE_VERSION_FLOOR, AGE_VERSION_CANONICAL, "#3756"] {
            assert!(
                note.contains(needle),
                "the remedy must name {needle:?}: {note}"
            );
        }
    }
}

/// #3756 — an `extversion` the comparator cannot parse is RED too: a
/// version nobody can read is a version nobody can vouch for.
#[test]
fn age_unparseable_version_is_critical_3756() {
    let (sev, note) =
        pg_extensions_verdict_3264(PgvectorPreflight::Installed, DB, Some("garbage"), true);
    assert_eq!(sev, Severity::Critical, "garbage extversion is RED");
    let note = note.expect("RED carries a note");
    assert!(
        note.contains("\"garbage\""),
        "the note quotes the raw value: {note}"
    );
    assert!(
        note.contains(AGE_VERSION_CANONICAL),
        "the note names the canonical pin: {note}"
    );
}

/// #3756 — the tested alternate (the floor itself) is YELLOW: bootable,
/// tested, not the certified pin.
#[test]
fn age_tested_alternate_is_warning_3756() {
    let (sev, note) = pg_extensions_verdict_3264(
        PgvectorPreflight::Installed,
        DB,
        Some(AGE_VERSION_FLOOR),
        true,
    );
    assert_eq!(
        sev,
        Severity::Warning,
        "AGE {AGE_VERSION_FLOOR} is the tested alternate"
    );
    let note = note.expect("YELLOW carries a note");
    assert!(
        note.contains(AGE_VERSION_CANONICAL),
        "names the canonical pin: {note}"
    );
}

/// #3756 present half — the canonical pin stays GREEN (INFO, no note).
#[test]
fn age_canonical_stays_info_3756() {
    assert_eq!(
        pg_extensions_verdict_3264(
            PgvectorPreflight::Installed,
            DB,
            Some(AGE_VERSION_CANONICAL),
            true
        ),
        (Severity::Info, None)
    );
}

/// #3756 — the pgvector CRITICAL still outranks an AGE RED (the daemon
/// cannot boot at all), and an AGE RED outranks the pgvector
/// needs-admin WARN and the `ag_catalog` WARN.
#[test]
fn age_red_ranks_below_pgvector_critical_and_above_the_warns_3756() {
    let remedy = PgvectorPreflight::NotAvailableOnServer
        .preemptive_refusal_detail(DB)
        .expect("the 0A000 class refuses bootstrap");
    let (sev, note) = pg_extensions_verdict_3264(
        PgvectorPreflight::NotAvailableOnServer,
        DB,
        Some("1.5.0"),
        true,
    );
    assert_eq!(
        (sev, note.as_deref()),
        (Severity::Critical, Some(remedy.as_str()))
    );
    let (sev, note) = pg_extensions_verdict_3264(
        PgvectorPreflight::AvailableNeedsSuperuserCreate,
        DB,
        Some("1.5.0"),
        false,
    );
    assert_eq!(
        sev,
        Severity::Critical,
        "AGE RED outranks the pgvector needs-admin WARN"
    );
    assert!(
        note.is_some_and(|n| n.contains("#3756")),
        "and carries the AGE remedy"
    );
}

/// The one bootstrap-blocking pgvector verdict (`0A000` — the server
/// image ships no `vector.so`) is CRITICAL (doctor exit 2) and carries
/// the SAME remedy text the daemon's abort prints; the operator must
/// not have to correlate two different messages.
#[test]
fn unavailable_pgvector_is_critical_and_reuses_the_bootstrap_remedy() {
    let remedy = PgvectorPreflight::NotAvailableOnServer
        .preemptive_refusal_detail(DB)
        .expect("the 0A000 class refuses bootstrap");
    for age_usage in [false, true] {
        // CRITICAL outranks the AGE WARN: the daemon cannot boot at
        // all, so the graph-projection nuance is not the headline.
        let (sev, note) = pg_extensions_verdict_3264(
            PgvectorPreflight::NotAvailableOnServer,
            DB,
            Some(AGE_VERSION_CANONICAL),
            age_usage,
        );
        assert_eq!(sev, Severity::Critical);
        assert_eq!(note.as_deref(), Some(remedy.as_str()));
    }
}

/// #3264 review fix (B5) — `rolsuper = false` with pgvector absent is
/// a WARNING, never CRITICAL. Managed PostgreSQL delegates extension
/// creation to non-`rolsuper` admin roles, so the daemon ATTEMPTS the
/// `CREATE EXTENSION` and usually succeeds; exiting 2 on a backend
/// that boots fine would train operators to ignore the exit code.
#[test]
fn needs_admin_create_warns_rather_than_failing_a_bootable_backend() {
    let (sev, note) = pg_extensions_verdict_3264(
        PgvectorPreflight::AvailableNeedsSuperuserCreate,
        DB,
        None,
        false,
    );
    assert_eq!(
        sev,
        Severity::Warning,
        "a non-rolsuper managed role must not be CRITICAL"
    );
    let note = note.expect("WARN must carry a note");
    assert!(
        note.contains("rds_superuser"),
        "the WARN must say why rolsuper is not the oracle: {note}"
    );
    assert!(
        note.contains("42501"),
        "the WARN must name what a genuine refusal looks like: {note}"
    );
}

/// AGE installed but no `USAGE` on `ag_catalog` is the silent-degrade
/// pairing (`age_projection` skipped while `kg_backend` still reports
/// `age`) — WARN, with the `GRANT` in the note.
#[test]
fn age_installed_without_ag_catalog_usage_warns() {
    let (sev, note) = pg_extensions_verdict_3264(
        PgvectorPreflight::Installed,
        DB,
        Some(AGE_VERSION_CANONICAL),
        false,
    );
    assert_eq!(sev, Severity::Warning);
    let note = note.expect("WARN must carry a note");
    assert_eq!(note, MSG_AGE_CATALOG_USAGE_MISSING);
    assert!(
        note.contains("GRANT USAGE ON SCHEMA ag_catalog"),
        "the WARN must name the fix: {note}"
    );
}

/// AGE absent is a legitimate, documented deployment (CTE fallback),
/// and a healthy pgvector + reachable AGE is plain INFO. Neither may
/// bump the doctor exit code.
#[test]
fn healthy_and_age_less_backends_stay_info() {
    for verdict in [
        PgvectorPreflight::Installed,
        PgvectorPreflight::AvailableCreatableProceed,
    ] {
        for (age_version, age_usage) in [
            (None, false),
            (None, true),
            (Some(AGE_VERSION_CANONICAL), true),
        ] {
            assert_eq!(
                pg_extensions_verdict_3264(verdict, DB, age_version, age_usage),
                (Severity::Info, None),
                "{verdict:?} / age={age_version:?} usage={age_usage}"
            );
        }
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use chrono::{DateTime, TimeZone as _, Utc};
use serde_json::json;

use crate::models::review_due::{
    EVENT_MEMORY_REVIEW_DUE, META_REVIEW_DUE_AT, META_REVIEW_NOTIFIED_AT, META_REVIEW_NOTIFIED_FOR,
    stamp_review_notified, validate_review_due_at,
};
use crate::models::{LifecycleState, Memory, MemoryScope};

use super::{ReviewDueSweepConfig, run_review_due_sweep, summarize_parked_notes};

fn ts(year: i32, month: u32, day: u32, hour: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, hour, 0, 0)
        .single()
        .expect("valid utc instant")
}

fn make_mem(id: &str, state: LifecycleState, due: Option<&str>, updated_at: &str) -> Memory {
    let mut metadata = json!({"agent_id": "nhi-alpha"});
    if let Some(d) = due {
        metadata[META_REVIEW_DUE_AT] = json!(d);
    }
    Memory {
        id: id.into(),
        namespace: "ops".into(),
        title: format!("title-{id}"),
        content: "sensitive-body-never-emitted".into(),
        lifecycle_state: state,
        updated_at: updated_at.into(),
        created_at: updated_at.into(),
        metadata,
        ..Memory::default()
    }
}

#[test]
fn validate_review_due_at_uses_write_clock_10817() {
    assert_eq!(
        validate_review_due_at("2026-12-22T02:00:00+02:00").expect("valid offset"),
        "2026-12-22T00:00:00+00:00"
    );
    assert_eq!(
        validate_review_due_at("2016-12-31T23:59:60.123456789Z").expect("leap fold"),
        "2017-01-01T00:00:00.123456+00:00"
    );
    assert!(validate_review_due_at("").is_err());
    assert!(validate_review_due_at("not-a-date").is_err());
    assert!(validate_review_due_at(&"9".repeat(65)).is_err());
}

#[test]
fn forensic_rows_are_never_mutated_and_cleared_ids_match_10817() {
    let now = ts(2026, 12, 22, 12);
    let due_old = "2026-12-20T00:00:00+00:00";
    let updated = "2026-12-01T00:00:00+00:00";

    let mut rows = vec![
        make_mem("done", LifecycleState::Done, Some(due_old), updated),
        make_mem(
            "abandoned",
            LifecycleState::Abandoned,
            Some(due_old),
            updated,
        ),
        make_mem("tomb", LifecycleState::Tombstoned, Some(due_old), updated),
        make_mem("quar", LifecycleState::Quarantined, Some(due_old), updated),
        make_mem("cont", LifecycleState::Contaminated, Some(due_old), updated),
    ];
    for row in &mut rows {
        row.metadata[META_REVIEW_NOTIFIED_AT] = json!("2026-12-21T00:00:00+00:00");
        row.metadata[META_REVIEW_NOTIFIED_FOR] = json!(due_old);
    }

    let report = run_review_due_sweep(&mut rows, now, &ReviewDueSweepConfig::default(), |_| {
        Ok::<(), ()>(())
    });
    assert_eq!(report.notified, 0);
    assert_eq!(report.suppressed, 5);
    assert_eq!(report.cleared_markers, 2);
    assert_eq!(report.cleared_memory_ids, vec!["done", "abandoned"]);
    // Non-forensic terminals had markers cleared.
    assert!(rows[0].metadata.get(META_REVIEW_NOTIFIED_AT).is_none());
    assert!(rows[1].metadata.get(META_REVIEW_NOTIFIED_AT).is_none());
    // Forensic/audit rows MUST remain completely untouched.
    for row in &rows[2..] {
        assert!(
            row.metadata.get(META_REVIEW_NOTIFIED_AT).is_some(),
            "forensic row {} metadata must not be mutated",
            row.id
        );
        assert!(row.metadata.get(META_REVIEW_NOTIFIED_FOR).is_some());
    }
}

#[test]
fn private_ownership_fail_closed_and_shared_scope_emits_10817() {
    let now = ts(2026, 12, 22, 12);
    let due_old = "2026-12-20T00:00:00+00:00";
    let updated = "2026-12-01T00:00:00+00:00";

    let owned_private = make_mem("owned-priv", LifecycleState::Open, Some(due_old), updated);
    let mut unowned_private =
        make_mem("unowned-priv", LifecycleState::Open, Some(due_old), updated);
    unowned_private.metadata = json!({ META_REVIEW_DUE_AT: due_old, "scope": "private" });
    let mut blank_private = make_mem("blank-priv", LifecycleState::Open, Some(due_old), updated);
    blank_private.metadata = json!({
        META_REVIEW_DUE_AT: due_old,
        "scope": "private",
        "agent_id": "   "
    });
    let mut malformed_private = make_mem("bad-owner", LifecycleState::Open, Some(due_old), updated);
    malformed_private.metadata = json!({
        META_REVIEW_DUE_AT: due_old,
        "scope": "private",
        "agent_id": 42
    });
    let mut shared_team = make_mem(
        "team-shared",
        LifecycleState::Active,
        Some(due_old),
        updated,
    );
    shared_team.metadata = json!({
        META_REVIEW_DUE_AT: due_old,
        "scope": "team"
    });

    let mut rows = vec![
        owned_private,
        unowned_private,
        blank_private,
        malformed_private,
        shared_team,
    ];
    let report = run_review_due_sweep(&mut rows, now, &ReviewDueSweepConfig::default(), |_| {
        Ok::<(), ()>(())
    });
    assert_eq!(report.notified, 2);
    assert_eq!(report.suppressed, 3);
    assert_eq!(report.events[0].memory_id, "owned-priv");
    assert_eq!(report.events[0].scope, MemoryScope::Private);
    assert!(report.events[0].is_private);
    assert_eq!(
        report.events[0].owner_agent_id.as_deref(),
        Some("nhi-alpha")
    );
    assert_eq!(report.events[1].memory_id, "team-shared");
    assert_eq!(report.events[1].scope, MemoryScope::Team);
    assert!(!report.events[1].is_private);
    assert!(report.events[1].owner_agent_id.is_none());
    // Unowned/blank/malformed private rows were NOT stamped.
    assert!(rows[1].metadata.get(META_REVIEW_NOTIFIED_AT).is_none());
    assert!(rows[2].metadata.get(META_REVIEW_NOTIFIED_AT).is_none());
    assert!(rows[3].metadata.get(META_REVIEW_NOTIFIED_AT).is_none());
}

#[test]
fn fallible_delivery_defers_stamp_and_retries_cleanly_10817() {
    let now = ts(2026, 12, 22, 12);
    let due_old = "2026-12-20T00:00:00+00:00";
    let mut rows = vec![make_mem(
        "retry-me",
        LifecycleState::Open,
        Some(due_old),
        "2026-12-01T00:00:00+00:00",
    )];

    let failed = run_review_due_sweep(&mut rows, now, &ReviewDueSweepConfig::default(), |_| {
        Err::<(), &str>("sink down")
    });
    assert_eq!(failed.notified, 0);
    assert_eq!(failed.delivery_failures, 1);
    assert!(failed.events.is_empty());
    assert!(rows[0].metadata.get(META_REVIEW_NOTIFIED_AT).is_none());
    assert!(rows[0].metadata.get(META_REVIEW_NOTIFIED_FOR).is_none());

    let retried = run_review_due_sweep(
        &mut rows,
        ts(2026, 12, 22, 13),
        &ReviewDueSweepConfig::default(),
        |evt| {
            assert_eq!(evt.event_type, EVENT_MEMORY_REVIEW_DUE);
            Ok::<(), &str>(())
        },
    );
    assert_eq!(retried.notified, 1);
    assert_eq!(retried.delivery_failures, 0);
    assert!(rows[0].metadata.get(META_REVIEW_NOTIFIED_AT).is_some());
}

#[test]
fn non_string_due_at_fails_closed_and_equivalent_z_dedups_10817() {
    let now = ts(2026, 12, 22, 12);
    let updated = "2026-12-01T00:00:00+00:00";

    let mut rows = Vec::new();
    for (idx, bad) in [
        json!(12345),
        json!({}),
        json!([]),
        json!(true),
        json!(""),
        json!("   "),
    ]
    .into_iter()
    .enumerate()
    {
        let mut m = make_mem(&format!("bad-{idx}"), LifecycleState::Open, None, updated);
        m.metadata[META_REVIEW_DUE_AT] = bad;
        rows.push(m);
    }

    // Equivalent Z vs +00:00 must NOT duplicate-fire.
    let mut eq_row = make_mem(
        "equiv-z",
        LifecycleState::Open,
        Some("2026-12-20T00:00:00Z"),
        updated,
    );
    eq_row.metadata[META_REVIEW_NOTIFIED_FOR] = json!("2026-12-20T00:00:00+00:00");
    eq_row.metadata[META_REVIEW_NOTIFIED_AT] = json!("2026-12-21T00:00:00+00:00");
    rows.push(eq_row);

    let report = run_review_due_sweep(&mut rows, now, &ReviewDueSweepConfig::default(), |_| {
        Ok::<(), ()>(())
    });
    assert_eq!(report.invalid_due_at, 6);
    assert_eq!(report.notified, 0);
    assert_eq!(report.suppressed, 1);

    // stamp_review_notified returns Result with no raw fallback.
    let mut meta = json!({});
    let stamped =
        stamp_review_notified(&mut meta, "2026-12-20T00:00:00+00:00", now).expect("valid stamp");
    assert_eq!(stamped, "2026-12-22T12:00:00+00:00");

    let summary = summarize_parked_notes(&rows, now, 3600);
    assert_eq!(summary.invalid_due_at, 6);
    assert_eq!(summary.overdue_count, 1);
}

#[test]
fn dry_run_max_per_cycle_and_rearm_10817() {
    let now = ts(2026, 12, 22, 12);
    let old = "2026-12-01T00:00:00+00:00";
    let mut rows = vec![
        make_mem("a", LifecycleState::Open, Some(old), old),
        make_mem("b", LifecycleState::Blocked, Some(old), old),
    ];
    let dry = run_review_due_sweep(
        &mut rows,
        now,
        &ReviewDueSweepConfig {
            stalled_blocked_after_secs: 3600,
            max_per_cycle: 10,
            dry_run: true,
        },
        |_| -> Result<(), ()> { panic!("dry_run must not emit") },
    );
    assert_eq!(dry.due_found, 2);
    assert_eq!(dry.notified, 0);

    let capped = run_review_due_sweep(
        &mut rows,
        now,
        &ReviewDueSweepConfig {
            stalled_blocked_after_secs: 3600,
            max_per_cycle: 1,
            dry_run: false,
        },
        |_| Ok::<(), ()>(()),
    );
    assert_eq!(capped.notified, 1);

    // Rescheduling re-arms automatically.
    rows[0].metadata[META_REVIEW_DUE_AT] = json!("2026-12-23T00:00:00+00:00");
    let rearmed = run_review_due_sweep(
        &mut rows,
        ts(2026, 12, 23, 1),
        &ReviewDueSweepConfig::default(),
        |_| Ok::<(), ()>(()),
    );
    // Rescheduling 'a' re-arms it; 'b' was capped in the previous cycle, so both fire now.
    assert_eq!(rearmed.notified, 2);
    assert_eq!(rearmed.events[0].memory_id, "a");
    assert_eq!(rearmed.events[1].memory_id, "b");
}

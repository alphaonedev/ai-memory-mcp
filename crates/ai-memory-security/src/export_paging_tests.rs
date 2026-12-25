// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-09-13T12:00:00Z")
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_default()
}

fn key(c: &str, i: &str) -> ExportKey {
    ExportKey {
        created_at: c.into(),
        id: i.into(),
    }
}

fn link(s: &str, t: &str) -> MemoryLink {
    MemoryLink {
        source_id: s.into(),
        target_id: t.into(),
        relation: crate::models::MemoryLinkRelation::default(),
        created_at: "2026-01-01T00:00:00Z".into(),
        signature: None,
        observed_by: None,
        valid_from: None,
        valid_until: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    }
}

fn pos(in_page: bool, before: bool, after: bool, exportable: bool) -> EndpointPos {
    EndpointPos {
        in_page,
        before_page: before,
        after_page: after,
        exportable,
    }
}

#[test]
fn cursor_round_trips_and_pins_the_cutoff() {
    let c = ExportCursor {
        after: key("2026-01-01T00:00:00.000001Z", "m-1"),
        as_of: now(),
        namespace: None,
    };
    let raw = c.encode().expect("encode");
    assert_eq!(ExportCursor::decode(&raw, now()), Ok(c));
}

#[test]
fn cursor_decode_refuses_what_the_server_did_not_mint() {
    let n = now();
    assert!(ExportCursor::decode("", n).is_err());
    assert!(ExportCursor::decode(&"A".repeat(MAX_CURSOR_BYTES + 1), n).is_err());
    assert!(ExportCursor::decode("not base64 !!", n).is_err());
    let enc = |json: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
    // Unknown version.
    assert!(
        ExportCursor::decode(
            &enc(r#"{"v":2,"c":"x","i":"y","a":"2026-09-13T12:00:00Z"}"#),
            n
        )
        .is_err()
    );
    // Unknown field.
    assert!(
        ExportCursor::decode(
            &enc(r#"{"v":1,"c":"x","i":"y","a":"2026-09-13T12:00:00Z","n":0}"#),
            n
        )
        .is_err()
    );
    // Empty and control-character keys.
    assert!(
        ExportCursor::decode(
            &enc(r#"{"v":1,"c":"","i":"y","a":"2026-09-13T12:00:00Z"}"#),
            n
        )
        .is_err()
    );
    assert!(
        ExportCursor::decode(
            &enc(r#"{"v":1,"c":"x","i":"y\u0007","a":"2026-09-13T12:00:00Z"}"#),
            n
        )
        .is_err()
    );
    // Cutoff in the future beyond the skew allowance.
    assert!(
        ExportCursor::decode(
            &enc(r#"{"v":1,"c":"x","i":"y","a":"2026-09-14T12:00:00Z"}"#),
            n
        )
        .is_err()
    );
    // Within the skew allowance is accepted.
    assert!(
        ExportCursor::decode(
            &enc(r#"{"v":1,"c":"x","i":"y","a":"2026-09-13T12:01:00Z"}"#),
            n
        )
        .is_ok()
    );
}

#[test]
fn mode_resolution() {
    let n = now();
    assert_eq!(
        resolve_mode(None, None, 1000, n, None),
        Ok(ExportMode::Legacy {
            ceiling: 1000,
            as_of: n
        })
    );
    assert_eq!(
        resolve_mode(Some(10), None, 1000, n, None),
        Ok(ExportMode::Paged {
            cursor: None,
            limit: 10,
            as_of: n
        })
    );
    assert_eq!(
        resolve_mode(Some(0), None, 1000, n, None),
        Err(ExportModeError::LimitOutOfRange { max: 1000 })
    );
    assert_eq!(
        resolve_mode(Some(1001), None, 1000, n, None),
        Err(ExportModeError::LimitOutOfRange { max: 1000 })
    );
    let pinned = n - chrono::Duration::hours(1);
    let raw = ExportCursor {
        after: key("c", "i"),
        as_of: pinned,
        namespace: None,
    }
    .encode()
    .expect("encode");
    // A cursor alone pages at the ceiling and keeps the pinned cutoff.
    assert_eq!(
        resolve_mode(None, Some(&raw), 1000, n, None),
        Ok(ExportMode::Paged {
            cursor: Some(ExportCursor {
                after: key("c", "i"),
                as_of: pinned,
                namespace: None,
            }),
            limit: 1000,
            as_of: pinned
        })
    );
    assert!(matches!(
        resolve_mode(None, Some("garbage"), 1000, n, None),
        Err(ExportModeError::Cursor(_))
    ));
}

#[test]
fn close_page_short_page_is_the_last() {
    let (range, next) = close_page(Some(key("a", "1")), Some(key("b", "2")), 3, 5, now(), None);
    assert_eq!(range.upper, None);
    assert_eq!(next, None);
    let (range, next) = close_page(None, Some(key("b", "2")), 5, 5, now(), None);
    assert_eq!(range.upper, Some(key("b", "2")));
    assert_eq!(next.map(|c| c.after), Some(key("b", "2")));
    let (range, next) = close_page(None, None, 0, 5, now(), None);
    assert_eq!(range, ExportPageRange::default());
    assert_eq!(next, None);
}

#[test]
fn both_endpoints_on_the_page_decide_on_the_screen() {
    let l = link("a", "b");
    let plan = plan_edge(
        &l,
        pos(true, false, false, true),
        pos(true, false, false, true),
    );
    let survivors: HashSet<String> = ["a".into()].into();
    let out = finalize_edges(vec![(l.clone(), plan.clone())], &survivors, &HashSet::new());
    assert_eq!((out.links.len(), out.dangling), (0, 1));
    let survivors: HashSet<String> = ["a".into(), "b".into()].into();
    let out = finalize_edges(vec![(l, plan)], &survivors, &HashSet::new());
    assert_eq!((out.links.len(), out.dangling), (1, 0));
}

#[test]
fn self_loop_needs_only_its_one_row() {
    let l = link("a", "a");
    let plan = plan_edge(
        &l,
        pos(true, false, false, true),
        pos(true, false, false, true),
    );
    let survivors: HashSet<String> = ["a".into()].into();
    let out = finalize_edges(vec![(l, plan)], &survivors, &HashSet::new());
    assert_eq!((out.links.len(), out.dangling), (1, 0));
}

#[test]
fn a_later_exportable_counterpart_defers_and_is_not_counted_here() {
    let l = link("a", "z");
    let plan = plan_edge(
        &l,
        pos(true, false, false, true),
        pos(false, false, true, true),
    );
    assert_eq!(plan, EdgePlan::Defer);
    let out = finalize_edges(vec![(l, plan)], &HashSet::new(), &HashSet::new());
    assert_eq!((out.links.len(), out.dangling), (0, 0));
}

#[test]
fn a_counterpart_the_walk_never_carries_is_withheld_here_exactly_once() {
    // Later but filtered out: no later page will ever see the edge.
    let l = link("a", "q");
    assert_eq!(
        plan_edge(
            &l,
            pos(true, false, false, true),
            pos(false, false, true, false)
        ),
        EdgePlan::Withhold
    );
    // In range but filtered out (quarantined / expired).
    assert_eq!(
        plan_edge(
            &l,
            pos(true, false, false, true),
            pos(false, false, false, false)
        ),
        EdgePlan::Withhold
    );
    // Earlier but no longer exportable.
    assert_eq!(
        plan_edge(
            &l,
            pos(true, false, false, true),
            pos(false, true, false, false)
        ),
        EdgePlan::Withhold
    );
}

#[test]
fn an_earlier_counterpart_is_rechecked() {
    // Target is the in-page endpoint; the source was on an earlier page.
    let l = link("e", "a");
    let plan = plan_edge(
        &l,
        pos(false, true, false, true),
        pos(true, false, false, true),
    );
    assert_eq!(
        plan,
        EdgePlan::Decide {
            in_page: vec!["a".into()],
            counterpart: Some("e".into())
        }
    );
    let planned = vec![(l.clone(), plan.clone()), (l.clone(), plan.clone())];
    assert_eq!(counterparts_to_recheck(&planned), vec!["e".to_string()]);
    let survivors: HashSet<String> = ["a".into()].into();
    let alive: HashSet<String> = ["e".into()].into();
    let out = finalize_edges(vec![(l.clone(), plan.clone())], &survivors, &alive);
    assert_eq!((out.links.len(), out.dangling), (1, 0));
    // The earlier endpoint was dropped by the screen on its own page.
    let out = finalize_edges(vec![(l, plan)], &survivors, &HashSet::new());
    assert_eq!((out.links.len(), out.dangling), (0, 1));
}

#[test]
fn non_incident_edges_are_ignored() {
    let l = link("x", "y");
    assert_eq!(
        plan_edge(
            &l,
            pos(false, true, false, true),
            pos(false, false, true, true)
        ),
        EdgePlan::NotIncident
    );
}

#[test]
fn counterpart_survival_uses_the_export_screen() {
    assert!(!counterpart_survives(None));
    let clean = Memory::default();
    assert!(counterpart_survives(Some(&clean)));
    let pem = Memory {
        content: "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
            .to_string(),
        ..Memory::default()
    };
    assert!(!counterpart_survives(Some(&pem)));
}

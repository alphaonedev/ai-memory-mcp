// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// #8759 — the pre-#8759 lease-bind unit cells run under the MCP
/// single-operator posture, where the principal bind accepts any named
/// worker, so they keep pinning the lease disposition alone.
const SINGLE_OP: crate::coordination_guard::ActingPrincipal<'static> =
    crate::coordination_guard::ActingPrincipal::SingleOperator;
use crate::models::ActionState;

fn fresh() -> Connection {
    crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
}

fn sample(id: &str) -> Action {
    Action {
        id: id.to_string(),
        namespace: "_act".to_string(),
        kind: "test.kind".to_string(),
        state: ActionState::Pending,
        title: "t".to_string(),
        payload: serde_json::json!({"a": 1}),
        priority: 5,
        agent_id: Some("agent-x".to_string()),
        claimed_by: None,
        vector_clock: serde_json::json!({}),
        metadata: serde_json::json!({}),
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
    }
}

#[test]
fn create_then_get_roundtrips() {
    let conn = fresh();
    let id = create(&conn, &sample("a1")).unwrap();
    assert_eq!(id, "a1");
    let got = get(&conn, "a1").unwrap().expect("present");
    assert_eq!(got.namespace, "_act");
    assert_eq!(got.kind, "test.kind");
    assert_eq!(got.state, ActionState::Pending);
    assert_eq!(got.priority, 5);
    assert_eq!(got.agent_id.as_deref(), Some("agent-x"));
    assert_eq!(got.payload, serde_json::json!({"a": 1}));
    assert!(get(&conn, "missing").unwrap().is_none());
}

/// #3191 F-2 — `transition` is a GUARDED compare-and-swap: concurrent
/// transitions of ONE pending action yield EXACTLY ONE winner. Pre-fix the
/// `SELECT state` + UNGUARDED `UPDATE ... WHERE id = ?` were a read-then-write
/// TOCTOU, so N racers all read `pending`, all validated `pending -> claimed`
/// legal, and all wrote — "one action, many winners". The `AND state = ?`
/// predicate in the UPDATE makes exactly one racer's write apply; the losers
/// re-read and reclassify to a NON-`Updated` outcome (never a false success).
#[test]
fn transition_cross_connection_race_single_winner_3191() {
    use std::sync::{Arc, Barrier};

    // A file-backed DB is REQUIRED — `:memory:` connections do not share
    // state. Scratch under a project-local temp dir (never system /tmp).
    let dir = tempfile::tempdir().expect("temp dir for shared file DB");
    let db_path = dir.path().join("act3191_transition_race.db");
    {
        let writer = crate::storage::open(&db_path).expect("open writer");
        create(&writer, &sample("race-3191")).expect("create action");
    }

    const RACERS: usize = 12;
    let now = 1_700_000_500_i64;
    let barrier = Arc::new(Barrier::new(RACERS));
    let path = Arc::new(db_path.clone());
    let handles: Vec<_> = (0..RACERS)
        .map(|i| {
            let barrier = Arc::clone(&barrier);
            let path = Arc::clone(&path);
            std::thread::spawn(move || {
                let conn = crate::storage::open(path.as_path()).expect("open racer conn");
                let claimant = format!("claimant-{i}");
                barrier.wait();
                // A busy connection may surface `database is locked` under
                // extreme contention; a returned Err is NOT a second winner
                // (fail-closed), so treat it as a non-winner — as does the
                // sibling FBL-06 lease race.
                match transition(
                    &conn,
                    "race-3191",
                    ActionState::Claimed,
                    Some(&claimant),
                    now,
                ) {
                    Ok(TransitionOutcome::Updated(a)) => a.claimed_by,
                    Ok(_) | Err(_) => None,
                }
            })
        })
        .collect();

    let winners: Vec<String> = handles
        .into_iter()
        .filter_map(|h| h.join().expect("racer thread panicked"))
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "exactly one racer may win the pending -> claimed transition; winners={winners:?}"
    );

    // The persisted row agrees with the sole winner.
    let verify = crate::storage::open(&db_path).expect("open verify conn");
    let row = get(&verify, "race-3191").expect("get").expect("row");
    assert_eq!(row.state, ActionState::Claimed);
    assert_eq!(row.claimed_by.as_deref(), Some(winners[0].as_str()));
}

#[test]
fn transition_legal_illegal_notfound() {
    let conn = fresh();
    create(&conn, &sample("t1")).unwrap();

    // Legal: pending → claimed, stamping claimed_by + updated_at.
    match transition(
        &conn,
        "t1",
        ActionState::Claimed,
        Some("holder-1"),
        1_700_000_500,
    )
    .unwrap()
    {
        TransitionOutcome::Updated(a) => {
            assert_eq!(a.state, ActionState::Claimed);
            assert_eq!(a.claimed_by.as_deref(), Some("holder-1"));
            assert_eq!(a.updated_at, 1_700_000_500);
        }
        _ => panic!("expected Updated"),
    }

    // Illegal: claimed → done (must go via in_progress).
    match transition(&conn, "t1", ActionState::Done, None, 1_700_000_600).unwrap() {
        TransitionOutcome::Illegal { from, to } => {
            assert_eq!(from, ActionState::Claimed);
            assert_eq!(to, ActionState::Done);
        }
        _ => panic!("expected Illegal"),
    }

    // NotFound: unknown id.
    assert!(matches!(
        transition(&conn, "missing", ActionState::Claimed, None, 1_700_000_700).unwrap(),
        TransitionOutcome::NotFound
    ));
}

#[test]
fn transition_cas_guards_on_from_state() {
    let conn = fresh();
    create(&conn, &sample("c1")).unwrap();

    // CAS holds: pending → claimed when still pending.
    match transition_cas(
        &conn,
        "c1",
        ActionState::Pending,
        ActionState::Claimed,
        Some("holder-1"),
        1_700_000_500,
    )
    .unwrap()
    {
        CasOutcome::Applied(a) => {
            assert_eq!(a.state, ActionState::Claimed);
            assert_eq!(a.claimed_by.as_deref(), Some("holder-1"));
            assert_eq!(a.updated_at, 1_700_000_500);
        }
        other => panic!("expected Applied, got {other:?}"),
    }

    // Stale replay: the same pending → claimed op now misses the CAS
    // because local state has moved to `claimed` (#1718 H1 — non-monotonic
    // state machine, so the guard is the expected SOURCE state). Safe no-op.
    match transition_cas(
        &conn,
        "c1",
        ActionState::Pending,
        ActionState::Claimed,
        Some("holder-2"),
        1_700_000_600,
    )
    .unwrap()
    {
        CasOutcome::StateMismatch { current } => assert_eq!(current, ActionState::Claimed),
        other => panic!("expected StateMismatch, got {other:?}"),
    }
    // The losing CAS left the row untouched — holder-1 still owns it.
    let still = get(&conn, "c1").unwrap().expect("present");
    assert_eq!(still.claimed_by.as_deref(), Some("holder-1"));
    assert_eq!(still.updated_at, 1_700_000_500);

    // Legal non-monotonic release: claimed → pending applies when the
    // guard matches the current state.
    match transition_cas(
        &conn,
        "c1",
        ActionState::Claimed,
        ActionState::Pending,
        None,
        1_700_000_700,
    )
    .unwrap()
    {
        CasOutcome::Applied(a) => assert_eq!(a.state, ActionState::Pending),
        other => panic!("expected Applied (release), got {other:?}"),
    }

    // Illegal edge is rejected before the row is touched, regardless of a
    // matching guard (pending → done must route via claimed/in_progress).
    match transition_cas(
        &conn,
        "c1",
        ActionState::Pending,
        ActionState::Done,
        None,
        1_700_000_800,
    )
    .unwrap()
    {
        CasOutcome::Illegal { from, to } => {
            assert_eq!(from, ActionState::Pending);
            assert_eq!(to, ActionState::Done);
        }
        other => panic!("expected Illegal, got {other:?}"),
    }

    // Unknown id with a legal edge → NotFound (no row matched the CAS).
    assert!(matches!(
        transition_cas(
            &conn,
            "missing",
            ActionState::Pending,
            ActionState::Claimed,
            None,
            1_700_000_900,
        )
        .unwrap(),
        CasOutcome::NotFound
    ));
}

#[test]
fn list_filters_namespace_and_state() {
    let conn = fresh();
    let mut a = sample("l1");
    a.namespace = "ns-a".to_string();
    create(&conn, &a).unwrap();
    let mut b = sample("l2");
    b.namespace = "ns-b".to_string();
    create(&conn, &b).unwrap();

    let all = list(&conn, None, None, 50).unwrap();
    assert_eq!(all.len(), 2);

    let only_a = list(&conn, Some("ns-a"), None, 50).unwrap();
    assert_eq!(only_a.len(), 1);
    assert_eq!(only_a[0].id, "l1");

    // Move l1 to claimed, then filter by state.
    transition(&conn, "l1", ActionState::Claimed, None, 1_700_000_500).unwrap();
    let claimed = list(&conn, None, Some(ActionState::Claimed), 50).unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].id, "l1");
}

#[test]
fn frontier_ranks_by_priority_and_respects_dependency_edges() {
    use crate::models::EdgeType;
    let conn = fresh();
    // A (prio 5) + B (prio 9), both pending in the same ns.
    let mut a = sample("A");
    a.priority = 5;
    create(&conn, &a).unwrap();
    let mut b = sample("B");
    b.priority = 9;
    create(&conn, &b).unwrap();

    // Priority order: B (9) before A (5).
    let f = frontier(&conn, "_act", 50).unwrap();
    assert_eq!(
        f.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
        vec!["B", "A"],
        "frontier ranks by priority DESC"
    );

    // A requires a still-pending C → A drops off the frontier; B stays.
    let mut c = sample("C");
    c.priority = 1;
    create(&conn, &c).unwrap();
    add_edge(&conn, "A", "C", EdgeType::Requires, 1_700_000_000).unwrap();
    let f = frontier(&conn, "_act", 50).unwrap();
    let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
    assert!(
        !ids.contains(&"A"),
        "A is blocked by pending prerequisite C"
    );
    assert!(ids.contains(&"B"), "B is unaffected");

    // C reaches Done (via claimed → in_progress → done) → A reappears.
    transition(&conn, "C", ActionState::Claimed, None, 1_700_000_010).unwrap();
    transition(&conn, "C", ActionState::InProgress, None, 1_700_000_020).unwrap();
    transition(&conn, "C", ActionState::Done, None, 1_700_000_030).unwrap();
    let f = frontier(&conn, "_act", 50).unwrap();
    let ids: Vec<&str> = f.iter().map(|x| x.id.as_str()).collect();
    assert!(
        ids.contains(&"A"),
        "A reappears once prerequisite C is done"
    );
}

/// #3008 — `EdgeType::Unlocks` now gates the frontier: `A unlocks C` keeps
/// C off the frontier until A is `done`. Pre-fix the edge was INERT and C
/// was on the frontier immediately (silent no-ordering on an ordering edge).
#[test]
fn unlocks_edge_gates_the_frontier_3008() {
    use crate::models::EdgeType;
    let conn = fresh();
    let a = sample("UA");
    create(&conn, &a).unwrap();
    let c = sample("UC");
    create(&conn, &c).unwrap();
    // A unlocks C on completion.
    assert_eq!(
        add_edge(&conn, "UA", "UC", EdgeType::Unlocks, 1_700_000_000).unwrap(),
        AddEdgeOutcome::Added
    );
    let ids: Vec<String> = frontier(&conn, "_act", 50)
        .unwrap()
        .into_iter()
        .map(|x| x.id)
        .collect();
    assert!(
        !ids.contains(&"UC".to_string()),
        "C is gated by the not-yet-done unlocker A"
    );
    assert!(ids.contains(&"UA".to_string()), "the unlocker A is ready");

    // A reaches Done → C surfaces on the frontier.
    transition(&conn, "UA", ActionState::Claimed, None, 1_700_000_010).unwrap();
    transition(&conn, "UA", ActionState::InProgress, None, 1_700_000_020).unwrap();
    transition(&conn, "UA", ActionState::Done, None, 1_700_000_030).unwrap();
    let ids: Vec<String> = frontier(&conn, "_act", 50)
        .unwrap()
        .into_iter()
        .map(|x| x.id)
        .collect();
    assert!(
        ids.contains(&"UC".to_string()),
        "C is unlocked once A is done"
    );
}

/// #3008 — `add_edge` refuses a self-edge and an ordering cycle (both wedge
/// the frontier permanently), instead of silently accepting them.
#[test]
fn add_edge_rejects_self_edge_and_cycle_3008() {
    use crate::models::EdgeType;
    let conn = fresh();
    create(&conn, &sample("X")).unwrap();
    create(&conn, &sample("Y")).unwrap();

    // Self-edge refused.
    assert_eq!(
        add_edge(&conn, "X", "X", EdgeType::Requires, 1_700_000_000).unwrap(),
        AddEdgeOutcome::SelfEdge
    );
    // X requires Y is fine.
    assert_eq!(
        add_edge(&conn, "X", "Y", EdgeType::Requires, 1_700_000_001).unwrap(),
        AddEdgeOutcome::Added
    );
    // Y requires X would close the X<->Y cycle → refused.
    assert_eq!(
        add_edge(&conn, "Y", "X", EdgeType::Requires, 1_700_000_002).unwrap(),
        AddEdgeOutcome::WouldCycle
    );
    // A cross-type cycle (`X requires Y` already requires Y before X; adding
    // `X unlocks Y` would also require X before Y) is refused.
    assert_eq!(
        add_edge(&conn, "X", "Y", EdgeType::Unlocks, 1_700_000_003).unwrap(),
        AddEdgeOutcome::WouldCycle
    );
    // `Y unlocks X` points in the same execution order as `X requires Y`
    // (Y before X) and therefore introduces no cycle.
    assert_eq!(
        add_edge(&conn, "Y", "X", EdgeType::Unlocks, 1_700_000_003).unwrap(),
        AddEdgeOutcome::Added
    );
    // A sibling edge imposes no ordering, so even a "back" sibling arc is OK.
    assert_eq!(
        add_edge(&conn, "Y", "X", EdgeType::Sibling, 1_700_000_004).unwrap(),
        AddEdgeOutcome::Added
    );
    // But a self-sibling is still refused as pointless.
    assert_eq!(
        add_edge(&conn, "X", "X", EdgeType::Sibling, 1_700_000_005).unwrap(),
        AddEdgeOutcome::SelfEdge
    );
}

#[test]
fn frontier_honors_active_blocks_edge() {
    use crate::models::EdgeType;
    let conn = fresh();
    // B2 blocks A2 while B2 is active → A2 is not on the frontier.
    let a2 = sample("A2");
    create(&conn, &a2).unwrap();
    let b2 = sample("B2");
    create(&conn, &b2).unwrap();
    add_edge(&conn, "B2", "A2", EdgeType::Blocks, 1_700_000_000).unwrap();
    let ids: Vec<String> = frontier(&conn, "_act", 50)
        .unwrap()
        .into_iter()
        .map(|x| x.id)
        .collect();
    assert!(
        !ids.contains(&"A2".to_string()),
        "active blocker B2 hides A2"
    );

    // B2 reaches a terminal state → A2 surfaces.
    transition(&conn, "B2", ActionState::Claimed, None, 1_700_000_010).unwrap();
    transition(&conn, "B2", ActionState::InProgress, None, 1_700_000_020).unwrap();
    transition(&conn, "B2", ActionState::Done, None, 1_700_000_030).unwrap();
    let ids: Vec<String> = frontier(&conn, "_act", 50)
        .unwrap()
        .into_iter()
        .map(|x| x.id)
        .collect();
    assert!(ids.contains(&"A2".to_string()), "terminal blocker frees A2");
}

#[test]
fn next_action_returns_top_and_filters_by_agent() {
    let conn = fresh();
    // A (prio 5, owned by agent-x) + B (prio 9, owned by agent-y).
    let mut a = sample("A");
    a.priority = 5;
    a.agent_id = Some("agent-x".to_string());
    create(&conn, &a).unwrap();
    let mut b = sample("B");
    b.priority = 9;
    b.agent_id = Some("agent-y".to_string());
    create(&conn, &b).unwrap();
    // An unowned, lower-priority C.
    let mut c = sample("C");
    c.priority = 1;
    c.agent_id = None;
    create(&conn, &c).unwrap();

    // No agent filter → the top of the frontier (B, prio 9).
    let top = next_action(&conn, "_act", None)
        .unwrap()
        .expect("a next action");
    assert_eq!(top.id, "B");

    // agent-x sees only its own (A) + the unowned C → A wins on priority.
    let mine = next_action(&conn, "_act", Some("agent-x"))
        .unwrap()
        .expect("agent-x has work");
    assert_eq!(
        mine.id, "A",
        "B is owned by agent-y, so A is the top for agent-x"
    );

    // An agent with no owned and only the unowned row gets C.
    let other = next_action(&conn, "_act", Some("agent-z"))
        .unwrap()
        .expect("agent-z sees the unowned action");
    assert_eq!(other.id, "C");
}

#[test]
fn add_edge_then_edges_for_roundtrips() {
    use crate::models::EdgeType;
    let conn = fresh();
    create(&conn, &sample("e1")).unwrap();
    create(&conn, &sample("e2")).unwrap();

    add_edge(&conn, "e1", "e2", EdgeType::Requires, 1_700_000_100).unwrap();
    // Duplicate triple is a no-op (INSERT OR IGNORE).
    add_edge(&conn, "e1", "e2", EdgeType::Requires, 1_700_000_200).unwrap();

    let from_e1 = edges_for(&conn, "e1").unwrap();
    assert_eq!(from_e1.len(), 1);
    assert_eq!(from_e1[0].from_action, "e1");
    assert_eq!(from_e1[0].to_action, "e2");
    assert_eq!(from_e1[0].edge_type, EdgeType::Requires);

    // e2 is the `to` endpoint, so it sees the same edge.
    let from_e2 = edges_for(&conn, "e2").unwrap();
    assert_eq!(from_e2.len(), 1);
}

#[test]
fn lease_acquire_renew_release_get_roundtrips() {
    let conn = fresh();
    // A lease references a real action row, so create one first.
    create(&conn, &sample("lease-1")).unwrap();

    // First acquire by holder-a succeeds.
    match lease_acquire(&conn, "lease-1", "holder-a", 1_700_000_000, 1_700_000_060).unwrap() {
        LeaseAcquire::Acquired(l) => {
            assert_eq!(l.action_id, "lease-1");
            assert_eq!(l.holder, "holder-a");
            assert_eq!(l.acquired_at, 1_700_000_000);
            assert_eq!(l.expires_at, 1_700_000_060);
            assert_eq!(l.heartbeat_at, 1_700_000_000);
        }
        LeaseAcquire::Conflict => panic!("expected Acquired"),
    }

    // A different holder cannot acquire while the lease is non-expired.
    assert!(matches!(
        lease_acquire(&conn, "lease-1", "holder-b", 1_700_000_010, 1_700_000_070).unwrap(),
        LeaseAcquire::Conflict
    ));

    // The same holder may re-acquire (heartbeat-style refresh).
    match lease_acquire(&conn, "lease-1", "holder-a", 1_700_000_020, 1_700_000_080).unwrap() {
        LeaseAcquire::Acquired(l) => assert_eq!(l.expires_at, 1_700_000_080),
        LeaseAcquire::Conflict => panic!("same-holder re-acquire must succeed"),
    }

    // Renew by the owner bumps expires_at + heartbeat_at.
    let renewed = lease_renew(&conn, "lease-1", "holder-a", 1_700_000_030, 1_700_000_090)
        .unwrap()
        .expect("owned renew is Some");
    assert_eq!(renewed.expires_at, 1_700_000_090);
    assert_eq!(renewed.heartbeat_at, 1_700_000_030);

    // Renew by a non-owner is a no-op (None).
    assert!(
        lease_renew(&conn, "lease-1", "holder-b", 1_700_000_040, 1_700_000_100)
            .unwrap()
            .is_none()
    );
    // Renew on a missing action is None.
    assert!(
        lease_renew(&conn, "missing", "holder-a", 1_700_000_040, 1_700_000_100)
            .unwrap()
            .is_none()
    );

    // get returns the present lease.
    let got = lease_get(&conn, "lease-1").unwrap().expect("lease present");
    assert_eq!(got.holder, "holder-a");
    assert_eq!(got.expires_at, 1_700_000_090);

    // Release by a non-owner does nothing (false), the lease persists.
    assert!(!lease_release(&conn, "lease-1", "holder-b").unwrap());
    assert!(lease_get(&conn, "lease-1").unwrap().is_some());

    // Release by the owner removes it (true); get is then absent.
    assert!(lease_release(&conn, "lease-1", "holder-a").unwrap());
    assert!(lease_get(&conn, "lease-1").unwrap().is_none());
    // Release on an already-absent lease is false.
    assert!(!lease_release(&conn, "lease-1", "holder-a").unwrap());
}

#[test]
fn sweep_expired_leases_reclaims_only_expired() {
    let conn = fresh();
    let now = 1_700_000_000;
    create(&conn, &sample("sweep-1")).unwrap();

    // Acquire a lease whose deadline is already in the past.
    match lease_acquire(&conn, "sweep-1", "holder", now, now - 1).unwrap() {
        LeaseAcquire::Acquired(l) => assert_eq!(l.expires_at, now - 1),
        LeaseAcquire::Conflict => panic!("expected Acquired"),
    }

    // The sweep reclaims exactly the one expired lease and RETURNS the
    // (action_id, holder) pair so the caller can audit the reclamation.
    let reclaimed = sweep_expired_leases(&conn, now).unwrap();
    assert_eq!(
        reclaimed,
        vec![("sweep-1".to_string(), "holder".to_string())]
    );
    assert!(lease_get(&conn, "sweep-1").unwrap().is_none());

    // A non-expired lease (expires_at = now + 1000) is NOT swept.
    match lease_acquire(&conn, "sweep-1", "holder", now, now + 1000).unwrap() {
        LeaseAcquire::Acquired(_) => {}
        LeaseAcquire::Conflict => panic!("expected Acquired"),
    }
    assert!(sweep_expired_leases(&conn, now).unwrap().is_empty());
    assert!(lease_get(&conn, "sweep-1").unwrap().is_some());
}

#[test]
fn sweep_expired_leases_audited_emits_one_row_per_reclaimed_lease() {
    let conn = fresh();
    let now = 1_700_000_000;
    create(&conn, &sample("audited-1")).unwrap();
    create(&conn, &sample("audited-2")).unwrap();
    // Two expired leases held by distinct holders.
    lease_acquire(&conn, "audited-1", "holder-a", now, now - 1).unwrap();
    lease_acquire(&conn, "audited-2", "holder-b", now, now - 1).unwrap();

    assert_eq!(sweep_expired_leases_audited(&conn, now).unwrap(), 2);

    // Exactly one LEASE_SWEEP_RECLAIM row per reclaimed lease, each
    // attributed to the reclaimed holder.
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            params![crate::coordination_audit::LEASE_SWEEP_RECLAIM],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 2, "one audit row per reclaimed lease");
    let holders: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT agent_id) FROM signed_events WHERE event_type = ?1",
            params![crate::coordination_audit::LEASE_SWEEP_RECLAIM],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(holders, 2, "rows attributed to each reclaimed holder");

    // An idempotent re-sweep reclaims nothing and appends no new rows.
    assert_eq!(sweep_expired_leases_audited(&conn, now).unwrap(), 0);
    let count2: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1",
            params![crate::coordination_audit::LEASE_SWEEP_RECLAIM],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count2, 2, "no-op sweep appends no audit rows");
}

// v1.0.0 FBL-05/FBL-06 regression: `lease_acquire` must be atomic across
// SEPARATE connections to one file-backed (WAL) DB — the documented
// supported topology of two MCP stdio processes, or an MCP client + the
// HTTP daemon, sharing one `AI_MEMORY_DB`. Pre-fix, the conflict `SELECT`
// and the `INSERT OR REPLACE` were two independent autocommit statements
// with no enclosing transaction, so N racers could each observe "no live
// lease" and each be granted the SAME single-holder lease. The single
// conditional `INSERT ... ON CONFLICT ... DO UPDATE` statement runs under
// the write lock, so EXACTLY ONE contender wins.
#[test]
fn lease_acquire_cross_connection_race_single_winner_fbl_06() {
    use std::sync::{Arc, Barrier};

    // A file-backed DB is REQUIRED — `:memory:` connections do not share
    // state, so the cross-process contention cannot be reproduced there.
    // Scratch under a project-local temp dir (never system /tmp).
    let dir = tempfile::tempdir().expect("temp dir for shared file DB");
    let db_path = dir.path().join("fbl06_lease_race.db");

    // Seed the action row (the lease FK target) on a writer connection.
    {
        let writer = crate::storage::open(&db_path).expect("open writer");
        create(&writer, &sample("race-1")).expect("create action");
    }

    const RACERS: usize = 12;
    let now = 1_700_000_000_i64;
    let expires_at = now + 60;
    let barrier = Arc::new(Barrier::new(RACERS));
    let path = Arc::new(db_path.clone());

    let handles: Vec<_> = (0..RACERS)
        .map(|i| {
            let barrier = Arc::clone(&barrier);
            let path = Arc::clone(&path);
            std::thread::spawn(move || {
                // Each racer opens its OWN connection to the shared file.
                let conn = crate::storage::open(path.as_path()).expect("open racer conn");
                let holder = format!("holder-{i}");
                // Line every racer up so they hit the write path together.
                barrier.wait();
                // A busy connection may surface `database is locked`
                // despite the 5s busy_timeout under extreme contention;
                // a returned Err is NOT a second grant (fail-closed), so
                // treat it as a non-winner.
                match lease_acquire(&conn, "race-1", &holder, now, expires_at) {
                    Ok(LeaseAcquire::Acquired(lease)) => Some(lease.holder),
                    Ok(LeaseAcquire::Conflict) | Err(_) => None,
                }
            })
        })
        .collect();

    let winners: Vec<String> = handles
        .into_iter()
        .filter_map(|h| h.join().expect("racer thread panicked"))
        .collect();

    assert_eq!(
        winners.len(),
        1,
        "exactly one racer may win the single-holder lease (FBL-06); winners={winners:?}"
    );

    // The persisted lease holder MUST equal the sole reported winner —
    // the acquire and the persisted row agree.
    let verify = crate::storage::open(&db_path).expect("open verify conn");
    let persisted = lease_get(&verify, "race-1")
        .expect("lease_get")
        .expect("a lease is persisted");
    assert_eq!(
        persisted.holder, winners[0],
        "the persisted holder must be the reported winner"
    );
}

/// #3009 / #3226 — `authorize_claimed_by` shape-validates and binds to
/// the live lease holder; an expired or missing lease is unbound.
#[test]
fn authorize_claimed_by_binds_live_holder_3009() {
    let live = crate::models::Lease {
        action_id: "act-1".to_string(),
        holder: "ai:w1".to_string(),
        acquired_at: 1,
        expires_at: 1_000,
        heartbeat_at: 1,
    };
    assert!(authorize_claimed_by(Some("ai:w1"), SINGLE_OP, Some(&live), 10, "act-1").is_ok());
    let err = authorize_claimed_by(Some("ai:w2"), SINGLE_OP, Some(&live), 10, "act-1")
        .expect_err("non-holder must be refused");
    assert!(
        err.contains("not the live lease holder"),
        "holder-mismatch wording, got {err}"
    );
    // Expired lease is unbound.
    let expired = crate::models::Lease {
        expires_at: 5,
        ..live.clone()
    };
    assert!(authorize_claimed_by(Some("ai:w2"), SINGLE_OP, Some(&expired), 10, "act-1").is_ok());
    // No lease is unbound.
    assert!(authorize_claimed_by(Some("ai:w2"), SINGLE_OP, None, 10, "act-1").is_ok());
    // Control-char claimed_by is refused even with no lease.
    assert!(authorize_claimed_by(Some("bad\nid"), SINGLE_OP, None, 10, "act-1").is_err());
}

/// #3360 — the lease bind must NOT be opt-in. An OMITTED `claimed_by`
/// (`None`) on an action carrying a LIVE lease is refused: pre-fix every
/// funnel called this helper inside an `if let Some(cb)`, so a second
/// agent could transition another agent's leased action simply by not
/// naming a claimer — and `transition`'s `SET claimed_by = ?` then wrote
/// NULL over the real owner.
#[test]
fn omitted_claimed_by_is_refused_while_a_lease_is_live_3360() {
    let live = crate::models::Lease {
        action_id: "act-2".to_string(),
        holder: "ai:alice".to_string(),
        acquired_at: 1,
        expires_at: 1_000,
        heartbeat_at: 1,
    };

    // DENIED: no claimed_by while alice holds a live lease.
    let err = authorize_claimed_by(None, SINGLE_OP, Some(&live), 10, "act-2")
        .expect_err("an unbound transition on a leased action must be refused");
    assert!(
        err.contains("is held by lease holder 'ai:alice'"),
        "must name the blocking holder, got {err}"
    );
    assert!(
        err.contains("must supply claimed_by"),
        "must state the remedy, got {err}"
    );

    // ALLOWED: the holder itself still transitions its own action.
    assert!(authorize_claimed_by(Some("ai:alice"), SINGLE_OP, Some(&live), 10, "act-2").is_ok());

    // ALLOWED: once the lease has EXPIRED the action is unbound again, so
    // a dead holder can never wedge it (the sweep reclaims + requeues).
    let expired = crate::models::Lease {
        expires_at: 5,
        ..live.clone()
    };
    assert!(authorize_claimed_by(None, SINGLE_OP, Some(&expired), 10, "act-2").is_ok());

    // ALLOWED: the lease-free flow is untouched.
    assert!(authorize_claimed_by(None, SINGLE_OP, None, 10, "act-2").is_ok());
}

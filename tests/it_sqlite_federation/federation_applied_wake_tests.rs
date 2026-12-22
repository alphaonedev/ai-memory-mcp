// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::federation::applied_wake` (#10749 Phase 3C A13).

use ai_memory::federation::applied_wake_test_api::{
    NOTIFY_SOURCE, TestPreApply as PreApply, advanced, fire_sqlite, inbox_recipient, is_candidate,
    probe_sqlite, wake_for,
};
use ai_memory::models::Memory;
use serde_json::json;

fn notify_row(recipient: &str, updated_at: &str) -> Memory {
    Memory {
        id: "row-1".to_string(),
        namespace: ai_memory::inbox_namespace(recipient),
        title: "subject".to_string(),
        content: "body".to_string(),
        source: NOTIFY_SOURCE.to_string(),
        created_at: "2026-09-01T00:00:00+00:00".to_string(),
        updated_at: updated_at.to_string(),
        metadata: json!({"agent_id": "ai:alice", "notify": true}),
        ..Default::default()
    }
}

const T0: &str = "2026-09-01T00:00:00+00:00";
const T1: &str = "2026-09-01T00:00:01Z";

#[test]
fn a_fresh_inbox_row_wakes_its_recipient_3631() {
    let row = notify_row("ai:bob", T0);
    let pre = PreApply {
        prior_updated_at: None,
    };
    let ev = wake_for(&pre, &row, &row).expect("a fresh inbox row wakes");
    assert_eq!(ev.recipient_agent_id, "ai:bob");
    assert_eq!(ev.sender_agent_id, "ai:alice");
    assert_eq!(ev.inbox_row_id, "row-1");
    assert_eq!(ev.namespace, "_inbox/ai:bob");
}

#[test]
fn the_legacy_inbox_prefix_still_names_the_recipient_3631() {
    assert_eq!(inbox_recipient("_messages/ai:bob"), Some("ai:bob"));
    assert_eq!(inbox_recipient("_inbox/ai:bob"), Some("ai:bob"));
    assert_eq!(inbox_recipient("team/ai:bob"), None);
    assert_eq!(inbox_recipient("_inbox/"), None);
}

#[test]
fn a_replay_or_a_lost_merge_wakes_nobody_3631() {
    let row = notify_row("ai:bob", T0);
    // Same updated_at as before the apply: a replay, or an older inbound
    // that lost newer-wins. Rendered differently on purpose.
    let pre = PreApply {
        prior_updated_at: Some("2026-09-01T00:00:00Z".to_string()),
    };
    assert!(wake_for(&pre, &row, &row).is_none());
    // A newer local row than the post-apply row can only mean a clock
    // anomaly; it never wakes either.
    let pre = PreApply {
        prior_updated_at: Some(T1.to_string()),
    };
    assert!(wake_for(&pre, &row, &row).is_none());
}

#[test]
fn a_newer_inbound_that_won_the_merge_wakes_3631() {
    let row = notify_row("ai:bob", T1);
    let pre = PreApply {
        prior_updated_at: Some(T0.to_string()),
    };
    assert!(wake_for(&pre, &row, &row).is_some());
}

#[test]
fn non_notify_hidden_and_reserved_rows_wake_nobody_3631() {
    let pre = PreApply {
        prior_updated_at: None,
    };
    let mut other_source = notify_row("ai:bob", T0);
    other_source.source = "api".to_string();
    assert!(!is_candidate(&other_source));
    assert!(wake_for(&pre, &other_source, &other_source).is_none());

    let mut quarantined = notify_row("ai:bob", T0);
    quarantined.lifecycle_state = ai_memory::models::LifecycleState::Quarantined;
    assert!(wake_for(&pre, &quarantined, &quarantined).is_none());

    let reserved = notify_row(ai_memory::identity::sentinels::DAEMON_PRINCIPAL, T0);
    assert!(!is_candidate(&reserved));

    let mut forged_sender = notify_row("ai:bob", T0);
    forged_sender.metadata = json!({"agent_id": "../escape"});
    assert!(wake_for(&pre, &forged_sender, &forged_sender).is_none());

    let mut no_sender = notify_row("ai:bob", T0);
    no_sender.metadata = json!({});
    assert!(wake_for(&pre, &no_sender, &no_sender).is_none());
}

#[test]
fn an_unparseable_timestamp_never_proves_newer_3631() {
    assert!(!advanced(Some("not-a-time"), T1));
    assert!(!advanced(Some(T0), "not-a-time"));
    assert!(advanced(None, "not-a-time"));
}

#[test]
fn the_sqlite_probe_and_fire_follow_the_apply_3631() {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open");
    let recipient = "ai:bob-3631-unit";
    let mut rx = ai_memory::inbox_wake::subscribe();

    let row = notify_row(recipient, T0);
    let pre = probe_sqlite(&conn, &row);
    assert_eq!(
        pre,
        Some(PreApply {
            prior_updated_at: None
        })
    );
    let id = ai_memory::db::insert_if_newer(&conn, &row).expect("apply");
    fire_sqlite(&conn, pre, &row, &id);
    let woke = drain_for(&mut rx, recipient);
    assert_eq!(woke, vec![id.clone()], "one wake for the fresh row");

    // The same row again: probed as already held, so no second wake.
    let pre = probe_sqlite(&conn, &row);
    let again = ai_memory::db::insert_if_newer(&conn, &row).expect("replay");
    fire_sqlite(&conn, pre, &row, &again);
    assert!(
        drain_for(&mut rx, recipient).is_empty(),
        "a replay wakes nobody"
    );

    // Not a candidate: never probed, never fired.
    let mut plain = notify_row(recipient, T0);
    plain.id = "row-2".to_string();
    plain.title = "plain".to_string();
    plain.source = "api".to_string();
    assert_eq!(probe_sqlite(&conn, &plain), None);
}

fn drain_for(
    rx: &mut tokio::sync::broadcast::Receiver<ai_memory::inbox_wake::InboxEvent>,
    recipient: &str,
) -> Vec<String> {
    use tokio::sync::broadcast::error::TryRecvError;
    let mut ids = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(ai_memory::inbox_wake::InboxEvent::AgentNotified {
                recipient_agent_id,
                inbox_row_id,
                ..
            }) => {
                if recipient_agent_id == recipient {
                    ids.push(inbox_row_id);
                }
            }
            // Other tests share the process-wide bus; a lag only drops
            // THEIR frames from this receiver's view of the buffer.
            Err(TryRecvError::Lagged(_)) => {}
            Err(TryRecvError::Empty | TryRecvError::Closed) => return ids,
        }
    }
}

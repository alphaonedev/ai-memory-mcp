// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Root-crate `applied_wake` integration test needing `crate::inbox_wake`.

#[cfg(test)]
mod tests {
    use crate::federation::applied_wake::{PreApply, fire_sqlite, probe_sqlite};
    use crate::models::Memory;
    use serde_json::json;

    const NOTIFY_SOURCE: &str = "notify";
    const T0: &str = "2026-09-01T00:00:00+00:00";

    fn notify_row(recipient: &str, updated_at: &str) -> Memory {
        Memory {
            id: "row-1".to_string(),
            namespace: crate::inbox_namespace(recipient),
            title: "subject".to_string(),
            content: "body".to_string(),
            source: NOTIFY_SOURCE.to_string(),
            created_at: "2026-09-01T00:00:00+00:00".to_string(),
            updated_at: updated_at.to_string(),
            metadata: json!({"agent_id": "ai:alice", "notify": true}),
            ..Default::default()
        }
    }

    #[test]
    fn the_sqlite_probe_and_fire_follow_the_apply_3631() {
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
        let recipient = "ai:bob-3631-unit";
        let mut rx = crate::inbox_wake::subscribe();

        let row = notify_row(recipient, T0);
        let pre = probe_sqlite(&conn, &row);
        assert_eq!(
            pre,
            Some(PreApply {
                prior_updated_at: None
            })
        );
        let id = crate::db::insert_if_newer(&conn, &row).expect("apply");
        fire_sqlite(&conn, pre, &row, &id);
        let woke = drain_for(&mut rx, recipient);
        assert_eq!(woke, vec![id.clone()], "one wake for the fresh row");

        // The same row again: probed as already held, so no second wake.
        let pre = probe_sqlite(&conn, &row);
        let again = crate::db::insert_if_newer(&conn, &row).expect("replay");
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
        rx: &mut tokio::sync::broadcast::Receiver<crate::inbox_wake::InboxEvent>,
        recipient: &str,
    ) -> Vec<String> {
        use tokio::sync::broadcast::error::TryRecvError;
        let mut ids = Vec::new();
        loop {
            match rx.try_recv() {
                Ok(crate::inbox_wake::InboxEvent::AgentNotified {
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
}

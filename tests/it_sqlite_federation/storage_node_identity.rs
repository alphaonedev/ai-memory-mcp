// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::storage::mod_tests::part_05_tests` (#10749 Phase 3C A13).

use ai_memory::models::{Memory, Tier};
use ai_memory::storage::{get, insert, insert_if_newer};

fn make_memory(title: &str, ns: &str, tier: Tier, priority: i32) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: format!("Content for {title}"),
        priority,
        source: "test".to_string(),
        created_at: now.clone(),
        updated_at: now,
        ..Memory::default()
    }
}

/// #1757 / #1719 item 2b — populate-on-write. A LOCAL `insert`
/// advances THIS node's own component of the per-memory vector clock;
/// the federation RECEIVE write (`insert_if_newer`) does NOT stamp, so
/// a remote row the receiver did not author never gains a fabricated
/// clock component (it only learns peers' components via merge).
#[test]
fn insert_stamps_local_clock_but_insert_if_newer_does_not_1757() {
    let conn = ai_memory::db::open(std::path::Path::new(":memory:")).expect("open db");

    // Local authorship → this node's entry is stamped = updated_at.
    let local = make_memory("VV local", "test", Tier::Long, 5);
    let id = insert(&conn, &local).unwrap();
    let stored = get(&conn, &id).unwrap().unwrap();
    let node = ai_memory::federation::identity::resolver::local_node_identity();
    assert_eq!(
        stored.metadata["version_vector"]["entries"][node].as_str(),
        Some(stored.updated_at.as_str()),
        "local insert advances this node's version_vector entry"
    );

    // Federation receive (insert_if_newer) on a remote row that
    // carries NO clock → no stamp (receiver does not fabricate a
    // component for a row it did not author).
    let mut remote = make_memory("VV remote", "test", Tier::Long, 5);
    remote.id = "remote-id-1757".to_string();
    let rid = insert_if_newer(&conn, &remote).unwrap();
    let got_remote = get(&conn, &rid).unwrap().unwrap();
    assert!(
        got_remote.metadata.get("version_vector").is_none(),
        "federation receive must NOT stamp the receiver's node"
    );
}

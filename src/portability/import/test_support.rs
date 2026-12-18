// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared SQLite fixtures and option builders for Portability-v2 import unit tests.

use rusqlite::Connection;

use super::types::ImportOptions;
use crate::signed_events::{SignedEvent, append_signed_event, payload_hash};

pub(super) fn fresh_conn(tag: &str) -> Connection {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("issue-2006-import");
    std::fs::create_dir_all(&root).ok();
    let dir = tempfile::Builder::new()
        .prefix(tag)
        .tempdir_in(&root)
        .expect("tempdir");
    let path = dir.path().join("db.sqlite");
    drop(crate::db::open(&path).expect("init"));
    crate::test_tmp_retain::retain(dir);
    crate::db::open(&path).expect("open")
}

pub(super) fn append_row(conn: &Connection, i: usize) {
    let ev = SignedEvent {
        id: format!("evt-{i}"),
        agent_id: "alice".into(),
        event_type: "memory_link.created".into(),
        payload_hash: payload_hash(format!("p{i}").as_bytes()),
        attest_level: "unsigned".into(),
        timestamp: "2026-07-14T00:00:00Z".into(),
        ..SignedEvent::default()
    };
    append_signed_event(conn, &ev).expect("append");
}

/// The explicit operator-trusted-backup posture (#2211) — the legacy
/// verbatim behaviour the byte-exact round-trip tests exercise.
pub(super) fn opts_trusted() -> ImportOptions {
    ImportOptions {
        trust_source: true,
        caller_agent_id: "importer".into(),
        ..ImportOptions::default()
    }
}

/// The DEFAULT (L1-parity) posture: restamp identity, never clobber.
pub(super) fn opts_default() -> ImportOptions {
    ImportOptions {
        trust_source: false,
        caller_agent_id: "importer".into(),
        ..ImportOptions::default()
    }
}

/// A minimal durable memory fixture carrying a (claimed) author id.
pub(super) fn memory_fixture(id: &str, title: &str, agent_id: &str) -> crate::models::Memory {
    // #3422 — canonical storage-stable `created_at` (a `…Z` rendering is
    // refused by `attest::sign_memory_write`).
    let now = "2026-07-14T00:00:00+00:00".to_string();
    crate::models::Memory {
        id: id.into(),
        namespace: "portability".into(),
        title: title.into(),
        content: format!("durable content of {id}"),
        created_at: now.clone(),
        updated_at: now,
        expires_at: Some("2099-01-01T00:00:00Z".into()),
        metadata: serde_json::json!({ "agent_id": agent_id }),
        ..crate::models::Memory::default()
    }
}

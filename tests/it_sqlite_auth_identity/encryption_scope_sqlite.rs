// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::encryption::scope::tests` (#10749 Phase 3c):
//! SQLite-backed #8278 scope envelope tests.

use ai_memory::encryption::scope::{
    RecordBinding, ScopeEnvelopeError, ScopeKey, ScopeKeyId, ScopeKeyRef, open_scoped,
    scope_envelope_error, seal_scoped,
};

const SCOPE_TEST_NS: &str = "test/e2e-8278";

fn test_key(namespace: &str, epoch: u32) -> ScopeKey {
    ScopeKey::generate_for_test(
        namespace,
        ScopeKeyRef {
            key_id: ScopeKeyId::random(),
            epoch,
        },
    )
}

fn refusal(err: &anyhow::Error) -> ScopeEnvelopeError {
    scope_envelope_error(err)
        .cloned()
        .unwrap_or_else(|| panic!("expected a typed ScopeEnvelopeError, got: {err:#}"))
}

fn stored_row(mem: &ai_memory::models::Memory) -> RecordBinding<'_> {
    RecordBinding::new(&mem.id, &mem.namespace)
}

fn insert_row(conn: &rusqlite::Connection, title: &str) -> ai_memory::models::Memory {
    let now = chrono::Utc::now().to_rfc3339();
    let mem = ai_memory::models::Memory {
        id: uuid::Uuid::new_v4().to_string(),
        namespace: SCOPE_TEST_NS.to_string(),
        title: title.to_string(),
        content: "row body".to_string(),
        source: "api".to_string(),
        created_at: now.clone(),
        updated_at: now,
        ..ai_memory::models::Memory::default()
    };
    let id = ai_memory::storage::insert(conn, &mem).expect("insert");
    ai_memory::storage::get(conn, &id)
        .expect("get")
        .expect("present")
}

#[test]
fn scope_envelope_opens_after_row_version_bump_8278() {
    let conn = ai_memory::storage::open(std::path::Path::new(":memory:")).expect("db");
    let before = insert_row(&conn, "version bump 8278");
    let key = test_key(SCOPE_TEST_NS, 1);
    let sealed = seal_scoped("sealed before the bump", &key, stored_row(&before)).expect("seal");
    assert!(
        ai_memory::storage::set_lifecycle_state(
            &conn,
            &before.id,
            ai_memory::models::LifecycleState::Active
        )
        .expect("lifecycle write")
    );
    let after = ai_memory::storage::get(&conn, &before.id)
        .expect("get")
        .expect("present");
    assert!(
        after.version > before.version,
        "the writer bumped the version"
    );
    assert_eq!(
        open_scoped(&sealed, &key, stored_row(&after))
            .expect("a non-content write must not make the row unreadable"),
        "sealed before the bump"
    );
}

#[test]
fn scope_envelope_refuses_foreign_row_under_this_memory_id_8278() {
    let conn = ai_memory::storage::open(std::path::Path::new(":memory:")).expect("db");
    let this = insert_row(&conn, "this row 8278");
    let foreign = insert_row(&conn, "foreign row 8278");
    assert_eq!(this.version, foreign.version);
    let key = test_key(SCOPE_TEST_NS, 1);
    let foreign_sealed =
        seal_scoped("foreign content", &key, stored_row(&foreign)).expect("seal foreign");
    let err = open_scoped(&foreign_sealed, &key, stored_row(&this))
        .expect_err("a foreign row's envelope must not open under this memory id");
    assert_eq!(refusal(&err), ScopeEnvelopeError::Authentication);
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Moved from `ai_memory::identity::tests` (#10749 Phase 3c):
//! SQLite-backed owner lockout guard tests.
// env-mutation-gate: process-isolated -- both tests re-exec themselves alone via run_isolated_child_or_spawn before any env mutation

const ENV_AGENT_ID_LOCKOUT: &str = "AI_MEMORY_AGENT_ID";
const ENV_REQUIRE_OWNED_ROWS_LOCKOUT: &str = ai_memory::identity::ENV_REQUIRE_OWNED_ROWS;

fn db_with_private_row(owner: &str) -> rusqlite::Connection {
    let conn = ai_memory::storage::open(std::path::Path::new(":memory:")).unwrap();
    conn.execute(
        "INSERT INTO memories \
             (id, tier, namespace, title, content, created_at, updated_at, metadata) \
         VALUES ('r1','long','ns','t','c','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z', \
             json_object('agent_id', ?1, 'scope', 'private'))",
        [owner],
    )
    .unwrap();
    conn
}

#[test]
fn lockout_guard_noop_when_env_unset() {
    if crate::session_signer_sqlite::run_isolated_child_or_spawn(
        "identity_lockout_sqlite::lockout_guard_noop_when_env_unset",
    ) {
        return;
    }
    // SAFETY: runs alone in an isolated child process.
    unsafe {
        std::env::remove_var(ENV_AGENT_ID_LOCKOUT);
        std::env::remove_var(ENV_REQUIRE_OWNED_ROWS_LOCKOUT);
    }
    let conn = db_with_private_row("host:laptop:pid-9");
    assert!(ai_memory::storage::lockout::enforce_owner_lockout_guard(&conn).is_ok());
}

#[test]
fn lockout_guard_warns_then_refuses_b3() {
    if crate::session_signer_sqlite::run_isolated_child_or_spawn(
        "identity_lockout_sqlite::lockout_guard_warns_then_refuses_b3",
    ) {
        return;
    }
    let conn = db_with_private_row("host:laptop:pid-9");
    // SAFETY: runs alone in an isolated child process.
    unsafe {
        std::env::set_var(ENV_AGENT_ID_LOCKOUT, "bob");
        std::env::remove_var(ENV_REQUIRE_OWNED_ROWS_LOCKOUT);
    }
    assert!(
        ai_memory::storage::lockout::enforce_owner_lockout_guard(&conn).is_ok(),
        "default posture must WARN, not refuse"
    );
    // SAFETY: runs alone in an isolated child process.
    unsafe {
        std::env::set_var(ENV_REQUIRE_OWNED_ROWS_LOCKOUT, "1");
    }
    let err = ai_memory::storage::lockout::enforce_owner_lockout_guard(&conn).unwrap_err();
    let msg = format!("{err}");
    assert!(msg.contains("reown"), "error must name the fix; got: {msg}");
    assert!(msg.contains("host:laptop:pid-9"), "got: {msg}");
    // SAFETY: runs alone in an isolated child process.
    unsafe {
        std::env::set_var(ENV_AGENT_ID_LOCKOUT, "host:laptop:pid-9");
    }
    assert!(ai_memory::storage::lockout::enforce_owner_lockout_guard(&conn).is_ok());
    // SAFETY: runs alone in an isolated child process.
    unsafe {
        std::env::remove_var(ENV_AGENT_ID_LOCKOUT);
        std::env::remove_var(ENV_REQUIRE_OWNED_ROWS_LOCKOUT);
    }
}

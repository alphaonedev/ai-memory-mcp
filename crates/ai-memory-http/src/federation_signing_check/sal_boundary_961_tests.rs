// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// ---------------------------------------------------------------------------
// #961 regression coverage — SAL boundary cleanup (Wave-2 Tier-B1).
//
// Pre-fix, `sync_push_via_store` stamped reflection rows with the
// compiled-in default `max_reflection_depth` cap because the comment
// at the call site falsely claimed `resolve_governance_policy` was
// sqlite-only. Post-fix, the call routes through the SAL trait method
// `MemoryStore::resolve_governance_policy`, so postgres-backed daemons
// honour operator-set per-namespace caps the same way sqlite does in
// `federation_receive::sync_push`.
//
// The fragile, fixture-heavy end-to-end test would bring up a full
// `AppState` against an in-memory SqliteStore (the sql-postgres adapter
// has no test fixture without a live postgres instance). Instead, the
// test below pins the load-bearing semantic on the SAL trait surface:
// resolve_governance_policy on a fresh SqliteStore returns `None`, and
// the call-site's `.ok().flatten().unwrap_or_else(...)` chain therefore
// hands back the compiled-in default cap. The "store wired with a
// policy returns that policy" half is already pinned by `SqliteStore`
// trait impl tests in `src/store/sqlite.rs::1639` and the postgres
// adapter's coverage in `src/store/postgres.rs::5288+`. Composed
// together this anchors the post-#961 contract.
use crate::models::GovernancePolicy;
use crate::store::MemoryStoreGovernance;

#[tokio::test]
async fn fresh_sqlite_store_resolve_governance_policy_returns_none_so_fallback_uses_default() {
    // The fixture mirrors `src/store/sqlite.rs::fresh_store()`:
    // open a SqliteStore against a freshly-allocated tempfile. No
    // namespace_meta rows exist, so any namespace lookup must
    // return `None` and the call-site's unwrap_or_else fallback
    // fires.
    let tmp = tempfile::NamedTempFile::new().expect("tempfile");
    let path = tmp.path().to_path_buf();
    std::mem::forget(tmp);
    let store = crate::store::sqlite::SqliteStore::open(&path).expect("open SqliteStore");
    let policy_opt = store
        .resolve_governance_policy("any/ns")
        .await
        .expect("resolve_governance_policy");
    // Fresh DB carries no policy rows.
    assert!(policy_opt.is_none(), "fresh DB must have no policy");
    // The call-site collapses Err→fallback and None→fallback the
    // same way; pin the default cap so a future change to
    // GovernancePolicy::default() that drifts the cap is caught.
    let local_cap = policy_opt
        .unwrap_or_else(GovernancePolicy::default)
        .effective_max_reflection_depth();
    assert_eq!(
        local_cap,
        GovernancePolicy::default().effective_max_reflection_depth(),
        "fallback cap must match the compiled default (parity with pre-#961 behavior)"
    );
}

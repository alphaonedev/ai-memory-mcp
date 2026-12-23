// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 process-wide operator-configured default namespace slot (#1590).
//!
//! Lifted out of `crate::config::resolved_storage_limits` into L0 so
//! `crate::models::memory::requests` can read the seeded default namespace
//! without an upward edge to L1. Re-exported verbatim by `crate::config`.

/// #1590 — process-wide operator-configured default namespace, seeded
/// once at boot by `crate::daemon_runtime::run` from
/// `ResolvedStorage::explicit_default_namespace`. `None` (the
/// unseeded / unconfigured state) preserves every surface's historical
/// default: MCP + HTTP store fall back to [`crate::DEFAULT_NAMESPACE`]
/// and the CLI falls back to its git-remote → cwd-basename → global
/// inference ladder. Mirrors the `crate::quotas::QuotaDefaults` /
/// `crate::storage::set_db_mmap_size` boot-seeding pattern for knobs
/// consumed where no `AppConfig` is in scope (serde default fns, MCP
/// param parsing, CLI helpers).
static CONFIGURED_DEFAULT_NAMESPACE: std::sync::RwLock<Option<String>> =
    std::sync::RwLock::new(None);

/// #1590 — seed (or clear) the process-wide operator-configured
/// default namespace. Called once at boot; pass `None` for
/// deployments without an explicit `[storage].default_namespace`.
pub fn set_configured_default_namespace(namespace: Option<String>) {
    let mut slot = CONFIGURED_DEFAULT_NAMESPACE
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = namespace.filter(|s| !s.trim().is_empty());
}

/// #1590 — the operator-configured default namespace, or `None` when
/// the operator never explicitly configured one (callers then apply
/// their historical per-surface default).
#[must_use]
pub fn configured_default_namespace() -> Option<String> {
    CONFIGURED_DEFAULT_NAMESPACE
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Test-only gate serialising mutations of the process-wide
/// `CONFIGURED_DEFAULT_NAMESPACE` slot (same pattern as
/// `lock_permissions_mode_for_test`). Every test that seeds the slot
/// — or asserts the unseeded default — takes this guard first so
/// parallel tests cannot observe each other's transient state.
pub fn lock_configured_default_namespace_for_test() -> std::sync::MutexGuard<'static, ()> {
    static GATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    GATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

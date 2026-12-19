// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::env_consts::{
    ConfigSource, ENV_ALLOW_LINEAGE_REGRESSION, ENV_CID_ENFORCE, ENV_MIGRATION_REQUIRE_CORE_TABLES,
    MAX_INFLIGHT_CEILING, MAX_INFLIGHT_FLOOR, MAX_INFLIGHT_PER_CORE,
};
use super::runtime_modes::AgeProjectionMode;
use serde::{Deserialize, Serialize};

/// Canonical resolved-storage configuration. Produced by
/// [`crate::config::AppConfig::resolve_storage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedStorage {
    /// Default namespace for new memories when the caller omits one.
    pub default_namespace: String,
    /// Whether to archive memories before GC deletion.
    pub archive_on_gc: bool,
    /// Archive retention ceiling in days (`None` = disabled).
    pub archive_max_days: Option<i64>,
    /// Memory budget in MB for the auto tier selector.
    pub max_memory_mb: Option<usize>,
    /// #1579 B7 — resolved sqlite `PRAGMA mmap_size` in bytes
    /// (`AI_MEMORY_DB_MMAP_SIZE` env > `[storage].db_mmap_size_bytes`
    /// > compiled 256 MiB default). `0` disables memory-mapped I/O.
    /// Seeded into `crate::storage::set_db_mmap_size` at boot.
    pub db_mmap_size_bytes: i64,
    /// #1735 (Pillar-4 4.C) — resolved AGE-projection mode
    /// (`AI_MEMORY_AGE_PROJECTION_MODE` env > `[storage].age_projection_mode`
    /// > compiled default `Sync`). Seeded into
    /// `crate::config::set_age_projection_mode` at boot; read by
    /// `PostgresStore::link_internal`.
    pub age_projection_mode: AgeProjectionMode,
    /// v0.9.0 G6 (#1823) — resolved append-only spine flag
    /// (`AI_MEMORY_APPEND_ONLY` env > `[storage].append_only` > compiled
    /// default `false`). Exposed process-wide via
    /// [`crate::config::append_only_enabled`]. STEP 1: resolved + exposed
    /// but NOT yet wired into any mutation path (that is step 2+).
    pub append_only: bool,
    /// v0.9.0 G13-mem (#1859) — resolved lineage-DAG master flag
    /// (`AI_MEMORY_LINEAGE_DAG` env > `[storage].lineage_dag` > compiled
    /// default `true`). Exposed process-wide via
    /// [`crate::config::lineage_dag_enabled`] once seeded through
    /// [`crate::config::set_lineage_dag`].
    pub lineage_dag: bool,
    /// v0.9.0 G13-mem (#1859) — resolved consolidate-tombstone-sources
    /// sub-flag (`AI_MEMORY_CONSOLIDATE_TOMBSTONE_SOURCES` env >
    /// `[storage].consolidate_tombstone_sources` > compiled default: ON
    /// when `lineage_dag` is on). Exposed process-wide via
    /// [`crate::config::consolidate_tombstone_sources_enabled`] once seeded
    /// through [`crate::config::set_consolidate_tombstone_sources`].
    pub consolidate_tombstone_sources: bool,
    /// #1590 — per-field provenance of `default_namespace`:
    /// [`ConfigSource::Config`] when `[storage].default_namespace` is
    /// explicitly set, [`ConfigSource::Legacy`] when only the
    /// deprecated flat `default_namespace` field is set, else
    /// [`ConfigSource::CompiledDefault`]. The section-level `source`
    /// tag below cannot express this — it reports `Config` whenever a
    /// `[storage]` section EXISTS even if `default_namespace` itself
    /// was never configured, and the write-path defaulting must only
    /// be overridden by an explicit operator choice (unconfigured
    /// deployments keep the historical per-surface ladders).
    pub default_namespace_source: ConfigSource,
    /// Provenance of the resolved configuration.
    pub source: ConfigSource,
}

impl ResolvedStorage {
    /// #1590 — the operator-EXPLICITLY-configured default namespace,
    /// or `None` when `default_namespace` merely bottomed out at the
    /// compiled `"global"` default. Write-path consumers (MCP
    /// `memory_store`, HTTP `POST /api/v1/memories`, the CLI
    /// namespace ladder) only override their historical defaults when
    /// this returns `Some`.
    #[must_use]
    pub fn explicit_default_namespace(&self) -> Option<&str> {
        if self.default_namespace_source == ConfigSource::CompiledDefault {
            None
        } else {
            Some(self.default_namespace.as_str())
        }
    }
}

// ---------------------------------------------------------------------------
// #1590 — process-wide operator-configured default namespace
// ---------------------------------------------------------------------------

/// #1590 — process-wide operator-configured default namespace, seeded
/// once at boot by `crate::daemon_runtime::run` from
/// [`ResolvedStorage::explicit_default_namespace`]. `None` (the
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

/// Canonical resolved operator-tunable capacity limits. Produced by
/// [`crate::config::AppConfig::resolve_limits`]. Consumed at daemon boot to install the
/// quota-row auto-insert defaults (`crate::quotas::set_quota_defaults`)
/// and the HTTP list/bulk page-size cap (`AppState::max_page_size`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLimits {
    /// Per-(agent, namespace) daily memory-write ceiling.
    pub max_memories_per_day: i64,
    /// Per-(agent, namespace) lifetime storage cap in bytes.
    pub max_storage_bytes: i64,
    /// Per-(agent, namespace) daily link-creation ceiling.
    pub max_links_per_day: i64,
    /// Maximum items per list response / bulk-or-sync request.
    pub max_page_size: usize,
    /// #1733 (Pillar-4 4.A) — global HTTP admission-control concurrency
    /// cap. `0` means disabled (no inflight layer composed).
    pub max_inflight_requests: usize,
    /// v0.9 #1005 (G2) — vector-index residency cap (entries). Falls
    /// back to [`crate::hnsw::DEFAULT_MAX_ENTRIES`].
    pub vector_index_capacity: usize,
    /// v0.9 #1005 (G2) — opt-in hard-fail-at-cap mode. `false` =
    /// legacy evict-oldest.
    pub vector_index_hard_fail_at_cap: bool,
    /// Provenance of the resolved configuration.
    pub source: ConfigSource,
}

/// #2032 M3 (class-a, 5-agent vote `4d3ea1c5`) — resolve the CPU-scaled
/// admission-control default for an UNSET
/// `AI_MEMORY_MAX_INFLIGHT_REQUESTS` / `[limits].max_inflight_requests`
/// knob: `clamp(available_parallelism * MAX_INFLIGHT_PER_CORE,
/// MAX_INFLIGHT_FLOOR, MAX_INFLIGHT_CEILING)`. Mirrors the
/// `available_parallelism()`-with-clamp shape of
/// [`crate::reranker::resolve_reranker_pool_size`]. A platform query failure
/// (rare) falls back to a single core before the clamp, so the result is
/// always at least `MAX_INFLIGHT_FLOOR`.
#[must_use]
pub fn resolve_default_max_inflight_requests() -> usize {
    let cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    cores
        .saturating_mul(MAX_INFLIGHT_PER_CORE)
        .clamp(MAX_INFLIGHT_FLOOR, MAX_INFLIGHT_CEILING)
}

/// v0.9.0 G8 (#1825) — whether cid-mismatch ENFORCE logging is enabled
/// (see [`ENV_CID_ENFORCE`]). Reads the env var directly (no boot-seeded
/// global — the verify/federation paths are already env-aware). DETECT-
/// AND-LOG only; NEVER refuses a write regardless of this flag.
#[must_use]
pub fn cid_enforce_enabled() -> bool {
    if let Some(enabled) = crate::effective_policy::EffectivePolicy::with_current(|p| p.cid_enforce)
    {
        return enabled;
    }
    std::env::var(ENV_CID_ENFORCE)
        .ok()
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            matches!(v.as_str(), "1" | "true" | "yes" | "on")
        })
        .unwrap_or(false)
}

/// v1.0.0 (#3113) — whether a missing core relation REFUSES the schema stamp
/// (see [`ENV_MIGRATION_REQUIRE_CORE_TABLES`]). Reads the env var directly
/// through the shared `crate::governance::audit::env_flag_enabled` truthy
/// grammar (`1` / `true` / `yes` / `on`, case-insensitive for the words):
/// the migration ladder runs before the boot-seeded config globals exist, so
/// a boot-seeded atomic would always read its compile-time default here.
/// Issue #3246: this used to re-implement the same grammar inline; the SSOT
/// does not change the documented tokens.
#[must_use]
pub fn migration_require_core_tables() -> bool {
    if let Some(enabled) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.migration_require_core_tables)
    {
        return enabled;
    }
    crate::governance::audit::env_flag_enabled(ENV_MIGRATION_REQUIRE_CORE_TABLES)
}

/// v1.0.0 (#3172) — whether the operator has acknowledged an append-only
/// lineage regression and authorised the open to proceed (resetting the mark).
///
/// Read directly through the shared
/// `crate::governance::audit::env_flag_enabled` truthy grammar rather than a
/// boot-seeded global for the same reason as
/// [`migration_require_core_tables`]: the migration ladder and the postgres
/// connect bootstrap both run BEFORE the boot-seeded config globals exist, so a
/// seeded atomic would always read its compile-time default at the gate.
#[must_use]
pub fn allow_lineage_regression() -> bool {
    crate::governance::audit::env_flag_enabled(ENV_ALLOW_LINEAGE_REGRESSION)
}

/// v0.8.1 W1 (#1821 / gap G29) — the `[security]` config block.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SecurityConfig {
    /// Pre-write credential-screen disposition for caller-origin writes
    /// (`off` / `redact` / `refuse`). `None` / omitted → compiled default
    /// `refuse`. Federation-receive / recovery / internal re-store paths
    /// always degrade `refuse` → `redact` to preserve convergence; `off`
    /// disables screening everywhere. Env override: `AI_MEMORY_SECRET_SCREEN_MODE`.
    #[serde(default)]
    pub secret_screen_mode: Option<crate::secret_screen::SecretScreenMode>,
}

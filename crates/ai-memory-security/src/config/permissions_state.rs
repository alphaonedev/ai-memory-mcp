// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::runtime_modes::PermissionsMode;
use serde::{Deserialize, Serialize};

/// `[permissions]` block in `config.toml`. Carries the gate's
/// enforcement posture and (v0.7.0 K9) the declarative rule list
/// the unified [`crate::permissions::Permissions::evaluate`]
/// pipeline consults before mode + hook fall-through.
///
/// Wire format (rules — K9):
///
/// ```toml
/// [permissions]
/// mode = "enforce"
///
/// [[permissions.rules]]
/// namespace_pattern = "secrets/*"
/// op               = "memory_store"
/// agent_pattern    = "ai:*"
/// decision         = "deny"
/// reason           = "ai agents may not write to secrets"
/// ```
///
/// Rules are deny-first and longest-pattern-wins; see
/// [`crate::permissions`] module docs for the full combination
/// rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PermissionsConfig {
    /// Enforcement mode. `None` when the operator declared a
    /// `[permissions]` block but omitted `mode = ` — this is the
    /// "partial config" case that B4 (S5-M3) closes: such a block
    /// MUST NOT silently fall back to the serde-derived
    /// `PermissionsMode::default` (`advisory`), because the v0.7.0
    /// secure default is `enforce`. The
    /// [`crate::config::AppConfig::effective_permissions_mode`] resolver maps
    /// `Some(cfg { mode: None })` to the secure default + a
    /// migration warning, so an operator who half-typed
    /// `[permissions]` and forgot the mode line still ships
    /// `enforce`, not the v0.6.x advisory posture.
    ///
    /// Serializes as omitted when `None` so a round-tripped config
    /// without an explicit `mode` keeps the partial-config shape
    /// for the next loader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<PermissionsMode>,
    /// v0.7.0 K9 — declarative permission rules. Each entry is a
    /// `(namespace_pattern, op, agent_pattern, decision)` tuple
    /// consulted by [`crate::permissions::Permissions::evaluate`]
    /// before the mode default falls through. Defaults to empty
    /// (no declarative rules — pre-K9 behaviour: mode + hooks +
    /// existing governance gate decide everything).
    #[serde(default)]
    pub rules: Vec<crate::permissions::PermissionRule>,
}

// ---------------------------------------------------------------------------
// Process-wide permissions-mode handle (K3)
// ---------------------------------------------------------------------------
//
// The gate (`db::enforce_governance`) needs to consult the active mode
// at decision time but lives in the `db` module, which has no handle on
// `AppConfig`. We hold the active mode in a single `RwLock<Option<…>>`
// set by `main` (and the daemon runtime) so the gate can read the mode
// without an API churn through every callsite. When the lock is unset
// — the case for unit and integration tests that drive
// `db::enforce_governance` directly without booting the daemon — the
// gate defaults to [`PermissionsMode::Advisory`] (the v0.7.0 K3
// secure-but-non-blocking posture). Tests opt into `Enforce` via the
// `set_active_permissions_mode` setter or the
// `override_active_permissions_mode_for_test` alias.
//
// **#1174 pm-v3.1 PR7 (this commit)**: collapsed the previous
// dual-source-of-truth (a `OnceLock<PermissionsMode>` for production +
// an `AtomicU8` test-only override that secretly took precedence over
// it) into a single `RwLock<Option<PermissionsMode>>`. The previous
// `OnceLock` shape blocked legitimate runtime reload paths — a SIGHUP
// handler that wanted to re-resolve `[permissions].mode` from
// `config.toml` and call `set_active_permissions_mode` again would
// silently no-op, leaving the gate on the boot-time value while every
// other resolver caught the new value. The new shape supports
// last-writer-wins so a future SIGHUP / `ai-memory reload` surface
// can refresh the mode without restart. The test-override semantics
// are preserved: tests still hold the
// [`lock_permissions_mode_for_test`] guard around their mutations and
// the public setter / overrider signatures are unchanged.

static ACTIVE_PERMISSIONS_MODE: std::sync::RwLock<Option<PermissionsMode>> =
    std::sync::RwLock::new(None);

/// Set the process-wide active [`PermissionsMode`]. Called from `main`
/// (CLI) and the daemon bootstrap path with the value resolved from
/// `[permissions].mode` in `config.toml`. Last-writer-wins so a future
/// SIGHUP / `ai-memory reload` surface can refresh the mode without
/// restart (#1174 PR7); the previous `OnceLock` shape made repeat
/// callers silently no-op.
pub fn set_active_permissions_mode(mode: PermissionsMode) {
    if let Ok(mut w) = ACTIVE_PERMISSIONS_MODE.write() {
        *w = Some(mode);
    }
}

/// The pre-initialization fallback mode for [`active_permissions_mode`].
///
/// Every production entry point (CLI, MCP, HTTP `serve`) resolves the
/// real mode via [`crate::config::AppConfig::effective_permissions_mode`] — whose
/// v0.7.0 secure default is [`PermissionsMode::Enforce`] — and installs
/// it via [`set_active_permissions_mode`] during boot, BEFORE any write
/// can reach the governance gate. This constant is therefore only ever
/// observed when the gate is consulted before boot ran (a library
/// embedding that never called the setter, or a unit test that does not
/// opt into a specific mode). It is held at `Advisory` to preserve the
/// historical pre-init behaviour the test suite relies on; the
/// [`active_permissions_mode`] reader emits a one-shot WARN when it has
/// to fall back to this value so the uninitialized-gate condition is
/// observable rather than silent.
pub(super) const UNINITIALIZED_PERMISSIONS_MODE_FALLBACK: PermissionsMode =
    PermissionsMode::Advisory;

/// Read the process-wide active [`PermissionsMode`] installed at boot by
/// [`set_active_permissions_mode`] (sourced from
/// [`crate::config::AppConfig::effective_permissions_mode`], whose v0.7.0 secure
/// default is [`PermissionsMode::Enforce`]).
///
/// When the slot is unset — i.e. boot has NOT run — this returns
/// `UNINITIALIZED_PERMISSIONS_MODE_FALLBACK` and emits a one-shot
/// operator-visible WARN, because consulting the governance gate before
/// the mode is installed is a defense-in-depth gap: the gate would run
/// against the pre-init fallback rather than the operator's resolved
/// mode. In production this path is unreachable (boot always installs
/// the mode first); the WARN exists to surface a regression if that
/// ordering ever breaks.
///
/// Test note: the K1 ship-gate matrix asserts `Pending`/`Deny`
/// outcomes from `db::enforce_governance` and therefore opts into
/// `Enforce` via [`set_active_permissions_mode`] at the start of each
/// scenario.
#[must_use]
pub fn active_permissions_mode() -> PermissionsMode {
    if let Some(mode) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.permissions_mode)
    {
        return mode;
    }
    match ACTIVE_PERMISSIONS_MODE.read().ok().and_then(|g| *g) {
        Some(mode) => mode,
        None => {
            static UNINIT_GATE_WARN_ONCE: std::sync::Once = std::sync::Once::new();
            UNINIT_GATE_WARN_ONCE.call_once(|| {
                tracing::warn!(
                    target: crate::governance::GOVERNANCE_TRACE_TARGET,
                    fallback = UNINITIALIZED_PERMISSIONS_MODE_FALLBACK.as_str(),
                    "permissions mode consulted before boot installed it; using the \
                     pre-init fallback. Production entry points install the resolved \
                     mode (secure default: enforce) during boot — if you see this in \
                     a running daemon, the boot ordering regressed."
                );
            });
            UNINITIALIZED_PERMISSIONS_MODE_FALLBACK
        }
    }
}

/// Test-only override of the active mode. Production code MUST use
/// [`set_active_permissions_mode`]; this helper exists so the K3 test
/// matrix can flip mode mid-test without spinning up a fresh process.
///
/// **#1174 PR7**: with the dual-source-of-truth collapse the override
/// is now a thin alias around [`set_active_permissions_mode`]. The
/// two functions are wire-equivalent at every callsite. The alias is
/// kept (rather than renaming all test callers in one pass) because
/// the `_for_test` suffix at every callsite documents the intent —
/// "this is a test poking the global gate" — better than an
/// unsuffixed setter would.
#[doc(hidden)]
pub fn override_active_permissions_mode_for_test(mode: PermissionsMode) {
    set_active_permissions_mode(mode);
}

/// Test-only: clear any test-override so subsequent tests start from
/// the unset state (the [`PermissionsMode::Advisory`] default).
///
/// **#1174 PR7**: previously this cleared the `OVERRIDE_PERMISSIONS_MODE`
/// atomic without touching the production-side `OnceLock`, which let
/// a test that called the production setter once leak its value into
/// the next test. With the single-source-of-truth collapse, clearing
/// resets the lone slot — subsequent reads see `Advisory` until the
/// next setter call, which is the documented contract.
#[doc(hidden)]
pub fn clear_permissions_mode_override_for_test() {
    if let Ok(mut w) = ACTIVE_PERMISSIONS_MODE.write() {
        *w = None;
    }
}

/// Test-only: acquire the global gate-mode serialization lock.
///
/// The active [`PermissionsMode`] lives in a process-wide atomic so
/// the gate at `db::enforce_governance` can read it without an API
/// churn through every callsite. Multiple lib tests flip the mode
/// (the K3 mode-matrix file, the CLI / HTTP gate scenarios, the
/// capabilities zero-state round-trip) and `cargo test --lib` runs
/// them in parallel by default. Each scenario MUST hold this guard
/// for its duration so two scenarios cannot race the atomic. The
/// returned guard poisons-OK so one panicking scenario does not
/// chain-fail the rest.
#[doc(hidden)]
#[must_use]
pub fn lock_permissions_mode_for_test() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::Mutex;
    static GATE_LOCK: Mutex<()> = Mutex::new(());
    GATE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// v0.9.0 G10.1 (#1827) — [capabilities] block + process-wide handle
// ---------------------------------------------------------------------------

/// `[capabilities]` — the macaroon capability-token layer (G10.1, #1827;
/// R9 default-on + zero-config owner, #1960).
///
/// `enabled` compiled default is **true** at v1.0.0 (R9 #1960 —
/// [`crate::governance::capability::DEFAULT_CAPABILITIES_ENABLED`]; was
/// `false` through v0.9.0). Default-on is ADDITIVE-ONLY: a capability-less
/// caller is byte-identical to the legacy inert posture, and the grant path
/// can only WIDEN (`Deny`/`Ask` → `Allow`) for a caller presenting a valid
/// token — it never adds a new denial. `issuers` is the CLOSED allowlist;
/// there are NO implicit issuers and the resolver NEVER falls through to the
/// broad `db::agent_pubkey` registry — EXCEPT the reserved zero-config
/// `owner` issuer (#1960), which is auto-enrolled from on-disk custody
/// (`owner.priv`/`.pub` + `owner.caproot`) with an Admin ceiling.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CapabilitiesConfig {
    /// Master switch. `None`/absent ⇒ the compiled default
    /// [`crate::governance::capability::DEFAULT_CAPABILITIES_ENABLED`] (true
    /// at v1.0.0). Env override: `AI_MEMORY_CAPABILITIES=on|off` wins over
    /// this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Closed issuer allowlist keyed by issuer id
    /// (`[capabilities.issuers."<id>"]`). Each entry needs a
    /// `<id>.caproot` mint secret (mode 0o600) in the key dir plus an
    /// attribution pubkey: `<id>.pub` via the keypair store, or — for the
    /// reserved id `operator` — the narrow operator key
    /// (`rules_store::resolve_operator_pubkey`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub issuers: std::collections::BTreeMap<String, CapabilityIssuerEntry>,
}

/// One `[capabilities.issuers."<id>"]` entry: the issuer's authority
/// ceiling. `max_op` is REQUIRED (`none`/`read`/`write`/`admin`) — an
/// unparseable value skips the issuer entirely (fail closed; never
/// defaults up).
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CapabilityIssuerEntry {
    /// Maximum op level this issuer may ever grant.
    pub max_op: String,
    /// Optional namespace-prefix ceiling (`/`-segment semantics).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_prefix: Option<String>,
}

/// v1.0.0 R9 (#1960) — build the zero-config OWNER
/// [`crate::governance::capability::IssuerConfig`] from on-disk custody in
/// `key_dir`, or `None` when the custody is absent (the owner has not been
/// initialised).
///
/// Requires BOTH halves: the `owner.pub` attribution key (via the keypair
/// store) AND the `owner.caproot` mint secret (mode `0o600`). Either missing
/// ⇒ `None` ⇒ no owner issuer (byte-identical to a pre-R9 / un-initialised
/// deployment). The ceiling is [`cap::OWNER_MAX_OP`] (Admin) — the owner key
/// is the local root of trust, so its tokens can only DELEGATE an attenuated
/// slice of that authority.
pub(super) fn load_owner_issuer_config(
    key_dir: &std::path::Path,
) -> Option<crate::governance::capability::IssuerConfig> {
    use crate::governance::capability as cap;
    let pubkey = crate::identity::keypair::load(cap::OWNER_ISSUER, key_dir)
        .ok()
        .map(|kp| kp.public)?;
    let root_secret = cap::read_root_secret(key_dir, cap::OWNER_ISSUER).ok()?;
    Some(cap::IssuerConfig {
        pubkey,
        root_secret,
        max_op: cap::OWNER_MAX_OP,
        namespace_prefix: None,
    })
}

/// Process-wide loaded capability config, mirroring the
/// [`ACTIVE_PERMISSIONS_MODE`] shape (last-writer-wins `RwLock` so a
/// future SIGHUP / reload surface can refresh without restart). Unset —
/// the case for unit tests and library embeddings that never booted —
/// reads as the compiled-default DISABLED config, which is the safe
/// byte-identical-legacy posture.
static ACTIVE_CAPABILITY_CONFIG: std::sync::RwLock<
    Option<std::sync::Arc<crate::governance::capability::CapabilityConfig>>,
> = std::sync::RwLock::new(None);

/// Install the process-wide [`crate::governance::capability::CapabilityConfig`].
/// Called from the daemon/CLI boot path (`daemon_runtime::run`) with the
/// value resolved by [`crate::config::AppConfig::load_capability_config`].
pub fn set_active_capability_config(cfg: crate::governance::capability::CapabilityConfig) {
    if let Ok(mut w) = ACTIVE_CAPABILITY_CONFIG.write() {
        *w = Some(std::sync::Arc::new(cfg));
    }
}

/// Read the process-wide capability config. Falls back to the compiled
/// default (disabled, zero issuers) when boot has not installed one —
/// every gate and edge then takes its identity fast path.
#[must_use]
pub fn active_capability_config() -> std::sync::Arc<crate::governance::capability::CapabilityConfig>
{
    if let Some(cfg) = ACTIVE_CAPABILITY_CONFIG.read().ok().and_then(|g| g.clone()) {
        return cfg;
    }
    static DISABLED: std::sync::OnceLock<
        std::sync::Arc<crate::governance::capability::CapabilityConfig>,
    > = std::sync::OnceLock::new();
    DISABLED
        .get_or_init(|| {
            std::sync::Arc::new(crate::governance::capability::CapabilityConfig::default())
        })
        .clone()
}

/// Test-only: clear the installed capability config so subsequent reads
/// see the compiled-default DISABLED posture.
#[doc(hidden)]
pub fn clear_capability_config_for_test() {
    if let Ok(mut w) = ACTIVE_CAPABILITY_CONFIG.write() {
        *w = None;
    }
}

/// Test-only: acquire the capability-config serialization lock. Tests that
/// install an enabled config (via [`set_active_capability_config`]) MUST
/// hold this guard for their duration so parallel tests cannot race the
/// process-wide slot — mirrors [`lock_permissions_mode_for_test`].
#[doc(hidden)]
#[must_use]
pub fn lock_capability_config_for_test() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::Mutex;
    static CAP_LOCK: Mutex<()> = Mutex::new(());
    CAP_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Decision counters per mode (K3 — surfaced by doctor + capabilities)
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicU64, Ordering};

/// Per-process per-mode decision counters (#1174 pm-v3.1 PR7).
///
/// Previously three sibling `static AtomicU64` items
/// (`DECISIONS_ENFORCE`/`_ADVISORY`/`_OFF`). Folding them into a
/// single struct keeps the in-memory layout identical (`#[repr(C)]`
/// is unnecessary — Rust's default field order is fine for the
/// atomic-counters-as-observability use case) while ensuring that
/// adding a fourth mode in the future requires a single grep-friendly
/// edit instead of N parallel static declarations.
///
/// `Relaxed` ordering is preserved everywhere the original three
/// statics used it: the counters are observability, not load-bearing
/// for correctness, and the inter-mode read consistency that an
/// `SeqCst` snapshot would buy is not exercised by any current caller
/// (`ai-memory doctor` + capabilities both render the snapshot as
/// three independent integers).
struct DecisionCounters {
    enforce: AtomicU64,
    advisory: AtomicU64,
    off: AtomicU64,
}

impl DecisionCounters {
    const fn new() -> Self {
        Self {
            enforce: AtomicU64::new(0),
            advisory: AtomicU64::new(0),
            off: AtomicU64::new(0),
        }
    }

    fn counter_for(&self, mode: PermissionsMode) -> &AtomicU64 {
        match mode {
            PermissionsMode::Enforce => &self.enforce,
            PermissionsMode::Advisory => &self.advisory,
            PermissionsMode::Off => &self.off,
        }
    }
}

static DECISION_COUNTERS: DecisionCounters = DecisionCounters::new();

/// Snapshot of decision counts per mode since process start. Surfaced
/// by `ai-memory doctor` and the capabilities `permissions` block so
/// operators can verify the gate is wired and observe drift between
/// "policies advertised" and "policies enforced".
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PermissionsDecisionCounts {
    pub enforce: u64,
    pub advisory: u64,
    pub off: u64,
}

/// Increment the decision counter for `mode`. Called by the gate on
/// every consult. `Relaxed` is fine: the counters are observability,
/// not load-bearing for correctness.
pub fn record_permissions_decision(mode: PermissionsMode) {
    DECISION_COUNTERS
        .counter_for(mode)
        .fetch_add(1, Ordering::Relaxed);
}

/// Snapshot the current per-mode decision counts.
#[must_use]
pub fn permissions_decision_counts() -> PermissionsDecisionCounts {
    PermissionsDecisionCounts {
        enforce: DECISION_COUNTERS.enforce.load(Ordering::Relaxed),
        advisory: DECISION_COUNTERS.advisory.load(Ordering::Relaxed),
        off: DECISION_COUNTERS.off.load(Ordering::Relaxed),
    }
}

/// Test-only: zero the counters between scenarios so the K3 matrix
/// can assert exact deltas.
#[doc(hidden)]
pub fn reset_permissions_decision_counts_for_test() {
    DECISION_COUNTERS.enforce.store(0, Ordering::SeqCst);
    DECISION_COUNTERS.advisory.store(0, Ordering::SeqCst);
    DECISION_COUNTERS.off.store(0, Ordering::SeqCst);
}

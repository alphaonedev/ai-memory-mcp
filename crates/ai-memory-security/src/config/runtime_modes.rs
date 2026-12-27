// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::compliance_identity::LoggingConfig;
use super::env_consts::{
    ENV_HTTP_ATTESTED_IDENTITY, ENV_LOG_SINK, ENV_REFLECT_DECORRELATION_DOMINANCE_THRESHOLD,
    ENV_REFLECT_DECORRELATION_MODE, one_shot_latch_take,
};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Process-wide handle for the K7 server-wide HMAC override.
// Mirrors the `ACTIVE_PERMISSIONS_MODE` pattern: set once at boot,
// read by `subscriptions::dispatch_event_with_details` without an
// API churn through every callsite.
//
// v0.7.x (issue #1174 follow-up #1192) — storage moved to
// `RuntimeContext::hooks_hmac_secret` so the HTTP daemon, the MCP
// stdio binary, and the CLI all share one source of truth. The
// accessors below delegate to the process-wide singleton; the wire
// semantics + the K7 integration-test fixture (which flips the value
// mid-process) are byte-equivalent.
// ---------------------------------------------------------------------------

/// v0.7.0 K7 — set the process-wide webhook HMAC override. Called from
/// `main`/daemon bootstrap with the value from
/// `[hooks.subscription] hmac_secret`. Last writer wins — this is
/// production-safe because boot only invokes it once; tests use the
/// same setter to flip mid-process.
///
/// v0.7.x (issue #1192) — delegates to
/// [`crate::runtime_context::RuntimeContext::global`]; the storage
/// lives on `RuntimeContext::hooks_hmac_secret`.
pub fn set_active_hooks_hmac_secret(secret: Option<String>) {
    if let Ok(mut w) = crate::runtime_context::RuntimeContext::global()
        .hooks_hmac_secret
        .write()
    {
        *w = secret;
    }
}

/// v0.7.0 K7 — read the process-wide webhook HMAC override. Returns
/// `None` when unset (the K6-and-earlier behaviour: only
/// per-subscription secrets sign outgoing payloads).
///
/// v0.7.x (issue #1192) — delegates to
/// [`crate::runtime_context::RuntimeContext::global`]; the storage
/// lives on `RuntimeContext::hooks_hmac_secret`.
#[must_use]
pub fn active_hooks_hmac_secret() -> Option<String> {
    crate::runtime_context::RuntimeContext::global()
        .hooks_hmac_secret
        .read()
        .ok()
        .and_then(|g| g.clone())
}

// ---------------------------------------------------------------------------
// I1 cap (#628 agent-3 follow-up) — process-wide transcript decompression cap
// ---------------------------------------------------------------------------
//
// `transcripts::fetch` consults this getter to decide the maximum
// number of bytes a single transcript may decompress to. Operators
// who legitimately store >16 MiB transcripts raise the cap explicitly
// via `[transcripts] max_decompressed_bytes = …`; default-on uses the
// compiled `MAX_DECOMPRESSED_BYTES` constant. The cap is per-call;
// concurrent fetches consume up to N × this value of transient memory.
//
// v0.7.x (issue #1174 follow-up #1192) — storage moved to
// `RuntimeContext::max_decompressed_bytes`. The accessors below
// delegate; the per-call cap semantics are byte-equivalent.

/// Set the process-wide decompression cap. Boot reads
/// `[transcripts] max_decompressed_bytes` and calls this; tests flip
/// mid-process to exercise both branches.
///
/// v0.7.x (issue #1192) — delegates to
/// [`crate::runtime_context::RuntimeContext::global`]; the storage
/// lives on `RuntimeContext::max_decompressed_bytes`.
pub fn set_active_max_decompressed_bytes(cap: Option<usize>) {
    if let Ok(mut w) = crate::runtime_context::RuntimeContext::global()
        .max_decompressed_bytes
        .write()
    {
        *w = cap;
    }
}

/// Read the process-wide decompression cap, falling back to the
/// compiled default when unset.
///
/// v0.7.x (issue #1192) — delegates to
/// [`crate::runtime_context::RuntimeContext::global`]; the storage
/// lives on `RuntimeContext::max_decompressed_bytes`.
#[must_use]
pub fn active_max_decompressed_bytes() -> usize {
    crate::runtime_context::RuntimeContext::global()
        .max_decompressed_bytes
        .read()
        .ok()
        .and_then(|g| *g)
        .unwrap_or(crate::models::subsystem_consts::MAX_DECOMPRESSED_BYTES)
}

// ---------------------------------------------------------------------------
// H11 — process-wide handle for the loopback-webhook opt-in
// ---------------------------------------------------------------------------
//
// `validate_url` in `subscriptions.rs` consults this handle to decide
// whether to accept loopback webhook destinations. Default-OFF closes
// the SSRF gadget; the boot code in `main` / daemon reads
// `[subscriptions] allow_loopback_webhooks` and sets the flag here.

// Default-OFF in production builds so the SSRF guard rejects loopback
// without explicit opt-in. Defaults to `true` under `cfg(test)` so
// the existing test surface (which binds wiremock to `127.0.0.1:0`
// and drives validate_url/validate_url_dns through real loopback
// URLs) passes without 16-test fan-out modifications. The H11
// default-OFF behaviour is independently asserted via the
// `validate_url_with` / `validate_url_dns_check_addrs` inner helpers
// in `subscriptions.rs`, so flipping the test-build default here
// does NOT relax the H11 ship-gate test coverage.
pub(super) static ALLOW_LOOPBACK_WEBHOOKS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(cfg!(test));

/// v0.7.0 H11 — set the process-wide loopback-webhook opt-in. Called
/// from boot with the value of `[subscriptions] allow_loopback_webhooks`.
/// Defaults to `false` (loopback rejected).
pub fn set_allow_loopback_webhooks(allow: bool) {
    ALLOW_LOOPBACK_WEBHOOKS.store(allow, std::sync::atomic::Ordering::SeqCst);
}

/// v0.7.0 H11 — read the process-wide loopback-webhook opt-in.
/// Returns `false` when unset (the safe default — loopback URLs are
/// rejected by the SSRF guard).
#[must_use]
pub fn allow_loopback_webhooks() -> bool {
    if let Some(allow) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.allow_loopback_webhooks)
    {
        return allow;
    }
    ALLOW_LOOPBACK_WEBHOOKS.load(std::sync::atomic::Ordering::SeqCst)
}

// ---------------------------------------------------------------------------
// Permissions / governance gate (K3)
// ---------------------------------------------------------------------------

/// Enforcement posture consulted by [`crate::db::enforce_governance`].
///
/// v0.7.0 K3 — closes the v0.6.3.1 honest-Capabilities-v2 disclosure
/// that `permissions.mode = "advisory"` was advertised but the gate
/// itself returned `Deny` / `Pending` regardless. The gate now actually
/// honors this knob.
///
/// Wire format on `config.toml`:
///
/// ```toml
/// [permissions]
/// mode = "advisory"   # or "enforce" / "off"
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PermissionsMode {
    /// Block on policy violation. `Deny`/`Pending` decisions returned
    /// to the caller as-is. The strict, audit-ready posture.
    Enforce,
    /// Log a warning and allow the action. Governance metadata is
    /// recorded but does not block writes.
    ///
    /// #3549 ruling 5 (reconciling this comment with `evaluate_with`):
    /// `Advisory` is the SERDE default only, and that default is PRE-BOOT.
    /// The EFFECTIVE unconfigured mode is [`PermissionsMode::Enforce`]
    /// ([`crate::config::AppConfig::effective_permissions_mode`] →
    /// `governance::resolve_v07_default_mode(None)`). Under `Enforce` with
    /// NO matching rule the decision is `Allow` (`governance::mode_default_for`
    /// — rules opt in to deny), which is why a fresh install denies nothing;
    /// an explicit rule `Deny` is never downgraded by `Advisory`.
    Advisory,
    /// Skip the gate entirely. No policy resolution, no log, no
    /// `pending_actions` row. Useful for benchmarking and temporary
    /// freeze-thaw incident response.
    Off,
}

#[allow(clippy::derivable_impls)]
impl Default for PermissionsMode {
    fn default() -> Self {
        Self::Advisory
    }
}

impl PermissionsMode {
    /// Lowercase wire string for capabilities + doctor surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Advisory => "advisory",
            Self::Off => "off",
        }
    }
}

/// #1735 (Pillar-4 4.C) — AGE graph-projection posture for postgres link
/// writes. `Sync` (default) runs the inline `project_link_into_age` MERGE
/// in the link-write transaction (byte-identical to pre-4.C behaviour).
/// `Deferred` enqueues a `kg_projection_outbox` row in the same tx and lets
/// the cold drainer project it out-of-band, taking the ~6 synchronous AGE
/// Cypher round-trips off the link-write hot path. Postgres-only — AGE is
/// Postgres-only; the SQLite adapter has no graph backend and ignores this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AgeProjectionMode {
    /// Inline synchronous AGE MERGE in the link-write tx (default).
    #[default]
    Sync,
    /// Enqueue to `kg_projection_outbox`; cold drainer projects later.
    Deferred,
}

impl AgeProjectionMode {
    /// Lowercase wire string for config / doctor / banner surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Deferred => "deferred",
        }
    }

    /// Parse a case-insensitive `sync` / `deferred` token. Returns `None`
    /// for anything else so the resolver falls through to its default
    /// (mirrors `PermissionsMode` parsing).
    #[must_use]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sync" => Some(Self::Sync),
            "deferred" => Some(Self::Deferred),
            _ => None,
        }
    }
}

/// v0.8.0 #1764 — tri-state posture for the reflection-corpus DECORRELATION
/// VISIBILITY probe (DeepMind audit rec #1; 5-agent vote `4d3ea1c5`). Mirrors
/// [`crate::hooks::HookEnforceMode`] / [`AgeProjectionMode`].
///
/// `Advisory` (**v1.0.0 compiled default**, #1952) = scan the Reflection
/// corpus, compute single-producer dominance, and emit a structured WARN +
/// advisory report when dominance crosses the threshold — the safe visibility
/// rung; distinctness measured is CLAIMED, not ATTESTED. `Off` = no probe
/// (opt-out; byte-identical to pre-#1764). `Enforce` = opt-in write-time
/// attested-monoculture REFUSAL (shipped D3-021/#1767, v0.9.0); enforce-**as-
/// default** is deferred to the v1.x lane (D3-021 → D3-031 → D3-060) — it has no
/// published deprecation-WARN cycle yet and depends on attested model-family
/// provenance (#1870) whose loader coverage is still capped (~40%), so an
/// enforce default now would refuse rarely (near-theater) while adding a
/// write-path behavior change at GA. Scope adjudicated by the 5-agent vote
/// (memory `wxixg2xpq` → `4d3ea1c5`): ADVISORY 9/9.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ReflectDecorrelationMode {
    /// No probe (opt-out; byte-identical to pre-#1764). NOT the default at
    /// v1.0.0 — set `AI_MEMORY_REFLECT_DECORRELATION_MODE=off` to restore it.
    Off,
    /// Scan + WARN on producer dominance; never refuse. The visibility rung and
    /// the **v1.0.0 compiled default** (#1952 "defaults stop lying": the probe
    /// runs + WARNs by default instead of being silently `Off`). Distinctness
    /// measured is CLAIMED, not ATTESTED.
    #[default]
    Advisory,
    /// Opt-in write-time attested-monoculture REFUSAL (shipped D3-021/#1767,
    /// v0.9.0). Enforce-**as-default** is deferred to the v1.x lane
    /// (D3-021 → D3-031 → D3-060) — it needs its own one-cycle deprecation-WARN
    /// and higher attested model-family coverage first.
    Enforce,
}

impl ReflectDecorrelationMode {
    /// Lowercase wire string for config / banner / report surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Advisory => "advisory",
            Self::Enforce => "enforce",
        }
    }

    /// Case-insensitive parse of `off` / `advisory` / `enforce`. Returns `None`
    /// for anything else so the resolver falls through to the compiled default
    /// (mirrors [`AgeProjectionMode::from_str_opt`]).
    #[must_use]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "advisory" => Some(Self::Advisory),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }

    /// `true` when the probe should run (`Advisory` or `Enforce`). `Off` is the
    /// only inactive posture.
    #[must_use]
    pub fn is_active(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// v0.8.0 #1764; v1.0.0 default flipped by #1952 — resolve the reflection-
/// decorrelation probe mode. Env-only direct-read
/// (`AI_MEMORY_REFLECT_DECORRELATION_MODE` > compiled
/// [`ReflectDecorrelationMode::Advisory`]); a valid `off`/`advisory`/`enforce`
/// token wins, anything else (incl. unset) yields `Advisory` (the v1.0.0
/// "defaults stop lying" default). Mirrors the [`age_projection_mode`] env-only
/// reader convention.
#[must_use]
pub fn reflect_decorrelation_mode() -> ReflectDecorrelationMode {
    std::env::var(ENV_REFLECT_DECORRELATION_MODE)
        .ok()
        .and_then(|s| ReflectDecorrelationMode::from_str_opt(&s))
        .unwrap_or_default()
}

/// #2044 (v1.0.0, #2032-A) — HTTP-surface per-agent-key identity-binding posture.
///
/// The `X-Agent-Id` header is a SELF-ASSERTED principal; the shared `api_key` is
/// only a transport credential. This tri-state governs how a request that
/// presents an ENROLLED per-agent api-key (server-held secret, `agent_api_keys`
/// table) binds that key-derived principal against the self-asserted header, and
/// whether the IDOR-sensitive read/mutate + admin gates REQUIRE a key-derived
/// principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, schemars::JsonSchema)]
pub enum HttpIdentityMode {
    /// No binding — legacy self-asserted `X-Agent-Id` (byte-identical to
    /// pre-#2044). The escape hatch for operators who front the daemon with a
    /// trusted identity-aware proxy.
    Off,
    /// **v1.0.0 default.** A presented per-agent key BINDS `X-Agent-Id` to the
    /// key-derived principal (a mismatching header is corrected + WARNed, never
    /// honored). The sensitive gates do NOT hard-refuse a merely-`Claimed`
    /// (shared-key) principal — they WARN. Inert + zero WARN for a
    /// single-operator deployment that enrolled no per-agent keys.
    #[default]
    Advisory,
    /// Strict: a per-agent-key/header mismatch is a `403`, AND the IDOR-sensitive
    /// read/mutate + admin gates REQUIRE a key-derived (`KeyAuthenticated` or
    /// `SignatureAttested`) principal — a shared-key `Claimed` caller can no
    /// longer act as / read another agent's private data nor assert admin.
    Enforce,
}

impl HttpIdentityMode {
    /// Lowercase wire string for config / banner / audit surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Advisory => "advisory",
            Self::Enforce => "enforce",
        }
    }

    /// Case-insensitive parse of `off` / `advisory` / `enforce`. `None` for
    /// anything else so the resolver falls through to the compiled default.
    #[must_use]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "advisory" => Some(Self::Advisory),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }
}

/// #2044 (v1.0.0, #2032-A) — resolve the HTTP identity-binding mode.
/// Env-only direct-read (`AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY` > compiled
/// [`HttpIdentityMode::Advisory`]); a valid `off`/`advisory`/`enforce` token
/// wins, anything else (incl. unset / typo) yields `advisory` (the secure
/// default: never silently `off`). Mirrors the [`reflect_decorrelation_mode`]
/// env-only reader convention.
#[must_use]
pub fn http_attested_identity_mode() -> HttpIdentityMode {
    if let Some(mode) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.http_attested_identity_mode)
    {
        return mode;
    }
    std::env::var(ENV_HTTP_ATTESTED_IDENTITY)
        .ok()
        .and_then(|s| HttpIdentityMode::from_str_opt(&s))
        .unwrap_or_default()
}

/// v1.0.0 Gate-1' (#1952) — opt-out notice emitted once per curator
/// `--reflect` run when the operator has EXPLICITLY set the reflection-corpus
/// decorrelation probe mode to `off`, opting OUT of the v1.0.0 ADVISORY default
/// (visibility-on, per D3-021). Names the tracked v1.x enforce-as-default plan
/// (D3-021 → D3-031 → D3-060). No behaviour change: the anti-theater refusal
/// rules are unchanged and enforce stays opt-in this release.
pub const REFLECT_DECORRELATION_ADVISORY_NOTICE: &str = "AI_MEMORY_REFLECT_DECORRELATION_MODE=off: the reflection-corpus \
     decorrelation probe is INACTIVE this run — you have opted OUT of the v1.0.0 \
     ADVISORY default (visibility-on-by-default, per D3-021). Unset the variable \
     (or set AI_MEMORY_REFLECT_DECORRELATION_MODE=advisory) to re-enable the \
     probe. Enforce-as-default remains the tracked v1.x lane \
     (D3-021 -> D3-031 -> D3-060, #1952). One-shot advisory; no behaviour \
     changes this release.";

/// Emit [`REFLECT_DECORRELATION_ADVISORY_NOTICE`] at most once per process,
/// and only when [`reflect_decorrelation_mode`] resolves INACTIVE — which,
/// post-#1952 (compiled default is now `Advisory`), means the operator has
/// EXPLICITLY set `off`. Called from the curator `--reflect` run (#1952); an
/// unset var (→ `Advisory`) or an explicit `advisory`/`enforce` mode suppresses
/// the notice (the probe is active / the operator has chosen).
pub fn warn_reflect_decorrelation_default_once() {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !reflect_decorrelation_mode().is_active() && one_shot_latch_take(&WARNED) {
        tracing::warn!("{REFLECT_DECORRELATION_ADVISORY_NOTICE}");
    }
}

/// v0.9.0 §25.3 S2 (D3-021, #1767) — write-time attested-family quorum N.
/// See [`reflect_decorrelation_quorum_n`].
pub const ENV_REFLECT_DECORRELATION_QUORUM_N: &str = "AI_MEMORY_REFLECT_DECORRELATION_QUORUM_N";

/// v0.9.0 §25.3 S2 (D3-021, #1767) — resolve the write-time
/// attested-model-family quorum N (the minimum count of DISTINCT attested
/// families required before a reflection write clears the decorrelation
/// gate). Env-only direct-read
/// (`AI_MEMORY_REFLECT_DECORRELATION_QUORUM_N` > compiled default `3`); a
/// parseable integer `>= 2` wins, anything else (incl. unset, or a
/// nonsensical `< 2`) yields `3`. The gate itself is inert unless
/// `AI_MEMORY_REFLECT_DECORRELATION_MODE` is `advisory`/`enforce`
/// (compiled default `off`); the live/default flip to enforce is v1.0.
#[must_use]
pub fn reflect_decorrelation_quorum_n() -> usize {
    const DEFAULT: usize = 3;
    const MIN: usize = 2;
    std::env::var(ENV_REFLECT_DECORRELATION_QUORUM_N)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|v| *v >= MIN)
        .unwrap_or(DEFAULT)
}

/// v0.8.0 #1764 — resolve the producer-dominance threshold for the probe.
/// Env-only direct-read (`AI_MEMORY_REFLECT_DECORRELATION_DOMINANCE_THRESHOLD`
/// > compiled default `0.8`). A parseable `f64` in `(0.0, 1.0]` wins; an
/// > unparseable / out-of-range value falls through to the default.
#[must_use]
pub fn reflect_decorrelation_dominance_threshold() -> f64 {
    const DEFAULT: f64 = 0.8;
    std::env::var(ENV_REFLECT_DECORRELATION_DOMINANCE_THRESHOLD)
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0 && *v <= 1.0)
        .unwrap_or(DEFAULT)
}

/// #1463 Tier 1 — operational-log sink destination. `File` (default) is the
/// existing rolling file appender (byte-identical to pre-#1463); `Stdout`
/// emits to stdout via the SAME `tracing_appender::non_blocking` worker so
/// the init system (systemd-journald / launchd unified log / Windows Event
/// Log) captures and routes it. The native `journald` / `syslog` protocol
/// sinks are the dep-gated Tier 2 (a separate follow-up issue), which will
/// add further variants here behind cargo features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogSink {
    /// Rolling file appender under the resolved log dir (default).
    #[default]
    File,
    /// Structured/plain lines to stdout for OS-tier capture.
    Stdout,
    /// #1765 (v0.8.0) Tier 2 — OS-agnostic remote syslog: RFC 5424 framed
    /// records over TCP (with optional rustls TLS, RFC 5425) to a
    /// collector/SIEM. Pure network I/O, so unlike the Linux-only journald
    /// sink it behaves identically on every platform. The target lives in the
    /// `[logging].syslog_*` fields (env `AI_MEMORY_LOG_SYSLOG_*`). The writer
    /// is compiled only under `--features syslog`; selecting this sink in a
    /// build WITHOUT that feature fail-CLOSES at boot (`init_file_logging`
    /// returns an error) rather than silently falling back to a local file —
    /// the operator explicitly opted into off-host shipping, so a silent local
    /// write would be a confidentiality surprise. The variant itself (and its
    /// `as_str`/`from_str_opt` parsing) is always compiled so config / doctor /
    /// banner surfaces recognize the value uniformly.
    Syslog,
}

impl LogSink {
    /// Lowercase wire string for config / doctor / banner surfaces.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Stdout => "stdout",
            Self::Syslog => "syslog",
        }
    }

    /// Parse a case-insensitive `file` / `stdout` / `syslog` token. Returns
    /// `None` for anything else so the resolver falls through to its default
    /// (mirrors [`AgeProjectionMode::from_str_opt`]). `syslog` parses in every
    /// build (feature-independent); the fail-closed-when-not-compiled check
    /// lives at the `init_file_logging` consumer, not here.
    #[must_use]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "file" => Some(Self::File),
            "stdout" => Some(Self::Stdout),
            "syslog" => Some(Self::Syslog),
            _ => None,
        }
    }
}

/// Resolve the operational-log sink, uniform ladder `AI_MEMORY_LOG_SINK`
/// env > `[logging].sink` > compiled default (`File`). Mirrors the
/// `resolve_storage` mmap/age ladders: an unrecognized value at any layer
/// falls THROUGH rather than erroring (the `logging::init_file_logging`
/// path emits a one-shot operator WARN when a configured value was
/// unrecognized — see `logging::unrecognized_sink_value`). Pure + free of
/// global state so the precedence is unit-testable without the fragile
/// process-global subscriber install (the #1711 lesson).
#[must_use]
pub fn resolve_log_sink(cfg: &LoggingConfig) -> LogSink {
    std::env::var(ENV_LOG_SINK)
        .ok()
        .and_then(|s| LogSink::from_str_opt(&s))
        .or_else(|| cfg.sink.as_deref().and_then(LogSink::from_str_opt))
        .unwrap_or_default()
}

/// Process-wide AGE-projection mode, seeded once at daemon boot from the
/// resolved `[storage]` config (`AI_MEMORY_AGE_PROJECTION_MODE` env >
/// `[storage].age_projection_mode` > compiled default `sync`). Read by
/// `PostgresStore::link_internal` at write time (it has no `AppConfig`
/// handle), mirroring the `crate::storage::set_db_mmap_size` boot-seeded
/// global precedent. `0` = `Sync` (default), `1` = `Deferred`.
static AGE_PROJECTION_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Seed the process-wide AGE-projection mode (#1735). Called once at boot.
pub fn set_age_projection_mode(mode: AgeProjectionMode) {
    let v = match mode {
        AgeProjectionMode::Sync => 0,
        AgeProjectionMode::Deferred => 1,
    };
    AGE_PROJECTION_MODE.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// Current process-wide AGE-projection mode (#1735). Defaults to `Sync`.
#[must_use]
pub fn age_projection_mode() -> AgeProjectionMode {
    if let Some(mode) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.age_projection_mode)
    {
        return mode;
    }
    match AGE_PROJECTION_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => AgeProjectionMode::Deferred,
        _ => AgeProjectionMode::Sync,
    }
}

/// v0.9.0 G6 (#1823) — process-wide append-only spine flag, seeded once at
/// daemon boot from the resolved `[storage]` config
/// ([`crate::config::ResolvedStorage::append_only`]: `AI_MEMORY_APPEND_ONLY` env >
/// `[storage].append_only` > compiled default `false`). Read at write time
/// by the (step 2+) mutation paths, which have no `AppConfig` handle —
/// mirrors the [`set_age_projection_mode`] boot-seeded global precedent.
/// Defaults to `false` (OFF) when unseeded. STEP 1: exposed but not yet
/// consulted by any mutation path.
static APPEND_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Seed the process-wide append-only spine flag (#1823). Called once at
/// boot from [`crate::config::ResolvedStorage::append_only`].
pub fn set_append_only(enabled: bool) {
    APPEND_ONLY.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the append-only spine is enabled process-wide (#1823).
/// Defaults to `false` (OFF) until seeded by [`set_append_only`].
#[must_use]
pub fn append_only_enabled() -> bool {
    if let Some(enabled) = crate::effective_policy::EffectivePolicy::with_current(|p| p.append_only)
    {
        return enabled;
    }
    APPEND_ONLY.load(std::sync::atomic::Ordering::Relaxed)
}

/// v0.9.0 G13-mem (#1859) — process-wide master flag for the
/// memory-derivation lineage-DAG, seeded once at daemon boot from
/// [`crate::config::ResolvedStorage::lineage_dag`] (`AI_MEMORY_LINEAGE_DAG` env >
/// `[storage].lineage_dag` > compiled default `true`). The RESOLVED
/// production default is ON ("master default on"); the compile-time
/// atomic below defaults to `false` (OFF) so any process that never
/// boots the config resolver — every `db::*` unit test and legacy
/// integration harness — observes BYTE-IDENTICAL legacy behavior
/// (`lineage_dag` OFF = no cid population on edges, no P-wide
/// acyclicity guard, no lineage tombstone consolidation). This mirrors
/// the [`set_append_only`] boot-seeded-global precedent exactly.
// M-DOCUMENTED-MAGIC: the atomic default (false) is deliberately the
// INVERSE of the resolved production default (true) — the unseeded
// value must be the legacy-preserving one for test isolation.
static LINEAGE_DAG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// v0.9.0 G13-mem (#1859) — process-wide sub-flag: when consolidation
/// runs, TOMBSTONE source memories (retain id + cid, write navigable
/// `derived_from` edges, emit a CONSOLIDATE leaf) instead of the legacy
/// hard-DELETE. Seeded at boot from
/// [`crate::config::ResolvedStorage::consolidate_tombstone_sources`]
/// (`AI_MEMORY_CONSOLIDATE_TOMBSTONE_SOURCES` env >
/// `[storage].consolidate_tombstone_sources` > compiled default: ON when
/// `lineage_dag` is on). Compile-time atomic defaults `false` for the same
/// test-isolation reason as [`LINEAGE_DAG`]: an unseeded process keeps the
/// legacy hard-delete consolidation path.
static CONSOLIDATE_TOMBSTONE_SOURCES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Seed the process-wide lineage-DAG master flag (#1859). Called once at
/// boot from [`crate::config::ResolvedStorage::lineage_dag`].
pub fn set_lineage_dag(enabled: bool) {
    LINEAGE_DAG.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the lineage-DAG is enabled process-wide (#1859). Defaults to
/// `false` (OFF, byte-identical legacy) until seeded by [`set_lineage_dag`].
#[must_use]
pub fn lineage_dag_enabled() -> bool {
    if let Some(enabled) = crate::effective_policy::EffectivePolicy::with_current(|p| p.lineage_dag)
    {
        return enabled;
    }
    LINEAGE_DAG.load(std::sync::atomic::Ordering::Relaxed)
}

/// Seed the process-wide consolidate-tombstone-sources sub-flag (#1859).
/// Called once at boot from
/// [`crate::config::ResolvedStorage::consolidate_tombstone_sources`].
pub fn set_consolidate_tombstone_sources(enabled: bool) {
    CONSOLIDATE_TOMBSTONE_SOURCES.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Whether consolidation tombstones (vs hard-deletes) its sources (#1859).
/// Gated additionally by [`lineage_dag_enabled`]: tombstoning only makes
/// sense when the lineage-DAG is on to navigate the retained provenance.
/// Defaults to `false` (OFF, legacy hard-delete) until seeded.
#[must_use]
pub fn consolidate_tombstone_sources_enabled() -> bool {
    if let Some(enabled) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.lineage_dag && p.consolidate_tombstone_sources
    }) {
        return enabled;
    }
    lineage_dag_enabled()
        && CONSOLIDATE_TOMBSTONE_SOURCES.load(std::sync::atomic::Ordering::Relaxed)
}

/// v1.0.0 #2400 — process-wide REPORT-ONLY snapshot of the resolved curator
/// compaction-enabled state (`AI_MEMORY_COMPACTION_ENABLED` env >
/// `[curator.compaction].enabled` > compiled default `false`), seeded once at
/// boot from [`crate::config::AppConfig::resolve_compaction_enabled`]. Read ONLY by the
/// `memory_capabilities` reporter ([`TierConfig::capabilities_with_resolved`])
/// so the surface can carry the shipped-feature `enabled` bit without an
/// `AppConfig` handle in scope. Unlike [`LINEAGE_DAG`] this flag drives NO
/// storage / consolidate BEHAVIOR — the live consolidator reads
/// `CuratorConfig.compaction.enabled`, threaded independently at the curator
/// build sites — so seeding it unconditionally at boot is safe (no test
/// isolation concern). Default `false` (byte-identical: "shipped, not enabled")
/// until seeded, which is also the compiled config default.
static COMPACTION_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Seed the process-wide compaction-enabled report flag (#2400). Called once at
/// boot from [`crate::config::AppConfig::resolve_compaction_enabled`].
pub fn set_compaction_enabled(enabled: bool) {
    COMPACTION_ENABLED.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Whether curator compaction is enabled process-wide, for the capabilities
/// report (#2400). Defaults to `false` ("shipped, not enabled") until seeded by
/// [`set_compaction_enabled`].
#[must_use]
pub fn compaction_enabled() -> bool {
    if let Some(enabled) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.compaction_enabled)
    {
        return enabled;
    }
    COMPACTION_ENABLED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Test-only snapshot of BOTH lineage atomics, including the raw tombstone
/// sub-flag (not AND-gated by the master). Used by
/// [`crate::test_support::LineageDagIsolation`] to restore on drop (#3577).
#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn lineage_flags_snapshot() -> (bool, bool) {
    (
        LINEAGE_DAG.load(std::sync::atomic::Ordering::Relaxed),
        CONSOLIDATE_TOMBSTONE_SOURCES.load(std::sync::atomic::Ordering::Relaxed),
    )
}

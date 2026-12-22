// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::agent_sections::{HooksConfig, SubscriptionsConfig};
use super::env_consts::{
    ConfigSource, ENV_AGE_PROJECTION_MODE, ENV_APPEND_ONLY, ENV_CONSOLIDATE_TOMBSTONE_SOURCES,
    ENV_DB_MMAP_SIZE, ENV_HOOKS_ENFORCE_MODE, ENV_LINEAGE_DAG, ENV_MAX_INFLIGHT_REQUESTS,
    ENV_MAX_LINKS_PER_DAY, ENV_MAX_MEMORIES_PER_DAY, ENV_MAX_PAGE_SIZE, ENV_MAX_STORAGE_BYTES,
    ENV_SECRET_SCREEN_MODE, ENV_VECTOR_INDEX_CAPACITY, ENV_VECTOR_INDEX_HARD_FAIL, read_env_var,
};
#[cfg(feature = "sal")]
use super::env_consts::{ENV_PG_ACQUIRE_TIMEOUT_SECS, ENV_PG_POOL_MAX, ENV_PG_POOL_MIN};
use super::legacy_warnings::warn_max_memory_mb_inert_once;
use super::permissions_state::load_owner_issuer_config;
use super::permissions_state::{CapabilitiesConfig, PermissionsConfig};
use super::resolved_storage_limits::{
    ResolvedLimits, ResolvedStorage, SecurityConfig, resolve_default_max_inflight_requests,
};
use super::runtime_modes::{AgeProjectionMode, PermissionsMode};
use super::sections::{LimitsSection, StorageSection};
use super::shape::{DeploymentSection, DeploymentShape};

/// v0.7.0 H11 (#628 blocker) — resolved loopback-webhook opt-in
/// flag. Defaults to `false` (loopback rejected — closes the
/// authenticated SSRF gadget against local services). Operators
/// who need loopback for testing set
/// `[subscriptions] allow_loopback_webhooks = true`.
///
/// Resolution order (mirrors `effective_permissions_mode`):
/// 1. `AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS` env var (`1` / `true` —
///    case-insensitive). Lets the integration suite — which
///    sets `AI_MEMORY_NO_CONFIG=1` and therefore cannot use
///    `[subscriptions]` from `config.toml` — bind wiremock at
///    `127.0.0.1:0` and drive webhooks through it without
///    touching the production default.
/// 2. `[subscriptions].allow_loopback_webhooks` from `config.toml`.
/// 3. Compiled default (`false` — loopback rejected).
#[must_use]
pub(super) fn effective_allow_loopback_webhooks_inner(
    subscriptions: Option<&SubscriptionsConfig>,
) -> bool {
    if let Ok(raw) = std::env::var("AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS") {
        match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => return true,
            "0" | "false" | "no" | "off" | "" => return false,
            other => {
                eprintln!(
                    "ai-memory: AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS={other:?} is not a valid \
                     boolean (expected 1/true/yes/on or 0/false/no/off); falling back to \
                     config.toml"
                );
            }
        }
    }
    subscriptions
        .as_ref()
        .is_some_and(|s| s.allow_loopback_webhooks)
}

/// Value-level half of [`Self::effective_permissions_mode`]'s env arm.
/// Lowercases WITHOUT trimming (the live reader never trims), then
/// exact-matches `enforce` / `advisory` / `off`. Shared with the
/// `asi-hard` KNOBS `meets_floor` (#3168) so a token the live reader
/// would not resolve as Enforce cannot pass the floor (NB1).
pub(super) fn permissions_mode_from_env_token_inner(raw: &str) -> Option<PermissionsMode> {
    match raw.to_ascii_lowercase().as_str() {
        "enforce" => Some(PermissionsMode::Enforce),
        "advisory" => Some(PermissionsMode::Advisory),
        "off" => Some(PermissionsMode::Off),
        _ => None,
    }
}

/// #3714 — the deployment shape. Absent block or absent `shape` key
/// resolves to [`DeploymentShape::Singleton`]; there is no env
/// spelling (containers render `config.toml`), and nothing infers a
/// stricter shape from any other setting.
#[must_use]
pub(super) fn effective_shape_inner(deployment: Option<&DeploymentSection>) -> DeploymentShape {
    deployment
        .as_ref()
        .and_then(|d| d.shape)
        .unwrap_or_default()
}

/// v0.7.0 K3 — resolve the effective [`PermissionsMode`] consulted
/// by [`crate::db::enforce_governance`].
///
/// Resolution order:
/// 1. `AI_MEMORY_PERMISSIONS_MODE` env var (`enforce` /
///    `advisory` / `off`, case-insensitive). Lets the integration
///    suite — which sets `AI_MEMORY_NO_CONFIG=1` and therefore
///    cannot use `[permissions]` from `config.toml` — flip the
///    gate to Enforce per scenario.
/// 2. `[permissions].mode` from `config.toml`.
/// 3. v0.7.0 secure default ([`PermissionsMode::Enforce`]) when no
///    explicit configuration is present. Round-2 F8 / Round-3
///    re-verify: prior to this round the unconfigured fallback was
///    [`PermissionsMode::default`] (= `advisory`), which left an
///    upgrading deployment with `metadata.governance.write=owner`
///    bypassable. We now resolve via
///    [`crate::permissions::resolve_v07_default_mode`] so every
///    process-wide entry point (CLI, MCP, HTTP serve) shares the
///    same secure-by-default posture; operators who want advisory
///    set `[permissions].mode = "advisory"` explicitly.
#[must_use]
pub(super) fn effective_permissions_mode_inner(
    permissions: Option<&PermissionsConfig>,
    env_permissions_mode: &str,
) -> PermissionsMode {
    let env_val = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.effective_env(env_permissions_mode).map(str::to_owned)
    })
    .unwrap_or_else(|| read_env_var(env_permissions_mode).ok());
    if let Some(raw) = env_val {
        if let Some(mode) = permissions_mode_from_env_token_inner(&raw) {
            return mode;
        }
        let other = raw.to_ascii_lowercase();
        eprintln!(
            "ai-memory: AI_MEMORY_PERMISSIONS_MODE={other:?} is not a valid mode \
             (expected enforce / advisory / off); falling back to config.toml"
        );
    }
    // B4 (S5-M3) — both "block absent entirely" and "block present
    // but `mode =` omitted" must reach the secure default. The
    // `Option<PermissionsMode>` shape lets us collapse both to
    // `None` for the resolver so neither path silently inherits
    // the serde-derived `Advisory`. The migration WARN that
    // `resolve_v07_default_mode` emits when configured is `None`
    // is surfaced by the daemon's startup banner
    // (see `crate::cli::serve_banner::compose_banner`).
    let configured = permissions.and_then(|p| p.mode);
    let (mode, _warn) = crate::permissions::resolve_v07_default_mode(configured);
    mode
}

/// v0.8.0 #1734 (PE-1) — resolve the mandatory-hook enforcement mode.
/// Ladder: `AI_MEMORY_HOOKS_ENFORCE_MODE` env > `[hooks].enforce_mode`
/// config > compiled default [`crate::hooks::HookEnforceMode::Off`]. A
/// valid `off`/`advisory`/`enforce` env token wins; an unparseable env
/// value falls through to the config field then the default. Mirrors
/// [`Self::effective_permissions_mode`]. Default `off` makes the presence
/// check a no-op (byte-identical to pre-#1734).
#[must_use]
pub(super) fn resolve_hooks_enforce_mode_inner(
    hooks: Option<&HooksConfig>,
) -> crate::models::config_section_types::HookEnforceMode {
    use crate::models::config_section_types::HookEnforceMode;
    if let Ok(raw) = std::env::var(ENV_HOOKS_ENFORCE_MODE) {
        if let Some(m) = HookEnforceMode::from_str_opt(&raw) {
            return m;
        }
        eprintln!(
            "ai-memory: {ENV_HOOKS_ENFORCE_MODE}={raw:?} is not a valid mode \
             (expected off / advisory / enforce); falling back to config.toml"
        );
    }
    hooks
        .as_ref()
        .and_then(|h| h.enforce_mode)
        .unwrap_or(HookEnforceMode::Off)
}

/// v0.8.1 W1 (#1821 / gap G29) — resolve the pre-write credential-screen
/// mode. Ladder: `AI_MEMORY_SECRET_SCREEN_MODE` env >
/// `[security].secret_screen_mode` config > compiled default
/// [`crate::secret_screen::SecretScreenMode::Refuse`]. A valid
/// `off`/`redact`/`refuse` env token wins; an unparseable env value falls
/// through to the config field then the default. Mirrors
/// [`Self::resolve_hooks_enforce_mode`].
#[must_use]
pub(super) fn resolve_secret_screen_mode_inner(
    security: Option<&SecurityConfig>,
) -> crate::secret_screen::SecretScreenMode {
    use crate::secret_screen::SecretScreenMode;
    let env_val = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.effective_env(ENV_SECRET_SCREEN_MODE).map(str::to_owned)
    })
    .unwrap_or_else(|| std::env::var(ENV_SECRET_SCREEN_MODE).ok());
    if let Some(raw) = env_val {
        if let Some(m) = SecretScreenMode::parse(&raw) {
            return m;
        }
        eprintln!(
            "ai-memory: {ENV_SECRET_SCREEN_MODE}={raw:?} is not a valid mode \
             (expected off / redact / refuse); falling back to config.toml"
        );
    }
    security
        .as_ref()
        .and_then(|s| s.secret_screen_mode)
        .unwrap_or(SecretScreenMode::Refuse)
}

/// v0.9.0 G10.1 (#1827); v1.0.0 R9 (#1960) — resolve the capability-token
/// master switch. Ladder: `AI_MEMORY_CAPABILITIES` env (`on`/`off`,
/// case-insensitive; unrecognised values fall through) >
/// `[capabilities].enabled` > compiled default
/// [`crate::governance::capability::DEFAULT_CAPABILITIES_ENABLED`].
///
/// **R9 flipped the compiled default `false` → `true` (default-ON).** This
/// is additive-only: a capability-LESS caller is byte-identical to the
/// legacy inert posture (the gate hook short-circuits a token-less request
/// before it ever consults `enabled`), and the grant path can only WIDEN
/// (`Deny`/`Ask` → `Allow`) for a caller that presents a valid token —
/// never add a new denial. See `DEFAULT_CAPABILITIES_ENABLED` for the full
/// argument. Operators restore the fully-inert posture with
/// `AI_MEMORY_CAPABILITIES=off` or `[capabilities].enabled = false`.
#[must_use]
pub(super) fn resolve_capabilities_enabled_inner(
    capabilities: Option<&CapabilitiesConfig>,
) -> bool {
    if let Some(v) = crate::governance::capability::capabilities_env_override() {
        return v;
    }
    capabilities
        .as_ref()
        .and_then(|c| c.enabled)
        .unwrap_or(crate::governance::capability::DEFAULT_CAPABILITIES_ENABLED)
}

/// v1.0.0 R9 (#1960) — whether the resolved [`Self::resolve_capabilities_enabled`]
/// value came from the compiled default (neither the env override nor the
/// `[capabilities].enabled` config field set it). Used only to gate the
/// one-shot default-on boot note in [`Self::load_capability_config`].
pub(super) fn capabilities_enabled_is_compiled_default_inner(
    capabilities: Option<&CapabilitiesConfig>,
) -> bool {
    crate::governance::capability::capabilities_env_override().is_none()
        && capabilities.and_then(|c| c.enabled).is_none()
}

/// v0.9.0 G10.1 (#1827); v1.0.0 R9 (#1960) — build the runtime
/// [`crate::governance::capability::CapabilityConfig`].
///
/// For every issuer listed under `[capabilities.issuers]`, resolve the
/// attribution pubkey (keypair store `<id>.pub`, or the narrow operator
/// key for the reserved id `operator`), load the `<id>.caproot` mint
/// secret (mode 0o600), and parse the REQUIRED `max_op` ceiling. Any
/// failure skips that issuer with an operator-visible warning — the closed
/// allowlist only ever SHRINKS on misconfiguration (fail closed), and it
/// NEVER consults the broad `db::agent_pubkey` registry.
///
/// **R9 zero-config owner (#1960).** In ADDITION to the config-listed
/// issuers, the reserved [`cap::OWNER_ISSUER`] is AUTO-ENROLLED (with an
/// Admin ceiling, [`cap::OWNER_MAX_OP`]) whenever its on-disk custody
/// exists — `owner.priv`/`owner.pub` (attribution) + `owner.caproot` (mint
/// secret) in the key dir — and it is not already explicitly configured.
/// This needs NO `[capabilities.issuers.owner]` entry: `ai-memory
/// capability init` writes the custody, and the owner can then mint
/// attenuated tokens with zero config. Enrolling the owner adds no new
/// denial (it only makes the owner's own attenuated tokens verifiable).
#[must_use]
pub(super) fn load_capability_config_inner(
    capabilities: Option<&CapabilitiesConfig>,
) -> crate::governance::capability::CapabilityConfig {
    use crate::governance::capability as cap;
    let enabled = resolve_capabilities_enabled_inner(capabilities);
    let mut issuers = std::collections::BTreeMap::new();

    let entries = capabilities.map(|c| &c.issuers).filter(|m| !m.is_empty());

    // Resolve the key dir ONCE; both the config-issuer loop and the R9
    // owner auto-enroll consume it. A failure here fail-closes (no
    // issuers), but only warns when `[capabilities.issuers]` was actually
    // configured (an unresolvable key dir with no config is silent — the
    // owner just stays un-enrolled).
    let key_dir = match crate::identity::keypair::default_key_dir() {
        Ok(d) => Some(d),
        Err(e) => {
            if entries.is_some() {
                eprintln!(
                    "ai-memory: [capabilities.issuers] configured but the key dir is \
                     unresolvable ({e}); NO issuers loaded (fail closed)"
                );
            }
            None
        }
    };

    if let Some(key_dir) = key_dir.as_deref() {
        // Single warn site so the skip message exists exactly once
        // (pm-v3.1 no-hardcoded-literal discipline).
        let skip = |issuer: &str, why: &str| {
            eprintln!(
                "ai-memory: [capabilities.issuers.\"{issuer}\"] {why}; \
                 skipping issuer (fail closed)"
            );
        };
        if let Some(entries) = entries {
            for (issuer, entry) in entries {
                let Some(max_op) = cap::OpLevel::parse(&entry.max_op) else {
                    skip(
                        issuer,
                        &format!(
                            "max_op = {:?} is not one of none/read/write/admin",
                            entry.max_op
                        ),
                    );
                    continue;
                };
                let pubkey = if issuer == cap::OPERATOR_ISSUER {
                    crate::governance::rules_store::resolve_operator_pubkey()
                } else {
                    crate::identity::keypair::load(issuer, key_dir)
                        .ok()
                        .map(|kp| kp.public)
                };
                let Some(pubkey) = pubkey else {
                    skip(
                        issuer,
                        &format!(
                            "has no resolvable attribution pubkey (expected {issuer}.pub \
                             in the key dir, or the operator key for \"operator\")"
                        ),
                    );
                    continue;
                };
                let root_secret = match cap::read_root_secret(key_dir, issuer) {
                    Ok(s) => s,
                    Err(e) => {
                        skip(
                            issuer,
                            &format!(
                                "root secret unavailable ({e}). Generate with: \
                                 ai-memory capability keygen {issuer}"
                            ),
                        );
                        continue;
                    }
                };
                issuers.insert(
                    issuer.to_string(),
                    cap::IssuerConfig {
                        pubkey,
                        root_secret,
                        max_op,
                        namespace_prefix: entry.namespace_prefix.clone(),
                    },
                );
            }
        }

        // R9 (#1960) zero-config owner auto-enroll: only when the owner
        // custody exists on disk AND the operator did not already list an
        // explicit `owner` issuer (an explicit entry wins). Absent custody
        // ⇒ no owner issuer ⇒ byte-identical to a pre-R9 deployment.
        if !issuers.contains_key(cap::OWNER_ISSUER) {
            if let Some(owner) = load_owner_issuer_config(key_dir) {
                issuers.insert(cap::OWNER_ISSUER.to_string(), owner);
            }
        }
    }

    // R9 (#1960) one-shot boot note when the default-ON posture is in
    // effect purely from the compiled default (operator set neither env
    // nor config). This documents that default-on is ADDITIVE-ONLY and
    // that the issue's "deny-semantics" reading is deliberately NOT
    // flipped here — a gate-tightening flip rides the v0.10.0 WARN cycle.
    if enabled && capabilities_enabled_is_compiled_default_inner(capabilities) {
        static DEFAULT_ON_NOTE_ONCE: std::sync::Once = std::sync::Once::new();
        DEFAULT_ON_NOTE_ONCE.call_once(|| {
            tracing::warn!(
                target: crate::governance::GOVERNANCE_TRACE_TARGET,
                issuer_count = issuers.len(),
                "capabilities are ON by default (R9 #1960): the macaroon grant layer is \
                 available and additive-only (attenuation widening; a capability-less \
                 caller is byte-identical to the legacy inert posture — ZERO new denials). \
                 Deny-semantics (refusing a capability-less caller by default) is a \
                 gate-tightening flip and is deliberately NOT enabled; it rides the v0.10.0 \
                 WARN cycle. Set AI_MEMORY_CAPABILITIES=off to restore the fully-inert posture."
            );
        });
    }

    cap::CapabilityConfig { enabled, issuers }
}

/// v0.8.0 #1734 (PE-1) — resolve the declared `[hooks].required_events`
/// (config-only; no env surface). Default empty. INELIGIBLE events
/// (post-* / `OnIndexEviction`) are dropped with a WARN — only pre-*
/// mutation / governance events may be required (a post-event `Deny` is
/// log-only, so "required presence" is meaningless there). The boot
/// banner + `ai-memory doctor` pre-flight surface the resolved set.
#[must_use]
pub(super) fn resolve_required_events_inner(
    hooks: Option<&HooksConfig>,
) -> Vec<crate::models::config_section_types::HookEvent> {
    let raw = hooks
        .and_then(|h| h.required_events.clone())
        .unwrap_or_default();
    raw.into_iter()
        .filter(|e| {
            let ok = crate::models::security_floor_flags::is_eligible_required_event(*e);
            if !ok {
                eprintln!(
                    "ai-memory: [hooks].required_events lists ineligible event {e:?} \
                     (only pre-* mutation/governance events may be required); ignoring it"
                );
            }
            ok
        })
        .collect()
}

/// v0.7.0 K9 — resolve the effective declarative rule set
/// consulted by [`crate::permissions::Permissions::evaluate`].
///
/// Returns the rules from `[permissions]` when configured;
/// otherwise an empty vec (no declarative rules — mode + hooks
/// resolve every decision).
#[must_use]
pub(super) fn effective_permission_rules_inner(
    permissions: Option<&PermissionsConfig>,
) -> Vec<crate::permissions::PermissionRule> {
    permissions
        .as_ref()
        .map(|p| p.rules.clone())
        .unwrap_or_default()
}

/// v0.7.x (#1146) — resolve the canonical storage configuration.
///
/// DOC-6: reads the legacy `default_namespace`/`archive_on_gc`/
/// `archive_max_days`/`max_memory_mb` fields as the
/// lowest-precedence fallback layer.
#[must_use]
#[allow(deprecated)]
pub(super) fn resolve_storage_inner(
    storage: Option<&StorageSection>,
    default_namespace: Option<&str>,
    archive_on_gc_legacy: Option<bool>,
    archive_max_days_legacy: Option<i64>,
    max_memory_mb: Option<usize>,
) -> ResolvedStorage {
    let cfg = storage;

    // #1590 — track WHICH layer supplied `default_namespace` so
    // write-path consumers can distinguish an explicit operator
    // choice from the compiled fallback (only the former overrides
    // the historical per-surface defaults).
    let section_ns = cfg
        .and_then(|s| s.default_namespace.clone())
        .filter(|s| !s.trim().is_empty());
    let legacy_ns = default_namespace
        .map(str::to_string)
        .filter(|s| !s.trim().is_empty());
    let default_namespace_source = if section_ns.is_some() {
        ConfigSource::Config
    } else if legacy_ns.is_some() {
        ConfigSource::Legacy
    } else {
        ConfigSource::CompiledDefault
    };
    let default_namespace = section_ns
        .or(legacy_ns)
        .unwrap_or_else(|| crate::DEFAULT_NAMESPACE.to_string());

    let archive_on_gc =
        super::loader_helpers::effective_archive_on_gc_inner(storage, archive_on_gc_legacy);

    let archive_max_days =
        super::loader_helpers::effective_archive_max_days_inner(storage, archive_max_days_legacy);

    let max_memory_mb = cfg.and_then(|s| s.max_memory_mb).or(max_memory_mb);
    // FBL-13 — `max_memory_mb` is DEAD config: it is parsed, migrated, and
    // carried onto `ResolvedStorage`, but NO production code consumes it
    // (it caps neither memory nor storage, and is not an auto-tier-selection
    // input on any live path). Rather than let a documented operator ceiling
    // silently do nothing, emit a one-shot WARN naming the real knob. The
    // field is retained (removing the public `TierConfig.max_memory_mb` /
    // resolved carrier is a wire/back-compat change deferred to a vote).
    if max_memory_mb.is_some() {
        warn_max_memory_mb_inert_once();
    }

    // #1579 B7 — sqlite mmap size, uniform ladder:
    // env > [storage] section > compiled default. `0` is a
    // deliberate operator choice (disable mmap) so the filter
    // admits it; negative / unparseable values fall through.
    let db_mmap_size_bytes = std::env::var(ENV_DB_MMAP_SIZE)
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|n| *n >= 0)
        .or_else(|| cfg.and_then(|s| s.db_mmap_size_bytes).filter(|n| *n >= 0))
        .unwrap_or(crate::models::config_defaults::DEFAULT_DB_MMAP_SIZE_BYTES);

    // #1735 (Pillar-4 4.C) — AGE-projection mode, uniform ladder:
    // env > [storage] section > compiled default (`Sync`). Unparseable
    // values warn-and-fall-through (mirrors the PermissionsMode parse).
    let age_projection_mode = std::env::var(ENV_AGE_PROJECTION_MODE)
        .ok()
        .and_then(|s| AgeProjectionMode::from_str_opt(&s))
        .or_else(|| {
            cfg.and_then(|s| s.age_projection_mode.as_deref())
                .and_then(AgeProjectionMode::from_str_opt)
        })
        .unwrap_or_default();

    // v0.9.0 G6 (#1823) — append-only spine flag, uniform ladder:
    // env (truthy/falsy wins) > `[storage].append_only` > compiled
    // default `false` (OFF). Any non-boolean env string falls through
    // to the config field then the default. Mirrors
    // `resolve_compaction_enabled`.
    let append_only = {
        let env = std::env::var(ENV_APPEND_ONLY).ok().and_then(|v| {
            let t = v.trim();
            if crate::security_profile::is_truthy(t) {
                Some(true)
            } else if crate::security_profile::is_falsy(t) {
                Some(false)
            } else {
                None
            }
        });
        env.or_else(|| cfg.and_then(|s| s.append_only))
            .unwrap_or(false)
    };

    // v0.9.0 G13-mem (#1859) — lineage-DAG flags, same truthy/falsy env
    // ladder. The master flag's compiled default is ON ("master default
    // on"); `false` restores byte-identical legacy behavior. The
    // sub-flag's default tracks the master: a deployment that leaves
    // both unset gets navigable (tombstoning) consolidation.
    let parse_bool_env = |name: &str| -> Option<bool> {
        read_env_var(name).ok().and_then(|v| {
            let t = v.trim();
            if crate::security_profile::is_truthy(t) {
                Some(true)
            } else if crate::security_profile::is_falsy(t) {
                Some(false)
            } else {
                None
            }
        })
    };
    let lineage_dag = parse_bool_env(ENV_LINEAGE_DAG)
        .or_else(|| cfg.and_then(|s| s.lineage_dag))
        .unwrap_or(true);
    let consolidate_tombstone_sources = parse_bool_env(ENV_CONSOLIDATE_TOMBSTONE_SOURCES)
        .or_else(|| cfg.and_then(|s| s.consolidate_tombstone_sources))
        .unwrap_or(lineage_dag);

    let source = if cfg.is_some() {
        ConfigSource::Config
    } else if default_namespace_source == ConfigSource::Legacy
        || archive_on_gc_legacy.is_some()
        || archive_max_days_legacy.is_some()
        || max_memory_mb.is_some()
    {
        ConfigSource::Legacy
    } else {
        ConfigSource::CompiledDefault
    };

    ResolvedStorage {
        default_namespace,
        archive_on_gc,
        archive_max_days,
        max_memory_mb,
        db_mmap_size_bytes,
        age_projection_mode,
        append_only,
        lineage_dag,
        consolidate_tombstone_sources,
        default_namespace_source,
        source,
    }
}

/// v0.7.x — resolve the operator-tunable capacity limits.
///
/// Precedence ladder per field (highest wins):
/// `AI_MEMORY_MAX_*` env > `[limits]` section > compiled default.
/// Non-positive values (≤ 0) at any layer are treated as "unset" so
/// a stray `0` never silently disables writes — the next layer down
/// is consulted instead. The compiled defaults are the named
/// `crate::quotas::DEFAULT_MAX_*` constants and
/// [`crate::handlers::MAX_BULK_SIZE`]; no numeric literals live in
/// this resolver.
#[must_use]
pub(super) fn resolve_limits_inner(limits: Option<&LimitsSection>) -> ResolvedLimits {
    let cfg = limits;

    fn env_pos_i64(name: &str) -> Option<i64> {
        read_env_var(name)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|n| *n > 0)
    }
    fn env_pos_usize(name: &str) -> Option<usize> {
        read_env_var(name)
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
    }

    let mem_env = env_pos_i64(ENV_MAX_MEMORIES_PER_DAY);
    let mem_cfg = cfg.and_then(|l| l.max_memories_per_day).filter(|n| *n > 0);
    let max_memories_per_day = mem_env
        .or(mem_cfg)
        .unwrap_or(crate::quotas::DEFAULT_MAX_MEMORIES_PER_DAY);

    let bytes_env = env_pos_i64(ENV_MAX_STORAGE_BYTES);
    let bytes_cfg = cfg.and_then(|l| l.max_storage_bytes).filter(|n| *n > 0);
    let max_storage_bytes = bytes_env
        .or(bytes_cfg)
        .unwrap_or(crate::quotas::DEFAULT_MAX_STORAGE_BYTES);

    let links_env = env_pos_i64(ENV_MAX_LINKS_PER_DAY);
    let links_cfg = cfg.and_then(|l| l.max_links_per_day).filter(|n| *n > 0);
    let max_links_per_day = links_env
        .or(links_cfg)
        .unwrap_or(crate::quotas::DEFAULT_MAX_LINKS_PER_DAY);

    let page_env = env_pos_usize(ENV_MAX_PAGE_SIZE);
    let page_cfg = cfg.and_then(|l| l.max_page_size).filter(|n| *n > 0);
    let max_page_size = page_env
        .or(page_cfg)
        .unwrap_or(crate::models::config_defaults::MAX_BULK_SIZE);

    // #1733 (Pillar-4 4.A) + #2032 M3 (class-a, 5-agent vote `4d3ea1c5`)
    // — admission-control cap, resolved **TRI-STATE** so an explicit
    // disable survives the T3 fail-open→fail-closed flip. Unlike the
    // `env_pos_usize` / `> 0`-filter ladder the other `[limits]` knobs
    // use (where `0` and unset both collapse to the compiled default),
    // this knob distinguishes:
    //   * `Some(0)`  — operator EXPLICITLY disabled admission control
    //                  (`AI_MEMORY_MAX_INFLIGHT_REQUESTS=0` OR
    //                  `[limits].max_inflight_requests = 0`);
    //   * `Some(n)`  — that exact positive cap;
    //   * `None`     — UNSET / unparseable → the CPU-scaled default
    //                  (`resolve_default_max_inflight_requests`), so a
    //                  single authenticated caller can no longer
    //                  saturate the `Arc<Mutex<Connection>>` for a DoS.
    // `env_tristate_usize` parses `0` as `Some(0)` and only maps an
    // absent / unparseable value to `None`; env still beats config.
    fn env_tristate_usize(name: &str) -> Option<usize> {
        read_env_var(name)
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
    }
    let inflight_env = env_tristate_usize(ENV_MAX_INFLIGHT_REQUESTS);
    let inflight_cfg = cfg.and_then(|l| l.max_inflight_requests);
    let max_inflight_requests = inflight_env
        .or(inflight_cfg)
        .unwrap_or_else(resolve_default_max_inflight_requests);

    // v0.9 #1005 (G2) — vector-index residency cap. Same
    // non-positive-is-unset ladder as the quota knobs; the
    // compiled default is the canonical `hnsw::DEFAULT_MAX_ENTRIES`
    // (no numeric literal here).
    let vec_cap_env = env_pos_usize(ENV_VECTOR_INDEX_CAPACITY);
    let vec_cap_cfg = cfg.and_then(|l| l.vector_index_capacity).filter(|n| *n > 0);
    let vector_index_capacity = vec_cap_env
        .or(vec_cap_cfg)
        .unwrap_or(crate::models::subsystem_consts::DEFAULT_MAX_ENTRIES);

    // v0.9 #1005 (G2) — hard-fail-at-cap. Truthy (`1`/`true`) or
    // falsy (`0`/`false`) env wins; anything else falls through to
    // the section then the compiled default `false` (the
    // ENV_APPEND_ONLY tri-state idiom).
    fn env_bool(name: &str) -> Option<bool> {
        match read_env_var(name).ok()?.trim() {
            "1" => Some(true),
            "0" => Some(false),
            s if s.eq_ignore_ascii_case("true") => Some(true),
            s if s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }
    let hard_fail_env = env_bool(ENV_VECTOR_INDEX_HARD_FAIL);
    let hard_fail_cfg = cfg.and_then(|l| l.vector_index_hard_fail_at_cap);
    let vector_index_hard_fail_at_cap = hard_fail_env.or(hard_fail_cfg).unwrap_or(false);

    let source = if mem_env.is_some()
        || bytes_env.is_some()
        || links_env.is_some()
        || page_env.is_some()
        || inflight_env.is_some()
        || vec_cap_env.is_some()
        || hard_fail_env.is_some()
    {
        ConfigSource::Env
    } else if mem_cfg.is_some()
        || bytes_cfg.is_some()
        || links_cfg.is_some()
        || page_cfg.is_some()
        || inflight_cfg.is_some()
        || vec_cap_cfg.is_some()
        || hard_fail_cfg.is_some()
    {
        ConfigSource::Config
    } else {
        ConfigSource::CompiledDefault
    };

    ResolvedLimits {
        max_memories_per_day,
        max_storage_bytes,
        max_links_per_day,
        max_page_size,
        max_inflight_requests,
        vector_index_capacity,
        vector_index_hard_fail_at_cap,
        source,
    }
}

/// Resolve the Postgres connection-pool sizing knobs into a
/// [`crate::store::PoolConfig`] for the daemon's `build_store_handle`.
///
/// Follows the uniform precedence ladder, per field:
///
/// ```text
/// AI_MEMORY_PG_POOL_MAX / _MIN / _ACQUIRE_TIMEOUT_SECS env
///   > top-level config.toml field
///   > compiled default (PoolConfig::default())
/// ```
///
/// Mirrors [`Self::resolve_limits`]: any non-positive or unparseable
/// value is filtered so it falls through to the next layer (a stray
/// `0` `max_connections` can never collapse the pool to unusable).
#[cfg(feature = "sal")]
#[must_use]
pub(super) fn resolve_pg_pool_inner(
    postgres_pool_max_connections: Option<u32>,
    postgres_pool_min_connections: Option<u32>,
    postgres_acquire_timeout_secs: Option<u64>,
) -> super::PoolConfig {
    fn env_pos_u32(name: &str) -> Option<u32> {
        read_env_var(name)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|n| *n > 0)
    }
    fn env_pos_u64(name: &str) -> Option<u64> {
        read_env_var(name)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|n| *n > 0)
    }

    let defaults = super::PoolConfig::default();

    let max_connections = env_pos_u32(ENV_PG_POOL_MAX)
        .or_else(|| postgres_pool_max_connections.filter(|n| *n > 0))
        .unwrap_or(defaults.max_connections);

    let min_connections = env_pos_u32(ENV_PG_POOL_MIN)
        .or_else(|| postgres_pool_min_connections.filter(|n| *n > 0))
        .unwrap_or(defaults.min_connections);

    let acquire_timeout_secs = env_pos_u64(ENV_PG_ACQUIRE_TIMEOUT_SECS)
        .or_else(|| postgres_acquire_timeout_secs.filter(|n| *n > 0))
        .unwrap_or(defaults.acquire_timeout_secs);

    super::PoolConfig {
        max_connections,
        min_connections,
        acquire_timeout_secs,
    }
}

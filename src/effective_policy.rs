// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.2 (#10749) — Immutable boot-resolved [`EffectivePolicy`].
//!
//! Resolves the process security and runtime policy ONCE at boot from an
//! immutable [`EnvSnapshot`] plus [`crate::config::AppConfig`], using an
//! in-memory virtual overlay instead of mutating the process environment via
//! `unsafe { std::env::set_var }`.
//!
//! ## Resolution order
//!
//! 1. **Stage 1 (`DeploymentShape`)**: evaluates shape floors
//!    (`AI_MEMORY_SECURITY_PROFILE`, `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED`,
//!    `[encryption].at_rest`) into the virtual overlay.
//! 2. **Stage 2 (`SecurityPosture`)**: resolves `standard` vs `asi-hard` against
//!    the snapshot + Stage-1 overlay; under `asi-hard`, validates all
//!    [`crate::security_profile::KNOBS`] (refusing any below-floor knob with
//!    [`crate::security_profile::loosening_refusal`]) and pins unset knobs into
//!    the virtual overlay.
//! 3. **Stage 3 (`anonymize_default`)**: resolves `AI_MEMORY_ANONYMIZE` >
//!    `[identity].anonymize_default` > `false` directly into
//!    [`EffectivePolicy::anonymize_default`] and the virtual overlay.
//! 4. **Stage 4 (typed hot-path fields)**: resolves every security/runtime
//!    policy knob once using the existing value-level parsers against
//!    `effective_env(k) = env.get(k).or_else(|| overlay.get(k))` + `app_config`.
//!
//! ## Unseeded fallback invariant
//!
//! When [`EffectivePolicy::current`] is `None` (a direct library or legacy test
//! caller that never booted through `fn main()`), every migrated reader falls
//! back to its pre-existing static / `std::env::var` behavior so legacy
//! integration tests remain 100% compatible without rewrites.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;

use crate::cli::agents::AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV;
use crate::config::shape::{
    DeploymentShape, ShapeBootReport, evaluate_boot, evaluate_quarantine_unattributed,
};
use crate::config::{
    AgeProjectionMode, AppConfig, ENV_AGE_PROJECTION_MODE, ENV_APPEND_ONLY, ENV_CID_ENFORCE,
    ENV_COMPACTION_ENABLED, ENV_CONSOLIDATE_TOMBSTONE_SOURCES, ENV_HTTP_ATTESTED_IDENTITY,
    ENV_LINEAGE_DAG, ENV_MIGRATION_REQUIRE_CORE_TABLES, ENV_SECRET_SCREEN_MODE, HttpIdentityMode,
    PermissionsMode,
};
use crate::daemon_runtime::{
    ENV_GOVERNANCE_FAIL_OPEN, governance_fail_open_value_enabled, resolve_admin_agent_ids_from_raw,
};
use crate::enterprise_federation_posture::{
    ENV_PG_AT_REST_ATTESTED, ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
};
use crate::federation::{
    identity::trust_bundle::TRUST_DOMAIN_ENV,
    peer_attestation::{PEER_ATTESTATION_ENV, SYNC_TRUST_PEER_ENV, TRUST_BODY_AGENT_ID_ENV},
    receive_auth::{
        FED_QUARANTINE_UNATTRIBUTED_ENV, FED_REQUIRE_SIGNAL_SIG_DEFAULT,
        FED_REQUIRE_WRITE_SIG_DEFAULT, REQUIRE_CHECKPOINT_SIG_ENV, REQUIRE_POLICY_CURRENT_ENV,
        REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, REQUIRE_SIGNAL_SIG_ENV, REQUIRE_TRANSITION_SIG_ENV,
        REQUIRE_WRITE_SIG_ENV, flag_value_default_on, resolve_fed_sig_flag_value,
    },
    signing::{REQUIRE_NONCE_ENV, REQUIRE_SIG_ENV},
};
use crate::governance::PermissionRule;
use crate::governance::audit::{
    REQUIRE_CAUSE_BINDING_ENV, REQUIRE_FORENSIC_SINK_ENV, REQUIRE_ROLE_SEPARATION_ENV,
    REQUIRE_ROLLBACK_CHECK_ENV, REQUIRE_WITNESS_ENV,
};
use crate::handlers::federation_signing_check::{
    ALLOW_UNENROLLED_PEERS_ENV, REQUIRE_PEER_ENROLLMENT_ENV, allow_unenrolled_peers_value_enabled,
    peer_enrollment_value_enabled,
};
use crate::identity::attest::{
    ENV_REQUIRE_AGENT_ATTESTATION, WriteSurface, resolve_require_agent_attestation,
};
use crate::identity::lineage::REQUIRE_IDENTITY_LINEAGE_ENV;
use crate::identity::owner_stamp::{ENV_UNSTAMPED_MUTATION, UnstampedMutationMode};
use crate::identity::{ENV_ANONYMIZE, ENV_REQUIRE_OWNED_ROWS};
use crate::mtls_agent_binding::MTLS_AGENT_BINDING_ENV;
use crate::runtime_context::RuntimeContext;
use crate::secret_screen::SecretScreenMode;
use crate::security_profile::{
    ENV_SECURITY_PROFILE, KNOBS, PinAction, PinReport, SecurityPosture, is_falsy, is_truthy,
    loosening_refusal,
};
use crate::storage::{
    ENV_STRICT_DECRYPT_READS,
    connection::{ENV_DB_SYNCHRONOUS, ResolvedSynchronous, resolve_synchronous_value},
    schema_guard::ENV_ALLOW_SCHEMA_AHEAD,
};
use crate::store_url::STORE_URL_FILE_ALLOW_LAX_PERMS_ENV;
use crate::tls::{
    CertPeerBindingMode, FED_ALLOW_PLAINTEXT_PEERS_ENV, FED_CERT_PEER_BINDING_ENV,
    FED_REQUIRE_SERVER_VERIFY_ENV,
};

const ENV_ALLOW_LOOPBACK_WEBHOOKS: &str = "AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS";
const ENV_ADMIN_AGENT_IDS: &str = "AI_MEMORY_ADMIN_AGENT_IDS";

/// Closed allowlist of non-secret policy and posture environment variables
/// retained on [`EffectivePolicy`] for read-only posture rendering and
/// `effective_env()` lookups. Secret-bearing variables (API keys, passphrases,
/// store URLs, HMAC secrets) are intentionally excluded so [`EffectivePolicy`]
/// never retains credential material in memory.
const RETAINED_POLICY_ENV_KEYS: &[&str] = &[
    ENV_SECURITY_PROFILE,
    ENV_ANONYMIZE,
    ENV_REQUIRE_OWNED_ROWS,
    ENV_STRICT_DECRYPT_READS,
    ENV_HTTP_ATTESTED_IDENTITY,
    crate::encryption::ENV_ENCRYPT_AT_REST,
    ENV_PG_AT_REST_ATTESTED,
    ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
    TRUST_DOMAIN_ENV,
    PEER_ATTESTATION_ENV,
    SYNC_TRUST_PEER_ENV,
    TRUST_BODY_AGENT_ID_ENV,
    ENV_APPEND_ONLY,
    ENV_AGE_PROJECTION_MODE,
    ENV_LINEAGE_DAG,
    ENV_CONSOLIDATE_TOMBSTONE_SOURCES,
    ENV_COMPACTION_ENABLED,
    ENV_ALLOW_LOOPBACK_WEBHOOKS,
    ENV_ADMIN_AGENT_IDS,
    ENV_SECRET_SCREEN_MODE,
    ENV_ALLOW_SCHEMA_AHEAD,
    ENV_REQUIRE_AGENT_ATTESTATION,
    REQUIRE_WRITE_SIG_ENV,
    REQUIRE_SIGNAL_SIG_ENV,
    REQUIRE_TRANSITION_SIG_ENV,
    REQUIRE_CHECKPOINT_SIG_ENV,
    REQUIRE_SIG_ENV,
    REQUIRE_NONCE_ENV,
    REQUIRE_PEER_ENROLLMENT_ENV,
    REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
    FED_QUARANTINE_UNATTRIBUTED_ENV,
    ENV_CID_ENFORCE,
    REQUIRE_ROLLBACK_CHECK_ENV,
    REQUIRE_WITNESS_ENV,
    REQUIRE_CAUSE_BINDING_ENV,
    REQUIRE_ROLE_SEPARATION_ENV,
    REQUIRE_IDENTITY_LINEAGE_ENV,
    FED_REQUIRE_SERVER_VERIFY_ENV,
    FED_ALLOW_PLAINTEXT_PEERS_ENV,
    ENV_DB_SYNCHRONOUS,
    ENV_MIGRATION_REQUIRE_CORE_TABLES,
    AppConfig::ENV_PERMISSIONS_MODE,
    ENV_GOVERNANCE_FAIL_OPEN,
    REQUIRE_POLICY_CURRENT_ENV,
    ALLOW_UNENROLLED_PEERS_ENV,
    FED_CERT_PEER_BINDING_ENV,
    ENV_UNSTAMPED_MUTATION,
    STORE_URL_FILE_ALLOW_LAX_PERMS_ENV,
    AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV,
    REQUIRE_FORENSIC_SINK_ENV,
    MTLS_AGENT_BINDING_ENV,
];

/// Pure, immutable environment snapshot captured once at boot or built in tests
/// without touching the process environment.
///
/// Manual `Debug` redacts all keys and values so formatting cannot disclose
/// ambient environment secrets.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EnvSnapshot {
    vars: BTreeMap<String, String>,
    non_utf8: BTreeSet<String>,
}

impl std::fmt::Debug for EnvSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvSnapshot")
            .field("var_count", &self.vars.len())
            .field("non_utf8_count", &self.non_utf8.len())
            .finish()
    }
}

impl EnvSnapshot {
    /// Capture the current process environment into an immutable snapshot.
    /// Does not mutate any environment variable.
    #[must_use]
    pub fn from_process() -> Self {
        let mut vars = BTreeMap::new();
        let mut non_utf8 = BTreeSet::new();
        for (k, v) in std::env::vars_os() {
            let Ok(key) = k.into_string() else {
                continue;
            };
            match v.into_string() {
                Ok(val) => {
                    vars.insert(key, val);
                }
                Err(_) => {
                    non_utf8.insert(key);
                }
            }
        }
        Self { vars, non_utf8 }
    }

    /// Construct a pure snapshot from explicit `(key, value)` pairs for
    /// deterministic, parallel-safe testing without touching `std::env`.
    #[must_use]
    pub fn from_pairs<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut vars = BTreeMap::new();
        for (k, v) in iter {
            vars.insert(k.into(), v.into());
        }
        Self {
            vars,
            non_utf8: BTreeSet::new(),
        }
    }

    /// Look up a UTF-8 environment value by exact key name.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// Returns `true` when `key` was present in the process environment with a
    /// non-UTF-8 value.
    #[must_use]
    pub fn is_non_utf8(&self, key: &str) -> bool {
        self.non_utf8.contains(key)
    }

    /// Test-only helper: mark `key` as present with a non-UTF-8 value so unit
    /// tests can exercise fail-closed non-UTF-8 gates without mutating `std::env`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_non_utf8(mut self, key: impl Into<String>) -> Self {
        let key = key.into();
        self.vars.remove(&key);
        self.non_utf8.insert(key);
        self
    }
}

/// Three-way lookup outcome distinguishing an explicitly retained policy key
/// that was unset at boot from a key outside [`RETAINED_POLICY_ENV_KEYS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetainedEnv<'a> {
    /// The key is retained and has an explicit or overlay-pinned value.
    Present(&'a str),
    /// The key is retained in [`RETAINED_POLICY_ENV_KEYS`] and was unset at boot
    /// (and not pinned by the overlay). Callers MUST NOT fall through to
    /// `std::env::var`.
    Unset,
    /// The key is not managed by [`EffectivePolicy`]; callers may fall through
    /// to `std::env::var`.
    NotRetained,
}

/// Immutable boot-resolved policy installed once into [`RuntimeContext::policy`]
/// and read on hot paths without locks or `std::env::var` calls.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct EffectivePolicy {
    /// Stage 1: deployment shape report.
    pub shape_report: ShapeBootReport,
    /// Stage 2: resolved security posture (`Standard` or `AsiHard`).
    pub posture: SecurityPosture,
    /// Stage 2: per-knob enforcement report for the boot banner.
    pub pin_reports: Vec<PinReport>,
    /// Virtual overlay populated by Stages 1-3 (zero process env mutation).
    pub overlay: BTreeMap<&'static str, &'static str>,
    /// Retained non-secret raw env values from the boot snapshot.
    policy_env_raw: BTreeMap<&'static str, String>,
    /// Retained non-UTF-8 markers for fail-closed boot/posture gates.
    policy_env_non_utf8: BTreeSet<&'static str>,

    // ---- Tier-1 hot-path typed fields ----
    /// Resolved pre-write credential screen mode.
    pub secret_screen_mode: SecretScreenMode,
    /// Resolved at-rest encryption gate (`[encryption].at_rest` or `AI_MEMORY_ENCRYPT_AT_REST`).
    pub encryption_at_rest: bool,
    /// Resolved unstamped-row mutation posture (`warn` / `refuse`).
    pub unstamped_mutation_mode: UnstampedMutationMode,
    /// Resolved direct-write attestation requirement for `WriteSurface::HttpDirect`.
    pub require_agent_attestation_http_direct: bool,
    /// Resolved direct-write attestation requirement for `WriteSurface::Mcp`.
    pub require_agent_attestation_mcp: bool,
    /// Resolved direct-write attestation requirement for `WriteSurface::Cli`.
    pub require_agent_attestation_cli: bool,
    /// Resolved global-strict attestation mandate (`AI_MEMORY_REQUIRE_AGENT_ATTESTATION` truthy).
    pub global_strict_attestation: bool,
    /// Resolved CID-mismatch enforcement posture.
    pub cid_enforce: bool,
    /// Resolved HTTP attested-identity binding mode.
    pub http_attested_identity_mode: HttpIdentityMode,
    /// Resolved K3/K9 governance permissions mode.
    pub permissions_mode: PermissionsMode,
    /// Stage 3: resolved `anonymize_default` flag.
    pub anonymize_default: bool,
    /// Resolved owner-lockout fail-closed gate.
    pub require_owned_rows: bool,
    /// Resolved strict undecryptable-row read refusal flag.
    pub strict_decrypt_reads: bool,
    /// Resolved schema-ahead override hatch (trimmed non-empty token, if any).
    pub allow_schema_ahead: Option<String>,
    /// Resolved outer federation signature gate.
    pub fed_require_sig: bool,
    /// Resolved outer federation nonce gate.
    pub fed_require_nonce: bool,
    /// Resolved relayed memory write-signature gate.
    pub fed_require_write_sig: bool,
    /// Resolved relayed signal author-signature gate.
    pub fed_require_signal_sig: bool,
    /// Resolved relayed transition signature gate.
    pub fed_require_transition_sig: bool,
    /// Resolved relayed checkpoint-resolution signature gate.
    pub fed_require_checkpoint_sig: bool,
    /// Resolved inbound push namespace-confinement gate.
    pub fed_require_push_namespace_scope: bool,
    /// Resolved unattributed federated write quarantine flag.
    pub fed_quarantine_unattributed: bool,
    /// Resolved stale governance policy_version refusal gate.
    pub fed_require_policy_current: bool,
    /// Resolved peer enrollment gate.
    pub fed_require_peer_enrollment: bool,
    /// Resolved unenrolled-peer rollout hatch.
    pub fed_allow_unenrolled_peers: bool,
    /// Resolved legacy trust-body-agent-id bypass.
    pub fed_trust_body_agent_id_bypass: bool,
    /// Resolved legacy sync-trust-peer bypass.
    pub fed_sync_trust_peer_bypass: bool,
    /// Resolved mTLS cert↔peer-id cross-check mode.
    pub fed_cert_peer_binding_mode: CertPeerBindingMode,
    /// Resolved outbound peer server-cert verification gate.
    pub fed_require_server_verify: bool,
    /// Resolved plaintext-peer flag (always `false` per #3705).
    pub fed_allow_plaintext_peers: bool,
    /// Resolved governance consultation fail-open hatch.
    pub governance_fail_open_on_error: bool,

    // ---- Remaining KNOBS & §1B config-backed fields ----
    /// Resolved `PRAGMA synchronous` level and provenance.
    pub db_synchronous: ResolvedSynchronous,
    /// Resolved migration core-relation refusal gate.
    pub migration_require_core_tables: bool,
    /// Resolved rollback-evidence refusal gate.
    pub require_rollback_check: bool,
    /// Resolved audit witness refusal gate.
    pub require_witness: bool,
    /// Resolved audit cause-binding refusal gate.
    pub require_cause_binding: bool,
    /// Resolved governance role-separation refusal gate.
    pub require_role_separation: bool,
    /// Resolved identity-lineage refusal gate.
    pub require_identity_lineage: bool,
    /// Resolved forensic-sink refusal gate.
    pub require_forensic_sink: bool,
    /// Resolved store-url file lax-perms hatch.
    pub store_url_file_allow_lax_perms: bool,
    /// Resolved agent API-key file lax-perms hatch.
    pub agent_api_key_file_allow_lax_perms: bool,
    /// Effective `AI_MEMORY_MTLS_AGENT_BINDING` token (if set or pinned).
    pub mtls_agent_binding_raw: Option<String>,
    /// Resolved loopback webhook SSRF opt-in.
    pub allow_loopback_webhooks: bool,
    /// Resolved AGE projection mode.
    pub age_projection_mode: AgeProjectionMode,
    /// Resolved append-only revision spine flag.
    pub append_only: bool,
    /// Resolved lineage-DAG master flag.
    pub lineage_dag: bool,
    /// Resolved consolidate tombstone-sources sub-flag.
    pub consolidate_tombstone_sources: bool,
    /// Resolved curator compaction report flag.
    pub compaction_enabled: bool,
    /// Resolved declarative permission rules (`[[permissions.rules]]`).
    pub permission_rules: Arc<[PermissionRule]>,
    /// Resolved admin agent-id allowlist.
    pub admin_agent_ids: Arc<[String]>,
}

impl std::fmt::Debug for EffectivePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectivePolicy")
            .field("shape", &self.shape_report.shape)
            .field("posture", &self.posture)
            .field("pin_count", &self.pin_reports.len())
            .field("overlay_count", &self.overlay.len())
            .field("secret_screen_mode", &self.secret_screen_mode)
            .field("encryption_at_rest", &self.encryption_at_rest)
            .field(
                crate::config::shape::FIELD_PERMISSIONS_MODE,
                &self.permissions_mode,
            )
            .field("anonymize_default", &self.anonymize_default)
            .field("unstamped_mutation_mode", &self.unstamped_mutation_mode)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    static THREAD_POLICY_OVERRIDE: std::cell::RefCell<Option<Arc<EffectivePolicy>>> =
        const { std::cell::RefCell::new(None) };
}

impl EffectivePolicy {
    /// Resolve the complete immutable policy in strict stage order:
    /// `DeploymentShape -> SecurityPosture (all 32 KNOBS) -> anonymize_default -> typed fields`.
    ///
    /// Pure with respect to the process environment: NEVER calls
    /// `std::env::set_var` or `std::env::remove_var`.
    ///
    /// # Errors
    /// - Deployment shape floor refusal (`evaluate_boot` or
    ///   `evaluate_quarantine_unattributed`).
    /// - Unrecognised `AI_MEMORY_SECURITY_PROFILE` token.
    /// - Under `asi-hard`, any pinned knob in [`KNOBS`] set below its hard floor
    ///   (returns the exact [`loosening_refusal`] error).
    pub fn resolve(app_config: &AppConfig, env: &EnvSnapshot) -> Result<Arc<Self>> {
        Self::resolve_inner(app_config, env, true)
    }

    /// Doctor-mode policy resolution: if deployment-shape enforcement refuses
    /// (e.g. `shape = "production"` with `AI_MEMORY_SECURITY_PROFILE=standard`),
    /// skips the shape pins instead of failing so `ai-memory doctor` remains
    /// runnable and can render the diagnostic refusal.
    ///
    /// # Errors
    /// - Unrecognised `AI_MEMORY_SECURITY_PROFILE` token.
    /// - Under `asi-hard`, any pinned knob set below its hard floor.
    pub fn resolve_for_doctor(app_config: &AppConfig, env: &EnvSnapshot) -> Result<Arc<Self>> {
        Self::resolve_inner(app_config, env, false)
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_inner(
        app_config: &AppConfig,
        env: &EnvSnapshot,
        enforce_shape: bool,
    ) -> Result<Arc<Self>> {
        if env.is_non_utf8(ENV_SECURITY_PROFILE) {
            anyhow::bail!(
                "{ENV_SECURITY_PROFILE} is not valid UTF-8 \
                 (expected \"standard\" or \"asi-hard\")"
            );
        }

        let mut overlay: BTreeMap<&'static str, &'static str> = BTreeMap::new();

        // Stage 1 — DeploymentShape -> virtual overlay (NO set_var).
        // Atomic: evaluate BOTH `evaluate_boot` and `evaluate_quarantine_unattributed`
        // before mutating `overlay`, so `resolve_for_doctor` (`enforce_shape == false`)
        // never partially pins `ENV_SECURITY_PROFILE="asi-hard"` when the quarantine
        // floor fails (which would otherwise abort Stage 2 and crash `ai-memory doctor`).
        let stage1 = evaluate_boot(app_config, env.get(ENV_SECURITY_PROFILE)).and_then(
            |(report, posture_pin)| {
                let quarantine_pin = evaluate_quarantine_unattributed(
                    report.shape,
                    env.get(FED_QUARANTINE_UNATTRIBUTED_ENV),
                )?;
                Ok((report, posture_pin, quarantine_pin))
            },
        );
        let shape_report = match stage1 {
            Ok((report, posture_pin, quarantine_pin)) => {
                if let Some(value) = posture_pin {
                    overlay.insert(ENV_SECURITY_PROFILE, value);
                }
                if let Some(value) = quarantine_pin {
                    overlay.insert(FED_QUARANTINE_UNATTRIBUTED_ENV, value);
                }
                report
            }
            Err(e) if enforce_shape => return Err(e),
            Err(_) => ShapeBootReport {
                shape: app_config.effective_shape(),
                posture_pinned: false,
                at_rest_pending_escrow: false,
                at_rest_on_without_escrow: false,
            },
        };

        // Stage 2 — SecurityPosture (all 32 KNOBS) -> fail-closed refusal or virtual overlay.
        let effective_profile_raw = env
            .get(ENV_SECURITY_PROFILE)
            .or_else(|| overlay.get(ENV_SECURITY_PROFILE).copied());
        let posture = match effective_profile_raw {
            Some(raw) => SecurityPosture::parse(raw)?,
            None => SecurityPosture::Standard,
        };
        let mut pin_reports = Vec::new();
        if posture == SecurityPosture::AsiHard {
            pin_reports.reserve(KNOBS.len());
            for knob in KNOBS {
                let current = env.get(knob.env).or_else(|| overlay.get(knob.env).copied());
                match current {
                    Some(val) if (knob.meets_floor)(val) => {
                        pin_reports.push(PinReport {
                            env: knob.env,
                            effective: knob.hard_value,
                            action: PinAction::AlreadyCompliant,
                        });
                    }
                    Some(val) => {
                        return Err(loosening_refusal(knob, val));
                    }
                    None => {
                        overlay.insert(knob.env, knob.hard_value);
                        pin_reports.push(PinReport {
                            env: knob.env,
                            effective: knob.hard_value,
                            action: PinAction::PinnedFromUnset,
                        });
                    }
                }
            }
        }

        // Stage 3 — anonymize_default (env wins; config true pins overlay to "1").
        let anonymize_default = match env.get(ENV_ANONYMIZE) {
            Some(raw) => is_truthy(raw),
            None => {
                let from_cfg = app_config
                    .identity
                    .as_ref()
                    .is_some_and(|i| i.anonymize_default);
                if from_cfg {
                    overlay.insert(ENV_ANONYMIZE, "1");
                }
                from_cfg
            }
        };

        // Capture retained non-secret raw env values + non-UTF-8 markers.
        let mut policy_env_raw = BTreeMap::new();
        let mut policy_env_non_utf8 = BTreeSet::new();
        for &key in RETAINED_POLICY_ENV_KEYS {
            if let Some(val) = env.get(key) {
                policy_env_raw.insert(key, val.to_string());
            } else if env.is_non_utf8(key) {
                policy_env_non_utf8.insert(key);
            }
        }

        // Stage 4 — Typed hot-path security & config fields resolved against
        // `eff(k) = env.get(k).or_else(|| overlay.get(k).copied())`.
        let eff =
            |key: &str| -> Option<&str> { env.get(key).or_else(|| overlay.get(key).copied()) };

        let secret_screen_mode = eff(ENV_SECRET_SCREEN_MODE)
            .and_then(SecretScreenMode::parse)
            .unwrap_or_else(|| {
                app_config
                    .security
                    .as_ref()
                    .and_then(|s| s.secret_screen_mode)
                    .unwrap_or(SecretScreenMode::Refuse)
            });

        let encryption_at_rest = app_config.encryption.as_ref().and_then(|e| e.at_rest)
            == Some(true)
            || eff(crate::encryption::ENV_ENCRYPT_AT_REST).is_some_and(is_truthy);

        let unstamped_mutation_mode = UnstampedMutationMode::parse(eff(ENV_UNSTAMPED_MUTATION));

        let attest_raw = eff(ENV_REQUIRE_AGENT_ATTESTATION);
        let require_agent_attestation_http_direct =
            resolve_require_agent_attestation(attest_raw, WriteSurface::HttpDirect);
        let require_agent_attestation_mcp =
            resolve_require_agent_attestation(attest_raw, WriteSurface::Mcp);
        let require_agent_attestation_cli =
            resolve_require_agent_attestation(attest_raw, WriteSurface::Cli);
        let global_strict_attestation = attest_raw.is_some_and(is_truthy);

        let cid_enforce = eff(ENV_CID_ENFORCE).is_some_and(is_truthy);

        let http_attested_identity_mode = eff(ENV_HTTP_ATTESTED_IDENTITY)
            .and_then(HttpIdentityMode::from_str_opt)
            .unwrap_or_default();

        let permissions_mode = eff(AppConfig::ENV_PERMISSIONS_MODE)
            .and_then(AppConfig::permissions_mode_from_env_token)
            .unwrap_or_else(|| {
                let configured = app_config.permissions.as_ref().and_then(|p| p.mode);
                crate::permissions::resolve_v07_default_mode(configured).0
            });

        let require_owned_rows = eff(ENV_REQUIRE_OWNED_ROWS).is_some_and(is_truthy);
        let strict_decrypt_reads = eff(ENV_STRICT_DECRYPT_READS).is_some_and(is_truthy);

        let allow_schema_ahead = eff(ENV_ALLOW_SCHEMA_AHEAD)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let fed_require_sig = eff(REQUIRE_SIG_ENV).is_none_or(flag_value_default_on);
        let fed_require_nonce = eff(REQUIRE_NONCE_ENV).is_none_or(flag_value_default_on);
        let fed_require_write_sig =
            resolve_fed_sig_flag_value(eff(REQUIRE_WRITE_SIG_ENV), FED_REQUIRE_WRITE_SIG_DEFAULT);
        let fed_require_signal_sig =
            resolve_fed_sig_flag_value(eff(REQUIRE_SIGNAL_SIG_ENV), FED_REQUIRE_SIGNAL_SIG_DEFAULT);
        let fed_require_transition_sig =
            eff(REQUIRE_TRANSITION_SIG_ENV).is_none_or(flag_value_default_on);
        let fed_require_checkpoint_sig =
            eff(REQUIRE_CHECKPOINT_SIG_ENV).is_none_or(flag_value_default_on);
        let fed_require_push_namespace_scope =
            eff(REQUIRE_PUSH_NAMESPACE_SCOPE_ENV).is_none_or(flag_value_default_on);
        let fed_quarantine_unattributed =
            eff(FED_QUARANTINE_UNATTRIBUTED_ENV).is_some_and(is_truthy);
        let fed_require_policy_current =
            eff(REQUIRE_POLICY_CURRENT_ENV).is_none_or(flag_value_default_on);
        let fed_require_peer_enrollment =
            eff(REQUIRE_PEER_ENROLLMENT_ENV).is_none_or(peer_enrollment_value_enabled);
        let fed_allow_unenrolled_peers =
            eff(ALLOW_UNENROLLED_PEERS_ENV).is_some_and(allow_unenrolled_peers_value_enabled);
        let fed_trust_body_agent_id_bypass = eff(TRUST_BODY_AGENT_ID_ENV) == Some("1");
        let fed_sync_trust_peer_bypass = eff(SYNC_TRUST_PEER_ENV) == Some("1");
        let fed_cert_peer_binding_mode = match eff(FED_CERT_PEER_BINDING_ENV) {
            None => CertPeerBindingMode::Warn,
            Some(raw) => match CertPeerBindingMode::parse(raw) {
                Ok(mode) => mode,
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "invalid AI_MEMORY_FED_CERT_PEER_BINDING; holding standard default warn (#3289)"
                    );
                    CertPeerBindingMode::Warn
                }
            },
        };
        let fed_require_server_verify =
            eff(FED_REQUIRE_SERVER_VERIFY_ENV).is_none_or(flag_value_default_on);
        // #3705: plaintext-peer acknowledgement is a removed downgrade path.
        let fed_allow_plaintext_peers = false;
        let governance_fail_open_on_error =
            eff(ENV_GOVERNANCE_FAIL_OPEN).is_some_and(governance_fail_open_value_enabled);

        let db_synchronous = resolve_synchronous_value(eff(ENV_DB_SYNCHRONOUS));
        let migration_require_core_tables =
            eff(ENV_MIGRATION_REQUIRE_CORE_TABLES).is_some_and(is_truthy);
        let require_rollback_check = eff(REQUIRE_ROLLBACK_CHECK_ENV).is_some_and(is_truthy);
        let require_witness = eff(REQUIRE_WITNESS_ENV).is_some_and(is_truthy);
        let require_cause_binding = eff(REQUIRE_CAUSE_BINDING_ENV).is_some_and(is_truthy);
        let require_role_separation = eff(REQUIRE_ROLE_SEPARATION_ENV).is_some_and(is_truthy);
        let require_identity_lineage = eff(REQUIRE_IDENTITY_LINEAGE_ENV).is_some_and(is_truthy);
        let require_forensic_sink = eff(REQUIRE_FORENSIC_SINK_ENV).is_some_and(is_truthy);
        let store_url_file_allow_lax_perms =
            eff(STORE_URL_FILE_ALLOW_LAX_PERMS_ENV).is_some_and(is_truthy);
        let agent_api_key_file_allow_lax_perms =
            eff(AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV).is_some_and(is_truthy);
        let mtls_agent_binding_raw = eff(MTLS_AGENT_BINDING_ENV).map(ToString::to_string);

        let cfg_loopback = app_config
            .subscriptions
            .as_ref()
            .is_some_and(|s| s.allow_loopback_webhooks);
        let allow_loopback_webhooks = match eff(ENV_ALLOW_LOOPBACK_WEBHOOKS) {
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" | "" => false,
                _ => cfg_loopback,
            },
            None => cfg_loopback,
        };

        let storage_cfg = app_config.storage.as_ref();
        let age_projection_mode = eff(ENV_AGE_PROJECTION_MODE)
            .and_then(AgeProjectionMode::from_str_opt)
            .or_else(|| {
                storage_cfg
                    .and_then(|s| s.age_projection_mode.as_deref())
                    .and_then(AgeProjectionMode::from_str_opt)
            })
            .unwrap_or_default();

        let parse_tri_bool = |key: &str| -> Option<bool> {
            eff(key).and_then(|v| {
                let t = v.trim();
                if is_truthy(t) {
                    Some(true)
                } else if is_falsy(t) {
                    Some(false)
                } else {
                    None
                }
            })
        };
        let append_only = parse_tri_bool(ENV_APPEND_ONLY)
            .or_else(|| storage_cfg.and_then(|s| s.append_only))
            .unwrap_or(false);
        let lineage_dag = parse_tri_bool(ENV_LINEAGE_DAG)
            .or_else(|| storage_cfg.and_then(|s| s.lineage_dag))
            .unwrap_or(true);
        let consolidate_tombstone_sources = parse_tri_bool(ENV_CONSOLIDATE_TOMBSTONE_SOURCES)
            .or_else(|| storage_cfg.and_then(|s| s.consolidate_tombstone_sources))
            .unwrap_or(lineage_dag);

        let compaction_enabled = parse_tri_bool(ENV_COMPACTION_ENABLED)
            .or_else(|| {
                app_config
                    .curator
                    .as_ref()
                    .and_then(|c| c.compaction.as_ref())
                    .and_then(|c| c.enabled)
            })
            .unwrap_or(false);

        let permission_rules: Arc<[PermissionRule]> =
            Arc::from(app_config.effective_permission_rules());
        let admin_agent_ids: Arc<[String]> = Arc::from(resolve_admin_agent_ids_from_raw(
            eff(ENV_ADMIN_AGENT_IDS),
            app_config.admin.as_ref(),
        ));

        Ok(Arc::new(Self {
            shape_report,
            posture,
            pin_reports,
            overlay,
            policy_env_raw,
            policy_env_non_utf8,
            secret_screen_mode,
            encryption_at_rest,
            unstamped_mutation_mode,
            require_agent_attestation_http_direct,
            require_agent_attestation_mcp,
            require_agent_attestation_cli,
            global_strict_attestation,
            cid_enforce,
            http_attested_identity_mode,
            permissions_mode,
            anonymize_default,
            require_owned_rows,
            strict_decrypt_reads,
            allow_schema_ahead,
            fed_require_sig,
            fed_require_nonce,
            fed_require_write_sig,
            fed_require_signal_sig,
            fed_require_transition_sig,
            fed_require_checkpoint_sig,
            fed_require_push_namespace_scope,
            fed_quarantine_unattributed,
            fed_require_policy_current,
            fed_require_peer_enrollment,
            fed_allow_unenrolled_peers,
            fed_trust_body_agent_id_bypass,
            fed_sync_trust_peer_bypass,
            fed_cert_peer_binding_mode,
            fed_require_server_verify,
            fed_allow_plaintext_peers,
            governance_fail_open_on_error,
            db_synchronous,
            migration_require_core_tables,
            require_rollback_check,
            require_witness,
            require_cause_binding,
            require_role_separation,
            require_identity_lineage,
            require_forensic_sink,
            store_url_file_allow_lax_perms,
            agent_api_key_file_allow_lax_perms,
            mtls_agent_binding_raw,
            allow_loopback_webhooks,
            age_projection_mode,
            append_only,
            lineage_dag,
            consolidate_tombstone_sources,
            compaction_enabled,
            permission_rules,
            admin_agent_ids,
        }))
    }

    /// Look up the effective value of a retained policy/posture environment
    /// variable: explicit boot-snapshot value wins over the virtual overlay.
    #[must_use]
    pub fn effective_env(&self, key: &str) -> Option<&str> {
        self.policy_env_raw
            .get(key)
            .map(String::as_str)
            .or_else(|| self.overlay.get(key).copied())
    }

    /// Three-way lookup distinguishing a retained key that was unset at boot
    /// ([`RetainedEnv::Unset`]) from a key outside [`RETAINED_POLICY_ENV_KEYS`]
    /// ([`RetainedEnv::NotRetained`]).
    #[must_use]
    pub(crate) fn lookup_retained_env(&self, key: &str) -> RetainedEnv<'_> {
        if let Some(val) = self.effective_env(key) {
            return RetainedEnv::Present(val);
        }
        if RETAINED_POLICY_ENV_KEYS.contains(&key) {
            RetainedEnv::Unset
        } else {
            RetainedEnv::NotRetained
        }
    }

    /// Returns `true` when `key` was present in the boot snapshot with a
    /// non-UTF-8 value.
    #[must_use]
    pub fn is_env_non_utf8(&self, key: &str) -> bool {
        self.policy_env_non_utf8.contains(key)
    }

    /// Return the resolved deployment shape.
    #[must_use]
    pub const fn shape(&self) -> DeploymentShape {
        self.shape_report.shape
    }

    /// Surface-scoped direct-write attestation requirement.
    #[must_use]
    pub const fn require_agent_attestation_for(&self, surface: WriteSurface) -> bool {
        match surface {
            WriteSurface::HttpDirect => self.require_agent_attestation_http_direct,
            WriteSurface::Mcp => self.require_agent_attestation_mcp,
            WriteSurface::Cli => self.require_agent_attestation_cli,
        }
    }

    /// Install `policy` once into the global [`RuntimeContext::policy`] slot.
    ///
    /// # Errors
    /// Returns `Err(policy)` if a global policy was already installed
    /// (`OnceLock` first-writer-wins semantics).
    pub fn install_global(policy: Arc<Self>) -> std::result::Result<(), Arc<Self>> {
        RuntimeContext::global().policy.set(policy)
    }

    /// Return the process-global installed policy, if boot installed one.
    #[must_use]
    pub fn installed() -> Option<Arc<Self>> {
        RuntimeContext::global().policy.get().cloned()
    }

    /// Return the active policy for this execution context: thread-local test
    /// override (when compiled under `test` / `test-support`) > process-global
    /// [`RuntimeContext::policy`] > `None` (unseeded fallback).
    #[must_use]
    pub fn current() -> Option<Arc<Self>> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(p) = THREAD_POLICY_OVERRIDE.with(|slot| slot.borrow().clone()) {
            return Some(p);
        }
        Self::installed()
    }

    /// Zero-clone hot-path accessor: invokes `f` on the active [`EffectivePolicy`]
    /// without incrementing or decrementing the `Arc` reference count.
    #[inline]
    pub(crate) fn with_current<R>(f: impl FnOnce(&Self) -> R) -> Option<R> {
        #[cfg(any(test, feature = "test-support"))]
        {
            let mut f = Some(f);
            if let Some(res) = THREAD_POLICY_OVERRIDE.with(|slot| {
                slot.borrow()
                    .as_deref()
                    .and_then(|policy| f.take().map(|func| func(policy)))
            }) {
                return Some(res);
            }
            RuntimeContext::global()
                .policy
                .get()
                .and_then(|arc| f.take().map(|func| func(arc.as_ref())))
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            RuntimeContext::global()
                .policy
                .get()
                .map(|arc| f(arc.as_ref()))
        }
    }
}

/// Execute `f` with `policy` installed as the thread-local active
/// [`EffectivePolicy`] override. Restores the previous override on return or
/// panic unwind. Enables parallel, zero-`set_var` policy tests.
#[cfg(any(test, feature = "test-support"))]
pub fn with_effective_policy<R>(policy: Arc<EffectivePolicy>, f: impl FnOnce() -> R) -> R {
    struct ResetGuard(Option<Arc<EffectivePolicy>>);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            let prev = self.0.take();
            THREAD_POLICY_OVERRIDE.with(|slot| {
                *slot.borrow_mut() = prev;
            });
        }
    }
    let prev = THREAD_POLICY_OVERRIDE.with(|slot| slot.borrow_mut().replace(policy));
    let _guard = ResetGuard(prev);
    f()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::shape::DeploymentSection;
    use crate::config::{EncryptionSection, IdentityConfig, PermissionsConfig, SecurityConfig};
    use crate::security_profile::PINNED_KNOB_COUNT;

    fn cfg_with_shape(shape: DeploymentShape) -> AppConfig {
        AppConfig {
            deployment: Some(DeploymentSection { shape: Some(shape) }),
            ..AppConfig::default()
        }
    }

    #[test]
    fn env_snapshot_debug_redacts_keys_and_values() {
        let snap = EnvSnapshot::from_pairs([("AI_MEMORY_SECRET_SENTINEL", "super-secret-value")]);
        let rendered = format!("{snap:?}");
        assert!(!rendered.contains("super-secret-value"), "{rendered}");
        assert!(
            !rendered.contains("AI_MEMORY_SECRET_SENTINEL"),
            "{rendered}"
        );
        assert!(rendered.contains("var_count: 1"), "{rendered}");
    }

    #[test]
    fn standard_vs_asi_hard_resolution_all_knobs_pure_zero_env_mutation() {
        let std_policy =
            EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::default()).unwrap();
        assert_eq!(std_policy.posture, SecurityPosture::Standard);
        assert!(std_policy.pin_reports.is_empty());
        assert!(std_policy.overlay.is_empty());
        assert!(!std_policy.cid_enforce);
        assert!(!std_policy.fed_quarantine_unattributed);
        assert_eq!(
            std_policy.unstamped_mutation_mode,
            UnstampedMutationMode::Warn
        );
        assert_eq!(
            std_policy.fed_cert_peer_binding_mode,
            CertPeerBindingMode::Warn
        );
        assert_eq!(
            std_policy.db_synchronous.level,
            crate::storage::SynchronousLevel::Normal
        );

        let hard_env = EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]);
        let hard_policy = EffectivePolicy::resolve(&AppConfig::default(), &hard_env).unwrap();
        assert_eq!(hard_policy.posture, SecurityPosture::AsiHard);
        assert_eq!(hard_policy.pin_reports.len(), PINNED_KNOB_COUNT);
        for (env, hard) in crate::security_profile::pinned_knobs() {
            assert_eq!(
                hard_policy.effective_env(env),
                Some(hard),
                "asi-hard virtual overlay must pin {env}={hard:?}"
            );
        }
        assert_eq!(hard_policy.secret_screen_mode, SecretScreenMode::Refuse);
        assert!(hard_policy.global_strict_attestation);
        assert!(hard_policy.require_agent_attestation_for(WriteSurface::Mcp));
        assert!(hard_policy.require_agent_attestation_for(WriteSurface::Cli));
        assert!(hard_policy.require_agent_attestation_for(WriteSurface::HttpDirect));
        assert!(hard_policy.cid_enforce);
        assert!(hard_policy.fed_quarantine_unattributed);
        assert!(hard_policy.fed_require_write_sig);
        assert!(hard_policy.fed_require_signal_sig);
        assert!(hard_policy.fed_require_transition_sig);
        assert!(hard_policy.fed_require_checkpoint_sig);
        assert!(hard_policy.fed_require_sig);
        assert!(hard_policy.fed_require_nonce);
        assert!(hard_policy.fed_require_peer_enrollment);
        assert!(!hard_policy.fed_allow_unenrolled_peers);
        assert!(hard_policy.fed_require_push_namespace_scope);
        assert!(hard_policy.fed_require_policy_current);
        assert!(hard_policy.fed_require_server_verify);
        assert!(!hard_policy.fed_allow_plaintext_peers);
        assert_eq!(
            hard_policy.fed_cert_peer_binding_mode,
            CertPeerBindingMode::Enforce
        );
        assert_eq!(
            hard_policy.unstamped_mutation_mode,
            UnstampedMutationMode::Refuse
        );
        assert_eq!(hard_policy.permissions_mode, PermissionsMode::Enforce);
        assert!(!hard_policy.governance_fail_open_on_error);
        assert_eq!(
            hard_policy.db_synchronous.level,
            crate::storage::SynchronousLevel::Full
        );
        assert!(hard_policy.migration_require_core_tables);
        assert!(hard_policy.require_rollback_check);
        assert!(hard_policy.require_witness);
        assert!(hard_policy.require_cause_binding);
        assert!(hard_policy.require_role_separation);
        assert!(hard_policy.require_identity_lineage);
        assert!(hard_policy.require_forensic_sink);
        assert!(!hard_policy.store_url_file_allow_lax_perms);
        assert!(!hard_policy.agent_api_key_file_allow_lax_perms);
        assert_eq!(
            hard_policy.mtls_agent_binding_raw.as_deref(),
            Some("enforce")
        );
    }

    #[test]
    fn asi_hard_refuses_every_pinned_knob_below_floor_with_exact_loosening_refusal() {
        let loosening_samples: &[(&str, &str)] = &[
            (ENV_SECRET_SCREEN_MODE, "off"),
            (ENV_ALLOW_SCHEMA_AHEAD, "99"),
            (ENV_REQUIRE_AGENT_ATTESTATION, "0"),
            (REQUIRE_WRITE_SIG_ENV, "0"),
            (REQUIRE_SIGNAL_SIG_ENV, "0"),
            (REQUIRE_TRANSITION_SIG_ENV, "0"),
            (REQUIRE_CHECKPOINT_SIG_ENV, "0"),
            (REQUIRE_SIG_ENV, "0"),
            (REQUIRE_NONCE_ENV, "0"),
            (REQUIRE_PEER_ENROLLMENT_ENV, "0"),
            (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "0"),
            (FED_QUARANTINE_UNATTRIBUTED_ENV, "0"),
            (ENV_CID_ENFORCE, "0"),
            (REQUIRE_ROLLBACK_CHECK_ENV, "0"),
            (REQUIRE_WITNESS_ENV, "0"),
            (REQUIRE_CAUSE_BINDING_ENV, "0"),
            (REQUIRE_ROLE_SEPARATION_ENV, "0"),
            (REQUIRE_IDENTITY_LINEAGE_ENV, "0"),
            (FED_REQUIRE_SERVER_VERIFY_ENV, "0"),
            (FED_ALLOW_PLAINTEXT_PEERS_ENV, "1"),
            (ENV_DB_SYNCHRONOUS, "NORMAL"),
            (ENV_MIGRATION_REQUIRE_CORE_TABLES, "0"),
            (AppConfig::ENV_PERMISSIONS_MODE, "advisory"),
            (ENV_GOVERNANCE_FAIL_OPEN, "1"),
            (REQUIRE_POLICY_CURRENT_ENV, "0"),
            (ALLOW_UNENROLLED_PEERS_ENV, "1"),
            (FED_CERT_PEER_BINDING_ENV, "warn"),
            (ENV_UNSTAMPED_MUTATION, "warn"),
            (STORE_URL_FILE_ALLOW_LAX_PERMS_ENV, "1"),
            (AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV, "1"),
            (REQUIRE_FORENSIC_SINK_ENV, "0"),
            (MTLS_AGENT_BINDING_ENV, "warn"),
        ];
        assert_eq!(
            loosening_samples.len(),
            PINNED_KNOB_COUNT,
            "test must cover every single entry in security_profile::KNOBS"
        );
        for &(env_key, bad_val) in loosening_samples {
            let knob = KNOBS
                .iter()
                .find(|k| k.env == env_key)
                .unwrap_or_else(|| panic!("knob {env_key} missing from KNOBS"));
            let expected = loosening_refusal(knob, bad_val).to_string();
            let snap =
                EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard"), (env_key, bad_val)]);
            let actual = EffectivePolicy::resolve(&AppConfig::default(), &snap)
                .expect_err(&format!("{env_key}={bad_val:?} must refuse under asi-hard"))
                .to_string();
            assert_eq!(actual, expected, "refusal text drifted for {env_key}");
        }
    }

    #[test]
    fn deployment_shape_cascades_into_asi_hard_and_quarantine_overlay() {
        // Hardened shapes pin asi-hard + quarantine without mutating process env.
        for shape in [
            DeploymentShape::Production,
            DeploymentShape::Federated,
            DeploymentShape::Hive,
        ] {
            let cfg = cfg_with_shape(shape);
            let policy = EffectivePolicy::resolve(&cfg, &EnvSnapshot::default()).unwrap();
            assert_eq!(policy.shape(), shape);
            assert!(policy.shape_report.posture_pinned);
            assert_eq!(policy.posture, SecurityPosture::AsiHard);
            assert!(policy.fed_quarantine_unattributed);
            assert_eq!(policy.effective_env(ENV_SECURITY_PROFILE), Some("asi-hard"));
            assert_eq!(
                policy.effective_env(FED_QUARANTINE_UNATTRIBUTED_ENV),
                Some("1")
            );

            // Explicit standard override refuses boot naming the floor + posture.
            let bad = EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "standard")]);
            let std_err = EffectivePolicy::resolve(&cfg, &bad)
                .expect_err(&format!("{shape} must refuse standard override"))
                .to_string();
            assert!(
                std_err.contains("FLOOR") && std_err.contains("asi-hard"),
                "{shape} refusal must name FLOOR and asi-hard: {std_err}"
            );
            // Explicit quarantine=0 refuses boot naming the quarantine knob.
            let no_q = EnvSnapshot::from_pairs([(FED_QUARANTINE_UNATTRIBUTED_ENV, "0")]);
            let q_err = EffectivePolicy::resolve(&cfg, &no_q)
                .expect_err(&format!(
                    "{shape} must refuse FED_QUARANTINE_UNATTRIBUTED=0"
                ))
                .to_string();
            assert!(
                q_err.contains(FED_QUARANTINE_UNATTRIBUTED_ENV)
                    && (q_err.contains("FLOOR") || q_err.contains("asi-hard")),
                "{shape} quarantine refusal must name knob and floor/posture: {q_err}"
            );
        }

        // Singleton & Team keep standard posture and quarantine off by default.
        for shape in [DeploymentShape::Singleton, DeploymentShape::Team] {
            let cfg = cfg_with_shape(shape);
            let policy = EffectivePolicy::resolve(&cfg, &EnvSnapshot::default()).unwrap();
            assert_eq!(policy.shape(), shape);
            assert!(!policy.shape_report.posture_pinned);
            assert_eq!(policy.posture, SecurityPosture::Standard);
            assert!(!policy.fed_quarantine_unattributed);
        }
    }

    #[test]
    fn anonymize_default_precedence_env_wins_over_config() {
        let cfg_on = AppConfig {
            identity: Some(IdentityConfig {
                anonymize_default: true,
            }),
            ..AppConfig::default()
        };
        let p_cfg = EffectivePolicy::resolve(&cfg_on, &EnvSnapshot::default()).unwrap();
        assert!(p_cfg.anonymize_default);
        assert_eq!(p_cfg.effective_env(ENV_ANONYMIZE), Some("1"));

        let p_env_off =
            EffectivePolicy::resolve(&cfg_on, &EnvSnapshot::from_pairs([(ENV_ANONYMIZE, "0")]))
                .unwrap();
        assert!(!p_env_off.anonymize_default);

        let p_env_on = EffectivePolicy::resolve(
            &AppConfig::default(),
            &EnvSnapshot::from_pairs([(ENV_ANONYMIZE, "true")]),
        )
        .unwrap();
        assert!(p_env_on.anonymize_default);
    }

    #[test]
    fn with_effective_policy_overrides_all_migrated_hot_path_readers_and_restores_on_exit() {
        let mut custom_cfg = AppConfig::default();
        custom_cfg.encryption = Some(EncryptionSection {
            at_rest: Some(true),
        });
        custom_cfg.security = Some(SecurityConfig {
            secret_screen_mode: Some(SecretScreenMode::Redact),
            ..SecurityConfig::default()
        });
        custom_cfg.permissions = Some(PermissionsConfig {
            mode: Some(PermissionsMode::Advisory),
            rules: Vec::new(),
        });
        custom_cfg.identity = Some(IdentityConfig {
            anonymize_default: true,
        });

        let custom_env = EnvSnapshot::from_pairs([
            (ENV_CID_ENFORCE, "1"),
            (ENV_HTTP_ATTESTED_IDENTITY, "enforce"),
            (ENV_REQUIRE_OWNED_ROWS, "1"),
            (ENV_STRICT_DECRYPT_READS, "1"),
            (ENV_UNSTAMPED_MUTATION, "refuse"),
            (ENV_REQUIRE_AGENT_ATTESTATION, "1"),
            (REQUIRE_WRITE_SIG_ENV, "0"),
            (REQUIRE_SIGNAL_SIG_ENV, "0"),
            (REQUIRE_TRANSITION_SIG_ENV, "0"),
            (REQUIRE_CHECKPOINT_SIG_ENV, "0"),
            (REQUIRE_SIG_ENV, "0"),
            (REQUIRE_NONCE_ENV, "0"),
            (REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, "0"),
            (FED_QUARANTINE_UNATTRIBUTED_ENV, "1"),
            (REQUIRE_POLICY_CURRENT_ENV, "0"),
            (REQUIRE_PEER_ENROLLMENT_ENV, "0"),
            (ALLOW_UNENROLLED_PEERS_ENV, "1"),
            (TRUST_BODY_AGENT_ID_ENV, "1"),
            (SYNC_TRUST_PEER_ENV, "1"),
            (FED_CERT_PEER_BINDING_ENV, "enforce"),
            (FED_REQUIRE_SERVER_VERIFY_ENV, "0"),
            (ENV_GOVERNANCE_FAIL_OPEN, "1"),
            (ENV_ALLOW_SCHEMA_AHEAD, "99"),
            (ENV_DB_SYNCHRONOUS, "EXTRA"),
            (ENV_MIGRATION_REQUIRE_CORE_TABLES, "1"),
            (REQUIRE_WITNESS_ENV, "1"),
            (REQUIRE_CAUSE_BINDING_ENV, "1"),
            (REQUIRE_ROLE_SEPARATION_ENV, "1"),
            (REQUIRE_ROLLBACK_CHECK_ENV, "1"),
            (REQUIRE_IDENTITY_LINEAGE_ENV, "1"),
            (REQUIRE_FORENSIC_SINK_ENV, "1"),
            (ENV_APPEND_ONLY, "1"),
            (ENV_AGE_PROJECTION_MODE, "deferred"),
            (ENV_LINEAGE_DAG, "1"),
            (ENV_CONSOLIDATE_TOMBSTONE_SOURCES, "1"),
            (ENV_COMPACTION_ENABLED, "1"),
            (ENV_ALLOW_LOOPBACK_WEBHOOKS, "1"),
            (ENV_ADMIN_AGENT_IDS, "alice,bob"),
        ]);
        let policy = EffectivePolicy::resolve(&custom_cfg, &custom_env).unwrap();

        with_effective_policy(Arc::clone(&policy), || {
            assert_eq!(
                crate::secret_screen::screen_mode(),
                SecretScreenMode::Redact
            );
            assert!(crate::encryption::encryption_enabled(None));
            assert_eq!(
                crate::identity::owner_stamp::mode(),
                UnstampedMutationMode::Refuse
            );
            assert!(crate::identity::attest::require_agent_attestation_for(
                WriteSurface::Mcp
            ));
            assert!(crate::identity::attest::global_strict_attestation_enabled());
            assert!(crate::config::cid_enforce_enabled());
            assert_eq!(
                crate::config::http_attested_identity_mode(),
                HttpIdentityMode::Enforce
            );
            assert_eq!(
                crate::config::active_permissions_mode(),
                PermissionsMode::Advisory
            );
            assert!(crate::identity::anonymize_default_enabled());
            assert!(crate::identity::require_owned_rows_enabled());
            assert!(crate::storage::strict_decrypt_reads_enabled());
            assert!(
                crate::storage::schema_guard::evaluate(99, 50, "sqlite", "mem").is_ok(),
                "schema_guard::evaluate must honour EffectivePolicy allow_schema_ahead"
            );
            assert!(
                crate::storage::schema_guard::live_write_verdict(99, 50, "sqlite").is_ok(),
                "schema_guard::live_write_verdict must honour EffectivePolicy allow_schema_ahead"
            );
            assert!(!crate::federation::signing::require_sig());
            assert!(!crate::federation::signing::require_nonce());
            assert!(!crate::federation::receive_auth::require_write_sig_enabled());
            assert!(!crate::federation::receive_auth::require_signal_sig_enabled());
            assert!(!crate::federation::receive_auth::require_transition_sig_enabled());
            assert!(!crate::federation::receive_auth::require_checkpoint_sig_enabled());
            assert!(!crate::federation::receive_auth::require_push_namespace_scope_enabled());
            assert!(crate::federation::receive_auth::quarantine_unattributed_enabled());
            assert!(!crate::federation::receive_auth::require_policy_current_enabled());
            assert!(!crate::handlers::federation_signing_check::require_peer_enrollment_enabled());
            assert!(crate::handlers::federation_signing_check::allow_unenrolled_peers_enabled());
            assert!(crate::federation::peer_attestation::trust_body_agent_id_bypass());
            assert!(crate::federation::peer_attestation::sync_trust_peer_bypass());
            assert_eq!(
                crate::tls::cert_peer_binding_mode(),
                CertPeerBindingMode::Enforce
            );
            assert!(!crate::tls::server_verify_required());
            assert!(!crate::tls::plaintext_peers_allowed());
            assert!(crate::daemon_runtime::governance_fail_open_on_error());
            assert_eq!(crate::storage::db_synchronous(), "EXTRA");
            assert!(crate::config::migration_require_core_tables());
            assert!(crate::governance::audit::require_witness_enabled());
            assert!(crate::governance::audit::require_cause_binding_enabled());
            assert!(crate::governance::audit::require_role_separation_enabled());
            assert!(crate::governance::audit::require_rollback_check_enabled());
            assert!(crate::identity::lineage::require_identity_lineage_enabled());
            assert!(crate::governance::audit::require_forensic_sink_enabled());
            assert!(crate::config::append_only_enabled());
            assert_eq!(
                crate::config::age_projection_mode(),
                AgeProjectionMode::Deferred
            );
            assert!(crate::config::lineage_dag_enabled());
            assert!(crate::config::consolidate_tombstone_sources_enabled());
            assert!(crate::config::compaction_enabled());
            assert!(crate::config::allow_loopback_webhooks());
            assert_eq!(
                crate::identity::admin_agent_ids(),
                vec!["alice".to_string(), "bob".to_string()]
            );
            assert_eq!(
                crate::daemon_runtime::resolve_admin_agent_ids(None),
                vec!["alice".to_string(), "bob".to_string()]
            );
        });

        // Nested override + panic unwind restores cleanly.
        let inner =
            EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::default()).unwrap();
        let panic_res = std::panic::catch_unwind(|| {
            with_effective_policy(policy, || {
                assert!(crate::config::cid_enforce_enabled());
                let _ = std::panic::catch_unwind(|| {
                    with_effective_policy(inner, || {
                        assert!(!crate::config::cid_enforce_enabled());
                        panic!("intentional unwind test");
                    });
                });
                // Outer override restored after inner panic!
                assert!(crate::config::cid_enforce_enabled());
                panic!("outer unwind test");
            });
        });
        assert!(panic_res.is_err());
        // Thread-local slot is completely clean after outer panic!
        assert!(THREAD_POLICY_OVERRIDE.with(|slot| slot.borrow().is_none()));
    }

    #[test]
    fn enterprise_federation_posture_evaluate_with_policy_returns_all_25_checks_pure() {
        let app_config = AppConfig::default();
        let std_policy = EffectivePolicy::resolve(&app_config, &EnvSnapshot::default()).unwrap();
        let checks = crate::daemon_runtime::enterprise_posture::evaluate_with_policy(
            &app_config,
            &std_policy,
        );
        assert_eq!(
            checks.len(),
            crate::enterprise_federation_posture::ENTERPRISE_FEDERATION_CHECK_COUNT
        );
        assert!(!checks[0].pass, "standard posture must fail check #1");

        let hard_policy = EffectivePolicy::resolve(
            &app_config,
            &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
        )
        .unwrap();
        let hard_checks = crate::daemon_runtime::enterprise_posture::evaluate_with_policy(
            &app_config,
            &hard_policy,
        );
        assert_eq!(
            hard_checks.len(),
            crate::enterprise_federation_posture::ENTERPRISE_FEDERATION_CHECK_COUNT
        );
        assert!(hard_checks[0].pass, "asi-hard must pass check #1");
        assert!(hard_checks[1].pass, "asi-hard pins must pass check #2");
    }

    #[test]
    fn resolve_for_doctor_stays_runnable_on_shape_and_quarantine_refusals() {
        // Case 1: shape=production + explicit AI_MEMORY_SECURITY_PROFILE=standard
        let prod_cfg = cfg_with_shape(DeploymentShape::Production);
        let std_env = EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "standard")]);
        let doc_prod = EffectivePolicy::resolve_for_doctor(&prod_cfg, &std_env)
            .expect("resolve_for_doctor must succeed on production+standard so doctor can report");
        assert_eq!(doc_prod.shape(), DeploymentShape::Production);
        assert_eq!(doc_prod.posture, SecurityPosture::Standard);
        assert!(!doc_prod.shape_report.posture_pinned);

        // Case 2: shape=federated / hive + AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED=0
        // Stage 1 must be atomic and MUST NOT pin asi-hard before rejecting quarantine=0,
        // otherwise Stage 2 would abort `ai-memory doctor` with a loosening refusal.
        for shape in [DeploymentShape::Federated, DeploymentShape::Hive] {
            let cfg = cfg_with_shape(shape);
            let bad_q = EnvSnapshot::from_pairs([(FED_QUARANTINE_UNATTRIBUTED_ENV, "0")]);
            let doc_policy = EffectivePolicy::resolve_for_doctor(&cfg, &bad_q).expect(
                "resolve_for_doctor must remain runnable under hardened shape + quarantine=0",
            );
            assert_eq!(doc_policy.shape(), shape);
            assert_eq!(doc_policy.posture, SecurityPosture::Standard);
            assert!(!doc_policy.shape_report.posture_pinned);
            assert!(!doc_policy.fed_quarantine_unattributed);
        }
    }

    #[test]
    fn non_utf8_security_profile_and_policy_gates_fail_closed() {
        // Non-UTF-8 AI_MEMORY_SECURITY_PROFILE refuses resolution fail-closed.
        let bad_profile = EnvSnapshot::default().with_non_utf8(ENV_SECURITY_PROFILE);
        let err = EffectivePolicy::resolve(&AppConfig::default(), &bad_profile)
            .expect_err("non-UTF-8 AI_MEMORY_SECURITY_PROFILE must fail closed")
            .to_string();
        assert!(
            err.contains(ENV_SECURITY_PROFILE) && err.contains("UTF-8"),
            "unexpected non-UTF-8 posture refusal: {err}"
        );

        // Non-UTF-8 ENV_UNSTAMPED_MUTATION & ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE
        // fail closed through EffectivePolicy.
        let bad_gates = EnvSnapshot::default()
            .with_non_utf8(ENV_UNSTAMPED_MUTATION)
            .with_non_utf8(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE);
        let policy = EffectivePolicy::resolve(&AppConfig::default(), &bad_gates).unwrap();
        assert!(policy.is_env_non_utf8(ENV_UNSTAMPED_MUTATION));
        assert!(policy.is_env_non_utf8(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE));
        with_effective_policy(policy, || {
            let stamp_err = crate::identity::owner_stamp::validate_boot_token()
                .expect_err("non-UTF-8 ENV_UNSTAMPED_MUTATION must fail closed")
                .to_string();
            assert!(
                stamp_err.contains(ENV_UNSTAMPED_MUTATION) && stamp_err.contains("UTF-8"),
                "{stamp_err}"
            );
            let ef_err =
                crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required()
                    .expect_err("non-UTF-8 ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE must fail closed")
                    .to_string();
            assert!(
                ef_err.contains(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE)
                    && ef_err.contains("UTF-8"),
                "{ef_err}"
            );
        });
    }

    #[test]
    fn retained_env_distinguishes_unset_retained_keys_from_unretained_keys() {
        let policy =
            EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::default()).unwrap();
        assert_eq!(
            policy.lookup_retained_env(REQUIRE_SIG_ENV),
            RetainedEnv::Unset
        );
        assert_eq!(
            policy.lookup_retained_env(REQUIRE_WITNESS_ENV),
            RetainedEnv::Unset
        );
        assert_eq!(
            policy.lookup_retained_env("AI_MEMORY_UNRETAINED_TEST_KEY_10749"),
            RetainedEnv::NotRetained
        );

        let present_policy = EffectivePolicy::resolve(
            &AppConfig::default(),
            &EnvSnapshot::from_pairs([(REQUIRE_SIG_ENV, "0"), (REQUIRE_WITNESS_ENV, "1")]),
        )
        .unwrap();
        assert_eq!(
            present_policy.lookup_retained_env(REQUIRE_SIG_ENV),
            RetainedEnv::Present("0")
        );
        assert_eq!(
            present_policy.lookup_retained_env(REQUIRE_WITNESS_ENV),
            RetainedEnv::Present("1")
        );

        // Under scoped standard policy, retained-and-unset keys honour the policy's
        // unset state (default-ON true for env_flag_default_on, false for env_flag_enabled),
        // while unretained keys fall through cleanly.
        with_effective_policy(Arc::clone(&policy), || {
            assert!(crate::federation::receive_auth::env_flag_default_on(
                REQUIRE_SIG_ENV
            ));
            assert!(!crate::governance::audit::env_flag_enabled(
                REQUIRE_WITNESS_ENV
            ));
            // Unretained key unset in process env uses each helper's normal default.
            assert!(crate::federation::receive_auth::env_flag_default_on(
                "AI_MEMORY_UNRETAINED_TEST_KEY_10749"
            ));
            assert!(!crate::governance::audit::env_flag_enabled(
                "AI_MEMORY_UNRETAINED_TEST_KEY_10749"
            ));
        });
        with_effective_policy(present_policy, || {
            assert!(!crate::federation::receive_auth::env_flag_default_on(
                REQUIRE_SIG_ENV
            ));
            assert!(crate::governance::audit::env_flag_enabled(
                REQUIRE_WITNESS_ENV
            ));
        });
    }

    #[test]
    fn install_global_is_first_writer_wins_in_isolated_process() {
        if crate::config::run_env_isolated_child_or_spawn(
            "effective_policy::tests::install_global_is_first_writer_wins_in_isolated_process",
        ) {
            return;
        }
        assert!(EffectivePolicy::installed().is_none());
        let first = EffectivePolicy::resolve(
            &AppConfig::default(),
            &EnvSnapshot::from_pairs([(ENV_SECURITY_PROFILE, "asi-hard")]),
        )
        .unwrap();
        let second =
            EffectivePolicy::resolve(&AppConfig::default(), &EnvSnapshot::default()).unwrap();
        assert!(EffectivePolicy::install_global(Arc::clone(&first)).is_ok());
        assert!(EffectivePolicy::install_global(second).is_err());
        let installed = EffectivePolicy::installed().expect("installed policy");
        assert_eq!(installed.posture, SecurityPosture::AsiHard);
        assert!(crate::security_profile::is_asi_hard());
    }
}

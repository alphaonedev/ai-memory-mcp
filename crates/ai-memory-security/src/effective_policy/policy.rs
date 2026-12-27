// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Boot-resolved [`EffectivePolicy`] struct, retained env allowlist, stage resolver,
//! and pure accessors.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;

use crate::agent_key_file::AGENT_API_KEY_FILE_ALLOW_LAX_PERMS_ENV;
use crate::config::shape::{
    DeploymentShape, ShapeBootReport, evaluate_boot, evaluate_quarantine_unattributed,
};
use crate::config::{
    AgeProjectionMode, AppConfig, ENV_AGE_PROJECTION_MODE, ENV_APPEND_ONLY, ENV_CID_ENFORCE,
    ENV_COMPACTION_ENABLED, ENV_CONSOLIDATE_TOMBSTONE_SOURCES, ENV_HTTP_ATTESTED_IDENTITY,
    ENV_LINEAGE_DAG, ENV_MIGRATION_REQUIRE_CORE_TABLES, ENV_PASSPHRASE_FILE_ALLOW_LAX_PERMS,
    ENV_SECRET_SCREEN_MODE, ENV_SSRF_GUARD_ALLOW_DNS_FAIL, HttpIdentityMode, PermissionsMode,
};
use crate::effective_policy::env_knobs::{
    ALLOW_UNENROLLED_PEERS_ENV, ENV_GOVERNANCE_FAIL_OPEN, FED_QUARANTINE_UNATTRIBUTED_ENV,
    FED_REQUIRE_SIGNAL_SIG_DEFAULT, FED_REQUIRE_WRITE_SIG_DEFAULT, PEER_ATTESTATION_ENV,
    REQUIRE_CHECKPOINT_SIG_ENV, REQUIRE_NONCE_ENV, REQUIRE_PEER_ENROLLMENT_ENV,
    REQUIRE_POLICY_CURRENT_ENV, REQUIRE_PUSH_NAMESPACE_SCOPE_ENV, REQUIRE_SIG_ENV,
    REQUIRE_SIGNAL_SIG_ENV, REQUIRE_TRANSITION_SIG_ENV, REQUIRE_WRITE_SIG_ENV, SYNC_TRUST_PEER_ENV,
    TRUST_BODY_AGENT_ID_ENV, TRUST_DOMAIN_ENV, allow_unenrolled_peers_value_enabled,
    flag_value_default_on, governance_fail_open_value_enabled, peer_enrollment_value_enabled,
    resolve_admin_agent_ids_from_raw, resolve_fed_sig_flag_value,
};
use crate::effective_policy::env_snapshot::EnvSnapshot;
use crate::effective_policy::synchronous_level::{
    ENV_DB_SYNCHRONOUS, ResolvedSynchronous, resolve_synchronous_value,
};
use crate::enterprise_federation_posture::{
    ENV_PG_AT_REST_ATTESTED, ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
};
use crate::governance::PermissionRule;
use crate::governance::audit::{
    REQUIRE_CAUSE_BINDING_ENV, REQUIRE_FORENSIC_SINK_ENV, REQUIRE_ROLE_SEPARATION_ENV,
    REQUIRE_ROLLBACK_CHECK_ENV, REQUIRE_WITNESS_ENV,
};
use crate::identity::attest::{
    ENV_REQUIRE_AGENT_ATTESTATION, WriteSurface, resolve_global_strict_attestation_with_config,
    resolve_require_agent_attestation_with_config,
};
use crate::identity::lineage::REQUIRE_IDENTITY_LINEAGE_ENV;
use crate::identity::owner_stamp::{ENV_UNSTAMPED_MUTATION, UnstampedMutationMode};
use crate::identity::{ENV_ANONYMIZE, ENV_REQUIRE_OWNED_ROWS};
use crate::models::vocab::{ENV_ALLOW_SCHEMA_AHEAD, ENV_STRICT_DECRYPT_READS};
use crate::mtls_agent_binding::MTLS_AGENT_BINDING_ENV;
use crate::runtime_context::RuntimeContext;
use crate::security_profile::{
    ENV_SECURITY_PROFILE, KNOBS, PinAction, PinReport, SecurityPosture, is_falsy, is_truthy,
    loosening_refusal,
};
use crate::store_url::STORE_URL_FILE_ALLOW_LAX_PERMS_ENV;
use crate::tls::{
    CertPeerBindingMode, FED_ALLOW_PLAINTEXT_PEERS_ENV, FED_CERT_PEER_BINDING_ENV,
    FED_REQUIRE_SERVER_VERIFY_ENV,
};
use ai_memory_core::validate::screen::SecretScreenMode;

pub(super) const ENV_ALLOW_LOOPBACK_WEBHOOKS: &str = "AI_MEMORY_ALLOW_LOOPBACK_WEBHOOKS";
pub(super) const ENV_ADMIN_AGENT_IDS: &str = "AI_MEMORY_ADMIN_AGENT_IDS";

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
    crate::identity::verify::REQUIRE_WRITE_V2_ENV,
    crate::signed_events::CHAIN_HASH_V1_COMPAT_ENV,
    ENV_PASSPHRASE_FILE_ALLOW_LAX_PERMS,
    crate::governance::capability::CAPABILITY_FILE_ALLOW_LAX_PERMS_ENV,
    crate::config::ENV_ALLOW_LINEAGE_REGRESSION,
    ENV_SSRF_GUARD_ALLOW_DNS_FAIL,
    "AI_MEMORY_FED_TRUST_BUNDLE_DIR",
    crate::tls::FED_CERT_PEER_BINDING_MAP_ENV,
    crate::swarm_guard::ENV_ENABLED,
    crate::swarm_guard::ENV_WINDOW_SECS,
    crate::swarm_guard::ENV_MAX_WRITES,
    crate::swarm_guard::ENV_MAX_RECALLS_PER_MEMORY,
    crate::swarm_guard::ENV_MAX_DISTINCT_READERS,
    crate::swarm_guard::ENV_MAX_CONTRADICTIONS,
    crate::swarm_guard::ENV_MAX_TOKENS,
    crate::swarm_guard::ENV_COOLDOWN_SECS,
    crate::swarm_guard::ENV_AUTO_RECORD_STOP,
    // `#10830` (`STD5-P2-10`, `STD5-P2-12`)
    crate::approvals::signed::APPROVAL_THRESHOLD_ENV,
    crate::config::ENV_REQUIRE_API_KEY,
    crate::egress::ENV_INFERENCE_EGRESS,
    crate::config::ENV_MAX_INFLIGHT_REQUESTS,
];

/// Three-way lookup outcome distinguishing an explicitly retained policy key
/// that was unset at boot from a key outside [`RETAINED_POLICY_ENV_KEYS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainedEnv<'a> {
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
    /// `#10830` (`STD5-P1-4`) — `true` only when `resolve_for_doctor` observed
    /// an unrecognised or non-UTF-8 `AI_MEMORY_SECURITY_PROFILE` token so
    /// `doctor --posture` renders `"unrecognised"` and exits `2`.
    pub profile_parse_invalid: bool,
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

    /// Doctor-mode policy resolution (`#10830` `STD5-P1-4`): non-failing on
    /// deployment-shape refusals, invalid/non-UTF-8 `AI_MEMORY_SECURITY_PROFILE`,
    /// and below-floor `asi-hard` knobs so `ai-memory doctor --posture` always
    /// renders all 25 rows and exits with its contracted code (`2`).
    ///
    /// # Errors
    /// Infallible in practice (signature kept `Result` for caller parity).
    pub fn resolve_for_doctor(app_config: &AppConfig, env: &EnvSnapshot) -> Result<Arc<Self>> {
        Self::resolve_inner(app_config, env, false)
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_inner(
        app_config: &AppConfig,
        env: &EnvSnapshot,
        enforce_shape: bool,
    ) -> Result<Arc<Self>> {
        let mut profile_parse_invalid = false;
        if env.is_non_utf8(ENV_SECURITY_PROFILE) {
            if enforce_shape {
                anyhow::bail!(
                    "{ENV_SECURITY_PROFILE} is not valid UTF-8 \
                     (expected \"standard\" or \"asi-hard\")"
                );
            }
            profile_parse_invalid = true;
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

        // Stage 2 — SecurityPosture (all KNOBS) -> fail-closed refusal or virtual overlay.
        let effective_profile_raw = env
            .get(ENV_SECURITY_PROFILE)
            .or_else(|| overlay.get(ENV_SECURITY_PROFILE).copied());
        let posture = match effective_profile_raw {
            Some(raw) => match SecurityPosture::parse(raw) {
                Ok(p) => p,
                Err(e) if enforce_shape => return Err(e),
                Err(_) => {
                    profile_parse_invalid = true;
                    SecurityPosture::Standard
                }
            },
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
                    Some(val) if enforce_shape => {
                        return Err(loosening_refusal(knob, val));
                    }
                    Some(_) => {
                        // Doctor mode (`STD5-P1-4`): keep raw below-floor value
                        // so `doctor --posture` renders Check #2 as FAIL.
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
        let cfg_require_attest = app_config
            .security
            .as_ref()
            .and_then(|s| s.require_agent_attestation);
        let require_agent_attestation_http_direct = resolve_require_agent_attestation_with_config(
            attest_raw,
            cfg_require_attest,
            WriteSurface::HttpDirect,
        );
        let require_agent_attestation_mcp = resolve_require_agent_attestation_with_config(
            attest_raw,
            cfg_require_attest,
            WriteSurface::Mcp,
        );
        let require_agent_attestation_cli = resolve_require_agent_attestation_with_config(
            attest_raw,
            cfg_require_attest,
            WriteSurface::Cli,
        );
        let global_strict_attestation =
            resolve_global_strict_attestation_with_config(attest_raw, cfg_require_attest);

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
        // `#10830` (`STD5-P1-5`) — under `asi-hard`, loopback webhooks are
        // unconditionally refused regardless of TOML or malformed env values.
        let allow_loopback_webhooks = if posture == SecurityPosture::AsiHard {
            false
        } else {
            match eff(ENV_ALLOW_LOOPBACK_WEBHOOKS) {
                Some(raw) => match raw.to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" | "on" => true,
                    "0" | "false" | "no" | "off" | "" => false,
                    _ => cfg_loopback,
                },
                None => cfg_loopback,
            }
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
            profile_parse_invalid,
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
    pub fn lookup_retained_env(&self, key: &str) -> RetainedEnv<'_> {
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
        let mut installed = false;
        let _ = RuntimeContext::global().policy.get_or_init(|| {
            installed = true;
            crate::validate::screen::install_policy_screen_mode(policy.secret_screen_mode);
            Arc::clone(&policy)
        });
        if installed { Ok(()) } else { Err(policy) }
    }

    /// Return the process-global installed policy, if boot installed one.
    #[must_use]
    pub fn installed() -> Option<Arc<Self>> {
        RuntimeContext::global().policy.get().cloned()
    }
}

/// #1730 (PE-2) / `#10749` Wave 4 — resolve whether governance outages fail
/// open, checking [`EffectivePolicy::with_current`] first and falling back to
/// `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR`. Shared by read and write
/// governance gates so their error posture stays identical cross-surface.
#[must_use]
pub fn governance_fail_open_on_error() -> bool {
    if let Some(fail_open) = EffectivePolicy::with_current(|p| p.governance_fail_open_on_error) {
        return fail_open;
    }
    std::env::var(crate::models::security_floor_flags::ENV_GOVERNANCE_FAIL_OPEN)
        .map(|v| crate::models::security_floor_flags::governance_fail_open_value_enabled(&v))
        .unwrap_or(false)
}

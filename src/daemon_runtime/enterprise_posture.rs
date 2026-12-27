// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L5b composite enterprise-federation boot-posture evaluator (#10749 Phase 3A).
//!
//! Collects live process, federation, handler, storage, PostgreSQL, and CLI
//! backup-signing posture checks and renders them against the pure L1 contract
//! types in [`crate::enterprise_federation_posture`]. Moving this composite
//! evaluator out of L1 `enterprise_federation_posture` severs every upward
//! `enterprise_federation_posture -> {cli, daemon_runtime, federation,
//! handlers, storage, store}` dependency without duplicating a single check or
//! changing any wire or environment contract.

use crate::config::AppConfig;
#[cfg(test)]
use crate::enterprise_federation_posture::all_pass;
use crate::enterprise_federation_posture::pg_data_tier;
pub(crate) use crate::enterprise_federation_posture::{
    ENTERPRISE_FEDERATION_CHECK_COUNT, ENV_PG_AT_REST_ATTESTED,
    ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE, LivePgDataTierObservation,
    MSG_UNSET_DEFAULTS_STRICT, POSTURE_ENTERPRISE_FEDERATION, PostureCheck, check,
    parse_enterprise_federation_posture_required, resolve_enterprise_federation_posture_required,
};
use crate::storage::SynchronousLevel;

/// #3199 — the backup-manifest-signing posture row (check #22) and its test.
mod backup_signing;
/// Core requirement checks (#1–#9 and #11–#15), split out under the 850-LOC ceiling.
mod checks_core;
mod outbound_scope; // #9996 — the outbound scope posture row (check #23) and its test.
/// #9954 — the peer server-cert pin-file posture row (check #10) and its tests.
mod peer_pins;
/// #9921 — live PostgreSQL 19.0 data-tier probe (check #25).
#[cfg(feature = "sal-postgres")]
pub mod pg_probe;
/// #10086 A-4 — the row-attestation trust-anchor posture row (check #24).
pub(crate) mod row_attest_anchor;
/// #10749 — read-only process/policy source selector for `evaluate_with_policy`.
mod source;
use source::PostureSource;
/// #3553 — the `PRAGMA synchronous` posture row (check #21) and its test.
mod synchronous;

#[cfg(feature = "sal-postgres")]
pub use pg_probe::probe_live_pg_data_tier;

/// #10121 — reuse the canonical hardened-posture test fixture in L1.
#[cfg(test)]
pub(crate) use crate::enterprise_federation_posture::hardened_env_fixture_tests;

/// Unit tests for controls #1–#18 and #20, split out under the 850-LOC ceiling.
#[cfg(test)]
mod tests_controls;

/// Unit tests for the boot gate and PostgreSQL compensating control, split out under the 850-LOC ceiling.
#[cfg(test)]
mod tests_pg_and_gate;

impl checks_core::CheckEnv for PostureSource<'_> {
    fn is_asi_hard(&self) -> bool {
        (*self).is_asi_hard()
    }
    fn resolved_security_profile_label(&self) -> &'static str {
        (*self).resolved_security_profile_label()
    }
    fn asi_hard_below_floor(&self) -> Vec<(&'static str, String, &'static str)> {
        (*self).asi_hard_below_floor()
    }
    fn env_var(&self, key: &str) -> Option<String> {
        (*self).env_var(key)
    }
    fn require_peer_enrollment(&self) -> bool {
        (*self).require_peer_enrollment()
    }
    fn allow_unenrolled_peers(&self) -> bool {
        (*self).allow_unenrolled_peers()
    }
    fn require_sig(&self) -> bool {
        (*self).require_sig()
    }
    fn require_nonce(&self) -> bool {
        (*self).require_nonce()
    }
    fn require_push_namespace_scope(&self) -> bool {
        (*self).require_push_namespace_scope()
    }
    fn permissions_mode(&self, app_config: &AppConfig) -> crate::config::PermissionsMode {
        (*self).permissions_mode(app_config)
    }
    fn governance_fail_open(&self) -> bool {
        (*self).governance_fail_open()
    }
    fn sync_trust_peer_bypass(&self) -> bool {
        (*self).sync_trust_peer_bypass()
    }
    fn trust_body_agent_id_bypass(&self) -> bool {
        (*self).trust_body_agent_id_bypass()
    }
    fn encryption_enabled(&self) -> bool {
        (*self).encryption_enabled()
    }
}

fn into_posture_check(row: checks_core::CheckRow) -> PostureCheck {
    PostureCheck {
        control: row.control,
        required: row.required,
        actual: row.actual,
        pass: row.pass,
        remediation: row.remediation,
    }
}

/// The RESOLVED security-posture token, for the #2923 pins-row `actual`.
fn resolved_security_profile_label() -> &'static str {
    match crate::security_profile::SecurityPosture::resolve() {
        Ok(posture) => posture.as_str(),
        Err(_) => "unrecognised",
    }
}

/// Evaluate the RESOLVED process configuration against the certified
/// enterprise-federation posture. Pure / read-only: mutates no env var,
/// touches no database.
#[must_use]
pub fn evaluate(app_config: &AppConfig) -> Vec<PostureCheck> {
    evaluate_with_live(app_config, None)
}

/// [`evaluate`] with an optional LIVE `PRAGMA synchronous` observation (#3553).
#[must_use]
pub fn evaluate_with_live(
    app_config: &AppConfig,
    live_synchronous: Option<SynchronousLevel>,
) -> Vec<PostureCheck> {
    evaluate_with_live_observations(app_config, live_synchronous, None)
}

/// Evaluate the certified enterprise-federation posture directly against a
/// pre-resolved [`crate::effective_policy::EffectivePolicy`] (#10749).
#[must_use]
pub fn evaluate_with_policy(
    app_config: &AppConfig,
    policy: &crate::effective_policy::EffectivePolicy,
) -> Vec<PostureCheck> {
    evaluate_with_policy_live_observations(app_config, policy, None, None)
}

/// [`evaluate_with_policy`] extended with optional live SQLite `PRAGMA synchronous`
/// and PostgreSQL data-tier observations.
#[must_use]
pub fn evaluate_with_policy_live_observations(
    app_config: &AppConfig,
    policy: &crate::effective_policy::EffectivePolicy,
    live_synchronous: Option<SynchronousLevel>,
    live_pg: Option<&LivePgDataTierObservation>,
) -> Vec<PostureCheck> {
    evaluate_with_source(
        app_config,
        PostureSource::Policy(policy),
        live_synchronous,
        live_pg,
        None,
    )
}

/// [`evaluate_with_live`] extended with an optional live PostgreSQL data-tier
/// observation (#9921) collected by `doctor --posture` when the resolved store
/// URL targets PostgreSQL.
#[must_use]
pub fn evaluate_with_live_observations(
    app_config: &AppConfig,
    live_synchronous: Option<SynchronousLevel>,
    live_pg: Option<&LivePgDataTierObservation>,
) -> Vec<PostureCheck> {
    evaluate_with_live_observations_and_store_url(app_config, live_synchronous, live_pg, None)
}

/// `#10830` (`STD5-P1-2`) — [`evaluate_with_live_observations`] with an
/// explicit CLI `--store-url` threaded into store URL resolution.
#[must_use]
pub fn evaluate_with_live_observations_and_store_url(
    app_config: &AppConfig,
    live_synchronous: Option<SynchronousLevel>,
    live_pg: Option<&LivePgDataTierObservation>,
    cli_store_url: Option<&str>,
) -> Vec<PostureCheck> {
    if let Some(policy) = crate::effective_policy::EffectivePolicy::current() {
        return evaluate_with_source(
            app_config,
            PostureSource::Policy(&policy),
            live_synchronous,
            live_pg,
            cli_store_url,
        );
    }
    evaluate_with_source(
        app_config,
        PostureSource::Process,
        live_synchronous,
        live_pg,
        cli_store_url,
    )
}

fn evaluate_with_source(
    app_config: &AppConfig,
    source: PostureSource<'_>,
    live_synchronous: Option<SynchronousLevel>,
    live_pg: Option<&LivePgDataTierObservation>,
    cli_store_url: Option<&str>,
) -> Vec<PostureCheck> {
    let mut out = Vec::with_capacity(ENTERPRISE_FEDERATION_CHECK_COUNT);
    let core = checks_core::evaluate_core_checks(
        app_config,
        &source,
        MSG_UNSET_DEFAULTS_STRICT,
        ENV_PG_AT_REST_ATTESTED,
        cli_store_url,
    );
    out.extend(core.rows_1_to_9.into_iter().map(into_posture_check));
    // ---- 10. AI_MEMORY_FED_PEER_FINGERPRINTS=<set> -----------------
    out.push(peer_pins::check_peer_fingerprints());
    out.extend(core.rows_11_to_15.into_iter().map(into_posture_check));
    let resolved_store_url = core.resolved_store_url;
    let backend_is_postgres = core.backend_is_postgres;

    // ---- 16. peer URLs https-only ------------------------------------
    // `#10830` (`STD5-P2-9`) — check BOTH `plaintext_peers_allowed()` and the
    // raw env token so setting `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS=1` FAILS
    // check #16 even though `#3705` hard-coded `plaintext_peers_allowed()` to
    // `false`.
    let plaintext_allowed = source.plaintext_peers_allowed();
    let plaintext_raw = source.env_var(crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV);
    let plaintext_env_truthy = plaintext_raw
        .as_deref()
        .is_some_and(crate::security_profile::is_truthy);
    out.push(check(
        &format!(
            "{} (https-only peers)",
            crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV
        ),
        "not truthy (the plaintext-peer refusal stays in force)",
        plaintext_raw.unwrap_or_else(|| "(unset)".to_string()),
        !plaintext_allowed && !plaintext_env_truthy,
        "unset AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS — same knob as the asi-hard pin above; \
         every non-loopback peer URL must be https://",
    ));

    // ---- 17. boot-refusal env armed (#2911 item 1) -------------------
    let (boot_gate_armed, boot_gate_actual) = match source.resolve_posture_required() {
        Ok(true) => (
            true,
            source
                .env_var(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE)
                .unwrap_or_else(|| "1".to_string()),
        ),
        Ok(false) => (
            false,
            source
                .env_var(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE)
                .unwrap_or_else(|| "(unset — boot gate inert)".to_string()),
        ),
        Err(err) => (false, format!("invalid ({err})")),
    };
    out.push(check(
        ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
        "truthy (boot-refusal gate armed so future posture drift cannot silently boot)",
        boot_gate_actual,
        boot_gate_armed,
        "set AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1",
    ));

    // ---- 18. AI_MEMORY_FED_REQUIRE_POLICY_CURRENT (#2911 item 2) ------
    out.push(check(
        crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV,
        "not explicitly disabled (detected-stale inbound policy_version refused)",
        source
            .env_var(crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV)
            .unwrap_or_else(|| MSG_UNSET_DEFAULTS_STRICT.to_string()),
        source.require_policy_current(),
        "unset AI_MEMORY_FED_REQUIRE_POLICY_CURRENT or set it to 1",
    ));

    // ---- 19. append-only audit spine armed (#2954 + #10830 STD5-P2-12) ---
    let append_only_resolved = source.append_only(app_config);
    let audit_signer_armed = crate::governance::audit::audit_key_is_installed() || {
        let agent_id = crate::identity::resolve_agent_id(None, None)
            .unwrap_or_else(|_| "ai-memory".to_string());
        crate::governance::audit::load_daemon_signing_key(&agent_id)
            .ok()
            .flatten()
            .is_some()
    };
    let witness_key_enrolled = crate::governance::audit::load_enrolled_witness_pubkey()
        .ok()
        .flatten()
        .is_some();
    let stopper_key_enrolled = crate::governance::audit::load_enrolled_stopper_pubkey()
        .ok()
        .flatten()
        .is_some();
    out.push(check(
        "append-only audit spine",
        "AI_MEMORY_APPEND_ONLY resolved true, daemon audit signing key installed or \
         loadable, AND witness + stopper verifying keys enrolled",
        format!(
            "append_only={append_only_resolved}; audit_signing_key={}; witness_key={}; stopper_key={}",
            if audit_signer_armed {
                "armed"
            } else {
                "absent"
            },
            if witness_key_enrolled {
                "enrolled"
            } else {
                "absent"
            },
            if stopper_key_enrolled {
                "enrolled"
            } else {
                "absent"
            }
        ),
        append_only_resolved && audit_signer_armed && witness_key_enrolled && stopper_key_enrolled,
        "set AI_MEMORY_APPEND_ONLY=1 (or [storage].append_only = true), provision the daemon \
         audit signing key (`ai-memory init`), AND enroll witness + stopper verifying keys \
         (AI_MEMORY_WITNESS_PUBKEY / witness.pub and AI_MEMORY_STOPPER_PUBKEY / stopper.pub)",
    ));

    // ---- 20. R40 escalate producer armable (#2991 + #10830 STD5-P2-10) ---
    let enrolled_key_count = crate::approvals::signed::enrolled_approver_keys().len();
    let threshold_raw = source.env_var(crate::approvals::signed::APPROVAL_THRESHOLD_ENV);
    let (quorum_pass, quorum_actual) =
        match crate::approvals::signed::parse_approval_threshold(threshold_raw.as_deref()) {
            Ok(threshold) => (
                enrolled_key_count >= threshold,
                format!("{enrolled_key_count} approver key(s) enrolled (threshold={threshold})"),
            ),
            Err(err) => (
                false,
                format!("{enrolled_key_count} approver key(s) enrolled; {err}"),
            ),
        };
    out.push(check(
        "R40 escalate producer",
        "enrolled approver key count >= AI_MEMORY_APPROVAL_THRESHOLD (valid >= 1) so the \
         wired L1-6 escalate producer routes to a SATISFIABLE signed-approval gate",
        quorum_actual,
        quorum_pass,
        "enroll at least AI_MEMORY_APPROVAL_THRESHOLD distinct approver keys (set \
         AI_MEMORY_OPERATOR_PUBKEY / operator.key.pub and/or AI_MEMORY_APPROVER_PUBKEYS) \
         and ensure AI_MEMORY_APPROVAL_THRESHOLD is unset or a valid integer >= 1",
    ));

    // ---- 21. PRAGMA synchronous durability posture (#3553) ------------
    out.push(source.check_synchronous(live_synchronous));
    // ---- 22. backup manifest signing (#3199; N/A on postgres) ----------
    out.push(backup_signing::check_backup_signing(backend_is_postgres));
    // ---- 23. federation outbound scope (#9996) -------------------------
    out.push(outbound_scope::check_outbound_scope());
    // ---- 24. row attestation trust anchor (#10086 A-4, S3-P0-4) --------
    out.push(row_attest_anchor::check_row_attest_anchor(
        backend_is_postgres,
        live_pg,
    ));
    // ---- 25. storage data tier (#9921) ---------------------------------
    out.push(pg_data_tier::check_data_tier(
        resolved_store_url.as_deref(),
        live_pg,
    ));

    debug_assert_eq!(
        out.len(),
        ENTERPRISE_FEDERATION_CHECK_COUNT,
        "evaluate() check count drifted from ENTERPRISE_FEDERATION_CHECK_COUNT"
    );

    out
}

/// Pre-runtime boot gate (§5.3 "validates and refuses to boot against").
///
/// # Errors
/// Returns an error if [`ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE`] holds an
/// unrecognised value (#8752), or an aggregated error naming EVERY failing
/// [`PostureCheck`].
pub fn enforce_at_boot_pre_runtime(app_config: &AppConfig) -> anyhow::Result<()> {
    enforce_at_boot_pre_runtime_with_cli(app_config, None, None)
}

/// `#10830` (`STD5-P1-2` + `STD5-P1-7` + `SRE-P1-3`) — pre-runtime boot gate
/// with CLI `--store-url` and `--mtls-allowlist` presence threaded from `main`,
/// running the live PostgreSQL posture probe when the resolved store targets
/// PostgreSQL.
///
/// # Errors
/// Returns an error on invalid posture toggle, missing `--mtls-allowlist` on
/// `serve`, or any failing [`PostureCheck`].
pub fn enforce_at_boot_pre_runtime_with_cli(
    app_config: &AppConfig,
    cli_store_url: Option<&str>,
    mtls_configured: Option<bool>,
) -> anyhow::Result<()> {
    if !resolve_enterprise_federation_posture_required()? {
        return Ok(());
    }
    let resolved_store_url = crate::store_url::resolve_store_url(cli_store_url)
        .ok()
        .flatten();
    #[cfg(feature = "sal-postgres")]
    let live_pg = resolved_store_url
        .as_deref()
        .filter(|u| crate::store_url::is_postgres_url(u))
        .map(probe_live_pg_data_tier);
    #[cfg(not(feature = "sal-postgres"))]
    let live_pg: Option<LivePgDataTierObservation> = {
        let _ = &resolved_store_url;
        None
    };

    let checks = evaluate_with_live_observations_and_store_url(
        app_config,
        None,
        live_pg.as_ref(),
        cli_store_url,
    );
    let mut failing: Vec<&PostureCheck> = checks.iter().filter(|c| !c.pass).collect();
    let mtls_missing_check = (mtls_configured == Some(false)).then(|| {
        check(
            "mTLS listener (--mtls-allowlist)",
            "configured on `serve` (mTLS peer authentication required in enterprise-federation)",
            "absent (--mtls-allowlist not passed)".to_string(),
            false,
            "pass `--mtls-allowlist <path>` to `ai-memory serve` alongside \
             AI_MEMORY_FED_CERT_PEER_BINDING_MAP (#10830 STD5-P1-7)",
        )
    });
    if let Some(ref c) = mtls_missing_check {
        failing.push(c);
    }
    if failing.is_empty() {
        return Ok(());
    }
    let mut msg = format!(
        "enterprise-federation certified posture (3x7 ruling §5.3, \
         docs/audit/3x7-v1-cutline-ruling-2026-08-01.md) refuses to boot — \
         {} required control(s) missing or below floor:\n",
        failing.len()
    );
    for c in &failing {
        msg.push_str(&format!(
            "  - {}: required {:?}, actual {:?}. Fix: {}\n",
            c.control, c.required, c.actual, c.remediation
        ));
    }
    msg.push_str(&format!(
        "Fix the control(s) above, then re-check with \
         `ai-memory doctor --posture {POSTURE_ENTERPRISE_FEDERATION}` — the diagnostic bypasses \
         this boot gate (#3003) so it renders the full report even while the gate is armed, \
         and exits 0 once every control passes (2 while any fails). To boot WITHOUT this cert \
         gate instead, unset {ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE}."
    ));
    anyhow::bail!(msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn env_lock() -> super::hardened_env_fixture_tests::EnvLockGuard<'static> {
        super::hardened_env_fixture_tests::EnvLockGuard::acquire()
    }

    /// Remove every posture variable under the env-lock proof `lock`.
    pub(super) fn clear_all(lock: &super::hardened_env_fixture_tests::EnvLockGuard<'_>) {
        super::hardened_env_fixture_tests::clear_posture_env(lock);
    }

    /// RAII guard mirroring `security_profile::tests::KnobsGuard`.
    pub(super) struct EnvGuard<'a>(
        pub(super) &'a super::hardened_env_fixture_tests::EnvLockGuard<'static>,
    );
    impl Drop for EnvGuard<'_> {
        fn drop(&mut self) {
            clear_all(self.0);
        }
    }

    pub(super) fn find<'a>(checks: &'a [PostureCheck], control_prefix: &str) -> &'a PostureCheck {
        checks
            .iter()
            .find(|c| c.control.starts_with(control_prefix))
            .unwrap_or_else(|| panic!("no check with control prefix {control_prefix:?}"))
    }

    /// #10121 — the certified posture env from the ONE fixture.
    pub(super) fn set_fully_hardened_env<'lock>(
        lock: &'lock super::hardened_env_fixture_tests::EnvLockGuard<'static>,
    ) -> super::hardened_env_fixture_tests::PostureEnv<'lock> {
        super::hardened_env_fixture_tests::PostureEnv::fully_hardened(lock)
    }
}

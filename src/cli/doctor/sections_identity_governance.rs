// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Identity and governance diagnostic probes for `ai-memory doctor`.

use super::probe::{
    DiagnosticProbe, ReportSection, SECTION_IDENTITY, Severity, append_note, severity_max,
    unresolved_fact,
};
use crate::db;
use std::path::Path;

/// Accumulator for the Identity doctor section.
pub(super) type IdentityAcc = (Vec<(String, String)>, Severity, Vec<String>);

/// Filesystem half of [`section_identity_3147`]: key-dir posture + daemon
/// pub/priv presence. Never generates a key and never rewrites modes.
pub(super) fn identity_keystore_facts(euid: u32) -> IdentityAcc {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut notes = Vec::new();
    match crate::identity::keypair::resolved_default_key_dir_path() {
        Ok(dir) => {
            facts.push(("key_dir".into(), dir.display().to_string()));
            identity_dir_mode_facts_with_euid(&dir, euid, &mut facts, &mut severity, &mut notes);
            identity_signing_facts(&dir, &mut facts, &mut severity, &mut notes);
        }
        Err(e) => {
            severity = severity_max(severity, Severity::Warning);
            facts.push(("key_dir".into(), unresolved_fact(&e)));
        }
    }
    (facts, severity, notes)
}

pub(super) fn identity_dir_mode_facts_with_euid(
    dir: &Path,
    euid: u32,
    facts: &mut Vec<(String, String)>,
    severity: &mut Severity,
    notes: &mut Vec<String>,
) {
    #[cfg(not(unix))]
    let _ = euid;
    if !dir.exists() {
        facts.push((
            crate::keys::roles::FIELD_KEY_DIR_MODE.into(),
            "missing (will be created 0700)".into(),
        ));
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        match std::fs::metadata(dir) {
            Ok(md) => {
                let mode = md.permissions().mode() & 0o7777;
                facts.push((
                    crate::keys::roles::FIELD_KEY_DIR_MODE.into(),
                    format!("{mode:o}"),
                ));
                let _ = &euid;
                let uid = md.uid();
                let owner = if uid == euid {
                    "self"
                } else if uid == 0 {
                    "root"
                } else {
                    "other"
                };
                facts.push(("key_dir_owner".into(), format!("{owner} (uid {uid})")));
                if mode & 0o022 != 0 {
                    *severity = severity_max(*severity, Severity::Critical);
                    notes.push(format!(
                        "key directory is group- or world-writable (mode {mode:o}); \
                         another local UID can swap daemon.priv. Restore with: \
                         chmod 0700 {} (#3198)",
                        dir.display()
                    ));
                }
                if !crate::identity::keypair::key_dir_owner_ok(uid, euid) {
                    *severity = severity_max(*severity, Severity::Critical);
                    notes.push(format!(
                        "key directory is owned by uid {uid}, not this process \
                         (euid {euid}) or root. Restore with: chown {euid} {} \
                         && chmod 0700 {} (#3198)",
                        dir.display(),
                        dir.display()
                    ));
                }
            }
            Err(e) => {
                *severity = severity_max(*severity, Severity::Warning);
                facts.push(("key_dir_stat".into(), format!("failed: {e}")));
            }
        }
    }
}

pub(super) fn identity_signing_facts(
    dir: &Path,
    facts: &mut Vec<(String, String)>,
    severity: &mut Severity,
    notes: &mut Vec<String>,
) {
    let label = crate::identity::keypair::DAEMON_KEYPAIR_LABEL;
    let pub_exists = dir.join(format!("{label}.pub")).exists();
    let priv_exists = dir.join(format!("{label}.priv")).exists();
    facts.push((
        "daemon_pub".into(),
        if pub_exists { "present" } else { "absent" }.into(),
    ));
    facts.push((
        "daemon_priv".into(),
        if priv_exists { "present" } else { "absent" }.into(),
    ));
    let signing = match (pub_exists, priv_exists) {
        (true, true) => "ready",
        (false, true) => "priv-only (public half re-derivable on next boot)",
        (true, false) => {
            *severity = severity_max(*severity, Severity::Warning);
            notes.push(
                "daemon.pub exists but daemon.priv does not — this process can \
                 verify but can NEVER sign. Restore daemon.priv from backup, or \
                 remove daemon.pub to accept a fresh identity (#3147)."
                    .into(),
            );
            "public-only (cannot sign)"
        }
        (false, false) => "none (first boot will generate)",
    };
    facts.push(("daemon_signing".into(), signing.into()));
}

/// #3434 — report the CALLER id this process would sign as, and whether
/// a key for THAT id is enrolled. Distinct from the daemon.* inventory:
/// `load_daemon_signing_key(resolved_agent_id)` is what actually signs
/// (`#3354`). A key dir that holds `daemon.priv` while the CLI resolves
/// `host:<hostname>` is UNSIGNED, not "ready".
pub(super) fn identity_caller_signing_facts(
    explicit: Option<&str>,
    facts: &mut Vec<(String, String)>,
    severity: &mut Severity,
    notes: &mut Vec<String>,
    key_dir: Option<&Path>,
) {
    let caller = match crate::identity::resolve_agent_id(explicit, None) {
        Ok(id) => id,
        Err(e) => {
            *severity = severity_max(*severity, Severity::Warning);
            facts.push(("caller_agent_id".into(), unresolved_fact(&e)));
            facts.push(("signing".into(), "UNSIGNED — caller id unresolved".into()));
            return;
        }
    };
    facts.push(("caller_agent_id".into(), caller.clone()));
    let dir = match key_dir {
        Some(p) => p.to_path_buf(),
        None => match crate::identity::keypair::resolved_default_key_dir_path() {
            Ok(d) => d,
            Err(e) => {
                *severity = severity_max(*severity, Severity::Warning);
                facts.push((
                    "signing".into(),
                    format!("UNSIGNED — no key for {caller}; key dir unresolved: {e:#}"),
                ));
                notes.push(format!(
                    "no signing key for {caller}; run `ai-memory keygen --agent-id {caller}` (#3434)"
                ));
                return;
            }
        },
    };
    let priv_exists = dir.join(format!("{caller}.priv")).exists();
    let pub_exists = dir.join(format!("{caller}.pub")).exists();
    let signing = match (pub_exists, priv_exists) {
        (_, true) => format!("ready ({caller})"),
        (true, false) => {
            *severity = severity_max(*severity, Severity::Warning);
            notes.push(format!(
                "{caller}.pub exists but {caller}.priv does not — this process can \
                 verify as {caller} but can NEVER sign. Restore the private half, \
                 or run `ai-memory keygen --agent-id {caller}` (#3434)."
            ));
            format!("UNSIGNED — no private key for {caller}")
        }
        (false, false) => {
            *severity = severity_max(*severity, Severity::Warning);
            notes.push(format!(
                "no signing key for {caller}; run `ai-memory keygen --agent-id {caller}` \
                 (#3434 / #3354)"
            ));
            format!("UNSIGNED — no key for {caller}")
        }
    };
    facts.push(("signing".into(), signing));
}

/// #9947 — single-source-of-truth header-trust boot-gate check for `doctor`.
/// Delegates directly to [`crate::handlers::admin_role::admin_header_trust_boot_refusal`]
/// so `doctor` and `serve` boot can never disagree on permitted topologies.
pub(super) fn identity_admin_header_trust_refusal_9947(
    posture_engaged: bool,
    header_trust_enabled: bool,
    mtls_allowlist_len: usize,
    mode: crate::config::HttpIdentityMode,
    enrolled: usize,
) -> Option<String> {
    crate::handlers::admin_role::admin_header_trust_boot_refusal(
        crate::handlers::admin_role::AdminHeaderTrustBootInputs {
            posture_engaged,
            header_trust_enabled,
            mtls_allowlist_len,
            attested_identity_enforced: mode == crate::config::HttpIdentityMode::Enforce,
            agent_api_key_count: enrolled,
        },
    )
}

/// #3147 / #3155 / #3434 — Identity section. Read-only: never generates a
/// key, never rewrites modes. Surfaces the daemon keypair half-state, the
/// #3198 key-dir posture, the CALLER id this process would sign as
/// (#3434 / #3354), and whether `HTTP_REQUIRE_ATTESTED_IDENTITY=enforce`
/// is inert with zero enrolled keys.
pub(super) fn section_identity_3147_with_euid(
    conn: Option<&rusqlite::Connection>,
    db_path: &Path,
    caller_agent_id: Option<&str>,
    euid: u32,
) -> ReportSection {
    let (mut facts, mut severity, mut notes) = identity_keystore_facts(euid);
    identity_caller_signing_facts(caller_agent_id, &mut facts, &mut severity, &mut notes, None);
    let inventory = crate::identity::keypair::resolved_default_key_dir_path().and_then(|dir| {
        crate::cli::keys::inventory(db_path, None, &dir, false, false, caller_agent_id)
    });
    match inventory {
        Ok(inventory) => {
            facts.push((
                "orphan_key_files".into(),
                inventory.orphan_files.len().to_string(),
            ));
            facts.push((
                "key_symlinks_skipped".into(),
                inventory.skipped_symlinks.len().to_string(),
            ));
            facts.push((
                "enrolled_public_keys".into(),
                inventory.enrolled_public_keys.len().to_string(),
            ));
            if !inventory.enrolled_public_keys.is_empty() {
                notes.push(format!(
                    "enrolled public keys — peer/guardian verification material, not pruned: {}",
                    inventory.enrolled_public_keys.join(", ")
                ));
            }
            if !inventory.orphan_files.is_empty() {
                severity = severity_max(severity, Severity::Warning);
                notes.push(format!("key files name no registered agent: {}; review with `ai-memory keys prune --dry-run` using the same --db or store URL and key directory", inventory.orphan_files.join(", ")));
            }
        }
        Err(e) => {
            severity = severity_max(severity, Severity::Warning);
            facts.push(("orphan_key_files".into(), "unknown".into()));
            facts.push(("enrolled_public_keys".into(), "unknown".into()));
            notes.push(format!("key registry inspection failed: {e:#}"));
        }
    }
    let mode = crate::config::http_attested_identity_mode();
    facts.push(("http_identity_mode".into(), mode.as_str().into()));
    let enrolled = conn.map_or(0, |c| {
        db::list_agent_api_keys(c)
            .map(|rows| rows.len())
            .unwrap_or(0)
    });
    facts.push(("enrolled_api_keys".into(), enrolled.to_string()));

    // v1.0.0 #3418 — say WHERE that count came from, and how long a revoked
    // key stays live.
    //
    // The count above is read from the local sqlite `conn`. On a postgres data
    // tier the enrolled keys live in postgres, so reporting a confident `0`
    // here is not merely incomplete — it is WRONG, and it is wrong in the
    // reassuring direction (an operator reads "no keys enrolled, gate inert"
    // for a tier that may have hundreds). Doctor reports the provenance and
    // WARNs rather than answering for a backend it did not read.
    let configured_pg = crate::store_url::resolve_store_url(None)
        .ok()
        .flatten()
        .is_some_and(|u| crate::store_url::is_postgres_url(&u));
    if configured_pg {
        facts.push((
            "enrolled_api_keys_source".into(),
            "local sqlite — NOT the configured postgres tier".into(),
        ));
        severity = severity_max(severity, Severity::Warning);
        notes.push(
            "a postgres store-url is configured, so `enrolled_api_keys` above counts the \
             LOCAL sqlite file and not the tier the daemon actually serves; run \
             `ai-memory agents bind-api-key --store-url <url>` to enroll there and read \
             the daemon's own boot line for its enrolled count (#3418)"
                .to_string(),
        );
    } else {
        facts.push(("enrolled_api_keys_source".into(), "local sqlite".into()));
    }

    let refresh = crate::handlers::identity_binding::resolve_agent_key_refresh_interval();
    facts.push((
        "agent_key_refresh".into(),
        match refresh {
            Some(d) => format!("{}s", d.as_secs()),
            None => "disabled (restart required)".into(),
        },
    ));
    if refresh.is_none() && enrolled > 0 {
        // Enrolled keys + no refresh = a revocation that never takes effect
        // until someone restarts the daemon. That is a credential control the
        // operator believes they have.
        severity = severity_max(severity, Severity::Warning);
        notes.push(crate::handlers::identity_binding::refresh_posture_note(
            None,
        ));
    }

    if let Some(reason) =
        crate::handlers::identity_binding::inert_enforce_boot_reason(mode, enrolled)
    {
        severity = severity_max(severity, Severity::Warning);
        facts.push(("inert_enforce".into(), "yes".into()));
        notes.push(reason);
    } else {
        facts.push(("inert_enforce".into(), "no".into()));
    }

    // #9947: route doctor's identity section through the exact same pure
    // `admin_header_trust_boot_refusal` predicate that `serve` boot enforces
    // (zero duplicated boolean logic; keeps `ef_checks=25`). `doctor` inspects
    // env + store without `serve`'s `--mtls-allowlist` flag, so `mtls_allowlist_len`
    // is `0` here (fail-closed unless posture is off, header trust is off, or
    // `HTTP_REQUIRE_ATTESTED_IDENTITY=enforce`).
    let posture_engaged = crate::security_profile::is_asi_hard()
        || crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required()
            .unwrap_or(true);
    let header_trust_enabled = crate::handlers::admin_role::admin_header_trust_enabled();
    if let Some(reason) = identity_admin_header_trust_refusal_9947(
        posture_engaged,
        header_trust_enabled,
        0,
        mode,
        enrolled,
    ) {
        severity = severity_max(severity, Severity::Warning);
        facts.push(("admin_header_trust_boot_gate".into(), "refuse".into()));
        notes.push(reason);
    } else {
        facts.push(("admin_header_trust_boot_gate".into(), "permit".into()));
    }
    ReportSection {
        name: SECTION_IDENTITY.into(),
        severity,
        facts,
        note: if notes.is_empty() {
            None
        } else {
            Some(notes.join("; "))
        },
    }
}

pub(super) fn section_governance(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    // v0.7.0 K3 — surface the active permissions.mode + per-mode
    // decision counts so operators can verify the gate is wired and
    // observe drift between advertised and enforced policy.
    let mode = crate::config::active_permissions_mode();
    facts.push(("permissions_mode".into(), mode.as_str().to_string()));
    let counts = crate::config::permissions_decision_counts();
    facts.push(("decisions::enforce".into(), counts.enforce.to_string()));
    facts.push(("decisions::advisory".into(), counts.advisory.to_string()));
    facts.push(("decisions::off".into(), counts.off.to_string()));

    // v0.9.0 G10.1 (#1827) — capability-token posture: master switch +
    // issuer-allowlist size, so an operator can see at a glance whether
    // the macaroon grant layer is live and how many issuers can mint.
    let cap = crate::config::active_capability_config();
    facts.push(("capabilities_enabled".into(), cap.enabled.to_string()));
    facts.push(("capability_issuers".into(), cap.issuer_count().to_string()));

    // #4715 — surface a coverage read fault instead of reporting 0/0.
    // The fault is reported as `unreadable`, never a healthy-looking 0 (ERRORS-19).
    let coverage = match db::doctor_governance_coverage(conn) {
        Ok(c) => Some(c),
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("governance_coverage_error".into(), format!("{e:#}")));
            append_note(
                &mut note,
                "the namespace governance coverage could not be read (#4715)",
            );
            None
        }
    };
    let count_fact = |n: Option<usize>| {
        n.map_or_else(
            || super::over_depth_4715::UNREADABLE.to_string(),
            |n| n.to_string(),
        )
    };
    facts.push((
        "namespaces_with_policy".into(),
        count_fact(coverage.map(|c| c.0)),
    ));
    facts.push((
        "namespaces_without_policy".into(),
        count_fact(coverage.map(|c| c.1)),
    ));
    let without = coverage.map_or(0, |c| c.1);

    // v1.0.0 fail-open remediation — the OPT-IN strict admission posture
    // (`AI_MEMORY_PERMISSIONS_REQUIRE_GOVERNED_NAMESPACE`). Reported right
    // beside `namespaces_without_policy` because the two together ARE the
    // blast radius: with the posture engaged under `mode = enforce`, a
    // `store`/`delete`/`promote` into any of those namespaces is refused.
    // Default OFF; flipping that default is deferred to #3125.
    let strict_admission = crate::governance::require_governed_namespace();
    facts.push((
        "require_governed_namespace".into(),
        strict_admission.to_string(),
    ));
    if strict_admission && mode == crate::config::PermissionsMode::Enforce && without > 0 {
        if !matches!(severity, Severity::Critical) {
            severity = Severity::Warning;
        }
        append_note(
            &mut note,
            &format!(
                "strict admission posture is engaged under mode=enforce and {without} namespace(s) \
                 resolve no governance policy — writes into them are refused. Declare a \
                 substrate-wide default on the '*' namespace, or unset \
                 {}.",
                crate::governance::ENV_REQUIRE_GOVERNED_NAMESPACE,
            ),
        );
    }

    // #4715 — a read fault is a Critical finding, never an empty histogram.
    let dist = match db::doctor_governance_depth_distribution(conn) {
        Ok(d) => Some(d),
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("inheritance_depth_error".into(), format!("{e:#}")));
            append_note(
                &mut note,
                "the namespace inheritance depth histogram could not be read (#4715)",
            );
            None
        }
    };
    super::over_depth_4715::apply(
        db::doctor_over_depth_chains(conn),
        &mut facts,
        &mut severity,
        &mut note,
    );
    let depth_summary = dist.map(|dist| {
        dist.iter()
            .enumerate()
            .filter(|(_, n)| **n > 0)
            .map(|(d, n)| format!("d{d}={n}"))
            .collect::<Vec<_>>()
            .join(",")
    });
    facts.push((
        "inheritance_depth".into(),
        match depth_summary {
            None => super::over_depth_4715::UNREADABLE.into(),
            Some(summary) if summary.is_empty() => "empty".into(),
            Some(summary) => summary,
        },
    ));

    match db::doctor_oldest_pending_age_secs(conn) {
        Ok(Some(age)) => {
            facts.push(("oldest_pending_age_secs".into(), age.to_string()));
            if age > crate::SECS_PER_DAY {
                severity = Severity::Critical;
                // Fable HIGH (#3133): compose, do not overwrite the
                // strict-admission warning that may already occupy `note`.
                append_note(
                    &mut note,
                    &format!(
                        "oldest pending action is {age}s old (>{} threshold = 24h)",
                        crate::SECS_PER_DAY,
                    ),
                );
            }
        }
        Ok(None) => {
            facts.push(("oldest_pending_age_secs".into(), "queue_empty".into()));
        }
        Err(e) => {
            facts.push(("pending_query_error".into(), e.to_string()));
        }
    }

    let pending_count = db::count_pending_actions_by_status(conn, "pending").unwrap_or(0);
    facts.push(("pending_actions_total".into(), pending_count.to_string()));

    // #4345 — `approved` rows with no execution marker: an approval whose
    // effect cannot be proven landed (legacy rows, failed local executes).
    match crate::storage::count_approved_without_effect_marker(conn) {
        Ok(n) => {
            facts.push(("approved_without_marker".into(), n.to_string()));
            if let Some(warn) = crate::cli::doctor_effect_marker_4345::warning_note(n) {
                if severity == Severity::Info {
                    severity = Severity::Warning;
                }
                append_note(&mut note, &warn);
            }
        }
        Err(e) => facts.push(("approved_without_marker_error".into(), e.to_string())),
    }

    // v1.0.0 #3430 — the REAL agent-action rule posture. `enabled = 1`
    // is NOT the enforcement state: once an operator pubkey is resolved
    // the L1-6 load gate silently drops every enabled row that is not
    // operator-signed, or whose signature no longer verifies over the
    // row's canonical bytes (the `install-defaults` raw-UPDATE shape,
    // which left the documented seed ceremony with four rules reported
    // active and enforcing nothing). Doctor reports what the ENGINE
    // does, derived from the same predicate.
    let operator_pubkey = crate::governance::rules_store::resolve_operator_pubkey();
    facts.push((
        "l1_6_attest_active".into(),
        operator_pubkey.is_some().to_string(),
    ));
    match crate::governance::rules_store::list(conn) {
        Ok(rules) => {
            let enabled: Vec<_> = rules.iter().filter(|r| r.enabled).collect();
            let inert: Vec<String> = enabled
                .iter()
                .filter_map(|r| {
                    let state = crate::governance::rules_store::enforcement_state(
                        r,
                        operator_pubkey.as_ref(),
                    );
                    (!state.is_enforced()).then(|| format!("{}({})", r.id, state.as_str()))
                })
                .collect();
            facts.push(("rules_total".into(), rules.len().to_string()));
            facts.push(("rules_enabled".into(), enabled.len().to_string()));
            facts.push((
                "rules_enforced".into(),
                (enabled.len() - inert.len()).to_string(),
            ));
            if inert.is_empty() {
                facts.push(("rules_enabled_but_inert".into(), "none".into()));
            } else {
                facts.push(("rules_enabled_but_inert".into(), inert.join(",")));
                if !matches!(severity, Severity::Critical) {
                    severity = Severity::Warning;
                }
                append_note(
                    &mut note,
                    &format!(
                        "{} agent-action rule(s) are enabled but the L1-6 load gate DROPS them \
                         — they enforce nothing ({}). Re-sign with \
                         `ai-memory rules sign-seed --key <path>` (or re-run \
                         `ai-memory governance install-defaults`, which now re-signs the \
                         post-state) using the key whose public half this node resolves.",
                        inert.len(),
                        inert.join(", "),
                    ),
                );
            }
        }
        Err(e) => {
            facts.push(("rules_query_error".into(), e.to_string()));
        }
    }

    // v0.9.0 §25.3 S4 (F-41, #1853) — surface the monotonic policy
    // version + the ADVISORY digest-reconciliation check. A drift (live
    // enabled-rule digest != the digest committed by the last signed
    // `governance.policy_version_advanced` event) means a rule was
    // mutated outside the signed path. In v0.9 this is advisory ONLY —
    // it is reported here but never fails the daemon; fail-closed refusal
    // is the v1.0 cross-node gate.
    if let Ok(pv) = crate::governance::policy_version::current_policy_version(conn) {
        facts.push(("policy_version_seq".into(), pv.seq.to_string()));
        facts.push(("policy_digest".into(), pv.digest_hex()));
    }
    match crate::governance::policy_version::verify_policy_digest_advisory(conn) {
        Ok(true) => {
            facts.push(("policy_digest_reconciled".into(), "true".into()));
        }
        Ok(false) => {
            facts.push(("policy_digest_reconciled".into(), "false (advisory)".into()));
            if !matches!(severity, Severity::Critical) {
                severity = Severity::Warning;
            }
            append_note(
                &mut note,
                "governance policy digest drifted from the last signed policy \
                 advance (advisory in v0.9; a rule was likely mutated outside the \
                 signed path)",
            );
        }
        Err(_) => {}
    }

    ReportSection {
        name: "Governance".into(),
        severity,
        facts,
        note,
    }
}

/// Probe for [`section_identity_3147_with_euid`].
pub(super) struct IdentityProbe<'a> {
    pub(super) conn: Option<&'a rusqlite::Connection>,
    pub(super) db_path: &'a Path,
    pub(super) caller_agent_id: Option<&'a str>,
    pub(super) euid: u32,
}

impl DiagnosticProbe for IdentityProbe<'_> {
    fn name(&self) -> &'static str {
        SECTION_IDENTITY
    }

    fn run(&self) -> ReportSection {
        section_identity_3147_with_euid(self.conn, self.db_path, self.caller_agent_id, self.euid)
    }
}

/// Probe for [`section_governance`].
pub(super) struct GovernanceProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for GovernanceProbe<'_> {
    fn name(&self) -> &'static str {
        "Governance"
    }

    fn run(&self) -> ReportSection {
        section_governance(self.0)
    }
}

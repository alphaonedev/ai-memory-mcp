// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 §5.3 — the certified ENTERPRISE-FEDERATION posture.
//!
//! Ruling: `docs/audit/3x7-v1-cutline-ruling-2026-08-01.md` §5.3
//! "Required enterprise posture (concrete, machine-checked)":
//!
//! > Ship as a checked-in profile the daemon **validates and refuses to
//! > boot against**, with a boot banner echoing the *effective* posture.
//! > Prose checklists are unfalsifiable; a non-zero exit is falsifiable.
//!
//! and §5.4(2): "`ai-memory doctor --posture enterprise-federation` —
//! exits non-zero on any deviation of the running process."
//!
//! This module is the SINGLE SOURCE OF TRUTH both consumers share:
//!
//! - `ai-memory doctor --posture enterprise-federation`
//!   ([`crate::cli::doctor::run_posture`]) calls [`evaluate`] read-only
//!   and renders PASS/FAIL per requirement with exact remediation.
//! - The opt-in boot-refusing gate ([`enforce_at_boot_pre_runtime`]),
//!   consulted from the binary's synchronous pre-runtime `fn main()`
//!   phase (the same #1889/#2386 contract as
//!   [`crate::security_profile::enforce_at_boot_pre_runtime`]), refuses
//!   to boot when [`evaluate`] reports ANY failing control.
//!
//! ## NO NEW KNOB-LIST SSOT
//!
//! The certified posture is the UNION of:
//!
//! 1. The existing 32-knob `asi-hard` hardened set
//!    ([`crate::security_profile::KNOBS`], reused via
//!    [`crate::security_profile::is_asi_hard`] +
//!    [`crate::security_profile::asi_hard_below_floor`] — no knob name
//!    or floor value is re-declared here).
//! 2. A SMALL set of federation-certification-specific additions that
//!    are NOT part of the generic `asi-hard` set. Most are named by the
//!    §5.3 ruling (peer enrollment / per-message sig / nonce /
//!    push-namespace-scope / governance permissions mode / governance
//!    fail-open / trust domain / peer fingerprints / peer attestation
//!    JSON+glob shape / the two "must be UNSET" federation trust
//!    bypasses / at-rest encryption). THREE are BEYOND-RULING additions,
//!    not from the ruling: from #2911 items 1-2, the
//!    stale-governance-policy refusal (FED-RQ-03, check #18) and the
//!    boot-refusal env itself (check #17 — so `doctor --posture` cannot
//!    PASS a deployment whose daemon would not refuse boot on later
//!    drift); and from #2954, the append-only-audit-spine-armed pairing
//!    (check #19 — append-only spine ON *and* the daemon audit signing
//!    key armed, so a federation newer-wins supersede leaf is SIGNED, not
//!    unsigned theater). Every env-var-name literal below is a named
//!    `ENV_*` const imported from its ONE existing declaration site —
//!    none are redeclared here.
//!
//! ## Ruling-vs-code reconciliation (quoted, so the drift is auditable)
//!
//! The ruling's §5.3 code block writes two knob names that do not exist
//! anywhere in `src/` verbatim; both are reconciled here to the real
//! SSOT rather than invented as new dead env vars:
//!
//! - `AI_MEMORY_FED_PERMISSIONS_MODE=enforce` — no `AI_MEMORY_FED_*`
//!   permissions-mode knob exists. The real K3/K9 governance gate is
//!   `AI_MEMORY_PERMISSIONS_MODE` (`ARCHITECTURE_REFERENCE.md` env-table row #10,
//!   `crate::config::AppConfig::effective_permissions_mode`), which
//!   this module checks resolves to [`crate::config::PermissionsMode::Enforce`].
//! - `AI_MEMORY_FED_GOVERNANCE_FAIL_OPEN_ON_ERROR=0` — no `FED_`-prefixed
//!   variant exists. The real knob is
//!   `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` (env-table row #39,
//!   [`crate::daemon_runtime::governance_fail_open_on_error`]), checked
//!   here directly.
//!
//! And the inverse direction, recorded here so the ruling-vs-code delta
//! stays auditable BOTH ways: checks #17 (boot-refusal env
//! self-attestation) and #18 (`AI_MEMORY_FED_REQUIRE_POLICY_CURRENT`
//! not explicitly falsy) appear in NO §5.3 ruling code block — they are
//! BEYOND-RULING additions from #2911 items 1-2 (cert §2 doctor-caveat
//! remediation), not reconciliations of anything the ruling wrote.
//!
//! A third reconciliation, on the `**` allow-all-glob check (§5.3's "no
//! peer scope's `allowed_namespaces` contains a bare `**` allow-all
//! glob"): the check below matches ONLY the literal string `"**"`,
//! mirroring `crate::federation::peer_attestation`'s own `glob_match`,
//! for which a bare `"**"` is the SOLE unconditional match-any-namespace
//! token (#1902 — a bare `*` matches exactly one top-level segment, NOT
//! "everything", to avoid silently widening a `["*"]` allowlist to the
//! whole tree). A scoped pattern like `"team-x/**"` PASSES this check —
//! it is a deliberate, prefix-CONFINED allow-all under `team-x/`, not
//! the substrate-wide allow-all `§5.3` forbids, so flagging it would be
//! a false positive against a legitimate per-team wildcard scope.

use crate::config::AppConfig;
#[cfg(test)]
use crate::federation::peer_attestation::PEER_ATTESTATION_ENV;
// The house truthy/falsy grammar (`1`/`true`/`yes`/`on` vs `0`/`false`/`no`/`off`,
// case-insensitive, trimmed), shared crate-wide (#3200, #2967, #8752); this module
// keeps no private copy.
use crate::security_profile::{is_falsy, is_truthy};
use crate::storage::SynchronousLevel;

/// Core requirement checks (#1–#9 and #11–#15), split out under the 850-LOC ceiling.
mod checks_core;

/// #3553 — the `PRAGMA synchronous` posture row (check #21) and its test.
mod synchronous;

/// #3199 — the backup-manifest-signing posture row (check #22) and its test.
mod backup_signing;
mod outbound_scope; // #9996 — the outbound scope posture row (check #23) and its test.

/// #9954 — the peer server-cert pin-file posture row (check #10) and its tests.
mod peer_pins;

/// #10086 A-4 — the row-attestation trust-anchor posture row (check #24).
mod row_attest_anchor;

/// #10749 — read-only process/policy source selector for `evaluate_with_policy`.
mod source;
use source::PostureSource;

/// #9921 — the storage data-tier posture row (check #25).
pub mod pg_data_tier;
pub use pg_data_tier::{CONTROL_DATA_TIER, LivePgDataTierObservation};

/// #10121 — the one hardened-posture test fixture.
#[cfg(test)]
pub(crate) mod hardened_env_fixture_tests;

/// Unit tests for controls #1–#18 and #20, split out under the 850-LOC ceiling.
#[cfg(test)]
mod tests_controls;

/// Unit tests for the boot gate and PostgreSQL compensating control, split out under the 850-LOC ceiling.
#[cfg(test)]
mod tests_pg_and_gate;

/// The one certified posture name this module (and `doctor --posture`)
/// recognises. Additional certified postures would each get their own
/// name here — deliberately not a free-form string so a typo in
/// `--posture` is a loud "unknown posture" refusal, not a silent no-op.
pub const POSTURE_ENTERPRISE_FEDERATION: &str = "enterprise-federation";

/// Opt-in boot-refusing gate (§5.3 "validates and refuses to boot
/// against"). Default `false` — byte-identical legacy boot for every
/// deployment that has not opted into enterprise-federation
/// certification. Mirrors the truthy grammar + `AI_MEMORY_REQUIRE_*`
/// naming convention of the existing K2-style require-mode gates
/// (`AI_MEMORY_REQUIRE_WITNESS`, `AI_MEMORY_REQUIRE_ROLLBACK_CHECK`, …).
pub const ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE: &str =
    "AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE";

/// #3061 — operator attestation that the postgres data volume / tablespace
/// is encrypted at rest. This is the OPERATOR-VOUCHED half of the
/// backend-aware at-rest control (check #15) on a `postgres://` backend: the
/// TLS `sslmode=verify-full` half is machine-checked from the DSN; THIS half
/// cannot be mechanically verified (a daemon cannot prove its underlying block
/// device is LUKS/dm-crypt/cloud-volume/TDE-encrypted), so it is recorded
/// verbatim in the posture output as an operator vouch, NOT as machine-proven
/// encryption. See the cert doc's control #15 labeling
/// (`docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md`). Reuses the
/// house truthy grammar ([`is_truthy`]). sqlite/sqlcipher keeps its
/// byte-identical structural predicate (this const is unread on that leg).
pub const ENV_PG_AT_REST_ATTESTED: &str = "AI_MEMORY_PG_AT_REST_ATTESTED";

/// Number of [`PostureCheck`]s [`evaluate`] returns. Pinned so a
/// dropped or added check is a loud test failure rather than a silent
/// `doctor --posture` shape change (#2911). #2954 raised it 18 → 19 (the
/// append-only-audit-spine-armed pairing, check #19) — a DELIBERATE, ratified
/// re-cert, not a silent drift. #2991 raised it 19 → 20 (check #20: the R40
/// escalate producer is armable — approver keys enrolled — so the wired L1-6
/// producer routes to a SATISFIABLE signed-approval gate). #3553 raised it
/// 20 → 21 (check #21: the SQLite `PRAGMA synchronous` durability posture —
/// standard §0.1 / §5 make the attached `doctor --posture` output the
/// `synchronous=FULL` attestation, and until this row nothing in the report
/// NAMED the level or the durability class it buys). #3199 raised it
/// 21 → 22 (check #22: backup manifests verify against the operator key).
/// #9996 raised it 22 → 23 (check #23: every peer has a narrowed outbound scope).
/// #10086 raised it 23 → 24 (check #24: row attestation trust anchor).
/// #9921 raised it 24 → 25 (check #25: storage data tier — sqlite N/A or live
/// postgres `sslmode=verify-full` + `sslrootcert` + `vector` & `age` extensions).
pub const ENTERPRISE_FEDERATION_CHECK_COUNT: usize = 25;

/// `tracing` target for the §5.3 boot-banner rows
/// (`daemon_runtime::run`, the B2 fix — see module docs). Hoisted to a
/// named const (pm-v3.1 hardcoded-literal-duplication gate: the target
/// string is used at 3 call sites — one per PASS row, FAIL row, and the
/// closing ENGAGED summary) so the banner and any future consumer (e.g.
/// a `RUST_LOG` filter target) share one spelling.
pub const TRACING_TARGET: &str = "security.posture.enterprise_federation";

/// One §5.3 requirement's evaluated outcome.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PostureCheck {
    /// Short stable identifier for the control (also the doctor report
    /// line label).
    pub control: String,
    /// The required value/state per §5.3.
    pub required: String,
    /// The RESOLVED value/state observed in THIS process.
    pub actual: String,
    /// Whether `actual` satisfies `required`.
    pub pass: bool,
    /// Exact remediation — what to change to clear a FAIL. Empty on a
    /// PASS.
    pub remediation: String,
}

pub(crate) mod facts;

/// Shared "actual" rendering for an unset default-ON `AI_MEMORY_FED_REQUIRE_*`
/// env (checks #3-#6) — hoisted to a named const per the pm-v3.1
/// hardcoded-literal-duplication gate (repeated on >= 3 production sites).
const MSG_UNSET_DEFAULTS_STRICT: &str = "(unset — defaults strict)";

fn check(
    control: &str,
    required: &str,
    actual: String,
    pass: bool,
    remediation: &str,
) -> PostureCheck {
    PostureCheck {
        control: control.to_string(),
        required: required.to_string(),
        actual,
        pass,
        remediation: if pass {
            String::new()
        } else {
            remediation.to_string()
        },
    }
}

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
///
/// Reuses [`crate::security_profile::SecurityPosture`] rather than
/// re-deriving a name from the raw env value. An UNRECOGNISED token is
/// a `resolve()` error (fail-loud at boot) which
/// [`crate::security_profile::is_asi_hard`] reads as NOT hardened, so it
/// renders as `unrecognised` — the row must never name a posture the
/// process does not actually have.
fn resolved_security_profile_label() -> &'static str {
    match crate::security_profile::SecurityPosture::resolve() {
        Ok(posture) => posture.as_str(),
        Err(_) => "unrecognised",
    }
}

/// Evaluate the RESOLVED process configuration against the certified
/// enterprise-federation posture. Pure / read-only: mutates no env var,
/// touches no database. Safe to call from any live process (the
/// `doctor` CLI, a running daemon's boot gate, or a test).
///
/// #3553 — the `PRAGMA synchronous` row (check #21) is rendered from the
/// resolver alone here; a caller that HAS a connection (the `doctor` CLI)
/// hands its own live observation to [`evaluate_with_live`] instead, so the
/// row can corroborate the resolved level against what a connection this
/// binary opened actually answers.
#[must_use]
pub fn evaluate(app_config: &AppConfig) -> Vec<PostureCheck> {
    evaluate_with_live(app_config, None)
}

/// [`evaluate`] with an optional LIVE `PRAGMA synchronous` observation
/// (#3553) taken by the caller on a connection THIS binary opened. `None`
/// means "not observed" (the boot gate has no connection; `doctor --posture`
/// could not open the store) and the row says so rather than inventing a
/// green. Still touches no database itself.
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
    )
}

/// [`evaluate_with_live`] extended with an optional live PostgreSQL data-tier
/// observation (#9921) collected by `doctor --posture` when the resolved store
/// URL targets PostgreSQL. Still touches no database itself.
#[must_use]
pub fn evaluate_with_live_observations(
    app_config: &AppConfig,
    live_synchronous: Option<SynchronousLevel>,
    live_pg: Option<&LivePgDataTierObservation>,
) -> Vec<PostureCheck> {
    if let Some(policy) = crate::effective_policy::EffectivePolicy::current() {
        return evaluate_with_policy_live_observations(
            app_config,
            &policy,
            live_synchronous,
            live_pg,
        );
    }
    evaluate_with_source(
        app_config,
        PostureSource::Process,
        live_synchronous,
        live_pg,
    )
}

fn evaluate_with_source(
    app_config: &AppConfig,
    source: PostureSource<'_>,
    live_synchronous: Option<SynchronousLevel>,
    live_pg: Option<&LivePgDataTierObservation>,
) -> Vec<PostureCheck> {
    let mut out = Vec::with_capacity(ENTERPRISE_FEDERATION_CHECK_COUNT);
    let core = checks_core::evaluate_core_checks(
        app_config,
        &source,
        MSG_UNSET_DEFAULTS_STRICT,
        ENV_PG_AT_REST_ATTESTED,
    );
    out.extend(core.rows_1_to_9.into_iter().map(into_posture_check));
    // ---- 10. AI_MEMORY_FED_PEER_FINGERPRINTS=<set> -----------------
    out.push(peer_pins::check_peer_fingerprints());
    out.extend(core.rows_11_to_15.into_iter().map(into_posture_check));
    let resolved_store_url = core.resolved_store_url;
    let backend_is_postgres = core.backend_is_postgres;

    // ---- 16. peer URLs https-only ------------------------------------
    // Same underlying knob as one of the 27 asi-hard pins (#154) —
    // named separately here because §5.3 calls it out as its own
    // enumerated requirement ("peer URLs: https:// only").
    let plaintext_allowed = source.plaintext_peers_allowed();
    out.push(check(
        &format!(
            "{} (https-only peers)",
            crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV
        ),
        "not truthy (the plaintext-peer refusal stays in force)",
        source
            .env_var(crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV)
            .unwrap_or_else(|| "(unset)".to_string()),
        !plaintext_allowed,
        "unset AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS — same knob as the asi-hard pin above; \
         every non-loopback peer URL must be https://",
    ));

    // ---- 17. boot-refusal env armed (#2911 item 1) -------------------
    // Appended (not inserted) so existing check numbers 1-16 stay
    // stable for the cert doc + #2911 item 3 (check #10 pin-file parse).
    // `evaluate` previously never read this knob, so `doctor --posture`
    // could PASS a process whose daemon would NOT refuse boot on later
    // drift (`enforce_at_boot_pre_runtime` returns Ok when unset).
    // Reuses the real tri-state resolver (#8752) so an unrecognised token
    // (e.g. `enforce`, `required`) renders as FAIL with the exact refusal reason
    // instead of looking like an inert unset gate.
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
    // FED-RQ-03 stale-governance-policy refusal. Default-ON via
    // `env_flag_default_on`. #3168 now ALSO pins this into
    // `security_profile::KNOBS` (plain `asi-hard` refuses `=0` at boot);
    // this row remains so a certified doctor run still names the live
    // reader even when the operator is not on `asi-hard` (check #17
    // then refuses `=0` independently). The identifier is the live
    // `REQUIRE_POLICY_CURRENT_ENV` (`AI_MEMORY_FED_REQUIRE_POLICY_CURRENT`).
    out.push(check(
        crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV,
        "not explicitly disabled (detected-stale inbound policy_version refused)",
        source
            .env_var(crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV)
            .unwrap_or_else(|| MSG_UNSET_DEFAULTS_STRICT.to_string()),
        source.require_policy_current(),
        "unset AI_MEMORY_FED_REQUIRE_POLICY_CURRENT or set it to 1",
    ));

    // ---- 19. append-only audit spine armed (#2954) -----------------
    // The federation newer-wins overwrite (`insert_if_newer` /
    // `apply_remote_memory`) appends an identity-only SUPERSEDE leaf ONLY when
    // the append-only spine is ON, and that leaf is tamper-EVIDENT only when the
    // daemon audit signing key is installed to SIGN it. The certified posture
    // therefore requires BOTH — an unsigned leaf is theater (the #2954 reviewer
    // killer objection). Both halves are CONFIG/DISK-resolvable, which is
    // load-bearing: this module's boot gate runs in `fn main()` BEFORE
    // `set_append_only` and `audit::init` (src/main.rs), so it reads the RESOLVED
    // storage flag (env > `[storage]` > compiled, the same value boot will seed)
    // and probes the daemon signing key the same way `init_forensic_audit` will
    // (an already-installed process key OR a loadable key file). A doctor run
    // (post-init) also PASSes via the installed-key arm.
    let append_only_resolved = source.append_only(app_config);
    let audit_signer_armed = crate::governance::audit::audit_key_is_installed() || {
        let agent_id = crate::identity::resolve_agent_id(None, None)
            .unwrap_or_else(|_| "ai-memory".to_string());
        crate::governance::audit::load_daemon_signing_key(&agent_id)
            .ok()
            .flatten()
            .is_some()
    };
    out.push(check(
        "append-only audit spine",
        "append-only spine ON (AI_MEMORY_APPEND_ONLY / [storage].append_only) AND the daemon \
         audit signing key armed (federation supersede leaves are SIGNED, not unsigned)",
        format!(
            "append_only={append_only_resolved}; audit_signing_key={}",
            if audit_signer_armed {
                "armed"
            } else {
                "absent"
            }
        ),
        append_only_resolved && audit_signer_armed,
        "set AI_MEMORY_APPEND_ONLY=1 (or [storage].append_only = true) AND provision the daemon \
         audit signing key (see `governance::audit::load_daemon_signing_key`) so the append-only \
         federation supersede leaves are signed",
    ));

    // ---- 20. R40 escalate producer armable (#2991) -----------------
    // The L1-6 pre-write `Decision::Escalate` producer
    // (`daemon_runtime::install_governance_pre_write_hook`) routes an escalated
    // write to the signed-approval gate as a `requires_signed_approval`
    // pending — BUT with a keyless FAIL-CLOSED guardrail: when no approver keys
    // are enrolled it keeps hard-blocking rather than parking a forever-un-
    // approvable pending (the availability trap). The certified posture
    // therefore requires enrolled approver keys so the wired producer routes to
    // a SATISFIABLE gate: an escalated write can actually be approved (m-of-n
    // signed quorum) instead of being permanently blocked. This is the
    // positive counterpart of the guardrail and the doctor-visible assertion
    // that the producer is wired to a live gate. Reuses the SAME resolver the
    // producer + every approve funnel consult (`enrolled_approver_keys` —
    // AI_MEMORY_OPERATOR_PUBKEY / on-disk operator key + AI_MEMORY_APPROVER_PUBKEYS),
    // so a green row proves the exact keys the runtime gate will verify against.
    let enrolled_key_count = crate::approvals::signed::enrolled_approver_keys().len();
    out.push(check(
        "R40 escalate producer",
        "approver keys enrolled so the wired L1-6 escalate producer routes to a SATISFIABLE \
         signed-approval gate (AI_MEMORY_OPERATOR_PUBKEY / AI_MEMORY_APPROVER_PUBKEYS)",
        format!("{enrolled_key_count} approver key(s) enrolled"),
        enrolled_key_count > 0,
        "enroll at least one approver key (set AI_MEMORY_OPERATOR_PUBKEY or provision the \
         on-disk operator.key.pub, and/or AI_MEMORY_APPROVER_PUBKEYS) so an escalated write \
         can be approved rather than blocked by the keyless fail-closed guardrail",
    ));

    // ---- 21. PRAGMA synchronous durability posture (#3553) ------------
    // The row builder lives in `synchronous.rs` (submodule-over-bump); the
    // rationale and the wording contract are documented there.
    out.push(source.check_synchronous(live_synchronous));

    // ---- 22. backup manifest signing (#3199; N/A on postgres) ----------
    out.push(backup_signing::check_backup_signing(backend_is_postgres));
    // ---- 23. federation outbound scope (#9996) -------------------------
    out.push(outbound_scope::check_outbound_scope());
    // ---- 24. row attestation trust anchor (#10086 A-4) -----------------
    out.push(row_attest_anchor::check_row_attest_anchor());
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

/// `true` iff every [`PostureCheck`] in `checks` passed.
#[must_use]
pub fn all_pass(checks: &[PostureCheck]) -> bool {
    checks.iter().all(|c| c.pass)
}

/// Parse the tri-state [`ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE`] opt-in
/// gate (#8752):
/// - `None` (unset) or an exact falsy token (`0`, `false`, `no`, `off`,
///   case-insensitive, trimmed) -> `Ok(false)` (boot gate disarmed);
/// - an exact truthy token (`1`, `true`, `yes`, `on`, case-insensitive,
///   trimmed) -> `Ok(true)` (boot gate armed);
/// - any other value (e.g. `""`, `"enforce"`, `"required"`, `"enabled"`,
///   typos) -> `Err(...)` (fail-closed boot refusal naming the variable,
///   the rejected value, and the accepted tokens).
///
/// # Errors
/// Returns an error when `raw` is `Some(v)` and `v` is neither a recognised
/// truthy nor falsy token.
pub fn parse_enterprise_federation_posture_required(raw: Option<&str>) -> anyhow::Result<bool> {
    let Some(raw) = raw else {
        return Ok(false);
    };
    if is_truthy(raw) {
        return Ok(true);
    }
    if is_falsy(raw) {
        return Ok(false);
    }
    anyhow::bail!(
        "unrecognised {ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE} value {raw:?} \
         (expected a truthy token: \"1\", \"true\", \"yes\", \"on\" to arm the \
         enterprise-federation boot gate, or a falsy token: \"0\", \"false\", \"no\", \
         \"off\" / unset to disarm it)"
    );
}

/// Resolve [`ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE`] from the process
/// environment using [`parse_enterprise_federation_posture_required`] (#8752).
///
/// # Errors
/// Propagates the parse error for any unrecognised or non-UTF-8 token
/// (fail-closed).
pub fn resolve_enterprise_federation_posture_required() -> anyhow::Result<bool> {
    if let Some(res) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        PostureSource::Policy(p).resolve_posture_required()
    }) {
        return res;
    }
    match std::env::var(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE) {
        Ok(raw) => parse_enterprise_federation_posture_required(Some(&raw)),
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!(
            "{ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE} is not valid UTF-8 \
             (expected a truthy token: \"1\", \"true\", \"yes\", \"on\" to arm the \
             enterprise-federation boot gate, or a falsy token: \"0\", \"false\", \"no\", \
             \"off\" / unset to disarm it)"
        ),
    }
}

/// `true` when the operator has opted into the boot-refusing
/// enterprise-federation posture gate — or set an unrecognised non-falsy
/// value (fail-closed; boot paths call
/// [`resolve_enterprise_federation_posture_required`] to refuse startup
/// explicitly).
#[must_use]
pub fn enterprise_federation_posture_required() -> bool {
    resolve_enterprise_federation_posture_required().unwrap_or(true)
}

/// Pre-runtime boot gate (§5.3 "validates and refuses to boot
/// against"). No-op (`Ok(())`, byte-identical legacy boot) when
/// [`ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE`] is unset or an exact falsy
/// token; fails closed on any unrecognised token (#8752).
///
/// MUST be called from the SAME synchronous, still-single-threaded
/// pre-runtime phase of the binary's `fn main()` as
/// `security_profile::enforce_at_boot_pre_runtime` (#1889/#2386) —
/// AFTER it, so the asi-hard pins it may have applied are already
/// reflected in the environment this function reads. This function
/// itself only READS the environment ([`evaluate`] is pure); it never
/// calls `std::env::set_var`, so — unlike `security_profile`'s pin step
/// — it would in fact be safe to call from async context too, but is
/// kept in the pre-runtime phase for a single boot-refusal call site.
///
/// # Errors
/// Returns an error if [`ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE`] holds an
/// unrecognised value (#8752), or an aggregated error naming EVERY failing
/// [`PostureCheck`] (not merely the first) — an operator standing up a
/// certified deployment gets the complete remediation list in one refusal
/// instead of a fix-one-fail-again loop.
pub fn enforce_at_boot_pre_runtime(app_config: &AppConfig) -> anyhow::Result<()> {
    if !resolve_enterprise_federation_posture_required()? {
        return Ok(());
    }
    let checks = evaluate(app_config);
    let failing: Vec<&PostureCheck> = checks.iter().filter(|c| !c.pass).collect();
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

    /// RAII guard mirroring `security_profile::tests::KnobsGuard` — a
    /// mid-test panic still restores the baseline for whatever `--lib`
    /// test runs next in the same process. It holds the env-lock proof it
    /// clears under (#10124 N1), so it cannot exist without the lock.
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

    /// #10121 — the certified posture env from the ONE fixture
    /// (`hardened_env_fixture_tests::PostureEnv`); restores the env on drop.
    pub(super) fn set_fully_hardened_env<'lock>(
        lock: &'lock super::hardened_env_fixture_tests::EnvLockGuard<'static>,
    ) -> super::hardened_env_fixture_tests::PostureEnv<'lock> {
        super::hardened_env_fixture_tests::PostureEnv::fully_hardened(lock)
    }

    // Alias so the const import above stays readable without a `use`
    // that would collide with the module's own `TRUST_DOMAIN_ENV`
    // re-export ambiguity across `crate::federation::identity::trust_bundle`.
    use crate::federation::identity::trust_bundle::TRUST_DOMAIN_ENV as TRUST_DOMAIN_ENV_FOR_TEST;

    #[test]
    fn trust_domain_unset_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::trust_domain_unset_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::remove_var(TRUST_DOMAIN_ENV_FOR_TEST);
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, TRUST_DOMAIN_ENV_FOR_TEST);
        assert!(!c.pass);
    }

    #[test]
    fn audit_signing_disarmed_fails_check_19() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::audit_signing_disarmed_fails_check_19",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        // Arm the append-only spine but deliberately DO NOT install a daemon
        // audit key (never call set_fully_hardened_env, which would), and point
        // the key dir at an EMPTY temp dir so `load_daemon_signing_key` finds no
        // key on disk either — the leaf would store UNSIGNED, so check #19 FAILs.
        let empty_key_dir = tempfile::tempdir().expect("empty key dir");
        unsafe {
            std::env::set_var(crate::config::ENV_APPEND_ONLY, "1");
            std::env::set_var(crate::identity::keypair::KEY_DIR_ENV, empty_key_dir.path());
        }
        assert!(
            !crate::governance::audit::audit_key_is_installed(),
            "precondition: no process audit key installed in this child"
        );

        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, "append-only audit spine");
        assert!(
            !c.pass,
            "check #19 must FAIL when the audit signing key is disarmed: {c:?}"
        );
        assert!(
            c.actual.contains("append_only=true") && c.actual.contains("audit_signing_key=absent"),
            "actual must show the spine armed but the signer absent: {:?}",
            c.actual
        );
        assert!(!all_pass(&checks));

        unsafe {
            std::env::remove_var(crate::identity::keypair::KEY_DIR_ENV);
        }
    }
}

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

use crate::config::{AppConfig, PermissionsMode};
use crate::federation::peer_attestation::{PEER_ATTESTATION_ENV, PeerScope};
// The house truthy/falsy grammar (`1`/`true`/`yes`/`on` vs `0`/`false`/`no`/`off`,
// case-insensitive, trimmed), shared crate-wide (#3200, #2967, #8752); this module
// keeps no private copy.
use crate::security_profile::{is_falsy, is_truthy};
use std::collections::HashMap;

/// #3553 — the `PRAGMA synchronous` posture row (check #21) and its test.
mod synchronous;

/// #3199 — the backup-manifest-signing posture row (check #22) and its test.
mod backup_signing;
mod outbound_scope; // #9996 — the outbound scope posture row (check #23) and its test.

/// #9954 — the peer server-cert pin-file posture row (check #10) and its tests.
mod peer_pins;

/// #10086 A-4 — the row-attestation trust-anchor posture row (check #24).
mod row_attest_anchor;

/// #9921 — the storage data-tier posture row (check #25).
pub mod pg_data_tier;
pub use pg_data_tier::{CONTROL_DATA_TIER, LivePgDataTierObservation};

/// #10121 — the one hardened-posture test fixture.
#[cfg(test)]
pub(crate) mod hardened_env_fixture_tests;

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

/// #3061 — best-effort machine check that a `postgres://` DSN pins libpq's
/// strictest TLS mode, `sslmode=verify-full` (full server-cert chain AND
/// hostname verification). This is the MACHINE-CHECKED half of the
/// compensating pg at-rest control (check #15 on a postgres backend); the
/// at-rest confidentiality half is operator-vouched (see
/// [`ENV_PG_AT_REST_ATTESTED`]).
///
/// Only the URL-form DSN reaches here ([`crate::store_url::is_postgres_url`]
/// gates on the `postgres://`/`postgresql://` scheme), so the parameters live
/// in the URL query string. libpq resolves a repeated key to its LAST
/// occurrence, so this mirrors that precedence and fails closed on a
/// malformed / absent query (returns `false`), never opening the control.
fn dsn_pins_sslmode_verify_full(dsn: &str) -> bool {
    // #3705 / #4434 — the verdict the connect funnel enforces
    // (`transit_encryption::dsn_floor_verdict`: the options the driver PARSES,
    // not the DSN text), so the check and the enforcement cannot disagree.
    crate::transit_encryption::dsn_pins_sslmode_verify_full(dsn)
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
    live_synchronous: Option<crate::storage::SynchronousLevel>,
) -> Vec<PostureCheck> {
    evaluate_with_live_observations(app_config, live_synchronous, None)
}

/// Internal read-only source selector allowing [`evaluate_with_live_observations`]
/// (unseeded process fallback) and [`evaluate_with_policy_live_observations`]
/// (`EffectivePolicy`) to share a single 25-check implementation with zero drift.
#[derive(Clone, Copy)]
enum PostureSource<'a> {
    Process,
    Policy(&'a crate::effective_policy::EffectivePolicy),
}

impl PostureSource<'_> {
    fn is_asi_hard(self) -> bool {
        match self {
            Self::Process => crate::security_profile::is_asi_hard(),
            Self::Policy(p) => p.posture == crate::security_profile::SecurityPosture::AsiHard,
        }
    }

    fn resolved_security_profile_label(self) -> &'static str {
        match self {
            Self::Process => resolved_security_profile_label(),
            Self::Policy(p) => p.posture.as_str(),
        }
    }

    fn asi_hard_below_floor(self) -> Vec<(&'static str, String, &'static str)> {
        match self {
            Self::Process => crate::security_profile::asi_hard_below_floor(),
            Self::Policy(p) => crate::security_profile::asi_hard_below_floor_with(|k| {
                p.effective_env(k).map(str::to_owned)
            }),
        }
    }

    fn env_var(self, key: &str) -> Option<String> {
        match self {
            Self::Process => std::env::var(key).ok(),
            Self::Policy(p) => p.effective_env(key).map(str::to_owned),
        }
    }

    fn require_peer_enrollment(self) -> bool {
        match self {
            Self::Process => {
                crate::handlers::federation_signing_check::require_peer_enrollment_enabled()
            }
            Self::Policy(p) => p.fed_require_peer_enrollment,
        }
    }

    fn allow_unenrolled_peers(self) -> bool {
        match self {
            Self::Process => {
                crate::handlers::federation_signing_check::allow_unenrolled_peers_enabled()
            }
            Self::Policy(p) => p.fed_allow_unenrolled_peers,
        }
    }

    fn require_sig(self) -> bool {
        match self {
            Self::Process => crate::federation::signing::require_sig(),
            Self::Policy(p) => p.fed_require_sig,
        }
    }

    fn require_nonce(self) -> bool {
        match self {
            Self::Process => crate::federation::signing::require_nonce(),
            Self::Policy(p) => p.fed_require_nonce,
        }
    }

    fn require_push_namespace_scope(self) -> bool {
        match self {
            Self::Process => {
                crate::federation::receive_auth::require_push_namespace_scope_enabled()
            }
            Self::Policy(p) => p.fed_require_push_namespace_scope,
        }
    }

    fn permissions_mode(self, app_config: &AppConfig) -> PermissionsMode {
        match self {
            Self::Process => app_config.effective_permissions_mode(),
            Self::Policy(p) => p.permissions_mode,
        }
    }

    fn governance_fail_open(self) -> bool {
        match self {
            Self::Process => crate::daemon_runtime::governance_fail_open_on_error(),
            Self::Policy(p) => p.governance_fail_open_on_error,
        }
    }

    fn sync_trust_peer_bypass(self) -> bool {
        match self {
            Self::Process => crate::federation::peer_attestation::sync_trust_peer_bypass(),
            Self::Policy(p) => p.fed_sync_trust_peer_bypass,
        }
    }

    fn trust_body_agent_id_bypass(self) -> bool {
        match self {
            Self::Process => crate::federation::peer_attestation::trust_body_agent_id_bypass(),
            Self::Policy(p) => p.fed_trust_body_agent_id_bypass,
        }
    }

    fn encryption_enabled(self) -> bool {
        match self {
            Self::Process => crate::encryption::encryption_enabled(None),
            Self::Policy(p) => p.encryption_at_rest,
        }
    }

    fn plaintext_peers_allowed(self) -> bool {
        match self {
            Self::Process => crate::tls::plaintext_peers_allowed(),
            Self::Policy(p) => p.fed_allow_plaintext_peers,
        }
    }

    fn resolve_posture_required(self) -> anyhow::Result<bool> {
        match self {
            Self::Process => resolve_enterprise_federation_posture_required(),
            Self::Policy(p) => {
                if p.is_env_non_utf8(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE) {
                    anyhow::bail!(
                        "{ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE} is not valid UTF-8 \
                         (expected a truthy token: \"1\", \"true\", \"yes\", \"on\" to arm the \
                         enterprise-federation boot gate, or a falsy token: \"0\", \"false\", \"no\", \
                         \"off\" / unset to disarm it)"
                    );
                }
                parse_enterprise_federation_posture_required(
                    p.effective_env(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE),
                )
            }
        }
    }

    fn require_policy_current(self) -> bool {
        match self {
            Self::Process => crate::federation::receive_auth::require_policy_current_enabled(),
            Self::Policy(p) => p.fed_require_policy_current,
        }
    }

    fn append_only(self, app_config: &AppConfig) -> bool {
        match self {
            Self::Process => app_config.resolve_storage().append_only,
            Self::Policy(p) => p.append_only,
        }
    }

    fn check_synchronous(
        self,
        live_synchronous: Option<crate::storage::SynchronousLevel>,
    ) -> PostureCheck {
        match self {
            Self::Process => synchronous::check_synchronous(live_synchronous),
            Self::Policy(p) => {
                synchronous::check_synchronous_resolved(p.db_synchronous, live_synchronous)
            }
        }
    }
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
    live_synchronous: Option<crate::storage::SynchronousLevel>,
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
    live_synchronous: Option<crate::storage::SynchronousLevel>,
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
    live_synchronous: Option<crate::storage::SynchronousLevel>,
    live_pg: Option<&LivePgDataTierObservation>,
) -> Vec<PostureCheck> {
    let mut out = Vec::with_capacity(ENTERPRISE_FEDERATION_CHECK_COUNT);

    // ---- 1. asi-hard engaged --------------------------------------
    let asi_hard = source.is_asi_hard();
    out.push(check(
        "AI_MEMORY_SECURITY_PROFILE",
        "asi-hard",
        source
            .env_var(crate::security_profile::ENV_SECURITY_PROFILE)
            .unwrap_or_else(|| "(unset -> standard)".to_string()),
        asi_hard,
        "set AI_MEMORY_SECURITY_PROFILE=asi-hard",
    ));

    // ---- 2. every asi-hard pinned knob (27) at its hard floor ------
    // Reuses `security_profile::KNOBS` via the read-only accessor — NO
    // knob name or floor value is re-declared here (see module docs).
    //
    // #2923 — this row must never read as a SATISFIED hardened-floor
    // check when the pins are not in force. `asi_hard_below_floor()`
    // reports only knobs a HARDENED process would pin below their floor,
    // so under `standard` it is VACUOUSLY empty and the row rendered
    // `[PASS] … N/N at floor` for a deployment where not one knob is
    // pinned — false assurance in committed, publicly-auditable cert
    // evidence. The floor is only EVALUABLE once the posture engages, so
    // a non-`asi-hard` profile now FAILS with an `actual` that says the
    // floor was not evaluated rather than claiming it was met. Under
    // `asi-hard` the rendered `actual` / `pass` / `fix` are byte-identical
    // to pre-#2923; only the `required` text gained its (always-true,
    // previously implicit) engagement precondition.
    let below_floor = source.asi_hard_below_floor();
    let knob_count = crate::security_profile::pinned_knobs().len();
    let pins_at_floor = asi_hard && below_floor.is_empty();
    out.push(check(
        "asi-hard pinned knobs",
        &format!("asi-hard engaged AND all {knob_count} at hard floor (security_profile::KNOBS)"),
        if !asi_hard {
            format!(
                "(profile={} — asi-hard pins not in force; the {knob_count}-knob hard floor was \
                 not evaluated)",
                source.resolved_security_profile_label()
            )
        } else if below_floor.is_empty() {
            format!("{knob_count}/{knob_count} at floor")
        } else {
            below_floor
                .iter()
                .map(|(env, current, hard)| format!("{env}={current:?} (required {hard:?})"))
                .collect::<Vec<_>>()
                .join("; ")
        },
        pins_at_floor,
        if asi_hard {
            "remove the override(s) named in `actual` (asi-hard pins them) or raise each to its \
             hard floor; see `src/security_profile.rs::KNOBS`"
        } else {
            "set AI_MEMORY_SECURITY_PROFILE=asi-hard so the hardened pins are in force, then \
             re-run this check to evaluate the hard floor; see `src/security_profile.rs::KNOBS`"
        },
    ));

    // ---- 3. AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT (COMBINED with the
    // AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS escape hatch) -------------
    // B1 fix (Fable review, 2026-08-11): the LIVE receive gate on both
    // `/sync/push` and `/sync/since` is the combined predicate
    // `require_peer_enrollment_enabled() && !allow_unenrolled_peers_enabled()`
    // (`src/handlers/federation_signing_check.rs:1614,1935`), NOT
    // `require_peer_enrollment_enabled()` alone. Checking only the first
    // half was a false-green: a fully-hardened env with
    // `AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1` set made the daemon accept
    // unenrolled-peer attribution on BOTH receive lanes while this check
    // reported PASS. Reuses both real gate functions verbatim.
    // #3201 now ALSO pins the unenrolled hatch into `security_profile::KNOBS`
    // (plain `asi-hard` refuses a truthy hatch at boot); this row remains
    // so a certified doctor run still names the combined live predicate
    // even when the operator is not on `asi-hard`.
    let peer_enrollment_required = source.require_peer_enrollment();
    let unenrolled_peers_allowed = source.allow_unenrolled_peers();
    out.push(check(
        crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
        "not explicitly disabled (peer enrollment required) AND \
         AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS not truthy (no rollout hatch open)",
        format!(
            "{}={:?}; {}={:?}",
            crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
            source
                .env_var(crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV)
                .unwrap_or_else(|| MSG_UNSET_DEFAULTS_STRICT.to_string()),
            crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV,
            source
                .env_var(crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV)
                .unwrap_or_else(|| "(unset)".to_string()),
        ),
        peer_enrollment_required && !unenrolled_peers_allowed,
        "unset AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT (or set it to 1) AND unset \
         AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS",
    ));

    // ---- 4. AI_MEMORY_FED_REQUIRE_SIG ------------------------------
    // NB1 fix (Fable review, 2026-08-11): call the REAL reader
    // (`crate::federation::signing::require_sig`, which delegates to the
    // case-SENSITIVE `receive_auth::env_flag_default_on`) instead of
    // re-deriving falsy grammar with a lowercasing local helper. The
    // local `is_falsy` helper lowercased before matching, so e.g.
    // `AI_MEMORY_FED_REQUIRE_SIG=FALSE` read as non-compliant here while
    // the live gate (exact-lowercase match only) stayed strict —
    // fail-closed drift, but WRONG relative to the process's real
    // behaviour, which is exactly the false-green/false-red class this
    // module exists to prevent.
    let (sig_ok, sig_actual) = (
        source.require_sig(),
        source
            .env_var(crate::federation::signing::REQUIRE_SIG_ENV)
            .unwrap_or_else(|| MSG_UNSET_DEFAULTS_STRICT.to_string()),
    );
    out.push(check(
        crate::federation::signing::REQUIRE_SIG_ENV,
        "not explicitly disabled (per-message Ed25519 signatures required)",
        sig_actual,
        sig_ok,
        "unset AI_MEMORY_FED_REQUIRE_SIG or set it to 1",
    ));

    // ---- 5. AI_MEMORY_FED_REQUIRE_NONCE -----------------------------
    // NB1 fix — same real-reader substitution as check #4.
    let (nonce_ok, nonce_actual) = (
        source.require_nonce(),
        source
            .env_var(crate::federation::signing::REQUIRE_NONCE_ENV)
            .unwrap_or_else(|| MSG_UNSET_DEFAULTS_STRICT.to_string()),
    );
    out.push(check(
        crate::federation::signing::REQUIRE_NONCE_ENV,
        "not explicitly disabled (per-message nonce freshness required)",
        nonce_actual,
        nonce_ok,
        "unset AI_MEMORY_FED_REQUIRE_NONCE or set it to 1",
    ));

    // ---- 6. AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE -------------
    out.push(check(
        crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
        "not explicitly disabled (inbound-write namespace confinement required)",
        source
            .env_var(crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV)
            .unwrap_or_else(|| MSG_UNSET_DEFAULTS_STRICT.to_string()),
        source.require_push_namespace_scope(),
        "unset AI_MEMORY_FED_REQUIRE_PUSH_NAMESPACE_SCOPE or set it to 1",
    ));

    // ---- 7. AI_MEMORY_PERMISSIONS_MODE=enforce ---------------------
    // Ruling §5.3 literal `AI_MEMORY_FED_PERMISSIONS_MODE=enforce`
    // reconciled to the real K3/K9 governance gate (see module docs).
    // `AppConfig::ENV_PERMISSIONS_MODE` is the hoisted const both this
    // label and `effective_permissions_mode()` read from (pm-v3.1
    // hardcoded-literal-duplication gate) — no bare literal here.
    let mode = source.permissions_mode(app_config);
    out.push(check(
        &format!(
            "{} (ruling: AI_MEMORY_FED_PERMISSIONS_MODE)",
            AppConfig::ENV_PERMISSIONS_MODE
        ),
        "enforce",
        mode.as_str().to_string(),
        mode == PermissionsMode::Enforce,
        &format!(
            "set {}=enforce (or [permissions].mode = \"enforce\")",
            AppConfig::ENV_PERMISSIONS_MODE
        ),
    ));

    // ---- 8. AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=0 --------------
    // Ruling §5.3 literal `AI_MEMORY_FED_GOVERNANCE_FAIL_OPEN_ON_ERROR=0`
    // reconciled to the real knob (see module docs).
    let fail_open = source.governance_fail_open();
    out.push(check(
        crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN,
        "0 (fail-CLOSED on governance rule-consultation error)",
        source
            .env_var(crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN)
            .unwrap_or_else(|| "(unset -> 0)".to_string()),
        !fail_open,
        "unset AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR or set it to 0",
    ));

    // ---- 9. AI_MEMORY_FED_TRUST_DOMAIN=<set> -----------------------
    let trust_domain = source
        .env_var(crate::federation::identity::trust_bundle::TRUST_DOMAIN_ENV)
        .unwrap_or_default();
    out.push(check(
        crate::federation::identity::trust_bundle::TRUST_DOMAIN_ENV,
        "<set> (scopes the trust bundle to one fleet)",
        if trust_domain.trim().is_empty() {
            "(unset)".to_string()
        } else {
            trust_domain.clone()
        },
        !trust_domain.trim().is_empty(),
        "set AI_MEMORY_FED_TRUST_DOMAIN to this deployment's fleet identifier",
    ));

    // ---- 10. AI_MEMORY_FED_PEER_FINGERPRINTS=<set> -----------------
    out.push(peer_pins::check_peer_fingerprints());

    // ---- 11 + 12. AI_MEMORY_FED_PEER_ATTESTATION -------------------
    let attestation_raw = source.env_var(PEER_ATTESTATION_ENV).unwrap_or_default();
    let attestation_set = !attestation_raw.trim().is_empty();
    let parsed: Option<HashMap<String, PeerScope>> = if attestation_set {
        serde_json::from_str(&attestation_raw).ok()
    } else {
        None
    };
    out.push(check(
        PEER_ATTESTATION_ENV,
        "<set>; valid JSON (MALFORMED must refuse, never silently fall back)",
        if !attestation_set {
            "(unset)".to_string()
        } else if parsed.is_some() {
            format!("valid JSON, {} peer(s) enrolled", parsed.as_ref().map(HashMap::len).unwrap_or(0))
        } else {
            "PRESENT BUT MALFORMED JSON".to_string()
        },
        attestation_set && parsed.is_some(),
        "set AI_MEMORY_FED_PEER_ATTESTATION to valid JSON per \
         `PeerAttestationConfig::from_env` (peer-id -> {allowed_sender_agent_ids, allowed_namespaces})",
    ));
    let allow_all_globs: Vec<String> = parsed
        .as_ref()
        .map(|peers| {
            peers
                .iter()
                .filter(|(_, scope)| scope.allowed_namespaces.iter().any(|p| p == "**"))
                .map(|(peer_id, _)| peer_id.clone())
                .collect()
        })
        .unwrap_or_default();
    out.push(check(
        &format!("{PEER_ATTESTATION_ENV} (no `**` allow-all glob)"),
        "no peer scope's allowed_namespaces contains a literal `**`",
        if !attestation_set {
            "(unset — nothing to check)".to_string()
        } else if parsed.is_none() {
            "(malformed JSON — nothing to check)".to_string()
        } else if allow_all_globs.is_empty() {
            "none".to_string()
        } else {
            format!("`**` on peer(s): {}", allow_all_globs.join(", "))
        },
        attestation_set && parsed.is_some() && allow_all_globs.is_empty(),
        "replace the `**` allow-all glob with an explicit per-namespace allowlist for the \
         named peer(s) — enterprise-federation confinement forbids a deliberate allow-all scope",
    ));

    // ---- 13. AI_MEMORY_FED_SYNC_TRUST_PEER — MUST BE UNSET ---------
    // NB1 fix — call the REAL reader (`peer_attestation::sync_trust_peer_bypass`,
    // exact-literal `"1"` match, `src/federation/peer_attestation.rs`)
    // instead of the broader shared `security_profile::is_truthy` grammar (`1`/`true`/`yes`/`on`).
    // The real gate trips ONLY on the literal `1`, so e.g. `=true` never
    // opens the bypass in production but `must_be_unset_env`'s truthy
    // grammar would have false-FAILED this check against a compliant env.
    let sync_trust_bypassed = source.sync_trust_peer_bypass();
    out.push(check(
        crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV,
        "UNSET (or not the literal `1` — the real gate's exact-match grammar)",
        source
            .env_var(crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV)
            .map_or_else(|| "(unset)".to_string(), |v| format!("{v:?}")),
        !sync_trust_bypassed,
        "unset AI_MEMORY_FED_SYNC_TRUST_PEER",
    ));

    // ---- 14. AI_MEMORY_FED_TRUST_BODY_AGENT_ID — MUST BE UNSET -----
    // NB1 fix — same real-reader substitution as check #13
    // (`peer_attestation::trust_body_agent_id_bypass`, exact `"1"` match).
    let trust_body_bypassed = source.trust_body_agent_id_bypass();
    out.push(check(
        crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
        "UNSET (or not the literal `1` — the real gate's exact-match grammar)",
        source
            .env_var(crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV)
            .map_or_else(|| "(unset)".to_string(), |v| format!("{v:?}")),
        !trust_body_bypassed,
        "unset AI_MEMORY_FED_TRUST_BODY_AGENT_ID",
    ));

    // ---- 15. at-rest encryption — BACKEND-AWARE (#3061) ------------
    // Resolve the backend from the store URL via `resolve_store_url(None)`
    // — the `AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL` ENV/FILE
    // channels (and the #2679 wrong-store detector), NOT a bespoke
    // `AI_MEMORY_BACKEND` hint.
    //
    // F3 CAVEAT (review, 2026-08-20): `evaluate` is a PURE fn with no argv,
    // so it sees the ENV/FILE channels ONLY — it does NOT see `serve`'s
    // `--store-url` ARGV flag. A pg node started via
    // `ai-memory serve --store-url postgres://…` with NO store env would be
    // read here as sqlite, evaluating the sqlcipher branch. Therefore
    // `doctor --posture` (and the boot gate) MUST run in the IDENTICAL store
    // ENV as `serve` (under systemd, the daemon's exact `EnvironmentFile`);
    // a deployment that passes the pg DSN only on `serve`'s argv must ALSO
    // export `AI_MEMORY_STORE_URL` so this control resolves the real backend.
    // This mirrors the existing "doctor attests its own process, not a
    // running daemon" caveat already documented in the cert doc.
    //   - sqlite / no store URL: the EXACT sqlcipher predicate, byte-
    //     identical to pre-#3061 — a STRUCTURAL, machine-proven control.
    //   - postgres:// DSN: a COMPENSATING pg-at-rest control. sqlcipher is
    //     a SQLite build feature and cannot encrypt a postgres volume, so
    //     the sqlcipher predicate is UNSATISFIABLE on pg — pre-#3061 that
    //     left #15 permanently FAIL, so `all_pass` could never be true and
    //     the #17 boot gate could never arm a certified pg node. The
    //     compensating control PASSES iff BOTH (a) the DSN pins
    //     `sslmode=verify-full` (machine-checked) AND (b)
    //     AI_MEMORY_PG_AT_REST_ATTESTED is truthy (operator-vouched
    //     volume/tablespace encryption). The attestation half is recorded
    //     verbatim in the posture output but CANNOT be mechanically
    //     verified — it is labelled OPERATOR-VOUCHED (not machine-proven
    //     encryption) in the cert doc control #15. `PostureCheck.pass`
    //     stays a bool: the compensating control genuinely PASSES on pg
    //     (no tri-state).
    let resolved_store_url = crate::store_url::resolve_store_url(None).ok().flatten();
    let backend_is_postgres = resolved_store_url
        .as_deref()
        .is_some_and(crate::store_url::is_postgres_url);
    if backend_is_postgres {
        let dsn = resolved_store_url.as_deref().unwrap_or_default();
        let tls_verify_full = dsn_pins_sslmode_verify_full(dsn);
        // #3866 — the `actual` names the TRANSPORT so a socket DSN reads as
        // "TLS not applicable on this transport", never as a pinned floor.
        let transport = match crate::transit_encryption::dsn_floor_verdict(dsn) {
            crate::transit_encryption::SslmodeFloor::Pinned { host }
            | crate::transit_encryption::SslmodeFloor::NotPinned { host }
            | crate::transit_encryption::SslmodeFloor::DriverResolved { host, .. }
            | crate::transit_encryption::SslmodeFloor::DriverHost { named: host, .. }
            | crate::transit_encryption::SslmodeFloor::Unverifiable { host } => {
                format!("tcp host={host}")
            }
            crate::transit_encryption::SslmodeFloor::UnixSocket { dir } => {
                format!("unix-socket host={dir} (TLS not applicable on this transport; #3866)")
            }
            crate::transit_encryption::SslmodeFloor::Unparseable => "unparseable DSN".to_string(),
        };
        let attested_raw = source
            .env_var(ENV_PG_AT_REST_ATTESTED)
            .unwrap_or_else(|| "(unset)".to_string());
        let attested = is_truthy(&attested_raw);
        out.push(check(
            &format!("{ENV_PG_AT_REST_ATTESTED} (postgres at-rest, COMPENSATING control)"),
            "postgres backend: store DSN pins TLS sslmode=verify-full (machine-checked) AND \
             AI_MEMORY_PG_AT_REST_ATTESTED truthy (operator-vouched volume/tablespace encryption \
             — NOT machine-proven at-rest encryption)",
            format!(
                "transport={transport}; sslmode=verify-full={tls_verify_full}; \
                 {ENV_PG_AT_REST_ATTESTED}={attested_raw}"
            ),
            tls_verify_full && attested,
            "add `?sslmode=verify-full` to the store DSN AND, after confirming the postgres data \
             volume/tablespace is encrypted at rest (LUKS/dm-crypt, cloud-provider volume \
             encryption, or postgres TDE), set AI_MEMORY_PG_AT_REST_ATTESTED=1. This is a \
             COMPENSATING control — the attestation is operator-vouched, not machine-proven \
             encryption; see docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md control #15",
        ));
    } else {
        let sqlcipher_build = crate::build_features::has_feature("sqlcipher");
        let encrypt_env_truthy = source.encryption_enabled();
        out.push(check(
            crate::encryption::ENV_ENCRYPT_AT_REST,
            "1, on a binary built with --features sqlcipher",
            format!(
                "env={} sqlcipher_build={sqlcipher_build}",
                source
                    .env_var(crate::encryption::ENV_ENCRYPT_AT_REST)
                    .unwrap_or_else(|| "(unset)".to_string())
            ),
            sqlcipher_build && encrypt_env_truthy,
            // NB3 fix (Fable review, 2026-08-11): the parenthetical
            // "(or [encryption].at_rest = true)" was dropped — `evaluate`
            // (matching EVERY production call site of `encryption_enabled`,
            // not merely this one) passes `config_flag: None`, so setting
            // `[encryption].at_rest = true` in config.toml would NOT clear
            // this FAIL; only the env var is a live remediation here.
            "rebuild with --features sqlcipher AND set AI_MEMORY_ENCRYPT_AT_REST=1",
        ));
    }

    // ---- (no pgvector row) — v1.0.0 #3264, DELIBERATELY NOT A CHECK ---
    // #3264 asked for a `pgvector (certified tier pin)` row here. It is
    // NOT added, and this comment is the record of why.
    //
    // `evaluate` is a PURE function of the RESOLVED PROCESS CONFIGURATION
    // and NEVER opens the database (`doctor --posture` is contracted that
    // way in `cli::doctor::run_posture` and in
    // `docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md`). Whether
    // pgvector is INSTALLED is a property of the SERVER, not of any env
    // var, DSN parameter or build feature — so a DB-free row could only
    // ever render one of two things:
    //   (a) an unconditional PASS on every postgres node, which is exactly
    //       the VACUOUS-PASS defect #2923 removed from the `asi-hard
    //       pinned knobs` row ("a row that cannot fail is not a control"), or
    //   (b) a PASS derived from a NEW operator-attestation env var, which
    //       #3264 explicitly rules out ("do not add a new env var"; the
    //       ENV_VAR_CENSUS gate is the mechanical half of that rule).
    // Adding a compensating attestation the way check #15 does was also
    // rejected: #15 compensates for a control that is UNSATISFIABLE on
    // postgres (sqlcipher cannot encrypt a pg volume), whereas pgvector is
    // already MACHINE-ENFORCED — the bootstrap in `store::postgres::connect`
    // fail-closes on a missing/uncreatable `vector` extension with a
    // classified `BackendUnavailable` (#3264 item 1), so a running
    // postgres-backed daemon is itself proof the pin holds, and the
    // operator-facing live probe is `ai-memory doctor` ("Postgres
    // extensions", CRITICAL) and `ai-memory schema-init --json`
    // (`pgvector_available` / `pgvector_installed` / `role_is_superuser` /
    // `age_catalog_usage`). ENTERPRISE_FEDERATION_CHECK_COUNT is therefore
    // unchanged.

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
    /// #4434: a pin is provable only with `sal-postgres` (fail closed otherwise).
    const PIN_PROVABLE: bool = cfg!(feature = "sal-postgres");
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
    fn fully_hardened_env_passes_every_check_except_possibly_sqlcipher_build() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::fully_hardened_env_passes_every_check_except_possibly_sqlcipher_build",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);

        let app_config = AppConfig::default();
        let checks = evaluate(&app_config);
        assert_eq!(
            checks.len(),
            ENTERPRISE_FEDERATION_CHECK_COUNT,
            "evaluate() must return exactly {ENTERPRISE_FEDERATION_CHECK_COUNT} checks (#2911)"
        );

        let sqlcipher_compiled = crate::build_features::has_feature("sqlcipher");
        for c in &checks {
            let is_sqlcipher_check = c.control == crate::encryption::ENV_ENCRYPT_AT_REST;
            if is_sqlcipher_check && !sqlcipher_compiled {
                assert!(
                    !c.pass,
                    "encrypt-at-rest check must FAIL on a non-sqlcipher build even with the \
                     env var set — sqlcipher is not compiled in"
                );
                assert!(c.remediation.contains("sqlcipher"));
            } else {
                assert!(
                    c.pass,
                    "expected PASS for {:?}: required={:?} actual={:?} remediation={:?}",
                    c.control, c.required, c.actual, c.remediation
                );
            }
        }
        assert_eq!(
            all_pass(&checks),
            sqlcipher_compiled,
            "overall posture PASS must track whether sqlcipher is compiled in"
        );
    }

    #[test]
    fn asi_hard_not_engaged_fails_that_check() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::asi_hard_not_engaged_fails_that_check",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let app_config = AppConfig::default();
        let checks = evaluate(&app_config);
        let c = find(&checks, "AI_MEMORY_SECURITY_PROFILE");
        assert!(!c.pass);
        assert!(c.remediation.contains("asi-hard"));
        assert!(!all_pass(&checks));
    }

    /// #2923 — under a NON-`asi-hard` profile the pins row must not read
    /// as a satisfied hardened-floor check. `asi_hard_below_floor()` is
    /// vacuously empty there (its own docs say to pair it with
    /// `is_asi_hard`), so the pre-fix row printed
    /// `[PASS] … N/N at floor` while NOT ONE knob was pinned.
    #[test]
    fn pins_row_fails_and_states_floor_unevaluated_under_standard_profile_2923() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::pins_row_fails_and_states_floor_unevaluated_under_standard_profile_2923",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);

        // Arrange: the bare cert-evidence leg — no profile, no knobs set.
        // Act
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, "asi-hard pinned knobs");

        // Assert: FAILS, and says WHY without claiming a met floor.
        assert!(
            !c.pass,
            "the pins row must not PASS while the resolved profile is not asi-hard: {c:?}"
        );
        let knob_count = crate::security_profile::pinned_knobs().len();
        assert!(
            !c.actual
                .contains(&format!("{knob_count}/{knob_count} at floor")),
            "the vacuous all-at-floor rendering is the #2923 defect: {:?}",
            c.actual
        );
        assert!(
            c.actual.contains("profile=standard"),
            "actual must name the resolved profile: {:?}",
            c.actual
        );
        assert!(
            c.actual.contains("not in force") && c.actual.contains("not evaluated"),
            "actual must say the pins are not in force and the floor was not evaluated: {:?}",
            c.actual
        );
        assert!(
            c.required.contains("asi-hard engaged"),
            "required must state the engagement precondition: {:?}",
            c.required
        );
        assert!(
            c.remediation
                .contains(crate::security_profile::ENV_SECURITY_PROFILE),
            "remediation must name the profile knob, not a knob list that is empty here: {:?}",
            c.remediation
        );
        assert!(!all_pass(&checks));
    }

    /// #2923 companion — under an `asi-hard` hardened env the row is
    /// UNCHANGED: it passes and still renders the all-at-floor verdict
    /// derived from `asi_hard_below_floor()`.
    #[test]
    fn pins_row_passes_with_all_at_floor_under_hardened_profile_2923() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::pins_row_passes_with_all_at_floor_under_hardened_profile_2923",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);

        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, "asi-hard pinned knobs");

        assert!(c.pass, "hardened env must PASS the pins row: {c:?}");
        let knob_count = crate::security_profile::pinned_knobs().len();
        assert_eq!(
            c.actual,
            format!("{knob_count}/{knob_count} at floor"),
            "the hardened-leg rendering must stay byte-identical to pre-#2923"
        );
        assert!(
            c.remediation.is_empty(),
            "a passing check carries no remediation"
        );
    }

    /// #2923 — an UNRECOGNISED profile token is a `SecurityPosture::resolve`
    /// error, which `is_asi_hard()` reads as NOT hardened. The row must
    /// still fail and must NOT name a posture the process does not have.
    /// (A live daemon never reaches here — `enforce_at_boot_pre_runtime`
    /// aborts on the typo — but `evaluate` is a public library entry
    /// point, so the arm is real.)
    #[test]
    fn pins_row_fails_and_labels_unrecognised_profile_2923() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::pins_row_fails_and_labels_unrecognised_profile_2923",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        unsafe {
            std::env::set_var(crate::security_profile::ENV_SECURITY_PROFILE, "asi-hardd");
        }

        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, "asi-hard pinned knobs");

        assert!(!c.pass);
        assert!(
            c.actual.contains("profile=unrecognised"),
            "an unresolvable profile must not be rendered as `standard` or `asi-hard`: {:?}",
            c.actual
        );
    }

    #[test]
    fn asi_hard_knob_below_floor_fails_that_check() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::asi_hard_knob_below_floor_fails_that_check",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        // Loosen ONE of the 27 pinned knobs after the fact.
        unsafe {
            std::env::set_var("AI_MEMORY_SECRET_SCREEN_MODE", "off");
        }
        let app_config = AppConfig::default();
        let checks = evaluate(&app_config);
        let c = find(&checks, "asi-hard pinned knobs");
        assert!(!c.pass);
        assert!(c.actual.contains("AI_MEMORY_SECRET_SCREEN_MODE"));
        assert!(!all_pass(&checks));
    }

    #[test]
    fn peer_enrollment_explicitly_disabled_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::peer_enrollment_explicitly_disabled_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(
                crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
                "0",
            );
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(
            &checks,
            crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
        );
        assert!(!c.pass);
        assert!(!all_pass(&checks));
    }

    #[test]
    fn allow_unenrolled_peers_hatch_open_fails_even_with_enrollment_required() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::allow_unenrolled_peers_hatch_open_fails_even_with_enrollment_required",
        ) {
            return;
        }
        // B1 (Fable review, 2026-08-11): a fully-hardened env with
        // AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT left at its strict
        // default PLUS AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS=1 made the
        // LIVE daemon accept unenrolled-peer attribution on BOTH
        // `/sync/push` and `/sync/since` (the combined predicate in
        // `federation_signing_check.rs:1614,1935`), while the
        // pre-fix check #3 (which read only
        // `require_peer_enrollment_enabled()`) reported PASS — a
        // false-green. This is the regression test proving the fix:
        // the same env now FAILS check #3.
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            // Deliberately confirm the strict knob is untouched (unset ->
            // strict per its own default) so the FAIL is attributable
            // ONLY to the escape hatch, not to a loosened enrollment knob.
            std::env::remove_var(
                crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
            );
            std::env::set_var(
                crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV,
                "1",
            );
        }
        assert!(
            crate::handlers::federation_signing_check::require_peer_enrollment_enabled(),
            "precondition: enrollment must still read as required"
        );
        assert!(
            crate::handlers::federation_signing_check::allow_unenrolled_peers_enabled(),
            "precondition: the escape hatch must be open"
        );
        let checks = evaluate(&AppConfig::default());
        let c = find(
            &checks,
            crate::handlers::federation_signing_check::REQUIRE_PEER_ENROLLMENT_ENV,
        );
        assert!(
            !c.pass,
            "check #3 must FAIL when the unenrolled-peers rollout hatch is open, \
             even though peer enrollment itself is still required — this is the exact \
             false-green Fable proved live on the built binary"
        );
        assert!(
            c.actual
                .contains(crate::handlers::federation_signing_check::ALLOW_UNENROLLED_PEERS_ENV)
        );
        assert!(!all_pass(&checks));
    }

    #[test]
    fn require_sig_explicitly_disabled_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::require_sig_explicitly_disabled_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(crate::federation::signing::REQUIRE_SIG_ENV, "false");
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, crate::federation::signing::REQUIRE_SIG_ENV);
        assert!(!c.pass);
    }

    #[test]
    fn require_nonce_explicitly_disabled_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::require_nonce_explicitly_disabled_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(crate::federation::signing::REQUIRE_NONCE_ENV, "off");
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, crate::federation::signing::REQUIRE_NONCE_ENV);
        assert!(!c.pass);
    }

    #[test]
    fn push_namespace_scope_explicitly_disabled_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::push_namespace_scope_explicitly_disabled_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(
                crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
                "0",
            );
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(
            &checks,
            crate::federation::receive_auth::REQUIRE_PUSH_NAMESPACE_SCOPE_ENV,
        );
        assert!(!c.pass);
    }

    #[test]
    fn permissions_mode_not_enforce_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::permissions_mode_not_enforce_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var("AI_MEMORY_PERMISSIONS_MODE", "advisory");
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, "AI_MEMORY_PERMISSIONS_MODE");
        assert!(!c.pass);
        assert_eq!(c.actual, "advisory");
    }

    #[test]
    fn governance_fail_open_enabled_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::governance_fail_open_enabled_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN, "1");
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, crate::daemon_runtime::ENV_GOVERNANCE_FAIL_OPEN);
        assert!(!c.pass);
    }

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
    fn peer_fingerprints_unset_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::peer_fingerprints_unset_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::remove_var(crate::tls::FED_PEER_FINGERPRINTS_ENV);
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, crate::tls::FED_PEER_FINGERPRINTS_ENV);
        assert!(!c.pass);
    }

    #[test]
    fn peer_fingerprints_pointing_at_missing_file_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::peer_fingerprints_pointing_at_missing_file_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(
                crate::tls::FED_PEER_FINGERPRINTS_ENV,
                "/nonexistent/does-not-exist.pins",
            );
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, crate::tls::FED_PEER_FINGERPRINTS_ENV);
        assert!(!c.pass);
    }

    #[test]
    fn peer_attestation_unset_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::peer_attestation_unset_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::remove_var(PEER_ATTESTATION_ENV);
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, PEER_ATTESTATION_ENV);
        assert!(!c.pass);
        assert!(!all_pass(&checks));
    }

    #[test]
    fn peer_attestation_malformed_json_fails_and_refuses_not_falls_back() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::peer_attestation_malformed_json_fails_and_refuses_not_falls_back",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(PEER_ATTESTATION_ENV, "not json{{");
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, PEER_ATTESTATION_ENV);
        assert!(!c.pass);
        assert!(c.actual.contains("MALFORMED"));
        // The `**` glob check must ALSO fail-safe (cannot verify), not
        // silently pass because parsing failed.
        let glob_check = find(&checks, &format!("{PEER_ATTESTATION_ENV} (no"));
        assert!(!glob_check.pass);
    }

    #[test]
    fn peer_attestation_allow_all_glob_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::peer_attestation_allow_all_glob_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(
                PEER_ATTESTATION_ENV,
                r#"{"peer-wide-open":{"allowed_namespaces":["**"]}}"#,
            );
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, &format!("{PEER_ATTESTATION_ENV} (no"));
        assert!(!c.pass);
        assert!(c.actual.contains("peer-wide-open"));
        // The presence+valid-JSON check itself must still PASS — this is
        // specifically the glob-shape requirement, not a parse failure.
        let presence_check = find(&checks, PEER_ATTESTATION_ENV);
        assert!(presence_check.pass);
    }

    #[test]
    fn sync_trust_peer_set_truthy_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::sync_trust_peer_set_truthy_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(
                crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV,
                "1",
            );
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(
            &checks,
            crate::federation::peer_attestation::SYNC_TRUST_PEER_ENV,
        );
        assert!(!c.pass);
    }

    #[test]
    fn trust_body_agent_id_set_truthy_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::trust_body_agent_id_set_truthy_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(
                crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
                "1",
            );
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(
            &checks,
            crate::federation::peer_attestation::TRUST_BODY_AGENT_ID_ENV,
        );
        assert!(!c.pass);
    }

    #[test]
    fn encrypt_at_rest_env_falsy_fails_even_on_sqlcipher_build() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::encrypt_at_rest_env_falsy_fails_even_on_sqlcipher_build",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(crate::encryption::ENV_ENCRYPT_AT_REST, "0");
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, crate::encryption::ENV_ENCRYPT_AT_REST);
        assert!(!c.pass);
    }

    #[test]
    fn plaintext_peers_hatch_open_fails() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::plaintext_peers_hatch_open_fails",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV, "1");
        }
        let checks = evaluate(&AppConfig::default());
        // #2477's KNOB is one of the asi-hard pins, so the aggregate knobs
        // row goes red on a truthy value.
        let knobs_row = find(&checks, "asi-hard pinned knobs");
        assert!(!knobs_row.pass);
        // #3705 — the hatch is a REMOVED downgrade path: it can no longer
        // open plaintext peers (the https-only row stays green because
        // `plaintext_peers_allowed()` is pinned to `false`), and a truthy
        // value refuses boot outright, naming the variable.
        let https_row = find(&checks, crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV);
        assert!(https_row.control.contains("https-only peers"));
        assert!(
            https_row.pass,
            "the removed hatch cannot open plaintext peers"
        );
        let refusal = crate::transit_encryption::enforce_no_downgrade_paths()
            .expect_err("a truthy AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS must refuse boot (#3705)")
            .to_string();
        assert!(
            refusal.contains(crate::transit_encryption::ISSUE_TAG)
                && refusal.contains(crate::tls::FED_ALLOW_PLAINTEXT_PEERS_ENV),
            "{refusal}"
        );
    }

    // ------------------------------------------------------------------
    // #2954 check #19 — append-only audit spine (append-only ON AND the
    // daemon audit signing key armed) — else a federation supersede leaf is
    // unsigned theater.
    // ------------------------------------------------------------------

    // ------------------------------------------------------------------
    // #2991 check #20 — the R40 escalate producer must route to a SATISFIABLE
    // gate: approver keys enrolled. A keyless fleet fails (the wired producer's
    // keyless fail-closed guardrail would permanently block escalated writes).
    // ------------------------------------------------------------------

    #[test]
    fn keyless_fleet_fails_escalate_producer_check_20() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::keyless_fleet_fails_escalate_producer_check_20",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        // Fully hardened (which enrolls an approver key), then strip the
        // enrollment: no approver key resolvable → check #20 FAILs. Also
        // neutralise any on-disk operator key so a dev host's staged
        // operator.key.pub cannot make the fleet look keyed.
        let _fp_file = set_fully_hardened_env(&_g);
        let _no_pk = crate::governance::rules_store::force_no_operator_pubkey_for_test();
        unsafe {
            std::env::remove_var(crate::approvals::signed::APPROVER_PUBKEYS_ENV);
            std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY");
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, "R40 escalate producer");
        assert!(
            !c.pass,
            "check #20 must FAIL when no approver key is enrolled: {c:?}"
        );
        assert!(
            c.actual.contains("0 approver key"),
            "actual must name the keyless state: {:?}",
            c.actual
        );
        assert!(!all_pass(&checks));
    }

    #[test]
    fn append_only_disarmed_fails_check_19() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::append_only_disarmed_fails_check_19",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        // Fully hardened (which arms BOTH halves), then strip the append-only
        // flag: the spine is off, so no leaf is written at all — check #19 FAILs
        // even though the signing key is armed.
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::remove_var(crate::config::ENV_APPEND_ONLY);
        }
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, "append-only audit spine");
        assert!(
            !c.pass,
            "check #19 must FAIL when the append-only spine is disarmed: {c:?}"
        );
        assert!(
            c.actual.contains("append_only=false"),
            "actual must name the disarmed spine: {:?}",
            c.actual
        );
        assert!(c.remediation.contains(crate::config::ENV_APPEND_ONLY));
        assert!(!all_pass(&checks));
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

    // ------------------------------------------------------------------
    // #2911 items 1-2 — boot-gate self-attestation + policy-current
    // ------------------------------------------------------------------

    #[test]
    fn evaluate_fails_when_require_enterprise_federation_posture_unset() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::evaluate_fails_when_require_enterprise_federation_posture_unset",
        ) {
            return;
        }
        // Arrange: fully hardened except the boot-refusal env, which
        // the helper now sets — strip it so doctor --posture sees the
        // pre-#2911 "PASS while daemon would not refuse boot" shape.
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::remove_var(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE);
        }

        // Act
        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE);

        // Assert
        assert!(
            !c.pass,
            "check #17 must FAIL when the boot-refusal env is unset"
        );
        assert!(c.actual.contains("unset"));
        assert!(
            c.remediation
                .contains(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE)
        );
        assert!(!all_pass(&checks));
    }

    #[test]
    fn evaluate_fails_when_require_enterprise_federation_posture_explicitly_off() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::evaluate_fails_when_require_enterprise_federation_posture_explicitly_off",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE, "0");
        }

        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE);
        assert!(!c.pass);
        assert_eq!(c.actual, "0");
        assert!(!all_pass(&checks));
    }

    #[test]
    fn evaluate_fails_when_require_policy_current_explicitly_disabled() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::evaluate_fails_when_require_policy_current_explicitly_disabled",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(
                crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV,
                "0",
            );
        }
        assert!(
            !crate::federation::receive_auth::require_policy_current_enabled(),
            "precondition: the real FED-RQ-03 reader must see the hatch open"
        );

        let checks = evaluate(&AppConfig::default());
        let c = find(
            &checks,
            crate::federation::receive_auth::REQUIRE_POLICY_CURRENT_ENV,
        );
        assert!(
            !c.pass,
            "check #18 must FAIL when AI_MEMORY_FED_REQUIRE_POLICY_CURRENT=0 — \
             this is the exact escape #2911 item 2 names"
        );
        assert_eq!(c.actual, "0");
        assert!(!all_pass(&checks));
    }

    // ------------------------------------------------------------------
    // Boot gate
    // ------------------------------------------------------------------

    #[test]
    fn boot_gate_is_a_noop_when_not_required() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::boot_gate_is_a_noop_when_not_required",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        // Deliberately leave the posture unsatisfied AND the require
        // flag unset — must still boot (byte-identical legacy).
        let app_config = AppConfig::default();
        assert!(enforce_at_boot_pre_runtime(&app_config).is_ok());
    }

    #[test]
    fn boot_gate_refuses_when_required_and_posture_unsatisfied() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::boot_gate_refuses_when_required_and_posture_unsatisfied",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        unsafe {
            std::env::set_var(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE, "1");
        }
        let app_config = AppConfig::default();
        let err = enforce_at_boot_pre_runtime(&app_config).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("refuses to boot"));
        assert!(msg.contains("AI_MEMORY_SECURITY_PROFILE"));
        // #3003 — the remediation must point at the `doctor --posture`
        // diagnostic AND make clear it works while the gate is armed (it
        // bypasses the boot refusal), so it is not "re-run the command that
        // just refused" advice.
        assert!(
            msg.contains(&format!("doctor --posture {POSTURE_ENTERPRISE_FEDERATION}")),
            "remediation must name the diagnostic: {msg}"
        );
        assert!(
            msg.contains("bypasses") && msg.contains("armed"),
            "remediation must state the diagnostic works while the gate is armed: {msg}"
        );
    }

    // ------------------------------------------------------------------
    // #3061 — backend-aware at-rest control (check #15). On a postgres://
    // backend the sqlcipher predicate (a SQLite build feature) is
    // UNSATISFIABLE, so #15 is a COMPENSATING control: DSN sslmode=verify-full
    // (machine-checked) AND AI_MEMORY_PG_AT_REST_ATTESTED (operator-vouched).
    // ------------------------------------------------------------------

    #[test]
    fn dsn_pins_sslmode_verify_full_parser_3061() {
        // No env — pure DSN string parsing.
        assert_eq!(
            dsn_pins_sslmode_verify_full("postgres://u@db.internal/mem?sslmode=verify-full"),
            PIN_PROVABLE
        );
        assert_eq!(
            dsn_pins_sslmode_verify_full(
                "postgres://u@h/db?application_name=x&sslmode=verify-full"
            ),
            PIN_PROVABLE
        );
        // Case-insensitive value; libpq accepts the mode regardless of case.
        assert_eq!(
            dsn_pins_sslmode_verify_full("postgres://u@h/db?sslmode=Verify-Full"),
            PIN_PROVABLE
        );
        // Weaker / absent modes fail CLOSED (control does not open).
        assert!(!dsn_pins_sslmode_verify_full(
            "postgres://u@h/db?sslmode=require"
        ));
        assert!(!dsn_pins_sslmode_verify_full("postgres://u@h/db"));
        assert!(!dsn_pins_sslmode_verify_full("postgres://u@h/db?sslmode="));
        // libpq LAST-wins: a trailing weaker mode masks an earlier strong one.
        assert!(!dsn_pins_sslmode_verify_full(
            "postgres://u@h/db?sslmode=verify-full&sslmode=require"
        ));
        // …and the inverse: a trailing verify-full wins.
        assert_eq!(
            dsn_pins_sslmode_verify_full("postgres://u@h/db?sslmode=require&sslmode=verify-full"),
            PIN_PROVABLE
        );
    }

    /// Sets the fully-hardened federation env AND points the resolved store
    /// at a postgres:// DSN, so check #15 evaluates the COMPENSATING pg
    /// at-rest control instead of the sqlcipher predicate. Returns the
    /// fingerprints tempfile (kept alive by the caller).
    fn set_postgres_backend<'lock>(
        lock: &'lock super::hardened_env_fixture_tests::EnvLockGuard<'static>,
        dsn: &str,
    ) -> super::hardened_env_fixture_tests::PostureEnv<'lock> {
        let fp = set_fully_hardened_env(lock);
        unsafe {
            std::env::set_var(crate::store_url::STORE_URL_ENV, dsn);
        }
        fp
    }

    #[cfg(feature = "sal-postgres")] // #4434: a pin is provable only with sal-postgres
    #[test]
    fn postgres_backend_compensating_control_passes_and_lets_gate_arm_3061() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::postgres_backend_compensating_control_passes_and_lets_gate_arm_3061",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp =
            set_postgres_backend(&_g, "postgres://u@db.internal:5432/mem?sslmode=verify-full");
        unsafe {
            std::env::set_var(ENV_PG_AT_REST_ATTESTED, "1");
        }

        let checks = evaluate(&AppConfig::default());
        assert_eq!(
            checks.len(),
            ENTERPRISE_FEDERATION_CHECK_COUNT,
            "backend-aware #15 must not change the check COUNT (#3061)"
        );
        // The at-rest control is the compensating pg control, NOT sqlcipher.
        let c = find(&checks, ENV_PG_AT_REST_ATTESTED);
        assert!(
            c.pass,
            "compensating pg at-rest control must PASS with verify-full + attestation: {c:?}"
        );
        assert!(
            c.control.contains("COMPENSATING"),
            "control label must conspicuously say COMPENSATING (operator-vouched): {:?}",
            c.control
        );
        assert!(
            checks
                .iter()
                .all(|c| c.control != crate::encryption::ENV_ENCRYPT_AT_REST),
            "the sqlcipher predicate must NOT appear on a postgres backend"
        );
        // The whole point: with #15 satisfiable on pg, `all_pass` is true even
        // on a NON-sqlcipher binary, so the #17 boot gate can arm a certified
        // pg node (pre-#3061 #15 was permanently FAIL on pg).
        assert!(
            all_pass(&checks),
            "a fully-hardened pg node with the compensating control satisfied must pass overall \
             so #17 can arm (this is unsatisfiable pre-#3061)"
        );
    }

    #[cfg(feature = "sal-postgres")] // #4434: a pin is provable only with sal-postgres
    #[test]
    fn postgres_backend_fails_without_attestation_3061() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::postgres_backend_fails_without_attestation_3061",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        // verify-full pinned, but the operator attestation is UNSET.
        let _fp = set_postgres_backend(&_g, "postgres://u@db.internal/mem?sslmode=verify-full");

        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, ENV_PG_AT_REST_ATTESTED);
        assert!(
            !c.pass,
            "the machine-checked TLS half alone must NOT pass the control — the operator vouch \
             is required: {c:?}"
        );
        assert!(c.actual.contains("sslmode=verify-full=true"));
        assert!(!all_pass(&checks));
    }

    #[test]
    fn postgres_backend_fails_without_verify_full_3061() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::postgres_backend_fails_without_verify_full_3061",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        // Attested, but the DSN pins a WEAKER TLS mode than verify-full.
        let _fp = set_postgres_backend(&_g, "postgres://u@db.internal/mem?sslmode=require");
        unsafe {
            std::env::set_var(ENV_PG_AT_REST_ATTESTED, "1");
        }

        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, ENV_PG_AT_REST_ATTESTED);
        assert!(
            !c.pass,
            "the operator vouch alone must NOT pass the control — sslmode=verify-full is \
             required so a MITM cannot read the at-rest ciphertext key material in flight: {c:?}"
        );
        assert!(c.actual.contains("sslmode=verify-full=false"));
        assert!(!all_pass(&checks));
    }

    /// #3866 — a Unix-socket DSN carrying `sslmode=verify-full` must NOT
    /// render check #15 as a pinned floor: the transport cannot carry TLS,
    /// the daemon cannot open it, and a PASS here was a false attestation.
    #[test]
    fn postgres_backend_over_unix_socket_is_not_a_pinned_floor_3866() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::postgres_backend_over_unix_socket_is_not_a_pinned_floor_3866",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        // No attestation env is set here on purpose: the pin is the TLS half,
        // and the `actual` text must name the transport so the FAIL cannot be
        // read as "just the attestation is missing" (this also keeps the
        // file's env-mutation count at its #3517 baseline).
        let _fp = set_postgres_backend(
            &_g,
            "postgres:///mem?host=/var/run/postgresql&sslmode=verify-full",
        );

        let checks = evaluate(&AppConfig::default());
        let c = find(&checks, ENV_PG_AT_REST_ATTESTED);
        assert!(
            !c.pass,
            "verify-full on a Unix-socket transport encrypts nothing; the control must FAIL: {c:?}"
        );
        assert!(
            c.actual.contains("sslmode=verify-full=false"),
            "{}",
            c.actual
        );
        assert!(
            c.actual.contains("unix-socket host=/var/run/postgresql"),
            "the transport is named, not inferred from the query string: {}",
            c.actual
        );
        assert!(!all_pass(&checks));
    }

    #[test]
    fn boot_gate_passes_when_required_and_posture_satisfied_or_only_sqlcipher_missing() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::boot_gate_passes_when_required_and_posture_satisfied_or_only_sqlcipher_missing",
        ) {
            return;
        }
        let _g = env_lock();
        clear_all(&_g);
        let _cleanup = EnvGuard(&_g);
        let _fp_file = set_fully_hardened_env(&_g);
        unsafe {
            std::env::set_var(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE, "1");
        }
        let app_config = AppConfig::default();
        let result = enforce_at_boot_pre_runtime(&app_config);
        if crate::build_features::has_feature("sqlcipher") {
            assert!(result.is_ok(), "expected boot to proceed: {result:?}");
        } else {
            let err = result.unwrap_err();
            assert!(format!("{err}").contains("sqlcipher"));
        }
    }

    #[test]
    fn parse_posture_gate_flag_is_tristate_and_fails_closed_on_unknown_8752() {
        assert!(!parse_enterprise_federation_posture_required(None).expect("unset disarms"));
        for truthy in ["1", "true", "TRUE", " yes ", "On"] {
            assert!(
                parse_enterprise_federation_posture_required(Some(truthy)).expect("truthy arms"),
                "expected {truthy:?} to arm"
            );
        }
        for falsy in ["0", "false", "FALSE", " no ", "Off"] {
            assert!(
                !parse_enterprise_federation_posture_required(Some(falsy)).expect("falsy disarms"),
                "expected {falsy:?} to disarm"
            );
        }
        for bad in [
            "enforce", "required", "enabled", "y", "", "   ", "2", "strict",
        ] {
            let err = parse_enterprise_federation_posture_required(Some(bad))
                .expect_err(&format!("expected {bad:?} to fail closed"));
            let msg = format!("{err}");
            assert!(
                msg.contains(ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE),
                "error must name the env var for {bad:?}: {msg}"
            );
            assert!(
                msg.contains("\"1\"") && msg.contains("\"0\""),
                "error must list accepted tokens for {bad:?}: {msg}"
            );
        }
    }

    #[test]
    fn golden_parity_evaluate_vs_evaluate_with_policy_all_25_checks_10749() {
        if crate::config::run_env_isolated_child_or_spawn(
            "enterprise_federation_posture::tests::golden_parity_evaluate_vs_evaluate_with_policy_all_25_checks_10749",
        ) {
            return;
        }
        let lock = hardened_env_fixture_tests::EnvLockGuard::acquire();
        let app_config = AppConfig::default();

        // Bare / standard environment parity across all 25 checks.
        {
            let _bare = hardened_env_fixture_tests::PostureEnv::bare(&lock);
            let snap = crate::effective_policy::EnvSnapshot::from_process();
            let policy =
                crate::effective_policy::EffectivePolicy::resolve(&app_config, &snap).unwrap();
            let legacy = evaluate(&app_config);
            let via_policy = evaluate_with_policy(&app_config, &policy);
            assert_eq!(legacy.len(), ENTERPRISE_FEDERATION_CHECK_COUNT);
            assert_eq!(legacy, via_policy, "bare posture parity drifted");
        }

        // Fully hardened enterprise-federation environment parity across all 25 checks.
        {
            let _hard = hardened_env_fixture_tests::PostureEnv::fully_hardened(&lock);
            let snap = crate::effective_policy::EnvSnapshot::from_process();
            let policy =
                crate::effective_policy::EffectivePolicy::resolve(&app_config, &snap).unwrap();
            let legacy = evaluate(&app_config);
            let via_policy = evaluate_with_policy(&app_config, &policy);
            assert_eq!(legacy.len(), ENTERPRISE_FEDERATION_CHECK_COUNT);
            assert_eq!(legacy, via_policy, "hardened posture parity drifted");
        }
    }
}

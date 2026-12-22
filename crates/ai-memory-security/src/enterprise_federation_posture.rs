// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 §5.3 — pure L1 contracts for the certified ENTERPRISE-FEDERATION
//! posture.
//!
//! The live composite evaluator (`evaluate*`, `enforce_at_boot_pre_runtime`,
//! and the per-check collectors referencing L3–L5 subsystems) lives in L5b
//! `crate::daemon_runtime::enterprise_posture` (#10749 Phase 3A), keeping this
//! L1 module free of every upward dependency.

use crate::security_profile::{is_falsy, is_truthy};

/// #9921 — the storage data-tier posture row (check #25, pure renderer).
pub mod pg_data_tier;
pub use pg_data_tier::{CONTROL_DATA_TIER, LivePgDataTierObservation};


/// The one certified posture name this module (and `doctor --posture`)
/// recognises.
pub const POSTURE_ENTERPRISE_FEDERATION: &str = "enterprise-federation";

/// Opt-in boot-refusing gate (§5.3 "validates and refuses to boot against").
pub const ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE: &str =
    "AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE";

/// #3061 — operator attestation that the postgres data volume / tablespace
/// is encrypted at rest.
pub const ENV_PG_AT_REST_ATTESTED: &str = "AI_MEMORY_PG_AT_REST_ATTESTED";

/// Number of [`PostureCheck`]s the composite evaluator returns (pinned for
/// `scripts/check-docs-vs-ssot.sh` and integration tests).
pub const ENTERPRISE_FEDERATION_CHECK_COUNT: usize = 25;

/// `tracing` target for the §5.3 boot-banner rows.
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
    /// Exact remediation — what to change to clear a FAIL. Empty on a PASS.
    pub remediation: String,
}

pub mod facts;

/// Shared "actual" rendering for an unset default-ON `AI_MEMORY_FED_REQUIRE_*` env.
pub const MSG_UNSET_DEFAULTS_STRICT: &str = "(unset — defaults strict)";

pub fn check(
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

/// Machine check that a `postgres://` DSN pins `sslmode=verify-full` (#3061 / #3705 / #4434).
#[must_use]
pub fn dsn_pins_sslmode_verify_full(dsn: &str) -> bool {
    crate::transit_encryption::dsn_pins_sslmode_verify_full(dsn)
}

/// `true` iff every [`PostureCheck`] in `checks` passed.
#[must_use]
pub fn all_pass(checks: &[PostureCheck]) -> bool {
    checks.iter().all(|c| c.pass)
}

/// Parse the tri-state [`ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE`] opt-in
/// gate (#8752).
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

/// Resolve [`ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE`] from the active
/// `EffectivePolicy` or process environment (#8752).
///
/// # Errors
/// Propagates the parse error for any unrecognised or non-UTF-8 token
/// (fail-closed).
pub fn resolve_enterprise_federation_posture_required() -> anyhow::Result<bool> {
    if let Some(res) = crate::effective_policy::EffectivePolicy::with_current(|p| {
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
/// value (fail-closed).
#[must_use]
pub fn enterprise_federation_posture_required() -> bool {
    resolve_enterprise_federation_posture_required().unwrap_or(true)
}


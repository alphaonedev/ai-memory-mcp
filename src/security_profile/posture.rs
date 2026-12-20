// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Security posture token parsing, resolution, and pin-report types for
//! [`super`].

use anyhow::{Result, bail};

/// Env var selecting the process-wide security posture.
pub const ENV_SECURITY_PROFILE: &str = "AI_MEMORY_SECURITY_PROFILE";

/// #3146/#3147 (pm-v3.1 hardcoded-literal gate) — the ONE spelling of the
/// `asi-hard` refusal preamble. Every boot refusal attributed to this posture
/// (here, and [`crate::identity::keypair::public_only_refusal`]) opens with it,
/// so operators can grep one phrase for "the posture stopped my boot" and a
/// rename can never leave half the fleet's messages behind.
pub const ASI_HARD_REFUSAL_PREFIX: &str = "security posture \"asi-hard\"";

/// The named security posture. `Standard` is the compiled default (every
/// knob keeps its own default); `AsiHard` engages the pin-and-refuse set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityPosture {
    /// Every security knob keeps its individual default (legacy).
    Standard,
    /// The hardened, no-disable posture — pins the fail-closed set ON and
    /// refuses any loosening override.
    AsiHard,
}

impl SecurityPosture {
    /// The canonical wire token for this posture.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::AsiHard => "asi-hard",
        }
    }

    /// Parse a posture token (case-insensitive, trimmed). `standard` /
    /// `default` / empty → [`Self::Standard`]; `asi-hard` (with `-`, `_`,
    /// or no separator) → [`Self::AsiHard`]. Any other token is an error
    /// so a typo in the hardened posture selector fails LOUDLY rather than
    /// silently booting Standard.
    ///
    /// # Errors
    /// Returns an error for an unrecognised posture token.
    pub fn parse(token: &str) -> Result<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "" | "standard" | "default" | "normal" => Ok(Self::Standard),
            "asi-hard" | "asi_hard" | "asihard" | "hard" => Ok(Self::AsiHard),
            other => bail!(
                "unrecognised {ENV_SECURITY_PROFILE} value {other:?} \
                 (expected \"standard\" or \"asi-hard\")"
            ),
        }
    }

    /// Resolve the posture from [`ENV_SECURITY_PROFILE`]. An unset var is
    /// [`Self::Standard`]; an unrecognised value is an error (fail-loud).
    ///
    /// # Errors
    /// Propagates the parse error for an unrecognised token.
    pub fn resolve() -> Result<Self> {
        if let Some(posture) = crate::effective_policy::EffectivePolicy::with_current(|p| p.posture)
        {
            return Ok(posture);
        }
        match std::env::var(ENV_SECURITY_PROFILE) {
            Ok(v) => Self::parse(&v),
            Err(std::env::VarError::NotPresent) => Ok(Self::Standard),
            Err(std::env::VarError::NotUnicode(_)) => bail!(
                "{ENV_SECURITY_PROFILE} is not valid UTF-8 \
                 (expected \"standard\" or \"asi-hard\")"
            ),
        }
    }
}

impl std::fmt::Display for SecurityPosture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the process is running under the `asi-hard` posture. Cheap
/// env read; consulted by boot-time checks that must behave fail-closed
/// under the hardened posture even for config-backed (non-env) knobs —
/// e.g. the governance `require_operator_pubkey` boot check treats
/// `asi-hard` as `require_operator_pubkey = true`.
#[must_use]
pub fn is_asi_hard() -> bool {
    matches!(SecurityPosture::resolve(), Ok(SecurityPosture::AsiHard))
}

/// What happened to one knob during enforcement (for the boot log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinAction {
    /// The knob was unset; the posture pinned it to the hard value.
    PinnedFromUnset,
    /// The operator had already set the knob at-or-above the hard floor.
    AlreadyCompliant,
}

/// One knob's enforcement outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinReport {
    /// The env var pinned.
    pub env: &'static str,
    /// The effective (hard) value now in force.
    pub effective: &'static str,
    /// Whether it was pinned from unset or was already compliant.
    pub action: PinAction,
}

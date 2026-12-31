// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (`#10838`) — first-class, non-downgradeable `AuthorityOrigin` and
//! sticky taint provenance on [`super::Memory`].
//!
//! Forms a closed, totally-ordered trust-origin lattice:
//!
//! ```text
//! ExternalUntrusted < PeerAgent < AgentInference < VerifiedEvidence < OperatorDirective
//! ```
//!
//! - `OperatorDirective`: privileged operator/admin instruction; stamping it
//!   requires an authenticated operator/admin identity or verified operator
//!   signature (fail-closed refusal for non-operators).
//! - `VerifiedEvidence`: empirically verified artifact/measurement.
//! - `AgentInference`: default for ordinary agent-authored writes and pre-v1.1.0
//!   rows (matches SQL `DEFAULT 'agent_inference'`).
//! - `PeerAgent`: claim/rule originating from a peer agent (Viktor swarm
//!   viral-rule defense); sticky across derivations and cannot escalate to
//!   `OperatorDirective`.
//! - `ExternalUntrusted`: lowest-trust floor (external web pages, feeds, pasted
//!   untrusted text); sticky across `memory_reflect` and `memory_consolidate`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Canonical SAL permission-denied action slug when a non-operator attempts to
/// mint an [`AuthorityOrigin::OperatorDirective`] memory on store.
pub const ACTION_STORE_AUTHORITY_ORIGIN: &str = "store_authority_origin";

/// Canonical SAL permission-denied action slug when a non-operator attempts to
/// mutate or elevate [`AuthorityOrigin::OperatorDirective`] on update.
pub const ACTION_UPDATE_AUTHORITY_ORIGIN: &str = "update_authority_origin";

// Closed, totally-ordered authority-origin lattice for Memory (plain `//` keeps
// schemars JSON schema compact as `"enum": [...]`).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[schemars(
    description = "external_untrusted|peer_agent|agent_inference|verified_evidence|operator_directive"
)]
pub enum AuthorityOrigin {
    // Untrusted external text (web pages, market feeds, pasted third-party content).
    ExternalUntrusted,
    // Claim or rule originated by a peer agent; sticky taint cannot escalate.
    PeerAgent,
    // Ordinary caller/agent inference (default for pre-v1.1.0 rows).
    #[default]
    AgentInference,
    // Grounded empirical evidence or verified measurement.
    VerifiedEvidence,
    // Privileged operator/admin directive (requires operator/admin identity or signature).
    OperatorDirective,
}

impl AuthorityOrigin {
    /// Exhaustive list of all variants in ascending trust order.
    pub const ALL: [Self; 5] = [
        Self::ExternalUntrusted,
        Self::PeerAgent,
        Self::AgentInference,
        Self::VerifiedEvidence,
        Self::OperatorDirective,
    ];

    /// Stable wire and SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExternalUntrusted => "external_untrusted",
            Self::PeerAgent => "peer_agent",
            Self::AgentInference => "agent_inference",
            Self::VerifiedEvidence => "verified_evidence",
            Self::OperatorDirective => "operator_directive",
        }
    }

    /// Strict parser for canonical wire/SQL tokens (case-sensitive).
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "external_untrusted" => Some(Self::ExternalUntrusted),
            "peer_agent" => Some(Self::PeerAgent),
            "agent_inference" => Some(Self::AgentInference),
            "verified_evidence" => Some(Self::VerifiedEvidence),
            "operator_directive" => Some(Self::OperatorDirective),
            _ => None,
        }
    }

    /// Whether this origin represents sticky taint (`ExternalUntrusted` or `PeerAgent`).
    #[must_use]
    pub const fn is_tainted(self) -> bool {
        matches!(self, Self::ExternalUntrusted | Self::PeerAgent)
    }

    /// Lattice meet (lowest-trust sticky taint join).
    #[must_use]
    pub fn join_taint(self, other: Self) -> Self {
        self.min(other)
    }

    /// Minimum (most-tainted) origin across `origins`. Returns `AgentInference`
    /// when `origins` is empty so derived passes never synthesize a higher
    /// authority out of an empty set.
    #[must_use]
    pub fn min_over<I: IntoIterator<Item = Self>>(origins: I) -> Self {
        origins.into_iter().min().unwrap_or(Self::AgentInference)
    }

    /// Compute the effective origin for a derived memory (`memory_reflect` /
    /// `memory_consolidate`) given a `requested` origin and the source origins:
    /// sticky taint guarantees `effective <= min(sources)` and
    /// `effective <= requested`.
    #[must_use]
    pub fn propagate_derived<I: IntoIterator<Item = Self>>(requested: Self, sources: I) -> Self {
        let mut iter = sources.into_iter();
        match iter.next() {
            None => requested.min(Self::AgentInference),
            Some(first) => {
                let floor = iter.fold(first, Self::join_taint);
                requested.join_taint(floor)
            }
        }
    }
}

impl std::fmt::Display for AuthorityOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for AuthorityOrigin {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s).ok_or_else(|| {
            let expected = Self::ALL
                .iter()
                .map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            format!("invalid authority_origin '{s}' (expected one of: {expected})")
        })
    }
}

/// Exact refusal reason when a non-operator attempts to stamp `OperatorDirective`.
pub const OPERATOR_DIRECTIVE_REFUSAL: &str = "authority_origin 'operator_directive' requires authenticated operator/admin identity or verified operator signature";

/// Enforce privilege check on write: only an authenticated operator/admin
/// identity (or verified operator signature) may stamp `OperatorDirective`.
///
/// # Errors
/// Returns [`OPERATOR_DIRECTIVE_REFUSAL`] when `requested == OperatorDirective`
/// and `!is_operator`.
#[must_use = "privilege check result must be enforced"]
pub fn validate_authority_origin_write(
    requested: AuthorityOrigin,
    is_operator: bool,
) -> Result<AuthorityOrigin, String> {
    if requested == AuthorityOrigin::OperatorDirective && !is_operator {
        return Err(OPERATOR_DIRECTIVE_REFUSAL.to_string());
    }
    Ok(requested)
}

/// Enforce privilege + non-laundering check on update:
/// 1. Non-operators can never set `OperatorDirective`.
/// 2. Non-operators can never promote a tainted (`ExternalUntrusted` /
///    `PeerAgent`) memory to a higher authority origin.
///
/// # Errors
/// Returns an exact refusal string when privilege or taint monotonicity is violated.
#[must_use = "update authority check result must be enforced"]
pub fn validate_authority_origin_update(
    existing: AuthorityOrigin,
    requested: AuthorityOrigin,
    is_operator: bool,
) -> Result<AuthorityOrigin, String> {
    validate_authority_origin_write(requested, is_operator)?;
    if existing.is_tainted() && requested > existing && !is_operator {
        return Err(format!(
            "authority_origin cannot be promoted from '{}' to '{}' without operator authority",
            existing.as_str(),
            requested.as_str()
        ));
    }
    Ok(requested)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lattice_order_and_roundtrip_exhaustive() {
        for pair in AuthorityOrigin::ALL.windows(2) {
            assert!(pair[0] < pair[1], "{:?} must be < {:?}", pair[0], pair[1]);
        }
        for origin in AuthorityOrigin::ALL {
            let s = origin.as_str();
            assert_eq!(AuthorityOrigin::parse_str(s), Some(origin));
            assert_eq!(s.parse::<AuthorityOrigin>().ok(), Some(origin));
            assert_eq!(origin.to_string(), s);
            let json = serde_json::to_string(&origin).expect("serialize");
            let back: AuthorityOrigin = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, origin);
        }
        assert_eq!(AuthorityOrigin::default(), AuthorityOrigin::AgentInference);
        assert!(AuthorityOrigin::parse_str("OperatorDirective").is_none());
        assert!(AuthorityOrigin::parse_str("").is_none());
        assert!("bogus".parse::<AuthorityOrigin>().is_err());
    }

    #[test]
    fn sticky_taint_propagation_exhaustive_pairs() {
        for a in AuthorityOrigin::ALL {
            for b in AuthorityOrigin::ALL {
                let joined = a.join_taint(b);
                assert!(joined <= a && joined <= b);
                if a == AuthorityOrigin::ExternalUntrusted
                    || b == AuthorityOrigin::ExternalUntrusted
                {
                    assert_eq!(joined, AuthorityOrigin::ExternalUntrusted);
                }
            }
        }
        assert_eq!(
            AuthorityOrigin::propagate_derived(
                AuthorityOrigin::VerifiedEvidence,
                [
                    AuthorityOrigin::OperatorDirective,
                    AuthorityOrigin::ExternalUntrusted
                ]
            ),
            AuthorityOrigin::ExternalUntrusted
        );
        assert_eq!(
            AuthorityOrigin::propagate_derived(
                AuthorityOrigin::OperatorDirective,
                [AuthorityOrigin::AgentInference, AuthorityOrigin::PeerAgent]
            ),
            AuthorityOrigin::PeerAgent
        );
        assert_eq!(
            AuthorityOrigin::propagate_derived(AuthorityOrigin::OperatorDirective, []),
            AuthorityOrigin::AgentInference
        );
        assert_eq!(
            AuthorityOrigin::min_over([]),
            AuthorityOrigin::AgentInference
        );
    }

    #[test]
    fn write_and_update_privilege_matrix() {
        // Non-operator refused OperatorDirective on write.
        assert_eq!(
            validate_authority_origin_write(AuthorityOrigin::OperatorDirective, false),
            Err(OPERATOR_DIRECTIVE_REFUSAL.to_string())
        );
        // Operator allowed OperatorDirective on write.
        assert_eq!(
            validate_authority_origin_write(AuthorityOrigin::OperatorDirective, true),
            Ok(AuthorityOrigin::OperatorDirective)
        );
        // Non-operator allowed all other origins on write.
        for origin in [
            AuthorityOrigin::ExternalUntrusted,
            AuthorityOrigin::PeerAgent,
            AuthorityOrigin::AgentInference,
            AuthorityOrigin::VerifiedEvidence,
        ] {
            assert_eq!(validate_authority_origin_write(origin, false), Ok(origin));
        }

        // Update cannot launder ExternalUntrusted or PeerAgent upward without operator.
        assert!(
            validate_authority_origin_update(
                AuthorityOrigin::ExternalUntrusted,
                AuthorityOrigin::AgentInference,
                false
            )
            .is_err()
        );
        assert!(
            validate_authority_origin_update(
                AuthorityOrigin::PeerAgent,
                AuthorityOrigin::VerifiedEvidence,
                false
            )
            .is_err()
        );
        // Downgrading taint further (PeerAgent -> ExternalUntrusted) is allowed.
        assert_eq!(
            validate_authority_origin_update(
                AuthorityOrigin::PeerAgent,
                AuthorityOrigin::ExternalUntrusted,
                false
            ),
            Ok(AuthorityOrigin::ExternalUntrusted)
        );
        // Operator can reclassify explicitly.
        assert_eq!(
            validate_authority_origin_update(
                AuthorityOrigin::PeerAgent,
                AuthorityOrigin::OperatorDirective,
                true
            ),
            Ok(AuthorityOrigin::OperatorDirective)
        );
    }
}

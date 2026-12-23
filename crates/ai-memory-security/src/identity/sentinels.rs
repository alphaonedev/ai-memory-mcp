// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Reserved caller-identity sentinels — the SSOT for every internal /
//! system principal string the substrate compares against, stamps on
//! rows, or carves out of cross-tenant ownership gates (#1558
//! identity-sentinel remediation).
//!
//! Scattering these as inline literals is a security hazard, not a
//! style nit: the cross-tenant ownership gates exempt callers whose
//! principal EQUALS one of these strings, so a one-character drift
//! between the site that CONSTRUCTS a privileged
//! [`crate::store::CallerContext`] and the gate that COMPARES against
//! it silently changes an authz decision. The wire-side rejection list
//! [`crate::validate::RESERVED_AGENT_IDS`] is built from these consts,
//! keeping the "reject wire callers claiming internal names" property
//! mechanically in sync with the construction sites.
//!
//! Note the deliberate distinction from
//! [`crate::identity::keypair::DAEMON_KEYPAIR_LABEL`]: that const is a
//! key-file LABEL (which file on disk holds the daemon's Ed25519
//! signing key); [`DAEMON_PRINCIPAL`] here is a CALLER IDENTITY. They
//! share the string `"daemon"` today but govern different mechanisms,
//! so each is named for its own semantic.

pub use crate::models::sentinels::{
    AI_AGENT_ID_PREFIX, AI_CURATOR, AI_HTTP, AI_HTTP_INTERNAL, AI_MIGRATE, AI_OPERATOR,
    ANONYMOUS_REQ_PREFIX, ANONYMOUS_RESOLVE_FAILED, DAEMON_PRINCIPAL, EMBEDDING_BACKFILL,
    EXPORT_INTERNAL, FEDERATION_CATCHUP, GOVERNANCE_INTERNAL, SUBSCRIPTION_DISPATCH,
    SYSTEM_PRINCIPAL, WAKE_HUB_PRODUCER,
};

/// Resolve-failure sentinel: stamped as the caller when HTTP/MCP
/// agent-id resolution ERRORS (invalid header/param shape). Ownership
/// gates treat it as "not an owner of anything"; it must never match a
/// stored `metadata.agent_id`.
///
/// Kept in `identity::sentinels` (not lifted to `models::sentinels`) to
/// preserve the `#9616` security ratchet allowlist (`Exactly(2)` here,
/// zero unallowlisted hits elsewhere).
pub const ANONYMOUS_INVALID: &str = "anonymous:invalid";

#[cfg(test)]
mod tests {
    use super::*;

    /// The reserved-name rejection list must carry every privileged
    /// principal const above — a const added here without a matching
    /// `RESERVED_AGENT_IDS` entry would let a wire caller claim it.
    #[test]
    fn reserved_agent_ids_cover_all_privileged_sentinels() {
        for s in [
            DAEMON_PRINCIPAL,
            SYSTEM_PRINCIPAL,
            FEDERATION_CATCHUP,
            SUBSCRIPTION_DISPATCH,
            AI_HTTP_INTERNAL,
            AI_MIGRATE,
            EXPORT_INTERNAL,
            GOVERNANCE_INTERNAL,
            EMBEDDING_BACKFILL,
            WAKE_HUB_PRODUCER,
            AI_CURATOR,
        ] {
            assert!(
                crate::validate::RESERVED_AGENT_IDS.contains(&s),
                "privileged sentinel `{s}` missing from RESERVED_AGENT_IDS"
            );
        }
    }
}

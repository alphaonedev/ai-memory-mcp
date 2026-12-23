// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8444 - thin compatibility re-export of [`ai_memory_a2a`], the pure Google
//! Agent2Agent (A2A 1.0) protocol layer.
//!
//! S1 exposes the JSON-RPC binding ONLY. The `A2A-Version` rule
//! ([`check_version`]) is enforced on that binding; if a REST binding is ever
//! added it must call the same check so the gap cannot reappear.

pub use ai_memory_a2a::*;

/// System metadata key: the AUTHENTICATED agent id the inbound content is
/// attributed to. Re-exported from [`crate::role_grounding`] (#8443/#8682) so
/// there is a single source of truth for the key.
pub use crate::role_grounding::META_CONTENT_PRINCIPAL;

/// System metadata stamped onto an inbound A2A inbox memory at formation:
/// `content_principal` is the AUTHENTICATED agent id (from the credential,
/// never a header or the body), validated and stamped via #8443
/// [`crate::role_grounding`], and `a2a_role` is the remote-chosen role label.
#[must_use]
pub fn system_stamp(
    authenticated_agent: &str,
    role: &str,
) -> serde_json::Map<String, serde_json::Value> {
    let mut metadata = serde_json::Value::Object(serde_json::Map::new());
    let principal =
        crate::role_grounding::ContentPrincipal::from_agent_id_or_unknown(authenticated_agent);
    crate::role_grounding::stamp_content_principal(&mut metadata, &principal);
    let mut m = match metadata {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    m.insert(
        ai_memory_a2a::META_A2A_ROLE.to_string(),
        serde_json::Value::String(role.to_string()),
    );
    m
}

#[cfg(test)]
mod stamp_tests {
    use super::*;

    #[test]
    fn stamp_carries_authenticated_principal_and_role_label() {
        assert_eq!(
            META_CONTENT_PRINCIPAL,
            crate::role_grounding::META_CONTENT_PRINCIPAL
        );
        let m = system_stamp("alice", "ROLE_AGENT");
        assert_eq!(m[META_CONTENT_PRINCIPAL], "alice");
        assert_eq!(m[META_A2A_ROLE], "ROLE_AGENT");
    }

    #[test]
    fn system_stamp_degrades_invalid_principal_to_unknown_8682() {
        for bad in ["", "owner", "OWNER", "mixed", "../../etc"] {
            let m = system_stamp(bad, "ROLE_USER");
            assert_eq!(
                m[META_CONTENT_PRINCIPAL],
                crate::role_grounding::PRINCIPAL_UNKNOWN,
                "invalid principal {bad:?} must fail closed to unknown"
            );
            assert_eq!(m[META_A2A_ROLE], "ROLE_USER");
        }
    }
}

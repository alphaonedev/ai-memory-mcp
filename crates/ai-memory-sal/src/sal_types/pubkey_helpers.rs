// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic agent pubkey-history validation and registration-downgrade
//! helpers lifted from `crate::storage::pubkey_history` (`ai-memory-sal` L3 leaf).

use anyhow::Context as _;

use crate::models::{Memory, field_names};

/// Clear a stale registration signature after bind/rotate/revoke changes its
/// signed bytes.
pub fn downgrade_registration_attestation(value: &mut serde_json::Value) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };
    obj.remove(field_names::WRITE_SIGNATURE);
    obj.insert(
        field_names::ATTEST_LEVEL.to_string(),
        serde_json::Value::String(
            crate::identity::verify::AttestLevel::Claimed
                .as_str()
                .to_string(),
        ),
    );
}

/// Strip unproven `agent_pubkey` / `pubkey_bound_at` bindings from `_agents`
/// registration rows and downgrade any stale registration signature.
pub fn strip_unproven_agent_pubkey_binding(mem: &mut Memory) -> bool {
    if mem.namespace != crate::models::AGENTS_NAMESPACE {
        return false;
    }

    fn strip_pair(value: &mut serde_json::Value) -> bool {
        let Some(obj) = value.as_object_mut() else {
            return false;
        };
        let key = obj.remove(field_names::AGENT_PUBKEY).is_some();
        let bound = obj.remove(field_names::PUBKEY_BOUND_AT).is_some();
        key || bound
    }

    let mut stripped = strip_pair(&mut mem.metadata);
    const MAX_MIRRORED_CONTENT_BYTES: usize = 256 * 1024;
    let mut mirrored = if mem.content.len() <= MAX_MIRRORED_CONTENT_BYTES
        && (mem.content.contains(field_names::AGENT_PUBKEY)
            || mem.content.contains(field_names::PUBKEY_BOUND_AT))
    {
        use serde::Deserialize as _;
        let mut de = serde_json::Deserializer::from_str(&mem.content);
        serde_json::Value::deserialize(&mut de)
            .ok()
            .filter(|_| de.end().is_ok())
    } else {
        None
    };
    if let Some(mirrored) = mirrored.as_mut()
        && strip_pair(mirrored)
    {
        stripped = true;
    }
    if stripped {
        downgrade_registration_attestation(&mut mem.metadata);
        if let Some(mirrored) = mirrored.as_mut() {
            downgrade_registration_attestation(mirrored);
            if let Ok(encoded) = serde_json::to_string(mirrored) {
                mem.content = encoded;
            }
        }
    }
    stripped
}

pub use crate::identity::pubkey_version::{
    SelectedAttestationKeys, select_agent_pubkey_version_at,
    select_agent_pubkey_versions_for_attestation, select_agent_pubkey_versions_with_revocations,
};

/// Refuse a key-history transition whose wall-clock stamp would make the
/// append-only ledger non-monotonic.
///
/// # Errors
///
/// Fails closed on unparseable timestamps or non-monotonic transitions.
pub fn validate_agent_pubkey_transition_time(
    bound_at: &str,
    superseded_at: Option<&str>,
    proposed_at: &str,
) -> anyhow::Result<()> {
    let bound = chrono::DateTime::parse_from_rfc3339(bound_at)
        .context("parsing latest pubkey history bound_at")?;
    let proposed = chrono::DateTime::parse_from_rfc3339(proposed_at)
        .context("parsing proposed pubkey history transition time")?;
    if proposed <= bound {
        anyhow::bail!("pubkey history transition time must be after the latest bound_at");
    }
    if let Some(superseded_at) = superseded_at {
        let superseded = chrono::DateTime::parse_from_rfc3339(superseded_at)
            .context("parsing latest pubkey history superseded_at")?;
        if superseded <= bound {
            anyhow::bail!("latest pubkey history row has a non-positive validity window");
        }
        if proposed < superseded {
            anyhow::bail!("pubkey history recovery time precedes the latest revocation");
        }
    }
    Ok(())
}

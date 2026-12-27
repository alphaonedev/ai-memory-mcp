// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! History-aware verifying-key lookup across DB `agent_pubkey_history`,
//! `agent_lineage` revocations, and on-disk archived `.pub.<ts>` keys
//! (`NHI-P0-3` / `NHI-P0-2`, `#10830`).

use ed25519_dalek::{Signature, VerifyingKey};
use std::path::Path;

use super::{SIGNATURE_LEN, VerifyError, lookup_peer_public_key_in, verify, verify_link_v2_or_v1};
use crate::identity::keypair;
use crate::identity::sign::{SignableLink, SignableLinkV2};

/// Parse an RFC3339 timestamp string into Unix seconds for historical key
/// lookup. Returns `None` if parsing fails.
#[must_use]
pub fn parse_rfc3339_unix_secs(rfc3339: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .ok()
        .map(|dt| dt.timestamp())
}

/// NHI-P0-3 (`#10830`) — unified history-aware verifying-key lookup across all
/// non-memory verification surfaces (links, bundles, skills, checkpoints,
/// signals, transitions, offloads, rewind intents).
///
/// Combines:
/// 1. The currently active `<agent_id>.pub` in the default key directory (if
///    not marked `.revoked`), AND
/// 2. Archived rotated public keys `<agent_id>.pub.<unix_secs>` whose archive
///    timestamp covers `at_ts` (i.e. `at_ts <= archive_ts + ATTEST_CREATED_AT_SKEW_SECS`,
///    or all non-revoked archived keys when `at_ts` is `None`).
///
/// Returned newest-first and deduplicated by raw 32-byte key. Callers with a
/// DB handle should prefer [`lookup_verifying_keys_at_with_history_and_revocations`]
/// to also consult `agent_pubkey_history` and `agent_lineage` revocations.
#[must_use]
pub fn lookup_verifying_keys_at(agent_id: &str, at_ts: Option<i64>) -> Vec<VerifyingKey> {
    if agent_id.is_empty() {
        return Vec::new();
    }
    let Ok(dir) = keypair::default_key_dir() else {
        return Vec::new();
    };
    lookup_verifying_keys_at_in(agent_id, at_ts, &dir)
}

/// Explicit-directory twin of [`lookup_verifying_keys_at`].
#[must_use]
pub fn lookup_verifying_keys_at_in(
    agent_id: &str,
    at_ts: Option<i64>,
    dir: &Path,
) -> Vec<VerifyingKey> {
    lookup_verifying_keys_at_with_history_and_revocations(agent_id, at_ts, Some(dir), None, &[])
}

/// NHI-P0-3 + NHI-P0-2 (`#10830`) — history-aware verifying-key lookup backed by
/// BOTH `agent_pubkey_history` (when provided by a DB-backed caller) AND
/// on-disk active + archived `<agent_id>.pub.<ts>` keys.
#[must_use]
pub fn lookup_verifying_keys_at_with_history(
    agent_id: &str,
    at_ts: Option<i64>,
    dir: Option<&Path>,
    history: Option<&[crate::models::pubkey_history::AgentPubkeyVersion]>,
) -> Vec<VerifyingKey> {
    lookup_verifying_keys_at_with_history_and_revocations(agent_id, at_ts, dir, history, &[])
}

/// NHI-P0-3 + NHI-P0-2 (`#10830`) — full history-aware verifying-key lookup
/// accepting BOTH `agent_pubkey_history` rows AND explicit `extra_revoked_b64`
/// keys (for example `agent_lineage` `LineageReason::Revocation` predecessors
/// even when `agent_pubkey_history` has zero rows).
///
/// Any key marked revoked in `history` (`revoked_at.is_some()`), listed in
/// `extra_revoked_b64`, or marked `.revoked` on disk is excluded from BOTH the
/// history results AND the on-disk results so revoked keys cannot verify
/// artifacts on any surface.
#[must_use]
pub fn lookup_verifying_keys_at_with_history_and_revocations(
    agent_id: &str,
    at_ts: Option<i64>,
    dir: Option<&Path>,
    history: Option<&[crate::models::pubkey_history::AgentPubkeyVersion]>,
    extra_revoked_b64: &[String],
) -> Vec<VerifyingKey> {
    if agent_id.is_empty() {
        return Vec::new();
    }
    let skew = crate::identity::attest::ATTEST_CREATED_AT_SKEW_SECS;
    let mut revoked_raw: Vec<[u8; ed25519_dalek::PUBLIC_KEY_LENGTH]> = Vec::new();
    let mut keys: Vec<VerifyingKey> = Vec::new();
    let mut push_unique = |vk: VerifyingKey, revoked: &[[u8; 32]]| {
        let raw = vk.to_bytes();
        if revoked.contains(&raw) || keys.iter().any(|k| k.to_bytes() == raw) {
            return;
        }
        keys.push(vk);
    };

    for pk in extra_revoked_b64 {
        if let Ok(vk) = keypair::decode_public_base64(pk) {
            let raw = vk.to_bytes();
            if !revoked_raw.contains(&raw) {
                revoked_raw.push(raw);
            }
        }
    }

    // 1. Collect revoked keys from DB history first so they filter disk keys too.
    if let Some(versions) = history {
        for row in versions {
            if row.revoked_at.is_some()
                && let Ok(vk) = keypair::decode_public_base64(&row.pubkey_b64)
            {
                let raw = vk.to_bytes();
                if !revoked_raw.contains(&raw) {
                    revoked_raw.push(raw);
                }
            }
        }
        // Include non-revoked history keys covering `at_ts` (newest-first).
        let mut eligible: Vec<&crate::models::pubkey_history::AgentPubkeyVersion> =
            if let Some(ts) = at_ts {
                versions
                    .iter()
                    .filter(|row| {
                        if row.revoked_at.is_some() {
                            return false;
                        }
                        let bound_ts = parse_rfc3339_unix_secs(&row.bound_at);
                        let end_ts = row
                            .superseded_at
                            .as_deref()
                            .and_then(parse_rfc3339_unix_secs);
                        let after_start = bound_ts.is_none_or(|b| b.saturating_sub(skew) <= ts);
                        let before_end = end_ts.is_none_or(|e| ts <= e.saturating_add(skew));
                        after_start && before_end
                    })
                    .collect()
            } else {
                versions
                    .iter()
                    .filter(|row| row.revoked_at.is_none())
                    .collect()
            };
        eligible.sort_by_key(|row| std::cmp::Reverse(row.version));
        for row in eligible {
            if let Ok(vk) = keypair::decode_public_base64(&row.pubkey_b64) {
                push_unique(vk, &revoked_raw);
            }
        }
    }

    // 2. Active + archived on-disk keys (`<id>.pub` and `<id>.pub.<ts>`).
    let owned_dir;
    let resolved_dir: Option<&Path> = match dir {
        Some(d) => Some(d),
        None => match keypair::default_key_dir() {
            Ok(d) => {
                owned_dir = d;
                Some(owned_dir.as_path())
            }
            Err(_) => None,
        },
    };
    if let Some(d) = resolved_dir {
        if !keypair::is_active_pubkey_revoked_in(agent_id, d)
            && let Some(active) = lookup_peer_public_key_in(agent_id, d)
        {
            push_unique(active, &revoked_raw);
        }
        if let Ok(archived) = keypair::load_archived_public_keys(agent_id, d) {
            for (archive_ts, vk) in archived {
                let covers = match at_ts {
                    Some(ts) => ts <= archive_ts.saturating_add(skew),
                    None => true,
                };
                if covers {
                    push_unique(vk, &revoked_raw);
                }
            }
        }
    }

    keys
}

/// NHI-P0-3 (`#10830`) — verify a [`SignableLink`] signature against a slice of
/// candidate keys (using `verify_strict` via [`verify`]), returning the key
/// that verified.
///
/// # Errors
/// - [`VerifyError::MalformedSignature`] if `signature.len() != 64`.
/// - [`VerifyError::NoPublicKey`] if `keys` is empty.
/// - [`VerifyError::Tampered`] if no key in `keys` verified `signature`.
pub fn verify_link_with_any_key(
    keys: &[VerifyingKey],
    link: &SignableLink<'_>,
    signature: &[u8],
) -> Result<VerifyingKey, VerifyError> {
    if signature.len() != SIGNATURE_LEN {
        return Err(VerifyError::MalformedSignature);
    }
    if keys.is_empty() {
        return Err(VerifyError::NoPublicKey);
    }
    for key in keys {
        if verify(key, link, signature).is_ok() {
            return Ok(*key);
        }
    }
    Err(VerifyError::Tampered)
}

/// `#10830` (`S3-P2-4`) — verify a [`SignableLinkV2`] signature against a slice
/// of candidate keys (accepting v2 first, falling back to legacy v1 for
/// pre-v2 signatures), returning the key that verified.
///
/// # Errors
/// - [`VerifyError::MalformedSignature`] if `signature.len() != 64`.
/// - [`VerifyError::NoPublicKey`] if `keys` is empty.
/// - [`VerifyError::Tampered`] if no key in `keys` verified `signature`.
pub fn verify_link_v2_with_any_key(
    keys: &[VerifyingKey],
    link: &SignableLinkV2<'_>,
    signature: &[u8],
) -> Result<VerifyingKey, VerifyError> {
    if signature.len() != SIGNATURE_LEN {
        return Err(VerifyError::MalformedSignature);
    }
    if keys.is_empty() {
        return Err(VerifyError::NoPublicKey);
    }
    for key in keys {
        if verify_link_v2_or_v1(key, link, signature).is_ok() {
            return Ok(*key);
        }
    }
    Err(VerifyError::Tampered)
}

/// NHI-P0-3 (`#10830`) — verify raw `signature` over `message` against any
/// candidate key in `keys` using `verify_strict`, returning the matching key.
#[must_use]
pub fn verify_strict_with_any_key(
    keys: &[VerifyingKey],
    message: &[u8],
    signature: &[u8],
) -> Option<VerifyingKey> {
    let sig_arr: [u8; SIGNATURE_LEN] = signature.try_into().ok()?;
    let sig = Signature::from_bytes(&sig_arr);
    keys.iter()
        .find(|key| key.verify_strict(message, &sig).is_ok())
        .copied()
}

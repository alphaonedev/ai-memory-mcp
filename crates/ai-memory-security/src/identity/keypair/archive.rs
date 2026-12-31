// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Archived rotated public-key loader with on-disk `.revoked` marker checks
//! (`NHI-P0-3`, `#10830`).

use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use std::fs;
use std::path::Path;

use super::fs_ops::{agent_pub_path, enforce_key_path_chain_secure};
use crate::validate;

const PUBLIC_KEY_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

/// Sidecar suffix marking a key file as revoked on disk for disk-only
/// verification paths (`<id>.pub.revoked` or `<id>.pub.<ts>.revoked`).
pub const REVOKED_MARKER_SUFFIX: &str = ".revoked";

/// Returns `true` when an on-disk `<agent_id>.pub.revoked` sidecar exists for
/// the active key file in `dir`.
#[must_use]
pub fn is_active_pubkey_revoked_in(agent_id: &str, dir: &Path) -> bool {
    if validate::validate_agent_id_shape(agent_id).is_err() {
        return false;
    }
    let pub_path = agent_pub_path(dir, agent_id);
    let mut marker = pub_path.into_os_string();
    marker.push(REVOKED_MARKER_SUFFIX);
    Path::new(&marker).exists()
}

/// NHI-P0-3 (`#10830`) — load every non-revoked archived public key
/// `<agent_id>.pub.<ts>` (and same-second collision siblings
/// `<agent_id>.pub.<ts>-<N>`) for `agent_id` in `dir`, returning
/// `(archive_unix_secs, VerifyingKey)` pairs sorted newest-first and
/// deduplicated by raw 32-byte key.
///
/// Any archived file accompanied by a `<file>.revoked` marker is skipped.
/// Enforces the same key-directory security chain as [`super::load_public`]
/// (`#3198`). Returns `Ok(vec![])` when the parent directory does not exist or
/// holds no archived keys.
///
/// # Errors
/// Fails closed if `agent_id` fails shape validation, if the key directory
/// chain violates `#3198` ownership/mode rules, or if `read_dir` fails.
pub fn load_archived_public_keys(agent_id: &str, dir: &Path) -> Result<Vec<(i64, VerifyingKey)>> {
    validate::validate_agent_id_shape(agent_id)?;
    let pub_path = agent_pub_path(dir, agent_id);
    let Some(parent) = pub_path.parent() else {
        return Ok(Vec::new());
    };
    if !parent.exists() {
        return Ok(Vec::new());
    }
    enforce_key_path_chain_secure(dir, &pub_path)?;
    let Some(pub_file_name) = pub_path.file_name().and_then(std::ffi::OsStr::to_str) else {
        return Ok(Vec::new());
    };
    let archive_prefix = format!("{pub_file_name}.");

    let mut entries: Vec<(i64, VerifyingKey)> = Vec::new();
    for entry in fs::read_dir(parent)
        .with_context(|| format!("reading archived key directory {}", parent.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.ends_with(REVOKED_MARKER_SUFFIX) {
            continue;
        }
        let Some(rest) = name_str.strip_prefix(&archive_prefix) else {
            continue;
        };
        // Archived names are `<id>.pub.<unix_secs>` or `<id>.pub.<unix_secs>-<N>`.
        let ts_str = match rest.split_once('-') {
            Some((ts_part, suffix)) => {
                if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                ts_part
            }
            None => rest,
        };
        let Ok(archive_ts) = ts_str.parse::<i64>() else {
            continue;
        };
        let path = entry.path();
        let mut marker = path.as_os_str().to_os_string();
        marker.push(REVOKED_MARKER_SUFFIX);
        if Path::new(&marker).exists() {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(
                    agent_id = %agent_id,
                    path = %path.display(),
                    error = %e,
                    "archived public key unreadable — skipping (NHI-P0-3)"
                );
                continue;
            }
        };
        if bytes.len() != PUBLIC_KEY_LEN {
            tracing::warn!(
                agent_id = %agent_id,
                path = %path.display(),
                len = bytes.len(),
                "archived public key has invalid length — skipping (NHI-P0-3)"
            );
            continue;
        }
        let mut key_bytes = [0u8; PUBLIC_KEY_LEN];
        key_bytes.copy_from_slice(&bytes);
        let Ok(vk) = VerifyingKey::from_bytes(&key_bytes) else {
            tracing::warn!(
                agent_id = %agent_id,
                path = %path.display(),
                "archived public key is not a valid Ed25519 point — skipping (NHI-P0-3)"
            );
            continue;
        };
        entries.push((archive_ts, vk));
    }

    // Sort newest-first, then deduplicate by raw 32-byte key keeping newest ts.
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.0));
    let mut seen: Vec<[u8; PUBLIC_KEY_LEN]> = Vec::with_capacity(entries.len());
    entries.retain(|(_, vk)| {
        let raw = vk.to_bytes();
        if seen.contains(&raw) {
            false
        } else {
            seen.push(raw);
            true
        }
    });
    Ok(entries)
}

#[cfg(test)]
#[path = "archive_tests.rs"]
mod tests;

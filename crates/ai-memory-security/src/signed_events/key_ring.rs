// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10830 (`NHI-P1-5`) — `signed_events.key_id` key-ring resolution for
//! multi-year daemon, recorder, and operator key rotation continuity.
//!
//! Each newly signed daemon / recorder / operator `signed_events` row stamps
//! `key_id = key_id_of(&verifying_key)` (the 64-char lowercase hex SHA-256 of
//! the 32-byte Ed25519 verifying key). During verification, [`AuditKeyRing`]
//! resolves the exact verifying key by `key_id` across the active key plus any
//! enrolled historical keys supplied via [`AUDIT_HISTORICAL_PUBKEYS_ENV`]
//! (bounded fail-closed at [`MAX_HISTORICAL_KEYS`]), failing closed when a row
//! names an unknown `key_id`.

use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use rusqlite::Connection;

use crate::identity::keypair::decode_public_base64;
use crate::identity::row_attest_anchor::key_id_of;
use crate::models::AttestLevel;

/// Optional comma-separated list of historical Ed25519 verifying keys for
/// multi-year `signed_events` verification across key rotations (`NHI-P1-5`).
///
/// Each entry has the form `[daemon:|recorder:|operator:]<base64-pubkey>`
/// (standard or URL-safe base64, 32 raw bytes). An unprefixed entry defaults to
/// the `daemon` role. Malformed entries or lists exceeding
/// [`MAX_HISTORICAL_KEYS`] fail closed with an error.
pub const AUDIT_HISTORICAL_PUBKEYS_ENV: &str = "AI_MEMORY_AUDIT_HISTORICAL_PUBKEYS";

/// Hard fail-closed cap on historical verifying keys enrolled via
/// [`AUDIT_HISTORICAL_PUBKEYS_ENV`] (`NHI-P1-5`). Bounds per-row key lookup
/// work and rejects unbounded env-var payloads.
pub const MAX_HISTORICAL_KEYS: usize = 64;

/// Result of resolving a role's candidate verifying key(s) from [`AuditKeyRing`].
#[derive(Debug)]
pub enum KeyLookup<'a> {
    /// No key is enrolled for this role at all (unenrolled / unsigned posture).
    Unenrolled,
    /// The row named an explicit `key_id` that matched NO enrolled key for this
    /// role — fail closed.
    UnknownKeyId,
    /// Candidate keys to verify against (length 1 when matched by explicit
    /// `key_id`; primary-first list when the row is a legacy `key_id = None`).
    Candidates(Vec<&'a VerifyingKey>),
}

/// Active + historical Ed25519 verifying keys for daemon, recorder, and
/// operator `signed_events` rows (`NHI-P1-5`).
///
/// Stores precomputed `(key_id, VerifyingKey)` pairs (primary at index 0 when
/// present) so per-row lookup compares precomputed SHA-256 hex strings without
/// recomputing SHA-256 per row.
#[derive(Debug, Clone, Default)]
pub struct AuditKeyRing {
    daemon_keys: Vec<(String, VerifyingKey)>,
    recorder_keys: Vec<(String, VerifyingKey)>,
    operator_keys: Vec<(String, VerifyingKey)>,
}

impl AuditKeyRing {
    /// Build a primary-only ring from the three legacy verifier slots.
    #[must_use]
    pub fn from_primaries(
        daemon: Option<&VerifyingKey>,
        recorder: Option<&VerifyingKey>,
        operator: Option<&VerifyingKey>,
    ) -> Self {
        let mut ring = Self::default();
        if let Some(vk) = daemon {
            push_unique(&mut ring.daemon_keys, *vk);
        }
        if let Some(vk) = recorder {
            push_unique(&mut ring.recorder_keys, *vk);
        }
        if let Some(vk) = operator {
            push_unique(&mut ring.operator_keys, *vk);
        }
        ring
    }

    /// Build a full ring from the resolved primary keys plus any historical
    /// keys enrolled via [`AUDIT_HISTORICAL_PUBKEYS_ENV`] (or `raw_env` when
    /// supplied programmatically in tests).
    ///
    /// # Errors
    /// Fails closed when [`AUDIT_HISTORICAL_PUBKEYS_ENV`] contains a malformed
    /// role prefix, invalid base64 / Ed25519 public key, or more than
    /// [`MAX_HISTORICAL_KEYS`] entries.
    pub fn from_env(
        daemon_primary: Option<&VerifyingKey>,
        recorder_primary: Option<&VerifyingKey>,
        operator_primary: Option<&VerifyingKey>,
    ) -> Result<Self> {
        let raw_env = crate::effective_policy::EffectivePolicy::with_current(|p| {
            p.effective_env(AUDIT_HISTORICAL_PUBKEYS_ENV)
                .map(str::to_owned)
        })
        .flatten()
        .or_else(|| std::env::var(AUDIT_HISTORICAL_PUBKEYS_ENV).ok());
        Self::from_raw_historical(
            daemon_primary,
            recorder_primary,
            operator_primary,
            raw_env.as_deref(),
        )
    }

    /// Parse `raw_historical` (same grammar as [`AUDIT_HISTORICAL_PUBKEYS_ENV`])
    /// without touching process environment variables.
    ///
    /// # Errors
    /// Fails closed on any malformed entry or when more than
    /// [`MAX_HISTORICAL_KEYS`] historical entries are provided.
    pub fn from_raw_historical(
        daemon_primary: Option<&VerifyingKey>,
        recorder_primary: Option<&VerifyingKey>,
        operator_primary: Option<&VerifyingKey>,
        raw_historical: Option<&str>,
    ) -> Result<Self> {
        let mut ring = Self::from_primaries(daemon_primary, recorder_primary, operator_primary);
        let Some(raw) = raw_historical.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(ring);
        };
        let mut historical_count: usize = 0;
        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            historical_count += 1;
            if historical_count > MAX_HISTORICAL_KEYS {
                anyhow::bail!(
                    "{AUDIT_HISTORICAL_PUBKEYS_ENV}: exceeds maximum of {MAX_HISTORICAL_KEYS} historical keys"
                );
            }
            let (role, b64) = match entry.split_once(':') {
                Some((r, rest)) => (r.trim(), rest.trim()),
                None => ("daemon", entry),
            };
            let vk = decode_public_base64(b64).with_context(|| {
                format!("{AUDIT_HISTORICAL_PUBKEYS_ENV}: invalid Ed25519 pubkey for role {role:?}")
            })?;
            match role {
                "daemon" => push_unique(&mut ring.daemon_keys, vk),
                "recorder" => push_unique(&mut ring.recorder_keys, vk),
                "operator" => push_unique(&mut ring.operator_keys, vk),
                other => {
                    anyhow::bail!(
                        "{AUDIT_HISTORICAL_PUBKEYS_ENV}: unknown role prefix {other:?} \
                         (expected daemon, recorder, or operator)"
                    );
                }
            }
        }
        Ok(ring)
    }

    /// True when at least one daemon verifying key (primary or historical) is enrolled.
    #[must_use]
    pub fn has_daemon_key(&self) -> bool {
        !self.daemon_keys.is_empty()
    }

    /// True when at least one recorder verifying key (primary or historical) is enrolled.
    #[must_use]
    pub fn has_recorder_key(&self) -> bool {
        !self.recorder_keys.is_empty()
    }

    /// Resolve verifying key candidates for a daemon-signed row.
    #[must_use]
    pub fn resolve_daemon(&self, key_id: Option<&str>) -> KeyLookup<'_> {
        resolve_role_keys(&self.daemon_keys, key_id)
    }

    /// Resolve verifying key candidates for a recorder-signed row.
    #[must_use]
    pub fn resolve_recorder(&self, key_id: Option<&str>) -> KeyLookup<'_> {
        resolve_role_keys(&self.recorder_keys, key_id)
    }

    /// Resolve verifying key candidates for an operator-signed row.
    #[must_use]
    pub fn resolve_operator(&self, key_id: Option<&str>) -> KeyLookup<'_> {
        resolve_role_keys(&self.operator_keys, key_id)
    }
}

fn push_unique(list: &mut Vec<(String, VerifyingKey)>, vk: VerifyingKey) {
    let kid = key_id_of(&vk);
    if !list.iter().any(|(existing_kid, _)| existing_kid == &kid) {
        list.push((kid, vk));
    }
}

fn resolve_role_keys<'a>(
    keys: &'a [(String, VerifyingKey)],
    key_id: Option<&str>,
) -> KeyLookup<'a> {
    if keys.is_empty() {
        return KeyLookup::Unenrolled;
    }
    if let Some(kid) = key_id.map(str::trim).filter(|s| !s.is_empty()) {
        let matched: Vec<&'a VerifyingKey> = keys
            .iter()
            .filter_map(|(k, vk)| (k == kid).then_some(vk))
            .collect();
        if matched.is_empty() {
            KeyLookup::UnknownKeyId
        } else {
            KeyLookup::Candidates(matched)
        }
    } else {
        KeyLookup::Candidates(keys.iter().map(|(_, vk)| vk).collect())
    }
}

/// Derive the default `key_id` for a `signed_events` row from its
/// `attest_level` when the caller did not set one explicitly.
#[must_use]
pub fn derive_event_key_id(attest_level: &str, explicit: Option<&str>) -> Option<String> {
    if let Some(kid) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(kid.to_string());
    }
    if attest_level == AttestLevel::DaemonSigned.as_str() {
        return crate::governance::audit::resolve_daemon_verifying_key().map(|vk| key_id_of(&vk));
    }
    if attest_level == AttestLevel::RecorderSigned.as_str() {
        return crate::governance::audit::load_enrolled_recorder_pubkey()
            .ok()
            .flatten()
            .map(|vk| key_id_of(&vk));
    }
    if attest_level == crate::governance::rules_store::OPERATOR_SIGNED_ATTEST_LEVEL {
        return crate::governance::rules_store::resolve_operator_pubkey().map(|vk| key_id_of(&vk));
    }
    None
}

/// Probe whether `signed_events` on `conn` carries the additive `key_id` column
/// (`NHI-P1-5`). Allows legacy hand-crafted test fixtures without `key_id` to
/// continue functioning while every `db::open` database persists `key_id`.
#[must_use]
pub fn signed_events_has_key_id(conn: &Connection) -> bool {
    signed_events_has_column(conn, "key_id")
}

/// Probe whether `signed_events` on `conn` carries the additive `suite_id`
/// column (#10521, `PQC-P1-3`).
#[must_use]
pub fn signed_events_has_suite_id(conn: &Connection) -> bool {
    signed_events_has_column(conn, "suite_id")
}

fn signed_events_has_column(conn: &Connection, col: &str) -> bool {
    let Ok(mut stmt) = conn.prepare("PRAGMA table_info(signed_events)") else {
        return false;
    };
    let Ok(mut rows) = stmt.query([]) else {
        return false;
    };
    while let Ok(Some(row)) = rows.next() {
        if let Ok(name) = row.get::<_, String>(1)
            && name == col
        {
            return true;
        }
    }
    false
}

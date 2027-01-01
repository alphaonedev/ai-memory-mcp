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
use crate::identity::row_attest_anchor::{AnchorLoad, TrustAnchor, key_id_of};
use crate::models::AttestLevel;
use crate::models::signed_event::SignedEvent;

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
    /// Optional out-of-database trust anchor loaded ONLY when no explicit
    /// out-of-band `--audit-pubkey` / `AI_MEMORY_AUDIT_PUBKEY` pin is enrolled
    /// (`QUAL-B2`). Allows verifying local CLI `daemon_signed` rows written
    /// under a custom `AI_MEMORY_AGENT_ID` by matching `(agent_id, key_id)`
    /// (or local host default daemon key) against the owner-secure key
    /// directory, never against the database.
    local_anchor: Option<TrustAnchor>,
    local_host_ids: Vec<String>,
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

    /// Attach an out-of-database local [`TrustAnchor`] for unpinned local
    /// verification (`QUAL-B2`). Never called when an explicit out-of-band
    /// `--audit-pubkey` / `AI_MEMORY_AUDIT_PUBKEY` pin is enrolled.
    #[must_use]
    pub fn with_local_anchor(mut self, anchor: TrustAnchor, local_host_ids: Vec<String>) -> Self {
        self.local_anchor = Some(anchor);
        self.local_host_ids = local_host_ids;
        self
    }

    /// Resolve verifying key candidates for a daemon-signed row by `key_id` alone.
    #[must_use]
    pub fn resolve_daemon(&self, key_id: Option<&str>) -> KeyLookup<'_> {
        resolve_role_keys(&self.daemon_keys, key_id)
    }

    /// Resolve verifying key candidates for a specific daemon-signed
    /// [`SignedEvent`] (`QUAL-B2`).
    ///
    /// First consults the enrolled primary + historical `daemon_keys`. Only
    /// when `event.key_id` is present and misses the primary ring AND an
    /// unpinned local out-of-database [`TrustAnchor`] is attached, resolves
    /// `(event.agent_id, key_id, event.timestamp)` (or the local host's
    /// default daemon identity in the anchor) — enforcing both agent
    /// attribution and key validity window while never weakening explicit
    /// `--audit-pubkey` pins.
    #[must_use]
    pub fn resolve_daemon_for_event(&self, event: &SignedEvent) -> KeyLookup<'_> {
        let kid = event
            .key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match self.resolve_daemon(kid) {
            KeyLookup::UnknownKeyId => {
                if let (Some(anchor), Some(kid)) = (self.local_anchor.as_ref(), kid) {
                    if !event.agent_id.is_empty()
                        && let Ok(vk) = anchor.key_for(&event.agent_id, kid, &event.timestamp)
                    {
                        return KeyLookup::Candidates(vec![vk]);
                    }
                    for host_id in &self.local_host_ids {
                        if let Ok(vk) = anchor.key_for(host_id, kid, &event.timestamp) {
                            return KeyLookup::Candidates(vec![vk]);
                        }
                    }
                    if event.agent_id == crate::identity::sentinels::DAEMON_PRINCIPAL
                        && let Ok(vk) = anchor.key_by_id_at(kid, &event.timestamp)
                    {
                        return KeyLookup::Candidates(vec![vk]);
                    }
                }
                KeyLookup::UnknownKeyId
            }
            other => other,
        }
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

/// Load the out-of-database local [`TrustAnchor`] for unpinned local audit
/// verification (`QUAL-B2`).
///
/// Returns `None` whenever an explicit out-of-band `audit_pubkey` pin is
/// supplied (zero on-disk fallback under a pin) OR when no in-process daemon
/// verifier is installed (preserving unenrolled/unsigned test semantics).
#[must_use]
pub fn resolve_local_audit_anchor(
    audit_pubkey: Option<&VerifyingKey>,
    in_process: Option<&VerifyingKey>,
) -> Option<(TrustAnchor, Vec<String>)> {
    resolve_local_audit_anchor_with(audit_pubkey, in_process, TrustAnchor::from_key_dir)
}

fn resolve_local_audit_anchor_with(
    audit_pubkey: Option<&VerifyingKey>,
    in_process: Option<&VerifyingKey>,
    load_anchor: impl FnOnce() -> AnchorLoad,
) -> Option<(TrustAnchor, Vec<String>)> {
    if audit_pubkey.is_some() || in_process.is_none() {
        return None;
    }
    match load_anchor() {
        AnchorLoad::Anchored(anchor) => Some((anchor, crate::identity::local_host_daemon_ids())),
        AnchorLoad::Unanchored(_) => None,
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

#[cfg(test)]
mod qual_b2_local_anchor_tests {
    use ed25519_dalek::{Signer as _, SigningKey};
    use rusqlite::{Connection, params};
    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::governance::daemon_signer::{DaemonDomain, preimage};
    use crate::revisions::{
        RecordKind, RevisionChainWalker, RevisionLeaf, StoredRevisionRow,
        canonical_revision_chain_bytes_v2, revision_leaf_signing_body,
    };
    use crate::signed_events::{
        ZERO_HASH, canonical_chain_bytes_v2, daemon_row_signing_input_v2, event_types,
        payload_hash, verify_chain_with_keyring,
    };

    fn setup_signed_events_db() -> Connection {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch(
            "CREATE TABLE signed_events (
                id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_hash BLOB NOT NULL,
                signature BLOB,
                attest_level TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                prev_hash BLOB,
                sequence INTEGER UNIQUE,
                cause_hash BLOB,
                key_id TEXT,
                suite_id INTEGER NOT NULL DEFAULT 0
            );",
        )
        .expect("create signed_events");
        conn
    }

    fn insert_signed_row(
        conn: &Connection,
        seq: i64,
        prev_hash: [u8; 32],
        agent_id: &str,
        signing: &SigningKey,
        timestamp: &str,
    ) -> [u8; 32] {
        let mut ev = SignedEvent {
            id: format!("ev-{seq}"),
            agent_id: agent_id.to_string(),
            event_type: event_types::MEMORY_STORED.to_string(),
            payload_hash: payload_hash(format!("payload-{seq}").as_bytes()),
            signature: None,
            attest_level: AttestLevel::DaemonSigned.as_str().to_string(),
            timestamp: timestamp.to_string(),
            prev_hash: prev_hash.to_vec(),
            sequence: seq,
            cause_hash: None,
            key_id: Some(key_id_of(&signing.verifying_key())),
            suite_id: 0,
        };
        let input = daemon_row_signing_input_v2(&ev);
        let sig = signing
            .sign(&preimage(DaemonDomain::EventRow, &input))
            .to_bytes()
            .to_vec();
        ev.signature = Some(sig.clone());
        conn.execute(
            "INSERT INTO signed_events \
             (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
              prev_hash, sequence, cause_hash, key_id, suite_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, 0)",
            params![
                ev.id,
                ev.agent_id,
                ev.event_type,
                ev.payload_hash,
                sig,
                ev.attest_level,
                ev.timestamp,
                ev.prev_hash,
                ev.sequence,
                ev.key_id,
            ],
        )
        .expect("insert signed_events row");
        let mut h = Sha256::new();
        h.update(canonical_chain_bytes_v2(&ev));
        h.finalize().into()
    }

    #[test]
    fn mixed_default_and_custom_agent_signed_events_verify_and_spoof_fails_closed_qual_b2() {
        let host_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let custom_sk = SigningKey::from_bytes(&[0x22u8; 32]);
        let other_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let host_vk = host_sk.verifying_key();
        let custom_vk = custom_sk.verifying_key();
        let other_vk = other_sk.verifying_key();

        let ts = "2027-01-01T00:00:00Z";
        let conn = setup_signed_events_db();
        let h1 = insert_signed_row(&conn, 1, ZERO_HASH, "host:local", &host_sk, ts);
        let h2 = insert_signed_row(&conn, 2, h1, "ai:custom-agent", &custom_sk, ts);
        let h3 = insert_signed_row(&conn, 3, h2, "ai:flag-agent", &host_sk, ts);
        // Process-internal DAEMON_PRINCIPAL row (e.g. process.spawn_audited)
        // emitted during a CLI run under AI_MEMORY_AGENT_ID=ai:custom-agent.
        let _h4 = insert_signed_row(
            &conn,
            4,
            h3,
            crate::identity::sentinels::DAEMON_PRINCIPAL,
            &custom_sk,
            ts,
        );

        let anchor = TrustAnchor::for_test(
            "test-anchor",
            &[
                ("host:local", host_vk, None, None),
                ("ai:custom-agent", custom_vk, None, None),
                ("ai:other-agent", other_vk, None, None),
            ],
        );

        // 1. Default verifier (host:local) + local anchor verifies ALL 4 rows.
        let ring_host = AuditKeyRing::from_primaries(Some(&host_vk), None, None)
            .with_local_anchor(anchor.clone(), vec!["host:local".to_string()]);
        let rep = verify_chain_with_keyring(&conn, None, &ring_host).expect("verify host ring");
        assert!(rep.chain_holds());
        assert!(
            rep.signature_failures.is_empty(),
            "expected zero signature failures, got {:?}",
            rep.signature_failures
        );
        assert_eq!(rep.rows_positively_verified, 4);

        // 2. Custom-agent verifier + local anchor also verifies host-signed rows.
        let ring_custom = AuditKeyRing::from_primaries(Some(&custom_vk), None, None)
            .with_local_anchor(anchor.clone(), vec!["host:local".to_string()]);
        let rep_custom =
            verify_chain_with_keyring(&conn, None, &ring_custom).expect("verify custom ring");
        assert!(rep_custom.chain_holds());
        assert!(
            rep_custom.signature_failures.is_empty(),
            "expected zero signature failures, got {:?}",
            rep_custom.signature_failures
        );
        assert_eq!(rep_custom.rows_positively_verified, 4);

        // 3. Explicit pin (no local_anchor) MUST still fail closed on rows 2 & 4.
        let ring_pinned = AuditKeyRing::from_primaries(Some(&host_vk), None, None);
        let rep_pinned =
            verify_chain_with_keyring(&conn, None, &ring_pinned).expect("verify pinned ring");
        assert_eq!(rep_pinned.signature_failures, vec![2, 4]);

        // 4. resolve_local_audit_anchor / resolve_local_audit_anchor_with covers
        //    all four arms: explicit pin -> None, no in-process -> None,
        //    Unanchored -> None, Anchored -> Some((anchor, local_host_daemon_ids)).
        assert!(resolve_local_audit_anchor(Some(&host_vk), Some(&host_vk)).is_none());
        assert!(resolve_local_audit_anchor(None, None).is_none());
        assert!(
            resolve_local_audit_anchor_with(None, Some(&host_vk), || {
                AnchorLoad::Unanchored(crate::identity::row_attest_anchor::Unanchored::Missing {
                    path: std::path::PathBuf::from("/nonexistent-anchor-test"),
                })
            })
            .is_none()
        );
        let (loaded_anchor, loaded_hosts) =
            resolve_local_audit_anchor_with(None, Some(&host_vk), || {
                AnchorLoad::Anchored(anchor.clone())
            })
            .expect("anchored local audit anchor must return Some");
        assert_eq!(loaded_anchor, anchor);
        assert!(
            loaded_hosts
                .iter()
                .any(|h| h == crate::identity::keypair::DAEMON_KEYPAIR_LABEL),
            "expected daemon label in local_host_daemon_ids: {loaded_hosts:?}"
        );

        // 5. Cross-agent spoofing (ai:other-agent key claiming agent_id=ai:custom-agent)
        //    MUST fail closed even with local_anchor attached.
        let spoof_conn = setup_signed_events_db();
        let _ = insert_signed_row(&spoof_conn, 1, ZERO_HASH, "ai:custom-agent", &other_sk, ts);
        let rep_spoof =
            verify_chain_with_keyring(&spoof_conn, None, &ring_host).expect("verify spoof");
        assert_eq!(rep_spoof.signature_failures, vec![1]);

        // 6. Tampered signature byte on custom-agent row MUST fail closed.
        let tamper_conn = setup_signed_events_db();
        let tamper_ev = SignedEvent {
            id: "ev-tamper".to_string(),
            agent_id: "ai:custom-agent".to_string(),
            event_type: event_types::MEMORY_STORED.to_string(),
            payload_hash: payload_hash(b"payload-tamper"),
            signature: None,
            attest_level: AttestLevel::DaemonSigned.as_str().to_string(),
            timestamp: ts.to_string(),
            prev_hash: ZERO_HASH.to_vec(),
            sequence: 1,
            cause_hash: None,
            key_id: Some(key_id_of(&custom_vk)),
            suite_id: 0,
        };
        let input = daemon_row_signing_input_v2(&tamper_ev);
        let mut bad_sig = custom_sk
            .sign(&preimage(DaemonDomain::EventRow, &input))
            .to_bytes()
            .to_vec();
        bad_sig[0] ^= 0xff;
        tamper_conn
            .execute(
                "INSERT INTO signed_events \
                 (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
                  prev_hash, sequence, cause_hash, key_id, suite_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, 0)",
                params![
                    tamper_ev.id,
                    tamper_ev.agent_id,
                    tamper_ev.event_type,
                    tamper_ev.payload_hash,
                    bad_sig,
                    tamper_ev.attest_level,
                    tamper_ev.timestamp,
                    tamper_ev.prev_hash,
                    tamper_ev.sequence,
                    tamper_ev.key_id,
                ],
            )
            .expect("insert tampered signed_events row");
        let rep_tampered =
            verify_chain_with_keyring(&tamper_conn, None, &ring_host).expect("verify tampered");
        assert_eq!(rep_tampered.signature_failures, vec![1]);
    }

    #[test]
    fn mixed_agent_revisions_chain_verifies_and_spoof_fails_closed_qual_b2() {
        let host_sk = SigningKey::from_bytes(&[0x41u8; 32]);
        let custom_sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let other_sk = SigningKey::from_bytes(&[0x43u8; 32]);
        let host_vk = host_sk.verifying_key();
        let custom_vk = custom_sk.verifying_key();
        let other_vk = other_sk.verifying_key();
        let ts = "2027-01-01T00:00:00Z";

        let anchor = TrustAnchor::for_test(
            "test-anchor",
            &[
                ("host:local", host_vk, None, None),
                ("ai:custom-agent", custom_vk, None, None),
                ("ai:other-agent", other_vk, None, None),
            ],
        );

        let make_row = |seq: i64,
                        prev: [u8; 32],
                        agent: &str,
                        sk: &SigningKey|
         -> (StoredRevisionRow, [u8; 32]) {
            let body = revision_leaf_signing_body(
                "mem-1",
                RecordKind::Supersede,
                Some(seq),
                "default",
                Some(agent),
                ts,
            );
            let sig = sk
                .sign(&preimage(DaemonDomain::RevisionLeaf, &body))
                .to_bytes()
                .to_vec();
            let leaf = RevisionLeaf {
                id: format!("rev-{seq}"),
                memory_id: "mem-1".to_string(),
                kind: RecordKind::Supersede,
                prior_version: Some(seq),
                namespace: "default".to_string(),
                agent_id: Some(agent.to_string()),
                created_at: ts.to_string(),
                signature: Some(sig.clone()),
            };
            let mut h = Sha256::new();
            h.update(canonical_revision_chain_bytes_v2(&leaf, seq, &prev));
            let row = StoredRevisionRow {
                id: leaf.id,
                memory_id: leaf.memory_id,
                kind_raw: RecordKind::Supersede.as_str().to_string(),
                prior_version: leaf.prior_version,
                namespace: leaf.namespace,
                agent_id: leaf.agent_id,
                created_at: leaf.created_at,
                signature: Some(sig),
                prev_hash: prev.to_vec(),
                sequence: seq,
            };
            (row, h.finalize().into())
        };

        let (r1, h1) = make_row(1, ZERO_HASH, "host:local", &host_sk);
        let (r2, h2) = make_row(2, h1, "ai:custom-agent", &custom_sk);
        let (r3_spoof, _) = make_row(3, h2, "ai:custom-agent", &other_sk);

        let mut ok_walker = RevisionChainWalker::new(Some(&host_vk), false, None)
            .with_local_anchor(&anchor, vec!["host:local".to_string()]);
        ok_walker.feed(&r1);
        ok_walker.feed(&r2);
        let ok_rep = ok_walker.finish();
        assert!(
            ok_rep.is_clean(),
            "expected clean revisions report: {ok_rep:?}"
        );

        // Pinned mode rejects r2 even if with_local_anchor is called.
        let mut pin_walker = RevisionChainWalker::new(Some(&host_vk), true, None)
            .with_local_anchor(&anchor, vec!["host:local".to_string()]);
        pin_walker.feed(&r1);
        pin_walker.feed(&r2);
        assert_eq!(pin_walker.finish().signature_failures, vec![2]);

        // Cross-agent spoof on r3 fails closed.
        let mut spoof_walker = RevisionChainWalker::new(Some(&host_vk), false, None)
            .with_local_anchor(&anchor, vec!["host:local".to_string()]);
        spoof_walker.feed(&r1);
        spoof_walker.feed(&r2);
        spoof_walker.feed(&r3_spoof);
        assert_eq!(spoof_walker.finish().signature_failures, vec![3]);
    }
}

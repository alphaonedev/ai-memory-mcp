// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wave 2A (`#10646` `G-02`) & Patch 5 (`#10830` `SEC-P0-1`) — signed
//! cross-node `RewindIntent` and `FleetRecordStop` federation control-plane
//! envelopes.
//!
//! # Security contract (fail-closed)
//!
//! Both [`SignedRewindIntent`] and [`SignedFleetRecordStop`] are
//! authority-granting control-plane directives. Every receiver MUST:
//! 1. Authorize `signer_key_id` strictly against the explicit control-plane
//!    signer allowlist ([`FED_CONTROL_SIGNERS_ENV`]) or the operator key
//!    (`resolve_operator_pubkey()`), failing closed when neither is configured.
//! 2. On `/sync/push`, bind `signer_key_id` to the authenticated `X-Peer-Id`.
//! 3. Verify `issued_at` freshness within `±300s`
//!    ([`FLEET_CONTROL_MAX_CLOCK_SKEW_SECS`]).
//! 4. Reject trailing `;...` / whitespace parameters and verify the Ed25519
//!    signature using `key.verify_strict(...)`.
//! 5. Enforce `inbound_by_id_namespace_authorized` on `intent.root_id`.
//! 6. Deduplicate durably in `fleet_control_ledger` **only after** successful
//!    local actuation (claim-after-apply).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::config_fed::FederationConfig;
use super::outbound_scope::dispatch::DispatchPlan;
use super::outbound_scope::policy::ItemNamespaces;
use super::signing::ED25519_PREFIX;
use super::sync::transport::{execute_quorum_fanout, single_key_dlq_entries};
use crate::models::field_names;
use crate::replication::{AckTracker, QuorumError};

pub use crate::rewind_intent_ledger::{
    CONTROL_DIR_APPLIED, CONTROL_DIR_OUTBOUND, CONTROL_KIND_FLEET_RECORD_STOP,
    CONTROL_KIND_REWIND_INTENT, apply_pulled_fleet_control_sqlite, apply_pulled_fleet_stops_sqlite,
    apply_pulled_rewind_intents_sqlite, ensure_fleet_control_ledger_sqlite,
    extract_pulled_fleet_control, is_control_applied_sqlite, recent_fleet_record_stops_sqlite,
    recent_rewind_intents_sqlite, record_applied_control_sqlite,
    record_outbound_fleet_record_stop_sqlite, record_outbound_rewind_intent_sqlite,
};
#[cfg(feature = "sal-postgres")]
pub use crate::rewind_intent_ledger::{
    acquire_pg_control_lock, ensure_fleet_control_ledger_pg, is_control_applied_pg,
    recent_fleet_record_stops_pg, recent_rewind_intents_pg, record_applied_control_pg,
    record_outbound_fleet_record_stop_pg, record_outbound_rewind_intent_pg,
    release_pg_control_lock,
};
#[cfg(feature = "sal")]
pub use crate::rewind_intent_ledger::{
    apply_pulled_fleet_control_store, apply_pulled_fleet_stops_store,
    apply_pulled_rewind_intents_store,
};

/// Explicit comma-separated allowlist of peer/operator key IDs authorized to
/// sign fleet control-plane directives (`SignedRewindIntent`,
/// `SignedFleetRecordStop`). Wildcards (`*`) are ignored (fail closed).
pub const FED_CONTROL_SIGNERS_ENV: &str = "AI_MEMORY_FED_CONTROL_SIGNERS";

/// Maximum clock skew / replay freshness window for live `/sync/push` fleet
/// control envelopes (`±300s`).
pub const FLEET_CONTROL_MAX_CLOCK_SKEW_SECS: i64 = 300;

/// Maximum age accepted for `/sync/since` pull catch-up fleet control
/// envelopes (`24h`), allowing partitioned peers to converge while bounding
/// outbound catch-up retention and replay exposure (`#10830` `SEC-P0-1`).
pub const FLEET_CONTROL_CATCHUP_MAX_AGE_SECS: i64 = 86_400;

/// Domain separation prefix for [`SignedRewindIntent`] canonical bytes.
const REWIND_INTENT_DOMAIN: &[u8] = b"ai-memory.rewind_intent.v1\n";
/// Domain separation prefix for [`SignedFleetRecordStop`] canonical bytes.
const FLEET_RECORD_STOP_DOMAIN: &[u8] = b"ai-memory.fleet_record_stop.v1\n";

/// Maximum recent outbound signed control envelopes retained per kind in
/// `fleet_control_ledger` for `/sync/since` catch-up.
pub(crate) const MAX_CONTROL_LOG_ENTRIES: usize = 256;

/// Signed cross-node cascade rewind directive (`POST /api/v1/sync/push`
/// `rewind_intents` lane and `GET /api/v1/sync/since` catch-up).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRewindIntent {
    /// Unique UUID v4 identifier for idempotent replay deduplication.
    pub intent_id: String,
    /// Node/daemon principal that originated the rewind.
    pub origin_node_id: String,
    /// Cascade root memory id to contaminate along with its descendants.
    pub root_id: String,
    /// Bounded lineage traversal depth (clamped to `LINEAGE_MAX_DEPTH`).
    pub max_depth: usize,
    /// Whether recall-consumer descendants should also be included when supported.
    #[serde(default)]
    pub include_recall_consumers: bool,
    /// Operator-provided reason for the rewind.
    #[serde(default)]
    pub reason: String,
    /// RFC3339 UTC timestamp when the intent was issued.
    pub issued_at: String,
    /// Enrolled peer/operator principal whose Ed25519 key signed this envelope.
    pub signer_key_id: String,
    /// `ed25519=<base64-standard-padded>` signature over [`Self::canonical_bytes`].
    pub ed25519_sig: String,
}

/// Action carried by a [`SignedFleetRecordStop`] directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetRecordStopAction {
    /// Engage record-stop (and optionally read-freeze) on receiving peers.
    Engage,
    /// Lift an engaged record-stop (and read-freeze) on receiving peers.
    Lift,
}

/// Signed cross-node fleet `record-stop` directive (`POST /api/v1/sync/push`
/// `fleet_record_stops` lane and `GET /api/v1/sync/since` catch-up).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedFleetRecordStop {
    /// Unique UUID v4 identifier for idempotent replay deduplication.
    pub stop_id: String,
    /// Node/daemon principal that originated the fleet stop/lift.
    pub origin_node_id: String,
    /// Whether to engage or lift record-stop on receiving peers.
    pub action: FleetRecordStopAction,
    /// When `true` and `action == Engage`, also freeze read/recall endpoints.
    #[serde(default)]
    pub freeze_reads: bool,
    /// Operator-provided reason for the stop/lift.
    #[serde(default)]
    pub reason: String,
    /// RFC3339 UTC timestamp when the directive was issued.
    pub issued_at: String,
    /// Enrolled peer/operator principal whose Ed25519 key signed this envelope.
    pub signer_key_id: String,
    /// `ed25519=<base64-standard-padded>` signature over [`Self::canonical_bytes`].
    pub ed25519_sig: String,
}

/// Typed fail-closed verification failure for fleet control envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewindIntentError {
    /// Required field (`intent_id`, `stop_id`, `root_id`, `signer_key_id`, `issued_at`) is empty/invalid.
    InvalidField { reason: String },
    /// `ed25519_sig` is empty or missing the `ed25519=` prefix.
    MissingSignature,
    /// Base64, trailing `;...` parameter, or 64-byte Ed25519 signature decoding failed.
    MalformedSignature,
    /// `issued_at` is outside the `±300s` freshness window.
    ExpiredOrFutureTimestamp { issued_at: String, skew_secs: i64 },
    /// Push request had no authenticated `X-Peer-Id` to bind `signer_key_id`.
    MissingAuthenticatedPeer,
    /// `signer_key_id` does not match the authenticated `X-Peer-Id`.
    SignerPeerMismatch {
        signer_key_id: String,
        authenticated_peer: String,
    },
    /// No authorized control-plane verifying key was found for `signer_key_id`.
    UntrustedSigner { signer_key_id: String },
    /// Ed25519 strict cryptographic verification failed (forged, tampered, or malleable).
    InvalidSignature,
}

impl fmt::Display for RewindIntentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { reason } => write!(f, "invalid fleet control field: {reason}"),
            Self::MissingSignature => write!(f, "missing ed25519 signature"),
            Self::MalformedSignature => write!(f, "malformed ed25519 signature"),
            Self::ExpiredOrFutureTimestamp {
                issued_at,
                skew_secs,
            } => write!(
                f,
                "fleet control issued_at '{issued_at}' outside ±{FLEET_CONTROL_MAX_CLOCK_SKEW_SECS}s freshness window (skew={skew_secs}s)"
            ),
            Self::MissingAuthenticatedPeer => {
                write!(f, "fleet control push requires authenticated X-Peer-Id")
            }
            Self::SignerPeerMismatch {
                signer_key_id,
                authenticated_peer,
            } => write!(
                f,
                "fleet control signer_key_id '{signer_key_id}' does not match authenticated X-Peer-Id '{authenticated_peer}'"
            ),
            Self::UntrustedSigner { signer_key_id } => {
                write!(
                    f,
                    "unauthorized or unenrolled control-plane signer_key_id: {signer_key_id}"
                )
            }
            Self::InvalidSignature => write!(f, "ed25519 strict signature verification failed"),
        }
    }
}

impl std::error::Error for RewindIntentError {}

fn sign_canonical(key: &SigningKey, canonical: &[u8]) -> String {
    let sig: Signature = key.sign(canonical);
    format!("{ED25519_PREFIX}{}", B64.encode(sig.to_bytes()))
}

fn verify_freshness_window_at(
    issued_at: &str,
    now: chrono::DateTime<chrono::Utc>,
    max_past_secs: i64,
    max_future_secs: i64,
) -> Result<(), RewindIntentError> {
    let trimmed = issued_at.trim();
    if trimmed.is_empty() {
        return Err(RewindIntentError::InvalidField {
            reason: "issued_at must not be empty".to_string(),
        });
    }
    let dt = chrono::DateTime::parse_from_rfc3339(trimmed).map_err(|_| {
        RewindIntentError::InvalidField {
            reason: "issued_at must be a valid RFC3339 timestamp".to_string(),
        }
    })?;
    let skew_secs = (dt.with_timezone(&chrono::Utc) - now).num_seconds();
    if skew_secs < -max_past_secs || skew_secs > max_future_secs {
        return Err(RewindIntentError::ExpiredOrFutureTimestamp {
            issued_at: trimmed.to_string(),
            skew_secs,
        });
    }
    Ok(())
}

fn verify_freshness_at(
    issued_at: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), RewindIntentError> {
    verify_freshness_window_at(
        issued_at,
        now,
        FLEET_CONTROL_MAX_CLOCK_SKEW_SECS,
        FLEET_CONTROL_MAX_CLOCK_SKEW_SECS,
    )
}

fn verify_canonical(
    key: &VerifyingKey,
    canonical: &[u8],
    sig_str: &str,
) -> Result<(), RewindIntentError> {
    let trimmed = sig_str.trim();
    if trimmed.is_empty() {
        return Err(RewindIntentError::MissingSignature);
    }
    let Some(rest) = trimmed.strip_prefix(ED25519_PREFIX) else {
        return Err(RewindIntentError::MissingSignature);
    };
    // `#10830` (`SEC-P0-1`) — reject trailing `;...` parameters or whitespace
    // smuggling rather than splitting at `;`.
    if rest.is_empty() || rest.contains(';') || rest.chars().any(char::is_whitespace) {
        return Err(RewindIntentError::MalformedSignature);
    }
    let raw = B64
        .decode(rest)
        .map_err(|_| RewindIntentError::MalformedSignature)?;
    let sig_bytes: [u8; 64] = raw
        .try_into()
        .map_err(|_| RewindIntentError::MalformedSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    // Strict Ed25519 verification rejects malleable and small-order signatures.
    key.verify_strict(canonical, &sig)
        .map_err(|_| RewindIntentError::InvalidSignature)
}

impl SignedRewindIntent {
    /// Domain-separated canonical byte representation covered by `ed25519_sig`.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let payload = serde_json::json!({
            "intent_id": self.intent_id,
            "origin_node_id": self.origin_node_id,
            "root_id": self.root_id,
            "max_depth": self.max_depth,
            "include_recall_consumers": self.include_recall_consumers,
            "reason": self.reason,
            "issued_at": self.issued_at,
            "signer_key_id": self.signer_key_id,
        });
        let json_bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let mut out = Vec::with_capacity(REWIND_INTENT_DOMAIN.len() + json_bytes.len());
        out.extend_from_slice(REWIND_INTENT_DOMAIN);
        out.extend_from_slice(&json_bytes);
        out
    }

    /// Construct and sign a [`SignedRewindIntent`] using `key`.
    #[must_use]
    pub fn sign(
        key: &SigningKey,
        origin_node_id: String,
        root_id: String,
        max_depth: usize,
        include_recall_consumers: bool,
        reason: String,
        signer_key_id: String,
    ) -> Self {
        let mut intent = Self {
            intent_id: uuid::Uuid::new_v4().to_string(),
            origin_node_id,
            root_id,
            max_depth,
            include_recall_consumers,
            reason,
            issued_at: chrono::Utc::now().to_rfc3339(),
            signer_key_id,
            ed25519_sig: String::new(),
        };
        intent.ed25519_sig = sign_canonical(key, &intent.canonical_bytes());
        intent
    }

    /// Validate structural fields, freshness (`±300s`), and strict Ed25519
    /// signature against `key` at the current UTC time.
    ///
    /// # Errors
    ///
    /// Returns [`RewindIntentError`] on empty fields, stale/future timestamp,
    /// missing/malformed signature, or strict verification failure.
    pub fn verify_with_key(&self, key: &VerifyingKey) -> Result<(), RewindIntentError> {
        self.verify_with_key_at(key, chrono::Utc::now())
    }

    /// Deterministic time-parameterized twin of [`Self::verify_with_key`].
    ///
    /// # Errors
    ///
    /// Returns [`RewindIntentError`] on validation, freshness, or signature failure.
    pub fn verify_with_key_at(
        &self,
        key: &VerifyingKey,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), RewindIntentError> {
        self.verify_with_key_window(
            key,
            now,
            FLEET_CONTROL_MAX_CLOCK_SKEW_SECS,
            FLEET_CONTROL_MAX_CLOCK_SKEW_SECS,
        )
    }

    /// Catch-up verifier allowing up to [`FLEET_CONTROL_CATCHUP_MAX_AGE_SECS`]
    /// (24h) of past age while still rejecting future skew beyond `+300s`.
    ///
    /// # Errors
    ///
    /// Returns [`RewindIntentError`] on validation, age, or signature failure.
    pub fn verify_with_key_for_catchup(&self, key: &VerifyingKey) -> Result<(), RewindIntentError> {
        self.verify_with_key_window(
            key,
            chrono::Utc::now(),
            FLEET_CONTROL_CATCHUP_MAX_AGE_SECS,
            FLEET_CONTROL_MAX_CLOCK_SKEW_SECS,
        )
    }

    fn verify_with_key_window(
        &self,
        key: &VerifyingKey,
        now: chrono::DateTime<chrono::Utc>,
        max_past_secs: i64,
        max_future_secs: i64,
    ) -> Result<(), RewindIntentError> {
        if self.intent_id.trim().is_empty() {
            return Err(RewindIntentError::InvalidField {
                reason: "intent_id must not be empty".to_string(),
            });
        }
        if self.root_id.trim().is_empty() {
            return Err(RewindIntentError::InvalidField {
                reason: "root_id must not be empty".to_string(),
            });
        }
        if self.signer_key_id.trim().is_empty() {
            return Err(RewindIntentError::InvalidField {
                reason: ERR_EMPTY_SIGNER_KEY_ID.to_string(),
            });
        }
        verify_freshness_window_at(&self.issued_at, now, max_past_secs, max_future_secs)?;
        verify_canonical(key, &self.canonical_bytes(), &self.ed25519_sig)
    }
}

impl SignedFleetRecordStop {
    /// Domain-separated canonical byte representation covered by `ed25519_sig`.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let payload = serde_json::json!({
            "stop_id": self.stop_id,
            "origin_node_id": self.origin_node_id,
            "action": self.action,
            "freeze_reads": self.freeze_reads,
            "reason": self.reason,
            "issued_at": self.issued_at,
            "signer_key_id": self.signer_key_id,
        });
        let json_bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let mut out = Vec::with_capacity(FLEET_RECORD_STOP_DOMAIN.len() + json_bytes.len());
        out.extend_from_slice(FLEET_RECORD_STOP_DOMAIN);
        out.extend_from_slice(&json_bytes);
        out
    }

    /// Construct and sign a [`SignedFleetRecordStop`] using `key`.
    #[must_use]
    pub fn sign(
        key: &SigningKey,
        origin_node_id: String,
        action: FleetRecordStopAction,
        freeze_reads: bool,
        reason: String,
        signer_key_id: String,
    ) -> Self {
        let mut stop = Self {
            stop_id: uuid::Uuid::new_v4().to_string(),
            origin_node_id,
            action,
            freeze_reads,
            reason,
            issued_at: chrono::Utc::now().to_rfc3339(),
            signer_key_id,
            ed25519_sig: String::new(),
        };
        stop.ed25519_sig = sign_canonical(key, &stop.canonical_bytes());
        stop
    }

    /// Validate structural fields, freshness (`±300s`), and strict Ed25519
    /// signature against `key` at the current UTC time.
    ///
    /// # Errors
    ///
    /// Returns [`RewindIntentError`] on empty fields, stale/future timestamp,
    /// missing/malformed signature, or strict verification failure.
    pub fn verify_with_key(&self, key: &VerifyingKey) -> Result<(), RewindIntentError> {
        self.verify_with_key_at(key, chrono::Utc::now())
    }

    /// Deterministic time-parameterized twin of [`Self::verify_with_key`].
    ///
    /// # Errors
    ///
    /// Returns [`RewindIntentError`] on validation, freshness, or signature failure.
    pub fn verify_with_key_at(
        &self,
        key: &VerifyingKey,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), RewindIntentError> {
        self.verify_with_key_window(
            key,
            now,
            FLEET_CONTROL_MAX_CLOCK_SKEW_SECS,
            FLEET_CONTROL_MAX_CLOCK_SKEW_SECS,
        )
    }

    /// Catch-up verifier allowing up to [`FLEET_CONTROL_CATCHUP_MAX_AGE_SECS`]
    /// (24h) of past age while still rejecting future skew beyond `+300s`.
    ///
    /// # Errors
    ///
    /// Returns [`RewindIntentError`] on validation, age, or signature failure.
    pub fn verify_with_key_for_catchup(&self, key: &VerifyingKey) -> Result<(), RewindIntentError> {
        self.verify_with_key_window(
            key,
            chrono::Utc::now(),
            FLEET_CONTROL_CATCHUP_MAX_AGE_SECS,
            FLEET_CONTROL_MAX_CLOCK_SKEW_SECS,
        )
    }

    fn verify_with_key_window(
        &self,
        key: &VerifyingKey,
        now: chrono::DateTime<chrono::Utc>,
        max_past_secs: i64,
        max_future_secs: i64,
    ) -> Result<(), RewindIntentError> {
        if self.stop_id.trim().is_empty() {
            return Err(RewindIntentError::InvalidField {
                reason: "stop_id must not be empty".to_string(),
            });
        }
        if self.signer_key_id.trim().is_empty() {
            return Err(RewindIntentError::InvalidField {
                reason: ERR_EMPTY_SIGNER_KEY_ID.to_string(),
            });
        }
        verify_freshness_window_at(&self.issued_at, now, max_past_secs, max_future_secs)?;
        verify_canonical(key, &self.canonical_bytes(), &self.ed25519_sig)
    }
}

const ERR_EMPTY_SIGNER_KEY_ID: &str = "signer_key_id must not be empty";

fn signer_in_allowlist_raw(signer_key_id: &str, raw: &str) -> bool {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty() && *entry != "*")
        .any(|entry| entry == signer_key_id)
}

fn signer_in_control_allowlist(signer_key_id: &str) -> bool {
    let Ok(raw) = std::env::var(FED_CONTROL_SIGNERS_ENV) else {
        return false;
    };
    signer_in_allowlist_raw(signer_key_id, &raw)
}

/// Resolve all authorized control-plane verifying keys for `signer_key_id`
/// valid at `at_ts` (combining `#10830` `SEC-P0-1` fail-closed authorization
/// with `NHI-P0-2`/`NHI-P0-3` historical key-rotation verification and
/// `.revoked` exclusion):
/// 1. If `signer_key_id` is explicitly listed in [`FED_CONTROL_SIGNERS_ENV`],
///    resolve its active + historical non-revoked keys via
///    `lookup_verifying_keys_at(id, at_ts)`.
/// 2. Always include the configured operator public key
///    (`resolve_operator_pubkey()`), which cryptographically verifies ONLY
///    envelopes genuinely signed by the operator's private key.
/// 3. If neither allowlist nor operator key yields a key, returns empty
///    (fail closed).
#[must_use]
pub fn resolve_trusted_verifying_keys_at(
    signer_key_id: &str,
    at_ts: Option<i64>,
) -> Vec<VerifyingKey> {
    let id = signer_key_id.trim();
    if id.is_empty() {
        return Vec::new();
    }
    let mut keys = if signer_in_control_allowlist(id) {
        crate::identity::verify::lookup_verifying_keys_at(id, at_ts)
    } else {
        Vec::new()
    };
    if let Some(op_vk) = crate::governance::rules_store::resolve_operator_pubkey()
        && !keys.contains(&op_vk)
    {
        keys.push(op_vk);
    }
    keys
}

/// Resolve an authorized control-plane verifying key for `signer_key_id`
/// (`#10830` `SEC-P0-1` + `NHI-P0-2` `.revoked` exclusion).
#[must_use]
pub fn resolve_trusted_verifying_key(signer_key_id: &str) -> Option<VerifyingKey> {
    resolve_trusted_verifying_keys_at(signer_key_id, None)
        .into_iter()
        .next()
}

/// Load the local node's already-provisioned Ed25519 signing key from the
/// default key directory via [`crate::identity::keypair::ensure_and_load_label_keypair_in`].
///
/// Fail-closed (`#10830` `SEC-P0-1` + `SEC-P1-6`):
/// - Never auto-generates an unenrolled keypair when neither `.pub` nor `.priv`
///   is provisioned.
/// - Never overwrites an existing `<node_id>.priv` on any load/permission/parse
///   error (delegates to `ensure_and_load_label_keypair_in` when key material
///   is present, repairing a missing `.pub` from an intact `.priv` and refusing
///   corrupt/public-only/revoked keys).
#[must_use]
pub fn load_local_signing_key(node_id: &str) -> Option<SigningKey> {
    load_local_signing_key_in(
        crate::identity::keypair::default_key_dir(),
        node_id,
        crate::security_profile::is_asi_hard(),
    )
}

/// Directory-parameterized twin of [`load_local_signing_key`] (`#10830` `SEC-P1-6`).
#[must_use]
pub fn load_local_signing_key_in(
    dir: anyhow::Result<std::path::PathBuf>,
    node_id: &str,
    asi_hard: bool,
) -> Option<SigningKey> {
    let dir = match dir {
        Ok(d) => d,
        Err(e) => {
            let _ = crate::identity::keypair::ensure_and_load_label_keypair_in(
                Err(e),
                node_id,
                asi_hard,
            );
            return None;
        }
    };
    if !crate::identity::keypair::key_material_present(node_id, &dir) {
        const M_NO_KEY: &str = "fleet control signing key is not provisioned; refusing to auto-generate an unenrolled keypair (#10830 SEC-P0-1/SEC-P1-6)";
        tracing::warn!(node_id = %node_id, "{M_NO_KEY}");
        return None;
    }
    if crate::identity::keypair::is_active_pubkey_revoked_in(node_id, &dir) {
        const M_REVOKED_KEY: &str =
            "fleet control signing key is revoked; refusing to sign (#10830 SEC-P1-6)";
        tracing::warn!(node_id = %node_id, "{M_REVOKED_KEY}");
        return None;
    }
    let (kp, _outcome) =
        crate::identity::keypair::ensure_and_load_label_keypair_in(Ok(dir), node_id, asi_hard)
            .ok()?;
    kp?.private
}

fn check_peer_binding(
    signer_key_id: &str,
    authenticated_peer: Option<&str>,
) -> Result<(), RewindIntentError> {
    let Some(peer) = authenticated_peer.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(RewindIntentError::MissingAuthenticatedPeer);
    };
    let signer = signer_key_id.trim();
    if signer != peer {
        return Err(RewindIntentError::SignerPeerMismatch {
            signer_key_id: signer.to_string(),
            authenticated_peer: peer.to_string(),
        });
    }
    Ok(())
}

/// Fail-closed verification of a [`SignedRewindIntent`] against authorized
/// control-plane signers (`AI_MEMORY_FED_CONTROL_SIGNERS` / operator key)
/// with historical key-rotation continuity and `.revoked` exclusion
/// (`#10830` `SEC-P0-1` + `NHI-P0-2` + `NHI-P0-3`).
///
/// # Errors
///
/// Returns [`RewindIntentError`] on invalid fields, stale timestamp,
/// unauthorized signer, or strict signature failure.
pub fn verify_rewind_intent(intent: &SignedRewindIntent) -> Result<(), RewindIntentError> {
    let id = intent.signer_key_id.trim();
    if id.is_empty() {
        return Err(RewindIntentError::InvalidField {
            reason: ERR_EMPTY_SIGNER_KEY_ID.to_string(),
        });
    }
    let at_ts = crate::identity::verify::parse_rfc3339_unix_secs(&intent.issued_at);
    let keys = resolve_trusted_verifying_keys_at(id, at_ts);
    if keys.is_empty() {
        return Err(RewindIntentError::UntrustedSigner {
            signer_key_id: intent.signer_key_id.clone(),
        });
    }
    let mut last_err = None;
    for vk in &keys {
        match intent.verify_with_key(vk) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or(RewindIntentError::UntrustedSigner {
        signer_key_id: intent.signer_key_id.clone(),
    }))
}

/// Catch-up verification of a pulled [`SignedRewindIntent`] (`/sync/since`):
/// enforces the same control-plane signer allowlist, historical key continuity,
/// and strict Ed25519 signature verification as [`verify_rewind_intent`], with
/// a 24h past age window ([`FLEET_CONTROL_CATCHUP_MAX_AGE_SECS`]) so peers
/// returning from multi-minute partitions still converge (`#10830` `SEC-P0-1`).
///
/// # Errors
///
/// Returns [`RewindIntentError`] on invalid fields, expired/future timestamp,
/// unauthorized signer, or strict signature failure.
pub fn verify_rewind_intent_for_catchup(
    intent: &SignedRewindIntent,
) -> Result<(), RewindIntentError> {
    let id = intent.signer_key_id.trim();
    if id.is_empty() {
        return Err(RewindIntentError::InvalidField {
            reason: ERR_EMPTY_SIGNER_KEY_ID.to_string(),
        });
    }
    let at_ts = crate::identity::verify::parse_rfc3339_unix_secs(&intent.issued_at);
    let keys = resolve_trusted_verifying_keys_at(id, at_ts);
    if keys.is_empty() {
        return Err(RewindIntentError::UntrustedSigner {
            signer_key_id: intent.signer_key_id.clone(),
        });
    }
    let mut last_err = None;
    for vk in &keys {
        match intent.verify_with_key_for_catchup(vk) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or(RewindIntentError::UntrustedSigner {
        signer_key_id: intent.signer_key_id.clone(),
    }))
}

/// Push-boundary verification of a [`SignedRewindIntent`] that ALSO binds
/// `intent.signer_key_id` to the authenticated `X-Peer-Id` (`#10830` `SEC-P0-1`).
///
/// # Errors
///
/// Returns [`RewindIntentError`] on missing/mismatched authenticated peer,
/// unauthorized signer, stale timestamp, or strict signature failure.
pub fn verify_rewind_intent_from_peer(
    intent: &SignedRewindIntent,
    authenticated_peer: Option<&str>,
) -> Result<(), RewindIntentError> {
    check_peer_binding(&intent.signer_key_id, authenticated_peer)?;
    verify_rewind_intent(intent)
}

/// Fail-closed verification of a [`SignedFleetRecordStop`] against authorized
/// control-plane signers (`AI_MEMORY_FED_CONTROL_SIGNERS` / operator key)
/// with historical key-rotation continuity and `.revoked` exclusion
/// (`#10830` `SEC-P0-1` + `NHI-P0-2` + `NHI-P0-3`).
///
/// # Errors
///
/// Returns [`RewindIntentError`] on invalid fields, stale timestamp,
/// unauthorized signer, or strict signature failure.
pub fn verify_fleet_record_stop(stop: &SignedFleetRecordStop) -> Result<(), RewindIntentError> {
    let id = stop.signer_key_id.trim();
    if id.is_empty() {
        return Err(RewindIntentError::InvalidField {
            reason: ERR_EMPTY_SIGNER_KEY_ID.to_string(),
        });
    }
    let at_ts = crate::identity::verify::parse_rfc3339_unix_secs(&stop.issued_at);
    let keys = resolve_trusted_verifying_keys_at(id, at_ts);
    if keys.is_empty() {
        return Err(RewindIntentError::UntrustedSigner {
            signer_key_id: stop.signer_key_id.clone(),
        });
    }
    let mut last_err = None;
    for vk in &keys {
        match stop.verify_with_key(vk) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or(RewindIntentError::UntrustedSigner {
        signer_key_id: stop.signer_key_id.clone(),
    }))
}

/// Catch-up verification of a pulled [`SignedFleetRecordStop`] (`/sync/since`):
/// enforces the same control-plane signer allowlist, historical key continuity,
/// and strict Ed25519 signature verification as [`verify_fleet_record_stop`],
/// with a 24h past age window ([`FLEET_CONTROL_CATCHUP_MAX_AGE_SECS`])
/// (`#10830` `SEC-P0-1`).
///
/// # Errors
///
/// Returns [`RewindIntentError`] on invalid fields, expired/future timestamp,
/// unauthorized signer, or strict signature failure.
pub fn verify_fleet_record_stop_for_catchup(
    stop: &SignedFleetRecordStop,
) -> Result<(), RewindIntentError> {
    let id = stop.signer_key_id.trim();
    if id.is_empty() {
        return Err(RewindIntentError::InvalidField {
            reason: ERR_EMPTY_SIGNER_KEY_ID.to_string(),
        });
    }
    let at_ts = crate::identity::verify::parse_rfc3339_unix_secs(&stop.issued_at);
    let keys = resolve_trusted_verifying_keys_at(id, at_ts);
    if keys.is_empty() {
        return Err(RewindIntentError::UntrustedSigner {
            signer_key_id: stop.signer_key_id.clone(),
        });
    }
    let mut last_err = None;
    for vk in &keys {
        match stop.verify_with_key_for_catchup(vk) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or(RewindIntentError::UntrustedSigner {
        signer_key_id: stop.signer_key_id.clone(),
    }))
}

/// Push-boundary verification of a [`SignedFleetRecordStop`] that ALSO binds
/// `stop.signer_key_id` to the authenticated `X-Peer-Id` (`#10830` `SEC-P0-1`).
///
/// # Errors
///
/// Returns [`RewindIntentError`] on missing/mismatched authenticated peer,
/// unauthorized signer, stale timestamp, or strict signature failure.
pub fn verify_fleet_record_stop_from_peer(
    stop: &SignedFleetRecordStop,
    authenticated_peer: Option<&str>,
) -> Result<(), RewindIntentError> {
    check_peer_binding(&stop.signer_key_id, authenticated_peer)?;
    verify_fleet_record_stop(stop)
}

// ---------------------------------------------------------------------------
// Quorum broadcast helpers (bounded fanout + DLQ fallback).
// ---------------------------------------------------------------------------

async fn broadcast_control_body(
    config: &FederationConfig,
    body: &serde_json::Value,
    target_id: &str,
    surface: &str,
) -> Result<AckTracker, QuorumError> {
    let plan = DispatchPlan::new(config, body, surface);
    let dlq_entries = single_key_dlq_entries(&plan, &format!("{surface}:{target_id}"));
    execute_quorum_fanout(config, &plan, target_id, None, dlq_entries, surface, false).await
}

/// Fan out a [`SignedRewindIntent`] to every enrolled federation peer whose
/// outbound scope admits `root_namespace` (or all-namespaces peers when
/// `root_namespace` is `None`), with push-DLQ fallback on peer failure.
///
/// # Errors
///
/// Propagates [`QuorumError`] on broadcast setup failure.
pub async fn broadcast_rewind_intent_quorum(
    config: &FederationConfig,
    intent: &SignedRewindIntent,
) -> Result<AckTracker, QuorumError> {
    broadcast_rewind_intent_quorum_scoped(config, intent, None).await
}

/// Scoped variant of [`broadcast_rewind_intent_quorum`] annotating the cascade
/// root's namespace so narrowed-scope peers receive only in-scope rewinds.
///
/// # Errors
///
/// Propagates [`QuorumError`] on broadcast setup failure.
pub async fn broadcast_rewind_intent_quorum_scoped(
    config: &FederationConfig,
    intent: &SignedRewindIntent,
    root_namespace: Option<&str>,
) -> Result<AckTracker, QuorumError> {
    let mut body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "rewind_intents": [intent],
        "dry_run": false,
    });
    if let Some(ns) = root_namespace {
        ItemNamespaces::of(&intent.root_id, ns).annotate(&mut body);
    }
    broadcast_control_body(config, &body, &intent.intent_id, "rewind_intent").await
}

/// Fan out a [`SignedFleetRecordStop`] to every enrolled federation peer with
/// bounded concurrency and push-DLQ fallback on peer failure.
///
/// # Errors
///
/// Propagates [`QuorumError`] on broadcast setup failure.
pub async fn broadcast_fleet_record_stop_quorum(
    config: &FederationConfig,
    stop: &SignedFleetRecordStop,
) -> Result<AckTracker, QuorumError> {
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "fleet_record_stops": [stop],
        "dry_run": false,
    });
    broadcast_control_body(config, &body, &stop.stop_id, "fleet_record_stop").await
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn signed_rewind_intent_verifies_and_rejects_tamper() {
        let key = test_key(11);
        let wrong = test_key(22);
        let intent = SignedRewindIntent::sign(
            &key,
            "ai:node-1".to_string(),
            "mem-root-1".to_string(),
            4,
            true,
            "cascade containment".to_string(),
            "ai:node-1".to_string(),
        );
        assert!(intent.verify_with_key(&key.verifying_key()).is_ok());
        assert_eq!(
            intent.verify_with_key(&wrong.verifying_key()),
            Err(RewindIntentError::InvalidSignature)
        );

        let mut tampered = intent.clone();
        tampered.root_id = "mem-other".to_string();
        assert_eq!(
            tampered.verify_with_key(&key.verifying_key()),
            Err(RewindIntentError::InvalidSignature)
        );

        let mut unsigned = intent;
        unsigned.ed25519_sig.clear();
        assert_eq!(
            unsigned.verify_with_key(&key.verifying_key()),
            Err(RewindIntentError::MissingSignature)
        );
    }

    #[test]
    fn signed_fleet_record_stop_verifies_and_rejects_tamper() {
        let key = test_key(33);
        let stop = SignedFleetRecordStop::sign(
            &key,
            "ai:node-1".to_string(),
            FleetRecordStopAction::Engage,
            true,
            "emergency read freeze".to_string(),
            "ai:node-1".to_string(),
        );
        assert!(stop.verify_with_key(&key.verifying_key()).is_ok());

        let mut tampered = stop.clone();
        tampered.freeze_reads = false;
        assert_eq!(
            tampered.verify_with_key(&key.verifying_key()),
            Err(RewindIntentError::InvalidSignature)
        );
    }

    #[test]
    fn sec_p0_1_rejects_trailing_semicolon_and_stale_issued_at() {
        let key = test_key(44);
        let mut intent = SignedRewindIntent::sign(
            &key,
            "ai:node-1".to_string(),
            "mem-root-1".to_string(),
            4,
            false,
            "test".to_string(),
            "ai:node-1".to_string(),
        );
        intent.ed25519_sig.push_str(";extra=smuggled");
        assert_eq!(
            intent.verify_with_key(&key.verifying_key()),
            Err(RewindIntentError::MalformedSignature),
            "SEC-P0-1: trailing semicolon parameters in ed25519_sig must be rejected"
        );

        let now = chrono::Utc::now();
        let mut stale = SignedRewindIntent {
            intent_id: uuid::Uuid::new_v4().to_string(),
            origin_node_id: "ai:node-1".to_string(),
            root_id: "mem-root-1".to_string(),
            max_depth: 4,
            include_recall_consumers: false,
            reason: "stale replay".to_string(),
            issued_at: (now - chrono::Duration::seconds(600)).to_rfc3339(),
            signer_key_id: "ai:node-1".to_string(),
            ed25519_sig: String::new(),
        };
        stale.ed25519_sig = sign_canonical(&key, &stale.canonical_bytes());
        assert!(matches!(
            stale.verify_with_key_at(&key.verifying_key(), now),
            Err(RewindIntentError::ExpiredOrFutureTimestamp { .. })
        ));

        let mut future = stale.clone();
        future.issued_at = (now + chrono::Duration::seconds(600)).to_rfc3339();
        future.ed25519_sig = sign_canonical(&key, &future.canonical_bytes());
        assert!(matches!(
            future.verify_with_key_at(&key.verifying_key(), now),
            Err(RewindIntentError::ExpiredOrFutureTimestamp { .. })
        ));
    }

    #[test]
    fn sec_p0_1_peer_binding_and_control_signer_allowlist_fail_closed() {
        let peer_id = "peer-enrolled-not-control";
        // Empty allowlist and wildcard "*" MUST fail closed (zero env mutation).
        assert!(!signer_in_allowlist_raw(peer_id, ""));
        assert!(!signer_in_allowlist_raw(peer_id, "*"));
        assert!(!signer_in_allowlist_raw(peer_id, "*, other-peer"));
        assert!(signer_in_allowlist_raw(
            peer_id,
            "other-peer, peer-enrolled-not-control"
        ));

        // Peer-binding check fails closed on missing or mismatched peer header.
        assert_eq!(
            check_peer_binding(peer_id, None),
            Err(RewindIntentError::MissingAuthenticatedPeer)
        );
        assert_eq!(
            check_peer_binding(peer_id, Some("other-peer")),
            Err(RewindIntentError::SignerPeerMismatch {
                signer_key_id: peer_id.to_string(),
                authenticated_peer: "other-peer".to_string(),
            })
        );
        assert!(check_peer_binding(peer_id, Some(peer_id)).is_ok());

        // Catch-up verifier accepts a 1-hour-old envelope (partition recovery)
        // while live verifier rejects it (> 300s), and both reject > 24h old.
        let key = test_key(77);
        let now = chrono::Utc::now();
        let mut partition_stop = SignedFleetRecordStop {
            stop_id: "stop-1h".to_string(),
            origin_node_id: peer_id.to_string(),
            action: FleetRecordStopAction::Engage,
            freeze_reads: false,
            reason: "partition-catchup".to_string(),
            issued_at: (now - chrono::Duration::hours(1)).to_rfc3339(),
            signer_key_id: peer_id.to_string(),
            ed25519_sig: String::new(),
        };
        partition_stop.ed25519_sig = sign_canonical(&key, &partition_stop.canonical_bytes());
        assert!(matches!(
            partition_stop.verify_with_key_at(&key.verifying_key(), now),
            Err(RewindIntentError::ExpiredOrFutureTimestamp { .. })
        ));
        assert!(
            partition_stop
                .verify_with_key_for_catchup(&key.verifying_key())
                .is_ok()
        );

        let mut too_old = partition_stop.clone();
        too_old.issued_at = (now - chrono::Duration::hours(25)).to_rfc3339();
        too_old.ed25519_sig = sign_canonical(&key, &too_old.canonical_bytes());
        assert!(matches!(
            too_old.verify_with_key_for_catchup(&key.verifying_key()),
            Err(RewindIntentError::ExpiredOrFutureTimestamp { .. })
        ));
    }

    #[test]
    fn sec_p0_1_durable_sqlite_ledger_survives_reopen_and_claim_after_apply() {
        let dir = crate::identity::test_key_dir::private_tempdir();
        let db_path = dir.path().join("control-ledger.db");
        let key = test_key(55);
        let stop = SignedFleetRecordStop::sign(
            &key,
            "ai:node-1".to_string(),
            FleetRecordStopAction::Engage,
            true,
            "durable".to_string(),
            "ai:node-1".to_string(),
        );
        let json = serde_json::to_string(&stop).expect("json");
        {
            let conn = crate::storage::open(&db_path).expect("open 1");
            assert!(
                !is_control_applied_sqlite(&conn, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
                    .expect("check 1")
            );
            assert!(
                record_applied_control_sqlite(
                    &conn,
                    CONTROL_KIND_FLEET_RECORD_STOP,
                    &stop.stop_id,
                    &stop.issued_at,
                    None,
                    &json,
                )
                .expect("record applied")
            );
            record_outbound_fleet_record_stop_sqlite(&conn, &stop).expect("record outbound");
        }
        // Reopen fresh connection (simulates daemon restart): claim & outbound log persist!
        {
            let conn2 = crate::storage::open(&db_path).expect("open 2");
            assert!(
                is_control_applied_sqlite(&conn2, CONTROL_KIND_FLEET_RECORD_STOP, &stop.stop_id)
                    .expect("check 2")
            );
            let recent = recent_fleet_record_stops_sqlite(&conn2, None);
            assert_eq!(recent.len(), 1);
            assert_eq!(recent[0].stop_id, stop.stop_id);
        }
    }
}

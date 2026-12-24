// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wave 2A (`#10646` `G-02`) — signed cross-node `RewindIntent` and
//! `FleetRecordStop` federation control-plane envelopes.
//!
//! # Security contract (fail-closed)
//!
//! Both [`SignedRewindIntent`] and [`SignedFleetRecordStop`] are
//! authority-granting control-plane directives. Every receiver MUST:
//! 1. Verify the Ed25519 signature (`ed25519=<base64>`) over the envelope's
//!    domain-separated canonical payload bytes against an enrolled trusted
//!    peer/operator public key (`crate::identity::keypair::load_public`).
//! 2. Reject unsigned, malformed, forged, or untrusted-signer envelopes
//!    fail-closed — zero local state mutation.
//! 3. Deduplicate by `(db_scope, intent_id)` / `(db_scope, stop_id)` in a
//!    bounded replay cache (in addition to backend-level idempotency via the
//!    `contamination.rewind` marker and `signed_events` chain).

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::config_fed::FederationConfig;
use super::peer_tasks::PeerTasks;
use super::signing::ED25519_PREFIX;
use super::sync::ack::AckOutcome;
use super::sync::transport::post_and_classify;
use crate::models::field_names;
use crate::replication::{AckTracker, QuorumError};

/// Domain separation prefix for [`SignedRewindIntent`] canonical bytes.
const REWIND_INTENT_DOMAIN: &[u8] = b"ai-memory.rewind_intent.v1\n";
/// Domain separation prefix for [`SignedFleetRecordStop`] canonical bytes.
const FLEET_RECORD_STOP_DOMAIN: &[u8] = b"ai-memory.fleet_record_stop.v1\n";

/// Maximum replay-dedup entries held in memory (FIFO eviction past cap).
const MAX_DEDUP_ENTRIES: usize = 10_000;
/// Maximum recent signed control envelopes retained for `/sync/since` catch-up.
const MAX_CONTROL_LOG_ENTRIES: usize = 256;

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
    /// Required field (`intent_id`, `stop_id`, `root_id`, `signer_key_id`, etc.) is empty/invalid.
    InvalidField { reason: String },
    /// `ed25519_sig` is empty or missing the `ed25519=` prefix.
    MissingSignature,
    /// Base64 or 64-byte Ed25519 signature decoding failed.
    MalformedSignature,
    /// No trusted enrolled verifying key was found for `signer_key_id`.
    UntrustedSigner { signer_key_id: String },
    /// Ed25519 cryptographic verification failed (forged or tampered payload).
    InvalidSignature,
}

impl fmt::Display for RewindIntentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { reason } => write!(f, "invalid fleet control field: {reason}"),
            Self::MissingSignature => write!(f, "missing ed25519 signature"),
            Self::MalformedSignature => write!(f, "malformed ed25519 signature"),
            Self::UntrustedSigner { signer_key_id } => {
                write!(f, "untrusted or unenrolled signer_key_id: {signer_key_id}")
            }
            Self::InvalidSignature => write!(f, "ed25519 signature verification failed"),
        }
    }
}

impl std::error::Error for RewindIntentError {}

fn sign_canonical(key: &SigningKey, canonical: &[u8]) -> String {
    let sig: Signature = key.sign(canonical);
    format!("{ED25519_PREFIX}{}", B64.encode(sig.to_bytes()))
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
    let b64_part = rest.split(';').next().unwrap_or(rest).trim();
    let raw = B64
        .decode(b64_part)
        .map_err(|_| RewindIntentError::MalformedSignature)?;
    let sig_bytes: [u8; 64] = raw
        .try_into()
        .map_err(|_| RewindIntentError::MalformedSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    key.verify(canonical, &sig)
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

    /// Validate structural fields and verify `ed25519_sig` against `key`.
    ///
    /// # Errors
    ///
    /// Returns [`RewindIntentError`] on empty fields, missing/malformed
    /// signature, or cryptographic verification failure.
    pub fn verify_with_key(&self, key: &VerifyingKey) -> Result<(), RewindIntentError> {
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

    /// Validate structural fields and verify `ed25519_sig` against `key`.
    ///
    /// # Errors
    ///
    /// Returns [`RewindIntentError`] on empty fields, missing/malformed
    /// signature, or cryptographic verification failure.
    pub fn verify_with_key(&self, key: &VerifyingKey) -> Result<(), RewindIntentError> {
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
        verify_canonical(key, &self.canonical_bytes(), &self.ed25519_sig)
    }
}

const ERR_EMPTY_SIGNER_KEY_ID: &str = "signer_key_id must not be empty";

/// Resolve an enrolled verifying key for `signer_key_id` from the node's key
/// directory (`default_key_dir()`). Fails closed (`None`) when no enrolled key
/// exists for `signer_key_id` or when `<id>.pub.revoked` is present.
#[must_use]
pub fn resolve_trusted_verifying_key(signer_key_id: &str) -> Option<VerifyingKey> {
    let id = signer_key_id.trim();
    if id.is_empty() {
        return None;
    }
    let dir = crate::identity::keypair::default_key_dir().ok()?;
    if crate::identity::keypair::is_active_pubkey_revoked_in(id, &dir) {
        return None;
    }
    if let Some(vk) = crate::identity::verify::lookup_peer_public_key_in(id, &dir) {
        return Some(vk);
    }
    crate::identity::keypair::load_public(id, &dir).ok()
}

/// Load (or generate in `default_key_dir()`) the local Ed25519 signing key for
/// `node_id`. Used as the fallback when `FederationConfig::signing_key` is unset.
#[must_use]
pub fn load_local_signing_key(node_id: &str) -> Option<SigningKey> {
    let dir = crate::identity::keypair::default_key_dir().ok()?;
    let kp = match crate::identity::keypair::load(node_id, &dir) {
        Ok(k) => k,
        Err(_) => {
            let generated = crate::identity::keypair::generate(node_id).ok()?;
            let _ = crate::identity::keypair::save(&generated, &dir);
            generated
        }
    };
    kp.private
}

/// Fail-closed verification of a [`SignedRewindIntent`] against enrolled +
/// historical verifying keys (NHI-P0-3: key rotation must not invalidate
/// historical rewind intents).
///
/// # Errors
///
/// Returns [`RewindIntentError`] if any field is invalid, no enrolled key
/// exists for `signer_key_id`, or the Ed25519 signature fails verification.
pub fn verify_rewind_intent(intent: &SignedRewindIntent) -> Result<(), RewindIntentError> {
    let id = intent.signer_key_id.trim();
    if id.is_empty() {
        return Err(RewindIntentError::InvalidField {
            reason: ERR_EMPTY_SIGNER_KEY_ID.to_string(),
        });
    }
    let at_ts = crate::identity::verify::parse_rfc3339_unix_secs(&intent.issued_at);
    let keys = crate::identity::verify::lookup_verifying_keys_at(id, at_ts);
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

/// Fail-closed verification of a [`SignedFleetRecordStop`] against enrolled +
/// historical verifying keys (`NHI-P0-3`: key rotation must not invalidate
/// historical fleet record-stop directives).
///
/// # Errors
///
/// Returns [`RewindIntentError`] if any field is invalid, no enrolled key
/// exists for `signer_key_id`, or the Ed25519 signature fails verification.
pub fn verify_fleet_record_stop(stop: &SignedFleetRecordStop) -> Result<(), RewindIntentError> {
    let at_ts = crate::identity::verify::parse_rfc3339_unix_secs(&stop.issued_at);
    let keys = crate::identity::verify::lookup_verifying_keys_at(stop.signer_key_id.trim(), at_ts);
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

// ---------------------------------------------------------------------------
// Bounded replay-deduplication cache (per DB scope).
// ---------------------------------------------------------------------------

#[derive(Default)]
struct BoundedDedup {
    seen: HashSet<String>,
    order: VecDeque<String>,
}

impl BoundedDedup {
    fn claim(&mut self, key: String) -> bool {
        if self.seen.contains(&key) {
            return false;
        }
        if self.order.len() >= MAX_DEDUP_ENTRIES
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.seen.insert(key);
        true
    }
}

#[derive(Default)]
struct FleetControlState {
    intent_dedup: BoundedDedup,
    stop_dedup: BoundedDedup,
    rewind_intents: VecDeque<SignedRewindIntent>,
    fleet_record_stops: VecDeque<SignedFleetRecordStop>,
}

static FLEET_CONTROL_STATE: LazyLock<Mutex<FleetControlState>> =
    LazyLock::new(|| Mutex::new(FleetControlState::default()));

/// Claim `(scope, intent_id)` for idempotent execution. Returns `true` on the
/// first sighting, `false` on replay.
#[must_use]
pub fn claim_rewind_intent_id(scope: &str, intent_id: &str) -> bool {
    let mut guard = FLEET_CONTROL_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.intent_dedup.claim(format!("{scope}:{intent_id}"))
}

/// Claim `(scope, stop_id)` for idempotent execution. Returns `true` on the
/// first sighting, `false` on replay.
#[must_use]
pub fn claim_fleet_stop_id(scope: &str, stop_id: &str) -> bool {
    let mut guard = FLEET_CONTROL_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.stop_dedup.claim(format!("{scope}:{stop_id}"))
}

/// Record an outbound [`SignedRewindIntent`] so peers catching up via
/// `GET /api/v1/sync/since` receive it.
pub fn record_outbound_rewind_intent(intent: SignedRewindIntent) {
    let mut guard = FLEET_CONTROL_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard
        .rewind_intents
        .iter()
        .any(|x| x.intent_id == intent.intent_id)
    {
        return;
    }
    if guard.rewind_intents.len() >= MAX_CONTROL_LOG_ENTRIES {
        guard.rewind_intents.pop_front();
    }
    guard.rewind_intents.push_back(intent);
}

/// Record an outbound [`SignedFleetRecordStop`] so peers catching up via
/// `GET /api/v1/sync/since` receive it.
pub fn record_outbound_fleet_record_stop(stop: SignedFleetRecordStop) {
    let mut guard = FLEET_CONTROL_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard
        .fleet_record_stops
        .iter()
        .any(|x| x.stop_id == stop.stop_id)
    {
        return;
    }
    if guard.fleet_record_stops.len() >= MAX_CONTROL_LOG_ENTRIES {
        guard.fleet_record_stops.pop_front();
    }
    guard.fleet_record_stops.push_back(stop);
}

/// Return recorded [`SignedRewindIntent`] envelopes issued after `since` (or
/// all retained envelopes when `since` is `None`).
#[must_use]
pub fn recent_rewind_intents(since: Option<&str>) -> Vec<SignedRewindIntent> {
    let guard = FLEET_CONTROL_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .rewind_intents
        .iter()
        .filter(|item| match since {
            Some(ts) if !ts.is_empty() => item.issued_at.as_str() > ts,
            _ => true,
        })
        .cloned()
        .collect()
}

/// Return recorded [`SignedFleetRecordStop`] envelopes issued after `since` (or
/// all retained envelopes when `since` is `None`).
#[must_use]
pub fn recent_fleet_record_stops(since: Option<&str>) -> Vec<SignedFleetRecordStop> {
    let guard = FLEET_CONTROL_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .fleet_record_stops
        .iter()
        .filter(|item| match since {
            Some(ts) if !ts.is_empty() => item.issued_at.as_str() > ts,
            _ => true,
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Quorum broadcast helpers (POST /api/v1/sync/push control-plane lanes).
// ---------------------------------------------------------------------------

async fn broadcast_control_body(
    config: &FederationConfig,
    body: &serde_json::Value,
    target_id: &str,
    surface: &str,
) -> Result<AckTracker, QuorumError> {
    let now = Instant::now();
    let tracker = Arc::new(tokio::sync::Mutex::new(AckTracker::new(
        config.policy.clone(),
        now,
    )));
    tracker.lock().await.record_local();

    let scoped_body = super::outbound_scope::policy::admit(
        &super::outbound_scope::PeerOutboundScope::all_explicit(),
        body,
    )
    .map_err(|e| QuorumError::LocalWriteFailed {
        detail: format!("fleet control outbound scope admit failed: {e:?}"),
    })?;

    let mut joins: PeerTasks<(String, AckOutcome)> = PeerTasks::new();
    for peer in &config.peers {
        let client = config.client.clone();
        let endpoint = peer.clone();
        let peer_id = peer.id.clone();
        let payload = scoped_body.clone();
        let target = target_id.to_string();
        let api_key = config.api_key.clone();
        let signing_key = config.signing_key.clone();
        joins.spawn(peer.id.clone(), async move {
            let outcome = post_and_classify(
                &client,
                &endpoint,
                &payload,
                &target,
                None,
                api_key.as_deref(),
                signing_key.as_deref(),
            )
            .await;
            (peer_id, outcome)
        });
    }

    let deadline = now + config.policy.ack_timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, joins.join_next()).await {
            Ok(Some(Ok((peer_id, AckOutcome::Ack)))) => {
                tracker.lock().await.record_peer_ack(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::IdDrift)))) => {
                tracker.lock().await.record_id_drift(peer_id);
            }
            Ok(Some(Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))))) => {
                tracing::warn!(
                    "federation: {surface} peer {peer_id} failed for {target_id}: {reason}"
                );
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("federation: {surface} peer join error: {e}");
            }
            Ok(None) | Err(_) => break,
        }
        if tracker.lock().await.is_quorum_met(Instant::now()) {
            break;
        }
    }

    // Drain remaining cross-continent peers in the background after quorum is
    // met rather than dropping `PeerTasks` (whose `JoinSet::drop` aborts every
    // still-in-flight push — leaving non-quorum regions un-stopped on
    // `fleet_record_stop` and un-rewound on `rewind_intent`).
    if !joins.is_empty() {
        let surface = surface.to_string();
        let target_id = target_id.to_string();
        tokio::spawn(async move {
            while let Some(res) = joins.join_next().await {
                if let Ok((peer_id, AckOutcome::Fail(reason) | AckOutcome::Throttled(reason))) = res
                {
                    tracing::warn!(
                        "federation: post-quorum {surface} peer {peer_id} did not ack {target_id}: {reason}"
                    );
                }
            }
        });
    }

    Arc::try_unwrap(tracker)
        .map_err(|_| QuorumError::LocalWriteFailed {
            detail: "fleet control tracker arc still referenced".to_string(),
        })
        .map(tokio::sync::Mutex::into_inner)
}

/// Fan out a [`SignedRewindIntent`] to every enrolled federation peer.
///
/// # Errors
///
/// Propagates [`QuorumError`] on broadcast setup failure.
pub async fn broadcast_rewind_intent_quorum(
    config: &FederationConfig,
    intent: &SignedRewindIntent,
) -> Result<AckTracker, QuorumError> {
    let body = serde_json::json!({
        (field_names::SENDER_AGENT_ID): config.sender_agent_id,
        "memories": [],
        "rewind_intents": [intent],
        "dry_run": false,
    });
    broadcast_control_body(config, &body, &intent.intent_id, "rewind_intent").await
}

/// Fan out a [`SignedFleetRecordStop`] to every enrolled federation peer.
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
    fn dedup_cache_claims_once_per_scope() {
        let id = uuid::Uuid::new_v4().to_string();
        assert!(claim_rewind_intent_id("scope-a", &id));
        assert!(!claim_rewind_intent_id("scope-a", &id));
        assert!(claim_rewind_intent_id("scope-b", &id));

        let sid = uuid::Uuid::new_v4().to_string();
        assert!(claim_fleet_stop_id("scope-a", &sid));
        assert!(!claim_fleet_stop_id("scope-a", &sid));
    }
}

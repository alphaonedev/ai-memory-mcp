// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic quarantine, decontamination, and auto-contamination DTOs
//! (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies and zero `crate::cli` / upward imports;
//! `OperatorDecontaminateKey::load_from_path` remains in
//! `crate::storage::decontaminate` so `store -> cli` is never introduced.

use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::models::LifecycleState;
use crate::models::vocab::{
    CONTAMINATED_FROM_KEY, CONTAMINATION_METADATA_KEY, PRIOR_LIFECYCLE_STATE_KEY,
    QUARANTINE_TRACE_TARGET, STAMPED_AT_KEY,
};

/// Domain separator for operator-key-attested `swarm.decontaminate` events (`G-13c`).
pub const OPERATOR_DECONTAMINATE_DOMAIN: &[u8] = b"ai-memory:operator-decontaminate:v1\x00";

/// Key-attribution prefix for operator-key-signed decontamination events.
pub const OPERATOR_KEY_ID_PREFIX: &str = "operator:";

/// Key-attribution label for daemon-key-signed decontamination events.
pub const DAEMON_SIGNER_KEY_ID: &str = "daemon";

/// Key-attribution label when neither an operator key nor a daemon key signed
/// the decontamination event.
pub const UNSIGNED_SIGNER_KEY_ID: &str = "unsigned";

/// JSON field name carrying key attribution (`"operator:<fp16>"` / `"daemon"` / `"unsigned"`).
pub const SIGNER_KEY_ID_KEY: &str = "signer_key_id";

/// Validated operator Ed25519 signing key for optional `swarm.decontaminate`
/// attestation (`G-13c`, CBC-03). Secret seed is never formatted in `Debug`.
pub struct OperatorDecontaminateKey {
    signing_key: ed25519_dalek::SigningKey,
}

impl std::fmt::Debug for OperatorDecontaminateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorDecontaminateKey")
            .field(SIGNER_KEY_ID_KEY, &self.signer_key_id())
            .finish_non_exhaustive()
    }
}

impl OperatorDecontaminateKey {
    /// Wrap an already-validated Ed25519 signing key.
    #[must_use]
    pub fn from_signing_key(signing_key: ed25519_dalek::SigningKey) -> Self {
        Self { signing_key }
    }

    /// Return the corresponding Ed25519 verifying (public) key.
    #[must_use]
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// 16 lowercase hex chars of `SHA-256(verifying_key_bytes)`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        pubkey_fingerprint(&self.verifying_key().to_bytes())
    }

    /// Stable key-attribution string: `"operator:<16-hex-fingerprint>"`.
    #[must_use]
    pub fn signer_key_id(&self) -> String {
        format!("{OPERATOR_KEY_ID_PREFIX}{}", self.fingerprint())
    }

    /// URL-safe base64 (no padding) encoding of the 32-byte verifying key.
    #[must_use]
    pub fn pubkey_b64(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.verifying_key().to_bytes())
    }

    /// Crate-internal access to the inner signing key for backend-local signing.
    pub(crate) fn signing_key(&self) -> &ed25519_dalek::SigningKey {
        &self.signing_key
    }

    /// Crate-internal clone for crossing `spawn_blocking` boundaries (#10749).
    #[cfg(feature = "sal")]
    #[must_use]
    pub fn clone_for_blocking(&self) -> Self {
        Self {
            signing_key: self.signing_key.clone(),
        }
    }
}

/// Deterministic 16-hex-char fingerprint of a 32-byte Ed25519 public key.
#[must_use]
pub fn pubkey_fingerprint(pub_bytes: &[u8; 32]) -> String {
    let digest = Sha256::digest(pub_bytes);
    hex::encode(&digest[..8])
}

/// Canonical domain-separated signing preimage for an operator-key-attested
/// `swarm.decontaminate` event (`G-13c`).
#[must_use]
pub fn operator_decontaminate_signing_preimage(
    payload_hash: &[u8],
    cause_hash: Option<&[u8]>,
) -> Vec<u8> {
    let inner = crate::signed_events::signing_input_bytes(payload_hash, cause_hash);
    let mut out = Vec::with_capacity(OPERATOR_DECONTAMINATE_DOMAIN.len() + inner.len());
    out.extend_from_slice(OPERATOR_DECONTAMINATE_DOMAIN);
    out.extend_from_slice(&inner);
    out
}

/// Outcome report of an atomic subtree decontamination sweep (`G-13b`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SubtreeDecontaminateReport {
    pub root_id: String,
    pub dry_run: bool,
    pub candidates_inspected: usize,
    pub released_count: usize,
    pub released_ids: Vec<String>,
    pub restored_states: BTreeMap<String, String>,
    pub already_open: usize,
    pub skipped_system_only: usize,
    pub signed_event_id: Option<String>,
    pub attest_level: Option<String>,
    pub signer_key_id: Option<String>,
    pub signature_verified: bool,
}

/// Policy controlling automatic downstream contamination on link creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoContaminatePolicy {
    /// Disabled on link creation.
    Off,
    /// Historical default: `reflection --supersedes--> reflection` only.
    Reflections,
    /// Any `supersedes` edge regardless of `MemoryKind`.
    Supersedes,
    /// Any `supersedes` or `contradicts` edge regardless of `MemoryKind`.
    All,
}

impl AutoContaminatePolicy {
    /// Environment variable configuring `#3324` auto-contamination policy.
    pub const ENV_VAR: &str = "AI_MEMORY_AUTO_CONTAMINATE_LINKS";

    /// Resolve the active policy from [`Self::ENV_VAR`].
    ///
    /// Unknown values fall back safely to [`Self::Reflections`] with a warning
    /// so a typo never silently disables `#3324` containment.
    #[must_use]
    pub fn from_env() -> Self {
        match std::env::var(Self::ENV_VAR) {
            Ok(raw) => Self::parse(&raw).unwrap_or_else(|| {
                tracing::warn!(
                    target: crate::models::layer_consts::INVALIDATION_TRACE_TARGET,
                    value = %raw,
                    "unrecognized AI_MEMORY_AUTO_CONTAMINATE_LINKS value; falling back to `reflections`"
                );
                Self::Reflections
            }),
            Err(_) => Self::Reflections,
        }
    }

    /// Parse a policy string (case-insensitive). Returns `None` for unknown values.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "reflections" => Some(Self::Reflections),
            s if s == crate::models::MemoryLinkRelation::Supersedes.as_str() => {
                Some(Self::Supersedes)
            }
            "all" | "supersedes,contradicts" | "contradicts,supersedes" => Some(Self::All),
            "off" | "none" => Some(Self::Off),
            _ => None,
        }
    }

    /// Return `true` when creating a link with `relation` between `source` and
    /// `target` should trigger `#3324` downstream `Contaminated` stamping of
    /// `target`'s lineage.
    #[must_use]
    pub fn should_stamp(
        self,
        relation: &str,
        source_is_reflection: bool,
        target_is_reflection: bool,
    ) -> bool {
        let supersedes = crate::models::MemoryLinkRelation::Supersedes.as_str();
        let contradicts = crate::models::MemoryLinkRelation::Contradicts.as_str();
        match self {
            Self::Off => false,
            Self::Reflections => {
                relation == supersedes && source_is_reflection && target_is_reflection
            }
            Self::Supersedes => relation == supersedes,
            Self::All => relation == supersedes || relation == contradicts,
        }
    }
}

/// Build the `metadata.contamination` marker object with canonical key order (#3324).
#[must_use]
pub fn build_contamination_marker(
    prior: LifecycleState,
    contaminated_from: &str,
    now: &str,
    extra: &[(&str, serde_json::Value)],
) -> serde_json::Value {
    let mut marker = serde_json::Map::new();
    marker.insert(
        PRIOR_LIFECYCLE_STATE_KEY.to_string(),
        serde_json::json!(prior.as_str()),
    );
    marker.insert(
        CONTAMINATED_FROM_KEY.to_string(),
        serde_json::json!(contaminated_from),
    );
    marker.insert(STAMPED_AT_KEY.to_string(), serde_json::json!(now));
    for (k, v) in extra {
        marker.insert((*k).to_string(), v.clone());
    }
    serde_json::Value::Object(marker)
}

/// Verify an operator-key-attested `swarm.decontaminate` signed event (`G-13c`).
#[must_use]
pub fn verify_operator_decontaminate_event(
    event: &crate::signed_events::SignedEvent,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> bool {
    if event.event_type != crate::signed_events::event_types::SWARM_DECONTAMINATE
        || event.attest_level != crate::models::AttestLevel::SelfSigned.as_str()
    {
        return false;
    }
    let Some(sig_bytes) = event.signature.as_deref() else {
        return false;
    };
    let Ok(sig_arr) = <[u8; ed25519_dalek::SIGNATURE_LENGTH]>::try_from(sig_bytes) else {
        return false;
    };
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    let preimage =
        operator_decontaminate_signing_preimage(&event.payload_hash, event.cause_hash.as_deref());
    verifying_key.verify_strict(&preimage, &sig).is_ok()
}

/// Build a `swarm.decontaminate` signed event using an optional operator key or
/// the daemon signing key fallback (`G-13c`).
///
/// # Errors
///
/// Fails closed if operator-key self-verification fails.
pub fn build_decontaminate_signed_event(
    payload_hash: Vec<u8>,
    agent_id: String,
    timestamp: String,
    cause_hash: &[u8],
    operator_key: Option<&OperatorDecontaminateKey>,
) -> anyhow::Result<(crate::signed_events::SignedEvent, String, bool)> {
    use crate::models::AttestLevel;
    let kind = crate::signed_events::event_types::SWARM_DECONTAMINATE;
    if let Some(op_key) = operator_key {
        use ed25519_dalek::Signer as _;
        let preimage = operator_decontaminate_signing_preimage(&payload_hash, Some(cause_hash));
        let sig = op_key.signing_key().sign(&preimage);
        let event = crate::signed_events::SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id,
            event_type: kind.to_string(),
            payload_hash,
            signature: Some(sig.to_bytes().to_vec()),
            attest_level: AttestLevel::SelfSigned.as_str().to_string(),
            timestamp,
            cause_hash: Some(cause_hash.to_vec()),
            ..crate::signed_events::SignedEvent::default()
        };
        if !verify_operator_decontaminate_event(&event, &op_key.verifying_key()) {
            anyhow::bail!("decontaminate: operator Ed25519 self-verification failed");
        }
        return Ok((event, op_key.signer_key_id(), true));
    }
    let event = crate::signed_events::with_daemon_signature(
        payload_hash,
        agent_id,
        kind.to_string(),
        timestamp,
        Some(cause_hash),
    );
    let (signer_key_id, verified) = if event.attest_level == AttestLevel::DaemonSigned.as_str() {
        (DAEMON_SIGNER_KEY_ID.to_string(), true)
    } else {
        (UNSIGNED_SIGNER_KEY_ID.to_string(), false)
    };
    Ok((event, signer_key_id, verified))
}

/// What a release of one contaminated row restores and records in its event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePlan {
    pub target: LifecycleState,
    pub prior: Option<String>,
    pub contaminated_from: Option<String>,
    pub stamped_at: Option<String>,
}

/// Microsecond-truncated UTC release instant for cross-backend round-trip parity.
#[must_use]
pub fn release_now() -> chrono::DateTime<chrono::Utc> {
    chrono::SubsecRound::trunc_subsecs(chrono::Utc::now(), 6)
}

fn marker_str(marker: Option<&serde_json::Value>, key: &str) -> Option<String> {
    marker
        .and_then(|m| m.get(key))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

/// Plan the release of a contaminated row from its stored `metadata`.
#[must_use]
pub fn plan_release(metadata: Option<&serde_json::Value>) -> ReleasePlan {
    let marker = metadata
        .filter(|m| m.is_object())
        .and_then(|m| m.get(CONTAMINATION_METADATA_KEY))
        .cloned();
    let prior = marker_str(marker.as_ref(), PRIOR_LIFECYCLE_STATE_KEY);
    let target = prior
        .as_deref()
        .and_then(LifecycleState::from_str)
        .filter(|s| s.is_recall_visible())
        .unwrap_or(LifecycleState::Open);
    ReleasePlan {
        target,
        prior,
        contaminated_from: marker_str(marker.as_ref(), CONTAMINATED_FROM_KEY),
        stamped_at: marker_str(marker.as_ref(), STAMPED_AT_KEY),
    }
}

/// Single-row `swarm.decontaminate` canonical audit payload (`G-13c`).
///
/// # Errors
///
/// Propagates serialization failures instead of committing an empty hash.
pub fn decontaminate_audit_payload_with_signer(
    id: &str,
    plan: &ReleasePlan,
    released_by: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
    timestamp: &str,
) -> anyhow::Result<Vec<u8>> {
    let mut canonical = serde_json::json!({
        "action": crate::signed_events::event_types::SWARM_DECONTAMINATE,
        "memory_id": id,
        "restored_to": plan.target.as_str(),
        (PRIOR_LIFECYCLE_STATE_KEY): plan.prior,
        (CONTAMINATED_FROM_KEY): plan.contaminated_from,
        (STAMPED_AT_KEY): plan.stamped_at,
        "released_by": released_by,
        "timestamp": timestamp,
    });
    if let (Some(op_key), Some(obj)) = (operator_key, canonical.as_object_mut()) {
        obj.insert(
            SIGNER_KEY_ID_KEY.to_string(),
            serde_json::json!(op_key.signer_key_id()),
        );
        obj.insert(
            "signer_pubkey_b64".to_string(),
            serde_json::json!(op_key.pubkey_b64()),
        );
    }
    Ok(serde_json::to_vec(&canonical)?)
}

/// Canonical audit payload for an atomic subtree `swarm.decontaminate` event (`G-13b`/`G-13c`).
///
/// # Errors
///
/// Propagates serialization failures instead of committing an empty hash.
pub fn decontaminate_subtree_audit_payload(
    root_id: &str,
    entries: &[(String, ReleasePlan)],
    released_by: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
    timestamp: &str,
) -> anyhow::Result<Vec<u8>> {
    let released_ids: Vec<&str> = entries.iter().map(|(id, _)| id.as_str()).collect();
    let released_details: Vec<serde_json::Value> = entries
        .iter()
        .map(|(id, plan)| {
            serde_json::json!({
                "memory_id": id,
                "restored_to": plan.target.as_str(),
                (PRIOR_LIFECYCLE_STATE_KEY): plan.prior,
                (CONTAMINATED_FROM_KEY): plan.contaminated_from,
                (STAMPED_AT_KEY): plan.stamped_at,
            })
        })
        .collect();
    let mut canonical = serde_json::json!({
        "action": crate::signed_events::event_types::SWARM_DECONTAMINATE,
        "mode": "subtree",
        "root_id": root_id,
        "released_count": entries.len(),
        "released_ids": released_ids,
        "released": released_details,
        "released_by": released_by,
        "timestamp": timestamp,
    });
    if let (Some(op_key), Some(obj)) = (operator_key, canonical.as_object_mut()) {
        obj.insert(
            SIGNER_KEY_ID_KEY.to_string(),
            serde_json::json!(op_key.signer_key_id()),
        );
        obj.insert(
            "signer_pubkey_b64".to_string(),
            serde_json::json!(op_key.pubkey_b64()),
        );
    }
    Ok(serde_json::to_vec(&canonical)?)
}

const MAX_JSON_WALK_DEPTH: usize = 64;

#[inline]
fn is_id_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn str_references_any_id(text: &str, targets: &HashSet<&str>) -> bool {
    if text.is_empty() || targets.is_empty() {
        return false;
    }
    if targets.contains(text) {
        return true;
    }
    for token in text.split(|c: char| !is_id_token_char(c)) {
        if !token.is_empty() && targets.contains(token) {
            return true;
        }
    }
    for token in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '=' | '/' | '\\'
            )
    }) {
        if !token.is_empty() && targets.contains(token) {
            return true;
        }
    }
    false
}

fn json_blob_references_any_id(raw_json: &str, targets: &HashSet<&str>) -> bool {
    if raw_json.is_empty() || targets.is_empty() {
        return false;
    }
    let Ok(root) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return str_references_any_id(raw_json, targets);
    };
    let mut stack: Vec<(&serde_json::Value, usize)> = vec![(&root, 0)];
    while let Some((val, depth)) = stack.pop() {
        if depth > MAX_JSON_WALK_DEPTH {
            continue;
        }
        match val {
            serde_json::Value::String(s) => {
                if str_references_any_id(s, targets) {
                    return true;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    if str_references_any_id(k, targets) {
                        return true;
                    }
                    stack.push((v, depth + 1));
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
    }
    false
}

/// Return `true` when a routine's `template`, `parameters`, or `metadata`
/// references any memory id in `contaminated_ids` (`G-17`).
#[must_use]
pub fn routine_references_any_memory(
    template: &str,
    parameters: &str,
    metadata: &str,
    contaminated_ids: &HashSet<&str>,
) -> bool {
    if contaminated_ids.is_empty() {
        return false;
    }
    json_blob_references_any_id(template, contaminated_ids)
        || json_blob_references_any_id(parameters, contaminated_ids)
        || json_blob_references_any_id(metadata, contaminated_ids)
}

/// Fleet-watchable WARN for a single-row operator decontaminate (#3266 R2.5).
pub fn warn_released(id: &str, agent_id: &str, target: LifecycleState) {
    tracing::warn!(
        target: QUARANTINE_TRACE_TARGET,
        memory_id = %id,
        operator = %agent_id,
        restored_to = %target.as_str(),
        "decontaminate.operator_release: an operator RELEASED a contaminated memory \
         (metadata.contamination removed; a swarm.decontaminate signed-chain row was \
         appended in the same transaction) (#3266 item 3 R2.5)"
    );
}

/// Fleet-watchable WARN for an atomic subtree operator decontaminate (`G-13b`).
pub fn warn_subtree_released(
    root_id: &str,
    agent_id: &str,
    released_count: usize,
    signer_key_id: &str,
    attest_level: &str,
) {
    tracing::warn!(
        target: QUARANTINE_TRACE_TARGET,
        root_id = %root_id,
        operator = %agent_id,
        released_count = released_count,
        signer_key_id = %signer_key_id,
        attest_level = %attest_level,
        "decontaminate.operator_release_subtree: an operator RELEASED a contaminated \
         subtree atomically (metadata.contamination removed; one swarm.decontaminate \
         signed-chain row was appended in the same transaction) (#10646 G-13b)"
    );
}

/// The ONE structured WARN for rows a non-admin auto-stamp left untouched:
/// a COUNT only — never ids or content, which the caller cannot see.
pub fn warn_skipped_unauthorized(root_id: &str, skipped: usize) {
    if skipped > 0 {
        tracing::warn!(
            target: crate::models::layer_consts::INVALIDATION_TRACE_TARGET,
            invalidated_id = %root_id,
            skipped_unauthorized = skipped,
            "contaminated auto-stamp left rows outside the caller's authority untouched; \
             cross-owner containment is the admin swarm_rewind route"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_helpers_clone_json_walk_and_warn_emitters() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let key = OperatorDecontaminateKey::from_signing_key(sk);
        #[cfg(feature = "sal")]
        {
            let cloned = key.clone_for_blocking();
            assert_eq!(cloned.fingerprint(), key.fingerprint());
        }
        assert!(format!("{key:?}").contains(&key.signer_key_id()));

        // Exercise Null, Bool, Number, Array, Object leaves in json_blob_references_any_id.
        let targets: HashSet<&str> = ["mem-contaminated"].into_iter().collect();
        assert!(!routine_references_any_memory(
            r#"{"n":null,"b":true,"num":42,"arr":[1,false,null]}"#,
            r#"[]"#,
            r#"{}"#,
            &targets
        ));
        assert!(routine_references_any_memory(
            r#"{"arr":[null,{"k":"mem-contaminated"}]}"#,
            r#"[]"#,
            r#"{}"#,
            &targets
        ));

        // Exercise structured audit warning emitters.
        warn_released("mem-1", "ai:op", LifecycleState::Open);
        warn_subtree_released("mem-root", "ai:op", 3, &key.signer_key_id(), "operator");
        warn_skipped_unauthorized("mem-root", 2);
        warn_skipped_unauthorized("mem-root", 0);
    }
}

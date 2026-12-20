// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Backend-agnostic quarantine, decontamination, and auto-contamination DTOs
//! (`ai-memory-sal` L3 leaf).
//!
//! Zero `rusqlite`/`sqlx` dependencies and zero `crate::cli` / upward imports;
//! `OperatorDecontaminateKey::load_from_path` remains in
//! `crate::storage::decontaminate` so `store -> cli` is never introduced.

use std::collections::BTreeMap;

use base64::Engine as _;
use sha2::{Digest, Sha256};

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
pub(crate) const SIGNER_KEY_ID_KEY: &str = "signer_key_id";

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
    pub(crate) fn clone_for_blocking(&self) -> Self {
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

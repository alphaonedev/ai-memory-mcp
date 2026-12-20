// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9192 — federation nonce claim key construction and SQLite claim helper.
//!
//! Private leaf submodule backing `crate::identity::replay`.

use sha2::{Digest, Sha256};

/// #9192 item 6 — the largest `X-Memory-Nonce` (or per-op transition nonce,
/// base64) a receiver accepts. Outbound peers send a hyphenated UUID (36 bytes)
/// and a transition nonce is 16-32 random bytes (24-44 base64 bytes); 256 is
/// several times the largest legitimate form and keeps a hostile peer from
/// making the receiver hash and store an arbitrarily large header. An oversize
/// nonce is refused with 401 BEFORE any claim, so it adds no row.
pub const FEDERATION_NONCE_MAX_BYTES: usize = 256;

/// #9192 item 1 — domain separator of the fingerprint of a verifying key.
const NONCE_KEY_DOMAIN: &[u8] = b"ai-memory/federation-nonce-key/v1\0";

/// #9192 item 1 — domain separator of the namespace of a nonce whose request
/// was NOT signature-verified (permissive `AI_MEMORY_FED_REQUIRE_SIG=0`). It
/// cannot collide with a key namespace (different domain, same hash).
const NONCE_UNVERIFIED_PEER_DOMAIN: &[u8] = b"ai-memory/federation-nonce-unverified-peer/v1\0";

/// #9192 — the read-only lookup in the legacy v51 `federation_nonce_cache`
/// table: a nonce a pre-v103 receiver accepted is still a replay. That table
/// is never written, pruned or deleted from any more.
const SQL_LEGACY_NONCE_LOOKUP: &str =
    "SELECT 1 FROM federation_nonce_cache WHERE peer_id = ?1 AND fingerprint = ?2";

/// #9192 — the one statement that decides a sqlite claim (PK is the arbiter).
const SQL_CLAIM_NONCE: &str = "INSERT INTO federation_nonce_claims \
     (key_fp, nonce_fp, accepted_at) VALUES (?1, ?2, ?3) \
     ON CONFLICT (key_fp, nonce_fp) DO NOTHING";

/// #9192 — why a nonce cannot be turned into a claim key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceKeyError {
    /// The nonce is empty.
    NonceEmpty,
    /// The nonce is longer than [`FEDERATION_NONCE_MAX_BYTES`].
    NonceTooLong {
        /// The refused nonce length in bytes.
        len: usize,
    },
    /// The peer id does not fit the length prefix (over 4 GiB).
    PeerIdTooLong,
}

impl std::fmt::Display for NonceKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonceEmpty => f.write_str("federation nonce is empty"),
            Self::NonceTooLong { len } => write!(
                f,
                "federation nonce is {len} bytes, over the {FEDERATION_NONCE_MAX_BYTES}-byte bound"
            ),
            Self::PeerIdTooLong => f.write_str("federation peer id does not fit a u32 length"),
        }
    }
}

impl std::error::Error for NonceKeyError {}

/// Hash `bytes` behind its big-endian `u32` length (PERF-07: checked).
fn update_length_prefixed(hasher: &mut Sha256, bytes: &[u8]) -> Option<()> {
    let len = u32::try_from(bytes.len()).ok()?;
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
    Some(())
}

/// Refuse an empty or oversize nonce before anything hashes or stores it.
///
/// # Errors
/// [`NonceKeyError::NonceEmpty`] or [`NonceKeyError::NonceTooLong`].
pub fn check_nonce_len(nonce: &str) -> Result<(), NonceKeyError> {
    match nonce.len() {
        0 => Err(NonceKeyError::NonceEmpty),
        len if len > FEDERATION_NONCE_MAX_BYTES => Err(NonceKeyError::NonceTooLong { len }),
        _ => Ok(()),
    }
}

/// #9192 item 1 — the identity of one nonce claim: the namespace (`key_fp`, the
/// fingerprint of the key that verified the request), the nonce (`nonce_fp`),
/// and the v51 legacy fingerprint looked up read-only.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NonceClaimKey {
    key_fp: [u8; 32],
    nonce_fp: [u8; 32],
    legacy_peer_id: String,
    legacy_fp: [u8; 32],
}

impl NonceClaimKey {
    /// The claim key of `nonce` on a request whose signature VERIFIED against
    /// `verifying_key` (the raw 32 Ed25519 public-key bytes). The namespace is
    /// the key, so push and GET share it, and removing then re-adding the peer
    /// with the same key keeps every earlier nonce refused. `peer_id` only
    /// selects the legacy v51 rows.
    ///
    /// # Errors
    /// See [`check_nonce_len`]; [`NonceKeyError::PeerIdTooLong`].
    pub fn for_verifying_key(
        verifying_key: &[u8; 32],
        peer_id: &str,
        nonce: &str,
    ) -> Result<Self, NonceKeyError> {
        let mut hasher = Sha256::new();
        hasher.update(NONCE_KEY_DOMAIN);
        hasher.update(verifying_key);
        Self::build(hasher.finalize().into(), peer_id, nonce)
    }

    /// The claim key of `nonce` on a request that was NOT signature-verified
    /// (the permissive posture): the namespace is the asserted peer id, under
    /// its own domain so it can never alias a key namespace.
    ///
    /// # Errors
    /// See [`check_nonce_len`]; [`NonceKeyError::PeerIdTooLong`].
    pub fn for_unverified_peer(peer_id: &str, nonce: &str) -> Result<Self, NonceKeyError> {
        let mut hasher = Sha256::new();
        hasher.update(NONCE_UNVERIFIED_PEER_DOMAIN);
        update_length_prefixed(&mut hasher, peer_id.as_bytes())
            .ok_or(NonceKeyError::PeerIdTooLong)?;
        Self::build(hasher.finalize().into(), peer_id, nonce)
    }

    fn build(key_fp: [u8; 32], peer_id: &str, nonce: &str) -> Result<Self, NonceKeyError> {
        check_nonce_len(nonce)?;
        let mut hasher = Sha256::new();
        update_length_prefixed(&mut hasher, nonce.as_bytes())
            .ok_or(NonceKeyError::NonceTooLong { len: nonce.len() })?;
        let legacy_fp = legacy_fingerprint(peer_id, nonce).ok_or(NonceKeyError::PeerIdTooLong)?;
        Ok(Self {
            key_fp,
            nonce_fp: hasher.finalize().into(),
            legacy_peer_id: peer_id.to_string(),
            legacy_fp,
        })
    }

    /// The namespace fingerprint (`federation_nonce_claims.key_fp`).
    #[must_use]
    pub fn key_fp(&self) -> &[u8; 32] {
        &self.key_fp
    }

    /// The nonce fingerprint (`federation_nonce_claims.nonce_fp`).
    #[must_use]
    pub fn nonce_fp(&self) -> &[u8; 32] {
        &self.nonce_fp
    }

    /// The peer id the legacy v51 lookup is scoped to.
    #[must_use]
    pub fn legacy_peer_id(&self) -> &str {
        &self.legacy_peer_id
    }

    /// The legacy v51 `federation_nonce_cache.fingerprint`.
    #[must_use]
    pub fn legacy_fingerprint(&self) -> &[u8; 32] {
        &self.legacy_fp
    }
}

/// The v51 fingerprint: `SHA-256(u32 BE len(peer) || peer || u32 BE len(nonce) || nonce)`.
/// Kept byte-identical so the read-only legacy lookup finds pre-v103 rows.
fn legacy_fingerprint(peer_id: &str, nonce: &str) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    update_length_prefixed(&mut hasher, peer_id.as_bytes())?;
    update_length_prefixed(&mut hasher, nonce.as_bytes())?;
    Some(hasher.finalize().into())
}

/// #9192 item 2 — what the claims store answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceClaim {
    /// This call inserted the row: the nonce was never accepted before.
    Claimed,
    /// The row (or a legacy v51 row) already exists: a replay.
    AlreadyClaimed,
}

/// #9192 — the sqlite claim: the read-only legacy lookup, then the one
/// deciding `INSERT ... ON CONFLICT DO NOTHING` (one row = claimed). Shared by
/// the daemon's own connection and [`crate::store::MemoryStore::federation_nonce_claim`]
/// on the sqlite adapter, so the backend has one decision path.
///
/// # Errors
/// Propagates the `rusqlite` error; the caller maps it to
/// `ReplayDecision::Unavailable` (503), never to a decision.
pub(crate) fn claim_nonce_sqlite(
    conn: &rusqlite::Connection,
    key: &NonceClaimKey,
) -> rusqlite::Result<NonceClaim> {
    use rusqlite::OptionalExtension as _;
    let legacy: Option<i64> = conn
        .query_row(
            SQL_LEGACY_NONCE_LOOKUP,
            rusqlite::params![key.legacy_peer_id, key.legacy_fp.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    if legacy.is_some() {
        return Ok(NonceClaim::AlreadyClaimed);
    }
    let inserted = conn.execute(
        SQL_CLAIM_NONCE,
        rusqlite::params![
            key.key_fp.as_slice(),
            key.nonce_fp.as_slice(),
            chrono::Utc::now().timestamp()
        ],
    )?;
    Ok(if inserted == 1 {
        NonceClaim::Claimed
    } else {
        NonceClaim::AlreadyClaimed
    })
}

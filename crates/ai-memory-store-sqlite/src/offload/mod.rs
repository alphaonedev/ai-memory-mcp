// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 QW-3 — context-offload substrate primitive.
//!
//! Substrate plumbing for the offload+deref pattern absorbed from
//! the System Y comparison (2026-05-15). The FULL pattern (Mermaid
//! canvas, auto-cadence, node_id integration) targets v0.8.0; this
//! module ships the substrate so v0.8.0 has plumbing to call.
//!
//! # Pipeline
//!
//! - SHA-256 over the original bytes (decompressed) is the integrity
//!   commitment.
//! - `ref_id` format: `ofl_<base32-of-sha256-first-8-bytes>`. 13 chars
//!   of payload after the `ofl_` prefix — short enough to keep in an
//!   agent's working window, long enough that a 40-bit prefix
//!   collision is vanishingly rare for typical fleet scales.
//! - Body compressed with zstd level 3 — matches `memory_transcripts`
//!   (the existing sidechain transcripts pipeline) for cross-codebase
//!   parity.
//! - Ed25519 signature is over the canonical bundle
//!   `{ ref_id, content_sha256, stored_at, namespace }` encoded as
//!   deterministic CBOR (RFC 8949 §4.2.1). Same encoder family as
//!   `identity::sign::canonical_cbor` (the H2 link signer).
//! - A sibling row lands in `signed_events` with `event_type =
//!   context_offloaded` or `context_dereferenced`, binding the
//!   substrate write into the H5 audit chain.
//!
//! # Tamper handling
//!
//! `deref` recomputes the SHA-256 of the freshly-decompressed bytes
//! and refuses with `OffloadError::IntegrityFailed` when it disagrees
//! with the stored `content_sha256`. The signature is verified against
//! the storing agent's public key when that key is provided to the
//! offloader at construction; absent the key, the integrity check
//! alone is the load-bearing tamper guard.
//!
//! # Out of scope (v0.7.0)
//!
//! - Mermaid canvas integration (v0.8.0).
//! - Auto-cadence trigger from the recall pipeline (v0.8.0).
//! - `node_id` cross-link into the `memories` table (v0.8.0).

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signer;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::identity::keypair::AgentKeypair;
use crate::signed_events::{SignedEvent, append_signed_event_no_tx, payload_hash};
use crate::storage::connection::WriteTxn;

/// Default zstd compression level — matches the sidechain transcripts
/// pipeline (`transcripts::storage::ZSTD_LEVEL`).
const ZSTD_LEVEL: i32 = 3;

/// Hard cap on the decompressed size of a single offloaded blob. Same
/// 16 MiB ceiling the transcripts module enforces — defends against
/// pathological zstd bombs landing through `deref`. v0.8.0 may raise
/// this for the Mermaid-canvas use case after threat-modelling.
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Default per-blob byte limit when no namespace policy override is set.
/// 1 MiB — System Y's offload primitive uses ~256 KB chunks; 1 MiB
/// gives headroom for batched tool outputs without crossing the
/// hostile-bomb threshold above.
pub const DEFAULT_MAX_OFFLOAD_BLOB_BYTES: u32 = 1_048_576;

/// RFC 4648 base32 alphabet (without padding). Used to encode the
/// 8-byte prefix of the content's SHA-256 into a 13-char `ref_id`
/// body. Avoids pulling a one-trick crate (no `base32` / `data-
/// encoding` is currently in the dependency tree).
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `ref_id` prefix — `ofl_` keeps the offload class identifiable in
/// audit logs, recall queries, and operator dashboards. Pairs the
/// `mem-` / `lnk-` ergonomic convention used elsewhere in the
/// substrate.
const REF_ID_PREFIX: &str = "ofl_";

/// Outcome of [`ContextOffloader::offload`]. Callers persist
/// `ref_id` and discard the content payload — that is the whole
/// point of offload+deref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffloadResult {
    pub ref_id: String,
    pub content_sha256: String,
    pub stored_at: i64,
}

/// Outcome of [`ContextOffloader::deref`]. Returns the original
/// (decompressed) content alongside the metadata that committed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerefResult {
    pub content: String,
    pub stored_at: i64,
    pub sha256: String,
}

/// Domain errors callers may want to discriminate on (size limits,
/// integrity failures, signature mismatches). All other failure modes
/// bubble through `anyhow::Error`. `Display` and `std::error::Error`
/// are implemented by hand to avoid pulling the optional `thiserror`
/// crate into the default feature set.
pub use crate::errors::governance_refusal::OffloadError;

/// Domain separation tag for v2 canonical offload signing bundles (`S3-NHI-P1-4`).
pub const OFFLOAD_PAYLOAD_V2_DST: &str = "ai-memory/context-offload/v2";

/// Finite default TTL applied when a caller omits `ttl_seconds` (`S3-NHI-P1-4`):
/// 7 days, sourced from [`crate::SECS_PER_DAY`] so blobs cannot accumulate
/// forever without an explicit retention override.
#[allow(clippy::cast_sign_loss)]
pub const DEFAULT_OFFLOAD_TTL_SECONDS: u64 = 7 * (crate::SECS_PER_DAY as u64);

/// Default age ceiling for orphan GC of legacy `ttl_seconds IS NULL` blobs
/// (`S3-NHI-P1-4`): 30 days.
pub const DEFAULT_ORPHAN_MAX_AGE_SECONDS: i64 = 30 * crate::SECS_PER_DAY;

/// Static configuration consumed by [`ContextOffloader`].
#[derive(Debug, Clone)]
pub struct OffloadConfig {
    /// Hard ceiling on the decompressed content length (bytes).
    /// Callers can shrink this below [`DEFAULT_MAX_OFFLOAD_BLOB_BYTES`]
    /// per namespace via the `max_offload_blob_bytes` policy knob in
    /// v0.8.0 (substrate-only in v0.7.0).
    pub max_offload_blob_bytes: u32,
    /// Default TTL applied when the caller passes `ttl_seconds = None`.
    /// Defaults to [`Some(DEFAULT_OFFLOAD_TTL_SECONDS)`] (7 days) so offloaded
    /// blobs always carry a finite retention horizon unless a caller
    /// explicitly overrides `OffloadConfig`.
    pub default_offload_ttl_seconds: Option<u64>,
}

impl Default for OffloadConfig {
    fn default() -> Self {
        Self {
            max_offload_blob_bytes: DEFAULT_MAX_OFFLOAD_BLOB_BYTES,
            default_offload_ttl_seconds: Some(DEFAULT_OFFLOAD_TTL_SECONDS),
        }
    }
}

/// Substrate-level engine for offload+deref. Composed from the
/// caller's keypair, the existing SQLite connection, and the
/// `OffloadConfig` defaults.
pub struct ContextOffloader<'a> {
    conn: &'a Connection,
    signer: Option<&'a AgentKeypair>,
    config: OffloadConfig,
}

impl<'a> ContextOffloader<'a> {
    /// Construct a new offloader. Pass `signer = None` for read-only
    /// `deref` workflows.
    #[must_use]
    pub fn new(
        conn: &'a Connection,
        signer: Option<&'a AgentKeypair>,
        config: OffloadConfig,
    ) -> Self {
        Self {
            conn,
            signer,
            config,
        }
    }

    /// Offload `content` and return the `ref_id` callers persist in
    /// place of the full payload.
    ///
    /// # Errors
    ///
    /// - [`OffloadError::SizeLimitExceeded`] when `content` is larger
    ///   than the configured per-blob ceiling.
    /// - `anyhow::Error` for zstd / SQLite / signing failures.
    pub fn offload(
        &self,
        content: &str,
        namespace: &str,
        ttl_seconds: Option<u64>,
        agent_id: &str,
    ) -> Result<OffloadResult> {
        // #10830 (`S3-NHI-P1-4`) — record-stop fence before any write or
        // compression work so a frozen substrate refuses offload writes.
        crate::storage::record_stop::gate_storage_conn(self.conn)?;

        let limit = self.config.max_offload_blob_bytes as usize;
        if content.len() > limit {
            return Err(anyhow!(OffloadError::SizeLimitExceeded {
                actual: content.len(),
                limit,
            }));
        }
        // STD2-P1-6 (#10830) — screen offloaded content for credentials
        // (refuse under Refuse mode, mask in place before hashing/compressing
        // under Redact mode, no-op under Off mode). Runs after size cap so
        // oversized payloads cannot trigger unbounded scanning.
        let mut screened_content = content.to_string();
        ai_memory_core::validate::screen::screen_text_field_for_caller(&mut screened_content)
            .map_err(|r| anyhow!("{r}"))?;
        let content = screened_content.as_str();
        // SHA-256 of the original bytes — the integrity commitment.
        let sha = sha256_hex(content.as_bytes());
        let ref_id = ref_id_from_sha(&sha);
        let stored_at = now_unix_seconds();
        let effective_ttl = ttl_seconds.or(self.config.default_offload_ttl_seconds);
        let ttl_param: Option<i64> = effective_ttl.and_then(|n| i64::try_from(n).ok());
        // Compress AFTER the integrity hash is taken — the stored
        // sha256 commits to the ORIGINAL bytes so a future codec
        // upgrade can decode legacy rows without breaking the
        // integrity check.
        let blob = zstd_compress(content.as_bytes()).context("zstd compression failed")?;

        // Canonical v2 signing bundle (`S3-NHI-P1-4`): deterministic
        // length-first CBOR with `_dst = "ai-memory/context-offload/v2"`
        // covering `agent_id` and `ttl_seconds` in addition to the blob
        // integrity fields.
        let stored_at_signed: i64 = stored_at;
        let payload_v2 = canonical_payload_v2(
            &ref_id,
            &sha,
            stored_at_signed,
            namespace,
            agent_id,
            ttl_param,
        )?;
        let signature_b64 = if let Some(keypair) = self.signer {
            let signing = keypair.private.as_ref().with_context(|| {
                format!(
                    "AgentKeypair for {} has no private key — cannot sign offload",
                    keypair.agent_id
                )
            })?;
            URL_SAFE_NO_PAD.encode(signing.sign(&payload_v2).to_bytes())
        } else {
            String::new()
        };

        // #10830 (`S3-NHI-P1-4`) — atomic write + audit inside ONE `WriteTxn`
        // keyed by composite PK `(agent_id, namespace, ref_id)` so one agent
        // cannot overwrite/hijack another agent's blob for identical content.
        let write_txn = WriteTxn::begin(self.conn)?;
        let tx_result = (|| -> Result<()> {
            self.conn
                .execute(
                    "INSERT INTO offloaded_blobs (
                        ref_id, namespace, content_zstd, content_sha256,
                        stored_at, ttl_seconds, agent_id, signature_b64
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(agent_id, namespace, ref_id) DO UPDATE SET
                        content_zstd = excluded.content_zstd,
                        content_sha256 = excluded.content_sha256,
                        stored_at = excluded.stored_at,
                        ttl_seconds = excluded.ttl_seconds,
                        signature_b64 = excluded.signature_b64",
                    params![
                        ref_id,
                        namespace,
                        blob,
                        sha,
                        stored_at,
                        ttl_param,
                        agent_id,
                        signature_b64,
                    ],
                )
                .context("INSERT into offloaded_blobs failed")?;

            append_audit_row_in_tx(
                self.conn,
                agent_id,
                crate::signed_events::event_types::CONTEXT_OFFLOADED,
                &payload_v2,
                &signature_b64,
            )?;
            Ok(())
        })();
        match tx_result {
            Ok(()) => write_txn.commit()?,
            Err(e) => {
                write_txn.rollback();
                return Err(e);
            }
        }

        Ok(OffloadResult {
            ref_id,
            content_sha256: sha,
            stored_at: stored_at_signed,
        })
    }

    /// Dereference a `ref_id` and return the original content.
    ///
    /// # IDOR (SEC-4, Cluster D, issue #767)
    ///
    /// `caller_agent_id` is the **authenticated** identity of the
    /// caller (resolved via [`crate::identity::resolve_agent_id`]
    /// upstream). The stored row's `agent_id` is consulted as the
    /// owner of the blob; when the caller is not the owner, this
    /// function returns [`OffloadError::NotFound`] (leak-resistant
    /// — does NOT reveal the blob exists). A future K9 cross-agent
    /// grant check can layer on top of this; pass `None` to BYPASS
    /// the ownership gate. In production the only `None` caller is the
    /// operator CLI (`ai-memory deref`, the trusted direct-ops path); the
    /// TTL sweep never calls this function. `None` bypasses OWNERSHIP
    /// only — the #3392 retention refusal below applies to every caller.
    ///
    /// # Errors
    ///
    /// - [`OffloadError::NotFound`] when `ref_id` has no row OR
    ///   when the caller is not the stored owner (leak-resistant).
    /// - [`OffloadError::IntegrityFailed`] when the decompressed
    ///   content's SHA-256 disagrees with the stored hash (tamper).
    /// - [`OffloadError::SignatureFailed`] when a signer was provided
    ///   and the stored Ed25519 signature fails to verify.
    pub fn deref(&self, ref_id: &str, caller_agent_id: Option<&str>) -> Result<DerefResult> {
        // #3392 + #10830 (`S3-NHI-P1-4`) — read `ttl_seconds` and scope lookup
        // by `(agent_id, ref_id)` when `caller_agent_id` is `Some` so two
        // agents offloading identical content never collide or hijack each
        // other's rows under the `(agent_id, namespace, ref_id)` composite PK.
        let row: Option<(Vec<u8>, String, i64, Option<i64>, String, String, String)> =
            if let Some(caller) = caller_agent_id {
                self.conn
                    .query_row(
                        "SELECT content_zstd, content_sha256, stored_at, ttl_seconds, namespace,
                                agent_id, signature_b64
                         FROM offloaded_blobs
                         WHERE ref_id = ?1 AND agent_id = ?2
                         ORDER BY stored_at DESC
                         LIMIT 1",
                        params![ref_id, caller],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                                r.get(6)?,
                            ))
                        },
                    )
                    .optional()
                    .context("SELECT offloaded_blobs failed")?
            } else {
                self.conn
                    .query_row(
                        "SELECT content_zstd, content_sha256, stored_at, ttl_seconds, namespace,
                                agent_id, signature_b64
                         FROM offloaded_blobs
                         WHERE ref_id = ?1
                         ORDER BY stored_at DESC
                         LIMIT 1",
                        params![ref_id],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get(5)?,
                                r.get(6)?,
                            ))
                        },
                    )
                    .optional()
                    .context("SELECT offloaded_blobs failed")?
            };

        let (blob, stored_sha, stored_at, ttl_seconds, namespace, agent_id, signature_b64) = row
            .ok_or_else(|| {
                anyhow!(OffloadError::NotFound {
                    ref_id: ref_id.to_string(),
                })
            })?;

        if let Some(ttl) = ttl_seconds
            && stored_at.saturating_add(ttl) <= now_unix_seconds()
        {
            return Err(anyhow!(OffloadError::NotFound {
                ref_id: ref_id.to_string(),
            }));
        }

        if let Some(caller) = caller_agent_id
            && caller != agent_id
        {
            tracing::info!(
                ref_id = %ref_id,
                caller = %caller,
                "SEC-4: handle_deref ownership mismatch — surfacing NotFound (leak-resistant)"
            );
            return Err(anyhow!(OffloadError::NotFound {
                ref_id: ref_id.to_string(),
            }));
        }

        let payload_v2 = canonical_payload_v2(
            ref_id,
            &stored_sha,
            stored_at,
            &namespace,
            &agent_id,
            ttl_seconds,
        )?;

        // #10830 (`S3-NHI-P1-4`) — when a signer is configured, FAIL CLOSED on
        // an empty `signature_b64` instead of silently skipping verification.
        // Verify strictly (`verify_strict_with_any_key`) over v2 first, then
        // legacy v1 only for pre-v1.0.5 blobs signed before `_dst` v2 existed.
        if let Some(keypair) = self.signer {
            if signature_b64.is_empty() {
                return Err(anyhow!(OffloadError::SignatureFailed {
                    ref_id: ref_id.to_string(),
                }));
            }
            let sig_bytes = URL_SAFE_NO_PAD
                .decode(signature_b64.as_bytes())
                .map_err(|_| OffloadError::SignatureFailed {
                    ref_id: ref_id.to_string(),
                })?;
            let mut candidates = crate::storage::lookup_verifying_keys_at_sqlite(
                self.conn,
                &agent_id,
                Some(stored_at),
            )
            .context("resolve verifying keys for offload deref")?;
            let signer_revoked = crate::storage::is_verifying_key_revoked_sqlite(
                self.conn,
                &agent_id,
                &keypair.public,
            )
            .context("check revocation status for offload signer key")?;
            if keypair.agent_id == agent_id
                && !signer_revoked
                && !candidates
                    .iter()
                    .any(|k| k.to_bytes() == keypair.public.to_bytes())
            {
                candidates.insert(0, keypair.public);
            }
            let v2_ok = crate::identity::verify::verify_strict_with_any_key(
                &candidates,
                &payload_v2,
                &sig_bytes,
            )
            .is_some();
            let v1_ok = if v2_ok {
                true
            } else {
                let payload_v1 = canonical_payload(ref_id, &stored_sha, stored_at, &namespace)?;
                crate::identity::verify::verify_strict_with_any_key(
                    &candidates,
                    &payload_v1,
                    &sig_bytes,
                )
                .is_some()
            };
            if !v1_ok {
                return Err(anyhow!(OffloadError::SignatureFailed {
                    ref_id: ref_id.to_string(),
                }));
            }
        }

        let bytes = zstd_decompress(&blob).context("zstd decompression failed")?;
        let content = String::from_utf8(bytes).map_err(|_| OffloadError::IntegrityFailed {
            ref_id: ref_id.to_string(),
        })?;
        let recomputed = sha256_hex(content.as_bytes());
        if recomputed != stored_sha {
            return Err(anyhow!(OffloadError::IntegrityFailed {
                ref_id: ref_id.to_string(),
            }));
        }

        // Read-only `deref()` stays available under `record_stop` (matching
        // `skill_get.rs`), while still failing closed on audit-append errors
        // whenever the record plane is live.
        if crate::storage::record_stop::gate_storage_conn(self.conn).is_ok() {
            let write_txn = WriteTxn::begin(self.conn)?;
            let audit_res = append_audit_row_in_tx(
                self.conn,
                &agent_id,
                crate::signed_events::event_types::CONTEXT_DEREFERENCED,
                &payload_v2,
                &signature_b64,
            );
            match audit_res {
                Ok(()) => write_txn.commit()?,
                Err(e) => {
                    write_txn.rollback();
                    return Err(e);
                }
            }
        }

        Ok(DerefResult {
            content,
            stored_at,
            sha256: stored_sha,
        })
    }
}

/// SHA-256 hex-string helper.
fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    bytes_to_hex(&hasher.finalize())
}

/// Lower-case hex encoding of an arbitrary byte slice. Hand-rolled to
/// avoid a `hex` crate dep.
fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

/// RFC 4648 base32 (no padding) of `bytes`. Matches the alphabet used
/// in standard CLI output for short identifiers.
fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

/// `ofl_<base32-of-sha256-first-8-bytes>`. Pure function of the
/// hex-encoded SHA so callers can reconstruct the id offline.
fn ref_id_from_sha(sha_hex: &str) -> String {
    // First 8 bytes = first 16 hex chars.
    let mut first_8 = [0u8; 8];
    for (i, byte) in first_8.iter_mut().enumerate() {
        let hi = hex_nibble(sha_hex.as_bytes()[i * 2]);
        let lo = hex_nibble(sha_hex.as_bytes()[i * 2 + 1]);
        *byte = (hi << 4) | lo;
    }
    format!("{REF_ID_PREFIX}{}", base32_encode(&first_8))
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

/// Legacy v1 CBOR over `{ ref_id, content_sha256, stored_at, namespace }`
/// retained strictly for backward verification of pre-v1.0.5 offloaded rows.
pub(crate) fn canonical_payload(
    ref_id: &str,
    content_sha256: &str,
    stored_at: i64,
    namespace: &str,
) -> Result<Vec<u8>> {
    let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
    map.insert(
        crate::models::field_names::CONTENT_SHA256,
        ciborium::Value::Text(content_sha256.to_string()),
    );
    map.insert("namespace", ciborium::Value::Text(namespace.to_string()));
    map.insert("ref_id", ciborium::Value::Text(ref_id.to_string()));
    map.insert("stored_at", ciborium::Value::Integer(stored_at.into()));
    let value = ciborium::Value::Map(
        map.into_iter()
            .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
            .collect(),
    );
    let mut buf = Vec::new();
    ciborium::into_writer(&value, &mut buf).context("encode canonical offload payload")?;
    Ok(buf)
}

/// #10830 (`S3-NHI-P1-4`) — RFC 8949 §4.2.1 length-first deterministic CBOR
/// v2 signing bundle covering `_dst`, `ref_id`, `agent_id`, `namespace`,
/// `stored_at`, `ttl_seconds`, and `content_sha256`.
pub fn canonical_payload_v2(
    ref_id: &str,
    content_sha256: &str,
    stored_at: i64,
    namespace: &str,
    agent_id: &str,
    ttl_seconds: Option<i64>,
) -> Result<Vec<u8>> {
    // RFC 8949 §4.2.1 canonical map key order: shortest UTF-8 byte length first,
    // then lexicographical byte order:
    //   "_dst" (4), "ref_id" (6), "agent_id" (8), "namespace" (9),
    //   "stored_at" (9), "ttl_seconds" (11), "content_sha256" (14).
    let ttl_val = match ttl_seconds {
        Some(ttl) => ciborium::Value::Integer(ttl.into()),
        None => ciborium::Value::Null,
    };
    let entries: [(&str, ciborium::Value); 7] = [
        (
            "_dst",
            ciborium::Value::Text(OFFLOAD_PAYLOAD_V2_DST.to_string()),
        ),
        ("ref_id", ciborium::Value::Text(ref_id.to_string())),
        ("agent_id", ciborium::Value::Text(agent_id.to_string())),
        ("namespace", ciborium::Value::Text(namespace.to_string())),
        ("stored_at", ciborium::Value::Integer(stored_at.into())),
        ("ttl_seconds", ttl_val),
        (
            crate::models::field_names::CONTENT_SHA256,
            ciborium::Value::Text(content_sha256.to_string()),
        ),
    ];
    let value = ciborium::Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
            .collect(),
    );
    let mut buf = Vec::new();
    ciborium::into_writer(&value, &mut buf).context("encode canonical offload v2 payload")?;
    Ok(buf)
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn zstd_compress(input: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write;
    let mut out = Vec::with_capacity(input.len() / 4 + 64);
    {
        let mut encoder = zstd::stream::write::Encoder::new(&mut out, ZSTD_LEVEL)?;
        encoder.write_all(input)?;
        encoder.finish()?;
    }
    Ok(out)
}

fn zstd_decompress(input: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    let init_cap = std::cmp::min(input.len() * 4, MAX_DECOMPRESSED_BYTES);
    let mut out = Vec::with_capacity(init_cap);
    let mut decoder = zstd::stream::read::Decoder::new(input)?;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = decoder.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_DECOMPRESSED_BYTES {
            return Err(anyhow!(
                "offloaded blob decompression exceeded {MAX_DECOMPRESSED_BYTES} byte cap"
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Atomic in-tx audit-row helper (`S3-NHI-P1-4`). Runs inside the caller's
/// `WriteTxn` via `append_signed_event_no_tx` and defers its off-table audit
/// anchor until `COMMIT`, so a failed audit append rolls back the blob write.
fn append_audit_row_in_tx(
    conn: &Connection,
    agent_id: &str,
    event_type: &str,
    payload: &[u8],
    signature_b64: &str,
) -> Result<()> {
    let hash = payload_hash(payload);
    let signature_bytes = if signature_b64.is_empty() {
        None
    } else {
        Some(
            URL_SAFE_NO_PAD
                .decode(signature_b64.as_bytes())
                .context("decode signature_b64 for audit row")?,
        )
    };
    let attest_level = if signature_bytes.is_some() {
        crate::models::AttestLevel::SelfSigned.as_str()
    } else {
        crate::models::AttestLevel::Unsigned.as_str()
    };
    let event = SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.to_string(),
        event_type: event_type.to_string(),
        payload_hash: hash,
        signature: signature_bytes,
        attest_level: attest_level.to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        ..SignedEvent::default()
    };
    let anchor = append_signed_event_no_tx(conn, &event)?;
    crate::storage::escalation_deferral::defer_audit_anchor(conn, anchor);
    Ok(())
}

/// Daily TTL sweep. Removes every blob whose `stored_at +
/// ttl_seconds < now`, keyed by composite PK `(agent_id, namespace, ref_id)`
/// so one agent's expired blob never affects another agent's live row.
pub fn sweep_expired(
    conn: &Connection,
    now_unix: i64,
    max_per_run: usize,
    sleep_between_deletes: std::time::Duration,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let limit_i64 = i64::try_from(max_per_run).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT agent_id, namespace, ref_id FROM offloaded_blobs
             WHERE ttl_seconds IS NOT NULL
               AND (stored_at + ttl_seconds) < ?1
             ORDER BY stored_at ASC
             LIMIT ?2",
        )
        .context("prepare TTL sweep select")?;
    let candidates: Vec<(String, String, String)> = stmt
        .query_map(params![now_unix, limit_i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .context("execute TTL sweep select")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("collect TTL sweep candidates")?;
    drop(stmt);

    let mut deleted = 0usize;
    for (agent_id, namespace, ref_id) in candidates {
        let rows = conn
            .execute(
                "DELETE FROM offloaded_blobs
                 WHERE agent_id = ?1
                   AND namespace = ?2
                   AND ref_id = ?3
                   AND ttl_seconds IS NOT NULL
                   AND (stored_at + ttl_seconds) < ?4",
                params![agent_id, namespace, ref_id, now_unix],
            )
            .with_context(|| format!("DELETE offloaded_blob {ref_id}"))?;
        if rows > 0 {
            deleted += 1;
        }
        if !sleep_between_deletes.is_zero() {
            std::thread::sleep(sleep_between_deletes);
        }
    }
    Ok(deleted)
}

/// #10830 (`S3-NHI-P1-4`) — orphan GC for legacy `ttl_seconds IS NULL` blobs
/// older than `max_orphan_age_secs` that are no longer referenced in any live
/// memory row (`content` or `metadata`). Bounded by `max_per_run`.
///
/// # Errors
/// Bubbles SQLite errors.
pub fn sweep_orphans(
    conn: &Connection,
    now_unix: i64,
    max_orphan_age_secs: i64,
    max_per_run: usize,
    sleep_between_deletes: std::time::Duration,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;

    // Fail safe on encrypted databases: `instr(content, ref_id)` cannot inspect
    // ciphertext envelopes in `memories` or `archived_memories`, so deleting
    // legacy blobs when any encrypted row exists could cause silent data loss.
    let has_encrypted: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM memories WHERE encrypted_envelope IS NOT NULL)
                 OR EXISTS(SELECT 1 FROM archived_memories WHERE encrypted_envelope IS NOT NULL)",
            [],
            |r| r.get::<_, i64>(0).map(|n| n != 0),
        )
        .context("check encrypted_envelope presence before orphan sweep")?;
    if has_encrypted {
        return Ok(0);
    }

    let cutoff = now_unix.saturating_sub(max_orphan_age_secs.max(0));
    let limit_i64 = i64::try_from(max_per_run).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare(
            "SELECT o.agent_id, o.namespace, o.ref_id
             FROM offloaded_blobs o
             WHERE o.ttl_seconds IS NULL
               AND o.stored_at < ?1
               AND NOT EXISTS (
                   SELECT 1 FROM memories m
                   WHERE instr(m.content, o.ref_id) > 0
                      OR instr(m.metadata, o.ref_id) > 0
               )
               AND NOT EXISTS (
                   SELECT 1 FROM archived_memories am
                   WHERE instr(am.content, o.ref_id) > 0
                      OR instr(am.metadata, o.ref_id) > 0
               )
             ORDER BY o.stored_at ASC
             LIMIT ?2",
        )
        .context("prepare orphan sweep select")?;
    let candidates: Vec<(String, String, String)> = stmt
        .query_map(params![cutoff, limit_i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .context("execute orphan sweep select")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("collect orphan sweep candidates")?;
    drop(stmt);

    let mut deleted = 0usize;
    for (agent_id, namespace, ref_id) in candidates {
        // Re-check both `memories` and `archived_memories` inside an atomic
        // `WriteTxn` so a concurrent write referencing `ref_id` between the
        // candidate SELECT and DELETE can never lose its blob (no TOCTOU).
        let write_txn = WriteTxn::begin(conn)?;
        let rows = (|| -> Result<usize> {
            let encrypted_now: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM memories WHERE encrypted_envelope IS NOT NULL)
                         OR EXISTS(SELECT 1 FROM archived_memories WHERE encrypted_envelope IS NOT NULL)",
                    [],
                    |r| r.get::<_, i64>(0).map(|n| n != 0),
                )
                .context("recheck encrypted_envelope before orphan DELETE")?;
            if encrypted_now {
                return Ok(0);
            }
            conn.execute(
                "DELETE FROM offloaded_blobs
                 WHERE agent_id = ?1
                   AND namespace = ?2
                   AND ref_id = ?3
                   AND ttl_seconds IS NULL
                   AND stored_at < ?4
                   AND NOT EXISTS (
                       SELECT 1 FROM memories m
                       WHERE instr(m.content, ?3) > 0
                          OR instr(m.metadata, ?3) > 0
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM archived_memories am
                       WHERE instr(am.content, ?3) > 0
                          OR instr(am.metadata, ?3) > 0
                   )",
                params![agent_id, namespace, ref_id, cutoff],
            )
            .with_context(|| format!("DELETE orphan offloaded_blob {ref_id}"))
        })();
        match rows {
            Ok(n) => {
                write_txn.commit()?;
                if n > 0 {
                    deleted += 1;
                }
            }
            Err(e) => {
                write_txn.rollback();
                return Err(e);
            }
        }
        if !sleep_between_deletes.is_zero() {
            std::thread::sleep(sleep_between_deletes);
        }
    }
    Ok(deleted)
}

#[cfg(test)]
mod offload_tests;

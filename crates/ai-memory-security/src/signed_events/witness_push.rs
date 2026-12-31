// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Off-box scheduled witness push & verification (`#10841`).
//!
//! Packages `ai-memory`'s `signed_events` head-anchor hash + Ed25519 signature
//! into a portable, zero-federation JSONL / webhook record so Tier 1/Tier 2
//! workstations can push signed head anchors off-box and detect silent DB
//! rollback, truncation, history rewrite, or wipe-and-reinit via
//! `ai-memory witness verify`.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::governance::audit::forensic_io::{
    open_for_append_line_aligned, open_forensic_file_for_read,
};
use crate::identity::keypair::AgentKeypair;

/// Wire/format version of [`WitnessPushAnchor`].
pub const WITNESS_PUSH_VERSION: u8 = 1;

/// Domain-separation prefix for Ed25519 signing of [`WitnessPushAnchor`].
pub const WITNESS_PUSH_SIGN_DST: &[u8] = b"ai-memory/witness-push/v1\0";

/// `prev_anchor_hash` of the first anchor in a new off-box witness chain
/// (reuses `governance::audit::CHAIN_HEAD_PREV_HASH`, 64 lowercase zero hex).
pub use crate::governance::audit::CHAIN_HEAD_PREV_HASH as GENESIS_ANCHOR_HASH;

/// Default filename created inside `--sink-dir <DIR>`.
pub const DEFAULT_WITNESS_ANCHOR_FILENAME: &str = "witness-anchors.jsonl";

/// Upper bound on bytes read from a single anchor sink file (prevents
/// unbounded CPU/memory DoS on hostile/corrupt files).
pub const MAX_WITNESS_ANCHOR_SCAN_BYTES: u64 = 16 * 1024 * 1024;

/// Upper bound on anchor records parsed from a single anchor sink file.
pub const MAX_WITNESS_ANCHOR_SCAN_LINES: usize = 65_536;

/// Maximum UTF-8 bytes allowed for `node_id`.
pub const MAX_WITNESS_NODE_ID_BYTES: usize = 256;

/// One signed off-box witness anchor record (`#10841`).
///
/// Chained off-box via `prev_anchor_hash` (SHA-256 hex of the prior anchor's
/// canonical unsigned bytes, or [`GENESIS_ANCHOR_HASH`] for anchor 0) and
/// signed with Ed25519 over `WITNESS_PUSH_SIGN_DST || canonical_anchor_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessPushAnchor {
    pub version: u8,
    pub chain_head_seq: i64,
    pub head_hash: String,
    pub prev_anchor_hash: String,
    pub signed_at: i64,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_id: Option<String>,
    pub signer_pubkey: String,
    pub ed25519_sig: String,
}

/// Canonical unsigned projection signed and hashed for [`WitnessPushAnchor`].
#[derive(Serialize)]
struct CanonicalWitnessAnchor<'a> {
    version: u8,
    chain_head_seq: i64,
    head_hash: &'a str,
    prev_anchor_hash: &'a str,
    signed_at: i64,
    node_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    db_id: Option<&'a str>,
    signer_pubkey: &'a str,
}

/// Verified tip of an off-box witness anchor chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAnchorTip {
    pub anchor: WitnessPushAnchor,
    pub anchor_hash: String,
    pub count: usize,
}

/// Live database `signed_events` state compared against the verified off-box
/// witness anchor tip (shared by SQLite and PostgreSQL backends).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessDbSnapshot {
    pub chain_head_seq: i64,
    pub head_hash: String,
    pub db_id: Option<String>,
    pub chain_intact: bool,
    pub chain_error: Option<String>,
    /// Recomputed `(v2_hex, v1_hex)` canonical row hashes of the live database
    /// row at `highest_anchored_seq`, if that row exists.
    pub anchored_seq_hashes: Option<(String, String)>,
}

/// Machine-readable verdict for `ai-memory witness verify` (`#10841`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessVerifyStatus {
    /// Anchor chain and live DB match with zero rollback or tampering.
    Intact,
    /// Live DB head sequence fell behind, `db_id` rotated, or history at the
    /// anchored sequence diverged (rollback / silent rewrite detected).
    RollbackDetected,
    /// Local `signed_events` chain or off-box anchor chain/signature is
    /// tampered or malformed.
    Tampered,
    /// Verification could not complete (empty/missing sink or missing key).
    Unverifiable,
}

impl WitnessVerifyStatus {
    /// All variants in declaration order (for exhaustive table tests).
    pub const ALL: [Self; 4] = [
        Self::Intact,
        Self::RollbackDetected,
        Self::Tampered,
        Self::Unverifiable,
    ];

    /// Canonical snake_case wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Intact => "intact",
            Self::RollbackDetected => "rollback_detected",
            Self::Tampered => "tampered",
            Self::Unverifiable => "unverifiable",
        }
    }

    /// Exit code returned by `ai-memory witness verify`.
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Intact => 0,
            Self::RollbackDetected | Self::Tampered | Self::Unverifiable => 1,
        }
    }
}

/// Structured output report from `ai-memory witness verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessVerifyReport {
    pub status: WitnessVerifyStatus,
    pub intact: bool,
    pub anchors_verified: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highest_anchored_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highest_anchored_hash: Option<String>,
    pub db_head_seq: i64,
    pub db_head_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db_id: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defects: Vec<String>,
}

/// Compute canonical unsigned bytes for `anchor`.
#[must_use]
pub fn canonical_anchor_bytes(anchor: &WitnessPushAnchor) -> Vec<u8> {
    let view = CanonicalWitnessAnchor {
        version: anchor.version,
        chain_head_seq: anchor.chain_head_seq,
        head_hash: &anchor.head_hash,
        prev_anchor_hash: &anchor.prev_anchor_hash,
        signed_at: anchor.signed_at,
        node_id: &anchor.node_id,
        db_id: anchor.db_id.as_deref(),
        signer_pubkey: &anchor.signer_pubkey,
    };
    serde_json::to_vec(&view).unwrap_or_default()
}

/// Compute the lowercase 64-hex SHA-256 hash of `anchor`'s canonical bytes
/// (used as the next anchor's `prev_anchor_hash`).
#[must_use]
pub fn anchor_hash_hex(anchor: &WitnessPushAnchor) -> String {
    let canon = canonical_anchor_bytes(anchor);
    let mut hasher = Sha256::new();
    hasher.update(WITNESS_PUSH_SIGN_DST);
    hasher.update(&canon);
    hex::encode(hasher.finalize())
}

fn validate_hex_sha256(value: &str, field: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        anyhow::bail!("{field} must be a 64-character lowercase hex SHA-256 digest");
    }
    Ok(())
}

fn validate_node_id(node_id: &str) -> Result<()> {
    let trimmed = node_id.trim();
    if trimmed.is_empty() {
        anyhow::bail!("node_id must not be empty");
    }
    if trimmed.len() > MAX_WITNESS_NODE_ID_BYTES {
        anyhow::bail!("node_id exceeds maximum length of {MAX_WITNESS_NODE_ID_BYTES} bytes");
    }
    if trimmed.chars().any(char::is_control) {
        anyhow::bail!("node_id must not contain control characters");
    }
    Ok(())
}

/// Build and Ed25519-sign a [`WitnessPushAnchor`]. Fails closed on empty/zero
/// `chain_head_seq`, invalid hex hashes, invalid `node_id`, or a public-only
/// keypair.
///
/// # Errors
/// Returns an error if any field fails validation or `keypair` cannot sign.
pub fn sign_witness_push_anchor(
    chain_head_seq: i64,
    head_hash: &str,
    prev_anchor_hash: &str,
    signed_at: i64,
    node_id: &str,
    db_id: Option<String>,
    keypair: &AgentKeypair,
) -> Result<WitnessPushAnchor> {
    if chain_head_seq <= 0 {
        anyhow::bail!(
            "refusing to sign witness anchor for empty/invalid signed_events chain (chain_head_seq={chain_head_seq})"
        );
    }
    validate_hex_sha256(head_hash, "head_hash")?;
    validate_hex_sha256(prev_anchor_hash, "prev_anchor_hash")?;
    validate_node_id(node_id)?;
    let signing_key = keypair.private.as_ref().ok_or_else(|| {
        anyhow!("witness push signing keypair is public-only; refusing unsigned anchor")
    })?;

    let signer_pubkey = URL_SAFE_NO_PAD.encode(keypair.public.to_bytes());
    let mut anchor = WitnessPushAnchor {
        version: WITNESS_PUSH_VERSION,
        chain_head_seq,
        head_hash: head_hash.to_string(),
        prev_anchor_hash: prev_anchor_hash.to_string(),
        signed_at,
        node_id: node_id.trim().to_string(),
        db_id,
        signer_pubkey,
        ed25519_sig: String::new(),
    };
    let canon = canonical_anchor_bytes(&anchor);
    let mut preimage = Vec::with_capacity(WITNESS_PUSH_SIGN_DST.len() + canon.len());
    preimage.extend_from_slice(WITNESS_PUSH_SIGN_DST);
    preimage.extend_from_slice(&canon);
    let sig: Signature = signing_key.sign(&preimage);
    anchor.ed25519_sig = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(anchor)
}

/// Strictly verify one [`WitnessPushAnchor`]'s format, pinned `signer_pubkey`,
/// and Ed25519 signature against `pinned_pubkey`.
///
/// # Errors
/// Returns an error naming the exact verification defect.
pub fn verify_witness_push_anchor_sig(
    anchor: &WitnessPushAnchor,
    pinned_pubkey: &VerifyingKey,
) -> Result<()> {
    if anchor.version != WITNESS_PUSH_VERSION {
        anyhow::bail!(
            "unsupported witness anchor version {} (expected {WITNESS_PUSH_VERSION})",
            anchor.version
        );
    }
    if anchor.chain_head_seq <= 0 {
        anyhow::bail!(
            "witness anchor has non-positive chain_head_seq={}",
            anchor.chain_head_seq
        );
    }
    validate_hex_sha256(&anchor.head_hash, "head_hash")?;
    validate_hex_sha256(&anchor.prev_anchor_hash, "prev_anchor_hash")?;
    validate_node_id(&anchor.node_id)?;

    let expected_b64 = URL_SAFE_NO_PAD.encode(pinned_pubkey.to_bytes());
    if anchor.signer_pubkey != expected_b64 {
        anyhow::bail!("witness anchor signer_pubkey does not match pinned verifying key");
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(anchor.ed25519_sig.as_bytes())
        .context("decode witness anchor ed25519_sig")?;
    let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
        anyhow!(
            "witness anchor ed25519_sig length {} != 64",
            sig_bytes.len()
        )
    })?;
    let sig = Signature::from_bytes(&sig_arr);

    let canon = canonical_anchor_bytes(anchor);
    let mut preimage = Vec::with_capacity(WITNESS_PUSH_SIGN_DST.len() + canon.len());
    preimage.extend_from_slice(WITNESS_PUSH_SIGN_DST);
    preimage.extend_from_slice(&canon);

    pinned_pubkey
        .verify_strict(&preimage, &sig)
        .context("witness anchor Ed25519 signature verification failed")?;
    Ok(())
}

/// Verify an entire ordered sequence of [`WitnessPushAnchor`] records against
/// `pinned_pubkey`: every signature, `prev_anchor_hash` linkage from
/// [`GENESIS_ANCHOR_HASH`], monotonic non-decreasing `chain_head_seq`, and
/// consistent `db_id`.
///
/// # Errors
/// Returns an error describing the first anchor index and exact defect found.
pub fn verify_anchor_chain(
    anchors: &[WitnessPushAnchor],
    pinned_pubkey: &VerifyingKey,
) -> Result<Option<VerifiedAnchorTip>> {
    if anchors.is_empty() {
        return Ok(None);
    }
    let mut expected_prev = GENESIS_ANCHOR_HASH.to_string();
    let mut last_seq: i64 = 0;
    let mut last_hash_at_seq: Option<&str> = None;
    let mut expected_db_id: Option<&str> = None;
    let mut last_anchor: Option<&WitnessPushAnchor> = None;

    for (idx, anchor) in anchors.iter().enumerate() {
        verify_witness_push_anchor_sig(anchor, pinned_pubkey)
            .with_context(|| format!("anchor[{idx}] signature invalid"))?;
        if anchor.prev_anchor_hash != expected_prev {
            anyhow::bail!(
                "anchor[{idx}] prev_anchor_hash mismatch: expected {expected_prev}, got {}",
                anchor.prev_anchor_hash
            );
        }
        if anchor.chain_head_seq < last_seq {
            anyhow::bail!(
                "anchor[{idx}] chain_head_seq regressed: {} < {last_seq}",
                anchor.chain_head_seq
            );
        }
        if anchor.chain_head_seq == last_seq
            && let Some(prev_h) = last_hash_at_seq
            && prev_h != anchor.head_hash
        {
            anyhow::bail!(
                "anchor[{idx}] equivocation at chain_head_seq={last_seq}: head_hash diverged"
            );
        }
        if let Some(cur_db) = anchor.db_id.as_deref() {
            if let Some(exp_db) = expected_db_id {
                if cur_db != exp_db {
                    anyhow::bail!(
                        "anchor[{idx}] db_id changed mid-chain: expected {exp_db}, got {cur_db}"
                    );
                }
            } else {
                expected_db_id = Some(cur_db);
            }
        }
        expected_prev = anchor_hash_hex(anchor);
        last_seq = anchor.chain_head_seq;
        last_hash_at_seq = Some(anchor.head_hash.as_str());
        last_anchor = Some(anchor);
    }

    Ok(last_anchor.map(|anchor| VerifiedAnchorTip {
        anchor: anchor.clone(),
        anchor_hash: expected_prev,
        count: anchors.len(),
    }))
}

/// Evaluate a verified off-box anchor tip against live DB state (`#10841`).
#[must_use]
pub fn evaluate_witness_against_db(
    tip: Option<&VerifiedAnchorTip>,
    db: &WitnessDbSnapshot,
) -> WitnessVerifyReport {
    let Some(tip) = tip else {
        return WitnessVerifyReport {
            status: WitnessVerifyStatus::Unverifiable,
            intact: false,
            anchors_verified: 0,
            highest_anchored_seq: None,
            highest_anchored_hash: None,
            db_head_seq: db.chain_head_seq,
            db_head_hash: db.head_hash.clone(),
            db_id: db.db_id.clone(),
            reason: "no verified off-box witness anchors found in sink".to_string(),
            defects: vec!["sink_empty".to_string()],
        };
    };

    let mut tamper_defects = Vec::new();
    let mut rollback_defects = Vec::new();

    if !db.chain_intact {
        let msg = db
            .chain_error
            .as_deref()
            .unwrap_or("local signed_events chain verification failed");
        tamper_defects.push(format!("local_chain_tampered: {msg}"));
    }

    if let (Some(anchored_db), Some(live_db)) = (tip.anchor.db_id.as_deref(), db.db_id.as_deref())
        && anchored_db != live_db
    {
        rollback_defects.push(format!(
            "db_id_mismatch: anchored={anchored_db} live={live_db} (wipe-and-reinit detected)"
        ));
    }

    if db.chain_head_seq < tip.anchor.chain_head_seq {
        rollback_defects.push(format!(
            "chain_head_seq_rollback: live={} < anchored={}",
            db.chain_head_seq, tip.anchor.chain_head_seq
        ));
    } else if db.chain_head_seq == tip.anchor.chain_head_seq {
        if db.head_hash != tip.anchor.head_hash {
            let v1_match = db
                .anchored_seq_hashes
                .as_ref()
                .is_some_and(|(v2, v1)| v2 == &tip.anchor.head_hash || v1 == &tip.anchor.head_hash);
            if !v1_match {
                rollback_defects.push(format!(
                    "head_hash_divergence at sequence={}: live={} != anchored={}",
                    tip.anchor.chain_head_seq, db.head_hash, tip.anchor.head_hash
                ));
            }
        }
    } else {
        // Live DB advanced past anchored_seq: confirm the historical row AT
        // anchored_seq still matches the anchored hash (catches rewrite-and-repopulate).
        match db.anchored_seq_hashes.as_ref() {
            Some((v2, v1)) if v2 == &tip.anchor.head_hash || v1 == &tip.anchor.head_hash => {}
            Some((v2, _)) => {
                rollback_defects.push(format!(
                    "historical_head_hash_divergence at sequence={}: live_at_seq={v2} != anchored={}",
                    tip.anchor.chain_head_seq, tip.anchor.head_hash
                ));
            }
            None => {
                rollback_defects.push(format!(
                    "anchored_sequence_missing: sequence={} absent from live signed_events",
                    tip.anchor.chain_head_seq
                ));
            }
        }
    }

    if !tamper_defects.is_empty() {
        let reason = tamper_defects.join("; ");
        let mut defects = tamper_defects;
        defects.extend(rollback_defects);
        return WitnessVerifyReport {
            status: WitnessVerifyStatus::Tampered,
            intact: false,
            anchors_verified: tip.count,
            highest_anchored_seq: Some(tip.anchor.chain_head_seq),
            highest_anchored_hash: Some(tip.anchor.head_hash.clone()),
            db_head_seq: db.chain_head_seq,
            db_head_hash: db.head_hash.clone(),
            db_id: db.db_id.clone(),
            reason,
            defects,
        };
    }

    if !rollback_defects.is_empty() {
        let reason = rollback_defects.join("; ");
        return WitnessVerifyReport {
            status: WitnessVerifyStatus::RollbackDetected,
            intact: false,
            anchors_verified: tip.count,
            highest_anchored_seq: Some(tip.anchor.chain_head_seq),
            highest_anchored_hash: Some(tip.anchor.head_hash.clone()),
            db_head_seq: db.chain_head_seq,
            db_head_hash: db.head_hash.clone(),
            db_id: db.db_id.clone(),
            reason,
            defects: rollback_defects,
        };
    }

    WitnessVerifyReport {
        status: WitnessVerifyStatus::Intact,
        intact: true,
        anchors_verified: tip.count,
        highest_anchored_seq: Some(tip.anchor.chain_head_seq),
        highest_anchored_hash: Some(tip.anchor.head_hash.clone()),
        db_head_seq: db.chain_head_seq,
        db_head_hash: db.head_hash.clone(),
        db_id: db.db_id.clone(),
        reason: format!(
            "verified {} anchor(s); live head sequence {} covers anchored sequence {}",
            tip.count, db.chain_head_seq, tip.anchor.chain_head_seq
        ),
        defects: Vec::new(),
    }
}

/// Read all witness anchors from a JSONL anchor file safely (no symlinks, no
/// FIFOs, no hard links, bounded by [`MAX_WITNESS_ANCHOR_SCAN_BYTES`] and
/// [`MAX_WITNESS_ANCHOR_SCAN_LINES`]). Returns an empty `Vec` if the file does
/// not exist yet.
///
/// # Errors
/// Returns an error if the file is a symlink/FIFO/hard-link, exceeds scan
/// bounds, cannot be read, or contains a malformed JSON anchor line.
pub fn read_anchor_file(path: &Path) -> Result<Vec<WitnessPushAnchor>> {
    let file = match open_forensic_file_for_read(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(anyhow!("open witness anchor sink {}: {e}", path.display()));
        }
    };
    let file_len = file
        .metadata()
        .with_context(|| format!("stat witness anchor sink {}", path.display()))?
        .len();
    if file_len > MAX_WITNESS_ANCHOR_SCAN_BYTES {
        anyhow::bail!(
            "witness anchor sink {} exceeds scan cap ({file_len} > {MAX_WITNESS_ANCHOR_SCAN_BYTES} bytes)",
            path.display()
        );
    }

    let reader = BufReader::new(file);
    let mut anchors = Vec::new();
    for (line_no, line_res) in reader.lines().enumerate() {
        if anchors.len() >= MAX_WITNESS_ANCHOR_SCAN_LINES {
            anyhow::bail!(
                "witness anchor sink {} exceeds line cap ({MAX_WITNESS_ANCHOR_SCAN_LINES} lines)",
                path.display()
            );
        }
        let line = line_res.with_context(|| {
            format!(
                "read witness anchor sink {} line {}",
                path.display(),
                line_no + 1
            )
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let anchor: WitnessPushAnchor = serde_json::from_str(trimmed).with_context(|| {
            format!(
                "parse witness anchor sink {} line {}",
                path.display(),
                line_no + 1
            )
        })?;
        anchors.push(anchor);
    }
    Ok(anchors)
}

/// Durably append one signed [`WitnessPushAnchor`] to a JSONL file (no
/// symlinks, no FIFOs, `0600` permissions on Unix when newly created, line-
/// aligned, `fsync` file and parent directory on creation).
///
/// # Errors
/// Returns an error if the parent directory cannot be created, the path is a
/// symlink/FIFO/hard-link, serialization fails, or writing/fsyncing fails.
pub fn append_anchor_file_durable(path: &Path, anchor: &WitnessPushAnchor) -> Result<()> {
    let created = !path.exists();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create witness anchor dir {}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("chmod 0700 {}", parent.display()))?;
        }
    }
    let line = serde_json::to_string(anchor).context("serialize witness push anchor")?;
    let mut file = open_for_append_line_aligned(path)
        .with_context(|| format!("open witness anchor sink {}", path.display()))?;
    #[cfg(unix)]
    if created {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }
    writeln!(file, "{line}").context("write witness push anchor line")?;
    file.sync_all().context("fsync witness push anchor sink")?;
    #[cfg(unix)]
    if created
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::File::open(parent)
            .with_context(|| format!("open witness sink parent {}", parent.display()))?
            .sync_all()
            .context("fsync witness sink parent directory")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair(agent_id: &str) -> AgentKeypair {
        crate::identity::keypair::generate(agent_id).expect("generate keypair")
    }

    #[test]
    fn sign_chain_and_verify_detects_rollback_tamper_and_rewrite() {
        let kp = test_keypair("ai:witness-test");
        let h1 = "11".repeat(32);
        let h2 = "22".repeat(32);

        let a1 = sign_witness_push_anchor(
            5,
            &h1,
            GENESIS_ANCHOR_HASH,
            1_700_000_000,
            "ws-node-1",
            Some("db-abc".to_string()),
            &kp,
        )
        .expect("sign a1");
        let prev2 = anchor_hash_hex(&a1);
        let a2 = sign_witness_push_anchor(
            10,
            &h2,
            &prev2,
            1_700_000_600,
            "ws-node-1",
            Some("db-abc".to_string()),
            &kp,
        )
        .expect("sign a2");

        let tip = verify_anchor_chain(&[a1.clone(), a2.clone()], &kp.public)
            .expect("chain verifies")
            .expect("non-empty tip");
        assert_eq!(tip.count, 2);
        assert_eq!(tip.anchor.chain_head_seq, 10);

        // 1. Intact at exact head
        let intact = evaluate_witness_against_db(
            Some(&tip),
            &WitnessDbSnapshot {
                chain_head_seq: 10,
                head_hash: h2.clone(),
                db_id: Some("db-abc".to_string()),
                chain_intact: true,
                chain_error: None,
                anchored_seq_hashes: Some((h2.clone(), h2.clone())),
            },
        );
        assert_eq!(intact.status, WitnessVerifyStatus::Intact);
        assert_eq!(intact.status.exit_code(), 0);

        // 2. Rollback (live seq < anchored seq)
        let rolled = evaluate_witness_against_db(
            Some(&tip),
            &WitnessDbSnapshot {
                chain_head_seq: 4,
                head_hash: h1.clone(),
                db_id: Some("db-abc".to_string()),
                chain_intact: true,
                chain_error: None,
                anchored_seq_hashes: None,
            },
        );
        assert_eq!(rolled.status, WitnessVerifyStatus::RollbackDetected);
        assert_eq!(rolled.status.exit_code(), 1);
        assert!(rolled.reason.contains("chain_head_seq_rollback"));

        // 3. History rewrite at higher sequence (live seq > anchored seq, hash at seq=10 diverged)
        let rewritten = evaluate_witness_against_db(
            Some(&tip),
            &WitnessDbSnapshot {
                chain_head_seq: 15,
                head_hash: "33".repeat(32),
                db_id: Some("db-abc".to_string()),
                chain_intact: true,
                chain_error: None,
                anchored_seq_hashes: Some(("ff".repeat(32), "ee".repeat(32))),
            },
        );
        assert_eq!(rewritten.status, WitnessVerifyStatus::RollbackDetected);
        assert!(rewritten.reason.contains("historical_head_hash_divergence"));

        // 4. Wipe-and-reinit (db_id changed)
        let wiped = evaluate_witness_against_db(
            Some(&tip),
            &WitnessDbSnapshot {
                chain_head_seq: 10,
                head_hash: h2.clone(),
                db_id: Some("db-brand-new".to_string()),
                chain_intact: true,
                chain_error: None,
                anchored_seq_hashes: Some((h2.clone(), h2.clone())),
            },
        );
        assert_eq!(wiped.status, WitnessVerifyStatus::RollbackDetected);
        assert!(wiped.reason.contains("db_id_mismatch"));

        // 5. Tampered anchor signature fails closed
        let mut forged = a2;
        forged.chain_head_seq = 11;
        assert!(verify_anchor_chain(&[a1, forged], &kp.public).is_err());

        // 6. Wrong pinned pubkey fails closed
        let other = test_keypair("ai:other");
        assert!(verify_witness_push_anchor_sig(&tip.anchor, &other.public).is_err());
    }

    #[test]
    fn refuses_empty_chain_and_invalid_inputs() {
        let kp = test_keypair("ai:witness-test");
        let h = "ab".repeat(32);
        assert!(
            sign_witness_push_anchor(0, &h, GENESIS_ANCHOR_HASH, 1, "n1", None, &kp)
                .unwrap_err()
                .to_string()
                .contains("empty/invalid signed_events chain")
        );
        assert!(
            sign_witness_push_anchor(1, "not-hex", GENESIS_ANCHOR_HASH, 1, "n1", None, &kp)
                .unwrap_err()
                .to_string()
                .contains("64-character lowercase hex")
        );
        assert!(
            sign_witness_push_anchor(1, &h, GENESIS_ANCHOR_HASH, 1, "bad\nnode", None, &kp)
                .unwrap_err()
                .to_string()
                .contains("control characters")
        );
    }

    #[test]
    fn status_enum_exhaustive_exit_codes() {
        let table = [
            (WitnessVerifyStatus::Intact, "intact", 0),
            (
                WitnessVerifyStatus::RollbackDetected,
                "rollback_detected",
                1,
            ),
            (WitnessVerifyStatus::Tampered, "tampered", 1),
            (WitnessVerifyStatus::Unverifiable, "unverifiable", 1),
        ];
        assert_eq!(table.len(), WitnessVerifyStatus::ALL.len());
        for (status, wire, code) in table {
            assert_eq!(status.as_str(), wire);
            assert_eq!(status.exit_code(), code);
        }
    }

    #[test]
    fn witness_push_exhaustive_validation_chain_eval_and_file_io() {
        let kp = test_keypair("ai:witness-cov");
        let h1 = "11".repeat(32);
        let h2 = "22".repeat(32);
        let h3 = "33".repeat(32);

        // Node id length/empty & public-only keypair refusals.
        assert!(
            sign_witness_push_anchor(1, &h1, GENESIS_ANCHOR_HASH, 1, "   ", None, &kp)
                .unwrap_err()
                .to_string()
                .contains("empty")
        );
        let long_node = "x".repeat(MAX_WITNESS_NODE_ID_BYTES + 1);
        assert!(
            sign_witness_push_anchor(1, &h1, GENESIS_ANCHOR_HASH, 1, &long_node, None, &kp)
                .unwrap_err()
                .to_string()
                .contains("maximum length")
        );
        let pub_only = AgentKeypair {
            agent_id: kp.agent_id.clone(),
            public: kp.public,
            private: None,
        };
        assert!(
            sign_witness_push_anchor(1, &h1, GENESIS_ANCHOR_HASH, 1, "node-1", None, &pub_only)
                .unwrap_err()
                .to_string()
                .contains("public-only")
        );

        let a1 = sign_witness_push_anchor(
            5,
            &h1,
            GENESIS_ANCHOR_HASH,
            1_700_000_000,
            "ws-cov",
            Some("db-1".to_string()),
            &kp,
        )
        .expect("a1");

        // verify_witness_push_anchor_sig error paths: version, seq, b64, sig len, bad sig.
        let mut bad_ver = a1.clone();
        bad_ver.version = 99;
        assert!(verify_witness_push_anchor_sig(&bad_ver, &kp.public).is_err());

        let mut bad_seq = a1.clone();
        bad_seq.chain_head_seq = 0;
        assert!(verify_witness_push_anchor_sig(&bad_seq, &kp.public).is_err());

        let mut bad_b64 = a1.clone();
        bad_b64.ed25519_sig = "!!!not-base64!!!".to_string();
        assert!(verify_witness_push_anchor_sig(&bad_b64, &kp.public).is_err());

        let mut short_sig = a1.clone();
        short_sig.ed25519_sig = URL_SAFE_NO_PAD.encode([1u8; 32]);
        assert!(verify_witness_push_anchor_sig(&short_sig, &kp.public).is_err());

        // verify_anchor_chain: empty, broken prev_anchor_hash, seq regression, equivocation, db_id drift.
        assert!(
            verify_anchor_chain(&[], &kp.public)
                .expect("empty")
                .is_none()
        );
        let bad_prev = sign_witness_push_anchor(
            6,
            &h2,
            &"aa".repeat(32),
            1_700_000_010,
            "ws-cov",
            Some("db-1".to_string()),
            &kp,
        )
        .expect("bad_prev");
        assert!(
            verify_anchor_chain(&[a1.clone(), bad_prev], &kp.public)
                .unwrap_err()
                .to_string()
                .contains("prev_anchor_hash mismatch")
        );

        let a1_hash = anchor_hash_hex(&a1);
        let regressed = sign_witness_push_anchor(
            4,
            &h2,
            &a1_hash,
            1_700_000_010,
            "ws-cov",
            Some("db-1".to_string()),
            &kp,
        )
        .expect("regressed");
        assert!(
            verify_anchor_chain(&[a1.clone(), regressed], &kp.public)
                .unwrap_err()
                .to_string()
                .contains("regressed")
        );

        let equivoc = sign_witness_push_anchor(
            5,
            &h2,
            &a1_hash,
            1_700_000_010,
            "ws-cov",
            Some("db-1".to_string()),
            &kp,
        )
        .expect("equivoc");
        assert!(
            verify_anchor_chain(&[a1.clone(), equivoc], &kp.public)
                .unwrap_err()
                .to_string()
                .contains("equivocation")
        );

        let db_drift = sign_witness_push_anchor(
            6,
            &h2,
            &a1_hash,
            1_700_000_010,
            "ws-cov",
            Some("db-2".to_string()),
            &kp,
        )
        .expect("db_drift");
        assert!(
            verify_anchor_chain(&[a1.clone(), db_drift], &kp.public)
                .unwrap_err()
                .to_string()
                .contains("db_id changed")
        );

        // evaluate_witness_against_db: None tip, local tamper, equal-seq v1 match, equal-seq divergence,
        // advanced intact (v1/v2), advanced missing anchored seq.
        let base_db = WitnessDbSnapshot {
            chain_head_seq: 5,
            head_hash: h1.clone(),
            db_id: Some("db-1".to_string()),
            chain_intact: true,
            chain_error: None,
            anchored_seq_hashes: Some((h1.clone(), h1.clone())),
        };
        let unv = evaluate_witness_against_db(None, &base_db);
        assert_eq!(unv.status, WitnessVerifyStatus::Unverifiable);

        let tip = verify_anchor_chain(std::slice::from_ref(&a1), &kp.public)
            .expect("tip")
            .expect("some");

        let tampered = evaluate_witness_against_db(
            Some(&tip),
            &WitnessDbSnapshot {
                chain_intact: false,
                chain_error: Some("bad sig at seq 3".to_string()),
                ..base_db.clone()
            },
        );
        assert_eq!(tampered.status, WitnessVerifyStatus::Tampered);
        assert!(tampered.reason.contains("local_chain_tampered"));

        let v1_ok = evaluate_witness_against_db(
            Some(&tip),
            &WitnessDbSnapshot {
                head_hash: h2.clone(),
                anchored_seq_hashes: Some((h2.clone(), h1.clone())),
                ..base_db.clone()
            },
        );
        assert_eq!(v1_ok.status, WitnessVerifyStatus::Intact);

        let eq_div = evaluate_witness_against_db(
            Some(&tip),
            &WitnessDbSnapshot {
                head_hash: h2.clone(),
                anchored_seq_hashes: Some((h2.clone(), h3.clone())),
                ..base_db.clone()
            },
        );
        assert_eq!(eq_div.status, WitnessVerifyStatus::RollbackDetected);
        assert!(eq_div.reason.contains("head_hash_divergence"));

        let adv_ok = evaluate_witness_against_db(
            Some(&tip),
            &WitnessDbSnapshot {
                chain_head_seq: 9,
                head_hash: h3.clone(),
                anchored_seq_hashes: Some((h1.clone(), h2.clone())),
                ..base_db.clone()
            },
        );
        assert_eq!(adv_ok.status, WitnessVerifyStatus::Intact);

        let adv_missing = evaluate_witness_against_db(
            Some(&tip),
            &WitnessDbSnapshot {
                chain_head_seq: 9,
                head_hash: h3,
                anchored_seq_hashes: None,
                ..base_db
            },
        );
        assert_eq!(adv_missing.status, WitnessVerifyStatus::RollbackDetected);
        assert!(adv_missing.reason.contains("anchored_sequence_missing"));

        // Durable file append + read + blank lines + malformed JSON + missing file + symlink refusal.
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("nope.jsonl");
        assert!(
            read_anchor_file(&missing)
                .expect("missing empty")
                .is_empty()
        );

        let nested = dir.path().join("sub").join("anchors.jsonl");
        append_anchor_file_durable(&nested, &a1).expect("append 1");
        let a2 = sign_witness_push_anchor(
            6,
            &h2,
            &a1_hash,
            1_700_000_020,
            "ws-cov",
            Some("db-1".to_string()),
            &kp,
        )
        .expect("a2");
        append_anchor_file_durable(&nested, &a2).expect("append 2");
        let loaded = read_anchor_file(&nested).expect("read 2");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[1].chain_head_seq, 6);

        // Blank line skipped, malformed JSON refused.
        let bad_file = dir.path().join("bad.jsonl");
        {
            let mut f = std::fs::File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&bad_file)
                .expect("open bad");
            writeln!(f).expect("blank");
            writeln!(f, "{{not valid json").expect("malformed");
        }
        assert!(read_anchor_file(&bad_file).is_err());

        #[cfg(unix)]
        {
            let link = dir.path().join("sym.jsonl");
            std::os::unix::fs::symlink(&nested, &link).expect("symlink");
            assert!(read_anchor_file(&link).is_err());
        }
    }
}

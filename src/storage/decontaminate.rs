// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Boids item 3 R2.5 (#3266, ruling tmux-22 item 3) + Epic #10646 (`G-13`, `G-17`) —
//! DECONTAMINATE (single-row + atomic subtree), optional operator Ed25519
//! attestation, and auto-discovery of routines referencing contaminated
//! memories during `swarm_rewind`.
//!
//! * **Target state (ruling 3a):** the marker's recorded
//!   `prior_lifecycle_state` when it parses to a recall-VISIBLE state; any
//!   other value (absent, malformed, or itself a hidden state) restores `open`.
//! * **Marker (ruling 3b):** `metadata.contamination` is removed on release
//!   with an atomic SQL key delete (`json_remove` on SQLite, `jsonb -` on
//!   Postgres), never by writing back a stale metadata copy.
//! * **Atomic subtree decontamination (`G-13b`):** walks contaminated rows
//!   rooted at `root_id` via both `derives_from` lineage and
//!   `metadata.contamination.contaminated_from`, restores every contaminated
//!   row's `prior_lifecycle_state`, strips `metadata.contamination`, leaves
//!   `quarantined` / `tombstoned` rows untouched, and appends ONE signed
//!   `swarm.decontaminate` audit event binding all released ids in the SAME
//!   transaction. Idempotent on already-open rows.
//! * **Optional operator-key attestation (`G-13c`):** when an operator supplies
//!   an Ed25519 signing key (`--operator-key <path>` / `OperatorDecontaminateKey`),
//!   the `swarm.decontaminate` event is signed with a domain-separated
//!   preimage, verified immediately before commit, and records the operator key
//!   fingerprint (`operator:<16-hex>`) in both the signed payload and report.
//!   When omitted, falls back cleanly to the daemon key.
//! * **Auto-discover routine freeze (`G-17`):** linear-time JSON/token walker
//!   discovering `draft`/`active` routines whose `template`, `parameters`, or
//!   `metadata` references any contaminated memory id in the rewind set.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use base64::Engine as _;
use sha2::{Digest, Sha256};

use super::Result;
use super::contamination_marker::{
    CONTAMINATED_FROM_KEY, PRIOR_LIFECYCLE_STATE_KEY, STAMPED_AT_KEY,
};
use crate::models::{AttestLevel, LifecycleState, RoutineState};

/// Domain separator for operator-key-attested `swarm.decontaminate` events
/// (`G-13c`). Prevents cross-protocol signature replay with governance-rule,
/// daemon, or recorder signatures.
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

/// Shared SQLite SELECT of `(lifecycle_state, metadata)` by memory id.
const SELECT_STATE_META_SQL: &str = "SELECT lifecycle_state, metadata FROM memories WHERE id = ?1";

/// Routine states eligible for transition to `frozen` during `swarm_rewind`
/// (`G-17`). Matches both `RoutineState::Draft` (`"draft"`) and `"active"`.
pub(crate) const AUTO_FREEZE_ELIGIBLE_STATES: [&str; 2] = ["draft", "active"];

/// Maximum nesting depth visited when walking routine JSON blobs for memory-id
/// references (`unbounded-cost` guard: prevents stack overflow or pathological
/// nesting cost).
const MAX_JSON_WALK_DEPTH: usize = 64;

/// Validated operator Ed25519 signing key for optional `swarm.decontaminate`
/// attestation (`G-13c`, CBC-03).
///
/// The raw secret seed is never formatted in `Debug` output or logs.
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

    /// Load an operator Ed25519 signing key from `path` using the hardened
    /// single-handle `0600` + 32-byte seed loader (`cli::rules::load_operator_signing_key`).
    ///
    /// # Errors
    ///
    /// Fails closed when the file is missing, unreadable, has permissions
    /// looser than `0600` on Unix, or is not exactly 32 bytes.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let signing_key = crate::cli::rules::load_operator_signing_key(path)?;
        Ok(Self { signing_key })
    }

    /// Return the corresponding Ed25519 verifying (public) key.
    #[must_use]
    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// 16 lowercase hex chars of `SHA-256(verifying_key_bytes)` — matches
    /// `cli::rules::pub_fingerprint`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        pubkey_fingerprint(&self.verifying_key().to_bytes())
    }

    /// Stable key-attribution string recorded in the audit payload and report:
    /// `"operator:<16-hex-fingerprint>"`.
    #[must_use]
    pub fn signer_key_id(&self) -> String {
        format!("{OPERATOR_KEY_ID_PREFIX}{}", self.fingerprint())
    }

    /// URL-safe base64 (no padding) encoding of the 32-byte verifying key.
    #[must_use]
    pub fn pubkey_b64(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.verifying_key().to_bytes())
    }

    /// Crate-internal clone used strictly to move a validated operator key
    /// across a `tokio::task::spawn_blocking` boundary (#10749).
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

/// Verify an operator-key-attested `swarm.decontaminate` [`SignedEvent`]
/// against `verifying_key` using strict Ed25519 verification (`G-13c`).
///
/// Returns `false` if the event type is not `swarm.decontaminate`, if
/// `attest_level` is not `self_signed`, if the signature is missing or not 64
/// bytes, or if strict verification fails.
#[must_use]
pub fn verify_operator_decontaminate_event(
    event: &crate::signed_events::SignedEvent,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> bool {
    if event.event_type != crate::signed_events::event_types::SWARM_DECONTAMINATE
        || event.attest_level != AttestLevel::SelfSigned.as_str()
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

/// Build a `swarm.decontaminate` [`SignedEvent`] using either the supplied
/// operator Ed25519 key (signed + strictly self-verified before returning) or
/// the daemon signing key fallback when `operator_key` is `None`.
///
/// Returns `(event, signer_key_id, signature_verified)`.
///
/// # Errors
///
/// Fails closed if operator-key self-verification fails.
pub(crate) fn build_decontaminate_signed_event(
    payload_hash: Vec<u8>,
    agent_id: String,
    timestamp: String,
    cause_hash: &[u8],
    operator_key: Option<&OperatorDecontaminateKey>,
) -> Result<(crate::signed_events::SignedEvent, String, bool)> {
    let kind = crate::signed_events::event_types::SWARM_DECONTAMINATE;
    if let Some(op_key) = operator_key {
        use ed25519_dalek::Signer as _;
        let preimage = operator_decontaminate_signing_preimage(&payload_hash, Some(cause_hash));
        let sig = op_key.signing_key.sign(&preimage);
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
    let event = crate::signed_events::SignedEvent::with_daemon_signature(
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

/// What a release of one contaminated row restores, and what the signed
/// event must remember about the marker it removes. The marker itself is
/// removed IN SQL by an atomic key delete (sqlite `json_remove`, postgres
/// `jsonb -`), never by writing back a copy of the metadata read earlier
/// (f1-review F2 discipline: no lost update of a concurrently committed key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleasePlan {
    /// The lifecycle state the row is restored to (ruling 3a).
    pub(crate) target: LifecycleState,
    /// The released marker's `prior_lifecycle_state`, verbatim (may be absent).
    pub(crate) prior: Option<String>,
    /// The released marker's `contaminated_from` root, verbatim.
    pub(crate) contaminated_from: Option<String>,
    /// The released marker's `stamped_at`, verbatim.
    pub(crate) stamped_at: Option<String>,
}

/// Outcome of an atomic subtree decontamination (`G-13b` + `G-13c`), shared
/// identically across SQLite and PostgreSQL 19.0 as well as CLI and HTTP.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SubtreeDecontaminateReport {
    /// Requested root memory id of the contaminated subtree.
    pub root_id: String,
    /// `true` when this call performed zero writes (preview only).
    pub dry_run: bool,
    /// Number of existing rows inspected across `{root}` ∪ lineage descendants ∪ `contaminated_from`.
    pub candidates_inspected: usize,
    /// Number of `contaminated` rows restored (or that would be restored on `dry_run`).
    pub released_count: usize,
    /// Sorted, deduplicated list of released memory ids.
    pub released_ids: Vec<String>,
    /// Map of `memory_id -> restored lifecycle_state` for every released row.
    pub restored_states: BTreeMap<String, String>,
    /// Candidate rows already in a recall-visible state (idempotent no-op).
    pub already_open: usize,
    /// Candidate rows in another system-only state (`quarantined`/`tombstoned`), left untouched.
    pub skipped_system_only: usize,
    /// The single `swarm.decontaminate` signed audit event id appended (`None` on dry-run or 0 released).
    pub signed_event_id: Option<String>,
    /// Stored `attest_level` of the appended audit event (`None` if no event was written).
    pub attest_level: Option<String>,
    /// Key attribution (`"operator:<fp16>"`, `"daemon"`, or `"unsigned"`; `None` if no event written).
    pub signer_key_id: Option<String>,
    /// `true` when the appended event carried a verified cryptographic signature.
    pub signature_verified: bool,
}

/// Clamp an optional subtree decontamination depth into `1..=LINEAGE_MAX_DEPTH`.
#[must_use]
pub fn clamp_subtree_depth(max_depth: Option<usize>) -> usize {
    max_depth
        .filter(|&d| d >= 1)
        .unwrap_or(super::LINEAGE_MAX_DEPTH)
        .min(super::LINEAGE_MAX_DEPTH)
}

/// The release instant, truncated to microseconds so the RFC 3339 string
/// hashed into the event payload round-trips byte-identically through the
/// postgres `timestamptz` column (and reads the same on sqlite) — an auditor
/// can recompute the payload from the stored row.
pub(crate) fn release_now() -> chrono::DateTime<chrono::Utc> {
    chrono::SubsecRound::trunc_subsecs(chrono::Utc::now(), 6)
}

/// Lenient parse of the sqlite `metadata` TEXT column (malformed → `None`).
pub(crate) fn parse_metadata(metadata: Option<&str>) -> Option<serde_json::Value> {
    metadata.and_then(|s| serde_json::from_str(s).ok())
}

fn marker_str(marker: Option<&serde_json::Value>, key: &str) -> Option<String> {
    marker
        .and_then(|m| m.get(key))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

/// Plan the release of a contaminated row from its stored `metadata` (a
/// malformed / non-object blob is treated as `{}`, so the release degrades to
/// `open` and never fails on a damaged marker). Postgres passes the `jsonb`
/// value; sqlite passes its TEXT through [`parse_metadata`].
pub(crate) fn plan_release(metadata: Option<&serde_json::Value>) -> ReleasePlan {
    let marker = metadata
        .filter(|m| m.is_object())
        .and_then(|m| m.get(super::CONTAMINATION_METADATA_KEY))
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

/// Single-row `swarm.decontaminate` canonical audit payload with optional
/// operator key attribution (`G-13c`). When `operator_key` is `None`, the
/// serialized bytes are 100% identical to the legacy pre-G-13c payload.
/// FAIL CLOSED: a serialization error propagates rather than committing a
/// wrong-hash audit row (the #3327 Sec-F6 rule).
pub(crate) fn decontaminate_audit_payload_with_signer(
    id: &str,
    plan: &ReleasePlan,
    released_by: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
    timestamp: &str,
) -> Result<Vec<u8>> {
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

/// Canonical audit payload for an atomic subtree `swarm.decontaminate` event
/// (`G-13b` + `G-13c`), binding every released memory id, its restored state,
/// its stripped contamination marker, and optional operator key attribution.
/// Identical across SQLite and PostgreSQL 19.0.
pub(crate) fn decontaminate_subtree_audit_payload(
    root_id: &str,
    entries: &[(String, ReleasePlan)],
    released_by: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
    timestamp: &str,
) -> Result<Vec<u8>> {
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

/// What the sqlite release primitive observed under its `BEGIN IMMEDIATE`
/// write lock (the event kind is decided from THIS, never from the caller).
pub(crate) enum Observed {
    /// The row is quarantined: the caller runs the unchanged #2402 release.
    Quarantined,
    /// The row was contaminated and is now released to this state (written +
    /// `swarm.decontaminate` appended; the caller commits, THEN warns). The
    /// pending audit anchor of that append is emitted after the commit (#7241).
    Decontaminated(LifecycleState, crate::governance::audit::PendingAuditAnchor),
    /// Absent, or neither contaminated nor quarantined: nothing was written.
    NotContained,
}

/// The sqlite half of R2.5, inside `operator_dequarantine`'s `BEGIN IMMEDIATE`
/// transaction (which holds the database write lock, so the read below and
/// the write are one atomic step).
pub(crate) fn observe_and_release_sqlite(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    agent_id: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
) -> Result<Observed> {
    use rusqlite::OptionalExtension;
    super::record_stop::gate_storage_conn(tx)?;
    let row: Option<(String, Option<String>)> = tx
        .query_row(SELECT_STATE_META_SQL, rusqlite::params![id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((state, meta)) = row else {
        return Ok(Observed::NotContained);
    };
    match LifecycleState::from_str(&state) {
        Some(LifecycleState::Quarantined) => return Ok(Observed::Quarantined),
        Some(LifecycleState::Contaminated) => {}
        _ => return Ok(Observed::NotContained),
    }
    let plan = plan_release(parse_metadata(meta.as_deref()).as_ref());
    let now = release_now().to_rfc3339();
    let changed = tx.execute(
        "UPDATE memories SET lifecycle_state = ?1, \
         metadata = CASE WHEN json_valid(metadata) THEN CASE WHEN json_type(metadata) = 'object' \
         THEN json_remove(metadata, '$.' || ?2) ELSE '{}' END ELSE '{}' END, \
         updated_at = ?3, version = MIN(version, 9223372036854775806) + 1 WHERE id = ?4 AND lifecycle_state = ?5",
        rusqlite::params![
            plan.target.as_str(),
            super::CONTAMINATION_METADATA_KEY,
            now,
            id,
            LifecycleState::Contaminated.as_str(),
        ],
    )?;
    if changed == 0 {
        return Ok(Observed::NotContained);
    }
    let kind = crate::signed_events::event_types::SWARM_DECONTAMINATE;
    let payload = decontaminate_audit_payload_with_signer(id, &plan, agent_id, operator_key, &now)?;
    let cause = crate::signed_events::compute_cause_hash(agent_id, kind, id, id);
    let (event, _signer_key_id, _verified) = build_decontaminate_signed_event(
        crate::signed_events::payload_hash(&payload),
        agent_id.to_string(),
        now,
        &cause,
        operator_key,
    )?;
    let anchor = crate::signed_events::append_signed_event_no_tx(tx, &event)?;
    Ok(Observed::Decontaminated(plan.target, anchor))
}

/// SQLite operator release of one quarantined or contaminated memory with an
/// optional Ed25519 operator signing key (`G-13c`) for `swarm.decontaminate`.
///
/// # Errors
///
/// Propagates record-stop refusals, transaction/SQL errors, or signing errors.
pub fn operator_dequarantine_with_key_sqlite(
    conn: &mut rusqlite::Connection,
    id: &str,
    agent_id: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
) -> Result<bool> {
    super::record_stop::gate_storage_conn(conn)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    match observe_and_release_sqlite(&tx, id, agent_id, operator_key)? {
        Observed::Quarantined => {}
        Observed::Decontaminated(target, anchor) => {
            crate::signed_events::commit_and_emit(tx, anchor)?;
            warn_released(id, agent_id, target);
            return Ok(true);
        }
        Observed::NotContained => return Ok(false),
    }
    let changed = tx.execute(
        "UPDATE memories SET lifecycle_state = ?1, updated_at = ?2, version = MIN(version, 9223372036854775806) + 1 \
         WHERE id = ?3 AND lifecycle_state = ?4",
        rusqlite::params![
            LifecycleState::Open.as_str(),
            chrono::Utc::now().to_rfc3339(),
            id,
            LifecycleState::Quarantined.as_str(),
        ],
    )?;
    if changed == 0 {
        return Ok(false);
    }
    let action_kind = crate::signed_events::event_types::MEMORY_DEQUARANTINED;
    let ph =
        crate::signed_events::payload_hash(format!("{action_kind}|{id}|{agent_id}").as_bytes());
    let cause = crate::signed_events::compute_cause_hash(agent_id, action_kind, id, id);
    let event = crate::signed_events::SignedEvent::with_daemon_signature(
        ph,
        agent_id.to_string(),
        action_kind.to_string(),
        chrono::Utc::now().to_rfc3339(),
        Some(&cause),
    );
    let anchor = crate::signed_events::append_signed_event_no_tx(&tx, &event)?;
    crate::signed_events::commit_and_emit(tx, anchor)?;
    tracing::warn!(
        target: QUARANTINE_TRACE_TARGET,
        memory_id = %id,
        operator = %agent_id,
        "quarantine.operator_release: an operator RELEASED a quarantined memory back to \
         lifecycle_state=open, overriding the #1948 federation containment decision; a \
         memory.dequarantined signed-chain row was appended in the same transaction (#2402)"
    );
    crate::metrics::inc_operator_dequarantined();
    Ok(true)
}

/// Discover all candidate memory ids belonging to a contaminated subtree rooted
/// at `root_id`: `{root_id}` ∪ `derives_from` lineage descendants up to
/// `max_depth` ∪ every contaminated row whose `metadata.contamination.contaminated_from`
/// equals `root_id`. Returned in sorted deterministic order (`BTreeSet`).
fn collect_subtree_candidates_sqlite(
    conn: &rusqlite::Connection,
    root_id: &str,
    max_depth: usize,
) -> Result<Vec<String>> {
    let mut ids = BTreeSet::new();
    ids.insert(root_id.to_string());
    let descendants = super::lineage_descendants(conn, root_id, max_depth)?;
    for node in descendants {
        ids.insert(node.id);
    }
    let marker_path = format!(
        "$.{}.{CONTAMINATED_FROM_KEY}",
        super::CONTAMINATION_METADATA_KEY
    );
    let mut stmt = conn.prepare(
        "SELECT id FROM memories \
         WHERE lifecycle_state = ?1 \
           AND json_valid(metadata) \
           AND json_type(metadata) = 'object' \
           AND json_extract(metadata, ?2) = ?3",
    )?;
    let rows = stmt.query_map(
        rusqlite::params![LifecycleState::Contaminated.as_str(), marker_path, root_id],
        |r| r.get::<_, String>(0),
    )?;
    for row in rows {
        ids.insert(row?);
    }
    Ok(ids.into_iter().collect())
}

/// Read-only preview of an atomic subtree decontamination (`G-13b`). Zero
/// writes and zero audit rows.
fn decontaminate_subtree_preview_sqlite(
    conn: &rusqlite::Connection,
    root_id: &str,
    max_depth: usize,
) -> Result<SubtreeDecontaminateReport> {
    use rusqlite::OptionalExtension;
    let candidates = collect_subtree_candidates_sqlite(conn, root_id, max_depth)?;
    let mut report = SubtreeDecontaminateReport {
        root_id: root_id.to_string(),
        dry_run: true,
        ..SubtreeDecontaminateReport::default()
    };
    let mut stmt = conn.prepare(SELECT_STATE_META_SQL)?;
    for id in &candidates {
        let row: Option<(String, Option<String>)> = stmt
            .query_row(rusqlite::params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let Some((state_str, meta)) = row else {
            continue;
        };
        report.candidates_inspected += 1;
        match LifecycleState::from_str(&state_str) {
            Some(LifecycleState::Contaminated) => {
                let plan = plan_release(parse_metadata(meta.as_deref()).as_ref());
                report.released_count += 1;
                report.released_ids.push(id.clone());
                report
                    .restored_states
                    .insert(id.clone(), plan.target.as_str().to_string());
            }
            Some(s) if s.is_system_only() => {
                report.skipped_system_only += 1;
            }
            Some(_) => {
                report.already_open += 1;
            }
            None => {}
        }
    }
    Ok(report)
}

/// Mutating half of atomic subtree decontamination on SQLite (`G-13b` + `G-13c`).
/// Runs inside ONE `BEGIN IMMEDIATE` transaction so every row restore and the
/// single `swarm.decontaminate` signed audit event commit or roll back together.
fn decontaminate_subtree_write_sqlite(
    conn: &mut rusqlite::Connection,
    root_id: &str,
    max_depth: usize,
    agent_id: &str,
    operator_key: Option<&OperatorDecontaminateKey>,
) -> Result<SubtreeDecontaminateReport> {
    use rusqlite::OptionalExtension;
    // Unconditional record-stop gate at line 1 (B7 dominance).
    super::record_stop::gate_storage_conn(conn)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let candidates = collect_subtree_candidates_sqlite(&tx, root_id, max_depth)?;
    let now = release_now().to_rfc3339();
    let mut report = SubtreeDecontaminateReport {
        root_id: root_id.to_string(),
        dry_run: false,
        ..SubtreeDecontaminateReport::default()
    };
    let mut released_entries: Vec<(String, ReleasePlan)> = Vec::new();
    {
        let mut read_stmt = tx.prepare(SELECT_STATE_META_SQL)?;
        let mut upd_stmt = tx.prepare(
            "UPDATE memories SET lifecycle_state = ?1, \
             metadata = CASE WHEN json_valid(metadata) THEN CASE WHEN json_type(metadata) = 'object' \
             THEN json_remove(metadata, '$.' || ?2) ELSE '{}' END ELSE '{}' END, \
             updated_at = ?3, version = MIN(version, 9223372036854775806) + 1 \
             WHERE id = ?4 AND lifecycle_state = ?5",
        )?;
        for id in &candidates {
            let row: Option<(String, Option<String>)> = read_stmt
                .query_row(rusqlite::params![id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            let Some((state_str, meta)) = row else {
                continue;
            };
            report.candidates_inspected += 1;
            match LifecycleState::from_str(&state_str) {
                Some(LifecycleState::Contaminated) => {
                    let plan = plan_release(parse_metadata(meta.as_deref()).as_ref());
                    let changed = upd_stmt.execute(rusqlite::params![
                        plan.target.as_str(),
                        super::CONTAMINATION_METADATA_KEY,
                        now,
                        id,
                        LifecycleState::Contaminated.as_str(),
                    ])?;
                    if changed == 1 {
                        report.released_count += 1;
                        report.released_ids.push(id.clone());
                        report
                            .restored_states
                            .insert(id.clone(), plan.target.as_str().to_string());
                        released_entries.push((id.clone(), plan));
                    }
                }
                Some(s) if s.is_system_only() => {
                    report.skipped_system_only += 1;
                }
                Some(_) => {
                    report.already_open += 1;
                }
                None => {}
            }
        }
    }
    if released_entries.is_empty() {
        // Idempotent no-op: write nothing and append no audit event.
        drop(tx);
        return Ok(report);
    }
    let kind = crate::signed_events::event_types::SWARM_DECONTAMINATE;
    let payload = decontaminate_subtree_audit_payload(
        root_id,
        &released_entries,
        agent_id,
        operator_key,
        &now,
    )?;
    let cause = crate::signed_events::compute_cause_hash(agent_id, kind, root_id, root_id);
    let (event, signer_key_id, verified) = build_decontaminate_signed_event(
        crate::signed_events::payload_hash(&payload),
        agent_id.to_string(),
        now,
        &cause,
        operator_key,
    )?;
    let anchor = crate::signed_events::append_signed_event_no_tx(&tx, &event)?;
    crate::signed_events::commit_and_emit(tx, anchor)?;
    warn_subtree_released(
        root_id,
        agent_id,
        report.released_count,
        &signer_key_id,
        &event.attest_level,
    );
    report.signed_event_id = Some(event.id);
    report.attest_level = Some(event.attest_level);
    report.signer_key_id = Some(signer_key_id);
    report.signature_verified = verified;
    Ok(report)
}

/// Atomically decontaminate a contaminated subtree rooted at `root_id` on
/// SQLite (`G-13b` + `G-13c`).
///
/// # Errors
///
/// Propagates record-stop refusals, lineage/SQL errors, and signing failures.
pub fn decontaminate_subtree_sqlite(
    conn: &mut rusqlite::Connection,
    root_id: &str,
    max_depth: usize,
    agent_id: &str,
    dry_run: bool,
    operator_key: Option<&OperatorDecontaminateKey>,
) -> Result<SubtreeDecontaminateReport> {
    let depth = clamp_subtree_depth(Some(max_depth));
    if dry_run {
        return decontaminate_subtree_preview_sqlite(conn, root_id, depth);
    }
    decontaminate_subtree_write_sqlite(conn, root_id, depth, agent_id, operator_key)
}

// ---------------------------------------------------------------------------
// G-17 — Auto-Discover Routine Freeze (shared pure matcher + SQLite helpers)
// ---------------------------------------------------------------------------

/// `true` iff `c` is an identifier character that could extend a memory id
/// (preventing prefix collisions such as `"m1"` matching inside `"m10"`).
#[inline]
fn is_id_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// `true` iff `text` equals any id in `targets`, or contains any id in
/// `targets` as a bounded token (`O(text.len())` time, independent of
/// `targets.len()`).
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
    // Secondary pass splitting on whitespace / JSON delimiters only, so an id
    // containing `.` or `:` (rare custom ids) still matches inside prose.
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

/// Iterative, depth-bounded JSON walker checking whether any string value or
/// object key inside `raw_json` references any memory id in `targets`.
/// Falls back to a raw token scan when `raw_json` is malformed JSON.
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
pub(crate) fn routine_references_any_memory(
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

/// Discover all routine ids on SQLite whose `template`, `parameters`, or
/// `metadata` references any id in `contaminated_ids`. Returned sorted.
pub(crate) fn discover_referencing_routines_sqlite(
    conn: &rusqlite::Connection,
    contaminated_ids: &HashSet<&str>,
) -> Result<Vec<String>> {
    if contaminated_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt =
        conn.prepare("SELECT id, template, parameters, metadata FROM routines ORDER BY id ASC")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;
    let mut matched = Vec::new();
    for row in rows {
        let (id, template, parameters, metadata) = row?;
        if routine_references_any_memory(&template, &parameters, &metadata, contaminated_ids) {
            matched.push(id);
        }
    }
    Ok(matched)
}

/// Read-only preview of routines that would be frozen (or are already frozen)
/// for `swarm_rewind --dry-run` (`G-17`). Returns `(frozen_ids, auto_discovered_ids)`.
pub(crate) fn preview_routines_to_freeze_sqlite(
    conn: &rusqlite::Connection,
    rewind_ids: &HashSet<&str>,
    explicit_ids: &[String],
    auto_freeze: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    use rusqlite::OptionalExtension;
    let should_discover = auto_freeze || !explicit_ids.is_empty();
    let discovered = if should_discover {
        discover_referencing_routines_sqlite(conn, rewind_ids)?
    } else {
        Vec::new()
    };
    let discovered_set: HashSet<&str> = discovered.iter().map(String::as_str).collect();
    let mut all_ids: BTreeSet<String> = explicit_ids.iter().cloned().collect();
    for id in &discovered {
        all_ids.insert(id.clone());
    }
    let mut frozen_ids = Vec::new();
    let mut auto_frozen_ids = Vec::new();
    let frozen_state = RoutineState::Frozen.as_str();
    let mut stmt = conn.prepare("SELECT state FROM routines WHERE id = ?1")?;
    for rid in all_ids {
        let st: Option<String> = stmt
            .query_row(rusqlite::params![rid], |r| r.get(0))
            .optional()?;
        if let Some(state) = st
            && (state == frozen_state || AUTO_FREEZE_ELIGIBLE_STATES.contains(&state.as_str()))
        {
            if discovered_set.contains(rid.as_str()) {
                auto_frozen_ids.push(rid.clone());
            }
            frozen_ids.push(rid);
        }
    }
    Ok((frozen_ids, auto_frozen_ids))
}

/// Atomically discover and freeze routines inside an open `swarm_rewind`
/// SQLite `BEGIN IMMEDIATE` transaction (`G-17`). Transitions `draft` /
/// `active` routines to `frozen` (setting `frozen_at`), keeps already-`frozen`
/// routines idempotently frozen, and returns `(frozen_ids, auto_discovered_ids)`.
pub(crate) fn freeze_routines_in_tx_sqlite(
    tx: &rusqlite::Transaction<'_>,
    rewind_ids: &HashSet<&str>,
    explicit_ids: &[String],
    auto_freeze: bool,
    frozen_at: i64,
) -> Result<(Vec<String>, Vec<String>)> {
    use rusqlite::OptionalExtension;
    // Unconditional record-stop gate at line 1 (B7 dominance).
    super::record_stop::gate_storage_conn(tx)?;
    let should_discover = auto_freeze || !explicit_ids.is_empty();
    let discovered = if should_discover {
        discover_referencing_routines_sqlite(tx, rewind_ids)?
    } else {
        Vec::new()
    };
    let discovered_set: HashSet<&str> = discovered.iter().map(String::as_str).collect();
    let mut all_ids: BTreeSet<String> = explicit_ids.iter().cloned().collect();
    for id in &discovered {
        all_ids.insert(id.clone());
    }
    let frozen_state = RoutineState::Frozen.as_str();
    let mut upd = tx.prepare(
        "UPDATE routines SET state = ?1, frozen_at = ?2 \
         WHERE id = ?3 AND state IN (?4, ?5)",
    )?;
    let mut check = tx.prepare("SELECT state FROM routines WHERE id = ?1")?;
    let mut frozen_ids = Vec::new();
    let mut auto_frozen_ids = Vec::new();
    for rid in all_ids {
        upd.execute(rusqlite::params![
            frozen_state,
            frozen_at,
            rid,
            AUTO_FREEZE_ELIGIBLE_STATES[0],
            AUTO_FREEZE_ELIGIBLE_STATES[1],
        ])?;
        let st: Option<String> = check
            .query_row(rusqlite::params![rid], |r| r.get(0))
            .optional()?;
        if st.as_deref() == Some(frozen_state) {
            if discovered_set.contains(rid.as_str()) {
                auto_frozen_ids.push(rid.clone());
            }
            frozen_ids.push(rid);
        }
    }
    Ok((frozen_ids, auto_frozen_ids))
}

/// `tracing` target of the operator route-OUT WARNs (#2402 release and the
/// R2.5 decontaminate) on both backends — one name, so a log filter set for
/// one catches both.
pub(crate) const QUARANTINE_TRACE_TARGET: &str = "ai_memory::quarantine";

/// The fleet-watchable signal of a single-row decontaminate, shared by both
/// backends (identifying fields only, never content).
pub(crate) fn warn_released(id: &str, agent_id: &str, target: LifecycleState) {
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

/// The fleet-watchable signal of an atomic subtree decontaminate, shared by
/// both backends (identifying fields only, never content).
pub(crate) fn warn_subtree_released(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_a_visible_prior_else_open_and_reads_the_marker() {
        let key = super::super::CONTAMINATION_METADATA_KEY;
        let meta = serde_json::json!({
            "k": 1,
            key: {
                "prior_lifecycle_state": "done",
                "contaminated_from": "root-1",
                "stamped_at": "2026-09-24T00:00:00+00:00",
            }
        })
        .to_string();
        let plan = plan_release(parse_metadata(Some(&meta)).as_ref());
        assert_eq!(plan.target, LifecycleState::Done);
        assert_eq!(plan.prior.as_deref(), Some("done"));
        assert_eq!(plan.contaminated_from.as_deref(), Some("root-1"));
        assert_eq!(
            plan.stamped_at.as_deref(),
            Some("2026-09-24T00:00:00+00:00")
        );
        for prior in [
            serde_json::json!("tombstoned"),
            serde_json::json!("quarantined"),
            serde_json::json!("contaminated"),
            serde_json::json!("nonsense"),
            serde_json::json!(7),
        ] {
            let m = serde_json::json!({ key: { "prior_lifecycle_state": prior } }).to_string();
            assert_eq!(
                plan_release(parse_metadata(Some(&m)).as_ref()).target,
                LifecycleState::Open
            );
        }
        assert_eq!(plan_release(None).target, LifecycleState::Open);
        assert_eq!(
            plan_release(parse_metadata(Some("not json")).as_ref()).target,
            LifecycleState::Open
        );
    }

    #[test]
    fn audit_payload_binds_the_released_marker() {
        let meta = serde_json::json!({
            super::super::CONTAMINATION_METADATA_KEY: {
                "prior_lifecycle_state": "blocked",
                "contaminated_from": "root-9",
                "stamped_at": "t0",
            }
        })
        .to_string();
        let plan = plan_release(parse_metadata(Some(&meta)).as_ref());
        let bytes = decontaminate_audit_payload_with_signer("m1", &plan, "op", None, "t1")
            .expect("payload");
        let v: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(v["action"], "swarm.decontaminate");
        assert_eq!(v["memory_id"], "m1");
        assert_eq!(v["restored_to"], "blocked");
        assert_eq!(v["prior_lifecycle_state"], "blocked");
        assert_eq!(v["contaminated_from"], "root-9");
        assert_eq!(v["stamped_at"], "t0");
        assert_eq!(v["released_by"], "op");
        assert_eq!(v["timestamp"], "t1");
        assert!(v.get("signer_key_id").is_none());
    }

    #[test]
    fn operator_key_attestation_signs_verifies_and_rejects_wrong_key_or_tamper() {
        let key_a = OperatorDecontaminateKey::from_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]),
        );
        let key_b = OperatorDecontaminateKey::from_signing_key(
            ed25519_dalek::SigningKey::from_bytes(&[22u8; 32]),
        );
        let debug_str = format!("{key_a:?}");
        assert!(
            debug_str.contains(&key_a.signer_key_id()),
            "Debug must show signer_key_id"
        );
        assert!(
            !debug_str.contains("0b0b0b0b"),
            "Debug must never expose raw key bytes"
        );

        let payload_hash = crate::signed_events::payload_hash(b"subtree-payload");
        let cause = crate::signed_events::compute_cause_hash(
            "ai:op",
            crate::signed_events::event_types::SWARM_DECONTAMINATE,
            "root-1",
            "root-1",
        );
        let (event, key_id, verified) = build_decontaminate_signed_event(
            payload_hash,
            "ai:op".to_string(),
            "2026-12-06T00:00:00Z".to_string(),
            &cause,
            Some(&key_a),
        )
        .expect("build event");
        assert!(verified);
        assert_eq!(key_id, key_a.signer_key_id());
        assert_eq!(event.attest_level, AttestLevel::SelfSigned.as_str());
        assert!(verify_operator_decontaminate_event(
            &event,
            &key_a.verifying_key()
        ));
        assert!(!verify_operator_decontaminate_event(
            &event,
            &key_b.verifying_key()
        ));

        let mut tampered = event.clone();
        tampered.payload_hash[0] ^= 0xff;
        assert!(!verify_operator_decontaminate_event(
            &tampered,
            &key_a.verifying_key()
        ));

        let mut wrong_type = event.clone();
        wrong_type.event_type = "swarm.rewind".to_string();
        assert!(!verify_operator_decontaminate_event(
            &wrong_type,
            &key_a.verifying_key()
        ));
    }

    #[test]
    fn routine_reference_matcher_is_exact_linear_and_avoids_prefix_collisions() {
        let targets: HashSet<&str> = ["mem-1", "root-abc", "ns.id:42"].into_iter().collect();
        // Exact JSON string match
        assert!(routine_references_any_memory(
            r#"{"steps":[{"memory_id":"mem-1"}]}"#,
            "[]",
            "{}",
            &targets
        ));
        // Token-bounded URI/prose match in metadata trigger
        assert!(routine_references_any_memory(
            "{}",
            "[]",
            r#"{"trigger":"memory:root-abc"}"#,
            &targets
        ));
        // Map key reference
        assert!(routine_references_any_memory(
            "{}",
            "[]",
            r#"{"sources":{"mem-1":true}}"#,
            &targets
        ));
        // Custom id containing `.` and `:`
        assert!(routine_references_any_memory(
            "{}",
            "[]",
            r#"{"ref":"see ns.id:42 please"}"#,
            &targets
        ));
        // Malformed JSON raw fallback
        assert!(routine_references_any_memory(
            "not-json mem-1 tail",
            "[]",
            "{}",
            &targets
        ));
        // Prefix collision must NOT match (`mem-1` must not match `mem-10` or `mem-1a`)
        assert!(!routine_references_any_memory(
            r#"{"steps":[{"memory_id":"mem-10"},{"memory_id":"mem-1a"}]}"#,
            r#"["root-abcd"]"#,
            r#"{"note":"my-mem-1"}"#,
            &targets
        ));
        // Linear-time guard on 120K input
        let big = format!(r#"{{"pad":"{}","end":"other"}}"#, "x".repeat(120_000));
        let start = std::time::Instant::now();
        assert!(!routine_references_any_memory(&big, "[]", "{}", &targets));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "linear scan must finish quickly"
        );
    }

    #[test]
    fn clamp_subtree_depth_enforces_bounds() {
        assert_eq!(clamp_subtree_depth(None), super::super::LINEAGE_MAX_DEPTH);
        assert_eq!(
            clamp_subtree_depth(Some(0)),
            super::super::LINEAGE_MAX_DEPTH
        );
        assert_eq!(clamp_subtree_depth(Some(2)), 2);
        assert_eq!(
            clamp_subtree_depth(Some(999_999)),
            super::super::LINEAGE_MAX_DEPTH
        );
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `v112` (#10765, #10806) — SQLite storage implementation for:
//! - `CV-B2` Option B: additive metadata columns on `memories` + 1:1
//!   `memory_payloads` BLOB sidecar (keeping `memories.content TEXT NOT NULL DEFAULT ''`
//!   intact) + validation/orphan-sidecar triggers + `#10040` attestation fold over
//!   `(payload_encoding, payload_blake3_digest)`.
//! - `CV-B5` Option A: append-only `sovereign_clearance_grants` + single-use
//!   `sovereign_clearance_consumptions` ledger + `BEFORE UPDATE` monotonic
//!   `sovereign_class` downgrade refusal trigger.
//! - `CV-B6` Option A: forward-only append rollback persistence cloning
//!   `v1` → new `v3` row (`rollback_of = v1`, `superseded_by = NULL`,
//!   `v2.superseded_by = v3`) with visited-set cycle safety, skipping rolled-back
//!   predecessors, and `M-15` `operator_signed` constitutional protection.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use uuid::Uuid;

use ai_memory_core::models::payload_encoding::{
    MemoryPayload, PAYLOAD_DIGEST_LEN, PayloadEncoding, verify_payload_digest,
};
use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::{QuorumProfile, VerifierKind};
use ai_memory_core::models::write_clock::WriteClock;
use ai_memory_sal::sal_v110::{
    COL_OPERATOR_SIGNED, COL_PAYLOAD_BLAKE3_DIGEST, COL_PAYLOAD_ENCODING, COL_QUARANTINED_UNTIL,
    COL_ROLLBACK_OF, COL_SOVEREIGN_CLASS, COL_VERIFIER_KIND, COL_VERIFIER_MODEL_FAMILY,
    MemoryPayloadRecord, RollbackDecision, SkillEvolutionTarget, SkillOutcomeSample,
    SkillRollbackPersistence, build_memory_payload_record, compute_payload_attest_fold,
    evaluate_skill_rollback,
};

/// Canonical SQLite `v112` DDL twin (`migrations/sqlite/0095_v112_cv_b2_b5_b6_storage.sql`).
pub const MIGRATION_V112_SQLITE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/sqlite/0095_v112_cv_b2_b5_b6_storage.sql"
));

/// Canonical SQLite `v113` DDL twin (`migrations/sqlite/0096_v113_review_due_at.sql`).
pub const MIGRATION_V113_SQLITE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/migrations/sqlite/0096_v113_review_due_at.sql"
));

/// Column name for `#10817` proactive parked-note review timestamp.
pub const COL_REVIEW_DUE_AT: &str = "review_due_at";

fn existing_columns(conn: &Connection, table: &str) -> Result<HashSet<String>> {
    let mut cols = HashSet::new();
    let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1)")?;
    let mut rows = stmt.query(params![table])?;
    while let Some(row) = rows.next()? {
        cols.insert(row.get::<_, String>(0)?);
    }
    Ok(cols)
}

/// Apply schema migration `v112` on SQLite (idempotent `PRAGMA table_info`
/// column guards + `CREATE TABLE/TRIGGER IF NOT EXISTS`).
///
/// # Errors
/// Propagates any SQLite pragma, `ALTER TABLE`, or trigger-creation error.
pub(super) fn migrate_v112(conn: &Connection) -> Result<()> {
    let mem_cols = existing_columns(conn, "memories")?;
    if !mem_cols.contains(COL_PAYLOAD_ENCODING) {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN payload_encoding TEXT NOT NULL DEFAULT 'utf8_text'",
            [],
        )?;
    }
    if !mem_cols.contains(COL_PAYLOAD_BLAKE3_DIGEST) {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN payload_blake3_digest BLOB",
            [],
        )?;
    }
    if !mem_cols.contains(COL_SOVEREIGN_CLASS) {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN sovereign_class TEXT NOT NULL DEFAULT 'restricted'",
            [],
        )?;
    }
    if !mem_cols.contains(COL_VERIFIER_KIND) {
        conn.execute("ALTER TABLE memories ADD COLUMN verifier_kind INTEGER", [])?;
    }
    if !mem_cols.contains(COL_VERIFIER_MODEL_FAMILY) {
        conn.execute(
            "ALTER TABLE memories ADD COLUMN verifier_model_family TEXT",
            [],
        )?;
    }

    let skill_cols = existing_columns(conn, "skills")?;
    if !skill_cols.is_empty() {
        if !skill_cols.contains(COL_ROLLBACK_OF) {
            conn.execute(
                "ALTER TABLE skills ADD COLUMN rollback_of TEXT REFERENCES skills(id)",
                [],
            )?;
        }
        if !skill_cols.contains(COL_OPERATOR_SIGNED) {
            conn.execute(
                "ALTER TABLE skills ADD COLUMN operator_signed INTEGER NOT NULL DEFAULT 0 CHECK (operator_signed IN (0, 1))",
                [],
            )?;
        }
        if !skill_cols.contains(COL_QUARANTINED_UNTIL) {
            conn.execute(
                "ALTER TABLE skills ADD COLUMN quarantined_until INTEGER",
                [],
            )?;
        }
    }

    conn.execute_batch(MIGRATION_V112_SQLITE)?;
    Ok(())
}

/// Apply schema migration `v113` on SQLite (`#10817` `memories.review_due_at`
/// + one-time backfill + partial index + `raw_f32_le` validation trigger update;
/// `review_due_at` is kept in sync directly by the Rust SQLite write paths with
/// zero self-updating triggers per `#9273` / `#8341`).
///
/// # Errors
/// Propagates any SQLite pragma, `ALTER TABLE`, backfill, or trigger error.
pub(super) fn migrate_v113(conn: &Connection) -> Result<()> {
    let mem_cols = existing_columns(conn, "memories")?;
    if !mem_cols.contains(COL_REVIEW_DUE_AT) {
        conn.execute("ALTER TABLE memories ADD COLUMN review_due_at TEXT", [])?;
    }
    let arch_cols = existing_columns(conn, ai_memory_sal::row_attest::TABLE_ARCHIVED_MEMORIES)?;
    if !arch_cols.is_empty() && !arch_cols.contains(COL_REVIEW_DUE_AT) {
        conn.execute(
            "ALTER TABLE archived_memories ADD COLUMN review_due_at TEXT",
            [],
        )?;
    }
    conn.execute_batch(MIGRATION_V113_SQLITE)?;
    Ok(())
}

/// Persist a typed [`MemoryPayload`] and its `v110` classification/verifier
/// metadata onto an existing `memories` row plus the 1:1 `memory_payloads`
/// sidecar (`CV-B2`), returning the record including its `#10040` attestation
/// fold over `(payload_encoding, payload_blake3_digest)`.
///
/// Runs atomically inside `BEGIN IMMEDIATE` so any trigger refusal (e.g. a
/// silent `sovereign_class` downgrade) rolls back the sidecar `DELETE` and
/// leaves the prior sidecar intact (`W2-S2/C3`).
///
/// # Errors
/// Propagates record-stop refusal, JSON-encoding, SQLite trigger validation,
/// or I/O errors.
pub fn store_memory_payload(
    conn: &Connection,
    memory_id: &str,
    payload: &MemoryPayload,
    sovereign_class: ClassificationLevel,
    verifier_kind: Option<VerifierKind>,
    verifier_model_family: Option<&str>,
) -> Result<MemoryPayloadRecord> {
    super::record_stop::gate_storage_conn_rusqlite(conn)?;
    let rec = build_memory_payload_record(
        memory_id,
        payload,
        sovereign_class,
        verifier_kind,
        verifier_model_family,
    )?;
    let vk_int = rec.verifier_kind.map(|k| i64::from(k.as_byte()));

    let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let c: &Connection = &tx;

    // Clear any prior sidecar row BEFORE updating `payload_encoding` back to
    // `utf8_text` so the sidecar validation and orphan triggers never fire on
    // a legitimate transition; rolls back automatically if `UPDATE` refuses.
    if rec.sidecar_bytes.is_none() {
        c.execute(
            "DELETE FROM memory_payloads WHERE memory_id = ?1",
            params![memory_id],
        )?;
    }

    // APPEND-ONLY-SANCTIONED (#1823 G6 / #10765) — attaches typed
    // `memory_payloads` sidecar + projection columns to an existing row.
    let updated = c.execute(
        "UPDATE memories SET \
             content = ?1, \
             payload_encoding = ?2, \
             payload_blake3_digest = ?3, \
             sovereign_class = ?4, \
             verifier_kind = ?5, \
             verifier_model_family = ?6 \
         WHERE id = ?7",
        params![
            rec.content_projection,
            rec.payload_encoding.as_str(),
            rec.payload_blake3_digest.as_slice(),
            rec.sovereign_class.as_str(),
            vk_int,
            rec.verifier_model_family,
            memory_id,
        ],
    )?;
    if updated == 0 {
        return Err(anyhow!("memory_id not found: {memory_id}"));
    }

    if let Some(ref bytes) = rec.sidecar_bytes {
        c.execute(
            "INSERT INTO memory_payloads (memory_id, payload_bytes) VALUES (?1, ?2) \
             ON CONFLICT(memory_id) DO UPDATE SET payload_bytes = excluded.payload_bytes",
            params![memory_id, bytes.as_slice()],
        )?;
    }
    tx.commit()?;
    Ok(rec)
}

/// Load and BLAKE3-verify a typed [`MemoryPayload`] and its `#10040`
/// attestation fold (`CV-B2`). Fails closed on unknown encoding, non-canonical
/// classification token, missing sidecar blob, or digest mismatch.
///
/// # Errors
/// Propagates SQLite, decode, or digest-verification errors.
pub fn load_memory_payload(
    conn: &Connection,
    memory_id: &str,
) -> Result<Option<(MemoryPayload, MemoryPayloadRecord)>> {
    let row = conn
        .query_row(
            "SELECT m.content, m.payload_encoding, m.payload_blake3_digest, \
                    m.sovereign_class, m.verifier_kind, m.verifier_model_family, \
                    p.payload_bytes \
             FROM memories m \
             LEFT JOIN memory_payloads p ON p.memory_id = m.id \
             WHERE m.id = ?1",
            params![memory_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?,
                ))
            },
        )
        .optional()?;

    let Some((content, enc_raw, digest_opt, class_raw, vk_opt, family_opt, sidecar_opt)) = row
    else {
        return Ok(None);
    };

    let encoding = PayloadEncoding::from_str_strict(&enc_raw)?;
    let sovereign_class = ClassificationLevel::from_str_canonical(&class_raw)?;
    let verifier_kind = match vk_opt {
        None => None,
        Some(v) => {
            let b = u8::try_from(v).context("verifier_kind out of u8 range")?;
            Some(VerifierKind::from_byte(b)?)
        }
    };

    let payload = match encoding {
        PayloadEncoding::Utf8Text => MemoryPayload::Text(content.clone()),
        PayloadEncoding::TypedJson => {
            let bytes = sidecar_opt.clone().ok_or_else(|| {
                anyhow!(
                    "{}",
                    ai_memory_sal::sal_v110::missing_sidecar_error(memory_id)
                )
            })?;
            let val: serde_json::Value = serde_json::from_slice(&bytes)?;
            MemoryPayload::TypedJson(val)
        }
        PayloadEncoding::StructuredCbor => {
            let bytes = sidecar_opt.clone().ok_or_else(|| {
                anyhow!(
                    "{}",
                    ai_memory_sal::sal_v110::missing_sidecar_error(memory_id)
                )
            })?;
            MemoryPayload::StructuredCbor(bytes)
        }
        PayloadEncoding::BinaryBlob => {
            let bytes = sidecar_opt.clone().ok_or_else(|| {
                anyhow!(
                    "{}",
                    ai_memory_sal::sal_v110::missing_sidecar_error(memory_id)
                )
            })?;
            MemoryPayload::BinaryBlob(bytes)
        }
        other if other.is_tensor_encoding() => {
            let bytes = sidecar_opt.clone().ok_or_else(|| {
                anyhow!(
                    "{}",
                    ai_memory_sal::sal_v110::missing_sidecar_error(memory_id)
                )
            })?;
            MemoryPayload::from_tensor_bytes(other, bytes)?
        }
        other => {
            return Err(anyhow!(
                "unsupported sidecar payload encoding: {}",
                other.as_str()
            ));
        }
    };

    let digest: [u8; PAYLOAD_DIGEST_LEN] = match digest_opt {
        Some(bytes) => {
            let arr: [u8; PAYLOAD_DIGEST_LEN] = bytes
                .try_into()
                .map_err(|_| anyhow!("stored payload_blake3_digest is not 32 bytes"))?;
            verify_payload_digest(&payload, &arr)?;
            arr
        }
        None => payload.blake3_digest()?,
    };
    let attestation_fold = compute_payload_attest_fold(encoding, &digest);
    let rec = MemoryPayloadRecord {
        memory_id: memory_id.to_string(),
        payload_encoding: encoding,
        payload_blake3_digest: digest,
        attestation_fold,
        sovereign_class,
        verifier_kind,
        verifier_model_family: family_opt,
        content_projection: content,
        sidecar_bytes: sidecar_opt,
    };
    Ok(Some((payload, rec)))
}

/// Record an append-only, single-use dual-operator clearance grant in
/// `sovereign_clearance_grants` linking a non-empty `audit_event_id` so the
/// `CV-B5` SQL `BEFORE UPDATE` trigger permits one reviewed classification
/// downgrade.
///
/// Requires two distinct enrolled operator Ed25519 `verify_strict` signatures
/// over the canonical `(grant_id, memory_id, target_class, audit_event_id)`
/// preimage (`W2R2-S3`).
///
/// # Errors
/// Fails closed on record-stop, blank fields, duplicate/unenrolled keys, or
/// invalid Ed25519 signatures.
pub fn record_clearance_grant(
    conn: &Connection,
    grant_id: &str,
    memory_id: &str,
    target_class: ClassificationLevel,
    audit_event_id: &str,
    auth: &ai_memory_sal::sal_v110::ClearanceGrantAuthorization<'_>,
) -> Result<()> {
    super::record_stop::gate_storage_conn_rusqlite(conn)?;
    ai_memory_sal::sal_v110::verify_clearance_grant_signatures(
        grant_id,
        memory_id,
        target_class,
        audit_event_id,
        auth,
    )
    .map_err(|msg| anyhow!("{msg}"))?;
    let now = WriteClock::now()?.canonical();
    conn.execute(
        "INSERT INTO sovereign_clearance_grants \
             (id, memory_id, target_class, op1_pubkey, op2_pubkey, audit_event_id, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            grant_id,
            memory_id,
            target_class.as_str(),
            auth.op1_pubkey,
            auth.op2_pubkey,
            audit_event_id.trim(),
            now,
        ],
    )?;
    Ok(())
}

/// Append a `D7` outcome row into the append-only `skill_outcomes` table (`CV-B6`).
///
/// # Errors
/// Propagates record-stop refusal or SQLite constraint/foreign-key errors.
#[allow(clippy::too_many_arguments)]
pub fn record_skill_outcome(
    conn: &Connection,
    outcome_id: &str,
    skill_id: &str,
    skill_version: i64,
    sample: &SkillOutcomeSample,
    metric_ref: &str,
    model_generation: &str,
    suite_tag: i64,
    signature: Option<&[u8]>,
) -> Result<()> {
    record_skill_outcome_at(
        conn,
        outcome_id,
        skill_id,
        skill_version,
        sample,
        metric_ref,
        model_generation,
        suite_tag,
        signature,
        None,
    )
}

/// Append a `D7` outcome row with an explicit signed `created_at` RFC3339 timestamp (`W3-S1/C1`).
///
/// # Errors
/// Propagates record-stop refusal or SQLite constraint/foreign-key errors.
#[allow(clippy::too_many_arguments)]
pub fn record_skill_outcome_at(
    conn: &Connection,
    outcome_id: &str,
    skill_id: &str,
    skill_version: i64,
    sample: &SkillOutcomeSample,
    metric_ref: &str,
    model_generation: &str,
    suite_tag: i64,
    signature: Option<&[u8]>,
    created_at: Option<&str>,
) -> Result<()> {
    super::record_stop::gate_storage_conn_rusqlite(conn)?;
    let now_owned;
    let now = match created_at {
        Some(ts) => ts,
        None => {
            now_owned = WriteClock::now()?.canonical();
            &now_owned
        }
    };
    conn.execute(
        "INSERT INTO skill_outcomes \
             (id, skill_id, skill_version, verifier_kind, pass, metric_ref, \
              score_delta_fixed, model_family, family_attested, verifier_pubkey, \
              model_generation, suite_tag, signature, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            outcome_id,
            skill_id,
            skill_version,
            i64::from(sample.verifier_kind.as_byte()),
            i64::from(sample.pass),
            metric_ref,
            sample.score_delta_fixed,
            sample.model_family.as_deref(),
            i64::from(sample.family_attested),
            sample.verifier_pubkey.as_slice(),
            model_generation,
            suite_tag,
            signature,
            now,
        ],
    )?;
    Ok(())
}

/// Look up `json_extract(metadata, '$.agent_id')` for fail-closed `CV-B2` owner checks.
/// Returns `Ok(None)` when the memory row does not exist.
///
/// # Errors
/// Propagates SQLite query errors.
pub fn memory_owner_agent_id(conn: &Connection, memory_id: &str) -> Result<Option<Option<String>>> {
    conn.query_row(
        "SELECT json_extract(metadata, '$.agent_id') FROM memories WHERE id = ?1",
        params![memory_id],
        |r| r.get::<_, Option<String>>(0),
    )
    .optional()
    .map_err(Into::into)
}

/// Look up persisted `(sovereign_class, persisted_explicit)` for `memory_id` (`CV-B5`).
///
/// `persisted_explicit` is `true` whenever a sidecar payload digest was stored
/// via `CV-B2` or `sovereign_class` differs from the v112 default (`restricted`).
/// Missing rows fail closed to `(ClassificationLevel::Restricted, false)`.
///
/// # Errors
/// Propagates SQLite query errors.
pub fn memory_sovereign_classification(
    conn: &Connection,
    memory_id: &str,
) -> Result<(ClassificationLevel, bool)> {
    let row: Option<(String, bool)> = conn
        .query_row(
            "SELECT sovereign_class, payload_blake3_digest IS NOT NULL \
             FROM memories WHERE id = ?1",
            params![memory_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)),
        )
        .optional()?;
    let Some((raw_class, has_digest)) = row else {
        return Ok((ClassificationLevel::Restricted, false));
    };
    let class = ClassificationLevel::from_str_fail_closed(&raw_class);
    let explicit = has_digest || class != ClassificationLevel::Restricted;
    Ok((class, explicit))
}

/// Chunk size for SQLite `IN (?1, ...)` batch lookups (stays well under
/// `SQLITE_MAX_VARIABLE_NUMBER`).
const SOVEREIGN_BATCH_CHUNK_SIZE: usize = 500;

/// Batch lookup of persisted `(sovereign_class, persisted_explicit)` for a
/// slice of memory IDs (`CV-B5`), chunked in batches of 500 (`WHERE id IN (...)`).
///
/// Short-circuits to an empty map without issuing any SQL when `ids` is empty.
/// Missing IDs are absent from the returned map; callers treat absent keys as
/// `(ClassificationLevel::Restricted, false)` matching
/// [`memory_sovereign_classification`].
///
/// # Errors
/// Propagates SQLite query errors.
pub fn memory_sovereign_classifications_batch(
    conn: &Connection,
    ids: &[String],
) -> Result<HashMap<String, (ClassificationLevel, bool)>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut out = HashMap::with_capacity(ids.len());
    for chunk in ids.chunks(SOVEREIGN_BATCH_CHUNK_SIZE) {
        let mut sql = String::from(
            "SELECT id, sovereign_class, payload_blake3_digest IS NOT NULL \
             FROM memories WHERE id IN (",
        );
        for i in 0..chunk.len() {
            if i > 0 {
                sql.push_str(", ");
            }
            use std::fmt::Write as _;
            let _ = write!(&mut sql, "?{}", i + 1);
        }
        sql.push(')');
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::params_from_iter(chunk.iter().map(String::as_str)),
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                ))
            },
        )?;
        for row in rows {
            let (id, raw_class, has_digest) = row?;
            let class = ClassificationLevel::from_str_fail_closed(&raw_class);
            let explicit = has_digest || class != ClassificationLevel::Restricted;
            out.insert(id, (class, explicit));
        }
    }
    Ok(out)
}

/// Look up `memories.lifecycle_state` so callers refuse `CV-B2` overwrites on
/// frozen forensic rows (`tombstoned`/`quarantined`/`contaminated`, `W3-R2-C-M1`).
///
/// # Errors
/// Propagates SQLite query errors.
pub fn memory_lifecycle_state(conn: &Connection, memory_id: &str) -> Result<Option<String>> {
    conn.query_row(
        super::lifecycle_write::SQL_SELECT_LIFECYCLE_STATE_BY_ID,
        params![memory_id],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map_err(Into::into)
}

/// Verify that `skill_id` belongs to `(namespace, name)` before rollback (`W3-S1/C1`).
///
/// # Errors
/// Propagates SQLite query errors.
pub fn skill_matches_lineage(
    conn: &Connection,
    skill_id: &str,
    namespace: &str,
    name: &str,
) -> Result<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM skills WHERE id = ?1 AND namespace = ?2 AND name = ?3 LIMIT 1",
            params![skill_id, namespace, name],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

/// Walk `superseded_by` backward from `head_id` with a `HashSet` visited-set
/// cycle guard (`CV-B6`), skipping rolled-back predecessors (`rollback_of IS NOT NULL`)
/// so chained rollbacks target the last original non-rollback version.
fn immediate_predecessor_cycle_safe(conn: &Connection, head_id: &str) -> Option<String> {
    let mut visited = HashSet::new();
    visited.insert(head_id.to_string());
    let mut cursor = head_id.to_string();
    loop {
        let prev: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT id, rollback_of FROM skills \
                 WHERE superseded_by = ?1 \
                 ORDER BY created_at DESC, id DESC \
                 LIMIT 1",
                params![cursor],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let (prev_id, rollback_of) = prev?;
        if !visited.insert(prev_id.clone()) {
            return None;
        }
        if rollback_of.is_none() {
            return Some(prev_id);
        }
        cursor = prev_id;
    }
}

/// Execute atomic forward-only append rollback cloning `v1` → new `v3` row
/// (`rollback_of = v1`, `v3.superseded_by = NULL`, `v2.superseded_by = v3`)
/// gated by [`evaluate_skill_rollback`] (`CV-B6` + `M-15`).
///
/// Runs inside `BEGIN IMMEDIATE`; any refusal returns
/// [`SkillRollbackPersistence::Refused`] with zero database mutations.
///
/// # Errors
/// Propagates record-stop refusal or SQLite transaction / I/O errors.
pub fn append_skill_rollback_v3(
    conn: &Connection,
    namespace: &str,
    name: &str,
    profile: QuorumProfile,
    now_epoch_secs: u64,
    cooldown_secs: u64,
    clamp_abs_fixed: i64,
) -> Result<SkillRollbackPersistence> {
    super::record_stop::gate_storage_conn_rusqlite(conn)?;
    let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let c: &Connection = &tx;

    let head = c
        .query_row(
            "SELECT id, operator_signed, quarantined_until \
             FROM skills \
             WHERE namespace = ?1 AND name = ?2 AND superseded_by IS NULL \
             ORDER BY created_at DESC, id DESC \
             LIMIT 1",
            params![namespace, name],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? != 0,
                    r.get::<_, Option<i64>>(2)?
                        .and_then(|v| u64::try_from(v).ok()),
                ))
            },
        )
        .optional()?;

    let Some((head_id, operator_signed, quarantined_until)) = head else {
        return Ok(SkillRollbackPersistence::Refused(
            RollbackDecision::NoRollbackTarget,
        ));
    };

    let rollback_target_id = immediate_predecessor_cycle_safe(c, &head_id);
    let target = SkillEvolutionTarget {
        current_skill_id: head_id.clone(),
        rollback_target_id,
        operator_signed,
        quarantined_until_epoch_secs: quarantined_until,
    };

    let mut samples = Vec::new();
    {
        let mut stmt = c.prepare(
            "SELECT verifier_kind, model_family, verifier_pubkey, family_attested, \
                    pass, score_delta_fixed \
             FROM skill_outcomes \
             WHERE skill_id = ?1 \
             ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![&head_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, i64>(4)? != 0,
                r.get::<_, i64>(5)?,
            ))
        })?;
        for row in rows {
            let (vk_i64, model_family, verifier_pubkey, family_attested, pass, score_delta_fixed) =
                row?;
            let vk_byte = u8::try_from(vk_i64).context("skill_outcomes.verifier_kind range")?;
            let verifier_kind = VerifierKind::from_byte(vk_byte)?;
            samples.push(SkillOutcomeSample {
                verifier_kind,
                model_family,
                verifier_pubkey,
                family_attested,
                pass,
                score_delta_fixed,
            });
        }
    }

    let decision = evaluate_skill_rollback(
        &target,
        &samples,
        profile,
        now_epoch_secs,
        cooldown_secs,
        clamp_abs_fixed,
    );

    let RollbackDecision::EligibleForwardAppend {
        rollback_of,
        independent_count,
        negative_count,
        net_delta_fixed,
        quarantine_until_epoch_secs,
        ..
    } = decision
    else {
        return Ok(SkillRollbackPersistence::Refused(decision));
    };

    // Clone v1 fields verbatim into a brand-new v3 row (v1 is NEVER mutated).
    let new_id = Uuid::new_v4().to_string();
    let created_at = i64::try_from(now_epoch_secs).unwrap_or(i64::MAX);
    let q_until = i64::try_from(quarantine_until_epoch_secs).unwrap_or(i64::MAX);

    let inserted = c.execute(
        "INSERT INTO skills \
             (id, namespace, name, description, license, compatibility, \
              allowed_tools, metadata, body_blob, digest, signature, \
              signing_agent, created_at, superseded_by, rollback_of, \
              operator_signed, quarantined_until) \
         SELECT ?1, namespace, name, description, license, compatibility, \
                allowed_tools, metadata, body_blob, digest, signature, \
                signing_agent, ?2, NULL, id, operator_signed, ?3 \
         FROM skills WHERE id = ?4",
        params![new_id, created_at, q_until, rollback_of],
    )?;
    if inserted == 0 {
        return Err(anyhow!("rollback target row disappeared: {rollback_of}"));
    }

    // Copy v1 resources onto v3.
    c.execute(
        "INSERT INTO skill_resources \
             (skill_id, resource_path, resource_kind, content_blob, digest, signature) \
         SELECT ?1, resource_path, resource_kind, content_blob, digest, signature \
         FROM skill_resources WHERE skill_id = ?2",
        params![new_id, rollback_of],
    )?;

    // Advance v2's forward pointer to v3 (v1 stays untouched).
    c.execute(
        "UPDATE skills SET superseded_by = ?1 WHERE id = ?2",
        params![new_id, head_id],
    )?;

    tx.commit()?;
    Ok(SkillRollbackPersistence::RolledBack {
        new_skill_id: new_id,
        rollback_of,
        prior_head_id: head_id,
        independent_count,
        negative_count,
        net_delta_fixed,
        quarantine_until_epoch_secs,
    })
}

#[cfg(test)]
#[path = "cv_b2_b5_b6_tests.rs"]
mod tests;

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 `v110` (#10765, #10806) — SQLite storage implementation for:
//! - `CV-B2` Option B: additive metadata columns on `memories` + 1:1
//!   `memory_payloads` BLOB sidecar (keeping `memories.content TEXT NOT NULL DEFAULT ''`
//!   intact) + validation triggers + `#10040` attestation fold over
//!   `(payload_encoding, payload_blake3_digest)`.
//! - `CV-B5` Option A: `sovereign_clearance_grants` table + `BEFORE UPDATE`
//!   monotonic `sovereign_class` downgrade refusal trigger.
//! - `CV-B6` Option A: forward-only append rollback persistence cloning
//!   `v1` → new `v3` row (`rollback_of = v1`, `superseded_by = NULL`,
//!   `v2.superseded_by = v3`) with visited-set cycle safety and `M-15`
//!   `operator_signed` constitutional protection.

use std::collections::HashSet;

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use uuid::Uuid;

use ai_memory_core::models::payload_encoding::{
    MemoryPayload, PAYLOAD_DIGEST_LEN, PayloadEncoding, verify_payload_digest,
};
use ai_memory_core::models::sovereign_class::ClassificationLevel;
use ai_memory_core::models::verifier_kind::{QuorumProfile, VerifierKind};
use ai_memory_sal::sal_v110::{
    COL_OPERATOR_SIGNED, COL_PAYLOAD_BLAKE3_DIGEST, COL_PAYLOAD_ENCODING, COL_QUARANTINED_UNTIL,
    COL_ROLLBACK_OF, COL_SOVEREIGN_CLASS, COL_VERIFIER_KIND, COL_VERIFIER_MODEL_FAMILY,
    MemoryPayloadRecord, RollbackDecision, SkillEvolutionTarget, SkillOutcomeSample,
    SkillRollbackPersistence, build_memory_payload_record, compute_payload_attest_fold,
    evaluate_skill_rollback,
};

/// Canonical SQLite `v110` DDL twin (`migrations/sqlite/0093_v110_cv_b2_b5_b6_storage.sql`).
pub const MIGRATION_V110_SQLITE: &str = include_str!(concat!(
    env!("AI_MEMORY_WORKSPACE_ROOT"),
    "/migrations/sqlite/0093_v110_cv_b2_b5_b6_storage.sql"
));

fn existing_columns(conn: &Connection, table: &str) -> Result<HashSet<String>> {
    let mut cols = HashSet::new();
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        cols.insert(row.get::<_, String>(1)?);
    }
    Ok(cols)
}

/// Apply schema migration `v110` on SQLite (idempotent `PRAGMA table_info`
/// column guards + `CREATE TABLE/TRIGGER IF NOT EXISTS`).
///
/// # Errors
/// Propagates any SQLite pragma, `ALTER TABLE`, or trigger-creation error.
pub(super) fn migrate_v110(conn: &Connection) -> Result<()> {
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

    conn.execute_batch(MIGRATION_V110_SQLITE)?;
    Ok(())
}

/// Persist a typed [`MemoryPayload`] and its `v110` classification/verifier
/// metadata onto an existing `memories` row plus the 1:1 `memory_payloads`
/// sidecar (`CV-B2`), returning the record including its `#10040` attestation
/// fold over `(payload_encoding, payload_blake3_digest)`.
///
/// Keeps `memories.content TEXT NOT NULL DEFAULT ''` intact (`""` for sidecar
/// encodings, UTF-8 text for [`MemoryPayload::Text`]).
///
/// # Errors
/// Propagates JSON-encoding, SQLite trigger validation, or I/O errors.
pub fn store_memory_payload(
    conn: &Connection,
    memory_id: &str,
    payload: &MemoryPayload,
    sovereign_class: ClassificationLevel,
    verifier_kind: Option<VerifierKind>,
    verifier_model_family: Option<&str>,
) -> Result<MemoryPayloadRecord> {
    let rec = build_memory_payload_record(
        memory_id,
        payload,
        sovereign_class,
        verifier_kind,
        verifier_model_family,
    )?;
    let vk_int = rec.verifier_kind.map(|k| i64::from(k.as_byte()));

    // Clear any prior sidecar row BEFORE updating `payload_encoding` back to
    // `utf8_text` so the sidecar validation trigger never sees a stale blob.
    if rec.sidecar_bytes.is_none() {
        conn.execute(
            "DELETE FROM memory_payloads WHERE memory_id = ?1",
            params![memory_id],
        )?;
    }

    let updated = conn.execute(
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
        conn.execute(
            "INSERT INTO memory_payloads (memory_id, payload_bytes) VALUES (?1, ?2) \
             ON CONFLICT(memory_id) DO UPDATE SET payload_bytes = excluded.payload_bytes",
            params![memory_id, bytes.as_slice()],
        )?;
    }
    Ok(rec)
}

/// Load and BLAKE3-verify a typed [`MemoryPayload`] and its `#10040`
/// attestation fold (`CV-B2`). Fails closed on unknown encoding, missing
/// sidecar blob, or digest mismatch.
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
    let sovereign_class = ClassificationLevel::from_str_strict(&class_raw)?;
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
        other => {
            return Err(anyhow!(
                "sidecar decode not wired for encoding {} in Wave 2",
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

/// Record a dual-operator clearance grant in `sovereign_clearance_grants`
/// linking a non-empty `audit_event_id` so the `CV-B5` SQL `BEFORE UPDATE`
/// trigger permits a reviewed classification downgrade.
///
/// # Errors
/// Fails closed if `op1_pubkey == op2_pubkey`, any key is empty, or
/// `audit_event_id` is blank.
pub fn record_clearance_grant(
    conn: &Connection,
    grant_id: &str,
    memory_id: &str,
    target_class: ClassificationLevel,
    op1_pubkey: &[u8],
    op2_pubkey: &[u8],
    audit_event_id: &str,
) -> Result<()> {
    if op1_pubkey.is_empty() || op2_pubkey.is_empty() || op1_pubkey == op2_pubkey {
        return Err(anyhow!(
            "sovereign clearance grant requires two distinct non-empty operator pubkeys"
        ));
    }
    if audit_event_id.trim().is_empty() {
        return Err(anyhow!(
            "sovereign clearance grant requires a non-empty audit_event_id"
        ));
    }
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO sovereign_clearance_grants \
             (id, memory_id, target_class, op1_pubkey, op2_pubkey, audit_event_id, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            grant_id,
            memory_id,
            target_class.as_str(),
            op1_pubkey,
            op2_pubkey,
            audit_event_id.trim(),
            now,
        ],
    )?;
    Ok(())
}

/// Append a `D7` outcome row into the append-only `skill_outcomes` table (`CV-B6`).
///
/// # Errors
/// Propagates SQLite constraint/foreign-key errors.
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
    let now = Utc::now().to_rfc3339();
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

/// Walk `superseded_by` backward from `head_id` with a `HashSet` visited-set
/// cycle guard (`CV-B6`) and return the immediate predecessor id if any.
fn immediate_predecessor_cycle_safe(conn: &Connection, head_id: &str) -> Option<String> {
    let mut visited = HashSet::new();
    visited.insert(head_id.to_string());
    let prev: Option<String> = conn
        .query_row(
            "SELECT id FROM skills WHERE superseded_by = ?1 LIMIT 1",
            params![head_id],
            |r| r.get(0),
        )
        .ok();
    match prev {
        Some(p) if visited.insert(p.clone()) => Some(p),
        _ => None,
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
/// Propagates SQLite transaction or I/O errors.
pub fn append_skill_rollback_v3(
    conn: &Connection,
    namespace: &str,
    name: &str,
    profile: QuorumProfile,
    now_epoch_secs: u64,
    cooldown_secs: u64,
    clamp_abs_fixed: i64,
) -> Result<SkillRollbackPersistence> {
    let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let c: &Connection = &tx;

    let head = c
        .query_row(
            "SELECT id, operator_signed, quarantined_until \
             FROM skills \
             WHERE namespace = ?1 AND name = ?2 AND superseded_by IS NULL \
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
mod tests {
    use super::*;
    use ai_memory_sal::sal_v110::{DEFAULT_DELTA_CLAMP_FIXED, DEFAULT_QUARANTINE_COOLDOWN_SECS};

    fn open_memory() -> Result<Connection> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(crate::storage::migrations::SCHEMA)?;
        conn.execute("DELETE FROM schema_version", [])?;
        conn.execute("INSERT INTO schema_version (version) VALUES (0)", [])?;
        crate::storage::migrations::migrate(&conn)?;
        Ok(conn)
    }

    fn insert_base_memory(conn: &Connection, id: &str, content: &str) {
        conn.execute(
            "INSERT INTO memories (id, tier, namespace, title, content, created_at, updated_at) \
             VALUES (?1, 'long', 'global', ?1, ?2, '2026-12-22T00:00:00Z', '2026-12-22T00:00:00Z')",
            params![id, content],
        )
        .unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_skill(
        conn: &Connection,
        id: &str,
        ns: &str,
        name: &str,
        desc: &str,
        body: &[u8],
        operator_signed: bool,
        superseded_by: Option<&str>,
    ) {
        conn.execute(
            "INSERT INTO skills \
                 (id, namespace, name, description, body_blob, digest, created_at, \
                  superseded_by, operator_signed) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1000, ?7, ?8)",
            params![
                id,
                ns,
                name,
                desc,
                body,
                &[0xaa_u8; 32][..],
                superseded_by,
                i64::from(operator_signed)
            ],
        )
        .unwrap();
    }

    fn llm_sample(
        family: Option<&str>,
        pk: &[u8],
        attested: bool,
        pass: bool,
        delta: i64,
    ) -> SkillOutcomeSample {
        SkillOutcomeSample {
            verifier_kind: VerifierKind::DistinctModelFamily,
            model_family: family.map(ToOwned::to_owned),
            verifier_pubkey: pk.to_vec(),
            family_attested: attested,
            pass,
            score_delta_fixed: delta,
        }
    }

    #[test]
    fn v110_migration_is_idempotent_and_keeps_content_column() {
        let conn = open_memory().unwrap();
        // Re-running migrate_v110 must succeed idempotently.
        migrate_v110(&conn).unwrap();
        migrate_v110(&conn).unwrap();

        let cols = existing_columns(&conn, "memories").unwrap();
        for required in [
            "content",
            COL_PAYLOAD_ENCODING,
            COL_PAYLOAD_BLAKE3_DIGEST,
            COL_SOVEREIGN_CLASS,
            COL_VERIFIER_KIND,
            COL_VERIFIER_MODEL_FAMILY,
        ] {
            assert!(cols.contains(required), "missing memories.{required}");
        }
    }

    #[test]
    fn cv_b2_payload_sidecar_cascade_triggers_and_attestation_fold() {
        let conn = open_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        insert_base_memory(&conn, "m-bin", "old");

        let raw = vec![0xde, 0xad, 0xbe, 0xef];
        let payload = MemoryPayload::BinaryBlob(raw.clone());
        let stored = store_memory_payload(
            &conn,
            "m-bin",
            &payload,
            ClassificationLevel::Restricted,
            Some(VerifierKind::DistinctModelFamily),
            Some("anthropic/claude-opus-4"),
        )
        .unwrap();
        assert_eq!(stored.content_projection, "");
        assert_eq!(
            stored.attestation_fold,
            compute_payload_attest_fold(PayloadEncoding::BinaryBlob, &stored.payload_blake3_digest)
        );

        let (loaded, lrec) = load_memory_payload(&conn, "m-bin").unwrap().unwrap();
        assert_eq!(loaded, payload);
        assert_eq!(lrec.content_projection, "");
        assert_eq!(lrec.verifier_model_family.as_deref(), Some("claude"));
        assert_eq!(lrec.attestation_fold, stored.attestation_fold);

        // Tampered sidecar bytes must fail closed on load (BLAKE3 mismatch).
        conn.execute(
            "UPDATE memory_payloads SET payload_bytes = ?1 WHERE memory_id = 'm-bin'",
            params![&[0xde_u8, 0xad, 0xbe, 0x00][..]],
        )
        .unwrap();
        assert!(load_memory_payload(&conn, "m-bin").is_err());

        // ON DELETE CASCADE drops the 1:1 sidecar row automatically.
        conn.execute("DELETE FROM memories WHERE id = 'm-bin'", [])
            .unwrap();
        let sidecar_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM memory_payloads WHERE memory_id = 'm-bin'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sidecar_count, 0);

        // Trigger refuses attaching a sidecar row to a utf8_text memory.
        insert_base_memory(&conn, "m-txt", "plain");
        assert!(
            conn.execute(
                "INSERT INTO memory_payloads (memory_id, payload_bytes) VALUES ('m-txt', X'0102')",
                [],
            )
            .is_err()
        );
        // Trigger refuses invalid verifier_kind and digest length.
        assert!(
            conn.execute(
                "UPDATE memories SET verifier_kind = 9 WHERE id = 'm-txt'",
                [],
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE memories SET payload_blake3_digest = X'0102' WHERE id = 'm-txt'",
                [],
            )
            .is_err()
        );
    }

    #[test]
    fn cv_b5_sovereign_class_trigger_blocks_silent_downgrade_and_allows_dual_op() {
        let conn = open_memory().unwrap();
        insert_base_memory(&conn, "m-sov", "secret");

        // Default is restricted; silent downgrade to internal MUST abort.
        assert!(
            conn.execute(
                "UPDATE memories SET sovereign_class = 'internal' WHERE id = 'm-sov'",
                [],
            )
            .is_err()
        );

        // Same-key or empty-audit clearance grant MUST be rejected.
        assert!(
            record_clearance_grant(
                &conn,
                "g-bad-1",
                "m-sov",
                ClassificationLevel::Internal,
                b"pk-1",
                b"pk-1",
                "evt-1",
            )
            .is_err()
        );
        assert!(
            record_clearance_grant(
                &conn,
                "g-bad-2",
                "m-sov",
                ClassificationLevel::Internal,
                b"pk-1",
                b"pk-2",
                "   ",
            )
            .is_err()
        );

        // Valid dual-operator clearance grant allows ONLY that target class.
        record_clearance_grant(
            &conn,
            "g-ok",
            "m-sov",
            ClassificationLevel::Internal,
            b"pk-1",
            b"pk-2",
            "audit-evt-42",
        )
        .unwrap();
        assert!(
            conn.execute(
                "UPDATE memories SET sovereign_class = 'public' WHERE id = 'm-sov'",
                [],
            )
            .is_err()
        );
        conn.execute(
            "UPDATE memories SET sovereign_class = 'internal' WHERE id = 'm-sov'",
            [],
        )
        .unwrap();

        // Upgrades (internal -> restricted) are always permitted without a grant.
        conn.execute(
            "UPDATE memories SET sovereign_class = 'restricted' WHERE id = 'm-sov'",
            [],
        )
        .unwrap();
    }

    #[test]
    fn cv_b6_forward_only_rollback_clones_v1_protects_m15_and_handles_cycles() {
        let conn = open_memory().unwrap();
        insert_skill(
            &conn, "sk-v1", "global", "deploy", "v1-desc", b"v1-body", false, None,
        );
        conn.execute(
            "INSERT INTO skill_resources (skill_id, resource_path, resource_kind, content_blob) \
             VALUES ('sk-v1', 'scripts/run.sh', 'script', X'aabb')",
            [],
        )
        .unwrap();
        insert_skill(
            &conn, "sk-v2", "global", "deploy", "v2-desc", b"v2-body", false, None,
        );
        conn.execute(
            "UPDATE skills SET superseded_by = 'sk-v2' WHERE id = 'sk-v1'",
            [],
        )
        .unwrap();

        // Only 2 independent outcomes -> refused, zero writes.
        record_skill_outcome(
            &conn,
            "o1",
            "sk-v2",
            2,
            &llm_sample(Some("claude"), b"k1", true, false, -5_000),
            "bench",
            "gen-1",
            0,
            None,
        )
        .unwrap();
        record_skill_outcome(
            &conn,
            "o2",
            "sk-v2",
            2,
            &llm_sample(Some("claude-haiku-4"), b"k2", true, false, -5_000), // echo!
            "bench",
            "gen-1",
            0,
            None,
        )
        .unwrap();
        record_skill_outcome(
            &conn,
            "o3",
            "sk-v2",
            2,
            &llm_sample(Some("gemini"), b"k3", true, false, -5_000),
            "bench",
            "gen-1",
            0,
            None,
        )
        .unwrap();

        // skill_outcomes is append-only (UPDATE/DELETE refused by trigger).
        assert!(
            conn.execute("UPDATE skill_outcomes SET pass = 1 WHERE id = 'o1'", [])
                .is_err()
        );
        assert!(
            conn.execute("DELETE FROM skill_outcomes WHERE id = 'o1'", [])
                .is_err()
        );

        let refused = append_skill_rollback_v3(
            &conn,
            "global",
            "deploy",
            QuorumProfile::HardEnforced,
            2_000,
            DEFAULT_QUARANTINE_COOLDOWN_SECS,
            DEFAULT_DELTA_CLAMP_FIXED,
        )
        .unwrap();
        assert_eq!(
            refused,
            SkillRollbackPersistence::Refused(RollbackDecision::InsufficientIndependentEvidence {
                independent_count: 2,
                required: 3,
            })
        );

        // Add 3rd independent outcome (deterministic tool) -> forward-only append v3.
        record_skill_outcome(
            &conn,
            "o4",
            "sk-v2",
            2,
            &SkillOutcomeSample {
                verifier_kind: VerifierKind::DeterministicTool,
                model_family: None,
                verifier_pubkey: b"tool-1".to_vec(),
                family_attested: false,
                pass: true,
                score_delta_fixed: 1_000,
            },
            "bench",
            "gen-1",
            0,
            None,
        )
        .unwrap();

        let rolled = append_skill_rollback_v3(
            &conn,
            "global",
            "deploy",
            QuorumProfile::HardEnforced,
            2_000,
            DEFAULT_QUARANTINE_COOLDOWN_SECS,
            DEFAULT_DELTA_CLAMP_FIXED,
        )
        .unwrap();
        let SkillRollbackPersistence::RolledBack {
            new_skill_id,
            rollback_of,
            prior_head_id,
            independent_count,
            negative_count,
            net_delta_fixed,
            quarantine_until_epoch_secs,
        } = rolled
        else {
            panic!("expected RolledBack, got {rolled:?}");
        };
        assert_eq!(rollback_of, "sk-v1");
        assert_eq!(prior_head_id, "sk-v2");
        assert_eq!(independent_count, 3);
        assert_eq!(negative_count, 2);
        assert_eq!(net_delta_fixed, -9_000);
        assert_eq!(quarantine_until_epoch_secs, 5_600);

        // Verify v3 clones v1 verbatim, v3.superseded_by IS NULL, v2.superseded_by = v3,
        // and v1 is untouched.
        let (v3_desc, v3_body, v3_sup, v3_rb): (String, Vec<u8>, Option<String>, Option<String>) =
            conn.query_row(
                "SELECT description, body_blob, superseded_by, rollback_of FROM skills WHERE id = ?1",
                params![new_skill_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(v3_desc, "v1-desc");
        assert_eq!(v3_body, b"v1-body");
        assert_eq!(v3_sup, None);
        assert_eq!(v3_rb.as_deref(), Some("sk-v1"));

        let v2_sup: Option<String> = conn
            .query_row(
                "SELECT superseded_by FROM skills WHERE id = 'sk-v2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v2_sup.as_deref(), Some(new_skill_id.as_str()));

        let v1_sup: Option<String> = conn
            .query_row(
                "SELECT superseded_by FROM skills WHERE id = 'sk-v1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v1_sup.as_deref(), Some("sk-v2"));

        // v1 resources were copied to v3.
        let v3_res_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM skill_resources WHERE skill_id = ?1",
                params![new_skill_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v3_res_count, 1);

        // Cooldown refuses immediate re-rollback on v3.
        let cooling = append_skill_rollback_v3(
            &conn,
            "global",
            "deploy",
            QuorumProfile::HardEnforced,
            2_500,
            DEFAULT_QUARANTINE_COOLDOWN_SECS,
            DEFAULT_DELTA_CLAMP_FIXED,
        )
        .unwrap();
        assert_eq!(
            cooling,
            SkillRollbackPersistence::Refused(RollbackDecision::InCooldown {
                quarantined_until_epoch_secs: 5_600
            })
        );

        // M-15: operator_signed skill is NEVER rolled back.
        insert_skill(
            &conn,
            "op-v1",
            "global",
            "const-skill",
            "v1",
            b"1",
            true,
            None,
        );
        insert_skill(
            &conn,
            "op-v2",
            "global",
            "const-skill",
            "v2",
            b"2",
            true,
            None,
        );
        conn.execute(
            "UPDATE skills SET superseded_by = 'op-v2' WHERE id = 'op-v1'",
            [],
        )
        .unwrap();
        let m15 = append_skill_rollback_v3(
            &conn,
            "global",
            "const-skill",
            QuorumProfile::HardEnforced,
            2_000,
            DEFAULT_QUARANTINE_COOLDOWN_SECS,
            DEFAULT_DELTA_CLAMP_FIXED,
        )
        .unwrap();
        assert_eq!(
            m15,
            SkillRollbackPersistence::Refused(RollbackDecision::ProtectedConstitutional)
        );

        // Cycle safety: self-loop returns None instead of looping.
        insert_skill(
            &conn,
            "cyc-1",
            "global",
            "cyc",
            "c",
            b"c",
            false,
            Some("cyc-1"),
        );
        assert_eq!(immediate_predecessor_cycle_safe(&conn, "cyc-1"), None);
    }
}

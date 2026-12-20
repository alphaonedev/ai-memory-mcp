// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10646` `G-03b` / `#3266` R1 — Multi-writer / distinct-model corroboration
//! gate and non-operator confidence/priority/tier write caps.
//!
//! # Architecture
//!
//! All corroboration state is stored backward-compatibly inside the memory's
//! JSON metadata under [`CORROBORATION_METADATA_KEY`] (`metadata.corroboration`)
//! with zero destructive schema migrations.
//!
//! * **State machine ([`CorroborationStatus`]):** `Asserted -> Corroborated ->
//!   Established`. Monotonic — once a memory reaches `Established` it never
//!   regresses.
//! * **Anti-Sybil / self-corroboration rejection:** A writer cannot corroborate
//!   its own memory (`writer_id == author_id`) and cannot corroborate the same
//!   memory twice (`distinct_writers.contains(writer_id)`). Both are refused
//!   with typed errors without mutating the row or incrementing counters.
//! * **Distinct-model-family weighting:** Corroboration from a new normalized
//!   model family (`claude`, `gpt`, `gemini`, `grok`, `llama`, ...) contributes
//!   full weight (`1.0`). Corroboration from an already-represented model family
//!   applies the configurable [`config::ResolvedCorroborationConfig::same_model_family_discount`]
//!   (default `0.5`) so monoculture echo cannot trivially reach `Established`.
//!   Reaching `required_corroboration` distinct writers promotes `Asserted ->
//!   Corroborated`; reaching `required_corroboration` effective weight with
//!   `>= 2` distinct model families — OR explicit operator/admin endorsement —
//!   promotes to `Established`.
//! * **Non-operator write caps:** When `cap_non_operator_writes` is enabled,
//!   non-operator callers have `CallerProvided` confidence clamped to
//!   `non_operator_max_confidence` (`0.75`), priority clamped to
//!   `non_operator_max_priority` (`7`), and direct `tier = "long"` writes
//!   downgraded to `tier = "mid"` until corroborated or explicitly promoted.
//!   Operator/admin callers bypass these caps and retain the full range.

pub mod config;
mod scoring;

use crate::models::{ConfidenceSource, LifecycleState, Memory, Tier};
use serde_json::{Value, json};

pub use config::{
    CorroborationConfig, DEFAULT_CAP_NON_OPERATOR_WRITES, DEFAULT_NON_OPERATOR_MAX_CONFIDENCE,
    DEFAULT_NON_OPERATOR_MAX_PRIORITY, DEFAULT_REQUIRE_CORROBORATION,
    DEFAULT_SAME_MODEL_FAMILY_DISCOUNT, ENV_CAP_NON_OPERATOR_WRITES,
    ENV_NON_OPERATOR_MAX_CONFIDENCE, ENV_NON_OPERATOR_MAX_PRIORITY, ENV_REQUIRE_CORROBORATION,
    ENV_SAME_MODEL_FAMILY_DISCOUNT, MAX_REQUIRE_CORROBORATION, MIN_ACTIVE_CORROBORATION_THRESHOLD,
    ResolvedCorroborationConfig, active_corroboration_config, boot_corroboration_config,
    resolve_corroboration_config, set_boot_corroboration_config,
};
pub use scoring::{normalize_model_family, parse_model_family, validate_corroborate_input};

pub use crate::store::sal_signals::corroboration_error_codes as error_codes;
pub use crate::store::sal_signals::{
    CORROBORATION_METADATA_KEY, CORROBORATION_TRACE_TARGET, CorroborateInput, CorroborationEntry,
    CorroborationError, CorroborationOutcome, CorroborationRecord, CorroborationStatus,
    FIELD_PREVIOUS_STATUS, FULL_CORROBORATION_WEIGHT, MAX_CORROBORATION_ENTRIES,
    MAX_EVIDENCE_BYTES, MAX_MODEL_FAMILY_BYTES, MIN_DISTINCT_MODEL_FAMILIES_FOR_ESTABLISHED,
    MODEL_FAMILY_METADATA_KEY, corroboration_now,
};

/// Inspect a memory's `metadata` and return its parsed [`CorroborationStatus`]
/// if a valid [`CORROBORATION_METADATA_KEY`] object is present.
#[must_use]
pub fn corroboration_status_from_metadata(metadata: &Value) -> Option<CorroborationStatus> {
    metadata
        .get(CORROBORATION_METADATA_KEY)
        .and_then(|c| c.get("status"))
        .and_then(Value::as_str)
        .and_then(CorroborationStatus::from_str_opt)
}

/// Returns `true` when `lifecycle_state` is eligible for corroboration.
/// Contained or deleted states (`quarantined`, `contaminated`, `tombstoned`)
/// cannot be corroborated.
pub use crate::store::sal_signals::lifecycle_allows_corroboration;

/// Scrub any caller-supplied `metadata.corroboration` before server stamping so
/// a non-operator cannot forge `status: "established"` at create time.
pub fn strip_caller_corroboration_metadata(metadata: &mut Value) {
    if let Some(obj) = metadata.as_object_mut() {
        obj.remove(CORROBORATION_METADATA_KEY);
    }
}

/// Preserve the authoritative stored `metadata.corroboration` across a
/// caller-initiated update so a caller cannot overwrite corroboration state via
/// `PUT /memories/{id}` or `memory_update`.
pub fn preserve_corroboration_metadata(existing: &Value, incoming: &mut Value) {
    if let Some(obj) = incoming.as_object_mut() {
        match existing.get(CORROBORATION_METADATA_KEY) {
            Some(stored) => {
                obj.insert(CORROBORATION_METADATA_KEY.to_string(), stored.clone());
            }
            None => {
                obj.remove(CORROBORATION_METADATA_KEY);
            }
        }
    }
}

/// Summary of write-time caps applied to a non-operator memory write.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WriteCapOutcome {
    /// `true` if `confidence` was clamped down.
    pub confidence_capped: bool,
    /// `true` if `priority` was clamped down.
    pub priority_capped: bool,
    /// `true` if `tier = "long"` was downgraded to `tier = "mid"`.
    pub tier_downgraded: bool,
    /// `true` if initial `metadata.corroboration` (`asserted`) was stamped.
    pub corroboration_initialized: bool,
}

/// Apply `#10646` `G-03b` non-operator write caps and initial corroboration
/// metadata onto a newly built [`Memory`] before persistence.
///
/// * Operator/admin callers (`is_operator == true`) bypass all caps and keep
///   full confidence/priority/tier range.
/// * Non-operator callers ALWAYS have caller-supplied `metadata.corroboration`
///   scrubbed to prevent status forgery.
/// * When `policy.cap_non_operator_writes` is enabled for a non-operator:
///   - `CallerProvided` confidence is clamped to `<= policy.non_operator_max_confidence`,
///   - `priority` is clamped to `<= policy.non_operator_max_priority`,
///   - `Tier::Long` is downgraded to `Tier::Mid` (and `expires_at` is
///     recomputed using `mid_ttl_secs` when the original `Long` write had no
///     expiry).
/// * When `policy.corroboration_gate_enabled()` (`require_corroboration >= 2`),
///   non-operator writes are stamped with `metadata.corroboration` in
///   `Asserted` state (`required_corroboration = N`).
#[must_use]
pub fn apply_create_corroboration_policy(
    mem: &mut Memory,
    author_id: &str,
    is_operator: bool,
    policy: ResolvedCorroborationConfig,
    mid_ttl_secs: Option<i64>,
    now: &chrono::DateTime<chrono::Utc>,
) -> WriteCapOutcome {
    let mut outcome = WriteCapOutcome::default();

    // Always prevent caller-forged `metadata.corroboration` on create.
    strip_caller_corroboration_metadata(&mut mem.metadata);

    if is_operator {
        return outcome;
    }

    if policy.cap_non_operator_writes {
        if mem.confidence_source == ConfidenceSource::CallerProvided
            && mem.confidence > policy.non_operator_max_confidence
        {
            mem.confidence = policy.non_operator_max_confidence;
            outcome.confidence_capped = true;
        }
        if mem.priority > policy.non_operator_max_priority {
            mem.priority = policy.non_operator_max_priority;
            outcome.priority_capped = true;
        }
        if mem.tier == Tier::Long {
            mem.tier = Tier::Mid;
            if mem.expires_at.is_none()
                && let Some(secs) = mid_ttl_secs
            {
                mem.expires_at = Some((*now + chrono::Duration::seconds(secs)).to_rfc3339());
            }
            outcome.tier_downgraded = true;
        }
    }

    if policy.corroboration_gate_enabled() {
        let author_model = mem
            .metadata
            .get(MODEL_FAMILY_METADATA_KEY)
            .and_then(Value::as_str)
            .map(str::to_string);
        let initial = CorroborationRecord::initial(
            Some(author_id),
            author_model.as_deref(),
            policy.require_corroboration,
            policy.same_model_family_discount,
        );
        if let (Some(obj), Ok(val)) = (mem.metadata.as_object_mut(), serde_json::to_value(initial))
        {
            obj.insert(CORROBORATION_METADATA_KEY.to_string(), val);
            outcome.corroboration_initialized = true;
        }
    }

    outcome
}

/// Apply `#10646` `G-03b` non-operator caps on an in-place update (`PUT
/// /memories/{id}` or `memory_update`) so a non-operator cannot bypass create
/// caps by storing capped fields and immediately updating them upward.
///
/// * Operator/admin callers bypass all caps.
/// * Non-operator updates cannot set `tier = "long"` unless the existing row is
///   already `Corroborated` or `Established`.
/// * If `incoming_metadata` is supplied, the existing row's
///   `metadata.corroboration` is preserved verbatim so updates cannot forge it.
pub fn apply_update_corroboration_policy(
    existing_metadata: Option<&Value>,
    tier: &mut Option<Tier>,
    priority: &mut Option<i32>,
    confidence: &mut Option<f64>,
    incoming_metadata: &mut Option<Value>,
    is_operator: bool,
    policy: ResolvedCorroborationConfig,
) -> WriteCapOutcome {
    let mut outcome = WriteCapOutcome::default();

    if let Some(meta) = incoming_metadata.as_mut() {
        let empty = json!({});
        preserve_corroboration_metadata(existing_metadata.unwrap_or(&empty), meta);
    }

    if is_operator || !policy.cap_non_operator_writes {
        return outcome;
    }

    if let Some(conf) = confidence.as_mut()
        && *conf > policy.non_operator_max_confidence
    {
        *conf = policy.non_operator_max_confidence;
        outcome.confidence_capped = true;
    }
    if let Some(prio) = priority.as_mut()
        && *prio > policy.non_operator_max_priority
    {
        *prio = policy.non_operator_max_priority;
        outcome.priority_capped = true;
    }
    if matches!(tier, Some(Tier::Long)) {
        let already_corroborated = existing_metadata
            .and_then(corroboration_status_from_metadata)
            .is_some_and(CorroborationStatus::is_corroborated_or_higher);
        if !already_corroborated {
            *tier = Some(Tier::Mid);
            outcome.tier_downgraded = true;
        }
    }

    outcome
}

/// Canonical JSON pre-image hashed into the `memory.corroborated` signed audit
/// event on both SQLite and PostgreSQL.
///
/// # Errors
///
/// Propagates serialization failure rather than committing a wrong hash.
pub fn corroboration_audit_payload(
    memory_id: &str,
    writer_id: &str,
    previous_status: CorroborationStatus,
    record: &CorroborationRecord,
    model_family: Option<&str>,
    source_memory_id: Option<&str>,
    operator_endorsed: bool,
    timestamp: &str,
) -> Result<Vec<u8>, CorroborationError> {
    let canonical = json!({
        "action": crate::signed_events::event_types::MEMORY_CORROBORATED,
        "memory_id": memory_id,
        "writer_id": writer_id,
        (FIELD_PREVIOUS_STATUS): previous_status.as_str(),
        "status": record.status.as_str(),
        "distinct_writers": record.distinct_writers.len(),
        "distinct_model_families": record.distinct_model_families.len(),
        "required_corroboration": record.required_corroboration,
        "effective_weight": record.effective_weight,
        (MODEL_FAMILY_METADATA_KEY): model_family,
        "source_memory_id": source_memory_id,
        "operator_endorsed": operator_endorsed,
        "timestamp": timestamp,
    });
    serde_json::to_vec(&canonical).map_err(|e| CorroborationError::Storage(e.to_string()))
}

/// Atomically corroborate a memory on SQLite:
///
/// 1. Record-stop gate at brace depth 1 (`gate_storage_conn`, B7 compliant).
/// 2. Validate input shape (`validate_corroborate_input`).
/// 3. Inside `BEGIN IMMEDIATE` (`in_write_txn`):
///    - Read target row's `lifecycle_state`, `metadata`, `version`; reject
///      missing or contained rows.
///    - Optionally verify `source_memory_id` exists.
///    - Apply corroboration state machine (reject self-corroboration and
///      duplicate writer without mutating state).
///    - Update `metadata.corroboration` atomically via SQLite `json_set`
///      (preserving all unrelated metadata keys) and bump `version`.
///    - Optionally insert a `related_to` link `source_memory_id -> memory_id`
///      when `source_memory_id` is supplied.
///    - Append a signed `memory.corroborated` audit event on the same
///      transaction.
/// 4. Emit the pending audit anchor AFTER transaction commit (`#7241`).
///
/// # Errors
///
/// Returns a typed [`CorroborationError`] covering record-stop, validation,
/// missing target/source, self/duplicate corroboration, containment state,
/// entry cap, or storage failure.
impl From<crate::storage::StorageError> for CorroborationError {
    fn from(err: crate::storage::StorageError) -> Self {
        match err {
            crate::storage::StorageError::RecordStopped { .. }
            | crate::storage::StorageError::RecordStopIndeterminate { .. }
            | crate::storage::StorageError::AuditTrailUnavailable { .. }
            | crate::storage::StorageError::SchemaAheadOfBinary { .. } => Self::RecordStopped {
                reason: err.to_string(),
            },
            other => Self::Storage(other.to_string()),
        }
    }
}

#[cfg(feature = "sal")]
impl From<crate::store::StoreError> for CorroborationError {
    fn from(err: crate::store::StoreError) -> Self {
        match err {
            crate::store::StoreError::Stopped { .. }
            | crate::store::StoreError::AuditTrailUnavailable { .. }
            | crate::store::StoreError::SchemaAheadOfBinary { .. } => Self::RecordStopped {
                reason: err.to_string(),
            },
            other => Self::Storage(other.to_string()),
        }
    }
}

/// Enforce fail-closed caller read visibility for a corroboration target or
/// `source_memory_id` via the canonical [`crate::visibility::is_readable_on_query`]
/// predicate.
///
/// Trusted operator/admin callers (`operator_endorsed == true`) bypass
/// per-agent visibility scoping; every non-operator caller MUST be able to read
/// the row under `is_readable_on_query(&probe, Some(writer_id), None)` (which
/// rejects cross-tenant `private`/subtree rows AND substrate namespaces).
/// Denials map to `MemoryNotFound` / `SourceMemoryNotFound` so private memory
/// existence or lifecycle state is never leaked (zero existence oracle).
pub(crate) fn caller_can_read_for_corroboration(
    id: &str,
    namespace: &str,
    metadata: &Value,
    writer_id: &str,
    operator_endorsed: bool,
) -> bool {
    if operator_endorsed {
        return true;
    }
    let probe = crate::models::Memory {
        id: id.to_string(),
        namespace: namespace.to_string(),
        metadata: metadata.clone(),
        ..crate::models::Memory::default()
    };
    crate::visibility::is_readable_on_query(&probe, Some(writer_id), None)
}

pub fn corroborate_sqlite(
    conn: &rusqlite::Connection,
    input: &CorroborateInput,
    policy: ResolvedCorroborationConfig,
) -> Result<CorroborationOutcome, CorroborationError> {
    crate::storage::record_stop::gate_storage_conn(conn)?;

    let (normalized_model, evidence) = validate_corroborate_input(input)?;
    let writer_id = input.writer_id.trim().to_string();
    let source_memory_id = input
        .source_memory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let now_dt = corroboration_now();
    let now = now_dt.to_rfc3339();

    let mut typed_err: Option<CorroborationError> = None;
    let tx_result: anyhow::Result<(
        CorroborationOutcome,
        crate::governance::audit::PendingAuditAnchor,
    )> = crate::storage::in_write_txn(conn, || {
        let row: Option<(String, String, String)> = match conn.query_row(
            "SELECT namespace, metadata, lifecycle_state FROM memories WHERE id = ?1",
            rusqlite::params![&input.memory_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };

        let Some((namespace, meta_raw, state_raw)) = row else {
            typed_err = Some(CorroborationError::MemoryNotFound);
            anyhow::bail!("corroborate target not found");
        };

        let meta_val: Value = serde_json::from_str(&meta_raw)
            .ok()
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}));

        // Enforce caller visibility BEFORE lifecycle or corroboration checks
        // so non-readable/private rows return 404 MemoryNotFound with zero
        // existence or lifecycle-state oracle.
        if !caller_can_read_for_corroboration(
            &input.memory_id,
            &namespace,
            &meta_val,
            &writer_id,
            input.operator_endorsed,
        ) {
            typed_err = Some(CorroborationError::MemoryNotFound);
            anyhow::bail!("corroborate target not visible");
        }

        let state = LifecycleState::from_str(&state_raw).unwrap_or(LifecycleState::Open);
        if !lifecycle_allows_corroboration(state) {
            typed_err = Some(CorroborationError::MemoryNotCorroboratable { state });
            anyhow::bail!("corroborate target not corroboratable");
        }

        if let Some(ref src_id) = source_memory_id {
            let src_row: Option<(String, String)> = match conn.query_row(
                "SELECT namespace, metadata FROM memories WHERE id = ?1",
                rusqlite::params![src_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ) {
                Ok(v) => Some(v),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };
            let Some((src_ns, src_meta_raw)) = src_row else {
                typed_err = Some(CorroborationError::SourceMemoryNotFound);
                anyhow::bail!("corroborate source memory not found");
            };
            let src_meta: Value = serde_json::from_str(&src_meta_raw)
                .ok()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            if !caller_can_read_for_corroboration(
                src_id,
                &src_ns,
                &src_meta,
                &writer_id,
                input.operator_endorsed,
            ) {
                typed_err = Some(CorroborationError::SourceMemoryNotFound);
                anyhow::bail!("corroborate source memory not visible");
            }
        }

        let author_id = meta_val
            .get(crate::META_KEY_AGENT_ID)
            .and_then(Value::as_str)
            .map(str::to_string);

        let mut record = CorroborationRecord::from_metadata_or_bootstrap(&meta_val, policy);
        let (previous_status, new_status) = match record.apply(
            author_id.as_deref(),
            &writer_id,
            normalized_model.clone(),
            evidence.clone(),
            source_memory_id.clone(),
            input.operator_endorsed,
            now.clone(),
        ) {
            Ok(pair) => pair,
            Err(err) => {
                typed_err = Some(err);
                anyhow::bail!("corroborate apply refused");
            }
        };

        let record_json = serde_json::to_string(&record)?;
        let updated = conn.execute(
            "UPDATE memories SET \
             metadata = json_set(\
               CASE WHEN json_valid(metadata) AND json_type(metadata) = 'object' \
                    THEN metadata ELSE '{}' END, \
               '$.corroboration', json(?1)\
             ), \
             updated_at = ?2, \
             version = version + 1 \
             WHERE id = ?3",
            rusqlite::params![&record_json, &now, &input.memory_id],
        )?;
        if updated == 0 {
            typed_err = Some(CorroborationError::MemoryNotFound);
            anyhow::bail!("corroborate target vanished");
        }

        if let Some(ref src_id) = source_memory_id {
            conn.execute(
                "INSERT OR IGNORE INTO memory_links \
                 (source_id, target_id, relation, created_at, observed_by, attest_level, valid_from) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    src_id,
                    &input.memory_id,
                    crate::models::MemoryLinkRelation::RelatedTo.as_str(),
                    &now,
                    &writer_id,
                    crate::models::AttestLevel::Unsigned.as_str(),
                    &now,
                ],
            )?;
        }

        let payload = match corroboration_audit_payload(
            &input.memory_id,
            &writer_id,
            previous_status,
            &record,
            normalized_model.as_deref(),
            source_memory_id.as_deref(),
            input.operator_endorsed,
            &now,
        ) {
            Ok(p) => p,
            Err(err) => {
                typed_err = Some(err);
                anyhow::bail!("corroborate audit payload");
            }
        };
        let kind = crate::signed_events::event_types::MEMORY_CORROBORATED;
        let cause = crate::signed_events::compute_cause_hash(
            &writer_id,
            kind,
            &input.memory_id,
            &writer_id,
        );
        let event = crate::signed_events::SignedEvent::with_daemon_signature(
            crate::signed_events::payload_hash(&payload),
            writer_id.clone(),
            kind.to_string(),
            now.clone(),
            Some(&cause),
        );
        let anchor = crate::signed_events::append_signed_event_no_tx(conn, &event)?;

        let outcome = CorroborationOutcome {
            memory_id: input.memory_id.clone(),
            previous_status,
            status: new_status,
            promoted: new_status > previous_status,
            record,
        };
        Ok((outcome, anchor))
    });

    if let Some(err) = typed_err {
        return Err(err);
    }
    let (outcome, anchor) = tx_result.map_err(|e| CorroborationError::Storage(e.to_string()))?;
    anchor.emit_after_commit();
    Ok(outcome)
}

#[cfg(test)]
mod corroboration_tests;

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
pub use scoring::normalize_model_family;

pub use crate::store::sal_signals::corroboration_error_codes as error_codes;
pub use crate::store::sal_signals::{
    CORROBORATION_METADATA_KEY, CORROBORATION_TRACE_TARGET, CorroborateInput, CorroborationEntry,
    CorroborationError, CorroborationOutcome, CorroborationRecord, CorroborationStatus,
    FIELD_PREVIOUS_STATUS, FULL_CORROBORATION_WEIGHT, MAX_CORROBORATION_ENTRIES,
    MAX_EVIDENCE_BYTES, MAX_MODEL_FAMILY_BYTES, MIN_DISTINCT_MODEL_FAMILIES_FOR_ESTABLISHED,
    MODEL_FAMILY_METADATA_KEY, corroboration_now,
};

pub use crate::store::sal_signals::caller_can_read_for_corroboration;
pub use crate::store::sal_signals::{
    CorroborationKeyBindings, CorroborationSourceContext, canonicalize_source_uri,
    collect_corroboration_author_identities, corroboration_audit_payload,
    corroboration_content_sha256, corroboration_status_for_memory, extract_source_digests,
    merge_source_uri_into_evidence, parse_model_family, preserve_corroboration_metadata,
    pubkey_b64_sha256, reset_corroboration_metadata_for_mutation, source_citation_digest,
    validate_corroborate_input,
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
        // #10830 (`STD2-NHI-P0-1`): never seed `distinct_model_families` from
        // unattested caller-supplied `metadata.model_family`; attested author
        // model family is derived from `model_attestations` at corroboration
        // time. Bind the initial record to the exact content hash & version.
        let mut initial = CorroborationRecord::initial(
            Some(author_id),
            None,
            policy.require_corroboration,
            policy.same_model_family_discount,
        );
        initial.content_sha256 = Some(corroboration_content_sha256(
            &mem.title,
            &mem.content,
            mem.valid_from.as_deref(),
            mem.valid_until.as_deref(),
        ));
        initial.content_version = Some(mem.version);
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
/// * Operator/admin callers bypass write caps (`tier`/`priority`/`confidence`).
/// * Non-operator updates cannot set `tier = "long"` unless the existing row is
///   already `Corroborated` or `Established` (and not being substantively
///   mutated).
/// * If `incoming_metadata` is supplied without a substantive content/title/
///   validity mutation, the existing row's `metadata.corroboration` is
///   preserved verbatim so updates cannot forge it.
pub fn apply_update_corroboration_policy(
    existing_metadata: Option<&Value>,
    tier: &mut Option<Tier>,
    priority: &mut Option<i32>,
    confidence: &mut Option<f64>,
    incoming_metadata: &mut Option<Value>,
    is_operator: bool,
    policy: ResolvedCorroborationConfig,
) -> WriteCapOutcome {
    apply_update_corroboration_policy_with_mutation(
        existing_metadata,
        tier,
        priority,
        confidence,
        incoming_metadata,
        is_operator,
        policy,
        false,
        None,
        None,
    )
}

/// `#10830` (`STD2-NHI-P0-1`) — substantive-mutation-aware update corroboration
/// policy. Whenever `substantive_change` is `true` (`title`, `content`, or
/// `valid_until` changed), any prior corroborations are invalidated and reset
/// to `Asserted` bound to `new_content_sha256` (even for operator edits and
/// even when `incoming_metadata` was `None`), closing bait-and-switch
/// corroboration laundering.
#[allow(clippy::too_many_arguments)]
pub fn apply_update_corroboration_policy_with_mutation(
    existing_metadata: Option<&Value>,
    tier: &mut Option<Tier>,
    priority: &mut Option<i32>,
    confidence: &mut Option<f64>,
    incoming_metadata: &mut Option<Value>,
    is_operator: bool,
    policy: ResolvedCorroborationConfig,
    substantive_change: bool,
    new_content_sha256: Option<String>,
    new_version: Option<i64>,
) -> WriteCapOutcome {
    let mut outcome = WriteCapOutcome::default();
    let empty = json!({});
    let existing = existing_metadata.unwrap_or(&empty);

    if substantive_change {
        let sha = new_content_sha256.clone().unwrap_or_default();
        let had_corroboration = existing.get(CORROBORATION_METADATA_KEY).is_some()
            || incoming_metadata
                .as_ref()
                .and_then(|m| m.get(CORROBORATION_METADATA_KEY))
                .is_some()
            || policy.corroboration_gate_enabled();
        if had_corroboration {
            let target = incoming_metadata.get_or_insert_with(|| existing.clone());
            if reset_corroboration_metadata_for_mutation(existing, target, policy, sha, new_version)
            {
                outcome.corroboration_initialized = true;
            }
        }
    } else if let Some(meta) = incoming_metadata.as_mut() {
        preserve_corroboration_metadata(existing, meta);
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
        let hash_matches = match (
            existing_metadata
                .and_then(|m| m.get(CORROBORATION_METADATA_KEY))
                .and_then(|c| c.get(crate::models::field_names::CONTENT_SHA256))
                .and_then(Value::as_str),
            new_content_sha256.as_deref(),
        ) {
            (Some(stored), Some(cur)) => stored == cur,
            _ => true,
        };
        let already_corroborated = !substantive_change
            && hash_matches
            && existing_metadata
                .and_then(corroboration_status_from_metadata)
                .is_some_and(CorroborationStatus::is_corroborated_or_higher);
        if !already_corroborated {
            *tier = Some(Tier::Mid);
            outcome.tier_downgraded = true;
        }
    }

    outcome
}

// `From<StorageError>` and `From<StoreError>` for `CorroborationError` moved to `ai_memory_sal::sal_signals` (#10749 Wave 3).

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
pub fn corroborate_sqlite(
    conn: &rusqlite::Connection,
    input: &CorroborateInput,
    policy: ResolvedCorroborationConfig,
) -> Result<CorroborationOutcome, CorroborationError> {
    crate::storage::record_stop::gate_storage_conn(conn)?;

    let (_validated_claimed_model, evidence) = validate_corroborate_input(input)?;
    let writer_id = input.writer_id.trim().to_string();
    let source_memory_id = input
        .source_memory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let now_dt = corroboration_now();
    let now = now_dt.to_rfc3339();
    let now_micros = now_dt.timestamp_micros();

    let mut typed_err: Option<CorroborationError> = None;
    let tx_result: anyhow::Result<(
        CorroborationOutcome,
        crate::governance::audit::PendingAuditAnchor,
    )> = crate::storage::in_write_txn(conn, || {
        #[allow(clippy::type_complexity)]
        let row: Option<(
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            i64,
            Option<String>,
            Option<String>,
        )> = match conn.query_row(
            "SELECT namespace, metadata, lifecycle_state, title, content, valid_from, valid_until, version, source_uri, citations \
             FROM memories WHERE id = ?1",
            rusqlite::params![&input.memory_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                ))
            },
        ) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };

        let Some((
            namespace,
            meta_raw,
            state_raw,
            title,
            content,
            valid_from,
            valid_until,
            version,
            target_source_uri,
            target_citations_raw,
        )) = row
        else {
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

        let mut src_mem_source_uri: Option<String> = None;
        let mut src_mem_citations: Option<Vec<Value>> = None;
        if let Some(ref src_id) = source_memory_id {
            #[allow(clippy::type_complexity)]
            let src_row: Option<(String, String, Option<String>, Option<String>)> = match conn
                .query_row(
                    "SELECT namespace, metadata, source_uri, citations FROM memories WHERE id = ?1",
                    rusqlite::params![src_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                ) {
                Ok(v) => Some(v),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };
            let Some((src_ns, src_meta_raw, src_uri, src_cits_raw)) = src_row else {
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
            src_mem_source_uri = src_uri;
            src_mem_citations = src_cits_raw
                .as_deref()
                .and_then(|raw| serde_json::from_str::<Vec<Value>>(raw).ok());
        }

        let author_id = meta_val
            .get(crate::META_KEY_AGENT_ID)
            .and_then(Value::as_str)
            .map(str::to_string);
        let provenance_authors = collect_corroboration_author_identities(&meta_val);

        // #10830 (`STD2-NHI-P0-1`) — derive BOTH author and corroborator model
        // families strictly from per-agent `model_attestations` rows, NEVER
        // trusting caller-supplied `input.model_family`, unattested
        // `metadata.model_family`, or a global `model_family` fallback.
        let attested_author_model = match author_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(aid) => crate::storage::model_attest::attested_family_for_agent(conn, aid)?,
            None => None,
        }
        .as_deref()
        .and_then(normalize_model_family);

        let attested_writer_model =
            crate::storage::model_attest::attested_family_for_agent(conn, &writer_id)?
                .as_deref()
                .and_then(normalize_model_family);

        // #10830 (`STD2-NHI-P0-1`) — resolve active Ed25519 pubkey hashes for
        // writer, author/provenance authors, and prior corroborators inside
        // the write lock so two `agent_id`s sharing one key cannot self- or
        // duplicate-corroborate.
        let writer_pubkeys = resolve_agent_pubkey_hashes_sqlite(conn, &writer_id)?;
        let mut author_pubkeys = Vec::new();
        if let Some(aid) = author_id.as_deref() {
            extend_unique_hashes(
                &mut author_pubkeys,
                resolve_agent_pubkey_hashes_sqlite(conn, aid)?,
            );
        }
        for pa in &provenance_authors {
            extend_unique_hashes(
                &mut author_pubkeys,
                resolve_agent_pubkey_hashes_sqlite(conn, pa)?,
            );
        }

        // #10830 (`STD2-NHI-P0-1`) — block `Established` while any unresolved
        // `contradicts` edge points to/from a live opposing memory.
        let valid_time_fn = crate::storage::connection::SQL_FN_RFC3339_EPOCH_MICROS;
        let contradicts_sql = format!(
            "SELECT EXISTS( \
                SELECT 1 \
                FROM memory_links ml \
                JOIN memories other \
                  ON other.id = CASE WHEN ml.source_id = ?1 THEN ml.target_id ELSE ml.source_id END \
                WHERE (ml.source_id = ?1 OR ml.target_id = ?1) \
                  AND ml.relation = ?2 \
                  AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > ?3) \
                  AND other.lifecycle_state NOT IN ('tombstoned', 'quarantined', 'contaminated') \
            )"
        );
        let has_unresolved_contradictions: bool = conn.query_row(
            &contradicts_sql,
            rusqlite::params![
                &input.memory_id,
                crate::models::MemoryLinkRelation::Contradicts.as_str(),
                now_micros
            ],
            |r| r.get(0),
        )?;

        let current_sha = corroboration_content_sha256(
            &title,
            &content,
            valid_from.as_deref(),
            valid_until.as_deref(),
        );
        let next_version = version.saturating_add(1);

        let target_citations = target_citations_raw
            .as_deref()
            .and_then(|raw| serde_json::from_str::<Vec<Value>>(raw).ok());
        let (_target_uri, author_source_digests) = extract_source_digests(
            target_source_uri.as_deref(),
            target_citations.as_deref(),
            None,
        );
        let (corrob_primary_uri, corrob_source_digests) = extract_source_digests(
            src_mem_source_uri.as_deref(),
            src_mem_citations.as_deref(),
            evidence.as_deref(),
        );
        let source_ctx = CorroborationSourceContext {
            source_uri: corrob_primary_uri,
            source_digests: corrob_source_digests,
        };

        let mut record = CorroborationRecord::from_metadata_bound_with_sources(
            &meta_val,
            policy,
            attested_author_model.as_deref(),
            Some(&current_sha),
            has_unresolved_contradictions,
            &author_source_digests,
        );
        let mut prior_writer_pubkeys = Vec::new();
        for prior_w in &record.distinct_writers {
            if author_id
                .as_deref()
                .is_some_and(|a| a.trim().eq_ignore_ascii_case(prior_w.trim()))
            {
                continue;
            }
            extend_unique_hashes(
                &mut prior_writer_pubkeys,
                resolve_agent_pubkey_hashes_sqlite(conn, prior_w)?,
            );
        }
        let key_bindings = CorroborationKeyBindings {
            writer_pubkeys: &writer_pubkeys,
            author_pubkeys: &author_pubkeys,
            prior_writer_pubkeys: &prior_writer_pubkeys,
        };
        let (previous_status, new_status) = match record.apply_with_sources(
            author_id.as_deref(),
            &provenance_authors,
            key_bindings,
            &writer_id,
            attested_writer_model.clone(),
            evidence.clone(),
            source_memory_id.clone(),
            input.operator_endorsed,
            now.clone(),
            has_unresolved_contradictions,
            Some(current_sha),
            Some(next_version),
            &source_ctx,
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
            attested_writer_model.as_deref(),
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
        let event = crate::signed_events::with_daemon_signature(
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

fn extend_unique_hashes(dst: &mut Vec<String>, src: Vec<String>) {
    for h in src {
        if !h.is_empty() && !dst.iter().any(|existing| existing.eq_ignore_ascii_case(&h)) {
            dst.push(h);
        }
    }
}

/// Resolve SHA-256 hashes of all currently active Ed25519 public keys bound to
/// `agent_id` across both `agent_pubkey_history` (open versions) and the
/// `_agents` registration row (`metadata.agent_pubkey`).
fn resolve_agent_pubkey_hashes_sqlite(
    conn: &rusqlite::Connection,
    agent_id: &str,
) -> anyhow::Result<Vec<String>> {
    use rusqlite::OptionalExtension as _;

    let trimmed = agent_id.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut hashes = Vec::new();
    let mut push_pubkey = |raw: &str| {
        let canonical = crate::identity::keypair::canonical_public_base64(raw)
            .unwrap_or_else(|_| raw.trim().to_string());
        if !canonical.is_empty() {
            let h = pubkey_b64_sha256(&canonical);
            if !hashes.iter().any(|e: &String| e.eq_ignore_ascii_case(&h)) {
                hashes.push(h);
            }
        }
    };

    if let Ok(mut stmt) = conn.prepare(
        "SELECT pubkey_b64 FROM agent_pubkey_history \
         WHERE LOWER(agent_id) = LOWER(?1)",
    ) {
        let rows = stmt.query_map(rusqlite::params![trimmed], |r| r.get::<_, String>(0))?;
        for r in rows {
            push_pubkey(&r?);
        }
    }

    let reg_title = crate::models::agent_registration_title(trimmed);
    let flat_meta: Option<String> = conn
        .query_row(
            "SELECT metadata FROM memories WHERE namespace = ?1 AND LOWER(title) = LOWER(?2) LIMIT 1",
            rusqlite::params![crate::models::AGENTS_NAMESPACE, &reg_title],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(raw_meta) = flat_meta
        && let Ok(val) = serde_json::from_str::<Value>(&raw_meta)
        && let Some(pk) = val
            .get(crate::models::field_names::AGENT_PUBKEY)
            .and_then(Value::as_str)
    {
        push_pubkey(pk);
    }

    Ok(hashes)
}

#[cfg(test)]
mod corroboration_tests;

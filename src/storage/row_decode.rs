// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v1.0.0 #2383 (N1) — operator knob that reverts the read path to the
/// pre-#2383 uniform fail-CLOSED posture: when truthy, an undecryptable
/// `encrypted_envelope` errors out EVERY read, including the best-effort
/// discovery scans that otherwise skip the row. Set it when a silent gap in
/// a scan result is less acceptable than a namespace-wide read outage.
/// Default (unset) = the split posture documented on
/// [`DecryptFailurePolicy`]. Read ONLY on the rare decrypt-failure branch,
/// never on the per-row happy path, so it costs nothing on a clean corpus.
pub const ENV_STRICT_DECRYPT_READS: &str = "AI_MEMORY_STRICT_DECRYPT_READS";

/// Structured `tracing` target for the #2383 skip-with-WARN read degrade, so
/// operators can alert on exactly this event class without string-matching a
/// message body.
pub(crate) const UNDECRYPTABLE_ROW_TRACE_TARGET: &str = "encryption.undecryptable_row_skipped";

/// WARN message emitted alongside [`UNDECRYPTABLE_ROW_TRACE_TARGET`].
pub(crate) const UNDECRYPTABLE_ROW_SKIPPED_MSG: &str = "at-rest envelope did not decrypt under the row's persisted agent_id; \
     SKIPPING this row from the scan result (degrade, not corrupt). The row's \
     ciphertext is untouched on disk — re-key or restore the agent keypair to \
     recover it. Set AI_MEMORY_STRICT_DECRYPT_READS=1 to fail the read instead.";

/// `true` when [`ENV_STRICT_DECRYPT_READS`] is set to a truthy value. Mirrors
/// the truthy-set spelling of the other require-mode gates
/// (`hnsw::strict_dim_enabled`, `identity::lineage::require_identity_lineage_enabled`).
/// NOT cached: this is consulted only when a decrypt has already failed, so a
/// process-env read here is off every hot path.
#[must_use]
pub fn strict_decrypt_reads_enabled() -> bool {
    if let Some(enabled) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.strict_decrypt_reads)
    {
        return enabled;
    }
    std::env::var(ENV_STRICT_DECRYPT_READS)
        .map(|v| {
            let v = v.trim();
            v == "1"
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("yes")
                || v.eq_ignore_ascii_case("on")
        })
        .unwrap_or(false)
}

/// v1.0.0 #2383 (N1) — disposition for a row whose `encrypted_envelope` will
/// not open under the row's persisted `metadata.agent_id`.
///
/// The split posture (2x3 adversarial vote `4d3ea1c5`, read-posture B2
/// unanimous 6/6) is the North-Star "DEGRADE, never corrupt / never lie"
/// reading:
///
/// * [`DecryptFailurePolicy::FailClosed`] — used by TARGETED reads (`get`,
///   `get_by_prefix`, the archive fetch) and by COMPLETENESS-CRITICAL egress
///   (`export_all`). The caller named a specific row, or is taking a backup:
///   silently omitting it would be a lie about what exists. Errors loudly.
/// * [`DecryptFailurePolicy::SkipRow`] — used by BEST-EFFORT discovery scans
///   (`list` / `search` / `recall` / `get_many` / kind+source_uri listings /
///   the federation catch-up send). Their contract is already "the matching
///   subset", so one unreadable row yields FEWER results — never WRONG
///   results — instead of denying the entire namespace. Pre-#2383 these
///   collected `Result`, so a single poisoned row made every `list` / `recall`
///   in the namespace error out: a data-AVAILABILITY defect in its own right.
///
/// Either way the ciphertext on disk is untouched: the skip is a read-time
/// degrade, never a delete, and [`ENV_STRICT_DECRYPT_READS`] reverts scans to
/// fail-closed for operators who prefer the outage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecryptFailurePolicy {
    /// Surface the decrypt failure as a read error (never substitute the
    /// placeholder, never silently drop the row).
    FailClosed,
    /// Drop the row from the result set with a loud WARN + metric, unless
    /// [`ENV_STRICT_DECRYPT_READS`] forces fail-closed.
    SkipRow,
}

/// Build the fail-closed read error for an undecryptable row. One home for
/// the shape so the targeted-read and scan paths cannot drift.
pub(super) fn undecryptable_row_error(detail: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Blob,
        Box::new(std::io::Error::other(detail)),
    )
}

/// #4133 — what a `memories.encrypted_envelope` cell holds, WITHOUT the
/// fail-open `Option<Vec<u8>>` + `.unwrap_or(None)` read that folded a
/// column TYPE error into "no envelope".
pub(crate) enum EnvelopeColumn {
    /// SQL NULL, or the column is not in the result set (pre-v44 backup).
    Absent,
    /// A BLOB: the envelope bytes (possibly truncated / corrupt — the
    /// decrypt step decides).
    Blob(Vec<u8>),
    /// A non-NULL, non-BLOB value (`"text"` / `"integer"` / `"real"`): never
    /// a valid envelope, never "absent". Callers fail closed.
    Malformed(&'static str),
}

/// #4133 — read an envelope cell by column name or index.
///
/// # Errors
/// Any read failure other than the column being absent from the row.
pub(crate) fn read_envelope_column<I: rusqlite::RowIndex>(
    row: &rusqlite::Row<'_>,
    idx: I,
) -> rusqlite::Result<EnvelopeColumn> {
    use rusqlite::types::ValueRef;
    match row.get_ref(idx) {
        Ok(ValueRef::Null) | Err(rusqlite::Error::InvalidColumnName(_)) => {
            Ok(EnvelopeColumn::Absent)
        }
        Ok(ValueRef::Blob(bytes)) => Ok(EnvelopeColumn::Blob(bytes.to_vec())),
        Ok(ValueRef::Text(_)) => Ok(EnvelopeColumn::Malformed("text")),
        Ok(ValueRef::Integer(_)) => Ok(EnvelopeColumn::Malformed("integer")),
        Ok(ValueRef::Real(_)) => Ok(EnvelopeColumn::Malformed("real")),
        Err(e) => Err(e),
    }
}

/// #4133 — the fail-closed detail for a non-BLOB envelope cell (no value
/// bytes are echoed).
pub(crate) fn malformed_envelope_detail(kind: &str) -> String {
    format!("encrypted_envelope holds a non-BLOB {kind} value (corrupt or tampered row)")
}

/// #3404 — the ONE canonical `memories` row projection. Every
/// `Memory`-materializing `SELECT` interpolates `memory_row_columns`
/// instead of carrying a hand-written column list, so `version`,
/// `cid`, `lifecycle_state`, the VALID-time bounds and
/// `confidence_source` always come from the row — never from the
/// `.unwrap_or(...)` fallbacks in `row_to_memory_with_policy` (which
/// exist only for pre-migration schemas mid-ladder). Extra per-path
/// columns (`embedding`, `embedding_space`, score expressions) append
/// AFTER it and are read by name. `SELECT *` single-row reads project
/// the full row by construction and stay as-is.
pub(super) fn memory_row_columns(table_prefix: &str) -> String {
    if table_prefix.is_empty() {
        crate::models::Memory::READ_COLUMNS.to_owned()
    } else {
        crate::models::Memory::READ_COLUMNS
            .split(", ")
            .map(|column| format!("{table_prefix}{column}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Map a `memories` row into a [`Memory`], FAIL-CLOSED on an undecryptable
/// at-rest envelope. Use this for targeted reads and completeness-critical
/// egress; discovery scans use [`row_to_memory_scan`].
pub(crate) fn row_to_memory(row: &rusqlite::Row) -> rusqlite::Result<Memory> {
    match row_to_memory_with_policy(row, DecryptFailurePolicy::FailClosed)? {
        Some(mem) => Ok(mem),
        // Unreachable by construction: `FailClosed` converts an undecryptable
        // envelope into `Err` inside the mapper. Returned as an error rather
        // than a panic so a future policy edit degrades loudly, never aborts.
        None => Err(undecryptable_row_error(
            "row_to_memory: fail-closed policy yielded no row".to_string(),
        )),
    }
}

/// v1.0.0 #2383 (N1) — scan-flavoured row mapper: `Ok(None)` means "this row
/// could not be decrypted and was skipped" (WARN + metric already emitted).
/// `Err` still signals a REAL read failure (missing column, corrupt row) so a
/// schema problem is never mistaken for a skippable poison row.
pub(crate) fn row_to_memory_scan(row: &rusqlite::Row) -> rusqlite::Result<Option<Memory>> {
    row_to_memory_with_policy(row, DecryptFailurePolicy::SkipRow)
}

fn row_to_memory_with_policy(
    row: &rusqlite::Row,
    policy: DecryptFailurePolicy,
) -> rusqlite::Result<Option<Memory>> {
    let row_id: String = row.get("id")?;
    let tags_json: String = row.get("tags")?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    let tier_str: String = row.get("tier")?;
    let tier = Tier::from_str(&tier_str).unwrap_or(Tier::Mid);
    let metadata_str: String = row
        .get::<_, String>("metadata")
        .unwrap_or_else(|_| "{}".to_string());
    let metadata: serde_json::Value = serde_json::from_str(&metadata_str).unwrap_or_else(|e| {
        tracing::warn!(
            row_id = %row_id,
            column = "metadata",
            error = %e,
            "corrupt metadata in DB row, defaulting to {{}}"
        );
        crate::metrics::record_corrupt_provenance("metadata");
        serde_json::json!({})
    });
    // v0.7.0 Form 4 / Cluster-A COR-3 — citations JSON. Pre-fix used a
    // bare `.ok()` chain that silently turned corrupt JSON into an empty
    // vec with no operator signal. Now: log via `tracing::warn!` with the
    // row id + column + parse error, bump the
    // `corrupt_provenance_rows_total{column=...}` counter, then return
    // the safe default.
    let citations = match row.get::<_, String>("citations").ok() {
        Some(s) => match serde_json::from_str::<Vec<crate::models::Citation>>(&s) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    row_id = %row_id,
                    column = "citations",
                    error = %e,
                    "corrupt citations JSON in DB row, defaulting to []"
                );
                crate::metrics::record_corrupt_provenance("citations");
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    let source_span: Option<SourceSpan> = row
        .get::<_, Option<String>>(field_names::SOURCE_SPAN)
        .unwrap_or(None)
        .and_then(|s| match serde_json::from_str::<SourceSpan>(&s) {
            Ok(span) => Some(span),
            Err(e) => {
                tracing::warn!(
                    row_id = %row_id,
                    column = field_names::SOURCE_SPAN,
                    error = %e,
                    "corrupt source_span JSON in DB row, defaulting to None"
                );
                crate::metrics::record_corrupt_provenance(field_names::SOURCE_SPAN);
                None
            }
        });
    let confidence_signals = row
        .get::<_, Option<String>>(field_names::CONFIDENCE_SIGNALS)
        .unwrap_or(None)
        .and_then(
            |s| match serde_json::from_str::<crate::models::ConfidenceSignals>(&s) {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!(
                        row_id = %row_id,
                        column = field_names::CONFIDENCE_SIGNALS,
                        error = %e,
                        "corrupt confidence_signals JSON in DB row, defaulting to None"
                    );
                    crate::metrics::record_corrupt_provenance(field_names::CONFIDENCE_SIGNALS);
                    None
                }
            },
        );
    let mut memory = Memory {
        id: row_id,
        tier,
        namespace: row.get("namespace")?,
        title: row.get("title")?,
        content: row.get("content")?,
        tags,
        priority: row.get("priority")?,
        confidence: row.get(field_names::CONFIDENCE).unwrap_or(1.0),
        source: row.get("source").unwrap_or_else(|_| "api".to_string()),
        access_count: row.get(field_names::ACCESS_COUNT)?,
        created_at: row.get(field_names::CREATED_AT)?,
        updated_at: row.get(field_names::UPDATED_AT)?,
        last_accessed_at: row.get(field_names::LAST_ACCESSED_AT)?,
        expires_at: row.get(field_names::EXPIRES_AT)?,
        metadata,
        // v0.7.0 Task 1/8 — schema v29 column. `.unwrap_or(0)` keeps the
        // reader tolerant of pre-v29 row reads (no panic if the migration
        // ladder hasn't reached this DB yet) and is consistent with the
        // SQL-side `DEFAULT 0`.
        reflection_depth: row.get(field_names::REFLECTION_DEPTH).unwrap_or(0_i32),
        // v0.7.0 L1-1 — schema v30 column. Falls back to `Observation` on
        // pre-v30 rows (column absent) and on any unrecognised value from a
        // future schema (forward-compat).
        memory_kind: row
            .get::<_, String>(field_names::MEMORY_KIND)
            .ok()
            .and_then(|s| crate::models::MemoryKind::from_str(&s))
            .unwrap_or_default(),
        // v0.7.0 QW-2 — Persona-as-artifact discriminator columns.
        // Populated only for `memory_kind = 'persona'` rows. NULL on
        // every observation/reflection row. Pre-v36 rows lack the
        // column entirely — the `.ok()` fallthrough yields None.
        entity_id: row.get::<_, Option<String>>("entity_id").unwrap_or(None),
        persona_version: row
            .get::<_, Option<i32>>(field_names::PERSONA_VERSION)
            .unwrap_or(None),
        // v0.7.0 Form 4 — schema v38 fact-provenance columns. `citations`
        // / `source_span` corruption now logs WARN + bumps the
        // `corrupt_provenance_rows_total` counter above so silent JSON
        // drops surface in operator observability (Cluster-A COR-3 fix).
        // `source_uri` is a plain TEXT column (NULL on legacy rows).
        citations,
        source_uri: row
            .get::<_, Option<String>>(field_names::SOURCE_URI)
            .unwrap_or(None),
        source_span,
        // v0.7.0 Form 5 — schema v39 columns. Legacy rows resolve
        // to `CallerProvided` (SQL DEFAULT), NULL signals, NULL
        // decayed_at. `.ok()` fallthrough keeps the reader tolerant
        // of pre-v39 row reads (no panic when migrate hasn't fired
        // yet).
        confidence_source: row
            .get::<_, String>(field_names::CONFIDENCE_SOURCE)
            .ok()
            .and_then(|s| crate::models::ConfidenceSource::from_str(&s))
            .unwrap_or_default(),
        confidence_signals,
        confidence_decayed_at: row
            .get::<_, Option<String>>(field_names::CONFIDENCE_DECAYED_AT)
            .unwrap_or(None),
        // v0.7.0 Provenance Gap 1 (#884) — schema v45 optimistic-
        // concurrency column. Pre-v45 rows lack the column entirely
        // — the `.ok()` fallthrough yields the SQL DEFAULT 1 (same
        // value a pre-v45 row would land at the moment the ALTER
        // fires in the migrate ladder).
        version: row.get::<_, i64>("version").unwrap_or(1),
        // v0.8.0 Pillar 2 (#1709) — schema v64 column. Falls back to
        // `Open` on pre-v64 rows (column absent) and on any unrecognised
        // value from a future schema (forward-compat), matching the SQL
        // `DEFAULT 'open'`.
        lifecycle_state: row
            .get::<_, String>(field_names::LIFECYCLE_STATE)
            .ok()
            .and_then(|s| crate::models::LifecycleState::from_str(&s))
            .unwrap_or_default(),
        // v0.9.0 G8 (#1825) — schema v74 additive content-id. `None` on
        // pre-v74 rows (column absent) and on rows the backfill left NULL
        // (undecryptable / `version >= 2` re-stored). `cid_genesis` is
        // read on demand by the verify path only — never mapped here.
        cid: row
            .get::<_, Option<String>>(field_names::CID)
            .ok()
            .flatten(),
        // v1.0.0 #1834 — schema v79 claim-bitemporal VALID-TIME columns.
        // `None` on pre-v79 rows (column absent) and on rows the caller never
        // time-bounded (NULL). `.ok().flatten()` keeps the reader tolerant of
        // a DB whose migration ladder hasn't reached v79 yet.
        valid_from: row
            .get::<_, Option<String>>(field_names::VALID_FROM)
            .ok()
            .flatten(),
        valid_until: row
            .get::<_, Option<String>>(field_names::VALID_UNTIL)
            .ok()
            .flatten(),
    };

    // #228 Commit B — at-rest content decryption. The decrypt branch is
    // gated on envelope PRESENCE (a non-NULL `encrypted_envelope`), NOT on
    // `encryption_enabled`, so rows written while encryption was on remain
    // readable after the flag is toggled off. When the column is SQL NULL
    // (every legacy row + every row written under encryption-off) this is
    // a no-op — `memory.content` keeps the plaintext read above, so the
    // default path stays byte-identical. A column ABSENT from the result set
    // (a pre-v44 backup the migrate ladder has not reached) also reads as no
    // envelope.
    //
    // #4133 — a non-NULL value that is NOT a BLOB (TEXT / INTEGER / REAL:
    // a column type error from corruption or tampering) is NOT "no
    // envelope". The old `.unwrap_or(None)` read it as absent and returned
    // the plaintext `content` column as if the row were unencrypted (fail
    // OPEN). It now takes the SAME fail-closed disposition as an
    // undecryptable envelope below: error on a targeted read, omit with a
    // WARN + metric on a scan. A truncated BLOB reaches `open_content` and
    // fails there.
    let opened: Option<std::result::Result<String, String>> =
        match read_envelope_column(row, field_names::ENCRYPTED_ENVELOPE)? {
            EnvelopeColumn::Absent => None,
            EnvelopeColumn::Blob(bytes) => {
                let agent_id = memory
                    .metadata
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                Some(
                    crate::encryption::open_content(&bytes, agent_id)
                        // #3718 — an ABSENT key renders as its class, never
                        // as a wrong-recipient "decrypt failed", never with a
                        // path.
                        .map_err(|e| crate::encryption::read_failure_detail(&e)),
                )
            }
            EnvelopeColumn::Malformed(kind) => Some(Err(malformed_envelope_detail(kind))),
        };
    match opened {
        None => {}
        Some(Ok(plaintext)) => memory.content = plaintext,
        Some(Err(detail)) => {
            // NEVER return the empty placeholder (or the raw plaintext
            // column) as if it were the content — that would silently
            // surface wrong data and mask key loss / corruption. The only
            // two legal dispositions are "error" and "omit"; see
            // [`DecryptFailurePolicy`] for which read takes which.
            //
            // v1.0.0 #2383 (N1) — SkipRow keeps ONE poisoned row from
            // denying an entire namespace's `list` / `recall`. The row is
            // NOT modified or deleted: its ciphertext stays on disk and
            // becomes readable again the moment the correct keypair is
            // restored (or `AI_MEMORY_STRICT_DECRYPT_READS=1` is set to
            // surface the failure loudly instead).
            if policy == DecryptFailurePolicy::SkipRow && !strict_decrypt_reads_enabled() {
                let agent_id = memory
                    .metadata
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                tracing::warn!(
                    target: UNDECRYPTABLE_ROW_TRACE_TARGET,
                    row_id = %memory.id,
                    namespace = %memory.namespace,
                    agent_id = %agent_id,
                    error = %detail,
                    "{UNDECRYPTABLE_ROW_SKIPPED_MSG}"
                );
                crate::metrics::record_corrupt_provenance(field_names::ENCRYPTED_ENVELOPE);
                return Ok(None);
            }
            return Err(undecryptable_row_error(detail));
        }
    }

    Ok(Some(memory))
}

/// v0.7.0 polish PERF-8 (issue #781) — extract the canonical
/// `mentioned_entity_id` from a memory at write time.
///
/// The auto-persona matcher (`hooks::post_reflect::auto_persona`) and
/// the persona source-pool loader (`persona::load_reflections_for_entity`)
/// previously scanned `(title|content|metadata) LIKE '%<entity>%'` to
/// find candidate reflections — a full-table scan against three TEXT
/// columns for every reflection in the namespace. PERF-8 denormalises
/// the entity descriptor onto a dedicated indexed column so the matcher
/// resolves with `WHERE mentioned_entity_id = ?` instead.
///
/// Resolution order mirrors the runtime extractor in
/// `auto_persona::resolve_entity_id`:
///
/// 1. `metadata.entity_id` (the structured tag the curator + most
///    operators supply when minting a reflection about a known entity).
/// 2. `[entity:X]` marker in the title (operator-supplied fallback
///    when no structured tag exists yet).
///
/// Returns `None` when neither yields a non-empty string — the row
/// stays NULL on the column and contributes zero index pages (matches
/// the partial index predicate `WHERE mentioned_entity_id IS NOT NULL`).
///
/// Restricted to `memory_kind = 'reflection'` rows: the matcher only
/// scans reflections, so populating the column on observations would
/// inflate the index footprint without speeding any query. (Persona
/// rows already use the orthogonal QW-2 `entity_id` column for their
/// own attribution.)
pub(crate) fn extract_mentioned_entity_id(mem: &Memory) -> Option<String> {
    if mem.memory_kind != MemoryKind::Reflection {
        return None;
    }
    // Step 1: structured metadata.entity_id tag.
    if let Some(eid) = mem
        .metadata
        .get(field_names::ENTITY_ID)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(eid.to_string());
    }
    // Step 2: `[entity:X]` title marker. Mirrors the runtime extractor
    // in `auto_persona::resolve_entity_id` so cadence accounting and
    // matcher selection agree on the same descriptor for a given row.
    if let Some(start) = mem.title.find("[entity:") {
        let rest = &mem.title[start + "[entity:".len()..];
        if let Some(end) = rest.find(']') {
            let extracted = rest[..end].trim();
            if !extracted.is_empty() {
                return Some(extracted.to_string());
            }
        }
    }
    None
}

/// v1.0.0 (#1945, spec §4) — denormalise the `kind_provenance` column from
/// the `metadata.kind_provenance` carrier at the persist funnel (the
/// `mentioned_entity_id` precedent).
///
/// Returns the validated closed-vocab wire string
/// (`declared`/`channel_derived`/`regex`/`llm`) stamped by the write entry
/// point, or `None` when unstamped / off-vocab — so the column stays NULL on
/// legacy and untyped rows (NULL is legal). The provenance value itself also
/// lives in `metadata` (surfaced in recall); this column is the SQL-queryable
/// copy.
pub(crate) fn extract_kind_provenance(mem: &Memory) -> Option<&'static str> {
    crate::models::KindProvenance::from_metadata(&mem.metadata).map(|p| p.as_str())
}

/// The `metadata.agent_id` NHI provenance marker a memory carries, resolved
/// EXACTLY the way the read path resolves it (`row_to_memory`): a non-string
/// or absent value reads as the empty string. One home for the extraction so
/// the seal key and the decrypt key can never drift apart.
pub(crate) fn memory_agent_id(mem: &Memory) -> &str {
    mem.metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
}

/// Resolve a `serde_json` `metadata` object's `agent_id` the way the SQL
/// `json_patch(<base>, <existing provenance>)` overlay + `row_to_memory`
/// resolve it: `None` = the key is ABSENT (the overlay leaves the base
/// value in place); `Some(s)` = the key is PRESENT and the surviving row
/// will read it as `s` (`""` for a present-but-non-string value, which the
/// reader maps to the empty agent id).
pub(super) fn metadata_agent_id_slot(metadata: &serde_json::Value) -> Option<&str> {
    metadata
        .get("agent_id")
        .map(|v| v.as_str().unwrap_or_default())
}

/// v1.0.0 #2383 (N1) — the outcome of sealing content for a write whose SQL
/// has an `ON CONFLICT (title, namespace) DO UPDATE` arm.
///
/// `sealed_under` is the agent id the ciphertext is keyed to. It is retained
/// so the post-write [`reconcile_envelope_owner`] backstop can compare it
/// against the id the surviving row actually kept.
pub(crate) struct UpsertSeal {
    /// Value to bind into the `content` column (the plaintext verbatim, or
    /// the empty placeholder when an envelope was produced).
    pub(crate) content_to_store: String,
    /// Value to bind into `encrypted_envelope` (`None` = encryption off).
    pub(crate) envelope: Option<Vec<u8>>,
    /// The agent id `envelope` is sealed to.
    sealed_under: String,
}

impl UpsertSeal {
    /// Borrowed view for the `params!` bind.
    pub(crate) fn envelope_bytes(&self) -> Option<&[u8]> {
        self.envelope.as_deref()
    }
}

/// v1.0.0 #2383 (N1) — resolve the `agent_id` a `(title, namespace)` upsert's
/// SURVIVING row will retain.
///
/// The conflict arms deliberately preserve the EXISTING row's provenance keys
/// (#1784 authorship immutability: `json_patch(excluded.metadata, <existing
/// agent_id / derived_from / consolidated_from_agents>)`), while `content` +
/// `encrypted_envelope` move to the incoming writer's values. Sealing the
/// merged content to the INCOMING agent's key therefore produced a row keyed
/// to B but attributed to A — every subsequent read AEAD-failed and, because
/// the scans collected `Result`, ONE such row denied the whole namespace.
///
/// Sealing to the RETAINED identity keeps the durable row self-consistent
/// without touching authorship: agent B's content is stored (no data loss),
/// sealed to the key the row's own `agent_id` resolves to.
///
/// Cost: ONE indexed lookup, and ONLY when at-rest encryption is enabled —
/// the default path returns the incoming id without touching the connection,
/// so an encryption-off deployment is byte-identical to pre-#2383.
/// #3718 (review) — seal `content` for `agent_id` WITHOUT forking the key
/// generation. When at-rest encryption is on and no live key is loadable for
/// `agent_id`, the seal path is the one place a key may be minted — but only
/// for a genuinely fresh agent. An agent that already has sealed rows
/// (`encrypted_envelope IS NOT NULL`) and no key has LOST its key (or the
/// key directory was wiped); minting a new one would strand every existing
/// row behind a key nobody holds. This wrapper probes the sealed-row count
/// for exactly that case and refuses with the typed
/// [`crate::encryption::SealRefusedSealedRowsExist`] naming the count; the
/// expected key path goes to the operator log. Every SQLite seal path goes
/// through here — `crate::encryption::seal_content` is never called
/// directly from this module or from the importer.
///
/// # Errors
/// The sealed-rows refusal above, the key directory being unreadable, or the
/// seal itself failing.
pub(crate) fn seal_content_guarded(
    conn: &Connection,
    content: &str,
    agent_id: &str,
) -> Result<Option<(Vec<u8>, String)>> {
    if crate::encryption::seal_would_mint(content, agent_id)? {
        let sealed_rows = sealed_row_count_for_agent(conn, agent_id)?;
        if sealed_rows > 0 {
            return Err(crate::encryption::seal_refusal_for_sealed_rows(
                agent_id,
                sealed_rows,
            ));
        }
    }
    crate::encryption::seal_content(content, agent_id)
}

/// #3718 (review) — how many rows owned by `agent_id` are sealed at rest.
/// The owner of an envelope is the row's `metadata.agent_id` (the id the
/// content was keyed to — see [`retained_agent_id_for_upsert`]).
///
/// # Errors
/// The count query fails.
pub(crate) fn sealed_row_count_for_agent(conn: &Connection, agent_id: &str) -> Result<u64> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM memories \
         WHERE encrypted_envelope IS NOT NULL \
           AND json_extract(metadata, '$.agent_id') = ?1",
        params![agent_id],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

fn retained_agent_id_for_upsert(conn: &Connection, mem: &Memory) -> Result<String> {
    let incoming = memory_agent_id(mem);
    if !crate::encryption::encryption_enabled(None) {
        return Ok(incoming.to_string());
    }
    use rusqlite::OptionalExtension;
    // #3690 — the surviving row is the LIVE slot holder: a tombstone holds no
    // slot (the v100 partial index excludes it), so its metadata must not
    // pick the seal recipient for a row that will land BESIDE it.
    let existing_metadata: Option<String> = conn
        .query_row(
            &format!(
                "SELECT metadata FROM memories WHERE title = ?1 AND namespace = ?2 AND {}",
                crate::models::TITLE_SLOT_INDEX_PREDICATE
            ),
            params![mem.title, mem.namespace],
            |r| r.get(0),
        )
        .optional()?;
    let Some(raw) = existing_metadata else {
        // No conflict target — the incoming row IS the surviving row.
        return Ok(incoming.to_string());
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) else {
        // Unparseable stored metadata: the reader falls back to `{}` (see
        // `row_to_memory`), so the surviving row reads no agent_id at all.
        // Seal to the incoming id and let the post-write reconcile repair it
        // rather than guessing here.
        return Ok(incoming.to_string());
    };
    // #3626 — an UNSTAMPED surviving row retains NO owner after the merge
    // (the arm drops the incoming id), so there is no recipient key: return
    // the empty id and let the seal gate refuse fail-closed rather than seal
    // to an identity the row will never carry.
    Ok(metadata_agent_id_slot(&parsed)
        .unwrap_or_default()
        .to_string())
}

/// v1.0.0 #2383 (N1) — seal content for a write that may land on the
/// `(title, namespace)` conflict arm, keyed to the identity the surviving row
/// will RETAIN rather than the incoming writer's.
pub(super) fn seal_content_for_upsert(conn: &Connection, mem: &Memory) -> Result<UpsertSeal> {
    let sealed_under = retained_agent_id_for_upsert(conn, mem)?;
    // Fail-closed: an enabled gate over a row that will retain NO agent id
    // has no recipient key, and `seal_content` refuses rather than silently
    // storing plaintext.
    let sealed = seal_content_guarded(conn, &mem.content, &sealed_under)?;
    Ok(match sealed {
        Some((envelope, placeholder)) => UpsertSeal {
            content_to_store: placeholder,
            envelope: Some(envelope),
            sealed_under,
        },
        None => UpsertSeal {
            content_to_store: mem.content.clone(),
            envelope: None,
            sealed_under,
        },
    })
}

/// v1.0.0 #2383 (N1) — post-write backstop that guarantees the invariant
/// "a non-NULL `encrypted_envelope` MUST open under the row's persisted
/// `metadata.agent_id`", even when the pre-read in
/// [`retained_agent_id_for_upsert`] raced a concurrent first-creation.
///
/// The lookup is keyed on `encrypted_envelope = <our bytes>`, so it fires
/// ONLY for the row that actually carries the envelope this call sealed (a
/// newer-wins merge whose incoming row LOST keeps the local envelope, which
/// is already consistent, and matches nothing here). Envelopes carry a fresh
/// random DEK + nonce per seal, so the byte match is an exact identity test.
///
/// No-op when encryption is off (`envelope` is `None`) — zero extra
/// statements on the default path. MUST be called inside the same
/// transaction as the upsert so no reader ever observes the intermediate
/// state; the sqlite upsert funnels take `BEGIN IMMEDIATE` for exactly this.
pub(super) fn reconcile_envelope_owner(
    conn: &Connection,
    id: &str,
    plaintext: &str,
    seal: &UpsertSeal,
) -> Result<()> {
    let Some(our_envelope) = seal.envelope_bytes() else {
        return Ok(());
    };
    use rusqlite::OptionalExtension;
    let retained: Option<rusqlite::types::Value> = conn
        .query_row(
            "SELECT json_extract(metadata, '$.agent_id') FROM memories \
             WHERE id = ?1 AND encrypted_envelope = ?2",
            params![id, our_envelope],
            |r| r.get(0),
        )
        .optional()?;
    let Some(retained) = retained else {
        // Our envelope is not the one that survived — nothing to reconcile.
        return Ok(());
    };
    // Mirror `row_to_memory`: a non-text value reads as the empty agent id.
    let retained = match retained {
        rusqlite::types::Value::Text(s) => s,
        _ => String::new(),
    };
    if retained == seal.sealed_under {
        return Ok(());
    }
    tracing::warn!(
        target: UNDECRYPTABLE_ROW_TRACE_TARGET,
        memory_id = %id,
        sealed_under = %seal.sealed_under,
        retained_agent_id = %retained,
        "{ENVELOPE_OWNER_RECONCILED_MSG}"
    );
    // Re-seal the SAME plaintext under the retained identity. `seal_content`
    // fails closed when the retained id is empty, which rolls the enclosing
    // transaction back rather than leaving an unreadable row on disk.
    let repaired = seal_content_guarded(conn, plaintext, &retained)?;
    let Some((repaired_envelope, placeholder)) = repaired else {
        // Encryption was disabled between the seal and this check. Nothing
        // safe to write here; leave the row untouched and surface loudly.
        return Err(anyhow::anyhow!(
            "at-rest encryption was disabled mid-write; refusing to reconcile \
             the envelope of memory {id}"
        ));
    };
    // APPEND-ONLY-SANCTIONED (#1823 G6) — CIPHERTEXT RE-KEY, not a content
    // revision. This rewrites the ENCODING of content this very transaction
    // just committed: the same plaintext, re-sealed to the identity the
    // surviving row retained. The durable memory TEXT is bit-identical before
    // and after (`content` goes placeholder -> the same placeholder; only the
    // AEAD envelope's recipient key changes), so there is no new version to
    // record — and the enclosing `insert` / `insert_if_newer` funnel has
    // ALREADY appended the revision leaf for the write being repaired.
    // Emitting a second leaf here would assert a content change that did not
    // happen, polluting the signed ledger with a no-op revision. The
    // `encrypted_envelope = ?2` guard scopes the UPDATE to the exact row
    // still carrying the envelope we wrote, so this can never touch another
    // writer's row.
    conn.execute(
        "UPDATE memories SET content = ?3, encrypted_envelope = ?4 \
         WHERE id = ?1 AND encrypted_envelope = ?2",
        params![id, our_envelope, placeholder, repaired_envelope],
    )?;
    Ok(())
}

/// WARN emitted when the #2383 backstop had to re-key a freshly written
/// envelope to the identity the surviving row retained.
const ENVELOPE_OWNER_RECONCILED_MSG: &str = "upsert-merge landed on a row that retains a DIFFERENT agent_id than the \
     content was sealed to (concurrent first-creation race); re-sealing the \
     merged content to the retained identity so the row stays readable";

pub fn insert(conn: &Connection, mem: &Memory) -> Result<String> {
    insert_inner(
        conn,
        mem,
        VvMode::LocalDerived,
        InsertConflictArm::Merge,
        None,
    )
}

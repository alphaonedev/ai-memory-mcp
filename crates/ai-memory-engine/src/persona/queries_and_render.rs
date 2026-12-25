// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Validate that `entity_id` is non-empty and inside the same length
/// envelope `validate::validate_agent_id` enforces — operators
/// frequently reuse the same identifier for both, so the validation
/// rule stays symmetric.
pub(super) fn validate_entity_id(entity_id: &str) -> std::result::Result<(), PersonaError> {
    if entity_id.trim().is_empty() {
        return Err(PersonaError::Validation(
            crate::errors::msg::ENTITY_ID_EMPTY.into(),
        ));
    }
    if entity_id.len() > 128 {
        return Err(PersonaError::Validation(format!(
            "entity_id exceeds 128 characters (got {})",
            entity_id.len()
        )));
    }
    Ok(())
}

/// Read the most recent persona for `(entity_id, namespace)`, returning
/// `None` when the entity has never had a persona minted.
///
/// Used by the `memory_persona` read-only MCP tool and by the
/// `ai-memory persona <entity_id>` CLI command. Indexed lookup via
/// `idx_personas_by_entity`.
pub fn get_latest_persona(
    conn: &Connection,
    entity_id: &str,
    namespace: &str,
) -> Result<Option<Persona>> {
    // #10830 (`NHI-P1-4`) — never serve quarantined, contaminated, tombstoned,
    // retracted, or archived personas (`lifecycle_visible_clause("")`).
    let mut stmt = conn.prepare(&format!(
        "SELECT id, entity_id, namespace, content, created_at, COALESCE(persona_version, 1), metadata
         FROM memories
         WHERE memory_kind = 'persona'
           AND entity_id = ?1
           AND namespace = ?2
           {lifecycle_vis}
         ORDER BY COALESCE(persona_version, 0) DESC, created_at DESC
         LIMIT 1",
        lifecycle_vis = crate::models::lifecycle_visible_clause(""),
    ))?;
    let row: Option<(String, String, String, String, String, i32, String)> = stmt
        .query_row(rusqlite::params![entity_id, namespace], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })
        .ok();
    let Some((id, entity_id, namespace, body_md, generated_at, version, metadata_str)) = row else {
        return Ok(None);
    };
    let meta: serde_json::Value =
        serde_json::from_str(&metadata_str).unwrap_or_else(|_| serde_json::json!({}));
    let envelope = meta.get("persona").cloned().unwrap_or_default();
    let sources = envelope
        .get("sources")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let attest_level = envelope
        .get(field_names::ATTEST_LEVEL)
        .and_then(|v| v.as_str())
        .unwrap_or(crate::models::AttestLevel::Unsigned.as_str())
        .to_string();
    Ok(Some(Persona {
        id,
        entity_id,
        namespace,
        body_md,
        sources,
        generated_at,
        version,
        attest_level,
    }))
}

/// Resolve the next `persona_version` for `(entity_id, namespace)`.
/// Returns `1` when no prior persona exists for the pair.
///
/// # Cluster-A COR-2 fix (issue #1241)
///
/// Pre-fix the body folded every rusqlite error into `Ok(1)` via the
/// local `optional_default(0_i32)` shim. That collapsed three
/// semantically distinct cases — `Ok(n)`, `Err(QueryReturnedNoRows)`,
/// and `Err(other)` (lock-timeout, IO, schema drift, …) — into a
/// single happy-path branch. A transient DB lock at the very
/// moment a new persona row was being minted would silently mint
/// `persona_version = 1` even when a prior row existed, breaking
/// the monotonic-version contract that downstream consumers rely
/// on (forensic audit, federation push, `persona_title()` lookup).
///
/// Post-fix mirrors the [`crate::atomisation::read_atomised_into`]
/// COR-2 pattern: `Ok(_)` returns the value, `Err(QueryReturnedNoRows)`
/// is the documented "no prior persona" path that maps to `Ok(1)`,
/// every other rusqlite error propagates via `?` and surfaces as
/// the caller's `anyhow::Error`. Pinned by
/// [`tests::next_version_propagates_db_errors`].
pub(super) fn next_version(conn: &Connection, entity_id: &str, namespace: &str) -> Result<i32> {
    match conn.query_row(
        "SELECT COALESCE(MAX(persona_version), 0)
         FROM memories
         WHERE memory_kind = 'persona'
           AND entity_id = ?1
           AND namespace = ?2",
        rusqlite::params![entity_id, namespace],
        |r| r.get::<_, i32>(0),
    ) {
        Ok(n) => Ok(n + 1),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(1),
        Err(e) => Err(e.into()),
    }
}

/// Load up to `limit` reflection-kind memories from `namespace` whose
/// stored `mentioned_entity_id` matches.
///
/// v0.7.0 polish PERF-8 (issue #781): previously this matched candidate
/// reflections with `(title|content|metadata) LIKE '%<entity>%'` — a
/// full-table scan across three TEXT columns for every reflection in
/// the namespace. The fix relies on the schema-v42
/// `mentioned_entity_id` column (populated at write time by
/// [`crate::storage::extract_mentioned_entity_id`]; backfilled for
/// legacy rows by the v42 migration) so the source pool is loaded via
/// an indexed equality lookup against
/// `idx_memories_mentioned_entity`. The query plan changes from
/// `SCAN memories` to `SEARCH memories USING INDEX
/// idx_memories_mentioned_entity (mentioned_entity_id=? AND namespace=?)`.
///
/// The lookup is bounded by `limit` so a runaway namespace can't blow
/// the prompt budget.
pub(super) fn load_reflections_for_entity(
    conn: &Connection,
    entity_id: &str,
    namespace: &str,
    limit: usize,
    reader: Option<&str>,
) -> Result<Vec<Memory>> {
    // #3693 + #10830 (`NHI-P1-8`) — never include hidden or live-contradicted
    // reflections (checking BOTH sides of `contradicts` joined to a live
    // opposing memory, matching `corroboration/mod.rs`), and prioritize
    // `agent_attested` and `$.corroboration.status = 'established'`.
    let valid_time_fn = crate::storage::connection::SQL_FN_RFC3339_EPOCH_MICROS;
    let now_micros = chrono::Utc::now().timestamp_micros();
    let mut stmt = conn.prepare(&format!(
        "SELECT *
         FROM memories
         WHERE namespace = ?1
           AND memory_kind = 'reflection'
           AND mentioned_entity_id = ?2
           {lifecycle_vis}
           AND NOT EXISTS (
               SELECT 1
               FROM memory_links ml
               JOIN memories other
                 ON other.id = CASE WHEN ml.source_id = memories.id THEN ml.target_id ELSE ml.source_id END
               WHERE (ml.source_id = memories.id OR ml.target_id = memories.id)
                 AND ml.relation = 'contradicts'
                 AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > ?3)
                 AND other.lifecycle_state NOT IN ('tombstoned', 'quarantined', 'contaminated')
           )
         ORDER BY
           CASE WHEN json_extract(metadata, '$.attest_level') = 'agent_attested' THEN 1 ELSE 0 END DESC,
           CASE WHEN json_extract(metadata, '$.corroboration.status') = 'established' THEN 1 ELSE 0 END DESC,
           priority DESC,
           created_at DESC
         LIMIT ?4",
        lifecycle_vis = crate::models::lifecycle_visible_clause(""),
    ))?;
    let rows = stmt.query_map(
        rusqlite::params![namespace, entity_id, now_micros, sql_row_cap(limit, reader)],
        crate::storage::row_to_memory,
    )?;
    collect_admitted(rows, limit, reader)
}

/// v0.7.0 issue #848 — cross-namespace reflection loader. Identical
/// to [`load_reflections_for_entity`] minus the `namespace = ?`
/// predicate so a single query aggregates every reflection that
/// references the entity regardless of which namespace it lives in.
/// Still rides the `idx_memories_mentioned_entity` PERF-8 index
/// (mentioned_entity_id is the leading column). Bounded by `limit`.
pub(super) fn load_reflections_for_entity_any_namespace(
    conn: &Connection,
    entity_id: &str,
    limit: usize,
    reader: Option<&str>,
) -> Result<Vec<Memory>> {
    // #3693 + #10830 (`NHI-P1-8`) — same fail-closed visibility, two-sided
    // live contradiction exclusion, and `agent_attested` /
    // `$.corroboration.status = 'established'` prioritization.
    let valid_time_fn = crate::storage::connection::SQL_FN_RFC3339_EPOCH_MICROS;
    let now_micros = chrono::Utc::now().timestamp_micros();
    let mut stmt = conn.prepare(&format!(
        "SELECT *
         FROM memories
         WHERE memory_kind = 'reflection'
           AND mentioned_entity_id = ?1
           {lifecycle_vis}
           AND NOT EXISTS (
               SELECT 1
               FROM memory_links ml
               JOIN memories other
                 ON other.id = CASE WHEN ml.source_id = memories.id THEN ml.target_id ELSE ml.source_id END
               WHERE (ml.source_id = memories.id OR ml.target_id = memories.id)
                 AND ml.relation = 'contradicts'
                 AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > ?2)
                 AND other.lifecycle_state NOT IN ('tombstoned', 'quarantined', 'contaminated')
           )
         ORDER BY
           CASE WHEN json_extract(metadata, '$.attest_level') = 'agent_attested' THEN 1 ELSE 0 END DESC,
           CASE WHEN json_extract(metadata, '$.corroboration.status') = 'established' THEN 1 ELSE 0 END DESC,
           priority DESC,
           created_at DESC
         LIMIT ?3",
        lifecycle_vis = crate::models::lifecycle_visible_clause(""),
    ))?;
    let rows = stmt.query_map(
        rusqlite::params![entity_id, now_micros, sql_row_cap(limit, reader)],
        crate::storage::row_to_memory,
    )?;
    collect_admitted(rows, limit, reader)
}

/// #8754 — the SQL `LIMIT` for a reflection-pool query. The trusted pass
/// (`reader == None`) keeps the `limit`-row cap; a caller-bound pass streams
/// the entity's (index-backed) rows so hidden ones cannot starve visible ones,
/// and [`collect_admitted`] stops at `limit` ADMITTED rows.
pub(super) fn sql_row_cap(limit: usize, reader: Option<&str>) -> i64 {
    match reader {
        None => i64::try_from(limit).unwrap_or(i64::MAX),
        Some(_) => i64::MAX,
    }
}

/// #8754 — keep only the rows `memory_get` would show `reader`
/// ([`crate::visibility::admit_derived_source`], read use), in query order,
/// stopping after `limit` admitted rows. One pass, no buffering of hidden
/// rows: a hidden body never leaves this function.
pub(super) fn collect_admitted(
    rows: impl Iterator<Item = rusqlite::Result<Memory>>,
    limit: usize,
    reader: Option<&str>,
) -> Result<Vec<Memory>> {
    let mut out = Vec::new();
    for row in rows {
        if out.len() >= limit {
            break;
        }
        let mem = row?;
        if crate::visibility::admit_derived_source(
            &mem,
            reader,
            crate::visibility::DerivedSourceUse::Read,
        )
        .is_ok()
        {
            out.push(mem);
        }
    }
    Ok(out)
}

/// Compose the on-disk Markdown body. Appends a footer with one
/// `[^N]: <reflection-id>` line per source so every citation in the
/// raw body renders as a clickable footnote in standard Markdown
/// viewers.
pub(super) fn render_body_with_footnotes(raw: &str, sources: &[Memory]) -> String {
    let mut out = String::with_capacity(raw.len() + sources.len() * 64);
    out.push_str(raw.trim_end());
    out.push_str("\n\n## Sources\n\n");
    for (idx, src) in sources.iter().enumerate() {
        // 1-based citation index keeps Markdown readers happy.
        out.push_str(&format!("[^{}]: {} — `{}`\n", idx + 1, src.title, src.id));
    }
    out
}

/// Title format used for Persona memories. Embeds the version so the
/// (title, namespace) uniqueness constraint never trips between
/// generations.
pub(super) fn persona_title(entity_id: &str, version: i32) -> String {
    format!("__persona_{entity_id}_v{version}")
}

/// Append a `persona_generated` row to the H5 audit chain so an
/// auditor walking `signed_events` can replay every persona mint /
/// regeneration with provenance over the source-id list.
///
/// v0.7.0 issue #812 / #813 — when the persona was signed, `signature`
/// carries the 64-byte Ed25519 bytes and `attest_level` stamps the
/// label the persona ended up with (`self_signed` or `peer_attested`).
/// When the persona was unsigned both fall back to `None` / `unsigned`
/// preserving the pre-#812 ledger shape.
pub(super) fn emit_persona_generated_event(
    conn: &Connection,
    persona_id: &str,
    agent_id: &str,
    sources: &[String],
    now: &str,
    signature: Option<&[u8]>,
    attest_level: &str,
) -> Result<()> {
    let mut hasher = Sha256::new();
    hasher.update(persona_id.as_bytes());
    hasher.update(b"\x1f");
    for src in sources {
        hasher.update(src.as_bytes());
        hasher.update(b"\x1f");
    }
    let payload_hash = hasher.finalize().to_vec();
    let event = SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: agent_id.to_string(),
        event_type: crate::signed_events::event_types::PERSONA_GENERATED.to_string(),
        payload_hash,
        signature: signature.map(<[u8]>::to_vec),
        attest_level: attest_level.to_string(),
        timestamp: now.to_string(),
        ..SignedEvent::default()
    };
    let anchor = append_signed_event_no_tx(conn, &event)?;
    crate::storage::escalation_deferral::defer_audit_anchor(conn, anchor);
    Ok(())
}

/// Render a YAML-frontmatter Markdown export of a persona — mirrors
/// QW-1's reflection-export envelope so operators can `cat` a
/// persona alongside reflections from the same directory tree.
#[must_use]
pub fn render_persona_md(persona: &Persona) -> String {
    use crate::yaml_frontmatter::{YamlScalarKind, yaml_scalar};
    let mut out = String::with_capacity(persona.body_md.len() + 256);
    out.push_str("---\n");
    // #8493: every string site goes through the shared YAML scalar encoder.
    out.push_str(&format!(
        "memory_id: {}\n",
        yaml_scalar(&persona.id, YamlScalarKind::StoredString)
    ));
    out.push_str(&format!(
        "entity_id: {}\n",
        yaml_scalar(&persona.entity_id, YamlScalarKind::StoredString)
    ));
    out.push_str(&format!(
        "namespace: {}\n",
        yaml_scalar(&persona.namespace, YamlScalarKind::StoredString)
    ));
    out.push_str(&format!("persona_version: {}\n", persona.version));
    out.push_str(&format!(
        "generated_at: {}\n",
        yaml_scalar(&persona.generated_at, YamlScalarKind::Timestamp)
    ));
    out.push_str(&format!(
        "attest_level: {}\n",
        yaml_scalar(&persona.attest_level, YamlScalarKind::StoredString)
    ));
    out.push_str(&format!("sources: {}\n", persona.sources.len()));
    out.push_str("---\n\n");
    out.push_str(&persona.body_md);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Render a structured JSON envelope mirroring [`render_persona_md`].
/// Field order is stable for the test snapshot — we build a
/// `BTreeMap`-backed `Value` so callers can pin the wire shape.
#[must_use]
pub fn render_persona_json(persona: &Persona) -> String {
    let mut map: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    map.insert("memory_id", serde_json::Value::String(persona.id.clone()));
    map.insert(
        "entity_id",
        serde_json::Value::String(persona.entity_id.clone()),
    );
    map.insert(
        "namespace",
        serde_json::Value::String(persona.namespace.clone()),
    );
    map.insert(
        field_names::PERSONA_VERSION,
        serde_json::Value::Number(serde_json::Number::from(persona.version)),
    );
    map.insert(
        field_names::GENERATED_AT,
        serde_json::Value::String(persona.generated_at.clone()),
    );
    map.insert(
        field_names::ATTEST_LEVEL,
        serde_json::Value::String(persona.attest_level.clone()),
    );
    map.insert(
        "sources",
        serde_json::Value::Array(
            persona
                .sources
                .iter()
                .map(|s| serde_json::Value::String(s.clone()))
                .collect(),
        ),
    );
    map.insert(
        "body_md",
        serde_json::Value::String(persona.body_md.clone()),
    );
    serde_json::to_string_pretty(&map).unwrap_or_else(|_| "{}".to_string())
}

// ---------------------------------------------------------------------------
// Local helper trait removed
// ---------------------------------------------------------------------------
//
// The `OptionalDefault` shim is gone as of #1241. Its only caller
// (`next_version`) was the source of the COR-2 error-masking bug —
// rusqlite errors other than `QueryReturnedNoRows` were folded into
// the default value and silently swallowed. The replacement explicit
// `match` block at the call-site distinguishes the three result
// arms (`Ok` / `QueryReturnedNoRows` / `Err(other)`) so transient DB
// faults propagate via `?` instead of collapsing to `Ok(1)`.

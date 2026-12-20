// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) math, timestamp, string, canonicalization, and
//! validation helpers lifted from `store-sqlite` so both storage backends and
//! higher layers share a single dependency-free source of truth.
//!
//! Zero SQL, zero `rusqlite`/`sqlx`/`axum`/`tokio`, zero L1+ imports.

use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Duration, SecondsFormat, SubsecRound, Timelike, Utc};
use serde_json::Value;

use crate::models::vocab::{
    A2A_ACTIVE_TASK_MAX_AGE_SECS, EFFECT_MARKER_KEY, FIND_PATHS_MAX_PREFIXES,
    FORGET_TOMBSTONE_DROP_MSG, FORGET_TOMBSTONE_TRACE_TARGET, LINEAGE_MAX_DEPTH, MAX_FTS_OR_TERMS,
    META_KEY_AGENT_ID, META_KEY_WHY_TRACE, RESERVED_PAYLOAD_KEYS, SOFT_LOSER_SCORE_FACTOR,
    WHY_TRACE_SUBSTRATE_SYSTEM,
};
use crate::models::{
    ActionState, KindProvenance, LifecycleState, Memory, MemoryKind, Taxonomy, TaxonomyNode,
    field_names,
};

/// Current UTC instant truncated to microsecond precision for SQLite/Postgres
/// round-trip parity (#8542).
#[must_use]
pub fn utc_now_micros() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

/// Format `ts` with exact microsecond UTC precision (`...Z`).
#[must_use]
pub fn format_utc_micros(ts: DateTime<Utc>) -> String {
    ts.trunc_subsecs(6)
        .to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Truncate a UTC timestamp to microsecond precision (floor).
#[must_use]
pub fn truncate_to_microseconds(t: DateTime<Utc>) -> DateTime<Utc> {
    let micros = t.nanosecond() / 1_000;
    t.with_nanosecond(micros * 1_000).unwrap_or(t)
}

/// RFC 3339 (millisecond, `Z`) cutoff before which an active A2A task is
/// abandoned, relative to `now`.
#[must_use]
pub fn abandoned_cutoff(now: DateTime<Utc>) -> String {
    (now - Duration::seconds(A2A_ACTIVE_TASK_MAX_AGE_SECS))
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Keep only A2A history entries whose inbox memory is still linked to the
/// task. Entries without a readable `memoryId` are dropped (fail closed).
#[must_use]
pub fn filter_linked_history(history: &Value, linked: &HashSet<String>) -> Value {
    let kept = history
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter(|e| {
                    e.get("memoryId")
                        .and_then(Value::as_str)
                        .is_some_and(|m| linked.contains(m))
                })
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Value::Array(kept)
}

/// Clamp an optional subtree decontamination depth into `1..=LINEAGE_MAX_DEPTH`.
#[must_use]
pub fn clamp_subtree_depth(max_depth: Option<usize>) -> usize {
    max_depth
        .filter(|&d| d >= 1)
        .unwrap_or(LINEAGE_MAX_DEPTH)
        .min(LINEAGE_MAX_DEPTH)
}

/// Shared error text for a negative `after_seq` request.
#[must_use]
pub fn negative_after_seq_detail(after_seq: i64) -> String {
    format!("after_seq must be >= 0, got {after_seq}")
}

/// Maximum page size for `sync_seq` walks.
pub const SEQ_PAGE_LIMIT_MAX: usize = 10_000;

/// Clamp a `sync_seq` walk page limit into `1..=SEQ_PAGE_LIMIT_MAX`.
#[must_use]
pub fn clamp_seq_limit(limit: usize) -> usize {
    limit.clamp(1, SEQ_PAGE_LIMIT_MAX)
}

/// `true` when `metadata.why_trace` is present and non-blank.
#[must_use]
pub fn why_trace_present(metadata: &Value) -> bool {
    metadata
        .get(META_KEY_WHY_TRACE)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

/// Multiplicative recall-score penalty for a contradiction-conserved soft loser.
#[must_use]
pub fn soft_loser_penalty(metadata: &Value) -> f64 {
    let loser = metadata
        .get(crate::models::field_names::CONTRADICTION_SOFT_LOSER)
        .and_then(Value::as_bool)
        == Some(true);
    if loser { SOFT_LOSER_SCORE_FACTOR } else { 1.0 }
}

/// Operator-facing error detail for a non-BLOB `encrypted_envelope` column.
#[must_use]
pub(crate) fn malformed_envelope_detail(kind: &str) -> String {
    format!("encrypted_envelope holds a non-BLOB {kind} value (corrupt or tampered row)")
}

/// Operator-facing refusal detail when `find_paths` exceeds its prefix budget.
#[must_use]
pub fn find_paths_budget_exceeded_message() -> String {
    format!(
        "path traversal exceeded the materialised-prefix budget \
         (FIND_PATHS_MAX_PREFIXES={FIND_PATHS_MAX_PREFIXES}); narrow the request \
         (lower max_depth, or choose a less densely connected source/target pair)"
    )
}

/// Operator-facing error detail when `swarm_rewind` cannot find its root row.
#[must_use]
pub(crate) fn rewind_root_not_found(root_id: &str) -> String {
    format!("swarm_rewind: root memory {root_id} not found")
}

/// Shared error text for an illegal action state transition.
#[must_use]
pub fn illegal_transition_detail(from: ActionState, to: ActionState) -> String {
    format!(
        "illegal action transition: {} -> {}",
        from.as_str(),
        to.as_str()
    )
}

// ---- Row / metadata / provenance / why_trace pure helpers ------------------

/// Extract the denormalised `mentioned_entity_id` for a reflection memory
/// (`metadata.entity_id` first, then `[entity:X]` title marker).
#[must_use]
pub(crate) fn extract_mentioned_entity_id(mem: &Memory) -> Option<String> {
    if mem.memory_kind != MemoryKind::Reflection {
        return None;
    }
    if let Some(eid) = mem
        .metadata
        .get(field_names::ENTITY_ID)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(eid.to_string());
    }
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

/// Denormalise the `kind_provenance` column from `metadata.kind_provenance` (#1945).
#[must_use]
pub(crate) fn extract_kind_provenance(mem: &Memory) -> Option<&'static str> {
    KindProvenance::from_metadata(&mem.metadata).map(|p| p.as_str())
}

/// The `metadata.agent_id` NHI provenance marker on a memory (`""` when absent
/// or non-string), shared across seal and decrypt paths.
#[must_use]
pub(crate) fn memory_agent_id(mem: &Memory) -> &str {
    mem.metadata
        .get(META_KEY_AGENT_ID)
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// Pull `metadata.agent_id` from a raw JSON metadata blob (`""` when absent or
/// unparseable).
#[must_use]
pub fn agent_id_from_metadata_json(metadata_json: &str) -> String {
    serde_json::from_str::<Value>(metadata_json)
        .ok()
        .as_ref()
        .and_then(|m| m.get(META_KEY_AGENT_ID))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// Stamp [`WHY_TRACE_SUBSTRATE_SYSTEM`] on a substrate-authored write's
/// metadata when it carries no caller-supplied `why_trace` (#2110).
pub fn stamp_substrate_why_trace(metadata: &mut Value) {
    if why_trace_present(metadata) {
        return;
    }
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            META_KEY_WHY_TRACE.to_string(),
            Value::String(WHY_TRACE_SUBSTRATE_SYSTEM.to_string()),
        );
    }
}

// ---- Forget / tombstone / severance / import-diff pure helpers -------------

/// Canonical body signed by the daemon under `DaemonDomain::Tombstone` (#10074).
#[must_use]
pub fn forget_tombstone_signing_body(
    memory_id: &str,
    namespace: &str,
    forgotten_at: &str,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(memory_id.len() + namespace.len() + forgotten_at.len() + 2);
    bytes.extend_from_slice(memory_id.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(namespace.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(forgotten_at.as_bytes());
    bytes
}

/// Canonical signable bytes for `SUBSTRATE_NAMESPACE_STANDARD_SEVERED` (#3290).
#[must_use]
pub(crate) fn namespace_standard_severed_signable_bytes(
    standard_id: &str,
    namespaces: &[String],
    severed_at: &str,
) -> Vec<u8> {
    let mut sorted: Vec<&str> = namespaces.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    let mut out = Vec::new();
    out.extend_from_slice(standard_id.as_bytes());
    for ns in sorted {
        out.push(0);
        out.extend_from_slice(ns.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(severed_at.as_bytes());
    out
}

/// Emit the single canonical forget-tombstone resurrection-guard drop log (#4029).
pub(crate) fn log_forget_tombstone_drop(memory_id: &str) {
    tracing::info!(
        target: FORGET_TOMBSTONE_TRACE_TARGET,
        memory_id = %memory_id,
        "{FORGET_TOMBSTONE_DROP_MSG}"
    );
}

/// `true` when an incoming import row diverges from an existing durable row in
/// `title` or `content` (deliberately ignoring metadata restamps).
#[must_use]
pub fn imported_row_diverges(existing: &Memory, incoming: &Memory) -> bool {
    existing.title != incoming.title || existing.content != incoming.content
}

/// Strip zero-width and invisible Unicode characters that could bypass FTS search.
#[must_use]
pub(crate) fn strip_invisible(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{200B}'
                    | '\u{200C}'
                    | '\u{200D}'
                    | '\u{FEFF}'
                    | '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{2060}'
                    | '\u{2061}'..='\u{2064}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
            )
        })
        .collect()
}

/// Backend-agnostic strict tokeniser for a destructive `forget` pattern (#3171).
///
/// # Errors
///
/// Returns a human-readable refusal when sanitisation would drop a narrowing
/// conjunct (empty pattern, over [`MAX_FTS_OR_TERMS`], boolean operator, or a
/// token that sanitises to empty).
pub fn strict_forget_tokens(pat: &str) -> Result<Vec<String>, String> {
    let cleaned = strip_invisible(pat);
    let raw: Vec<&str> = cleaned
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .collect();
    if raw.is_empty() {
        return Err(
            "forget pattern is empty after sanitisation; refusing rather than \
                    widening the delete"
                .to_string(),
        );
    }
    if raw.len() > MAX_FTS_OR_TERMS {
        return Err(format!(
            "forget pattern has {} terms, over the {MAX_FTS_OR_TERMS}-term cap; \
             the clamp would DROP narrowing AND-conjuncts and widen the delete — \
             narrow the pattern instead",
            raw.len()
        ));
    }
    let mut tokens: Vec<String> = Vec::with_capacity(raw.len());
    for token in raw {
        let upper = token.to_uppercase();
        if upper == "AND" || upper == "OR" || upper == "NOT" || upper == "NEAR" {
            return Err(format!(
                "forget pattern token {token:?} is an FTS5 boolean operator, which \
                 the sanitiser strips; every token must be a literal search term"
            ));
        }
        let clean: String = token
            .chars()
            .filter(|c| {
                !matches!(
                    *c,
                    '"' | '*' | '^' | '{' | '}' | '(' | ')' | ':' | '|' | '+'
                )
            })
            .collect();
        if clean.is_empty() {
            return Err(format!(
                "forget pattern token {token:?} sanitises to nothing; dropping it \
                 would widen the delete to rows that do not match it"
            ));
        }
        tokens.push(clean);
    }
    Ok(tokens)
}

// ---- Timestamp canonicalization, graph adjacency, taxonomy folding ---------

/// Render an instant as the canonical `valid_until` wire stamp (UTC,
/// microsecond precision, RFC 3339 `Z` suffix; #3809).
#[must_use]
pub(crate) fn render_valid_until_stamp(instant: DateTime<Utc>) -> String {
    truncate_to_microseconds(instant).to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

/// Canonicalize an optional `valid_until` stamp for cross-backend parity (#3281/#3322).
#[must_use]
pub(crate) fn canonicalize_valid_until_stamp(valid_until: Option<&str>) -> String {
    match valid_until {
        Some(raw) => DateTime::parse_from_rfc3339(raw).map_or_else(
            |_| raw.to_string(),
            |dt| render_valid_until_stamp(dt.with_timezone(&Utc)),
        ),
        None => render_valid_until_stamp(Utc::now()),
    }
}

/// Canonical-on-read rule for a stored link `valid_until` (#3809).
#[must_use]
pub(crate) fn canonical_valid_until_on_read(stored: Option<String>) -> Option<String> {
    stored.map(|raw| canonicalize_valid_until_stamp(Some(&raw)))
}

/// Build an undirected adjacency map restricted to `frontier` nodes, sorted
/// deterministically per neighbour list.
#[must_use]
pub fn build_undirected_adjacency(
    edges: &[(String, String)],
    frontier: &HashSet<&str>,
) -> HashMap<String, Vec<String>> {
    let mut sets: HashMap<String, BTreeSet<String>> = HashMap::new();
    for (source, target) in edges {
        if frontier.contains(source.as_str()) {
            sets.entry(source.clone())
                .or_default()
                .insert(target.clone());
        }
        if frontier.contains(target.as_str()) {
            sets.entry(target.clone())
                .or_default()
                .insert(source.clone());
        }
    }
    sets.into_iter()
        .map(|(node, neighbours)| (node, neighbours.into_iter().collect()))
        .collect()
}

pub(crate) fn sort_taxonomy(node: &mut TaxonomyNode) {
    node.children.sort_by(|a, b| a.name.cmp(&b.name));
    for child in &mut node.children {
        sort_taxonomy(child);
    }
}

/// Fold walked `(namespace, count)` groups into a sorted [`Taxonomy`] tree.
#[doc(hidden)]
#[must_use]
pub fn fold_taxonomy_groups(
    prefix: &str,
    effective_depth: usize,
    total_count: usize,
    truncated: bool,
    groups: Vec<(String, usize)>,
) -> Taxonomy {
    let root_name = prefix.rsplit('/').next().unwrap_or("").to_string();
    let mut root = TaxonomyNode {
        namespace: prefix.to_string(),
        name: root_name,
        count: 0,
        subtree_count: 0,
        children: Vec::new(),
    };

    for (ns, c) in groups {
        let suffix: &str = if prefix.is_empty() {
            ns.as_str()
        } else if ns == prefix {
            ""
        } else if ns.len() > prefix.len() + 1
            && ns.starts_with(prefix)
            && ns.as_bytes()[prefix.len()] == b'/'
        {
            &ns[prefix.len() + 1..]
        } else {
            continue;
        };
        let all_segments: Vec<&str> = if suffix.is_empty() {
            Vec::new()
        } else {
            suffix.split('/').collect()
        };
        let take = all_segments.len().min(effective_depth);
        let used = &all_segments[..take];
        let exact_match_in_view = take == all_segments.len();

        root.subtree_count += c;
        if used.is_empty() {
            root.count += c;
            continue;
        }

        let mut path_so_far = prefix.to_string();
        let mut node = &mut root;
        for (i, seg) in used.iter().enumerate() {
            if !path_so_far.is_empty() {
                path_so_far.push('/');
            }
            path_so_far.push_str(seg);
            let pos = node.children.iter().position(|ch| ch.name == *seg);
            let idx = if let Some(p) = pos {
                p
            } else {
                node.children.push(TaxonomyNode {
                    namespace: path_so_far.clone(),
                    name: (*seg).to_string(),
                    count: 0,
                    subtree_count: 0,
                    children: Vec::new(),
                });
                node.children.len() - 1
            };
            node = &mut node.children[idx];
            node.subtree_count += c;
            let is_leaf = i + 1 == used.len();
            if is_leaf && exact_match_in_view {
                node.count += c;
            }
        }
    }

    sort_taxonomy(&mut root);

    Taxonomy {
        tree: root,
        total_count,
        truncated,
    }
}

// ---- Pending payload marker & merge-barrier pure helpers -------------------

/// Remove every [`RESERVED_PAYLOAD_KEYS`] entry from `payload` (#4416).
pub fn strip_reserved_payload_keys(payload: &mut Value) -> bool {
    let Some(obj) = payload.as_object_mut() else {
        return false;
    };
    let mut removed = false;
    for key in RESERVED_PAYLOAD_KEYS {
        removed |= obj.remove(*key).is_some();
    }
    removed
}

/// `true` when `payload` is a JSON object carrying a string [`EFFECT_MARKER_KEY`] (#4416).
#[must_use]
pub fn payload_has_effect_marker(payload: &Value) -> bool {
    payload
        .as_object()
        .and_then(|o| o.get(EFFECT_MARKER_KEY))
        .is_some_and(Value::is_string)
}

/// Backend-shared holder check for the cross-id verified-quarantine yield (#9187).
#[must_use]
pub fn is_cross_id_yield_holder(holder: &Memory, inbound: &Memory) -> bool {
    fn author(m: &Memory) -> Option<&str> {
        m.metadata
            .get(META_KEY_AGENT_ID)
            .and_then(Value::as_str)
            .filter(|a| !a.is_empty())
    }
    holder.id != inbound.id
        && holder.lifecycle_state == LifecycleState::Quarantined
        && author(holder).is_some()
        && author(holder) == author(inbound)
}

/// Row written once a quarantine barrier yields to a verified release (#9150).
#[must_use]
pub fn verified_release_candidate(existing: &Memory, prepared: &Memory, merged: Memory) -> Memory {
    if merged.content != prepared.content || merged.title != prepared.title {
        return merged;
    }
    let mut unit = prepared.clone();
    unit.id.clone_from(&existing.id);
    unit.lifecycle_state = existing.lifecycle_state;
    unit
}

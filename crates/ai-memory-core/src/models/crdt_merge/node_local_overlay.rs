// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Boids item 3 R2 (#3266, ruling tmux-22 variant B) — the node-local
/// containment overlay states: the #3324 taint and the #1948 route-IN
/// quarantine. `tombstoned` is deliberately NOT here: a lifecycle tombstone is
/// a REPLICATED deletion that must converge fleet-wide (the title-slot
/// supersede lane, pinned by `federation_causal_order_3699`), so it keeps its
/// newer-wins adoption. One source for the Rust predicate, the SQL twin and
/// the receive-gate normalisation.
pub const NODE_LOCAL_LIFECYCLE_STATES: [LifecycleState; 2] =
    [LifecycleState::Contaminated, LifecycleState::Quarantined];

/// Whether `state` is a node-local containment overlay
/// ([`NODE_LOCAL_LIFECYCLE_STATES`]).
#[must_use]
pub fn is_node_local_lifecycle(state: LifecycleState) -> bool {
    NODE_LOCAL_LIFECYCLE_STATES.contains(&state)
}

/// Boids item 3 R2.1 (#3266; fixes #3750) — the ONE lifecycle merge
/// predicate.
///
/// * A LOCAL `contaminated` / `quarantined` state (a node-local overlay) is
///   never replaced by the remote, whatever the timestamps say — the
///   LOCAL-wins precedent of the node-local `contradiction_*` keys and
///   `governance`. Reversal is a deliberate, signed act (the operator
///   decontaminate / dequarantine route-OUT, R2.5), never a peer write.
/// * A REMOTE `contaminated` is never adopted (only this node's own stamp or
///   rewind may taint a row; the per-write signature does not cover
///   `lifecycle_state`, so a wire taint is unattested).
/// * A REMOTE `quarantined` takes the ordinary newer-wins pick. Every inbound
///   federation funnel normalises a WIRE overlay to `open`
///   ([`normalise_inbound_node_local_overlay`], R2.3) BEFORE the #1948
///   route-IN verdict, so a `quarantined` that reaches the merge is THIS
///   node's own route-IN decision — keying the refusal on it would silently
///   disable #1948 over an existing row (spec R2.3: key on the LOCAL state).
/// * Everything else — including `tombstoned` — is the #224 last-writer-wins,
///   with `#10646` (`G-16`) non-overlay [`LifecycleState::can_federation_transition_to`]
///   validation holding `local.lifecycle_state` when a newer remote attempts an
///   invalid backward or terminal-state regression (`done -> *`, `abandoned -> *`,
///   `active -> open`, `blocked -> open`).
///
/// Deliberately NOT commutative when a side is a node-local overlay or when
/// a non-overlay state transition is disallowed.
#[must_use]
pub fn merge_lifecycle_local_taint_wins(local: &Memory, remote: &Memory) -> LifecycleState {
    if is_node_local_lifecycle(local.lifecycle_state)
        || remote.lifecycle_state == LifecycleState::Contaminated
    {
        return local.lifecycle_state;
    }
    let picked = lww(
        local,
        remote,
        &local.lifecycle_state,
        &remote.lifecycle_state,
    );
    if local.lifecycle_state.can_federation_transition_to(picked) {
        picked
    } else {
        local.lifecycle_state
    }
}

/// The SQL twin of [`merge_lifecycle_local_taint_wins`] for the upsert
/// `ON CONFLICT` arms of BOTH backends (`new` = the incoming row alias,
/// `old` = the stored row alias), so sqlite and postgres cannot drift. The
/// state lists are built from [`NODE_LOCAL_LIFECYCLE_STATES`] and
/// [`super::super::memory::RECALL_VISIBLE_LIFECYCLE_STATES`] (one source).
#[must_use]
pub fn lifecycle_local_taint_wins_case(new: &str, old: &str, newer_wins: &str) -> String {
    let local_wins = NODE_LOCAL_LIFECYCLE_STATES
        .map(|s| format!("'{}'", s.as_str()))
        .join(", ");
    let visible = super::super::memory::RECALL_VISIBLE_LIFECYCLE_STATES
        .map(|s| format!("'{}'", s.as_str()))
        .join(", ");
    let contaminated = LifecycleState::Contaminated.as_str();
    let open = LifecycleState::Open.as_str();
    let active = LifecycleState::Active.as_str();
    let blocked = LifecycleState::Blocked.as_str();
    let done = LifecycleState::Done.as_str();
    let abandoned = LifecycleState::Abandoned.as_str();
    format!(
        "CASE WHEN {old}.lifecycle_state IN ({local_wins}) \
              OR {new}.lifecycle_state = '{contaminated}' \
         THEN {old}.lifecycle_state \
         WHEN {newer_wins} \
              AND NOT ( \
                  ({old}.lifecycle_state IN ('{done}', '{abandoned}') \
                   AND {new}.lifecycle_state IN ({visible}) \
                   AND {new}.lifecycle_state <> {old}.lifecycle_state) \
                  OR ({old}.lifecycle_state IN ('{active}', '{blocked}') \
                      AND {new}.lifecycle_state = '{open}') \
              ) \
         THEN {new}.lifecycle_state ELSE {old}.lifecycle_state END"
    )
}

/// The always-preserved node-local metadata keys (#1824 G7 `contradiction_*`,
/// the #3324 `contamination` marker, and `#10830` `DIST-P1-3`
/// `_local_restored_at`): a LOCAL value survives every federation merge
/// regardless of content changes.
const NODE_LOCAL_ALWAYS_PRESERVED_KEYS: [&str; 5] = [
    field_names::CONTRADICTION_CONSERVED,
    field_names::CONTRADICTION_SOFT_LOSER,
    field_names::CONTRADICTION_WINNER_ID,
    crate::models::vocab::CONTAMINATION_METADATA_KEY,
    field_names::LOCAL_RESTORED_AT,
];

/// The node-local metadata keys (#1824 G7 `contradiction_*`, the #3324
/// `contamination` marker, `#10830` `DIST-P1-3` `_local_restored_at`, and
/// `#10830` `STD2-NHI-P0-1` `corroboration`): a peer's value is NEVER adopted
/// in [`merge_memory`] or in the title-slot newer-wins SQL arm of BOTH adapters
/// (f1 goal4 FB). `corroboration` is preserved from LOCAL only when
/// `(title, content, valid_from, valid_until)` are unchanged, and reset/dropped
/// whenever substantive fields change. One source.
pub const NODE_LOCAL_METADATA_KEYS: [&str; 6] = [
    field_names::CONTRADICTION_CONSERVED,
    field_names::CONTRADICTION_SOFT_LOSER,
    field_names::CONTRADICTION_WINNER_ID,
    crate::models::vocab::CONTAMINATION_METADATA_KEY,
    field_names::LOCAL_RESTORED_AT,
    crate::models::config_section_types::CORROBORATION_METADATA_KEY,
];

/// Deterministic length-prefixed SHA-256 hex digest binding corroboration
/// entries to `(title, content, canonical(valid_from), canonical(valid_until))`
/// (`#10830` `STD2-NHI-P0-1`). Canonicalizing validity bounds guarantees
/// identical digests across SQLite, PostgreSQL, HTTP, and MCP regardless of
/// RFC3339 offset spelling.
#[must_use]
pub fn corroboration_content_sha256(
    title: &str,
    content: &str,
    valid_from: Option<&str>,
    valid_until: Option<&str>,
) -> String {
    use sha2::{Digest as _, Sha256};

    let vf_canon = crate::validate::canonical_valid_time_opt(valid_from);
    let vu_canon = crate::validate::canonical_valid_time_opt(valid_until);
    let mut hasher = Sha256::new();
    for part in [
        title,
        content,
        vf_canon.as_deref().unwrap_or(""),
        vu_canon.as_deref().unwrap_or(""),
    ] {
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        hasher.update(len.to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn node_local_keys_sql() -> String {
    NODE_LOCAL_METADATA_KEYS
        .map(|k| format!("'{k}'"))
        .join(", ")
}

fn always_preserved_keys_sql() -> String {
    NODE_LOCAL_ALWAYS_PRESERVED_KEYS
        .map(|k| format!("'{k}'"))
        .join(", ")
}

/// SQLite title-slot newer-wins metadata base (f1 goal4 FB + `#10830`
/// `STD2-NHI-P0-1`): the incoming row's metadata with every node-local key
/// removed, then the LOCAL row's `contradiction_*` and `contamination` keys
/// patched back on unconditionally, and LOCAL `corroboration` patched back on
/// ONLY when `(title, content, valid_from, valid_until)` are unchanged (so a
/// peer's newer content can never inherit stale local corroborations).
/// `excluded` / `memories` are the upsert aliases.
#[must_use]
pub fn sqlite_title_slot_newer_metadata() -> String {
    let paths = NODE_LOCAL_METADATA_KEYS
        .map(|k| format!("'$.{k}'"))
        .join(", ");
    let always_keys = always_preserved_keys_sql();
    let corrob_key = crate::models::config_section_types::CORROBORATION_METADATA_KEY;
    // `json_each.value` is an SQL value: a JSON boolean surfaces as 0/1 and a
    // string loses its quotes, so each value is re-typed through `json(...)`
    // from its `type` — the G7 soft-loser marker stays the JSON boolean the
    // writer stamped (the postgres predicate matches `'true'`).
    format!(
        "json_patch(json_remove(excluded.metadata, {paths}), COALESCE((SELECT \
         json_group_object(key, json(CASE type WHEN 'true' THEN 'true' WHEN 'false' THEN 'false' \
         WHEN 'object' THEN value WHEN 'array' THEN value ELSE json_quote(value) END)) \
         FROM json_each(memories.metadata) WHERE key IN ({always_keys}) \
         OR (key = '{corrob_key}' \
             AND memories.title IS excluded.title \
             AND memories.content IS excluded.content \
             AND memories.valid_from IS excluded.valid_from \
             AND memories.valid_until IS excluded.valid_until)), '{{}}'))"
    )
}

/// The postgres twin of [`sqlite_title_slot_newer_metadata`] (`EXCLUDED` /
/// `memories` aliases, `jsonb`).
#[must_use]
pub fn pg_title_slot_newer_metadata() -> String {
    let all_keys = node_local_keys_sql();
    let always_keys = always_preserved_keys_sql();
    let corrob_key = crate::models::config_section_types::CORROBORATION_METADATA_KEY;
    format!(
        "((EXCLUDED.metadata - ARRAY[{all_keys}]::text[]) || COALESCE((SELECT \
         jsonb_object_agg(nl.k, nl.v) FROM jsonb_each(CASE WHEN jsonb_typeof(memories.metadata) \
         = 'object' THEN memories.metadata ELSE '{{}}'::jsonb END) AS nl(k, v) \
         WHERE nl.k IN ({always_keys}) \
         OR (nl.k = '{corrob_key}' \
             AND memories.title IS NOT DISTINCT FROM EXCLUDED.title \
             AND memories.content IS NOT DISTINCT FROM EXCLUDED.content \
             AND memories.valid_from IS NOT DISTINCT FROM EXCLUDED.valid_from \
             AND memories.valid_until IS NOT DISTINCT FROM EXCLUDED.valid_until)), \
         '{{}}'::jsonb))"
    )
}

/// `incoming` (a `jsonb` expression) with every node-local key removed, then
/// the node-local keys of the row being UPDATED (`memories.metadata`, read in
/// the same statement) overlaid — an atomic jsonb merge, so a writer never
/// writes back a node-local value from a copy it read earlier (f1 goal4 FA/FB).
#[must_use]
pub fn pg_node_local_overlay(incoming: &str) -> String {
    let keys = node_local_keys_sql();
    format!(
        "(({incoming} - ARRAY[{keys}]::text[]) || COALESCE((SELECT \
         jsonb_object_agg(nl.k, nl.v) FROM jsonb_each(CASE WHEN jsonb_typeof(memories.metadata) \
         = 'object' THEN memories.metadata ELSE '{{}}'::jsonb END) AS nl(k, v) WHERE nl.k IN ({keys})), \
         '{{}}'::jsonb))"
    )
}

/// `#10830` (`STD2-NHI-P0-1`) — content-aware twin of [`pg_node_local_overlay`]
/// for full-row CRDT merge updates (`SQL_MERGE_INBOUND_FULL_ROW_UPDATE`).
///
/// * `contradiction_*` and `contamination` are ALWAYS overlaid atomically from
///   `memories.metadata`.
/// * `corroboration` is overlaid atomically from `memories.metadata` ONLY when
///   `(title, content, valid_from, valid_until)` are unchanged; whenever any
///   of those four substantive fields changed, the already-reset `Asserted`
///   corroboration computed by [`merge_memory`] inside `incoming` is preserved
///   instead of overwriting it with stale local corroborations.
#[must_use]
pub fn pg_merge_inbound_node_local_overlay(
    incoming: &str,
    title_expr: &str,
    content_expr: &str,
    valid_from_expr: &str,
    valid_until_expr: &str,
) -> String {
    let all_keys = node_local_keys_sql();
    let always_keys = always_preserved_keys_sql();
    let unchanged = format!(
        "(memories.title IS NOT DISTINCT FROM {title_expr} \
          AND memories.content IS NOT DISTINCT FROM {content_expr} \
          AND memories.valid_from IS NOT DISTINCT FROM {valid_from_expr} \
          AND memories.valid_until IS NOT DISTINCT FROM {valid_until_expr})"
    );
    format!(
        "CASE WHEN {unchanged} THEN \
            (({incoming} - ARRAY[{all_keys}]::text[]) || COALESCE((SELECT \
             jsonb_object_agg(nl.k, nl.v) FROM jsonb_each(CASE WHEN jsonb_typeof(memories.metadata) \
             = 'object' THEN memories.metadata ELSE '{{}}'::jsonb END) AS nl(k, v) WHERE nl.k IN ({all_keys})), \
             '{{}}'::jsonb)) \
         ELSE \
            (({incoming} - ARRAY[{always_keys}]::text[]) || COALESCE((SELECT \
             jsonb_object_agg(nl.k, nl.v) FROM jsonb_each(CASE WHEN jsonb_typeof(memories.metadata) \
             = 'object' THEN memories.metadata ELSE '{{}}'::jsonb END) AS nl(k, v) WHERE nl.k IN ({always_keys})), \
             '{{}}'::jsonb)) \
         END"
    )
}

/// Boids item 3 R2.3 (#3266) + #10830 (`STD2-NHI-P0-1`) — the receive-gate
/// normalisation of an INBOUND row, applied by every federation funnel (push,
/// both backends, and the pull lanes via `sanitize_inbound_pull_memory`)
/// BEFORE the #1948 route-IN quarantine verdict:
///
/// * a wire `contaminated` / `quarantined` lifecycle becomes `open` — a fresh
///   row lands `open`, and over an existing row the LOCAL-wins merge applies;
/// * wire `metadata.contamination` and `metadata.corroboration` markers are
///   removed — never adopted from the wire, the same rule as the node-local
///   `contradiction_*` keys.
///
/// None of these fields are inside the per-write signed surface (`SignableWrite`
/// commits agent / namespace / title / kind / created_at / content hash), so
/// this never invalidates a presented `write_signature`. Returns `true` when
/// the row was changed.
pub fn normalise_inbound_node_local_overlay(mem: &mut Memory) -> bool {
    let mut changed = false;
    if is_node_local_lifecycle(mem.lifecycle_state) {
        mem.lifecycle_state = LifecycleState::Open;
        changed = true;
    }
    if let Some(obj) = mem.metadata.as_object_mut() {
        changed |= obj
            .remove(crate::models::vocab::CONTAMINATION_METADATA_KEY)
            .is_some();
        changed |= obj
            .remove(crate::models::config_section_types::CORROBORATION_METADATA_KEY)
            .is_some();
        // #10830 (`STD2-NHI-P0-1`) — `model_family_attest` is substrate-local
        // (`identity::META_KEY_MODEL_FAMILY_ATTEST`); never adopt a peer's
        // wire `"loader_observed"` stamp across federation or import.
        changed |= obj.remove("model_family_attest").is_some();
        // #10830 (`DIST-P1-3`) — `_local_restored_at` is stamped ONLY by local
        // `restore_archived*`; never adopt a peer-supplied value from the wire
        // or a peer could cancel local GDPR erasure.
        changed |= obj
            .remove(crate::models::field_names::LOCAL_RESTORED_AT)
            .is_some();
    }
    changed
}

/// `#10830` (`DIST-P1-3`) — strip any caller-supplied `_local_restored_at`
/// from metadata on local create/supersede paths so ONLY `restore_archived*`
/// can stamp a restore epoch.
pub fn strip_caller_local_restored_at(metadata: &mut serde_json::Value) {
    if let Some(obj) = metadata.as_object_mut() {
        obj.remove(crate::models::field_names::LOCAL_RESTORED_AT);
    }
}

/// `#10830` (`DIST-P1-3`) — on local update paths, preserve any existing
/// server-stamped `_local_restored_at` verbatim and strip any caller-forged
/// addition or modification so callers can neither forge nor advance it.
pub fn preserve_or_strip_local_restored_at(
    existing: &serde_json::Value,
    target: &mut serde_json::Value,
) {
    let key = crate::models::field_names::LOCAL_RESTORED_AT;
    if let Some(obj) = target.as_object_mut() {
        match existing.get(key) {
            Some(prev) => {
                obj.insert(key.to_string(), prev.clone());
            }
            None => {
                obj.remove(key);
            }
        }
    }
}

/// `max` of two RFC3339-string `Option`s with absence as the floor: a
/// present value beats `None`, and on both-present the lexically-greater
/// (later) stamp wins. Used for `last_accessed_at`.
pub(super) fn max_opt_string(local: &Option<String>, remote: &Option<String>) -> Option<String> {
    match (local, remote) {
        // #4030 / #10403 — by instant, not bytes.
        (Some(l), Some(r)) => Some(super::super::crdt_field_clock::later(l, r).to_string()),
        (Some(l), None) => Some(l.clone()),
        (None, Some(r)) => Some(r.clone()),
        (None, None) => None,
    }
}

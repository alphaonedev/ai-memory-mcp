// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// Canonical SSOT for MCP tool-call parameter field names.
//
// Closes Fix #5 (literal-sweep v0.7.0 deferred-item): every MCP tool
// handler that extracts a field from `serde_json::Value` arguments via
// `.get("X")` / `["X"]` references a JSON key whose canonical truth
// lived as a scattered string literal across ~100 callsites under
// `src/mcp/tools/*.rs` + `src/mcp/mod.rs`. This module centralizes
// every such name as a `pub const FOO: &str = "foo"` so:
//
//   1. typos at extraction-site are caught at compile time (a missing
//      const → "use of undeclared name" rust-error),
//   2. JSON-Schema fields and the runtime extraction agree by SSOT
//      reference rather than literal-duplication,
//   3. a mechanical parity test (`tests/mcp_param_names_invariant.rs`)
//      asserts every production extraction-site literal corresponds
//      to a const in this module — new drift fails fast.
//
// Adding a new MCP tool parameter:
//   1. Add `pub const FOO_BAR: &str = "foo_bar";` to this module
//      (canonical snake_case = JSON key shape per MCP convention).
//   2. Use `crate::param_names::FOO_BAR` at the extraction site
//      in `src/mcp/tools/<your_tool>.rs`.
//   3. The parity test auto-picks up the new const + literal pairing.
//
// The const names mirror the canonical JSON key spelling in UPPER_SNAKE
// (e.g. `AGENT_ID = "agent_id"`). Future renames touch both this module
// + the parity-test allowlist in lockstep.

// 100 canonical MCP tool-call parameter field names (v0.7.0 census).
// Source: grep of every `.get("X")` / `["X"]` literal in
// `src/mcp/mod.rs` + `src/mcp/tools/*.rs` production code.
//
// #1558 wave 4: names that are ALSO crate-wide wire/row field names are
// defined as aliases of `crate::models::field_names::*` so each string
// has exactly ONE spelling in the tree. The public surface (const name,
// value, ALL_PARAM_NAMES census) is unchanged.
pub use crate::models::mcp_names::{
    ACTION_ID, AGENT_FILTER, AGENT_ID, AGENT_TYPE, ALIAS, ALIASES, ALL_NAMESPACES, ALLOWED_AGENTS,
    APPROVALS, ARGUMENTS, AS_ADMIN, AS_AGENT, BODY, BY_SOURCE_URI, BYTE_ESTIMATE, CALLER_AGENT_ID,
    CANONICAL_NAME, CAPABILITIES, CAPABILITY, CITATIONS, CLAIMED_BY, COMPACTION_SNAPSHOT,
    CONDITION, CONDITION_TYPE, CONFIDENCE, CONSERVE, CONSUMED, CONTENT, CONTENT_APPEND,
    CONTENT_REPLACE_FROM, CONTENT_REPLACE_TO, CONTEXT, CORRELATION_ID, CREATED_AT, CREATED_BY,
    DEADLINE_AT, DEPTH, DIRECTION, DRY_RUN, EDGE_TYPE, EDIT_SOURCE, ENTITY_ID, EVENT_TYPES, EVENTS,
    EVIDENCE, EXPECTED_VERSION, EXPIRES_AT, FAMILY, FILTER, FOLDER_PATH, FORCE, FORCE_RE_ATOMISE,
    FORMAT, FREEZE_ROUTINES, FROM_ACTION, FROM_AGENT, GOVERNANCE, HOLDER, ID, ID_A, ID_B, IDS,
    IN_REPLY_TO, INCLUDE_ARCHIVED, INCLUDE_INVALIDATED, INCLUDE_RECALL_CONSUMERS, INHERIT,
    INLINE_SKILL, INTENT, K, KIND, KIND_INNER, LIFECYCLE_STATE, LIMIT, LINEAGE_ID, LINK_ID,
    LOSER_ID, MAX_ATOM_TOKENS, MAX_DEPTH, MAX_RESULTS, MEMORY_ID, METADATA, MODE, NAME, NAMESPACE,
    NAMESPACE_FILTER, OFFSET, OLDER_THAN_DAYS, ON_CONFLICT, PARAMETERS, PARENT, PATTERN, PAYLOAD,
    PIPELINE_OVERRIDE, PIPELINE_VARIANT, PRIORITY, QUERY, REASON, REFERENCE_IDS, REFLECTION_ID,
    RELATION, REMEMBER, RESOLUTION, RESOLUTION_NOTE, RESOLVED_AT, RESOLVED_BY, RESOURCE_PATH,
    RESTORE_ANCHOR_ID, ROUTINE_ID, RUN_ID, SCOPE, SECRET, SIGNAL_TYPE, SIGNATURE, SINCE,
    SKILL_DESCRIPTION, SKILL_ID, SKILL_NAME, SOURCE, SOURCE_ID, SOURCE_IDS, SOURCE_MEMORY_ID,
    SOURCE_SPAN, SOURCE_URI, STATE, STATUS, SUBJECT, SUBSCRIPTION_ID, SUMMARY, TAGS,
    TARGET_AGENT_ID, TARGET_FOLDER, TARGET_ID, TARGET_TIER, TEMPLATE, THRESHOLD, TIER, TITLE, TO,
    TO_ACTION, TO_AGENT, TO_NAMESPACE, TRANSITIVE, TTL_SECONDS, TTL_SECS, UNREAD_ONLY, UNRETIRE,
    UNTIL, URL, VALID_AT, VALID_FROM, VALID_UNTIL, WHY_TRACE, WINNER_ID, WRITE_V2,
};

/// `#10646` `G-03b` — optional model family label on `memory_corroborate`.
/// Kept in L5 (`mcp`) because it aliases L3 `crate::corroboration`.
pub const MODEL_FAMILY: &str = crate::corroboration::MODEL_FAMILY_METADATA_KEY;

/// v1.1.0 (`#10817`) — optional RFC 3339 cutoff filter on `memory_list`
/// returning rows with `review_due_at <= review_due_before`.
pub const REVIEW_DUE_BEFORE: &str = "review_due_before";

/// Every canonical MCP tool-call parameter name, surfaced as a single
/// allowlist slice for the parity test in
/// `tests/mcp_param_names_invariant.rs` to assert that every
/// production `.get("X")` / `["X"]` literal under `src/mcp/` matches.
///
/// SSOT pin: this array's length is the v0.7.0 census of unique
/// param names (100). The parity test compares the grep-extracted
/// production-literal set with `ALL_PARAM_NAMES` and fails on either
/// orphan (literal not in allowlist) OR unused-allowlist (allowlist
/// const that no production code references — surfaces dead consts
/// for cleanup).
pub const ALL_PARAM_NAMES: &[&str] = &[
    ACTION_ID,
    AGENT_FILTER,
    AGENT_ID,
    AGENT_TYPE,
    ALIAS,
    ALIASES,
    ALL_NAMESPACES,
    ALLOWED_AGENTS,
    APPROVALS,
    ARGUMENTS,
    AS_ADMIN,
    AS_AGENT,
    BY_SOURCE_URI,
    BYTE_ESTIMATE,
    CALLER_AGENT_ID,
    CANONICAL_NAME,
    CAPABILITIES,
    CAPABILITY,
    CITATIONS,
    CLAIMED_BY,
    COMPACTION_SNAPSHOT,
    CONDITION,
    CONDITION_TYPE,
    CONFIDENCE,
    CONSUMED,
    CONTENT,
    CONTENT_APPEND,
    CONTENT_REPLACE_FROM,
    CONTENT_REPLACE_TO,
    CONTEXT,
    CREATED_AT,
    CREATED_BY,
    DEADLINE_AT,
    DEPTH,
    DIRECTION,
    DRY_RUN,
    EDGE_TYPE,
    EDIT_SOURCE,
    ENTITY_ID,
    EVENT_TYPES,
    EVENTS,
    EVIDENCE,
    EXPECTED_VERSION,
    EXPIRES_AT,
    FAMILY,
    FILTER,
    FOLDER_PATH,
    FORCE,
    FORCE_RE_ATOMISE,
    FORMAT,
    FREEZE_ROUTINES,
    FROM_ACTION,
    GOVERNANCE,
    HOLDER,
    ID,
    ID_A,
    ID_B,
    IDS,
    INCLUDE_ARCHIVED,
    INCLUDE_INVALIDATED,
    INHERIT,
    INLINE_SKILL,
    INTENT,
    K,
    KIND,
    KIND_INNER,
    LIFECYCLE_STATE,
    LIMIT,
    LINEAGE_ID,
    LINK_ID,
    LOSER_ID,
    MAX_ATOM_TOKENS,
    MAX_DEPTH,
    MAX_RESULTS,
    MEMORY_ID,
    METADATA,
    MODE,
    MODEL_FAMILY,
    NAME,
    NAMESPACE,
    NAMESPACE_FILTER,
    OFFSET,
    OLDER_THAN_DAYS,
    ON_CONFLICT,
    PARAMETERS,
    PARENT,
    PATTERN,
    PAYLOAD,
    PIPELINE_OVERRIDE,
    PIPELINE_VARIANT,
    PRIORITY,
    QUERY,
    REASON,
    REFLECTION_ID,
    RELATION,
    REMEMBER,
    RESOLUTION,
    RESOLUTION_NOTE,
    RESOLVED_AT,
    RESOLVED_BY,
    RESOURCE_PATH,
    RESTORE_ANCHOR_ID,
    REVIEW_DUE_BEFORE,
    ROUTINE_ID,
    RUN_ID,
    SCOPE,
    SECRET,
    SIGNATURE,
    SINCE,
    SKILL_DESCRIPTION,
    SKILL_ID,
    SKILL_NAME,
    SOURCE,
    SOURCE_ID,
    SOURCE_IDS,
    SOURCE_MEMORY_ID,
    SOURCE_SPAN,
    SOURCE_URI,
    STATE,
    STATUS,
    SUBSCRIPTION_ID,
    SUMMARY,
    TAGS,
    TARGET_AGENT_ID,
    TARGET_FOLDER,
    TARGET_ID,
    TARGET_TIER,
    TEMPLATE,
    THRESHOLD,
    TIER,
    TITLE,
    TO,
    TO_ACTION,
    TO_NAMESPACE,
    TRANSITIVE,
    TTL_SECONDS,
    TTL_SECS,
    UNREAD_ONLY,
    UNRETIRE,
    UNTIL,
    URL,
    VALID_AT,
    VALID_FROM,
    VALID_UNTIL,
    WHY_TRACE,
    WINNER_ID,
    WRITE_V2,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_param_names_length_pins_v070_census() {
        // SSOT pin. Adjusting this number requires:
        //   1. Adding the const above
        //   2. Adding the symbol to ALL_PARAM_NAMES below
        //   3. Bumping this assertion
        //   4. Re-running tests/mcp_param_names_invariant.rs to
        //      confirm no orphan-literal drift.
        // v0.9.0 G13-mem (#1859) — 121 → 122: `DIRECTION` for the
        // `memory_lineage` walk direction.
        // v0.9.0 G10.1 (#1827) — 122 → 123: `CAPABILITY` for the macaroon
        // capability token on the governed mutation tools.
        // v1.0.0 #1957 R40 — 123 -> 124: APPROVALS (pending-approve m-of-n).
        // v1.0.0 #1959 R55 — 124 -> 125: TRANSITIVE (dependents transitive walk).
        // v1.0.0 #2024 — 125 -> 127: REASON + UNRETIRE (skill retire/unretire
        // lifecycle params for memory_skill_retire).
        // v1.0.0 #2122 — 127 -> 128: WHY_TRACE (covenant clause-1 rationale
        // param on memory_notify / memory_share).
        // v1.0.0 #1974 — 128 -> 131: CONTENT_APPEND + CONTENT_REPLACE_FROM +
        //   CONTENT_REPLACE_TO (memory_update content patch primitive).
        // v1.0.0 #2258 (2026-07-19) — 131 -> 132: VALID_FROM (claim-bitemporal
        //   valid_from on the memory_store write surface; VALID_UNTIL already
        //   present for memory_kg_invalidate / memory_update).
        // v1.0.0 #3007 (2026-08-16) — 132 -> 133: RESOLVED_AT (the resolver-
        //   signed epoch seconds consumed by the local epoch_advance
        //   freeze-anchor authz gate on memory_checkpoint_resolve).
        // v1.0.0 #3171 (2026-08-22) — 133 -> 135: AS_ADMIN (the cross-tenant
        //   escalation switch on memory_archive_purge, honoured since #936 and
        //   read as a bare literal until the tool-contract audit) and
        //   PIPELINE_VARIANT (the memory_ingest_multistep pipeline selector,
        //   likewise read as a bare literal).
        // v1.0.0 #3322 (2026-08-31) — 135 -> 136: FREEZE_ROUTINES (the
        //   memory_swarm_rewind operator-supplied routine-freeze set).
        // v1.0.0 #3323 (2026-12-06, G-12) — 136 -> 138: ALL_NAMESPACES +
        //   LINEAGE_ID for the memory_cost live cost observability tool.
        // v1.0.0 #10646 G-03b (2026-12-06) — 138 -> 140: EVIDENCE + MODEL_FAMILY
        //   for `memory_corroborate`.
        // v1.0.1 #9554 / #3171 (2026-12-13) — 140 -> 141: WRITE_V2 for the
        //   `memory_store` v2 certified sub-key attestation envelope.
        // v1.1.0 #10842 (2026-12-29) — 141 -> 143: COMPACTION_SNAPSHOT (on
        //   `memory_checkpoint_create`) and RESTORE_ANCHOR_ID (on
        //   `memory_session_start`) for lossless chat-compaction snapshot anchors.
        // v1.1.0 #10816 (2026-12-30) — 143 -> 146: LOSER_ID, MODE, WINNER_ID
        //   for `memory_resolve` atomic supersede/demote/archive.
        // v1.1.0 #10817 (2026-12-31) — 146 -> 147: REVIEW_DUE_BEFORE for
        //   `memory_list` review-due filter.
        assert_eq!(
            ALL_PARAM_NAMES.len(),
            147,
            "MCP param-name SSOT census drifted from v0.7.0 baseline"
        );
    }

    #[test]
    fn all_param_names_alphabetically_sorted_and_unique() {
        for i in 1..ALL_PARAM_NAMES.len() {
            assert!(
                ALL_PARAM_NAMES[i - 1] < ALL_PARAM_NAMES[i],
                "ALL_PARAM_NAMES not alphabetically sorted: {} >= {} at index {}",
                ALL_PARAM_NAMES[i - 1],
                ALL_PARAM_NAMES[i],
                i
            );
        }
    }

    #[test]
    fn all_param_names_match_lowercase_snake_case() {
        for name in ALL_PARAM_NAMES {
            for c in name.chars() {
                assert!(
                    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_',
                    "param name {name:?} contains non-snake-case char {c:?}; MCP \
                     JSON convention is snake_case ASCII-lowercase + digits + _"
                );
            }
            assert!(
                !name.starts_with('_') && !name.ends_with('_'),
                "param name {name:?} has leading/trailing underscore — likely typo"
            );
        }
    }
}

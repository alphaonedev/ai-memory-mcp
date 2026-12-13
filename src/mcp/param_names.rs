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
//   2. Use `crate::mcp::param_names::FOO_BAR` at the extraction site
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
pub const ACTION_ID: &str = "action_id";
pub const AGENT_FILTER: &str = crate::models::field_names::AGENT_FILTER;
pub const AGENT_ID: &str = "agent_id";
pub const AGENT_TYPE: &str = crate::models::field_names::AGENT_TYPE;
pub const ALIAS: &str = "alias";
pub const ALIASES: &str = "aliases";
pub const ALLOWED_AGENTS: &str = "allowed_agents";
/// v1.0.0 #3323 (G-12) — `memory_cost` fleet-wide all-namespaces selector.
pub const ALL_NAMESPACES: &str = "all_namespaces";
pub const APPROVALS: &str = "approvals";
pub const ARGUMENTS: &str = "arguments";
// v1.0.0 #3171 — the cross-tenant escalation switch on `memory_archive_purge`
// (`as_admin: true` purges EVERY owner's archived rows, not just the
// caller's). Honoured since #936 but never declared on the request schema.
pub const AS_ADMIN: &str = "as_admin";
pub const AS_AGENT: &str = "as_agent";
pub const BODY: &str = "body";
pub const BY_SOURCE_URI: &str = "by_source_uri";
pub const BYTE_ESTIMATE: &str = "byte_estimate";
pub const CALLER_AGENT_ID: &str = "caller_agent_id";
pub const CANONICAL_NAME: &str = crate::models::field_names::CANONICAL_NAME;
pub const CAPABILITIES: &str = crate::models::field_names::CAPABILITIES;
// v0.9.0 G10.1 (#1827) — the optional macaroon capability token
// (`cap1:<base64url>`) accepted by the governed mutation tools
// (store / update / delete / forget / promote / capture_turn).
pub const CAPABILITY: &str = "capability";
pub const CITATIONS: &str = "citations";
pub const CLAIMED_BY: &str = "claimed_by";
pub const CONDITION: &str = "condition";
pub const CONDITION_TYPE: &str = "condition_type";
pub const CONFIDENCE: &str = crate::models::field_names::CONFIDENCE;
/// #10646 (G-07) — opt-in conservation on `memory_detect_contradiction` (default `false`).
pub const CONSERVE: &str = "conserve";
pub const CONSUMED: &str = "consumed";
pub const CONTENT: &str = "content";
// #1974 — opt-in content patch primitive on `memory_update`. A single
// append XOR unique-match replace op that assembles the full replacement
// content from the current stored content (mutually exclusive with the
// full-replacement `content`).
pub const CONTENT_APPEND: &str = "content_append";
pub const CONTENT_REPLACE_FROM: &str = "content_replace_from";
pub const CONTENT_REPLACE_TO: &str = "content_replace_to";
pub const CONTEXT: &str = "context";
pub const CORRELATION_ID: &str = crate::models::field_names::CORRELATION_ID;
pub const CREATED_AT: &str = crate::models::field_names::CREATED_AT;
pub const CREATED_BY: &str = "created_by";
pub const DEADLINE_AT: &str = "deadline_at";
pub const DEPTH: &str = "depth";
/// v0.9.0 G13-mem (#1859) — `memory_lineage` walk direction
/// ("ancestors" | "descendants").
pub const DIRECTION: &str = "direction";
pub const DRY_RUN: &str = "dry_run";
pub const EDGE_TYPE: &str = "edge_type";
pub const EDIT_SOURCE: &str = "edit_source";
pub const ENTITY_ID: &str = crate::models::field_names::ENTITY_ID;
pub const EVENT_TYPES: &str = "event_types";
pub const EVENTS: &str = "events";
/// `#10646` `G-03b` — optional verification rationale on `memory_corroborate`.
pub const EVIDENCE: &str = "evidence";
pub const EXPECTED_VERSION: &str = "expected_version";
pub const EXPIRES_AT: &str = crate::models::field_names::EXPIRES_AT;
pub const FAMILY: &str = "family";
pub const FILTER: &str = "filter";
pub const FOLDER_PATH: &str = "folder_path";
pub const FORCE: &str = "force";
pub const FORCE_RE_ATOMISE: &str = "force_re_atomise";
pub const FORMAT: &str = "format";
/// v1.0.0 #3322 (#3266 MVG) — `memory_swarm_rewind` operator-supplied list of
/// routine ids to FREEZE (regulatory hold) as part of unwinding a cascade.
pub const FREEZE_ROUTINES: &str = "freeze_routines";
pub const FROM_ACTION: &str = "from_action";
pub const FROM_AGENT: &str = "from_agent";
pub const GOVERNANCE: &str = crate::models::field_names::GOVERNANCE;
pub const HOLDER: &str = "holder";
pub const ID: &str = "id";
pub const ID_A: &str = "id_a";
pub const ID_B: &str = "id_b";
pub const IDS: &str = "ids";
pub const INCLUDE_ARCHIVED: &str = "include_archived";
pub const INCLUDE_INVALIDATED: &str = "include_invalidated";
/// #10646 (G-08) — `memory_swarm_rewind` opt-in tracing of indirect
/// recall-mediated consumers via `recall_observations` (default `false`).
pub const INCLUDE_RECALL_CONSUMERS: &str = "include_recall_consumers";
pub const INHERIT: &str = "inherit";
pub const INLINE_SKILL: &str = "inline_skill";
pub const INTENT: &str = "intent";
pub const IN_REPLY_TO: &str = "in_reply_to";
pub const K: &str = "k";
pub const KIND: &str = "kind";
pub const KIND_INNER: &str = "kind_inner";
pub const LIFECYCLE_STATE: &str = "lifecycle_state";
pub const LIMIT: &str = "limit";
/// v1.0.0 #3323 (G-12) — `memory_cost` lineage root memory id selector.
pub const LINEAGE_ID: &str = "lineage_id";
pub const LINK_ID: &str = "link_id";
pub const MAX_ATOM_TOKENS: &str = "max_atom_tokens";
pub const MAX_DEPTH: &str = "max_depth";
pub const MAX_RESULTS: &str = "max_results";
pub const MEMORY_ID: &str = "memory_id";
pub const METADATA: &str = "metadata";
/// `#10646` `G-03b` — optional model family label on `memory_corroborate`.
pub const MODEL_FAMILY: &str = crate::corroboration::MODEL_FAMILY_METADATA_KEY;
pub const NAME: &str = "name";
pub const NAMESPACE: &str = "namespace";
pub const NAMESPACE_FILTER: &str = crate::models::field_names::NAMESPACE_FILTER;
pub const OFFSET: &str = "offset";
pub const OLDER_THAN_DAYS: &str = crate::models::field_names::OLDER_THAN_DAYS;
pub const ON_CONFLICT: &str = "on_conflict";
pub const PARENT: &str = "parent";
pub const PATTERN: &str = "pattern";
pub const PAYLOAD: &str = "payload";
pub const PIPELINE_OVERRIDE: &str = "pipeline_override";
// v1.0.0 #3171 — the `memory_ingest_multistep` pipeline selector. Declared on
// the request struct and read by the handler since #756, but read as a bare
// literal (the only `params.get("…")` in that file) until the tool-contract
// audit routed it through the SSOT.
pub const PIPELINE_VARIANT: &str = "pipeline_variant";
pub const PARAMETERS: &str = "parameters";
pub const PRIORITY: &str = "priority";
pub const QUERY: &str = "query";
pub const REASON: &str = "reason";
pub const REFERENCE_IDS: &str = "reference_ids";
pub const REFLECTION_ID: &str = "reflection_id";
pub const RELATION: &str = "relation";
pub const REMEMBER: &str = "remember";
pub const RESOLUTION: &str = "resolution";
pub const RESOLUTION_NOTE: &str = "resolution_note";
// #3007 (Wave-2 Cluster B) — the epoch seconds the resolver signed over on the
// `memory_checkpoint_resolve` surface. Consulted ONLY by the local
// `epoch_advance` freeze-anchor authz gate: the operator's detached signature
// commits to a specific `resolved_at` (part of the reused
// `resolution_signable` bytes), so the caller supplies it and the resolved row
// persists THAT value verbatim. Ordinary resolutions ignore it and stamp `now`.
pub const RESOLVED_AT: &str = "resolved_at";
pub const RESOLVED_BY: &str = "resolved_by";
pub const RESOURCE_PATH: &str = "resource_path";
pub const ROUTINE_ID: &str = "routine_id";
pub const RUN_ID: &str = "run_id";
pub const SCOPE: &str = "scope";
pub const SECRET: &str = "secret";
pub const SIGNAL_TYPE: &str = "signal_type";
pub const SIGNATURE: &str = "signature";
pub const SINCE: &str = "since";
pub const SKILL_DESCRIPTION: &str = "skill_description";
pub const SKILL_ID: &str = "skill_id";
pub const SKILL_NAME: &str = crate::models::field_names::SKILL_NAME;
pub const SOURCE: &str = "source";
pub const SOURCE_ID: &str = "source_id";
pub const SOURCE_IDS: &str = crate::models::field_names::SOURCE_IDS;
pub const SOURCE_MEMORY_ID: &str = crate::models::field_names::SOURCE_MEMORY_ID;
pub const SOURCE_SPAN: &str = crate::models::field_names::SOURCE_SPAN;
pub const SOURCE_URI: &str = crate::models::field_names::SOURCE_URI;
pub const STATE: &str = "state";
pub const STATUS: &str = "status";
pub const SUBJECT: &str = "subject";
pub const SUBSCRIPTION_ID: &str = crate::models::field_names::SUBSCRIPTION_ID;
pub const SUMMARY: &str = "summary";
pub const TAGS: &str = "tags";
pub const TARGET_AGENT_ID: &str = crate::models::field_names::TARGET_AGENT_ID;
pub const TARGET_FOLDER: &str = crate::models::field_names::TARGET_FOLDER;
pub const TARGET_ID: &str = "target_id";
pub const TARGET_TIER: &str = "target_tier";
pub const TEMPLATE: &str = "template";
pub const THRESHOLD: &str = "threshold";
pub const TRANSITIVE: &str = "transitive";
pub const TIER: &str = "tier";
pub const TITLE: &str = "title";
pub const TO: &str = "to";
pub const TO_ACTION: &str = "to_action";
pub const TO_AGENT: &str = "to_agent";
pub const TO_NAMESPACE: &str = "to_namespace";
pub const TTL_SECONDS: &str = "ttl_seconds";
pub const TTL_SECS: &str = "ttl_secs";
pub const UNREAD_ONLY: &str = "unread_only";
pub const UNRETIRE: &str = "unretire";
pub const UNTIL: &str = "until";
pub const URL: &str = "url";
pub const VALID_AT: &str = "valid_at";
/// #2258 — caller-supplied claim-bitemporal `valid_from` on the
/// `memory_store` write surface. SSOT-aliased to the storage row/field
/// name so the tool param and the persisted column can never drift.
pub const VALID_FROM: &str = crate::models::field_names::VALID_FROM;
pub const VALID_UNTIL: &str = crate::models::field_names::VALID_UNTIL;
/// #2122 — caller-supplied covenant clause-1 rationale param
/// (`memory_notify` / `memory_share`). SSOT-aliased to the storage
/// metadata key so the tool param and the gated metadata key can never
/// drift.
pub const WHY_TRACE: &str = crate::storage::META_KEY_WHY_TRACE;
/// #1942 / #9554 — v2 certified sub-key write attestation presentation envelope
/// on `memory_store`.
pub const WRITE_V2: &str = "write_v2";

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
    MAX_ATOM_TOKENS,
    MAX_DEPTH,
    MAX_RESULTS,
    MEMORY_ID,
    METADATA,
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
        assert_eq!(
            ALL_PARAM_NAMES.len(),
            141,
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

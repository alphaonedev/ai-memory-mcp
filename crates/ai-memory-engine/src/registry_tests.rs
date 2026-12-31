// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for `tool_schema`, `registry`, and `registry_wire`.

#[cfg(test)]
mod pin_tests {
    //! v0.7.x (issue #1174 PR1) — pin tests for every const VALUE
    //! is byte-equal to the historical wire string it replaces.
    //! If any of these fail, the refactor introduced wire drift —
    //! revert the offending const or the dispatch site, NOT this
    //! test.
    use crate::tool_schema::tool_names::*;

    #[test]
    fn const_count_matches_full_profile() {
        // SSOT cross-check (no literal): the canonical name slice
        // `ALL` must hold exactly as many names as the full profile
        // advertises. `Profile::full().expected_tool_count()` is the
        // single source of truth — derived from the per-family
        // `tool_names` slices in `crate::profile`. Adding a tool is
        // one append to a family slice + one const here + one slice
        // entry + one per-name byte-equal test below + one
        // `RegisteredTool::of::<…>()` line in `registered_tools()`;
        // this assertion then tracks automatically. The
        // `consts_match_registered_tools` test verifies the registry
        // side against the same set.
        assert_eq!(
            ALL.len(),
            crate::profile::Profile::full().expected_tool_count(),
            "tool_names::ALL must cover exactly the full-profile tool set"
        );
    }

    #[test]
    fn const_set_is_deduplicated() {
        // Defence-in-depth: forbids accidental copy-paste
        // duplication when adding a new const. A duplicate entry
        // in `ALL` would silently mask the missing tool.
        use std::collections::BTreeSet;
        let unique: BTreeSet<&&str> = crate::tool_schema::tool_names::ALL.iter().collect();
        assert_eq!(
            unique.len(),
            ALL.len(),
            "tool_names::ALL has duplicate entries"
        );
    }

    #[test]
    fn const_values_lowercase_memory_prefix() {
        // Wire-shape invariant: every tool name starts with
        // `"memory_"` and is otherwise `[a-z_]+`. Catches the
        // failure mode where someone writes
        // `pub const MEMORY_Foo: &str = "memory_Foo";` and the
        // const compiles but the wire side rejects the casing.
        for name in ALL {
            assert!(
                name.starts_with("memory_"),
                "tool name {name:?} does not start with 'memory_'"
            );
            assert!(
                name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "tool name {name:?} contains non-[a-z_] character"
            );
        }
    }

    /// Per-name byte-equal pin tests. Each `assert_eq!(CONST, "literal")`
    /// is the load-bearing assertion: if anyone "tidies" the const
    /// value (e.g. `"memory_Store"` for camel-case "consistency"
    /// with a renamed module), the wire layer breaks and this
    /// test surfaces the regression at `cargo test` time, not at
    /// `Claude Desktop reload` time.
    #[test]
    fn const_values_byte_equal_to_historical_wire_strings() {
        assert_eq!(MEMORY_ACTION_ADD_EDGE, "memory_action_add_edge");
        assert_eq!(MEMORY_ACTION_CREATE, "memory_action_create");
        assert_eq!(MEMORY_ACTION_EDGES, "memory_action_edges");
        assert_eq!(MEMORY_ACTION_FRONTIER, "memory_action_frontier");
        assert_eq!(MEMORY_ACTION_GET, "memory_action_get");
        assert_eq!(MEMORY_ACTION_LIST, "memory_action_list");
        assert_eq!(MEMORY_ACTION_NEXT, "memory_action_next");
        assert_eq!(MEMORY_ACTION_TRANSITION, "memory_action_transition");
        assert_eq!(MEMORY_AGENT_LIST, "memory_agent_list");
        assert_eq!(MEMORY_AGENT_REGISTER, "memory_agent_register");
        assert_eq!(MEMORY_ARCHIVE_LIST, "memory_archive_list");
        assert_eq!(MEMORY_ARCHIVE_PURGE, "memory_archive_purge");
        assert_eq!(MEMORY_ARCHIVE_RESTORE, "memory_archive_restore");
        assert_eq!(MEMORY_ARCHIVE_STATS, "memory_archive_stats");
        assert_eq!(MEMORY_ATOMISE, "memory_atomise");
        assert_eq!(MEMORY_AUTO_TAG, "memory_auto_tag");
        assert_eq!(MEMORY_CALIBRATE_CONFIDENCE, "memory_calibrate_confidence");
        assert_eq!(MEMORY_CAPABILITIES, "memory_capabilities");
        assert_eq!(MEMORY_CHECK_AGENT_ACTION, "memory_check_agent_action");
        assert_eq!(MEMORY_CHECK_DUPLICATE, "memory_check_duplicate");
        assert_eq!(MEMORY_CHECKPOINT_CREATE, "memory_checkpoint_create");
        assert_eq!(MEMORY_CHECKPOINT_QUERY, "memory_checkpoint_query");
        assert_eq!(MEMORY_CHECKPOINT_RESOLVE, "memory_checkpoint_resolve");
        assert_eq!(MEMORY_CHECKPOINT_VERIFY, "memory_checkpoint_verify");
        assert_eq!(MEMORY_CONSOLIDATE, "memory_consolidate");
        assert_eq!(MEMORY_DELETE, "memory_delete");
        assert_eq!(
            MEMORY_DEPENDENTS_OF_INVALIDATED,
            "memory_dependents_of_invalidated"
        );
        assert_eq!(MEMORY_DEREF, "memory_deref");
        assert_eq!(MEMORY_DETECT_CONTRADICTION, "memory_detect_contradiction");
        assert_eq!(MEMORY_ENTITY_GET_BY_ALIAS, "memory_entity_get_by_alias");
        assert_eq!(MEMORY_ENTITY_REGISTER, "memory_entity_register");
        assert_eq!(MEMORY_EXPAND_QUERY, "memory_expand_query");
        assert_eq!(MEMORY_EXPORT_REFLECTION, "memory_export_reflection");
        assert_eq!(MEMORY_FIND_PATHS, "memory_find_paths");
        assert_eq!(MEMORY_FORGET, "memory_forget");
        assert_eq!(MEMORY_GC, "memory_gc");
        assert_eq!(MEMORY_GET, "memory_get");
        assert_eq!(MEMORY_GET_LINKS, "memory_get_links");
        assert_eq!(MEMORY_GET_TAXONOMY, "memory_get_taxonomy");
        assert_eq!(MEMORY_INBOX, "memory_inbox");
        assert_eq!(MEMORY_INGEST_MULTISTEP, "memory_ingest_multistep");
        assert_eq!(MEMORY_KG_INVALIDATE, "memory_kg_invalidate");
        assert_eq!(MEMORY_KG_QUERY, "memory_kg_query");
        assert_eq!(MEMORY_KG_TIMELINE, "memory_kg_timeline");
        assert_eq!(MEMORY_LEASE_ACQUIRE, "memory_lease_acquire");
        assert_eq!(MEMORY_LEASE_GET, "memory_lease_get");
        assert_eq!(MEMORY_LEASE_RELEASE, "memory_lease_release");
        assert_eq!(MEMORY_LEASE_RENEW, "memory_lease_renew");
        assert_eq!(MEMORY_LINEAGE, "memory_lineage");
        assert_eq!(MEMORY_LINK, "memory_link");
        assert_eq!(MEMORY_LIST, "memory_list");
        assert_eq!(MEMORY_LIST_SUBSCRIPTIONS, "memory_list_subscriptions");
        assert_eq!(MEMORY_LOAD_FAMILY, "memory_load_family");
        assert_eq!(
            MEMORY_NAMESPACE_CLEAR_STANDARD,
            "memory_namespace_clear_standard"
        );
        assert_eq!(
            MEMORY_NAMESPACE_GET_STANDARD,
            "memory_namespace_get_standard"
        );
        assert_eq!(
            MEMORY_NAMESPACE_SET_STANDARD,
            "memory_namespace_set_standard"
        );
        assert_eq!(MEMORY_NOTIFY, "memory_notify");
        assert_eq!(MEMORY_OFFLOAD, "memory_offload");
        assert_eq!(MEMORY_PENDING_APPROVE, "memory_pending_approve");
        assert_eq!(MEMORY_PENDING_LIST, "memory_pending_list");
        assert_eq!(MEMORY_PENDING_REJECT, "memory_pending_reject");
        assert_eq!(MEMORY_PERSONA, "memory_persona");
        assert_eq!(MEMORY_PERSONA_GENERATE, "memory_persona_generate");
        assert_eq!(MEMORY_PROMOTE, "memory_promote");
        assert_eq!(MEMORY_QUOTA_STATUS, "memory_quota_status");
        assert_eq!(MEMORY_RECALL, "memory_recall");
        assert_eq!(MEMORY_RECALL_OBSERVATIONS, "memory_recall_observations");
        assert_eq!(MEMORY_REFLECT, "memory_reflect");
        assert_eq!(MEMORY_REFLECTION_ORIGIN, "memory_reflection_origin");
        assert_eq!(MEMORY_REPLAY, "memory_replay");
        assert_eq!(MEMORY_RESOLVE, "memory_resolve");
        assert_eq!(MEMORY_ROUTINE_CREATE, "memory_routine_create");
        assert_eq!(MEMORY_ROUTINE_FREEZE, "memory_routine_freeze");
        assert_eq!(MEMORY_ROUTINE_LIST, "memory_routine_list");
        assert_eq!(MEMORY_ROUTINE_RUN, "memory_routine_run");
        assert_eq!(MEMORY_ROUTINE_STATUS, "memory_routine_status");
        assert_eq!(MEMORY_RULE_LIST, "memory_rule_list");
        assert_eq!(MEMORY_SEARCH, "memory_search");
        assert_eq!(MEMORY_SESSION_START, "memory_session_start");
        assert_eq!(MEMORY_SHARE, "memory_share");
        assert_eq!(MEMORY_SIGNAL_ACK, "memory_signal_ack");
        assert_eq!(MEMORY_SIGNAL_INBOX, "memory_signal_inbox");
        assert_eq!(MEMORY_SIGNAL_READ, "memory_signal_read");
        assert_eq!(MEMORY_SIGNAL_SEND, "memory_signal_send");
        assert_eq!(MEMORY_SIGNAL_THREAD, "memory_signal_thread");
        assert_eq!(
            MEMORY_SKILL_COMPOSITIONAL_CONTEXT,
            "memory_skill_compositional_context"
        );
        assert_eq!(MEMORY_SKILL_DELETE, "memory_skill_delete");
        assert_eq!(MEMORY_SKILL_EXPORT, "memory_skill_export");
        assert_eq!(MEMORY_SKILL_GET, "memory_skill_get");
        assert_eq!(MEMORY_SKILL_LIST, "memory_skill_list");
        assert_eq!(
            MEMORY_SKILL_PROMOTE_FROM_REFLECTION,
            "memory_skill_promote_from_reflection"
        );
        assert_eq!(MEMORY_SKILL_REGISTER, "memory_skill_register");
        assert_eq!(MEMORY_SKILL_RESOURCE, "memory_skill_resource");
        assert_eq!(MEMORY_SKILL_RETIRE, "memory_skill_retire");
        assert_eq!(MEMORY_SMART_LOAD, "memory_smart_load");
        assert_eq!(MEMORY_STATS, "memory_stats");
        assert_eq!(MEMORY_STORE, "memory_store");
        assert_eq!(MEMORY_SUBSCRIBE, "memory_subscribe");
        assert_eq!(MEMORY_SUBSCRIPTION_DLQ_LIST, "memory_subscription_dlq_list");
        assert_eq!(MEMORY_SUBSCRIPTION_REPLAY, "memory_subscription_replay");
        assert_eq!(MEMORY_SWARM_REWIND, "memory_swarm_rewind");
        assert_eq!(MEMORY_COST, "memory_cost");
        assert_eq!(MEMORY_UNSUBSCRIBE, "memory_unsubscribe");
        assert_eq!(MEMORY_UPDATE, "memory_update");
        assert_eq!(MEMORY_VERIFY, "memory_verify");
    }

    #[test]
    fn consts_match_registered_tools() {
        // The `tool_names::ALL` slice and the
        // `registered_tools()` iterator are two halves of the
        // same contract: they enumerate the same set of names.
        // This test enforces that every const value also appears
        // as some registered tool's `name()` return, and vice
        // versa. Drift in either direction is a refactor bug.
        use std::collections::BTreeSet;
        let from_consts: BTreeSet<&str> = crate::tool_schema::tool_names::ALL
            .iter()
            .copied()
            .collect();
        let from_registry: BTreeSet<&str> = crate::registry::registered_tools()
            .iter()
            .map(|r| r.name)
            .collect();
        let only_in_consts: Vec<&&str> = from_consts.difference(&from_registry).collect();
        let only_in_registry: Vec<&&str> = from_registry.difference(&from_consts).collect();
        assert!(
            only_in_consts.is_empty() && only_in_registry.is_empty(),
            "tool_names::ALL and registered_tools() drifted; \
             only_in_consts = {only_in_consts:?}, \
             only_in_registry = {only_in_registry:?}"
        );
    }
}

#[cfg(test)]
mod compact_description_3378_tests {
    use super::super::registry_wire::{
        CAPABILITIES_COMPACT, COMPACT_DESCRIPTION_EXTEND_MAX, COMPACT_DESCRIPTION_MAX,
        compact_description, compact_ends_dangling, compact_tools_list_description,
    };
    use super::super::tool_schema::tool_names;

    #[test]
    fn quota_status_gist_survives_plus_cut_3378() {
        let src = "Report per-agent + per-namespace quota usage (read-only).";
        let got = compact_description(src);
        assert!(
            !got.ends_with('+') && !got.ends_with(" +"),
            "denied: compacted quota description ended on '+': {got:?}"
        );
        assert!(
            got.contains("per-namespace"),
            "allowed: gist must keep per-namespace, got {got:?}"
        );
        assert!(
            got.len() <= COMPACT_DESCRIPTION_EXTEND_MAX,
            "extend cap is the budget-by-tool ceiling, got {} bytes",
            got.len()
        );
    }

    #[test]
    fn skill_body_gist_survives_plus_cut_3378() {
        let src = "Skill body + composes_with_reflections (bounded by max_reflection_depth).";
        let got = compact_description(src);
        assert!(
            !got.ends_with('+') && !got.ends_with(" +"),
            "denied: compacted skill description ended on '+': {got:?}"
        );
        assert!(
            got.contains("composes_with_reflections"),
            "allowed: gist must keep composes_with_reflections, got {got:?}"
        );
    }

    #[test]
    fn preferred_max_still_keeps_a_clean_first_sentence_3378() {
        let src = "Calibrate confidence baselines. output_format is ignored.";
        let got = compact_description(src);
        // First-sentence cut drops the terminator (existing #859 shape).
        assert_eq!(got, "Calibrate confidence baselines");
        assert!(got.len() <= COMPACT_DESCRIPTION_MAX);
    }

    #[test]
    fn trailing_comma_stripped_from_forget_gist_3378() {
        let src = "Bulk delete memories matching a pattern, namespace, or tier \
                   (archived first when archive-on-gc is on, else permanent).";
        let got = compact_description(src);
        assert!(
            !got.ends_with(',') && !got.ends_with(':'),
            "denied: compacted forget description kept trailing punctuation: {got:?}"
        );
        assert!(
            got.contains("pattern"),
            "allowed: gist must keep 'pattern', got {got:?}"
        );
    }

    #[test]
    fn multibyte_emdash_on_the_max_edge_does_not_panic_3378() {
        // 31 ASCII bytes + U+2014 EM DASH (3 bytes) straddles byte 32.
        let mut src = "a".repeat(31);
        src.push('—');
        src.push_str(" scheduled coordination recipe.");
        let got = compact_description(&src);
        assert!(!got.is_empty());
        assert!(
            src.get(..got.len()).is_some(),
            "cut must be a char boundary"
        );
    }

    #[test]
    fn dangling_preposition_cut_is_extended_3378() {
        let src = "Recall memories relevant to a query string.";
        let got = compact_description(src);
        assert!(
            !compact_ends_dangling(&got),
            "extended cut must not stay dangling: {got:?}"
        );
        assert!(
            got.contains("query"),
            "gist must include the object: {got:?}"
        );
    }

    #[test]
    fn capabilities_compact_is_the_verbose_pointer_3378() {
        // Exact Master 01:50Z string; length is pinned by the const assert
        // next to CAPABILITIES_COMPACT (<= EXTEND_MAX; bypasses compact_description).
        assert_eq!(
            CAPABILITIES_COMPACT,
            "Discover runtime capabilities; full per-tool docs: verbose=true"
        );
        assert_eq!(CAPABILITIES_COMPACT.len(), 63);
        assert!(CAPABILITIES_COMPACT.len() <= COMPACT_DESCRIPTION_EXTEND_MAX);
    }

    #[test]
    fn capabilities_compact_overrides_description_gist_3378() {
        let got = compact_tools_list_description(
            tool_names::MEMORY_CAPABILITIES,
            "Discover runtime capabilities; family=<name> drills in.",
        );
        assert_eq!(got, CAPABILITIES_COMPACT);
    }

    #[test]
    fn ordinary_tool_compact_has_no_uniform_suffix_3378() {
        let got = compact_tools_list_description(
            "memory_calibrate_confidence",
            "Calibrate confidence baselines. output_format is ignored.",
        );
        assert_eq!(got, "Calibrate confidence baselines");
        assert!(
            !got.contains(tool_names::MEMORY_CAPABILITIES),
            "ordinary tools must not carry a uniform capabilities suffix, got {got:?}"
        );
    }
}

#[cfg(test)]
mod d1_6_987_tests {
    //! D1.6 (#987) — registry-level regression tests for the
    //! post-collapse [`tool_definitions`] wire shape.
    //!
    //! The snapshot at `tests/snapshots/tool_definitions_pre_d1_6.json`
    //! is the pre-D1.6 catalog (captured before the macro collapse
    //! landed). These tests pin the post-D1.6 catalog against it,
    //! tolerating only the documented allowed-diffs:
    //!
    //! - Property order (schemars sorts; legacy was insertion-ordered)
    //! - `default: null` on schemars-derived Option<T> fields vs.
    //!   typed defaults on legacy
    //! - `additionalProperties: false` added by schemars (tightening)
    //! - `minimum`/`maximum` range-constraint loss on Option<T>
    //!   fields lacking `#[schemars(range)]` attributes
    //!
    //! Disallowed (tests fail):
    //! - Tools added or removed
    //! - Property names changed or missing
    //! - Description text changed (must be byte-equal)
    //! - `required` array changed
    //! - Type widening or narrowing beyond Option<T>::None nullable
    //!
    //! # Amending the snapshot
    //!
    //! The byte-pin exists to force a REVIEWED edit, not to freeze an
    //! inaccuracy forever. When a pinned string is factually wrong about
    //! the shipped behaviour, correct BOTH the `docs()`/`description()`
    //! source and this snapshot in the same commit, and record why here.
    //!
    //! Amendments to date:
    //! - 2026-08-22 (claims audit): `memory_link.docs` advertised a
    //!   5-value relation vocabulary (`related_to | supersedes |
    //!   contradicts | derived_from | reflects_on`) while the enforced
    //!   taxonomy has been 9 since v0.8.0 — `MemoryLinkRelation::COUNT
    //!   == 9` (`src/models/link.rs`), `VALID_RELATIONS`
    //!   (`src/validate.rs`), and the SQL CHECK constraints. The four
    //!   omitted relations (`derives_from`, `decomposes_into`,
    //!   `depends_on`, `advances`) are accepted by the handler, so the
    //!   string understated the tool's real surface to every MCP client.
    //!   Corrected to list all 9 plus the `derived_from` /
    //!   `derives_from` directionality footgun.
    //! - 2026-09-14 (#3659): `memory_subscription_replay.docs` said only
    //!   "replay events ordered by delivered_at asc"; each replayed event
    //!   carries `delivery_status`, and `pending` there can mean the
    //!   delivery settled but its terminal status write FAILED (the #3659
    //!   observed gap), not only in flight. The docs now say so at the field
    //!   the caller reads; the reliable write is #3735 (v1.0.1).
    //! - 2026-09-14 (#3730): `memory_inbox.docs` advertised `access_count==0`
    //!   as "the unread marker" — a TOUCH counter that no inbox operation ever
    //!   advanced (only a namespaced recall plus the periodic fold did), so
    //!   the marker never meant handled and an inbox drained with `inbox` +
    //!   `get` re-listed forever. The docs now state the shipped contract:
    //!   the inbox is the pending set, handled = deleted by the recipient,
    //!   `unread_only` narrows nothing.
    //! - 2026-09-10 (#3394): `memory_pending_approve` / `memory_pending_reject`
    //!   advertised `remember=forever` progressive trust. Forever cannot be
    //!   honoured durably (process-local `SYNTHETIC_RULES` only; #3580).
    //!   description()/docs() now refuse forever and keep session.
    use super::super::registry_wire::*;
    use crate::tool_schema::McpTool;
    use serde_json::Value;
    use std::collections::BTreeSet;

    /// Per-tool `inputSchema.properties` ADDITIONS allowed against the
    /// immutable pre-D1.6 snapshot. The snapshot is never re-blessed; every
    /// deliberate schema extension since D1.6 is recorded here with the issue
    /// that introduced it, so the diff between "what shipped in v0.7.0" and
    /// "what ships now" is readable in one place.
    ///
    /// Adding a row here is a WIRE-CONTRACT change: it appears in
    /// `tools/list`, counts against the token budget
    /// (`tests/budget_tokens.rs`) and must be re-blessed into the five
    /// `tests/snapshots/tools_list_*.json` profiles.
    const PROPERTY_ADDITIONS: &[(&str, &[&str])] = &[
        // #2258, #3171/#9554, #10803, #10817, #10835, #10838 — bitemporal validity, v2 write attestation envelope, recall-consumption cite batch, authority_origin, falsifiers, and review_due_at.
        (
            "memory_store",
            &[
                "valid_from",
                "valid_until",
                "citations",
                "source_span",
                "write_v2",
                "recall_id",
                "cited_memory_ids",
                "authority_origin",
                "falsifiers",
                "review_due_at",
            ],
        ),
        // #10817 — optional parked-note review_due_at upper-bound filter on `memory_list`.
        ("memory_list", &["review_due_before"]),
        // #3011 — optional signal TTL, wiring `signals.expires_at`.
        ("memory_signal_send", &["ttl_secs"]),
        // #10785 — optional unread filter (`read_at IS NULL`) on `memory_signal_inbox`.
        ("memory_signal_inbox", &["unread_only"]),
        // ------------------------------------------------------------------
        // #3171 (2026-08-22) — tool-contract audit. Every name below was
        // ALREADY HONOURED by its handler (`params["<name>"]`) but was absent
        // from the schemars-derived request struct, so no schema-conformant
        // client could discover it. Declaring them makes the advertised
        // contract match the enforced one; none of them is newly honoured.
        // ------------------------------------------------------------------
        // #3372 (2026-09-15) — `update` was honoured by the handler since the
        // identity-overwrite refusal landed and undeclared until the sweep's
        // #3171 gate named it; same disposition as the row above.
        ("memory_agent_register", &["caller_agent_id", "update"]),
        ("memory_archive_purge", &["agent_id", "as_admin"]),
        ("memory_atomise", &["agent_id"]),
        ("memory_check_agent_action", &["kind_inner"]),
        ("memory_checkpoint_create", &["compaction_snapshot"]),
        ("memory_checkpoint_resolve", &["resolved_at", "signature"]),
        ("memory_delete", &["agent_id"]),
        ("memory_deref", &["agent_id"]),
        ("memory_get", &["agent_id"]),
        ("memory_kg_invalidate", &["agent_id", "cascade"]),
        ("memory_kg_query", &["as_agent"]),
        // #3171, #10803, #10839 — caller binding, recall-consumption cite batch, and opt-in auto_close_superseded.
        (
            "memory_link",
            &[
                "agent_id",
                "recall_id",
                "cited_memory_ids",
                "auto_close_superseded",
            ],
        ),
        ("memory_namespace_clear_standard", &["agent_id"]),
        ("memory_namespace_set_standard", &["agent_id"]),
        ("memory_offload", &["agent_id"]),
        ("memory_pending_approve", &["agent_id"]),
        ("memory_pending_reject", &["agent_id"]),
        ("memory_promote", &["agent_id"]),
        // #3171, #10839 — caller binding, min_score, and retracted_only recall filter.
        (
            "memory_recall",
            &["agent_id", "min_score", "retracted_only"],
        ),
        ("memory_routine_run", &["id"]),
        ("memory_routine_status", &["id"]),
        ("memory_search", &["source_uri"]),
        ("memory_session_start", &["agent_id", "restore_anchor_id"]),
        ("memory_skill_get", &["agent_id"]),
        ("memory_skill_promote_from_reflection", &["agent_id"]),
        ("memory_skill_register", &["agent_id"]),
        // #3171, #10817, #10835, #10838 — caller binding + authority_origin + falsifiers + review_due_at on update.
        (
            "memory_update",
            &[
                "agent_id",
                "authority_origin",
                "falsifiers",
                "review_due_at",
            ],
        ),
        // #8487 - optional sender idempotency key on memory_notify.
        ("memory_notify", &["idempotency_key"]),
        // #10646 (G-07 / #3806) — optional conservation flag on memory_detect_contradiction.
        ("memory_detect_contradiction", &["conserve"]),
    ];

    /// Whole TOOLS added to `tool_definitions()` since the immutable pre-D1.6
    /// snapshot was frozen. The snapshot itself is NEVER rewritten (it is the
    /// frozen v0.7.0 byte-shape baseline); a genuinely new tool is blessed here
    /// instead, mirroring how [`PROPERTY_ADDITIONS`] blesses new per-tool
    /// properties. The count/names pins allow EXACTLY this set of additions and
    /// still forbid any removal.
    ///
    /// Adding a row here is a WIRE-CONTRACT change: the tool appears in
    /// `tools/list`, counts against the token budget (`tests/budget_tokens.rs`)
    /// and must be re-blessed into the five `tests/snapshots/tools_list_*.json`
    /// profiles.
    const TOOL_ADDITIONS: &[&str] = &[
        // #3322 (2026-08-31) — memory_swarm_rewind: atomic, resumable
        // one-command cascade rewind (#3266 MVG). The first whole tool added
        // since the pre-D1.6 baseline was frozen.
        "memory_swarm_rewind",
        // #3323 (2026-12-06, G-12) — memory_cost: read-only per-namespace /
        // per-lineage token & optional LLM spend cost rollups.
        "memory_cost",
        // #10646 (2026-12-06, G-03b) — memory_corroborate: independent
        // multi-writer / cross-family corroboration gate.
        "memory_corroborate",
        // #10816 (2026-12-22) — memory_resolve: atomic supersedes link +
        // loser demote/archive + winner TTL touch.
        "memory_resolve",
    ];

    /// Per-tool `inputSchema.properties` REMOVALS allowed against the
    /// immutable pre-D1.6 snapshot.
    ///
    /// #3171 established this mechanism because the pin previously forbade
    /// removals OUTRIGHT, with no escape hatch — which meant a property the
    /// audit proved to be a LIE (declared, never read) could not be retired
    /// even when leaving it advertised was itself the defect.
    ///
    /// SAFETY CONTRACT for adding a row. Removing a property from
    /// `tools/list` is a BREAKING wire change for any client that sends it, so
    /// all three must hold and be stated in the PR:
    /// 1. No handler on ANY surface (MCP, HTTP, CLI, federation) reads the
    ///    key — proven by a repo-wide search, not by inspection of one file.
    /// 2. The key is NOT in the tool's `required` set (a required property
    ///    can never be removed without a tool-version bump).
    /// 3. Senders that still pass it are UNAFFECTED: the MCP path performs no
    ///    runtime schema validation and every `*Request` struct that carries
    ///    `deny_unknown_fields` has been checked, so a stale key is ignored
    ///    rather than refused.
    ///
    /// Deliberately EMPTY at #3171: every ignored-parameter row in the audit
    /// (`memory_signal_send.from_agent`, `memory_capture_turn.tool_calls`,
    /// `memory_calibrate_confidence.output_format`) was corrected by
    /// DOCUMENTING the true behaviour rather than by breaking the wire
    /// contract — condition 3 held, but silently dropping a field a client
    /// already sends is exactly the kind of unannounced contract change this
    /// pin exists to prevent.
    const PROPERTY_REMOVALS: &[(&str, &[&str])] = &[];

    /// #10786 — per-tool `inputSchema.required` relaxations (required -> optional)
    /// against the immutable pre-D1.6 snapshot. Strictly backward-compatible:
    /// callers that still supply the field continue to work, while callers are
    /// no longer forced to send a value the handler resolves server-side.
    const REQUIRED_RELAXATIONS: &[(&str, &[&str])] = &[
        // #10786 — `from_agent` is resolved server-side from the signing
        // keypair or caller identity and discarded on local send (#2996).
        ("memory_signal_send", &["from_agent"]),
    ];

    /// #3171 — tools whose long-form `docs()` text was deliberately
    /// CORRECTED against the immutable pre-D1.6 snapshot.
    ///
    /// Why an exception is safe here and not for `description`/properties:
    /// `docs` is STRIPPED from the wire `tools/list` payload (pinned by
    /// `tests/c2_tool_docs_field.rs::c2_bare_tools_list_has_no_docs_field`),
    /// so a docs correction costs ZERO wire tokens and cannot break a client
    /// — it is pinned only so the text cannot drift UNNOTICED.
    ///
    /// Every entry below is an OVERCLAIM the #3171 tool-contract audit proved
    /// against the code: text that promised behaviour the handler does not
    /// implement, or omitted a destructive/scoping effect the handler does
    /// perform. Correcting an overclaim is a data-integrity fix, not cosmetics
    /// — an agent that trusts "archives first" and gets a crypto-erase has
    /// lost data on the strength of our documentation.
    ///
    /// The pin still asserts the text ACTUALLY changed, so a stale entry here
    /// fails the build rather than silently unpinning a tool.
    const DOCS_CORRECTIONS: &[&str] = &[
        // #8487: the docs now name the optional idempotency_key.
        "memory_notify",
        "memory_archive_purge",
        // #3382: restore preserves original_expires_at; it never cleared expiry.
        "memory_archive_restore",
        "memory_calibrate_confidence",
        // #10842: docs now name the optional compaction_snapshot lossless anchor path.
        "memory_checkpoint_create",
        // 2026-09-09 (#3380): tombstoned sources retain derived_from links;
        // the former metadata-only provenance claim was false.
        "memory_consolidate",
        "memory_delete",
        "memory_entity_register",
        "memory_export_reflection",
        "memory_forget",
        "memory_gc",
        // embed_status / embed_status_reason receipt fields documented on update.
        "memory_update",
        // #3730 — advertised `access_count==0` as the unread marker, a touch
        // counter no inbox operation advanced; the inbox is now the pending
        // set and the docs say so (handled = deleted by the recipient).
        "memory_inbox",
        "memory_ingest_multistep",
        "memory_kg_invalidate",
        "memory_lease_release",
        "memory_lease_renew",
        // #10803 — docs now document recall_id (alias consumed_from_recall_id) + cited_memory_ids.
        "memory_link",
        "memory_list",
        "memory_pending_list",
        "memory_promote",
        "memory_quota_status",
        "memory_recall",
        "memory_search",
        "memory_session_start",
        "memory_signal_inbox",
        "memory_skill_delete",
        "memory_skill_get",
        // #3551: source admission replaces missing-source stubs before promotion.
        "memory_skill_promote_from_reflection",
        "memory_stats",
        // #9213 — the docs now name the response-only hook keys
        // (`autonomy_hook_skipped`, `autonomy_hook_degraded`) a caller reads.
        "memory_store",
        // #3659 — `delivery_status` on replayed events: `pending` can mean
        // the terminal status write failed, not only in flight; the docs
        // now say so at the field a caller reads.
        "memory_subscription_replay",
    ];

    /// #3171 — tools whose short `description()` was deliberately CORRECTED.
    ///
    /// Held to a stricter bar than [`DOCS_CORRECTIONS`]: `description` IS on
    /// the wire and IS counted by the `tools/list` token budget
    /// (`tests/budget_tokens.rs`), so only a description that is FALSE as
    /// written — not merely incomplete — earns an entry, and the replacement
    /// must stay within a few characters of the original.
    const DESCRIPTION_CORRECTIONS: &[&str] = &[
        // output_format is advertised on the wire but read by no handler;
        // the field description is stripped from tools/list (#3397). The
        // short description was corrected so the FIRST sentence is the
        // purpose (`compact_description` preferred MAX=32 keeps a clean
        // first sentence; #3378 only extends a dangling cut) and the second
        // sentence discloses IGNORED; full disclosure lives in docs().
        "memory_calibrate_confidence",
        // "archives first" is unconditional as written; archiving is
        // conditional on `archive_on_gc`, and with it off the sweep is a
        // permanent hard-delete + crypto-erase.
        "memory_gc",
        // "Operator-facing" claimed a restriction that is not enforced
        // anywhere on the MCP path.
        "memory_quota_status",
        // Returned UNACKED signals only; the description promised the inbox.
        "memory_signal_inbox",
        // #10843 / v1.1.0 consolidated — tightened wire descriptions to stay
        // strictly under the 8,450 cl100k_base tools/list token ceiling without
        // raising the ceiling.
        "memory_action_add_edge",
        "memory_action_create",
        "memory_action_edges",
        "memory_action_frontier",
        "memory_action_get",
        "memory_action_list",
        "memory_action_next",
        "memory_action_transition",
        "memory_agent_register",
        "memory_checkpoint_create",
        "memory_checkpoint_query",
        "memory_checkpoint_resolve",
        "memory_checkpoint_verify",
        "memory_consolidate",
        "memory_dependents_of_invalidated",
        "memory_expand_query",
        "memory_get_taxonomy",
        "memory_kg_invalidate",
        "memory_kg_query",
        "memory_kg_timeline",
        "memory_lease_acquire",
        "memory_lease_get",
        "memory_lease_release",
        "memory_lease_renew",
        "memory_routine_create",
        "memory_routine_freeze",
        "memory_routine_list",
        "memory_routine_run",
        "memory_routine_status",
    ];

    /// Look up a tool's allowed-diff row, defaulting to "no exception".
    fn lookup_exception<'a>(
        table: &'a [(&'a str, &'a [&'a str])],
        name: &str,
    ) -> BTreeSet<&'a str> {
        table
            .iter()
            .find(|(tool, _)| *tool == name)
            .map(|(_, keys)| keys.iter().copied().collect())
            .unwrap_or_default()
    }

    fn load_snapshot() -> Value {
        let path = crate::workspace_paths::workspace_root()
            .join("tests/snapshots/tool_definitions_pre_d1_6.json");
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "missing pre-D1.6 snapshot at {}: {e}; \
                 regenerate via the one-shot capture documented in #987 dispatch",
                path.display()
            )
        });
        serde_json::from_str(&raw).expect("snapshot must be valid JSON")
    }

    /// Pre-D1.6 vs. post-D1.6: same tool COUNT.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_count() {
        let pre = load_snapshot();
        let post = tool_definitions();
        let pre_count = pre["tools"].as_array().map_or(0, Vec::len);
        let post_count = post["tools"].as_array().map_or(0, Vec::len);
        assert_eq!(
            pre_count + TOOL_ADDITIONS.len(),
            post_count,
            "post-D1.6 tool count must equal the pre-D1.6 snapshot ({pre_count}) \
             plus the {} blessed addition(s) in TOOL_ADDITIONS; a tool was added \
             or removed without updating the pin.",
            TOOL_ADDITIONS.len()
        );
    }

    /// Pre-D1.6 vs. post-D1.6: same tool NAMES (set equality).
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_names() {
        let pre = load_snapshot();
        let post = tool_definitions();
        let names = |v: &Value| -> BTreeSet<String> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| t.get("name").and_then(Value::as_str).map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_names = names(&pre);
        let post_names = names(&post);
        let allowed: BTreeSet<String> = TOOL_ADDITIONS.iter().map(|s| (*s).to_string()).collect();
        let added: BTreeSet<String> = post_names.difference(&pre_names).cloned().collect();
        let removed: Vec<&String> = pre_names.difference(&post_names).collect();
        assert!(
            added == allowed && removed.is_empty(),
            "post-D1.6 tool name set drifted: added = {added:?} \
             (allowed additions = {allowed:?}), removed = {removed:?}"
        );
    }

    /// Pre-D1.6 vs. post-D1.6: per-tool short DESCRIPTION strings
    /// byte-for-byte equal. The D1.2 (#983) parity contract pinned
    /// this — D1.6 must preserve it.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_descriptions() {
        let pre = load_snapshot();
        let post = tool_definitions();
        let by_name = |v: &Value| -> std::collections::BTreeMap<String, String> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| {
                            let name = t.get("name").and_then(Value::as_str)?.to_string();
                            let desc = t.get("description").and_then(Value::as_str)?.to_string();
                            Some((name, desc))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_map = by_name(&pre);
        let post_map = by_name(&post);
        for (name, want) in &pre_map {
            let got = post_map
                .get(name)
                .unwrap_or_else(|| panic!("post-D1.6 missing tool {name}"));
            if DESCRIPTION_CORRECTIONS.contains(&name.as_str()) {
                assert_ne!(
                    got, want,
                    "{name} is listed in DESCRIPTION_CORRECTIONS but its \
                     description is byte-identical to the snapshot; remove \
                     the stale entry"
                );
                continue;
            }
            assert_eq!(
                got, want,
                "post-D1.6 {name}.description drifted from snapshot\n  legacy: {want:?}\n  post-D1.6: {got:?}"
            );
        }
    }

    /// Pre-D1.6 vs. post-D1.6: per-tool long-form DOCS strings
    /// byte-for-byte equal. Same contract as descriptions.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_docs() {
        let pre = load_snapshot();
        let post = tool_definitions();
        let by_name = |v: &Value| -> std::collections::BTreeMap<String, String> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| {
                            let name = t.get("name").and_then(Value::as_str)?.to_string();
                            let docs = t.get("docs").and_then(Value::as_str)?.to_string();
                            Some((name, docs))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_map = by_name(&pre);
        let post_map = by_name(&post);
        for (name, want) in &pre_map {
            let got = post_map
                .get(name)
                .unwrap_or_else(|| panic!("post-D1.6 missing tool {name}"));
            if DOCS_CORRECTIONS.contains(&name.as_str()) {
                assert_ne!(
                    got, want,
                    "{name} is listed in DOCS_CORRECTIONS but its docs are \
                     byte-identical to the snapshot; remove the stale entry"
                );
                continue;
            }
            assert_eq!(
                got, want,
                "post-D1.6 {name}.docs drifted from snapshot\n  legacy: {want:?}\n  post-D1.6: {got:?}"
            );
        }
    }

    /// Pre-D1.6 vs. post-D1.6: per-tool `inputSchema.properties`
    /// KEY SET (property names). Order is allowed to differ
    /// (schemars sorts); membership must match exactly.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_property_keys() {
        let pre = load_snapshot();
        let post = tool_definitions();

        let props_by_name = |v: &Value| -> std::collections::BTreeMap<String, BTreeSet<String>> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| {
                            let name = t.get("name").and_then(Value::as_str)?.to_string();
                            let keys: BTreeSet<String> = t
                                .pointer("/inputSchema/properties")
                                .and_then(Value::as_object)
                                .map(|m| m.keys().cloned().collect())
                                .unwrap_or_default();
                            Some((name, keys))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_props = props_by_name(&pre);
        let post_props = props_by_name(&post);
        // Accumulate EVERY drifting tool and report once: a fail-fast assert
        // inside the loop reports only the alphabetically-first offender, so a
        // multi-tool schema change had to be re-run once per tool to discover
        // its own blast radius.
        let mut drift: Vec<String> = Vec::new();
        for (name, want) in &pre_props {
            let got = post_props
                .get(name)
                .unwrap_or_else(|| panic!("post-D1.6 missing tool {name}"));
            let added: BTreeSet<&str> = got.difference(want).map(String::as_str).collect();
            let removed: BTreeSet<&str> = want.difference(got).map(String::as_str).collect();
            let expected_added = lookup_exception(PROPERTY_ADDITIONS, name);
            let expected_removed = lookup_exception(PROPERTY_REMOVALS, name);
            if added != expected_added {
                drift.push(format!(
                    "  {name}: added = {added:?}, allowed additions = {expected_added:?}"
                ));
            }
            if removed != expected_removed {
                drift.push(format!(
                    "  {name}: removed = {removed:?}, allowed removals = {expected_removed:?}"
                ));
            }
        }
        assert!(
            drift.is_empty(),
            "post-D1.6 inputSchema.properties drifted from the immutable historical \n\
             snapshot on {} tool(s):\n{}\n\n\
             An ADDITION is allowed only after it is entered in \n\
             `PROPERTY_ADDITIONS` with an issue number; a REMOVAL only via \n\
             `PROPERTY_REMOVALS` (see the safety contract documented there).",
            drift.len(),
            drift.join("\n")
        );
    }

    /// Pre-D1.6 vs. post-D1.6: per-tool `required` array. Order
    /// allowed to differ; set membership must match.
    #[test]
    fn tool_definitions_byte_shape_v0_7_0_compat_987_required() {
        let pre = load_snapshot();
        let post = tool_definitions();

        let req_by_name = |v: &Value| -> std::collections::BTreeMap<String, BTreeSet<String>> {
            v["tools"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|t| {
                            let name = t.get("name").and_then(Value::as_str)?.to_string();
                            let req: BTreeSet<String> = t
                                .pointer("/inputSchema/required")
                                .and_then(Value::as_array)
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str().map(String::from))
                                        .collect()
                                })
                                .unwrap_or_default();
                            Some((name, req))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let pre_req = req_by_name(&pre);
        let post_req = req_by_name(&post);
        for (name, want) in &pre_req {
            let got = post_req
                .get(name)
                .unwrap_or_else(|| panic!("post-D1.6 missing tool {name}"));
            let added: Vec<&String> = got.difference(want).collect();
            let removed: BTreeSet<&str> = want.difference(got).map(String::as_str).collect();
            let expected_removed = lookup_exception(REQUIRED_RELAXATIONS, name);
            assert!(
                added.is_empty() && removed == expected_removed,
                "post-D1.6 {name}.inputSchema.required drifted; \
                 added = {added:?}, removed = {removed:?} (allowed relaxations = {expected_removed:?})"
            );
        }
    }

    /// #3397 — `output_format` is inert and its field description is
    /// stripped from `tools/list`. compact_description MAX=32 keeps only
    /// the first sentence of `description()`, so that sentence must be
    /// the tool PURPOSE (≤32 bytes). The IGNORED disclosure lives in
    /// `docs()` (verbose drilldown). Denied path: a compacted gist that
    /// is not the purpose, or docs() that omit the inert-field caveat.
    #[test]
    fn calibrate_tools_list_description_keeps_ignored_after_compact_3397() {
        let defs =
            crate::registry_wire::tool_definitions_for_profile(&crate::profile::Profile::full());
        let tools = defs["tools"]
            .as_array()
            .expect("tools/list emits a tools array");
        let cal = tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some("memory_calibrate_confidence"))
            .expect("memory_calibrate_confidence is in the full profile");
        let desc = cal
            .get("description")
            .and_then(Value::as_str)
            .expect("tools/list description present");
        let desc_lc = desc.to_ascii_lowercase();
        assert!(
            desc_lc.contains("calibrate") && desc_lc.contains("confidence"),
            "compacted tools/list description must carry the tool purpose, got: {desc:?}"
        );
        assert!(
            desc.len() <= 32,
            "tools/list description is compacted to ≤32 bytes, got len={} {desc:?}",
            desc.len()
        );
        let docs = crate::calibrate_confidence::CalibrateConfidenceTool::docs();
        assert!(
            docs.contains("IGNORED") || docs.to_ascii_lowercase().contains("ignored"),
            "docs() must keep the IGNORED disclosure, got: {docs}"
        );
    }
}

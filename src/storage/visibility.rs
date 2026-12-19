// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn emit_why_trace_signal(mem: &Memory, refused: bool) {
    let disposition = if refused { "refused" } else { "advisory" };
    tracing::warn!(
        target: "covenant.why_trace",
        title = %mem.title,
        namespace = %mem.namespace,
        disposition,
        "write missing metadata.{} provenance rationale ({}; set {}=1 to enforce)",
        META_KEY_WHY_TRACE,
        disposition,
        REQUIRE_WHY_TRACE_ENV,
    );
    // #2104 item 2 — a DURABLE forensic record on the enforce-mode REFUSAL
    // only. The advisory (default) posture stays WARN-only: appending a
    // forensic row on EVERY why_trace-less write would mutate global forensic
    // chain state on the default hot path for zero enforcement benefit (and is
    // the reviewer's "at minimum, on every REFUSAL" scope).
    if refused {
        let actor = mem
            .metadata
            .get("agent_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        crate::governance::audit::record_decision(
            actor,
            disposition,
            "covenant.why_trace",
            REQUIRE_WHY_TRACE_ENV,
            // #3647 — the title is tenant content: commitment only.
            crate::governance::audit::ForensicPayload::new()
                .commit("title", &mem.title)
                // #3774 — `_shared/<from>→<to>/` (and any Unicode namespace) MAY not be an identifier.
                .ident_or_commit("namespace", &mem.namespace),
        );
    }
}

/// #2059 — TRACT covenant clause 1 write-gate, consulted at every
/// CALLER-ORIGIN store write funnel (`insert`, `insert_with_conflict`,
/// SAL `MemoryStore::{store,store_batch,store_with_embedding}`) BEFORE the
/// SQL write. A memory with no `metadata.why_trace` provenance rationale
/// always emits a WARN + durable forensic record; it additionally REFUSES via
/// [`GovernanceRefusal`] — the same typed envelope
/// `consult_governance_pre_write` uses, so both map to the identical 403
/// `GOVERNANCE_REFUSED` wire shape — when [`require_why_trace_enabled`] is
/// true. Default (env unset) is a pure advisory WARN, byte-identical write
/// behavior to pre-#2059.
///
/// The federation-receive + archive-restore funnels use the never-refuse
/// sibling [`consult_why_trace_gate_inbound`] instead (a refused inbound
/// write would diverge replicas; a refused restore would make legacy
/// archived data un-restorable).
///
/// # Errors
/// [`GovernanceRefusal`] when why_trace is absent AND require-mode is on.
pub fn consult_why_trace_gate(mem: &Memory) -> Result<()> {
    if why_trace_present(&mem.metadata) {
        return Ok(());
    }
    let refused = require_why_trace_enabled();
    emit_why_trace_signal(mem, refused);
    if refused {
        return Err(anyhow::Error::new(GovernanceRefusal {
            reason: format!(
                "write refused: metadata.{META_KEY_WHY_TRACE} is required by the TRACT \
                 covenant clause-1 write-gate ({REQUIRE_WHY_TRACE_ENV}=1)"
            ),
        }));
    }
    Ok(())
}

/// #2059 + #2102 — never-refuse variant of [`consult_why_trace_gate`] for
/// the FEDERATION-RECEIVE + archive-RESTORE funnels (`insert_if_newer`,
/// `restore_archived`, and the postgres `apply_remote_memory` /
/// `merge_inbound` twins). Under `AI_MEMORY_REQUIRE_WHY_TRACE=1` a refused
/// inbound write would diverge replicas (CRDT convergence is the
/// load-bearing property of the merge primitive) and a refused restore
/// would make archived legacy data permanently un-restorable, so these
/// paths ALWAYS proceed — mirroring the secret-screen refuse→redact degrade
/// on the very same funnels (env #95). The covenant miss is still WARNed +
/// forensically recorded (advisory disposition), never enforced.
pub fn consult_why_trace_gate_inbound(mem: &Memory) {
    if why_trace_present(&mem.metadata) {
        return;
    }
    emit_why_trace_signal(mem, false);
}

/// #2060 — TRACT covenant clause 2 (§8.1): env knob gating the
/// UPDATE/merge path's authorship-immutability ENFORCEMENT. This is
/// distinct from the existing SILENT preserve helpers
/// (`identity::preserve_agent_id` / `identity::preserve_provenance_keys`),
/// which fix a caller-supplied `agent_id` rewrite up BEFORE it ever
/// reaches the storage funnel for a compliant caller — they never
/// REFUSE. Default `false` keeps every update path byte-identical to
/// pre-#2060 behavior (mirrors the secure-opt-in shape of every other
/// `AI_MEMORY_REQUIRE_*` K2-style knob, e.g. `AI_MEMORY_REQUIRE_WITNESS`).
pub const REQUIRE_IMMUTABLE_AUTHORSHIP_ENV: &str = "AI_MEMORY_REQUIRE_IMMUTABLE_AUTHORSHIP";

/// `true` when [`REQUIRE_IMMUTABLE_AUTHORSHIP_ENV`] is set truthy
/// (`1`/`true`/`yes`/`on`). Delegates to the shared
/// `governance::audit::env_flag_enabled` truthy-grammar helper (#2106
/// review item 6 — one truthy parser, not a third copy).
#[must_use]
pub fn require_immutable_authorship_enabled() -> bool {
    crate::governance::audit::env_flag_enabled(REQUIRE_IMMUTABLE_AUTHORSHIP_ENV)
}

/// #2060 — TRACT covenant clause 2 authorship-immutability gate,
/// consulted at the update/merge write funnel BEFORE the SQL UPDATE
/// runs. Detects a caller-supplied `metadata.agent_id` that DIFFERS
/// from the row's existing authorship (`existing_agent_id`) — an
/// authorship-rewrite attempt — and is a defense-in-depth layer
/// INDEPENDENT of the caller-side silent-preserve helpers: those run
/// upstream (MCP/CLI/HTTP handler layer) and fix the value up before a
/// compliant caller's write ever reaches this funnel, so this gate
/// exists to catch a caller that bypassed them (or a direct SAL /
/// postgres caller) and to give operators a REFUSE posture instead of
/// only a silent fix-up.
///
/// The [`crate::identity::lineage`] succession chain is deliberately
/// NOT consulted to authorize a rewrite: `agent_lineage` records a
/// single `agent_id`'s KEY rotation (same identity, new pubkey), not a
/// hand-off of authorship between two DIFFERENT `agent_id`s, so it
/// cannot itself justify this class of rewrite. A legitimate identity
/// migration is the operator `ai-memory reown` tool, not a metadata
/// patch through this path.
///
/// Always WARNs (`covenant.authorship_immutable` target) when a
/// rewrite attempt is detected; additionally REFUSES via
/// [`GovernanceRefusal`] when [`require_immutable_authorship_enabled`]
/// is true. A `None` / empty `existing_agent_id` (no prior authorship
/// claim to protect) or an unchanged / absent incoming `agent_id` is a
/// silent no-op.
///
/// # Errors
/// [`GovernanceRefusal`] when a rewrite is detected AND require-mode is on.
pub fn consult_authorship_immutable_gate(
    existing_agent_id: Option<&str>,
    incoming_metadata: Option<&serde_json::Value>,
) -> Result<()> {
    let Some(existing_id) = existing_agent_id.filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let Some(incoming_id) = incoming_metadata
        .and_then(|m| m.get("agent_id"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    if incoming_id == existing_id {
        return Ok(());
    }
    // #2104 item 1 — the WARN fires UNCONDITIONALLY (before the enforce
    // short-circuit) so BOTH the advisory posture and an enforce-mode REFUSAL
    // are visible server-side; the durable forensic record (item 2) fires on
    // the REFUSAL only. `refused` distinguishes the two dispositions.
    let refused = require_immutable_authorship_enabled();
    let disposition = if refused { "refused" } else { "advisory" };
    tracing::warn!(
        target: "covenant.authorship_immutable",
        existing_agent_id = %existing_id,
        attempted_agent_id = %incoming_id,
        disposition,
        "write attempts to rewrite memory authorship ({}; set {}=1 to refuse)",
        disposition,
        REQUIRE_IMMUTABLE_AUTHORSHIP_ENV,
    );
    // #2104 item 2 — durable forensic record on the enforce-mode REFUSAL only
    // (the advisory posture stays WARN-only; see the why_trace sibling).
    if refused {
        crate::governance::audit::record_decision(
            existing_id,
            disposition,
            "covenant.authorship_immutable",
            REQUIRE_IMMUTABLE_AUTHORSHIP_ENV,
            crate::governance::audit::ForensicPayload::new()
                .ident("existing_agent_id", existing_id)
                .ident("attempted_agent_id", incoming_id),
        );
        return Err(anyhow::Error::new(GovernanceRefusal {
            reason: format!(
                "write refused: metadata.agent_id may not be rewritten from '{existing_id}' \
                 to '{incoming_id}' (TRACT covenant clause-2 authorship-immutability gate, \
                 {REQUIRE_IMMUTABLE_AUTHORSHIP_ENV}=1); use the operator `ai-memory reown` \
                 tool for a sanctioned identity migration"
            ),
        }));
    }
    Ok(())
}

/// Computed 4-tuple of visibility prefixes for an agent position (Task 1.5).
/// Index 0 = agent's own namespace (private), 1 = parent (team),
/// 2 = grandparent (unit), 3 = great-grandparent (org). Missing = `None`.
pub(crate) type VisibilityPrefixes = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

pub(crate) fn compute_visibility_prefixes(as_agent: Option<&str>) -> VisibilityPrefixes {
    let Some(ns) = as_agent else {
        return (None, None, None, None);
    };
    let ancestors = namespace_ancestors(ns);
    let p = ancestors.first().cloned();
    let t = ancestors.get(1).cloned();
    let u = ancestors.get(2).cloned();
    let o = ancestors.get(3).cloned();
    (p, t, u, o)
}

/// Rust-side visibility check for paths that can't easily attach SQL
/// visibility (the HNSW branch of `recall_hybrid` iterates memories loaded
/// via `get()`). Returns `true` when `as_agent` is unset (no filter) or
/// when the memory's scope + namespace grant visibility to the caller.
///
/// v0.8.0 #1720 A4 — the `Private` arm is now **owner-keyed**, not
/// namespace-keyed. It delegates to the canonical
/// `crate::visibility::is_visible_to_caller` (owner OR inbox-target)
/// using `caller` (the agent's `metadata.agent_id`) rather than the
/// pre-#1720 `&mem.namespace == ns` check, which leaked every private
/// row in a namespace to any same-namespace caller. `caller` is
/// DISTINCT from the `as_agent` namespace that drives the
/// team/unit/org subtree arms (still namespace-keyed by design).
/// Fail-closed: a `None` caller matches NO private rows.
pub(super) fn is_visible(
    mem: &Memory,
    prefixes: &VisibilityPrefixes,
    caller: Option<&str>,
) -> bool {
    // v0.7.0 multi-agent literal-sweep (scanner B finding F-B8.x):
    // typed-enum exhaustive match via `MemoryScope` + `META_KEY_SCOPE`
    // SSOT. Adding a new scope variant from here forward is a
    // compile-time error in this match (was a silent `_ => false`
    // fall-through pre-refactor — masked drift). Unknown-scope
    // strings still degrade to `false` via the `from_str` → `None`
    // arm, preserving pre-refactor semantics byte-for-byte.
    use crate::models::namespace::MemoryScope;
    let (p, t, u, o) = prefixes;
    if p.is_none() {
        return true;
    }
    let Some(scope) = mem
        .metadata
        .get(crate::META_KEY_SCOPE)
        .and_then(|v| v.as_str())
        .map_or(Some(MemoryScope::default()), MemoryScope::from_str)
    else {
        return false;
    };
    match scope {
        MemoryScope::Collective => true,
        // v0.8.0 #1720 A4 — owner-keyed: visible iff the caller owns
        // the row or is its inbox target. Fail-closed when `caller` is
        // `None` (no identity → no private rows).
        MemoryScope::Private => caller.is_some_and(|c| {
            crate::visibility::is_readable_on_query(mem, Some(c), Some(mem.namespace.as_str()))
        }),
        MemoryScope::Team => matches_subtree(&mem.namespace, t.as_deref()),
        MemoryScope::Unit => matches_subtree(&mem.namespace, u.as_deref()),
        MemoryScope::Org => matches_subtree(&mem.namespace, o.as_deref()),
    }
}

pub(super) fn matches_subtree(namespace: &str, prefix: Option<&str>) -> bool {
    // #3505 — ONE definition of the #1921 containment test, shared with
    // `crate::visibility::scope_subtree_visible` and the wake-hub topic
    // derivation. Byte-identical to the expression this replaced.
    prefix.is_some_and(|p| crate::visibility::namespace_subtree_contains(p, namespace))
}

/// Generate the visibility WHERE-clause fragment starting at placeholder `start`.
/// Uses placeholders `?start .. ?start+3` for private/team/unit/org prefixes.
/// See `compute_visibility_prefixes` for the bind order.
///
/// Performance (v0.6.0 GA): each scope branch compares against the indexed
/// generated column `scope_idx` (schema v10) rather than re-evaluating
/// `json_extract(metadata, '$.scope')` per row. The query planner picks
/// `idx_memories_scope_idx` whenever the predicate narrows by scope,
/// dropping recall from "scan every namespace row and parse its JSON" to
/// an index seek + per-row refinement. See `docs/ARCHITECTURAL_LIMITS.md`
/// for which `SQLite` limits remain structural.
///
/// Security (issue #217): the team/unit/org branches use `LIKE` to expand a
/// prefix into its sub-tree. Without escaping, a caller who can influence the
/// prefix could inject SQL `LIKE` meta-characters (`%`, `_`) and broaden the
/// match across unrelated namespaces. We neutralise this at SQL evaluation
/// time by `replace()`-escaping `%` and `_` in the bound prefix and pairing
/// the LIKE with `ESCAPE '\'`. `validate_namespace` already rejects backslash,
/// so `\` cannot appear in the bound prefix and the escape sentinel is safe.
/// The `=` equality side is unaffected by LIKE wildcards and binds the raw
/// value so that legitimate namespaces containing `_` (e.g. `under_score`)
/// continue to match exactly.
/// v0.7.0 WT-1-E — atom-preference WHERE fragment.
///
/// Default recall surfaces atoms (the canonical post-atomisation
/// unit) in place of the archived source row. An archived source is
/// one where:
///
///   * `atomised_into > 0` — the substrate-visible count of atoms
///     emitted by the WT-1-B atomiser.
///   * `metadata.atomisation_archived_at` is set — the RFC3339 stamp
///     WT-1-B writes alongside the column flip (see
///     `src/atomisation/mod.rs::archive_source`). The column is the
///     fast index target; the metadata key is the substrate-visible
///     read signal that the row is "atomised and archived" — both
///     are checked so a hypothetical column-only or metadata-only
///     drift gets filtered consistently.
///
/// Atoms themselves (rows where `atom_of IS NOT NULL`) are unaffected
/// — they are not "archived" by this definition. The fragment
/// excludes archived sources only.
///
/// When `include_archived` is true the fragment is empty (no
/// filter), so auditors and the forensic-export path see the full
/// chain. The atom rows are returned in both cases.
pub(super) fn archived_source_clause(include_archived: bool, table_alias: &str) -> &'static str {
    if include_archived {
        ""
    } else {
        // Two-part predicate: a row is archived-source when BOTH
        // (a) atomised_into > 0 and
        // (b) metadata.atomisation_archived_at IS NOT NULL.
        // Either one alone could be a partial-state row (e.g. a
        // crash between the column flip and the metadata write); we
        // only filter rows that present BOTH signals so a partial-
        // state row still surfaces under default recall.
        // Static fragment with the alias baked in — recall and
        // recall_hybrid pass `"m"`, search passes `"m"` too.
        match table_alias {
            "m" => {
                "AND NOT (\
                m.atomised_into IS NOT NULL AND m.atomised_into > 0 \
                AND json_extract(m.metadata, '$.atomisation_archived_at') IS NOT NULL\
            )"
            }
            "memories" => {
                "AND NOT (\
                memories.atomised_into IS NOT NULL AND memories.atomised_into > 0 \
                AND json_extract(memories.metadata, '$.atomisation_archived_at') IS NOT NULL\
            )"
            }
            _ => "",
        }
    }
}

/// v0.7.0 WT-1-E — Rust-side mirror of [`archived_source_clause`].
///
/// Used by the HNSW retrieval branch of `recall_hybrid_with_telemetry`
/// where the bypass-the-SQL-WHERE walk fetches each candidate via
/// `get()` and then applies post-load filters in Rust. The check
/// reads `metadata.atomisation_archived_at` (the WT-1-B substrate-
/// visible read signal) and tolerates the absence of the metadata
/// key — only rows that DO present the key are excluded.
///
/// Note: the SQL fragment also requires `atomised_into > 0` to be
/// set. The HNSW branch deliberately only checks the metadata key
/// because the loaded `Memory` struct does not carry the
/// `atomised_into` column. The two signals are written in the same
/// `archive_source` transaction (see `src/atomisation/mod.rs`), so
/// in steady-state every row presents both signals together; the
/// pathological partial-state row that exists only momentarily
/// during a crash window still surfaces through HNSW until the next
/// recall — accepted as a tolerable looseness on the cold-fallback
/// path.
pub(super) fn is_archived_source(mem: &Memory) -> bool {
    mem.metadata
        .get(field_names::ATOMISATION_ARCHIVED_AT)
        .is_some_and(|v| !v.is_null())
}

/// v0.8.0 #1720 A2 — owner-keyed `scope=private` visibility.
///
/// Placeholder layout (explicit, not derived from `start`): the four
/// namespace-prefix placeholders are `?start .. ?start+3`
/// (private/team/unit/org — bind order matches
/// [`compute_visibility_prefixes`]). The **caller** placeholder is
/// passed explicitly as `caller_ph` so each call-site can choose a
/// safe index (the visibility prefixes are not always the last
/// placeholders in the host query — e.g. the `source_uri` filter binds
/// after them on the recall/search/hybrid paths, so `caller_ph` is
/// bound right after `?start+3` and the trailing filter renumbered up
/// by one). `caller_ph` holds the resolved visibility caller (the
/// agent's `metadata.agent_id`, e.g. `ai:bob`) — DISTINCT from the
/// `as_agent` namespace that drives the team/unit/org subtree arms.
///
/// The private arm is **owner-keyed**: a private row is visible iff the
/// caller owns it (`agent_id_idx = ?caller`) OR the caller is the inbox
/// recipient (`target_agent_id_idx = ?caller`, the #1720 A1 generated
/// column projecting `metadata.target_agent_id`). This mirrors the
/// canonical `crate::visibility::is_visible_to_caller` predicate
/// (owner OR inbox-target) rather than the pre-#1720 namespace-keyed
/// `namespace = ?private_ph`, which leaked every private row in a
/// namespace to any same-namespace caller.
///
/// Fail-closed: the `?caller_ph IS NOT NULL` guard means an
/// unidentified caller (NULL — no stable env identity) matches NO
/// private rows. The `?start IS NULL` sentinel (trust-all, no
/// filtering) is unchanged.
///
/// v1.0.0 #3507 — `style` selects ONLY how a bound parameter is spelled
/// ([`crate::visibility::SqlParamStyle`]). The predicate body is engine-
/// agnostic: `scope_idx` / `agent_id_idx` / `target_agent_id_idx` are declared
/// with the SAME projection expressions by the sqlite migration ladder
/// (v10 / v14 / v67) and by `src/store/postgres_schema.sql`, and `replace` /
/// `||` / `LIKE ... ESCAPE` are the intersection of both engines. This is the
/// ONE generator both backends use (#951): the postgres caller-scoped
/// calibration sweep (`src/store/postgres/parity_3064.rs`) renders the same
/// fragment with [`crate::visibility::SqlParamStyle::Postgres`] rather than
/// carrying a hand-written copy that could drift from this one.
///
/// One documented dialect asymmetry: SQLite's `LIKE` is ASCII-case-INSENSITIVE
/// by default while PostgreSQL's is case-SENSITIVE, so the subtree arms are
/// strictly NARROWER on postgres. That is the fail-closed direction (fewer
/// rows admitted, never more) and it is the pre-existing sqlite semantics that
/// stay byte-identical here.
pub(crate) fn visibility_clause(
    style: crate::visibility::SqlParamStyle,
    start: usize,
    caller_ph: usize,
    table_alias: &str,
) -> String {
    let private_ph = style.text_param(start);
    let team_ph = style.text_param(start + 1);
    let unit_ph = style.text_param(start + 2);
    let org_ph = style.text_param(start + 3);
    let caller_ph = style.text_param(caller_ph);
    let ta = table_alias;
    format!(
        "AND (\
            {private_ph} IS NULL \
            OR {ta}.scope_idx = 'collective' \
            OR ({ta}.scope_idx = 'private' AND {caller_ph} IS NOT NULL AND ({ta}.agent_id_idx = {caller_ph} OR {ta}.target_agent_id_idx = {caller_ph})) \
            OR ({ta}.scope_idx = 'team' AND {team_ph} IS NOT NULL AND ({ta}.namespace = {team_ph} OR {ta}.namespace LIKE replace(replace({team_ph}, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
            OR ({ta}.scope_idx = 'unit' AND {unit_ph} IS NOT NULL AND ({ta}.namespace = {unit_ph} OR {ta}.namespace LIKE replace(replace({unit_ph}, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\')) \
            OR ({ta}.scope_idx = 'org'  AND {org_ph}  IS NOT NULL AND ({ta}.namespace = {org_ph}  OR {ta}.namespace LIKE replace(replace({org_ph}, '%', '\\%'), '_', '\\_') || '/%' ESCAPE '\\'))\
        )"
    )
}

/// v0.7.0 Form 4 / Cluster-A PERF-3 — escape SQL `LIKE` metacharacters
/// (`%`, `_`, `\`) in a user-supplied substring so the substring matches
/// literally when paired with `LIKE ... ESCAPE '\\'`. Used by the
/// `source_uri LIKE 'prefix%'` filter in [`recall`] and
/// [`recall_hybrid_with_telemetry`] to push the `--source-uri-prefix`
/// filter into SQL.
pub(crate) fn escape_like_pattern(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

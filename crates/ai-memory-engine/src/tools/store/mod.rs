// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_store` handler.
//!
//! #881 (PR-4): the entry-point handler + dispatch. Per-stage logic
//! lives in sibling sub-modules:
//!
//! * [`types`] — shared leaf constants and `IncomingAttestation`
//!   re-seal helper.
//! * [`validation`] — `OnConflict` enum + client-default
//!   resolution.
//! * [`transport`] — MCP → HTTP federation forward bridge
//!   (`forward_to_http`, `forward_store_to_http`).
//! * [`synthesis`] — Form 1 batch-action synthesis call +
//!   verdict honouring (update / delete).
//! * [`legacy_classifier`] — v0.6.x per-pair contradiction loop +
//!   post-store autonomy-hook metadata update.
//! * [`embed`] — source-embed pipeline + HNSW warm-up.
//!
//! Wire compatibility preserved verbatim. Every response field,
//! error message, and tracing label is byte-identical to the
//! pre-#881 monolithic [`handle_store`].

mod embed;
mod legacy_classifier;
mod synthesis;
pub mod transport;
mod types;
mod validation;

use crate::db;
use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use crate::llm::OllamaClient;
use crate::param_names;
use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

use self::types::IncomingAttestation;
use self::validation::OnConflict;

/// #9926 / #10408 — pure, ledger-free pre-seal normalizations for a
/// `SessionSealed` `memory_store` write before permissions, governance,
/// synthesis, exact-dup merge, or embedding run:
/// 1. scrub caller-supplied `attest_level` / `write_signature` and stamp
///    `claimed` so `mem_payload` entering K9 / governance / `pending_actions`
///    can never carry forged attestation metadata;
/// 2. normalize `created_at` to storage-stable µs-RFC3339 so synthesis
///    provenance rows pass `reseal_row_sync`'s stability check;
/// 3. run `redact_before_sign` so exact-dup merges and cached `source_embedding`
///    vectors operate on the storage-redacted form.
pub fn prepare_session_sealed_memory(mem: &mut crate::models::Memory) {
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.remove(crate::models::field_names::ATTEST_LEVEL);
        obj.remove(crate::models::field_names::WRITE_SIGNATURE);
        obj.remove(crate::identity::META_KEY_MODEL_FAMILY_ATTEST);
    }
    crate::identity::attest::stamp_claimed_if_absent(&mut mem.metadata);
    if !crate::identity::attest::created_at_is_storage_stable(&mem.created_at) {
        mem.created_at = crate::identity::attest::now_attestable_rfc3339();
    }
    crate::identity::attest::redact_before_sign(mem);
}

// pm-v3.1 hardcoded-literal ratchet: a string spelled 2+ times in this file is named once.
const SITE_HANDLE_STORE_INNER: &str = "handle_store_inner";

/// Typed error for [`apply_exact_dup_merge`] so the helper keeps the
/// `qual_6_7_legacy_error_type_ceiling` ratchet intact while returning exact
/// MCP wire refusals (`ERRORS-09`).
struct ExactDupMergeError(String);

/// Apply the `#3173` owner gate, `#2121/#2122` why-trace gate, and atomic
/// `#10011` update + re-seal for an exact `(title, namespace)` merge onto `dup`.
///
/// Called both when the authoritative exact-title SQL lookup finds `dup` before
/// insert AND when `db::insert_no_overwrite_as` catches a concurrent writer
/// racing into the same `(title, namespace)` slot on a signed merge, so a signed
/// `memory_store` never falls through to `INSERT_UPSERT_SQL`'s `DO UPDATE` arm.
#[allow(clippy::too_many_arguments)]
fn apply_exact_dup_merge(
    conn: &rusqlite::Connection,
    mem: &crate::models::Memory,
    dup: &crate::models::Memory,
    agent_id: &str,
    mutation_caller: Option<&str>,
    incoming: IncomingAttestation,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
) -> std::result::Result<Value, ExactDupMergeError> {
    // #3173 — owner gate on the exact-dup merge detour. This branch applies
    // the incoming CALLER content over an EXISTING row via `db::update` on a
    // bare connection; without the gate a second agent storing the same
    // (title, namespace) in a shared namespace silently overwrote the first
    // agent's content. `allow_inbox = false` mirrors the `memory_update` gate (#1786).
    if let Some(caller) = mutation_caller
        && !synthesis::caller_may_mutate(dup, caller)
    {
        synthesis::audit_mutation_refusal(crate::audit::AuditAction::Update, dup, caller);
        return Err(ExactDupMergeError(
            crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into(),
        ));
    }
    // #2121/#2122 funnel audit — clause-1 gate on the exact-dup merge detour.
    crate::storage::consult_why_trace_gate(mem).map_err(|e| ExactDupMergeError(e.to_string()))?;
    // #10830 (`STD2-NHI-P0-1`) — under `cap_non_operator_writes`, refuse a
    // non-operator `on_conflict=merge` content replacement over an already
    // corroborated or elevated (`Tier::Long` / above-cap priority or
    // confidence) row so sticky tier/cap preservation cannot launder new text.
    if dup.content != mem.content {
        let corrob_policy = crate::corroboration::active_corroboration_config();
        let is_operator = crate::identity::is_admin_agent(agent_id);
        if corrob_policy.cap_non_operator_writes && !is_operator {
            let existing_corroborated = crate::corroboration::corroboration_status_for_memory(dup)
                .is_some_and(crate::corroboration::CorroborationStatus::is_corroborated_or_higher);
            let existing_elevated = existing_corroborated
                || dup.tier == crate::models::Tier::Long
                || dup.priority > corrob_policy.non_operator_max_priority
                || dup.confidence > corrob_policy.non_operator_max_confidence;
            if existing_elevated {
                return Err(ExactDupMergeError(format!(
                    "conflict: non-operator on_conflict=merge cannot replace content of \
                     corroborated or elevated memory {} while cap_non_operator_writes is active",
                    dup.id
                )));
            }
        }
    }
    // Update existing memory instead of creating a duplicate.
    // Preserve the original agent_id (provenance is immutable) — the
    // existing memory's metadata.agent_id wins over anything in the
    // incoming store.
    let preserved_metadata =
        crate::identity::preserve_provenance_keys_for_merge(&dup.metadata, &mem.metadata);
    // #10011 — the content update and the re-seal of a signed write commit
    // as one unit: a re-seal refusal rolls the merge back and refuses the
    // store, so the merged row is never committed as `claimed`.
    let mut reseal_refusal: Option<String> = None;
    let merged = crate::storage::in_write_txn(conn, || {
        let updated = db::update(
            conn,
            &dup.id,
            None,                       // title (unchanged)
            Some(mem.content.as_str()), // content (update)
            Some(&mem.tier),            // tier
            None,                       // namespace (unchanged)
            Some(&mem.tags),            // tags
            Some(mem.priority),         // priority
            Some(mem.confidence),       // confidence
            None,                       // expires_at
            Some(&preserved_metadata),  // metadata (agent_id preserved)
        )?;
        if let Err(reason) = incoming.reseal_merged_row(conn, &dup.id, agent_id) {
            anyhow::bail!(reseal_refusal.insert(reason).clone());
        }
        Ok(updated)
    });
    if let Some(reason) = reseal_refusal {
        return Err(ExactDupMergeError(reason));
    }
    let (_found, content_changed) = merged
        .map_err(|e| ExactDupMergeError(crate::error_text::mcp_foreign_err("metadata", e)))?;
    // #8907 — regenerate the embedding if the dedup update changed the
    // content; the store layer already cleared the old vector with it.
    let embed_status = if content_changed {
        super::update::reembed_changed_row(conn, &dup.id, embedder, vector_index)
            .map_err(ExactDupMergeError)?
    } else {
        crate::embeddings::EmbedStatus::Indexed
    };
    // #196: echo the preserved agent_id (original on dedup, not the caller's)
    let echoed_agent_id = preserved_metadata
        .get(param_names::AGENT_ID)
        .and_then(|v| v.as_str())
        .map(str::to_string);
    // #1592 — echo the POST-WRITE row's tier/namespace, not the REQUESTED ones.
    let requested = (mem.tier.clone(), mem.namespace.clone());
    let (echo_tier, echo_namespace) = db::get(conn, &dup.id)
        .ok()
        .flatten()
        .map_or(requested, |post| (post.tier, post.namespace));
    let mut receipt = json!({
        "id": dup.id,
        "tier": echo_tier,
        "title": mem.title,
        "namespace": echo_namespace,
        "agent_id": echoed_agent_id,
        "duplicate": true,
        "action": "updated existing memory"
    });
    crate::embeddings::attach_embed_status(&mut receipt, &embed_status);
    Ok(receipt)
}

/// Re-export of the canonical `OnConflict` enum (formerly `pub(super)`)
/// so external consumers — most notably the HTTP handler at
/// `src/handlers/create.rs` — can route through the single
/// `OnConflict::parse` SSOT instead of carrying duplicated string
/// allowlist matches. Multi-agent sweep ref: scanner B finding F-B3.x.
pub use self::validation::OnConflict as OnConflictMode;

// --- D1.3 (#984): per-tool McpTool impl for `memory_store` ---

/// v0.7.0 #972 D1.3 (#984) — request body for `memory_store`.
/// Schemars-derived schema replaces the hand-coded entry in
/// [`crate::registry::tool_definitions`] (D1.6 (#987) collapses
/// the macro). Every doc-comment description is byte-equal to the
/// legacy `description` text — see the d1_3_984_tests parity contract
/// at the bottom of this file.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct StoreRequest {
    /// Short title
    pub title: String,

    /// Memory content
    pub content: String,

    #[serde(default)]
    pub tier: Option<String>,

    /// Namespace
    #[serde(default)]
    pub namespace: Option<String>,

    #[serde(default)]
    pub tags: Option<Vec<String>>,

    #[serde(default)]
    pub priority: Option<i64>,

    #[serde(default)]
    pub confidence: Option<f64>,

    #[serde(default)]
    pub source: Option<String>,

    /// JSON metadata
    ///
    /// **#1009 fix:** typed as `Map<String, Value>` rather than the
    /// permissive `Value` so the schemars derive emits
    /// `"type": "object"` on the wire (the pinned #859/#912/F15
    /// discovery contract). Behavior change: callers must now send a
    /// JSON object for `metadata`; scalars/arrays/nulls were never the
    /// documented shape, so this aligns the implementation with the
    /// existing contract.
    #[serde(default)]
    pub metadata: Option<serde_json::Map<String, Value>>,

    /// NHI agent_id; synthesized if omitted.
    #[serde(default)]
    pub agent_id: Option<String>,

    /// Task 1.5 visibility. Default private.
    #[serde(default)]
    pub scope: Option<String>,

    /// P2/G6 (title,ns) collision: error=v2 default; merge=v1; version='(N)'.
    #[serde(default)]
    pub on_conflict: Option<String>,

    /// Form 6 (#759) memory-kind. Default observation.
    #[serde(default)]
    pub kind: Option<String>,

    #[schemars(
        description = "#1709 Pillar-2 initial lifecycle state (open|active|blocked|done|abandoned). Default open."
    )]
    #[serde(default)]
    pub lifecycle_state: Option<String>,

    #[serde(default)]
    #[schemars(description = "#519 bypass proactive contradiction detection.")]
    pub force: Option<bool>,

    #[serde(default)]
    #[schemars(description = "#885 Source URI (doc:/uri:/file:); indexed for #889.")]
    pub source_uri: Option<String>,

    // #2258 / #1834 — claim-bitemporal VALID-time interval `[valid_from,
    // valid_until)` (RFC3339). `valid_from` records when the claim BECAME
    // true (backfill / future-effective), distinct from `created_at`
    // transaction-time; it is IMMUTABLE after create (never changed on a
    // later upsert). `valid_until` is the end bound and stays updatable via
    // `memory_update`. Both validated as RFC3339 via `validate_valid_at`.
    // Plain `//` (not `///`) so schemars emits only the concise attribute
    // description, consistent with the signed-write fields above.
    #[serde(default)]
    #[schemars(
        description = "#1834 RFC3339 claim valid_from (when the fact became true); immutable after create."
    )]
    pub valid_from: Option<String>,

    #[serde(default)]
    #[schemars(
        description = "#1834 RFC3339 claim valid_until (end of the asserted validity interval)."
    )]
    pub valid_until: Option<String>,

    #[serde(default)]
    #[schemars(
        description = "Authority origin (operator_directive|verified_evidence|agent_inference|peer_agent|external_untrusted)"
    )]
    pub authority_origin: Option<String>,

    #[serde(default)]
    #[schemars(
        description = "Disconfirming falsifiers (max 16 objects: {condition, evidence_kind?, check_uri?, status?, source_ref?})"
    )]
    pub falsifiers: Option<Vec<serde_json::Map<String, Value>>>,

    // #626 Layer-3 (C7) — detached Ed25519 agent-attestation signature,
    // standard base64, over the `SignableWrite` envelope
    // (agent_id+namespace+title+kind+created_at+sha256(content)). When
    // present, `created_at` MUST also be supplied (the signer cannot
    // predict the server clock). A signature that fails to verify against
    // the agent's bound public key is always rejected. Plain `//` (not a
    // `///` doc comment) so schemars emits only the concise attribute
    // `description` — a `///` summary line would also leak as a schema
    // `title`, inconsistent with every sibling field.
    #[serde(default)]
    #[schemars(
        description = "#626 Ed25519 attestation signature (std base64); pair with created_at."
    )]
    pub signature: Option<String>,

    // #626 Layer-3 (C7) — RFC3339 timestamp the caller signed. Required
    // when `signature` is present; the server validates it against a
    // ±300s freshness window and then adopts it verbatim so the verifier
    // re-derives the identical signed envelope. Plain `//` for the same
    // schema-`title` reason documented on `signature` above.
    #[serde(default)]
    #[schemars(
        description = "#626 RFC3339 created_at the caller signed (required with signature)."
    )]
    pub created_at: Option<String>,

    // v0.9.0 G10.1 (#1827) — optional macaroon capability token. Plain `//`
    // (not `///`) so schemars emits only the concise attribute description,
    // consistent with `signature` / `created_at` above.
    #[serde(default)]
    #[schemars(
        description = "#1827 capability token (cap1:..) — may flip a governance Deny/Pending on this store to Allow within its caveats."
    )]
    pub capability: Option<String>,

    // #3171 / #1421 — Form-4 provenance. Both have been PARSED, VALIDATED and
    // PERSISTED by the MCP store path since #1421, but were never declared on
    // the request schema, so no MCP client could discover them. Plain `//` for
    // the same schema-`title` reason documented on `signature` above.
    #[serde(default)]
    #[schemars(
        description = "#757 citations array: [{uri, accessed_at, hash?, span?}]; validated on write."
    )]
    pub citations: Option<serde_json::Value>,

    #[serde(default)]
    #[schemars(description = "#757 source_span {start, end} byte offsets into source_uri.")]
    pub source_span: Option<serde_json::Value>,

    // #1942 / #9554 / #3171 — v2 certified sub-key write attestation envelope.
    // Accepted and verified on `memory_store` via `attest_v2::parse_presented`,
    // and checked in `store/validation.rs` for `on_conflict=version` refusal.
    // Plain `//` (not `///`) for the same schema-`title` reason as `signature`.
    #[serde(default)]
    #[schemars(description = "#1942 v2 certified sub-key write attestation envelope object.")]
    pub write_v2: Option<serde_json::Map<String, Value>>,

    // #10803 — recall-consumption feedback loop (`observations::parse_cite_batch`).
    // Plain `//` (not `///`) so schemars emits only the concise description.
    #[serde(default)]
    #[schemars(
        description = "#10803 Prior memory_recall recall_id (alias: consumed_from_recall_id); pair with cited_memory_ids."
    )]
    pub recall_id: Option<String>,

    #[serde(default)]
    #[schemars(
        description = "#10803 Memory IDs from recall_id used by this store; marks matching recall_observations consumed."
    )]
    pub cited_memory_ids: Option<Vec<String>>,

    #[serde(default)]
    #[schemars(description = "#10817 RFC3339 parked-note review trigger timestamp.")]
    pub review_due_at: Option<String>,
}

/// v0.7.0 #972 D1.3 (#984) — `McpTool` impl for `memory_store`.
#[allow(dead_code)]
pub struct StoreTool;

impl McpTool for StoreTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_STORE
    }
    fn description() -> &'static str {
        "Store a memory; deduplicates by title+namespace."
    }
    fn docs() -> &'static str {
        "Store a memory. Dedupes by (title, namespace). Tier defaults to mid (7d TTL); long is permanent. on_conflict: error|merge|version. scope: Task 1.5 visibility. force (#519): bypass proactive contradiction detection on near-duplicate writes. Pass recall_id (alias consumed_from_recall_id) + cited_memory_ids (#10803) to mark recall_observations consumed for the server-resolved caller. Response-only hook keys: autonomy_hook_skipped (scalar eligibility skip) and autonomy_hook_degraded (#9213: [{hook, candidate_id?, reason}] when an LLM hook failed; absent when clean). Receipt (create, dedupe, synthesis merge) carries embed_status (skipped|failed) and embed_status_reason (e.g. embedding_failed, no embedder configured) only when no vector is stored after a document change; both are absent otherwise."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<StoreRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Core.name()
    }
}

#[cfg(test)]
mod d1_3_984_tests {
    //! D1.3 (#984) — schema parity for the `memory_store` tool.
    //! Reuses the allowed-diffs catalog documented in d1_2_983_tests.
    use super::*;

    fn legacy_props(tool_name: &str) -> serde_json::Map<String, Value> {
        let defs = crate::registry_wire::tool_definitions();
        let tools = defs
            .get("tools")
            .and_then(Value::as_array)
            .expect("tool_definitions emits `tools` array");
        let entry = tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some(tool_name))
            .unwrap_or_else(|| panic!("{tool_name} must be in legacy catalog"));
        entry
            .pointer("/inputSchema/properties")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{tool_name}.inputSchema.properties must be object"))
            .clone()
    }

    fn derived_props_for<T: schemars::JsonSchema>() -> serde_json::Map<String, Value> {
        let schema = schemars::schema_for!(T);
        let v = serde_json::to_value(schema).expect("schema → value");
        v.get("properties")
            .and_then(Value::as_object)
            .or_else(|| {
                v.pointer(&format!(
                    "/definitions/{}/properties",
                    std::any::type_name::<T>().rsplit("::").next().unwrap_or("")
                ))
                .and_then(Value::as_object)
            })
            .cloned()
            .expect("schemars schema must have properties at a known path")
    }

    fn assert_property_set_parity(tool_name: &str, derived: &serde_json::Map<String, Value>) {
        let legacy = legacy_props(tool_name);
        let legacy_keys: std::collections::BTreeSet<&str> =
            legacy.keys().map(String::as_str).collect();
        let derived_keys: std::collections::BTreeSet<&str> =
            derived.keys().map(String::as_str).collect();
        assert_eq!(
            legacy_keys,
            derived_keys,
            "{tool_name}: property set drift; diff = {:?}",
            legacy_keys
                .symmetric_difference(&derived_keys)
                .collect::<Vec<_>>()
        );
    }

    fn assert_descriptions_match(tool_name: &str, derived: &serde_json::Map<String, Value>) {
        let legacy = legacy_props(tool_name);
        for (name, legacy_prop) in &legacy {
            if let Some(want) = legacy_prop.get("description").and_then(Value::as_str) {
                let got = derived
                    .get(name)
                    .and_then(|p| p.get("description"))
                    .and_then(Value::as_str);
                assert_eq!(
                    got,
                    Some(want),
                    "{tool_name}.{name}: description must match legacy byte-for-byte"
                );
            }
        }
    }

    #[test]
    fn store_parity_984() {
        let derived = derived_props_for::<StoreRequest>();
        assert_property_set_parity("memory_store", &derived);
        assert_descriptions_match("memory_store", &derived);
    }

    #[test]
    fn store_tool_metadata_984() {
        assert_eq!(StoreTool::name(), "memory_store");
        assert_eq!(StoreTool::family(), "core");
    }
}

// --- Tool handlers ---

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
pub fn handle_store(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
    embedder: Option<&dyn Embed>,
    llm: Option<&OllamaClient>,
    vector_index: Option<&dyn VectorSearchIndex>,
    resolved_ttl: &crate::config::ResolvedTtl,
    autonomous_hooks: bool,
    mcp_client: Option<&str>,
    federation_forward_url: Option<&str>,
    // Issue #1239 — synthesis Update / Delete verdicts now emit a
    // `supersedes` link new → target via `db::create_link_signed`. The
    // active daemon keypair (when configured) signs the link so the
    // edge lands with `attest_level='self_signed'` — matching the
    // legacy supersede path through `update_with_archive_on_supersede`.
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    // #2983/#2984/#2986 — the LIVE atomisation wiring, threaded from
    // `ToolDispatchCtx::atomise_handler` (rebuilt on every `[llm]`
    // hot-reload, #2172) plus the bounded background worker queue.
    // Replaces the ABOLISHED process-global `AUTO_ATOMISE_DISPATCH`
    // OnceLock, which had zero production callers and therefore made
    // Batman Form-2 atomisation structurally inert product-wide.
    atomise: crate::hooks::pre_store::AtomiseWiring<'_>,
) -> Result<Value, String> {
    // #10646 G-01 — automated swarm circuit breaker gate on MCP memory_store.
    let guard_ns = params
        .get("namespace")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let guard_tokens = crate::swarm_guard::estimate_tokens(
        params
            .get("title")
            .and_then(Value::as_str)
            .map_or(0, str::len)
            + params
                .get("content")
                .and_then(Value::as_str)
                .map_or(0, str::len),
    );
    let mut guard_probe = match crate::swarm_guard::global_guard().acquire_write_probe(&guard_ns) {
        Ok(probe) => probe,
        Err(snap) => {
            return Err(format!(
                "{}: swarm circuit breaker tripped for namespace '{}' (reason={}, cooldown_until={})",
                crate::swarm_guard::CODE_SWARM_GUARD_TRIPPED,
                snap.namespace,
                snap.reason.tag(),
                snap.cooldown_until_secs
            ));
        }
    };
    let mut receipt = handle_store_inner(
        conn,
        db_path,
        params,
        embedder,
        llm,
        vector_index,
        resolved_ttl,
        autonomous_hooks,
        mcp_client,
        federation_forward_url,
        active_keypair,
        atomise,
    )?;
    guard_probe.disarm();
    if let Some(snap) = crate::swarm_guard::global_guard().record_write(&guard_ns, guard_tokens) {
        crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(conn, &snap);
    }
    if federation_forward_url.is_none() {
        crate::storage::connection::synchronous::sqlite_write_durability(conn)
            .and_then(|durability| durability.attach(&mut receipt))
            .map_err(|error| crate::error_text::mcp_foreign_err("attach", error))?;
    }
    Ok(receipt)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn handle_store_inner(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
    embedder: Option<&dyn Embed>,
    llm: Option<&OllamaClient>,
    vector_index: Option<&dyn VectorSearchIndex>,
    resolved_ttl: &crate::config::ResolvedTtl,
    autonomous_hooks: bool,
    mcp_client: Option<&str>,
    federation_forward_url: Option<&str>,
    // Issue #1239 — synthesis Update / Delete verdicts now emit a
    // `supersedes` link new → target via `db::create_link_signed`. The
    // active daemon keypair (when configured) signs the link so the
    // edge lands with `attest_level='self_signed'` — matching the
    // legacy supersede path through `update_with_archive_on_supersede`.
    active_keypair: Option<&crate::identity::keypair::AgentKeypair>,
    // #2983/#2984/#2986 — the LIVE atomisation wiring, threaded from
    // `ToolDispatchCtx::atomise_handler` (rebuilt on every `[llm]`
    // hot-reload, #2172) plus the bounded background worker queue.
    // Replaces the ABOLISHED process-global `AUTO_ATOMISE_DISPATCH`
    // OnceLock, which had zero production callers and therefore made
    // Batman Form-2 atomisation structurally inert product-wide.
    atomise: crate::hooks::pre_store::AtomiseWiring<'_>,
) -> Result<Value, String> {
    // #1885 (critical) — mandatory-hook-presence enforcement gate, consulted
    // BEFORE the store commits (and before any federation forward). Under
    // `[hooks].enforce_mode = enforce` with `pre_store` in `required_events` and
    // NO enabled pre_store hook, this returns the 503 Deny and the write never
    // lands — closing the silent bypass where an empty hook chain's `fire`
    // always Allowed. INERT (returns `Ok`) in the default enforce-off
    // deployment (the gate is not installed), so this is a zero-cost
    // `OnceLock` load on the hot store path. Payload = the raw store arguments,
    // fired only when a pre_store hook IS present (the deny path short-circuits
    // before firing).
    // #2390 (N9) — resolve the namespace the write will ACTUALLY land in through
    // the SAME #1590 ladder `parse_store_params` uses (explicit caller param >
    // operator-configured `[storage].default_namespace` > compiled
    // `DEFAULT_NAMESPACE`). Pre-fix the raw params were passed through verbatim,
    // so a default-namespace store (caller omits `namespace`) carried NO
    // top-level namespace and every namespace-scoped `pre_store` hook was
    // silently skipped — the PreStore half of #2390.
    let store_namespace = params[crate::param_names::NAMESPACE].as_str().map_or_else(
        || {
            crate::config::configured_default_namespace()
                .unwrap_or_else(|| crate::DEFAULT_NAMESPACE.to_string())
        },
        str::to_string,
    );
    crate::governance_gates::consult_pre_event_gate(
        crate::hooks::HookEvent::PreStore,
        vec![store_namespace],
        params.clone(),
    )?;

    // v0.7.0 (issue #318) — when operators have configured a federation
    // forward URL, every MCP write routes through the local HTTP daemon
    // so its `broadcast_store_quorum` fanout runs. Direct-SQLite path
    // below is the legacy single-node behaviour, preserved as default
    // for environments without a sibling `ai-memory serve` process.
    if let Some(url) = federation_forward_url {
        return transport::forward_store_to_http(url, params, mcp_client);
    }

    // #881 — input parse + validation + Memory construction extracted
    // to `super::validation::parse_and_build_memory`. Returns the
    // fully-built Memory plus the resolved `OnConflict`, `agent_id`,
    // and `explicit_scope` ready for the governance gate.
    let (mut mem, on_conflict, agent_id, explicit_scope) =
        validation::parse_and_build_memory(params, mcp_client, resolved_ttl, conn)?;

    // #10830 (`STD2-NHI-P0-1`) — unconditionally scrub caller-supplied
    // `model_family_attest` across ALL MCP store branches (v2, v1, session-
    // sealed, unsigned) before attestation, caps, or persistence.
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.remove(crate::identity::META_KEY_MODEL_FAMILY_ATTEST);
    }

    // #10646 G-03b — non-operator write caps & initial `asserted` corroboration stamp.
    let is_operator = crate::identity::is_admin_agent(&agent_id);
    let _ = crate::corroboration::apply_create_corroboration_policy(
        &mut mem,
        &agent_id,
        is_operator,
        crate::corroboration::active_corroboration_config(),
        resolved_ttl.ttl_for_tier(&crate::models::Tier::Mid),
        &chrono::Utc::now(),
    );

    // v0.7.x Form 6 — substrate-side auto-classify pre_store hook.
    // Consults the namespace `auto_classify_kind` policy (None ⇒ Off).
    // Caller-supplied non-default kind always wins (preserved inside
    // the hook), so this is a no-op when the caller passed an explicit
    // `kind`. The regex pass is allocation-light and runs in tens of
    // microseconds; the optional LLM round-trip is opt-in via the
    // `RegexThenLlm` policy.
    // #880 — `auto_classify_kind` lives on `policy.kind_class` after
    // the governance decomposition.
    //
    // #1579 A1 — resolve the namespace governance policy ONCE for the
    // whole store call. Pre-#1579 this site and the Form-1/Form-2
    // `ns_policy` binding (below, pre-synthesis) each walked the
    // namespace chain independently — two identical
    // `resolve_governance_policy` resolutions per store. The policy
    // cannot change mid-call (single synchronous connection), so the
    // first resolution is authoritative for both consumers. A failed
    // resolution falls back to defaults exactly as both legacy sites
    // did (`None.and_then(..)` ≡ `default().kind_class.auto_classify_kind`,
    // which is `None`).
    // #4043 — a convenience knob only (auto-classify); an unreadable policy
    // leaves it OFF. The authorization gate below re-resolves and REFUSES on
    // a read fault.
    let ns_policy = db::resolve_governance_policy_for_optional_feature(conn, &mem.namespace);
    crate::hooks::pre_store::maybe_auto_classify(&mut mem, ns_policy.kind_class.auto_classify_kind);

    // #626 Layer-3 (C7) — agent-attestation gate on the MCP store path.
    // A remote caller signs the `SignableWrite` envelope
    // (agent_id+namespace+title+kind+created_at+sha256(content)) and
    // presents the detached Ed25519 signature (standard base64) plus the
    // `created_at` it signed. Because the signed surface commits to
    // `created_at` — which the server normally stamps with `now()` — the
    // remote signer must supply the timestamp it used; the server validates
    // it against a bounded freshness window (replay / post-dating guard)
    // and then adopts it verbatim so the verifier re-derives the identical
    // envelope. #1985 — MCP is the operator-as-actor surface, so its
    // compiled default is PERMISSIVE: with no signature the unsigned write
    // lands `claimed` (skips the gate). Only an explicit
    // `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`/`=true` forces the strict
    // reject-unsigned posture on this surface.
    // v1.0.0 crypto-core stage 3 (#1942/#1941) — a presented v2 envelope
    // (`write_v2`) takes precedence over the v1 `signature` path and runs the
    // mandatory §2.3 cert→write→suite chain. Absent → the v1 block below runs
    // byte-for-byte unchanged. A presented-but-invalid/forged v2 is a hard
    // REJECT on every surface (including MCP), regardless of the require flag.
    let presented_v2 =
        crate::identity::attest_v2::parse_presented(params).map_err(|e| e.to_string())?;
    let incoming = if let Some(v2) = presented_v2 {
        crate::storage::attest_v2_write::stamp_v2_sync(conn, &mut mem, &agent_id, &v2)
            .map_err(|e| crate::error_text::mcp_foreign_err("parse_presented", e))?;
        IncomingAttestation::CallerSigned
    } else {
        let presented_sig = params["signature"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(sig_b64) = presented_sig {
            let (sig_bytes, signed_created_at) = crate::identity::attest::prepare_signed_store(
                sig_b64,
                params["created_at"].as_str(),
            )?;
            // Adopt the signed timestamp verbatim so the verifier rebuilds
            // the identical envelope. `created_at` is the only signed time
            // field; `updated_at` stays at the server's persist time.
            mem.created_at = signed_created_at.to_string();
            // #1801→#1954 item 4 — redact to storage form BEFORE the gate
            // verifies (and before EMIT) so the signed bytes equal the
            // persisted bytes; `db::insert` re-redacts idempotently.
            crate::identity::attest::redact_before_sign(&mut mem);
            // #1985 — MCP is the operator-as-actor surface: classify by API
            // surface (Mcp), never transport. The require value is moot on
            // the signed branch (a valid sig attests, a forged one rejects,
            // regardless), but pass Mcp so the wrapper resolves consistently.
            let attest_level = crate::storage::attest_admission::stamp_attestation_sync(
                conn,
                &mut mem,
                &agent_id,
                Some(&sig_bytes),
                crate::identity::attest::WriteSurface::Mcp,
            )
            .map_err(|e| crate::error_text::mcp_foreign_err(SITE_HANDLE_STORE_INNER, e))?;
            // #3419 + #9510 — admit to replay ledger and persist
            // `metadata.write_signature` ONLY when `attest_level == AgentAttested`.
            match crate::storage::attest_admission::finalize_signed_write_sync(
                conn,
                &mut mem,
                &agent_id,
                &sig_bytes,
                attest_level,
            )? {
                crate::identity::attest::AttestedWriteAdmission::Fresh => {}
                crate::identity::attest::AttestedWriteAdmission::Replay => {
                    return Err(crate::identity::attest::ATTESTED_WRITE_REPLAY_REFUSAL.to_string());
                }
            }
            if attest_level == crate::identity::verify::AttestLevel::AgentAttested {
                IncomingAttestation::CallerSigned
            } else {
                IncomingAttestation::Unsigned
            }
        } else if crate::identity::session_signer::covers(&agent_id) {
            prepare_session_sealed_memory(&mut mem);
            IncomingAttestation::SessionSealed
        } else {
            // #10408 — scrub any caller-supplied attestation keys before
            // stamping `claimed` so an unkeyed caller cannot smuggle a forged
            // `metadata.write_signature` into `memories.metadata` or a queued
            // `pending_actions.payload`.
            if let Some(obj) = mem.metadata.as_object_mut() {
                obj.remove(crate::models::field_names::ATTEST_LEVEL);
                obj.remove(crate::models::field_names::WRITE_SIGNATURE);
                obj.remove(crate::identity::META_KEY_MODEL_FAMILY_ATTEST);
            }
            // #3018 — stamp `attest_level` UNCONDITIONALLY on the unsigned
            // path (not only under strict), so the permissive MCP surface
            // lands an explicit `attest_level="claimed"` and an attestation
            // census (`metadata.attest_level='claimed'`) is truthful.
            // `stamp_attestation_sync` resolves the require flag internally:
            // the #1985 surface-scoped default leaves MCP permissive, so an
            // unsigned MCP write lands `claimed`; only an explicit
            // `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`/`=true` forces the
            // strict reject-unsigned posture.
            crate::storage::attest_admission::stamp_attestation_sync(
                conn,
                &mut mem,
                &agent_id,
                None,
                crate::identity::attest::WriteSurface::Mcp,
            )
            .map_err(|e| crate::error_text::mcp_foreign_err(SITE_HANDLE_STORE_INNER, e))?;
            IncomingAttestation::Unsigned
        }
    };

    // #969 — single `to_value(&mem)` shared across the K9 permission
    // gate and the K3 governance gate below. Pre-fix the two scoped
    // blocks each called `to_value(&mem).unwrap_or_default()` against
    // the same (read-only between gates) `mem`. Hoisting saves one
    // clone+serialise per `memory_store` invocation on the hot path.
    let mem_payload = serde_json::to_value(&mem).unwrap_or_default();

    // v0.7.0 K9 — unified permission pipeline. The K9 evaluator
    // composes declarative `[permissions.rules]` matchers + the K3
    // `[permissions].mode` knob + (when wired) hook decisions into
    // a single `Decision`. Deny-first: if a rule denies, we
    // short-circuit before the K3 governance gate ever resolves a
    // policy. Allow falls through to the existing K3 / governance
    // gate so legacy `[governance]` policies continue to work.
    {
        use crate::permissions::{Op, PermissionContext};
        let ctx = PermissionContext {
            op: Op::MemoryStore,
            namespace: mem.namespace.clone(),
            agent_id: agent_id.clone(),
            payload: mem_payload.clone(),
        };
        match crate::hooks::permission_eval::evaluate_permissions(&ctx, &[]) {
            crate::permissions::Decision::Allow | crate::permissions::Decision::Modify(_) => {}
            crate::permissions::Decision::Deny(reason) => {
                return Err(crate::governance::deny_message(
                    "store",
                    crate::governance::DenyGate::PermissionRule,
                    &reason,
                ));
            }
            crate::permissions::Decision::Ask(prompt) => {
                return Ok(json!({
                    "status": "ask",
                    "reason": prompt,
                    "action": "store",
                    "namespace": mem.namespace,
                }));
            }
        }
    }

    // Task 1.9: governance enforcement (store-side).
    {
        use crate::models::{GovernanceDecision, GovernedAction};
        // v0.9.0 G10.1 (#1827) — edge-parse the optional `capability`
        // param ONCE; inert (`None`, zero audit bytes) unless
        // `[capabilities].enabled`.
        let capability = crate::governance::capability::parse_presented_token(
            params[param_names::CAPABILITY].as_str(),
            &agent_id,
        )
        .map_err(|rej| crate::governance::capability::edge_reject_message(&rej))?;
        // #2356 (W1A6-03) — `pre_governance_decision` mandatory-hook-presence
        // consult BEFORE the governance decision dispatches.
        crate::governance_gates::consult_pre_governance_decision_gate(
            &mem.namespace,
            "store",
            &agent_id,
            None,
        )?;
        let mut pending_seal_refusal: Option<String> = None;
        let decision = if matches!(incoming, IncomingAttestation::SessionSealed) {
            crate::storage::in_write_txn(conn, || {
                let decision = db::enforce_governance(
                    conn,
                    GovernedAction::Store,
                    &mem.namespace,
                    &agent_id,
                    None,
                    None,
                    &mem_payload,
                    capability.as_ref(),
                )?;
                if let GovernanceDecision::Pending(ref pending_id) = decision {
                    // #9953 F2 / #10408 — a keyed stdio session queuing a
                    // governed `Pending` store must seal the queued payload
                    // while the session key is held (a later CLI/HTTP approver
                    // has no access to the requester's signing key), strictly
                    // inside the same `in_write_txn` as the `pending_actions`
                    // insert so any signing, validation, or SQL failure rolls
                    // back both `attested_write_ledger` and `pending_actions`
                    // atomically. `Allow` and `Deny` never seal here.
                    use crate::identity::session_signer::{SEAL_REFUSAL_PREFIX, SealOutcome};
                    match crate::storage::session_signer::seal_sync(conn, &mut mem, &agent_id) {
                        SealOutcome::Signed => {}
                        SealOutcome::UnsignedOtherAgent => {
                            anyhow::bail!(
                                pending_seal_refusal
                                    .insert(SEAL_REFUSAL_PREFIX.to_string())
                                    .clone()
                            );
                        }
                        SealOutcome::Refused(reason) => {
                            anyhow::bail!(pending_seal_refusal.insert(reason).clone());
                        }
                    }
                    if let Err(e) = crate::validate::validate_metadata(&mem.metadata) {
                        anyhow::bail!(pending_seal_refusal.insert(e.to_string()).clone());
                    }
                    let signed_payload = serde_json::to_value(&mem)?;
                    crate::storage::escalation_deferral::update_pending_action_payload(
                        conn,
                        pending_id,
                        &signed_payload,
                    )?;
                }
                Ok(decision)
            })
        } else {
            db::enforce_governance(
                conn,
                GovernedAction::Store,
                &mem.namespace,
                &agent_id,
                None,
                None,
                &mem_payload,
                capability.as_ref(),
            )
        };
        let decision = match decision {
            Ok(d) => d,
            Err(e) => {
                if let Some(reason) = pending_seal_refusal {
                    return Err(reason);
                }
                return Err(crate::error_text::mcp_foreign_err(
                    crate::error_text::site::ENFORCE_GOVERNANCE,
                    e,
                ));
            }
        };
        match decision {
            GovernanceDecision::Allow => {}
            GovernanceDecision::Deny(refusal) => {
                return Err(crate::governance::deny_message(
                    "store",
                    crate::governance::DenyGate::Governance,
                    &refusal.reason,
                ));
            }
            GovernanceDecision::Pending(pending_id) => {
                // v0.7.0 K4 — surface the new pending row through the
                // subscription dispatcher so K10's Approval API sees a
                // uniform stream of `approval_requested` events
                // regardless of which transport (MCP / HTTP) created
                // the row. Best-effort, fire-and-forget: a dispatch
                // failure must not roll back the pending row.
                crate::subscriptions::dispatch_approval_requested(conn, &pending_id, db_path);
                return Ok(json!({
                    "status": "pending",
                    "pending_id": pending_id,
                    "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
                    "action": "store",
                    "namespace": mem.namespace,
                }));
            }
        }
    }

    // True dedup: check for exact title+namespace match (#97).
    //
    // v0.6.3.1 P2 (G6) — only the Merge policy enters the dedup-then-update
    // branch. `Error` mode already short-circuited above; `Version` mode
    // already rewrote the title to a free suffix so an exact dup cannot
    // exist. The candidate pool feeds both the Form 1 synthesis curator
    // (`run_synthesis_pass`) and the wire-side `potential_contradictions`
    // echo. #1337 — the synthesis curator path uses
    // `find_synthesis_candidates` (Stage-1 FTS5 recall only) so the LLM
    // sees legitimately-similar memories whose titles share only one
    // strong content token (e.g. `"kubernetes deployment notes"` vs
    // `"kubernetes rolling deploy strategy"`, Jaccard 1/6 ≈ 0.167). The
    // wire-output `contradiction_ids` then applies the #1320 Jaccard
    // floor below to keep stopword-only overlaps off the wire.
    let existing =
        db::find_synthesis_candidates(conn, &mem.title, &mem.namespace).unwrap_or_default();

    // #3173 (authz / data-integrity) — OWNERSHIP GATE on the synthesis merge
    // plane.
    //
    // `db::find_synthesis_candidates` is NAMESPACE-scoped only
    // (`storage::find_similar_title_candidates(conn, title, namespace, 20)` —
    // no owner predicate), and every mutate site downstream of it runs on a
    // bare `rusqlite::Connection` with NONE of the #1786
    // `visibility::caller_owns_for_mutation` gates the explicit
    // `memory_update` / `memory_delete` / `memory_promote` MCP handlers apply.
    // Under `AI_MEMORY_AGENT_ID` multi-tenancy in a shared namespace, an
    // autonomous LLM synthesis verdict (`update` / `delete`) — or the
    // exact-dup merge detour below — could therefore overwrite or HARD-DELETE
    // a row owned by a DIFFERENT agent, silently, with the caller's identity
    // never checked against the victim row.
    //
    // Two layers, mirroring `mcp::tools::delete`:
    //   1. Filter the candidate pool to rows the caller may mutate BEFORE the
    //      curator ever sees them. That is also a confidentiality fix — the
    //      pre-#3173 prompt inlined another agent's title + content.
    //   2. Re-check ownership at EVERY mutate site (`synthesis::…`) and REFUSE
    //      — never silently skip — when a verdict names a row the caller does
    //      not own.
    //
    // Keyed on the ENFORCED-read caller (`resolve_read_visibility_caller`,
    // env-only) so it fires ONLY when `AI_MEMORY_AGENT_ID` is set, leaving the
    // single-operator trust-all default byte-unchanged (#1468/#1720 B1).
    let mutation_caller = crate::identity::resolve_read_visibility_caller();
    let synthesis_candidates: std::borrow::Cow<'_, [crate::models::Memory]> =
        match mutation_caller.as_deref() {
            None => std::borrow::Cow::Borrowed(existing.as_slice()),
            Some(caller) => {
                let kept: Vec<crate::models::Memory> = existing
                    .iter()
                    .filter(|c| synthesis::caller_may_mutate(c, caller))
                    .cloned()
                    .collect();
                if kept.len() != existing.len() {
                    tracing::warn!(
                        target: "synthesis",
                        namespace = %mem.namespace,
                        caller = %caller,
                        withheld = existing.len() - kept.len(),
                        "synthesis.candidates_withheld_not_owned",
                    );
                }
                std::borrow::Cow::Owned(kept)
            }
        };

    // v0.7.x Form 1 (#754) — the namespace policy was resolved ONCE
    // at the auto-classify hook above (#1579 A1); the synthesis path
    // (Form 1) and the synchronous-atomise mode (Form 2) consume that
    // same `ns_policy` binding.

    // v0.7.x Form 1 — single batch action-emitting synthesis call
    // BEFORE the SQL write. Gated on: autonomous_hooks + LLM wired +
    // content meets threshold + namespace not internal + the namespace
    // policy has NOT opted in to the legacy per-pair classifier.
    //
    // On success the synthesis verdict drives the per-candidate
    // {add, update, delete, no_op} branch. `update` SKIPs the new-row
    // insert (the merge subsumed the incoming fact). `delete` removes
    // the candidate then proceeds with the standard insert. `add` /
    // `no_op` are pass-throughs to the existing path.
    //
    // v0.7.0 Cluster-B (issue #767):
    //
    // * SEC-1 — every delete verdict is re-checked against K9
    //   `MemoryDelete` BEFORE the row is touched. K9-denied candidates
    //   are dropped from the delete list, never silently applied.
    // * SEC-1 — the per-batch delete count is capped at the namespace's
    //   `synthesis_max_deletes_per_call` (default 1). Over-cap
    //   batches refuse with `synthesis.refused_unbounded_delete`.
    // * COR-5 — every `update` verdict is honoured (not just the
    //   first). A WARN logs when >1 update verbs appear; the
    //   per-batch tally feeds telemetry.
    // * COR-6 — failure surfaces in the response envelope as
    //   `synthesis_failed: true` + reason. The `synthesis_failure_mode`
    //   namespace policy controls whether failure falls through to the
    //   legacy path (default, backward-compatible) or refuses the
    //   write outright.
    // * PERF-7 — per-candidate content is truncated to the namespace's
    //   `synthesis_max_candidate_chars` (default 1500) before being
    //   inlined into the LLM prompt.
    // #881 — Form 1 synthesis pass extracted to `super::synthesis`.
    // Returns the per-candidate update/delete queue + the counts the
    // response envelope echoes back. SEC-1 / COR-5 / COR-6 contracts
    // are encapsulated inside the helper.
    // Issue #1240 — synthesis-pass cycle-depth guard. Acquire the
    // per-thread depth guard BEFORE invoking `run_synthesis_pass`; if
    // the post-increment depth exceeds `MAX_SYNTHESIS_DEPTH` we refuse
    // with `SYNTHESIS_DEPTH_EXCEEDED`. The guard is held across the
    // synthesis-pass body so any post-store hooks that chain-fire a
    // nested `memory_store` observe the higher depth and either stay
    // within budget or refuse on entry.
    //
    // The guard is bound to `_synthesis_depth_guard` even when the
    // pass is skipped so an `_` binding doesn't accidentally drop the
    // guard early on the eligible branch (Rust drops `let _ = ...`
    // bindings at the end of the statement, but
    // `let _name = ...` retains the binding for the rest of the
    // function — we want the latter).
    let (_synthesis_depth, _synthesis_depth_guard) = crate::synthesis::enter_synthesis_pass();
    let synthesis_outcome = if synthesis::synthesis_eligible(
        autonomous_hooks,
        llm.is_some(),
        mem.content.len(),
        &mem.namespace,
        &ns_policy,
    ) {
        if _synthesis_depth > crate::synthesis::MAX_SYNTHESIS_DEPTH {
            tracing::warn!(
                target: "synthesis",
                namespace = %mem.namespace,
                attempted = _synthesis_depth,
                cap = crate::synthesis::MAX_SYNTHESIS_DEPTH,
                "synthesis.depth_exceeded",
            );
            return Err(format!(
                "SYNTHESIS_DEPTH_EXCEEDED: synthesis depth {} would exceed compiled \
                 max_synthesis_depth {} (namespace='{}')",
                _synthesis_depth,
                crate::synthesis::MAX_SYNTHESIS_DEPTH,
                mem.namespace,
            ));
        }
        let llm_client = llm.expect("synthesis_eligible guarantees llm.is_some()");
        // #3173 — the curator sees ONLY the caller-mutable pool.
        synthesis::run_synthesis_pass(
            llm_client,
            &mem,
            &agent_id,
            &synthesis_candidates,
            &ns_policy,
        )?
    } else {
        synthesis::SynthesisOutcome::empty()
    };

    // v0.7.x Form 1 — verdict honouring: when the synthesiser elected
    // to UPDATE existing candidates, apply each merge in place.
    //
    // v0.7.0 Cluster-B (COR-5) — HONOUR ALL updates. The first update
    // we apply is the "primary" — the one that subsumes the incoming
    // fact and skips the new-row insert (the response carries that
    // candidate's id back to the caller). Subsequent updates are still
    // applied so the curator's merges actually land in the substrate
    // instead of being silently dropped. A WARN log fired upstream
    // recorded the multi-update case.
    // #881 — verdict honouring extracted to `super::synthesis`. When
    // the synthesiser elected an UPDATE, the helper applies every
    // queued merge + delete and returns the echo response (the new
    // row insert is then skipped — the merge subsumed the incoming
    // fact).
    // #2121/#2122 funnel audit — TRACT covenant clause-1 gate on the
    // synthesis UPDATE detour. When the synthesiser elects an Update, the
    // incoming CALLER content is merged into an existing row via
    // `db::update` and the handler returns BEFORE the gated `db::insert`
    // below — so a why_trace-less tenant `memory_store` whose content drew
    // an Update verdict escaped enforcement entirely (and the #2122
    // substrate-stamped provenance row would persist the caller-derived
    // merge). Consult the same gate the insert tail enforces so a
    // `memory_store` without why_trace is refused under
    // AI_MEMORY_REQUIRE_WHY_TRACE=1 REGARDLESS of which verdict its
    // content draws. Advisory default (env unset) is unchanged: the gate
    // only WARNs and the detour proceeds.
    if !synthesis_outcome.updates.is_empty() {
        crate::storage::consult_why_trace_gate(&mem).map_err(|e| e.to_string())?;
    }
    if let Some(resp) = synthesis::apply_synthesis_updates_and_deletes(
        conn,
        &mem,
        &synthesis_candidates,
        embedder,
        vector_index,
        &synthesis_outcome,
        active_keypair,
        // #3173 — re-checked at every `db::update` / `db::delete` inside.
        mutation_caller.as_deref(),
        // #10011 — every merged candidate is re-sealed inside the merge txn.
        incoming,
        &agent_id,
    )? {
        return Ok(resp);
    }
    // When no update fired, capture the list of to-be-deleted
    // candidate ids. Per issue #1239, we delete them AFTER the
    // standard insert below + link emit so the supersedes link from
    // the new memory → each deleted candidate has both endpoints
    // alive at FK-check time. When the synthesis verdict carried no
    // deletes, this is a zero-cost empty list.
    let pending_synthesis_delete_targets =
        synthesis::pending_synthesis_delete_targets(&synthesis_outcome);
    // #3173 — vet the deferred delete queue BEFORE the standard insert, so an
    // ownership violation REFUSES the whole store call instead of hard-deleting
    // another agent's row after the new row has already landed. The queue is
    // drawn from the already-filtered pool, so this is the structural backstop
    // (the mutate-site re-check inside
    // `apply_pending_synthesis_deletes_with_links` is the last one).
    synthesis::assert_caller_may_mutate_all(
        &synthesis_candidates,
        mutation_caller.as_deref(),
        &pending_synthesis_delete_targets,
    )?;

    // #9953 F1 / #10011 — under `OnConflict::Merge`, resolve an existing
    // `(title, namespace)` row via exact SQL lookup (`find_by_title_namespace`
    // + `db::get`) rather than searching the 5-row FTS5 synthesis pool
    // (`existing`), which misses FTS5-empty/punctuated titles (e.g. `"AND"`,
    // `"---"`, `"foo:bar"`) and titles outranked past the top-5 BM25 cap.
    // `mutation_caller` enforces `#3696` visibility parity: a hidden occupant
    // is never named here and is refused unnamed by the insert funnel below.
    let exact_dup = if matches!(on_conflict, OnConflict::Merge) {
        match db::find_by_title_namespace(
            conn,
            &mem.title,
            &mem.namespace,
            mutation_caller.as_deref(),
        )
        .map_err(|e| crate::error_text::mcp_foreign_err(SITE_HANDLE_STORE_INNER, e))?
        {
            Some(id) => db::get(conn, &id)
                .map_err(|e| crate::error_text::mcp_foreign_err(SITE_HANDLE_STORE_INNER, e))?,
            None => None,
        }
    } else {
        None
    };
    if let Some(ref dup) = exact_dup {
        return apply_exact_dup_merge(
            conn,
            &mem,
            dup,
            &agent_id,
            mutation_caller.as_deref(),
            incoming,
            embedder,
            vector_index,
        )
        .map_err(|err| err.0);
    }

    // v0.7.0 (issue #519) — proactive contradiction detection. When
    // an embedder is wired AND the caller did NOT pass `force=true`,
    // scan the top-K most similar live memories in the namespace and
    // refuse the write if any near-duplicate (≥ 0.95 cosine) has a
    // differing content body (deterministic substrate-layer
    // contradiction signal — see `db::proactive_conflict_check`).
    //
    // Bypass with `force=true` for callers that explicitly want the
    // conflicting fact to land alongside the existing one (e.g. a
    // curator pass that intends to revise an earlier claim).
    let force_write = params["force"].as_bool().unwrap_or(false);
    // #1579 A1 — the conflict check and the post-insert source-embed
    // (below) need the embedding of the IDENTICAL
    // `embedding_document(title, content)` text. Pre-#1579 each site
    // called `emb.embed` independently — two model forward passes (or
    // two remote round-trips) per store, ~2× the semantic/smart-tier
    // store latency. Compute once here and thread the vector through
    // to `store_source_embedding`.
    let mut source_embedding: Option<Vec<f32>> = None;
    if !force_write && let Some(emb) = embedder {
        let text = crate::embeddings::embedding_document(&mem.title, &mem.content);
        if let Ok(query_embedding) = emb.embed(&text) {
            // #1579 A5 — HNSW-routed candidate pool (O(log N)) with a
            // bounded-scan fallback; see
            // `db::proactive_conflict_check_with_index`.
            if let Ok(Some(conflict)) = db::proactive_conflict_check_with_index(
                conn,
                &mem,
                &query_embedding,
                vector_index,
                // #3712 — as the ENFORCED-read caller (the MCP read lanes'
                // own viewer): an invisible near-duplicate never refuses
                // the write nor is named in the refusal.
                crate::identity::resolve_read_visibility_caller().as_deref(),
            ) {
                tracing::info!(
                    target: "memory_store",
                    namespace = %mem.namespace,
                    existing_id = %conflict.existing_id,
                    similarity = conflict.similarity,
                    reason = conflict.reason,
                    "memory_store refused by proactive conflict detection (#519); \
                     pass force=true to override",
                );
                return Err(format!(
                    "CONFLICT: memory near-duplicates an existing memory in namespace \
                     '{}' (existing id: {}, title: '{}', similarity: {:.3}, reason: {}). \
                     Pass force=true to insert anyway.",
                    mem.namespace,
                    conflict.existing_id,
                    conflict.existing_title,
                    conflict.similarity,
                    conflict.reason,
                ));
            }
            source_embedding = Some(query_embedding);
        }
    }

    // v0.7 K8 — per-agent quota gate. Pre-write check; on exceeded
    // limit returns a `QUOTA_EXCEEDED` diagnostic naming the limit
    // hit. Bytes counted = (title + content + serialized metadata)
    // to match the post-write `record_op` accounting below.
    let payload_bytes = i64::try_from(
        mem.title.len()
            + mem.content.len()
            + serde_json::to_string(&mem.metadata)
                .map(|s| s.len())
                .unwrap_or(0),
    )
    .unwrap_or(i64::MAX);
    // H12 (#628 blocker): combine the quota check + counter
    // increment in a single atomic transaction so concurrent writers
    // cannot each pass the check and then both bump the counter past
    // the cap.
    // v0.7.0 #1156 — charge against the per-namespace accounting row
    // (the v50 PK extension). Per-namespace allotments hold even when
    // a single agent writes across many namespaces.
    if let Err(e) = crate::storage::quotas_sqlite::check_and_record(
        conn,
        &agent_id,
        &mem.namespace,
        crate::quotas::QuotaOp::Memory {
            bytes: payload_bytes,
        },
    ) {
        if matches!(incoming, IncomingAttestation::SessionSealed)
            && matches!(
                &e,
                crate::quotas::QuotaCheckError::Sql(sql_err)
                    if format!("{sql_err:#}")
                        .contains(crate::storage::row_attest::sqlite::REFUSE_KEY_MISMATCH)
            )
        {
            return Err(format!(
                "{}: bound session key mismatch or revoked",
                crate::identity::session_signer::SEAL_REFUSAL_PREFIX
            ));
        }
        return Err(crate::error_text::mcp_foreign_err(
            SITE_HANDLE_STORE_INNER,
            e,
        ));
    }

    // #2878 — under `on_conflict=error` the write must be ATOMICALLY
    // fail-closed: a concurrent writer racing into `(title, namespace)`
    // BETWEEN validation.rs's up-front existence probe (`OnConflict::Error`)
    // and this write can no longer silently upsert-overwrite the first
    // writer's durable content (the North-Star lost-update #2771 closed on the
    // HTTP create funnel, closed here on the flagship MCP store surface — MCP
    // stdio is sqlite-only per #1675, so `db::insert_no_overwrite` is the
    // path). `merge`/`version` keep the legacy `db::insert` upsert (merge =
    // opt-in upsert; version already suffixed the title to a free slot above).
    // #3696 — the write's admission runs as the ENFORCED-read caller (the
    // same viewer every MCP read lane resolves), so a `(title, namespace)`
    // holder this caller cannot read is refused typed and unnamed.
    let store_viewer = crate::identity::resolve_read_visibility_caller();
    // #9953 F1 / #10011 / #10408 — a signed write (`SessionSealed` or
    // `CallerSigned`) MUST NEVER fall through to `INSERT_UPSERT_SQL`'s
    // `DO UPDATE` arm, which retains the existing row's `created_at` while
    // pasting the new row's `write_signature` (producing an `agent_attested`
    // row whose signature verifies as `Forged`). Run `seal_sync` (or fallback
    // merge `reseal_merged_row`), post-seal metadata validation, and
    // `insert_no_overwrite_as` inside ONE `in_write_txn` so any post-seal
    // refusal/failure rolls back the replay-ledger admission atomically, and
    // any concurrent `(title, namespace)` race surfaces a typed `ConflictError`
    // that routes through `apply_exact_dup_merge` (`#3173` owner gate +
    // `#10011` re-seal).
    let signed_incoming = incoming != IncomingAttestation::Unsigned;
    let mut seal_refusal: Option<String> = None;
    let insert_result = crate::storage::in_write_txn(conn, || {
        // Under `on_conflict=merge` for a signed write, an existing `(title,
        // namespace)` holder may have been missed by the 5-row FTS5 `exact_dup`
        // probe (or raced in). Re-check under the write lock so we update +
        // `reseal_merged_row` over the surviving row's real `created_at`
        // instead of signing a fresh `mem.created_at` and letting SQLite's
        // `ON CONFLICT DO UPDATE` keep the old `created_at`.
        if matches!(on_conflict, OnConflict::Merge)
            && signed_incoming
            && let Some(existing_id) = db::find_by_title_namespace(
                conn,
                &mem.title,
                &mem.namespace,
                store_viewer.as_deref(),
            )?
            && let Some(dup) = db::get(conn, &existing_id)?
        {
            if let Some(caller) = mutation_caller.as_deref()
                && !synthesis::caller_may_mutate(&dup, caller)
            {
                synthesis::audit_mutation_refusal(crate::audit::AuditAction::Update, &dup, caller);
                anyhow::bail!(
                    seal_refusal
                        .insert(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.to_string())
                        .clone()
                );
            }
            crate::storage::consult_why_trace_gate(&mem)?;
            let preserved_metadata =
                crate::identity::preserve_provenance_keys_for_merge(&dup.metadata, &mem.metadata);
            let _ = db::update(
                conn,
                &dup.id,
                None,
                Some(mem.content.as_str()),
                Some(&mem.tier),
                None,
                Some(&mem.tags),
                Some(mem.priority),
                Some(mem.confidence),
                None,
                Some(&preserved_metadata),
            )?;
            if let Err(reason) = incoming.reseal_merged_row(conn, &dup.id, &agent_id) {
                anyhow::bail!(seal_refusal.insert(reason).clone());
            }
            return Ok(dup.id);
        }
        if matches!(incoming, IncomingAttestation::SessionSealed) {
            use crate::identity::session_signer::{SEAL_REFUSAL_PREFIX, SealOutcome};
            // The unsigned gate was skipped because the signer covers this
            // agent, so anything other than `Signed` refuses (fail closed).
            match crate::storage::session_signer::seal_sync(conn, &mut mem, &agent_id) {
                SealOutcome::Signed => {}
                SealOutcome::UnsignedOtherAgent => {
                    anyhow::bail!(seal_refusal.insert(SEAL_REFUSAL_PREFIX.to_string()).clone());
                }
                SealOutcome::Refused(reason) => {
                    anyhow::bail!(seal_refusal.insert(reason).clone());
                }
            }
            if let Err(e) = crate::validate::validate_metadata(&mem.metadata) {
                anyhow::bail!(seal_refusal.insert(e.to_string()).clone());
            }
        } else if matches!(incoming, IncomingAttestation::CallerSigned)
            && let Err(e) = crate::validate::validate_metadata(&mem.metadata)
        {
            anyhow::bail!(seal_refusal.insert(e.to_string()).clone());
        }
        if matches!(on_conflict, OnConflict::Error) || signed_incoming {
            db::insert_no_overwrite_as(conn, &mem, store_viewer.as_deref())
        } else {
            db::insert_as(conn, &mem, store_viewer.as_deref())
        }
    });
    let actual_id = match insert_result {
        Ok(id) => id,
        Err(e) => {
            // Insert failed AFTER we committed quota — refund so the
            // counter reflects only successful stores. Refund lands on
            // the same `(agent_id, namespace)` row the check_and_record
            // above incremented (v50, #1156). A fail-closed conflict never
            // landed a row, so the charge is refunded exactly as any other
            // write failure.
            if let Err(re) = crate::quotas::refund_op(
                conn,
                &agent_id,
                &mem.namespace,
                crate::quotas::QuotaOp::Memory {
                    bytes: payload_bytes,
                },
            ) {
                crate::quotas::log_refund_op_failed(&agent_id, &re);
            }
            if let Some(reason) = seal_refusal {
                return Err(reason);
            }
            // #2878 — the fail-closed `db::insert_no_overwrite` refused a
            // `(title, namespace)` collision that raced past validation.rs's
            // `OnConflict::Error` probe (or raced the #9953 F1 exact-dup SQL
            // probe on a signed `OnConflict::Merge`). For a signed merge with
            // a visible racing occupant, route atomically through
            // `apply_exact_dup_merge` (`#3173` owner gate + `#10011` re-seal).
            // Hidden occupants (`existing_id.is_empty()`) and `Error`/`Version`
            // collisions surface the typed `CONFLICT:` string unchanged.
            if let Some(conflict) = e.downcast_ref::<crate::storage::ConflictError>() {
                if matches!(on_conflict, OnConflict::Merge)
                    && signed_incoming
                    && !conflict.existing_id.is_empty()
                    && let Some(dup) = db::get(conn, &conflict.existing_id).map_err(|ge| {
                        crate::error_text::mcp_foreign_err(SITE_HANDLE_STORE_INNER, ge)
                    })?
                {
                    return apply_exact_dup_merge(
                        conn,
                        &mem,
                        &dup,
                        &agent_id,
                        mutation_caller.as_deref(),
                        incoming,
                        embedder,
                        vector_index,
                    )
                    .map_err(|err| err.0);
                }
                return Err(validation::conflict_error_message(
                    &conflict.title,
                    &conflict.namespace,
                    &conflict.existing_id,
                ));
            }
            // v0.7.0 L1-6 Deliverable E — surface the substrate
            // governance pre-write hook's refusal with a clearly-
            // identifiable wire prefix so MCP clients can distinguish
            // a policy refusal from a database error. The
            // `GOVERNANCE_REFUSED:` prefix mirrors the HTTP layer's
            // `code` field; the operator-authored reason follows
            // verbatim. Refusals on the MCP path are NOT logged at
            // ERROR (it's the documented policy outcome, not a fault).
            if let Some(refusal) = e.downcast_ref::<crate::storage::GovernanceRefusal>() {
                tracing::info!(
                    "mcp store refused by substrate governance: {}",
                    refusal.reason
                );
                return Err(format!("GOVERNANCE_REFUSED: {}", refusal.reason));
            }
            return Err(crate::error_text::mcp_foreign_err(
                SITE_HANDLE_STORE_INNER,
                e,
            ));
        }
    };

    // Issue #1239 — synthesis Delete + reinsert path: now that the
    // new memory has been inserted, emit a `supersedes` link from it
    // to each Delete-verdict candidate BEFORE deleting the candidate
    // (the FK gate requires both endpoints alive at link-insert
    // time). Best-effort: per-candidate failures warn-log and the
    // standard insert is not rolled back.
    synthesis::apply_pending_synthesis_deletes_with_links(
        conn,
        &actual_id,
        &pending_synthesis_delete_targets,
        active_keypair,
        // #3173 — last-resort mutate-site re-check (the refusing gate ran
        // before the insert above).
        &synthesis_candidates,
        mutation_caller.as_deref(),
    );

    // PR-5 (issue #487): security audit trail. No-op when disabled.
    crate::audit::emit(crate::audit::EventBuilder::new(
        crate::audit::AuditAction::Store,
        crate::audit::actor(
            agent_id.clone(),
            mcp_client.map_or(crate::audit::synthesis_sources::HOST_FALLBACK, |_| {
                crate::audit::synthesis_sources::MCP_CLIENT_INFO
            }),
            explicit_scope.clone(),
        ),
        crate::audit::target_memory(
            actual_id.clone(),
            mem.namespace.clone(),
            Some(mem.title.clone()),
            Some(mem.tier.to_string()),
            explicit_scope.clone(),
        ),
    ));

    // Exclude self-ID from contradictions (both proposed and actual, since upsert may reuse existing ID)
    //
    // #1320 wire-output discipline: re-fetch the Stage-1+Stage-2
    // filtered pool via `find_contradictions` so the wire
    // `potential_contradictions` echo applies the Jaccard floor on
    // stopword-stripped title tokens (rejects pure-stopword overlaps
    // that would otherwise leak through the broader synthesis pool
    // used above for the curator). On storage error the wire field is
    // omitted rather than silently echoing the un-filtered pool — the
    // synthesis path's verdicts still applied; only the wire-side
    // contradictions hint is suppressed.
    // #3712 — as the ENFORCED-read caller: a row this caller cannot read is
    // never named in `potential_contradictions`.
    let filtered_contradictions = db::find_contradictions(
        conn,
        &mem.title,
        &mem.namespace,
        crate::identity::resolve_read_visibility_caller().as_deref(),
    )
    .unwrap_or_default();
    let contradiction_ids: Vec<String> = filtered_contradictions
        .iter()
        .filter(|c| c.id != mem.id && c.id != actual_id)
        .map(|c| c.id.clone())
        .collect();

    // v0.7.x Form 2 (#755) — resolve atomisation execution mode. When
    // policy is `Synchronous`, SKIP source embedding (atoms get their
    // own embed-on-insert path); the synchronous atomise pass runs
    // BELOW after the post-store autonomy hooks. `Deferred` (legacy
    // WT-1-D) and `Off` modes keep the source-embed step.
    let atomise_mode = ns_policy.effective_auto_atomise_mode();
    // #2985 (index-fidelity mitigation) — the skip is conditioned on a
    // curator ACTUALLY being available, not merely on the configured
    // mode. Pre-#2983 a `synchronous` namespace on a curator-less daemon
    // skipped the parent embed and then atomised NOTHING, leaving the
    // row permanently absent from the vector index with no MCP-stdio
    // backfill sweep to heal it. Skipping only when the decompose will
    // really run preserves Batman's "decompose THEN embed" exactly where
    // it is structurally achievable and degrades to a normal embed
    // everywhere else — fewer atoms, never a silently un-indexed row.
    // #881 — embed pipeline extracted to `super::embed`.
    if !(atomise.has_curator()
        && embed::skip_source_embed_for_synchronous_atomise(atomise_mode, mem.content.len()))
        && let Some(emb) = embedder
    {
        // #1579 A1 — `source_embedding` is the vector the proactive
        // conflict check computed for the same document text; `Some`
        // skips the duplicate embed inside the helper.
        embed::store_source_embedding(conn, emb, &mem, &actual_id, vector_index, source_embedding);
    }

    // v0.6.0.0 post-store autonomy hooks. When enabled via
    // `AI_MEMORY_AUTONOMOUS_HOOKS=1` or `autonomous_hooks = true` in
    // config.toml AND an LLM is wired AND the content is long enough
    // to be meaningfully taggable, fire `auto_tag` + `detect_contradiction`
    // synchronously and persist the results into the memory's metadata.
    // Best-effort: an LLM error does not fail the store; it is reported as
    // `autonomy_hook_degraded` on the response (#9213). Skipped for internal/system namespaces to avoid feedback loops.
    //
    // #881 — extracted to `super::legacy_classifier`.
    let hooks_skipped_reason = legacy_classifier::autonomy_skip_reason(
        autonomous_hooks,
        llm.is_some(),
        mem.content.len(),
        &mem.namespace,
    );
    let autonomy_outcome = if hooks_skipped_reason.is_none()
        && let Some(llm_client) = llm
    {
        // #9213 Z-6 — the same ENFORCED-read caller as #3712 above: a
        // degraded contradiction entry names only a candidate it can read.
        legacy_classifier::maybe_run_autonomy_hooks(
            conn,
            llm_client,
            &mem,
            &actual_id,
            &existing,
            &ns_policy,
            crate::identity::resolve_read_visibility_caller().as_deref(),
        )
    } else {
        legacy_classifier::AutonomyHookOutcome {
            auto_tags: Vec::new(),
            confirmed_contradictions: Vec::new(),
            degraded: Vec::new(),
        }
    };

    // v0.6.0.0: fire webhook subscribers on successful store. Best-effort
    // fire-and-forget — each subscriber gets its own OS thread; the
    // response here does not wait on any webhook dispatch.
    // #3403 — through the shared write-event funnel, so this surface and
    // the CLI twin cannot drift on the event name or the envelope shape.
    crate::write_events::store(conn, db_path, &actual_id, &mem.namespace, Some(&agent_id));

    // v0.7.0 WT-1-D — auto-atomisation pre_store substrate hook. The
    // call resolves the namespace policy, token-counts the body, and
    // spawns a detached worker thread when the threshold is exceeded.
    // NEVER blocks the response on the `Deferred` path.
    //
    // v0.7.x Form 2 (#755) — the `Synchronous` mode runs the atomiser
    // INSIDE this handler so atoms surface in recall before the
    // response returns. Source embedding was skipped above; the
    // atomiser archives the parent with `atomised_into > 0` BEFORE
    // the response returns.
    //
    // Refused-store path: this hook is unreachable on a Deny because
    // the governance gate above already short-circuited via Err(...)
    // before we reached `db::insert`. The store-side governance refusal
    // ensures a denied write never feeds the curator.
    //
    // #2987 — ONE funnel returns the honest disposition for EVERY mode
    // (including `off`), so the envelope can never again pair a mode
    // label with an outcome that contradicts it.
    //
    // Cluster-F PERF-10 — the in-flight Memory is passed by reference
    // along with the resolved `actual_id` (which may differ from
    // `mem.id` under merge-mode upserts). No multi-KB content clone.
    let atomise_disposition = crate::hooks::pre_store::run_auto_atomise(
        conn,
        db_path,
        &mem,
        &actual_id,
        &agent_id,
        atomise_mode,
        // #1579 A1 — the policy resolved ONCE at the top of this handler.
        &ns_policy,
        atomise,
    );

    // #196: echo the resolved agent_id
    //
    // #1592 — `db::insert`'s ON CONFLICT (title, namespace) arm can
    // upsert into an EXISTING row whose tier is monotonic (keeps max),
    // so echo the post-write row's tier rather than the requested one.
    // Fallback to the request values when the row is no longer
    // readable (e.g. the synchronous atomise pass archived it above).
    // #3496 → Unit 1: eager request-value default, see the dedup echo above.
    let requested_tier = mem.tier.clone();
    let echo_tier = db::get(conn, &actual_id)
        .ok()
        .flatten()
        .map_or(requested_tier, |post| post.tier);
    let mut response = json!({
        "id": actual_id,
        "tier": echo_tier,
        "title": mem.title,
        "namespace": mem.namespace,
        "agent_id": agent_id,
    });
    if !contradiction_ids.is_empty() {
        response["potential_contradictions"] = json!(contradiction_ids);
    }
    // #881 — autonomy-hook echo extracted to `super::legacy_classifier`.
    legacy_classifier::merge_autonomy_outcome_into_response(&mut response, &autonomy_outcome);
    if let Some(reason) = hooks_skipped_reason
        && autonomous_hooks
    {
        response["autonomy_hook_skipped"] = json!(reason);
    }
    if let Some(counts) = &synthesis_outcome.counts {
        response["synthesis_decisions"] = counts.to_json();
    }
    if let Some(reason) = &synthesis_outcome.failed_reason {
        // v0.7.0 Cluster-B (COR-6) — surface curator failure to the
        // caller. The namespace policy chose to fall through, but the
        // caller still observes that the new write did not benefit
        // from the synthesis pass.
        response["synthesis_failed"] = json!(true);
        response["synthesis_failed_reason"] = json!(reason);
    }
    // #2987 — `atomise_mode` is the mode that ACTUALLY RAN, emitted on
    // EVERY branch; `atomise_mode_configured` + a reason token appear
    // only when the two differ. The pre-v1.0.0 form hardcoded
    // `"synchronous"` here even when the outcome proved nothing ran.
    atomise_disposition.merge_into_response(&mut response);

    // v0.7.0 Gap 3 (#886) — recall-consumption hook.
    //
    // When the request body cites a prior `recall_id` plus a list
    // of `cited_memory_ids` the caller used to compose this store
    // request, flip the matching `recall_observations` rows to
    // `consumed = TRUE` with `consumed_by_memory_id = actual_id`.
    // Best-effort; a substrate error here does NOT roll back the
    // store (audit-trail discipline: never let the ledger block
    // the underlying write).
    crate::observations::try_mark_consumed_from_params(
        conn,
        params,
        &actual_id,
        mutation_caller.as_deref(),
    );

    Ok(response)
}

// #881 — `handle_store` test scaffold extracted to the sibling
// `tests.rs` file so this module stays focused on production-path
// orchestration. Tests still resolve `super::*` (this module's
// public + private surface) since they live in a child mod.
#[cfg(test)]
#[path = "tests.rs"]
mod tests;

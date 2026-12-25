// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_consolidate` handler.

use crate::embeddings::Embed;
use crate::hnsw::VectorSearchIndex;
use crate::llm::OllamaClient;
use crate::models::Tier;
use crate::models::field_names;
use crate::param_names;
use crate::{db, validate};
use serde_json::{Value, json};
use std::path::Path;
/// v1.0.0 #3380 (CWE-863) — resolve every consolidation SOURCE through the
/// caller-scoped read funnel and the canonical mutation-ownership predicate.
///
/// A consolidation is not a read: it mints an LLM summary of the sources'
/// content and then TOMBSTONES the source rows. Pre-#3380 the handler resolved
/// sources through the unfiltered `db::get` with no caller threaded at all, so
/// `ai:bob` naming `ai:alice`'s `scope=private` id got the victim's content
/// back as `summary_preview` AND had her row tombstoned — on a row
/// `memory_get` refuses him.
///
/// Every source must pass the request-scoped read predicate before the
/// mutation predicate (`allow_inbox = false`). Hidden and absent sources use
/// the same not-found error. Readable foreign-owned sources are also refused.
/// A missing caller retains the ordinary single-operator ownership posture;
/// substrate reads still require an explicit namespace.
fn resolve_consolidate_sources(
    conn: &rusqlite::Connection,
    ids: &[String],
    caller: Option<&str>,
    requested_namespace: Option<&str>,
) -> Result<Vec<crate::models::Memory>, String> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let row = db::get(conn, id)
            .map_err(|e| crate::error_text::mcp_foreign_err("get", e))?
            .ok_or_else(|| crate::errors::msg::memory_not_found(id))?;
        if !crate::visibility::is_readable_on_query(&row, caller, requested_namespace) {
            return Err(crate::errors::msg::memory_not_found(id));
        }
        if let Some(c) = caller
            && !crate::identity::owner_stamp::caller_owns_for_mutation(
                &row,
                c,
                false,
                crate::identity::owner_stamp::MutationSite::sqlite(
                    crate::identity::owner_stamp::funnel::CONSOLIDATE,
                ),
            )
        {
            return Err(crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY.into());
        }
        out.push(row);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_consolidate(
    conn: &rusqlite::Connection,
    db_path: &Path,
    params: &Value,
    llm: Option<&OllamaClient>,
    embedder: Option<&dyn Embed>,
    vector_index: Option<&dyn VectorSearchIndex>,
    mcp_client: Option<&str>,
    caller: Option<&str>,
) -> Result<Value, String> {
    let ids_arr = params["ids"]
        .as_array()
        .ok_or("ids is required (array of memory IDs)")?;
    let mut ids = Vec::with_capacity(ids_arr.len());
    for (i, v) in ids_arr.iter().enumerate() {
        match v.as_str() {
            Some(s) => {
                validate::validate_id(s).map_err(|e| e.to_string())?;
                ids.push(s.to_string());
            }
            None => return Err(format!("ids[{i}] must be a string")),
        }
    }
    let title = params["title"]
        .as_str()
        .ok_or(crate::errors::msg::TITLE_REQUIRED)?;
    let namespace = params["namespace"]
        .as_str()
        .unwrap_or(crate::DEFAULT_NAMESPACE);

    // #3380 — VALIDATE THE REQUEST SHAPE FIRST. Pre-fix the whole validator
    // ran AFTER the summary was materialised, so `{"ids": []}` cost a paid LLM
    // round-trip before being told it needs at least two ids.
    validate::RequestValidator::validate_consolidate_request(&ids, title, namespace)
        .map_err(|e| e.to_string())?;

    // #3380 — CALLER-OWNS-SOURCE gate, before any model call and before any
    // write. Resolved once and reused for the LLM pairs below, so the rows the
    // gate admitted are exactly the rows the model sees.
    let sources = resolve_consolidate_sources(conn, &ids, caller, params["namespace"].as_str())?;

    // Auto-generate summary via LLM if not provided
    let summary: String = if let Some(s) = params["summary"].as_str() {
        s.to_string()
    } else if let Some(llm_client) = llm {
        // #8443 — ground the roles: the owner is the resolved caller (never
        // content); each foreign source is labelled with its principal.
        let (owner, memory_pairs) = crate::role_grounding::summary_inputs_for(&sources, caller);
        llm_client
            .summarize_memories_grounded(owner.as_deref(), &memory_pairs)
            .map_err(|e| {
                format!(
                    "{}: {}",
                    crate::errors::msg::CONSOLIDATE_LLM_SUMMARY_FAILED,
                    crate::error_text::mcp_foreign_err(
                        crate::errors::msg::CONSOLIDATE_LLM_SUMMARY_FAILED,
                        crate::error_text::llm(e),
                    )
                )
            })?
    } else {
        return Err(crate::errors::msg::CONSOLIDATE_SUMMARY_REQUIRED.into());
    };

    validate::RequestValidator::validate_consolidate(&ids, title, &summary, namespace)
        .map_err(|e| e.to_string())?;

    // v0.7.0 K9 — unified permission pipeline (consolidate-side).
    {
        use crate::permissions::{Op, PermissionContext};
        // #3171 — bind the K9 permission SUBJECT to the enforced-read caller;
        // single-operator default unchanged.
        let agent_id = crate::identity::resolve_governance_subject(
            params[param_names::AGENT_ID].as_str(),
            mcp_client,
            crate::audit::OP_CONSOLIDATE,
        )
        .map_err(|e| e.to_string())?;
        let ctx = PermissionContext {
            op: Op::MemoryConsolidate,
            namespace: namespace.to_string(),
            agent_id,
            payload: json!({
                "title": title,
                "summary_chars": summary.len(),
                (field_names::SOURCE_IDS): ids,
            }),
        };
        match crate::hooks::permission_eval::evaluate_permissions(&ctx, &[]) {
            crate::permissions::Decision::Allow | crate::permissions::Decision::Modify(_) => {}
            crate::permissions::Decision::Deny(reason) => {
                return Err(crate::governance::deny_message(
                    crate::audit::OP_CONSOLIDATE,
                    crate::governance::DenyGate::PermissionRule,
                    &reason,
                ));
            }
            crate::permissions::Decision::Ask(prompt) => {
                return Ok(json!({
                    "status": "ask",
                    "reason": prompt,
                    "action": crate::audit::OP_CONSOLIDATE,
                    "namespace": namespace,
                    "source_count": ids.len(),
                }));
            }
        }
    }

    let auto_generated = params["summary"].as_str().is_none();

    // #4063 — the vector index is NOT touched here. It used to drop every
    // source id BEFORE the quota check and `db::consolidate`, so a refused
    // quota or a failed write returned an error while the source rows stayed
    // live in the database but vanished from semantic recall for the rest of
    // the process. Index publication is now strictly post-commit (below).

    // NHI: the caller (consolidator) owns the new memory's agent_id;
    // source authors are preserved as a forensic array by db::consolidate.
    let explicit_agent_id = params["agent_id"].as_str();
    // #3171 — the consolidator owns the new row AND is the QUOTA KEY charged
    // for it, so a self-asserted value could bill another principal's daily
    // write budget and mint a row owned by them. Bind to the enforced-read
    // caller; single-operator default unchanged.
    let consolidator_agent_id = crate::identity::resolve_governance_subject(
        explicit_agent_id,
        mcp_client,
        crate::audit::OP_CONSOLIDATE,
    )
    .map_err(|e| e.to_string())?;
    // #1788 (5-agent vote 4d3ea1c5) — charge the per-agent daily write quota
    // for the one net-new consolidated memory. consolidate is a tenant-facing
    // authoring write (it mints a fresh attributable row), so it is gated like
    // memory_store; the curator/autonomy ConsolidationPass (SAL + for_admin
    // ai:curator) is intentionally exempt. Refund if the write fails. Skip
    // empty principals, mirroring the single-write store path.
    let consolidate_quota_op = crate::quotas::QuotaOp::Memory {
        bytes: i64::try_from(title.len() + summary.len()).unwrap_or(i64::MAX),
    };
    if !consolidator_agent_id.is_empty()
        && let Err(e) = crate::storage::quotas_sqlite::check_and_record(
            conn,
            &consolidator_agent_id,
            namespace,
            consolidate_quota_op,
        )
    {
        if crate::identity::session_signer::covers(&consolidator_agent_id)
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
        return Err(crate::error_text::mcp_foreign_err("handle_consolidate", e));
    }
    // #2121 — `memory_consolidate` is a TENANT-facing authoring write (the
    // summary is verbatim caller content), so it never claims the
    // substrate-authored why_trace exemption (`substrate_authored = false`);
    // under AI_MEMORY_REQUIRE_WHY_TRACE=1 the merged metadata must carry a
    // why_trace (caller-supplied on a source, or inherited) or the write is
    // refused at the consolidate gate.
    let new_id = match db::consolidate(
        conn,
        &ids,
        title,
        &summary,
        namespace,
        &Tier::Long,
        crate::db::CONSOLIDATION_SOURCE,
        &consolidator_agent_id,
        false,
    ) {
        Ok(id) => id,
        Err(e) => {
            if !consolidator_agent_id.is_empty()
                && let Err(re) = crate::quotas::refund_op(
                    conn,
                    &consolidator_agent_id,
                    namespace,
                    consolidate_quota_op,
                )
            {
                crate::quotas::log_refund_op_failed(&consolidator_agent_id, &re);
            }
            return Err(crate::error_text::mcp_foreign_err("handle_consolidate", e));
        }
    };

    // #4063 — post-commit index publication. `db::consolidate` has durably
    // replaced the sources, so retire their vectors now (unconditionally —
    // not only when the new row embeds), then publish the new row's vector
    // below. No error path above this line mutates the index.
    if let Some(idx) = vector_index {
        for id in &ids {
            idx.remove(id);
        }
    }

    // Generate embedding for the consolidated memory (#52)
    if let Some(emb) = embedder {
        let text = format!("{title} {summary}");
        match emb.embed(&text) {
            Ok(embedding) => {
                if let Err(e) =
                    db::set_embedding(conn, &new_id, &embedding, &emb.space_fingerprint())
                {
                    tracing::warn!(
                        "failed to store embedding for consolidated {}: {}",
                        &new_id,
                        e
                    );
                }
                if let Some(idx) = vector_index {
                    idx.insert(new_id.clone(), embedding);
                }
            }
            Err(e) => {
                tracing::warn!(
                    "failed to generate embedding for consolidated {}: {}",
                    &new_id,
                    e
                );
            }
        }
    }

    let mut result = json!({"id": new_id, (field_names::CONSOLIDATED): ids.len()});
    if auto_generated {
        result["auto_summary"] = json!(true);
        result["summary_preview"] = json!(summary.chars().take(200).collect::<String>());
    }
    // Warn if any source memory was a namespace standard
    let standard_ids: Vec<&str> = ids
        .iter()
        .filter(|id| db::is_namespace_standard(conn, id))
        .map(std::string::String::as_str)
        .collect();
    if !standard_ids.is_empty() {
        result["warning"] = json!(format!(
            "consolidated memories included namespace standard(s): {}. Re-set the standard to the new memory ID: {}",
            standard_ids.join(", "),
            new_id
        ));
    }

    // P5 (G9): fire `memory_consolidated` webhook AFTER db::consolidate
    // commits the new memory. memory_id = the new consolidated id; the
    // details block carries the source ids that were merged.
    // #3403 — through the shared write-event funnel (see `crate::write_events`).
    crate::write_events::consolidated(
        conn,
        db_path,
        &new_id,
        namespace,
        Some(&consolidator_agent_id),
        &crate::subscriptions::ConsolidatedEventDetails {
            source_ids: ids.clone(),
            source_count: ids.len(),
        },
    );

    Ok(result)
}

// --- D1.5 (#986): per-tool McpTool impl for memory_consolidate ---

use crate::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_consolidate`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct ConsolidateRequest {
    /// Source ids (2-100).
    pub ids: Vec<String>,

    /// Consolidated title.
    pub title: String,

    /// Optional summary; LLM auto-generates at smart/autonomous tier.
    #[serde(default)]
    pub summary: Option<String>,

    #[serde(default)]
    pub namespace: Option<String>,

    // The legacy description leads with "#908" which schemars's
    // markdown-heading stripper would otherwise interpret as an H1
    // and route into `title` instead of `description`. Use the
    // `#[schemars(description = ...)]` attribute to force schemars to
    // emit the string as `description` byte-for-byte.
    #[schemars(description = "#908 consolidator agent_id.")]
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_consolidate`.
#[allow(dead_code)]
pub struct ConsolidateTool;

impl McpTool for ConsolidateTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_CONSOLIDATE
    }
    fn description() -> &'static str {
        "Consolidate multiple memories into one long-term summary."
    }
    fn docs() -> &'static str {
        // #1599 — under the DELETE disposition provenance is metadata-only:
        // the sources are gone, so MemoryLink rows would dangle (ON DELETE
        // CASCADE reaps them immediately).
        // v1.0.0 #3380 — the pre-fix text claimed "NOT KG-traversable link
        // rows" UNCONDITIONALLY, which is wrong under the tombstone
        // disposition (`consolidate_tombstone_sources_enabled`): the sources
        // are RETAINED, so `db::consolidate` writes navigable
        // `derived_from` edges from the merged row to each source and they
        // survive. Say which disposition each contract belongs to.
        "Merge 2-100 sources into one long-tier memory; consumes sources; provenance in \
         metadata.derived_from + metadata.consolidated_from_agents (plus derived_from link rows \
         only when sources are tombstoned, not deleted). LLM auto-generates summary if omitted \
         (smart/autonomous tier)."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<ConsolidateRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_consolidate`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn consolidate_parity_986() {
        let derived = derived_props_for::<ConsolidateRequest>();
        assert_property_set_parity("memory_consolidate", &derived);
        assert_descriptions_match("memory_consolidate", &derived);
    }

    #[test]
    fn consolidate_tool_metadata_986() {
        assert_eq!(ConsolidateTool::name(), "memory_consolidate");
        assert_eq!(ConsolidateTool::family(), "power");
    }
}

#[cfg(test)]
#[path = "consolidate/fixtures_tests.rs"]
mod fixtures_tests;

#[cfg(test)]
#[path = "consolidate/handler_tests.rs"]
mod handler_tests;

#[cfg(test)]
#[path = "consolidate/admission_and_index_tests.rs"]
mod admission_and_index_tests;

#[cfg(test)]
#[path = "consolidate/cov_edge_paths_10832.rs"]
mod cov_edge_paths_10832;

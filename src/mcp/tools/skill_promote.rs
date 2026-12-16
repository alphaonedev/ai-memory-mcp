// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_skill_promote_from_reflection` handler (v0.7.0 L2-6,
//! issue #671) — the **closing loop** of the recursive-learning
//! substrate.
//!
//! Reflections become skills become reusable knowledge. This handler
//! is the structural keystone that promotes a Reflection-kind memory
//! (synthesised via `memory_reflect` — depth ≥ configurable threshold)
//! into a SKILL.md-format Agent Skill stored in the `skills` table.
//!
//! # Promotion contract
//!
//! 1. **Fetch + validate.** The source memory MUST be Reflection-kind
//!    (`memory_kind = 'reflection'`) and its `reflection_depth` MUST be
//!    `>= skill_promotion_min_depth` (per-namespace
//!    `governance.skill_promotion_min_depth`, default `1`). Depth-0
//!    rows are refused — a reflection at depth 0 carries no synthesised
//!    insight to promote.
//! 2. **Construct SKILL.md.** The handler builds an in-memory SKILL.md
//!    with:
//!    - frontmatter: `name`, `description`, `license=Apache-2.0`,
//!      `metadata.derived_from_reflection_id`,
//!      `metadata.original_reflection_depth`
//!    - body: the reflection's `content` plus structured `## Applies
//!      when` / `## Outputs` sections inferred from the reflection
//!      pattern.
//! 3. **Walk `reflects_on` edges.** Each source memory the reflection
//!    pointed at becomes a `references/source_{i}.md` resource attached
//!    to the new skill. The source's title + body are embedded so the
//!    skill remains reusable even if the source memory is later GC'd.
//! 4. **Compute Ed25519 digest.** Routed through
//!    [`super::skill_register::register_core`], which is the same
//!    function the public `memory_skill_register` tool uses — so the
//!    promoted skill is byte-indistinguishable from a hand-authored
//!    one. The signing-surface digest covers the canonical frontmatter
//!    JSON, the body bytes, and the sorted per-resource digests.
//! 5. **Register.** The constructed skill lands in the `skills` table
//!    with full Bucket-1 attestation when an `active_keypair` is
//!    provided.
//! 6. **Provenance edge.** The new skill's metadata carries
//!    `derived_from_reflection_id` and `original_reflection_depth` so
//!    a downstream auditor can re-derive the promotion lineage. Skills
//!    do not live in the `memory_links` graph (the `skills` table has
//!    its own id space), so the lineage is recorded in metadata rather
//!    than as a `derived_from` row in `memory_links`.
//!
//! # Round-trip guarantee
//!
//! The keystone acceptance for L2-6 is the digest round-trip:
//! `promote → export → re-register → IDENTICAL digest`. The handler
//! achieves this by routing the construction through `register_core`
//! (so the digest is computed exactly once over the canonical
//! frontmatter + body + sorted resource digests) and by serializing the
//! constructed SKILL.md in the same shape `memory_skill_export`
//! produces it on disk. The accompanying integration test pins the
//! contract. The stamped `_visibility` binding names the promoting
//! principal, so the identical digest holds when that principal
//! re-registers; another principal is refused (#8832,
//! `check_register_metadata`).

use crate::mcp::param_names;
use crate::models::field_names;
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::identity::keypair::AgentKeypair;
use crate::models::{MemoryKind, MemoryLinkRelation};

use super::export_reflection::sealed_recheck::{
    RecheckedRow, classify_member_for_recheck, read_and_recheck_unsealed_default,
};
use super::skill_register::{
    RegisterCoreError, RegisterResult, SupersedeGuard, register_core_with_precommit,
    resource_digest, validate_parameters_schema,
};

/// Compiled default for `governance.skill_promotion_min_depth` when the
/// namespace governance blob does not override it. A reflection at
/// depth 1 represents one level of synthesised insight on top of raw
/// observations — the minimum surface that carries any reusable
/// signal. Depth 0 is the kill-switch refusal (no insight to promote).
const DEFAULT_SKILL_PROMOTION_MIN_DEPTH: u32 = 1;

/// Result of the handler call — broken out as a struct mostly so the
/// hex-encoding step below has a stable target shape.
struct PromoteOutcome {
    skill_id: String,
    digest_hex: String,
    namespace: String,
    name: String,
    reflection_id: String,
    reflection_depth: i32,
    sources_attached: usize,
    superseded: Option<String>,
    /// v0.9.0 §11.5 B7-SKILL (#1865) — 1-indexed version-chain position.
    version: i64,
}

/// MCP handler for `memory_skill_promote_from_reflection`.
///
/// Args:
/// - `reflection_id` (required): the UUID of a Reflection-kind memory.
/// - `skill_name` (required): the agentskills.io-compliant skill name.
/// - `skill_description` (required): 1–1024 char description.
/// - `parameters_schema` (optional): JSON object spliced into the
///   SKILL.md body's `## Parameters` section verbatim.
///
/// Returns a JSON envelope describing the promotion outcome. Errors
/// are plain strings, matching the convention every other MCP handler
/// in this directory follows.
#[allow(clippy::too_many_lines)]
pub fn handle_skill_promote_from_reflection(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
) -> Result<Value, String> {
    let read_caller =
        crate::identity::resolve_mcp_read_visibility_caller().map_err(|error| error.to_string())?;
    let caller = crate::identity::resolve_governance_subject(
        params["agent_id"].as_str(),
        None,
        "promote skills",
    )
    .map_err(|error| error.to_string())?;
    handle_skill_promote_for_caller(
        conn,
        params,
        active_keypair,
        &caller,
        read_caller.as_deref(),
        &crate::identity::object_owner::MutationPrincipal::from_process_env(),
    )
    .map_err(|error| {
        crate::mcp::error_text::mcp_foreign_err("skill_promote_from_reflection", error)
    })
}

/// Shared SQLite promotion body. HTTP preserves its authenticated actor separately
/// from the enrolled-admin read exemption; MCP preserves its unset-identity posture.
/// `principal` is the #8771/#8772 owner-gate principal for superseding an
/// existing lineage head (the admin-gated HTTP route passes `Granted`).
pub(crate) fn handle_skill_promote_for_caller(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    caller: &str,
    read_caller: Option<&str>,
    principal: &crate::identity::object_owner::MutationPrincipal,
) -> anyhow::Result<Value> {
    handle_skill_promote_for_caller_with_hooks(
        conn,
        params,
        active_keypair,
        caller,
        read_caller,
        principal,
        |c, member_id, reflection_id, read_caller| {
            read_and_recheck_unsealed_default(c, member_id, reflection_id, read_caller)
        },
        |_| Ok(()),
    )
}

/// Internal parameterized promotion body allowing deterministic unit tests to
/// inject mid-read mutations (inside `with_read_snapshot`) and pre-commit
/// mutations (between `with_read_snapshot` and `BEGIN IMMEDIATE`) without
/// sleep-based races (#10178, #10182).
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn handle_skill_promote_for_caller_with_hooks<R, B>(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    caller: &str,
    read_caller: Option<&str>,
    principal: &crate::identity::object_owner::MutationPrincipal,
    mut read_rechecked: R,
    before_commit_tx: B,
) -> anyhow::Result<Value>
where
    R: FnMut(&Connection, &str, &str, Option<&str>) -> anyhow::Result<RecheckedRow>,
    B: FnOnce(&Connection) -> anyhow::Result<()>,
{
    // ─── 1. Argument parsing ────────────────────────────────────────────
    let reflection_id = params[field_names::REFLECTION_ID]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            crate::errors::invalid_input(
                "memory_skill_promote_from_reflection requires 'reflection_id'",
            )
        })?;
    let skill_name = params[param_names::SKILL_NAME]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            crate::errors::invalid_input(
                "memory_skill_promote_from_reflection requires 'skill_name'",
            )
        })?;
    let skill_description = params[field_names::SKILL_DESCRIPTION]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            crate::errors::invalid_input(
                "memory_skill_promote_from_reflection requires 'skill_description'",
            )
        })?;
    // v0.9.0 §11.5 B7-SKILL (#1865) — widened from `!v.is_null() &&
    // v.is_object()` to `!v.is_null()` so a non-object value reaches
    // `validate_parameters_schema` below and is REJECTED (fail-closed)
    // rather than silently dropped as if the caller had omitted it.
    let parameters_schema: Option<&Value> = params
        .get(field_names::PARAMETERS_SCHEMA)
        .filter(|v| !v.is_null());

    // Validate skill name against agentskills.io §3.1 BEFORE any DB work
    // so the caller sees the parse error at the boundary.
    crate::parsing::skill_md::validate_skill_name(skill_name)
        .map_err(crate::errors::invalid_input)?;

    // v0.9.0 §11.5 B7-SKILL (#1865) — FAIL CLOSED on a malformed
    // parameters_schema here too, same structural gate `skill_register`
    // enforces, so a promoted skill can't slip an invalid schema past
    // the register-time contract by going through the reflection-promote
    // path instead.
    if let Some(schema) = parameters_schema {
        validate_parameters_schema(schema).map_err(|e| {
            crate::errors::invalid_input(format!(
                "parameters_schema rejected at promote (fail-closed): {e}"
            ))
        })?;
    }

    if skill_description.len() > 1024 {
        return Err(crate::errors::invalid_input(format!(
            "skill 'description' must be ≤ 1024 characters \
             (agentskills.io spec §3.2): got {} characters",
            skill_description.len()
        )));
    }

    // ─── 2 & 3. Fetch + recheck reflection and every reflects_on source ──
    // #10178 / #10182 — run pre-check, read, outbound edge walk, and post-check
    // inside ONE SQLite read snapshot (`with_read_snapshot`), proving every
    // reflection and `reflects_on` source via `RecheckedRow` BEFORE any skill
    // artifact is rendered or registered. Sealed visible rows fail closed with
    // `SEALED_EXPORT_REFUSED`; hidden sealed rows fail as `ReflectionNotFound`.
    let (reflection, source_ids, sources) =
        crate::governance::policy_version::with_read_snapshot(conn, |snap_conn| {
            let reflection = read_rechecked(snap_conn, reflection_id, reflection_id, read_caller)?;

            if reflection.as_memory().memory_kind != MemoryKind::Reflection {
                return Err(crate::errors::refusal(format!(
                    "memory '{reflection_id}' is memory_kind='{}', expected 'reflection' \
                     (memory_skill_promote_from_reflection is reflection-only)",
                    reflection.as_memory().memory_kind
                )));
            }

            // Resolve the per-namespace threshold; compiled default is 1.
            // #4043 — an unreadable threshold refuses the promotion; never the default.
            let min_depth = crate::db::resolve_skill_promotion_min_depth(
                snap_conn,
                &reflection.as_memory().namespace,
            )
            .map_err(|e| e.context(crate::storage::GOVERNANCE_POLICY_UNREADABLE))?
            .unwrap_or(DEFAULT_SKILL_PROMOTION_MIN_DEPTH);

            // `reflection_depth` is stored as i32; clamp negative values to 0
            // for the comparison so a corrupt row can't slip past the threshold
            // via signed-underflow.
            #[allow(clippy::cast_sign_loss)]
            let actual_depth_u32: u32 = reflection.as_memory().reflection_depth.max(0) as u32;
            if actual_depth_u32 < min_depth {
                return Err(crate::errors::refusal(format!(
                    "reflection '{reflection_id}' has reflection_depth={} but \
                     namespace '{}' requires skill_promotion_min_depth={} — \
                     a depth-0 reflection carries no synthesised insight to promote",
                    reflection.as_memory().reflection_depth,
                    reflection.as_memory().namespace,
                    min_depth,
                )));
            }

            let source_ids = collect_sorted_source_ids(snap_conn, reflection_id)?;

            // Admit and recheck EVERY source inside the same snapshot before
            // rendering any resource, auditing, signing, or registering.
            let mut sources = Vec::with_capacity(source_ids.len());
            for id in &source_ids {
                sources.push(read_rechecked(snap_conn, id, reflection_id, read_caller)?);
            }
            Ok((reflection, source_ids, sources))
        })?;

    // ─── 4, 5 & 6. Construct SKILL.md artifacts ONLY from RecheckedRow ───
    let VerifiedSkillArtifacts {
        resources,
        body,
        metadata,
        res_digests,
    } = build_verified_skill_artifacts(
        &reflection,
        &sources,
        reflection_id,
        skill_name,
        skill_description,
        parameters_schema,
        caller,
    )?;
    let sources_attached = resources.len();

    // Test hook seam (no-op in production) positioned right between the read
    // snapshot and `register_core_with_precommit`'s `BEGIN IMMEDIATE` write lock.
    before_commit_tx(conn)?;

    // ─── 7. Register via the shared core (with in-lock sealed recheck) ──
    // license is hard-coded to "Apache-2.0" per the L2-6 contract — a
    // promoted reflection is a derivative work of the source memories,
    // which themselves carry no per-row license; the project's Apache-2.0
    // umbrella applies. Callers who need a different license must
    // re-register the exported folder with an explicit value.
    let license = Some("Apache-2.0");
    let compatibility: Option<&str> = None;
    let allowed_tools: Vec<String> = Vec::new();

    let reflection_mem = reflection.as_memory();
    let RegisterResult {
        id: skill_id,
        digest,
        superseded,
        version,
    } = register_core_with_precommit(
        conn,
        &reflection_mem.namespace,
        skill_name,
        skill_description,
        license,
        compatibility,
        &allowed_tools,
        &metadata,
        body.as_bytes(),
        res_digests,
        &resources,
        active_keypair,
        principal,
        // #8832 — promote's binding is substrate-derived, so its supersede
        // rule is unchanged (the shadow guard is the register path's).
        SupersedeGuard::Unguarded,
        |tx_conn| {
            // #10178 / #10182 — re-verify under the exclusive `BEGIN IMMEDIATE`
            // write lock that neither the reflection nor any `reflects_on` source
            // was sealed, hidden, mutated, or newly linked since the read snapshot.
            reflection.verify_unchanged_unsealed(tx_conn, reflection_id, read_caller)?;
            let current_source_ids = collect_sorted_source_ids(tx_conn, reflection_id)?;
            if current_source_ids != source_ids {
                for id in &current_source_ids {
                    classify_member_for_recheck(tx_conn, id, reflection_id, read_caller)?;
                }
                return Err(crate::errors::refusal(
                    super::export_reflection::row_version_mismatch_msg(reflection_id),
                ));
            }
            for src in &sources {
                src.verify_unchanged_unsealed(tx_conn, reflection_id, read_caller)?;
            }
            Ok(())
        },
    )
    .map_err(register_core_error)?;

    crate::governance::audit::record_decision(
        caller,
        "allow",
        "skill_promote_from_reflection",
        "",
        crate::governance::audit::ForensicPayload::new()
            .ident(field_names::REFLECTION_ID, reflection_id)
            .ident(field_names::SKILL_NAME, skill_name),
    );

    let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    let outcome = PromoteOutcome {
        skill_id,
        digest_hex,
        namespace: reflection_mem.namespace.clone(),
        name: skill_name.to_string(),
        reflection_id: reflection_id.to_string(),
        reflection_depth: reflection_mem.reflection_depth,
        sources_attached,
        superseded,
        version,
    };

    let mut response = json!({
        "promoted": true,
        "skill_id": outcome.skill_id,
        "namespace": outcome.namespace,
        "name": outcome.name,
        "digest": outcome.digest_hex,
        "derived_from_reflection_id": outcome.reflection_id,
        "original_reflection_depth": outcome.reflection_depth,
        "sources_attached": outcome.sources_attached,
        // #8834 — register_core signs only with a private key.
        "signed": active_keypair.is_some_and(|kp| kp.private.is_some()),
        // v0.9.0 §11.5 B7-SKILL (#1865) — surface the version-chain
        // position (chain already existed via supersede-on-register).
        "version": outcome.version,
    });
    if let Some(prev) = outcome.superseded {
        response[field_names::SUPERSEDED_ID] = json!(prev);
    }
    Ok(response)
}

/// Outbound `reflects_on` target ids in stable sorted order so
/// `references/source_{i}.md` stays deterministic for the round-trip digest.
fn collect_sorted_source_ids(
    conn: &Connection,
    reflection_id: &str,
) -> anyhow::Result<Vec<String>> {
    let links = crate::db::get_links(conn, reflection_id).context("loading reflects_on edges")?;
    let mut source_ids: Vec<String> = links
        .into_iter()
        .filter(|l| l.source_id == reflection_id && l.relation == MemoryLinkRelation::ReflectsOn)
        .map(|l| l.target_id)
        .collect();
    source_ids.sort();
    Ok(source_ids)
}

struct VerifiedSkillArtifacts {
    resources: Vec<(String, String, Vec<u8>)>,
    body: String,
    metadata: Value,
    res_digests: Vec<Vec<u8>>,
}

/// Build the SKILL.md body, per-source resources, metadata, and resource digests
/// ONLY from rows proven via [`RecheckedRow`] (#10178, #10182, CBC-03/05).
/// Passing a raw `Memory` that bypassed `sealed_recheck` is a compile error (`E0308`).
fn build_verified_skill_artifacts(
    reflection: &RecheckedRow,
    sources: &[RecheckedRow],
    reflection_id: &str,
    skill_name: &str,
    skill_description: &str,
    parameters_schema: Option<&Value>,
    caller: &str,
) -> anyhow::Result<VerifiedSkillArtifacts> {
    let refl = reflection.as_memory();
    let mut resources: Vec<(String, String, Vec<u8>)> = Vec::with_capacity(sources.len());
    for (i, src) in sources.iter().enumerate() {
        let m = src.as_memory();
        let body = format!(
            "# Source memory: {title}\n\n\
             - memory id: `{id}`\n\
             - namespace: `{ns}`\n\
             - reflection_depth: {depth}\n\
             - created_at: {created}\n\n\
             ## Content\n\n{content}\n",
            title = m.title,
            id = m.id,
            ns = m.namespace,
            depth = m.reflection_depth,
            created = m.created_at,
            content = m.content,
        );
        let res_path = format!("references/source_{i}.md");
        resources.push((res_path, "reference".to_string(), body.into_bytes()));
    }

    let mut body = String::new();
    body.push_str(&format!("# {skill_name}\n\n"));
    body.push_str(&format!("{skill_description}\n\n"));
    body.push_str("## Reflection content\n\n");
    body.push_str(&refl.content);
    if !refl.content.ends_with('\n') {
        body.push('\n');
    }
    body.push('\n');
    body.push_str("## Applies when\n\n");
    body.push_str(
        "This skill was promoted from a reflection memory. It applies in contexts \
         that resemble the situations described above — the source memories listed \
         under `references/` capture the originating evidence.\n\n",
    );
    body.push_str("## Outputs\n\n");
    body.push_str(
        "Apply the reflection content as a reusable pattern. Reference the \
         per-source resources in `references/` for the underlying evidence \
         when the agent needs to re-derive the conclusion.\n",
    );

    if let Some(schema) = parameters_schema {
        let pretty = serde_json::to_string_pretty(schema)
            .map_err(|e| anyhow::anyhow!("parameters_schema serialize: {e}"))?;
        body.push_str("\n## Parameters\n\n```json\n");
        body.push_str(&pretty);
        body.push_str("\n```\n");
    }

    // #8832 — the skill inherits the NARROWEST scope of the reflection and
    // every source, owned by the promoting caller. The binding is sealed into
    // the digest (`skill_integrity::canonical_frontmatter`) and enforced by
    // every read funnel, so private evidence is never republished wider.
    let scope = super::skill_integrity::narrowest_scope(
        &refl.namespace,
        std::iter::once(refl)
            .chain(sources.iter().map(RecheckedRow::as_memory))
            .map(|m| (m.namespace.as_str(), &m.metadata)),
    );
    let mut metadata = json!({
        "derived_from_reflection_id": reflection_id,
        "original_reflection_depth": refl.reflection_depth,
        "promoted_by": caller,
        (super::skill_integrity::VISIBILITY_META_KEY): {
            (crate::META_KEY_SCOPE): scope.as_str(),
            (crate::META_KEY_AGENT_ID): caller,
        },
    });
    // v0.9.0 §11.5 B7-SKILL (#1865) — mirror `parameters_schema` into the
    // same `skills.metadata` column `skill_register` uses, so a promoted
    // skill's schema is queryable the same way regardless of which path
    // minted the row. Additive-only: does not change the signing digest
    // (which covers frontmatter + body + resource digests and, since #8832,
    // only the `_visibility` key of metadata).
    if let Some(schema) = parameters_schema
        && let Value::Object(ref mut map) = metadata
    {
        map.insert(field_names::PARAMETERS_SCHEMA.to_string(), schema.clone());
    }
    // #8772 — the promoting caller is the recorded owner of the new head.
    crate::identity::object_owner::stamp_owner(&mut metadata, caller);

    let res_digests: Vec<Vec<u8>> = resources
        .iter()
        .map(|(_, _, content)| resource_digest(content))
        .collect();

    Ok(VerifiedSkillArtifacts {
        resources,
        body,
        metadata,
        res_digests,
    })
}

// --- D1.5 (#986): per-tool McpTool impl for memory_skill_promote_from_reflection ---

use crate::mcp::tool_schema::McpTool;
use anyhow::Context as _;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for
/// `memory_skill_promote_from_reflection`. The `parameters_schema`
/// property is an opaque pass-through JSON object spliced into the
/// generated SKILL.md `Parameters` section.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct SkillPromoteFromReflectionRequest {
    /// Reflection-kind memory UUID.
    pub reflection_id: String,

    /// agentskills.io §3.1 name: ^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$, 1-64.
    pub skill_name: String,

    /// 1-1024 char description.
    pub skill_description: String,

    /// Optional JSON schema spliced as Parameters section.
    #[serde(default)]
    pub parameters_schema: Option<serde_json::Value>,

    /// #3171 — operator-as-actor: the id recorded as the ACTOR of this
    /// operation (audit / provenance). Honoured since before v1.0.0 but
    /// undeclared until the tool-contract audit. Under the multi-tenant
    /// posture (`AI_MEMORY_AGENT_ID` set) it is BOUND to the caller.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for
/// `memory_skill_promote_from_reflection`.
#[allow(dead_code)]
pub struct SkillPromoteFromReflectionTool;

impl McpTool for SkillPromoteFromReflectionTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_SKILL_PROMOTE_FROM_REFLECTION
    }
    fn description() -> &'static str {
        "Promote a Reflection into a reusable Agent Skill."
    }
    fn docs() -> &'static str {
        "L2-6 (#671): reflection (depth>=namespace.governance.skill_promotion_min_depth, default 1) -> SKILL.md. Each reflects_on source -> references/source_{i}.md. Frontmatter preserves derived_from_reflection_id + original_reflection_depth. Promote->export->register => identical SHA-256. Refuses depth-0. #3551: admits the reflection and every source before rendering, auditing or registration; hidden/missing sources refuse alike, with no deleted-source stubs. metadata.promoted_by records the resolved actor. HTTP promotion remains SQLite-only (PostgreSQL 501, #2804)."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<SkillPromoteFromReflectionRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Other.name()
    }
}

/// Suffix of the one first-party refusal `register_core` raises as a bare
/// `String` (`skill lineage '<ns>/<name>' is retired; ...`, #2024).
const RETIRED_LINEAGE_REFUSAL_SUFFIX: &str = "is retired; unretire before re-registering";

/// #6133 - lift a `register_core` string error onto the typed `anyhow` chain.
///
/// The retired-lineage refusal is our own actionable text, so it is planted
/// as a typed `refusal` (copying the precedent at the minimum-depth refusal
/// above) and reaches the caller verbatim on MCP and HTTP. Every other
/// `register_core` string stays untyped: it is either already-sanitized
/// `mcp_foreign_err` output or foreign serialization / compression text,
/// and must keep classifying as foreign so it is withheld (ERRORS-15).
fn register_core_error(error: RegisterCoreError) -> anyhow::Error {
    let msg = match error {
        RegisterCoreError::Refused(refusal) => return anyhow::Error::new(refusal),
        RegisterCoreError::PreInsert(err) => return err,
        RegisterCoreError::Text(msg) => msg,
    };
    if (msg.starts_with("skill lineage '") && msg.ends_with(RETIRED_LINEAGE_REFUSAL_SUFFIX))
        || msg == crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT
    {
        crate::errors::refusal(msg)
    } else {
        anyhow::Error::msg(msg)
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_skill_promote_from_reflection`.
    //! Shared helpers live at [`crate::mcp::parity_test_helpers`].
    use super::*;
    use crate::mcp::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn skill_promote_from_reflection_parity_986() {
        let derived = derived_props_for::<SkillPromoteFromReflectionRequest>();
        assert_property_set_parity("memory_skill_promote_from_reflection", &derived);
        assert_descriptions_match("memory_skill_promote_from_reflection", &derived);
    }

    #[test]
    fn skill_promote_from_reflection_tool_metadata_986() {
        assert_eq!(
            SkillPromoteFromReflectionTool::name(),
            "memory_skill_promote_from_reflection"
        );
        assert_eq!(SkillPromoteFromReflectionTool::family(), "other");
    }
}

// ---------------------------------------------------------------------------
// Lib-level unit tests — exercise the depth-threshold gate at the
// handler boundary so the failure mode is pinned without spinning up
// the full integration harness. Round-trip and end-to-end scenarios
// land in `tests/skill_promote_test.rs`.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // Caller resolution is covered through isolated MCP subprocesses (#3551).
    // These depth/schema unit tests use an explicit actor and read context.
    fn handle_skill_promote_from_reflection(
        conn: &Connection,
        params: &Value,
        keypair: Option<&AgentKeypair>,
    ) -> anyhow::Result<Value> {
        super::handle_skill_promote_for_caller(
            conn,
            params,
            keypair,
            "ai:test",
            None,
            &crate::identity::object_owner::MutationPrincipal::Unbound,
        )
    }

    use super::*;
    use crate::db;
    use crate::models::{Memory, MemoryKind, Tier};
    use serde_json::json as sjson;

    fn open_db() -> (rusqlite::Connection, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("promote.db");
        let conn = db::open(&path).expect("db open");
        (conn, dir)
    }

    fn insert_observation(conn: &rusqlite::Connection, title: &str, ns: &str) -> String {
        let now = chrono::Utc::now().to_rfc3339();
        let m = Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: title.to_string(),
            content: format!("body of {title}"),
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "cli".to_string(),
            access_count: 0,
            created_at: now.clone(),
            updated_at: now,
            last_accessed_at: None,
            expires_at: None,
            metadata: sjson!({}),
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: crate::models::ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: crate::models::LifecycleState::Open,
        };
        db::insert(conn, &m).expect("insert observation")
    }

    fn make_reflection(conn: &rusqlite::Connection, sources: &[String], ns: &str) -> String {
        let input = db::ReflectInput {
            source_ids: sources.to_vec(),
            title: format!("reflection over {} sources", sources.len()),
            content: "Synthesised insight: pattern X implies action Y.".to_string(),
            namespace: Some(ns.to_string()),
            tier: Tier::Mid,
            tags: vec![],
            priority: 5,
            confidence: 1.0,
            source: "cli".to_string(),
            agent_id: "test-agent".to_string(),
            metadata: sjson!({}),
        };
        db::reflect(conn, &input).expect("reflect").id
    }

    #[test]
    fn refuses_non_reflection_memory() {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "raw note", "ns");
        let params = sjson!({
            "reflection_id": obs_id,
            "skill_name": "test-skill",
            "skill_description": "Test skill from observation (should fail).",
        });
        let err = handle_skill_promote_from_reflection(&conn, &params, None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("memory_kind='observation'"),
            "must surface kind mismatch: {err}",
        );
    }

    /// #6133: the retired-lineage refusal is first-party text. Promote, retire
    /// the lineage, promote again - the caller text (MCP wire text, which the
    /// HTTP route shares) is the refusal verbatim, never `internal storage
    /// error`.
    #[test]
    fn issue_6133_retired_lineage_refusal_reaches_the_caller_verbatim() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, &[obs_id], "ns");
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "retire-me",
            "skill_description": "desc",
        });
        handle_skill_promote_from_reflection(&conn, &params, None).expect("first promote");
        conn.execute(
            "UPDATE skills SET retired_at = 1 WHERE namespace = 'ns' AND name = 'retire-me'",
            [],
        )
        .expect("retire lineage");
        let err = handle_skill_promote_from_reflection(&conn, &params, None)
            .expect_err("a retired lineage refuses");
        assert_eq!(
            crate::mcp::error_text::mcp_foreign_err("issue_6133", err),
            "skill lineage 'ns/retire-me' is retired; unretire before re-registering"
        );
    }

    /// #6133: only the retired-lineage text is lifted to a typed refusal; any
    /// other `register_core` string (foreign serialization text) stays foreign.
    #[test]
    fn issue_6133_other_register_core_strings_stay_foreign() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        let foreign = register_core_error(RegisterCoreError::Text(
            "zstd compress error: /srv/tenant/x EACCES".into(),
        ));
        assert_eq!(
            crate::mcp::error_text::mcp_foreign_err("issue_6133", foreign),
            crate::mcp::error_text::DB_ERROR_TEXT
        );
    }

    #[test]
    fn refuses_unknown_reflection_id() {
        let (conn, _dir) = open_db();
        let params = sjson!({
            "reflection_id": "nonexistent-id",
            "skill_name": "x",
            "skill_description": "desc",
        });
        let err = handle_skill_promote_from_reflection(&conn, &params, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not found"), "expected not found: {err}");
    }

    #[test]
    fn refuses_invalid_skill_name() {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, &[obs_id], "ns");
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "BadName",
            "skill_description": "desc",
        });
        let err = handle_skill_promote_from_reflection(&conn, &params, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("spec §3.1"), "must cite spec: {err}");
    }

    #[test]
    fn rejects_missing_required_params() {
        let (conn, _dir) = open_db();
        let err = handle_skill_promote_from_reflection(&conn, &sjson!({}), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("reflection_id"), "{err}");

        let err =
            handle_skill_promote_from_reflection(&conn, &sjson!({"reflection_id": "x"}), None)
                .unwrap_err()
                .to_string();
        assert!(err.contains("skill_name"), "{err}");

        let err = handle_skill_promote_from_reflection(
            &conn,
            &sjson!({"reflection_id": "x", "skill_name": "n"}),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("skill_description"), "{err}");
    }

    // -----------------------------------------------------------------
    // v0.9.0 §11.5 B7-SKILL (#1865) — parameters_schema fail-closed at
    // promote (same structural gate as skill_register).
    // -----------------------------------------------------------------

    #[test]
    fn rejects_malformed_parameters_schema_fail_closed() {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, &[obs_id], "ns");
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "bad-schema",
            "skill_description": "desc",
            "parameters_schema": "not-an-object",
        });
        let err = handle_skill_promote_from_reflection(&conn, &params, None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("fail-closed") && err.contains("must be a JSON object"),
            "{err}"
        );
        // No skill row must have been minted.
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM skills", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn stores_parameters_schema_in_metadata_and_surfaces_version() {
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source", "ns");
        let refl_id = make_reflection(&conn, &[obs_id], "ns");
        let schema = sjson!({"type": "object", "properties": {"x": {"type": "string"}}});
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "good-schema",
            "skill_description": "desc",
            "parameters_schema": schema.clone(),
        });
        let v = handle_skill_promote_from_reflection(&conn, &params, None).unwrap();
        assert_eq!(v["version"], sjson!(1));
        let skill_id = v["skill_id"].as_str().unwrap();
        let metadata_json: String = conn
            .query_row(
                "SELECT metadata FROM skills WHERE id = ?1",
                [skill_id],
                |r| r.get(0),
            )
            .unwrap();
        let metadata: Value = serde_json::from_str(&metadata_json).unwrap();
        assert_eq!(metadata["parameters_schema"], schema);
    }

    fn skill_table_counts(conn: &rusqlite::Connection) -> (i64, i64) {
        let skills: i64 = conn
            .query_row("SELECT COUNT(*) FROM skills", [], |r| r.get(0))
            .expect("count skills");
        let resources: i64 = conn
            .query_row("SELECT COUNT(*) FROM skill_resources", [], |r| r.get(0))
            .expect("count skill_resources");
        (skills, resources)
    }

    fn expected_sealed_msg(id: &str) -> String {
        format!(
            "SEALED_EXPORT_REFUSED: 1 row(s) of memories are sealed at rest (first id {id}); \
             no export format carries the at-rest envelope, so the export is refused and \
             nothing was written. Move an encrypted store with backup/restore (#10028)"
        )
    }

    /// #10178 / #10182 TOCTOU (mid-read inside `with_read_snapshot`): sealing
    /// either the reflection or its `reflects_on` source inside the read step
    /// MUST refuse with exact `SEALED_EXPORT_REFUSED` naming the sealed row and
    /// write zero rows into `skills` / `skill_resources`.
    #[test]
    fn toctou_mid_read_seal_refuses_promote_with_zero_skill_rows_10178() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        for seal_source in [false, true] {
            let (conn, _dir) = open_db();
            let obs_id = insert_observation(&conn, "source", "ns");
            let refl_id = make_reflection(&conn, &[obs_id.clone()], "ns");
            let victim_id = if seal_source {
                obs_id.clone()
            } else {
                refl_id.clone()
            };
            let params = sjson!({
                "reflection_id": refl_id,
                "skill_name": "toctou-mid-read",
                "skill_description": "Must refuse mid-read seal.",
            });
            let err = super::handle_skill_promote_for_caller_with_hooks(
                &conn,
                &params,
                None,
                "ai:test",
                None,
                &crate::identity::object_owner::MutationPrincipal::Unbound,
                |c, member_id, reflection_id, read_caller| {
                    super::super::export_reflection::sealed_recheck::read_and_recheck_unsealed_member(
                        c,
                        member_id,
                        reflection_id,
                        read_caller,
                        |ic, mid, rid, rc| {
                            let mem =
                                super::super::export_reflection::read_reflection_member_for_test(
                                    ic, mid, rid, rc,
                                )?;
                            if mid == victim_id {
                                ic.pragma_update(None, "query_only", false).unwrap();
                                ic.execute(
                                    "UPDATE memories SET content = '', encrypted_envelope = ?1 \
                                     WHERE id = ?2",
                                    rusqlite::params![vec![1_u8, 2, 3, 4], mid],
                                )
                                .unwrap();
                                ic.pragma_update(None, "query_only", true).unwrap();
                            }
                            Ok(mem)
                        },
                    )
                },
                |_| Ok(()),
            )
            .expect_err("mid-read seal must refuse");
            assert!(
                err.downcast_ref::<crate::export_sealed::SealedExportRefused>()
                    .is_some(),
                "must carry typed SealedExportRefused root: {err:#}"
            );
            assert_eq!(err.to_string(), expected_sealed_msg(&victim_id));
            assert_eq!(skill_table_counts(&conn), (0, 0));
        }
    }

    /// #10178 / #10182 TOCTOU (pre-commit between `with_read_snapshot` and
    /// `BEGIN IMMEDIATE`): sealing either the reflection or its `reflects_on`
    /// source AFTER the read snapshot completes and BEFORE `register_core`'s
    /// exclusive write lock inserts MUST refuse with exact `SEALED_EXPORT_REFUSED`
    /// and leave zero rows in `skills` / `skill_resources`.
    #[test]
    fn toctou_pre_commit_seal_refuses_promote_with_zero_skill_rows_10182() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        for seal_source in [false, true] {
            let (conn, _dir) = open_db();
            let obs_id = insert_observation(&conn, "source", "ns");
            let refl_id = make_reflection(&conn, &[obs_id.clone()], "ns");
            let victim_id = if seal_source {
                obs_id.clone()
            } else {
                refl_id.clone()
            };
            let params = sjson!({
                "reflection_id": refl_id,
                "skill_name": "toctou-pre-commit",
                "skill_description": "Must refuse pre-commit seal.",
            });
            let err = super::handle_skill_promote_for_caller_with_hooks(
                &conn,
                &params,
                None,
                "ai:test",
                None,
                &crate::identity::object_owner::MutationPrincipal::Unbound,
                |c, member_id, reflection_id, read_caller| {
                    super::read_and_recheck_unsealed_default(
                        c,
                        member_id,
                        reflection_id,
                        read_caller,
                    )
                },
                |c| {
                    let changed = c.execute(
                        "UPDATE memories SET content = '', encrypted_envelope = ?1 WHERE id = ?2",
                        rusqlite::params![vec![9_u8, 8, 7, 6], &victim_id],
                    )?;
                    assert_eq!(changed, 1);
                    Ok(())
                },
            )
            .expect_err("pre-commit seal must refuse");
            assert!(
                err.downcast_ref::<crate::export_sealed::SealedExportRefused>()
                    .is_some(),
                "must carry typed SealedExportRefused root: {err:#}"
            );
            assert_eq!(err.to_string(), expected_sealed_msg(&victim_id));
            assert_eq!(skill_table_counts(&conn), (0, 0));
        }
    }

    /// #10178 / #10182 TOCTOU (newly linked sealed source before commit):
    /// attaching a new `reflects_on` edge to a sealed source between the read
    /// snapshot and `BEGIN IMMEDIATE` MUST refuse with exact
    /// `SEALED_EXPORT_REFUSED` naming the newly-linked source and zero skill rows.
    #[test]
    fn toctou_pre_commit_newly_linked_sealed_source_refuses_10182() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        let (conn, _dir) = open_db();
        let obs_id = insert_observation(&conn, "source-1", "ns");
        let extra_src = insert_observation(&conn, "source-2-sealed", "ns");
        conn.execute(
            "UPDATE memories SET content = '', encrypted_envelope = ?1 WHERE id = ?2",
            rusqlite::params![vec![4_u8, 5, 6], &extra_src],
        )
        .expect("seal extra source");
        let refl_id = make_reflection(&conn, &[obs_id], "ns");
        let params = sjson!({
            "reflection_id": refl_id,
            "skill_name": "toctou-new-edge",
            "skill_description": "Must refuse newly linked sealed source.",
        });
        let err = super::handle_skill_promote_for_caller_with_hooks(
            &conn,
            &params,
            None,
            "ai:test",
            None,
            &crate::identity::object_owner::MutationPrincipal::Unbound,
            |c, member_id, reflection_id, read_caller| {
                super::read_and_recheck_unsealed_default(c, member_id, reflection_id, read_caller)
            },
            |c| {
                c.execute(
                    "INSERT INTO memory_links (source_id, target_id, relation, created_at, attest_level) \
                     VALUES (?1, ?2, 'reflects_on', ?3, 'unsigned')",
                    rusqlite::params![&refl_id, &extra_src, chrono::Utc::now().to_rfc3339()],
                )?;
                Ok(())
            },
        )
        .expect_err("newly linked sealed source must refuse");
        assert!(
            err.downcast_ref::<crate::export_sealed::SealedExportRefused>()
                .is_some(),
            "must carry typed SealedExportRefused root: {err:#}"
        );
        assert_eq!(err.to_string(), expected_sealed_msg(&extra_src));
        assert_eq!(skill_table_counts(&conn), (0, 0));
    }

    /// #10180 / #10181 — reader returning wrong `memory.id` or pre-commit
    /// content mutation MUST refuse with exact identity / version mismatch text
    /// and leave zero skill rows.
    #[test]
    fn toctou_identity_and_version_mismatch_refuse_promote_10180_10181() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        // Wrong id substituted by reader.
        {
            let (conn, _dir) = open_db();
            let obs_id = insert_observation(&conn, "source", "ns");
            let refl_id = make_reflection(&conn, &[obs_id.clone()], "ns");
            let other_id = make_reflection(&conn, &[obs_id], "ns-other");
            let params = sjson!({
                "reflection_id": refl_id,
                "skill_name": "wrong-id-skill",
                "skill_description": "Must refuse wrong id.",
            });
            let err = super::handle_skill_promote_for_caller_with_hooks(
                &conn,
                &params,
                None,
                "ai:test",
                None,
                &crate::identity::object_owner::MutationPrincipal::Unbound,
                |c, member_id, reflection_id, read_caller| {
                    super::super::export_reflection::sealed_recheck::read_and_recheck_unsealed_member(
                        c,
                        member_id,
                        reflection_id,
                        read_caller,
                        |ic, _mid, rid, rc| {
                            super::super::export_reflection::read_reflection_member_for_test(
                                ic, &other_id, rid, rc,
                            )
                        },
                    )
                },
                |_| Ok(()),
            )
            .expect_err("wrong id must refuse");
            assert_eq!(
                err.to_string(),
                super::super::export_reflection::row_identity_mismatch_msg(&refl_id, &other_id)
            );
            assert_eq!(skill_table_counts(&conn), (0, 0));
        }

        // Pre-commit content mutation on reflection.
        {
            let (conn, _dir) = open_db();
            let obs_id = insert_observation(&conn, "source", "ns");
            let refl_id = make_reflection(&conn, &[obs_id], "ns");
            let params = sjson!({
                "reflection_id": refl_id,
                "skill_name": "mutated-content-skill",
                "skill_description": "Must refuse pre-commit mutation.",
            });
            let err = super::handle_skill_promote_for_caller_with_hooks(
                &conn,
                &params,
                None,
                "ai:test",
                None,
                &crate::identity::object_owner::MutationPrincipal::Unbound,
                |c, member_id, reflection_id, read_caller| {
                    super::read_and_recheck_unsealed_default(
                        c,
                        member_id,
                        reflection_id,
                        read_caller,
                    )
                },
                |c| {
                    c.execute(
                        "UPDATE memories SET content = 'mutated-mid-flight' WHERE id = ?1",
                        rusqlite::params![&refl_id],
                    )?;
                    Ok(())
                },
            )
            .expect_err("pre-commit content mutation must refuse");
            assert_eq!(
                err.to_string(),
                super::super::export_reflection::row_version_mismatch_msg(&refl_id)
            );
            assert_eq!(skill_table_counts(&conn), (0, 0));
        }
    }

    /// #10178 / #10182 (R2 Finding 1a) — pre-commit unsealed hide (`scope=private`
    /// for another owner) or non-recall-visible lifecycle (`tombstoned` /
    /// `quarantined`) WITHOUT bumping `updated_at`/`version` MUST refuse inside
    /// `BEGIN IMMEDIATE` with typed `ReflectionNotFound(reflection_id)` and `(0, 0)`
    /// skill/resource rows.
    #[test]
    fn toctou_pre_commit_unsealed_hide_or_lifecycle_change_refuses_not_found_10182() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        enum HideMutation {
            ScopePrivateOtherOwner,
            TombstoneReflection,
            QuarantineSource,
        }
        for (label, kind) in [
            (
                "unsealed source hidden via private scope without version bump",
                HideMutation::ScopePrivateOtherOwner,
            ),
            (
                "unsealed reflection tombstoned without version bump",
                HideMutation::TombstoneReflection,
            ),
            (
                "unsealed source quarantined without version bump",
                HideMutation::QuarantineSource,
            ),
        ] {
            let (conn, _dir) = open_db();
            let obs_id = insert_observation(&conn, "source", "ns");
            let refl_id = make_reflection(&conn, &[obs_id.clone()], "ns");
            conn.execute(
                "UPDATE memories SET metadata = ?1 WHERE id IN (?2, ?3)",
                rusqlite::params![
                    r#"{"agent_id":"ai:alice","scope":"collective"}"#,
                    &obs_id,
                    &refl_id,
                ],
            )
            .expect("seed collective metadata");
            let params = sjson!({
                "reflection_id": refl_id,
                "skill_name": "toctou-unsealed-hide",
                "skill_description": "Must refuse unsealed hide.",
            });
            let err = super::handle_skill_promote_for_caller_with_hooks(
                &conn,
                &params,
                None,
                "ai:bob",
                Some("ai:bob"),
                &crate::identity::object_owner::MutationPrincipal::Unbound,
                |c, member_id, reflection_id, read_caller| {
                    super::read_and_recheck_unsealed_default(
                        c,
                        member_id,
                        reflection_id,
                        read_caller,
                    )
                },
                |c| {
                    match kind {
                        HideMutation::ScopePrivateOtherOwner => {
                            c.execute(
                                "UPDATE memories SET metadata = ?1 WHERE id = ?2",
                                rusqlite::params![
                                    r#"{"agent_id":"ai:alice","scope":"private"}"#,
                                    &obs_id,
                                ],
                            )?;
                        }
                        HideMutation::TombstoneReflection => {
                            c.execute(
                                "UPDATE memories SET lifecycle_state = 'tombstoned' WHERE id = ?1",
                                rusqlite::params![&refl_id],
                            )?;
                        }
                        HideMutation::QuarantineSource => {
                            c.execute(
                                "UPDATE memories SET lifecycle_state = 'quarantined' WHERE id = ?1",
                                rusqlite::params![&obs_id],
                            )?;
                        }
                    }
                    Ok(())
                },
            )
            .expect_err(label);
            assert!(
                err.downcast_ref::<crate::errors::ReflectionNotFound>()
                    .is_some(),
                "{label}: must carry typed ReflectionNotFound root: {err:#}"
            );
            assert_eq!(
                err.to_string(),
                format!("reflection not found: {refl_id}"),
                "{label}"
            );
            assert_eq!(skill_table_counts(&conn), (0, 0), "{label}");
        }
    }

    /// #10178 / #10182 (R2 Finding 1b) — newly linking a hidden unsealed
    /// `reflects_on` source before commit MUST refuse with typed
    /// `ReflectionNotFound(reflection_id)` (byte-identical to a newly linked
    /// hidden sealed source, zero oracle) and `(0, 0)` skill/resource rows.
    #[test]
    fn toctou_pre_commit_newly_linked_hidden_unsealed_source_matches_sealed_10182() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        let mut messages = Vec::new();
        for seal_extra in [false, true] {
            let (conn, _dir) = open_db();
            let obs_id = insert_observation(&conn, "source-1", "ns");
            let hidden_src = insert_observation(&conn, "source-2-hidden", "ns");
            let refl_id = make_reflection(&conn, &[obs_id.clone()], "ns");
            conn.execute(
                "UPDATE memories SET metadata = ?1 WHERE id IN (?2, ?3)",
                rusqlite::params![
                    r#"{"agent_id":"ai:alice","scope":"collective"}"#,
                    &obs_id,
                    &refl_id,
                ],
            )
            .expect("seed collective metadata");
            conn.execute(
                "UPDATE memories SET metadata = ?1 WHERE id = ?2",
                rusqlite::params![r#"{"agent_id":"ai:alice","scope":"private"}"#, &hidden_src],
            )
            .expect("mark extra source private");
            if seal_extra {
                conn.execute(
                    "UPDATE memories SET content = '', encrypted_envelope = ?1 WHERE id = ?2",
                    rusqlite::params![vec![7_u8, 8, 9], &hidden_src],
                )
                .expect("seal hidden source");
            }
            let params = sjson!({
                "reflection_id": refl_id,
                "skill_name": "toctou-hidden-edge",
                "skill_description": "Must refuse newly linked hidden source.",
            });
            let err = super::handle_skill_promote_for_caller_with_hooks(
                &conn,
                &params,
                None,
                "ai:bob",
                Some("ai:bob"),
                &crate::identity::object_owner::MutationPrincipal::Unbound,
                |c, member_id, reflection_id, read_caller| {
                    super::read_and_recheck_unsealed_default(
                        c,
                        member_id,
                        reflection_id,
                        read_caller,
                    )
                },
                |c| {
                    c.execute(
                        "INSERT INTO memory_links (source_id, target_id, relation, created_at, attest_level) \
                         VALUES (?1, ?2, 'reflects_on', ?3, 'unsigned')",
                        rusqlite::params![&refl_id, &hidden_src, chrono::Utc::now().to_rfc3339()],
                    )?;
                    Ok(())
                },
            )
            .expect_err("newly linked hidden source must refuse");
            assert!(
                err.downcast_ref::<crate::errors::ReflectionNotFound>()
                    .is_some(),
                "seal_extra={seal_extra}: must carry typed ReflectionNotFound root: {err:#}"
            );
            assert_eq!(err.to_string(), format!("reflection not found: {refl_id}"));
            assert_eq!(skill_table_counts(&conn), (0, 0));
            messages.push(err.to_string().replace(&refl_id, "<REFL_ID>"));
        }
        assert_eq!(
            messages[0], messages[1],
            "hidden unsealed and hidden sealed newly-linked sources must be byte-identical"
        );
    }

    /// #10178 / #10182 (R2 Finding 1c) — pre-commit in-place scope narrowing
    /// (`collective` -> `private` for the owner, preserving `updated_at`/`version`
    /// and staying readable by the owner) MUST refuse with exact
    /// `row_version_mismatch_msg` (because `RowVersion` binds normalized
    /// metadata) and leave `(0, 0)` skill/resource rows.
    #[test]
    fn toctou_pre_commit_scope_narrowing_without_version_bump_refuses_10182() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        for narrow_source in [false, true] {
            let (conn, _dir) = open_db();
            let obs_id = insert_observation(&conn, "source", "ns");
            let refl_id = make_reflection(&conn, &[obs_id.clone()], "ns");
            conn.execute(
                "UPDATE memories SET metadata = ?1 WHERE id IN (?2, ?3)",
                rusqlite::params![
                    r#"{"agent_id":"ai:alice","scope":"collective"}"#,
                    &obs_id,
                    &refl_id,
                ],
            )
            .expect("seed collective metadata");
            let victim_id = if narrow_source {
                obs_id.clone()
            } else {
                refl_id.clone()
            };
            let params = sjson!({
                "reflection_id": refl_id,
                "skill_name": "toctou-narrow-scope",
                "skill_description": "Must refuse in-place scope narrowing.",
            });
            let err = super::handle_skill_promote_for_caller_with_hooks(
                &conn,
                &params,
                None,
                "ai:alice",
                Some("ai:alice"),
                &crate::identity::object_owner::MutationPrincipal::Unbound,
                |c, member_id, reflection_id, read_caller| {
                    super::read_and_recheck_unsealed_default(
                        c,
                        member_id,
                        reflection_id,
                        read_caller,
                    )
                },
                |c| {
                    // In-place metadata narrowing WITHOUT bumping updated_at or version.
                    c.execute(
                        "UPDATE memories SET metadata = ?1 WHERE id = ?2",
                        rusqlite::params![
                            r#"{"agent_id":"ai:alice","scope":"private"}"#,
                            &victim_id,
                        ],
                    )?;
                    Ok(())
                },
            )
            .expect_err("in-place scope narrowing must refuse");
            assert_eq!(
                err.to_string(),
                super::super::export_reflection::row_version_mismatch_msg(&victim_id)
            );
            assert_eq!(skill_table_counts(&conn), (0, 0));
        }
    }
}

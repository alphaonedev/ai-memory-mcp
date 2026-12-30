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

use rusqlite::Connection;
use serde_json::{Value, json};

use crate::identity::keypair::AgentKeypair;
use crate::models::field_names;
use crate::param_names;

use super::export_reflection::sealed_recheck::{RecheckedRow, read_and_recheck_unsealed_default};
use super::skill_register::{resource_digest, validate_parameters_schema};

#[path = "skill_promote/steps.rs"]
mod steps;

use steps::{
    PromoteArgs, VerifiedSkillArtifacts, load_verified_promotion_inputs,
    register_and_format_outcome,
};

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
    .map_err(|error| crate::error_text::mcp_foreign_err("skill_promote_from_reflection", error))
}

/// Shared SQLite promotion body. HTTP preserves its authenticated actor separately
/// from the enrolled-admin read exemption; MCP preserves its unset-identity posture.
/// `principal` is the #8771/#8772 owner-gate principal for superseding an
/// existing lineage head (the admin-gated HTTP route passes `Granted`).
pub fn handle_skill_promote_for_caller(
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
#[allow(clippy::too_many_arguments)]
fn handle_skill_promote_for_caller_with_hooks<R, B>(
    conn: &Connection,
    params: &Value,
    active_keypair: Option<&AgentKeypair>,
    caller: &str,
    read_caller: Option<&str>,
    principal: &crate::identity::object_owner::MutationPrincipal,
    read_rechecked: R,
    before_commit_tx: B,
) -> anyhow::Result<Value>
where
    R: FnMut(&Connection, &str, &str, Option<&str>) -> anyhow::Result<RecheckedRow>,
    B: FnOnce(&Connection) -> anyhow::Result<()>,
{
    let args = parse_promote_args(params)?;
    let inputs = load_verified_promotion_inputs(
        conn,
        args.reflection_id,
        args.skill_name,
        read_caller,
        read_rechecked,
    )?;
    let artifacts =
        build_verified_skill_artifacts(&inputs.reflection, &inputs.sources, &args, caller)?;

    // Test hook seam (no-op in production) positioned right between the read
    // snapshot and `register_core_with_precommit`'s `BEGIN IMMEDIATE` write lock.
    before_commit_tx(conn)?;

    register_and_format_outcome(
        conn,
        &args,
        &inputs,
        artifacts,
        active_keypair,
        caller,
        read_caller,
        principal,
    )
}

/// Parse and fail-closed-validate promotion request parameters BEFORE any DB work.
/// Kept in root `skill_promote.rs` so `mcp_handler_params_subset_of_schema` (#3171)
/// binds every `params` read to `SkillPromoteFromReflectionTool`'s 5-property schema.
fn parse_promote_args(params: &Value) -> anyhow::Result<PromoteArgs<'_>> {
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

    Ok(PromoteArgs {
        reflection_id,
        skill_name,
        skill_description,
        parameters_schema,
    })
}

/// Build the SKILL.md body, per-source resources, metadata, and resource digests
/// ONLY from rows proven via [`RecheckedRow`] (#10178, #10182, CBC-03/05).
/// Passing a raw `Memory` that bypassed `sealed_recheck` is a compile error (`E0308`).
fn build_verified_skill_artifacts(
    reflection: &RecheckedRow,
    sources: &[RecheckedRow],
    args: &PromoteArgs<'_>,
    caller: &str,
) -> anyhow::Result<VerifiedSkillArtifacts> {
    let PromoteArgs {
        reflection_id,
        skill_name,
        skill_description,
        parameters_schema,
    } = *args;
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

use crate::tool_schema::McpTool;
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
        crate::tool_schema::tool_names::MEMORY_SKILL_PROMOTE_FROM_REFLECTION
    }
    fn description() -> &'static str {
        "Promote a Reflection into a reusable Agent Skill."
    }
    fn docs() -> &'static str {
        "L2-6 (#671): reflection (depth>=namespace.governance.skill_promotion_min_depth, default 1) -> SKILL.md. Each reflects_on source -> references/source_{i}.md. Frontmatter preserves derived_from_reflection_id + original_reflection_depth. Promote->export->register => identical SHA-256. Refuses depth-0. #3551: admits the reflection and every source before rendering, auditing or registration; hidden/missing sources refuse alike, with no deleted-source stubs. metadata.promoted_by records the resolved actor. HTTP promotion remains SQLite-only (PostgreSQL 501, #2804)."
    }
    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<SkillPromoteFromReflectionRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Other.name()
    }
}

#[cfg(test)]
#[path = "skill_promote/tests_toctou.rs"]
mod tests_toctou;

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_skill_promote_from_reflection`.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;
    use crate::parity_test_helpers::{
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

    pub fn open_db() -> (rusqlite::Connection, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("promote.db");
        let conn = db::open(&path).expect("db open");
        (conn, dir)
    }

    pub fn insert_observation(conn: &rusqlite::Connection, title: &str, ns: &str) -> String {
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
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        };
        db::insert(conn, &m).expect("insert observation")
    }

    pub fn make_reflection(conn: &rusqlite::Connection, sources: &[String], ns: &str) -> String {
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
            crate::error_text::mcp_foreign_err("issue_6133", err),
            "skill lineage 'ns/retire-me' is retired; unretire before re-registering"
        );
    }

    /// #6133: only the retired-lineage text is lifted to a typed refusal; any
    /// other `register_core` string (foreign serialization text) stays foreign.
    #[test]
    fn issue_6133_other_register_core_strings_stay_foreign() {
        let _agent_id_env_lock = crate::identity::agent_id_env_test_lock();
        let foreign = steps::register_core_error(crate::skill_register::RegisterCoreError::Text(
            "zstd compress error: /srv/tenant/x EACCES".into(),
        ));
        assert_eq!(
            crate::error_text::mcp_foreign_err("issue_6133", foreign),
            crate::error_text::DB_ERROR_TEXT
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
}

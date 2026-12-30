// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Internal promotion pipeline steps for `memory_skill_promote_from_reflection`:
//! snapshot-verified reflection/source loading, `reflects_on` edge collection,
//! registration with in-lock sealed recheck, audit logging, response shaping,
//! and `register_core` error classification.

use anyhow::Context as _;
use rusqlite::{Connection, OptionalExtension as _};
use serde_json::{Value, json};

use ai_memory_core::models::verifier_kind::{QuorumProfile, VerifierKind};
use ai_memory_sal::sal_v110::{
    DEFAULT_DELTA_CLAMP_FIXED, SkillOutcomeSample, fold_skill_outcomes, server_now_epoch_secs,
};

use crate::export_reflection::row_version_mismatch_msg;
use crate::export_reflection::sealed_recheck::{RecheckedRow, classify_member_for_recheck};
use crate::identity::keypair::AgentKeypair;
use crate::identity::object_owner::MutationPrincipal;
use crate::models::{MemoryKind, MemoryLinkRelation, field_names};
use crate::skill_register::{
    RegisterCoreError, RegisterResult, SupersedeGuard, register_core_with_precommit,
};

/// Compiled default for `governance.skill_promotion_min_depth` when the
/// namespace governance blob does not override it. A reflection at
/// depth 1 represents one level of synthesised insight on top of raw
/// observations — the minimum surface that carries any reusable
/// signal. Depth 0 is the kill-switch refusal (no insight to promote).
const DEFAULT_SKILL_PROMOTION_MIN_DEPTH: u32 = 1;

/// Suffix of the one first-party refusal `register_core` raises as a bare
/// `String` (`skill lineage '<ns>/<name>' is retired; ...`, #2024).
const RETIRED_LINEAGE_REFUSAL_SUFFIX: &str = "is retired; unretire before re-registering";

/// Validated arguments extracted from a promote request payload.
pub(super) struct PromoteArgs<'a> {
    pub(super) reflection_id: &'a str,
    pub(super) skill_name: &'a str,
    pub(super) skill_description: &'a str,
    pub(super) parameters_schema: Option<&'a Value>,
}

/// Snapshot-verified reflection, its sorted `reflects_on` target ids, and
/// every source row proven via [`RecheckedRow`] (#10178, #10182).
pub(super) struct VerifiedPromotionInputs {
    pub(super) reflection: RecheckedRow,
    pub(super) source_ids: Vec<String>,
    pub(super) sources: Vec<RecheckedRow>,
}

/// Rendered SKILL.md body, per-source resources, metadata, and resource digests
/// constructed exclusively from [`RecheckedRow`] values (#10178, #10182).
pub(super) struct VerifiedSkillArtifacts {
    pub(super) resources: Vec<(String, String, Vec<u8>)>,
    pub(super) body: String,
    pub(super) metadata: Value,
    pub(super) res_digests: Vec<Vec<u8>>,
}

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

/// v1.1.0 (#10765, #10806) — gate `memory_skill_promote_from_reflection` on
/// persisted `skill_outcomes` and active rollback quarantine (`CV-B6`).
///
/// Refuses promotion fail-closed when the live head skill for `(namespace, name)`
/// is in active quarantine cooldown (`quarantined_until > now`) or when
/// independent anti-echo `skill_outcomes` evidence shows a failing majority or
/// net negative score delta. Brand-new skills (no prior head) or skills with
/// zero recorded outcomes pass cleanly.
pub(super) fn enforce_skill_outcomes_promotion_gate(
    conn: &Connection,
    namespace: &str,
    skill_name: &str,
) -> anyhow::Result<()> {
    let head: Option<(String, Option<i64>)> = conn
        .query_row(
            "SELECT id, quarantined_until \
             FROM skills \
             WHERE namespace = ?1 AND name = ?2 AND superseded_by IS NULL \
             ORDER BY created_at DESC, id DESC \
             LIMIT 1",
            rusqlite::params![namespace, skill_name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .context("checking live skill head for skill_outcomes promotion gate")?;

    let Some((head_id, quarantined_until_opt)) = head else {
        return Ok(());
    };

    if let Some(q_until) = quarantined_until_opt.and_then(|v| u64::try_from(v).ok()) {
        let now = server_now_epoch_secs();
        if now < q_until {
            return Err(crate::errors::refusal(format!(
                "skill '{namespace}/{skill_name}' (head '{head_id}') is in active rollback \
                 quarantine until epoch {q_until}; promotion refused by skill_outcomes gate"
            )));
        }
    }

    let mut samples = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT verifier_kind, model_family, verifier_pubkey, family_attested, \
                        pass, score_delta_fixed \
                 FROM skill_outcomes \
                 WHERE skill_id = ?1 \
                 ORDER BY created_at ASC, id ASC",
            )
            .context("preparing skill_outcomes query for promotion gate")?;
        let rows = stmt.query_map(rusqlite::params![&head_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, i64>(4)? != 0,
                r.get::<_, i64>(5)?,
            ))
        })?;
        for row in rows {
            let (vk_i64, model_family, verifier_pubkey, family_attested, pass, score_delta_fixed) =
                row?;
            let vk_byte = u8::try_from(vk_i64).context("skill_outcomes.verifier_kind range")?;
            let verifier_kind = VerifierKind::from_byte(vk_byte)?;
            samples.push(SkillOutcomeSample {
                verifier_kind,
                model_family,
                verifier_pubkey,
                family_attested,
                pass,
                score_delta_fixed,
            });
        }
    }

    if samples.is_empty() {
        return Ok(());
    }

    let profile =
        QuorumProfile::for_deployment(ai_memory_security::security_profile::is_asi_hard(), false);
    let folded = fold_skill_outcomes(&samples, profile, DEFAULT_DELTA_CLAMP_FIXED);
    if folded.independent_count > 0
        && (folded.negative_count.saturating_mul(2) > folded.independent_count
            || folded.net_delta_fixed < 0)
    {
        return Err(crate::errors::refusal(format!(
            "skill '{namespace}/{skill_name}' blocked from reflection promotion by \
             skill_outcomes gate: independent_count={}, negative_count={}, \
             net_delta_fixed={}",
            folded.independent_count, folded.negative_count, folded.net_delta_fixed,
        )));
    }
    Ok(())
}

/// Fetch + recheck the reflection and every `reflects_on` source inside ONE
/// SQLite read snapshot (`with_read_snapshot`), proving every member via
/// [`RecheckedRow`] BEFORE any skill artifact is rendered or registered
/// (#10178, #10182).
pub(super) fn load_verified_promotion_inputs<R>(
    conn: &Connection,
    reflection_id: &str,
    skill_name: &str,
    read_caller: Option<&str>,
    mut read_rechecked: R,
) -> anyhow::Result<VerifiedPromotionInputs>
where
    R: FnMut(&Connection, &str, &str, Option<&str>) -> anyhow::Result<RecheckedRow>,
{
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

            enforce_skill_outcomes_promotion_gate(
                snap_conn,
                &reflection.as_memory().namespace,
                skill_name,
            )?;

            let source_ids = collect_sorted_source_ids(snap_conn, reflection_id)?;

            // Admit and recheck EVERY source inside the same snapshot before
            // rendering any resource, auditing, signing, or registering.
            let mut sources = Vec::with_capacity(source_ids.len());
            for id in &source_ids {
                sources.push(read_rechecked(snap_conn, id, reflection_id, read_caller)?);
            }
            Ok((reflection, source_ids, sources))
        })?;

    Ok(VerifiedPromotionInputs {
        reflection,
        source_ids,
        sources,
    })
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

/// Register the verified skill artifacts through `register_core_with_precommit`
/// (re-verifying under `BEGIN IMMEDIATE`), record the governance audit decision,
/// and shape the MCP/HTTP JSON response envelope.
#[allow(clippy::too_many_arguments)]
pub(super) fn register_and_format_outcome(
    conn: &Connection,
    args: &PromoteArgs<'_>,
    inputs: &VerifiedPromotionInputs,
    artifacts: VerifiedSkillArtifacts,
    active_keypair: Option<&AgentKeypair>,
    caller: &str,
    read_caller: Option<&str>,
    principal: &MutationPrincipal,
) -> anyhow::Result<Value> {
    let sources_attached = artifacts.resources.len();

    // license is hard-coded to "Apache-2.0" per the L2-6 contract — a
    // promoted reflection is a derivative work of the source memories,
    // which themselves carry no per-row license; the project's Apache-2.0
    // umbrella applies. Callers who need a different license must
    // re-register the exported folder with an explicit value.
    let license = Some("Apache-2.0");
    let compatibility: Option<&str> = None;
    let allowed_tools: Vec<String> = Vec::new();

    let reflection_mem = inputs.reflection.as_memory();
    let RegisterResult {
        id: skill_id,
        digest,
        superseded,
        version,
    } = register_core_with_precommit(
        conn,
        &reflection_mem.namespace,
        args.skill_name,
        args.skill_description,
        license,
        compatibility,
        &allowed_tools,
        &artifacts.metadata,
        artifacts.body.as_bytes(),
        artifacts.res_digests,
        &artifacts.resources,
        active_keypair,
        principal,
        // #8832 — promote's binding is substrate-derived, so its supersede
        // rule is unchanged (the shadow guard is the register path's).
        SupersedeGuard::Unguarded,
        |tx_conn| {
            // #10178 / #10182 — re-verify under the exclusive `BEGIN IMMEDIATE`
            // write lock that neither the reflection nor any `reflects_on` source
            // was sealed, hidden, mutated, or newly linked since the read snapshot.
            inputs.reflection.verify_unchanged_unsealed(
                tx_conn,
                args.reflection_id,
                read_caller,
            )?;
            let current_source_ids = collect_sorted_source_ids(tx_conn, args.reflection_id)?;
            if current_source_ids != inputs.source_ids {
                for id in &current_source_ids {
                    classify_member_for_recheck(tx_conn, id, args.reflection_id, read_caller)?;
                }
                return Err(crate::errors::refusal(row_version_mismatch_msg(
                    args.reflection_id,
                )));
            }
            enforce_skill_outcomes_promotion_gate(
                tx_conn,
                &reflection_mem.namespace,
                args.skill_name,
            )?;
            for src in &inputs.sources {
                src.verify_unchanged_unsealed(tx_conn, args.reflection_id, read_caller)?;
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
            .ident(field_names::REFLECTION_ID, args.reflection_id)
            .ident(field_names::SKILL_NAME, args.skill_name),
    );

    let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    let outcome = PromoteOutcome {
        skill_id,
        digest_hex,
        namespace: reflection_mem.namespace.clone(),
        name: args.skill_name.to_string(),
        reflection_id: args.reflection_id.to_string(),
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

/// #6133 - lift a `register_core` string error onto the typed `anyhow` chain.
///
/// The retired-lineage refusal is our own actionable text, so it is planted
/// as a typed `refusal` (copying the precedent at the minimum-depth refusal
/// above) and reaches the caller verbatim on MCP and HTTP. Every other
/// `register_core` string stays untyped: it is either already-sanitized
/// `mcp_foreign_err` output or foreign serialization / compression text,
/// and must keep classifying as foreign so it is withheld (ERRORS-15).
pub(super) fn register_core_error(error: RegisterCoreError) -> anyhow::Error {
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

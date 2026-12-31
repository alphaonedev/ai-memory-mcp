// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Input parsing, validation, and `Memory` construction for `cli::store`.

use super::args::StoreArgs;
use crate::models::{ConfidenceSource, Tier};
use crate::{config, identity, models, validate};
use anyhow::Result;
use chrono::{Duration, Utc};
use std::path::PathBuf;

/// Validated, pre-attestation store request derived from [`StoreArgs`].
pub(super) struct PreparedStore {
    pub(super) mem: models::Memory,
    pub(super) agent_id: String,
    pub(super) scope: Option<String>,
    pub(super) sign: bool,
    pub(super) allow_claimed: bool,
    pub(super) write_v2: Option<PathBuf>,
    pub(super) capability: Option<String>,
    pub(super) capability_file: Option<PathBuf>,
    pub(super) on_conflict: crate::mcp::tools::OnConflictMode,
}

/// Resolve the content payload: literal `-` means read stdin via the
/// supplied callback, anything else is a literal string.
///
/// Extracted as a free fn so unit tests can supply a fake stdin reader
/// without touching the process's actual stdin.
pub(crate) fn resolve_content<F>(spec: &str, stdin_reader: F) -> Result<String>
where
    F: FnOnce() -> Result<String>,
{
    if spec == "-" {
        stdin_reader()
    } else {
        Ok(spec.to_string())
    }
}

/// Read all of stdin to a `String`. Default reader for `resolve_content`.
fn read_stdin_to_string() -> Result<String> {
    use std::io::Read as _;
    let mut buf = String::new();
    std::io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

/// Parse and validate all CLI fields before constructing the candidate `Memory`.
pub(super) fn prepare_store(
    args: StoreArgs,
    resolved_ttl: &config::ResolvedTtl,
    cli_agent_id: Option<&str>,
) -> Result<PreparedStore> {
    // v1.0.0 #3130 — already fail-closed; routed through the shared
    // `Tier::parse_strict` so the refusal wording is single-sourced.
    let tier = Tier::parse_strict(&args.tier).map_err(|e| anyhow::anyhow!(e))?;
    // #1590 — explicit --namespace > configured [storage].default_namespace
    // > git remote > cwd basename > "global" (see `cli::helpers`).
    let namespace = crate::cli::helpers::resolve_namespace(args.namespace);
    // #1591 — keep caller-omission observable for truthful provenance.
    let confidence = args.confidence.unwrap_or(models::DEFAULT_CONFIDENCE);
    let content = resolve_content(&args.content, read_stdin_to_string)?;
    let tags: Vec<String> = args
        .tags
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    // Validate all fields before touching the DB
    validate::validate_title(&args.title)?;
    validate::validate_content(&content)?;
    validate::validate_namespace(&namespace)?;
    // #2357 (W1A4-08) — CLI store validates inline; consult the R22 reserved
    // write-namespace refusal so the CLI surface matches HTTP `validate_create`.
    validate::reject_reserved_write_namespace(&namespace)?;
    validate::validate_source(&args.source)?;
    validate::validate_tags(&tags)?;
    validate::validate_priority(args.priority)?;
    validate::validate_confidence(confidence)?;
    validate::validate_expires_at(args.expires_at.as_deref())?;
    validate::validate_ttl_secs(args.ttl_secs)?;

    // #3422 — mint the row's timestamps at MICROSECOND precision, the one
    // rendering both storage backends round-trip byte-for-byte. `--sign`
    // commits to `created_at` as TEXT and postgres `TIMESTAMPTZ` cannot store
    // chrono's nanoseconds, so a nanosecond-precision stamp yields a signature
    // that can never be re-derived once the row federates to a postgres peer
    // (`identity::attest::sign_memory_write` now refuses to mint one).
    let now = crate::storage::truncate_to_microseconds(Utc::now());
    let expires_at = args.expires_at.or_else(|| {
        args.ttl_secs
            .or(resolved_ttl.ttl_for_tier(&tier))
            .map(|s| (now + Duration::seconds(s)).to_rfc3339())
    });
    let agent_id = identity::resolve_agent_id(cli_agent_id, None)?;
    let mut metadata = models::default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String(agent_id.clone()),
        );
    }
    if let Some(ref s) = args.scope {
        validate::validate_scope(s)?;
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert("scope".to_string(), serde_json::Value::String(s.clone()));
        }
    }
    if let Some(ref raw_due) = args.review_due_at {
        let canon = crate::models::review_due::validate_review_due_at(raw_due)
            .map_err(|e| anyhow::anyhow!("invalid --review-due-at: {e}"))?;
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert(
                crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                serde_json::Value::String(canon),
            );
        }
    }

    // v0.7.0 F2.3 (#1427) — Form-4 + Form-6 caller-supplied fields.
    // Validate each before constructing the Memory; clap-side validation
    // is permissive (Option<String>) and the validator carries the
    // canonical wire-shape error messages (see validate::validate_*).
    let memory_kind = match args.kind.as_deref() {
        None => crate::models::MemoryKind::Observation,
        Some(s) => crate::models::MemoryKind::from_str(s).ok_or_else(|| {
            anyhow::anyhow!(
                "invalid --kind '{s}' (expected one of: observation, reflection, persona, \
                 concept, entity, claim, relation, event, conversation, decision)"
            )
        })?,
    };
    // v1.0.0 (#1945, spec §4) — epistemic-typing provenance. The CLI does
    // not run the auto-classify hook (MCP-only), so the kind is either
    // caller-`declared` (`--kind`) or the `channel_derived` system default.
    if args.kind.is_some() {
        crate::models::KindProvenance::Declared.stamp(&mut metadata);
    } else {
        crate::models::KindProvenance::ChannelDerived.stamp(&mut metadata);
    }
    let citations: Vec<crate::models::Citation> = match args.citations.as_deref() {
        None => Vec::new(),
        Some(s) => {
            let parsed: Vec<crate::models::Citation> = serde_json::from_str(s)
                .map_err(|e| anyhow::anyhow!("invalid --citations JSON: {e}"))?;
            for c in &parsed {
                validate::validate_citation(c)
                    .map_err(|e| anyhow::anyhow!("invalid --citations entry: {e}"))?;
            }
            parsed
        }
    };
    let source_uri = match args.source_uri.as_deref() {
        None => None,
        Some(s) => {
            validate::validate_source_uri(s)
                .map_err(|e| anyhow::anyhow!("invalid --source-uri: {e}"))?;
            Some(s.to_string())
        }
    };
    let source_span: Option<crate::models::SourceSpan> = match args.source_span.as_deref() {
        None => None,
        Some(s) => {
            let parsed: crate::models::SourceSpan = serde_json::from_str(s)
                .map_err(|e| anyhow::anyhow!("invalid --source-span JSON: {e}"))?;
            validate::validate_source_span(&parsed)
                .map_err(|e| anyhow::anyhow!("invalid --source-span: {e}"))?;
            Some(parsed)
        }
    };

    // #2258 / #1834 — caller-supplied claim-bitemporal VALID-time bounds.
    // Validated as RFC3339 up front (a non-RFC3339 bound would silently
    // mis-filter at `valid_at` recall time). `valid_from` is stamped at create
    // and preserved immutably on upsert by the persist layer; `valid_until`
    // stays updatable via `ai-memory update`.
    let valid_from = match args.valid_from.as_deref() {
        None => None,
        Some(s) => {
            validate::validate_valid_at(s)
                .map_err(|e| anyhow::anyhow!("invalid --valid-from: {e}"))?;
            Some(s.to_string())
        }
    };
    let valid_until = match args.valid_until.as_deref() {
        None => None,
        Some(s) => {
            validate::validate_valid_at(s)
                .map_err(|e| anyhow::anyhow!("invalid --valid-until: {e}"))?;
            Some(s.to_string())
        }
    };
    let authority_origin = match args.authority_origin.as_deref() {
        None => crate::models::AuthorityOrigin::default(),
        Some(raw) => {
            let parsed =
                crate::models::AuthorityOrigin::parse_str(raw.trim()).ok_or_else(|| {
                    anyhow::anyhow!(
                        "invalid --authority-origin '{raw}': expected one of operator_directive, \
                     verified_evidence, agent_inference, peer_agent, external_untrusted"
                    )
                })?;
            let is_operator = crate::identity::is_admin_agent(&agent_id);
            crate::models::validate_authority_origin_write(parsed, is_operator)
                .map_err(anyhow::Error::msg)?;
            parsed
        }
    };
    let falsifiers: Vec<crate::models::Falsifier> = match args.falsifiers.as_deref() {
        None => Vec::new(),
        Some(raw) => {
            let parsed: Vec<crate::models::Falsifier> = serde_json::from_str(raw)
                .map_err(|e| anyhow::anyhow!("invalid --falsifiers JSON: {e}"))?;
            validate::validate_falsifiers(&parsed)
                .map_err(|e| anyhow::anyhow!("invalid --falsifiers: {e}"))?;
            parsed
        }
    };

    let mem = models::Memory {
        cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
        valid_from,
        valid_until,
        id: uuid::Uuid::new_v4().to_string(),
        tier,
        namespace,
        title: args.title,
        content,
        tags,
        priority: args.priority.clamp(1, 10),
        confidence: confidence.clamp(0.0, 1.0),
        source: args.source,
        access_count: 0,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        last_accessed_at: None,
        expires_at,
        metadata,
        reflection_depth: 0,
        memory_kind,
        entity_id: args.entity_id,
        persona_version: None,
        citations,
        source_uri,
        source_span,
        // #1591 — truthful provenance: only an explicit --confidence
        // is `caller_provided`; the compiled fallback is `default`.
        confidence_source: if args.confidence.is_some() {
            ConfidenceSource::CallerProvided
        } else {
            ConfidenceSource::Default
        },
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin,
        falsifiers,
    };

    let on_conflict =
        crate::mcp::tools::OnConflictMode::parse(args.on_conflict.as_deref().unwrap_or("merge"))
            .map_err(|e| anyhow::anyhow!(e))?;

    Ok(PreparedStore {
        mem,
        agent_id,
        scope: args.scope,
        sign: args.sign,
        allow_claimed: args.allow_claimed,
        write_v2: args.write_v2,
        capability: args.capability,
        capability_file: args.capability_file,
        on_conflict,
    })
}

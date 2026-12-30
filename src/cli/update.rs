// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `cmd_update` migration. See `cli::store` for the design pattern.

use crate::cli::CliOutput;
use crate::{db, validate};
use anyhow::Result;
use clap::Args;
use std::path::Path;

#[derive(Args)]
pub struct UpdateArgs {
    pub id: String,
    #[arg(long, short = 'T', allow_hyphen_values = true)]
    pub title: Option<String>,
    #[arg(long, short, allow_hyphen_values = true)]
    pub content: Option<String>,
    /// #1974/#2079 content patch: raw text appended to the end of the current
    /// content (verbatim, no separator). Mutually exclusive with `--content`
    /// and the `--content-replace-*` pair; an empty fragment is rejected.
    #[arg(long, allow_hyphen_values = true)]
    pub content_append: Option<String>,
    /// #1974/#2079 content patch: substring to replace in the current content.
    /// MUST occur exactly once (0 or >1 matches → typed error, never a silent
    /// first-match). Requires `--content-replace-to`; mutually exclusive with
    /// `--content` / `--content-append`.
    #[arg(long, allow_hyphen_values = true)]
    pub content_replace_from: Option<String>,
    /// #1974/#2079 content patch: replacement text for the unique
    /// `--content-replace-from` match (may be empty = deletion). Requires
    /// `--content-replace-from`.
    #[arg(long, allow_hyphen_values = true)]
    pub content_replace_to: Option<String>,
    #[arg(long, short)]
    pub tier: Option<String>,
    #[arg(long, short)]
    pub namespace: Option<String>,
    #[arg(long)]
    pub tags: Option<String>,
    #[arg(long, short)]
    pub priority: Option<i32>,
    #[arg(long)]
    pub confidence: Option<f64>,
    /// Expiry timestamp (RFC3339), or empty string to clear
    #[arg(long)]
    pub expires_at: Option<String>,
    /// v1.1.0 #10817 — RFC 3339 parked-note review trigger timestamp (empty string clears).
    #[arg(long)]
    pub review_due_at: Option<String>,
    /// v0.7.0 F2.4 (#1428) — JSON metadata object. REPLACES the existing
    /// `metadata` blob, but PRESERVES the immutable provenance keys
    /// (`agent_id` / `derived_from` / `consolidated_from_agents`) and the
    /// substrate-stamped attestation keys (`attest_level` / `write_signature` /
    /// `kind_provenance` / `version_vector`) from the current row (#3015), so a
    /// patch cannot silently strip a row's authorship or attestation. Pass
    /// `'{"scope":"team"}'`. Validates as a JSON object.
    #[arg(long)]
    pub metadata: Option<String>,
    /// v0.7.0 F2.4 (#1428) — Form-4 first-class URI pointer. Accepted
    /// schemes: `uri:` / `doc:` / `file:`. Validates through
    /// `crate::validate::validate_source_uri`.
    #[arg(long)]
    pub source_uri: Option<String>,
    /// #1834 claim-bitemporal: close/move the claim's valid_until (RFC3339).
    /// valid_from is immutable (the genesis assertion instant).
    #[arg(long)]
    pub valid_until: Option<String>,
    /// v0.7.0 F2.4 (#1428) — optimistic-concurrency gate per #884.
    /// When set, the update only proceeds if the row's current
    /// `version` field matches; mismatch returns VERSION_CONFLICT.
    /// Unset (legacy CLI behaviour) skips the gate.
    #[arg(long)]
    pub expected_version: Option<i64>,
    /// v1.1.0 (`#10838`) — optional authority origin update (fail-closed
    /// against non-operator taint laundering or `operator_directive` escalation).
    #[arg(long = "authority-origin", value_name = "ORIGIN")]
    pub authority_origin: Option<String>,
    /// v1.1.0 (`#10835`) — replacement JSON array of structured falsifiers.
    #[arg(long = "falsifiers", value_name = "JSON")]
    pub falsifiers: Option<String>,
}

/// `update` handler.
pub fn run(
    db_path: &Path,
    args: &UpdateArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    use crate::models::Tier;
    validate::validate_id(&args.id)?;
    // v1.0.0 #2572 — REFUSE this write on a Postgres store (see `refuse_pg_store`).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "update", out)?;
    let db_path = db_path.as_path();
    let conn = db::open(db_path)?;
    let resolved_id = if db::get(&conn, &args.id)?.is_some() {
        args.id.clone()
    } else if let Some(mem) = db::get_by_prefix(&conn, &args.id)? {
        mem.id
    } else {
        writeln!(out.stderr, "{}", crate::errors::msg::not_found(&args.id))?;
        std::process::exit(1);
    };
    // v1.0.0 #3130 — FAIL CLOSED on an unrecognised `--tier`. `None`
    // means "leave the tier alone" on this path, so a typo silently
    // NO-OPed the retier the operator asked for and still reported
    // success (a short-tier row the operator believed was promoted to
    // long is then GC'd on schedule — the same data-loss class).
    let tier = Tier::parse_optional(args.tier.as_deref()).map_err(|e| anyhow::anyhow!(e))?;
    let tags: Option<Vec<String>> = args.tags.as_ref().map(|t| {
        t.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    });
    // #1974/#2079 — opt-in content-patch primitive (CLI parity with the MCP
    // `memory_update` surface). Assemble the FULL replacement content from the
    // CURRENT stored content plus a single append XOR unique-match replace op,
    // then thread the result through the SAME `validate_content` (empty-reject
    // + secret-screen of the RESULT) and version-gated CAS a full-content
    // update takes — so the patch is a pre-step, not a new write path. The read
    // pins the version the content was assembled against and threads it as
    // `expected_version` (TOCTOU fail-close: a concurrent write between the read
    // and the CAS surfaces as a VERSION_CONFLICT); a caller-supplied
    // `--expected-version` must agree with the observed version, else it is
    // rejected here before any write.
    let mut expected_version = args.expected_version;
    let patch = crate::content_patch::ContentPatch {
        append: args.content_append.as_deref(),
        replace_from: args.content_replace_from.as_deref(),
        replace_to: args.content_replace_to.as_deref(),
    };
    let patched_content: Option<String> = if patch.is_active() {
        if args.content.is_some() {
            return Err(anyhow::anyhow!(
                "content cannot be combined with content_append/content_replace_* (full replacement and patch are mutually exclusive)"
            ));
        }
        let current = db::get(&conn, &resolved_id)?
            .ok_or_else(|| anyhow::anyhow!("{}", crate::errors::msg::not_found(&args.id)))?;
        if let Some(expected) = expected_version
            && expected != current.version
        {
            return Err(anyhow::anyhow!(
                "VERSION_CONFLICT: expected version {expected}, current is {}",
                current.version
            ));
        }
        expected_version = Some(current.version);
        Some(
            patch
                .apply(&current.content)
                .map_err(|e| anyhow::anyhow!("{e}"))?,
        )
    } else {
        None
    };
    // The patched result (when present) is the effective content for the rest
    // of the flow — validation and the CAS both see it.
    let effective_content: Option<&str> = patched_content.as_deref().or(args.content.as_deref());
    if let Some(ref t) = args.title {
        validate::validate_title(t)?;
    }
    if let Some(c) = effective_content {
        validate::validate_content(c)?;
    }
    if let Some(ref ns) = args.namespace {
        validate::validate_namespace(ns)?;
        // #2357 (W1A4-08) — namespace MOVE = caller write into the target
        // namespace; consult the R22 reserved-namespace refusal.
        validate::reject_reserved_write_namespace(ns)?;
    }
    if let Some(ref tags) = tags {
        validate::validate_tags(tags)?;
    }
    if let Some(p) = args.priority {
        validate::validate_priority(p)?;
    }
    if let Some(c) = args.confidence {
        validate::validate_confidence(c)?;
    }
    if let Some(ref ts) = args.expires_at
        && !ts.is_empty()
    {
        validate::validate_expires_at_format(ts)?;
    }
    // v1.0.0 #1834 — RFC3339-validate --valid-until at the CLI entry.
    if let Some(ref v) = args.valid_until {
        validate::validate_valid_at(v)?;
    }
    // v0.7.0 F2.4 (#1428) — validate the new metadata / source_uri /
    // expected_version flags before issuing the update.
    let mut metadata_patch: Option<serde_json::Value> = match args.metadata.as_deref() {
        None => None,
        Some(s) => {
            let v: serde_json::Value = serde_json::from_str(s)
                .map_err(|e| anyhow::anyhow!("invalid --metadata JSON: {e}"))?;
            if !v.is_object() {
                return Err(anyhow::anyhow!(
                    "--metadata must be a JSON object (got {v})"
                ));
            }
            // #1635 — preserve existing metadata.agent_id: provenance
            // is immutable across update (docs/reference/ARCHITECTURE_REFERENCE.md Agent Identity
            // contract). Mirrors the MCP memory_update caller layer
            // (src/mcp/tools/update.rs); without this a bare
            // `--metadata '{...}'` rewrote/stripped the author of any
            // memory because the sqlite UPDATE replaces metadata
            // wholesale.
            let existing =
                db::get(&conn, &resolved_id)?.map_or_else(|| serde_json::json!({}), |m| m.metadata);
            Some(crate::identity::preserve_update_provenance_keys(
                &existing, &v,
            ))
        }
    };
    if let Some(ref raw_due) = args.review_due_at {
        let mut target_meta = if let Some(m) = metadata_patch.take() {
            m
        } else {
            db::get(&conn, &resolved_id)?.map_or_else(|| serde_json::json!({}), |m| m.metadata)
        };
        if raw_due.trim().is_empty() {
            if let Some(obj) = target_meta.as_object_mut() {
                obj.remove(crate::models::review_due::META_REVIEW_DUE_AT);
            }
            crate::models::review_due::clear_review_notified(&mut target_meta);
        } else {
            let canon = crate::models::review_due::validate_review_due_at(raw_due)
                .map_err(|e| anyhow::anyhow!("invalid --review-due-at: {e}"))?;
            if let Some(obj) = target_meta.as_object_mut() {
                obj.insert(
                    crate::models::review_due::META_REVIEW_DUE_AT.to_string(),
                    serde_json::Value::String(canon),
                );
            }
        }
        metadata_patch = Some(target_meta);
    }
    if let Some(ref s) = args.source_uri {
        validate::validate_source_uri(s)
            .map_err(|e| anyhow::anyhow!("invalid --source-uri: {e}"))?;
    }
    let authority_origin_patch = match args.authority_origin.as_deref() {
        None => None,
        Some(raw) => Some(
            crate::models::AuthorityOrigin::parse_str(raw.trim()).ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid --authority-origin '{raw}': expected one of operator_directive, \
                     verified_evidence, agent_inference, peer_agent, external_untrusted"
                )
            })?,
        ),
    };
    let falsifiers_patch: Option<Vec<crate::models::Falsifier>> = match args.falsifiers.as_deref() {
        None => None,
        Some(raw) => {
            let parsed: Vec<crate::models::Falsifier> = serde_json::from_str(raw)
                .map_err(|e| anyhow::anyhow!("invalid --falsifiers JSON: {e}"))?;
            validate::validate_falsifiers(&parsed)
                .map_err(|e| anyhow::anyhow!("invalid --falsifiers: {e}"))?;
            Some(parsed)
        }
    };
    let is_operator = crate::identity::resolve_read_visibility_caller()
        .as_deref()
        .is_some_and(crate::identity::is_admin_agent);
    // Route through `db::update_with_continuity_fields` so `#884` optimistic
    // concurrency AND v1.1.0 `#10835`/`#10838` falsifiers/authority_origin
    // patches are reachable from CLI.
    let (found, content_changed) = db::update_with_continuity_fields(
        &conn,
        &resolved_id,
        args.title.as_deref(),
        effective_content,
        tier.as_ref(),
        args.namespace.as_deref(),
        tags.as_ref(),
        args.priority,
        args.confidence,
        args.expires_at.as_deref(),
        metadata_patch.as_ref(),
        args.source_uri.as_deref(),
        expected_version,
        // v1.0.0 #1834 — opt-in valid_until patch (valid_from immutable).
        args.valid_until.as_deref(),
        authority_origin_patch,
        falsifiers_patch.as_deref(),
        is_operator,
    )?;
    if !found {
        writeln!(out.stderr, "{}", crate::errors::msg::not_found(&args.id))?;
        std::process::exit(1);
    }
    if let Some(mem) = db::get(&conn, &resolved_id)? {
        // PR-5 (issue #487): security audit trail. No-op when disabled.
        crate::audit::emit(crate::audit::EventBuilder::new(
            crate::audit::AuditAction::Update,
            crate::audit::actor(
                mem.metadata
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default(),
                crate::audit::synthesis_sources::DEFAULT_FALLBACK,
                None,
            ),
            crate::audit::target_memory(
                mem.id.clone(),
                mem.namespace.clone(),
                Some(mem.title.clone()),
                Some(mem.tier.to_string()),
                None,
            ),
        ));
        // #8907 — the CLI carries no embedder: a title/content change left
        // the row vectorless (the store cleared the old vector with the
        // text), and the receipt says so.
        let embed_status = if content_changed {
            crate::embeddings::no_embedder_status()
        } else {
            crate::embeddings::EmbedStatus::Indexed
        };
        if json_out {
            let mut receipt = serde_json::to_value(&mem)?;
            crate::storage::connection::synchronous::sqlite_write_durability(&conn)?
                .attach(&mut receipt)?;
            crate::embeddings::attach_embed_status(&mut receipt, &embed_status);
            writeln!(out.stdout, "{}", serde_json::to_string(&receipt)?)?;
        } else {
            let durability =
                crate::storage::connection::synchronous::sqlite_write_durability(&conn)?;
            writeln!(
                out.stdout,
                "updated: {} [{}] {durability}",
                mem.id, mem.title
            )?;
            if embed_status.is_degraded() {
                writeln!(out.stderr, "embed_status: {embed_status}")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "update_tests.rs"]
mod tests;

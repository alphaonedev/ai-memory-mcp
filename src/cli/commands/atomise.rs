// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 WT-1-F — `ai-memory atomise` CLI subcommand.
//!
//! Operator-side wrapper over [`crate::atomisation::Atomiser`]. Wraps
//! tier gating, curator construction, keypair loading, and result /
//! error rendering (human-readable by default, structured JSON with
//! `--json`). Exit codes are stable wire and documented in the
//! [`exit_code`] mapper below.
//!
//! ## Wire shape
//!
//! ```bash
//! ai-memory atomise <memory_id> \
//!     --max-atom-tokens 200 \
//!     --force \
//!     --json \
//!     --quiet
//! ```
//!
//! ## Exit codes
//!
//! | Code | Variant                  | Meaning                                       |
//! |-----:|--------------------------|-----------------------------------------------|
//! |   0  | success                  | atoms minted, archived_at stamped             |
//! |   1  | informational            | `AlreadyAtomised` / `SourceTooSmall`          |
//! |   2  | not_found                | source memory id does not exist               |
//! |   3  | tier_locked              | daemon tier is `keyword`                      |
//! |   4  | curator_failed           | LLM round-trip exhausted retries              |
//! |   5  | GOVERNANCE_REFUSED       | pre_store hook refused atom mid-batch         |
//! |   6  | db_error                 | DB / signer / I/O failure                     |
//!
//! ## Test injection
//!
//! [`run`] accepts an optional `curator_override` so the integration
//! tests can plug in a deterministic [`MockCurator`]. Production paths
//! pass `None` and the runner constructs an [`LlmCurator`] backed by
//! `OllamaClient` from the resolved tier.

use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use clap::Args;
use serde::Serialize;

use crate::atomisation::curator::{Curator, LlmCurator};
use crate::atomisation::{AtomiseError, Atomiser, AtomiserConfig};
use crate::cli::CliOutput;
use crate::config::{AppConfig, FeatureTier};
use crate::db;
use crate::identity::keypair as identity_keypair;
use crate::llm::OllamaClient;

/// Args for `ai-memory atomise`.
#[derive(Args, Debug, Clone)]
pub struct AtomiseArgs {
    /// Source memory id (UUID string). ai-memory uses UUID strings for
    /// memory ids, never integer rowids — accept the wire shape verbatim.
    pub memory_id: String,

    /// Per-atom token budget (cl100k). Defaults to 200, matching the
    /// substrate's [`AtomiserConfig::default_max_atom_tokens`]. Pass
    /// 0 to defer to the substrate default explicitly.
    #[arg(long, default_value_t = 200)]
    pub max_atom_tokens: u32,

    /// Re-atomise even if the source already carries an atom set.
    /// Old atoms are NOT deleted — their `atom_of` pointer remains
    /// valid, and `atomised_into` is bumped to the new fresh count.
    #[arg(long, default_value_t = false)]
    pub force: bool,

    /// Emit the result as a JSON envelope on stdout instead of the
    /// human-readable summary. Errors land on stderr verbatim.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// Suppress per-step progress output. The final success / error
    /// summary still prints — `--quiet` only silences interstitial
    /// progress lines (currently a no-op; reserved for future stretch).
    #[arg(long, default_value_t = false)]
    pub quiet: bool,
}

/// JSON envelope emitted on success when `--json` is passed.
///
/// Field order is stable and mirrors the [`AtomiseResult`] struct so a
/// downstream consumer can deserialise into it without aliasing.
#[derive(Debug, Serialize)]
struct SuccessEnvelope<'a> {
    source_id: &'a str,
    atom_ids: &'a [String],
    atom_count: usize,
    archived_at: &'a str,
}

/// JSON envelope emitted on error when `--json` is passed.
#[derive(Debug, Serialize)]
struct ErrorEnvelope<'a> {
    /// Stable error code (matches the variant slug under [`exit_code`]).
    error: &'static str,
    /// Human-readable message — identical to the stderr line in the
    /// non-`--json` path.
    message: String,
    /// Exit code the process will terminate with.
    exit_code: i32,
    /// Per-variant structured payload. Only populated for variants
    /// that carry side data (existing atom ids, atom index, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<serde_json::Value>,
    /// Source id we attempted to atomise — useful for log post-processing.
    source_id: &'a str,
}

/// Map an [`AtomiseError`] variant to its stable exit code.
///
/// Visible-for-test so the unit suite below can assert on the mapping
/// without round-tripping through `run`.
#[must_use]
pub fn exit_code(err: &AtomiseError) -> i32 {
    match err {
        AtomiseError::AlreadyAtomised { .. } | AtomiseError::SourceTooSmall => 1,
        AtomiseError::NotFound => 2,
        AtomiseError::TierLocked => 3,
        AtomiseError::CuratorFailed(_) => 4,
        AtomiseError::GovernanceRefused(_) => 5,
        AtomiseError::DbError(_) | AtomiseError::SignerError(_) => 6,
        // ARCH-5 (FX-6) — recursive-primitive refusal. Distinct exit
        // code (7) so operators wrapping the CLI can distinguish a
        // depth-cap refusal from a curator / governance / DB failure.
        AtomiseError::DepthExceeded { .. } => 7,
    }
}

/// Stable error-code slug for the `--json` envelope. Mirrors the variant
/// names lower-snake-cased so downstream consumers can switch on a
/// fixed string set without parsing the prose message.
#[must_use]
pub fn error_slug(err: &AtomiseError) -> &'static str {
    match err {
        AtomiseError::AlreadyAtomised { .. } => "already_atomised",
        AtomiseError::SourceTooSmall => "source_too_small",
        AtomiseError::NotFound => "not_found",
        AtomiseError::TierLocked => "tier_locked",
        AtomiseError::CuratorFailed(_) => "curator_failed",
        // v0.7.0 #1103 — case-standardisation: MCP wire uses
        // `GOVERNANCE_REFUSED` and HTTP envelope's `code` field uses
        // `GOVERNANCE_REFUSED` so the CLI slug now matches. Pre-#1103
        // this site emitted lowercase `governance_refused` which
        // diverged from the two other surfaces; operators parsing
        // `--json` output couldn't grep `GOVERNANCE_REFUSED` uniformly.
        AtomiseError::GovernanceRefused(_) => crate::errors::error_codes::GOVERNANCE_REFUSED,
        AtomiseError::DbError(_) => "db_error",
        AtomiseError::SignerError(_) => "signer_error",
        // ARCH-5 (FX-6) — stable slug matches the
        // `REFLECTION_DEPTH_EXCEEDED` / `SYNTHESIS_DEPTH_EXCEEDED`
        // family casing (SCREAMING_SNAKE) used by the rest of the
        // recursive-primitive refusal taxonomy.
        AtomiseError::DepthExceeded { .. } => "ATOMISATION_DEPTH_EXCEEDED",
    }
}

/// Render a human-readable error message for a given variant. Matches
/// the [`AtomiseError::Display`] prose where the wire is stable, and
/// enriches it with extra operator-facing context (e.g. existing atom
/// ids, upgrade hint for the tier-locked path).
#[must_use]
pub fn human_error_message(err: &AtomiseError, source_id: &str) -> String {
    match err {
        AtomiseError::NotFound => format!("Memory ID {source_id} not found"),
        AtomiseError::AlreadyAtomised {
            source_id: sid,
            existing_atom_ids,
        } => {
            let ids = existing_atom_ids.join(", ");
            format!(
                "Memory {sid} already atomised into {n} atoms. Use --force to re-atomise. \
                 Existing atom IDs: {ids}",
                n = existing_atom_ids.len()
            )
        }
        AtomiseError::TierLocked => {
            "atomise requires smart tier or higher. Current tier: keyword. \
             Upgrade your deployment."
                .to_string()
        }
        AtomiseError::CuratorFailed(detail) => {
            format!("Curator pass failed: {detail}. Check Ollama availability or retry.")
        }
        AtomiseError::SourceTooSmall => format!(
            "Memory {source_id} body already at or under --max-atom-tokens. \
             No atomisation needed."
        ),
        AtomiseError::GovernanceRefused(detail) => {
            format!("Atomisation refused: {detail}")
        }
        AtomiseError::SignerError(detail) => format!("Signer error: {detail}"),
        AtomiseError::DbError(detail) => format!("Database error: {detail}"),
        AtomiseError::DepthExceeded { attempted, cap } => format!(
            "Atomisation refused: depth {attempted} would exceed compiled \
             max_atomisation_depth {cap}. A recursive atomisation chain hit \
             the cycle-depth cap — inspect the curator / pre_store hook stack \
             that re-entered atomise."
        ),
    }
}

/// Render structured per-variant `details` for the `--json` envelope.
///
/// Returns `None` when the variant carries no side payload beyond the
/// human message (the envelope's `details` field is then omitted).
#[must_use]
fn error_details(err: &AtomiseError) -> Option<serde_json::Value> {
    match err {
        AtomiseError::AlreadyAtomised {
            existing_atom_ids, ..
        } => Some(serde_json::json!({
            "existing_atom_ids": existing_atom_ids,
            "existing_atom_count": existing_atom_ids.len(),
        })),
        _ => None,
    }
}

/// Dispatch entry-point for `ai-memory atomise`.
///
/// `curator_override` is only set by the integration tests — production
/// passes `None` and we synthesise an [`LlmCurator`] from the resolved
/// tier. Returns the process exit code so the caller (the
/// `daemon_runtime::run` dispatcher) can `std::process::exit` cleanly
/// without panicking through `Err` propagation and skipping the post-run
/// WAL checkpoint.
///
/// # Errors
///
/// Propagates only fatal I/O errors (writing to stdout/stderr). Every
/// atomisation failure is mapped to an exit code via [`exit_code`] and
/// returned as `Ok(code)`.
pub fn run(
    db_path: &Path,
    args: &AtomiseArgs,
    app_config: &AppConfig,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    run_with_curator(db_path, args, app_config, cli_agent_id, out, None)
}

/// Visible-for-test entry point. Production passes
/// `curator_override = None`; the integration suite injects a mock.
///
/// # Errors
///
/// Propagates only fatal I/O errors. See [`run`] for the full contract.
pub fn run_with_curator(
    db_path: &Path,
    args: &AtomiseArgs,
    app_config: &AppConfig,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
    curator_override: Option<Box<dyn Curator>>,
) -> Result<i32> {
    // Resolve the effective tier from config (no per-call --tier flag
    // on the atomise subcommand — daemon-level resolution is the
    // source of truth, mirroring the `mcp --tier <x>` discipline).
    let tier = app_config.effective_tier(None);

    // Tier check at CLI layer: surface a clear operator-facing message
    // before we even open the DB. Substrate also enforces this, but
    // catching it here yields a better diagnostic.
    if tier == FeatureTier::Keyword {
        let err = AtomiseError::TierLocked;
        return emit_error(&err, &args.memory_id, args.json, out);
    }

    // Resolve calling agent_id — same precedence as the rest of the
    // CLI surface (explicit flag / env / synthesised host fallback).
    let calling_agent_id = match crate::identity::resolve_agent_id(cli_agent_id, None) {
        Ok(id) => id,
        Err(e) => {
            let err = AtomiseError::DbError(format!("agent_id resolution failed: {e}"));
            return emit_error(&err, &args.memory_id, args.json, out);
        }
    };

    // v1.0.0 #2572 — REFUSE this write on a Postgres store BEFORE the local
    // sqlite open (see `refuse_pg_store`). A pg-refusal propagates as an `Err`
    // rather than through the atomise exit-code map, which is correct: it is a
    // hard deployment misconfiguration, not an atomisation outcome.
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "atomise", out)?;
    let db_path = db_path.as_path();
    // Open the DB. Failure here lands on the db_error track.
    let conn = match db::open(db_path) {
        Ok(c) => c,
        Err(e) => {
            let err = AtomiseError::DbError(format!("open {}: {e}", db_path.display()));
            return emit_error(&err, &args.memory_id, args.json, out);
        }
    };

    // Build the curator. Tests inject; production constructs an
    // LlmCurator backed by the tier-resolved Ollama model.
    //
    // v0.7.0 (#1244) — also resolve the curator model name so the
    // signed-event payload's `curator_model` field reflects what
    // actually ran on this deployment.
    let (curator, curator_model): (Box<dyn Curator>, String) = if let Some(c) = curator_override {
        // Test path: caller injected a mock curator; we don't have a
        // model name handy. Atomiser's "unknown" fallback applies.
        (c, "unknown".to_string())
    } else {
        match build_llm_curator(tier, db_path) {
            Ok((c, model)) => (c, model),
            Err(e) => {
                let err = AtomiseError::CuratorFailed(e);
                return emit_error(&err, &args.memory_id, args.json, out);
            }
        }
    };

    // Best-effort keypair load — atoms can land unsigned if no key on
    // disk, matching the curator-pass / reflection-pass discipline.
    let keypair = load_keypair_best_effort(&calling_agent_id);

    let atomiser = Atomiser::new(curator, keypair, AtomiserConfig::default(), tier)
        .with_curator_model(curator_model);

    match atomiser.atomise_sync(
        &conn,
        &args.memory_id,
        args.max_atom_tokens,
        args.force,
        &calling_agent_id,
    ) {
        Ok(result) => emit_success(&result, args.json, out),
        Err(e) => emit_error(&e, &args.memory_id, args.json, out),
    }
}

/// Build an [`LlmCurator`] backed by the configured LLM for the
/// supplied tier.
///
/// #1143: honors `AI_MEMORY_LLM_BACKEND` like the MCP / daemon
/// paths. Resolution order matches
/// [`OllamaClient::build_for_init`]:
///   1. `AI_MEMORY_LLM_BACKEND` set → route via
///      [`OllamaClient::from_env`] (xAI Grok, OpenAI, Anthropic,
///      Gemini, …).
///   2. Else → tier-default Ollama model at the default URL,
///      preserving v0.6.x behavior.
///
/// Returns an error string when the env arm is configured but invalid
/// (unknown alias, missing API key, missing base URL for the generic
/// `openai-compatible` backend), when the legacy tier has no curator
/// LLM configured (only `Keyword`, which the caller has already
/// gated), or when the underlying client construction fails.
fn build_llm_curator(
    tier: FeatureTier,
    db_path: &Path,
) -> std::result::Result<(Box<dyn Curator>, String), String> {
    // v0.7.x (#1146) — route through the canonical resolver. The
    // resolver folds CLI flags (none here), AI_MEMORY_LLM_* env vars,
    // the [llm] config section, the legacy `llm_model`/`ollama_url`
    // fields, and the compiled tier preset through the uniform
    // precedence ladder. Atomise's tier gate already refused
    // `Keyword`; for the other three tiers the resolver always
    // produces a usable backend/model pair.
    //
    // v0.7.0 (#1244) — also return the resolved model id so the caller
    // can thread it into the atomiser's `curator_model` provenance.
    let _ = tier;
    let app_config = AppConfig::load();
    let resolved = app_config.resolve_llm(None, None, None);
    // N7 (#2388) — inference-plane egress gate. When the operator selected
    // AI_MEMORY_INFERENCE_EGRESS=deny (or loopback-only against an external
    // vendor), refuse to construct the outbound curator LLM client so no
    // memory content can be POSTed to the vendor, and emit a best-effort
    // signed refusal. Default `allow` → no-op (byte-identical legacy).
    // ENFORCED here (no client → no egress); mirrors the precedent at
    // `daemon_runtime::build_llm_client` + `reload::resolve_and_build_mcp_llm`.
    // #3822 (A2) — resolve-then-pin.
    let egress_pin = {
        use crate::egress::{
            EgressClass, EgressDecision, InferenceEgressMode, admit_inference_target,
        };
        match admit_inference_target(
            InferenceEgressMode::resolve(),
            EgressClass::InferenceLlm,
            &resolved.base_url,
        ) {
            Ok(pin) => pin,
            Err(EgressDecision::Refuse {
                class,
                target,
                reason,
            }) => {
                // #1991 — audit against the operator-resolved `db_path`.
                crate::storage::egress_audit::refuse_inference_egress_audited(
                    db_path, class, &target, &reason,
                );
                return Err(format!(
                    "atomise: inference-plane egress refused ({reason}); no curator LLM client \
                     constructed — set AI_MEMORY_INFERENCE_EGRESS=allow, loopback-only, or \
                     internal-only to a reachable endpoint"
                ));
            }
            Err(EgressDecision::Allow) => None,
        }
    };
    match OllamaClient::build_from_resolved_pinned(&resolved, egress_pin.as_ref()) {
        Ok(Some(client)) => {
            let model = client.model_name().to_string();
            Ok((Box::new(LlmCurator::new(client)), model))
        }
        Ok(None) => Err(format!(
            "atomise: LLM resolver returned no client \
             (backend={}, source={}); atomise requires a curator LLM",
            resolved.backend,
            resolved.source.as_str()
        )),
        Err(e) => Err(format!(
            "atomise: LLM init failed (backend={}, source={}): {e}",
            resolved.backend,
            resolved.source.as_str()
        )),
    }
}

/// Best-effort keypair load — returns `None` if no key exists or the
/// load fails. Atoms then land unsigned. The CLI never refuses to run
/// solely because a keypair is missing; operators who want strict
/// signing can run `ai-memory identity generate <agent_id>` first and
/// re-invoke.
fn load_keypair_best_effort(agent_id: &str) -> Option<Arc<crate::identity::keypair::AgentKeypair>> {
    let dir = identity_keypair::default_key_dir().ok()?;
    identity_keypair::load(agent_id, &dir).ok().map(Arc::new)
}

/// v1.0.0 #3402 — build the CLI surface's [`Atomiser`] through the SAME
/// tier gate / curator resolver / keypair ladder the explicit
/// `ai-memory atomise` verb uses, so the implicit `auto_atomise`
/// namespace-policy pass on the store path can never drift from the
/// explicit verb (different model, different signing posture, different
/// egress decision).
///
/// Returns `None` — never an error — when this host has no curator:
///
/// * the daemon tier is `keyword` (no curator LLM exists at that tier);
/// * the `[llm]` resolver produced no client, or the N7 inference-plane
///   egress gate refused to construct one.
///
/// Both are legitimate production states, and both are DEGRADE, never
/// corrupt: the caller hands `None` to
/// [`crate::hooks::pre_store::run_auto_atomise`], whose `#2985`
/// no-curator arm emits the loud, counted `skipped_no_curator` verdict.
/// A heuristic splitter substitute is deliberately absent — `atomise_sync`
/// ARCHIVES the parent, so a non-curator fallback would be the
/// unintentional-data-loss class.
pub(crate) fn build_cli_atomiser(
    app_config: &AppConfig,
    db_path: &Path,
    calling_agent_id: &str,
) -> Option<Arc<Atomiser>> {
    build_cli_atomiser_with(app_config, db_path, calling_agent_id, build_llm_curator)
}

fn build_cli_atomiser_with<F>(
    app_config: &AppConfig,
    db_path: &Path,
    calling_agent_id: &str,
    build_curator: F,
) -> Option<Arc<Atomiser>>
where
    F: FnOnce(FeatureTier, &Path) -> std::result::Result<(Box<dyn Curator>, String), String>,
{
    let tier = app_config.effective_tier(None);
    if tier == FeatureTier::Keyword {
        tracing::warn!(
            "auto_atomise requested on a `keyword`-tier host — no curator LLM exists at \
             this tier, so the write is stored WITHOUT atomisation (the durable text is \
             untouched; `ai-memory atomise <id>` recovers it after a tier change)"
        );
        return None;
    }
    match build_curator(tier, db_path) {
        Ok((curator, curator_model)) => Some(Arc::new(
            Atomiser::new(
                curator,
                load_keypair_best_effort(calling_agent_id),
                AtomiserConfig::default(),
                tier,
            )
            .with_curator_model(curator_model),
        )),
        Err(e) => {
            tracing::warn!(
                "auto_atomise requested but no curator could be constructed on this host: \
                 {e} — the write is stored WITHOUT atomisation (the durable text is \
                 untouched; `ai-memory atomise <id>` recovers it)"
            );
            None
        }
    }
}

/// Emit a success result (human or JSON), return exit code 0.
fn emit_success(
    result: &crate::atomisation::AtomiseResult,
    json: bool,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    if json {
        let env = SuccessEnvelope {
            source_id: &result.source_id,
            atom_ids: &result.atom_ids,
            atom_count: result.atom_count,
            archived_at: &result.archived_at,
        };
        writeln!(out.stdout, "{}", serde_json::to_string(&env)?)?;
    } else {
        let ids = result.atom_ids.join(", ");
        writeln!(
            out.stdout,
            "Atomised memory {src} into {n} atoms. Source archived at {ts}. Atom IDs: {ids}",
            src = result.source_id,
            n = result.atom_count,
            ts = result.archived_at,
        )?;
    }
    Ok(0)
}

/// Emit an error variant (human or JSON), return the variant's exit code.
fn emit_error(
    err: &AtomiseError,
    source_id: &str,
    json: bool,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let code = exit_code(err);
    let message = human_error_message(err, source_id);
    if json {
        let env = ErrorEnvelope {
            error: error_slug(err),
            message: message.clone(),
            exit_code: code,
            details: error_details(err),
            source_id,
        };
        writeln!(out.stderr, "{}", serde_json::to_string(&env)?)?;
    } else {
        writeln!(out.stderr, "{message}")?;
    }
    Ok(code)
}

// ---------------------------------------------------------------------------
// Unit tests — pure-logic surface that doesn't require a live DB / Ollama.
// Full integration tests live at `tests/cli/atomise.rs`.
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod atomise_tests;

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;

    // N7 (#2388) — atomise's curator LLM builder must refuse to construct a
    // network client under AI_MEMORY_INFERENCE_EGRESS=deny, returning Err so no
    // memory content egresses to a vendor for atomisation. `deny` refuses EVERY
    // target (incl. the loopback Ollama default) BEFORE `build_from_resolved`.
    #[test]
    fn build_llm_curator_deny_egress_returns_err_n7_2388() {
        let _guard = crate::config::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("a.db");
        let prior_egress = std::env::var(crate::egress::ENV_INFERENCE_EGRESS).ok();
        let prior_noconfig = std::env::var("AI_MEMORY_NO_CONFIG").ok();
        // SAFETY: serialized by `test_env_lock`; restored below before the guard
        // drops so no other env-reading test observes the mutation.
        unsafe {
            std::env::set_var("AI_MEMORY_NO_CONFIG", "1");
            std::env::set_var(crate::egress::ENV_INFERENCE_EGRESS, "deny");
        }
        let result = build_llm_curator(FeatureTier::Smart, &db_path);
        // Also cover run_with_curator's None-curator error arm under deny.
        let mut smart_cfg = AppConfig::default();
        smart_cfg.tier = Some("smart".to_string());
        let args = AtomiseArgs {
            memory_id: "mem-deny".to_string(),
            max_atom_tokens: 200,
            force: false,
            json: false,
            quiet: true,
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let deny_code = run_with_curator(
            &db_path,
            &args,
            &smart_cfg,
            Some("ai:test-deny"),
            &mut CliOutput {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
            None,
        )
        .expect("run_with_curator returns Ok(code)");
        assert_eq!(
            deny_code,
            exit_code(&AtomiseError::CuratorFailed(String::new()))
        );
        // SAFETY: serialized by `test_env_lock` (see above).
        unsafe {
            match &prior_egress {
                Some(v) => std::env::set_var(crate::egress::ENV_INFERENCE_EGRESS, v),
                None => std::env::remove_var(crate::egress::ENV_INFERENCE_EGRESS),
            }
            match &prior_noconfig {
                Some(v) => std::env::set_var("AI_MEMORY_NO_CONFIG", v),
                None => std::env::remove_var("AI_MEMORY_NO_CONFIG"),
            }
        }
        // Under the restored default (allow when unset), exercise the post-egress LLM init path.
        let _allow_res = build_llm_curator(FeatureTier::Smart, &db_path);
        assert!(
            result.is_err(),
            "under AI_MEMORY_INFERENCE_EGRESS=deny the atomise curator LLM builder must \
             return Err (no constructed network client) — N7 (#2388)"
        );
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.6.x legacy per-pair contradiction classifier + post-store
//! autonomy-hook metadata update path.
//!
//! #881 (PR-4 extraction): split out of the monolithic
//! `src/mcp/tools/store.rs` so the legacy autonomy-hook branch lives
//! in its own ~140-LOC module. Wire-compat preserved verbatim: every
//! response field, metadata key, and tracing label is byte-identical
//! to the pre-#881 inline code path.
//!
//! Two responsibilities:
//!
//! 1. [`maybe_run_autonomy_hooks`] — fires `auto_tag` synchronously
//!    after `db::insert` lands, then optionally fires the legacy
//!    per-pair contradiction classifier (gated by namespace policy
//!    `legacy_per_pair_classifier = true`). Persists the resulting
//!    `auto_tags` + `confirmed_contradictions` arrays into the
//!    memory's metadata via a follow-up `db::update`.
//!
//! 2. [`autonomy_skip_reason`] — surface the eligibility-gate
//!    short-circuit reason to the response envelope as
//!    `autonomy_hook_skipped: "<reason>"` so callers can distinguish
//!    silent fall-through (`disabled` / `no_llm` / `content_too_short`
//!    / `internal_namespace`) from a hook that ran. A hook that ran and
//!    FAILED (#9213) is reported separately on the response as
//!    `autonomy_hook_degraded: [{hook, candidate_id?, reason}]` (reason
//!    codes from `crate::llm::REPLY_FAILURE_REASONS`), with one
//!    structured WARN per failure; it is never written to row metadata.
//!
//! Eligibility (mirrors the pre-#881 inline guard):
//!
//! * `autonomous_hooks` flag must be true
//! * an LLM client must be wired
//! * content must meet [`AUTONOMY_MIN_CONTENT_LEN`] (50 bytes)
//! * namespace must NOT start with `_` (internal/system namespaces
//!   would feed into self-reinforcing loops)

use crate::models::field_names;
use serde_json::{Value, json};

use crate::db;
use crate::llm::{self, OllamaClient};
use crate::models::{GovernancePolicy, Memory};

use super::types::AUTONOMY_MIN_CONTENT_LEN;

/// Eligibility-gate short-circuit reason for the autonomy-hook pass.
/// Returns `None` when the hooks are eligible to run.
pub(super) fn autonomy_skip_reason(
    autonomous_hooks: bool,
    llm_present: bool,
    content_len: usize,
    namespace: &str,
) -> Option<&'static str> {
    if !autonomous_hooks {
        Some("disabled")
    } else if !llm_present {
        Some("no_llm")
    } else if content_len < AUTONOMY_MIN_CONTENT_LEN {
        Some("content_too_short")
    } else if namespace.starts_with('_') {
        Some("internal_namespace")
    } else {
        None
    }
}

/// Outcome of the post-store autonomy-hook pass that the store
/// handler threads back into the response envelope.
pub(super) struct AutonomyHookOutcome {
    pub auto_tags: Vec<String>,
    pub confirmed_contradictions: Vec<String>,
    /// #9213 — one `{hook, candidate_id?, reason}` entry per hook call that
    /// failed; echoed as `autonomy_hook_degraded` on the response only.
    pub degraded: Vec<Value>,
}

/// v0.6.0.0 post-store autonomy hooks. When enabled via
/// `AI_MEMORY_AUTONOMOUS_HOOKS=1` or `autonomous_hooks = true` in
/// config.toml AND an LLM is wired AND the content is long enough
/// to be meaningfully taggable, fires `auto_tag` synchronously and
/// optionally fires the legacy `detect_contradiction` per-pair loop.
/// Persists the results into the memory's metadata.
///
/// Best-effort: an LLM error does not fail the store. It is recorded
/// as a degraded outcome (#9213): one structured WARN (memory id, hook,
/// reason code, never provider text) and one `degraded` entry the
/// handler echoes as `autonomy_hook_degraded`. A contradiction entry
/// names the candidate only when `read_caller` can read it. Skipped
/// silently for internal/system namespaces (the
/// store handler still surfaces the skip reason on the response
/// envelope when applicable).
///
/// The legacy per-pair classifier ONLY runs when the namespace
/// policy opts in via `legacy_per_pair_classifier = true`. Default
/// behaviour routes through the synthesis batch call (see
/// [`super::synthesis`]) and skips this loop entirely. Operators
/// who need the old metadata-only `confirmed_contradictions` field
/// set the policy flag to keep the previous semantics.
/// #8758 — the rows of `existing` that may share a contradiction prompt
/// with `mem`: never `mem` itself, and only rows in `mem`'s
/// `(namespace, owner, scope)` partition, so another owner's content never
/// reaches the LLM beside this one.
fn contradiction_candidates<'e>(
    mem: &'e Memory,
    actual_id: &'e str,
    existing: &'e [Memory],
) -> impl Iterator<Item = &'e Memory> + 'e {
    existing.iter().filter(move |cand| {
        cand.id != actual_id && cand.id != mem.id && crate::partition::same_partition(mem, cand)
    })
}

pub(super) fn maybe_run_autonomy_hooks(
    conn: &rusqlite::Connection,
    llm: &OllamaClient,
    mem: &Memory,
    actual_id: &str,
    existing: &[Memory],
    ns_policy: &GovernancePolicy,
    read_caller: Option<&str>,
) -> AutonomyHookOutcome {
    let mut auto_tags: Vec<String> = Vec::new();
    let mut confirmed_contradictions: Vec<String> = Vec::new();
    let mut degraded: Vec<Value> = Vec::new();

    match llm.auto_tag(&mem.title, &mem.content, None) {
        Ok(tags) => {
            auto_tags = tags.into_iter().take(8).collect();
        }
        Err(e) => {
            let reason = llm::record_degraded_hook(actual_id, llm::DEGRADED_HOOK_AUTO_TAG, &e);
            degraded.push(llm::degraded_hook_entry(
                llm::DEGRADED_HOOK_AUTO_TAG,
                None,
                reason,
            ));
        }
    }

    // v0.7.x Form 1 — the legacy per-pair binary contradiction
    // classifier ONLY runs when the namespace policy explicitly
    // opts in.
    if ns_policy.effective_legacy_per_pair_classifier() {
        for cand in contradiction_candidates(mem, actual_id, existing) {
            match llm.detect_contradiction(&mem.content, &cand.content) {
                Ok(true) => confirmed_contradictions.push(cand.id.clone()),
                Ok(false) => {}
                Err(e) => {
                    let reason = llm::record_degraded_hook(
                        actual_id,
                        llm::DEGRADED_HOOK_DETECT_CONTRADICTION,
                        &e,
                    );
                    // Z-6: name the candidate only when the requester can
                    // already read it through the canonical read predicate.
                    let readable = crate::visibility::is_readable_on_query(
                        cand,
                        read_caller,
                        Some(&mem.namespace),
                    );
                    degraded.push(llm::degraded_hook_entry(
                        llm::DEGRADED_HOOK_DETECT_CONTRADICTION,
                        readable.then_some(cand.id.as_str()),
                        reason,
                    ));
                }
            }
        }
    }

    // Persist hook results into metadata. Best-effort — a failed update
    // here does not fail the store (the memory is already committed).
    if !auto_tags.is_empty() || !confirmed_contradictions.is_empty() {
        let mut updated_metadata = mem.metadata.clone();
        if let Some(obj) = updated_metadata.as_object_mut() {
            if !auto_tags.is_empty() {
                obj.insert("auto_tags".to_string(), json!(auto_tags));
            }
            if !confirmed_contradictions.is_empty() {
                obj.insert(
                    field_names::CONFIRMED_CONTRADICTIONS.to_string(),
                    json!(confirmed_contradictions),
                );
            }
        }
        if let Err(e) = db::update(
            conn,
            actual_id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&updated_metadata),
        ) {
            tracing::warn!(
                "autonomy-hook metadata update failed for {}: {}",
                actual_id,
                e
            );
        }
    }

    AutonomyHookOutcome {
        auto_tags,
        confirmed_contradictions,
        degraded,
    }
}

/// Echo the `auto_tags` + `confirmed_contradictions` arrays and the
/// #9213 `autonomy_hook_degraded` list on the response envelope (each
/// only when non-empty: a clean store carries no degraded key at all). Lifted from the inline
/// response-assembly block in `handle_store` so the call site stays
/// readable.
pub(super) fn merge_autonomy_outcome_into_response(
    response: &mut Value,
    outcome: &AutonomyHookOutcome,
) {
    if !outcome.auto_tags.is_empty() {
        response["auto_tags"] = json!(outcome.auto_tags);
    }
    if !outcome.confirmed_contradictions.is_empty() {
        response[field_names::CONFIRMED_CONTRADICTIONS] = json!(outcome.confirmed_contradictions);
    }
    if !outcome.degraded.is_empty() {
        response[field_names::AUTONOMY_HOOK_DEGRADED] = json!(outcome.degraded);
    }
}

/// HNSW vector-index marker — kept as a module-local re-export so
/// callers in the store handler don't need a separate `use` line.
/// The compiler removes the alias under `--release`.
#[allow(dead_code)]
pub(super) type Idx = dyn crate::hnsw::VectorSearchIndex;

#[cfg(test)]
#[path = "legacy_classifier_9213_tests.rs"]
mod degraded_9213_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// #8758 — the store-time contradiction hook pairs `mem` only with rows
    /// of its own `(namespace, owner, scope)` partition, over the full
    /// owner x scope x namespace table; `mem` itself is never a candidate.
    #[test]
    fn issue_8758_contradiction_candidates_are_same_partition() {
        use crate::curator::issue_8758_tests::{assert_pair_table, memory};
        use crate::models::MemoryKind;
        assert_pair_table("legacy_classifier::contradiction_candidates", |a, b| {
            let mem = memory("new-8758", "new", a, MemoryKind::Observation, 0);
            let existing = vec![
                mem.clone(),
                memory("old-8758", "old", b, MemoryKind::Observation, 0),
            ];
            let picked: Vec<&str> = contradiction_candidates(&mem, "new-8758", &existing)
                .map(|c| c.id.as_str())
                .collect();
            assert!(
                !picked.contains(&"new-8758"),
                "#8758: mem paired with itself"
            );
            picked.contains(&"old-8758")
        });
    }

    /// #3490 — pin the internal-namespace autonomy exclusion at its pure
    /// eligibility boundary. Generic MCP writes cannot reach this branch after
    /// #3362 because every underscore-prefixed namespace is reserved; the
    /// sanctioned `_curator/reports` writer is covered by
    /// `autonomy::tests::self_report_written_to_reports_namespace`.
    #[test]
    fn autonomy_hook_skipped_internal_namespace() {
        assert_eq!(
            autonomy_skip_reason(true, true, AUTONOMY_MIN_CONTENT_LEN, "_curator/reports"),
            Some("internal_namespace")
        );
        assert_eq!(
            autonomy_skip_reason(true, true, AUTONOMY_MIN_CONTENT_LEN, "team/reports"),
            None,
            "ordinary caller namespaces remain autonomy-eligible"
        );
    }
}

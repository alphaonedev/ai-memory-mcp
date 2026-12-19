// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Namespace resolution, two-stage DB fetch, visibility filtering, and
//! token-budget clamping for `ai-memory boot`.

use super::types::BootArgs;
use crate::boot_cluster::ClusteredMemory;
use crate::models::Tier;
use crate::{db, models};
use anyhow::Result;

/// Approximate tokens-per-character for cl100k_base / English text. Used for
/// the cheap budget clamp. Real tokenization happens elsewhere (recall_hybrid);
/// boot's budget is advisory and only needs to be in the right order of
/// magnitude to bound output cost.
const TOKENS_PER_CHAR: f32 = 0.25;

/// Resolve the boot namespace. Explicit `--namespace` wins; otherwise
/// `auto_namespace` runs against the optional `--cwd` (or the current
/// process's CWD if unset).
pub(super) fn resolve_namespace(args: &BootArgs) -> String {
    if let Some(ref ns) = args.namespace {
        return ns.clone();
    }
    if let Some(ref cwd) = args.cwd {
        let _ = std::env::set_current_dir(cwd);
    }
    // #1590 — configured [storage].default_namespace beats the git/cwd
    // inference; unconfigured deployments keep the historical ladder.
    crate::cli::helpers::resolve_namespace(None)
}

/// Pull the boot set from the DB. Two-stage:
///   1. List most-recently-accessed memories in the resolved namespace.
///   2. If empty, fall back to the most-recently-accessed memories at
///      tier=Long globally (cross-project context for greenfield checkouts).
pub(super) fn fetch_boot_memories(
    conn: &rusqlite::Connection,
    namespace: &str,
    limit: usize,
) -> Result<(Vec<models::Memory>, String)> {
    // Stage 1: namespace-scoped list.
    let primary = db::list(
        conn,
        Some(namespace),
        None,
        limit,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )?;
    // v1.0.0 #3348 — `ai-memory boot` had NO visibility filter at all: on a
    // shared store it listed other agents' `_messages/*` inbox mail and the
    // `_agents` registry as boot context. Routed through the visibility SSOT,
    // which withholds substrate namespaces unless the request names one and
    // applies the canonical owner/inbox predicate when an identity resolves.
    let vis_caller = crate::identity::resolve_read_visibility_caller();
    let primary = filter_boot_visible(primary, vis_caller.as_deref(), Some(namespace));
    if !primary.is_empty() {
        return Ok((primary, namespace.to_string()));
    }
    // Stage 2: global tier=Long fallback. The "" sentinel signals
    // "no namespace match found; surfacing global context" to the
    // formatter so it can flag the divergence in the header.
    let fallback = db::list(
        conn,
        None,
        Some(&Tier::Long),
        limit,
        0,
        None,
        None,
        None,
        None,
        None,
        None, // #1834 valid_at (no as-of)
    )?;
    // Stage 2 is UNSCOPED by construction (the global fallback), so no
    // substrate row is eligible here at all.
    let fallback = filter_boot_visible(fallback, vis_caller.as_deref(), None);
    Ok((fallback, String::new()))
}

/// v1.0.0 #3348 — the one place `boot` applies the visibility SSOT, so the two
/// stages cannot drift apart.
fn filter_boot_visible(
    mems: Vec<models::Memory>,
    caller: Option<&str>,
    requested_namespace: Option<&str>,
) -> Vec<models::Memory> {
    mems.into_iter()
        .filter(|m| crate::visibility::is_readable_on_query(m, caller, requested_namespace))
        .collect()
}

/// Cumulative character → approximate-tokens budget clamp over clustered
/// boot rows. Always keeps the first memory (R1 always-return-at-least-one
/// parity with `memory_recall`). Preserves #3352 `similar_count`.
pub(super) fn clamp_clustered(
    mems: Vec<ClusteredMemory>,
    budget_tokens: usize,
) -> Vec<ClusteredMemory> {
    if budget_tokens == 0 || mems.is_empty() {
        return mems;
    }
    let mut chars_so_far: usize = 0;
    let mut out = Vec::with_capacity(mems.len());
    for (idx, item) in mems.into_iter().enumerate() {
        let row_chars = item.memory.title.len() + item.memory.namespace.len() + 80;
        let projected_tokens =
            ((chars_so_far + row_chars) as f32 * TOKENS_PER_CHAR).ceil() as usize;
        if idx > 0 && projected_tokens > budget_tokens {
            break;
        }
        chars_so_far += row_chars;
        out.push(item);
    }
    out
}

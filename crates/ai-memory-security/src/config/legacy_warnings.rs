// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::config_keys;
use std::path::Path;

/// The ONE "reading config `<path>`" error context (three read sites;
/// pm-v3.1 hardcoded-literal gate).
#[must_use]
pub fn reading_config_context(path: &Path) -> String {
    format!("reading config {}", path.display())
}

/// FBL-13 — one-shot operator WARN that the legacy `max_memory_mb` knob is
/// parsed but NOT enforced (no runtime consumer). Gated by a process-`Once` so
/// the repeated `resolve_storage` calls (serve / mcp / doctor boot) do not spam
/// the log. See [`config_keys::MAX_MEMORY_MB`].
pub(super) fn warn_max_memory_mb_inert_once() {
    use std::sync::Once;
    static WARNED: Once = Once::new();
    WARNED.call_once(|| {
        tracing::warn!(
            target: "config.max_memory_mb",
            "config `max_memory_mb` is parsed but NOT enforced — it does not cap \
             memory or storage and is not an auto-tier-selection input on any \
             live path (FBL-13). For a real per-agent storage ceiling use \
             [limits].max_storage_bytes / AI_MEMORY_MAX_STORAGE_BYTES"
        );
    });
}

/// v1.0.0 #3385 — one-shot deprecation WARN for the flat `archive_on_gc`
/// key, emitted from [`AppConfig::effective_archive_on_gc`] (the single
/// resolution funnel) so it fires on EVERY surface that resolves the policy
/// — CLI, MCP stdio, and the serve daemon alike — not only on file load.
///
/// Two arms, both about a decision that governs whether expiry is
/// reversible, so neither may be silent:
///
/// - **flat key IN EFFECT** (no `[storage].archive_on_gc`): the operator is
///   steering GC through a key slated for removal. Name the v2 replacement.
/// - **the two DISAGREE**: `[storage]` wins and the flat key is inert.
///   Before #3385 the flat key won here, so this WARN is also the migration
///   signal for anyone whose behaviour just changed.
///
/// Two keys that agree are dead weight, not a hazard — the load-time
/// [`AppConfig::warn_legacy_schema_drift`] WARN already names them, so this
/// helper stays quiet rather than double-reporting.
///
/// Writes to stderr (not `tracing`) deliberately: CLI surfaces such as
/// `ai-memory gc` and `ai-memory doctor` install no tracing subscriber, and
/// a WARN nobody can see is not a WARN. Mirrors
/// [`AppConfig::warn_legacy_schema_drift`].
pub(super) fn warn_deprecated_flat_archive_on_gc(section: Option<bool>, legacy: Option<bool>) {
    use std::sync::Once;
    static WARNED: Once = Once::new();

    let Some(legacy) = legacy else { return };
    // Both keys set to the SAME value: dead weight, not a hazard.
    if matches!(section, Some(v) if v == legacy) {
        return;
    }
    // Formatting stays INSIDE `call_once` so the steady state (this runs
    // from `gc_if_needed` on CLI store/recall hot paths) costs one atomic
    // load, not a `format!` allocation per call.
    WARNED.call_once(|| {
        let key = config_keys::ARCHIVE_ON_GC;
        match section {
            Some(v) => eprintln!(
                "ai-memory: WARN — conflicting `{key}` configuration: \
                 `[storage].{key} = {v}` (v2) is IN EFFECT and the DEPRECATED flat \
                 `{key} = {legacy}` is IGNORED. Before v1.0.0 the flat key won here, \
                 so GC archive behaviour on this host just changed to the value you \
                 asked for under [storage]. Delete the flat key (or run \
                 `ai-memory config migrate`) to remove the ambiguity."
            ),
            None => eprintln!(
                "ai-memory: WARN — the flat `{key} = {legacy}` key is DEPRECATED \
                 and is the value IN EFFECT for GC archiving on this host. Move it \
                 to `[storage].{key} = {legacy}` (or run `ai-memory config \
                 migrate`); the flat key is slated for removal."
            ),
        }
    });
}

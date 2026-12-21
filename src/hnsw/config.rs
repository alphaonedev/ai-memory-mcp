// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::Ordering;

/// #1579 B3 — minimum embedded-row count before a ONE-SHOT CLI
/// invocation builds an HNSW graph. Below this, the recall pipeline's
/// linear-scan fallback (`vector_index = None`) answers the semantic
/// phase in ≤ 35 ms (P1 audit, 10-20k rows) while graph construction
/// costs ~40 s at 10k vectors — a build that is then thrown away when
/// the process exits. Long-lived processes (serve / MCP stdio) always
/// build (asynchronously, see `daemon_runtime::spawn_vector_index_boot_load`)
/// because they amortise the cost across many recalls.
pub const CLI_HNSW_BUILD_MIN_ENTRIES: usize = 20_000;

/// Maximum entries before evicting oldest to prevent unbounded memory growth.
///
/// Compiled default 100_000. v0.9 #1005 (G2) — operators can now tune
/// the cap via `[limits].vector_index_capacity` /
/// `AI_MEMORY_VECTOR_INDEX_CAPACITY` (resolved by
/// [`crate::config::AppConfig::resolve_limits`] and threaded into the
/// index constructors at daemon / MCP / CLI boot), closing the gap
/// where the eviction-rate ERROR named a knob that was never wired.
/// Tests may construct a `VectorIndex` with a custom cap via
/// [`VectorIndex::with_max_entries_for_test`] — the knob is stored on
/// the index instance itself, so it does NOT affect concurrent tests
/// running with the default cap. The constant lives here so call
/// sites (and the per-event tracing payload) reference one canonical
/// value.
pub use crate::models::subsystem_consts::DEFAULT_MAX_ENTRIES;

// ---------------------------------------------------------------------------
// v0.9 #1005 — minimal vector-search slice: opt-in flags.
//
// All three knobs below are INERT by default (the shipped
// G5b/G9/G10.1 idiom): unset ⇒ byte-identical legacy behavior.
// ---------------------------------------------------------------------------

/// v0.9 #1005 (G4) — env flag that flips the [`cosine_distance`]
/// zip-truncation residual + the index write boundary from tolerant
/// (silently compare the shared prefix of mismatched-dimension
/// embeddings) to strict (rank the pair LAST / reject the insert,
/// with a typed [`EmbeddingDimMismatch`] in the log). Truthy set
/// (`1`/`true`/`yes`/`on`) mirrors the `AI_MEMORY_REQUIRE_*` gates
/// (`governance::audit::env_flag_enabled`). Default: unset ⇒
/// tolerant, byte-identical legacy.
pub const ENV_REQUIRE_DIM_MATCH: &str = "AI_MEMORY_REQUIRE_DIM_MATCH";

/// v0.9 #1005 (§5.2) — env flag that switches the recall pipeline's
/// ANN phase from the legacy global-cutoff search to the
/// allowlist-aware lazy walk ([`VectorSearchIndex::search`] with
/// `allowlist = Some(namespace member ids)`), closing the
/// small-namespace starvation hazard where a namespace's rows never
/// surface because the fixed `ann_limit` global cutoff fills with
/// out-of-namespace neighbors. Truthy set (`1`/`true`/`yes`/`on`).
/// Default: unset ⇒ legacy unfiltered search, byte-identical.
pub const ENV_VECTOR_NS_ALLOWLIST: &str = "AI_MEMORY_VECTOR_NAMESPACE_ALLOWLIST";

/// Shared truthy-set parse for the #1005 flags. Clone of the
/// `governance::audit::env_flag_enabled` truthy set (the K2-gate
/// precedent — see `identity::lineage::require_identity_lineage_enabled`)
/// so opt-in spelling stays uniform across the require-mode surfaces.
fn env_flag_truthy(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            let v = v.trim();
            v == "1"
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("yes")
                || v.eq_ignore_ascii_case("on")
        })
        .unwrap_or(false)
}

/// `true` when the §5.2 namespace-allowlist recall path is enabled
/// ([`ENV_VECTOR_NS_ALLOWLIST`]). Read per recall (cold path — one
/// env read per request, the lineage/require-gate precedent).
#[must_use]
pub fn vector_ns_allowlist_enabled() -> bool {
    env_flag_truthy(ENV_VECTOR_NS_ALLOWLIST)
}

/// G4 strict-dim mode cache. [`cosine_distance`] sits on the graph
/// build/search hot path (O(N log N) invocations per rebuild), so the
/// env flag is read ONCE and cached behind an atomic instead of
/// paying the process-env lock per distance call (M-HOTPATH /
/// M-LOG-OVERHEAD). Tri-state: 0 = uninitialised (read env), 1 =
/// off, 2 = on. Tests flip it via [`set_strict_dim_for_test`].
static STRICT_DIM_STATE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// `true` when [`ENV_REQUIRE_DIM_MATCH`] strict-dimension mode is on.
#[must_use]
pub fn strict_dim_enabled() -> bool {
    match STRICT_DIM_STATE.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let on = env_flag_truthy(ENV_REQUIRE_DIM_MATCH);
            STRICT_DIM_STATE.store(if on { 2 } else { 1 }, Ordering::Relaxed);
            on
        }
    }
}

/// Test-only override for the G4 strict-dim cache. `Some(v)` forces
/// the mode; `None` resets to "re-read the env on next check".
/// Process-global — tests that flip it must restore `None` before
/// returning (RAII guard recommended) so parallel tests observe the
/// unset default.
#[doc(hidden)]
pub fn set_strict_dim_for_test(forced: Option<bool>) {
    let v = match forced {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    STRICT_DIM_STATE.store(v, Ordering::Relaxed);
}

/// v1.0.0 #2167 — env flag that puts embedding-space provenance into
/// STRICT mode: a strict operator demands explicit attestation of the
/// vector space (`ai-memory reembed` / `reembed --stamp-only`), so the
/// [G1] boot-adoption of legacy NULL rows is DISABLED (§5) and a
/// heterogeneous boot census degrades semantic recall to keyword
/// (§6, the #1593 fail-closed posture). Truthy set (`1`/`true`/`yes`/
/// `on`) mirrors the `AI_MEMORY_REQUIRE_*` gate family. Default: unset
/// ⇒ permissive (adoption enabled, homogeneous corpora unchanged).
pub const ENV_REQUIRE_EMBED_MODEL_MATCH: &str = "AI_MEMORY_REQUIRE_EMBED_MODEL_MATCH";

/// #2167 strict embed-model-match cache. Read at a handful of boot /
/// recall-degrade decision points, so cached behind an atomic exactly
/// like [`STRICT_DIM_STATE`]. Tri-state: 0 = uninitialised (read env),
/// 1 = off, 2 = on. Tests flip it via [`set_strict_embed_model_match_for_test`].
static STRICT_EMBED_MODEL_MATCH_STATE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);

/// `true` when [`ENV_REQUIRE_EMBED_MODEL_MATCH`] strict mode is on
/// (#2167 [G1] / §6). Read at boot (adoption + census gates) and on
/// the recall-degrade decision — a cold path, one env read cached.
#[must_use]
pub fn strict_embed_model_match_enabled() -> bool {
    match STRICT_EMBED_MODEL_MATCH_STATE.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            let on = env_flag_truthy(ENV_REQUIRE_EMBED_MODEL_MATCH);
            STRICT_EMBED_MODEL_MATCH_STATE.store(if on { 2 } else { 1 }, Ordering::Relaxed);
            on
        }
    }
}

/// Test-only override for the #2167 strict embed-model-match cache
/// ([`set_strict_dim_for_test`] twin; avoids the #2115 env-lock
/// hazard). `Some(v)` forces the mode; `None` re-reads the env on the
/// next check. Process-global — restore `None` before returning.
#[doc(hidden)]
pub fn set_strict_embed_model_match_for_test(forced: Option<bool>) {
    let v = match forced {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    STRICT_EMBED_MODEL_MATCH_STATE.store(v, Ordering::Relaxed);
}

/// v0.9 #1005 (G4) — typed record of a dimension mismatch caught at
/// the vector-index boundary under [`ENV_REQUIRE_DIM_MATCH`] strict
/// mode. Carried in the rejection log line (and available to future
/// callers that want a typed error) instead of the silent
/// zip-truncation the tolerant default performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddingDimMismatch {
    /// Dimensionality of the reference embedding (the index side).
    pub expected: usize,
    /// Dimensionality of the offending embedding (the incoming side).
    pub actual: usize,
}

impl std::fmt::Display for EmbeddingDimMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "embedding dimension mismatch: expected {}, got {}",
            self.expected, self.actual
        )
    }
}

impl std::error::Error for EmbeddingDimMismatch {}

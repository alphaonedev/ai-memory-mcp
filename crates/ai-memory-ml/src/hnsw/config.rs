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

use crate::models::embedding_contract::env_flag_truthy;
pub use crate::models::embedding_contract::{
    ENV_REQUIRE_EMBED_MODEL_MATCH, set_strict_embed_model_match_for_test,
    strict_embed_model_match_enabled,
};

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

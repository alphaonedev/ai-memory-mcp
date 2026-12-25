// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 (`ai-memory-core`) embedding contract: the [`Embed`] trait,
//! canonical document template, BLOB wire codec, oversize cap, active
//! embedding-space slot, and strict embed-model-match flag (#10749 Phase 3C).
//!
//! Lifted from `embeddings` / `hnsw` (L2) so `store` / `store-postgres` (L3)
//! depend strictly downward on L0 rather than on the ML crate. Re-exported at
//! the historical `crate::embeddings::*` and `crate::hnsw::*` paths so all
//! callers compile unchanged.

use std::sync::atomic::Ordering;

use anyhow::Result;

/// #1558 batch 5 wave 2 — the canonical embedding/rerank document
/// template: `"{title} {content}"`.
///
/// LOAD-BEARING: every surface that embeds a memory (store / update /
/// dedup-check / reflect / federation refresh / backfill) and the
/// cross-encoder reranker must build the document text with this exact
/// template — a drifted spelling at any one site would silently skew
/// similarity scores between write-time vectors and query-time
/// comparisons. One definition; byte-identical to the prior inline
/// `format!` at every routed site.
#[must_use]
pub fn embedding_document(
    title: impl std::fmt::Display,
    content: impl std::fmt::Display,
) -> String {
    format!("{title} {content}")
}

/// Maximum byte length of text submitted to an embedder before skipping.
///
/// `Skipped("content > 65536 bytes")` rather than blowing up the
/// chat/embed RPC. Operators who want larger embeddings can grow this
/// constant alongside the F10 HTTP threshold.
pub const EMBED_MAX_BYTES: usize = 64 * 1024;

/// #1595 — single source of the [`EMBED_MAX_BYTES`] oversize check +
/// its human-readable skip reason. `Some(reason)` when `byte_len`
/// exceeds the cap, `None` otherwise. Shared by the store path and the
/// backfill / reembed sweeps so the client-side guard and its WARN text
/// can never drift between the write-time and batch paths.
#[must_use]
pub fn oversize_embed_reason(byte_len: usize) -> Option<String> {
    (byte_len > EMBED_MAX_BYTES)
        .then(|| format!("content {byte_len} bytes exceeds embed cap {EMBED_MAX_BYTES} bytes"))
}

/// Default space-fingerprint sentinel returned by [`Embed::space_fingerprint`]
/// for implementors that do not override it (byte-identical to
/// `embedding_space_fingerprint("mock-embedder")`).
pub const MOCK_EMBEDDER_SPACE_FINGERPRINT: &str = "mock-embedder#none";

/// v0.7.0 L0.7 — minimal dyn-compatible trait that abstracts "produces
/// embedding vectors" away from the concrete `Embedder` enum.
///
/// Implementations are required to be `Send + Sync` so the trait
/// object is safe to hand across `tokio::task::spawn_blocking`
/// boundaries (as the daemon's B3 family-embedding precompute does).
///
/// Bug memory: `_v070_grand_slam/layer_0_7/bugs_surfaced/8f3443c5`.
pub trait Embed: Send + Sync {
    /// Produce a single embedding vector for `text`.
    ///
    /// # Errors
    ///
    /// Implementor-specific (I/O, tokenisation, or model-forward failures).
    fn embed(&self, text: &str) -> Result<Vec<f32>>;

    /// Produce a single embedding vector for `text` used as a search
    /// query. Default implementation delegates to [`Embed::embed`],
    /// which is correct for symmetric embedders; asymmetric backends
    /// override it to apply their query prefix (#1520).
    ///
    /// # Errors
    ///
    /// Same as [`Embed::embed`].
    fn embed_query(&self, text: &str) -> Result<Vec<f32>> {
        self.embed(text)
    }

    /// v1.0.0 #2577 — [`Embed::embed_query`] under a wall-clock budget.
    ///
    /// The default implementation IGNORES `budget` and delegates, which is
    /// correct for every implementor that cannot stall on a network.
    ///
    /// # Errors
    ///
    /// Same as [`Embed::embed_query`], plus a budget-expiry error from
    /// implementors that honour `budget`.
    fn embed_query_bounded(
        &self,
        text: &str,
        budget: Option<std::time::Duration>,
    ) -> Result<Vec<f32>> {
        let _ = budget;
        self.embed_query(text)
    }

    /// Produce embedding vectors for a batch of texts. Default
    /// implementation calls [`Embed::embed`] in a loop; implementors
    /// may override to do native batching.
    ///
    /// # Errors
    ///
    /// Propagates the first per-text error from [`Embed::embed`].
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        texts.iter().map(|t| self.embed(t)).collect()
    }

    /// #1598 / #1594 — true when the embedder's most recent remote
    /// call failed (live-degraded posture). Default `false`.
    fn is_degraded(&self) -> bool {
        false
    }

    /// #3063 — canonical model id of the CONSTRUCTED embedder for the
    /// capabilities surface, or `None` when the impl carries none.
    fn embedding_model_id(&self) -> Option<String> {
        None
    }

    /// #3063 — vector dimensionality of the CONSTRUCTED embedder, or `None`
    /// for impls that report none. See [`Embed::embedding_model_id`].
    fn embedding_dim(&self) -> Option<usize> {
        None
    }

    /// #2167 — the embedding-space fingerprint of the vectors this embedder
    /// produces, exposed on `dyn Embed` so trait-generic backfill sweeps
    /// can stamp the live space without a concrete `Embedder`. The default
    /// is [`MOCK_EMBEDDER_SPACE_FINGERPRINT`].
    fn space_fingerprint(&self) -> String {
        MOCK_EMBEDDER_SPACE_FINGERPRINT.to_string()
    }

    /// v1.0.0 #2577 — the key under which this embedder's query vectors may
    /// be cached process-wide, or `None` to opt OUT of caching entirely.
    ///
    /// **Defaults to `None`, and that default is load-bearing.**
    fn query_cache_space(&self) -> Option<String> {
        None
    }
}

// ---------------------------------------------------------------------------
// v0.6.3.1 Phase P2 — embedding BLOB magic-byte header (G13)
// ---------------------------------------------------------------------------

/// Magic byte declaring "little-endian f32" payload follows.
pub const EMBEDDING_HEADER_LE_F32: u8 = 0x01;

/// Magic byte declaring "big-endian f32" payload follows. Reserved — the
/// reader rejects this until v0.7 adds endianness conversion.
pub const EMBEDDING_HEADER_BE_F32: u8 = 0x02;

/// Errors produced by the embedding BLOB codec. Distinguishes the three
/// failure modes operators want to triage independently:
///
/// * `UnknownHeader` — first byte is neither 0x01 nor "looks like raw LE f32".
/// * `BigEndianUnsupported` — header is 0x02.
/// * `MalformedLength` — payload length is not a multiple of 4.
#[derive(Debug)]
pub enum EmbeddingFormatError {
    UnknownHeader(u8),
    BigEndianUnsupported,
    MalformedLength(usize),
}

impl std::fmt::Display for EmbeddingFormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownHeader(b) => write!(f, "unknown embedding header byte: 0x{b:02x}"),
            Self::BigEndianUnsupported => write!(
                f,
                "big-endian f32 embeddings (header 0x02) are not supported until v0.7"
            ),
            Self::MalformedLength(n) => {
                write!(f, "embedding payload length {n} is not a multiple of 4")
            }
        }
    }
}

impl std::error::Error for EmbeddingFormatError {}

/// Encode a `[f32]` slice as a length-prefixed BLOB suitable for the
/// `memories.embedding` column.
///
/// Layout: `[0x01][LE f32 #0 (4 bytes)][LE f32 #1]...`. Empty input still
/// emits the header so the round-trip preserves "I am an empty vector"
/// versus "I am a legacy unheaded blob"; downstream code should treat
/// empty embeddings as "no embedding" before reaching this codec.
#[must_use]
pub fn encode_embedding_blob(embedding: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + embedding.len() * 4);
    out.push(EMBEDDING_HEADER_LE_F32);
    for f in embedding {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out
}

/// Decode an `embedding` BLOB back into `Vec<f32>`.
///
/// Tolerates legacy (pre-v17) rows that have no header byte — the historical
/// format was raw LE f32, so a payload whose length is a multiple of 4 with
/// no leading 0x01 is treated as legacy and decoded directly.
///
/// # Errors
///
/// Returns [`EmbeddingFormatError`] on:
/// * Unknown header byte (anything other than 0x01 in a row whose length is
///   `1 + 4n`).
/// * Big-endian header (0x02) — reserved for v0.7.
/// * Length neither `4n` (legacy) nor `1 + 4n` (v17).
pub fn decode_embedding_blob(bytes: &[u8]) -> Result<Vec<f32>, EmbeddingFormatError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    // Headed case: leading byte is the magic and the rest is `4n` bytes.
    if bytes.len() % 4 == 1 {
        let header = bytes[0];
        return match header {
            EMBEDDING_HEADER_LE_F32 => {
                let payload = &bytes[1..];
                Ok(payload
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect())
            }
            EMBEDDING_HEADER_BE_F32 => Err(EmbeddingFormatError::BigEndianUnsupported),
            other => Err(EmbeddingFormatError::UnknownHeader(other)),
        };
    }

    // Legacy unheaded case: raw LE f32, length must be a multiple of 4.
    if bytes.len().is_multiple_of(4) {
        return Ok(bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect());
    }

    Err(EmbeddingFormatError::MalformedLength(bytes.len()))
}

/// Number of f32 elements encoded in `bytes`, regardless of header presence.
/// Used by the `dim_violations` stats path to compute per-row dim without
/// allocating a `Vec<f32>`.
#[must_use]
pub fn decoded_dim(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    if bytes.len() % 4 == 1 {
        return (bytes.len() - 1) / 4;
    }
    bytes.len() / 4
}

// ---------------------------------------------------------------------------
// v1.0.0 #2167 — process-wide active embedding space & strict-match flag
// ---------------------------------------------------------------------------

/// v1.0.0 #2167 (S8 restore/migrate heal) — the process-wide ACTIVE
/// embedding-space fingerprint, seeded once at every embedder-construction
/// boot site (serve / mcp) from the resolved model, alongside the §5
/// adoption + §6 census. Read by the archive-RESTORE heal to classify a
/// restored row's carried `embedding_space`.
static ACTIVE_EMBEDDING_SPACE: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// Seed (or clear, with `None`) the process-wide active embedding-space
/// fingerprint. Idempotent; the last writer wins. Called at every boot
/// site that resolves an embedder, and by tests. A poisoned lock is
/// tolerated (the seed is best-effort — a failed seed degrades the restore
/// heal to its `None` posture, which is still safe).
pub fn set_active_embedding_space(space: Option<String>) {
    if let Ok(mut guard) = ACTIVE_EMBEDDING_SPACE.write() {
        *guard = space;
    }
}

/// Read the process-wide active embedding-space fingerprint (`None` when
/// unseeded). See [`set_active_embedding_space`].
#[must_use]
pub fn active_embedding_space() -> Option<String> {
    ACTIVE_EMBEDDING_SPACE.read().ok().and_then(|g| g.clone())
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

/// Shared truthy-set parse for the #1005 / #2167 vector-index flags.
/// Mirrors the `AI_MEMORY_REQUIRE_*` truthy set (`1`/`true`/`yes`/`on`).
pub fn env_flag_truthy(name: &str) -> bool {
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

/// #2167 strict embed-model-match cache. Read at a handful of boot /
/// recall-degrade decision points, so cached behind an atomic. Tri-state:
/// 0 = uninitialised (read env), 1 = off, 2 = on. Tests flip it via
/// [`set_strict_embed_model_match_for_test`].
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

/// Test-only override for the #2167 strict embed-model-match cache.
/// `Some(v)` forces the mode; `None` re-reads the env on the next check.
/// Process-global — restore `None` before returning.
#[doc(hidden)]
pub fn set_strict_embed_model_match_for_test(forced: Option<bool>) {
    let v = match forced {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    STRICT_EMBED_MODEL_MATCH_STATE.store(v, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubEmbed;
    impl Embed for StubEmbed {
        fn embed(&self, text: &str) -> Result<Vec<f32>> {
            Ok(vec![text.len() as f32])
        }
    }

    #[test]
    fn embedding_document_formats_title_and_content() {
        assert_eq!(embedding_document("hello", "world"), "hello world");
    }

    #[test]
    fn oversize_embed_reason_boundary() {
        assert!(oversize_embed_reason(EMBED_MAX_BYTES).is_none());
        let reason = oversize_embed_reason(EMBED_MAX_BYTES + 1).expect("oversize");
        assert!(reason.contains(&(EMBED_MAX_BYTES + 1).to_string()));
    }

    #[test]
    fn blob_codec_round_trips_and_rejects_bad_headers() {
        let vec = vec![0.25_f32, -1.5, 42.0];
        let encoded = encode_embedding_blob(&vec);
        assert_eq!(encoded[0], EMBEDDING_HEADER_LE_F32);
        assert_eq!(decoded_dim(&encoded), 3);
        assert_eq!(decode_embedding_blob(&encoded).expect("decode"), vec);

        let mut be = encoded.clone();
        be[0] = EMBEDDING_HEADER_BE_F32;
        assert!(matches!(
            decode_embedding_blob(&be),
            Err(EmbeddingFormatError::BigEndianUnsupported)
        ));

        let mut bad = encoded;
        bad[0] = 0x99;
        assert!(matches!(
            decode_embedding_blob(&bad),
            Err(EmbeddingFormatError::UnknownHeader(0x99))
        ));

        assert!(matches!(
            decode_embedding_blob(&[0x01, 0x02]),
            Err(EmbeddingFormatError::MalformedLength(2))
        ));
    }

    #[test]
    fn embed_trait_defaults_match_contract() {
        let stub = StubEmbed;
        assert_eq!(stub.embed_query("abc").expect("q"), vec![3.0]);
        assert_eq!(stub.embed_query_bounded("ab", None).expect("qb"), vec![2.0]);
        assert_eq!(
            stub.embed_batch(&["a", "bb"]).expect("batch"),
            vec![vec![1.0], vec![2.0]]
        );
        assert!(!stub.is_degraded());
        assert_eq!(stub.embedding_model_id(), None);
        assert_eq!(stub.embedding_dim(), None);
        assert_eq!(stub.space_fingerprint(), MOCK_EMBEDDER_SPACE_FINGERPRINT);
        assert_eq!(stub.query_cache_space(), None);
    }

    #[test]
    fn strict_embed_model_match_override_round_trip() {
        struct ResetStrictGuard;
        impl Drop for ResetStrictGuard {
            fn drop(&mut self) {
                set_strict_embed_model_match_for_test(None);
            }
        }
        let _reset = ResetStrictGuard;
        set_strict_embed_model_match_for_test(Some(true));
        assert!(strict_embed_model_match_enabled());
        set_strict_embed_model_match_for_test(Some(false));
        assert!(!strict_embed_model_match_enabled());
    }
}

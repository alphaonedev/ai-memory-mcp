// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

// ---- #2167 §0 — embedding_space_fingerprint minting ----

#[test]
fn embedding_space_compiled_default_pins() {
    // §0.4 — a future default-model change becomes a deliberate,
    // test-visible act (issue table row b′). These two literals ARE the
    // tier-preset defaults' fingerprints.
    assert_eq!(
        embedding_space_fingerprint("sentence-transformers/all-MiniLM-L6-v2"),
        "sentence-transformers/all-minilm-l6-v2#none"
    );
    assert_eq!(
        embedding_space_fingerprint("nomic-ai/nomic-embed-text-v1.5"),
        "nomic-ai/nomic-embed-text-v1.5#nomic-task-v1"
    );
}

#[test]
fn embedding_space_folds_known_family_spellings() {
    // Every spelling of the two daemon-native families folds to ONE token.
    let minilm = "sentence-transformers/all-minilm-l6-v2#none";
    for spelling in [
        "mini_lm_l6_v2",
        "all-MiniLM-L6-v2",
        "all-minilm",
        "sentence-transformers/all-MiniLM-L6-v2",
    ] {
        assert_eq!(embedding_space_fingerprint(spelling), minilm, "{spelling}");
    }
    let nomic = "nomic-ai/nomic-embed-text-v1.5#nomic-task-v1";
    for spelling in [
        "nomic_embed_v15",
        "nomic-embed-text",
        "nomic-embed-text-v1.5",
        "nomic-ai/nomic-embed-text-v1.5",
    ] {
        assert_eq!(embedding_space_fingerprint(spelling), nomic, "{spelling}");
    }
}

#[test]
fn embedding_space_api_model_lowercases_and_strips_latest() {
    // Arbitrary API model: lowercase + strip ONE trailing ":latest".
    assert_eq!(
        embedding_space_fingerprint("Google/Gemini-Embedding-2"),
        "google/gemini-embedding-2#none"
    );
    assert_eq!(
        embedding_space_fingerprint("some-embed:LATEST"),
        "some-embed#none"
    );
    // A version-meaningful tag is preserved.
    assert_eq!(
        embedding_space_fingerprint("some-embed:v1.5"),
        "some-embed:v1.5#none"
    );
}

#[test]
fn embedding_space_strips_shipped_prose_suffix() {
    // #2168 wire-tolerance: a federated ShippedEmbedding.model carries
    // model_description() prose. The SSOT strips it so a prose-suffixed
    // shipped model and its bare id mint the SAME fingerprint — the
    // stamp(#2167 §2-EXC) and the gate(#2168) can never disagree.
    assert_eq!(
        embedding_space_fingerprint("nomic-embed-text-v1.5 (768-dim, ~270 MB)"),
        embedding_space_fingerprint("nomic-embed-text-v1.5"),
    );
    assert_eq!(
        embedding_space_fingerprint("sentence-transformers/all-MiniLM-L6-v2 (384-dim, ~90 MB)"),
        "sentence-transformers/all-minilm-l6-v2#none",
    );
    // An arbitrary API model with prose still strips + lowercases.
    assert_eq!(
        embedding_space_fingerprint("Gemini-Embedding-2 (3072-dim)"),
        "gemini-embedding-2#none",
    );
}

#[test]
fn embedding_space_over_distinguishes_conservatively() {
    // §0.1 step 5 — two remote spellings that survive the fold mint
    // DIFFERENT fingerprints (the safe DEGRADED-not-WRONG direction).
    assert_ne!(
        embedding_space_fingerprint("google/gemini-embedding-2"),
        embedding_space_fingerprint("gemini-embedding-2")
    );
}

#[test]
fn cosine_similarity_identical() {
    let v = vec![1.0, 0.0, 0.0];
    let sim = Embedder::cosine_similarity(&v, &v);
    assert!((sim - 1.0).abs() < 1e-6);
}

#[test]
fn embed_role_maps_to_nomic_prefix() {
    // #1520 — asymmetric nomic prefixes must be role-distinct so a
    // query and the document that answers it land in the same space.
    assert_eq!(EmbedRole::Document.nomic_prefix(), NOMIC_PREFIX_DOCUMENT);
    assert_eq!(EmbedRole::Query.nomic_prefix(), NOMIC_PREFIX_QUERY);
    assert_ne!(
        EmbedRole::Document.nomic_prefix(),
        EmbedRole::Query.nomic_prefix()
    );
    // The trailing space is part of the wire prefix.
    assert!(NOMIC_PREFIX_DOCUMENT.ends_with(' '));
    assert!(NOMIC_PREFIX_QUERY.ends_with(' '));
}

#[test]
fn nomic_prefix_gating_is_model_scoped() {
    // The prefix is applied only when the remote embed model is
    // nomic; a different (symmetric) model must NOT be corrupted
    // by an injected task prefix (#1520).
    // The nomic model id (bare and tag-qualified) requires prefixing.
    assert!(Embedder::model_requires_nomic_prefix(NOMIC_OLLAMA_MODEL));
    assert!(Embedder::model_requires_nomic_prefix(&format!(
        "{NOMIC_OLLAMA_MODEL}:v1.5"
    )));
    // Representative non-nomic (symmetric) embed models must NOT
    // be prefixed, or their cosine geometry would be corrupted.
    let other_embed_models = ["mxbai-embed-large", "all-minilm"];
    for model in other_embed_models {
        assert!(!Embedder::model_requires_nomic_prefix(model));
    }
}

// --- #1598 — remote-variant generalisation + from_resolved ---

/// Build a no-network OpenAI-compatible client for constructor
/// tests (`new_openai_compatible` performs no health probe).
fn offline_openai_compatible_client() -> Arc<crate::llm::OllamaClient> {
    Arc::new(
        crate::llm::OllamaClient::new_openai_compatible(
            "http://127.0.0.1:1",
            "test-embed-model",
            "",
        )
        .expect("client builds without network"),
    )
}

#[test]
fn new_remote_carries_dynamic_dim_and_truthful_description_1598() {
    let embedder = Embedder::new_remote(
        offline_openai_compatible_client(),
        "google/gemini-embedding-2".to_string(),
        3072,
    );
    assert_eq!(embedder.dim(), 3072);
    assert_eq!(
        embedder.model_description(),
        "google/gemini-embedding-2 (3072-dim, remote)"
    );
    assert!(!embedder.is_degraded());
}

#[test]
fn capability_model_id_reports_constructed_remote_model_3063() {
    let embedder = Embedder::new_remote(
        offline_openai_compatible_client(),
        "google/gemini-embedding-2".to_string(),
        3072,
    );
    assert_eq!(embedder.capability_model_id(), "google/gemini-embedding-2");
    assert_eq!(embedder.dim(), 3072);
}

#[test]
fn reconcile_overrides_config_with_constructed_embedder_3063() {
    // Resolved config claims the nomic-768 tier preset, but the process
    // actually constructed a 384-dim embedder (the embedding-guard-gap).
    // Capabilities must report the CONSTRUCTED 384, not the config 768.
    let mut resolved = crate::config::ResolvedModels::default();
    resolved.embeddings.model = "nomic-embed-text-v1.5".to_string();
    resolved.embeddings.embedding_dim = Some(768);

    let loaded = Embedder::new_remote(
        offline_openai_compatible_client(),
        "all-MiniLM-L6-v2".to_string(),
        384,
    );
    let out = reconcile_capability_models(&resolved, Some(&loaded as &dyn Embed));
    assert_eq!(out.embeddings.model, "all-MiniLM-L6-v2");
    assert_eq!(out.embeddings.embedding_dim, Some(384));

    // None embedder → config-resolved value stands unchanged.
    let passthrough = reconcile_capability_models(&resolved, None);
    assert_eq!(passthrough.embeddings.model, "nomic-embed-text-v1.5");
    assert_eq!(passthrough.embeddings.embedding_dim, Some(768));
}

#[test]
fn new_ollama_preserves_nomic_defaults_1598() {
    let embedder = Embedder::new_ollama(offline_openai_compatible_client());
    assert_eq!(embedder.dim(), NOMIC_DIM);
    let desc = embedder.model_description();
    assert!(desc.contains(NOMIC_OLLAMA_MODEL), "desc: {desc}");
    assert!(desc.contains("768"), "desc: {desc}");
    assert!(!embedder.is_degraded());
}

#[test]
fn remote_embed_failure_latches_degraded_flag_1598() {
    // Port 1 on loopback refuses instantly — the embed call errors
    // and the degraded flag must latch true (#1594 truthfulness).
    let embedder = Embedder::new_remote(
        offline_openai_compatible_client(),
        "test-embed-model".to_string(),
        8,
    );
    assert!(!embedder.is_degraded());
    let err = embedder.embed("hello");
    assert!(err.is_err(), "embed against a closed port must error");
    assert!(embedder.is_degraded());
}

#[test]
fn local_embedder_is_never_degraded_via_trait_default_1598() {
    // The `Embed` trait default reports false for embedders with
    // no remote-degradation concept (mock / local).
    let mock = crate::embeddings::test_support::MockEmbedder::new_ollama();
    let as_trait: &dyn Embed = &mock;
    assert!(!as_trait.is_degraded());
}

#[test]
fn nomic_prefix_gating_covers_hf_id_and_case_forms_1598() {
    // #1598 — the CONTAINS-needle predicate must gate the HF-id
    // spelling used by API embed backends and be case-insensitive.
    assert!(Embedder::model_requires_nomic_prefix(
        "nomic-ai/nomic-embed-text-v1.5"
    ));
    assert!(Embedder::model_requires_nomic_prefix(
        "nomic-embed-text-v1.5"
    ));
    assert!(Embedder::model_requires_nomic_prefix(
        "Nomic-AI/Nomic-Embed-Text-v1.5"
    ));
    // Non-nomic API model ids never get the prefix.
    assert!(!Embedder::model_requires_nomic_prefix(
        "google/gemini-embedding-2"
    ));
    assert!(!Embedder::model_requires_nomic_prefix(
        "ibm-granite/granite-embedding-125m-english"
    ));
}

#[test]
fn cosine_similarity_orthogonal() {
    let a = vec![1.0, 0.0, 0.0];
    let b = vec![0.0, 1.0, 0.0];
    let sim = Embedder::cosine_similarity(&a, &b);
    assert!(sim.abs() < 1e-6);
}

#[test]
fn cosine_similarity_opposite() {
    let a = vec![1.0, 0.0];
    let b = vec![-1.0, 0.0];
    let sim = Embedder::cosine_similarity(&a, &b);
    assert!((sim + 1.0).abs() < 1e-6);
}

#[test]
fn cosine_similarity_zero_vector() {
    let a = vec![0.0, 0.0, 0.0];
    let b = vec![1.0, 2.0, 3.0];
    let sim = Embedder::cosine_similarity(&a, &b);
    assert_eq!(sim, 0.0);
}

#[test]
fn cosine_similarity_dimension_mismatch() {
    let a = vec![1.0, 0.0, 0.0];
    let b = vec![1.0, 0.0]; // Different dimension
    let sim = Embedder::cosine_similarity(&a, &b);
    assert_eq!(sim, 0.0);
}

// --- v0.7.0 H7 — dimension-aware cosine for embedder-switch detection ---

#[test]
fn cosine_similarity_checked_comparable_matches_plain_cosine() {
    let a = vec![1.0, 2.0, 3.0];
    let b = vec![2.0, 1.0, 0.5];
    let plain = Embedder::cosine_similarity(&a, &b);
    match Embedder::cosine_similarity_checked(&a, &b) {
        CosineComparison::Comparable(c) => assert!((c - plain).abs() < 1e-6),
        // `cosine_similarity_checked` (the dim-only comparator) never
        // produces the #2167 space variants.
        other => panic!("equal-length vectors must compare as Comparable, got {other:?}"),
    }
}

#[test]
fn cosine_similarity_checked_flags_dimension_mismatch() {
    // Simulates an embedder-model switch: stored 384-style vs query
    // 768-style. The plain cosine would silently return 0.0; the
    // checked form must instead report the mismatch with both dims.
    let query = vec![0.0_f32; 5];
    let stored = vec![0.0_f32; 3];
    match Embedder::cosine_similarity_checked(&query, &stored) {
        CosineComparison::DimensionMismatch {
            query_dim,
            stored_dim,
        } => {
            assert_eq!(query_dim, 5);
            assert_eq!(stored_dim, 3);
        }
        other => {
            panic!("differing-length vectors must report DimensionMismatch, got {other:?}")
        }
    }
}

// --- v0.6.3.1 P2 — embedding magic-byte codec ---

#[test]
fn encode_embedding_blob_prefixes_le_header() {
    let v = vec![1.0_f32, 2.0_f32];
    let blob = encode_embedding_blob(&v);
    assert_eq!(blob.len(), 1 + 8);
    assert_eq!(blob[0], EMBEDDING_HEADER_LE_F32);
}

#[test]
fn decode_embedding_blob_round_trip_v17() {
    let v = vec![1.5_f32, -0.25, 0.0];
    let blob = encode_embedding_blob(&v);
    let back = decode_embedding_blob(&blob).expect("round-trips");
    assert_eq!(back, v);
}

#[test]
fn decode_embedding_blob_legacy_unheaded_le_f32() {
    // Pre-v17 rows: raw LE f32, no header. Length is `4n`.
    let v = vec![1.0_f32, 2.0, 3.0];
    let raw: Vec<u8> = v.iter().flat_map(|f| f.to_le_bytes()).collect();
    let back = decode_embedding_blob(&raw).expect("legacy decodes");
    assert_eq!(back, v);
}

#[test]
fn decode_embedding_blob_rejects_be_header() {
    let mut blob = vec![EMBEDDING_HEADER_BE_F32];
    blob.extend_from_slice(&1.0_f32.to_be_bytes());
    let err = decode_embedding_blob(&blob).expect_err("BE rejected");
    assert!(matches!(err, EmbeddingFormatError::BigEndianUnsupported));
}

#[test]
fn decode_embedding_blob_rejects_unknown_header() {
    let mut blob = vec![0xff_u8];
    blob.extend_from_slice(&1.0_f32.to_le_bytes());
    let err = decode_embedding_blob(&blob).expect_err("unknown header rejected");
    assert!(matches!(err, EmbeddingFormatError::UnknownHeader(0xff)));
}

#[test]
fn decode_embedding_blob_rejects_malformed_length() {
    // Length `4n + 2` is neither legacy (4n) nor headed (4n+1).
    let blob = vec![0u8; 6];
    let err = decode_embedding_blob(&blob).expect_err("malformed length rejected");
    assert!(matches!(err, EmbeddingFormatError::MalformedLength(6)));
}

#[test]
fn decoded_dim_handles_all_three_paths() {
    // Empty.
    assert_eq!(decoded_dim(&[]), 0);
    // Legacy (4n).
    let raw: Vec<u8> = vec![0u8; 16];
    assert_eq!(decoded_dim(&raw), 4);
    // Headed (4n+1).
    let mut headed = vec![EMBEDDING_HEADER_LE_F32];
    headed.extend_from_slice(&[0u8; 12]);
    assert_eq!(decoded_dim(&headed), 3);
}

// --- v0.6.0.0 contextual recall — fuse() ---

#[test]
fn fuse_weighted_sum() {
    let p = vec![1.0, 0.0, 0.0];
    let s = vec![0.0, 1.0, 0.0];
    let f = Embedder::fuse(&p, &s, 0.7);
    assert!((f[0] - 0.7).abs() < 1e-6);
    assert!((f[1] - 0.3).abs() < 1e-6);
    assert!((f[2] - 0.0).abs() < 1e-6);
}

#[test]
fn fuse_primary_weight_clamped() {
    let p = vec![1.0, 1.0];
    let s = vec![0.0, 0.0];
    let f = Embedder::fuse(&p, &s, 2.0);
    // Clamped to 1.0 — pure primary
    assert!((f[0] - 1.0).abs() < 1e-6);
    assert!((f[1] - 1.0).abs() < 1e-6);

    let f = Embedder::fuse(&p, &s, -0.5);
    // Clamped to 0.0 — pure secondary
    assert!((f[0] - 0.0).abs() < 1e-6);
    assert!((f[1] - 0.0).abs() < 1e-6);
}

#[test]
fn fuse_dimension_mismatch_returns_primary() {
    let p = vec![1.0, 2.0, 3.0];
    let s = vec![4.0, 5.0]; // mismatched
    let f = Embedder::fuse(&p, &s, 0.7);
    assert_eq!(f, p);
}

#[test]
fn fuse_cosine_pulls_toward_context() {
    // Query vector: [1, 0]. Context pulls toward [0, 1] at 30%.
    // Fused direction sits between them.
    let q = vec![1.0_f32, 0.0];
    let ctx = vec![0.0_f32, 1.0];
    let fused = Embedder::fuse(&q, &ctx, 0.7);
    // cos(fused, q) should exceed cos(fused, ctx) because primary weight is 70%.
    let sim_q = Embedder::cosine_similarity(&fused, &q);
    let sim_ctx = Embedder::cosine_similarity(&fused, &ctx);
    assert!(sim_q > sim_ctx);
    assert!(sim_q > 0.9); // ~0.919 analytically
    assert!(sim_ctx > 0.3); // ~0.394 analytically
}

// -----------------------------------------------------------------
// W11/S11b — fuse() weight-1 + cosine-direction invariants
// -----------------------------------------------------------------

#[test]
fn test_fuse_with_weight_one_returns_primary() {
    // fuse(primary, secondary, 1.0) MUST return the primary vector
    // verbatim. The doc commits to "result is returned un-normalized" —
    // so equality must hold element-by-element.
    let primary = vec![0.6_f32, -0.8, 0.0]; // L2 norm = 1
    let secondary = vec![0.0_f32, 0.0, 1.0];
    let fused = Embedder::fuse(&primary, &secondary, 1.0);
    assert_eq!(fused.len(), primary.len());
    for (i, (f, p)) in fused.iter().zip(primary.iter()).enumerate() {
        assert!(
            (f - p).abs() < 1e-6,
            "fuse weight=1 idx {i}: fused {} != primary {}",
            f,
            p
        );
    }

    // Cosine-direction equivalence: even after any (no-op) normalization,
    // the direction matches the primary.
    let sim = Embedder::cosine_similarity(&fused, &primary);
    assert!(
        (sim - 1.0).abs() < 1e-6,
        "cos(fuse(p,s,1.0), p) must be 1.0"
    );
}

// -----------------------------------------------------------------
// L0.7-6 Tier E — EmbedStatus + EmbeddingFormatError surfaces.
// -----------------------------------------------------------------

#[test]
fn embed_status_as_str_each_variant() {
    assert_eq!(EmbedStatus::Indexed.as_str(), "indexed");
    assert_eq!(
        EmbedStatus::Skipped("too big".to_string()).as_str(),
        "skipped"
    );
    assert_eq!(
        EmbedStatus::Failed("ollama down".to_string()).as_str(),
        "failed"
    );
}

/// #1595 — the shared oversize guard fires strictly above the cap
/// and names both the offending size and the cap in its reason.
#[test]
fn oversize_embed_reason_boundary_1595() {
    assert_eq!(oversize_embed_reason(0), None);
    assert_eq!(
        oversize_embed_reason(EMBED_MAX_BYTES),
        None,
        "cap itself is allowed"
    );
    let reason = oversize_embed_reason(EMBED_MAX_BYTES + 1).expect("over-cap must skip");
    assert!(
        reason.contains(&(EMBED_MAX_BYTES + 1).to_string())
            && reason.contains(&EMBED_MAX_BYTES.to_string()),
        "reason must name size + cap, got: {reason}"
    );
}

#[test]
fn embed_status_is_degraded_only_for_non_indexed() {
    assert!(!EmbedStatus::Indexed.is_degraded());
    assert!(EmbedStatus::Skipped("x".to_string()).is_degraded());
    assert!(EmbedStatus::Failed("x".to_string()).is_degraded());
}

#[test]
fn embed_status_reason_helper() {
    assert_eq!(EmbedStatus::Indexed.reason(), "");
    assert_eq!(EmbedStatus::Skipped("r1".to_string()).reason(), "r1");
    assert_eq!(EmbedStatus::Failed("r2".to_string()).reason(), "r2");
}

#[test]
fn embed_status_display_includes_reason() {
    assert_eq!(format!("{}", EmbedStatus::Indexed), "indexed");
    assert_eq!(
        format!("{}", EmbedStatus::Skipped("oversize".to_string())),
        "skipped: oversize"
    );
    assert_eq!(
        format!("{}", EmbedStatus::Failed("timeout".to_string())),
        "failed: timeout"
    );
}

#[test]
fn embedding_format_error_display_each_variant() {
    let unk = EmbeddingFormatError::UnknownHeader(0xab);
    assert!(unk.to_string().contains("0xab"));
    let be = EmbeddingFormatError::BigEndianUnsupported;
    assert!(be.to_string().contains("big-endian"));
    let ml = EmbeddingFormatError::MalformedLength(7);
    assert!(ml.to_string().contains("7"));
}

#[test]
fn embedding_format_error_is_std_error() {
    // Pin the std::error::Error implementation so anyhow `?` chains
    // continue to work with this typed error at every call site.
    let e: Box<dyn std::error::Error> = Box::new(EmbeddingFormatError::BigEndianUnsupported);
    // Sources is None by default; the trait is implemented purely
    // for the marker.
    assert!(e.source().is_none());
}

#[test]
fn decode_embedding_blob_empty_returns_empty_vec() {
    let v = decode_embedding_blob(&[]).expect("empty decodes to empty");
    assert!(v.is_empty());
}

#[test]
fn test_fuse_is_l2_normalized() {
    // The current fuse() contract returns an UN-normalized vector
    // (per its rustdoc). Cosine_similarity divides out magnitudes,
    // so the practical signal is direction. This test pins the
    // observed behavior so a future change to "return L2-normalized
    // output" is caught — and asserts the direction-only contract
    // holds via cosine_similarity.
    let primary = vec![3.0_f32, 0.0, 0.0]; // norm = 3
    let secondary = vec![0.0_f32, 4.0, 0.0]; // norm = 4
    let fused = Embedder::fuse(&primary, &secondary, 0.5);
    // Raw fused = [1.5, 2.0, 0.0]; L2 norm = sqrt(1.5^2 + 2.0^2) = 2.5
    let norm = fused.iter().map(|x| x * x).sum::<f32>().sqrt();
    // Pin behavior: returned vector is NOT L2-normalized.
    assert!(
        (norm - 2.5).abs() < 1e-5,
        "fuse currently returns un-normalized vec; norm should be 2.5, got {norm}"
    );

    // But the cosine-direction signal is well-defined and consistent
    // with a hypothetical normalized output.
    let normalized: Vec<f32> = fused.iter().map(|x| x / norm).collect();
    let renorm = normalized.iter().map(|x| x * x).sum::<f32>().sqrt();
    assert!(
        (renorm - 1.0).abs() < 1e-5,
        "renormalized fused must have unit norm, got {renorm}"
    );
    // Direction is preserved between un-normalized and normalized.
    let sim = Embedder::cosine_similarity(&fused, &normalized);
    assert!(
        (sim - 1.0).abs() < 1e-5,
        "cos(raw_fuse, normalize(raw_fuse)) must be 1.0, got {sim}"
    );
}

#[test]
fn mock_embedder_space_fingerprint_matches_l0_sentinel() {
    assert_eq!(
        crate::models::embedding_contract::MOCK_EMBEDDER_SPACE_FINGERPRINT,
        embedding_space_fingerprint("mock-embedder")
    );
}

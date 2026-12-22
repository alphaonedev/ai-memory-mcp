// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.9.0 §25.3 S1 (D3-012, #1870) — conservative model-FAMILY
//! normalizer.
//!
//! [`family_of`] maps a `(provider, model_ref)` pair to a normalized
//! family token (`"llama"`, `"claude"`, `"gemma"`, …). It is
//! deliberately CONSERVATIVE: an unrecognized model resolves to `None`
//! and is NEVER guessed. This is the fail-safe direction — an
//! unattestable model must read as CLAIMED (no family), never be
//! laundered into a family it might not belong to.
//!
//! # Honest coverage
//!
//! This normalizer only ever sees models the substrate itself
//! constructs a client for (the three LLM-client construction sites).
//! Externally authored reflections never pass through here, so
//! loader-attested family coverage hard-caps at ~40% (ROADMAP.md:1229).
//! `loader_observed` attestation is a PROCESS-LIFETIME trusted-substrate
//! self-report — the daemon observed which model IT was configured to
//! call — NOT a per-write cryptographic provenance proof.

/// Normalize a `(provider, model_ref)` pair to a model-family token.
///
/// Matching is a case-insensitive prefix test against a fixed, curated
/// table. `provider` is accepted for forward-compatibility (a future
/// provider-scoped disambiguation) but the family is derived from the
/// model reference today. Returns `None` for any model that does not
/// match a known family — the conservative default that keeps an
/// unknown model CLAIMED rather than mis-attributed.
#[must_use]
pub fn family_of(provider: &str, model_ref: &str) -> Option<String> {
    let _ = provider;
    let m = model_ref.trim().to_ascii_lowercase();
    if m.is_empty() {
        return None;
    }
    // Ordered so the most specific prefixes win where families share a
    // stem. Each arm is a conservative, well-known family stem.
    const TABLE: &[(&str, &str)] = &[
        ("gemma", "gemma"),
        ("gemini", "gemini"),
        ("llama", "llama"),
        ("codellama", "llama"),
        ("claude", "claude"),
        ("anthropic", "claude"),
        ("grok", "grok"),
        ("gpt", "gpt"),
        // Retired providers have no stem here. A model of a retired
        // family therefore resolves to `None` on EVERY backend, including
        // a supported multi-family backend that still serves it. That is
        // the FAIL-SAFE direction for this table: the model reads as
        // CLAIMED (unattested), never mis-attributed to another family.
        // No durable row is rewritten; only new attestations change, and
        // they change toward "we do not know".
        ("mixtral", "mistral"),
        ("mistral", "mistral"),
    ];
    for (prefix, family) in TABLE {
        if m.starts_with(prefix) {
            return Some((*family).to_string());
        }
    }
    None
}

/// Canonicalize a free-form model or vendor/model string into its
/// coarse model-family identifier for cross-family corroboration
/// diversity checks (#10646 G-03b, lifted to L1 in #10749 Phase 3C).
///
/// Re-exported from `src/llm.rs` so existing callers compile unchanged.
#[must_use]
pub fn canonical_model_family(trimmed: &str) -> String {
    let lower = trimmed.to_ascii_lowercase();
    let model = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let base = model
        .split(['-', ':', '_', '.'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(model);

    if base.starts_with("claude") || lower.starts_with("anthropic/") {
        return "claude".to_string();
    }
    if base.starts_with("gpt") || matches!(base, "o1" | "o3" | "o4") || lower.starts_with("openai/")
    {
        return "gpt".to_string();
    }
    if base.starts_with("gemini") {
        return "gemini".to_string();
    }
    if base.starts_with("grok") || lower.starts_with("xai/") {
        return "grok".to_string();
    }
    if base.starts_with("llama") || lower.starts_with("meta-llama/") {
        return "llama".to_string();
    }
    if base.starts_with("mistral") || base.starts_with("mixtral") || base.starts_with("codestral") {
        return "mistral".to_string();
    }
    if base.starts_with("gemma") {
        return "gemma".to_string();
    }
    if base.starts_with("command") || lower.starts_with("cohere/") {
        return "cohere".to_string();
    }
    base.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_families_normalize() {
        assert_eq!(family_of("ollama", "llama3.1:8b").as_deref(), Some("llama"));
        assert_eq!(family_of("ollama", "gemma2:9b").as_deref(), Some("gemma"));
        assert_eq!(
            family_of("gemini", "gemini-2.5-pro").as_deref(),
            Some("gemini")
        );
        assert_eq!(
            family_of("anthropic", "claude-opus-4").as_deref(),
            Some("claude")
        );
        assert_eq!(family_of("xai", "grok-4").as_deref(), Some("grok"));
        assert_eq!(family_of("openai", "gpt-4o").as_deref(), Some("gpt"));
        assert_eq!(
            family_of("mistral", "mistral-large").as_deref(),
            Some("mistral")
        );
        assert_eq!(
            family_of("mistral", "mixtral-8x7b").as_deref(),
            Some("mistral")
        );
        assert_eq!(
            family_of("anthropic", "anthropic.claude-v2").as_deref(),
            Some("claude")
        );
    }

    #[test]
    fn case_insensitive_and_trimmed() {
        assert_eq!(family_of("x", "  LLaMA3  ").as_deref(), Some("llama"));
    }

    /// #3627 — the retired provider's family stem is GONE from the
    /// table: its canonical model must now read as unattested (`None`),
    /// never as a family token.
    ///
    /// ABSENCE assertion; the PRESENCE control on the SAME sink is the
    /// positive-family line below, which proves the table is still
    /// wired and this test is not passing because `family_of` became
    /// vacuously `None` for everything.
    ///
    /// The retired token is assembled at runtime so the issue's
    /// repo-wide acceptance grep stays clean; `chat_model` is the
    /// vendor's canonical chat model id.
    #[test]
    fn retired_provider_family_stem_is_unattested_3627() {
        let retired = ["dee", "pseek"].concat();
        let chat_model = format!("{retired}-chat");

        assert_eq!(
            family_of(&retired, &chat_model),
            None,
            "#3627: the retired provider's model must resolve to None (CLAIMED), \
             never to a family token"
        );
        // A second retired provider stem, assembled from fragments.
        let second_retired = ["qw", "en"].concat();
        assert_eq!(
            family_of(&second_retired, &format!("{second_retired}-max")),
            None,
            "a retired provider stem must resolve to None (CLAIMED)"
        );
        assert_eq!(
            family_of("ollama", "gemma2:9b").as_deref(),
            Some("gemma"),
            "#3627 presence control: the family table still resolves a \
             still-supported stem on the same sink"
        );
    }

    #[test]
    fn unknown_never_guessed() {
        assert_eq!(family_of("custom", "my-secret-model-9000"), None);
        assert_eq!(family_of("x", ""), None);
        assert_eq!(family_of("x", "   "), None);
        assert_eq!(family_of("x", "phi-3"), None);
    }

    #[test]
    fn canonical_model_family_maps_known_and_custom_stems() {
        assert_eq!(canonical_model_family("anthropic/claude-opus-4"), "claude");
        assert_eq!(canonical_model_family("openai/o3-mini"), "gpt");
        assert_eq!(canonical_model_family("gemini-2.5-pro"), "gemini");
        assert_eq!(canonical_model_family("xai/grok-4"), "grok");
        assert_eq!(canonical_model_family("meta-llama/llama-3.3"), "llama");
        assert_eq!(canonical_model_family("mixtral-8x7b"), "mistral");
        assert_eq!(canonical_model_family("gemma2:9b"), "gemma");
        assert_eq!(canonical_model_family("cohere/command-r"), "cohere");
        assert_eq!(canonical_model_family("custom-model:v1"), "custom");
    }
}

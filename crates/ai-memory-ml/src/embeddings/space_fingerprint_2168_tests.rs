// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::embedding_space_fingerprint;

/// The display prose carried on the wire and a bare model id parse to
/// the SAME fingerprint — the receiver derives the shipped fingerprint
/// from `se.model` (prose) and its own from `model_description()`
/// (prose) with byte-identical logic, and a future bare-id sender
/// still matches.
#[test]
fn prose_and_bare_id_agree() {
    let prose = embedding_space_fingerprint("nomic-embed-text (768-dim, remote)");
    let bare = embedding_space_fingerprint("nomic-embed-text");
    assert_eq!(prose, bare, "prose suffix must not change the fingerprint");
    // #2167 generalisation: the daemon-native nomic family FOLDS to its
    // canonical HF id (so every spelling — Ollama tag, snake wire form,
    // HF id — collapses to one space).
    assert_eq!(prose, "nomic-ai/nomic-embed-text-v1.5#nomic-task-v1");
}

/// Two DIFFERENT 768-dim models (the exact #2168 attack: a
/// heterogeneous fleet where peer A runs nomic-768 and peer B runs
/// granite-768) mint DIFFERENT fingerprints, so the gate refuses the
/// foreign vector even though the dim gate would pass.
#[test]
fn same_dim_foreign_model_differs() {
    let nomic = embedding_space_fingerprint("nomic-embed-text (768-dim, remote)");
    let granite = embedding_space_fingerprint("granite-embedding (768-dim, remote)");
    assert_ne!(
        nomic, granite,
        "same-dim foreign-model fingerprints must differ (#2168)"
    );
    assert_eq!(granite, "granite-embedding#none");
}

/// The local MiniLM embedder and a remote nomic embedder mint
/// different fingerprints (different id AND different prefix scheme).
#[test]
fn local_minilm_differs_from_nomic() {
    let minilm = embedding_space_fingerprint("all-MiniLM-L6-v2 (384-dim, local)");
    let nomic = embedding_space_fingerprint("nomic-embed-text (768-dim, remote)");
    // #2167 generalisation: the daemon-native MiniLM family folds to its
    // canonical HF id.
    assert_eq!(minilm, "sentence-transformers/all-minilm-l6-v2#none");
    assert_ne!(minilm, nomic);
}

/// The prefix-scheme axis (#1520): the nomic family carries the
/// asymmetric task-prefix scheme; a non-nomic model carries `none`.
/// Recording the scheme explicitly guards cross-version drift of the
/// prefix logic even when the model id is identical.
#[test]
fn prefix_scheme_axis_is_recorded() {
    assert!(embedding_space_fingerprint("nomic-embed-text").ends_with("#nomic-task-v1"));
    assert!(embedding_space_fingerprint("bge-base-en-v1.5").ends_with("#none"));
}

/// Case / whitespace normalisation so two spellings of the same model
/// id do not produce a spurious MISMATCH.
#[test]
fn id_is_case_and_whitespace_normalised() {
    assert_eq!(
        embedding_space_fingerprint("  Nomic-Embed-Text (768-dim, remote)  "),
        embedding_space_fingerprint("nomic-embed-text"),
    );
}

/// **[#2177]** Pins the model→prefix-scheme implication explicitly:
/// the `#<scheme>` half of the fingerprint is NOT an independently
/// transmitted axis — it is always exactly
/// `super::Embedder::model_requires_nomic_prefix(<canonical id>)`
/// re-derived from the fingerprint's own id half. This test fails the
/// moment a future change makes the fingerprint compute the scheme via
/// a DIFFERENT code path than the local embed-prefix decision (the
/// prose in [`super::embedding_space_fingerprint`] documents WHY this
/// coupling exists and what the deferred v1.x explicit-field follow-up
/// looks like).
#[test]
fn prefix_scheme_is_derived_from_model_id_2177() {
    let cases = [
        // (input, expect nomic-task-v1 scheme)
        ("nomic-embed-text", true),
        ("nomic-embed-text-v1.5", true),
        ("nomic-ai/nomic-embed-text-v1.5", true),
        ("granite-embedding", false),
        ("bge-base-en-v1.5", false),
        ("all-MiniLM-L6-v2", false),
        ("sentence-transformers/all-MiniLM-L6-v2", false),
    ];
    for (model, expect_nomic_scheme) in cases {
        let fp = embedding_space_fingerprint(model);
        let (id, scheme) = fp
            .split_once('#')
            .unwrap_or_else(|| panic!("fingerprint {fp:?} missing '#' separator"));
        // The scheme axis must equal a FRESH call of the same
        // #1520 predicate against the fingerprint's own (canonical,
        // post-fold) id — i.e. the scheme is model-IMPLIED, never an
        // independently-set value.
        let recomputed = super::Embedder::model_requires_nomic_prefix(id);
        assert_eq!(
            recomputed, expect_nomic_scheme,
            "model={model} id={id} scheme={scheme}"
        );
        let expected_scheme = if recomputed {
            super::PREFIX_SCHEME_NOMIC_TASK_V1
        } else {
            super::PREFIX_SCHEME_NONE
        };
        assert_eq!(
            scheme, expected_scheme,
            "model={model}: fingerprint scheme must equal \
             model_requires_nomic_prefix(id) — the axis is model-implied (#2177)"
        );
    }
}

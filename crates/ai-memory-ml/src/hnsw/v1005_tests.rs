// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

fn make_embedding(values: &[f32]) -> Vec<f32> {
    let norm: f32 = values.iter().map(|v| v * v).sum::<f32>().sqrt();
    values.iter().map(|v| v / norm).collect()
}

/// RAII guard for the process-global strict-dim override: forces
/// the mode on for the test body and restores "re-read env"
/// (which resolves to OFF in the test environment) on drop, even
/// on panic.
struct StrictDimGuard;
impl StrictDimGuard {
    fn on() -> Self {
        set_strict_dim_for_test(Some(true));
        StrictDimGuard
    }
}
impl Drop for StrictDimGuard {
    fn drop(&mut self) {
        set_strict_dim_for_test(None);
    }
}

/// §5.2 starvation fixture: 40 decoys STRICTLY nearer to the
/// query than every one of the 10 "tiny namespace" members, all
/// distances pairwise distinct, everything within the library's
/// search beam (52 total ≪ default ef). Models the production
/// hazard: a huge foreign corpus crowds a small namespace out of
/// the fixed global cutoff.
#[allow(clippy::cast_precision_loss, clippy::type_complexity)]
fn starvation_fixture() -> (Vec<(String, Vec<f32>)>, Vec<String>, Vec<f32>) {
    let query = make_embedding(&[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
    let mut entries = Vec::new();
    for i in 0..40_usize {
        // Tiny, distinct angles off the query axis → distances
        // ≈ 5e-5 .. 0.02, all below every member distance.
        let mut v = vec![0.0_f32; 8];
        v[0] = 1.0;
        v[1] = 0.01 + 0.005 * i as f32;
        entries.push((format!("decoy-{i}"), make_embedding(&v)));
    }
    let mut members = Vec::new();
    for i in 0..10_usize {
        // Large, distinct angles → distances ≥ 0.29.
        let mut v = vec![0.0_f32; 8];
        v[0] = 1.0;
        v[2] = 1.0 + 0.05 * i as f32;
        let id = format!("member-{i}");
        members.push(id.clone());
        entries.push((id, make_embedding(&v)));
    }
    (entries, members, query)
}

/// §5.2 REGRESSION — the pre-fix global cutoff starves a small
/// namespace: with 40 nearer foreign decoys, the legacy top-k
/// contains ZERO members, so the recall pipeline's post-ANN
/// namespace filter yields an EMPTY result. The allowlist lazy
/// walk finds ALL of them.
#[test]
fn allowlist_walk_fixes_namespace_starvation_5_2_1005() {
    let (entries, members, query) = starvation_fixture();
    let idx = VectorIndex::build(entries);
    let k = 10;

    // Pre-fix behavior (allowlist=None): every hit is a decoy.
    let legacy = idx.search(&query, k);
    assert_eq!(legacy.len(), k);
    assert!(
        legacy.iter().all(|h| h.id.starts_with("decoy-")),
        "fixture must reproduce the hazard: legacy top-{k} is all decoys, got {:?}",
        legacy.iter().map(|h| &h.id).collect::<Vec<_>>()
    );
    // …so the production post-ANN namespace filter starves:
    let post_filtered: Vec<&VectorHit> =
        legacy.iter().filter(|h| members.contains(&h.id)).collect();
    assert!(
        post_filtered.is_empty(),
        "§5.2 hazard pin: post-filtering the legacy cutoff by namespace must \
         come up EMPTY on this fixture"
    );

    // The fix: lazy allowlist walk surfaces every member.
    let fixed = idx.search_filtered(&query, k, Some(&members));
    let fixed_ids: Vec<&str> = fixed.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(
        fixed.len(),
        members.len(),
        "allowlist walk must return ALL {} in-namespace members, got {fixed_ids:?}",
        members.len()
    );
    for m in &members {
        assert!(fixed_ids.contains(&m.as_str()), "missing member {m}");
    }
    // Ranking order preserved: ascending distance (nearest-first).
    for w in fixed.windows(2) {
        assert!(
            w[0].distance <= w[1].distance,
            "allowlist results must stay nearest-first: {} > {}",
            w[0].distance,
            w[1].distance
        );
    }
}

/// §5.2 — a namespace with FEWER than `k` members returns ALL of
/// them (iterator-exhaustion termination, no infinite loop, no
/// starvation behind the cutoff).
#[test]
fn allowlist_smaller_than_k_returns_all_members_1005() {
    let (entries, members, query) = starvation_fixture();
    let idx = VectorIndex::build(entries);
    let tiny: Vec<String> = members.into_iter().take(3).collect();
    let hits = idx.search_filtered(&query, 10, Some(&tiny));
    let got: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(
        hits.len(),
        3,
        "all 3 reachable members must surface: {got:?}"
    );
    for m in &tiny {
        assert!(got.contains(&m.as_str()), "missing member {m}");
    }
}

/// §5.2 — the overflow linear scan applies the same allowlist
/// membership filter (overflow entries are outside the graph
/// until the next rebuild but must obey the same scope).
#[test]
fn allowlist_covers_overflow_entries_1005() {
    let (entries, mut members, query) = starvation_fixture();
    let idx = VectorIndex::build(entries);
    // One member + one decoy land in overflow (post-build inserts).
    let mut v = vec![0.0_f32; 8];
    v[0] = 1.0;
    v[3] = 1.5;
    idx.insert("member-ovf".into(), make_embedding(&v));
    let mut d = vec![0.0_f32; 8];
    d[0] = 1.0;
    d[1] = 0.001;
    idx.insert("decoy-ovf".into(), make_embedding(&d));
    members.push("member-ovf".into());

    let hits = idx.search_filtered(&query, members.len(), Some(&members));
    let got: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    assert!(
        got.contains(&"member-ovf"),
        "overflow member must surface: {got:?}"
    );
    assert!(
        !got.contains(&"decoy-ovf"),
        "overflow non-member must be filtered: {got:?}"
    );
}

/// PARITY — `allowlist = None` is byte-identical to the legacy
/// search: same ids, same order, on a seeded corpus where the
/// legacy contract is exactly known (corpus ≪ beam, distinct
/// distances ⇒ legacy = brute-force top-k). Also pins the 2-arg
/// inherent `search` ≡ `search_filtered(…, None)`.
#[test]
fn search_filtered_none_is_byte_identical_to_legacy_1005() {
    let (entries, _, query) = starvation_fixture();
    let idx = VectorIndex::build(entries.clone());
    // A couple of overflow entries so BOTH branches participate.
    let mut o = vec![0.0_f32; 8];
    o[0] = 1.0;
    o[4] = 0.5;
    idx.insert("ovf-a".into(), make_embedding(&o));
    o[4] = 2.5;
    idx.insert("ovf-b".into(), make_embedding(&o));

    let k = 7;
    // Brute-force expectation over every live entry.
    let mut expected: Vec<(String, f32)> = {
        let state = idx.inner.read().expect("state lock");
        state
            .all_entries
            .iter()
            .map(|entry| (entry.id.clone(), cosine_distance(&query, &entry.embedding)))
            .collect()
    };
    expected.sort_by(|a, b| a.1.total_cmp(&b.1));
    expected.truncate(k);

    let legacy = idx.search(&query, k);
    let none_path = idx.search_filtered(&query, k, None);

    let legacy_pairs: Vec<(String, f32)> =
        legacy.iter().map(|h| (h.id.clone(), h.distance)).collect();
    let none_pairs: Vec<(String, f32)> = none_path
        .iter()
        .map(|h| (h.id.clone(), h.distance))
        .collect();
    assert_eq!(
        legacy_pairs, none_pairs,
        "search(q,k) and search_filtered(q,k,None) must be byte-identical"
    );
    assert_eq!(
        none_pairs, expected,
        "allowlist=None must preserve the exactly-known legacy result \
         (brute-force top-k on a sub-beam corpus): same ids, same order"
    );
}

/// SEAM — the trait object (`Box<dyn VectorSearchIndex>` via
/// [`boxed_default_index`]) is behavior-identical to the concrete
/// default backend, method by method.
#[test]
fn boxed_seam_is_behavior_identical_1005() {
    let boxed: Box<dyn VectorSearchIndex> = boxed_default_index(0, false);
    let concrete = VectorIndex::empty();
    assert!(boxed.is_empty() && concrete.is_empty());

    let (entries, members, query) = starvation_fixture();
    for (id, emb) in entries.clone() {
        boxed.insert(id, emb);
    }
    for (id, emb) in entries {
        concrete.insert(id, emb);
    }
    assert_eq!(boxed.len(), concrete.len());
    assert!(boxed.is_fully_searchable());

    let via_trait = boxed.search(&query, 5, None);
    let via_concrete = concrete.search(&query, 5);
    assert_eq!(
        via_trait.iter().map(|h| &h.id).collect::<Vec<_>>(),
        via_concrete.iter().map(|h| &h.id).collect::<Vec<_>>(),
        "trait-object search must match the concrete backend"
    );
    // Allowlist through the seam too.
    let scoped = boxed.search(&query, 10, Some(&members));
    assert_eq!(scoped.len(), members.len());

    boxed.remove(&members[0]);
    assert_eq!(boxed.len(), concrete.len() - 1);
    let after = boxed.search(&query, 10, Some(&members));
    assert!(after.iter().all(|h| h.id != members[0]));

    // Lifecycle methods stay wired through the vtable.
    let handle = boxed.rebuild_async();
    let _ = handle.join();
    let seeded = boxed.warm_boot(vec![(
        "warm-1".into(),
        vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    )]);
    assert_eq!(seeded, 1);
    let (tx, _rx) = std::sync::mpsc::channel::<EvictionEvent>();
    boxed.set_eviction_sink(tx);
}

/// G4 — strict-dim guard: the cosine zip-truncation residual is
/// collapsed to `f32::MAX` (ranks last) and the index write
/// boundary rejects mismatched-dimension inserts; the tolerant
/// default keeps the legacy truncating behavior byte-identically.
#[test]
fn strict_dim_guard_g4_1005() {
    // Tolerant (default) — zip truncation compares the shared
    // prefix: dot over 2 dims = 1.0 → distance 0.
    set_strict_dim_for_test(Some(false));
    let legacy = cosine_distance(&[1.0, 0.0, 0.0], &[1.0, 0.0]);
    assert!(legacy.abs() < 1e-6, "tolerant mode truncates: got {legacy}");
    let idx_tolerant = VectorIndex::empty();
    idx_tolerant.insert("a".into(), make_embedding(&[1.0, 0.0, 0.0]));
    idx_tolerant.insert("short".into(), vec![1.0, 0.0]);
    assert_eq!(
        idx_tolerant.len(),
        2,
        "tolerant mode accepts mismatched dims"
    );

    // Strict — mismatch ranks LAST; equal dims unaffected.
    {
        let _g = StrictDimGuard::on();
        assert_eq!(
            cosine_distance(&[1.0, 0.0, 0.0], &[1.0, 0.0]),
            f32::MAX,
            "strict mode must collapse a dim mismatch to f32::MAX"
        );
        assert!(
            cosine_distance(&[1.0, 0.0], &[1.0, 0.0]).abs() < 1e-6,
            "equal dims must be unaffected by strict mode"
        );
        // Write boundary: second insert with a different dim is
        // rejected, index unchanged.
        let idx = VectorIndex::empty();
        idx.insert("a".into(), make_embedding(&[1.0, 0.0, 0.0]));
        idx.insert("bad".into(), vec![1.0, 0.0]);
        assert_eq!(idx.len(), 1, "strict mode rejects the mismatched insert");
        let hits = idx.search(&make_embedding(&[1.0, 0.0, 0.0]), 5);
        assert!(hits.iter().all(|h| h.id != "bad"));
    }

    // Typed record renders a useful message.
    let m = EmbeddingDimMismatch {
        expected: 384,
        actual: 768,
    };
    assert_eq!(
        m.to_string(),
        "embedding dimension mismatch: expected 384, got 768"
    );
    set_strict_dim_for_test(None);
}

/// G2 — hard-fail-at-cap: at capacity the NEW insert is rejected
/// (index unchanged, oldest retained); the legacy default at the
/// same capacity evicts the oldest instead.
#[test]
fn hard_fail_at_cap_rejects_insert_g2_1005() {
    let unit = |i: usize| {
        let mut v = vec![0.0_f32; 4];
        v[i % 4] = 1.0
            + 0.01 * {
                #[allow(clippy::cast_precision_loss)]
                let f = i as f32;
                f
            };
        make_embedding(&v)
    };

    let idx = VectorIndex::empty_with_capacity(3, true);
    for i in 0..3 {
        idx.insert(format!("keep-{i}"), unit(i));
    }
    assert_eq!(idx.len(), 3);
    idx.insert("rejected".into(), unit(3));
    assert_eq!(idx.len(), 3, "hard-fail mode must reject the at-cap insert");
    let hits = idx.search(&unit(0), 10);
    let ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    assert!(
        !ids.contains(&"rejected"),
        "newcomer must be absent: {ids:?}"
    );
    assert!(
        ids.contains(&"keep-0"),
        "oldest must NOT be evicted: {ids:?}"
    );

    // Legacy contrast (hard-fail off): oldest is evicted instead.
    let legacy = VectorIndex::build_with_capacity(Vec::new(), 3, false);
    for i in 0..4 {
        legacy.insert(format!("keep-{i}"), unit(i));
    }
    assert_eq!(legacy.len(), 3);
    // The eviction edge cleared overflow and scheduled the graph
    // rebuild asynchronously — drive it to completion (the #1037
    // sync shim spin-waits on the in-flight build) so the search
    // below observes the post-eviction survivors.
    legacy.rebuild();
    let hits = legacy.search(&unit(0), 10);
    let ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    assert!(
        ids.contains(&"keep-3"),
        "legacy admits the newcomer: {ids:?}"
    );
    assert!(
        !ids.contains(&"keep-0"),
        "legacy evicts the oldest: {ids:?}"
    );
}

/// G2 — a `0` capacity (the resolver's "unset" sentinel) falls
/// back to the compiled [`DEFAULT_MAX_ENTRIES`].
#[test]
fn capacity_zero_falls_back_to_default_1005() {
    let idx = VectorIndex::empty_with_capacity(0, false);
    let cap = idx.inner.read().expect("state lock").max_entries;
    assert_eq!(cap, DEFAULT_MAX_ENTRIES);
    let idx = VectorIndex::build_with_capacity(Vec::new(), 42, true);
    let state = idx.inner.read().expect("state lock");
    assert_eq!(state.max_entries, 42);
    assert!(state.hard_fail_at_cap);
}

/// §5.2 — env-flag spelling for the allowlist opt-in matches the
/// uniform truthy set of the `AI_MEMORY_REQUIRE_*` gates.
#[test]
#[allow(unsafe_code)]
fn vector_ns_allowlist_env_flag_parse_1005() {
    // SAFETY: process-env mutation; the var is scoped to this
    // test and removed before returning (K2-gate test precedent).
    unsafe { std::env::remove_var(ENV_VECTOR_NS_ALLOWLIST) };
    assert!(!vector_ns_allowlist_enabled(), "unset ⇒ inert default");
    for v in ["1", "true", "YES", "on"] {
        unsafe { std::env::set_var(ENV_VECTOR_NS_ALLOWLIST, v) };
        assert!(vector_ns_allowlist_enabled(), "{v} must enable");
    }
    for v in ["0", "false", "off", ""] {
        unsafe { std::env::set_var(ENV_VECTOR_NS_ALLOWLIST, v) };
        assert!(!vector_ns_allowlist_enabled(), "{v:?} must stay inert");
    }
    unsafe { std::env::remove_var(ENV_VECTOR_NS_ALLOWLIST) };
}

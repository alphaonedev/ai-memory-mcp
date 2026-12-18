// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// #1598 — the pre-flight dim survey lists every stored dim
/// (sorted) and honors the namespace filter.
#[test]
fn distinct_embedding_dims_lists_mixed_1598() {
    let mut conn = test_db();
    let id_a = insert(&conn, &make_memory("d-a", "dims-a", Tier::Long, 5)).unwrap();
    let id_b = insert(&conn, &make_memory("d-b", "dims-b", Tier::Long, 5)).unwrap();
    let id_c = insert(&conn, &make_memory("d-c", "dims-b", Tier::Long, 5)).unwrap();
    set_embedding(
        &conn,
        &id_a,
        &[0.1, 0.2],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    set_embedding(
        &conn,
        &id_b,
        &[0.1; 8],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    // Mixed dims inside ONE namespace only arise mid-migration —
    // land them via the reembed writer.
    set_embeddings_batch_reembed(
        &mut conn,
        &[(id_c, vec![0.2_f32; 4])],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    assert_eq!(distinct_embedding_dims(&conn, None).unwrap(), vec![2, 4, 8]);
    assert_eq!(
        distinct_embedding_dims(&conn, Some("dims-b")).unwrap(),
        vec![4, 8]
    );
    assert!(
        distinct_embedding_dims(&conn, Some("dims-none"))
            .unwrap()
            .is_empty()
    );
}

// -- Pillar 2 / Stream D — memory_check_duplicate -------------------

#[test]
fn check_duplicate_empty_db_returns_no_match() {
    let conn = test_db();
    let q = vec![1.0_f32, 0.0, 0.0];
    let r = check_duplicate(&conn, &q, None, 0.85).unwrap();
    assert!(!r.is_duplicate);
    assert!(r.nearest.is_none());
    assert_eq!(r.candidates_scanned, 0);
}

#[test]
fn check_duplicate_finds_highest_cosine_match() {
    let conn = test_db();
    // a = [1,0,0]; b = [0,1,0]; c = [0.99,0.01,0]. Query = [1,0,0]
    // expects `c` (cos ~0.9999) > `a` (cos =1.0 actually).
    // Use distinct vectors: a=[1,0,0] cos 1.0, b=[0.7,0.7,0] cos 0.707,
    // c=[0,1,0] cos 0.0. Best should be `a`.
    let id_a = insert_with_embedding(&conn, "alpha", "ns", &[1.0, 0.0, 0.0]);
    let _id_b = insert_with_embedding(&conn, "beta", "ns", &[0.7, 0.7, 0.0]);
    let _id_c = insert_with_embedding(&conn, "gamma", "ns", &[0.0, 1.0, 0.0]);

    let q = vec![1.0_f32, 0.0, 0.0];
    let r = check_duplicate(&conn, &q, None, 0.85).unwrap();
    let nearest = r.nearest.expect("expected a nearest match");
    assert_eq!(nearest.id, id_a);
    assert!(nearest.similarity > 0.99);
    assert_eq!(r.candidates_scanned, 3);
    assert!(r.is_duplicate);
    assert!((r.threshold - 0.85).abs() < 1e-6);
}

#[test]
fn check_duplicate_below_threshold_not_flagged_but_returns_nearest() {
    let conn = test_db();
    let id_b = insert_with_embedding(&conn, "beta", "ns", &[0.7, 0.7, 0.0]);

    // Cosine([1,0,0], [0.7,0.7,0]) ~ 0.707 — below default 0.85.
    let q = vec![1.0_f32, 0.0, 0.0];
    let r = check_duplicate(&conn, &q, None, 0.85).unwrap();
    let nearest = r
        .nearest
        .expect("nearest must surface even when below threshold");
    assert_eq!(nearest.id, id_b);
    assert!(!r.is_duplicate);
}

#[test]
fn check_duplicate_threshold_clamped_to_floor() {
    let conn = test_db();
    // Caller passes a permissive 0.0; the response threshold must
    // be clamped to DUPLICATE_THRESHOLD_MIN so unrelated content
    // can't be dressed as a merge candidate.
    let _ = insert_with_embedding(&conn, "x", "ns", &[1.0, 0.0, 0.0]);
    let q = vec![0.0_f32, 1.0, 0.0]; // orthogonal — cosine 0.0
    let r = check_duplicate(&conn, &q, None, 0.0).unwrap();
    assert!((r.threshold - DUPLICATE_THRESHOLD_MIN).abs() < 1e-6);
    assert!(!r.is_duplicate);
}

#[test]
fn check_duplicate_namespace_filter_isolates_scan() {
    let conn = test_db();
    let _hit_in_other_ns = insert_with_embedding(&conn, "x", "other", &[1.0, 0.0, 0.0]);
    let id_target = insert_with_embedding(&conn, "y", "ns", &[0.6, 0.8, 0.0]);

    let q = vec![1.0_f32, 0.0, 0.0];
    let r = check_duplicate(&conn, &q, Some("ns"), 0.85).unwrap();
    assert_eq!(r.candidates_scanned, 1);
    assert_eq!(r.nearest.expect("namespace filter ignored").id, id_target);
}

#[test]
fn check_duplicate_skips_expired_rows() {
    let conn = test_db();
    // Short-tier memory with a backdated `expires_at` is past the
    // live-row gate and must not be a candidate.
    let mut mem = make_memory("expired", "ns", Tier::Short, 5);
    mem.expires_at = Some((chrono::Utc::now() - chrono::Duration::seconds(60)).to_rfc3339());
    let id = insert(&conn, &mem).unwrap();
    set_embedding(
        &conn,
        &id,
        &[1.0, 0.0, 0.0],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let q = vec![1.0_f32, 0.0, 0.0];
    let r = check_duplicate(&conn, &q, None, 0.85).unwrap();
    assert_eq!(r.candidates_scanned, 0);
    assert!(r.nearest.is_none());
}

#[test]
fn check_duplicate_skips_unembedded_rows() {
    let conn = test_db();
    // One memory with an embedding, one without — only the embedded
    // row should appear in `candidates_scanned`.
    let id_embedded = insert_with_embedding(&conn, "with-emb", "ns", &[1.0, 0.0, 0.0]);
    let mem = make_memory("no-emb", "ns", Tier::Long, 5);
    let _ = insert(&conn, &mem).unwrap();

    let q = vec![1.0_f32, 0.0, 0.0];
    let r = check_duplicate(&conn, &q, None, 0.85).unwrap();
    assert_eq!(r.candidates_scanned, 1);
    assert_eq!(r.nearest.expect("embedded match").id, id_embedded);
}

#[test]
fn check_duplicate_skips_blob_with_non_multiple_of_4_length() {
    // Regression: pre-fix, an embedding blob whose length was not
    // a multiple of 4 would silently drop a trailing partial chunk
    // via chunks_exact and compute cosine against a shorter
    // candidate vector — producing a misleading score. The bounds
    // check now skips the row entirely.
    let conn = test_db();
    let mem = make_memory("malformed-blob", "ns", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();
    // Write a 7-byte blob (1 short of 8 = 2 f32s) directly to
    // sqlite, bypassing set_embedding which only takes &[f32].
    conn.execute(
        "UPDATE memories SET embedding = ?1 WHERE id = ?2",
        params![&[0u8; 7][..], &id],
    )
    .unwrap();

    let q = vec![1.0_f32, 0.0];
    let r = check_duplicate(&conn, &q, None, 0.85).unwrap();
    assert_eq!(
        r.candidates_scanned, 0,
        "malformed blob must be skipped, not silently truncated"
    );
    assert!(r.nearest.is_none());
}

#[test]
fn check_duplicate_skips_blob_with_dimension_mismatch() {
    // Regression: a blob with a valid length (multiple of 4) but
    // wrong dimension vs the query embedding must NOT be scored;
    // cosine_similarity zips and would silently truncate to the
    // shorter input, producing a wrong similarity.
    let conn = test_db();
    // Insert a memory with a 3-dim embedding via the normal path.
    let _id = insert_with_embedding(&conn, "different-dim", "ns", &[1.0, 0.0, 0.0]);

    // Query with a 4-dim embedding — different from the candidate.
    let q = vec![1.0_f32, 0.0, 0.0, 0.0];
    let r = check_duplicate(&conn, &q, None, 0.85).unwrap();
    assert_eq!(
        r.candidates_scanned, 0,
        "dimension-mismatched candidate must be skipped"
    );
    assert!(r.nearest.is_none());
}

#[test]
fn get_unembedded_returns_memoryless() {
    let conn = test_db();
    let mem = make_memory("No embed", "test", Tier::Long, 5);
    insert(&conn, &mem).unwrap();

    let unembedded = get_unembedded_ids(&conn).unwrap();
    assert_eq!(unembedded.len(), 1);
}

#[test]
fn health_check_passes() {
    let conn = test_db();
    assert!(health_check(&conn).unwrap());
}

#[test]
fn sanitize_fts_strips_operators_and_quotes() {
    // FTS5 special chars: " * ^ { } ( ) : - | are stripped
    let sanitized = sanitize_fts_query("test* \"injection\" (drop)", true);
    assert!(!sanitized.contains('*'));
    assert!(!sanitized.contains('('));
    assert!(!sanitized.contains(')'));
    // Standalone boolean operators are removed
    let sanitized2 = sanitize_fts_query("hello AND world OR NOT NEAR test", true);
    assert!(sanitized2.contains("hello"));
    assert!(sanitized2.contains("world"));
    assert!(sanitized2.contains("test"));
    // Empty input returns placeholder
    let sanitized3 = sanitize_fts_query("", true);
    assert_eq!(sanitized3, "\"_empty_\"");
    // `+` prefix operator is stripped (prevents exclusion injection);
    // `-` is now preserved inside phrase-quoted tokens so hyphenated
    // content ("well-known", "foo-bar") searches correctly against
    // the unicode61 tokenizer. Phrase-quoting keeps `-` from reaching
    // FTS5 as a prefix operator, closing the injection hole.
    let sanitized4 = sanitize_fts_query("-secret +required", true);
    assert!(!sanitized4.contains('+'));
    assert!(sanitized4.contains("secret"));
    assert!(sanitized4.contains("required"));
    // Hyphenated tokens pass through as phrase searches.
    let sanitized5 = sanitize_fts_query("well-known", true);
    assert!(sanitized5.contains("well-known"));
}

#[test]
fn sanitize_fts_query_clamps_or_terms_1846() {
    // #1846 (security review S4, CWE-400) — a huge query must not expand
    // into an unbounded FTS5 MATCH OR-tree (read-pool exhaustion DoS).
    let huge = (0..5000)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let sanitized = sanitize_fts_query(&huge, true);
    let term_count = sanitized.matches(" OR ").count() + 1;
    assert!(
        term_count <= MAX_FTS_OR_TERMS,
        "OR-tree must be clamped to MAX_FTS_OR_TERMS ({MAX_FTS_OR_TERMS}), got {term_count}"
    );
}

/// #3171 — the DESTRUCTIVE forget path REFUSES a pattern the clamping
/// sanitiser would have silently WIDENED, instead of deleting rows the
/// caller never named.
///
/// `sanitize_fts_query` is a clamping sanitiser: it drops a token that
/// sanitises to empty, drops a standalone FTS5 boolean operator, and
/// `.take(MAX_FTS_OR_TERMS)`s the rest. On a ranked READ that is the right
/// trade — fewer, broader hits. On forget, FTS5 implicit-AND means every
/// dropped token is a dropped NARROWING conjunct, so the match set (and
/// therefore the DELETE) becomes strictly wider than the pattern the
/// caller wrote and the schema promised. Silently deleting unnamed rows is
/// unrecoverable data loss, so the destructive builder fails closed.
#[test]
fn forget_fts_query_refuses_instead_of_widening_3171() {
    // A token that sanitises to nothing would have been dropped, turning
    // `alpha "*" beta` into `"alpha" "beta"` — a wider match set.
    let err = forget_fts_query("alpha *** beta").expect_err("refused");
    assert!(
        err.to_string().contains("sanitises to nothing"),
        "got: {err}"
    );
    // A standalone FTS5 boolean operator is stripped by the read
    // sanitiser; on forget that silently drops a conjunct.
    for op in ["AND", "or", "NoT", "near"] {
        let err = forget_fts_query(&format!("alpha {op} beta")).expect_err("refused");
        assert!(err.to_string().contains("boolean operator"), "{op}: {err}");
    }
    // Over the term cap, the clamp would drop the tail conjuncts.
    let huge = (0..MAX_FTS_OR_TERMS + 1)
        .map(|i| format!("t{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let err = forget_fts_query(&huge).expect_err("refused");
    assert!(err.to_string().contains("over the"), "got: {err}");
    // A pattern that is empty after sanitisation would have matched
    // EVERYTHING rather than nothing.
    for empty in ["", "   ", "\u{200b}"] {
        assert!(
            forget_fts_query(empty).is_err(),
            "an empty-after-sanitisation pattern must refuse, not widen"
        );
    }
    // CONTROL: a well-formed multi-token pattern still builds the #1601
    // implicit-AND phrase query, unchanged.
    assert_eq!(
        forget_fts_query("alpha beta").expect("ok"),
        "\"alpha\" \"beta\""
    );
    assert_eq!(forget_fts_query("al-pha").expect("ok"), "\"al-pha\"");
}

#[test]
fn get_by_prefix_8char() {
    let conn = test_db();
    let mem = make_memory("Prefix test", "test", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();
    let prefix = &id[..8];
    let got = get_by_prefix(&conn, prefix).unwrap().unwrap();
    assert_eq!(got.id, id);
    assert_eq!(got.title, "Prefix test");
}

#[test]
fn get_by_prefix_full_uuid() {
    let conn = test_db();
    let mem = make_memory("Full UUID prefix", "test", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();
    // Full UUID used as prefix still works (LIKE 'full-uuid%' matches exact)
    let got = get_by_prefix(&conn, &id).unwrap().unwrap();
    assert_eq!(got.id, id);
}

#[test]
fn get_by_prefix_nonexistent() {
    let conn = test_db();
    let got = get_by_prefix(&conn, "ffffffff").unwrap();
    assert!(got.is_none());
}

#[test]
fn get_by_prefix_ambiguous() {
    let conn = test_db();
    // Insert two memories with IDs sharing a common prefix
    let mut mem1 = make_memory("Ambig A", "test", Tier::Long, 5);
    mem1.id = "aaaa1111-0000-0000-0000-000000000001".to_string();
    insert(&conn, &mem1).unwrap();
    let mut mem2 = make_memory("Ambig B", "test2", Tier::Long, 5);
    mem2.id = "aaaa2222-0000-0000-0000-000000000002".to_string();
    insert(&conn, &mem2).unwrap();
    let result = get_by_prefix(&conn, "aaaa");
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("ambiguous"));
    assert!(err_msg.contains("2 matches"));
    // Error should list the matching full IDs so the user can pick one
    assert!(
        err_msg.contains("aaaa1111-0000-0000-0000-000000000001"),
        "error should list matching IDs, got: {err_msg}"
    );
    assert!(err_msg.contains("aaaa2222-0000-0000-0000-000000000002"));
}

#[test]
fn resolve_id_exact_then_prefix() {
    let conn = test_db();
    let mem = make_memory("Resolve test", "test", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();
    // Exact match
    let got = resolve_id(&conn, &id).unwrap().unwrap();
    assert_eq!(got.id, id);
    // Prefix match
    let got2 = resolve_id(&conn, &id[..8]).unwrap().unwrap();
    assert_eq!(got2.id, id);
    // Nonexistent
    let got3 = resolve_id(&conn, "zzzzzzzz").unwrap();
    assert!(got3.is_none());
}

#[test]
fn insert_if_newer_updates() {
    let conn = test_db();
    let mut mem = make_memory("Sync test", "test", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();

    mem.id = id.clone();
    mem.content = "Updated via sync".to_string();
    mem.updated_at = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    let result_id = insert_if_newer(&conn, &mem).unwrap();
    assert_eq!(result_id, id);

    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.content, "Updated via sync");
}

/// #1757 / #1719 item 2b — populate-on-write. A LOCAL `insert`
/// advances THIS node's own component of the per-memory vector clock;
/// the federation RECEIVE write (`insert_if_newer`) does NOT stamp, so
/// a remote row the receiver did not author never gains a fabricated
/// clock component (it only learns peers' components via merge).
#[test]
fn insert_stamps_local_clock_but_insert_if_newer_does_not_1757() {
    let conn = test_db();

    // Local authorship → this node's entry is stamped = updated_at.
    let local = make_memory("VV local", "test", Tier::Long, 5);
    let id = insert(&conn, &local).unwrap();
    let stored = get(&conn, &id).unwrap().unwrap();
    let node = crate::federation::identity::resolver::local_node_identity();
    assert_eq!(
        stored.metadata["version_vector"]["entries"][node].as_str(),
        Some(stored.updated_at.as_str()),
        "local insert advances this node's version_vector entry"
    );

    // Federation receive (insert_if_newer) on a remote row that
    // carries NO clock → no stamp (receiver does not fabricate a
    // component for a row it did not author).
    let mut remote = make_memory("VV remote", "test", Tier::Long, 5);
    remote.id = "remote-id-1757".to_string();
    let rid = insert_if_newer(&conn, &remote).unwrap();
    let got_remote = get(&conn, &rid).unwrap().unwrap();
    assert!(
        got_remote.metadata.get("version_vector").is_none(),
        "federation receive must NOT stamp the receiver's node"
    );
}

// --- v0.8.0 Pillar-3 (#1709 / #224) merge_inbound tests ---

/// A divergent same-`id` inbound row is FIELD-MERGED per #224
/// (tags union, priority/confidence/access_count/version max,
/// metadata deep-merge, agent_id immutable→local) — NOT scalar
/// clobbered the way the bare `(title, namespace)` LWW upsert would.
#[test]
fn merge_inbound_field_merges_divergent_same_id() {
    let conn = test_db();
    let mut local = make_memory("merge-base", "test", Tier::Mid, 3);
    local.tags = vec!["a".to_string(), "shared".to_string()];
    local.confidence = 0.2;
    local.access_count = 40;
    local.version = 7;
    local.metadata = serde_json::json!({
        "agent_id": "original-owner",
        "k_local": 1,
        "nested": {"x": 1}
    });
    local.updated_at = "2026-06-16T00:00:00+00:00".to_string();
    let id = insert(&conn, &local).unwrap();
    // `insert` relies on the SQL DEFAULT for `version` (it is not in
    // the INSERT column list), so seed the persisted row's version=7
    // directly to exercise the max-merge against a real stored value.
    conn.execute("UPDATE memories SET version = 7 WHERE id = ?1", params![id])
        .unwrap();

    // Inbound: same id, NEWER, divergent fields + a peer trying to
    // rewrite agent_id.
    let mut inbound = local.clone();
    inbound.id = id.clone();
    inbound.tags = vec!["shared".to_string(), "b".to_string()];
    inbound.priority = 9;
    inbound.confidence = 0.8;
    inbound.access_count = 7;
    inbound.version = 3;
    inbound.metadata = serde_json::json!({
        "agent_id": "peer-impostor",
        "k_remote": 2,
        "nested": {"y": 2}
    });
    inbound.updated_at = "2026-06-16T09:00:00+00:00".to_string();

    let result_id = merge_inbound(&conn, &inbound, false).unwrap();
    assert_eq!(result_id, id, "merge returns the existing row id");

    let got = get(&conn, &id).unwrap().unwrap();
    // tags union (both survive, "shared" deduped).
    let mut tags = got.tags.clone();
    tags.sort();
    assert_eq!(tags, vec!["a", "b", "shared"]);
    // priority / confidence / access_count / version are MAX.
    assert_eq!(got.priority, 9);
    assert!((got.confidence - 0.8).abs() < f64::EPSILON);
    assert_eq!(got.access_count, 40, "access_count is max(40, 7)");
    // #4216: GREATEST(7, 3) = 7 (never rolls back) and the merge changed user
    // data (content / tags / priority), so the version moves one past it.
    assert_eq!(got.version, 8, "version is max(7, 3) + 1 for a data change");
    // metadata deep-merge keeps disjoint keys on both sides.
    assert_eq!(got.metadata["k_local"], serde_json::json!(1));
    assert_eq!(got.metadata["k_remote"], serde_json::json!(2));
    assert_eq!(got.metadata["nested"]["x"], serde_json::json!(1));
    assert_eq!(got.metadata["nested"]["y"], serde_json::json!(2));
    // agent_id is immutable: the original (local) value survives even
    // though the inbound row is the newer (LWW) side.
    assert_eq!(
        got.metadata["agent_id"],
        serde_json::json!("original-owner")
    );
}

/// #2863 — the REAL merge-over-existing path re-asserts a RECEIVER-VERIFIED
/// `agent_attested` atomically (the `sanitize` + LWW-newer demotion of a
/// re-broadcast tombstoned SOURCE that the receiver just verified is the
/// bug). Pins: (1) `receiver_verified=true` + matching signed surface →
/// persisted `agent_attested` (RED before the fix — sanitize+LWW → claimed);
/// (2) `receiver_verified=false` → legacy `claimed`. The forge-negative (a
/// merged row whose signed surface DIFFERS from the verified inbound stays
/// `claimed`) is pinned backend-agnostically by
/// `crate::models::crdt_merge::tests::reassert_noop_on_{content,signature}_*_2863`.
#[test]
fn merge_inbound_reasserts_receiver_verified_agent_attested_2863() {
    // Persist an existing agent_attested signed source, then merge a NEWER
    // re-broadcast of the same signed unit; return the persisted attest_level.
    let run = |receiver_verified: bool| -> String {
        let conn = test_db();
        let mut existing = make_memory("src-2863", "team/alpha", Tier::Long, 5);
        existing.content = "scale the deployment to three replicas".to_string();
        existing.title = "kubernetes deployment guide".to_string();
        existing.created_at = "2026-08-10T12:00:00+00:00".to_string();
        existing.updated_at = "2026-08-10T12:00:00+00:00".to_string();
        existing.metadata = serde_json::json!({
            "agent_id": "ai:hive-author",
            "write_signature": "JjiHIu1K887waRYKYvSO-roundtrip-b64",
            "attest_level": "agent_attested",
        });
        let id = insert(&conn, &existing).unwrap();

        // Re-broadcast tombstoned SOURCE: SAME signed surface + signature,
        // NEWER updated_at (wins LWW), wire attest_level `agent_attested`
        // (sanitize demotes it inside merge_inbound).
        let mut inbound = existing.clone();
        inbound.id = id.clone();
        inbound.updated_at = "2026-08-10T19:14:31+00:00".to_string();

        let rid = merge_inbound(&conn, &inbound, receiver_verified).unwrap();
        assert_eq!(rid, id, "merge returns the existing row id");
        get(&conn, &id)
            .unwrap()
            .unwrap()
            .metadata
            .get("attest_level")
            .and_then(|v| v.as_str())
            .unwrap_or("<absent>")
            .to_string()
    };

    assert_eq!(
        run(true),
        "agent_attested",
        "#2863: a receiver-verified level survives the merge (not demoted to claimed)"
    );
    assert_eq!(
        run(false),
        "claimed",
        "non-receive callers pass false → byte-identical legacy sanitize+LWW demotion"
    );
}

/// A brand-new id (no existing row) falls through to `insert_if_newer`
/// and creates the row fresh (OLD behaviour preserved).
#[test]
fn merge_inbound_brand_new_id_inserts_fresh() {
    let conn = test_db();
    let mem = make_memory("merge-fresh", "test", Tier::Mid, 5);
    let inbound_id = mem.id.clone();
    let result_id = merge_inbound(&conn, &mem, false).unwrap();
    assert_eq!(result_id, inbound_id, "fresh insert returns the row id");
    let got = get(&conn, &inbound_id).unwrap().unwrap();
    assert_eq!(got.title, "merge-fresh");
    assert_eq!(got.priority, 5);
}

/// CORRECTNESS BOUNDARY (#1709 Pillar-3): an inbound with a BRAND-NEW
/// id that collides on `(title, namespace)` with an existing
/// DIFFERENT-id row must NOT field-merge across the two distinct
/// memories. `merge_inbound` keys the #224 field-merge on `id`; a new
/// id misses `get(id)` and falls through to `insert_if_newer`, whose
/// `(title, namespace)` LWW upsert dedups onto the existing row. If a
/// future refactor keyed the merge on `(title, namespace)` instead of
/// `id`, two genuinely-distinct federated memories would silently
/// union their tags/metadata — corruption. This pins the boundary.
#[test]
fn merge_inbound_new_id_title_ns_collision_dedups_not_field_merges() {
    let conn = test_db();
    let mut local = make_memory("collide-title", "test", Tier::Mid, 3);
    local.tags = vec!["a".to_string()];
    local.updated_at = "2026-06-16T00:00:00+00:00".to_string();
    let id_a = insert(&conn, &local).unwrap();

    // Inbound: a BRAND-NEW id, same (title, namespace), NEWER, with a
    // disjoint tag. Must NOT produce the {a,b} union (that would be a
    // cross-id field-merge); insert_if_newer LWW-replaces instead.
    let mut inbound = make_memory("collide-title", "test", Tier::Mid, 9);
    let id_b = uuid::Uuid::new_v4().to_string();
    inbound.id = id_b.clone();
    inbound.tags = vec!["b".to_string()];
    inbound.updated_at = "2026-06-16T09:00:00+00:00".to_string();

    let result_id = merge_inbound(&conn, &inbound, false).unwrap();

    // Deduped onto the existing row (kept its id); the new id never
    // became a separate row.
    assert_eq!(
        result_id, id_a,
        "a (title,namespace) collision must dedup onto the existing row id, not mint the inbound id"
    );
    assert!(
        get(&conn, &id_b).unwrap().is_none(),
        "the brand-new inbound id must NOT exist as a separate row"
    );
    // The surviving row took the newer inbound's tags by LWW — NOT the
    // {a,b} cross-id union that same-id merge_inbound would produce.
    let got = get(&conn, &id_a).unwrap().unwrap();
    assert_eq!(
        got.tags,
        vec!["b".to_string()],
        "distinct-id collision is LWW-dedup (tags replaced), NOT a field-merge union; got {:?}",
        got.tags
    );
}

/// The merged row is fully consistent after the atomic read-merge-write
/// (every column reflects the #224 resolution, not a partial write).
#[test]
fn merge_inbound_merged_row_is_fully_consistent() {
    let conn = test_db();
    let mut local = make_memory("merge-atomic", "test", Tier::Short, 2);
    local.content = "local-content".to_string();
    local.reflection_depth = 4;
    local.updated_at = "2026-06-16T00:00:00+00:00".to_string();
    let id = insert(&conn, &local).unwrap();

    let mut inbound = local.clone();
    inbound.id = id.clone();
    inbound.content = "remote-content".to_string();
    inbound.tier = Tier::Long; // durability upgrade
    inbound.reflection_depth = 1;
    // Inbound is immortal (no expiry). #224 `expires_at` rule: null
    // (never-expires) wins over any non-null — so the merged row is
    // immortal, demonstrating preservation-over-loss.
    inbound.expires_at = None;
    inbound.updated_at = "2026-06-16T09:00:00+00:00".to_string();

    merge_inbound(&conn, &inbound, false).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    // LWW content (inbound newer) + max-durability tier + max depth —
    // all consistent in the single persisted row.
    assert_eq!(got.content, "remote-content");
    assert_eq!(
        got.tier,
        Tier::Long,
        "tier never downgrades (max durability)"
    );
    assert_eq!(got.reflection_depth, 4, "reflection_depth is max(4, 1)");
    // expires_at: #224 null-wins rule (inbound immortal) ⇒ merged is
    // immortal. The full-row writer persists what merge_memory chose.
    assert_eq!(
        got.expires_at, None,
        "null (never-expires) wins over non-null per #224"
    );
}

/// Merged `version` is `max(local, remote)` (the Gap-1 optimistic-
/// concurrency counter never rolls backwards on a merge).
#[test]
fn merge_inbound_version_is_max() {
    let conn = test_db();
    let mut local = make_memory("merge-version", "test", Tier::Mid, 5);
    local.version = 12;
    local.updated_at = "2026-06-16T09:00:00+00:00".to_string();
    let id = insert(&conn, &local).unwrap();
    // `insert` does not persist `version` (SQL DEFAULT); seed it so the
    // stored row genuinely carries version=12 for the max-merge.
    conn.execute(
        "UPDATE memories SET version = 12 WHERE id = ?1",
        params![id],
    )
    .unwrap();

    // Inbound is OLDER by updated_at but carries a lower version.
    let mut inbound = local.clone();
    inbound.id = id.clone();
    inbound.version = 4;
    inbound.updated_at = "2026-06-16T00:00:00+00:00".to_string();

    merge_inbound(&conn, &inbound, false).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.version, 12, "version is max(12, 4)");
}

// --- Metadata tests (Task 1.1) ---

#[test]
fn metadata_default_empty_object() {
    let conn = test_db();
    let mem = make_memory("Default metadata", "test", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    // #1757 — `insert` stamps the system-managed per-memory vector
    // clock (`version_vector`); strip it so the assertion still pins
    // that the caller-visible metadata DEFAULT is the empty object.
    let mut md = got.metadata.clone();
    md.as_object_mut()
        .unwrap()
        .remove(crate::models::field_names::VERSION_VECTOR);
    assert_eq!(md, serde_json::json!({}));
}

#[test]
fn metadata_store_and_retrieve() {
    let conn = test_db();
    let mut mem = make_memory("With metadata", "test", Tier::Long, 5);
    mem.metadata = serde_json::json!({"agent_id": "claude-1", "session": 42});
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata["agent_id"], "claude-1");
    assert_eq!(got.metadata["session"], 42);
}

#[test]
fn metadata_roundtrip_nested_json() {
    let conn = test_db();
    let mut mem = make_memory("Nested metadata", "test", Tier::Long, 5);
    mem.metadata = serde_json::json!({
        "agent": {"type": "ai:claude", "version": "4.6"},
        "tags_extra": ["experimental"],
        "score": 0.95
    });
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata["agent"]["type"], "ai:claude");
    assert_eq!(got.metadata["tags_extra"][0], "experimental");
    assert!((got.metadata["score"].as_f64().unwrap() - 0.95).abs() < f64::EPSILON);
}

#[test]
fn metadata_preserved_on_update() {
    let conn = test_db();
    let mut mem = make_memory("Update metadata", "test", Tier::Long, 5);
    mem.metadata = serde_json::json!({"key": "original"});
    let id = insert(&conn, &mem).unwrap();

    // Update without metadata — should preserve existing
    let (found, _) = update(
        &conn,
        &id,
        None,
        Some("new content"),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(found);
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata["key"], "original");
    assert_eq!(got.content, "new content");

    // Update with new metadata — should replace
    let new_meta = serde_json::json!({"key": "updated", "extra": true});
    let (found, _) = update(
        &conn,
        &id,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&new_meta),
    )
    .unwrap();
    assert!(found);
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata["key"], "updated");
    assert_eq!(got.metadata["extra"], true);
}

#[test]
fn metadata_preserved_on_upsert() {
    let conn = test_db();
    let mut mem = make_memory("Upsert meta", "test", Tier::Long, 5);
    mem.metadata = serde_json::json!({"version": 1});
    insert(&conn, &mem).unwrap();

    // Insert again with same title+namespace — upsert should update metadata
    let mut mem2 = make_memory("Upsert meta", "test", Tier::Long, 5);
    mem2.metadata = serde_json::json!({"version": 2});
    let id = insert(&conn, &mem2).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata["version"], 2);
}

#[test]
fn metadata_in_list_and_search() {
    let conn = test_db();
    let mut mem = make_memory("Searchable metadata", "test", Tier::Long, 8);
    mem.metadata = serde_json::json!({"source_model": "opus"});
    insert(&conn, &mem).unwrap();

    let results = list(
        &conn,
        Some("test"),
        None,
        10,
        0,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].metadata["source_model"], "opus");

    let results = search(
        &conn,
        "Searchable",
        Some("test"),
        None,
        10,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        None, // #1720 caller
    )
    .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].metadata["source_model"], "opus");
}

#[test]
fn metadata_in_recall() {
    let conn = test_db();
    let mut mem = make_memory("Recallable metadata", "test", Tier::Long, 8);
    mem.metadata = serde_json::json!({"context": "test-recall"});
    insert(&conn, &mem).unwrap();

    let (results, _tokens) = recall(
        &conn,
        "Recallable",
        Some("test"),
        10,
        None,
        None,
        None,
        crate::SECS_PER_HOUR,
        crate::SECS_PER_DAY,
        None,
        None,
        false,
        None,
        None, // #1720 caller
        None, // #1834 valid_at
    )
    .unwrap();
    assert!(!results.is_empty());
    assert_eq!(results[0].0.metadata["context"], "test-recall");
}

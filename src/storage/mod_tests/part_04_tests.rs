// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn lifecycle_expire_predicate_matches_gc_trigger_1965() {
    use crate::storage::lifecycle::{LifecycleTransition, is_expired};
    let conn = test_db();
    let m = insert(&conn, &make_memory("doomed", "life", Tier::Mid, 5)).unwrap();
    // Force the row's TTL into the distant past.
    let past = "2000-01-01T00:00:00+00:00";
    conn.execute(
        "UPDATE memories SET expires_at = ?1 WHERE id = ?2",
        params![past, m],
    )
    .unwrap();
    let now = Utc::now().to_rfc3339();

    // The spec predicate agrees the row is EXPIRE-eligible...
    assert!(is_expired(Some(past), &now));
    let candidate = crate::storage::lifecycle::LifecycleCandidate {
        expires_at: Some(past),
        best_jaccard: 0.0,
        best_cosine: None,
    };
    let pressure = crate::storage::lifecycle::CorpusPressure {
        now: &now,
        corpus_bytes: 0,
        max_corpus_bytes: None,
    };
    assert_eq!(
        crate::storage::lifecycle::classify_lifecycle_transition(&candidate, &pressure),
        Some(LifecycleTransition::Expire)
    );

    // ...and the live gc path reaps exactly that row.
    let reaped = gc(&conn, false).unwrap();
    assert_eq!(reaped, 1);
    assert!(get(&conn, &m).unwrap().is_none());
}

#[test]
fn export_all_and_links() {
    let conn = test_db();
    let id1 = insert(&conn, &make_memory("Export A", "test", Tier::Long, 5)).unwrap();
    let id2 = insert(&conn, &make_memory("Export B", "test", Tier::Long, 5)).unwrap();
    create_link(&conn, &id1, &id2, "supersedes").unwrap();

    let mems = export_all(&conn).unwrap();
    assert_eq!(mems.len(), 2);
    let links = export_links(&conn).unwrap();
    assert_eq!(links.len(), 1);
}

#[test]
fn list_namespaces_counts() {
    let conn = test_db();
    insert(&conn, &make_memory("A", "alpha", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("B", "alpha", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("C", "beta", Tier::Long, 5)).unwrap();

    let ns = list_namespaces(&conn).unwrap();
    assert_eq!(ns.len(), 2);
}

#[test]
fn taxonomy_flat_namespaces_only() {
    // No `/` anywhere — every namespace is a direct child of the root.
    let conn = test_db();
    insert(&conn, &make_memory("A", "alpha", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("B", "alpha", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("C", "beta", Tier::Long, 5)).unwrap();

    let tax = get_taxonomy(&conn, None, 8, 1000).unwrap();
    assert_eq!(tax.total_count, 3);
    assert!(!tax.truncated);
    assert_eq!(tax.tree.namespace, "");
    assert_eq!(tax.tree.subtree_count, 3);
    assert_eq!(tax.tree.count, 0); // no memories at the synthetic root
    assert_eq!(tax.tree.children.len(), 2);
    let alpha = tax
        .tree
        .children
        .iter()
        .find(|c| c.name == "alpha")
        .unwrap();
    assert_eq!(alpha.count, 2);
    assert_eq!(alpha.subtree_count, 2);
    assert!(alpha.children.is_empty());
    let beta = tax.tree.children.iter().find(|c| c.name == "beta").unwrap();
    assert_eq!(beta.count, 1);
}

#[test]
fn taxonomy_hierarchical_tree() {
    // Mixed depths: tree must aggregate counts up the spine.
    let conn = test_db();
    insert(&conn, &make_memory("a", "alphaone", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("b", "alphaone/eng", Tier::Long, 5)).unwrap();
    insert(
        &conn,
        &make_memory("c", "alphaone/eng/platform", Tier::Long, 5),
    )
    .unwrap();
    insert(
        &conn,
        &make_memory("d", "alphaone/eng/platform", Tier::Long, 5),
    )
    .unwrap();
    insert(&conn, &make_memory("e", "alphaone/sales", Tier::Long, 5)).unwrap();

    let tax = get_taxonomy(&conn, None, 8, 1000).unwrap();
    assert_eq!(tax.total_count, 5);
    assert_eq!(tax.tree.subtree_count, 5);
    assert_eq!(tax.tree.children.len(), 1);

    let alphaone = &tax.tree.children[0];
    assert_eq!(alphaone.name, "alphaone");
    assert_eq!(alphaone.namespace, "alphaone");
    assert_eq!(alphaone.count, 1); // memory "a" lives at exactly "alphaone"
    assert_eq!(alphaone.subtree_count, 5);
    assert_eq!(alphaone.children.len(), 2);

    let eng = alphaone.children.iter().find(|c| c.name == "eng").unwrap();
    assert_eq!(eng.namespace, "alphaone/eng");
    assert_eq!(eng.count, 1);
    assert_eq!(eng.subtree_count, 3);
    let platform = &eng.children[0];
    assert_eq!(platform.name, "platform");
    assert_eq!(platform.namespace, "alphaone/eng/platform");
    assert_eq!(platform.count, 2);
    assert_eq!(platform.subtree_count, 2);
    assert!(platform.children.is_empty());
}

#[test]
fn taxonomy_prefix_scopes_subtree() {
    let conn = test_db();
    insert(&conn, &make_memory("a", "alphaone/eng", Tier::Long, 5)).unwrap();
    insert(
        &conn,
        &make_memory("b", "alphaone/eng/platform", Tier::Long, 5),
    )
    .unwrap();
    insert(&conn, &make_memory("c", "alphaone/sales", Tier::Long, 5)).unwrap();
    // Sibling that happens to share a string prefix — must NOT bleed in.
    insert(&conn, &make_memory("d", "alphaone-sibling", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("e", "other", Tier::Long, 5)).unwrap();

    let tax = get_taxonomy(&conn, Some("alphaone/eng"), 8, 1000).unwrap();
    assert_eq!(tax.total_count, 2);
    assert_eq!(tax.tree.namespace, "alphaone/eng");
    assert_eq!(tax.tree.name, "eng");
    assert_eq!(tax.tree.count, 1);
    assert_eq!(tax.tree.subtree_count, 2);
    assert_eq!(tax.tree.children.len(), 1);
    assert_eq!(tax.tree.children[0].name, "platform");
    assert_eq!(tax.tree.children[0].count, 1);
}

/// #1531 L5 — `validate_namespace` permits the LIKE metacharacters
/// `%` / `_` in segments (historical flexibility), so the taxonomy
/// prefix walk must escape its descendant pattern. Pre-fix the
/// unescaped `LIKE ?2 || '/%'` let prefix `a%` aggregate the `ax/...`
/// subtree.
#[test]
fn taxonomy_prefix_like_metacharacters_do_not_widen_match_l5() {
    let conn = test_db();
    insert(&conn, &make_memory("a", "a%/child", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("b", "ax/child", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("c", "a_/child", Tier::Long, 5)).unwrap();

    // Literal `a%` prefix must scope to the `a%` subtree only.
    let tax = get_taxonomy(&conn, Some("a%"), 8, 1000).unwrap();
    assert_eq!(
        tax.total_count, 1,
        "prefix 'a%' must not aggregate 'ax/...' or 'a_/...' subtrees"
    );

    // Literal `a_` prefix likewise.
    let tax = get_taxonomy(&conn, Some("a_"), 8, 1000).unwrap();
    assert_eq!(
        tax.total_count, 1,
        "prefix 'a_' must not aggregate single-char-wildcard siblings"
    );

    // Plain prefixes are unchanged.
    let tax = get_taxonomy(&conn, Some("ax"), 8, 1000).unwrap();
    assert_eq!(tax.total_count, 1);
}

#[test]
fn taxonomy_depth_clamps_but_preserves_subtree_counts() {
    let conn = test_db();
    insert(
        &conn,
        &make_memory("a", "alphaone/eng/platform/db", Tier::Long, 5),
    )
    .unwrap();
    insert(
        &conn,
        &make_memory("b", "alphaone/eng/platform/api", Tier::Long, 5),
    )
    .unwrap();

    let tax = get_taxonomy(&conn, None, 2, 1000).unwrap();
    assert_eq!(tax.total_count, 2);
    let alphaone = &tax.tree.children[0];
    let eng = &alphaone.children[0];
    // Depth=2 below the empty prefix means we descend exactly two
    // levels (alphaone → eng); deeper segments are folded into
    // `eng.subtree_count` without rendering child nodes.
    assert!(eng.children.is_empty());
    assert_eq!(eng.subtree_count, 2);
    assert_eq!(eng.count, 0); // nothing at exactly "alphaone/eng"
}

#[test]
fn taxonomy_excludes_expired_memories() {
    // Mirror of `list_namespaces` semantics — expired rows must not
    // count toward either the tree or `total_count`.
    let conn = test_db();
    let mut alive = make_memory("alive", "alpha", Tier::Long, 5);
    let mut dead = make_memory("dead", "alpha", Tier::Short, 5);
    // Force the short-tier memory's expiry into the past.
    dead.expires_at = Some("2000-01-01T00:00:00Z".to_string());
    alive.expires_at = None;
    insert(&conn, &alive).unwrap();
    insert(&conn, &dead).unwrap();

    let tax = get_taxonomy(&conn, None, 8, 1000).unwrap();
    assert_eq!(tax.total_count, 1);
    assert_eq!(tax.tree.children.len(), 1);
    assert_eq!(tax.tree.children[0].count, 1);
}

#[test]
fn taxonomy_truncates_at_limit_but_total_stays_honest() {
    let conn = test_db();
    for ns in ["aa", "bb", "cc", "dd", "ee"] {
        insert(&conn, &make_memory("m", ns, Tier::Long, 5)).unwrap();
    }
    let tax = get_taxonomy(&conn, None, 8, 2).unwrap();
    // Limit drops 3 namespaces from the walk; total_count must
    // still see all 5 memories so renderers can warn the user.
    assert_eq!(tax.total_count, 5);
    assert!(tax.truncated);
    assert_eq!(tax.tree.children.len(), 2);
}

#[test]
fn forget_by_namespace() {
    let conn = test_db();
    insert(&conn, &make_memory("A", "delete-me", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("B", "delete-me", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("C", "keep", Tier::Long, 5)).unwrap();

    let deleted = forget(&conn, Some("delete-me"), None, None, false).unwrap();
    assert_eq!(deleted, 2);
    let remaining = list(
        &conn, None, None, 100, 0, None, None, None, None, None, None,
    )
    .unwrap();
    assert_eq!(remaining.len(), 1);
}

#[test]
fn forget_archive_and_delete_are_atomic_1776() {
    // #1776 — forget(archive=true) must archive AND delete the SAME matched
    // set inside ONE transaction: every deleted row lands in
    // archived_memories (none deleted-but-not-archived), and none is left
    // both live and archived. The `BEGIN IMMEDIATE` wrapper guarantees this;
    // this test pins the contract so a regression to two autocommit
    // statements (the pre-#1776 shape) fails here.
    let conn = test_db();
    insert(&conn, &make_memory("A", "forget-ns", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("B", "forget-ns", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("C", "keep-ns", Tier::Long, 5)).unwrap();

    let deleted = forget(&conn, Some("forget-ns"), None, None, true).unwrap();
    assert_eq!(deleted, 2, "both forget-ns rows deleted");

    // Deleted from live `memories` (only keep-ns remains).
    let remaining = list(
        &conn, None, None, 100, 0, None, None, None, None, None, None,
    )
    .unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].namespace, "keep-ns");

    // Every deleted row was archived (archive set == delete set, both
    // committed) — no row deleted-but-not-archived, no divergence.
    let archived: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM archived_memories \
             WHERE namespace = ?1 AND archive_reason = 'forget'",
            params!["forget-ns"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        archived, 2,
        "#1776: every deleted row must be archived (archive set must equal delete set)"
    );
}

#[test]
fn set_and_get_embedding() {
    let conn = test_db();
    let mem = make_memory("Embed test", "test", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();

    let emb = vec![0.1f32, 0.2, 0.3, 0.4];
    set_embedding(
        &conn,
        &id,
        &emb,
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let got = get_embedding(&conn, &id).unwrap().unwrap();
    assert_eq!(got.len(), 4);
    assert!((got[0] - 0.1).abs() < 1e-6);
}

// -- #1595 / #1598 — resilient-backfill + reembed storage helpers --

/// #1595 — the keyset fetch pages strictly past the cursor in `id`
/// order, and rows that gain an embedding drop out of the scan.
#[test]
fn unembedded_batch_after_cursor_paginates_1595() {
    let conn = test_db();
    let mut ids: Vec<String> = (0..5)
        .map(|i| {
            insert(
                &conn,
                &make_memory(&format!("row-{i}"), "bf-1595", Tier::Long, 5),
            )
            .unwrap()
        })
        .collect();
    ids.sort();

    let first = get_unembedded_ids_batch_after(&conn, None, 2).unwrap();
    assert_eq!(first.rows.len(), 2);
    assert_eq!(first.rows[0].0, ids[0], "scan starts at the smallest id");
    // #2336 — the raw cursor equals the last resolved id when nothing
    // was decrypt-skipped.
    assert_eq!(
        first.raw_last_id.as_deref(),
        Some(first.rows.last().unwrap().0.as_str())
    );
    assert_eq!(first.decrypt_skipped, 0);
    let cursor = first.rows.last().unwrap().0.clone();

    let rest = get_unembedded_ids_batch_after(&conn, Some(&cursor), 10).unwrap();
    assert_eq!(rest.rows.len(), 3);
    assert!(
        rest.rows
            .iter()
            .all(|(id, _, _)| id.as_str() > cursor.as_str()),
        "every row must sort strictly after the cursor"
    );

    // Embedded rows leave the unembedded predicate.
    set_embedding(
        &conn,
        &ids[0],
        &[0.1, 0.2],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    let after = get_unembedded_ids_batch_after(&conn, None, 10).unwrap();
    assert_eq!(after.rows.len(), 4);
    assert!(after.rows.iter().all(|(id, _, _)| id != &ids[0]));
}

/// #1598 — the reembed full-corpus scan returns embedded AND
/// unembedded rows, honors the namespace filter, and pages by
/// cursor.
#[test]
fn memory_texts_batch_namespace_and_cursor_1598() {
    let conn = test_db();
    let mut ns_a_ids: Vec<String> = (0..3)
        .map(|i| {
            insert(
                &conn,
                &make_memory(&format!("a-{i}"), "reembed-a", Tier::Long, 5),
            )
            .unwrap()
        })
        .collect();
    ns_a_ids.sort();
    for i in 0..2 {
        insert(
            &conn,
            &make_memory(&format!("b-{i}"), "reembed-b", Tier::Long, 5),
        )
        .unwrap();
    }
    // An already-embedded row MUST still be scanned — reembed
    // replaces existing vectors, it is not a backfill.
    set_embedding(
        &conn,
        &ns_a_ids[0],
        &[0.5, 0.5],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let all = get_memory_texts_batch(&conn, None, None, 100, None).unwrap();
    assert_eq!(all.rows.len(), 5, "unfiltered scan sees every live row");

    let ns_a = get_memory_texts_batch(&conn, Some("reembed-a"), None, 100, None).unwrap();
    assert_eq!(ns_a.rows.len(), 3);
    assert_eq!(ns_a.rows[0].0, ns_a_ids[0], "embedded row still scanned");

    let first = get_memory_texts_batch(&conn, Some("reembed-a"), None, 1, None).unwrap();
    let cursor = first.rows[0].0.clone();
    let rest = get_memory_texts_batch(&conn, Some("reembed-a"), Some(&cursor), 100, None).unwrap();
    assert_eq!(rest.rows.len(), 2);
    assert!(
        rest.rows
            .iter()
            .all(|(id, _, _)| id.as_str() > cursor.as_str())
    );
}

/// #1598 — the reembed writer REPLACES vectors across a dim change
/// that the checked writer (G4 invariant) refuses, and skips
/// unknown ids like its checked sibling.
#[test]
fn set_embeddings_batch_reembed_bypasses_dim_invariant_1598() {
    let mut conn = test_db();
    let id1 = insert(&conn, &make_memory("dim-est", "reembed-dim", Tier::Long, 5)).unwrap();
    let id2 = insert(&conn, &make_memory("dim-mig", "reembed-dim", Tier::Long, 5)).unwrap();
    // Establish a 4-dim namespace.
    set_embedding(
        &conn,
        &id1,
        &[0.1, 0.2, 0.3, 0.4],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    // The checked writer enforces the established dim…
    let refused = set_embeddings_batch(
        &mut conn,
        &[(id2.clone(), vec![0.1_f32; 8])],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap_err();
    assert!(
        refused.downcast_ref::<EmbeddingDimMismatch>().is_some(),
        "checked writer must refuse the dim change: {refused}"
    );

    // …the migration writer replaces every row to the new dim.
    let entries = vec![
        (id1.clone(), vec![0.9_f32; 8]),
        (id2.clone(), vec![0.8_f32; 8]),
    ];
    let written = set_embeddings_batch_reembed(
        &mut conn,
        &entries,
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    assert_eq!(written, 2);
    assert_eq!(get_embedding(&conn, &id1).unwrap().unwrap().len(), 8);
    assert_eq!(get_embedding(&conn, &id2).unwrap().unwrap().len(), 8);
    assert_eq!(
        namespace_embedding_dim(&conn, "reembed-dim").unwrap(),
        Some(8),
        "namespace converges to the target dim"
    );

    // Unknown ids are skipped; empty input is a no-op.
    let n = set_embeddings_batch_reembed(
        &mut conn,
        &[("no-such-id".to_string(), vec![0.1_f32; 8])],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    assert_eq!(n, 0);
    assert_eq!(
        set_embeddings_batch_reembed(
            &mut conn,
            &[],
            &crate::embeddings::embedding_space_fingerprint("test-space")
        )
        .unwrap(),
        0
    );
}

// -----------------------------------------------------------------
// v0.8.0 #1709/#1720 WS-B B2 — `reown` (rewrite metadata.agent_id).
// -----------------------------------------------------------------

/// Default reown rewrites every OWNED row's agent_id to `--to`,
/// preserves the other metadata keys, leaves unowned rows + other
/// namespaces untouched, and the `agent_id_idx` reflects the owner.
#[test]
fn reown_rewrites_owned_rows_preserving_other_keys_b2() {
    let conn = test_db();
    let owned = insert_with_meta(
        &conn,
        "owned",
        "claim-ns",
        serde_json::json!({"agent_id": "alice", "scope": "private", "k": "v"}),
    );
    let other_ns = insert_with_meta(
        &conn,
        "elsewhere",
        "other-ns",
        serde_json::json!({"agent_id": "alice"}),
    );

    let report = reown(
        &conn,
        Some("claim-ns"),
        "bob",
        ReownSelect::Owned,
        false,
        "ai:operator",
    )
    .unwrap();
    assert_eq!(report.matched, 1);
    assert_eq!(report.rewritten, 1);
    assert!(!report.dry_run);

    // Owner rewritten; sibling metadata keys preserved.
    assert_eq!(agent_id_of(&conn, &owned).as_deref(), Some("bob"));
    let meta = get(&conn, &owned).unwrap().unwrap().metadata;
    assert_eq!(meta.get("scope").and_then(|v| v.as_str()), Some("private"));
    assert_eq!(meta.get("k").and_then(|v| v.as_str()), Some("v"));

    // Generated agent_id_idx re-projects the new owner.
    let idx: Option<String> = conn
        .query_row(
            "SELECT agent_id_idx FROM memories WHERE id = ?1",
            params![owned],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(idx.as_deref(), Some("bob"));

    // Other namespace untouched.
    assert_eq!(agent_id_of(&conn, &other_ns).as_deref(), Some("alice"));
}

/// dry-run COUNTS matched rows but writes NOTHING.
#[test]
fn reown_dry_run_counts_but_does_not_write_b2() {
    let conn = test_db();
    let owned = insert_with_meta(
        &conn,
        "owned",
        "claim-ns",
        serde_json::json!({"agent_id": "alice"}),
    );
    let report = reown(
        &conn,
        Some("claim-ns"),
        "bob",
        ReownSelect::Owned,
        true,
        "ai:operator",
    )
    .unwrap();
    assert_eq!(report.matched, 1);
    assert_eq!(report.rewritten, 0);
    assert!(report.dry_run);
    // No write happened.
    assert_eq!(agent_id_of(&conn, &owned).as_deref(), Some("alice"));
}

/// `--claim-unowned` covers empty/missing-agent_id rows; the default
/// leaves them untouched.
#[test]
fn reown_claim_unowned_covers_empty_and_missing_b2() {
    let conn = test_db();
    let owned = insert_with_meta(
        &conn,
        "owned",
        "claim-ns",
        serde_json::json!({"agent_id": "alice"}),
    );
    let empty = insert_with_meta(
        &conn,
        "empty",
        "claim-ns",
        serde_json::json!({"agent_id": ""}),
    );
    let missing = insert_with_meta(
        &conn,
        "missing",
        "claim-ns",
        serde_json::json!({"scope": "private"}),
    );

    // Default leaves the unowned rows alone (matches only `owned`).
    let default_report = reown(
        &conn,
        Some("claim-ns"),
        "bob",
        ReownSelect::Owned,
        true,
        "ai:operator",
    )
    .unwrap();
    assert_eq!(default_report.matched, 1);

    // claim_unowned covers all three.
    let report = reown(
        &conn,
        Some("claim-ns"),
        "bob",
        ReownSelect::All,
        false,
        "ai:operator",
    )
    .unwrap();
    assert_eq!(report.matched, 3);
    assert_eq!(report.rewritten, 3);
    assert_eq!(agent_id_of(&conn, &owned).as_deref(), Some("bob"));
    assert_eq!(agent_id_of(&conn, &empty).as_deref(), Some("bob"));
    assert_eq!(agent_id_of(&conn, &missing).as_deref(), Some("bob"));
    // The previously-missing row had its other keys preserved.
    let meta = get(&conn, &missing).unwrap().unwrap().metadata;
    assert_eq!(meta.get("scope").and_then(|v| v.as_str()), Some("private"));
}

/// Running reown twice is idempotent (second run rewrites the same
/// rows to the same id, no error, same count).
#[test]
fn reown_is_idempotent_b2() {
    let conn = test_db();
    let owned = insert_with_meta(
        &conn,
        "owned",
        "claim-ns",
        serde_json::json!({"agent_id": "alice"}),
    );
    let first = reown(
        &conn,
        Some("claim-ns"),
        "bob",
        ReownSelect::Owned,
        false,
        "ai:operator",
    )
    .unwrap();
    let second = reown(
        &conn,
        Some("claim-ns"),
        "bob",
        ReownSelect::Owned,
        false,
        "ai:operator",
    )
    .unwrap();
    assert_eq!(first.rewritten, 1);
    assert_eq!(second.matched, 1);
    assert_eq!(second.rewritten, 1);
    assert_eq!(agent_id_of(&conn, &owned).as_deref(), Some("bob"));
}

/// A malformed `--to` agent_id is rejected before any write.
#[test]
fn reown_rejects_invalid_to_id_b2() {
    let conn = test_db();
    let owned = insert_with_meta(
        &conn,
        "owned",
        "claim-ns",
        serde_json::json!({"agent_id": "alice"}),
    );
    // Whitespace / control chars are rejected by validate_agent_id.
    let err = reown(
        &conn,
        Some("claim-ns"),
        "bad id\n",
        ReownSelect::Owned,
        false,
        "ai:operator",
    )
    .unwrap_err();
    assert!(format!("{err}").contains("agent_id"), "got: {err}");
    // No write happened.
    assert_eq!(agent_id_of(&conn, &owned).as_deref(), Some("alice"));
}

/// #3124 R4 — `OnlyUnowned` rewrites ONLY unstamped rows (missing / null /
/// `""`) and never an owned or malformed one — the F1 claim-all trap
/// `--claim-unowned` still carries is not reachable through it.
#[test]
fn reown_only_unowned_never_touches_an_owned_row_3124() {
    let conn = test_db();
    let owned = insert_with_meta(
        &conn,
        "o",
        "claim-ns",
        serde_json::json!({"agent_id": "alice"}),
    );
    let empty = insert_with_meta(&conn, "e", "claim-ns", serde_json::json!({"agent_id": ""}));
    let null = insert_with_meta(
        &conn,
        "n",
        "claim-ns",
        serde_json::json!({"agent_id": null}),
    );
    let missing = insert_with_meta(&conn, "m", "claim-ns", serde_json::json!({"k": 1}));
    let malformed = insert_with_meta(&conn, "x", "claim-ns", serde_json::json!({"agent_id": 9}));
    let report = reown(
        &conn,
        Some("claim-ns"),
        "bob",
        ReownSelect::OnlyUnowned,
        false,
        "ai:operator",
    )
    .unwrap();
    assert_eq!(report.matched, 3);
    assert_eq!(report.rewritten, 3);
    assert_eq!(report.select, ReownSelect::OnlyUnowned);
    assert_eq!(agent_id_of(&conn, &owned).as_deref(), Some("alice"));
    for id in [&empty, &null, &missing] {
        assert_eq!(agent_id_of(&conn, id).as_deref(), Some("bob"));
    }
    let meta = get(&conn, &malformed).unwrap().unwrap().metadata;
    assert_eq!(meta["agent_id"], 9, "a malformed stamp is not unstamped");
}

/// #3124 R4 — a live reown bumps `version` + `updated_at` on every
/// rewritten row and appends exactly ONE `memory.reowned` chain row
/// attributed to the actor; a dry run appends nothing.
#[test]
fn reown_bumps_version_and_appends_one_audit_row_3124() {
    let conn = test_db();
    let a = insert_with_meta(&conn, "a", "claim-ns", serde_json::json!({}));
    let b = insert_with_meta(&conn, "b", "other-ns", serde_json::json!({}));
    let before_a = get(&conn, &a).unwrap().unwrap();
    let audit_count = |conn: &Connection| -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM signed_events WHERE event_type = ?1 AND agent_id = ?2",
            params![
                crate::signed_events::event_types::MEMORY_REOWNED,
                "ai:operator"
            ],
            |r| r.get(0),
        )
        .unwrap()
    };
    let dry = reown(
        &conn,
        None,
        "bob",
        ReownSelect::OnlyUnowned,
        true,
        "ai:operator",
    )
    .unwrap();
    assert_eq!(dry.matched, 2, "--all-namespaces spans both namespaces");
    assert_eq!(audit_count(&conn), 0, "a dry run writes no audit row");
    let live = reown(
        &conn,
        None,
        "bob",
        ReownSelect::OnlyUnowned,
        false,
        "ai:operator",
    )
    .unwrap();
    assert_eq!(live.rewritten, 2);
    assert_eq!(
        audit_count(&conn),
        1,
        "exactly one audit row per live sweep"
    );
    let after_a = get(&conn, &a).unwrap().unwrap();
    assert_eq!(after_a.version, before_a.version + 1);
    assert_ne!(after_a.updated_at, before_a.updated_at);
    assert_eq!(agent_id_of(&conn, &b).as_deref(), Some("bob"));
}

/// #3124 R4 — a live reown is a record-plane write: refused under
/// record-stop (nothing rewritten); a dry run is a read and still counts.
#[test]
fn reown_is_refused_under_record_stop_3124() {
    let conn = test_db();
    let id = insert_with_meta(&conn, "rs", "claim-ns", serde_json::json!({}));
    crate::storage::record_stop::actuate_sqlite(&conn, true, "ai:operator", "record-plane")
        .unwrap();
    let live = reown(
        &conn,
        Some("claim-ns"),
        "bob",
        ReownSelect::OnlyUnowned,
        false,
        "ai:operator",
    );
    let dry = reown(
        &conn,
        Some("claim-ns"),
        "bob",
        ReownSelect::OnlyUnowned,
        true,
        "ai:operator",
    );
    // Release BEFORE asserting: the in-memory registry key is the
    // connection address, which a later test may reuse.
    crate::storage::record_stop::actuate_sqlite(&conn, false, "ai:operator", "record-plane")
        .unwrap();
    assert!(live.is_err(), "a live reown must refuse under record-stop");
    assert_eq!(dry.unwrap().matched, 1);
    assert!(agent_id_of(&conn, &id).is_none(), "nothing rewritten");
}

/// #1598 — dry-run coverage counts, with and without the namespace
/// filter.
#[test]
fn embedding_coverage_counts_1598() {
    let conn = test_db();
    let id_a = insert(&conn, &make_memory("c-a", "cov-a", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("c-b", "cov-a", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("c-c", "cov-b", Tier::Long, 5)).unwrap();
    set_embedding(
        &conn,
        &id_a,
        &[0.1, 0.2],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    assert_eq!(embedding_coverage(&conn, None).unwrap(), (3, 1));
    assert_eq!(embedding_coverage(&conn, Some("cov-a")).unwrap(), (2, 1));
    assert_eq!(embedding_coverage(&conn, Some("cov-b")).unwrap(), (1, 0));
    assert_eq!(embedding_coverage(&conn, Some("cov-none")).unwrap(), (0, 0));
}

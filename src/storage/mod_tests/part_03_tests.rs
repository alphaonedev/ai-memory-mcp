// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn create_and_get_links() {
    let conn = test_db();
    let id1 = insert(&conn, &make_memory("Memory A", "test", Tier::Long, 5)).unwrap();
    let id2 = insert(&conn, &make_memory("Memory B", "test", Tier::Long, 5)).unwrap();

    create_link(&conn, &id1, &id2, "related_to").unwrap();
    let links = get_links(&conn, &id1).unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(
        links[0].relation,
        crate::models::MemoryLinkRelation::RelatedTo
    );
}

#[test]
fn consolidate_merges_memories() {
    let conn = test_db();
    let id1 = insert(&conn, &make_memory("Part 1", "test", Tier::Mid, 5)).unwrap();
    let id2 = insert(&conn, &make_memory("Part 2", "test", Tier::Mid, 5)).unwrap();

    let new_id = consolidate(
        &conn,
        &[id1.clone(), id2.clone()],
        "Combined",
        "Part 1 + Part 2",
        "test",
        &Tier::Long,
        "test",
        "test-consolidator",
        false,
    )
    .unwrap();
    // Original memories should be deleted
    assert!(get(&conn, &id1).unwrap().is_none());
    assert!(get(&conn, &id2).unwrap().is_none());
    // New memory should exist
    let combined = get(&conn, &new_id).unwrap().unwrap();
    assert_eq!(combined.title, "Combined");
    assert_eq!(combined.tier, Tier::Long);
}

#[test]
fn consolidate_confidence_is_min_of_sources_2935() {
    // v1.0.0 #2935 (R20 residual) — a consolidated (derived) memory must
    // NOT launder low-confidence source claims into a maximally-certain
    // 1.0 summary: its confidence == min(source confidences), not a
    // hardcoded 1.0. The derived-row memory_kind is `Claim` (vote 4d3ea1c5)
    // — a derived synthesis, never a first-hand Observation.
    let conn = test_db();
    let mut m1 = make_memory("Claim A", "test", Tier::Mid, 5);
    m1.confidence = 0.6;
    let mut m2 = make_memory("Claim B", "test", Tier::Mid, 5);
    m2.confidence = 0.7;
    let id1 = insert(&conn, &m1).unwrap();
    let id2 = insert(&conn, &m2).unwrap();

    let new_id = consolidate(
        &conn,
        &[id1, id2],
        "Combined",
        "Claim A + Claim B",
        "test",
        &Tier::Long,
        "test",
        "test-consolidator",
        false,
    )
    .unwrap();

    let combined = get(&conn, &new_id).unwrap().unwrap();
    // == min(0.6, 0.7) == 0.6; assert <= 0.6 so a future policy that
    // derives an even lower confidence still passes (never inflates).
    assert!(
        combined.confidence <= 0.6 + f64::EPSILON,
        "consolidated confidence {} exceeded min(source)=0.6",
        combined.confidence
    );
    assert!((combined.confidence - 0.6).abs() < 1e-9);
    // Provenance stays honest: engine-derived, not caller-provided.
    assert_eq!(combined.confidence_source, ConfidenceSource::CuratorDerived);
    // #2935 vote 4d3ea1c5: a derived synthesis is stamped Claim.
    assert_eq!(
        combined.memory_kind,
        crate::models::MemoryKind::Claim,
        "consolidated memory_kind should be Claim (derived), got {:?}",
        combined.memory_kind
    );
}

#[test]
fn stats_counts() {
    let conn = test_db();
    let path = std::path::Path::new(":memory:");
    insert(&conn, &make_memory("A", "ns1", Tier::Long, 5)).unwrap();
    insert(&conn, &make_memory("B", "ns1", Tier::Mid, 5)).unwrap();
    insert(&conn, &make_memory("C", "ns2", Tier::Short, 5)).unwrap();

    let s = stats(&conn, path).unwrap();
    assert_eq!(s.total, 3);
}

#[test]
fn gc_removes_expired() {
    let conn = test_db();
    let mut mem = make_memory("Expired", "test", Tier::Short, 5);
    mem.expires_at = Some("2020-01-01T00:00:00+00:00".to_string()); // past
    insert(&conn, &mem).unwrap();

    let removed = gc(&conn, false).unwrap();
    assert_eq!(removed, 1);
}

#[test]
fn gc_preserves_long_term() {
    let conn = test_db();
    insert(&conn, &make_memory("Permanent", "test", Tier::Long, 5)).unwrap();
    let removed = gc(&conn, false).unwrap();
    assert_eq!(removed, 0);
}

#[test]
fn gc_archives_before_delete() {
    let conn = test_db();
    let mut mem = make_memory("Archivable", "test", Tier::Short, 5);
    mem.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    insert(&conn, &mem).unwrap();

    let removed = gc(&conn, true).unwrap();
    assert_eq!(removed, 1);

    // Should be in archive
    let archived = list_archived(&conn, None, 10, 0).unwrap();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0]["title"], "Archivable");
    assert_eq!(archived[0]["archive_reason"], "ttl_expired");
}

#[test]
fn restore_archived_memory() {
    // v0.6.3.1 P2 (G5) — restore preserves the original tier and
    // expires_at instead of resetting to long/permanent. Pre-v17 this
    // test asserted `is_none()` for expires_at — that was the bug
    // being fixed.
    let conn = test_db();
    let mut mem = make_memory("Restorable", "test", Tier::Short, 5);
    let original_expiry = "2020-01-01T00:00:00+00:00".to_string();
    mem.expires_at = Some(original_expiry.clone());
    let id = insert(&conn, &mem).unwrap();

    gc(&conn, true).unwrap();
    assert!(get(&conn, &id).unwrap().is_none()); // gone from active

    let restored = restore_archived(&conn, &id).unwrap();
    assert!(restored);

    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.title, "Restorable");
    assert_eq!(
        got.tier.as_str(),
        Tier::Short.as_str(),
        "G5: restore must preserve the original tier"
    );
    // v1.0.0 #2332 (FBL-02) — the insert funnel stored the canonical
    // fixed-UTC rendering; the archive→restore round-trip preserves the
    // INSTANT (compare at micro precision, not bytes).
    let stored =
        chrono::DateTime::parse_from_rfc3339(got.expires_at.as_deref().expect("expiry restored"))
            .unwrap();
    let original = chrono::DateTime::parse_from_rfc3339(&original_expiry).unwrap();
    assert_eq!(
        stored.timestamp_micros(),
        original.timestamp_micros(),
        "G5: restore must preserve the original expires_at"
    );
}

#[test]
fn archive_restore_roundtrips_valid_time_2035() {
    // #2035 — archive→restore must be LOSSLESS for the #1834
    // claim-bitemporal VALID-time. Before the v85 fix, `archived_memories`
    // lacked `valid_from`/`valid_until`, so a restored row came back with
    // both NULL — silently DROPPING the claim's validity interval. The
    // `Memory` struct does not carry these fields (they are column-only,
    // threaded via the #1834 dedicated claim-write path), so the test
    // writes them via a direct UPDATE (the shape that path lands) and
    // asserts the round-trip at the SQL column level on BOTH legs.
    let conn = test_db();
    let mut mem = make_memory("valid-time-roundtrip", "ns2035", Tier::Short, 5);
    mem.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    let id = insert(&conn, &mem).unwrap();

    let vf = "2026-01-01T00:00:00+00:00";
    let vu = "2026-12-31T23:59:59+00:00";
    conn.execute(
        "UPDATE memories SET valid_from = ?1, valid_until = ?2 WHERE id = ?3",
        params![vf, vu, id],
    )
    .unwrap();

    // Archive (gc archives + deletes the expired short-tier row).
    gc(&conn, true).unwrap();
    assert!(
        get(&conn, &id).unwrap().is_none(),
        "row archived out of the live table"
    );

    // Leg 1 — the archive copy must carry the interval (archive
    // INSERT...SELECT memories → archived_memories).
    let (archived_from, archived_until): (Option<String>, Option<String>) = conn
        .query_row(
            "SELECT valid_from, valid_until FROM archived_memories WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        archived_from.as_deref(),
        Some(vf),
        "archive must carry valid_from"
    );
    assert_eq!(
        archived_until.as_deref(),
        Some(vu),
        "archive must carry valid_until"
    );

    // Leg 2 — restore, then the live row must carry the interval back
    // (restore INSERT...SELECT archived_memories → memories).
    assert!(restore_archived(&conn, &id).unwrap(), "row restored");
    let (restored_from, restored_until): (Option<String>, Option<String>) = conn
        .query_row(
            "SELECT valid_from, valid_until FROM memories WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(
        restored_from.as_deref(),
        Some(vf),
        "restore must round-trip valid_from losslessly"
    );
    assert_eq!(
        restored_until.as_deref(),
        Some(vu),
        "restore must round-trip valid_until losslessly"
    );
}

/// #3161 (v1.0.0) — the flipped #1771 pin. This test used to assert the
/// DOCUMENTED LOSS ("a gc-archived memory comes back with an empty edge
/// graph") and carried the instruction "flip this to expect 1 when
/// `archived_memory_links` preservation lands". Preservation landed for
/// `forget(archive=true)` / `archive_memory_no_tx` / `archive_by_ids` at
/// #1771 and the issue was CLOSED, but `gc(archive=true)` never called
/// `archive_links_for_memory` — so the "documented loss" silently became an
/// UNDOCUMENTED ASYMMETRY: whether a memory kept its edges across
/// archive→restore depended on WHICH path archived it. #3161 wires the
/// snapshot into the gc archive path on both backends; this is now the
/// regression guard the #1771 comment promised.
#[test]
fn gc_archive_then_restore_preserves_links_3161() {
    let conn = test_db();
    // A is a gc-eligible short-tier row (past expiry); B is permanent.
    let mut a = make_memory("link-loss-A", "ns1771", Tier::Short, 5);
    a.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    let a_id = insert(&conn, &a).unwrap();
    let b = make_memory("link-loss-B", "ns1771", Tier::Long, 5);
    let b_id = insert(&conn, &b).unwrap();
    create_link(&conn, &a_id, &b_id, "related_to").unwrap();
    assert_eq!(
        get_links(&conn, &a_id).unwrap().len(),
        1,
        "precondition: A has one outbound link"
    );

    // Archive + delete A (the same-tx cascade reaps the A->B link).
    let removed = gc(&conn, true).unwrap();
    assert!(
        removed >= 1,
        "gc must archive+delete the expired short-tier A"
    );
    assert!(
        get(&conn, &a_id).unwrap().is_none(),
        "A is deleted from live memories"
    );

    // The edge must have been snapshotted BEFORE the cascade delete.
    let snapshotted: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM archived_memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            params![a_id, b_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        snapshotted, 1,
        "#3161: gc(archive=true) must snapshot the doomed row's memory_links \
         into archived_memory_links BEFORE the cascade DELETE reaps them"
    );

    // Restore A: the ROW returns AND so does the edge graph (#3161).
    assert!(restore_archived(&conn, &a_id).unwrap(), "A row restored");
    assert!(get(&conn, &a_id).unwrap().is_some(), "A is live again");
    assert_eq!(
        get_links(&conn, &a_id).unwrap().len(),
        1,
        "#3161: a gc-archived memory must come back with its edge graph, \
         exactly as forget(archive=true) / archive_by_ids already do — the \
         archiving PATH must not decide whether links survive"
    );
}

/// #3161 (v1.0.0) — the FUNNEL-PARITY twin of
/// `gc_archive_then_restore_preserves_links_3161`. Pins the invariant the
/// bug violated: for the SAME memory + edge shape, `gc(archive=true)` and
/// `forget(archive=true)` must both preserve the edge across
/// archive→restore. A future funnel that archives without snapshotting
/// fails HERE with a direct A-vs-B comparison rather than as a lone
/// absolute-count assertion someone could "fix" by lowering the expectation.
#[test]
fn gc_and_forget_archive_paths_agree_on_link_preservation_3161() {
    /// Build one gc-eligible source row linked to one permanent target,
    /// archive it via `archive_via`, restore it, and report the restored
    /// edge count.
    fn restored_link_count(archive_via: impl Fn(&Connection, &str)) -> usize {
        let conn = test_db();
        // A is gc-eligible (past expiry) AND alone in its namespace, so
        // BOTH funnels can target it; B lives in another namespace so it
        // survives the namespace-scoped forget and is a live endpoint at
        // restore time.
        let mut a = make_memory("parity-A", "ns3161-a", Tier::Short, 5);
        a.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
        let a_id = insert(&conn, &a).unwrap();
        let b = make_memory("parity-B", "ns3161-b", Tier::Long, 5);
        let b_id = insert(&conn, &b).unwrap();
        create_link(&conn, &a_id, &b_id, "related_to").unwrap();
        assert_eq!(get_links(&conn, &a_id).unwrap().len(), 1, "precondition");

        archive_via(&conn, &a_id);
        assert!(
            get(&conn, &a_id).unwrap().is_none(),
            "A must be archived out of the live table"
        );
        assert!(get(&conn, &b_id).unwrap().is_some(), "B must survive");
        assert!(restore_archived(&conn, &a_id).unwrap(), "A restored");
        get_links(&conn, &a_id).unwrap().len()
    }

    let via_gc = restored_link_count(|conn, _id| {
        assert!(gc(conn, true).unwrap() >= 1, "gc archived the expired row");
    });
    let via_forget = restored_link_count(|conn, _id| {
        assert_eq!(
            forget(conn, Some("ns3161-a"), None, None, true).unwrap(),
            1,
            "forget(archive=true) archived the row"
        );
    });
    // The ADMIN single-row funnel.
    let via_archive = restored_link_count(|conn, id| {
        assert!(
            archive_memory(conn, id, None).unwrap(),
            "archive_memory archived the row"
        );
    });
    // The OWNERSHIP-SCOPED funnel (`memory_archive` for a non-admin
    // caller). It open-codes its archive copy instead of routing through
    // `archive_memory_no_tx`, and pre-#3161 it lost the edge graph — so
    // whether a memory kept its links depended on WHICH PRINCIPAL
    // archived it, not just which funnel.
    let via_caller = restored_link_count(|conn, id| {
        assert!(
            archive_memory_for_caller(conn, id, None, "ai:owner-3161").unwrap(),
            "archive_memory_for_caller archived the row"
        );
    });

    assert_eq!(
        [via_gc, via_forget, via_archive, via_caller],
        [1, 1, 1, 1],
        "#3161 FUNNEL PARITY: restored edge counts were gc={via_gc}, \
         forget={via_forget}, archive_memory={via_archive}, \
         archive_memory_for_caller={via_caller}. All four archive→restore \
         funnels must PRESERVE the edge graph — whether a memory keeps its \
         links must not depend on which funnel (or which principal) \
         archived it. Pinning the exact value 1 on every leg is deliberate: \
         an all-zero row would satisfy a mere equality check while still \
         losing every edge."
    );
}

/// #1771 (5-agent vote 4d3ea1c5) — `forget(archive=true)` then restore
/// preserves the archived memory's `memory_links`. A is in a namespace
/// the forget targets; B is permanent in a DIFFERENT namespace so it
/// survives the forget and is a live endpoint at restore time.
#[test]
fn forget_then_restore_preserves_links_1771() {
    let conn = test_db();
    let a = make_memory("forget-link-A", "ns-forget-A", Tier::Long, 5);
    let a_id = insert(&conn, &a).unwrap();
    let b = make_memory("forget-link-B", "ns-survives-B", Tier::Long, 5);
    let b_id = insert(&conn, &b).unwrap();
    create_link(&conn, &a_id, &b_id, "related_to").unwrap();
    assert_eq!(
        get_links(&conn, &a_id).unwrap().len(),
        1,
        "precondition: A has one outbound link to B"
    );

    // Forget (archive) only A's namespace; B is in another namespace.
    let deleted = forget(&conn, Some("ns-forget-A"), None, None, true).unwrap();
    assert_eq!(deleted, 1, "forget archives+deletes A only");
    assert!(get(&conn, &a_id).unwrap().is_none(), "A removed from live");
    assert!(
        get(&conn, &b_id).unwrap().is_some(),
        "B survives the forget"
    );

    // Restore A: the A->B edge returns (B is still a live endpoint).
    assert!(restore_archived(&conn, &a_id).unwrap(), "A row restored");
    assert_eq!(
        get_links(&conn, &a_id).unwrap().len(),
        1,
        "#1771: restore re-inserts the preserved A->B link (B survived)"
    );
}

/// #1771 — `archive_memory` (single-row clean archive) then restore
/// preserves the memory's `memory_links`. Both A and B are permanent.
#[test]
fn archive_memory_then_restore_preserves_links_1771() {
    let conn = test_db();
    let a = make_memory("archive-link-A", "ns1771b", Tier::Long, 5);
    let a_id = insert(&conn, &a).unwrap();
    let b = make_memory("archive-link-B", "ns1771b", Tier::Long, 5);
    let b_id = insert(&conn, &b).unwrap();
    create_link(&conn, &a_id, &b_id, "related_to").unwrap();
    assert_eq!(get_links(&conn, &a_id).unwrap().len(), 1);

    assert!(
        archive_memory(&conn, &a_id, None).unwrap(),
        "A archived+deleted"
    );
    assert!(get(&conn, &a_id).unwrap().is_none(), "A removed from live");

    assert!(restore_archived(&conn, &a_id).unwrap(), "A row restored");
    assert_eq!(
        get_links(&conn, &a_id).unwrap().len(),
        1,
        "#1771: restore re-inserts the preserved A->B link"
    );
}

/// #1771 — restore SKIPS a preserved edge whose OTHER endpoint is
/// permanently gone (the FK `ON DELETE CASCADE` would reject it). No FK
/// error; the orphan edge is simply not restored.
#[test]
fn restore_skips_link_whose_other_endpoint_is_gone_1771() {
    let conn = test_db();
    let a = make_memory("orphan-link-A", "ns1771c", Tier::Long, 5);
    let a_id = insert(&conn, &a).unwrap();
    let b = make_memory("orphan-link-B", "ns1771c", Tier::Long, 5);
    let b_id = insert(&conn, &b).unwrap();
    create_link(&conn, &a_id, &b_id, "related_to").unwrap();
    assert_eq!(get_links(&conn, &a_id).unwrap().len(), 1);

    // Archive A (snapshots the A->B edge), then HARD-delete B so its
    // endpoint is permanently gone.
    assert!(archive_memory(&conn, &a_id, None).unwrap());
    assert!(delete(&conn, &b_id).unwrap(), "B hard-deleted");

    // Restore A: the A->B edge is skipped (B no longer exists).
    assert!(restore_archived(&conn, &a_id).unwrap(), "A row restored");
    assert_eq!(
        get_links(&conn, &a_id).unwrap().len(),
        0,
        "#1771: orphan edge correctly skipped (B's endpoint is gone) — no FK error"
    );
}

#[test]
fn purge_archive_removes_all() {
    let conn = test_db();
    let mut mem = make_memory("Purgeable", "test", Tier::Short, 5);
    mem.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    insert(&conn, &mem).unwrap();
    gc(&conn, true).unwrap();

    let purged = purge_archive(&conn, crate::validate::ArchivePurgeBound::AllRows).unwrap();
    assert_eq!(purged, 1);
    assert_eq!(list_archived(&conn, None, 10, 0).unwrap().len(), 0);
}

/// #9945: a negative or zero day count has no `RetentionDays`, so it
/// can never reach the purge; the refusal text is exact.
#[test]
fn purge_archive_rejects_negative_days() {
    let err = crate::validate::ArchivePurgeBound::from_request(Some(-1)).unwrap_err();
    assert_eq!(
        err.to_string(),
        "older_than_days must be at least 1 day (got -1)"
    );
}

#[test]
fn restore_rejects_active_id_collision() {
    let conn = test_db();
    let mut mem = make_memory("Collision Test", "test", Tier::Short, 5);
    mem.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    let id = insert(&conn, &mem).unwrap();

    // Archive it via GC
    gc(&conn, true).unwrap();
    assert!(get(&conn, &id).unwrap().is_none());

    // Manually insert a memory with the SAME id but different title into active table
    conn.execute(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, access_count, created_at, updated_at)
         VALUES (?1, 'long', 'test', 'Blocker Title', 'blocks restore', '[]', 5, 1.0, 'test', 0, datetime('now'), datetime('now'))",
        rusqlite::params![id],
    ).unwrap();

    // Restore should fail because id exists in active table
    let result = restore_archived(&conn, &id);
    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("already exists in active table")
    );
}

#[test]
fn archive_stats_counts() {
    let conn = test_db();
    let mut m1 = make_memory("Stats A", "ns1", Tier::Short, 5);
    m1.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    let mut m2 = make_memory("Stats B", "ns1", Tier::Short, 5);
    m2.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    insert(&conn, &m1).unwrap();
    insert(&conn, &m2).unwrap();
    gc(&conn, true).unwrap();

    let stats = archive_stats(&conn).unwrap();
    assert_eq!(stats["archived_total"], 2);
}

#[test]
fn archive_memory_moves_live_row_to_archive() {
    // S29 — explicit archive endpoint must move the row out of
    // `memories` and into `archived_memories` with the caller-supplied
    // reason. Unlike gc(archive=true), this is NOT gated on
    // `expires_at` — the caller is asking for it right now.
    let conn = test_db();
    let mem = make_memory("Archive me", "s29", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();

    let moved = archive_memory(&conn, &id, Some("explicit")).unwrap();
    assert!(moved, "live row must be archived on first call");
    assert!(
        get(&conn, &id).unwrap().is_none(),
        "row must be removed from active table"
    );

    let archived = list_archived(&conn, None, 10, 0).unwrap();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0]["id"], id);
    assert_eq!(archived[0]["archive_reason"], "explicit");

    // Second call is a no-op — row is already out of `memories`.
    let second = archive_memory(&conn, &id, Some("explicit")).unwrap();
    assert!(
        !second,
        "second archive call must report no-op (no live row)"
    );
}

#[test]
fn archive_memory_missing_id_returns_false() {
    // Peers that never saw M1 must no-op, not error, on sync_push
    // archives fanout.
    let conn = test_db();
    let moved = archive_memory(&conn, "nonexistent-id", None).unwrap();
    assert!(!moved);
}

#[test]
fn archive_memory_default_reason_is_archive() {
    let conn = test_db();
    let mem = make_memory("Default reason", "s29", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();
    assert!(archive_memory(&conn, &id, None).unwrap());
    let archived = list_archived(&conn, None, 10, 0).unwrap();
    assert_eq!(archived[0]["archive_reason"], "archive");
}

// -----------------------------------------------------------------
// v0.8.0 Pillar-2.5 (#1709) — size_gc (corpus byte-cap eviction)
// -----------------------------------------------------------------

#[test]
fn size_gc_under_cap_is_noop() {
    let conn = test_db();
    let m = sized_memory("a", "sgc", Tier::Long, 5, 100);
    insert(&conn, &m).unwrap();
    // Corpus is well under a generous cap → 0 evicted, row stays live.
    let evicted = size_gc(&conn, "sgc", 1_000_000, true).unwrap();
    assert_eq!(evicted, 0, "under-cap is a no-op");
    assert!(get(&conn, &m.id).unwrap().is_some(), "row stays live");
}

#[test]
fn size_gc_cap_exactly_at_corpus_does_not_evict() {
    let conn = test_db();
    let m = sized_memory("exact", "sgc", Tier::Long, 5, 100);
    insert(&conn, &m).unwrap();
    // corpus == length(title) + length(content) + length(metadata).
    let corpus = namespace_corpus_bytes(&conn, "sgc").unwrap();
    // Cap exactly at corpus → `corpus <= cap` holds → no eviction.
    let evicted = size_gc(&conn, "sgc", corpus, true).unwrap();
    assert_eq!(evicted, 0, "cap exactly at corpus evicts nothing");
    assert!(get(&conn, &m.id).unwrap().is_some());
}

#[test]
fn size_gc_over_cap_evicts_to_under_cap() {
    let conn = test_db();
    // Three ~1KB rows, all long tier so tier doesn't reorder them; the
    // tie-break then falls to priority ASC.
    let low = sized_memory("low", "sgc", Tier::Long, 1, 1000);
    let mid = sized_memory("mid", "sgc", Tier::Long, 5, 1000);
    let high = sized_memory("high", "sgc", Tier::Long, 9, 1000);
    insert(&conn, &low).unwrap();
    insert(&conn, &mid).unwrap();
    insert(&conn, &high).unwrap();

    // Cap at ~1.5 rows so two rows must be evicted (lowest priority
    // first: `low` then `mid`), leaving only `high` under cap.
    let cap = 1500;
    let evicted = size_gc(&conn, "sgc", cap, true).unwrap();
    assert_eq!(evicted, 2, "two lowest-value rows evicted to reach cap");
    assert!(get(&conn, &low.id).unwrap().is_none(), "low-priority gone");
    assert!(get(&conn, &mid.id).unwrap().is_none(), "mid-priority gone");
    assert!(
        get(&conn, &high.id).unwrap().is_some(),
        "highest-priority survives"
    );
    assert!(
        namespace_corpus_bytes(&conn, "sgc").unwrap() <= cap,
        "corpus is back at/under cap"
    );
}

#[test]
fn size_gc_archive_eviction_is_atomic_1782() {
    // #1782 — each victim's archive+delete must commit ATOMICALLY: an
    // evicted row must land in archived_memories (reason 'size_gc'), never
    // deleted-but-not-archived. The per-victim `BEGIN IMMEDIATE` wrapper
    // guarantees this; a regression to the unwrapped `archive_memory_no_tx`
    // call (the pre-#1782 shape, two autocommit statements) fails here.
    let conn = test_db();
    let low = sized_memory("low", "sgc2", Tier::Long, 1, 1000);
    let high = sized_memory("high", "sgc2", Tier::Long, 9, 1000);
    insert(&conn, &low).unwrap();
    insert(&conn, &high).unwrap();

    let evicted = size_gc(&conn, "sgc2", 1500, true).unwrap();
    assert_eq!(evicted, 1, "one lowest-value row evicted to reach cap");
    assert!(
        get(&conn, &low.id).unwrap().is_none(),
        "low-value row evicted from live memories"
    );

    // The evicted row was archived (archive committed in the same tx).
    let archived: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM archived_memories \
             WHERE id = ?1 AND archive_reason = 'size_gc'",
            params![low.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        archived, 1,
        "#1782: evicted row must be archived (restorable), not lost"
    );
}

#[test]
fn size_gc_eviction_order_tier_dominates_priority() {
    // A low-priority SHORT-tier row must be evicted BEFORE a
    // high-priority LONG-tier row: tier is the primary ranking key.
    let conn = test_db();
    let short_lowp = sized_memory("short", "sgc", Tier::Short, 1, 1000);
    let long_highp = sized_memory("long", "sgc", Tier::Long, 10, 1000);
    insert(&conn, &short_lowp).unwrap();
    insert(&conn, &long_highp).unwrap();

    // Cap that forces exactly one eviction.
    let evicted = size_gc(&conn, "sgc", 1500, true).unwrap();
    assert_eq!(evicted, 1, "one row evicted");
    assert!(
        get(&conn, &short_lowp.id).unwrap().is_none(),
        "short-tier row evicted first (least durable)"
    );
    assert!(
        get(&conn, &long_highp.id).unwrap().is_some(),
        "long-tier high-priority row survives"
    );
}

#[test]
fn size_gc_archived_victims_are_restorable() {
    let conn = test_db();
    let victim = sized_memory("victim", "sgc", Tier::Short, 1, 1000);
    let keep = sized_memory("keep", "sgc", Tier::Long, 9, 1000);
    insert(&conn, &victim).unwrap();
    insert(&conn, &keep).unwrap();

    let evicted = size_gc(&conn, "sgc", 1500, true).unwrap();
    assert_eq!(evicted, 1);
    // The evicted row lands in the archive with the size_gc reason and
    // is therefore restorable.
    let stats = archive_stats(&conn).unwrap();
    assert_eq!(stats["archived_total"], 1, "victim archived, not lost");
    let archived = list_archived(&conn, Some("sgc"), 10, 0).unwrap();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0]["id"], victim.id);
    assert_eq!(
        archived[0]["archive_reason"], "size_gc",
        "archive carries the size_gc reason, distinct from ttl_expired"
    );
    // Restore round-trips the row back to live.
    assert!(restore_archived(&conn, &victim.id).unwrap(), "restorable");
    assert!(
        get(&conn, &victim.id).unwrap().is_some(),
        "row is live again"
    );
}

#[test]
fn size_gc_hard_delete_path_does_not_archive() {
    let conn = test_db();
    let victim = sized_memory("victim", "sgc", Tier::Short, 1, 1000);
    let keep = sized_memory("keep", "sgc", Tier::Long, 9, 1000);
    insert(&conn, &victim).unwrap();
    insert(&conn, &keep).unwrap();

    // archive=false → hard delete, nothing in the archive.
    let evicted = size_gc(&conn, "sgc", 1500, false).unwrap();
    assert_eq!(evicted, 1);
    assert!(get(&conn, &victim.id).unwrap().is_none());
    let stats = archive_stats(&conn).unwrap();
    assert_eq!(
        stats["archived_total"], 0,
        "hard-delete path archives nothing"
    );
}

#[test]
fn size_gc_nonpositive_cap_is_disabled() {
    let conn = test_db();
    let m = sized_memory("a", "sgc", Tier::Long, 5, 1000);
    insert(&conn, &m).unwrap();
    // A zero / negative cap is treated as disabled (no-op), never a
    // total wipe.
    assert_eq!(size_gc(&conn, "sgc", 0, true).unwrap(), 0);
    assert_eq!(size_gc(&conn, "sgc", -1, true).unwrap(), 0);
    assert!(get(&conn, &m.id).unwrap().is_some(), "row untouched");
}

#[test]
fn size_gc_is_namespace_scoped() {
    // Eviction must only touch the target namespace.
    let conn = test_db();
    let target = sized_memory("t", "sgc-a", Tier::Long, 1, 2000);
    let other = sized_memory("o", "sgc-b", Tier::Short, 1, 2000);
    insert(&conn, &target).unwrap();
    insert(&conn, &other).unwrap();

    let evicted = size_gc(&conn, "sgc-a", 500, true).unwrap();
    assert_eq!(evicted, 1, "only the target namespace row evicted");
    assert!(get(&conn, &target.id).unwrap().is_none());
    assert!(
        get(&conn, &other.id).unwrap().is_some(),
        "other namespace untouched even though it is over the same cap"
    );
}

// ── #1964 index-coverage reconciliation (DB-backed) ───────────────

#[test]
fn index_coverage_reports_honest_ann_and_fts_counts_1964() {
    use crate::storage::index_coverage::recall_index_coverage;
    let conn = test_db();
    let id0 = insert(&conn, &make_memory("cov0", "cov", Tier::Long, 5)).unwrap();
    let id1 = insert(&conn, &make_memory("cov1", "cov", Tier::Long, 5)).unwrap();
    let _id2 = insert(&conn, &make_memory("cov2", "cov", Tier::Long, 5)).unwrap();
    let _id3 = insert(&conn, &make_memory("cov3", "cov", Tier::Long, 5)).unwrap();
    // Embed only two of the four rows.
    set_embedding(
        &conn,
        &id0,
        &[0.1_f32; 8],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    set_embedding(
        &conn,
        &id1,
        &[0.2_f32; 8],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let cov = recall_index_coverage(&conn).unwrap();
    assert_eq!(cov.total_rows, 4);
    assert_eq!(cov.ann_indexed_rows, 2);
    assert!((cov.ann_coverage_fraction() - 0.5).abs() < 1e-9);
    assert_eq!(cov.ann_unindexed_rows(), 2, "semantic recall misses these");
    // Every row is FTS-indexed by trigger — full keyword coverage.
    assert_eq!(cov.fts_indexed_rows, Some(4));
    assert!(cov.fts_fully_covered());
    assert_eq!(cov.fts_coverage_fraction(), Some(1.0));
}

#[test]
fn index_coverage_tracks_eviction_honestly_1964() {
    use crate::storage::index_coverage::recall_index_coverage;
    let conn = test_db();
    let a = sized_memory("a", "ev", Tier::Short, 1, 2000);
    let b = sized_memory("b", "ev", Tier::Long, 9, 2000);
    insert(&conn, &a).unwrap();
    insert(&conn, &b).unwrap();
    set_embedding(
        &conn,
        &a.id,
        &[0.1_f32; 8],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();
    set_embedding(
        &conn,
        &b.id,
        &[0.2_f32; 8],
        &crate::embeddings::embedding_space_fingerprint("test-space"),
    )
    .unwrap();

    let before = recall_index_coverage(&conn).unwrap();
    assert_eq!(before.total_rows, 2);
    assert_eq!(before.ann_indexed_rows, 2);
    assert!(before.fts_fully_covered());

    // Byte-cap EVICT (hard delete). The DELETE trigger reaps the FTS
    // doc too, so coverage stays reconciled at the smaller live count.
    let evicted = size_gc(&conn, "ev", 500, false).unwrap();
    assert!(evicted >= 1, "over-cap corpus evicts at least one victim");

    let after = recall_index_coverage(&conn).unwrap();
    assert!(
        after.total_rows < before.total_rows,
        "eviction dropped the live count honestly"
    );
    assert!(
        after.fts_fully_covered(),
        "FTS index stays in sync with the table after eviction"
    );
}

// ── #1965 lifecycle EXPIRE predicate ≡ the live gc trigger ────────

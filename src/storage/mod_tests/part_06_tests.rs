// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn metadata_in_export_import() {
    let conn = test_db();
    let mut mem = make_memory("Export metadata", "test", Tier::Long, 5);
    mem.metadata = serde_json::json!({"exported": true});
    insert(&conn, &mem).unwrap();

    let exported = export_all(&conn).unwrap();
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].metadata["exported"], true);

    // Import into fresh DB
    let conn2 = test_db();
    insert(&conn2, &exported[0]).unwrap();
    let got = get(&conn2, &exported[0].id).unwrap().unwrap();
    assert_eq!(got.metadata["exported"], true);
}

#[test]
fn metadata_schema_migration() {
    // Simulate a pre-v7 database (no metadata column) by creating one
    // and checking that migration adds the column with correct default
    let conn = test_db();
    let mem = make_memory("Migration test", "test", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();

    // Verify the column exists and has the default value
    let metadata_str: String = conn
        .query_row(
            "SELECT metadata FROM memories WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    // #1757 — `insert` stamps the system-managed `version_vector`;
    // strip it so this still pins the default metadata column shape.
    let mut md: serde_json::Value = serde_json::from_str(&metadata_str).unwrap();
    md.as_object_mut()
        .unwrap()
        .remove(crate::models::field_names::VERSION_VECTOR);
    assert_eq!(md, serde_json::json!({}));
}

#[test]
fn metadata_survives_archive_restore_cycle() {
    let conn = test_db();
    let mut mem = make_memory("Archivable", "test", Tier::Short, 5);
    mem.metadata = serde_json::json!({"origin": "archive-test"});
    // Set expiry in the past so GC will archive it
    mem.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    let id = insert(&conn, &mem).unwrap();

    // Run GC with archive=true — should archive the expired memory
    let deleted = gc(&conn, true).unwrap();
    assert_eq!(deleted, 1);

    // Verify metadata is in the archive
    let archived = list_archived(&conn, None, 10, 0).unwrap();
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0]["metadata"]["origin"], "archive-test");

    // Restore and verify metadata survives the round-trip
    let restored = restore_archived(&conn, &id).unwrap();
    assert!(restored);
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata["origin"], "archive-test");
}

#[test]
fn metadata_in_insert_if_newer() {
    let conn = test_db();
    let mut mem = make_memory("Sync metadata", "test", Tier::Long, 5);
    mem.metadata = serde_json::json!({"version": 1});
    let id = insert(&conn, &mem).unwrap();

    // Insert newer version with different metadata
    mem.id = id.clone();
    mem.metadata = serde_json::json!({"version": 2, "synced": true});
    mem.updated_at = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    insert_if_newer(&conn, &mem).unwrap();

    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata["version"], 2);
    assert_eq!(got.metadata["synced"], true);

    // Insert older version — metadata should NOT be overwritten
    mem.metadata = serde_json::json!({"version": 0, "stale": true});
    mem.updated_at = "2020-01-01T00:00:00+00:00".to_string();
    insert_if_newer(&conn, &mem).unwrap();

    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata["version"], 2); // still the newer one
    assert!(got.metadata.get("stale").is_none());
}

#[test]
fn metadata_merged_in_consolidate() {
    let conn = test_db();
    let mut mem_a = make_memory("Consolidate A", "test", Tier::Long, 5);
    mem_a.metadata = serde_json::json!({"agent": "claude", "shared": "from_a"});
    let id_a = insert(&conn, &mem_a).unwrap();

    let mut mem_b = make_memory("Consolidate B", "test", Tier::Long, 7);
    mem_b.metadata = serde_json::json!({"model": "opus", "shared": "from_b"});
    let id_b = insert(&conn, &mem_b).unwrap();

    let new_id = consolidate(
        &conn,
        &[id_a, id_b],
        "Merged",
        "Combined content",
        "test",
        &Tier::Long,
        "consolidation",
        "test-consolidator",
        false,
    )
    .unwrap();

    let got = get(&conn, &new_id).unwrap().unwrap();
    // Both keys present; "shared" key takes value from later source (mem_b)
    assert_eq!(got.metadata["agent"], "claude");
    assert_eq!(got.metadata["model"], "opus");
    assert_eq!(got.metadata["shared"], "from_b");
}

#[test]
fn consolidate_provenance_preserved_across_upsert_1784() {
    // #1784 — metadata.derived_from + consolidated_from_agents are
    // immutable provenance: a later upsert (re-store under the same
    // title/namespace) that OMITS them must NOT clobber them
    // (existing-wins, mirroring agent_id; the in-SQL json_patch overlay).
    let conn = test_db();
    let mut mem_a = make_memory("Prov A", "test", Tier::Long, 5);
    mem_a.metadata = serde_json::json!({ "agent_id": "author-a" });
    let id_a = insert(&conn, &mem_a).unwrap();
    let mut mem_b = make_memory("Prov B", "test", Tier::Long, 7);
    mem_b.metadata = serde_json::json!({ "agent_id": "author-b" });
    let id_b = insert(&conn, &mem_b).unwrap();

    let new_id = consolidate(
        &conn,
        &[id_a.clone(), id_b.clone()],
        "Prov Merged",
        "summary",
        "test",
        &Tier::Long,
        "consolidation",
        "consolidator-x",
        false,
    )
    .unwrap();

    // The consolidated memory records source ids + source authors.
    let got = get(&conn, &new_id).unwrap().unwrap();
    let derived = got.metadata["derived_from"]
        .as_array()
        .expect("derived_from array");
    assert!(
        derived.iter().any(|v| v == &serde_json::json!(id_a))
            && derived.iter().any(|v| v == &serde_json::json!(id_b)),
        "derived_from carries both source ids: {:?}",
        got.metadata
    );
    assert!(
        got.metadata["consolidated_from_agents"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "consolidated_from_agents carries source authors: {:?}",
        got.metadata
    );

    // Re-store a DISTINCT memory under the SAME (title, namespace) with
    // metadata that OMITS the provenance keys → the ON CONFLICT upsert
    // must PRESERVE them (pre-#1784 it clobbered all but agent_id).
    let mut clobber = make_memory("Prov Merged", "test", Tier::Long, 6);
    clobber.metadata = serde_json::json!({ "unrelated": "value" });
    let upserted_id = insert(&conn, &clobber).unwrap();
    assert_eq!(
        upserted_id, new_id,
        "upsert resolves to the same (title,ns) row"
    );

    let after = get(&conn, &new_id).unwrap().unwrap();
    assert_eq!(after.metadata["unrelated"], "value", "the new key applied");
    let derived_after = after.metadata["derived_from"]
        .as_array()
        .expect("#1784: derived_from must survive the overwriting upsert");
    assert!(
        derived_after.iter().any(|v| v == &serde_json::json!(id_a))
            && derived_after.iter().any(|v| v == &serde_json::json!(id_b)),
        "#1784: derived_from survives the metadata-overwriting upsert: {:?}",
        after.metadata
    );
    assert!(
        after.metadata["consolidated_from_agents"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "#1784: consolidated_from_agents survives the upsert: {:?}",
        after.metadata
    );
}

#[test]
fn metadata_consolidate_rejects_oversized_merge() {
    let conn = test_db();
    // Create two memories with large unique-key metadata that together exceed 64KB
    let mut mem_a = make_memory("Big meta A", "test", Tier::Long, 5);
    let big_val_a: serde_json::Map<String, serde_json::Value> = (0..500)
        .map(|i| {
            (
                format!("key_a_{i}"),
                serde_json::Value::String("x".repeat(60)),
            )
        })
        .collect();
    mem_a.metadata = serde_json::Value::Object(big_val_a);
    let id_a = insert(&conn, &mem_a).unwrap();

    let mut mem_b = make_memory("Big meta B", "test", Tier::Long, 5);
    let big_val_b: serde_json::Map<String, serde_json::Value> = (0..500)
        .map(|i| {
            (
                format!("key_b_{i}"),
                serde_json::Value::String("x".repeat(60)),
            )
        })
        .collect();
    mem_b.metadata = serde_json::Value::Object(big_val_b);
    let id_b = insert(&conn, &mem_b).unwrap();

    // Consolidate should fail because merged metadata exceeds 64KB
    let result = consolidate(
        &conn,
        &[id_a, id_b],
        "Oversized merge",
        "Should fail",
        "test",
        &Tier::Long,
        "consolidation",
        "test-consolidator",
        false,
    );
    let err = result.expect_err("consolidate should fail for oversized merged metadata");
    let msg = err.to_string();
    assert!(
        msg.contains("merged metadata exceeds size limit"),
        "expected metadata size error, got: {msg}"
    );
}

#[test]
fn metadata_special_characters_roundtrip() {
    let conn = test_db();
    let mut mem = make_memory("Special chars metadata", "test", Tier::Long, 5);
    mem.metadata = serde_json::json!({
        "pipe": "a|b|c",
        "newline": "line1\nline2",
        "tab": "col1\tcol2",
        "backslash": "path\\to\\file",
        "unicode": "\u{1F600}\u{1F4A9}",
        "cjk": "\u{4e16}\u{754c}",
        "empty": "",
        "nested_special": {"inner|key": "val\nue"}
    });
    let id = insert(&conn, &mem).unwrap();
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata["pipe"], "a|b|c");
    assert_eq!(got.metadata["newline"], "line1\nline2");
    assert_eq!(got.metadata["unicode"], "\u{1F600}\u{1F4A9}");
    assert_eq!(got.metadata["cjk"], "\u{4e16}\u{754c}");
    assert_eq!(got.metadata["nested_special"]["inner|key"], "val\nue");
}

#[test]
fn metadata_corrupt_column_falls_back_to_empty() {
    let conn = test_db();
    let mem = make_memory("Corrupt test", "test", Tier::Long, 5);
    let id = insert(&conn, &mem).unwrap();

    // Manually corrupt the metadata column
    conn.execute(
        "UPDATE memories SET metadata = 'NOT VALID JSON {{{{' WHERE id = ?1",
        params![id],
    )
    .unwrap();

    // row_to_memory should fall back to {} without panicking
    let got = get(&conn, &id).unwrap().unwrap();
    assert_eq!(got.metadata, serde_json::json!({}));
}

#[test]
fn metadata_restore_resets_corrupt_archived_metadata() {
    let conn = test_db();
    let mut mem = make_memory("Corrupt archive", "test", Tier::Short, 5);
    mem.metadata = serde_json::json!({"valid": true});
    mem.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    let id = insert(&conn, &mem).unwrap();

    // Archive via GC
    gc(&conn, true).unwrap();

    // Corrupt the archived metadata directly
    conn.execute(
        "UPDATE archived_memories SET metadata = 'CORRUPT JSON' WHERE id = ?1",
        params![id],
    )
    .unwrap();

    // Restore — should reset corrupt metadata instead of failing, retaining
    // only the server-stamped `_local_restored_at` marker (`DIST-P1-3`).
    let restored = restore_archived(&conn, &id).unwrap();
    assert!(restored);
    let got = get(&conn, &id).unwrap().unwrap();
    assert!(
        got.metadata
            .get(crate::models::field_names::LOCAL_RESTORED_AT)
            .and_then(|v| v.as_str())
            .is_some(),
        "restore must stamp _local_restored_at even when resetting corrupt metadata: {:?}",
        got.metadata
    );
    let mut stripped = got.metadata.clone();
    if let Some(obj) = stripped.as_object_mut() {
        obj.remove(crate::models::field_names::LOCAL_RESTORED_AT);
    }
    assert_eq!(stripped, serde_json::json!({}));
}

#[test]
fn scope_index_exists_after_migration() {
    // v0.6.0 GA (schema v10) — the `scope_idx` generated column and its
    // B-tree index must exist after `open()` runs migration.
    let conn = test_db();
    let has_col: bool = conn
        .prepare("SELECT scope_idx FROM memories LIMIT 0")
        .is_ok();
    assert!(has_col, "scope_idx generated column missing");
    let idx_exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_memories_scope_idx'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(idx_exists, 1, "idx_memories_scope_idx missing");
}

#[test]
fn scope_index_used_for_direct_scope_filter() {
    // v0.6.0 GA — confirm `idx_memories_scope_idx` is picked for a
    // direct `WHERE scope_idx = ?` predicate. This is the shape the
    // query planner sees for `scope = 'collective'` fast-paths and
    // the branch-local predicate inside `visibility_clause`.
    //
    // We deliberately do NOT assert the index is used for the full
    // visibility_clause OR-chain — SQLite's planner may (correctly)
    // choose a scan when the OR-chain has variable selectivity across
    // branches. The point of the index is to accelerate the common
    // case when a recall narrows to one scope; the multi-branch
    // visibility clause still benefits because each branch evaluates
    // the predicate against a single column rather than a JSON extract.
    let conn = test_db();
    // Seed enough rows + ANALYZE so planner cost model is honest.
    for i in 0..200 {
        let scope = if i % 3 == 0 { "collective" } else { "private" };
        let mut mem = make_memory(&format!("row-{i}"), "test", Tier::Long, 5);
        mem.metadata = serde_json::json!({"scope": scope});
        insert(&conn, &mem).unwrap();
    }
    conn.execute("ANALYZE", []).unwrap();
    let plan: Vec<String> = conn
        .prepare("EXPLAIN QUERY PLAN SELECT id FROM memories WHERE scope_idx = ?1")
        .unwrap()
        .query_map(params!["collective"], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let joined = plan.join("\n");
    assert!(
        joined.contains("idx_memories_scope_idx"),
        "direct scope filter must use idx_memories_scope_idx; got:\n{joined}"
    );
}

#[test]
fn scope_idx_reflects_metadata_on_insert_and_update() {
    // v0.6.0 GA — the VIRTUAL generated column must track metadata.scope
    // across insert and update without manual maintenance.
    let conn = test_db();
    let mut mem = make_memory("scope-tracking", "test", Tier::Long, 5);
    mem.metadata = serde_json::json!({"scope": "team"});
    let id = insert(&conn, &mem).unwrap();
    let scope: String = conn
        .query_row(
            "SELECT scope_idx FROM memories WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(scope, "team");

    // Flip scope to unit via metadata update — generated column updates.
    let new_meta = serde_json::json!({"scope": "unit"});
    update(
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
    let scope2: String = conn
        .query_row(
            "SELECT scope_idx FROM memories WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(scope2, "unit");

    // Memory with no scope key — virtual column returns the default.
    let mut bare = make_memory("no-scope-key", "test", Tier::Long, 5);
    bare.metadata = serde_json::json!({});
    let id2 = insert(&conn, &bare).unwrap();
    let scope3: String = conn
        .query_row(
            "SELECT scope_idx FROM memories WHERE id = ?1",
            params![id2],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(scope3, "private");
}

#[test]
fn auto_purge_archive_respects_max_days() {
    let conn = test_db();
    let mut mem = make_memory("Purge test", "test", Tier::Short, 5);
    mem.expires_at = Some("2020-01-01T00:00:00+00:00".to_string());
    insert(&conn, &mem).unwrap();
    gc(&conn, true).unwrap();

    // Archive exists
    let archived = list_archived(&conn, None, 10, 0).unwrap();
    assert_eq!(archived.len(), 1);

    // Backdate archived_at to 30 days ago so purge can detect it
    conn.execute(
        "UPDATE archived_memories SET archived_at = ?1",
        params![(chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339()],
    )
    .unwrap();

    let days = crate::validate::RetentionDays::from_config;
    // Unset, 0 and negative (#9945): no bound, no purge.
    for unset in [None, Some(0), Some(-1)] {
        assert_eq!(auto_purge_archive(&conn, days(unset)).unwrap(), 0);
    }
    assert_eq!(list_archived(&conn, None, 10, 0).unwrap().len(), 1);

    // Purge with 90 days — archive is only 30 days old, should NOT purge
    let purged = auto_purge_archive(&conn, days(Some(90))).unwrap();
    assert_eq!(purged, 0);

    // Purge with 7 days — archive is 30 days old, should be purged
    let purged = auto_purge_archive(&conn, days(Some(7))).unwrap();
    assert_eq!(purged, 1);
    assert!(list_archived(&conn, None, 10, 0).unwrap().is_empty());
}

// ─────────────────────────────────────────────────────────────────
// Schema v15 (v0.6.3 Stream B) — temporal-validity KG migration.
// ─────────────────────────────────────────────────────────────────

#[test]
fn schema_v15_memory_links_has_temporal_columns() {
    let conn = test_db();
    assert!(column_exists(&conn, "memory_links", "valid_from"));
    assert!(column_exists(&conn, "memory_links", "valid_until"));
    assert!(column_exists(&conn, "memory_links", "observed_by"));
    assert!(column_exists(&conn, "memory_links", "signature"));
}

#[test]
fn schema_v15_memory_links_temporal_indexes_exist() {
    let conn = test_db();
    assert!(index_exists(&conn, "idx_links_temporal_src"));
    assert!(index_exists(&conn, "idx_links_temporal_tgt"));
    assert!(index_exists(&conn, "idx_links_relation"));
}

#[test]
fn schema_v15_entity_aliases_table_exists() {
    let conn = test_db();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM entity_aliases", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    assert!(index_exists(&conn, "idx_entity_aliases_alias"));
}

#[test]
fn schema_v15_entity_aliases_primary_key_unique() {
    let conn = test_db();
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO entity_aliases (entity_id, alias, created_at) VALUES (?1, ?2, ?3)",
        params!["e1", "Alpha", &now],
    )
    .unwrap();
    let dup = conn.execute(
        "INSERT INTO entity_aliases (entity_id, alias, created_at) VALUES (?1, ?2, ?3)",
        params!["e1", "Alpha", &now],
    );
    assert!(dup.is_err(), "expected PK uniqueness violation");
}

// -- Pillar 2 / Stream B — entity_register / entity_get_by_alias ------

#[test]
fn entity_register_creates_new_entity_with_aliases() {
    let conn = test_db();
    let aliases = vec!["pa".to_string(), "Project A".to_string()];
    let reg = entity_register(
        &conn,
        "Project Alpha",
        "projects/alpha",
        &aliases,
        &serde_json::json!({}),
        Some("test-agent"),
    )
    .unwrap();
    assert!(reg.created, "first registration must be created=true");
    assert_eq!(reg.canonical_name, "Project Alpha");
    assert_eq!(reg.namespace, "projects/alpha");
    // Aliases inserted in one call share a created_at; the
    // secondary `alias ASC` sort orders by ASCII codepoint, so
    // uppercase 'P' (80) < lowercase 'p' (112). canonical_name is
    // auto-inserted as an alias so entity_get_by_alias resolves it.
    assert_eq!(
        reg.aliases,
        vec![
            "Project A".to_string(),
            "Project Alpha".to_string(),
            "pa".to_string()
        ]
    );

    let m = get(&conn, &reg.entity_id).unwrap().unwrap();
    assert_eq!(m.title, "Project Alpha");
    assert_eq!(m.tier.rank(), Tier::Long.rank());
    assert!(m.tags.contains(&"entity".to_string()));
    assert_eq!(m.metadata["kind"], "entity");
    assert_eq!(m.metadata["agent_id"], "test-agent");
}

#[test]
fn entity_register_reuses_existing_and_merges_aliases() {
    let conn = test_db();
    let first = entity_register(
        &conn,
        "Project Alpha",
        "projects/alpha",
        &["pa".to_string()],
        &serde_json::json!({}),
        Some("a1"),
    )
    .unwrap();
    let second = entity_register(
        &conn,
        "Project Alpha",
        "projects/alpha",
        &["pa".to_string(), "alpha".to_string()],
        &serde_json::json!({}),
        Some("a1"),
    )
    .unwrap();
    // #8557: a different agent may not merge aliases into a1's entity.
    let refused = entity_register(
        &conn,
        "Project Alpha",
        "projects/alpha",
        &["beta".to_string()],
        &serde_json::json!({}),
        Some("a2"),
    )
    .expect_err("a non-owner alias merge must be refused");
    assert_eq!(
        refused.to_string(),
        crate::errors::msg::CALLER_DOES_NOT_OWN_OBJECT
    );
    let after = entity_register(
        &conn,
        "Project Alpha",
        "projects/alpha",
        &[],
        &serde_json::json!({}),
        Some("a1"),
    )
    .unwrap();
    assert_eq!(
        after.aliases, second.aliases,
        "refused merge left aliases unchanged"
    );
    assert!(first.created);
    assert!(!second.created, "second call must reuse the entity");
    assert_eq!(first.entity_id, second.entity_id);
    // First call inserted ["Project Alpha", "pa"] at ts1; second
    // call inserted "alpha" at ts2 (ts1 < ts2). Sort is created_at
    // ASC, alias ASC.
    assert_eq!(
        second.aliases,
        vec![
            "Project Alpha".to_string(),
            "pa".to_string(),
            "alpha".to_string()
        ]
    );
}

#[test]
fn entity_register_errors_on_collision_with_non_entity_memory() {
    let conn = test_db();
    let mem = make_memory("Conflict", "projects/alpha", Tier::Long, 5);
    insert(&conn, &mem).unwrap();
    let err = entity_register(
        &conn,
        "Conflict",
        "projects/alpha",
        &[],
        &serde_json::json!({}),
        None,
    )
    .unwrap_err();
    let msg = format!("{err}");
    assert!(
        msg.contains("non-entity memory"),
        "expected collision error, got: {msg}"
    );
}

#[test]
fn entity_register_skips_blank_aliases() {
    let conn = test_db();
    let reg = entity_register(
        &conn,
        "Trim Test",
        "test",
        &[String::new(), "   ".to_string(), "ok".to_string()],
        &serde_json::json!({}),
        None,
    )
    .unwrap();
    // canonical_name "Trim Test" auto-included; "T" (84) < "o" (111).
    assert_eq!(reg.aliases, vec!["Trim Test".to_string(), "ok".to_string()]);
}

#[test]
fn entity_register_preserves_caller_metadata_keys() {
    let conn = test_db();
    let extra = serde_json::json!({"team": "platform", "kind": "ignored"});
    let reg = entity_register(&conn, "Service X", "svc", &[], &extra, None).unwrap();
    let m = get(&conn, &reg.entity_id).unwrap().unwrap();
    assert_eq!(m.metadata["team"], "platform");
    // Caller's `kind` is overwritten — entity records must always
    // carry kind=entity for the resolver to find them.
    assert_eq!(m.metadata["kind"], "entity");
}

#[test]
fn entity_get_by_alias_returns_record_with_full_alias_set() {
    let conn = test_db();
    let reg = entity_register(
        &conn,
        "Project Alpha",
        "projects/alpha",
        &["pa".to_string(), "alpha".to_string()],
        &serde_json::json!({}),
        None,
    )
    .unwrap();
    let got = entity_get_by_alias(&conn, "pa", None).unwrap().unwrap();
    assert_eq!(got.entity_id, reg.entity_id);
    assert_eq!(got.canonical_name, "Project Alpha");
    assert_eq!(got.namespace, "projects/alpha");
    // Same-batch aliases share a created_at; alphabetical
    // tiebreak orders by ASCII codepoint: "Project Alpha" (P=80)
    // < "alpha" (a=97) < "pa" (p=112). canonical_name auto-included.
    assert_eq!(
        got.aliases,
        vec![
            "Project Alpha".to_string(),
            "alpha".to_string(),
            "pa".to_string()
        ]
    );
}

#[test]
fn entity_register_canonical_name_resolves_via_get_by_alias() {
    // Regression test for NHI-P3-T2 (v0.7.0 NHI test playbook):
    // registering an entity with no aliases must still leave it
    // reachable via entity_get_by_alias("<canonical_name>") so the
    // alias-resolution pathway isn't dead-on-arrival when the
    // caller only knows the canonical name.
    let conn = test_db();
    let reg = entity_register(
        &conn,
        "OnlyCanonical",
        "test",
        &[],
        &serde_json::json!({}),
        None,
    )
    .unwrap();
    assert!(reg.created);
    assert_eq!(
        reg.aliases,
        vec!["OnlyCanonical".to_string()],
        "canonical_name must be auto-inserted as an alias"
    );
    let got = entity_get_by_alias(&conn, "OnlyCanonical", Some("test"))
        .unwrap()
        .expect("canonical_name must resolve via entity_get_by_alias");
    assert_eq!(got.entity_id, reg.entity_id);
    assert_eq!(got.canonical_name, "OnlyCanonical");
}

#[test]
fn entity_get_by_alias_returns_none_for_unknown_alias() {
    let conn = test_db();
    let got = entity_get_by_alias(&conn, "missing", None).unwrap();
    assert!(got.is_none());
}

#[test]
fn entity_get_by_alias_filters_by_namespace() {
    let conn = test_db();
    entity_register(
        &conn,
        "Acme",
        "ns_a",
        &["a".to_string()],
        &serde_json::json!({}),
        None,
    )
    .unwrap();
    entity_register(
        &conn,
        "Acme Corp",
        "ns_b",
        &["a".to_string()],
        &serde_json::json!({}),
        None,
    )
    .unwrap();
    let in_a = entity_get_by_alias(&conn, "a", Some("ns_a"))
        .unwrap()
        .unwrap();
    assert_eq!(in_a.namespace, "ns_a");
    assert_eq!(in_a.canonical_name, "Acme");
    let in_b = entity_get_by_alias(&conn, "a", Some("ns_b"))
        .unwrap()
        .unwrap();
    assert_eq!(in_b.namespace, "ns_b");
    assert_eq!(in_b.canonical_name, "Acme Corp");
}

#[test]
fn entity_get_by_alias_without_namespace_picks_most_recent() {
    let conn = test_db();
    // Older entity created first.
    entity_register(
        &conn,
        "Older",
        "ns_old",
        &["dup".to_string()],
        &serde_json::json!({}),
        None,
    )
    .unwrap();
    // Sleep just enough to guarantee a strictly later created_at.
    std::thread::sleep(std::time::Duration::from_millis(5));
    entity_register(
        &conn,
        "Newer",
        "ns_new",
        &["dup".to_string()],
        &serde_json::json!({}),
        None,
    )
    .unwrap();
    let got = entity_get_by_alias(&conn, "dup", None).unwrap().unwrap();
    assert_eq!(got.canonical_name, "Newer");
    assert_eq!(got.namespace, "ns_new");
}

#[test]
fn entity_get_by_alias_ignores_non_entity_memory_with_matching_alias() {
    let conn = test_db();
    // Insert a regular (non-entity) memory and a stray
    // entity_aliases row pointing at it. The resolver must skip
    // it because `kind != 'entity'`.
    let mut mem = make_memory("Decoy", "test", Tier::Long, 5);
    mem.metadata = serde_json::json!({});
    let mid = insert(&conn, &mem).unwrap();
    let now = chrono::Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO entity_aliases (entity_id, alias, created_at) VALUES (?1, ?2, ?3)",
        params![&mid, "decoy", &now],
    )
    .unwrap();
    let got = entity_get_by_alias(&conn, "decoy", None).unwrap();
    assert!(got.is_none(), "non-entity memories must not resolve");
}

#[test]
fn entity_register_idempotent_aliases_are_deduped() {
    let conn = test_db();
    let reg = entity_register(
        &conn,
        "Dedup",
        "test",
        &["x".to_string(), "x".to_string(), "y".to_string()],
        &serde_json::json!({}),
        None,
    )
    .unwrap();
    // INSERT OR IGNORE collapses the duplicate "x"; canonical
    // ("Dedup") auto-inserted as well, so 3 distinct aliases.
    assert_eq!(reg.aliases.len(), 3);
    assert!(reg.aliases.contains(&"Dedup".to_string()));
    assert!(reg.aliases.contains(&"x".to_string()));
    assert!(reg.aliases.contains(&"y".to_string()));
}

// -- Pillar 2 / Stream C — kg_timeline ---------------------------------

#[test]
fn create_link_populates_valid_from_for_new_rows() {
    let conn = test_db();
    let src = make_memory("kg-src", "test", Tier::Long, 5);
    let tgt = make_memory("kg-tgt", "test", Tier::Long, 5);
    insert(&conn, &src).unwrap();
    insert(&conn, &tgt).unwrap();
    create_link(&conn, &src.id, &tgt.id, "related_to").unwrap();
    let valid_from: Option<String> = conn
        .query_row(
            "SELECT valid_from FROM memory_links WHERE source_id = ?1",
            params![&src.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        valid_from.is_some(),
        "create_link must populate valid_from so kg_timeline can see new links"
    );
}

// v0.7 H2 — schema v23: `attest_level` column present + populated.
#[test]
fn schema_v23_memory_links_has_attest_level_column() {
    let conn = test_db();
    assert!(
        column_exists(&conn, "memory_links", "attest_level"),
        "v23 must add attest_level column to memory_links"
    );
}

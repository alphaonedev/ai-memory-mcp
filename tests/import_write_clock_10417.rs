// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10417 — SQLite full-envelope import (`portability::import`) refuses
//! unparseable, over-64B, or out-of-range write clocks on all four raw-insert
//! lanes (`archived_memories`, `memory_links`, `archived_memory_links`,
//! `namespace_meta`) via `models::write_clock::WriteClock::from_caller` while
//! keeping the stored bytes of parseable legacy-form clocks verbatim.

#![allow(clippy::missing_panics_doc)]

use std::collections::BTreeMap;

use ai_memory::models::{Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::portability::dto::{ArchivedMemoryDto, ArchivedMemoryLinkDto, NamespaceMetaDto};
use ai_memory::portability::emit::{ExportEnvelope, SPEC_VERSION_V2};
use ai_memory::portability::import::{ImportOptions, import_full_envelope};
use rusqlite::Connection;

#[path = "common/key_dir_sandbox.rs"]
mod key_dir_sandbox;

const TEST_CALLER_10417: &str = "ai:import-clock-10417";
const TEST_NS_10417: &str = "import-clock-10417";
const FIXTURE_ROOT_10417: &str = ".local-runs/issue-10417-import-write-clock";
const VALID_STAMP_10417: &str = "2026-07-20T00:00:00+00:00";
/// 65 bytes — one byte over `WriteClock`'s 64-byte ceiling (valid RFC3339 to
/// `chrono`, so `validate_memory` lets it through; `WriteClock` refuses it).
const CAP_PLUS_ONE_10417: &str =
    "2031-04-02T11:30:00.00000000000000000000000000000000000000000000Z";
/// Valid RFC3339 to `chrono`, but converts to UTC year 10000 (outside 0..=9999).
const YEAR_OUT_OF_RANGE_10417: &str = "9999-12-31T23:59:59-01:00";
const GARBAGE_CLOCK_10417: &str = "not-a-time";

fn open_fresh_db(tag: &str) -> (tempfile::TempDir, Connection) {
    let _ = key_dir_sandbox::pin();
    let root = std::env::current_dir()
        .expect("cwd")
        .join(FIXTURE_ROOT_10417);
    std::fs::create_dir_all(&root).expect("create fixture root");
    let dir = tempfile::Builder::new()
        .prefix(tag)
        .tempdir_in(&root)
        .expect("tempdir under .local-runs");
    let db_path = dir.path().join("import-10417.db");
    let conn = ai_memory::db::open(&db_path).expect("open sqlite db");
    (dir, conn)
}

fn import_opts() -> ImportOptions {
    ImportOptions {
        trust_source: true,
        caller_agent_id: TEST_CALLER_10417.into(),
        ..ImportOptions::default()
    }
}

fn empty_envelope() -> ExportEnvelope {
    ExportEnvelope {
        spec_version: SPEC_VERSION_V2.to_string(),
        db_schema_version: 0,
        source: "issue-10417-test".into(),
        exported_at: VALID_STAMP_10417.into(),
        memories: Vec::new(),
        links: Vec::new(),
        signed_events: Vec::new(),
        memory_revisions: Vec::new(),
        forget_tombstones: Vec::new(),
        agent_lineage: Vec::new(),
        model_attestations: Vec::new(),
        governance_rules: Vec::new(),
        trust_anchors: Vec::new(),
        archived_memories: Vec::new(),
        namespace_meta: Vec::new(),
        archived_memory_links: Vec::new(),
        memory_atom_columns: Vec::new(),
        portability_complete: false,
        conformance_level: "L1".into(),
        conformance_by_class: BTreeMap::new(),
        count: 0,
    }
}

fn sample_memory(id: &str) -> Memory {
    Memory {
        id: id.into(),
        tier: Tier::Long,
        namespace: TEST_NS_10417.into(),
        title: format!("row {id}"),
        content: format!("content for {id}"),
        source: "import".into(),
        priority: 5,
        confidence: 1.0,
        created_at: VALID_STAMP_10417.into(),
        updated_at: VALID_STAMP_10417.into(),
        memory_kind: MemoryKind::Observation,
        metadata: serde_json::json!({ "agent_id": TEST_CALLER_10417 }),
        version: 1,
        ..Memory::default()
    }
}

fn sample_archived_dto(mem: Memory, archived_at: &str) -> ArchivedMemoryDto {
    ArchivedMemoryDto {
        memory: mem,
        archived_at: archived_at.into(),
        archive_reason: "ttl_expired".into(),
        original_tier: None,
        original_expires_at: None,
        embedding: None,
        embedding_dim: None,
        embedding_space: None,
        atomised_into: None,
        atom_of: None,
        mentioned_entity_id: None,
        kind_provenance: None,
    }
}

fn table_count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .expect("count rows")
}

#[test]
fn archived_memories_refuses_write_clock_violations_10417() {
    type CaseMutator = fn(&mut ArchivedMemoryDto);
    let cases: [(&str, CaseMutator, &str); 5] = [
        (
            "arch-created-cap-10417",
            |dto| dto.memory.created_at = CAP_PLUS_ONE_10417.into(),
            "created_at is 65 bytes, over the 64-byte ceiling of an RFC 3339 timestamp",
        ),
        (
            "arch-updated-year-10417",
            |dto| dto.memory.updated_at = YEAR_OUT_OF_RANGE_10417.into(),
            "outside the years 0000 to 9999 an RFC 3339 timestamp can name",
        ),
        (
            "arch-last-accessed-cap-10417",
            |dto| dto.memory.last_accessed_at = Some(CAP_PLUS_ONE_10417.into()),
            "last_accessed_at is 65 bytes, over the 64-byte ceiling of an RFC 3339 timestamp",
        ),
        (
            "arch-decayed-garbage-10417",
            |dto| dto.memory.confidence_decayed_at = Some(GARBAGE_CLOCK_10417.into()),
            "invalid rfc3339 timestamp not-a-time",
        ),
        (
            "arch-archived-at-garbage-10417",
            |dto| dto.archived_at = GARBAGE_CLOCK_10417.into(),
            "invalid rfc3339 timestamp not-a-time",
        ),
    ];

    for (id, mutate, expected_reason) in cases {
        let (_dir, conn) = open_fresh_db("arch-");
        let mut dto = sample_archived_dto(sample_memory(id), VALID_STAMP_10417);
        mutate(&mut dto);
        let mut env = empty_envelope();
        env.archived_memories.push(dto);

        let err = import_full_envelope(&conn, &env, &import_opts())
            .expect_err(&format!("#10417 archived_memories case `{id}` must refuse"));
        let msg = format!("{err:#}");
        assert!(
            msg.contains(id) && msg.contains(expected_reason),
            "#10417 archived_memories `{id}` refusal must name row and WriteClock reason; got: {msg}"
        );
        assert_eq!(
            table_count(&conn, "archived_memories"),
            0,
            "#10417 refused archived_memories row `{id}` must not land"
        );
    }
}

#[test]
fn memory_links_refuses_malformed_and_overlong_created_at_10417() {
    let cases: [(&str, &str, &str); 4] = [
        (
            "garbage",
            GARBAGE_CLOCK_10417,
            "invalid rfc3339 timestamp not-a-time",
        ),
        (
            "over-64b",
            CAP_PLUS_ONE_10417,
            "created_at is 65 bytes, over the 64-byte ceiling of an RFC 3339 timestamp",
        ),
        (
            "year-10000",
            YEAR_OUT_OF_RANGE_10417,
            "outside the years 0000 to 9999 an RFC 3339 timestamp can name",
        ),
        ("empty", "", "the link carries no created_at"),
    ];

    for (label, created_at, expected_reason) in cases {
        let (_dir, conn) = open_fresh_db("link-");
        let src = format!("10417a00-0000-4000-8000-{label:0<12}");
        let dst = format!("10417b00-0000-4000-8000-{label:0<12}");
        let mut env = empty_envelope();
        env.memories.push(sample_memory(&src));
        env.memories.push(sample_memory(&dst));
        env.links.push(MemoryLink {
            source_id: src.clone(),
            target_id: dst.clone(),
            relation: MemoryLinkRelation::RelatedTo,
            created_at: created_at.into(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        });

        let err = import_full_envelope(&conn, &env, &import_opts())
            .expect_err(&format!("#10417 memory_links case `{label}` must refuse"));
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&src) && msg.contains(&dst) && msg.contains(expected_reason),
            "#10417 memory_links `{label}` refusal must name link and reason; got: {msg}"
        );
        assert_eq!(
            table_count(&conn, "memory_links"),
            0,
            "#10417 refused memory_links row `{label}` must not land"
        );
    }
}

#[test]
fn archived_memory_links_refuses_malformed_and_overlong_clocks_10417() {
    let cases: [(&str, &str, &str, &str); 4] = [
        (
            "created-garbage",
            GARBAGE_CLOCK_10417,
            VALID_STAMP_10417,
            "invalid rfc3339 timestamp not-a-time",
        ),
        (
            "created-over-64b",
            CAP_PLUS_ONE_10417,
            VALID_STAMP_10417,
            "created_at is 65 bytes, over the 64-byte ceiling of an RFC 3339 timestamp",
        ),
        (
            "created-empty",
            "",
            VALID_STAMP_10417,
            "the link carries no created_at",
        ),
        (
            "archived-at-garbage",
            VALID_STAMP_10417,
            GARBAGE_CLOCK_10417,
            "invalid rfc3339 timestamp not-a-time",
        ),
    ];

    for (label, created_at, archived_at, expected_reason) in cases {
        let (_dir, conn) = open_fresh_db("archlink-");
        let src = format!("arch-src-{label}");
        let dst = format!("arch-dst-{label}");
        let mut env = empty_envelope();
        env.archived_memory_links.push(ArchivedMemoryLinkDto {
            source_id: src.clone(),
            target_id: dst.clone(),
            relation: "related_to".into(),
            created_at: created_at.into(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            archived_at: archived_at.into(),
            source_cid: None,
            target_cid: None,
        });

        let err = import_full_envelope(&conn, &env, &import_opts()).expect_err(&format!(
            "#10417 archived_memory_links case `{label}` must refuse"
        ));
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&src) && msg.contains(&dst) && msg.contains(expected_reason),
            "#10417 archived_memory_links `{label}` refusal must name link and reason; got: {msg}"
        );
        assert_eq!(
            table_count(&conn, "archived_memory_links"),
            0,
            "#10417 refused archived_memory_links row `{label}` must not land"
        );
    }
}

#[test]
fn namespace_meta_refuses_malformed_and_overlong_updated_at_10417() {
    let cases: [(&str, &str, &str); 4] = [
        (
            "ns-garbage-10417",
            GARBAGE_CLOCK_10417,
            "invalid rfc3339 timestamp not-a-time",
        ),
        (
            "ns-empty-10417",
            "",
            "invalid rfc3339 timestamp : premature end of input",
        ),
        (
            "ns-cap-10417",
            CAP_PLUS_ONE_10417,
            "updated_at is 65 bytes, over the 64-byte ceiling of an RFC 3339 timestamp",
        ),
        (
            "ns-year-10417",
            YEAR_OUT_OF_RANGE_10417,
            "outside the years 0000 to 9999 an RFC 3339 timestamp can name",
        ),
    ];

    for (ns, updated_at, expected_reason) in cases {
        let (_dir, conn) = open_fresh_db("nsmeta-");
        let mut env = empty_envelope();
        env.namespace_meta.push(NamespaceMetaDto {
            namespace: ns.into(),
            standard_id: Some("std-10417".into()),
            parent_namespace: None,
            updated_at: updated_at.into(),
        });

        let err = import_full_envelope(&conn, &env, &import_opts())
            .expect_err(&format!("#10417 namespace_meta case `{ns}` must refuse"));
        let msg = format!("{err:#}");
        assert!(
            msg.contains(ns) && msg.contains(expected_reason),
            "#10417 namespace_meta `{ns}` refusal must name namespace and WriteClock reason; got: {msg}"
        );
        assert_eq!(
            table_count(&conn, "namespace_meta"),
            0,
            "#10417 refused namespace_meta row `{ns}` must not land"
        );
    }
}

#[test]
fn legacy_parseable_clocks_keep_exact_bytes_across_all_four_lanes_10417() {
    let (_dir, conn) = open_fresh_db("legacy-bytes-");

    let legacy_created = "2026-07-01T13:30:00+02:00";
    let legacy_updated = "2026-07-02T11:30:00Z";
    let legacy_accessed = "2026-07-03T06:30:00.123-05:00";
    let legacy_archived = "2026-07-04T09:15:00Z";
    let legacy_link_clock = "2026-07-05T14:00:00+03:00";
    let legacy_ns_clock = "2026-07-06T08:45:00Z";

    let live_src = "10417000-0000-4000-8000-000000000001";
    let live_dst = "10417000-0000-4000-8000-000000000002";
    let arch_id = "10417000-0000-4000-8000-000000000003";

    let mut arch_mem = sample_memory(arch_id);
    arch_mem.created_at = legacy_created.into();
    arch_mem.updated_at = legacy_updated.into();
    arch_mem.last_accessed_at = Some(legacy_accessed.into());

    let mut env = empty_envelope();
    env.memories.push(sample_memory(live_src));
    env.memories.push(sample_memory(live_dst));
    env.links.push(MemoryLink {
        source_id: live_src.into(),
        target_id: live_dst.into(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: legacy_link_clock.into(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        source_cid: None,
        target_cid: None,
    });
    env.archived_memories
        .push(sample_archived_dto(arch_mem, legacy_archived));
    env.archived_memory_links.push(ArchivedMemoryLinkDto {
        source_id: "arch-src-legacy".into(),
        target_id: "arch-dst-legacy".into(),
        relation: "related_to".into(),
        created_at: legacy_link_clock.into(),
        valid_from: None,
        valid_until: None,
        observed_by: None,
        signature: None,
        attest_level: None,
        archived_at: legacy_archived.into(),
        source_cid: None,
        target_cid: None,
    });
    env.namespace_meta.push(NamespaceMetaDto {
        namespace: TEST_NS_10417.into(),
        standard_id: Some("std-legacy-10417".into()),
        parent_namespace: None,
        updated_at: legacy_ns_clock.into(),
    });

    let first = import_full_envelope(&conn, &env, &import_opts()).expect("first import");
    assert_eq!(first.archived_memories, 1);
    assert_eq!(first.links, 1);
    assert_eq!(first.archived_memory_links, 1);
    assert_eq!(first.namespace_meta, 1);

    let (got_created, got_updated, got_accessed, got_archived): (
        String,
        String,
        Option<String>,
        String,
    ) = conn
        .query_row(
            "SELECT created_at, updated_at, last_accessed_at, archived_at \
             FROM archived_memories WHERE id = ?1",
            [arch_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .expect("read archived_memories clocks");
    assert_eq!(got_created, legacy_created);
    assert_eq!(got_updated, legacy_updated);
    assert_eq!(got_accessed.as_deref(), Some(legacy_accessed));
    assert_eq!(got_archived, legacy_archived);

    let got_link_clock: String = conn
        .query_row(
            "SELECT created_at FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
            [live_src, live_dst],
            |r| r.get(0),
        )
        .expect("read memory_links clock");
    assert_eq!(got_link_clock, legacy_link_clock);

    let (got_arch_link_created, got_arch_link_archived): (String, String) = conn
        .query_row(
            "SELECT created_at, archived_at FROM archived_memory_links \
             WHERE source_id = 'arch-src-legacy' AND target_id = 'arch-dst-legacy'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read archived_memory_links clocks");
    assert_eq!(got_arch_link_created, legacy_link_clock);
    assert_eq!(got_arch_link_archived, legacy_archived);

    let got_ns_clock: String = conn
        .query_row(
            "SELECT updated_at FROM namespace_meta WHERE namespace = ?1",
            [TEST_NS_10417],
            |r| r.get(0),
        )
        .expect("read namespace_meta clock");
    assert_eq!(got_ns_clock, legacy_ns_clock);

    // Byte-exact preservation keeps idempotent re-import divergence-free.
    let second = import_full_envelope(&conn, &env, &import_opts()).expect("re-import");
    assert_eq!(second.archived_memories_skipped_divergent, 0);
    assert_eq!(second.archived_memory_links_skipped_divergent, 0);
    assert_eq!(second.namespace_meta_skipped_divergent, 0);
    assert_eq!(second.links_conflict_kept, 0);
}

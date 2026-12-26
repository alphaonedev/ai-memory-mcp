// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #2571 — neither export mode carried `archived_memories` or
//! `namespace_meta` (nor the v70 `archived_memory_links` archive-link
//! snapshot), so an `export --full` -> `import` round-trip silently
//! dropped archived rows and every namespace's governance binding.
//!
//! 5-agent adversarial vote `17aa4567` (UNANIMOUS on structure): extend the
//! EXISTING v2 `ExportEnvelope` with three additive optional arrays
//! (`spec_version` stays `"2"`) — the v1 spec (`docs/spec/v1.md` §6.1
//! `namespaces[]` / §6.4 `archived[]`) already froze these classes' shapes,
//! and PORTABILITY-V2.md §V2-4 claims "all v1 members are retained"; the
//! `ExportEnvelope` struct simply never implemented that promise until now
//! (a conformance bug, not a design gap). Mechanically identical to the
//! pattern #2006 already used 7x for the signed-record arrays.
//!
//! These tests drive the REAL end-to-end path — `emit::build_full_envelope`
//! on a seeded source DB, `import::import_full_envelope` into a fresh
//! destination — not a hand-built envelope, so the export confidentiality
//! screen (issue #2571's security corollary: `list_archive`/`restore` are
//! admin-authorization-gated only with ZERO content screening, but
//! `export --full` has no such gate) and the import dual-residency guard
//! are both exercised, not merely the wire-shape.
//!
//! Scope note: the v2 envelope (`export --full` / `import_full_envelope`) is
//! STRUCTURALLY sqlite-only today — `export --full` already refuses a
//! postgres-backed store (the pre-existing #2444/#2490 `backup`-style
//! refusal), and `import_full_envelope` takes `conn: &rusqlite::Connection`
//! with no postgres call site anywhere in the codebase (confirmed by
//! survey before implementing). There is therefore no live-postgres leg for
//! THIS fix to exercise — the v2 envelope has never had one, on either side
//! of this change.

// consolidated: promoted inner attribute to parent module

#[allow(unused_imports)]
use crate::common;
//
#[allow(unused_imports)]
use crate::key_dir_sandbox;
#[allow(unused_imports)]
use common::tmp_retain;

use std::path::PathBuf;

use ai_memory::models::{Memory, MemoryKind, Tier};
use ai_memory::portability::emit;
use ai_memory::portability::import::{ImportOptions, import_full_envelope};
use common::MultiEnvVarGuard;
use rusqlite::Connection;

fn scratch_root(tag: &str) -> PathBuf {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("issue-2571-export-completeness")
        .join(tag);
    std::fs::create_dir_all(&root).ok();
    root
}

fn fresh_db(tag: &str) -> (PathBuf, Connection) {
    let dir = tempfile::Builder::new()
        .prefix(tag)
        .tempdir_in(scratch_root(tag))
        .expect("tempdir under .local-runs");
    let path = dir.path().join("db.sqlite");
    let conn = ai_memory::db::open(&path).expect("init db");
    tmp_retain::retain(dir); // keep the file alive for the test's connection
    (path, conn)
}

/// The plaintext-store tests hold `ENV_LOCK` with at-rest encryption REMOVED,
/// so the F2 test's `AI_MEMORY_ENCRYPT_AT_REST=1` cannot leak into their
/// fixtures while they run in parallel with it (#10032: a leaked seal now
/// refuses the export instead of round-tripping as plaintext).
fn plaintext_store_env() -> MultiEnvVarGuard {
    MultiEnvVarGuard::apply(&[("AI_MEMORY_ENCRYPT_AT_REST", None)])
}

fn opts() -> ImportOptions {
    ImportOptions {
        caller_agent_id: "ai:importer".into(),
        ..ImportOptions::default()
    }
}

fn mem(id: &str, title: &str, ns: &str, content: &str) -> Memory {
    let now = "2026-08-11T00:00:00Z".to_string();
    Memory {
        id: id.into(),
        tier: Tier::Mid,
        namespace: ns.into(),
        title: title.into(),
        content: content.into(),
        priority: 5,
        confidence: 1.0,
        source: "system".into(),
        created_at: now.clone(),
        updated_at: now,
        memory_kind: MemoryKind::Observation,
        metadata: serde_json::json!({ "agent_id": "ai:author" }),
        ..Memory::default()
    }
}

/// #2571 — the CORE regression: a corpus with an archived memory AND a
/// namespace governance standard round-trips losslessly through
/// `export --full` -> `import` (the exact defect reproduction from the
/// issue body, driven through the production code paths).
#[test]
fn archived_memories_and_namespace_meta_survive_export_full_round_trip() {
    let _env = plaintext_store_env();
    let (_src_path, src) = fresh_db("src-corpus");

    // Seed a live memory, then archive it (a GENUINE archival, distinct
    // from #2570's `in_place_edit` live-snapshot exception) so it lands in
    // `archived_memories`.
    ai_memory::storage::insert(
        &src,
        &mem(
            "m-archived-1",
            "archived title",
            "team/eng",
            "archived content",
        ),
    )
    .expect("seed live memory");
    ai_memory::storage::archive_memory(&src, "m-archived-1", Some("manual"))
        .expect("archive memory");

    // Seed a namespace governance binding — `standard_id` must reference an
    // existing memory (`set_namespace_standard` validates it).
    ai_memory::storage::insert(&src, &mem("std-mem-1", "standard", "team/eng", "policy"))
        .expect("seed standard-carrying memory");
    ai_memory::storage::set_namespace_standard(&src, "team/eng", "std-mem-1", None)
        .expect("seed namespace standard");

    // Build the REAL v2 envelope from the source.
    let env = emit::build_full_envelope(&src, "issue-2571-test", "2026-08-11T00:00:00Z")
        .expect("build full v2 envelope");
    assert_eq!(
        env.archived_memories.len(),
        1,
        "the archived row must be exported"
    );
    assert_eq!(
        env.namespace_meta.len(),
        1,
        "the namespace governance binding must be exported"
    );
    assert_eq!(env.archived_memories[0].memory.id, "m-archived-1");
    assert_eq!(env.archived_memories[0].archive_reason, "manual");
    assert_eq!(env.namespace_meta[0].namespace, "team/eng");
    assert_eq!(
        env.namespace_meta[0].standard_id.as_deref(),
        Some("std-mem-1")
    );
    // The new classes must be visible in the honesty machinery too.
    assert_eq!(
        env.conformance_by_class
            .get("archived_memories")
            .map(String::as_str),
        Some("L1")
    );
    assert_eq!(
        env.conformance_by_class
            .get("namespace_meta")
            .map(String::as_str),
        Some("L1")
    );

    // Import into a FRESH destination.
    let (_dst_path, dst) = fresh_db("dst-corpus");
    let report = import_full_envelope(&dst, &env, &opts()).expect("import full v2 envelope");
    assert_eq!(
        report.archived_memories, 1,
        "the archived row must be imported"
    );
    assert_eq!(
        report.namespace_meta, 1,
        "the namespace binding must be imported"
    );
    assert_eq!(report.archived_memories_skipped_dual_residency, 0);

    // The archived row must be present at the destination, NOT live.
    assert!(
        ai_memory::storage::get(&dst, "m-archived-1")
            .expect("probe live")
            .is_none(),
        "an archived-only row must NOT be admitted live"
    );
    let dst_archived =
        ai_memory::portability::read::read_all_archived_memories(&dst).expect("read dst archived");
    assert_eq!(dst_archived.len(), 1);
    assert_eq!(dst_archived[0].memory.id, "m-archived-1");
    assert_eq!(dst_archived[0].memory.title, "archived title");
    assert_eq!(dst_archived[0].memory.content, "archived content");
    assert_eq!(dst_archived[0].archive_reason, "manual");

    // The namespace governance binding must be present at the destination.
    let dst_ns = ai_memory::portability::read::read_all_namespace_meta(&dst)
        .expect("read dst namespace_meta");
    assert_eq!(dst_ns.len(), 1);
    assert_eq!(dst_ns[0].namespace, "team/eng");
    assert_eq!(dst_ns[0].standard_id.as_deref(), Some("std-mem-1"));
}

/// #2571 — the v70 (#1771) archive-link snapshot: a memory's links,
/// preserved at the moment it was archived, must also survive the
/// export/import round-trip so a destination `archive restore` can
/// re-attach them.
#[test]
fn archived_memory_links_survive_export_full_round_trip() {
    let _env = plaintext_store_env();
    let (_src_path, src) = fresh_db("src-links");

    ai_memory::storage::insert(&src, &mem("m-a", "a", "ns", "content a")).expect("seed a");
    ai_memory::storage::insert(&src, &mem("m-b", "b", "ns", "content b")).expect("seed b");
    ai_memory::storage::create_link(&src, "m-a", "m-b", "related_to").expect("link a->b");
    ai_memory::storage::archive_memory(&src, "m-a", Some("manual")).expect("archive a");

    let env = emit::build_full_envelope(&src, "issue-2571-links-test", "2026-08-11T00:00:00Z")
        .expect("build full v2 envelope");
    assert_eq!(
        env.archived_memory_links.len(),
        1,
        "the archive-link snapshot must be exported"
    );
    assert_eq!(env.archived_memory_links[0].source_id, "m-a");
    assert_eq!(env.archived_memory_links[0].target_id, "m-b");

    let (_dst_path, dst) = fresh_db("dst-links");
    let report = import_full_envelope(&dst, &env, &opts()).expect("import full v2 envelope");
    assert_eq!(
        report.archived_memory_links, 1,
        "the archive-link snapshot must be imported"
    );
    let dst_links = ai_memory::portability::read::read_all_archived_memory_links(&dst)
        .expect("read dst archived links");
    assert_eq!(dst_links.len(), 1);
    assert_eq!(dst_links[0].source_id, "m-a");
    assert_eq!(dst_links[0].target_id, "m-b");
}

/// #2571 back-compat (T4 crossroads back-compat requirement, per the
/// 5-agent vote): an OLD v2 envelope produced by a pre-#2571 binary — with
/// no `archived_memories` / `namespace_meta` / `archived_memory_links` keys
/// at all — must still import cleanly on the FIXED binary via serde
/// defaults, never a parse refusal.
#[test]
fn pre_2571_envelope_missing_the_new_arrays_still_imports() {
    let _env = plaintext_store_env();
    let old_shape_json = serde_json::json!({
        "spec_version": "2",
        "db_schema_version": 0,
        "source": "pre-2571-producer",
        "exported_at": "2026-01-01T00:00:00Z",
        "memories": [],
        "links": [],
        "portability_complete": false,
        "conformance_level": "L1",
        "conformance_by_class": {},
        "count": 0
    })
    .to_string();
    let env: emit::ExportEnvelope =
        serde_json::from_str(&old_shape_json).expect("an old-shape v2 envelope must still parse");
    assert!(env.archived_memories.is_empty());
    assert_eq!(
        env.namespace_meta,
        [] as [ai_memory::portability::dto::NamespaceMetaDto; 0]
    );
    assert_eq!(
        env.archived_memory_links,
        [] as [ai_memory::portability::dto::ArchivedMemoryLinkDto; 0]
    );

    let (_dst_path, dst) = fresh_db("dst-oldshape");
    let report = import_full_envelope(&dst, &env, &opts()).expect("old-shape envelope imports");
    assert_eq!(report.archived_memories, 0);
    assert_eq!(report.namespace_meta, 0);
    assert_eq!(report.archived_memory_links, 0);
}

/// #2571 / #2570-adjacent — an archived row must NEVER be admitted when the
/// SAME id is currently LIVE at the destination under a GENUINE archive
/// reason (would create illegal dual residency: the id in both `memories`
/// and `archived_memories` for a reason other than the #2570
/// `in_place_edit` exception).
#[test]
fn archived_memory_import_refuses_dual_residency_for_genuine_archival() {
    let _env = plaintext_store_env();
    let (_src_path, src) = fresh_db("src-dual");
    ai_memory::storage::insert(&src, &mem("m-dual", "t", "ns", "c")).expect("seed live");
    ai_memory::storage::archive_memory(&src, "m-dual", Some("manual")).expect("archive");
    let mut env = emit::build_full_envelope(&src, "issue-2571-dual-test", "2026-08-11T00:00:00Z")
        .expect("build envelope");
    // #10830 (`S3-P1-2`): `src` and `dst` are independent stores that each ran
    // `storage::insert`; clear `src`'s unrelated audit spine so this test
    // exercises dual-residency refusal rather than the #2209 audit fork gate.
    env.signed_events.clear();
    assert_eq!(env.archived_memories.len(), 1);

    // The DESTINATION already has the SAME id LIVE (unrelated to the
    // source's archive event) — admitting the archived row would create
    // dual residency.
    let (_dst_path, dst) = fresh_db("dst-dual");
    ai_memory::storage::insert(&dst, &mem("m-dual", "t", "ns", "c")).expect("seed dest live");

    let report = import_full_envelope(&dst, &env, &opts()).expect("import");
    assert_eq!(
        report.archived_memories, 0,
        "the archived row must be skipped, not admitted"
    );
    assert_eq!(report.archived_memories_skipped_dual_residency, 1);
    assert!(
        ai_memory::storage::get(&dst, "m-dual")
            .expect("probe live")
            .is_some(),
        "the destination's own live row must be untouched"
    );
    let dst_archived =
        ai_memory::portability::read::read_all_archived_memories(&dst).expect("read dst archived");
    assert!(
        dst_archived.is_empty(),
        "no archived row should have been admitted"
    );
}

/// #2571 Fable review F2 (BLOCKING, 2026-08-11) — an imported archived row
/// must be SEALED at rest exactly like every other write path, on an
/// encryption-enabled destination.
///
/// #10032 (3-agent vote 71472661 V3-STD4-SCOPE C-3) supersedes the
/// export half of this test: the v2 envelope has no field for the at-rest
/// envelope, so `build_full_envelope` of a store with a SEALED archived row
/// now REFUSES with `SEALED_EXPORT_REFUSED` (it no longer decrypts the row
/// into the bundle). The import half is kept on a plaintext archived row:
/// the bug was on IMPORT: the archived-row
/// insert bound that decrypted plaintext straight into `content` with no
/// `encrypted_envelope`, so an encryption-enabled destination stored the
/// imported archive PLAINTEXT at rest — failing parity with BOTH native
/// archiving (`archive_memory_no_tx` copies `encrypted_envelope` verbatim)
/// and live-memory import (`insert_imported` -> `insert_inner` reseals
/// through `seal_content_for_upsert`). Fixed by resealing the archived
/// row's content through `crate::encryption::seal_content` before the raw
/// insert, mirroring the live-import reseal.
#[test]
fn archived_memory_import_seals_content_at_rest_when_encryption_enabled_2571_f2() {
    const PLAINTEXT: &str = "TOP SECRET plaintext content — must never land at rest";

    // #8170 — the key dir is 0700 whatever the host umask (under umask 002
    // `create_dir_all` alone yields 0775, which the #3198 guard refuses).
    let key_dir = scratch_root("f2-keys");
    key_dir_sandbox::mkdir_0700(&key_dir);
    let key_dir_str = key_dir.to_string_lossy().into_owned();
    // Batch guard (not two single-key guards — see MultiEnvVarGuard's own
    // doc comment on the self-deadlock hazard) — serialized via ENV_LOCK
    // for the whole test, restored on drop.
    let _env_guard = MultiEnvVarGuard::apply(&[
        ("AI_MEMORY_ENCRYPT_AT_REST", Some("1")),
        ("AI_MEMORY_KEY_DIR", Some(key_dir_str.as_str())),
    ]);

    let (_src_path, src) = fresh_db("src-seal");
    let now = "2026-08-11T00:00:00Z".to_string();
    let seeded = Memory {
        id: "m-sealed".into(),
        tier: Tier::Mid,
        namespace: "ns".into(),
        title: "sealed title".into(),
        content: PLAINTEXT.into(),
        priority: 5,
        confidence: 1.0,
        source: "system".into(),
        created_at: now.clone(),
        updated_at: now,
        memory_kind: MemoryKind::Observation,
        metadata: serde_json::json!({ "agent_id": "ai:sealer" }),
        ..Memory::default()
    };
    ai_memory::storage::insert(&src, &seeded).expect("seed + seal live memory");
    ai_memory::storage::archive_memory(&src, "m-sealed", Some("manual")).expect("archive");

    // Sanity: the SOURCE archive already carries the sealed envelope
    // (native archive copies `encrypted_envelope` verbatim) — proves the
    // fixture actually exercises the sealed path before testing import.
    let (src_content, src_envelope): (String, Option<Vec<u8>>) = src
        .query_row(
            "SELECT content, encrypted_envelope FROM archived_memories WHERE id = ?1",
            ["m-sealed"],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read source archived row");
    assert!(
        src_envelope.is_some(),
        "fixture setup: the source archived row must already be sealed"
    );
    assert_ne!(
        src_content, PLAINTEXT,
        "fixture setup: the source content column must not hold plaintext when sealed"
    );

    // #10032: the sealed archived row refuses the export, exactly, and the
    // refusal carries no plaintext.
    let err = emit::build_full_envelope(&src, "issue-2571-f2-test", "2026-08-11T00:00:00Z")
        .expect_err("a sealed archived row must refuse the v2 export (#10032)");
    let msg = format!("{err:#}");
    assert!(
        msg.contains(
            "SEALED_EXPORT_REFUSED: 1 row(s) of archived_memories are sealed at rest \
             (first id m-sealed)"
        ),
        "not the sealed-export refusal: {msg}"
    );
    assert!(
        !msg.contains(PLAINTEXT),
        "the refusal carried the plaintext"
    );

    // The import half (F2) on a PLAINTEXT archived row: the source row is
    // rewritten unsealed, so the export carries it and the import must seal
    // it on the encryption-enabled destination.
    let changed = src
        .execute(
            "UPDATE archived_memories SET content = ?1, encrypted_envelope = NULL WHERE id = ?2",
            rusqlite::params![PLAINTEXT, "m-sealed"],
        )
        .expect("unseal the source archived row");
    assert_eq!(changed, 1, "one archived row unsealed");
    let env = emit::build_full_envelope(&src, "issue-2571-f2-test", "2026-08-11T00:00:00Z")
        .expect("build full v2 envelope");
    assert_eq!(
        env.archived_memories[0].memory.content, PLAINTEXT,
        "a plaintext archived row is carried as written"
    );

    let (_dst_path, dst) = fresh_db("dst-seal");
    let report = import_full_envelope(&dst, &env, &opts()).expect("import full v2 envelope");
    assert_eq!(report.archived_memories, 1);

    let (dst_content, dst_envelope): (String, Option<Vec<u8>>) = dst
        .query_row(
            "SELECT content, encrypted_envelope FROM archived_memories WHERE id = ?1",
            ["m-sealed"],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read destination archived row");
    assert!(
        dst_envelope.is_some(),
        "F2: the imported archived row must be SEALED at rest (encrypted_envelope \
         populated), matching native archiving and live-memory import"
    );
    assert_ne!(
        dst_content, PLAINTEXT,
        "F2: the imported archived row's content column must NOT hold plaintext when \
         the destination has at-rest encryption enabled"
    );
}

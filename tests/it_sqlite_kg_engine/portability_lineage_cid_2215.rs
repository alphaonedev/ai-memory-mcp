// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #2215 — the Portability-v2 import must repopulate the schema-v75
//! lineage-DAG cid mirror (`memory_links.source_cid` / `.target_cid`).
//!
//! Landed via PR #2205, the v2 importer's raw `INSERT INTO memory_links`
//! carried nine columns but NOT the `source_cid`/`target_cid` mirror, and the
//! wire model `MemoryLink` did not carry them either — so EVERY imported edge
//! lost its tombstone-resilient node identity (a #2006 residual fidelity gap).
//!
//! This suite pins BOTH sides of the round-trip:
//!   * the EXPORTER twin fix — `MemoryLink` + `storage::export_links` now carry
//!     the cids, so the v2 envelope round-trips them (the `round_trip_*` test
//!     FAILS pre-fix on BOTH the parsed-envelope AND the imported-row assertions);
//!   * the IMPORTER fix — prefer the bundle's cid, else BACKFILL from the staged
//!     endpoint's re-derived `memories.cid`, else leave NULL (degrade, do not
//!     invent — the pre-v75 legacy state), gated on `lineage_dag_enabled()` for
//!     byte-parity with the native `create_link_signed` write path.
//!
//! ## Concurrency
//! `lineage_dag` is a process-wide `AtomicBool`, so the tests serialize on a
//! file-local `Mutex` and set the flag they need under the guard (mirrors
//! `tests/lineage_dag_g13.rs`).

// consolidated: promoted inner attribute to parent module

use std::path::Path;
use std::sync::Mutex;

use ai_memory::db;
use ai_memory::models::{Memory, Tier};
use ai_memory::portability::{emit, import};
use rusqlite::{Connection, params};

/// Serializes the tests so one test's flag write cannot race another's
/// expectation (the lineage flag is a process-wide atomic).
static FLAG_LOCK: Mutex<()> = Mutex::new(());

fn flag_guard() -> std::sync::MutexGuard<'static, ()> {
    FLAG_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn open_mem_db() -> Connection {
    db::open(Path::new(":memory:")).expect("open in-memory db")
}

/// A memory with an EXPLICIT `created_at` so the `derived_from` acyclicity
/// guard (COND 4: reject a target NEWER than its source) is deterministic.
/// `Tier::Long` (permanent, no `expires_at`) keeps the rows inside
/// `export_links`' non-expired JOIN regardless of wall-clock at test time.
fn make_mem(id: &str, title: &str, created_at: &str) -> Memory {
    Memory {
        id: id.to_string(),
        title: title.to_string(),
        content: format!("durable content for {title}"),
        namespace: "portability-2215".to_string(),
        tier: Tier::Long,
        created_at: created_at.to_string(),
        updated_at: created_at.to_string(),
        metadata: serde_json::json!({ "agent_id": "alice" }),
        ..Default::default()
    }
}

fn cid_of(conn: &Connection, id: &str) -> Option<String> {
    conn.query_row("SELECT cid FROM memories WHERE id = ?1", params![id], |r| {
        r.get::<_, Option<String>>(0)
    })
    .expect("read cid")
}

/// The `(source_cid, target_cid)` mirror stored on the edge in `conn`.
fn edge_cids(conn: &Connection, src: &str, tgt: &str) -> (Option<String>, Option<String>) {
    conn.query_row(
        "SELECT source_cid, target_cid FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
        params![src, tgt],
        |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, Option<String>>(1)?,
            ))
        },
    )
    .expect("read edge cids")
}

fn default_import_opts() -> import::ImportOptions {
    import::ImportOptions {
        // The byte-exact identity round-trip (ids preserved verbatim so the
        // dest re-derives the SAME cid) is EARNED by `trust_source` (#2211).
        trust_source: true,
        caller_agent_id: "importer".into(),
        ..import::ImportOptions::default()
    }
}

const CHILD: &str = "00000000-0000-0000-0000-0000000002a1";
const PARENT: &str = "00000000-0000-0000-0000-0000000002b1";

/// Build a source DB carrying a `derived_from` edge (child -> parent) whose
/// cid mirror was stamped at link-creation time, and return
/// `(envelope, child_cid, parent_cid)`. The caller controls the lineage flag.
fn seed_linked_pair(src: &Connection) -> (emit::ExportEnvelope, String, String) {
    // child (source, NEWER) derives_from parent (target, OLDER) — an allowed
    // (backward) lineage edge under COND 4.
    let parent = make_mem(PARENT, "parent-claim", "2026-01-01T00:00:00Z");
    let child = make_mem(CHILD, "child-reflection", "2026-02-01T00:00:00Z");
    db::insert(src, &parent).expect("insert parent");
    db::insert(src, &child).expect("insert child");
    db::create_link(src, CHILD, PARENT, "derived_from").expect("create derived_from link");

    let child_cid = cid_of(src, CHILD).expect("child cid present");
    let parent_cid = cid_of(src, PARENT).expect("parent cid present");

    let envelope = emit::build_full_envelope(src, "src", "2026-07-18T00:00:00Z").expect("export");
    // Round-trip through the real JSON wire form.
    let json = serde_json::to_string(&envelope).expect("serialize envelope");
    let parsed: emit::ExportEnvelope = serde_json::from_str(&json).expect("deserialize envelope");
    (parsed, child_cid, parent_cid)
}

/// ★ Required round-trip test (FAILS pre-fix on BOTH the exporter and importer
/// side): export a linked pair carrying cids -> import into a FRESH dest ->
/// assert the imported edge carries the SAME `source_cid` / `target_cid`.
#[test]
fn round_trip_carries_lineage_cids() {
    let _g = flag_guard();
    ai_memory::config::set_lineage_dag(true);

    let src = open_mem_db();
    let (parsed, child_cid, parent_cid) = seed_linked_pair(&src);

    // EXPORTER twin fix: the v2 envelope carried the cids on the wire model
    // (pre-fix `MemoryLink` had no cid fields, so these were `None`).
    let wire = parsed
        .links
        .iter()
        .find(|l| l.source_id == CHILD && l.target_id == PARENT)
        .expect("linked pair in envelope");
    assert_eq!(
        wire.source_cid.as_deref(),
        Some(child_cid.as_str()),
        "envelope must carry the source (child) cid"
    );
    assert_eq!(
        wire.target_cid.as_deref(),
        Some(parent_cid.as_str()),
        "envelope must carry the target (parent) cid"
    );

    // IMPORTER fix: the mirror lands on the destination edge.
    let dst = open_mem_db();
    ai_memory::config::set_lineage_dag(true);
    import::import_full_envelope(&dst, &parsed, &default_import_opts()).expect("import");

    let (dsc, dtc) = edge_cids(&dst, CHILD, PARENT);
    assert_eq!(
        dsc.as_deref(),
        Some(child_cid.as_str()),
        "imported edge must carry the source cid (pre-fix this was NULL)"
    );
    assert_eq!(
        dtc.as_deref(),
        Some(parent_cid.as_str()),
        "imported edge must carry the target cid (pre-fix this was NULL)"
    );
}

/// An OLDER bundle (produced before the exporter twin fix) carries NO link
/// cids; the importer BACKFILLS from the staged endpoints' re-derived
/// `memories.cid` when the DAG is enabled.
#[test]
fn legacy_bundle_backfills_from_endpoint_cids() {
    let _g = flag_guard();
    ai_memory::config::set_lineage_dag(true);

    let src = open_mem_db();
    let (mut parsed, child_cid, parent_cid) = seed_linked_pair(&src);

    // Simulate a pre-#2215 exporter: strip the carried cids from the wire.
    for l in &mut parsed.links {
        l.source_cid = None;
        l.target_cid = None;
    }

    let dst = open_mem_db();
    ai_memory::config::set_lineage_dag(true);
    import::import_full_envelope(&dst, &parsed, &default_import_opts()).expect("import");

    // The dest re-derived identical cids on the staged memories; the importer
    // backfills the mirror from them (NOT from the absent bundle values).
    let (dsc, dtc) = edge_cids(&dst, CHILD, PARENT);
    assert_eq!(
        dsc.as_deref(),
        Some(child_cid.as_str()),
        "backfill from staged endpoint cid"
    );
    assert_eq!(
        dtc.as_deref(),
        Some(parent_cid.as_str()),
        "backfill from staged endpoint cid"
    );
}

/// ★ Required absent-cid legacy-bundle NULL case: an older bundle with no link
/// cids imported while the lineage DAG is OFF binds NULL — degrade, do NOT
/// invent (the pre-v75 legacy state / native-off byte-parity).
#[test]
fn legacy_bundle_without_dag_leaves_null() {
    let _g = flag_guard();

    // Seed the source WITH the DAG on so the bundle is otherwise well-formed.
    ai_memory::config::set_lineage_dag(true);
    let src = open_mem_db();
    let (mut parsed, _child_cid, _parent_cid) = seed_linked_pair(&src);
    for l in &mut parsed.links {
        l.source_cid = None;
        l.target_cid = None;
    }

    // Import with the DAG OFF: the mirror binds NULL (not garbage), matching
    // the native `create_link_signed` off-path.
    ai_memory::config::set_lineage_dag(false);
    let dst = open_mem_db();
    import::import_full_envelope(&dst, &parsed, &default_import_opts()).expect("import");

    let (dsc, dtc) = edge_cids(&dst, CHILD, PARENT);
    assert_eq!(dsc, None, "DAG-off import must leave source_cid NULL");
    assert_eq!(dtc, None, "DAG-off import must leave target_cid NULL");

    // Restore the default OFF posture for any subsequent test acquiring the lock.
    ai_memory::config::set_lineage_dag(false);
}

/// #9487 — a bundle carrying a `source_cid` that disagrees with the present
/// source endpoint's stored `memories.cid` MUST fail closed (both DAG on and
/// DAG off) and write zero link rows.
#[test]
fn mismatched_source_cid_for_present_endpoint_is_rejected_9487() {
    let _g = flag_guard();
    for dag_on in [true, false] {
        ai_memory::config::set_lineage_dag(true);
        let src = open_mem_db();
        let (mut parsed, _child_cid, _parent_cid) = seed_linked_pair(&src);
        for l in &mut parsed.links {
            l.source_cid = Some("bafy-forged-source-9487".to_string());
        }

        ai_memory::config::set_lineage_dag(dag_on);
        let dst = open_mem_db();
        let err = import::import_full_envelope(&dst, &parsed, &default_import_opts())
            .expect_err("mismatched source_cid must fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("bundle source_cid does not match the present source memory's stored cid"),
            "dag_on={dag_on}: expected exact source_cid mismatch refusal, got: {msg}"
        );
        let count: i64 = dst
            .query_row("SELECT COUNT(*) FROM memory_links", [], |r| r.get(0))
            .expect("count memory_links");
        assert_eq!(count, 0, "dag_on={dag_on}: no link row may land on refusal");
    }
    ai_memory::config::set_lineage_dag(false);
}

/// #9487 — a bundle carrying a `target_cid` that disagrees with the present
/// target endpoint's stored `memories.cid` MUST fail closed (both DAG on and
/// DAG off) and write zero link rows.
#[test]
fn mismatched_target_cid_for_present_endpoint_is_rejected_9487() {
    let _g = flag_guard();
    for dag_on in [true, false] {
        ai_memory::config::set_lineage_dag(true);
        let src = open_mem_db();
        let (mut parsed, _child_cid, _parent_cid) = seed_linked_pair(&src);
        for l in &mut parsed.links {
            l.target_cid = Some("bafy-forged-target-9487".to_string());
        }

        ai_memory::config::set_lineage_dag(dag_on);
        let dst = open_mem_db();
        let err = import::import_full_envelope(&dst, &parsed, &default_import_opts())
            .expect_err("mismatched target_cid must fail closed");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("bundle target_cid does not match the present target memory's stored cid"),
            "dag_on={dag_on}: expected exact target_cid mismatch refusal, got: {msg}"
        );
        let count: i64 = dst
            .query_row("SELECT COUNT(*) FROM memory_links", [], |r| r.get(0))
            .expect("count memory_links");
        assert_eq!(count, 0, "dag_on={dag_on}: no link row may land on refusal");
    }
    ai_memory::config::set_lineage_dag(false);
}

/// #9487 — if a present endpoint row in `memories` has `cid IS NULL` (unstamped
/// legacy row), a bundle-carried unsigned mirror CID still disagrees with local
/// truth and MUST fail closed rather than attaching an unverified CID.
#[test]
fn present_endpoint_with_null_cid_rejects_carried_cid_9487() {
    let _g = flag_guard();
    ai_memory::config::set_lineage_dag(true);
    let src = open_mem_db();
    let (mut parsed, _child_cid, _parent_cid) = seed_linked_pair(&src);
    // Keep only the links in the bundle; pre-seed endpoints in dst with cid = NULL.
    parsed.memories.clear();

    let dst = open_mem_db();
    db::insert(
        &dst,
        &make_mem(PARENT, "parent-claim", "2026-01-01T00:00:00Z"),
    )
    .expect("seed parent");
    db::insert(
        &dst,
        &make_mem(CHILD, "child-reflection", "2026-02-01T00:00:00Z"),
    )
    .expect("seed child");
    dst.execute(
        "UPDATE memories SET cid = NULL WHERE id = ?1",
        params![CHILD],
    )
    .expect("null child cid");

    let err = import::import_full_envelope(&dst, &parsed, &default_import_opts())
        .expect_err("present endpoint with NULL cid must refuse carried source_cid");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("bundle source_cid does not match the present source memory's stored cid"),
        "expected exact source_cid mismatch refusal, got: {msg}"
    );
    ai_memory::config::set_lineage_dag(false);
}

/// #9487 — tombstone-resilience case: when an endpoint row is ABSENT from
/// `memories` (e.g., an `archived_memory_links` snapshot after erasure or
/// archival), the bundle-carried `source_cid` / `target_cid` IS preserved;
/// when an endpoint IS present in `memories` with a differing CID, even an
/// `archived_memory_links` row fails closed.
#[test]
fn absent_endpoint_tombstone_resilience_preserves_bundle_cid_9487() {
    let _g = flag_guard();
    ai_memory::config::set_lineage_dag(true);

    let src = open_mem_db();
    let (mut parsed, child_cid, parent_cid) = seed_linked_pair(&src);
    // Clear live memories/links and place an archived link whose endpoints are ABSENT.
    parsed.memories.clear();
    parsed.links.clear();
    parsed
        .archived_memory_links
        .push(ai_memory::portability::dto::ArchivedMemoryLinkDto {
            source_id: CHILD.to_string(),
            target_id: PARENT.to_string(),
            relation: "derived_from".to_string(),
            created_at: "2026-02-01T00:00:00Z".to_string(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            archived_at: "2026-03-01T00:00:00Z".to_string(),
            source_cid: Some(child_cid.clone()),
            target_cid: Some(parent_cid.clone()),
        });

    // (a) Both endpoints absent -> bundle CIDs preserved verbatim.
    let dst_absent = open_mem_db();
    import::import_full_envelope(&dst_absent, &parsed, &default_import_opts())
        .expect("absent-endpoint archived link must succeed");
    let (asc, atc): (Option<String>, Option<String>) = dst_absent
        .query_row(
            "SELECT source_cid, target_cid FROM archived_memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            params![CHILD, PARENT],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read archived link cids");
    assert_eq!(asc.as_deref(), Some(child_cid.as_str()));
    assert_eq!(atc.as_deref(), Some(parent_cid.as_str()));

    // (b) Target endpoint PRESENT with a different CID -> fails closed!
    let dst_present = open_mem_db();
    db::insert(
        &dst_present,
        &make_mem(PARENT, "different-parent-content", "2026-01-01T00:00:00Z"),
    )
    .expect("seed differing parent");
    let err = import::import_full_envelope(&dst_present, &parsed, &default_import_opts())
        .expect_err("archived link with mismatched present target cid must fail closed");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("bundle target_cid does not match the present target memory's stored cid"),
        "expected exact target_cid mismatch refusal, got: {msg}"
    );

    ai_memory::config::set_lineage_dag(false);
}

/// #9487 R2 — an endpoint row present in `archived_memories` (either
/// pre-existing with its archived `cid`, OR imported in the same bundle with
/// `archived_memories.cid IS NULL` per #2385) MUST reject a forged
/// `archived_memory_links` `source_cid`/`target_cid`. In addition,
/// `restore_archived` (`restore_links_for_memory`) MUST never launder a
/// mismatched archived link CID onto a restored live `memory_links` row.
#[test]
fn archived_endpoint_presence_rejects_forged_cid_and_restore_never_launders_9487() {
    let _g = flag_guard();
    ai_memory::config::set_lineage_dag(true);

    let src = open_mem_db();
    let (mut base_env, child_cid, parent_cid) = seed_linked_pair(&src);
    let archived_child_mem = base_env
        .memories
        .iter()
        .find(|m| m.id == CHILD)
        .expect("child mem in envelope")
        .clone();

    // (a) Pre-existing archived endpoint with real `archived_memories.cid`
    //     rejects a forged `archived_memory_links.source_cid`.
    let dst_preexisting = open_mem_db();
    db::insert(
        &dst_preexisting,
        &make_mem(CHILD, "child-reflection", "2026-02-01T00:00:00Z"),
    )
    .expect("seed child");
    assert!(
        db::archive_memory(&dst_preexisting, CHILD, Some("manual")).expect("archive child"),
        "child must archive with its real cid"
    );
    let mut env_forged_pre = base_env.clone();
    env_forged_pre.memories.clear();
    env_forged_pre.links.clear();
    env_forged_pre.signed_events.clear();
    env_forged_pre
        .archived_memory_links
        .push(ai_memory::portability::dto::ArchivedMemoryLinkDto {
            source_id: CHILD.to_string(),
            target_id: PARENT.to_string(),
            relation: "derived_from".to_string(),
            created_at: "2026-02-01T00:00:00Z".to_string(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            archived_at: "2026-03-01T00:00:00Z".to_string(),
            source_cid: Some("bafy-forged-archived-source-9487".to_string()),
            target_cid: Some(parent_cid.clone()),
        });
    let err =
        import::import_full_envelope(&dst_preexisting, &env_forged_pre, &default_import_opts())
            .expect_err("pre-existing archived endpoint must reject forged source_cid");
    assert!(
        format!("{err:#}")
            .contains("bundle source_cid does not match the present source memory's stored cid"),
        "expected exact source_cid mismatch refusal, got: {err:#}"
    );
    // Matching archived source_cid succeeds while absent parent preserves bundle cid.
    env_forged_pre.archived_memory_links[0].source_cid = Some(child_cid.clone());
    import::import_full_envelope(&dst_preexisting, &env_forged_pre, &default_import_opts())
        .expect("matching archived source_cid with absent target must succeed");

    // (b) Same-bundle archived endpoint (`archived_memories.cid IS NULL` per #2385)
    //     recomputes the canonical genesis CID locally: rejects a forged
    //     `archived_memory_links.source_cid` AND accepts the honest matching CID.
    let dst_same_bundle = open_mem_db();
    let mut env_same_bundle = base_env.clone();
    env_same_bundle.memories.clear();
    env_same_bundle.links.clear();
    env_same_bundle
        .archived_memories
        .push(ai_memory::portability::dto::ArchivedMemoryDto {
            memory: archived_child_mem,
            archived_at: "2026-03-01T00:00:00Z".to_string(),
            archive_reason: "manual".to_string(),
            embedding: None,
            embedding_dim: None,
            embedding_space: None,
            original_tier: Some(Tier::Long),
            original_expires_at: None,
            atomised_into: None,
            atom_of: None,
            mentioned_entity_id: None,
            kind_provenance: None,
        });
    env_same_bundle.archived_memory_links.push(
        ai_memory::portability::dto::ArchivedMemoryLinkDto {
            source_id: CHILD.to_string(),
            target_id: PARENT.to_string(),
            relation: "derived_from".to_string(),
            created_at: "2026-02-01T00:00:00Z".to_string(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            archived_at: "2026-03-01T00:00:00Z".to_string(),
            source_cid: Some("bafy-forged-same-bundle-9487".to_string()),
            target_cid: Some(parent_cid.clone()),
        },
    );
    let err =
        import::import_full_envelope(&dst_same_bundle, &env_same_bundle, &default_import_opts())
            .expect_err("same-bundle archived endpoint must reject forged source_cid");
    assert!(
        format!("{err:#}")
            .contains("bundle source_cid does not match the present source memory's stored cid"),
        "expected exact source_cid mismatch refusal, got: {err:#}"
    );
    // Honest matching CID succeeds via local genesis recomputation while keeping
    // `archived_memories.cid IS NULL` per #2385.
    env_same_bundle.archived_memory_links[0].source_cid = Some(child_cid.clone());
    let dst_same_bundle_ok = open_mem_db();
    import::import_full_envelope(
        &dst_same_bundle_ok,
        &env_same_bundle,
        &default_import_opts(),
    )
    .expect("same-bundle archived endpoint with honest source_cid must succeed");
    let archived_cid_col: Option<String> = dst_same_bundle_ok
        .query_row(
            "SELECT cid FROM archived_memories WHERE id = ?1",
            params![CHILD],
            |r| r.get(0),
        )
        .expect("read archived_memories.cid");
    assert_eq!(
        archived_cid_col, None,
        "#2385: imported archived_memories.cid must stay NULL"
    );

    // (c) Truly absent endpoints (in neither `memories` nor `archived_memories`)
    //     still preserve bundle CIDs (tombstone resilience).
    let dst_absent = open_mem_db();
    base_env.memories.clear();
    base_env.links.clear();
    base_env
        .archived_memory_links
        .push(ai_memory::portability::dto::ArchivedMemoryLinkDto {
            source_id: CHILD.to_string(),
            target_id: PARENT.to_string(),
            relation: "derived_from".to_string(),
            created_at: "2026-02-01T00:00:00Z".to_string(),
            valid_from: None,
            valid_until: None,
            observed_by: None,
            signature: None,
            attest_level: None,
            archived_at: "2026-03-01T00:00:00Z".to_string(),
            source_cid: Some(child_cid.clone()),
            target_cid: Some(parent_cid.clone()),
        });
    import::import_full_envelope(&dst_absent, &base_env, &default_import_opts())
        .expect("truly absent endpoints must preserve bundle CIDs");

    // (d) Defense-in-depth: `restore_archived` (`restore_links_for_memory`)
    //     must never launder a tampered archived_memory_links CID into live
    //     `memory_links` — live `memories.cid` wins when present.
    let dst_restore = open_mem_db();
    db::insert(
        &dst_restore,
        &make_mem(PARENT, "parent-claim", "2026-01-01T00:00:00Z"),
    )
    .expect("seed parent");
    db::insert(
        &dst_restore,
        &make_mem(CHILD, "child-reflection", "2026-02-01T00:00:00Z"),
    )
    .expect("seed child");
    db::create_link(&dst_restore, CHILD, PARENT, "derived_from").expect("create link");
    let real_child_cid = cid_of(&dst_restore, CHILD).expect("real child cid");
    let real_parent_cid = cid_of(&dst_restore, PARENT).expect("real parent cid");
    assert!(db::archive_memory(&dst_restore, CHILD, Some("manual")).expect("archive child"));
    // Tamper the cold-storage link mirror before restore.
    dst_restore
        .execute(
            "UPDATE archived_memory_links SET source_cid = 'bafy-tampered-src', \
             target_cid = 'bafy-tampered-tgt' WHERE source_id = ?1 AND target_id = ?2",
            params![CHILD, PARENT],
        )
        .expect("tamper archived link cid");
    assert!(db::restore_archived(&dst_restore, CHILD).expect("restore child"));
    let (live_src_cid, live_tgt_cid) = edge_cids(&dst_restore, CHILD, PARENT);
    assert_eq!(
        live_src_cid.as_deref(),
        Some(real_child_cid.as_str()),
        "#9487 R2: restore_links_for_memory must not launder tampered source_cid"
    );
    assert_eq!(
        live_tgt_cid.as_deref(),
        Some(real_parent_cid.as_str()),
        "#9487 R2: restore_links_for_memory must not launder tampered target_cid"
    );

    ai_memory::config::set_lineage_dag(false);
}

/// #9487 R3 — full `export --full` (`build_full_envelope`) -> `import_full_envelope`
/// round-trip of an archived linked memory with `lineage_dag_enabled() == true`:
/// - Positive: an honest exported bundle succeeds (recomputing the archived
///   endpoint's canonical genesis CID locally while keeping `archived_memories.cid`
///   NULL per `#2385`), and preserves exact `(source_cid, target_cid)` on
///   `archived_memory_links`.
/// - Negative: mutating either `source_cid` or `target_cid` on the exported
///   archived link fails closed with exact `LINK_*_CID_MISMATCH`.
#[test]
fn export_full_import_roundtrip_archived_linked_memory_with_dag_on_9487() {
    let _g = flag_guard();
    ai_memory::config::set_lineage_dag(true);

    let src = open_mem_db();
    db::insert(
        &src,
        &make_mem(PARENT, "parent-claim", "2026-01-01T00:00:00Z"),
    )
    .expect("insert parent");
    db::insert(
        &src,
        &make_mem(CHILD, "child-reflection", "2026-02-01T00:00:00Z"),
    )
    .expect("insert child");
    db::create_link(&src, CHILD, PARENT, "derived_from").expect("create link");
    let expected_child_cid = cid_of(&src, CHILD).expect("child cid");
    let expected_parent_cid = cid_of(&src, PARENT).expect("parent cid");
    assert!(
        db::archive_memory(&src, CHILD, Some("manual")).expect("archive child"),
        "child must archive cleanly"
    );

    let raw_env = emit::build_full_envelope(&src, "src-r3", "2026-07-18T00:00:00Z")
        .expect("build_full_envelope");
    let wire_json = serde_json::to_string(&raw_env).expect("serialize full envelope");
    let honest_env: emit::ExportEnvelope =
        serde_json::from_str(&wire_json).expect("deserialize full envelope");
    assert_eq!(
        honest_env.archived_memories.len(),
        1,
        "exported bundle must carry the archived child"
    );
    assert_eq!(
        honest_env.archived_memory_links.len(),
        1,
        "exported bundle must carry the archived link"
    );

    // Positive: honest round-trip succeeds with DAG enabled.
    let dst_honest = open_mem_db();
    import::import_full_envelope(&dst_honest, &honest_env, &default_import_opts())
        .expect("honest export --full -> import of archived linked memory must succeed");

    let archived_cid_col: Option<String> = dst_honest
        .query_row(
            "SELECT cid FROM archived_memories WHERE id = ?1",
            params![CHILD],
            |r| r.get(0),
        )
        .expect("read imported archived_memories.cid");
    assert_eq!(
        archived_cid_col, None,
        "#2385: imported archived_memories.cid must remain NULL"
    );

    let (imported_src_cid, imported_tgt_cid): (Option<String>, Option<String>) = dst_honest
        .query_row(
            "SELECT source_cid, target_cid FROM archived_memory_links \
             WHERE source_id = ?1 AND target_id = ?2",
            params![CHILD, PARENT],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read imported archived_memory_links cids");
    assert_eq!(
        imported_src_cid.as_deref(),
        Some(expected_child_cid.as_str()),
        "#9487 R3: honest archived source_cid must survive full round-trip"
    );
    assert_eq!(
        imported_tgt_cid.as_deref(),
        Some(expected_parent_cid.as_str()),
        "#9487 R3: honest archived target_cid must survive full round-trip"
    );

    // Negative 1: forged archived source_cid is refused fail-closed.
    let mut forged_src_env = honest_env.clone();
    forged_src_env.archived_memory_links[0].source_cid =
        Some("bafy-forged-roundtrip-source-9487".to_string());
    let dst_forged_src = open_mem_db();
    let err =
        import::import_full_envelope(&dst_forged_src, &forged_src_env, &default_import_opts())
            .expect_err("forged archived source_cid must fail closed");
    assert!(
        format!("{err:#}")
            .contains("bundle source_cid does not match the present source memory's stored cid"),
        "expected exact source_cid mismatch refusal, got: {err:#}"
    );

    // Negative 2: forged archived target_cid is refused fail-closed.
    let mut forged_tgt_env = honest_env;
    forged_tgt_env.archived_memory_links[0].target_cid =
        Some("bafy-forged-roundtrip-target-9487".to_string());
    let dst_forged_tgt = open_mem_db();
    let err =
        import::import_full_envelope(&dst_forged_tgt, &forged_tgt_env, &default_import_opts())
            .expect_err("forged archived target_cid must fail closed");
    assert!(
        format!("{err:#}")
            .contains("bundle target_cid does not match the present target memory's stored cid"),
        "expected exact target_cid mismatch refusal, got: {err:#}"
    );

    ai_memory::config::set_lineage_dag(false);
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9948 / #10386 / #10387 / #10388 / #10393 — one link-restore funnel.
//!
//! Every `memory_links` and `archived_memory_links` row restored by a
//! portability import keeps `valid_from`, `valid_until`, `observed_by`,
//! `signature`, `source_cid` and `target_cid` byte for byte, and lands at the
//! `attest_level` the DESTINATION proves by verifying the signature again
//! (3-agent vote (71472661), conditions L-1 .. L-9). A bundle claim never
//! raises the level; a forged
//! signature is skipped and counted, never stored lower.
//!
//! Every cell here is red on the pre-fix base: the live lane bound the wire
//! `attest_level` verbatim, the archived lane bound it verbatim, the DAG-off
//! live lane dropped the carried cids, the CLI legacy loop and the admin
//! import re-derived the row through `create_link` (dropping signature,
//! `observed_by` and the validity window), and the report carried no
//! lowered / forged counters.

// consolidated: promoted inner attribute to parent module

#[cfg(feature = "sal")]
use ai_memory::store::MemoryStoreCore;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ai_memory::identity::keypair::{self, AgentKeypair};
use ai_memory::identity::sign::{self, SignableLink};
use ai_memory::models::{Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::portability::dto::ArchivedMemoryLinkDto;
use ai_memory::portability::emit::{ExportEnvelope, SPEC_VERSION_V2, build_full_envelope};
use ai_memory::portability::hex_bytes::HexBytes;
use ai_memory::portability::import::{ImportOptions, ImportReport, import_full_envelope};
use rusqlite::Connection;

//
#[allow(unused_imports)]
use crate::key_dir_sandbox;

const CALLER: &str = "ai:importer-10388";
const TEST_CREATED_AT: &str = "2026-11-01T00:00:00+00:00";
const TEST_VALID_FROM: &str = "2026-11-02T00:00:00+00:00";
const TEST_VALID_UNTIL: &str = "2026-12-31T00:00:00+00:00";
const ARCHIVED_AT: &str = "2026-11-03T00:00:00+00:00";
const SELF_SIGNED: &str = "self_signed";
const UNSIGNED: &str = "unsigned";
const LOWERED_COUNTER: &str = "links_attest_lowered";
const FORGED_COUNTER: &str = "links_attest_forged_skipped";
const CARRIED_SOURCE_CID: &str = "bafyreicarriedsourcecid10388aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CARRIED_TARGET_CID: &str = "bafyreicarriedtargetcid10388aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The ed25519 signature length the `memory_links` triggers demand.
const SIG_LEN: usize = 64;
/// Wall-clock ceiling for the 100K-link restore (a debug build; the release
/// lane runs far under it). Quadratic work over 100K rows blows through it.
const BULK_CEILING: Duration = Duration::from_secs(90);
/// 317 endpoints give 317 * 316 = 100_172 distinct directed edges.
const BULK_ENDPOINTS: usize = 317;

/// The lineage-DAG flag is process-global: every cell that imports a live
/// link takes this lock and states the posture it needs.
static DAG_LOCK: Mutex<()> = Mutex::new(());

fn dag(on: bool) -> MutexGuard<'static, ()> {
    let guard = DAG_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    ai_memory::config::set_lineage_dag(on);
    guard
}

fn scratch_root() -> PathBuf {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("issue-10388-link-restore");
    std::fs::create_dir_all(&root).expect("scratch root under .local-runs");
    root
}

fn fresh_db(tag: &str) -> (Connection, PathBuf) {
    // #10426 — pin the off-HOME key-dir sandbox before any store open or key
    // lookup so tests executed standalone or before `agent()` never trip #3355.
    let _ = key_dir_sandbox::pin();
    let dir = tempfile::Builder::new()
        .prefix(tag)
        .tempdir_in(scratch_root())
        .expect("tempdir under .local-runs");
    let path = dir.path().join("db.sqlite");
    drop(ai_memory::db::open(&path).expect("init db"));
    let kept = dir.keep();
    let path = kept.join("db.sqlite");
    (ai_memory::db::open(&path).expect("open db"), path)
}

fn uuid(tag: u32, i: usize) -> String {
    format!("{tag:08x}-0000-4000-8000-{i:012x}")
}

fn memory(id: &str) -> Memory {
    Memory {
        id: id.into(),
        tier: Tier::Long,
        namespace: "link-restore-10388".into(),
        title: format!("endpoint {id}"),
        content: format!("endpoint body {id}"),
        source: "import".into(),
        priority: 5,
        confidence: 1.0,
        created_at: TEST_CREATED_AT.into(),
        updated_at: TEST_CREATED_AT.into(),
        memory_kind: MemoryKind::Observation,
        metadata: serde_json::json!({ "agent_id": CALLER }),
        version: 1,
        ..Memory::default()
    }
}

fn seed_endpoints(conn: &Connection, ids: &[&str]) {
    for id in ids {
        ai_memory::db::insert(conn, &memory(id)).expect("seed endpoint");
    }
}

fn envelope(links: Vec<MemoryLink>, archived: Vec<ArchivedMemoryLinkDto>) -> ExportEnvelope {
    ExportEnvelope {
        spec_version: SPEC_VERSION_V2.to_string(),
        db_schema_version: 0,
        source: "issue-10388-test".into(),
        exported_at: TEST_CREATED_AT.into(),
        memories: Vec::new(),
        links,
        signed_events: Vec::new(),
        memory_revisions: Vec::new(),
        forget_tombstones: Vec::new(),
        agent_lineage: Vec::new(),
        model_attestations: Vec::new(),
        governance_rules: Vec::new(),
        trust_anchors: Vec::new(),
        archived_memories: Vec::new(),
        namespace_meta: Vec::new(),
        archived_memory_links: archived,
        memory_atom_columns: Vec::new(),
        portability_complete: false,
        conformance_level: "L1".into(),
        conformance_by_class: BTreeMap::new(),
        count: 0,
    }
}

fn opts() -> ImportOptions {
    ImportOptions {
        trust_source: true,
        caller_agent_id: CALLER.into(),
        ..ImportOptions::default()
    }
}

/// A fresh keypair for `agent`. `enrol` saves its public half into the pinned
/// destination key directory (the trust root the import verifies against).
fn agent(agent_id: &str, enrol: bool) -> AgentKeypair {
    let dir = key_dir_sandbox::pin();
    let kp = keypair::generate(agent_id).expect("generate keypair");
    if enrol {
        // #10414 M-2: the level is derived from whose key verifies. These
        // cells assert `self_signed`, so the destination holds the signer's
        // own key; the peer case is the table in tests/link_restore_10414.rs.
        keypair::save(&kp, dir).expect("save own keypair");
    }
    kp
}

fn signed_bytes(kp: &AgentKeypair, src: &str, dst: &str, relation: &str) -> Vec<u8> {
    sign::sign(
        kp,
        &SignableLink {
            src_id: src,
            dst_id: dst,
            relation,
            observed_by: Some(kp.agent_id.as_str()),
            created_at: Some(TEST_CREATED_AT),
            valid_from: Some(TEST_VALID_FROM),
            valid_until: Some(TEST_VALID_UNTIL),
        },
    )
    .expect("sign link")
}

fn live_link(
    src: &str,
    dst: &str,
    observed_by: &str,
    sig: Option<Vec<u8>>,
    claim: Option<&str>,
) -> MemoryLink {
    MemoryLink {
        source_id: src.into(),
        target_id: dst.into(),
        relation: MemoryLinkRelation::RelatedTo,
        created_at: TEST_CREATED_AT.into(),
        signature: sig,
        observed_by: Some(observed_by.into()),
        valid_from: Some(TEST_VALID_FROM.into()),
        valid_until: Some(TEST_VALID_UNTIL.into()),
        attest_level: claim.map(str::to_string),
        source_cid: None,
        target_cid: None,
    }
}

fn archived_link(
    src: &str,
    dst: &str,
    observed_by: &str,
    sig: Option<Vec<u8>>,
    claim: Option<&str>,
) -> ArchivedMemoryLinkDto {
    ArchivedMemoryLinkDto {
        source_id: src.into(),
        target_id: dst.into(),
        relation: MemoryLinkRelation::RelatedTo.as_str().into(),
        created_at: TEST_CREATED_AT.into(),
        valid_from: Some(TEST_VALID_FROM.into()),
        valid_until: Some(TEST_VALID_UNTIL.into()),
        observed_by: Some(observed_by.into()),
        signature: sig.map(HexBytes),
        attest_level: claim.map(str::to_string),
        archived_at: ARCHIVED_AT.into(),
        source_cid: Some(CARRIED_SOURCE_CID.into()),
        target_cid: Some(CARRIED_TARGET_CID.into()),
    }
}

/// The restored columns of one link row, read straight from the table.
#[derive(Debug, PartialEq, Eq)]
struct LinkRow {
    attest_level: Option<String>,
    signature: Option<Vec<u8>>,
    observed_by: Option<String>,
    valid_from: Option<String>,
    valid_until: Option<String>,
    source_cid: Option<String>,
    target_cid: Option<String>,
}

fn link_row(conn: &Connection, table: &str, src: &str, dst: &str) -> Option<LinkRow> {
    let sql = format!(
        "SELECT attest_level, signature, observed_by, valid_from, valid_until, source_cid, \
         target_cid FROM {table} WHERE source_id = ?1 AND target_id = ?2"
    );
    conn.query_row(&sql, rusqlite::params![src, dst], |r| {
        Ok(LinkRow {
            attest_level: r.get(0)?,
            signature: r.get(1)?,
            observed_by: r.get(2)?,
            valid_from: r.get(3)?,
            valid_until: r.get(4)?,
            source_cid: r.get(5)?,
            target_cid: r.get(6)?,
        })
    })
    .ok()
}

fn counter(report: &ImportReport, name: &str) -> u64 {
    serde_json::to_value(report).expect("report serializes")[name]
        .as_u64()
        .unwrap_or(u64::MAX)
}

fn memory_cid(conn: &Connection, id: &str) -> Option<String> {
    conn.query_row(
        "SELECT cid FROM memories WHERE id = ?1",
        rusqlite::params![id],
        |r| r.get(0),
    )
    .expect("read endpoint cid")
}

fn assert_bytes_kept(row: &LinkRow, observed_by: &str, sig: &[u8]) {
    assert_eq!(row.signature.as_deref(), Some(sig), "signature bytes kept");
    assert_eq!(
        row.observed_by.as_deref(),
        Some(observed_by),
        "observed_by kept"
    );
    assert_eq!(
        row.valid_from.as_deref(),
        Some(TEST_VALID_FROM),
        "valid_from kept"
    );
    assert_eq!(
        row.valid_until.as_deref(),
        Some(TEST_VALID_UNTIL),
        "valid_until kept"
    );
}

// ── live lane ────────────────────────────────────────────────────────────

/// L-9 exact row: the destination holds the observer's key, so a genuine
/// `self_signed` link restores at `self_signed` with every byte kept.
#[test]
fn live_verified_link_keeps_its_level_and_bytes_10388() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("live-ok");
    let (s, d) = (uuid(1, 1), uuid(1, 2));
    seed_endpoints(&conn, &[&s, &d]);
    let kp = agent("ai:link-signer-ok-10388", true);
    let sig = signed_bytes(&kp, &s, &d, MemoryLinkRelation::RelatedTo.as_str());
    let link = live_link(&s, &d, &kp.agent_id, Some(sig.clone()), Some(SELF_SIGNED));
    let report = import_full_envelope(&conn, &envelope(vec![link], Vec::new()), &opts())
        .expect("import lands");
    assert_eq!(report.links, 1);
    let row = link_row(&conn, "memory_links", &s, &d).expect("row landed");
    assert_eq!(row.attest_level.as_deref(), Some(SELF_SIGNED));
    assert_bytes_kept(&row, &kp.agent_id, &sig);
    assert_eq!(counter(&report, LOWERED_COUNTER), 0);
    assert_eq!(counter(&report, FORGED_COUNTER), 0);
}

/// L-3 / L-7: a forged signature against the enrolled key is skipped and
/// counted, never stored at a lower level.
#[test]
fn live_forged_link_is_skipped_and_counted_10388() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("live-forged");
    let (s, d) = (uuid(2, 1), uuid(2, 2));
    seed_endpoints(&conn, &[&s, &d]);
    let kp = agent("ai:link-signer-forged-10388", true);
    let link = live_link(
        &s,
        &d,
        &kp.agent_id,
        Some(vec![7_u8; SIG_LEN]),
        Some(SELF_SIGNED),
    );
    let report = import_full_envelope(&conn, &envelope(vec![link], Vec::new()), &opts())
        .expect("import completes with the forged link skipped");
    assert_eq!(report.links, 0);
    assert!(
        link_row(&conn, "memory_links", &s, &d).is_none(),
        "forged link never lands"
    );
    assert_eq!(counter(&report, FORGED_COUNTER), 1);
    assert_eq!(counter(&report, LOWERED_COUNTER), 0);
    let name = format!("link {s}->{d}");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains(&name) && w.contains("signature does not verify")),
        "the forged link is named: {:?}",
        report.warnings
    );
}

/// L-9 by-design row + L-4 / L-5: a fresh destination (no key for the
/// observer) lowers the link to `unsigned` and keeps signature and
/// `observed_by` bytes.
#[test]
fn live_fresh_destination_lowers_and_keeps_bytes_10388() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("live-fresh");
    let (s, d) = (uuid(3, 1), uuid(3, 2));
    seed_endpoints(&conn, &[&s, &d]);
    let kp = agent("ai:link-signer-unenrolled-10388", false);
    let sig = signed_bytes(&kp, &s, &d, MemoryLinkRelation::RelatedTo.as_str());
    let link = live_link(&s, &d, &kp.agent_id, Some(sig.clone()), Some(SELF_SIGNED));
    let report = import_full_envelope(&conn, &envelope(vec![link], Vec::new()), &opts())
        .expect("import lands");
    let row = link_row(&conn, "memory_links", &s, &d).expect("row landed");
    assert_eq!(row.attest_level.as_deref(), Some(UNSIGNED));
    assert_bytes_kept(&row, &kp.agent_id, &sig);
    assert_eq!(counter(&report, LOWERED_COUNTER), 1);
    let name = format!("link {s}->{d}");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains(&name) && w.contains("lowered to unsigned")),
        "the lowered link is named: {:?}",
        report.warnings
    );
}

/// L-3: a hand-edited raise never lands. `unsigned` edited to `self_signed`
/// with no signature, and an unprovable `daemon_signed`, both land
/// `unsigned` and are counted.
#[test]
fn live_hand_raised_claims_land_unsigned_10388() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("live-raise");
    let (a, b, c) = (uuid(4, 1), uuid(4, 2), uuid(4, 3));
    seed_endpoints(&conn, &[&a, &b, &c]);
    let kp = agent("ai:link-signer-raise-10388", true);
    let no_sig = live_link(&a, &b, &kp.agent_id, None, Some(SELF_SIGNED));
    let sig = signed_bytes(&kp, &a, &c, MemoryLinkRelation::RelatedTo.as_str());
    let daemon = live_link(
        &a,
        &c,
        &kp.agent_id,
        Some(sig.clone()),
        Some("daemon_signed"),
    );
    let report = import_full_envelope(&conn, &envelope(vec![no_sig, daemon], Vec::new()), &opts())
        .expect("import lands");
    let r1 = link_row(&conn, "memory_links", &a, &b).expect("no-sig row landed");
    assert_eq!(r1.attest_level.as_deref(), Some(UNSIGNED));
    assert_eq!(r1.signature, None);
    let r2 = link_row(&conn, "memory_links", &a, &c).expect("daemon row landed");
    assert_eq!(r2.attest_level.as_deref(), Some(UNSIGNED));
    assert_bytes_kept(&r2, &kp.agent_id, &sig);
    assert_eq!(counter(&report, LOWERED_COUNTER), 2);
}

/// L-6: a link lowered on a fresh destination stays lowered when the same
/// bundle is imported again after the key is enrolled (`INSERT OR IGNORE`
/// keeps the first row).
#[test]
fn live_reimport_after_enrolment_stays_lowered_10388() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("live-reimport");
    let (s, d) = (uuid(5, 1), uuid(5, 2));
    seed_endpoints(&conn, &[&s, &d]);
    let kp = agent("ai:link-signer-late-10388", false);
    let sig = signed_bytes(&kp, &s, &d, MemoryLinkRelation::RelatedTo.as_str());
    let env = envelope(
        vec![live_link(
            &s,
            &d,
            &kp.agent_id,
            Some(sig.clone()),
            Some(SELF_SIGNED),
        )],
        Vec::new(),
    );
    let first = import_full_envelope(&conn, &env, &opts()).expect("first import");
    assert_eq!(counter(&first, LOWERED_COUNTER), 1);
    keypair::save_public_only(&kp, key_dir_sandbox::pin()).expect("enrol late");
    let second = import_full_envelope(&conn, &env, &opts()).expect("second import");
    assert_eq!(second.links, 0, "INSERT OR IGNORE keeps the lowered row");
    let row = link_row(&conn, "memory_links", &s, &d).expect("row present");
    assert_eq!(row.attest_level.as_deref(), Some(UNSIGNED));
    assert_bytes_kept(&row, &kp.agent_id, &sig);
}

/// L-7: counts and names of every lowered and skipped link, and the order:
/// the warnings name the links in bundle order, and a forged link earlier in
/// the bundle does not stop a later genuine one.
#[test]
fn live_report_counts_and_names_in_bundle_order_10388() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("live-order");
    let ids: Vec<String> = (1..=5).map(|i| uuid(6, i)).collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    seed_endpoints(&conn, &refs);
    let enrolled = agent("ai:link-signer-order-10388", true);
    let stranger = agent("ai:link-signer-order-stranger-10388", false);
    let rel = MemoryLinkRelation::RelatedTo.as_str();
    let links = vec![
        live_link(
            &ids[0],
            &ids[1],
            &enrolled.agent_id,
            Some(vec![9_u8; SIG_LEN]),
            Some(SELF_SIGNED),
        ),
        live_link(
            &ids[0],
            &ids[2],
            &stranger.agent_id,
            Some(signed_bytes(&stranger, &ids[0], &ids[2], rel)),
            Some(SELF_SIGNED),
        ),
        live_link(
            &ids[0],
            &ids[3],
            &enrolled.agent_id,
            Some(signed_bytes(&enrolled, &ids[0], &ids[3], rel)),
            Some(SELF_SIGNED),
        ),
        live_link(
            &ids[0],
            &ids[4],
            &enrolled.agent_id,
            None,
            Some(SELF_SIGNED),
        ),
    ];
    let report =
        import_full_envelope(&conn, &envelope(links, Vec::new()), &opts()).expect("import lands");
    assert_eq!(report.links, 3);
    assert_eq!(counter(&report, FORGED_COUNTER), 1);
    assert_eq!(counter(&report, LOWERED_COUNTER), 2);
    let named: Vec<usize> = [1_usize, 2, 4]
        .iter()
        .map(|&i| {
            let name = format!("link {}->{}", ids[0], ids[i]);
            report
                .warnings
                .iter()
                .position(|w| w.contains(&name))
                .unwrap_or_else(|| panic!("{name} named in {:?}", report.warnings))
        })
        .collect();
    assert!(
        named.windows(2).all(|w| w[0] < w[1]),
        "bundle order: {named:?}"
    );
    let genuine = link_row(&conn, "memory_links", &ids[0], &ids[3]).expect("genuine landed");
    assert_eq!(genuine.attest_level.as_deref(), Some(SELF_SIGNED));
}

/// #10386 / #9487: matching carried cids are restored byte for byte with the
/// lineage DAG OFF (the pre-#10386 lane bound NULL), while a mismatched
/// carried cid for a present endpoint is refused (#9487).
#[test]
fn live_carried_cids_restored_with_dag_off_10386() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("cid-off");
    let (s, d) = (uuid(7, 1), uuid(7, 2));
    seed_endpoints(&conn, &[&s, &d]);
    let s_cid = memory_cid(&conn, &s).expect("source cid");
    let d_cid = memory_cid(&conn, &d).expect("target cid");
    let mut link = live_link(&s, &d, "ai:cid-observer-10386", None, None);
    link.source_cid = Some(s_cid.clone());
    link.target_cid = Some(d_cid.clone());
    import_full_envelope(&conn, &envelope(vec![link], Vec::new()), &opts()).expect("import lands");
    let row = link_row(&conn, "memory_links", &s, &d).expect("row landed");
    assert_eq!(row.source_cid.as_deref(), Some(s_cid.as_str()));
    assert_eq!(row.target_cid.as_deref(), Some(d_cid.as_str()));
    assert_eq!(
        row.attest_level.as_deref(),
        Some(UNSIGNED),
        "claim None lands unsigned"
    );
}

/// #10386 / #9487: with the DAG ON a mismatched carried cid for a present
/// endpoint fails closed (never overriding local truth), a matching carried
/// cid lands, and an uncarried cid is still derived.
#[test]
fn live_carried_cid_beats_derived_with_dag_on_10386() {
    let _dag = dag(true);
    let (conn, _) = fresh_db("cid-on");
    let (s, d, e) = (uuid(8, 1), uuid(8, 2), uuid(8, 3));
    seed_endpoints(&conn, &[&s, &d, &e]);
    let s_cid = memory_cid(&conn, &s).expect("source cid");
    let d_cid = memory_cid(&conn, &d).expect("target cid");

    // Mismatched carried cid for a present endpoint is refused (#9487).
    let mut forged = live_link(&s, &d, "ai:cid-observer-10386", None, None);
    forged.source_cid = Some(CARRIED_SOURCE_CID.into());
    forged.target_cid = Some(CARRIED_TARGET_CID.into());
    let err = import_full_envelope(&conn, &envelope(vec![forged], Vec::new()), &opts())
        .expect_err("#9487: mismatched carried cid for present endpoint must fail closed");
    assert!(
        format!("{err:#}").contains(ai_memory::portability::link_restore::LINK_SOURCE_CID_MISMATCH),
        "unexpected error: {err:#}"
    );

    // Matching carried cid lands and uncarried cid still derives from endpoint.
    let mut carried = live_link(&s, &d, "ai:cid-observer-10386", None, None);
    carried.source_cid = Some(s_cid.clone());
    carried.target_cid = Some(d_cid.clone());
    let derived = live_link(&s, &e, "ai:cid-observer-10386", None, None);
    import_full_envelope(
        &conn,
        &envelope(vec![carried, derived], Vec::new()),
        &opts(),
    )
    .expect("import lands");
    let row = link_row(&conn, "memory_links", &s, &d).expect("carried row");
    assert_eq!(row.source_cid.as_deref(), Some(s_cid.as_str()));
    assert_eq!(row.target_cid.as_deref(), Some(d_cid.as_str()));
    let back = link_row(&conn, "memory_links", &s, &e).expect("derived row");
    assert_eq!(back.source_cid, Some(s_cid));
    assert_eq!(back.target_cid, memory_cid(&conn, &e));
}

/// Unbounded-cost guard: 100_172 lowered links restore under the ceiling,
/// each counted.
#[test]
fn bulk_100k_links_restore_under_ceiling_10388() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("bulk");
    let ids: Vec<String> = (0..BULK_ENDPOINTS).map(|i| uuid(9, i)).collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    seed_endpoints(&conn, &refs);
    let observer = "ai:bulk-observer-unenrolled-10388";
    let mut links = Vec::with_capacity(BULK_ENDPOINTS * (BULK_ENDPOINTS - 1));
    for s in &ids {
        for d in &ids {
            if s != d {
                links.push(live_link(
                    s,
                    d,
                    observer,
                    Some(vec![3_u8; SIG_LEN]),
                    Some(SELF_SIGNED),
                ));
            }
        }
    }
    let total = links.len();
    assert!(total >= 100_000);
    let env = envelope(links, Vec::new());
    let started = Instant::now();
    let report = import_full_envelope(&conn, &env, &opts()).expect("bulk import lands");
    let took = started.elapsed();
    assert!(took < BULK_CEILING, "100K links took {took:?}");
    assert_eq!(report.links, total);
    assert_eq!(
        counter(&report, LOWERED_COUNTER),
        u64::try_from(total).expect("fits")
    );
}

// ── archived lane (#10387) ───────────────────────────────────────────────

/// #10387: an archived link claiming `self_signed` with a bad signature
/// against the enrolled key is skipped and counted.
#[test]
fn archived_bad_signature_is_skipped_and_counted_10387() {
    let (conn, _) = fresh_db("arch-bad");
    let (s, d) = (uuid(10, 1), uuid(10, 2));
    let kp = agent("ai:archived-signer-bad-10387", true);
    let link = archived_link(
        &s,
        &d,
        &kp.agent_id,
        Some(vec![5_u8; SIG_LEN]),
        Some(SELF_SIGNED),
    );
    let report = import_full_envelope(&conn, &envelope(Vec::new(), vec![link]), &opts())
        .expect("import completes");
    assert_eq!(report.archived_memory_links, 0);
    assert!(link_row(&conn, "archived_memory_links", &s, &d).is_none());
    assert_eq!(counter(&report, FORGED_COUNTER), 1);
}

/// #10387: an archived link claiming `self_signed` with NO signature lands
/// `unsigned`, keeps `observed_by` and the carried cids verbatim.
#[test]
fn archived_missing_signature_lands_unsigned_10387() {
    let (conn, _) = fresh_db("arch-nosig");
    let (s, d) = (uuid(11, 1), uuid(11, 2));
    let observer = "ai:archived-signer-nosig-10387";
    let link = archived_link(&s, &d, observer, None, Some(SELF_SIGNED));
    let report = import_full_envelope(&conn, &envelope(Vec::new(), vec![link]), &opts())
        .expect("import lands");
    assert_eq!(report.archived_memory_links, 1);
    let row = link_row(&conn, "archived_memory_links", &s, &d).expect("row landed");
    assert_eq!(row.attest_level.as_deref(), Some(UNSIGNED));
    assert_eq!(row.signature, None);
    assert_eq!(row.observed_by.as_deref(), Some(observer));
    assert_eq!(row.valid_from.as_deref(), Some(TEST_VALID_FROM));
    assert_eq!(row.valid_until.as_deref(), Some(TEST_VALID_UNTIL));
    assert_eq!(row.source_cid.as_deref(), Some(CARRIED_SOURCE_CID));
    assert_eq!(row.target_cid.as_deref(), Some(CARRIED_TARGET_CID));
    assert_eq!(counter(&report, LOWERED_COUNTER), 1);
}

/// #10387: a genuine archived link keeps `self_signed`; a re-import of the
/// identical row is idempotent (the n==0 probe compares the RECONCILED level).
#[test]
fn archived_verified_link_keeps_level_and_reimport_is_idempotent_10387() {
    let (conn, _) = fresh_db("arch-ok");
    let (s, d) = (uuid(12, 1), uuid(12, 2));
    let kp = agent("ai:archived-signer-ok-10387", true);
    let sig = signed_bytes(&kp, &s, &d, MemoryLinkRelation::RelatedTo.as_str());
    let env = envelope(
        Vec::new(),
        vec![archived_link(
            &s,
            &d,
            &kp.agent_id,
            Some(sig.clone()),
            Some(SELF_SIGNED),
        )],
    );
    let first = import_full_envelope(&conn, &env, &opts()).expect("first import");
    assert_eq!(first.archived_memory_links, 1);
    let row = link_row(&conn, "archived_memory_links", &s, &d).expect("row landed");
    assert_eq!(row.attest_level.as_deref(), Some(SELF_SIGNED));
    assert_bytes_kept(&row, &kp.agent_id, &sig);
    let lowered_env = envelope(
        Vec::new(),
        vec![archived_link(
            &s,
            &d,
            "ai:archived-unenrolled-10387",
            None,
            Some(SELF_SIGNED),
        )],
    );
    let second = import_full_envelope(&conn, &env, &opts()).expect("second import");
    assert_eq!(second.idempotent_rows_already_present, 1);
    assert_eq!(second.archived_memory_links_skipped_divergent, 0);
    let (conn2, _) = fresh_db("arch-ok-2");
    let lowered = import_full_envelope(&conn2, &lowered_env, &opts()).expect("lowered import");
    let again = import_full_envelope(&conn2, &lowered_env, &opts()).expect("lowered reimport");
    assert_eq!(lowered.archived_memory_links, 1);
    assert_eq!(
        again.idempotent_rows_already_present, 1,
        "probe binds the reconciled level"
    );
}

// ── export side: L-1 / L-2 / L-8 / #9948 ─────────────────────────────────

/// #9948: `build_full_envelope` carries a signed link's `attest_level` so a
/// destination holding the key restores it exactly (L-9).
#[test]
fn full_export_round_trips_a_signed_link_exactly_9948() {
    let _dag = dag(false);
    let (src, _) = fresh_db("rt-src");
    let (s, d) = (uuid(13, 1), uuid(13, 2));
    seed_endpoints(&src, &[&s, &d]);
    let kp = agent("ai:roundtrip-signer-9948", true);
    let sig = signed_bytes(&kp, &s, &d, MemoryLinkRelation::RelatedTo.as_str());
    src.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from, \
         valid_until, observed_by, signature, attest_level) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            s,
            d,
            MemoryLinkRelation::RelatedTo.as_str(),
            TEST_CREATED_AT,
            TEST_VALID_FROM,
            TEST_VALID_UNTIL,
            kp.agent_id,
            sig,
            SELF_SIGNED
        ],
    )
    .expect("seed signed link");
    let env = build_full_envelope(&src, "rt-9948", TEST_CREATED_AT).expect("export");
    let exported = env
        .links
        .iter()
        .find(|l| l.source_id == s)
        .expect("link exported");
    assert_eq!(exported.attest_level.as_deref(), Some(SELF_SIGNED));
    let (dst, _) = fresh_db("rt-dst");
    seed_endpoints(&dst, &[&s, &d]);
    let mut links_only = envelope(env.links.clone(), Vec::new());
    links_only.db_schema_version = 0;
    import_full_envelope(&dst, &links_only, &opts()).expect("import lands");
    let row = link_row(&dst, "memory_links", &s, &d).expect("row restored");
    assert_eq!(row.attest_level.as_deref(), Some(SELF_SIGNED));
    assert_bytes_kept(&row, &kp.agent_id, &sig);
}

/// L-8: the federation wire (`db::export_links`) keeps `attest_level` None.
#[test]
fn federation_wire_keeps_attest_level_none_10388() {
    let (conn, _) = fresh_db("wire");
    let (s, d) = (uuid(14, 1), uuid(14, 2));
    seed_endpoints(&conn, &[&s, &d]);
    ai_memory::db::create_link(&conn, &s, &d, MemoryLinkRelation::RelatedTo.as_str())
        .expect("create link");
    let wire = ai_memory::db::export_links(&conn).expect("export links");
    assert!(!wire.is_empty());
    assert!(
        wire.iter().all(|l| l.attest_level.is_none()),
        "wire carries no attest_level"
    );
    let json = serde_json::to_string(&wire).expect("wire json");
    assert!(!json.contains("attest_level"), "wire json: {json}");
}

/// L-1: a link without signature, observed_by and level serializes into the
/// envelope byte-identical to the pre-change shape.
#[test]
fn unsigned_link_envelope_bytes_unchanged_10388() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("l1");
    let (s, d) = (uuid(15, 1), uuid(15, 2));
    seed_endpoints(&conn, &[&s, &d]);
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![s, d, MemoryLinkRelation::RelatedTo.as_str(), TEST_CREATED_AT],
    )
    .expect("seed bare link");
    let env = build_full_envelope(&conn, "l1-10388", TEST_CREATED_AT).expect("export");
    let link = env
        .links
        .iter()
        .find(|l| l.source_id == s)
        .expect("exported");
    let got = serde_json::to_string(link).expect("json");
    let want = format!(
        "{{\"source_id\":\"{s}\",\"target_id\":\"{d}\",\"relation\":\"related_to\",\"created_at\":\"{TEST_CREATED_AT}\"}}"
    );
    assert_eq!(got, want);
}

/// Pre-change mirror of the `links[]` row (the field set every shipped
/// binary parses). `deny_unknown_fields` makes a new wire field fail here.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct ShippedLinkShape {
    source_id: String,
    target_id: String,
    relation: String,
    created_at: String,
    #[serde(default)]
    signature: Option<Vec<u8>>,
    #[serde(default)]
    observed_by: Option<String>,
    #[serde(default)]
    valid_from: Option<String>,
    #[serde(default)]
    valid_until: Option<String>,
    #[serde(default)]
    attest_level: Option<String>,
    #[serde(default)]
    source_cid: Option<String>,
    #[serde(default)]
    target_cid: Option<String>,
}

/// L-2: a new-format bundle stays at SPEC_VERSION_V2 and its `links[]` parse
/// under the shipped field set, so an older binary reads it (and binds the
/// file's `attest_level` raw: the exposure the changelog names).
#[test]
fn new_format_bundle_parses_under_the_shipped_shape_10388() {
    let _dag = dag(false);
    let (conn, _) = fresh_db("l2");
    let (s, d) = (uuid(16, 1), uuid(16, 2));
    seed_endpoints(&conn, &[&s, &d]);
    let kp = agent("ai:l2-signer-10388", true);
    let sig = signed_bytes(&kp, &s, &d, MemoryLinkRelation::RelatedTo.as_str());
    conn.execute(
        "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from, \
         valid_until, observed_by, signature, attest_level) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            s,
            d,
            MemoryLinkRelation::RelatedTo.as_str(),
            TEST_CREATED_AT,
            TEST_VALID_FROM,
            TEST_VALID_UNTIL,
            kp.agent_id,
            sig,
            SELF_SIGNED
        ],
    )
    .expect("seed signed link");
    let env = build_full_envelope(&conn, "l2-10388", TEST_CREATED_AT).expect("export");
    assert_eq!(env.spec_version, SPEC_VERSION_V2);
    let json = serde_json::to_value(&env.links).expect("links json");
    let parsed: Vec<ShippedLinkShape> = serde_json::from_value(json).expect("shipped shape parses");
    let row = parsed.iter().find(|l| l.source_id == s).expect("row");
    assert_eq!(row.attest_level.as_deref(), Some(SELF_SIGNED));
}

// ── CLI legacy loop (#10393) ─────────────────────────────────────────────

#[expect(
    clippy::disallowed_methods,
    reason = "integration child: runs the ai-memory binary built from this repo (child env isolation: #10183)"
)]
fn cli(db: &Path) -> assert_cmd::Command {
    let mut cmd = assert_cmd::Command::cargo_bin("ai-memory").expect("binary");
    let audit = db.parent().expect("db dir").join("audit-sink");
    cmd.env("AI_MEMORY_NO_CONFIG", "1")
        .env("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0")
        .env("AI_MEMORY_AUDIT_DIR", audit)
        .env("AI_MEMORY_KEY_DIR", key_dir_sandbox::pin())
        .arg("--db")
        .arg(db);
    cmd
}

/// #10393: the CLI legacy (`{memories, links}`) import keeps a signed link's
/// bytes and proves its level at the destination, instead of re-deriving the
/// row through `create_link`.
#[test]
fn cli_legacy_import_keeps_link_bytes_and_proves_level_10393() {
    let (conn, db) = fresh_db("cli-legacy");
    drop(conn);
    let (s, d) = (uuid(17, 1), uuid(17, 2));
    let kp = agent("ai:cli-legacy-signer-10393", true);
    let sig = signed_bytes(&kp, &s, &d, MemoryLinkRelation::RelatedTo.as_str());
    let forged = live_link(&s, &d, &kp.agent_id, Some(sig.clone()), Some(SELF_SIGNED));
    let payload = serde_json::json!({
        "memories": [memory(&s), memory(&d)],
        "links": [forged],
    });
    let out = cli(&db)
        .arg("--json")
        .arg("import")
        .write_stdin(serde_json::to_vec(&payload).expect("payload"))
        .output()
        .expect("run import");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let conn = ai_memory::db::open(&db).expect("reopen");
    let row = link_row(&conn, "memory_links", &s, &d).expect("row restored");
    assert_eq!(row.attest_level.as_deref(), Some(SELF_SIGNED));
    assert_bytes_kept(&row, &kp.agent_id, &sig);
}

// ── SQLite admin import (#10393) ─────────────────────────────────────────

#[allow(clippy::needless_pass_by_value)]
fn admin_router(db_path: &Path, admin: &str) -> axum::Router {
    use ai_memory::config::{FeatureTier, ResolvedScoring, ResolvedTtl};
    use ai_memory::handlers::{ApiKeyState, AppState, Db};
    ai_memory::handlers::admin_role::mark_request_authn_configured(true);
    let conn = ai_memory::db::open(db_path).expect("reopen for AppState");
    let db: Db = Arc::new(tokio::sync::Mutex::new((
        conn,
        db_path.to_path_buf(),
        ResolvedTtl::default(),
        true,
    )));
    #[cfg(feature = "sal")]
    let store: Arc<dyn ai_memory::store::MemoryStore> =
        Arc::new(ai_memory::store::sqlite::SqliteStore::open(db_path).expect("open SqliteStore"));
    let app_state = AppState {
        db,
        resolved_ttl: std::sync::Arc::new(ai_memory::config::ResolvedTtl::default()),
        embedder: Arc::new(None),
        vector_index: Arc::new(tokio::sync::RwLock::new(None)),
        federation: Arc::new(None),
        tier_config: Arc::new(FeatureTier::Keyword.config()),
        scoring: Arc::new(ResolvedScoring::default()),
        profile: Arc::new(ai_memory::profile::Profile::core()),
        mcp_config: Arc::new(None),
        active_keypair: Arc::new(None),
        family_embeddings: Arc::new(tokio::sync::RwLock::new(Some(Vec::new()))),
        storage_backend: ai_memory::handlers::StorageBackend::Sqlite,
        #[cfg(feature = "sal")]
        store,
        llm: Arc::new(ai_memory::reload::SwappableLlm::new(None)),
        auto_tag_model: Arc::new(None),
        llm_call_timeout: Duration::from_secs(30),
        replay_cache: Arc::new(ai_memory::identity::replay::ReplayCache::default()),
        verify_require_nonce: false,
        federation_nonce_cache: Arc::new(
            ai_memory::identity::replay::FederationNonceCache::default(),
        ),
        autonomous_hooks: false,
        auto_tag_queue: None,
        atomise_queue: None,
        recall_obs_queue: None,
        recall_scope: Arc::new(None),
        deferred_audit_queue: Arc::new(None),
        admin_agent_ids: Arc::new(vec![admin.to_string()]),
        rule_cache: Arc::new(ai_memory::governance::rule_cache::RuleCache::new()),
        resolved_models: Arc::new(ai_memory::reload::Swappable::new(
            ai_memory::config::ResolvedModels::default(),
        )),
        runtime: ai_memory::runtime_context::RuntimeContext::global_arc(),
        max_page_size: ai_memory::handlers::MAX_BULK_SIZE,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        http_identity_mode: ai_memory::config::HttpIdentityMode::default(),
    };
    let api_key_state = ApiKeyState {
        key: None,
        mtls_enforced: false,
        enrolled_agent_keys: Arc::new(
            ai_memory::handlers::identity_binding::EnrolledAgentKeys::empty(),
        ),
        identity_mode: ai_memory::config::HttpIdentityMode::default(),
        ..Default::default()
    };
    ai_memory::build_router(api_key_state, app_state)
}

/// #10393: the SQLite `POST /api/v1/import` lane keeps a signed link's bytes,
/// proves its level, skips a forged one and lowers an unprovable one.
#[tokio::test]
async fn sqlite_admin_import_restores_links_through_the_funnel_10393() {
    use tower::ServiceExt as _;
    let (conn, db) = fresh_db("admin");
    drop(conn);
    let admin = "ops:admin-10393";
    let router = admin_router(&db, admin);
    let (a, b, c, e) = (uuid(18, 1), uuid(18, 2), uuid(18, 3), uuid(18, 4));
    let kp = agent("ai:admin-signer-10393", true);
    let rel = MemoryLinkRelation::RelatedTo.as_str();
    let genuine = live_link(
        &a,
        &b,
        &kp.agent_id,
        Some(signed_bytes(&kp, &a, &b, rel)),
        Some(SELF_SIGNED),
    );
    let forged = live_link(
        &a,
        &c,
        &kp.agent_id,
        Some(vec![1_u8; SIG_LEN]),
        Some(SELF_SIGNED),
    );
    let raised = live_link(&a, &e, &kp.agent_id, None, Some(SELF_SIGNED));
    let body = serde_json::json!({
        "memories": [memory(&a), memory(&b), memory(&c), memory(&e)],
        "links": [genuine, forged, raised],
    });
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/import")
        .header("content-type", "application/json")
        .header("x-agent-id", admin)
        .body(axum::body::Body::from(
            serde_json::to_vec(&body).expect("body"),
        ))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("response");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body bytes");
    let receipt: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    assert!(status.is_success(), "status {status} receipt {receipt}");
    let conn = ai_memory::db::open(&db).expect("reopen");
    let row = link_row(&conn, "memory_links", &a, &b).expect("genuine restored");
    assert_eq!(row.attest_level.as_deref(), Some(SELF_SIGNED));
    assert_bytes_kept(&row, &kp.agent_id, &signed_bytes(&kp, &a, &b, rel));
    assert!(
        link_row(&conn, "memory_links", &a, &c).is_none(),
        "forged never lands"
    );
    let low = link_row(&conn, "memory_links", &a, &e).expect("raised lands lowered");
    assert_eq!(low.attest_level.as_deref(), Some(UNSIGNED));
    assert_eq!(
        receipt[LOWERED_COUNTER].as_u64(),
        Some(1),
        "receipt {receipt}"
    );
    assert_eq!(
        receipt[FORGED_COUNTER].as_u64(),
        Some(1),
        "receipt {receipt}"
    );
}

// ── 3-agent vote (71472661) T-3 / T-5 / T-7 on SQLite ──────────────────

async fn post_import(
    router: axum::Router,
    admin: &str,
    body: &serde_json::Value,
) -> serde_json::Value {
    use tower::ServiceExt as _;
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/import")
        .header("content-type", "application/json")
        .header("x-agent-id", admin)
        .body(axum::body::Body::from(
            serde_json::to_vec(body).expect("body"),
        ))
        .expect("request");
    let resp = router.oneshot(req).await.expect("response");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("body bytes");
    let receipt: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    assert!(status.is_success(), "status {status} receipt {receipt}");
    receipt
}

/// The five link keys of an admin import receipt, read with their stable
/// types: four counts and a string list (T-7).
fn receipt_link_keys(receipt: &serde_json::Value) -> (u64, u64, u64, u64, Vec<String>) {
    let count = |key: &str| {
        receipt[key]
            .as_u64()
            .unwrap_or_else(|| panic!("{key} is a count in {receipt}"))
    };
    let warnings = receipt["link_warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("link_warnings is a list in {receipt}"))
        .iter()
        .map(|w| {
            w.as_str()
                .expect("each link warning is a string")
                .to_string()
        })
        .collect();
    (
        count("links_applied"),
        count("links_attest_lowered"),
        count("links_attest_forged_skipped"),
        count("links_refused"),
        warnings,
    )
}

/// T-3: `SqliteStore::restore_link` runs the attestation rule itself. A
/// self-declared top level with a signature that does not verify against the
/// enrolled key is skipped, and the same claim with no signature is stored
/// lowered, never at the level the caller supplied.
#[cfg(feature = "sal")]
#[tokio::test]
#[allow(
    clippy::await_holding_lock,
    reason = "the guard serialises the process-global lineage-DAG flag; the test runs on one thread"
)]
async fn sqlite_store_restore_link_ignores_the_claimed_level_10388() {
    use ai_memory::portability::link_restore::{LinkAdmission, LinkRestoreOutcome};
    use ai_memory::store::CallerContext;
    let _dag = dag(false);
    let (conn, db) = fresh_db("store-claim");
    let (s, d, e) = (uuid(21, 1), uuid(21, 2), uuid(21, 3));
    seed_endpoints(&conn, &[&s, &d, &e]);
    drop(conn);
    let store = ai_memory::store::sqlite::SqliteStore::open(&db).expect("open SqliteStore");
    let ctx = CallerContext::for_agent(CALLER);
    let kp = agent("ai:store-claim-10388", true);
    let top = "peer_attested";
    let forged = live_link(&s, &d, &kp.agent_id, Some(vec![3_u8; SIG_LEN]), Some(top));
    let claimed = live_link(&s, &e, &kp.agent_id, None, Some(top));
    let mut tally = LinkAdmission::default();
    let mut warnings = Vec::new();
    let first = store
        .restore_link(
            &ctx,
            &forged,
            ai_memory::portability::link_restore::LinkRestoreGates::Import,
            &mut tally,
            &mut warnings,
        )
        .await
        .expect("forged link is an outcome, not an error");
    let second = store
        .restore_link(
            &ctx,
            &claimed,
            ai_memory::portability::link_restore::LinkRestoreGates::Import,
            &mut tally,
            &mut warnings,
        )
        .await
        .expect("claimed link is restored");
    assert_eq!(first, LinkRestoreOutcome::ForgedSkipped);
    assert_eq!(second, LinkRestoreOutcome::Written);
    assert_eq!(
        (tally.lowered, tally.forged_skipped),
        (1, 1),
        "warnings {warnings:?}"
    );
    drop(store);
    let conn = ai_memory::db::open(&db).expect("reopen");
    assert!(
        link_row(&conn, "memory_links", &s, &d).is_none(),
        "forged never lands"
    );
    let row = link_row(&conn, "memory_links", &s, &e).expect("claimed lands");
    assert_eq!(
        row.attest_level.as_deref(),
        Some(UNSIGNED),
        "the claim never raises the level"
    );
}

/// T-5 / T-7: the SQLite admin receipt counts every link the request carried
/// exactly once (applied + lowered + forged + refused), with stable types.
#[tokio::test]
async fn sqlite_admin_receipt_accounts_for_every_link_10393() {
    let (conn, db) = fresh_db("admin-receipt");
    drop(conn);
    let admin = "ops:admin-receipt-10393";
    let router = admin_router(&db, admin);
    let (a, b, c, e) = (uuid(22, 1), uuid(22, 2), uuid(22, 3), uuid(22, 4));
    let kp = agent("ai:admin-receipt-10393", true);
    let rel = MemoryLinkRelation::RelatedTo.as_str();
    let links = vec![
        live_link(
            &a,
            &b,
            &kp.agent_id,
            Some(signed_bytes(&kp, &a, &b, rel)),
            Some(SELF_SIGNED),
        ),
        live_link(
            &a,
            &c,
            &kp.agent_id,
            Some(vec![1_u8; SIG_LEN]),
            Some(SELF_SIGNED),
        ),
        live_link(&a, &e, &kp.agent_id, None, Some(SELF_SIGNED)),
        live_link(&a, &a, &kp.agent_id, None, None),
    ];
    let total = links.len() as u64;
    let body = serde_json::json!({
        "memories": [memory(&a), memory(&b), memory(&c), memory(&e)],
        "links": links,
    });
    let receipt = post_import(router, admin, &body).await;
    let (applied, lowered, forged, refused, warnings) = receipt_link_keys(&receipt);
    assert_eq!(
        (applied, lowered, forged, refused),
        (1, 1, 1, 1),
        "receipt {receipt}"
    );
    assert_eq!(
        applied + lowered + forged + refused,
        total,
        "every link counted once"
    );
    assert_eq!(
        warnings.len(),
        3,
        "lowered, forged and refused are each named: {warnings:?}"
    );
}

/// T-7: an admin import that carried no links still emits all five keys,
/// zero and empty, on SQLite.
#[tokio::test]
async fn sqlite_admin_receipt_keys_are_stable_without_links_10393() {
    let (conn, db) = fresh_db("admin-empty");
    drop(conn);
    let admin = "ops:admin-empty-10393";
    let router = admin_router(&db, admin);
    let body = serde_json::json!({ "memories": [memory(&uuid(23, 1))] });
    let receipt = post_import(router, admin, &body).await;
    for key in ai_memory::portability::link_restore::LINK_RECEIPT_KEYS {
        assert!(receipt.get(key).is_some(), "{key} missing from {receipt}");
    }
    assert_eq!(
        receipt_link_keys(&receipt),
        (0, 0, 0, 0, Vec::new()),
        "receipt {receipt}"
    );
}

/// Conductor ruling on L-1: a Postgres-made bundle (an `unsigned` level sent)
/// and a SQLite-made bundle (the level omitted) of the same links land equal
/// rows on SQLite, through both the admin import and the portability import.
#[tokio::test]
#[allow(
    clippy::await_holding_lock,
    reason = "the guard serialises the process-global lineage-DAG flag across both lanes; the test runs on one thread"
)]
async fn sqlite_import_treats_unsigned_and_absent_levels_alike_10388() {
    let _dag = dag(false);
    let kp = agent("ai:unsigned-pin-10388", true);
    let (a, b, c) = (uuid(24, 1), uuid(24, 2), uuid(24, 3));
    let rel = MemoryLinkRelation::RelatedTo.as_str();
    let pg_made = vec![
        live_link(&a, &b, &kp.agent_id, None, Some(UNSIGNED)),
        live_link(
            &a,
            &c,
            &kp.agent_id,
            Some(signed_bytes(&kp, &a, &c, rel)),
            Some(UNSIGNED),
        ),
    ];
    let sqlite_made: Vec<MemoryLink> = pg_made
        .iter()
        .cloned()
        .map(|l| MemoryLink {
            attest_level: None,
            ..l
        })
        .collect();
    let rows = |conn: &Connection| {
        [(&a, &b), (&a, &c)]
            .map(|(s, d)| link_row(conn, "memory_links", s, d).expect("link landed"))
    };

    let mut admin_rows = Vec::new();
    for (tag, links) in [("pin-admin-pg", &pg_made), ("pin-admin-sq", &sqlite_made)] {
        let (conn, db) = fresh_db(tag);
        drop(conn);
        let admin = "ops:unsigned-pin-10388";
        let mut body = serde_json::json!({
            "memories": [memory(&a), memory(&b), memory(&c)],
            "links": links,
        });
        if links[0].attest_level.is_none() {
            for l in body["links"].as_array_mut().expect("links") {
                l.as_object_mut().expect("link").remove("attest_level");
            }
        }
        let receipt = post_import(admin_router(&db, admin), admin, &body).await;
        assert_eq!(
            receipt["links_attest_lowered"].as_u64(),
            Some(0),
            "{receipt}"
        );
        admin_rows.push(rows(&ai_memory::db::open(&db).expect("reopen")));
    }
    assert_eq!(
        admin_rows[0], admin_rows[1],
        "admin import: absent landed differently"
    );
    assert_eq!(admin_rows[0][0].attest_level.as_deref(), Some(UNSIGNED));

    let mut portable_rows = Vec::new();
    for (tag, links) in [("pin-port-pg", &pg_made), ("pin-port-sq", &sqlite_made)] {
        let (conn, _) = fresh_db(tag);
        seed_endpoints(&conn, &[&a, &b, &c]);
        import_full_envelope(&conn, &envelope(links.clone(), Vec::new()), &opts())
            .expect("import lands");
        portable_rows.push(rows(&conn));
    }
    assert_eq!(
        portable_rows[0], portable_rows[1],
        "portability import: absent landed differently"
    );
    assert_eq!(
        admin_rows[0], portable_rows[0],
        "the admin and portability lanes agree"
    );
}

// ── 3-agent vote (71472661) T-4: only the admin import reaches restore mode ──

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// T-4 (structural): the store's restore mode is reached only through the
/// two admin-import loops in `link_restore.rs`, which only
/// `handlers::admin::import_memories` calls, after its `require_admin` gate.
/// Wrapper stores forward and the default-body unit test probes. The one
/// other caller is #10414 F3: `migrate::phase_links`, the operator's local
/// cross-backend copy (it opens both stores itself; no route reaches it),
/// and only under the `LinkRestoreGates::Migration` gate set. Nothing else
/// calls `restore_link`.
#[test]
fn only_the_admin_import_reaches_restore_mode_10388() {
    const LINK_RESTORE_RS: &str = "crates/ai-memory-engine/src/portability/link_restore.rs";
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for ws_src in ai_memory::workspace_paths::workspace_source_roots(root) {
        rust_sources(&ws_src, &mut files);
    }
    let mut loop_callers = Vec::new();
    let mut import_rows_callers = Vec::new();
    let mut migrate_calls = 0_usize;
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read source");
        let rel = file
            .strip_prefix(root)
            .expect("under root")
            .to_string_lossy()
            .replace('\\', "/");
        let test_start = text.find("#[cfg(test)]").unwrap_or(text.len());
        let phase_links = text.find("async fn phase_links(").map(|start| {
            let end = text[start + 1..]
                .find("\nasync fn ")
                .or_else(|| text[start + 1..].find("\nfn "))
                .map_or(text.len(), |i| start + 1 + i);
            (start, end)
        });
        for (at, _) in text.match_indices(".restore_link(") {
            let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
            let line = text[line_start..].lines().next().unwrap_or_default().trim();
            let call = &text[at..text.len().min(at + 200)];
            let in_migrate_phase = rel == "crates/ai-memory-store-sqlite/src/migrate.rs"
                && phase_links.is_some_and(|(start, end)| at > start && at < end)
                && call
                    .split_once(')')
                    .is_some_and(|(args, _)| args.contains("LinkRestoreGates::Migration"));
            if in_migrate_phase {
                migrate_calls += 1;
            }
            let forwards = text[..at].trim_end().ends_with("self.inner");
            let allowed = rel == LINK_RESTORE_RS || forwards || in_migrate_phase;
            assert!(
                allowed,
                "{rel}: `{line}` reaches restore mode outside the admin import"
            );
        }
        for name in ["restore_links_via_store(", "restore_links_on_conn("] {
            for (at, _) in text.match_indices(name) {
                let fn_def = text[..at].ends_with("fn ");
                let is_def_site = fn_def
                    && (rel == LINK_RESTORE_RS
                        || (name == "restore_links_on_conn("
                            && rel
                                == "crates/ai-memory-store-sqlite/src/storage/portability_link_restore_sqlite.rs"));
                if !is_def_site {
                    loop_callers.push((rel.clone(), at));
                }
            }
        }
        for (at, _) in text.match_indices(".import_rows(") {
            let forwards = text[..at].trim_end().ends_with("self.inner");
            if !forwards && at < test_start {
                import_rows_callers.push((rel.clone(), at));
            }
        }
    }
    assert_eq!(
        migrate_calls, 1,
        "migrate::phase_links restores links through restore_link under the Migration gates"
    );
    assert!(
        !loop_callers.is_empty(),
        "the admin import no longer calls the link loops"
    );
    let admin = std::fs::read_to_string(root.join("crates/ai-memory-http/src/admin/import.rs"))
        .expect("admin.rs");
    let start = admin
        .find("pub async fn import_memories(")
        .expect("import_memories");
    let end = admin[start + 1..]
        .find("\npub async fn ")
        .map_or(admin.len(), |i| start + 1 + i);
    let gate = admin[start..end]
        .find("require_admin(&app, &headers, \"import_memories\")")
        .map(|i| start + i)
        .expect("import_memories keeps its require_admin gate");
    let sqlite = std::fs::read_to_string(
        root.join("crates/ai-memory-store-sqlite/src/sqlite/quarantine_archive.rs"),
    )
    .expect("quarantine_archive.rs");
    let sqlite_import_start = sqlite
        .find("async fn import_rows_impl(")
        .expect("SqliteStore::import_rows_impl");
    let sqlite_import_end = sqlite[sqlite_import_start + 1..]
        .find("\n    pub(super) async fn ")
        .or_else(|| sqlite[sqlite_import_start + 1..].find("\n    pub(super) fn "))
        .map_or(sqlite.len(), |i| sqlite_import_start + 1 + i);
    let mut sqlite_import_calls = 0_usize;
    for (rel, at) in &loop_callers {
        if rel == "crates/ai-memory-store-sqlite/src/sqlite/quarantine_archive.rs" {
            assert!(
                *at > sqlite_import_start && *at < sqlite_import_end,
                "a link loop call in sqlite.rs sits outside SqliteStore::import_rows"
            );
            sqlite_import_calls += 1;
            continue;
        }
        assert_eq!(
            rel, "crates/ai-memory-http/src/admin/import.rs",
            "a link loop is called outside the admin import"
        );
        assert!(
            *at > gate && *at < end,
            "a link loop call in admin.rs sits outside import_memories behind its gate"
        );
    }
    if sqlite_import_calls > 0 {
        assert!(
            !import_rows_callers.is_empty(),
            "SqliteStore::import_rows calls restore_links_on_conn but has no caller"
        );
        for (rel, at) in &import_rows_callers {
            assert_eq!(
                rel, "crates/ai-memory-http/src/admin/import.rs",
                "import_rows (which restores links) is called outside the admin import"
            );
            assert!(
                *at > gate && *at < end,
                "import_rows call in admin.rs sits outside import_memories behind its gate"
            );
        }
    }
}

/// T-4 (behavioral): the ordinary link route refuses the restore-mode fields
/// (a claimed level, carried signature bytes) and writes nothing, and a
/// non-admin import is refused before any link is written.
#[tokio::test]
async fn ordinary_routes_cannot_reach_restore_mode_10388() {
    use tower::ServiceExt as _;
    let (conn, db) = fresh_db("t4-routes");
    let (a, b) = (uuid(25, 1), uuid(25, 2));
    seed_endpoints(&conn, &[&a, &b]);
    drop(conn);
    let admin = "ops:admin-t4-10388";
    let router = admin_router(&db, admin);
    let kp = agent("ai:t4-signer-10388", true);
    let rel = MemoryLinkRelation::RelatedTo.as_str();
    let link = live_link(
        &a,
        &b,
        &kp.agent_id,
        Some(signed_bytes(&kp, &a, &b, rel)),
        Some("peer_attested"),
    );
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/links")
        .header("content-type", "application/json")
        .header("x-agent-id", admin)
        .body(axum::body::Body::from(
            serde_json::to_vec(&link).expect("body"),
        ))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("response");
    assert_eq!(
        resp.status(),
        axum::http::StatusCode::BAD_REQUEST,
        "restore fields refused"
    );

    let body = serde_json::json!({ "memories": [], "links": [link] });
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/import")
        .header("content-type", "application/json")
        .header("x-agent-id", "ai:not-an-admin-10388")
        .body(axum::body::Body::from(
            serde_json::to_vec(&body).expect("body"),
        ))
        .expect("request");
    let resp = router.oneshot(req).await.expect("response");
    assert!(
        resp.status().is_client_error(),
        "a non-admin import is refused, got {}",
        resp.status()
    );
    let conn = ai_memory::db::open(&db).expect("reopen");
    assert!(
        link_row(&conn, "memory_links", &a, &b).is_none(),
        "no route wrote the link"
    );
}

/// T-8 (3-agent vote (71472661)): every in-repo consumer of the
/// `POST /api/v1/import` receipt accepts the link keys. The Python SDK hands
/// the body back as a plain mapping (`sdk/python/ai_memory/client.py`
/// `import_`, `async_client.py` `import_`), and its offline test
/// `sdk/python/tests/test_import_receipt_10388.py` feeds a receipt carrying
/// every key through both clients. This pins that the SDK test names every
/// key the daemon emits, so a new key cannot ship unexercised there, and that
/// no receipt reader in the tree refuses unknown keys.
#[test]
fn import_receipt_consumers_accept_the_link_keys_10388() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sdk_test =
        std::fs::read_to_string(root.join("sdk/python/tests/test_import_receipt_10388.py"))
            .expect("the SDK receipt test exists");
    for key in ai_memory::portability::link_restore::LINK_RECEIPT_KEYS {
        assert!(
            sdk_test.contains(&format!("\"{key}\"")),
            "the SDK receipt test omits {key}"
        );
    }
    for client in [
        "sdk/python/ai_memory/client.py",
        "sdk/python/ai_memory/async_client.py",
    ] {
        let text = std::fs::read_to_string(root.join(client)).expect("SDK client");
        let at = text
            .find("def import_(")
            .unwrap_or_else(|| panic!("{client}: import_"));
        let sig = text[at..].lines().next().unwrap_or_default();
        assert!(
            sig.contains("-> dict[str, Any]"),
            "{client}: import_ returns a typed model: {sig}"
        );
    }
}

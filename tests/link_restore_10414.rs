// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10414 round 1 — the ONE rule and the ONE write for every lane that brings
//! a link in from outside data (portability import, admin import, migrate).
//!
//! 3-agent vote (71472661): the stored `attest_level` is the level the
//! DESTINATION proves, derived from WHICH destination-held key verified the
//! signature (its own key: `self_signed`; another enrolled key:
//! `peer_attested`), never the claim (M-2, V-5); a forged signature writes
//! nothing whatever the claim (N-3); an ignored insert is "applied" only when
//! the stored row equals the exported row, otherwise it is counted
//! `links_conflict_kept` and the stored row stays byte-identical (M-1, V-1,
//! V-3); the receipt keys sum to the exported count (V-6); a link with no
//! `created_at` is refused with its exact reason (N-1); migrate copies links
//! through the same rule (F3, #10420); the link warnings are capped with the
//! counts exact (LOW).
//!
//! Every cell is written against the API the base already had
//! (`import_full_envelope`, `migrate::migrate` and the serialized report
//! keys), so it compiles on the base and is red there.

#![allow(clippy::too_many_lines, clippy::doc_markdown)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use ai_memory::identity::keypair::{self, AgentKeypair};
use ai_memory::identity::sign::{self, SignableLink};
use ai_memory::models::{Memory, MemoryKind, MemoryLink, MemoryLinkRelation, Tier};
use ai_memory::portability::dto::ArchivedMemoryLinkDto;
use ai_memory::portability::emit::{ExportEnvelope, SPEC_VERSION_V2};
use ai_memory::portability::hex_bytes::HexBytes;
use ai_memory::portability::import::{ImportOptions, ImportReport, import_full_envelope};
use rusqlite::Connection;

#[path = "common/key_dir_sandbox.rs"]
mod key_dir_sandbox;

#[cfg(feature = "sal-postgres")]
mod common;

const CALLER: &str = "ai:importer-10414";
const NAMESPACE: &str = "link-restore-10414";
const CREATED_AT: &str = "2026-11-01T00:00:00+00:00";
const VALID_FROM: &str = "2026-11-02T00:00:00+00:00";
const VALID_UNTIL: &str = "2026-12-31T00:00:00+00:00";
const ARCHIVED_AT: &str = "2026-11-03T00:00:00+00:00";
const UNSIGNED: &str = "unsigned";
const SELF_SIGNED: &str = "self_signed";
const PEER_ATTESTED: &str = "peer_attested";
const DAEMON_SIGNED: &str = "daemon_signed";
const NOT_A_LEVEL: &str = "not_a_level_10414";
const LOWERED: &str = "links_attest_lowered";
const FORGED: &str = "links_attest_forged_skipped";
const RELABELED: &str = "links_attest_relabeled";
const CONFLICT_KEPT: &str = "links_conflict_kept";
/// The kept-conflict warning phrase (`link_restore::LINK_CONFLICT_PHRASE`).
const CONFLICT_PHRASE: &str =
    "a DIFFERENT row already holds this (source_id, target_id, relation) at the destination";
/// The level-only conflict detail (V-2).
const LEVEL_ONLY_PHRASE: &str = "only attest_level differs";
/// `link_restore::LINK_NO_CREATED_AT`.
const NO_CREATED_AT: &str = "the link carries no created_at";

static DAG_LOCK: Mutex<()> = Mutex::new(());

fn dag_off() -> MutexGuard<'static, ()> {
    let guard = DAG_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    ai_memory::config::set_lineage_dag(false);
    guard
}

fn scratch_root() -> PathBuf {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".local-runs")
        .join("issue-10414-link-restore");
    std::fs::create_dir_all(&root).expect("scratch root under .local-runs");
    root
}

fn fresh_path(tag: &str) -> PathBuf {
    let dir = tempfile::Builder::new()
        .prefix(tag)
        .tempdir_in(scratch_root())
        .expect("tempdir under .local-runs");
    let kept = dir.keep();
    let path = kept.join("db.sqlite");
    drop(ai_memory::db::open(&path).expect("init db"));
    path
}

fn fresh_db(tag: &str) -> Connection {
    ai_memory::db::open(&fresh_path(tag)).expect("open db")
}

fn uuid(tag: u32, i: usize) -> String {
    format!("{tag:08x}-0000-4000-8000-{i:012x}")
}

fn memory(id: &str) -> Memory {
    Memory {
        id: id.into(),
        tier: Tier::Long,
        namespace: NAMESPACE.into(),
        title: format!("endpoint {id}"),
        content: format!("endpoint body {id}"),
        source: "import".into(),
        priority: 5,
        confidence: 1.0,
        created_at: CREATED_AT.into(),
        updated_at: CREATED_AT.into(),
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
        source: "issue-10414-test".into(),
        exported_at: CREATED_AT.into(),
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

/// Which key the destination holds for the link's `observed_by`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyCase {
    /// The link carries no signature at all.
    NoSignature,
    /// Signed, but the destination holds no key for the observer.
    NoKey,
    /// The destination holds the observer's private key (its own key).
    Own,
    /// The destination holds only the observer's public key (a peer).
    Peer,
}

impl KeyCase {
    const ALL: [Self; 4] = [Self::NoSignature, Self::NoKey, Self::Own, Self::Peer];
}

/// A fresh keypair saved into the pinned destination key directory as the
/// key case says.
fn signer(agent_id: &str, case: KeyCase) -> AgentKeypair {
    let dir = key_dir_sandbox::pin();
    let kp = keypair::generate(agent_id).expect("generate keypair");
    match case {
        KeyCase::NoSignature | KeyCase::NoKey => {}
        KeyCase::Own => keypair::save(&kp, dir).expect("save own keypair"),
        KeyCase::Peer => keypair::save_public_only(&kp, dir).expect("enrol peer key"),
    }
    kp
}

fn signed_bytes(kp: &AgentKeypair, src: &str, dst: &str) -> Vec<u8> {
    sign::sign(
        kp,
        &SignableLink {
            src_id: src,
            dst_id: dst,
            relation: MemoryLinkRelation::RelatedTo.as_str(),
            observed_by: Some(kp.agent_id.as_str()),
            created_at: Some(CREATED_AT),
            valid_from: Some(VALID_FROM),
            valid_until: Some(VALID_UNTIL),
        },
    )
    .expect("sign link")
}

fn forged(mut sig: Vec<u8>) -> Vec<u8> {
    if let Some(first) = sig.first_mut() {
        *first ^= 0xff;
    }
    sig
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
        created_at: CREATED_AT.into(),
        signature: sig,
        observed_by: Some(observed_by.into()),
        valid_from: Some(VALID_FROM.into()),
        valid_until: Some(VALID_UNTIL.into()),
        attest_level: claim.map(str::to_string),
        source_cid: None,
        target_cid: None,
    }
}

fn archived_link(src: &str, dst: &str, created_at: &str) -> ArchivedMemoryLinkDto {
    ArchivedMemoryLinkDto {
        source_id: src.into(),
        target_id: dst.into(),
        relation: MemoryLinkRelation::RelatedTo.as_str().into(),
        created_at: created_at.into(),
        valid_from: Some(VALID_FROM.into()),
        valid_until: Some(VALID_UNTIL.into()),
        observed_by: None,
        signature: None::<Vec<u8>>.map(HexBytes),
        attest_level: None,
        archived_at: ARCHIVED_AT.into(),
        source_cid: None,
        target_cid: None,
    }
}

/// Every column of one stored link row, read straight from the table.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredRow {
    created_at: String,
    attest_level: Option<String>,
    signature: Option<Vec<u8>>,
    observed_by: Option<String>,
    valid_from: Option<String>,
    valid_until: Option<String>,
    source_cid: Option<String>,
    target_cid: Option<String>,
}

fn stored_row(conn: &Connection, src: &str, dst: &str) -> Option<StoredRow> {
    conn.query_row(
        "SELECT created_at, attest_level, signature, observed_by, valid_from, valid_until, \
         source_cid, target_cid FROM memory_links WHERE source_id = ?1 AND target_id = ?2",
        rusqlite::params![src, dst],
        |r| {
            Ok(StoredRow {
                created_at: r.get(0)?,
                attest_level: r.get(1)?,
                signature: r.get(2)?,
                observed_by: r.get(3)?,
                valid_from: r.get(4)?,
                valid_until: r.get(5)?,
                source_cid: r.get(6)?,
                target_cid: r.get(7)?,
            })
        },
    )
    .ok()
}

/// A serialized report key; an absent key reads as `u64::MAX` so a base that
/// lacks the key is red, never green.
fn key(report: &serde_json::Value, name: &str) -> u64 {
    report[name].as_u64().unwrap_or(u64::MAX)
}

fn import_value(report: &ImportReport) -> serde_json::Value {
    serde_json::to_value(report).expect("report serializes")
}

/// What the destination stores and counts for one (key case, claim) row.
#[derive(Debug, PartialEq, Eq)]
struct Expect {
    level: &'static str,
    lowered: u64,
    relabeled: u64,
}

const fn kept(level: &'static str) -> Expect {
    Expect {
        level,
        lowered: 0,
        relabeled: 0,
    }
}

const LOWERED_ROW: Expect = Expect {
    level: UNSIGNED,
    lowered: 1,
    relabeled: 0,
};

const fn relabeled(level: &'static str) -> Expect {
    Expect {
        level,
        lowered: 0,
        relabeled: 1,
    }
}

/// The expected column, written by hand (never derived from the code).
fn expected(case: KeyCase, claim: Option<&str>) -> Expect {
    match (case, claim) {
        (_, None | Some(UNSIGNED)) => kept(UNSIGNED),
        (KeyCase::Own, Some(SELF_SIGNED)) => kept(SELF_SIGNED),
        (KeyCase::Own, Some(PEER_ATTESTED)) => relabeled(SELF_SIGNED),
        (KeyCase::Peer, Some(SELF_SIGNED)) => relabeled(PEER_ATTESTED),
        (KeyCase::Peer, Some(PEER_ATTESTED)) => kept(PEER_ATTESTED),
        // No signature, no enrolled key, or a claim the key cannot back
        // (daemon_signed, an unknown level): lowered to unsigned.
        (_, Some(_)) => LOWERED_ROW,
    }
}

const CLAIMS: [Option<&str>; 6] = [
    None,
    Some(UNSIGNED),
    Some(SELF_SIGNED),
    Some(PEER_ATTESTED),
    Some(DAEMON_SIGNED),
    Some(NOT_A_LEVEL),
];

/// M-2 / V-5: every claim against every key case. The level is derived from
/// WHICH destination-held key verified (own key: `self_signed`; an enrolled
/// peer key: `peer_attested`); a claim that disagrees is relabeled and
/// counted, a claim the destination cannot prove is lowered and counted.
#[test]
fn every_claim_against_every_key_case_lands_at_the_proven_level_10414() {
    let _dag = dag_off();
    let conn = fresh_db("m2-table");
    let mut i = 0_usize;
    let mut failures = Vec::new();
    for case in KeyCase::ALL {
        for claim in CLAIMS {
            i += 1;
            let (s, d) = (uuid(0x1041_4001, 2 * i), uuid(0x1041_4001, 2 * i + 1));
            seed_endpoints(&conn, &[&s, &d]);
            let kp = signer(&format!("ai:m2-table-{i}-10414"), case);
            let sig = match case {
                KeyCase::NoSignature => None,
                KeyCase::NoKey | KeyCase::Own | KeyCase::Peer => Some(signed_bytes(&kp, &s, &d)),
            };
            let env = envelope(
                vec![live_link(&s, &d, &kp.agent_id, sig, claim)],
                Vec::new(),
            );
            let report = import_full_envelope(&conn, &env, &opts()).expect("import lands");
            let value = import_value(&report);
            let want = expected(case, claim);
            let got = Expect {
                level: match stored_row(&conn, &s, &d)
                    .and_then(|r| r.attest_level)
                    .as_deref()
                {
                    Some(UNSIGNED) => UNSIGNED,
                    Some(SELF_SIGNED) => SELF_SIGNED,
                    Some(PEER_ATTESTED) => PEER_ATTESTED,
                    Some(DAEMON_SIGNED) => DAEMON_SIGNED,
                    Some(_) => "other",
                    None => "absent",
                },
                lowered: key(&value, LOWERED),
                relabeled: key(&value, RELABELED),
            };
            if got != want || report.links != 1 || key(&value, FORGED) != 0 {
                failures.push(format!(
                    "{case:?} claim {claim:?}: want {want:?}, got {got:?}, links {}",
                    report.links
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "rows off the table:\n{}",
        failures.join("\n")
    );
}

/// N-3: a signature that does not verify against the destination-held key is
/// skipped and counted whatever the claim, including an absent and an
/// `unsigned` claim; nothing is written.
#[test]
fn a_forged_signature_is_skipped_whatever_the_claim_10414() {
    let _dag = dag_off();
    let conn = fresh_db("n3-forged");
    let mut i = 0_usize;
    for case in [KeyCase::Own, KeyCase::Peer] {
        for claim in CLAIMS {
            i += 1;
            let (s, d) = (uuid(0x1041_4002, 2 * i), uuid(0x1041_4002, 2 * i + 1));
            seed_endpoints(&conn, &[&s, &d]);
            let kp = signer(&format!("ai:n3-forged-{i}-10414"), case);
            let sig = forged(signed_bytes(&kp, &s, &d));
            let env = envelope(
                vec![live_link(&s, &d, &kp.agent_id, Some(sig), claim)],
                Vec::new(),
            );
            let report = import_full_envelope(&conn, &env, &opts()).expect("import lands");
            let value = import_value(&report);
            assert_eq!(
                (report.links, key(&value, FORGED)),
                (0, 1),
                "{case:?} claim {claim:?}: a forged link is skipped and counted"
            );
            assert!(
                stored_row(&conn, &s, &d).is_none(),
                "{case:?} claim {claim:?}: a forged link writes nothing"
            );
        }
    }
}

/// M-1 / V-1 / V-2 / V-3: a restore to a fresh destination stores a signed
/// link `unsigned`; re-importing after the key is enrolled finds a row that
/// differs in `attest_level` only. It is NOT counted applied: it is counted
/// `links_conflict_kept`, the warning names the level-only case, and the
/// stored row is byte-identical before and after (no UPDATE).
#[test]
fn a_conflicting_reimport_is_kept_counted_and_never_updated_10414() {
    let _dag = dag_off();
    let conn = fresh_db("m1-conflict");
    let (s, d) = (uuid(0x1041_4003, 1), uuid(0x1041_4003, 2));
    seed_endpoints(&conn, &[&s, &d]);
    let kp = signer("ai:m1-late-signer-10414", KeyCase::NoKey);
    let sig = signed_bytes(&kp, &s, &d);
    let env = envelope(
        vec![live_link(
            &s,
            &d,
            &kp.agent_id,
            Some(sig),
            Some(SELF_SIGNED),
        )],
        Vec::new(),
    );
    let first = import_full_envelope(&conn, &env, &opts()).expect("first import");
    assert_eq!(key(&import_value(&first), LOWERED), 1);
    let before = stored_row(&conn, &s, &d).expect("row present");
    assert_eq!(before.attest_level.as_deref(), Some(UNSIGNED));

    keypair::save(&kp, key_dir_sandbox::pin()).expect("enrol late");
    let second = import_full_envelope(&conn, &env, &opts()).expect("second import");
    let value = import_value(&second);
    assert_eq!(
        (second.links, key(&value, CONFLICT_KEPT)),
        (0, 1),
        "a differing stored row is kept and counted, never applied"
    );
    let conflict = second
        .warnings
        .iter()
        .find(|w| w.contains(CONFLICT_PHRASE))
        .expect("the kept conflict is named in the warnings");
    assert!(
        conflict.contains(LEVEL_ONLY_PHRASE),
        "the warning names the level-only case: {conflict}"
    );
    assert_eq!(
        stored_row(&conn, &s, &d).expect("row present"),
        before,
        "the stored row is byte-identical after a conflicting import"
    );

    // An identical re-import (nothing changed) is applied, not a conflict.
    let other = envelope(
        vec![live_link(&s, &d, &kp.agent_id, None, Some(UNSIGNED))],
        Vec::new(),
    );
    let third = import_full_envelope(&conn, &other, &opts()).expect("third import");
    assert_eq!(
        key(&import_value(&third), CONFLICT_KEPT),
        1,
        "a row differing in signature is a kept conflict too"
    );
    assert_eq!(stored_row(&conn, &s, &d).expect("row present"), before);
}

/// V-6 / T-5: every exported link lands in exactly one receipt key, so the
/// keys sum to the exported count, on a bundle that mixes a new link, a
/// forged one, a kept conflict and an endpoint-less one.
#[test]
fn the_receipt_keys_sum_to_the_exported_count_10414() {
    let _dag = dag_off();
    let conn = fresh_db("v6-sum");
    let ids: Vec<String> = (0..8).map(|i| uuid(0x1041_4004, i)).collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    seed_endpoints(&conn, &refs[..7]);
    let peer = signer("ai:v6-peer-10414", KeyCase::Peer);
    let conflict_pair = (refs[4], refs[5]);
    let seed = envelope(
        vec![live_link(
            conflict_pair.0,
            conflict_pair.1,
            &peer.agent_id,
            None,
            None,
        )],
        Vec::new(),
    );
    import_full_envelope(&conn, &seed, &opts()).expect("seed the conflicting row");

    let links = vec![
        live_link(
            refs[0],
            refs[1],
            &peer.agent_id,
            Some(signed_bytes(&peer, refs[0], refs[1])),
            Some(PEER_ATTESTED),
        ),
        live_link(
            refs[1],
            refs[2],
            &peer.agent_id,
            Some(forged(signed_bytes(&peer, refs[1], refs[2]))),
            None,
        ),
        live_link(refs[2], refs[3], &peer.agent_id, None, Some(SELF_SIGNED)),
        live_link(
            conflict_pair.0,
            conflict_pair.1,
            &peer.agent_id,
            Some(signed_bytes(&peer, conflict_pair.0, conflict_pair.1)),
            Some(PEER_ATTESTED),
        ),
        live_link(refs[6], refs[7], &peer.agent_id, None, None),
    ];
    let exported = u64::try_from(links.len()).expect("small");
    let report =
        import_full_envelope(&conn, &envelope(links, Vec::new()), &opts()).expect("import lands");
    let value = import_value(&report);
    let missing = key(&value, "links_skipped_missing_endpoint");
    let parts = [
        u64::try_from(report.links).expect("small"),
        key(&value, FORGED),
        key(&value, CONFLICT_KEPT),
        missing,
    ];
    assert_eq!(
        parts,
        [2, 1, 1, 1],
        "applied, forged, conflict-kept, missing endpoint"
    );
    assert_eq!(
        parts.iter().sum::<u64>(),
        exported,
        "the receipt keys sum to the exported count"
    );
    assert_eq!(
        key(&value, LOWERED),
        1,
        "the hand-raised link is lowered and applied"
    );
}

/// N-1: a link with an empty `created_at` is refused with the exact reason on
/// the live and the archived lane, and the import applies nothing.
#[test]
fn a_link_without_created_at_is_refused_with_its_reason_10414() {
    let _dag = dag_off();
    let conn = fresh_db("n1-created-at");
    let (s, d) = (uuid(0x1041_4005, 1), uuid(0x1041_4005, 2));
    seed_endpoints(&conn, &[&s, &d]);
    let mut live = live_link(&s, &d, "ai:n1-10414", None, None);
    live.created_at = String::new();
    let err = import_full_envelope(&conn, &envelope(vec![live], Vec::new()), &opts())
        .expect_err("a live link without created_at is refused");
    assert!(
        format!("{err:#}").contains(NO_CREATED_AT),
        "the live refusal names its reason: {err:#}"
    );
    assert!(stored_row(&conn, &s, &d).is_none(), "nothing applied");

    let err = import_full_envelope(
        &conn,
        &envelope(Vec::new(), vec![archived_link(&s, &d, "")]),
        &opts(),
    )
    .expect_err("an archived link without created_at is refused");
    assert!(
        format!("{err:#}").contains(NO_CREATED_AT),
        "the archived refusal names its reason: {err:#}"
    );
}

// ── F3 (#10420): migrate copies links through the ONE rule ───────────────

/// `ai_memory::migrate` and `ai_memory::store` exist under the `sal` feature
/// only, so the migrate cells live here (CI runs them under `sal` and
/// `sal-postgres`).
#[cfg(feature = "sal")]
mod migrate_cells {
    use super::*;
    use std::path::Path;

    /// `link_restore::LINK_WARNINGS_CAP`.
    const WARNINGS_CAP: usize = 1_000;

    /// The three links of the F3 corpus in the source store: a genuinely signed
    /// one, a forged one and a hand-raised one (claim edited, no signature).
    struct F3Corpus {
        signed: (String, String),
        forged: (String, String),
        raised: (String, String),
    }

    fn raw_link(
        conn: &Connection,
        (src, dst): (&str, &str),
        observed_by: &str,
        sig: Option<&[u8]>,
        level: &str,
    ) {
        conn.execute(
            "INSERT INTO memory_links (source_id, target_id, relation, created_at, valid_from, \
         valid_until, observed_by, signature, attest_level) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![
                src,
                dst,
                MemoryLinkRelation::RelatedTo.as_str(),
                CREATED_AT,
                VALID_FROM,
                VALID_UNTIL,
                observed_by,
                sig,
                level
            ],
        )
        .expect("seed source link");
    }

    /// Seeds the source database file: four endpoints and the three links.
    fn seed_f3_source(path: &Path, tag: u32) -> F3Corpus {
        let conn = ai_memory::db::open(path).expect("open source");
        let ids: Vec<String> = (0..4).map(|i| uuid(tag, i)).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        seed_endpoints(&conn, &refs);
        let own = signer(&format!("ai:f3-own-{tag:x}-10414"), KeyCase::Own);
        let sig = signed_bytes(&own, refs[0], refs[1]);
        raw_link(
            &conn,
            (refs[0], refs[1]),
            &own.agent_id,
            Some(&sig),
            SELF_SIGNED,
        );
        let bad = forged(signed_bytes(&own, refs[1], refs[2]));
        raw_link(
            &conn,
            (refs[1], refs[2]),
            &own.agent_id,
            Some(&bad),
            SELF_SIGNED,
        );
        // The schema CHECK refuses `self_signed` / `peer_attested` without a
        // 64-byte signature, so the hand-raised row carries a well-formed
        // signature by a key the destination never enrolled: the claim is
        // one the destination cannot prove.
        let stranger = signer(&format!("ai:f3-stranger-{tag:x}-10414"), KeyCase::NoKey);
        let stranger_sig = signed_bytes(&stranger, refs[2], refs[3]);
        raw_link(
            &conn,
            (refs[2], refs[3]),
            &stranger.agent_id,
            Some(&stranger_sig),
            SELF_SIGNED,
        );
        F3Corpus {
            signed: (ids[0].clone(), ids[1].clone()),
            forged: (ids[1].clone(), ids[2].clone()),
            raised: (ids[2].clone(), ids[3].clone()),
        }
    }

    fn migration_value(report: &ai_memory::migrate::MigrationReport) -> serde_json::Value {
        serde_json::to_value(report).expect("migration report serializes")
    }

    /// Every read link lands in exactly one of the five outcome keys.
    fn assert_migration_sum(value: &serde_json::Value, want: [u64; 4], leg: &str) {
        let parts = [
            key(value, "links_written"),
            key(value, "links_skipped"),
            key(value, CONFLICT_KEPT),
            key(value, FORGED),
        ];
        assert_eq!(
            parts, want,
            "{leg}: written, skipped, conflict-kept, forged"
        );
        assert_eq!(
            value["errors"].as_array().map_or(usize::MAX, Vec::len),
            0,
            "{leg}: no errors: {}",
            value["errors"]
        );
        assert_eq!(
            parts.iter().sum::<u64>(),
            key(value, "links_read"),
            "{leg}: the outcome keys sum to links_read"
        );
    }

    fn assert_f3_levels(conn: &Connection, corpus: &F3Corpus, leg: &str) {
        let level = |(s, d): &(String, String)| stored_row(conn, s, d).map(|r| r.attest_level);
        assert_eq!(
            level(&corpus.signed),
            Some(Some(SELF_SIGNED.to_string())),
            "{leg}: the proven link keeps its level"
        );
        assert_eq!(
            level(&corpus.forged),
            None,
            "{leg}: the forged link is not written"
        );
        assert_eq!(
            level(&corpus.raised),
            Some(Some(UNSIGNED.to_string())),
            "{leg}: the hand-raised link lands unsigned"
        );
    }

    /// F3: SQLite to SQLite, then the same again (an idempotent re-run).
    #[tokio::test]
    async fn migrate_routes_links_through_the_restore_rule_sqlite_10414() {
        use ai_memory::store::sqlite::SqliteStore;
        let src_path = fresh_path("f3-src");
        let dst_path = fresh_path("f3-dst");
        let corpus = seed_f3_source(&src_path, 0x1041_4006);
        let src = SqliteStore::open(&src_path).expect("open source store");
        let dst = SqliteStore::open(&dst_path).expect("open destination store");

        let first = ai_memory::migrate::migrate(&src, &dst, 10, None, false).await;
        let value = migration_value(&first);
        assert_migration_sum(&value, [2, 0, 0, 1], "first run");
        assert_eq!(
            key(&value, LOWERED),
            1,
            "the hand-raised link is counted lowered"
        );
        let conn = ai_memory::db::open(&dst_path).expect("open destination");
        assert_f3_levels(&conn, &corpus, "first run");

        let again = ai_memory::migrate::migrate(&src, &dst, 10, None, false).await;
        assert_migration_sum(&migration_value(&again), [0, 2, 0, 1], "re-run");
        assert_f3_levels(&conn, &corpus, "re-run");
    }

    /// Run `ai-memory sync --direction pull --json` from `remote` into `local`
    /// and return its JSON receipt.
    fn sync_pull(local: &Path, remote: &Path) -> serde_json::Value {
        use ai_memory::cli::CliOutput;
        use ai_memory::cli::sync::{SyncArgs, run};
        let args = SyncArgs {
            remote_db: remote.to_path_buf(),
            direction: "pull".to_string(),
            trust_source: false,
            dry_run: false,
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        run(local, &args, true, Some(CALLER), &mut out).expect("sync pull");
        let text = String::from_utf8(stdout).expect("utf-8 receipt");
        serde_json::from_str(text.trim()).expect("one JSON receipt")
    }

    /// #10422 (the #10414 `siblings:` sweep): `ai-memory sync` brings links
    /// in through the same rule and write. The signed link keeps the level
    /// the destination proves, the forged one is never stored, the
    /// hand-raised one lands unsigned, and a second sync changes no row and
    /// counts the same.
    #[test]
    fn sync_routes_links_through_the_restore_rule_10422() {
        let _dag = dag_off();
        let remote = fresh_path("sync-remote");
        let local = fresh_path("sync-local");
        let corpus = seed_f3_source(&remote, 0x1042_2001);
        let mut first_rows = None;
        for leg in ["first sync", "second sync"] {
            let value = sync_pull(&local, &remote);
            // The stored rows first: they are the invariant, the keys report it.
            let conn = ai_memory::db::open(&local).expect("open local");
            assert_f3_levels(&conn, &corpus, leg);
            assert_eq!(
                [
                    key(&value, "links_applied"),
                    key(&value, LOWERED),
                    key(&value, FORGED),
                    key(&value, CONFLICT_KEPT),
                    key(&value, "links_refused"),
                ],
                [1, 1, 1, 0, 0],
                "{leg}: applied, lowered, forged, conflict-kept, refused: {value}"
            );
            let rows = [&corpus.signed, &corpus.raised].map(|(s, d)| stored_row(&conn, s, d));
            match &first_rows {
                None => first_rows = Some(rows),
                Some(first) => assert_eq!(&rows, first, "{leg}: no stored row changed"),
            }
        }
    }

    /// LOW: the migrate link warnings are cut at the cap with one entry naming
    /// the rest; the counts stay exact. At the cap nothing is cut.
    #[tokio::test]
    async fn migrate_link_warnings_are_capped_with_exact_counts_10414() {
        use ai_memory::store::sqlite::SqliteStore;
        for (n, want_len) in [
            (WARNINGS_CAP, WARNINGS_CAP),
            (WARNINGS_CAP + 1, WARNINGS_CAP + 1),
        ] {
            let tag = 0x1041_4007 + u32::try_from(n % 2).expect("small");
            let src_path = fresh_path("cap-src");
            let dst_path = fresh_path("cap-dst");
            {
                let conn = ai_memory::db::open(&src_path).expect("open source");
                let ids: Vec<String> = (0..=n).map(|i| uuid(tag, i)).collect();
                let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
                seed_endpoints(&conn, &refs);
                // A well-formed signature by an observer the destination has
                // not enrolled: every link is lowered and warned about.
                let unenrolled_sig = [3_u8; 64];
                for pair in refs.windows(2) {
                    raw_link(
                        &conn,
                        (pair[0], pair[1]),
                        "ai:cap-unenrolled-10414",
                        Some(&unenrolled_sig),
                        SELF_SIGNED,
                    );
                }
            }
            let src = SqliteStore::open(&src_path).expect("open source store");
            let dst = SqliteStore::open(&dst_path).expect("open destination store");
            let report = ai_memory::migrate::migrate(&src, &dst, 500, None, false).await;
            let value = migration_value(&report);
            let n64 = u64::try_from(n).expect("small");
            assert_eq!(
                key(&value, LOWERED),
                n64,
                "{n}: the lowered count is exact: {value}"
            );
            assert_eq!(key(&value, "links_written"), n64, "{n}: every link written");
            let warnings = value["link_warnings"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            assert_eq!(
                warnings.len(),
                want_len.min(WARNINGS_CAP + 1),
                "{n}: warnings cut at the cap"
            );
            let last = warnings
                .last()
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if n > WARNINGS_CAP {
                assert_eq!(
                    last,
                    format!("{} more link warnings not shown", n - WARNINGS_CAP),
                    "{n}: the final entry counts the rest"
                );
            } else {
                assert!(
                    !last.contains("more link warnings not shown"),
                    "{n}: nothing cut at the cap"
                );
            }
        }
    }

    /// F3: SQLite to PostgreSQL and back; the levels the destination proves hold
    /// on both legs and the outcome keys sum to `links_read` on each.
    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn migrate_routes_links_through_the_restore_rule_sqlite_pg_sqlite_10414() {
        use crate::common::postgres_env::PostgresTestEnv;
        use ai_memory::store::postgres::PostgresStore;
        use ai_memory::store::sqlite::SqliteStore;
        let Some(env) = PostgresTestEnv::new("link_restore_10414_migrate").await else {
            panic!("AI_MEMORY_TEST_POSTGRES_URL is required for the sal-postgres F3 cell");
        };
        let src_path = fresh_path("f3pg-src");
        let back_path = fresh_path("f3pg-back");
        let corpus = seed_f3_source(&src_path, 0x1041_4009);
        let src = SqliteStore::open(&src_path).expect("open source store");
        let back = SqliteStore::open(&back_path).expect("open return store");
        let pg = PostgresStore::connect(env.url()).await.expect("connect pg");

        let leg1 = ai_memory::migrate::migrate(&src, &pg, 10, Some(NAMESPACE.into()), false).await;
        let value = migration_value(&leg1);
        assert_migration_sum(&value, [2, 0, 0, 1], "SQLite to PostgreSQL");
        assert_eq!(
            key(&value, LOWERED),
            1,
            "SQLite to PostgreSQL: lowered counted"
        );

        let leg2 = ai_memory::migrate::migrate(&pg, &back, 10, Some(NAMESPACE.into()), false).await;
        assert_migration_sum(
            &migration_value(&leg2),
            [2, 0, 0, 0],
            "PostgreSQL to SQLite",
        );
        let conn = ai_memory::db::open(&back_path).expect("open return db");
        assert_f3_levels(&conn, &corpus, "PostgreSQL to SQLite");
    }
}

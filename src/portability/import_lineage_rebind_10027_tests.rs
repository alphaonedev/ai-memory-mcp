// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10027 - the lineage import gate and the verified-lineage rebind.
//!
//! `export --full` of an enrolled identity lineage must import into an empty
//! destination, land every `agent_lineage` row byte for byte, and end with
//! the `_agents` row bound to exactly the key the VERIFIED chain proves. A
//! key binding is never accepted from the bundle's own claim: every refusal
//! row below asserts its exact reason and that NO rows were applied.
//!
//! Vote 71472661 (option A, 3-0), conditions V-1..V-7. The expected reason
//! strings are written out here by hand, never taken from the code under test.

use super::*;
use crate::identity::keypair::{self, AgentKeypair};
use crate::portability::emit::{ExportEnvelope, build_full_envelope};

/// The existing #2209 lineage-gate refusal, up to the verdict detail.
const FORGED_PREFIX: &str = "portability import REJECTED (fail-closed): the staged agent_lineage \
     succession chain verifies as FORGED (";

/// The existing #2209 refusal, after the verdict detail.
const FORGED_SUFFIX: &str = ") — the bundle's lineage records are tampered or fork this \
     destination's existing key-succession history; NO rows were applied";

/// The rendered `LineageError::HeadKeyMismatch` inside the verdict detail.
const HEAD_MISMATCH: &str = "verified head key does not match the bound metadata.agent_pubkey";

/// The verdict detail's agent prefix for [`AGENT`].
const AGENT_DETAIL: &str = "agent 'ai:lineage-10027': ";

/// V-3: the refusal for an agent id with prior destination state.
fn prior_state_reason(agent_id: &str) -> String {
    format!(
        "portability import REJECTED (fail-closed): agent '{agent_id}' already holds a \
         registration, key binding or lineage in this destination that is not a prefix of the \
         bundle's agent_lineage chain — a restore never overwrites an existing binding; NO rows \
         were applied"
    )
}

const AGENT: &str = "ai:lineage-10027";
const OTHER: &str = "ai:other-10027";
const EXPORTED_AT: &str = "2026-11-28T00:00:00Z";

fn fresh_conn(tag: &str) -> Connection {
    let root = std::env::current_dir()
        .unwrap_or_else(|_| std::path::PathBuf::from("."))
        .join(".local-runs")
        .join("issue-10027-import");
    std::fs::create_dir_all(&root).expect("scratch root");
    let dir = tempfile::Builder::new()
        .prefix(tag)
        .tempdir_in(&root)
        .expect("tempdir");
    let path = dir.path().join("db.sqlite");
    drop(crate::db::open(&path).expect("init"));
    std::mem::forget(dir);
    crate::db::open(&path).expect("open")
}

fn opts(trust_source: bool) -> ImportOptions {
    ImportOptions {
        trust_source,
        caller_agent_id: "importer".into(),
        ..ImportOptions::default()
    }
}

/// Both import postures; the rebind rests on the verified chain, not on
/// `--trust-source`.
const POSTURES: [bool; 2] = [true, false];

/// A source store with `agent` registered, a genesis on `k0` and one
/// succession to `k1`. Returns the store and both keys.
fn enrolled_source(tag: &str, agent: &str) -> (Connection, AgentKeypair, AgentKeypair) {
    let src = fresh_conn(tag);
    crate::storage::register_agent(&src, agent, "ai:test", &[]).expect("register");
    let k0 = keypair::generate(agent).expect("k0");
    let cold = keypair::generate("ai:cold-10027").expect("recovery key");
    crate::storage::enroll_lineage(&src, agent, &k0, Some(&cold.public_base64()))
        .expect("enroll genesis");
    let k1 = keypair::generate(agent).expect("k1");
    crate::storage::append_succession(&src, agent, &k0, &k1.public_base64(), None)
        .expect("succession");
    (src, k0, k1)
}

/// Every `agent_lineage` row, as text, in epoch order: every column but
/// `created_at`, the one local stamp outside the signed record and the bundle
/// (the import anchors it to `not_before`; [`assert_created_at_anchored`]).
fn lineage_rows(conn: &Connection) -> Vec<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT * FROM agent_lineage ORDER BY agent_id, epoch")
        .expect("prepare");
    let keep: Vec<usize> = (0..stmt.column_count())
        .filter(|&i| stmt.column_name(i).expect("column name") != "created_at")
        .collect();
    assert!(
        keep.len() + 1 == stmt.column_count(),
        "agent_lineage has created_at"
    );
    stmt.query_map([], |row| {
        keep.iter()
            .map(|&i| {
                let v: rusqlite::types::Value = row.get(i)?;
                Ok(format!("{v:?}"))
            })
            .collect::<rusqlite::Result<Vec<_>>>()
    })
    .expect("query")
    .collect::<rusqlite::Result<Vec<_>>>()
    .expect("rows")
}

/// Every restored `agent_lineage` row carries `created_at == not_before`.
fn assert_created_at_anchored(conn: &Connection) {
    let off: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM agent_lineage WHERE created_at IS NOT not_before",
            [],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(
        off, 0,
        "import anchors agent_lineage.created_at to not_before"
    );
}

/// The `_agents` registration row for `agent`, every column, as text.
fn agents_row(conn: &Connection, agent: &str) -> Option<Vec<String>> {
    use rusqlite::OptionalExtension as _;
    let mut stmt = conn
        .prepare("SELECT * FROM memories WHERE namespace = ?1 AND title = ?2")
        .expect("prepare");
    let width = stmt.column_count();
    stmt.query_row(
        params![
            crate::models::AGENTS_NAMESPACE,
            crate::models::agent_registration_title(agent)
        ],
        |row| {
            (0..width)
                .map(|i| {
                    let v: rusqlite::types::Value = row.get(i)?;
                    Ok(format!("{v:?}"))
                })
                .collect::<rusqlite::Result<Vec<_>>>()
        },
    )
    .optional()
    .expect("query")
}

/// The binding the restore must reproduce (V-4): the metadata
/// `agent_pubkey`, `pubkey_bound_at`, `attest_level` and `write_signature`
/// (a bound row carries none: the v102 projection strips it), and the
/// content mirror. The restamp of `agent_id` under the default posture is
/// deliberately outside this set.
fn binding_fields(conn: &Connection, agent: &str) -> [String; 5] {
    let (metadata, content): (String, String) = conn
        .query_row(
            "SELECT metadata, content FROM memories WHERE namespace = ?1 AND title = ?2",
            params![
                crate::models::AGENTS_NAMESPACE,
                crate::models::agent_registration_title(agent)
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("the _agents row");
    let meta: serde_json::Value = serde_json::from_str(&metadata).expect("metadata json");
    let field = |k: &str| {
        meta.get(k)
            .map_or_else(|| "<absent>".to_owned(), ToString::to_string)
    };
    [
        field("agent_pubkey"),
        field("pubkey_bound_at"),
        field("attest_level"),
        field("write_signature"),
        content,
    ]
}

/// `(pubkey_b64, bound_at, superseded_at)` for every ledger version.
fn ledger(conn: &Connection, agent: &str) -> Vec<(String, String, Option<String>)> {
    let mut stmt = conn
        .prepare(
            "SELECT pubkey_b64, bound_at, superseded_at FROM agent_pubkey_history \
             WHERE agent_id = ?1 ORDER BY version",
        )
        .expect("prepare");
    stmt.query_map(params![agent], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("rows")
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).expect("count")
}

/// The row counts a refused import must leave unchanged.
fn census(conn: &Connection) -> [i64; 5] {
    [
        count(conn, "SELECT COUNT(*) FROM agent_lineage"),
        count(conn, "SELECT COUNT(*) FROM memories"),
        count(conn, "SELECT COUNT(*) FROM agent_pubkey_history"),
        count(conn, "SELECT COUNT(*) FROM signed_events"),
        count(conn, "SELECT COUNT(*) FROM archived_memories"),
    ]
}

/// Import `env` into `dst`, expect a refusal, and prove zero rows applied.
fn refuse(dst: &Connection, env: &ExportEnvelope, trust_source: bool) -> String {
    let before = census(dst);
    let err =
        import_full_envelope(dst, env, &opts(trust_source)).expect_err("the import must refuse");
    assert_eq!(
        census(dst),
        before,
        "a refused import applied rows: {err:#}"
    );
    err.to_string()
}

fn assert_forged(reason: &str, detail_fragment: &str) {
    assert!(
        reason.starts_with(FORGED_PREFIX) && reason.ends_with(FORGED_SUFFIX),
        "not the exact #2209 lineage refusal: {reason}"
    );
    assert!(
        reason.contains(detail_fragment),
        "verdict detail lacks {detail_fragment:?}: {reason}"
    );
}

/// The claimed `agent_pubkey` of the bundle's live `_agents` row for `agent`.
fn claim_mut<'a>(env: &'a mut ExportEnvelope, agent: &str) -> &'a mut crate::models::Memory {
    let title = crate::models::agent_registration_title(agent);
    env.memories
        .iter_mut()
        .find(|m| m.namespace == crate::models::AGENTS_NAMESPACE && m.title == title)
        .expect("the bundle carries the _agents row")
}

fn set_claim(mem: &mut crate::models::Memory, key: Option<&str>) {
    let obj = mem.metadata.as_object_mut().expect("metadata object");
    match key {
        Some(k) => {
            obj.insert("agent_pubkey".into(), serde_json::Value::String(k.into()));
        }
        None => {
            obj.remove("agent_pubkey");
        }
    }
    if let Ok(mut content) = serde_json::from_str::<serde_json::Value>(&mem.content)
        && let Some(obj) = content.as_object_mut()
    {
        match key {
            Some(k) => {
                obj.insert("agent_pubkey".into(), serde_json::Value::String(k.into()));
            }
            None => {
                obj.remove("agent_pubkey");
            }
        }
        mem.content = content.to_string();
    }
}

/// The positive row: exact lineage bytes, exact `_agents` row, the ledger
/// replayed through the bind family, and a report line naming the rebind
/// by fingerprint only (V-2, V-4, V-6).
#[test]
fn export_full_of_enrolled_lineage_restores_the_verified_binding_10027() {
    for trust in POSTURES {
        let (src, _k0, k1) = enrolled_source("rb-pos-src-", AGENT);
        let env = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let dst = fresh_conn("rb-pos-dst-");
        let report = import_full_envelope(&dst, &env, &opts(trust))
            .unwrap_or_else(|e| panic!("trust={trust}: a verified lineage must import: {e:#}"));
        assert!(report.committed);
        assert_eq!(lineage_rows(&dst), lineage_rows(&src), "trust={trust}");
        assert_created_at_anchored(&dst);
        assert_eq!(
            binding_fields(&dst, AGENT),
            binding_fields(&src, AGENT),
            "trust={trust}: the restored binding is not exact"
        );
        if trust {
            // Under --trust-source nothing is restamped, so the whole row
            // is the source's, byte for byte.
            assert_eq!(
                agents_row(&dst, AGENT),
                agents_row(&src, AGENT),
                "the _agents row is not exact"
            );
        }
        let head = k1.public_base64();
        assert_eq!(
            crate::storage::agent_pubkey(&dst, AGENT).expect("read"),
            Some(head.clone())
        );
        let src_ledger = ledger(&src, AGENT);
        let dst_ledger = ledger(&dst, AGENT);
        assert_eq!(dst_ledger.len(), src_ledger.len(), "one version per record");
        let (src_key, src_bound, _) = src_ledger.last().expect("source head").clone();
        assert_eq!(
            dst_ledger.last().expect("dst head"),
            &(src_key, src_bound, None),
            "the open ledger row is the verified head at the source's bound_at"
        );
        let verified = crate::storage::verify_agent_lineage(&dst, AGENT)
            .expect("walk")
            .expect("the restored chain verifies against the restored binding");
        assert_eq!(
            crate::identity::keypair::encode_public_base64(&verified.head_key),
            head
        );
        let line: Vec<&String> = report
            .warnings
            .iter()
            .filter(|w| w.contains("rebound from verified agent_lineage"))
            .collect();
        assert_eq!(line.len(), 1, "one rebind line: {:?}", report.warnings);
        assert!(line[0].contains(AGENT), "names the agent: {}", line[0]);
        assert!(
            line[0].contains("sha256:"),
            "names the fingerprint: {}",
            line[0]
        );
        assert!(
            !line[0].contains(&head),
            "the report carries the fingerprint, never the key: {}",
            line[0]
        );
    }
}

/// A tampered succession signature is refused with the exact reason.
#[test]
fn tampered_succession_signature_is_refused_10027() {
    for trust in POSTURES {
        let (src, _, _) = enrolled_source("rb-tamper-src-", AGENT);
        let mut env = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let last = env.agent_lineage.last_mut().expect("succession record");
        last.signature.0[0] ^= 0x01;
        let reason = refuse(&fresh_conn("rb-tamper-dst-"), &env, trust);
        assert_forged(&reason, AGENT_DETAIL);
    }
}

/// V-5: a self-consistent chain whose claimed binding is not the head.
#[test]
fn claimed_binding_that_differs_from_the_verified_head_is_refused_10027() {
    for trust in POSTURES {
        let (src, k0, _) = enrolled_source("rb-diff-src-", AGENT);
        let mut env = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        // The genesis key: real, in the chain, but not the head.
        set_claim(claim_mut(&mut env, AGENT), Some(&k0.public_base64()));
        assert_forged(
            &refuse(&fresh_conn("rb-diff-dst-"), &env, trust),
            HEAD_MISMATCH,
        );
        // A key that is nowhere in the chain (a forged head key).
        let stranger = keypair::generate(AGENT).expect("stranger");
        set_claim(claim_mut(&mut env, AGENT), Some(&stranger.public_base64()));
        assert_forged(
            &refuse(&fresh_conn("rb-forge-dst-"), &env, trust),
            HEAD_MISMATCH,
        );
    }
}

/// A chain with no claimed binding: on an empty destination the existing
/// gate refuses; on a destination holding that id, V-3 refuses (V-5).
#[test]
fn absent_claimed_binding_is_refused_on_empty_and_non_empty_destinations_10027() {
    for trust in POSTURES {
        let (src, _, _) = enrolled_source("rb-absent-src-", AGENT);
        let mut env = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        set_claim(claim_mut(&mut env, AGENT), None);
        assert_forged(
            &refuse(&fresh_conn("rb-absent-dst-"), &env, trust),
            HEAD_MISMATCH,
        );

        let dst = fresh_conn("rb-absent-full-dst-");
        crate::storage::register_agent(&dst, AGENT, "ai:test", &[]).expect("dst register");
        assert_eq!(refuse(&dst, &env, trust), prior_state_reason(AGENT));
    }
}

/// V-5: a fabricated self-signed genesis bundle against a destination where
/// that id is already bound refuses and never overwrites the binding.
#[test]
fn fabricated_genesis_against_a_bound_destination_is_refused_10027() {
    for trust in POSTURES {
        let dst = fresh_conn("rb-fab-dst-");
        crate::storage::register_agent(&dst, AGENT, "ai:test", &[]).expect("dst register");
        let owner = keypair::generate(AGENT).expect("owner key");
        crate::storage::bind_agent_pubkey_with_keypair(&dst, AGENT, &owner).expect("dst bind");

        let (src, _, _) = enrolled_source("rb-fab-src-", AGENT);
        let env = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        assert_eq!(refuse(&dst, &env, trust), prior_state_reason(AGENT));
        assert_eq!(
            crate::storage::agent_pubkey(&dst, AGENT).expect("read"),
            Some(owner.public_base64()),
            "the destination binding is never overwritten"
        );
    }
}

/// A lineage for one agent and a claim on another agent's row: the claim
/// on the other row is stripped (it has no lineage) and the lineage agent
/// has no claim, so the existing gate refuses.
#[test]
fn lineage_for_one_agent_with_the_binding_on_another_is_refused_10027() {
    for trust in POSTURES {
        let (src, _, k1) = enrolled_source("rb-cross-src-", AGENT);
        crate::storage::register_agent(&src, OTHER, "ai:test", &[]).expect("other register");
        let mut env = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        set_claim(claim_mut(&mut env, AGENT), None);
        set_claim(claim_mut(&mut env, OTHER), Some(&k1.public_base64()));
        assert_forged(
            &refuse(&fresh_conn("rb-cross-dst-"), &env, trust),
            &format!("{AGENT_DETAIL}{HEAD_MISMATCH}"),
        );
    }
}

/// The archived lane: an `_agents` registration that only travels as an
/// archived row is never bound (the ledger binds live rows only), so the
/// existing gate refuses.
#[test]
fn archived_only_registration_is_never_rebound_10027() {
    for trust in POSTURES {
        let (src, _, _) = enrolled_source("rb-arch-src-", AGENT);
        let mut env = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let title = crate::models::agent_registration_title(AGENT);
        let at = env
            .memories
            .iter()
            .position(|m| m.namespace == crate::models::AGENTS_NAMESPACE && m.title == title)
            .expect("the _agents row");
        let mem = env.memories.remove(at);
        let mut value = serde_json::to_value(&mem).expect("memory json");
        value["archived_at"] = serde_json::Value::String(EXPORTED_AT.into());
        value["archive_reason"] = serde_json::Value::String("test-10027".into());
        env.archived_memories
            .push(serde_json::from_value(value).expect("archived dto"));
        assert_forged(
            &refuse(&fresh_conn("rb-arch-dst-"), &env, trust),
            HEAD_MISMATCH,
        );
    }
}

/// V-3 positive: a destination whose chain is a strict prefix of the
/// bundle's advances through the ledger to the bundle's verified head.
#[test]
fn destination_chain_that_is_a_strict_prefix_advances_to_the_verified_head_10027() {
    for trust in POSTURES {
        let src = fresh_conn("rb-prefix-src-");
        crate::storage::register_agent(&src, AGENT, "ai:test", &[]).expect("register");
        let k0 = keypair::generate(AGENT).expect("k0");
        let cold = keypair::generate("ai:cold-10027").expect("recovery key");
        crate::storage::enroll_lineage(&src, AGENT, &k0, Some(&cold.public_base64()))
            .expect("enroll");
        let genesis_only = build_full_envelope(&src, "src", EXPORTED_AT).expect("export 1");
        let dst = fresh_conn("rb-prefix-dst-");
        import_full_envelope(&dst, &genesis_only, &opts(trust))
            .unwrap_or_else(|e| panic!("trust={trust}: genesis-only import: {e:#}"));
        assert_eq!(
            crate::storage::agent_pubkey(&dst, AGENT).expect("read"),
            Some(k0.public_base64())
        );

        let k1 = keypair::generate(AGENT).expect("k1");
        crate::storage::append_succession(&src, AGENT, &k0, &k1.public_base64(), None)
            .expect("succession");
        let advanced = build_full_envelope(&src, "src", EXPORTED_AT).expect("export 2");
        import_full_envelope(&dst, &advanced, &opts(trust))
            .unwrap_or_else(|e| panic!("trust={trust}: prefix advance: {e:#}"));
        assert_eq!(lineage_rows(&dst), lineage_rows(&src));
        assert_created_at_anchored(&dst);
        assert_eq!(
            crate::storage::agent_pubkey(&dst, AGENT).expect("read"),
            Some(k1.public_base64())
        );
        assert_eq!(ledger(&dst, AGENT).len(), 2, "k0 then k1");
    }
}

/// V-3/V-6: re-importing the same export into a destination that already
/// holds the whole chain is a no-op for the binding: no ledger version is
/// appended, the binding is unchanged and no rebind is reported.
#[test]
fn reimport_onto_the_same_chain_rebinds_nothing_10027() {
    for trust in POSTURES {
        let (src, _, k1) = enrolled_source("rb-again-src-", AGENT);
        let env = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let dst = fresh_conn("rb-again-dst-");
        import_full_envelope(&dst, &env, &opts(trust))
            .unwrap_or_else(|e| panic!("trust={trust}: first import: {e:#}"));
        let ledger_before = ledger(&dst, AGENT);
        let lineage_before = lineage_rows(&dst);
        let report = import_full_envelope(&dst, &env, &opts(trust))
            .unwrap_or_else(|e| panic!("trust={trust}: re-import: {e:#}"));
        assert_eq!(ledger(&dst, AGENT), ledger_before, "trust={trust}");
        assert_eq!(lineage_rows(&dst), lineage_before, "trust={trust}");
        assert_eq!(
            crate::storage::agent_pubkey(&dst, AGENT).expect("read"),
            Some(k1.public_base64())
        );
        assert!(
            !report
                .warnings
                .iter()
                .any(|w| w.contains("rebound from verified agent_lineage")),
            "trust={trust}: {:?}",
            report.warnings
        );
    }
}

/// A binding with no lineage stays stripped (the #3464 posture): no ledger
/// row, no rebind line.
#[test]
fn binding_without_lineage_stays_stripped_10027() {
    for trust in POSTURES {
        let src = fresh_conn("rb-nolin-src-");
        crate::storage::register_agent(&src, OTHER, "ai:test", &[]).expect("register");
        let key = keypair::generate(OTHER).expect("key");
        crate::storage::bind_agent_pubkey_with_keypair(&src, OTHER, &key).expect("bind");
        let env = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let dst = fresh_conn("rb-nolin-dst-");
        let report = import_full_envelope(&dst, &env, &opts(trust)).expect("import");
        assert_eq!(report.pubkey_bindings_stripped, 1);
        assert_eq!(
            crate::storage::agent_pubkey(&dst, OTHER).expect("read"),
            None
        );
        assert!(ledger(&dst, OTHER).is_empty());
        assert!(
            !report
                .warnings
                .iter()
                .any(|w| w.contains("rebound from verified agent_lineage")),
            "{:?}",
            report.warnings
        );
    }
}

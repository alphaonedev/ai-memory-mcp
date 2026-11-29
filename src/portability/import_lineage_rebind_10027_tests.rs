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

// ── round 1 of PR 10401: F1-F4, F6 (issues #10404, #10405) ────────────────

/// F1: the refusal for a prior-state source that cannot be read.
fn unreadable_reason(table: &str) -> String {
    format!(
        "portability import REJECTED (fail-closed): the destination's prior identity state \
         cannot be read (table '{table}' is missing) — a source that cannot be read is never \
         treated as empty; NO rows were applied"
    )
}

/// R-3: the refusal for a recovery or revocation record on a destination
/// with no recovery policy.
fn no_policy_reason(agent_id: &str, epoch: u64) -> String {
    format!(
        "portability import REJECTED (fail-closed): agent '{agent_id}' lineage holds a recovery \
         or revocation record at epoch {epoch} but this destination has no recovery policy — set \
         AI_MEMORY_RECOVERY_GUARDIAN_PUBKEYS and AI_MEMORY_RECOVERY_THRESHOLD before import; NO \
         rows were applied"
    )
}

/// R-5: the refusal for a recovery record below the destination's bar.
fn quorum_reason(
    agent_id: &str,
    epoch: u64,
    signers: usize,
    need: usize,
    committed: usize,
    dest: usize,
) -> String {
    format!(
        "portability import REJECTED (fail-closed): agent '{agent_id}' lineage record at epoch \
         {epoch} carries {signers} distinct valid signer(s) but needs at least {need} (committed \
         threshold {committed}, destination threshold {dest}) — NO rows were applied"
    )
}

/// The recovery-policy environment, held under the `key_dir_env_lock` that
/// every `AI_MEMORY_RECOVERY_*` test takes, and cleared on drop (also on a
/// panic) before the lock is released.
struct PolicyEnv {
    _guard: std::sync::MutexGuard<'static, ()>,
}

impl PolicyEnv {
    fn lock() -> Self {
        let guard = keypair::key_dir_env_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let env = Self { _guard: guard };
        env.set(None, None);
        env
    }

    #[allow(clippy::unused_self)]
    fn set(&self, guardians: Option<&[AgentKeypair]>, threshold: Option<usize>) {
        use crate::identity::lineage::{RECOVERY_GUARDIAN_PUBKEYS_ENV, RECOVERY_THRESHOLD_ENV};
        let keys = guardians.map(|g| {
            g.iter()
                .map(AgentKeypair::public_base64)
                .collect::<Vec<_>>()
                .join(",")
        });
        // SAFETY: test-only env mutation, serialised by the key_dir_env_lock
        // this value holds.
        unsafe {
            match keys {
                Some(k) => std::env::set_var(RECOVERY_GUARDIAN_PUBKEYS_ENV, k),
                None => std::env::remove_var(RECOVERY_GUARDIAN_PUBKEYS_ENV),
            }
            match threshold {
                Some(t) => std::env::set_var(RECOVERY_THRESHOLD_ENV, t.to_string()),
                None => std::env::remove_var(RECOVERY_THRESHOLD_ENV),
            }
        }
    }
}

impl Drop for PolicyEnv {
    fn drop(&mut self) {
        self.set(None, None);
    }
}

fn guardians() -> Vec<AgentKeypair> {
    (0..3)
        .map(|_| keypair::generate("ai:guardian-10027").expect("guardian"))
        .collect()
}

/// A source whose chain is a genesis on `k0` and a guardian recovery (epoch
/// 1) to a fresh key, minted under the committed threshold `committed` and
/// attested by the first `signers` guardians. Returns the store and the
/// recovered head key. The caller holds `env`.
fn recovered_source(
    env: &PolicyEnv,
    tag: &str,
    guards: &[AgentKeypair],
    committed: usize,
    signers: usize,
) -> (Connection, AgentKeypair) {
    use crate::identity::lineage::RecoveryAttestation;
    use ed25519_dalek::Signer as _;
    let src = fresh_conn(tag);
    crate::storage::register_agent(&src, AGENT, "ai:test", &[]).expect("register");
    let k0 = keypair::generate(AGENT).expect("k0");
    let cold = keypair::generate("ai:cold-10027").expect("recovery key");
    crate::storage::enroll_lineage(&src, AGENT, &k0, Some(&cold.public_base64()))
        .expect("enroll genesis");
    env.set(Some(guards), Some(committed));
    let k_new = keypair::generate(AGENT).expect("k_new");
    let not_before = chrono::Utc::now().to_rfc3339();
    let (_, challenge) = crate::storage::prepare_recovery_challenge(
        &src,
        AGENT,
        &k_new.public_base64(),
        None,
        None,
        &not_before,
    )
    .expect("challenge");
    let quorum: Vec<RecoveryAttestation> = guards[..signers]
        .iter()
        .map(|g| RecoveryAttestation {
            guardian_pubkey_b64: g.public_base64(),
            signature: g
                .private
                .as_ref()
                .expect("guardian private key")
                .sign(&challenge)
                .to_bytes()
                .to_vec(),
        })
        .collect();
    crate::storage::append_recovery(
        &src,
        AGENT,
        &k_new.public_base64(),
        &quorum,
        None,
        None,
        &not_before,
    )
    .expect("append recovery");
    (src, k_new)
}

/// A source whose chain is a genesis on `k0` and a revocation (epoch 1) to
/// `k1`. Returns the store and `k1`.
fn revoked_source(tag: &str) -> (Connection, AgentKeypair) {
    let src = fresh_conn(tag);
    crate::storage::register_agent(&src, AGENT, "ai:test", &[]).expect("register");
    let k0 = keypair::generate(AGENT).expect("k0");
    let cold = keypair::generate("ai:cold-10027").expect("recovery key");
    crate::storage::enroll_lineage(&src, AGENT, &k0, Some(&cold.public_base64()))
        .expect("enroll genesis");
    let k1 = keypair::generate(AGENT).expect("k1");
    crate::storage::append_revocation(&src, AGENT, &k0, &k1.public_base64(), 1, None)
        .expect("revocation");
    (src, k1)
}

fn rebind_lines(report: &ImportReport) -> usize {
    report
        .warnings
        .iter()
        .filter(|w| w.contains("rebound from verified agent_lineage"))
        .count()
}

/// The exact-restore assertions: lineage bytes, the binding (the whole
/// `_agents` row under `--trust-source`), the open ledger head and one
/// rebind line.
fn assert_exact_restore(
    src: &Connection,
    dst: &Connection,
    report: &ImportReport,
    head: &str,
    trust: bool,
) {
    assert!(report.committed, "trust={trust}");
    assert_eq!(lineage_rows(dst), lineage_rows(src), "trust={trust}");
    assert_created_at_anchored(dst);
    assert_eq!(
        binding_fields(dst, AGENT),
        binding_fields(src, AGENT),
        "trust={trust}"
    );
    if trust {
        assert_eq!(agents_row(dst, AGENT), agents_row(src, AGENT));
    }
    assert_eq!(
        crate::storage::agent_pubkey(dst, AGENT).expect("read"),
        Some(head.to_owned()),
        "trust={trust}"
    );
    let (src_key, src_bound, _) = ledger(src, AGENT).last().expect("source head").clone();
    assert_eq!(
        ledger(dst, AGENT).last().expect("dst head"),
        &(src_key, src_bound, None),
        "trust={trust}"
    );
    assert_eq!(
        rebind_lines(report),
        1,
        "trust={trust}: {:?}",
        report.warnings
    );
}

/// F2 R-4 row 1 (#10405): a destination threshold of 2 refuses a recovery
/// record committed at 1 with one signer — the destination bar only raises.
#[test]
fn destination_threshold_above_the_committed_one_refuses_a_recovery_10027() {
    let env = PolicyEnv::lock();
    let guards = guardians();
    for trust in POSTURES {
        let (src, _) = recovered_source(&env, "rq-d2r1-src-", &guards, 1, 1);
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        env.set(Some(&guards), Some(2));
        assert_eq!(
            refuse(&fresh_conn("rq-d2r1-dst-"), &bundle, trust),
            quorum_reason(AGENT, 1, 1, 2, 1, 2),
            "trust={trust}"
        );
    }
}

/// F2 R-4 row 2 (#10405): a destination threshold of 1 never lowers the
/// committed bar of 2 — a quorum cut to one attestation refuses.
#[test]
fn destination_threshold_below_the_committed_one_never_lowers_the_bar_10027() {
    use crate::identity::lineage::{decode_recovery_quorum, encode_recovery_quorum};
    let env = PolicyEnv::lock();
    let guards = guardians();
    for trust in POSTURES {
        let (src, _) = recovered_source(&env, "rq-d1r2-src-", &guards, 2, 2);
        let mut bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let dto = bundle
            .agent_lineage
            .iter_mut()
            .find(|d| d.reason == "recovery")
            .expect("the recovery record");
        let mut quorum = decode_recovery_quorum(&dto.signature.0).expect("quorum blob");
        assert_eq!(quorum.len(), 2);
        quorum.truncate(1);
        dto.signature.0 = encode_recovery_quorum(&quorum).expect("encode");
        env.set(Some(&guards), Some(1));
        assert_eq!(
            refuse(&fresh_conn("rq-d1r2-dst-"), &bundle, trust),
            quorum_reason(AGENT, 1, 1, 2, 2, 1),
            "trust={trust}"
        );
    }
}

/// F2 R-4 row 3: a destination policy equal to the source's restores the
/// recovered chain exactly.
#[test]
fn destination_policy_equal_to_the_source_restores_a_recovery_exactly_10027() {
    let env = PolicyEnv::lock();
    let guards = guardians();
    for trust in POSTURES {
        let (src, k_new) = recovered_source(&env, "rq-eq-src-", &guards, 2, 2);
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        env.set(Some(&guards), Some(2));
        let dst = fresh_conn("rq-eq-dst-");
        let report = import_full_envelope(&dst, &bundle, &opts(trust))
            .unwrap_or_else(|e| panic!("trust={trust}: an equal policy must import: {e:#}"));
        assert_exact_restore(&src, &dst, &report, &k_new.public_base64(), trust);
    }
}

/// F2 R-3: no guardians, or guardians with no threshold, refuses a chain
/// holding a recovery record; there is never a default threshold of 1.
#[test]
fn recovery_chain_on_a_destination_without_a_policy_is_refused_10027() {
    let env = PolicyEnv::lock();
    let guards = guardians();
    for trust in POSTURES {
        let (src, _) = recovered_source(&env, "rq-none-src-", &guards, 1, 1);
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        env.set(None, None);
        assert_eq!(
            refuse(&fresh_conn("rq-none-dst-"), &bundle, trust),
            no_policy_reason(AGENT, 1),
            "trust={trust}: no guardians"
        );
        env.set(Some(&guards), None);
        assert_eq!(
            refuse(&fresh_conn("rq-unset-dst-"), &bundle, trust),
            no_policy_reason(AGENT, 1),
            "trust={trust}: threshold unset"
        );
    }
}

/// F2 R-3 and F4: a revocation chain refuses with no policy and imports
/// under destination thresholds 1 and 2 (a revocation carries no committed
/// threshold, only the policy gate applies).
#[test]
fn revocation_chain_takes_the_policy_gate_under_both_thresholds_10027() {
    let env = PolicyEnv::lock();
    let guards = guardians();
    for trust in POSTURES {
        let (src, k1) = revoked_source("rv-src-");
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        env.set(None, None);
        assert_eq!(
            refuse(&fresh_conn("rv-none-dst-"), &bundle, trust),
            no_policy_reason(AGENT, 1),
            "trust={trust}"
        );
        for dest in [1, 2] {
            env.set(Some(&guards), Some(dest));
            let dst = fresh_conn("rv-pol-dst-");
            let report = import_full_envelope(&dst, &bundle, &opts(trust)).unwrap_or_else(|e| {
                panic!("trust={trust} dest={dest}: a verified revocation imports: {e:#}")
            });
            assert_exact_restore(&src, &dst, &report, &k1.public_base64(), trust);
        }
    }
}

/// F4: a recovery chain with a quorum of 2 committed at 2 imports exactly
/// under destination thresholds 1 and 2.
#[test]
fn recovery_chain_imports_under_both_destination_thresholds_10027() {
    let env = PolicyEnv::lock();
    let guards = guardians();
    for trust in POSTURES {
        let (src, k_new) = recovered_source(&env, "rq-both-src-", &guards, 2, 2);
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        for dest in [1, 2] {
            env.set(Some(&guards), Some(dest));
            let dst = fresh_conn("rq-both-dst-");
            let report = import_full_envelope(&dst, &bundle, &opts(trust))
                .unwrap_or_else(|e| panic!("trust={trust} dest={dest}: {e:#}"));
            assert_exact_restore(&src, &dst, &report, &k_new.public_base64(), trust);
        }
    }
}

/// F2 R-6: a chain with no recovery or revocation record imports on a
/// destination with no recovery policy at all.
#[test]
fn plain_chain_is_unaffected_by_an_absent_policy_10027() {
    let env = PolicyEnv::lock();
    for trust in POSTURES {
        let (src, _, k1) = enrolled_source("r6-src-", AGENT);
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        env.set(None, None);
        let dst = fresh_conn("r6-dst-");
        let report = import_full_envelope(&dst, &bundle, &opts(trust))
            .unwrap_or_else(|e| panic!("trust={trust}: {e:#}"));
        assert_exact_restore(&src, &dst, &report, &k1.public_base64(), trust);
    }
}

/// F1 (#10404): a destination whose only prior state for the id is an
/// ARCHIVED registration refuses — archived state is prior state.
#[test]
fn archived_only_destination_registration_is_prior_state_10027() {
    for trust in POSTURES {
        let (src, _, _) = enrolled_source("f1-arch-src-", AGENT);
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let dst = fresh_conn("f1-arch-dst-");
        let id = crate::storage::register_agent(&dst, AGENT, "ai:test", &[]).expect("register");
        assert!(
            crate::storage::archive_memory(&dst, &id, Some("test-10027")).expect("archive"),
            "the registration is archived"
        );
        assert_eq!(agents_row(&dst, AGENT), None, "no live registration");
        assert_eq!(refuse(&dst, &bundle, trust), prior_state_reason(AGENT));
    }
}

/// F1 (#10404): a destination whose prior state is only the signed-event
/// witnesses of a lineage refuses.
#[test]
fn witness_only_destination_state_is_prior_state_10027() {
    for trust in POSTURES {
        let (src, _, _) = enrolled_source("f1-wit-src-", AGENT);
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let dst = fresh_conn("f1-wit-dst-");
        crate::storage::register_agent(&dst, AGENT, "ai:test", &[]).expect("register");
        let k = keypair::generate(AGENT).expect("dst key");
        let cold = keypair::generate("ai:cold-10027").expect("recovery key");
        crate::storage::enroll_lineage(&dst, AGENT, &k, Some(&cold.public_base64()))
            .expect("dst enroll");
        dst.execute_batch(&format!(
            "DELETE FROM agent_lineage; DELETE FROM agent_pubkey_history; \
             DELETE FROM memories WHERE namespace = '{}';",
            crate::models::AGENTS_NAMESPACE
        ))
        .expect("leave only the witnesses");
        assert!(
            !crate::storage::lineage_witness_hashes(&dst, AGENT)
                .expect("witnesses")
                .is_empty()
        );
        assert_eq!(refuse(&dst, &bundle, trust), prior_state_reason(AGENT));
    }
}

/// F1 (#10404): a prior-state source that cannot be read is a refusal,
/// never "empty".
#[test]
fn unreadable_prior_state_source_is_refused_10027() {
    for trust in POSTURES {
        let (src, _, _) = enrolled_source("f1-unread-src-", AGENT);
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let dst = fresh_conn("f1-unread-dst-");
        dst.execute_batch("DROP TABLE archived_memories;")
            .expect("drop the archived source");
        let err = import_full_envelope(&dst, &bundle, &opts(trust))
            .expect_err("an unreadable source refuses");
        assert_eq!(err.to_string(), unreadable_reason("archived_memories"));
        assert_eq!(count(&dst, "SELECT COUNT(*) FROM agent_lineage"), 0);
        assert_eq!(count(&dst, "SELECT COUNT(*) FROM agent_pubkey_history"), 0);
        assert_eq!(count(&dst, "SELECT COUNT(*) FROM memories"), 0);
    }
}

/// F4: a destination chain of the same length but different bytes (one
/// signature changed after the first import) is not a prefix and refuses
/// with the prior-state reason.
#[test]
fn same_length_different_destination_chain_is_prior_state_10027() {
    for trust in POSTURES {
        let (src, _, _) = enrolled_source("f4-diff-src-", AGENT);
        let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
        let dst = fresh_conn("f4-diff-dst-");
        import_full_envelope(&dst, &bundle, &opts(trust))
            .unwrap_or_else(|e| panic!("trust={trust}: first import: {e:#}"));
        let mut sig = bundle.agent_lineage[1].signature.0.clone();
        sig[0] ^= 0x01;
        dst.execute(
            "UPDATE agent_lineage SET signature = ?1 WHERE agent_id = ?2 AND epoch = 1",
            params![sig, AGENT],
        )
        .expect("change one destination signature");
        assert_eq!(refuse(&dst, &bundle, trust), prior_state_reason(AGENT));
    }
}

/// F3 (a): a claimed, unsigned source `_agents` row restores whole-row
/// equal under `--trust-source`.
#[test]
fn claimed_unsigned_source_row_restores_whole_row_equal_10027() {
    let (src, _, _) = enrolled_source("f3a-src-", AGENT);
    let [_, _, level, signature, _] = binding_fields(&src, AGENT);
    assert_eq!(level, "\"claimed\"", "the source row is claimed");
    assert_eq!(signature, "<absent>", "the source row is unsigned");
    let bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
    let dst = fresh_conn("f3a-dst-");
    import_full_envelope(&dst, &bundle, &opts(true)).expect("import");
    assert_eq!(agents_row(&dst, AGENT), agents_row(&src, AGENT));
}

/// F3 (b): a forged `agent_attested` level and a `write_signature` in the
/// bundle land as `claimed` with no `write_signature` — the whole row equals
/// the honest source row.
#[test]
fn forged_attestation_in_the_bundle_lands_claimed_and_unsigned_10027() {
    let (src, _, _) = enrolled_source("f3b-src-", AGENT);
    let mut bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
    let mem = claim_mut(&mut bundle, AGENT);
    let obj = mem.metadata.as_object_mut().expect("metadata object");
    obj.insert("attest_level".into(), "agent_attested".into());
    obj.insert("write_signature".into(), "ab".repeat(64).into());
    let dst = fresh_conn("f3b-dst-");
    import_full_envelope(&dst, &bundle, &opts(true)).expect("import");
    let [_, _, level, signature, _] = binding_fields(&dst, AGENT);
    assert_eq!(level, "\"claimed\"");
    assert_eq!(signature, "<absent>");
    assert_eq!(agents_row(&dst, AGENT), agents_row(&src, AGENT));
}

/// F6: the rebind verdict table, written by hand. The helper's match has no
/// wildcard, so a new `LineageCheck` variant fails to compile until it has a
/// row here.
#[test]
fn rebind_kept_verdict_table_10027() {
    fn row_exists(verdict: &LineageCheck) {
        match verdict {
            LineageCheck::Unknown
            | LineageCheck::NotDetected
            | LineageCheck::Forged { .. }
            | LineageCheck::Revoked { .. }
            | LineageCheck::Missing => {}
        }
    }
    let rows = [
        (LineageCheck::Unknown, false),
        (LineageCheck::NotDetected, true),
        (LineageCheck::Forged { detail: "x".into() }, false),
        (
            LineageCheck::Revoked {
                from_seq: 1,
                detail: "x".into(),
            },
            true,
        ),
        (LineageCheck::Missing, false),
    ];
    for (verdict, keep) in &rows {
        row_exists(verdict);
        assert_eq!(rebind_kept(verdict), *keep, "{verdict:?}");
    }
}

/// unbounded-cost: the prior-state read over a 100K-record bundle is linear
/// (one index over the bundle, one probe per destination record).
#[test]
fn prior_state_over_a_100k_record_bundle_is_bounded_10027() {
    const RECORDS: u64 = 100_000;
    const CEILING: std::time::Duration = std::time::Duration::from_secs(10);
    let (src, _, _) = enrolled_source("big-src-", AGENT);
    let mut bundle = build_full_envelope(&src, "src", EXPORTED_AT).expect("export");
    let dst = fresh_conn("big-dst-");
    import_full_envelope(&dst, &bundle, &opts(true)).expect("first import");
    let template = bundle.agent_lineage[1].clone();
    bundle.agent_lineage.extend((2..RECORDS).map(|epoch| {
        let mut d = template.clone();
        d.epoch = epoch;
        d
    }));
    let started = std::time::Instant::now();
    let prior = destination_prior_state(&dst, &bundle).expect("a prefix");
    let took = started.elapsed();
    assert!(took < CEILING, "prior-state read took {took:?}");
    assert_eq!(prior.len(), 1);
    assert_eq!(prior[0].prior_records, 2);
}

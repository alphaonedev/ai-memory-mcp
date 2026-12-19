// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// #3188 — `auto_detect_parent` walks the `-`-prefix ancestors and returns
/// the first that has a standard bound: `ai-memory-tests` auto-detects
/// `ai-memory` once `ai-memory` has a standard.
#[test]
fn auto_detect_parent_finds_prefix_ancestor_3188() {
    let conn = test_db();
    let sid = "std-ai-memory-3188";
    insert(&conn, &std_memory_3188(sid, "ai-memory")).unwrap();
    set_namespace_standard(&conn, "ai-memory", sid, None).unwrap();

    let detected =
        auto_detect_parent(&conn, "ai-memory-tests").expect("probe must not fault on a healthy DB");
    assert_eq!(
        detected.as_deref(),
        Some("ai-memory"),
        "the `-`-prefix ancestor with a bound standard must be detected"
    );
}

/// #3188 — no ancestor has a standard → `Ok(None)` (a genuine no-parent
/// result, DISTINCT from a fault; the walk must not fabricate a parent).
#[test]
fn auto_detect_parent_none_when_no_ancestor_bound_3188() {
    let conn = test_db();
    let detected = auto_detect_parent(&conn, "orphan-child")
        .expect("a healthy DB with no matching ancestor is Ok(None), not Err");
    assert!(
        detected.is_none(),
        "no bound ancestor → no inferred parent, got {detected:?}"
    );
}

/// #3188 (FAIL-CLOSED, North-Star) — a DB fault during the parent probe
/// must PROPAGATE, not be swallowed into "no parent". Pre-fix the
/// `get_namespace_standard(..).ok().flatten()` shape turned any rusqlite
/// fault into `None`, so the walk skipped a governing ancestor and the
/// namespace was bound as an ungoverned ROOT (a fail-OPEN governance hole,
/// ERRORS-19). Simulate a substrate fault by removing the table the walk
/// probes: old code returned `Ok(None)`; the fixed code returns `Err`.
#[test]
fn auto_detect_parent_fails_closed_on_db_fault_3188() {
    let conn = test_db();
    conn.execute_batch("DROP TABLE namespace_meta;").unwrap();
    let result = auto_detect_parent(&conn, "ai-memory-tests");
    assert!(
        result.is_err(),
        "a DB fault in the parent probe must fail closed (Err), got {result:?}"
    );
}

/// #3188 (cross-backend parity — sqlite half) — `set_namespace_standard`
/// with `parent = None` on a `-`-prefixed child binds the INFERRED parent
/// into `namespace_meta.parent_namespace`. The postgres twin
/// (`tests/ns_standard_parent_parity_3188_pg.rs`) asserts the identical
/// bind, so both backends resolve the SAME governance-inheritance chain.
#[test]
fn set_standard_parent_none_binds_inferred_parent_3188() {
    let conn = test_db();
    let parent_sid = "std-team-3188";
    let child_sid = "std-team-eng-3188";
    insert(&conn, &std_memory_3188(parent_sid, "team")).unwrap();
    insert(&conn, &std_memory_3188(child_sid, "team-eng")).unwrap();

    set_namespace_standard(&conn, "team", parent_sid, None).unwrap();
    // No explicit parent — must auto-detect `team`.
    set_namespace_standard(&conn, "team-eng", child_sid, None).unwrap();

    assert_eq!(
        get_namespace_parent(&conn, "team-eng").as_deref(),
        Some("team"),
        "parent=None must bind the inferred `-`-prefix parent, not a NULL root"
    );
}

#[test]
fn escape_like_pattern_escapes_metacharacters_2032() {
    // #2032 LM1 — the destructive `forget` ILIKE pattern must treat a
    // caller-supplied `%` / `_` / `\` as LITERAL, not as a LIKE wildcard,
    // so `forget(pattern="%")` cannot match (and delete) the whole scope.
    assert_eq!(escape_like_pattern("%"), r"\%");
    assert_eq!(escape_like_pattern("_"), r"\_");
    assert_eq!(escape_like_pattern("\\"), r"\\");
    assert_eq!(escape_like_pattern("log_2024"), r"log\_2024");
    // Plain text is untouched.
    assert_eq!(escape_like_pattern("hello world"), "hello world");
}

/// #1832 (TRACT-gap G18) — forget-receipt round-trip: a receipt whose
/// signature was minted over the canonical [`forget_tombstone_signable_bytes`]
/// verifies `Valid`; tampering ANY signed field flips it to `Invalid`; a
/// receipt with no signature is `Unsigned` (never `Valid`).
#[test]
fn forget_receipt_1832_verify_round_trip() {
    use ed25519_dalek::{Signer, SigningKey};

    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();
    let (id, ns, at) = ("mem-abc", "team/eng", "2026-07-15T00:00:00Z");
    let sig = sk.sign(&forget_tombstone_signable_bytes(id, ns, at));

    let receipt = ForgetReceipt {
        memory_id: id.to_string(),
        namespace: ns.to_string(),
        forgotten_at: at.to_string(),
        agent_id: Some("ai:owner".to_string()),
        signature: Some(sig.to_bytes().to_vec()),
        signed: true,
    };
    assert_eq!(
        verify_forget_receipt(&receipt, &vk),
        ForgetReceiptVerdict::Valid,
        "a faithfully-signed receipt must verify"
    );

    // Tamper a signed field — recompute of the signable diverges → Invalid.
    let mut tampered = receipt.clone();
    tampered.namespace = "attacker/ns".to_string();
    assert_eq!(
        verify_forget_receipt(&tampered, &vk),
        ForgetReceiptVerdict::Invalid,
        "tampering the namespace must break verification"
    );

    // Wrong key → Invalid.
    let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
    assert_eq!(
        verify_forget_receipt(&receipt, &other),
        ForgetReceiptVerdict::Invalid,
        "a different key must not verify"
    );

    // Unsigned receipt is never Valid.
    let unsigned = ForgetReceipt {
        signature: None,
        signed: false,
        ..receipt.clone()
    };
    assert_eq!(
        verify_forget_receipt(&unsigned, &vk),
        ForgetReceiptVerdict::Unsigned,
        "a missing signature is the absence of proof, not proof"
    );
}

/// #1832 — the accessor projects a persisted tombstone; on an unsigned
/// test daemon (no audit key) the receipt is present but `signed = false`,
/// and a never-forgotten id yields `None`.
#[test]
fn forget_receipt_1832_accessor_projects_tombstone() {
    let conn = test_db();
    conn.execute(
        "INSERT INTO forget_tombstones \
             (memory_id, namespace, forgotten_at, agent_id, signature) \
         VALUES ('m1', 'ns', '2026-07-15T00:00:00Z', 'ai:owner', NULL)",
        [],
    )
    .unwrap();

    let got = get_forget_tombstone(&conn, "m1").unwrap().unwrap();
    assert_eq!(got.memory_id, "m1");
    assert_eq!(got.namespace, "ns");
    assert_eq!(got.agent_id.as_deref(), Some("ai:owner"));
    assert!(!got.signed, "NULL signature column → unsigned receipt");
    assert!(got.signature.is_none());

    assert!(
        get_forget_tombstone(&conn, "never").unwrap().is_none(),
        "no tombstone → None"
    );
}

/// v1.0.0 #1831 (G17) — end-to-end persisted M-of-N key-loss recovery:
/// enroll a lineage, "lose" the head key, then RECOVER to a fresh
/// primary via a 2-of-3 guardian quorum through the real persistence
/// path (`prepare_recovery_challenge` → guardian sign →
/// `append_recovery` → `verify_agent_lineage`). Proves the recovery
/// record lands the witness + flat-key sync in one tx and the walk
/// resolves the fresh head as authoritative.
#[test]
fn recovery_1831_ceremony_persists_and_verifies() {
    use crate::identity::keypair;
    use crate::identity::lineage::{
        RECOVERY_GUARDIAN_PUBKEYS_ENV, RECOVERY_THRESHOLD_ENV, RecoveryAttestation,
    };
    use ed25519_dalek::Signer;

    // Serialize the guardian-env mutation against EVERY other test that
    // touches AI_MEMORY_RECOVERY_* — the CLI recovery ceremony uses the
    // same `key_dir_env_lock`, so both must grab it (a different lock
    // would race on the shared guardian env vars).
    let _envg = crate::identity::keypair::key_dir_env_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let conn = test_db();
    register_agent(&conn, "rec-agent", "ai:test", &[]).expect("register");

    let k0 = keypair::generate("rec-agent").expect("k0");
    let cold_recovery = keypair::generate("rec-agent-cold").expect("cold");
    enroll_lineage(
        &conn,
        "rec-agent",
        &k0,
        Some(&cold_recovery.public_base64()),
    )
    .expect("enroll genesis");

    // Prepare an ordinary K0-signed rotation before explicit revocation.
    // Once the history window closes this otherwise-valid signature is
    // stale authority and must not reopen the identity.
    let genesis = lineage_head(&conn, "rec-agent")
        .expect("read genesis")
        .expect("genesis head")
        .0;
    let stale_successor = keypair::generate("rec-agent-stale").expect("stale successor");
    let stale_rotation = crate::identity::lineage::LineageRecord::rotation(
        &genesis,
        &stale_successor.public_base64(),
        None,
        &Utc::now().to_rfc3339(),
    )
    .expect("prepare stale rotation");
    let stale_signature =
        crate::identity::sign::sign_succession(&k0, &stale_rotation.to_signable())
            .expect("sign stale rotation before revoke");
    revoke_agent_pubkey(&conn, "rec-agent").expect("close current history window");
    let stale_error = append_lineage_record(&conn, "rec-agent", &stale_rotation, &stale_signature)
        .expect_err("a predecessor signature prepared before revoke must not reopen a closed head");
    assert!(
        stale_error
            .downcast_ref::<crate::identity::pubkey_bind::BindProofError>()
            .is_some(),
        "closed-head refusal remains typed: {stale_error:#}"
    );
    assert_eq!(agent_pubkey(&conn, "rec-agent").unwrap(), None);
    assert_eq!(read_lineage(&conn, "rec-agent").unwrap().len(), 1);

    // K0 is LOST/revoked. A fresh primary + 3 guardians (enroll 2-of-3).
    let k_new = keypair::generate("rec-agent").expect("k_new");
    let guardians: Vec<_> = (0..3)
        .map(|_| keypair::generate("guardian").expect("guardian"))
        .collect();
    // SAFETY: test-only env mutation serialised by the lock above.
    unsafe {
        std::env::set_var(
            RECOVERY_GUARDIAN_PUBKEYS_ENV,
            format!(
                "{},{},{}",
                guardians[0].public_base64(),
                guardians[1].public_base64(),
                guardians[2].public_base64()
            ),
        );
        std::env::set_var(RECOVERY_THRESHOLD_ENV, "2");
    }

    // Phase 1 — mint the challenge.
    let not_before = Utc::now().to_rfc3339();
    let (record, challenge) = prepare_recovery_challenge(
        &conn,
        "rec-agent",
        &k_new.public_base64(),
        None,
        None,
        &not_before,
    )
    .expect("prepare challenge");
    assert_eq!(record.epoch, 1);

    // Phase 1.5 — two guardians sign the challenge offline.
    let quorum: Vec<RecoveryAttestation> = [&guardians[0], &guardians[1]]
        .iter()
        .map(|g| RecoveryAttestation {
            guardian_pubkey_b64: g.public_base64(),
            signature: g
                .private
                .as_ref()
                .unwrap()
                .sign(&challenge)
                .to_bytes()
                .to_vec(),
        })
        .collect();

    // Phase 2 — persist the recovery (verifies the quorum first).
    append_recovery(
        &conn,
        "rec-agent",
        &k_new.public_base64(),
        &quorum,
        None,
        None,
        &not_before,
    )
    .expect("append recovery");

    let history = agent_pubkey_versions(&conn, "rec-agent").expect("history");
    assert_eq!(history.len(), 2);
    assert_eq!(
        history[1].bind_authority,
        crate::identity::pubkey_bind::BindAuthority::GuardianRecovery.as_str(),
        "only the independently verified guardian quorum may advance a closed head"
    );

    let quorum_blob =
        crate::identity::lineage::encode_recovery_quorum(&quorum).expect("encode replay quorum");
    append_lineage_record(&conn, "rec-agent", &record, &quorum_blob)
        .expect_err("the persisted recovery record cannot be replayed");
    assert_eq!(agent_pubkey_versions(&conn, "rec-agent").unwrap().len(), 2);

    // The chain now verifies to the FRESH head via the guardian quorum.
    let verified = verify_agent_lineage(&conn, "rec-agent")
        .expect("infra ok")
        .expect("chain verifies");
    assert_eq!(verified.epoch, 1);
    assert_eq!(verified.head_key.to_bytes(), k_new.public.to_bytes());
    assert_eq!(verified.recovered_at_epoch, Some(1));
    // The flat binding was synced to the fresh head in the same tx.
    assert_eq!(
        agent_pubkey(&conn, "rec-agent").unwrap().as_deref(),
        Some(k_new.public_base64().as_str())
    );

    // A quorum of ONE (below threshold 2) is refused — nothing persists.
    let conn2 = test_db();
    register_agent(&conn2, "rec-agent", "ai:test", &[]).unwrap();
    enroll_lineage(
        &conn2,
        "rec-agent",
        &k0,
        Some(&cold_recovery.public_base64()),
    )
    .unwrap();
    let nb2 = Utc::now().to_rfc3339();
    let (_r2, ch2) = prepare_recovery_challenge(
        &conn2,
        "rec-agent",
        &k_new.public_base64(),
        None,
        None,
        &nb2,
    )
    .unwrap();
    let single = vec![RecoveryAttestation {
        guardian_pubkey_b64: guardians[0].public_base64(),
        signature: guardians[0]
            .private
            .as_ref()
            .unwrap()
            .sign(&ch2)
            .to_bytes()
            .to_vec(),
    }];
    let err = append_recovery(
        &conn2,
        "rec-agent",
        &k_new.public_base64(),
        &single,
        None,
        None,
        &nb2,
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("recovery"),
        "under-threshold recovery must be refused, got: {err:#}"
    );
    // The head is still K0 (nothing persisted).
    assert_eq!(
        agent_pubkey(&conn2, "rec-agent").unwrap().as_deref(),
        Some(k0.public_base64().as_str())
    );

    // SAFETY: test-only env cleanup serialised by the lock above.
    unsafe {
        std::env::remove_var(RECOVERY_GUARDIAN_PUBKEYS_ENV);
        std::env::remove_var(RECOVERY_THRESHOLD_ENV);
    }
}

#[test]
fn memories_updated_since_sargable_split_none_and_some_paths() {
    // #1476 — the OR-NULL predicate was split into a None path (no
    // predicate, ORDER BY updated_at ASC) and a Some path (strict
    // `updated_at > ?1`). Pin the behavioral contract of both branches
    // so the sargable rewrite can never silently change which rows a
    // peer catchup observes.
    let conn = test_db();
    let t1 = "2026-01-01T00:00:00+00:00";
    let t2 = "2026-01-02T00:00:00+00:00";
    let t3 = "2026-01-03T00:00:00+00:00";
    // Insert out of order to prove ORDER BY actually sorts.
    insert_memory_at(&conn, "b", t2);
    insert_memory_at(&conn, "c", t3);
    insert_memory_at(&conn, "a", t1);

    // None path: every row, ascending by updated_at.
    let all = memories_updated_since(&conn, None, 100).expect("none path");
    let ids: Vec<&str> = all.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["a", "b", "c"],
        "None path: all rows ASC by updated_at"
    );

    // Some path is STRICTLY greater — the boundary row (t1) is excluded.
    let after_t1 = memories_updated_since(&conn, Some(t1), 100).expect("some path");
    let ids: Vec<&str> = after_t1.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["b", "c"],
        "Some(t1): strict > excludes the boundary row"
    );

    // Past the newest row → empty.
    let after_t3 = memories_updated_since(&conn, Some(t3), 100).expect("some path empty");
    assert!(
        after_t3.is_empty(),
        "Some(t3): nothing strictly newer than the max"
    );

    // LIMIT caps from the low end of the range (oldest-first under ASC).
    let one = memories_updated_since(&conn, Some(t1), 1).expect("some path limited");
    let ids: Vec<&str> = one.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["b"],
        "Some(t1) LIMIT 1: oldest row strictly after t1"
    );
}

#[test]
fn memories_updated_since_uses_updated_at_index() {
    // #1476 — the sargable Some path must resolve through
    // `idx_memories_updated_at`, not a full table scan. Assert the
    // query plan references the index via EXPLAIN QUERY PLAN.
    let conn = test_db();
    let mut stmt = conn
        .prepare(
            "EXPLAIN QUERY PLAN \
             SELECT id FROM memories WHERE updated_at > ?1 \
             ORDER BY updated_at ASC LIMIT ?2",
        )
        .expect("prepare explain");
    let plan: String = stmt
        .query_map(params!["2026-01-01T00:00:00+00:00", 10_i64], |r| {
            r.get::<_, String>(3)
        })
        .expect("explain rows")
        .map(|r| r.expect("explain detail"))
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        plan.contains("idx_memories_updated_at"),
        "sargable catchup query must use idx_memories_updated_at; plan was: {plan}"
    );
}

#[test]
fn perf_8_hierarchy_in_clause_cache_hits_on_repeat() {
    // PERF-8 — verify cached fragment matches the freshly-
    // computed value byte-equal. Cache invalidation isn't part
    // of the public contract (ancestors are deterministic on
    // the namespace input), so a cache hit must be wire-equal
    // to a cold compute.
    hierarchy_cache_clear_for_tests();
    let ns = Some("alphaone/team/alice");
    let (a, active_a) = hierarchy_in_clause(ns);
    let (b, active_b) = hierarchy_in_clause(ns);
    assert!(active_a && active_b);
    assert_eq!(
        a, b,
        "PERF-8: cached hierarchy_in_clause result drift on second lookup",
    );
    assert!(
        a.expect("non-None fragment")
            .contains("AND m.namespace IN ("),
        "PERF-8: fragment shape regressed",
    );
}

#[test]
fn perf_8_hierarchy_cache_handles_non_hierarchical_ns() {
    // Non-hierarchical namespaces (no `/`) MUST short-circuit
    // before touching the cache so the cache only stores the
    // legitimate entries.
    hierarchy_cache_clear_for_tests();
    let (frag, active) = hierarchy_in_clause(Some("global"));
    assert_eq!(frag, None);
    assert!(!active);
}

#[test]
fn perf_8_hierarchy_cache_bounded_under_pressure() {
    // Filling the cache past HIERARCHY_CACHE_MAX must not
    // unbounded-grow it; eviction kicks in beyond the cap.
    hierarchy_cache_clear_for_tests();
    for i in 0..(HIERARCHY_CACHE_MAX * 2) {
        let ns = format!("tenant{i}/sub");
        let _ = hierarchy_in_clause(Some(&ns));
    }
    let cache_len = hierarchy_cache().lock().unwrap().len();
    assert!(
        cache_len <= HIERARCHY_CACHE_MAX,
        "PERF-8: hierarchy cache grew unbounded: {cache_len} > {HIERARCHY_CACHE_MAX}",
    );
}

/// v0.7.0 #981 — `get_many` batches the SELECTs the semantic-phase
/// HNSW recall branch previously issued per-id. This test pins:
///   1. Empty `ids` short-circuits to an empty map without touching
///      the connection.
///   2. All requested + existing rows land in the result map.
///   3. Missing ids are silently dropped (no error, no panic) —
///      the caller observes via `map.get(&id).is_none()`.
///   4. Order doesn't matter — `IN (...)` is unordered; callers
///      that need original ordering re-apply via the hit list.
///   5. Chunking >500 ids still returns every row.
#[test]
fn get_many_batches_and_handles_empty_missing_and_chunked_inputs_981() {
    let conn = test_db();
    // Seed 3 rows.
    let m1 = make_memory("alpha", "ns/a", Tier::Long, 5);
    let m2 = make_memory("beta", "ns/b", Tier::Long, 5);
    let m3 = make_memory("gamma", "ns/c", Tier::Long, 5);
    insert(&conn, &m1).unwrap();
    insert(&conn, &m2).unwrap();
    insert(&conn, &m3).unwrap();

    // (1) Empty input.
    assert!(get_many(&conn, &[]).unwrap().is_empty());

    // (2) Existing ids.
    let ids = vec![m1.id.clone(), m2.id.clone()];
    let got = get_many(&conn, &ids).unwrap();
    assert_eq!(got.len(), 2);
    assert!(got.contains_key(&m1.id));
    assert!(got.contains_key(&m2.id));
    assert!(!got.contains_key(&m3.id));

    // (3) Mixed existing + missing — missing silently dropped.
    let mixed = vec![m1.id.clone(), "nope-not-a-real-id".to_string()];
    let got = get_many(&conn, &mixed).unwrap();
    assert_eq!(got.len(), 1);
    assert!(got.contains_key(&m1.id));

    // (4) Order doesn't matter — IN clause is set-like.
    let reversed = vec![m3.id.clone(), m2.id.clone(), m1.id.clone()];
    let got = get_many(&conn, &reversed).unwrap();
    assert_eq!(got.len(), 3);
    for id in &reversed {
        assert!(got.contains_key(id), "id {id} missing from set-fetch");
    }

    // (5) Chunked >500 ids still returns every row.
    let mut bulk: Vec<Memory> = Vec::with_capacity(750);
    let mut bulk_ids: Vec<String> = Vec::with_capacity(750);
    for i in 0..750 {
        let m = make_memory(&format!("bulk-{i}"), "ns/bulk", Tier::Long, 1);
        insert(&conn, &m).unwrap();
        bulk_ids.push(m.id.clone());
        bulk.push(m);
    }
    let got = get_many(&conn, &bulk_ids).unwrap();
    assert_eq!(
        got.len(),
        750,
        "chunked fetch >500 must still return every row",
    );
}

// Pins the Rust-side visibility predicate (`is_visible`) that the HNSW
// recall branch uses when SQL-side visibility can't be attached. Exercises
// every `MemoryScope` arm plus `matches_subtree`, which the integration
// recall paths only hit for whichever scope the fixture corpus happens to
// carry — leaving the other arms uncovered. Deterministic, no DB.
#[test]
fn is_visible_scope_matrix_covers_every_arm() {
    // v0.8.0 #1720 A4 — Private is owner-keyed; team/unit/org stay
    // namespace-keyed (by design). `caller` is the resolved
    // visibility principal (the agent's `metadata.agent_id`),
    // DISTINCT from the namespace prefixes.
    const ALICE: &str = "ai:alice";
    const BOB: &str = "ai:bob";

    // No-agent (all-None prefixes) bypasses the filter entirely,
    // regardless of caller.
    let unfiltered = (None, None, None, None);
    assert!(super::is_visible(
        &mem_with_scope_owner("acme/eng/web", Some("private"), Some(ALICE)),
        &unfiltered,
        Some(BOB),
    ));

    // 4-level agent ns populates every prefix slot:
    // p=acme/eng/web/team, t=acme/eng/web, u=acme/eng, o=acme.
    let prefixes = super::compute_visibility_prefixes(Some("acme/eng/web/team"));
    assert_eq!(
        prefixes,
        (
            Some("acme/eng/web/team".to_string()),
            Some("acme/eng/web".to_string()),
            Some("acme/eng".to_string()),
            Some("acme".to_string()),
        )
    );

    // Collective: visible to anyone (caller irrelevant).
    assert!(super::is_visible(
        &mem_with_scope("zzz/other", Some("collective")),
        &prefixes,
        Some(BOB),
    ));

    // Private: OWNER-keyed — owner sees it regardless of namespace;
    // a non-owner does NOT (this is the #1720 leak fix). The
    // pre-#1720 contract (visible iff same namespace) is GONE.
    assert!(super::is_visible(
        &mem_with_scope_owner("zzz/unrelated/ns", Some("private"), Some(ALICE)),
        &prefixes,
        Some(ALICE),
    ));
    assert!(!super::is_visible(
        &mem_with_scope_owner("acme/eng/web/team", Some("private"), Some(ALICE)),
        &prefixes,
        Some(BOB),
    ));
    // Inbox carve-out: target_agent_id=bob lets bob read alice's
    // private row.
    {
        let mut inbox = mem_with_scope_owner("acme/eng/web/team", Some("private"), Some(ALICE));
        if let serde_json::Value::Object(map) = &mut inbox.metadata {
            map.insert(
                crate::META_KEY_TARGET_AGENT_ID.to_string(),
                serde_json::Value::String(BOB.to_string()),
            );
        }
        assert!(super::is_visible(&inbox, &prefixes, Some(BOB)));
    }
    // Fail-closed: a NULL caller sees NO private rows.
    assert!(!super::is_visible(
        &mem_with_scope_owner("acme/eng/web/team", Some("private"), Some(ALICE)),
        &prefixes,
        None,
    ));

    // Absent scope key → MemoryScope::default() (Private) → owner-keyed.
    assert!(super::is_visible(
        &mem_with_scope_owner("acme/eng/web/team", None, Some(ALICE)),
        &prefixes,
        Some(ALICE),
    ));
    assert!(!super::is_visible(
        &mem_with_scope_owner("acme/eng/web/team", None, Some(ALICE)),
        &prefixes,
        Some(BOB),
    ));

    // Team subtree (t = acme/eng/web): exact + descendant in, sibling
    // out. Namespace-keyed — caller identity does not gate team/unit/org.
    assert!(super::is_visible(
        &mem_with_scope("acme/eng/web", Some("team")),
        &prefixes,
        Some(BOB),
    ));
    assert!(super::is_visible(
        &mem_with_scope("acme/eng/web/team/v2", Some("team")),
        &prefixes,
        Some(BOB),
    ));
    assert!(!super::is_visible(
        &mem_with_scope("acme/eng/api", Some("team")),
        &prefixes,
        Some(BOB),
    ));

    // Unit subtree (u = acme/eng).
    assert!(super::is_visible(
        &mem_with_scope("acme/eng", Some("unit")),
        &prefixes,
        Some(BOB),
    ));
    assert!(!super::is_visible(
        &mem_with_scope("acme/sales", Some("unit")),
        &prefixes,
        Some(BOB),
    ));

    // Org subtree (o = acme).
    assert!(super::is_visible(
        &mem_with_scope("acme", Some("org")),
        &prefixes,
        Some(BOB),
    ));
    assert!(!super::is_visible(
        &mem_with_scope("globex", Some("org")),
        &prefixes,
        Some(BOB),
    ));

    // matches_subtree None arm: a shallow agent leaves the org slot empty,
    // so an org-scoped memory is denied (no prefix to match against).
    let shallow = super::compute_visibility_prefixes(Some("acme"));
    assert_eq!(shallow.3, None);
    assert!(!super::is_visible(
        &mem_with_scope("acme", Some("org")),
        &shallow,
        Some(BOB),
    ));

    // Unknown scope string → from_str None → caller denied.
    assert!(!super::is_visible(
        &mem_with_scope("acme/eng/web/team", Some("definitely-not-a-scope")),
        &prefixes,
        Some(BOB),
    ));

    // None-agent → all-None tuple (the no-filter sentinel).
    assert_eq!(
        super::compute_visibility_prefixes(None),
        (None, None, None, None)
    );
}

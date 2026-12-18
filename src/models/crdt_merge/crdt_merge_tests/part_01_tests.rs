// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

/// #2207 — the #1834 claim-bitemporal `valid_until` MUST resolve so a
/// peer that CLOSED a claim wins by id: a remote-newer close (present
/// `valid_until`, newer `updated_at`) replaces the local OPEN value
/// (`None`); a stale remote open (`None`, older `updated_at`) does NOT
/// clobber a fresher local close; `valid_from` stays LOCAL-immutable.
#[test]
fn merge_memory_valid_until_close_wins_and_valid_from_local() {
    // (a) remote-newer close wins over local open.
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.valid_from = Some("2026-06-01T00:00:00+00:00".into());
    local.valid_until = None; // open
    let mut remote = base("a", "2026-06-16T09:00:00+00:00");
    remote.valid_from = Some("2026-06-02T00:00:00+00:00".into()); // must be ignored
    remote.valid_until = Some("2026-06-10T00:00:00+00:00".into()); // closed
    let merged = merge_memory(&local, &remote);
    assert_eq!(
        merged.valid_until.as_deref(),
        Some("2026-06-10T00:00:00+00:00"),
        "a peer's newer close must win (replicates by id)"
    );
    assert_eq!(
        merged.valid_from.as_deref(),
        Some("2026-06-01T00:00:00+00:00"),
        "valid_from is LOCAL-immutable (genesis-wins, like the upsert arm)"
    );

    // (b) a stale remote open must NOT reopen a fresher local close.
    let mut local_closed = base("a", "2026-06-16T09:00:00+00:00");
    local_closed.valid_until = Some("2026-06-10T00:00:00+00:00".into());
    let mut stale_open = base("a", "2026-06-16T00:00:00+00:00");
    stale_open.valid_until = None;
    let merged_b = merge_memory(&local_closed, &stale_open);
    assert_eq!(
        merged_b.valid_until.as_deref(),
        Some("2026-06-10T00:00:00+00:00"),
        "a stale open must not clobber a fresher local close (close is sticky)"
    );
}

#[test]
fn merge_memory_tags_union_dedup_both_survive() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.tags = vec!["x".into(), "shared".into()];
    let mut remote = base("a", "2026-06-16T00:00:01+00:00");
    remote.tags = vec!["shared".into(), "y".into()];

    let merged = merge_memory(&local, &remote);
    // Both agents' tags survive; "shared" deduped once.
    assert_eq!(merged.tags, vec!["x", "shared", "y"]);
}

#[test]
fn merge_memory_priority_max() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.priority = 3;
    let mut remote = base("a", "2026-06-16T00:00:01+00:00");
    remote.priority = 9;
    assert_eq!(merge_memory(&local, &remote).priority, 9);
    // Order-independent.
    assert_eq!(merge_memory(&remote, &local).priority, 9);
}

#[test]
fn merge_memory_confidence_max() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.confidence = 0.2;
    let mut remote = base("a", "2026-06-16T00:00:01+00:00");
    remote.confidence = 0.8;
    assert!((merge_memory(&local, &remote).confidence - 0.8).abs() < f64::EPSILON);
}

#[test]
fn merge_memory_access_count_max() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.access_count = 40;
    let mut remote = base("a", "2026-06-16T00:00:01+00:00");
    remote.access_count = 7;
    assert_eq!(merge_memory(&local, &remote).access_count, 40);
}

#[test]
fn merge_memory_created_at_min() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.created_at = "2026-06-16T05:00:00+00:00".into();
    let mut remote = base("a", "2026-06-16T00:00:01+00:00");
    remote.created_at = "2026-06-16T01:00:00+00:00".into();
    // Earliest creation wins.
    assert_eq!(
        merge_memory(&local, &remote).created_at,
        "2026-06-16T01:00:00+00:00"
    );
}

#[test]
fn merge_memory_updated_at_max() {
    let local = base("a", "2026-06-16T00:00:00+00:00");
    let remote = base("a", "2026-06-16T09:00:00+00:00");
    assert_eq!(
        merge_memory(&local, &remote).updated_at,
        "2026-06-16T09:00:00+00:00"
    );
}

#[test]
fn merge_memory_expires_at_null_wins_over_date() {
    // local has an expiry, remote is immortal (null) ⇒ null wins.
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.expires_at = Some("2026-06-17T00:00:00+00:00".into());
    let remote = base("a", "2026-06-16T00:00:01+00:00"); // expires_at None
    assert_eq!(merge_memory(&local, &remote).expires_at, None);
    // Commutative.
    assert_eq!(merge_memory(&remote, &local).expires_at, None);
}

#[test]
fn merge_memory_expires_at_max_when_both_present() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.expires_at = Some("2026-06-17T00:00:00+00:00".into());
    let mut remote = base("a", "2026-06-16T00:00:01+00:00");
    remote.expires_at = Some("2026-06-20T00:00:00+00:00".into());
    // Later expiry wins.
    assert_eq!(
        merge_memory(&local, &remote).expires_at,
        Some("2026-06-20T00:00:00+00:00".into())
    );
}

#[test]
fn merge_memory_tier_max_durability() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.tier = Tier::Mid;
    let mut remote = base("a", "2026-06-16T00:00:01+00:00");
    remote.tier = Tier::Long;
    assert_eq!(merge_memory(&local, &remote).tier, Tier::Long);
    // Never downgrade: long + short ⇒ long.
    let mut s = base("a", "2026-06-16T00:00:02+00:00");
    s.tier = Tier::Short;
    let mut l = base("a", "2026-06-16T00:00:00+00:00");
    l.tier = Tier::Long;
    assert_eq!(merge_memory(&s, &l).tier, Tier::Long);
}

#[test]
fn merge_memory_lww_newer_updated_at_wins() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.title = "old".into();
    local.content = "old-c".into();
    local.namespace = "old-ns".into();
    local.memory_kind = MemoryKind::Observation;
    local.lifecycle_state = LifecycleState::Open;

    let mut remote = base("a", "2026-06-16T09:00:00+00:00");
    remote.title = "new".into();
    remote.content = "new-c".into();
    remote.namespace = "new-ns".into();
    remote.memory_kind = MemoryKind::Decision;
    remote.lifecycle_state = LifecycleState::Done;

    let merged = merge_memory(&local, &remote);
    assert_eq!(merged.title, "new");
    assert_eq!(merged.content, "new-c");
    assert_eq!(merged.namespace, "new-ns");
    assert_eq!(merged.memory_kind, MemoryKind::Decision);
    assert_eq!(merged.lifecycle_state, LifecycleState::Done);
}

#[test]
fn merge_memory_local_taint_survives_and_remote_taint_is_not_adopted() {
    // Boids item 3 R2.4 (#3266 / #3750) — REWRITTEN from the pre-R2
    // `..._participates_in_lww` pin, which asserted the opposite: that a
    // newer remote visible state CLEARS a local taint (and a newer remote
    // taint is ADOPTED). Under R2.1 (variant B) containment is a
    // node-local overlay: a local contaminated / quarantined state is never
    // replaced by the wire, and a wire taint is never adopted. Reversal is
    // the signed operator decontaminate (R2.5), never a peer write.
    let mut older_contaminated = base("a", "2026-06-16T00:00:00+00:00");
    older_contaminated.lifecycle_state = LifecycleState::Contaminated;
    let mut newer_open = base("a", "2026-06-16T09:00:00+00:00");
    newer_open.lifecycle_state = LifecycleState::Open;
    // FLIPPED: the local taint survives a strictly-newer remote visible state.
    assert_eq!(
        merge_memory(&older_contaminated, &newer_open).lifecycle_state,
        LifecycleState::Contaminated
    );
    // A remote taint is NOT adopted over a local visible state (a
    // hand-crafted push cannot taint-DoS a node).
    assert_eq!(
        merge_memory(&newer_open, &older_contaminated).lifecycle_state,
        LifecycleState::Open
    );
    // A LOCAL quarantine (the #1948 overlay) also survives a newer remote.
    let mut local_q = base("a", "2026-06-16T00:00:00+00:00");
    local_q.lifecycle_state = LifecycleState::Quarantined;
    assert_eq!(
        merge_memory(&local_q, &newer_open).lifecycle_state,
        LifecycleState::Quarantined
    );
    // A remote taint is not adopted even when the local row is tombstoned.
    let mut local_t = base("a", "2026-06-16T00:00:00+00:00");
    local_t.lifecycle_state = LifecycleState::Tombstoned;
    let mut newer_c = base("a", "2026-06-16T09:00:00+00:00");
    newer_c.lifecycle_state = LifecycleState::Contaminated;
    assert_eq!(
        merge_memory(&local_t, &newer_c).lifecycle_state,
        LifecycleState::Tombstoned
    );
    // Ruling variant B: `tombstoned` is a REPLICATED deletion — it keeps
    // newer-wins in BOTH directions (the #3699 title-slot convergence).
    let mut newer_t = base("a", "2026-06-16T09:00:00+00:00");
    newer_t.lifecycle_state = LifecycleState::Tombstoned;
    let mut older_open2 = base("a", "2026-06-16T00:00:00+00:00");
    older_open2.lifecycle_state = LifecycleState::Open;
    assert_eq!(
        merge_memory(&older_open2, &newer_t).lifecycle_state,
        LifecycleState::Tombstoned
    );
    assert_eq!(
        merge_memory(&local_t, &newer_open).lifecycle_state,
        LifecycleState::Open
    );
    // A `quarantined` reaching the merge is THIS node's #1948 route-IN
    // verdict (the wire value was normalised to `open` first, R2.3), so it
    // takes the ordinary newer-wins pick over a visible local row.
    let mut newer_q = base("a", "2026-06-16T09:00:00+00:00");
    newer_q.lifecycle_state = LifecycleState::Quarantined;
    assert_eq!(
        merge_memory(&older_open2, &newer_q).lifecycle_state,
        LifecycleState::Quarantined
    );
    // SYMMETRY KEPT for non-taint states: ordinary LWW, both argument orders.
    let mut older_open = base("a", "2026-06-16T00:00:00+00:00");
    older_open.lifecycle_state = LifecycleState::Open;
    let mut newer_done = base("a", "2026-06-16T09:00:00+00:00");
    newer_done.lifecycle_state = LifecycleState::Done;
    assert_eq!(
        merge_memory(&older_open, &newer_done).lifecycle_state,
        LifecycleState::Done
    );
    assert_eq!(
        merge_memory(&newer_done, &older_open).lifecycle_state,
        LifecycleState::Done
    );
}

#[test]
fn merge_memory_contamination_marker_is_node_local_3266() {
    // Boids item 3 R2.3 — the local marker (the restore anchor) survives a
    // newer remote clean row; a remote marker is never adopted.
    let key = crate::storage::CONTAMINATION_METADATA_KEY;
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.lifecycle_state = LifecycleState::Contaminated;
    local.metadata = json!({ key: { "prior_lifecycle_state": "done" } });
    let mut remote = base("a", "2026-06-16T09:00:00+00:00");
    remote.metadata = json!({ "note": "peer" });
    let merged = merge_memory(&local, &remote);
    assert_eq!(merged.metadata[key]["prior_lifecycle_state"], "done");
    assert_eq!(merged.metadata["note"], "peer");

    let clean_local = base("a", "2026-06-16T00:00:00+00:00");
    let mut marked_remote = base("a", "2026-06-16T09:00:00+00:00");
    marked_remote.metadata = json!({ key: { "prior_lifecycle_state": "open" } });
    assert!(
        merge_memory(&clean_local, &marked_remote)
            .metadata
            .get(key)
            .is_none(),
        "a remote contamination marker must never be adopted"
    );
}

#[test]
fn normalise_inbound_node_local_overlay_3266() {
    // Boids item 3 R2.3 — the receive gate: a wire taint / quarantine lands
    // `open` with no marker; a wire tombstone and ordinary states pass
    // through untouched (variant B).
    let key = crate::storage::CONTAMINATION_METADATA_KEY;
    for st in NODE_LOCAL_LIFECYCLE_STATES {
        let mut m = base("a", "2026-06-16T00:00:00+00:00");
        m.lifecycle_state = st;
        m.metadata = json!({ key: { "prior_lifecycle_state": "done" }, "k": 1 });
        assert!(normalise_inbound_node_local_overlay(&mut m));
        assert_eq!(m.lifecycle_state, LifecycleState::Open);
        assert!(m.metadata.get(key).is_none());
        assert_eq!(m.metadata["k"], 1);
    }
    for st in [
        LifecycleState::Tombstoned,
        LifecycleState::Done,
        LifecycleState::Open,
    ] {
        let mut m = base("a", "2026-06-16T00:00:00+00:00");
        m.lifecycle_state = st;
        assert!(!normalise_inbound_node_local_overlay(&mut m));
        assert_eq!(m.lifecycle_state, st);
    }
    // A marker alone (on a visible row) is still stripped.
    let mut m = base("a", "2026-06-16T00:00:00+00:00");
    m.metadata = json!({ key: {} });
    assert!(normalise_inbound_node_local_overlay(&mut m));
    assert!(m.metadata.get(key).is_none());
}

#[test]
fn title_slot_metadata_sql_names_every_node_local_key_f1_goal4() {
    let (sqlite, pg) = (
        sqlite_title_slot_newer_metadata(),
        pg_title_slot_newer_metadata(),
    );
    for key in NODE_LOCAL_METADATA_KEYS {
        assert!(sqlite.contains(&format!("'$.{key}'")), "{sqlite}");
        assert!(sqlite.contains(&format!("'{key}'")), "{sqlite}");
        assert!(pg.contains(&format!("'{key}'")), "{pg}");
    }
    assert!(pg.starts_with("((EXCLUDED.metadata - ARRAY["), "{pg}");
    assert!(pg_node_local_overlay("$15::jsonb").starts_with("(($15::jsonb - ARRAY["));
}

#[test]
fn lifecycle_case_sql_twin_names_only_the_variant_b_set_3266() {
    let case = lifecycle_local_taint_wins_case(
        "excluded",
        "memories",
        &crate::models::write_clock::sqlite_updated_at_newer("excluded", "memories", true),
    );
    assert!(case.contains("memories.lifecycle_state IN ('contaminated', 'quarantined')"));
    assert!(case.contains("excluded.lifecycle_state = 'contaminated'"));
    assert!(
        !case.contains("tombstoned"),
        "tombstoned keeps newer-wins adoption (ruling variant B): {case}"
    );
}

#[test]
fn federation_lifecycle_rejects_invalid_non_overlay_transitions_g16() {
    // #10646 (G-16): verify `can_federation_transition_to` matches the
    // exact transitive closure of `LifecycleState::can_transition_to` on
    // all 25 `(visible, visible)` pairs, and `merge_memory` holds local on
    // every forbidden backward / terminal regression even when remote is
    // strictly newer.
    let visible = crate::models::memory::RECALL_VISIBLE_LIFECYCLE_STATES;
    let reachable = |from: LifecycleState, to: LifecycleState| -> bool {
        let mut visited = vec![from];
        let mut idx = 0;
        while idx < visited.len() {
            let cur = visited[idx];
            idx += 1;
            if cur == to {
                return true;
            }
            for cand in visible {
                if cur.can_transition_to(cand) && !visited.contains(&cand) {
                    visited.push(cand);
                }
            }
        }
        false
    };
    for from in visible {
        for to in visible {
            let expected = reachable(from, to);
            assert_eq!(
                from.can_federation_transition_to(to),
                expected,
                "mismatch for {from:?} -> {to:?}"
            );
            let mut local = base("a", "2026-06-16T00:00:00+00:00");
            local.lifecycle_state = from;
            let mut remote = base("a", "2026-06-16T09:00:00+00:00");
            remote.lifecycle_state = to;
            let merged = merge_memory(&local, &remote);
            assert_eq!(
                merged.lifecycle_state,
                if expected { to } else { from },
                "merge_memory({from:?}, newer {to:?})"
            );
        }
    }
}

#[test]
fn merge_memory_lww_tie_breaks_on_id_deterministically() {
    // Same updated_at; the lexically-greater id wins the tiebreak.
    let mut low = base("a", "2026-06-16T00:00:00+00:00");
    low.title = "from-a".into();
    let mut high = base("b", "2026-06-16T00:00:00+00:00");
    high.title = "from-b".into();
    // Note: id mismatch would trip the debug_assert; for this test we
    // deliberately use distinct ids to exercise the tiebreak, and the
    // assertion is only that the (updated_at, id)-maximal side wins.
    // `b` > `a`, so "from-b" wins regardless of argument order.
    assert_eq!(merge_lww_title(&low, &high), "from-b");
    assert_eq!(merge_lww_title(&high, &low), "from-b");
}

/// Helper exercising only the LWW title pick (bypasses the
/// same-id debug_assert so the id tiebreak can be tested directly).
fn merge_lww_title(a: &Memory, b: &Memory) -> String {
    lww(a, b, &a.title, &b.title)
}

#[test]
fn attest_rank_reads_metadata_level() {
    let claimed = with_attest(base("a", "2026-06-16T00:00:00+00:00"), "claimed");
    let attested = with_attest(base("a", "2026-06-16T00:00:00+00:00"), "agent_attested");
    let absent = base("a", "2026-06-16T00:00:00+00:00"); // metadata {}
    assert_eq!(attest_rank(&claimed), 0);
    assert_eq!(attest_rank(&attested), 1);
    assert_eq!(attest_rank(&absent), 0);
}

#[test]
fn merge_tiebreak_prefers_higher_attest_rank_on_updated_at_tie() {
    // Same id, same updated_at — the attested row must win the LWW
    // tiebreak ahead of the lexical-id fallback, regardless of order.
    let mut local = with_attest(base("a", "2026-06-16T00:00:00+00:00"), "agent_attested");
    local.title = "attested".into();
    let mut remote = with_attest(base("a", "2026-06-16T00:00:00+00:00"), "claimed");
    remote.title = "unsigned".into();

    assert_eq!(merge_memory(&local, &remote).title, "attested");
    // Commutative: the attested side wins regardless of argument order.
    assert_eq!(merge_memory(&remote, &local).title, "attested");
}

#[test]
fn merge_updated_at_still_dominates_attest_rank() {
    // A strictly-newer unsigned edit still wins over an older attested
    // one — attest_rank only breaks an `updated_at` TIE, it is the
    // middle key, not the primary one.
    let attested_old = with_attest(base("a", "2026-06-16T00:00:00+00:00"), "agent_attested");
    let mut claimed_new = with_attest(base("a", "2026-06-16T09:00:00+00:00"), "claimed");
    claimed_new.title = "newer".into();
    assert_eq!(merge_memory(&attested_old, &claimed_new).title, "newer");
}

#[test]
fn sanitize_inbound_attestation_neutralizes_self_asserted_level() {
    // A forged remote self-asserting agent_attested is reset to claimed.
    let forged = with_attest(base("a", "2026-06-16T00:00:00+00:00"), "agent_attested");
    let sanitized = sanitize_inbound_attestation(&forged);
    assert_eq!(attest_rank(&sanitized), 0);
    assert_eq!(
        sanitized
            .metadata
            .get("attest_level")
            .and_then(Value::as_str),
        Some("claimed")
    );
}

#[test]
fn sanitize_inbound_attestation_leaves_absent_level_absent() {
    // A row that never carried attest_level does not gain the key.
    let no_level = base("a", "2026-06-16T00:00:00+00:00"); // metadata {}
    let sanitized = sanitize_inbound_attestation(&no_level);
    assert!(sanitized.metadata.get("attest_level").is_none());
    assert_eq!(attest_rank(&sanitized), 0);
}

// ---- #2863 reassert_verified_attestation --------------------------------

/// A `base`-shaped row carrying `agent_id` + `write_signature` + a given
/// `attest_level` (the six signed-surface fields come from `base`).
fn signed_row_2863(sig: &str, level: &str) -> Memory {
    let mut m = base("a", "2026-06-16T00:00:00+00:00");
    m.metadata = json!({
        "agent_id": "ai:hive-author",
        "write_signature": sig,
        "attest_level": level,
    });
    m
}

fn level_of(m: &Memory) -> Option<&str> {
    m.metadata.get("attest_level").and_then(Value::as_str)
}

#[test]
fn reassert_restores_agent_attested_on_matching_surface_2863() {
    // sanitize demoted the merged row to `claimed`, but its full SignableWrite
    // surface + write_signature equals the receiver-verified inbound → restore.
    let verified = signed_row_2863("SIG", "agent_attested");
    let merged = signed_row_2863("SIG", "claimed");
    let out = reassert_verified_attestation(merged, &verified, true);
    assert_eq!(level_of(&out), Some("agent_attested"));
}

#[test]
fn reassert_noop_when_not_receiver_verified_2863() {
    // Non-receive callers pass false → byte-identical legacy merge (claimed).
    let verified = signed_row_2863("SIG", "agent_attested");
    let merged = signed_row_2863("SIG", "claimed");
    let out = reassert_verified_attestation(merged, &verified, false);
    assert_eq!(level_of(&out), Some("claimed"));
}

#[test]
fn reassert_noop_on_content_surface_mismatch_2863() {
    // A Frankenstein / local-won row (different content) must stay claimed.
    let verified = signed_row_2863("SIG", "agent_attested");
    let mut merged = signed_row_2863("SIG", "claimed");
    merged.content = "DIFFERENT-CONTENT".into();
    let out = reassert_verified_attestation(merged, &verified, true);
    assert_eq!(level_of(&out), Some("claimed"));
}

#[test]
fn reassert_noop_on_signature_mismatch_2863() {
    // A DIFFERENT write_signature (a distinct signed unit) must not be laundered.
    let verified = signed_row_2863("SIG-A", "agent_attested");
    let merged = signed_row_2863("SIG-B", "claimed");
    let out = reassert_verified_attestation(merged, &verified, true);
    assert_eq!(level_of(&out), Some("claimed"));
}

#[test]
fn reassert_noop_when_signature_absent_2863() {
    // No write_signature on either side → fail-closed (never re-assert).
    let mut verified = base("a", "2026-06-16T00:00:00+00:00");
    verified.metadata = json!({ "agent_id": "ai:hive-author", "attest_level": "agent_attested" });
    let mut merged = base("a", "2026-06-16T00:00:00+00:00");
    merged.metadata = json!({ "agent_id": "ai:hive-author", "attest_level": "claimed" });
    let out = reassert_verified_attestation(merged, &verified, true);
    assert_eq!(level_of(&out), Some("claimed"));
}

/// Set `metadata.version_vector` from `(peer, ts)` pairs (test helper).
fn with_clock(mut m: Memory, pairs: &[(&str, &str)]) -> Memory {
    let entries: serde_json::Map<String, Value> = pairs
        .iter()
        .map(|(p, t)| ((*p).to_string(), Value::String((*t).to_string())))
        .collect();
    m.metadata = json!({ "version_vector": { "entries": entries } });
    m
}

fn clock_of(m: &Memory) -> std::collections::BTreeMap<String, String> {
    parse_version_vector(&m.metadata).entries
}

#[test]
fn version_vector_merges_by_pointwise_max_union() {
    // Disjoint peers both survive; a shared peer takes the later ts.
    let local = with_clock(
        base("a", "2026-06-16T00:00:00+00:00"),
        &[
            ("node-a", "2026-06-16T05:00:00+00:00"),
            ("shared", "2026-06-16T01:00:00+00:00"),
        ],
    );
    let remote = with_clock(
        base("a", "2026-06-16T00:00:01+00:00"),
        &[
            ("node-b", "2026-06-16T07:00:00+00:00"),
            ("shared", "2026-06-16T09:00:00+00:00"),
        ],
    );
    let merged = clock_of(&merge_memory(&local, &remote));
    assert_eq!(
        merged.get("node-a").map(String::as_str),
        Some("2026-06-16T05:00:00+00:00")
    );
    assert_eq!(
        merged.get("node-b").map(String::as_str),
        Some("2026-06-16T07:00:00+00:00")
    );
    // shared → the LATER timestamp (pointwise max), not a row-LWW pick.
    assert_eq!(
        merged.get("shared").map(String::as_str),
        Some("2026-06-16T09:00:00+00:00")
    );
}

#[test]
fn version_vector_preserves_observation_of_lww_losing_row() {
    // The 5-agent vote (4d3ea1c5) correctness regression case: the
    // row with the OLDER updated_at LOSES the row-level LWW, yet it
    // carries a NEWER timestamp for `peer-x`. A deep-merge/LWW path
    // would discard that observation; pointwise-max MUST keep it.
    let lww_loser = with_clock(
        base("a", "2026-06-16T00:00:00+00:00"), // older updated_at (loses LWW)
        &[("peer-x", "2026-06-16T23:00:00+00:00")], // but newer peer-x obs
    );
    let lww_winner = with_clock(
        base("a", "2026-06-16T09:00:00+00:00"), // newer updated_at (wins LWW)
        &[("peer-x", "2026-06-16T02:00:00+00:00")],
    );
    let merged = clock_of(&merge_memory(&lww_winner, &lww_loser));
    // peer-x keeps the LATER (23:00) timestamp even though its carrier
    // lost the row-LWW — causal history is not lost.
    assert_eq!(
        merged.get("peer-x").map(String::as_str),
        Some("2026-06-16T23:00:00+00:00")
    );
}

#[test]
fn version_vector_merge_is_commutative_and_idempotent() {
    let local = with_clock(
        base("a", "2026-06-16T00:00:00+00:00"),
        &[("node-a", "2026-06-16T05:00:00+00:00")],
    );
    let remote = with_clock(
        base("a", "2026-06-16T00:00:01+00:00"),
        &[("node-b", "2026-06-16T07:00:00+00:00")],
    );
    let ab = clock_of(&merge_memory(&local, &remote));
    let ba = clock_of(&merge_memory(&remote, &local));
    assert_eq!(ab, ba, "version_vector merge commutative");
    // Idempotent: merging a row with itself is unchanged.
    assert_eq!(clock_of(&merge_memory(&local, &local)), clock_of(&local));
}

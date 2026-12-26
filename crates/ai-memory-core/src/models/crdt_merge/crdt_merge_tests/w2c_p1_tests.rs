// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10830` Wave 2C (`STD1-P1-4`, `DIST-P1-5`) unit tests for CRDT merge.

use super::*;

#[test]
fn std1_p1_4_reserved_upsert_metadata_keys_preserved_local_wins() {
    let mut local = base("m-reserved", "2026-06-16T01:00:00Z");
    local.metadata = json!({
        "agent_id": "local-agent",
        "derived_from": ["src-1"],
        "consolidated_from_agents": ["agent-a"],
        "content_principal": "agent:local",
        "agent_pubkey": "LOCAL_KEY_B64",
        "pubkey_bound_at": "2026-06-16T00:00:00Z",
        "ordinary": "old"
    });
    let mut remote = base("m-reserved", "2026-06-16T02:00:00Z");
    remote.metadata = json!({
        "agent_id": "remote-agent",
        "derived_from": ["evil-src"],
        "consolidated_from_agents": ["evil-agent"],
        "content_principal": "owner",
        "agent_pubkey": "ATTACKER_KEY_B64",
        "pubkey_bound_at": "2026-06-16T02:00:00Z",
        "ordinary": "new"
    });
    let merged = merge_memory(&local, &remote);
    assert_eq!(merged.metadata["agent_id"], "local-agent");
    assert_eq!(merged.metadata["derived_from"], json!(["src-1"]));
    assert_eq!(
        merged.metadata["consolidated_from_agents"],
        json!(["agent-a"])
    );
    assert_eq!(merged.metadata["content_principal"], "agent:local");
    assert_eq!(merged.metadata["agent_pubkey"], "LOCAL_KEY_B64");
    assert_eq!(merged.metadata["pubkey_bound_at"], "2026-06-16T00:00:00Z");
    assert_eq!(merged.metadata["ordinary"], "new");

    // Also verify remote cannot inject `agent_pubkey` / `pubkey_bound_at` when local lacks them,
    // while provenance keys absent locally are retained from remote.
    let local_empty = base("m-reserved", "2026-06-16T01:00:00Z");
    let merged2 = merge_memory(&local_empty, &remote);
    assert!(merged2.metadata.get("agent_pubkey").is_none());
    assert!(merged2.metadata.get("pubkey_bound_at").is_none());
    assert_eq!(merged2.metadata["derived_from"], json!(["evil-src"]));
}

#[test]
fn std1_p1_4_sticky_reflection_and_persona_memory_kind_commutative() {
    let mut reflection_old = base("m-kind", "2026-06-16T01:00:00Z");
    reflection_old.memory_kind = MemoryKind::Reflection;
    reflection_old.metadata = json!({ "kind_provenance": "declared" });

    let mut obs_new = base("m-kind", "2026-06-16T03:00:00Z");
    obs_new.memory_kind = MemoryKind::Observation;
    obs_new.metadata = json!({ "kind_provenance": "regex" });

    let m_ab = merge_memory(&reflection_old, &obs_new);
    let m_ba = merge_memory(&obs_new, &reflection_old);
    assert_eq!(m_ab.memory_kind, MemoryKind::Reflection);
    assert_eq!(m_ba.memory_kind, MemoryKind::Reflection);
    assert_eq!(m_ab.metadata["kind_provenance"], "declared");
    assert_eq!(m_ba.metadata["kind_provenance"], "declared");

    let mut persona_old = base("m-kind", "2026-06-16T01:00:00Z");
    persona_old.memory_kind = MemoryKind::Persona;
    persona_old.metadata = json!({ "kind_provenance": "channel_derived" });
    let m_pa = merge_memory(&persona_old, &obs_new);
    let m_ap = merge_memory(&obs_new, &persona_old);
    assert_eq!(m_pa.memory_kind, MemoryKind::Persona);
    assert_eq!(m_ap.memory_kind, MemoryKind::Persona);
    assert_eq!(m_pa.metadata["kind_provenance"], "channel_derived");
    assert_eq!(m_ap.metadata["kind_provenance"], "channel_derived");

    // Reflection outranks Persona commutatively.
    let m_rp = merge_memory(&reflection_old, &persona_old);
    let m_pr = merge_memory(&persona_old, &reflection_old);
    assert_eq!(m_rp.memory_kind, MemoryKind::Reflection);
    assert_eq!(m_pr.memory_kind, MemoryKind::Reflection);
}

#[test]
fn std1_p1_4_confidence_tuple_merges_atomically() {
    use crate::models::memory::ConfidenceSignals;
    let mut a = base("m-conf", "2026-06-16T01:00:00Z");
    a.confidence = 0.85;
    a.confidence_source = ConfidenceSource::Calibrated;
    a.confidence_signals = Some(ConfidenceSignals {
        source_age_days: 1.0,
        atom_derivation: true,
        prior_corroboration_count: 12,
        freshness_factor: 0.95,
        baseline_per_source: 0.8,
    });
    a.confidence_decayed_at = Some("2026-06-16T01:00:00Z".to_string());

    let mut b = base("m-conf", "2026-06-16T02:00:00Z");
    b.confidence = 0.42;
    b.confidence_source = ConfidenceSource::Decayed;
    b.confidence_signals = Some(ConfidenceSignals {
        source_age_days: 30.0,
        atom_derivation: false,
        prior_corroboration_count: 3,
        freshness_factor: 0.5,
        baseline_per_source: 0.5,
    });
    b.confidence_decayed_at = Some("2026-06-16T02:00:00Z".to_string());

    let ab = merge_memory(&a, &b);
    let ba = merge_memory(&b, &a);
    assert_eq!(ab.confidence.to_bits(), a.confidence.to_bits());
    assert_eq!(ab.confidence_source, ConfidenceSource::Calibrated);
    assert_eq!(
        ab.confidence_signals
            .as_ref()
            .map(|s| s.prior_corroboration_count),
        Some(12)
    );
    assert_eq!(ab.confidence_decayed_at, a.confidence_decayed_at);
    // Commutative: both orders pick the exact same coherent tuple.
    assert_eq!(ba.confidence.to_bits(), ab.confidence.to_bits());
    assert_eq!(ba.confidence_source, ab.confidence_source);
    assert_eq!(
        ba.confidence_signals
            .as_ref()
            .map(|s| s.prior_corroboration_count),
        ab.confidence_signals
            .as_ref()
            .map(|s| s.prior_corroboration_count)
    );
    assert_eq!(ba.confidence_decayed_at, ab.confidence_decayed_at);
}

#[test]
fn dist_p1_5_equal_microsecond_lww_converges_via_blake3_tiebreak() {
    let mut a = base("m-tie", "2026-06-16T01:00:00.123456Z");
    a.title = "alpha".to_string();
    a.content = "body-alpha".to_string();
    a.priority = 3;

    let mut b = base("m-tie", "2026-06-16T01:00:00.123456Z");
    b.title = "beta".to_string();
    b.content = "body-beta".to_string();
    b.priority = 7;

    let ab = merge_memory(&a, &b);
    let ba = merge_memory(&b, &a);
    assert_eq!(ab.title, ba.title);
    assert_eq!(ab.content, ba.content);
    assert_eq!(ab.priority, ba.priority);
    assert_eq!(as_json(&ab), as_json(&ba));
}

#[test]
fn dist_p1_5_lww_tiebreak_is_associative_and_absorptive_with_mixed_kind_and_confidence() {
    let ts = "2026-06-16T01:00:00.123456Z";
    let mut a = base("m-assoc", ts);
    a.title = "alpha".to_string();
    a.content = "body-alpha".to_string();
    a.memory_kind = MemoryKind::Reflection;
    a.confidence = 0.5;
    a.confidence_source = ConfidenceSource::CallerProvided;

    let mut b = base("m-assoc", ts);
    b.title = "beta".to_string();
    b.content = "body-beta".to_string();
    b.memory_kind = MemoryKind::Observation;
    b.confidence = 0.9;
    b.confidence_source = ConfidenceSource::Calibrated;

    let mut c = base("m-assoc", ts);
    c.title = "gamma".to_string();
    c.content = "body-gamma".to_string();
    c.memory_kind = MemoryKind::Persona;
    c.confidence = 0.7;
    c.confidence_source = ConfidenceSource::Decayed;

    // Replay absorption: merge(merge(A, B), A) == merge(A, B) and merge(merge(A, B), B) == merge(A, B).
    let ab = merge_memory(&a, &b);
    let aba = merge_memory(&ab, &a);
    let abb = merge_memory(&ab, &b);
    assert_eq!(as_json(&aba), as_json(&ab));
    assert_eq!(as_json(&abb), as_json(&ab));

    // 3-way associativity across all orderings.
    let ab_c = merge_memory(&merge_memory(&a, &b), &c);
    let a_bc = merge_memory(&a, &merge_memory(&b, &c));
    let cb_a = merge_memory(&merge_memory(&c, &b), &a);
    assert_eq!(ab_c.title, a_bc.title);
    assert_eq!(ab_c.content, a_bc.content);
    assert_eq!(ab_c.title, cb_a.title);
    assert_eq!(ab_c.content, cb_a.content);
    assert_eq!(ab_c.memory_kind, a_bc.memory_kind);
    assert_eq!(ab_c.confidence_source, a_bc.confidence_source);
    assert_eq!(as_json(&ab_c), as_json(&a_bc));
    assert_eq!(as_json(&ab_c), as_json(&cb_a));
}

#[test]
fn std1_p1_4_confidence_tuple_is_commutative_associative_and_rejects_nan() {
    // 1. Finite always beats NaN and +Inf in both argument orders.
    let mut finite = base("m-nan", "2026-06-16T01:00:00Z");
    finite.confidence = 0.42;
    finite.confidence_source = ConfidenceSource::CallerProvided;

    let mut nan_mem = base("m-nan", "2026-06-16T02:00:00Z");
    nan_mem.confidence = f64::NAN;
    nan_mem.confidence_source = ConfidenceSource::Calibrated;

    let mut inf_mem = base("m-nan", "2026-06-16T03:00:00Z");
    inf_mem.confidence = f64::INFINITY;
    inf_mem.confidence_source = ConfidenceSource::Decayed;

    for bad in [&nan_mem, &inf_mem] {
        let fb = merge_memory(&finite, bad);
        let bf = merge_memory(bad, &finite);
        assert!(fb.confidence.is_finite());
        assert!(bf.confidence.is_finite());
        assert_eq!(fb.confidence, 0.42);
        assert_eq!(bf.confidence, 0.42);
        assert_eq!(fb.confidence_source, ConfidenceSource::CallerProvided);
        assert_eq!(bf.confidence_source, ConfidenceSource::CallerProvided);
    }

    // 2. Equal confidence + equal richness tiebreaks strictly over confidence
    // tuple fields (independent of LWW updated_at), preserving 3-way associativity.
    let mut a = base("m-conf3", "2026-06-16T01:00:00Z");
    a.confidence = 0.8;
    a.confidence_source = ConfidenceSource::CallerProvided;

    let mut b = base("m-conf3", "2026-06-16T02:00:00Z");
    b.confidence = 0.8;
    b.confidence_source = ConfidenceSource::Calibrated;

    let mut c = base("m-conf3", "2026-06-16T03:00:00Z");
    c.confidence = 0.8;
    c.confidence_source = ConfidenceSource::Decayed;

    let ab = merge_memory(&a, &b);
    let ba = merge_memory(&b, &a);
    assert_eq!(ab.confidence_source, ba.confidence_source);

    let ab_c = merge_memory(&ab, &c);
    let a_bc = merge_memory(&a, &merge_memory(&b, &c));
    let ca_b = merge_memory(&merge_memory(&c, &a), &b);
    assert_eq!(ab_c.confidence_source, a_bc.confidence_source);
    assert_eq!(ab_c.confidence_source, ca_b.confidence_source);
}

#[test]
fn std1_p1_4_kind_provenance_associative_with_field_clock() {
    let mut a = base("m-kp", "2026-06-16T01:00:00Z");
    a.memory_kind = MemoryKind::Reflection;
    a.metadata = json!({ "kind_provenance": "reflect_v1" });

    let mut b = base("m-kp", "2026-06-16T04:00:00Z");
    b.memory_kind = MemoryKind::Observation;
    b.metadata = json!({ "kind_provenance": "caller_obs" });

    let mut c = base("m-kp", "2026-06-16T03:00:00Z");
    c.memory_kind = MemoryKind::Reflection;
    c.metadata = json!({ "kind_provenance": "reflect_v2" });

    let ab_c = merge_memory(&merge_memory(&a, &b), &c);
    let a_bc = merge_memory(&a, &merge_memory(&b, &c));
    assert_eq!(ab_c.memory_kind, MemoryKind::Reflection);
    assert_eq!(a_bc.memory_kind, MemoryKind::Reflection);
    assert_eq!(
        ab_c.metadata
            .get("kind_provenance")
            .and_then(|v| v.as_str()),
        Some("reflect_v2")
    );
    assert_eq!(
        a_bc.metadata
            .get("kind_provenance")
            .and_then(|v| v.as_str()),
        Some("reflect_v2")
    );
}

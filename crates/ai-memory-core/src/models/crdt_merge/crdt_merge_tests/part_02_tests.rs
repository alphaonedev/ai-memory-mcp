// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

#[test]
fn stamp_version_vector_advances_local_node_entry() {
    let mut md = json!({});
    stamp_version_vector(&mut md, "node-a", "2026-06-16T05:00:00+00:00");
    assert_eq!(
        md["version_vector"]["entries"]["node-a"],
        "2026-06-16T05:00:00+00:00"
    );
    // Monotonic: an older stamp does NOT regress the entry.
    stamp_version_vector(&mut md, "node-a", "2026-06-16T01:00:00+00:00");
    assert_eq!(
        md["version_vector"]["entries"]["node-a"],
        "2026-06-16T05:00:00+00:00"
    );
    // A newer stamp advances it.
    stamp_version_vector(&mut md, "node-a", "2026-06-16T09:00:00+00:00");
    assert_eq!(
        md["version_vector"]["entries"]["node-a"],
        "2026-06-16T09:00:00+00:00"
    );
}

#[test]
fn stamp_version_vector_preserves_other_node_entries() {
    // Stamping this node never touches another node's component
    // (learned via merge, not local stamping).
    let mut md =
        json!({ "version_vector": { "entries": { "node-b": "2026-06-16T03:00:00+00:00" } } });
    stamp_version_vector(&mut md, "node-a", "2026-06-16T05:00:00+00:00");
    assert_eq!(
        md["version_vector"]["entries"]["node-b"],
        "2026-06-16T03:00:00+00:00"
    );
    assert_eq!(
        md["version_vector"]["entries"]["node-a"],
        "2026-06-16T05:00:00+00:00"
    );
}

#[test]
fn stamp_version_vector_empty_node_id_is_noop() {
    let mut md = json!({});
    stamp_version_vector(&mut md, "", "2026-06-16T05:00:00+00:00");
    assert!(md.get("version_vector").is_none());
}

#[test]
fn stamp_version_vector_non_object_metadata_is_noop() {
    let mut md = json!("scalar-metadata");
    stamp_version_vector(&mut md, "node-a", "2026-06-16T05:00:00+00:00");
    assert_eq!(md, json!("scalar-metadata"));
}

#[test]
fn version_vector_absent_on_both_stays_absent() {
    let local = base("a", "2026-06-16T00:00:00+00:00"); // metadata {}
    let remote = base("a", "2026-06-16T09:00:00+00:00");
    let merged = merge_memory(&local, &remote);
    assert!(merged.metadata.get("version_vector").is_none());
}

#[test]
fn forged_remote_cannot_win_attest_tiebreak_after_sanitize() {
    // The federation-boundary contract: local is genuinely attested,
    // a forged remote self-asserts agent_attested at the same
    // updated_at. After sanitize the remote is claimed (rank 0) and
    // loses the tiebreak, so the local attested title survives.
    let mut local = with_attest(base("a", "2026-06-16T00:00:00+00:00"), "agent_attested");
    local.title = "genuine".into();
    let mut forged_remote = with_attest(base("a", "2026-06-16T00:00:00+00:00"), "agent_attested");
    forged_remote.title = "forged".into();

    let sanitized = sanitize_inbound_attestation(&forged_remote);
    assert_eq!(merge_memory(&local, &sanitized).title, "genuine");
    assert_eq!(merge_memory(&sanitized, &local).title, "genuine");
}

// ---- #1755 item 3b: inbound updated_at freshness clamp -----------

#[test]
fn clamp_inbound_updated_at_caps_far_future_postdate() {
    // A relayed row post-dated 1 year into the future is clamped to
    // now + skew, so it cannot win the LWW over genuinely-newer rows.
    let now = "2026-06-20T12:00:00+00:00";
    let skew = 300; // 5 min
    let postdated = base("a", "2027-06-20T12:00:00+00:00");
    let clamped = clamp_inbound_updated_at(postdated, now, skew);
    // Clamped to now + 300s = 12:05:00.
    let ceil = chrono::DateTime::parse_from_rfc3339(now).unwrap() + chrono::Duration::seconds(skew);
    assert_eq!(
        chrono::DateTime::parse_from_rfc3339(&clamped.updated_at).unwrap(),
        ceil
    );
}

#[test]
fn clamp_inbound_updated_at_leaves_honest_timestamp_untouched() {
    // Wave-2 B14: honest updated_at at-or-before now + skew is kept
    // BYTE-VERBATIM. Canonicalization is the LWW comparison key
    // (`lww_updated_at_key`), not this clamp.
    let now = "2026-06-20T12:00:00+00:00";
    let skew = 300;
    let honest = base("a", "2026-06-20T12:00:02+00:00");
    let out = clamp_inbound_updated_at(honest, now, skew);
    assert_eq!(out.updated_at, "2026-06-20T12:00:02+00:00");
    let past = base("a", "2026-06-20T09:00:00+00:00");
    assert_eq!(
        clamp_inbound_updated_at(past, now, skew).updated_at,
        "2026-06-20T09:00:00+00:00"
    );
    // A `...Z` honest inbound is also left verbatim (not rewritten
    // to micros+Z).
    let z = base("a", "2026-06-20T12:00:02Z");
    assert_eq!(
        clamp_inbound_updated_at(z, now, skew).updated_at,
        "2026-06-20T12:00:02Z"
    );
}

/// Wave-1 C1: a same-wall-second inbound `...Z` claimed row must NOT
/// beat a locally attested `...+00:00` row via string LWW.
#[test]
fn z_suffix_same_second_does_not_beat_attested_plus00_c1() {
    let mut local = with_attest(base("a", "2026-06-16T00:00:00+00:00"), "agent_attested");
    local.title = "attested-local".into();
    let mut remote = with_attest(base("a", "2026-06-16T00:00:00Z"), "claimed");
    remote.title = "unsigned-z".into();
    let merged = merge_memory(&local, &remote);
    assert_eq!(
        merged.title, "attested-local",
        "same-instant Z vs +00:00 must fall through to attest_rank, not string order"
    );
    let merged_rev = merge_memory(&remote, &local);
    assert_eq!(merged_rev.title, "attested-local");
}

#[test]
fn clamp_inbound_updated_at_noop_on_unparseable() {
    // A malformed now or updated_at never breaks the merge — pass through.
    let garbage = base("a", "not-a-timestamp");
    assert_eq!(
        clamp_inbound_updated_at(garbage, "2026-06-20T12:00:00+00:00", 300).updated_at,
        "not-a-timestamp"
    );
    let ok = base("a", "2027-06-20T12:00:00+00:00");
    assert_eq!(
        clamp_inbound_updated_at(ok, "also-garbage", 300).updated_at,
        "2027-06-20T12:00:00+00:00"
    );
}

#[test]
fn merge_memory_metadata_deep_merge_disjoint_keys_both_survive() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.metadata = json!({"k_local": 1, "nested": {"x": 1}});
    let mut remote = base("a", "2026-06-16T00:00:01+00:00");
    remote.metadata = json!({"k_remote": 2, "nested": {"y": 2}});

    let merged = merge_memory(&local, &remote);
    assert_eq!(merged.metadata["k_local"], json!(1));
    assert_eq!(merged.metadata["k_remote"], json!(2));
    // Nested object merged key-wise.
    assert_eq!(merged.metadata["nested"]["x"], json!(1));
    assert_eq!(merged.metadata["nested"]["y"], json!(2));
}

#[test]
fn merge_memory_metadata_agent_id_immutable_local_wins() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.metadata = json!({"agent_id": "original-owner"});
    // Remote is NEWER and tries to rewrite agent_id.
    let mut remote = base("a", "2026-06-16T09:00:00+00:00");
    remote.metadata = json!({"agent_id": "peer-impostor"});

    let merged = merge_memory(&local, &remote);
    // Provenance is write-once: local's original agent_id survives
    // even though remote is the newer (LWW) side.
    assert_eq!(merged.metadata["agent_id"], json!("original-owner"));
}

#[test]
fn merge_memory_metadata_scope_lww() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.metadata = json!({"scope": "private"});
    let mut remote = base("a", "2026-06-16T09:00:00+00:00");
    remote.metadata = json!({"scope": "collective"});
    // Remote newer ⇒ its scope wins.
    assert_eq!(
        merge_memory(&local, &remote).metadata["scope"],
        json!("collective")
    );
    // Local newer ⇒ local scope wins.
    let mut local2 = base("a", "2026-06-16T10:00:00+00:00");
    local2.metadata = json!({"scope": "private"});
    let mut remote2 = base("a", "2026-06-16T01:00:00+00:00");
    remote2.metadata = json!({"scope": "collective"});
    assert_eq!(
        merge_memory(&local2, &remote2).metadata["scope"],
        json!("private")
    );
}

#[test]
fn merge_memory_metadata_governance_keeps_local() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.metadata = json!({"governance": {"write": "owner"}});
    // Remote newer, tries to weaken governance.
    let mut remote = base("a", "2026-06-16T09:00:00+00:00");
    remote.metadata = json!({"governance": {"write": "any"}});
    let merged = merge_memory(&local, &remote);
    // A merge must not let a peer rewrite governance.
    assert_eq!(merged.metadata["governance"], json!({"write": "owner"}));
}

#[test]
fn merge_memory_version_max() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.version = 7;
    let mut remote = base("a", "2026-06-16T09:00:00+00:00");
    remote.version = 3;
    // Even though remote is newer by updated_at, version takes max so
    // the optimistic-concurrency counter never rolls backwards.
    assert_eq!(merge_memory(&local, &remote).version, 7);
}

#[test]
fn merge_memory_reflection_depth_max() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.reflection_depth = 4;
    let mut remote = base("a", "2026-06-16T09:00:00+00:00");
    remote.reflection_depth = 1;
    assert_eq!(merge_memory(&local, &remote).reflection_depth, 4);
}

#[test]
fn merge_memory_prefer_non_null_fields() {
    // local has the values, remote has None ⇒ values preserved.
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.entity_id = Some("ent-1".into());
    local.source_uri = Some("uri:doc".into());
    local.source_span = Some(SourceSpan { start: 0, end: 5 });
    local.persona_version = Some(2);
    local.confidence_decayed_at = Some("2026-06-16T00:00:00+00:00".into());

    // Remote NEWER but all None — prefer-non-null keeps local's values.
    let remote = base("a", "2026-06-16T09:00:00+00:00");

    let merged = merge_memory(&local, &remote);
    assert_eq!(merged.entity_id, Some("ent-1".into()));
    assert_eq!(merged.source_uri, Some("uri:doc".into()));
    assert_eq!(merged.source_span, Some(SourceSpan { start: 0, end: 5 }));
    assert_eq!(merged.persona_version, Some(2));
    assert_eq!(
        merged.confidence_decayed_at,
        Some("2026-06-16T00:00:00+00:00".into())
    );

    // And the symmetric case: None local + Some remote ⇒ value.
    let local_none = base("a", "2026-06-16T00:00:00+00:00");
    let mut remote_val = base("a", "2026-06-16T00:00:01+00:00");
    remote_val.entity_id = Some("ent-2".into());
    assert_eq!(
        merge_memory(&local_none, &remote_val).entity_id,
        Some("ent-2".into())
    );
}

#[test]
fn merge_memory_last_accessed_at_max_with_null_floor() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.last_accessed_at = Some("2026-06-16T03:00:00+00:00".into());
    let remote = base("a", "2026-06-16T00:00:01+00:00"); // None
    // Present beats None.
    assert_eq!(
        merge_memory(&local, &remote).last_accessed_at,
        Some("2026-06-16T03:00:00+00:00".into())
    );
    // Both present ⇒ later wins.
    let mut local2 = base("a", "2026-06-16T00:00:00+00:00");
    local2.last_accessed_at = Some("2026-06-16T03:00:00+00:00".into());
    let mut remote2 = base("a", "2026-06-16T00:00:01+00:00");
    remote2.last_accessed_at = Some("2026-06-16T08:00:00+00:00".into());
    assert_eq!(
        merge_memory(&local2, &remote2).last_accessed_at,
        Some("2026-06-16T08:00:00+00:00".into())
    );
}

#[test]
fn merge_memory_citations_prefer_non_empty() {
    let mut local = base("a", "2026-06-16T00:00:00+00:00");
    local.citations = vec![crate::models::memory::Citation {
        uri: "uri:a".into(),
        accessed_at: "2026-06-16T00:00:00+00:00".into(),
        hash: None,
        span: None,
    }];
    // Remote newer but empty citations — provenance preserved.
    let remote = base("a", "2026-06-16T09:00:00+00:00");
    assert_eq!(merge_memory(&local, &remote).citations.len(), 1);
}

#[test]
fn merge_memory_is_idempotent() {
    // A richly-populated row merged with itself is unchanged.
    let mut m = base("a", "2026-06-16T05:00:00+00:00");
    m.tier = Tier::Mid;
    m.tags = vec!["x".into(), "y".into()];
    m.priority = 5;
    m.confidence = 0.6;
    m.access_count = 12;
    m.expires_at = Some("2026-06-20T00:00:00+00:00".into());
    m.last_accessed_at = Some("2026-06-17T00:00:00+00:00".into());
    m.metadata = json!({"agent_id": "owner", "scope": "private", "k": {"n": 1}});
    m.reflection_depth = 2;
    m.memory_kind = MemoryKind::Reflection;
    m.entity_id = Some("e".into());
    m.version = 9;
    m.lifecycle_state = LifecycleState::Active;

    let merged = merge_memory(&m, &m);
    assert_eq!(as_json(&merged), as_json(&m));
}

#[test]
fn merge_memory_is_commutative() {
    // Build two divergent rows; merge(a,b) and merge(b,a) must agree.
    //
    // DESIGN NOTE — the two "keep-local" metadata sub-rules
    // (`agent_id` immutable→local, `governance`→local) are
    // INTENTIONALLY order-sensitive: they bias toward whichever
    // operand is passed as `local`, so they are commutative ONLY when
    // both replicas already agree on the value. That is the realistic
    // case for a same-`id` row (both replicas descend from the same
    // original author / owner-set governance), so this test gives both
    // rows the SAME `agent_id` and NO `governance` key. Every other
    // field resolves through a symmetric rule (max / min / union /
    // (updated_at,id)-total-order LWW / scope-LWW / prefer-non-null)
    // and therefore must be byte-identical regardless of argument
    // order — which this test asserts on the whole row.
    let mut local = base("a", "2026-06-16T02:00:00+00:00");
    local.tier = Tier::Mid;
    local.tags = vec!["x".into(), "shared".into()];
    local.priority = 3;
    local.confidence = 0.4;
    local.access_count = 20;
    local.created_at = "2026-06-16T00:00:00+00:00".into();
    local.expires_at = Some("2026-06-18T00:00:00+00:00".into());
    local.last_accessed_at = Some("2026-06-16T01:00:00+00:00".into());
    local.metadata =
        json!({"agent_id": "owner", "scope": "private", "k_local": 1, "nested": {"x": 1}});
    local.reflection_depth = 1;
    local.version = 5;
    local.entity_id = Some("ent-local".into());

    let mut remote = base("a", "2026-06-16T08:00:00+00:00");
    remote.tier = Tier::Long;
    remote.tags = vec!["shared".into(), "y".into()];
    remote.priority = 9;
    remote.confidence = 0.7;
    remote.access_count = 5;
    remote.created_at = "2026-06-16T03:00:00+00:00".into();
    remote.expires_at = Some("2026-06-25T00:00:00+00:00".into());
    remote.last_accessed_at = Some("2026-06-16T07:00:00+00:00".into());
    remote.metadata =
        json!({"agent_id": "owner", "scope": "collective", "k_remote": 2, "nested": {"y": 2}});
    remote.reflection_depth = 3;
    remote.version = 2;
    remote.title = "remote-title".into();

    let ab = merge_memory(&local, &remote);
    let ba = merge_memory(&remote, &local);

    // Tags: compare as a set (surface order is local-first by design,
    // which differs by argument; membership must match).
    let mut ab_tags = ab.tags.clone();
    let mut ba_tags = ba.tags.clone();
    ab_tags.sort();
    ba_tags.sort();
    assert_eq!(ab_tags, ba_tags);

    // Everything else (the commutative + LWW-total-order fields)
    // must be byte-identical regardless of argument order.
    let mut ab_json = as_json(&ab);
    let mut ba_json = as_json(&ba);
    // Normalise tags ordering inside the JSON for the whole-row compare.
    ab_json["tags"] = json!(ab_tags);
    ba_json["tags"] = json!(ba_tags);
    assert_eq!(ab_json, ba_json);
}

#[test]
fn merge_memory_is_associative_on_max_min_union_fields() {
    // (a ∘ b) ∘ c == a ∘ (b ∘ c) for the convergent fields.
    let mut a = base("a", "2026-06-16T01:00:00+00:00");
    a.priority = 2;
    a.access_count = 3;
    a.version = 1;
    a.tags = vec!["a".into()];
    a.created_at = "2026-06-16T02:00:00+00:00".into();

    let mut b = base("a", "2026-06-16T05:00:00+00:00");
    b.priority = 8;
    b.access_count = 1;
    b.version = 4;
    b.tags = vec!["b".into()];
    b.created_at = "2026-06-16T00:00:00+00:00".into();

    let mut c = base("a", "2026-06-16T09:00:00+00:00");
    c.priority = 5;
    c.access_count = 9;
    c.version = 2;
    c.tags = vec!["c".into()];
    c.created_at = "2026-06-16T01:00:00+00:00".into();

    let left = merge_memory(&merge_memory(&a, &b), &c);
    let right = merge_memory(&a, &merge_memory(&b, &c));

    assert_eq!(left.priority, right.priority);
    assert_eq!(left.priority, 8);
    assert_eq!(left.access_count, right.access_count);
    assert_eq!(left.access_count, 9);
    assert_eq!(left.version, right.version);
    assert_eq!(left.version, 4);
    assert_eq!(left.created_at, right.created_at);
    assert_eq!(left.created_at, "2026-06-16T00:00:00+00:00");

    let mut lt = left.tags.clone();
    let mut rt = right.tags.clone();
    lt.sort();
    rt.sort();
    assert_eq!(lt, rt);
    assert_eq!(lt, vec!["a", "b", "c"]);
}

/// #4208 F1 — a verified, attested inbound and a persisted row that
/// differs from it in exactly ONE compared field. Each cell fails if that
/// field's comparison is dropped from `persisted_is_verified_unit`.
fn attested_unit() -> Memory {
    let mut m = base("u", "2026-06-16T00:00:00+00:00");
    m.metadata = json!({"agent_id": "ai:a", "attest_level": "agent_attested"});
    m
}

#[test]
fn verified_unit_matches_identical_row_4208() {
    let v = attested_unit();
    assert!(persisted_is_verified_unit(&v.clone(), &v));
}

#[test]
fn verified_unit_rejects_content_mismatch_4208() {
    let v = attested_unit();
    let mut p = v.clone();
    p.content = "other".into();
    assert!(!persisted_is_verified_unit(&p, &v));
}

#[test]
fn verified_unit_rejects_title_mismatch_4208() {
    let v = attested_unit();
    let mut p = v.clone();
    p.title = "other".into();
    assert!(!persisted_is_verified_unit(&p, &v));
}

#[test]
fn verified_unit_rejects_namespace_mismatch_4208() {
    let v = attested_unit();
    let mut p = v.clone();
    p.namespace = "other".into();
    assert!(!persisted_is_verified_unit(&p, &v));
}

#[test]
fn verified_unit_rejects_memory_kind_mismatch_4208() {
    let v = attested_unit();
    let mut p = v.clone();
    p.memory_kind = MemoryKind::Reflection;
    assert!(!persisted_is_verified_unit(&p, &v));
}

#[test]
fn verified_unit_rejects_author_mismatch_4208() {
    let v = attested_unit();
    let mut p = v.clone();
    p.metadata = json!({"agent_id": "ai:b", "attest_level": "agent_attested"});
    assert!(!persisted_is_verified_unit(&p, &v));
}

#[test]
fn verified_unit_rejects_missing_or_empty_author_4208() {
    let mut v = attested_unit();
    v.metadata = json!({"attest_level": "agent_attested"});
    assert!(!persisted_is_verified_unit(&v.clone(), &v));
    v.metadata = json!({"agent_id": "", "attest_level": "agent_attested"});
    assert!(!persisted_is_verified_unit(&v.clone(), &v));
}

/// #4208 F3 — an inbound that is not `agent_attested` never matches, even
/// when the stored row is byte-identical (defence in depth).
#[test]
fn verified_unit_requires_inbound_attested_4208() {
    let mut v = attested_unit();
    v.metadata = json!({"agent_id": "ai:a", "attest_level": "claimed"});
    assert!(!persisted_is_verified_unit(&v.clone(), &v));
    v.metadata = json!({"agent_id": "ai:a"});
    assert!(!persisted_is_verified_unit(&v.clone(), &v));
}

/// #4208 — created_at and the signature key are deliberately NOT compared.
#[test]
fn verified_unit_ignores_created_at_and_signature_4208() {
    let v = attested_unit();
    let mut p = v.clone();
    p.created_at = "2020-01-01T00:00:00+00:00".into();
    p.metadata = json!({"agent_id": "ai:a", "write_signature": "zzz"});
    assert!(persisted_is_verified_unit(&p, &v));
}

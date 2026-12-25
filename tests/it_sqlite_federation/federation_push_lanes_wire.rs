// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::federation::push_lanes` (#10749 Phase 3C A13).

use std::collections::HashSet;

use ai_memory::federation::push_lanes::{ALL_SYNC_PUSH_METADATA_FIELDS, ALL_SYNC_PUSH_WRITE_LANES};
use ai_memory::handlers::federation_receive::SyncPushBody;

/// Compile-time exhaustiveness pin (#2723). Destructures EVERY field of
/// [`SyncPushBody`] with **no `..` wildcard**, so adding a new wire field
/// fails to compile HERE until its author classifies it.
fn reflect_sync_push_fields(body: &SyncPushBody) -> (Vec<&'static str>, Vec<&'static str>) {
    let SyncPushBody {
        // ---- registered write lanes (namespace-confined subcollections) ----
        memories: _,
        embeddings: _,
        deletions: _,
        archives: _,
        restores: _,
        links: _,
        pendings: _,
        pending_decisions: _,
        namespace_meta: _,
        namespace_meta_clears: _,
        signals: _,
        action_transitions: _,
        checkpoints: _,
        rewind_intents: _,
        fleet_record_stops: _,
        lineage_records: _,
        // ---- ConfinementKind::SyncMetadata: namespace-AGNOSTIC transport
        //      metadata, NOT namespace-confined write subcollections ----
        sender_agent_id: _,
        sender_clock: _,
        sender_wall_clock: _,
        sender_policy_seq: _,
        sender_policy_digest_hex: _,
        dry_run: _,
    } = body;
    let lanes = vec![
        stringify!(memories),
        stringify!(embeddings),
        stringify!(deletions),
        stringify!(archives),
        stringify!(restores),
        stringify!(links),
        stringify!(pendings),
        stringify!(pending_decisions),
        stringify!(namespace_meta),
        stringify!(namespace_meta_clears),
        stringify!(signals),
        stringify!(action_transitions),
        stringify!(checkpoints),
        stringify!(rewind_intents),
        stringify!(fleet_record_stops),
        stringify!(lineage_records),
    ];
    let metadata = vec![
        stringify!(sender_agent_id),
        stringify!(sender_clock),
        stringify!(sender_wall_clock),
        stringify!(sender_policy_seq),
        stringify!(sender_policy_digest_hex),
        stringify!(dry_run),
    ];
    (lanes, metadata)
}

fn minimal_sync_push_body() -> SyncPushBody {
    serde_json::from_value(serde_json::json!({
        "sender_agent_id": "",
        "memories": [],
    }))
    .expect("minimal SyncPushBody must deserialize")
}

#[test]
fn gate1_census_is_derived_from_sync_push_body() {
    let body = minimal_sync_push_body();
    let (lane_fields, metadata_fields) = reflect_sync_push_fields(&body);

    let census: Vec<&str> = ALL_SYNC_PUSH_WRITE_LANES
        .iter()
        .map(|l| l.wire_field())
        .collect();
    assert_eq!(
        lane_fields, census,
        "ALL_SYNC_PUSH_WRITE_LANES must equal SyncPushBody's write-lane serde \
         fields, in order — a new Vec<_> subcollection on SyncPushBody must be \
         registered as a SyncPushWriteLane (#2723)."
    );

    let metadata_inventory: Vec<&str> = ALL_SYNC_PUSH_METADATA_FIELDS
        .iter()
        .map(|m| m.wire_field())
        .collect();
    assert_eq!(
        metadata_fields, metadata_inventory,
        "ALL_SYNC_PUSH_METADATA_FIELDS must equal SyncPushBody's non-lane serde \
         fields, in order — a new metadata field must be registered (#2723)."
    );

    let mut seen: HashSet<&str> = HashSet::new();
    for field in lane_fields.iter().chain(metadata_fields.iter()) {
        assert!(
            seen.insert(field),
            "field `{field}` classified more than once"
        );
    }
    assert_eq!(seen.len(), lane_fields.len() + metadata_fields.len());
}

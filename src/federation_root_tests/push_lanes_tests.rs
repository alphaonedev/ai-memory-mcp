// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests {
    use crate::federation::push_lanes::*;
    use crate::federation::receive_auth::*;
    use crate::handlers::federation_receive::SyncPushBody;
    use std::collections::HashSet;

    /// Compile-time exhaustiveness pin (#2723). Destructures EVERY field of
    /// [`SyncPushBody`] with **no `..` wildcard**, so adding a new wire field
    /// fails to compile HERE until its author classifies it as either a
    /// registered write lane (add a [`SyncPushWriteLane`] variant + an
    /// [`ALL_SYNC_PUSH_WRITE_LANES`] entry) or documented sync metadata (add a
    /// [`SyncPushMetadataField`] variant + an [`ALL_SYNC_PUSH_METADATA_FIELDS`]
    /// entry). Returns `(write_lane_fields, metadata_fields)` as their serde
    /// names via `stringify!` (no string literals) so the reflection test below
    /// can prove the census references the REAL, current struct fields — not a
    /// stale hand-written copy that the old same-file expected-list could not.
    fn reflect_sync_push_fields(body: &SyncPushBody) -> (Vec<&'static str>, Vec<&'static str>) {
        // NO `..`: a new SyncPushBody field breaks this destructure. Fields are
        // bound to `_` (nothing moved, no unused-variable warnings) — the
        // `stringify!` names below are the compile-checked field idents.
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
        // Only `sender_agent_id` + `memories` lack a serde default; everything
        // else is `#[serde(default)]`, so this exercises the real deserialize
        // path (the wire shape the funnels decode).
        serde_json::from_value(serde_json::json!({
            "sender_agent_id": "",
            "memories": [],
        }))
        .expect("minimal SyncPushBody must deserialize")
    }

    /// #2723 — the census is DERIVED from `SyncPushBody`, not a hand-written
    /// literal: a new `Vec<_>` subcollection field cannot land green without a
    /// census entry. Red-before/green-after mechanism: the destructure in
    /// `reflect_sync_push_fields` fails to COMPILE on an unclassified new field;
    /// once classified as a lane it must ALSO appear here (order + count), or
    /// this assertion fails.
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

        // Every field is classified exactly once (lanes + metadata are disjoint
        // and together cover the whole struct — the no-`..` destructure proves
        // coverage at compile time; this proves disjointness at test time).
        let mut seen: HashSet<&str> = HashSet::new();
        for field in lane_fields.iter().chain(metadata_fields.iter()) {
            assert!(
                seen.insert(field),
                "field `{field}` classified more than once"
            );
        }
        assert_eq!(seen.len(), lane_fields.len() + metadata_fields.len());
    }

    /// #2723 — `sender_clock` (peer-controlled, mutates local `sync_state` via
    /// `VectorClock::merge`) is REGISTERED as sync metadata, not silently
    /// omitted, and every metadata field carries [`ConfinementKind::SyncMetadata`].
    #[test]
    fn gate1_metadata_fields_are_sync_metadata_and_sender_clock_registered() {
        for field in ALL_SYNC_PUSH_METADATA_FIELDS {
            assert_eq!(
                field.confinement_kind(),
                ConfinementKind::SyncMetadata,
                "metadata field {field:?} must be classified SyncMetadata"
            );
        }
        assert!(
            ALL_SYNC_PUSH_METADATA_FIELDS.contains(&SyncPushMetadataField::SenderClock),
            "sender_clock must be registered in the census, not silently omitted (#2723)"
        );
    }

    /// #2723 / CB-7 — every declared write lane must be HANDLED by the receive
    /// funnel, not orphaned in the census. Structural pin (mirrors the
    /// `include_str!` source pins used elsewhere in `tests/`): the sqlite apply
    /// funnel reads `body.<lane>` for every lane, so each lane's wire field must
    /// appear as `body.<field>` in that funnel's source. A census entry with no
    /// funnel handling would fail here. Scope is census integrity — this does
    /// NOT re-verify the confinement CB-7 already wired, only that no lane is
    /// declared without an apply/enforcement site.
    #[test]
    fn gate1_every_lane_is_handled_by_the_receive_funnel() {
        const RECEIVE_FUNNEL_SRC: &str = include_str!(concat!(
            env!("AI_MEMORY_WORKSPACE_ROOT"),
            "/crates/ai-memory-http/src/federation_receive.rs"
        ));
        for lane in ALL_SYNC_PUSH_WRITE_LANES {
            let field = lane.wire_field();
            let access = format!("body.{field}");
            assert!(
                RECEIVE_FUNNEL_SRC.contains(&access),
                "census lane `{field}` is never read as `{access}` by the sqlite \
                 receive funnel (crates/ai-memory-http/src/federation_receive.rs) — an orphaned \
                 census entry declares a lane with no apply/enforcement site (#2723)."
            );
        }
    }

    #[test]
    fn gate1_all_write_lanes_registered_exactly_once() {
        let mut seen = HashSet::new();
        for lane in ALL_SYNC_PUSH_WRITE_LANES {
            assert!(
                seen.insert(lane.wire_field()),
                "duplicate wire field in ALL_SYNC_PUSH_WRITE_LANES: {}",
                lane.wire_field()
            );
        }
        assert_eq!(
            ALL_SYNC_PUSH_WRITE_LANES.len(),
            15,
            "SyncPushBody write-lane count changed — update ALL_SYNC_PUSH_WRITE_LANES \
             and wire confinement (Gate 1 structural choke)"
        );
    }

    #[test]
    fn gate1_wire_fields_match_expected_sync_push_body_names() {
        // Expected order is SyncPushBody field order; values come only from LANE_* consts.
        let expected: &[&str] = &[
            LANE_MEMORIES,
            LANE_EMBEDDINGS,
            LANE_DELETIONS,
            LANE_ARCHIVES,
            LANE_RESTORES,
            LANE_LINKS,
            LANE_PENDINGS,
            LANE_PENDING_DECISIONS,
            LANE_NAMESPACE_META,
            LANE_NAMESPACE_META_CLEARS,
            LANE_SIGNALS,
            LANE_ACTION_TRANSITIONS,
            LANE_CHECKPOINTS,
            LANE_REWIND_INTENTS,
            LANE_FLEET_RECORD_STOPS,
        ];
        let got: Vec<&str> = ALL_SYNC_PUSH_WRITE_LANES
            .iter()
            .map(|l| l.wire_field())
            .collect();
        assert_eq!(got.as_slice(), expected);
    }

    #[test]
    fn gate1_links_and_signals_require_namespace_strategy() {
        assert_eq!(
            SyncPushWriteLane::Links.confinement_kind(),
            ConfinementKind::ByIdEndpoints
        );
        assert_eq!(
            SyncPushWriteLane::Signals.confinement_kind(),
            ConfinementKind::ClaimedNamespace
        );
    }

    /// #2649 / #2650 — crypto lanes must declare a namespace strategy (not "exempt").
    #[test]
    fn gate1_crypto_lanes_require_namespace_strategy() {
        assert_eq!(
            SyncPushWriteLane::ActionTransitions.confinement_kind(),
            ConfinementKind::ByIdStoredNamespace
        );
        assert_eq!(
            SyncPushWriteLane::Checkpoints.confinement_kind(),
            ConfinementKind::ClaimedNamespace
        );
        assert_eq!(
            SyncPushWriteLane::ActionTransitions.wire_field(),
            LANE_ACTION_TRANSITIONS
        );
        assert_eq!(
            SyncPushWriteLane::Checkpoints.wire_field(),
            LANE_CHECKPOINTS
        );
    }
}

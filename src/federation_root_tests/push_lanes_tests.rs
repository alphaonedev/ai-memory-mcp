// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#[cfg(test)]
mod tests {
    use crate::federation::push_lanes::*;
    use crate::federation::receive_auth::*;
    use std::collections::HashSet;

    // (gate1_census_is_derived_from_sync_push_body relocated to
    // tests/it_sqlite_federation/federation_push_lanes_wire.rs.)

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
            16,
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
            LANE_LINEAGE_RECORDS,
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

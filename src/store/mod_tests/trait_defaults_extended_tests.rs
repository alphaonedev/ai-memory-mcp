// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Pins the default-impl contract: an adapter that does not
/// override `begin_transaction` surfaces `UnsupportedCapability`
/// naming TRANSACTIONS, so upper layers can downgrade to
/// sequential ops (design principle 3 from the PR #222 red-team).
#[test]
fn default_begin_transaction_default_impl_returns_unsupported() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let store = DefaultImplProbeStore;
    let ctx = CallerContext::for_agent("test-agent");
    match rt.block_on(store.begin_transaction(&ctx)) {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "TRANSACTIONS");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(_) => panic!("default begin_transaction must error"),
    }
}

/// #4351 (#4045 vote item 1) — the trait default of
/// `consolidate_with_expected_versions` FAILS CLOSED: a store that does
/// not override it must refuse a version-checked merge rather than drop
/// the versions and forward to the unchecked `consolidate`. `None`
/// keeps the ordinary contract (it reaches `consolidate`, whose own
/// default refuses with the Consolidate capability, proving the forward).
#[test]
fn issue_4351_default_version_checked_consolidate_fails_closed() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let store = DefaultImplProbeStore;
    let ctx = CallerContext::for_agent("test-agent");
    let ids = vec!["a".to_string(), "b".to_string()];
    let call = |versions: Option<&[i64]>| {
        rt.block_on(store.consolidate_with_expected_versions(
            &ctx,
            &ids,
            "t",
            "s",
            "ns",
            &Tier::Mid,
            "src",
            "agent",
            versions,
        ))
    };
    match call(Some(&[1, 1])) {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "version-checked consolidation");
        }
        other => panic!("Some(versions) must fail closed, got: {other:?}"),
    }
    match call(None) {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(
                capability,
                crate::revisions::RecordKind::Consolidate.as_str(),
                "None must forward to the unchecked consolidate"
            );
        }
        other => panic!("None must reach consolidate, got: {other:?}"),
    }
}

/// #2044 (v1.0.0, #2032-A) — pins the trait-default contract for the
/// per-agent api-key accessors so an adapter that does NOT override them
/// behaves as "no per-agent keys enrolled + provisioning unsupported":
/// `bind_agent_api_key` fails loudly with `UnsupportedCapability`
/// (mirrors `bind_agent_pubkey`), while `agent_id_for_api_key` /
/// `list_agent_api_keys` round-trip cleanly as the inert single-operator
/// posture (so the HTTP identity gate stays inert on such an adapter).
#[test]
fn default_agent_api_key_impls_are_inert_and_bind_is_unsupported() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let store = DefaultImplProbeStore;
    let ctx = CallerContext::for_agent("test-agent");

    // bind default → UnsupportedCapability naming the capability.
    match rt.block_on(store.bind_agent_api_key(&ctx, "alice", "deadbeef")) {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "BIND_AGENT_API_KEY");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(_) => panic!("default bind_agent_api_key must error, got an Ok outcome"),
    }

    // resolve default → Ok(None): no per-agent keys enrolled.
    assert_eq!(
        rt.block_on(store.agent_id_for_api_key("deadbeef"))
            .expect("resolve default is infallible"),
        None
    );

    // list default → Ok(empty): the boot-seed sees no enrolled keys.
    assert!(
        rt.block_on(store.list_agent_api_keys())
            .expect("list default is infallible")
            .is_empty()
    );

    // #2095 — revoke default → UnsupportedCapability (fail loud, mirrors bind).
    match rt.block_on(store.revoke_agent_api_key(&ctx, "alice")) {
        Err(StoreError::UnsupportedCapability { capability }) => {
            assert_eq!(capability, "REVOKE_AGENT_API_KEY");
        }
        Err(other) => panic!("expected UnsupportedCapability, got: {other}"),
        Ok(_) => panic!("default revoke_agent_api_key must error"),
    }
}

/// FBL-12 residual (#2378) — pins the trait-default contract for the
/// new `charge_update_growth` seam: an adapter that does NOT override
/// it MUST fail closed with `UnsupportedCapability` naming
/// CHARGE_UPDATE_GROWTH, never silently `Ok(0)`.
///
/// A silent-zero default would be a data-integrity hole, not a
/// convenience: a substrate that has not wired storage-growth
/// accounting would accept unbounded in-place growth while its
/// `current_storage_bytes` counter stayed flat — exactly the
/// per-agent storage-cap bypass FBL-12 closed. Loud refusal is the
/// only safe default (degrade, never corrupt).
#[test]
fn default_charge_update_growth_returns_unsupported_capability_2378() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let store = DefaultImplProbeStore;
    let ctx = CallerContext::for_agent("test-agent");

    let err = rt
        .block_on(store.charge_update_growth(&ctx, "alice", "global", 100, 250))
        .expect_err("default charge_update_growth must refuse, not silently allow");
    assert!(
        matches!(&err, StoreError::UnsupportedCapability { capability }
            if capability == "CHARGE_UPDATE_GROWTH"),
        "expected UnsupportedCapability{{CHARGE_UPDATE_GROWTH}}, got: {err}"
    );

    // A shrink-shaped call takes the SAME refusal path: the cheap
    // `new_bytes <= old_bytes` / empty-owner short-circuits live in the
    // ADAPTER impls, not in the trait default, so an unwired adapter
    // cannot be coaxed into a silent success by shrinking or by an
    // anonymous owner.
    let shrink = rt
        .block_on(store.charge_update_growth(&ctx, "alice", "global", 250, 100))
        .expect_err("default refuses regardless of delta sign");
    assert!(
        matches!(&shrink, StoreError::UnsupportedCapability { capability }
            if capability == "CHARGE_UPDATE_GROWTH"),
        "shrink must not reach a silent Ok(0) on the default, got: {shrink}"
    );
    let anon = rt
        .block_on(store.charge_update_growth(&ctx, "", "global", 0, 4096))
        .expect_err("default refuses an empty owner too");
    assert!(
        matches!(&anon, StoreError::UnsupportedCapability { capability }
            if capability == "CHARGE_UPDATE_GROWTH"),
        "empty owner must not reach a silent Ok(0) on the default, got: {anon}"
    );
}

/// #10388 / #10393 (3-agent vote (71472661) T-1) — an adapter that does
/// NOT override `restore_link` fails closed with `UnsupportedCapability`
/// naming RESTORE_LINK, never a silent fallback to a re-stamped `link`,
/// and its tally and warnings stay untouched.
#[test]
fn default_restore_link_returns_unsupported_capability_10388() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let store = DefaultImplProbeStore;
    let ctx = CallerContext::for_agent("test-agent");
    let link = MemoryLink {
        source_id: "a".into(),
        target_id: "b".into(),
        relation: crate::models::MemoryLinkRelation::RelatedTo,
        created_at: chrono::Utc::now().to_rfc3339(),
        valid_from: None,
        valid_until: None,
        observed_by: Some("ai:peer".into()),
        signature: Some(vec![7; 64]),
        attest_level: Some(
            crate::models::AttestLevel::PeerAttested
                .as_str()
                .to_string(),
        ),
        source_cid: None,
        target_cid: None,
    };
    let mut tally = crate::store::sal_portability::link_restore_pure::LinkAdmission::default();
    let mut warnings = Vec::new();
    let err = rt
        .block_on(store.restore_link(
            &ctx,
            &link,
            crate::store::sal_portability::link_restore_pure::LinkRestoreGates::Import,
            &mut tally,
            &mut warnings,
        ))
        .expect_err("default restore_link must refuse");
    assert!(
        matches!(&err, StoreError::UnsupportedCapability { capability }
            if capability == "RESTORE_LINK"),
        "expected UnsupportedCapability{{RESTORE_LINK}}, got: {err}"
    );
    assert_eq!((tally.lowered, tally.forged_skipped), (0, 0));
    assert!(
        warnings.is_empty(),
        "the refusal writes no warning: {warnings:?}"
    );
}

/// Coverage-floor headroom companion to the probe above (#2378).
///
/// `store/mod.rs` was clearing its 90% floor by 0.02pp before FBL-12
/// added the `charge_update_growth` default body — one 4-line default
/// arm was enough to trip the gate. Restoring that 0.02pp would leave
/// the next unrelated commit one line from the same trip, so this
/// probes the largest cluster of default arms that had NO test at all:
/// the Pillar-1 agent-coordination substrate (`action_*` DAG,
/// `lease_*` mutual exclusion, `signal_*` messaging).
///
/// The contract it pins is a data-integrity one, not a coverage
/// artefact: every coordination primitive MUST fail closed with
/// `UnsupportedCapability` on an adapter that has not wired it. These
/// are the primitives fleets use to divide work — a default that
/// FABRICATED an answer would be worse than useless. `lease_acquire`
/// returning a synthetic lease would let two agents both believe they
/// hold exclusive rights to one action; `action_next` returning
/// `Ok(None)` would silently report "nothing to do" and stall a
/// fleet; `signal_ack` returning `Ok(true)` would mark a message
/// acknowledged that was never stored. Loud refusal lets the caller
/// degrade; a fabricated success corrupts coordination state.
#[test]
fn default_coordination_substrate_impls_fail_closed_2378() {
    use crate::models::{ActionState, EdgeType};

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let store = DefaultImplProbeStore;
    let ctx = CallerContext::for_agent("test-agent");
    let now = 1_700_000_000_i64;

    let unsupported = |err: &StoreError, cap: &str| {
        assert!(
            matches!(err, StoreError::UnsupportedCapability { capability }
                if capability == cap),
            "expected UnsupportedCapability{{{cap}}}, got: {err}"
        );
    };

    // --- action DAG: read, transition, and frontier all refuse ---
    unsupported(
        &rt.block_on(store.action_get(&ctx, "a1"))
            .expect_err("action_get default must refuse"),
        "ACTIONS",
    );
    unsupported(
        &rt.block_on(store.action_transition(&ctx, "a1", ActionState::Done, Some("holder"), now))
            .expect_err("action_transition default must refuse"),
        "ACTIONS",
    );
    unsupported(
        &rt.block_on(store.action_transition_cas(
            &ctx,
            "a1",
            ActionState::Pending,
            ActionState::Claimed,
            Some("holder"),
            now,
        ))
        .expect_err("action_transition_cas default must refuse"),
        "ACTIONS",
    );
    unsupported(
        &rt.block_on(store.action_list(&ctx, Some("ns"), Some(ActionState::Pending), 10))
            .expect_err("action_list default must refuse"),
        "ACTIONS",
    );
    unsupported(
        &rt.block_on(store.action_add_edge(&ctx, "a1", "a2", EdgeType::Requires, now))
            .expect_err("action_add_edge default must refuse"),
        "ACTIONS",
    );
    unsupported(
        &rt.block_on(store.action_edges_for(&ctx, "a1"))
            .expect_err("action_edges_for default must refuse"),
        "ACTIONS",
    );
    unsupported(
        &rt.block_on(store.action_frontier(&ctx, "ns", 10))
            .expect_err("action_frontier default must refuse"),
        "ACTIONS",
    );
    // A fabricated Ok(None) here would read as "the fleet has nothing
    // to do" — the refusal is what lets a caller distinguish an empty
    // frontier from an unwired substrate.
    unsupported(
        &rt.block_on(store.action_next(&ctx, "ns", Some("agent-1")))
            .expect_err("action_next default must refuse"),
        "ACTIONS",
    );
    unsupported(
        &rt.block_on(store.sweep_pending_action_timeouts(60))
            .expect_err("sweep_pending_action_timeouts default must refuse"),
        "GOVERNANCE_PENDING_TIMEOUT",
    );

    // --- leases: the mutual-exclusion primitive ---
    unsupported(
        &rt.block_on(store.lease_acquire(&ctx, "a1", "holder", now, now + 60))
            .expect_err("lease_acquire default must refuse"),
        "LEASES",
    );
    unsupported(
        &rt.block_on(store.lease_renew(&ctx, "a1", "holder", now, now + 120))
            .expect_err("lease_renew default must refuse"),
        "LEASES",
    );
    unsupported(
        &rt.block_on(store.lease_release(&ctx, "a1", "holder"))
            .expect_err("lease_release default must refuse"),
        "LEASES",
    );
    unsupported(
        &rt.block_on(store.lease_get(&ctx, "a1"))
            .expect_err("lease_get default must refuse"),
        "LEASES",
    );

    // --- signals: inter-agent messaging ---
    unsupported(
        &rt.block_on(store.signal_get(&ctx, "s1"))
            .expect_err("signal_get default must refuse"),
        "SIGNALS",
    );
    unsupported(
        &rt.block_on(store.signal_inbox(&ctx, "ns", Some("agent-1"), 10))
            .expect_err("signal_inbox default must refuse"),
        "SIGNALS",
    );
    unsupported(
        &rt.block_on(store.signal_thread(&ctx, "corr-1"))
            .expect_err("signal_thread default must refuse"),
        "SIGNALS",
    );
    unsupported(
        &rt.block_on(store.signal_ack(&ctx, "s1", now))
            .expect_err("signal_ack default must refuse"),
        "SIGNALS",
    );
}

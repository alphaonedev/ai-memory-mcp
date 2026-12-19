// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for HTTP handlers, decomposed into strictly-acyclic topic
//! submodules sharing leaf [`harness`].

#[path = "tests/auth_and_validation.rs"]
mod auth_and_validation;
#[path = "tests/bulk_and_notify.rs"]
mod bulk_and_notify;
#[path = "tests/consolidate_and_quorum.rs"]
mod consolidate_and_quorum;
#[path = "tests/core_crud.rs"]
mod core_crud;
#[path = "tests/delete_link_owner_9466.rs"]
mod delete_link_owner_9466;
#[path = "tests/export_import_and_unsub.rs"]
mod export_import_and_unsub;
#[path = "tests/fault_store_and_corpus.rs"]
mod fault_store_and_corpus;
#[path = "tests/federation_sync.rs"]
mod federation_sync;
#[path = "tests/forget_and_power.rs"]
mod forget_and_power;
#[path = "tests/governance_and_pending_edge.rs"]
mod governance_and_pending_edge;
#[path = "tests/harness.rs"]
mod harness;
#[path = "tests/kg_and_taxonomy.rs"]
mod kg_and_taxonomy;
#[path = "tests/lineage_and_archive.rs"]
mod lineage_and_archive;
#[path = "tests/llm_and_capture.rs"]
mod llm_and_capture;
#[path = "tests/pending_approvals.rs"]
mod pending_approvals;
#[path = "tests/security_and_crud_edge.rs"]
mod security_and_crud_edge;
#[path = "tests/subscriptions_and_inbox.rs"]
mod subscriptions_and_inbox;

pub(super) use harness::test_app_state;

#[allow(unused_imports)]
use crate::handlers::*;

#[test]
fn b3_precompute_with_local_embedder_populates_eight_descriptors() {
    // #9509/#9515 - boots a REAL local embedder from the staged offline cache
    // (never from the network). A missing cache keeps its named failure
    // ("prerequisite missing: offline embedder cache"); there is no skip.
    crate::embeddings::test_support::with_offline_staged_embedder(|embedder| {
        let cache =
            AppState::precompute_family_embeddings(Some(embedder as &dyn crate::embeddings::Embed));
        assert_eq!(
            cache.len(),
            8,
            "embedder-available boot must produce 8 family-descriptor embeddings",
        );
        let dim = embedder.dim();
        for (family, vec) in &cache {
            assert_eq!(
                vec.len(),
                dim,
                "descriptor vector for {family:?} must match embedder dim",
            );
        }
    });
}

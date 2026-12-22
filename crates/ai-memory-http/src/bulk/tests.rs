// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::ledger::*;
use crate::embeddings::EmbedStatus;
use axum::http::StatusCode;
use serde_json::json;

/// Build the `(input_index, minted_id, returned_id)` triples the persist
/// stage produces, from a compact `(minted, returned)` spec.
fn outcomes(spec: &[(&str, &str)]) -> Vec<(usize, String, String)> {
    spec.iter()
        .enumerate()
        .map(|(i, (m, r))| (i, (*m).to_string(), (*r).to_string()))
        .collect()
}

/// #2551 — a batch of distinct fresh rows is all `created`.
#[test]
fn classify_all_fresh_inserts_are_created() {
    let mut l = BulkLedger::new(3);
    classify_persisted(&outcomes(&[("a", "a"), ("b", "b"), ("c", "c")]), &mut l);
    assert_eq!((l.created, l.updated, l.deduped()), (3, 0, 0));
}

/// #2551 — a row that upserted an EXISTING `(title, namespace)` is
/// `updated`, never `created`. The discriminator is that no input row
/// minted the id the persist stage returned.
#[test]
fn classify_upsert_of_preexisting_row_is_updated() {
    let mut l = BulkLedger::new(1);
    classify_persisted(&outcomes(&[("minted", "preexisting")]), &mut l);
    assert_eq!((l.created, l.updated, l.deduped()), (0, 1, 0));
    // #2725 (CB-23) — the updated row discloses its superseded (pre-existing)
    // id by input index, mirroring `deduped_rows[]`.
    assert_eq!(l.updated_rows.len(), 1);
    assert_eq!(l.updated_rows[0]["index"], 0);
    assert_eq!(l.updated_rows[0]["superseded_by"], "preexisting");
}

/// #2725 (CB-23) — a fresh/created group emits NO `updated_rows` entry, and
/// an in-batch collapse (created + deduped) is likewise never an update.
#[test]
fn classify_created_and_dedup_emit_no_updated_rows() {
    let mut l = BulkLedger::new(3);
    classify_persisted(
        &outcomes(&[("r0", "r0"), ("r1", "r1"), ("r2", "r0")]),
        &mut l,
    );
    assert_eq!((l.created, l.updated, l.deduped()), (2, 0, 1));
    assert!(l.updated_rows.is_empty());
}

/// #2725 (CB-23) — a conflict rejection is a `CONFLICT`-class error that
/// carries the `existing_id` and drives the dominant-cause status.
#[test]
fn reject_conflict_is_a_conflict_with_existing_id() {
    use crate::errors::error_codes;
    let mut l = BulkLedger::new(1);
    l.reject_conflict(0, "row-abc");
    assert_eq!(l.rejected(), 1);
    assert_eq!(l.updated, 0);
    assert_eq!(l.errors[0]["code"], error_codes::CONFLICT);
    assert_eq!(l.errors[0]["index"], 0);
    assert_eq!(l.errors[0]["existing_id"], "row-abc");
    assert_eq!(l.status(), StatusCode::CONFLICT);
}

/// #2551 — the in-batch collapse, in the shape the POSTGRES branch
/// produces: `store_batch` drops all but the LAST duplicate before the
/// INSERT, so the surviving id is the LAST row's minted id.
#[test]
fn classify_in_batch_collapse_postgres_shape() {
    let mut l = BulkLedger::new(3);
    classify_persisted(
        &outcomes(&[("r0", "r2"), ("r1", "r1"), ("r2", "r2")]),
        &mut l,
    );
    assert_eq!((l.created, l.updated, l.deduped()), (2, 0, 1));
    assert_eq!(l.deduped_rows[0]["index"], 0);
    assert_eq!(l.deduped_rows[0]["superseded_by"], 2);
}

/// #2551 — the SAME request on the SQLITE branch, whose sequential
/// upserts make the surviving id the FIRST row's minted id. The counters
/// must come out IDENTICAL to the postgres shape above, or the two
/// backends would report different truth for the same batch.
#[test]
fn classify_in_batch_collapse_sqlite_shape_matches_postgres() {
    let mut l = BulkLedger::new(3);
    classify_persisted(
        &outcomes(&[("r0", "r0"), ("r1", "r1"), ("r2", "r0")]),
        &mut l,
    );
    assert_eq!((l.created, l.updated, l.deduped()), (2, 0, 1));
    assert_eq!(l.deduped_rows[0]["index"], 0);
    assert_eq!(
        l.deduped_rows[0]["superseded_by"], 2,
        "the LAST input position in the group is the one whose content survived"
    );
}

/// #2588 — a retryable cause outranks a permanent one, so a mixed batch
/// that persisted nothing tells the fleet to back off rather than to
/// discard the rows it could still write.
#[test]
fn status_precedence_is_retryable_first_not_count_majority() {
    let mut l = BulkLedger::new(3);
    // Two permanent causes, then ONE retryable — a count-majority would
    // pick 400 and permanently drop the quota-throttled row.
    l.reject(0, "create", "title cannot be empty");
    l.reject(1, "create", "title cannot be empty");
    l.reject(
        2,
        "quota",
        "QUOTA_EXCEEDED: agent a namespace n hit memories_per_day (5/5)",
    );
    assert_eq!(l.status(), StatusCode::TOO_MANY_REQUESTS);
}

/// #2588 — the four status classes.
#[test]
fn status_classes() {
    assert_eq!(BulkLedger::new(0).status(), StatusCode::OK);

    let mut clean = BulkLedger::new(1);
    classify_persisted(&outcomes(&[("a", "a")]), &mut clean);
    assert_eq!(clean.status(), StatusCode::OK);

    let mut partial = BulkLedger::new(2);
    classify_persisted(&outcomes(&[("a", "a")]), &mut partial);
    partial.reject(1, "create", "title cannot be empty");
    assert_eq!(partial.status(), StatusCode::MULTI_STATUS);

    let mut all_pending = BulkLedger::new(1);
    all_pending.pending.push(json!({"index": 0}));
    assert_eq!(all_pending.status(), StatusCode::ACCEPTED);
}

/// #2551 — a DEDUPED row is a partial application even though nothing
/// was rejected. Without this the #2551 batch (57 rows' content silently
/// discarded, `errors: []`) would answer 200 again.
#[test]
fn dedup_alone_is_a_partial_application() {
    let mut l = BulkLedger::new(2);
    classify_persisted(&outcomes(&[("a", "a"), ("b", "a")]), &mut l);
    assert_eq!(l.rejected(), 0);
    assert_eq!(l.deduped(), 1);
    assert_eq!(l.status(), StatusCode::MULTI_STATUS);
}

/// #2552 — `field` is echoed only when it has the server-authored slug
/// shape, so no future refactor can route caller text through it.
#[test]
fn field_shape_guard_rejects_caller_influenced_text() {
    assert!(is_server_authored_field("create"));
    assert!(is_server_authored_field("metadata.agent_id"));
    assert!(!is_server_authored_field(""));
    assert!(!is_server_authored_field("Title With Spaces"));
    assert!(!is_server_authored_field("<script>"));
    assert!(!is_server_authored_field(&"x".repeat(65)));
}

/// #2594 — with no embedder the funnel is a no-op and reports NO
/// degradation: a keyword-tier deployment is not "degraded", it is
/// correctly configured.
#[test]
fn embed_is_inert_without_an_embedder() {
    let mut l = BulkLedger::new(0);
    assert!(!l.embed_status.is_degraded());
    l.embed_status = EmbedStatus::Failed("boom".to_string());
    assert!(l.embed_status.is_degraded());
}

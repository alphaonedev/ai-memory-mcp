// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! HTTP `POST /api/v1/memories/bulk` — the fleet write surface.
//!
//! Extracted from [`super::memories_query`] by #2550/#2551/#2552/#2588/#2594,
//! which were five symptoms of ONE root cause: `bulk_create`
//! **re-implemented** the single-create funnel instead of calling it, and each
//! issue is a different stage the re-implementation omitted.
//!
//! | issue | omitted stage |
//! |---|---|
//! | #2550 | field resolution — caller `scope` and `kind_provenance` dropped |
//! | #2552 | error mapping — every row error collapsed to `"validation failed"` |
//! | #2594 | embedding — zero references to `app.embedder` on either backend |
//! | #2551 | accounting — `created` counted rows SENT, not rows PERSISTED |
//! | #2588 | exit discipline — a total quota rollback returned HTTP 200 |
//! | #2724 | post-commit stages — no audit emit, no subscription dispatch, no postgres federation fanout |
//!
//! The fix is structural, not five patches: the per-row projection now routes
//! through [`crate::handlers::create::resolve_create_metadata`] +
//! [`crate::handlers::create::build_create_memory`], the same two functions the
//! single-create sqlite and postgres branches call. A field added there reaches
//! all four funnels for free; it can no longer be honoured on one and silently
//! dropped on another.
//!
//! # Response envelope (#2551 / #2552)
//!
//! ```json
//! {
//!   "sent": 4, "created": 1, "updated": 1, "deduped": 1, "rejected": 1,
//!   "errors":       [{"index": 2, "code": "CONFLICT",
//!                     "error": "conflict: already exists",
//!                     "existing_id": "…"}],
//!   "deduped_rows": [{"index": 0, "superseded_by": 1}],
//!   "updated_rows": [{"index": 3, "superseded_by": "…"}],
//!   "pending":      [],
//!   "warnings":     []
//! }
//! ```
//!
//! The reconciliation identity a fleet loader asserts on is
//! `created + updated + deduped + rejected + pending.len() == sent`.
//! `created` counts rows this call INSERTED and `updated` counts rows it
//! upserted onto an already-existing `(title, namespace)`; both are persisted,
//! and `created + updated` is the number of distinct rows the batch wrote.
//! `deduped` counts input rows whose content is NOT what is stored because a
//! LATER row in the same batch shared their `(title, namespace)` — an in-batch
//! collapse is a **result the caller must be told about**, not a silent
//! success, so each one is additionally addressable by input index in
//! `deduped_rows[]`.
//!
//! # `on_conflict` — pre-existing-row disposition (#2725, CB-23)
//!
//! Each input row carries the SAME `on_conflict` vocabulary as single-create
//! (`error` | `merge` | `version`, parsed by
//! [`crate::mcp::tools::OnConflictMode`]) and defaults to **`error`**, matching
//! the sqlite single-create default. The disposition applies ONLY to a
//! collision with a **pre-existing stored** `(title, namespace)` row — NOT to an
//! in-batch sibling, which is the `deduped_rows[]` collapse above:
//!
//! * **`error`** (default) — a row colliding with a pre-existing row is
//!   REJECTED into `errors[]` as a `CONFLICT` carrying the `existing_id`, and
//!   the stored content is left UNTOUCHED. Pre-#2725 bulk had no default, so
//!   every such row silently and unrecoverably OVERWROTE the pre-existing
//!   content via `db::insert`'s upsert arm — a data-integrity defect, because
//!   `insert_inner` takes no pre-overwrite snapshot (unlike `db::update`), so
//!   the prior content was gone and `ai-memory undo-edit` had nothing to
//!   restore.
//! * **`merge`** — the caller's explicit opt-in to the content-replacing
//!   upsert. Each row that replaced a pre-existing row is disclosed by input
//!   index in `updated_rows[]` (`{index, superseded_by: <stored id>}`),
//!   mirroring the `deduped_rows[]` shape, so a loader can tell which of its
//!   records overwrote existing content.
//! * **`version`** — the row's title is rewritten to the next free suffix so it
//!   lands as a NEW row and never overwrites.
//!
//! A conflict-rejected row counts in `rejected`, never in `updated`, so the
//! reconciliation identity holds. `updated_rows[]` is a disclosure array (like
//! `deduped_rows[]`), never a counter, so it does not enter the identity.
//!
//! `warnings[]` is deliberately SEPARATE from `errors[]`: a post-commit
//! federation quorum/catchup failure means the row IS durable locally
//! (ADR-0001 never rolls a local commit back on a quorum miss), so folding it
//! into `errors[]` — as the pre-#2551 code did — made `rejected` unreconcilable
//! and would have made the response status a function of peer reachability on a
//! fully-persisted batch.
//!
//! # Post-commit stages (#2724, CB-22)
//!
//! Once the durable write has landed, single-create runs three post-commit
//! stages that bulk had omitted on one or both backends (a fourth
//! re-implementation-omits-a-stage symptom of the same root cause):
//!
//! 1. **Audit** — one `AuditAction::Store` row per persisted memory
//!    ([`crate::audit::emit`]), so a fleet corpus load is not an invisible gap
//!    in the tamper-evident chain. Bulk emitted ZERO on both backends.
//! 2. **Subscription dispatch** — the `memory_store` lifecycle event
//!    ([`crate::subscriptions::dispatch_event`] on sqlite,
//!    `dispatch_event_postgres` on postgres) so a registered `memory_store`
//!    subscriber sees bulk-ingested rows. Bulk fired ZERO on both backends.
//! 3. **Federation fanout** — the postgres bulk branch ended at the batched
//!    insert with no `broadcast_store_quorum` / `bulk_catchup_push`, so a
//!    postgres daemon with `--quorum-peers` silently did not replicate bulk
//!    rows. The sqlite branch already fanned out; this closes the postgres gap.
//!
//! All three fire ONCE per DISTINCT persisted row (`created + updated`) — an
//! in-batch `(title, namespace)` collapse is one durable row, so it draws one
//! audit line, one dispatch, and one broadcast, never one per input index —
//! and NEVER for a rejected / skipped / pending row. This does not touch the
//! reconciliation identity: the ledger counters are unchanged; a post-commit

mod ledger;
mod post_commit;
#[cfg(feature = "sal")]
mod postgres;
mod sqlite;
mod write;

pub use write::bulk_create;

#[cfg(test)]
mod log_bound_tests;
#[cfg(test)]
mod tests;

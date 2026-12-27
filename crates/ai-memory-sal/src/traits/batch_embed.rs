// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Batch write, embedding maintenance, and turn-capture surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use crate::models::Memory;
use crate::{
    CallerContext, CaptureTurnResult, CaptureTurnWrite, StoreError, StoreResult, UndoOutcome,
    reject_unattributed_space,
};

#[async_trait::async_trait]
pub trait MemoryStoreBatchEmbed: Send + Sync {
    /// Store many memories in as few round-trips as the backend allows
    /// (#1481). Returns the upserted ids in input order.
    ///
    /// Contract: callers MUST pre-validate and pre-govern each row
    /// (the bulk HTTP path filters Deny/Pending/validation failures out
    /// before calling). This method is the persistence primitive only —
    /// it is atomic (all rows commit or none do), so a single row that
    /// fails to persist rolls the whole batch back.
    ///
    /// v1.0.0 #2638 — the default is [`StoreError::UnsupportedCapability`],
    /// not a per-row [`store`](crate::store::MemoryStoreCore::store) loop: looping would silently
    /// downgrade the ALL-OR-NOTHING contract to PARTIALLY-APPLIED. An
    /// adapter that cannot honour atomicity must refuse. `PostgresStore`
    /// overrides with one multi-row `INSERT ... ON CONFLICT`. #3181:
    /// `SqliteStore` overrides with the same per-row `db::insert` loop
    /// under ONE `BEGIN IMMEDIATE` (HTTP bulk remains
    /// `handlers::bulk::bulk_create_sqlite` over the transactional
    /// `crate::storage` funnel; this override is the SAL surface).
    ///
    /// # Returned-id contract (#2551 — LOAD-BEARING, do not weaken)
    ///
    /// The returned vector is 1:1 with `memories` in input order, and the
    /// `handlers::bulk` per-row outcome ledger derives its `created` /
    /// `updated` / `deduped` accounting from it — so two properties are part
    /// of the trait contract, not adapter trivia:
    ///
    /// 1. **`id` is never rewritten by the conflict arm.** Neither adapter
    ///    lists `id` in its `ON CONFLICT DO UPDATE SET`, so the returned id is
    ///    the caller-minted one on a true INSERT and the PRE-EXISTING row's id
    ///    on an upsert. `returned == memories[i].id` is therefore an exact,
    ///    zero-round-trip insert-vs-update discriminator. An adapter that
    ///    overwrote `id` on conflict would silently make every upsert report
    ///    as a creation.
    /// 2. **In-batch `(title, namespace)` duplicates collapse LAST-WINS.** When
    ///    several input rows share a conflict key they all map to ONE returned
    ///    id, and the content that survives is the LAST such input row's. The
    ///    ledger reports the earlier positions as `deduped`, so an adapter that
    ///    collapsed FIRST-wins would make the handler name the wrong row's
    ///    content as durable — a data-integrity MISREPORT, not a cosmetic one.
    ///
    /// Both properties are pinned cross-backend by
    /// `tests/bulk_write_truthfulness_2551.rs`.
    ///
    /// # Errors
    ///
    /// v1.0.0 #2638 — the default is [`StoreError::UnsupportedCapability`].
    /// It used to loop [`crate::store::MemoryStoreCore::store`], which silently downgraded the
    /// batch-failure contract from the documented ALL-OR-NOTHING to
    /// PARTIALLY-APPLIED while leaving the caller's response shape
    /// identical — so a future routing of `POST /api/v1/memories/bulk` at a
    /// non-overriding adapter would have reported a batch outcome that did
    /// not describe what durably landed (the #2551/#2588 write-truthfulness
    /// class, one layer down). An adapter that cannot honour the atomicity
    /// contract must say so, not approximate it. Both production adapters
    /// override this (`SqliteStore` since #3181 via a `WriteTxn` around
    /// the same `db::insert` funnel per row; `PostgresStore` inline).
    /// HTTP sqlite bulk ingest (`handlers::bulk::bulk_create_sqlite`)
    /// still uses the transactional `crate::storage` funnel and does
    /// not route through this SAL method.
    async fn store_batch(
        &self,
        _ctx: &CallerContext,
        _memories: &[Memory],
    ) -> StoreResult<Vec<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "STORE_BATCH".to_string(),
        })
    }

    /// Set or clear the embedding column for an existing memory.
    /// v0.7.0 Wave-3 Continuation 5 — federation receivers re-embed
    /// peer-pushed memories via this path so `recall_hybrid` can find
    /// them.
    /// #2167 — `space` is the embedding-space fingerprint the
    /// `embedding` was minted under; it is stamped in the SAME statement as
    /// the vector (M-PARAMETER-CONSISTENCY) so a row can never hold a vector
    /// from one space and a stamp from another. A `None` embedding NULLs the
    /// stamp with the vector.
    ///
    /// v1.0.0 #3242 item 6 — the default is [`StoreError::UnsupportedCapability`],
    /// not `Ok(())`. A no-op SUCCESS dropped a DATA-BEARING argument (the same
    /// #2444 / #2638 class `store_with_embedding` already closed). Both
    /// production adapters override this (`SqliteStore` via `db::set_embedding`,
    /// `PostgresStore` inline). [`Self::set_embeddings_batch`]'s default loops
    /// this method, so an unimplemented adapter refuses on the first row
    /// instead of reporting a fully-written batch it never persisted.
    async fn update_embedding(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _embedding: Option<&[f32]>,
        _space: &str,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "UPDATE_EMBEDDING".to_string(),
        })
    }

    /// #1579 A4 — bounded scan of memories whose inline `embedding`
    /// column is NULL. Returns up to `limit` `(id, title, content)`
    /// triples for the serve-boot embedding-backfill sweep
    /// ([`run_embedding_backfill_on_store`]).
    ///
    /// **Why this exists.** The legacy backfill
    /// (`crate::mcp::run_embedding_backfill*`) is implemented against
    /// a `rusqlite::Connection` and is invoked ONLY from the MCP stdio
    /// boot path — the `serve` daemon (the only postgres-capable
    /// surface) never ran any sweep, so rows whose embeddings were
    /// NULLed by the v29 embedding-dim migration stayed NULL forever
    /// on postgres fleets (P3 audit: 37/7,994 rows embedded). This
    /// trait method is the SAL-level enumerator that closes that gap.
    ///
    /// # Errors
    ///
    /// v1.0.0 #2639 — the default is [`StoreError::UnsupportedCapability`],
    /// NOT `Ok(Vec::new())`. The pre-#2639 empty-vec default asserted
    /// "nothing to embed" for every adapter that simply had not implemented
    /// the scan, and [`run_embedding_backfill_on_store`] reads an empty chunk
    /// as END OF CORPUS — so the sweep completed successfully having done
    /// nothing. Its in-code justification (sqlite is covered by the MCP boot
    /// path) does not hold for an HTTP-only sqlite daemon
    /// (`ai-memory serve --db x.db`, no MCP stdio): that process runs NO
    /// backfill at all, so rows written without a vector stayed permanently
    /// invisible to semantic + hybrid recall while still answering keyword
    /// search. "Nothing to do" and "I cannot answer" must never be the same
    /// value; an adapter that cannot enumerate now REFUSES loudly and the
    /// sweep logs the refusal instead of reporting a clean pass.
    ///
    /// Both production adapters implement it: `PostgresStore` scans the
    /// inline `embedding` column and `SqliteStore` scans its own
    /// `memories.embedding` column via `db::get_unembedded_ids_batch`.
    async fn list_unembedded(
        &self,
        _ctx: &CallerContext,
        _limit: usize,
    ) -> StoreResult<Vec<(String, String, String)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_UNEMBEDDED".to_string(),
        })
    }

    /// v1.0.0 #3345 — collapse the historical `_curator/reports` backlog on
    /// this backend: fold every affected UTC day into one daily summary row,
    /// then stamp the retention the per-sweep rows should have carried.
    ///
    /// `apply == false` is a DRY RUN: nothing is written and the returned
    /// counts describe what a real run would act on. Nothing is ever DELETED
    /// on either path — a stamped row becomes an ordinary expired row that the
    /// audited GC reaps (and archives, under `archive_on_gc`), so the collapse
    /// stays reversible and an operator who lengthened retention by hand never
    /// has it silently shortened.
    ///
    /// Admin-only, like [`Self::list_unembedded`]: it rewrites substrate rows
    /// across every owner.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] on an adapter that cannot express
    /// the collapse — never `Ok` with zero counts, because "this backend
    /// cannot do it" and "there was nothing to do" must not be the same value
    /// (the #2639 rule).
    async fn prune_curator_reports(
        &self,
        _ctx: &CallerContext,
        _apply: bool,
    ) -> StoreResult<crate::PruneReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "PRUNE_CURATOR_REPORTS".to_string(),
        })
    }

    /// #1579 A4 — write a batch of freshly-computed embeddings in as
    /// few round-trips as the backend allows. Mirrors the sqlite-side
    /// `db::set_embeddings_batch` bounded-batch shape (F5.6 semantics:
    /// one transaction per chunk, so a fault aborts at most one chunk
    /// of work). Returns the number of rows actually updated.
    ///
    /// Default implementation loops [`update_embedding`]
    /// (Self::update_embedding) so every adapter is functionally correct
    /// without an override — but it counts one write per ENTRY, not per row
    /// actually updated, so an adapter that inherits it OVER-REPORTS when an
    /// id vanished between the scan and the write (#3181). `SqliteStore`
    /// overrides it with `db::set_embeddings_batch` and `PostgresStore` with a
    /// single-transaction multi-UPDATE; both count rows actually written and
    /// commit one chunk at a time.
    async fn set_embeddings_batch(
        &self,
        ctx: &CallerContext,
        entries: &[(String, Vec<f32>)],
        space: &str,
    ) -> StoreResult<usize> {
        // #3085 — fail closed on an unattributed (empty) space stamp before
        // any row is written. See `reject_unattributed_space`.
        if entries.iter().any(|(_, v)| !v.is_empty()) {
            reject_unattributed_space("set_embeddings_batch", space)?;
        }
        let mut written = 0usize;
        for (id, vec) in entries {
            // #2167 — all vectors in a batch share ONE space (minted by the
            // live embedder in one process).
            self.update_embedding(ctx, id, Some(vec), space).await?;
            written += 1;
        }
        Ok(written)
    }

    /// v0.8.0 #1709/#1720 WS-B B2 — rewrite `metadata.agent_id` (the
    /// NHI ownership stamp) on the memories in EXACTLY `namespace` to
    /// `to_id`, so an operator can establish durable ownership over a
    /// namespace BEFORE enabling `scope=private` visibility filtering
    /// (avoiding a self-lockout from legacy / foreign-owned rows).
    ///
    /// `namespace = None` sweeps every namespace (`--all-namespaces`,
    /// #3124 R4). `select` ([`crate::storage::ReownSelect`]) names the rows
    /// in scope: `Owned` (default) rewrites rows with a present `agent_id`,
    /// `OnlyUnowned` ONLY unstamped rows (never an owned one), `All` every
    /// row. `dry_run` counts the matched rows and writes nothing. Only the
    /// single `agent_id` metadata key is rewritten — every other key is
    /// preserved and the `agent_id_idx` generated column re-projects the new
    /// owner. #3124 R4: rewritten rows get `version + 1` and a fresh
    /// `updated_at`, and ONE `memory.reowned` signed-chain row attributed to
    /// `ctx.agent_id` is appended in the same transaction; the write is
    /// refused under record-stop. `to_id` is validated; a malformed owner is
    /// rejected before any write. Operator-only: callers pass an admin
    /// context (the CLI verb is the only surface).
    ///
    /// Mirrors [`crate::storage::reown`] on the SQLite path. Default
    /// returns `UnsupportedCapability` so an in-memory/test adapter
    /// round-trips cleanly.
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default.
    async fn reown(
        &self,
        _ctx: &CallerContext,
        _namespace: Option<&str>,
        _to_id: &str,
        _select: crate::sal_types::ReownSelect,
        _dry_run: bool,
    ) -> StoreResult<crate::sal_types::ReownReport> {
        Err(StoreError::UnsupportedCapability {
            capability: "REOWN".to_string(),
        })
    }

    /// `#10646` `G-03b` — atomically record a multi-writer corroboration on a
    /// memory row (metadata update + optional link + signed
    /// `memory.corroborated` audit event).
    ///
    /// # Errors
    ///
    /// Returns a typed [`crate::corroboration::CorroborationError`] covering
    /// record-stop, validation, self/duplicate corroboration, containment
    /// state, missing memory, or storage errors.
    async fn corroborate_memory(
        &self,
        _ctx: &CallerContext,
        _input: &crate::sal_signals::CorroborateInput,
        _policy: crate::sal_signals::ResolvedCorroborationConfig,
    ) -> Result<crate::sal_signals::CorroborationOutcome, crate::sal_signals::CorroborationError>
    {
        Err(crate::sal_signals::CorroborationError::Storage(
            "corroborate_memory unsupported by this backend".to_string(),
        ))
    }

    /// #1393 sub-unit 2 — reclassify a memory's `memory_kind` (the curator
    /// transcript-classify pass: a recovered `Observation` → an
    /// LLM-classified kind). This is a DEDICATED, audited path, NOT a field
    /// on the general [`crate::store::UpdatePatch`], so kind-mutation is not exposed on the
    /// general update / HTTP-PUT / MCP-update surface (resolved by the 5-agent
    /// vote, memory `4d3ea1c5`). Adapters MUST, atomically in ONE transaction:
    /// (1) refuse to clobber `reflection` / `persona` kinds (mirroring the
    /// upsert-CASE protection in `crate::storage`), (2) `UPDATE memory_kind`
    /// + bump `version`, and (3) emit a `memory.reclassified` `signed_event`
    /// in the SAME transaction so the audit can never lag the write (the
    /// #1552 SAL-port-fanout failure mode). Returns `true` when a row was
    /// reclassified, `false` on not-found / protected-kind / no-op (already
    /// the target kind).
    ///
    /// # Errors
    ///
    /// Adapter-specific; `UnsupportedCapability` by default (in-memory / test
    /// adapters round-trip cleanly).
    async fn reclassify_memory_kind(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _new_kind: crate::models::MemoryKind,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECLASSIFY_MEMORY_KIND".to_string(),
        })
    }

    /// #1727 (v0.8.0) — NON-DESTRUCTIVE undo of an in-place edit.
    ///
    /// When a memory was edited in place, #1725 snapshotted the PRIOR
    /// row into `archived_memories` under `archive_reason='in_place_edit'`
    /// with the SAME id (single slot — at most one snapshot per id). This
    /// reads that snapshot and re-applies its restorable fields to the
    /// live row through the EXISTING `update_with_expected_version` path.
    /// There is DELIBERATELY NO raw `DELETE` of the live row: a delete
    /// would cascade-reap the 15 `ON DELETE CASCADE` children (links /
    /// observations / confidence rows) — the exact data-loss class the
    /// v0.8.0 epic closes. Because the apply goes through the in-place
    /// update path, the CURRENT content is auto-snapshotted as a fresh
    /// `in_place_edit`, so undo is itself reversible (a second call is a
    /// redo).
    ///
    /// **CLI-ONLY by deliberate security design.** This capability is
    /// surfaced ONLY as the `ai-memory undo-edit <id>` operator
    /// subcommand — there is intentionally NO MCP tool and NO HTTP route.
    /// A lossy mutating operation gets the smallest possible remote
    /// attack surface; the absence of a wire surface is a decision
    /// (5-agent UNANIMOUS vote, memory `ff23ddcd` / `4d3ea1c5`), not an
    /// oversight.
    ///
    /// **Dual-ownership fail-closed.** When `ctx` resolves a non-bypass
    /// caller, BOTH the live row's `metadata.agent_id` AND the snapshot's
    /// `metadata.agent_id` must strict-equal that caller, else
    /// [`StoreError::PermissionDenied`]. An admin / operator context
    /// (`bypass_visibility`) skips the gate.
    ///
    /// **No `lifecycle_state` restore.** The snapshot's `lifecycle_state`
    /// is DELIBERATELY not re-applied: the in-place update path does not
    /// set it, and lifecycle transitions are separately governed by
    /// [`crate::models::LifecycleState::can_transition_to`] (#1726) —
    /// forcing one backward could violate the state machine.
    ///
    /// `dry_run` returns the before/after diff with `applied=false` and
    /// writes NOTHING. When no `in_place_edit` snapshot exists the
    /// returned [`UndoOutcome`] has `applied=false` with before == after.
    ///
    /// # Errors
    ///
    /// Adapter-specific; [`StoreError::UnsupportedCapability`] by default
    /// (in-memory / test adapters that do not implement it).
    async fn undo_in_place_edit(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _dry_run: bool,
    ) -> StoreResult<UndoOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "UNDO_IN_PLACE_EDIT".to_string(),
        })
    }

    /// Perform the L4 layered-capture idempotent write (#1416 /
    /// RFC-0001 §"Idempotency contract").
    ///
    /// Atomic contract — given a prepared [`CaptureTurnWrite`]:
    /// 1. SELECT `memory_id` FROM `transcript_line_dedup` on the
    ///    canonical `(host_session_id, host_turn_index)` key.
    /// 2. On hit: return `{memory_id, dedup_hit: true}` with NO write.
    /// 3. On miss: INSERT the memory + the `transcript_line_dedup` row +
    ///    the `signed_events` chain row inside ONE transaction; any
    ///    failure rolls all three back so an orphaned memory can never
    ///    exist without its dedup row OR its audit row.
    ///
    /// This is the single SSOT routing the L4 transaction through the
    /// SAL so postgres-backed daemons gain a callable L4 surface — the
    /// sqlite MCP handler and the HTTP `memory_capture_turn` route both
    /// reach it via `app.store`. Default returns `UnsupportedCapability`
    /// so a future test/in-memory adapter round-trips cleanly.
    ///
    /// #2121 — covenant clause 1: adapters MUST key the substrate
    /// `metadata.why_trace` stamp on `ctx.bypass_visibility` (authenticated
    /// internal origin), never stamp unconditionally — `memory_capture_turn`
    /// is tenant-callable and stores verbatim caller content, so an
    /// unconditional stamp is an `AI_MEMORY_REQUIRE_WHY_TRACE=1` bypass. A
    /// tenant capture with no caller-supplied why_trace is REFUSED under
    /// enforce.
    async fn capture_turn_idempotent(
        &self,
        _ctx: &CallerContext,
        _write: &CaptureTurnWrite,
    ) -> StoreResult<CaptureTurnResult> {
        Err(StoreError::UnsupportedCapability {
            capability: "L4_CAPTURE_TURN".to_string(),
        })
    }

    /// #1693 — L2 transcript-recovery idempotent write (the L2 sibling of
    /// [`Self::capture_turn_idempotent`]). Given a prepared
    /// [`crate::models::RecoverTurnWrite`]: dedup-probe on the canonical
    /// `(host_session_id, host_turn_index)` AND the content sha (normalized +
    /// raw-line); on hit return `{memory_id, dedup_hit: true}` with NO write;
    /// on miss INSERT the memory + the `transcript_line_dedup` row in ONE
    /// transaction — NO `signed_events` row (L2 is an unsigned backstop). This
    /// routes the L2 recovery transaction through the SAL so postgres-backed
    /// daemons gain a callable L2 surface (#1693); the sqlite
    /// `recover_from_transcript` reaches the same logic via
    /// [`crate::storage::recover_turn_idempotent`]. Default returns
    /// `UnsupportedCapability` so a test/in-memory adapter round-trips cleanly.
    ///
    /// #2121 — covenant clause 1: adapters key the substrate why_trace stamp
    /// on `ctx.bypass_visibility` (see [`Self::capture_turn_idempotent`]);
    /// the internal L2 walker runs under a bypass context.
    async fn recover_turn_idempotent(
        &self,
        _ctx: &CallerContext,
        _write: &crate::models::RecoverTurnWrite,
    ) -> StoreResult<crate::models::RecoverTurnResult> {
        Err(StoreError::UnsupportedCapability {
            capability: "L2_RECOVER_TURN".to_string(),
        })
    }

    /// #1693 — the L2 recovery fast-path watermark: the most recent
    /// `created_at` across all memories owned by `agent_id` (the indexed
    /// `MAX(created_at) WHERE agent_id` query), or `None` when the agent has
    /// written none. Lets the recover path skip the parse + write phases when
    /// the transcript has not changed since the agent's last write. Default
    /// returns `Ok(None)` (no watermark → never short-circuit; always
    /// correct, just skips the optimisation).
    async fn agent_max_created_at(&self, _agent_id: &str) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// Fetch a memory's stored embedding vector by id, or `None` when the
    /// row is missing or has no embedding (keyword-tier / never-embedded /
    /// store-time-skipped). A backend-agnostic read of the *stored* vector —
    /// the curator's `ConsolidationPass` reads this (NOT a live re-embed) so
    /// its cosine gate matches the live `autonomy::find_consolidation_clusters`
    /// embedding source exactly (#1741/#1743). SQLite delegates to
    /// `crate::db::get_embedding`; Postgres reads its pgvector `embedding`
    /// column.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn get_embedding(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<Vec<f32>>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GET_EMBEDDING".to_string(),
        })
    }

    /// v1.0.0 #2167 (#2181) — [`Self::get_embedding`] plus the row's
    /// `embedding_space` provenance token (`None` = SQL NULL / unverified).
    ///
    /// The curator `ConsolidationPass` reads this so a destructive
    /// near-duplicate MERGE is never decided on a cross-space cosine: two
    /// stored vectors are comparable only when both carry the SAME non-NULL
    /// space (a same-dim model swap, or a NULL-provenance legacy row, must
    /// block the merge — the #1774 missing-embedding-blocks-merge posture
    /// extended to mismatched-space-blocks-merge).
    ///
    /// The default impl delegates to [`Self::get_embedding`] and reports the
    /// space as `None` (unverified) — a backend that does not override this
    /// therefore blocks every merge, the fail-closed (degrade-never-corrupt)
    /// default. `SqliteStore` and `PostgresStore` override it to return the
    /// real stored space.
    ///
    /// # Errors
    ///
    /// Returns `Backend` when the underlying store reports an error.
    async fn get_embedding_with_space(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<(Vec<f32>, Option<String>)>> {
        Ok(self.get_embedding(ctx, id).await?.map(|v| (v, None)))
    }

    /// Read the stored `(title, content)` snapshot of row `id` for CAS embedding
    /// updates (`#10830` `ARCH-05`).
    async fn read_document_snapshot(
        &self,
        _id: &str,
    ) -> StoreResult<Option<crate::sal_embed::DocumentSnapshot>> {
        Err(StoreError::UnsupportedCapability {
            capability: "READ_DOCUMENT_SNAPSHOT".to_string(),
        })
    }

    /// Conditionally write `embedding` + `space` iff row `id` still matches
    /// `expected` (`#10830` `ARCH-05`). Returns rows affected (`0` or `1`).
    async fn update_embedding_if_document(
        &self,
        _id: &str,
        _embedding: &[f32],
        _space: &str,
        _expected: &crate::sal_embed::DocumentSnapshot,
    ) -> StoreResult<u64> {
        Err(StoreError::UnsupportedCapability {
            capability: "UPDATE_EMBEDDING_IF_DOCUMENT".to_string(),
        })
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! GC, archive, export/import, portability, A2A task, and notify surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use crate::models::{Memory, MemoryLink, Tier};
use crate::{
    AdminImportOutcome, AdminImportRequest, ArchiveImportOutcome, CallerContext,
    LineageImportOutcome, LineageImportRequest, NotifyOutcome, StoreError, StoreResult,
};

#[async_trait::async_trait]
pub trait MemoryStoreArchivePortability: Send + Sync {
    /// Run a GC cycle: delete (or archive-then-delete) all memories
    /// whose `expires_at` is in the past. Returns the count deleted.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn run_gc(&self, _archive: bool) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "GC".to_string(),
        })
    }

    /// v0.8.0 Pillar-2.5 (#1709) — corpus byte-cap eviction (size-GC).
    ///
    /// When `namespace`'s LIVE corpus byte size
    /// (`SUM(length(title)+length(content)+length(metadata))` over its
    /// non-archived rows) exceeds `max_corpus_bytes`, evict the
    /// lowest-value memories — least-durable tier first, then lowest
    /// priority / access_count / last_accessed_at — one at a time until
    /// the corpus is at/under the cap. When `archive` is true each victim
    /// is archived-before-delete (restorable); otherwise it is hard
    /// deleted. Returns the count evicted. A non-positive cap is a no-op
    /// (`Ok(0)`). Deterministic + LLM-free (pure SQL ranking).
    ///
    /// Default returns `UnsupportedCapability`.
    async fn size_gc(
        &self,
        _namespace: &str,
        _max_corpus_bytes: i64,
        _archive: bool,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "SIZE_GC".to_string(),
        })
    }

    /// Restore an archived memory back to the live `memories` table.
    /// Returns true iff a row was restored. Adapters MUST:
    /// 1. Return Ok(false) when no archive row matches.
    /// 2. Reject (Conflict) when the id already exists in active memories.
    /// 3. Restore with `original_tier` / `original_expires_at` / embedding.
    /// 4. Delete the archive row.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn archive_restore(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_RESTORE".to_string(),
        })
    }

    /// Purge archived rows archived strictly more than `older_than`
    /// days ago, within the caller's ownership scope (see below).
    /// Returns the count purged.
    ///
    /// # A bound is a type, not an `Option` (#9945, GA standard 1)
    ///
    /// This method took `Option<i64>` and ran `None` as "purge every
    /// row", so the `PostgreSQL` maintenance loop with an unset
    /// `archive_max_days` deleted the whole archive on every tick.
    /// [`RetentionDays`](crate::validate::RetentionDays) holds only a
    /// day count in `1..=36500`; purging every row is the separate,
    /// named [`Self::archive_purge_all`].
    ///
    /// # Caller-vs-row-owner gate (#936, 2026-05-20)
    ///
    /// Pre-#936 the trait method took only `older_than_days` and the
    /// handler at `src/handlers/archive.rs::purge_archive` did not
    /// gate the call — any authenticated HTTP caller could
    /// permanently destroy every owner's archived memories. The
    /// signature now requires a [`CallerContext`] and adapters MUST
    /// constrain the DELETE to rows whose `metadata.agent_id`
    /// matches `ctx.effective_principal()` (with the inbox-target
    /// carve-out preserved by `is_visible_to_caller`) UNLESS
    /// `ctx.bypass_visibility` is set — that's the operator/admin
    /// surface (`POST /api/v1/export`'s sibling) and is gated by
    /// the shared admin-role allowlist before the handler ever
    /// reaches the SAL.
    ///
    /// **Owner-blind purges are gone.** A non-admin call with no
    /// matching rows returns `Ok(0)`; the caller cannot enumerate
    /// other owners' archive corpus via this surface.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn archive_purge(
        &self,
        _ctx: &CallerContext,
        _older_than: crate::validate::RetentionDays,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_PURGE".to_string(),
        })
    }

    /// The explicit operator purge-all (#9945): delete EVERY archived
    /// row in the caller's ownership scope, with the same #936 owner
    /// gate as [`Self::archive_purge`] (an admin context
    /// purges every owner's rows). Reached only from a request that
    /// names no bound (`DELETE /api/v1/archive`, `memory_archive_purge`
    /// with no `older_than_days`, `ai-memory archive purge`); never
    /// from the maintenance loop.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn archive_purge_all(&self, _ctx: &CallerContext) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_PURGE".to_string(),
        })
    }

    /// Soft-archive a set of memory ids. Returns the count moved into
    /// the archive table. Adapters MUST stamp `archive_reason` (defaults
    /// to `"manual"` when None) and preserve the original tier + expiry.
    ///
    /// ## Caller-owns contract (#3193)
    ///
    /// Archiving copies a live row to cold storage and then HARD-DELETES
    /// it, so it is a caller-scoped MUTATION, not a read. Adapters MUST
    /// NOT archive an id whose `metadata.agent_id` is neither
    /// `ctx.effective_principal()` nor an inbox-target for it — the same
    /// gate the trait `update` and
    /// `delete` apply — UNLESS
    /// `ctx.bypass_visibility` is set (the operator lane).
    ///
    /// The DISPOSITION of a refusal is per-adapter and matches each
    /// backend's sibling verbs: postgres raises
    /// `StoreError::PermissionDenied` and aborts the batch (nothing is
    /// archived, every row stays live); sqlite declines to move the row
    /// and simply does not count it. Both are fail-closed — the live row
    /// survives either way. The unstamped (legacy-unowned) row split
    /// between the backends is the deliberate #3124 divergence: postgres
    /// refuses, sqlite carves it out.
    ///
    /// An id with no live row is NOT an error on either adapter: it is
    /// skipped and not counted, which is what lets the HTTP handler split
    /// `archived` from `missing` by the count delta.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn archive_by_ids(
        &self,
        _ctx: &CallerContext,
        _ids: &[String],
        _reason: Option<&str>,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_BY_IDS".to_string(),
        })
    }

    /// Export all live memories. Returns the full row set in stable
    /// (id ascending) order; adapters MAY cap at a sane upper bound and
    /// surface that via the response envelope.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn export_memories(&self) -> StoreResult<Vec<Memory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT".to_string(),
        })
    }

    /// Export all links. Returns the full link set in deterministic
    /// `(source_id, target_id, relation)` order.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn export_links(&self) -> StoreResult<Vec<MemoryLink>> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT_LINKS".to_string(),
        })
    }

    /// #10034 — read the four restore-only atomisation columns
    /// (`atomised_into`, `atom_of`, `mentioned_entity_id`, `kind_provenance`)
    /// of the LIVE rows `ids` names, in `ids` order. `Memory` does not carry
    /// them, so an export or a migration reads them here for the rows it
    /// carries. An absent row and a row with all four columns NULL get no
    /// entry. Admin surface: a caller without `ctx.bypass_visibility` is
    /// refused with [`StoreError::PermissionDenied`].
    ///
    /// Deliberately NO default body (vote A-4): an adapter that does not
    /// implement it must not compile, rather than report an empty read.
    async fn read_atom_columns(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<Vec<crate::AtomColumnsDto>>;

    /// #10034 — write `entries` onto their live rows in ONE transaction, or
    /// none of them. Every entry's row must be present; a miss refuses the
    /// whole call with [`StoreError::InvalidInput`] carrying the exact
    /// reason, and nothing is written. #10411 F1 (3-agent vote (71472661)):
    /// an entry whose `atom_of` parent is not recall-visible is written with
    /// `atom_of` NULL and its other three columns, and is counted and named
    /// in the returned outcome's `parents_absent`. Returns the rows updated
    /// and that tally. Admin surface: a caller
    /// without `ctx.bypass_visibility` is refused with
    /// [`StoreError::PermissionDenied`].
    ///
    /// Deliberately NO default body (vote A-4): a default `Ok` would let a
    /// restore report success while the columns were dropped.
    async fn apply_atom_columns(
        &self,
        ctx: &CallerContext,
        entries: &[crate::AtomColumnsDto],
    ) -> StoreResult<crate::AtomColumnsApplied>;

    /// v1.0.0 #10400 — atomic admin import (`POST /api/v1/import`): runs every
    /// per-row gate (restamp, unproven pubkey strip, destination attestation
    /// reconcile, validation, pre-governance & namespace governance), inserts
    /// each admitted memory under a per-row savepoint, restores all links, and
    /// applies any `memory_atom_columns[]` sidecar inside ONE database
    /// transaction.
    ///
    /// A sidecar refusal (merged row, needed row refused by per-row rules,
    /// missing row, or out-of-range `atomised_into`) or commit error rolls back
    /// the ENTIRE transaction so zero rows and zero links are persisted.
    ///
    /// Deliberately NO default body (#10400): every backend MUST provide one
    /// atomic transaction rather than falling back to per-row commits.
    async fn import_rows(
        &self,
        ctx: &CallerContext,
        req: AdminImportRequest,
    ) -> StoreResult<AdminImportOutcome>;

    /// #10402 — Atomic identity-lineage restore lane (GA Standard 4, L-1..L-6).
    ///
    /// Inside ONE transaction: reads the destination's prior identity state
    /// fail-closed (`SELECT ... FOR UPDATE` on PostgreSQL) before staging any
    /// row, strips unverified flat `_agents` key bindings (`#3464`), stages
    /// `signed_events` witnesses and `agent_lineage` records byte-for-byte,
    /// runs the ONE backend-agnostic `plan_verified_lineage_rebind` rule
    /// (`#10027` V-1..V-6, destination `RecoveryPolicy`), replays verified
    /// transitions through `agent_pubkey_history` and `_agents`, and enforces
    /// the post-stage `LineageCheck` verdict before commit. Any refusal rolls
    /// the entire transaction back with zero partial state.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn import_lineage(
        &self,
        _ctx: &CallerContext,
        _req: LineageImportRequest,
    ) -> StoreResult<LineageImportOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "IMPORT_LINEAGE".to_string(),
        })
    }

    /// v1.0.0 #3288 — one BOUNDED page of the admin export walk: at most
    /// `limit` memory rows strictly after `cursor` in `(created_at, id)`
    /// order, under the expiry cutoff `as_of`, plus the page's range, raw ids,
    /// excluded counts and next cursor. The contract is
    /// [`crate::export_paging`]; unlike [`Self::export_memories`] this never
    /// materialises more than one page.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn export_memories_page(
        &self,
        _cursor: Option<&crate::export_paging::ExportCursor>,
        _limit: usize,
        _as_of: chrono::DateTime<chrono::Utc>,
        _namespace: Option<&str>,
    ) -> StoreResult<crate::export_paging::ExportMemoriesPage> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT_PAGE".to_string(),
        })
    }

    /// v1.0.0 #3288 — the graph edges one export page OWNS (see
    /// [`crate::export_paging::plan_edge`]), emitted only when both endpoints
    /// are carried by the export. `survivors` is the set of the page's rows
    /// that passed the export confidentiality screen.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn export_links_page(
        &self,
        _scope: &crate::export_paging::ExportPageScope,
        _survivors: &std::collections::HashSet<String>,
    ) -> StoreResult<crate::export_paging::ExportLinksPage> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT_LINKS_PAGE".to_string(),
        })
    }

    /// Notify a target agent. Stamps a memory in the `_inbox` namespace
    /// with the supplied payload + `metadata.target_agent_id =
    /// target_agent`. Returns the new memory's id.
    ///
    /// #2122 — `why_trace` is the caller-supplied covenant clause-1
    /// rationale landing on `metadata.why_trace`. The payload is verbatim
    /// caller content, so adapters MUST NOT stamp the substrate rationale
    /// on a tenant notify (#2121 bypass class); under
    /// `AI_MEMORY_REQUIRE_WHY_TRACE=1` a why_trace-less notify is refused
    /// by the store gate.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn notify(
        &self,
        _ctx: &CallerContext,
        _target_agent: &str,
        _title: &str,
        _payload: &str,
        _priority: Option<i32>,
        _tier: Option<&Tier>,
        _why_trace: Option<&str>,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "NOTIFY".to_string(),
        })
    }

    // ------------------------------------------------------------------
    // #8444 - Agent2Agent (A2A 1.0) standard binding: durable Task rows.
    // Every method is scoped by the AUTHENTICATED caller's `agent_id`.
    // Defaults return `UnsupportedCapability`.
    // ------------------------------------------------------------------

    /// Insert a new A2A Task row owned by `task.agent_id`.
    async fn a2a_task_insert(&self, _task: &crate::sal_a2a::A2aTaskRow) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_INSERT".to_string(),
        })
    }

    /// Fetch one task owned by `agent_id`; `None` for an unknown id AND for
    /// another caller's id.
    async fn a2a_task_get(
        &self,
        _agent_id: &str,
        _id: &str,
    ) -> StoreResult<Option<crate::sal_a2a::A2aTaskRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_GET".to_string(),
        })
    }

    /// List the caller's tasks (newest update first) plus the match total.
    async fn a2a_task_list(
        &self,
        _agent_id: &str,
        _filter: &crate::sal_a2a::A2aTaskFilter,
    ) -> StoreResult<crate::sal_a2a::A2aTaskPage> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_LIST".to_string(),
        })
    }

    /// Atomic compare-and-set state transition; `true` for the one winner.
    async fn a2a_task_transition(
        &self,
        _agent_id: &str,
        _id: &str,
        _from_states: &[&str],
        _to_state: &str,
        _update: &crate::sal_a2a::A2aTaskUpdate,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_TRANSITION".to_string(),
        })
    }

    /// #8444 r2 - every A2A task row of every agent (content-free: ids only,
    /// message content stays in the inbox memories), oldest first, for the
    /// export surfaces.
    ///
    /// Default returns `UnsupportedCapability`.
    async fn a2a_task_export(&self) -> StoreResult<Vec<crate::sal_a2a::A2aTaskRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_TASK_EXPORT".to_string(),
        })
    }

    // ------------------------------------------------------------------
    // #10813 (v1.1.0, CV-A3 Option B) - content-free A2A delivery events.
    // Every read is scoped to the AUTHENTICATED caller's `recipient_agent_id`.
    // ------------------------------------------------------------------

    /// Append one content-free delivery event and return the persisted row
    /// with its server-assigned monotonic `seq`.
    async fn a2a_delivery_append(
        &self,
        _event: &crate::sal_a2a::NewA2aDeliveryEvent,
    ) -> StoreResult<crate::sal_a2a::A2aDeliveryEvent> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_DELIVERY_APPEND".to_string(),
        })
    }

    /// Replay delivery events for `recipient_agent_id` strictly after
    /// `since_seq`, ascending by `seq`. Reports `lagged = true` when
    /// `since_seq < min_retained_seq`.
    async fn a2a_delivery_query_since(
        &self,
        _recipient_agent_id: &str,
        _since_seq: i64,
        _namespace: Option<&str>,
        _limit: usize,
    ) -> StoreResult<crate::sal_a2a::A2aDeliveryPage> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_DELIVERY_QUERY_SINCE".to_string(),
        })
    }

    /// Return the current bounded-retention watermark `min_retained_seq`
    /// (`0` when no events have been evicted).
    async fn a2a_delivery_min_retained_seq(&self) -> StoreResult<i64> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_DELIVERY_MIN_RETAINED_SEQ".to_string(),
        })
    }

    /// Delete delivery events with `seq < cutoff_seq` and monotonically
    /// advance `a2a_delivery_meta.min_retained_seq` to at least `cutoff_seq`.
    /// Returns the number of deleted rows.
    async fn a2a_delivery_prune_before(&self, _cutoff_seq: i64) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "A2A_DELIVERY_PRUNE_BEFORE".to_string(),
        })
    }

    /// #8444 - `notify` plus caller-built system metadata stamped onto the
    /// inbox memory AT FORMATION (the A2A standard binding stamps
    /// `content_principal` / `a2a_role` here so the provenance is part of the
    /// first write, not a later patch). `system_metadata == None` is exactly
    /// [`Self::notify`].
    ///
    /// Default returns `UnsupportedCapability`.
    async fn notify_stamped(
        &self,
        _ctx: &CallerContext,
        _target_agent: &str,
        _title: &str,
        _payload: &str,
        _priority: Option<i32>,
        _tier: Option<&Tier>,
        _why_trace: Option<&str>,
        _system_metadata: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "NOTIFY_STAMPED".to_string(),
        })
    }

    /// #8487 — [`Self::notify`] with the optional sender idempotency
    /// key. `idempotency_key` is the already-validated (trimmed) key; the
    /// sender is `ctx.agent_id`, never a request field. With `None` this is
    /// exactly `notify`. With a key the probe, the inbox insert and the
    /// `notify_dedup` insert share one transaction: a retry with the same
    /// content returns the original id with `dedup_hit: true` and writes
    /// nothing; the same key with different content is
    /// [`StoreError::Conflict`] carrying the original id; any probe or insert
    /// error is a typed store error with nothing written and the quota
    /// refunded (fail closed).
    ///
    /// Default delegates to `notify` for `None` and returns
    /// `UnsupportedCapability` for a key (an adapter that cannot dedup must
    /// not pretend to).
    #[allow(clippy::too_many_arguments)]
    async fn notify_outcome(
        &self,
        ctx: &CallerContext,
        target_agent: &str,
        title: &str,
        payload: &str,
        priority: Option<i32>,
        tier: Option<&Tier>,
        why_trace: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<NotifyOutcome> {
        if idempotency_key.is_some() {
            return Err(StoreError::UnsupportedCapability {
                capability: "NOTIFY_IDEMPOTENCY_KEY".to_string(),
            });
        }
        let id = self
            .notify(ctx, target_agent, title, payload, priority, tier, why_trace)
            .await?;
        Ok(NotifyOutcome {
            id,
            dedup_hit: false,
        })
    }

    /// v0.7.0 ARCH-2 FX-C2-batch5 — list archived memories. Closes the
    /// archive-list reach currently going through the
    /// `list_archived_via_store` downcast hatch (`archive.rs:85`); the
    /// SAL trait method makes the read backend-blind.
    ///
    /// Returns up to `limit` archived rows skipping `offset`, ordered
    /// descending by `archived_at` (newest first). `namespace`, when
    /// set, restricts the projection to a single tenant. The wire
    /// shape mirrors `db::list_archived` on the SQLite path and
    /// `PostgresStore::list_archived` on the Postgres path — a
    /// JSON-shaped row per archived memory carrying every column on the
    /// `archived_memories` table, including the v49 14-column expansion
    /// for round-trip restore parity.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` for storage errors. Returns `InvalidInput`
    /// when the adapter's `limit` clamp rejects the supplied value.
    async fn list_archived(
        &self,
        _namespace: Option<&str>,
        _limit: usize,
        _offset: usize,
    ) -> StoreResult<Vec<serde_json::Value>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_ARCHIVED".to_string(),
        })
    }

    /// #9946 — Paged full-row read of `archived_memories` for cross-backend
    /// migration.
    ///
    /// Returns up to `limit` rows skipping `offset`, ordered deterministically
    /// by `(archived_at ASC, id ASC)` so OFFSET paging over a static source is
    /// skip- and duplicate-free (unlike display-only [`Self::list_archived`],
    /// which returns clamped JSON and omits durable columns). When `namespace`
    /// is `Some(ns)`, only rows whose `namespace = ns` are returned.
    ///
    /// Both `SqliteStore` and `PostgresStore` implement this method; neither
    /// production adapter may leave the default `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` or `IntegrityFailed` on storage / decryption errors.
    async fn export_archived_page(
        &self,
        _namespace: Option<&str>,
        _limit: usize,
        _offset: usize,
    ) -> StoreResult<Vec<crate::ArchivedMemoryRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT_ARCHIVED_PAGE".to_string(),
        })
    }

    /// #9946 — Idempotent full-row write of `archived_memories` rows for
    /// cross-backend migration.
    ///
    /// Inserts each row verbatim into `archived_memories` (never into live
    /// `memories`) using primary-key conflict-ignore (`ON CONFLICT (id) DO
    /// NOTHING`) so re-runs are idempotent: an existing id is counted in
    /// `skipped` and is never overwritten or duplicated. On `Ok`,
    /// `written + skipped == rows.len()`.
    ///
    /// Both `SqliteStore` and `PostgresStore` implement this method; neither
    /// production adapter may leave the default `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput`, `IntegrityFailed`, or `Backend` on validation,
    /// encryption-seal, or storage failure.
    async fn import_archived(
        &self,
        _rows: &[crate::ArchivedMemoryRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "IMPORT_ARCHIVED".to_string(),
        })
    }

    /// `#10392` / `#10639` — Paged full-row read of `archived_memory_links`
    /// ordered deterministically by `(archived_at ASC, source_id ASC,
    /// target_id ASC, relation ASC)`.
    ///
    /// # Errors
    /// Returns `Backend` or `UnsupportedCapability` on failure.
    async fn export_archived_links_page(
        &self,
        _namespace: Option<&str>,
        _limit: usize,
        _offset: usize,
    ) -> StoreResult<Vec<crate::ArchivedMemoryLinkRow>> {
        Err(StoreError::UnsupportedCapability {
            capability: "EXPORT_ARCHIVED_LINKS_PAGE".to_string(),
        })
    }

    /// `#10392` / `#10639` — Idempotent full-row write of `archived_memory_links`
    /// rows using `ON CONFLICT (source_id, target_id, relation) DO NOTHING`.
    ///
    /// # Errors
    /// Returns `InvalidInput`, `Stopped`, or `Backend` on failure.
    async fn import_archived_links(
        &self,
        _rows: &[crate::ArchivedMemoryLinkRow],
    ) -> StoreResult<ArchiveImportOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "IMPORT_ARCHIVED_LINKS".to_string(),
        })
    }

    async fn archive_stats(&self) -> StoreResult<serde_json::Value> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVE_STATS".to_string(),
        })
    }
}

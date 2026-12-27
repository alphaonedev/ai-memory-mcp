// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation pull, inbound merge, and remote apply surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use super::coordination::MemoryStoreCoordination;
use super::core::MemoryStoreCore;
use crate::models::{Memory, MemoryLink};
use crate::{CallerContext, RemoteSignalApply, StoreError, StoreResult};

#[async_trait::async_trait]
pub trait MemoryStoreFederation: MemoryStoreCore + MemoryStoreCoordination {
    // ==================================================================
    // v0.7.0 Wave-3 Continuation 2 — federation surface (Phase 8).
    //
    // The two methods below underpin the peer-to-peer sync transport.
    // `list_memories_updated_since` powers `GET /api/v1/sync/since`
    // (peer catchup pulls); `apply_remote_memory` powers each row of
    // `POST /api/v1/sync/push` (peer fanout pushes).
    //
    // Both adapters implement. Federation between two postgres-backed
    // daemons and heterogeneous federation (sqlite ↔ postgres) ride
    // exclusively through these trait methods so the wire shape is
    // backend-blind.
    // ==================================================================

    /// List memories whose `updated_at` is strictly greater than the
    /// supplied RFC-3339 timestamp, ordered ascending by `updated_at`.
    ///
    /// `since == None` returns the oldest `limit` memories (initial-sync
    /// posture). Implementations MUST cap their result at the supplied
    /// `limit` value AND apply a sane upper bound (10_000) to prevent
    /// a misbehaving caller from page-pulling the entire database in
    /// one shot.
    ///
    /// Default implementation: `UnsupportedCapability` so adapters that
    /// don't yet wire federation degrade gracefully rather than
    /// silently returning an empty list.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when `since` does not parse as RFC-3339.
    /// Returns `Backend` when the underlying store reports an error.
    async fn list_memories_updated_since(
        &self,
        _since: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_LIST_SINCE".to_string(),
        })
    }

    /// v1.0.0 #2718 / CB-14 / F7 — the tie-group-safe sibling of
    /// [`Self::list_memories_updated_since`]. Returns the projected rows
    /// PLUS the RAW pre-drop SQL row count (rows the `LIMIT` returned
    /// before any undecryptable row was dropped during mapping).
    ///
    /// The `/sync/since` `next_since_watermark` truncation guard MUST key
    /// off this raw count, not the post-drop `Vec` length — otherwise one
    /// undecryptable row in a full page reads as a short (untruncated)
    /// page and the pull watermark advances over a straddling tie group,
    /// silently dropping the rows that share the boundary timestamp
    /// beyond the `LIMIT`.
    ///
    /// Default implementation delegates to
    /// [`Self::list_memories_updated_since`] and reports `rows.len()` as
    /// the count. Any adapter that DROPS rows during mapping (both the
    /// sqlite and postgres adapters skip undecryptable rows, #2383) MUST
    /// override this to report the true pre-drop count.
    ///
    /// # Errors
    ///
    /// Mirrors [`Self::list_memories_updated_since`].
    async fn list_memories_updated_since_counted(
        &self,
        since: Option<&str>,
        limit: usize,
    ) -> StoreResult<(Vec<Memory>, usize)> {
        let rows = self.list_memories_updated_since(since, limit).await?;
        let n = rows.len();
        Ok((rows, n))
    }

    /// v1.0.0 #9082 - one page of the serving-assigned change-sequence walk
    /// (`sync_seq > after_seq`, ascending, at most `limit` rows). The page's
    /// `next_seq` is the highest sequence EXAMINED before the visibility and
    /// decrypt filters (an empty page echoes the effective `after_seq`, never
    /// the counter head); a request above the head walks from 0. The caller
    /// applies the namespace and scope filters AFTER reading `next_seq`.
    ///
    /// Default implementation: `UnsupportedCapability`, so an adapter
    /// without the column never answers a seq request with a since page.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for a negative `after_seq` and `Backend` when
    /// the store reports an error.
    async fn list_memories_after_seq(
        &self,
        _after_seq: i64,
        _limit: usize,
    ) -> StoreResult<crate::sal_sync_seq::SeqPage> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_LIST_AFTER_SEQ".to_string(),
        })
    }

    /// Apply a remote-origin memory through an idempotent
    /// "insert-if-newer" path. Returns the resolved memory id (the
    /// adapter's row id, which may differ from the supplied `memory.id`
    /// when an upsert collapses onto an existing row by `(title,
    /// namespace)`).
    ///
    /// Semantics MUST mirror the sqlite `db::insert_if_newer` contract:
    /// 1. If no existing row matches, INSERT verbatim.
    /// 2. If an existing row matches by id AND its `updated_at` is
    ///    older than the incoming memory's `updated_at`, UPDATE.
    /// 3. If an existing row matches by id AND its `updated_at` is
    ///    newer-or-equal, NOOP (return the existing id).
    /// 4. Tier never downgrades — incoming `mid` does not overwrite
    ///    existing `long`.
    /// 5. `metadata.agent_id` is preserved across upsert.
    ///
    /// Default implementation: `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when `memory` fails validation. Returns
    /// `Backend` for storage errors.
    async fn apply_remote_memory(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_APPLY_REMOTE".to_string(),
        })
    }

    /// #9147 C5 — [`apply_remote_memory`](Self::apply_remote_memory)
    /// answering the typed [`crate::storage::InboundMergeOutcome`]: `Applied`
    /// with the resolved id, or `Dropped` with the receiver merge barrier
    /// (`Tombstoned` / `Archived` / `Held`) that refused the write (nothing
    /// written). A counting caller (the federation receive tally, catch-up)
    /// must use this, never count `apply_remote_memory`'s bare id as applied.
    ///
    /// Default implementation: `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Everything [`apply_remote_memory`](Self::apply_remote_memory)
    /// returns.
    async fn apply_remote_memory_outcome(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
    ) -> StoreResult<crate::sal_types::InboundMergeOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_APPLY_REMOTE".to_string(),
        })
    }

    /// v0.8.0 Pillar-3 (#1709 / #224) — federation conflict-path entry
    /// that field-merges a divergent same-`id` inbound row via the
    /// CRDT-lite [`crate::models::merge_memory`] reconciler instead of the
    /// coarse scalar last-write-wins clobber [`apply_remote_memory`] /
    /// `insert_if_newer` apply.
    ///
    /// Atomic read-merge-write. Returns the resolved row id.
    ///
    /// Semantics:
    /// 1. If a row already exists BY `inbound.id`, persist
    ///    `merge_memory(&existing, inbound)` — the SAME pure #224 Rust
    ///    reconciler on every adapter, so there is no per-backend merge
    ///    drift (only the read/write SQL differs).
    /// 2. Otherwise fall through to the unchanged insert-if-newer path
    ///    (fresh INSERT + `(title, namespace)` dedup-upsert LWW).
    ///
    /// The #224 invariants — `agent_id` immutable (local wins), governance
    /// owner-only (local kept), metadata deep-merge — are preserved
    /// automatically by `merge_memory`.
    ///
    /// Default implementation: `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` when `inbound` fails validation. Returns
    /// `Backend` for storage errors.
    /// #2863 — `receiver_verified` is THIS node's own attestation verdict for
    /// `inbound` (`row_is_agent_attested` of the row AFTER the receive path's
    /// `apply_inbound_write_attestation`, never a peer self-assertion). When set,
    /// the merge-over-existing path re-asserts `agent_attested` on the persisted
    /// row iff its full `SignableWrite` surface + `write_signature` is
    /// byte-identical to `inbound` — so the CRDT `sanitize` (which neutralizes an
    /// UNTRUSTED level for the LWW tiebreak) cannot demote a level this node
    /// independently verified. Non-receive callers pass `false` (legacy merge).
    ///
    /// **UNCHECKED (#4023).** This method does NOT re-authorize the pushing
    /// peer's namespace scope against the row it locks. It exists for tests
    /// and for the adapters' own delegation ONLY; every production federation
    /// caller must use [`merge_inbound_authorized`](Self::merge_inbound_authorized).
    /// Pinned by `tests/merge_inbound_unchecked_ceiling_4023.rs` (5-agent vote
    /// (4d3ea1c5), memory 179cf088).
    #[doc(hidden)]
    async fn merge_inbound(
        &self,
        _ctx: &CallerContext,
        _inbound: &Memory,
        _receiver_verified: bool,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_MERGE_INBOUND".to_string(),
        })
    }

    /// #4023 — [`merge_inbound`](Self::merge_inbound) with the
    /// federation peer-scope verdict re-evaluated against the STORED namespace
    /// of the colliding row, read under the SAME lock the merge writes under.
    ///
    /// The receive funnel's scope gate reads a colliding row's namespace on a
    /// pre-read; `merge_memory` LWWs `namespace`, so a row moved by a broader
    /// writer between that read and the merge would otherwise take the narrow
    /// peer's write. `authorize_stored` is called with the locked row's
    /// namespace; `false` refuses the merge with `PermissionDenied` and writes
    /// nothing. The no-row fall-through is not re-checked (its upsert targets
    /// the already-authorized claimed namespace; a concurrently inserted
    /// same-`id` row fails it on the primary key instead of being clobbered).
    ///
    /// Default: `UnsupportedCapability` — an adapter that cannot re-check
    /// FAILS CLOSED rather than silently merging unchecked.
    ///
    /// #9147 C5 — answers the typed [`crate::storage::InboundMergeOutcome`]:
    /// a receiver merge-barrier drop is `Dropped`, never counted as applied.
    ///
    /// # Errors
    ///
    /// Everything [`merge_inbound`](Self::merge_inbound) returns, plus a
    /// refusal when the locked row's namespace is not authorized
    /// (`PermissionDenied { action: FEDERATION_MERGE_INBOUND }` on BOTH
    /// backends, detail built by [`crate::storage::inbound_stored_namespace_refused`]).
    async fn merge_inbound_authorized(
        &self,
        _ctx: &CallerContext,
        _inbound: &Memory,
        _receiver_verified: bool,
        _authorize_stored: crate::sal_types::StoredNamespaceAuthorizer<'_>,
    ) -> StoreResult<crate::sal_types::InboundMergeOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "FEDERATION_MERGE_INBOUND_AUTHORIZED".to_string(),
        })
    }

    /// Apply a remote-origin link via the same idempotent posture as
    /// [`Self::apply_remote_memory`]. The unique
    /// `(source_id, target_id, relation)` index makes duplicate
    /// federation pushes a no-op.
    ///
    /// `attest_level` is the resolved attestation level the receiver
    /// computed (see `handlers::sync_push` H3 verify path) — adapters
    /// stamp this into the row so subsequent reads carry the
    /// peer-attested / unsigned distinction.
    ///
    /// Default implementation: forward to [`MemoryStoreCore::link`] which
    /// always lands the row as `unsigned`. Postgres + SQLite override
    /// to honor `attest_level`.
    async fn apply_remote_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        attest_level: &str,
    ) -> StoreResult<()> {
        let _ = attest_level;
        self.link(ctx, link).await
    }

    /// #2488 / #2491 — resolve a live row's `namespace` by id, and NOTHING else.
    ///
    /// The federation receive-side namespace-scope gates need exactly one TEXT
    /// column per id to reach a verdict. Routing that through
    /// [`get`](MemoryStoreCore::get) is wrong on two counts, both of which shipped
    /// as live defects:
    ///
    /// 1. **Cost.** `PostgresStore::get` is `SELECT * FROM memories WHERE id =
    ///    $1`, which ships the `embedding vector(N)` (~12 KB at 3072-d), the
    ///    stored generated `tsv`, the full `content`, and the
    ///    `encrypted_envelope` across the wire to learn one string — once per
    ///    pushed id, up to `max_page_size` ids per request, un-pipelined. A
    ///    refused deletion leaves the row in place, so the same fattest rows
    ///    can be re-probed indefinitely.
    /// 2. **The decrypt trap (the load-bearing one).** Both adapters' full-row
    ///    mappers run under `DecryptFailurePolicy::FailClosed`, so a row whose
    ///    `encrypted_envelope` will not open on THIS node returns `Err` — and a
    ///    fail-closed authorization gate turns that into "this row can never be
    ///    federated-deleted", permanently, with no operator escape hatch
    ///    (`AI_MEMORY_STRICT_DECRYPT_READS` only hardens, never relaxes). A row
    ///    whose content this node cannot read is precisely the row an operator
    ///    most urgently wants gone. A scalar `SELECT namespace` cannot fail for
    ///    that reason at all, which is what stops an authz gate from doubling as
    ///    an erasure-denial gate. See also
    ///    `crate::storage::namespace_by_id`, which documents the same hazard for
    ///    the sqlite free-function twin.
    ///
    /// `Ok(None)` means PROVABLY no live row with that id. `Err` means
    /// UNRESOLVABLE — a caller on a security gate MUST fail closed on `Err` and
    /// must never collapse it into "no row".
    ///
    /// The probe must observe the TRUE stored state, so implementations do not
    /// apply the #910 visibility filter (which folds a denial into `NotFound`
    /// and would fail the gate OPEN on exactly the `scope=private` rows it
    /// protects); pass an admin/bypass `ctx`.
    ///
    /// Default implementation composes [`get`](MemoryStoreCore::get) so third-party
    /// `MemoryStore` impls keep compiling; both shipped adapters override it with
    /// a single-column projection.
    ///
    /// # Errors
    ///
    /// Returns `Backend` for storage errors. Does NOT return `NotFound` — a
    /// missing row is `Ok(None)`.
    async fn namespace_by_id(&self, ctx: &CallerContext, id: &str) -> StoreResult<Option<String>> {
        match self.get(ctx, id).await {
            Ok(row) => Ok(Some(row.namespace)),
            Err(StoreError::NotFound { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Hard-delete a memory by id, returning `true` when a row was
    /// removed and `false` when no row matched (already-deleted /
    /// never-existed). Default implementation lifts the trait `delete`
    /// surface — which returns `NotFound` on miss — into a boolean for
    /// federation's no-op-on-missing-row contract.
    ///
    /// ## Why both shipped adapters DISCARD `ctx` (#2488 — do not "fix" this)
    ///
    /// `SqliteStore` and `PostgresStore` both bind `_ctx` and apply the deletion
    /// without a per-row ownership check. That is a deliberate, load-bearing
    /// design choice for a REPLICATION lane, not an oversight:
    ///
    /// - `ctx` here carries the PUSHING NODE's `sender_agent_id`, not the
    ///   erased row's author. Enforcing `existing_owner == effective_principal`
    ///   would refuse every multi-hop relay of a third-party author's deletion
    ///   and every deletion of a row authored by another agent on the mesh —
    ///   silent permanent divergence returned as HTTP 200, i.e. #2491
    ///   re-created deliberately.
    /// - A row present with NO `agent_id` stamp (legacy / migrated) would become
    ///   permanently un-deletable by federation.
    /// - sqlite's arm has never had an owner gate, so adding one on postgres
    ///   only would manufacture a fresh cross-backend divergence.
    ///
    /// The control on the `deletions[]` funnel is NAMESPACE SCOPE, enforced
    /// reject-before-apply in both receive funnels via
    /// [`crate::federation::receive_auth::inbound_by_id_namespace_authorized`]
    /// (#1934 / #2447 / #2488), not per-row ownership. Refuted by the Fable 5
    /// 1×7 vote (`4d3ea1c5`).
    ///
    /// ## Scope of that statement — do NOT read it as "this method is confined"
    ///
    /// It describes the `deletions[]` subcollection ONLY. `apply_remote_deletion`
    /// is one of several receive-side funnels that can reach a hard `delete`, and
    /// the others are NOT namespace-gated: `pending_decisions[]` reaches
    /// `crate::storage::delete` on an attacker-chosen `memory_id` with no
    /// namespace check (`pending_author_authorized` inspects `requested_by` and
    /// the payload's `metadata.agent_id`, never `pa.namespace`, and never
    /// resolves `pa.memory_id`), and `namespace_meta[]` has no scope gate at all
    /// — which lets a peer rebind a foreign namespace's governance standard to an
    /// approver it controls and then self-approve. Both are tracked as **#2478**
    /// and **#2479**, both are sqlite-reachable under DEFAULT config, and neither
    /// increments the `deleted` counter, so such a delete is invisible in the
    /// 200 response, the refusal WARN, and the DLQ cause set.
    ///
    /// And a THIRD hole (**#2503**) runs straight THROUGH the confined funnel, so
    /// even "this funnel is confined" is too strong a reading:
    /// [`crate::storage::delete`] unconditionally executes
    /// `DELETE FROM namespace_meta WHERE standard_id = ?1` with NO namespace
    /// predicate (the #1642 dangling-pointer fix), and `set_namespace_standard`
    /// permits cross-namespace binding — so an in-scope deletion this gate
    /// CORRECTLY allows can strip the governance policy of a namespace the peer
    /// is denied, and via a global `*` standard the whole namespace tree at once,
    /// with `resolve_governance_policy` then failing OPEN while the envelope
    /// reports `deleted: 1, namespace_meta_cleared: 0`.
    ///
    /// Stated precisely: **namespace scope is the control on WHICH ROW this
    /// funnel erases; it is NOT the control on WHAT THAT ERASURE DESTROYS**, and
    /// it is not yet the control on the destructive capability as a whole. All
    /// three holes are pre-existing and none is introduced by #2488/#2497 — they
    /// are named here so this doc cannot be read as certifying more than the
    /// row-selection gate it describes.
    async fn apply_remote_deletion(&self, ctx: &CallerContext, id: &str) -> StoreResult<bool> {
        match self.delete(ctx, id).await {
            Ok(()) => Ok(true),
            Err(StoreError::NotFound { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// v1.0.0 #3075 — resolve an ARCHIVED row's namespace by id, for the
    /// federation `restores[]` namespace-scope gate (#2447).
    ///
    /// The sibling of [`namespace_by_id`](Self::namespace_by_id), reading
    /// the ARCHIVE table instead of the live one, because at the moment a
    /// `restores[]` entry is authorized the row lives in `archived_memories` —
    /// that is the whole point of the lane. Same fail-closed contract as its
    /// live twin, and it matters for the same reason: `Ok(None)` MUST mean
    /// "provably no archived row" (the caller may then treat the entry as a
    /// no-op), and `Err(_)` means UNRESOLVABLE, on which every caller MUST fail
    /// closed rather than treat the row as absent — an unresolvable probe is
    /// exactly the input a stored-vs-claimed relocate bypass needs.
    ///
    /// A SCALAR projection, never a full-row read, for the #2488 reasons the
    /// live twin documents: the full-row archive mapper is pinned to a
    /// fail-closed at-rest decrypt, so a gate built on it would make a row with
    /// an unopenable envelope permanently un-restorable by federation with no
    /// operator escape hatch.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a storage error; adapters MUST NOT fold a read
    /// fault into `Ok(None)`.
    async fn archived_namespace_by_id(
        &self,
        _ctx: &CallerContext,
        _id: &str,
    ) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "ARCHIVED_NAMESPACE_BY_ID".to_string(),
        })
    }

    /// v1.0.0 #3075 — apply a remote-origin ARCHIVE (`/sync/push` `archives[]`).
    ///
    /// The federated soft-move of a live row into `archived_memories`, stamped
    /// with [`field_names::ARCHIVE_REASON_SYNC_PUSH`](crate::models::field_names::ARCHIVE_REASON_SYNC_PUSH).
    /// Returns `true` when a live row was actually moved, `false` when there
    /// was nothing to archive (the peer already archived it, or never sent the
    /// original write) — the sqlite receive loop's long-standing no-op posture,
    /// which the caller reports as `noop` rather than `skipped`.
    ///
    /// ## Why this is not `archive_by_ids`
    ///
    /// `archive_by_ids` is the CALLER-OWNS verb (#3193): a tenant may not
    /// archive another tenant's row. The federated lane has a different
    /// authorization model entirely — the peer-scope gate
    /// (`receive_auth::inbound_by_id_namespace_authorized` on the row's STORED
    /// namespace, #2447) plus the enrolled-peer envelope — and the sqlite
    /// receive loop has always applied it through the owner-BLIND
    /// `db::archive_memory`. A separate method keeps the two contracts from
    /// being conflated at a call site, and keeps the caller-owns contract of
    /// `archive_by_ids` intact for the tenant surfaces that depend on it.
    ///
    /// Adapters MUST NOT apply an owner/tenant predicate here, and MUST NOT
    /// relax any OTHER gate the local archive funnel enforces (link snapshot,
    /// governance pre-write, record-stop).
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a storage error; the caller counts an error as
    /// `skipped` (an honest per-item non-ack), never as applied.
    async fn apply_remote_archive(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_ARCHIVE".to_string(),
        })
    }

    /// v1.0.0 #3075 — apply a remote-origin RESTORE (`/sync/push` `restores[]`).
    ///
    /// The inverse of [`apply_remote_archive`](Self::apply_remote_archive):
    /// move the row from `archived_memories` back into `memories`. Returns
    /// `true` when a row was restored, `false` for the no-op cases (no archived
    /// row, or the id is FORGET-TOMBSTONED).
    ///
    /// ## The #1848 / G30 tombstone gate lives HERE, and only here
    ///
    /// `restores[]` is the AUTOMATIC, peer-triggered resurrection vector: a peer
    /// must not be able to undo a local forget by pushing a restore of a
    /// tombstoned id. So this method MUST check `forget_tombstones` before
    /// restoring and report a tombstoned id as `Ok(false)` (a no-op, matching
    /// the lane's posture for a missing row).
    ///
    /// It is deliberately NOT checked by
    /// `archive_restore`: that is the OPERATOR
    /// un-forget path, an authorized restore per the #1771 recoverable-delete
    /// contract, and gating it would break a documented operator capability.
    /// The postgres `archive_restore` carried a comment justifying its missing
    /// tombstone gate by the premise that "federation `/sync/push` restores[]
    /// are sqlite-only" — #3075 retires that premise, which is why the gate
    /// lands on this method rather than on that one.
    ///
    /// Adapters MUST NOT apply an owner/tenant predicate here (see
    /// `apply_remote_archive` for why), and MUST keep every other gate the
    /// local restore funnel enforces (the already-live collision refusal,
    /// governance pre-write, cid re-mint, link re-insertion, record-stop).
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` when the id already exists in live `memories` (the
    /// caller counts it `skipped`, matching the sqlite receive loop), or
    /// `Backend` on a storage error.
    async fn apply_remote_restore(&self, _ctx: &CallerContext, _id: &str) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_RESTORE".to_string(),
        })
    }

    /// #4447 — [`apply_remote_deletion`](Self::apply_remote_deletion) with
    /// the federation peer-scope verdict re-evaluated against the STORED
    /// namespace of the row it deletes, read under the SAME lock the delete
    /// writes under (`FOR UPDATE` on postgres, the write transaction on
    /// sqlite). The sibling of [`merge_inbound_authorized`](Self::merge_inbound_authorized)
    /// for the `deletions[]` lane: the funnel's scope gate reads the namespace on
    /// an earlier probe, and a broader writer can move the row out of the peer's
    /// scope before the write. `authorize_stored(id, stored_namespace)` returning
    /// `false` refuses with `PermissionDenied { action: FEDERATION_APPLY_DELETION }`
    /// and writes nothing. A row absent under the lock is not re-checked (nothing
    /// is deleted; the funnel already reports the no-op).
    ///
    /// Default: `UnsupportedCapability` — an adapter that cannot re-check FAILS
    /// CLOSED rather than silently deleting unchecked.
    ///
    /// # Errors
    ///
    /// Everything `apply_remote_deletion` returns, plus the refusal above.
    async fn apply_remote_deletion_authorized(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _authorize_stored: crate::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_DELETION_AUTHORIZED".to_string(),
        })
    }

    /// #4447 — the `archives[]` twin of
    /// [`apply_remote_deletion_authorized`](Self::apply_remote_deletion_authorized):
    /// the live row's stored namespace is re-authorized inside the archive
    /// transaction. Refusal is `PermissionDenied { action: FEDERATION_APPLY_ARCHIVE }`.
    /// Default: `UnsupportedCapability` (fails closed).
    ///
    /// # Errors
    ///
    /// Everything `apply_remote_archive` returns, plus the refusal above.
    async fn apply_remote_archive_authorized(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _authorize_stored: crate::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_ARCHIVE_AUTHORIZED".to_string(),
        })
    }

    /// #4447 — the `restores[]` twin: the ARCHIVED row's stored namespace is
    /// re-authorized inside the restore transaction. The #1848 / G30
    /// forget-tombstone gate of [`apply_remote_restore`](Self::apply_remote_restore)
    /// still runs first. Refusal is
    /// `PermissionDenied { action: FEDERATION_APPLY_RESTORE }`. Default:
    /// `UnsupportedCapability` (fails closed).
    ///
    /// # Errors
    ///
    /// Everything `apply_remote_restore` returns, plus the refusal above.
    async fn apply_remote_restore_authorized(
        &self,
        _ctx: &CallerContext,
        _id: &str,
        _authorize_stored: crate::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_RESTORE_AUTHORIZED".to_string(),
        })
    }

    /// #4447 — the `links[]` twin: BOTH endpoints' stored namespaces are
    /// re-authorized (each through `authorize_stored(endpoint_id, namespace)`)
    /// under the link transaction's lock. Refusal is
    /// `PermissionDenied { action: FEDERATION_APPLY_LINK }`. Default:
    /// `UnsupportedCapability` (fails closed).
    ///
    /// # Errors
    ///
    /// Everything `apply_remote_link` returns, plus the refusal above.
    async fn apply_remote_link_authorized(
        &self,
        _ctx: &CallerContext,
        _link: &MemoryLink,
        _attest_level: &str,
        _authorize_stored: crate::sal_types::ByIdNamespaceAuthorizer<'_>,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_LINK_AUTHORIZED".to_string(),
        })
    }

    /// v1.0.0 #3075 — apply a remote-origin PENDING-action row (`/sync/push`
    /// `pendings[]`).
    ///
    /// The federated governance-queue injection lane: upsert the originator's
    /// canonical row so replays and races converge on it. `pa.status` is
    /// ALWAYS `"pending"` by the time an adapter sees it — the funnel refuses a
    /// wire row claiming a terminal status (#2529), because decisions converge
    /// through `pending_decisions[]` and a pre-decided injection would skip the
    /// decision path entirely.
    ///
    /// ## Why this is not a generic "upsert pending" verb
    ///
    /// There is deliberately no caller-facing pending-upsert on this trait: a
    /// pending row is an AUTHORITY REQUEST whose approval reaches
    /// `execute_pending_action` — an
    /// arbitrary-namespace `insert` / `delete` / `promote` / `reflect`. The only
    /// sanctioned producers are the governance gate
    /// (`enforce_governance_action`)
    /// and THIS federated lane, which the funnel guards with the #1920
    /// authorship gate, the #2529 status refusals and the #2478 effect-namespace
    /// scope gate before calling it.
    ///
    /// Adapters MUST upsert on the primary key (idempotent on replay) and MUST
    /// NOT apply an owner/tenant predicate — the peer-scope gate is the
    /// authorization on this lane, exactly as on the sqlite receiver, whose
    /// inline loop calls the owner-blind `db::upsert_pending_action`.
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a storage error; the caller counts an error as
    /// `skipped` (an honest per-item non-ack), and the batch survives.
    async fn apply_remote_pending_action(
        &self,
        _ctx: &CallerContext,
        _pa: &crate::models::PendingAction,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_PENDING_ACTION".to_string(),
        })
    }

    /// v1.0.0 #3075 / FED-RQ-01 (#1936) — apply a remote-origin resolved
    /// commit-checkpoint RESOLUTION (`/sync/push` `checkpoints[]`).
    ///
    /// The receive-side CRDT apply under the substrate's
    /// **first-resolution-wins** rule. `incoming` MUST already be authorized by
    /// the caller: the funnel verifies the resolver's Ed25519 attestation
    /// against the resolver's locally-ENROLLED key via
    /// [`crate::federation::receive_auth::authorize_remote_checkpoint_resolution`]
    /// (`AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG`, #125) and runs the #2708
    /// namespace confinement BEFORE calling this method.
    ///
    /// ## Why this is not [`checkpoint_resolve`](MemoryStoreCoordination::checkpoint_resolve)
    ///
    /// `checkpoint_resolve` is the LOCAL resolve verb: it stamps a resolution
    /// this node authored and, given a keypair, SIGNS it. A receiver must never
    /// re-sign a peer's resolution (the v0.8.0 local-substrate rule) — the
    /// sender's `signature` / `resolver_pubkey` are persisted VERBATIM, which is
    /// what makes the #125 separation-of-duties freeze anchor verifiable
    /// downstream. Routing the federated apply through `checkpoint_resolve`
    /// would forge the receiver's own attestation onto another node's verdict.
    ///
    /// Adapters MUST, in this order:
    /// 1. refuse a substrate-RESERVED anchor via the shared backend-blind
    ///    [`crate::federation::receive_auth::inbound_checkpoint_kind_authorized`],
    ///    checked on BOTH the CLAIMED wire kind and the STORED by-id kind, with
    ///    the stored probe resolved UNCONDITIONALLY and failing CLOSED;
    /// 2. CAS the locally-PENDING row (`AND state = 'pending'`) so a concurrent
    ///    local resolve or second inbound resolution can never clobber a
    ///    committed one;
    /// 3. on a CAS miss, INSERT verbatim when no local row exists (treating a
    ///    lost INSERT race as the same first-resolution-wins disposition), else
    ///    classify against the local row via
    ///    [`crate::checkpoints::classify_against_local`].
    ///
    /// Default returns `UnsupportedCapability`.
    ///
    /// # Errors
    ///
    /// Returns `Backend` on a storage error; the caller counts an error as
    /// `skipped` (an honest per-item non-ack), and the batch survives.
    async fn apply_remote_checkpoint_resolution(
        &self,
        _ctx: &CallerContext,
        _incoming: &crate::models::Checkpoint,
    ) -> StoreResult<crate::sal_workflows::InboundResolutionOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_REMOTE_CHECKPOINT_RESOLUTION".to_string(),
        })
    }

    /// #1718 — apply a remote-origin signal via the accept-and-flag-unsigned
    /// posture (a signal is a *message*, not an authority grant — same as
    /// [`apply_remote_memory`](Self::apply_remote_memory) /
    /// [`apply_remote_link`](Self::apply_remote_link); the
    /// authority-granting action-transition sibling is fail-closed instead, see
    /// `crate::federation::receive_auth`). Default impl composes
    /// [`signal_get`](MemoryStoreCoordination::signal_get) + [`crate::signals::verify`] +
    /// [`signal_send`](MemoryStoreCoordination::signal_send) so both adapters get it with no
    /// per-backend SQL (mirrors [`apply_remote_deletion`](Self::apply_remote_deletion)).
    ///
    /// Idempotent on the signal UUID. The signal is persisted verbatim with its
    /// embedded signature / `sender_pubkey` (never re-signed).
    ///
    /// # Returns
    ///
    /// #4026 — [`RemoteSignalApply::Inserted`] (carrying `SelfSigned` when the
    /// embedded signature verifies, else `Unsigned`) when THIS call persisted
    /// the signal, or [`RemoteSignalApply::AlreadyPresent`] when the UUID was
    /// already stored and nothing was written. The federation receive funnel
    /// charges storage quota before this call and refunds on every outcome that
    /// is not `Inserted`, so the variants must describe what this call wrote.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when the signal carries a present-but-invalid signature
    /// (forged), or `Backend` on a storage error — including the primary-key
    /// conflict a CONCURRENT duplicate hits when it inserts the same UUID after
    /// the existence probe.
    ///
    /// **Invariant (#4026): `Err` means this call persisted nothing**, modulo
    /// one residual. Every error arm returns before the single `signal_send`
    /// insert, or IS that insert failing atomically, so a caller may refund a
    /// pre-charge on `Err` without risking an under-count. The residual is an
    /// AMBIGUOUS COMMIT on PostgreSQL: a connection that drops after the server
    /// committed but before the acknowledgement arrives returns `Err` with the
    /// row stored, and the refund then under-charges that author by one signal's
    /// bytes (no row is lost or corrupted; a peer cannot induce it). An adapter
    /// that overrides this method must keep the invariant.
    async fn apply_remote_signal(
        &self,
        ctx: &CallerContext,
        signal: &crate::models::Signal,
    ) -> StoreResult<RemoteSignalApply> {
        if self.signal_get(ctx, &signal.id).await?.is_some() {
            return Ok(RemoteSignalApply::AlreadyPresent);
        }
        let signed_ok =
            !signal.signature.is_empty() && crate::sal_workflows::verify_signal_embedded(signal);
        if !signal.signature.is_empty() && !signed_ok {
            return Err(StoreError::InvalidInput {
                detail: format!("signal {} has an invalid signature", signal.id),
            });
        }
        self.signal_send(ctx, signal, None).await?;
        Ok(RemoteSignalApply::Inserted(if signed_ok {
            crate::models::AttestLevel::SelfSigned
        } else {
            crate::models::AttestLevel::Unsigned
        }))
    }

    /// Acquire a per-`(entry_kind, entry_id)` serialization lock for fleet
    /// control-plane actuation (`#10830` `ARCH-05`). PostgreSQL holds a
    /// transaction-scoped `pg_advisory_xact_lock`; SQLite returns `Ok(None)`.
    async fn fleet_control_acquire_lock(
        &self,
        _entry_kind: &str,
        _entry_id: &str,
    ) -> StoreResult<Option<Box<dyn FleetControlLock>>> {
        Ok(None)
    }

    /// Check whether `(entry_kind, entry_id)` was already durably applied in
    /// `fleet_control_ledger` (`#10830` `ARCH-05`).
    async fn fleet_control_is_applied(
        &self,
        _entry_kind: &str,
        _entry_id: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_FLEET_CONTROL_LEDGER.to_string(),
        })
    }

    /// Durably record `(entry_kind, entry_id)` as applied in `fleet_control_ledger`.
    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if already recorded.
    async fn fleet_control_record_applied(
        &self,
        _entry_kind: &str,
        _entry_id: &str,
        _issued_at: &str,
        _root_namespace: Option<&str>,
        _envelope_json: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_FLEET_CONTROL_LEDGER.to_string(),
        })
    }

    /// Durably record an outbound control-plane envelope in `fleet_control_ledger`
    /// and prune entries older than `cutoff_rfc3339` or beyond `max_entries`.
    async fn fleet_control_record_outbound(
        &self,
        _entry_kind: &str,
        _entry_id: &str,
        _issued_at: &str,
        _root_namespace: Option<&str>,
        _envelope_json: &str,
        _cutoff_rfc3339: &str,
        _max_entries: usize,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_FLEET_CONTROL_LEDGER.to_string(),
        })
    }

    /// Return recent outbound `(envelope_json, root_namespace)` rows of
    /// `entry_kind` recorded at or after `cutoff_rfc3339` (and optionally
    /// strictly after `since`), capped at `max_entries`.
    async fn fleet_control_recent_outbound(
        &self,
        _entry_kind: &str,
        _since: Option<&str>,
        _cutoff_rfc3339: &str,
        _max_entries: usize,
    ) -> StoreResult<Vec<(String, Option<String>)>> {
        Err(StoreError::UnsupportedCapability {
            capability: CAP_FLEET_CONTROL_LEDGER.to_string(),
        })
    }
}

const CAP_FLEET_CONTROL_LEDGER: &str = "FLEET_CONTROL_LEDGER";

/// Opaque cancel-safe lock guard returned by
/// [`MemoryStoreFederation::fleet_control_acquire_lock`].
#[async_trait::async_trait]
pub trait FleetControlLock: Send {
    /// Explicitly release the lock (dropping the guard also releases it safely).
    async fn release(self: Box<Self>);
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `SqliteStore` crud domain implementation.

use crate::db;
use crate::models::Memory;
use crate::store::{
    CallerContext, Capabilities, CaptureTurnResult, CaptureTurnWrite, Filter, StoreError,
    StoreResult, UpdatePatch, VerifyReport,
};

use super::errors::{
    box_err, idempotent_write_err, memory_signature_verdict, slot_conflict_or_backend,
    write_funnel_err,
};
use super::owner_gate::{assert_caller_owns_for_mutation, record_batch_quota};
use super::{SqliteStore, owner_gate_test_hook};

impl SqliteStore {
    pub(super) async fn write_durability_impl(
        &self,
    ) -> StoreResult<crate::write_receipt::WriteDurability> {
        self.with_read(move |conn| {
            crate::storage::connection::synchronous::sqlite_write_durability(conn).map_err(box_err)
        })
        .await
    }

    pub(super) fn capabilities_impl(&self) -> Capabilities {
        // #1670 — the two transaction-related bits mean DIFFERENT things;
        // sqlite honestly holds one but not the other:
        //
        // * ATOMIC_MULTI_WRITE ("atomic multi-row writes ... under one
        //   transaction") IS advertised: every multi-write op on this
        //   adapter runs as a single `BEGIN IMMEDIATE … COMMIT` atom with
        //   ROLLBACK on any mid-failure — `reflect` (src/storage/reflect.rs),
        //   `consolidate` + the bulk-insert / archive+insert paths
        //   (src/storage/mod.rs). A partial multi-row write can never
        //   commit, so the property the bit names genuinely holds.
        // * TRANSACTIONS ("adapter supports `begin_transaction` for
        //   multi-op atomicity") is WITHHELD: the SAL adapter exposes no
        //   caller-facing `begin_transaction()` handle (the trait default
        //   returns `UnsupportedCapability`), so a caller cannot compose
        //   its OWN multi-op atomic unit. Re-add this bit only once a real
        //   transaction handle is wired through the mutex-guarded
        //   `rusqlite::Connection`.
        //
        // Capability bits must match runtime behaviour (#302 item 6 /
        // #1052 wire-honesty); conflating these two was the bug #1670 fixed.
        Capabilities::FULLTEXT
            | Capabilities::DURABLE
            | Capabilities::STRONG_CONSISTENCY
            | Capabilities::ATOMIC_MULTI_WRITE
    }

    // #9057 — expose the concrete adapter so the consolidate finalize can
    // reach the unfiltered `SqliteStore::get_any` (the PostgresStore
    // precedent, #2587).
    pub(super) fn as_any_impl(&self) -> &dyn std::any::Any {
        self
    }

    /// v0.7.0.1 S75 — read `MAX(version)` from the live SQLite
    /// `schema_version` table so `/api/v1/capabilities.db_schema_version`
    /// reflects the actual applied migration ladder rather than a
    /// hard-coded constant. Returns `0` when the table is empty (a
    /// fresh DB that didn't run migrations yet) so the daemon never
    /// 503s the capabilities endpoint on a cold-start race.
    ///
    /// #3182 — PROPAGATE a substrate fault. This used to end in
    /// `.unwrap_or(0)`, so a MISSING or unreadable `schema_version` table
    /// reported the SAME `0` a genuinely fresh database reports. That is the
    /// most dangerous benign answer in the codebase: `0` is a
    /// MIGRATION-LADDER INPUT, so a populated-but-damaged DB could be
    /// presented as fresh and have the ladder replayed from the beginning over
    /// live rows. The empty-table case still yields `0` WITHOUT an error —
    /// `SELECT_SCHEMA_VERSION_SQL` is `COALESCE(MAX(version), 0)`, so it
    /// returns a non-NULL `0` row on an empty table — which is exactly the
    /// cold-start race the doc above describes, and exactly what the postgres
    /// twin does (`v.unwrap_or(0)` on a NULL aggregate, `?` on the query).
    pub(super) async fn schema_version_impl(&self) -> StoreResult<i64> {
        self.with_read(move |conn| {
            let v: i64 = conn
                .query_row(
                    crate::storage::migrations::SELECT_SCHEMA_VERSION_SQL,
                    [],
                    |row| row.get(0),
                )
                .map_err(box_err)?;
            Ok(v)
        })
        .await
    }

    /// #1955 R45 — engage/release the record-stop: append the signed
    /// attestation to the chain + flip the per-DB cache.
    pub(super) async fn record_stop_impl(
        &self,
        _ctx: &CallerContext,
        engage: bool,
        issued_by: &str,
        scope: &str,
    ) -> StoreResult<bool> {
        let issued_by = issued_by.to_string();
        let scope = scope.to_string();
        self.with_write(move |conn| {
            let issued_by = issued_by.as_str();
            let scope = scope.as_str();
            crate::storage::record_stop::actuate_sqlite(conn, engage, issued_by, scope)
                .map_err(box_err)
        })
        .await
    }

    /// #1955 R45 — current record-stop status, derived from the chain.
    pub(super) async fn record_stop_status_impl(
        &self,
        _ctx: &CallerContext,
    ) -> StoreResult<crate::store::record_stop::RecordStopStatus> {
        self.with_read(move |conn| {
            crate::storage::record_stop::status_sqlite(conn).map_err(box_err)
        })
        .await
    }

    pub(super) async fn store_impl(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        // #2110 — TRACT covenant clause 1 authenticated-origin exemption. The
        // why_trace gate inside `db::insert` keys on PRESENCE, never on the
        // caller-controlled `memory_kind` (a forgeable exemption an external
        // caller could set to `reflection`/`persona`). An authenticated SYSTEM
        // principal (`CallerContext::bypass_visibility` — curator autonomy /
        // consolidation / rollback re-stores, per env #48; external HTTP/MCP
        // tenant callers can NEVER set it) records the substrate rationale so
        // its writes satisfy `AI_MEMORY_REQUIRE_WHY_TRACE` without a bypass.
        let ctx = ctx.clone();
        let memory = memory.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let memory = &memory;
            if ctx.bypass_visibility {
                let mut stamped = memory.clone();
                crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                db::insert(conn, &stamped).map_err(write_funnel_err)
            } else {
                // #3696 — the admission runs as THIS caller (the read-visibility
                // identity the SAL read lanes use), so a `(title, namespace)`
                // holder it cannot read is refused typed and unnamed.
                // #8443: `content_principal` is server-stamped; a non-substrate
                // caller's own value is dropped before the row is admitted.
                let mut ingress = memory.clone();
                if !ctx.keep_server_principal {
                    crate::role_grounding::strip_content_principal(&mut ingress.metadata);
                }
                db::insert_as(conn, &ingress, Some(ctx.agent_id.as_str())).map_err(write_funnel_err)
            }
        })
        .await
    }

    /// #3181 — REAL `store_batch`. The trait's documented contract says the
    /// batch "is atomic (all rows commit or none do)" and that "SQLite
    /// inherits it unchanged"; in fact sqlite had NO override, so it inherited
    /// the trait DEFAULT — a per-row `self.store(...)` loop in autocommit. A
    /// mid-batch failure therefore left a COMMITTED PREFIX durable and
    /// returned only `Err`, with no way for the caller to learn how far the
    /// batch got, while the postgres twin rolled the whole batch back. The
    /// documented contract enterprise consumers rely on was simply false on
    /// the default backend.
    ///
    /// One `BEGIN IMMEDIATE` now spans the whole loop, so a failure on row N
    /// rolls rows 1..N back. Transaction-AWARE, the same precedent
    /// `db::insert` / `db::delete` / `archive_by_ids` follow: a nested `BEGIN`
    /// fails with "cannot start a transaction within a transaction", so the tx
    /// is opened ONLY when this call owns it; when the caller already holds
    /// one, the rows join the caller's tx and its commit/rollback provides the
    /// same guarantee.
    ///
    /// Everything else is byte-identical to the default loop — the SAME
    /// `db::insert` funnel per row, in input order — so the #2551 returned-id
    /// contract (ids never rewritten by the conflict arm; in-batch
    /// `(title, namespace)` duplicates collapse LAST-WINS) is unchanged.
    pub(super) async fn store_batch_impl(
        &self,
        ctx: &CallerContext,
        memories: &[Memory],
    ) -> StoreResult<Vec<String>> {
        let ctx = ctx.clone();
        let memories = memories.to_vec();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let memories = memories.as_slice();
            // #3163 / Fable #3237 item 6 — RAII `WriteTxn` (not a raw BEGIN
            // execute_batch). Drop rolls back; a failed COMMIT leaves the
            // guard armed so Drop cannot leave this shared writer inside an
            // open tx.
            let owns_tx = conn.is_autocommit();
            let write_txn = if owns_tx {
                Some(crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?)
            } else {
                None
            };
            let batch = (|| -> StoreResult<Vec<String>> {
                let mut ids = Vec::with_capacity(memories.len());
                for memory in memories {
                    // #2110 — same authenticated-origin why_trace stamp `store`
                    // applies, so a batch write and a single write are governed
                    // identically.
                    // #7099 — the slot admission runs as THIS caller (as `store`
                    // does, #3696), so a `(title, namespace)` holder the caller
                    // cannot read is refused instead of overwritten, and the
                    // typed `ConflictError` maps to `StoreError::Conflict`
                    // (empty id for a hidden holder) like the postgres twin
                    // rather than flattening to `Backend`.
                    let inserted = if ctx.bypass_visibility {
                        let mut stamped = memory.clone();
                        crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                        db::insert(conn, &stamped)
                    } else {
                        // #8443: same ingress strip as `store`.
                        let mut ingress = memory.clone();
                        if !ctx.keep_server_principal {
                            crate::role_grounding::strip_content_principal(&mut ingress.metadata);
                        }
                        db::insert_as(conn, &ingress, Some(ctx.agent_id.as_str()))
                    };
                    ids.push(inserted.map_err(slot_conflict_or_backend)?);
                }
                // #7090 — record the quota in the SAME transaction, so a batch
                // that rolls back charges nothing (postgres parity).
                record_batch_quota(conn, ctx, memories)?;
                Ok(ids)
            })();
            match batch {
                Ok(ids) => {
                    if let Some(txn) = write_txn {
                        txn.commit().map_err(box_err)?;
                    }
                    Ok(ids)
                }
                Err(e) => {
                    if let Some(txn) = write_txn {
                        txn.rollback();
                    }
                    Err(e)
                }
            }
        })
        .await
    }

    /// v1.0.0 #2771 — FAIL-CLOSED create: delegates to the sqlite SSOT
    /// `db::insert_no_overwrite`, which shares `db::insert`'s exact write
    /// funnel (record-stop / governance / why-trace / secret-screen / cid /
    /// vector-clock / seal / #2383 reconcile / valid-time canonicalization)
    /// but refuses a `(title, namespace)` collision atomically instead of
    /// upsert-merging. A collision surfaces as the legacy
    /// `crate::storage::ConflictError`, mapped here to the typed
    /// [`StoreError::Conflict`] carrying the existing row's id. HTTP create
    /// still writes the vector out-of-band (`None` here). Fable #3237 item 7
    /// — a SAL caller that DOES pass a vector gets it persisted via
    /// `db::set_embedding` (refused without a space stamp). This adapter
    /// still does NOT implement [`MemoryStore::store_with_embedding`]: that
    /// method's contract is a single inline write postgres has and sqlite
    /// does not.
    pub(super) async fn store_with_embedding_no_overwrite_impl(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
        embedding: Option<&[f32]>,
        space: Option<&str>,
    ) -> StoreResult<String> {
        // #3280 — space is a caller-supplied invariant with no DB
        // dependency (rust-1.98 ERRORS-09 / PERF-15). Validate it BEFORE
        // any write so a missing/blank stamp cannot leave an autocommit
        // orphan that poisons the retry with Conflict. The WriteTxn
        // below additionally rolls back a set_embedding dim-mismatch
        // (the same window) so the row+vector land together or not at
        // all. Fable #3237 item 7 — a SAL caller that DOES pass a
        // vector still gets it persisted (refused without a space
        // stamp); HTTP create writes the vector out-of-band (`None`
        // here).
        let embedding_vec = embedding.filter(|v| !v.is_empty()).map(<[f32]>::to_vec);
        let space_stamp = if embedding_vec.is_some() {
            let stamp =
                space
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| StoreError::InvalidInput {
                        detail:
                            "store_with_embedding_no_overwrite: embedding requires a space stamp"
                                .into(),
                    })?;
            crate::store::reject_unattributed_space("store_with_embedding_no_overwrite", stamp)?;
            Some(stamp.to_string())
        } else {
            None
        };
        let ctx = ctx.clone();
        let memory = memory.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let memory = &memory;
            let map_err = |e: anyhow::Error| match e.downcast_ref::<crate::storage::ConflictError>()
            {
                Some(c) => StoreError::Conflict {
                    id: c.existing_id.clone(),
                },
                None => write_funnel_err(e),
            };
            let owns_tx = conn.is_autocommit();
            let write_txn = if owns_tx {
                Some(crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?)
            } else {
                None
            };
            let written = (|| -> StoreResult<String> {
                let id = if ctx.bypass_visibility {
                    let mut stamped = memory.clone();
                    crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                    db::insert_no_overwrite(conn, &stamped).map_err(map_err)?
                } else {
                    db::insert_no_overwrite(conn, memory).map_err(map_err)?
                };
                if let (Some(vec), Some(stamp)) = (embedding_vec.as_deref(), space_stamp.as_deref())
                {
                    db::set_embedding(conn, &id, vec, stamp).map_err(map_err)?;
                }
                Ok(id)
            })();
            match written {
                Ok(id) => {
                    if let Some(txn) = write_txn {
                        txn.commit().map_err(box_err)?;
                    }
                    Ok(id)
                }
                Err(e) => {
                    if let Some(txn) = write_txn {
                        txn.rollback();
                    }
                    Err(e)
                }
            }
        })
        .await
    }

    /// v1.0.0 #2887 — RESTORE-SAFE atomic re-store for the reversible rollback
    /// paths. Delegates to the sqlite SSOT `db::insert_restore_same_id`
    /// (`INSERT … ON CONFLICT(title, namespace) DO UPDATE … WHERE memories.id =
    /// excluded.id`): a same-id restore (incl. against a tombstoned row) merges,
    /// and since #2894 a restore onto a consolidation tombstone re-opens the
    /// row to the snapshot's visible lifecycle (the ONE re-open predicate),
    /// so the restored original is recallable;
    /// a DIFFERENT-id owner is refused with [`StoreError::Conflict`] carrying the
    /// occupant's id, and the foreign row is never clobbered. Mirrors
    /// [`Self::store`]'s `bypass_visibility` substrate why_trace stamp so a
    /// curator/autonomy self-write satisfies `AI_MEMORY_REQUIRE_WHY_TRACE`
    /// without a bypass; maps the legacy `ConflictError` to the SAL
    /// `StoreError::Conflict` exactly like
    /// [`Self::store_with_embedding_no_overwrite`].
    pub(super) async fn restore_or_conflict_impl(
        &self,
        ctx: &CallerContext,
        memory: &Memory,
    ) -> StoreResult<String> {
        let ctx = ctx.clone();
        let memory = memory.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let memory = &memory;
            let map_err = |e: anyhow::Error| match e.downcast_ref::<crate::storage::ConflictError>()
            {
                Some(c) => StoreError::Conflict {
                    id: c.existing_id.clone(),
                },
                None => write_funnel_err(e),
            };
            if ctx.bypass_visibility {
                let mut stamped = memory.clone();
                crate::storage::stamp_substrate_why_trace(&mut stamped.metadata);
                db::insert_restore_same_id(conn, &stamped).map_err(map_err)
            } else {
                db::insert_restore_same_id(conn, memory).map_err(map_err)
            }
        })
        .await
    }

    /// v0.7.0 #1416 — L4 layered-capture idempotent write. Delegates to
    /// the sqlite SSOT `db::capture_turn_idempotent`, which the MCP
    /// `memory_capture_turn` handler also calls, so the dedup-lookup +
    /// atomic three-row transaction lives in exactly one place.
    ///
    /// #2121 — the covenant clause-1 substrate why_trace stamp is keyed on
    /// `ctx.bypass_visibility` (authenticated internal origin), exactly like
    /// [`Self::store`] / [`Self::reflect`]: a tenant capture with no
    /// caller-supplied `metadata.why_trace` is REFUSED under
    /// `AI_MEMORY_REQUIRE_WHY_TRACE=1`.
    pub(super) async fn capture_turn_idempotent_impl(
        &self,
        ctx: &CallerContext,
        write: &CaptureTurnWrite,
    ) -> StoreResult<CaptureTurnResult> {
        let ctx = ctx.clone();
        let write = write.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let write = &write;
            db::capture_turn_idempotent(conn, write, ctx.bypass_visibility)
                .map_err(|e| idempotent_write_err(&write.memory, e))
        })
        .await
    }

    /// #1693 — L2 transcript-recovery idempotent write. Delegates to the
    /// sqlite SSOT `db::recover_turn_idempotent`, which the sync recover path
    /// also calls, so the dual-dedup lookup + atomic two-row transaction
    /// lives in exactly one place.
    ///
    /// #2121 — substrate why_trace stamp keyed on `ctx.bypass_visibility`
    /// (see [`Self::capture_turn_idempotent`]).
    pub(super) async fn recover_turn_idempotent_impl(
        &self,
        ctx: &CallerContext,
        write: &crate::models::RecoverTurnWrite,
    ) -> StoreResult<crate::models::RecoverTurnResult> {
        let ctx = ctx.clone();
        let write = write.clone();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let write = &write;
            db::recover_turn_idempotent(conn, write, ctx.bypass_visibility)
                .map_err(|e| idempotent_write_err(&write.memory, e))
        })
        .await
    }

    /// #1693 — L2 recovery fast-path watermark (indexed
    /// `MAX(created_at) WHERE agent_id_idx`). Mirrors the inline sqlite query
    /// the sync `recover_from_transcript` uses. (`agent_id_idx` is the
    /// generated projection of `metadata.agent_id`, so it selects exactly the
    /// rows the postgres twin's `metadata->>'agent_id' = $1` selects.)
    ///
    /// #3182 — two corrections:
    ///
    /// 1. **PROPAGATE.** This used to end in `.unwrap_or(None)`, so a
    ///    substrate fault answered "this agent has NO watermark" — the same
    ///    value a brand-new agent produces. A caller reading that re-pulls
    ///    from zero (or, on a federation catch-up, silently widens its
    ///    window) believing the substrate answered honestly. The postgres
    ///    twin propagates.
    /// 2. **Byte parity with postgres.** postgres stores `TIMESTAMPTZ`
    ///    (microsecond quantised) and re-renders through chrono, while sqlite
    ///    returns the raw stored TEXT — which `Utc::now().to_rfc3339()` writes
    ///    at NANOSECOND precision. The same logical instant therefore produced
    ///    two DIFFERENT watermark strings per backend. Normalising through
    ///    `parse → truncate-to-microseconds → to_rfc3339` makes them
    ///    byte-identical. A value that does not parse as RFC3339 (legacy /
    ///    hand-written row) is returned VERBATIM rather than dropped: degrade,
    ///    never discard the durable value. Truncation can only move the
    ///    watermark EARLIER (by < 1 µs), which makes the recover fast-path
    ///    marginally more conservative — never skip-happy.
    pub(super) async fn agent_max_created_at_impl(
        &self,
        agent_id: &str,
    ) -> StoreResult<Option<String>> {
        let agent_id = agent_id.to_string();
        self.with_read(move |conn| {
            let agent_id = agent_id.as_str();
            let v: Option<String> = conn
                .query_row(
                    "SELECT MAX(created_at) FROM memories WHERE agent_id_idx = ?1",
                    rusqlite::params![agent_id],
                    |row| row.get::<_, Option<String>>(0),
                )
                .map_err(box_err)?;
            Ok(v.map(|raw| {
                chrono::DateTime::parse_from_rfc3339(&raw).map_or(raw, |dt| {
                    crate::storage::truncate_to_microseconds(dt.with_timezone(&chrono::Utc))
                        .to_rfc3339()
                })
            }))
        })
        .await
    }

    pub(super) async fn get_impl(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory> {
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            match db::get(conn, id).map_err(box_err)? {
                Some(mem) => {
                    // #910 SAL-level scope=private gate — fold permission
                    // denials into NotFound so the trait does not leak
                    // existence to callers that lack read permission.
                    // Admin/migrate paths set `bypass_visibility` and read
                    // every row regardless of metadata.scope.
                    if ctx.bypass_visibility
                        || crate::visibility::is_readable_on_query(
                            &mem,
                            Some(ctx.effective_principal()),
                            Some(mem.namespace.as_str()),
                        )
                    {
                        Ok(mem)
                    } else {
                        Err(StoreError::NotFound { id: id.to_string() })
                    }
                }
                None => Err(StoreError::NotFound { id: id.to_string() }),
            }
        })
        .await
    }

    pub(super) async fn update_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
        patch: UpdatePatch,
    ) -> StoreResult<()> {
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            // #3957 — the ownership gate, the content write and the lifecycle
            // transition run in ONE `BEGIN IMMEDIATE`. The mutex above only
            // serialises THIS process; other OS processes write the same file
            // (MCP stdio, `curator`, every CLI invocation), and without the
            // write lock held from check to write one of them could commit an
            // ownership change between the gate's read and our UPDATE — a
            // mutation authorised against a stale owner (the sqlite twin of
            // #3953). Every early `?` below drops the guard, which rolls back.
            let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            // Parity finding #4 — SAL-level caller-owns gate (postgres parity).
            // Inbox carve-out DISABLED for update, mirroring the HTTP
            // `update_memory` / MCP `memory_update` convention.
            assert_caller_owns_for_mutation(
                conn,
                ctx,
                id,
                "update",
                false,
                crate::identity::owner_stamp::funnel::UPDATE,
            )?;
            owner_gate_test_hook(id);
            // v0.7.0 Provenance Gap 2 (#906) — thread the patch's
            // `source_uri` slot into `update_with_expected_version` so the
            // sqlite SAL adapter honors source_uri rewrites end-to-end.
            // `expected_version=None` preserves the trait's existing
            // last-write-wins contract.
            //
            // #3152 — the patch and the optional lifecycle transition are ONE
            // write transaction: `update_with_expected_version` and
            // `set_lifecycle_state` both JOIN the #3957 `BEGIN IMMEDIATE` opened
            // above (the ownership gate already ran inside it), so an illegal
            // edge, an error or a crash between them leaves the row exactly as it
            // was instead of persisting the patch alone.
            let is_operator =
                ctx.bypass_visibility || crate::identity::is_admin_agent(&ctx.agent_id);
            let found = db::in_write_txn(conn, || {
                let (found, _content_changed) = db::update_with_continuity_fields(
                    conn,
                    id,
                    patch.title.as_deref(),
                    patch.content.as_deref(),
                    patch.tier.as_ref(),
                    patch.namespace.as_deref(),
                    patch.tags.as_ref(),
                    patch.priority,
                    patch.confidence,
                    // #1634 — thread the patch's expires_at; the pg trait
                    // update honored it (#1423) while this adapter passed a
                    // literal None, silently dropping the field for any future
                    // sqlite-backed trait caller.
                    patch.expires_at.as_deref(),
                    patch.metadata.as_ref(),
                    patch.source_uri.as_deref(),
                    None,
                    // v1.0.0 #1834 — thread the patch's valid_until (valid_from immutable).
                    patch.valid_until.as_deref(),
                    patch.authority_origin,
                    patch.falsifiers.as_deref(),
                    is_operator,
                )?;
                #[cfg(any(test, feature = "test-support"))]
                crate::durability::test_in_tx_fault::patched_before_lifecycle(id);
                // #1726 — apply an optional lifecycle transition through the
                // self-validating storage primitive (SELECT-current →
                // can_transition_to → typed InvalidTransition). A request equal
                // to the stored state is an idempotent no-op; an illegal edge
                // surfaces as `StoreError::InvalidTransition` → HTTP 409,
                // byte-parity with the postgres twin.
                if found && let Some(target) = patch.lifecycle_state {
                    db::set_lifecycle_state(conn, id, target)?;
                }
                Ok(found)
            })
            .map_err(|e| {
                // #10403 — a refused patch `expires_at` is the shared
                // `IntegrityFailed` envelope (postgres parity).
                match e.downcast_ref::<crate::storage::InvalidTransition>() {
                    Some(it) => StoreError::InvalidTransition {
                        detail: it.to_string(),
                    },
                    None => write_funnel_err(e),
                }
            })?;
            if !found {
                return Err(StoreError::NotFound { id: id.to_string() });
            }
            txn.commit().map_err(box_err)?;
            Ok(())
        })
        .await
    }

    pub(super) async fn delete_impl(&self, ctx: &CallerContext, id: &str) -> StoreResult<()> {
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            // #3957 — gate and delete in ONE `BEGIN IMMEDIATE`, for the reason
            // spelled out on `update` above (cross-PROCESS interleaving).
            let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            // #3730 — retention policy by namespace: an inbox message is archived
            // (`archive_reason = "delete"`), every other row is erased. Looked up
            // FIRST, through the scalar probe (never the full-row `get`, whose
            // mapper is pinned fail-closed on an unopenable at-rest envelope — the
            // #2488 lesson), because the gate below is DERIVED from it.
            let retains = db::namespace_by_id(conn, id)
                .map_err(box_err)?
                .as_deref()
                .is_some_and(crate::visibility::inbox_delete_retains);
            // Parity finding #4 — SAL-level caller-owns gate (postgres parity;
            // pg enforces the same gate in its trait `delete`).
            // Inbox carve-out for delete: the addressed recipient may delete a
            // message sent to it, mirroring HTTP `delete_memory` / MCP
            // `memory_delete` — but ONLY on the path that archives. Passing a
            // bare `true` here admitted the recipient for every delete while the
            // routing below retained only inbox rows, so a non-owner who merely
            // had a row addressed to it could erase that row — sever, tombstone,
            // crypto-erase — in any other namespace (pre-dates #3730 on this
            // adapter; measured 2026-09-15, pinned by
            // recipient_gate_derived_from_namespace_3730). One predicate governs
            // both the admission and the disposition.
            assert_caller_owns_for_mutation(
                conn,
                ctx,
                id,
                "delete",
                retains,
                crate::identity::owner_stamp::funnel::DELETE,
            )?;
            owner_gate_test_hook(id);
            let removed = if retains {
                db::delete_archive_first(conn, id).map_err(box_err)?
            } else {
                db::delete(conn, id).map_err(box_err)?
            };
            txn.commit().map_err(box_err)?;
            if removed {
                Ok(())
            } else {
                Err(StoreError::NotFound { id: id.to_string() })
            }
        })
        .await
    }

    pub(super) async fn list_impl(
        &self,
        ctx: &CallerContext,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        let ctx = ctx.clone();
        let filter = filter.clone();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let filter = &filter;
            let tags_first = filter.tags_any.first().map(String::as_str);
            let since = filter.since.map(|d| d.to_rfc3339());
            let until = filter.until.map(|d| d.to_rfc3339());
            // v1.0.0 #2580 — thread the exact metadata-equality axis into the
            // SAME `build_list_query` shape (SQL pushdown, not a post-filter) so
            // sqlite and postgres apply the narrowing at the identical point in
            // the pipeline: BEFORE the SQL `LIMIT`, hence identical row windows
            // and identical counts across backends.
            let metadata_eq = filter
                .metadata_eq
                .as_ref()
                .map(|m| (m.key.as_str(), m.value.as_str()));
            let rows = db::list_filtered(
                conn,
                filter.namespace.as_deref(),
                filter.tier.as_ref(),
                // #1877 — clamp to `LIST_MAX_LIMIT` for SAL parity with
                // `PostgresStore::list` (which clamps to the same cap). Without this
                // a caller with `limit > 1000` read a different window per backend.
                // A single page is <= LIST_MAX_LIMIT by design; #1876 (below) pages
                // PAST the first window via `filter.offset`.
                if filter.limit == 0 {
                    100
                } else {
                    filter.limit.min(crate::storage::LIST_MAX_LIMIT)
                },
                // #1876 — thread the `Filter` OFFSET (was a hardcoded `0`, which
                // structurally capped `list` at the first <=1000-row window and
                // silently truncated every paged consumer — the migrate data-loss
                // class). `build_list_query`'s stable `id ASC` tiebreak makes
                // offset paging skip/dup-free over a static source.
                filter.offset,
                None,
                since.as_deref(),
                until.as_deref(),
                tags_first,
                filter.agent_id.as_deref(),
                // v1.0.0 #1834 — claim-bitemporal AS-OF from the SAL Filter.
                filter.valid_at.as_deref(),
                metadata_eq,
            )
            .map_err(box_err)?;
            // #910 SAL-level scope=private gate (see `is_visible_to_caller`
            // contract on the trait). Every query path that returns Memory
            // rows runs the result set through the canonical predicate so
            // every caller — handler, MCP tool, federation receiver — gets
            // the visibility-filtered set without needing a per-callsite
            // post-filter. Admin/migrate paths set `bypass_visibility` and
            // round-trip every row regardless of metadata.scope.
            if ctx.bypass_visibility {
                return Ok(rows);
            }
            let caller = ctx.effective_principal();
            Ok(rows
                .into_iter()
                .filter(|m| {
                    crate::visibility::is_readable_on_query(
                        m,
                        Some(caller),
                        Some(m.namespace.as_str()),
                    )
                })
                .collect())
        })
        .await
    }

    // #1625 — real prefix listing for the sqlite adapter: offset-paged
    // scan over `db::list` with the prefix + visibility filters applied
    // per page, accumulating until `limit` MATCHES (the trait default
    // used to truncate BEFORE filtering and is now UnsupportedCapability).
    pub(super) async fn list_by_namespace_prefix_impl(
        &self,
        ctx: &CallerContext,
        prefix: &str,
        limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        const PAGE: usize = 256;
        let ctx = ctx.clone();
        let prefix = prefix.to_string();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let prefix = prefix.as_str();
            let caller = ctx.effective_principal().to_string();
            let mut out: Vec<Memory> = Vec::new();
            let mut offset = 0usize;
            loop {
                let rows = db::list(
                    conn, None, None, PAGE, offset, None, None, None, None, None,
                    None, // #1834 valid_at (no as-of)
                )
                .map_err(box_err)?;
                let page_len = rows.len();
                for m in rows {
                    if !m.namespace.starts_with(prefix) {
                        continue;
                    }
                    let req_ns =
                        crate::visibility::substrate_prefix_admits_row(prefix, &m.namespace)
                            .then_some(m.namespace.as_str());
                    if !ctx.bypass_visibility
                        && !crate::visibility::is_readable_on_query(&m, Some(&caller), req_ns)
                    {
                        continue;
                    }
                    out.push(m);
                    if out.len() >= limit {
                        return Ok(out);
                    }
                }
                if page_len < PAGE {
                    return Ok(out);
                }
                offset += PAGE;
            }
        })
        .await
    }

    pub(super) async fn search_impl(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>> {
        let ctx = ctx.clone();
        let query = query.to_string();
        let filter = filter.clone();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let query = query.as_str();
            let filter = &filter;
            let tags_first = filter.tags_any.first().map(String::as_str);
            let since = filter.since.map(|d| d.to_rfc3339());
            let until = filter.until.map(|d| d.to_rfc3339());
            // db::search already applies the `visibility_clause` over the
            // scope_idx generated column when `as_agent` is supplied — the
            // post-filter below is the belt-and-suspenders mirror of the
            // SAL-level contract so adapters with FTS paths that lack the
            // generated column (or where the column trails the metadata
            // update by a transaction window) still fail-closed.
            // v0.8.0 #1720 A3 — owner-keyed scope=private SQL caller; mirror
            // the #910 post-filter principal (`effective_principal`).
            // v0.8.0 #1720 A7 — on a BYPASS read (admin/migrate/federation
            // catchup/GC) we BOTH pass `vis_caller=None` AND drop `as_agent`.
            // The A2 owner-keyed `visibility_clause` only trust-alls via the
            // `?private_ph IS NULL` sentinel, and `private_ph` is bound from
            // `compute_visibility_prefixes(as_agent)` — so a bypass ctx that
            // carries `as_agent=Some(..)` would bind a NON-null `private_ph`,
            // the sentinel would NOT fire, and the owner-keyed private arm
            // would be false (caller is NULL) — excluding every private row
            // from an admin who is supposed to read everything. Forcing
            // `as_agent=None` on bypass fires the sentinel → trust-all,
            // matching the postgres adapter, whose recall/search/recall_hybrid
            // bind `caller=NULL` on bypass and trust-all via `$N::text IS NULL`
            // REGARDLESS of `as_agent`. `as_agent` ONLY feeds visibility
            // scoping; `filter.namespace` scopes the query independently
            // (separate `db::search` argument), so dropping it here is safe.
            let (vis_caller, vis_as_agent) = if ctx.bypass_visibility {
                (None, None)
            } else {
                (Some(ctx.effective_principal()), ctx.as_agent.as_deref())
            };
            // #3127 — honour `Filter.source_uri` on the sqlite SAL search
            // path (HTTP postgres-flagged tests drive this adapter through
            // the trait). `db::search` is the None-uri wrapper; pass the
            // Filter axis through the SSOT so a compose `q + source_uri`
            // cannot silently drop the URI filter.
            let rows = db::search_with_source_uri(
                conn,
                query,
                filter.namespace.as_deref(),
                filter.tier.as_ref(),
                if filter.limit == 0 { 100 } else { filter.limit },
                None,
                since.as_deref(),
                until.as_deref(),
                tags_first,
                filter.agent_id.as_deref(),
                vis_as_agent,
                false,
                filter.source_uri.as_deref(),
                vis_caller,
            )
            .map_err(box_err)?;
            // #910 SAL-level scope=private gate — see trait docstring +
            // `is_visible_to_caller`.
            if ctx.bypass_visibility {
                return Ok(rows);
            }
            let caller = ctx.effective_principal();
            Ok(rows
                .into_iter()
                .filter(|m| {
                    crate::visibility::is_readable_on_query(
                        m,
                        Some(caller),
                        Some(m.namespace.as_str()),
                    )
                })
                .collect())
        })
        .await
    }

    pub(super) async fn verify_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<VerifyReport> {
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_read(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            let Some(mem) = db::get(conn, id).map_err(box_err)? else {
                return Err(StoreError::NotFound { id: id.to_string() });
            };
            // #3176 — the #910 SAL-level scope=private gate. Pre-fix this method
            // DISCARDED `ctx` and read the row through the raw `db::get`, so any
            // trait-routed caller could confirm the EXISTENCE of another agent's
            // scope=private memory and read its integrity findings + CID
            // mismatch — while the postgres twin (which routes through
            // `self.get(ctx, id)`) folded the same request to `NotFound`. Fold to
            // `NotFound` here too so the two adapters leak identically (i.e. not
            // at all). Admin/migrate contexts (`bypass_visibility`) verify every
            // row, exactly as they read every row.
            if !ctx.bypass_visibility
                && !crate::visibility::is_readable_on_query(
                    &mem,
                    Some(ctx.effective_principal()),
                    Some(mem.namespace.as_str()),
                )
            {
                return Err(StoreError::NotFound { id: id.to_string() });
            }
            // #1624 — shared finding-checks (see `store::integrity_findings`)
            // so sqlite and postgres report identical findings for
            // identical rows. Real signature verification lands with #302.
            let mut findings = crate::store::integrity_findings(&mem);
            // v0.9.0 G8 (#1825) — when the row carries a `cid`, load its
            // storage-internal `cid_genesis` pre-image and verify the BLAKE3
            // address (partial-corruption detection). `None` when unstamped or
            // when the pre-image was erased on forget (T7).
            let genesis = db::read_cid_genesis(conn, id).map_err(box_err)?;
            let (cid_ok, cid_mismatch) =
                crate::store::cid_verify_fields(mem.cid.as_deref(), genesis.as_deref());
            let signature_verified = memory_signature_verdict(conn, &mem, &mut findings)?;
            Ok(VerifyReport {
                memory_id: id.to_string(),
                integrity_ok: findings.is_empty(),
                findings,
                signature_verified,
                cid_ok,
                cid_mismatch,
            })
        })
        .await
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `SqliteStore` embeddings meta domain implementation.

use std::sync::Arc;

use rusqlite::OptionalExtension;

use crate::db;
use crate::models::{AgentRegistration, Memory};
use crate::store::{CallerContext, StoreError, StoreResult};

use super::SqliteStore;
use super::errors::box_err;

impl SqliteStore {
    pub(super) async fn set_row_metadata_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        metadata_json: &str,
    ) -> StoreResult<()> {
        let id = id.to_string();
        let metadata_json = metadata_json.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            let metadata_json = metadata_json.as_str();
            db::set_row_metadata(conn, id, metadata_json).map_err(box_err)
        })
        .await
    }

    pub(super) async fn reown_impl(
        &self,
        ctx: &CallerContext,
        namespace: Option<&str>,
        to_id: &str,
        select: crate::storage::ReownSelect,
        dry_run: bool,
    ) -> StoreResult<crate::storage::ReownReport> {
        if !dry_run {
            self.gate_record_stop()?;
        }
        let ctx = ctx.clone();
        let namespace = namespace.map(str::to_string);
        let to_id = to_id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let namespace = namespace.as_deref();
            let to_id = to_id.as_str();
            crate::storage::reown(conn, namespace, to_id, select, dry_run, &ctx.agent_id)
                .map_err(box_err)
        })
        .await
    }

    pub(super) async fn list_namespaces_impl(
        &self,
    ) -> StoreResult<Vec<crate::models::NamespaceCount>> {
        self.with_read(move |conn| db::list_namespaces(conn).map_err(box_err))
            .await
    }

    pub(super) async fn get_taxonomy_impl(
        &self,
        namespace_prefix: Option<&str>,
        max_depth: usize,
        limit: usize,
    ) -> StoreResult<crate::models::Taxonomy> {
        let namespace_prefix = namespace_prefix.map(str::to_string);
        self.with_read(move |conn| {
            let namespace_prefix = namespace_prefix.as_deref();
            db::get_taxonomy(conn, namespace_prefix, max_depth, limit).map_err(box_err)
        })
        .await
    }

    pub(super) async fn list_agents_impl(&self) -> StoreResult<Vec<AgentRegistration>> {
        self.with_read(move |conn| db::list_agents(conn).map_err(box_err))
            .await
    }

    pub(super) async fn health_check_impl(&self) -> StoreResult<bool> {
        self.with_read(move |conn| db::health_check(conn).map_err(box_err))
            .await
    }

    /// #1393 sub-unit 2 — see the trait doc. One `BEGIN`/`COMMIT`: read the
    /// current kind, refuse `reflection`/`persona` (mirror the upsert CASE),
    /// no-op when already the target, `UPDATE` kind + bump `version`, then
    /// append the `memory.reclassified` `signed_event` in the SAME tx so the
    /// audit is atomic with the write.
    pub(super) async fn reclassify_memory_kind_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
        new_kind: crate::models::MemoryKind,
    ) -> StoreResult<bool> {
        self.gate_record_stop()?;
        let ctx = ctx.clone();
        let id = id.to_string();
        self.with_write(move |conn| {
            let ctx = &ctx;
            let id = id.as_str();
            // BEGIN IMMEDIATE (#5084, the #2250 class): this is a read-then-write
            // (SELECT memory_kind, then UPDATE + signed-event append); a DEFERRED
            // upgrade fails with SQLITE_BUSY_SNAPSHOT (not retried by
            // busy_timeout) when another connection commits in between. Dropping
            // `tx` on an early return rolls back.
            let tx = crate::storage::connection::WriteTxn::begin(conn).map_err(box_err)?;
            let row: Option<(String, String, Option<String>)> = conn
                .query_row(
                    "SELECT memory_kind, namespace, metadata FROM memories WHERE id = ?1",
                    rusqlite::params![id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(box_err)?;
            let Some((old_kind, namespace, metadata_raw)) = row else {
                return Ok(false);
            };
            // #9220 — TOCTOU defense-in-depth: a non-admin caller may only
            // reclassify a memory it can read inside the same write transaction.
            if !ctx.bypass_visibility {
                let metadata_val: serde_json::Value = metadata_raw
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(serde_json::Value::Null);
                if !crate::visibility::is_visible_by_fields(
                    id,
                    &namespace,
                    &metadata_val,
                    ctx.effective_principal(),
                ) {
                    return Ok(false);
                }
            }
            let new_kind_str = new_kind.as_str();
            // Protection: never clobber a reflection/persona kind (mirror the
            // upsert-CASE invariant in crate::storage); no-op when unchanged.
            if old_kind == crate::models::MemoryKind::Reflection.as_str()
                || old_kind == crate::models::MemoryKind::Persona.as_str()
                || old_kind == new_kind_str
            {
                return Ok(false);
            }
            let changed = conn
                .execute(
                    "UPDATE memories SET memory_kind = ?1, version = MIN(version, 9223372036854775806) + 1 \
                     WHERE id = ?2 AND memory_kind NOT IN ('reflection', 'persona')",
                    rusqlite::params![new_kind_str, id],
                )
                .map_err(box_err)?;
            if changed == 0 {
                return Ok(false);
            }
            let action_kind = "memory.reclassified";
            let ph = crate::signed_events::payload_hash(
                format!("{action_kind}|{id}|{old_kind}|{new_kind_str}").as_bytes(),
            );
            // v73 (#1822, G5a) — bind the TRIGGERING CAUSE of this write into
            // the signed chain: caller identity + the reclassify action + its
            // identity-only inputs (memory id + old/new kind). The inputs are
            // secret-screened inside `compute_cause_hash`, so a credential
            // that ever appeared in an id/kind can never be recovered from the
            // stored `cause_hash` (K4). `with_daemon_signature` folds the
            // cause into the Ed25519 signing input, and the cause is carried
            // into the row's `cause_hash` column (present-only chain fold).
            let cause = crate::signed_events::compute_cause_hash(
                &ctx.agent_id,
                action_kind,
                id,
                &format!("{id}|{old_kind}|{new_kind_str}"),
            );
            let event = crate::signed_events::SignedEvent::with_daemon_signature(
                ph,
                ctx.agent_id.clone(),
                action_kind.to_string(),
                chrono::Utc::now().to_rfc3339(),
                Some(&cause),
            );
            let anchor =
                crate::signed_events::append_signed_event_no_tx(conn, &event).map_err(box_err)?;
            tx.commit_and_emit(anchor).map_err(box_err)?;
            Ok(true)
        })
        .await
    }

    /// #1727 (v0.8.0) — NON-DESTRUCTIVE undo of an in-place edit. Delegates
    /// to the sqlite reference free fn [`db::undo_in_place_edit`]. The caller
    /// is resolved from `ctx`: an admin/operator context
    /// (`bypass_visibility`) passes `None` (dual-ownership gate skipped),
    /// otherwise the effective principal enforces the strict-equality gate
    /// on BOTH the live row and the snapshot. CLI-ONLY by deliberate
    /// security design (no MCP tool / HTTP route) — see the trait doc.
    pub(super) async fn undo_in_place_edit_impl(
        &self,
        ctx: &CallerContext,
        id: &str,
        dry_run: bool,
    ) -> StoreResult<crate::store::UndoOutcome> {
        let caller = (!ctx.bypass_visibility).then(|| ctx.effective_principal().to_string());
        let id = id.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            db::undo_in_place_edit(conn, id, caller.as_deref(), dry_run).map_err(|e| {
                // Downcast the storage-layer typed errors to the SAL envelope so
                // a not-found surfaces as NotFound and an ownership rejection as
                // PermissionDenied (mirrors the InvalidTransition downcast above).
                if let Some(se) = e.downcast_ref::<crate::storage::StorageError>() {
                    match se {
                        crate::storage::StorageError::MemoryNotFound { .. } => {
                            return StoreError::NotFound { id: id.to_string() };
                        }
                        crate::storage::StorageError::LinkPermissionDenied { reason } => {
                            return StoreError::PermissionDenied {
                                action: crate::store::UNDO_IN_PLACE_EDIT_ACTION.to_string(),
                                target: id.to_string(),
                                reason: reason.clone(),
                            };
                        }
                        _ => {}
                    }
                }
                box_err(e)
            })
        })
        .await
    }

    pub(super) async fn stats_impl(&self) -> StoreResult<crate::models::Stats> {
        let path = self.path.clone();
        self.with_read(move |conn| db::stats(conn, &path).map_err(box_err))
            .await
    }

    /// v0.7.0 SAL-routing batch-4 (FX-C2) — close `db::set_embedding`
    /// gap by overriding `update_embedding` (default impl is no-op).
    /// Mirrors the Postgres adapter's path so `app.store.update_embedding`
    /// is the canonical embedding-update surface across backends.
    pub(super) async fn update_embedding_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
        embedding: Option<&[f32]>,
        space: &str,
    ) -> StoreResult<()> {
        // #3085 — refuse an unattributed (empty) space stamp for a REAL
        // vector with the SAME typed error the pg twin returns (the sqlite
        // funnel `db::set_embedding` also refuses, but as a boxed backend
        // error — pin the parity here).
        if embedding.is_some_and(|v| !v.is_empty()) {
            crate::store::reject_unattributed_space("update_embedding", space)?;
        }
        let id = id.to_string();
        let embedding = embedding.map(<[_]>::to_vec);
        let space = space.to_string();
        self.with_write(move |conn| {
            let id = id.as_str();
            let embedding = embedding.as_deref();
            let space = space.as_str();
            match embedding {
                // #2167 — vector + space stamped atomically; a cleared embedding
                // NULLs the space too (empty-vector path in `set_embedding`).
                Some(vec) => db::set_embedding(conn, id, vec, space).map_err(box_err),
                None => db::set_embedding(conn, id, &[], space).map_err(box_err),
            }
        })
        .await
    }

    /// v1.0.0 #2639 — bounded scan of rows whose `memories.embedding`
    /// column is NULL, so the `serve`-boot embedding-backfill sweep
    /// ([`crate::store::run_embedding_backfill_on_store`]) actually covers
    /// an HTTP-only sqlite daemon.
    ///
    /// **Why this override exists.** The trait method used to default to
    /// `Ok(Vec::new())` and ONLY `PostgresStore` implemented it, on the
    /// stated assumption that "sqlite side-table embeddings are backfilled
    /// by the MCP boot path". Sqlite embeddings are NOT in a side table
    /// (`memories.embedding` is a real column, written by
    /// [`Self::update_embedding`] → `db::set_embedding`), and the MCP boot
    /// backfill runs only in the stdio process — so `ai-memory serve --db
    /// x.db` ran no sweep whatsoever and any row that reached storage
    /// without a vector was permanently unreachable by semantic / hybrid
    /// recall while still answering keyword search. Degraded-but-repairable
    /// became permanent purely because the repair path was a silent default.
    ///
    /// Delegates to `db::get_unembedded_ids_batch`, which is the SAME
    /// bounded scan the MCP-boot backfill drains and which already applies
    /// the #1779 decrypt-or-skip resolver, so an at-rest-encrypted row whose
    /// envelope will not open is SKIPPED rather than embedded as its empty
    /// seal placeholder (embedding the placeholder would overwrite a good
    /// store-time vector under the replace-semantics writer).
    pub(super) async fn list_unembedded_impl(
        &self,
        ctx: &CallerContext,
        limit: usize,
    ) -> StoreResult<Vec<(String, String, String)>> {
        // #1586 (SEC) — this returns id+title+content of EVERY unembedded row
        // regardless of namespace/scope, so it is an admin-only sweep
        // primitive. Mirrors the `PostgresStore` gate verbatim: a non-admin
        // context gets an empty result, never cross-tenant private content.
        // The sole production caller is the serve-boot sweep under
        // `CallerContext::for_admin`. The `ctx` is load-bearing, not
        // decorative.
        if !ctx.bypass_visibility {
            // #1586 / #3241 — empty here is the documented admin gate
            // ("you may not see this corpus"), NOT "nothing to embed".
            // The serve-boot sweep is the sole caller and uses for_admin.
            // Do not change this to UnsupportedCapability (SUCCESSOR-RULES
            // §3; pinned by cov_ga2_postgres list_unembedded_refuses_non_admin).
            return Ok(Vec::new());
        }
        let amort = Arc::clone(&self.embed_skip_amort);
        self.with_write(move |conn| {
            db::get_unembedded_ids_batch_amortised(conn, limit, &amort).map_err(box_err)
        })
        .await
    }

    /// v1.0.0 #3345 — sqlite arm of the curator-report backlog collapse.
    /// Delegates to the shared `curator::reports` primitives so the CLI's
    /// direct-connection path and this SAL path cannot diverge.
    pub(super) async fn prune_curator_reports_impl(
        &self,
        ctx: &CallerContext,
        apply: bool,
    ) -> StoreResult<crate::store::PruneReport> {
        // Admin-only: the collapse rewrites substrate rows across every owner.
        // Unlike `list_unembedded` (whose empty vec is the documented gate)
        // this refuses LOUDLY — a silent zero-count "success" would tell an
        // operator their 25k-row backlog was already clean.
        if !ctx.bypass_visibility {
            return Err(StoreError::PermissionDenied {
                action: "prune_curator_reports".to_string(),
                target: crate::models::layer_consts::CURATOR_REPORTS_NAMESPACE.to_string(),
                reason: "admin context required".to_string(),
            });
        }
        self.with_write(move |conn| {
            crate::storage::curator_reports_sqlite::prune_reports(conn, apply).map_err(box_err)
        })
        .await
    }

    /// #3181 — REAL `set_embeddings_batch`. The trait default loops
    /// `update_embedding` in autocommit and increments `written` UNCONDITIONALLY
    /// once per entry, so it reported a write for an id that no longer exists
    /// (a GHOST count — a claims-truth defect: the embedding-backfill logs and
    /// the caller's progress accounting both consumed that number), and a
    /// mid-batch fault left a committed prefix. The postgres twin already ran
    /// one transaction per chunk and counted `rows_affected`.
    ///
    /// This delegates to the sqlite SSOT `db::set_embeddings_batch`, which the
    /// trait doc has always named as the shape to mirror: ONE transaction per
    /// chunk, per-namespace dim validation, and `changes()`-derived counts, so
    /// a vanished id contributes 0 and a fault aborts at most one chunk.
    pub(super) async fn set_embeddings_batch_impl(
        &self,
        _ctx: &CallerContext,
        entries: &[(String, Vec<f32>)],
        space: &str,
    ) -> StoreResult<usize> {
        let entries = entries.to_vec();
        let space = space.to_string();
        self.with_write(move |conn| {
            let entries = entries.as_slice();
            let space = space.as_str();
            db::set_embeddings_batch(conn, entries, space).map_err(box_err)
        })
        .await
    }

    pub(super) async fn find_by_title_namespace_impl(
        &self,
        title: &str,
        namespace: &str,
        viewer: Option<&str>,
    ) -> StoreResult<Option<String>> {
        let title = title.to_string();
        let namespace = namespace.to_string();
        let viewer = viewer.map(str::to_string);
        self.with_read(move |conn| {
            let title = title.as_str();
            let namespace = namespace.as_str();
            let viewer = viewer.as_deref();
            db::find_by_title_namespace(conn, title, namespace, viewer).map_err(box_err)
        })
        .await
    }

    pub(super) async fn get_embedding_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<Vec<f32>>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::get_embedding(conn, id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn get_embedding_with_space_impl(
        &self,
        _ctx: &CallerContext,
        id: &str,
    ) -> StoreResult<Option<(Vec<f32>, Option<String>)>> {
        let id = id.to_string();
        self.with_read(move |conn| {
            let id = id.as_str();
            db::get_embedding_with_space(conn, id).map_err(box_err)
        })
        .await
    }

    pub(super) async fn next_versioned_title_impl(
        &self,
        base_title: &str,
        namespace: &str,
    ) -> StoreResult<String> {
        let base_title = base_title.to_string();
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let base_title = base_title.as_str();
            let namespace = namespace.as_str();
            db::next_versioned_title(conn, base_title, namespace).map_err(box_err)
        })
        .await
    }

    pub(super) async fn find_contradictions_impl(
        &self,
        title: &str,
        namespace: &str,
    ) -> StoreResult<Vec<Memory>> {
        let title = title.to_string();
        let namespace = namespace.to_string();
        self.with_read(move |conn| {
            let title = title.as_str();
            let namespace = namespace.as_str();
            // #3712 — the trait method carries no caller identity and has no
            // production caller (both write surfaces call `db::` directly with
            // their viewer); trust-all here is the documented posture, not a gap.
            db::find_contradictions(conn, title, namespace, None).map_err(box_err)
        })
        .await
    }

    pub(super) async fn check_duplicate_with_text_impl(
        &self,
        query_embedding: &[f32],
        query_text: &str,
        namespace: Option<&str>,
        threshold: f32,
    ) -> StoreResult<crate::models::DuplicateCheck> {
        let query_embedding = query_embedding.to_vec();
        let query_text = query_text.to_string();
        let namespace = namespace.map(str::to_string);
        self.with_read(move |conn| {
            let query_embedding = query_embedding.as_slice();
            let query_text = query_text.as_str();
            let namespace = namespace.as_deref();
            db::check_duplicate_with_text(conn, query_embedding, query_text, namespace, threshold)
                .map_err(box_err)
        })
        .await
    }
}

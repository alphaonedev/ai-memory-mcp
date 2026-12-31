// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Core CRUD, capability, backup, link, and transaction surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use crate::models::{Memory, MemoryLink};
use crate::{
    CallerContext, Capabilities, Filter, KgBackend, StoreError, StoreResult, Transaction,
    UpdatePatch, VerifyReport, native_backup,
};

#[async_trait::async_trait]
pub trait MemoryStoreCore: Send + Sync {
    /// Capability bits advertised by this adapter. Stable across the
    /// process lifetime.
    fn capabilities(&self) -> Capabilities;

    /// Observe the active writer's commit durability for a receipt (#3555).
    ///
    /// # Errors
    /// Unsupported adapters fail closed; concrete adapters propagate observation errors.
    async fn write_durability(&self) -> StoreResult<crate::write_receipt::WriteDurability> {
        Err(StoreError::UnsupportedCapability {
            capability: "write_durability".to_owned(),
        })
    }

    /// v1.0.0 #10021 — dump every table of the store into `data` (binary
    /// COPY segments in a stable order, one snapshot) and return the manifest
    /// body to sign. Only the PostgreSQL adapter implements it; SQLite keeps
    /// its file-level backup.
    ///
    /// # Errors
    /// Adapters without a native dump fail closed with `UnsupportedCapability`.
    async fn native_backup(
        &self,
        data: std::fs::File,
    ) -> StoreResult<native_backup::NativeDumpBody> {
        drop(data);
        Err(StoreError::UnsupportedCapability {
            capability: "NATIVE_BACKUP".to_owned(),
        })
    }

    /// v1.0.0 #10021 — load a verified native backup into an empty, freshly
    /// migrated store in one transaction. The argument can only come from
    /// [`native_backup::verify_pg_backup`], so no unverified byte is written.
    ///
    /// # Errors
    /// Adapters without a native restore fail closed with `UnsupportedCapability`.
    async fn native_restore(
        &self,
        backup: native_backup::VerifiedPgBackup,
    ) -> StoreResult<native_backup::NativeRestoreReport> {
        drop(backup);
        Err(StoreError::UnsupportedCapability {
            capability: "NATIVE_RESTORE".to_owned(),
        })
    }

    /// v0.7.0.1 S75 — return the highest applied DB schema-migration
    /// version (the integer recorded in `schema_version.MAX(version)`)
    /// from the underlying store. Surfaced through
    /// `/api/v1/capabilities.db_schema_version` so operators can confirm
    /// at runtime whether a deployed daemon's DB is on the schema the
    /// binary expects. The target is whatever the `CURRENT_SCHEMA_VERSION`
    /// constant on each adapter declares (`crate::storage::migrations`
    /// for sqlite, `crate::store::postgres` for postgres) — the literal
    /// is deliberately NOT restated here, because a hand-copied number
    /// goes stale the moment the ladder advances (it read "28" against a
    /// live `CURRENT_SCHEMA_VERSION` of 87 until #2405).
    ///
    /// Default returns `0` so adapters that don't track a numeric
    /// migration ladder (a future in-memory test adapter, etc.) round-
    /// trip cleanly — clients that interpret `0` as "unknown / empty"
    /// can branch off the typed value without parsing magic strings.
    /// Adapters with real migration ladders (sqlite, postgres) MUST
    /// override this method with a live lookup against their own
    /// `schema_version` table.
    async fn schema_version(&self) -> StoreResult<i64> {
        Ok(0)
    }

    /// PR-C pg-parity (5-agent vote `4d3ea1c5`) — the knowledge-graph
    /// traversal backend this adapter resolves at connect time, surfaced
    /// through `/api/v1/capabilities.kg_backend` so operators can confirm
    /// whether a live daemon runs AGE Cypher or the recursive-CTE fallback
    /// without reading the boot log.
    ///
    /// Default is [`KgBackend::Cte`] — every SQLite deployment traverses
    /// `memory_links` via recursive CTE and has no AGE, so the default is
    /// the truth for the sqlite adapter (and any future non-AGE adapter).
    /// `PostgresStore` overrides this to return the value it detected at
    /// connect time (`age` when the `age` extension is installed, else
    /// `cte`). Sticky for the process lifetime — no per-call re-probe.
    fn kg_backend(&self) -> KgBackend {
        KgBackend::Cte
    }

    /// Store a memory. The `ctx` supplies the calling agent; the
    /// `Memory.metadata.agent_id` field is authoritative over any
    /// client-supplied value.
    async fn store(&self, ctx: &CallerContext, memory: &Memory) -> StoreResult<String>;

    /// Store a memory together with its pre-computed embedding vector.
    /// v0.7.0 Wave-3 Continuation 5 — semantic recall on postgres-
    /// backed daemons relies on `memories.embedding` being populated
    /// at write time, so `PostgresStore` overrides this to bind the vector
    /// into the INSERT.
    /// #2167 — `space` is the fingerprint of the embedding space the
    /// supplied `_embedding` lives in (the LIVE embedder's
    /// [`crate::embeddings::Embed::space_fingerprint`]). It travels in the
    /// SAME call as the vector so an adapter that persists the vector stamps
    /// its provenance atomically — a stored vector can never end up with a
    /// stale / absent stamp (the §2 same-statement rule; the write-side twin
    /// of the recall `AND embedding_space = $fp` gate). `space` MUST be
    /// `Some` whenever `_embedding` is `Some`; `None` clears both.
    ///
    /// # Errors
    ///
    /// v1.0.0 #2638 — the default is [`StoreError::UnsupportedCapability`],
    /// matching the convention every other optional method on this trait
    /// already follows. It used to forward to [`Self::store`], SILENTLY
    /// DISCARDING `embedding` + `space` — a drop of a DATA-BEARING argument
    /// that returned SUCCESS, i.e. the #2444 false-success class
    /// pre-installed and waiting for its first caller. `SqliteStore`
    /// deliberately does NOT implement it: the sqlite create funnel writes
    /// the vector out-of-band after the row lands (see
    /// `SqliteStore::store_with_embedding_no_overwrite`), and the sqlite
    /// bulk path is `handlers::bulk::bulk_create_sqlite`, which never routes
    /// here. A caller that reaches this on sqlite is misrouted, and a loud
    /// refusal is the only answer that cannot lose a vector.
    async fn store_with_embedding(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
        _embedding: Option<&[f32]>,
        _space: Option<&str>,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "STORE_WITH_EMBEDDING".to_string(),
        })
    }

    /// v1.0.0 #2771 — FAIL-CLOSED create twin of [`Self::store_with_embedding`]:
    /// identical write funnel EXCEPT a `(title, namespace)` collision is
    /// REFUSED atomically (`INSERT … ON CONFLICT DO NOTHING`) instead of
    /// upsert-merged, returning [`StoreError::Conflict`] carrying the existing
    /// row's id. This closes the probe-then-upsert lost-update on the default
    /// `on_conflict=error` HTTP create path: a second create racing into the
    /// same key between the up-front existence probe and the write can no
    /// longer silently overwrite the first writer's durable content. The
    /// `merge`/`version` dispositions keep using
    /// [`Self::store_with_embedding`]. Backends that do not implement this
    /// return [`StoreError::UnsupportedCapability`].
    async fn store_with_embedding_no_overwrite(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
        _embedding: Option<&[f32]>,
        _space: Option<&str>,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "STORE_WITH_EMBEDDING_NO_OVERWRITE".to_string(),
        })
    }

    /// v1.0.0 #2887 — RESTORE-SAFE atomic write for the reversible rollback
    /// paths (autonomy `reverse_rollback_entry_store` + curator
    /// `rollback_consolidation`). It re-stores `memory` at its OWN id under an
    /// atomic compare-and-set on the `(title, namespace)` UNIQUE key:
    ///
    /// * no row holds the key → INSERT (fresh restore);
    /// * the SAME id holds the key (e.g. a compaction-tombstoned row that still
    ///   occupies the slot) → the merge upsert fires and restores it — byte-
    ///   identical to what [`Self::store`] does for that case today;
    /// * a DIFFERENT id now owns the key → REFUSED with [`StoreError::Conflict`]
    ///   carrying the occupant's id; the foreign row is left byte-identical.
    ///
    /// This closes the probe-then-`store()` lost-update window those callers had
    /// (a concurrent writer taking the slot between the up-front
    /// `find_by_title_namespace` probe and the `store()` upsert was silently
    /// clobbered): the probe and the write are now ONE statement, so the foreign
    /// row can never be overwritten. It is deliberately NOT
    /// [`Self::store_with_embedding_no_overwrite`] (#2771 `DO NOTHING`, which
    /// refuses ANY collision) — that would refuse the legitimate same-id restore
    /// against a tombstoned row. Backends that do not implement this return
    /// [`StoreError::UnsupportedCapability`].
    ///
    /// # Errors
    ///
    /// * [`StoreError::Conflict`] when a DIFFERENT id owns the
    ///   `(title, namespace)` slot — the existing row is left byte-identical.
    /// * Otherwise the same error surface as [`Self::store`].
    async fn restore_or_conflict(
        &self,
        _ctx: &CallerContext,
        _memory: &Memory,
    ) -> StoreResult<String> {
        Err(StoreError::UnsupportedCapability {
            capability: "RESTORE_OR_CONFLICT".to_string(),
        })
    }

    /// Fetch a memory by id. Returns `NotFound` when the memory does
    /// not exist OR when the caller lacks read permission (the trait
    /// deliberately does not leak existence; adapters must fold
    /// permission denials into `NotFound`).
    async fn get(&self, ctx: &CallerContext, id: &str) -> StoreResult<Memory>;

    /// `#10732` — batch fetch memories by id with the exact visibility and
    /// lifecycle contract of [`Self::get`]. Absent or invisible ids are
    /// omitted from the returned map; non-`NotFound` backend errors propagate.
    /// Adapters with native batching (`PostgresStore`) override with a single
    /// `WHERE id = ANY($1)` query.
    async fn get_many(
        &self,
        ctx: &CallerContext,
        ids: &[String],
    ) -> StoreResult<std::collections::HashMap<String, Memory>> {
        let mut out = std::collections::HashMap::with_capacity(ids.len());
        for id in ids {
            if out.contains_key(id.as_str()) {
                continue;
            }
            match self.get(ctx, id).await {
                Ok(mem) => {
                    out.insert(id.clone(), mem);
                }
                Err(StoreError::NotFound { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// Update fields of an existing memory. Every adapter MUST
    /// preserve `metadata.agent_id` across update per Task 1.2 —
    /// see the caller-side `identity::preserve_agent_id` helper.
    async fn update(&self, ctx: &CallerContext, id: &str, patch: UpdatePatch) -> StoreResult<()>;

    /// Hard-delete a memory. Returns `NotFound` if already gone.
    async fn delete(&self, ctx: &CallerContext, id: &str) -> StoreResult<()>;

    /// List matching memories. Ordering is adapter-specific but
    /// deterministic across calls with identical `Filter`.
    async fn list(&self, ctx: &CallerContext, filter: &Filter) -> StoreResult<Vec<Memory>>;

    /// Fetch rows whose namespace begins with `prefix`, capped at
    /// `limit`. Used by event dispatch to pull the subscription mirror
    /// (`_subscriptions/<agent>`) without enumerating the whole store.
    ///
    /// The default impl preserves the historical behavior — a full
    /// [`list`](Self::list) with an in-process prefix filter — so
    /// adapters that have no cheaper path keep working unchanged. The
    /// postgres adapter overrides this with a sargable prefix query so
    /// the lookup uses the `namespace` btree index instead of
    /// seq-scanning every row on every write (the per-write dispatch
    /// hot path).
    /// List memories whose namespace starts with `prefix`, newest-
    /// priority-first, capped at `limit` MATCHES.
    ///
    /// #1625 — the old trait default applied `limit` BEFORE the prefix
    /// filter (one `list(limit)` call, then in-process `starts_with`),
    /// so on a corpus larger than `limit` it could return 0 matches
    /// that exist. There is no offset on [`Filter`], so a correct
    /// generic fallback cannot page; the default now fails LOUDLY with
    /// `UnsupportedCapability` and each adapter implements a real
    /// prefix query (PostgresStore: sargable `LIKE`; SqliteStore:
    /// offset-paged scan over `db::list`).
    async fn list_by_namespace_prefix(
        &self,
        _ctx: &CallerContext,
        _prefix: &str,
        _limit: usize,
    ) -> StoreResult<Vec<Memory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "list_by_namespace_prefix (per-adapter implementation required; #1625)"
                .to_string(),
        })
    }

    /// Keyword search (FTS-equivalent). Adapters without full-text
    /// search may return `UnsupportedCapability` and let upper
    /// layers fall back.
    async fn search(
        &self,
        ctx: &CallerContext,
        query: &str,
        filter: &Filter,
    ) -> StoreResult<Vec<Memory>>;

    /// Verify the stored memory's integrity — provenance chain,
    /// signature when present, embedding dimensionality sanity. Used
    /// during migration + sync reconciliation.
    async fn verify(&self, ctx: &CallerContext, id: &str) -> StoreResult<VerifyReport>;

    /// Begin a transaction. Adapters that lack transaction support
    /// return `UnsupportedCapability` and callers should downgrade to
    /// sequential ops.
    async fn begin_transaction(&self, _ctx: &CallerContext) -> StoreResult<Box<dyn Transaction>> {
        Err(StoreError::UnsupportedCapability {
            capability: "TRANSACTIONS".to_string(),
        })
    }

    /// Create a typed link between two memories.
    ///
    /// Always writes `attest_level = "unsigned"` — callers that want a
    /// signed write must reach for [`Self::link_signed`].
    async fn link(&self, ctx: &CallerContext, link: &MemoryLink) -> StoreResult<()>;

    /// Create a typed link signed by the supplied agent keypair.
    ///
    /// v0.7.0 F6 Gap 3 — exposes the full signed-link contract through
    /// the SAL so federation and self-signed writes do not have to dip
    /// into adapter-specific helpers (`db::create_link_signed`,
    /// `PostgresStore::link_signed`). Mirrors the H2 contract:
    /// when `keypair` is `Some(kp)` AND `kp.can_sign()`, the six
    /// signable fields are CBOR-canonicalised and signed; the resulting
    /// 64-byte signature is persisted with `attest_level = "self_signed"`
    /// and `observed_by = kp.agent_id`. Otherwise the row lands with
    /// `attest_level = "unsigned"`, `signature = NULL`, `observed_by =
    /// NULL` — the same fallback every backend already implements
    /// through [`Self::link`].
    ///
    /// Returns the resolved attestation level so callers (HTTP / MCP
    /// surfaces) can surface it in the wire response without re-querying.
    ///
    /// The default implementation forwards to [`Self::link`] and
    /// returns `"unsigned"`, preserving wire-shape parity for adapters
    /// that haven't wired the signing path yet.
    async fn link_signed(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        let _ = keypair;
        self.link(ctx, link).await?;
        Ok(crate::models::AttestLevel::Unsigned.as_str())
    }

    /// #10816 — Atomically record `winner_id supersedes loser_id`, either
    /// demote (`priority = 1, confidence = 0.1`) or archive (`archive_reason =
    /// "superseded"`, preserving edges in `archived_memory_links`) the loser,
    /// and refresh the winner's TTL inside a single database transaction.
    ///
    /// Fails closed with `UnsupportedCapability` on adapters that do not
    /// implement atomic resolve.
    async fn resolve_link_atomic(
        &self,
        ctx: &CallerContext,
        winner_id: &str,
        loser_id: &str,
        mode: crate::models::ResolveMode,
        keypair: Option<&crate::identity::keypair::AgentKeypair>,
        short_extend: i64,
        mid_extend: i64,
    ) -> StoreResult<crate::models::ResolveOutcome> {
        let _ = (
            ctx,
            winner_id,
            loser_id,
            mode,
            keypair,
            short_extend,
            mid_extend,
        );
        Err(StoreError::UnsupportedCapability {
            capability: "RESOLVE_LINK_ATOMIC".to_string(),
        })
    }

    /// #10388 / #10393 — restore one exported link: the ONE attestation rule
    /// ([`crate::store::LinkAdmission::admit`]) decides
    /// the level this destination proves, then the adapter's ONE link write
    /// lands `valid_from`, `valid_until`, `observed_by`, `signature` and the
    /// carried cids verbatim at that level, never re-signed. A forged link
    /// writes nothing and is counted in `tally`; a lowered one is counted and
    /// named in `warnings`. `gates` picks the admission gate set: an import
    /// runs the gates [`Self::link`] runs; a migration runs the gates
    /// the federation-inbound write ran before #10414 F3 (no lineage
    /// wall-clock guard: a migrate copies an acyclic graph in any order,
    /// #3435).
    ///
    /// The default refuses (fail closed): an adapter that has not wired the
    /// byte-preserving write must not fall back to a re-stamped `link`.
    async fn restore_link(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        gates: crate::LinkRestoreGates,
        tally: &mut crate::LinkAdmission,
        warnings: &mut Vec<String>,
    ) -> StoreResult<crate::LinkRestoreOutcome> {
        let _ = (ctx, link, gates, tally, warnings);
        Err(StoreError::UnsupportedCapability {
            capability: "RESTORE_LINK".to_string(),
        })
    }

    /// Enumerate every link in the store, optionally narrowed to a
    /// namespace.
    ///
    /// v0.7.0 F6 Gap 2 — required by the SAL-driven migrate so
    /// `memory_links` rows survive a cross-backend copy. Adapters
    /// stream through their own `memory_links` table and project into
    /// [`MemoryLink`]; the namespace filter, when set, matches links
    /// whose **source** memory lives in the given namespace (the same
    /// affinity SQLite's `migrate` uses for memories — links live with
    /// their source).
    ///
    /// Ordering is deterministic across calls — adapters sort by
    /// `(source_id, target_id, relation)` so a paginated migrate can
    /// resume mid-stream without losing rows.
    async fn list_links(&self, namespace: Option<&str>) -> StoreResult<Vec<MemoryLink>>;

    /// PR-C pg-parity (5-agent vote `4d3ea1c5`) — batch-resolve the
    /// STRONGEST incident-edge attestation level per memory id, over
    /// `memory_links` where the id appears as either `source_id` OR
    /// `target_id`. The SAL twin of the sqlite-only decorator
    /// [`crate::mcp::recall::latest_link_attest_level_many`], so
    /// the `Accept-Provenance: verbose` recall envelope can carry
    /// `latest_link_attest_level` on the postgres path too (the sqlite
    /// path decorates it via `decorate_memory_many`; before this method
    /// the postgres verbose branch silently dropped the field — a wire
    /// parity gap between backends).
    ///
    /// Returns a map from memory id → the best `attest_level` wire string
    /// (`"unsigned"` | `"self_signed"` | `"peer_attested"` | …) found on
    /// any incident edge; ids with no attested incident edge are ABSENT
    /// from the map (mirroring the sqlite free-fn contract). Best-effort:
    /// the default implementation returns an empty map, so a decoration
    /// lookup never blocks a recall — a backend with no link-attestation
    /// surface degrades to "no decoration" (fewer fields, never wrong
    /// fields). `SqliteStore` and `PostgresStore` override it with the
    /// live `memory_links` scan + best-of ranking.
    ///
    /// # Errors
    /// Propagates a genuine backend read failure from an overriding
    /// adapter; the default is infallible.
    async fn latest_link_attest_levels(
        &self,
        _ids: &[&str],
    ) -> StoreResult<std::collections::HashMap<String, String>> {
        Ok(std::collections::HashMap::new())
    }

    /// v0.7.0 ARCH-2 followup (FX-C2) — per-anchor edge probe. Returns
    /// every link where `anchor_id` is either the source or the target
    /// (the inbound + outbound union — same shape `db::get_links` has
    /// returned since v0.6 for the `memory_get_links` MCP tool).
    ///
    /// Replaces the audit's missing-trait reach at `links.rs:894` and
    /// `power.rs:280` so the per-anchor scan can ride the SAL trait
    /// instead of falling through to the legacy free-function path.
    /// [`Self::list_links`] is namespace-scoped, not
    /// anchor-scoped, so the two methods are complementary — list_links
    /// powers migrate/export; get_links_for_anchor powers the graph
    /// view at a specific node.
    ///
    /// Wire-shape contract (matches `db::get_links`):
    /// - `source_id`, `target_id`, `relation` populated from the row.
    /// - `created_at`, `valid_from`, `valid_until`, `observed_by`,
    ///   `attest_level` projected so the `memory_get_links` MCP tool's
    ///   docstring promise holds on both backends.
    /// - `signature` stays `None` (the verifier surface owns the bytes
    ///   blob; exposing it here would force every existing caller to
    ///   ignore a base64 blob in the response).
    ///
    /// Ordering: descending by `created_at` (most-recent edges first)
    /// to match the SQLite `db::get_links` natural ordering after the
    /// v0.7.0 issue #860 row-projection widening.
    ///
    /// Default returns `UnsupportedCapability` so adapters that don't
    /// yet wire the per-anchor probe fail loudly rather than silently
    /// degrade to an empty list (which would mask graph data loss).
    async fn get_links_for_anchor(&self, _anchor_id: &str) -> StoreResult<Vec<MemoryLink>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GET_LINKS_FOR_ANCHOR".to_string(),
        })
    }

    /// FBL-08 (v1.0.0 pre-ship 3x7) — remove the directional link(s)
    /// `source_id → target_id` from the CONFIGURED backend.
    ///
    /// Deletes every `memory_links` row matching the `(source_id,
    /// target_id)` pair (all relations between the pair — the same
    /// contract the legacy `db::delete_link` free-function has, since the
    /// `DELETE /api/v1/links` wire shape carries no relation). Returns
    /// `true` when at least one row was removed, `false` when the pair
    /// had no edge.
    ///
    /// Pre-#FBL-08 the HTTP `delete_link` handler ran `db::delete_link`
    /// against the LOCAL sqlite `app.db` even on a postgres-backed daemon
    /// — silently mutating an unrelated scratch DB while the postgres
    /// `memory_links` row (and its AGE edge) survived, and lying to the
    /// caller with `{"deleted": false}`. Routing the destructive delete
    /// through this trait method makes it hit the configured store.
    ///
    /// Default returns `UnsupportedCapability` so an adapter that has not
    /// wired the delete fails LOUD rather than silently reporting a
    /// no-op deletion (which would mask graph-topology data drift).
    async fn delete_link(
        &self,
        _ctx: &CallerContext,
        _source_id: &str,
        _target_id: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "DELETE_LINK".to_string(),
        })
    }

    /// v0.7.0 Wave-3 Continuation — adapter-specific downcast hatch.
    ///
    /// Returns the adapter as `&dyn Any` so that downstream callers
    /// holding an `Arc<dyn MemoryStore>` can recover the concrete
    /// adapter type when they need to call adapter-only helpers
    /// (e.g. `PostgresStore::list_archived` which projects from a
    /// table not yet covered by the trait surface).
    ///
    /// Default returns a unit reference; adapters override to return
    /// `self`.
    ///
    /// ARCH-15 (FX-C4-batch2, 2026-05-26): renamed from
    /// `as_any_for_postgres` to the generic `as_any`. The legacy name
    /// would have locked the hatch to today's two adapters; a future
    /// third adapter (in-memory test adapter, AGE-only path) can now
    /// override the same hook without a trait-surface rename. The
    /// `as_any_for_postgres` shim below is kept as a compat alias so
    /// any out-of-tree consumers that depended on the original name
    /// don't break at v0.7.0 — the alias is `#[deprecated]` and slated
    /// for removal in v0.8.0.
    /// Unfiltered by-id memory lookup (includes tombstoned/quarantined rows;
    /// replaces `as_any().downcast_ref` bypasses in consolidation, rewind, and
    /// route_1111 helpers — `#10830` `ARCH-05`).
    async fn get_any(&self, _id: &str) -> StoreResult<Option<Memory>> {
        Err(StoreError::UnsupportedCapability {
            capability: "GET_ANY".to_string(),
        })
    }

    /// Optimistic-concurrency `update` guarded by `expected_version` (`If-Match` /
    /// background auto-tag worker CAS — `#10830` `ARCH-05`). Returns the new
    /// persisted `version`.
    async fn update_with_expected_version(
        &self,
        ctx: &CallerContext,
        id: &str,
        patch: UpdatePatch,
        expected_version: Option<i64>,
    ) -> StoreResult<i64> {
        if expected_version.is_some() {
            return Err(StoreError::UnsupportedCapability {
                capability: "UPDATE_WITH_EXPECTED_VERSION".to_string(),
            });
        }
        self.update(ctx, id, patch).await?;
        Ok(self.get(ctx, id).await?.version)
    }

    /// Refund storage-byte growth pre-charged before a failed update (`#10830` `ARCH-05`).
    async fn refund_update_growth(&self, _owner: &str, _namespace: &str, _delta_bytes: i64) {}

    /// Like [`Self::forget`], returning the `(id, namespace)` pairs of every
    /// forgotten row so callers can fan out exact per-row deletions without
    /// downcasting (`#10830` `ARCH-05`).
    async fn forget_returning_ids(
        &self,
        _ctx: &CallerContext,
        _namespace: Option<&str>,
        _pattern: Option<&str>,
        _tier: Option<&crate::models::Tier>,
        _archive: bool,
    ) -> StoreResult<Vec<(String, String)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "FORGET_RETURNING_IDS".to_string(),
        })
    }

    fn as_any(&self) -> &dyn std::any::Any {
        &()
    }
}

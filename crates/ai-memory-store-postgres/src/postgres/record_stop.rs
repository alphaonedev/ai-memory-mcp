// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #3176 / #3758 — read a namespace's three-state standard BINDING inside
/// the caller's transaction: the ONE postgres reader behind the SET and CLEAR
/// owner gates, mirroring `storage::namespace_standard_binding` one-for-one
/// (`->>` yields the unquoted scalar as text, NULL-preserving) so the two
/// backends cannot classify the same row differently.
pub(super) async fn pg_namespace_standard_binding(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    namespace: &str,
) -> StoreResult<ai_memory_sal::NamespaceStandardBinding> {
    let meta_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM namespace_meta WHERE namespace = $1)")
            .bind(namespace)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| to_store_err("namespace_standard meta-exists", e))?;
    if !meta_exists {
        return Ok(ai_memory_sal::NamespaceStandardBinding::NoMetaRow);
    }
    let owner_row: Option<Option<String>> = sqlx::query_scalar(
        "SELECT m.metadata->>'agent_id' FROM namespace_meta nm \
         JOIN memories m ON m.id = nm.standard_id WHERE nm.namespace = $1",
    )
    .bind(namespace)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| to_store_err("namespace_standard owner pre-fetch", e))?;
    Ok(match owner_row {
        Some(owner) => ai_memory_sal::NamespaceStandardBinding::Resolved(owner),
        None => ai_memory_sal::NamespaceStandardBinding::Unresolvable,
    })
}

/// #3188 — postgres twin of `crate::storage::auto_detect_parent`. Walks the
/// `-`-truncated ancestors of `namespace` ("ai-memory-tests" → "ai-memory" →
/// "ai") and returns the FIRST ancestor that has a namespace standard bound (a
/// `namespace_meta` row with a non-NULL `standard_id`), or `None` when none do.
/// Both backends run the byte-identical prefix walk and the identical
/// "row exists with non-NULL `standard_id`" match predicate, so
/// `set_namespace_standard(.., parent = None)` binds the SAME
/// `parent_namespace` on sqlite and postgres.
///
/// # Errors
///
/// FAIL-CLOSED (parity with the sqlite twin): a genuine DB fault while probing
/// a candidate PROPAGATES as [`StoreError`] rather than being swallowed into
/// "this candidate has no standard". Swallowing a transient fault would skip a
/// governing ancestor and bind the namespace as an ungoverned ROOT — a
/// fail-OPEN governance hole. A candidate with no row (or a severed NULL row)
/// is simply "no standard here → keep walking".
pub(super) async fn pg_auto_detect_parent(
    pool: &sqlx::PgPool,
    namespace: &str,
) -> StoreResult<Option<String>> {
    let mut candidate = namespace.to_string();
    while let Some(pos) = candidate.rfind('-') {
        candidate.truncate(pos);
        if candidate.is_empty() {
            break;
        }
        let found = sqlx::query(
            "SELECT 1 FROM namespace_meta WHERE namespace = $1 AND standard_id IS NOT NULL",
        )
        .bind(candidate.as_str())
        .fetch_optional(pool)
        .await
        .map_err(|e| to_store_err("set_namespace_standard auto_detect_parent", e))?
        .is_some();
        if found {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// #2542 — one structured WARN per governance resolution that dropped a
/// cross-tenant `parent_namespace` graft on postgres. Mirrors the sqlite
/// `storage::warn_governance_graft_excluded`.
pub(super) fn pg_warn_governance_graft_excluded(resolving_for: &str, child: &str, parent: &str) {
    tracing::warn!(
        target: "ai_memory::governance::chain_graft",
        resolving_for = %resolving_for,
        child = %child,
        parent = %parent,
        "#2542: dropped a cross-tenant `parent_namespace` link from the postgres \
         governance chain — the parent namespace's standard is owned by a DIFFERENT \
         principal than the child namespace that declared the link, so its \
         governance/approver policy was NOT layered. Declare an explicit \
         same-principal parent (or re-bind) to establish legitimate inheritance."
    );
}

/// #4477 — the pool twin: the LOOKUP (`governance = false`, the trait
/// [`PostgresStore::build_namespace_chain`] contract) or the entitled-parents
/// GOVERNANCE chain, built by the one builder in `governance_chain_4477` on a
/// single pooled connection.
pub(super) async fn pg_namespace_chain(
    pool: &sqlx::PgPool,
    namespace: &str,
    governance: bool,
) -> StoreResult<Vec<String>> {
    let mut conn = pool
        .acquire()
        .await
        .map_err(|e| to_store_err("build_namespace_chain acquire", e))?;
    governance_chain_4477::build_chain_on(&mut conn, namespace, governance).await
}

/// v0.7.0 H10 / #4477 — the transaction twin: every read goes through `tx` so
/// the walk shares a snapshot with the downstream policy lookup + write.
pub(super) async fn build_namespace_chain_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    namespace: &str,
    governance: bool,
) -> StoreResult<Vec<String>> {
    governance_chain_4477::build_chain_on(tx, namespace, governance).await
}

impl PostgresStore {
    /// #1955 R45 / #3276 — SAL write-funnel gate. Fail-CLOSED fleet-wide
    /// kill switch.
    ///
    /// The record-stop is a DURABLE, fleet-wide "freeze all writes" control
    /// persisted in the `signed_events` chain, so a stop engaged by ANY
    /// daemon must freeze EVERY daemon's writes. Pre-#3276 this gate read
    /// ONLY the process-local cache seeded once at [`Self::connect`]; on the
    /// multi-pool deployment postgres exists for, a stop engaged by another
    /// daemon did NOT stop this pool's HTTP/MCP writes until it reconnected —
    /// a fail-OPEN kill switch (#3276).
    ///
    /// The gate now first runs a TTL-bounded, single-flight durable re-check
    /// ([`Self::refresh_record_stop_if_stale`]) that reconciles the cache
    /// from the chain, then evaluates the (reconciled) cache. Steady-state
    /// cost is one acquire-load per write plus, at most once per
    /// [`RECORD_STOP_REFRESH_TTL_MS`] window per process, one chain read — so
    /// a remote stop is honored within `≤ TTL + one chain-read latency`
    /// WITHOUT a reconnect and WITHOUT a per-write DB round-trip.
    ///
    /// # Errors
    ///
    /// [`StoreError::Stopped`] when the record plane is stopped;
    /// [`StoreError::SchemaAheadOfBinary`] when the cluster schema moved
    /// ahead of this binary after connect (#5035).
    pub(super) async fn gate_record_stop(&self) -> StoreResult<()> {
        self.refresh_record_stop_if_stale().await;
        ai_memory_sal::record_stop::gate_flag(&self.record_stop)?;
        // #5035 (vote 4d3ea1c5) — the schema-ahead refusal for the pool's
        // lifetime; the operator's stop above outranks it.
        self.gate_schema_live()
    }

    /// Transaction-bound twin of [`Self::gate_record_stop`] (`DATA-P0-3` /
    /// `#10830`): when the TTL refresh fires inside an already-open
    /// transaction, re-reads `signed_events` on `&mut *conn` instead of
    /// borrowing a second pooled connection (preventing `max_connections = 1`
    /// self-deadlock).
    pub(super) async fn gate_record_stop_on(
        &self,
        conn: &mut sqlx::PgConnection,
    ) -> StoreResult<()> {
        use std::sync::atomic::Ordering;
        let now_ms = record_stop_refresh_now_ms();
        let last = self.record_stop_refreshed_ms.load(Ordering::Acquire);
        if now_ms.saturating_sub(last) >= RECORD_STOP_REFRESH_TTL_MS
            && self
                .record_stop_refreshed_ms
                .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.seed_record_stop_on(&mut *conn).await;
        }
        ai_memory_sal::record_stop::gate_flag(&self.record_stop)?;
        self.gate_schema_live()
    }

    /// #3276 — TTL-bounded, single-flight durable re-check of the record-stop
    /// state for the write gate.
    ///
    /// Fast path: if the shared re-check clock was advanced within
    /// [`RECORD_STOP_REFRESH_TTL_MS`], return immediately (the caller rides
    /// the process-local cache — one atomic load, no DB round-trip).
    ///
    /// Otherwise, elect a SINGLE refresher for this window via a
    /// compare-exchange on the shared timestamp: only the writer that moves
    /// the clock forward performs the chain read; concurrent writers lose the
    /// CAS and ride the cache. This bounds the durable read to at most one per
    /// window per process (no per-write and no thundering-herd re-read).
    ///
    /// Fail-CLOSED: the reconciliation reuses [`Self::seed_record_stop`],
    /// whose read-error arm leaves the cache UNTOUCHED — so a transient chain
    /// read failure NEVER downgrades a cached STOPPED to RUNNING; it degrades
    /// to the last-known state (and the next window's elected writer retries).
    /// The clock is advanced by the elected writer regardless of read outcome
    /// so a persistent DB outage backs off to at most one probe per window
    /// (single-flight), never a retry storm.
    /// #3484 — the embed-skip derived cache (#3344) is written from the
    /// unembedded scan; under an engaged record stop the scan still reads
    /// but records nothing (best-effort semantics: a refused record is a
    /// skipped record, never an error surfaced to the scan).
    pub(super) async fn embed_skip_record_best_effort(
        &self,
        memory_id: &str,
        agent_id: &str,
        reason: ai_memory_sal::sal_embed::EmbedSkipReason,
    ) -> bool {
        if self.gate_record_stop().await.is_err() {
            return false;
        }
        super::embed_skip::record_best_effort(&self.pool, memory_id, agent_id, reason).await
    }

    /// #3484 — same gate for the amortised stale-marker walk (DELETE).
    pub(super) async fn embed_skip_prepare_scan(&self) {
        if self.gate_record_stop().await.is_err() {
            return;
        }
        super::embed_skip::prepare_scan(&self.pool, &self.embed_skip_amort).await;
    }

    pub(super) async fn refresh_record_stop_if_stale(&self) {
        use std::sync::atomic::Ordering;
        let now_ms = record_stop_refresh_now_ms();
        let last = self.record_stop_refreshed_ms.load(Ordering::Acquire);
        // Monotonic clock, but `saturating_sub` guards against any conceivable
        // skew (e.g. the saturated-now sentinel) rather than wrapping.
        if now_ms.saturating_sub(last) < RECORD_STOP_REFRESH_TTL_MS {
            return; // within TTL — ride the cache (the cheap steady-state path)
        }
        // Elect a single refresher: AcqRel on success publishes the new clock;
        // Acquire on failure observes the winner's write (CONCURRENCY-09).
        if self
            .record_stop_refreshed_ms
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return; // another concurrent writer owns this window's refresh
        }
        // Winner: re-derive the durable state and reconcile the cache. On a
        // read error `seed_record_stop` leaves the cache as-is (fail-closed).
        self.seed_record_stop().await;
        // #5035 — the same elected writer re-reads the cluster schema version.
        self.refresh_schema_observed().await;
    }

    /// #1955 R45 / #10646 G-02 — derive record-stop (+ read-freeze) state from pg `signed_events`.
    pub(super) async fn seed_record_stop(&self) {
        self.apply_record_stop_probe(self.pg_read_record_stop_state().await);
    }

    async fn seed_record_stop_on(&self, conn: &mut sqlx::PgConnection) {
        self.apply_record_stop_probe(Self::pg_read_record_stop_state_on(conn).await);
    }

    fn apply_record_stop_probe(&self, res: Result<Option<(String, bool)>, sqlx::Error>) {
        use ai_memory_sal::record_stop::{SCOPE_RECORD_AND_READ_PLANE, SCOPE_RECORD_PLANE};
        match res {
            Ok(Some((who, freeze))) => {
                let scope = if freeze {
                    SCOPE_RECORD_AND_READ_PLANE
                } else {
                    SCOPE_RECORD_PLANE
                };
                self.record_stop.engage_with_freeze(&who, scope, freeze);
            }
            Ok(None) => self.record_stop.release(),
            Err(e) => {
                tracing::warn!(target: ai_memory_security::signed_events::SIGNED_EVENTS_TRACE_TARGET, "record-stop seed read failed: {e}")
            }
        }
    }

    /// Latest stop/resume event → `Some((issued_by, freeze_reads))` when stopped, else `None`.
    pub(super) async fn pg_read_record_stop_state(
        &self,
    ) -> Result<Option<(String, bool)>, sqlx::Error> {
        let mut conn = self.pool.acquire().await?;
        Self::pg_read_record_stop_state_on(&mut conn).await
    }

    async fn pg_read_record_stop_state_on(
        conn: &mut sqlx::PgConnection,
    ) -> Result<Option<(String, bool)>, sqlx::Error> {
        use ai_memory_security::signed_events::event_types::{
            SUBSTRATE_RECORD_RESUME, SUBSTRATE_RECORD_STOP, SUBSTRATE_RECORD_STOP_FREEZE_READS,
        };
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT event_type, agent_id FROM signed_events \
             WHERE event_type IN ($1, $2, $3) \
             ORDER BY COALESCE(sequence, 0) DESC, ctid DESC LIMIT 1",
        )
        .bind(SUBSTRATE_RECORD_STOP)
        .bind(SUBSTRATE_RECORD_STOP_FREEZE_READS)
        .bind(SUBSTRATE_RECORD_RESUME)
        .fetch_optional(&mut *conn)
        .await?;
        Ok(match row {
            Some((et, who)) if et == SUBSTRATE_RECORD_STOP_FREEZE_READS => Some((who, true)),
            Some((et, who)) if et == SUBSTRATE_RECORD_STOP => Some((who, false)),
            _ => None,
        })
    }

    /// #1955 R45 / #10646 G-02 — persist + apply record-stop actuation on postgres.
    pub(super) async fn pg_actuate_record_stop(
        &self,
        engage: bool,
        issued_by: &str,
        scope: &str,
    ) -> StoreResult<bool> {
        let freeze_reads = engage && ai_memory_sal::record_stop::scope_freezes_reads(scope);
        if self.record_stop.is_stopped() == engage
            && (!engage || self.record_stop.is_reads_frozen() == freeze_reads)
        {
            return Ok(false);
        }
        let (event, now) = ai_memory_sal::record_stop::build_attestation(engage, issued_by, scope);
        let insert_row = PgSignedEventInsert {
            id: event.id.as_str(),
            agent_id: event.agent_id.as_str(),
            event_type: event.event_type.as_str(),
            payload_hash: event.payload_hash.as_slice(),
            signature: event.signature.as_deref(),
            attest_level: event.attest_level.as_str(),
            timestamp: now,
            cause_hash: None,
        };
        pg_append_signed_event_with_chain(&self.pool, insert_row)
            .await
            .map_err(|e| StoreError::BackendUnavailable {
                backend: "postgres".to_string(),
                sqlstate: None,
                detail: e.to_string(),
            })?;
        if engage {
            self.record_stop
                .engage_with_freeze(issued_by, scope, freeze_reads);
        } else {
            self.record_stop.release();
        }
        Ok(true)
    }

    /// `#10830` (`SEC-P1-5` + `PERF-P1-1`) — read-plane freeze gate riding the
    /// `#3276` single-flight TTL refresh; lock-free atomic load on the hot path.
    pub(super) async fn gate_read_freeze(&self) -> StoreResult<()> {
        self.refresh_record_stop_if_stale().await;
        ai_memory_sal::record_stop::gate_read_flag(&self.record_stop)
    }

    /// `#10830` (`SEC-P1-4`) — append a signed `swarm.circuit_breaker.tripped`
    /// audit event to PostgreSQL `signed_events` and, when
    /// `snap.auto_record_stop` is armed, engage PostgreSQL `record_stop`.
    pub(super) async fn emit_swarm_guard_trip_pg(
        &self,
        snap: &ai_memory_security::swarm_guard::TripSnapshot,
    ) -> StoreResult<()> {
        let bytes =
            ai_memory_security::swarm_guard::trip_audit_payload_bytes(snap).map_err(|e| {
                StoreError::BackendUnavailable {
                    backend: "postgres".to_string(),
                    sqlstate: None,
                    detail: format!("swarm_guard payload: {e}"),
                }
            })?;
        let now = chrono::Utc::now();
        let event = ai_memory_security::signed_events::with_daemon_signature(
            ai_memory_security::signed_events::payload_hash(&bytes),
            ai_memory_security::swarm_guard::SWARM_GUARD_ACTOR_ID.to_string(),
            ai_memory_security::signed_events::event_types::SWARM_CIRCUIT_BREAKER_TRIPPED
                .to_string(),
            now.to_rfc3339(),
            None,
        );
        pg_append_signed_event_with_chain(
            &self.pool,
            PgSignedEventInsert {
                id: event.id.as_str(),
                agent_id: event.agent_id.as_str(),
                event_type: event.event_type.as_str(),
                payload_hash: event.payload_hash.as_slice(),
                signature: event.signature.as_deref(),
                attest_level: event.attest_level.as_str(),
                timestamp: now,
                cause_hash: None,
            },
        )
        .await
        .map_err(|e| StoreError::BackendUnavailable {
            backend: "postgres".to_string(),
            sqlstate: None,
            detail: e.to_string(),
        })?;
        if snap.auto_record_stop {
            let _ = self
                .pg_actuate_record_stop(
                    true,
                    ai_memory_security::swarm_guard::SWARM_GUARD_ACTOR_ID,
                    ai_memory_sal::record_stop::SCOPE_RECORD_PLANE,
                )
                .await?;
        }
        Ok(())
    }

    /// #1955 R45 — engage/release the record-stop on postgres.
    pub(super) async fn record_stop_inner(
        &self,
        _ctx: &CallerContext,
        engage: bool,
        issued_by: &str,
        scope: &str,
    ) -> StoreResult<bool> {
        self.pg_actuate_record_stop(engage, issued_by, scope).await
    }

    pub(super) async fn clear_namespace_standard_inner(
        &self,
        ctx: &CallerContext,
        namespace: &str,
    ) -> StoreResult<bool> {
        // Wave-2 B7' — sqlite twin `db::clear_namespace_standard` gates (ERRORS-09).
        self.gate_record_stop().await?;
        // #1777 — owner gate (parity with the MCP/sqlite #929 mirror). Clearing a
        // namespace's governance standard disarms the delete/write/promote gates
        // protecting every memory in the namespace, so it must be owner-gated
        // like SET. The standard memory's owner is `metadata->>'agent_id'`;
        // refuse a clear by a different named agent (admin/bypass + unowned pass).
        //
        // #2545 — INNER JOIN through standard_id yielded no row for severed
        // (NULL) or dangling standard_ids, which skipped the gate. When a
        // namespace_meta row exists but the standard is unresolvable, refuse
        // (non-bypass) so clear cannot disarm fail-closed governance.
        // #3176 — the DECISION now lives once in
        // `crate::store::authorize_clear_namespace_standard`; this adapter
        // only READS the three-state binding. Pre-#3176 the whole gate was
        // inline HERE and had no sqlite twin at the SAL layer, so a
        // trait-routed sqlite caller could disarm a namespace pg protects.
        // Both adapters now share the predicate AND the refusal strings.
        //
        // #2704-F2 (CB-18, CWE-284) — the INNER JOIN through `standard_id`
        // yields NO row for a severed (NULL) or dangling `standard_id`, and a
        // row with a SQL-NULL `agent_id` when the standard memory exists but
        // is UNOWNED. `.flatten()` collapsed BOTH into `None`, so an unowned
        // standard was misclassified as unresolvable and REFUSED — making a
        // legacy pre-#929 / federated / non-object-metadata pg standard
        // un-clearable by a non-bypass caller. `Option<Option<String>>`
        // (outer = row-presence, inner = agent_id NULL-ness) keeps the two
        // states separable, which is exactly what
        // `NamespaceStandardBinding` encodes.
        // Fable #3237 item 5 — owner read + DELETE in ONE tx (TOCTOU).
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("clear_namespace_standard begin", e))?;
        if !ctx.bypass_visibility {
            // #3758 — the ONE postgres binding reader, shared with the SET gate.
            let binding = pg_namespace_standard_binding(&mut tx, namespace).await?;
            ai_memory_sal::authorize_clear_namespace_standard(ctx, namespace, &binding)?;
        }
        let pg_ra_rt = self.row_attest_runtime();
        let ra_old_ns = if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            row_attest_pg::read_pg_row_by_text_pk_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                &[namespace],
            )
            .await?
        } else {
            None
        };
        let rows_affected = sqlx::query("DELETE FROM namespace_meta WHERE namespace = $1")
            .bind(namespace)
            .execute(&mut *tx)
            .await
            .map_err(|e| to_store_err(ai_memory_core::OP_CLEAR_NAMESPACE_STANDARD, e))?
            .rows_affected();
        if rows_affected > 0
            && let Some(ref rt) = pg_ra_rt
            && let Some(ref old_ns) = ra_old_ns
        {
            Self::attest_pg_row_delete_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_NAMESPACE_META,
                old_ns,
            )
            .await?;
        }
        let anchor = if rows_affected > 0 {
            // #10830 (`S3-P1-2`) — atomic in-tx `namespace_meta.standard_cleared` audit row.
            lease_audit_7098::append_op_audit_in_tx(
                &mut tx,
                ai_memory_security::signed_events::event_types::NAMESPACE_STANDARD_CLEARED,
                ctx.effective_principal(),
                &[namespace],
            )
            .await
            .map_err(|e| to_store_err("clear_namespace_standard audit", e))?
        } else {
            ai_memory_security::governance::audit::PendingAuditAnchor::none()
        };
        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("clear_namespace_standard commit", e))?;
        Ok(rows_affected > 0)
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

impl PostgresStore {
    /// v0.7.0 issue #860 — Postgres twin of
    /// [`crate::storage::get_links`] expanded to surface the four
    /// temporal-validity + attestation columns
    /// (`valid_from`, `valid_until`, `observed_by`, `attest_level`)
    /// the `memory_get_links` MCP tool's docstring promises.
    ///
    /// Returns up to [`ai_memory_core::models::vocab::GET_LINKS_MAX_LIMIT`]
    /// link rows where `id` is either source OR target, ordered most-recent
    /// first (`created_at DESC`) and projecting the full row shape so the read
    /// path matches [`Self::get_links_for_anchor_inner`] and SQLite
    /// `db::get_links` byte-for-byte.
    pub async fn get_links(&self, id: &str) -> StoreResult<Vec<MemoryLink>> {
        let limit =
            i64::try_from(ai_memory_core::models::vocab::GET_LINKS_MAX_LIMIT).unwrap_or(1_000);
        let rows = sqlx::query(
            "SELECT source_id, target_id, relation, created_at,
                    valid_from, valid_until, observed_by,
                    COALESCE(attest_level, 'unsigned') AS attest_level
             FROM memory_links
             WHERE source_id = $1 OR target_id = $1
             ORDER BY created_at DESC
             LIMIT $2",
        )
        .bind(id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| to_store_err("get_links", e))?;

        rows.iter()
            .map(|r| {
                let created_at: DateTime<Utc> = r
                    .try_get(field_names::CREATED_AT)
                    .map_err(|e| to_store_err(READ_CREATED_AT, e))?;
                let valid_from: Option<DateTime<Utc>> = r
                    .try_get(field_names::VALID_FROM)
                    .map_err(|e| to_store_err(READ_VALID_FROM, e))?;
                let valid_until: Option<DateTime<Utc>> = r
                    .try_get(field_names::VALID_UNTIL)
                    .map_err(|e| to_store_err(READ_VALID_UNTIL, e))?;
                let observed_by: Option<String> = r
                    .try_get(field_names::OBSERVED_BY)
                    .map_err(|e| to_store_err(READ_OBSERVED_BY, e))?;
                let attest_level: String = r
                    .try_get(field_names::ATTEST_LEVEL)
                    .map_err(|e| to_store_err(READ_ATTEST_LEVEL, e))?;
                let relation_str: String = r
                    .try_get("relation")
                    .map_err(|e| to_store_err(READ_RELATION, e))?;
                Ok(MemoryLink {
                    source_id: r
                        .try_get("source_id")
                        .map_err(|e| to_store_err(READ_SOURCE_ID, e))?,
                    target_id: r
                        .try_get("target_id")
                        .map_err(|e| to_store_err(READ_TARGET_ID, e))?,
                    relation: ai_memory_core::models::MemoryLinkRelation::from_str(&relation_str)
                        .unwrap_or_default(),
                    created_at: created_at.to_rfc3339(),
                    // `signature` is intentionally NOT surfaced through
                    // the get_links read path — that bytes-on-the-wire
                    // surface is the verifier's concern
                    // (`LinkVerifyRecord`), and exposing it here would
                    // force the JSON response to carry a base64 blob
                    // every existing caller would have to ignore.
                    signature: None,
                    valid_from: valid_from.map(|t| t.to_rfc3339()),
                    valid_until: valid_until
                        .map(ai_memory_core::models::sal_pure::render_valid_until_stamp),
                    observed_by,
                    attest_level: Some(attest_level),
                    source_cid: None,
                    target_cid: None,
                })
            })
            .collect()
    }

    /// Common implementation for [`PostgresStore::link`] +
    /// [`PostgresStore::link_signed`]. Mirrors SQLite's
    /// `db::create_link_signed` byte-for-byte: when `keypair` carries a
    /// usable private key, the canonical-CBOR-signed bytes land in
    /// `memory_links.signature` with `attest_level = "self_signed"` and
    /// `observed_by = kp.agent_id`; otherwise the row is unsigned.
    ///
    /// Idempotent on the `(source_id, target_id, relation)` unique key
    /// — duplicate writes collapse via `ON CONFLICT … DO NOTHING` so a
    /// migrate replay doesn't error on already-shipped links.
    ///
    /// Returns the resolved attestation level so the trait surfaces
    /// (`link_signed`) can pass it back to upper layers without
    /// re-querying.
    /// #1568 (H1 residual) — postgres twin of the sqlite pre-link
    /// gates (`db::create_link_signed` → `db::validate_link_pre_create`).
    /// Pre-fix the postgres SAL link path performed FK pre-flight only,
    /// so a postgres-backed daemon accepted link writes ungoverned.
    ///
    /// Pass 1 (reflects_on cycle gate): pre-fetches the bounded
    /// `reflects_on` subgraph reachable forward from the proposed
    /// target via a recursive CTE, then runs the SHARED
    /// backend-agnostic walker
    /// ([`crate::kg::cycle_check::would_create_reflection_cycle_with`])
    /// over the in-memory adjacency — identical BFS semantics (visited
    /// set, fail-CLOSED on depth-ceiling truncation) to the sqlite
    /// path, with the same namespace-scoped
    /// `effective_max_reflection_depth` cap. The CTE is bounded at
    /// [`crate::kg::cycle_check::walk_bound`], which by construction
    /// covers every node the walker can explore, so the prefetch
    /// cannot under-feed the walk.
    ///
    /// Pass 2 (K9 governance gate): the SHARED
    /// [`crate::storage::evaluate_link_permission`] free fn — the same
    /// `Permissions::evaluate` pipeline `validate_link_pre_create`
    /// consults on sqlite, with Ask treated as Deny at the storage
    /// layer.
    ///
    /// Wire shapes: cycle → [`StoreError::LinkRefused`] (HTTP 409 via
    /// `store_err_to_response`, body message byte-identical to
    /// sqlite's `StorageError::LinkReflectionCycle` Display); deny →
    /// [`StoreError::PermissionDenied`] (HTTP 403, reason carries the
    /// canonical `LINK_PERMISSION_DENIED_ERR_PREFIX`). The federation
    /// inbound path (`apply_remote_link`) is intentionally NOT routed
    /// through this gate — it mirrors sqlite's `create_link_inbound`
    /// peer-attested posture, tracked separately.
    pub(super) async fn validate_link_pre_create_pg(
        &self,
        conn: &mut sqlx::PgConnection,
        ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<()> {
        // #3194 — K9 is evaluated for the CALLER principal, not the
        // daemon keypair the handler threads in for signing. Pre-fix
        // this used `keypair.map_or("system", |kp| kp.agent_id)`, so
        // every tenant HTTP link was judged as the daemon identity.
        // Federation/admin (`ctx.bypass_visibility`) keeps the prior
        // keypair-or-"system" fallback so inbound apply and operator
        // lanes stay byte-identical. Tenant writes use
        // `ctx.effective_principal()`.
        let caller_principal = ctx.effective_principal();
        let keypair_or_system = keypair.map_or("system", |kp| kp.agent_id.as_str());
        let agent_id_for_eval = if ctx.bypass_visibility {
            keypair_or_system
        } else {
            caller_principal
        };

        // The source memory's namespace scopes both gates (matches the
        // sqlite/MCP choice). A missing source falls back to the
        // default namespace — the FK pre-flight in `link_internal`
        // surfaces the missing-memory error after this returns.
        //
        // #3194 — fold the source-owner columns into this ONE query
        // rather than a second round-trip. The sqlite #941 four-way
        // predicate (owner / inbox-target / empty-legacy / daemon
        // sentinel) runs below; a missing source skips the owner gate
        // so the later FK pre-flight still names the missing memory
        // (an owner-gate 403 on a missing id would be an existence
        // oracle).
        // #3124 — the owner stamp is classified by the ONE definition
        // (`jsonb_typeof` tells an unstamped row from a malformed one).
        let source_row: Option<(String, Option<String>, Option<String>, Option<String>)> =
            sqlx::query_as(
                "SELECT namespace, jsonb_typeof(metadata->'agent_id'), metadata->>'agent_id', \
                 metadata->>'target_agent_id' \
                 FROM memories WHERE id = $1 FOR UPDATE",
            )
            .bind(&link.source_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(|e| to_store_err("resolve link source namespace", e))?;
        if !ctx.bypass_visibility
            && let Some((_, ref owner_type, ref owner, ref inbox)) = source_row
        {
            let stamp = ai_memory_security::identity::owner_stamp::OwnerStamp::of_pg(
                owner_type.as_deref(),
                owner.as_deref(),
            );
            let source_owner = stamp.owner_for_display();
            let source_inbox = inbox.as_deref().unwrap_or("");
            let admitted = caller_principal
                == ai_memory_security::identity::sentinels::DAEMON_PRINCIPAL
                || stamp.is_owned_by(caller_principal)
                || (!stamp.is_unstamped()
                    && !source_inbox.is_empty()
                    && source_inbox == caller_principal)
                || (stamp.is_unstamped()
                    && ai_memory_security::identity::owner_stamp::admit_unstamped(
                        ai_memory_security::identity::owner_stamp::MutationSite::postgres(
                            ai_memory_security::identity::owner_stamp::funnel::LINK,
                        ),
                        &link.source_id,
                        caller_principal,
                    ));
            if !admitted {
                tracing::warn!(
                    target: ai_memory_core::models::layer_consts::AUTHZ_TRACE_TARGET,
                    "postgres link 403: caller {caller_principal} != source owner \
                     {source_owner} (source_id={})",
                    link.source_id
                );
                return Err(StoreError::PermissionDenied {
                    action: "memory_link".to_string(),
                    target: link.source_id.clone(),
                    reason: ai_memory_core::errors::msg::CALLER_NOT_SOURCE_MEMORY_OWNER.to_string(),
                });
            }
        }
        let link_ns = source_row
            .as_ref()
            .map(|(ns, _, _, _)| ns.clone())
            .unwrap_or_else(|| ai_memory_core::DEFAULT_NAMESPACE.to_string());

        // Pass 0: v0.9.0 G13-mem (#1859) — lineage-DAG acyclicity guard
        // (postgres twin of the sqlite `validate_link_pre_create` Pass 0).
        // When the master flag is on and the relation is in the provenance
        // set P, reject a FORWARD (older -> newer) edge on a STRICT chrono
        // `>` compare of the endpoints' `created_at` (COND 4). An absent
        // endpoint defers to `link_internal`'s FK pre-flight; federation
        // inbound (`apply_remote_link`) does not route through this gate,
        // matching the sqlite `is_federation_import` bypass (clock skew).
        //
        // #3041 pg-twin — on an EXACT tie (equal instant) wall-clock cannot
        // order a same-batch pair, so a bare `target_at > source_at` was
        // `false` and SILENTLY ADMITTED the edge with NO structural check —
        // the fail-open twin of the sqlite #3041 fix. The EQUAL case now
        // falls back to the bounded, fail-CLOSED structural ancestor walk
        // (`lineage_would_close_cycle_pg`) and refuses ONLY the cycle-closing
        // edge; a clean same-batch DAG edge is still admitted.
        if ai_memory_security::config::lineage_dag_enabled() && link.relation.is_lineage() {
            let stamps: Vec<(String, chrono::DateTime<chrono::Utc>)> =
                sqlx::query_as("SELECT id, created_at FROM memories WHERE id = $1 OR id = $2")
                    .bind(&link.source_id)
                    .bind(&link.target_id)
                    // #8890 — on the link's own transaction, so a promote
                    // clone written earlier in the SAME tx is visible here
                    // (on the pool it was invisible and the guard skipped).
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| to_store_err("lineage guard created_at fetch", e))?;
            let source_at = stamps
                .iter()
                .find(|(id, _)| *id == link.source_id)
                .map(|(_, at)| *at);
            let target_at = stamps
                .iter()
                .find(|(id, _)| *id == link.target_id)
                .map(|(_, at)| *at);
            if let (Some(source_at), Some(target_at)) = (source_at, target_at) {
                // Mirror the sqlite three-arm decision. The O(1) strict-instant
                // fast paths are UNCHANGED: Greater -> reject the forward
                // (older -> newer) edge; Less -> admit the proper child ->
                // parent edge. Only the EQUAL-instant case changes (#3041).
                let refuse = match target_at.cmp(&source_at) {
                    std::cmp::Ordering::Greater => true,
                    std::cmp::Ordering::Less => false,
                    std::cmp::Ordering::Equal => {
                        Self::lineage_would_close_cycle_pg_on(
                            &mut *conn,
                            &link.source_id,
                            &link.target_id,
                        )
                        .await
                    }
                };
                if refuse {
                    return Err(StoreError::LinkRefused {
                        // Byte-identical wire body to the sqlite guard (the
                        // LINK_CYCLE_ERR_PREFIX envelope, HTTP 409).
                        detail: ai_memory_sal::sal_types::storage_error::StorageError::LinkReflectionCycle {
                            source_id: link.source_id.clone(),
                            target_id: link.target_id.clone(),
                        }
                        .to_string(),
                    });
                }
            }
        }

        // Pass 1: cycle gate — only `reflects_on` participates in the
        // DAG invariant; the other relations may legally form cycles.
        if link.relation == ai_memory_core::models::MemoryLinkRelation::ReflectsOn {
            let max_depth = self
                .resolve_governance_policy_on(&mut *conn, &link_ns)
                .await?
                .unwrap_or_default()
                .effective_max_reflection_depth();
            let bound = ai_memory_core::kg::cycle_check::walk_bound(max_depth);

            let rows: Vec<(String, String)> = sqlx::query_as(
                "WITH RECURSIVE walk(source_id, target_id, depth) AS (
                     SELECT ml.source_id, ml.target_id, 1
                     FROM memory_links ml
                     WHERE ml.source_id = $1 AND ml.relation = $3
                   UNION
                     SELECT ml.source_id, ml.target_id, w.depth + 1
                     FROM memory_links ml
                     JOIN walk w ON ml.source_id = w.target_id
                     WHERE ml.relation = $3 AND w.depth < $2
                 )
                 SELECT source_id, target_id FROM walk",
            )
            .bind(&link.target_id)
            .bind(i64::from(bound))
            .bind(ai_memory_core::models::MemoryLinkRelation::ReflectsOn.as_str())
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| to_store_err("cycle-check subgraph fetch", e))?;

            let mut adjacency: std::collections::HashMap<String, Vec<String>> =
                std::collections::HashMap::new();
            for (src, dst) in rows {
                adjacency.entry(src).or_default().push(dst);
            }
            let result = ai_memory_core::kg::cycle_check::would_create_reflection_cycle_with::<
                std::convert::Infallible,
            >(&link.source_id, &link.target_id, max_depth, &mut |node| {
                Ok(adjacency.get(node).cloned().unwrap_or_default())
            })
            .unwrap_or_else(|never| match never {});
            if result.would_cycle {
                return Err(StoreError::LinkRefused {
                    // Reuse the sqlite typed envelope's Display so the
                    // wire body is byte-identical across backends.
                    detail:
                        ai_memory_sal::sal_types::storage_error::StorageError::LinkReflectionCycle {
                            source_id: link.source_id.clone(),
                            target_id: link.target_id.clone(),
                        }
                        .to_string(),
                });
            }
        }

        // Pass 2: K9 governance gate (shared free fn — see
        // `crate::storage::evaluate_link_permission`).
        ai_memory_sal::sal_workflows::evaluate_link_permission(
            &link_ns,
            &link.source_id,
            &link.target_id,
            link.relation.as_str(),
            agent_id_for_eval,
        )
        .map_err(|se| StoreError::PermissionDenied {
            action: "memory_link".to_string(),
            target: link_ns.clone(),
            reason: se.to_string(),
        })?;
        Ok(())
    }

    pub(super) async fn link_internal(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        keypair: Option<&ai_memory_security::identity::keypair::AgentKeypair>,
    ) -> StoreResult<&'static str> {
        self.gate_record_stop().await?;
        self.link_write_pg(ctx, link, PgLinkWrite::Sign(keypair))
            .await
            .map(|(level, _)| level)
    }

    /// The ONE Postgres `memory_links` write: a fresh link signed (or not)
    /// with the local keypair, or (#10388 / #10393) a restored link whose
    /// level the destination already proved and whose signature,
    /// `observed_by`, validity window and carried cids land verbatim.
    /// Returns the stored level and what the write did: `Written`, or, when
    /// the natural key was already held, whether the stored row equals the
    /// bound row (#10414 V-1; the stored row is never updated, V-3), or
    /// `Refused` for a restored link with no `created_at` (N-1).
    pub(super) async fn link_write_pg(
        &self,
        ctx: &CallerContext,
        link: &MemoryLink,
        write: PgLinkWrite<'_>,
    ) -> StoreResult<(
        &'static str,
        ai_memory_sal::sal_portability::link_restore_pure::LinkWrite,
    )> {
        self.gate_record_stop().await?;
        // #1568 (H1 residual) — run the same pre-link gates the sqlite
        // `db::create_link_signed` path runs (reflects_on cycle
        // invariant + K9 governance) BEFORE any FK pre-flight or write.
        // #3194 threads `ctx` so the source-owner gate + K9 principal
        // are the CALLER, not the discarded `_ctx` / daemon keypair.
        // Fable #3243 item 2: begin the write tx FIRST so the owner
        // probe is FOR UPDATE on the same snapshot the INSERT commits.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin link tx", e))?;
        let (attest_level, outcome, audit_anchor) =
            self.link_internal_in_tx(&mut tx, ctx, link, write).await?;
        pg_commit_and_emit(tx, audit_anchor)
            .await
            .map_err(|e| to_store_err("commit link tx", e))?;

        Ok((attest_level, outcome))
    }

    /// #8890 / #7093 — `link_internal`'s body on a caller-owned transaction:
    /// endpoint locks, pre-create gates, FK pre-flight, insert, #7095 atomic
    /// audit row and AGE projection, in that order. The caller begins and
    /// commits `tx` (via [`pg_commit_and_emit`] with the returned anchor).
    #[allow(clippy::too_many_lines)]
    pub(super) async fn link_internal_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        ctx: &CallerContext,
        link: &MemoryLink,
        write: PgLinkWrite<'_>,
    ) -> StoreResult<(
        &'static str,
        ai_memory_sal::sal_portability::link_restore_pure::LinkWrite,
        ai_memory_security::governance::audit::PendingAuditAnchor,
    )> {
        let keypair = match write {
            PgLinkWrite::Sign(keypair) => keypair,
            PgLinkWrite::Restore(..) => None,
        };
        self.gate_record_stop_on(&mut **tx).await?;
        // #4210 — both endpoints in ascending id order BEFORE the gate's source
        // `FOR UPDATE` and the INSERT's FK key-share on the target.
        let ends = lock_order_4209::link_endpoint_locks(&link.source_id, &link.target_id);
        lock_order_4209::lock_memories_in_id_order(tx, &ends)
            .await
            .map_err(|e| to_store_err("lock link endpoints", e))?;
        // #10414 F3: a migrated link runs the gate set the federation-inbound
        // write (`apply_remote_link_inner`) ran for it before: record stop,
        // endpoint locks and the FK pre-flight, no K9 or lineage gate.
        match write {
            PgLinkWrite::Sign(_)
            | PgLinkWrite::Restore(
                _,
                ai_memory_sal::sal_portability::link_restore_pure::LinkRestoreGates::Import,
            ) => {
                self.validate_link_pre_create_pg(&mut **tx, ctx, link, keypair)
                    .await?;
            }
            PgLinkWrite::Restore(
                _,
                ai_memory_sal::sal_portability::link_restore_pure::LinkRestoreGates::Migration,
            ) => {}
        }

        // #8890 — the FK pre-flight and cid reads below run on `tx`, so an
        // endpoint written earlier in the caller's transaction (the vertical
        // promote clone) is seen.
        // FK pre-flight — mirror SQLite's explicit existence check so
        // the error message names the missing memory rather than
        // surfacing a raw `pg_class` constraint violation. Both
        // adapters now agree on the wire-shape for this failure mode.
        let source_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM memories WHERE id = $1)")
                .bind(&link.source_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| to_store_err("check source memory", e))?;
        if !source_exists {
            return Err(StoreError::InvalidInput {
                detail: format!("source memory not found: {}", link.source_id),
            });
        }
        let target_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM memories WHERE id = $1)")
                .bind(&link.target_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| to_store_err("check target memory", e))?;
        if !target_exists {
            return Err(StoreError::InvalidInput {
                detail: format!("target memory not found: {}", link.target_id),
            });
        }

        // Resolve `created_at` / `valid_from`. Mirrors SQLite — both
        // columns get the current wall-clock when the caller did not
        // supply explicit values on the input record. Federation
        // replays (peer-attested links) carry their own stamps so we
        // honour them when present so signatures still verify.
        let to_clock_err =
            |e: ai_memory_core::models::write_clock::WriteClockError| StoreError::IntegrityFailed {
                detail: e.to_string(),
            };
        let now_clock =
            ai_memory_core::models::write_clock::WriteClock::now().map_err(to_clock_err)?;

        // #10414 N-1: a restored link with no `created_at` is refused with
        // the exact reason the SQLite write gives; it never lands "now". The
        // open transaction is dropped unwritten.
        let created_at_clock = match (link.created_at.is_empty(), write) {
            (true, PgLinkWrite::Restore(..)) => {
                return Ok((
                    ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                    ai_memory_sal::sal_portability::link_restore_pure::LinkWrite::Refused(
                        ai_memory_sal::sal_portability::link_restore_pure::LINK_NO_CREATED_AT,
                    ),
                    ai_memory_security::governance::audit::PendingAuditAnchor::none(),
                ));
            }
            (true, PgLinkWrite::Sign(_)) => now_clock,
            (false, _) => ai_memory_core::models::write_clock::WriteClock::from_caller(
                ai_memory_core::models::field_names::CREATED_AT,
                &link.created_at,
            )
            .map_err(to_clock_err)?,
        };
        // #10388 — a restored link keeps an absent valid_from absent; a fresh
        // link stamps now, as before.
        let valid_from_clock = match (link.valid_from.as_deref(), write) {
            (Some(s), PgLinkWrite::Restore(..)) => Some(
                ai_memory_core::models::write_clock::WriteClock::from_caller(
                    ai_memory_core::models::field_names::VALID_FROM,
                    s,
                )
                .map_err(to_clock_err)?,
            ),
            (Some(s), PgLinkWrite::Sign(_)) if !s.is_empty() => Some(
                ai_memory_core::models::write_clock::WriteClock::from_caller(
                    ai_memory_core::models::field_names::VALID_FROM,
                    s,
                )
                .map_err(to_clock_err)?,
            ),
            (_, PgLinkWrite::Sign(_)) => Some(now_clock),
            (None, PgLinkWrite::Restore(..)) => None,
        };
        let valid_until_clock = match (link.valid_until.as_deref(), write) {
            (Some(s), PgLinkWrite::Restore(..)) => Some(
                ai_memory_core::models::write_clock::WriteClock::from_caller(
                    ai_memory_core::models::field_names::VALID_UNTIL,
                    s,
                )
                .map_err(to_clock_err)?,
            ),
            (Some(s), PgLinkWrite::Sign(_)) if !s.is_empty() => Some(
                ai_memory_core::models::write_clock::WriteClock::from_caller(
                    ai_memory_core::models::field_names::VALID_UNTIL,
                    s,
                )
                .map_err(to_clock_err)?,
            ),
            _ => None,
        };

        // v0.7.0.1 G3 / #10430 — WriteClock folds leap seconds, checks
        // RFC3339_YEARS (0000..=9999), enforces the 64-byte cap, and floors
        // to microsecond precision BEFORE signing and committing so the
        // CBOR pre-image survives both SQLite and PostgreSQL round-trips.
        let created_at_dt = created_at_clock.instant();
        let valid_from_dt =
            valid_from_clock.map(ai_memory_core::models::write_clock::WriteClock::instant);
        let valid_until_dt =
            valid_until_clock.map(ai_memory_core::models::write_clock::WriteClock::instant);
        let created_at_str = created_at_clock.canonical();
        let valid_from_str =
            valid_from_clock.map(ai_memory_core::models::write_clock::WriteClock::canonical);
        let valid_until_str =
            valid_until_clock.map(ai_memory_core::models::write_clock::WriteClock::canonical);

        // Branch on the keypair: signed vs. unsigned. The signed path
        // computes the canonical CBOR + Ed25519 signature BEFORE the
        // INSERT so a CBOR/sign failure surfaces as a clean error
        // rather than a half-written row. This is the same ordering
        // SQLite uses (see `db::create_link_signed`).
        let (signature, attest_level, observed_by_col): (
            Option<Vec<u8>>,
            &'static str,
            Option<String>,
        ) = match (write, keypair) {
            // #10388 — the restored bytes, at the level this destination
            // proved (`reconcile_imported_link_attestation`), never re-signed.
            (PgLinkWrite::Restore(level, _), _) => (
                link.signature.clone(),
                level.as_str(),
                link.observed_by.clone(),
            ),
            (PgLinkWrite::Sign(_), Some(kp)) if kp.can_sign() => {
                let signable = ai_memory_security::identity::sign::SignableLink {
                    src_id: &link.source_id,
                    dst_id: &link.target_id,
                    relation: link.relation.as_str(),
                    observed_by: Some(kp.agent_id.as_str()),
                    created_at: Some(created_at_str.as_str()),
                    valid_from: valid_from_str.as_deref(),
                    valid_until: valid_until_str.as_deref(),
                };
                let sig = ai_memory_security::identity::sign::sign(kp, &signable).map_err(|e| {
                    StoreError::IntegrityFailed {
                        detail: format!("sign link: {e}"),
                    }
                })?;
                (
                    Some(sig),
                    ai_memory_core::models::AttestLevel::SelfSigned.as_str(),
                    Some(kp.agent_id.clone()),
                )
            }
            _ => (
                None,
                ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                None,
            ),
        };

        // v0.9.0 G13-mem (#1859) — populate the lineage-DAG cid mirror
        // columns with each endpoint's schema-v74 `memories.cid` at
        // link-creation time (postgres twin of the `db::create_link_signed`
        // stamp). Gated on `lineage_dag_enabled()`: when OFF the pair binds
        // NULL, byte-identical to the legacy row shape. The cids are NOT in
        // the Ed25519 `SignableLink` preimage (COND 2 — advisory columns,
        // not attested claims).
        // #10386 + #8890 + #9487 — `link_internal_in_tx` writes exclusively to
        // live `memory_links` after the `memories` FK pre-flight above (which
        // already refuses absent/archived endpoints with `InvalidInput`). When
        // a restored link carries a `source_cid` or `target_cid`, verify it
        // against the live endpoint's stored `memories.cid` on `tx`: a mismatch
        // (or a live row with NULL `cid`) refuses the link fail-closed rather
        // than storing an unchecked unsigned mirror over local truth. A
        // matching carried cid is kept whatever `lineage_dag_enabled()` says;
        // an uncarried cid backfills from `memories.cid` on `tx` when the DAG
        // is on, else NULL.
        let (carried_source_cid, carried_target_cid) = match write {
            PgLinkWrite::Restore(..) => (link.source_cid.clone(), link.target_cid.clone()),
            PgLinkWrite::Sign(_) => (None, None),
        };
        let source_cid = match carried_source_cid {
            Some(cid) => {
                let stored: Option<Option<String>> =
                    sqlx::query_scalar::<_, Option<String>>(SQL_SELECT_CID_BY_ID)
                        .bind(&link.source_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(|e| to_store_err(ERR_READ_SOURCE_CID, e))?;
                match stored {
                    None => Some(cid),
                    Some(Some(ref s)) if s == &cid => Some(cid),
                    Some(_) => {
                        return Ok((
                            ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                            ai_memory_sal::sal_portability::link_restore_pure::LinkWrite::Refused(
                                ai_memory_sal::sal_portability::link_restore_pure::LINK_SOURCE_CID_MISMATCH,
                            ),
                            ai_memory_security::governance::audit::PendingAuditAnchor::none(),
                        ));
                    }
                }
            }
            None if ai_memory_security::config::lineage_dag_enabled() => {
                sqlx::query_scalar::<_, Option<String>>(SQL_SELECT_CID_BY_ID)
                    .bind(&link.source_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(|e| to_store_err(ERR_READ_SOURCE_CID, e))?
                    .flatten()
            }
            None => None,
        };
        let target_cid = match carried_target_cid {
            Some(cid) => {
                let stored: Option<Option<String>> =
                    sqlx::query_scalar::<_, Option<String>>(SQL_SELECT_CID_BY_ID)
                        .bind(&link.target_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(|e| to_store_err("read target cid", e))?;
                match stored {
                    None => Some(cid),
                    Some(Some(ref s)) if s == &cid => Some(cid),
                    Some(_) => {
                        return Ok((
                            ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                            ai_memory_sal::sal_portability::link_restore_pure::LinkWrite::Refused(
                                ai_memory_sal::sal_portability::link_restore_pure::LINK_TARGET_CID_MISMATCH,
                            ),
                            ai_memory_security::governance::audit::PendingAuditAnchor::none(),
                        ));
                    }
                }
            }
            None if ai_memory_security::config::lineage_dag_enabled() => {
                sqlx::query_scalar::<_, Option<String>>(SQL_SELECT_CID_BY_ID)
                    .bind(&link.target_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(|e| to_store_err("read target cid", e))?
                    .flatten()
            }
            None => None,
        };

        // v0.7.0.1 G4 — wrap the SQL `INSERT INTO memory_links` write
        // and the AGE `memory_graph` projection MERGE in a single
        // transaction so a successful link write never leaves a
        // stale AGE projection that would surface as an empty result
        // on the AGE Cypher readers `kg_query`/`kg_timeline` (HALT
        // v0.7.0 R1 S65; `find_paths` reads `memory_links` via the CTE
        // and is unaffected). When the
        // adapter resolved the CTE backend at connect time the AGE
        // branch is a no-op — the recursive-CTE path reads from
        // `memory_links` directly. The tx was opened before the owner
        // probe so this INSERT commits on the same snapshot.

        // ON CONFLICT … DO NOTHING gives idempotent migrate replays:
        // re-shipping a link the destination already holds collapses
        // to a no-op. The row's existing `signature` / `attest_level`
        // are preserved, so a self-signed write is never silently
        // demoted to unsigned by a subsequent unsigned replay.
        // #10414 (3-agent vote (71472661) V-1, V-3): the row as bound, for
        // the stored-row comparison when the conflict clause ignores it.
        let bound = ai_memory_sal::sal_portability::link_restore_pure::LinkRowColumns {
            created_at: Some(created_at_str.clone()),
            valid_from: valid_from_str.clone(),
            valid_until: valid_until_str.clone(),
            observed_by: observed_by_col.clone(),
            signature: signature.clone(),
            attest_level: Some(attest_level.to_string()),
            source_cid: source_cid.clone(),
            target_cid: target_cid.clone(),
            archived_at: None,
        };
        let pg_ra_rt = self.row_attest_runtime();
        if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(tx).await?;
        }
        let insert_res = sqlx::query(
            "INSERT INTO memory_links
                 (source_id, target_id, relation, created_at, valid_from,
                  valid_until, signature, attest_level, observed_by,
                  source_cid, target_cid)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT (source_id, target_id, relation) DO NOTHING",
        )
        .bind(&link.source_id)
        .bind(&link.target_id)
        .bind(link.relation.as_str())
        .bind(created_at_dt)
        .bind(valid_from_dt)
        .bind(valid_until_dt)
        .bind(signature.as_deref())
        .bind(attest_level)
        .bind(observed_by_col.as_deref())
        .bind(source_cid)
        .bind(target_cid)
        .execute(&mut **tx)
        .await
        .map_err(|e| to_store_err("insert memory_link", e))?;
        if insert_res.rows_affected() > 0
            && let Some(ref rt) = pg_ra_rt
            && let Some(new_link) = row_attest_pg::read_pg_row_by_text_pk_in_tx(
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                &[&link.source_id, &link.target_id, link.relation.as_str()],
            )
            .await?
        {
            Self::attest_pg_row_upsert_in_tx(
                rt,
                tx,
                ai_memory_sal::row_attest::TABLE_MEMORY_LINKS,
                None,
                &new_link,
            )
            .await?;
        }
        // #7095 — the `memory_link.created` audit row rides THIS tx, fail
        // closed, and runs BEFORE the AGE projection below (#7101: a
        // projection `SET LOCAL search_path` would move later statements out
        // of the configured schema). Only a row actually created is audited;
        // an idempotent replay wrote nothing (sqlite parity).
        let audit_anchor = if insert_res.rows_affected() > 0 {
            link_audit_7095::append_link_created_in_tx(
                tx,
                &link_audit_7095::LinkAuditFacts {
                    source_id: &link.source_id,
                    target_id: &link.target_id,
                    relation: link.relation.as_str(),
                    observed_by: observed_by_col.as_deref(),
                    created_at: &created_at_str,
                    valid_from: valid_from_str.as_deref().unwrap_or(""),
                    valid_until: valid_until_str.as_deref(),
                    attest_level,
                    signature: signature.as_deref(),
                },
            )
            .await?
        } else {
            ai_memory_security::governance::audit::PendingAuditAnchor::none()
        };
        // #3051 / Fable #3237 item 2 — ON CONFLICT DO NOTHING preserves the
        // existing row. Returning the freshly COMPUTED `attest_level` on
        // that path would report `unsigned` for a replay of an unsigned
        // payload against a durable `self_signed`/`peer_attested` edge.
        // Read the stored row (the label fail-closed to unsigned if missing
        // / unknown), matching sqlite `stored_link_attest_level`. #10414: the
        // whole stored row is compared with the bound row (V-1), and never
        // updated (V-3).
        let (attest_level, outcome) = if insert_res.rows_affected() == 0 {
            match self.stored_link_row_pg(tx, link).await? {
                Some(stored) => {
                    let level = stored
                        .attest_level
                        .as_deref()
                        .and_then(ai_memory_core::models::AttestLevel::from_str)
                        .map_or(
                            ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                            |lvl| lvl.as_str(),
                        );
                    (level, bound.compare(&stored))
                }
                None => (
                    ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                    ai_memory_sal::sal_portability::link_restore_pure::LinkWrite::Suppressed,
                ),
            }
        } else {
            (
                attest_level,
                ai_memory_sal::sal_portability::link_restore_pure::LinkWrite::Written,
            )
        };

        if matches!(self.kg_backend, KgBackend::Age) {
            // #1735 (Pillar-4 4.C) — Deferred mode enqueues the AGE
            // projection to `kg_projection_outbox` in THIS same tx as the
            // relational `memory_links` INSERT above; the cold drainer
            // (`drain_kg_projection_outbox`) projects it into `memory_graph`
            // out-of-band, taking the ~6 synchronous AGE Cypher round-trips
            // off the link-write hot path. The relational row is the source
            // of truth and find_paths stays correct via the recursive-CTE
            // fallback during the eventual-consistency window. Sync (the
            // default) runs the inline SAVEPOINT+MERGE below — byte-identical
            // to pre-4.C behaviour.
            if matches!(
                ai_memory_security::config::age_projection_mode(),
                ai_memory_security::config::AgeProjectionMode::Deferred
            ) {
                sqlx::query(SQL_ENQUEUE_KG_PROJECTION)
                    .bind(&link.source_id)
                    .bind(&link.target_id)
                    .bind(link.relation.as_str())
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| to_store_err("enqueue kg_projection_outbox", e))?;
            } else {
                // v0.7.0 fold-A2A1.3 (#700) extended to the link path
                // (#858 follow-up, 2026-05-18): AGE projection is
                // best-effort. The relational `memory_links` insert
                // above is the canonical source of truth — the AGE
                // graph projection is a query-acceleration mirror used
                // by the cypher-backed `kg_query`/`kg_timeline`/`lineage`
                // readers, which already fall back to the recursive CTE
                // (`is_age_runtime_failure` → `warn_age_fallback`) when
                // AGE is unavailable at query time. (`find_paths` reads
                // `memory_links` via the CTE directly and never touches
                // this projection — #2613.)
                //
                // Pre-fix: any AGE runtime failure here (e.g. the test
                // postgres user lacking permission to `LOAD 'age'`)
                // propagated up as `BackendUnavailable` → HTTP 503,
                // even though the link row was successfully inserted
                // into `memory_links`. That broke every link-creating
                // postgres test (smoke + 5 handler_parity tests +
                // anything else that creates a link before reading via
                // cypher). The canonical link insert had already
                // committed at this point (well, it was queued in
                // `tx` — see below); the AGE projection failure should
                // degrade to a warning, not a 503.
                //
                // Treatment: catch the failure, log a structured warn
                // event with the same shape `warn_age_fallback` uses,
                // and continue to commit. Operators monitoring the
                // tracing stream see exactly which link skipped its
                // AGE projection.
                // #1542 — the WHOLE projection rides a SAVEPOINT. The
                // pre-#1542 warn-and-continue arm left the outer tx in the
                // ABORTED state after a projection error, so the commit
                // below silently became a ROLLBACK and the canonical
                // `memory_links` INSERT was lost while the handler
                // returned 201. Rolling back to the savepoint keeps the
                // outer tx healthy so the relational row truly commits —
                // making the warning below honest.
                sqlx::query("SAVEPOINT age_link_projection")
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| to_store_err("savepoint age_link_projection", e))?;
                match perf_10730_10732::project_link_into_age_cached_for(
                    tx,
                    &self.age_graph_name,
                    &link.source_id,
                    &link.target_id,
                    link.relation.as_str(),
                    // #2377 (FIX #9) — the just-bound relational validity.
                    valid_from_dt,
                    valid_until_dt,
                    self.age_session_ready,
                    Some(&self.age_graph_ensured),
                )
                .await
                {
                    Ok(()) => {
                        sqlx::query("RELEASE SAVEPOINT age_link_projection")
                            .execute(&mut **tx)
                            .await
                            .map_err(|e| {
                                to_store_err("release savepoint age_link_projection", e)
                            })?;
                    }
                    Err(e) if is_age_runtime_failure(&e) => {
                        sqlx::query("ROLLBACK TO SAVEPOINT age_link_projection")
                            .execute(&mut **tx)
                            .await
                            .map_err(|e2| {
                                to_store_err("rollback savepoint age_link_projection", e2)
                            })?;
                        // v1.0.0 batch-2 (cross-backend parity) — RECORD the
                        // unreconciled projection instead of only logging it.
                        // Pre-fix this arm swallowed the failure: nothing
                        // durable remembered that the committed relational edge
                        // never reached AGE, so once AGE recovered the stale
                        // graph was PERMANENT in sync mode (no retry, no
                        // reconcile, no operator-visible pending depth) — a
                        // query result silently contradicting the durable store.
                        //
                        // The enqueue rides THIS SAME tx as the relational
                        // `memory_links` INSERT, so the record and the row it
                        // describes commit together or not at all. It reuses the
                        // deferred-mode table/drainer verbatim, including the
                        // #1783 existence guard (a since-deleted link is dropped
                        // without resurrecting a ghost) and the #2377 validity
                        // re-read — no schema change, no new machinery.
                        //
                        // ERRORS-19 — a failure to RECORD the drift is NOT
                        // swallowed: it propagates, because at that point we
                        // could neither project nor remember, and committing the
                        // relational row would leave undetectable drift.
                        // #3883 (A1/A3) — route through the shared classifier:
                        // an orphaned graph is enqueued QUARANTINED (no MAX-retry
                        // storm) and self-heals once the AGE registry is repaired;
                        // a transient failure enqueues pending. Both ride THIS tx
                        // and carry the `reason` field. ERRORS-19: a failure to
                        // RECORD propagates rather than committing silent drift.
                        record_failed_age_projection(
                            tx,
                            "link_insert",
                            &link.source_id,
                            &link.target_id,
                            link.relation.as_str(),
                            &e,
                        )
                        .await?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        Ok((attest_level, outcome, audit_anchor))
    }

    /// #10414 — every column of the stored `memory_links` row holding
    /// `link`'s natural key, in the text form the bound row uses
    /// (microsecond RFC 3339 timestamps), read in the write's transaction.
    pub(super) async fn stored_link_row_pg(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        link: &MemoryLink,
    ) -> StoreResult<Option<ai_memory_sal::sal_portability::link_restore_pure::LinkRowColumns>>
    {
        type StoredLinkRow = (
            DateTime<Utc>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<String>,
            Option<Vec<u8>>,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let row: Option<StoredLinkRow> = sqlx::query_as(
            "SELECT created_at, valid_from, valid_until, observed_by, signature, \
                    attest_level, source_cid, target_cid \
             FROM memory_links \
             WHERE source_id = $1 AND target_id = $2 AND relation = $3",
        )
        .bind(&link.source_id)
        .bind(&link.target_id)
        .bind(link.relation.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err("read stored memory_link on link replay", e))?;
        Ok(row.map(
            |(
                created_at,
                valid_from,
                valid_until,
                observed_by,
                signature,
                attest_level,
                source_cid,
                target_cid,
            )| ai_memory_sal::sal_portability::link_restore_pure::LinkRowColumns {
                created_at: Some(created_at.to_rfc3339()),
                valid_from: valid_from.map(|t| t.to_rfc3339()),
                valid_until: valid_until.map(|t| t.to_rfc3339()),
                observed_by,
                signature,
                attest_level,
                source_cid,
                target_cid,
                archived_at: None,
            },
        ))
    }

    /// The lineage-DAG cid of one link endpoint, or `None` when the DAG is
    /// off (the legacy row shape) or the endpoint carries none.
    pub(super) async fn derive_link_cid_pg(
        &self,
        id: &str,
        end: &str,
    ) -> StoreResult<Option<String>> {
        if !ai_memory_security::config::lineage_dag_enabled() {
            return Ok(None);
        }
        Ok(
            sqlx::query_scalar::<_, Option<String>>(SQL_SELECT_CID_BY_ID)
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| to_store_err(&format!("read {end} cid"), e))?
                .flatten(),
        )
    }
}

#[cfg(test)]
mod deadlock_10830_tests {
    use super::*;

    /// DATA-P0-3 (#10830) — `link_write_pg` holds an open `tx` across
    /// `validate_link_pre_create_pg`. With `max_connections = 1`, any read
    /// inside `validate_link_pre_create_pg` that borrows `&self.pool` instead
    /// of `&mut *conn` self-deadlocks until `acquire_timeout`.
    #[tokio::test]
    async fn link_write_pg_does_not_self_deadlock_with_max_connections_1_10830() {
        let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let pool_cfg = PoolConfig {
            max_connections: 1,
            min_connections: 1,
            acquire_timeout_secs: 2,
        };
        let store =
            PostgresStore::connect_with_dim_and_timeout(&url, DEFAULT_EMBEDDING_DIM, 30, pool_cfg)
                .await
                .expect("connect max_connections=1");

        let tag = uuid::Uuid::new_v4().to_string();
        let src_id = format!("m-10830-src-{tag}");
        let dst_id = format!("m-10830-dst-{tag}");
        let ts = Utc::now();
        for id in [&src_id, &dst_id] {
            sqlx::query(
                "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, \
                 confidence, source, created_at, updated_at, metadata) \
                 VALUES ($1, 'long', 'ns-10830', $2, 'body', '[]'::jsonb, 5, 1.0, 'test', \
                         $3, $3, '{\"agent_id\":\"ai:tester-10830\"}'::jsonb)",
            )
            .bind(id)
            .bind(format!("title-{id}"))
            .bind(ts)
            .execute(&store.pool)
            .await
            .expect("seed memory");
        }

        let ctx = CallerContext::for_agent("ai:tester-10830");
        // 1. ReflectsOn exercises resolve_governance_policy + recursive CTE walk.
        let reflects_link = MemoryLink {
            source_id: src_id.clone(),
            target_id: dst_id.clone(),
            relation: ai_memory_core::models::MemoryLinkRelation::ReflectsOn,
            created_at: String::new(),
            signature: None,
            valid_from: None,
            valid_until: None,
            observed_by: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store
            .link_internal(&ctx, &reflects_link, None)
            .await
            .expect("ReflectsOn link must NOT self-deadlock on max_connections=1");

        // 2. Equal-timestamp DerivedFrom exercises lineage_would_close_cycle_pg.
        let derived_link = MemoryLink {
            source_id: src_id,
            target_id: dst_id,
            relation: ai_memory_core::models::MemoryLinkRelation::DerivedFrom,
            created_at: String::new(),
            signature: None,
            valid_from: None,
            valid_until: None,
            observed_by: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };
        store
            .link_internal(&ctx, &derived_link, None)
            .await
            .expect("equal-instant DerivedFrom link must NOT self-deadlock on max_connections=1");
    }
}

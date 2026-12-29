// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Live `(title, namespace)` slot holder prefetched in one batched query for
/// [`PostgresStore::store_batch`] (`#10749`). Carries every field required by
/// append-only prior-version probing (`#2948`), title-slot admission (`#3690`),
/// version-vector derivation (`#10397`), and retained-owner at-rest sealing
/// (`#2383`) without issuing per-row queries inside the transaction.
pub(super) struct PgBatchPrefetchedHolder {
    pub(super) id: String,
    pub(super) version: i64,
    pub(super) lifecycle_state: String,
    pub(super) metadata: serde_json::Value,
    pub(super) has_agent_id: bool,
    pub(super) agent_id_text: Option<String>,
}

/// Existing row prefetched by primary key `id` for [`PostgresStore::store_batch`]
/// same-id hidden-row admission checks (`#3690`).
pub(super) struct PgBatchPrefetchedIdRow {
    pub(super) title: String,
    pub(super) namespace: String,
    pub(super) lifecycle_state: String,
}

/// Combined single-round-trip prefetch result for [`PostgresStore::store_batch`].
pub(super) struct PgBatchPrefetch {
    pub(super) live_holders: std::collections::HashMap<(String, String), PgBatchPrefetchedHolder>,
    pub(super) prior_metadata_by_key:
        std::collections::HashMap<(String, String), serde_json::Value>,
    pub(super) rows_by_id: std::collections::HashMap<String, PgBatchPrefetchedIdRow>,
}

/// Acquire per-key `(title, namespace)` transaction-scoped advisory locks in a
/// single round trip in caller-supplied sorted order (`#2954` deadlock-free
/// total order). `MATERIALIZED` + `ORDER BY k.ord` guarantees PostgreSQL
/// evaluates the volatile `pg_advisory_xact_lock` calls sequentially in exact
/// sorted key order.
pub(super) async fn pg_advisory_lock_title_namespace_batch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    titles: &[&str],
    namespaces: &[&str],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH ordered AS MATERIALIZED (
             SELECT k.title, k.namespace
             FROM UNNEST($1::text[], $2::text[]) WITH ORDINALITY AS k(title, namespace, ord)
             ORDER BY k.ord
         )
         SELECT pg_advisory_xact_lock(hashtext(title), hashtext(namespace))
         FROM ordered",
    )
    .bind(titles)
    .bind(namespaces)
    .execute(&mut **tx)
    .await
    .map(|_| ())
}

/// Single-round-trip prefetch for [`PostgresStore::store_batch`] (`#10749`).
/// Fetches all existing rows matching any surviving `(title, namespace)` key or
/// primary key `id` in one `UNION ALL` query over `UNNEST` + `ANY`.
pub(super) async fn pg_prefetch_store_batch(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    titles: &[&str],
    namespaces: &[&str],
    ids: &[&str],
) -> StoreResult<PgBatchPrefetch> {
    static PREFETCH_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "SELECT m.id, m.title, m.namespace, m.version, m.lifecycle_state, m.metadata,
                    ({pred}) AS is_live_slot,
                    jsonb_exists(m.metadata, 'agent_id') AS has_agent_id,
                    m.metadata->>'agent_id' AS agent_id_text
             FROM memories m
             JOIN UNNEST($1::text[], $2::text[]) AS k(title, namespace)
               ON m.title = k.title AND m.namespace = k.namespace
             UNION ALL
             SELECT m.id, m.title, m.namespace, m.version, m.lifecycle_state, m.metadata,
                    ({pred}) AS is_live_slot,
                    jsonb_exists(m.metadata, 'agent_id') AS has_agent_id,
                    m.metadata->>'agent_id' AS agent_id_text
             FROM memories m
             WHERE m.id = ANY($3::text[])",
            pred = ai_memory_core::models::TITLE_SLOT_INDEX_PREDICATE,
        )
    });

    let rows = sqlx::query(PREFETCH_SQL.as_str())
        .bind(titles)
        .bind(namespaces)
        .bind(ids)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| to_store_err("store_batch prefetch", e))?;

    let mut live_holders: std::collections::HashMap<(String, String), PgBatchPrefetchedHolder> =
        std::collections::HashMap::with_capacity(rows.len());
    let mut prior_metadata_by_key: std::collections::HashMap<(String, String), serde_json::Value> =
        std::collections::HashMap::with_capacity(rows.len());
    let mut rows_by_id: std::collections::HashMap<String, PgBatchPrefetchedIdRow> =
        std::collections::HashMap::with_capacity(rows.len());

    for r in rows {
        let id: String = r
            .try_get("id")
            .map_err(|e| to_store_err("store_batch prefetch id", e))?;
        let title: String = r
            .try_get("title")
            .map_err(|e| to_store_err("store_batch prefetch title", e))?;
        let namespace: String = r
            .try_get("namespace")
            .map_err(|e| to_store_err("store_batch prefetch namespace", e))?;
        let version: i64 = r
            .try_get("version")
            .map_err(|e| to_store_err("store_batch prefetch version", e))?;
        let lifecycle_state: String = r
            .try_get(ai_memory_core::models::field_names::LIFECYCLE_STATE)
            .map_err(|e| to_store_err("store_batch prefetch lifecycle_state", e))?;
        let metadata: serde_json::Value = r
            .try_get("metadata")
            .map_err(|e| to_store_err("store_batch prefetch metadata", e))?;
        let is_live_slot: bool = r
            .try_get("is_live_slot")
            .map_err(|e| to_store_err("store_batch prefetch is_live_slot", e))?;
        let has_agent_id: bool = r
            .try_get("has_agent_id")
            .map_err(|e| to_store_err("store_batch prefetch has_agent_id", e))?;
        let agent_id_text: Option<String> = r
            .try_get("agent_id_text")
            .map_err(|e| to_store_err("store_batch prefetch agent_id_text", e))?;

        rows_by_id
            .entry(id.clone())
            .or_insert_with(|| PgBatchPrefetchedIdRow {
                title: title.clone(),
                namespace: namespace.clone(),
                lifecycle_state: lifecycle_state.clone(),
            });

        let key = (title, namespace);
        if is_live_slot {
            prior_metadata_by_key.insert(key.clone(), metadata.clone());
            live_holders.insert(
                key,
                PgBatchPrefetchedHolder {
                    id,
                    version,
                    lifecycle_state,
                    metadata,
                    has_agent_id,
                    agent_id_text,
                },
            );
        } else {
            prior_metadata_by_key.entry(key).or_insert(metadata);
        }
    }

    Ok(PgBatchPrefetch {
        live_holders,
        prior_metadata_by_key,
        rows_by_id,
    })
}

impl PostgresStore {
    /// #1481 — single multi-row upsert for the bulk-ingest path. Mirrors
    /// `store`'s INSERT column list, `ON CONFLICT (title, namespace) DO
    /// UPDATE` clause, and quota accounting, but binds every row's values
    /// in ONE statement via `sqlx::QueryBuilder::push_values`, collapsing
    /// the per-row `2N` round-trips (`store` × N) to `1 + G` (one batch
    /// INSERT + one quota upsert per distinct `(agent, namespace)` group,
    /// normally G = 1).
    ///
    /// Atomicity: the whole batch + quota updates ride a single
    /// transaction, so a failure rolls every row back — matching the
    /// trait contract. Governance is NOT consulted here: the caller
    /// (`bulk_create`) already enforces it per row and only hands us the
    /// Allowed set, exactly as the single-row `store` path expects its
    /// caller to have gated.
    ///
    /// Intra-batch dedup: postgres rejects an `ON CONFLICT DO UPDATE`
    /// whose conflict target `(title, namespace)` is affected twice in
    /// one command. We therefore keep only the LAST occurrence of each
    /// `(title, namespace)` — last-write-wins, identical to the final DB
    /// state a sequential `store` loop would leave — and return its id
    /// for every input position that collapsed into it.
    pub(super) async fn store_batch_inner(
        &self,
        ctx: &CallerContext,
        memories: &[Memory],
    ) -> StoreResult<Vec<String>> {
        self.gate_record_stop().await?;
        if memories.is_empty() {
            return Ok(Vec::new());
        }

        // Declared at the top of `store_batch` (before title-slot admission and
        // conflict returns) so `#3690` item-span attribution, `#2393` funnel
        // parity, and `#1823` G6 sanction scans all observe one cohesive funnel.
        static STORE_BATCH_INSERT_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
            || {
                // APPEND-ONLY-SANCTIONED (#1823 G6 / #2948) — COW SUPERSEDE
                // (bulk): `store_batch` probes pre-upsert versions under sorted
                // advisory locks and emits one identity-only SUPERSEDE leaf per
                // overwritten live row in the same transaction.
                format!(
                    "INSERT INTO memories (
                id, tier, namespace, title, content, tags, priority, confidence,
                source, access_count, created_at, updated_at, last_accessed_at,
                expires_at, metadata, reflection_depth, memory_kind,
                citations, source_uri, source_span,
                confidence_source, confidence_signals, confidence_decayed_at,
                entity_id, persona_version,
                mentioned_entity_id, lifecycle_state, encrypted_envelope,
                cid, cid_genesis, kind_provenance,
                valid_from, valid_until, authority_origin, falsifiers
            )
            SELECT * FROM UNNEST(
                $1::text[], $2::text[], $3::text[], $4::text[], $5::text[],
                $6::jsonb[], $7::int4[], $8::float8[], $9::text[], $10::int8[],
                $11::timestamptz[], $12::timestamptz[], $13::timestamptz[],
                $14::timestamptz[], $15::jsonb[], $16::int4[], $17::text[],
                $18::text[], $19::text[], $20::text[],
                $21::text[], $22::text[], $23::text[],
                $24::text[], $25::int4[],
                $26::text[], $27::text[], $28::bytea[],
                $29::text[], $30::bytea[], $31::text[],
                $32::text[], $33::text[], $34::text[], $35::text[]
            ) {conflict_target} DO UPDATE SET
                content = EXCLUDED.content,
                -- #8907 / #8948 — a merge that changed the document drops the old vector.
                {PG_UPSERT_EMBEDDING_CLEAR},
                -- #2288 — content + envelope move together on upsert (sqlite +
                -- `store()` parity): a re-store replaces both the placeholder
                -- and the ciphertext, and an encryption-off write clears any
                -- stale envelope to NULL.
                encrypted_envelope = EXCLUDED.encrypted_envelope,
                tier = CASE
                    WHEN tier_rank(EXCLUDED.tier) >= tier_rank(memories.tier)
                        THEN EXCLUDED.tier
                    ELSE memories.tier
                END,
                tags = EXCLUDED.tags,
                -- #1629 — sqlite parity: MAX-merge, source follows incoming,
                -- expiry long→NULL + COALESCE (see `store()` for rationale).
                priority = GREATEST(memories.priority, EXCLUDED.priority),
                confidence = GREATEST(memories.confidence, EXCLUDED.confidence),
                source = EXCLUDED.source,
                updated_at = EXCLUDED.updated_at,
                -- v1.0.0 #2515 (GA Wave-1 data-integrity blocker) — floor TTL, never shorten.
                expires_at = CASE
                    WHEN EXCLUDED.tier = 'long' OR memories.tier = 'long' THEN NULL
                    ELSE GREATEST(COALESCE(EXCLUDED.expires_at, memories.expires_at),
                                  COALESCE(memories.expires_at, EXCLUDED.expires_at))
                END,
                metadata = (EXCLUDED.metadata || (
                    -- #1784 — preserve immutable provenance keys from the existing row.
                    SELECT COALESCE(jsonb_object_agg(prov.k, prov.v), '{{}}'::jsonb)
                    FROM jsonb_each(memories.metadata) AS prov(k, v)
                    -- #2941 — reserved set, lockstep-gated on crate::RESERVED_UPSERT_METADATA_KEYS.
                    WHERE prov.k IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')
                )) {unstamped_owner_drop},
                reflection_depth = GREATEST(memories.reflection_depth, EXCLUDED.reflection_depth),
                memory_kind = CASE WHEN memories.memory_kind = 'reflection' THEN 'reflection'
                                   WHEN memories.memory_kind = 'persona' THEN 'persona'
                                   ELSE EXCLUDED.memory_kind END,
                citations = CASE WHEN EXCLUDED.citations = '[]'
                                 THEN memories.citations
                                 ELSE EXCLUDED.citations END,
                source_uri = COALESCE(EXCLUDED.source_uri, memories.source_uri),
                source_span = COALESCE(EXCLUDED.source_span, memories.source_span),
                -- v1.0.0 #2395 — atomic confidence calibration tuple following GREATEST winner.
                confidence_source = CASE WHEN EXCLUDED.confidence > memories.confidence THEN EXCLUDED.confidence_source
                                         WHEN EXCLUDED.confidence < memories.confidence THEN memories.confidence_source
                                         WHEN EXCLUDED.confidence_source != 'caller_provided' THEN EXCLUDED.confidence_source
                                         ELSE memories.confidence_source END,
                confidence_signals = CASE WHEN EXCLUDED.confidence > memories.confidence THEN EXCLUDED.confidence_signals
                                          WHEN EXCLUDED.confidence < memories.confidence THEN memories.confidence_signals
                                          WHEN EXCLUDED.confidence_source != 'caller_provided' THEN EXCLUDED.confidence_signals
                                          ELSE memories.confidence_signals END,
                confidence_decayed_at = CASE WHEN EXCLUDED.confidence > memories.confidence THEN EXCLUDED.confidence_decayed_at
                                             WHEN EXCLUDED.confidence < memories.confidence THEN memories.confidence_decayed_at
                                             WHEN EXCLUDED.confidence_source != 'caller_provided' THEN EXCLUDED.confidence_decayed_at
                                             ELSE memories.confidence_decayed_at END,
                entity_id = COALESCE(memories.entity_id, EXCLUDED.entity_id),
                persona_version = COALESCE(memories.persona_version, EXCLUDED.persona_version),
                mentioned_entity_id = COALESCE(EXCLUDED.mentioned_entity_id, memories.mentioned_entity_id),
                -- v0.8.0 Pillar 2 (#1709) — lifecycle_state preserved on re-store (sqlite parity).
                lifecycle_state = memories.lifecycle_state,
                -- v1.0.0 #2280 / #1834 — valid_from immutable, valid_until updatable.
                valid_from = memories.valid_from,
                valid_until = COALESCE(EXCLUDED.valid_until, memories.valid_until),
                -- #1632 (pg twin) — upsert-merge bumps the Gap-1 counter.
                version = memories.version + 1,
                -- v1.0.0 #2394 — epistemic-typing provenance follows the winning kind.
                kind_provenance = CASE WHEN EXCLUDED.memory_kind = memories.memory_kind
                                            THEN COALESCE(EXCLUDED.kind_provenance, memories.kind_provenance)
                                       WHEN memories.memory_kind IN ('reflection', 'persona')
                                            THEN memories.kind_provenance
                                       ELSE EXCLUDED.kind_provenance END,
                {PG_UPSERT_AUTHORITY_ORIGIN_JOIN},
                falsifiers = CASE WHEN EXCLUDED.falsifiers = '[]' THEN memories.falsifiers ELSE EXCLUDED.falsifiers END
            {merge_backstop}
            RETURNING id, title, namespace, metadata->>'agent_id' AS retained_agent_id",
                    conflict_target = ai_memory_core::models::TITLE_SLOT_CONFLICT_TARGET,
                    merge_backstop = ai_memory_core::models::title_slot_merge_backstop("memories"),
                    unstamped_owner_drop =
                        ai_memory_security::identity::owner_stamp::pg_upsert_unstamped_owner_drop(
                            ai_memory_security::identity::owner_stamp::UPSERT_SURVIVING_METADATA_COL,
                        ),
                )
            },
        );

        // #10749 — single-pass Cow preparation: fuses the #1821/#1844
        // credential REDACT backstop, the #2124 substrate `why_trace` stamp
        // (under `bypass_visibility`), and the #8443 ingress
        // `content_principal` strip without deep-cloning untouched `Memory`
        // rows. Clean rows stay `Cow::Borrowed` (zero heap clones).
        let mut prepared: Vec<std::borrow::Cow<'_, Memory>> = Vec::with_capacity(memories.len());
        for m in memories {
            let mut cow = match screen_storage_memory(m)? {
                Some(screened) => std::borrow::Cow::Owned(screened),
                None => std::borrow::Cow::Borrowed(m),
            };
            if ctx.bypass_visibility {
                if cow.metadata.is_object()
                    && !ai_memory_core::models::sal_pure::why_trace_present(&cow.metadata)
                {
                    ai_memory_core::models::sal_pure::stamp_substrate_why_trace(
                        &mut cow.to_mut().metadata,
                    );
                }
            } else if !ctx.keep_server_principal
                && ai_memory_security::role_grounding::has_content_principal_claim(&cow.metadata)
            {
                ai_memory_security::role_grounding::strip_content_principal(
                    &mut cow.to_mut().metadata,
                );
            }
            prepared.push(cow);
        }

        // Substrate governance parity: each row still passes the
        // pre-write hook (the caller's HTTP governance gate is the
        // namespace `write=` rule; this is the operator-signed substrate
        // refuse hook that every backend write path consults).
        for memory in &prepared {
            consult_governance_pre_write_pg(memory)?;
            // #2059/#2102/#2110/#2124 — clause 1 on the bulk-create funnel,
            // consulted UNCONDITIONALLY as defense-in-depth (substrate-origin
            // rows were stamped above so they pass trivially).
            consult_why_trace_gate_pg(memory)?;
        }

        // Keep the LAST occurrence of each (title, namespace) so the
        // single INSERT never affects a conflict-target row twice. We
        // record, for every input row, the id of the row it maps to so
        // the returned Vec stays aligned with `memories` 1:1.
        let mut last_index: std::collections::HashMap<(&str, &str), usize> =
            std::collections::HashMap::with_capacity(prepared.len());
        for (idx, memory) in prepared.iter().enumerate() {
            last_index.insert((memory.title.as_str(), memory.namespace.as_str()), idx);
        }
        let mut keep: Vec<usize> = (0..prepared.len())
            .filter(|idx| {
                last_index[&(
                    prepared[*idx].title.as_str(),
                    prepared[*idx].namespace.as_str(),
                )] == *idx
            })
            .collect();
        keep.sort_unstable();

        // #2954 — stable total order across distinct `(title, namespace)` keys
        // for advisory locks and deterministic admission refusal order.
        let mut sorted_keep: Vec<usize> = keep.clone();
        sorted_keep.sort_by(|&a, &b| {
            (prepared[a].title.as_str(), prepared[a].namespace.as_str())
                .cmp(&(prepared[b].title.as_str(), prepared[b].namespace.as_str()))
        });
        let sorted_titles: Vec<&str> = sorted_keep
            .iter()
            .map(|&i| prepared[i].title.as_str())
            .collect();
        let sorted_namespaces: Vec<&str> = sorted_keep
            .iter()
            .map(|&i| prepared[i].namespace.as_str())
            .collect();
        let sorted_ids: Vec<&str> = sorted_keep
            .iter()
            .map(|&i| prepared[i].id.as_str())
            .collect();

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| to_store_err("begin store_batch tx", e))?;

        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2948 / #10749) — COW SUPERSEDE
        // (bulk). When the append-only spine is armed, acquire every per-key
        // advisory lock in sorted `(title, namespace)` order in ONE round trip
        // BEFORE prefetching existing rows, eliminating the 2N-3N in-tx
        // round-trip cascade while preserving the exact #2954 deadlock-free
        // serialization invariant.
        let append_only = ai_memory_security::config::append_only_enabled();
        if append_only {
            pg_advisory_lock_title_namespace_batch(&mut tx, &sorted_titles, &sorted_namespaces)
                .await
                .map_err(|e| to_store_err("lock store_batch keys", e))?;
        }

        // #10749 — single batched prefetch serving prior-version probing
        // (#2948), retained-owner encryption sealing (#2383), title-slot
        // admission (#3690/#3695), and prior version-vector metadata (#10397).
        let prefetch =
            pg_prefetch_store_batch(&mut tx, &sorted_titles, &sorted_namespaces, &sorted_ids)
                .await?;

        let mut batch_prior_versions: std::collections::HashMap<(String, String), i64> =
            std::collections::HashMap::new();
        if append_only {
            for &idx in &sorted_keep {
                let memory = &prepared[idx];
                let key = (memory.title.clone(), memory.namespace.clone());
                if let Some(holder) = prefetch.live_holders.get(&key) {
                    batch_prior_versions.insert(key, holder.version);
                }
            }
        }

        // v1.0.0 #2383 (N1) — resolve every row's RETAINED seal identity from
        // the prefetched live holders (zero extra SQL round trips).
        let batch_seals =
            seal_content_for_upsert_batch(&mut tx, &prepared, &prefetch.live_holders).await?;

        // #3690 / #3695 — TITLE-SLOT ADMISSION per distinct key, in the same
        // sorted key order. A hidden-for-security holder refuses the WHOLE
        // batch, typed and unnamed, BEFORE any row lands; the merge backstop
        // in the statement re-asserts it atomically.
        let viewer = pg_admission_viewer(ctx);
        for &idx in &sorted_keep {
            let memory = &prepared[idx];
            let key = (memory.title.clone(), memory.namespace.clone());
            let holder = prefetch.live_holders.get(&key).map(|h| {
                let admission = ai_memory_core::visibility::title_slot_admission(
                    &ai_memory_core::visibility::TitleSlotOccupant {
                        id: &h.id,
                        namespace: &memory.namespace,
                        metadata: &h.metadata,
                        lifecycle_state: &h.lifecycle_state,
                    },
                    viewer,
                );
                (h.id.clone(), admission)
            });
            let same_id_hidden = if holder.is_none() {
                prefetch.rows_by_id.get(&memory.id).and_then(|r| {
                    (r.title == memory.title && r.namespace == memory.namespace).then(|| {
                        ai_memory_core::models::LifecycleState::title_slot_admission_for(
                            &r.lifecycle_state,
                        )
                    })
                })
            } else {
                None
            };
            let facts = ai_memory_core::visibility::TitleSlotFacts {
                holder,
                same_id_hidden,
            };
            match ai_memory_core::visibility::title_slot_disposition(
                ai_memory_sal::sal_types::InsertConflictArm::Merge,
                &memory.id,
                &facts,
            ) {
                ai_memory_core::visibility::TitleSlotDisposition::Proceed
                | ai_memory_core::visibility::TitleSlotDisposition::ProceedByPrimaryKey => {}
                ai_memory_core::visibility::TitleSlotDisposition::Refuse { named } => {
                    return Err(StoreError::Conflict {
                        id: named.unwrap_or_default(),
                    });
                }
            }
        }

        // #10749 — build columnar arrays for a single constant-SQL `UNNEST`
        // upsert (one prepared statement for every batch size, zero
        // `QueryBuilder` statement-cache churn).
        let batch_now = PgWriteClock::now()?;
        let row_count = keep.len();
        let mut col_id: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_tier: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_namespace: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_title: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_content: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_tags: Vec<serde_json::Value> = Vec::with_capacity(row_count);
        let mut col_priority: Vec<i32> = Vec::with_capacity(row_count);
        let mut col_confidence: Vec<f64> = Vec::with_capacity(row_count);
        let mut col_source: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_access_count: Vec<i64> = Vec::with_capacity(row_count);
        let mut col_created_at: Vec<DateTime<Utc>> = Vec::with_capacity(row_count);
        let mut col_updated_at: Vec<DateTime<Utc>> = Vec::with_capacity(row_count);
        let mut col_last_accessed_at: Vec<Option<DateTime<Utc>>> = Vec::with_capacity(row_count);
        let mut col_expires_at: Vec<Option<DateTime<Utc>>> = Vec::with_capacity(row_count);
        let mut col_metadata: Vec<serde_json::Value> = Vec::with_capacity(row_count);
        let mut col_reflection_depth: Vec<i32> = Vec::with_capacity(row_count);
        let mut col_memory_kind: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_citations: Vec<String> = Vec::with_capacity(row_count);
        let mut col_source_uri: Vec<Option<&str>> = Vec::with_capacity(row_count);
        let mut col_source_span: Vec<Option<String>> = Vec::with_capacity(row_count);
        let mut col_confidence_source: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_confidence_signals: Vec<Option<String>> = Vec::with_capacity(row_count);
        let mut col_confidence_decayed_at: Vec<Option<String>> = Vec::with_capacity(row_count);
        let mut col_entity_id: Vec<Option<&str>> = Vec::with_capacity(row_count);
        let mut col_persona_version: Vec<Option<i32>> = Vec::with_capacity(row_count);
        let mut col_mentioned_entity_id: Vec<Option<String>> = Vec::with_capacity(row_count);
        let mut col_lifecycle_state: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_encrypted_envelope: Vec<Option<Vec<u8>>> = Vec::with_capacity(row_count);
        let mut col_cid: Vec<String> = Vec::with_capacity(row_count);
        let mut col_cid_genesis: Vec<Vec<u8>> = Vec::with_capacity(row_count);
        let mut col_kind_provenance: Vec<Option<&'static str>> = Vec::with_capacity(row_count);
        let mut col_valid_from: Vec<Option<String>> = Vec::with_capacity(row_count);
        let mut col_valid_until: Vec<Option<String>> = Vec::with_capacity(row_count);
        let mut col_authority_origin: Vec<&str> = Vec::with_capacity(row_count);
        let mut col_falsifiers: Vec<String> = Vec::with_capacity(row_count);

        for &idx in &keep {
            let memory = &prepared[idx];
            let created_at = pg_write_clock(field_names::CREATED_AT, &memory.created_at)?;
            let write_clock = PgWriteClock::from_caller(&memory.updated_at)?;
            let updated_at = write_clock.instant();
            let last_accessed_at = pg_write_clock_opt(
                field_names::LAST_ACCESSED_AT,
                memory.last_accessed_at.as_deref(),
            )?;
            let expires_at = pg_expires_at(memory)?;
            let confidence_decayed_at = pg_text_clock_opt(
                field_names::CONFIDENCE_DECAYED_AT,
                memory.confidence_decayed_at.as_deref(),
            )?;
            let tags_json =
                serde_json::to_value(&memory.tags).map_err(|e| StoreError::IntegrityFailed {
                    detail: serialize_err("tags", e),
                })?;
            let citations_json = serde_json::to_string(&memory.citations).map_err(|e| {
                StoreError::IntegrityFailed {
                    detail: serialize_err("citations", e),
                }
            })?;
            let source_span_json = memory
                .source_span
                .as_ref()
                .map(|span| {
                    serde_json::to_string(span).map_err(|e| StoreError::IntegrityFailed {
                        detail: serialize_err(COL_SOURCE_SPAN, e),
                    })
                })
                .transpose()?;
            let confidence_signals_json = memory
                .confidence_signals
                .as_ref()
                .map(|s| {
                    serde_json::to_string(s).map_err(|e| StoreError::IntegrityFailed {
                        detail: serialize_err(COL_CONFIDENCE_SIGNALS, e),
                    })
                })
                .transpose()?;
            let mentioned_entity_id =
                ai_memory_core::models::sal_pure::extract_mentioned_entity_id(memory);
            // v0.9.0 G8 (#1825) — per-row genesis content-id from the
            // (plaintext) memory identity. OMITTED from the DO UPDATE SET
            // below so a surviving upsert-merge row keeps its own genesis cid.
            let batch_cid = ai_memory_security::identity::cid::stamp_memory_cid(memory);
            let prior_meta = prefetch
                .prior_metadata_by_key
                .get(&(memory.title.clone(), memory.namespace.clone()));
            let stamped_metadata = local_derived_stamped_metadata(
                &memory.metadata,
                prior_meta,
                write_clock,
                batch_now,
            );

            let seal = &batch_seals[idx];
            col_id.push(memory.id.as_str());
            col_tier.push(memory.tier.as_str());
            col_namespace.push(memory.namespace.as_str());
            col_title.push(memory.title.as_str());
            col_content.push(seal.content());
            col_tags.push(tags_json);
            col_priority.push(memory.priority);
            col_confidence.push(memory.confidence);
            col_source.push(memory.source.as_str());
            col_access_count.push(memory.access_count);
            col_created_at.push(created_at);
            col_updated_at.push(updated_at);
            col_last_accessed_at.push(last_accessed_at);
            col_expires_at.push(expires_at);
            col_metadata.push(stamped_metadata);
            col_reflection_depth.push(memory.reflection_depth);
            col_memory_kind.push(memory.memory_kind.as_str());
            col_citations.push(citations_json);
            col_source_uri.push(memory.source_uri.as_deref());
            col_source_span.push(source_span_json);
            col_confidence_source.push(memory.confidence_source.as_str());
            col_confidence_signals.push(confidence_signals_json);
            col_confidence_decayed_at.push(confidence_decayed_at);
            col_entity_id.push(memory.entity_id.as_deref());
            col_persona_version.push(memory.persona_version);
            col_mentioned_entity_id.push(mentioned_entity_id);
            col_lifecycle_state.push(memory.lifecycle_state.as_str());
            col_encrypted_envelope.push(seal.envelope().cloned());
            col_cid.push(batch_cid.cid);
            col_cid_genesis.push(batch_cid.genesis);
            // v1.0.0 (#1945 / #2289) — denormalised epistemic-typing
            // provenance derived from `metadata.kind_provenance`.
            col_kind_provenance.push(ai_memory_core::models::sal_pure::extract_kind_provenance(
                memory,
            ));
            // v1.0.0 #1834 — claim-bitemporal VALID-TIME canonicalized to fixed UTC.
            col_valid_from.push(ai_memory_core::validate::canonical_valid_time_opt(
                memory.valid_from.as_deref(),
            ));
            col_valid_until.push(ai_memory_core::validate::canonical_valid_time_opt(
                memory.valid_until.as_deref(),
            ));
            col_authority_origin.push(memory.authority_origin.as_str());
            col_falsifiers.push(serde_json::to_string(&memory.falsifiers).map_err(|e| {
                StoreError::IntegrityFailed {
                    detail: serialize_err(field_names::FALSIFIERS, e),
                }
            })?);
        }

        let pg_ra_rt = self.row_attest_runtime();
        let mut ra_before_mems: Vec<Vec<ai_memory_sal::row_attest::Cell>> = Vec::new();
        if pg_ra_rt.is_some() {
            Self::mark_tx_row_attest_armed(&mut tx).await?;
            for idx in keep.iter().copied() {
                let memory = &prepared[idx];
                if let Some(old_m) = row_attest_pg::read_pg_memory_pre_image_in_tx(
                    &mut tx,
                    &memory.id,
                    &memory.title,
                    &memory.namespace,
                )
                .await?
                {
                    ra_before_mems.push(old_m);
                }
            }
        }
        let rows = sqlx::query(STORE_BATCH_INSERT_SQL.as_str())
            .bind(&col_id)
            .bind(&col_tier)
            .bind(&col_namespace)
            .bind(&col_title)
            .bind(&col_content)
            .bind(&col_tags)
            .bind(&col_priority)
            .bind(&col_confidence)
            .bind(&col_source)
            .bind(&col_access_count)
            .bind(&col_created_at)
            .bind(&col_updated_at)
            .bind(&col_last_accessed_at)
            .bind(&col_expires_at)
            .bind(&col_metadata)
            .bind(&col_reflection_depth)
            .bind(&col_memory_kind)
            .bind(&col_citations)
            .bind(&col_source_uri)
            .bind(&col_source_span)
            .bind(&col_confidence_source)
            .bind(&col_confidence_signals)
            .bind(&col_confidence_decayed_at)
            .bind(&col_entity_id)
            .bind(&col_persona_version)
            .bind(&col_mentioned_entity_id)
            .bind(&col_lifecycle_state)
            .bind(&col_encrypted_envelope)
            .bind(&col_cid)
            .bind(&col_cid_genesis)
            .bind(&col_kind_provenance)
            .bind(&col_valid_from)
            .bind(&col_valid_until)
            .bind(&col_authority_origin)
            .bind(&col_falsifiers)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| to_store_err("store_batch multi-row insert", e))?;

        // Map (title, namespace) -> returned id so every input position
        // (including the ones that collapsed into a later duplicate) can
        // resolve to its persisted id in 1:1 input order.
        let mut id_by_key: std::collections::HashMap<(String, String), String> =
            std::collections::HashMap::with_capacity(rows.len());
        // #2383 (N1) — same key, the agent_id the surviving row RETAINED.
        let mut retained_by_key: std::collections::HashMap<(String, String), String> =
            std::collections::HashMap::with_capacity(rows.len());
        for row in &rows {
            let id: String = row
                .try_get("id")
                .map_err(|e| to_store_err("store_batch read returned id", e))?;
            let title: String = row
                .try_get("title")
                .map_err(|e| to_store_err("store_batch read returned title", e))?;
            let namespace: String = row
                .try_get("namespace")
                .map_err(|e| to_store_err("store_batch read returned namespace", e))?;
            let retained: Option<String> = row
                .try_get("retained_agent_id")
                .map_err(|e| to_store_err("store_batch read retained agent_id", e))?;
            id_by_key.insert((title.clone(), namespace.clone()), id);
            retained_by_key.insert((title, namespace), retained.unwrap_or_default());
        }

        // #2383 (N1) — invariant backstop, same tx: repair any row whose
        // surviving `metadata.agent_id` differs from the identity its envelope
        // was sealed to (a concurrent first-creation that landed between the
        // batched pre-read and this INSERT).
        for idx in keep.iter().copied() {
            let memory = &prepared[idx];
            let key = (memory.title.clone(), memory.namespace.clone());
            let (Some(id), Some(retained)) = (id_by_key.get(&key), retained_by_key.get(&key))
            else {
                continue;
            };
            reconcile_envelope_owner_known(
                &mut tx,
                id,
                &memory.content,
                &batch_seals[idx],
                retained,
            )
            .await?;
        }

        // v1.0.0 #2948 — append ONE identity-only SUPERSEDE leaf per surviving
        // key that overwrote an existing row's durable content in place.
        if !batch_prior_versions.is_empty() {
            for idx in keep.iter().copied() {
                let memory = &prepared[idx];
                let key = (memory.title.clone(), memory.namespace.clone());
                let (Some(prior_version), Some(id)) =
                    (batch_prior_versions.get(&key), id_by_key.get(&key))
                else {
                    continue;
                };
                pg_emit_revision_leaf_if_enabled(
                    &mut tx,
                    id,
                    ai_memory_security::revisions::RecordKind::Supersede,
                    Some(*prior_version),
                    &memory.namespace,
                    Some(ai_memory_core::models::sal_pure::memory_agent_id(memory))
                        .filter(|s| !s.is_empty()),
                    &memory.updated_at,
                )
                .await
                .map_err(|e| to_store_err("append store_batch supersede leaf", e))?;
            }
        }

        // Resolve the 1:1 return vector BEFORE committing so that if the #3690
        // merge backstop suppressed any key (raced hidden occupant), returning
        // `StoreError::Conflict` rolls the entire transaction back atomically.
        let mut ids = Vec::with_capacity(prepared.len());
        for memory in &prepared {
            let key = (memory.title.clone(), memory.namespace.clone());
            let id = id_by_key
                .get(&key)
                .cloned()
                .ok_or_else(|| StoreError::Conflict { id: String::new() })?;
            ids.push(id);
        }

        // Quota: one upsert per distinct (quota_agent_id, namespace),
        // counting every input row (duplicates included — each was a
        // caller-requested write, matching the sequential `store` count).
        let mut quota_groups: std::collections::HashMap<(String, String), (i64, i64)> =
            std::collections::HashMap::new();
        for memory in &prepared {
            let quota_agent_id = resolve_quota_agent_id(ctx, &memory.metadata);
            let entry = quota_groups
                .entry((quota_agent_id, memory.namespace.clone()))
                .or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(memory_storage_bytes(memory));
        }
        for ((agent_id, namespace), (count, bytes)) in &quota_groups {
            let ra_old_q = if pg_ra_rt.is_some() {
                row_attest_pg::read_pg_row_by_text_pk_in_tx(
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                    &[agent_id.as_str(), namespace.as_str()],
                )
                .await?
            } else {
                None
            };
            // #2311 — tenant bulk callers get the atomic in-tx ceiling
            // guard; a tripped ceiling rolls the whole batch back
            // (trait-contract atomicity). Admin contexts stay record-only.
            record_memory_quota_batch_in_tx(
                &mut tx,
                agent_id,
                namespace,
                *count,
                *bytes,
                !ctx.bypass_visibility,
            )
            .await?;
            if let Some(ref rt) = pg_ra_rt {
                row_attest_pg_helpers::attest_pg_text_pk_after_in_tx(
                    rt,
                    &mut tx,
                    ai_memory_sal::row_attest::TABLE_AGENT_QUOTAS,
                    ra_old_q,
                    &[agent_id.as_str(), namespace.as_str()],
                )
                .await?;
            }
        }
        if let Some(ref rt) = pg_ra_rt {
            let unique_ids: Vec<String> = id_by_key.values().cloned().collect();
            let ra_after_mems = row_attest_pg_helpers::read_pg_rows_by_col_in_text_in_tx(
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                "id",
                &unique_ids,
            )
            .await?;
            row_attest_pg_helpers::attest_pg_diff_in_tx(
                rt,
                &mut tx,
                ai_memory_sal::row_attest::TABLE_MEMORIES,
                ra_before_mems,
                ra_after_mems,
            )
            .await?;
        }

        // #10830 (`S3-P1-2`) — atomic in-tx `memory.stored` (plus
        // `agent.registered` for `_agents`) audit rows, matching SQLite
        // `store_batch_impl` and PG `store()`.
        let mut anchor = ai_memory_security::governance::audit::PendingAuditAnchor::default();
        for (memory, id) in prepared.iter().zip(ids.iter()) {
            let audit_actor = memory
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(ctx.effective_principal());
            let row_anchor = lease_audit_7098::append_op_audit_in_tx(
                &mut tx,
                ai_memory_security::signed_events::event_types::MEMORY_STORED,
                audit_actor,
                &[id, &memory.namespace, &memory.title],
            )
            .await
            .map_err(|e| to_store_err("store_batch audit", e))?;
            anchor = anchor.merge(row_anchor);
            if memory.namespace == ai_memory_core::models::AGENTS_NAMESPACE {
                let reg_anchor = lease_audit_7098::append_op_audit_in_tx(
                    &mut tx,
                    ai_memory_security::signed_events::event_types::AGENT_REGISTERED,
                    audit_actor,
                    &[audit_actor, id],
                )
                .await
                .map_err(|e| to_store_err("store_batch agent_register audit", e))?;
                anchor = anchor.merge(reg_anchor);
            }
        }

        pg_commit_and_emit(tx, anchor)
            .await
            .map_err(|e| to_store_err("commit store_batch tx", e))?;

        Ok(ids)
    }
}

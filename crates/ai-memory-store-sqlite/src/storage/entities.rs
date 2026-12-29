// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Register an entity (canonical name + aliases) under a namespace
/// (Pillar 2 / Stream B).
///
/// An entity is stored as a long-tier memory:
/// - `title = canonical_name`
/// - `namespace = namespace`
/// - `tags` includes [`ENTITY_TAG`]
/// - `metadata.kind = "entity"` (so the resolver can never confuse an
///   entity with a regular memory that happens to share a title)
///
/// Aliases live in the `entity_aliases` side table keyed by
/// `(entity_id, alias)`.
///
/// **Idempotency:** if an entity with this `(canonical_name, namespace)`
/// already exists, its ID is reused and `aliases` are merged with
/// `INSERT OR IGNORE`. The returned [`EntityRegistration::created`] is
/// `false` in that case.
///
/// **Collision detection:** if a non-entity memory already occupies
/// `(title=canonical_name, namespace=namespace)`, the call errors
/// rather than silently upgrading it (the upsert path on `insert`
/// would otherwise overwrite the existing row's content/tags). Callers
/// must rename the entity or its colliding memory.
///
/// `extra_metadata` is merged into the entity memory's metadata; any
/// caller-supplied `kind` field is overwritten with `"entity"` and
/// `agent_id` is stamped from the caller (NHI provenance) when
/// `extra_metadata` does not already specify one.
pub fn entity_register(
    conn: &Connection,
    canonical_name: &str,
    namespace: &str,
    aliases: &[String],
    extra_metadata: &serde_json::Value,
    agent_id: Option<&str>,
) -> Result<crate::models::EntityRegistration> {
    let principal = crate::identity::object_owner::MutationPrincipal::from_resolved(agent_id);
    entity_register_as(
        conn,
        canonical_name,
        namespace,
        aliases,
        extra_metadata,
        agent_id,
        &principal,
    )
}

/// [`entity_register`] with the mutation principal explicit (#8557): merging
/// aliases into an EXISTING entity is admitted only for its recorded owner.
pub fn entity_register_as(
    conn: &Connection,
    canonical_name: &str,
    namespace: &str,
    aliases: &[String],
    extra_metadata: &serde_json::Value,
    agent_id: Option<&str>,
    principal: &crate::identity::object_owner::MutationPrincipal,
) -> Result<crate::models::EntityRegistration> {
    use crate::models::{ENTITY_KIND, ENTITY_TAG, EntityRegistration};

    // Wave-2 B7 — fence the existing-entity alias INSERT OR IGNORE as
    // well as the new-entity `insert()` arm (ERRORS-09).
    crate::storage::record_stop::gate_storage_conn(conn)?;

    // #2993 — refuse a credential-bearing alias BEFORE any write. The entity
    // content/title is secret-screened at `insert`, but the `entity_aliases`
    // table bypasses that funnel, so a credential passed as an alias would
    // otherwise land verbatim under the certified `refuse` posture (the
    // canonical_name is already screened). Caller-origin disposition: refuse
    // mode rejects here; redact mode masks the stored form below; off stores
    // verbatim. Screened up-front before opening the write transaction below.
    for alias in aliases {
        crate::secret_screen::screen_for_caller(alias.trim())
            .map_err(|e| anyhow::anyhow!("alias rejected: {e}"))?;
    }

    // #10408 — atomic write boundary covering the entity lookup/collision
    // check, optional `session_signer::seal_sync` replay-ledger admission,
    // `insert(conn, &mem)`, and `entity_aliases` inserts. Any post-seal
    // failure rolls back the `attested_write_ledger` row, entity memory row,
    // and aliases together so no spent ledger row or partial entity survives.
    let (entity_id, created) = connection::in_write_txn(conn, || -> Result<(String, bool)> {
        // #2993 / #10408 (P4-SEC-1): compute the storage form of `canonical_name`
        // BEFORE lookup/collision checks so redact-mode re-registration matches
        // the existing entity (avoiding duplicate sealing) and detects collisions
        // with non-entity rows under the redacted title.
        let stored_canonical = crate::secret_screen::redact_for_storage(canonical_name)
            .unwrap_or_else(|| canonical_name.to_string());

        // Look up an existing live entity in this namespace by stored_canonical +
        // metadata.kind. If a live non-entity memory occupies the same
        // (title, namespace), surface a hard error instead of upserting.
        let existing: Option<(String, String)> = match conn.query_row(
            &format!(
                "SELECT id, metadata FROM memories
                 WHERE namespace = ?1 AND title = ?2
                   AND {}
                   AND COALESCE(json_extract(metadata, '$.kind'), '') = ?3",
                crate::models::TITLE_SLOT_INDEX_PREDICATE
            ),
            params![namespace, &stored_canonical, ENTITY_KIND],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        ) {
            Ok(row) => Some(row),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };

        let (entity_id, created) = if let Some((id, meta)) = existing {
            use crate::identity::object_owner::{authorize_stored_owner, funnel};
            authorize_stored_owner(principal, &meta, &id, funnel::ENTITY_REGISTER)?;
            (id, false)
        } else {
            let collision: Option<String> = match conn.query_row(
                &format!(
                    "SELECT id FROM memories
                     WHERE namespace = ?1 AND title = ?2
                       AND {}
                       AND COALESCE(json_extract(metadata, '$.kind'), '') != ?3",
                    crate::models::TITLE_SLOT_INDEX_PREDICATE
                ),
                params![namespace, &stored_canonical, ENTITY_KIND],
                |r| r.get::<_, String>(0),
            ) {
                Ok(id) => Some(id),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };
            if collision.is_some() {
                // #962 typed envelope — UniqueConflict (409).
                return Err(anyhow::Error::new(StorageError::UniqueConflict {
                    reason: format!(
                        "entity_register: title '{stored_canonical}' in namespace '{namespace}' is already used by a non-entity memory"
                    ),
                }));
            }

            // Build metadata: caller-supplied object merged, kind forced
            // to "entity", agent_id preserved from caller when not set.
            let mut meta_map = match extra_metadata {
                serde_json::Value::Object(m) => m.clone(),
                _ => serde_json::Map::new(),
            };
            // #8443: `content_principal` is server-stamped; a caller value is dropped.
            meta_map.remove(crate::role_grounding::META_CONTENT_PRINCIPAL);
            meta_map.insert(
                "kind".to_string(),
                serde_json::Value::String(ENTITY_KIND.to_string()),
            );
            // #3171 — the RESOLVED id WINS. `or_insert` let a caller-supplied
            // inline `metadata.agent_id` take precedence over the id the MCP
            // handler had just put through `validate_agent_id`, so the owner stamp
            // could carry a value that never crossed the RESERVED_AGENT_IDS check
            // (#977) or the caller binding — the same undeclared-second-identity-
            // channel #3171 removed from `memory_offload`/`memory_deref`. When no
            // id is resolved, an inline value is still honoured unchanged.
            if let Some(a) = agent_id {
                meta_map.insert(
                    "agent_id".to_string(),
                    serde_json::Value::String(a.to_string()),
                );
            }
            // #3014 — the entity row is a memory-creating TENANT write; cross the
            // attestation posture like `store`. entity_register presents no caller
            // signature, so under global-strict attestation it is REFUSED (no
            // provenance-less durable row lands under a posture that promises
            // attestation); under the permissive posture the row's metadata is
            // stamped `attest_level="claimed"` so an attestation census is truthful.
            // Refuses BEFORE the insert below, so no partial row is written.
            let mut metadata = serde_json::Value::Object(meta_map);
            // #9926 — an entity registered by the stdio session agent is sealed
            // (signed and verified) below instead of crossing the unsigned gate.
            let session_agent = agent_id.filter(|a| crate::identity::session_signer::covers(a));
            if session_agent.is_none() {
                crate::identity::attest::gate_unsigned_surface_attestation(&mut metadata)?;
            }

            let now = if session_agent.is_some() {
                crate::identity::attest::now_attestable_rfc3339()
            } else {
                Utc::now().to_rfc3339()
            };
            let mut mem = Memory {
                cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
                valid_from: None,
                valid_until: None,
                id: uuid::Uuid::new_v4().to_string(),
                tier: Tier::Long,
                namespace: namespace.to_string(),
                title: canonical_name.to_string(),
                content: canonical_name.to_string(),
                tags: vec![ENTITY_TAG.to_string()],
                priority: 7,
                confidence: 1.0,
                source: "api".to_string(),
                access_count: 0,
                created_at: now.clone(),
                updated_at: now,
                last_accessed_at: None,
                expires_at: None,
                metadata,
                reflection_depth: 0,
                memory_kind: crate::models::MemoryKind::Observation,
                entity_id: None,
                persona_version: None,
                citations: Vec::new(),
                source_uri: None,
                source_span: None,
                confidence_source: ConfidenceSource::CallerProvided,
                confidence_signals: None,
                confidence_decayed_at: None,
                version: 1,
                lifecycle_state: crate::models::LifecycleState::Open,
                authority_origin: crate::models::AuthorityOrigin::default(),
                falsifiers: Vec::new(),
            };
            if let Some(agent) = session_agent {
                use crate::identity::session_signer::SealOutcome;
                // The unsigned gate was skipped because the signer covers this
                // agent, so anything but `Signed` refuses (fail closed).
                match crate::storage::session_signer::seal_sync(conn, &mut mem, agent) {
                    SealOutcome::Signed => {}
                    SealOutcome::UnsignedOtherAgent => {
                        return Err(crate::errors::refusal(
                            crate::identity::session_signer::SEAL_REFUSAL_PREFIX,
                        ));
                    }
                    SealOutcome::Refused(reason) => return Err(crate::errors::refusal(reason)),
                }
                crate::validate::validate_metadata(&mem.metadata)
                    .context("entity metadata exceeds size limit")?;
            }
            let id = insert_no_overwrite(conn, &mem).context("insert entity memory")?;
            (id, true)
        };

        let now = Utc::now().to_rfc3339();
        {
            let mut stmt = conn.prepare(
                "INSERT OR IGNORE INTO entity_aliases (entity_id, alias, created_at)
                 VALUES (?1, ?2, ?3)",
            )?;
            // canonical_name is always reachable via entity_get_by_alias.
            // Without this row, registering an entity with no aliases makes
            // it unreachable by name (NHI-P3-T2).
            // #2993 — `stored_canonical` computed above holds the STORAGE form
            // so no raw secret lands in `entity_aliases`.
            stmt.execute(params![entity_id, &stored_canonical, now])?;
            for alias in aliases {
                let trimmed = alias.trim();
                if trimmed.is_empty() || trimmed == canonical_name {
                    continue;
                }
                let stored = crate::secret_screen::redact_for_storage(trimmed)
                    .unwrap_or_else(|| trimmed.to_string());
                stmt.execute(params![entity_id, stored, now])?;
            }
        }

        Ok((entity_id, created))
    })?;

    let aliases_out = list_entity_aliases(conn, &entity_id)?;

    Ok(EntityRegistration {
        entity_id,
        canonical_name: canonical_name.to_string(),
        namespace: namespace.to_string(),
        aliases: aliases_out,
        created,
    })
}

/// Resolve an alias to its registered entity (Pillar 2 / Stream B).
///
/// When `namespace` is `Some`, only entities in that namespace are
/// considered. When `None`, all namespaces are searched and the
/// most-recently-created matching entity wins (deterministic
/// disambiguation when the same alias was registered in multiple
/// namespaces).
///
/// Returns `Ok(None)` if no entity claims this alias under the given
/// filter. Returns the full alias set for the resolved entity.
pub fn entity_get_by_alias(
    conn: &Connection,
    alias: &str,
    namespace: Option<&str>,
) -> Result<Option<crate::models::EntityRecord>> {
    use crate::models::{ENTITY_KIND, EntityRecord};

    let trimmed = alias.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let row: std::result::Result<(String, String, String), rusqlite::Error> =
        if let Some(ns) = namespace {
            conn.query_row(
                "SELECT m.id, m.title, m.namespace
                 FROM entity_aliases ea
                 JOIN memories m ON m.id = ea.entity_id
                 WHERE ea.alias = ?1
                   AND m.namespace = ?2
                   AND COALESCE(json_extract(m.metadata, '$.kind'), '') = ?3
                 ORDER BY m.created_at DESC
                 LIMIT 1",
                params![trimmed, ns, ENTITY_KIND],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
        } else {
            conn.query_row(
                "SELECT m.id, m.title, m.namespace
                 FROM entity_aliases ea
                 JOIN memories m ON m.id = ea.entity_id
                 WHERE ea.alias = ?1
                   AND COALESCE(json_extract(m.metadata, '$.kind'), '') = ?2
                 ORDER BY m.created_at DESC
                 LIMIT 1",
                params![trimmed, ENTITY_KIND],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
        };

    let (entity_id, canonical_name, ns) = match row {
        Ok(t) => t,
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
        Err(e) => return Err(e.into()),
    };

    let aliases = list_entity_aliases(conn, &entity_id)?;
    Ok(Some(EntityRecord {
        entity_id,
        canonical_name,
        namespace: ns,
        aliases,
    }))
}

/// Default cap on rows returned by `kg_timeline` when the caller does
/// not specify one (Pillar 2 / Stream C). Sized to fit a reasonable
/// agent context window without paging — callers needing more should
/// pass an explicit limit.
pub const KG_TIMELINE_DEFAULT_LIMIT: usize = 200;

/// Hard ceiling on `kg_timeline` rows. Matches the existing list/recall
/// caps to keep the timeline bounded against pathological entities.
pub const KG_TIMELINE_MAX_LIMIT: usize = 1000;

/// Ordered fact timeline for an entity (Pillar 2 / Stream C —
/// `memory_kg_timeline`). Returns outbound assertions from
/// `source_id`, ordered by `valid_from ASC` and tie-broken by
/// `created_at ASC` for deterministic display.
///
/// Filters:
/// - `since` (RFC3339, inclusive): drop events with `valid_from < since`
/// - `until` (RFC3339, inclusive): drop events with `valid_from > until`
/// - `limit`: row cap, clamped to [1, [`KG_TIMELINE_MAX_LIMIT`]]
///
/// Rows with NULL `valid_from` are excluded — a link without a
/// valid-from anchor cannot be ordered on the timeline. The schema-v15
/// migration backfilled legacy rows to `created_at`, and the `link()`
/// path stamps the column on every new insert, so this is a hard
/// guarantee for current code; the explicit `IS NOT NULL` guard exists
/// to keep external writes (`store/sqlite.rs`, custom migrations) from
/// silently producing invisible links.
///
/// Cross-namespace by design: timelines often span the same canonical
/// entity asserted by agents in different namespaces. Callers can
/// post-filter by `target_namespace` if they need a namespace-scoped
/// view.
///
/// v0.7 AGE acceleration onramp (charter §"Stream C" bullet 4). When
/// the v0.7 SAL ships with Apache AGE, the equivalent property-graph
/// query is:
///
/// ```cypher
/// MATCH (s {id: $source_id})-[r {valid_from IS NOT NULL,
///        valid_from >= $since, valid_from <= $until}]->(t)
/// WHERE t.id <> s.id  // exclude self-loops
/// RETURN t.id, r.relation, r.valid_from, r.valid_until, r.observed_by
/// ORDER BY r.valid_from ASC, r.created_at ASC
/// LIMIT $limit
/// ```
///
/// Stub left here per charter intent so the v0.7 migration has a 1:1
/// reference query.
pub fn kg_timeline(
    conn: &Connection,
    source_id: &str,
    since: Option<&str>,
    until: Option<&str>,
    limit: Option<usize>,
) -> Result<Vec<crate::models::KgTimelineEvent>> {
    use crate::models::KgTimelineEvent;

    let cap = limit
        .unwrap_or(KG_TIMELINE_DEFAULT_LIMIT)
        .clamp(1, KG_TIMELINE_MAX_LIMIT);

    // Compose the predicate dynamically for `since` / `until`. #2266:
    // compare parsed instants rather than signed wire bytes. Link validity is
    // inside the H2 signature, so normalizing the stored text would invalidate
    // existing peer signatures; the registered chrono-backed projection
    // accepts equivalent RFC3339 offset renderings without mutating their
    // authenticated bytes. Unparseable values yield NULL and fail closed.
    let valid_time_fn = connection::SQL_FN_RFC3339_EPOCH_MICROS;
    let src_lifecycle_vis = crate::models::lifecycle_visible_clause("s");
    let tgt_lifecycle_vis = crate::models::lifecycle_visible_clause("m");
    let mut sql = format!(
        "SELECT ml.target_id, ml.relation, ml.valid_from, ml.valid_until,
                ml.observed_by, m.title, m.namespace, ml.created_at
         FROM memory_links ml
         JOIN memories s ON s.id = ml.source_id
         JOIN memories m ON m.id = ml.target_id
         WHERE ml.source_id = ?1
           AND {valid_time_fn}(ml.valid_from) IS NOT NULL
           {src_lifecycle_vis}
           {tgt_lifecycle_vis}",
    );
    let mut binds: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(source_id.to_string())];
    if let Some(s) = since {
        sql.push_str(&format!(
            " AND {valid_time_fn}(ml.valid_from) >= {valid_time_fn}(?"
        ));
        sql.push_str(&(binds.len() + 1).to_string());
        sql.push(')');
        binds.push(Box::new(s.to_string()));
    }
    if let Some(u) = until {
        sql.push_str(&format!(
            " AND {valid_time_fn}(ml.valid_from) <= {valid_time_fn}(?"
        ));
        sql.push_str(&(binds.len() + 1).to_string());
        sql.push(')');
        binds.push(Box::new(u.to_string()));
    }
    sql.push_str(&format!(
        " ORDER BY {valid_time_fn}(ml.valid_from) ASC, ml.created_at ASC, ml.target_id ASC, ml.relation ASC LIMIT ?"
    ));
    sql.push_str(&(binds.len() + 1).to_string());
    binds.push(Box::new(i64::try_from(cap).unwrap_or(i64::MAX)));

    let mut stmt = conn.prepare(&sql)?;
    let bind_refs: Vec<&dyn rusqlite::ToSql> = binds.iter().map(AsRef::as_ref).collect();
    let rows = stmt.query_map(rusqlite::params_from_iter(bind_refs), |row| {
        Ok(KgTimelineEvent {
            target_id: row.get(0)?,
            relation: row.get(1)?,
            valid_from: row.get(2)?,
            valid_until: canonical_valid_until_on_read(row.get(3)?),
            observed_by: row.get(4)?,
            title: row.get(5)?,
            target_namespace: row.get(6)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

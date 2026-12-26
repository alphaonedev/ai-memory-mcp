// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v1.0.0 #2948 — postgres twin of the sqlite `insert_inner` COW-supersede
/// version pre-probe. When the append-only spine is armed, returns the existing
/// `(title, namespace)` row's `version` BEFORE an upsert so the caller can append
/// ONE identity-only SUPERSEDE leaf iff the upsert lands on the conflict arm (an
/// in-place content overwrite). `None` when the spine is OFF (default → no probe,
/// byte-identical) or when no prior row exists (a fresh INSERT). MUST run in the
/// SAME tx as the upsert (caller-held) so the probe cannot race the write.
/// v1.0.0 #2954 — acquire an xact-scoped advisory lock keyed on
/// `(hashtext(title), hashtext(namespace))` so concurrent same-`(title,
/// namespace)` upserts SERIALIZE within their transactions. This closes the
/// FRESH-INSERT TOCTOU on BOTH postgres COW-supersede probes (#2948 create funnel
/// + #2954 federation funnel): the version/pre-image `SELECT` only sees a
/// COMMITTED row, so under READ COMMITTED two peers/callers racing on a key with
/// NO row yet could BOTH probe `None`, then the `ON CONFLICT` loser overwrites the
/// winner's content in place with no pre-image → a MISSED supersede leaf (the
/// audit hole). The lock (auto-released at tx end) blocks the second caller until
/// the first COMMITs, so its probe reliably sees the row and emits its leaf.
///
/// The two-arg int4 form keys on two `hashtext` ints — deliberately NOT the
/// one-arg `hashtext(title || sep || namespace)`, because a NUL separator is an
/// illegal byte in a postgres `text` value and any other separator re-introduces
/// the `'a'||'bc'` == `'ab'||'c'` collision this form avoids. Callers that take
/// MULTIPLE keys in one tx (`store_batch`) MUST acquire them in a consistent
/// order (see its sorted probe loop) so two batches cannot deadlock; single-key
/// callers are trivially deadlock-free.
///
/// # Errors
/// Propagates the lock query error.
pub(super) async fn pg_advisory_lock_title_namespace(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    title: &str,
    namespace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(super::chain_append::SQL_ACQUIRE_CHAIN_ADVISORY_LOCK)
        .bind(title)
        .bind(namespace)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

/// #3008 parity (v1.0.0 batch-2) — transaction-scoped advisory lock that
/// serializes `action_edges` writes on a postgres backend.
///
/// The sqlite twin runs the self-edge check, the reachability (cycle) probe and
/// the INSERT under ONE held `state.lock().await` connection mutex, so the
/// gate and the write are atomic. The postgres adapter ran the probe and the
/// INSERT as two INDEPENDENT pool statements: under READ COMMITTED two
/// concurrent adds of opposing arcs (`A -> B` and `B -> A`) can each probe a
/// cycle-free graph and then both commit, closing exactly the ordering cycle
/// #3008 exists to prevent — a CORRUPTED ordering DAG that wedges
/// `action_frontier` forever.
///
/// One global key (rather than per-endpoint row locks) is required for
/// correctness: two DISJOINT new edges can co-close a cycle, so locking only
/// the endpoints of one edge cannot see the other writer. Action edges are a
/// low-volume coordination surface, so full serialization is the cheap,
/// obviously-correct choice — and it exactly reproduces the sqlite posture.
/// The lock is `_xact_` scoped, so it is released by COMMIT/ROLLBACK and can
/// never leak on an error path. Single-key, so it is trivially deadlock-free
/// (CONCURRENCY-04).
///
/// # Errors
/// Propagates the lock query error.
pub(super) async fn pg_advisory_lock_action_edges(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<(), sqlx::Error> {
    pg_advisory_xact_lock_key(tx, PG_ACTION_EDGES_LOCK_KEY).await
}

/// #8557 / #8790 — the ONE owner gate (`authorize_owner_mutation_on`) on
/// the context principal, as the `PermissionDenied` envelope the sqlite twin
/// returns (`target` = the namespace or the `from` action the caller named).
///
/// # Errors
/// `PermissionDenied` with reason `CALLER_DOES_NOT_OWN_OBJECT`.
pub(super) fn pg_owner_gate(
    ctx: &CallerContext,
    owner_metadata: &serde_json::Value,
    object_id: &str,
    funnel: &'static str,
    target: &str,
) -> StoreResult<()> {
    use ai_memory_security::identity::object_owner::{
        OWNER_GATE_ACTION, authorize_owner_mutation_on,
    };
    authorize_owner_mutation_on(
        &ai_memory_sal::identity_sal::mutation_principal_from_context(ctx),
        owner_metadata,
        object_id,
        ai_memory_security::identity::owner_stamp::MutationSite::postgres(funnel),
    )
    .map_err(|refusal| StoreError::PermissionDenied {
        action: OWNER_GATE_ACTION.to_string(),
        target: target.to_string(),
        reason: refusal.to_string(),
    })
}

/// v1.0.0 #3535 — the ONE single-key transaction-scoped advisory lock.
///
/// Three seams serialize a whole-relation check-and-act this way (action
/// edges here, the #3529 last-key revoke and the #3535 bind conflict in
/// `postgres/api_key_*`), and the statement was being written out at each of
/// them. One helper, so the lock DISCIPLINE — `_xact_` scoped, released by
/// COMMIT/ROLLBACK with no path to leak, single-key and therefore trivially
/// deadlock-free (CONCURRENCY-04) — is stated once and cannot drift between
/// callers.
///
/// # Errors
/// Propagates the lock query error.
pub(super) async fn pg_advisory_xact_lock_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(key)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

/// #8744 — the lock class of [`pg_lock_memory_id_in_tx`] (the first key of the
/// two-key advisory lock; the memory id is the second).
pub(super) const PG_MEMORY_ID_LOCK_CLASS: &str = "ai-memory.memory-id";

/// #8744 — serialize every federation-receive upsert and every hard delete of
/// one memory id. Under READ COMMITTED a hard delete cannot see (and so cannot
/// remove) a row a concurrent receive has inserted but not committed, and the
/// receive's tombstone probe cannot see the delete's uncommitted tombstone, so
/// both can commit and the deleted id comes back. Taking this transaction-scoped
/// lock as the FIRST statement of each transaction (before any row lock, so the
/// order is the same everywhere) makes one of them commit first and the other
/// see it. Released at commit or rollback.
///
/// # Errors
///
/// The `sqlx` error of the lock statement.
pub(super) async fn pg_lock_memory_id_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(super::chain_append::SQL_ACQUIRE_CHAIN_ADVISORY_LOCK)
        .bind(PG_MEMORY_ID_LOCK_CLASS)
        .bind(id)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

pub(super) async fn pg_probe_upsert_prior_version(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    title: &str,
    namespace: &str,
) -> Result<Option<i64>, sqlx::Error> {
    if !ai_memory_security::config::append_only_enabled() {
        return Ok(None);
    }
    // #2954 — serialize concurrent same-key create-funnel upserts so a
    // fresh-insert race cannot make the loser overwrite content with no leaf.
    pg_advisory_lock_title_namespace(tx, title, namespace).await?;
    // #3690 — the row a conflict-merge overwrites is the LIVE slot holder (the
    // v100 partial index excludes tombstones), so only its version is a
    // pre-image; a tombstone beside the key is never merged into.
    sqlx::query_scalar::<_, i64>(&format!(
        "SELECT version FROM memories WHERE title = $1 AND namespace = $2 AND {}",
        ai_memory_core::models::TITLE_SLOT_INDEX_PREDICATE
    ))
    .bind(title)
    .bind(namespace)
    .fetch_optional(&mut **tx)
    .await
}

/// #3690 — postgres twin of `crate::storage::title_slot_holder`: the LIVE
/// occupant of `(title, namespace)` (the row the v100 partial unique index
/// knows about), with its admission derived ONCE from the lifecycle text it
/// carries. `None` when the slot is free, which includes "held only by a
/// tombstone".
pub(super) struct PgTitleSlotHolder {
    pub(super) id: String,
    pub(super) version: i64,
    pub(super) admission: ai_memory_core::models::TitleSlotAdmission,
    pub(super) content: String,
    pub(super) tier: Tier,
    pub(super) priority: i32,
    pub(super) confidence: f64,
    pub(super) metadata: serde_json::Value,
    pub(super) valid_from: Option<String>,
    pub(super) valid_until: Option<String>,
}

/// The admission is decided by THE ONE two-axis predicate
/// [`crate::visibility::title_slot_admission`] (lifecycle + the `viewer`'s
/// scope visibility). `executor` is the funnel's open transaction or, for the
/// pool-level `find_by_title_namespace` probe, the pool.
pub(super) async fn pg_title_slot_holder<'e, E>(
    executor: E,
    title: &str,
    namespace: &str,
    viewer: Option<&str>,
) -> Result<Option<PgTitleSlotHolder>, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(&format!(
        "SELECT id, version, lifecycle_state, namespace, metadata, content, tier, \
                priority, confidence, valid_from, valid_until FROM memories \
         WHERE title = $1 AND namespace = $2 AND {} LIMIT 1",
        ai_memory_core::models::TITLE_SLOT_INDEX_PREDICATE
    ))
    .bind(title)
    .bind(namespace)
    .fetch_optional(executor)
    .await?;
    row.map(|r| {
        let id: String = r.try_get("id")?;
        let state: String = r.try_get(ai_memory_core::models::field_names::LIFECYCLE_STATE)?;
        let ns: String = r.try_get("namespace")?;
        let metadata: serde_json::Value = r.try_get("metadata")?;
        let admission = ai_memory_core::visibility::title_slot_admission(
            &ai_memory_core::visibility::TitleSlotOccupant {
                id: &id,
                namespace: &ns,
                metadata: &metadata,
                lifecycle_state: &state,
            },
            viewer,
        );
        let tier_raw: String = r.try_get("tier")?;
        Ok(PgTitleSlotHolder {
            id,
            version: r.try_get("version")?,
            admission,
            content: r.try_get("content")?,
            tier: Tier::from_str(&tier_raw).unwrap_or(Tier::Mid),
            priority: r.try_get("priority")?,
            confidence: r.try_get("confidence")?,
            metadata,
            valid_from: r
                .try_get::<Option<String>, _>(ai_memory_core::models::field_names::VALID_FROM)?,
            valid_until: r
                .try_get::<Option<String>, _>(ai_memory_core::models::field_names::VALID_UNTIL)?,
        })
    })
    .transpose()
}

/// #3696 — the READ-visibility identity a SAL write funnel decides admission
/// as: the caller's own agent id, or `None` (trust-all, lifecycle axis only)
/// for a `bypass_visibility` system principal.
pub(super) fn pg_admission_viewer(ctx: &CallerContext) -> Option<&str> {
    (!ctx.bypass_visibility).then_some(ctx.agent_id.as_str())
}

/// #3690 — postgres twin of `crate::storage::same_id_hidden_row_under_key`:
/// the row already stored under the INCOMING id when it carries the SAME
/// `(title, namespace)` but is not the slot holder (so it is hidden — a
/// tombstone, or a quarantined / contaminated row). `None` when no row
/// carries the id, or when it carries the id under a different key (the
/// pre-#3690 PRIMARY KEY error stands there).
pub(super) struct PgSameIdHiddenRow {
    pub(super) version: i64,
    pub(super) admission: ai_memory_core::models::TitleSlotAdmission,
}

pub(super) async fn pg_same_id_hidden_row_under_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    memory: &Memory,
) -> Result<Option<PgSameIdHiddenRow>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT title, namespace, version, lifecycle_state FROM memories WHERE id = $1",
    )
    .bind(&memory.id)
    .fetch_optional(&mut **tx)
    .await?;
    row.map(|r| {
        let title: String = r.try_get("title")?;
        let namespace: String = r.try_get("namespace")?;
        let version: i64 = r.try_get("version")?;
        let state: String = r.try_get(ai_memory_core::models::field_names::LIFECYCLE_STATE)?;
        Ok(
            (title == memory.title && namespace == memory.namespace).then(|| PgSameIdHiddenRow {
                version,
                admission: ai_memory_core::models::LifecycleState::title_slot_admission_for(&state),
            }),
        )
    })
    .transpose()
    .map(Option::flatten)
}

/// #3690 — what a create funnel learned about the `(title, namespace)` slot
/// BEFORE its statement, from the ONE predicate
/// (`LifecycleState::title_slot_admission`) the statement's conflict target
/// and merge backstop also encode. Mirrors the sqlite `insert_inner`
/// pre-probe exactly.
pub(super) struct PgTitleSlotVerdict {
    /// The LIVE, caller-visible occupant (a merge target), if any.
    pub(super) holder: Option<PgTitleSlotHolder>,
    /// `RestoreSameId` found the caller's OWN tombstone under this key and no
    /// live holder: the merge arm is re-targeted at the PRIMARY KEY (vote Q3).
    pub(super) restore_tombstone_by_id: bool,
    /// The append-only SUPERSEDE pre-image version, when the spine is armed.
    pub(super) prior_version: Option<i64>,
}

/// #3690 / #3695 / #3626 — TITLE-SLOT ADMISSION for the postgres create
/// funnels. A hidden-for-security holder (`quarantined` / `contaminated` /
/// unreadable) keeps its slot and REFUSES every arm with a typed conflict
/// whose id is EMPTY (the hidden row is never named); a `RestoreSameId` whose
/// key a DIFFERENT live row holds is refused naming that row; a same-id row
/// hidden under this key admits only a restore of a TOMBSTONE (in place,
/// stays tombstoned) and refuses everything else unnamed. `prior_version` is
/// read under the #2954 advisory lock so it cannot race the upsert.
pub(super) async fn pg_title_slot_admission(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    memory: &Memory,
    conflict_arm: ai_memory_sal::sal_types::InsertConflictArm,
    viewer: Option<&str>,
) -> StoreResult<PgTitleSlotVerdict> {
    let prior_version = pg_probe_upsert_prior_version(tx, &memory.title, &memory.namespace)
        .await
        .map_err(|e| to_store_err("probe upsert prior version", e))?;
    let holder = pg_title_slot_holder(&mut **tx, &memory.title, &memory.namespace, viewer)
        .await
        .map_err(|e| to_store_err("title-slot admission probe", e))?;
    // The same-id row under this key that is NOT the holder (hidden), read
    // only when no live holder exists.
    let same_id_hidden = if holder.is_none() {
        pg_same_id_hidden_row_under_key(tx, memory)
            .await
            .map_err(|e| to_store_err("same-id hidden-row probe", e))?
    } else {
        None
    };
    // ONE arm × occupant matrix for all three arms on both adapters
    // (`visibility::title_slot_disposition`); this funnel only routes.
    let facts = ai_memory_core::visibility::TitleSlotFacts {
        holder: holder.as_ref().map(|h| (h.id.clone(), h.admission)),
        same_id_hidden: same_id_hidden.as_ref().map(|r| r.admission),
    };
    let restore_tombstone_by_id = match ai_memory_core::visibility::title_slot_disposition(
        conflict_arm,
        &memory.id,
        &facts,
    ) {
        ai_memory_core::visibility::TitleSlotDisposition::Proceed => false,
        ai_memory_core::visibility::TitleSlotDisposition::ProceedByPrimaryKey => true,
        ai_memory_core::visibility::TitleSlotDisposition::Refuse { named } => {
            return Err(StoreError::Conflict {
                id: named.unwrap_or_default(),
            });
        }
    };
    let prior_version = prior_version.or_else(|| {
        ai_memory_security::config::append_only_enabled()
            .then(|| same_id_hidden.as_ref().map(|r| r.version))
            .flatten()
    });
    Ok(PgTitleSlotVerdict {
        holder,
        restore_tombstone_by_id,
        prior_version,
    })
}

/// v1.0.0 #2954 — the pre-merge image of the `(title, namespace)` row the
/// postgres federation newer-wins upsert ([`PostgresStore::apply_remote_memory`])
/// may overwrite. The postgres twin of the sqlite [`crate::storage::FederationMergePreimage`].
pub(super) struct PgFederationMergePreimage {
    /// The surviving local row's `updated_at` (the primary LWW key the
    /// `CASE WHEN EXCLUDED.updated_at > memories.updated_at` arm compares).
    pub(super) updated_at: DateTime<Utc>,
    /// The surviving local row's `id` (the `EXCLUDED.id > memories.id`
    /// equal-timestamp tiebreak operand).
    pub(super) id: String,
    /// The pre-supersede `version` recorded as the leaf's `prior_version`.
    pub(super) version: i64,
    /// The stored `content` column (plaintext when encryption is off, the
    /// placeholder when on).
    pub(super) content: String,
    /// The stored at-rest ciphertext envelope (NULL when encryption is off).
    pub(super) encrypted_envelope: Option<Vec<u8>>,
    /// #4206 — the row's `metadata.agent_id`, the identity its envelope is
    /// sealed to (`""` for an unowned / legacy row).
    pub(super) owner_agent_id: String,
}

/// v1.0.0 #2954 — probe the `(title, namespace)` row
/// [`PostgresStore::apply_remote_memory`]'s newer-wins upsert may overwrite,
/// `SELECT … FOR UPDATE` inside the caller's transaction so the probe and the
/// upsert are ONE atomic unit under READ COMMITTED (the row lock blocks a
/// concurrent writer from slipping between the probe and the upsert, so the
/// Rust-side won-and-changed predicate cannot diverge from the SQL `CASE`).
/// `None` when no live row holds the slot (a fresh INSERT destroys nothing).
/// Always read (#4206: the pre-merge archive snapshot needs it whether or not
/// the append-only spine is armed; the SUPERSEDE leaf itself stays gated inside
/// [`pg_emit_revision_leaf_if_enabled`]). The row filter is the title-slot
/// index predicate, so the probed row is exactly the one the partial
/// `ON CONFLICT` target resolves to. MUST run in the SAME tx as the upsert
/// (caller-held).
pub(super) async fn pg_probe_federation_merge_preimage(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    title: &str,
    namespace: &str,
) -> Result<Option<PgFederationMergePreimage>, sqlx::Error> {
    // #2954 — serialize concurrent same-`(title, namespace)` applies WITHIN the
    // caller's tx so a FRESH-INSERT race cannot silently drop a leaf. The
    // `FOR UPDATE` below only locks an EXISTING row; when NO row holds the key
    // yet, two peers pushing the same key under READ COMMITTED could BOTH probe
    // `None`, then the ON CONFLICT loser overwrites the winner's content in
    // place with NO pre-image → no supersede leaf (the sqlite path is immune —
    // its `BEGIN IMMEDIATE` RESERVED lock already spans probe→upsert). Exactly
    // ONE key is locked per apply (a single memory), so there is no
    // lock-ordering deadlock. #4206: taken on every apply, because the
    // pre-merge archive snapshot needs the same race-free pre-image.
    pg_advisory_lock_title_namespace(tx, title, namespace).await?;
    let row = sqlx::query(&format!(
        "SELECT updated_at, id, version, content, encrypted_envelope, \
                COALESCE(metadata->>'agent_id', '') AS owner_agent_id \
         FROM memories WHERE title = $1 AND namespace = $2 AND {} FOR UPDATE",
        ai_memory_core::models::TITLE_SLOT_INDEX_PREDICATE
    ))
    .bind(title)
    .bind(namespace)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(PgFederationMergePreimage {
        updated_at: row.try_get(field_names::UPDATED_AT)?,
        id: row.try_get("id")?,
        version: row.try_get("version")?,
        content: row.try_get("content")?,
        encrypted_envelope: row.try_get(field_names::ENCRYPTED_ENVELOPE)?,
        owner_agent_id: row.try_get("owner_agent_id")?,
    }))
}

/// #4206 — the inbound row wins the title-slot LWW tiebreak, byte-for-byte the
/// `ON CONFLICT … CASE` arm of `apply_remote_memory` (`timestamptz` at
/// MICROSECOND resolution, then `id`). `inbound_updated_at` is truncated to µs
/// so a sub-µs tie cannot disagree with the SQL (#2954 FIX 4).
pub(super) fn pg_inbound_wins(
    pre: &PgFederationMergePreimage,
    inbound_updated_at: DateTime<Utc>,
    inbound_id: &str,
) -> bool {
    use chrono::DurationRound;
    let inbound_us = inbound_updated_at
        .duration_trunc(chrono::Duration::microseconds(1))
        .unwrap_or(inbound_updated_at);
    inbound_us > pre.updated_at || (inbound_us == pre.updated_at && inbound_id > pre.id.as_str())
}

/// v1.0.0 #2383 (N1) — BATCHED twin of [`seal_content_for_upsert`] for the
/// multi-row `store_batch` upsert.
///
/// Reuses the live slot holders already fetched by [`pg_prefetch_store_batch`]
/// so sealing costs zero extra database lookups even under encryption-on bulk
/// ingest. Returns one [`UpsertSeal`] per input memory, in input order.
///
/// # Errors
/// Backend errors from the key lookup, or [`StoreError::IntegrityFailed`] from
/// a failed seal (see [`UpsertSeal::seal`]).
pub(super) async fn seal_content_for_upsert_batch(
    conn: &mut sqlx::PgConnection,
    memories: &[std::borrow::Cow<'_, Memory>],
    live_holders: &std::collections::HashMap<(String, String), PgBatchPrefetchedHolder>,
) -> StoreResult<Vec<UpsertSeal>> {
    let encrypt_on = ai_memory_security::encryption::encryption_enabled(None);
    let mut seals = Vec::with_capacity(memories.len());
    for memory in memories {
        let sealed_under = if encrypt_on {
            let key = (memory.title.clone(), memory.namespace.clone());
            // #3626 — an existing row with the key ABSENT retains NO owner
            // after the merge (the arm drops the incoming id), so it maps to
            // the empty id like a present json-null does; only a key-less KEY
            // (no existing live row) falls through to the incoming id below.
            if let Some(holder) = live_holders.get(&key) {
                if holder.has_agent_id {
                    holder.agent_id_text.clone().unwrap_or_default()
                } else {
                    String::new()
                }
            } else {
                metadata_agent_id_slot(&memory.metadata)
                    .unwrap_or_default()
                    .to_string()
            }
        } else {
            metadata_agent_id_slot(&memory.metadata)
                .unwrap_or_default()
                .to_string()
        };
        seals.push(UpsertSeal::seal(&mut *conn, memory, sealed_under).await?);
    }
    Ok(seals)
}

/// v1.0.0 #2383 (N1) — post-write backstop enforcing the invariant "a non-NULL
/// `encrypted_envelope` MUST open under the row's persisted `metadata.agent_id`",
/// even when the pre-read in [`retained_agent_id_for_upsert`] raced a concurrent
/// first-creation (postgres READ COMMITTED admits exactly that window).
///
/// The lookup is keyed on `encrypted_envelope = <our bytes>` so it fires ONLY for
/// the row that actually carries the envelope this call sealed; a newer-wins merge
/// whose inbound row LOST keeps the local envelope (already consistent) and matches
/// nothing. Envelopes carry a fresh random DEK + nonce per seal, so the byte match
/// is an exact identity test.
///
/// No-op when at-rest encryption is off. MUST be awaited on the SAME transaction as
/// the upsert so no reader observes the intermediate state.
pub(super) async fn reconcile_envelope_owner(
    conn: &mut sqlx::PgConnection,
    id: &str,
    plaintext: &str,
    seal: &UpsertSeal,
) -> StoreResult<()> {
    let Some(our_envelope) = seal.envelope() else {
        return Ok(());
    };
    let retained: Option<Option<String>> = sqlx::query_scalar(
        "SELECT metadata->>'agent_id' FROM memories WHERE id = $1 AND encrypted_envelope = $2",
    )
    .bind(id)
    .bind(our_envelope)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| to_store_err("reconcile envelope owner", e))?;
    let Some(retained) = retained else {
        // Our envelope is not the one that survived — nothing to reconcile.
        return Ok(());
    };
    reconcile_envelope_owner_known(conn, id, plaintext, seal, &retained.unwrap_or_default()).await
}

/// v1.0.0 #2383 (N1) — core of [`reconcile_envelope_owner`] for callers that
/// ALREADY know the surviving row's retained `agent_id` (the multi-row
/// `store_batch` learns it from its `RETURNING` clause, so it needs no extra
/// lookup). No-op when the retained identity matches what we sealed to.
pub(super) async fn reconcile_envelope_owner_known(
    conn: &mut sqlx::PgConnection,
    id: &str,
    plaintext: &str,
    seal: &UpsertSeal,
    retained: &str,
) -> StoreResult<()> {
    let Some(our_envelope) = seal.envelope() else {
        return Ok(());
    };
    if retained == seal.sealed_under {
        return Ok(());
    }
    tracing::warn!(
        target: ENVELOPE_OWNER_RECONCILE_TARGET,
        memory_id = %id,
        sealed_under = %seal.sealed_under,
        retained_agent_id = %retained,
        "{ENVELOPE_OWNER_RECONCILED_MSG}"
    );
    // Re-seal the SAME plaintext under the retained identity. `seal_content`
    // fails closed on an empty retained id, rolling the enclosing transaction
    // back rather than leaving an unreadable row on disk.
    let repaired = seal_content_guarded(&mut *conn, plaintext, retained).await?;
    let Some((repaired_envelope, placeholder)) = repaired else {
        return Err(StoreError::IntegrityFailed {
            detail: format!(
                "at-rest encryption was disabled mid-write; refusing to reconcile the envelope of memory {id}"
            ),
        });
    };
    // APPEND-ONLY-SANCTIONED (#1823 G6) — CIPHERTEXT RE-KEY, not a content
    // revision (postgres twin of the sqlite `reconcile_envelope_owner`
    // sanction). This rewrites the ENCODING of content this very transaction
    // just committed: the same plaintext, re-sealed to the identity the
    // surviving row retained. The durable memory TEXT is bit-identical before
    // and after (`content` goes placeholder -> the same placeholder; only the
    // AEAD envelope's recipient key changes), so there is no new version to
    // record — and the enclosing write funnel has ALREADY appended the
    // revision leaf for the write being repaired. Emitting a second leaf here
    // would assert a content change that did not happen. The
    // `encrypted_envelope = $2` guard scopes the UPDATE to the exact row still
    // carrying the envelope we wrote.
    sqlx::query(
        "UPDATE memories SET content = $3, encrypted_envelope = $4 \
         WHERE id = $1 AND encrypted_envelope = $2",
    )
    .bind(id)
    .bind(our_envelope)
    .bind(placeholder)
    .bind(repaired_envelope)
    .execute(&mut *conn)
    .await
    .map_err(|e| to_store_err("reconcile envelope owner update", e))?;
    Ok(())
}

/// #3420 — force a row's attestation keys to the substrate-ENTITLED pair,
/// inside the caller's transaction, after the update statement has landed.
///
/// The postgres update funnels merge `metadata` in SQL (a `jsonb` overlay whose
/// `$N::JSONB IS NULL` arm deliberately keeps the stored blob for a
/// metadata-less patch), so the entitled pair cannot be folded into the bind
/// list without changing that COALESCE semantic. One extra PK-keyed statement
/// in the SAME transaction is the exact equivalent of the sqlite twin's in-Rust
/// correction: the row is updated WITH its entitled attestation, or the tx rolls
/// back and nothing is.
///
/// # Errors
///
/// Propagates the statement failure so the enclosing tx rolls back — an update
/// that cannot reconcile its attestation must not commit (fail closed).
pub(super) async fn pg_apply_entitled_attestation_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
    entitled: &ai_memory_security::identity::attest::EntitledAttestation,
) -> StoreResult<()> {
    sqlx::query(
        "UPDATE memories \
            SET metadata = ((metadata - $2::TEXT) - $3::TEXT) || $4::JSONB \
          WHERE id = $1",
    )
    .bind(id)
    .bind(ai_memory_core::models::field_names::ATTEST_LEVEL)
    .bind(ai_memory_core::models::field_names::WRITE_SIGNATURE)
    .bind(entitled.as_overlay())
    .execute(&mut **tx)
    .await
    .map_err(|e| to_store_err("reconcile row attestation (#3420)", e))?;
    Ok(())
}

/// #1709 §11.4 Pillar-1 FRONTIER — the UNBLOCKED `WHERE`-tail shared by the
/// postgres `action_frontier` / `action_next` reads. `$1` is the namespace.
///
/// v1.0.0 #3179 — this is now literally the SAME predicate the sqlite
/// `crate::actions::frontier` runs, because both are formatted from the one
/// [`crate::actions::frontier_where_tail_with`] fragment (this call supplies
/// the postgres `$1` placeholder). It is no longer a hand-copied twin.
///
/// The prior hand-copy carried only TWO of the three `NOT EXISTS` clauses —
/// the #3008 `unlocks` clause was never mirrored — so a pending action whose
/// ONLY dependency was an `EdgeType::Unlocks` edge was served to agents by
/// `action_frontier` / `action_next` on postgres while sqlite held it back.
/// The doc comment here asserted the two were "byte-for-byte the same
/// predicate", which hid the divergence from every reviewer who read it. The
/// claim is now true by construction rather than by assertion.
pub(super) fn pg_frontier_where_tail() -> String {
    ai_memory_sal::sal_workflows::frontier_where_tail_with(PG_FRONTIER_NS_PLACEHOLDER)
}

/// v1.0.0 #3180 — read one pending action INSIDE the caller's transaction,
/// so the deny-audit emit hashes the same snapshot the decision UPDATE just
/// produced.
///
/// # Errors
///
/// Propagates the query or projection error.
pub(super) async fn pg_get_pending_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
) -> StoreResult<Option<ai_memory_core::models::PendingAction>> {
    let row = sqlx::query(PG_PENDING_ACTION_SELECT)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| to_store_err("get_pending in tx", e))?;
    row.as_ref().map(pg_row_to_pending_action).transpose()
}

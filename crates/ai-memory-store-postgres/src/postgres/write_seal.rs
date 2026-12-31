// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #1558 batch 5 wave 2 — canonical `"serialize {field}: {e}"` detail
/// string for the serde-to-column encode failures (`tags`, `citations`,
/// `source_span`, `confidence_signals`). Byte-identical to the prior
/// inline `format!` at every site.
pub(super) fn serialize_err(field: &str, e: impl std::fmt::Display) -> String {
    format!("serialize {field}: {e}")
}

/// #9949 / #10403 — the `updated_at` instant a postgres write funnel binds
/// to the `timestamptz` column, and the ONLY value [`local_stamped_metadata`]
/// stamps. It wraps the backend-free [`WriteClock`] the sqlite funnels
/// store too (one normaliser, so the backends cannot drift): a leap second
/// folds into the next whole second with its fraction kept (what the
/// `timestamptz` input function does), sub-microsecond digits floor, and a
/// UTC year outside 0000 to 9999, an unparseable value or a value over the
/// length ceiling is refused with the exact [`WriteClockError`] reason as
/// `IntegrityFailed`, before any write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PgWriteClock(pub(super) WriteClock);

/// #10403 — a refused write clock is `IntegrityFailed` with the shared
/// reason text, the same envelope the sqlite adapter returns.
pub(super) fn write_clock_refused(e: &WriteClockError) -> StoreError {
    StoreError::IntegrityFailed {
        detail: e.to_string(),
    }
}

/// #10403 — any other caller clock of a memory write funnel, through the
/// same [`WriteClock`] rule as `updated_at`: the instant to bind, or the
/// exact refusal. Never a silent NULL for a value that does not parse.
pub(super) fn pg_write_clock(field: &'static str, text: &str) -> StoreResult<DateTime<Utc>> {
    WriteClock::from_caller(field, text)
        .map(WriteClock::instant)
        .map_err(|e| write_clock_refused(&e))
}

/// #10403 — [`pg_write_clock`] for an optional clock column.
pub(super) fn pg_write_clock_opt(
    field: &'static str,
    text: Option<&str>,
) -> StoreResult<Option<DateTime<Utc>>> {
    text.map(|t| pg_write_clock(field, t)).transpose()
}

/// #10403 — the expiry a memory write funnel binds: the caller's own
/// `expires_at` is refused with its exact reason when it does not parse,
/// even on a tier whose stored expiry is NULL (the sqlite funnels refuse the
/// same text), then the tier-default backfill
/// ([`Memory::effective_expires_at`]) is the instant bound.
pub(super) fn pg_expires_at(memory: &Memory) -> StoreResult<Option<DateTime<Utc>>> {
    pg_write_clock_opt(field_names::EXPIRES_AT, memory.expires_at.as_deref())?;
    pg_write_clock_opt(
        field_names::EXPIRES_AT,
        memory.effective_expires_at().as_deref(),
    )
}

/// #10403 — a caller clock held in a `TEXT` column
/// (`confidence_decayed_at`): the ONE canonical text the sqlite funnels
/// store ([`crate::models::write_clock::canonical_write_clock`]), or the
/// exact refusal. Never the caller's verbatim spelling.
pub(super) fn pg_text_clock_opt(
    field: &'static str,
    text: Option<&str>,
) -> StoreResult<Option<String>> {
    text.map(|t| {
        ai_memory_core::models::write_clock::canonical_write_clock(field, t)
            .map_err(|e| write_clock_refused(&e))
    })
    .transpose()
}

/// #10403 / #10415 — three-state patch `expires_at` decode: `(clear, value)`.
/// `None` keeps stored; `""`/`"null"` clears to `NULL`; other text parses or refuses.
pub(super) fn pg_patch_expires_at(
    text: Option<&str>,
) -> StoreResult<(bool, Option<DateTime<Utc>>)> {
    match text {
        None => Ok((false, None)),
        Some("" | "null") => Ok((true, None)),
        Some(t) => pg_write_clock(field_names::EXPIRES_AT, t).map(|dt| (false, Some(dt))),
    }
}

impl PgWriteClock {
    /// The caller's `updated_at`: bounded, parsed (fail closed on a
    /// malformed timestamp, per ERRORS-02), then normalised.
    pub(super) fn from_caller(updated_at: &str) -> StoreResult<Self> {
        WriteClock::from_caller(field_names::UPDATED_AT, updated_at)
            .map(Self)
            .map_err(|e| write_clock_refused(&e))
    }

    /// The wall clock, for a funnel that mints its own `updated_at`
    /// (supersede), normalised by the same rule.
    pub(super) fn now() -> StoreResult<Self> {
        WriteClock::now()
            .map(Self)
            .map_err(|e| write_clock_refused(&e))
    }

    /// The instant to bind to the `timestamptz` column.
    pub(super) fn instant(self) -> DateTime<Utc> {
        self.0.instant()
    }
}

/// #1757 / #9949 — the ONE local-authorship version-vector stamp for every
/// postgres write funnel that lands a row of `memories` (postgres twin of
/// the sqlite `storage::insert_inner` stamp): advance THIS node's own
/// component of `metadata.version_vector` to `updated_at` (monotonic
/// per-node max). The federation RECEIVE path (`apply_remote_memory`)
/// never calls it, so a remote-applied row keeps its source clock.
///
/// `updated_at` is the [`PgWriteClock`] the funnel binds to the
/// `timestamptz` column, already normalised to the instant the column
/// stores. The stamp is its RFC 3339 UTC rendering, the exact text a
/// postgres read gives back for that column, so for every caller clock
/// the column accepts the stamp equals the stored `updated_at` and a
/// backup and restore re-stamps the same value.
pub(super) fn local_stamped_metadata(
    metadata: &serde_json::Value,
    updated_at: PgWriteClock,
) -> serde_json::Value {
    let mut stamped = metadata.clone();
    ai_memory_core::models::stamp_version_vector(
        &mut stamped,
        ai_memory_security::identity::node_id::local_node_identity(),
        &updated_at.instant().to_rfc3339(),
    );
    stamped
}

/// #2288 — shared constructor for the at-rest content-seal failure
/// `StoreError`. One home for the message string so the three seal sites
/// (`store`, `store_batch`, and the supersede/update path) reference it by
/// name instead of each embedding the literal (hardcoded-literal ratchet).
pub(super) fn at_rest_seal_err(e: impl std::fmt::Display) -> StoreError {
    StoreError::IntegrityFailed {
        detail: format!("at-rest seal_content failed: {e}"),
    }
}

/// #3718 (review) — how many rows owned by `$1` are sealed at rest. The owner
/// of an envelope is the row's `metadata.agent_id` (the id the content was
/// keyed to — see [`retained_agent_id_for_upsert`]).
pub(super) const SQL_COUNT_SEALED_ROWS_FOR_AGENT: &str = "SELECT COUNT(*) FROM memories \
     WHERE encrypted_envelope IS NOT NULL AND metadata->>'agent_id' = $1";

/// #3718 (review) — the postgres twin of `storage::seal_content_guarded`:
/// seal `content` for `agent_id` WITHOUT forking the key generation. When
/// at-rest encryption is on and no live key is loadable for `agent_id`, the
/// seal path is the one place a key may be minted — but only for a genuinely
/// fresh agent. An agent that already has sealed rows and no key has LOST its
/// key (or the key directory was wiped); minting would strand every existing
/// row behind a key nobody holds. This probes the sealed-row count for exactly
/// that case and refuses with the typed
/// [`crate::encryption::SealRefusedSealedRowsExist`] naming the count; the
/// expected key path goes to the operator log. Every postgres seal path goes
/// through here — `crate::encryption::seal_content` is never called directly
/// from this module.
///
/// # Errors
/// [`StoreError::IntegrityFailed`] carrying the sealed-rows refusal, the key
/// directory being unreadable, or the seal itself failing; a backend error
/// from the count.
pub(super) async fn seal_content_guarded_bound(
    conn: &mut sqlx::PgConnection,
    content: &str,
    agent_id: &str,
    memory_id: &str,
) -> StoreResult<Option<(Vec<u8>, String)>> {
    let preflight = ai_memory_security::encryption::seal_preflight_bound(content, agent_id)
        .map_err(at_rest_seal_err)?;
    if preflight.would_mint() {
        let sealed_rows: i64 = sqlx::query_scalar(SQL_COUNT_SEALED_ROWS_FOR_AGENT)
            .bind(agent_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(|e| to_store_err("count sealed rows before minting an at-rest key", e))?;
        if sealed_rows > 0 {
            return Err(at_rest_seal_err(
                ai_memory_security::encryption::seal_refusal_for_sealed_rows(
                    agent_id,
                    u64::try_from(sealed_rows).unwrap_or(0),
                ),
            ));
        }
    }
    ai_memory_security::encryption::seal_content_with_preflight(
        preflight, content, agent_id, memory_id,
    )
    .map_err(at_rest_seal_err)
}

/// #2292 — shared at-rest content-seal computation for the postgres content-
/// write funnels that mint or rewrite a `memories` row via a bespoke
/// INSERT/UPDATE rather than routing through [`PostgresStore::store`]. Extracts
/// the `store()` seal pattern (#228 Commit B) into ONE named site so no funnel
/// can silently persist PLAINTEXT under the `AI_MEMORY_ENCRYPT_AT_REST` gate —
/// the confidentiality-bypass class #2288 closed on `store_batch` and #2292
/// closes on `store_with_embedding` / `capture_turn_idempotent` /
/// `recover_turn_idempotent` / `apply_remote_memory` / `consolidate` /
/// `reflect_with_hooks` / the supersede twin / `merge_inbound`.
///
/// Returns `(content_to_store, encrypted_envelope)`:
/// - gate ON  → `("" placeholder, Some(sealed 0x03 envelope bytes))`
/// - gate OFF → `(verbatim content, None)` — byte-identical to the pre-seal
///   path (`seal_content` returns `None` when encryption is disabled OR the
///   content is empty).
///
/// The caller binds `content_to_store` into the `content` column and
/// `encrypted_envelope` into the `encrypted_envelope` BYTEA column (schema
/// v68). Upsert funnels MUST additionally move the envelope with the content
/// on their `ON CONFLICT … DO UPDATE SET` arm (using the SAME predicate as the
/// `content` arm) so a re-store / newer-wins merge never desyncs the two.
/// Fail-closed: an enabled gate with no `metadata.agent_id` returns `Err`
/// (there is no recipient key to seal to), exactly as `store` / `store_batch`.
///
/// # Errors
/// [`StoreError::IntegrityFailed`] when [`crate::encryption::seal_content`]
/// fails (enabled gate with no `agent_id`, or an AEAD seal failure).
pub(super) async fn seal_content_for_insert(
    conn: &mut sqlx::PgConnection,
    memory: &Memory,
) -> StoreResult<(String, Option<Vec<u8>>)> {
    let agent_id = memory
        .metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let sealed = seal_content_guarded_bound(conn, &memory.content, agent_id, &memory.id).await?;
    Ok(match sealed {
        // `placeholder` is the empty string `seal_content` returns alongside
        // the envelope; the ciphertext lives in `encrypted_envelope`.
        Some((envelope, placeholder)) => (placeholder, Some(envelope)),
        None => (memory.content.clone(), None),
    })
}

/// v1.0.0 #2383 (N1) — the outcome of sealing content for a postgres write
/// whose SQL carries an `ON CONFLICT (title, namespace) DO UPDATE` arm.
/// Postgres twin of `crate::storage::UpsertSeal`; the two backends implement
/// the identical seal-to-the-RETAINED-identity contract.
pub(crate) struct UpsertSeal {
    /// Bind into the `content` column (plaintext verbatim, or the empty
    /// placeholder when an envelope was produced).
    pub(super) content_to_store: String,
    /// Bind into `encrypted_envelope` (`None` = at-rest encryption off).
    pub(super) envelope: Option<Vec<u8>>,
    /// The agent id `envelope` is sealed to.
    pub(super) sealed_under: String,
}

impl UpsertSeal {
    /// Seal `memory`'s content to `sealed_under` (the RETAINED identity).
    ///
    /// # Errors
    /// [`StoreError::IntegrityFailed`] when the seal fails — in particular an
    /// enabled gate over a row that retains NO agent id has no recipient key,
    /// and refusing is strictly better than a silent plaintext store.
    pub(super) async fn seal(
        conn: &mut sqlx::PgConnection,
        memory: &Memory,
        sealed_under: String,
    ) -> StoreResult<Self> {
        let sealed =
            seal_content_guarded_bound(conn, &memory.content, &sealed_under, &memory.id).await?;
        Ok(match sealed {
            Some((envelope, placeholder)) => Self {
                content_to_store: placeholder,
                envelope: Some(envelope),
                sealed_under,
            },
            None => Self {
                content_to_store: memory.content.clone(),
                envelope: None,
                sealed_under,
            },
        })
    }

    pub(super) fn content(&self) -> &str {
        &self.content_to_store
    }

    pub(super) fn envelope(&self) -> Option<&Vec<u8>> {
        self.envelope.as_ref()
    }
}

/// Resolve a `metadata` object's `agent_id` the way the postgres `EXCLUDED.metadata ||
/// <existing provenance>` overlay and `row_to_memory` resolve it: `None` = the key is
/// ABSENT (the overlay leaves the base value); `Some(s)` = PRESENT, and the surviving
/// row reads it as `s` (`""` for a present-but-non-string value).
pub(super) fn metadata_agent_id_slot(metadata: &serde_json::Value) -> Option<&str> {
    metadata
        .get("agent_id")
        .map(|v| v.as_str().unwrap_or_default())
}

/// v1.0.0 #2383 (N1) — the `agent_id` a `(title, namespace)` upsert's SURVIVING
/// postgres row will retain.
///
/// Every `ON CONFLICT (title, namespace) DO UPDATE` arm in this adapter keeps the
/// EXISTING row's provenance keys (#1784 authorship immutability: `EXCLUDED.metadata
/// || (SELECT jsonb_object_agg(...) WHERE k IN ('agent_id', …))`, right-side-wins)
/// while `content` + `encrypted_envelope` move to the incoming writer's values.
/// Sealing to the INCOMING agent therefore produced a durable row keyed to one agent
/// and attributed to another — unreadable on every subsequent read.
///
/// Costs ONE indexed lookup on `memories_title_ns_uidx`, and ONLY when at-rest
/// encryption is enabled: the default path never touches the executor, so an
/// encryption-off deployment is byte-identical to pre-#2383.
pub(super) async fn retained_agent_id_for_upsert(
    conn: &mut sqlx::PgConnection,
    memory: &Memory,
) -> StoreResult<String> {
    let incoming = metadata_agent_id_slot(&memory.metadata).unwrap_or_default();
    if !ai_memory_security::encryption::encryption_enabled(None) {
        return Ok(incoming.to_string());
    }
    // `->>` yields SQL NULL for BOTH an absent key and a JSON null, but the two
    // resolve DIFFERENTLY: the `||` overlay only carries keys the existing row
    // actually HAS, so an ABSENT key leaves EXCLUDED's (incoming) agent_id in
    // place, while a PRESENT json-null overwrites it and the reader resolves it
    // to the empty id. `jsonb_exists` disambiguates (the function form, not the
    // `?` operator, so no driver placeholder ambiguity). Mirrors the sqlite
    // `metadata_agent_id_slot` Option semantics exactly.
    let existing: Option<(bool, Option<String>)> = sqlx::query_as(
        // #3690 — the surviving row is the LIVE slot holder (the v100 partial
        // index excludes tombstones), never a tombstone the write lands beside.
        &format!(
            "SELECT jsonb_exists(metadata, 'agent_id'), metadata->>'agent_id' \
             FROM memories WHERE title = $1 AND namespace = $2 AND {}",
            ai_memory_core::models::TITLE_SLOT_INDEX_PREDICATE
        ),
    )
    .bind(&memory.title)
    .bind(&memory.namespace)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| to_store_err("resolve retained agent_id for upsert", e))?;
    Ok(match existing {
        // No conflict target — the incoming row IS the surviving row.
        None => incoming.to_string(),
        // Key ABSENT on the existing row ⇒ #3626: the arm DROPS the incoming
        // id (an unstamped row is claimed only by `ai-memory reown`), so the
        // surviving row retains NO owner and there is no recipient key — the
        // empty id lets the seal gate refuse fail-closed.
        Some((false, _)) => String::new(),
        // Key PRESENT ⇒ that is what the surviving row will carry (a json-null
        // or non-string value reads back as the empty id).
        Some((true, retained)) => retained.unwrap_or_default(),
    })
}

/// v1.0.0 #2383 (N1) — seal content for a postgres write that may land on the
/// `(title, namespace)` conflict arm, keyed to the identity the surviving row
/// will RETAIN rather than the incoming writer's. Postgres twin of
/// `crate::storage::seal_content_for_upsert`.
///
/// # Errors
/// [`StoreError::IntegrityFailed`] when the seal fails (an enabled gate over a
/// row that will retain NO agent id has no recipient key — fail-closed, never a
/// silent plaintext store).
pub(super) async fn seal_content_for_upsert(
    conn: &mut sqlx::PgConnection,
    memory: &Memory,
) -> StoreResult<UpsertSeal> {
    let sealed_under = retained_agent_id_for_upsert(conn, memory).await?;
    UpsertSeal::seal(conn, memory, sealed_under).await
}

/// ARCH-1 — Postgres-side adapter for the substrate
/// [`crate::storage::GOVERNANCE_PRE_WRITE`] hook.
///
/// Consults the process-wide pre-write hook installed by the daemon
/// `serve` bootstrap. On refusal, returns
/// [`StoreError::PermissionDenied`] with the operator-authored
/// `reason` so the SAL-trait-routed write surfaces as `403 FORBIDDEN`
/// via [`crate::handlers::postgres_gate::store_err_to_response`] — the
/// nearest typed variant that maps to the canonical
/// `GOVERNANCE_REFUSED` HTTP status. The `action` /
/// `target` fields carry enough context for operators reading the
/// scrubbed wire response to recognise the substrate gate.
///
/// The SQLite path uses the same hook from inside
/// `crate::storage::insert*`; this helper mirrors that contract for
/// the sqlx-native postgres write paths so multi-tenant
/// postgres-backed deployments cannot bypass operator-signed
/// governance.
/// pm-v3.1 hardcoded-literal gate — shared `StoreError::PermissionDenied.action`
/// label for a memory-WRITE refusal on the postgres SAL surface. Named so the
/// literal isn't duplicated across [`consult_governance_pre_write_pg`] and its
/// #2059 why_trace sibling [`consult_why_trace_gate_pg`].
pub(super) const ACTION_MEMORY_WRITE: &str = "memory_write";

pub(super) fn consult_governance_pre_write_pg(memory: &Memory) -> StoreResult<()> {
    match ai_memory_sal::sal_types::governance_helpers::consult_governance_pre_write(memory) {
        Ok(()) => Ok(()),
        Err(e) => {
            // The substrate helper wraps the refusal in
            // `anyhow::Error::new(GovernanceRefusal { reason })`.
            // Downcast to recover the operator-authored reason; if
            // the downcast somehow fails (cannot happen in practice
            // given the helper's contract), fall back to the
            // anyhow display string so the refusal still flows.
            let reason = e
                .downcast_ref::<ai_memory_core::errors::governance_refusal::GovernanceRefusal>()
                .map_or_else(|| e.to_string(), |r| r.reason.clone());
            Err(StoreError::PermissionDenied {
                action: ACTION_MEMORY_WRITE.to_string(),
                target: memory.namespace.clone(),
                reason,
            })
        }
    }
}

/// #2059 — TRACT covenant clause 1 postgres twin of
/// `crate::storage::consult_why_trace_gate`. Same downcast-and-map
/// idiom as [`consult_governance_pre_write_pg`] so a why_trace refusal
/// surfaces as the identical `403`/`GOVERNANCE_REFUSED` wire shape on
/// both backends.
pub(super) fn consult_why_trace_gate_pg(memory: &Memory) -> StoreResult<()> {
    match ai_memory_sal::sal_types::consult_why_trace_gate(memory) {
        Ok(()) => Ok(()),
        Err(e) => {
            let reason = e
                .downcast_ref::<ai_memory_core::errors::governance_refusal::GovernanceRefusal>()
                .map_or_else(|| e.to_string(), |r| r.reason.clone());
            Err(StoreError::PermissionDenied {
                action: ACTION_MEMORY_WRITE.to_string(),
                target: memory.namespace.clone(),
                reason,
            })
        }
    }
}

/// #2060 — TRACT covenant clause 2 postgres twin of
/// `crate::storage::consult_authorship_immutable_gate`. Same
/// downcast-and-map idiom as [`consult_governance_pre_write_pg`] so an
/// authorship-rewrite refusal surfaces identically on both backends.
pub(super) fn consult_authorship_immutable_gate_pg(
    existing_agent_id: Option<&str>,
    incoming_metadata: Option<&serde_json::Value>,
    namespace: &str,
) -> StoreResult<()> {
    match ai_memory_sal::sal_types::consult_authorship_immutable_gate(
        existing_agent_id,
        incoming_metadata,
    ) {
        Ok(()) => Ok(()),
        Err(e) => {
            let reason = e
                .downcast_ref::<ai_memory_core::errors::governance_refusal::GovernanceRefusal>()
                .map_or_else(|| e.to_string(), |r| r.reason.clone());
            Err(StoreError::PermissionDenied {
                action: "memory_update".to_string(),
                target: namespace.to_string(),
                reason,
            })
        }
    }
}

/// #8890 — the bound values the store funnel computes before its
/// transaction opens (see [`pg_store_prepare`]).
pub(super) struct PgStoreBinds {
    pub(super) created_at: chrono::DateTime<Utc>,
    pub(super) updated_at: chrono::DateTime<Utc>,
    pub(super) write_clock: PgWriteClock,
    pub(super) last_accessed_at: Option<chrono::DateTime<Utc>>,
    pub(super) expires_at: Option<chrono::DateTime<Utc>>,
    pub(super) confidence_decayed_at: Option<String>,
    pub(super) tags_json: serde_json::Value,
}

/// #8890 — the store funnel's pre-transaction preamble (credential screen,
/// governance pre-write, why_trace stamp and gate, bound values). Returns the
/// effective memory (screened / stamped) the write and its metering use.
pub(super) fn pg_store_prepare<'m>(
    ctx: &CallerContext,
    memory: &'m Memory,
) -> StoreResult<(std::borrow::Cow<'m, Memory>, PgStoreBinds)> {
    // v0.8.1 W1 (#1821 / gap G29) — credential REDACT backstop (postgres
    // parity with the sqlite db::insert funnel). No-op unless screening
    // was seeded non-`off` and content carries credential material.
    let screened = screen_storage_memory(memory)?;
    let mut memory = screened.map_or(std::borrow::Cow::Borrowed(memory), std::borrow::Cow::Owned);
    // ARCH-1 (CRITICAL) — substrate governance pre-write parity with
    // the SQLite path. The `GOVERNANCE_PRE_WRITE` hook is consulted
    // on EVERY substrate write path on EVERY backend; multi-tenant
    // postgres-backed deployments would otherwise silently bypass
    // operator-signed governance. See module-level comment in
    // `src/storage/mod.rs` for the full layering rationale.
    consult_governance_pre_write_pg(&memory)?;
    // #2059/#2110 — TRACT covenant clause 1 why_trace write-gate. Keyed on
    // the write's AUTHENTICATED ORIGIN, never the caller-controlled
    // `memory_kind`: an authenticated SYSTEM principal
    // (`CallerContext::bypass_visibility` — curator/autonomy self-writes,
    // per env #48; external HTTP/MCP tenant callers can NEVER set it)
    // records the substrate rationale so its write satisfies
    // `AI_MEMORY_REQUIRE_WHY_TRACE` without a bypass; every tenant write is
    // gated on PRESENCE.
    //
    // #2124 — stamp the SAME substrate why_trace the sqlite
    // `SqliteStore::store` funnel stamps (src/store/sqlite.rs) BEFORE the
    // gate, then consult the gate UNCONDITIONALLY as defense-in-depth (the
    // substrate-origin row was stamped above so it passes trivially). Pre
    // #2124 the pg store-family SKIPPED the gate under `bypass_visibility`
    // WITHOUT stamping, so an internally-authored row landed with NO
    // clause-1 rationale on postgres while sqlite recorded the substrate
    // marker — cross-backend provenance drift. Mirrors the pg
    // reflect/capture_turn/consolidate funnels exactly.
    if ctx.bypass_visibility {
        ai_memory_core::models::sal_pure::stamp_substrate_why_trace(&mut memory.to_mut().metadata);
    } else if !ctx.keep_server_principal {
        // #8443: `content_principal` is server-stamped; a non-substrate
        // caller's own value is dropped (parity with the sqlite funnel).
        ai_memory_security::role_grounding::strip_content_principal(&mut memory.to_mut().metadata);
    }
    // #10830 (`DIST-P1-3`) — `_local_restored_at` is stamped exclusively by
    // local `restore_archived*`; strip any caller-supplied value on store.
    if memory
        .metadata
        .get(field_names::LOCAL_RESTORED_AT)
        .is_some()
    {
        ai_memory_core::models::crdt_merge::strip_caller_local_restored_at(
            &mut memory.to_mut().metadata,
        );
    }
    consult_why_trace_gate_pg(&memory)?;

    let created_at = pg_write_clock(field_names::CREATED_AT, &memory.created_at)?;
    let write_clock = PgWriteClock::from_caller(&memory.updated_at)?;
    let updated_at = write_clock.instant();
    let last_accessed_at = pg_write_clock_opt(
        field_names::LAST_ACCESSED_AT,
        memory.last_accessed_at.as_deref(),
    )?;
    // v0.7.0 #1466 — backfill the tier-default expiry so a hand-built
    // mid/short Memory with `expires_at: None` is reapable, matching the
    // SQLite `storage::insert` chokepoint. Shared SSOT on `Memory`.
    let expires_at = pg_expires_at(&memory)?;
    let confidence_decayed_at = pg_text_clock_opt(
        field_names::CONFIDENCE_DECAYED_AT,
        memory.confidence_decayed_at.as_deref(),
    )?;
    let tags_json =
        serde_json::to_value(&memory.tags).map_err(|e| StoreError::IntegrityFailed {
            detail: serialize_err("tags", e),
        })?;

    Ok((
        memory,
        PgStoreBinds {
            created_at,
            updated_at,
            write_clock,
            last_accessed_at,
            expires_at,
            confidence_decayed_at,
            tags_json,
        },
    ))
}

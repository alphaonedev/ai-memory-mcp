// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Register or refresh an agent in the reserved `_agents` namespace.
///
/// Each agent is stored as a long-tier memory with `title = "agent:<agent_id>"`.
/// Duplicate registration for the same `agent_id` refreshes `last_seen_at` and
/// overwrites `agent_type` + `capabilities`, while preserving the original
/// `registered_at` timestamp (caller-observable provenance).
///
/// Returns the stored memory ID.
pub fn register_agent(
    conn: &Connection,
    agent_id: &str,
    agent_type: &str,
    capabilities: &[String],
) -> Result<String> {
    let title = crate::models::agent_registration_title(agent_id);
    let now = Utc::now().to_rfc3339();

    // Preserve original registered_at across re-registration.
    //
    // v1.0.0 #2941 — read the WHOLE existing metadata, not just
    // `registered_at`. This function is documented as "register or refresh"
    // and rebuilds the metadata object from scratch, so every key it does
    // not explicitly carry forward is dropped from the row it re-stores.
    // The agent-registration pubkey PAIR is carried here so the metadata
    // handed to `insert` is already correct, rather than relying on the
    // upsert conflict arm to repair it after the fact; the preserve-list in
    // that arm (`crate::RESERVED_UPSERT_METADATA_KEYS`) remains the
    // race-free backstop for every OTHER writer of this row.
    let existing: Option<serde_json::Value> = conn
        .query_row(
            "SELECT metadata FROM memories WHERE namespace = ?1 AND title = ?2",
            params![AGENTS_NAMESPACE, &title],
            |row| row.get::<_, String>(0),
        )
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok());
    let existing_str = |key: &str| -> Option<String> {
        existing
            .as_ref()
            .and_then(|m| m.get(key))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    let registered_at = existing_str(field_names::REGISTERED_AT).unwrap_or_else(|| now.clone());

    let caps_json: Vec<serde_json::Value> = capabilities
        .iter()
        .map(|c| serde_json::Value::String(c.clone()))
        .collect();

    let mut metadata = serde_json::json!({
        "agent_id": agent_id,
        (field_names::AGENT_TYPE): agent_type,
        (field_names::CAPABILITIES): caps_json,
        (field_names::REGISTERED_AT): registered_at,
        (field_names::LAST_SEEN_AT): now,
        // #910 (SAL-level enforcement) — agent-registration rows live
        // in the `_agents` namespace and are a public roster: every
        // agent has a legitimate need to know which other agents are
        // registered (consensus voting, peer attestation, etc.). Stamp
        // scope=collective so the SAL visibility filter doesn't drop
        // them on cross-agent reads.
        "scope": crate::models::MemoryScope::Collective.as_str(),
    });

    // v1.0.0 #2941 — carry the bound-key pair through the refresh. Absent
    // keys stay absent (a never-bound or explicitly REVOKED agent must not
    // acquire a key here); a present pair is copied verbatim, so a refresh
    // is what it claims to be — a refresh — and never a silent unbind.
    if let Some(obj) = metadata.as_object_mut() {
        for key in [field_names::AGENT_PUBKEY, field_names::PUBKEY_BOUND_AT] {
            if let Some(value) = existing_str(key) {
                obj.insert(key.to_string(), serde_json::Value::String(value));
            }
        }
    }

    let content = serde_json::to_string(&metadata)
        .context("failed to serialize agent registration content")?;

    let mem = Memory {
        cid: None, // v0.9.0 G8 (#1825) — stamped by db::insert / read via row_to_memory
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: AGENTS_NAMESPACE.to_string(),
        title,
        content,
        tags: vec!["agent-registration".to_string()],
        priority: 5,
        confidence: 1.0,
        source: "system".to_string(),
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
    };

    insert(conn, &mem)
}

/// List every registered agent. Rows are drawn from the `_agents` namespace
/// and parsed out of each memory's metadata.
/// #3372 — one agent row's `metadata` JSON → [`AgentRegistration`]. Shared
/// by [`list_agents`] and the targeted [`get_agent`] so the two cannot drift.
fn agent_registration_from_metadata(raw: &str) -> Result<AgentRegistration> {
    let meta: serde_json::Value =
        serde_json::from_str(raw).context("failed to parse agent metadata as JSON")?;
    let agent_id = meta
        .get("agent_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let agent_type = meta
        .get(field_names::AGENT_TYPE)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let capabilities: Vec<String> = meta
        .get(field_names::CAPABILITIES)
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let registered_at = meta
        .get(field_names::REGISTERED_AT)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let last_seen_at = meta
        .get(field_names::LAST_SEEN_AT)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok(AgentRegistration {
        agent_id,
        agent_type,
        capabilities,
        registered_at,
        last_seen_at,
    })
}

/// #3372 — the ONE live registration for `agent_id`, or `None`. A targeted
/// lookup on the `(title, namespace)` key the registry already writes
/// (`agent_registration_title`), with the same expiry predicate
/// [`list_agents`] applies — never a scan of the `_agents` namespace.
///
/// # Errors
/// The row's metadata is not valid JSON, or the query fails.
pub fn get_agent(conn: &Connection, agent_id: &str) -> Result<Option<AgentRegistration>> {
    use rusqlite::OptionalExtension;
    let title = crate::models::agent_registration_title(agent_id);
    let now = Utc::now().to_rfc3339();
    let raw: Option<String> = conn
        .query_row(
            "SELECT metadata FROM memories
             WHERE namespace = ?1 AND title = ?2
               AND (expires_at IS NULL OR expires_at > ?3)",
            params![AGENTS_NAMESPACE, &title, now],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    raw.as_deref()
        .map(agent_registration_from_metadata)
        .transpose()
}

pub fn list_agents(conn: &Connection) -> Result<Vec<AgentRegistration>> {
    let now = Utc::now().to_rfc3339();
    let mut stmt = conn.prepare(
        "SELECT metadata FROM memories
         WHERE namespace = ?1
           AND (expires_at IS NULL OR expires_at > ?2)
         ORDER BY json_extract(metadata, '$.registered_at') ASC",
    )?;
    let rows = stmt.query_map(params![AGENTS_NAMESPACE, now], |row| {
        row.get::<_, String>(0)
    })?;

    let mut agents = Vec::new();
    for r in rows {
        agents.push(agent_registration_from_metadata(&r?)?);
    }
    Ok(agents)
}

/// Fetch the Ed25519 public key bound to `agent_id`, if any (#626
/// Layer-3, Task 1.3 / C3).
///
/// Returns `Ok(None)` when the agent is registered but has no bound key
/// (under the explicit `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` opt-out
/// such an agent can still write *claimed* rows), and also when the
/// agent is not registered at all — both collapse to "no key to verify
/// against". Under required attestation (the v0.9 default, #1751) a
/// missing key on an unsigned write is a hard reject.
///
/// # Errors
///
/// Surfaces `SELECT` failures other than "no row" (#3145). A transient
/// backend fault must NEVER be flattened into `Ok(None)`: "no bound key"
/// is a durable provenance claim, so a swallowed error would stamp a
/// genuinely-signed write as bare `claimed`.
pub fn agent_pubkey(conn: &Connection, agent_id: &str) -> Result<Option<String>> {
    let title = crate::models::agent_registration_title(agent_id);
    // #3145 (v1.0.0, data-integrity) — `.optional()` maps ONLY the no-row case
    // to `None`; a REAL query error (SQLITE_BUSY / lock timeout / I/O error /
    // corrupt page) propagates, aligning with the Postgres `fetch_optional` +
    // `map_err` twin (`crate::store::postgres::PostgresStore::agent_pubkey`).
    //
    // The prior `.ok().flatten()` swallowed EVERY error into `Ok(None)` = "no
    // bound key", so a transient DB fault silently demoted a genuinely-signed
    // write to bare `claimed` (durable provenance corruption — a WRONG result,
    // not a degraded one), or under required attestation flipped it to
    // `AttestationRequired`. Same hazard, same fix, as `agent_id_for_api_key`
    // 30 lines below (#2095). rust-1.98 ERRORS-15 / ERRORS-19.
    use rusqlite::OptionalExtension as _;
    let pubkey = conn
        .query_row(
            "SELECT json_extract(metadata, '$.agent_pubkey') FROM memories
             WHERE namespace = ?1 AND title = ?2",
            params![AGENTS_NAMESPACE, &title],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .with_context(|| format!("resolving bound agent pubkey for {agent_id}"))?
        .flatten();
    Ok(pubkey)
}

/// #3419 — how long an admitted attested-write fingerprint is retained, in
/// seconds: exactly the widest window in which a captured envelope could still
/// pass the freshness gate.
///
/// An envelope admitted at `T` carries a `created_at` within
/// ±[`crate::identity::attest::ATTEST_CREATED_AT_SKEW_SECS`] of `T`, and a
/// replay of it is refused by that same gate once the wall clock leaves
/// `created_at ± skew`. The worst case (a maximally future-dated stamp) closes
/// at `T + 2×skew`, so a row older than that carries no information: the
/// freshness gate refuses the replay before the ledger is ever consulted.
/// Retention is therefore the SMALLEST value that is still complete — the
/// table is bounded by the attested-write RATE, never by history.
pub const ATTESTED_WRITE_LEDGER_RETAIN_SECS: i64 =
    2 * crate::identity::attest::ATTEST_CREATED_AT_SKEW_SECS;

/// #3419 (security-high) — admit an attested write envelope EXACTLY ONCE.
///
/// Returns `Ok(true)` the first time this node sees `fingerprint` (the row is
/// recorded as a side effect) and `Ok(false)` on every later sighting — a
/// REPLAY the caller must refuse.
///
/// The decision is the storage engine's own uniqueness constraint, not a
/// check-then-act read: `attested_write_ledger.fingerprint` is the PRIMARY KEY
/// and the statement is a single `INSERT ... ON CONFLICT DO NOTHING`, so two
/// concurrent submissions of the same captured body can never BOTH observe
/// "fresh". Fail-closed by construction rather than by convention.
///
/// Every admission first prunes rows past
/// [`ATTESTED_WRITE_LEDGER_RETAIN_SECS`]; at steady state each INSERT retires
/// roughly one expired row, so the sweep is amortised O(1) and needs no
/// background job, no operator tuning and no synchronized fleet-wide sweep.
///
/// The ledger holds DERIVED replay-protection state, never durable memory
/// truth: losing it re-opens a bounded replay window (a degradation), it can
/// never corrupt or destroy a memory.
///
/// # Errors
///
/// Propagates the underlying rusqlite error. Callers MUST refuse the write on
/// an error — an unconsultable ledger cannot distinguish a first submission
/// from a replay.
pub fn admit_attested_write(
    conn: &Connection,
    fingerprint: &[u8; 32],
    agent_id: &str,
    created_at: &str,
) -> Result<bool> {
    // #3481 — record-stop fence. This funnel runs BEFORE the memory write, so
    // an ungated admission under an active stop CONSUMES the envelope's
    // fingerprint while the write itself is refused downstream: when the
    // operator lifts the stop and the caller legitimately resubmits the same
    // signed body, the ledger answers Replay and a genuine write is lost.
    //
    // The #3419 record-before-store ordering is the fail-closed direction
    // against a CRASH (a spent envelope beats an admitted replay), but a record
    // stop is a predictable, operator-initiated, indefinitely-long halt — the
    // exact window in which a client retries, and the one case where burning
    // the envelope is avoidable. Refuse the admission instead: no ledger row is
    // written, so the envelope stays FRESH for after the stop.
    //
    // Deliberately NOT a B7 allowlist row: the allowlist is for writes that
    // must proceed during a stop, and this one must not.
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let now = Utc::now().timestamp();
    conn.execute(
        "DELETE FROM attested_write_ledger WHERE seen_at < ?1",
        params![now - ATTESTED_WRITE_LEDGER_RETAIN_SECS],
    )?;
    let inserted = conn.execute(
        "INSERT INTO attested_write_ledger (fingerprint, agent_id, created_at, seen_at) \
         VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT(fingerprint) DO NOTHING",
        params![fingerprint.as_slice(), agent_id, created_at, now],
    )?;
    Ok(inserted == 1)
}

/// v1.0.0 [#3535] — the outcome of [`bind_agent_api_key`].
///
/// A typed answer rather than `()`, because the three cases this seam can
/// reach are not interchangeable and the pre-#3535 `INSERT OR REPLACE`
/// collapsed all of them into "success":
///
/// * a NEW digest was enrolled,
/// * the SAME `(agent, digest)` pair was re-asserted — an idempotent no-op
///   that must stay a success, because a retried enrolment is not an error,
/// * the digest is already bound to a DIFFERENT agent, which the old
///   statement silently RE-POINTED. That is the [#3474] advisory: one
///   credential quietly stops authenticating as principal A and starts
///   authenticating as principal B, with no signal to either, no second
///   principal consulted, and nothing on the audit chain saying a binding
///   moved. Reporting it as a successful bind is a WRONG answer about who a
///   live credential speaks for; the caller is told instead, and nothing
///   changes.
///
/// [#3474]: https://github.com/alphaonedev/ai-memory-mcp/issues/3474
/// [#3535]: https://github.com/alphaonedev/ai-memory-mcp/issues/3535
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a bind outcome that is discarded cannot distinguish an enrolment \
              from a refused re-point"]
pub enum BindApiKeyOutcome {
    /// The digest was not enrolled and is now bound to `agent_id`.
    Bound,
    /// The digest was ALREADY bound to this same `agent_id`. Nothing was
    /// written — in particular `bound_at` keeps its original value, so a
    /// retried enrolment cannot move the recorded enrolment instant.
    AlreadyBoundToSameAgent,
    /// NOTHING was written: the digest is bound to a DIFFERENT agent. The
    /// incumbent's id is deliberately NOT carried — the caller supplied a
    /// token and must not learn, from a refusal, which other principal that
    /// token authenticates as.
    DigestBoundToAnotherAgent,
}

/// #2044 (v1.0.0, #2032-A) — bind a per-agent api-key to `agent_id` by its
/// `sha256(token)` digest (schema v83 `agent_api_keys`). The RAW token is
/// never stored.
///
/// v1.0.0 [#3535] — CONFLICT-REFUSE, not `INSERT OR REPLACE`. The digest is
/// the primary key, so re-binding a token that already belongs to another
/// agent used to MOVE the binding: `INSERT OR REPLACE` deletes the incumbent
/// row and inserts the new one, so one live bearer credential silently
/// changed which principal it authenticates as. On the fleet-reachable admin
/// route that is a principal-substitution primitive; on the CLI it is a way
/// to lose an enrolment to a paste error. Re-binding the SAME `(agent,
/// digest)` pair stays an idempotent success, because a retried enrolment is
/// not an error — and it is a true no-op, so the original `bound_at` survives
/// (the same reasoning `pubkey_history::bind_agent_pubkey` uses to keep a
/// re-asserted key's original window).
///
/// The read of the incumbent and the write run inside ONE `BEGIN IMMEDIATE`
/// transaction, so the check and the act cannot be separated by the CLI twin
/// writing the same file — the [#3529] lesson applied to the other half of
/// this table.
///
/// # Errors
///
/// Surfaces the record-stop gate refusal, and `BEGIN` / `SELECT` / `INSERT` /
/// `COMMIT` failures.
///
/// [#3529]: https://github.com/alphaonedev/ai-memory-mcp/issues/3529
/// [#3535]: https://github.com/alphaonedev/ai-memory-mcp/issues/3535
pub fn bind_agent_api_key(
    conn: &Connection,
    agent_id: &str,
    token_sha256: &str,
) -> Result<BindApiKeyOutcome> {
    use rusqlite::OptionalExtension as _;
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let now = Utc::now().to_rfc3339();
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let incumbent: Option<String> = tx
        .query_row(
            "SELECT agent_id FROM agent_api_keys WHERE token_sha256 = ?1",
            params![token_sha256],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if let Some(owner) = incumbent {
        // Explicit rollback on both arms, so "nothing was written" is a
        // decision in the code rather than a side effect of dropping a guard.
        tx.rollback()?;
        return Ok(if owner == agent_id {
            BindApiKeyOutcome::AlreadyBoundToSameAgent
        } else {
            BindApiKeyOutcome::DigestBoundToAnotherAgent
        });
    }
    tx.execute(
        "INSERT INTO agent_api_keys (token_sha256, agent_id, bound_at)
         VALUES (?1, ?2, ?3)",
        params![token_sha256, agent_id, now],
    )?;
    tx.commit()?;
    Ok(BindApiKeyOutcome::Bound)
}

/// #2044 — resolve the `agent_id` bound to a per-agent api-key by its
/// `sha256(token)` digest, if any.
///
/// # Errors
///
/// Surfaces `SELECT` failures other than "no row".
pub fn agent_id_for_api_key(conn: &Connection, token_sha256: &str) -> Result<Option<String>> {
    // #2095 (MINOR) — `.optional()` maps only the no-row case to `None`; a REAL
    // query error propagates (aligning with the Postgres `fetch_optional` twin).
    // The prior `.ok()` swallowed every error into `None`, which would silently
    // demote an enrolled per-agent key to "not enrolled" on a transient DB fault.
    use rusqlite::OptionalExtension as _;
    let agent = conn
        .query_row(
            "SELECT agent_id FROM agent_api_keys WHERE token_sha256 = ?1",
            params![token_sha256],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    Ok(agent)
}

/// #2095 (v1.0.0) — revoke EVERY enrolled per-agent api-key bound to `agent_id`
/// (the operator's "invalidate agent X's leaked key(s)" action). Returns the
/// number of rows deleted. Idempotent — revoking an agent with no enrolled key
/// is a no-op `Ok(0)`.
///
/// # Errors
///
/// Surfaces `DELETE` failures.
pub fn revoke_agent_api_key(conn: &Connection, agent_id: &str) -> Result<usize> {
    let n = conn.execute(
        "DELETE FROM agent_api_keys WHERE agent_id = ?1",
        params![agent_id],
    )?;
    Ok(n)
}

/// v1.0.0 [#3529] — the outcome of [`revoke_agent_api_key_unless_last`].
///
/// A typed answer rather than a `usize` row count, because "nothing was
/// removed" has two meanings on this seam that an operator must never see
/// conflated: the agent had no key (idempotent no-op) and the agent holds
/// EVERY enrolled key (the revoke was refused). Reporting the second as a
/// successful zero-row revoke would tell a caller a credential is dead while
/// it still authenticates — a wrong answer, which is worse than a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeUnlessLastOutcome {
    /// The bindings were removed inside the same transaction that counted
    /// them. `bindings_removed` is the row count (0 when the agent had none).
    Revoked {
        /// Rows deleted from `agent_api_keys`.
        bindings_removed: usize,
    },
    /// NOTHING was removed: the target holds every enrolled key, so applying
    /// the revoke would leave the registry EMPTY. The caller must route the
    /// request through the two-person approval gate instead.
    WouldEmptyRegistry,
}

/// v1.0.0 [#3529] — revoke every key bound to `agent_id`, but ONLY if doing so
/// leaves at least one key enrolled somewhere on the deployment.
///
/// # Why this exists as one call
///
/// [`crate::handlers::agent_api_key::revoke_agent_api_key`] used to read the
/// enrolled set with [`list_agent_api_keys`], decide "this is not the last
/// key", and then call [`revoke_agent_api_key`] as a SEPARATE step. Two
/// concurrent self-revokes by the last two key-holders each observed the
/// other's key still enrolled, each decided it was not the last, and both
/// applied — leaving ZERO enrolled keys, which makes
/// [`crate::handlers::identity_binding::enforce_for_request`] inert in EVERY
/// mode ([#1985]) with no second approver ever having authorised it. A
/// check-then-act pair cannot be made safe by ordering it more carefully; the
/// count and the delete have to be ONE atomic decision, which is what this is.
///
/// `BEGIN IMMEDIATE` (rather than the default deferred transaction) takes the
/// write lock before the count is read, so the read cannot be upgraded out
/// from under us by a writer in another process — the CLI twin
/// `ai-memory agents revoke-api-key` runs on the same file.
///
/// Refusing is the SAFE direction: the caller queues the revoke for a second
/// principal, nothing durable is lost, and the operator's intent survives as a
/// `pending_actions` row.
///
/// # Errors
///
/// Surfaces the record-stop gate refusal, and `BEGIN` / `SELECT` / `DELETE` /
/// `COMMIT` failures.
pub fn revoke_agent_api_key_unless_last(
    conn: &Connection,
    agent_id: &str,
) -> Result<RevokeUnlessLastOutcome> {
    // Wave-2 B7' — the postgres twin gates, so this one does too. A revoke is
    // a write, and a record-stop means the substrate has stopped accepting
    // writes; refusing here is the fail-closed side and the cross-backend
    // parity the B7 structural scan asks for.
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let total: i64 = tx.query_row("SELECT COUNT(*) FROM agent_api_keys", [], |row| row.get(0))?;
    let mine: i64 = tx.query_row(
        "SELECT COUNT(*) FROM agent_api_keys WHERE agent_id = ?1",
        params![agent_id],
        |row| row.get(0),
    )?;
    if mine > 0 && total == mine {
        // Explicit, so the refusal is a decision in the code and not a
        // side effect of dropping the guard.
        tx.rollback()?;
        return Ok(RevokeUnlessLastOutcome::WouldEmptyRegistry);
    }
    let bindings_removed = tx.execute(
        "DELETE FROM agent_api_keys WHERE agent_id = ?1",
        params![agent_id],
    )?;
    tx.commit()?;
    Ok(RevokeUnlessLastOutcome::Revoked { bindings_removed })
}

/// #2044 — enumerate every enrolled per-agent api-key as
/// `(token_sha256, agent_id)` for the boot-time in-memory seed.
///
/// # Errors
///
/// Surfaces prepare / query failures.
pub fn list_agent_api_keys(conn: &Connection) -> Result<Vec<(String, String)>> {
    let mut stmt = conn.prepare("SELECT token_sha256, agent_id FROM agent_api_keys")?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// v1.0.0 crypto-core stage 3 (#1942, spec §2.3) — TOFU-persist a verified
/// [`crate::identity::attest_v2::SubkeyCertRecord`] into the v79
/// `agent_subkey_certs` table.
///
/// The caller MUST only invoke this AFTER the cert verified under the
/// enrolled principal root (see `attest_v2::verify_v2_write`), so a row is
/// guaranteed root-signed — an unauthenticated caller can never seed a
/// trusted row. Idempotent: `INSERT OR IGNORE` on the cid-derived PK means a
/// re-presented cert is a no-op, so the write path can persist on every
/// valid presentation without duplicate rows. The principal-ROOT key is
/// deliberately NOT stored (the enrolled key is the sole trust authority).
///
/// # Errors
///
/// Surfaces underlying `INSERT` failures.
pub fn insert_subkey_cert(
    conn: &Connection,
    rec: &crate::identity::attest_v2::SubkeyCertRecord,
) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT OR IGNORE INTO agent_subkey_certs
            (id, principal, instance_key_id, model_version_ref, not_before,
             not_after, signature, cert_bytes, revoked, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)",
        params![
            rec.id,
            rec.principal,
            rec.instance_key_id,
            rec.model_version_ref,
            rec.not_before,
            rec.not_after,
            rec.signature,
            rec.cert_bytes,
            now,
        ],
    )?;
    Ok(())
}

/// v1.0.0 #3464 — mark a persisted sub-key certificate REVOKED.
///
/// `agent_subkey_certs.revoked` shipped with the v79 table but nothing ever
/// SET it and nothing ever READ it, so delegation revocation did not fire: a
/// leaked instance sub-key kept minting `agent_attested` writes for the whole
/// life of its cert window. This is the writer; [`subkey_is_revoked`] is the
/// reader the v2 ingest gate consults.
///
/// Returns `true` when a live row was flipped, `false` when no such cert is
/// persisted or it was already revoked (idempotent — re-revoking is a no-op,
/// never an error, so a fleet-wide revocation sweep is safely resumable).
///
/// Revocation is deliberately one-way: there is no un-revoke. A key believed
/// compromised must be replaced, not re-trusted, and a reversible revoke would
/// be a second forgery surface.
///
/// # Errors
///
/// Surfaces underlying `UPDATE` failures.
pub fn revoke_subkey_cert(conn: &Connection, cert_id: &str) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let affected = conn.execute(
        "UPDATE agent_subkey_certs SET revoked = 1 WHERE id = ?1 AND revoked = 0",
        params![cert_id],
    )?;
    Ok(affected > 0)
}

/// v1.0.0 #3464 — whether any persisted certificate binding `instance_key_id`
/// to `principal` has been revoked.
///
/// Keyed on the SUB-KEY, not on one certificate encoding of it: revoking a
/// delegation must kill the sub-key itself, so a second cert minted over the
/// same instance key (a different validity window, a different
/// `model_version_ref`) cannot resurrect it.
///
/// # Errors
///
/// Surfaces underlying query failures. A backend fault must NEVER flatten to
/// `Ok(false)` — that would silently re-admit a revoked delegation, turning a
/// transient error into a forged-provenance window (the #3145 lesson).
pub fn subkey_is_revoked(
    conn: &Connection,
    principal: &str,
    instance_key_id: &[u8],
) -> Result<bool> {
    let found: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM agent_subkey_certs
             WHERE principal = ?1 AND instance_key_id = ?2 AND revoked = 1",
            params![principal, instance_key_id],
            |r| r.get(0),
        )
        .with_context(|| format!("checking sub-key revocation for {principal}"))?;
    Ok(found > 0)
}

/// A read-back row of the `agent_subkey_certs` table (spec §2.3), for the
/// `ai-memory agents subkey-certs` inspect surface.
#[derive(Debug, Clone)]
pub struct SubkeyCertRow {
    /// cid-derived row id (`b3:` of the canonical cert bytes).
    pub id: String,
    /// Certified principal.
    pub principal: String,
    /// Certified per-instance sub-key id (raw Ed25519 verifying-key bytes).
    pub instance_key_id: Vec<u8>,
    /// Bound model-version reference bytes.
    pub model_version_ref: Vec<u8>,
    /// Validity window start (RFC3339).
    pub not_before: String,
    /// Validity window end (RFC3339).
    pub not_after: String,
    /// Whether the cert has been revoked (0 = live).
    pub revoked: bool,
    /// When the row was first persisted (RFC3339).
    pub created_at: String,
}

/// List persisted sub-key certificates (spec §2.3), optionally filtered to a
/// single `principal`. Ordered by `created_at` for stable inspect output.
///
/// # Errors
///
/// Surfaces underlying query failures.
pub fn list_subkey_certs(conn: &Connection, principal: Option<&str>) -> Result<Vec<SubkeyCertRow>> {
    let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<SubkeyCertRow> {
        Ok(SubkeyCertRow {
            id: row.get(0)?,
            principal: row.get(1)?,
            instance_key_id: row.get(2)?,
            model_version_ref: row.get(3)?,
            not_before: row.get(4)?,
            not_after: row.get(5)?,
            revoked: row.get::<_, i64>(6)? != 0,
            created_at: row.get(7)?,
        })
    };
    let mut out = Vec::new();
    if let Some(p) = principal {
        let mut stmt = conn.prepare(
            "SELECT id, principal, instance_key_id, model_version_ref, not_before,
                    not_after, revoked, created_at
             FROM agent_subkey_certs WHERE principal = ?1 ORDER BY created_at",
        )?;
        let rows = stmt.query_map(params![p], map_row)?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, principal, instance_key_id, model_version_ref, not_before,
                    not_after, revoked, created_at
             FROM agent_subkey_certs ORDER BY created_at",
        )?;
        let rows = stmt.query_map([], map_row)?;
        for r in rows {
            out.push(r?);
        }
    }
    Ok(out)
}

/// Clear the Ed25519 public key bound to `agent_id` (#626 Layer-3,
/// Task 1.3 / C5 — key revocation).
///
/// Removes the `agent_pubkey` + `pubkey_bound_at` keys from both the
/// metadata and the mirrored `content` JSON, stamping a
/// `pubkey_revoked_at` marker so the revocation is auditable. After
/// revocation the agent reverts to the permissive *claimed* posture (no key to
/// verify against). Candidate proof cannot reopen the closed history; recovery
/// must use the signed-lineage authority.
///
/// Idempotent: revoking an agent with no bound key still succeeds (the
/// `json_remove` is a no-op) as long as the agent is registered.
///
/// # Errors
///
/// - the agent is not registered (no `_agents` row for `agent_id`)
/// - the underlying `UPDATE` fails
pub fn revoke_agent_pubkey(conn: &Connection, agent_id: &str) -> Result<()> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let write_txn = connection::WriteTxn::begin(conn).context("revoke_agent_pubkey: begin tx")?;
    let result = revoke_agent_pubkey_no_tx(conn, agent_id);
    match result {
        Ok(()) => {
            write_txn
                .commit()
                .context("revoke_agent_pubkey: commit tx")?;
            Ok(())
        }
        Err(error) => {
            write_txn.rollback();
            Err(error)
        }
    }
}

fn revoke_agent_pubkey_no_tx(conn: &Connection, agent_id: &str) -> Result<()> {
    use rusqlite::OptionalExtension as _;
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let title = crate::models::agent_registration_title(agent_id);
    let now = Utc::now().to_rfc3339();
    // v1.0.0 #3464 — close the ledger window instead of losing the key.
    // Revocation stops the key being LIVE; it does not un-sign the
    // `agent_attested` rows it already signed, so the anchor those rows are
    // verified against must survive the revoke. Stamped BEFORE the flat
    // removal for the same reason `bind_agent_pubkey` appends first: a crash
    // between the two must never leave a live key with no ledger row.
    // Guarded by `superseded_at IS NULL`, so a second revoke is a no-op rather
    // than a rewrite of an already-closed window (append-only).
    let open_bound: Option<String> = conn
        .query_row(
            "SELECT bound_at FROM agent_pubkey_history
             WHERE agent_id = ?1 AND superseded_at IS NULL",
            params![agent_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(bound_at) = open_bound.as_deref() {
        validate_agent_pubkey_transition_time(bound_at, None, &now)?;
    }
    conn.execute(
        "UPDATE agent_pubkey_history SET superseded_at = ?2
         WHERE agent_id = ?1 AND superseded_at IS NULL",
        params![agent_id, &now],
    )?;
    let affected = conn.execute(
        "UPDATE memories SET
            metadata = json_set(
                json_remove(metadata, '$.agent_pubkey', '$.pubkey_bound_at', '$.write_signature'),
                '$.pubkey_revoked_at', ?3,
                '$.attest_level', 'claimed'),
            content  = json_set(
                json_remove(content,  '$.agent_pubkey', '$.pubkey_bound_at', '$.write_signature'),
                '$.pubkey_revoked_at', ?3,
                '$.attest_level', 'claimed'),
            embedding = NULL, embedding_dim = NULL, embedding_space = NULL,
            updated_at = ?3
         WHERE namespace = ?1 AND title = ?2",
        params![AGENTS_NAMESPACE, &title, &now],
    )?;
    if affected == 0 {
        anyhow::bail!(
            "cannot revoke pubkey: agent '{agent_id}' is not registered (register it first)"
        );
    }
    // APPEND-ONLY-SANCTIONED (#1823 G6) — COW SUPERSEDE: the in-place
    // pubkey-revoke UPDATE rewrites the registration row's content; append
    // ONE identity-only SUPERSEDE leaf in the same connection. Gated so
    // flag-OFF skips even the id lookup (byte-identical legacy path).
    if crate::config::append_only_enabled() {
        let mid: String = conn.query_row(
            "SELECT id FROM memories WHERE namespace = ?1 AND title = ?2",
            params![AGENTS_NAMESPACE, &title],
            |r| r.get(0),
        )?;
        crate::revisions::emit_revision_leaf_if_enabled(
            conn,
            &mid,
            crate::revisions::RecordKind::Supersede,
            None,
            AGENTS_NAMESPACE,
            None,
            &now,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// v0.9.0 G13 (#1828) — identity-lineage persistence (sqlite SSOT).
//
// Honest scope (C7): single-node key-ROTATION survival only — NOT
// key-LOSS resilience (the recovery VERIFY path lands in v1.0, and the
// append paths below refuse `reason = recovery`). Federation peers
// resolve identities via the on-disk key store
// (`identity::verify::lookup_peer_public_key`), not this chain, so a
// locally-survived rotation is still a fresh key cross-host. C6: the
// resolver below is advisory/verdict-only — `attest_write` keeps
// reading the flat `metadata.agent_pubkey`, which every append keeps
// in sync.
// ---------------------------------------------------------------------------

/// Map a lineage reason onto its `signed_events` witness event type.
/// `anyhow` context string for a failed `recovery_pubkey` base64 decode
/// on the lineage mint paths (`enroll_lineage` / `append_succession` /
/// `append_revocation`) — one named const so the literal is not repeated
/// (pm-v3.1 no-hardcoded-literals discipline).
pub(super) const CTX_DECODE_RECOVERY_PUBKEY: &str = "decoding recovery pubkey";

/// Shared refusal suffix when no lineage is enrolled (#10118).
pub const SUCCESSION_ERR_NO_LINEAGE: &str = "run enroll-lineage first";
/// Shared refusal suffix when `k_old` carries no private signing half (#10118).
pub const SUCCESSION_ERR_PUBLIC_ONLY: &str = "is public-only — cannot sign a succession";
/// Shared refusal suffix when `k_old` is not the current lineage head (#10118).
pub const SUCCESSION_ERR_NOT_HEAD: &str =
    "only the head key can hand the identity off (key-LOSS recovery lands in v1.0)";

pub(super) fn lineage_witness_event_type(
    reason: crate::identity::lineage::LineageReason,
) -> &'static str {
    use crate::identity::lineage::LineageReason;
    match reason {
        LineageReason::Genesis => crate::signed_events::event_types::IDENTITY_LINEAGE_GENESIS,
        LineageReason::Rotation => crate::signed_events::event_types::IDENTITY_LINEAGE_SUCCESSION,
        LineageReason::Recovery => crate::signed_events::event_types::IDENTITY_LINEAGE_RECOVERY,
        LineageReason::Revocation => crate::signed_events::event_types::IDENTITY_LINEAGE_REVOCATION,
    }
}

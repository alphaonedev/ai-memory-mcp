// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) fn insert_inner(
    conn: &Connection,
    mem: &Memory,
    vv_mode: VvMode<'_>,
    conflict_arm: InsertConflictArm,
    viewer: Option<&str>,
) -> Result<String> {
    // Remote-admission imports (`VvMode::RemoteKeepVerbatim`) replay the
    // bundle's own `signed_events` spine; emitting a local `memory.stored`
    // event during import would occupy sequence 1 and fork the imported chain.
    let emit_store_audit = !matches!(vv_mode, VvMode::RemoteKeepVerbatim);
    insert_inner_with_audit(conn, mem, vv_mode, conflict_arm, viewer, emit_store_audit)
}

pub(super) fn insert_inner_with_audit(
    conn: &Connection,
    mem: &Memory,
    vv_mode: VvMode<'_>,
    conflict_arm: InsertConflictArm,
    viewer: Option<&str>,
    emit_store_audit: bool,
) -> Result<String> {
    // #1955 R45 — record-stop fence: outermost of the write funnel, so a
    // stopped record plane refuses even before governance evaluates.
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // #10403 — store every write clock in the ONE canonical form the
    // postgres twin stores (`models::write_clock`); an unparseable clock is
    // refused here with its exact reason, before any SQL, never stored.
    let clocked = crate::models::write_clock::canonical_memory_clocks(mem)?;
    let mem = clocked.as_ref().unwrap_or(mem);
    // v0.7.0 L1-6 Deliverable E — substrate governance pre-write
    // gate. Consults the (optional) `GOVERNANCE_PRE_WRITE` hook
    // BEFORE any SQL touches the DB; a refusal returns cleanly with
    // no row written. See module-level comment for layering details.
    consult_governance_pre_write(mem)?;
    // #2059 — TRACT covenant clause 1: mandatory why_trace write-gate.
    // Advisory WARN by default; refuses under AI_MEMORY_REQUIRE_WHY_TRACE.
    consult_why_trace_gate(mem)?;

    // v0.8.1 W1 (#1821 / gap G29) + #1844 — origin-blind credential REDACT
    // backstop on the local-authorship funnel. Caller-origin writes are
    // REFUSED earlier (validate_*); any secret reaching here is from an
    // internal re-store path (curator / autonomy) that bypasses validation,
    // so it is masked; #8855 round 2 (e) refuses a residual copy. #1844
    // extends the mask from `content` to title / tags / metadata string-leaf
    // values (minus the crypto/system carve-out). No-op unless
    // `AI_MEMORY_SECRET_SCREEN_MODE` was seeded non-`off`.
    let redacted_mem;
    let mem = if let Some(redacted) = crate::secret_screen::redact_memory_for_storage_checked(mem)?
    {
        redacted_mem = redacted;
        &redacted_mem
    } else {
        mem
    };

    // #10733 (PERF-4B): take one `WriteTxn` whenever `conn.is_autocommit()` so
    // `INSERT INTO memories`, #8341 `_agents` projection, #2383 seal/reconcile,
    // #2948 supersede leaf, #3272 restore cleanup, and #3323 `record_write_sqlite`
    // (2 cost upserts) share ONE atomic WAL commit/fsync instead of 3+.
    let owns_tx = conn.is_autocommit();
    let write_txn = if owns_tx {
        Some(connection::WriteTxn::begin(conn)?)
    } else {
        None
    };
    // Generic writes never carry identity authority (#8341): strip, then write
    // the ledger's projection; the v102 guard aborts a write that omits it.
    let projected = agent_projection::sanitized_projected(conn, mem)?;
    let mem = projected.as_ref().unwrap_or(mem);

    let tags_json = serde_json::to_string(&mem.tags)?;
    let mut stamped_metadata =
        version_vector_10397::derive_insert_metadata(conn, mem, vv_mode, conflict_arm)?;
    // #10830 (`DIST-P1-3`) — `_local_restored_at` is stamped exclusively by
    // local `restore_archived*`; never accept a caller-supplied value on insert.
    crate::models::crdt_merge::strip_caller_local_restored_at(&mut stamped_metadata);
    let metadata_json = serde_json::to_string(&stamped_metadata)?;
    let review_due_at_col = extract_review_due_at(&stamped_metadata);
    // v0.7.0 Form 4 — encode citations/source_span to JSON for the
    // schema v38 TEXT columns. citations always lands as a JSON array
    // (default `[]` when caller supplied nothing); source_span lands as
    // `{start,end}` or NULL.
    let citations_json = serde_json::to_string(&mem.citations)?;
    let source_span_json = match mem.source_span {
        Some(span) => Some(serde_json::to_string(&span)?),
        None => None,
    };
    // v0.7.0 Form 5 — encode confidence-provenance fields for the
    // schema v39 TEXT columns. The `confidence_source` column has a
    // SQL DEFAULT of 'caller_provided' so legacy/default rows land
    // there; `confidence_signals` is a JSON envelope (or NULL); and
    // `confidence_decayed_at` is RFC3339 (or NULL).
    let confidence_signals_json = match &mem.confidence_signals {
        Some(s) => Some(serde_json::to_string(s)?),
        None => None,
    };
    // v0.7.0 polish PERF-8 (#781) — denormalised `mentioned_entity_id`
    // column, populated at write time from `metadata.entity_id` (or a
    // `[entity:X]` title-marker fallback) on reflection rows. See
    // `extract_mentioned_entity_id` for the resolution order.
    let mentioned_entity_id = extract_mentioned_entity_id(mem);
    // #228 Commit B — at-rest content encryption. When enabled, seal the
    // plaintext content to the per-agent X25519 key; the `content` column
    // then carries the empty placeholder and the ciphertext envelope lands
    // in `encrypted_envelope`. When disabled (default) `sealed` is None and
    // the content column holds the plaintext verbatim with a NULL envelope
    // — byte-identical to pre-wiring behaviour. Content-only: title / tags /
    // metadata stay plaintext.
    //
    // v1.0.0 #2383 (N1) — the seal is keyed to the identity the SURVIVING row
    // RETAINS, not to the incoming writer. The `ON CONFLICT` arm below keeps
    // the existing row's `agent_id` (#1784) while taking the incoming
    // envelope, so sealing to the incoming agent left the durable row keyed
    // to one agent and attributed to another: unreadable, and (pre-#2383)
    // namespace-poisoning on every scan. See `seal_content_for_upsert`.
    // v1.0.0 #2383 (N1) — the at-rest seal pre-read, the upsert, and the
    // post-write envelope-owner reconcile form ONE atomic unit: the pre-read
    // decides which per-agent key the merged content is sealed to, and the
    // reconcile repairs the row if a concurrent first-creation changed that
    // answer. `BEGIN IMMEDIATE` takes the write lock up front (the
    // `update_with_expected_version` / `consolidate` idiom) so no reader can
    // observe an intermediate state and a failure rolls the whole write back.
    //
    // v1.0.0 #2948 — APPEND-ONLY-SANCTIONED COW SUPERSEDE. This is the primary
    // create funnel, and its `ON CONFLICT(title, namespace) DO UPDATE SET
    // content = excluded.content` arm below rewrites an existing row's durable
    // authored TEXT IN PLACE (bumping `version = memories.version + 1`). When
    // the append-only spine is ARMED (#1823/#2947), that overwrite MUST be
    // recorded in the signed `memory_revisions` ledger exactly like the
    // sibling `insert_if_newer` federation merge and `db::update` do — an armed
    // spine that this hottest write path could bypass would overclaim. So when
    // armed we (a) pre-probe the existing row's `version` BEFORE the upsert to
    // learn whether a conflict-merge will fire, and (b) append ONE identity-only
    // SUPERSEDE leaf in THIS tx AFTER a successful merge. A fresh INSERT (no
    // prior row) destroys nothing → no leaf; the `Refuse` / different-id
    // `RestoreSameId` arms return early below without overwriting → no leaf.
    // Emission is UNCONDITIONAL on a conflict-merge (never gated on a
    // content-diff read): the `version` column already bumps on every merge,
    // and comparing content would force a decrypt that the #228 at-rest
    // placeholder makes non-deterministic — an under-recorded leaf would corrupt
    // the tamper-evidence chain, which the North Star forbids. Design: 5-agent
    // vote (4d3ea1c5), UNANIMOUS A1. Prior content lives only in the surviving
    // row / any archive snapshot, NEVER in the leaf (identity-only).
    //
    // v1.0.0 #2383 (N1) — the at-rest seal pre-read, the upsert, and the
    // post-write envelope-owner reconcile form ONE atomic unit: the pre-read
    // decides which per-agent key the merged content is sealed to, and the
    // reconcile repairs the row if a concurrent first-creation changed that
    // answer.
    //
    // ONE unified `BEGIN IMMEDIATE` covers all insert-path steps (#2383 seal,
    // #2948 leaf, #8341 projection, #3272 restore cleanup, and #3323/#10733 cost
    // metering): the tx is taken whenever this call OWNS it (`conn.is_autocommit()`).
    // A single guard is load-bearing — two independent `BEGIN`s would error
    // "cannot start a transaction within a transaction". `BEGIN IMMEDIATE` takes
    // the write lock up front so pre-reads → upsert → post-write steps are
    // TOCTOU-free and atomic; a failure rolls the whole write back. When the
    // caller already holds a tx (`!autocommit` — reflect / capture-turn /
    // federation batch), all steps join the caller's tx. `owns_tx` is computed above.
    let sealed_insert = (|| -> Result<String> {
        // #2948 — armed-only version pre-probe. `None` when the spine is OFF
        // (default → no extra read → byte-identical) or when no row currently
        // holds `(title, namespace)` (a fresh INSERT, which destroys nothing).
        // `Some(v)` means a conflict-merge WILL overwrite content in place, and
        // `v` is the pre-supersede `version` the leaf records as `prior_version`
        // (the `db::update` convention). Under the `BEGIN IMMEDIATE` write lock
        // this read cannot race the upsert.
        //
        // #3690 / #3695 / #3626 — TITLE-SLOT ADMISSION, read BEFORE the
        // statement from the ONE predicate (`LifecycleState::
        // title_slot_admission`) the statement's conflict target and merge
        // backstop also encode. `slot_holder` is the LIVE occupant of
        // `(title, namespace)` (the v100 partial index excludes tombstones,
        // so a tombstone is not a holder and the write lands beside it as a
        // fresh, visible row — the #3690 fix). A holder that is hidden for a
        // SECURITY reason (`quarantined` / `contaminated`, or a state this
        // binary cannot read) keeps its slot and REFUSES every arm with a
        // typed conflict whose `existing_id` is EMPTY — the funnel never
        // names the hidden row (#3695), and never writes the local author's
        // text into a peer-attributed row (#3626's laundering half). The
        // statement re-asserts this atomically (`title_slot_merge_backstop`),
        // so a quarantine that lands between this read and the write still
        // updates nothing.
        let slot_holder = title_slot_holder(conn, &mem.title, &mem.namespace, viewer)?;
        // The same-id row under this key that is NOT the holder (hidden), read
        // only when no live holder exists.
        let same_id_hidden = if slot_holder.is_none() {
            same_id_hidden_row_under_key(conn, mem)?
        } else {
            None
        };
        // ONE arm × occupant matrix for all three arms on both adapters
        // (`visibility::title_slot_disposition`); this funnel only routes.
        let facts = crate::visibility::TitleSlotFacts {
            holder: slot_holder.as_ref().map(|h| (h.id.clone(), h.admission)),
            same_id_hidden: same_id_hidden.as_ref().map(|r| r.admission),
        };
        let restore_tombstone_by_id =
            match crate::visibility::title_slot_disposition(conflict_arm, &mem.id, &facts) {
                crate::visibility::TitleSlotDisposition::Proceed => false,
                crate::visibility::TitleSlotDisposition::ProceedByPrimaryKey => true,
                crate::visibility::TitleSlotDisposition::Refuse { named } => {
                    return Err(ConflictError {
                        existing_id: named.unwrap_or_default(),
                        title: mem.title.clone(),
                        namespace: mem.namespace.clone(),
                    }
                    .into());
                }
            };
        // #10830 (`STD2-NHI-P0-1`) — under `cap_non_operator_writes`, refuse a
        // non-operator `on_conflict=merge` content replacement over an already
        // corroborated or elevated (`Tier::Long` / above-cap priority or
        // confidence) row so SQL `MAX()` / sticky-`long` cannot launder new
        // uncorroborated text into elevated caps.
        if matches!(conflict_arm, InsertConflictArm::Merge)
            && let Some(ref holder) = slot_holder
            && holder.content != mem.content
        {
            let corrob_policy = crate::corroboration::active_corroboration_config();
            if corrob_policy.cap_non_operator_writes {
                let caller_id = viewer
                    .or_else(|| mem.metadata.get("agent_id").and_then(|v| v.as_str()))
                    .unwrap_or("");
                let is_operator =
                    !caller_id.is_empty() && crate::identity::is_admin_agent(caller_id);
                if !is_operator {
                    let existing_probe = Memory {
                        title: mem.title.clone(),
                        content: holder.content.clone(),
                        metadata: holder.metadata.clone(),
                        valid_from: holder.valid_from.clone(),
                        valid_until: holder.valid_until.clone(),
                        ..Memory::default()
                    };
                    let existing_corroborated =
                        crate::corroboration::corroboration_status_for_memory(&existing_probe)
                            .is_some_and(
                            crate::corroboration::CorroborationStatus::is_corroborated_or_higher,
                        );
                    let existing_elevated = existing_corroborated
                        || holder.tier == Tier::Long
                        || holder.priority > corrob_policy.non_operator_max_priority
                        || holder.confidence > corrob_policy.non_operator_max_confidence;
                    if existing_elevated {
                        return Err(ConflictError {
                            existing_id: holder.id.clone(),
                            title: mem.title.clone(),
                            namespace: mem.namespace.clone(),
                        }
                        .into());
                    }
                }
            }
        }
        let prior_version_on_conflict: Option<i64> = if crate::config::append_only_enabled() {
            slot_holder
                .as_ref()
                .map(|h| h.version)
                .or_else(|| same_id_hidden.as_ref().map(|r| r.version))
        } else {
            None
        };
        let seal = seal_content_for_upsert(conn, mem)?;
        let content_to_store = seal.content_to_store.as_str();
        let encrypted_envelope: Option<&[u8]> = seal.envelope_bytes();
        // v0.9.0 G8 (#1825) — stamp the additive content-id from the
        // PLAINTEXT genesis identity, BEFORE the seal/placeholder swap above
        // ever touched `content_to_store` (we hash `mem.content`, never the
        // ciphertext placeholder). On an upsert conflict the surviving row
        // keeps its own genesis (DO UPDATE SET cid = memories.cid), so this
        // pair only lands on a fresh genesis INSERT.
        let cid_stamp = crate::identity::cid::stamp_memory_cid(mem);
        // v1.0.0 #1834 (pre-ship 3x7) — canonicalize the claim-bitemporal
        // VALID-time bounds at the storage funnel so every caller (MCP / HTTP /
        // CLI / federation / import / curator) persists the ONE fixed UTC
        // rendering byte comparison is correct against. See
        // `validate::canonicalize_valid_time`.
        let valid_from_canon = crate::validate::canonical_valid_time_opt(mem.valid_from.as_deref());
        let valid_until_canon =
            crate::validate::canonical_valid_time_opt(mem.valid_until.as_deref());
        // v1.0.0 #2332 (FBL-02) — canonicalize `expires_at` at the SAME funnel
        // the v86 #1834 work canonicalized valid_from/valid_until: every expiry
        // consumer (GC reap, recall/list visibility, the #1596 touch/fold MAX()
        // floors) compares this TEXT column lexicographically against a
        // UTC-rendered `now`, and a caller-supplied non-UTC offset rendering
        // orders wrongly as bytes (premature reap / over-retention / a voided
        // extension floor). Unparseable values pass through byte-for-byte
        // (fail-safe — the validation gates already admitted them).
        let effective_expires = mem.effective_expires_at();
        let expires_canon = crate::validate::canonical_valid_time_opt(effective_expires.as_deref());
        // #1579 B6 — `insert` is the hottest write statement in the
        // substrate (every store / upsert / capture-turn / federation push
        // lands here). `prepare_cached` skips the re-parse of this ~60-line
        // upsert on every call after the first.
        let upsert_sql: &str = &INSERT_UPSERT_SQL;
        // #2771/#2887 — the column list + VALUES head + the whole DO UPDATE SET
        // arm are single-sourced from the ONE `upsert_sql` literal (above): each
        // non-`Merge` disposition is DERIVED from it, so a future column add lands
        // on EVERY disposition and can never silently miss one (the #2550 drift
        // class). Only the conflict resolution differs:
        //   * `Merge`         — `DO UPDATE` merges (the literal verbatim).
        //   * `Refuse` (#2771) — `DO NOTHING` refuses ANY `(title, namespace)`
        //     collision atomically (zero rows RETURNed → typed ConflictError
        //     below), never overwriting a concurrent writer's row.
        //   * `RestoreSameId` (#2887) — the SAME `DO UPDATE SET` arm with a
        //     `WHERE memories.id = excluded.id` CAS appended before `RETURNING`:
        //     the merge fires only when the SAME id already holds the key (an
        //     idempotent restore), and when a DIFFERENT id owns the slot the
        //     `WHERE` is false so SQLite skips the row WITHOUT error and RETURNs
        //     nothing (documented upsert semantics — the DO-NOTHING analogue) →
        //     the same typed ConflictError below, leaving the foreign row
        //     byte-identical. Closes the rollback probe-then-store lost-update.
        //   * `RestoreSameId` against a same-id TOMBSTONE (#3690, vote Q3) —
        //     the tombstone is NOT in the v100 partial index, so the key does
        //     not conflict; the row conflicts on its PRIMARY KEY instead. The
        //     SAME `DO UPDATE SET` arm is re-targeted `ON CONFLICT (id)` with
        //     the visible-only merge backstop removed (the occupant is, by
        //     construction, the caller's own tombstone), so the restore
        //     merges in place exactly as before v100 - and, since #2894,
        //     the arm's lifecycle CASE re-opens the tombstone to the
        //     snapshot's visible state (the row no longer stays tombstoned:
        //     a restore the caller cannot see is not a restore). Reached
        //     only when NO live row holds the key.
        let sql: std::borrow::Cow<'_, str> = match conflict_arm {
            InsertConflictArm::Merge => std::borrow::Cow::Borrowed(upsert_sql),
            InsertConflictArm::Refuse => {
                let head = upsert_sql.split("ON CONFLICT").next().unwrap_or(upsert_sql);
                std::borrow::Cow::Owned(format!(
                    "{head}{} DO NOTHING\n             RETURNING id",
                    crate::models::TITLE_SLOT_CONFLICT_TARGET
                ))
            }
            InsertConflictArm::RestoreSameId if restore_tombstone_by_id => {
                let body = upsert_sql
                    .rsplit_once(crate::models::TITLE_SLOT_MERGE_BACKSTOP_HEAD)
                    .map_or(upsert_sql, |(head, _)| head);
                std::borrow::Cow::Owned(format!(
                    "{}\n             RETURNING id",
                    body.replacen(
                        crate::models::TITLE_SLOT_CONFLICT_TARGET,
                        "ON CONFLICT (id)",
                        1
                    )
                ))
            }
            InsertConflictArm::RestoreSameId => {
                let body = upsert_sql
                    .rsplit_once("RETURNING id")
                    .map_or(upsert_sql, |(head, _)| head);
                std::borrow::Cow::Owned(
                    [
                        body,
                        "AND memories.id = excluded.id\n             RETURNING id",
                    ]
                    .concat(),
                )
            }
        };
        let mut insert_stmt = conn.prepare_cached(&sql)?;
        let kind_provenance_col = extract_kind_provenance(mem);
        let falsifiers_json = serde_json::to_string(&mem.falsifiers)?;
        let actual_id: String = match returning_drain_10607::query_returning_id_drained(
            &mut insert_stmt,
            params![
                mem.id,
                mem.tier.as_str(),
                mem.namespace,
                mem.title,
                content_to_store,
                tags_json,
                mem.priority,
                mem.confidence,
                mem.source,
                mem.access_count,
                mem.created_at,
                mem.updated_at,
                mem.last_accessed_at,
                expires_canon,
                metadata_json,
                mem.reflection_depth,
                mem.memory_kind.as_str(),
                mem.entity_id,
                mem.persona_version,
                citations_json,
                mem.source_uri,
                source_span_json,
                mem.confidence_source.as_str(),
                confidence_signals_json,
                mem.confidence_decayed_at,
                mentioned_entity_id,
                mem.lifecycle_state.as_str(),
                encrypted_envelope,
                cid_stamp.cid,
                cid_stamp.genesis,
                kind_provenance_col,
                valid_from_canon,
                valid_until_canon,
                mem.authority_origin.as_str(),
                falsifiers_json,
                review_due_at_col,
            ],
        )? {
            Some(id) => id,
            None => {
                // A non-`Merge` arm inserted nothing → a DIFFERENT id already
                // holds `(title, namespace)`: for `Refuse` (#2771) ANY collision
                // (`DO NOTHING`); for `RestoreSameId` (#2887) a foreign-id owner
                // (the CAS `WHERE memories.id = excluded.id` is false → skip, no
                // RETURNed row). Refuse fail-closed with the typed conflict —
                // NEVER overwrite. Re-probe for the occupant's id best-effort; a
                // TOCTOU gap (winner deleted between the conflict and this read)
                // degrades to an empty id, never a retry-as-create. #3690: `Merge`
                // reaches here too when the occupant is HIDDEN (the
                // `title_slot_merge_backstop` made the DO UPDATE fire on no
                // row), and `find_by_title_namespace` answers only with a
                // VISIBLE occupant, so the hidden row is never named (#3695).
                let existing_id =
                    find_by_title_namespace(conn, &mem.title, &mem.namespace, viewer)?
                        .unwrap_or_default();
                return Err(ConflictError {
                    existing_id,
                    title: mem.title.clone(),
                    namespace: mem.namespace.clone(),
                }
                .into());
            }
        };
        // #2383 (N1) — invariant backstop: a non-NULL `encrypted_envelope`
        // MUST open under the row's persisted `metadata.agent_id`.
        reconcile_envelope_owner(conn, &actual_id, &mem.content, &seal)?;
        // #2948 — record the COW SUPERSEDE. Reached ONLY on the success path
        // (after `RETURNING id`), so the `Refuse` `DO NOTHING` conflict and the
        // different-id `RestoreSameId` CAS miss — both of which returned the
        // typed `ConflictError` above WITHOUT overwriting — never emit a leaf.
        // Extracted to a named fn so the cert removal-proof harness can
        // neutralize exactly the #2948 wiring (not the shared emitter) and
        // prove the armed upsert path depends on it.
        emit_upsert_supersede_leaf_if_enabled(conn, prior_version_on_conflict, &actual_id, mem)?;
        // #3272 C-2 — on an EXPLICIT operator/rollback RESTORE only, clear any
        // FORGET tombstone for the restored id so the revived original is
        // federation-syncable (`insert_if_newer` drops tombstoned ids, :15258)
        // and re-importable (Portability-v2 refuses them, `import.rs`) again.
        // Consolidate's hard-delete arm (#3192) tombstones every source; a
        // `curator --rollback` re-inserting the originals via
        // `insert_restore_same_id` otherwise leaves them silently
        // federation-deaf. GATED on the `RestoreSameId` arm — a normal
        // federation apply / import NEVER reaches here, so this cannot re-open
        // LWW resurrection of a genuinely-deleted id (the tombstone-wins guard
        // on the federation-receive funnel stays intact). Same tx as the insert.
        if matches!(conflict_arm, InsertConflictArm::RestoreSameId) {
            conn.execute(SQL_DELETE_FORGET_TOMBSTONE_BY_MEMORY_ID, params![actual_id])?;
            // #9178 E: a live row never also keeps its consolidate archive row.
            let reason = field_names::ARCHIVE_REASON_CONSOLIDATE;
            conn.execute(
                SQL_DELETE_ARCHIVE_ROW_BY_ID_REASON,
                params![actual_id, reason],
            )?;
        }
        // #3323 — advisory per-lineage + per-namespace token/cost accounting.
        // Metered ONLY on LOCAL authorship (`stamp_local_clock`): a
        // remote-admission `insert_imported*` carries tokens spent on the
        // AUTHORING node, not here, so it is excluded. Best-effort inside this
        // same tx: `record_write_sqlite` swallows + debug-logs any failure so a
        // metering error can NEVER fail or roll back the durable write (the
        // memory text is the source of truth; the cost counter is disposable
        // derived data — North Star).
        if !matches!(vv_mode, VvMode::RemoteKeepVerbatim) {
            crate::storage::cost_sqlite::record_write_sqlite(conn, mem, &actual_id);
        }
        // #10830 (`S3-P1-2`) — atomic in-tx `signed_events` audit row for
        // every local memory create/upsert (plus `agent.registered` for
        // `_agents`). Skipped on remote-admission imports (which replay the
        // bundle's own audit spine) and turn-capture (which emits its own
        // `memory.capture_turn` event in the same transaction, matching PG).
        if emit_store_audit {
            let audit_actor = mem
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(crate::identity::sentinels::DAEMON_PRINCIPAL);
            crate::storage::coordination_audit::emit_in_tx(
                conn,
                crate::signed_events::event_types::MEMORY_STORED,
                audit_actor,
                &[&actual_id, &mem.namespace, &mem.title],
            )?;
            if mem.namespace == crate::models::AGENTS_NAMESPACE {
                crate::storage::coordination_audit::emit_in_tx(
                    conn,
                    crate::signed_events::event_types::AGENT_REGISTERED,
                    audit_actor,
                    &[audit_actor, &actual_id],
                )?;
            }
        }
        Ok(actual_id)
    })();
    if let Some(write_txn) = write_txn {
        match &sealed_insert {
            Ok(_) => write_txn.commit()?,
            // #3163 — the guard would roll back on drop anyway; saying it
            // explicitly keeps the intent readable at the call site.
            Err(_) => write_txn.rollback(),
        }
    }
    sealed_insert
}

/// v0.7.0 fix campaign R1-M3 (#690) — substrate-side `on_conflict`
/// policy for [`insert_with_conflict`].
///
/// Before this enum existed, every call into [`insert`] silently
/// merged on `(title, namespace)` collision. The G6 work in v0.6.3.1
/// closed the silent-merge gap at the MCP / HTTP **handler** layer
/// (see `mcp::tools::store` and `handlers::http::create_link`), but
/// substrate-internal writers — `storage::reflect`, the curator
/// consolidation surface, and the federation `sync_push` link loop —
/// kept calling [`insert`] directly and inheriting the silent-merge
/// behaviour. R1-M3 surfaces the same three policies the handler
/// layer already exposes on a typed enum so substrate callers can
/// opt into the right semantics explicitly.
///
/// Policies:
///
/// * [`ConflictMode::Error`] — refuse the write when a `(title,
///   namespace)` row already exists, returning a typed error. Used
///   by `storage::reflect` so a duplicate reflection cannot silently
///   replace an earlier one.
///
/// * [`ConflictMode::Merge`] — current silent-merge behaviour (the
///   v0.6.3 default). [`insert`] continues to call into the merge
///   path verbatim for backward compatibility.
///
/// * [`ConflictMode::Version`] — append a monotonic suffix to the
///   title until a free `(title, namespace)` slot is found, then
///   insert a new row. Mirrors the `on_conflict='version'` handler
///   policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictMode {
    /// Refuse the write with a typed `(title, namespace)` collision
    /// error. The existing row is left untouched.
    Error,
    /// Silently merge on `(title, namespace)` collision (the legacy
    /// v0.6.3 substrate default). The existing row's content / tags /
    /// metadata.agent_id / reflection_depth are merged with the
    /// incoming row per the SQL in [`insert`].
    Merge,
    /// Append `(2)`, `(3)`, … to the title until a free slot is found,
    /// then insert a new row. Both old and new rows persist.
    Version,
}

/// Typed error returned by [`insert_with_conflict`] under
/// [`ConflictMode::Error`] when a `(title, namespace)` row already
/// exists. Carries the existing row's id so callers can surface a
/// well-shaped diagnostic instead of leaking a generic SQL string.
#[derive(Debug)]
pub struct ConflictError {
    pub existing_id: String,
    pub title: String,
    pub namespace: String,
}

impl std::fmt::Display for ConflictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CONFLICT: memory with title '{}' already exists in namespace '{}' \
             (existing id: {})",
            self.title, self.namespace, self.existing_id
        )
    }
}

impl std::error::Error for ConflictError {}

/// pm-v3.1 / B17-B1a — named ONCE so the `TX_COMMIT_FAILED: {e}` prefix
/// cannot scatter across capture/recover commit sites. Preserves the
/// rusqlite cause via `Display` (ERRORS-15); callers still `?` (ERRORS-02).
pub(super) fn tx_commit_failed(err: impl std::fmt::Display) -> String {
    format!("TX_COMMIT_FAILED: {err}")
}

/// v1.0.0 #3587 U4 — the `<CODE>: <source>` shape shared by the L4 capture
/// and L2 recovery idempotent writers. The code strings are `const`s below
/// and the separator lives here ONCE (pm-v3.1 hardcoded-literal gate: no
/// `"<CODE>: {e}"` literal repeats across the three write funnels).
pub(super) fn idempotent_err(code: &str, err: impl std::fmt::Display) -> String {
    format!("{code}: {err}")
}

/// String-stable idempotent-writer error codes (see the `# Errors` section
/// of [`capture_turn_idempotent`]).
pub(super) const ERR_TX_BEGIN: &str = "TX_BEGIN_FAILED";
pub(super) const ERR_DEDUP_QUERY: &str = "DEDUP_QUERY_FAILED";

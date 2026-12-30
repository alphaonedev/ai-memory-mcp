// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[allow(clippy::too_many_arguments)]
pub fn update(
    conn: &Connection,
    id: &str,
    title: Option<&str>,
    content: Option<&str>,
    tier: Option<&Tier>,
    namespace: Option<&str>,
    tags: Option<&Vec<String>>,
    priority: Option<i32>,
    confidence: Option<f64>,
    expires_at: Option<&str>,
    metadata: Option<&serde_json::Value>,
) -> Result<(bool, bool)> {
    update_with_expected_version(
        conn, id, title, content, tier, namespace, tags, priority, confidence, expires_at,
        metadata, None, None, None,
    )
}

/// v0.7.0 Provenance Gap 1 (issue #884) — optimistic-concurrency aware
/// variant of [`update`]. When `expected_version` is `Some(v)`, the
/// update fails with a typed [`VersionConflict`] error if the stored
/// row's `version` is not equal to `v`. When `None`, the legacy
/// last-write-wins behaviour is preserved (still bumps `version` on
/// success). On a successful mutation the row's `version` is
/// monotonically incremented; the new value is observable on the
/// subsequent read.
///
/// # Errors
///
/// * [`VersionConflict`] — when `expected_version` is `Some` and the
///   stored value has drifted.
/// * Other rusqlite errors bubble up from the prepare/execute pair.
#[allow(clippy::too_many_arguments)]
pub fn update_with_expected_version(
    conn: &Connection,
    id: &str,
    title: Option<&str>,
    content: Option<&str>,
    tier: Option<&Tier>,
    namespace: Option<&str>,
    tags: Option<&Vec<String>>,
    priority: Option<i32>,
    confidence: Option<f64>,
    expires_at: Option<&str>,
    metadata: Option<&serde_json::Value>,
    source_uri: Option<&str>,
    expected_version: Option<i64>,
    // v1.0.0 #1834 — opt-in claim-bitemporal `valid_until` patch. `None` leaves
    // the stored value alone (COALESCE at the SQL layer); `Some(v)` closes/moves
    // the claim's valid interval. `valid_from` is IMMUTABLE — it is never in the
    // UPDATE SET list, so it is always preserved (the genesis assertion instant).
    valid_until: Option<&str>,
) -> Result<(bool, bool)> {
    // #9273 - the record-stop gate, the write transaction and the UPDATE
    // live in ONE fn span in the child module (B7 gate-in-span invariant).
    versioned_update_txn::update_with_expected_version_gated(
        conn,
        id,
        title,
        content,
        tier,
        namespace,
        tags,
        priority,
        confidence,
        expires_at,
        metadata,
        source_uri,
        expected_version,
        valid_until,
        None,
        None,
        false,
    )
}

/// v1.1.0 (`#10835`, `#10838`) — [`update_with_expected_version`] extended with
/// opt-in `authority_origin` (non-laundering / operator privilege gated) and
/// `falsifiers` replacement patches.
#[allow(clippy::too_many_arguments)]
pub fn update_with_continuity_fields(
    conn: &Connection,
    id: &str,
    title: Option<&str>,
    content: Option<&str>,
    tier: Option<&Tier>,
    namespace: Option<&str>,
    tags: Option<&Vec<String>>,
    priority: Option<i32>,
    confidence: Option<f64>,
    expires_at: Option<&str>,
    metadata: Option<&serde_json::Value>,
    source_uri: Option<&str>,
    expected_version: Option<i64>,
    valid_until: Option<&str>,
    authority_origin: Option<crate::models::AuthorityOrigin>,
    falsifiers: Option<&[crate::models::Falsifier]>,
    is_operator: bool,
) -> Result<(bool, bool)> {
    versioned_update_txn::update_with_expected_version_gated(
        conn,
        id,
        title,
        content,
        tier,
        namespace,
        tags,
        priority,
        confidence,
        expires_at,
        metadata,
        source_uri,
        expected_version,
        valid_until,
        authority_origin,
        falsifiers,
        is_operator,
    )
}

/// v0.7.0 Provenance Gap 5 (issue #888) — append-and-archive result
/// returned by [`update_with_archive_on_supersede`].
///
/// * `archived_id` is the OLD memory's id (now in
///   `archived_memories` with `archive_reason='superseded'`).
/// * `new_id` is the freshly-minted row carrying the patched
///   content. The supersede lineage is encoded via TWO mechanisms
///   (NOT three): (1) `archived_memories.archive_reason='superseded'`
///   on the OLD row, (2) `new_memory.metadata.superseded_id` forward
///   pointer on the NEW row. A `memory_links` `supersedes` edge is
///   NOT written because the FK `target_id REFERENCES memories(id)`
///   would reject it (the archived row no longer lives in the live
///   `memories` table). See #895 for the future archive-cross-ref
///   path that would unblock a uniform link surface.
#[derive(Debug, Clone)]
pub struct SupersedeResult {
    pub archived_id: String,
    pub new_id: String,
}

/// v0.7.0 Provenance Gap 5 (issue #888) — append-and-archive write
/// path. Used by the MCP `memory_update` tool when the caller passes
/// `edit_source` of `llm` or `hook`. Atomic: every step runs inside
/// a `BEGIN IMMEDIATE` / `COMMIT` pair so a failure mid-way leaves
/// the old row live (no partial supersede).
///
/// Sequence (mirrors mem9's split-write-path pattern):
///
/// 1. Honor the optimistic-concurrency gate (`expected_version`)
///    against the OLD row. Conflict surfaces as
///    [`VersionConflict`] before any mutation lands.
/// 2. Archive the OLD row with `archive_reason='superseded'` and a
///    `superseded_at` timestamp in the archive metadata so a
///    rewind via `memory_archive_list` can find it.
/// 3. Insert a NEW memory row carrying the patched fields. The new
///    row's `(title, namespace)` may collide with the archived
///    row's (since the archive is in a separate table); the new
///    row's `id` is fresh.
/// 4. Stamp the supersede pointer in the new row's
///    `metadata.superseded_id`. A `memory_links` `supersedes` row
///    is intentionally NOT written — the FK target would point at
///    the archived id which has left the live `memories` table.
///    See impl comment + #895 for the archive-cross-ref follow-on.
///
/// # Errors
///
/// * [`VersionConflict`] — when `expected_version` is `Some` and
///   the stored row's `version` has drifted.
/// * rusqlite / serde errors bubble up from the underlying
///   archive + insert + link writes.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn update_with_archive_on_supersede(
    conn: &Connection,
    id: &str,
    title: Option<&str>,
    content: Option<&str>,
    tier: Option<&Tier>,
    namespace: Option<&str>,
    tags: Option<&Vec<String>>,
    priority: Option<i32>,
    confidence: Option<f64>,
    expires_at: Option<&str>,
    metadata: Option<&serde_json::Value>,
    source_uri: Option<&str>,
    expected_version: Option<i64>,
    edit_source: crate::models::EditSource,
) -> Result<SupersedeResult> {
    // #4034 — read the row we compose from INSIDE the write transaction.
    connection::in_write_txn(conn, || -> Result<SupersedeResult> {
        let mut stmt = conn.prepare_cached(SQL_SELECT_MEMORY_ROW_BY_ID)?;
        let mut rows = stmt.query_map(params![id], row_to_memory)?;
        let Some(Ok(existing)) = rows.next() else {
            // #962 typed envelope — 404 NOT_FOUND through MemoryError mapping.
            return Err(anyhow::Error::new(StorageError::MemoryNotFound {
                id: id.to_string(),
                role: None,
            }));
        };
        drop(rows);
        drop(stmt);

        // #2060 — TRACT covenant clause 2: authorship-immutability gate.
        // Same detection as `update_with_expected_version`; this append-and-
        // archive supersede path composes its own new-row metadata below, so
        // the caller's RAW patch metadata is checked here too.
        consult_authorship_immutable_gate(
            existing.metadata.get("agent_id").and_then(|v| v.as_str()),
            metadata,
        )?;

        // v0.7.0 Provenance Gap 1 (#884) — optimistic-concurrency gate.
        if let Some(expected) = expected_version
            && existing.version != expected
        {
            return Err(VersionConflict {
                id: existing.id.clone(),
                expected,
                current: existing.version,
            }
            .into());
        }

        // Compose the NEW memory row by overlaying the patch on the
        // OLD row. Mirrors the in-place `update` patch semantics:
        // unspecified fields inherit from the existing row.
        let new_id = uuid::Uuid::new_v4().to_string();
        let now = crate::models::write_clock::WriteClock::now()?.canonical();
        let new_title = title.unwrap_or(&existing.title).to_string();
        let new_content = content.unwrap_or(&existing.content).to_string();
        // Tier monotonicity preserved (long ≥ mid ≥ short).
        let new_tier = match (tier, &existing.tier) {
            (Some(requested), existing_tier) => match (existing_tier, requested) {
                (Tier::Long, _) => Tier::Long,
                (Tier::Mid, Tier::Short) => Tier::Mid,
                (_, r) => r.clone(),
            },
            (None, existing_tier) => existing_tier.clone(),
        };
        let new_namespace = namespace.unwrap_or(&existing.namespace).to_string();
        let new_tags = tags.cloned().unwrap_or_else(|| existing.tags.clone());
        let new_priority = priority.unwrap_or(existing.priority);
        let new_confidence = confidence.unwrap_or(existing.confidence);
        let new_expires = match expires_at {
            Some("" | "null") => None,
            Some(v) => Some(v.to_string()),
            None => existing.expires_at.clone(),
        };
        // v1.0.0 #2331 (FBL-01) — same #1626 tier→long ⇒ expires_at = NULL
        // coupling as `update_with_expected_version`: the superseding row is a
        // FRESH id (the insert ON CONFLICT long⇒NULL arm never fires for it),
        // so a mid→long supersede would otherwise inherit the OLD row's live
        // TTL and the tier-blind GC would reap the new "permanent" row.
        let new_expires = if matches!(new_tier, Tier::Long) {
            None
        } else {
            new_expires
        };
        // v0.7.0 Provenance Gap 2 (#906) — caller-supplied source_uri
        // wins; otherwise inherit from the OLD row. Mirrors the pattern
        // used for title/content/tier above.
        let new_source_uri = match source_uri {
            Some(uri) => Some(uri.to_string()),
            None => existing.source_uri.clone(),
        };
        // Stamp the edit-source provenance into the new row's metadata so
        // downstream observers can tell this row came from an
        // append-and-archive supersede vs. a direct user write.
        // #2106 review item 2 — preserve the immutable provenance keys
        // (agent_id + derived_from / consolidated_from_agents) from the OLD row
        // onto the superseding row so a full-object metadata patch that OMITS
        // agent_id does not silently ERASE authorship (erasure being strictly
        // worse than the rewrite the clause-2 gate already refuses). The
        // superseding row is a fresh id, so `insert`'s ON CONFLICT preservation
        // never fires — this is the equivalent guard on the mint-new-id path.
        let patched_metadata = metadata
            .cloned()
            .unwrap_or_else(|| existing.metadata.clone());
        let mut new_metadata =
            crate::identity::preserve_update_provenance_keys(&existing.metadata, &patched_metadata);
        if let serde_json::Value::Object(ref mut m) = new_metadata {
            m.insert(
                "edit_source".to_string(),
                serde_json::Value::String(edit_source.as_str().to_string()),
            );
            m.insert(
                field_names::SUPERSEDED_ID.to_string(),
                serde_json::Value::String(existing.id.clone()),
            );
        }
        // #10830 (`STD2-NHI-P0-1`) — a superseding row carrying changed title
        // or content cannot inherit the archived row's prior corroboration; a
        // metadata-only supersede preserves the locked row's corroboration and
        // never adopts caller-forged `corroboration` or `loader_observed`.
        if new_title != existing.title || new_content != existing.content {
            let new_sha = crate::corroboration::corroboration_content_sha256(
                &new_title,
                &new_content,
                existing.valid_from.as_deref(),
                existing.valid_until.as_deref(),
            );
            crate::corroboration::reset_corroboration_metadata_for_mutation(
                &existing.metadata,
                &mut new_metadata,
                crate::corroboration::active_corroboration_config(),
                new_sha,
                Some(1),
            );
        } else {
            crate::corroboration::preserve_corroboration_metadata(
                &existing.metadata,
                &mut new_metadata,
            );
        }
        crate::identity::downgrade_loader_attest_on_caller_mutation(&mut new_metadata);
        // #10830 (`DIST-P1-3`) — a superseding row is a fresh creation, never
        // a restored archive; strip any caller-supplied `_local_restored_at`.
        crate::models::crdt_merge::strip_caller_local_restored_at(&mut new_metadata);
        // #3420 — the SUPERSEDING row is a FRESH row: new id and, below, a fresh
        // `created_at` (= `now`). `created_at` is inside the signed
        // `SignableWrite` envelope, so a carried `write_signature` can NEVER
        // re-derive from it — the entitlement funnel therefore always drops the
        // attestation to `claimed` here, and never mints one from a caller-supplied
        // patch. Stated through the SAME shared decision as the in-place funnel so
        // the two can never drift.
        {
            let existing_agent_id = metadata_agent_id_slot(&existing.metadata).unwrap_or("");
            let entitled = crate::identity::attest::entitled_update_attestation(
                &existing.metadata,
                crate::identity::attest::SignedEnvelopeFields::from_memory(
                    &existing,
                    existing_agent_id,
                ),
                crate::identity::attest::SignedEnvelopeFields {
                    agent_id: existing_agent_id,
                    namespace: &new_namespace,
                    title: &new_title,
                    kind: existing.memory_kind.as_str(),
                    created_at: &now,
                    content: &new_content,
                    scope: new_metadata
                        .get("scope")
                        .and_then(serde_json::Value::as_str),
                    tier: new_tier.as_str(),
                    priority: new_priority,
                    confidence_bits: crate::identity::sign::canonical_confidence_bits(
                        new_confidence,
                    ),
                    tags: &new_tags,
                    user_metadata_sha256: crate::identity::sign::canonical_user_metadata_sha256(
                        &new_metadata,
                    ),
                    expires_at: new_expires.as_deref().map(std::borrow::Cow::Borrowed),
                    source_uri: new_source_uri.as_deref(),
                    valid_from: existing
                        .valid_from
                        .as_deref()
                        .map(std::borrow::Cow::Borrowed),
                    valid_until: existing
                        .valid_until
                        .as_deref()
                        .map(std::borrow::Cow::Borrowed),
                    lifecycle_state: existing.lifecycle_state.as_str(),
                    authority_origin: existing.authority_origin.as_str(),
                    falsifiers_sha256:
                        crate::identity::attest::SignedEnvelopeFields::falsifiers_sha256_for(
                            &existing.falsifiers,
                        ),
                },
            );
            if let Some(reconciled) =
                crate::identity::attest::apply_entitled_attestation(&new_metadata, &entitled)
            {
                tracing::warn!(
                    target: "ai_memory::storage::update",
                    memory_id = %existing.id,
                    superseding_id = %new_id,
                    downgrade = entitled.is_downgrade_from(&existing.metadata),
                    "supersede reconciled the new row's attestation: a fresh created_at puts it \
                     outside every signature the OLD row carried (#3420)"
                );
                new_metadata = reconciled;
            }
        }

        // #1638 — archive + insert run inside ONE BEGIN IMMEDIATE (#4034: top),
        // honoring the documented atomicity contract: a failure mid-way
        // (SQLITE_BUSY from a concurrent CLI-process writer, ENOSPC, FTS
        // trigger I/O error on the insert) rolls back the archive too, so
        // the OLD row stays live instead of vanishing into the archive
        // with an error returned. Uses `archive_memory_no_tx` (the
        // `append_signed_event_no_tx` idiom) because SQLite refuses
        // nested transactions.
        let archived_id = existing.id.clone();

        // FX-C5 — compose the NEW row up front so the substrate
        // pre-write governance hook (`GOVERNANCE_PRE_WRITE`) gets a
        // chance to refuse BEFORE the archive step destroys the live
        // OLD row. Pre-FX-C5 the hook was consulted transitively via
        // `insert(..)` at the tail of this function; archive ran first
        // so a refusal left the live table without the OLD row AND
        // without the patched NEW row. Now the hook fires on a fully-
        // composed candidate before any state mutation, mirroring the
        // FX-2 pattern on the postgres adapter (see
        // `consult_governance_pre_write_pg` in `src/store/postgres.rs`).
        let mut new_mem = existing.clone();
        new_mem.id = new_id.clone();
        new_mem.title = new_title;
        new_mem.content = new_content;
        new_mem.tier = new_tier;
        new_mem.namespace = new_namespace;
        new_mem.tags = new_tags;
        new_mem.priority = new_priority;
        new_mem.confidence = new_confidence;
        new_mem.expires_at = new_expires;
        new_mem.metadata = new_metadata;
        new_mem.source_uri = new_source_uri;
        new_mem.created_at = now.clone();
        new_mem.updated_at = now.clone();
        new_mem.access_count = 0;
        new_mem.last_accessed_at = None;
        // The NEW row starts at version=1 — it is a fresh row, not a
        // continuation of the OLD row's version chain (the chain is
        // preserved via the supersede link stamped in metadata).
        new_mem.version = crate::models::default_memory_version();

        // FX-C5 — consult the substrate governance pre-write hook on
        // the composed NEW row BEFORE archiving the OLD row. A refusal
        // returns cleanly with no state change.
        consult_governance_pre_write(&new_mem)?;

        // Steps 1+2 (#1638): archive + insert in the transaction opened above;
        // an Err rolls both back. Step 1: archive the OLD row as 'superseded'.
        let moved = archive_memory_no_tx(conn, &archived_id, Some("superseded"))?;
        if !moved {
            // #962 typed envelope — substrate-internal fault (row count
            // drifted under the lock). Maps to 500.
            return Err(anyhow::Error::new(StorageError::ArchiveSupersedeFailed {
                archived_id: archived_id.clone(),
            }));
        }
        // Step 2: insert the NEW row (#10397: drop caller version_vector, keep archived prior;
        // #10830 DATA-P1-1: refuse `(title, namespace)` collision with another live memory so
        // renaming on supersede rolls back the archive instead of silently clobbering a sibling).
        insert_inner(
            conn,
            &new_mem,
            VvMode::LocalDerivedWithPrior(&existing.metadata),
            InsertConflictArm::Refuse,
            None,
        )?;

        // Step 3: the supersede edge from new→archived id is preserved
        // in the new row's `metadata.superseded_id` (see above). A
        // proper `memory_links` row would trip the FK CHECK on
        // `target_id REFERENCES memories(id)` because the OLD row no
        // longer lives in `memories`; the metadata pointer is the
        // substrate-clean way to record the lineage until archive
        // cross-references land (tracked separately).
        Ok(SupersedeResult {
            archived_id,
            new_id,
        })
    })
}

/// #2503 (CWE-284 / data-integrity) — SEVER every `namespace_meta` binding
/// that points at the memory `id` about to be reaped, instead of DELETING the
/// binding rows. Returns the number of bindings severed.
///
/// # The defect this replaces
///
/// Every reap funnel used to run an UNQUALIFIED
/// `DELETE FROM namespace_meta WHERE standard_id = ?1`. Because
/// [`set_namespace_standard`] deliberately permits CROSS-NAMESPACE binding
/// ("allow cross-namespace — shared policy"), and because `build_namespace_chain`
/// prepends the global `*` standard to EVERY namespace's chain, deleting one
/// in-scope memory destroyed the governance binding rows of namespaces
/// anywhere in the tree — including namespaces the deleting principal is
/// explicitly denied. A federated `deletions[]` push that the #2447/#2488
/// namespace gate CORRECTLY ALLOWS could therefore disarm policy resolution
/// for the whole node via a single `*`-bound standard.
///
/// # Why SEVER and not DELETE
///
/// A `namespace_meta` row carries TWO independent operator configurations:
/// `standard_id` (which memory holds the policy) and `parent_namespace` (the
/// explicit inheritance link `build_namespace_chain` walks). Only the first
/// has anything to do with the memory being reaped. Deleting the whole row
/// destroyed the second as COLLATERAL — unintentional data loss of
/// configuration that the deletion had no authority over and no reason to
/// touch. Severing sets `standard_id = NULL` and leaves the row, so the
/// inheritance link survives and the namespace remains a first-class,
/// repairable governance subject.
///
/// # The #1642 dangling-pointer invariant is PRESERVED, not traded away
///
/// The unqualified DELETE existed as the #1642 fix: a reap must not leave a
/// `namespace_meta.standard_id` pointing at a memory that no longer exists.
/// Severing satisfies that LITERALLY — the pointer is set to `NULL`, so no row
/// names a nonexistent memory; there is no dangle to leave. The OBSERVABLE
/// #1642's own regression test pins (`get_namespace_standard` returns `None`
/// after the standard memory is deleted) is byte-identical, because both
/// adapters map a NULL `standard_id` to "no standard bound" — which is exactly
/// what a severed row means.
///
/// What #1642's remedy never actually fixed is its own STATED harm
/// ("protection silently lapses"): a dangling row and an absent row were
/// INDISTINGUISHABLE to [`resolve_governance_policy`], so both fell through
/// the leaf-first walk to allow-on-silence. Severing is what makes the two
/// states distinguishable, and [`resolve_governance_policy`]'s severed floor
/// is what finally closes the fail-open. See
/// [`crate::models::GovernancePolicy::with_severed_standard_floor`].
///
/// # Scope honesty
///
/// This does NOT preserve the victim namespace's POLICY. The policy lived in
/// the deleted memory's `metadata.governance`; once that memory is gone the
/// policy is genuinely unrecoverable, and no metadata bookkeeping can change
/// that. What it prevents is the deletion silently WIDENING the victim's
/// authority: the surviving row is durable evidence that a policy was
/// configured, which the resolver reads as fail-closed rather than
/// allow-on-silence.
pub fn sever_namespace_standards(conn: &Connection, id: &str) -> Result<usize> {
    // Name the affected namespaces BEFORE the UPDATE — afterwards the
    // `standard_id = ?1` predicate matches nothing and the evidence is gone.
    let severed: Vec<String> = {
        let mut stmt = conn.prepare(SQL_SELECT_NAMESPACES_BY_STANDARD_ID)?;
        let rows = stmt.query_map(params![id], |r| r.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    if severed.is_empty() {
        // The overwhelmingly common case: the reaped memory is nobody's
        // standard. Byte-identical to the pre-#2503 no-op DELETE — no UPDATE,
        // no WARN, no signed event, no extra write.
        return Ok(0);
    }
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    let changed = conn.execute(SQL_SEVER_NAMESPACE_META_BY_STANDARD_ID, params![id, now])?;

    tracing::warn!(
        target: TRACE_TARGET_STANDARD_SEVERED,
        standard_id = %id,
        namespaces = %severed.join(","),
        count = changed,
        "reaping this memory SEVERED the governance-standard binding of the \
         listed namespace(s); their policy is unrecoverable and they now \
         resolve to the severed floor (write/promote/delete >= owner) instead \
         of allow-on-silence. Re-point with `memory_namespace_set_standard`, \
         or clear deliberately with `memory_namespace_clear_standard`."
    );

    // #3327 (Sec-F2) — FAIL-CLOSED signed, tamper-evident audit row, at parity
    // with the #3290 postgres twin `pg_sever_namespace_standards_in_tx` (which
    // propagates the append error via `?`). A governance-binding SEVER must not
    // commit without its tamper-evident chain row: if the append fails, PROPAGATE
    // the error so this funnel's caller (`delete()`, which runs the sever inside
    // its `BEGIN IMMEDIATE`) rolls back BOTH the namespace-meta sever AND the
    // memory delete — never a silent sever with no audit evidence. The operator
    // WARN above is logged BEFORE the append precisely so that signal survives a
    // rollback (mirrors the #3290 ordering).
    let signable = namespace_standard_severed_signable_bytes(id, &severed, &now);
    let payload_hash = crate::signed_events::payload_hash(&signable);
    let event = crate::signed_events::with_daemon_signature(
        payload_hash,
        crate::identity::sentinels::DAEMON_PRINCIPAL.to_string(),
        crate::signed_events::event_types::SUBSTRATE_NAMESPACE_STANDARD_SEVERED.to_string(),
        now,
        None,
    );
    // #7241 - runs inside the caller's transaction: its owner emits the anchor.
    let anchor = crate::signed_events::append_signed_event_no_tx(conn, &event)?;
    escalation_deferral::defer_audit_anchor(conn, anchor);
    Ok(changed)
}

/// #2503 — canonical signable bytes for a governance-binding severance:
/// `standard_id \0 ns1 \0 ns2 ... \0 timestamp`. The namespace list is SORTED
/// so the digest is independent of SQL row order (an unordered `SELECT` must
/// not make the same severance hash differently on two nodes).
///
/// #3290 — `pub(crate)` so the postgres reap/archive sever twin
/// (`store::postgres::pg_sever_namespace_standards_in_tx`) hashes the SAME
/// canonical bytes as this sqlite funnel; a byte-for-byte identical payload is
/// what lets a `SUBSTRATE_NAMESPACE_STANDARD_SEVERED` event verify the same way
/// regardless of which backend emitted it.
pub use crate::models::sal_pure::namespace_standard_severed_signable_bytes;

pub fn delete(conn: &Connection, id: &str) -> Result<bool> {
    // #1955 R45 — record-stop fence for the delete funnel. Runs BEFORE the
    // transaction so a record-stop refusal never opens (and rolls back) a tx.
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // Parity finding #3 (2026-08) — STATEMENT ATOMICITY. The three writes
    // below (namespace-standard SEVER, the append-only TOMBSTONE leaf, and
    // the row DELETE itself) previously ran as THREE SEPARATE autocommit
    // statements, so a crash or error between them stranded a severed
    // governance binding, or an emitted tombstone leaf, with the memory row
    // STILL LIVE — an inconsistency window with no self-healing path. The
    // postgres twin already binds the tombstone leaf + delete to one tx.
    // One `BEGIN IMMEDIATE` now covers all three: either the memory is gone
    // WITH its sever + leaf, or nothing changed.
    //
    // Transaction-aware (the `update_with_expected_version` precedent): a
    // nested `BEGIN` fails with "cannot start a transaction within a
    // transaction", and `delete` IS called from inside an open tx — e.g.
    // `consolidate`'s legacy hard-DELETE arm wraps its source deletes in one
    // `BEGIN IMMEDIATE`. So open our own tx ONLY when none is active; when
    // the caller owns it, these three writes join the caller's tx and its
    // commit/rollback covers atomicity (which is exactly the guarantee the
    // caller already wanted).
    let owns_tx = conn.is_autocommit();
    let write_txn = if owns_tx {
        Some(connection::WriteTxn::begin(conn)?)
    } else {
        None
    };
    let txn_result = delete_inner(conn, id);
    match txn_result {
        Ok(changed) => {
            if let Some(txn) = write_txn {
                txn.commit()?;
            }
            Ok(changed)
        }
        Err(e) => {
            if let Some(txn) = write_txn {
                txn.rollback();
            }
            Err(e)
        }
    }
}

/// Parity finding #3 — the transaction-free core of [`delete`]. Callers MUST
/// already hold an open transaction (or be [`delete`] itself, which opens
/// one). Same `_no_tx`-style split as `archive_memory` /
/// `archive_memory_no_tx`, kept private because every external caller wants
/// the atomic wrapper.
pub(super) fn delete_inner(conn: &Connection, id: &str) -> Result<bool> {
    use rusqlite::OptionalExtension;
    let now = crate::models::write_clock::WriteClock::now()?.canonical();
    // #1642 / #2493 / #2503 / #3272 C-1 — SEVER any namespace_meta binding
    // pointing here UNCONDITIONALLY, BEFORE the row-existence probe. An inbound
    // federated `deletions[]` (via `apply_remote_deletion` → this funnel)
    // naming an id whose live row is already gone locally but whose
    // `namespace_meta.standard_id` still dangles at it (#1642) MUST reach the
    // #2503 severed floor, or governance policy resolution reads
    // allow-on-silence instead. `sever_namespace_standards` is an idempotent
    // no-op when nothing points here (returns 0, no WARN, no signed event), so
    // this never fabricates state for a delete that did not happen — ONLY the
    // forget-tombstone / crypto-erase below stays gated on the row existing.
    // #3253/#3245 regressed this behind the probe; the #3272 audit reinstates
    // the pre-#3253 unconditional sever (postgres twin: `pg_hard_delete_in_tx`).
    sever_namespace_standards(conn, id)?;
    let mut deleted_actor: Option<String> = None;
    let mut deleted_ns: Option<String> = None;
    if let Some((ns, ver, agent_id)) = conn
        .query_row(SQL_SELECT_NS_VERSION_AGENT_BY_ID, params![id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })
        .optional()?
    {
        deleted_actor = agent_id.clone();
        deleted_ns = Some(ns.clone());
        // #3192 — tombstone + crypto-erase + DLQ/dedup remanence purge, all now
        // inside the shared `tombstone_and_erase` primitive (#3286) so every
        // hard-delete funnel — this `delete`, and `gc`/`size_gc` eviction via
        // `evict_tombstone_and_erase` — purges identically.
        tombstone_and_erase(
            conn,
            id,
            &ns,
            agent_id.as_deref(),
            &now,
            CRYPTO_ERASE_ACTOR_DELETE,
        )?;
        // APPEND-ONLY-SANCTIONED (#1823 G6) — capture-then-compact: append
        // ONE identity-only TOMBSTONE leaf BEFORE the delete. The
        // ns/version lookup now shares the tombstone probe above, so
        // flag-OFF still skips the leaf.
        if crate::config::append_only_enabled() {
            crate::revisions::emit_revision_leaf_if_enabled(
                conn,
                id,
                crate::revisions::RecordKind::Tombstone,
                Some(ver),
                &ns,
                None,
                &now,
            )?;
        }
    }
    let changed = conn.execute(SQL_DELETE_MEMORY_BY_ID, params![id])?;
    if changed > 0 {
        // #10830 (`S3-P1-2`) — atomic in-tx `memory.deleted` audit row.
        let actor = deleted_actor
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::identity::sentinels::DAEMON_PRINCIPAL);
        crate::storage::coordination_audit::emit_in_tx(
            conn,
            crate::signed_events::event_types::MEMORY_DELETED,
            actor,
            &[id, deleted_ns.as_deref().unwrap_or("")],
        )?;
    }
    Ok(changed > 0)
}

/// v0.9.0 G7 (#1824) — canonical `(min, max)` ordering of a contradiction
/// pair's two endpoints. The single `contradicts` edge is always written
/// `min -> max` regardless of which side is the loser, so the write is
/// idempotent against the `PRIMARY KEY(source_id, target_id, relation)`
/// no matter which direction a later pass re-derives.
#[must_use]
pub fn canonical_contradiction_pair<'a>(a: &'a str, b: &'a str) -> (&'a str, &'a str) {
    if a <= b { (a, b) } else { (b, a) }
}

/// v0.9.0 G7 (#1824) — CONSERVE a confirmed contradiction: retain BOTH
/// memories, record ONE canonical signed `contradicts` link, emit EXACTLY
/// ONE identity-only SUPERSEDE revision leaf (flag-gated, reusing the G6
/// spine), and mark the `loser` with a reversible, node-local soft
/// down-weight — instead of hard-deleting the loser.
///
/// Runs the whole thing under ONE `BEGIN IMMEDIATE` / `COMMIT` (rolling
/// back on any error). `create_link_signed` and
/// `emit_revision_leaf_if_enabled` both run under this caller transaction
/// (neither opens its own).
///
/// In-transaction order:
///
///  1. RE-READ the loser row by id. If it vanished (hard-deleted /
///     forgotten) between the curator's read and now, CONSERVE commits as
///     a no-op — the resurrection-race guard.
///  2. Idempotent canonical `contradicts` edge (pre-checked via
///     `get_links`, then `create_link_signed`, which is `INSERT OR IGNORE`
///     against the link primary key).
///  3. EXACTLY ONE identity-only SUPERSEDE leaf (no content, no winner id).
///  4. The three `contradiction_*` marker keys, written by a TARGETED
///     `UPDATE memories SET metadata = ?, updated_at = ?` that preserves
///     the loser's `updated_at` byte-for-byte (no oscillation).
///     Deliberately NOT [`overwrite_full_row_by_id`] — that would
///     double-emit a SUPERSEDE leaf, write a `federation_merge` archive,
///     and re-seal content, all of which would falsify this design.
///
/// # Errors
///
/// Propagates any rusqlite / serialization / leaf-append / link-write
/// error; the transaction is rolled back before the error returns.
pub fn conserve_contradiction(
    conn: &Connection,
    loser: &Memory,
    winner_id: &str,
    curator_keypair: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<()> {
    // #10830 (`DATA-P2-9`) — gate contradiction conservation at entry (B7
    // dominance) AND re-check inside `BEGIN IMMEDIATE` to eliminate pre-lock TOCTOU.
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    let write_txn = connection::WriteTxn::begin(conn)?;
    let tx_result = (|| -> Result<()> {
        crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
        // (1) Resurrection-race guard: re-read under the write lock.
        let Some(current) = get(conn, &loser.id)? else {
            return Ok(());
        };

        // (2) Canonical, idempotent signed `contradicts` edge.
        let (canonical_src, canonical_tgt) = canonical_contradiction_pair(&loser.id, winner_id);
        let already_linked = get_links(conn, canonical_src)?.iter().any(|l| {
            l.source_id == canonical_src
                && l.target_id == canonical_tgt
                && l.relation == crate::models::MemoryLinkRelation::Contradicts
        });
        if !already_linked {
            create_link_signed(
                conn,
                canonical_src,
                canonical_tgt,
                crate::models::MemoryLinkRelation::Contradicts.as_str(),
                curator_keypair,
            )?;
        }

        // (3) EXACTLY ONE identity-only SUPERSEDE leaf (flag-gated).
        crate::revisions::emit_revision_leaf_if_enabled(
            conn,
            &loser.id,
            crate::revisions::RecordKind::Supersede,
            Some(loser.version),
            &loser.namespace,
            Some(crate::identity::sentinels::AI_CURATOR),
            &crate::models::write_clock::WriteClock::now()?.canonical(),
        )?;

        // (4) Reversible soft-down-weight marker via a TARGETED metadata
        // UPDATE that preserves updated_at byte-for-byte.
        let mut metadata = current.metadata.clone();
        let map = metadata.as_object_mut().ok_or_else(|| {
            anyhow::anyhow!(
                "conserve_contradiction: loser {} metadata is not a JSON object",
                loser.id
            )
        })?;
        map.insert(
            field_names::CONTRADICTION_CONSERVED.to_string(),
            serde_json::Value::Bool(true),
        );
        map.insert(
            field_names::CONTRADICTION_SOFT_LOSER.to_string(),
            serde_json::Value::Bool(true),
        );
        map.insert(
            field_names::CONTRADICTION_WINNER_ID.to_string(),
            serde_json::Value::String(winner_id.to_string()),
        );
        let metadata_json = serde_json::to_string(&metadata)?;
        conn.execute(
            SQL_UPDATE_METADATA_AND_UPDATED_AT_BY_ID,
            params![metadata_json, current.updated_at, loser.id],
        )?;
        Ok(())
    })();
    match tx_result {
        Ok(()) => write_txn.commit()?,
        Err(e) => {
            write_txn.rollback();
            return Err(e);
        }
    }
    Ok(())
}

/// v0.9.0 G7 (#1824) — REVERSE a conserved contradiction: remove the
/// single canonical `contradicts` edge between `canonical_src` and
/// `canonical_tgt`, and clear the three `contradiction_*` marker keys on
/// the `loser` row via a TARGETED metadata UPDATE that preserves
/// `updated_at` byte-for-byte. Both rows are left intact. NO compensating
/// revision leaf is appended: the one SUPERSEDE leaf written at conserve
/// time is the permanent record of the event (no reversal kind exists in
/// the shipped 7-kind vocabulary, and a second SUPERSEDE would compound).
///
/// Runs under ONE `BEGIN IMMEDIATE` / `COMMIT`, rolling back on error.
/// Idempotent: a missing edge or an already-cleared marker is a no-op.
///
/// # Errors
///
/// Propagates any rusqlite / serialization error; the transaction is
/// rolled back before the error returns.
pub fn reverse_conserve_contradiction(
    conn: &Connection,
    loser_id: &str,
    canonical_src: &str,
    canonical_tgt: &str,
) -> Result<()> {
    // #10830 (`DATA-P2-9`) — gate contradiction reversal at entry (B7
    // dominance) AND re-check inside `BEGIN IMMEDIATE` to eliminate pre-lock TOCTOU.
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    let write_txn = connection::WriteTxn::begin(conn)?;
    let tx_result = (|| -> Result<()> {
        crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
        // Remove ONLY the canonical `contradicts` edge for this pair
        // (relation-scoped so we never disturb another relation the pair
        // may also carry).
        conn.execute(
            "DELETE FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
            params![
                canonical_src,
                canonical_tgt,
                crate::models::MemoryLinkRelation::Contradicts.as_str()
            ],
        )?;

        // Clear the three marker keys, preserving updated_at byte-for-byte.
        if let Some(current) = get(conn, loser_id)? {
            let mut metadata = current.metadata.clone();
            if let Some(map) = metadata.as_object_mut() {
                map.remove(field_names::CONTRADICTION_CONSERVED);
                map.remove(field_names::CONTRADICTION_SOFT_LOSER);
                map.remove(field_names::CONTRADICTION_WINNER_ID);
            }
            let metadata_json = serde_json::to_string(&metadata)?;
            conn.execute(
                SQL_UPDATE_METADATA_AND_UPDATED_AT_BY_ID,
                params![metadata_json, current.updated_at, loser_id],
            )?;
        }
        Ok(())
    })();
    match tx_result {
        Ok(()) => write_txn.commit()?,
        Err(e) => {
            write_txn.rollback();
            return Err(e);
        }
    }
    Ok(())
}

/// Move a memory from `memories` to `archived_memories`. Used by the
/// HTTP `/api/v1/archive` explicit-archive endpoint (S29) and by
/// `sync_push` when a peer pushes an `archives: [id]` record.
///
/// Unlike `gc(archive=true)` this does not filter on `expires_at` — the
/// caller is explicitly asking for the row to be archived right now.
///
/// Returns `true` if a row was moved, `false` if no live memory existed
/// with this id (e.g. it was already archived or never written locally).
/// A missing-on-peer id is expected during normal fanout and callers
/// treat it as a no-op.
///
/// # Errors
///
/// Returns an error if the INSERT-SELECT or DELETE fails.
pub fn archive_memory(conn: &Connection, id: &str, reason: Option<&str>) -> Result<bool> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // #3957 — transaction-aware, the `update_with_expected_version` /
    // `delete` precedent: the SAL delete funnel now runs its ownership gate
    // and this archive-then-delete in ONE caller-owned `BEGIN IMMEDIATE`, so
    // open our own tx only when none is active and otherwise join the caller's.
    let Some(write_txn) = conn
        .is_autocommit()
        .then(|| connection::WriteTxn::begin(conn))
        .transpose()?
    else {
        return archive_memory_no_tx(conn, id, reason);
    };
    let result = archive_memory_no_tx(conn, id, reason);
    match result {
        Ok(moved) => {
            write_txn.commit()?;
            Ok(moved)
        }
        Err(e) => {
            write_txn.rollback();
            Err(e)
        }
    }
}

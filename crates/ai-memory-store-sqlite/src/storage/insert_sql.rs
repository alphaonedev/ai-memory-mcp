// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v1.0.0 #2771/#2887 — the `(title, namespace)` conflict-resolution arm the
/// shared [`insert_inner`] funnel applies. All three arms are DERIVED from the
/// ONE `upsert_sql` literal (split at `ON CONFLICT` / before `RETURNING id`),
/// so a future column add lands on every disposition and can never silently
/// miss one (the #2550 drift class).
pub use crate::store::sal_types::InsertConflictArm;

/// v1.0.0 #2771 — FAIL-CLOSED create insert: same funnel as [`insert`]
/// (record-stop / governance / why-trace / secret-screen / cid stamp /
/// local vector-clock stamp / at-rest seal / #2383 reconcile / valid-time
/// canonicalization — every column bound identically) EXCEPT the `(title,
/// namespace)` conflict is `DO NOTHING` instead of `DO UPDATE`: a row that
/// already holds the key is NOT overwritten. Instead the write returns a
/// typed [`ConflictError`] (the same shape the up-front existence probe
/// raises), so the default `on_conflict=error` create disposition can never
/// silently clobber a concurrent writer's durable content between a probe
/// and the write. Callers that WANT the legacy silent-merge keep calling
/// [`insert`].
///
/// # Errors
///
/// * [`ConflictError`] (via `anyhow`) when `(mem.title, mem.namespace)`
///   already exists — the existing row is left byte-identical.
/// * Otherwise identical to [`insert`].
pub fn insert_no_overwrite(conn: &Connection, mem: &Memory) -> Result<String> {
    insert_inner(
        conn,
        mem,
        VvMode::LocalDerived,
        InsertConflictArm::Refuse,
        None,
    )
}

/// #3696 — [`insert`] with the caller's READ-visibility identity: a
/// `(title, namespace)` holder the `viewer` cannot read (another agent's
/// `scope=private` row) is refused with a typed conflict that names NO row,
/// exactly like a lifecycle-hidden one (`visibility::title_slot_admission`).
/// `viewer` is the value the surface's read lanes resolve (MCP
/// `identity::resolve_read_visibility_caller()`, HTTP the resolved request
/// agent); `None` is the single-tenant trust-all posture [`insert`] keeps.
///
/// # Errors
///
/// As [`insert`], plus the typed [`ConflictError`] (empty `existing_id`) for
/// a holder hidden from `viewer` on either axis.
pub fn insert_as(conn: &Connection, mem: &Memory, viewer: Option<&str>) -> Result<String> {
    insert_inner(
        conn,
        mem,
        VvMode::LocalDerived,
        InsertConflictArm::Merge,
        viewer,
    )
}

/// #3696 — [`insert_no_overwrite`] with the caller's READ-visibility
/// identity (see [`insert_as`]).
///
/// # Errors
///
/// As [`insert_no_overwrite`]; a holder hidden from `viewer` on either axis
/// is the same typed, unnamed conflict.
pub fn insert_no_overwrite_as(
    conn: &Connection,
    mem: &Memory,
    viewer: Option<&str>,
) -> Result<String> {
    insert_inner(
        conn,
        mem,
        VvMode::LocalDerived,
        InsertConflictArm::Refuse,
        viewer,
    )
}

/// v1.0.0 #2887 — RESTORE-SAFE atomic re-store for the reversible rollback
/// paths (autonomy `reverse_rollback_entry` + the SAL twin
/// `reverse_rollback_entry_store`, curator `rollback_consolidation`). Same
/// LOCAL-authorship funnel as [`insert`] (record-stop / governance / why-trace
/// / secret-screen / cid stamp / vector-clock stamp / at-rest seal / valid-time
/// canonicalization — every column bound identically) EXCEPT the `(title,
/// namespace)` conflict is the CAS `DO UPDATE … WHERE memories.id = excluded.id`
/// ([`InsertConflictArm::RestoreSameId`]): the merge fires only when the SAME id
/// already holds the key (an idempotent restore, byte-identical to [`insert`]'s
/// upsert for that case), and a DIFFERENT id owning the slot returns a typed
/// [`ConflictError`] WITHOUT clobbering it. This makes the collision-probe and
/// the restore write ONE atomic statement, closing the lost-update window the
/// prior `check_no_collision` → [`insert`] sequence had.
///
/// # Errors
///
/// * [`ConflictError`] (via `anyhow`) when a DIFFERENT id owns
///   `(mem.title, mem.namespace)` — the existing row is left byte-identical.
/// * Otherwise identical to [`insert`].
pub fn insert_restore_same_id(conn: &Connection, mem: &Memory) -> Result<String> {
    insert_inner(
        conn,
        mem,
        VvMode::PreserveSourceAndStamp,
        InsertConflictArm::RestoreSameId,
        None,
    )
}

/// v1.0.0 #2211 — REMOTE-ADMISSION insert for the Portability-v2 importer.
///
/// Byte-identical to [`insert`] (same record-stop / governance / why-trace /
/// secret-screen funnel, same cid stamp, same upsert SQL) EXCEPT it does NOT
/// advance this node's own component of the per-memory vector clock —
/// mirroring the federation-receive posture of [`insert_if_newer`] /
/// `overwrite_full_row_by_id` (the `stamp_version_vector` doc contract: a
/// remote-authored row applied locally must never falsely bump this node,
/// which would misattribute clock authorship and skew the #1757 LWW /
/// convergence decisions). An imported row was authored elsewhere; the
/// destination merely admits it.
///
/// # Errors
///
/// Identical to [`insert`].
pub fn insert_imported(conn: &Connection, mem: &Memory) -> Result<String> {
    insert_inner(
        conn,
        mem,
        VvMode::RemoteKeepVerbatim,
        InsertConflictArm::Merge,
        None,
    )
}

/// v1.0.0 #2878 — FAIL-CLOSED remote-admission insert: the no-overwrite twin
/// of [`insert_imported`] (same remote-admission funnel — vector-clock crosses
/// verbatim, NOT stamped locally) EXCEPT a `(title, namespace)` collision is
/// `DO NOTHING` instead of `DO UPDATE`: a row that already holds the key is NOT
/// overwritten. Instead the write returns a typed [`ConflictError`] (the same
/// shape the up-front existence probe raises). Closes the Portability-v2
/// probe-then-upsert lost-update: on a PROBE MISS under the non-`Merge`
/// dispositions the importer routes here so a concurrent writer that raced into
/// the key BETWEEN the collision probe and the write can never be silently
/// upsert-overwritten. `Merge` (the operator's opt-in silent upsert) keeps
/// calling [`insert_imported`].
///
/// # Errors
///
/// * [`ConflictError`] (via `anyhow`) when `(mem.title, mem.namespace)`
///   already exists — the existing row is left byte-identical.
/// * Otherwise identical to [`insert_imported`].
pub fn insert_imported_no_overwrite(conn: &Connection, mem: &Memory) -> Result<String> {
    insert_inner(
        conn,
        mem,
        VvMode::RemoteKeepVerbatim,
        InsertConflictArm::Refuse,
        None,
    )
}

/// Shared body of [`insert`] / [`insert_imported`] / [`insert_no_overwrite`] /
/// [`insert_restore_same_id`]. `stamp_local_clock` selects whether this node's
/// vector-clock component is advanced (local authorship) or the metadata crosses
/// verbatim (remote admission). `conflict_arm` (v1.0.0 #2771/#2887) selects the
/// `(title, namespace)` conflict arm: [`InsertConflictArm::Merge`] = legacy
/// `DO UPDATE` upsert-merge; [`InsertConflictArm::Refuse`] = fail-closed
/// `DO NOTHING` returning a typed [`ConflictError`]; [`InsertConflictArm::RestoreSameId`]
/// = the restore-safe CAS `DO UPDATE … WHERE memories.id = excluded.id` that
/// merges only a same-id restore and refuses a different-id owner with a typed
/// [`ConflictError`].
/// v1.0.0 #2948 — append the create-funnel COW-SUPERSEDE leaf for an
/// upsert-merge that overwrote an existing row's durable `content` in place.
///
/// `prior_version_on_conflict` is `Some(v)` ONLY when [`insert_inner`]'s
/// armed-path pre-probe found a prior `(title, namespace)` row (so the upsert
/// landed on the `DO UPDATE` conflict arm and rewrote content); it is `None`
/// for a fresh INSERT (which destroys nothing) and whenever the append-only
/// spine is OFF (no pre-probe runs). The inner
/// [`crate::revisions::emit_revision_leaf_if_enabled`] is ALSO gated on
/// `append_only_enabled()`, so this is doubly inert on the default path. The
/// emitted leaf is IDENTITY-ONLY (never carries the superseded content) and
/// lands in the caller's transaction alongside the overwrite it records.
///
/// Split out of [`insert_inner`] so the §5.4(5) cert removal-proof harness
/// (`scripts/check-cert-removal-proof.sh`) can neutralize EXACTLY this #2948
/// wiring — not the shared emitter used by every supersede/erase path — and
/// prove the armed upsert path is load-bearing.
///
/// # Errors
///
/// Propagates the revision-leaf chain-read / INSERT error; the caller rolls
/// back its transaction.
pub(super) fn emit_upsert_supersede_leaf_if_enabled(
    conn: &Connection,
    prior_version_on_conflict: Option<i64>,
    actual_id: &str,
    mem: &Memory,
) -> Result<()> {
    if let Some(prior_version) = prior_version_on_conflict {
        crate::revisions::emit_revision_leaf_if_enabled(
            conn,
            actual_id,
            crate::revisions::RecordKind::Supersede,
            Some(prior_version),
            &mem.namespace,
            Some(memory_agent_id(mem)).filter(|s| !s.is_empty()),
            &mem.updated_at,
        )?;
    }
    Ok(())
}

/// v1.0.0 #2954 — append ONE identity-only SUPERSEDE leaf for a federation
/// newer-wins ([`insert_if_newer`]) overwrite, in the caller's open
/// transaction, mirroring the create-funnel #2948 helper
/// [`emit_upsert_supersede_leaf_if_enabled`]. Unlike that funnel (whose
/// `(title, namespace)` upsert overwrites content UNCONDITIONALLY), the
/// federation merge overwrites content only when the inbound row WINS the LWW
/// tiebreak, so the leaf is gated on the SAME predicate the SQL `CASE`
/// evaluates — computed here in Rust against the write-lock-held pre-image so
/// it cannot diverge from the live overwrite:
///
///  * `pre` is `Some` ONLY when a prior `(title, namespace)` row existed
///    (otherwise a fresh INSERT destroyed nothing); the leaf itself is only
///    appended when the spine is armed (`emit_revision_leaf_if_enabled`);
///  * the inbound row must WIN the tiebreak (`excluded.updated_at >
///    memories.updated_at` OR the equal-timestamp `excluded.id >
///    memories.id`), else the surviving content is the LOCAL row's and nothing
///    was superseded; AND
///  * the stored content must actually CHANGE — the `content` column OR its
///    at-rest `encrypted_envelope` differs from what is about to be written
///    (a no-op merge that re-pushes byte-identical content with a newer
///    timestamp emits NOTHING). Under encryption the placeholder `content` is
///    constant, so the freshly-sealed envelope drives the decision — a safe
///    over-approximation (an extra identity-only leaf, never a MISSED
///    supersede — the audit-integrity direction).
///
/// The leaf is IDENTITY-ONLY (never carries the superseded content) with
/// `prior_version` = the pre-merge `version`. Extracted to a named fn so the
/// §5.4(5) cert removal-proof harness can neutralize EXACTLY this #2954 wiring.
///
/// # Errors
///
/// Propagates the revision-leaf chain-read / INSERT error; the caller rolls
/// back its transaction.
pub(super) fn emit_federation_newer_wins_supersede_leaf_if_enabled(
    conn: &Connection,
    pre: Option<&FederationMergePreimage>,
    actual_id: &str,
    mem: &Memory,
    content_to_store: &str,
    envelope_to_store: Option<&[u8]>,
) -> Result<()> {
    let Some(pre) = pre else {
        return Ok(());
    };
    // The inbound row wins the LWW tiebreak — byte-for-byte the same total
    // order the `ON CONFLICT … CASE` arm applies (updated_at, then id).
    if !pre.inbound_wins(mem) {
        return Ok(());
    }
    // The overwrite actually changed durable content (content column or its
    // at-rest ciphertext envelope) — a no-op merge emits nothing.
    let content_changed = content_to_store.as_bytes() != pre.content.as_bytes()
        || envelope_to_store != pre.encrypted_envelope.as_deref();
    if !content_changed {
        return Ok(());
    }
    crate::revisions::emit_revision_leaf_if_enabled(
        conn,
        actual_id,
        crate::revisions::RecordKind::Supersede,
        Some(pre.version),
        &mem.namespace,
        Some(memory_agent_id(mem)).filter(|s| !s.is_empty()),
        &mem.updated_at,
    )
}

/// #1579 B6 / #3690 — the ONE `insert` upsert literal, built ONCE: the
/// conflict target is [`crate::models::TITLE_SLOT_CONFLICT_TARGET`] (the v100
/// partial index — a tombstone holds no slot, so a re-store beside it is a
/// fresh row and never a write into the hidden one) and the DO UPDATE arm
/// carries [`crate::models::title_slot_merge_backstop`] (a hidden occupant
/// makes the merge update NOTHING, atomically, so the funnel's typed
/// non-naming conflict holds even against a quarantine that raced the
/// admission probe). `prepare_cached` keys on this text, so the format runs
/// once per process and the statement is re-parsed once per connection.
/// #8907 — the upsert arm's vector clear: the stored row's content or
/// envelope differs from the incoming one, so the vector describes a
/// document that no longer exists. `IS NOT` is NULL-safe.
pub(super) const UPSERT_EMBEDDING_CLEAR: &str = "embedding = CASE WHEN memories.content IS NOT excluded.content OR memories.encrypted_envelope IS NOT excluded.encrypted_envelope THEN NULL ELSE memories.embedding END,
                embedding_dim = CASE WHEN memories.content IS NOT excluded.content OR memories.encrypted_envelope IS NOT excluded.encrypted_envelope THEN NULL ELSE memories.embedding_dim END,
                embedding_space = CASE WHEN memories.content IS NOT excluded.content OR memories.encrypted_envelope IS NOT excluded.encrypted_envelope THEN NULL ELSE memories.embedding_space END";

pub(super) static INSERT_UPSERT_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    // APPEND-ONLY-SANCTIONED (#1823 G6 / #2948 / #3690) — this static IS the
    // COW-supersede statement `insert_inner` executes; the fn carries the
    // sanction and the revision emission, the text lives here so
    // `prepare_cached` keys on one string. The guard reads both.
    format!(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, access_count, created_at, updated_at, last_accessed_at, expires_at, metadata, reflection_depth, memory_kind, entity_id, persona_version, citations, source_uri, source_span, confidence_source, confidence_signals, confidence_decayed_at, mentioned_entity_id, lifecycle_state, encrypted_envelope, cid, cid_genesis, kind_provenance, valid_from, valid_until, authority_origin, falsifiers, review_due_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36)
             {conflict_target} DO UPDATE SET
                -- v0.9.0 G8 (#1825) — the surviving row KEEPS its own genesis
                -- content-id + pre-image (self-assign, never the excluded
                -- value): an upsert-merge mutates content but the memory's
                -- GENESIS identity is fixed at creation.
                cid = memories.cid,
                cid_genesis = memories.cid_genesis,
                content = excluded.content,
                -- #228 Commit B — content + envelope move together on upsert so
                -- a re-store under encryption replaces both the placeholder and
                -- the ciphertext (and a re-store under encryption-off writes the
                -- plaintext + NULL envelope, clearing any stale ciphertext).
                encrypted_envelope = excluded.encrypted_envelope,
                tags = excluded.tags,
                priority = MAX(memories.priority, excluded.priority),
                confidence = MAX(memories.confidence, excluded.confidence),
                source = excluded.source,
                tier = CASE WHEN excluded.tier = 'long' THEN 'long'
                            WHEN memories.tier = 'long' THEN 'long'
                            WHEN excluded.tier = 'mid' THEN 'mid'
                            ELSE memories.tier END,
                updated_at = excluded.updated_at,
                -- v1.0.0 #2515 (GA Wave-1 data-integrity blocker) — a re-store /
                -- upsert must FLOOR the TTL, never SHORTEN it. The bare
                -- COALESCE(excluded.expires_at, memories.expires_at) adopted the
                -- incoming row's expiry verbatim, so re-storing the same
                -- (title, namespace) with an EARLIER expiry silently rolled a
                -- live row's TTL backwards — a #1596 never-move-expiry-earlier
                -- violation (premature GC reap; under the v70 auto-eviction
                -- posture that ALSO meant permanent link-edge loss — #3161 has
                -- since closed that half, but a premature reap is still a
                -- reap). Mirrors EXACTLY the shipped
                -- #2335 federation extension-FLOOR lattice join (scalar MAX over
                -- the COALESCE'd pair, both operands funnel-canonical per #2332):
                -- the merge converges on the LATER expiry regardless of store
                -- order. Long⇒NULL keeps the #1626 immortality coupling. EXPLICIT
                -- shortening stays ONLY on the memory_update / db::update path.
                expires_at = CASE WHEN excluded.tier = 'long' OR memories.tier = 'long' THEN NULL
                                  ELSE MAX(COALESCE(excluded.expires_at, memories.expires_at),
                                           COALESCE(memories.expires_at, excluded.expires_at)) END,
                -- #1784 — preserve immutable provenance keys (agent_id + the
                -- consolidation derived_from / consolidated_from_agents arrays)
                -- across upsert. json_patch overlays the existing row's
                -- provenance object on top of excluded (existing-wins) and
                -- preserves nested array values that the prior agent_id-only
                -- json_set handled but the array keys would have double-encoded.
                -- v1.0.0 #2941 — reserved set, lockstep-gated across all 13
                -- preserve-sites on `crate::RESERVED_UPSERT_METADATA_KEYS`. Now
                -- covers the agent-registration pubkey PAIR, whose absence let
                -- an idempotent re-register silently unbind an agent's key and
                -- downgrade every later signed write to `claimed`.
                -- #3626 — and an UNSTAMPED existing row (missing / null / empty
                -- agent_id, `owner_stamp::sqlite_unstamped_predicate`) stays
                -- unstamped: the merged object has `agent_id` REMOVED, so the
                -- incoming caller's id never claims a legacy-unowned row
                -- (claiming stays `ai-memory reown`). The patch expression is
                -- spelled twice because SQLite evaluates one CASE arm only.
                metadata = CASE WHEN {unstamped_owner}
                    THEN json_remove(json_patch(
                        excluded.metadata,
                        COALESCE(
                            (SELECT json_group_object(key, value)
                             FROM json_each(memories.metadata)
                             WHERE key IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')),
                            '{{}}'
                        )
                    ), '$.agent_id')
                    ELSE json_patch(
                        excluded.metadata,
                        COALESCE(
                            (SELECT json_group_object(key, value)
                             FROM json_each(memories.metadata)
                             WHERE key IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')),
                            '{{}}'
                        )
                    ) END,
                -- v0.7.0 Task 1/8 — recursion depth takes the max across upsert
                -- so a subsequent reflection at higher depth doesn't lose its
                -- provenance signal when re-stored at the same (title, namespace).
                reflection_depth = MAX(memories.reflection_depth, excluded.reflection_depth),
                -- v0.7.0 L1-1 — kind is sticky: once Reflection, always Reflection.
                -- An upsert of an observation onto an existing reflection row must
                -- not downgrade the kind (reflect is not reversible by re-store).
                -- v0.7.0 QW-2 — Persona is also sticky once set; the engine
                -- writes new versions via fresh rows under a unique
                -- `__persona_<entity>_v<n>` title rather than upsert.
                memory_kind = CASE WHEN memories.memory_kind = 'reflection' THEN 'reflection'
                                   WHEN memories.memory_kind = 'persona' THEN 'persona'
                                   ELSE excluded.memory_kind END,
                -- v0.7.0 QW-2 — entity_id + persona_version stay attached to
                -- the row they were minted with (Persona-kind upserts use
                -- versioned titles so the conflict path is exercised only
                -- on accidental same-title collisions).
                entity_id = COALESCE(memories.entity_id, excluded.entity_id),
                persona_version = COALESCE(memories.persona_version, excluded.persona_version),
                -- v0.7.0 Form 4 — fact-provenance: when the incoming row
                -- carries a non-empty citations array, replace the stored
                -- value (caller re-asserted provenance); otherwise keep
                -- the existing value (silent merge would lose freshly-cited
                -- evidence). source_uri / source_span follow COALESCE
                -- semantics so a new write that omits them does not blank
                -- out existing provenance pointers.
                citations = CASE WHEN excluded.citations = '[]'
                                 THEN memories.citations
                                 ELSE excluded.citations END,
                source_uri = COALESCE(excluded.source_uri, memories.source_uri),
                source_span = COALESCE(excluded.source_span, memories.source_span),
                -- v0.7.0 Form 5 / v1.0.0 #2395 — the confidence field-set is
                -- ATOMIC. `confidence` merges by MAX (above), so the
                -- calibration record that DESCRIBES that number —
                -- `confidence_source`, `confidence_signals`,
                -- `confidence_decayed_at` — must come from the SAME operand
                -- that won the MAX. Pre-#2395 the three provenance columns
                -- used a DIFFERENT selector (explicit-non-default replaces /
                -- COALESCE), so merging a stored (0.9, auto_derived, S1) with
                -- an incoming (0.4, calibrated, S2) durably produced
                -- `confidence = 0.9` labelled `calibrated` carrying S2 — a
                -- value from one operand wearing another operand's label and
                -- evidence. That is a self-inconsistent calibration record on
                -- the durable tier (Form-5 semantics corrupted), and it is
                -- silent: every downstream consumer of the pair reads it as
                -- fact.
                --
                -- The selector below IS the MAX winner, applied as a unit:
                --   * excluded.confidence > memories.confidence -> incoming tuple
                --   * excluded.confidence < memories.confidence -> stored tuple
                --   * EQUAL -> the pre-#2395 tie rule verbatim (an incoming
                --     explicit non-`caller_provided` source replaces; a
                --     default `caller_provided` keeps the stored provenance so
                --     a plain re-store never blanks an auto-derived or
                --     calibrated value) — except that it now carries the WHOLE
                --     tuple rather than one column, which is the fix.
                -- The `=`/`<`/`>` comparisons form a total order on the pair;
                -- exact equality is only the tie BRANCH (if the two REALs are
                -- not bit-identical, one is strictly greater), never a logical
                -- float-equality test.
                confidence_source = CASE WHEN excluded.confidence > memories.confidence THEN excluded.confidence_source
                                         WHEN excluded.confidence < memories.confidence THEN memories.confidence_source
                                         WHEN excluded.confidence_source != 'caller_provided' THEN excluded.confidence_source
                                         ELSE memories.confidence_source END,
                confidence_signals = CASE WHEN excluded.confidence > memories.confidence THEN excluded.confidence_signals
                                          WHEN excluded.confidence < memories.confidence THEN memories.confidence_signals
                                          WHEN excluded.confidence_source != 'caller_provided' THEN excluded.confidence_signals
                                          ELSE memories.confidence_signals END,
                confidence_decayed_at = CASE WHEN excluded.confidence > memories.confidence THEN excluded.confidence_decayed_at
                                             WHEN excluded.confidence < memories.confidence THEN memories.confidence_decayed_at
                                             WHEN excluded.confidence_source != 'caller_provided' THEN excluded.confidence_decayed_at
                                             ELSE memories.confidence_decayed_at END,
                -- v0.7.0 polish PERF-8 (#781) — denormalised mention tag.
                -- COALESCE keeps any pre-existing tag (re-write that
                -- omits the structured entity_id metadata should NOT
                -- blank out the indexed column) while letting a fresh
                -- extraction populate previously-NULL rows.
                mentioned_entity_id = COALESCE(excluded.mentioned_entity_id, memories.mentioned_entity_id),
                -- v0.8.0 Pillar 2 (#1709) — lifecycle_state is preserved across
                -- a plain re-store: the stored value wins so a re-store of an
                -- already-`active`/`done` row does NOT reset it to the incoming
                -- (typically `open`) initial state. Lifecycle ADVANCES go
                -- through the typed `memory_update` transition gate, never a
                -- silent upsert.
                -- v1.0.0 #2894 — EXCEPT a rollback RESTORE onto a
                -- consolidation tombstone, which re-opens the row to the
                -- snapshot's visible lifecycle via the ONE re-open predicate
                -- (`crate::models::restore_reopen_lifecycle_assignment`,
                -- the statement-level twin of
                -- `LifecycleState::restore_reopens_row` shared with the
                -- postgres funnel). A stored visible row takes the ELSE arm
                -- (the #1709 rule, unchanged); a stored tombstone with a
                -- visible snapshot takes the THEN arm (the fix); anything
                -- else keeps the stored state, so a quarantine is never
                -- laundered.
                -- #2894 (amend): the THEN arm is reachable only via the id-targeted restore arms; pinned by plain_merge_store_onto_own_tombstone_never_reopens_2894.
                lifecycle_state = {reopen_lifecycle},
                -- #1632 — upsert-merge IS a mutation (content/tags/priority
                -- can change), so the Gap-1 optimistic-concurrency counter
                -- bumps here exactly like db::update. Pre-#1632 a re-store
                -- rewrote content while version stood still, so a stale
                -- If-Match could overwrite the merge invisibly. The decay
                -- sweep remains the only documented non-bumping mutator
                -- (tests/non_version_bumping_sites_1036.rs).
                version = MIN(memories.version, 9223372036854775806) + 1,
                -- v1.0.0 (#1945) + v1.0.0 #2394 — the epistemic-typing
                -- provenance FOLLOWS THE KIND THAT ACTUALLY WON. `memory_kind`
                -- above is STICKY (a stored `reflection` / `persona` is never
                -- downgraded), but the bare
                -- `COALESCE(excluded.kind_provenance, memories.kind_provenance)`
                -- adopted the incoming provenance unconditionally: a row stored
                -- as `reflection` (kind_provenance = `declared`) that received
                -- an upsert claiming `observation` via `llm` kept kind
                -- `reflection` while relabelling its provenance `llm` — the
                -- stored provenance then described a kind the merge REJECTED.
                -- Downstream consumers (decorrelation, typed-cognition
                -- analytics) read that as fact, so it is durable metadata
                -- corruption, not a cosmetic skew.
                --
                -- The CASE mirrors the `memory_kind` CASE above exactly:
                --   * kind UNCHANGED -> COALESCE (the #1945 rule: an incoming
                --     carrier wins, an omitted one must not blank the marker);
                --   * kind changed and the STORED kind survived (sticky
                --     reflection / persona) -> keep the stored provenance;
                --   * otherwise the INCOMING kind was adopted -> take its
                --     provenance verbatim, NULL included (a provenance
                --     describing the superseded kind would be a lie).
                -- NULL-safe by construction: a NULL `memory_kind` fails both
                -- WHENs and lands on the ELSE, which is the same operand the
                -- `memory_kind` CASE picks.
                kind_provenance = CASE WHEN excluded.memory_kind = memories.memory_kind
                                            THEN COALESCE(excluded.kind_provenance, memories.kind_provenance)
                                       WHEN memories.memory_kind IN ('reflection', 'persona')
                                            THEN memories.kind_provenance
                                       ELSE excluded.kind_provenance END,
                -- v1.0.0 #1834 — claim-bitemporal validity. `valid_from` is
                -- IMMUTABLE once set (a correction is a supersede, not a mutation),
                -- so the stored value always wins on upsert. `valid_until` is the
                -- one caller-updatable bound (closing a claim), so a re-store that
                -- carries a non-NULL upper bound sets it; else the existing value
                -- is kept (COALESCE, matching the Form-4/5 provenance columns).
                valid_from = memories.valid_from,
                valid_until = COALESCE(excluded.valid_until, memories.valid_until),
                -- v1.1.0 (#10838) — sticky taint lattice join on upsert: a
                -- re-store can never launder external_untrusted or peer_agent.
                authority_origin = CASE
                    WHEN memories.authority_origin = 'external_untrusted' OR excluded.authority_origin = 'external_untrusted' THEN 'external_untrusted'
                    WHEN memories.authority_origin = 'peer_agent' OR excluded.authority_origin = 'peer_agent' THEN 'peer_agent'
                    WHEN memories.authority_origin = 'agent_inference' OR excluded.authority_origin = 'agent_inference' THEN 'agent_inference'
                    WHEN memories.authority_origin = 'verified_evidence' OR excluded.authority_origin = 'verified_evidence' THEN 'verified_evidence'
                    ELSE excluded.authority_origin END,
                -- v1.1.0 (#10835) — preserve existing falsifiers when omitted on re-store.
                falsifiers = CASE WHEN excluded.falsifiers = '[]' THEN memories.falsifiers ELSE excluded.falsifiers END,
                -- v1.1.0 (#10817, #9273) — mirror metadata.review_due_at directly (no AFTER trigger).
                review_due_at = excluded.review_due_at,
                -- #8907 — a merge that changed the document (content or its
                -- envelope; the title is the conflict key) drops the OLD
                -- document's vector: absent, never stale. The caller embeds
                -- the new document afterwards or reports it degraded.
                {embedding_clear}
             {merge_backstop}
             RETURNING id",
        embedding_clear = UPSERT_EMBEDDING_CLEAR,
        conflict_target = crate::models::TITLE_SLOT_CONFLICT_TARGET,
        merge_backstop = crate::models::title_slot_merge_backstop("memories"),
        reopen_lifecycle = crate::models::restore_reopen_lifecycle_assignment("memories"),
        unstamped_owner =
            crate::identity::owner_stamp::sqlite_unstamped_predicate(
                crate::identity::owner_stamp::UPSERT_SURVIVING_METADATA_COL,
            ),
    )
});

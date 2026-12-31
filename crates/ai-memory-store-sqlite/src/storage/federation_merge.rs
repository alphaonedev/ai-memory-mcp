// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #3690 — the ONE federation newer-wins literal, built ONCE: its conflict
/// target is [`crate::models::TITLE_SLOT_CONFLICT_TARGET`] (the v100 partial
/// index), so a local consolidation tombstone is not a merge target for an
/// inbound row of a different id — the row lands beside it, visible. What
/// the lane does with a HIDDEN holder, and with an inbound row whose ID is
/// already local under a tombstone, is #3699's by-id newer-wins ruling.
pub(super) static INSERT_IF_NEWER_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2954 / #3690) — this static IS the
        // federation newer-wins statement `insert_if_newer` executes; that fn
        // carries the sanction and the revision emission, the text lives here.
        format!(
        "INSERT INTO memories (id, tier, namespace, title, content, tags, priority, confidence, source, access_count, created_at, updated_at, last_accessed_at, expires_at, metadata, reflection_depth, memory_kind, entity_id, persona_version, citations, source_uri, source_span, confidence_source, confidence_signals, confidence_decayed_at, mentioned_entity_id, version, lifecycle_state, encrypted_envelope, cid, cid_genesis, valid_from, valid_until, kind_provenance, authority_origin, falsifiers, review_due_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37)
             {conflict_target} DO UPDATE SET
                -- v0.9.0 G8 (#1825) — a federation merge NEVER overwrites the
                -- surviving local row's genesis content-id: keep the local
                -- `cid` / `cid_genesis` (self-assign, not excluded) so
                -- `federation_merge_preserves_local_cid` holds.
                cid = memories.cid,
                cid_genesis = memories.cid_genesis,
                content = CASE WHEN {newer}
                               THEN excluded.content ELSE memories.content END,
                -- #10830 (`STD1-P1-3`) — clear stale vector when the winning
                -- inbound row overwrote content or its at-rest envelope.
                embedding = CASE WHEN ({newer})
                                      AND (memories.content IS NOT excluded.content
                                           OR memories.encrypted_envelope IS NOT excluded.encrypted_envelope)
                                 THEN NULL ELSE memories.embedding END,
                embedding_dim = CASE WHEN ({newer})
                                          AND (memories.content IS NOT excluded.content
                                               OR memories.encrypted_envelope IS NOT excluded.encrypted_envelope)
                                     THEN NULL ELSE memories.embedding_dim END,
                embedding_space = CASE WHEN ({newer})
                                            AND (memories.content IS NOT excluded.content
                                                 OR memories.encrypted_envelope IS NOT excluded.encrypted_envelope)
                                       THEN NULL ELSE memories.embedding_space END,
                -- #228 Commit B — the at-rest ciphertext envelope moves with
                -- `content` under the IDENTICAL newer-wins tiebreak so the
                -- placeholder and its ciphertext are never split across the
                -- winner boundary (a winner's placeholder with the loser's
                -- ciphertext would be undecryptable).
                encrypted_envelope = CASE WHEN {newer}
                                          THEN excluded.encrypted_envelope ELSE memories.encrypted_envelope END,
                tags = CASE WHEN {newer}
                            THEN excluded.tags ELSE memories.tags END,
                priority = MAX(memories.priority, excluded.priority),
                confidence = MAX(memories.confidence, excluded.confidence),
                source = CASE WHEN {newer}
                              THEN excluded.source ELSE memories.source END,
                tier = CASE WHEN excluded.tier = 'long' THEN 'long'
                            WHEN memories.tier = 'long' THEN 'long'
                            WHEN excluded.tier = 'mid' THEN 'mid'
                            ELSE memories.tier END,
                updated_at = CASE WHEN {newer_clock} THEN excluded.updated_at ELSE memories.updated_at END,
                access_count = MAX(memories.access_count, excluded.access_count),
                -- v1.0.0 #2335 (FBL-20) — expires_at was the ONLY LWW-class
                -- column with NO newer-wins guard: the bare
                -- COALESCE(excluded.expires_at, memories.expires_at) adopted a
                -- STALE losing peer's expiry verbatim, silently shortening a
                -- live row's TTL (recall fold-extensions raise expires_at
                -- WITHOUT bumping updated_at, so routine bidirectional sync
                -- rolled local extensions back and GC reaped early — under the
                -- v70 auto-eviction posture that ALSO meant permanent link-edge
                -- loss, closed by #3161; the premature reap itself remains).
                -- The merge is now the extension-FLOOR lattice join (scalar
                -- MAX, both operands funnel-canonicalized per #2332 so byte
                -- order is chronological): both replicas converge to the LATER
                -- expiry regardless of push order (MAX is commutative /
                -- idempotent — a true CRDT join, strictly stronger than the
                -- updated_at tiebreak for this column), and the #1596
                -- never-move-expiry-earlier contract holds across federation.
                -- The long⇒NULL arm keeps the #1626 immortality coupling.
                expires_at = CASE WHEN excluded.tier = 'long' OR memories.tier = 'long' THEN NULL
                                  ELSE MAX(COALESCE(excluded.expires_at, memories.expires_at),
                                           COALESCE(memories.expires_at, excluded.expires_at)) END,
                -- #1784 — preserve immutable provenance keys (agent_id + the
                -- consolidation derived_from / consolidated_from_agents arrays)
                -- across a newer-wins merge: json_patch overlays the existing
                -- row's provenance object (existing-wins, array-safe) on top of
                -- the newer-wins base (excluded if newer, else the existing row).
                -- #3626 — an UNSTAMPED local row stays unstamped even when the
                -- inbound row wins (same rule as the create funnel: the merged
                -- object has `agent_id` removed; one CASE arm evaluates).
                metadata = CASE WHEN {unstamped_owner}
                    THEN json_remove(json_patch(
                        CASE WHEN {newer}
                             THEN {newer_metadata}
                             ELSE memories.metadata END,
                        COALESCE(
                            -- #2941 — same reserved set: a newer-wins federation
                            -- merge must not unbind a locally-bound key.
                            (SELECT json_group_object(key, value)
                             FROM json_each(memories.metadata)
                             WHERE key IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')),
                            '{{}}'
                        )
                    ), '$.agent_id')
                    ELSE json_patch(
                        CASE WHEN {newer}
                             THEN {newer_metadata}
                             ELSE memories.metadata END,
                        COALESCE(
                            (SELECT json_group_object(key, value)
                             FROM json_each(memories.metadata)
                             WHERE key IN ('agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at')),
                            '{{}}'
                        )
                    ) END,
                -- v0.7.0 Task 1/8 — recursion depth takes max so the reflection
                -- signal isn't lost on newer-wins federation merges.
                reflection_depth = MAX(memories.reflection_depth, excluded.reflection_depth),
                -- v0.7.0 L1-1 — kind is sticky across federation merges: a
                -- reflection row must not be downgraded to observation by a
                -- newer-wins merge from a peer that doesn't know about the kind.
                -- v0.7.0 QW-2 — Persona is similarly sticky.
                -- #10830 (`STD1-P1-3`) — gate non-sticky kind adoption on `{newer}`
                -- so a stale losing push never overwrites a newer local row's kind.
                memory_kind = CASE WHEN memories.memory_kind = 'reflection' THEN 'reflection'
                                   WHEN memories.memory_kind = 'persona' THEN 'persona'
                                   WHEN {newer} THEN excluded.memory_kind
                                   ELSE memories.memory_kind END,
                -- v0.7.0 QW-2 — entity_id + persona_version are immutable
                -- once set so a federation merge can't drop the persona
                -- discriminator off a `memory_kind = 'persona'` row.
                entity_id = COALESCE(memories.entity_id, excluded.entity_id),
                persona_version = COALESCE(memories.persona_version, excluded.persona_version),
                -- v0.7.0 Form 4 — fact-provenance: replace the stored
                -- citations array only when the incoming row wins the
                -- newer-wins tiebreak; #10830 (`STD1-P1-3`) gate source_uri /
                -- source_span on `{newer}` too so a stale losing push cannot
                -- overwrite a newer local row's provenance (while still
                -- preserving local provenance if the winning inbound lacks it).
                citations = CASE WHEN {newer}
                                 THEN excluded.citations ELSE memories.citations END,
                source_uri = CASE WHEN {newer}
                                  THEN COALESCE(excluded.source_uri, memories.source_uri)
                                  ELSE memories.source_uri END,
                source_span = CASE WHEN {newer}
                                   THEN COALESCE(excluded.source_span, memories.source_span)
                                   ELSE memories.source_span END,
                -- v0.7.0 Form 5 / v1.0.0 #2395 — the confidence field-set is
                -- ATOMIC on the federation lane too. `confidence` merges by
                -- MAX (a commutative lattice join, above) while the three
                -- provenance columns merged on the updated_at/id NEWER-WINS
                -- tiebreak — a DIFFERENT selector, so a peer whose row lost
                -- the MAX but won the timestamp durably relabelled the local
                -- row: `confidence` from one replica, `confidence_source` /
                -- `confidence_signals` / `confidence_decayed_at` from the
                -- other. A self-inconsistent calibration record, converged to
                -- identically on every peer, i.e. permanent.
                --
                -- The tuple now moves with the operand that wins the
                -- LEXICOGRAPHIC order (confidence, updated_at, id) — whose
                -- first component is exactly the MAX above, so the surviving
                -- number and its calibration record always describe the same
                -- write. The order is total and deterministic on both sides of
                -- a bidirectional sync, so the merge stays commutative /
                -- idempotent (a true CRDT join): both replicas converge on the
                -- SAME tuple regardless of push order. Exact `=` on the REAL
                -- is only the tie BRANCH of that total order, never a logical
                -- float-equality test.
                confidence_source = CASE WHEN excluded.confidence > memories.confidence
                                              OR (excluded.confidence = memories.confidence
                                                  AND ({newer}))
                                         THEN excluded.confidence_source ELSE memories.confidence_source END,
                confidence_signals = CASE WHEN excluded.confidence > memories.confidence
                                               OR (excluded.confidence = memories.confidence
                                                   AND ({newer}))
                                          THEN excluded.confidence_signals ELSE memories.confidence_signals END,
                confidence_decayed_at = CASE WHEN excluded.confidence > memories.confidence
                                                  OR (excluded.confidence = memories.confidence
                                                      AND ({newer}))
                                             THEN excluded.confidence_decayed_at ELSE memories.confidence_decayed_at END,
                -- v0.7.0 polish PERF-8 (#781) — newer-wins on the mention
                -- tag (the winning row's content is the one a future matcher
                -- query expects to find); otherwise preserve the local tag
                -- so a stale peer that lacks the structured entity_id
                -- metadata cannot blank out a value the index serves.
                mentioned_entity_id = CASE WHEN {newer}
                                           THEN COALESCE(excluded.mentioned_entity_id, memories.mentioned_entity_id)
                                           ELSE memories.mentioned_entity_id END,
                -- #1631 (decide-once, #1029 contract) — `version` IS
                -- replicated state on the federation merge path: merge via
                -- MAX(local, remote) so an out-of-order peer push can't
                -- roll the Gap-1 optimistic-concurrency counter backwards.
                -- Matches the pg `apply_remote_memory` GREATEST arm.
                version = MAX(memories.version, excluded.version),
                -- v0.8.0 Pillar 2 (#1709) + Boids R2.1 (#3750) + #10646 (G-16):
                -- `crdt_merge::lifecycle_local_taint_wins_case` (shared SQL twin):
                -- local contaminated/quarantined is never replaced; remote
                -- contaminated is never adopted; non-overlay visible states
                -- enforce `can_federation_transition_to` (holding local on
                -- backward/terminal regressions); tombstoned keeps newer-wins.
                lifecycle_state = {lifecycle_case},
                -- v1.0.0 #2333 (FBL-03) + v1.0.0 #2394 — the v79 denormalized
                -- kind_provenance FOLLOWS THE KIND THAT ACTUALLY WON on the
                -- federation lane too. `memory_kind` above is sticky (a local
                -- `reflection` / `persona` is never downgraded by a peer that
                -- does not know the kind), but the bare COALESCE adopted the
                -- peer's provenance unconditionally — so a stale peer pushing
                -- `observation`/`llm` relabelled a surviving local `reflection`
                -- as `llm`-provenanced. The CASE mirrors the `memory_kind`
                -- CASE exactly (kind unchanged -> COALESCE per FBL-03; stored
                -- sticky kind survived -> keep the local provenance; incoming
                -- kind adopted -> take its provenance verbatim), and is
                -- NULL-safe by construction.
                kind_provenance = CASE WHEN NOT ({newer}) THEN memories.kind_provenance
                                       WHEN excluded.memory_kind = memories.memory_kind
                                            THEN COALESCE(excluded.kind_provenance, memories.kind_provenance)
                                       WHEN memories.memory_kind IN ('reflection', 'persona')
                                            THEN memories.kind_provenance
                                       ELSE excluded.kind_provenance END,
                -- v1.0.0 #1834 — claim-bitemporal validity under federation LWW.
                -- `valid_from` is immutable (local genesis wins, like `cid`);
                -- `valid_until` follows the newer-wins tiebreak so a peer that
                -- CLOSED a claim (set the upper bound) replicates that close.
                valid_from = memories.valid_from,
                valid_until = CASE WHEN {newer}
                                   THEN excluded.valid_until ELSE memories.valid_until END,
                authority_origin = CASE
                    WHEN memories.authority_origin = 'external_untrusted' OR excluded.authority_origin = 'external_untrusted' THEN 'external_untrusted'
                    WHEN memories.authority_origin = 'peer_agent' OR excluded.authority_origin = 'peer_agent' THEN 'peer_agent'
                    WHEN memories.authority_origin = 'agent_inference' OR excluded.authority_origin = 'agent_inference' THEN 'agent_inference'
                    WHEN memories.authority_origin = 'verified_evidence' OR excluded.authority_origin = 'verified_evidence' THEN 'verified_evidence'
                    ELSE excluded.authority_origin END,
                falsifiers = CASE WHEN {newer}
                                  THEN excluded.falsifiers ELSE memories.falsifiers END,
                review_due_at = CASE WHEN {newer}
                                     THEN excluded.review_due_at ELSE memories.review_due_at END
             RETURNING id",
        conflict_target = crate::models::TITLE_SLOT_CONFLICT_TARGET,
        lifecycle_case = crate::models::crdt_merge::lifecycle_local_taint_wins_case(
            "excluded",
            "memories",
            &crate::models::write_clock::sqlite_updated_at_newer("excluded", "memories", true),
        ),
        newer = crate::models::write_clock::sqlite_updated_at_newer("excluded", "memories", true),
        newer_clock = crate::models::write_clock::sqlite_updated_at_newer("excluded", "memories", false),
        newer_metadata = crate::models::crdt_merge::sqlite_title_slot_newer_metadata(),
        unstamped_owner =
            crate::identity::owner_stamp::sqlite_unstamped_predicate(
                crate::identity::owner_stamp::UPSERT_SURVIVING_METADATA_COL,
            ),
    )
    },
);

/// Insert with timestamp-aware conflict resolution for sync.
/// Only overwrites if the incoming memory is newer (by `updated_at`,
/// tiebroken by memory.id for a total order across peers —
/// ultrareview #344, #345).
///
/// Rationale: ISO 8601 / RFC 3339 strings compare lexicographically
/// as long as all timestamps carry consistent precision + Z suffix.
/// Equal timestamps (common when two nodes edit in the same ms, or
/// when NTP aligns clocks) previously produced non-deterministic
/// winners per peer, causing permanent mesh divergence. Adding the
/// memory.id tiebreaker yields a total order every peer agrees on.
pub fn insert_if_newer_outcome(conn: &Connection, mem: &Memory) -> Result<InboundMergeOutcome> {
    // #1955 R45 — record-stop fence on the federation-receive funnel.
    // DISPOSITION: inbound federated writes ARE stopped — a relayed write
    // is still a record-plane mutation, so record-stop pauses convergence
    // on THIS substrate (the issue's "atomic write-fence"). The bytes are
    // not lost; the peer retries / re-pushes after resume.
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // #10403 — store every write clock in the ONE canonical form the
    // postgres twin stores (`models::write_clock`); an unparseable clock is
    // refused here with its exact reason, before any SQL, never stored.
    let clocked = crate::models::write_clock::canonical_memory_clocks(mem)?;
    let mem = clocked.as_ref().unwrap_or(mem);
    // v0.7.0 L1-6 Deliverable E — substrate governance pre-write
    // gate. Federation `sync_push` / catchup-loop peer pushes flow
    // through this entry point; treating them identically to direct
    // writes is the load-bearing property — an agent that bypasses
    // a local rule by routing through a peer would otherwise slip
    // past the gate. The hook fires on every newer-wins merge attempt.
    consult_governance_pre_write(mem)?;
    // #2059/#2102 — TRACT covenant clause 1 on the federation-RECEIVE
    // funnel. Advisory-only (never refuses): a refused inbound write would
    // diverge replicas, so the miss is WARNed + forensically recorded but
    // the merge always proceeds (mirrors the secret-screen refuse→redact
    // degrade on this same funnel).
    consult_why_trace_gate_inbound(mem);

    // v0.8.1 W2.3 (#1821 / gap G30) — the resurrection guard runs INSIDE
    // the write transaction below (#4029, #8744, #9147), not here: see `sealed_merge`.

    // v0.8.1 W1 (#1821 / gap G29) + #1844 — credential REDACT on the
    // federation RECEIVE funnel. A relayed secret is masked; #8855 round 2
    // (e) refuses only a row whose redacted copy still screens as a hit (no
    // row is stored from it, on either backend). #1844: mask from `content`
    // to title / tags / metadata string-leaf values. #3299: receive uses
    // `redact_memory_for_receive` so attestation STRING leaves survive but
    // hostile `*_b64` OBJECT subtrees are screened.
    // No-op unless screening was seeded non-`off`.
    let redacted_mem;
    let mem = if let Some(redacted) = crate::secret_screen::redact_memory_for_receive_checked(mem)?
    {
        redacted_mem = redacted;
        &redacted_mem
    } else {
        mem
    };

    // Federation writes have no identity-binding authority (#8341): strip, then
    // write the ledger's projection, read under the write txn taken here.
    let owns_tx = conn.is_autocommit();
    let write_txn = if owns_tx {
        Some(connection::WriteTxn::begin(conn)?)
    } else {
        None
    };
    let projected = agent_projection::sanitized_projected(conn, mem)?;
    let mem = projected.as_ref().unwrap_or(mem);

    let tags_json = serde_json::to_string(&mem.tags)?;
    let metadata_json = serde_json::to_string(&mem.metadata)?;
    // v0.7.0 Form 4 — encode citations + source_span for the schema
    // v38 TEXT columns on the federation merge path. The newer-wins
    // CASE clauses below pick `excluded.citations` only when the
    // incoming row is the winner; otherwise the existing row's
    // citations are preserved.
    let citations_json = serde_json::to_string(&mem.citations)?;
    let source_span_json = match mem.source_span {
        Some(span) => Some(serde_json::to_string(&span)?),
        None => None,
    };
    // v0.7.0 Form 5 — encode confidence-provenance fields for the
    // schema v39 TEXT columns on the federation merge path. The
    // newer-wins CASE clauses pick `excluded.confidence_source` only
    // when the incoming row wins the tiebreak; otherwise the local
    // row's confidence provenance is preserved.
    let confidence_signals_json = match &mem.confidence_signals {
        Some(s) => Some(serde_json::to_string(s)?),
        None => None,
    };
    // v0.7.0 polish PERF-8 (#781) — denormalised mention tag for the
    // federation `insert_if_newer` merge path. The newer-wins CASE
    // clause picks the winner's mentioned_entity_id when the incoming
    // row wins the tiebreak; otherwise the local row's tag is preserved
    // so a stale peer cannot blank out a value the matcher's index
    // depends on.
    let mentioned_entity_id = extract_mentioned_entity_id(mem);
    // #228 Commit B — at-rest content encryption on the federation
    // newer-wins merge path. Seal the (already-plaintext) inbound content
    // to the local per-agent key when enabled; the `content` column
    // carries the placeholder and the ciphertext lands in
    // `encrypted_envelope`. None (default) stores the plaintext verbatim
    // with a NULL envelope. NOTE: federation merge re-seals the inbound
    // plaintext under the LOCAL recipient key — the encrypted_envelope
    // moves together with content under the SAME newer-wins CASE so a
    // timestamp winner never desynchronizes placeholder vs ciphertext.
    //
    // v1.0.0 #2383 (N1) — federation twin of the `insert_inner` fix: the
    // newer-wins arm takes the INCOMING envelope but the metadata overlay
    // keeps the LOCAL row's `agent_id` (#1784), so sealing to the inbound
    // peer's agent left a row nothing could decrypt. Seal to the identity the
    // surviving row RETAINS instead. A losing inbound row keeps the local
    // envelope, which is already consistent — nothing to reconcile there.
    // v1.0.0 #2383 (N1) seal/upsert/reconcile atomicity, #2954 append-only
    // COW-SUPERSEDE probe/upsert/leaf atomicity, #4206 pre-merge archive
    // snapshot, #4216 pre-image/upsert/version-bump, #4029 G30 forget-tombstone
    // guard, AND #9147/#9149/#9150 receiver merge barrier share ONE
    // `BEGIN IMMEDIATE` (taken above whenever this call owns the connection;
    // the federation receive loop wraps batches in its own tx, whose lock
    // already covers all of them).
    let sealed_merge = (|| -> Result<InboundMergeOutcome> {
        crate::storage::admission_hook::checkpoint(&mem.id);
        // #9147 / #9149 / #9150 — receiver merge barrier, read under the write
        // lock: a tombstoned id, an archived id with no live row, or a held
        // (quarantined / contaminated) row on the id or the title slot is
        // never overwritten or re-inserted by an inbound row.
        if let Some(barrier) =
            receiver_merge_barrier(conn, &mem.id, Some((&mem.title, &mem.namespace)))?
        {
            if barrier == ReceiverMergeBarrier::Tombstoned {
                log_forget_tombstone_drop(&mem.id);
            }
            return Ok(InboundMergeOutcome::dropped(mem.id.clone(), barrier));
        }
        // #2954 / #4206 — pre-image of the `(title, namespace)` row this upsert
        // may overwrite (`None` when no live row holds the slot). Read under the
        // `BEGIN IMMEDIATE` write lock above so it cannot race the upsert whose
        // newer-wins verdict it mirrors.
        let merge_preimage = probe_federation_merge_preimage(conn, &mem.title, &mem.namespace)?;
        // #4206 — keep the text this upsert is about to overwrite recoverable:
        // snapshot the pre-merge row into `archived_memories`
        // (`federation_merge`) BEFORE the in-place rewrite, exactly as the
        // same-id lane does (#1773 `overwrite_full_row_by_id`). Only when the
        // inbound row wins AND its plaintext differs (a replay must not replace
        // the last recoverable preimage).
        snapshot_title_slot_preimage_if_overwritten(conn, merge_preimage.as_ref(), mem)?;
        // #4216 / #4218 — the slot row's user data + version before the upsert,
        // and the inbound version bounded against it.
        let slot_pre = merge_version_4216::read_slot_preimage(conn, &mem.title, &mem.namespace)?;
        let bounded_version = crate::models::replicated_version::bounded_inbound_version(
            mem.version,
            slot_pre.as_ref().map(|p| p.version),
        );
        let seal = seal_content_for_upsert(conn, mem)?;
        let content_to_store = seal.content_to_store.as_str();
        let encrypted_envelope: Option<&[u8]> = seal.envelope_bytes();
        // v0.9.0 G8 (#1825) — stamp the content-id from the inbound PLAINTEXT
        // genesis identity. Because the cid is a deterministic,
        // MODE-INDEPENDENT function of the genesis fields, recomputing it
        // locally on a fresh federation insert yields the SAME `b3:` address
        // the origin node minted (receive-time equivalence,
        // `cross_node_same_genesis_same_cid`). On a `(title, namespace)`
        // conflict the local row KEEPS its own genesis (DO UPDATE SET below).
        let cid_stamp = crate::identity::cid::stamp_memory_cid(mem);
        // #1579 B6 — federation catch-up replays this newer-wins upsert
        // once per pulled row; `prepare_cached` amortises the parse of the
        // largest SQL statement in the file across the whole batch.
        // #3690 — the conflict target is the v100 PARTIAL index
        // (`TITLE_SLOT_CONFLICT_TARGET`): a local tombstone holds no slot, so
        // an inbound row of a different id lands beside it instead of being
        // merged into a row nothing can see. The federation-lane admission of
        // a HIDDEN holder and the same-id-under-a-tombstone case are #3699's
        // (the by-id newer-wins vote), not this arm's.
        let mut newer_wins_stmt = conn.prepare_cached(&INSERT_IF_NEWER_SQL)?;
        let falsifiers_json = serde_json::to_string(&mem.falsifiers)?;
        let actual_id: String = returning_drain_10607::query_returning_id_drained(
            &mut newer_wins_stmt,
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
                // v1.0.0 #2332 (FBL-02) — canonical fixed-UTC expiry rendering at
                // the federation-receive funnel too (the v86 valid_* precedent
                // below): a peer's offset rendering must never mis-order against
                // the local GC / recall / floor predicates.
                crate::validate::canonical_valid_time_opt(mem.effective_expires_at().as_deref()),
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
                bounded_version,
                mem.lifecycle_state.as_str(),
                encrypted_envelope,
                cid_stamp.cid,
                cid_stamp.genesis,
                // v1.0.0 #1834 (pre-ship 3x7) — canonical fixed-UTC rendering at
                // the federation-receive funnel too, so a peer's `Z` / offset
                // rendering can never mis-order against a local `+00:00` row.
                crate::validate::canonical_valid_time_opt(mem.valid_from.as_deref()),
                crate::validate::canonical_valid_time_opt(mem.valid_until.as_deref()),
                // v1.0.0 #2333 (FBL-03) — denormalize the v79 kind_provenance
                // from the metadata carrier on the federation funnel (?34).
                extract_kind_provenance(mem),
                mem.authority_origin.as_str(),
                falsifiers_json,
                extract_review_due_at(&mem.metadata),
            ],
        )?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        // #2383 (N1) — invariant backstop; a no-op when the inbound row lost
        // the newer-wins tiebreak (our envelope is not the one on the row).
        reconcile_envelope_owner(conn, &actual_id, &mem.content, &seal)?;
        merge_version_4216::bump_if_user_data_changed(conn, slot_pre.as_ref(), &actual_id)?;
        // APPEND-ONLY-SANCTIONED (#1823 G6 / #2954) — COW SUPERSEDE: the
        // federation newer-wins upsert above rewrote an existing `(title,
        // namespace)` row's durable `content` in place ONLY when the inbound
        // row won the LWW tiebreak. Append ONE identity-only SUPERSEDE leaf in
        // this same tx, gated on that same won-and-changed predicate (evaluated
        // against the write-lock-held pre-image so it cannot diverge from the
        // live `CASE`). Mirrors the create-funnel #2948 wiring; the leaf is
        // identity-only — the superseded pre-merge text is recoverable from the
        // #4206 `federation_merge` archive snapshot taken above, never the leaf.
        // #3699 (5-agent vote 4d3ea1c5) — a CROSS-ID title merge (the inbound
        // id was folded into a local row of a different id, and will never
        // exist here) is counted and WARNed, never silent inside a 200: on a
        // consolidating fleet it is the signature of a memory delivered before
        // the tombstone that freed its title (see `federation::causal_apply_order`).
        if actual_id != mem.id {
            crate::metrics::inc_fed_cross_id_title_merge();
            tracing::warn!(
                target: crate::models::layer_consts::CROSS_ID_TITLE_MERGE_TARGET,
                inbound_id = %mem.id,
                local_id = %actual_id,
                namespace = %mem.namespace,
                "federation newer-wins merge folded an inbound memory into a local row of a \
                 different id under the same (title, namespace); the inbound id is not \
                 created on this node (#3699)"
            );
        }
        emit_federation_newer_wins_supersede_leaf_if_enabled(
            conn,
            merge_preimage.as_ref(),
            &actual_id,
            mem,
            content_to_store,
            encrypted_envelope,
        )?;
        Ok(InboundMergeOutcome::Applied(actual_id))
    })();
    if let Some(write_txn) = write_txn {
        match &sealed_merge {
            Ok(_) => write_txn.commit()?,
            // #3163 — the guard would roll back on drop anyway; saying it
            // explicitly keeps the intent readable at the call site.
            Err(_) => write_txn.rollback(),
        }
    }
    sealed_merge
}

/// #2447 (CWE-284) — resolve a live row's `namespace` by id, and NOTHING else.
///
/// The federation receive-side namespace-scope gates need one string per id to
/// render a refusal. Reading it through [`get`] would be wrong on two counts:
/// it re-runs the FULL `row_to_memory` decode (JSON `tags`/`metadata`/
/// `citations`/`confidence_signals` + the at-rest AES envelope) once per pushed
/// memory under the held global connection mutex — a duplicate of the read
/// [`merge_inbound`] is about to do anyway — and, worse, `row_to_memory` runs
/// under [`DecryptFailurePolicy::FailClosed`], so a row sealed to a DIFFERENT
/// agent's key returns `Err`. A gate built on that would refuse (or, if a
/// caller sloppily `.ok().flatten()`s it, ADMIT) exactly the most-protected
/// rows. This scalar read touches no encrypted column and cannot fail that way.
///
/// `Ok(None)` means provably no live row with that id.
///
/// # Errors
///
/// Bubbles up rusqlite errors from the lookup. Callers on a security gate MUST
/// fail closed on `Err` — it is not "no row".
pub fn namespace_by_id(conn: &Connection, id: &str) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    let mut stmt = conn.prepare_cached(SQL_SELECT_NAMESPACE_BY_ID)?;
    Ok(stmt
        .query_row([id], |row| row.get::<_, String>(0))
        .optional()?)
}

/// #2447 (CWE-284) — the `archived_memories` twin of [`namespace_by_id`], for
/// the federation `restores[]` scope gate (the row a restore resurrects lives
/// in the archive table, not in `memories`). Same scalar-read rationale, same
/// fail-closed contract on `Err`.
///
/// # Errors
///
/// Bubbles up rusqlite errors from the lookup.
pub fn archived_namespace_by_id(conn: &Connection, id: &str) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    let mut stmt = conn.prepare_cached(SQL_SELECT_ARCHIVED_NAMESPACE_BY_ID)?;
    Ok(stmt
        .query_row([id], |row| row.get::<_, String>(0))
        .optional()?)
}

/// v0.8.0 Pillar-3 (#1709 / #224) — federation conflict-path entry that
/// makes the CRDT-lite per-field [`crate::models::merge_memory`] reconciler
/// **load-bearing**. This is the federation reconciliation site's writer:
/// it field-merges a divergent same-`id` inbound row instead of the coarse
/// scalar last-write-wins clobber the `(title, namespace)` upsert in
/// [`insert_if_newer`] applies.
///
/// Atomic read-merge-write (mirrors the `consolidate` / `size_gc`
/// `BEGIN IMMEDIATE` … `COMMIT` / `ROLLBACK` idiom): the write lock is
/// taken up front so a concurrent peer push can't slip a write between the
/// read and the merge, and a failure rolls the whole merge back.
///
/// 1. Look up the existing row BY `inbound.id` ([`get_any`] — ANY lifecycle).
/// 2. **Existing row found** → `merged = merge_memory(&existing, inbound)`
///    (the SAME pure #224 reconciler the postgres adapter calls in Rust,
///    so there is no per-backend merge drift) and persist the FULL merged
///    row by id via [`overwrite_full_row_by_id`] — every one of the 27
///    columns is written verbatim (no MAX / CASE / COALESCE re-application,
///    because `merge_memory` has already resolved every field). Returns the
///    existing id.
/// 3. **No row by that id** → fall through to [`insert_if_newer`], which
///    keeps the OLD behaviour for a brand-new row (fresh INSERT) and for a
///    `(title, namespace)` dedup collision (the existing newer-wins LWW
///    upsert). Returns its result.
///
/// This is purely additive: fresh memories + `(title, namespace)` dedup
/// keep the historical semantics; ONLY a same-`id`-but-divergent inbound
/// now field-merges (tags union, priority/confidence/access_count/version
/// max, metadata deep-merge, `agent_id`/governance immutable-to-local)
/// instead of clobbering. The #224 invariants (`agent_id` immutable,
/// governance owner-only, metadata deep-merge) are preserved automatically
/// by `merge_memory`.
///
/// # Errors
///
/// Bubbles up rusqlite / serde errors from the read, the merge-write, or
/// the `insert_if_newer` fall-through. On any error inside the merge
/// transaction the partial write is rolled back.
///
/// **UNCHECKED (#4023).** This wrapper does NOT re-authorize the pushing
/// peer's namespace scope against the row it locks (it forwards a `None`
/// authorizer). Tests and the sqlite adapter delegation only; every
/// production federation caller must use [`merge_inbound_authorized`], and
/// `tests/merge_inbound_unchecked_ceiling_4023.rs` pins that mechanically.
pub fn merge_inbound(
    conn: &Connection,
    inbound: &Memory,
    receiver_verified: bool,
) -> Result<String> {
    // UNCHECKED: no peer-scope re-check (#4023). Tests and the sqlite adapter
    // delegation only — pinned by `tests/merge_inbound_unchecked_ceiling_4023.rs`.
    merge_inbound_authorized(conn, inbound, receiver_verified, None)
        .map(InboundMergeOutcome::into_id)
}

/// v0.8.0 Pillar-3 (#1709 / #224) — persist a fully-merged [`Memory`] by
/// `id`, writing EVERY column verbatim. This is the full-row writer for
/// [`merge_inbound`]: the row it receives has already had every field
/// resolved by [`crate::models::merge_memory`], so this helper applies NO
/// merge logic of its own — it is a faithful column-for-column overwrite.
///
/// Deliberately NOT [`update`] (which is a partial-patch interface that
/// imposes optimistic-concurrency / governance gates that would reject a
/// federation write) and NOT [`insert`] (which upserts on
/// `(title, namespace)`, not `id`). The UPDATE is keyed on `id`, so it
/// also rewrites `title` / `namespace` when the merge picked the remote's
/// (a LWW visibility edit) without tripping the `(title, namespace)`
/// dedup path. Writes all 29 logical columns (incl. the #1834 / #2207
/// `valid_from` / `valid_until` VALID-time interval so a peer's claim-close
/// replicates by id) + the denormalised `mentioned_entity_id` (re-derived
/// from the merged row, same as the `insert` / `insert_if_newer`
/// chokepoints).
///
/// Because this writer bypasses those chokepoints, the secret screen +
/// pre-write governance hook + inbound why_trace gate run in its ONLY
/// caller, [`merge_inbound`], before the merge (#2123 — postgres
/// `merge_inbound` parity). Do NOT add further callers without routing
/// them through the same gates.
///
/// # Errors
///
/// Bubbles up serde encode errors for the JSON-shaped columns and any
/// rusqlite error from the UPDATE.
pub(super) fn overwrite_full_row_by_id(
    conn: &Connection,
    mem: &Memory,
    content_changed: bool,
) -> Result<()> {
    // #10403 — store every write clock in the ONE canonical form the
    // postgres twin stores (`models::write_clock`); an unparseable clock is
    // refused here with its exact reason, before any SQL, never stored.
    let clocked = crate::models::write_clock::canonical_memory_clocks(mem)?;
    let mem = clocked.as_ref().unwrap_or(mem);
    // #1773 (MEDIUM) + #10830 (`STD1-P1-1`) — snapshot the pre-merge row ONLY
    // when the merge actually replaced `content`, so no-op replays and losing
    // pushes never overwrite recoverable pre-merge history in `archived_memories`.
    if content_changed {
        archive_memory_insert_only(conn, &mem.id, field_names::ARCHIVE_REASON_FEDERATION_MERGE)?;
    }
    // #8341 - federation carries no binding authority: strip, then project.
    let projected = agent_projection::sanitized_projected(conn, mem)?;
    let mem = projected.as_ref().unwrap_or(mem);

    let tags_json = serde_json::to_string(&mem.tags)?;
    let metadata_json = serde_json::to_string(&mem.metadata)?;
    let citations_json = serde_json::to_string(&mem.citations)?;
    let source_span_json = match mem.source_span {
        Some(span) => Some(serde_json::to_string(&span)?),
        None => None,
    };
    let confidence_signals_json = match &mem.confidence_signals {
        Some(s) => Some(serde_json::to_string(s)?),
        None => None,
    };
    // Re-derive the denormalised mention tag from the merged row, mirroring
    // the `insert` / `insert_if_newer` write chokepoints so the indexed
    // column stays consistent with the row's own metadata/title.
    let mentioned_entity_id = extract_mentioned_entity_id(mem);
    // #1773 (HIGH, encryption-on) — seal the merged content + set
    // `encrypted_envelope` as a MATCHED PAIR (mirrors
    // `update_with_expected_version` ~1851). The prior UPDATE wrote plaintext
    // into `content` but omitted `encrypted_envelope`, so under at-rest
    // encryption the row kept its STALE non-NULL envelope: the next read
    // decrypted the OLD content and silently discarded the merged value. With
    // encryption off, `seal_content` returns None → we store the plaintext
    // verbatim and clear the envelope to NULL (byte-identical to the
    // pre-wiring path). agent_id is the merged row's NHI marker — the same key
    // `insert`/`update_with_expected_version` use for this row.
    let merge_agent_id = mem
        .metadata
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let merge_sealed = seal_content_guarded_bound(conn, &mem.content, merge_agent_id, &mem.id)?;
    let merge_content_to_store = merge_sealed
        .as_ref()
        .map_or(mem.content.as_str(), |(_, ph)| ph.as_str());
    let merge_encrypted_envelope: Option<&[u8]> =
        merge_sealed.as_ref().map(|(env, _)| env.as_slice());
    let falsifiers_json = serde_json::to_string(&mem.falsifiers)?;
    conn.execute(
        "UPDATE memories SET
            tier = ?1,
            namespace = ?2,
            title = ?3,
            content = ?4,
            tags = ?5,
            priority = ?6,
            confidence = ?7,
            source = ?8,
            access_count = ?9,
            created_at = ?10,
            updated_at = ?11,
            last_accessed_at = ?12,
            expires_at = ?13,
            metadata = ?14,
            reflection_depth = ?15,
            memory_kind = ?16,
            entity_id = ?17,
            persona_version = ?18,
            citations = ?19,
            source_uri = ?20,
            source_span = ?21,
            confidence_source = ?22,
            confidence_signals = ?23,
            confidence_decayed_at = ?24,
            mentioned_entity_id = ?25,
            version = ?26,
            lifecycle_state = ?27,
            encrypted_envelope = ?28,
            valid_from = ?29,
            valid_until = ?30,
            kind_provenance = ?31,
            authority_origin = ?32,
            falsifiers = ?33,
            review_due_at = ?34,
            -- #8907 — the merge changed the document: the old vector goes.
            embedding = CASE WHEN title IS NOT ?3 OR content IS NOT ?4 OR encrypted_envelope IS NOT ?28 THEN NULL ELSE embedding END,
            embedding_dim = CASE WHEN title IS NOT ?3 OR content IS NOT ?4 OR encrypted_envelope IS NOT ?28 THEN NULL ELSE embedding_dim END,
            embedding_space = CASE WHEN title IS NOT ?3 OR content IS NOT ?4 OR encrypted_envelope IS NOT ?28 THEN NULL ELSE embedding_space END
         WHERE id = ?35",
        params![
            mem.tier.as_str(),
            mem.namespace,
            mem.title,
            merge_content_to_store,
            tags_json,
            mem.priority,
            mem.confidence,
            mem.source,
            mem.access_count,
            mem.created_at,
            mem.updated_at,
            mem.last_accessed_at,
            // v1.0.0 #2332 (FBL-02) — canonical fixed-UTC expiry rendering on
            // the federation merge-writer path (v86 valid_* precedent).
            crate::validate::canonical_valid_time_opt(mem.effective_expires_at().as_deref()),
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
            mem.version,
            mem.lifecycle_state.as_str(),
            merge_encrypted_envelope,
            // #2207 — the #1834 claim-bitemporal VALID-time interval. The
            // same-`id` federation merge lane MUST persist the merged
            // `valid_until` (newer-wins in `merge_memory`, so a peer that
            // CLOSED a claim replicates the close by id and replicas
            // converge). `valid_from` is local-immutable in `merge_memory`
            // (matches the `(title, namespace)` upsert arms' genesis-wins
            // rule). Canonicalized at this funnel (pre-ship 3x7, #1834) so
            // the merged interval lands in the fixed UTC rendering the TEXT
            // predicates compare correctly.
            crate::validate::canonical_valid_time_opt(mem.valid_from.as_deref()),
            crate::validate::canonical_valid_time_opt(mem.valid_until.as_deref()),
            // #10830 (`STD1-P1-4`) — persist denormalized `kind_provenance`
            // on the same-id federation merge path (parity with `insert_if_newer`).
            extract_kind_provenance(mem),
            mem.authority_origin.as_str(),
            falsifiers_json,
            extract_review_due_at(&mem.metadata),
            mem.id,
        ],
    )?;
    // APPEND-ONLY-SANCTIONED (#1823 G6) + #10830 (`STD1-P1-1`) — COW SUPERSEDE:
    // emit ONLY when content actually changed so replays/losing pushes do not
    // pollute the revision chain.
    if content_changed {
        crate::revisions::emit_revision_leaf_if_enabled(
            conn,
            &mem.id,
            crate::revisions::RecordKind::Supersede,
            None,
            &mem.namespace,
            Some(merge_agent_id).filter(|s| !s.is_empty()),
            &mem.updated_at,
        )?;
    }
    Ok(())
}

// --- Embedding support ---

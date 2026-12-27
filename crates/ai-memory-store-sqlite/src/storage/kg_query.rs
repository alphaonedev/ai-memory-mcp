// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Outcome of [`invalidate_link`] (Pillar 2 / Stream C —
/// `memory_kg_invalidate`). `valid_until` is the timestamp now stored on
/// the link; `previous_valid_until` is the prior value, or `None` if
/// this was the first invalidation. Callers can use the prior value to
/// distinguish a fresh supersession from an idempotent retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidateResult {
    pub valid_until: String,
    pub previous_valid_until: Option<String>,
}

/// Mark a KG link as superseded by setting its `valid_until` column
/// (Pillar 2 / Stream C — `memory_kg_invalidate`). Returns `Ok(None)`
/// when the `(source_id, target_id, relation)` triple does not match an
/// existing link. The supplied `valid_until` defaults to the current
/// wall-clock time in RFC3339 form when omitted; callers needing
/// historical or future supersession can pass an explicit value.
///
/// Idempotent: calling repeatedly overwrites the prior `valid_until`
/// (the prior value is returned in `previous_valid_until` so callers
/// can detect the overwrite). The schema does not yet carry an audit
/// column for the supersession reason; that arrives with v0.7
/// attestation. Until then, callers should record the rationale in
/// their own logs or a paired memory.
///
/// # v0.7.0 #628 H5 — signed-row preservation
///
/// `valid_until` is one of the seven fields the H2 outbound signer
/// commits to (see [`crate::identity::sign::SignableLink`]). Mutating
/// it on a previously self-signed link silently flips every future
/// `memory_verify` to `signature_verified=false / attest_level=unsigned`
/// — legitimate supersession would be indistinguishable from
/// tampering on the wire. To preserve the audit chain we:
///
/// 1. NULL the `signature` column (and reset `attest_level` to
///    `"unsigned"`) so a future verify reports an honest "no
///    signature on this row" rather than a misleading "signature
///    mismatch".
/// 2. Append a `memory_link.invalidated` row to `signed_events` whose
///    `payload_hash` binds to the post-supersession canonical CBOR —
///    the auditor can replay both the original `memory_link.created`
///    row AND the matching `memory_link.invalidated` row to prove the
///    supersession was an intentional act by the same agent.
///
/// The audit append is NOT best-effort (an earlier revision of this
/// paragraph said it was — P2 / #628 agent-3 changed the code and left
/// the claim behind; corrected under #3178). A failed `signed_events`
/// write ROLLS THE WHOLE TRANSACTION BACK, including the signature
/// clearing, because a supersession that cleared the signing surface
/// without leaving its audit row is precisely the silent state H5
/// exists to prevent.
///
/// # #3203 — who the audit row is attributed to
///
/// `agent_id` is the ACTING principal (`actor`), not the original
/// attester. Pre-#3203 it was `observed_by` — the agent that signed the
/// edge — so an audit replay showed the original attesting peer as the
/// actor of an invalidation it never performed. `actor: None` (a
/// substrate path with no authenticated principal) records the
/// [`crate::identity::sentinels::SYSTEM_PRINCIPAL`] sentinel rather
/// than borrowing someone else's identity.
///
/// The superseded signer is NOT lost, and stays in a field distinct
/// from `agent_id`: its Ed25519 `signature` is carried verbatim on the
/// audit row (so an auditor can match it byte-for-byte against the
/// original `memory_link.created` row), and its IDENTITY travels as
/// `observed_by` inside the canonical CBOR that `payload_hash` commits
/// to. `attest_level` stays `unsigned`, which is what tells a verifier
/// the `signature` blob is the SUPERSEDED row's, not `agent_id`'s.
pub fn invalidate_link(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    valid_until: Option<&str>,
    actor: Option<&str>,
) -> Result<Option<InvalidateResult>> {
    invalidate_link_resigned(
        conn,
        source_id,
        target_id,
        relation,
        valid_until,
        actor,
        None,
    )
}

/// [`invalidate_link`] under the session signer `resign` (#10012): inside the
/// same write transaction the superseded row is re-signed when, and only
/// when, its stored signature is the session's own and verifies.
///
/// Without a session signer (`resign` `None`) the H5 semantics are
/// unchanged: the prior signature is cleared and recorded on the
/// `memory_link.invalidated` audit leaf. With one, the decision is
/// [`crate::identity::session_signer::edge_invalidation_decision`] on the row
/// as read in this transaction: the session's own verifying edge is signed
/// AS STORED (its `observed_by`, `created_at`, `valid_from` and the stored
/// `valid_until`, the exact pre-image `memory_verify` rebuilds) and persisted
/// `self_signed`; a broken or foreign signature is refused with nothing
/// changed; an unsigned edge stays unsigned (strict mode refuses it).
///
/// # Errors
///
/// Every [`invalidate_link`] error, the exact refusal of the decision above,
/// and a signing or persistence failure of the re-seal, which rolls the whole
/// invalidation back.
pub fn invalidate_link_resigned(
    conn: &Connection,
    source_id: &str,
    target_id: &str,
    relation: &str,
    valid_until: Option<&str>,
    actor: Option<&str>,
    resign: Option<&crate::identity::keypair::AgentKeypair>,
) -> Result<Option<InvalidateResult>> {
    // #3203 — record-stop fence. `invalidate_link` MUTATES `memory_links`
    // (and appends a `signed_events` leaf), so it belongs behind the same
    // #1955 R45 fence every other link-plane write sits behind — the create
    // twin `create_link_signed_with_window` has had it since R45. Without it
    // a supersession landed while the record plane was STOPPED, which is the
    // #3175 class on the sqlite link plane. Placed BEFORE the BEGIN so a
    // refusal leaves no transaction open.
    crate::storage::record_stop::gate_storage_conn(conn)?;
    // #3204 item 3 / Fable #3237 item 3 — a missing `valid_until` must
    // substitute a microsecond-truncated `now`, matching outbound
    // signers and postgres TIMESTAMPTZ. Nanosecond `to_rfc3339()`
    // made a later verify re-derive a different pre-image.
    // #3281 — canonicalize a caller-supplied `valid_until` IDENTICALLY to the
    // postgres twin so the same logical invalidation yields the same
    // `memory_link.invalidated` audit-leaf hash on both backends (was: raw wire
    // string here vs a chrono re-render on pg). #3322 (2026-08-31) — the
    // canonical form is used ONLY for the signable-bytes / audit-hash pre-image
    // below; it MUST NOT be what lands in the column or is returned. Folding the
    // canonical stamp into storage broke the `invalidate_link` round-trip
    // contract (the caller's EXACT provided timestamp is stored and returned):
    // a caller passing `...+00:00` got `...Z` back, red-ing the storage +
    // integration round-trip tests. `stored` therefore keeps the RAW caller
    // string verbatim (pre-#3281 behaviour), while `stamp` stays canonical for
    // hashing — so verbatim round-trip AND cross-backend hash parity both hold.
    let stamp = canonicalize_valid_until_stamp(valid_until);
    // The value written to `memory_links.valid_until` and surfaced in the
    // returned `InvalidateResult`: the caller's provided string VERBATIM, or —
    // when absent — the same microsecond-truncated canonical `now` the pre-#3281
    // default already substituted (`canonicalize_valid_until_stamp(None)`), so
    // the `None`-defaults-to-now contract is unchanged.
    let stored = valid_until.map_or_else(|| stamp.clone(), str::to_string);

    // P2 (#628 agent-3 follow-up): wrap the SELECT-then-UPDATE-then-
    // audit-INSERT in a single `BEGIN IMMEDIATE` transaction. Without
    // this, a daemon crash between the UPDATE (which clears the
    // signature) and the audit INSERT leaves H5's silent-supersession
    // state — the exact thing H5 was added to prevent. RESERVED-lock
    // semantics also serialise concurrent writers across processes.
    let write_txn = connection::WriteTxn::begin(conn)?;
    // #3163 — `write_txn` now rolls back on EVERY non-commit exit, unwind
    // included, so correctness no longer depends on remembering this call.
    // The explicit `rollback()` is kept because it ends the write transaction
    // at the exact early-return point instead of at end-of-scope, which keeps
    // the RESERVED lock hold as short as it was before; it is idempotent
    // against the guard (the guard no-ops once the connection is back in
    // autocommit).
    let rollback = || {
        let _ = conn.execute(connection::SQL_ROLLBACK, []);
    };

    // Pull the prior `valid_until` AND the signing surface so the
    // audit append can reflect the row's pre-mutation attest state.
    // A single round-trip keeps the SELECT cheap.
    type PriorLinkRow = (
        Option<String>,
        Option<Vec<u8>>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let prior_row: PriorLinkRow = match conn.query_row(
        "SELECT valid_until, signature, attest_level, observed_by, valid_from, created_at, \
                source_cid, target_cid \
             FROM memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
        params![source_id, target_id, relation],
        |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, Option<Vec<u8>>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        },
    ) {
        Ok(v) => v,
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            rollback();
            return Ok(None);
        }
        Err(e) => {
            rollback();
            return Err(e.into());
        }
    };
    let (
        prior,
        prior_signature,
        _prior_attest,
        observed_by,
        valid_from,
        created_at,
        source_cid,
        target_cid,
    ) = prior_row;
    let was_signed = prior_signature.is_some();
    // #10012 + #10830 (`S3-P2-4`) — under a session signer, decide on the link
    // AS READ inside this transaction (verifying both v2 CID-bound and legacy
    // v1 signatures): re-sign only the session's own link whose stored
    // signature verifies; refuse a broken or foreign signature in both
    // postures; leave an unsigned link unsigned (permissive) or refuse it
    // (strict).
    let reseal = crate::identity::session_signer::edge_invalidation_decision_v2(
        resign,
        &crate::identity::sign::SignableLinkV2 {
            v1: crate::identity::sign::SignableLink {
                src_id: source_id,
                dst_id: target_id,
                relation,
                observed_by: observed_by.as_deref(),
                created_at: created_at.as_deref(),
                valid_from: valid_from.as_deref(),
                valid_until: prior.as_deref(),
            },
            source_cid: source_cid.as_deref(),
            target_cid: target_cid.as_deref(),
        },
        prior_signature.as_deref(),
        crate::identity::attest::require_agent_attestation_for(
            crate::identity::attest::WriteSurface::Mcp,
        ),
    );
    let reseal = match reseal {
        Ok(decision) => decision,
        Err(text) => {
            rollback();
            return Err(crate::errors::refusal(text));
        }
    };

    let update_result = if was_signed {
        // v0.7.0 #628 H5 — clear the signing surface so a future
        // `memory_verify` honestly reports "unsigned" instead of
        // "signature mismatch". Resetting `attest_level` keeps the
        // column consistent with the now-NULL signature blob.
        conn.execute(
            "UPDATE memory_links \
                SET valid_until = ?4, signature = NULL, attest_level = 'unsigned' \
              WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
            params![source_id, target_id, relation, &stored],
        )
    } else {
        conn.execute(
            "UPDATE memory_links SET valid_until = ?4 \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
            params![source_id, target_id, relation, &stored],
        )
    };
    if let Err(e) = update_result {
        rollback();
        return Err(e.into());
    }

    // v0.7.0 #628 H5 — append an `invalidated` audit row when we
    // cleared a signature. The `payload_hash` commits to the
    // canonical CBOR over the post-supersession SignableLink so the
    // auditor sees exactly what the row looks like now (`valid_until`
    // populated). The `signature` column on the audit row is the
    // *previous* signature — the auditor can compare it byte-for-byte
    // against the original `memory_link.created` row's signature to
    // confirm the same key issued both events. We deliberately do NOT
    // re-sign here: this writer has no guarantee that the original
    // signing keypair is loaded (federation may have applied an
    // inbound `peer_attested` row), so an honest "the signing surface
    // was cleared" event is the only response that doesn't risk
    // forgery.
    if was_signed {
        let signable = crate::identity::sign::SignableLink {
            src_id: source_id,
            dst_id: target_id,
            relation,
            observed_by: observed_by.as_deref(),
            created_at: created_at.as_deref(),
            valid_from: valid_from.as_deref(),
            // #3281 / #3322 — the audit-leaf pre-image hashes the CANONICAL
            // `stamp`, NOT the raw `stored` value, so the
            // `memory_link.invalidated` leaf hash is byte-identical to the
            // postgres twin (which likewise hashes the canonical stamp in
            // `pg_invalidate_link_relational_in_tx`). This is the ONLY place the
            // canonical form is consumed; storage + the return use `stored`.
            valid_until: Some(stamp.as_str()),
        };
        match crate::identity::sign::canonical_cbor(&signable) {
            Ok(cbor) => {
                let event = crate::signed_events::SignedEvent {
                    id: uuid::Uuid::new_v4().to_string(),
                    // #3203 — the ACTING principal. This used to be
                    // `observed_by` (the original ATTESTER), so an
                    // audit replay named the peer that signed the edge
                    // as the actor of an invalidation it never
                    // performed. `None` records the `system` sentinel
                    // — an honest "unattributed substrate path" — never
                    // another principal's identity. The superseded
                    // signer survives in the `signature` column and,
                    // as `observed_by`, inside the CBOR that
                    // `payload_hash` commits to (see the docblock).
                    agent_id: actor
                        .unwrap_or(crate::identity::sentinels::SYSTEM_PRINCIPAL)
                        .to_string(),
                    event_type: crate::signed_events::event_types::MEMORY_LINK_INVALIDATED
                        .to_string(),
                    payload_hash: crate::signed_events::payload_hash(&cbor),
                    signature: prior_signature,
                    attest_level: crate::models::AttestLevel::Unsigned.as_str().to_string(),
                    timestamp: Utc::now().to_rfc3339(),
                    ..crate::signed_events::SignedEvent::default()
                };
                // v0.7.0 ship-readiness: use the `_no_tx` variant — we
                // are already inside the BEGIN IMMEDIATE wrap (line 3560
                // above). The public `append_signed_event` opens its own
                // unchecked_transaction which would fail under nesting
                // (SQLite does not allow nested transactions on a single
                // connection).
                // #7241 - on success the anchor is emitted when `write_txn` commits.
                let appended = crate::signed_events::append_signed_event_no_tx(conn, &event)
                    .map(|anchor| escalation_deferral::defer_audit_anchor(conn, anchor));
                if let Err(e) = appended {
                    // P2 (#628 agent-3): refuse to commit the UPDATE if
                    // the audit row can't be appended. Otherwise the
                    // signature clearing happens silently and we lose
                    // the audit trail H5 was added to provide.
                    rollback();
                    return Err(anyhow::anyhow!(
                        "failed to append memory_link.invalidated audit row \
                         (rolled back signature clearing): {e}"
                    ));
                }
            }
            Err(e) => {
                rollback();
                return Err(anyhow::anyhow!(
                    "failed to encode canonical CBOR for invalidation audit \
                     (rolled back signature clearing): {e}"
                ));
            }
        }
    }

    // #10012 + #10830 (`S3-P2-4`) — the session signer re-seals its own
    // superseded edge with `SignableLinkV2` (committing `source_cid`/`target_cid`)
    // inside this transaction; a failure rolls the invalidation back.
    if let Some(kp) = resign
        && reseal == crate::identity::session_signer::EdgeReseal::Reseal
    {
        let link_v2 = crate::identity::sign::SignableLinkV2 {
            v1: crate::identity::sign::SignableLink {
                src_id: source_id,
                dst_id: target_id,
                relation,
                observed_by: Some(kp.agent_id.as_str()),
                created_at: created_at.as_deref(),
                valid_from: valid_from.as_deref(),
                valid_until: Some(stored.as_str()),
            },
            source_cid: source_cid.as_deref(),
            target_cid: target_cid.as_deref(),
        };
        let resealed = crate::identity::sign::sign_link_v2(kp, &link_v2).and_then(|sig| {
            conn.execute(
                "UPDATE memory_links SET signature = ?4, attest_level = ?5 \
                  WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3",
                params![
                    source_id,
                    target_id,
                    relation,
                    sig,
                    crate::models::AttestLevel::SelfSigned.as_str()
                ],
            )
            .map_err(anyhow::Error::from)
        });
        if let Err(e) = resealed {
            rollback();
            return Err(anyhow::anyhow!(
                "failed to re-seal the invalidated link with the session signer \
                 (rolled back the invalidation): {e}"
            ));
        }
    }

    write_txn.commit()?;
    Ok(Some(InvalidateResult {
        // Verbatim round-trip: return exactly what landed in the column — the
        // caller's provided string (or the canonical `now` default). NOT the
        // canonical `stamp`, which is an audit-hash-only pre-image (#3322).
        valid_until: stored,
        previous_valid_until: prior,
    }))
}

/// Default cap on rows returned by `kg_query` when the caller does not
/// specify one (Pillar 2 / Stream C). Mirrors `kg_timeline`'s default so
/// the two traversal tools behave consistently for agents driving them.
pub const KG_QUERY_DEFAULT_LIMIT: usize = 200;

/// Hard ceiling on `kg_query` rows. Matches `kg_timeline` and the
/// existing list/recall caps to keep traversal bounded against
/// pathological fan-out.
pub const KG_QUERY_MAX_LIMIT: usize = 1000;

/// Maximum traversal depth supported by [`kg_query`]. The recursive-CTE
/// implementation enforces an explicit ceiling so a crafted call cannot
/// run an unbounded traversal; the charter (`v0.6.3-grand-slam.md`
/// § Performance Budgets) sets the published budget at depth ≤ 5.
pub use crate::models::vocab::KG_QUERY_MAX_SUPPORTED_DEPTH;

/// Outbound KG traversal from a source memory (Pillar 2 / Stream C —
/// `memory_kg_query`). Returns one row per link reachable within
/// `max_depth` hops, filtered by:
///
/// - `valid_at` (RFC3339, optional): only links valid at that instant —
///   `valid_from <= valid_at AND (valid_until IS NULL OR valid_until > valid_at)`.
///   When omitted, the temporal filter is skipped and rows with NULL
///   `valid_from` are also returned (legacy / un-anchored links).
/// - `allowed_agents` (optional): when provided, only links with
///   `observed_by` in the set are returned. An **empty** allowlist
///   returns zero rows by design — callers signaling "no agents are
///   trusted" must get an empty traversal, not the unfiltered fallback.
///   When omitted entirely (`None`), the agent filter is skipped.
/// - `limit`: row cap, clamped to [1, [`KG_QUERY_MAX_LIMIT`]].
///
/// `max_depth` must be in `[1, KG_QUERY_MAX_SUPPORTED_DEPTH]`; passing
/// a larger value yields an explicit error rather than a silent
/// truncation, so callers learn they hit the ceiling instead of
/// receiving a partial graph.
///
/// Multi-hop traversal uses a recursive CTE with cycle detection on
/// the accumulated path, so cycles in the link graph cannot loop the
/// traversal indefinitely. Each hop reapplies the same temporal /
/// agent filters as the anchor — a chain only extends through links
/// that pass every filter on every hop.
///
/// Ordering is `depth ASC, COALESCE(valid_from, created_at) ASC,
/// created_at ASC` — shallower hops first, then time-ordered within each
/// level — followed by the deterministic tie-break `target_id ASC,
/// relation ASC, path ASC` (byte order, #3810, #3893), so a tied group
/// straddling the row cap keeps the same survivor on every run. The
/// postgres CTE and AGE readers use their own documented key. The `depth`
/// field reflects the actual hop count and `path` is the full
/// `src->mid->target` chain.
pub fn kg_query(
    conn: &Connection,
    source_id: &str,
    max_depth: usize,
    valid_at: Option<&str>,
    allowed_agents: Option<&[String]>,
    limit: Option<usize>,
    include_invalidated: bool,
) -> Result<Vec<crate::models::KgQueryNode>> {
    use crate::models::KgQueryNode;

    if max_depth == 0 {
        // #962 typed envelope.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::MAX_DEPTH_MIN.to_string(),
        }));
    }
    if max_depth > KG_QUERY_MAX_SUPPORTED_DEPTH {
        // #962 typed envelope.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: format!(
                "max_depth={max_depth} exceeds supported depth={KG_QUERY_MAX_SUPPORTED_DEPTH}"
            ),
        }));
    }

    // Empty allowlist == "no agents are trusted" — short-circuit so we
    // don't have to invent a SQL `IN ()` clause (which is invalid).
    if let Some(agents) = allowed_agents
        && agents.is_empty()
    {
        return Ok(Vec::new());
    }

    let cap = limit
        .unwrap_or(KG_QUERY_DEFAULT_LIMIT)
        .clamp(1, KG_QUERY_MAX_LIMIT);

    // #10830 (STD2-P0-2) — bounded O(V + E) level-by-level BFS replacing the
    // exponential `UNION ALL` recursive CTE. Each reachable node is expanded at
    // most once (preventing 2^N diamond blowup), capped at `LINEAGE_MAX_NODES`
    // and `FIND_PATHS_MAX_PREFIXES` (failing closed with
    // `StorageError::TraversalBudgetExceeded`).
    const FRONTIER_CHUNK: usize = 300;
    let valid_time_fn = connection::SQL_FN_RFC3339_EPOCH_MICROS;
    let now_micros = chrono::Utc::now().timestamp_micros();
    let visible_states: std::collections::HashSet<&str> =
        crate::models::memory::RECALL_VISIBLE_LIFECYCLE_STATES
            .iter()
            .map(crate::models::LifecycleState::as_str)
            .collect();

    struct RankedKgNode {
        sort_ts: Option<i64>,
        link_created_at: String,
        node: KgQueryNode,
    }

    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    visited.insert(source_id.to_string());
    // Map each frontier node to its canonical shortest path string from `source_id`.
    let mut frontier: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    frontier.insert(source_id.to_string(), source_id.to_string());
    let mut collected: Vec<RankedKgNode> = Vec::new();

    for depth in 1..=max_depth {
        if frontier.is_empty() {
            break;
        }
        let frontier_ids: Vec<String> = frontier.keys().cloned().collect();
        let mut next_frontier: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        // Within one BFS level, deduplicate by `(target_id, relation)` keeping
        // the earliest/lexically-smallest arrival so multi-relation edges stay
        // distinct while diamond fan-in collapses to O(V + E).
        let mut level_rows: std::collections::HashMap<(String, String), RankedKgNode> =
            std::collections::HashMap::new();

        for chunk in frontier_ids.chunks(FRONTIER_CHUNK) {
            let mut chunk_binds: Vec<String> = Vec::new();
            let mut chunk_filter = String::new();
            if let Some(t) = valid_at {
                chunk_binds.push(t.to_string());
                let p1 = chunk_binds.len();
                chunk_binds.push(t.to_string());
                let p2 = chunk_binds.len();
                chunk_filter.push_str(&format!(
                    " AND {valid_time_fn}(ml.valid_from) IS NOT NULL \
                     AND {valid_time_fn}(ml.valid_from) <= {valid_time_fn}(?{p1}) \
                     AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > {valid_time_fn}(?{p2}))"
                ));
            } else if !include_invalidated {
                chunk_filter.push_str(&format!(
                    " AND (ml.valid_until IS NULL OR {valid_time_fn}(ml.valid_until) > {now_micros})"
                ));
            }
            if let Some(agents) = allowed_agents {
                chunk_filter.push_str(" AND ml.observed_by IN (");
                for (i, a) in agents.iter().enumerate() {
                    chunk_binds.push(a.clone());
                    if i > 0 {
                        chunk_filter.push_str(", ");
                    }
                    chunk_filter.push('?');
                    chunk_filter.push_str(&chunk_binds.len().to_string());
                }
                chunk_filter.push(')');
            }
            let mut src_placeholders = String::new();
            for (i, id) in chunk.iter().enumerate() {
                chunk_binds.push(id.clone());
                if i > 0 {
                    src_placeholders.push_str(", ");
                }
                src_placeholders.push('?');
                src_placeholders.push_str(&chunk_binds.len().to_string());
            }

            let step_limit = crate::models::vocab::FIND_PATHS_MAX_PREFIXES.saturating_add(1);
            let sql = format!(
                "SELECT ml.source_id, ml.target_id, ml.relation, ml.valid_from, ml.valid_until, \
                        ml.observed_by, ml.created_at, \
                        COALESCE({valid_time_fn}(ml.valid_from), {valid_time_fn}(ml.created_at)), \
                        m.title, m.namespace, m.lifecycle_state \
                 FROM memory_links ml \
                 LEFT JOIN memories m ON m.id = ml.target_id \
                 WHERE ml.source_id IN ({src_placeholders}){chunk_filter} \
                 LIMIT {step_limit}"
            );
            let mut stmt = conn.prepare(&sql)?;
            let bind_refs: Vec<&dyn rusqlite::ToSql> = chunk_binds
                .iter()
                .map(|s| s as &dyn rusqlite::ToSql)
                .collect();
            let rows = stmt.query_map(rusqlite::params_from_iter(bind_refs), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                    row.get::<_, Option<String>>(10)?,
                ))
            })?;
            let mut step_seen = 0usize;
            for row in rows {
                step_seen += 1;
                if step_seen > crate::models::vocab::FIND_PATHS_MAX_PREFIXES {
                    return Err(anyhow::Error::new(StorageError::TraversalBudgetExceeded));
                }
                let (
                    edge_src,
                    target_id,
                    relation,
                    valid_from,
                    valid_until,
                    observed_by,
                    link_created_at,
                    sort_ts,
                    title,
                    target_namespace,
                    lifecycle_state,
                ) = row?;
                // At depth > 1, skip already-visited targets to prevent cycle
                // blowup; at depth 1, allow a direct self-loop edge to be
                // emitted once (legacy CTE parity) without re-expanding it.
                if depth > 1 && visited.contains(&target_id) {
                    continue;
                }
                let Some(parent_path) = frontier.get(&edge_src) else {
                    continue;
                };
                let candidate_path = format!("{parent_path}->{target_id}");

                let is_new_next = if visited.contains(&target_id) {
                    false
                } else {
                    match next_frontier.get_mut(&target_id) {
                        Some(existing_path) => {
                            if candidate_path < *existing_path {
                                *existing_path = candidate_path.clone();
                            }
                            false
                        }
                        None => {
                            next_frontier.insert(target_id.clone(), candidate_path.clone());
                            true
                        }
                    }
                };
                if is_new_next
                    && visited
                        .len()
                        .saturating_add(next_frontier.len())
                        .saturating_sub(1)
                        > crate::models::vocab::LINEAGE_MAX_NODES
                {
                    return Err(anyhow::Error::new(StorageError::TraversalBudgetExceeded));
                }

                if let (Some(title), Some(target_namespace), Some(state)) =
                    (title, target_namespace, lifecycle_state)
                    && visible_states.contains(state.as_str())
                {
                    let ranked = RankedKgNode {
                        sort_ts,
                        link_created_at,
                        node: KgQueryNode {
                            target_id: target_id.clone(),
                            relation: relation.clone(),
                            valid_from,
                            valid_until: canonical_valid_until_on_read(valid_until),
                            observed_by,
                            title,
                            target_namespace,
                            depth,
                            path: candidate_path,
                        },
                    };
                    let key = (target_id, relation);
                    match level_rows.get_mut(&key) {
                        Some(existing) => {
                            let replace =
                                (ranked.sort_ts, &ranked.link_created_at, &ranked.node.path)
                                    < (
                                        existing.sort_ts,
                                        &existing.link_created_at,
                                        &existing.node.path,
                                    );
                            if replace {
                                *existing = ranked;
                            }
                        }
                        None => {
                            if collected.len().saturating_add(level_rows.len())
                                >= crate::models::vocab::FIND_PATHS_MAX_PREFIXES
                            {
                                return Err(anyhow::Error::new(
                                    StorageError::TraversalBudgetExceeded,
                                ));
                            }
                            level_rows.insert(key, ranked);
                        }
                    }
                }
            }
        }

        for id in next_frontier.keys() {
            visited.insert(id.clone());
        }
        collected.extend(level_rows.into_values());
        frontier = next_frontier;
    }

    collected.sort_by(|a, b| {
        a.node
            .depth
            .cmp(&b.node.depth)
            .then_with(|| a.sort_ts.cmp(&b.sort_ts))
            .then_with(|| a.link_created_at.cmp(&b.link_created_at))
            .then_with(|| a.node.target_id.cmp(&b.node.target_id))
            .then_with(|| a.node.relation.cmp(&b.node.relation))
            .then_with(|| a.node.path.cmp(&b.node.path))
    });
    collected.truncate(cap);
    Ok(collected.into_iter().map(|r| r.node).collect())
}

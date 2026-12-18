// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// #1601 — build the FTS5 query for the DESTRUCTIVE forget paths.
///
/// `forget` / `forget_count` historically routed the caller's pattern
/// through `sanitize_fts_query(pat, /* use_or = */ true)` — the fuzzy
/// OR join the recall path uses for high RANKED retrieval. For a bulk
/// DELETE that over-matches catastrophically: pattern "D6 scratch"
/// matched (and would delete) every row containing EITHER token, and
/// "D6 nonexistentzzzword" still matched rows containing just "D6".
/// Destructive matching must be conservative: every
/// whitespace-separated token must match (FTS5 implicit AND — the
/// sanitized phrase-quoted tokens are space-joined). All three forget
/// sites (`forget_count`, the `forget` delete arm, and the
/// archive-before-delete arm) route through this single builder so
/// their match sets can never drift apart.
/// #3171 — the STRICT builder. `sanitize_fts_query` is a CLAMPING sanitizer:
/// it silently drops a token that sanitizes to empty (`"***"`), silently drops
/// a standalone `AND`/`OR`/`NOT`/`NEAR`, and silently `.take(MAX_FTS_OR_TERMS)`s
/// the rest. On a RANKED READ that is the right trade (fewer/broader hits).
/// On the forget path every dropped token is a dropped AND-conjunct, and the
/// FTS5 implicit-AND join means a dropped conjunct makes the match set —
/// i.e. the DELETE — STRICTLY WIDER than the pattern the caller wrote and the
/// schema promised ("every whitespace-separated token must match"). Silently
/// deleting rows the caller did not name is unrecoverable data loss, so the
/// destructive path REFUSES instead of widening.
///
/// # Errors
/// [`StorageError::InvalidArgument`] when a token sanitizes to empty, when the
/// pattern yields more than [`MAX_FTS_OR_TERMS`] tokens (the clamp would drop
/// narrowing conjuncts), or when the whole pattern sanitizes to nothing.
pub(super) fn forget_fts_query(pat: &str) -> Result<String> {
    let tokens = strict_forget_tokens(pat)
        .map_err(|reason| anyhow::Error::new(StorageError::InvalidArgument { reason }))?;
    // Space-joined phrase tokens = FTS5 implicit AND (the #1601 contract).
    Ok(tokens
        .into_iter()
        .map(|t| format!("\"{t}\""))
        .collect::<Vec<_>>()
        .join(" "))
}

/// #3171 — BACKEND-AGNOSTIC strict tokeniser for a DESTRUCTIVE forget pattern.
///
/// Returns the literal search terms, or the reason the pattern must be
/// REFUSED. Split out of [`forget_fts_query`] so the postgres lane gets the
/// identical contract: sqlite reaches it through the FTS5 query builder, and
/// the HTTP forget funnel calls it at the request boundary BEFORE dispatching
/// to either backend. Without that, the same destructive wire call would be
/// refused on sqlite and silently widened on postgres — a cross-backend
/// divergence on an irreversible operation, which is exactly the class #2312
/// closed for token-vs-substring semantics.
///
/// # Errors
/// A human-readable reason when the pattern is empty after sanitisation, has
/// more than [`MAX_FTS_OR_TERMS`] tokens, contains a standalone FTS5 boolean
/// operator, or contains a token that sanitises to nothing — each of which the
/// CLAMPING read sanitiser would silently DROP, and each dropped token is a
/// dropped narrowing AND-conjunct.
pub fn strict_forget_tokens(pat: &str) -> std::result::Result<Vec<String>, String> {
    let cleaned = strip_invisible(pat);
    let raw: Vec<&str> = cleaned
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .collect();
    if raw.is_empty() {
        return Err(
            "forget pattern is empty after sanitisation; refusing rather than \
                    widening the delete"
                .to_string(),
        );
    }
    if raw.len() > MAX_FTS_OR_TERMS {
        return Err(format!(
            "forget pattern has {} terms, over the {MAX_FTS_OR_TERMS}-term cap; \
             the clamp would DROP narrowing AND-conjuncts and widen the delete — \
             narrow the pattern instead",
            raw.len()
        ));
    }
    let mut tokens: Vec<String> = Vec::with_capacity(raw.len());
    for token in raw {
        let upper = token.to_uppercase();
        if upper == "AND" || upper == "OR" || upper == "NOT" || upper == "NEAR" {
            return Err(format!(
                "forget pattern token {token:?} is an FTS5 boolean operator, which \
                 the sanitiser strips; every token must be a literal search term"
            ));
        }
        let clean: String = token
            .chars()
            .filter(|c| {
                !matches!(
                    *c,
                    '"' | '*' | '^' | '{' | '}' | '(' | ')' | ':' | '|' | '+'
                )
            })
            .collect();
        if clean.is_empty() {
            return Err(format!(
                "forget pattern token {token:?} sanitises to nothing; dropping it \
                 would widen the delete to rows that do not match it"
            ));
        }
        tokens.push(clean);
    }
    Ok(tokens)
}

/// Count memories that would be deleted by forget (for `dry_run`).
pub fn forget_count(
    conn: &Connection,
    namespace: Option<&str>,
    pattern: Option<&str>,
    tier: Option<&Tier>,
) -> Result<usize> {
    if pattern.is_none() && namespace.is_none() && tier.is_none() {
        // #962 typed envelope — 400 BAD_REQUEST via ValidationFailed.
        return Err(anyhow::Error::new(StorageError::InvalidArgument {
            reason: crate::errors::msg::FORGET_FILTER_REQUIRED.to_string(),
        }));
    }
    if let Some(pat) = pattern {
        let fts_query = forget_fts_query(pat)?;
        let tier_str = tier.map(|t| t.as_str().to_string());
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM memories WHERE rowid IN (
                SELECT m.rowid FROM memories_fts fts
                JOIN memories m ON m.rowid = fts.rowid
                WHERE memories_fts MATCH ?1
                  AND (?2 IS NULL OR m.namespace = ?2)
                  AND (?3 IS NULL OR m.tier = ?3)
            )",
            params![fts_query, namespace, tier_str],
            |r| r.get(0),
        )?;
        return Ok(usize::try_from(count).unwrap_or(0));
    }
    let tier_str = tier.map(|t| t.as_str().to_string());
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE (?1 IS NULL OR namespace = ?1) AND (?2 IS NULL OR tier = ?2)",
        params![namespace, tier_str],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(count).unwrap_or(0))
}

/// #1849 (CWE-862) — DISTINCT namespaces of the FULL forget match set,
/// NON-owner-scoped (the admin / HTTP `forget_memories` path). Mirrors
/// [`forget_count`]'s WHERE (the FTS branch + the no-pattern branch) but
/// SELECTs DISTINCT namespace with **NO LIMIT**, so the HTTP admin
/// bulk-forget governance gate sees EVERY touched namespace — including a
/// governed namespace whose rows would sort PAST the #1602 preview cap (the
/// load-bearing 5-agent-vote objection, 4d3ea1c5: the capped preview would
/// silently miss it and the gate would leak). `namespace` is intentionally
/// omitted from the predicate — this is only consulted on a
/// `namespace = None` cross-namespace forget.
pub fn forget_distinct_namespaces(
    conn: &Connection,
    pattern: Option<&str>,
    tier: Option<&Tier>,
) -> Result<Vec<String>> {
    let tier_str = tier.map(|t| t.as_str().to_string());
    if let Some(pat) = pattern {
        let fts_query = forget_fts_query(pat)?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT m.namespace
             FROM memories_fts fts
             JOIN memories m ON m.rowid = fts.rowid
             WHERE memories_fts MATCH ?1
               AND (?2 IS NULL OR m.tier = ?2)",
        )?;
        let rows = stmt
            .query_map(params![fts_query, tier_str], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        return Ok(rows);
    }
    let mut stmt =
        conn.prepare("SELECT DISTINCT namespace FROM memories WHERE (?1 IS NULL OR tier = ?1)")?;
    let rows = stmt
        .query_map(params![tier_str], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// v1.0.0 #3124 — the `metadata` column as qualified by the `m` alias the
/// FTS-joined forget statements use (one spelling for every owner-predicate
/// call site).
pub(super) const SQL_COL_M_METADATA: &str = "m.metadata";

/// v1.0.0 #3124 — the caller-scoped OWNER predicate for every forget-by-filter
/// SQL arm: `(col.agent_id = ?{idx} [OR <unstamped>])`. The unstamped arm (a
/// missing / JSON-null / `''` owner — the ONE definition,
/// [`crate::identity::owner_stamp::sqlite_unstamped_predicate`]) is present
/// only under `AI_MEMORY_UNSTAMPED_MUTATION=warn`, so under `refuse` the
/// preview, the count, the purge/tombstone set, the archive copy and the
/// DELETE all shrink to the caller's OWN rows together. A malformed
/// (non-string) owner never equals the text caller parameter.
pub(super) fn sql_owner_predicate(
    col: &str,
    idx: usize,
    mode: crate::identity::owner_stamp::UnstampedMutationMode,
) -> String {
    format!(
        "(json_extract({col},'$.agent_id') = ?{idx}{})",
        crate::identity::owner_stamp::sqlite_unstamped_arm(col, mode)
    )
}

/// v1.0.0 #3124 — count the UNSTAMPED rows a caller-scoped forget-by-filter
/// is about to admit, so `warn` mode can report them (WARN + counter) before
/// the DELETE. Same filter as the forget arms minus the owner clause (under
/// `warn` every unstamped row matching the filter is in the victim set).
pub(super) fn forget_unstamped_victim_count(
    conn: &Connection,
    namespace: Option<&str>,
    pattern: Option<&str>,
    tier: Option<&Tier>,
) -> Result<u64> {
    let tier_str = tier.map(|t| t.as_str().to_string());
    let count: i64 = if let Some(pat) = pattern {
        let fts_query = forget_fts_query(pat)?;
        conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM memories_fts fts JOIN memories m ON m.rowid = fts.rowid \
                 WHERE memories_fts MATCH ?1 AND (?2 IS NULL OR m.namespace = ?2) \
                 AND (?3 IS NULL OR m.tier = ?3) AND {}",
                crate::identity::owner_stamp::sqlite_unstamped_predicate(SQL_COL_M_METADATA)
            ),
            params![fts_query, namespace, tier_str],
            |r| r.get(0),
        )?
    } else {
        conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM memories WHERE (?1 IS NULL OR namespace = ?1) \
                 AND (?2 IS NULL OR tier = ?2) AND {}",
                crate::identity::owner_stamp::sqlite_unstamped_predicate("metadata")
            ),
            params![namespace, tier_str],
            |r| r.get(0),
        )?
    };
    Ok(u64::try_from(count).unwrap_or(0))
}

/// v0.8.1 W2.1 (#1821 / gap G30) — purge the non-cascaded derived-store
/// leaks (`federation_push_dlq` cleartext payload, `transcript_line_dedup`
/// content-hash oracle) for the rows a forget is about to delete. MUST run
/// inside the forget tx BEFORE the `DELETE FROM memories` so the victim-id
/// subquery still resolves. The subquery + bound params mirror the
/// [`forget`] / [`forget_for_caller`] DELETE filter EXACTLY (including the
/// #1772 owner clause when `caller` is `Some`) so the purge scopes to the
/// same victim set — never over-purging another caller's pending replication.
/// (5-agent vote 4d3ea1c5 — erasure-completeness finding.)
///
/// v0.8.1 W2.3 — ALSO records a FORGET tombstone (`forget_tombstones`) for
/// every victim id in the same tx, so the federation RECEIVE funnel rejects a
/// re-pushed forgotten row instead of resurrecting it via LWW. The tombstone
/// carries identity + time + the owner `agent_id` ONLY — never content (a
/// fingerprint would re-leak the erased row). The Ed25519 SIGNATURE column is
/// populated by the federation EMIT path (slice 3c); the local resurrection
/// guard is existence-based, so a locally-written tombstone needs no signature.
pub(super) fn purge_and_tombstone_forget(
    conn: &Connection,
    namespace: Option<&str>,
    pattern: Option<&str>,
    tier: Option<&Tier>,
    caller: Option<&str>,
    now: &str,
    mode: crate::identity::owner_stamp::UnstampedMutationMode,
) -> Result<()> {
    let tier_str = tier.map(|t| t.as_str().to_string());
    let mut bound: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    let victims = if let Some(pat) = pattern {
        bound.push(Box::new(forget_fts_query(pat)?));
        bound.push(Box::new(namespace.map(str::to_string)));
        bound.push(Box::new(tier_str));
        let mut q = String::from(
            "SELECT m.id FROM memories_fts fts JOIN memories m ON m.rowid = fts.rowid \
             WHERE memories_fts MATCH ?1 AND (?2 IS NULL OR m.namespace = ?2) \
             AND (?3 IS NULL OR m.tier = ?3)",
        );
        if let Some(c) = caller {
            bound.push(Box::new(c.to_string()));
            q.push_str(&format!(
                " AND {}",
                sql_owner_predicate(SQL_COL_M_METADATA, 4, mode)
            ));
        }
        q
    } else {
        bound.push(Box::new(namespace.map(str::to_string)));
        bound.push(Box::new(tier_str));
        let mut q = String::from(
            "SELECT id FROM memories WHERE (?1 IS NULL OR namespace = ?1) \
             AND (?2 IS NULL OR tier = ?2)",
        );
        if let Some(c) = caller {
            bound.push(Box::new(c.to_string()));
            q.push_str(&format!(
                " AND {}",
                sql_owner_predicate("metadata", 3, mode)
            ));
        }
        q
    };
    let refs: Vec<&dyn rusqlite::ToSql> = bound.iter().map(AsRef::as_ref).collect();
    // #8487 — `notify_dedup` holds the erased inbox row id and the sha256 of its
    // content: the same remanence class, purged with the rest.
    for table in [
        "federation_push_dlq",
        "transcript_line_dedup",
        "notify_dedup",
    ] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE memory_id IN ({victims})"),
            refs.as_slice(),
        )?;
    }

    // v0.8.1 W2.3 — record a SIGNED FORGET tombstone per victim (same tx,
    // before the DELETE so `memories` still resolves). Collect the victim
    // (id, namespace, agent_id) details, sign the canonical
    // {memory_id, namespace, forgotten_at} bytes with the daemon audit key
    // (unsigned when the daemon has no key — same posture as signed_events),
    // and INSERT each. `INSERT OR IGNORE` keeps it idempotent.
    let detail_sql = format!(
        "SELECT id, namespace, json_extract(metadata,'$.agent_id') \
         FROM memories WHERE id IN ({victims})"
    );
    let victims_detail: Vec<(String, String, Option<String>)> = {
        let mut stmt = conn.prepare(&detail_sql)?;
        let rows = stmt.query_map(refs.as_slice(), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (id, ns, agent_id) in &victims_detail {
        let signable = forget_tombstone_signing_body(id, ns, now);
        let signature: Option<Vec<u8>> = crate::governance::daemon_signer::sign(
            crate::governance::daemon_signer::DaemonDomain::Tombstone,
            &signable,
        )
        .map(|(sig, _)| sig);
        conn.execute(
            "INSERT OR IGNORE INTO forget_tombstones \
                 (memory_id, namespace, forgotten_at, agent_id, signature) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, ns, now, agent_id, signature],
        )?;
        // #1956 [R56] — CRYPTO-ERASE + erasure attestation IN THIS tx, BEFORE
        // the forget DELETE. For a crypto-erasable row (0x03 per-record or
        // 0x05 scope, `crate::encryption::CRYPTO_ERASABLE_ENVELOPE_VERSIONS`) this
        // DESTROYS the per-record envelope key so the ciphertext is
        // cryptographically unrecoverable even by a KEK holder (belt-and-
        // suspenders on top of the row delete); for a plaintext / legacy-0x02
        // row it records the honest `row-deleted-tombstoned` kind. The signed
        // `substrate.crypto_erase` event lands on the audit chain either way.
        // Actor = the forgetting caller, else the victim owner, else substrate.
        let erase_actor = caller
            .filter(|s| !s.is_empty())
            .or(agent_id.as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or(CRYPTO_ERASE_ACTOR_FORGET);
        crypto_erase_and_attest(conn, id, erase_actor, now)?;
        // APPEND-ONLY-SANCTIONED (#1823 G6) — capture-then-compact: append
        // ONE identity-only FORGET leaf per victim IN THIS tx, BEFORE the
        // forget DELETE. Reuses the same victim set as the W2.3 tombstone
        // above; content destruction stays the right-to-be-forgotten path.
        crate::revisions::emit_revision_leaf_if_enabled(
            conn,
            id,
            crate::revisions::RecordKind::Forget,
            None,
            ns,
            agent_id.as_deref(),
            now,
        )?;
        // v0.9.0 G8 (#1825) T7 — erasure invariant: NULL `cid_genesis`
        // (the stored SHA256(screen(content)) pre-image) while RETAINING
        // `cid`, so the pre-image can never become a confirmation-oracle
        // for the erased content. Runs on the live row BEFORE the forget
        // DELETE; if a future soft-forget keeps the row, the invariant
        // still holds on the surviving row. The production forget then
        // hard-deletes the whole row (`memories` cascade), and the archive
        // copy carries no cid columns — so no genesis pre-image survives a
        // forget by ANY path.
        forget_scrub_cid_genesis(conn, id)?;
    }
    Ok(())
}

/// v0.8.1 W2.3 (#1821 / gap G30) — the canonical signable bytes for a FORGET
/// tombstone (the `SignableForget` shape: identity + time, NEVER content — a
/// content fingerprint would re-leak the erased row). Deterministic
/// delimiter-joined form so a receiver can recompute + verify the Ed25519
/// signature against the signer's enrolled key. Versioned domain-separation
/// prefix so a future shape change cannot collide with v1.
#[must_use]
pub fn forget_tombstone_signable_bytes(
    memory_id: &str,
    namespace: &str,
    forgotten_at: &str,
) -> Vec<u8> {
    crate::governance::daemon_signer::preimage(
        crate::governance::daemon_signer::DaemonDomain::Tombstone,
        &forget_tombstone_signing_body(memory_id, namespace, forgotten_at),
    )
}

/// #10074 — the tombstone body the daemon signs under
/// [`crate::governance::daemon_signer::DaemonDomain::Tombstone`]; tag plus body is byte-identical to
/// [`forget_tombstone_signable_bytes`], so every stored tombstone signature
/// still verifies.
#[must_use]
pub fn forget_tombstone_signing_body(
    memory_id: &str,
    namespace: &str,
    forgotten_at: &str,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(memory_id.len() + namespace.len() + forgotten_at.len() + 2);
    bytes.extend_from_slice(memory_id.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(namespace.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(forgotten_at.as_bytes());
    bytes
}

/// v0.8.1 W2.3 (#1821 / gap G30) — has `memory_id` been forgotten (a
/// Tracing target shared by every resurrection-guard drop site (sqlite +
/// both postgres funnels) so the forget-tombstone audit signal is one
/// greppable stream.
pub const FORGET_TOMBSTONE_TRACE_TARGET: &str = "forget.tombstone";

/// The one resurrection-guard drop message, shared across backends.
pub const FORGET_TOMBSTONE_DROP_MSG: &str =
    "rejected inbound federation write for a forgotten id (resurrection guard)";

/// v1.0.0 #4029 — the ONE audit line every resurrection-guard drop site
/// emits (sqlite admission funnels + the postgres `tombstone_serial_4029`
/// gate), so the target and message cannot drift between sites.
pub(crate) fn log_forget_tombstone_drop(memory_id: &str) {
    tracing::info!(
        target: FORGET_TOMBSTONE_TRACE_TARGET,
        memory_id = %memory_id,
        "{FORGET_TOMBSTONE_DROP_MSG}"
    );
}

/// `forget_tombstones` row exists)? The federation RECEIVE funnel consults
/// this BEFORE accepting an inbound write so a peer that still holds a
/// forgotten row cannot resurrect it via LWW. Tombstone-WINS: once an id is
/// tombstoned the inbound write is dropped unconditionally (a legitimate
/// re-create mints a NEW uuid, unaffected).
pub fn memory_is_tombstoned(conn: &Connection, memory_id: &str) -> Result<bool> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM forget_tombstones WHERE memory_id = ?1)",
        params![memory_id],
        |r| r.get(0),
    )?;
    Ok(exists)
}

/// v1.0.0 #2208 — does an ARCHIVED row exist for `memory_id`?
///
/// The Portability-v2 importer probes this so a memory the DESTINATION
/// deliberately moved to `archived_memories` is not silently re-admitted as
/// a LIVE row (which would leave the id present in BOTH tables — an
/// internally contradictory dual-residency state). The sanctioned way back
/// to live is `memory_archive_restore`, never a bulk import.
///
/// # Errors
///
/// Returns `Err` only on hard SQLite failures.
pub fn memory_is_archived(conn: &Connection, memory_id: &str) -> Result<bool> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM archived_memories WHERE id = ?1)",
        params![memory_id],
        |r| r.get(0),
    )?;
    Ok(exists)
}

/// v1.0.0 #2570 — does a GENUINE archival exist for `memory_id`, i.e. an
/// `archived_memories` row the operator intends to STAY gone?
///
/// This is the DISCRIMINATING form of [`memory_is_archived`] and the shared
/// predicate BOTH import-admission funnels (the v1 `cli::io` wire form and
/// the v2 `portability::import` envelope) consult, so the two backends
/// cannot drift (#2488 lesson). Plain `memory_is_archived` keys on mere
/// PRESENCE in `archived_memories` — but #1725
/// ([`archive_memory_insert_only`]) snapshots the PRIOR content of a
/// STILL-LIVE row into `archived_memories` under
/// `archive_reason='in_place_edit'` (SAME id, single slot) on EVERY in-place
/// edit, while the edited row keeps living in `memories`. Keying re-admission
/// on presence therefore made an edited-but-live row fail the re-import of
/// its OWN backup — progressive, silent un-re-importability of an edited
/// corpus (#2570).
///
/// So the covenant gate skips re-admission ONLY for a GENUINE archival — a
/// gc / `ttl_expired` / `size_gc` / offload / `superseded` / `forget` /
/// operator archive (`explicit` / `archive` / a caller-supplied reason), or a
/// NULL reason — NOT for an `in_place_edit` revision snapshot of a row that
/// is still live. `archive_reason IS NOT ?2` is the NULL-SAFE `IS NOT`
/// operator (a NULL reason is DISTINCT from `'in_place_edit'` ⇒ counted as a
/// genuine archival ⇒ still blocks), never the three-valued `<>`. An id that
/// carries BOTH an `in_place_edit` snapshot AND a genuine archival (edited,
/// then later gc-archived so the live row is gone) still returns `true`, so a
/// truly-archived id is never re-admitted.
///
/// # Errors
///
/// Returns `Err` only on hard SQLite failures.
pub fn memory_is_genuinely_archived(conn: &Connection, memory_id: &str) -> Result<bool> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM archived_memories \
         WHERE id = ?1 AND archive_reason IS NOT ?2)",
        params![memory_id, field_names::ARCHIVE_REASON_IN_PLACE_EDIT],
        |r| r.get(0),
    )?;
    Ok(exists)
}

/// v1.0.0 #2569 — is `memory_id` currently a LIVE row in `memories`?
///
/// A cheap existence probe (no decrypt, unlike [`get`]) the import funnels
/// consult to make a re-import of a row that is ALREADY present an idempotent
/// NO-OP instead of a `UNIQUE constraint failed: memories.id` refusal: the
/// default `ConflictMode::Version` reuses the payload id, so it cannot
/// re-insert an existing id. Runs AFTER the forget/archive covenant gates, so
/// it never governs a forgotten/archived id.
///
/// # Errors
///
/// Returns `Err` only on hard SQLite failures.
pub fn memory_exists(conn: &Connection, memory_id: &str) -> Result<bool> {
    let exists: bool = conn.query_row(SQL_MEMORY_EXISTS, params![memory_id], |r| r.get(0))?;
    Ok(exists)
}

/// v1.0.0 #2569 — does an incoming import row DIVERGE from the row already
/// stored under the same id, in the DURABLE source-of-truth fields?
///
/// Compares ONLY `title` + `content` — NEVER `metadata`: the default import
/// restamp rewrites `metadata.agent_id` (and adds `imported_from_agent_id`),
/// so a metadata compare would report divergence on EVERY faithful
/// self-restore and train operators to ignore the warning (5-agent vote
/// 4d3ea1c5). A `true` result drives a per-row WARNING that the durable row
/// was KEPT and the incoming (differing) copy was NOT applied — the substrate
/// never silently overwrites a live row on the default disposition, and never
/// silently swallows a divergent backup either. To overwrite a diverged row
/// the operator opts into `--on-conflict merge`.
#[must_use]
pub fn imported_row_diverges(existing: &Memory, incoming: &Memory) -> bool {
    existing.title != incoming.title || existing.content != incoming.content
}

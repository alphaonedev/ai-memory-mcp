// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v0.6.3.1 P2 (G4): error returned by `set_embedding` when a write would
/// introduce a new embedding dimensionality into a namespace that has already
/// established one via an earlier write. Surfaced as a typed error so the
/// MCP/HTTP handlers can map it to a 409 Conflict rather than letting cosine
/// silently return 0.0 on every subsequent recall.
#[derive(Debug)]
pub struct EmbeddingDimMismatch {
    pub namespace: String,
    pub established: usize,
    pub attempted: usize,
}

impl std::fmt::Display for EmbeddingDimMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "embedding dim mismatch in namespace '{}': established {}-dim, refused {}-dim write",
            self.namespace, self.established, self.attempted
        )
    }
}

impl std::error::Error for EmbeddingDimMismatch {}

/// Lookup the embedding dimensionality already established for `namespace`.
/// Returns `Ok(None)` when no row in that namespace has an embedding yet.
///
/// # Errors
///
/// Returns the underlying SQLite error.
pub fn namespace_embedding_dim(conn: &Connection, namespace: &str) -> Result<Option<usize>> {
    // Use the v17 idx_memories_ns_dim partial index.
    let dim: Option<i64> = conn
        .query_row(
            "SELECT embedding_dim FROM memories \
             WHERE namespace = ?1 AND embedding_dim IS NOT NULL \
             LIMIT 1",
            params![namespace],
            |r| r.get(0),
        )
        .ok();
    Ok(dim.and_then(|d| usize::try_from(d).ok()))
}

/// Count rows whose stored `embedding_dim` does not match what the BLOB
/// contains (or where the column is missing while a BLOB exists). Surfaced
/// in `Stats::dim_violations` and consumed by P7 doctor.
///
/// # Errors
///
/// Returns the underlying SQLite error.
pub fn dim_violations(conn: &Connection) -> Result<u64> {
    // The expression `length(embedding)` returns the BLOB length; we map
    // legacy (no-header) payloads to `length/4` and headed (v17+) payloads
    // to `(length-1)/4` because length parity tells us which form is on
    // disk. Both forms must match the declared `embedding_dim` column.
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM memories \
             WHERE embedding IS NOT NULL \
               AND length(embedding) >= 4 \
               AND ( \
                   embedding_dim IS NULL \
                   OR ( \
                       (length(embedding) % 4 = 0 AND embedding_dim != length(embedding)/4) \
                       OR (length(embedding) % 4 = 1 AND embedding_dim != (length(embedding)-1)/4) \
                       OR (length(embedding) % 4 NOT IN (0,1)) \
                   ) \
               )",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    Ok(u64::try_from(n).unwrap_or(0))
}

/// #1595/#1598 — the single embedding-UPDATE statement (headed blob +
/// declared dim), shared by [`set_embedding`], [`set_embeddings_batch`]
/// and [`set_embeddings_batch_reembed`] so the write shape cannot
/// drift between the checked and replace-semantics writers.
/// #2167 — the vector, its declared dim, AND its embedding-space provenance
/// token travel together in ONE statement (M-PARAMETER-CONSISTENCY), so a row
/// can never hold a vector from one space and a stamp from another.
pub(super) const SQL_UPDATE_EMBEDDING_WITH_DIM: &str =
    "UPDATE memories SET embedding = ?1, embedding_dim = ?2, embedding_space = ?3 WHERE id = ?4";
/// Empty-vector sibling of [`SQL_UPDATE_EMBEDDING_WITH_DIM`]: #8907 I-3 —
/// "no vector" is SQL NULL only (never a header-only BLOB); dim and space
/// are NULLed with it — no vector, no provenance.
pub(super) const SQL_UPDATE_EMBEDDING_NULL_DIM: &str = "UPDATE memories SET embedding = NULL, embedding_dim = NULL, embedding_space = NULL WHERE id = ?1";

/// v1.0.0 #3085 — SQL fragment that selects a row carrying a vector with NO
/// provenance.
///
/// The canonical no-provenance stamp is SQL `NULL`. The EMPTY STRING is its
/// corrupt twin: `''` is not a fingerprint any embedder can mint (a
/// fingerprint is a non-empty hash token), yet it is NON-NULL, so it silently
/// slipped past every `embedding_space IS NULL` heal predicate while the #2167
/// recall gate (`AND embedding_space = <active_fp>`) still excluded the row —
/// permanently non-recallable AND unhealable. `migrate`'s Phase-3 embedding
/// copy could mint exactly that state before #3085 (`space.unwrap_or_default()`
/// mapped a NULL-space source vector to `""`).
///
/// Two halves of the fix:
/// 1. [`reject_unattributed_embedding_space`] makes a NEW `''` stamp
///    structurally impossible on every write funnel (fail closed).
/// 2. Every provenance-read predicate treats `''` as NULL-equivalent (this
///    fragment), so an ALREADY-poisoned corpus heals through the SAME
///    adoption / stamp-only / backfill paths that heal a legacy NULL corpus.
///
/// Recall is deliberately NOT widened: an unattributed row stays excluded
/// from semantic scoring until it is healed (degrade, never wrong results).
pub const SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED: &str =
    "(embedding_space IS NULL OR embedding_space = '')";

/// v1.0.0 #3085 — refuse an EMPTY `embedding_space` stamp on a write that
/// carries a vector.
///
/// A vector's space stamp is load-bearing provenance: the #2167 recall gate
/// scores a row ONLY when its stamp equals the live embedder's fingerprint.
/// An empty stamp is neither a real fingerprint nor the NULL that every heal
/// path recognises, so persisting one strands the row outside BOTH — the
/// silent, permanent recall loss #3085 documents. There is no legitimate
/// caller: every production writer stamps `Embed::space_fingerprint()`, which
/// is never empty. Fail CLOSED at the funnel rather than letting a future
/// caller re-mint the corrupt state.
///
/// A caller that genuinely has no provenance to record must CLEAR the vector
/// (which NULLs the stamp with it) or leave the row unembedded so the backfill
/// sweep re-derives it from the durable text — never write `''`.
///
/// # Errors
///
/// Returns an error naming `op` when `space` is empty or whitespace-only.
pub fn reject_unattributed_embedding_space(op: &str, space: &str) -> Result<()> {
    if space.trim().is_empty() {
        anyhow::bail!(
            "{op}: refusing to stamp an EMPTY embedding_space on a vector (#3085). \
             An empty stamp is not a fingerprint and is not NULL, so the row would be \
             excluded from recall AND from every re-embed/heal scan — permanent, silent \
             semantic-recall loss. Pass the live embedder's space fingerprint, or leave \
             the row unembedded so the backfill re-derives it from the durable text."
        );
    }
    Ok(())
}

/// Store an embedding vector for a memory.
///
/// v0.6.3.1 P2 — writes are now headed with the magic byte (`encode_embedding_blob`)
/// and the namespace's first established dim is enforced. A dim mismatch
/// returns a typed [`EmbeddingDimMismatch`] surfaced as a 409 by the handler
/// layer. The same call also persists `embedding_dim` so future stats /
/// doctor passes don't re-derive from BLOB length.
///
/// # Errors
///
/// Returns [`EmbeddingDimMismatch`] (boxed via anyhow) when the embedding's
/// dimensionality differs from what the namespace established, or the
/// underlying SQLite error on failure. An empty `embedding` clears the vector
/// to SQL NULL (#8907 I-3). Unconditional: a re-embed of a row another
/// writer can change uses [`embed_cas::write_embedding`] with a snapshot.
pub fn set_embedding(conn: &Connection, id: &str, embedding: &[f32], space: &str) -> Result<()> {
    embed_cas::write_embedding(conn, id, embedding, space, None).map(drop)
}

/// v0.7.0 Wave-2 A5 (issue #853) — batched embedding writer.
///
/// Writes a slice of `(id, embedding)` pairs inside a single SQLite
/// transaction. Equivalent to calling [`set_embedding`] in a loop, but
/// collapses N `UPDATE` round-trips (N implicit commits in autocommit
/// mode) into one transaction commit, which is the dominant cost on
/// SQLite WAL when N grows past a handful of rows.
///
/// Dim-invariant policy matches [`set_embedding`]:
/// * Empty embeddings are written as `embedding_dim = NULL` (legacy
///   degenerate-case parity).
/// * Per-namespace established dim is checked once per namespace
///   (cached in-flight) and any pair whose embedding length conflicts
///   returns an `EmbeddingDimMismatch` error — the whole transaction
///   rolls back so callers never see a partial commit. The mismatch
///   carries the FIRST offending pair's namespace/established/attempted
///   triple (consistent with the single-row path).
///
/// Returns the number of rows updated (rows whose `id` was not found in
/// the `memories` table are silently skipped — same as [`set_embedding`],
/// where `UPDATE … WHERE id = ?` returns `Ok(0)` and the function still
/// returns `Ok(())`).
///
/// **Boot backfill use:** [`crate::mcp::run_mcp_server`] calls this in
/// fixed-size chunks (see `DEFAULT_EMBED_BACKFILL_BATCH_SIZE`) so the
/// embedder produces vectors in parallel-friendly bursts and the
/// SQLite commit cost amortises across the batch.
///
/// # Errors
///
/// * Returns [`EmbeddingDimMismatch`] (boxed via anyhow) if any pair's
///   embedding dim disagrees with the namespace-established dim. The
///   transaction is rolled back; no rows are mutated.
/// * Returns the underlying SQLite error on transaction/prepare/execute
///   failure.
pub fn set_embeddings_batch(
    conn: &mut Connection,
    entries: &[(String, Vec<f32>)],
    space: &str,
) -> Result<usize> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    if entries.is_empty() {
        return Ok(0);
    }
    // #3085 — fail closed on an unattributed stamp before ANY row is written
    // (the whole batch shares one space per #2167 M-PARAMETER-CONSISTENCY).
    // Degenerate all-empty batches NULL the stamp with the vector and are
    // exempt, matching `set_embedding`'s legacy empty-vector arm.
    if entries.iter().any(|(_, v)| !v.is_empty()) {
        reject_unattributed_embedding_space("set_embeddings_batch", space)?;
    }

    // Lookup table: id -> namespace. Needed up-front because we want
    // to amortise the dim-check across a batch by resolving namespaces
    // in a single query rather than one query per row.
    let mut ns_by_id: HashMap<String, Option<String>> = HashMap::with_capacity(entries.len());
    {
        let mut stmt = conn.prepare("SELECT namespace FROM memories WHERE id = ?1")?;
        for (id, _) in entries {
            if ns_by_id.contains_key(id) {
                continue;
            }
            // Fable #3237 item 8 — a lookup fault must not skip the
            // per-namespace dim invariant (`.ok()` treated every error
            // as "no namespace"). Missing row → None (update will
            // affect 0); any other rusqlite error propagates.
            let ns: Option<String> = match stmt.query_row(params![id], |r| r.get(0)) {
                Ok(ns) => ns,
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };
            ns_by_id.insert(id.clone(), ns);
        }
    }

    // Per-namespace established dim, cached so we only hit the
    // namespace_embedding_dim path once per distinct namespace in the
    // batch (the cache is intra-batch — the namespace's established
    // dim is immutable within this call's transaction window).
    let mut ns_dim_cache: HashMap<String, Option<usize>> = HashMap::new();

    // BEGIN IMMEDIATE (#5084, the #2250 class): `namespace_embedding_dim` reads
    // inside the transaction before the UPDATEs, so a DEFERRED upgrade could
    // fail with SQLITE_BUSY_SNAPSHOT (not retried by busy_timeout).
    let tx = crate::storage::connection::WriteTxn::begin(conn)?;
    {
        let mut update = conn.prepare(SQL_UPDATE_EMBEDDING_WITH_DIM)?;
        let mut update_empty = conn.prepare(SQL_UPDATE_EMBEDDING_NULL_DIM)?;

        let mut rows_updated = 0usize;
        for (id, embedding) in entries {
            let attempted = embedding.len();
            if attempted == 0 {
                rows_updated += update_empty.execute(params![id])?;
                continue;
            }
            if let Some(Some(ns)) = ns_by_id.get(id) {
                let established = if let Some(cached) = ns_dim_cache.get(ns) {
                    *cached
                } else {
                    let resolved = namespace_embedding_dim(conn, ns)?;
                    ns_dim_cache.insert(ns.clone(), resolved);
                    resolved
                };
                if let Some(established) = established
                    && established != attempted
                {
                    return Err(EmbeddingDimMismatch {
                        namespace: ns.clone(),
                        established,
                        attempted,
                    }
                    .into());
                }
                // First successful write in a namespace sets the
                // established dim for the rest of this batch — keep
                // the cache in sync so subsequent rows in the same
                // namespace get a fast path AND so any inconsistent
                // pair later in the batch trips the dim check rather
                // than committing.
                if established.is_none() {
                    ns_dim_cache.insert(ns.clone(), Some(attempted));
                }
            }
            let bytes = crate::embeddings::encode_embedding_blob(embedding);
            let dim_i64 = i64::try_from(attempted).unwrap_or(i64::MAX);
            // #2167 — all vectors in a batch are minted by the live embedder
            // in one process, so ONE space stamps the whole batch.
            rows_updated += update.execute(params![bytes, dim_i64, space, id])?;
        }

        drop(update);
        drop(update_empty);
        tx.commit()?;
        Ok(rows_updated)
    }
}

/// Load an embedding vector for a memory. Returns None if not set.
///
/// v0.6.3.1 P2 — tolerant of legacy unheaded payloads (raw LE f32, length
/// `4n`) and v17 headed payloads (`0x01` + `4n` bytes). Anything else returns
/// an error so the caller can surface a typed corruption signal.
///
/// # Errors
///
/// Returns [`EmbeddingFormatError`](crate::embeddings::EmbeddingFormatError)
/// when the on-disk BLOB is malformed.
pub fn get_embedding(conn: &Connection, id: &str) -> Result<Option<Vec<f32>>> {
    use rusqlite::OptionalExtension;
    // #3182 — PROPAGATE. This used to end in `.ok()`, which collapsed EVERY
    // rusqlite failure into `Ok(None)` = "this memory has no embedding". A
    // dropped column, a locked/corrupt DB, or a decode fault therefore read as
    // a benign "unembedded" row — so recall silently degraded to keyword-only
    // and a backfill sweep would happily re-embed rows it could not read. The
    // two states that genuinely mean "no embedding" — NO ROW and a SQL-NULL
    // column — are still `Ok(None)`; everything else is now an error.
    let result: Option<Vec<u8>> = conn
        .query_row(
            "SELECT embedding FROM memories WHERE id = ?1",
            params![id],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten();
    match result {
        Some(bytes) if !bytes.is_empty() => {
            let floats = crate::embeddings::decode_embedding_blob(&bytes)?;
            Ok(Some(floats))
        }
        _ => Ok(None),
    }
}

/// v1.0.0 #2167 (#2181) — [`get_embedding`] plus the row's
/// `embedding_space` provenance token (`None` = SQL NULL / unverified).
///
/// Used by the stored-vs-stored clustering paths
/// (`autonomy::find_consolidation_clusters`, the curator
/// `ConsolidationPass`) so a destructive near-duplicate MERGE decision is
/// never taken on a cross-space cosine: two stored vectors are comparable
/// only when both carry the SAME non-NULL space. A row with no embedding,
/// or a blob that fails to decode, is `None` (blocks the merge for its
/// pair, matching the #1774 missing-embedding-blocks-merge posture).
///
/// # Errors
///
/// Bubbles the rusqlite error from the row read or a blob-decode error.
pub fn get_embedding_with_space(
    conn: &Connection,
    id: &str,
) -> Result<Option<(Vec<f32>, Option<String>)>> {
    let result: Option<(Option<Vec<u8>>, Option<String>)> = conn
        .query_row(
            "SELECT embedding, embedding_space FROM memories WHERE id = ?1",
            params![id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .ok();
    match result {
        Some((Some(bytes), space)) if !bytes.is_empty() => {
            let floats = crate::embeddings::decode_embedding_blob(&bytes)?;
            Ok(Some((floats, space)))
        }
        _ => Ok(None),
    }
}

/// #1910 — batched sibling of [`get_embedding`], mirroring [`get_many`]:
/// resolve the stored embedding vector for every id in `ids` with a single
/// `... WHERE id IN (?,?,…)` SELECT (chunked at 500) instead of one round-trip
/// per id. The #1692 checked-cosine recompute in the semantic recall phase used
/// to call `get_embedding` per surviving HNSW hit INSIDE the DB-lock hot path,
/// re-introducing the N+1 pattern the #981 `get_many` batching had killed; this
/// restores the single-round-trip-per-recall property.
///
/// Rows with a NULL / empty embedding, or a blob that fails to decode, are
/// simply absent from the map (never an error): the caller falls back to the
/// HNSW distance-derived cosine for a missing id, matching the pre-batch
/// per-hit `get_embedding` error/None arm.
///
/// v1.0.0 #2167 — the value carries the row's `embedding_space`
/// provenance token (`None` = SQL NULL) alongside the decoded vector so
/// the #1692 HNSW-hit recompute site (§3.2) can gate every candidate
/// through [`crate::embeddings::Embedder::cosine_similarity_space_checked`]
/// in the same single-round-trip the #1910 batch already pays.
pub fn get_embeddings_many(
    conn: &Connection,
    ids: &[String],
) -> Result<HashMap<String, (Vec<f32>, Option<String>)>> {
    let mut out: HashMap<String, (Vec<f32>, Option<String>)> = HashMap::with_capacity(ids.len());
    if ids.is_empty() {
        return Ok(out);
    }
    const CHUNK: usize = 500;
    for chunk in ids.chunks(CHUNK) {
        let placeholders = std::iter::repeat("?")
            .take(chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT id, embedding, embedding_space FROM memories WHERE id IN ({placeholders})"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<Vec<u8>>>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        for r in rows {
            let (id, bytes, space) = r?;
            if let Some(bytes) = bytes
                && !bytes.is_empty()
                && let Ok(floats) = crate::embeddings::decode_embedding_blob(&bytes)
            {
                out.insert(id, (floats, space));
            }
        }
    }
    Ok(out)
}

/// Get all memory IDs that are missing embeddings.
///
/// #1579 B6 (F5.6): unbounded — materialises every `(id, title,
/// content)` triple in one `Vec`, which on a large backlog is the
/// whole corpus in memory. Hot loops (the embed-backfill sweep) should
/// use [`get_unembedded_ids_batch`] and drain in bounded passes; this
/// variant remains for callers that need the full snapshot semantics.
pub fn get_unembedded_ids(conn: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT id, title, content FROM memories WHERE embedding IS NULL{}",
        *crate::visibility::SQL_AND_NOT_SUBSTRATE
    ))?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(Into::into)
}

/// #1579 B6 (F5.6) — bounded variant of [`get_unembedded_ids`].
///
/// Returns at most `limit` `(id, title, content)` triples so the
/// caller's materialisation is bounded by its batch size (the
/// `AI_MEMORY_EMBED_BACKFILL_BATCH` resolver semantics) instead of the
/// whole unembedded backlog. There is deliberately NO OFFSET: rows
/// that gain an embedding drop out of the `embedding IS NULL`
/// predicate, so callers drain by re-fetching until the returned batch
/// is empty (or stops shrinking — rows whose embedding persistently
/// fails stay at the head of the scan).
pub fn get_unembedded_ids_batch(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<(String, String, String)>> {
    // Free-function path has no store instance: a fresh amort walks
    // this call (correct isolation; the SAL adapter uses
    // [`get_unembedded_ids_batch_amortised`] for the O(1) tick).
    let amort = crate::storage::embed_skip::EmbedSkipAmortisation::new();
    get_unembedded_ids_batch_amortised(conn, limit, &amort)
}

/// v1.0.0 #3345 — the ONE embeddable-row projection + predicate the bounded
/// backfill scans share.
///
/// Three call sites (the `LIMIT`-only batch and both keyset-cursor shapes)
/// previously spelled the #1779 envelope-bearing projection and the
/// `embedding IS NULL` + not-skipped predicate out longhand. Collapsing them
/// means the projection and the two exclusion gates — #3344's remembered-
/// unembeddable markers and #3345's substrate-namespace posture — cannot drift
/// apart between the three shapes, which is precisely how a gate gets added to
/// two of three scans and silently keeps paying on the third.
///
/// `extra` is spliced after the shared predicate and carries whatever cursor /
/// ordering / `LIMIT` clause the caller needs.
fn unembedded_scan_sql(extra: &str) -> String {
    format!(
        "SELECT id, title, content, encrypted_envelope, metadata FROM memories \
         WHERE embedding IS NULL{skipped}{substrate} {extra}",
        skipped = crate::storage::embed_skip::SQL_AND_NOT_SKIPPED,
        substrate = *crate::visibility::SQL_AND_NOT_SUBSTRATE,
    )
}

/// #3344 — SAL-adapter twin of [`get_unembedded_ids_batch`] that
/// amortises the stale-marker walk on the **store instance** so two
/// stores in one process cannot share a timer.
pub fn get_unembedded_ids_batch_amortised(
    conn: &Connection,
    limit: usize,
    amort: &crate::storage::embed_skip::EmbedSkipAmortisation,
) -> Result<Vec<(String, String, String)>> {
    // #1779 — pull encrypted_envelope + metadata so encrypted rows are
    // decrypted (or skipped) before embedding; see `resolve_embeddable_content`.
    // #3344 — drop stale skip markers BEFORE the NOT IN filter so a restored
    // key is retried this pass, then exclude remembered-unembeddable ids.
    crate::storage::embed_skip::prepare_scan_sqlite(conn, amort);
    let mut stmt = conn.prepare_cached(&unembedded_scan_sql("LIMIT ?1"))?;
    let rows = stmt.query_map(params![limit], embeddable_row_mapper)?;
    let raw = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(resolve_embeddable_rows(conn, raw))
}

/// #1595 — keyset-paginated variant of [`get_unembedded_ids_batch`].
///
/// Returns at most `limit` `(id, title, content)` triples whose `id`
/// sorts strictly AFTER `after_id` (or from the start when `None`),
/// in `id` order. The resilient backfill sweep advances its cursor
/// past every processed row — embedded OR skipped — so a poison row
/// (over-context-length content, transient embedder fault) can no
/// longer pin the scan head and starve the rest of the backlog (the
/// pre-fix `LIMIT`-only fetch re-returned persistently-failing rows
/// forever, and the no-progress guard then stopped the whole sweep
/// with 0 rows backfilled).
///
/// Two distinct prepared shapes (with / without the cursor predicate)
/// rather than the non-sargable `(?1 IS NULL OR id > ?1)` form, per
/// the v55/v56 sargability discipline.
///
/// # Errors
///
/// Returns the underlying SQLite error.
pub fn get_unembedded_ids_batch_after(
    conn: &Connection,
    after_id: Option<&str>,
    limit: usize,
) -> Result<EmbeddableScan> {
    // One-shot callers (CLI pages, tests): a fresh amort walks this call.
    // The live MCP tick uses [`get_unembedded_ids_batch_after_amortised`].
    let amort = crate::storage::embed_skip::EmbedSkipAmortisation::new();
    get_unembedded_ids_batch_after_amortised(conn, after_id, limit, &amort)
}

/// #3344 — MCP-backfill twin of [`get_unembedded_ids_batch_after`].
///
/// Amortises the stale-marker walk on the **caller-owned** timer so two
/// consecutive ticks are O(1) after the first walk. Keep the un-amortised
/// free function for one-shot callers.
///
/// # Errors
///
/// Returns the underlying SQLite error.
pub fn get_unembedded_ids_batch_after_amortised(
    conn: &Connection,
    after_id: Option<&str>,
    limit: usize,
    amort: &crate::storage::embed_skip::EmbedSkipAmortisation,
) -> Result<EmbeddableScan> {
    // #1779 — pull encrypted_envelope + metadata so encrypted rows are
    // decrypted (or skipped) before embedding; see `resolve_embeddable_content`.
    crate::storage::embed_skip::prepare_scan_sqlite(conn, amort);
    let raw = if let Some(after) = after_id {
        let mut stmt =
            conn.prepare_cached(&unembedded_scan_sql("AND id > ?1 ORDER BY id LIMIT ?2"))?;
        let rows = stmt.query_map(params![after, limit], embeddable_row_mapper)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        let mut stmt = conn.prepare_cached(&unembedded_scan_sql("ORDER BY id LIMIT ?1"))?;
        let rows = stmt.query_map(params![limit], embeddable_row_mapper)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    Ok(resolve_embeddable_scan(conn, raw))
}

/// #1779 — `query_map` row mapper for the embedding-fetch SELECTs that now
/// also pull `encrypted_envelope` + `metadata`:
/// `(id, title, content, envelope, metadata_json)`.
type EmbeddableRawRow = (String, String, String, Option<Vec<u8>>, String);
fn embeddable_row_mapper(row: &rusqlite::Row<'_>) -> rusqlite::Result<EmbeddableRawRow> {
    Ok((
        row.get::<_, String>(0)?,
        row.get::<_, String>(1)?,
        row.get::<_, String>(2)?,
        row.get::<_, Option<Vec<u8>>>(3)?,
        row.get::<_, String>(4)?,
    ))
}

/// #1779 — map raw embedding-fetch rows to `(id, title, content)`, decrypting
/// encrypted-at-rest rows and SKIPPING (omitting) any whose envelope won't
/// decrypt. See [`resolve_embeddable_content`].
fn resolve_embeddable_rows(
    conn: &Connection,
    raw: Vec<EmbeddableRawRow>,
) -> Vec<(String, String, String)> {
    resolve_embeddable_scan(conn, raw).rows
}

/// v1.0.0 #2336 (FBL-24) — one page of an embedding scan, carrying the
/// RAW-fetch cursor + the decrypt-skip count ALONGSIDE the resolved rows.
///
/// The #1779 decrypt-or-skip filter runs BEFORE the sweep callers used to
/// compute their keyset cursor and their empty-chunk break, so a whole
/// batch of undecryptable rows returned an EMPTY resolved chunk that the
/// loops read as end-of-corpus — terminating the sweep early with a
/// SUCCESS report and never scanning past the poison window (the exact
/// #1595 starvation class the cursor fix closed), while decrypt-skips
/// were absent from every outcome count. Callers now advance from
/// [`EmbeddableScan::raw_last_id`], break only when the RAW fetch was
/// empty, and fold [`EmbeddableScan::decrypt_skipped`] into their skip
/// totals.
#[derive(Debug, Default)]
pub struct EmbeddableScan {
    /// Decrypt-resolved `(id, title, plaintext)` triples, ready to embed.
    pub rows: Vec<(String, String, String)>,
    /// Last id of the RAW fetch (before the decrypt filter) — the keyset
    /// cursor. `None` ⇔ the raw fetch was empty ⇔ end of corpus.
    pub raw_last_id: Option<String>,
    /// Rows omitted because their envelope failed to decrypt (#1779).
    pub decrypt_skipped: usize,
}

/// #2336 — resolve a raw fetch into an [`EmbeddableScan`] (rows +
/// raw-cursor + decrypt-skip count).
fn resolve_embeddable_scan(conn: &Connection, raw: Vec<EmbeddableRawRow>) -> EmbeddableScan {
    let raw_last_id = raw.last().map(|(id, ..)| id.clone());
    let mut rows: Vec<(String, String, String)> = Vec::with_capacity(raw.len());
    let mut decrypt_skipped = 0usize;
    for (id, title, content, envelope, metadata_json) in raw {
        let agent_id = crate::storage::embed_skip::agent_id_from_metadata_json(&metadata_json);
        match resolve_embeddable_content(&id, content, envelope, &metadata_json) {
            Some(resolved) => {
                let doc = crate::embeddings::embedding_document(&title, &resolved);
                if crate::embeddings::oversize_embed_reason(doc.len()).is_some() {
                    crate::storage::embed_skip::record_sqlite_best_effort(
                        conn,
                        &id,
                        &agent_id,
                        crate::storage::embed_skip::EmbedSkipReason::Oversize,
                    );
                    decrypt_skipped += 1;
                } else {
                    rows.push((id, title, resolved));
                }
            }
            None => {
                crate::storage::embed_skip::record_sqlite_best_effort(
                    conn,
                    &id,
                    &agent_id,
                    crate::storage::embed_skip::EmbedSkipReason::Undecryptable,
                );
                decrypt_skipped += 1;
            }
        }
    }
    EmbeddableScan {
        rows,
        raw_last_id,
        decrypt_skipped,
    }
}

/// #1779 — resolve the embeddable plaintext for a backfill / reembed row.
/// At-rest-encrypted rows store the empty placeholder in `content` (the
/// plaintext lives in `encrypted_envelope`); embedding the placeholder would
/// yield a title-only vector and — under `set_embeddings_batch*` REPLACE
/// semantics — overwrite a good store-time embedding corpus-wide. Returns
/// `Some(plaintext)` for unencrypted rows (verbatim) and encrypted rows that
/// decrypt; returns `None` (caller SKIPS — no embedding write) when an
/// envelope is present but won't decrypt (e.g. key absent), failing loud
/// rather than degrading the vector (mirrors the #1593 fail-loud-skip
/// embedder posture). agent_id is read from the row's `metadata.agent_id`.
///
/// `pub(crate)` since #2317: the postgres SAL `list_unembedded` scan
/// shares this resolver so the pg serve-boot backfill never embeds the
/// at-rest seal placeholder (one decrypt-or-skip SSOT, no per-backend
/// drift).
pub(crate) fn resolve_embeddable_content(
    id: &str,
    content: String,
    envelope: Option<Vec<u8>>,
    metadata_json: &str,
) -> Option<String> {
    match envelope {
        None => Some(content),
        Some(env) => {
            let agent_id = serde_json::from_str::<serde_json::Value>(metadata_json)
                .ok()
                .as_ref()
                .and_then(|m| m.get("agent_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            match crate::encryption::open_content(&env, &agent_id) {
                Ok(plaintext) => Some(plaintext),
                Err(e) => {
                    tracing::warn!(
                        memory_id = %id,
                        error = %e,
                        "embed: skipping encrypted row whose envelope failed to decrypt — \
                         embedding its empty placeholder would overwrite a good store-time \
                         embedding (#1779)"
                    );
                    None
                }
            }
        }
    }
}

/// #1598 — keyset-paginated scan over ALL live memories (embedded or
/// not), optionally namespace-filtered, for the `ai-memory reembed`
/// full-corpus sweep. Same cursor semantics as
/// [`get_unembedded_ids_batch_after`]: at most `limit` `(id, title,
/// content)` triples with `id` strictly after `after_id`, in `id`
/// order. Four distinct prepared shapes (namespace × cursor) keep the
/// scan sargable (v55/v56 discipline).
///
/// # Errors
///
/// Returns the underlying SQLite error.
pub fn get_memory_texts_batch(
    conn: &Connection,
    namespace: Option<&str>,
    after_id: Option<&str>,
    limit: usize,
    exclude_space: Option<&str>,
) -> Result<EmbeddableScan> {
    // #1779 — also pull `encrypted_envelope` + `metadata` so at-rest-encrypted
    // rows (where `content` holds the empty placeholder and the plaintext lives
    // in the envelope) are DECRYPTED before embedding. Embedding the
    // placeholder yields a title-only vector, and `set_embeddings_batch_reembed`
    // REPLACE semantics would then overwrite the good store-time embedding
    // corpus-wide. A row whose envelope fails to decrypt (e.g. key absent) is
    // SKIPPED with a WARN rather than embedded as a degraded placeholder —
    // mirrors the #1593 fail-loud-skip embedder posture.
    //
    // #2167 S7 — `exclude_space` (Some when `reembed --skip-current-space`):
    // `embedding_space IS NOT ?` is SQLite's null-safe `IS DISTINCT FROM`, so a
    // resumed sweep skips rows ALREADY at the target space while still re-
    // embedding every foreign / NULL / non-target row (the incremental heal).
    // Built as ordered positional binds (dynamic predicate set → not
    // `prepare_cached`, which is fine on the batched reembed sweep).
    let mut sql = String::from(
        "SELECT id, title, content, encrypted_envelope, metadata FROM memories WHERE 1 = 1",
    );
    let mut binds: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    if let Some(ns) = namespace {
        sql.push_str(SQL_FRAGMENT_AND_NAMESPACE_EQ);
        binds.push(Box::new(ns.to_string()));
    }
    if let Some(after) = after_id {
        sql.push_str(" AND id > ?");
        binds.push(Box::new(after.to_string()));
    }
    if let Some(space) = exclude_space {
        sql.push_str(" AND embedding_space IS NOT ?");
        binds.push(Box::new(space.to_string()));
    }
    let amort = crate::storage::embed_skip::EmbedSkipAmortisation::new();
    crate::storage::embed_skip::prepare_scan_sqlite(conn, &amort);
    sql.push_str(crate::storage::embed_skip::SQL_AND_NOT_SKIPPED);
    // v1.0.0 #3345 — a corpus-wide `ai-memory reembed` was 97% curator
    // self-reports on the certified f1 tier: every one of them a paid
    // embedding call for a row no ambient read path can return (#3348).
    // Naming the namespace is the opt-in, exactly as it is for reads — so
    // `reembed --namespace _curator/reports` still heals that namespace on
    // purpose, while the unscoped sweep no longer pays for it by default.
    if !crate::visibility::substrate_namespace_requested(namespace) {
        sql.push_str(&crate::visibility::SQL_AND_NOT_SUBSTRATE);
    }
    sql.push_str(" ORDER BY id LIMIT ?");
    binds.push(Box::new(i64::try_from(limit).unwrap_or(i64::MAX)));
    let mut stmt = conn.prepare(&sql)?;
    let bind_refs: Vec<&dyn rusqlite::ToSql> =
        binds.iter().map(std::convert::AsRef::as_ref).collect();
    let rows = stmt.query_map(bind_refs.as_slice(), embeddable_row_mapper)?;
    let raw = rows.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(resolve_embeddable_scan(conn, raw))
}

/// v1.0.0 #2167 §5/§7 — outcome of `reembed --stamp-only`, the explicit
/// operator attestation path that stamps embedded NULL-space rows with the
/// active fingerprint WITHOUT re-embedding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StampOnlyReport {
    /// Rows stamped `NULL → active_fp`.
    pub stamped: usize,
    /// The DISTINCT dims of embedded NULL-space rows that do NOT match the
    /// active dim; non-empty ⇒ the attestation was REFUSED (stamped = 0).
    pub refused_dims: Vec<i64>,
}

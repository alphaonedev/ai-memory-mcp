// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// v1.0.0 #2167 §5/§7 — `reembed --stamp-only`: attest that the embedded
/// NULL-space rows are ALREADY the active model, stamping
/// `embedding_space = <active_fp>` WITHOUT re-embedding.
///
/// This is the strict-mode / [G2]-blocked operator's ONLY unattested-to-
/// attested path (auto-adoption [`adopt_legacy_embedding_space`] refuses in
/// those postures). It is fail-closed: it REFUSES (stamps NOTHING, returns
/// the offending dims) unless the FULL dim census of embedded NULL-space
/// rows matches `active_dim` — a mixed-dim NULL population cannot be safely
/// attested to one space. On success it stamps every embedded NULL-space row
/// whose dim matches. Scope is the LIVE corpus (`memories`); archived rows
/// self-heal on restore (§8).
///
/// # Errors
///
/// Bubbles the rusqlite error from the census probe or the UPDATE.
pub fn stamp_embedding_space_attested(
    conn: &Connection,
    namespace: Option<&str>,
    active_fp: &str,
    active_dim: usize,
) -> Result<StampOnlyReport> {
    let active_dim_i64 = i64::try_from(active_dim).unwrap_or(i64::MAX);
    // Census the dims of embedded NULL-space rows (a NULL embedding_dim on an
    // embedded row is itself a mismatch → treated as refusal via COALESCE(-1)).
    let mut census = conn.prepare(&format!(
        "SELECT DISTINCT COALESCE(embedding_dim, -1) FROM memories \
         WHERE embedding IS NOT NULL AND {}{}",
        SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED,
        if namespace.is_some() {
            " AND namespace = ?1"
        } else {
            ""
        }
    ))?;
    let dims: Vec<i64> = match namespace {
        Some(ns) => census
            .query_map(params![ns], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<_>>()?,
        None => census
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<_>>()?,
    };
    let refused_dims: Vec<i64> = dims.into_iter().filter(|&d| d != active_dim_i64).collect();
    if !refused_dims.is_empty() {
        return Ok(StampOnlyReport {
            stamped: 0,
            refused_dims,
        });
    }
    let stamped = match namespace {
        Some(ns) => conn.execute(
            &format!(
                "UPDATE memories SET embedding_space = ?1 \
                 WHERE embedding IS NOT NULL AND {SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED} \
                   AND embedding_dim = ?2 AND namespace = ?3"
            ),
            params![active_fp, active_dim_i64, ns],
        )?,
        None => conn.execute(
            &format!(
                "UPDATE memories SET embedding_space = ?1 \
                 WHERE embedding IS NOT NULL AND {SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED} \
                   AND embedding_dim = ?2"
            ),
            params![active_fp, active_dim_i64],
        )?,
    };
    Ok(StampOnlyReport {
        stamped,
        refused_dims: Vec::new(),
    })
}

/// #1598 — REPLACE-semantics sibling of [`set_embeddings_batch`] for
/// the `ai-memory reembed` vector-space migration.
///
/// Identical single-transaction write shape, but it deliberately does
/// NOT enforce the per-namespace established-dim invariant: re-embed
/// is exactly the tool that migrates a namespace from one model/dim to
/// another, so mid-run the namespace legitimately holds mixed dims
/// (the H7 recall read-guards skip dim-mismatched vectors during the
/// transition, and the sweep converges every row to the target dim).
/// Every other caller MUST keep using [`set_embeddings_batch`] — the
/// G4 invariant is what stops a misconfigured writer from silently
/// zeroing cosine scores.
///
/// Returns the number of rows updated (unknown ids are skipped, same
/// as the checked sibling).
///
/// # Errors
///
/// Returns the underlying SQLite transaction / statement error.
pub fn set_embeddings_batch_reembed(
    conn: &mut Connection,
    entries: &[(String, Vec<f32>)],
    space: &str,
) -> Result<usize> {
    if entries.is_empty() {
        return Ok(0);
    }
    // #3085 — the G4-bypass replace writer is still a REAL vector write; an
    // unattributed stamp here would strand the whole re-embedded corpus.
    if entries.iter().any(|(_, v)| !v.is_empty()) {
        reject_unattributed_embedding_space("set_embeddings_batch_reembed", space)?;
    }
    // BEGIN IMMEDIATE (#5084): write-first (the plan read precedes the
    // transaction), but one rule for every write path.
    let tx = crate::storage::connection::WriteTxn::begin(conn)?;
    let mut rows_updated = 0usize;
    {
        let mut update = conn.prepare(SQL_UPDATE_EMBEDDING_WITH_DIM)?;
        let mut update_empty = conn.prepare(SQL_UPDATE_EMBEDDING_NULL_DIM)?;
        for (id, embedding) in entries {
            if embedding.is_empty() {
                // #8907 I-3 — the clear is SQL NULL, as in `set_embedding`.
                rows_updated += update_empty.execute(params![id])?;
            } else {
                let bytes = crate::embeddings::encode_embedding_blob(embedding);
                let dim_i64 = i64::try_from(embedding.len()).unwrap_or(i64::MAX);
                // #2167 — RE-STAMP the target fingerprint atomically as the
                // sanctioned G4-bypass replaces each vector (§7): interruption
                // is safe by construction (only consistently-stamped rows are
                // scorable at every intermediate state).
                rows_updated += update.execute(params![bytes, dim_i64, space, id])?;
            }
        }
    }
    tx.commit()?;
    Ok(rows_updated)
}

/// v1.0.0 #3124 (R4) — which rows a [`reown`] rewrites.
///
/// The pre-#3124 `claim_unowned: bool` hid a trap (F1 in the #3124 pre-read):
/// `--claim-unowned` rewrote EVERY row in the namespace, owned rows included,
/// so running it to claim legacy rows silently took rows from their real
/// owners. The three selections are now named.
///
/// v1.0.0 #3694 — the DEFAULT is the narrowest selection, `OnlyUnowned`. The
/// historical default (`Owned`: every row that has an owner, i.e. rows taken
/// from OTHER agents) is reached only by the explicit `--take-owned` flag.
/// `All` has no CLI flag any more (`--claim-unowned` is a hard error naming
/// the two replacements); it remains a store-level selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReownSelect {
    /// Rows that already carry a (non-empty) `agent_id` — any current owner.
    /// The historical default; since #3694 only `--take-owned` selects it.
    Owned,
    /// ONLY unstamped rows (missing / JSON null / `""` `agent_id` — the ONE
    /// #3124 definition). Never touches a row that has an owner. The remedy
    /// `ai-memory doctor` names for the unstamped-owner census. The default
    /// since #3694: a destructive command's default is its narrowest action.
    #[default]
    OnlyUnowned,
    /// Every row in scope, owned or not (claim-all). No CLI flag reaches it
    /// since #3694.
    All,
}

impl ReownSelect {
    /// Stable wire token (JSON report + audit payload).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owned => "owned",
            Self::OnlyUnowned => "only_unowned",
            Self::All => "all",
        }
    }
}

/// v1.0.0 #3694 — one row a [`reown`] sweep selected: its id and the owner it
/// is taken FROM (`None` for an unstamped row). The report carries the SET,
/// not only the count, so an operator can see that the wrong row moved.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReownChange {
    /// The memory id.
    pub id: String,
    /// The prior `metadata.agent_id`; `None` when the row was unstamped.
    pub from: Option<String>,
}

/// v1.0.0 #3694 — the most `changes` entries a [`ReownReport`] lists; the
/// remainder is counted in `changes_omitted`, never silently dropped. The
/// per-owner `owners` map is never capped (distinct owners are few).
pub const REOWN_REPORT_MAX_CHANGES: usize = 200;

/// v0.8.0 #1709/#1720 WS-B B2 — outcome of a [`reown`] sweep.
///
/// `matched` is the number of rows the namespace + ownership filter
/// selected; `rewritten` is the number actually written (`0` under a
/// dry-run, otherwise `== matched` unless a concurrent writer changed a
/// row's stamp between the plan `SELECT` and the `UPDATE`, which share one
/// `WHERE`).
/// `dry_run` echoes the requested mode so the CLI / JSON envelope can
/// render the right verb without re-deriving it; `select` echoes which
/// rows were in scope (#3124 R4).
///
/// v1.0.0 #3694 — `owners` (prior owner -> rows taken from it, stamped rows
/// only) and `changes` (the first [`REOWN_REPORT_MAX_CHANGES`] selected rows
/// with the owner each is taken from; `changes_omitted` counts the rest) name
/// the SET on both backends, on a dry run too, so a seizing run can be
/// refused with the owners it would take.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReownReport {
    /// Rows selected by the namespace + ownership filter.
    pub matched: usize,
    /// Rows whose `metadata.agent_id` was rewritten (0 on dry-run).
    pub rewritten: usize,
    /// Whether this was a dry-run (count only, no write).
    pub dry_run: bool,
    /// Which rows the sweep selected (#3124 R4).
    #[serde(default)]
    pub select: ReownSelect,
    /// Prior owner -> number of selected rows taken from it (#3694). Unstamped
    /// rows are not listed here (`matched - sum(owners)` is that count).
    #[serde(default)]
    pub owners: std::collections::BTreeMap<String, usize>,
    /// The first [`REOWN_REPORT_MAX_CHANGES`] selected rows (#3694).
    #[serde(default)]
    pub changes: Vec<ReownChange>,
    /// Selected rows beyond the `changes` cap (#3694).
    #[serde(default)]
    pub changes_omitted: usize,
}

/// v1.0.0 #3694 — fold one selected row into the report's set fields, shared
/// by both backends so the two reports agree row for row.
pub fn reown_plan_push(report: &mut ReownReport, id: String, from: Option<String>) {
    report.matched = report.matched.saturating_add(1);
    if let Some(owner) = from.as_deref().filter(|o| !o.is_empty()) {
        let n = report.owners.entry(owner.to_string()).or_insert(0);
        *n = n.saturating_add(1);
    }
    if report.changes.len() < REOWN_REPORT_MAX_CHANGES {
        report.changes.push(ReownChange {
            id,
            from: from.filter(|o| !o.is_empty()),
        });
    } else {
        report.changes_omitted = report.changes_omitted.saturating_add(1);
    }
}

/// v1.0.0 #3124 (R4) — the audit payload for one non-dry-run reown: the
/// scope, the new owner, the selection and the count. Identity + counts only —
/// never row content. Shared by both backends so the chain rows agree.
#[must_use]
pub fn reown_audit_payload(
    namespace: Option<&str>,
    to_id: &str,
    select: ReownSelect,
    rewritten: usize,
) -> String {
    format!(
        "{}|{}|{to_id}|{}|{rewritten}",
        crate::signed_events::event_types::MEMORY_REOWNED,
        namespace.unwrap_or(REOWN_ALL_NAMESPACES_TOKEN),
        select.as_str()
    )
}

/// The namespace token recorded for an `--all-namespaces` reown.
pub const REOWN_ALL_NAMESPACES_TOKEN: &str = "*";

/// v0.8.0 #1709/#1720 WS-B B2 — rewrite `metadata.agent_id` (the NHI
/// ownership stamp) on the memories in **exactly** `namespace` (or, with
/// `namespace = None`, every namespace — `--all-namespaces`, #3124 R4) to
/// `to_id`, establishing durable ownership BEFORE an operator turns on
/// `scope=private` visibility filtering or `AI_MEMORY_UNSTAMPED_MUTATION=refuse`.
///
/// Semantics (documented in the CLI `--help`):
/// - Target rows are the EXACT-namespace match (`namespace = ?ns`), not
///   the namespace subtree — predictable + safe for an admin migration.
/// - `select` ([`ReownSelect`]): `Owned` (default) rewrites rows that
///   already carry an `agent_id`; `OnlyUnowned` rewrites ONLY unstamped rows
///   and never an owned one; `All` rewrites every row in scope.
/// - `dry_run`: COUNT the matched rows, write NOTHING, return
///   `rewritten = 0`.
///
/// Only `metadata.agent_id` is touched (`json_set` of the single key) —
/// every other metadata key is preserved, and the `agent_id_idx`
/// generated column re-projects the new owner automatically. #3124 R4: each
/// rewritten row's `version` is bumped and `updated_at` stamped (so a
/// replicated copy sees the change under LWW, and If-Match writers observe
/// it), and ONE `memory.reowned` signed-chain row attributed to `actor` is
/// appended IN THE SAME TRANSACTION (identity + counts only). The write is
/// refused under record-stop. `to_id` is validated via
/// [`crate::validate::validate_agent_id`] so a malformed owner can never be
/// written.
///
/// Idempotent in effect: a second run rewrites the same rows to the same id
/// (it bumps `version` again and records a second audit row).
///
/// # Errors
///
/// - `to_id` fails [`crate::validate::validate_agent_id`].
/// - record-stop is engaged.
/// - the underlying `COUNT` / `UPDATE` / audit append fails (the whole
///   sweep rolls back — a reown without its trace is not worth having).
pub fn reown(
    conn: &Connection,
    namespace: Option<&str>,
    to_id: &str,
    select: ReownSelect,
    dry_run: bool,
    actor: &str,
) -> Result<ReownReport> {
    crate::validate::validate_agent_id(to_id)
        .map_err(|e| anyhow::anyhow!("reown: invalid --to agent_id: {e}"))?;
    if !dry_run {
        crate::storage::record_stop::gate_storage_conn(conn)?;
    }

    let owner_filter = match select {
        ReownSelect::All => String::new(),
        ReownSelect::Owned => " AND json_extract(metadata, '$.agent_id') IS NOT NULL \
             AND json_extract(metadata, '$.agent_id') != ''"
            .to_string(),
        ReownSelect::OnlyUnowned => format!(
            " AND {}",
            crate::identity::owner_stamp::sqlite_unstamped_predicate("metadata")
        ),
    };
    // COUNT binds the namespace as ?1; the UPDATE binds ?1 = to_id,
    // ?2 = now, ?3 = namespace.
    let (plan_ns, update_ns) = if namespace.is_some() {
        ("namespace = ?1", "namespace = ?3")
    } else {
        ("1 = 1", "1 = 1")
    };

    // #3694 — plan the SET (id + prior owner), not only the count, so the
    // report names what moved and from whom; ids are kept only up to the
    // report cap, the rest is counted.
    let plan_sql = format!(
        "SELECT id, json_extract(metadata, '$.agent_id') FROM memories \
         WHERE {plan_ns}{owner_filter} ORDER BY id"
    );
    let mut report = ReownReport {
        matched: 0,
        rewritten: 0,
        dry_run,
        select,
        ..ReownReport::default()
    };
    {
        let mut stmt = conn.prepare(&plan_sql)?;
        let mut rows = match namespace {
            Some(ns) => stmt.query(params![ns])?,
            None => stmt.query([])?,
        };
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let from: Option<String> = row.get(1)?;
            reown_plan_push(&mut report, id, from);
        }
    }

    if dry_run {
        return Ok(report);
    }

    let write_txn = connection::WriteTxn::begin(conn)?;
    let result = (|| -> Result<usize> {
        let now = Utc::now().to_rfc3339();
        let update_sql = format!(
            "UPDATE memories \
             SET metadata = json_set(metadata, '$.agent_id', ?1), \
                 version = MIN(version, 9223372036854775806) + 1, updated_at = ?2 \
             WHERE {update_ns}{owner_filter}"
        );
        let rewritten = match namespace {
            Some(ns) => conn.execute(&update_sql, params![to_id, now, ns])?,
            None => conn.execute(&update_sql, params![to_id, now])?,
        };
        let action_kind = crate::signed_events::event_types::MEMORY_REOWNED;
        let payload = reown_audit_payload(namespace, to_id, select, rewritten);
        let ph = crate::signed_events::payload_hash(payload.as_bytes());
        let cause = crate::signed_events::compute_cause_hash(
            actor,
            action_kind,
            namespace.unwrap_or(REOWN_ALL_NAMESPACES_TOKEN),
            &payload,
        );
        let event = crate::signed_events::SignedEvent::with_daemon_signature(
            ph,
            actor.to_string(),
            action_kind.to_string(),
            now,
            Some(&cause),
        );
        // #7241 - the anchor is emitted when `write_txn` commits.
        let anchor = crate::signed_events::append_signed_event_no_tx(conn, &event)?;
        escalation_deferral::defer_audit_anchor(conn, anchor);
        Ok(rewritten)
    })();
    let rewritten = match result {
        Ok(n) => {
            write_txn.commit()?;
            n
        }
        Err(e) => {
            write_txn.rollback();
            return Err(e);
        }
    };
    tracing::warn!(
        target: "ai_memory::reown",
        namespace = namespace.unwrap_or(REOWN_ALL_NAMESPACES_TOKEN),
        to = %to_id,
        select = select.as_str(),
        rewritten,
        actor = %actor,
        "reown: an operator re-stamped metadata.agent_id; a memory.reowned signed-chain row \
         was appended in the same transaction (#3124)"
    );
    report.rewritten = rewritten;
    Ok(report)
}

/// #1598 — `(total_rows, rows_with_embeddings)` for the reembed
/// dry-run plan, optionally namespace-filtered. `COUNT(embedding)`
/// counts non-NULL values, so the missing count is the difference.
///
/// # Errors
///
/// Returns the underlying SQLite error.
pub fn embedding_coverage(conn: &Connection, namespace: Option<&str>) -> Result<(u64, u64)> {
    let (total, embedded): (i64, i64) = if let Some(ns) = namespace {
        conn.query_row(
            "SELECT COUNT(*), COUNT(embedding) FROM memories WHERE namespace = ?1",
            params![ns],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?
    } else {
        conn.query_row("SELECT COUNT(*), COUNT(embedding) FROM memories", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
    };
    Ok((
        u64::try_from(total).unwrap_or(0),
        u64::try_from(embedded).unwrap_or(0),
    ))
}

/// #1598 — distinct embedding dimensionalities currently stored,
/// optionally namespace-filtered, for the reembed pre-flight banner
/// (the loud "old dims vs target dim" disclosure before a vector-space
/// migration). Prefers the declared `embedding_dim` column and falls
/// back to deriving from the BLOB length for legacy rows — `4n+1`
/// bytes is the v17 headed form (`(len-1)/4` floats), `4n` the
/// legacy unheaded form (`len/4`), mirroring [`dim_violations`].
///
/// # Errors
///
/// Returns the underlying SQLite error.
pub fn distinct_embedding_dims(conn: &Connection, namespace: Option<&str>) -> Result<Vec<usize>> {
    const DIM_EXPR: &str = "COALESCE(embedding_dim, \
         CASE WHEN length(embedding) % 4 = 1 THEN (length(embedding)-1)/4 \
              ELSE length(embedding)/4 END)";
    let collect = |stmt: &mut rusqlite::Statement<'_>,
                   params: &[&dyn rusqlite::ToSql]|
     -> Result<Vec<usize>> {
        let rows = stmt.query_map(params, |r| r.get::<_, i64>(0))?;
        Ok(rows
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .filter_map(|d| usize::try_from(d).ok())
            .collect())
    };
    if let Some(ns) = namespace {
        let mut stmt = conn.prepare(&format!(
            "SELECT DISTINCT {DIM_EXPR} AS dim FROM memories \
             WHERE embedding IS NOT NULL AND namespace = ?1 ORDER BY dim"
        ))?;
        collect(&mut stmt, &[&ns])
    } else {
        let mut stmt = conn.prepare(&format!(
            "SELECT DISTINCT {DIM_EXPR} AS dim FROM memories \
             WHERE embedding IS NOT NULL ORDER BY dim"
        ))?;
        collect(&mut stmt, &[])
    }
}

/// v1.0.0 #2167 §6 — corpus census over the per-row `embedding_space`
/// provenance token (schema v84). Mirrors [`distinct_embedding_dims`]:
/// returns each distinct `embedding_space` value present among
/// embedded rows paired with its row count, `NULL` (legacy/unverified)
/// carried as `None`. The boot census (§6) diffs this against the
/// active fingerprint to WARN on a heterogeneous corpus and name the
/// heal commands; `ai-memory doctor` prints it as a table. Ordered so
/// the output is deterministic.
///
/// # Errors
///
/// Bubbles the rusqlite error from the aggregate query.
pub fn distinct_embedding_spaces(
    conn: &Connection,
    namespace: Option<&str>,
) -> Result<Vec<(Option<String>, u64)>> {
    let collect = |stmt: &mut rusqlite::Statement<'_>,
                   params: &[&dyn rusqlite::ToSql]|
     -> Result<Vec<(Option<String>, u64)>> {
        let rows = stmt.query_map(params, |r| {
            let space: Option<String> = r.get(0)?;
            let count: i64 = r.get(1)?;
            Ok((space, count))
        })?;
        Ok(rows
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .map(|(space, count)| (space, u64::try_from(count).unwrap_or(0)))
            .collect())
    };
    if let Some(ns) = namespace {
        let mut stmt = conn.prepare(
            "SELECT embedding_space, COUNT(*) AS c FROM memories \
             WHERE embedding IS NOT NULL AND namespace = ?1 \
             GROUP BY embedding_space ORDER BY embedding_space IS NOT NULL, embedding_space",
        )?;
        collect(&mut stmt, &[&ns])
    } else {
        let mut stmt = conn.prepare(
            "SELECT embedding_space, COUNT(*) AS c FROM memories \
             WHERE embedding IS NOT NULL \
             GROUP BY embedding_space ORDER BY embedding_space IS NOT NULL, embedding_space",
        )?;
        collect(&mut stmt, &[])
    }
}

/// v1.0.0 #2167 §5 — one-time boot ADOPTION of legacy NULL-space rows.
///
/// Stamps `embedding_space = <active_fp>` onto every embedded row that
/// carries NO provenance yet (`embedding_space IS NULL`) AND whose
/// dimensionality matches the active embedder (`embedding_dim =
/// <active_dim>`), on both `memories` and `archived_memories`. Returns
/// the number of `memories` rows stamped.
///
/// **The rule is guarded (§5 safety proof — both guards required):**
/// - **[G1]** the caller invokes this ONLY when
///   [`crate::hnsw::strict_embed_model_match_enabled`] is OFF (a strict
///   operator demands explicit `reembed --stamp-only` attestation, so
///   auto-adoption never runs).
/// - **[G2]** NO differently-stamped row exists: if ANY embedded row
///   already carries a NON-NULL `embedding_space` that differs from
///   `active_fp`, the corpus has demonstrated multi-space history and
///   this function REFUSES (returns `Ok(0)`, stamps nothing) — those
///   NULL rows stay `UnverifiedSpace`-excluded until `reembed`.
///
/// Why safe (preserve this proof — it is the §5 invariant):
/// 1. **No-nuke:** first post-upgrade boot with unchanged config stamps
///    every dim-matching row → recall identical to pre-v84.
/// 2. **Post-swap catch:** after a same-dim model swap, [G2] sees the
///    now-differently-stamped rows and blocks re-adoption; §3 excludes
///    the foreign rows; §6 census WARNs.
/// 3. **Monotone detectability:** only writes NULL→fp, never overwrites
///    a stamp, so any recorded provenance survives forever.
/// 4. **Residual window bounded:** adoption mis-stamps ONLY when NO
///    provenance exists on either side (the pre-v84 permanent status
///    quo); it converts that permanently-undetectable state into a
///    one-shot, loudly-logged assumption, healable by `reembed`.
/// 5. **Mixed-history refusal [G2]:** where the corpus proves
///    multi-space history, refuse and stay fail-closed.
///
/// Idempotent + marker-free: post-adoption `{embedding NOT NULL, space
/// NULL}` is structurally empty (every write funnel stamps; §8 restore
/// NULLs the vector together with the stamp), so re-runs are no-ops.
///
/// # Errors
///
/// Bubbles the rusqlite error from the guard probe or the UPDATE.
pub fn adopt_legacy_embedding_space(
    conn: &Connection,
    active_fp: &str,
    active_dim: usize,
) -> Result<usize> {
    // [G2] — refuse if any embedded row already carries a DIFFERENT
    // stamp (a corpus with demonstrated multi-space history never
    // auto-adopts; its NULL rows stay excluded until explicit
    // attestation).
    let mismatched: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM memories \
         WHERE embedding_space IS NOT NULL AND embedding_space != '' \
           AND embedding_space != ?1)",
        params![active_fp],
        |r| r.get(0),
    )?;
    if mismatched != 0 {
        tracing::warn!(
            active_space = %active_fp,
            "embedding-space adoption REFUSED: corpus has demonstrated multi-space \
             history ([G2]); NULL-space rows stay excluded until `ai-memory reembed` \
             or `ai-memory reembed --stamp-only`"
        );
        return Ok(0);
    }
    let dim_i64 = i64::try_from(active_dim).unwrap_or(i64::MAX);
    // Stamp NULL→fp for dim-matching embedded rows on BOTH tables. The
    // archived twin keeps archive→restore round-trips in-space lossless.
    let stamped = conn.execute(
        &format!(
            "UPDATE memories SET embedding_space = ?1 \
             WHERE embedding IS NOT NULL AND {SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED} \
               AND embedding_dim = ?2"
        ),
        params![active_fp, dim_i64],
    )?;
    let _archived = conn.execute(
        &format!(
            "UPDATE archived_memories SET embedding_space = ?1 \
             WHERE embedding IS NOT NULL AND {SQL_FRAGMENT_EMBEDDING_SPACE_UNATTRIBUTED} \
               AND embedding_dim = ?2"
        ),
        params![active_fp, dim_i64],
    )?;
    if stamped > 0 {
        tracing::warn!(
            adopted_rows = stamped,
            space = %active_fp,
            "embedding-space adoption stamped {stamped} legacy NULL-space row(s) with the \
             active fingerprint (§5 one-time boot adoption)"
        );
    } else {
        tracing::info!(
            space = %active_fp,
            "embedding-space adoption ran: no legacy NULL-space dim-matching rows to stamp"
        );
    }
    Ok(stamped)
}

/// v1.0.0 #2167 §5 + §6 — the shared boot maintenance run at every
/// site that constructs an [`crate::embeddings::Embedder`] with DB
/// access (daemon serve boot, MCP `run_mcp_server` init, CLI recall).
/// Runs in the load-bearing ORDER embedder→adopt→census (the caller
/// seeds the vector index AFTER this returns):
/// 1. **§5 adoption** — unless strict mode
///    ([`crate::hnsw::strict_embed_model_match_enabled`], [G1]) is on,
///    stamp legacy NULL-space dim-matching rows with `active_fp` (the
///    [G2]-guarded [`adopt_legacy_embedding_space`]).
/// 2. **§6 census** — diff [`distinct_embedding_spaces`] against
///    `active_fp`; emit ONE loud WARN naming the per-space counts + the
///    heal commands when any non-active / NULL space carries rows.
///
/// Best-effort + idempotent: it swallows errors into a WARN (a
/// read-only / locked DB makes it a no-op, never an abort — recall then
/// treats NULL/foreign rows as excluded, which is safe + degraded).
pub fn embedding_space_boot_maintenance(conn: &Connection, active_fp: &str, active_dim: usize) {
    // §5 adoption — [G1] strict off.
    if crate::hnsw::strict_embed_model_match_enabled() {
        tracing::info!(
            active_space = %active_fp,
            "#2167: strict embed-model-match mode ON — skipping legacy NULL-space adoption \
             ([G1]); attest with `ai-memory reembed --stamp-only` or heal with `ai-memory reembed`"
        );
    } else if let Err(e) = adopt_legacy_embedding_space(conn, active_fp, active_dim) {
        tracing::warn!(
            err = %e,
            "#2167: embedding-space boot adoption failed (best-effort); legacy NULL-space \
             rows stay excluded from semantic recall until reembed"
        );
    }
    // §6 census — loud WARN on any heterogeneity.
    match distinct_embedding_spaces(conn, None) {
        Ok(census) => {
            let mut reembed_pending: u64 = 0;
            let mut foreign_or_null: Vec<String> = Vec::new();
            for (space, count) in &census {
                let is_active = space.as_deref() == Some(active_fp);
                if !is_active {
                    reembed_pending = reembed_pending.saturating_add(*count);
                    let label = space.as_deref().unwrap_or("<null/unverified>");
                    foreign_or_null.push(format!("{label}={count}"));
                }
            }
            if reembed_pending > 0 {
                tracing::warn!(
                    active_space = %active_fp,
                    reembed_pending,
                    census = %foreign_or_null.join(", "),
                    "#2167 embedding-space census: {reembed_pending} embedded row(s) are NOT in \
                     the active space [{}] — they are excluded from semantic scoring (still \
                     keyword-recallable). Heal with `ai-memory reembed` (re-derive from text) or \
                     `ai-memory reembed --stamp-only` (attest matching-dim rows)",
                    foreign_or_null.join(", ")
                );
            }
        }
        Err(e) => {
            tracing::warn!(err = %e, "#2167: embedding-space boot census query failed");
        }
    }
}

/// #1579 B3 — count of rows carrying a stored embedding. Cheap probe
/// (no blob decode, no row materialisation) used by the CLI recall
/// path to decide whether a one-shot invocation should pay the HNSW
/// graph-construction cost at all (see
/// [`crate::hnsw::CLI_HNSW_BUILD_MIN_ENTRIES`]).
///
/// # Errors
///
/// Bubbles the rusqlite error from the COUNT query.
pub fn count_embedded_memories(conn: &Connection) -> Result<i64> {
    conn.query_row(crate::SQL_COUNT_EMBEDDED_MEMORIES, [], |row| row.get(0))
        .map_err(Into::into)
}

/// Get all stored embeddings as (id, embedding) pairs for building the HNSW index.
///
/// v0.6.3.1 P2 — uses the magic-byte tolerant decoder. Rows whose BLOB is
/// malformed are logged and skipped (the alternative — bailing the entire
/// HNSW build — would take the whole semantic-search surface offline for one
/// corrupt row).
///
/// v1.0.0 #2167 §3.3 layer 1 — the HNSW seed set is filtered to the
/// ACTIVE embedding space in SQL (`AND embedding_space = ?1`): a
/// foreign-fingerprint vector never enters the ANN index in the first
/// place, so it can never be an ANN candidate. NULL-space rows are also
/// excluded (SQL `NULL = ?1` is false) — after §5 boot adoption a
/// dim-matching NULL row would already have been stamped active, so a
/// surviving NULL row is a genuinely-unverified vector that must not be
/// indexed. The §1 partial index keeps this cheap.
///
/// # v1.0.0 [#2606] — the seed set is filtered by DIM as well
///
/// The space fingerprint is `<model_id>#<prefix_scheme>` and
/// [DELIBERATELY excludes the dimension](crate::embeddings::Embedder::space_fingerprint)
/// — sound for its original consumer (the federation receive lane, which
/// carries a companion `receiver_dim == se.dim` gate) but NOT for this one,
/// where no companion gate existed. The dim for a given model id is
/// CONFIG-determined (`[embeddings].dim` / `AI_MEMORY_EMBED_DIM` selecting a
/// Matryoshka truncation), so the same model at 768 and at 3072 stamps the
/// IDENTICAL fingerprint. A space-only filter therefore admitted BOTH
/// populations and the claim above — "a foreign vector can never be an ANN
/// candidate" — did not hold: `hnsw::cosine_distance` falls through to
/// `a.iter().zip(b.iter())` under the tolerant default (#114), silently
/// comparing the shared prefix, so out-of-space rows out-ranked true
/// neighbours inside the `ann_limit` cutoff and were then dropped by the
/// fail-closed full-dim rescoring — a silent recall LOSS (degrade, never a
/// wrong result).
///
/// `active_dim` closes it structurally. This is a pure NARROWING of an
/// already-filtered set — it cannot admit anything new — and it is applied
/// twice on purpose:
///
/// * in SQL, on the two byte-lengths the blob format allows for `active_dim`
///   (`1 + 4n` headed since v17, bare `4n` legacy — see
///   [`crate::embeddings::decode_embedding_blob`]), so the mismatched rows are
///   never even read; and
/// * in Rust after decoding, which is AUTHORITATIVE — the decoder is the SSOT
///   for what a blob actually contains, and a length arithmetic bug must not
///   be able to widen the set.
///
/// The filter is on the BLOB, deliberately, not on the `memories.embedding_dim`
/// column: that column is nullable and legacy rows predate it, so
/// `AND embedding_dim = ?` would silently DROP correctly-sized legacy vectors
/// from the index — trading this recall loss for a different one. A byte
/// length cannot be stale with respect to the bytes it measures.
///
/// **Named residual.** This restores layer 1 for the boot/rebuild SEED. The
/// LIVE `VectorIndex::insert` path keeps its own dim guard behind
/// `AI_MEMORY_REQUIRE_DIM_MATCH` (#1005 G4), which is default-OFF; flipping
/// that default is #2606's F3 and rides a WARN cycle in v1.x rather than
/// being smuggled in here. Until then a mixed-dim corpus can still re-admit a
/// foreign-dim vector between rebuilds, and every rebuild sweeps it back out.
///
/// [#2606]: https://github.com/alphaonedev/ai-memory-mcp/issues/2606
///
/// # Errors
///
/// Bubbles the rusqlite error from the seed query.
pub fn get_all_embeddings(
    conn: &Connection,
    active_space: &str,
    active_dim: usize,
) -> Result<Vec<(String, Vec<f32>)>> {
    let mut stmt = conn.prepare(
        "SELECT id, embedding FROM memories \
         WHERE embedding IS NOT NULL AND embedding_space = ?1 \
           AND (length(embedding) = ?2 OR length(embedding) = ?3)",
    )?;
    // The two legal encodings of an `active_dim`-wide vector. `i64` because
    // that is what SQLite's `length()` yields; saturating because a
    // nonsensical dim must produce an EMPTY seed set, never a wrapped length
    // that happens to match some other population.
    let payload_len = i64::try_from(active_dim)
        .unwrap_or(i64::MAX)
        .saturating_mul(4);
    let headed_len = payload_len.saturating_add(1);
    let rows = stmt.query_map(params![active_space, headed_len, payload_len], |row| {
        let id: String = row.get(0)?;
        let bytes: Vec<u8> = row.get(1)?;
        Ok((id, bytes))
    })?;
    let mut entries = Vec::new();
    let mut dim_mismatch: u64 = 0;
    for row in rows {
        let (id, bytes) = row?;
        if bytes.is_empty() {
            continue;
        }
        match crate::embeddings::decode_embedding_blob(&bytes) {
            // #2606 — the AUTHORITATIVE dim gate: the decoder, not byte
            // arithmetic, decides what the blob holds.
            Ok(floats) if floats.len() == active_dim => entries.push((id, floats)),
            Ok(floats) => {
                dim_mismatch = dim_mismatch.saturating_add(1);
                tracing::debug!(
                    memory_id = %id,
                    stored_dim = floats.len(),
                    active_dim,
                    "#2606: excluding a same-space vector of a different dimension from the \
                     HNSW seed set (it would only be compared prefix-truncated, then dropped \
                     by the full-dim rescoring)"
                );
            }
            Err(e) => {
                tracing::warn!(
                    memory_id = %id,
                    error = %e,
                    "skipping memory with malformed embedding BLOB during HNSW build"
                );
            }
        }
    }
    if dim_mismatch > 0 {
        tracing::warn!(
            active_space = %active_space,
            active_dim,
            dim_mismatch,
            "#2606: {dim_mismatch} row(s) carry the ACTIVE embedding-space fingerprint at a \
             DIFFERENT vector dimension and were excluded from the ANN index. The fingerprint \
             omits the dim, so a config-only dim change mints this state silently. Recall \
             degrades (fewer semantic candidates), it is never wrong. Heal with \
             `ai-memory reembed`."
        );
    }
    Ok(entries)
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Row-attestation streaming reader, verifier, seal advancement, and snapshot checks.

use anyhow::{Context as _, Result};
use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, OptionalExtension, params};

use super::{
    ATTEST_FN, REFUSE_SEAL_UNREADABLE, SignerSource, UNSIGNED_CUTOVER_SQL, attest_call, cell_of,
    refusal, row_attest_read_context, select_all_attestations_sql, trigger_sql,
};
use crate::storage::row_attest::anchor::{AnchorLoad, TrustAnchor};
use crate::storage::row_attest::seal::{self, SealRecord, SealState};
use crate::storage::row_attest::{
    Attestation, CanonicalRow, Cell, FORMAT_VERSION, FORMAT_VERSION_V1, LiveRow, Op, Outcome,
    Report, STORE_ROW_TABLE, TABLES, TABLES_V1, TableSpec, ZERO_DIGEST, encode_key,
    memory_id_of_key, row_digest, v1_row_digest_from_v2_cells,
};

/// #10112 (R-10) — advance the anchored seal strictly under `anchor_dir` after
/// recovery commits and the anchor swap completes (never reads or writes any
/// ambient `from_key_dir()` path outside `anchor_dir`).
pub fn advance_seal_after_recovery(conn: &Connection, anchor_dir: &std::path::Path) -> Result<()> {
    let db = seal::db_of(conn);
    let rec = seal_marks(conn)?;
    let explicit_anchor = TrustAnchor::load_dir(anchor_dir);
    let Some(path) = seal::path_for(&explicit_anchor, db.as_deref()) else {
        anyhow::bail!(
            "row attestation seal (#10112 R-10): anchor directory {} is not anchored after swap",
            anchor_dir.display()
        );
    };
    seal::advance(&path, &rec).map_err(|e| e.context("row attestation seal (#10112 R-10)"))?;
    Ok(())
}

/// #10112 (R-6) — check whether the anchored seal under `anchor_dir` already
/// covers the database's current `row_attestations` marks.
pub fn seal_is_current(conn: &Connection, anchor_dir: &std::path::Path) -> Result<bool> {
    let db = seal::db_of(conn);
    let explicit_anchor = TrustAnchor::load_dir(anchor_dir);
    let Some(path) = seal::path_for(&explicit_anchor, db.as_deref()) else {
        return Ok(false);
    };
    let rec = seal_marks(conn)?;
    match seal::read(&path) {
        SealState::Sealed(existing) => Ok(existing.high_water >= rec.high_water
            && rec
                .heads
                .iter()
                .all(|(t, s)| existing.heads.get(t).copied().unwrap_or(0) >= *s)),
        SealState::NotSealed => Ok(false),
        SealState::Unreadable { path, why } => {
            anyhow::bail!(
                "{} ({}: {why})",
                refusal(REFUSE_SEAL_UNREADABLE),
                path.display()
            );
        }
    }
}

/// #10087, #10088: record in the anchor that the file behind `conn` is
/// armed, at the marks it holds now. Only once the signing committed
/// (inside a caller's transaction a rollback could undo it, so nothing is
/// written there); a failure refuses the arm.
///
/// # Errors
///
/// The attestation read, an unreadable seal or a seal write failure.
pub(in crate::storage::row_attest) fn seal_at_arm(
    conn: &Connection,
    seal_file: Option<&std::path::Path>,
) -> Result<()> {
    if let Some(path) = seal_file
        && conn.is_autocommit()
    {
        seal::advance(path, &seal_marks(conn)?)
            .map_err(|e| e.context("row attestation seal (#10087)"))?;
    }
    Ok(())
}

/// The seal marks of every attestation in `conn`: #10116, the
/// [`SealRecord::add`] fold over one streamed read (no Vec; equal to
/// [`SealRecord::of`] over the same rows).
///
/// # Errors
///
/// Surfaces the query failure or a row that does not decode.
pub(in crate::storage::row_attest) fn seal_marks(conn: &Connection) -> Result<SealRecord> {
    let mut rec = SealRecord::default();
    stream_attestations(conn, &select_all_attestations_sql(), [], &mut |a| {
        rec.add(&a)
    })?;
    Ok(rec)
}

/// Whether [`sign_cutovers`] has nothing to sign or refuse on `conn`: no
/// cutover lacks a signature and the seal is not unreadable. Its stripped
/// and sealed-unsigned refusals and its signing loop all match only
/// `signature IS NULL` cutovers. A read error answers `false`, which keeps
/// the write-transaction path (fail closed).
pub(super) fn cutovers_all_signed(conn: &Connection, sealed: &SealState) -> bool {
    if matches!(sealed, SealState::Unreadable { .. }) {
        return false;
    }
    matches!(
        conn.query_row(UNSIGNED_CUTOVER_SQL, [], |r| r.get::<_, String>(0))
            .optional(),
        Ok(None)
    )
}

pub(super) fn register(conn: &Connection, source: SignerSource) -> Result<()> {
    conn.create_scalar_function(ATTEST_FN, -1, FunctionFlags::SQLITE_UTF8, move |ctx| {
        let args: Vec<Cell> = (0..ctx.len()).map(|i| cell_of(ctx.get_raw(i))).collect();
        // SAFETY: the connection handle is used only inside this call, on
        // the thread that runs the triggering statement, and is not kept.
        #[allow(unsafe_code)]
        let inner = unsafe { ctx.get_connection() }?;
        attest_call(&inner, &source, &args)
            .map_err(|reason| rusqlite::Error::UserFunctionError(reason.into()))?;
        Ok(rusqlite::types::Null)
    })?;
    let store_fmt: Option<i64> = conn
        .query_row(
            "SELECT format_version FROM row_attestations WHERE table_name = ?1 LIMIT 1",
            [STORE_ROW_TABLE],
            |r| r.get(0),
        )
        .optional()?;
    let is_legacy_v1_store = store_fmt == Some(crate::storage::row_attest::FORMAT_VERSION_V1);
    for spec in TABLES {
        // S3-P0-4 (#10830): on an already-armed legacy v1 store, only install
        // triggers on v2-only tables once they have a cutover watermark (the
        // 14 v1 tables always get triggers and upgrade rows smoothly v1 -> v2).
        if is_legacy_v1_store && crate::storage::row_attest::v1_spec_for(spec.table).is_none() {
            let has_cutover: bool = conn
                .query_row(
                    "SELECT 1 FROM row_attestations WHERE table_name = ?1 AND op = 'cutover' LIMIT 1",
                    [spec.table],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !has_cutover {
                continue;
            }
        }
        conn.execute_batch(&trigger_sql(spec))
            .with_context(|| format!("row attestation triggers on {}", spec.table))?;
    }
    Ok(())
}

/// The `row_attestations` columns every attestation read selects, in the
/// order [`att_of_row`] decodes them.
pub(super) const ATT_COLS: &str = "id, table_name, row_key, seq, op, row_digest, prior_digest, agent_id, \
                        key_id, attested_at, format_version, covered_columns, store_id, \
                        table_seq, table_acc, signature, attestation_digest";

fn att_of_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Attestation> {
    Ok(Attestation {
        id: r.get(0)?,
        table: r.get(1)?,
        row_key: r.get(2)?,
        seq: r.get(3)?,
        op: r.get(4)?,
        row_digest: r.get(5)?,
        prior_digest: r.get(6)?,
        agent_id: r.get(7)?,
        key_id: r.get(8)?,
        attested_at: r.get(9)?,
        format_version: r.get(10)?,
        covered_columns: r.get(11)?,
        store_id: r.get(12)?,
        table_seq: r.get(13)?,
        table_acc: r.get(14)?,
        signature: r.get(15)?,
        attestation_digest: r.get(16)?,
    })
}

/// #10116: stream the attestations `sql` selects (its columns are
/// [`ATT_COLS`]) to `f`, one at a time. A row that does not decode ends the
/// read with its error.
fn stream_attestations<P: rusqlite::Params>(
    conn: &Connection,
    sql: &str,
    params: P,
    f: &mut dyn FnMut(Attestation),
) -> Result<()> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    while let Some(r) = rows.next()? {
        crate::storage::row_attest::stream::tick(
            crate::storage::row_attest::stream::Count::AttRead,
        );
        f(att_of_row(r)?);
    }
    Ok(())
}

/// Every `row_attestations` row, by id. Not a verify path (#10116): the
/// verifier streams instead.
///
/// # Errors
///
/// Surfaces the query failure.
pub fn read_attestations(conn: &Connection) -> Result<Vec<Attestation>> {
    crate::storage::row_attest::stream::tick(crate::storage::row_attest::stream::Count::Gather);
    let mut out = Vec::new();
    stream_attestations(conn, &select_all_attestations_sql(), [], &mut |a| {
        out.push(a)
    })?;
    Ok(out)
}

/// #10116: stream every live row of `spec` to `f` as cells in spec order.
///
/// # Errors
///
/// Surfaces the query failure.
pub(super) fn stream_rows(
    conn: &Connection,
    spec: &TableSpec,
    f: &mut dyn FnMut(&[Cell]),
) -> Result<()> {
    let cols = spec
        .cols
        .iter()
        .map(|(c, _)| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {cols} FROM main.\"{}\"", spec.table);
    let ctx = || row_attest_read_context(spec.table);
    let mut stmt = conn.prepare(&sql).with_context(ctx)?;
    let mut rows = stmt.query([]).with_context(ctx)?;
    let mut cells = Vec::with_capacity(spec.cols.len());
    while let Some(r) = rows.next().with_context(ctx)? {
        crate::storage::row_attest::stream::tick(
            crate::storage::row_attest::stream::Count::RowRead,
        );
        cells.clear();
        for i in 0..spec.cols.len() {
            cells.push(cell_of(r.get_ref(i).with_context(ctx)?));
        }
        f(&cells);
    }
    Ok(())
}

/// #10116: the `SQLite` store as a [`crate::storage::row_attest::stream::Source`]: every read
/// is a streaming query, so the verifier holds one row at a time.
struct SqliteSource<'c> {
    conn: &'c Connection,
    /// The defect line of each non-canonical live row (#10092), in read
    /// order (one line per defective row, never one per row).
    non_canonical: Vec<String>,
}

impl crate::storage::row_attest::stream::Source for SqliteSource<'_> {
    type Error = anyhow::Error;

    fn other_atts(&mut self, f: &mut dyn FnMut(&Attestation)) -> Result<()> {
        let marks = vec!["?"; TABLES.len()].join(", ");
        stream_attestations(
            self.conn,
            &format!("SELECT {ATT_COLS} FROM row_attestations WHERE table_name NOT IN ({marks})"),
            rusqlite::params_from_iter(TABLES.iter().map(|s| s.table)),
            &mut |a| f(&a),
        )
    }

    fn table_atts(
        &mut self,
        spec: &'static TableSpec,
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<()> {
        stream_attestations(
            self.conn,
            &format!(
                "SELECT {ATT_COLS} FROM row_attestations WHERE table_name = ?1 \
                 ORDER BY table_seq, id"
            ),
            [spec.table],
            &mut |a| f(&a),
        )
    }

    fn key_chain(
        &mut self,
        spec: &'static TableSpec,
        key: &[u8],
        f: &mut dyn FnMut(&Attestation),
    ) -> Result<()> {
        stream_attestations(
            self.conn,
            &format!(
                "SELECT {ATT_COLS} FROM row_attestations WHERE table_name = ?1 AND row_key = ?2 \
                 AND op <> 'cutover' ORDER BY seq, table_seq, id"
            ),
            params![spec.table, key],
            &mut |a| f(&a),
        )
    }

    fn live_rows(&mut self, spec: &'static TableSpec, f: &mut dyn FnMut(&LiveRow)) -> Result<()> {
        let nc = &mut self.non_canonical;
        stream_rows(self.conn, spec, &mut |cells| {
            // #10092: a row with no canonical form is a defect and matches
            // no attestation (its digest is the zero digest, never signed).
            let digest = match CanonicalRow::parse(spec, cells) {
                Ok(row) => row_digest(&row),
                Err(e) => {
                    nc.push(e.to_string());
                    ZERO_DIGEST
                }
            };
            let v1_digest = v1_row_digest_from_v2_cells(spec, cells);
            f(&LiveRow {
                table: spec.table.to_string(),
                key: encode_key(spec, cells),
                digest,
                v1_digest,
            });
        })
    }

    fn non_canonical(&mut self, f: &mut dyn FnMut(String)) {
        for line in self.non_canonical.drain(..) {
            f(line);
        }
    }

    fn id_high_water(&mut self) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'row_attestations'",
                [],
                |r| r.get(0),
            )
            .optional()?)
    }

    fn finish(&mut self, atts_seen: u64) -> Result<()> {
        let total: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM row_attestations", [], |r| r.get(0))?;
        if u64::try_from(total).ok() != Some(atts_seen) {
            anyhow::bail!("row attestation read covered {atts_seen} of {total} rows");
        }
        Ok(())
    }
}

/// The completeness verifier over a `SQLite` store (C-5).
///
/// # Errors
///
/// Surfaces read failures (a missing `row_attestations` table included);
/// defects in the data are reported in the [`Report`], not as errors.
pub fn verify_sqlite(conn: &Connection) -> Result<Report> {
    let anchor = TrustAnchor::from_key_dir();
    let seal_file = seal::path_for(&anchor, seal::db_of(conn).as_deref());
    let sealed = seal_file
        .as_deref()
        .map_or(SealState::NotSealed, seal::read);
    let (report, marks) = verify_inner(conn, &anchor, &sealed, true)?;
    // #10087: a clean verify moves the seal up to what it verified, so a
    // later rollback of those writes is seen. Not inside a transaction (its
    // rollback could undo what was verified). A write that failed before its
    // rename leaves the seal lower; one whose directory fsync failed (#10214)
    // leaves the higher seal on disk, possibly not durable. Neither turns the
    // verdict into one that should not be, and the warning names which.
    if let Some(path) = seal_file.as_deref()
        && matches!(report.outcome(), Outcome::Clean)
        && conn.is_autocommit()
        && let Err(e) = seal::advance(path, &marks)
    {
        tracing::warn!("{}", seal::advance_failure_warning(&e));
    }
    Ok(report)
}

/// [`verify_sqlite`] against an explicit out-of-database anchor (#10086):
/// the only key source; no key is read from `conn`.
///
/// # Errors
///
/// As [`verify_sqlite`].
pub fn verify_sqlite_with(conn: &Connection, anchor: &AnchorLoad) -> Result<Report> {
    let sealed = seal::state_for(anchor, seal::db_of(conn).as_deref());
    Ok(verify_inner(conn, anchor, &sealed, true)?.0)
}

fn verify_inner(
    conn: &Connection,
    anchor: &AnchorLoad,
    sealed: &SealState,
    enforce_anchor_head_matches_lineage: bool,
) -> Result<(Report, SealRecord)> {
    // #10116: one read snapshot for every streamed query and the closing
    // count (a caller's open transaction is used as is). The read-only
    // snapshot helper is the one #5084 allowlists; nothing here writes.
    crate::governance::policy_version::with_read_snapshot(conn, |conn| {
        let mut src = SqliteSource {
            conn,
            non_canonical: Vec::new(),
        };
        let ctx = crate::storage::row_attest::stream::Ctx {
            anchor,
            memory_id_of_key: &memory_id_of_key,
            seal: sealed,
        };
        let (mut report, marks) = crate::storage::row_attest::stream::run(&mut src, &ctx)?;
        if let AnchorLoad::Anchored(anchored) = anchor {
            // #10112 R-7 / #10160: fail-closed production enforcement linking
            // the out-of-database anchor to verified lineage without collecting
            // `row_attestations` into memory (#10116 streaming invariant).
            let lineage_defects = if enforce_anchor_head_matches_lineage {
                crate::storage::recovery_rebind::verify_anchor_against_lineage_for_store_defects(
                    conn, anchored,
                )?
            } else {
                crate::storage::recovery_rebind::verify_snapshot_signers_against_lineage(
                    conn, anchored,
                )?
            };
            for defect in lineage_defects {
                report.defects.push(defect.clone());
                report.store_defects.push(defect);
            }
        }
        Ok((report, marks))
    })
}

/// Context string attached to cutover-signing errors (#10040, #10207 M1).
pub(super) const CUTOVER_SIGNING_CONTEXT: &str = "row attestation cutover signing (#10040)";

/// Refusal prefix of [`check_snapshot`] (C-7, E-6).
pub const SNAPSHOT_REFUSAL_PREFIX: &str = "row attestation (#10040): snapshot refused because";

/// What [`check_snapshot`] found in a snapshot it accepts.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotVerdict {
    /// Every attestation verified against the out-of-database anchor; the
    /// marks become the restored file's seal once it is published.
    Verified(SealRecord),
    /// No attestation carries a signature and the target holds no seal: a
    /// store no session signer armed, checked for shape alone.
    NeverArmed,
}

/// The restore catalog ratchet (C-7, E-6): a snapshot stamped v103 or later
/// must carry `row_attestations` with its store-identity row and one cutover
/// watermark per attested table. A snapshot in which any attestation is
/// signed, or restored over a `target` the anchor has sealed (#10088: an
/// armed store), must pass the verifier in full against the
/// out-of-database anchor: a removed signature is a defect, never a
/// never-armed store. Only a snapshot with no signature at all, restored over
/// an unsealed target, is checked for shape alone.
///
/// # Errors
///
/// The exact reason, prefixed with [`SNAPSHOT_REFUSAL_PREFIX`].
pub fn check_snapshot(conn: &Connection, target: &std::path::Path) -> Result<SnapshotVerdict> {
    check_snapshot_with(conn, target, &TrustAnchor::from_key_dir())
}

/// [`check_snapshot`] under the loaded `anchor`.
///
/// # Errors
///
/// As [`check_snapshot`].
pub(in crate::storage::row_attest) fn check_snapshot_with(
    conn: &Connection,
    target: &std::path::Path,
    anchor: &AnchorLoad,
) -> Result<SnapshotVerdict> {
    let refuse = |why: &str| anyhow::anyhow!("{SNAPSHOT_REFUSAL_PREFIX} {why}");
    let present: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'row_attestations'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if present.is_none() {
        return Err(refuse("it has no row_attestations table"));
    }
    // #10116 (J2): the shape checks are aggregate queries that decode no
    // attestation, and every path then decodes each attestation exactly
    // once: the verifier on a signed or sealed snapshot, a decode-only pass
    // on a never-armed one (a row that does not decode is an error there
    // too, never a pass). One read snapshot covers every query.
    crate::governance::policy_version::with_read_snapshot(conn, |conn| {
        let (stores, store_fmt): (i64, Option<i64>) = conn.query_row(
            "SELECT COUNT(*), MIN(format_version) FROM row_attestations WHERE table_name = ?1",
            [STORE_ROW_TABLE],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if stores != 1 {
            return Err(refuse(&format!(
                "it holds {stores} store-identity rows, not one"
            )));
        }
        // QUAL-B1 (#10830): legacy FORMAT_VERSION_V1 stores (v1.0.x -> v1.1.0
        // in-place upgrades) carry cutover watermarks for the 14 TABLES_V1
        // tables only, matching `register()` and `stream::run()`. V2 stores
        // require all 24 TABLES cutovers; any unknown format_version fails
        // closed immediately.
        let required_tables = match store_fmt {
            Some(FORMAT_VERSION_V1) => {
                // QUAL-B1 security fix: `__store__` is unsigned, so an attacker
                // must not downgrade a v2 store by flipping `__store__.format_version`
                // to 1 and deleting v2-only tables' attestations. A genuine legacy
                // v1 store never has non-v1 cutover watermarks (zero attestation
                // decodes — preserves #10116 J2).
                let has_non_v1_cutover: bool = conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM row_attestations \
                     WHERE op = ?1 AND format_version <> ?2)",
                    params![Op::Cutover.as_str(), FORMAT_VERSION_V1],
                    |r| r.get(0),
                )?;
                if has_non_v1_cutover {
                    return Err(refuse(
                        "its store-identity row claims format_version 1 but a cutover watermark is not format_version 1",
                    ));
                }
                TABLES_V1
            }
            Some(FORMAT_VERSION) => TABLES,
            other => {
                return Err(refuse(&format!(
                    "its store-identity row has unsupported format_version {other:?}"
                )));
            }
        };
        for spec in required_tables {
            let cut: bool = conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM row_attestations \
                 WHERE table_name = ?1 AND op = ?2)",
                params![spec.table, Op::Cutover.as_str()],
                |r| r.get(0),
            )?;
            if !cut {
                return Err(refuse(&format!("{} has no cutover watermark", spec.table)));
            }
        }
        let target_seal = seal::state_for(anchor, Some(target));
        let any_signed: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM row_attestations WHERE signature IS NOT NULL)",
            [],
            |r| r.get(0),
        )?;
        if !any_signed && target_seal == SealState::NotSealed {
            stream_attestations(conn, &select_all_attestations_sql(), [], &mut |_| {})?;
            return Ok(SnapshotVerdict::NeverArmed);
        }
        // The snapshot is judged on its own marks: restoring an older
        // verified store is an explicit order, and the target's seal is
        // replaced by the snapshot's once it is published.
        snapshot_verdict(conn, anchor, &refuse)
    })
}

/// The verifier's verdict on a signed or sealed snapshot (the one decoding
/// read of [`check_snapshot_with`] on that path).
fn snapshot_verdict(
    conn: &Connection,
    anchor: &AnchorLoad,
    refuse: &dyn Fn(&str) -> anyhow::Error,
) -> Result<SnapshotVerdict> {
    let (report, marks) = verify_inner(conn, anchor, &SealState::NotSealed, false)?;
    match report.outcome() {
        Outcome::Clean => Ok(SnapshotVerdict::Verified(marks)),
        Outcome::Unanchored(why) => {
            // #10086 A-3: a signed snapshot with no out-of-database key
            // cannot be verified; it is refused, never let through.
            Err(refuse(&format!(
                "its row attestations cannot be verified: unanchored ({why})"
            )))
        }
        Outcome::Defective { count, first } => Err(refuse(&format!(
            "its row attestations do not verify ({count} defects; first: {first})"
        ))),
    }
}

/// #10088: a snapshot older than row attestations restored over a `target`
/// the anchor has sealed would publish unsigned state over an armed store
/// (and its cutovers, written unsigned at migration, would look pristine).
///
/// # Errors
///
/// The exact reason, prefixed with [`SNAPSHOT_REFUSAL_PREFIX`], when the
/// target is sealed or its seal cannot be read.
pub fn check_pre_attestation_snapshot(target: &std::path::Path) -> Result<()> {
    let anchor = TrustAnchor::from_key_dir();
    match seal::state_for(&anchor, Some(target)) {
        SealState::NotSealed => Ok(()),
        SealState::Sealed(_) => Err(anyhow::anyhow!(
            "{SNAPSHOT_REFUSAL_PREFIX} it predates row attestations and the target is an \
             armed store (the trust anchor holds its seal); restore it to a new path"
        )),
        SealState::Unreadable { path, why } => Err(anyhow::anyhow!(
            "{SNAPSHOT_REFUSAL_PREFIX} the anchored seal {} of the target cannot be read: {why}",
            path.display()
        )),
    }
}

/// Record a published verified restore in the anchor (#10087): the seal of
/// `target` becomes the snapshot's marks.
///
/// # Errors
///
/// A write failure.
pub fn seal_restored(target: &std::path::Path, rec: &SealRecord) -> Result<()> {
    let anchor = TrustAnchor::from_key_dir();
    match seal::path_for(&anchor, Some(target)) {
        Some(path) => seal::replace(&path, rec),
        None => Ok(()),
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L3 SQLite link-restore write funnel lifted from
//! `src/portability/link_restore.rs` so `store::sqlite` (L3) stays within L3
//! instead of calling upward into `portability` (L4). Re-exported from
//! `crate::portability::link_restore` for backward compatibility.

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

use crate::models::{AttestLevel, MemoryLink};
use crate::store::sal_portability::link_restore_pure::{
    IMPORT_LOG_TARGET, LINK_NO_CREATED_AT, LINK_SOURCE_CID_MISMATCH, LINK_TARGET_CID_MISMATCH,
    LinkAdmission, LinkReceipt, LinkRestoreGates, LinkRestoreOutcome, LinkRowColumns, LinkTable,
    LinkWrite, MIGRATION_UNATTRIBUTED_ACTOR, RestoredLink,
};

/// The ONE SQLite link write every restore lane calls. `INSERT OR IGNORE` on
/// the natural key, so a re-import never overwrites the row already there
/// (3-agent vote (71472661) L-6). Binds every byte-preserved column verbatim
/// and `level`, the reconciled level, never the bundle's claim.
///
/// The cid mirror (#10386 / #9487): when an endpoint row is present in
/// `memories` or `archived_memories`, a bundle-carried cid MUST match that
/// row's stored `cid` (otherwise the link is refused with
/// [`LINK_SOURCE_CID_MISMATCH`] / [`LINK_TARGET_CID_MISMATCH`], never
/// accepting a forged unsigned mirror over local truth). A matching carried
/// cid is kept whatever `lineage_dag_enabled()` says; a carried cid for an
/// ABSENT endpoint row (in neither `memories` nor `archived_memories`) is
/// preserved for tombstone resilience. A live row with no carried cid
/// backfills from the staged endpoint's `memories.cid` when the DAG is on,
/// and binds NULL when it is off (the legacy shape). An archived row with no
/// carried cid binds NULL.
///
/// Never an UPDATE (3-agent vote (71472661) V-3): when the insert is
/// ignored the stored row is read back and compared with the bound row in
/// every column, so an identical row is an idempotent re-import and a
/// differing one is a kept conflict the caller reports (V-1, V-2).
///
/// #10414 N-1: a link with a missing or empty `created_at` is refused with
/// [`LINK_NO_CREATED_AT`]; the column is never stored as "".
///
/// # Errors
///
/// Any SQLite error, with the link named.
pub fn write_restored_link(
    conn: &Connection,
    table: LinkTable<'_>,
    row: &RestoredLink<'_>,
    level: AttestLevel,
) -> Result<LinkWrite> {
    let s = &row.claim.signable;
    let Some(created_at) = s.created_at.filter(|c| !c.is_empty()) else {
        return Ok(LinkWrite::Refused(LINK_NO_CREATED_AT));
    };
    crate::models::write_clock::WriteClock::from_caller(
        crate::models::field_names::CREATED_AT,
        created_at,
    )
    .map_err(|e| anyhow::anyhow!("{} refused: {e}", row.label(table)))?;
    if let Some(valid_from) = s.valid_from {
        crate::models::write_clock::WriteClock::from_caller(
            crate::models::field_names::VALID_FROM,
            valid_from,
        )
        .map_err(|e| anyhow::anyhow!("{} refused: {e}", row.label(table)))?;
    }
    if let Some(valid_until) = s.valid_until {
        crate::models::write_clock::WriteClock::from_caller(
            crate::models::field_names::VALID_UNTIL,
            valid_until,
        )
        .map_err(|e| anyhow::anyhow!("{} refused: {e}", row.label(table)))?;
    }
    let source_cid = match resolve_cid(conn, row, table, LinkEnd::Source)? {
        CidResolution::Value(cid) => cid,
        CidResolution::Mismatch(reason) => return Ok(LinkWrite::Refused(reason)),
    };
    let target_cid = match resolve_cid(conn, row, table, LinkEnd::Target)? {
        CidResolution::Value(cid) => cid,
        CidResolution::Mismatch(reason) => return Ok(LinkWrite::Refused(reason)),
    };
    let archived_at = match table {
        LinkTable::Live => None,
        LinkTable::Archived { archived_at } => {
            crate::models::write_clock::WriteClock::from_caller("archived_at", archived_at)
                .map_err(|e| anyhow::anyhow!("{} refused: {e}", row.label(table)))?;
            Some(archived_at.to_string())
        }
    };
    let bound = LinkRowColumns {
        created_at: Some(created_at.to_string()),
        valid_from: s.valid_from.map(str::to_string),
        valid_until: s.valid_until.map(str::to_string),
        observed_by: s.observed_by.map(str::to_string),
        signature: row.claim.signature.map(<[u8]>::to_vec),
        attest_level: Some(level.as_str().to_string()),
        source_cid,
        target_cid,
        archived_at,
    };
    let written = match table {
        LinkTable::Live => conn.execute(
            "INSERT OR IGNORE INTO memory_links \
                (source_id, target_id, relation, created_at, valid_from, valid_until, \
                 observed_by, signature, attest_level, source_cid, target_cid) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                s.src_id,
                s.dst_id,
                s.relation,
                bound.created_at,
                bound.valid_from,
                bound.valid_until,
                bound.observed_by,
                bound.signature,
                bound.attest_level,
                bound.source_cid,
                bound.target_cid,
            ],
        ),
        LinkTable::Archived { .. } => conn.execute(
            "INSERT OR IGNORE INTO archived_memory_links \
                (source_id, target_id, relation, created_at, valid_from, valid_until, \
                 observed_by, signature, attest_level, archived_at, source_cid, target_cid) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                s.src_id,
                s.dst_id,
                s.relation,
                bound.created_at,
                bound.valid_from,
                bound.valid_until,
                bound.observed_by,
                bound.signature,
                bound.attest_level,
                bound.archived_at,
                bound.source_cid,
                bound.target_cid,
            ],
        ),
    }
    .with_context(|| format!("restore {}", row.label(table)))?;
    if written > 0 {
        return Ok(LinkWrite::Written);
    }
    Ok(match stored_link_row(conn, table, row)? {
        Some(stored) => bound.compare(&stored),
        None => LinkWrite::Suppressed,
    })
}

/// Read the stored row holding a restored link's natural key, every column
/// [`write_restored_link`] binds, or `None` when no row holds it.
fn stored_link_row(
    conn: &Connection,
    table: LinkTable<'_>,
    row: &RestoredLink<'_>,
) -> Result<Option<LinkRowColumns>> {
    let s = &row.claim.signable;
    let sql = match table {
        LinkTable::Live => {
            "SELECT created_at, valid_from, valid_until, observed_by, signature, attest_level, \
                    source_cid, target_cid, NULL \
             FROM memory_links WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
        }
        LinkTable::Archived { .. } => {
            "SELECT created_at, valid_from, valid_until, observed_by, signature, attest_level, \
                    source_cid, target_cid, archived_at \
             FROM archived_memory_links \
             WHERE source_id = ?1 AND target_id = ?2 AND relation = ?3"
        }
    };
    conn.query_row(sql, params![s.src_id, s.dst_id, s.relation], |r| {
        Ok(LinkRowColumns {
            created_at: r.get(0)?,
            valid_from: r.get(1)?,
            valid_until: r.get(2)?,
            observed_by: r.get(3)?,
            signature: r.get(4)?,
            attest_level: r.get(5)?,
            source_cid: r.get(6)?,
            target_cid: r.get(7)?,
            archived_at: r.get(8)?,
        })
    })
    .optional()
    .with_context(|| format!("restore {}: read the stored row", row.label(table)))
}

/// Which endpoint of a link a backfill cid read is for.
pub(super) fn read_endpoint_cid_ctx(label: &str, end_name: &str) -> String {
    format!("import {label}: read {end_name} cid")
}

#[derive(Debug, Clone, Copy)]
enum LinkEnd {
    Source,
    Target,
}

/// Outcome of resolving one endpoint's lineage-mirror CID (#9487).
enum CidResolution {
    /// Verified or backfilled CID value (or `None`).
    Value(Option<String>),
    /// Bundle-carried CID disagreed with the present endpoint's stored `cid`.
    Mismatch(&'static str),
}

/// Resolve one endpoint's lineage-mirror CID (#2215 / #10386 / #9487):
/// - If the bundle carries a CID: probe `memories.cid` then `archived_memories.cid`
///   (for an `archived_memories` row with `cid IS NULL` per `#2385`,
///   `read_memory_cid_presence` recomputes its canonical genesis CID locally
///   via `restored_cid_stamp`).
///   - Endpoint row ABSENT from both tables -> preserve the carried CID (tombstone resilience).
///   - Endpoint row PRESENT and `stored == Some(carried)` -> accept `Some(stored)`
///     (even when `lineage_dag_enabled()` is false).
///   - Endpoint row PRESENT and `stored != Some(carried)` (differs, or live row
///     with `memories.cid IS NULL`) -> fail closed with `CidResolution::Mismatch`.
/// - If the bundle carries no CID:
///   - On `LinkTable::Archived` -> `None`.
///   - On `LinkTable::Live` -> backfill from `memories.cid` when the DAG is on;
///     else `None`.
///
/// A failed CID read names the link and the endpoint (#9435 code r1).
fn resolve_cid(
    conn: &Connection,
    row: &RestoredLink<'_>,
    table: LinkTable<'_>,
    end: LinkEnd,
) -> Result<CidResolution> {
    let (carried, endpoint, end_name, mismatch_reason) = match end {
        LinkEnd::Source => (
            row.source_cid,
            row.claim.signable.src_id,
            "source",
            LINK_SOURCE_CID_MISMATCH,
        ),
        LinkEnd::Target => (
            row.target_cid,
            row.claim.signable.dst_id,
            "target",
            LINK_TARGET_CID_MISMATCH,
        ),
    };
    if let Some(cid) = carried {
        let presence = crate::storage::read_memory_cid_presence(conn, endpoint)
            .with_context(|| read_endpoint_cid_ctx(&row.label(table), end_name))?;
        return Ok(match presence {
            crate::storage::StoredMemoryCid::Absent => CidResolution::Value(Some(cid.to_string())),
            crate::storage::StoredMemoryCid::Present(Some(stored)) if stored == cid => {
                CidResolution::Value(Some(stored))
            }
            crate::storage::StoredMemoryCid::Present(_) => CidResolution::Mismatch(mismatch_reason),
        });
    }
    if matches!(table, LinkTable::Archived { .. }) || !crate::config::lineage_dag_enabled() {
        return Ok(CidResolution::Value(None));
    }
    let cid = match crate::storage::read_memory_cid_presence(conn, endpoint)
        .with_context(|| read_endpoint_cid_ctx(&row.label(table), end_name))?
    {
        crate::storage::StoredMemoryCid::Present(cid) => cid,
        crate::storage::StoredMemoryCid::Absent => None,
    };
    Ok(CidResolution::Value(cid))
}

/// The ONE SQLite link restore every lane calls: the rule, then the write,
/// then the count. A forged link writes nothing.
///
/// # Errors
///
/// Any SQLite error from [`write_restored_link`].
pub fn restore_link_row(
    conn: &Connection,
    table: LinkTable<'_>,
    row: &RestoredLink<'_>,
    tally: &mut LinkAdmission,
    warnings: &mut Vec<String>,
) -> Result<LinkRestoreOutcome> {
    let Some(admitted) = tally.admit(row, table, warnings) else {
        return Ok(LinkRestoreOutcome::ForgedSkipped);
    };
    let write = write_restored_link(conn, table, row, admitted.level)?;
    Ok(tally.record(admitted, write, row, table, warnings))
}

/// Admit then write one live link on SQLite. The Portability-v2 live loop
/// calls this directly (it runs its own validation and endpoint probes in
/// its transaction); the lanes that used to go through `create_link` call
/// [`restore_live_link_gated`]. A forged link writes nothing and is counted
/// in `tally`.
///
/// # Errors
///
/// Any SQLite error from [`write_restored_link`].
pub fn restore_live_link(
    conn: &Connection,
    link: &MemoryLink,
    tally: &mut LinkAdmission,
    warnings: &mut Vec<String>,
) -> Result<LinkRestoreOutcome> {
    restore_link_row(
        conn,
        LinkTable::Live,
        &RestoredLink::of_link(link),
        tally,
        warnings,
    )
}

/// [`restore_live_link`] behind the same gates the historical `create_link`
/// funnel ran, for the `cli::io` legacy loop, the SQLite admin import and
/// [`crate::store::MemoryStoreCore::restore_link`] on SQLite: the record-stop and
/// audit-trail fence, the link permission and lineage-acyclicity checks
/// (`validate_link_pre_create`) and the endpoint-presence check with its
/// typed `MemoryNotFound`.
///
/// decision: keep each lane's gate set over one shared gate set because this
/// change moves the write and the attestation rule, not admission policy.
///
/// #10414 N-2: `actor` is the authenticated principal of the caller (the
/// admin import's `ctx.effective_principal()`, the CLI's resolved caller
/// id), never a fixed "system", so the link permission check runs on who
/// asked; the PostgreSQL write checks on the same principal.
///
/// #10414 F3: `gates` is [`LinkRestoreGates::Migration`] for the
/// cross-backend migrate, which runs the federation-inbound gate set it ran
/// before (`create_link_inbound`): no lineage wall-clock guard, and the K9
/// check on the link's `observed_by`, skipped when the destination proved
/// `peer_attested`. The level that skip reads is the PROVEN level, never the
/// claim, so the rule runs before the gates. `actor` is unused there.
///
/// # Errors
///
/// Every refusal of those gates, and any SQLite error.
pub fn restore_live_link_gated(
    conn: &Connection,
    link: &MemoryLink,
    actor: &str,
    gates: LinkRestoreGates,
    tally: &mut LinkAdmission,
    warnings: &mut Vec<String>,
) -> Result<LinkRestoreOutcome> {
    crate::storage::record_stop::gate_storage_conn(conn)?;
    let row = RestoredLink::of_link(link);
    let table = LinkTable::Live;
    // decision: the rule runs before the gates on every lane and both
    // backends (PostgreSQL admits before its transaction) over gates-first,
    // because the migration gates read the proven level and one order keeps
    // the backends' counts equal; a forged link writes nothing either way.
    let Some(admitted) = tally.admit(&row, table, warnings) else {
        return Ok(LinkRestoreOutcome::ForgedSkipped);
    };
    let (gate_actor, skip_governance, is_federation_import) = match gates {
        LinkRestoreGates::Import => (actor, false, false),
        LinkRestoreGates::Migration => (
            link.observed_by
                .as_deref()
                .unwrap_or(MIGRATION_UNATTRIBUTED_ACTOR),
            admitted.level == AttestLevel::PeerAttested,
            true,
        ),
    };
    crate::storage::validate_link_pre_create(
        conn,
        &link.source_id,
        &link.target_id,
        link.relation.as_str(),
        gate_actor,
        skip_governance,
        is_federation_import,
    )?;
    check_link_endpoints(conn, link)?;
    let write = write_restored_link(conn, table, &row, admitted.level)?;
    Ok(tally.record(admitted, write, &row, table, warnings))
}

/// Refuse a link whose source or target memory is absent, with the typed
/// `MemoryNotFound` naming which end.
fn check_link_endpoints(conn: &Connection, link: &MemoryLink) -> Result<()> {
    for (id, role) in [
        (&link.source_id, crate::storage::LinkEnd::Source),
        (&link.target_id, crate::storage::LinkEnd::Target),
    ] {
        if !crate::storage::memory_exists(conn, id)? {
            return Err(anyhow::Error::new(
                crate::storage::StorageError::MemoryNotFound {
                    id: id.clone(),
                    role: Some(role),
                },
            ));
        }
    }
    Ok(())
}

/// The SQLite admin import's link loop: each link through
/// [`restore_live_link_gated`], counted in a [`LinkReceipt`]. Returns the
/// receipt and the links now in the destination. `sanitize` maps a raw
/// error to the text the receipt may echo.
pub fn restore_links_on_conn(
    conn: &Connection,
    links: Vec<MemoryLink>,
    actor: &str,
    sanitize: fn(&str) -> &'static str,
) -> (LinkReceipt, Vec<MemoryLink>) {
    let mut receipt = LinkReceipt::default();
    let mut landed = Vec::with_capacity(links.len());
    for link in links {
        if !receipt.admit_triple(&link) {
            continue;
        }
        let result = restore_live_link_gated(
            conn,
            &link,
            actor,
            LinkRestoreGates::Import,
            &mut receipt.admission,
            &mut receipt.warnings,
        );
        let result = result.map_err(|e| {
            tracing::warn!(target: IMPORT_LOG_TARGET, "link restore refused: {e}");
            sanitize(&format!("{e:#}"))
        });
        if receipt.settle(&link, result) {
            landed.push(link);
        }
    }
    (receipt, landed)
}

#[cfg(test)]
mod write_clock_10417_tests {
    use super::*;

    fn fresh_conn(tag: &str) -> (tempfile::TempDir, Connection) {
        let root = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(".local-runs")
            .join("w1-write-clock-10417");
        std::fs::create_dir_all(&root).ok();
        let dir = tempfile::Builder::new()
            .prefix(tag)
            .tempdir_in(&root)
            .expect("tempdir");
        let conn = crate::storage::connection::open(&dir.path().join("db.sqlite")).expect("open");
        for id in ["src-10417", "dst-10417"] {
            let mem = crate::models::Memory {
                id: id.into(),
                namespace: "global".into(),
                title: id.into(),
                content: "body".into(),
                created_at: "2026-07-14T00:00:00+00:00".into(),
                updated_at: "2026-07-14T00:00:00+00:00".into(),
                ..crate::models::Memory::default()
            };
            crate::storage::insert(&conn, &mem).expect("insert endpoint");
        }
        (dir, conn)
    }

    #[test]
    fn write_restored_link_refuses_bad_clocks_and_keeps_legacy_bytes_10417() {
        let (_dir, conn) = fresh_conn("link-");
        let good_legacy = MemoryLink {
            source_id: "src-10417".into(),
            target_id: "dst-10417".into(),
            relation: crate::models::MemoryLinkRelation::RelatedTo,
            created_at: "2026-07-14T00:00:00Z".into(),
            signature: None,
            observed_by: None,
            valid_from: Some("2026-07-14T00:00:00Z".into()),
            valid_until: None,
            attest_level: None,
            source_cid: None,
            target_cid: None,
        };

        let mut bad_created = good_legacy.clone();
        bad_created.created_at = "not-a-clock".into();
        let err = write_restored_link(
            &conn,
            LinkTable::Live,
            &RestoredLink::of_link(&bad_created),
            AttestLevel::Unsigned,
        )
        .expect_err("garbage created_at refused");
        assert!(err.to_string().contains("invalid rfc3339"), "got {err}");

        let err_arch = write_restored_link(
            &conn,
            LinkTable::Archived {
                archived_at: "bad-archived-at",
            },
            &RestoredLink::of_link(&good_legacy),
            AttestLevel::Unsigned,
        )
        .expect_err("garbage archived_at refused");
        assert!(
            err_arch.to_string().contains("invalid rfc3339"),
            "got {err_arch}"
        );

        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM memory_links", [], |r| r
                .get::<_, i64>(0))
                .expect("count live"),
            0
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM archived_memory_links", [], |r| r
                .get::<_, i64>(0))
                .expect("count archived"),
            0
        );

        let w_live = write_restored_link(
            &conn,
            LinkTable::Live,
            &RestoredLink::of_link(&good_legacy),
            AttestLevel::Unsigned,
        )
        .expect("valid legacy live link");
        assert_eq!(w_live, LinkWrite::Written);
        let live_created: String = conn
            .query_row(
                "SELECT created_at FROM memory_links WHERE source_id = 'src-10417'",
                [],
                |r| r.get(0),
            )
            .expect("read live created_at");
        assert_eq!(live_created, "2026-07-14T00:00:00Z");

        let w_arch = write_restored_link(
            &conn,
            LinkTable::Archived {
                archived_at: "2026-07-15T00:00:00Z",
            },
            &RestoredLink::of_link(&good_legacy),
            AttestLevel::Unsigned,
        )
        .expect("valid legacy archived link");
        assert_eq!(w_arch, LinkWrite::Written);
        let (arch_created, arch_at): (String, String) = conn
            .query_row(
                "SELECT created_at, archived_at FROM archived_memory_links WHERE source_id = 'src-10417'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("read archived link");
        assert_eq!(arch_created, "2026-07-14T00:00:00Z");
        assert_eq!(arch_at, "2026-07-15T00:00:00Z");
    }
}

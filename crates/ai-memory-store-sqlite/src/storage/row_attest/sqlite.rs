//! `SQLite` half of #10040: the v103 migration, the attestation funnel (TEMP
//! triggers that call one scalar function) and the reader that feeds the
//! backend-neutral verifier in the parent module.
//!
//! The funnel is armed only when the stdio `mcp` session signer (#9926) is
//! installed. With it armed, every insert, covered update, state transition
//! and delete of an attested table writes one signed attestation per
//! affected row key inside the statement that changed the row, or the
//! statement aborts (the scalar function returns an error) and nothing is
//! stored (C-4).

use super::seal::{self, SealState};
use super::{
    Attestation, CanonicalRow, Cell, FORMAT_VERSION, FORMAT_VERSION_V1, Op, RFC3339_UTC_MICROS_FMT,
    Retention, STORE_ROW_TABLE, TABLES, TableSpec, ZERO_DIGEST, acc_add, acc_sub, acc_term,
    attestation_digest, key_id_of, row_digest, sign, spec_for, v1_row_digest_from_v2_cells,
};
use anyhow::{Context as _, Result};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, params};

mod constants;
mod txn_arm;
mod verify_and_snapshot;

pub use self::constants::{
    ATTEST_FN, MIGRATION_V103_SQLITE, REFUSE_ANCHOR_UNATTESTED_KEY_SWAP, REFUSE_ANCHOR_UNUSABLE,
    REFUSE_DIRECT_RECOVERY_ON_ARMED_STORE, REFUSE_FUNNEL_POISONED, REFUSE_KEY_MISMATCH,
    REFUSE_KEY_NOT_ANCHORED, REFUSE_NO_CUTOVER, REFUSE_NO_SIGNER,
    REFUSE_PG_RECOVERY_ARMED_UNSUPPORTED, REFUSE_RECOVERY_KEY_MISMATCH,
    REFUSE_RECOVERY_MISSING_PRIV, REFUSE_RECOVERY_QUORUM_DRIFT, REFUSE_RECOVERY_REPLAY,
    REFUSE_RECOVERY_VERIFY_ONLY, REFUSE_ROW_DRIFT, REFUSE_SEAL_UNREADABLE,
    REFUSE_SEALED_UNSIGNED_CUTOVER, REFUSE_STRIPPED_CUTOVER, REFUSE_UNARMED_HANDLE,
    ROW_ATTEST_REFUSAL_PREFIX,
};
pub(super) use self::constants::{
    PRUNE_SUPERSEDED_SQL, PRUNE_TOMBSTONES_SQL, SIGNED_CUTOVER_SQL, TABLE_UNSIGNED_CUTOVER_SQL,
    UNSIGNED_CUTOVER_SQL,
};
use self::txn_arm::arm;
pub use self::txn_arm::restore_post_recovery_funnel;
pub use self::txn_arm::{BoundArmProof, TxnArmed, TxnCommitOutcome, reown_with_signing_key};
use self::verify_and_snapshot::{ATT_COLS, register, stream_rows};
pub use self::verify_and_snapshot::{
    SNAPSHOT_REFUSAL_PREFIX, SnapshotVerdict, check_pre_attestation_snapshot, check_snapshot,
    read_attestations, seal_restored, verify_sqlite, verify_sqlite_with,
};
pub use self::verify_and_snapshot::{advance_seal_after_recovery, seal_is_current};

/// How [`install`] left the connection.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmState {
    /// Triggers and function installed; cutovers signed.
    Armed,
    /// No session signer on a never-armed store: nothing installed (writes
    /// are not attested; there is no history they could break).
    NoSigner,
    /// #10091 — no session signer on a store that was armed (the trust
    /// anchor holds its seal, or a cutover is signed): the funnel is
    /// installed with the session source, so every attested write refuses
    /// with [`REFUSE_NO_SIGNER`] instead of landing as permanent drift.
    Refusing,
}

/// #10091 — refuse every write to an attested table on `conn`, for a handle
/// that is never armed (`open_unmigrated`). Each present table gets TEMP
/// BEFORE triggers that abort with [`REFUSE_UNARMED_HANDLE`]; they name no
/// column, so a store at any schema still opens. A table created later on
/// this handle is not covered: such a handle never runs the ladder.
///
/// # Errors
///
/// The `sqlite_master` read or a trigger creation failed; the caller refuses
/// the open (fail closed).
pub fn refuse_attested_writes(conn: &Connection) -> Result<()> {
    let reason = refusal(REFUSE_UNARMED_HANDLE).replace('\'', "''");
    for spec in TABLES {
        let present: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [spec.table],
                |r| r.get(0),
            )
            .optional()?;
        if present.is_none() {
            continue;
        }
        let t = spec.table;
        let mut sql = String::new();
        for (tag, op) in [("ins", "INSERT"), ("upd", "UPDATE"), ("del", "DELETE")] {
            sql.push_str(&format!(
                "CREATE TEMP TRIGGER IF NOT EXISTS ra10091_{t}_{tag} BEFORE {op} ON main.\"{t}\" \
                 BEGIN SELECT RAISE(ABORT, '{reason}'); END;"
            ));
        }
        conn.execute_batch(&sql)
            .with_context(|| format!("unarmed-handle refusal triggers on {t}"))?;
    }
    Ok(())
}

/// #10091 — whether the store behind `conn` was ever armed: the trust anchor
/// holds a seal for it (or one it cannot read, which fails closed), or a
/// cutover in it carries a signature.
pub fn was_armed(conn: &Connection) -> Result<bool> {
    was_armed_with(conn, None)
}

/// #10091 / #10112 (C-F14) — explicit-anchor twin of [`was_armed`]: when
/// `anchor_dir` is `Some`, checks the seal strictly under `anchor_dir` rather
/// than consulting ambient `AI_MEMORY_KEY_DIR`; always falls through to the
/// database's `row_attestations` signed-cutover probe when unsealed so an armed
/// SQLite store is still detected even if `AI_MEMORY_KEY_DIR` is unset.
pub fn was_armed_with(conn: &Connection, anchor_dir: Option<&std::path::Path>) -> Result<bool> {
    let anchor = anchor_dir.map_or_else(
        super::anchor::TrustAnchor::from_key_dir,
        super::anchor::TrustAnchor::load_dir,
    );
    let sealed = seal::path_for(&anchor, seal::db_of(conn).as_deref())
        .as_deref()
        .map_or(SealState::NotSealed, seal::read);
    if !matches!(sealed, SealState::NotSealed) {
        return Ok(true);
    }
    let present: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'row_attestations'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if present.is_none() {
        return Ok(false);
    }
    Ok(conn
        .query_row(SIGNED_CUTOVER_SQL, [], |_| Ok(()))
        .optional()?
        .is_some())
}

pub(super) fn refusal(reason: &str) -> String {
    format!("{ROW_ATTEST_REFUSAL_PREFIX}: {reason}")
}

/// Why the attestation funnel refused a write. Its text is exactly the
/// refusal the SQL function reports and the write's caller sees (QUAL-7: a
/// typed error, not a bare string error).
#[derive(Debug)]
struct FunnelRefusal(String);

impl From<String> for FunnelRefusal {
    fn from(reason: String) -> Self {
        Self(reason)
    }
}

impl std::fmt::Display for FunnelRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FunnelRefusal {}

pub(super) fn cell_of(v: ValueRef<'_>) -> Cell {
    match v {
        ValueRef::Null => Cell::Null,
        ValueRef::Integer(i) => Cell::Int(i),
        ValueRef::Real(f) => Cell::Real(f),
        ValueRef::Text(t) => match std::str::from_utf8(t) {
            Ok(s) => Cell::Text(s.to_string()),
            Err(_) => Cell::Blob(t.to_vec()),
        },
        ValueRef::Blob(b) => Cell::Blob(b.to_vec()),
    }
}

fn now_ts() -> String {
    chrono::Utc::now()
        .format(RFC3339_UTC_MICROS_FMT)
        .to_string()
}

pub(super) fn row_attest_read_context(table: &str) -> String {
    format!("row attestation read of {table}")
}

pub(super) fn select_all_attestations_sql() -> String {
    format!("SELECT {ATT_COLS} FROM row_attestations ORDER BY id")
}

/// Every live row of `spec` as cells in spec order.
///
/// # Errors
///
/// Surfaces the query failure.
pub fn read_rows(conn: &Connection, spec: &TableSpec) -> Result<Vec<Vec<Cell>>> {
    super::stream::tick(super::stream::Count::Gather);
    let cols = spec
        .cols
        .iter()
        .map(|(c, _)| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {cols} FROM main.\"{}\"", spec.table);
    let mut stmt = conn
        .prepare(&sql)
        .with_context(|| row_attest_read_context(spec.table))?;
    let n = spec.cols.len();
    let rows = stmt.query_map([], |r| {
        super::stream::tick(super::stream::Count::RowRead);
        let mut cells = Vec::with_capacity(n);
        for i in 0..n {
            cells.push(cell_of(r.get_ref(i)?));
        }
        Ok(cells)
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .with_context(|| row_attest_read_context(spec.table))
}

/// #10116: the table accumulator of the live rows of `spec`, folded over
/// streamed rows (one row held at a time).
///
/// # Errors
///
/// The query failure, or the first row with no canonical form (the rows
/// after it are not folded).
pub(super) fn live_acc(conn: &Connection, spec: &TableSpec) -> Result<[u8; 32]> {
    let mut acc = ZERO_DIGEST;
    let mut first_err: Option<anyhow::Error> = None;
    stream_rows(conn, spec, &mut |cells| {
        if first_err.is_some() {
            return;
        }
        match CanonicalRow::parse(spec, cells) {
            Ok(row) => acc = acc_add(&acc, &acc_term(spec.table, row.key(), &row_digest(&row))),
            Err(e) => first_err = Some(e.into()),
        }
    })?;
    match first_err {
        Some(e) => Err(e),
        None => Ok(acc),
    }
}

fn insert_row(conn: &Connection, a: &Attestation) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO row_attestations (table_name, row_key, seq, op, row_digest, prior_digest, \
         agent_id, key_id, attested_at, format_version, covered_columns, store_id, table_seq, \
         table_acc, signature, attestation_digest) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            a.table,
            a.row_key,
            a.seq,
            a.op,
            a.row_digest,
            a.prior_digest,
            a.agent_id,
            a.key_id,
            a.attested_at,
            a.format_version,
            a.covered_columns,
            a.store_id,
            a.table_seq,
            a.table_acc,
            a.signature,
            a.attestation_digest,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// v103 (#10040): create `row_attestations`, its store-identity row and one
/// unsigned cutover watermark per attested table over the rows that exist
/// now. Additive: no existing table or row is touched (C-6).
///
/// # Errors
///
/// Surfaces DDL, read and insert failures.
pub fn migrate_v104(conn: &Connection) -> Result<()> {
    conn.execute_batch(MIGRATION_V103_SQLITE)
        .context("v103 row_attestations DDL")?;
    let existing: Option<String> = conn
        .query_row(
            "SELECT store_id FROM row_attestations WHERE table_name = ?1",
            [STORE_ROW_TABLE],
            |r| r.get(0),
        )
        .optional()?;
    if existing.is_none() {
        write_identity_and_cutovers(conn)?;
    }
    conn.execute(super::super::migrations::SQL_CLEAR_SCHEMA_VERSION, [])?;
    conn.execute("INSERT INTO schema_version (version) VALUES (103)", [])?;
    Ok(())
}

fn write_identity_and_cutovers(conn: &Connection) -> Result<()> {
    let store_id = uuid::Uuid::new_v4().to_string();
    let mut store = blank(STORE_ROW_TABLE, Op::Store, &store_id, "");
    store.attestation_digest = attestation_digest(&store);
    insert_row(conn, &store).context("v103 store-identity row")?;
    for spec in TABLES {
        let mut cut = blank(spec.table, Op::Cutover, &store_id, &spec.covered());
        cut.table_acc = live_acc(conn, spec)?.to_vec();
        cut.attestation_digest = attestation_digest(&cut);
        insert_row(conn, &cut).with_context(|| format!("v103 cutover of {}", spec.table))?;
    }
    Ok(())
}

fn blank(table: &str, op: Op, store_id: &str, covered: &str) -> Attestation {
    Attestation {
        id: 0,
        table: table.to_string(),
        row_key: Vec::new(),
        seq: 0,
        op: op.as_str().to_string(),
        row_digest: None,
        prior_digest: ZERO_DIGEST.to_vec(),
        agent_id: String::new(),
        key_id: String::new(),
        attested_at: now_ts(),
        format_version: FORMAT_VERSION,
        covered_columns: covered.to_string(),
        store_id: store_id.to_string(),
        table_seq: 0,
        table_acc: ZERO_DIGEST.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    }
}

/// The signing identity of this session, checked against the bound key.
#[derive(Clone)]
pub(super) struct Signer {
    agent_id: String,
    key_id: String,
    signing: ed25519_dalek::SigningKey,
}

pub(super) fn session_identity(conn: &Connection) -> Result<Signer, String> {
    let signer = crate::identity::session_signer::session_signer()
        .ok_or_else(|| refusal(REFUSE_NO_SIGNER))?;
    let keypair = crate::identity::session_signer::session_keypair()
        .ok_or_else(|| refusal(REFUSE_NO_SIGNER))?;
    let signing = keypair.private.ok_or_else(|| refusal(REFUSE_NO_SIGNER))?;
    bound_identity(conn, signer.agent_id(), signing)
}

/// `signing` as the identity of `agent_id`, refused unless it is the key
/// the store binds to that agent right now AND the out-of-database trust
/// anchor holds it as the agent's current key (#10171).
pub(super) fn verify_bound_key(
    conn: &Connection,
    agent_id: &str,
    signing: &ed25519_dalek::SigningKey,
) -> Result<ed25519_dalek::VerifyingKey, String> {
    let bound = crate::db::agent_pubkey(conn, agent_id)
        .map_err(|_| refusal(REFUSE_KEY_MISMATCH))?
        .ok_or_else(|| refusal(REFUSE_KEY_MISMATCH))?;
    let bound = crate::identity::keypair::decode_public_base64(&bound)
        .map_err(|_| refusal(REFUSE_KEY_MISMATCH))?;
    if bound != signing.verifying_key() {
        return Err(refusal(REFUSE_KEY_MISMATCH));
    }
    Ok(bound)
}

pub(super) fn refuse_anchor_unusable(why: &dyn std::fmt::Display) -> String {
    refusal(&format!("{REFUSE_ANCHOR_UNUSABLE}: {why}"))
}

pub(super) fn bound_identity(
    conn: &Connection,
    agent_id: &str,
    signing: ed25519_dalek::SigningKey,
) -> Result<Signer, String> {
    let bound = verify_bound_key(conn, agent_id, &signing)?;
    match super::anchor::TrustAnchor::from_key_dir() {
        super::anchor::AnchorLoad::Anchored(anchor) => {
            if !anchor.holds_current_key(agent_id, &bound) {
                return Err(refusal(REFUSE_KEY_NOT_ANCHORED));
            }
        }
        super::anchor::AnchorLoad::Unanchored(why) => {
            return Err(refuse_anchor_unusable(&why));
        }
    }
    Ok(Signer {
        agent_id: agent_id.to_string(),
        key_id: key_id_of(&bound),
        signing,
    })
}

/// Who signs the attestations a connection's triggers append.
#[derive(Clone)]
pub(super) enum SignerSource {
    /// The process session signer, re-checked against the bound key at
    /// every write.
    Session,
    /// One key, checked against the bound key once when the connection was
    /// armed (#10089: the rotation connection, whose own write re-binds the
    /// agent to the successor key inside the succession transaction).
    Fixed(Signer),
    /// One recovery key (`K_new`) paired with the single handoff timestamp
    /// `attested_at` (#10112 Option B, R-5/R-9: `K_old` valid_to, `K_new`
    /// valid_from, and the `_agents` rebind attestation share one timestamp).
    FixedAt { who: Signer, attested_at: String },
}

impl SignerSource {
    fn identity(&self, conn: &Connection) -> Result<Signer, String> {
        match self {
            Self::Session => session_identity(conn),
            Self::Fixed(who) | Self::FixedAt { who, .. } => Ok(who.clone()),
        }
    }

    fn attested_at(&self) -> String {
        match self {
            Self::Session | Self::Fixed(_) => now_ts(),
            Self::FixedAt { attested_at, .. } => attested_at.clone(),
        }
    }
}

pub(super) fn store_id(conn: &Connection) -> Result<String, String> {
    conn.query_row(
        "SELECT store_id FROM row_attestations WHERE table_name = ?1",
        [STORE_ROW_TABLE],
        |r| r.get(0),
    )
    .map_err(|e| refusal(&format!("store identity unreadable: {e}")))
}

struct Latest {
    seq: i64,
    op: String,
    row_digest: Option<Vec<u8>>,
    digest: Vec<u8>,
    format_version: i64,
}

fn latest_for(conn: &Connection, table: &str, key: &[u8]) -> rusqlite::Result<Option<Latest>> {
    conn.query_row(
        "SELECT seq, op, row_digest, attestation_digest, format_version FROM row_attestations \
         WHERE table_name = ?1 AND row_key = ?2 AND op NOT IN ('cutover', 'store') \
         ORDER BY seq DESC LIMIT 1",
        params![table, key],
        |r| {
            Ok(Latest {
                seq: r.get(0)?,
                op: r.get(1)?,
                row_digest: r.get(2)?,
                digest: r.get(3)?,
                format_version: r.get(4)?,
            })
        },
    )
    .optional()
}

fn head_for(conn: &Connection, table: &str) -> rusqlite::Result<Option<(i64, Vec<u8>)>> {
    conn.query_row(
        "SELECT table_seq, table_acc FROM row_attestations WHERE table_name = ?1 \
         ORDER BY table_seq DESC LIMIT 1",
        [table],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

fn to32(v: &[u8]) -> Result<[u8; 32], String> {
    v.try_into()
        .map_err(|_| refusal("a stored accumulator is not 32 bytes"))
}

/// One row-key change to attest.
struct Change<'a> {
    spec: &'a TableSpec,
    key: Vec<u8>,
    op: Op,
    old: Option<[u8; 32]>,
    /// Legacy `FORMAT_VERSION_V1 = 1` digest of the pre-image row (for clean
    /// upgrade when mutating/deleting a row whose latest attestation was v1).
    old_v1: Option<[u8; 32]>,
    new: Option<[u8; 32]>,
}

/// A memory row that changed outside both funnels is refused by the #10012
/// seal check with its exact tamper text; SQLite does not fix which TEMP
/// trigger of one table fires first, so the drift refusal defers to that
/// text when the seal funnel is armed on this connection and would refuse.
/// Any failure of the probe (funnel not armed, a driver error) leaves the
/// drift refusal in place: the write is refused either way (fail closed).
fn seal_refusal_first(conn: &Connection, ch: &Change<'_>) -> Option<String> {
    if ch.spec.table != "memories" {
        return None;
    }
    let id = super::memory_id_of_key(&ch.key)?;
    let sql = format!("SELECT {}(?1)", crate::identity::session_signer::PEEK_FN);
    conn.query_row(&sql, [id], |r| r.get::<_, Option<String>>(0))
        .ok()
        .flatten()
}

fn append(
    conn: &Connection,
    who: &Signer,
    store: &str,
    ch: &Change<'_>,
    attested_at: String,
) -> Result<(), FunnelRefusal> {
    let db = |e: rusqlite::Error| refusal(&e.to_string());
    let (head_seq, head_acc) = head_for(conn, ch.spec.table)
        .map_err(db)?
        .ok_or_else(|| refusal(REFUSE_NO_CUTOVER))?;
    let latest = latest_for(conn, ch.spec.table, &ch.key).map_err(db)?;
    let live_latest = latest.as_ref().filter(|l| l.op != Op::Delete.as_str());
    // S3-P0-4 (#10830): when updating or deleting a row whose latest live
    // attestation was written under legacy FORMAT_VERSION = 1, compare and
    // subtract its v1 pre-image digest before adding the new v2 digest.
    let mut old = match live_latest {
        Some(l) if l.format_version == FORMAT_VERSION_V1 => ch.old_v1.or(ch.old),
        _ => ch.old,
    };
    match (old, live_latest) {
        (Some(o), Some(l)) if l.row_digest.as_deref() != Some(&o[..]) => {
            return Err(seal_refusal_first(conn, ch)
                .unwrap_or_else(|| refusal(REFUSE_ROW_DRIFT))
                .into());
        }
        // An insert over a live attested key (REPLACE without delete
        // triggers): the replaced row is the attested one.
        (None, Some(l)) => {
            old = Some(to32(l.row_digest.as_deref().unwrap_or(&[]))?);
        }
        _ => {}
    }
    let mut acc = to32(&head_acc)?;
    if let Some(o) = old {
        acc = acc_sub(&acc, &acc_term(ch.spec.table, &ch.key, &o));
    }
    if let Some(n) = ch.new {
        acc = acc_add(&acc, &acc_term(ch.spec.table, &ch.key, &n));
    }
    let mut a = Attestation {
        id: 0,
        table: ch.spec.table.to_string(),
        row_key: ch.key.clone(),
        seq: latest.as_ref().map_or(1, |l| l.seq.saturating_add(1)),
        op: ch.op.as_str().to_string(),
        row_digest: ch.new.map(|d| d.to_vec()),
        prior_digest: latest
            .as_ref()
            .map_or_else(|| ZERO_DIGEST.to_vec(), |l| l.digest.clone()),
        agent_id: who.agent_id.clone(),
        key_id: who.key_id.clone(),
        attested_at,
        format_version: FORMAT_VERSION,
        covered_columns: ch.spec.covered(),
        store_id: store.to_string(),
        table_seq: head_seq.saturating_add(1),
        table_acc: acc.to_vec(),
        signature: None,
        attestation_digest: Vec::new(),
    };
    sign(&mut a, &who.signing);
    insert_row(conn, &a).map_err(db)?;
    if ch.spec.retention == Retention::Supersede {
        conn.execute(PRUNE_SUPERSEDED_SQL, params![a.table, a.row_key, a.seq])
            .map_err(db)?;
        conn.execute(PRUNE_TOMBSTONES_SQL, params![a.table, a.row_key])
            .map_err(db)?;
    }
    Ok(())
}

/// Translate one trigger call into the row-key changes it attests.
fn changes<'a>(spec: &'a TableSpec, kind: &str, vals: &[Cell]) -> Result<Vec<Change<'a>>, String> {
    let n = spec.cols.len();
    // #10092: a row with no canonical form is never digested, so never
    // signed: the write is refused with the exact reason.
    let one = |cells: &[Cell]| {
        CanonicalRow::parse(spec, cells)
            .map(|row| (row.key().to_vec(), row_digest(&row)))
            .map_err(|nc| refusal(&nc.to_string()))
    };
    match (kind, vals.len()) {
        ("I", len) if len == n => {
            let (key, d) = one(vals)?;
            Ok(vec![Change {
                spec,
                key,
                op: Op::Insert,
                old: None,
                old_v1: None,
                new: Some(d),
            }])
        }
        ("D", len) if len == n => {
            let (key, d) = one(vals)?;
            let old_v1 = v1_row_digest_from_v2_cells(spec, vals);
            Ok(vec![Change {
                spec,
                key,
                op: Op::Delete,
                old: Some(d),
                old_v1,
                new: None,
            }])
        }
        ("U", len) if len == 2 * n => {
            let (old_cells, new_cells) = vals.split_at(n);
            let (ok, od) = one(old_cells)?;
            let (nk, nd) = one(new_cells)?;
            let old_v1 = v1_row_digest_from_v2_cells(spec, old_cells);
            if ok != nk {
                return Ok(vec![
                    Change {
                        spec,
                        key: ok,
                        op: Op::Delete,
                        old: Some(od),
                        old_v1,
                        new: None,
                    },
                    Change {
                        spec,
                        key: nk,
                        op: Op::Insert,
                        old: None,
                        old_v1: None,
                        new: Some(nd),
                    },
                ]);
            }
            if od == nd {
                return Ok(Vec::new());
            }
            let transition = spec
                .transition
                .and_then(|c| spec.index_of(c))
                .is_some_and(|i| old_cells.get(i) != new_cells.get(i));
            let op = if transition {
                Op::Transition
            } else {
                Op::Update
            };
            Ok(vec![Change {
                spec,
                key: ok,
                op,
                old: Some(od),
                old_v1,
                new: Some(nd),
            }])
        }
        _ => Err(refusal("malformed trigger call")),
    }
}

fn attest_call(
    conn: &Connection,
    source: &SignerSource,
    args: &[Cell],
) -> Result<(), FunnelRefusal> {
    let (Some(Cell::Text(table)), Some(Cell::Text(kind))) = (args.first(), args.get(1)) else {
        return Err(refusal("malformed trigger call").into());
    };
    let spec = spec_for(table).ok_or_else(|| refusal("unknown attested table"))?;
    let todo = changes(spec, kind, &args[2..])?;
    if todo.is_empty() {
        return Ok(());
    }
    let who = source.identity(conn)?;
    let store = store_id(conn)?;
    let attested_at = source.attested_at();
    for ch in &todo {
        append(conn, &who, &store, ch, attested_at.clone())?;
    }
    Ok(())
}

pub(super) fn trigger_sql(spec: &TableSpec) -> String {
    let t = spec.table;
    let list = |p: &str| {
        spec.cols
            .iter()
            .map(|(c, _)| format!("{p}.\"{c}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let changed = spec
        .cols
        .iter()
        .map(|(c, _)| format!("OLD.\"{c}\" IS NOT NEW.\"{c}\""))
        .collect::<Vec<_>>()
        .join(" OR ");
    format!(
        "CREATE TEMP TRIGGER IF NOT EXISTS ra10040_{t}_ins AFTER INSERT ON main.\"{t}\" BEGIN \
         SELECT {ATTEST_FN}('{t}', 'I', {new}); END;\
         CREATE TEMP TRIGGER IF NOT EXISTS ra10040_{t}_upd AFTER UPDATE ON main.\"{t}\" \
         WHEN {changed} BEGIN SELECT {ATTEST_FN}('{t}', 'U', {old}, {new}); END;\
         CREATE TEMP TRIGGER IF NOT EXISTS ra10040_{t}_del AFTER DELETE ON main.\"{t}\" BEGIN \
         SELECT {ATTEST_FN}('{t}', 'D', {old}); END;",
        new = list("NEW"),
        old = list("OLD"),
    )
}

/// Sign every unsigned cutover with the session key (the watermark records
/// the live state this first signing session observed) and write a signed
/// `baseline` attestation for each memory row that has none (E-1).
/// A-8: the first unsigned cutover that is not the pristine watermark the
/// migration wrote. A cutover that names a signer or a sequence, or that a
/// signed row follows, was signed once and then stripped.
const STRIPPED_CUTOVER_SQL: &str = "SELECT c.table_name FROM row_attestations c \
     WHERE c.op = 'cutover' AND c.signature IS NULL \
     AND (c.agent_id <> '' OR c.key_id <> '' OR c.table_seq <> 0 \
          OR EXISTS (SELECT 1 FROM row_attestations s \
                     WHERE s.id > c.id AND s.signature IS NOT NULL)) \
     ORDER BY c.id LIMIT 1";

pub(super) fn sign_cutovers(conn: &Connection, who: &Signer, sealed: &SealState) -> Result<()> {
    sign_cutovers_at(conn, who, sealed, None)
}

pub(super) fn sign_cutovers_at(
    conn: &Connection,
    who: &Signer,
    sealed: &SealState,
    fixed_at: Option<&str>,
) -> Result<()> {
    let store = store_id(conn).map_err(anyhow::Error::msg)?;
    // A-8: checked for every table before any row is signed (the memories
    // baselines signed below must not make a later pristine cutover look
    // stripped). A stripped cutover is never signed again: signing it
    // would bless whatever live state a direct writer left (fail closed).
    let stripped: Option<String> = conn
        .query_row(STRIPPED_CUTOVER_SQL, [], |r| r.get(0))
        .optional()?;
    if let Some(table) = stripped {
        anyhow::bail!("{}: {table}", refusal(REFUSE_STRIPPED_CUTOVER));
    }
    // #10088: the anchor, not the file, says whether this database was
    // armed. A sealed file with any unsigned cutover had a signature removed,
    // even when every unsigned watermark looks pristine (signed rows deleted,
    // signer columns blanked, a new store identity): refused, nothing signed.
    match sealed {
        SealState::NotSealed => {}
        SealState::Unreadable { path, why } => {
            anyhow::bail!(
                "{} ({}: {why})",
                refusal(REFUSE_SEAL_UNREADABLE),
                path.display()
            );
        }
        SealState::Sealed(_) => {
            let unsigned: Option<String> = conn
                .query_row(UNSIGNED_CUTOVER_SQL, [], |r| r.get(0))
                .optional()?;
            if let Some(table) = unsigned {
                anyhow::bail!("{}: {table}", refusal(REFUSE_SEALED_UNSIGNED_CUTOVER));
            }
        }
    }
    // QUAL-B1 security fix: when first-arming a never-armed legacy v1 store
    // (`__store__.format_version == 1` and zero signed cutovers yet), upgrade
    // `__store__` to FORMAT_VERSION (2) with a recomputed `attestation_digest`
    // and backfill missing unsigned cutovers for all v2 tables atomically so
    // the store never lands in a mixed `__store__=v1` + `cutover=v2` state.
    let store_row_meta: Option<(i64, i64, String)> = conn
        .query_row(
            "SELECT id, format_version, attested_at FROM row_attestations \
             WHERE table_name = ?1 LIMIT 1",
            [STORE_ROW_TABLE],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let any_signed_cutover = conn
        .query_row(SIGNED_CUTOVER_SQL, [], |_| Ok(()))
        .optional()?
        .is_some();
    if let Some((store_row_id, FORMAT_VERSION_V1, store_attested_at)) = store_row_meta
        && !any_signed_cutover
    {
        let mut upgraded = blank(STORE_ROW_TABLE, Op::Store, &store, "");
        upgraded.id = store_row_id;
        upgraded.attested_at = store_attested_at;
        upgraded.attestation_digest = attestation_digest(&upgraded);
        conn.execute(
            "UPDATE row_attestations SET format_version = ?1, attestation_digest = ?2 WHERE id = ?3",
            params![upgraded.format_version, upgraded.attestation_digest, store_row_id],
        )?;
        for spec in TABLES {
            let has_cutover = conn
                .query_row(
                    "SELECT 1 FROM row_attestations WHERE table_name = ?1 AND op = 'cutover' LIMIT 1",
                    [spec.table],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !has_cutover {
                let mut missing = blank(spec.table, Op::Cutover, &store, &spec.covered());
                missing.attestation_digest = attestation_digest(&missing);
                insert_row(conn, &missing)?;
            }
        }
    }
    for spec in TABLES {
        let unsigned: Option<i64> = conn
            .query_row(TABLE_UNSIGNED_CUTOVER_SQL, [spec.table], |r| r.get(0))
            .optional()?;
        let Some(id) = unsigned else { continue };
        let mut cut = blank(spec.table, Op::Cutover, &store, &spec.covered());
        cut.id = id;
        cut.agent_id.clone_from(&who.agent_id);
        cut.key_id.clone_from(&who.key_id);
        if let Some(ts) = fixed_at {
            cut.attested_at = ts.to_string();
        }
        let acc = live_acc(conn, spec)?;
        cut.table_acc = acc.to_vec();
        sign(&mut cut, &who.signing);
        conn.execute(
            "UPDATE row_attestations SET agent_id = ?1, key_id = ?2, attested_at = ?3, \
             format_version = ?4, covered_columns = ?5, table_acc = ?6, signature = ?7, \
             attestation_digest = ?8 WHERE id = ?9",
            params![
                cut.agent_id,
                cut.key_id,
                cut.attested_at,
                cut.format_version,
                cut.covered_columns,
                cut.table_acc,
                cut.signature,
                cut.attestation_digest,
                id
            ],
        )?;
        // #10095: every attested table is baselined, so a live row with no
        // attestation is a defect on every table, never a legacy count.
        let mut table_seq = 0_i64;
        for cells in read_rows(conn, spec)? {
            // #10092: a baseline is never signed over a non-canonical row.
            let row = CanonicalRow::parse(spec, &cells)?;
            if latest_for(conn, spec.table, row.key())?.is_some() {
                continue;
            }
            table_seq = table_seq.saturating_add(1);
            let mut b = blank(spec.table, Op::Baseline, &store, &spec.covered());
            b.row_key = row.key().to_vec();
            b.seq = 1;
            b.row_digest = Some(row_digest(&row).to_vec());
            b.agent_id.clone_from(&who.agent_id);
            b.key_id.clone_from(&who.key_id);
            if let Some(ts) = fixed_at {
                b.attested_at = ts.to_string();
            }
            b.table_seq = table_seq;
            b.table_acc = acc.to_vec();
            sign(&mut b, &who.signing);
            insert_row(conn, &b)?;
        }
    }
    Ok(())
}

/// Arm the row-attestation funnel on `conn` when a session signer exists.
///
/// # Errors
///
/// A bound-key mismatch, a missing v103 table, or a failure to register
/// the function or create the triggers. The caller refuses to open the
/// connection (fail closed).
pub fn install(conn: &Connection) -> Result<ArmState> {
    if crate::identity::session_signer::session_signer().is_none() {
        // decision: refuse writes from a no-signer process on an armed store
        // over silent unattested writes because drift becomes a permanent
        // REFUSE_ROW_DRIFT (#10091).
        if was_armed(conn)? {
            register(conn, SignerSource::Session)?;
            return Ok(ArmState::Refusing);
        }
        return Ok(ArmState::NoSigner);
    }
    match session_identity(conn) {
        Ok(who) => arm(conn, &who, SignerSource::Session),
        // An unbound or mismatched key refuses every write at write time
        // with the exact reason; arming still installs the triggers.
        Err(_) => {
            register(conn, SignerSource::Session)?;
            Ok(ArmState::Armed)
        }
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static TEST_INJECT_RECONCILE_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static TEST_INJECT_DISARM_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(super) fn sign_cutovers_for_test(
    conn: &Connection,
    agent_id: &str,
    signing: &ed25519_dalek::SigningKey,
    sealed: &SealState,
) -> Result<()> {
    let who = Signer {
        agent_id: agent_id.to_string(),
        key_id: key_id_of(&signing.verifying_key()),
        signing: signing.clone(),
    };
    sign_cutovers(conn, &who, sealed)
}

#[cfg(test)]
pub(super) use self::verify_and_snapshot::{check_snapshot_with, seal_at_arm, seal_marks};

#[cfg(test)]
#[path = "sqlite_tests.rs"]
mod tests;

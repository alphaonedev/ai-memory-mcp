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

use super::seal::{self, SealRecord, SealState};
use super::{
    Attestation, CanonicalRow, Cell, FORMAT_VERSION, LiveRow, Op, Report, Retention,
    STORE_ROW_TABLE, TABLES, TableSpec, ZERO_DIGEST, acc_add, acc_sub, acc_term,
    attestation_digest, encode_key, key_id_of, row_digest, sign, spec_for,
};
use anyhow::{Context as _, Result};
use rusqlite::functions::FunctionFlags;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, params};

/// The v103 DDL (additive: one new table and its indexes).
pub const MIGRATION_V103_SQLITE: &str =
    include_str!("../../../migrations/sqlite/0087_v104_row_attestations.sql");

// L-3 (PR 10083): every statement that filters `row_attestations` on `op`.
// Each one must be an index search, never a table scan: the Supersede
// prunes run on every attested write, and the cutover probes on every arm.
// `query_plans_of_op_filters_are_index_searches_l3` pins their plans.

/// Supersede prune 1: the older attestations of the row just written.
pub(super) const PRUNE_SUPERSEDED_SQL: &str =
    "DELETE FROM row_attestations WHERE table_name = ?1 AND row_key = ?2 AND seq < ?3";
/// Supersede prune 2: the delete tombstones of every other row of the table.
pub(super) const PRUNE_TOMBSTONES_SQL: &str =
    "DELETE FROM row_attestations WHERE table_name = ?1 AND op = 'delete' AND row_key <> ?2";
/// Any signed cutover (the database was armed once).
pub(super) const SIGNED_CUTOVER_SQL: &str =
    "SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL LIMIT 1";
/// The first unsigned cutover of any table.
pub(super) const UNSIGNED_CUTOVER_SQL: &str = "SELECT table_name FROM row_attestations \
     WHERE op = 'cutover' AND signature IS NULL ORDER BY id LIMIT 1";
/// The unsigned cutover of one table.
pub(super) const TABLE_UNSIGNED_CUTOVER_SQL: &str = "SELECT id FROM row_attestations \
     WHERE table_name = ?1 AND op = 'cutover' AND signature IS NULL";

/// Name of the scalar function the TEMP triggers call.
pub const ATTEST_FN: &str = "ai_memory_row_attest_10040";

/// Prefix of every refusal the funnel returns (C-4 exact error).
pub const ROW_ATTEST_REFUSAL_PREFIX: &str =
    "ATTESTATION_FAILED: row attestation (#10040) refused this write";

/// Refusal: the database has no `row_attestations` cutover for the table.
pub const REFUSE_NO_CUTOVER: &str = "the table has no cutover watermark";
/// Refusal: the session key no longer matches the agent's bound key.
pub const REFUSE_KEY_MISMATCH: &str = "the session key is not the agent's bound key";
/// Refusal (#10171): the session key is bound in the store but not held as a
/// current key in the out-of-database trust anchor.
pub const REFUSE_KEY_NOT_ANCHORED: &str =
    "the session key is not in the trust anchor for this agent";
/// Refusal prefix (#10171 / #10173): the out-of-database trust anchor is
/// unreadable, missing, empty, or malformed.
pub const REFUSE_ANCHOR_UNUSABLE: &str = "trust anchor unusable";
/// Refusal: no session signer is installed.
pub const REFUSE_NO_SIGNER: &str = "no session signer is installed";
/// Refusal (A-8): a cutover watermark lost the signature it was given; it
/// is never signed again at arm time.
pub const REFUSE_STRIPPED_CUTOVER: &str =
    "a signed cutover watermark lost its signature and is not signed again";
/// Refusal (#10088): the trust anchor holds a seal for this database file,
/// so it was armed, and a cutover in it is unsigned. An unsigned cutover in a
/// sealed file is a removed signature (however pristine it looks) and is
/// never signed: nothing unsigned decides what must be signed.
pub const REFUSE_SEALED_UNSIGNED_CUTOVER: &str = "the trust anchor records this database as \
     armed, so an unsigned cutover is a removed signature and is never signed";
/// Refusal (#10087): the anchored seal of this database cannot be read.
pub const REFUSE_SEAL_UNREADABLE: &str = "the anchored seal of this database cannot be read";
/// Refusal: the row changed outside the funnel since its last attestation.
pub const REFUSE_ROW_DRIFT: &str =
    "the row changed outside the funnel since its latest attestation";
/// Refusal (#10112 Option B, vote V1-RECOVER-REBIND-ATTEST R-8 / R-13):
/// guardian recovery rebinds `_agents` on an attested store and requires a
/// signing arm holding `K_new.priv`; a verify-only arm or backend without a
/// `K_new` signing arm is refused with zero writes.
pub const REFUSE_RECOVERY_VERIFY_ONLY: &str = "recovery rebind requires a signing arm holding K_new.priv \
     (verify-only arm refused; Option B, #10112)";
/// Refusal (#10112 R-8): `K_new.priv` is missing from the key directory.
pub const REFUSE_RECOVERY_MISSING_PRIV: &str =
    "recovery rebind requires K_new private key inside the key directory (Option B, #10112)";
/// Refusal (#10112 R-4): signing arm's `K_new` public key disagrees with `--successor-pubkey`.
pub const REFUSE_RECOVERY_KEY_MISMATCH: &str =
    "recovery signing arm K_new public key does not match --successor-pubkey (#10112)";
/// Refusal (#10112 R-9): replaying an already-applied recovery record or epoch.
pub const REFUSE_RECOVERY_REPLAY: &str =
    "recovery record or epoch already applied (replay refused; #10112)";
/// Refusal (#10112 R-2): guardian set or threshold disagrees with a prior signed lineage record.
pub const REFUSE_RECOVERY_QUORUM_DRIFT: &str =
    "recovery guardian set does not match prior signed lineage record (#10112 R-2)";
/// Refusal (#10112 R-7): anchor current key is not backed by a quorum-verified lineage record.
pub const REFUSE_ANCHOR_UNATTESTED_KEY_SWAP: &str =
    "anchor current key is not backed by a quorum-verified lineage record (#10112 R-7)";
/// Refusal (#10112 R-8 / C-F14): direct `db::append_recovery` on an armed SQLite store.
pub const REFUSE_DIRECT_RECOVERY_ON_ARMED_STORE: &str = "armed store: use `ai-memory identity recover` with a signing arm instead of direct `append_recovery` (#10112 R-8)";
/// Refusal (#10112 R-13 / C-F2): PostgreSQL armed-store guardian recovery is not yet supported.
pub const REFUSE_PG_RECOVERY_ARMED_UNSUPPORTED: &str = "PostgreSQL armed-store guardian recovery is not yet supported (no PG row-attestation K_new signing arm; #10112 R-13)";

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

/// Refusal (#10091): a connection opened without the arming constructor
/// tried to write an attested table.
pub const REFUSE_UNARMED_HANDLE: &str = "this connection is not armed for attested writes";

/// Refusal (#10375 / #10141): disarm/reconcile of the temporary arming funnel
/// failed; the connection has been poisoned with refusal triggers so no
/// unattested write can slip through.
pub const REFUSE_FUNNEL_POISONED: &str =
    "row attestation funnel reconcile failed; connection poisoned against unattested writes";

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
pub(crate) fn was_armed(conn: &Connection) -> Result<bool> {
    was_armed_with(conn, None)
}

/// #10091 / #10112 (C-F14) — explicit-anchor twin of [`was_armed`]: when
/// `anchor_dir` is `Some`, checks the seal strictly under `anchor_dir` rather
/// than consulting ambient `AI_MEMORY_KEY_DIR`; always falls through to the
/// database's `row_attestations` signed-cutover probe when unsealed so an armed
/// SQLite store is still detected even if `AI_MEMORY_KEY_DIR` is unset.
pub(crate) fn was_armed_with(
    conn: &Connection,
    anchor_dir: Option<&std::path::Path>,
) -> Result<bool> {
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

fn refusal(reason: &str) -> String {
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

fn cell_of(v: ValueRef<'_>) -> Cell {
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
        .format("%Y-%m-%dT%H:%M:%S%.6fZ")
        .to_string()
}

fn row_attest_read_context(table: &str) -> String {
    format!("row attestation read of {table}")
}

fn select_all_attestations_sql() -> String {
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
pub(crate) fn migrate_v104(conn: &Connection) -> Result<()> {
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
struct Signer {
    agent_id: String,
    key_id: String,
    signing: ed25519_dalek::SigningKey,
}

fn session_identity(conn: &Connection) -> Result<Signer, String> {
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
fn verify_bound_key(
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

fn refuse_anchor_unusable(why: &dyn std::fmt::Display) -> String {
    refusal(&format!("{REFUSE_ANCHOR_UNUSABLE}: {why}"))
}

fn bound_identity(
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
enum SignerSource {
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

fn store_id(conn: &Connection) -> Result<String, String> {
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
}

fn latest_for(conn: &Connection, table: &str, key: &[u8]) -> rusqlite::Result<Option<Latest>> {
    conn.query_row(
        "SELECT seq, op, row_digest, attestation_digest FROM row_attestations \
         WHERE table_name = ?1 AND row_key = ?2 AND op NOT IN ('cutover', 'store') \
         ORDER BY seq DESC LIMIT 1",
        params![table, key],
        |r| {
            Ok(Latest {
                seq: r.get(0)?,
                op: r.get(1)?,
                row_digest: r.get(2)?,
                digest: r.get(3)?,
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
    let mut old = ch.old;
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
                new: Some(d),
            }])
        }
        ("D", len) if len == n => {
            let (key, d) = one(vals)?;
            Ok(vec![Change {
                spec,
                key,
                op: Op::Delete,
                old: Some(d),
                new: None,
            }])
        }
        ("U", len) if len == 2 * n => {
            let (old_cells, new_cells) = vals.split_at(n);
            let (ok, od) = one(old_cells)?;
            let (nk, nd) = one(new_cells)?;
            if ok != nk {
                return Ok(vec![
                    Change {
                        spec,
                        key: ok,
                        op: Op::Delete,
                        old: Some(od),
                        new: None,
                    },
                    Change {
                        spec,
                        key: nk,
                        op: Op::Insert,
                        old: None,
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

fn trigger_sql(spec: &TableSpec) -> String {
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

fn sign_cutovers(conn: &Connection, who: &Signer, sealed: &SealState) -> Result<()> {
    sign_cutovers_at(conn, who, sealed, None)
}

fn sign_cutovers_at(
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
             table_acc = ?4, signature = ?5, attestation_digest = ?6 WHERE id = ?7",
            params![
                cut.agent_id,
                cut.key_id,
                cut.attested_at,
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

/// #10141 / PR #10207 F2 — Typed commit outcome of [`TxnArmed`].
///
/// Distinguishes a durable DB `COMMIT` whose post-commit seal advance or
/// funnel reconcile failed (`CommittedPostCommitFailed`) from a pre-commit
/// failure (`Err`, where the transaction rolled back and nothing landed).
/// Callers synchronizing external key material MUST NOT retry the DB write or
/// abandon disk handoff when `CommittedPostCommitFailed` is returned.
#[derive(Debug)]
#[must_use = "inspect TxnCommitOutcome so post-commit failures are not treated as rollback"]
pub enum TxnCommitOutcome {
    /// DB transaction committed, optional seal advanced, and connection funnel
    /// reconciled cleanly.
    Clean,
    /// DB transaction COMMITTED durably, but post-commit seal advance and/or
    /// funnel reconcile failed (connection has been poisoned with
    /// [`REFUSE_FUNNEL_POISONED`] if reconcile failed).
    CommittedPostCommitFailed {
        /// Combined post-commit failure error to surface to the operator.
        error: anyhow::Error,
    },
}

impl TxnCommitOutcome {
    /// Convert to `Result<()>` for callers that have no separate disk handoff
    /// step to finish after commit.
    ///
    /// # Errors
    ///
    /// Returns the post-commit `error` when [`Self::CommittedPostCommitFailed`].
    pub fn into_result(self) -> Result<()> {
        match self {
            Self::Clean => Ok(()),
            Self::CommittedPostCommitFailed { error } => Err(error),
        }
    }
}

/// #10141 / PR #10207 F4 — Unforgeable proof that `signing` matches the bound
/// key for `agent_id` AND that the trust anchor verifies against the lineage
/// chain inside an open [`crate::storage::connection::WriteTxn`].
///
/// Constructible ONLY by [`BoundArmProof::verify_in_tx`]; no caller outside
/// this module can forge a proof or arm a `WriteTxn` without running the checks.
pub struct BoundArmProof<'a> {
    who: Signer,
    _txn_lifetime: std::marker::PhantomData<&'a ()>,
}

impl<'a> BoundArmProof<'a> {
    /// Verify `signing` against the bound key for `agent_id` and validate any
    /// anchored trust directory against the lineage chain inside an open
    /// [`crate::storage::connection::WriteTxn`].
    ///
    /// # Errors
    ///
    /// `REFUSE_KEY_MISMATCH` if `signing` is not the bound key for `agent_id`,
    /// or `REFUSE_ANCHOR_UNATTESTED_KEY_SWAP` if the trust anchor was bare-swapped.
    pub fn verify_in_tx(
        txn: &crate::storage::connection::WriteTxn<'a>,
        agent_id: &str,
        signing: &ed25519_dalek::SigningKey,
    ) -> Result<Self> {
        Self::verify_in_tx_in_dir(txn, agent_id, signing, None)
    }

    /// Variant of [`Self::verify_in_tx`] that loads the trust anchor from an
    /// explicit `anchor_dir` (e.g. CLI `--key-dir`) when `Some`, falling back
    /// to [`super::anchor::TrustAnchor::from_key_dir`] when `None`.
    pub fn verify_in_tx_in_dir(
        txn: &crate::storage::connection::WriteTxn<'a>,
        agent_id: &str,
        signing: &ed25519_dalek::SigningKey,
        anchor_dir: Option<&std::path::Path>,
    ) -> Result<Self> {
        let conn = txn.conn();
        // 1. Verify the signing key matches `_agents.pubkey` (`REFUSE_KEY_MISMATCH`).
        let bound = verify_bound_key(conn, agent_id, signing).map_err(anyhow::Error::msg)?;
        // 2. Verify anchor-vs-lineage consistency (`REFUSE_ANCHOR_UNATTESTED_KEY_SWAP`)
        //    BEFORE #10171 `holds_current_key` so a bare anchor swap surfaces its
        //    specific diagnostic while keeping #10171 enforcement intact.
        let loaded = match anchor_dir {
            Some(dir) => super::anchor::TrustAnchor::load_dir(dir),
            None => super::anchor::TrustAnchor::from_key_dir(),
        };
        match loaded {
            super::anchor::AnchorLoad::Anchored(ref anchored) => {
                crate::storage::recovery_rebind::verify_anchor_against_lineage_for_store(
                    conn, anchored,
                )?;
                if !anchored.holds_current_key(agent_id, &bound) {
                    anyhow::bail!("{}", refusal(REFUSE_KEY_NOT_ANCHORED));
                }
            }
            super::anchor::AnchorLoad::Unanchored(why) => {
                anyhow::bail!("{}", refuse_anchor_unusable(&why));
            }
        }
        Ok(Self {
            who: Signer {
                agent_id: agent_id.to_string(),
                key_id: key_id_of(&bound),
                signing: signing.clone(),
            },
            _txn_lifetime: std::marker::PhantomData,
        })
    }
}

/// Zero-sized token consumed on commit/rollback so [`TxnArmed`] holds
/// [`crate::storage::connection::WriteTxn`] directly (no `Option`, no
/// `.expect()`, no boolean flag, no `unsafe`).
struct ArmedCleanupToken;

/// #10141 / #10375 — Transaction-bound row-attestation arming guard.
///
/// The armed state for key-transition paths (`identity succeed`, guardian
/// recovery rebind) is unrepresentable outside an open
/// [`crate::storage::WriteTxn`]: callers obtain [`TxnArmed`] ONLY by handing an
/// open `WriteTxn` plus a verified proof to [`TxnArmed::arm_for_succession`],
/// [`TxnArmed::arm_for_recovery`], or [`TxnArmed::arm_with_bound_proof`].
///
/// Every exit (commit, rollback, refusal, error, or panic unwind) reconciles
/// the funnel inside an IMMEDIATE [`crate::storage::connection::WriteTxn`]
/// (#5084) and poisons the connection with [`REFUSE_FUNNEL_POISONED`] if
/// reconciliation fails, so no exit ever leaves an armed store accepting
/// unsigned writes or discards a reconcile error.
#[must_use = "TxnArmed rolls back and disarms on drop unless committed"]
pub struct TxnArmed<'c> {
    txn: crate::storage::connection::WriteTxn<'c>,
    seal_on_commit: Option<std::path::PathBuf>,
    cleanup: Option<ArmedCleanupToken>,
}

impl<'c> TxnArmed<'c> {
    /// Borrow the SQLite connection guarded by this armed transaction.
    #[must_use]
    pub const fn conn(&self) -> &'c Connection {
        self.txn.conn()
    }

    /// Borrow the open [`crate::storage::WriteTxn`] owned by this armed guard
    /// (panic-free by construction — no `Option` or `.expect()`).
    #[must_use]
    pub const fn txn(&self) -> &crate::storage::connection::WriteTxn<'c> {
        &self.txn
    }

    /// #10141 / #10089 — arm `txn` for a lineage succession using the
    /// validated [`crate::storage::SuccessionChecked`] proof.
    ///
    /// # Errors
    ///
    /// Fails closed (rolling back `txn` and disarming/reconciling `conn`,
    /// poisoning `conn` and merging errors if reconcile fails) on bound-key
    /// mismatch, bare-swapped anchor, unreadable seal, stripped cutover, or
    /// trigger registration error.
    pub fn arm_for_succession(
        txn: crate::storage::connection::WriteTxn<'c>,
        checked: &crate::storage::SuccessionChecked<'_>,
    ) -> Result<Self> {
        Self::arm_for_succession_in_dir(txn, checked, None)
    }

    /// Variant of [`Self::arm_for_succession`] using an explicit `anchor_dir`
    /// (e.g. CLI `--key-dir`) when `Some`.
    pub fn arm_for_succession_in_dir(
        txn: crate::storage::connection::WriteTxn<'c>,
        checked: &crate::storage::SuccessionChecked<'_>,
        anchor_dir: Option<&std::path::Path>,
    ) -> Result<Self> {
        let proof = match BoundArmProof::verify_in_tx_in_dir(
            &txn,
            checked.agent_id(),
            checked.signing_key(),
            anchor_dir,
        ) {
            Ok(p) => p,
            Err(err) => {
                let conn = txn.conn();
                txn.rollback();
                let restore_res = disarm_and_reconcile_funnel(conn);
                return Err(merge_err_and_restore(err, restore_res));
            }
        };
        Self::arm_with_bound_proof(txn, proof)
    }

    /// #10141 / PR #10207 F4 — arm an open `WriteTxn` using an unforgeable
    /// [`BoundArmProof`] verified inside `txn`.
    ///
    /// # Errors
    ///
    /// Propagates cutover-signing, store-id, or trigger-registration errors.
    /// On error `txn` rolls back and `conn` is disarmed/reconciled (or
    /// poisoned with [`REFUSE_FUNNEL_POISONED`] if reconciliation fails), with
    /// both errors merged (never discarded).
    pub fn arm_with_bound_proof(
        txn: crate::storage::connection::WriteTxn<'c>,
        proof: BoundArmProof<'_>,
    ) -> Result<Self> {
        let conn = txn.conn();
        let res = (|| -> Result<Option<std::path::PathBuf>> {
            let anchor = super::anchor::TrustAnchor::from_key_dir();
            if let super::anchor::AnchorLoad::Anchored(ref anchored) = anchor {
                crate::storage::recovery_rebind::verify_anchor_against_lineage_for_store(
                    conn, anchored,
                )?;
            }
            let seal_file = seal::path_for(&anchor, seal::db_of(conn).as_deref());
            let sealed = seal_file
                .as_deref()
                .map_or(SealState::NotSealed, seal::read);
            if cutovers_all_signed(conn, &sealed) {
                store_id(conn)
                    .map_err(anyhow::Error::msg)
                    .map_err(|e| e.context(CUTOVER_SIGNING_CONTEXT))?;
            } else {
                sign_cutovers(conn, &proof.who, &sealed)
                    .map_err(|e| e.context(CUTOVER_SIGNING_CONTEXT))?;
            }
            register(conn, SignerSource::Fixed(proof.who))?;
            Ok(seal_file)
        })();

        match res {
            Ok(seal_on_commit) => Ok(Self {
                txn,
                seal_on_commit,
                cleanup: Some(ArmedCleanupToken),
            }),
            Err(err) => {
                txn.rollback();
                let restore_res = disarm_and_reconcile_funnel(conn);
                Err(merge_err_and_restore(err, restore_res))
            }
        }
    }

    /// #10112 (Option B, vote V1-RECOVER-REBIND-ATTEST R-5/R-9) / #10141 — arm
    /// an open recovery `WriteTxn` with the verified successor key `K_new` and
    /// the single handoff timestamp `attested_at`.
    ///
    /// Crate-private: reachable only from `storage::recovery_rebind` after
    /// consuming a quorum-verified `RecoveryChecked` proof.
    ///
    /// # Errors
    ///
    /// Fails closed (rolling back `txn` and disarming/reconciling `conn`,
    /// poisoning `conn` and merging errors if reconcile fails) if the anchor is
    /// unanchored/swapped, the store identity or seal is unreadable, or trigger
    /// registration fails.
    pub(crate) fn arm_for_recovery(
        txn: crate::storage::connection::WriteTxn<'c>,
        agent_id: &str,
        k_new_signing: &ed25519_dalek::SigningKey,
        anchor_dir: &std::path::Path,
        attested_at: &str,
    ) -> Result<Self> {
        let conn = txn.conn();
        let res = (|| -> Result<()> {
            let verifying = k_new_signing.verifying_key();
            let who = Signer {
                agent_id: agent_id.to_string(),
                key_id: key_id_of(&verifying),
                signing: k_new_signing.clone(),
            };
            let anchor = super::anchor::TrustAnchor::load_dir(anchor_dir);
            match &anchor {
                super::anchor::AnchorLoad::Anchored(anchored) => {
                    crate::storage::recovery_rebind::verify_anchor_against_lineage_for_store(
                        conn, anchored,
                    )?;
                }
                super::anchor::AnchorLoad::Unanchored(why) => {
                    anyhow::bail!("{REFUSE_ANCHOR_UNATTESTED_KEY_SWAP}: {why}");
                }
            }
            let seal_file = seal::path_for(&anchor, seal::db_of(conn).as_deref());
            let sealed = seal_file
                .as_deref()
                .map_or(SealState::NotSealed, seal::read);
            if cutovers_all_signed(conn, &sealed) {
                store_id(conn)
                    .map_err(anyhow::Error::msg)
                    .map_err(|e| e.context("row attestation recovery arm (#10112)"))?;
            } else {
                sign_cutovers_at(conn, &who, &sealed, Some(attested_at))
                    .map_err(|e| e.context("row attestation recovery cutover signing (#10112)"))?;
            }
            register(
                conn,
                SignerSource::FixedAt {
                    who,
                    attested_at: attested_at.to_string(),
                },
            )?;
            Ok(())
        })();

        match res {
            Ok(()) => Ok(Self {
                txn,
                seal_on_commit: None,
                cleanup: Some(ArmedCleanupToken),
            }),
            Err(err) => {
                txn.rollback();
                let restore_res = disarm_and_reconcile_funnel(conn);
                Err(merge_err_and_restore(err, restore_res))
            }
        }
    }

    /// Commit the transaction, advance the anchored seal (if configured), and
    /// reconcile the connection's funnel so no temporary `Fixed` / `FixedAt`
    /// trigger binding outlives the transaction.
    ///
    /// # Errors
    ///
    /// Returns `Err` ONLY on pre-commit failure (the transaction rolled back
    /// and `conn` was disarmed/reconciled or poisoned). Returns
    /// `Ok(TxnCommitOutcome::CommittedPostCommitFailed { error })` when `COMMIT`
    /// succeeded durably but post-commit seal advance or funnel reconciliation
    /// failed.
    pub fn commit(self) -> Result<TxnCommitOutcome> {
        self.commit_with_restore(|c| install(c).map(|_| ()))
    }

    pub(crate) fn commit_with_restore(
        mut self,
        restore_fn: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<TxnCommitOutcome> {
        let Some(_token) = self.cleanup.take() else {
            return Ok(TxnCommitOutcome::Clean);
        };
        let conn = self.txn.conn();
        if let Err(commit_err) = self.txn.commit_in_place() {
            self.txn.rollback_in_place();
            let restore_res = disarm_and_reconcile_funnel(conn);
            return Err(merge_err_and_restore(
                anyhow::Error::from(commit_err),
                restore_res,
            ));
        }
        let seal_res = if let Some(path) = self.seal_on_commit.as_deref() {
            seal_marks(conn).and_then(|rec| {
                seal::advance(path, &rec).map_err(|e| e.context("row attestation seal (#10087)"))
            })
        } else {
            Ok(())
        };
        let restore_res = disarm_and_reconcile_with(conn, restore_fn);
        match merge_txn_and_restore(seal_res, restore_res) {
            Ok(()) => Ok(TxnCommitOutcome::Clean),
            Err(error) => Ok(TxnCommitOutcome::CommittedPostCommitFailed { error }),
        }
    }

    pub(crate) fn rollback_with_restore(
        mut self,
        restore_fn: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<()> {
        let Some(_token) = self.cleanup.take() else {
            return Ok(());
        };
        let conn = self.txn.conn();
        self.txn.rollback_in_place();
        disarm_and_reconcile_with(conn, restore_fn)
    }
}

impl Drop for TxnArmed<'_> {
    fn drop(&mut self) {
        if self.cleanup.take().is_some() {
            let conn = self.txn.conn();
            self.txn.rollback_in_place();
            if let Err(err) = disarm_and_reconcile_funnel(conn) {
                // #10375: `disarm_and_reconcile_funnel` has already poisoned
                // `conn` with `REFUSE_FUNNEL_POISONED` triggers so no unsigned
                // write can land. Emit diagnostic without panicking during unwind.
                let _ = std::io::Write::write_fmt(
                    &mut std::io::stderr(),
                    format_args!(
                        "ERROR #10141: TxnArmed drop disarm/restore failed (connection poisoned): {err:#}\n"
                    ),
                );
            }
        }
    }
}

fn merge_err_and_restore(primary: anyhow::Error, restore: Result<()>) -> anyhow::Error {
    match restore {
        Ok(()) => primary,
        Err(restore_err) => primary.context(format!(
            "additionally failed to reconcile row-attestation funnel: {restore_err:#}"
        )),
    }
}

fn merge_txn_and_restore(primary: Result<()>, restore: Result<()>) -> Result<()> {
    match (primary, restore) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
        (Err(primary_err), Err(restore_err)) => {
            Err(merge_err_and_restore(primary_err, Err(restore_err)))
        }
    }
}

/// Remove every temporary `ra10040_*` trigger and unregister `ATTEST_FN` on
/// `conn` (SQLite `ROLLBACK` does not undo C-API scalar-function registrations).
fn disarm_temp_funnel(conn: &Connection) -> Result<()> {
    #[cfg(test)]
    if TEST_INJECT_DISARM_FAILURE.with(|c| c.replace(false)) {
        anyhow::bail!("injected disarm_temp_funnel failure (#10375)");
    }
    for spec in TABLES {
        let t = spec.table;
        let sql = format!(
            "DROP TRIGGER IF EXISTS temp.ra10040_{t}_ins;\
             DROP TRIGGER IF EXISTS temp.ra10040_{t}_upd;\
             DROP TRIGGER IF EXISTS temp.ra10040_{t}_del;"
        );
        conn.execute_batch(&sql)
            .with_context(|| format!("drop temp row attestation triggers on {t}"))?;
    }
    conn.remove_function(ATTEST_FN, -1)
        .context("remove row attestation scalar function")?;
    Ok(())
}

/// #10375 — Poison `conn` against every attested-table write after a failed
/// funnel disarm/reconcile: drops any lingering `ra10040_*` triggers, removes
/// `ATTEST_FN`, and installs TEMP BEFORE refusal triggers aborting with
/// [`REFUSE_FUNNEL_POISONED`].
fn poison_connection(conn: &Connection) -> Result<()> {
    for spec in TABLES {
        let t = spec.table;
        let _ = conn.execute_batch(&format!(
            "DROP TRIGGER IF EXISTS temp.ra10040_{t}_ins;\
             DROP TRIGGER IF EXISTS temp.ra10040_{t}_upd;\
             DROP TRIGGER IF EXISTS temp.ra10040_{t}_del;"
        ));
    }
    let _ = conn.remove_function(ATTEST_FN, -1);
    let reason = refusal(REFUSE_FUNNEL_POISONED).replace('\'', "''");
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
                "CREATE TEMP TRIGGER IF NOT EXISTS ra10091_poison_{t}_{tag} BEFORE {op} ON main.\"{t}\" \
                 BEGIN SELECT RAISE(ABORT, '{reason}'); END;"
            ));
        }
        conn.execute_batch(&sql)
            .with_context(|| format!("install poisoned-funnel refusal triggers on {t}"))?;
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static TEST_INJECT_RECONCILE_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TEST_INJECT_DISARM_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// #10375 / #5084 — Disarm temporary `Fixed`/`FixedAt` bindings and run
/// `restore_fn` inside an IMMEDIATE [`crate::storage::connection::WriteTxn`]
/// when `conn` is in autocommit mode (no DEFERRED `SAVEPOINT`). A failed
/// disarm NEVER skips `restore_fn` (both errors are merged). If opening the
/// reconcile transaction, disarming, restoring, or committing fails, the
/// reconcile transaction rolls back and `conn` is poisoned with
/// [`REFUSE_FUNNEL_POISONED`] triggers so no unattested write can land.
fn disarm_and_reconcile_with(
    conn: &Connection,
    restore_fn: impl FnOnce(&Connection) -> Result<()>,
) -> Result<()> {
    let mut reconcile_txn = if conn.is_autocommit() {
        match crate::storage::connection::WriteTxn::begin(conn)
            .context("begin row-attestation reconcile immediate txn")
        {
            Ok(txn) => Some(txn),
            Err(begin_err) => {
                let poison_res = poison_connection(conn);
                return Err(merge_err_and_restore(
                    begin_err.context(REFUSE_FUNNEL_POISONED),
                    poison_res,
                ));
            }
        }
    } else {
        None
    };
    let disarm_res = disarm_temp_funnel(conn);
    let restore_res = restore_fn(conn);
    match merge_txn_and_restore(disarm_res, restore_res) {
        Ok(()) => {
            if let Some(ref mut txn) = reconcile_txn
                && let Err(commit_err) = txn
                    .commit_in_place()
                    .context("commit row-attestation reconcile immediate txn")
            {
                txn.rollback_in_place();
                drop(reconcile_txn);
                let poison_res = poison_connection(conn);
                return Err(merge_err_and_restore(
                    commit_err.context(REFUSE_FUNNEL_POISONED),
                    poison_res,
                ));
            }
            Ok(())
        }
        Err(reconcile_err) => {
            if let Some(ref mut txn) = reconcile_txn {
                txn.rollback_in_place();
            }
            drop(reconcile_txn);
            let poison_res = poison_connection(conn);
            Err(merge_err_and_restore(
                reconcile_err.context(REFUSE_FUNNEL_POISONED),
                poison_res,
            ))
        }
    }
}

/// Strip temporary `Fixed` / `FixedAt` bindings and restore `conn` to its
/// canonical [`install`] posture inside one IMMEDIATE reconcile transaction,
/// poisoning `conn` with [`REFUSE_FUNNEL_POISONED`] on failure (#10375).
fn disarm_and_reconcile_funnel(conn: &Connection) -> Result<()> {
    disarm_and_reconcile_with(conn, |c| {
        #[cfg(test)]
        if TEST_INJECT_RECONCILE_FAILURE.with(|flag| flag.replace(false)) {
            anyhow::bail!("injected install failure after disarm (#10375)");
        }
        match install(c)? {
            ArmState::Armed | ArmState::NoSigner | ArmState::Refusing => Ok(()),
        }
    })
}

fn arm(conn: &Connection, who: &Signer, source: SignerSource) -> Result<ArmState> {
    // The cutover read and its signed insert run in one BEGIN IMMEDIATE
    // write transaction (#5084): a DEFERRED one read the watermarks under
    // a shared lock and could fail its write upgrade against a concurrent
    // opener. Inside a caller's transaction the work joins it, and an
    // error is returned for that caller to roll back; either way the
    // connection is not armed (fail closed).
    let anchor = super::anchor::TrustAnchor::from_key_dir();
    if let super::anchor::AnchorLoad::Anchored(ref anchored) = anchor {
        // #10112 R-7 / #10160: fail-closed production enforcement on session
        // boot (`install`) arming — refuse to arm against an anchor whose
        // current key was bare-swapped outside a verified lineage chain.
        crate::storage::recovery_rebind::verify_anchor_against_lineage_for_store(conn, anchored)?;
    }
    let seal_file = seal::path_for(&anchor, seal::db_of(conn).as_deref());
    let sealed = seal_file
        .as_deref()
        .map_or(SealState::NotSealed, seal::read);
    // L-4 (PR 10083): with every cutover signed and the seal readable,
    // `sign_cutovers` writes nothing and refuses nothing beyond a missing
    // store identity, so that check runs alone and the open takes no write
    // lock. Any other state, and any probe error, keeps the IMMEDIATE path.
    if cutovers_all_signed(conn, &sealed) {
        store_id(conn)
            .map_err(anyhow::Error::msg)
            .map_err(|e| e.context(CUTOVER_SIGNING_CONTEXT))?;
    } else {
        crate::storage::connection::in_write_txn(conn, || sign_cutovers(conn, who, &sealed))
            .map_err(|e| e.context(CUTOVER_SIGNING_CONTEXT))?;
    }
    seal_at_arm(conn, seal_file.as_deref())?;
    register(conn, source)?;
    Ok(ArmState::Armed)
}

/// #10112 / #10141 — clear the temporary recovery `FixedAt` trigger binding
/// after the recovery transaction finishes so a reused `Connection` never
/// stamps later writes with the frozen recovery timestamp.
pub(crate) fn restore_post_recovery_funnel(conn: &Connection) -> Result<()> {
    disarm_and_reconcile_funnel(conn)
}

/// #10112 (R-10) — advance the anchored seal strictly under `anchor_dir` after
/// recovery commits and the anchor swap completes (never reads or writes any
/// ambient `from_key_dir()` path outside `anchor_dir`).
pub(crate) fn advance_seal_after_recovery(
    conn: &Connection,
    anchor_dir: &std::path::Path,
) -> Result<()> {
    let db = seal::db_of(conn);
    let rec = seal_marks(conn)?;
    let explicit_anchor = super::anchor::TrustAnchor::load_dir(anchor_dir);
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
pub(crate) fn seal_is_current(conn: &Connection, anchor_dir: &std::path::Path) -> Result<bool> {
    let db = seal::db_of(conn);
    let explicit_anchor = super::anchor::TrustAnchor::load_dir(anchor_dir);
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
pub(super) fn seal_at_arm(conn: &Connection, seal_file: Option<&std::path::Path>) -> Result<()> {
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
pub(super) fn seal_marks(conn: &Connection) -> Result<SealRecord> {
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
fn cutovers_all_signed(conn: &Connection, sealed: &SealState) -> bool {
    if matches!(sealed, SealState::Unreadable { .. }) {
        return false;
    }
    matches!(
        conn.query_row(UNSIGNED_CUTOVER_SQL, [], |r| r.get::<_, String>(0))
            .optional(),
        Ok(None)
    )
}

fn register(conn: &Connection, source: SignerSource) -> Result<()> {
    conn.create_scalar_function(ATTEST_FN, -1, FunctionFlags::SQLITE_UTF8, move |ctx| {
        let args: Vec<Cell> = (0..ctx.len()).map(|i| cell_of(ctx.get_raw(i))).collect();
        // SAFETY: the connection handle is used only inside this call, on
        // the thread that runs the triggering statement, and is not kept.
        let inner = unsafe { ctx.get_connection() }?;
        attest_call(&inner, &source, &args)
            .map_err(|reason| rusqlite::Error::UserFunctionError(reason.into()))?;
        Ok(rusqlite::types::Null)
    })?;
    for spec in TABLES {
        conn.execute_batch(&trigger_sql(spec))
            .with_context(|| format!("row attestation triggers on {}", spec.table))?;
    }
    Ok(())
}

/// The `row_attestations` columns every attestation read selects, in the
/// order [`att_of_row`] decodes them.
const ATT_COLS: &str = "id, table_name, row_key, seq, op, row_digest, prior_digest, agent_id, \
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
        super::stream::tick(super::stream::Count::AttRead);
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
    super::stream::tick(super::stream::Count::Gather);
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
fn stream_rows(conn: &Connection, spec: &TableSpec, f: &mut dyn FnMut(&[Cell])) -> Result<()> {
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
        super::stream::tick(super::stream::Count::RowRead);
        cells.clear();
        for i in 0..spec.cols.len() {
            cells.push(cell_of(r.get_ref(i).with_context(ctx)?));
        }
        f(&cells);
    }
    Ok(())
}

/// #10116: the `SQLite` store as a [`super::stream::Source`]: every read
/// is a streaming query, so the verifier holds one row at a time.
struct SqliteSource<'c> {
    conn: &'c Connection,
    /// The defect line of each non-canonical live row (#10092), in read
    /// order (one line per defective row, never one per row).
    non_canonical: Vec<String>,
}

impl super::stream::Source for SqliteSource<'_> {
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
            f(&LiveRow {
                table: spec.table.to_string(),
                key: encode_key(spec, cells),
                digest,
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
    let anchor = super::anchor::TrustAnchor::from_key_dir();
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
        && matches!(report.outcome(), super::Outcome::Clean)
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
pub fn verify_sqlite_with(conn: &Connection, anchor: &super::anchor::AnchorLoad) -> Result<Report> {
    let sealed = seal::state_for(anchor, seal::db_of(conn).as_deref());
    Ok(verify_inner(conn, anchor, &sealed, true)?.0)
}

fn verify_inner(
    conn: &Connection,
    anchor: &super::anchor::AnchorLoad,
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
        let ctx = super::stream::Ctx {
            anchor,
            memory_id_of_key: &super::memory_id_of_key,
            seal: sealed,
        };
        let (mut report, marks) = super::stream::run(&mut src, &ctx)?;
        if let super::anchor::AnchorLoad::Anchored(anchored) = anchor {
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
const CUTOVER_SIGNING_CONTEXT: &str = "row attestation cutover signing (#10040)";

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
    check_snapshot_with(conn, target, &super::anchor::TrustAnchor::from_key_dir())
}

/// [`check_snapshot`] under the loaded `anchor`.
///
/// # Errors
///
/// As [`check_snapshot`].
pub(super) fn check_snapshot_with(
    conn: &Connection,
    target: &std::path::Path,
    anchor: &super::anchor::AnchorLoad,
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
        let stores: i64 = conn.query_row(
            "SELECT COUNT(*) FROM row_attestations WHERE table_name = ?1",
            [STORE_ROW_TABLE],
            |r| r.get(0),
        )?;
        if stores != 1 {
            return Err(refuse(&format!(
                "it holds {stores} store-identity rows, not one"
            )));
        }
        for spec in TABLES {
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
    anchor: &super::anchor::AnchorLoad,
    refuse: &dyn Fn(&str) -> anyhow::Error,
) -> Result<SnapshotVerdict> {
    let (report, marks) = verify_inner(conn, anchor, &SealState::NotSealed, false)?;
    match report.outcome() {
        super::Outcome::Clean => Ok(SnapshotVerdict::Verified(marks)),
        super::Outcome::Unanchored(why) => {
            // #10086 A-3: a signed snapshot with no out-of-database key
            // cannot be verified; it is refused, never let through.
            Err(refuse(&format!(
                "its row attestations cannot be verified: unanchored ({why})"
            )))
        }
        super::Outcome::Defective { count, first } => Err(refuse(&format!(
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
    let anchor = super::anchor::TrustAnchor::from_key_dir();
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
    let anchor = super::anchor::TrustAnchor::from_key_dir();
    match seal::path_for(&anchor, Some(target)) {
        Some(path) => seal::replace(&path, rec),
        None => Ok(()),
    }
}

#[cfg(test)]
#[path = "sqlite_tests.rs"]
mod tests;

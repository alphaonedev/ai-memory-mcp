// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.0 Pillar 1 (#1709) — attested-checkpoint sqlite free-functions.
//!
//! These operate on a raw [`rusqlite::Connection`] so BOTH the SAL
//! [`crate::store::sqlite::SqliteStore`] adapter (which delegates here) AND
//! the future MCP stdio `memory_checkpoint_*` tool handlers (which hold a
//! bare `Connection`, not a SAL store) share one implementation — exactly
//! the split [`crate::signals`] uses for the signed-signal surface. The
//! postgres adapter keeps its own sqlx-native path in
//! `crate::store::postgres`.
//!
//! Backs the v61 `checkpoints` table (conditional coordination gates whose
//! resolution is Ed25519-attested). The `signature` / `resolver_pubkey`
//! columns are persisted verbatim as byte vectors — a checkpoint resolved
//! with empty `signature` / `resolver_pubkey` is simply unattested; the
//! attested-resolution signing logic lands in a subsequent unit.

use crate::identity::keypair::AgentKeypair;
use crate::models::{Checkpoint, CheckpointState, ConditionType};
use rusqlite::{Connection, OptionalExtension, params};

pub mod reserved_kind;

/// Canonical checkpoint-resolution attestation helpers (re-exported from L1
/// `crate::identity::checkpoint_attest` so callers stay compatible).
pub use crate::identity::checkpoint_attest::{
    resolution_signable, resolution_signable_v2, sign_resolution_into, verify,
};

/// #3007 (Wave-2 Cluster B) — persist an EXTERNALLY-produced resolution
/// attestation (a detached operator Ed25519 signature + the resolver's ENROLLED
/// public key) onto an already-resolved checkpoint row.
///
/// The local MCP `epoch_advance` freeze-anchor gate
/// ([`crate::mcp::tools::checkpoint::handle_checkpoint_resolve`]) resolves the
/// anchor WITHOUT the daemon key — the daemon must never auto-sign a
/// caller-mintable freeze anchor — and, once the operator's signature has
/// verified against `resolved_by`'s enrolled key via
/// [`crate::federation::receive_auth::authorize_remote_checkpoint_resolution`],
/// stores it verbatim here so [`verify`] attests the resolution to the OPERATOR
/// who authorized it (separation of duties), not to the daemon. Mirrors the
/// attestation-column UPDATE inside [`resolve`] — the ONE site that owns the
/// `checkpoints.signature` / `resolver_pubkey` write.
///
/// # Errors
/// Propagates the `rusqlite` update error.
pub fn store_resolution_attestation(
    conn: &Connection,
    id: &str,
    signature: &[u8],
    resolver_pubkey: &[u8],
) -> rusqlite::Result<()> {
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    conn.execute(
        "UPDATE checkpoints SET signature = ?1, resolver_pubkey = ?2 WHERE id = ?3",
        params![signature, resolver_pubkey, id],
    )?;
    Ok(())
}

/// #3007 (Wave-2 Cluster B) — whether the auto-supplied signing key must be
/// WITHHELD from signing this checkpoint's resolution.
///
/// True for an `epoch_advance` freeze anchor under the certified / `asi-hard`
/// posture. Every reachable auto-signing resolve funnel that would otherwise
/// apply the daemon/node key — the local MCP handler, the HTTP
/// `resolve_checkpoint` sqlite lane (via [`resolve`]), and the postgres SAL
/// twin ([`crate::store::MemoryStoreCoordination::checkpoint_resolve`]) — consults this ONE
/// predicate, so the control cannot be bypassed on any surface or backend
/// (#1552-class parity). A withheld resolution still applies but stays
/// `Unsigned` / `verify() == false`: peers under
/// `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` REJECT it
/// ([`crate::federation::receive_auth::authorize_remote_checkpoint_resolution`]),
/// so a caller-mintable epoch anchor can never be broadcast-accepted.
///
/// This targets the AUTO-SUPPLIED key ONLY: the operator epoch-apply ceremony
/// (`crate::cli::epoch_apply`) signs via [`sign_resolution_into`] DIRECTLY (it
/// never routes through [`resolve`]), and the local MCP handler stores an
/// operator's externally-verified attestation via
/// [`store_resolution_attestation`] — both intentionally UNAFFECTED. Outside
/// the certified posture the daemon signs as before (advisory single-node dev).
pub use crate::store::sal_workflows::withhold_daemon_signature;

pub use crate::models::checkpoint::CHECKPOINT_SELECT_SQL;

pub use crate::store::sal_sql_consts::{SQL_AND_STATE_EQ, SQL_ORDER_BY_CREATED_DESC_LIMIT};

pub use crate::signed_events::checkpoint_sql::row_to_checkpoint;

/// Insert a checkpoint. Returns the checkpoint id.
///
/// # Errors
/// Propagates the `rusqlite` insert error.
pub fn insert(conn: &Connection, cp: &Checkpoint) -> rusqlite::Result<String> {
    crate::storage::record_stop::ensure_live_schema_gate_registered();
    let tx = conn
        .is_autocommit()
        .then(|| crate::storage::connection::WriteTxn::begin(conn))
        .transpose()?;
    let id = crate::signed_events::checkpoint_sql::insert_gated(
        conn,
        cp,
        crate::storage::record_stop::write_gate_err_to_rusqlite,
    )?;
    // #10830 (`S3-P1-2`) — atomic in-tx `coordination.checkpoint_create` audit row.
    crate::storage::coordination_audit::emit_in_tx_rusqlite(
        conn,
        crate::coordination_audit::CHECKPOINT_CREATE,
        &cp.created_by,
        &[&cp.id, &cp.created_by, "create"],
    )?;
    if let Some(t) = tx {
        t.commit()?;
    }
    Ok(id)
}

/// Fetch a checkpoint by id. `None` when absent.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn get(conn: &Connection, id: &str) -> rusqlite::Result<Option<Checkpoint>> {
    conn.query_row(
        &format!("{CHECKPOINT_SELECT_SQL} WHERE id = ?1"),
        params![id],
        row_to_checkpoint,
    )
    .optional()
}

/// `WHERE id = ?1` scalar SELECT of a checkpoint's `namespace` only — the
/// checkpoints-table twin of [`crate::storage::namespace_by_id`].
const SQL_SELECT_CHECKPOINT_NAMESPACE_BY_ID: &str =
    "SELECT namespace FROM checkpoints WHERE id = ?1";

/// Resolve the STORED `namespace` of the checkpoint row with `id`, or `None`
/// when no such row exists locally.
///
/// #2708 (CB-3, CWE-284/#2447-class) — the federation checkpoint-resolution
/// receive lane authorizes a peer's per-peer `allowed_namespaces` scope, but
/// the [`apply_inbound_resolution`] CAS keys on `(id, state)` ONLY: on the
/// pending→resolved arm it resolves the LOCAL row by id and writes NOTHING to
/// its `namespace`. So the confinement subject on that arm is the STORED
/// namespace, NOT the attacker-chosen wire `namespace` — a peer scoped to
/// `public/*` must not resolve a `secure/ops` freeze anchor by presenting a
/// `public/ok` wire namespace. This scalar is the by-id namespace probe the
/// receive funnel feeds as `existing_namespace`, mirroring how the memories
/// lane consumes [`crate::storage::namespace_by_id`] (#2447) — a SCALAR
/// projection, never a full-row [`get`], so a probe never depends on mapping
/// the checkpoint's condition JSON / attestation bytes.
///
/// # Errors
/// Propagates the `rusqlite` query error (the caller MUST fail closed — an
/// unresolvable probe cannot be reported as "provably no local row").
pub fn namespace_by_id(conn: &Connection, id: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(SQL_SELECT_CHECKPOINT_NAMESPACE_BY_ID, params![id], |row| {
        row.get::<_, String>(0)
    })
    .optional()
}

/// List a namespace's checkpoints, newest-first, capped at `limit`. When
/// `state` is `Some`, narrows to that lifecycle state; when `None`, returns
/// every checkpoint in the namespace.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn list(
    conn: &Connection,
    namespace: &str,
    state: Option<CheckpointState>,
    limit: usize,
) -> rusqlite::Result<Vec<Checkpoint>> {
    let lim = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut sql = format!("{CHECKPOINT_SELECT_SQL} WHERE namespace = ?");
    let mut binds: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(namespace.to_string())];
    if let Some(st) = state {
        sql.push_str(SQL_AND_STATE_EQ);
        sql.push('?');
        binds.push(Box::new(st.as_str().to_string()));
    }
    sql.push_str(SQL_ORDER_BY_CREATED_DESC_LIMIT);
    sql.push('?');
    binds.push(Box::new(lim));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        rusqlite::params_from_iter(binds.iter().map(|b| &**b)),
        row_to_checkpoint,
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Query a namespace's checkpoints narrowed by an optional `condition_type`
/// AND an optional `state`, newest-first, capped at `limit`.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn query(
    conn: &Connection,
    namespace: &str,
    condition_type: Option<ConditionType>,
    state: Option<CheckpointState>,
    limit: usize,
) -> rusqlite::Result<Vec<Checkpoint>> {
    let lim = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut sql = format!("{CHECKPOINT_SELECT_SQL} WHERE namespace = ?");
    let mut binds: Vec<Box<dyn rusqlite::ToSql>> = vec![Box::new(namespace.to_string())];
    if let Some(ct) = condition_type {
        sql.push_str(" AND condition_type = ?");
        binds.push(Box::new(ct.as_str().to_string()));
    }
    if let Some(st) = state {
        sql.push_str(SQL_AND_STATE_EQ);
        sql.push('?');
        binds.push(Box::new(st.as_str().to_string()));
    }
    sql.push_str(SQL_ORDER_BY_CREATED_DESC_LIMIT);
    sql.push('?');
    binds.push(Box::new(lim));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        rusqlite::params_from_iter(binds.iter().map(|b| &**b)),
        row_to_checkpoint,
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

/// Disposition of a LOCAL checkpoint [`resolve`] under first-resolution-wins
/// (#2995). A separation-of-duties freeze anchor is an authority record: once
/// resolved it MUST NOT be silently overwritten (that would destroy the prior
/// signed attestation and let a peer be made to converge on the rewrite —
/// unintentional loss of an attested authority record).
pub use crate::store::sal_workflows::ResolveOutcome;

/// The CAS `AND state = ?7` guard binding [`CheckpointState::Pending`] — what
/// makes the LOCAL resolve first-resolution-wins (#2995). Without it the
/// UPDATE overwrites an already-resolved authority record (its prior
/// `resolved_by` / `resolution` / signature GONE), the same TOCTOU the
/// federation ingress ([`APPLY_INBOUND_RESOLUTION_CAS_SQL`]) already closes.
const RESOLVE_CAS_SQL: &str = "UPDATE checkpoints SET state = ?1, resolved_by = ?2, resolution = ?3, \
            resolution_note = ?4, resolved_at = ?5 WHERE id = ?6 AND state = ?7";

/// Resolve a PENDING checkpoint: set `state` + `resolved_by` + `resolution` +
/// `resolution_note` + `resolved_at`. Under first-resolution-wins (#2995) the
/// UPDATE fires ONLY while the checkpoint is still `pending`; a checkpoint that
/// is already resolved is a [`ResolveOutcome::Conflict`] (local kept, this
/// resolve refused), and an absent id is [`ResolveOutcome::NotFound`].
///
/// When `keypair` is `Some(kp)` AND `kp.can_sign()`, the resolved row's
/// canonical RESOLUTION (the separation-of-duties attestation: who resolved
/// this checkpoint, to what, when) is Ed25519-signed and the 64-byte signature
/// + 32-byte resolver public key are persisted into the `signature` /
/// `resolver_pubkey` columns in the same write — mirroring how
/// [`crate::signals::signal_send`] signs a signal row before insert. A `None`
/// (or public-only) keypair leaves `signature` / `resolver_pubkey` empty
/// (unattested), so [`verify`] returns `false` for that row.
///
/// # Errors
/// Propagates the `rusqlite` update/query error. A signing failure (CBOR
/// encode) surfaces as a `rusqlite` SQL error path is NOT taken — signing is
/// only attempted for a `can_sign()` keypair over a fixed-shape input, which
/// is infallible in practice; an encode error is mapped to a SQL misuse error
/// so the resolve fails closed rather than persisting an unsigned row that the
/// caller believed was signed.
pub fn resolve(
    conn: &Connection,
    id: &str,
    state: CheckpointState,
    resolved_by: &str,
    resolution: Option<&str>,
    resolution_note: Option<&str>,
    resolved_at: i64,
    keypair: Option<&AgentKeypair>,
) -> rusqlite::Result<ResolveOutcome> {
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    // #3191 F-1 (CRITICAL, fail-closed / ERRORS-09) — the first-resolution-wins
    // CAS state-flip and the attestation-signature write MUST commit as ONE
    // atomic unit. Pre-fix they ran as TWO separate autocommit statements: a
    // signing failure (or a crash) AFTER the CAS committed left the checkpoint
    // `state=resolved` with an EMPTY signature, and — because the CAS is
    // first-resolution-wins — every retry then answered `Conflict` FOREVER,
    // permanently stranding the anchor unsigned so every peer running
    // `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` rejects it. Wrapping both writes in
    // one `WriteTxn` (BEGIN IMMEDIATE) makes the whole resolve fail closed: a signing
    // failure rolls the state-flip back (the `?` drops `tx`), so a resolved
    // checkpoint can NEVER persist with an empty/absent attestation.
    // BEGIN IMMEDIATE (#5084): write-first, but one rule for every write path
    // (a DEFERRED upgrade can fail with SQLITE_BUSY_SNAPSHOT, the #2250 class).
    let tx = crate::storage::connection::WriteTxn::begin(conn)?;
    let n = conn.execute(
        RESOLVE_CAS_SQL,
        params![
            state.as_str(),
            resolved_by,
            resolution,
            resolution_note,
            resolved_at,
            id,
            CheckpointState::Pending.as_str(),
        ],
    )?;
    if n == 0 {
        // The CAS did not fire: either no row exists, or the checkpoint is
        // already resolved (first-resolution-wins — keep the prior verdict).
        // This arm writes nothing; commit is a clean no-op close of the txn.
        let outcome = match get(conn, id)? {
            None => ResolveOutcome::NotFound,
            Some(existing) => ResolveOutcome::Conflict(Box::new(existing)),
        };
        tx.commit()?;
        return Ok(outcome);
    }
    let Some(mut row) = get(conn, id)? else {
        // Cannot happen after a firing CAS, but fail closed: dropping `tx` here
        // rolls the state-flip back rather than reporting a resolve we cannot
        // read back.
        return Ok(ResolveOutcome::NotFound);
    };
    // Sign the resolution + persist the attestation columns when a signing
    // keypair is supplied — done after the resolution-field UPDATE so the
    // signable view reads the final resolved state/resolved_by/resolution/
    // resolved_at, and inside the SAME transaction as the CAS so the two can
    // never diverge (#3191 F-1).
    // #3007 (Wave-2 Cluster B) — WITHHOLD the auto-supplied key from an
    // `epoch_advance` freeze anchor under the certified posture
    // ([`withhold_daemon_signature`]): a daemon/node-signed epoch anchor is
    // caller-mintable authority, so it degrades to Unsigned here (verify:false)
    // on every funnel that reaches this free-fn (MCP, HTTP sqlite lane, SAL
    // sqlite twin) rather than being auto-signed and fanned to the mesh.
    if let Some(kp) = keypair {
        if kp.can_sign() && !withhold_daemon_signature(&row) {
            sign_resolution_into(&mut row, kp).map_err(|e| {
                // `?` below drops `tx` -> the CAS state-flip ROLLS BACK, so the
                // checkpoint stays PENDING and a retry can succeed (never a
                // permanently-stranded resolved-but-unsigned row).
                rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(format!(
                    "checkpoint resolution sign failed: {e:#}"
                ))))
            })?;
            conn.execute(
                "UPDATE checkpoints SET signature = ?1, resolver_pubkey = ?2 WHERE id = ?3",
                params![row.signature, row.resolver_pubkey, id],
            )?;
        }
    }
    // #10830 (`S3-P1-2`) — atomic in-tx `coordination.checkpoint_resolve` audit row.
    crate::storage::coordination_audit::emit_in_tx_rusqlite(
        conn,
        crate::coordination_audit::CHECKPOINT_RESOLVE,
        resolved_by,
        &[id, resolved_by, state.as_str()],
    )?;
    tx.commit()?;
    Ok(ResolveOutcome::Resolved(Box::new(row)))
}

/// Outcome of applying an inbound federated checkpoint RESOLUTION via
/// [`apply_inbound_resolution`] — the FED-RQ-01 (#1936) receive-side CRDT apply.
pub use crate::store::sal_workflows::InboundResolutionOutcome;

pub use crate::store::sal_workflows::classify_against_local;

/// Whether a `rusqlite` error is a constraint violation — the shape a losing
/// concurrent INSERT of the same checkpoint id takes (`checkpoints.id` is the
/// PRIMARY KEY). Used by [`apply_inbound_resolution`] to turn a lost
/// insert race into the documented first-resolution-wins disposition instead
/// of a hard error.
fn is_constraint_violation(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(inner, _)
            if inner.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

/// COMPARE-AND-SWAP write used by [`apply_inbound_resolution`]: stamps the
/// inbound resolution + attestation onto a checkpoint ONLY while that
/// checkpoint is still locally `pending` (`?9` binds
/// [`CheckpointState::Pending`]). The `AND state = ?9` guard is what makes
/// first-resolution-wins hold under concurrency — without it the read that
/// decided "local is pending" and the write that acts on that decision are a
/// TOCTOU window in which a concurrently-committed local resolution is
/// silently overwritten (#2396).
const APPLY_INBOUND_RESOLUTION_CAS_SQL: &str = "UPDATE checkpoints SET state = ?1, resolved_by = ?2, resolution = ?3, \
        resolution_note = ?4, resolved_at = ?5, signature = ?6, resolver_pubkey = ?7 \
     WHERE id = ?8 AND state = ?9 AND condition = ?10";

/// `#10830` (`DIST-P1-4` + `S3-P2-2`) — guarded compare-and-swap for commutative
/// conflict convergence when `incoming` strictly beats an already-resolved
/// `local` row in the deterministic total order (`checkpoint_resolution_beats`).
/// Guards on the exact observed `(state, resolved_at, resolved_by, resolution,
/// condition)` so neither a concurrently-committed better winner nor a row with
/// a different `condition` is ever overwritten.
const APPLY_INBOUND_RESOLUTION_COMMUTATIVE_CAS_SQL: &str = "UPDATE checkpoints SET state = ?1, resolved_by = ?2, resolution = ?3, \
        resolution_note = ?4, resolved_at = ?5, signature = ?6, resolver_pubkey = ?7 \
     WHERE id = ?8 AND state = ?9 AND resolved_at IS ?10 AND resolved_by IS ?11 AND resolution IS ?12 AND condition = ?13";

/// `#10830` (`S3-P2-2`) — fetch the raw stored `condition` JSON string for a
/// checkpoint id so inbound resolution verifies canonical condition equality
/// and guards the CAS `WHERE` clause against concurrent modification.
const SQL_CHECKPOINT_RAW_CONDITION_BY_ID: &str = "SELECT condition FROM checkpoints WHERE id = ?1";

fn checkpoint_raw_condition_matches(raw_cond: &str, incoming: &serde_json::Value) -> bool {
    serde_json::from_str::<serde_json::Value>(raw_cond).is_ok_and(|stored| {
        crate::identity::sign::checkpoint_condition_sha256(&stored)
            == crate::identity::sign::checkpoint_condition_sha256(incoming)
    })
}

/// PR-1 / L5 (#2708-sibling, CWE-284) — the by-id STORED kind/namespace probe
/// feeding the reserved-anchor gate in [`apply_inbound_resolution`]. Resolves
/// the local row's `(condition_type, namespace)` so the refusal covers the CAS
/// arm — a peer resolving a STORED reserved anchor by id under a benign wire
/// kind — not only the attacker-chosen wire kind. `None` means "provably no
/// local row" (the first-landing arm, checked on the wire kind alone).
///
/// Fail CLOSED: an unresolvable probe PROPAGATES the `rusqlite` error so the
/// caller cannot treat a read fault as "no local row" (the #2708 fail-closed
/// discipline, mirroring [`namespace_by_id`]).
///
/// Isolated as its own function so the CERT removal-proof harness
/// (`scripts/check-cert-removal-proof.sh`) can mutate its whole body to
/// `Ok(None)` (always-authorize the CAS arm) and prove the stored-row arm is
/// load-bearing INDEPENDENTLY of the wire-kind predicate.
fn inbound_checkpoint_stored_kind_ns(
    conn: &Connection,
    id: &str,
) -> rusqlite::Result<Option<(ConditionType, String)>> {
    Ok(get(conn, id)?.map(|c| (c.condition_type, c.namespace)))
}

/// Apply an inbound FEDERATED checkpoint resolution under the checkpoint
/// substrate's **first-resolution-wins** rule (FED-RQ-01, #1936).
///
/// `incoming` MUST be a resolved (non-[`CheckpointState::Pending`]) checkpoint
/// — the federation receive funnel filters out unresolved rows before calling
/// this (an unresolved checkpoint carries no attestation). Disposition:
///
/// - **No local row** → the resolution is the first to land: INSERT `incoming`
///   verbatim (subject + resolution arrive together). → [`InboundResolutionOutcome::Applied`].
/// - **Local row is `Pending`** → first resolution: UPDATE the resolution +
///   attestation fields verbatim. → `Applied`.
/// - **Local row already resolved, identical tuple** (`resolutions_match`) →
///   idempotent replay. → [`InboundResolutionOutcome::Noop`].
/// - **Local row already resolved, DIFFERENT tuple** → first-resolution-wins:
///   keep the local resolution, refuse the inbound. → [`InboundResolutionOutcome::Conflict`].
///
/// # Concurrency (#2396)
/// The pending→resolved transition is a **compare-and-swap**
/// ([`APPLY_INBOUND_RESOLUTION_CAS_SQL`] carries `AND state = 'pending'`), and
/// the "no local row" arm treats a losing INSERT (PRIMARY-KEY violation) as the
/// same first-resolution-wins disposition. A concurrent local resolve or a
/// second inbound resolution therefore can NEVER overwrite an
/// already-committed resolution: the loser is reported as
/// [`InboundResolutionOutcome::Conflict`] (or `Noop` when byte-identical) and
/// the receive loop counts it in `checkpoints_conflicted`. Before the CAS this
/// was a get-then-UPDATE TOCTOU that let a late writer flip a resolved
/// authority-lane verdict after the fact.
///
/// The receiver **NEVER re-signs**: the resolver's Ed25519 attestation
/// (`signature` / `resolver_pubkey`) travels on `incoming` and is persisted
/// verbatim (the v0.8.0 local-substrate rule — a node stamps only its OWN
/// writes). Authorization (verifying that attestation against the resolver's
/// locally-ENROLLED key) is the caller's responsibility; this function is the
/// idempotent CRDT apply once the verdict is `Accept`.
///
/// # Errors
/// Propagates the `rusqlite` read/write error.
pub fn apply_inbound_resolution(
    conn: &Connection,
    incoming: &Checkpoint,
) -> rusqlite::Result<InboundResolutionOutcome> {
    crate::storage::record_stop::gate_storage_conn_rusqlite(conn)?;
    // Step 0 — PR-1 / L5 (#2708-sibling, CWE-284): refuse a resolution touching a
    // substrate-RESERVED anchor at the CAS FUNNEL, so EVERY caller of this
    // function (the sqlite `/sync/push` loop today, any future path) is closed.
    // The STORED kind/namespace is resolved by id UNCONDITIONALLY (not only when
    // namespace-scope is armed) and checked alongside the CLAIMED wire kind — a
    // peer must not present a benign `approval` wire kind to resolve a STORED
    // `_audit_witness` anchor by id (the #2447 stored-vs-claimed split, applied
    // to the reserved-anchor kind). Fail CLOSED on any probe error: an
    // unresolvable row PROPAGATES, never a silent "no local row" pass.
    let stored_kind_ns = inbound_checkpoint_stored_kind_ns(conn, &incoming.id)?;
    let stored_ref = stored_kind_ns.as_ref().map(|(k, ns)| (*k, ns.as_str()));
    if !reserved_kind::inbound_checkpoint_kind_authorized(
        incoming.condition_type,
        &incoming.namespace,
        stored_ref,
    ) {
        return Ok(InboundResolutionOutcome::RefusedReservedKind);
    }

    // Step 0.5 — `#10830` (`S3-P2-2`): if a local checkpoint already exists
    // (pending or resolved), verify its canonical `condition` matches
    // `incoming.condition` BEFORE attempting the CAS, and bind the exact raw
    // stored `condition` into the CAS `WHERE` clause so a valid v2 signature
    // minted over a swapped `condition` can never resolve a local checkpoint.
    let stored_raw_cond: Option<String> = conn
        .query_row(
            SQL_CHECKPOINT_RAW_CONDITION_BY_ID,
            params![incoming.id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(ref raw_cond) = stored_raw_cond {
        if !checkpoint_raw_condition_matches(raw_cond, &incoming.condition) {
            return Ok(InboundResolutionOutcome::Conflict);
        }

        // Step 1 — CAS the locally-PENDING row. `n == 1` means THIS call won
        // the pending→resolved transition; the `state` + `condition` guards
        // make a concurrent second writer or condition swap fail closed.
        let updated = conn.execute(
            APPLY_INBOUND_RESOLUTION_CAS_SQL,
            params![
                incoming.state.as_str(),
                incoming.resolved_by,
                incoming.resolution,
                incoming.resolution_note,
                incoming.resolved_at,
                incoming.signature,
                incoming.resolver_pubkey,
                incoming.id,
                CheckpointState::Pending.as_str(),
                raw_cond,
            ],
        )?;
        if updated > 0 {
            return Ok(InboundResolutionOutcome::Applied);
        }
    }

    // Step 2 — the CAS did not fire: either no local row exists yet, or the
    // checkpoint is already resolved (possibly by a writer that raced us).
    // `#10830` (`DIST-P1-4`) — resolve concurrent conflicts commutatively: if
    // `incoming` strictly beats the currently-committed `local` resolution in
    // `checkpoint_resolution_beats`, atomically CAS-replace it so every peer
    // converges to the exact same verdict regardless of arrival order.
    let mut local = match get(conn, &incoming.id)? {
        Some(local) => local,
        None => match insert(conn, incoming) {
            Ok(_) => return Ok(InboundResolutionOutcome::Applied),
            Err(e) if is_constraint_violation(&e) => match get(conn, &incoming.id)? {
                Some(existing) => existing,
                None => return Err(e),
            },
            Err(e) => return Err(e),
        },
    };
    const MAX_COMMUTATIVE_CAS_RETRIES: usize = 16;
    for _ in 0..MAX_COMMUTATIVE_CAS_RETRIES {
        let Some(raw_cond) = conn
            .query_row(
                SQL_CHECKPOINT_RAW_CONDITION_BY_ID,
                params![incoming.id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        else {
            return Ok(InboundResolutionOutcome::Conflict);
        };
        if !checkpoint_raw_condition_matches(&raw_cond, &incoming.condition)
            || crate::identity::sign::checkpoint_condition_sha256(&local.condition)
                != crate::identity::sign::checkpoint_condition_sha256(&incoming.condition)
        {
            return Ok(InboundResolutionOutcome::Conflict);
        }
        if local.state == CheckpointState::Pending {
            let updated = conn.execute(
                APPLY_INBOUND_RESOLUTION_CAS_SQL,
                params![
                    incoming.state.as_str(),
                    incoming.resolved_by,
                    incoming.resolution,
                    incoming.resolution_note,
                    incoming.resolved_at,
                    incoming.signature,
                    incoming.resolver_pubkey,
                    incoming.id,
                    CheckpointState::Pending.as_str(),
                    raw_cond,
                ],
            )?;
            if updated > 0 {
                return Ok(InboundResolutionOutcome::Applied);
            }
        } else {
            if !crate::store::sal_workflows::checkpoint_resolution_beats(incoming, &local) {
                return Ok(classify_against_local(&local, incoming));
            }
            let swapped = conn.execute(
                APPLY_INBOUND_RESOLUTION_COMMUTATIVE_CAS_SQL,
                params![
                    incoming.state.as_str(),
                    incoming.resolved_by,
                    incoming.resolution,
                    incoming.resolution_note,
                    incoming.resolved_at,
                    incoming.signature,
                    incoming.resolver_pubkey,
                    incoming.id,
                    local.state.as_str(),
                    local.resolved_at,
                    local.resolved_by,
                    local.resolution,
                    raw_cond,
                ],
            )?;
            if swapped > 0 {
                return Ok(InboundResolutionOutcome::Applied);
            }
        }
        match get(conn, &incoming.id)? {
            Some(reloaded) => local = reloaded,
            None => return Ok(InboundResolutionOutcome::Conflict),
        }
    }
    Ok(classify_against_local(&local, incoming))
}

#[cfg(test)]
trait ResolveOutcomeExt {
    /// Test helper: unwrap the [`ResolveOutcome::Resolved`] row or panic.
    fn expect_resolved(self) -> Checkpoint;
}

#[cfg(test)]
impl ResolveOutcomeExt for ResolveOutcome {
    fn expect_resolved(self) -> Checkpoint {
        match self {
            ResolveOutcome::Resolved(cp) => *cp,
            other => panic!("expected Resolved, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Connection {
        crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    fn sample(id: &str) -> Checkpoint {
        Checkpoint {
            id: id.to_string(),
            namespace: "_cp".to_string(),
            title: "needs approval".to_string(),
            condition_type: ConditionType::Approval,
            condition: serde_json::json!({}),
            state: CheckpointState::Pending,
            created_by: "agent-creator".to_string(),
            resolved_by: None,
            resolution: None,
            resolution_note: None,
            signature: vec![],
            resolver_pubkey: vec![],
            created_at: 1_700_000_000,
            deadline_at: None,
            resolved_at: None,
            metadata: serde_json::json!({}),
        }
    }

    #[test]
    fn insert_then_get_roundtrips() {
        let conn = fresh();
        let id = insert(&conn, &sample("c1")).unwrap();
        assert_eq!(id, "c1");
        let got = get(&conn, "c1").unwrap().expect("present");
        assert_eq!(got.namespace, "_cp");
        assert_eq!(got.title, "needs approval");
        assert_eq!(got.condition_type, ConditionType::Approval);
        assert_eq!(got.state, CheckpointState::Pending);
        assert_eq!(got.created_by, "agent-creator");
        assert_eq!(got.condition, serde_json::json!({}));
        assert_eq!(got.metadata, serde_json::json!({}));
        assert!(got.signature.is_empty());
        assert!(got.resolver_pubkey.is_empty());
        assert!(got.resolved_by.is_none());
        assert!(got.resolved_at.is_none());
        assert!(get(&conn, "missing").unwrap().is_none());
    }

    #[test]
    fn list_filters_by_namespace_and_state() {
        let conn = fresh();
        insert(&conn, &sample("p1")).unwrap();
        let mut p2 = sample("p2");
        p2.created_at = 1_700_000_100;
        insert(&conn, &p2).unwrap();
        // A resolved checkpoint in the same namespace.
        let mut done = sample("done");
        done.state = CheckpointState::Resolved;
        done.created_at = 1_700_000_050;
        insert(&conn, &done).unwrap();
        // A checkpoint in a different namespace must not surface.
        let mut other = sample("other-ns");
        other.namespace = "_cp_elsewhere".to_string();
        insert(&conn, &other).unwrap();

        // No state filter — every checkpoint in the namespace, newest-first.
        let all = list(&conn, "_cp", None, 50).unwrap();
        let ids: Vec<&str> = all.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["p2", "done", "p1"], "newest-first ordering");
        assert!(!ids.contains(&"other-ns"), "other-namespace hidden");

        // State filter narrows to pending only.
        let pending = list(&conn, "_cp", Some(CheckpointState::Pending), 50).unwrap();
        let pids: Vec<&str> = pending.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(pids, vec!["p2", "p1"]);
    }

    #[test]
    fn query_filters_by_condition_type() {
        let conn = fresh();
        insert(&conn, &sample("approval")).unwrap();
        let mut deadline = sample("deadline");
        deadline.condition_type = ConditionType::Deadline;
        deadline.created_at = 1_700_000_100;
        insert(&conn, &deadline).unwrap();

        let approvals = query(&conn, "_cp", Some(ConditionType::Approval), None, 50).unwrap();
        let ids: Vec<&str> = approvals.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["approval"]);

        // condition_type + state together.
        let none = query(
            &conn,
            "_cp",
            Some(ConditionType::Deadline),
            Some(CheckpointState::Resolved),
            50,
        )
        .unwrap();
        assert!(none.is_empty(), "no resolved deadline checkpoint exists");
    }

    #[test]
    fn resolve_flips_state_and_stamps_resolver() {
        let conn = fresh();
        insert(&conn, &sample("r1")).unwrap();
        let resolved = resolve(
            &conn,
            "r1",
            CheckpointState::Resolved,
            "agent-approver",
            Some("approved"),
            Some("looks good"),
            1_700_000_500,
            None,
        )
        .unwrap()
        .expect_resolved();
        assert_eq!(resolved.state, CheckpointState::Resolved);
        assert_eq!(resolved.resolved_by.as_deref(), Some("agent-approver"));
        assert_eq!(resolved.resolution.as_deref(), Some("approved"));
        assert_eq!(resolved.resolution_note.as_deref(), Some("looks good"));
        assert_eq!(resolved.resolved_at, Some(1_700_000_500));

        // The persisted row reflects the resolution.
        let got = get(&conn, "r1").unwrap().expect("present");
        assert_eq!(got.state, CheckpointState::Resolved);
        assert_eq!(got.resolved_at, Some(1_700_000_500));
    }

    #[test]
    fn resolve_missing_returns_not_found() {
        let conn = fresh();
        let missing = resolve(
            &conn,
            "does-not-exist",
            CheckpointState::Resolved,
            "agent-approver",
            None,
            None,
            1_700_000_500,
            None,
        )
        .unwrap();
        assert!(
            matches!(missing, ResolveOutcome::NotFound),
            "resolving a missing checkpoint yields NotFound"
        );
    }

    /// #2995 — first-resolution-wins on the LOCAL lane: a second resolve of an
    /// already-resolved checkpoint is a [`ResolveOutcome::Conflict`] and the
    /// prior (signed) attestation is KEPT — never silently overwritten. Without
    /// the `AND state = 'pending'` CAS guard the unguarded UPDATE let any caller
    /// rewrite an attested authority record.
    #[test]
    fn resolve_second_is_conflict_first_wins_2995() {
        let conn = fresh();
        insert(&conn, &sample("fw1")).unwrap();
        let kp = crate::identity::keypair::generate("ai:judge").expect("generate");
        // First resolution wins + is signed.
        let first = resolve(
            &conn,
            "fw1",
            CheckpointState::Resolved,
            "ai:judge",
            Some("approved"),
            None,
            1_700_000_500,
            Some(&kp),
        )
        .unwrap()
        .expect_resolved();
        assert!(verify(&first), "first resolution is attested");

        // A hijack attempt: a different resolver rewrites to REJECTED.
        let conflict = resolve(
            &conn,
            "fw1",
            CheckpointState::Rejected,
            "ai:attacker",
            Some("REJECTED-hijack"),
            None,
            1_700_000_900,
            None,
        )
        .unwrap();
        match conflict {
            ResolveOutcome::Conflict(existing) => {
                assert_eq!(existing.resolved_by.as_deref(), Some("ai:judge"));
                assert_eq!(existing.resolution.as_deref(), Some("approved"));
                assert!(verify(&existing), "the prior signed attestation survives");
            }
            other => panic!("expected Conflict, got {other:?}"),
        }

        // The persisted row is UNCHANGED — the hijack did not land.
        let got = get(&conn, "fw1").unwrap().expect("present");
        assert_eq!(got.state, CheckpointState::Resolved);
        assert_eq!(got.resolved_by.as_deref(), Some("ai:judge"));
        assert_eq!(got.resolution.as_deref(), Some("approved"));
        assert_eq!(got.signature, first.signature);
    }

    // -----------------------------------------------------------------
    // v0.8.0 Pillar-1 (#1709) — attested-resolution sign + verify
    // -----------------------------------------------------------------

    #[test]
    fn resolve_signed_then_verifies() {
        let conn = fresh();
        insert(&conn, &sample("s1")).unwrap();
        let kp = crate::identity::keypair::generate("agent-approver").expect("generate");
        let resolved = resolve(
            &conn,
            "s1",
            CheckpointState::Resolved,
            "agent-approver",
            Some("approved"),
            Some("looks good"),
            1_700_000_500,
            Some(&kp),
        )
        .unwrap()
        .expect_resolved();
        // The returned row carries the attestation and verifies.
        assert_eq!(
            resolved.signature.len(),
            64,
            "Ed25519 signature is 64 bytes"
        );
        assert_eq!(resolved.resolver_pubkey.len(), 32, "pubkey is 32 bytes");
        assert!(verify(&resolved), "signed resolution must verify");

        // The persisted row (re-read) also carries + verifies the attestation.
        let got = get(&conn, "s1").unwrap().expect("present");
        assert_eq!(got.signature, resolved.signature);
        assert_eq!(got.resolver_pubkey, resolved.resolver_pubkey);
        assert!(verify(&got), "persisted signed resolution must verify");
    }

    #[test]
    fn verify_false_after_resolution_tamper() {
        let conn = fresh();
        insert(&conn, &sample("t1")).unwrap();
        let kp = crate::identity::keypair::generate("agent-approver").expect("generate");
        let mut resolved = resolve(
            &conn,
            "t1",
            CheckpointState::Resolved,
            "agent-approver",
            Some("approved"),
            None,
            1_700_000_500,
            Some(&kp),
        )
        .unwrap()
        .expect_resolved();
        assert!(verify(&resolved), "baseline signed resolution verifies");
        // Tamper with the resolution verdict after signing.
        resolved.resolution = Some("rejected".to_string());
        assert!(
            !verify(&resolved),
            "a mutated resolution must not verify under the original signature"
        );
    }

    #[test]
    fn verify_false_for_unsigned_resolution() {
        let conn = fresh();
        insert(&conn, &sample("u1")).unwrap();
        // No keypair → unsigned path: signature/resolver_pubkey stay empty.
        let resolved = resolve(
            &conn,
            "u1",
            CheckpointState::Resolved,
            "agent-approver",
            Some("approved"),
            None,
            1_700_000_500,
            None,
        )
        .unwrap()
        .expect_resolved();
        assert!(resolved.signature.is_empty());
        assert!(resolved.resolver_pubkey.is_empty());
        assert!(!verify(&resolved), "an unsigned resolution must not verify");
    }

    /// #3007 (Wave-2 Cluster B) — the SHARED `resolve` funnel (through which the
    /// HTTP `resolve_checkpoint` sqlite lane and the SAL sqlite twin both flow)
    /// must WITHHOLD the auto-supplied key from an `epoch_advance` freeze anchor
    /// under the certified posture, so a caller-mintable anchor cannot be
    /// daemon-signed and fanned to the mesh. Runs in an ISOLATED CHILD (#2905)
    /// because it sets the process-global posture env.
    #[test]
    fn resolve_withholds_daemon_signature_for_epoch_anchor_under_posture_3007() {
        if crate::config::run_env_isolated_child_or_spawn(
            "checkpoints::tests::resolve_withholds_daemon_signature_for_epoch_anchor_under_posture_3007",
        ) {
            return;
        }
        let _g = crate::config::test_env_lock();
        let kp = crate::identity::keypair::generate("node-daemon").expect("keypair");
        let mut epoch = sample("epoch-1");
        epoch.condition_type = ConditionType::EpochAdvance;
        epoch.namespace = "_epoch".to_string();

        // Posture ENGAGED: an epoch_advance resolve with a signing key stays
        // Unsigned (the daemon key is withheld). A NON-epoch checkpoint still
        // signs (the gate is epoch-specific, not a blanket refusal).
        // SAFETY: single-threaded isolated child, guarded by test_env_lock.
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
                "1",
            );
        }
        {
            let conn = fresh();
            insert(&conn, &epoch).unwrap();
            let resolved = resolve(
                &conn,
                "epoch-1",
                CheckpointState::Resolved,
                "node-daemon",
                Some("deadbeef"),
                None,
                1_700_000_500,
                Some(&kp),
            )
            .unwrap()
            .expect_resolved();
            assert!(
                resolved.signature.is_empty() && resolved.resolver_pubkey.is_empty(),
                "epoch_advance under certified posture must NOT be daemon-signed"
            );
            assert!(
                !verify(&resolved),
                "a withheld epoch anchor must not verify"
            );

            insert(&conn, &sample("appr-1")).unwrap();
            let appr = resolve(
                &conn,
                "appr-1",
                CheckpointState::Resolved,
                "node-daemon",
                Some("approved"),
                None,
                1_700_000_500,
                Some(&kp),
            )
            .unwrap()
            .expect_resolved();
            assert!(
                !appr.signature.is_empty() && verify(&appr),
                "a NON-epoch checkpoint still signs under the certified posture"
            );
        }

        // Posture NOT engaged (standard): the SAME epoch resolve signs — advisory
        // single-node dev is byte-for-byte unaffected.
        // SAFETY: as above.
        #[allow(unsafe_code)]
        unsafe {
            std::env::remove_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
            );
        }
        {
            let conn = fresh();
            let mut epoch2 = sample("epoch-2");
            epoch2.condition_type = ConditionType::EpochAdvance;
            epoch2.namespace = "_epoch".to_string();
            insert(&conn, &epoch2).unwrap();
            let resolved = resolve(
                &conn,
                "epoch-2",
                CheckpointState::Resolved,
                "node-daemon",
                Some("deadbeef"),
                None,
                1_700_000_500,
                Some(&kp),
            )
            .unwrap()
            .expect_resolved();
            assert!(
                !resolved.signature.is_empty() && verify(&resolved),
                "under STANDARD posture the daemon signs epoch anchors as before (advisory)"
            );
        }
    }

    // -----------------------------------------------------------------
    // FED-RQ-01 (#1936) — inbound federated resolution apply (CRDT,
    // first-resolution-wins). See `federation::receive_auth` for the
    // authority-lane signature verification that precedes this apply.
    // -----------------------------------------------------------------

    /// A fully-resolved, attested checkpoint as it would arrive on the wire.
    fn resolved_remote(id: &str, verdict: &str) -> Checkpoint {
        let kp = crate::identity::keypair::generate("agent-resolver").expect("generate");
        let mut cp = sample(id);
        cp.state = CheckpointState::Resolved;
        cp.resolved_by = Some("agent-resolver".to_string());
        cp.resolution = Some(verdict.to_string());
        cp.resolved_at = Some(1_700_000_900);
        sign_resolution_into(&mut cp, &kp).expect("sign");
        cp
    }

    #[test]
    fn apply_inbound_resolution_inserts_when_absent() {
        let conn = fresh();
        let remote = resolved_remote("fed-absent", "approved");
        assert_eq!(
            apply_inbound_resolution(&conn, &remote).unwrap(),
            InboundResolutionOutcome::Applied
        );
        // Persisted verbatim — attestation preserved (receiver did NOT re-sign).
        let got = get(&conn, "fed-absent").unwrap().expect("present");
        assert_eq!(got.state, CheckpointState::Resolved);
        assert_eq!(got.resolution.as_deref(), Some("approved"));
        assert_eq!(got.signature, remote.signature);
        assert_eq!(got.resolver_pubkey, remote.resolver_pubkey);
        assert!(
            verify(&got),
            "verbatim-persisted attestation still verifies"
        );
    }

    #[test]
    fn apply_inbound_resolution_resolves_local_pending() {
        let conn = fresh();
        // A locally-created PENDING checkpoint with the SAME id.
        insert(&conn, &sample("fed-pending")).unwrap();
        let remote = resolved_remote("fed-pending", "approved");
        assert_eq!(
            apply_inbound_resolution(&conn, &remote).unwrap(),
            InboundResolutionOutcome::Applied
        );
        let got = get(&conn, "fed-pending").unwrap().expect("present");
        assert_eq!(got.state, CheckpointState::Resolved);
        assert_eq!(got.resolved_by.as_deref(), Some("agent-resolver"));
        assert_eq!(got.signature, remote.signature);
        assert!(verify(&got));
    }

    #[test]
    fn apply_inbound_resolution_idempotent_replay_is_noop() {
        let conn = fresh();
        let remote = resolved_remote("fed-replay", "approved");
        assert_eq!(
            apply_inbound_resolution(&conn, &remote).unwrap(),
            InboundResolutionOutcome::Applied
        );
        // Byte-identical replay → Noop, no second write.
        assert_eq!(
            apply_inbound_resolution(&conn, &remote).unwrap(),
            InboundResolutionOutcome::Noop
        );
    }

    #[test]
    fn apply_inbound_resolution_divergent_is_conflict_first_wins() {
        let conn = fresh();
        let first = resolved_remote("fed-conflict", "approved");
        assert_eq!(
            apply_inbound_resolution(&conn, &first).unwrap(),
            InboundResolutionOutcome::Applied
        );
        // A DIFFERENT resolution for the same id → Conflict; local kept.
        let mut second = resolved_remote("fed-conflict", "rejected");
        second.state = CheckpointState::Rejected;
        assert_eq!(
            apply_inbound_resolution(&conn, &second).unwrap(),
            InboundResolutionOutcome::Conflict
        );
        let got = get(&conn, "fed-conflict").unwrap().expect("present");
        assert_eq!(
            got.state,
            CheckpointState::Resolved,
            "first resolution wins"
        );
        assert_eq!(got.resolution.as_deref(), Some("approved"));
    }

    #[test]
    fn resolve_with_public_only_keypair_stays_unsigned() {
        let conn = fresh();
        insert(&conn, &sample("p1")).unwrap();
        let kp = crate::identity::keypair::generate("agent-approver").unwrap();
        let pub_only = crate::identity::keypair::AgentKeypair {
            agent_id: "agent-approver".to_string(),
            public: kp.public,
            private: None,
        };
        let resolved = resolve(
            &conn,
            "p1",
            CheckpointState::Resolved,
            "agent-approver",
            Some("approved"),
            None,
            1_700_000_500,
            Some(&pub_only),
        )
        .unwrap()
        .expect_resolved();
        // can_sign() == false → unattested, exactly like the None path.
        assert!(resolved.signature.is_empty());
        assert!(resolved.resolver_pubkey.is_empty());
        assert!(!verify(&resolved));
    }
}

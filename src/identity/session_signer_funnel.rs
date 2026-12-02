// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10012 — SQLite write-seal funnel for the stdio MCP session signer.
//!
//! Extracted from `session_signer.rs` to keep both modules below the
//! `qual_10` module-size ceiling.

use super::*;

/// The write-seal funnel could not be installed on the boot connection right
/// after the signer was (#10012); boot refuses rather than run unsealed.
pub const REFUSE_FUNNEL_NOT_INSTALLED: &str =
    "mcp session signer (#10012): the write-seal funnel did not install; refusing to start";

/// A refusal of the #10012 write-seal funnel that names the memory row it
/// refused (CBC-02: one variant per reason, the text is a `match`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowRefusal {
    /// Strict mode, a row the session agent does not own: a session never
    /// signs for another agent.
    Foreign,
    /// Strict mode, a row of the session agent whose stored content the
    /// session did not seal (an unsigned row written outside this session,
    /// a restored unsigned row, a copy of unverified bytes).
    Unsealed,
    /// Both modes: the stored seal of the row does not verify against its
    /// current bytes; re-signing would erase the tamper evidence.
    Tampered,
    /// Both modes: the row carries another agent's verifying seal and the
    /// write changes the bytes that seal covers.
    ForeignSeal,
}

impl RowRefusal {
    /// Every variant, for exhaustive tables.
    pub const ALL_ROW_REFUSALS: [Self; 4] = [
        Self::Foreign,
        Self::Unsealed,
        Self::Tampered,
        Self::ForeignSeal,
    ];

    /// The text before the row tag.
    #[must_use]
    pub const fn head(self) -> &'static str {
        match self {
            Self::Foreign => {
                "ATTESTATION_FAILED: mcp session signer (#10012): under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 a write to a memory row the session agent does not own cannot be sealed"
            }
            Self::Unsealed => {
                "ATTESTATION_FAILED: mcp session signer (#10012): under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 a write over memory content the session did not seal cannot be sealed"
            }
            Self::Tampered => {
                "ATTESTATION_FAILED: mcp session signer (#10012): stored seal does not verify; refusing to re-sign"
            }
            Self::ForeignSeal => {
                "ATTESTATION_FAILED: mcp session signer (#10012): the write changes bytes sealed by another agent"
            }
        }
    }

    /// The text after the row tag.
    #[must_use]
    pub const fn tail(self) -> &'static str {
        match self {
            Self::Foreign | Self::Unsealed | Self::ForeignSeal => "; refused",
            Self::Tampered => "",
        }
    }

    /// The exact refusal for row `id`: `<head> (row <tag>)<tail>`.
    #[must_use]
    pub fn text(self, id: &str) -> String {
        format!("{} (row {}){}", self.head(), row_tag(id), self.tail())
    }

    /// The row tag `text` carries when it is exactly this refusal.
    fn parse(self, text: &str) -> Option<&str> {
        let tag = text
            .strip_prefix(self.head())?
            .strip_prefix(" (row ")?
            .strip_suffix(self.tail())?
            .strip_suffix(')')?;
        (tag == INVALID_ROW_TAG || is_row_tag(tag)).then_some(tag)
    }
}

/// The tag a refusal carries for a row id outside the tag alphabet.
pub const INVALID_ROW_TAG: &str = "<invalid id>";

/// Longest row id a refusal echoes.
const ROW_TAG_MAX: usize = 64;

pub(super) fn is_row_tag(id: &str) -> bool {
    (1..=ROW_TAG_MAX).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A row id as a refusal echoes it: ids are minted UUIDs, so anything outside
/// `[A-Za-z0-9_-]{1,64}` is replaced, never echoed (no injection into the
/// refusal text).
pub(super) fn row_tag(id: &str) -> &str {
    if is_row_tag(id) { id } else { INVALID_ROW_TAG }
}

/// The closed-vocabulary refusal behind the text SQLite carries back from a
/// funnel trigger (#10012).
///
/// The seal function fails the statement with its refusal reason, which
/// reaches the caller as a driver error. This maps that text back to OUR
/// refusal so the caller sees the exact refusal instead of the storage
/// class: a [`RowRefusal`] text or [`SIDE_ROW_STRICT_REFUSAL`] returns
/// itself, and any other per-write seal failure returns
/// [`SEAL_REFUSAL_PREFIX`] alone (its tail may carry driver text, which never
/// reaches a caller). Every other text is `None`.
#[must_use]
pub fn funnel_refusal(text: &str) -> Option<String> {
    if text == SIDE_ROW_STRICT_REFUSAL {
        return Some(SIDE_ROW_STRICT_REFUSAL.to_string());
    }
    if RowRefusal::ALL_ROW_REFUSALS
        .into_iter()
        .any(|refusal| refusal.parse(text).is_some())
    {
        return Some(text.to_string());
    }
    // #10040 — a row-attestation refusal keeps its exact reason (C-4).
    if text.starts_with(crate::storage::row_attest::sqlite::ROW_ATTEST_REFUSAL_PREFIX) {
        return Some(text.to_string());
    }
    text.starts_with(SEAL_REFUSAL_PREFIX)
        .then(|| SEAL_REFUSAL_PREFIX.to_string())
}

/// The SQL function the TEMP AFTER triggers call (#10012).
const SEAL_FN: &str = "ai_memory_session_seal_10012";

/// The SQL function the TEMP BEFORE UPDATE trigger calls: it records whether
/// the row's seal is intact BEFORE the statement changes it (#10012).
const PRIOR_FN: &str = "ai_memory_session_prior_10012";

/// TEMP triggers of the write-seal funnel (#10012). TEMP: they live only in
/// this connection, so nothing is added to the stored schema, and they exist
/// only on connections of a process that installed a session signer.
///
/// - BEFORE UPDATE records the seal state of the row as it was.
/// - AFTER INSERT seals a new memory row the session authored.
/// - AFTER UPDATE seals a change to a signed-envelope column (namespace,
///   title, content, kind, `created_at`) or to `metadata` (owner and seal)
///   only when the row's prior seal was the session's own and intact.
///
/// The function aborts the triggering statement on a refusal, so a refused
/// write is rolled back with it: nothing is stored or changed.
const SEAL_TRIGGERS_SQL: &str = "\
CREATE TEMP TRIGGER IF NOT EXISTS ai_memory_session_seal_insert_10012 \
AFTER INSERT ON main.memories BEGIN \
SELECT ai_memory_session_seal_10012(NEW.id, 1); END;\
CREATE TEMP TRIGGER IF NOT EXISTS ai_memory_session_prior_update_10012 \
BEFORE UPDATE OF namespace, title, content, memory_kind, created_at, metadata \
ON main.memories BEGIN \
SELECT ai_memory_session_prior_10012(OLD.id); END;\
CREATE TEMP TRIGGER IF NOT EXISTS ai_memory_session_seal_update_10012 \
AFTER UPDATE OF namespace, title, content, memory_kind, created_at, metadata \
ON main.memories BEGIN \
SELECT ai_memory_session_seal_10012(NEW.id, 0); END;";

/// The seal state of a row before a covered UPDATE changed it (#10012).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PriorSeal {
    /// The row is being minted by this session's own insert (the
    /// `created_at` restamp of a fresh row).
    Fresh,
    /// The row is the session agent's and its stored seal verifies.
    Intact,
    /// The row's stored seal verifies under another agent's key.
    VerifiesForeign,
    /// The row carries a seal (`write_signature` or `agent_attested`) that
    /// does not verify against its bytes.
    SignatureBroken,
    /// The row carries no seal at all.
    Unsigned,
}

/// Per-connection state shared by the funnel's SQL functions (#10012).
#[derive(Debug, Default)]
struct FunnelLedger {
    /// Prior seal state per row id, pushed by BEFORE UPDATE and popped by
    /// the matching AFTER UPDATE (a stack: a nested write of the same row
    /// pushes and pops inside its parent's AFTER).
    prior: std::collections::HashMap<String, Vec<PriorSeal>>,
    /// Rows this session's own AFTER INSERT is restamping right now.
    fresh: std::collections::HashSet<String>,
}

type SharedLedger = std::sync::Arc<std::sync::Mutex<FunnelLedger>>;

/// Run `f` on the ledger; the guard never outlives `f`, so no nested
/// statement runs while it is held (CONCURRENCY-03).
fn with_ledger<T>(
    ledger: &SharedLedger,
    f: impl FnOnce(&mut FunnelLedger) -> T,
) -> std::result::Result<T, String> {
    let mut guard = ledger
        .lock()
        .map_err(|_| seal_refusal("the funnel ledger is poisoned"))?;
    Ok(f(&mut guard))
}

/// Proof that the bytes about to be signed by [`reseal_with`] were supplied
/// by this session in this call (#10012). Private, no public constructor:
/// only the funnel classifications ([`decide_update`], [`decide_insert`])
/// build one, and only for a fresh insert, a consolidated summary, a copy of
/// a source that carries the session's own verifying seal, or a change to a
/// row whose prior seal was the session's own and intact.
#[must_use]
pub(super) struct SessionAuthored(pub(super) ());

/// Whether [`install_write_seal_funnel`] armed the connection (CBC-02/05).
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunnelState {
    /// A session signer is installed and this connection now seals every
    /// memory-row write through the TEMP triggers.
    Installed,
    /// No session signer: the connection is unchanged.
    NoSigner,
}

/// Arm `conn` with the #10012 write-seal funnel when a session signer is
/// installed.
///
/// Every memory row any MCP tool inserts or changes on this connection then
/// passes [`seal_stored_row`] inside the same statement. The session signs
/// only bytes it authored in this call (a fresh row, a consolidated summary,
/// a copy of its own verifying row, a change to its own intact row); a row
/// whose prior seal is absent, foreign or broken is never given a session
/// seal: the write is left as written or refused, and a failure aborts the
/// statement.
///
/// # Errors
///
/// Registering the SQL functions or creating the TEMP triggers failed.
pub fn install_write_seal_funnel(conn: &rusqlite::Connection) -> Result<FunnelState> {
    use rusqlite::functions::FunctionFlags;
    if session_signer().is_none() {
        return Ok(FunnelState::NoSigner);
    }
    let ledger = SharedLedger::default();
    let prior_ledger = std::sync::Arc::clone(&ledger);
    conn.create_scalar_function(PRIOR_FN, 1, FunctionFlags::SQLITE_UTF8, move |ctx| {
        let id: String = ctx.get(0)?;
        // SAFETY: the connection reference is used only for the duration of
        // this call, on the thread that runs the statement, and is never
        // closed or stored (rusqlite `Context::get_connection` contract).
        let conn = unsafe { ctx.get_connection() }?;
        record_prior_seal(&conn, &prior_ledger, &id)
            .map(|_recorded| 0_i64)
            .map_err(|reason| rusqlite::Error::UserFunctionError(reason.into()))
    })?;
    let peek_ledger = std::sync::Arc::clone(&ledger);
    conn.create_scalar_function(PEEK_FN, 1, FunctionFlags::SQLITE_UTF8, move |ctx| {
        let id: String = ctx.get(0)?;
        // SAFETY: as above (rusqlite `Context::get_connection` contract).
        let conn = unsafe { ctx.get_connection() }?;
        pending_seal_refusal(&conn, &peek_ledger, &id)
            .map_err(|reason| rusqlite::Error::UserFunctionError(reason.into()))
    })?;
    conn.create_scalar_function(SEAL_FN, 2, FunctionFlags::SQLITE_UTF8, move |ctx| {
        let id: String = ctx.get(0)?;
        let inserted: i64 = ctx.get(1)?;
        // SAFETY: as above (rusqlite `Context::get_connection` contract).
        let conn = unsafe { ctx.get_connection() }?;
        let phase = if inserted == 1 {
            RowWrite::Inserted
        } else {
            RowWrite::Updated
        };
        match seal_stored_row(&conn, &ledger, &id, phase) {
            Ok(StoredSeal::AlreadySealed | StoredSeal::LeftAsWritten) => Ok(0_i64),
            Ok(StoredSeal::Sealed(Resealed)) => Ok(1_i64),
            Err(reason) => Err(rusqlite::Error::UserFunctionError(reason.into())),
        }
    })?;
    conn.execute_batch(SEAL_TRIGGERS_SQL)?;
    Ok(FunnelState::Installed)
}

/// Which write fired the funnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowWrite {
    Inserted,
    Updated,
}

/// What [`seal_stored_row`] did with one row.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredSeal {
    /// The stored seal already verifies against the owner's bound key.
    AlreadySealed,
    /// The session signer sealed bytes the session authored.
    Sealed(Resealed),
    /// Strict mode is off and the session did not author the row's signed
    /// bytes: left exactly as written, never given a session seal.
    LeftAsWritten,
}

/// What the funnel does with one written row (#10012), before any signing.
#[must_use]
enum SealDecision {
    /// The stored seal already verifies.
    AlreadySealed,
    /// The session authored the signed bytes: seal them.
    Seal(SessionAuthored),
    /// Leave the row as written (permissive) or refuse with this reason
    /// (strict); [`Self::resolve`] picks by the posture.
    NotSessionBytes(RowRefusal),
    /// Refuse in both postures.
    Refuse(RowRefusal),
}

/// The owner (`metadata.agent_id`) of `row`.
pub(super) fn row_owner(row: &Memory) -> Option<&str> {
    row.metadata
        .get(crate::mcp::param_names::AGENT_ID)
        .and_then(serde_json::Value::as_str)
}

/// Whether `row` carries any seal material (an `agent_attested` level or a
/// `write_signature`).
pub(super) fn carries_seal(row: &Memory) -> bool {
    use crate::identity::verify::AttestLevel;
    let level = row
        .metadata
        .get(crate::models::field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str);
    level == Some(AttestLevel::AgentAttested.as_str())
        || row
            .metadata
            .get(crate::models::field_names::WRITE_SIGNATURE)
            .is_some_and(|value| !value.is_null())
}

pub(super) fn read_row(
    conn: &rusqlite::Connection,
    id: &str,
) -> std::result::Result<Memory, String> {
    crate::db::get_any(conn, id)
        .map_err(|e| format!("{SEAL_REFUSAL_PREFIX}: written row read failed: {e}"))?
        .ok_or_else(|| format!("{SEAL_REFUSAL_PREFIX}: the written row is gone"))
}

/// Classify the seal of `row` as it is now.
fn classify_seal(
    conn: &rusqlite::Connection,
    signer: &SessionSigner,
    row: &Memory,
) -> std::result::Result<PriorSeal, String> {
    let owner = row_owner(row);
    if stored_seal_verifies(conn, row, owner)? {
        return Ok(if owner.is_some_and(|agent| signer.covers(agent)) {
            PriorSeal::Intact
        } else {
            PriorSeal::VerifiesForeign
        });
    }
    Ok(if carries_seal(row) {
        PriorSeal::SignatureBroken
    } else {
        PriorSeal::Unsigned
    })
}

/// BEFORE UPDATE body: record the seal state of row `id` as it is now.
/// Returns the state recorded, or `None` when no session signer is
/// installed (nothing is recorded).
fn record_prior_seal(
    conn: &rusqlite::Connection,
    ledger: &SharedLedger,
    id: &str,
) -> std::result::Result<Option<PriorSeal>, String> {
    let Some(signer) = session_signer() else {
        return Ok(None);
    };
    let fresh = with_ledger(ledger, |state| state.fresh.contains(id))?;
    let prior = if fresh {
        PriorSeal::Fresh
    } else {
        classify_seal(conn, signer, &read_row(conn, id)?)?
    };
    with_ledger(ledger, |state| {
        state.prior.entry(id.to_string()).or_default().push(prior);
    })?;
    Ok(Some(prior))
}

/// The SQL function the #10040 row-attestation funnel calls when a memory
/// row it is about to attest changed outside the funnel: it returns the
/// refusal the pending AFTER UPDATE seal check of row `id` will return, or
/// NULL. SQLite does not fix the order TEMP triggers of one table fire in,
/// so this makes the refusal of a tampered row the same whichever fires
/// first.
pub const PEEK_FN: &str = "ai_memory_session_seal_peek_10012";

/// [`PEEK_FN`] body: the refusal [`seal_stored_row`] would return for the
/// update of row `id` now in flight (its prior state is peeked, not popped),
/// or `None` when it would not refuse or no update of `id` is in flight.
fn pending_seal_refusal(
    conn: &rusqlite::Connection,
    ledger: &SharedLedger,
    id: &str,
) -> std::result::Result<Option<String>, String> {
    use crate::identity::attest;
    let Some(signer) = session_signer() else {
        return Ok(None);
    };
    let Some(prior) = with_ledger(ledger, |state| {
        state.prior.get(id).and_then(|stack| stack.last().copied())
    })?
    else {
        return Ok(None);
    };
    let row = read_row(conn, id)?;
    let strict = attest::require_agent_attestation_for(attest::WriteSurface::Mcp);
    Ok(match decide_update(conn, signer, &row, prior)? {
        SealDecision::Refuse(refusal) => Some(refusal.text(id)),
        SealDecision::NotSessionBytes(refusal) if strict => Some(refusal.text(id)),
        SealDecision::AlreadySealed | SealDecision::Seal(_) | SealDecision::NotSessionBytes(_) => {
            None
        }
    })
}

/// The #10012 funnel body: seal row `id` when the session authored its
/// signed bytes, else leave it or refuse.
fn seal_stored_row(
    conn: &rusqlite::Connection,
    ledger: &SharedLedger,
    id: &str,
    phase: RowWrite,
) -> std::result::Result<StoredSeal, String> {
    use crate::identity::attest;
    let Some(signer) = session_signer() else {
        return Ok(StoredSeal::LeftAsWritten);
    };
    let prior = match phase {
        RowWrite::Updated => Some(
            with_ledger(ledger, |state| {
                let popped = state.prior.get_mut(id).and_then(Vec::pop);
                if state.prior.get(id).is_some_and(Vec::is_empty) {
                    state.prior.remove(id);
                }
                popped
            })?
            .ok_or_else(|| seal_refusal("no prior seal state was recorded for the row"))?,
        ),
        RowWrite::Inserted => None,
    };
    let row = read_row(conn, id)?;
    let strict = attest::require_agent_attestation_for(attest::WriteSurface::Mcp);
    let decision = match prior {
        Some(prior) => decide_update(conn, signer, &row, prior)?,
        None => decide_insert(conn, signer, &row)?,
    };
    let proof = match decision {
        SealDecision::AlreadySealed => return Ok(StoredSeal::AlreadySealed),
        SealDecision::Refuse(refusal) => return Err(refusal.text(id)),
        SealDecision::NotSessionBytes(refusal) => {
            return if strict {
                Err(refusal.text(id))
            } else {
                Ok(StoredSeal::LeftAsWritten)
            };
        }
        SealDecision::Seal(proof) => proof,
    };
    // A row minted now with a sub-microsecond `created_at` is restamped, the
    // same as `seal_with` does before an insert; a changed row keeps its
    // `created_at` (its identity) and `reseal_with` refuses an unstable one.
    if phase == RowWrite::Inserted && !attest::created_at_is_storage_stable(&row.created_at) {
        with_ledger(ledger, |state| state.fresh.insert(id.to_string()))?;
        let restamp = conn.execute(
            "UPDATE memories SET created_at = ?1 WHERE id = ?2",
            rusqlite::params![attest::now_attestable_rfc3339(), id],
        );
        with_ledger(ledger, |state| state.fresh.remove(id))?;
        restamp.map_err(|e| format!("{SEAL_REFUSAL_PREFIX}: restamping created_at failed: {e}"))?;
        // The restamp is itself a covered write: its own trigger has sealed
        // the row already (classified fresh), so only re-check it.
        let restamped = read_row(conn, id)?;
        if stored_seal_verifies(conn, &restamped, row_owner(&restamped))? {
            return Ok(StoredSeal::Sealed(Resealed));
        }
    }
    reseal_with(conn, id, signer, proof)
        .map(StoredSeal::Sealed)
        .map_err(seal_refusal)
}

/// The refusal for a write over bytes the session did not seal: `Unsealed`
/// for the session agent's row, `Foreign` for any other owner.
fn not_session_bytes(signer: &SessionSigner, row: &Memory) -> SealDecision {
    if row_owner(row).is_some_and(|agent| signer.covers(agent)) {
        SealDecision::NotSessionBytes(RowRefusal::Unsealed)
    } else {
        SealDecision::NotSessionBytes(RowRefusal::Foreign)
    }
}

/// AFTER UPDATE: seal only a change to a row whose prior seal was the
/// session's own and intact (or a fresh row's restamp).
fn decide_update(
    conn: &rusqlite::Connection,
    signer: &SessionSigner,
    row: &Memory,
    prior: PriorSeal,
) -> std::result::Result<SealDecision, String> {
    if stored_seal_verifies(conn, row, row_owner(row))? {
        return Ok(SealDecision::AlreadySealed);
    }
    let owned = row_owner(row).is_some_and(|agent| signer.covers(agent));
    Ok(match prior {
        PriorSeal::Fresh | PriorSeal::Intact if owned => SealDecision::Seal(SessionAuthored(())),
        PriorSeal::Fresh | PriorSeal::Intact => SealDecision::NotSessionBytes(RowRefusal::Foreign),
        PriorSeal::SignatureBroken => SealDecision::Refuse(RowRefusal::Tampered),
        PriorSeal::VerifiesForeign => SealDecision::Refuse(RowRefusal::ForeignSeal),
        PriorSeal::Unsigned => not_session_bytes(signer, row),
    })
}

/// AFTER INSERT: seal a row the session authored in this call; a restored
/// row or a copy of bytes the session did not seal is never sealed.
fn decide_insert(
    conn: &rusqlite::Connection,
    signer: &SessionSigner,
    row: &Memory,
) -> std::result::Result<SealDecision, String> {
    use crate::identity::attest::ReownKind;
    if stored_seal_verifies(conn, row, row_owner(row))? {
        return Ok(SealDecision::AlreadySealed);
    }
    if !row_owner(row).is_some_and(|agent| signer.covers(agent)) {
        return Ok(SealDecision::NotSessionBytes(RowRefusal::Foreign));
    }
    // A restore re-inserts archived bytes while the archive row still exists.
    let restored = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM archived_memories WHERE id = ?1)",
            rusqlite::params![row.id],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|e| seal_refusal(format!("archive lookup failed: {e}")))?;
    if restored {
        return Ok(if carries_seal(row) {
            SealDecision::Refuse(RowRefusal::Tampered)
        } else {
            SealDecision::NotSessionBytes(RowRefusal::Unsealed)
        });
    }
    let reason = row
        .metadata
        .get(crate::models::field_names::ATTEST_RESET_REASON)
        .and_then(serde_json::Value::as_str);
    let Some(reason) = reason else {
        return Ok(SealDecision::Seal(SessionAuthored(())));
    };
    let source_key = match ReownKind::from_reason(reason) {
        // The summary is the text this call supplied (caller or LLM tier).
        Some(ReownKind::Consolidate) => return Ok(SealDecision::Seal(SessionAuthored(()))),
        Some(kind) => kind.provenance_key(),
        // An unknown reset reason names no clone path: not provably authored.
        None => return Ok(SealDecision::NotSessionBytes(RowRefusal::Unsealed)),
    };
    let source = source_key
        .and_then(|key| row.metadata.get(key))
        .and_then(serde_json::Value::as_str)
        .map(|source_id| crate::db::get_any(conn, source_id))
        .transpose()
        .map_err(|e| seal_refusal(format!("clone source read failed: {e}")))?
        .flatten();
    let source_intact = match &source {
        Some(source) => classify_seal(conn, signer, source)? == PriorSeal::Intact,
        None => false,
    };
    Ok(if source_intact {
        SealDecision::Seal(SessionAuthored(()))
    } else {
        SealDecision::NotSessionBytes(RowRefusal::Unsealed)
    })
}

/// Whether the in-row seal of `row` verifies against its owner's CURRENT
/// bound key (NOTICE 4c / E-3: the seal half of `MemoryStore::verify`).
///
/// # Errors
///
/// The bound-key lookup failed; the caller fails closed.
#[cfg(feature = "sal")]
pub(crate) fn row_seal_verifies(
    conn: &rusqlite::Connection,
    row: &Memory,
) -> std::result::Result<bool, String> {
    stored_seal_verifies(conn, row, row_owner(row))
}

/// Whether `row` carries `agent_attested` and a `write_signature` that
/// verifies over its stored envelope against the owner's CURRENT bound key.
pub(super) fn stored_seal_verifies(
    conn: &rusqlite::Connection,
    row: &Memory,
    owner: Option<&str>,
) -> std::result::Result<bool, String> {
    use crate::identity::verify::AttestLevel;
    use base64::Engine as _;
    let Some(owner) = owner else {
        return Ok(false);
    };
    let level = row
        .metadata
        .get(crate::models::field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str);
    if level != Some(AttestLevel::AgentAttested.as_str()) {
        return Ok(false);
    }
    let Some(signature) = row
        .metadata
        .get(crate::models::field_names::WRITE_SIGNATURE)
        .and_then(serde_json::Value::as_str)
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
    else {
        return Ok(false);
    };
    let bound = crate::db::agent_pubkey(conn, owner)
        .map_err(|e| format!("{SEAL_REFUSAL_PREFIX}: bound key lookup failed: {e}"))?;
    // A forged or stale signature is an Err here: it does not verify, so the
    // funnel re-seals (own row) or refuses / leaves it (foreign row).
    Ok(matches!(
        crate::identity::attest::resolve_write_attest_level(
            row,
            owner,
            bound.as_deref(),
            Some(&signature),
            true,
        ),
        Ok(AttestLevel::AgentAttested)
    ))
}

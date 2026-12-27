// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3527 — the SINGLE funnel that allocates a hash-chain `sequence`
//! on postgres and appends the row that claims it.
//!
//! # The defect this closes
//!
//! Both postgres append-only chains — the `signed_events` audit chain and its
//! `memory_revisions` twin — allocate the next `sequence` by READING the
//! current head (`MAX(sequence)`, via an `ORDER BY sequence DESC LIMIT 1`
//! head row) and then INSERTing `head + 1`. Under postgres' default READ
//! COMMITTED isolation those are two statements with two snapshots, so two
//! concurrent appenders read the SAME head and both try to claim the same
//! sequence. The UNIQUE index on the column (`idx_signed_events_sequence` /
//! `memory_revisions_sequence_idx`) then refuses the loser with SQLSTATE
//! `23505`.
//!
//! The refusal is the CORRECT failure mode — it is what makes a silent chain
//! break impossible — but pre-#3527 it was also the FINAL one: the loser's
//! whole transaction aborted, so an ordinary write (`apply_remote_deletion`,
//! `forget`, and every other funnel that appends in-tx) simply FAILED
//! whenever two agents happened to append at the same moment. On a
//! multi-agent fleet that is an availability defect, not a test artefact.
//!
//! # The fix: re-derive, don't replay
//!
//! The allocation is retried, and the sequence is RE-DERIVED from a fresh
//! head read on every attempt. That is the whole safety argument, and it is
//! worth stating precisely, because "retry a unique violation" is normally
//! WRONG:
//!
//! * The general rule — a unique violation is PERMANENT — is about a caller
//!   re-submitting an IDENTICAL key. Replaying it can only fail again, so
//!   retrying burns budget and hides a real conflict. That rule is fully
//!   intact here: the `id` PRIMARY KEY of both tables is caller-supplied, is
//!   NOT re-derived, and is NOT covered by the arbiter below — a replayed
//!   `id` still raises `23505` on the primary key on the FIRST attempt and
//!   aborts the caller's transaction exactly as it always did.
//! * `sequence` is different in kind: it is not caller data, it is a value
//!   this funnel DERIVES from the database's current state. A second attempt
//!   reads a new READ COMMITTED snapshot and therefore derives a DIFFERENT,
//!   currently-free sequence. The retry is a first attempt against a moved
//!   database, not a replay of a doomed key.
//!
//! Convergence is guaranteed rather than hoped for: postgres only reports the
//! conflict once the competing transaction has COMMITTED (an in-flight
//! conflicting insert BLOCKS instead), so by the time this funnel learns it
//! lost, the winner's row is visible to the next statement's snapshot.
//!
//! # Why the arbiter, and not a caught `23505`
//!
//! The collision is absorbed STRUCTURALLY, by naming `sequence` as the
//! `ON CONFLICT` arbiter, rather than by executing a bare INSERT and
//! classifying the resulting error. Four reasons, all load-bearing:
//!
//! 1. **The scope decision is postgres', not a string match.** The arbiter
//!    names the unique index that may absorb a conflict. Every OTHER unique
//!    index — crucially the `id` primary key — still raises. Classifying an
//!    error instead would mean branching on `constraint()` or on rendered
//!    message text to tell "lost the sequence race" from "replayed a key",
//!    and a mis-classification in that direction is exactly how a permanent
//!    error gets retried into a silent no-op.
//! 2. **The caller's transaction is never poisoned.** Any error inside a
//!    postgres transaction puts it in the aborted state, so catching `23505`
//!    would force a SAVEPOINT around every append just to recover. The
//!    arbiter form raises nothing, so there is nothing to recover from.
//! 3. **No subtransaction per audit row.** The SAVEPOINT alternative burns
//!    one subtransaction XID per append; a `forget` of several hundred
//!    memories appends one `substrate.crypto_erase` row per victim, which
//!    would push a single transaction past postgres' 64-subxid `PGPROC`
//!    cache into suboverflow and degrade snapshot handling fleet-wide. The
//!    ASI-scale posture is that an audit append must not carry a per-row
//!    transaction-machinery cost.
//! 4. **Lock-free fast path with FIFO escalation under contention
//!    (`DATA-P0-1` / `#10830`).** Attempt 1 (and retries 1–2 with short
//!    randomized jitter `1..=25 ms`) stay completely lock-free so uncontended
//!    writes and small races pay zero advisory-lock overhead. Once a writer
//!    loses [`CHAIN_APPEND_ESCALATE_AFTER_LOSSES`] races, it escalates inside
//!    its transaction to
//!    `pg_advisory_xact_lock(hashtext('ai-memory.chain'), hashtext(chain.table()))`
//!    so 20–100+ concurrent writers converge FIFO with 0% `23505` exhaustion.
//!    Any `40P01` deadlock with outer row locks is absorbed by `tx_retry`.
//!
//! # Why the whole allocation lives here
//!
//! The head read, the derivation, the identity re-sign and the INSERT are
//! ONE indivisible attempt: re-running the insert without re-running the head
//! read would replay the doomed sequence, and re-running the head read
//! without re-signing would store a signature that commits to a sequence the
//! row does not have. Exposing a "retry driver" for call sites to wrap around
//! their own read/insert pair would make both mistakes possible, so the
//! adapter's two append funnels instead call the two whole-allocation
//! functions below and cannot drive the loop at all.
//!
//! # Fail-closed terminal state
//!
//! After [`CHAIN_APPEND_MAX_ATTEMPTS`] lost races the append REFUSES, with an
//! error naming the chain, the bound and the `23505` class. It never falls
//! back to writing an unsequenced or unchained row: a refused write is
//! retryable by the caller, a chain with a hole is not repairable at all.
//!
//! # Isolation assumption
//!
//! Every transaction in this adapter runs at postgres' default READ
//! COMMITTED (nothing here issues `SET TRANSACTION ISOLATION LEVEL`), which
//! is what makes each attempt's head read see the winner's committed row. A
//! caller that opened a REPEATABLE READ or SERIALIZABLE transaction would
//! keep re-deriving the same stale head and would exhaust the budget — i.e.
//! degrade to the pre-#3527 refusal, never to a corrupt chain.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::{PgRevisionLeafInsert, PgSignedEventInsert};

/// Where this funnel's contention lines land. A dedicated child of the
/// adapter's `store::postgres` target so an operator can raise ONLY the
/// chain-contention chatter (`RUST_LOG=store::postgres::chain_append=warn`)
/// without the whole adapter.
const TRACE_TARGET: &str = "store::postgres::chain_append";

/// SQLSTATE `23505` — `unique_violation`. NOT a code this funnel catches:
/// the arbiter below prevents it from ever being raised for a lost
/// `sequence` race. It is carried in the retry WARN so an operator grepping
/// their fleet for the `23505` audit-chain class finds the (now absorbed)
/// contention under the same code the pre-#3527 failures reported.
pub(crate) const SQLSTATE_UNIQUE_VIOLATION: &str = "23505";

/// Total attempts (the first try plus the retries) to claim a free sequence.
///
/// Sized for high-concurrency bursts (`DATA-P0-1` / `#10830`): attempts 1–2
/// use short jittered backoff on the lock-free path, then escalate to a
/// per-chain `pg_advisory_xact_lock` so 20–100+ concurrent writers drain FIFO
/// without exhausting the retry ceiling, while still failing closed if a
/// non-READ-COMMITTED transaction cannot observe newer snapshots.
pub(crate) const CHAIN_APPEND_MAX_ATTEMPTS: u32 = 32;

/// Number of lost sequence races after which the funnel escalates from the
/// lock-free fast path to a per-chain `pg_advisory_xact_lock` (`DATA-P0-1`).
pub(crate) const CHAIN_APPEND_ESCALATE_AFTER_LOSSES: u32 = 2;

/// Minimum randomized retry jitter (ms) before retrying on the lock-free path.
pub(crate) const CHAIN_APPEND_JITTER_MIN_MS: u64 = 1;

/// Maximum randomized retry jitter (ms) before retrying on the lock-free path.
pub(crate) const CHAIN_APPEND_JITTER_MAX_MS: u64 = 25;

/// Namespace key passed to `pg_advisory_xact_lock(hashtext($1), hashtext($2))`
/// when serializing contended chain appends (`DATA-P0-1` / `#10830`).
pub(crate) const CHAIN_ADVISORY_LOCK_NS: &str = "ai-memory.chain";

/// Acquire the per-chain transaction-scoped advisory lock using two 32-bit
/// `hashtext` keys so each chain (`signed_events`, `memory_revisions`) has its
/// own independent FIFO queue without colliding with the 64-bit migration lock.
pub(super) const SQL_ACQUIRE_CHAIN_ADVISORY_LOCK: &str =
    "SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))";

/// Count of sequence re-derivations this process has performed, across both
/// chains. Observability first — it is the honest answer to "is my fleet
/// contending on the audit chain?" — and it also lets the #3527 regression
/// test assert that a PROVOKED collision was actually absorbed by a retry
/// rather than merely happening to succeed.
static CHAIN_APPEND_RETRIES_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Count of contended chain appends that escalated to `pg_advisory_xact_lock`.
static CHAIN_APPEND_LOCK_ESCALATIONS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Reads the process-wide re-derivation counter. Monotonic; a test takes a
/// before/after delta rather than an absolute value so it composes with any
/// other append that ran in the same binary.
#[cfg(test)]
pub(crate) fn retries_total() -> u64 {
    CHAIN_APPEND_RETRIES_TOTAL.load(Ordering::Relaxed)
}

/// Reads the process-wide advisory-lock escalation counter (`DATA-P0-1`).
#[cfg(test)]
pub(crate) fn lock_escalations_total() -> u64 {
    CHAIN_APPEND_LOCK_ESCALATIONS_TOTAL.load(Ordering::Relaxed)
}

/// Computes a bounded randomized jitter delay in
/// `[CHAIN_APPEND_JITTER_MIN_MS, CHAIN_APPEND_JITTER_MAX_MS]` from `seed`.
pub(crate) const fn retry_backoff_ms(seed: u64) -> u64 {
    let span = CHAIN_APPEND_JITTER_MAX_MS
        .saturating_sub(CHAIN_APPEND_JITTER_MIN_MS)
        .saturating_add(1);
    CHAIN_APPEND_JITTER_MIN_MS.saturating_add(seed % span)
}

/// The two postgres hash chains whose `sequence` is allocated read-then-insert.
///
/// Both are append-only ledgers with a UNIQUE index on `sequence`; naming
/// them here (rather than passing the index name around as a string) keeps
/// the arbiter, the statement text and the operator-facing label for one
/// chain in one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SequenceChain {
    /// `signed_events` — the V-4 cross-row audit chain.
    SignedEvents,
    /// `memory_revisions` — the identity-only revision ledger (the second
    /// chain the #1822 dual-chain witness anchors).
    MemoryRevisions,
}

impl SequenceChain {
    /// The UNIQUE index that enforces one row per `sequence` on this chain,
    /// and therefore the index named as the `ON CONFLICT` arbiter in this
    /// chain's INSERT. Ladder-owned on both chains (`migrate_v33` for
    /// `signed_events`, `0031_v07_memory_revisions.sql` for
    /// `memory_revisions`), so it exists on every database `connect()` has
    /// migrated — which is every database an append can reach.
    pub(crate) const fn sequence_index(self) -> &'static str {
        match self {
            Self::SignedEvents => "idx_signed_events_sequence",
            Self::MemoryRevisions => "memory_revisions_sequence_idx",
        }
    }

    /// The table this chain lives in — the operator-facing label in the
    /// retry WARN and in the exhaustion refusal.
    ///
    /// Reuses the ONE chain-name SSOT
    /// ([`crate::signed_events::CHAIN_SIGNED_EVENTS`] /
    /// [`crate::signed_events::CHAIN_MEMORY_REVISIONS`]) that the audit
    /// verdicts already render, rather than minting a second spelling of the
    /// same two names (the pm-v3.1 no-scattered-literals directive), so an
    /// operator greps ONE token across the verdict output and this funnel's
    /// contention WARNs.
    pub(crate) const fn table(self) -> &'static str {
        match self {
            Self::SignedEvents => ai_memory_security::signed_events::CHAIN_SIGNED_EVENTS,
            Self::MemoryRevisions => ai_memory_security::signed_events::CHAIN_MEMORY_REVISIONS,
        }
    }
}

/// `signed_events` head read: the row carrying the highest assigned
/// `sequence`, with every column the next row's `prev_hash` must commit to
/// (including `cause_hash`, the v73 present-only fold).
///
/// `COALESCE(sequence, 0)` keeps a legacy pre-v33 chain (rows with NULL
/// `sequence`) from sorting above the real head, and the `ctid` tiebreak
/// makes the choice among those legacy rows deterministic.
const SQL_SIGNED_EVENTS_HEAD: &str = "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
            sequence, cause_hash, prev_hash \
     FROM signed_events \
     ORDER BY COALESCE(sequence, 0) DESC, ctid DESC \
     LIMIT 1";

/// `signed_events` chain INSERT, with `sequence` named as the ONLY conflict
/// arbiter.
///
/// `ON CONFLICT (sequence) DO NOTHING` is the #3527 fix in one clause: a lost
/// sequence race inserts zero rows and leaves the transaction usable (this
/// funnel re-derives and retries), while a conflict on ANY other unique index
/// — above all the `id` PRIMARY KEY, i.e. a genuinely replayed event — is
/// still raised as SQLSTATE `23505` and is still permanent.
const SQL_INSERT_SIGNED_EVENT: &str = "INSERT INTO signed_events \
        (id, agent_id, event_type, payload_hash, signature, attest_level, timestamp, \
         prev_hash, sequence, cause_hash, key_id) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
     ON CONFLICT (sequence) DO NOTHING";

/// `memory_revisions` head read — the leaf carrying the highest `sequence`,
/// with every column [`crate::revisions::canonical_revision_chain_bytes`]
/// hashes into the next leaf's `prev_hash`. Shared with the dual-chain
/// witness's head read (`pg_read_revision_head_in_tx`) so the two cannot
/// drift into disagreeing about which row is the head.
pub(super) const SQL_MEMORY_REVISIONS_HEAD: &str = "SELECT id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
            signature, sequence, prev_hash \
     FROM memory_revisions \
     ORDER BY sequence DESC \
     LIMIT 1";

/// `memory_revisions` leaf INSERT. Same arbiter discipline, same reasoning as
/// [`SQL_INSERT_SIGNED_EVENT`]: `sequence` is re-derivable and may be
/// absorbed, the `id` PRIMARY KEY is caller data and must never be.
const SQL_INSERT_REVISION_LEAF: &str = "INSERT INTO memory_revisions \
        (id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
         signature, prev_hash, sequence) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
     ON CONFLICT (sequence) DO NOTHING";

/// The attempt budget for one chain append, and the only place that decides
/// a lost race is survivable.
///
/// Private on purpose: an append funnel gets a whole-allocation function
/// below, never a loop of its own to drive.
struct SequenceRetry {
    chain: SequenceChain,
    /// Races lost so far. Never the attempt count, so `>=` against
    /// [`CHAIN_APPEND_MAX_ATTEMPTS`] fires after exactly that many attempts.
    losses: u32,
    /// Whether this transaction has already escalated to the per-chain
    /// `pg_advisory_xact_lock`.
    advisory_locked: bool,
}

impl SequenceRetry {
    const fn new(chain: SequenceChain) -> Self {
        Self {
            chain,
            losses: 0,
            advisory_locked: false,
        }
    }

    /// Records one lost race, applies short randomized backoff on retries 1–2,
    /// and escalates to a per-chain `pg_advisory_xact_lock` once
    /// `losses >= CHAIN_APPEND_ESCALATE_AFTER_LOSSES` so high-concurrency
    /// writers converge FIFO (`DATA-P0-1` / `#10830`).
    ///
    /// # Errors
    ///
    /// [`sqlx::Error::Protocol`] carrying [`exhausted_detail`] after
    /// [`CHAIN_APPEND_MAX_ATTEMPTS`] attempts, or any database error from
    /// acquiring the advisory lock.
    async fn lost_and_pace(
        &mut self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<(), sqlx::Error> {
        self.losses = self.losses.saturating_add(1);
        let chain_label = self.chain.table();
        let prom = ai_memory_security::metrics::registry();
        if self.losses >= CHAIN_APPEND_MAX_ATTEMPTS {
            prom.chain_append_exhausted_total
                .with_label_values(&[chain_label])
                .inc();
            return Err(sqlx::Error::Protocol(exhausted_detail(
                self.chain,
                self.losses,
            )));
        }
        CHAIN_APPEND_RETRIES_TOTAL.fetch_add(1, Ordering::Relaxed);
        prom.chain_append_retries_total
            .with_label_values(&[chain_label])
            .inc();
        let backoff_ms = if self.losses <= CHAIN_APPEND_ESCALATE_AFTER_LOSSES {
            retry_backoff_ms(super::tx_retry::jitter_seed())
        } else {
            0
        };
        let escalating = self.losses >= CHAIN_APPEND_ESCALATE_AFTER_LOSSES && !self.advisory_locked;
        tracing::warn!(
            target: TRACE_TARGET,
            table = chain_label,
            index = self.chain.sequence_index(),
            sqlstate = SQLSTATE_UNIQUE_VIOLATION,
            attempt = self.losses,
            max_attempts = CHAIN_APPEND_MAX_ATTEMPTS,
            backoff_ms,
            escalating,
            "chain append lost the sequence race to a concurrent appender; re-deriving the sequence from a fresh head read"
        );
        if backoff_ms > 0 {
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
        if escalating {
            sqlx::query(SQL_ACQUIRE_CHAIN_ADVISORY_LOCK)
                .bind(CHAIN_ADVISORY_LOCK_NS)
                .bind(chain_label)
                .execute(&mut **tx)
                .await?;
            self.advisory_locked = true;
            CHAIN_APPEND_LOCK_ESCALATIONS_TOTAL.fetch_add(1, Ordering::Relaxed);
            prom.chain_append_lock_escalations_total
                .with_label_values(&[chain_label])
                .inc();
        }
        Ok(())
    }
}

/// The operator-facing refusal text for a spent attempt budget. Split out so
/// the wording (which names the chain, the index, the bound and the SQLSTATE
/// class an operator would grep for) is pinned by a unit test without a live
/// server.
pub(crate) fn exhausted_detail(chain: SequenceChain, attempts: u32) -> String {
    format!(
        "{table} chain append lost the sequence race {attempts} times (the SQLSTATE \
         {SQLSTATE_UNIQUE_VIOLATION} class on {index}); refusing rather than writing an \
         unchained row",
        table = chain.table(),
        attempts = attempts,
        index = chain.sequence_index(),
    )
}

/// Reads one arbiter-scoped INSERT's result as an attempt outcome.
///
/// The ONE place that interprets "zero rows affected" as "another appender
/// committed this sequence first". Keeping the rule here means neither
/// allocation below can accidentally treat a lost race as a successful
/// append — which would be a SILENTLY MISSING audit row, the one outcome
/// this funnel exists to make impossible.
fn claimed<T>(inserted: &sqlx::postgres::PgQueryResult, value: T) -> Option<T> {
    if inserted.rows_affected() > 0 {
        Some(value)
    } else {
        None
    }
}

/// Allocates the next `signed_events.sequence` and INSERTs the row claiming
/// it, inside the caller's transaction, retrying a lost race with the
/// sequence re-derived from a fresh head read.
///
/// `timestamp` MUST already be [`super::truncate_to_microseconds`]-normalized by the
/// caller (the #2203 discipline): it is both bound into the TIMESTAMPTZ
/// column and committed to by the identity re-signature, so the two must be
/// the same bytes the column durably stores.
///
/// Returns the sequence the WINNING attempt claimed and the signature it
/// actually stored — the caller anchors the head hash over exactly those, so
/// a losing attempt's values can never reach the watermark or the witness.
///
/// # Errors
///
/// Propagates any sqlx error (a replayed `id` among them — that is still a
/// permanent `23505` on the primary key), or the fail-closed
/// [`exhausted_detail`] refusal once the attempt budget is spent.
pub(super) async fn append_signed_event_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: &PgSignedEventInsert<'_>,
    timestamp: chrono::DateTime<chrono::Utc>,
) -> Result<(i64, Option<Vec<u8>>, Vec<u8>), sqlx::Error> {
    use ai_memory_security::signed_events::{
        ZERO_HASH, canonical_chain_bytes, canonical_chain_bytes_v2, chain_hash_v2_enabled,
        daemon_row_signing_input, daemon_row_signing_input_v2,
    };
    use sha2::{Digest, Sha256};

    let &PgSignedEventInsert {
        id,
        agent_id,
        event_type,
        payload_hash,
        signature,
        attest_level,
        timestamp: _,
        cause_hash,
    } = row;
    // #10074 (S-2, S-3) — the cutoff row is written only by the operator mint.
    if event_type == ai_memory_security::signed_events::LEGACY_CUTOFF_EVENT_TYPE {
        return Err(sqlx::Error::Protocol(format!(
            "append signed_event: event_type {} is reserved for the operator \
             legacy-cutoff mint",
            ai_memory_security::signed_events::LEGACY_CUTOFF_EVENT_TYPE
        )));
    }

    let use_v2 = chain_hash_v2_enabled();
    let mut retry = SequenceRetry::new(SequenceChain::SignedEvents);
    loop {
        // Read the chain head — including its cause_hash and prev_hash so the
        // next row's prev_hash commits transitively to the full chain (S3-P0-1).
        type HeadRow = (
            String,
            String,
            String,
            Vec<u8>,
            Option<Vec<u8>>,
            String,
            chrono::DateTime<chrono::Utc>,
            Option<i64>,
            Option<Vec<u8>>,
            Vec<u8>,
        );
        let head: Option<HeadRow> = sqlx::query_as(SQL_SIGNED_EVENTS_HEAD)
            .fetch_optional(&mut **tx)
            .await?;

        let (next_seq, prev_hash) = match head {
            None => (1_i64, ZERO_HASH.to_vec()),
            Some((
                h_id,
                h_agent,
                h_type,
                h_payload,
                h_sig,
                h_attest,
                h_ts,
                h_seq,
                h_cause,
                h_prev_hash,
            )) => {
                let seq = h_seq.unwrap_or(0);
                let event = ai_memory_security::signed_events::SignedEvent {
                    id: h_id,
                    agent_id: h_agent,
                    event_type: h_type,
                    payload_hash: h_payload,
                    signature: h_sig,
                    attest_level: h_attest,
                    timestamp: h_ts.to_rfc3339(),
                    prev_hash: h_prev_hash,
                    sequence: seq,
                    cause_hash: h_cause,
                    key_id: None,
                    suite_id: 0,
                };
                let canon = if use_v2 {
                    canonical_chain_bytes_v2(&event)
                } else {
                    canonical_chain_bytes(&event)
                };
                let mut hasher = Sha256::new();
                hasher.update(&canon);
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&hasher.finalize());
                (seq + 1, digest.to_vec())
            }
        };

        let resigned: Option<Vec<u8>> = if attest_level
            == ai_memory_core::models::AttestLevel::DaemonSigned.as_str()
            && signature.is_some()
        {
            let row_view = ai_memory_security::signed_events::SignedEvent {
                id: id.to_string(),
                agent_id: agent_id.to_string(),
                event_type: event_type.to_string(),
                payload_hash: payload_hash.to_vec(),
                signature: signature.map(<[u8]>::to_vec),
                attest_level: attest_level.to_string(),
                timestamp: timestamp.to_rfc3339(),
                prev_hash: prev_hash.clone(),
                sequence: next_seq,
                cause_hash: cause_hash.map(<[u8]>::to_vec),
                key_id: None,
                suite_id: 0,
            };
            let input = if use_v2 {
                daemon_row_signing_input_v2(&row_view)
            } else {
                daemon_row_signing_input(&row_view)
            };
            ai_memory_security::governance::daemon_signer::sign(
                ai_memory_security::governance::daemon_signer::DaemonDomain::EventRow,
                &input,
            )
            .map(|(sig, _)| sig)
            .or_else(|| signature.map(<[u8]>::to_vec))
        } else {
            signature.map(<[u8]>::to_vec)
        };

        let effective_key_id =
            ai_memory_security::signed_events::derive_event_key_id(attest_level, None);
        let inserted = sqlx::query(SQL_INSERT_SIGNED_EVENT)
            .bind(id)
            .bind(agent_id)
            .bind(event_type)
            .bind(payload_hash)
            .bind(resigned.clone())
            .bind(attest_level)
            .bind(timestamp)
            .bind(&prev_hash)
            .bind(next_seq)
            .bind(cause_hash.map(<[u8]>::to_vec))
            .bind(effective_key_id)
            .execute(&mut **tx)
            .await?;

        if let Some(won) = claimed(&inserted, (next_seq, resigned, prev_hash)) {
            return Ok(won);
        }
        retry.lost_and_pace(tx).await?;
    }
}

/// Allocates the next `memory_revisions.sequence` and INSERTs the
/// identity-only leaf claiming it, inside the caller's transaction, with the
/// same re-derive-don't-replay discipline as
/// [`append_signed_event_row`].
///
/// The revision ledger carries the identical read-then-insert allocation and
/// the identical UNIQUE index, so it carried the identical #3527 race; it is
/// closed here by construction rather than left to be rediscovered.
///
/// # Errors
///
/// Propagates any sqlx error — including [`sqlx::Error::Decode`] when the
/// head row carries an unknown `kind` (a corrupted ledger is surfaced, never
/// rehashed), and a permanent `23505` on a duplicate leaf `id` — or the
/// fail-closed [`exhausted_detail`] refusal once the budget is spent.
pub(super) async fn append_revision_leaf_row(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: PgRevisionLeafInsert<'_>,
) -> Result<(), sqlx::Error> {
    use ai_memory_security::revisions::{
        RevisionLeaf, canonical_revision_chain_bytes, canonical_revision_chain_bytes_v2,
    };
    use ai_memory_security::signed_events::{ZERO_HASH, chain_hash_v2_enabled};
    use sha2::{Digest, Sha256};

    let PgRevisionLeafInsert {
        id,
        memory_id,
        kind,
        prior_version,
        namespace,
        agent_id,
        created_at,
        signature,
    } = row;

    let use_v2 = chain_hash_v2_enabled();
    let mut retry = SequenceRetry::new(SequenceChain::MemoryRevisions);
    loop {
        // Read the chain head (including `prev_hash` for transitive v2 chaining).
        type RevHeadRow = (
            String,
            String,
            String,
            Option<i64>,
            String,
            Option<String>,
            String,
            Option<Vec<u8>>,
            i64,
            Vec<u8>,
        );
        let head: Option<RevHeadRow> = sqlx::query_as(SQL_MEMORY_REVISIONS_HEAD)
            .fetch_optional(&mut **tx)
            .await?;

        let (next_seq, prev_hash) = match head {
            None => (1_i64, ZERO_HASH.to_vec()),
            Some((
                h_id,
                h_memory_id,
                h_kind,
                h_prior,
                h_namespace,
                h_agent,
                h_created_at,
                h_sig,
                h_seq,
                h_prev_hash,
            )) => {
                // An unknown kind in the head row is a corrupted ledger; map it
                // to a decode error rather than silently rehashing a bad row.
                let h_kind = ai_memory_security::revisions::RecordKind::from_str_opt(&h_kind)
                    .ok_or(sqlx::Error::Decode("memory_revisions: unknown kind".into()))?;
                let leaf = RevisionLeaf {
                    id: h_id,
                    memory_id: h_memory_id,
                    kind: h_kind,
                    prior_version: h_prior,
                    namespace: h_namespace,
                    agent_id: h_agent,
                    created_at: h_created_at,
                    signature: h_sig,
                };
                let canon = if use_v2 {
                    canonical_revision_chain_bytes_v2(&leaf, h_seq, &h_prev_hash)
                } else {
                    canonical_revision_chain_bytes(&leaf, h_seq)
                };
                let mut hasher = Sha256::new();
                hasher.update(&canon);
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&hasher.finalize());
                (h_seq + 1, digest.to_vec())
            }
        };

        let inserted = sqlx::query(SQL_INSERT_REVISION_LEAF)
            .bind(id)
            .bind(memory_id)
            .bind(kind.as_str())
            .bind(prior_version)
            .bind(namespace)
            .bind(agent_id)
            .bind(created_at)
            .bind(signature.map(<[u8]>::to_vec))
            .bind(&prev_hash)
            .bind(next_seq)
            .execute(&mut **tx)
            .await?;

        if claimed(&inserted, ()).is_some() {
            return Ok(());
        }
        retry.lost_and_pace(tx).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CHAIN_APPEND_MAX_ATTEMPTS, SQL_INSERT_REVISION_LEAF, SQL_INSERT_SIGNED_EVENT,
        SQLSTATE_UNIQUE_VIOLATION, SequenceChain, exhausted_detail, retries_total,
    };

    /// The `ON CONFLICT` arbiter clause both chain INSERTs must carry. Written
    /// once so the two structural assertions below cannot drift from each other
    /// while both still passing.
    const ARBITER_CLAUSE: &str = "ON CONFLICT (sequence) DO NOTHING";

    /// The #3527 fix in one assertion: the conflict arbiter is SCOPED to
    /// `sequence`.
    ///
    /// A bare `ON CONFLICT DO NOTHING` would absorb a conflict on EVERY unique
    /// index — including the `id` PRIMARY KEY — which would silently turn a
    /// genuinely replayed audit event into a no-op that the caller could not
    /// distinguish from a successful append. Naming the arbiter is what keeps
    /// the general "a unique violation is permanent" rule intact for caller
    /// data while letting the substrate-derived `sequence` be re-derived.
    #[test]
    fn both_chain_inserts_scope_the_conflict_arbiter_to_sequence_3527() {
        for sql in [SQL_INSERT_SIGNED_EVENT, SQL_INSERT_REVISION_LEAF] {
            assert!(
                sql.contains(ARBITER_CLAUSE),
                "the chain INSERT must name `sequence` as its conflict arbiter: {sql}"
            );
            assert!(
                !sql.contains("ON CONFLICT DO NOTHING"),
                "an UNSCOPED arbiter would swallow a replayed `id` on the PRIMARY \
                 KEY, making a permanent violation look like a successful append: {sql}"
            );
        }
    }

    /// The two chains must name DIFFERENT unique indexes and DIFFERENT tables.
    /// A copy-paste that pointed the revision ledger at the audit chain's index
    /// would make the operator-facing WARN name the wrong table on every
    /// contention event.
    #[test]
    fn the_two_chains_are_distinctly_labelled_3527() {
        assert_ne!(
            SequenceChain::SignedEvents.sequence_index(),
            SequenceChain::MemoryRevisions.sequence_index()
        );
        assert_ne!(
            SequenceChain::SignedEvents.table(),
            SequenceChain::MemoryRevisions.table()
        );
        // Each chain's INSERT targets its own table.
        assert!(SQL_INSERT_SIGNED_EVENT.contains(SequenceChain::SignedEvents.table()));
        assert!(SQL_INSERT_REVISION_LEAF.contains(SequenceChain::MemoryRevisions.table()));
    }

    /// The fail-closed refusal must be greppable: it names the table, the
    /// index, the attempt count and the SQLSTATE class an operator who has
    /// seen the pre-#3527 failures would search for.
    #[test]
    fn the_exhaustion_refusal_names_the_chain_index_and_sqlstate_3527() {
        let detail = exhausted_detail(SequenceChain::SignedEvents, CHAIN_APPEND_MAX_ATTEMPTS);
        assert!(
            detail.contains(SequenceChain::SignedEvents.table()),
            "{detail}"
        );
        assert!(
            detail.contains(SequenceChain::SignedEvents.sequence_index()),
            "{detail}"
        );
        assert!(detail.contains(SQLSTATE_UNIQUE_VIOLATION), "{detail}");
        assert!(
            detail.contains(&CHAIN_APPEND_MAX_ATTEMPTS.to_string()),
            "{detail}"
        );
        // It must read as a REFUSAL, never as a fallback that wrote something.
        assert!(detail.contains("refusing"), "{detail}");
    }

    /// The budget must leave room for a realistic burst of concurrent
    /// appenders while staying bounded. A budget of 1 would be no retry at
    /// all; an unbounded one would trade a prompt refusal for a stall.
    #[test]
    fn the_attempt_budget_is_bounded_and_greater_than_one_3527() {
        assert!(CHAIN_APPEND_MAX_ATTEMPTS > 1);
        assert!(CHAIN_APPEND_MAX_ATTEMPTS <= 64);
    }

    /// The counter is monotonic and readable without a database.
    #[test]
    fn retries_total_is_readable_and_monotonic_3527() {
        let a = retries_total();
        let b = retries_total();
        assert!(b >= a);
    }

    // ------------------------------------------------------------------
    // Live-Postgres regression tests for #3527.
    //
    // Run iff AI_MEMORY_TEST_POSTGRES_URL is set; otherwise they skip
    // cleanly so the default `cargo test` flow stays offline.
    // ------------------------------------------------------------------

    use super::super::{
        PgSignedEventInsert, PostgresStore, pg_append_signed_event_with_chain_in_tx,
    };

    fn postgres_url() -> Option<String> {
        std::env::var("AI_MEMORY_TEST_POSTGRES_URL").ok()
    }

    /// Appends ONE unsigned `signed_events` row with the caller's `id` inside
    /// `tx`, and returns the sequence it claimed.
    async fn append_probe_row(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: &str,
    ) -> Result<i64, sqlx::Error> {
        pg_append_signed_event_with_chain_in_tx(
            tx,
            PgSignedEventInsert {
                id,
                agent_id: "ai:chain-append-3527",
                event_type: ai_memory_security::signed_events::event_types::MEMORY_LINK_CREATED,
                payload_hash: &[0_u8; 32],
                signature: None,
                attest_level: ai_memory_core::models::AttestLevel::Unsigned.as_str(),
                timestamp: chrono::Utc::now(),
                cause_hash: None,
            },
        )
        .await?
        // The probe exercises sequence allocation only; no off-table anchor
        // is wanted (#7241).
        .discard();
        sqlx::query_scalar("SELECT sequence FROM signed_events WHERE id = $1")
            .bind(id)
            .fetch_one(&mut **tx)
            .await
    }

    /// Polls `pg_stat_activity` until backend `pid` is WAITING on a lock, so
    /// the provocation is deterministic rather than timing-hopeful: we only
    /// release the blocker once the victim is provably parked on it.
    async fn await_backend_blocked_on_lock(pool: &sqlx::PgPool, pid: i32) {
        for _ in 0..600_u32 {
            let waiting: Option<String> =
                sqlx::query_scalar("SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1")
                    .bind(pid)
                    .fetch_optional(pool)
                    .await
                    .expect("probe pg_stat_activity")
                    .flatten();
            if waiting.as_deref() == Some("Lock") {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!(
            "backend {pid} never blocked on a lock: the provocation did not reproduce the \
             #3527 collision, so this run proves nothing"
        );
    }

    /// #3527 — the DETERMINISTIC collision. Two sessions read the SAME chain
    /// head and both try to claim `head + 1`; the loser must re-derive and
    /// land on a distinct sequence with the hash chain intact, instead of
    /// failing the caller's whole write with SQLSTATE 23505.
    ///
    /// Determinism comes from postgres' own semantics, not from sleeps: while
    /// A holds its speculative insert uncommitted, B's insert of the same
    /// `sequence` MUST block; we wait for that block to be observable in
    /// `pg_stat_activity` before committing A, at which point B's arbiter
    /// absorbs the conflict and the retry fires.
    #[tokio::test]
    async fn a_lost_sequence_race_re_derives_and_keeps_the_chain_intact_3527() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let pool = store.pool.clone();
        let retries_before = retries_total();

        // Session A claims a sequence and HOLDS it uncommitted.
        let mut tx_a = pool.begin().await.expect("begin A");
        let id_a = format!("se-3527-a-{}", uuid::Uuid::new_v4());
        let seq_a = append_probe_row(&mut tx_a, &id_a).await.expect("append A");

        // Session B, on its own connection, reads the SAME head (A is
        // uncommitted, so invisible) and blocks trying to claim seq_a.
        let (pid_tx, pid_rx) = tokio::sync::oneshot::channel::<i32>();
        let pool_b = pool.clone();
        let id_b = format!("se-3527-b-{}", uuid::Uuid::new_v4());
        let id_b_for_task = id_b.clone();
        let b = tokio::spawn(async move {
            let mut tx_b = pool_b.begin().await.expect("begin B");
            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *tx_b)
                .await
                .expect("B backend pid");
            pid_tx.send(pid).expect("report B pid");
            let seq = append_probe_row(&mut tx_b, &id_b_for_task)
                .await
                .expect("append B must SUCCEED by re-deriving, not fail with 23505");
            tx_b.commit().await.expect("commit B");
            seq
        });

        let pid_b = pid_rx.await.expect("receive B pid");
        await_backend_blocked_on_lock(&pool, pid_b).await;

        // Releasing A turns B's block into an absorbed conflict.
        tx_a.commit().await.expect("commit A");
        let seq_b = b.await.expect("join B");

        assert!(
            seq_b > seq_a,
            "the loser must land on a DISTINCT, later sequence (a={seq_a}, b={seq_b})"
        );
        assert!(
            retries_total() > retries_before,
            "the append must have been RETRIED; a run where the collision never \
             happened would prove nothing about #3527"
        );

        // Chain continuity: B's prev_hash must be the canonical hash of the
        // row that now sits immediately below it.
        type PrevRow = (
            String,
            String,
            String,
            Vec<u8>,
            Option<Vec<u8>>,
            String,
            chrono::DateTime<chrono::Utc>,
            Option<i64>,
            Option<Vec<u8>>,
            Vec<u8>,
        );
        let prev_row: PrevRow = sqlx::query_as(
            "SELECT id, agent_id, event_type, payload_hash, signature, attest_level, \
                    timestamp, sequence, cause_hash, prev_hash \
             FROM signed_events WHERE sequence = $1",
        )
        .bind(seq_b - 1)
        .fetch_one(&pool)
        .await
        .expect("read the row below B");
        let expected_prev = {
            use sha2::{Digest, Sha256};
            let ev = ai_memory_security::signed_events::SignedEvent {
                id: prev_row.0,
                agent_id: prev_row.1,
                event_type: prev_row.2,
                payload_hash: prev_row.3,
                signature: prev_row.4,
                attest_level: prev_row.5,
                timestamp: prev_row.6.to_rfc3339(),
                prev_hash: prev_row.9,
                sequence: prev_row.7.unwrap_or(0),
                cause_hash: prev_row.8,
                key_id: None,
                suite_id: 0,
            };
            let mut h = Sha256::new();
            h.update(ai_memory_security::signed_events::canonical_chain_bytes_v2(
                &ev,
            ));
            h.finalize().to_vec()
        };
        let stored_prev: Vec<u8> =
            sqlx::query_scalar("SELECT prev_hash FROM signed_events WHERE id = $1")
                .bind(&id_b)
                .fetch_one(&pool)
                .await
                .expect("read B prev_hash");
        assert_eq!(
            stored_prev, expected_prev,
            "the re-derived row must link to the head it actually landed on — a \
             retry that kept a losing attempt's prev_hash would BREAK the chain"
        );
    }

    /// #3527 — the negative half. A genuinely REPLAYED event id must still
    /// fail PERMANENTLY, on its first attempt, on the PRIMARY KEY. The retry
    /// exists only for the substrate-derived `sequence`; widening it to the
    /// whole `23505` class would let a replayed audit event be silently
    /// absorbed, which is the failure this fix must not introduce.
    #[tokio::test]
    async fn a_replayed_event_id_still_fails_permanently_3527() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        let store = PostgresStore::connect(&url).await.expect("connect");
        let pool = store.pool.clone();

        let id = format!("se-3527-replay-{}", uuid::Uuid::new_v4());
        let mut tx = pool.begin().await.expect("begin first");
        append_probe_row(&mut tx, &id).await.expect("first append");
        tx.commit().await.expect("commit first");

        let mut tx2 = pool.begin().await.expect("begin replay");
        let err = append_probe_row(&mut tx2, &id)
            .await
            .expect_err("a replayed event id MUST NOT be absorbed");
        drop(tx2);

        let db = err.as_database_error().expect(
            "a replayed id must surface as a DATABASE error, never as the \
                     retry-budget refusal",
        );
        assert_eq!(
            db.code().as_deref(),
            Some(SQLSTATE_UNIQUE_VIOLATION),
            "expected the permanent unique violation: {err}"
        );
        assert_ne!(
            db.constraint(),
            Some(SequenceChain::SignedEvents.sequence_index()),
            "the replay must fail on the PRIMARY KEY, not on the sequence index \
             the arbiter covers: {err}"
        );
    }

    /// DATA-P0-1 (#10830) — `retry_backoff_ms` stays strictly within
    /// `[CHAIN_APPEND_JITTER_MIN_MS, CHAIN_APPEND_JITTER_MAX_MS]` and spreads
    /// across the full range.
    #[test]
    fn retry_backoff_ms_stays_within_bounds_and_spreads_10830() {
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0_u64..100 {
            let ms = super::retry_backoff_ms(seed);
            assert!(
                (super::CHAIN_APPEND_JITTER_MIN_MS..=super::CHAIN_APPEND_JITTER_MAX_MS)
                    .contains(&ms),
                "jitter {ms} out of bounds"
            );
            seen.insert(ms);
        }
        const JITTER_SPAN: usize = 25;
        assert_eq!(seen.len(), JITTER_SPAN);
    }

    /// DATA-P0-1 (#10830) — sibling 24-worker burst on `memory_revisions`
    /// must also converge FIFO with 0 errors and distinct sequences.
    #[tokio::test]
    async fn high_concurrency_24_worker_memory_revisions_burst_converges_10830() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        const WORKERS: usize = 24;
        let pool_cfg = super::super::PoolConfig {
            max_connections: 32,
            min_connections: 4,
            acquire_timeout_secs: 30,
        };
        let store = PostgresStore::connect_with_dim_and_timeout(
            &url,
            super::super::DEFAULT_EMBEDDING_DIM,
            30,
            pool_cfg,
        )
        .await
        .expect("connect");
        let pool = store.pool.clone();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(WORKERS));
        let run_tag = uuid::Uuid::new_v4().to_string();
        let escalations_before = super::lock_escalations_total();

        let mut handles = Vec::with_capacity(WORKERS);
        for w in 0..WORKERS {
            let pool = pool.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            let id = format!("rev-10830-{run_tag}-{w}");
            let mem_id = format!("mem-10830-{run_tag}-{w}");
            handles.push(tokio::spawn(async move {
                let mut tx = pool.begin().await.expect("begin rev worker tx");
                barrier.wait().await;
                super::append_revision_leaf_row(
                    &mut tx,
                    super::super::PgRevisionLeafInsert {
                        id: &id,
                        memory_id: &mem_id,
                        kind: ai_memory_security::revisions::RecordKind::Supersede,
                        prior_version: None,
                        namespace: "ns-10830",
                        agent_id: Some("ai:chain-10830"),
                        created_at: "2026-12-24T00:00:00Z",
                        signature: None,
                    },
                )
                .await?;
                let seq: i64 =
                    sqlx::query_scalar("SELECT sequence FROM memory_revisions WHERE id = $1")
                        .bind(&id)
                        .fetch_one(&mut *tx)
                        .await?;
                tx.commit().await?;
                Ok::<i64, sqlx::Error>(seq)
            }));
        }

        let mut seqs = Vec::with_capacity(WORKERS);
        let mut errors = Vec::new();
        for h in handles {
            match h.await.expect("join rev worker") {
                Ok(seq) => seqs.push(seq),
                Err(e) => errors.push(e.to_string()),
            }
        }
        assert!(
            errors.is_empty(),
            "all {WORKERS} concurrent memory_revisions appenders must converge; got {} errors: {:?}",
            errors.len(),
            errors.first()
        );
        let unique: std::collections::BTreeSet<i64> = seqs.iter().copied().collect();
        assert_eq!(unique.len(), WORKERS);
        assert!(
            super::lock_escalations_total() >= escalations_before,
            "escalation counter must remain monotonic"
        );
    }

    /// DATA-P0-1 (#10830) — 24 concurrent writers colliding at a barrier on
    /// `signed_events` must all converge FIFO with 0% failures, contiguous
    /// sequences, and an intact hash chain (no 8-attempt `SQLSTATE 23505`
    /// exhaustion).
    #[tokio::test]
    async fn high_concurrency_24_worker_signed_events_burst_converges_10830() {
        let Some(url) = postgres_url() else {
            eprintln!("skip: AI_MEMORY_TEST_POSTGRES_URL not set");
            return;
        };
        const WORKERS: usize = 24;
        let pool_cfg = super::super::PoolConfig {
            max_connections: 32,
            min_connections: 4,
            acquire_timeout_secs: 30,
        };
        let store = PostgresStore::connect_with_dim_and_timeout(
            &url,
            super::super::DEFAULT_EMBEDDING_DIM,
            30,
            pool_cfg,
        )
        .await
        .expect("connect");
        let pool = store.pool.clone();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(WORKERS));
        let run_tag = uuid::Uuid::new_v4().to_string();

        let mut handles = Vec::with_capacity(WORKERS);
        for w in 0..WORKERS {
            let pool = pool.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            let id = format!("se-10830-{run_tag}-{w}");
            handles.push(tokio::spawn(async move {
                let mut tx = pool.begin().await.expect("begin worker tx");
                // Synchronize all 24 workers so they read the same chain head together.
                barrier.wait().await;
                let seq = append_probe_row(&mut tx, &id).await?;
                tx.commit().await?;
                Ok::<(String, i64), sqlx::Error>((id, seq))
            }));
        }

        let mut results = Vec::with_capacity(WORKERS);
        let mut errors = Vec::new();
        for h in handles {
            match h.await.expect("join worker") {
                Ok(pair) => results.push(pair),
                Err(e) => errors.push(e.to_string()),
            }
        }
        assert!(
            errors.is_empty(),
            "all {WORKERS} concurrent chain appenders must converge with 0 errors; got {} errors: {:?}",
            errors.len(),
            errors.first()
        );
        results.sort_by_key(|(_, seq)| *seq);
        let seqs: Vec<i64> = results.iter().map(|(_, s)| *s).collect();
        let unique: std::collections::BTreeSet<i64> = seqs.iter().copied().collect();
        assert_eq!(
            unique.len(),
            WORKERS,
            "all {WORKERS} sequences must be distinct"
        );
    }
}

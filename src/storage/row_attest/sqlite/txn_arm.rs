// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Transaction-scoped arming (`TxnArmed`, `BoundArmProof`), disarm/reconcile,
//! and fail-closed connection poisoning for SQLite row attestation.

use anyhow::{Context as _, Result};
use rusqlite::{Connection, OptionalExtension};

use super::verify_and_snapshot::{
    CUTOVER_SIGNING_CONTEXT, cutovers_all_signed, register, seal_at_arm, seal_marks,
};
use super::{
    ATTEST_FN, ArmState, REFUSE_ANCHOR_UNATTESTED_KEY_SWAP, REFUSE_FUNNEL_POISONED,
    REFUSE_KEY_NOT_ANCHORED, Signer, SignerSource, install, refusal, refuse_anchor_unusable,
    sign_cutovers, sign_cutovers_at, store_id, verify_bound_key,
};
use crate::storage::row_attest::seal::{self, SealState};
use crate::storage::row_attest::{TABLES, key_id_of};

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
    /// to [`crate::storage::row_attest::anchor::TrustAnchor::from_key_dir`] when `None`.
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
            Some(dir) => crate::storage::row_attest::anchor::TrustAnchor::load_dir(dir),
            None => crate::storage::row_attest::anchor::TrustAnchor::from_key_dir(),
        };
        match loaded {
            crate::storage::row_attest::anchor::AnchorLoad::Anchored(ref anchored) => {
                crate::storage::recovery_rebind::verify_anchor_against_lineage_for_store(
                    conn, anchored,
                )?;
                if !anchored.holds_current_key(agent_id, &bound) {
                    anyhow::bail!("{}", refusal(REFUSE_KEY_NOT_ANCHORED));
                }
            }
            crate::storage::row_attest::anchor::AnchorLoad::Unanchored(why) => {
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
            let anchor = crate::storage::row_attest::anchor::TrustAnchor::from_key_dir();
            if let crate::storage::row_attest::anchor::AnchorLoad::Anchored(ref anchored) = anchor {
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
            let anchor = crate::storage::row_attest::anchor::TrustAnchor::load_dir(anchor_dir);
            match &anchor {
                crate::storage::row_attest::anchor::AnchorLoad::Anchored(anchored) => {
                    crate::storage::recovery_rebind::verify_anchor_against_lineage_for_store(
                        conn, anchored,
                    )?;
                }
                crate::storage::row_attest::anchor::AnchorLoad::Unanchored(why) => {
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
    if super::TEST_INJECT_DISARM_FAILURE.with(|c| c.replace(false)) {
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
        if super::TEST_INJECT_RECONCILE_FAILURE.with(|flag| flag.replace(false)) {
            anyhow::bail!("injected install failure after disarm (#10375)");
        }
        match install(c)? {
            ArmState::Armed | ArmState::NoSigner | ArmState::Refusing => Ok(()),
        }
    })
}

pub(super) fn arm(conn: &Connection, who: &Signer, source: SignerSource) -> Result<ArmState> {
    // The cutover read and its signed insert run in one BEGIN IMMEDIATE
    // write transaction (#5084): a DEFERRED one read the watermarks under
    // a shared lock and could fail its write upgrade against a concurrent
    // opener. Inside a caller's transaction the work joins it, and an
    // error is returned for that caller to roll back; either way the
    // connection is not armed (fail closed).
    let anchor = crate::storage::row_attest::anchor::TrustAnchor::from_key_dir();
    if let crate::storage::row_attest::anchor::AnchorLoad::Anchored(ref anchored) = anchor {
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

/// #10801 — execute `ai-memory reown` on a SQLite connection with a
/// transaction-scoped `#10040` session signer verified against `_agents.pubkey`
/// and the out-of-database trust anchor (never mutating the process-global
/// `SESSION_SIGNER` `OnceLock`).
///
/// On `dry_run`, the signing key, bound-key match, and anchor consistency are
/// still verified, then the read transaction rolls back without arming or
/// writing. On a live run, `UPDATE memories`, trigger-emitted
/// `row_attestations` rows, and the `memory.reowned` `signed_events` row all
/// commit atomically inside one [`TxnArmed`] transaction; any error or panic
/// rolls back everything and reconciles the connection funnel.
///
/// # Errors
///
/// Invalid `--to` agent id, record-stop refusal, bound-key/anchor refusal,
/// cutover/trigger error, or storage failure.
pub fn reown_with_signing_key(
    conn: &Connection,
    namespace: Option<&str>,
    to_id: &str,
    select: crate::storage::ReownSelect,
    dry_run: bool,
    actor: &str,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<crate::storage::ReownReport> {
    crate::storage::embeddings_space::validate_reown_to_id(to_id)?;
    if !dry_run {
        crate::storage::record_stop::gate_storage_conn(conn)?;
    }

    let (owner_filter, mut report) =
        crate::storage::embeddings_space::reown_plan(conn, namespace, select, dry_run)?;
    let txn = crate::storage::connection::WriteTxn::begin(conn)?;
    let proof = match BoundArmProof::verify_in_tx(&txn, actor, signing_key) {
        Ok(p) => p,
        Err(err) => {
            txn.rollback();
            return Err(err);
        }
    };
    if dry_run {
        txn.rollback();
        return Ok(report);
    }

    let armed = TxnArmed::arm_with_bound_proof(txn, proof)?;
    let rewritten = crate::storage::embeddings_space::reown_in_tx(
        armed.conn(),
        namespace,
        to_id,
        select,
        &owner_filter,
        actor,
    )?;
    armed.commit()?.into_result()?;
    crate::storage::embeddings_space::log_reown_completed(
        namespace, to_id, select, rewritten, actor,
    );
    report.rewritten = rewritten;
    Ok(report)
}

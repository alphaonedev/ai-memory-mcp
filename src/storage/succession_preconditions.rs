// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Succession precondition proof type and checked append helpers (#10118).

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::Connection;

use super::{
    CTX_DECODE_RECOVERY_PUBKEY, SUCCESSION_ERR_NO_LINEAGE, SUCCESSION_ERR_NOT_HEAD,
    SUCCESSION_ERR_PUBLIC_ONLY, append_lineage_record_in_tx, connection, lineage_head,
};

/// Proof value returned by [`succession_preconditions`] (#10118, #10148,
/// CBC-03, CBC-05, CBC-06, ERRORS-09).
///
/// Private fields (and no `Clone`, `Copy`, or `Default`) ensure this proof can
/// only be constructed after all three preconditions hold and is consumed by
/// value by exactly one [`append_succession_checked`] or
/// [`append_revocation_checked`] call.
///
/// Positive single-use control (must compile):
///
/// ```no_run
/// # fn single_use(
/// #     conn: &rusqlite::Connection,
/// #     k: &ai_memory::identity::keypair::AgentKeypair,
/// #     next: &str,
/// # ) -> anyhow::Result<()> {
/// let proof = ai_memory::db::succession_preconditions(conn, "a", k)?;
/// let _ = ai_memory::db::append_succession_checked(conn, proof, next, None)?;
/// # Ok(())
/// # }
/// ```
///
/// Identical snippet with one duplicated call — reusing a moved proof fails
/// to compile (`E0382`, pinned alongside `!Copy`/`!Clone`/`!Default` and
/// by-value signatures in `tests/identity_lineage_succession.rs`):
///
/// ```compile_fail
/// # fn single_use(
/// #     conn: &rusqlite::Connection,
/// #     k: &ai_memory::identity::keypair::AgentKeypair,
/// #     next: &str,
/// # ) -> anyhow::Result<()> {
/// let proof = ai_memory::db::succession_preconditions(conn, "a", k)?;
/// let _ = ai_memory::db::append_succession_checked(conn, proof, next, None)?;
/// let _ = ai_memory::db::append_succession_checked(conn, proof, next, None)?;
/// # Ok(())
/// # }
/// ```
#[must_use = "a SuccessionChecked proof must be consumed by append_succession_checked or append_revocation_checked"]
pub struct SuccessionChecked<'a> {
    agent_id: &'a str,
    head: crate::identity::lineage::LineageRecord,
    k_old: &'a crate::identity::keypair::AgentKeypair,
    signing_key: &'a ed25519_dalek::SigningKey,
}

impl<'a> SuccessionChecked<'a> {
    /// Authenticated agent identifier validated by [`succession_preconditions`].
    #[must_use]
    pub const fn agent_id(&self) -> &'a str {
        self.agent_id
    }

    /// Validated private signing half of the current lineage head key (CBC-06).
    #[must_use]
    pub const fn signing_key(&self) -> &'a ed25519_dalek::SigningKey {
        self.signing_key
    }
}

/// Validate all three succession preconditions in ONE canonical place (#10118):
/// (1) an enrolled lineage exists, (2) `k_old` holds a private signing key,
/// and (3) `k_old` equals the current lineage head key.
///
/// # Errors
///
/// Returns the exact precondition refusal using [`SUCCESSION_ERR_NO_LINEAGE`],
/// [`SUCCESSION_ERR_PUBLIC_ONLY`], or [`SUCCESSION_ERR_NOT_HEAD`], or any
/// lineage-read/decode failure, leaving the database and attestation state
/// untouched.
pub fn succession_preconditions<'a>(
    conn: &Connection,
    agent_id: &'a str,
    k_old: &'a crate::identity::keypair::AgentKeypair,
) -> Result<SuccessionChecked<'a>> {
    let Some((head, _)) = lineage_head(conn, agent_id)? else {
        anyhow::bail!("no lineage enrolled for '{agent_id}' — {SUCCESSION_ERR_NO_LINEAGE}");
    };
    let Some(signing_key) = k_old.private.as_ref() else {
        anyhow::bail!("keypair for '{agent_id}' {SUCCESSION_ERR_PUBLIC_ONLY}");
    };
    let head_key = crate::identity::keypair::decode_public_base64(&head.successor_pubkey_b64)
        .context("decoding lineage head key")?;
    if head_key.to_bytes() != k_old.public.to_bytes() {
        anyhow::bail!(
            "signing keypair is not the current lineage head for '{agent_id}' — \
             {SUCCESSION_ERR_NOT_HEAD}"
        );
    }
    Ok(SuccessionChecked {
        agent_id,
        head,
        k_old,
        signing_key,
    })
}

/// Mint + persist a ROTATION succession consuming a [`SuccessionChecked`]
/// proof by value (#10118, CBC-03).
///
/// #10141 — Validate all three succession preconditions under an open
/// [`connection::WriteTxn`] so the lineage head cannot advance before arming
/// or appending.
///
/// # Errors
///
/// Same exact refusals as [`succession_preconditions`].
pub fn succession_preconditions_in_tx<'a>(
    txn: &connection::WriteTxn<'_>,
    agent_id: &'a str,
    k_old: &'a crate::identity::keypair::AgentKeypair,
) -> Result<SuccessionChecked<'a>> {
    succession_preconditions(txn.conn(), agent_id, k_old)
}

/// #10141 — Mint and persist a ROTATION succession inside an open
/// [`connection::WriteTxn`], consuming a [`SuccessionChecked`] proof by value.
///
/// # Errors
///
/// Undecodable successor/recovery key or any [`append_lineage_record_in_tx`]
/// failure.
pub fn append_succession_in_tx(
    txn: &connection::WriteTxn<'_>,
    checked: SuccessionChecked<'_>,
    successor_pubkey_b64: &str,
    recovery_pubkey_b64: Option<&str>,
) -> Result<crate::identity::lineage::LineageRecord> {
    crate::identity::keypair::decode_public_base64(successor_pubkey_b64)
        .context("decoding successor pubkey")?;
    if let Some(rec) = recovery_pubkey_b64 {
        crate::identity::keypair::decode_public_base64(rec).context(CTX_DECODE_RECOVERY_PUBKEY)?;
    }
    let recovery = recovery_pubkey_b64
        .map(str::to_string)
        .or_else(|| checked.head.recovery_pubkey_b64.clone());
    let record = crate::identity::lineage::LineageRecord::rotation(
        &checked.head,
        successor_pubkey_b64,
        recovery,
        &Utc::now().to_rfc3339(),
    )?;
    let sig = crate::identity::sign::sign_succession(checked.k_old, &record.to_signable())?;
    append_lineage_record_in_tx(txn, checked.agent_id, &record, &sig)?;
    Ok(record)
}

/// # Errors
///
/// Undecodable successor/recovery key or any [`append_lineage_record_in_tx`] failure.
pub fn append_succession_checked(
    conn: &Connection,
    checked: SuccessionChecked<'_>,
    successor_pubkey_b64: &str,
    recovery_pubkey_b64: Option<&str>,
) -> Result<crate::identity::lineage::LineageRecord> {
    let txn = connection::WriteTxn::begin(conn).context("append_succession: begin tx")?;
    let record = append_succession_in_tx(&txn, checked, successor_pubkey_b64, recovery_pubkey_b64)?;
    txn.commit().context("append_succession: commit")?;
    Ok(record)
}

/// Mint + persist a ROTATION succession from the current head to
/// `successor_pubkey_b64`, signed by `k_old` (#1828 G13, #10118, #10141 single tx).
///
/// # Errors
///
/// No enrolled lineage, a `k_old` that is public-only or not the head
/// key, an undecodable successor/recovery key, or any
/// [`append_lineage_record_in_tx`] failure.
pub fn append_succession(
    conn: &Connection,
    agent_id: &str,
    k_old: &crate::identity::keypair::AgentKeypair,
    successor_pubkey_b64: &str,
    recovery_pubkey_b64: Option<&str>,
) -> Result<crate::identity::lineage::LineageRecord> {
    let txn = connection::WriteTxn::begin(conn).context("append_succession: begin tx")?;
    let checked = succession_preconditions_in_tx(&txn, agent_id, k_old)?;
    let record = append_succession_in_tx(&txn, checked, successor_pubkey_b64, recovery_pubkey_b64)?;
    txn.commit().context("append_succession: commit")?;
    Ok(record)
}

/// #10141 — Mint and persist a REVOCATION succession inside an open
/// [`connection::WriteTxn`], consuming a [`SuccessionChecked`] proof by value.
///
/// # Errors
///
/// Undecodable successor/recovery key or any [`append_lineage_record_in_tx`]
/// failure.
pub fn append_revocation_in_tx(
    txn: &connection::WriteTxn<'_>,
    checked: SuccessionChecked<'_>,
    successor_pubkey_b64: &str,
    suspected_compromise_from_seq: u64,
    recovery_pubkey_b64: Option<&str>,
) -> Result<crate::identity::lineage::LineageRecord> {
    crate::identity::keypair::decode_public_base64(successor_pubkey_b64)
        .context("decoding successor pubkey")?;
    if let Some(rec) = recovery_pubkey_b64 {
        crate::identity::keypair::decode_public_base64(rec).context(CTX_DECODE_RECOVERY_PUBKEY)?;
    }
    let recovery = recovery_pubkey_b64
        .map(str::to_string)
        .or_else(|| checked.head.recovery_pubkey_b64.clone());
    let record = crate::identity::lineage::LineageRecord::revocation(
        &checked.head,
        successor_pubkey_b64,
        suspected_compromise_from_seq,
        recovery,
        &Utc::now().to_rfc3339(),
    )?;
    let sig = crate::identity::sign::sign_succession(checked.k_old, &record.to_signable())?;
    append_lineage_record_in_tx(txn, checked.agent_id, &record, &sig)?;
    Ok(record)
}

/// Mint + persist a REVOCATION succession consuming a [`SuccessionChecked`]
/// proof by value (#1949, #10118).
///
/// # Errors
///
/// Undecodable successor/recovery key or any [`append_lineage_record_in_tx`] failure.
pub fn append_revocation_checked(
    conn: &Connection,
    checked: SuccessionChecked<'_>,
    successor_pubkey_b64: &str,
    suspected_compromise_from_seq: u64,
    recovery_pubkey_b64: Option<&str>,
) -> Result<crate::identity::lineage::LineageRecord> {
    let txn = connection::WriteTxn::begin(conn).context("append_revocation: begin tx")?;
    let record = append_revocation_in_tx(
        &txn,
        checked,
        successor_pubkey_b64,
        suspected_compromise_from_seq,
        recovery_pubkey_b64,
    )?;
    txn.commit().context("append_revocation: commit")?;
    Ok(record)
}

/// v1.0.0 #1949 — mint + persist a REVOCATION succession from the current head
/// to `successor_pubkey_b64`, routing through [`succession_preconditions_in_tx`]
/// inside one [`connection::WriteTxn`] (#10118, #10141).
///
/// # Errors
///
/// No enrolled lineage, a `k_old` that is public-only or not the head
/// key, an undecodable successor/recovery key, or any
/// [`append_lineage_record_in_tx`] failure.
pub fn append_revocation(
    conn: &Connection,
    agent_id: &str,
    k_old: &crate::identity::keypair::AgentKeypair,
    successor_pubkey_b64: &str,
    suspected_compromise_from_seq: u64,
    recovery_pubkey_b64: Option<&str>,
) -> Result<crate::identity::lineage::LineageRecord> {
    let txn = connection::WriteTxn::begin(conn).context("append_revocation: begin tx")?;
    let checked = succession_preconditions_in_tx(&txn, agent_id, k_old)?;
    let record = append_revocation_in_tx(
        &txn,
        checked,
        successor_pubkey_b64,
        suspected_compromise_from_seq,
        recovery_pubkey_b64,
    )?;
    txn.commit().context("append_revocation: commit")?;
    Ok(record)
}

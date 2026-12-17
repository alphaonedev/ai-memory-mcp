// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory identity` subcommand — per-agent Ed25519 keypair lifecycle
//! (Track H, Task H1).
//!
//! See [`crate::identity::keypair`] for the underlying lifecycle. This
//! module is the thin clap wrapper that turns command-line input into
//! the four verbs (`generate / import / list / export-pub`) and prints
//! the result via the standard [`CliOutput`] writer pair.
//!
//! ## Hardware-backed key storage is OUT of OSS scope
//!
//! TPM 2.0, PKCS#11 HSMs, Apple Secure Enclave, and cloud KMS adapters
//! are intentionally not in this subcommand. See the module-level
//! comment on [`crate::identity::keypair`] and `ROADMAP.md` —
//! AgenticMem is the commercial home for those backends.

use std::path::Path;

use anyhow::{Context, Result};

use crate::cli::CliOutput;
use crate::identity::keypair;

mod keystore;
mod recovery;
mod types;

#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use types::IMPORT_REFUSED_DIFFERENT_KEY;
pub use types::{IdentityAction, IdentityArgs};

use keystore::{export_pub, generate, import, list};
use recovery::{RecoverCmdArgs, recover, recover_prepare, register_recovery_key, sign_recovery};
use types::{
    ARCHIVED_PUB_FIELD, PUBLIC_KEY_B64_FIELD, resolve_id, resolve_key_dir, resolve_lineage_id,
    write_archived_prior_pub_line, write_head_pub_line,
};

/// `identity` handler.
///
/// Returns `Ok(())` on success, propagates errors otherwise. The
/// caller is `daemon_runtime::dispatch_command` which prints the error
/// + exits non-zero in the standard way.
///
/// `db_path` backs ONLY the G13 lineage verbs (`enroll-lineage` /
/// `succeed` / `register-recovery-key`) — the H1 keypair-lifecycle
/// verbs stay DB-free and never open it.
pub fn run(
    db_path: &Path,
    args: IdentityArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let dir = resolve_key_dir(args.key_dir.as_deref())?;
    match args.action {
        IdentityAction::HubCache(args) => crate::cli::identity_hub_cache::run(db_path, &args, out),
        IdentityAction::Generate {
            agent_id,
            force,
            no_overwrite: _,
        } => generate(&dir, agent_id.as_deref(), force, json_out, out),
        IdentityAction::Import {
            agent_id,
            public,
            private,
        } => import(&dir, &agent_id, &public, private.as_deref(), json_out, out),
        IdentityAction::Delegate {
            store_url,
            agent_id,
            scope,
            hub_id,
            ttl_secs,
            out: bundle_path,
        } => {
            let id = resolve_id(agent_id.as_deref())?;
            crate::cli::identity_delegate::run(
                db_path,
                store_url.as_deref(),
                &dir,
                &id,
                &scope,
                &hub_id,
                ttl_secs,
                bundle_path.as_deref(),
                json_out,
                out,
            )
        }
        IdentityAction::List => list(&dir, json_out, out),
        IdentityAction::ExportPub { agent_id } => export_pub(&dir, &agent_id, json_out, out),
        IdentityAction::EnrollLineage {
            agent_id,
            recovery_pubkey,
        } => enroll_lineage(
            db_path,
            &dir,
            agent_id.as_deref(),
            recovery_pubkey.as_deref(),
            json_out,
            out,
        ),
        IdentityAction::Succeed { agent_id } => {
            succeed(db_path, &dir, agent_id.as_deref(), json_out, out)
        }
        IdentityAction::RegisterRecoveryKey {
            agent_id,
            recovery_pubkey,
        } => register_recovery_key(
            db_path,
            &dir,
            agent_id.as_deref(),
            &recovery_pubkey,
            json_out,
            out,
        ),
        IdentityAction::RecoverPrepare {
            agent_id,
            successor_pubkey,
            from_seq,
            recovery_pubkey,
        } => recover_prepare(
            db_path,
            agent_id.as_deref(),
            &successor_pubkey,
            from_seq,
            recovery_pubkey.as_deref(),
            json_out,
            out,
        ),
        IdentityAction::SignRecovery {
            agent_id,
            challenge,
        } => sign_recovery(&dir, agent_id.as_deref(), &challenge, json_out, out),
        IdentityAction::Recover {
            agent_id,
            successor_pubkey,
            not_before,
            from_seq,
            recovery_pubkey,
            successor_key_id,
            verify_only,
            attestations,
        } => recover(
            db_path,
            &dir,
            &RecoverCmdArgs {
                explicit_agent_id: agent_id.as_deref(),
                successor_pubkey: &successor_pubkey,
                not_before: &not_before,
                from_seq,
                recovery_pubkey: recovery_pubkey.as_deref(),
                successor_key_id: successor_key_id.as_deref(),
                verify_only,
                attestations: &attestations,
            },
            json_out,
            out,
        ),
    }
}

fn enroll_lineage(
    db_path: &Path,
    dir: &Path,
    explicit_agent_id: Option<&str>,
    recovery_pubkey: Option<&str>,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let id = resolve_lineage_id(explicit_agent_id)?;
    let kp = keypair::load(&id, dir)
        .with_context(|| format!("loading keypair for {id} (run `identity generate` first)"))?;
    let conn = crate::db::open(db_path)?;
    let record = crate::db::enroll_lineage(&conn, &id, &kp, recovery_pubkey)?;
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "enrolled": true,
                "agent_id": id,
                "epoch": record.epoch,
                (PUBLIC_KEY_B64_FIELD): record.successor_pubkey_b64,
                "recovery_pubkey_registered": record.recovery_pubkey_b64.is_some(),
            })
        )?;
    } else {
        writeln!(out.stdout, "enrolled identity lineage for {id} (epoch 0)")?;
        write_head_pub_line(out, &record.successor_pubkey_b64)?;
        if record.recovery_pubkey_b64.is_some() {
            writeln!(
                out.stdout,
                "  recovery key committed (VERIFY path lands in v1.0 — this is \
                 forward-compat registration, not key-loss protection yet)"
            )?;
        }
    }
    Ok(())
}

fn succeed(
    db_path: &Path,
    dir: &Path,
    explicit_agent_id: Option<&str>,
    json_out: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let id = resolve_lineage_id(explicit_agent_id)?;
    let conn = crate::db::open(db_path)?;
    let (outcome, record) = succeed_on_conn(&conn, dir, &id)?;
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "succeeded": true,
                "agent_id": id,
                "epoch": record.epoch,
                (PUBLIC_KEY_B64_FIELD): record.successor_pubkey_b64,
                (ARCHIVED_PUB_FIELD): outcome.archived_pub.display().to_string(),
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "rotated keypair for {id} with signed succession (epoch {})",
            record.epoch
        )?;
        write_head_pub_line(out, &record.successor_pubkey_b64)?;
        write_archived_prior_pub_line(out, &outcome.archived_pub)?;
    }
    Ok(())
}

fn succeed_on_conn(
    conn: &rusqlite::Connection,
    dir: &Path,
    id: &str,
) -> Result<(
    keypair::RotateOutcome,
    crate::identity::lineage::LineageRecord,
)> {
    succeed_on_conn_with_hook(conn, dir, id, |_| Ok(()))
}

fn succeed_on_conn_with_hook(
    conn: &rusqlite::Connection,
    dir: &Path,
    id: &str,
    after_arm_hook: impl FnOnce(&rusqlite::Connection) -> Result<()>,
) -> Result<(
    keypair::RotateOutcome,
    crate::identity::lineage::LineageRecord,
)> {
    // #10118: fast-fail check BEFORE rotating on disk so a non-racing refusal
    // preserves the exact canonical order and message without touching disk.
    let preloaded = keypair::load(id, dir)?;
    let _prechecked = crate::db::succession_preconditions(conn, id, &preloaded)?;
    let recorded: std::cell::RefCell<Option<crate::identity::lineage::LineageRecord>> =
        std::cell::RefCell::new(None);
    let post_commit_err: std::cell::RefCell<Option<anyhow::Error>> = std::cell::RefCell::new(None);
    let mut hook_slot = Some(after_arm_hook);
    // Sign-then-rotate seam: the succession is checked, armed, signed by K_old,
    // and durably persisted in ONE IMMEDIATE transaction BEFORE `save`
    // replaces K_old on disk (#10141).
    let outcome = keypair::rotate_with_succession(id, dir, |k_old, k_new| {
        // #10141: open the IMMEDIATE WriteTxn FIRST, then validate
        // preconditions, arm via `TxnArmed`, and append — ALL inside one
        // atomic unit. Any refusal, error, or panic drops `TxnArmed`, rolling
        // back cutovers + writes and disarming/poisoning `conn`.
        let txn = crate::storage::connection::WriteTxn::begin(conn).map_err(|err| {
            if crate::storage::connection::is_sqlite_busy_or_locked(&err) {
                anyhow::Error::new(crate::storage::connection::StoreBusyRefusal { source: err })
            } else {
                anyhow::Error::new(err).context("succession: begin write transaction (#10141)")
            }
        })?;
        let checked = crate::db::succession_preconditions_in_tx(&txn, id, k_old)?;
        let armed = crate::storage::row_attest::sqlite::TxnArmed::arm_for_succession_in_dir(
            txn,
            &checked,
            Some(dir),
        )
        .context("succession: row attestation could not be armed with K_old (#10089)")?;
        if let Some(hook) = hook_slot.take() {
            hook(armed.conn())?;
        }
        let record =
            crate::db::append_succession_in_tx(armed.txn(), checked, &k_new.public_base64(), None)?;
        match armed
            .commit()
            .context("succession: commit transaction (#10141)")?
        {
            crate::storage::row_attest::sqlite::TxnCommitOutcome::Clean => {}
            crate::storage::row_attest::sqlite::TxnCommitOutcome::CommittedPostCommitFailed {
                error,
            } => {
                // #10141 / PR #10207 F2: DB commit is ALREADY DURABLE; let
                // `rotate_with_succession` finish rotating on-disk keys to
                // K_new (preventing DB/disk divergence), then surface `error`.
                post_commit_err.replace(Some(error));
            }
        }
        recorded.replace(Some(record));
        Ok(())
    })?;
    if let Some(err) = post_commit_err.into_inner() {
        return Err(err.context(
            "succession committed and on-disk key rotated, but post-commit seal/funnel reconcile failed (#10141)",
        ));
    }
    let record = recorded
        .into_inner()
        .context("succession closure did not run")?;
    Ok((outcome, record))
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    pub(super) use super::keystore_tests::{fresh_env, run_nodb};
    pub(super) use super::lineage_tests::{
        lineage_row_count, seal_state_for, signed_attestation_count,
    };
    #[allow(unused_imports)]
    #[allow(unused_imports)]
    pub(super) use super::recovery_tests::head_summary;
}

#[cfg(test)]
mod import_10110_tests;
#[cfg(test)]
#[path = "identity/keystore_tests.rs"]
mod keystore_tests;
#[cfg(test)]
#[path = "identity/lineage_tests.rs"]
mod lineage_tests;
#[cfg(test)]
#[path = "identity/recovery_tests.rs"]
mod recovery_tests;
#[cfg(test)]
mod succession_txn_10141_tests;

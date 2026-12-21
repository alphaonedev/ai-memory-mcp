// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L1 owner capability custody initialization lifted from `crate::cli::capability`
//! (#1960 / #3717 / #10749) so `keys` (L1) and `cli` (L5) share one fail-closed
//! custody helper with zero upward `keys -> cli` dependency.

use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::governance::capability::{OWNER_ISSUER, read_root_secret, write_root_secret};
use crate::identity::keypair::{self, EnsureOutcome};
use crate::tls_bootstrap::NotDurableReport;

/// What an idempotent `capability init` (R9, #1960) actually did.
pub(crate) struct OwnerInitOutcome {
    /// A fresh `owner.priv`/`owner.pub` keypair was generated this call.
    pub(crate) created_keypair: bool,
    /// A fresh `owner.caproot` mint secret was written this call.
    pub(crate) created_root_secret: bool,
    /// #10309 — the files written this call but not confirmed durable; the
    /// command fails closed on them (#10329).
    pub(crate) not_durable: NotDurableReport,
}

impl OwnerInitOutcome {
    /// True when both halves already existed (the call was a pure no-op).
    pub(crate) fn already_initialized(&self) -> bool {
        !self.created_keypair && !self.created_root_secret
    }
}

/// Idempotently establish the zero-config OWNER capability custody in `dir`
/// (R9, #1960): the `owner.priv`/`owner.pub` keypair (attribution) + the
/// `owner.caproot` mint secret (mode `0o600`). Re-running when both halves
/// already exist is a no-op; a partial state (one half missing) is repaired.
/// Custody follows the existing key-dir discipline (0o600 private material).
///
/// #3717 (F1) — the keypair is judged by [`keypair::ensure_keypair`]'s
/// four-way state table, never by "does `load` succeed": the pre-#3717
/// `load(..).map(..).unwrap_or(false)` read a half-state (`owner.priv`
/// present, `owner.pub` absent — `load` fails on the missing public half)
/// as "no keypair" and MINTED OVER `owner.priv`, silently invalidating every
/// token the old owner issued. Now the public half is re-derived from the
/// private half, and the mirror half-state (`owner.pub` without
/// `owner.priv`) REFUSES rather than minting a different owner.
pub(crate) fn init_owner(dir: &Path) -> Result<OwnerInitOutcome> {
    // #10309 — a keypair written but not confirmed durable is reported to
    // the caller, which fails closed on it (#10329) after the whole sequence.
    let (ensured, not_durable) = keypair::ensure_keypair_reported(OWNER_ISSUER, dir, false)
        .context("ensuring the owner capability keypair")?;
    let created_keypair = match ensured {
        EnsureOutcome::Generated { .. } => true,
        EnsureOutcome::AlreadyExists { .. } | EnsureOutcome::RepairedPublicFromPrivate { .. } => {
            false
        }
        EnsureOutcome::PublicOnlyDegraded {
            pub_path,
            priv_path,
        } => bail!(
            "owner capability custody refused: {} exists without its private half {} — a fresh \
             owner would silently invalidate every token the old one issued (#3717 F1); restore \
             the private key from backup, or remove the public key to accept a fresh owner",
            pub_path.display(),
            priv_path.display()
        ),
        EnsureOutcome::SkippedDisabled => bail!("owner keypair auto-generation is disabled"),
    };

    // Caproot mint secret — present iff it loads cleanly (right length +
    // secure mode).
    let has_caproot = read_root_secret(dir, OWNER_ISSUER).is_ok();
    let created_root_secret = if has_caproot {
        false
    } else {
        if let Err(e) = write_root_secret(dir, OWNER_ISSUER).context("writing owner root secret") {
            return Err(not_durable.context_on(e));
        }
        true
    };

    Ok(OwnerInitOutcome {
        created_keypair,
        created_root_secret,
        not_durable,
    })
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10410 (Option B, R-1..R-5) — explicit operator CLI verb `ai-memory links
//! raise-attest` to raise a lowered link's `attest_level` after enrolling the
//! signer's key on the destination.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use clap::{Args, Subcommand};

use crate::cli::CliOutput;
use crate::db;
use crate::storage::RaiseLinkAttestRequest;

/// Top-level `ai-memory links` CLI arguments.
#[derive(Args)]
pub struct LinksArgs {
    #[command(subcommand)]
    pub action: LinksAction,
}

/// Subcommands under `ai-memory links`.
#[derive(Subcommand)]
pub enum LinksAction {
    /// Explicitly raise a lowered link's `attest_level` after enrolling its
    /// signer's key on this node (#10410). Records a `link.attest_raised`
    /// signed event atomically in the same transaction.
    RaiseAttest {
        /// Source memory ID of the link.
        #[arg(long)]
        source_id: String,
        /// Target memory ID of the link.
        #[arg(long)]
        target_id: String,
        /// Relation name (e.g. `related_to`, `derived_from`, `reflects_on`).
        #[arg(long)]
        relation: String,
        /// Target `archived_memory_links` instead of live `memory_links`.
        #[arg(long, default_value_t = false)]
        archived: bool,
        /// Optional key directory override (defaults to configured key dir).
        #[arg(long)]
        key_dir: Option<PathBuf>,
        /// Optional expected `observed_by` agent ID (refuses on mismatch).
        #[arg(long)]
        expected_observed_by: Option<String>,
        /// Optional expected signature bytes in hex (refuses on mismatch).
        #[arg(long)]
        expected_signature_hex: Option<String>,
        /// Operator principal recorded on the `link.attest_raised` audit row.
        #[arg(long, default_value = "operator")]
        actor: String,
    },
}

/// Execute `ai-memory links ...` against the local SQLite database.
///
/// # Errors
///
/// Returns an error if the database cannot be opened, hex decoding fails, or
/// the link attestation raise is refused/conflicted.
pub fn run(db_path: &Path, args: LinksArgs, json_out: bool, out: &mut CliOutput<'_>) -> Result<()> {
    match args.action {
        LinksAction::RaiseAttest {
            source_id,
            target_id,
            relation,
            archived,
            key_dir,
            expected_observed_by,
            expected_signature_hex,
            actor,
        } => {
            let expected_signature = match expected_signature_hex {
                Some(h) => Some(
                    hex::decode(h.trim())
                        .map_err(|e| anyhow::anyhow!("invalid --expected-signature-hex: {e}"))?,
                ),
                None => None,
            };
            let req = RaiseLinkAttestRequest {
                source_id,
                target_id,
                relation,
                archived,
                expected_signature,
                expected_observed_by,
                actor,
                key_dir,
            };
            let conn = db::open(db_path)?;
            let outcome = match db::raise_link_attestation(&conn, &req) {
                Ok(o) => o,
                Err(e) => bail!("{e}"),
            };
            if json_out {
                writeln!(out.stdout, "{}", serde_json::to_string_pretty(&outcome)?)?;
            } else {
                writeln!(
                    out.stdout,
                    "Raised link {}->{} ({}) [archived={}]: {} -> {} (key={}, event={})",
                    outcome.source_id,
                    outcome.target_id,
                    outcome.relation,
                    outcome.archived,
                    outcome.old_level.as_str(),
                    outcome.new_level.as_str(),
                    outcome.verifying_key_id,
                    outcome.event_id,
                )?;
            }
            Ok(())
        }
    }
}

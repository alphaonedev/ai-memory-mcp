// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory audit` — operator-facing CLI for the security audit
//! trail (PR-5 of issue #487).
//!
//! Subcommands:
//! - `verify` — walk the configured audit log and assert the hash chain
//!   is intact. Exits non-zero on any mismatch with the precise line
//!   number and failure kind.
//! - `tail` — print recent audit events in JSON or text form.
//! - `path` — print the resolved audit log path. Useful for SIEM
//!   ingestion configuration scripts.

mod bootstrap;
mod ceremony;
mod query;
mod types;

pub use types::{
    AuditAction, AuditArgs, BootstrapNodeArgs, ReAnchorArgs, RestoreAttestArgs, ShowArgs, TailArgs,
    VerifyArgs,
};

use crate::cli::CliOutput;
use crate::config::AppConfig;
use anyhow::Result;
use bootstrap::run_bootstrap_node;
use ceremony::{run_re_anchor, run_restore_attest};
use query::{run_path, run_show, run_tail, run_verify};
use std::path::Path;

/// `ai-memory audit` entry point. Returns the desired process exit
/// code so the caller can surface a non-zero status from the top-level
/// dispatch without panicking.
///
/// v1.0.0 #3429 — `db_path` is the ONE store path the top-level parser
/// already resolved (`app_config.effective_db(&cli.db)` in
/// `daemon_runtime::run`), threaded in from the caller exactly like every
/// other subcommand (`wrap`, `governance`, …). The store-touching verbs
/// (`show`, `restore-attest`, `re-anchor`, `bootstrap-node`) take that
/// `&Path` and NOT an `&AppConfig`, so they structurally CANNOT re-resolve
/// a store of their own: the pre-fix `effective_db(DEFAULT_DB)` recompute
/// discarded a non-default `--db` / `AI_MEMORY_DB` (that helper only honours
/// a `cli_db` differing from the `"ai-memory.db"` literal) and both READ and
/// WROTE the config-resolved database instead — the same misfiling class
/// #1991 closed in `build_embedder` / `build_llm_client`.
pub fn run(
    db_path: &Path,
    args: AuditArgs,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    run_with_db_explicit(db_path, false, args, app_config, out)
}

/// Same as [`run`], carrying structural `--db`/`AI_MEMORY_DB` explicitness
/// from the top-level CLI parser (`cli.db.is_some()`), so `restore-attest`
/// (`DR-P0-1`) and `audit verify-rows` (`S3-P0-4`) can refuse explicit `--db`
/// conflicts against `--store-url` / `AI_MEMORY_STORE_URL` (`#10830`).
pub fn run_with_db_explicit(
    db_path: &Path,
    db_was_explicit: bool,
    args: AuditArgs,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let audit_dir = args.audit_dir.clone();
    match args.action {
        AuditAction::Verify(v) => run_verify(&v, audit_dir.as_deref(), app_config, out),
        AuditAction::VerifyRows(v) => {
            crate::cli::audit_verify_rows::run(&v, db_path, db_was_explicit, out)
        }
        AuditAction::Tail(t) => run_tail(&t, audit_dir.as_deref(), app_config, out),
        AuditAction::Path => run_path(audit_dir.as_deref(), app_config, out),
        AuditAction::Show(s) => run_show(&s, db_path, out),
        AuditAction::RestoreAttest(r) => run_restore_attest(&r, db_path, db_was_explicit, out),
        AuditAction::ReAnchor(r) => run_re_anchor(&r, db_path, db_was_explicit, out),
        AuditAction::BootstrapNode(b) => run_bootstrap_node(&b, db_path, out),
    }
}

#[cfg(test)]
#[path = "audit/bring_up_tests.rs"]
mod bring_up_remaining_tests;
#[cfg(test)]
#[path = "audit/reanchor_ceremony_2004_cli_tests.rs"]
mod reanchor_ceremony_2004_cli_tests;
#[cfg(test)]
#[path = "audit/restore_attest_1946_tests.rs"]
mod restore_attest_1946_tests;
#[cfg(test)]
#[path = "audit/core_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "audit/witness_isolation_10117_tests.rs"]
pub(crate) mod witness_isolation_10117;

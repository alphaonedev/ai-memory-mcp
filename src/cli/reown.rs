// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory reown` — rewrite the `metadata.agent_id` ownership stamp
//! on the memories in a namespace (or every namespace), BEFORE an operator
//! enables `scope=private` visibility filtering or
//! `AI_MEMORY_UNSTAMPED_MUTATION=refuse`.
//!
//! # v0.8.0 §1709/#1720 Workstream-B unit B2 · v1.0.0 #3124 R4
//!
//! The A2-A6 owner-keyed `scope=private` visibility filter drops rows
//! owned by a different agent, and #3124's `refuse` posture refuses a
//! caller-scoped mutation of an UNSTAMPED row. An operator who turns either
//! on against legacy rows would lock themselves out of their own data.
//! `reown` is the admin migration that establishes durable ownership FIRST.
//!
//! ## Semantics
//!
//! - `--namespace <ns>` is an EXACT namespace match (not the subtree);
//!   `--all-namespaces` sweeps every namespace. Exactly one is required.
//! - Default (v1.0.0 #3694): rewrite ONLY the unstamped rows (missing /
//!   null / `""` `agent_id` — the #3124 definition) and never an owned one.
//!   `--only-unowned` names the same selection explicitly. This is the
//!   remedy `ai-memory doctor` names for the unstamped-owner census, and it
//!   is the narrowest action, so it is what the bare command does.
//! - `--take-owned`: rewrite every row that already carries an `agent_id`,
//!   i.e. TAKE rows from their current owners. Without `--dry-run` it
//!   requires `--yes`; without `--yes` it plans, REFUSES, and names the row
//!   count and the owners it would take, writing nothing.
//! - `--claim-unowned` (pre-#3694: every row, owned included, under the
//!   safest-sounding name) is a HARD ERROR naming the two replacements. It
//!   is not renamed, so an old script fails loudly instead of quietly doing
//!   what it always did.
//! - `--dry-run`: plan the matched rows, write NOTHING. Run it first.
//! - The report names the SET, not only the count: the prior owners with a
//!   per-owner count and the first rows moved (`changes`, capped, with the
//!   remainder counted), on both backends.
//!
//! Only `metadata.agent_id` is touched (`json_set` of the single key);
//! every other metadata key is preserved and the `agent_id_idx`
//! generated column re-projects the new owner. Each rewritten row gets
//! `version + 1` and a fresh `updated_at`, and one `memory.reowned`
//! signed-chain row naming the operator is appended in the same
//! transaction; the write is refused under record-stop. `--to` is
//! validated so a malformed owner can never be written.
//!
//! Operator-only: there is no MCP / HTTP surface; the audit actor is the
//! RESOLVED principal (`--agent-id` / `AI_MEMORY_AGENT_ID` / the synthesised
//! durable default) and an anonymous principal is refused, so every reown is
//! attributable. Both backends: a `postgres://` store (`--store-url`, or the
//! `AI_MEMORY_STORE_URL[_FILE]` channels, resolved like `curator` / `serve`)
//! routes through the SAL `MemoryStore::reown`; the local SQLite leg keeps the
//! #2572 funnel so a build without `sal` still refuses a Postgres store.

use anyhow::{Context, Result};
use std::path::Path;

use crate::cli::CliOutput;

/// Shared `.context` label for the report-write paths (pm-v3.1
/// literal de-dup — referenced at every `writeln!` site below).
const CTX_WRITE_REOWN_REPORT: &str = "write reown report";

/// Prefix every anonymous (ephemeral) principal carries.
const ANONYMOUS_PRINCIPAL_PREFIX: &str = "anonymous:";

/// Arguments for `ai-memory reown`.
#[derive(clap::Args, Debug)]
pub struct ReownArgs {
    /// The namespace whose memories are re-owned. EXACT match — the
    /// namespace subtree is NOT included, for predictable + safe admin
    /// migration. Required unless `--all-namespaces`.
    #[arg(
        long,
        value_name = "NAMESPACE",
        required_unless_present = "all_namespaces",
        conflicts_with = "all_namespaces"
    )]
    pub namespace: Option<String>,

    /// Sweep EVERY namespace instead of one (#3124).
    #[arg(long)]
    pub all_namespaces: bool,

    /// The new owner agent_id stamped onto `metadata.agent_id`.
    /// Validated against the wire agent_id shape; a malformed value is
    /// rejected before any write.
    #[arg(long, value_name = "AGENT_ID")]
    pub to: String,

    /// Plan the matched rows (ids and prior owners) and print the plan
    /// WITHOUT writing anything. Run this first.
    #[arg(long)]
    pub dry_run: bool,

    /// REMOVED (#3694): this flag selected EVERY row in scope, owned rows
    /// included, under a name that reads as the narrow action. It is a hard
    /// error that names the replacements: `--only-unowned` (the default) to
    /// adopt rows with no owner, `--take-owned --yes` to take rows from their
    /// current owners.
    #[arg(long, hide = true)]
    pub claim_unowned: bool,

    /// Re-own ONLY rows with no ownership stamp (missing / null / empty
    /// `metadata.agent_id`); a row that has an owner is never touched
    /// (#3124). The DEFAULT since #3694; the flag names it explicitly.
    #[arg(long, conflicts_with = "take_owned")]
    pub only_unowned: bool,

    /// TAKE every row in scope that already has an owner (#3694). This moves
    /// rows off other agents; without `--dry-run` it requires `--yes`, and
    /// without `--yes` it refuses, naming the row count and the owners it
    /// would take.
    #[arg(long)]
    pub take_owned: bool,

    /// Confirm a `--take-owned` run that would take rows from their current
    /// owners (#3694). Has no effect on the default (unowned-only) selection.
    #[arg(long)]
    pub yes: bool,

    /// Postgres store to re-own on (`postgres://…`). The
    /// `AI_MEMORY_STORE_URL_FILE` / `AI_MEMORY_STORE_URL` channels are
    /// honoured with the same precedence as `curator` / `serve`. Without a
    /// postgres store the local `--db` SQLite file is used.
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,

    /// Emit the machine-readable JSON report (`{matched, rewritten, dry_run,
    /// select, owners, changes, changes_omitted}`) instead of the human
    /// summary.
    #[arg(long)]
    pub json: bool,

    /// Path to a raw 32-byte Ed25519 signing key file (mode `0600`, owned by
    /// the current user, no symlink) used to arm `#10040` row attestation for
    /// this reown transaction (#10801). Never pass raw key material on argv.
    #[arg(long, value_name = "PATH")]
    pub signing_key_file: Option<std::path::PathBuf>,
}

/// The `--claim-unowned` hard error (#3694). One literal, tested verbatim.
const CLAIM_UNOWNED_REMOVED: &str = "reown: --claim-unowned was removed (#3694): it selected EVERY row in scope, \
     owned rows included, under a name that reads as the narrow action. Use \
     --only-unowned (the default) to adopt rows that have no owner, or \
     --take-owned --yes to take rows from their current owners.";

impl ReownArgs {
    /// The row selection the flags name. The DEFAULT is the narrowest
    /// selection (#3694): unstamped rows only. `--claim-unowned` maps to
    /// nothing here; [`Self::validate`] refuses it before any store is opened.
    #[must_use]
    pub fn select(&self) -> crate::storage::ReownSelect {
        if self.take_owned {
            crate::storage::ReownSelect::Owned
        } else {
            crate::storage::ReownSelect::OnlyUnowned
        }
    }

    /// Refuse the removed `--claim-unowned` flag with a message that names
    /// the replacements (#3694). Called by every entry point BEFORE a store
    /// is opened, so an old invocation fails loudly and writes nothing.
    ///
    /// # Errors
    ///
    /// `--claim-unowned` was passed.
    pub fn validate(&self) -> Result<()> {
        if self.claim_unowned {
            anyhow::bail!("{CLAIM_UNOWNED_REMOVED}");
        }
        Ok(())
    }

    /// `true` when this invocation would WRITE rows taken from their current
    /// owners without the operator having confirmed it (#3694): the seizing
    /// selection, not a dry run, no `--yes`.
    #[must_use]
    pub fn needs_confirmation(&self) -> bool {
        self.take_owned && !self.dry_run && !self.yes
    }

    /// `None` = `--all-namespaces`.
    #[must_use]
    pub fn namespace(&self) -> Option<&str> {
        if self.all_namespaces {
            None
        } else {
            self.namespace.as_deref()
        }
    }

    fn scope_label(&self) -> &str {
        self.namespace()
            .unwrap_or(crate::storage::REOWN_ALL_NAMESPACES_TOKEN)
    }
}

/// Resolve the operator principal the audit row is attributed to. An
/// anonymous (ephemeral, per-process) principal is refused: a re-ownership
/// that cannot be attributed to a durable operator is not auditable.
///
/// # Errors
///
/// The principal cannot be resolved, or resolves to an anonymous one.
pub fn resolve_operator(cli_agent_id: Option<&str>) -> Result<String> {
    let actor = crate::identity::resolve_agent_id(cli_agent_id, None)
        .context("reown: resolve the operator agent id")?;
    if actor.starts_with(ANONYMOUS_PRINCIPAL_PREFIX) {
        anyhow::bail!(
            "reown: refusing an anonymous operator principal ({actor}); pass --agent-id or set \
             AI_MEMORY_AGENT_ID so the memory.reowned audit row names a durable operator"
        );
    }
    Ok(actor)
}

fn render(
    args: &ReownArgs,
    report: &crate::storage::ReownReport,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if args.json {
        let json = serde_json::to_string_pretty(report).context("serialize reown report")?;
        writeln!(out.stdout, "{json}").context(CTX_WRITE_REOWN_REPORT)?;
    } else if report.dry_run {
        writeln!(
            out.stdout,
            "would reown {} row(s) in {} to {} (select: {}){}",
            report.matched,
            args.scope_label(),
            args.to,
            report.select.as_str(),
            owners_suffix(report),
        )
        .context(CTX_WRITE_REOWN_REPORT)?;
        render_changes(report, out)?;
    } else {
        writeln!(
            out.stdout,
            "reowned {} of {} row(s) in {} to {} (select: {}){}",
            report.rewritten,
            report.matched,
            args.scope_label(),
            args.to,
            report.select.as_str(),
            owners_suffix(report),
        )
        .context(CTX_WRITE_REOWN_REPORT)?;
        render_changes(report, out)?;
    }
    Ok(())
}

/// `; from alice (2), bob (1)` — the prior owners a report's rows are taken
/// from, or empty when every selected row was unstamped (#3694).
fn owners_suffix(report: &crate::storage::ReownReport) -> String {
    if report.owners.is_empty() {
        return String::new();
    }
    let list = report
        .owners
        .iter()
        .map(|(owner, n)| format!("{owner} ({n})"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("; from {list}")
}

/// One line per selected row (`<id> <- <prior owner | unowned>`), then the
/// omitted count when the report cap was reached (#3694). What changed, and
/// from whom, is part of the human report, not only the JSON one.
fn render_changes(report: &crate::storage::ReownReport, out: &mut CliOutput<'_>) -> Result<()> {
    for change in &report.changes {
        writeln!(
            out.stdout,
            "  {} <- {}",
            change.id,
            change.from.as_deref().unwrap_or("(unowned)")
        )
        .context(CTX_WRITE_REOWN_REPORT)?;
    }
    if report.changes_omitted > 0 {
        writeln!(
            out.stdout,
            "  ... and {} more row(s) not listed",
            report.changes_omitted
        )
        .context(CTX_WRITE_REOWN_REPORT)?;
    }
    Ok(())
}

/// The `--take-owned` refusal (#3694): the plan names the row count and the
/// owners the run would take; nothing was written. `Ok(())` when the plan is
/// empty, so a no-op sweep needs no confirmation.
fn refuse_unconfirmed_take(args: &ReownArgs, plan: &crate::storage::ReownReport) -> Result<()> {
    if plan.matched == 0 {
        return Ok(());
    }
    anyhow::bail!(
        "reown: refusing to take {} row(s) in {} from {} owner(s) without --yes{}; \
         re-run with --yes to confirm, or --dry-run to inspect the plan (#3694)",
        plan.matched,
        args.scope_label(),
        plan.owners.len(),
        owners_suffix(plan),
    )
}

/// Run the reown migration against the LOCAL sqlite database. Returns
/// `Ok(0)` on success.
///
/// # Errors
///
/// Returns the underlying `rusqlite`, validation, serializer, or
/// formatter error if the DB open, the re-own sweep, or the report
/// render fails; refuses a Postgres store on a build that cannot route it.
pub fn run(
    db_path: &Path,
    args: &ReownArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    args.validate()?;
    let actor = resolve_operator(cli_agent_id)?;
    // v1.0.0 #2572 — the SQLite leg still refuses a Postgres store (a build
    // without `sal` cannot route one, and a phantom write to a throwaway
    // SQLite file would report success while the data is lost). The pg leg
    // is routed by the dispatcher through [`run_store`] (#3124 R4).
    let db_path = crate::cli::backup::refuse_pg_store(db_path, "reown", out)?;
    let db_path = db_path.as_path();
    let conn =
        crate::db::open(db_path).with_context(|| crate::errors::msg::opening(db_path.display()))?;
    let signing_key = args
        .signing_key_file
        .as_deref()
        .map(load_reown_signing_key)
        .transpose()?;
    if args.needs_confirmation() {
        // #3694 — plan first (a dry run writes nothing), refuse naming the
        // owners the run would take.
        let plan = run_reown_sqlite(&conn, args, true, &actor, signing_key.as_ref())
            .context("reown plan")?;
        refuse_unconfirmed_take(args, &plan)?;
    }
    let report = run_reown_sqlite(&conn, args, args.dry_run, &actor, signing_key.as_ref())
        .context("reown over memories")?;
    render(args, &report, out)?;
    Ok(0)
}

fn load_reown_signing_key(path: &Path) -> Result<ed25519_dalek::SigningKey> {
    crate::identity::session_signer::read_session_key(path).map_err(crate::errors::refusal)
}

fn run_reown_sqlite(
    conn: &rusqlite::Connection,
    args: &ReownArgs,
    dry_run: bool,
    actor: &str,
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> Result<crate::storage::ReownReport> {
    match signing_key {
        Some(key) => crate::storage::row_attest::sqlite::reown_with_signing_key(
            conn,
            args.namespace(),
            &args.to,
            args.select(),
            dry_run,
            actor,
            key,
        ),
        None => crate::storage::reown(
            conn,
            args.namespace(),
            &args.to,
            args.select(),
            dry_run,
            actor,
        ),
    }
}

/// #3124 R4 — route `ai-memory reown` to its backend. A `postgres://` store
/// (the flag or the #1927 env channels, resolved exactly as `curator` /
/// `serve` resolve it) goes through the SAL [`run_store`]; the async store
/// build happens BEFORE the stdout lock is taken (the `quarantine`
/// precedent). A non-postgres `--store-url` is refused (it would silently
/// operate a different database than the one named). Everything else is the
/// local SQLite leg [`run`], which keeps the #2572 funnel.
///
/// # Errors
///
/// Store-url resolution, the store build, or the selected leg failed.
pub async fn dispatch(
    args: &ReownArgs,
    db_path: &Path,
    app_config: &crate::config::AppConfig,
    cli_agent_id: Option<&str>,
) -> Result<i32> {
    args.validate()?;
    let resolved = crate::store_url::resolve_store_url(args.store_url.as_deref())?;
    if let Some(url) = resolved
        .as_deref()
        .filter(|u| crate::store_url::is_postgres_url(u))
    {
        #[cfg(feature = "sal")]
        {
            let store =
                crate::daemon_runtime::build_curator_store(Some(url), db_path, app_config).await?;
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = CliOutput::from_std(&mut so, &mut se);
            return run_store(store.as_ref(), args, cli_agent_id, &mut out).await;
        }
        #[cfg(not(feature = "sal"))]
        {
            let _ = app_config;
            anyhow::bail!(
                "reown on {} requires the 'sal' build feature; this binary was built \
                 without it",
                crate::url_display::store_url_display(url)
            );
        }
    }
    if let Some(flag) = args.store_url.as_deref()
        && !crate::store_url::is_postgres_url(flag)
    {
        anyhow::bail!(
            "reown --store-url accepts a postgres:// store only; use --db for a \
             SQLite file (got {})",
            crate::url_display::store_url_display(flag)
        );
    }
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut so = stdout;
    let mut se = stderr;
    let mut out = CliOutput::from_std(&mut so, &mut se);
    run(db_path, args, cli_agent_id, &mut out)
}

/// #3124 R4 — run the reown migration through the SAL (the postgres leg).
/// The operator lane is an ADMIN lane: `for_admin` because the admin posture
/// is structural — reaching this verb requires local CLI access to the store
/// credentials, the same gate `quarantine release` relies on.
///
/// # Errors
///
/// Operator resolution, the store sweep, or the report render failed.
#[cfg(feature = "sal")]
pub async fn run_store(
    store: &dyn crate::store::MemoryStore,
    args: &ReownArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    args.validate()?;
    let actor = resolve_operator(cli_agent_id)?;
    if let Some(key_path) = args.signing_key_file.as_deref() {
        verify_store_reown_signing_key(store, &actor, key_path).await?;
    }
    let ctx = crate::store::CallerContext::for_admin(actor);
    if args.needs_confirmation() {
        // #3694 — plan first (a dry run writes nothing), refuse naming the
        // owners the run would take. Same rule as the SQLite leg.
        let plan = store
            .reown(&ctx, args.namespace(), &args.to, args.select(), true)
            .await
            .map_err(|e| anyhow::anyhow!("reown plan: {e}"))?;
        refuse_unconfirmed_take(args, &plan)?;
    }
    let report = store
        .reown(
            &ctx,
            args.namespace(),
            &args.to,
            args.select(),
            args.dry_run,
        )
        .await
        .map_err(|e| anyhow::anyhow!("reown over memories: {e}"))?;
    render(args, &report, out)?;
    Ok(0)
}

#[cfg(feature = "sal")]
async fn verify_store_reown_signing_key(
    store: &dyn crate::store::MemoryStore,
    actor: &str,
    key_path: &Path,
) -> Result<()> {
    use crate::identity::session_signer::{REFUSE_BOUND_UNREADABLE, verify_session_key_binding};

    let signing = load_reown_signing_key(key_path)?;
    let bound = store
        .agent_pubkey(actor)
        .await
        .map_err(|_| crate::errors::refusal(REFUSE_BOUND_UNREADABLE))?;
    verify_session_key_binding(actor, &signing, bound)
}

#[cfg(test)]
mod reown_tests;

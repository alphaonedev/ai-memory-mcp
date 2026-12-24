// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory audit verify-rows` (#10040, vote V2-ROW-ATTEST-ANCHOR A-3):
//! run the row-attestation verifier against the deployment's trust anchor
//! and report its one outcome.
//!
//! Exit codes ([`crate::storage::row_attest::Outcome::exit_code`]): 0 clean,
//! 2 defective, 3 unanchored, 1 a hard error (the store cannot be opened or
//! read). An unanchored run never exits 0 and its JSON `outcome` is
//! `"unanchored"`, never `"clean"`: with no anchor no signature is checked,
//! and the verifier never falls back to a key held in the database.

use std::path::Path;

use anyhow::Result;
use clap::Args;
use serde_json::{Value, json};

use crate::cli::CliOutput;
use crate::enterprise_federation_posture::pg_data_tier::redact_probe_error;
use crate::storage::row_attest::{AnchorStatus, Outcome, Report};

/// Exit code of a run that verified nothing (store not verifiable here).
pub const VERIFY_EXIT_ERROR: i32 = 1;

const JSON_KEY_SIGNATURES_CHECKED: &str = "signatures_checked";

/// Arguments for `ai-memory audit verify-rows`.
#[derive(Args)]
pub struct VerifyRowsArgs {
    /// Emit a JSON report instead of text.
    #[arg(long)]
    pub json: bool,
    /// Optional PostgreSQL (`postgres://...`) or SQLite (`sqlite:///...`) store
    /// URL to verify instead of the local `--db` SQLite database (`S3-P0-4`).
    #[arg(long)]
    pub store_url: Option<String>,
}

fn emit_error(json_out: bool, reason: &str, detail: &str, out: &mut CliOutput<'_>) -> Result<i32> {
    let safe_detail = redact_probe_error(detail);
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            json!({
                "outcome": "error",
                JSON_KEY_SIGNATURES_CHECKED: false,
                "reason": reason,
                "detail": safe_detail,
            })
        )?;
    }
    writeln!(out.stderr, "audit verify-rows: {safe_detail}")?;
    Ok(VERIFY_EXIT_ERROR)
}

fn sqlite_path_from_url(url: &str) -> Option<std::path::PathBuf> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("SQLITE://"))?;
    let clean = rest
        .strip_prefix('/')
        .map_or(rest, |p| if p.starts_with('/') { p } else { rest });
    if clean.is_empty() {
        return None;
    }
    Some(std::path::PathBuf::from(clean))
}

/// Run the verifier on `db_path` (or the resolved store URL) and print
/// the report; returns the exit code.
///
/// # Errors
///
/// The store cannot be opened, or the verifier cannot read it.
pub fn run(args: &VerifyRowsArgs, db_path: &Path, out: &mut CliOutput<'_>) -> Result<i32> {
    let resolved = match crate::store_url_writer::resolve(args.store_url.as_deref()) {
        Ok(u) => u,
        Err(e) => {
            return emit_error(
                args.json,
                "store_indeterminate",
                &format!("the store backend cannot be determined: {e:#}"),
                out,
            );
        }
    };

    let report = match resolved {
        None => {
            let conn = crate::db::open(db_path)?;
            crate::storage::row_attest::sqlite::verify_sqlite(&conn)?
        }
        Some(url) if crate::store_url::is_postgres_url(&url) => match verify_postgres_cli(&url) {
            Ok(r) => r,
            Err((reason, detail)) => return emit_error(args.json, reason, &detail, out),
        },
        Some(url) if url.len() >= 9 && url[..9].eq_ignore_ascii_case("sqlite://") => {
            let Some(path) = sqlite_path_from_url(&url) else {
                return emit_error(
                    args.json,
                    "invalid_store_url",
                    &format!(
                        "invalid sqlite store URL: {}",
                        crate::url_display::store_url_display(&url)
                    ),
                    out,
                );
            };
            let conn = crate::db::open(&path)?;
            crate::storage::row_attest::sqlite::verify_sqlite(&conn)?
        }
        Some(url) => {
            return emit_error(
                args.json,
                "unsupported_store_scheme",
                &format!(
                    "unsupported store URL scheme: {} (expected postgres:// or sqlite:///)",
                    crate::url_display::store_url_display(&url)
                ),
                out,
            );
        }
    };

    let outcome = report.outcome();
    if args.json {
        writeln!(out.stdout, "{}", report_json(&report, &outcome))?;
    } else {
        writeln!(out.stdout, "{}", report_line(&report, &outcome))?;
    }
    Ok(outcome.exit_code())
}

#[cfg(feature = "sal-postgres")]
fn verify_postgres_cli(url: &str) -> std::result::Result<Report, (&'static str, String)> {
    let anchor = crate::storage::row_attest::anchor::TrustAnchor::from_key_dir();
    let url_owned = url.to_string();
    let joined = std::thread::scope(|scope| {
        scope
            .spawn(move || -> Result<Report> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                rt.block_on(async move {
                    let store =
                        crate::store::postgres::PostgresStore::connect_unmigrated(&url_owned)
                            .await
                            .map_err(anyhow::Error::new)?;
                    store
                        .verify_row_attestations(&anchor)
                        .await
                        .map_err(anyhow::Error::new)
                })
            })
            .join()
    });
    match joined {
        Ok(Ok(report)) => Ok(report),
        Ok(Err(e)) => Err((
            "postgres_verify_failed",
            redact_probe_error(&format!(
                "postgres row_attestations verification failed: {e:#}"
            )),
        )),
        Err(_) => Err((
            "postgres_verify_panicked",
            "audit verify-rows postgres worker panicked".to_string(),
        )),
    }
}

#[cfg(not(feature = "sal-postgres"))]
fn verify_postgres_cli(_url: &str) -> std::result::Result<Report, (&'static str, String)> {
    Err((
        "postgres_feature_disabled",
        "the resolved store is postgres; rebuild with PostgreSQL SAL support enabled to verify PostgreSQL row_attestations"
            .to_string(),
    ))
}

/// The JSON report: `outcome` is the machine name of [`Outcome`].
fn report_json(report: &Report, outcome: &Outcome) -> Value {
    let anchor = match &report.anchor {
        AnchorStatus::Anchored {
            source,
            layout_version,
            keys,
        } => json!({
            "status": "anchored",
            "source": source.display().to_string(),
            "layout_version": layout_version,
            "keys": keys.len(),
        }),
        AnchorStatus::Unanchored(why) => json!({
            "status": "unanchored",
            "reason": why.kind(),
            "detail": why.to_string(),
        }),
    };
    let tables: serde_json::Map<String, Value> = report
        .tables
        .iter()
        .map(|(name, t)| {
            (
                name.clone(),
                json!({"verified": t.verified, "attestations": t.attestations}),
            )
        })
        .collect();
    json!({
        "outcome": outcome.kind(),
        JSON_KEY_SIGNATURES_CHECKED: matches!(report.anchor, AnchorStatus::Anchored { .. }),
        "anchor": anchor,
        "defects": report.defects.len(),
        "first_defect": report.defects.first(),
        "unverified_memories": report.unverified_memories.len(),
        "store_defects": report.store_defects.len(),
        "tables": tables,
    })
}

/// The one-line text report.
fn report_line(report: &Report, outcome: &Outcome) -> String {
    match outcome {
        Outcome::Clean => format!(
            "row attestations: clean ({} tables verified against the trust anchor)",
            report.tables.len()
        ),
        Outcome::Unanchored(why) => format!(
            "row attestations: UNANCHORED ({}): {why}; no signature was checked",
            why.kind()
        ),
        Outcome::Defective { count, first } => {
            format!("row attestations: DEFECTIVE ({count} defect(s); first: {first})")
        }
    }
}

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

fn is_sqlite_url(url: &str) -> bool {
    url.as_bytes()
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"sqlite://"))
}

fn sqlite_path_from_url(url: &str) -> Option<std::path::PathBuf> {
    if !is_sqlite_url(url) {
        return None;
    }
    // `is_sqlite_url` verified bytes 0..9 are ASCII ("sqlite://" in any case),
    // so byte index 9 is guaranteed to be a UTF-8 char boundary.
    let rest = &url[9..];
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
/// When `db_was_explicit` is `true` and a store URL also resolved (via
/// `--store-url`, `AI_MEMORY_STORE_URL`, or `AI_MEMORY_STORE_URL_FILE`),
/// refuses with a structured error (JSON envelope when `args.json` is set)
/// so the operator never silently verifies the wrong store (`S3-P0-4`).
///
/// # Errors
///
/// The store cannot be opened, or the verifier cannot read it.
pub fn run(
    args: &VerifyRowsArgs,
    db_path: &Path,
    db_was_explicit: bool,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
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

    if db_was_explicit && (args.store_url.is_some() || resolved.is_some()) {
        return emit_error(
            args.json,
            "conflicting_store_target",
            "`--db` and `--store-url` / `AI_MEMORY_STORE_URL` are mutually exclusive; specify one target",
            out,
        );
    }

    let report = match resolved {
        None => {
            let conn = crate::db::open(db_path)?;
            crate::storage::row_attest::sqlite::verify_sqlite(&conn)?
        }
        Some(url) if crate::store_url::is_postgres_url(&url) => match verify_postgres_cli(&url) {
            Ok(r) => r,
            Err((reason, detail)) => return emit_error(args.json, reason, &detail, out),
        },
        Some(url) if is_sqlite_url(&url) => {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn sqlite_url_parser_handles_multibyte_utf8_and_mixed_case_10830() {
        // Multibyte UTF-8 strings < 9 bytes AND >= 9 bytes where byte 9 falls
        // mid-codepoint MUST NOT panic (Item 3).
        for bad in ["", "🦀", "日", "🦀🦀", "🦀🦀🦀", "日本語テスト", "sqlite:/"]
        {
            assert!(!is_sqlite_url(bad), "must reject non-sqlite URL: {bad:?}");
            assert_eq!(
                sqlite_path_from_url(bad),
                None,
                "must return None for {bad:?}"
            );
        }

        // Bare scheme with empty path is rejected.
        assert!(is_sqlite_url("sqlite://"));
        assert_eq!(sqlite_path_from_url("sqlite://"), None);
        assert_eq!(sqlite_path_from_url("Sqlite://"), None);

        // Mixed-case, uppercase, and lowercase `sqlite://` paths parse identically.
        assert_eq!(
            sqlite_path_from_url("sqlite:///var/lib/ai-memory/test.db"),
            Some(PathBuf::from("/var/lib/ai-memory/test.db"))
        );
        assert_eq!(
            sqlite_path_from_url("Sqlite:///var/lib/ai-memory/test.db"),
            Some(PathBuf::from("/var/lib/ai-memory/test.db"))
        );
        assert_eq!(
            sqlite_path_from_url("SQLITE:///var/lib/ai-memory/test.db"),
            Some(PathBuf::from("/var/lib/ai-memory/test.db"))
        );
        assert_eq!(
            sqlite_path_from_url("SqLiTe://relative/test.db"),
            Some(PathBuf::from("relative/test.db"))
        );
    }

    #[test]
    fn verify_rows_refuses_explicit_db_with_flag_and_env_store_url_in_json_10830() {
        let store_url_outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
        // SAFETY: env mutation is serialized by StoreUrlEnvGuard.
        unsafe {
            std::env::remove_var(crate::store_url::STORE_URL_ENV);
            std::env::remove_var(crate::store_url::STORE_URL_FILE_ENV);
        }

        const FLAG_PW: &str = "flag-pw-10830";
        const ENV_PW: &str = "env-pw-10830";
        let db_path = Path::new("/var/lib/ai-memory/explicit.db");

        // 1. Explicit `--db` + `--store-url` with `--json` emits structured JSON envelope.
        let mut so = Vec::new();
        let mut se = Vec::new();
        let args = VerifyRowsArgs {
            json: true,
            store_url: Some(format!("postgres://u:{FLAG_PW}@db.invalid/aimem")),
        };
        let code = {
            let mut out = CliOutput {
                stdout: &mut so,
                stderr: &mut se,
            };
            run(&args, db_path, true, &mut out).expect("json error envelope")
        };
        assert_eq!(code, VERIFY_EXIT_ERROR);
        let v: serde_json::Value = serde_json::from_slice(&so).expect("valid json error");
        assert_eq!(v["outcome"], "error");
        assert_eq!(v[JSON_KEY_SIGNATURES_CHECKED], false);
        assert_eq!(v["reason"], "conflicting_store_target");
        assert!(!String::from_utf8_lossy(&so).contains(FLAG_PW));

        // 2. Explicit `--db` + env `AI_MEMORY_STORE_URL` with `--json` emits the same envelope.
        // SAFETY: env mutation is serialized by StoreUrlEnvGuard.
        unsafe {
            std::env::set_var(
                crate::store_url::STORE_URL_ENV,
                format!("postgres://u:{ENV_PW}@db.invalid/aimem"),
            );
        }
        let mut so2 = Vec::new();
        let mut se2 = Vec::new();
        let args_env = VerifyRowsArgs {
            json: true,
            store_url: None,
        };
        let code2 = {
            let mut out = CliOutput {
                stdout: &mut so2,
                stderr: &mut se2,
            };
            run(&args_env, db_path, true, &mut out).expect("json error envelope for env")
        };
        // SAFETY: env mutation is serialized by StoreUrlEnvGuard.
        unsafe {
            std::env::remove_var(crate::store_url::STORE_URL_ENV);
        }
        assert_eq!(code2, VERIFY_EXIT_ERROR);
        let v2: serde_json::Value = serde_json::from_slice(&so2).expect("valid json error env");
        assert_eq!(v2["outcome"], "error");
        assert_eq!(v2[JSON_KEY_SIGNATURES_CHECKED], false);
        assert_eq!(v2["reason"], "conflicting_store_target");
        assert!(!String::from_utf8_lossy(&so2).contains(ENV_PW));

        // 3. Multibyte UTF-8 unknown scheme never panics and emits structured JSON error.
        let mut so3 = Vec::new();
        let mut se3 = Vec::new();
        let args_utf8 = VerifyRowsArgs {
            json: true,
            store_url: Some("🦀🦀🦀".to_string()),
        };
        let code3 = {
            let mut out = CliOutput {
                stdout: &mut so3,
                stderr: &mut se3,
            };
            run(&args_utf8, db_path, false, &mut out).expect("utf8 scheme error")
        };
        assert_eq!(code3, VERIFY_EXIT_ERROR);
        let v3: serde_json::Value = serde_json::from_slice(&so3).expect("valid json utf8");
        assert_eq!(v3["outcome"], "error");
        assert_eq!(v3["reason"], "unsupported_store_scheme");
    }
}

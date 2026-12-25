// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory verify-signed-events-chain` — walk the SQL-side
//! `signed_events` cross-row hash chain (v34, #698 V-4 closeout) and
//! emit a structured chain-integrity report.
//!
//! Distinct from `verify-reflection-chain` (which walks the
//! reflects_on edges in `memory_links`) and from `audit verify`
//! (which walks the JSONL audit log under `<audit_dir>/audit.log`).
//! Three complementary verifiers, three load-bearing properties:
//!
//! - `verify-signed-events-chain` (this surface): the SQL-side
//!   cross-row hash chain on `signed_events`. Daemon-local
//!   tamper-evidence; auditor reads it directly from the database.
//! - `audit verify`: the on-disk JSONL chain. Portable evidence
//!   format for handoff to a SIEM.
//! - `verify-reflection-chain`: per-edge Ed25519 signatures on
//!   `reflects_on` links. Reflection ancestry attestation.
//!
//! ## Verifier (#10074, S-8)
//!
//! The walk verifies daemon signatures against the `--audit-pubkey` pin (or
//! `AI_MEMORY_AUDIT_PUBKEY`) when enrolled, else the in-process daemon key, so
//! every [`crate::signed_events::SignatureFailure`] class — including
//! `LegacyPayloadOnlyAfterCutoff` — is reachable from the command line.
//!
//! ## Legacy cutoff mint (#10074, S-3)
//!
//! `--mint-legacy-cutoff` is the ONE explicit operator order that mints the
//! legacy cutoff row (`3-agent vote (71472661) V1-SIGNED-EVENTS-FALLBACK`). No
//! boot, upgrade, migration or config path mints. The mint refuses when a
//! cutoff row or its off-table anchor already exists, when the chain is empty
//! or broken, or when any daemon row verifies under no form. With
//! `--store-url postgres://...` it mints on the postgres store.
//!
//! ## Exit codes
//!
//! - `0` — the chain holds and no row failed its signature check (or the
//!   cutoff was minted). Exit 0 is NOT "fully verified": agent-signed rows
//!   (#10105) are linkage-checked but their signatures are not verified by
//!   this walk; they are counted in `agent_signed_rows_not_verified`, and the
//!   JSON `fully_verified` field is `true` only when every walked row
//!   positively verified.
//! - `1` — chain break, or at least one row failed its signature check
//!   (an agent-signed row with a missing or malformed signature included),
//!   or the mint refused.
//!
//! ## Output formats
//!
//! - `--format text` (default) — one-line human report on stdout.
//! - `--format json` — machine-parseable report mirroring the
//!   [`crate::signed_events::ChainVerificationReport`] shape.

use anyhow::{Context, Result};
use serde::Serialize;
use std::path::Path;

use crate::cli::CliOutput;
use crate::signed_events::{LegacyCutoffMint, LegacyCutoffMinted, SignatureFailure};

/// Shared `.context` label for the chain-report write paths (#1558 batch 6).
const CTX_WRITE_CHAIN_REPORT: &str = "write chain report";

/// Output format for `ai-memory verify-signed-events-chain` (`#10830` `SRE-P1-1`).
///
/// Enforced at CLI parse time via `clap::ValueEnum` so typo'd formats fail
/// loudly instead of silently falling back to `text` (CBC-02 / CBC-06).
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VerifyOutputFormat {
    /// One-line human-readable report on stdout.
    #[default]
    Text,
    /// Structured JSON report on stdout.
    Json,
}

/// Arguments for `ai-memory verify-signed-events-chain`.
#[derive(clap::Args, Debug, Default)]
pub struct VerifySignedEventsChainArgs {
    /// Lower-bound sequence (exclusive). Rows with
    /// `sequence > since` are walked; rows at or below `since` are
    /// trusted as previously-verified. Default 0 (walk every row).
    #[arg(
        long,
        value_name = "SEQUENCE",
        default_value_t = 0,
        value_parser = clap::value_parser!(i64).range(0..)
    )]
    pub since: i64,

    /// Output format: `text` (default) or `json`.
    #[arg(long, value_enum, value_name = "FORMAT", default_value_t = VerifyOutputFormat::Text)]
    pub format: VerifyOutputFormat,

    /// #10074 — the daemon verifying key (base64 Ed25519) to verify daemon
    /// signatures against; falls back to `AI_MEMORY_AUDIT_PUBKEY`, then the
    /// in-process daemon key.
    #[arg(long, value_name = "BASE64")]
    pub audit_pubkey: Option<String>,

    /// #10074 — explicit operator order: mint the single legacy cutoff row
    /// (once per database). Refuses when a cutoff or its anchor exists.
    #[arg(long)]
    pub mint_legacy_cutoff: bool,

    /// #10074 — with `--mint-legacy-cutoff` only: mint on this store
    /// (`postgres://...`). Verify a postgres store with
    /// `verify-audit-trail --store-url`.
    #[arg(long, value_name = "URL", requires = "mint_legacy_cutoff")]
    pub store_url: Option<String>,
}

/// JSON-serialised mirror of
/// [`crate::signed_events::ChainVerificationReport`]. We don't
/// derive `Serialize` on the original because it lives in a
/// non-CLI module; the CLI layer owns the wire shape.
#[derive(Debug, Serialize)]
pub struct ChainVerifyReportJson {
    pub rows_checked: u64,
    pub chain_break: Option<i64>,
    pub signature_failures: Vec<i64>,
    /// #10802 — structured per-row diagnostics matching `signature_failures` 1-for-1.
    pub signature_failure_details: Vec<SignatureFailureDetailJson>,
    pub chain_holds: bool,
    /// Rows whose signature positively verified against an enrolled key.
    pub rows_positively_verified: u64,
    /// #10105 — agent-signed rows the walk linkage-checked but did NOT verify.
    pub agent_signed_rows_not_verified: u64,
    /// #10105 — agent-signed rows with a missing or malformed signature.
    pub agent_signature_defects: Vec<AgentSignatureDefectJson>,
    /// `true` only when the chain holds, no row failed, and EVERY walked row
    /// positively verified (so never while `agent_signed_rows_not_verified > 0`).
    pub fully_verified: bool,
    /// S3-P0-2 (#10830) — off-table truncation check verdict.
    pub truncation: crate::signed_events::TruncationCheck,
    /// S3-P0-2 (#10830) — off-table head-hash check verdict.
    pub head_hash: crate::signed_events::HeadHashCheck,
    /// S3-P0-2 (#10830) — dual-chain witness check verdict.
    pub witness: crate::signed_events::WitnessCheck,
    /// S3-P0-2 (#10830) — three-key role-separation check verdict.
    pub role_separation: crate::signed_events::RoleSeparationCheck,
    /// S3-P0-2 (#10830) — off-table rollback check verdict.
    pub rollback: crate::signed_events::RollbackCheck,
    /// S3-P0-2 (#10830) — `true` iff none of the off-table checks detected tampering or missing custody.
    pub off_table_clean: bool,
}

/// #10802 — one failing `signed_events` row on the JSON wire, with its
/// event metadata, exact [`SignatureFailure`] reason, and remediation hint.
#[derive(Debug, Serialize)]
pub struct SignatureFailureDetailJson {
    pub sequence: i64,
    pub event_type: String,
    pub agent_id: String,
    pub reason: &'static str,
    pub remediation: &'static str,
}

/// #10802 — actionable remediation text for one [`SignatureFailure`] reason.
#[must_use]
pub const fn signature_failure_remediation(reason: SignatureFailure) -> &'static str {
    match reason {
        SignatureFailure::DaemonSignature => {
            "pass --audit-pubkey <base64> (or set AI_MEMORY_AUDIT_PUBKEY / shared AI_MEMORY_AUDIT_SIGNING_KEY_FILE for multi-bot stores); if the key matches, investigate tampering"
        }
        SignatureFailure::LegacyPayloadOnlyAfterCutoff => {
            "legacy payload-only signature above cutoff; run --mint-legacy-cutoff once after auditing the prefix"
        }
        SignatureFailure::RecorderVerification | SignatureFailure::DaemonRoleDemotion => {
            "check enrolled AI_MEMORY_RECORDER_PUBKEY and role-separation custody"
        }
        SignatureFailure::OperatorVerification => {
            "check enrolled AI_MEMORY_OPERATOR_PUBKEY or operator.key.pub"
        }
        SignatureFailure::AgentSignatureMissing | SignatureFailure::AgentSignatureMalformed => {
            "inspect the writing agent's attestation key and domain verifier"
        }
    }
}

/// #10105 — one agent-signed row defect on the JSON wire.
#[derive(Debug, Serialize)]
pub struct AgentSignatureDefectJson {
    pub sequence: i64,
    pub reason: &'static str,
}

/// #10105 — the text note for agent-signed rows this walk did not verify.
fn agent_rows_note(count: u64) -> String {
    format!(
        "verify-signed-events-chain NOTE: {count} agent-signed row(s) NOT verified by this \
         walk (chain linkage checked; the signature is owned by its domain verifier)"
    )
}

/// #10074 — the dispatch entry: the postgres mint when `--store-url` names a
/// postgres store, else [`run`] on the sqlite database.
///
/// # Errors
/// Propagates a store-url, connect, mint or render error.
pub async fn dispatch(
    db_path: &Path,
    args: &VerifySignedEventsChainArgs,
    app_config: &crate::config::AppConfig,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let resolved = crate::store_url::resolve_store_url(args.store_url.as_deref())?;
    if let Some(url) = resolved.as_deref()
        && crate::store_url::is_postgres_url(url)
    {
        if args.mint_legacy_cutoff {
            let minted = mint_postgres(url, app_config).await?;
            return render_mint(minted, out);
        }
        // #10106 — this walk reads only the local sqlite file; reporting on it
        // while the resolved store is postgres would describe the wrong table.
        anyhow::bail!(
            "{}",
            postgres_walk_refusal(&crate::url_display::store_url_display(url))
        );
    }
    run(db_path, args, audit_pubkey, out)
}

/// #10106 — the exact refusal when the resolved store is postgres and no
/// mint was asked for.
#[must_use]
pub fn postgres_walk_refusal(store: &str) -> String {
    format!(
        "verify-signed-events-chain walks the local sqlite signed_events table, but the \
         resolved store is postgres ({store}); verify it with `verify-audit-trail`"
    )
}

#[cfg(feature = "sal-postgres")]
async fn mint_postgres(
    url: &str,
    app_config: &crate::config::AppConfig,
) -> Result<LegacyCutoffMint> {
    let timeout = app_config
        .postgres_statement_timeout_secs
        .unwrap_or(crate::store::postgres::DEFAULT_STATEMENT_TIMEOUT_SECS);
    let store = crate::store::postgres::PostgresStore::connect_with_dim_and_timeout(
        url,
        crate::store::postgres::DEFAULT_EMBEDDING_DIM,
        timeout,
        app_config.resolve_pg_pool(),
    )
    .await
    .map_err(|e| anyhow::anyhow!("connect postgres adapter for the legacy cutoff mint: {e}"))?;
    store
        .mint_legacy_cutoff()
        .await
        .map_err(|e| anyhow::anyhow!("mint legacy cutoff over postgres signed_events: {e}"))
}

#[cfg(not(feature = "sal-postgres"))]
#[allow(clippy::unused_async)]
async fn mint_postgres(
    url: &str,
    _app_config: &crate::config::AppConfig,
) -> Result<LegacyCutoffMint> {
    anyhow::bail!(
        "--store-url postgres:// requires the binary to be built with \
         --features sal-postgres; this binary was built without it (minting on {})",
        crate::url_display::store_url_display(url)
    )
}

/// Render a mint outcome; exit 0 on a minted cutoff or a repaired anchor
/// (#10104), 1 on a refusal.
fn render_mint(minted: LegacyCutoffMint, out: &mut CliOutput<'_>) -> Result<i32> {
    match minted {
        Ok(LegacyCutoffMinted::Minted(seq)) => {
            writeln!(
                out.stdout,
                "verify-signed-events-chain: minted the legacy cutoff row at sequence={seq}"
            )
            .context(CTX_WRITE_CHAIN_REPORT)?;
            Ok(0)
        }
        Ok(LegacyCutoffMinted::AnchorRepaired(seq)) => {
            writeln!(
                out.stdout,
                "verify-signed-events-chain: repaired the off-table anchor of the legacy cutoff \
                 row at sequence={seq}"
            )
            .context(CTX_WRITE_CHAIN_REPORT)?;
            Ok(0)
        }
        Err(refusal) => {
            writeln!(
                out.stderr,
                "verify-signed-events-chain: legacy cutoff mint refused: {refusal}"
            )
            .context(CTX_WRITE_CHAIN_REPORT)?;
            Ok(1)
        }
    }
}

/// Run the verifier (or, with `--mint-legacy-cutoff`, the sqlite mint).
/// Returns the desired process exit code: 0 when the chain holds and no row
/// failed its signature check, 1 otherwise.
///
/// # Errors
///
/// Returns the underlying `rusqlite` or formatter error if the SQL
/// query or the report rendering fails.
pub fn run(
    db_path: &Path,
    args: &VerifySignedEventsChainArgs,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    if args.since < 0 {
        anyhow::bail!("--since must be non-negative, got {}", args.since);
    }
    if args.mint_legacy_cutoff {
        let conn = crate::db::open(db_path)
            .with_context(|| format!("open db at {}", db_path.display()))?;
        let minted = crate::signed_events::mint_legacy_cutoff(&conn)
            .context("mint legacy cutoff over signed_events")?;
        return render_mint(minted, out);
    }
    // #10830 (SRE-P1-1) — open read-only via `open_existing_read_only` so a
    // typo'd or missing `--db` path fails closed instead of creating an empty
    // SQLite database and exiting 0 OK.
    let conn = crate::db::open_existing_read_only(db_path)
        .with_context(|| format!("open existing db read-only at {}", db_path.display()))?;
    let since = if args.since > 0 {
        Some(args.since)
    } else {
        None
    };
    let report = crate::signed_events::verify_chain(&conn, since, audit_pubkey)
        .context("verify_chain over signed_events")?;
    let audit = crate::signed_events::verify_audit_trail(&conn, None, audit_pubkey)
        .context("verify_audit_trail off-table checks over signed_events")?;
    let truncation_dirty = matches!(
        audit.truncation,
        crate::signed_events::TruncationCheck::Detected { .. }
    );
    let head_hash_dirty = matches!(
        audit.head_hash,
        crate::signed_events::HeadHashCheck::Mismatch { .. }
    );
    let witness_dirty = matches!(
        audit.witness,
        crate::signed_events::WitnessCheck::Detected { .. }
            | crate::signed_events::WitnessCheck::Forged { .. }
            | crate::signed_events::WitnessCheck::Missing
    );
    let role_sep_dirty = matches!(
        audit.role_separation,
        crate::signed_events::RoleSeparationCheck::Forged { .. }
            | crate::signed_events::RoleSeparationCheck::Misconfigured { .. }
            | crate::signed_events::RoleSeparationCheck::Missing
    );
    let rollback_dirty = matches!(
        audit.rollback,
        crate::signed_events::RollbackCheck::Evidence { .. }
            | crate::signed_events::RollbackCheck::Missing
    );
    let off_table_clean =
        !(truncation_dirty || head_hash_dirty || witness_dirty || role_sep_dirty || rollback_dirty);
    let holds = report.chain_holds();
    let clean = holds && report.signature_failures.is_empty() && off_table_clean;
    let fully_verified = clean && report.rows_positively_verified == report.rows_checked;

    match args.format {
        VerifyOutputFormat::Json => {
            let wire = ChainVerifyReportJson {
                rows_checked: report.rows_checked,
                chain_break: report.chain_break,
                signature_failures: report.signature_failures.clone(),
                signature_failure_details: report
                    .signature_failure_details
                    .iter()
                    .map(|d| SignatureFailureDetailJson {
                        sequence: d.sequence,
                        event_type: d.event_type.clone(),
                        agent_id: d.agent_id.clone(),
                        reason: d.reason.reason(),
                        remediation: signature_failure_remediation(d.reason),
                    })
                    .collect(),
                chain_holds: holds,
                rows_positively_verified: report.rows_positively_verified,
                agent_signed_rows_not_verified: report.agent_signed_rows_not_verified,
                agent_signature_defects: report
                    .agent_signature_defects
                    .iter()
                    .map(|&(sequence, f)| AgentSignatureDefectJson {
                        sequence,
                        reason: f.reason(),
                    })
                    .collect(),
                fully_verified,
                truncation: audit.truncation,
                head_hash: audit.head_hash,
                witness: audit.witness,
                role_separation: audit.role_separation,
                rollback: audit.rollback,
                off_table_clean,
            };
            let json = serde_json::to_string_pretty(&wire).context("serialize chain report")?;
            writeln!(out.stdout, "{json}").context(CTX_WRITE_CHAIN_REPORT)?;
        }
        VerifyOutputFormat::Text => {
            // text — one-line summary on stdout.
            if clean {
                writeln!(
                    out.stdout,
                    "verify-signed-events-chain OK: {} row(s) walked, chain holds",
                    report.rows_checked,
                )
                .context(CTX_WRITE_CHAIN_REPORT)?;
            } else if holds && !report.signature_failures.is_empty() {
                writeln!(
                    out.stdout,
                    "verify-signed-events-chain FAIL: {} row(s) failed the signature check \
                     at sequence(s) {:?} ({} row(s) walked)",
                    report.signature_failures.len(),
                    report.signature_failures,
                    report.rows_checked,
                )
                .context(CTX_WRITE_CHAIN_REPORT)?;
            } else if holds {
                writeln!(
                    out.stdout,
                    "verify-signed-events-chain FAIL: off-table integrity check failed \
                     (truncation={:?}, head_hash={:?}, witness={:?}, role_separation={:?}, \
                     rollback={:?}; {} row(s) walked)",
                    audit.truncation,
                    audit.head_hash,
                    audit.witness,
                    audit.role_separation,
                    audit.rollback,
                    report.rows_checked,
                )
                .context(CTX_WRITE_CHAIN_REPORT)?;
            } else {
                let where_ = report
                    .chain_break
                    .map_or_else(|| "<unknown>".to_string(), |s| s.to_string());
                writeln!(
                    out.stdout,
                    "verify-signed-events-chain FAIL: chain break at sequence={where_} \
                     ({} row(s) walked)",
                    report.rows_checked,
                )
                .context(CTX_WRITE_CHAIN_REPORT)?;
            }
            for d in &report.signature_failure_details {
                writeln!(
                    out.stdout,
                    "verify-signed-events-chain DETAIL: sequence={} event_type={} \
                     agent_id={} reason={} hint={}",
                    d.sequence,
                    crate::cli::verify::Printed::field(&d.event_type),
                    crate::cli::verify::Printed::field(&d.agent_id),
                    d.reason.reason(),
                    signature_failure_remediation(d.reason),
                )
                .context(CTX_WRITE_CHAIN_REPORT)?;
            }
            if report.agent_signed_rows_not_verified > 0 {
                writeln!(
                    out.stdout,
                    "{}",
                    agent_rows_note(report.agent_signed_rows_not_verified)
                )
                .context(CTX_WRITE_CHAIN_REPORT)?;
            }
            for &(seq, f) in &report.agent_signature_defects {
                writeln!(
                    out.stdout,
                    "verify-signed-events-chain DEFECT: sequence={seq} {}",
                    f.reason()
                )
                .context(CTX_WRITE_CHAIN_REPORT)?;
            }
        }
    }

    Ok(i32::from(!clean))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signed_events::{SignedEvent, append_signed_event, payload_hash};

    fn fixture_event(payload: &[u8]) -> SignedEvent {
        SignedEvent {
            id: uuid::Uuid::new_v4().to_string(),
            agent_id: "alice".to_string(),
            event_type: crate::signed_events::event_types::MEMORY_LINK_CREATED.to_string(),
            payload_hash: payload_hash(payload),
            signature: None,
            attest_level: "unsigned".to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            ..SignedEvent::default()
        }
    }

    fn temp_db() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::Builder::new()
            .prefix("verify-signed-events-")
            .tempdir()
            .expect("tempdir");
        let path = dir.path().join("test.db");
        drop(crate::db::open(&path).expect("init db"));
        (dir, path)
    }

    #[test]
    fn empty_db_reports_zero_rows_chain_holds() {
        let (_dir, path) = temp_db();
        let args = VerifySignedEventsChainArgs {
            since: 0,
            format: VerifyOutputFormat::Json,
            ..VerifySignedEventsChainArgs::default()
        };
        let mut buf_out = Vec::<u8>::new();
        let mut buf_err = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut buf_out, &mut buf_err);
        let code = run(&path, &args, None, &mut out).expect("run");
        assert_eq!(code, 0, "empty chain holds vacuously");
        let s = String::from_utf8(buf_out).expect("utf-8");
        assert!(s.contains("\"chain_holds\": true"), "got: {s}");
        assert!(s.contains("\"rows_checked\": 0"), "got: {s}");
    }

    #[test]
    fn populated_db_reports_chain_ok() {
        let (_dir, path) = temp_db();
        {
            let conn = crate::db::open(&path).expect("open");
            for i in 0..3 {
                append_signed_event(&conn, &fixture_event(format!("payload-{i}").as_bytes()))
                    .expect("append");
            }
        }
        let args = VerifySignedEventsChainArgs {
            since: 0,
            format: VerifyOutputFormat::Text,
            ..VerifySignedEventsChainArgs::default()
        };
        let mut buf_out = Vec::<u8>::new();
        let mut buf_err = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut buf_out, &mut buf_err);
        let code = run(&path, &args, None, &mut out).expect("run");
        assert_eq!(code, 0, "3-row clean chain holds; got code={code}");
        let s = String::from_utf8(buf_out).expect("utf-8");
        assert!(s.contains("OK"), "got: {s}");
        assert!(s.contains("3 row(s) walked"), "got: {s}");
    }

    // Note: The tampered-chain → exit-code-1 path is covered by the
    // integration test `tests/signed_events_chain_v34.rs::
    // tamper_in_middle_row_breaks_chain` (calling `verify_chain`
    // directly) and is intentionally NOT duplicated here — exercising
    // `UPDATE signed_events` from a `src/` file (even under `#[cfg(test)]`)
    // would trip the `append_only_invariant_no_mutators_in_src`
    // guard in `signed_events.rs`.

    // ----------------------------------------------------------------
    // C-3 coverage uplift — drive `since > 0` branch (line 80) and the
    // FAIL render path (lines 109-118). We trigger a chain break with
    // a raw INSERT that supplies a wrong sequence — pure INSERTs are
    // not flagged by the append-only invariant guard which scans for
    // UPDATE/DELETE only.
    // ----------------------------------------------------------------

    #[test]
    fn since_filter_excludes_lower_sequences() {
        // Drives the `since > 0` -> `Some(...)` arm at line 80.
        let (_dir, path) = temp_db();
        {
            let conn = crate::db::open(&path).expect("open");
            for i in 0..3 {
                append_signed_event(&conn, &fixture_event(format!("p-{i}").as_bytes()))
                    .expect("append");
            }
        }
        let args = VerifySignedEventsChainArgs {
            since: 1,
            format: VerifyOutputFormat::Json,
            ..VerifySignedEventsChainArgs::default()
        };
        let mut buf_out = Vec::<u8>::new();
        let mut buf_err = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut buf_out, &mut buf_err);
        let code = run(&path, &args, None, &mut out).expect("run");
        assert_eq!(code, 0, "filtered chain still holds");
        let s = String::from_utf8(buf_out).expect("utf-8");
        // We skipped sequence=1, so 2 rows walked.
        assert!(s.contains("\"rows_checked\": 2"), "got: {s}");
    }

    #[test]
    fn broken_chain_text_format_reports_fail_with_sequence() {
        // Drives lines 99-118: the text-format FAIL branch with a real
        // chain break and the `where_` resolution from `chain_break`.
        let (_dir, path) = temp_db();
        {
            let conn = crate::db::open(&path).expect("open");
            // Seed two clean rows.
            append_signed_event(&conn, &fixture_event(b"p-0")).expect("append-1");
            append_signed_event(&conn, &fixture_event(b"p-1")).expect("append-2");
            // Insert a tampered row that lies about its sequence to
            // create a gap. INSERT only — does not trip the append-only
            // mutator scan (UPDATE/DELETE).
            conn.execute(
                "INSERT INTO signed_events \
                 (id, agent_id, event_type, payload_hash, signature, attest_level, \
                  timestamp, prev_hash, sequence) \
                 VALUES (?1, ?2, ?3, ?4, NULL, 'unsigned', ?5, X'00', 99)",
                rusqlite::params![
                    uuid::Uuid::new_v4().to_string(),
                    "alice",
                    "memory_link.created",
                    payload_hash(b"p-99"),
                    chrono::Utc::now().to_rfc3339(),
                ],
            )
            .expect("raw INSERT tampered row");
        }
        let args = VerifySignedEventsChainArgs {
            since: 0,
            format: VerifyOutputFormat::Text,
            ..VerifySignedEventsChainArgs::default()
        };
        let mut buf_out = Vec::<u8>::new();
        let mut buf_err = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut buf_out, &mut buf_err);
        let code = run(&path, &args, None, &mut out).expect("run");
        assert_eq!(code, 1, "chain break must produce exit code 1");
        let s = String::from_utf8(buf_out).expect("utf-8");
        assert!(s.contains("FAIL"), "must say FAIL; got: {s}");
        assert!(
            s.contains("chain break at sequence="),
            "must surface break; got: {s}"
        );
    }

    #[test]
    fn broken_chain_json_format_carries_chain_break() {
        // Drives the JSON-format FAIL summary (the JSON arm
        // independent of holds=true/false).
        let (_dir, path) = temp_db();
        {
            let conn = crate::db::open(&path).expect("open");
            append_signed_event(&conn, &fixture_event(b"p-0")).expect("append-1");
            conn.execute(
                "INSERT INTO signed_events \
                 (id, agent_id, event_type, payload_hash, signature, attest_level, \
                  timestamp, prev_hash, sequence) \
                 VALUES (?1, ?2, ?3, ?4, NULL, 'unsigned', ?5, X'00', 42)",
                rusqlite::params![
                    uuid::Uuid::new_v4().to_string(),
                    "alice",
                    "memory_link.created",
                    payload_hash(b"p-42"),
                    chrono::Utc::now().to_rfc3339(),
                ],
            )
            .expect("raw INSERT");
        }
        let args = VerifySignedEventsChainArgs {
            since: 0,
            format: VerifyOutputFormat::Json,
            ..VerifySignedEventsChainArgs::default()
        };
        let mut buf_out = Vec::<u8>::new();
        let mut buf_err = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut buf_out, &mut buf_err);
        let code = run(&path, &args, None, &mut out).expect("run");
        assert_eq!(code, 1);
        let s = String::from_utf8(buf_out).expect("utf-8");
        assert!(s.contains("\"chain_holds\": false"), "got: {s}");
        // chain_break carries the offending sequence (one of 2 or 42).
        assert!(s.contains("\"chain_break\":"), "got: {s}");
    }

    #[test]
    fn sre_p1_1_refuses_missing_db_invalid_format_and_negative_since() {
        use clap::Parser as _;

        #[derive(clap::Parser)]
        struct Wrapper {
            #[command(flatten)]
            args: VerifySignedEventsChainArgs,
        }

        // 1. Typo'd / missing DB path MUST fail closed without creating a file.
        let dir = tempfile::Builder::new()
            .prefix("vse-missing-")
            .tempdir()
            .expect("tempdir");
        let missing = dir.path().join("does-not-exist.db");
        let mut buf_out = Vec::<u8>::new();
        let mut buf_err = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut buf_out, &mut buf_err);
        let err = run(
            &missing,
            &VerifySignedEventsChainArgs::default(),
            None,
            &mut out,
        )
        .expect_err("missing db must refuse");
        assert!(
            !missing.exists(),
            "missing db must never be created by verify-signed-events-chain"
        );
        let msg = format!("{err:#}");
        assert!(
            msg.contains(crate::storage::MISSING_DATABASE_REFUSAL),
            "expected missing-database refusal, got: {msg}"
        );

        // 2. Unrecognized `--format` is rejected at clap parse time.
        assert!(
            Wrapper::try_parse_from(["verify", "--format", "yaml-unrecognised"]).is_err(),
            "clap ValueEnum must reject invalid --format"
        );
        let parsed_json =
            Wrapper::try_parse_from(["verify", "--format", "json"]).expect("parse json");
        assert_eq!(parsed_json.args.format, VerifyOutputFormat::Json);

        // 3. Negative `--since` is rejected at clap parse time.
        assert!(
            Wrapper::try_parse_from(["verify", "--since=-1"]).is_err(),
            "clap value_parser must reject negative --since"
        );
    }

    #[test]
    fn key_mismatch_emits_structured_json_and_text_details_10802() {
        let (_dir, path) = temp_db();
        let signer_key = ed25519_dalek::SigningKey::from_bytes(&[0x33u8; 32]);
        let wrong_vk = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32]).verifying_key();
        {
            let conn = crate::db::open(&path).expect("open");
            let mut ev = SignedEvent {
                id: uuid::Uuid::new_v4().to_string(),
                agent_id: "bot-a\n\x1b[2K\u{2028}forged-line".to_string(),
                event_type: crate::signed_events::event_types::SUBSTRATE_CRYPTO_ERASE.to_string(),
                payload_hash: payload_hash(b"erase-1"),
                signature: Some(vec![0u8; 64]),
                attest_level: "daemon_signed".to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
                ..SignedEvent::default()
            };
            // Sign with signer_key using the production daemon EventRow domain.
            let body = crate::signed_events::daemon_row_signing_input(&ev);
            let preimage = crate::governance::daemon_signer::preimage(
                crate::governance::daemon_signer::DaemonDomain::EventRow,
                &body,
            );
            use ed25519_dalek::Signer as _;
            ev.signature = Some(signer_key.sign(&preimage).to_bytes().to_vec());
            append_signed_event(&conn, &ev).expect("append");
        }
        // JSON format carries structured signature_failure_details alongside signature_failures.
        let json_args = VerifySignedEventsChainArgs {
            since: 0,
            format: VerifyOutputFormat::Json,
            ..VerifySignedEventsChainArgs::default()
        };
        let mut buf_out = Vec::<u8>::new();
        let mut buf_err = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut buf_out, &mut buf_err);
        let code = run(&path, &json_args, Some(&wrong_vk), &mut out).expect("run json");
        assert_eq!(code, 1);
        let wire: serde_json::Value =
            serde_json::from_slice(&buf_out).expect("parse structured json");
        assert_eq!(wire["signature_failures"], serde_json::json!([1]));
        let detail = &wire["signature_failure_details"][0];
        assert_eq!(detail["sequence"], 1);
        assert_eq!(detail["event_type"], "substrate.crypto_erase");
        assert_eq!(detail["agent_id"], "bot-a\n\x1b[2K\u{2028}forged-line");
        assert_eq!(detail["reason"], "daemon_signature_invalid");
        assert!(
            detail["remediation"]
                .as_str()
                .expect("remediation")
                .contains("--audit-pubkey")
        );

        // Text format prints DETAIL line and neutralizes embedded newlines (CWE-117).
        let text_args = VerifySignedEventsChainArgs {
            since: 0,
            format: VerifyOutputFormat::Text,
            ..VerifySignedEventsChainArgs::default()
        };
        let mut text_out = Vec::<u8>::new();
        let mut text_err = Vec::<u8>::new();
        let mut out = CliOutput::from_std(&mut text_out, &mut text_err);
        let code = run(&path, &text_args, Some(&wrong_vk), &mut out).expect("run text");
        assert_eq!(code, 1);
        let rendered = String::from_utf8(text_out).expect("utf-8");
        assert!(
            rendered.contains("DETAIL: sequence=1 event_type=substrate.crypto_erase"),
            "{rendered}"
        );
        assert!(
            rendered.contains("reason=daemon_signature_invalid"),
            "{rendered}"
        );
        assert!(rendered.contains("--audit-pubkey"), "{rendered}");
        assert!(
            !rendered.contains("\nforged-line")
                && !rendered.contains('\x1b')
                && !rendered.contains('\u{2028}'),
            "control/ANSI/hidden chars must be escaped in text output (len={})",
            rendered.len()
        );
        assert!(
            rendered.contains("\\u{a}")
                && rendered.contains("\\u{1b}")
                && rendered.contains("\\u{2028}"),
            "expected Printed::field escapes in text output: {rendered}"
        );
    }

    #[test]
    fn remediation_hints_name_operator_actions_10802() {
        assert!(
            signature_failure_remediation(SignatureFailure::DaemonSignature)
                .contains("--audit-pubkey")
        );
        assert!(
            signature_failure_remediation(SignatureFailure::DaemonSignature)
                .contains("AI_MEMORY_AUDIT_SIGNING_KEY_FILE")
        );
        assert!(
            signature_failure_remediation(SignatureFailure::LegacyPayloadOnlyAfterCutoff)
                .contains("--mint-legacy-cutoff")
        );
        assert!(
            signature_failure_remediation(SignatureFailure::RecorderVerification)
                .contains("AI_MEMORY_RECORDER_PUBKEY")
        );
        assert!(
            signature_failure_remediation(SignatureFailure::OperatorVerification)
                .contains("AI_MEMORY_OPERATOR_PUBKEY")
        );
        assert!(!signature_failure_remediation(SignatureFailure::AgentSignatureMissing).is_empty());
        assert!(
            !signature_failure_remediation(SignatureFailure::AgentSignatureMalformed).is_empty()
        );
    }
}

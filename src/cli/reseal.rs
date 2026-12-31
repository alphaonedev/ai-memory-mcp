// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` Phase 2 — `ai-memory re-seal` CLI subcommand.
//!
//! Migrates existing at-rest classical encrypted rows (`0x02` / `0x03`) in
//! `memories` and `archived_memories` to post-quantum Envelope v3 (`0x06`:
//! ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM) through [`FileKemKeyStore`].
//! Preserves plaintext byte-for-byte, skips rows already sealed with `0x06` or
//! crypto-erased (`0x04`), and supports `--dry-run`, `--agent-id`, `--key-dir`,
//! `--store-url`, and `--json`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Args;
use serde::Serialize;

use crate::cli::CliOutput;
use crate::encryption::keystore::FileKemKeyStore;
use crate::encryption::{
    ENVELOPE_V3_VERSION, ENVELOPE_VERSION, ERASED_ENVELOPE_VERSION, RECORD_ENVELOPE_VERSION,
    reseal_agent_envelope_to_v3_with_store,
};

const TABLE_ARCHIVED_MEMORIES: &str = "archived_memories";

/// Arguments for `ai-memory re-seal`.
#[derive(Args, Debug, Clone)]
pub struct ReSealArgs {
    /// Target envelope version (`v3` / `0x06` — ML-KEM-1024 + AES-256-GCM).
    #[arg(long = "target-version", default_value = "v3")]
    pub target_version: String,
    /// Optional agent filter (re-seal only rows owned by this agent).
    #[arg(long, value_name = "AGENT")]
    pub agent_id: Option<String>,
    /// Override key directory (defaults to `AI_MEMORY_KEY_DIR` / platform dir).
    #[arg(long = "key-dir", value_name = "DIR")]
    pub key_dir: Option<PathBuf>,
    /// Optional PostgreSQL store URL (`postgres://...`); omit for SQLite `--db`.
    #[arg(long = "store-url", value_name = "URL")]
    pub store_url: Option<String>,
    /// Inspect rows and report counts without modifying any database rows.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Emit structured JSON summary.
    #[arg(long)]
    pub json: bool,
}

/// Summary emitted by `ai-memory re-seal`.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ReSealReport {
    /// Backend operated on (`"sqlite"` or `"postgres"`).
    pub backend: String,
    /// Target envelope version string (`"v3"`).
    pub target_version: String,
    /// Whether `--dry-run` prevented database mutation.
    pub dry_run: bool,
    /// Total encrypted rows inspected across `memories` and `archived_memories`.
    pub scanned: u64,
    /// Rows upgraded from `0x02`/`0x03` to Envelope v3 (`0x06`) (or eligible under `--dry-run`).
    pub resealed: u64,
    /// Rows already sealed with Envelope v3 (`0x06`).
    pub already_v3: u64,
    /// Crypto-erased (`0x04`) rows skipped cleanly.
    pub skipped_erased: u64,
    /// Rows on other envelope schemes (e.g. `0x05` scope envelope) skipped cleanly.
    pub skipped_other: u64,
}

fn validate_target_version(raw: &str) -> Result<()> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "v3" | "3" | "0x06" | "6" | "mlkem1024" => Ok(()),
        other => bail!("unsupported --target-version '{other}': expected 'v3' (0x06)"),
    }
}

fn resolve_key_dir(override_dir: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = override_dir {
        return Ok(dir.to_path_buf());
    }
    crate::identity::keypair::default_key_dir().context("resolve AI_MEMORY_KEY_DIR for re-seal")
}

/// Execute `ai-memory re-seal` against SQLite or PostgreSQL.
///
/// # Errors
/// Fails closed on invalid target version, unreadable key directory, missing
/// X25519 key for a sealed row, or database transaction failure.
pub async fn run(
    db_path: &Path,
    args: &ReSealArgs,
    global_json: bool,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    validate_target_version(&args.target_version)?;
    let key_dir = resolve_key_dir(args.key_dir.as_deref())?;
    let json_out = global_json || args.json;

    let report = if let Some(ref url) = args.store_url {
        #[cfg(feature = "sal-postgres")]
        {
            reseal_postgres(url, &key_dir, args.agent_id.as_deref(), args.dry_run).await?
        }
        #[cfg(not(feature = "sal-postgres"))]
        {
            let _ = url;
            bail!("re-seal --store-url requires a binary built with --features sal-postgres");
        }
    } else {
        reseal_sqlite(db_path, &key_dir, args.agent_id.as_deref(), args.dry_run)?
    };

    if json_out {
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        writeln!(
            out.stdout,
            "re-seal ({}, target={}, dry_run={}): scanned={} resealed={} already_v3={} skipped_erased={} skipped_other={}",
            report.backend,
            report.target_version,
            report.dry_run,
            report.scanned,
            report.resealed,
            report.already_v3,
            report.skipped_erased,
            report.skipped_other
        )?;
    }
    Ok(0)
}

/// Re-seal all eligible `0x02`/`0x03` rows in a SQLite database (`memories` and
/// `archived_memories`) to Envelope v3 (`0x06`) through [`FileKemKeyStore`].
///
/// **H-7 Integrity & TOCTOU contract:**
/// - When `!dry_run`, runs inside a single `BEGIN IMMEDIATE` transaction
///   ([`crate::storage::connection::in_write_txn`]) with fail-closed
///   record-stop gating ([`crate::storage::record_stop::gate_storage_conn`])
///   before any row mutation, eliminating any read-then-write TOCTOU window.
/// - Because `db::open` installs the SQLite `row_attestations` triggers when
///   the session signer is armed (or fail-closed refusal triggers on a
///   previously armed store without a signer), every `UPDATE` re-attests the
///   mutated row atomically in the same transaction.
///
/// # Errors
/// Propagates record-stop refusals, row-attestation refusals, SQLite,
/// keystore, or cryptographic errors (transaction rolls back atomically on any
/// failure).
pub fn reseal_sqlite(
    db_path: &Path,
    key_dir: &Path,
    agent_filter: Option<&str>,
    dry_run: bool,
) -> Result<ReSealReport> {
    let conn = crate::db::open(db_path)?;
    let store = FileKemKeyStore::new(key_dir);
    let mut report = ReSealReport {
        backend: "sqlite".to_string(),
        target_version: "v3".to_string(),
        dry_run,
        ..ReSealReport::default()
    };

    let run_pass = |conn: &rusqlite::Connection, report: &mut ReSealReport| -> Result<()> {
        for table in ["memories", TABLE_ARCHIVED_MEMORIES] {
            let sql = format!(
                "SELECT id, json_extract(metadata, '$.agent_id'), encrypted_envelope \
                 FROM {table} WHERE encrypted_envelope IS NOT NULL ORDER BY id"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<(String, Option<String>, Vec<u8>)> = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            drop(stmt);

            for (id, owner_opt, env_bytes) in rows {
                let owner = owner_opt.unwrap_or_default();
                if let Some(filter) = agent_filter
                    && owner != filter
                {
                    continue;
                }
                report.scanned += 1;
                match env_bytes.first().copied() {
                    Some(ENVELOPE_V3_VERSION) => report.already_v3 += 1,
                    Some(ERASED_ENVELOPE_VERSION) => report.skipped_erased += 1,
                    Some(ENVELOPE_VERSION | RECORD_ENVELOPE_VERSION) => {
                        if owner.is_empty() {
                            bail!("re-seal: encrypted row {table}.{id} has no metadata.agent_id");
                        }
                        let resealed = reseal_agent_envelope_to_v3_with_store(
                            &env_bytes, &owner, &id, key_dir, &store,
                        )
                        .with_context(|| format!("re-seal {table}.{id} (agent={owner})"))?;
                        report.resealed += 1;
                        if !dry_run {
                            let upd =
                                format!("UPDATE {table} SET encrypted_envelope = ?1 WHERE id = ?2");
                            conn.execute(&upd, rusqlite::params![resealed, id])?;
                        }
                    }
                    _ => report.skipped_other += 1,
                }
            }
        }
        Ok(())
    };

    if dry_run {
        run_pass(&conn, &mut report)?;
    } else {
        crate::storage::connection::in_write_txn(&conn, || {
            // H-7: check record-stop fail-closed INSIDE the BEGIN IMMEDIATE
            // transaction before scanning or mutating any row.
            crate::storage::record_stop::gate_storage_conn(&conn)?;
            run_pass(&conn, &mut report)
        })?;
    }

    Ok(report)
}

/// Re-seal all eligible `0x02`/`0x03` rows in a PostgreSQL database (`memories`
/// and `archived_memories`) to Envelope v3 (`0x06`) through [`FileKemKeyStore`].
///
/// Arms `row_attestations` from `AI_MEMORY_MCP_SIGNING_KEY_FILE` when
/// `!dry_run`, checks record-stop fail-closed, locks rows `FOR UPDATE`, and
/// re-attests every updated row inside the same PostgreSQL transaction (`H-7`).
///
/// # Errors
/// Propagates record-stop, row-attestation, PostgreSQL, keystore, or
/// cryptographic errors (transaction rolls back atomically on any failure).
#[cfg(feature = "sal-postgres")]
pub async fn reseal_postgres(
    store_url: &str,
    key_dir: &Path,
    agent_filter: Option<&str>,
    dry_run: bool,
) -> Result<ReSealReport> {
    let pg = crate::store::postgres::PostgresStore::connect(store_url)
        .await
        .context("connect PostgreSQL for re-seal")?;
    if !dry_run {
        pg.arm_row_attestations_from_env(agent_filter)
            .await
            .context("arm PostgreSQL row_attestations for re-seal")?;
    }
    reseal_postgres_with_store(&pg, key_dir, agent_filter, dry_run).await
}

/// Re-seal helper accepting a pre-connected (and optionally pre-armed)
/// [`crate::store::postgres::PostgresStore`].
///
/// # Errors
/// Propagates record-stop, row-attestation, PostgreSQL, keystore, or
/// cryptographic errors.
#[cfg(feature = "sal-postgres")]
pub async fn reseal_postgres_with_store(
    pg: &crate::store::postgres::PostgresStore,
    key_dir: &Path,
    agent_filter: Option<&str>,
    dry_run: bool,
) -> Result<ReSealReport> {
    use crate::store::postgres::reseal_ops::PgReSealAction;

    let store = FileKemKeyStore::new(key_dir);
    let counts = pg
        .reseal_encrypted_envelopes(agent_filter, dry_run, |table, id, owner, env_bytes| {
            match env_bytes.first().copied() {
                Some(ENVELOPE_V3_VERSION) => Ok(PgReSealAction::AlreadyV3),
                Some(ERASED_ENVELOPE_VERSION) => Ok(PgReSealAction::SkippedErased),
                Some(ENVELOPE_VERSION | RECORD_ENVELOPE_VERSION) => {
                    if owner.is_empty() {
                        return Err(format!(
                            "re-seal: encrypted PG row {table}.{id} has no metadata.agent_id"
                        ));
                    }
                    let resealed = reseal_agent_envelope_to_v3_with_store(
                        env_bytes, owner, id, key_dir, &store,
                    )
                    .map_err(|e| format!("re-seal PG {table}.{id} (agent={owner}): {e}"))?;
                    Ok(PgReSealAction::Reseal(resealed))
                }
                _ => Ok(PgReSealAction::SkippedOther),
            }
        })
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    Ok(ReSealReport {
        backend: "postgres".to_string(),
        target_version: "v3".to_string(),
        dry_run,
        scanned: counts.scanned,
        resealed: counts.resealed,
        already_v3: counts.already_v3,
        skipped_erased: counts.skipped_erased,
        skipped_other: counts.skipped_other,
    })
}

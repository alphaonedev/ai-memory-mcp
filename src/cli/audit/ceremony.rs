// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory audit re-anchor` and `restore-attest` ceremonies.

use super::types::{ReAnchorArgs, RestoreAttestArgs};
use crate::cli::CliOutput;
use anyhow::Result;
use std::path::Path;

/// The chain label the sqlite-endpoint re-anchor ceremony anchors.
pub(super) const REANCHOR_CHAIN_LABEL: &str = "sqlite:signed_events";

/// The chain label the PostgreSQL re-anchor ceremony twin (#2217) anchors.
pub(super) const REANCHOR_PG_CHAIN_LABEL: &str = "postgres:signed_events";

#[cfg(feature = "sal-postgres")]
fn run_pg_reanchor_and_reload(
    url: &str,
    target_suite: Option<crate::identity::suite::SuiteId>,
) -> Result<(
    crate::signed_events::ReAnchorOutcome,
    Option<crate::models::Checkpoint>,
)> {
    use anyhow::Context;
    let display = crate::url_display::store_url_display(url);
    let url_owned = url.to_string();
    crate::cli::doctor::run_pg_probe(move || async move {
        let store = crate::store::postgres::PostgresStore::connect(&url_owned)
            .await
            .with_context(|| format!("audit re-anchor: connect postgres store ({display})"))?;
        let outcome = store
            .pg_emit_reanchor_ceremony(target_suite)
            .await
            .with_context(|| format!("audit re-anchor: emit postgres ceremony ({display})"))?;
        let persisted = if let crate::signed_events::ReAnchorOutcome::Anchored(ref cp) = outcome {
            store
                .pg_get_checkpoint_by_id(&cp.id)
                .await
                .with_context(|| format!("audit re-anchor: reload postgres anchor {}", cp.id))?
        } else {
            None
        };
        Ok((outcome, persisted))
    })?
}

#[cfg(not(feature = "sal-postgres"))]
fn run_pg_reanchor_and_reload(
    url: &str,
    _target_suite: Option<crate::identity::suite::SuiteId>,
) -> Result<(
    crate::signed_events::ReAnchorOutcome,
    Option<crate::models::Checkpoint>,
)> {
    anyhow::bail!(
        "--store-url postgres:// requires the binary to be built with \
         --features sal-postgres; this binary was built without it (re-anchoring {})",
        crate::url_display::store_url_display(url)
    )
}

fn err_unrecognised_store_url(url: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "unrecognised --store-url: {} (expected postgres://... or sqlite:///path)",
        crate::url_display::store_url_display(url)
    )
}

/// v1.0.0 #2004 / #2217 / #10521 (spec §5.3) — the crypto-agility re-anchor
/// ceremony for BOTH SQLite and PostgreSQL `signed_events` chains. Reads the
/// current head, countersigns it under the requested suite (`ed25519`,
/// `mldsa87`, or `hybrid-ed25519-mldsa87`) with the audit-witness custody
/// key(s), persists a signed `re_anchor` checkpoint, and reloads + K1-verifies
/// the persisted row.
pub(super) fn run_re_anchor(
    args: &ReAnchorArgs,
    db_path: &Path,
    db_explicit: bool,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    use crate::identity::suite::SuiteId;
    use crate::signed_events::ReAnchorOutcome;
    use crate::store_url::is_postgres_url;
    use crate::url_display::store_url_display;
    use anyhow::Context;

    let target_suite = match args.suite.as_deref() {
        None => None,
        Some(raw) => {
            let parsed = SuiteId::from_name(raw).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown --suite {raw:?}; expected one of: ed25519, mldsa87, hybrid-ed25519-mldsa87"
                )
            })?;
            Some(parsed)
        }
    };
    let effective_suite = target_suite.unwrap_or(SuiteId::Ed25519Sha256);

    let (outcome, persisted, target_display, chain_label): (
        ReAnchorOutcome,
        Option<crate::models::Checkpoint>,
        String,
        &'static str,
    ) = match crate::store_url_writer::resolve(args.store_url.as_deref())? {
        Some(url) if is_postgres_url(&url) => {
            let display = store_url_display(&url);
            if db_explicit {
                anyhow::bail!(
                    "ambiguous target: --db ({}) disagrees with configured Postgres store ({display}) \
                     — refusing to guess which store `re-anchor` should anchor; pass --db alone \
                     or unset AI_MEMORY_STORE_URL / AI_MEMORY_STORE_URL_FILE",
                    db_path.display()
                );
            }
            let (outcome, persisted) = run_pg_reanchor_and_reload(&url, target_suite)?;
            (outcome, persisted, display, REANCHOR_PG_CHAIN_LABEL)
        }
        Some(url) => match parse_sqlite_store_url(&url)? {
            Some(path) => {
                let target_path = Path::new(path);
                if db_explicit && target_path != db_path {
                    anyhow::bail!(
                        "ambiguous target: --db ({}) and configured store ({}) name different \
                         SQLite databases — refusing to guess which store `re-anchor` should \
                         anchor; pass matching paths or unset the store URL",
                        db_path.display(),
                        target_path.display()
                    );
                }
                let conn = crate::db::open(target_path).with_context(|| {
                    format!("audit re-anchor: open db at {}", target_path.display())
                })?;
                let outcome =
                    crate::signed_events::emit_reanchor_ceremony_for_suite(&conn, target_suite)
                        .context("emit re-anchor ceremony")?;
                let persisted = if let ReAnchorOutcome::Anchored(ref cp) = outcome {
                    crate::checkpoints::get(&conn, &cp.id)
                        .with_context(|| format!("re-anchor: reload persisted anchor {}", cp.id))?
                } else {
                    None
                };
                (
                    outcome,
                    persisted,
                    target_path.display().to_string(),
                    REANCHOR_CHAIN_LABEL,
                )
            }
            None => return Err(err_unrecognised_store_url(&url)),
        },
        None => {
            let conn = crate::db::open(db_path)
                .with_context(|| format!("audit re-anchor: open db at {}", db_path.display()))?;
            let outcome =
                crate::signed_events::emit_reanchor_ceremony_for_suite(&conn, target_suite)
                    .context("emit re-anchor ceremony")?;
            let persisted = if let ReAnchorOutcome::Anchored(ref cp) = outcome {
                crate::checkpoints::get(&conn, &cp.id)
                    .with_context(|| format!("re-anchor: reload persisted anchor {}", cp.id))?
            } else {
                None
            };
            (
                outcome,
                persisted,
                db_path.display().to_string(),
                REANCHOR_CHAIN_LABEL,
            )
        }
    };

    match &outcome {
        ReAnchorOutcome::Anchored(_) => {}
        skip @ (ReAnchorOutcome::SkippedNoCustody | ReAnchorOutcome::SkippedEmptyChain) => {
            let reason = skip.reason_tag().unwrap_or_default();
            if args.json {
                let obj = serde_json::json!({
                    "status": "skipped",
                    "reason": reason,
                    "db": target_display,
                    "chain": chain_label,
                    "suite": effective_suite.as_str(),
                });
                writeln!(out.stdout, "{obj}")?;
            }
            let guidance = if matches!(skip, ReAnchorOutcome::SkippedNoCustody) {
                "no audit-witness custody enrolled — enrol a signing key \
                 (AI_MEMORY_WITNESS_KEY_DIR) to run the ceremony"
            } else {
                "the signed_events chain is empty — nothing to anchor"
            };
            writeln!(
                out.stderr,
                "re-anchor SKIPPED ({reason}) on db {target_display} (chain {chain_label}): \
                 {guidance}"
            )?;
            return Ok(0);
        }
        fail @ ReAnchorOutcome::KeyUnloadable(detail) => {
            let reason = fail.reason_tag().unwrap_or_default();
            if args.json {
                let obj = serde_json::json!({
                    "status": "error",
                    "reason": reason,
                    "detail": detail,
                    "db": target_display,
                    "chain": chain_label,
                    "suite": effective_suite.as_str(),
                });
                writeln!(out.stdout, "{obj}")?;
            }
            writeln!(
                out.stderr,
                "re-anchor FAILED ({reason}): a witness key IS enrolled (or required for suite {}) \
                 but could not be loaded ({detail}); repair the custody under \
                 AI_MEMORY_WITNESS_KEY_DIR — nothing was persisted",
                effective_suite.as_str()
            )?;
            return Ok(1);
        }
        fail @ ReAnchorOutcome::RefusedChainDirty(detail) => {
            let reason = fail.reason_tag().unwrap_or_default();
            if args.json {
                let obj = serde_json::json!({
                    "status": "error",
                    "reason": reason,
                    "detail": detail,
                    "db": target_display,
                    "chain": chain_label,
                    "suite": effective_suite.as_str(),
                });
                writeln!(out.stdout, "{obj}")?;
            }
            writeln!(
                out.stderr,
                "re-anchor REFUSED ({reason}): the signed_events chain FAILED verification \
                 BEFORE countersigning ({detail}); run `ai-memory verify-audit-trail` to \
                 triage the tamper evidence — nothing was persisted"
            )?;
            return Ok(1);
        }
        fail @ ReAnchorOutcome::RefusedSuiteDowngrade { current, requested } => {
            let reason = fail.reason_tag().unwrap_or_default();
            if args.json {
                let obj = serde_json::json!({
                    "status": "error",
                    "reason": reason,
                    "current_suite_tag": current,
                    "requested_suite_tag": requested,
                    "db": target_display,
                    "chain": chain_label,
                    "suite": effective_suite.as_str(),
                });
                writeln!(out.stdout, "{obj}")?;
            }
            writeln!(
                out.stderr,
                "re-anchor REFUSED ({reason}): chain already anchored at suite tag {current}; \
                 downgrading to suite tag {requested} is forbidden — nothing was persisted"
            )?;
            return Ok(1);
        }
    }
    let ReAnchorOutcome::Anchored(cp) = outcome else {
        unreachable!("non-Anchored outcomes returned above");
    };
    let cp = *cp;
    let readback = match persisted {
        None => ReadBack::RowMissing,
        Some(row) => match crate::governance::audit::load_enrolled_witness_pubkey()? {
            Some(vk) => {
                let pq_pk = if effective_suite.is_post_quantum() {
                    crate::governance::audit::load_enrolled_witness_mldsa87_pubkey()?
                } else {
                    None
                };
                match crate::governance::audit::verify_reanchor_checkpoint_with_pqc(
                    &row,
                    &vk,
                    effective_suite,
                    pq_pk.as_deref(),
                ) {
                    Ok(_) => ReadBack::Pass,
                    Err(e) => ReadBack::Fail(e),
                }
            }
            None => ReadBack::NoPin,
        },
    };
    let exit = match readback {
        ReadBack::Pass | ReadBack::NoPin => 0,
        ReadBack::Fail(_) | ReadBack::RowMissing => 1,
    };
    if args.json {
        let mut obj = serde_json::json!({
            "status": if exit == 0 { "ok" } else { "verify_failed" },
            crate::cli::JSON_KEY_CHECKPOINT_ID: cp.id,
            "namespace": cp.namespace,
            "db": target_display,
            "chain": chain_label,
            "suite": effective_suite.as_str(),
            "verified": matches!(readback, ReadBack::Pass),
            "readback": readback.machine_tag(),
        });
        if let ReadBack::Fail(e) = &readback {
            obj["error"] = serde_json::Value::String(e.tag().to_string());
        }
        writeln!(out.stdout, "{obj}")?;
    } else {
        let line = match &readback {
            ReadBack::Pass => "PASS".to_string(),
            ReadBack::NoPin => {
                "unverified (no enrolled witness pubkey — set AI_MEMORY_WITNESS_PUBKEY to K1-pin)"
                    .to_string()
            }
            ReadBack::RowMissing => {
                "FAILED (persisted anchor row could not be reloaded from the database)".to_string()
            }
            ReadBack::Fail(e) => format!(
                "FAILED ({}) — the persisted anchor did NOT verify against the enrolled \
                 witness pubkey; check AI_MEMORY_WITNESS_PUBKEY / AI_MEMORY_WITNESS_MLDSA87_PUBKEY \
                 matches the custody signing key",
                e.tag()
            ),
        };
        writeln!(
            out.stdout,
            "re-anchor {}: crypto-agility ceremony anchor {} recorded (namespace {}, suite {}, \
             db {target_display}, chain {chain_label}); read-back verify: {line}",
            if exit == 0 { "OK" } else { "WARN" },
            cp.id,
            cp.namespace,
            effective_suite.as_str(),
        )?;
    }
    Ok(exit)
}

/// Disposition of the `audit re-anchor` self-verify READ-BACK (the persisted
/// row reloaded via `checkpoints::get`, PR #2214 audit F3). Distinguishes a
/// genuine K1 PASS, an absent enrolled pubkey (nothing to pin against — not a
/// failure), a reload miss (`RowMissing` — the insert claimed success but the
/// row cannot be read back; fail-closed, exit 1), and an actual verify
/// FAILURE (fail-closed, exit 1).
///
/// `NoPin` is DEFENSIVE in the current shared-custody layout: an emitted
/// ceremony implies `keypair::load` succeeded, which requires the same
/// `<label>.pub` the pubkey fallback reads, so post-emit the pin always
/// resolves (env or file). The variant is kept fail-safe against a future
/// divergence of the two loaders (e.g. a PQ key in separate custody) — if it
/// ever fires, the operator sees "unverified", never a silent `ok`.
pub(super) enum ReadBack {
    Pass,
    NoPin,
    RowMissing,
    Fail(crate::governance::audit::ReAnchorCheckpointError),
}

impl ReadBack {
    /// Stable machine-readable tag for the JSON `readback` field.
    fn machine_tag(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::NoPin => "no_enrolled_pubkey",
            Self::RowMissing => "row_missing",
            Self::Fail(_) => "fail",
        }
    }
}

/// Bounded timeout for the unmigrated read-only PostgreSQL query in
/// `run_restore_attest` (#10830 DR-P0-1).
#[cfg(feature = "sal-postgres")]
const PG_RESTORE_ATTEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Normalize a `sqlite://` store URL to its filesystem path (`sqlite:///abs` ->
/// `/abs`, `sqlite://./rel` -> `./rel`), refusing an empty path.
fn parse_sqlite_store_url(url: &str) -> Result<Option<&str>> {
    let Some(path) = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("SQLITE://"))
    else {
        return Ok(None);
    };
    let clean = path
        .strip_prefix('/')
        .map_or(path, |p| if p.starts_with('/') { p } else { path });
    if clean.is_empty() {
        anyhow::bail!(
            "store URL sqlite:// names no path — refusing to guess which database \
             `restore-attest` should read"
        );
    }
    Ok(Some(clean))
}

/// Read `(db_head, db_id)` from an existing local SQLite store via
/// [`crate::db::open_existing_read_only`].
///
/// Using `open_existing_read_only` instead of `db::open` breaks the #10830
/// DR-P0-1 chicken-and-egg lockout: `db::open` enforces
/// `AI_MEMORY_REQUIRE_ROLLBACK_CHECK=1`, which refused to open the very
/// rolled-back database the operator was trying to sanction. It also never
/// creates a missing file or runs migrations.
fn read_sqlite_chain_head_and_db_id(db_path: &Path) -> Result<(i64, Option<String>)> {
    use anyhow::Context;
    let conn = crate::db::open_existing_read_only(db_path).with_context(|| {
        format!(
            "audit restore-attest: open db read-only at {}",
            db_path.display()
        )
    })?;
    let db_head: i64 = crate::storage::cli_queries::read_chain_head(&conn)
        .context("audit restore-attest: read signed_events chain head")?;
    // #2370 — this database's genesis-derived identity: scopes BOTH the
    // anchor high-water read below AND the signed sanction record, so the
    // ceremony can neither read a sibling database's anchors nor mint a
    // sanction replayable against one.
    let db_id = crate::signed_events::genesis_db_id(&conn)
        .context("audit restore-attest: read signed_events genesis db_id")?;
    Ok((db_head, db_id))
}

/// Read `(db_head, db_id)` from a PostgreSQL store over an unmigrated,
/// read-only connection using the exact same `CHAIN_HEAD_SQL` and
/// `GENESIS_ROW_SQL` + `db_id_from_genesis_parts` derivation as
/// `PostgresStore::verify_audit_trail` (#10830 DR-P0-1).
#[cfg(feature = "sal-postgres")]
fn read_postgres_chain_head_and_db_id(url: &str) -> Result<(i64, Option<String>)> {
    use anyhow::Context;
    let display = crate::url_display::store_url_display(url);
    let options = crate::store::postgres::dsn::floored_connect_options(url)
        .with_context(|| format!("audit restore-attest: parse postgres store URL ({display})"))?;
    crate::cli::doctor::run_pg_probe(move || async move {
        use sqlx::Connection as _;
        let query_op = async {
            let mut conn = sqlx::PgConnection::connect_with(&options)
                .await
                .with_context(|| {
                    format!("audit restore-attest: connect unmigrated postgres store ({display})")
                })?;
            // Enforce read-only at the PostgreSQL session and transaction level
            // so `restore-attest` can never mutate the target database.
            sqlx::query("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
                .execute(&mut conn)
                .await
                .with_context(|| {
                    format!("audit restore-attest: enforce postgres read-only session ({display})")
                })?;
            sqlx::query("BEGIN TRANSACTION READ ONLY")
                .execute(&mut conn)
                .await
                .with_context(|| {
                    format!("audit restore-attest: begin postgres read-only txn ({display})")
                })?;
            let db_head: i64 = sqlx::query_scalar(crate::signed_events::CHAIN_HEAD_SQL)
                .fetch_one(&mut conn)
                .await
                .with_context(|| {
                    format!(
                        "audit restore-attest: read postgres signed_events chain head ({display})"
                    )
                })?;
            let genesis: Option<(String, String, Vec<u8>)> =
                sqlx::query_as(crate::signed_events::GENESIS_ROW_SQL)
                    .fetch_optional(&mut conn)
                    .await
                    .with_context(|| {
                        format!(
                            "audit restore-attest: read postgres signed_events genesis ({display})"
                        )
                    })?;
            sqlx::query("COMMIT")
                .execute(&mut conn)
                .await
                .with_context(|| {
                    format!("audit restore-attest: close postgres read-only txn ({display})")
                })?;
            let db_id = genesis.map(|(gid, gagent, gpayload)| {
                crate::signed_events::db_id_from_genesis_parts(&gid, &gagent, &gpayload)
            });
            Ok((db_head, db_id))
        };
        tokio::time::timeout(PG_RESTORE_ATTEST_TIMEOUT, query_op)
            .await
            .with_context(|| {
                format!(
                    "audit restore-attest: postgres read timed out after {}s ({display})",
                    PG_RESTORE_ATTEST_TIMEOUT.as_secs()
                )
            })?
    })?
}

/// Fail-closed stub when built without `--features sal-postgres` (#10830 DR-P0-1).
#[cfg(not(feature = "sal-postgres"))]
fn read_postgres_chain_head_and_db_id(url: &str) -> Result<(i64, Option<String>)> {
    anyhow::bail!(
        "--store-url postgres:// requires the binary to be built with \
         --features sal-postgres; this binary was built without it (attesting {})",
        crate::url_display::store_url_display(url)
    )
}

/// Resolve the target store for `restore-attest` (honouring `--store-url`,
/// `AI_MEMORY_STORE_URL`, `AI_MEMORY_STORE_URL_FILE`, and `--db`) and read its
/// `(db_head, db_id, target_display)` without triggering migrations or
/// rollback-check lockout.
///
/// Uses [`crate::store_url_writer::resolve`] so `FILE` vs `ENV` vs `--store-url`
/// conflicts fail closed (`StoreUrlConflict`) and `--store-url` credentials emit
/// `ARGV_CREDENTIAL_WARNING` to stderr. When `db_explicit` is true (`--db` or
/// `AI_MEMORY_DB` was explicitly supplied), any resolved store URL naming
/// PostgreSQL or a different SQLite path is refused fail-closed.
fn read_restore_attest_head_and_db_id(
    db_path: &Path,
    db_explicit: bool,
    store_url_arg: Option<&str>,
) -> Result<(i64, Option<String>, String)> {
    use crate::store_url::is_postgres_url;
    use crate::url_display::store_url_display;

    match crate::store_url_writer::resolve(store_url_arg)? {
        Some(url) if is_postgres_url(&url) => {
            let target_display = store_url_display(&url);
            if db_explicit {
                anyhow::bail!(
                    "ambiguous target: --db ({}) disagrees with configured Postgres store ({target_display}) \
                     — refusing to guess which store `restore-attest` should attest; pass --db alone \
                     or unset AI_MEMORY_STORE_URL / AI_MEMORY_STORE_URL_FILE",
                    db_path.display()
                );
            }
            let (db_head, db_id) = read_postgres_chain_head_and_db_id(&url)?;
            Ok((db_head, db_id, target_display))
        }
        Some(url) => match parse_sqlite_store_url(&url)? {
            Some(path) => {
                let target_path = Path::new(path);
                if db_explicit && target_path != db_path {
                    anyhow::bail!(
                        "ambiguous target: --db ({}) and configured store ({}) name different \
                         SQLite databases — refusing to guess which store `restore-attest` should \
                         attest; pass matching paths or unset the store URL",
                        db_path.display(),
                        target_path.display()
                    );
                }
                let (db_head, db_id) = read_sqlite_chain_head_and_db_id(target_path)?;
                Ok((db_head, db_id, target_path.display().to_string()))
            }
            None => Err(err_unrecognised_store_url(&url)),
        },
        None => {
            let (db_head, db_id) = read_sqlite_chain_head_and_db_id(db_path)?;
            Ok((db_head, db_id, db_path.display().to_string()))
        }
    }
}

/// v1.0.0 #1946 (A1) — the sanctioned-restore ceremony. Reads the
/// off-table witness anchor high-water (`old_head`) + the surviving in-DB
/// head (`new_head`); with `--sign` it signs a `{old_head, new_head, gap,
/// timestamp}` record under the OPERATOR key and appends it to the
/// off-table sanction log so the open-time check clears the rollback
/// evidence for that DR window.
pub(super) fn run_restore_attest(
    args: &RestoreAttestArgs,
    db_path: &Path,
    db_explicit: bool,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    use anyhow::{Context, bail};
    let (db_head, db_id, target_display) =
        read_restore_attest_head_and_db_id(db_path, db_explicit, args.store_url.as_deref())?;
    let Some(old_head) = crate::governance::audit::read_head_anchor_high_water(db_id.as_deref())
    else {
        bail!(
            "no pinnable off-table head anchor to attest against — enrol a witness key \
             (AI_MEMORY_WITNESS_KEY_DIR + AI_MEMORY_WITNESS_PUBKEY) and let the daemon anchor a head first"
        );
    };
    let new_head = db_head;
    let gap = old_head.saturating_sub(new_head);
    if gap <= 0 {
        writeln!(
            out.stderr,
            "restore-attest: in-DB head ({new_head}) on {target_display} is not below the anchor \
             ({old_head}) — there is no rollback to sanction"
        )?;
        return Ok(0);
    }
    if !args.sign {
        if args.json {
            writeln!(
                out.stdout,
                "{}",
                serde_json::json!({
                    "status": "dry_run",
                    "target": target_display,
                    "old_head": old_head,
                    "new_head": new_head,
                    "gap": gap,
                })
            )?;
        } else {
            writeln!(
                out.stdout,
                "restore-attest (dry-run): would sanction restore on {target_display} \
                 old_head={old_head} new_head={new_head} gap={gap} — re-run with --sign to emit"
            )?;
        }
        return Ok(0);
    }
    let key_dir = match &args.key_dir {
        Some(p) => p.clone(),
        None => crate::identity::keypair::default_key_dir().context("resolve operator key dir")?,
    };
    let signing = crate::cli::rules::load_operator_signing_key_from_dir(&key_dir)
        .context("load operator signing key for restore-attest")?;
    let now = chrono::Utc::now().timestamp();
    let line = crate::governance::audit::sign_restore_sanction(
        old_head,
        new_head,
        now,
        &signing,
        db_id.as_deref(),
    )
    .context("sign restore sanction")?;
    crate::governance::audit::append_restore_sanction(&line)
        .context("append restore sanction to off-table log")?;
    if args.json {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "status": "ok",
                "target": target_display,
                "old_head": old_head,
                "new_head": new_head,
                "gap": gap,
                "timestamp": now,
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "restore-attest OK: operator-signed sanction recorded for {target_display} — \
             restore {old_head} -> {new_head} (gap {gap}); the open-time rollback check will \
             treat this DR window as cleared"
        )?;
    }
    Ok(0)
}

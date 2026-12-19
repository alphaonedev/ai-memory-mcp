// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory audit re-anchor` and `restore-attest` ceremonies.

use super::types::{ReAnchorArgs, RestoreAttestArgs};
use crate::cli::CliOutput;
use anyhow::Result;
use std::path::Path;

/// The chain label the sqlite-endpoint re-anchor ceremony anchors — printed
/// on every disposition so an operator on a POSTGRES-backed deployment (whose
/// pg `signed_events` chain has NO re-anchor twin yet — issue #2217, PR #2214
/// audit F2) can never mistake a local-sqlite anchor for a pg-chain ceremony.
pub(super) const REANCHOR_CHAIN_LABEL: &str = "sqlite:signed_events";

/// v1.0.0 #2004 (spec §5.3) — the crypto-agility re-anchor ceremony for the
/// LOCAL sqlite `signed_events` chain (the pg twin is issue #2217). Reads the
/// current head, countersigns it under the enrolled suite with the
/// audit-witness custody key, and persists a signed `re_anchor` checkpoint.
/// The anchor is then RELOADED from the database (`checkpoints::get`, PR
/// #2214 audit F3 — the persisted row, never the in-memory copy) and
/// self-verified via the read-back path (K1-pinned to the enrolled witness
/// pubkey) so the operator sees the true ceremony round-trip.
pub(super) fn run_re_anchor(
    args: &ReAnchorArgs,
    db_path: &Path,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    use crate::signed_events::ReAnchorOutcome;
    use anyhow::Context;
    let conn = crate::db::open(db_path)
        .with_context(|| format!("audit re-anchor: open db at {}", db_path.display()))?;
    let outcome =
        crate::signed_events::emit_reanchor_ceremony(&conn).context("emit re-anchor ceremony")?;
    // Opt-in no-ops (nothing enrolled / nothing to anchor) exit 0; an
    // UNLOADABLE enrolled key is a ceremony FAILURE (exit 1, distinct
    // reason — PR #2214 audit F4). Every disposition is EXPLICIT on
    // stdout in JSON mode — an automation invoking `--json` must never
    // have to distinguish "skipped" from "crashed" by an empty stdout.
    match &outcome {
        ReAnchorOutcome::Anchored(_) => {}
        skip @ (ReAnchorOutcome::SkippedNoCustody | ReAnchorOutcome::SkippedEmptyChain) => {
            let reason = skip.reason_tag().unwrap_or_default();
            if args.json {
                let obj = serde_json::json!({
                    "status": "skipped",
                    "reason": reason,
                    "db": db_path.display().to_string(),
                    "chain": REANCHOR_CHAIN_LABEL,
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
                "re-anchor SKIPPED ({reason}) on db {} (chain {REANCHOR_CHAIN_LABEL}): \
                 {guidance}",
                db_path.display()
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
                    "db": db_path.display().to_string(),
                    "chain": REANCHOR_CHAIN_LABEL,
                });
                writeln!(out.stdout, "{obj}")?;
            }
            writeln!(
                out.stderr,
                "re-anchor FAILED ({reason}): a witness key IS enrolled but could not be \
                 loaded ({detail}); repair the custody under AI_MEMORY_WITNESS_KEY_DIR — \
                 nothing was persisted"
            )?;
            return Ok(1);
        }
        // v1.0.0 #2242 — the pre-countersign verify found the chain DIRTY:
        // the ceremony REFUSES rather than blessing tampered history with a
        // fresh signed anchor. Distinct reason + non-zero exit (the #2214 F4
        // discipline: a refusal is a FAILURE the operator must see, never a
        // skip). Nothing was persisted.
        fail @ ReAnchorOutcome::RefusedChainDirty(detail) => {
            let reason = fail.reason_tag().unwrap_or_default();
            if args.json {
                let obj = serde_json::json!({
                    "status": "error",
                    "reason": reason,
                    "detail": detail,
                    "db": db_path.display().to_string(),
                    "chain": REANCHOR_CHAIN_LABEL,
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
    }
    let ReAnchorOutcome::Anchored(cp) = outcome else {
        unreachable!("non-Anchored outcomes returned above");
    };
    let cp = *cp;
    // PR #2214 audit F3 — the self-verify must READ BACK the persisted row
    // (the same reload a fresh verifier performs), so a future insert /
    // row-decode defect corrupting `resolution` / `signature` /
    // `resolver_pubkey` is caught here, not just the in-memory struct.
    let persisted = crate::checkpoints::get(&conn, &cp.id)
        .with_context(|| format!("re-anchor: reload persisted anchor {}", cp.id))?;
    // THREE-STATE + fail-closed: a verify FAILURE (e.g. enrolment drift where
    // the enrolled pubkey does not match the custody signing key) MUST be
    // distinguishable from "no pubkey enrolled to pin against", and MUST
    // surface a non-zero exit so the operator sees a
    // persisted-but-unverifiable anchor, not a silent "ok".
    let readback = match persisted {
        None => ReadBack::RowMissing,
        Some(row) => match crate::governance::audit::load_enrolled_witness_pubkey()? {
            Some(vk) => match crate::governance::audit::verify_reanchor_checkpoint(&row, &vk) {
                Ok(_) => ReadBack::Pass,
                Err(e) => ReadBack::Fail(e),
            },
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
            "db": db_path.display().to_string(),
            "chain": REANCHOR_CHAIN_LABEL,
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
                 witness pubkey; check AI_MEMORY_WITNESS_PUBKEY matches the custody signing key",
                e.tag()
            ),
        };
        writeln!(
            out.stdout,
            "re-anchor {}: crypto-agility ceremony anchor {} recorded (namespace {}, db {}, \
             chain {REANCHOR_CHAIN_LABEL}); read-back verify: {line}",
            if exit == 0 { "OK" } else { "WARN" },
            cp.id,
            cp.namespace,
            db_path.display()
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

/// v1.0.0 #1946 (A1) — the sanctioned-restore ceremony. Reads the
/// off-table witness anchor high-water (`old_head`) + the surviving in-DB
/// head (`new_head`); with `--sign` it signs a `{old_head, new_head, gap,
/// timestamp}` record under the OPERATOR key and appends it to the
/// off-table sanction log so the open-time check clears the rollback
/// evidence for that DR window.
pub(super) fn run_restore_attest(
    args: &RestoreAttestArgs,
    db_path: &Path,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    use anyhow::{Context, bail};
    let conn = crate::db::open(db_path)
        .with_context(|| format!("audit restore-attest: open db at {}", db_path.display()))?;
    let db_head: i64 = conn
        .query_row(crate::signed_events::CHAIN_HEAD_SQL, [], |row| row.get(0))
        .unwrap_or(0);
    // #2370 — this database's genesis-derived identity: scopes BOTH the
    // anchor high-water read below AND the signed sanction record, so the
    // ceremony can neither read a sibling database's anchors nor mint a
    // sanction replayable against one.
    let db_id = crate::signed_events::genesis_db_id(&conn).ok().flatten();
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
            "restore-attest: in-DB head ({new_head}) is not below the anchor ({old_head}) — \
             there is no rollback to sanction"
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
                    "old_head": old_head,
                    "new_head": new_head,
                    "gap": gap,
                })
            )?;
        } else {
            writeln!(
                out.stdout,
                "restore-attest (dry-run): would sanction restore old_head={old_head} \
                 new_head={new_head} gap={gap} — re-run with --sign to emit"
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
                "old_head": old_head,
                "new_head": new_head,
                "gap": gap,
                "timestamp": now,
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "restore-attest OK: operator-signed sanction recorded — restore {old_head} -> \
             {new_head} (gap {gap}); the open-time rollback check will treat this DR window as cleared"
        )?;
    }
    Ok(0)
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pre-publish snapshot validation and post-publish report helpers for `ai-memory restore`.

use super::manifest;
use super::types::{
    BACKEND_SQLITE, BackupManifest, ManifestFacts, ManifestVerification, PRE_RESTORE_INFIX,
    RESTORE_JSON_REQUIRES_YES, RESTORE_NON_INTERACTIVE_REQUIRES_YES, RestoreArgs, RestorePolicy,
    RotationReport, SnapshotSelection, confirm_restore, poison_orphaned_inode,
    restore_requires_confirmation,
};
use crate::cli::CliOutput;
use crate::db;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Validate manifest backend and schema-version compatibility before staging bytes.
pub(super) fn validate_manifest_metadata(
    manifest: &ManifestFacts,
    snapshot_path: &Path,
) -> Result<()> {
    if let Some(backend) = manifest.backend.as_deref() {
        if backend != BACKEND_SQLITE {
            anyhow::bail!(
                "snapshot {} declares backend `{backend}`, but `restore` writes a local SQLite database. Refusing a cross-backend restore (#2444).",
                snapshot_path.display()
            );
        }
    }
    if let Some(snap_version) = manifest.schema_version {
        let ours = crate::storage::migrations::current_schema_version();
        let target_label = snapshot_path.display().to_string();
        if snap_version < 1 {
            anyhow::bail!(
                "snapshot {} declares invalid schema v{snap_version} (< 1). Refusing to restore an uninitialized or zeroed snapshot (#10830).",
                snapshot_path.display()
            );
        }
        crate::storage::schema_guard::assert_schema_not_poisoned(
            snap_version,
            crate::storage::schema_guard::BACKEND_SQLITE,
            &target_label,
        )?;
        if snap_version > ours {
            anyhow::bail!(
                "snapshot {} is on schema v{snap_version} but this binary understands v{ours}. Refusing — restoring it would open cleanly and then silently drop the newer columns on the next write. Restore with ai-memory >= the version that took the snapshot (#2444).",
                snapshot_path.display()
            );
        }
    }
    Ok(())
}

/// Probe the staged SQLite snapshot read-only for structure, schema version, and row attestations.
pub(super) fn probe_staged_snapshot(
    staged_path: &Path,
    snapshot_path: &Path,
    target_db: &Path,
) -> Result<Option<crate::storage::row_attest::sqlite::SnapshotVerdict>> {
    let probe = db::open_read_only(staged_path).with_context(|| {
        format!(
            "snapshot {} is not a readable SQLite database — refusing to restore it over the live corpus (#2444)",
            snapshot_path.display()
        )
    })?;
    let _: i64 = probe
        .query_row(
            crate::storage::index_coverage::SQL_TOTAL_MEMORIES,
            [],
            |r| r.get(0),
        )
        .with_context(|| {
            format!(
                "snapshot {} has no `memories` table — it is not an ai-memory database. Refusing to restore it over the live corpus (#2444)",
                snapshot_path.display()
            )
        })?;
    let stamp = crate::storage::probe_schema_stamp(&probe).with_context(|| {
        format!(
            "cannot read the schema version of snapshot {} — refusing to restore it over the live corpus (#2445)",
            snapshot_path.display()
        )
    })?;
    let target_label = snapshot_path.display().to_string();
    let observed =
        stamp.operable_version(crate::storage::schema_guard::BACKEND_SQLITE, &target_label)?;
    if observed < 1 {
        anyhow::bail!(
            "snapshot {target_label} has missing or zeroed schema_version ({observed}) — \
             refusing to restore it over the live corpus (#10830)"
        );
    }
    // STD2-P1-2 (#10830) — refuse poisoned and schema-ahead snapshots
    // UNCONDITIONALLY in `restore`, ignoring any `AI_MEMORY_ALLOW_SCHEMA_AHEAD`
    // escape hatch. Restoring an ahead/poisoned snapshot overwrites the live
    // corpus with bytes this binary cannot safely operate.
    crate::storage::schema_guard::assert_schema_not_poisoned(
        observed,
        crate::storage::schema_guard::BACKEND_SQLITE,
        &target_label,
    )?;
    let supported = crate::storage::migrations::current_schema_version();
    if observed > supported {
        return Err(anyhow::Error::new(
            crate::storage::schema_guard::SchemaAheadOfBinary {
                observed,
                supported,
                backend: crate::storage::schema_guard::BACKEND_SQLITE,
                target: target_label.clone(),
                detail: crate::storage::schema_guard::render(
                    observed,
                    supported,
                    crate::storage::schema_guard::BACKEND_SQLITE,
                    &target_label,
                ),
            },
        ));
    }
    if observed >= crate::storage::row_attest::ROW_ATTEST_SCHEMA_VERSION {
        Ok(Some(crate::storage::row_attest::sqlite::check_snapshot(
            &probe, target_db,
        )?))
    } else {
        crate::storage::row_attest::sqlite::check_pre_attestation_snapshot(target_db)?;
        Ok(None)
    }
}

/// Emit the JSON or human-readable restore summary and enforce post-publish error conditions.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_restore_report(
    out: &mut CliOutput<'_>,
    json_out: bool,
    snapshot_path: &Path,
    target_db: &Path,
    rollback: Option<&PathBuf>,
    durable_publish: bool,
    selected_by: SnapshotSelection,
    verification: ManifestVerification,
    reappeared: &[PathBuf],
    policy: RestorePolicy,
) -> Result<()> {
    if json_out {
        writeln!(
            out.stdout,
            "{}",
            serde_json::json!({
                "status": "restored",
                "from": snapshot_path.to_string_lossy(),
                "to": target_db.to_string_lossy(),
                "rollback": rollback.map(|p| p.to_string_lossy()),
                "durable_publish": durable_publish,
                "selected_by": selected_by.as_str(),
                "manifest_verification": verification.as_str(),
                "audit_sink": (verification != ManifestVerification::Signed).then(|| {
                    if crate::governance::audit::is_enabled() {
                        "forensic_jsonl"
                    } else {
                        "disabled"
                    }
                }),
            })
        )?;
    } else {
        writeln!(
            out.stdout,
            "Restored {} → {}",
            snapshot_path.display(),
            target_db.display()
        )?;
        if let Some(path) = rollback {
            writeln!(
                out.stdout,
                "Rollback: cp {} {}",
                path.display(),
                target_db.display()
            )?;
        } else {
            writeln!(
                out.stdout,
                "No rollback copy: {} did not exist before this restore",
                target_db.display()
            )?;
        }
    }
    if !reappeared.is_empty() {
        let names: Vec<String> = reappeared.iter().map(|p| p.display().to_string()).collect();
        anyhow::bail!(
            "restored {} but SQLite sidecars appeared beside it during the publish ({}) — something opened the database while it was being replaced, and they may be that process's live WAL: do NOT delete them while it runs. Stop it first; then {} (#3550)",
            target_db.display(),
            names.join(", "),
            rollback.map_or_else(
                || "re-run the restore".to_string(),
                |p| format!(
                    "either re-run the restore or put the previous database back from {}",
                    p.display()
                ),
            )
        );
    }
    if !durable_publish && policy.asi_hard {
        anyhow::bail!(
            "restored {} but the directory entry could not be made durable; the asi-hard posture reports this as a failure — a power loss may bring the previous database back (#3550)",
            target_db.display()
        );
    }
    Ok(())
}

/// Read and verify the restore manifest, returning an optional audit detail when unsigned-allowed.
pub(super) fn read_and_verify_manifest(
    manifest_path: &Path,
    snapshot_path: &Path,
    anchor: Option<&ed25519_dalek::VerifyingKey>,
    allow_unsigned_manifest: bool,
) -> Result<(ManifestFacts, ManifestVerification, Option<&'static str>)> {
    if !manifest_path.exists() {
        anyhow::bail!(
            "manifest {} not found — refusing an unverified restore. A manifest-less \
             file (.bak / .pre-restore / .pre-repair) restores only with --skip-verify, \
             which the asi-hard posture refuses (#3199)",
            manifest_path.display()
        );
    }
    let manifest_text =
        ai_memory_security::models::fs_durability::read_regular_nofollow_string_capped(
            manifest_path,
            ai_memory_security::models::fs_durability::BACKUP_METADATA_MAX_BYTES,
        )?;
    let verdict = manifest::verify(&manifest_text, anchor)
        .with_context(|| format!("manifest {}", manifest_path.display()))?;
    match verdict {
        manifest::ManifestVerdict::Signed(payload) => {
            let file_name = snapshot_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if payload.snapshot != file_name {
                anyhow::bail!(
                    "the signed manifest {} is for snapshot `{}`, not `{file_name}` — a \
                     signed backup cannot be renamed into another one. Refusing (#3199)",
                    manifest_path.display(),
                    payload.snapshot
                );
            }
            Ok((
                ManifestFacts {
                    sha256: payload.sha256,
                    backend: Some(payload.backend),
                    schema_version: Some(payload.schema_version),
                },
                ManifestVerification::Signed,
                None,
            ))
        }
        manifest::ManifestVerdict::Unverified {
            manifest: plain,
            reason,
        } => {
            let detail = match reason {
                manifest::UnverifiedReason::NoSignature => {
                    "the manifest carries no operator signature"
                }
                manifest::UnverifiedReason::NoAnchor => {
                    "no operator public key resolves on this host to verify the \
                     manifest's signature (AI_MEMORY_OPERATOR_PUBKEY or the key directory)"
                }
            };
            if !allow_unsigned_manifest {
                anyhow::bail!(
                    "manifest {} is not verified: {detail}. Refusing to restore it. Pass \
                     --allow-unsigned-manifest to accept it under the standard posture \
                     (#3199)",
                    manifest_path.display()
                );
            }
            Ok((
                ManifestFacts {
                    sha256: plain.sha256,
                    backend: plain.backend,
                    schema_version: plain.schema_version,
                },
                ManifestVerification::UnsignedAllowed,
                Some(detail),
            ))
        }
    }
}

/// Poison the replaced inode after a durable pre-publish sync, or emit the operator warning.
#[cfg(unix)]
pub(super) fn poison_or_warn_replaced(
    out: &mut CliOutput<'_>,
    file: &std::fs::File,
    target_db: &Path,
    pre_sync_ok: bool,
) -> Result<()> {
    if pre_sync_ok {
        let regular = file.metadata().is_ok_and(|m| m.is_file());
        match regular.then(|| poison_orphaned_inode(file)) {
            Some(Ok(true)) => {}
            Some(Ok(false)) | None => writeln!(
                out.stderr,
                "warning: the database {} replaced is still linked elsewhere (a hard \
                 link) or is not a regular file, so it was left intact; anything using \
                 that other path is still using the OLD database (#3550)",
                target_db.display()
            )?,
            Some(Err(e)) => writeln!(
                out.stderr,
                "warning: could not invalidate the replaced database file ({e}); a \
                 process that opened {} during the restore could still write to it — \
                 stop and restart any daemon/MCP server on this database, and do not \
                 delete a sidecar that appears beside it while it runs (#3550)",
                target_db.display()
            )?,
        }
    } else {
        writeln!(
            out.stderr,
            "warning: neither directory fsync of the publish succeeded, so the replaced \
             database file was left intact (it may be the only copy of the previous \
             database a power cut would bring back); a process that opened {} during \
             the restore could still write to it — stop and restart any daemon/MCP \
             server on this database before relying on the restore (#3550)",
            target_db.display()
        )?;
    }
    Ok(())
}

/// Emit the JSON or human-readable backup summary and enforce asi-hard durability.
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_backup_report(
    out: &mut CliOutput<'_>,
    json_out: bool,
    source_db: &Path,
    snapshot_path: &Path,
    manifest_path: &Path,
    manifest: &BackupManifest,
    sha: &str,
    bytes: u64,
    memory_count: i64,
    durable: bool,
    rotation: Option<&RotationReport>,
    asi_hard: bool,
) -> Result<()> {
    if memory_count == 0 {
        writeln!(
            out.stderr,
            "WARNING: this snapshot contains 0 memories (source {}). If this \
             deployment's corpus lives in Postgres, `ai-memory backup` did NOT \
             capture it — pass --store-url naming that Postgres store so the \
             command takes a PostgreSQL-native backup (sal-postgres builds, \
             #10021) or refuses instead of guessing. See \
             docs/production-deployment.md (#2444).",
            source_db.display()
        )?;
    }
    if json_out {
        let mut envelope = serde_json::to_value(manifest)?;
        envelope["signed"] = serde_json::Value::Bool(manifest.signature.is_some());
        envelope["durable"] = serde_json::Value::Bool(durable);
        envelope["rotation"] = serde_json::to_value(rotation)?;
        writeln!(out.stdout, "{envelope}")?;
    } else {
        writeln!(out.stdout, "Snapshot: {}", snapshot_path.display())?;
        writeln!(out.stdout, "Manifest: {}", manifest_path.display())?;
        writeln!(out.stdout, "SHA-256 : {sha}")?;
        writeln!(out.stdout, "Bytes : {bytes}")?;
        writeln!(out.stdout, "Memories: {memory_count}")?;
        match manifest.signer.as_deref() {
            Some(signer) => writeln!(out.stdout, "Signed : operator key {signer}")?,
            None => writeln!(
                out.stdout,
                "Signed : NO — restore refuses this backup unless given \
                 --allow-unsigned-manifest"
            )?,
        }
        writeln!(
            out.stdout,
            "Durable : {}",
            if durable {
                "yes"
            } else {
                "NO — see the warning above"
            }
        )?;
    }
    if !durable && asi_hard {
        anyhow::bail!(
            "backup: the new backup is not durable; the asi-hard posture reports this as a \
             failure (older backups were not rotated) (#3605)"
        );
    }
    Ok(())
}

/// Enforce the asi-hard prohibition on unverified restore flags (#3199).
pub(super) fn enforce_asi_hard_restore_policy(
    policy: RestorePolicy,
    args: &RestoreArgs,
) -> Result<()> {
    if policy.asi_hard && (args.skip_verify || args.allow_unsigned_manifest) {
        anyhow::bail!(
            "restore: {} is refused under the asi-hard posture — it restores bytes no \
             operator-signed manifest vouches for. Restore a signed backup, or follow the \
             manual procedure in docs/CLI_REFERENCE.md (restore) for a manifest-less file \
             (#3199)",
            if args.skip_verify {
                "--skip-verify"
            } else {
                "--allow-unsigned-manifest"
            }
        );
    }
    Ok(())
}

/// Check non-interactive / `--json` confirmation requirements before staging bytes (#3131).
pub(super) fn preflight_restore_confirmation(args: &RestoreArgs, json_out: bool) -> Result<bool> {
    let needs_confirmation = restore_requires_confirmation(args);
    if needs_confirmation {
        if json_out {
            anyhow::bail!(RESTORE_JSON_REQUIRES_YES);
        }
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            anyhow::bail!(RESTORE_NON_INTERACTIVE_REQUIRES_YES);
        }
    }
    Ok(needs_confirmation)
}

/// Print the interactive restore confirmation banner and read `[y/N]`.
pub(super) fn prompt_restore_confirmation(
    out: &mut CliOutput<'_>,
    target_db: &Path,
    snapshot_path: &Path,
) -> Result<bool> {
    writeln!(
        out.stdout,
        "About to REPLACE {} with {}.",
        target_db.display(),
        snapshot_path.display()
    )?;
    writeln!(
        out.stdout,
        "The current database is copied to <db>.{PRE_RESTORE_INFIX}-<ts>.db first. \
         The replacement has been staged and passed PRAGMA integrity_check AND the \
         whole-file page accounting that check skips on this schema (#3508/#3510)."
    )?;
    if !confirm_restore(out)? {
        writeln!(out.stdout, "Aborted. The database was not modified.")?;
        return Ok(false);
    }
    Ok(true)
}

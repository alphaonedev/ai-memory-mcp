// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Signing posture, snapshot selection, rotation, integrity reporting, and durability helpers.

use super::manifest;
use super::types::{
    BackupPolicy, PG_NATIVE_BACKUP_BUILD, RestorePolicy, RotationReport, SelectedSnapshot,
    SnapshotSelection, manifest_file_name, publish_dir,
};
use crate::cli::CliOutput;
use crate::storage::snapshot_file;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// v1.0.0 #3510 — say, on the operator's own output, HOW MUCH of the staged
/// restore was actually verified.
///
/// The #3508 control could only WARN through `tracing`, which the CLI has no
/// subscriber for, so a restore whose coverage was carried by the
/// page-accounting fallback looked identical to one SQLite checked in full.
/// Routed through [`CliOutput::human_line`] so the line goes to stderr under
/// `--json` and never breaks the envelope.
pub(super) fn report_integrity_coverage(
    staged: &Path,
    coverage: crate::storage::sqlite_integrity::Coverage,
    out: &mut CliOutput<'_>,
    json_out: bool,
) -> Result<()> {
    use crate::storage::sqlite_integrity::Coverage;
    match coverage {
        // SQLite examined the whole file itself; nothing to qualify.
        Coverage::WholeFileBySqlite => Ok(()),
        Coverage::WholeFileByPageAccounting(census) => {
            out.human_line(
                json_out,
                format_args!(
                    "Verified all {declared} pages of {path} (b-tree {reachable} + \
                     freelist {freelist} + pointer-map {pointer_map} + pending-byte \
                     {pending_byte}): a root-less object in the schema makes SQLite \
                     run PRAGMA integrity_check as a PARTIAL check, so the page \
                     accounting is what covered this file (#3508/#3510).",
                    declared = census.page_count,
                    path = staged.display(),
                    reachable = census.reachable,
                    freelist = census.freelist,
                    pointer_map = census.pointer_map,
                    pending_byte = census.pending_byte,
                ),
            )?;
            Ok(())
        }
    }
}

/// The operator signing key in this host's key directory, or why there is
/// none usable.
pub(super) fn local_signing_key() -> std::result::Result<ed25519_dalek::SigningKey, String> {
    crate::identity::keypair::default_key_dir()
        .and_then(|dir| crate::cli::rules::load_operator_signing_key_from_dir(&dir))
        .map_err(|e| format!("{e:#}"))
}

/// v1.0.0 #3199 — the backup-signing row of `doctor --posture
/// enterprise-federation` (check #22): `(pass, observed state)`.
///
/// PASS when the operator public key `restore` verifies against resolves and
/// any local operator signing key is its private half. A node that only
/// restores never needs the private key, so its absence passes; a key that
/// does not match would sign backups this node's `restore` refuses. #10021:
/// a `sal-postgres` build signs and verifies PostgreSQL-native backups with
/// the same keys, so a postgres node gets the same check there; in any other
/// build `backup` / `restore` cannot capture a postgres store and the row
/// passes as N/A.
#[must_use]
pub fn signing_posture(backend_is_postgres: bool) -> (bool, String) {
    if backend_is_postgres && !PG_NATIVE_BACKUP_BUILD {
        return (
            true,
            "N/A (postgres: `ai-memory backup` is SQLite-only)".to_string(),
        );
    }
    signing_posture_of(
        crate::governance::rules_store::resolve_operator_pubkey().as_ref(),
        local_signing_key().as_ref(),
    )
}

pub(super) fn signing_posture_of(
    anchor: Option<&ed25519_dalek::VerifyingKey>,
    signer: std::result::Result<&ed25519_dalek::SigningKey, &String>,
) -> (bool, String) {
    let Some(anchor) = anchor else {
        return (
            false,
            "no operator public key resolves, so restore cannot verify a signed backup".into(),
        );
    };
    let anchor_fp = manifest::fingerprint(anchor);
    match signer {
        Ok(key) if key.verifying_key() == *anchor => (
            true,
            format!("operator public key {anchor_fp}; the local signing key matches it"),
        ),
        Ok(key) => (
            false,
            format!(
                "operator public key {anchor_fp}; the local signing key {} does NOT match it, \
                 so backups taken here would be refused by restore",
                manifest::fingerprint(&key.verifying_key())
            ),
        ),
        Err(_) => (
            true,
            format!(
                "operator public key {anchor_fp}; no usable local signing key (this node \
                 restores signed backups but cannot take them)"
            ),
        ),
    }
}

/// v1.0.0 #3199 — the key `backup` signs with.
///
/// `None` means the manifest goes out unsigned; that only happens under the
/// standard posture, with a WARN, and `restore` then refuses it unless told
/// `--allow-unsigned-manifest`. Under `asi-hard` every reason this host could
/// not verify its own backup is a REFUSAL, raised before the snapshot is
/// taken: no signing key, no verification key, or a signing key the
/// verification key would reject.
///
/// # Errors
/// Under `asi-hard`, any of the three conditions above.
pub(super) fn backup_signing_key<'p>(
    policy: &'p BackupPolicy,
    out: &mut CliOutput<'_>,
) -> Result<Option<&'p ed25519_dalek::SigningKey>> {
    let problem = match (&policy.signer, policy.anchor.as_ref()) {
        (Err(e), _) => Some(format!("no operator signing key could be loaded ({e})")),
        (Ok(_), None) => Some(
            "no operator public key resolves on this host (AI_MEMORY_OPERATOR_PUBKEY or \
             the key directory), so restore could not verify this backup"
                .to_string(),
        ),
        (Ok(key), Some(anchor)) if key.verifying_key() != *anchor => Some(format!(
            "the operator signing key ({}) is not the public key restore verifies against \
             ({}), so restore would refuse this backup",
            manifest::fingerprint(&key.verifying_key()),
            manifest::fingerprint(anchor)
        )),
        (Ok(_), Some(_)) => None,
    };
    if let Some(problem) = problem {
        if policy.asi_hard {
            anyhow::bail!(
                "backup: {problem}. The asi-hard posture refuses to take a backup it could \
                 not restore; nothing was written. Create the operator key with \
                 `ai-memory rules keygen` (#3199)"
            );
        }
        writeln!(
            out.stderr,
            "WARNING: {problem}. {} (#3199)",
            if policy.signer.is_ok() {
                "The manifest is signed anyway"
            } else {
                "The manifest is UNSIGNED: `restore` refuses it unless given \
                 --allow-unsigned-manifest. Create the operator key with \
                 `ai-memory rules keygen`"
            }
        )?;
    }
    Ok(policy.signer.as_ref().ok())
}

/// v1.0.0 #3605 / #8950 — make a fresh backup pair durable: fsync the staged
/// snapshot through its handle, publish it, publish the manifest the same way
/// (staged owner-only, written, fsynced), then fsync the directory so both
/// entries survive a power cut. Neither publish follows or replaces anything
/// at its name (`snapshot_file::NoFollowStage::publish`).
///
/// Returns the fsync steps that FAILED (empty = durable), including a
/// publish whose directory fsync failed: that file IS in place, so the pair
/// is finished and nothing is removed (#10253, #10262). A pair that cannot
/// be published at all is an error instead, and a snapshot published without
/// its manifest is removed again.
///
/// # Errors
/// Either publish fails, or the manifest cannot be staged, written or synced.
pub(super) fn write_backup_pair_durably(
    snapshot: snapshot_file::NoFollowStage,
    manifest_path: &Path,
    manifest_text: &str,
    sync_dir: fn(&Path) -> std::io::Result<()>,
) -> Result<Vec<String>> {
    let mut failures = Vec::new();
    let snapshot_path = snapshot.dest().to_path_buf();
    if let Err(e) = snapshot.file().sync_all() {
        failures.push(format!("fsync {}: {e}", snapshot_path.display()));
    }
    // #10253: after the publish the snapshot IS in place. A failed directory
    // fsync makes it "written, not confirmed durable": the pair is still
    // finished (the manifest is written) and the failure is reported.
    let (file, durability) = snapshot.publish()?;
    drop(file);
    note_not_durable(&mut failures, durability);
    let published = (|| -> Result<snapshot_file::Durability> {
        let mut stage = snapshot_file::stage_beside(manifest_path, "manifest")?;
        stage.write_all(manifest_text.as_bytes())?;
        stage
            .file()
            .sync_all()
            .with_context(|| format!("fsync the manifest {}", manifest_path.display()))?;
        let (file, durability) = stage.publish()?;
        drop(file);
        Ok(durability)
    })();
    match published {
        // #10262: the manifest is in place, so nothing is taken back; a
        // failed directory fsync after its publish is reported, never undone.
        Ok(durability) => note_not_durable(&mut failures, durability),
        Err(e) => {
            // A snapshot without a manifest is unrestorable, so it is taken
            // back. Removing by name unlinks the entry and never follows it.
            let _ = std::fs::remove_file(&snapshot_path);
            return Err(e);
        }
    }
    let dir = publish_dir(manifest_path);
    if let Err(e) = sync_dir(dir) {
        failures.push(format!("fsync {}: {e}", dir.display()));
    }
    Ok(failures)
}

/// The warning for a restore whose trust-anchor seal write returned `err`
/// (#10087, #10263), worded from the state: a seal written but not
/// confirmed durable IS recorded; any other error left the old seal.
pub(super) fn restore_seal_warning(target_db: &Path, err: &anyhow::Error) -> String {
    if err.downcast_ref::<snapshot_file::NotDurable>().is_some() {
        format!(
            "warning: restored {} and recorded it in the trust anchor, but the record is \
             not confirmed durable ({err:#}); after a crash verify may report it as rolled \
             back until the restore is run again (#10087)",
            target_db.display()
        )
    } else {
        format!(
            "warning: restored {} but could not record it in the trust anchor ({err:#}); \
             verify reports it as rolled back until the restore is run again (#10087)",
            target_db.display()
        )
    }
}

/// Add a not-durable publish to the pair's failed fsync steps (#10253).
pub(super) fn note_not_durable(failures: &mut Vec<String>, durability: snapshot_file::Durability) {
    match durability {
        snapshot_file::Durability::Durable => {}
        snapshot_file::Durability::NotDurable(not_durable) => {
            failures.push(not_durable.to_string());
        }
    }
}

/// v1.0.0 #3604 — keep the `keep` newest backups by their SIGNED creation
/// time and delete the rest with their manifests.
///
/// Before #3604 this ordered by modification time and deleted blindly, so a
/// writer of the directory could plant future-dated files and have every
/// real backup rotated away. Now only backups whose manifest verifies under
/// `anchor` are ordered or counted, and a file that does not verify is NEVER
/// deleted: it is reported and left alone. A removal that fails is reported
/// too, never swallowed.
///
/// # Errors
/// The directory cannot be listed, or the report cannot be written.
pub(super) fn prune_old_snapshots(
    dir: &Path,
    keep: usize,
    anchor: Option<&ed25519_dalek::VerifyingKey>,
    remove_file: fn(&Path) -> std::io::Result<()>,
    out: &mut CliOutput<'_>,
) -> Result<RotationReport> {
    let mut report = RotationReport::default();
    let mut verified: Vec<(chrono::DateTime<chrono::FixedOffset>, String, PathBuf)> = Vec::new();
    for path in snapshot_files_by_name(dir)? {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        let signed_at =
            ai_memory_security::models::fs_durability::read_regular_nofollow_string_capped(
                &dir.join(manifest_file_name(&id)),
                ai_memory_security::models::fs_durability::BACKUP_METADATA_MAX_BYTES,
            )
            .ok()
            .and_then(|text| manifest::verify(&text, anchor).ok())
            .and_then(|verdict| match verdict {
                manifest::ManifestVerdict::Signed(payload) if payload.snapshot == name => {
                    chrono::DateTime::parse_from_rfc3339(&payload.created_at).ok()
                }
                _ => None,
            });
        match signed_at {
            Some(at) => verified.push((at, name, path)),
            None => report.kept_unverified.push(name),
        }
    }
    verified.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
    for (_, name, path) in verified.into_iter().skip(keep) {
        if let Err(e) = remove_file(&path) {
            report.remove_failures.push(format!("{name}: {e}"));
            continue;
        }
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        let manifest = manifest_file_name(&id);
        if let Err(e) = remove_file(&dir.join(&manifest)) {
            report.remove_failures.push(format!("{manifest}: {e}"));
        }
        report.removed.push(name);
    }
    if !report.kept_unverified.is_empty() {
        writeln!(
            out.stderr,
            "WARNING: rotation kept {} backup(s) whose manifest does not verify under the \
             operator key and never deletes such a file: {}. Remove them by hand once you \
             no longer need them (#3604)",
            report.kept_unverified.len(),
            report.kept_unverified.join(", ")
        )?;
    }
    if !report.remove_failures.is_empty() {
        writeln!(
            out.stderr,
            "WARNING: rotation could not remove: {} (#3604)",
            report.remove_failures.join("; ")
        )?;
    }
    Ok(report)
}

/// Filename prefix every `backup` snapshot (and manifest) carries.
pub(super) const SNAPSHOT_FILE_PREFIX: &str = "ai-memory-";

/// Snapshot file extension, compared case-insensitively.
pub(super) const SNAPSHOT_FILE_EXT: &str = "db";

/// Suffix of a manifest file name (`<id>.manifest.json`); see
/// [`manifest_file_name`].
pub(super) const MANIFEST_FILE_SUFFIX: &str = ".manifest.json";

/// v1.0.0 #3550 — the snapshot id `--snapshot` names: the file name, the id
/// (stem) or the manifest file name all reduce to the stem. `None` when
/// `name` is not a single plain path component (a path, `.`, `..`, empty).
pub(super) fn snapshot_id(name: &str) -> Option<&str> {
    let mut components = Path::new(name).components();
    let single_normal = matches!(
        (components.next(), components.next()),
        (Some(std::path::Component::Normal(_)), None)
    );
    if !single_normal || name.contains(['/', '\\']) {
        return None;
    }
    let id = if let Some(id) = name.strip_suffix(MANIFEST_FILE_SUFFIX) {
        id
    } else {
        let path = Path::new(name);
        match path.extension() {
            Some(ext) if ext.eq_ignore_ascii_case(SNAPSHOT_FILE_EXT) => {
                path.file_stem().and_then(|s| s.to_str()).unwrap_or(name)
            }
            _ => name,
        }
    };
    (!id.is_empty() && id != "." && id != "..").then_some(id)
}

/// v1.0.0 #3199 — every `ai-memory-*.db` regular file directly in `dir`,
/// newest NAME first (the names carry the capture timestamp). Symlinks and
/// directories are left out. Ordering here is presentation only: nothing is
/// chosen by it.
pub(super) fn snapshot_files_by_name(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut snaps: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("reading backup directory {}", dir.display()))?
        .filter_map(std::result::Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_file()))
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(SNAPSHOT_FILE_PREFIX))
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case(SNAPSHOT_FILE_EXT))
        })
        .collect();
    snaps.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    Ok(snaps)
}

/// v1.0.0 #3199 — `--latest`: the backup whose SIGNED manifest records the
/// newest creation time, among the manifests that verify under the operator
/// key. A manifest that fails verification is a REFUSAL naming it (choosing
/// among backups while one of them has been tampered with would let the
/// tamperer steer the choice); an unsigned, legacy or missing manifest is
/// skipped and listed.
///
/// # Errors
/// A forged or malformed candidate, a signed name that does not match its
/// file, an unparseable signed `created_at`, or no verified candidate.
pub(super) fn select_latest_signed(
    from: &Path,
    policy: RestorePolicy,
    out: &mut CliOutput<'_>,
) -> Result<SelectedSnapshot> {
    let candidates = snapshot_files_by_name(from)?;
    if candidates.is_empty() {
        anyhow::bail!("no snapshots found in {}", from.display());
    }
    let mut best: Option<(chrono::DateTime<chrono::FixedOffset>, String, PathBuf)> = None;
    let mut skipped: Vec<String> = Vec::new();
    for path in candidates {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        let Ok(text) =
            ai_memory_security::models::fs_durability::read_regular_nofollow_string_capped(
                &from.join(manifest_file_name(&id)),
                ai_memory_security::models::fs_durability::BACKUP_METADATA_MAX_BYTES,
            )
        else {
            skipped.push(format!("{name} (no manifest)"));
            continue;
        };
        let verdict = manifest::verify(&text, policy.anchor.as_ref()).with_context(|| {
            format!(
                "restore --latest: the manifest of {name} fails verification; refusing to \
                 choose among backups while one of them has been altered. Inspect it, or \
                 name the backup you trust with --snapshot (#3199)"
            )
        })?;
        let payload = match verdict {
            manifest::ManifestVerdict::Signed(payload) => payload,
            manifest::ManifestVerdict::Unverified { reason, .. } => {
                skipped.push(format!("{name} ({})", reason.as_str()));
                continue;
            }
        };
        if payload.snapshot != name {
            anyhow::bail!(
                "restore --latest: {name}'s signed manifest names `{}` — a signed backup was \
                 renamed. Refusing to choose (#3199)",
                payload.snapshot
            );
        }
        let at = chrono::DateTime::parse_from_rfc3339(&payload.created_at).with_context(|| {
            format!(
                "restore --latest: {name}'s signed created_at `{}` is not RFC 3339 (#3199)",
                payload.created_at
            )
        })?;
        if best
            .as_ref()
            .is_none_or(|(b_at, b_name, _)| (at, &name) > (*b_at, b_name))
        {
            best = Some((at, name, path));
        }
    }
    if !skipped.is_empty() {
        writeln!(
            out.stderr,
            "note: --latest only considers backups whose signed manifest verifies; \
             skipped: {} (#3199)",
            skipped.join(", ")
        )?;
    }
    let Some((_, _, snapshot)) = best else {
        anyhow::bail!(
            "restore --latest: no backup in {} has a manifest that verifies under the \
             operator public key{}. Name one with --snapshot (a legacy backup also needs \
             --allow-unsigned-manifest) (#3199)",
            from.display(),
            if policy.anchor.is_none() {
                " (none resolves on this host: set AI_MEMORY_OPERATOR_PUBKEY)"
            } else {
                ""
            }
        );
    };
    let id = snapshot
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    Ok(SelectedSnapshot {
        manifest: from.join(manifest_file_name(&id)),
        snapshot,
        selected_by: SnapshotSelection::Latest,
    })
}

/// v1.0.0 #3550 — pick the snapshot and manifest a restore reads.
///
/// * `--from <file>` — that file; `--snapshot` / `--latest` alongside it is
///   refused (they only select inside a directory).
/// * `--from <dir> --snapshot <name>` — `<dir>/<id>.db`, which must be a
///   regular file (not a symlink) directly in `<dir>`.
/// * `--from <dir> --latest` — see [`select_latest_signed`] (#3199).
/// * `--from <dir>` alone — REFUSED with the candidates listed (#3199). The
///   #3550 fallback took the newest snapshot by modification time, which is
///   not an integrity signal: anyone who can write the directory, or a `cp`
///   without `-p`, sets it.
///
/// # Errors
/// See above; also an unreadable directory or an empty one.
pub(super) fn select_snapshot(
    from: &Path,
    snapshot: Option<&str>,
    latest: bool,
    policy: RestorePolicy,
    out: &mut CliOutput<'_>,
) -> Result<SelectedSnapshot> {
    if !from.is_dir() {
        if snapshot.is_some() {
            anyhow::bail!(
                "--snapshot selects a snapshot inside a --from DIRECTORY, but --from {} \
                 is not a directory; pass the directory, or drop --snapshot (#3550)",
                from.display()
            );
        }
        if latest {
            anyhow::bail!(
                "--latest selects a snapshot inside a --from DIRECTORY, but --from {} \
                 is not a directory; pass the directory, or drop --latest (#3199)",
                from.display()
            );
        }
        let stem = from.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let parent = from.parent().unwrap_or_else(|| Path::new("."));
        return Ok(SelectedSnapshot {
            snapshot: from.to_path_buf(),
            manifest: parent.join(manifest_file_name(stem)),
            selected_by: SnapshotSelection::Explicit,
        });
    }
    if let Some(name) = snapshot {
        let id = snapshot_id(name).ok_or_else(|| {
            anyhow::anyhow!(
                "--snapshot {name:?} is not a snapshot name — pass the file name \
                 (ai-memory-<ts>.db), its id (ai-memory-<ts>) or its manifest's file \
                 name, never a path (#3550)"
            )
        })?;
        let path = from.join(format!("{id}.{SNAPSHOT_FILE_EXT}"));
        let meta = std::fs::symlink_metadata(&path).with_context(|| {
            format!(
                "--snapshot {name:?}: no snapshot {} in {} (#3550)",
                path.display(),
                from.display()
            )
        })?;
        if !meta.is_file() {
            anyhow::bail!(
                "--snapshot {name:?}: {} is not a regular file (a symlink or a \
                 directory is refused) (#3550)",
                path.display()
            );
        }
        return Ok(SelectedSnapshot {
            snapshot: path,
            manifest: from.join(manifest_file_name(id)),
            selected_by: SnapshotSelection::Explicit,
        });
    }
    if latest {
        return select_latest_signed(from, policy, out);
    }
    let candidates: Vec<String> = snapshot_files_by_name(from)?
        .iter()
        .filter_map(|p| p.file_stem().and_then(|s| s.to_str()).map(str::to_owned))
        .collect();
    if candidates.is_empty() {
        anyhow::bail!("no snapshots found in {}", from.display());
    }
    anyhow::bail!(
        "restore: --from {} is a directory; name the backup with --snapshot <id>, or pass \
         --latest for the newest backup whose operator-signed manifest verifies. \
         Modification times are never used to choose. Candidates, newest name first: {} \
         (#3199)",
        from.display(),
        candidates.join(", ")
    )
}

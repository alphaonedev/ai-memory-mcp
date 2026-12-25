// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #10021 — the PostgreSQL leg of `backup` / `restore`.
//!
//! When the configured store is Postgres, `backup` writes a native dump
//! (`ai-memory-<ts>.pgdata`) and its operator-signed manifest
//! (`ai-memory-<ts>.pgmanifest.json`), both mode 0600, and `restore` loads one
//! into an EMPTY, freshly migrated Postgres store in one transaction. The
//! format, the verification and the load live on the store layer
//! ([`crate::store::native_backup`], `MemoryStore::native_backup` /
//! `native_restore`); this module resolves the files, the keys and the
//! confirmation, and nothing else.
//!
//! Every PostgreSQL backup is signed and every PostgreSQL restore verifies the
//! signature and every digest against the operator key resolved on this host
//! before the first write. `--skip-verify` and `--allow-unsigned-manifest`
//! are refused on this path under every posture.

use std::path::{Path, PathBuf};

use crate::store::MemoryStoreCore as _;
use anyhow::{Context, Result};

use super::selection::backup_signing_key;
use super::types::{
    BACKUP_TS_FMT, BackupArgs, BackupPolicy, RESTORE_JSON_REQUIRES_YES,
    RESTORE_NON_INTERACTIVE_REQUIRES_YES, RestoreArgs, RestorePolicy, RotationReport,
    confirm_restore, restore_requires_confirmation, unambiguous_store_url,
};
use crate::cli::CliOutput;
use crate::store::native_backup as nb;

/// What a PostgreSQL backup holds besides memories, printed on every backup
/// and restated in docs/CLI_REFERENCE.md (C-8 of vote V1-10021).
pub const PG_BACKUP_CONTENT_NOTICE: &str = "NOTICE: this PostgreSQL backup holds every \
     table of the store verbatim, including API-key hashes, the key history and session \
     transcripts. It holds no private signing key and no plaintext API key. Keep it as \
     private as the database itself (#10021).";

/// `backup` on Postgres with no usable operator signing key.
pub const PG_BACKUP_NEEDS_SIGNING_KEY: &str = "backup: a PostgreSQL backup is always signed, \
     and no operator signing key is usable on this host. Nothing was written. Create the \
     operator key with `ai-memory rules keygen` (#10021)";

/// `restore` on Postgres with no operator public key to verify against.
pub const PG_RESTORE_NEEDS_ANCHOR: &str = "restore: a PostgreSQL restore verifies the \
     backup's signature against the operator public key, and none resolves on this host \
     (AI_MEMORY_OPERATOR_PUBKEY or the key directory). Nothing was written (#10021)";

/// `restore --skip-verify` / `--allow-unsigned-manifest` on Postgres.
pub const PG_RESTORE_REFUSES_UNVERIFIED: &str = "restore: --skip-verify and \
     --allow-unsigned-manifest are refused for a PostgreSQL restore; only a backup whose \
     signature and digests verify is loaded. Nothing was written (#10021)";

/// `restore --latest` with a PostgreSQL target.
pub const PG_RESTORE_NEEDS_SNAPSHOT: &str = "restore: a PostgreSQL restore from a \
     directory needs --snapshot <ai-memory-<ts>> naming one backup; --latest is not \
     supported on this path (#10021)";

/// The configured store URL when it names Postgres, after the same ambiguity
/// refusal the SQLite path applies.
///
/// # Errors
/// An argv/env store-URL disagreement, or an unreadable env channel.
pub(super) fn configured_pg_url(store_url_arg: Option<&str>, verb: &str) -> Result<Option<String>> {
    let url = unambiguous_store_url(store_url_arg, verb)?;
    Ok(url.filter(|u| crate::daemon_runtime::is_postgres_url(u)))
}

/// Build the future with `make` and run it to completion on a private
/// current-thread runtime in a scoped thread: deadlock-free whether or not
/// the caller is inside a runtime (the `cli::recall` bridge, #1182). The
/// future is built on the worker thread, so it need not be `Send`, and the
/// pool it opens lives and dies on that one runtime.
fn block_on<M, F>(make: M) -> Result<F::Output>
where
    M: FnOnce() -> F + Send,
    F: std::future::Future,
    F::Output: Send,
{
    let joined = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map(|rt| rt.block_on(make()))
            })
            .join()
    });
    match joined {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(anyhow::Error::new(e).context("starting the PostgreSQL runtime")),
        Err(_) => anyhow::bail!("the PostgreSQL backup worker panicked (#10021)"),
    }
}

async fn connect_unmigrated(url: &str) -> Result<crate::store::postgres::PostgresStore> {
    crate::store::postgres::PostgresStore::connect_unmigrated(url)
        .await
        .with_context(|| {
            format!(
                "{} {}",
                crate::store::postgres::CTX_CONNECT_POSTGRES_ADAPTER,
                crate::url_display::store_url_display(url)
            )
        })
}

/// The two file names of one PostgreSQL backup id.
fn pair_names(id: &str) -> (String, String) {
    (
        format!("{id}.{}", nb::PG_BACKUP_DATA_SUFFIX),
        format!("{id}.{}", nb::PG_BACKUP_MANIFEST_SUFFIX),
    )
}

/// Record a path this run created (a poisoned lock still records it).
fn note_created(created: &std::sync::Mutex<Vec<PathBuf>>, path: &Path) {
    created
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(path.to_path_buf());
}

/// Stage one artifact file in a private sibling directory (`DR-P1-1`): the
/// destination name remains absent until `sync_and_publish`, and any existing
/// entry or planted symlink is refused up front.
fn stage_private(path: &Path) -> Result<nb::StagedPrivateFile> {
    nb::stage_private_file(path)
        .with_context(|| format!("staging PostgreSQL backup file {}", path.display()))
}

/// Print one `--json` envelope line.
fn emit_json(out: &mut CliOutput<'_>, envelope: &serde_json::Value) -> Result<()> {
    writeln!(out.stdout, "{envelope}")?;
    Ok(())
}

/// Remove files this run created (best effort; the caller is already failing).
fn remove_created(paths: &[&Path]) {
    for p in paths {
        // Deliberate discard: the original error is what the caller reports.
        let _ = std::fs::remove_file(p);
    }
}

/// #10830 (`SRE-P1-5`) — rotate old PostgreSQL native backups under `--keep`,
/// matching the SQLite `#3604` signed-timestamp rotation contract:
/// only backups whose regular `.pgdata` and regular `.pgmanifest.json` verify
/// under `anchor`, match `body.data_len`, and carry a distinct `body.data_sha256`
/// are ordered or removed; symlinks, length mismatches, duplicate-digest replays,
/// and unverified files are reported in `kept_unverified` and never deleted.
pub(super) fn prune_old_pg_backups(
    dir: &Path,
    keep: usize,
    anchor: Option<&ed25519_dalek::VerifyingKey>,
    remove_file: fn(&Path) -> std::io::Result<()>,
    out: &mut CliOutput<'_>,
) -> Result<RotationReport> {
    if keep == 0 {
        return Ok(RotationReport::default());
    }
    let data_suffix = format!(".{}", nb::PG_BACKUP_DATA_SUFFIX);
    let mut data_files: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(dir)
        .with_context(|| format!("listing PostgreSQL backup dir {}", dir.display()))?
    {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(super::selection::SNAPSHOT_FILE_PREFIX) && name.ends_with(&data_suffix)
        {
            data_files.push(path);
        }
    }
    data_files.sort();

    let mut report = RotationReport::default();
    type PgCandidate = (
        chrono::DateTime<chrono::FixedOffset>,
        String,
        PathBuf,
        PathBuf,
    );
    let mut by_sha256: std::collections::BTreeMap<String, Vec<PgCandidate>> =
        std::collections::BTreeMap::new();
    for data_path in data_files {
        let name = data_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let id = name.strip_suffix(&data_suffix).unwrap_or(&name);
        let (_, manifest_name) = pair_names(id);
        let manifest_path = dir.join(&manifest_name);
        // Never follow symlinks or treat non-regular files as rotatable pairs.
        let data_meta = std::fs::symlink_metadata(&data_path)
            .ok()
            .filter(|m| m.file_type().is_file());
        let manifest_is_regular = std::fs::symlink_metadata(&manifest_path)
            .ok()
            .is_some_and(|m| m.file_type().is_file());
        let verified_meta = match (anchor, data_meta, manifest_is_regular) {
            (Some(key), Some(dmeta), true) => nb::read_manifest_capped(&manifest_path)
                .ok()
                .and_then(|bytes| nb::verify_pg_manifest(&bytes, key).ok())
                .and_then(|body| {
                    if dmeta.len() != body.data_len {
                        return None;
                    }
                    let at = chrono::DateTime::parse_from_rfc3339(&body.created_at).ok()?;
                    Some((at, body.data_sha256))
                }),
            _ => None,
        };
        if let Some((at, sha256)) = verified_meta {
            by_sha256
                .entry(sha256)
                .or_default()
                .push((at, name, data_path, manifest_path));
        } else {
            report.kept_unverified.push(name);
        }
    }
    let mut verified: Vec<PgCandidate> = Vec::new();
    for (expected_sha256, mut group) in by_sha256 {
        if group.len() == 1 {
            if let Some(only) = group.pop() {
                verified.push(only);
            }
            continue;
        }
        // Collision on `data_sha256`: stream-hash each candidate so a
        // lexicographically-earlier same-length fake cannot hijack `verified`
        // and misclassify the genuine backup as `kept_unverified`.
        let mut matched: Vec<PgCandidate> = Vec::new();
        for cand in group {
            let digest_ok = nb::open_regular_nofollow(&cand.2)
                .ok()
                .and_then(|f| super::types::sha256_hex(&f).ok())
                .is_some_and(|actual| actual == expected_sha256);
            if digest_ok {
                matched.push(cand);
            } else {
                report.kept_unverified.push(cand.1);
            }
        }
        if matched.len() == 1 {
            if let Some(genuine) = matched.pop() {
                verified.push(genuine);
            }
        } else {
            // Multiple exact copies (manifest + data) share the same digest:
            // preserve all colliding copies in `kept_unverified` so none are
            // deleted and none consume extra `keep` slots.
            for dup in matched {
                report.kept_unverified.push(dup.1);
            }
        }
    }
    report.kept_unverified.sort();
    verified.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
    for (_, name, data_path, manifest_path) in verified.into_iter().skip(keep) {
        if let Err(e) = remove_file(&data_path) {
            report.remove_failures.push(format!("{name}: {e}"));
            continue;
        }
        let manifest_name = manifest_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        if let Err(e) = remove_file(&manifest_path) {
            report.remove_failures.push(format!("{manifest_name}: {e}"));
        }
        report.removed.push(name);
    }
    if !report.kept_unverified.is_empty() {
        writeln!(
            out.stderr,
            "WARNING: rotation kept {} PostgreSQL backup(s) whose manifest does not verify \
             under the operator key and never deletes such a file: {}. Remove them by hand \
             once you no longer need them (#3604 / #10830)",
            report.kept_unverified.len(),
            report.kept_unverified.join(", ")
        )?;
    }
    if !report.remove_failures.is_empty() {
        writeln!(
            out.stderr,
            "WARNING: rotation could not remove: {} (#3604 / #10830)",
            report.remove_failures.join("; ")
        )?;
    }
    Ok(report)
}

/// `backup` against a Postgres store.
///
/// # Errors
/// No usable signing key (nothing written), an unreachable store, or any dump
/// or write failure (the files this run created are removed).
pub(super) fn run_pg_backup(
    url: &str,
    args: &BackupArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
    policy: &BackupPolicy,
) -> Result<()> {
    // Decided before anything is created or connected.
    let Some(key) = backup_signing_key(policy, out)? else {
        anyhow::bail!(PG_BACKUP_NEEDS_SIGNING_KEY);
    };
    let ts = chrono::Utc::now().format(BACKUP_TS_FMT).to_string();
    let (data_name, manifest_name) = pair_names(&format!("ai-memory-{ts}"));
    let data_path = args.to.join(&data_name);
    let manifest_path = args.to.join(&manifest_name);
    // Paths this run published, so a later failure removes exactly those
    // (never a pre-existing entry that create_new refused).
    let created = std::sync::Mutex::new(Vec::<PathBuf>::new());
    let written = block_on(|| async {
        // Connect read-only without running migrations (#4207 / DATA-P0-2): an
        // unreachable store creates nothing on disk, and backup never migrates
        // a live primary.
        let store = connect_unmigrated(url).await?;
        std::fs::create_dir_all(&args.to)
            .with_context(|| format!("creating backup dir {}", args.to.display()))?;
        // #10830 (DR-P1-1) — refuse an occupied destination up front, and keep
        // `NoFollowStage` UNPUBLISHED in its private staging dir for the entire
        // dump so an interrupted/failed dump never exposes a partial `.pgdata`
        // or empty `.pgmanifest.json` at the destination path.
        nb::refuse_occupied_artifact(&manifest_path)
            .with_context(|| format!("checking PostgreSQL manifest {}", manifest_path.display()))?;
        let data_stage = stage_private(&data_path)?;
        let dump_handle = data_stage
            .clone_file()
            .with_context(|| format!("preparing staged dump handle for {}", data_path.display()))?;
        let body = store
            .native_backup(dump_handle)
            .await
            .map_err(anyhow::Error::new)?;
        Ok::<_, anyhow::Error>((body, data_stage))
    })
    .and_then(|r| r)
    .and_then(|(body, data_stage)| {
        // #10830 (DR-P1-1) — fsync + publish `.pgdata` first, then sign, stage,
        // fsync, and publish `.pgmanifest.json` atomically + `sync_dir`.
        let _published_data = data_stage.sync_and_publish().with_context(|| {
            format!("publishing PostgreSQL backup data {}", data_path.display())
        })?;
        note_created(&created, &data_path);
        let signed = nb::sign_pg_manifest(&body, key)?;
        let bytes = signed.to_json_bytes()?;
        let mut manifest_stage = stage_private(&manifest_path)?;
        manifest_stage
            .write_all(&bytes)
            .with_context(|| format!("writing PostgreSQL manifest {}", manifest_path.display()))?;
        let _published_manifest = manifest_stage.sync_and_publish().with_context(|| {
            format!(
                "publishing PostgreSQL backup manifest {}",
                manifest_path.display()
            )
        })?;
        note_created(&created, &manifest_path);
        (policy.sync_dir)(&args.to)?;
        Ok(body)
    });
    let body = match written {
        Ok(b) => b,
        Err(e) => {
            let paths = created
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
            remove_created(&refs);
            return Err(e.context("PostgreSQL backup failed; no partial file was kept (#10021)"));
        }
    };
    // #10830 (SRE-P1-5) — honor `--keep <N>` rotation on PostgreSQL native
    // backups once the new pair is durable, mirroring SQLite `#3604`.
    let rotation = if args.keep > 0 {
        Some(prune_old_pg_backups(
            &args.to,
            args.keep,
            policy.anchor.as_ref(),
            policy.remove_file,
            out,
        )?)
    } else {
        None
    };
    let rows: u64 = body
        .tables
        .iter()
        .map(|t| t.rows)
        .fold(0, u64::saturating_add);
    let signer = super::manifest::fingerprint(&key.verifying_key());
    writeln!(out.stderr, "{PG_BACKUP_CONTENT_NOTICE}")?;
    if json_out {
        let envelope = serde_json::json!({
            "backend": nb::PG_BACKUP_BACKEND,
            "data": data_path.display().to_string(),
            "manifest": manifest_path.display().to_string(),
            "sha256": body.data_sha256,
            "bytes": body.data_len,
            "tables": body.tables.len(),
            "rows": rows,
            "sequences": body.sequences.len(),
            "schema_version": body.schema_version,
            "signed": true,
            "signer": signer,
            "durable": true,
            "rotation": rotation,
            "contains": ["api_key_hashes", "key_history", "transcripts"],
        });
        emit_json(out, &envelope)?;
    } else {
        writeln!(out.stdout, "Data    : {}", data_path.display())?;
        writeln!(out.stdout, "Manifest: {}", manifest_path.display())?;
        writeln!(out.stdout, "SHA-256 : {}", body.data_sha256)?;
        writeln!(out.stdout, "Bytes   : {}", body.data_len)?;
        writeln!(out.stdout, "Tables  : {}", body.tables.len())?;
        writeln!(out.stdout, "Rows    : {rows}")?;
        writeln!(out.stdout, "Signed  : operator key {signer}")?;
        writeln!(out.stdout, "Durable : yes")?;
        if let Some(rot) = rotation.as_ref() {
            writeln!(
                out.stdout,
                "Rotation: removed {} old backup(s) (kept {} unverified, {} failure(s))",
                rot.removed.len(),
                rot.kept_unverified.len(),
                rot.remove_failures.len()
            )?;
        } else {
            writeln!(out.stdout, "Rotation: disabled (--keep 0)")?;
        }
    }
    Ok(())
}

/// The data and manifest paths a PostgreSQL `restore` reads.
fn select_pg_pair(args: &RestoreArgs) -> Result<(PathBuf, PathBuf)> {
    let strip = |name: &str| -> Option<String> {
        [nb::PG_BACKUP_MANIFEST_SUFFIX, nb::PG_BACKUP_DATA_SUFFIX]
            .iter()
            .find_map(|s| name.strip_suffix(&format!(".{s}")))
            .map(str::to_owned)
    };
    let (dir, id) = if args.from.is_dir() {
        if args.latest {
            anyhow::bail!(PG_RESTORE_NEEDS_SNAPSHOT);
        }
        let Some(name) = args.snapshot.as_deref() else {
            anyhow::bail!(PG_RESTORE_NEEDS_SNAPSHOT);
        };
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name == "."
            || name == ".."
        {
            anyhow::bail!("restore: --snapshot must be a plain backup name, not a path (#10021)");
        }
        (
            args.from.clone(),
            strip(name).unwrap_or_else(|| name.to_owned()),
        )
    } else {
        let name = args
            .from
            .file_name()
            .and_then(|n| n.to_str())
            .context("restore: --from names no file")?;
        let Some(id) = strip(name) else {
            anyhow::bail!(
                "restore: {} is not a PostgreSQL backup file (expected *.{} or *.{}) (#10021)",
                args.from.display(),
                nb::PG_BACKUP_DATA_SUFFIX,
                nb::PG_BACKUP_MANIFEST_SUFFIX
            );
        };
        let dir = args
            .from
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        (dir, id)
    };
    let (data_name, manifest_name) = pair_names(&id);
    Ok((dir.join(data_name), dir.join(manifest_name)))
}

/// `restore` against a Postgres store.
///
/// # Errors
/// Every refusal before the load (unverified flags, no anchor, a bad or
/// missing artifact, no confirmation) and every load refusal of
/// `native_restore` (non-empty target, schema mismatch, ...); none writes.
pub(super) fn run_pg_restore(
    url: &str,
    args: &RestoreArgs,
    json_out: bool,
    out: &mut CliOutput<'_>,
    policy: RestorePolicy,
) -> Result<()> {
    if args.skip_verify || args.allow_unsigned_manifest {
        anyhow::bail!(PG_RESTORE_REFUSES_UNVERIFIED);
    }
    let Some(anchor) = policy.anchor else {
        anyhow::bail!(PG_RESTORE_NEEDS_ANCHOR);
    };
    let (data_path, manifest_path) = select_pg_pair(args)?;
    let manifest_bytes = nb::read_manifest_capped(&manifest_path)
        .with_context(|| format!("manifest {}", manifest_path.display()))?;
    let data = nb::open_regular_nofollow(&data_path)
        .with_context(|| format!("opening {}", data_path.display()))?;
    // Signature and every digest, before any connection or write.
    let verified = nb::verify_pg_backup(&manifest_bytes, data, &anchor)
        .with_context(|| format!("backup {}", manifest_path.display()))?;
    if restore_requires_confirmation(args) {
        if json_out {
            anyhow::bail!(RESTORE_JSON_REQUIRES_YES);
        }
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            anyhow::bail!(RESTORE_NON_INTERACTIVE_REQUIRES_YES);
        }
        writeln!(
            out.stdout,
            "About to load {} ({} tables) into the PostgreSQL store {}. The store must be \
             empty (freshly migrated); a non-empty store is refused and left unchanged.",
            data_path.display(),
            verified.body().tables.len(),
            crate::url_display::store_url_display(url)
        )?;
        if !confirm_restore(out)? {
            anyhow::bail!("restore: not confirmed; nothing was written (#10021)");
        }
    }
    // #10830 (DR-P1-3) — connect WITHOUT running migrations so a refused
    // `TargetNotEmpty` or `SchemaMismatch` target is NEVER mutated or migrated
    // before `native_restore` validates it.
    let report = block_on(|| async move {
        let store = connect_unmigrated(url).await?;
        store
            .native_restore(verified)
            .await
            .map_err(anyhow::Error::new)
            .context("PostgreSQL restore refused; the store was not changed (#10021)")
    })??;
    if json_out {
        let envelope = serde_json::json!({
            "backend": nb::PG_BACKUP_BACKEND,
            "restored_from": data_path.display().to_string(),
            "manifest_verification": "signed",
            "tables": report.tables,
            "rows": report.rows,
            "sequences": report.sequences,
            "leases_clamped": report.leases_clamped,
            "age_edges_projected": report.age_edges_projected,
        });
        emit_json(out, &envelope)?;
    } else {
        writeln!(
            out.stdout,
            "Restored {} rows in {} tables and {} sequences from {} (signature and \
             digests verified; {} unexpired leases set to expire now).",
            report.rows,
            report.tables,
            report.sequences,
            data_path.display(),
            report.leases_clamped
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_signed_pg_pair(
        dir: &Path,
        id: &str,
        created_at: &str,
        key: &ed25519_dalek::SigningKey,
    ) {
        use sha2::{Digest as _, Sha256};

        let (data_name, manifest_name) = pair_names(id);
        let payload = format!("pg-dump-bytes-{id}");
        std::fs::write(dir.join(&data_name), payload.as_bytes()).expect("write pgdata");
        let digest = hex::encode(Sha256::digest(payload.as_bytes()));
        let body = nb::NativeDumpBody {
            domain: nb::PG_BACKUP_DOMAIN.to_string(),
            backend: nb::PG_BACKUP_BACKEND.to_string(),
            layout_version: nb::PG_BACKUP_LAYOUT_VERSION,
            schema_version: 1,
            tables: Vec::new(),
            sequences: Vec::new(),
            exclusions: Vec::new(),
            data_len: u64::try_from(payload.len()).expect("len"),
            data_sha256: digest,
            created_at: created_at.to_string(),
            embedding_dim: None,
        };
        let signed = nb::sign_pg_manifest(&body, key).expect("sign pg manifest");
        let bytes = signed.to_json_bytes().expect("serialize manifest");
        std::fs::write(dir.join(&manifest_name), bytes).expect("write manifest");
    }

    #[test]
    fn sre_p1_5_pg_backup_rotation_keeps_newest_and_preserves_unverified() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x5Au8; 32]);
        let anchor = key.verifying_key();

        write_signed_pg_pair(
            dir.path(),
            "ai-memory-2026-01-01T000000Z",
            "2026-01-01T00:00:00Z",
            &key,
        );
        write_signed_pg_pair(
            dir.path(),
            "ai-memory-2026-01-02T000000Z",
            "2026-01-02T00:00:00Z",
            &key,
        );
        write_signed_pg_pair(
            dir.path(),
            "ai-memory-2026-01-03T000000Z",
            "2026-01-03T00:00:00Z",
            &key,
        );
        write_signed_pg_pair(
            dir.path(),
            "ai-memory-2026-01-04T000000Z",
            "2026-01-04T00:00:00Z",
            &key,
        );
        // Unverified backup (no manifest) must NEVER be deleted by rotation.
        let unverified = dir.path().join("ai-memory-2026-01-05T000000Z.pgdata");
        std::fs::write(&unverified, b"unverified").expect("write unverified");

        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let report = prune_old_pg_backups(
            dir.path(),
            2,
            Some(&anchor),
            |p| std::fs::remove_file(p),
            &mut out,
        )
        .expect("prune_old_pg_backups");

        assert_eq!(
            report.removed.len(),
            2,
            "must remove 2 oldest verified backups: {report:?}"
        );
        assert!(
            report
                .removed
                .contains(&"ai-memory-2026-01-01T000000Z.pgdata".to_string())
        );
        assert!(
            report
                .removed
                .contains(&"ai-memory-2026-01-02T000000Z.pgdata".to_string())
        );
        assert_eq!(
            report.kept_unverified,
            vec!["ai-memory-2026-01-05T000000Z.pgdata".to_string()]
        );
        assert!(report.remove_failures.is_empty());

        // Oldest 2 pairs removed, newest 2 pairs kept, unverified kept.
        assert!(
            !dir.path()
                .join("ai-memory-2026-01-01T000000Z.pgdata")
                .exists()
        );
        assert!(
            !dir.path()
                .join("ai-memory-2026-01-01T000000Z.pgmanifest.json")
                .exists()
        );
        assert!(
            !dir.path()
                .join("ai-memory-2026-01-02T000000Z.pgdata")
                .exists()
        );
        assert!(
            !dir.path()
                .join("ai-memory-2026-01-02T000000Z.pgmanifest.json")
                .exists()
        );
        assert!(
            dir.path()
                .join("ai-memory-2026-01-03T000000Z.pgdata")
                .exists()
        );
        assert!(
            dir.path()
                .join("ai-memory-2026-01-04T000000Z.pgdata")
                .exists()
        );
        assert!(unverified.exists());
    }

    #[test]
    fn sre_p1_5_manifest_replay_copies_cannot_evict_genuine_backups() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x5Bu8; 32]);
        let anchor = key.verifying_key();

        let id1 = "ai-memory-2026-01-01T000000Z";
        let id2 = "ai-memory-2026-01-02T000000Z";
        write_signed_pg_pair(dir.path(), id1, "2026-01-01T00:00:00Z", &key);
        write_signed_pg_pair(dir.path(), id2, "2026-01-02T00:00:00Z", &key);

        let src_manifest = dir.path().join(pair_names(id2).1);
        let src_data = dir.path().join(pair_names(id2).0);
        let src_len = std::fs::metadata(&src_data).expect("meta").len();

        // Replay 1: copied signed manifest paired with a 0-byte stub .pgdata.
        let empty_id = "ai-memory-zzzz-empty";
        std::fs::write(dir.path().join(pair_names(empty_id).0), b"").expect("0-byte stub");
        std::fs::copy(&src_manifest, dir.path().join(pair_names(empty_id).1))
            .expect("copy manifest 1");

        // Replay 2: copied signed manifest paired with same-length garbage sorting
        // BEFORE `2026-...` — MUST NOT hijack `verified` from genuine `id2`!
        let early_fake_id = "ai-memory-0000-samelen";
        let same_len_bytes = vec![b'X'; usize::try_from(src_len).expect("len")];
        std::fs::write(
            dir.path().join(pair_names(early_fake_id).0),
            &same_len_bytes,
        )
        .expect("early same-len stub");
        std::fs::copy(&src_manifest, dir.path().join(pair_names(early_fake_id).1))
            .expect("copy manifest 2");

        // Replay 3: same-length garbage sorting AFTER `2026-...`.
        let late_fake_id = "ai-memory-zzzz-samelen";
        std::fs::write(dir.path().join(pair_names(late_fake_id).0), &same_len_bytes)
            .expect("late same-len stub");
        std::fs::copy(&src_manifest, dir.path().join(pair_names(late_fake_id).1))
            .expect("copy manifest 3");

        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        // keep = 2: BOTH genuine backups MUST survive; genuine `id2` must NOT be
        // misclassified as `kept_unverified` even though `0000-samelen` sorted first.
        let report = prune_old_pg_backups(
            dir.path(),
            2,
            Some(&anchor),
            |p| std::fs::remove_file(p),
            &mut out,
        )
        .expect("prune_old_pg_backups");

        assert!(
            report.removed.is_empty(),
            "replayed manifests must NEVER evict distinct genuine backups: {report:?}"
        );
        assert!(
            report.kept_unverified.contains(&pair_names(empty_id).0),
            "0-byte replay must be kept_unverified: {report:?}"
        );
        assert!(
            report
                .kept_unverified
                .contains(&pair_names(early_fake_id).0),
            "early-sorting same-len fake must be kept_unverified: {report:?}"
        );
        assert!(
            report.kept_unverified.contains(&pair_names(late_fake_id).0),
            "late-sorting same-len fake must be kept_unverified: {report:?}"
        );
        assert!(
            !report.kept_unverified.contains(&pair_names(id2).0),
            "genuine id2 must remain verified and NOT be hijacked into kept_unverified: {report:?}"
        );
        assert!(dir.path().join(pair_names(id1).0).exists());
        assert!(dir.path().join(pair_names(id2).0).exists());

        // Replay 4: exact manifest + data copy sorting BEFORE `2026-...`.
        // Both colliding copies must land in `kept_unverified` (neither deleted,
        // neither consumes extra keep slots, no hijack).
        let exact_copy_id = "ai-memory-0000-exactcopy";
        std::fs::copy(&src_data, dir.path().join(pair_names(exact_copy_id).0))
            .expect("copy exact data");
        std::fs::copy(&src_manifest, dir.path().join(pair_names(exact_copy_id).1))
            .expect("copy exact manifest");

        let mut out_buf2 = Vec::new();
        let mut err_buf2 = Vec::new();
        let mut out2 = CliOutput::from_std(&mut out_buf2, &mut err_buf2);
        let report2 = prune_old_pg_backups(
            dir.path(),
            1,
            Some(&anchor),
            |p| std::fs::remove_file(p),
            &mut out2,
        )
        .expect("prune_old_pg_backups exact copy");

        assert!(
            report2.removed.is_empty(),
            "exact copy collision must not evict distinct genuine id1: {report2:?}"
        );
        assert!(
            report2
                .kept_unverified
                .contains(&pair_names(exact_copy_id).0),
            "exact copy must be kept_unverified: {report2:?}"
        );
        assert!(
            report2.kept_unverified.contains(&pair_names(id2).0),
            "colliding duplicate pair must both be preserved in kept_unverified: {report2:?}"
        );
        assert!(dir.path().join(pair_names(id1).0).exists());
        assert!(dir.path().join(pair_names(id2).0).exists());
        assert!(dir.path().join(pair_names(exact_copy_id).0).exists());
    }

    #[cfg(unix)]
    #[test]
    fn sre_p1_5_symlinks_classified_unverified_and_never_followed_or_deleted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let external = tempfile::tempdir().expect("external dir");
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x5Cu8; 32]);
        let anchor = key.verifying_key();

        let id1 = "ai-memory-2026-01-01T000000Z";
        let id2 = "ai-memory-2026-01-02T000000Z";
        write_signed_pg_pair(dir.path(), id1, "2026-01-01T00:00:00Z", &key);
        write_signed_pg_pair(dir.path(), id2, "2026-01-02T00:00:00Z", &key);

        // Prepare a valid external pair and symlink data (pair A) + manifest (pair B).
        let ext_id = "ai-memory-2026-01-03T000000Z";
        write_signed_pg_pair(external.path(), ext_id, "2026-01-03T00:00:00Z", &key);
        let (ext_data_name, ext_mf_name) = pair_names(ext_id);

        let sym_data_id = "ai-memory-2026-01-03T000001Z";
        std::os::unix::fs::symlink(
            external.path().join(&ext_data_name),
            dir.path().join(pair_names(sym_data_id).0),
        )
        .expect("symlink pgdata");
        std::fs::copy(
            external.path().join(&ext_mf_name),
            dir.path().join(pair_names(sym_data_id).1),
        )
        .expect("copy manifest for sym data");

        let sym_mf_id = "ai-memory-2026-01-03T000002Z";
        std::fs::copy(
            external.path().join(&ext_data_name),
            dir.path().join(pair_names(sym_mf_id).0),
        )
        .expect("copy data for sym manifest");
        std::os::unix::fs::symlink(
            external.path().join(&ext_mf_name),
            dir.path().join(pair_names(sym_mf_id).1),
        )
        .expect("symlink pgmanifest");

        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let report = prune_old_pg_backups(
            dir.path(),
            2,
            Some(&anchor),
            |p| std::fs::remove_file(p),
            &mut out,
        )
        .expect("prune_old_pg_backups");

        assert!(
            report.removed.is_empty(),
            "symlinked backups must not consume keep slots or evict genuine backups: {report:?}"
        );
        assert!(
            report.kept_unverified.contains(&pair_names(sym_data_id).0),
            "symlinked .pgdata must be kept_unverified: {report:?}"
        );
        assert!(
            report.kept_unverified.contains(&pair_names(sym_mf_id).0),
            "symlinked .pgmanifest.json must be kept_unverified: {report:?}"
        );
        assert!(
            std::fs::symlink_metadata(dir.path().join(pair_names(sym_data_id).0)).is_ok(),
            "symlinked .pgdata must never be deleted"
        );
        assert!(
            std::fs::symlink_metadata(dir.path().join(pair_names(sym_mf_id).1)).is_ok(),
            "symlinked .pgmanifest.json must never be deleted"
        );
        assert!(external.path().join(&ext_data_name).exists());
        assert!(external.path().join(&ext_mf_name).exists());
    }

    #[test]
    fn sre_p1_5_keep_zero_deletes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x5Du8; 32]);
        let anchor = key.verifying_key();

        let id1 = "ai-memory-2026-01-01T000000Z";
        let id2 = "ai-memory-2026-01-02T000000Z";
        write_signed_pg_pair(dir.path(), id1, "2026-01-01T00:00:00Z", &key);
        write_signed_pg_pair(dir.path(), id2, "2026-01-02T00:00:00Z", &key);

        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut out = CliOutput::from_std(&mut out_buf, &mut err_buf);
        let report = prune_old_pg_backups(
            dir.path(),
            0,
            Some(&anchor),
            |p| std::fs::remove_file(p),
            &mut out,
        )
        .expect("prune_old_pg_backups keep=0");

        assert!(report.removed.is_empty());
        assert!(report.kept_unverified.is_empty());
        assert!(report.remove_failures.is_empty());
        assert!(dir.path().join(pair_names(id1).0).exists());
        assert!(dir.path().join(pair_names(id2).0).exists());
    }
}

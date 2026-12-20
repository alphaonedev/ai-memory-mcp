// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! On-disk layout, directory scanning, slug loading, and marker-reload failure
//! warning suppression helpers for the scope-key file store.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;

use super::error::{ScopeKeyStoreError, corrupt, refuse};
use super::record::{ReaderKek, ScopeKeyRecord, decode_record};

/// Sub-directory of the key directory holding scope-key records.
pub const SCOPE_KEY_SUBDIR: &str = "scope-keys";
/// Lock file serialising record mutations.
pub const SCOPE_KEY_LOCK_FILE: &str = ".scope-keys.lock";
/// Infix between the namespace slug and the epoch in a record file name.
const RECORD_INFIX: &str = ".scope.";
/// Suffix of a record file name.
const RECORD_SUFFIX: &str = ".json";
/// Suffix of a namespace's audit log (after the slug).
const AUDIT_SUFFIX: &str = ".audit.jsonl";

/// Most distinct slugs `marker_warned` remembers (#8315, code F3): a store
/// that keeps missing broken key dirs for ever-new namespaces must not grow
/// the set without bound. Past the cap a new slug is logged at debug only,
/// after one `warn` that the set is full (REVIEW-8323-security-r2 INFO-2).
///
/// decision: 1024 over a larger or unbounded set because a slug is
/// `SLUG_BYTES * 2` = 32 hex characters, so a full set is about 1024 * 100
/// bytes (roughly 100 KiB, computed from `SLUG_BYTES` and the `String` and
/// hash-slot overhead, not measured on a deployment) per store: bounded
/// memory per process, while every namespace past it already costs a record
/// file and a cached ledger far larger than its set entry, so no real
/// deployment is expected to reach the cap before that cost is the problem
/// (REVIEW-8323-security-r2 INFO-3).
pub(super) const MARKER_WARNED_CAP: usize = 1024;

/// How `note_marker_failure` classifies one marker reload failure.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum MarkerFailureLog {
    /// First failure of this slug: warn.
    First,
    /// Already seen: debug.
    Repeat,
    /// Set full and the slug is new: debug, and the saturation is reportable.
    Saturated,
}

/// Record `slug` in `warned`, never growing it past `cap` entries.
pub(super) fn note_marker_failure(
    warned: &mut HashSet<String>,
    slug: &str,
    cap: usize,
) -> MarkerFailureLog {
    if warned.contains(slug) {
        MarkerFailureLog::Repeat
    } else if warned.len() >= cap {
        MarkerFailureLog::Saturated
    } else {
        warned.insert(slug.to_string());
        MarkerFailureLog::First
    }
}

/// #8315: log a marker reload failure without the paths its error chain
/// carries. Warns on the first failure of `slug`, logs at debug on every
/// later one, so a store that keeps missing a broken key dir does not
/// warn on every query. The warned set is per store (the `config.rs`
/// one-shot idiom is a process-global `Once`) because the cache the miss
/// falls through is per store too, and a second store's first miss is
/// new information. The namespace label is a `config`-class value (the
/// `SealedForeign` refusal and the subscription spans already carry it);
/// a poisoned warned-set lock answers "first", so a poisoned lock warns
/// rather than going quiet. The set holds at most [`MARKER_WARNED_CAP`]
/// slugs; past it one `warn` notes the saturation and new slugs log at
/// debug (code F3).
pub(super) fn log_marker_reload_failure(
    marker_warned: &Mutex<HashSet<String>>,
    marker_warned_full_logged: &AtomicBool,
    namespace: &str,
    slug: &str,
    error: &anyhow::Error,
) {
    let kind = error
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .map_or_else(|| "other".to_string(), |io| format!("{:?}", io.kind()));
    let outcome = marker_warned
        .lock()
        .map(|mut warned| note_marker_failure(&mut warned, slug, MARKER_WARNED_CAP))
        .unwrap_or(MarkerFailureLog::First);
    match outcome {
        MarkerFailureLog::First => tracing::warn!(
            namespace,
            kind,
            "scope-key namespace marker reload failed; answering end-to-end"
        ),
        MarkerFailureLog::Repeat => tracing::debug!(
            namespace,
            kind,
            "scope-key namespace marker reload failed again; answering end-to-end"
        ),
        MarkerFailureLog::Saturated => {
            // decision: the one saturation notice is a `warn` over
            // `debug` because from here on new namespaces log at debug,
            // so an operator needs one visible line that the first-failure
            // warnings have stopped (REVIEW-8323-security-r2 INFO-2).
            if !marker_warned_full_logged.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    cap = MARKER_WARNED_CAP,
                    "scope-key marker warned-set is full; later new namespaces log at debug only"
                );
            }
            tracing::debug!(
                namespace,
                kind,
                "scope-key namespace marker reload failed; answering end-to-end"
            );
        }
    }
}

/// The record epochs and the audit-log presence of one slug on disk.
#[derive(Default)]
pub(super) struct SlugFiles {
    pub(super) epochs: Vec<u32>,
    pub(super) audit: bool,
}

#[must_use]
pub(super) fn scope_dir(key_dir: &Path) -> PathBuf {
    key_dir.join(SCOPE_KEY_SUBDIR)
}

#[must_use]
pub(super) fn slug_record_path(key_dir: &Path, slug: &str, epoch: u32) -> PathBuf {
    scope_dir(key_dir).join(format!("{slug}{RECORD_INFIX}{epoch}{RECORD_SUFFIX}"))
}

#[must_use]
pub(super) fn slug_audit_path(key_dir: &Path, slug: &str) -> PathBuf {
    scope_dir(key_dir).join(format!("{slug}{AUDIT_SUFFIX}"))
}

/// Every slug with files on disk (`only` narrows it to one), with its
/// record epochs ascending.
pub(super) fn scan_scope_dir(
    dir: &Path,
    only: Option<&str>,
) -> Result<BTreeMap<String, SlugFiles>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => {
            return Err(refuse(corrupt(dir, format!("unreadable directory: {e}"))));
        }
    };
    let mut slugs: BTreeMap<String, SlugFiles> = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|e| refuse(corrupt(dir, format!("directory entry: {e}"))))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Some(slug) = name.strip_suffix(AUDIT_SUFFIX) {
            if only.is_none_or(|o| o == slug) {
                slugs.entry(slug.to_string()).or_default().audit = true;
            }
            continue;
        }
        let Some((slug, rest)) = name
            .strip_suffix(RECORD_SUFFIX)
            .and_then(|r| r.split_once(RECORD_INFIX))
        else {
            continue;
        };
        if only.is_some_and(|o| o != slug) {
            continue;
        }
        let epoch: u32 = rest
            .parse()
            .map_err(|_| refuse(corrupt(&entry.path(), "epoch in file name is not a number")))?;
        slugs
            .entry(slug.to_string())
            .or_default()
            .epochs
            .push(epoch);
    }
    for files in slugs.values_mut() {
        files.epochs.sort_unstable();
    }
    Ok(slugs)
}

/// Read and structurally validate one slug's records and audit log text using
/// the caller's no-follow `read_private` opener.
pub(super) fn load_slug_files<F>(
    key_dir: &Path,
    slug: &str,
    files: &SlugFiles,
    mut read_private: F,
) -> std::result::Result<(Vec<ScopeKeyRecord>, String), ScopeKeyStoreError>
where
    F: FnMut(&Path) -> std::result::Result<Option<Vec<u8>>, ScopeKeyStoreError>,
{
    let mut records = Vec::with_capacity(files.epochs.len());
    for (index, epoch) in files.epochs.iter().enumerate() {
        let expected = u32::try_from(index + 1).ok();
        let path = slug_record_path(key_dir, slug, *epoch);
        if expected != Some(*epoch) {
            return Err(corrupt(
                &path,
                format!(
                    "epochs are not dense from 1 (found {epoch} at position {})",
                    index + 1
                ),
            ));
        }
        let Some(bytes) = read_private(&path)? else {
            return Err(corrupt(&path, "record vanished while loading"));
        };
        let record = decode_record(&path, slug, *epoch, &bytes)?;
        if records
            .first()
            .is_some_and(|first: &ScopeKeyRecord| first.namespace != record.namespace)
        {
            return Err(corrupt(
                &path,
                "records of one slug name different namespaces",
            ));
        }
        records.push(record);
    }
    let audit_path = slug_audit_path(key_dir, slug);
    let log = match read_private(&audit_path)? {
        Some(bytes) => {
            String::from_utf8(bytes).map_err(|_| corrupt(&audit_path, "audit log is not UTF-8"))?
        }
        None => String::new(),
    };
    if records.is_empty() != log.is_empty() {
        return Err(corrupt(
            &audit_path,
            "records and audit log must exist together",
        ));
    }
    Ok((records, log))
}

pub(super) fn require_readers(namespace: &str, readers: &[ReaderKek]) -> Result<()> {
    if readers.is_empty() {
        Err(refuse(ScopeKeyStoreError::NoRecipients {
            namespace: namespace.to_string(),
        }))
    } else {
        Ok(())
    }
}

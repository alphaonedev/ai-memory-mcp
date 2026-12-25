// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8278 (E1) — scope-key records, the [`ScopeKeyStore`] contract and the
//! file-backed store.
//!
//! One [`ScopeKeyRecord`] per `(namespace, epoch)`. It carries the key id,
//! the half-open validity window (`created_at` inclusive, `superseded_at`
//! exclusive, the `agent_pubkey_history` ledger shape), one recipient stanza
//! per reader node (the scope key sealed to that node's X25519 KEK through
//! the existing `0x02` ECIES path) and one escrow stanza sealed to the
//! deployment recovery public key. Every stanza plaintext is id-bound
//! (`0x05 || key_id || epoch || len16(namespace) || namespace || key`), so a
//! stanza copied from another record or namespace is refused on unwrap. A
//! `key_check` value (an HKDF commitment to the key) lets any holder verify a
//! candidate key without revealing it, so a stanza and the escrow can never
//! silently disagree.
//!
//! The file store keeps `<key_dir>/scope-keys/<slug>.scope.<epoch>.json`,
//! mode `0o600`, written stage-then-rename, and one append-only, hash-chained
//! audit log `<slug>.audit.jsonl` per namespace ([`ledger`]). `slug` is the
//! hex of the first 16 bytes of SHA-256(namespace): path-safe for any
//! namespace text, and the namespace itself is stored in the record and
//! verified on every load.
//!
//! [`ScopeKeyStore`] is a synchronous `Send + Sync` cache contract (ruling
//! R11, vote `6def5ab6`, option B). Lookups are pure memory behind an
//! `RwLock`. The files are the cold store: loaded at construction
//! ([`FileScopeKeyStore::open`]), reloaded by
//! [`ScopeKeyStore::refresh_from_ledger`], and written through by every
//! mutator in the same call, so there is no window where the cache and the
//! files disagree for this process. The cache records each namespace's
//! [`LedgerHead`]; a lookup that must be at least as fresh as a head a peer
//! advertised refuses with [`ScopeKeyStoreError::SealedForeign`] until a
//! refresh catches up. Mutations take an exclusive `flock` on
//! `scope-keys/.scope-keys.lock` (loads take it shared), which serialises
//! threads (each opens its own descriptor) and processes. Lock order is
//! always `flock` first, cache `RwLock` second. The async ledger methods on
//! `MemoryStore` (load, append, refresh) for both backends arrive in E2 with
//! the Codex SAL slice.

mod error;
mod layout;
pub mod ledger;
mod record;

pub(crate) use error::unknown_scope_key;
pub use error::{ScopeKeyStoreError, scope_key_store_error};
pub use layout::{SCOPE_KEY_LOCK_FILE, SCOPE_KEY_SUBDIR};
pub use ledger::{AuditAction, AuditEntry, LedgerHead};
pub use record::{
    EscrowStanza, MintOutcome, ReaderKek, RecipientChange, RecipientStanza,
    SCOPE_KEY_RECORD_FORMAT, ScopeKeyRecord,
};

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::{Mutex, RwLock};

use anyhow::{Context as _, Result};
use x25519_dalek::{PublicKey, StaticSecret};

#[cfg(test)]
use super::ScopeKeyId;
use super::{ScopeKey, ScopeKeyRef};
use crate::encryption::escrow;
#[cfg(test)]
use crate::encryption::{Keypair, fingerprint_public_bytes};
use error::{corrupt, poisoned, refuse, unreadable_detail};
#[cfg(test)]
use layout::{MARKER_WARNED_CAP, MarkerFailureLog, note_marker_failure};
use layout::{SlugFiles, load_slug_files, require_readers, scan_scope_dir};
use ledger::{Change, NamespaceLedger};
use record::{
    add_recipient_stanza, build_mint_record, build_supersede_records, namespace_slug, now_rfc3339,
    remove_recipient_stanza, rewrap_record_escrow,
};
#[cfg(test)]
use record::{build_record, parse_stanza_plaintext, stanza_plaintext};

/// Mode of record and lock files.
const MODE_PRIVATE: u32 = 0o600;

/// The scope-key ledger contract: a synchronous `Send + Sync` cache (ruling
/// R11). Lookups answer from memory; every mutator writes through to the
/// cold store in the same call and appends one audit entry (ruling R3). The
/// file store below implements it; the async ledger methods on `MemoryStore`
/// for both backends arrive in E2 (Codex SAL slice), so the envelope code
/// never depends on where records live.
pub trait ScopeKeyStore: Send + Sync {
    /// First write in an end-to-end namespace: mint, escrow and record the
    /// epoch-1 key sealed to `readers`, or return the existing current record.
    ///
    /// # Errors
    /// [`ScopeKeyStoreError::EscrowUnavailable`] with no recovery key,
    /// [`ScopeKeyStoreError::NoRecipients`], or an I/O / corruption refusal.
    fn mint(&self, namespace: &str, readers: &[ReaderKek]) -> Result<MintOutcome>;

    /// Every generation of `namespace`, ascending, dense from epoch 1.
    ///
    /// # Errors
    /// A corrupt record or audit log (never flattened to empty).
    fn history(&self, namespace: &str) -> Result<Vec<ScopeKeyRecord>>;

    /// The record of one epoch.
    ///
    /// # Errors
    /// A corrupt record or audit log.
    fn load_epoch(&self, namespace: &str, epoch: u32) -> Result<Option<ScopeKeyRecord>>;

    /// The current (highest-epoch) record.
    ///
    /// # Errors
    /// As [`Self::history`].
    fn load_current(&self, namespace: &str) -> Result<Option<ScopeKeyRecord>> {
        Ok(self.history(namespace)?.pop())
    }

    /// The record of the key an envelope names.
    ///
    /// # Errors
    /// [`ScopeKeyStoreError::KeyIdMismatch`] when the epoch is held under
    /// another key id, or a corrupt record.
    fn load_by_key_id(&self, namespace: &str, key: &ScopeKeyRef) -> Result<Option<ScopeKeyRecord>> {
        let Some(record) = self.load_epoch(namespace, key.epoch)? else {
            return Ok(None);
        };
        if record.key_ref()? == *key {
            Ok(Some(record))
        } else {
            Err(refuse(ScopeKeyStoreError::KeyIdMismatch {
                namespace: namespace.to_string(),
                epoch: key.epoch,
            }))
        }
    }

    /// [`Self::load_by_key_id`] that must answer from a ledger at least as
    /// fresh as `required` (the head a peer advertised on sync or
    /// `/keys/scope`). A cache older than that fails closed.
    ///
    /// # Errors
    /// [`ScopeKeyStoreError::SealedForeign`] while the cache head is older
    /// than `required`; otherwise as [`Self::load_by_key_id`].
    fn load_by_key_id_fresh(
        &self,
        namespace: &str,
        key: &ScopeKeyRef,
        required: LedgerHead,
    ) -> Result<Option<ScopeKeyRecord>> {
        let cached = self.ledger_head(namespace)?;
        if cached < required {
            return Err(refuse(ScopeKeyStoreError::SealedForeign {
                namespace: namespace.to_string(),
                cached_head: cached.0,
                required_head: required.0,
            }));
        }
        self.load_by_key_id(namespace, key)
    }

    /// Whether `namespace` is end-to-end: its ledger holds at least one epoch
    /// (ruling R1). A namespace whose ledger cannot be read answers `true`
    /// (fail closed: no plaintext or per-node path opens for it). E2 enforces
    /// that no non-`0x05` representation is sent or accepted for it.
    fn namespace_is_e2e(&self, namespace: &str) -> bool;

    /// The ledger head (audit entry count) this store holds for `namespace`;
    /// zero when it has no ledger.
    ///
    /// # Errors
    /// A corrupt record or audit log.
    fn ledger_head(&self, namespace: &str) -> Result<LedgerHead>;

    /// The audit log of `namespace`, oldest first.
    ///
    /// # Errors
    /// A corrupt record or audit log.
    fn audit_log(&self, namespace: &str) -> Result<Vec<AuditEntry>>;

    /// Reload the whole cache from the cold store.
    ///
    /// # Errors
    /// The scope-key directory cannot be listed or locked.
    fn refresh_from_ledger(&self) -> Result<()>;

    /// Seal `key` (already unwrapped by a current holder, or recovered from
    /// escrow) to `reader` and add the stanza to its record.
    ///
    /// # Errors
    /// The record is unknown, `key` fails the record's key check, or I/O.
    fn add_recipient(&self, key: &ScopeKey, reader: &ReaderKek) -> Result<RecipientChange>;

    /// Remove the stanza of the KEK with `kek_fingerprint`. This stops the
    /// reader pulling this epoch again; it does not take back a key already
    /// pulled, which needs [`Self::supersede`] plus rotation of old rows.
    ///
    /// # Errors
    /// [`ScopeKeyStoreError::LastRecipient`], an unknown record, or I/O.
    fn remove_recipient(
        &self,
        namespace: &str,
        epoch: u32,
        kek_fingerprint: &str,
    ) -> Result<RecipientChange>;

    /// Mint the next epoch sealed to `readers` and close the current record's
    /// window. Old records stay so rows sealed under them still open.
    ///
    /// # Errors
    /// No current record, [`ScopeKeyStoreError::EscrowUnavailable`],
    /// [`ScopeKeyStoreError::RecoveryKeyChanged`],
    /// [`ScopeKeyStoreError::NoRecipients`], or I/O.
    fn supersede(&self, namespace: &str, readers: &[ReaderKek]) -> Result<ScopeKeyRecord>;
}

/// One cache slot: a namespace's verified ledger, or the refusal its cold
/// store produced (kept so every lookup of that namespace fails closed).
type Slot = std::result::Result<NamespaceLedger, ScopeKeyStoreError>;

/// The file-backed [`ScopeKeyStore`] under a key directory.
#[derive(Debug)]
pub struct FileScopeKeyStore {
    key_dir: PathBuf,
    /// Agent id recorded as the actor of this process's mutations.
    actor: String,
    /// Namespace slug to slot.
    cache: RwLock<HashMap<String, Slot>>,
    /// Slugs whose marker reload has already failed once (#8315): the first
    /// failure warns, later ones for the same slug log at debug. Bounded by
    /// `layout::MARKER_WARNED_CAP`.
    marker_warned: Mutex<HashSet<String>>,
    /// Set once the saturation of `marker_warned` has been logged, so the
    /// notice is emitted once per store.
    marker_warned_full_logged: AtomicBool,
}

/// Holds a `flock` until dropped (closing the descriptor releases it).
struct StoreLock {
    _file: std::fs::File,
}

impl FileScopeKeyStore {
    /// Open the store rooted at `key_dir` (the agent key directory) for the
    /// process agent `actor`, loading every namespace's ledger into memory.
    /// A namespace whose files are corrupt is kept as a refusal, so its
    /// lookups fail closed while the others work.
    ///
    /// # Errors
    /// The scope-key directory cannot be listed, locked or is insecure.
    pub fn open(key_dir: PathBuf, actor: &str) -> Result<Self> {
        let store = Self {
            key_dir,
            actor: actor.to_string(),
            cache: RwLock::new(HashMap::new()),
            marker_warned: Mutex::new(HashSet::new()),
            marker_warned_full_logged: AtomicBool::new(false),
        };
        store.refresh_from_ledger()?;
        Ok(store)
    }

    /// `<key_dir>/scope-keys`.
    #[must_use]
    pub fn scope_dir(&self) -> PathBuf {
        layout::scope_dir(&self.key_dir)
    }

    /// The path-safe slug of `namespace`.
    #[must_use]
    pub fn slug(namespace: &str) -> String {
        namespace_slug(namespace)
    }

    /// The record file of `(namespace, epoch)`.
    #[must_use]
    pub fn record_path(&self, namespace: &str, epoch: u32) -> PathBuf {
        self.slug_record_path(&Self::slug(namespace), epoch)
    }

    fn slug_record_path(&self, slug: &str, epoch: u32) -> PathBuf {
        layout::slug_record_path(&self.key_dir, slug, epoch)
    }

    /// The audit log of `namespace`.
    #[must_use]
    pub fn audit_path(&self, namespace: &str) -> PathBuf {
        self.slug_audit_path(&Self::slug(namespace))
    }

    fn slug_audit_path(&self, slug: &str) -> PathBuf {
        layout::slug_audit_path(&self.key_dir, slug)
    }

    fn open_lock_file(&self) -> Result<std::fs::File> {
        let path = self.scope_dir().join(SCOPE_KEY_LOCK_FILE);
        crate::identity::keypair::ensure_parent(&path)?;
        crate::identity::keypair::enforce_key_path_chain_secure(&self.key_dir, &path)?;
        let mut options = std::fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(MODE_PRIVATE);
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        options
            .open(&path)
            .with_context(|| format!("opening scope-key lock {}", path.display()))
    }

    /// The exclusive lock every mutation holds.
    fn lock(&self) -> Result<StoreLock> {
        let file = self.open_lock_file()?;
        file.lock()
            .context("locking the scope-key lock exclusively")?;
        Ok(StoreLock { _file: file })
    }

    /// The shared lock a load holds (no writer can be mid-append).
    fn lock_shared(&self) -> Result<StoreLock> {
        let file = self.open_lock_file()?;
        file.lock_shared()
            .context("locking the scope-key lock shared")?;
        Ok(StoreLock { _file: file })
    }

    /// Read a private file: chain check first, then open without following a
    /// link, then `fstat` the open descriptor (regular file, owner-only mode)
    /// and read from that same descriptor, so the bytes read are the bytes
    /// checked.
    fn read_private(
        &self,
        path: &Path,
    ) -> std::result::Result<Option<Vec<u8>>, ScopeKeyStoreError> {
        use std::io::Read as _;
        crate::identity::keypair::enforce_key_path_chain_secure(&self.key_dir, path)
            .map_err(|e| corrupt(path, format!("insecure key directory chain: {e:#}")))?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = match options.open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(corrupt(path, unreadable_detail(&e))),
        };
        let meta = file
            .metadata()
            .map_err(|e| corrupt(path, format!("unreadable metadata: {e}")))?;
        if !meta.is_file() {
            return Err(corrupt(path, "not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(corrupt(
                    path,
                    format!(
                        "mode {:o} grants group/other access (expected 600)",
                        mode & 0o777
                    ),
                ));
            }
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| corrupt(path, unreadable_detail(&e)))?;
        Ok(Some(bytes))
    }

    /// Write one record. An `Err` means NOT written; #10214: a record written
    /// but not confirmed durable is [`Durability::NotDurable`] and the caller
    /// reports it after its sequence ends.
    ///
    /// [`Durability::NotDurable`]: crate::storage::snapshot_file::Durability::NotDurable
    fn write_record(
        &self,
        record: &ScopeKeyRecord,
    ) -> Result<crate::models::fs_durability::Durability> {
        let path = self.record_path(&record.namespace, record.epoch);
        crate::identity::keypair::ensure_parent(&path)?;
        crate::identity::keypair::enforce_key_path_chain_secure(&self.key_dir, &path)?;
        let bytes = serde_json::to_vec_pretty(record).context("serialising a scope-key record")?;
        crate::identity::keypair::write_with_mode_durable(
            &path,
            &bytes,
            MODE_PRIVATE,
            "scope-key record",
        )
        .with_context(|| format!("writing scope-key record {}", path.display()))
    }

    /// Append one line to the audit log: owner-only, never through a link,
    /// `O_APPEND`, flushed to disk before the call returns.
    fn append_audit_line(&self, namespace: &str, line: &str) -> Result<()> {
        use std::io::Write as _;
        let path = self.audit_path(namespace);
        crate::identity::keypair::ensure_parent(&path)?;
        crate::identity::keypair::enforce_key_path_chain_secure(&self.key_dir, &path)?;
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(MODE_PRIVATE);
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = options
            .open(&path)
            .with_context(|| format!("opening scope-key audit log {}", path.display()))?;
        let mut bytes = Vec::with_capacity(line.len() + 1);
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("appending to scope-key audit log {}", path.display()))
    }

    fn scan(&self, only: Option<&str>) -> Result<BTreeMap<String, SlugFiles>> {
        scan_scope_dir(&self.scope_dir(), only)
    }

    /// Load and verify one slug's ledger from its files.
    fn load_slug(&self, slug: &str, files: &SlugFiles) -> Slot {
        let (records, log) =
            load_slug_files(&self.key_dir, slug, files, |path| self.read_private(path))?;
        NamespaceLedger::replay(records, &log)
    }

    /// R17 (code review r2 C2): the namespace marker on a cache miss. Takes
    /// the shared lock (lock order: flock first, cache second), re-reads the
    /// slug's records and audit log, caches the result and answers from it,
    /// so a store opened before another writer minted epoch 1 never reports
    /// the namespace as plaintext. A ledger that fails verification answers
    /// end-to-end (fail closed). The read path creates only the lock file
    /// (`open_lock_file` opens it with `create(true)`), never a record or an
    /// audit line.
    ///
    /// Only a key directory that does not exist answers "not end-to-end". Any
    /// other error reading it (EACCES, EIO, ELOOP) is returned, so the
    /// caller's fail-closed answer applies (code r3 F2, ERRORS-06).
    /// `symlink_metadata` reports a link in the key dir's place itself rather
    /// than following it, so a dangling link is not "absent": taking the lock
    /// below then fails closed on it. A link whose target is a directory the
    /// owner controls (it passes the ownership and mode checks) is followed
    /// like that directory, and an empty target answers "not end-to-end".
    /// Taking the lock runs `ensure_parent`, which recreates a key dir that
    /// was removed between this probe and the lock (mode 0700); the scan of
    /// that fresh, empty dir then answers "not end-to-end", the same answer
    /// a key dir that is absent at the probe gives.
    fn reload_marker(&self, slug: &str) -> Result<bool> {
        let scope_dir = self.scope_dir();
        match std::fs::symlink_metadata(&scope_dir) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("reading scope-key directory {}", scope_dir.display())
                });
            }
        }
        let _lock = self.lock_shared()?;
        let scanned = self.scan(Some(slug))?;
        let Some(files) = scanned.get(slug) else {
            return Ok(false);
        };
        let slot = self.load_slug(slug, files);
        let e2e = slot
            .as_ref()
            .map_or(true, |ledger| !ledger.records.is_empty());
        self.cache
            .write()
            .map_err(|_| poisoned())?
            .insert(slug.to_string(), slot);
        Ok(e2e)
    }

    fn log_marker_reload_failure(&self, namespace: &str, slug: &str, error: &anyhow::Error) {
        layout::log_marker_reload_failure(
            &self.marker_warned,
            &self.marker_warned_full_logged,
            namespace,
            slug,
            error,
        );
    }

    /// The verified ledger of `namespace` straight from disk (the caller
    /// holds the exclusive lock).
    fn load_namespace_locked(&self, namespace: &str) -> Result<NamespaceLedger> {
        let slug = Self::slug(namespace);
        let scanned = self.scan(Some(&slug))?;
        let ledger = match scanned.get(&slug) {
            Some(files) => self.load_slug(&slug, files).map_err(refuse)?,
            None => NamespaceLedger::default(),
        };
        if ledger.namespace().is_some_and(|ns| ns != namespace) {
            return Err(refuse(corrupt(
                &self.record_path(namespace, 1),
                "slug collision: the record names another namespace",
            )));
        }
        Ok(ledger)
    }

    /// Answer from the cached ledger of `namespace` (`None`: no ledger).
    fn with_ledger<T>(
        &self,
        namespace: &str,
        read: impl FnOnce(Option<&NamespaceLedger>) -> Result<T>,
    ) -> Result<T> {
        let cache = self.cache.read().map_err(|_| poisoned())?;
        match cache.get(&Self::slug(namespace)) {
            None => read(None),
            Some(Err(refusal)) => Err(refuse(refusal.clone())),
            Some(Ok(ledger)) if ledger.namespace().is_some_and(|ns| ns != namespace) => {
                Err(refuse(corrupt(
                    &self.record_path(namespace, 1),
                    "slug collision: the record names another namespace",
                )))
            }
            Some(Ok(ledger)) => read(Some(ledger)),
        }
    }

    /// Write-through: append the audit entry for `change` to `ledger`
    /// (verified against the head), write `records`, append the line, then
    /// install the ledger in the cache. The caller holds the exclusive lock,
    /// so the order is always `flock` then the cache lock.
    fn commit(
        &self,
        namespace: &str,
        mut ledger: NamespaceLedger,
        change: &Change<'_>,
        records: &[&ScopeKeyRecord],
    ) -> Result<()> {
        let entry = ledger.entry_for(change);
        let line = ledger.append(entry).map_err(refuse)?;
        // #10214: a record written but not confirmed durable is on disk, so
        // the commit runs to its end (every record, the audit line, the
        // cache) and then reports each such record.
        let mut report = crate::models::fs_durability::NotDurableReport::new();
        for record in records {
            report.note(self.write_record(record)?);
            ledger.put_record((*record).clone());
        }
        // A failed audit line must not drop the report: the records are on
        // disk either way, and the caller learns which are not durable.
        if let Err(e) = self.append_audit_line(namespace, &line) {
            return Err(if report.is_empty() {
                e
            } else {
                e.context(format!(
                    "records written before the audit line failed: {report}"
                ))
            });
        }
        let mut cache = self.cache.write().map_err(|_| poisoned())?;
        cache.insert(Self::slug(namespace), Ok(ledger));
        drop(cache);
        report.finish()
    }

    fn recovery_pubkey(&self, namespace: &str) -> Result<PublicKey> {
        escrow::load_recovery_pubkey(&self.key_dir)?.ok_or_else(|| {
            refuse(ScopeKeyStoreError::EscrowUnavailable {
                namespace: namespace.to_string(),
            })
        })
    }

    fn require_record(
        ledger: &NamespaceLedger,
        namespace: &str,
        epoch: u32,
    ) -> Result<ScopeKeyRecord> {
        let index = usize::try_from(epoch.saturating_sub(1)).unwrap_or(usize::MAX);
        match ledger.records.get(index) {
            Some(record) if epoch > 0 => Ok(record.clone()),
            _ => Err(refuse(ScopeKeyStoreError::UnknownKey {
                namespace: namespace.to_string(),
                key: format!("epoch{epoch}"),
            })),
        }
    }

    /// #10521 (`PQC-P1-4`) — verify and re-wrap every scope-key record's escrow
    /// stanza across all namespaces under `new_recovery_pub` using
    /// `old_recovery_secret`.
    ///
    /// `#10521` (`PQC-P1-4`) — strictly read-only dry-run validation of every
    /// scope-key record escrow under `key_dir/scope-keys/`.
    ///
    /// NEVER creates or opens `scope-keys/.lock` for writing and performs zero
    /// filesystem mutations (works even when `scope-keys/` is read-only).
    ///
    /// # Errors
    /// Propagates directory-security, corruption, or recovery-key mismatch errors.
    pub fn preview_rewrap_all_escrows_readonly(
        key_dir: &Path,
        old_recovery_secret: &StaticSecret,
        new_recovery_pub: &PublicKey,
    ) -> Result<Vec<(String, u32)>> {
        let scope_dir = layout::scope_dir(key_dir);
        let meta = match std::fs::symlink_metadata(&scope_dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("inspecting scope-key directory {}", scope_dir.display())
                });
            }
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            anyhow::bail!(
                "scope-key directory {} is not a real directory",
                scope_dir.display()
            );
        }
        crate::identity::keypair::enforce_key_dir_secure(&scope_dir)?;
        let reader = Self {
            key_dir: key_dir.to_path_buf(),
            actor: String::new(),
            cache: RwLock::new(HashMap::new()),
            marker_warned: Mutex::new(HashSet::new()),
            marker_warned_full_logged: AtomicBool::new(false),
        };
        let scanned = reader.scan(None)?;
        let mut summary: Vec<(String, u32)> = Vec::new();
        for (slug, files) in scanned {
            let ledger = reader.load_slug(&slug, &files).map_err(refuse)?;
            let Some(namespace) = ledger.namespace().map(str::to_string) else {
                continue;
            };
            for rec in &ledger.records {
                let mut cloned = rec.clone();
                rewrap_record_escrow(&mut cloned, old_recovery_secret, new_recovery_pub)?;
                summary.push((namespace.clone(), cloned.epoch));
            }
        }
        Ok(summary)
    }

    /// All records across all namespaces are unwrapped and validated in memory
    /// BEFORE any file is written, so a wrong recovery key or corrupt record
    /// fails closed with zero partial writes. When `dry_run` is `true`, returns
    /// every `(namespace, epoch)` that would be re-wrapped without modifying
    /// disk or creating `.lock`.
    ///
    /// # Errors
    /// Propagates lock, corruption, recovery-key mismatch, or write errors.
    pub fn rewrap_all_escrows(
        &self,
        old_recovery_secret: &StaticSecret,
        new_recovery_pub: &PublicKey,
        dry_run: bool,
    ) -> Result<Vec<(String, u32)>> {
        if dry_run {
            return Self::preview_rewrap_all_escrows_readonly(
                &self.key_dir,
                old_recovery_secret,
                new_recovery_pub,
            );
        }
        let _lock = self.lock()?;
        let scanned = self.scan(None)?;
        // Phase 1: load every namespace and re-wrap all records in memory BEFORE
        // writing a single byte to disk (all-or-nothing validation).
        let mut planned: Vec<(String, NamespaceLedger, Vec<ScopeKeyRecord>)> = Vec::new();
        let mut summary: Vec<(String, u32)> = Vec::new();
        for (slug, files) in scanned {
            let ledger = self.load_slug(&slug, &files).map_err(refuse)?;
            let Some(namespace) = ledger.namespace().map(str::to_string) else {
                continue;
            };
            let mut updated_records = Vec::with_capacity(ledger.records.len());
            for rec in &ledger.records {
                let mut cloned = rec.clone();
                rewrap_record_escrow(&mut cloned, old_recovery_secret, new_recovery_pub)?;
                summary.push((namespace.clone(), cloned.epoch));
                updated_records.push(cloned);
            }
            planned.push((namespace, ledger, updated_records));
        }
        if dry_run {
            return Ok(summary);
        }
        // Phase 2: commit each re-wrapped record with a hash-chained
        // `AuditAction::RotateRecovery` entry so the audit log agrees with the
        // new `recovery_fingerprint` for every epoch.
        for (namespace, mut ledger, updated_records) in planned {
            for rec in updated_records {
                let change = Change {
                    action: AuditAction::RotateRecovery,
                    actor: &self.actor,
                    record: &rec,
                    subject: Some(rec.escrow.recovery_fingerprint.clone()),
                    at: now_rfc3339(),
                };
                self.commit(&namespace, ledger, &change, &[&rec])?;
                ledger = self.load_namespace_locked(&namespace)?;
            }
        }
        Ok(summary)
    }
}

#[cfg(test)]
impl FileScopeKeyStore {
    /// TEST only: record `record` as an epoch-1 mint (record file plus its
    /// audit entry) without the escrow enrolment `mint` requires, so a test
    /// can seed the shared default key directory without enrolling a
    /// recovery key there.
    fn seed_minted_for_test(&self, record: &ScopeKeyRecord) -> Result<()> {
        let _lock = self.lock()?;
        let ledger = self.load_namespace_locked(&record.namespace)?;
        let change = Change {
            action: AuditAction::Mint,
            actor: &self.actor,
            record,
            subject: None,
            at: record.created_at.clone(),
        };
        self.commit(&record.namespace, ledger, &change, &[record])
    }
}

impl ScopeKeyStore for FileScopeKeyStore {
    fn mint(&self, namespace: &str, readers: &[ReaderKek]) -> Result<MintOutcome> {
        require_readers(namespace, readers)?;
        let _lock = self.lock()?;
        let ledger = self.load_namespace_locked(namespace)?;
        if let Some(current) = ledger.records.last() {
            return Ok(MintOutcome::Existing(current.clone()));
        }
        let recovery = self.recovery_pubkey(namespace)?;
        let record = build_mint_record(namespace, readers, &recovery)?;
        let change = Change {
            action: AuditAction::Mint,
            actor: &self.actor,
            record: &record,
            subject: None,
            at: record.created_at.clone(),
        };
        self.commit(namespace, ledger, &change, &[&record])?;
        Ok(MintOutcome::Minted(record))
    }

    fn history(&self, namespace: &str) -> Result<Vec<ScopeKeyRecord>> {
        self.with_ledger(namespace, |ledger| {
            Ok(ledger.map(|l| l.records.clone()).unwrap_or_default())
        })
    }

    fn load_epoch(&self, namespace: &str, epoch: u32) -> Result<Option<ScopeKeyRecord>> {
        self.with_ledger(namespace, |ledger| {
            let index = usize::try_from(epoch.saturating_sub(1)).unwrap_or(usize::MAX);
            Ok(ledger
                .filter(|_| epoch > 0)
                .and_then(|l| l.records.get(index).cloned()))
        })
    }

    fn namespace_is_e2e(&self, namespace: &str) -> bool {
        let slug = Self::slug(namespace);
        {
            let Ok(cache) = self.cache.read() else {
                return true;
            };
            match cache.get(&slug) {
                Some(Err(_)) => return true,
                Some(Ok(ledger)) if !ledger.records.is_empty() => return true,
                _ => {}
            }
        }
        // R17: a miss re-reads the cold store; a read error is end-to-end.
        // R4-I3 / #8315: the fail-closed answer is logged with the namespace
        // label and the root cause's kind only: never the key-directory or an
        // entry path (which carries the namespace hash), never key material
        // or ledger contents (ERRORS-18). The first miss of a slug warns;
        // later misses of the same slug log at debug.
        self.reload_marker(&slug)
            .inspect_err(|e| self.log_marker_reload_failure(namespace, &slug, e))
            .unwrap_or(true)
    }

    fn ledger_head(&self, namespace: &str) -> Result<LedgerHead> {
        self.with_ledger(namespace, |ledger| {
            Ok(ledger.map(NamespaceLedger::head).unwrap_or_default())
        })
    }

    fn audit_log(&self, namespace: &str) -> Result<Vec<AuditEntry>> {
        self.with_ledger(namespace, |ledger| {
            Ok(ledger.map(|l| l.audit.clone()).unwrap_or_default())
        })
    }

    /// Keeps `exists()` rather than the marker's `symlink_metadata` probe
    /// (R4-I2) because the later open fails closed: an unreadable key dir
    /// errors at the lock or at the scan's `read_dir`, and a slug left out
    /// of the refreshed cache is re-probed by `reload_marker` on its next
    /// `namespace_is_e2e` miss.
    fn refresh_from_ledger(&self) -> Result<()> {
        let mut fresh = HashMap::new();
        {
            let _lock = if self.scope_dir().exists() {
                Some(self.lock_shared()?)
            } else {
                None
            };
            for (slug, files) in self.scan(None)? {
                let slot = self.load_slug(&slug, &files);
                fresh.insert(slug, slot);
            }
            let mut cache = self.cache.write().map_err(|_| poisoned())?;
            *cache = fresh;
        }
        Ok(())
    }

    fn add_recipient(&self, key: &ScopeKey, reader: &ReaderKek) -> Result<RecipientChange> {
        let _lock = self.lock()?;
        let namespace = key.namespace();
        let ledger = self.load_namespace_locked(namespace)?;
        let mut record = Self::require_record(&ledger, namespace, key.key_ref().epoch)?;
        let Some(fingerprint) = add_recipient_stanza(&mut record, key, reader)? else {
            return Ok(RecipientChange::AlreadyPresent);
        };
        let change = Change {
            action: AuditAction::AddRecipient,
            actor: &self.actor,
            record: &record,
            subject: Some(fingerprint),
            at: now_rfc3339(),
        };
        self.commit(namespace, ledger, &change, &[&record])?;
        Ok(RecipientChange::Added)
    }

    fn remove_recipient(
        &self,
        namespace: &str,
        epoch: u32,
        kek_fingerprint: &str,
    ) -> Result<RecipientChange> {
        let _lock = self.lock()?;
        let ledger = self.load_namespace_locked(namespace)?;
        let mut record = Self::require_record(&ledger, namespace, epoch)?;
        if !remove_recipient_stanza(&mut record, namespace, epoch, kek_fingerprint)? {
            return Ok(RecipientChange::Absent);
        }
        let change = Change {
            action: AuditAction::RemoveRecipient,
            actor: &self.actor,
            record: &record,
            subject: Some(kek_fingerprint.to_string()),
            at: now_rfc3339(),
        };
        self.commit(namespace, ledger, &change, &[&record])?;
        Ok(RecipientChange::Removed)
    }

    fn supersede(&self, namespace: &str, readers: &[ReaderKek]) -> Result<ScopeKeyRecord> {
        require_readers(namespace, readers)?;
        let _lock = self.lock()?;
        let ledger = self.load_namespace_locked(namespace)?;
        let Some(current) = ledger.records.last().cloned() else {
            return Err(refuse(ScopeKeyStoreError::UnknownKey {
                namespace: namespace.to_string(),
                key: "current".to_string(),
            }));
        };
        let recovery = self.recovery_pubkey(namespace)?;
        let (next, closed_current, boundary) = build_supersede_records(
            current,
            ledger.current_epoch(),
            namespace,
            readers,
            &recovery,
        )?;
        let change = Change {
            action: AuditAction::Supersede,
            actor: &self.actor,
            record: &next,
            subject: None,
            at: boundary,
        };
        // New generation first: a crash before the audit line lands leaves a
        // record the log does not account for, which the next load refuses
        // (fail closed), never a namespace with no current key.
        self.commit(namespace, ledger, &change, &[&next, &closed_current])?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests;

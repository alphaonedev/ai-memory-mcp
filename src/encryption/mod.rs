// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 (issue #228) — per-node at-rest memory content encryption.
//!
//! This module is the substrate primitive for **per-node at-rest** encryption
//! of memory `content` columns. It pairs a per-agent X25519 ECDH keypair with
//! ChaCha20-Poly1305 AEAD encryption so a single recipient (an agent
//! identified by `agent_id`) can decrypt content encrypted to its public key.
//!
//! **The `0x02` / `0x03` schemes are NOT end-to-end across federation
//! (#1809):** the at-rest envelope is not a wire field — federation catch-up
//! (`memories_updated_since`) decrypts `content` and the receiving peer
//! re-seals under its own per-node key, so a federated peer holds plaintext
//! transiently at apply time (the wire itself is TLS/mTLS-protected +
//! enrolled-peer-gated). The `0x05` scope envelope ([`scope`], #8278) is the
//! end-to-end scheme: content sealed under a per-namespace key held only by the
//! namespace's reader nodes (design: `docs/design/E2E_FEDERATION_ENCRYPTION.md`).
//! E1 lands the envelope and the key store; the sync path that carries `0x05`
//! bytes peer to peer is the E2 lane of #8278.
//!
//! ## Wire shape
//!
//! Each encrypted payload is serialised as a self-describing [`Envelope`]
//! and persisted into the new `memories.encrypted_envelope` BLOB column
//! (schema v44). The envelope layout is the byte concatenation of:
//!
//! ```text
//! version (1 byte = 0x02)
//! ephemeral_pub (32 bytes — X25519 sender ephemeral pubkey)
//! nonce (12 bytes — ChaCha20-Poly1305 nonce, random)
//! ciphertext_with_tag (variable — AEAD ciphertext + 16-byte tag)
//! ```
//!
//! The recipient's static X25519 secret key (per-agent, generated once by
//! the seal path via [`get_or_create_keypair`], loaded read-only by
//! [`load_keypair`]) plus the envelope's ephemeral
//! pubkey produce the shared secret. That secret is **not** used directly
//! as the symmetric key — H3 runs it through HKDF-SHA256 (domain-separated
//! by [`HKDF_INFO`]) to derive the ChaCha20-Poly1305 key, and binds the
//! envelope version + ephemeral pubkey into the AEAD associated data (AAD)
//! so the header cannot be swapped without failing authentication. Derived
//! key material is zeroized immediately after the cipher is constructed.
//!
//! ## Key lifecycle
//!
//! Each per-agent X25519 keypair is **persisted to disk** under the
//! resolved key directory ([`crate::identity::keypair::default_key_dir`],
//! honoring `AI_MEMORY_KEY_DIR`) as `<agent_id>.x25519.pub` (mode 0644)
//! and `<agent_id>.x25519.priv` (mode 0600), mirroring the Ed25519
//! signing keystore. The accessor is SPLIT (#3718):
//!
//! * [`load_keypair`] — cache → load-from-disk, **never mints**. Both
//!   decrypt arms of [`open_content`] use it; a missing `.priv` is the
//!   typed [`KeyAbsent`] error, DISTINCT from an AEAD failure ("your key is
//!   missing, here is where it should be" is actionable; "wrong recipient"
//!   sends the operator hunting the wrong problem).
//! * [`get_or_create_keypair`] — the SEAL path only: create-on-miss is
//!   legitimate exactly once, on the first write for an agent that has never
//!   had a key. It refuses to mint over ARCHIVED material
//!   ([`KeyGenerationGap`]): a prior generation in the key directory means
//!   the live key was lost, not that the agent is new.
//!
//! The in-memory cache is a hot path, NOT the source of truth. On-disk
//! persistence is load-bearing for at-rest encryption — without it a daemon
//! restart would clear the cache and mint a fresh key, leaving every
//! previously-encrypted `encrypted_envelope` permanently undecryptable
//! (silent data loss). Before #3718 a READ with the key file missing did
//! exactly that mint, masking the loss as "wrong key" and forking the key
//! generation so no single restore could heal the corpus.
//! On Unix the `.priv` is refused at load time if its mode grants any
//! group/other access (`mode & 0o077 != 0`), matching the keystore's
//! S4-LOW1 guard.
//!
//! ## Activation
//!
//! Callers gate at-rest encryption behind either:
//!
//! * The `[encryption].at_rest = true` config field (operator opt-in
//!   via `config.toml`), seeded at boot into a process-wide flag so
//!   [`encryption_enabled`]`(None)` sees it, OR
//! * The `AI_MEMORY_ENCRYPT_AT_REST=1` environment variable (CLI /
//!   container-runtime opt-in).
//!
//! Either truthy source engages app-level ChaCha20-Poly1305 content
//! encryption on the default (non-sqlcipher) build. Whole-DB SQLCipher
//! is a separate control (`--features sqlcipher` + a passphrase).

use anyhow::{Context, Result, anyhow};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroize;

/// v1.0.0 #3717 — recovery escrow of the per-agent at-rest key.
pub mod escrow;
/// v1.0.0 #8278 — the `0x05` end-to-end scope envelope and scope-key store.
pub mod scope;

pub use scope::{RecordBinding, SCOPE_ENVELOPE_VERSION};

/// Envelope wire-version. Bumped when the byte layout OR the
/// cryptographic scheme (KDF / AAD construction) changes; readers refuse
/// unknown versions with a typed error so a bump doesn't silently
/// mis-parse or mis-decrypt legacy rows. `0x02` introduced the H3
/// HKDF-SHA256 key derivation + AAD header binding (the `0x01` MVP used
/// the raw X25519 output directly with empty AAD).
pub const ENVELOPE_VERSION: u8 = 0x02;

/// v1.0.0 (#1956 [P1][R56]) — the per-record ENVELOPE-KEY scheme marker.
///
/// A `0x03` `encrypted_envelope` carries a per-record Data Encryption Key
/// (DEK) instead of sealing the content directly to the per-agent key. The
/// content is encrypted under a random per-record DEK; the DEK is then
/// WRAPPED (via the `0x02` ECDH scheme) under the per-agent X25519 key —
/// which serves as the master Key-Encryption-Key (KEK) — and the wrapped
/// DEK is embedded in the same `encrypted_envelope` BLOB. The wire layout
/// is:
///
/// ```text
/// version         (1 byte  = 0x03)
/// wrapped_dek_len (2 bytes — u16 big-endian)
/// wrapped_dek     (wrapped_dek_len bytes — a 0x02 [`Envelope`] of the 32-byte DEK)
/// inner_nonce     (12 bytes — ChaCha20-Poly1305 nonce for the content)
/// inner_ciphertext(variable — AEAD ciphertext + 16-byte tag over the content)
/// ```
///
/// This makes CRYPTO-ERASE real at record granularity: destroying the
/// wrapped DEK (rewriting the envelope to [`ERASED_ENVELOPE_VERSION`])
/// renders the inner ciphertext permanently unrecoverable — the random
/// DEK existed ONLY in wrapped form, so even a holder of the master KEK
/// cannot recover it. The legacy `0x02` per-agent scheme has NO per-record
/// key to destroy, so `0x02` rows are NOT crypto-erasable (they can only
/// be row-deleted + tombstoned — the honest boundary documented on
/// [`envelope_is_crypto_erasable`]). `0x03` is one member of the erasable
/// set; [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`] is the authority for which
/// envelope versions a crypto erase destroys (`0x03` and the `0x05` scope
/// envelope today, #8278).
pub const RECORD_ENVELOPE_VERSION: u8 = 0x03;

/// v1.0.0 (#1956 [P1][R56]) — the CRYPTO-ERASED tombstone marker. A
/// `crypto_erase` rewrites an `encrypted_envelope` whose version is in
/// [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`] (the `0x03` per-record and the
/// `0x05` scope envelope today, #8278) to the single byte `[0x04]`: the
/// wrapped per-record DEK is destroyed, so the prior
/// ciphertext is unrecoverable. A read of a `0x04` envelope fails-closed
/// with a clear "crypto-erased" error rather than a generic decrypt
/// failure. Distinct from a NULL envelope (never-encrypted / plaintext row).
pub const ERASED_ENVELOPE_VERSION: u8 = 0x04;

/// v1.0.0 (#1956) — per-record DEK length in bytes (a ChaCha20-Poly1305
/// key). Random per record; only ever persisted WRAPPED under the KEK.
const RECORD_DEK_LEN: usize = 32;

/// v1.0.0 (#1956) — AEAD associated data for the per-record inner content
/// seal: the single scheme-version byte, so an inner ciphertext cannot be
/// reinterpreted under a different envelope version without failing the tag.
const RECORD_INNER_AAD: &[u8] = &[RECORD_ENVELOPE_VERSION];

/// X25519 pubkey length in bytes.
pub const PUBKEY_LEN: usize = 32;

/// ChaCha20-Poly1305 nonce length in bytes.
pub const NONCE_LEN: usize = 12;

/// ChaCha20-Poly1305 AEAD tag length in bytes (appended to ciphertext
/// by `Aead::encrypt`).
pub const TAG_LEN: usize = 16;

/// ChaCha20-Poly1305 key length in bytes, and therefore the HKDF output
/// length the [`derive_aead_key`] expand step produces.
pub const AEAD_KEY_LEN: usize = 32;

/// HKDF `info` (domain-separation label) for deriving the AEAD key from
/// the X25519 shared secret. Encodes the crate, scheme version, and use
/// so the same shared secret would derive a different key under any other
/// label — preventing cross-protocol key reuse. Tied to the `0x02`
/// envelope scheme; a future scheme bump rotates this label too.
const HKDF_INFO: &[u8] = b"ai-memory/v0.7.0/e2e-content/chacha20poly1305-key/v2";

/// Per-agent X25519 keypair. The static-secret variant supports cloning
/// so the per-process cache can hand out copies without re-deriving
/// from the random generator.
#[derive(Clone)]
pub struct Keypair {
    pub agent_id: String,
    pub public: PublicKey,
    pub secret: StaticSecret,
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret material.
        f.debug_struct("Keypair")
            .field("agent_id", &self.agent_id)
            .field("public", &"<x25519 pubkey>")
            .field("secret", &crate::REDACTED_PLACEHOLDER)
            .finish()
    }
}

/// Decrypt-able envelope produced by [`encrypt`]. Carries the sender's
/// ephemeral X25519 pubkey + the AEAD nonce + the ciphertext-with-tag.
/// [`Envelope::to_bytes`] / [`Envelope::from_bytes`] handle the
/// substrate-stable wire shape; storage callers persist the bytes
/// verbatim into the `encrypted_envelope` column.
#[derive(Debug, Clone)]
pub struct Envelope {
    pub ephemeral_pub: [u8; PUBKEY_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl Envelope {
    /// Serialise the envelope to its on-disk byte layout. See module
    /// docs for the layout. Length = 1 + 32 + 12 + ciphertext.len().
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + PUBKEY_LEN + NONCE_LEN + self.ciphertext.len());
        out.push(ENVELOPE_VERSION);
        out.extend_from_slice(&self.ephemeral_pub);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Parse the envelope back out of its on-disk byte layout. Refuses
    /// unknown versions and truncated buffers with a typed error so a
    /// corrupted row surfaces cleanly instead of decrypting garbage.
    ///
    /// # Errors
    /// * Returns `Err` when the buffer is too short to contain the
    ///   fixed header (version + ephemeral_pub + nonce) plus at least
    ///   one byte of ciphertext-with-tag.
    /// * Returns `Err` when the leading version byte is not
    ///   [`ENVELOPE_VERSION`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let header_len = 1 + PUBKEY_LEN + NONCE_LEN;
        if bytes.len() < header_len + TAG_LEN {
            return Err(anyhow!(
                "envelope buffer too short: got {} bytes, need at least {}",
                bytes.len(),
                header_len + TAG_LEN
            ));
        }
        if bytes[0] != ENVELOPE_VERSION {
            return Err(anyhow!(
                "unknown envelope version: got 0x{:02x}, expected 0x{:02x}",
                bytes[0],
                ENVELOPE_VERSION
            ));
        }
        let mut ephemeral_pub = [0u8; PUBKEY_LEN];
        ephemeral_pub.copy_from_slice(&bytes[1..1 + PUBKEY_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[1 + PUBKEY_LEN..header_len]);
        let ciphertext = bytes[header_len..].to_vec();
        Ok(Envelope {
            ephemeral_pub,
            nonce,
            ciphertext,
        })
    }
}

/// Process-wide cache of per-agent X25519 keypairs. The cache is
/// populated lazily on first [`get_or_create_keypair`] call for each
/// `agent_id` and persists for the lifetime of the process. A future
/// issue will swap this for an on-disk store; the in-memory shape lets
/// the encryption substrate land without forcing a key-rotation tool
/// design decision in the same patch.
///
/// v0.7.x (issue #1174 follow-up #1196) — the cache lives on
/// [`crate::runtime_context::RuntimeContext::keypair_cache`]. The
/// returned `&'static` reference is stable because
/// `RuntimeContext::global()` itself is a `OnceLock`-backed
/// process-wide singleton; the `Arc<Mutex<HashMap<...>>>` inside it
/// is allocated once and outlives every caller.
fn keypair_cache() -> &'static Mutex<HashMap<String, Keypair>> {
    &crate::runtime_context::RuntimeContext::global().keypair_cache
}

/// On-disk filename suffix for the X25519 PUBLIC key (mode 0644).
/// Distinct from the Ed25519 keystore's `.pub` so the two key systems
/// never collide for the same `agent_id`.
const X25519_PUB_SUFFIX: &str = ".x25519.pub";
/// On-disk filename suffix for the X25519 SECRET key (mode 0600).
const X25519_PRIV_SUFFIX: &str = ".x25519.priv";
/// X25519 secret/public key length in bytes (both are 32).
const X25519_KEY_LEN: usize = 32;

/// Resolve the shared key directory. Unit and integration builds use the same
/// test-support sandbox and resolver guard.
fn keypair_persist_dir() -> Result<PathBuf> {
    crate::identity::keypair::default_key_dir()
}

/// `(pub_path, priv_path)` for `agent_id` under `dir`.
pub(crate) fn x25519_key_paths(agent_id: &str, dir: &Path) -> (PathBuf, PathBuf) {
    (
        dir.join(format!("{agent_id}{X25519_PUB_SUFFIX}")),
        dir.join(format!("{agent_id}{X25519_PRIV_SUFFIX}")),
    )
}

/// Persist `kp` to `dir`: the public key at mode 0644 and the secret at
/// mode 0600 (Unix), reusing the Ed25519 keystore's mode-aware writer.
///
/// #3146 — PRIVATE FIRST, same rationale (and the same now-atomic
/// stage/fsync/rename writer) as [`crate::identity::keypair::save`]: the public
/// key is derivable from the secret, so a crash between the two renames must
/// leave the recoverable half-state, never a public key with no matching
/// secret.
///
/// #3717 — the recovery ESCROW is written between the two halves: private,
/// then `<agent>.x25519.escrow` (the private half wrapped under the enrolled
/// deployment recovery key), then public. Every crash window leaves a state
/// `keys init` repairs from the private half alone. When no recovery key is
/// enrolled the mint proceeds WITHOUT an escrow and says so on the operator
/// log — the operator-accepted "a lost key loses `content`" posture the
/// shape contract already admits (`[encryption].at_rest = true` under
/// `RequiredPendingEscrow`); `keys init` is the ceremony that refuses it.
///
/// #10214: a failed directory fsync after a file is in place does not stop the
/// mint; every file is written, then the error names each one not confirmed
/// durable.
fn save_keypair_to_disk(kp: &Keypair, dir: &Path) -> Result<()> {
    use crate::storage::snapshot_file::NotDurableReport;
    let (pub_path, priv_path) = x25519_key_paths(&kp.agent_id, dir);
    crate::identity::keypair::ensure_parent(&pub_path)?;
    crate::identity::keypair::ensure_parent(&priv_path)?;
    // #3198 — whole-chain gate (not just the leaf `ensure_parent` checks):
    // a nested #1514 slashed `agent_id` sits under intermediates, and write
    // access to ANY of them is enough to replace the subtree.
    crate::identity::keypair::enforce_key_path_chain_secure(dir, &priv_path)?;
    // Resolve the recovery key BEFORE the first write so a malformed
    // enrolment refuses the whole mint rather than leaving a keyless escrow.
    let recovery = escrow::load_recovery_pubkey(dir)?;
    // #10214: a file not confirmed durable is still written; the mint runs to
    // its end (private, escrow, public) and then reports every such file.
    let mut report = NotDurableReport::new();
    let mut secret_bytes = kp.secret.to_bytes();
    let write_res = crate::identity::keypair::write_with_mode_durable(
        &priv_path,
        &secret_bytes,
        0o600,
        X25519_PRIVATE_WHAT,
    )
    .with_context(|| format!("writing x25519 private key {}", priv_path.display()));
    secret_bytes.zeroize();
    report.note(write_res?);
    match recovery {
        Some(recovery_pub) => {
            let (_escrow, durability) = escrow::write_escrow(kp, dir, &recovery_pub)?;
            report.note(durability);
        }
        None => tracing::warn!(
            target: TRACING_TARGET,
            agent_id = %kp.agent_id,
            "#3717: at-rest key minted for agent {:?} WITHOUT a recovery escrow — no recovery \
             key is enrolled at {}; a lost {} loses `content`. Enroll one: {}",
            kp.agent_id,
            escrow::recovery_pub_path(dir).display(),
            priv_path.display(),
            escrow::REMEDY_ENROLL_RECOVERY_KEY
        ),
    }
    report.note(
        crate::identity::keypair::write_with_mode_durable(
            &pub_path,
            kp.public.as_bytes(),
            0o644,
            X25519_PUBLIC_WHAT,
        )
        .with_context(|| format!("writing x25519 public key {}", pub_path.display()))?,
    );
    report.finish()
}

/// The `what` of an x25519 private key in a not-durable report (#10214).
pub(crate) const X25519_PRIVATE_WHAT: &str = "x25519 private key";
/// The `what` of an x25519 public key in a not-durable report (#10214).
pub(crate) const X25519_PUBLIC_WHAT: &str = "x25519 public key";

/// Load `agent_id`'s X25519 keypair from `dir`. Returns `Ok(None)` when
/// no `.x25519.priv` exists yet (first run for this agent). On Unix a
/// `.priv` whose mode grants group/other access is refused (mirrors the
/// Ed25519 keystore's S4-LOW1 load-time guard) rather than silently used.
fn load_keypair_from_disk(agent_id: &str, dir: &Path) -> Result<Option<Keypair>> {
    let (_pub_path, priv_path) = x25519_key_paths(agent_id, dir);

    // #3198 — the same directory-posture gate the Ed25519 keystore takes, for
    // the same reason: under a group-writable key directory another local UID
    // can replace this `.x25519.priv` outright, and the `0o600` fstat check
    // below happily accepts the planted file. Whole-chain, not leaf-only: a
    // nested (#1514 slashed) agent_id is covered at every ancestor up to `dir`.
    crate::identity::keypair::enforce_key_path_chain_secure(dir, &priv_path)?;

    // #1790 finding 2 — open the file ONCE, fstat the handle for the
    // perms check, then read from the SAME handle. The pre-#1790 form did
    // `fs::metadata(path)` then `fs::read(path)` — two path lookups, so the
    // key file could be swapped in the window between the check and the
    // read (TOCTOU). Opening once closes that re-open window; behaviour is
    // otherwise unchanged (a missing `.priv` is still `Ok(None)`, an
    // insecure mode is still refused).
    let mut f = match fs::File::open(&priv_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow!(e))
                .with_context(|| format!("reading x25519 private key {}", priv_path.display()));
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = f
            .metadata()
            .with_context(|| format!("stat x25519 private key {}", priv_path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(anyhow!(
                "x25519 private key {} has insecure mode {mode:o}; refusing to load. \
                 Restore with: chmod 0600 {}",
                priv_path.display(),
                priv_path.display()
            ));
        }
    }

    let mut priv_bytes = Vec::new();
    {
        use std::io::Read;
        f.read_to_end(&mut priv_bytes)
            .with_context(|| format!("reading x25519 private key {}", priv_path.display()))?;
    }
    if priv_bytes.len() != X25519_KEY_LEN {
        let actual = priv_bytes.len();
        priv_bytes.zeroize();
        return Err(anyhow!(
            "x25519 private key {} has {actual} bytes, expected {X25519_KEY_LEN}",
            priv_path.display()
        ));
    }
    let mut arr = [0u8; X25519_KEY_LEN];
    arr.copy_from_slice(&priv_bytes);
    priv_bytes.zeroize();
    let secret = StaticSecret::from(arr);
    arr.zeroize();
    // Derive the public key from the secret so a tampered/stale `.pub`
    // file can never desynchronize the pair.
    let public = PublicKey::from(&secret);
    Ok(Some(Keypair {
        agent_id: agent_id.to_string(),
        public,
        secret,
    }))
}

/// #3344 — fingerprint of the X25519 key [`open_content`] would use for
/// `agent_id`. Skip markers are keyed by this value so restoring or
/// rotating the key invalidates the skip (healing path).
///
/// Prefers the in-memory cache (the same key decrypt uses) and falls
/// back to the on-disk `.priv`. Missing key material fingerprints as
/// `absent:<agent_id>` rather than minting a key (peek, never create).
#[must_use]
pub fn agent_encryption_key_fingerprint(agent_id: &str) -> String {
    match peek_public_key_bytes(agent_id) {
        Some(bytes) => fingerprint_public_bytes(&bytes),
        None => format!("absent:{agent_id}"),
    }
}

fn fingerprint_public_bytes(bytes: &[u8; X25519_KEY_LEN]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(32);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in &digest[..16] {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn peek_public_key_bytes(agent_id: &str) -> Option<[u8; X25519_KEY_LEN]> {
    if let Ok(guard) = keypair_cache().lock() {
        if let Some(kp) = guard.get(agent_id) {
            return Some(*kp.public.as_bytes());
        }
    }
    let dir = keypair_persist_dir().ok()?;
    load_keypair_from_disk(agent_id, &dir)
        .ok()
        .flatten()
        .map(|kp| *kp.public.as_bytes())
}

/// #3718 — issue tag of the read-never-mints rule.
pub const ISSUE_TAG: &str = "#3718";
/// #3718 — tracing target for every key-lifecycle event this module emits
/// (absent key on read, generation gap on seal). The OPERATOR log is the
/// only audience that sees key-directory paths.
pub const TRACING_TARGET: &str = "security.encryption.keys";

/// #3718 — a READ needed `agent_id`'s at-rest key and it is not on disk.
///
/// Distinct from an AEAD failure on purpose: the row is intact and sealed,
/// nothing was minted, and the fix is to restore the key file. `Display`
/// (what a CALLER sees) carries the class and the agent — never the path;
/// [`KeyAbsent::operator_line`] carries the expected path for the operator
/// log (same audience split as #3696/#3698/#3707/#3708).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAbsent {
    /// The agent whose rows are sealed to the missing key.
    pub agent_id: String,
    /// Where the `.x25519.priv` is expected. Operator-log only.
    pub expected_path: PathBuf,
}

impl KeyAbsent {
    /// The caller-facing failure class.
    pub const CLASS: &'static str = "key_absent";

    /// The operator-log line: names the expected path and the remedy.
    #[must_use]
    pub fn operator_line(&self) -> String {
        format!(
            "{ISSUE_TAG}: at-rest key ABSENT for agent {:?} — expected {} — the sealed rows are \
             untouched and NOTHING was minted; restore that file from backup (or the #3717 \
             escrow) before any write for this agent, then reads succeed again",
            self.agent_id,
            self.expected_path.display()
        )
    }
}

impl std::fmt::Display for KeyAbsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{ISSUE_TAG}: at-rest key absent for agent {:?} (class: {}) — the row is intact and \
             cannot be opened until the operator restores the key; the operator log names the \
             expected path",
            self.agent_id,
            Self::CLASS
        )
    }
}

impl std::error::Error for KeyAbsent {}

/// #3718 sibling — a SEAL for `agent_id` found no live key but the key
/// directory holds ARCHIVED material of a prior generation: the live key
/// was lost or rotated away, so minting generation N+1 would fork the
/// corpus. Refused; `Display` carries the class, the operator line the
/// archived paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyGenerationGap {
    /// The agent that would have been minted a new generation.
    pub agent_id: String,
    /// The archived key files that prove a prior generation existed.
    pub archived: Vec<PathBuf>,
}

impl KeyGenerationGap {
    /// The caller-facing failure class.
    pub const CLASS: &'static str = "key_generation_gap";

    /// The operator-log line: names every archived file and the remedy.
    #[must_use]
    pub fn operator_line(&self) -> String {
        let listed: Vec<String> = self
            .archived
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        format!(
            "{ISSUE_TAG}: refusing to mint a NEW at-rest key for agent {:?}: the key directory \
             holds archived material of a prior generation ({}) and no live .x25519.priv — a \
             new generation would fork the corpus. Restore the live key from backup (or the \
             #3717 escrow); nothing was written",
            self.agent_id,
            listed.join(", ")
        )
    }
}

impl std::fmt::Display for KeyGenerationGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{ISSUE_TAG}: at-rest key generation gap for agent {:?} (class: {}) — a prior key \
             generation is archived and the live key is missing; nothing was minted; the \
             operator log names the archived files",
            self.agent_id,
            Self::CLASS
        )
    }
}

impl std::error::Error for KeyGenerationGap {}

/// #3718 (review) — the SEAL path asked to mint a key for `agent_id`, but
/// that agent already has sealed rows in the store and no live key: the
/// key was lost (or the key directory wiped), it is not a fresh agent.
/// Minting would fork the key generation and strand every existing sealed
/// row behind a key nobody holds. Refused, same audience split as
/// [`KeyAbsent`]: the caller gets the class and the count, the operator
/// line gets the expected path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealRefusedSealedRowsExist {
    /// The agent whose sealed rows would be stranded.
    pub agent_id: String,
    /// How many sealed rows (`encrypted_envelope IS NOT NULL`) that agent has.
    pub sealed_rows: u64,
    /// Where the `.x25519.priv` is expected. Operator-log only.
    pub expected_path: PathBuf,
}

impl SealRefusedSealedRowsExist {
    /// The caller-facing failure class.
    pub const CLASS: &'static str = "seal_refused_sealed_rows_exist";

    /// The operator-log line: names the expected path and the remedy.
    #[must_use]
    pub fn operator_line(&self) -> String {
        format!(
            "{ISSUE_TAG}: refusing to mint a NEW at-rest key for agent {:?}: that agent already \
             has {} sealed row(s) and no live key at {} — the key was lost, this is not a fresh \
             agent; a new key would strand every sealed row. Restore the key from backup (or \
             the #3717 escrow); nothing was written",
            self.agent_id,
            self.sealed_rows,
            self.expected_path.display()
        )
    }
}

impl std::fmt::Display for SealRefusedSealedRowsExist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{ISSUE_TAG}: refusing to seal for agent {:?} (class: {}) — {} sealed row(s) already \
             exist and the key is missing; minting would strand them; the operator log names \
             the expected path",
            self.agent_id,
            Self::CLASS,
            self.sealed_rows
        )
    }
}

impl std::error::Error for SealRefusedSealedRowsExist {}

/// #3718 (review) — `Some` when `err` is (or wraps) a
/// [`SealRefusedSealedRowsExist`].
#[must_use]
pub fn seal_refused_sealed_rows_exist(err: &anyhow::Error) -> Option<&SealRefusedSealedRowsExist> {
    err.downcast_ref::<SealRefusedSealedRowsExist>()
}

/// #3718 (review) — whether sealing for `agent_id` would MINT a key: at-rest
/// encryption is on, the content is non-empty, the agent id is set, and no
/// live key is loadable. The store-owning callers probe their sealed-row
/// count only in this case (the probe is a query; the module has no store).
///
/// # Errors
/// The key directory cannot be resolved, or a present key is unreadable.
pub fn seal_would_mint(content: &str, agent_id: &str) -> Result<bool> {
    if !encryption_enabled(None) || content.is_empty() || agent_id.is_empty() {
        return Ok(false);
    }
    Ok(load_keypair(agent_id)?.is_none())
}

/// #3718 (review) — build the typed refusal for a seal that would strand
/// `sealed_rows` existing rows, and put the operator line on the log.
#[must_use]
pub fn seal_refusal_for_sealed_rows(agent_id: &str, sealed_rows: u64) -> anyhow::Error {
    let refusal = SealRefusedSealedRowsExist {
        agent_id: agent_id.to_string(),
        sealed_rows,
        expected_path: expected_priv_path(agent_id),
    };
    tracing::error!(
        target: TRACING_TARGET,
        agent_id = %refusal.agent_id,
        sealed_rows = refusal.sealed_rows,
        expected_path = %refusal.expected_path.display(),
        class = SealRefusedSealedRowsExist::CLASS,
        "{}",
        refusal.operator_line()
    );
    anyhow::Error::new(refusal)
}

/// #3718 — `Some` when `err` is (or wraps) a [`KeyAbsent`].
#[must_use]
pub fn key_absent(err: &anyhow::Error) -> Option<&KeyAbsent> {
    err.downcast_ref::<KeyAbsent>()
}

/// #3718 — `Some` when `err` is (or wraps) a [`KeyGenerationGap`].
#[must_use]
pub fn key_generation_gap(err: &anyhow::Error) -> Option<&KeyGenerationGap> {
    err.downcast_ref::<KeyGenerationGap>()
}

/// #3718 — the CALLER-facing detail for a failed at-rest read: the class
/// first, so a missing key is never reported as "decrypt failed" (which
/// reads as a wrong recipient), and never a key-directory path. Used by
/// both store backends' row mappers.
#[must_use]
pub fn read_failure_detail(err: &anyhow::Error) -> String {
    if let Some(absent) = key_absent(err) {
        format!("{}: {absent}", KeyAbsent::CLASS)
    } else if let Some(refused) = seal_refused_sealed_rows_exist(err) {
        format!("{}: {refused}", SealRefusedSealedRowsExist::CLASS)
    } else if let Some(gap) = key_generation_gap(err) {
        format!("{}: {gap}", KeyGenerationGap::CLASS)
    } else {
        format!("decrypt failed: {err}")
    }
}

/// #3718 — the archived key files of a prior generation for `agent_id`
/// under `dir`: anything named `<agent_id>.x25519.pub.<suffix>` or
/// `<agent_id>.x25519.priv.<suffix>` next to where the live pair lives.
/// A missing directory is an empty list (a first boot), not an error.
///
/// # Errors
/// The directory exists but cannot be listed.
fn archived_key_material(agent_id: &str, dir: &Path) -> Result<Vec<PathBuf>> {
    let (pub_path, priv_path) = x25519_key_paths(agent_id, dir);
    let Some(parent) = priv_path.parent() else {
        return Ok(Vec::new());
    };
    let prefixes: Vec<String> = [&pub_path, &priv_path]
        .iter()
        .filter_map(|p| p.file_name().map(|n| format!("{}.", n.to_string_lossy())))
        .collect();
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(anyhow!(e)).with_context(|| {
                format!(
                    "listing key directory {} for archived material",
                    parent.display()
                )
            });
        }
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("reading key directory {}", parent.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if prefixes.iter().any(|p| name.starts_with(p.as_str())) {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Cache-then-disk lookup under an already-held cache lock. Never mints.
fn cached_or_persisted(
    guard: &mut HashMap<String, Keypair>,
    agent_id: &str,
    dir: &Path,
) -> Result<Option<Keypair>> {
    if let Some(kp) = guard.get(agent_id) {
        return Ok(Some(kp.clone()));
    }
    if let Some(kp) = load_keypair_from_disk(agent_id, dir)? {
        guard.insert(agent_id.to_string(), kp.clone());
        return Ok(Some(kp));
    }
    Ok(None)
}

/// #3718 — READ-ONLY lookup of the per-agent X25519 [`Keypair`]: the
/// in-memory cache, then the on-disk keystore. `Ok(None)` when no
/// `.x25519.priv` exists — this function NEVER mints. Both decrypt arms
/// of [`open_content`] use it; the seal path uses
/// [`get_or_create_keypair`].
///
/// # Errors
/// * The keypair cache mutex is poisoned (process-fatal).
/// * The key directory cannot be resolved, or the `.priv` exists but is
///   unreadable / insecurely moded (fail-closed: never silently used).
pub fn load_keypair(agent_id: &str) -> Result<Option<Keypair>> {
    let dir =
        keypair_persist_dir().context("resolving the key directory for x25519 keypair storage")?;
    load_keypair_in(agent_id, &dir)
}

/// Directory-explicit core of [`load_keypair`].
pub(crate) fn load_keypair_in(agent_id: &str, dir: &Path) -> Result<Option<Keypair>> {
    let mut guard = keypair_cache()
        .lock()
        .map_err(|e| anyhow!("encryption keypair cache mutex poisoned: {e}"))?;
    cached_or_persisted(&mut guard, agent_id, dir)
}

/// #3718 — where `agent_id`'s `.x25519.priv` is expected (for the typed
/// [`KeyAbsent`]); when the key directory itself cannot be resolved the
/// path names that fact instead of inventing a location.
fn expected_priv_path(agent_id: &str) -> PathBuf {
    match keypair_persist_dir() {
        Ok(dir) => x25519_key_paths(agent_id, &dir).1,
        Err(_) => PathBuf::from(format!(
            "<unresolvable key dir>/{agent_id}{X25519_PRIV_SUFFIX}"
        )),
    }
}

/// #3718 — build the typed absent-key error for a READ and put the
/// operator line (with the path) on the operator log. The returned error
/// renders without the path.
fn key_absent_error(agent_id: &str) -> anyhow::Error {
    let absent = KeyAbsent {
        agent_id: agent_id.to_string(),
        expected_path: expected_priv_path(agent_id),
    };
    tracing::error!(
        target: TRACING_TARGET,
        agent_id = %absent.agent_id,
        expected_path = %absent.expected_path.display(),
        class = KeyAbsent::CLASS,
        "{}",
        absent.operator_line()
    );
    anyhow::Error::new(absent)
}

/// #3718 — drop `agent_id`'s keypair from the in-memory cache so the next
/// lookup goes to disk. What a process restart does implicitly; used by
/// the key-restore flow (and its tests) so a restored `.priv` is picked up
/// without a restart. Touches nothing on disk.
pub fn evict_cached_keypair(agent_id: &str) {
    if let Ok(mut guard) = keypair_cache().lock() {
        guard.remove(agent_id);
    }
}

/// Look up the per-agent X25519 [`Keypair`] for the SEAL path, resolving
/// it from (in order) the in-memory cache, the on-disk keystore, or a
/// freshly-generated and persisted pair. Create-on-miss is legitimate
/// exactly once — the first write for an agent that has never had a key —
/// and is REFUSED when the key directory holds archived material of a
/// prior generation ([`KeyGenerationGap`], #3718). Reads use
/// [`load_keypair`], which never mints.
///
/// # Errors
/// * The keypair cache mutex is poisoned (process-fatal).
/// * The key directory cannot be resolved, or a disk read/write fails
///   (fail-closed: the caller must NOT fall back to an unpersisted key).
/// * [`KeyGenerationGap`]: archived key material exists and the live key
///   does not.
pub fn get_or_create_keypair(agent_id: &str) -> Result<Keypair> {
    let dir =
        keypair_persist_dir().context("resolving the key directory for x25519 keypair storage")?;
    get_or_create_keypair_in(agent_id, &dir)
}

/// Directory-explicit core of [`get_or_create_keypair`]. Holds the cache
/// lock across the load/generate/save so two threads racing on the same
/// fresh `agent_id` cannot persist divergent keys.
pub(crate) fn get_or_create_keypair_in(agent_id: &str, dir: &Path) -> Result<Keypair> {
    let cache = keypair_cache();
    let mut guard = cache
        .lock()
        .map_err(|e| anyhow!("encryption keypair cache mutex poisoned: {e}"))?;
    // Cache miss — prefer a persisted keypair so ciphertext written before
    // a restart stays decryptable. Only mint + persist when none exists.
    if let Some(kp) = cached_or_persisted(&mut guard, agent_id, dir)? {
        return Ok(kp);
    }
    // #3718 sibling — no live key, but a prior generation is archived here:
    // that is a LOST key, not a new agent. Minting would fork the corpus.
    let archived = archived_key_material(agent_id, dir)?;
    if !archived.is_empty() {
        let gap = KeyGenerationGap {
            agent_id: agent_id.to_string(),
            archived,
        };
        tracing::error!(
            target: TRACING_TARGET,
            agent_id = %gap.agent_id,
            archived = gap.archived.len(),
            class = KeyGenerationGap::CLASS,
            "{}",
            gap.operator_line()
        );
        return Err(anyhow::Error::new(gap));
    }
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let kp = Keypair {
        agent_id: agent_id.to_string(),
        public,
        secret,
    };
    save_keypair_to_disk(&kp, dir)?;
    guard.insert(agent_id.to_string(), kp.clone());
    Ok(kp)
}

/// H3 — derive the ChaCha20-Poly1305 key from the raw X25519 shared
/// secret via HKDF-SHA256.
///
/// Raw ECDH output is a curve point's `u`-coordinate, not a uniformly
/// distributed symmetric key. HKDF (extract-then-expand) conditions it
/// into a clean [`AEAD_KEY_LEN`]-byte key and, via the [`HKDF_INFO`]
/// domain-separation label, isolates this key space from any other use
/// of the same shared secret. Salt is `None` (the empty/all-zero salt) —
/// standard for ECDH-derived keys where there is no pre-shared random
/// salt; binding context lives in `info` (here) and the AEAD AAD.
///
/// The returned array must be zeroized by the caller once the cipher has
/// been constructed.
fn derive_aead_key(shared: &SharedSecret) -> [u8; AEAD_KEY_LEN] {
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut okm = [0u8; AEAD_KEY_LEN];
    // `expand` only errors when the requested length exceeds 255*HashLen
    // (255*32 = 8160 bytes); AEAD_KEY_LEN is far below that bound, so this
    // is infallible by construction.
    hk.expand(HKDF_INFO, &mut okm)
        .expect("HKDF expand of AEAD_KEY_LEN bytes is within the 255*HashLen limit");
    okm
}

/// H3 — associated data bound into every AEAD operation: the envelope
/// version followed by the sender's ephemeral pubkey. Authenticating
/// these header fields means an attacker cannot downgrade the version or
/// substitute a different ephemeral key without failing the AEAD tag
/// check. Both [`encrypt`] and [`decrypt`] construct the AAD identically
/// from the same fields, so a well-formed envelope always verifies.
fn envelope_aad(ephemeral_pub: &[u8; PUBKEY_LEN]) -> [u8; 1 + PUBKEY_LEN] {
    let mut aad = [0u8; 1 + PUBKEY_LEN];
    aad[0] = ENVELOPE_VERSION;
    aad[1..].copy_from_slice(ephemeral_pub);
    aad
}

/// Encrypt `content` to the given recipient X25519 public key, returning
/// a self-describing [`Envelope`].
///
/// The sender generates an ephemeral X25519 secret on every call; the
/// matching ephemeral public key is included in the envelope so the
/// recipient can derive the same shared secret. H3: the shared secret is
/// run through HKDF-SHA256 ([`derive_aead_key`]) to produce the AEAD key
/// — never used raw — and the envelope version + ephemeral pubkey are
/// bound into the AEAD associated data ([`envelope_aad`]). The derived
/// key is zeroized immediately after the cipher is built.
///
/// # Errors
/// * Returns `Err` when the underlying AEAD encrypt call fails (should
///   not happen in practice for in-memory inputs of any size; rusqlite
///   already bounds content length).
pub fn encrypt(content: &str, recipient_pk: &PublicKey) -> Result<Envelope> {
    encrypt_bytes(content.as_bytes(), recipient_pk)
}

/// Byte-oriented core of [`encrypt`]. Seals arbitrary `plaintext` bytes to
/// `recipient_pk` under the `0x02` ECDH+HKDF envelope scheme. Shared by
/// [`encrypt`] (content sealing) and the #1956 per-record DEK wrap in
/// [`seal_content_per_record`] (wrapping a DEK under the per-agent master KEK).
///
/// # Errors
/// * Returns `Err` when the underlying AEAD encrypt call fails.
pub(crate) fn encrypt_bytes(plaintext: &[u8], recipient_pk: &PublicKey) -> Result<Envelope> {
    let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(recipient_pk);

    let mut okm = derive_aead_key(&shared);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&okm));
    okm.zeroize();

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ephemeral_pub = ephemeral_public.to_bytes();
    let aad = envelope_aad(&ephemeral_pub);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| anyhow!("ChaCha20-Poly1305 encrypt failed: {e}"))?;

    Ok(Envelope {
        ephemeral_pub,
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Decrypt an [`Envelope`] using the recipient's static X25519 secret
/// key (`my_sk`). Returns the original UTF-8 plaintext.
///
/// Mirrors [`encrypt`]: derives the AEAD key from the shared secret via
/// HKDF-SHA256 and reconstructs the same version+ephemeral-pubkey AAD, so
/// any header tampering surfaces as an authentication failure.
///
/// # Errors
/// * Returns `Err` when the AEAD verification fails (tampered
///   ciphertext, swapped header, wrong recipient key, truncated nonce,
///   etc.).
/// * Returns `Err` when the decrypted bytes are not valid UTF-8 — the
///   write path always feeds `&str`, so a UTF-8 failure on read is a
///   corruption signal.
pub fn decrypt(envelope: &Envelope, my_sk: &StaticSecret) -> Result<String> {
    let plaintext = decrypt_bytes(envelope, my_sk)?;
    String::from_utf8(plaintext).context("decrypted plaintext is not valid UTF-8")
}

/// Byte-oriented core of [`decrypt`]. Recovers the raw plaintext bytes from
/// an `0x02` envelope. Shared by [`decrypt`] (content, which then enforces
/// UTF-8) and the #1956 [`unwrap_record_key`] (recovering a per-record DEK,
/// which is raw key bytes, not UTF-8).
///
/// # Errors
/// * Returns `Err` when AEAD authentication / decryption fails.
pub(crate) fn decrypt_bytes(envelope: &Envelope, my_sk: &StaticSecret) -> Result<Vec<u8>> {
    let ephemeral_public = PublicKey::from(envelope.ephemeral_pub);
    let shared = my_sk.diffie_hellman(&ephemeral_public);

    let mut okm = derive_aead_key(&shared);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&okm));
    okm.zeroize();

    let nonce = Nonce::from_slice(&envelope.nonce);
    let aad = envelope_aad(&envelope.ephemeral_pub);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|e| anyhow!("ChaCha20-Poly1305 decrypt failed (authentication): {e}"))
}

/// Env var gating at-rest encryption. Named const (v1.0.0 §5.3 cutline
/// ruling) so `crate::enterprise_federation_posture` can check the
/// certified-posture requirement `AI_MEMORY_ENCRYPT_AT_REST=1` without
/// re-declaring the env-var-name literal.
pub const ENV_ENCRYPT_AT_REST: &str = "AI_MEMORY_ENCRYPT_AT_REST";

/// Process-wide snapshot of `[encryption].at_rest = true` from config.toml,
/// seeded at boot by [`set_config_at_rest`] (Wave-2 B3). Default `false`
/// so tests and the compiled default stay encryption-off until opted in.
/// Atomic (not `OnceLock`) so tests can reset it; production seeds once
/// from `apply_startup_env` and never writes the env (the #2905 leak class).
static CONFIG_AT_REST: AtomicBool = AtomicBool::new(false);

/// Seed `[encryption].at_rest` from resolved config. Called from
/// [`crate::daemon_runtime::apply_startup_env`]. `true` opts in; `false`
/// clears a previous seed (test isolation). Does **not** `set_var` the
/// env (ERRORS-09 / #3213).
pub fn set_config_at_rest(enabled: bool) {
    CONFIG_AT_REST.store(enabled, Ordering::Relaxed);
}

/// Consult the [encryption].at_rest config flag OR the
/// `AI_MEMORY_ENCRYPT_AT_REST=1` env var. Truthy env values:
/// `1` / `true` / `yes` / `on` (case-insensitive). Used by the storage
/// write path to gate the encrypt-on-insert / decrypt-on-read branches.
///
/// Either truthy source enables encryption: the explicit `config_flag`
/// argument, the process-wide [`set_config_at_rest`] seed (config.toml),
/// or the env var. This mirrors the precedence shape of the existing
/// `AI_MEMORY_PERMISSIONS_MODE` config knob.
#[must_use]
pub fn encryption_enabled(config_flag: Option<bool>) -> bool {
    if matches!(config_flag, Some(true)) {
        return true;
    }
    if let Some(enabled) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.encryption_at_rest)
    {
        return enabled;
    }
    if CONFIG_AT_REST.load(Ordering::Relaxed) {
        return true;
    }
    matches!(
        std::env::var(ENV_ENCRYPT_AT_REST)
            .ok()
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

/// #228 Commit B — seal a memory's plaintext content for at-rest storage.
///
/// Returns `Some((envelope_bytes, placeholder))` when at-rest encryption
/// is enabled AND `content` is non-empty; `None` otherwise (the caller
/// stores `content` verbatim and leaves `encrypted_envelope` NULL — the
/// byte-identical default path). Content-only: title / tags / metadata
/// stay plaintext and are NOT routed through here.
///
/// The returned `placeholder` is the empty string — the `content` column
/// holds it while the ciphertext lives in `encrypted_envelope`. Reads
/// recover the plaintext via [`open_content`], gated on envelope
/// presence (never on [`encryption_enabled`]) so rows written while
/// encryption was on remain readable after the flag is toggled off.
///
/// Fail-closed: keypair-resolution errors propagate, and an enabled gate
/// over a memory with no `agent_id` to key encryption to is refused
/// rather than silently storing plaintext.
///
/// #2303 — the `content=""` placeholder this seals into is a storage
/// SENTINEL, not a real payload. It must NEVER wire-ship over
/// federation as-is: the federation SEND path (`memories_updated_since`
/// / `PostgresStore::list_memories_updated_since`) MUST decrypt via
/// [`open_content`] (or the row-mapper's inline decrypt) before a row
/// leaves this node, so peers always receive plaintext. If a sealed
/// placeholder ever shipped raw, the receiving `apply_remote_memory`
/// would re-seal an EMPTY string under its own key — content='' +
/// a fresh (empty) envelope, with no error anywhere: unrecoverable,
/// silent content loss. Pinned by
/// `tests/encryption_at_rest.rs::federation_send_list_updated_since_decrypts_2303`
/// (sqlite) and
/// `tests/store_parity_gaps.rs::pg_list_memories_updated_since_decrypts_for_send_2303`
/// (postgres).
///
/// # Errors
/// * Returns `Err` when encryption is enabled, `content` is non-empty,
///   but `agent_id` is empty — there is no recipient key to seal to.
/// * Returns `Err` when the per-agent keypair cannot be
///   resolved/persisted, or when the AEAD encrypt call fails.
pub(crate) fn seal_content(content: &str, agent_id: &str) -> Result<Option<(Vec<u8>, String)>> {
    if !encryption_enabled(None) || content.is_empty() {
        return Ok(None);
    }
    if agent_id.is_empty() {
        return Err(anyhow!(
            "at-rest encryption enabled but memory has no agent_id to key encryption to (fail-closed)"
        ));
    }
    // #1956 [R56] — seal under a per-record DEK wrapped by the per-agent
    // master KEK (envelope version 0x03) so the record is CRYPTO-ERASABLE
    // (destroy the wrapped DEK → ciphertext permanently unrecoverable).
    let kp = get_or_create_keypair(agent_id)?;
    let sealed = seal_content_per_record(content, &kp.public)?;
    Ok(Some((sealed, String::new())))
}

/// #1956 [R56] — seal `content` under a fresh random per-record DEK, wrap
/// the DEK under the recipient master KEK, and return the self-describing
/// `0x03` [`RECORD_ENVELOPE_VERSION`] envelope bytes for `encrypted_envelope`.
/// See [`RECORD_ENVELOPE_VERSION`] for the wire layout.
///
/// # Errors
/// * Returns `Err` when the inner AEAD seal or the DEK-wrap fails.
pub fn seal_content_per_record(content: &str, recipient_pk: &PublicKey) -> Result<Vec<u8>> {
    // 1. Fresh random per-record DEK.
    let mut dek = [0u8; RECORD_DEK_LEN];
    OsRng.fill_bytes(&mut dek);

    // 2. Seal the content under the DEK (ChaCha20-Poly1305, random nonce,
    //    scheme-version AAD).
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&dek));
    let mut inner_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut inner_nonce);
    let inner_ct = cipher
        .encrypt(
            Nonce::from_slice(&inner_nonce),
            Payload {
                msg: content.as_bytes(),
                aad: RECORD_INNER_AAD,
            },
        )
        .map_err(|e| anyhow!("per-record content seal failed: {e}"))?;

    // 3. Wrap the DEK under the recipient master KEK (reuse the 0x02 scheme).
    let wrapped = encrypt_bytes(&dek, recipient_pk)?.to_bytes();
    dek.zeroize();

    // 4. Assemble the 0x03 envelope: [ver][wrapped_len u16 BE][wrapped][nonce][ct].
    let wrapped_len = u16::try_from(wrapped.len())
        .map_err(|_| anyhow!("wrapped DEK length {} exceeds u16", wrapped.len()))?;
    let mut out = Vec::with_capacity(1 + 2 + wrapped.len() + NONCE_LEN + inner_ct.len());
    out.push(RECORD_ENVELOPE_VERSION);
    out.extend_from_slice(&wrapped_len.to_be_bytes());
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&inner_nonce);
    out.extend_from_slice(&inner_ct);
    Ok(out)
}

/// #1956 [R56] — the CRYPTO-ERASED envelope marker (`[0x04]`). Overwriting
/// a record's `encrypted_envelope` with these bytes DESTROYS the embedded
/// wrapped DEK, so the prior ciphertext is permanently unrecoverable even by
/// a holder of the master KEK. Reads of an erased envelope fail-closed via
/// [`open_content`].
#[must_use]
pub fn crypto_erase_marker() -> Vec<u8> {
    vec![ERASED_ENVELOPE_VERSION]
}

/// #1956 [R56] — is this `encrypted_envelope` one whose embedded wrapped DEK
/// can be DESTROYED to crypto-erase the record?
///
/// `true` exactly for the versions in [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`]
/// (the `0x03` per-record and the `0x05` scope envelope today). Legacy
/// `0x02` per-agent rows (content sealed directly to the shared agent key —
/// no per-record key to destroy) return `false`: they are the HONEST-LIMIT
/// case (row-delete + tombstone only, NOT crypto-erasable). An empty /
/// already-erased (`0x04`) envelope also returns `false`.
///
/// #8278 — a `0x05` scope envelope is erasable too: its per-record DEK exists
/// only wrapped inside the envelope, so the `0x04` rewrite destroys it even
/// for a holder of the namespace scope key. The version set is
/// [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`], the one source both backends read
/// (ruling R16).
#[must_use]
pub fn envelope_is_crypto_erasable(envelope_bytes: &[u8]) -> bool {
    envelope_bytes
        .first()
        .is_some_and(|version| CRYPTO_ERASABLE_ENVELOPE_VERSIONS.contains(version))
}

/// #8278 R16 (code review r2 C1) — the envelope version bytes whose per-record
/// DEK a `0x04` rewrite destroys: `0x03` per-record and `0x05` scope. The one
/// source of truth for [`envelope_is_crypto_erasable`] (SQLite) and the
/// Postgres erase predicates, so the signed erasure kind of a row never
/// depends on the backend.
pub const CRYPTO_ERASABLE_ENVELOPE_VERSIONS: [u8; 2] =
    [RECORD_ENVELOPE_VERSION, SCOPE_ENVELOPE_VERSION];

/// [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`] as SQL integers, for the Postgres
/// `get_byte(encrypted_envelope, 0) = ANY($n::int[])` erase predicates.
#[must_use]
pub fn crypto_erasable_envelope_version_codes() -> Vec<i32> {
    CRYPTO_ERASABLE_ENVELOPE_VERSIONS
        .iter()
        .map(|version| i32::from(*version))
        .collect()
}

/// #1956 [R56] — has this `encrypted_envelope` already been crypto-erased
/// (rewritten to the `0x04` marker)? A read of such a row fails-closed.
#[must_use]
pub fn envelope_is_erased(envelope_bytes: &[u8]) -> bool {
    envelope_bytes.first() == Some(&ERASED_ENVELOPE_VERSION)
}

/// #228 Commit B — decrypt an at-rest envelope back to plaintext content.
///
/// Gated by the CALLER on envelope PRESENCE (a non-NULL
/// `encrypted_envelope` BLOB / BYTEA), NOT on [`encryption_enabled`], so
/// rows written while encryption was on stay readable after the flag is
/// toggled off. The plaintext `content` column then carries the empty
/// placeholder; the recovered value here is the source of truth.
///
/// # Errors
/// * Returns `Err` when the envelope bytes don't parse (truncated /
///   unknown version), or when AEAD authentication / decryption fails
///   (tampered ciphertext, wrong recipient key). The caller maps this to
///   a fail-closed read error — never substitutes the placeholder for the
///   plaintext.
/// * Returns the typed [`KeyAbsent`] (#3718) when `agent_id` has no key on
///   disk: DISTINCT from an AEAD failure, and nothing is minted — a read
///   never creates key material.
pub(crate) fn open_content(envelope_bytes: &[u8], agent_id: &str) -> Result<String> {
    // #1956 [R56] — dispatch on the leading scheme-version byte.
    match envelope_bytes.first() {
        Some(&ERASED_ENVELOPE_VERSION) => Err(anyhow!(
            "record has been crypto-erased (envelope key destroyed); content is unrecoverable"
        )),
        Some(&RECORD_ENVELOPE_VERSION) => open_content_per_record(envelope_bytes, agent_id),
        // #8278 — a 0x05 row is bound to its memory id + namespace, which this
        // signature does not carry: refuse typed (the row stays sealed) and
        // let the caller use `open_content_bound`.
        Some(&SCOPE_ENVELOPE_VERSION) => Err(anyhow::Error::new(
            scope::ScopeEnvelopeError::BindingRequired,
        )),
        // 0x02 legacy per-agent scheme (and any other value → Envelope::from_bytes
        // rejects unknown versions with a typed error).
        _ => {
            let env = Envelope::from_bytes(envelope_bytes)?;
            // #3718 — a READ never mints: absent key => typed KeyAbsent.
            let kp = load_keypair(agent_id)?.ok_or_else(|| key_absent_error(agent_id))?;
            decrypt(&env, &kp.secret)
        }
    }
}

/// #8278 — [`open_content`] for a read path that knows the row identity. A
/// `0x05` scope envelope opens through the reader's scope-key stanza under
/// the resolved key directory ([`scope::open_content_scoped`]); every other
/// version dispatches exactly as [`open_content`] (the binding is unused by
/// `0x02` / `0x03`, and `0x04` and unknown versions still refuse typed).
///
/// # Errors
/// As [`open_content`], plus every [`scope::ScopeEnvelopeError`] and
/// [`scope::store::ScopeKeyStoreError`] refusal of the scope path.
pub fn open_content_bound(
    envelope_bytes: &[u8],
    agent_id: &str,
    binding: RecordBinding<'_>,
) -> Result<String> {
    if envelope_bytes.first() == Some(&SCOPE_ENVELOPE_VERSION) {
        scope::open_content_scoped(envelope_bytes, agent_id, binding)
    } else {
        open_content(envelope_bytes, agent_id)
    }
}

/// #1956 [R56] — recover plaintext from a per-record (`0x03`) envelope: unwrap
/// the embedded DEK with the agent master KEK, then decrypt the inner content.
fn open_content_per_record(envelope_bytes: &[u8], agent_id: &str) -> Result<String> {
    // Parse [ver][wrapped_len u16 BE][wrapped][nonce 12][ct].
    let header = 1 + 2;
    if envelope_bytes.len() < header {
        return Err(anyhow!("per-record envelope too short for header"));
    }
    let wrapped_len = usize::from(u16::from_be_bytes([envelope_bytes[1], envelope_bytes[2]]));
    let wrapped_end = header + wrapped_len;
    let nonce_end = wrapped_end + NONCE_LEN;
    if envelope_bytes.len() < nonce_end + TAG_LEN {
        return Err(anyhow!(
            "per-record envelope too short: len {} < {}",
            envelope_bytes.len(),
            nonce_end + TAG_LEN
        ));
    }
    let wrapped = &envelope_bytes[header..wrapped_end];
    let inner_nonce = &envelope_bytes[wrapped_end..nonce_end];
    let inner_ct = &envelope_bytes[nonce_end..];

    // Unwrap the DEK under the per-agent master KEK. #3718 — a READ never
    // mints: an absent key is the typed KeyAbsent, not an AEAD failure.
    let kp = load_keypair(agent_id)?.ok_or_else(|| key_absent_error(agent_id))?;
    let mut dek = unwrap_record_key(wrapped, &kp.secret)?;
    if dek.len() != RECORD_DEK_LEN {
        dek.zeroize();
        return Err(anyhow!("unwrapped DEK has wrong length"));
    }

    // Decrypt the inner content under the DEK.
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&dek));
    dek.zeroize();
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(inner_nonce),
            Payload {
                msg: inner_ct,
                aad: RECORD_INNER_AAD,
            },
        )
        .map_err(|e| anyhow!("per-record content decrypt failed (authentication): {e}"))?;
    String::from_utf8(plaintext).context("decrypted plaintext is not valid UTF-8")
}

/// #1956 [R56] — unwrap a per-record DEK from its `0x02` wrapping envelope
/// bytes using the recipient master KEK secret.
fn unwrap_record_key(wrapped: &[u8], my_sk: &StaticSecret) -> Result<Vec<u8>> {
    let env = Envelope::from_bytes(wrapped).context("parse wrapped DEK envelope")?;
    decrypt_bytes(&env, my_sk)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shared, panic-safe env isolation: `env_lock()` serialises every test that
    // touches `AI_MEMORY_ENCRYPT_AT_REST` (so none observes another's transient
    // value — the TOCTOU that leaked the at-rest gate into
    // `seal_content_returns_none_when_encryption_disabled` and reddened
    // `Check (macos-fed)` / coverage, #3301 / #2905), and `EnvGuard` restores
    // the prior value on `Drop`, including during a panic. See
    // `crate::test_support`.
    use crate::test_support::{EnvGuard, env_lock};

    /// Clear the process-wide keypair cache to model a daemon restart:
    /// the in-memory cache is gone and only the on-disk keys remain.
    fn clear_keypair_cache() {
        keypair_cache().lock().expect("cache lock").clear();
    }

    /// The one key-directory fixture for this module (#8316): a private temp
    /// dir created `0o700` (mkdir mode, no later chmod) whatever the ambient
    /// umask. `tempfile::tempdir()` on its own inherits the umask, so under
    /// `umask 0002` it comes out `0775`
    /// and the #3198 chain check correctly refuses it; the two #228 tests
    /// below used it directly and went red on every `0002` host (#8316).
    /// Delegates to the crate-wide #3705 fixture so there is a single owner.
    fn secure_tmp_key_dir() -> tempfile::TempDir {
        crate::identity::test_key_dir::private_tempdir()
    }

    #[test]
    fn decrypt_survives_keypair_cache_clear_via_disk_persistence() {
        // #228 Part 1 — the per-agent X25519 keypair persists to disk, so
        // clearing the cache (a modeled restart) still decrypts rows
        // encrypted before the restart. Without persistence the cleared
        // cache would mint a fresh key and every prior ciphertext would be
        // permanently undecryptable.
        let dir = secure_tmp_key_dir();
        let agent = "persist-restart-agent";
        let kp1 = get_or_create_keypair_in(agent, dir.path()).expect("generate + persist");
        let env = encrypt("survives a restart", &kp1.public).expect("encrypt");

        clear_keypair_cache(); // modeled restart — cache gone

        let kp2 = get_or_create_keypair_in(agent, dir.path()).expect("load from disk");
        assert!(
            kp1.secret.to_bytes() == kp2.secret.to_bytes(),
            "#228: the keypair MUST round-trip from disk after a cache clear"
        );
        let recovered = decrypt(&env, &kp2.secret).expect("decrypt after restart");
        assert_eq!(recovered, "survives a restart");
    }

    #[cfg(unix)]
    #[test]
    fn keypair_disk_load_refuses_world_readable_private_key() {
        // #228 Part 1 — load-time mode-bit enforcement (Unix): a loosened
        // `.x25519.priv` is refused, not silently used (mirrors the
        // Ed25519 keystore's S4-LOW1 guard).
        use std::os::unix::fs::PermissionsExt;
        let dir = secure_tmp_key_dir();
        let agent = "lax-mode-agent";
        let _kp = get_or_create_keypair_in(agent, dir.path()).expect("persist");
        clear_keypair_cache();
        let priv_path = dir.path().join(format!("{agent}{X25519_PRIV_SUFFIX}"));
        std::fs::set_permissions(&priv_path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen priv mode");
        let err = get_or_create_keypair_in(agent, dir.path())
            .expect_err("a world-readable .priv must be refused");
        assert!(
            format!("{err}").contains("insecure mode"),
            "unexpected error: {err}"
        );
    }

    /// #8316 — the fixture directory is `0o700` even when the process umask
    /// is `0002`, and the loader accepts it. Pins the fix for the two tests
    /// above: under `umask 0002` a bare `tempfile::tempdir()` is `0775`, the
    /// #3198 chain check refuses it, and both tests went red for the wrong
    /// reason. The umask is process-wide, so it is set ONLY in a re-launched
    /// child copy of this test binary running this one test (the pattern of
    /// `journal_spool_creation_is_private_with_permissive_umask`); the
    /// multi-threaded parent never changes its own umask, so no sibling test
    /// can observe it (#8331 class).
    #[cfg(unix)]
    #[test]
    fn keypair_fixture_dir_is_0700_under_umask_0002_8316() {
        use std::os::unix::fs::PermissionsExt;

        const ROLE_ENV: &str = "AI_MEMORY_TEST_KEYPAIR_UMASK_ROLE";
        const MARKER_ENV: &str = "AI_MEMORY_TEST_KEYPAIR_UMASK_MARKER";
        const TEST_PATH: &str =
            "encryption::tests::keypair_fixture_dir_is_0700_under_umask_0002_8316";

        let mode_of = |path: &std::path::Path| {
            std::fs::metadata(path)
                .expect("stat dir")
                .permissions()
                .mode()
                & 0o777
        };

        if std::env::var_os(ROLE_ENV).is_some() {
            // Child: a single-test process, so the umask change has no sibling.
            // SAFETY: `umask` has no preconditions, cannot fail and only sets
            // this process's file-mode creation mask.
            unsafe {
                libc::umask(0o002);
            }
            let control = tempfile::tempdir().expect("control tempdir");
            assert_eq!(
                mode_of(control.path()),
                0o775,
                "#8316 precondition: umask 0002 is in force, so a bare tempdir is 0775 \
                 (a failure here means the temp parent carries a POSIX default ACL \
                 that overrides the umask, not that the fixture is wrong)"
            );
            let dir = secure_tmp_key_dir();
            assert_eq!(
                mode_of(dir.path()),
                0o700,
                "#8316: the fixture dir must be 0700 whatever the umask"
            );
            let agent = "umask-0002-agent-8316";
            let minted = get_or_create_keypair_in(agent, dir.path())
                .expect("#8316: mint + persist into a fixture dir created under umask 0002");
            clear_keypair_cache();
            let loaded = load_keypair_in(agent, dir.path())
                .expect("#8316: the #3198 chain check accepts the 0700 fixture dir")
                .expect("#8316: the persisted keypair is found");
            assert!(
                minted.secret.to_bytes() == loaded.secret.to_bytes(),
                "#8316: the keypair round-trips from a fixture dir created under umask 0002"
            );
            let marker = std::env::var_os(MARKER_ENV).expect("marker path");
            std::fs::write(marker, b"ran").expect("write child-ran marker");
            return;
        }

        let sandbox = crate::test_support::TestSandbox::new();
        let marker = sandbox.work().join("child-ran");
        let output = crate::test_support::SandboxedTestChild::new(
            "encryption::umask_0002_child_8316",
            &sandbox,
        )
        .args(["--exact", TEST_PATH, "--nocapture"])
        .env(ROLE_ENV, "child")
        .env(MARKER_ENV, &marker)
        .run_bounded(crate::test_support::TEST_CHILD_TIMEOUT, TEST_PATH)
        .expect("re-launch the test binary");
        assert!(
            output.status.success(),
            "#8316: the umask-0002 child run failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            marker.exists(),
            "#8316: the child must run the test body, not match zero tests"
        );
    }

    #[test]
    fn keypair_round_trip_returns_same_secret() {
        // Cache-hit path: second call returns the same secret material.
        let agent = "test-agent-roundtrip";
        let a = get_or_create_keypair(agent).expect("first generate");
        let b = get_or_create_keypair(agent).expect("second fetch");
        assert_eq!(a.public.as_bytes(), b.public.as_bytes());
        assert!(
            a.secret.to_bytes() == b.secret.to_bytes(),
            "the cached keypair keeps the same secret"
        );
    }

    #[test]
    fn keypair_distinct_for_distinct_agents() {
        let a = get_or_create_keypair("agent-a").expect("a");
        let b = get_or_create_keypair("agent-b").expect("b");
        assert_ne!(a.public.as_bytes(), b.public.as_bytes());
    }

    #[test]
    fn agent_encryption_key_fingerprint_absent_then_stable_after_create() {
        let agent = "fingerprint-3344-agent";
        let absent = agent_encryption_key_fingerprint(agent);
        assert!(
            absent.starts_with("absent:"),
            "missing key material fingerprints as absent, got {absent}"
        );
        let _kp = get_or_create_keypair(agent).expect("create");
        let present = agent_encryption_key_fingerprint(agent);
        assert_eq!(present.len(), 32, "sha256[..16] hex is 32 chars");
        assert!(!present.starts_with("absent:"));
        assert_eq!(
            present,
            agent_encryption_key_fingerprint(agent),
            "fingerprint is stable for the same key"
        );
    }

    #[test]
    fn encrypt_decrypt_round_trip_recovers_plaintext() {
        let kp = get_or_create_keypair("roundtrip-agent").expect("keypair");
        let plaintext = "hello world — encryption substrate MVP";
        let env = encrypt(plaintext, &kp.public).expect("encrypt");
        let recovered = decrypt(&env, &kp.secret).expect("decrypt");
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn envelope_wire_format_round_trips() {
        let kp = get_or_create_keypair("envelope-bytes").expect("kp");
        let env = encrypt("payload bytes", &kp.public).expect("encrypt");
        let bytes = env.to_bytes();
        let parsed = Envelope::from_bytes(&bytes).expect("parse");
        assert_eq!(env.ephemeral_pub, parsed.ephemeral_pub);
        assert_eq!(env.nonce, parsed.nonce);
        assert_eq!(env.ciphertext, parsed.ciphertext);
        // And the round-tripped envelope decrypts.
        let recovered = decrypt(&parsed, &kp.secret).expect("decrypt parsed");
        assert_eq!(recovered, "payload bytes");
    }

    #[test]
    fn envelope_parse_rejects_short_buffer() {
        assert!(Envelope::from_bytes(&[]).is_err());
        assert!(Envelope::from_bytes(&[0x01; 10]).is_err());
    }

    #[test]
    fn envelope_parse_rejects_unknown_version() {
        let mut bad = vec![0xFF];
        bad.extend_from_slice(&[0u8; PUBKEY_LEN + NONCE_LEN + TAG_LEN + 1]);
        assert!(Envelope::from_bytes(&bad).is_err());
    }

    #[test]
    fn decrypt_with_wrong_secret_fails() {
        let kp_alice = get_or_create_keypair("alice-wrong-key").expect("alice");
        let kp_eve = get_or_create_keypair("eve-wrong-key").expect("eve");
        let env = encrypt("secret-for-alice", &kp_alice.public).expect("encrypt");
        // Eve cannot decrypt Alice's payload — AEAD authentication fails.
        assert!(decrypt(&env, &kp_eve.secret).is_err());
    }

    #[test]
    fn decrypt_with_tampered_ciphertext_fails() {
        let kp = get_or_create_keypair("tamper-detect").expect("kp");
        let mut env = encrypt("dont change this", &kp.public).expect("encrypt");
        // Flip a bit in the ciphertext — AEAD authentication catches it.
        env.ciphertext[0] ^= 0x01;
        assert!(decrypt(&env, &kp.secret).is_err());
    }

    // --- v0.7.0 H3 — HKDF key derivation + AAD header binding ---

    #[test]
    fn hkdf_derived_key_is_deterministic_and_differs_from_raw_shared_secret() {
        // Same shared secret -> same derived key (decrypt must reproduce
        // the encrypt-side key), but the derived key must NOT equal the
        // raw X25519 output — proving HKDF actually conditions the secret
        // rather than passing it through.
        let alice = get_or_create_keypair("h3-hkdf-alice").expect("alice");
        let bob = get_or_create_keypair("h3-hkdf-bob").expect("bob");
        let shared_a = alice.secret.diffie_hellman(&bob.public);
        let shared_b = bob.secret.diffie_hellman(&alice.public);
        // ECDH symmetry precondition.
        assert!(
            shared_a.as_bytes() == shared_b.as_bytes(),
            "ECDH symmetry: both sides derive the same shared secret"
        );

        let key1 = derive_aead_key(&shared_a);
        let key2 = derive_aead_key(&shared_b);
        assert!(key1 == key2, "HKDF derivation must be deterministic");
        assert_eq!(key1.len(), AEAD_KEY_LEN);
        assert!(
            key1.as_slice() != shared_a.as_bytes(),
            "derived key must not be the raw shared secret (HKDF must transform it)"
        );
    }

    #[test]
    fn envelope_aad_binds_version_and_ephemeral_pub() {
        let pubkey = [7u8; PUBKEY_LEN];
        let aad = envelope_aad(&pubkey);
        assert_eq!(aad.len(), 1 + PUBKEY_LEN);
        assert_eq!(aad[0], ENVELOPE_VERSION, "AAD[0] must pin the version");
        assert_eq!(&aad[1..], &pubkey, "AAD tail must be the ephemeral pubkey");
    }

    #[test]
    fn decrypt_fails_when_ephemeral_pub_swapped() {
        // Swapping the envelope's ephemeral pubkey for another valid one
        // must fail: it both changes the ECDH shared secret AND breaks the
        // AAD binding. No silent plaintext recovery.
        let kp = get_or_create_keypair("h3-aad-swap").expect("kp");
        let mut env = encrypt("aad-bound payload", &kp.public).expect("encrypt");
        let other = get_or_create_keypair("h3-aad-swap-other").expect("other");
        env.ephemeral_pub = other.public.to_bytes();
        assert!(
            decrypt(&env, &kp.secret).is_err(),
            "a swapped ephemeral pubkey must fail AEAD authentication"
        );
    }

    #[test]
    fn envelope_version_is_the_hkdf_aad_scheme() {
        // Pin the scheme marker so an accidental revert to the raw-DH MVP
        // (0x01) is caught: the on-the-wire version byte must be 0x02.
        let kp = get_or_create_keypair("h3-version-pin").expect("kp");
        let env = encrypt("scheme marker", &kp.public).expect("encrypt");
        assert_eq!(ENVELOPE_VERSION, 0x02);
        assert_eq!(env.to_bytes()[0], 0x02, "wire version byte must be 0x02");
    }

    #[test]
    fn encryption_enabled_config_flag_wins() {
        // Serialise against sibling env-mutating tests; `env` restores the
        // prior value on Drop (panic-safe), so this can never leak the at-rest
        // gate into a sibling test (#3301, #2905 class).
        let _lock = env_lock();
        let env = EnvGuard::capture(ENV_ENCRYPT_AT_REST);
        env.unset();
        set_config_at_rest(false);
        assert!(encryption_enabled(Some(true)));
        assert!(!encryption_enabled(Some(false)));
        assert!(!encryption_enabled(None));
        env.set("1");
        assert!(encryption_enabled(None));
        assert!(encryption_enabled(Some(true)));
        // `env` restores `AI_MEMORY_ENCRYPT_AT_REST` on Drop.
        set_config_at_rest(false);
    }

    #[test]
    fn encryption_enabled_config_toml_seed_opts_in_b3() {
        // Wave-2 B3 — `[encryption].at_rest = true` must opt in without
        // exporting the env (the #2905 leak class).
        let _lock = env_lock();
        let env = EnvGuard::capture(ENV_ENCRYPT_AT_REST);
        env.unset();
        set_config_at_rest(false);
        assert!(!encryption_enabled(None));
        set_config_at_rest(true);
        assert!(encryption_enabled(None), "config seed must opt in");
        assert!(
            std::env::var(ENV_ENCRYPT_AT_REST).is_err(),
            "config seed must not export {ENV_ENCRYPT_AT_REST}"
        );
        set_config_at_rest(false);
        assert!(!encryption_enabled(None), "clearing the seed must opt out");
    }

    // --- #228 Commit B — seal_content / open_content helpers ---

    #[test]
    fn seal_content_returns_none_when_encryption_disabled() {
        // #228 Commit B — the default (encryption-off) path: seal_content
        // is a no-op so the caller stores content verbatim with a NULL
        // envelope (byte-identical to pre-wiring behaviour). This test is
        // hermetic — it never sets the env var, relying on the default
        // disabled gate. Hold `env_lock()` for the whole body so a sibling
        // env-mutating test cannot flip the at-rest gate ON between the
        // `encryption_enabled(None)` check and the `seal_content` call below
        // — the TOCTOU that reddened `Check (macos-fed)` / coverage (#3301,
        // #2905 class). The remaining ambient-env skip guards the case where
        // the process was launched with the var already set.
        let _lock = env_lock();
        if encryption_enabled(None) {
            // Another test left the var set in this process; skip rather
            // than assert a false negative. The env-guarded integration
            // suite (tests/encryption_at_rest.rs) covers the enabled path.
            return;
        }
        let sealed = seal_content("plaintext content", "agent-seal-off").expect("seal");
        assert!(
            sealed.is_none(),
            "encryption disabled => seal_content must return None (verbatim store)"
        );
    }

    #[test]
    fn open_content_round_trips_via_process_test_key() {
        // #228 Commit B — open_content recovers the plaintext from an
        // envelope sealed to the agent's per-process test keypair.
        // open_content resolves the agent key through
        // `get_or_create_keypair`, which in cfg(test) reads the
        // process-wide ephemeral test key dir. To stay hermetic we:
        //   1. populate the cache for the agent (first call mints+caches),
        //   2. build the envelope with THAT keypair's public key,
        //   3. assert open_content(bytes, agent) recovers the plaintext.
        let agent = "open-content-roundtrip-agent";
        let kp = get_or_create_keypair(agent).expect("seed keypair");
        let plaintext = "round-trip via open_content — #228 Commit B";
        let env = encrypt(plaintext, &kp.public).expect("encrypt");
        let bytes = env.to_bytes();
        let recovered = open_content(&bytes, agent).expect("open_content");
        assert_eq!(recovered, plaintext);
    }

    // --- #1956 [R56] — per-record DEK envelope + crypto-erase ---

    #[test]
    fn per_record_envelope_round_trips_via_open_content() {
        // #1956 — a 0x03 per-record envelope decrypts back to the plaintext
        // via the agent master KEK (open_content dispatches on the version byte).
        let agent = "r56-per-record-roundtrip";
        let kp = get_or_create_keypair(agent).expect("keypair");
        let plaintext = "per-record DEK sealed content — #1956";
        let sealed = seal_content_per_record(plaintext, &kp.public).expect("seal");
        assert_eq!(
            sealed[0], RECORD_ENVELOPE_VERSION,
            "must be a 0x03 envelope"
        );
        assert!(envelope_is_crypto_erasable(&sealed));
        let recovered = open_content(&sealed, agent).expect("open");
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn crypto_erase_makes_per_record_ciphertext_unrecoverable() {
        // #1956 CORE PROPERTY — destroying the wrapped DEK (rewriting the
        // envelope to the 0x04 marker) makes the prior ciphertext permanently
        // unrecoverable, even with the correct agent master KEK in hand.
        let agent = "r56-crypto-erase";
        let kp = get_or_create_keypair(agent).expect("keypair");
        let sealed = seal_content_per_record("secret to be shredded", &kp.public).expect("seal");
        // Pre-erase: readable.
        assert!(open_content(&sealed, agent).is_ok());
        // Erase: overwrite with the destroy marker.
        let erased = crypto_erase_marker();
        assert!(envelope_is_erased(&erased));
        assert!(!envelope_is_crypto_erasable(&erased));
        // Post-erase: fail-closed, unrecoverable — even the KEK holder cannot read it.
        let err = open_content(&erased, agent).expect_err("erased envelope must not open");
        assert!(
            format!("{err}").contains("crypto-erased"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn legacy_v2_envelope_is_not_crypto_erasable_but_still_readable() {
        // #1956 HONEST-LIMIT — a legacy 0x02 per-agent envelope has NO
        // per-record key to destroy, so it is NOT crypto-erasable; it stays
        // readable (open_content routes it through the legacy path).
        let agent = "r56-legacy-v2";
        let kp = get_or_create_keypair(agent).expect("keypair");
        let legacy = encrypt("legacy per-agent sealed", &kp.public)
            .expect("encrypt")
            .to_bytes();
        assert_eq!(legacy[0], ENVELOPE_VERSION);
        assert!(
            !envelope_is_crypto_erasable(&legacy),
            "0x02 legacy rows are NOT per-record crypto-erasable"
        );
        let recovered = open_content(&legacy, agent).expect("legacy still opens");
        assert_eq!(recovered, "legacy per-agent sealed");
    }

    #[test]
    fn crypto_erasable_predicate_rejects_empty_and_erased() {
        assert!(!envelope_is_crypto_erasable(&[]));
        assert!(!envelope_is_crypto_erasable(&crypto_erase_marker()));
        assert!(!envelope_is_erased(&[]));
    }

    #[test]
    fn seal_content_produces_per_record_envelope_when_enabled() {
        // #1956 — the storage-facing seal_content helper now emits 0x03
        // envelopes when at-rest encryption is enabled. Serialise against
        // sibling env-mutating tests; `env` restores the prior value on Drop
        // (panic-safe), so a panic mid-body cannot leak the at-rest gate into
        // a sibling test (#3301, #2905 class).
        let _lock = env_lock();
        let env = EnvGuard::capture(ENV_ENCRYPT_AT_REST);
        env.set("1");
        let sealed = seal_content("hello per-record", "r56-seal-enabled").expect("seal");
        let (bytes, placeholder) = sealed.expect("encryption enabled => Some");
        assert_eq!(placeholder, "");
        assert_eq!(bytes[0], RECORD_ENVELOPE_VERSION);
        assert!(envelope_is_crypto_erasable(&bytes));
    }

    // ----- #3718 — a read never mints ---------------------------------

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .expect("list")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// `load_keypair_in` is read-only: a missing key is `Ok(None)` and the
    /// directory stays empty; the seal path mints once and the read-only
    /// path then finds it.
    #[test]
    fn load_keypair_in_never_mints_3718() {
        let dir = secure_tmp_key_dir();
        let agent = format!("unit-3718-load-{}", uuid::Uuid::new_v4().simple());
        assert!(
            load_keypair_in(&agent, dir.path())
                .expect("read-only")
                .is_none()
        );
        assert!(
            names(dir.path()).is_empty(),
            "a read-only lookup wrote nothing"
        );
        let minted = get_or_create_keypair_in(&agent, dir.path()).expect("seal path mints once");
        assert_eq!(names(dir.path()).len(), 2, "pub + priv");
        let found = load_keypair_in(&agent, dir.path())
            .expect("read-only")
            .expect("now present");
        assert_eq!(found.public.as_bytes(), minted.public.as_bytes());
        // Evicting the cache sends the next lookup to disk — still no mint.
        evict_cached_keypair(&agent);
        std::fs::remove_file(dir.path().join(format!("{agent}{X25519_PRIV_SUFFIX}")))
            .expect("delete priv");
        assert!(
            load_keypair_in(&agent, dir.path())
                .expect("read-only")
                .is_none()
        );
        assert_eq!(
            names(dir.path()),
            vec![format!("{agent}{X25519_PUB_SUFFIX}")]
        );
    }

    /// The seal path refuses to mint over archived material of a prior
    /// generation; the caller-facing rendering carries the class and never
    /// a path, the operator line carries every archived path.
    #[test]
    fn get_or_create_refuses_over_archived_material_3718() {
        let dir = secure_tmp_key_dir();
        let agent = format!("unit-3718-gap-{}", uuid::Uuid::new_v4().simple());
        let archived = dir
            .path()
            .join(format!("{agent}{X25519_PUB_SUFFIX}.1757000000"));
        std::fs::write(&archived, [1u8; 32]).expect("plant archive");
        let err = get_or_create_keypair_in(&agent, dir.path())
            .expect_err("archived material + no live key refuses the mint");
        let gap = key_generation_gap(&err).expect("typed KeyGenerationGap");
        assert_eq!(gap.archived, vec![archived.clone()]);
        let caller = format!("{err}");
        assert!(caller.contains(KeyGenerationGap::CLASS) && caller.contains(&agent));
        assert!(!caller.contains(&dir.path().display().to_string()));
        assert!(
            gap.operator_line()
                .contains(&archived.display().to_string())
        );
        assert_eq!(
            names(dir.path()),
            vec![archived.file_name().unwrap().to_string_lossy().into_owned()],
            "nothing minted"
        );
        assert!(
            load_keypair_in(&agent, dir.path())
                .expect("read-only")
                .is_none()
        );
    }

    /// `KeyAbsent` renders the class to a caller and the path only in the
    /// operator line; `read_failure_detail` never says "decrypt failed" for
    /// it.
    #[test]
    fn key_absent_renders_class_to_caller_and_path_to_operator_3718() {
        let absent = KeyAbsent {
            agent_id: "unit-3718-agent".to_string(),
            expected_path: PathBuf::from("/keys/unit-3718-agent.x25519.priv"),
        };
        let caller = absent.to_string();
        assert!(caller.contains(KeyAbsent::CLASS) && caller.contains("unit-3718-agent"));
        assert!(caller.contains(ISSUE_TAG));
        assert!(
            !caller.contains("/keys/"),
            "no path to the caller: {caller}"
        );
        let op = absent.operator_line();
        assert!(
            op.contains("/keys/unit-3718-agent.x25519.priv") && op.contains("NOTHING was minted")
        );
        let err = anyhow::Error::new(absent.clone());
        assert_eq!(key_absent(&err), Some(&absent));
        let detail = read_failure_detail(&err);
        assert!(detail.starts_with(KeyAbsent::CLASS) && !detail.contains("decrypt failed"));
        let aead = anyhow!("per-record content decrypt failed (authentication): aead::Error");
        assert!(read_failure_detail(&aead).starts_with("decrypt failed: "));
    }

    /// The `///` block directly above the first line of `text` that starts
    /// with `anchor` (attribute lines skipped), joined with single spaces.
    fn doc_block_before(text: &str, anchor: &str) -> Option<String> {
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|line| line.trim_start().starts_with(anchor))?;
        let mut doc: Vec<&str> = Vec::new();
        for line in lines[..at].iter().rev() {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix("///") {
                doc.push(rest.trim());
            } else if !trimmed.starts_with("#[") {
                break;
            }
        }
        doc.reverse();
        (!doc.is_empty()).then(|| doc.join(" "))
    }

    /// #8278 (code r4 R4-F1, security r4 S4): every doc comment that describes
    /// the crypto-erase scope names the SSOT
    /// [`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`] (0x03 and 0x05 today) instead of
    /// describing one version byte as the whole erasable set.
    #[test]
    fn doc_erase_scope_names_erasable_versions_8278() {
        const SSOT: &str = "CRYPTO_ERASABLE_ENVELOPE_VERSIONS";
        const SINGLE_VERSION_PHRASES: [&str; 4] = [
            "only 0x03",
            "0x03 only",
            "0x03 envelopes only",
            "only for the 0x03",
        ];
        let sites: [(&str, &str, &[&str]); 3] = [
            (
                "src/encryption/mod.rs",
                include_str!("mod.rs"),
                &[
                    "pub const RECORD_ENVELOPE_VERSION",
                    "pub const ERASED_ENVELOPE_VERSION",
                    "pub fn envelope_is_crypto_erasable",
                ],
            ),
            (
                "src/store/postgres_parity.rs",
                include_str!("../store/postgres_parity.rs"),
                &["pub(crate) async fn evict_tombstone_and_erase_in_tx"],
            ),
            (
                "src/store/postgres/erasure.rs",
                include_str!("../store/postgres/erasure.rs"),
                &[
                    "pub(super) const SQL_CRYPTO_ERASE_ENVELOPE_BY_ID",
                    "pub(super) async fn pg_tombstone_and_erase_in_tx",
                ],
            ),
        ];
        for (file, text, anchors) in sites {
            for anchor in anchors {
                let doc = doc_block_before(text, anchor)
                    .unwrap_or_else(|| panic!("{file}: no doc comment above `{anchor}`"));
                assert!(
                    doc.contains(SSOT),
                    "{file}: the doc of `{anchor}` describes crypto erase and must name {SSOT}"
                );
                let flat = doc.to_lowercase().replace('`', "");
                for phrase in SINGLE_VERSION_PHRASES {
                    assert!(
                        !flat.contains(phrase),
                        "{file}: the doc of `{anchor}` says `{phrase}`"
                    );
                }
            }
        }
    }

    /// Stems that mark a doc as describing the crypto-erase scope, matched on
    /// the lowercased text: `crypto-eras` covers crypto-erase, crypto-erasable
    /// and crypto-erasure; `crypto eras` the spaced forms; `crypto_eras` the
    /// identifiers (`envelope_is_crypto_erasable`,
    /// `CRYPTO_ERASABLE_ENVELOPE_VERSIONS`); `cryptographic eras` the long
    /// form (#8315, REVIEW-8323-code-r1 F2, REVIEW-8323-security-r1 L1).
    const DOCS_CENSUS_ERASE_PHRASES: [&str; 4] = [
        "crypto-eras",
        "crypto eras",
        "crypto_eras",
        "cryptographic eras",
    ];
    /// Dated adjudication records describe a past tree and are skipped.
    const DOCS_CENSUS_DATED_RECORDS: [&str; 2] = ["docs/reviews/", "docs/audit/"];
    /// The doc the census must always reach inside a real checkout.
    const DOCS_CENSUS_ERASE_DOC: &str = "docs/security/crypto-erase.md";
    /// Appended to every skip reason: what the census needs to run.
    const DOCS_CENSUS_SKIP_REASON: &str = "the docs census needs a git checkout of this crate and a runnable `git` (a crates.io package or a vendored tree has no tracked docs/ tree)";
    /// Skip-table row 1: the crate root has no `.git`.
    const DOCS_CENSUS_NO_DOT_GIT: &str = "no .git in the crate root";
    /// Skip-table row 2: the `git` binary could not be started.
    const DOCS_CENSUS_GIT_NOT_RUN: &str = "`git` could not run";
    /// Skip-table row 3: `git rev-parse --show-toplevel` exited non-zero.
    const DOCS_CENSUS_TOPLEVEL_FAILED: &str = "`git rev-parse --show-toplevel` failed";
    /// Skip-table row 4: git resolves the crate root to another toplevel.
    const DOCS_CENSUS_FOREIGN_TOPLEVEL: &str = "the git toplevel is another tree";
    /// The panic prefix of every skip-table row under `CI`.
    const DOCS_CENSUS_CI_SET: &str = "CI is set";

    /// What one census run found: the docs it covered and the docs that
    /// describe crypto erase without listing every erasable byte.
    struct DocsCensus {
        census: Vec<String>,
        failures: Vec<String>,
    }

    /// Run `git <args>` in `root` with the repository-selecting environment
    /// removed, so a hook-set `GIT_DIR` cannot redirect the census.
    fn docs_census_git(
        root: &std::path::Path,
        args: &[&str],
    ) -> std::io::Result<std::process::Output> {
        docs_census_git_on(root, args, None)
    }

    /// [`docs_census_git`] with an optional child `PATH`: `Some(dir)` makes
    /// the child search only `dir` for `git`, so a test runs the "no `git`
    /// binary" row of the skip table without touching this process's
    /// environment.
    #[expect(
        clippy::disallowed_methods,
        reason = "runs the system tool git, a binary not built from this repo, so outside the #10176 isolation gate"
    )]
    fn docs_census_git_on(
        root: &std::path::Path,
        args: &[&str],
        path: Option<&std::ffi::OsStr>,
    ) -> std::io::Result<std::process::Output> {
        let mut git = std::process::Command::new("git");
        git.args(args)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE");
        if let Some(path) = path {
            git.env("PATH", path);
        }
        git.output()
    }

    /// Whether the `CI` environment variable is set (any value).
    fn docs_census_ci() -> bool {
        std::env::var_os("CI").is_some()
    }

    /// The #8315 row-4 census over the tracked docs of the checkout at
    /// `root`, reading the `CI` environment variable (see
    /// [`docs_census_skip`] for the skip rules).
    fn docs_census_8315(root: &std::path::Path) -> Result<DocsCensus, String> {
        docs_census_8315_with(root, docs_census_ci())
    }

    /// The ONE skip rule of the docs census, and its truth table. Every
    /// tree the census cannot judge goes through this helper, so the rule
    /// and the comments cannot disagree again (REVIEW-8323-code-r3 F2,
    /// REVIEW-8323-security-r3 L1, ERRORS-08):
    ///
    /// | tree at the crate root                          | `CI` unset    | `CI` set |
    /// |-------------------------------------------------|---------------|----------|
    /// | 1. no `.git`                                    | skip          | panic    |
    /// | 2. `.git` present, `git` binary cannot start    | skip          | panic    |
    /// | 3. `.git` present, `git rev-parse` fails        | skip          | panic    |
    /// | 4. git toplevel is another tree                 | skip          | panic    |
    /// | 5. checkout of this crate, erase doc missing    | panic         | panic    |
    /// | 6. checkout of this crate, `git ls-files` fails | panic         | panic    |
    /// | 7. checkout of this crate, erase doc present    | census (`Ok`) | census   |
    ///
    /// Rows 1-4 call this helper: with `ci` false it returns the skip
    /// reason (`why` plus [`DOCS_CENSUS_SKIP_REASON`]) and the test prints
    /// one `skipped:` line; with `ci` true it panics with
    /// [`DOCS_CENSUS_CI_SET`], because a skip line is invisible in a passing
    /// test's output (REVIEW-8323-security-r2 INFO-1) and a CI tree with no
    /// checkout must not pass silently. Rows 5-7 never skip. The tests that
    /// build a checkout with `git init` apply row 2 the same way
    /// ([`docs_census_git_init`]).
    ///
    /// decision: one rule for rows 1-4 (skip without `CI`, fail with `CI`)
    /// over a per-row rule, because a packaged crate still skips on a
    /// developer machine while a CI tree that is not a checkout of this crate
    /// fails, and one table is all a reader has to check.
    fn docs_census_skip(ci: bool, why: &str) -> String {
        assert!(
            !ci,
            "{DOCS_CENSUS_CI_SET} but the docs census cannot run: {why}"
        );
        format!("{why}; {DOCS_CENSUS_SKIP_REASON}")
    }

    /// The census with an explicit `ci` flag; rows of the skip table in
    /// [`docs_census_skip`]. Both `.md` and `.html` files are read:
    /// `docs/encryption.html` is a full page about the envelope, not a
    /// redirect shell (REVIEW-8323-code-r2 F2).
    ///
    /// decision: count `.html` over exclude it because the page that
    /// describes the envelope is authored prose that can drift like the
    /// markdown, and the census is 3 docs with 0 failures both before and
    /// after the filter change (REVIEW-8323-code-r2 F2).
    fn docs_census_8315_with(root: &std::path::Path, ci: bool) -> Result<DocsCensus, String> {
        docs_census_8315_on(root, ci, None)
    }

    /// [`docs_census_8315_with`] with an optional child `PATH` for `git`
    /// (see [`docs_census_git_on`]). It decides first whether `root` is a
    /// checkout of this crate (rows 1-4), then requires the erase doc (row
    /// 5) and the listing (row 6), then runs the census (row 7).
    fn docs_census_8315_on(
        root: &std::path::Path,
        ci: bool,
        path: Option<&std::ffi::OsStr>,
    ) -> Result<DocsCensus, String> {
        if !root.join(".git").exists() {
            return Err(docs_census_skip(ci, DOCS_CENSUS_NO_DOT_GIT));
        }
        let toplevel = match docs_census_git_on(root, &["rev-parse", "--show-toplevel"], path) {
            Ok(out) if out.status.success() => {
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            }
            Ok(_) => return Err(docs_census_skip(ci, DOCS_CENSUS_TOPLEVEL_FAILED)),
            Err(e) => {
                return Err(docs_census_skip(
                    ci,
                    &format!("{DOCS_CENSUS_GIT_NOT_RUN}: {e}"),
                ));
            }
        };
        match (
            std::fs::canonicalize(&toplevel),
            std::fs::canonicalize(root),
        ) {
            (Ok(top), Ok(here)) if top == here => {}
            _ => return Err(docs_census_skip(ci, DOCS_CENSUS_FOREIGN_TOPLEVEL)),
        }
        assert!(
            root.join(DOCS_CENSUS_ERASE_DOC).is_file(),
            "inside a git checkout the census must reach {DOCS_CENSUS_ERASE_DOC}, but it is missing or not a file"
        );
        let listing = docs_census_git_on(root, &["ls-files", "-z", "--", "docs"], path)
            .expect("run `git ls-files -z -- docs`");
        assert!(
            listing.status.success(),
            "`git ls-files -z -- docs` failed: {}",
            String::from_utf8_lossy(&listing.stderr)
        );
        let stdout = String::from_utf8_lossy(&listing.stdout);
        let bytes: Vec<String> = CRYPTO_ERASABLE_ENVELOPE_VERSIONS
            .iter()
            .map(|version| format!("0x{version:02x}"))
            .collect();
        let mut census: Vec<String> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        for rel in stdout.split('\0').filter(|rel| !rel.is_empty()) {
            if !(rel.ends_with(".md") || rel.ends_with(".html"))
                || DOCS_CENSUS_DATED_RECORDS
                    .iter()
                    .any(|dir| rel.starts_with(dir))
            {
                continue;
            }
            let text = std::fs::read_to_string(root.join(rel))
                .unwrap_or_else(|e| panic!("{rel}: read: {e}"));
            let flat = text.to_lowercase();
            if !DOCS_CENSUS_ERASE_PHRASES
                .iter()
                .any(|phrase| flat.contains(phrase))
                || !bytes.iter().any(|byte| flat.contains(byte.as_str()))
            {
                continue;
            }
            census.push(rel.to_string());
            let missing: Vec<&str> = bytes
                .iter()
                .filter(|byte| !flat.contains(byte.as_str()))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                failures.push(format!(
                    "{rel}: describes crypto erase but does not list {}",
                    missing.join(", ")
                ));
            }
        }
        Ok(DocsCensus { census, failures })
    }

    /// #8315 (row 4): every tracked markdown or html doc that describes the
    /// crypto-erase scope lists every erasable envelope version byte the code
    /// reports ([`CRYPTO_ERASABLE_ENVELOPE_VERSIONS`]), so an erase-describing
    /// doc anywhere under `docs/` that names one byte as the whole set is
    /// caught, not only the six anchors of
    /// [`doc_erase_scope_names_erasable_versions_8278`]. The census is
    /// `git ls-files -z -- docs` (tracked files, no committed list to rot): a
    /// doc is in scope when it mentions crypto erase AND names at
    /// least one erasable byte (a doc that names no byte makes no claim about
    /// the set). Dated adjudication records under `docs/reviews/` and
    /// `docs/audit/` describe a past tree and are skipped, the exclusion
    /// `scripts/check-docs-vs-ssot.sh` applies to the same directories. Tracked
    /// `.md` and `.html` files are read (`docs/encryption.html` is a full page
    /// about the envelope). The skip rules are the truth table in
    /// [`docs_census_skip`]: a tree the census cannot judge (no `.git`, no
    /// runnable `git`, a failing `git rev-parse`, another git toplevel)
    /// prints one `skipped: <reason>` line and returns when `CI` is unset,
    /// and fails when `CI` is set; inside a checkout of this crate a missing
    /// erase doc fails either way.
    #[test]
    fn docs_describing_erase_list_every_erasable_version_8315() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let found = match docs_census_8315(root) {
            Ok(found) => found,
            Err(reason) => {
                eprintln!("skipped: {reason}");
                return;
            }
        };
        let bytes: Vec<String> = CRYPTO_ERASABLE_ENVELOPE_VERSIONS
            .iter()
            .map(|version| format!("0x{version:02x}"))
            .collect();
        assert!(
            found.census.iter().any(|rel| rel == DOCS_CENSUS_ERASE_DOC),
            "the census must reach {DOCS_CENSUS_ERASE_DOC}; it found {:?}",
            found.census
        );
        assert!(
            found.failures.is_empty(),
            "#8315: every erase-describing doc must list every byte of \
             CRYPTO_ERASABLE_ENVELOPE_VERSIONS ({}); census {:?}:\n{}",
            bytes.join(", "),
            found.census,
            found.failures.join("\n")
        );
    }

    /// #8315 (REVIEW-8323-code-r1 F1 / security M1): outside a git checkout of
    /// this crate the census skips with a reason instead of panicking: an
    /// empty tree, a tree with the doc but no `.git`, and a tree whose `.git`
    /// is not a repository (git then finds another toplevel, or none).
    #[test]
    fn docs_census_skips_outside_a_checkout_8315() {
        let empty = tempfile::tempdir().expect("tempdir");
        let reason = docs_census_8315_with(empty.path(), false)
            .err()
            .expect("empty tree skips");
        assert!(
            reason.contains(DOCS_CENSUS_NO_DOT_GIT) && reason.contains(DOCS_CENSUS_SKIP_REASON),
            "{reason}"
        );

        let docs_only = tempfile::tempdir().expect("tempdir");
        let doc = docs_only.path().join(DOCS_CENSUS_ERASE_DOC);
        std::fs::create_dir_all(doc.parent().expect("doc parent")).expect("mkdir docs");
        std::fs::write(&doc, "crypto-erase 0x03 only").expect("write doc");
        assert!(
            docs_census_8315_with(docs_only.path(), false).is_err(),
            "no .git skips"
        );

        std::fs::create_dir(docs_only.path().join(".git")).expect("fake .git");
        assert!(
            docs_census_8315_with(docs_only.path(), false).is_err(),
            "a .git that is not a repository skips"
        );
    }

    /// #8315 (REVIEW-8323-code-r1 F1 and F2 / security M1 and L1): inside a
    /// real checkout the census still runs and still fails, and it now
    /// catches a doc that says only "crypto-erasable" (the doc vocabulary
    /// itself, which the old `crypto-erase` stems missed).
    #[test]
    fn docs_census_asserts_inside_a_checkout_8315() {
        let repo = tempfile::tempdir().expect("tempdir");
        if !docs_census_git_init(repo.path()) {
            return;
        }
        let all_bytes: Vec<String> = CRYPTO_ERASABLE_ENVELOPE_VERSIONS
            .iter()
            .map(|version| format!("0x{version:02x}"))
            .collect();
        let doc = repo.path().join(DOCS_CENSUS_ERASE_DOC);
        std::fs::create_dir_all(doc.parent().expect("doc parent")).expect("mkdir docs");
        std::fs::write(&doc, format!("crypto-erase: {}", all_bytes.join(", "))).expect("erase doc");
        for (name, text) in [
            (
                "docs/probe-a.md",
                "Only 0x03 envelopes are crypto-erasable.",
            ),
            ("docs/probe-b.md", "Only 0x03 rows pass crypto_erasable()."),
            ("docs/probe-c.md", "Cryptographic erasure covers only 0x03."),
            ("docs/probe-d.md", "Crypto-erasure applies to 0x03 alone."),
            ("docs/probe-e.md", "Crypto erase is listed for 0x03 only."),
        ] {
            std::fs::write(repo.path().join(name), text).expect("probe doc");
        }
        let add = docs_census_git(repo.path(), &["add", "docs"]).expect("git add");
        assert!(add.status.success(), "git add failed");
        let found =
            docs_census_8315_with(repo.path(), false).expect("a real checkout is not skipped");
        assert!(found.census.iter().any(|rel| rel == DOCS_CENSUS_ERASE_DOC));
        for name in ["a", "b", "c", "d", "e"] {
            let rel = format!("docs/probe-{name}.md");
            assert!(
                found.failures.iter().any(|f| f.starts_with(&rel)),
                "{rel} must fail the census; failures: {:?}",
                found.failures
            );
        }
        assert!(
            !found
                .failures
                .iter()
                .any(|f| f.starts_with(DOCS_CENSUS_ERASE_DOC)),
            "the complete doc must pass: {:?}",
            found.failures
        );
    }

    // #8350 / #8950: kept in a `*_tests.rs` submodule so test fixture writes
    // stay out of the production `#8950` raw-write census on `src/encryption/mod.rs`.
    mod docs_census_8350_tests;

    /// Make `root` a fresh git repository for an in-checkout test and
    /// return `true`. A `git` binary that cannot start is row 2 of the skip
    /// table in [`docs_census_skip`]: with `CI` unset it prints one
    /// `skipped:` line and returns `false` (the test returns early), with
    /// `CI` set it panics. A `git init` that starts and fails panics.
    fn docs_census_git_init(root: &std::path::Path) -> bool {
        docs_census_git_init_on(root, docs_census_ci(), None)
    }

    /// [`docs_census_git_init`] with an explicit `ci` flag and an optional
    /// child `PATH` (see [`docs_census_git_on`]).
    fn docs_census_git_init_on(
        root: &std::path::Path,
        ci: bool,
        path: Option<&std::ffi::OsStr>,
    ) -> bool {
        match docs_census_git_on(root, &["init", "-q"], path) {
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "`git init` failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let reason = docs_census_skip(ci, &format!("{DOCS_CENSUS_GIT_NOT_RUN}: {e}"));
                eprintln!("skipped: {reason}");
                false
            }
            Err(e) => panic!("{DOCS_CENSUS_GIT_NOT_RUN}: {e}"),
        }
    }

    /// Run `f` and return its panic message, or `None` when it returned.
    fn docs_census_panic_message<T>(
        f: impl FnOnce() -> T + std::panic::UnwindSafe,
    ) -> Option<String> {
        let payload = std::panic::catch_unwind(f).err()?;
        Some(
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default(),
        )
    }

    /// Assert one row of the skip table: with `ci` false the census skips
    /// with a reason naming `why`; with `ci` true it panics naming both
    /// [`DOCS_CENSUS_CI_SET`] and `why`.
    fn docs_census_assert_row(
        root: &std::path::Path,
        ci: bool,
        path: Option<&std::ffi::OsStr>,
        why: &str,
    ) {
        if ci {
            let message = docs_census_panic_message(|| docs_census_8315_on(root, ci, path).is_ok())
                .unwrap_or_else(|| panic!("row `{why}` with CI set must fail, not skip"));
            assert!(
                message.contains(DOCS_CENSUS_CI_SET) && message.contains(why),
                "row `{why}`: {message}"
            );
        } else {
            let reason = docs_census_8315_on(root, ci, path)
                .err()
                .unwrap_or_else(|| panic!("row `{why}` with CI unset must skip"));
            assert!(
                reason.contains(why) && reason.contains(DOCS_CENSUS_SKIP_REASON),
                "row `{why}`: {reason}"
            );
        }
    }

    /// #8315 (REVIEW-8323-code-r3 F2, REVIEW-8323-security-r3 L1): rows 1-4
    /// of the skip table in [`docs_census_skip`], each with `CI` unset (a
    /// skip naming the row) and with `CI` set (a panic naming the row). Row
    /// 2 points the child `PATH` at an empty directory. Rows 3 and 4 need a
    /// `git` binary: without one they are row 2 of the helper that builds
    /// them ([`docs_census_git_init`]).
    #[test]
    fn docs_census_skip_table_every_row_8315() {
        let no_git_bin = tempfile::tempdir().expect("tempdir");
        let probe = tempfile::tempdir().expect("tempdir");
        let git_runs = docs_census_git_init(probe.path());
        for ci in [false, true] {
            let bare = tempfile::tempdir().expect("tempdir");
            docs_census_assert_row(bare.path(), ci, None, DOCS_CENSUS_NO_DOT_GIT);

            let no_binary = tempfile::tempdir().expect("tempdir");
            std::fs::create_dir(no_binary.path().join(".git")).expect("fake .git");
            docs_census_assert_row(
                no_binary.path(),
                ci,
                Some(no_git_bin.path().as_os_str()),
                DOCS_CENSUS_GIT_NOT_RUN,
            );
            if !git_runs {
                continue;
            }

            let broken = tempfile::tempdir().expect("tempdir");
            std::fs::write(
                broken.path().join(".git"),
                format!(
                    "gitdir: {}\n",
                    broken.path().join("missing-gitdir").display()
                ),
            )
            .expect("dangling .git file");
            docs_census_assert_row(broken.path(), ci, None, DOCS_CENSUS_TOPLEVEL_FAILED);

            let outer = tempfile::tempdir().expect("tempdir");
            assert!(docs_census_git_init(outer.path()), "git ran for the probe");
            let nested = outer.path().join("crate");
            std::fs::create_dir_all(nested.join(".git")).expect("nested fake .git");
            docs_census_assert_row(&nested, ci, None, DOCS_CENSUS_FOREIGN_TOPLEVEL);
        }
    }

    /// #8315 (REVIEW-8323-code-r3 F2, REVIEW-8323-security-r3 L1): a tree
    /// with no `.git` (a packaged crate, or a CI tree produced without a
    /// checkout) fails under `CI` instead of skipping.
    #[test]
    #[should_panic(expected = "CI is set")]
    fn docs_census_no_dot_git_fails_under_ci_8315() {
        let tree = tempfile::tempdir().expect("tempdir");
        let _ = docs_census_8315_with(tree.path(), true);
    }

    /// #8315 (REVIEW-8323-code-r3 F1): the helper that builds a test
    /// checkout treats a `git` binary that cannot start as row 2 of the skip
    /// table: with the child `PATH` an empty directory it skips (`false`, no
    /// repository made) when `CI` is unset and panics when `CI` is set.
    #[test]
    fn docs_census_git_init_without_git_binary_8315() {
        let no_git_bin = tempfile::tempdir().expect("tempdir");
        let repo = tempfile::tempdir().expect("tempdir");
        let stripped = Some(no_git_bin.path().as_os_str());
        assert!(
            !docs_census_git_init_on(repo.path(), false, stripped),
            "no git binary with CI unset skips"
        );
        assert!(!repo.path().join(".git").exists(), "no repository was made");
        let message =
            docs_census_panic_message(|| docs_census_git_init_on(repo.path(), true, stripped))
                .expect("no git binary with CI set must fail, not skip");
        assert!(
            message.contains(DOCS_CENSUS_CI_SET) && message.contains(DOCS_CENSUS_GIT_NOT_RUN),
            "{message}"
        );
    }

    /// #8315 (REVIEW-8323-code-r2 F1, REVIEW-8323-code-r3 F1): inside a real
    /// checkout (a fresh `git init`) whose erase doc is missing the census
    /// fails by naming [`DOCS_CENSUS_ERASE_DOC`]; it never skips. Without a
    /// `git` binary and with `CI` unset the test skips at the `git init`
    /// step instead of panicking on it.
    #[test]
    fn docs_census_missing_anchor_doc_fails_in_a_checkout_8315() {
        let repo = tempfile::tempdir().expect("tempdir");
        if !docs_census_git_init(repo.path()) {
            return;
        }
        let message = docs_census_panic_message(|| docs_census_8315(repo.path()).is_ok())
            .expect("a checkout without the erase doc must fail, not skip");
        assert!(message.contains(DOCS_CENSUS_ERASE_DOC), "{message}");
        assert!(!message.contains(DOCS_CENSUS_SKIP_REASON), "{message}");
    }

    /// #8315 (REVIEW-8323-security-r2 INFO-1): under `CI` a tree whose `.git`
    /// is not a repository fails instead of skipping.
    #[test]
    #[should_panic(expected = "CI is set")]
    fn docs_census_git_failure_fails_under_ci_8315() {
        let tree = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(tree.path().join(".git")).expect("fake .git");
        let _ = docs_census_8315_with(tree.path(), true);
    }

    /// #8315: the `.html` pages are in the census (REVIEW-8323-code-r2 F2).
    #[test]
    fn docs_census_counts_html_pages_8315() {
        let repo = tempfile::tempdir().expect("tempdir");
        if !docs_census_git_init(repo.path()) {
            return;
        }
        let all_bytes: Vec<String> = CRYPTO_ERASABLE_ENVELOPE_VERSIONS
            .iter()
            .map(|version| format!("0x{version:02x}"))
            .collect();
        let doc = repo.path().join(DOCS_CENSUS_ERASE_DOC);
        std::fs::create_dir_all(doc.parent().expect("doc parent")).expect("mkdir docs");
        std::fs::write(&doc, format!("crypto-erase: {}", all_bytes.join(", "))).expect("erase doc");
        std::fs::write(
            repo.path().join("docs/page.html"),
            "<p>Only 0x03 is crypto-erasable.</p>",
        )
        .expect("html page");
        let add = docs_census_git(repo.path(), &["add", "docs"]).expect("git add");
        assert!(add.status.success(), "git add failed");
        let found = docs_census_8315_with(repo.path(), false).expect("checkout");
        assert!(
            found
                .failures
                .iter()
                .any(|f| f.starts_with("docs/page.html")),
            "{:?}",
            found.failures
        );
    }
}

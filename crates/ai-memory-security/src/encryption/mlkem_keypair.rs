// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Per-agent ML-KEM-1024 (FIPS 203, CNSA 2.0) keypair lifecycle and `0600`
//! on-disk persistence alongside X25519 keys (`#10521` Phase 2).
//!
//! Files live under the shared key directory (`default_key_dir()` /
//! `AI_MEMORY_KEY_DIR`) as:
//! - `<agent_id>.mlkem1024.priv` (mode `0600`, 3,168 raw bytes) — written FIRST
//! - `<agent_id>.mlkem1024.pub` (mode `0644`, 1,568 raw bytes)
//!
//! Both halves are persisted and reloaded explicitly because
//! `aws_lc_rs::kem::DecapsulationKey::new` from raw bytes does not recompute
//! the `EncapsulationKey` via `.encapsulation_key()`. On load, the secret key
//! is opened once (`open_regular_file_nonblock`), `fstat`-checked for
//! `mode & 0o077 == 0`, length-checked, and wrapped in `Zeroizing` buffers so
//! no TOCTOU or lingering secret bytes survive.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
use zeroize::Zeroizing;

/// FIPS 203 ML-KEM-1024 public encapsulation key length in bytes.
pub const MLKEM1024_PUB_LEN: usize = 1568;
/// FIPS 203 ML-KEM-1024 secret decapsulation key length in bytes.
pub const MLKEM1024_PRIV_LEN: usize = 3168;
/// FIPS 203 ML-KEM-1024 ciphertext length in bytes.
pub const MLKEM1024_CT_LEN: usize = 1568;
/// FIPS 203 ML-KEM-1024 shared secret length in bytes.
pub const MLKEM1024_SS_LEN: usize = 32;

/// On-disk suffix for the ML-KEM-1024 public key (mode `0644`).
pub const MLKEM1024_PUB_SUFFIX: &str = ".mlkem1024.pub";
/// On-disk suffix for the ML-KEM-1024 secret key (mode `0600`).
pub const MLKEM1024_PRIV_SUFFIX: &str = ".mlkem1024.priv";

const MLKEM1024_PRIVATE_WHAT: &str = "mlkem1024 private key";
const MLKEM1024_PUBLIC_WHAT: &str = "mlkem1024 public key";

/// Validated FIPS 203 ML-KEM-1024 public encapsulation key (1,568 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct MlKemPublicKey {
    bytes: Box<[u8; MLKEM1024_PUB_LEN]>,
}

impl MlKemPublicKey {
    /// Parse and validate raw ML-KEM-1024 public key bytes against `aws-lc-rs`.
    ///
    /// # Errors
    /// Returns an error if `raw.len() != MLKEM1024_PUB_LEN` or `aws-lc-rs`
    /// rejects the key encoding.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() != MLKEM1024_PUB_LEN {
            return Err(anyhow!(
                "mlkem1024 public key has {} bytes, expected {MLKEM1024_PUB_LEN}",
                raw.len()
            ));
        }
        // Validate structurally through aws-lc-rs before admitting the value.
        let _ = EncapsulationKey::new(&ML_KEM_1024, raw)
            .map_err(|_| anyhow!("invalid mlkem1024 public key bytes"))?;
        let mut arr = Box::new([0u8; MLKEM1024_PUB_LEN]);
        arr.copy_from_slice(raw);
        Ok(Self { bytes: arr })
    }

    /// Raw 1,568-byte public key representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; MLKEM1024_PUB_LEN] {
        &self.bytes
    }

    /// Encapsulate a fresh 32-byte shared secret to this ML-KEM-1024 public key.
    ///
    /// # Errors
    /// Returns an error if `aws-lc-rs` encapsulation fails.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Zeroizing<[u8; MLKEM1024_SS_LEN]>)> {
        let ek = EncapsulationKey::new(&ML_KEM_1024, self.bytes.as_slice())
            .map_err(|_| anyhow!("failed to initialize mlkem1024 encapsulation key"))?;
        let (ct, ss) = ek
            .encapsulate()
            .map_err(|_| anyhow!("mlkem1024 encapsulation failed"))?;
        let ct_bytes = ct.as_ref().to_vec();
        if ct_bytes.len() != MLKEM1024_CT_LEN {
            return Err(anyhow!(
                "mlkem1024 ciphertext length {} != expected {MLKEM1024_CT_LEN}",
                ct_bytes.len()
            ));
        }
        let ss_slice = ss.as_ref();
        if ss_slice.len() != MLKEM1024_SS_LEN {
            return Err(anyhow!(
                "mlkem1024 shared secret length {} != expected {MLKEM1024_SS_LEN}",
                ss_slice.len()
            ));
        }
        let mut shared = Zeroizing::new([0u8; MLKEM1024_SS_LEN]);
        shared.copy_from_slice(ss_slice);
        Ok((ct_bytes, shared))
    }
}

impl std::fmt::Debug for MlKemPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKemPublicKey")
            .field("len", &MLKEM1024_PUB_LEN)
            .finish()
    }
}

/// Validated FIPS 203 ML-KEM-1024 secret decapsulation key (3,168 bytes,
/// zeroized on drop).
#[derive(Clone)]
pub struct MlKemSecretKey {
    bytes: Zeroizing<Vec<u8>>,
}

impl MlKemSecretKey {
    /// Parse and validate raw ML-KEM-1024 secret key bytes against `aws-lc-rs`.
    ///
    /// # Errors
    /// Returns an error if `raw.len() != MLKEM1024_PRIV_LEN` or `aws-lc-rs`
    /// rejects the key encoding.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() != MLKEM1024_PRIV_LEN {
            return Err(anyhow!(
                "mlkem1024 private key has {} bytes, expected {MLKEM1024_PRIV_LEN}",
                raw.len()
            ));
        }
        let _ = DecapsulationKey::new(&ML_KEM_1024, raw)
            .map_err(|_| anyhow!("invalid mlkem1024 private key bytes"))?;
        Ok(Self {
            bytes: Zeroizing::new(raw.to_vec()),
        })
    }

    /// Raw 3,168-byte secret key slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Decapsulate an ML-KEM-1024 ciphertext (1,568 bytes) to recover the
    /// 32-byte shared secret.
    ///
    /// # Errors
    /// Returns an error if `ciphertext.len() != MLKEM1024_CT_LEN` or
    /// `aws-lc-rs` decapsulation fails.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; MLKEM1024_SS_LEN]>> {
        if ciphertext.len() != MLKEM1024_CT_LEN {
            return Err(anyhow!(
                "mlkem1024 ciphertext has {} bytes, expected {MLKEM1024_CT_LEN}",
                ciphertext.len()
            ));
        }
        let dk = DecapsulationKey::new(&ML_KEM_1024, &self.bytes)
            .map_err(|_| anyhow!("failed to initialize mlkem1024 decapsulation key"))?;
        let ss = dk
            .decapsulate(Ciphertext::from(ciphertext))
            .map_err(|_| anyhow!("mlkem1024 decapsulation failed"))?;
        let ss_slice = ss.as_ref();
        if ss_slice.len() != MLKEM1024_SS_LEN {
            return Err(anyhow!(
                "mlkem1024 decapsulated secret length {} != expected {MLKEM1024_SS_LEN}",
                ss_slice.len()
            ));
        }
        let mut shared = Zeroizing::new([0u8; MLKEM1024_SS_LEN]);
        shared.copy_from_slice(ss_slice);
        Ok(shared)
    }
}

impl std::fmt::Debug for MlKemSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKemSecretKey")
            .field("bytes", &crate::REDACTED_PLACEHOLDER)
            .finish()
    }
}

/// Per-agent ML-KEM-1024 keypair (`#10521` Phase 2).
#[derive(Clone)]
pub struct MlKemKeypair {
    pub agent_id: String,
    pub public: MlKemPublicKey,
    pub secret: MlKemSecretKey,
}

impl MlKemKeypair {
    /// Generate a fresh FIPS 203 ML-KEM-1024 keypair via `aws-lc-rs`.
    ///
    /// # Errors
    /// Returns an error if key generation or raw key serialization fails.
    pub fn generate(agent_id: impl Into<String>) -> Result<Self> {
        let dk = DecapsulationKey::generate(&ML_KEM_1024)
            .map_err(|_| anyhow!("mlkem1024 key generation failed"))?;
        let ek = dk
            .encapsulation_key()
            .map_err(|_| anyhow!("mlkem1024 encapsulation key derivation failed"))?;
        let dk_bytes = dk
            .key_bytes()
            .map_err(|_| anyhow!("mlkem1024 decapsulation key export failed"))?;
        let ek_bytes = ek
            .key_bytes()
            .map_err(|_| anyhow!("mlkem1024 encapsulation key export failed"))?;
        let public = MlKemPublicKey::from_bytes(ek_bytes.as_ref())?;
        let secret = MlKemSecretKey::from_bytes(dk_bytes.as_ref())?;
        Ok(Self {
            agent_id: agent_id.into(),
            public,
            secret,
        })
    }
}

impl std::fmt::Debug for MlKemKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKemKeypair")
            .field("agent_id", &self.agent_id)
            .field("public", &self.public)
            .field("secret", &self.secret)
            .finish()
    }
}

/// `(pub_path, priv_path)` for `agent_id`'s ML-KEM-1024 keypair under `dir`.
#[must_use]
pub fn mlkem_key_paths(agent_id: &str, dir: &Path) -> (PathBuf, PathBuf) {
    (
        dir.join(format!("{agent_id}{MLKEM1024_PUB_SUFFIX}")),
        dir.join(format!("{agent_id}{MLKEM1024_PRIV_SUFFIX}")),
    )
}

/// Persist `kp` to `dir`: private key FIRST at mode `0600`, then public key at
/// mode `0644`, enforcing the directory-chain security check.
fn save_mlkem_keypair_to_disk(kp: &MlKemKeypair, dir: &Path) -> Result<()> {
    use crate::models::fs_durability::NotDurableReport;

    let (pub_path, priv_path) = mlkem_key_paths(&kp.agent_id, dir);
    crate::identity::keypair::ensure_parent(&pub_path)?;
    crate::identity::keypair::ensure_parent(&priv_path)?;
    crate::identity::keypair::enforce_key_path_chain_secure(dir, &priv_path)?;

    let mut report = NotDurableReport::new();
    report.note(
        crate::identity::keypair::write_with_mode_durable(
            &priv_path,
            kp.secret.as_bytes(),
            0o600,
            MLKEM1024_PRIVATE_WHAT,
        )
        .with_context(|| format!("writing mlkem1024 private key {}", priv_path.display()))?,
    );
    report.note(
        crate::identity::keypair::write_with_mode_durable(
            &pub_path,
            kp.public.as_bytes(),
            0o644,
            MLKEM1024_PUBLIC_WHAT,
        )
        .with_context(|| format!("writing mlkem1024 public key {}", pub_path.display()))?,
    );
    report.finish()
}

/// Read-only load of `agent_id`'s ML-KEM-1024 keypair from `dir`. Never mints:
/// returns `Ok(None)` if `.mlkem1024.priv` is absent. Refuses insecure file
/// permissions (`mode & 0o077 != 0`), symlinks/FIFOs, or corrupt key sizes.
///
/// # Errors
/// Returns an error if the directory chain is insecure, permissions are lax,
/// the file cannot be read, or the key bytes are malformed.
pub fn load_mlkem_keypair_in(agent_id: &str, dir: &Path) -> Result<Option<MlKemKeypair>> {
    use std::io::Read as _;

    let (pub_path, priv_path) = mlkem_key_paths(agent_id, dir);
    crate::identity::keypair::enforce_key_path_chain_secure(dir, &priv_path)?;

    let f_priv = match crate::open_regular_file_nonblock(&priv_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow!(e))
                .with_context(|| format!("reading mlkem1024 private key {}", priv_path.display()));
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = f_priv
            .metadata()
            .with_context(|| format!("stat mlkem1024 private key {}", priv_path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(anyhow!(
                "mlkem1024 private key {} has insecure mode {mode:o}; refusing to load. \
                 Restore with: chmod 0600 {}",
                priv_path.display(),
                priv_path.display()
            ));
        }
    }

    let cap = (MLKEM1024_PRIV_LEN as u64).saturating_add(1);
    let mut priv_bytes = Zeroizing::new(Vec::new());
    f_priv
        .take(cap)
        .read_to_end(&mut priv_bytes)
        .with_context(|| format!("reading mlkem1024 private key {}", priv_path.display()))?;
    let secret = MlKemSecretKey::from_bytes(&priv_bytes)?;

    let f_pub = crate::open_regular_file_nonblock(&pub_path)
        .with_context(|| format!("reading mlkem1024 public key {}", pub_path.display()))?;
    let pub_cap = (MLKEM1024_PUB_LEN as u64).saturating_add(1);
    let mut pub_bytes = Vec::new();
    f_pub
        .take(pub_cap)
        .read_to_end(&mut pub_bytes)
        .with_context(|| format!("reading mlkem1024 public key {}", pub_path.display()))?;
    let public = MlKemPublicKey::from_bytes(&pub_bytes)?;

    Ok(Some(MlKemKeypair {
        agent_id: agent_id.to_string(),
        public,
        secret,
    }))
}

/// Load `agent_id`'s ML-KEM-1024 keypair from the default key directory
/// (`AI_MEMORY_KEY_DIR`), returning `Ok(None)` if absent (never mints).
///
/// # Errors
/// Returns an error if the key directory cannot be resolved or the keypair is
/// unreadable/insecure/corrupt.
pub fn load_mlkem_keypair(agent_id: &str) -> Result<Option<MlKemKeypair>> {
    let dir = super::keypair::keypair_persist_dir()?;
    load_mlkem_keypair_in(agent_id, &dir)
}

/// Load `agent_id`'s ML-KEM-1024 keypair from `dir`, or generate and persist a
/// new `0600`/`0644` pair on first use.
///
/// # Errors
/// Returns an error if `agent_id` is invalid, loading fails, or key persistence
/// fails.
pub fn get_or_create_mlkem_keypair_in(agent_id: &str, dir: &Path) -> Result<MlKemKeypair> {
    if agent_id.is_empty() {
        return Err(anyhow!(
            "cannot generate or load mlkem1024 keypair for empty agent_id"
        ));
    }
    if let Some(existing) = load_mlkem_keypair_in(agent_id, dir)? {
        return Ok(existing);
    }
    let kp = MlKemKeypair::generate(agent_id)?;
    save_mlkem_keypair_to_disk(&kp, dir)?;
    Ok(kp)
}

/// Load or mint `agent_id`'s ML-KEM-1024 keypair in the default key directory.
///
/// # Errors
/// Returns an error if the key directory cannot be resolved or persistence fails.
pub fn get_or_create_mlkem_keypair(agent_id: &str) -> Result<MlKemKeypair> {
    let dir = super::keypair::keypair_persist_dir()?;
    get_or_create_mlkem_keypair_in(agent_id, &dir)
}

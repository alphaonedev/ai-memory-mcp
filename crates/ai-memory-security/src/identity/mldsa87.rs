// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` Phase 3 — Real FIPS 204 ML-DSA-87 post-quantum signatures &
//! hybrid Ed25519+ML-DSA-87 dual-signing backed by `aws-lc-rs` (zero new
//! external crates).
//!
//! # Key sizes (FIPS 204 Table 2, CNSA 2.0)
//! - Public key (raw): 2,592 bytes (`3,456` base64url-no-pad chars)
//! - Signature (raw): 4,627 bytes
//! - Seed: 32 bytes (serialized on disk as PKCS#8 v1 DER, mode `0o600`)
//! - Expanded raw private key: 4,896 bytes (accepted on load for interop)
//!
//! # Hybrid dual-signing (`SuiteId::HybridEd25519MlDsa87`)
//! - Combined public key: `ed25519_pk (32 B) || mldsa87_pk (2,592 B)` = 2,624 B
//! - Combined signature: `ed25519_sig (64 B) || mldsa87_sig (4,627 B)` = 4,691 B
//! - Verification is strict AND: BOTH Ed25519 (`verify_strict`) and ML-DSA-87
//!   must verify, failing closed if either is invalid or malformed.
//!
//! # Disk persistence & TOCTOU hardening
//! Mirrors [`crate::identity::keypair`] security invariants:
//! - `<agent_id>.mldsa87.priv` written with mode `0o600`
//! - `<agent_id>.mldsa87.pub` written with mode `0o644`
//! - On load (Unix), opens the private key with `O_NOFOLLOW`, validates via
//!   `fstat` on the open descriptor (regular file, `mode & 0o077 == 0`,
//!   owner == euid or root), parses PKCS#8 v1 or expanded raw private key,
//!   and cross-checks the derived public key against `.mldsa87.pub` in
//!   constant time.

use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroize as _;

use crate::identity::keypair::{
    enforce_key_path_chain_secure, ensure_parent, write_with_mode_durable,
};
use crate::identity::suite::SuiteVerifyError;
use crate::validate;

/// Raw FIPS 204 ML-DSA-87 public-key size in bytes (CNSA 2.0).
pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
/// Raw FIPS 204 ML-DSA-87 signature size in bytes (CNSA 2.0).
pub const MLDSA87_SIGNATURE_LEN: usize = 4627;
/// Raw FIPS 204 ML-DSA-87 seed size in bytes.
pub const MLDSA87_SEED_LEN: usize = 32;
/// Expanded raw FIPS 204 ML-DSA-87 private-key size in bytes.
pub const MLDSA87_RAW_PRIVATE_KEY_LEN: usize = 4896;
/// Maximum byte length allowed for an ML-DSA-87 private key file on disk
/// (covers both compact PKCS#8 v1 seed DER and 4,896-byte expanded raw key).
pub const MAX_MLDSA87_PRIV_FILE_BYTES: usize = 8192;

/// Combined raw public-key size for `HybridEd25519MlDsa87` (`32 + 2592`).
pub const HYBRID_PUBLIC_KEY_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH + MLDSA87_PUBLIC_KEY_LEN;
/// Combined raw signature size for `HybridEd25519MlDsa87` (`64 + 4627`).
pub const HYBRID_SIGNATURE_LEN: usize = ed25519_dalek::SIGNATURE_LENGTH + MLDSA87_SIGNATURE_LEN;

/// File suffix for an ML-DSA-87 public key (`<agent_id>.mldsa87.pub`).
pub const MLDSA87_PUB_SUFFIX: &str = ".mldsa87.pub";
/// File suffix for an ML-DSA-87 private key (`<agent_id>.mldsa87.priv`).
pub const MLDSA87_PRIV_SUFFIX: &str = ".mldsa87.priv";

const MLDSA87_PRIV_WHAT: &str = "ml-dsa-87 private key";
const MLDSA87_PUB_WHAT: &str = "ml-dsa-87 public key";

/// Per-agent or operator FIPS 204 ML-DSA-87 keypair.
///
/// `Debug` redacts all private-key material.
pub struct MlDsa87Keypair {
    /// Owner/role identifier (e.g., `ai:claude`, `audit-witness`, `operator`).
    pub agent_id: String,
    /// Raw 2,592-byte FIPS 204 ML-DSA-87 public key.
    public_bytes: Vec<u8>,
    /// Private keypair handle (`None` for verify-only / public-only instances).
    private: Option<PqdsaKeyPair>,
}

impl fmt::Debug for MlDsa87Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87Keypair")
            .field("agent_id", &self.agent_id)
            .field("public_len", &self.public_bytes.len())
            .field("can_sign", &self.private.is_some())
            .field("private", &crate::REDACTED_PLACEHOLDER)
            .finish()
    }
}

impl MlDsa87Keypair {
    /// Generate a fresh ML-DSA-87 keypair from AWS-LC's CSPRNG.
    ///
    /// # Errors
    /// Fails if `agent_id` is invalid or key generation fails.
    pub fn generate(agent_id: &str) -> Result<Self> {
        validate::validate_agent_id_shape(agent_id)?;
        let kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
            .map_err(|_| anyhow!("ml-dsa-87 keypair generation failed"))?;
        let public_bytes = kp.public_key().as_ref().to_vec();
        if public_bytes.len() != MLDSA87_PUBLIC_KEY_LEN {
            bail!(
                "ml-dsa-87 generated unexpected public key length: {}",
                public_bytes.len()
            );
        }
        Ok(Self {
            agent_id: agent_id.to_string(),
            public_bytes,
            private: Some(kp),
        })
    }

    /// Deterministically derive an ML-DSA-87 keypair from a 32-byte FIPS 204 seed.
    ///
    /// # Errors
    /// Fails if `agent_id` is invalid or `aws-lc-rs` rejects the seed.
    pub fn from_seed(agent_id: &str, seed: &[u8; MLDSA87_SEED_LEN]) -> Result<Self> {
        validate::validate_agent_id_shape(agent_id)?;
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
            .map_err(|_| anyhow!("ml-dsa-87 seed derivation failed"))?;
        let public_bytes = kp.public_key().as_ref().to_vec();
        if public_bytes.len() != MLDSA87_PUBLIC_KEY_LEN {
            bail!(
                "ml-dsa-87 seed derived unexpected public key length: {}",
                public_bytes.len()
            );
        }
        Ok(Self {
            agent_id: agent_id.to_string(),
            public_bytes,
            private: Some(kp),
        })
    }

    /// Construct a public-only (verify-only) handle from raw 2,592-byte public key.
    ///
    /// # Errors
    /// Fails if `agent_id` is invalid or `public_bytes.len() != 2592`.
    pub fn from_public_bytes(agent_id: &str, public_bytes: &[u8]) -> Result<Self> {
        validate::validate_agent_id_shape(agent_id)?;
        if public_bytes.len() != MLDSA87_PUBLIC_KEY_LEN {
            bail!(
                "ml-dsa-87 public key must be {} bytes, got {}",
                MLDSA87_PUBLIC_KEY_LEN,
                public_bytes.len()
            );
        }
        Ok(Self {
            agent_id: agent_id.to_string(),
            public_bytes: public_bytes.to_vec(),
            private: None,
        })
    }

    /// Raw 2,592-byte public key.
    #[must_use]
    pub fn public_bytes(&self) -> &[u8] {
        &self.public_bytes
    }

    /// Canonical URL-safe-no-pad base64 encoding of the 2,592-byte public key.
    #[must_use]
    pub fn public_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.public_bytes)
    }

    /// `true` when private signing material is loaded.
    #[must_use]
    pub fn can_sign(&self) -> bool {
        self.private.is_some()
    }

    /// Sign `message` with pure FIPS 204 ML-DSA-87, returning the raw 4,627-byte signature.
    ///
    /// # Errors
    /// Fails if this keypair is public-only or AWS-LC signing fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let kp = self
            .private
            .as_ref()
            .ok_or_else(|| anyhow!("ml-dsa-87 keypair for '{}' is public-only", self.agent_id))?;
        let mut sig = vec![0u8; MLDSA87_SIGNATURE_LEN];
        let written = kp
            .sign(message, &mut sig)
            .map_err(|_| anyhow!("ml-dsa-87 signing failed"))?;
        if written != MLDSA87_SIGNATURE_LEN {
            bail!(
                "ml-dsa-87 signature length mismatch: expected {MLDSA87_SIGNATURE_LEN}, got {written}"
            );
        }
        Ok(sig)
    }

    /// Verify `signature` over `message` using this keypair's public key.
    ///
    /// # Errors
    /// Returns [`SuiteVerifyError`] on malformed key/signature or invalid signature.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), SuiteVerifyError> {
        verify_mldsa87(&self.public_bytes, message, signature)
    }

    /// Serialize private key bytes for `0o600` persistence (PKCS#8 v1 seed DER
    /// when seed is available, falling back to expanded 4,896-byte raw form).
    fn export_private_bytes(&self) -> Result<Vec<u8>> {
        use aws_lc_rs::encoding::AsRawBytes as _;
        let kp = self
            .private
            .as_ref()
            .ok_or_else(|| anyhow!("cannot save public-only ml-dsa-87 keypair"))?;
        if let Ok(pkcs8) = kp.to_pkcs8v1() {
            return Ok(pkcs8.as_ref().to_vec());
        }
        let raw = kp
            .private_key()
            .as_raw_bytes()
            .map_err(|_| anyhow!("ml-dsa-87 raw private key export failed"))?;
        Ok(raw.as_ref().to_vec())
    }
}

/// Verify a raw FIPS 204 ML-DSA-87 signature (4,627 bytes) over `message`
/// under a raw ML-DSA-87 public key (2,592 bytes).
///
/// Exact raw lengths are enforced BEFORE calling `aws-lc-rs` so DER-wrapped
/// or truncated encodings cannot bypass length validation.
///
/// # Errors
/// - [`SuiteVerifyError::MalformedPublicKey`] if `pubkey_bytes.len() != 2592`.
/// - [`SuiteVerifyError::MalformedSignature`] if `signature.len() != 4627`.
/// - [`SuiteVerifyError::SignatureInvalid`] if cryptographic verification fails.
pub fn verify_mldsa87(
    pubkey_bytes: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SuiteVerifyError> {
    if pubkey_bytes.len() != MLDSA87_PUBLIC_KEY_LEN {
        return Err(SuiteVerifyError::MalformedPublicKey);
    }
    if signature.len() != MLDSA87_SIGNATURE_LEN {
        return Err(SuiteVerifyError::MalformedSignature);
    }
    UnparsedPublicKey::new(&ML_DSA_87, pubkey_bytes)
        .verify(message, signature)
        .map_err(|_| SuiteVerifyError::SignatureInvalid)
}

/// Encode a combined hybrid public key (`ed25519_pk (32 B) || mldsa87_pk (2592 B)`).
#[must_use]
pub fn combine_hybrid_public_key(ed_vk: &VerifyingKey, mldsa87_pk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ed25519_dalek::PUBLIC_KEY_LENGTH + mldsa87_pk.len());
    out.extend_from_slice(&ed_vk.to_bytes());
    out.extend_from_slice(mldsa87_pk);
    out
}

/// Produce a hybrid dual signature (`ed25519_sig (64 B) || mldsa87_sig (4627 B)`).
///
/// # Errors
/// Fails if `pq_kp` is public-only or ML-DSA-87 signing fails.
pub fn hybrid_sign(ed_sk: &SigningKey, pq_kp: &MlDsa87Keypair, message: &[u8]) -> Result<Vec<u8>> {
    let ed_sig = ed_sk.sign(message).to_bytes();
    let pq_sig = pq_kp.sign(message)?;
    let mut combined = Vec::with_capacity(HYBRID_SIGNATURE_LEN);
    combined.extend_from_slice(&ed_sig);
    combined.extend_from_slice(&pq_sig);
    Ok(combined)
}

/// Verify a hybrid dual signature (`ed25519_sig || mldsa87_sig`) over `message`
/// against a combined public key (`ed25519_pk || mldsa87_pk`).
///
/// Strict AND: BOTH classical Ed25519 (`verify_strict`) and post-quantum
/// ML-DSA-87 must verify; either failure fails closed.
///
/// # Errors
/// Returns [`SuiteVerifyError`] on wrong lengths or if either signature fails.
pub fn hybrid_verify(
    combined_pubkey: &[u8],
    message: &[u8],
    combined_signature: &[u8],
) -> Result<(), SuiteVerifyError> {
    if combined_pubkey.len() != HYBRID_PUBLIC_KEY_LEN {
        return Err(SuiteVerifyError::MalformedPublicKey);
    }
    if combined_signature.len() != HYBRID_SIGNATURE_LEN {
        return Err(SuiteVerifyError::MalformedSignature);
    }
    let (ed_pk_bytes, pq_pk_bytes) = combined_pubkey.split_at(ed25519_dalek::PUBLIC_KEY_LENGTH);
    let (ed_sig_bytes, pq_sig_bytes) = combined_signature.split_at(ed25519_dalek::SIGNATURE_LENGTH);

    let ed_pk_arr: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = ed_pk_bytes
        .try_into()
        .map_err(|_| SuiteVerifyError::MalformedPublicKey)?;
    let ed_vk =
        VerifyingKey::from_bytes(&ed_pk_arr).map_err(|_| SuiteVerifyError::MalformedPublicKey)?;
    let ed_sig_arr: [u8; ed25519_dalek::SIGNATURE_LENGTH] = ed_sig_bytes
        .try_into()
        .map_err(|_| SuiteVerifyError::MalformedSignature)?;
    let ed_sig = EdSignature::from_bytes(&ed_sig_arr);

    ed_vk
        .verify_strict(message, &ed_sig)
        .map_err(|_| SuiteVerifyError::SignatureInvalid)?;
    verify_mldsa87(pq_pk_bytes, message, pq_sig_bytes)
}

/// Decode a URL-safe-no-pad or standard base64 ML-DSA-87 public key into its
/// raw 2,592 bytes.
///
/// # Errors
/// Fails on invalid base64 or wrong decoded byte length.
pub fn decode_mldsa87_public_base64(encoded: &str) -> Result<Vec<u8>> {
    let trimmed = encoded.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed.as_bytes()))
        .context("decode ml-dsa-87 public key base64")?;
    if bytes.len() != MLDSA87_PUBLIC_KEY_LEN {
        bail!(
            "ml-dsa-87 public key decoded to {} bytes, expected {MLDSA87_PUBLIC_KEY_LEN}",
            bytes.len()
        );
    }
    Ok(bytes)
}

/// `<dir>/<agent_id>.mldsa87.pub` path helper.
#[must_use]
pub fn agent_mldsa87_pub_path(dir: &Path, agent_id: &str) -> PathBuf {
    dir.join(format!("{agent_id}{MLDSA87_PUB_SUFFIX}"))
}

/// `<dir>/<agent_id>.mldsa87.priv` path helper.
#[must_use]
pub fn agent_mldsa87_priv_path(dir: &Path, agent_id: &str) -> PathBuf {
    dir.join(format!("{agent_id}{MLDSA87_PRIV_SUFFIX}"))
}

/// Returns `true` if either `.mldsa87.pub` or `.mldsa87.priv` exists for `agent_id`.
#[must_use]
pub fn mldsa87_key_material_present(agent_id: &str, dir: &Path) -> bool {
    agent_mldsa87_pub_path(dir, agent_id).exists()
        || agent_mldsa87_priv_path(dir, agent_id).exists()
}

fn writing_mldsa87_key_context(path: &Path) -> String {
    format!("writing ml-dsa-87 key {}", path.display())
}

/// Persist an ML-DSA-87 keypair under `dir` with `0o600` on `.mldsa87.priv`
/// and `0o644` on `.mldsa87.pub`.
///
/// # Errors
/// Fails on invalid `agent_id`, insecure directory permissions, public-only
/// keypair, or I/O error.
pub fn save(kp: &MlDsa87Keypair, dir: &Path) -> Result<()> {
    validate::validate_agent_id_shape(&kp.agent_id)?;
    let priv_path = agent_mldsa87_priv_path(dir, &kp.agent_id);
    let pub_path = agent_mldsa87_pub_path(dir, &kp.agent_id);
    ensure_parent(&priv_path)?;
    enforce_key_path_chain_secure(dir, &priv_path)?;

    let mut priv_bytes = kp.export_private_bytes()?;
    let write_priv = write_with_mode_durable(&priv_path, &priv_bytes, 0o600, MLDSA87_PRIV_WHAT);
    priv_bytes.zeroize();
    let _ = write_priv.with_context(|| writing_mldsa87_key_context(&priv_path))?;

    let _ = write_with_mode_durable(&pub_path, &kp.public_bytes, 0o644, MLDSA87_PUB_WHAT)
        .with_context(|| writing_mldsa87_key_context(&pub_path))?;
    Ok(())
}

/// Persist only the raw 2,592-byte ML-DSA-87 public key (`0o644`).
///
/// # Errors
/// Fails on invalid `agent_id`, wrong key length, insecure dir, or I/O error.
pub fn save_public_only(agent_id: &str, pubkey_bytes: &[u8], dir: &Path) -> Result<()> {
    validate::validate_agent_id_shape(agent_id)?;
    if pubkey_bytes.len() != MLDSA87_PUBLIC_KEY_LEN {
        bail!(
            "ml-dsa-87 public key must be {MLDSA87_PUBLIC_KEY_LEN} bytes, got {}",
            pubkey_bytes.len()
        );
    }
    let pub_path = agent_mldsa87_pub_path(dir, agent_id);
    ensure_parent(&pub_path)?;
    enforce_key_path_chain_secure(dir, &pub_path)?;
    let _ = write_with_mode_durable(&pub_path, pubkey_bytes, 0o644, MLDSA87_PUB_WHAT)
        .with_context(|| writing_mldsa87_key_context(&pub_path))?;
    Ok(())
}

/// Open `path` refusing symlinks and non-regular files (FIFOs/sockets/dirs)
/// and verifying `(dev, ino)` continuity between `lstat` and `fstat` on Unix
/// to close symlink-swap TOCTOU races without raw `unsafe` syscalls.
fn open_regular_no_symlink(path: &Path, what: &str) -> Result<std::fs::File> {
    let lmd = std::fs::symlink_metadata(path)
        .with_context(|| format!("lstat {what} {}", path.display()))?;
    if lmd.file_type().is_symlink() {
        bail!("{what} {} is a symlink — refusing", path.display());
    }
    let file = crate::open_regular_file_nonblock(path)
        .with_context(|| format!("opening {what} {}", path.display()))?;
    let fmd = file
        .metadata()
        .with_context(|| format!("fstat {what} {}", path.display()))?;
    if !lmd.file_type().is_file() || !fmd.file_type().is_file() {
        bail!("{what} {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if lmd.dev() != fmd.dev() || lmd.ino() != fmd.ino() {
            bail!(
                "{what} {} changed identity between lstat and open — refusing TOCTOU swap",
                path.display()
            );
        }
    }
    Ok(file)
}

/// Read an ML-DSA-87 private key file through a single open descriptor with
/// symlink-refusal + `fstat` regular-file, `0o600`, and owner enforcement (Unix).
fn read_mldsa87_private_file_fstat_guarded(path: &Path) -> Result<Vec<u8>> {
    let mut file = open_regular_no_symlink(path, MLDSA87_PRIV_WHAT)?;
    let md = file
        .metadata()
        .with_context(|| format!("fstat {MLDSA87_PRIV_WHAT} {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = md.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "ml-dsa-87 private key {} has insecure permissions {:04o}; expected 0600 \
                 (chmod 600 {})",
                path.display(),
                mode,
                path.display()
            );
        }
        let owner = md.uid();
        let euid = crate::identity::keypair::current_euid();
        if owner != euid && owner != 0 {
            bail!(
                "ml-dsa-87 private key {} is owned by uid {owner}, expected {euid} or root",
                path.display()
            );
        }
    }
    if md.len() > MAX_MLDSA87_PRIV_FILE_BYTES as u64 {
        bail!(
            "ml-dsa-87 private key {} exceeds max size ({} > {MAX_MLDSA87_PRIV_FILE_BYTES} bytes)",
            path.display(),
            md.len()
        );
    }
    let cap = usize::try_from(md.len()).unwrap_or(MAX_MLDSA87_PRIV_FILE_BYTES);
    let mut buf = Vec::with_capacity(cap.min(MAX_MLDSA87_PRIV_FILE_BYTES));
    file.by_ref()
        .take((MAX_MLDSA87_PRIV_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading ml-dsa-87 private key {}", path.display()))?;
    if buf.len() > MAX_MLDSA87_PRIV_FILE_BYTES {
        buf.zeroize();
        bail!(
            "ml-dsa-87 private key {} grew past {MAX_MLDSA87_PRIV_FILE_BYTES} bytes during read",
            path.display()
        );
    }
    Ok(buf)
}

/// Load an ML-DSA-87 public key (`<agent_id>.mldsa87.pub`, exact 2,592 bytes)
/// using a symlink-refusing non-blocking open + `fstat` regular-file check.
///
/// # Errors
/// Fails on invalid `agent_id`, missing/symlink/non-regular file, or wrong length.
pub fn load_public(agent_id: &str, dir: &Path) -> Result<Vec<u8>> {
    validate::validate_agent_id_shape(agent_id)?;
    let pub_path = agent_mldsa87_pub_path(dir, agent_id);
    enforce_key_path_chain_secure(dir, &pub_path)?;
    let mut file = open_regular_no_symlink(&pub_path, MLDSA87_PUB_WHAT)?;
    let mut bytes = Vec::with_capacity(MLDSA87_PUBLIC_KEY_LEN);
    file.by_ref()
        .take((MLDSA87_PUBLIC_KEY_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading ml-dsa-87 public key {}", pub_path.display()))?;
    if bytes.len() != MLDSA87_PUBLIC_KEY_LEN {
        bail!(
            "ml-dsa-87 public key {} must be {MLDSA87_PUBLIC_KEY_LEN} bytes, got {}",
            pub_path.display(),
            bytes.len()
        );
    }
    Ok(bytes)
}

/// Load an ML-DSA-87 keypair (`<agent_id>.mldsa87.{pub,priv}`) from `dir`.
///
/// If `.mldsa87.priv` is absent but `.mldsa87.pub` is present, returns a
/// public-only keypair (`can_sign() == false`). When `.mldsa87.priv` is
/// present, enforces `0o600` + `fstat` guards and verifies the derived public
/// key matches `.mldsa87.pub` in constant time.
///
/// # Errors
/// Fails on invalid `agent_id`, insecure directory/file mode, symlink,
/// malformed key bytes, or mismatched `.pub`/`.priv` halves.
pub fn load(agent_id: &str, dir: &Path) -> Result<MlDsa87Keypair> {
    validate::validate_agent_id_shape(agent_id)?;
    let pub_bytes = load_public(agent_id, dir)?;
    let priv_path = agent_mldsa87_priv_path(dir, agent_id);
    if !priv_path.exists() {
        return Ok(MlDsa87Keypair {
            agent_id: agent_id.to_string(),
            public_bytes: pub_bytes,
            private: None,
        });
    }
    enforce_key_path_chain_secure(dir, &priv_path)?;
    let mut raw = read_mldsa87_private_file_fstat_guarded(&priv_path)?;
    let parsed = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &raw)
        .or_else(|_| PqdsaKeyPair::from_raw_private_key(&ML_DSA_87_SIGNING, &raw));
    raw.zeroize();
    let kp = parsed.map_err(|_| {
        anyhow!(
            "ml-dsa-87 private key {} is neither valid PKCS#8 v1 nor expanded raw ML-DSA-87",
            priv_path.display()
        )
    })?;
    let derived_pub = kp.public_key().as_ref();
    if derived_pub.ct_eq(pub_bytes.as_slice()).unwrap_u8() != 1 {
        bail!(
            "ml-dsa-87 private key {} does not match public key {}",
            priv_path.display(),
            agent_mldsa87_pub_path(dir, agent_id).display()
        );
    }
    Ok(MlDsa87Keypair {
        agent_id: agent_id.to_string(),
        public_bytes: pub_bytes,
        private: Some(kp),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::Instant;

    fn scratch_dir(label: &str) -> tempfile::TempDir {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".local-runs/mldsa87-tests");
        fs::create_dir_all(&root).expect("create scratch root");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
        }
        let dir = tempfile::Builder::new()
            .prefix(label)
            .tempdir_in(&root)
            .expect("tempdir in scratch");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        }
        dir
    }

    #[test]
    fn mldsa87_keygen_sign_verify_and_tamper_negatives() {
        let kp = MlDsa87Keypair::generate("ai:pqc-agent").expect("keygen");
        assert!(kp.can_sign());
        assert_eq!(kp.public_bytes().len(), MLDSA87_PUBLIC_KEY_LEN);
        assert_eq!(kp.public_base64().len(), 3456);
        assert!(format!("{kp:?}").contains(crate::REDACTED_PLACEHOLDER));

        let msg = b"ai-memory-cnsa-2-0-mldsa87-payload";
        let sig = kp.sign(msg).expect("sign");
        assert_eq!(sig.len(), MLDSA87_SIGNATURE_LEN);
        kp.verify(msg, &sig).expect("valid sig verifies");

        // Tampered message rejected.
        assert_eq!(
            kp.verify(b"ai-memory-cnsa-2-0-mldsa87-TAMPERED", &sig),
            Err(SuiteVerifyError::SignatureInvalid)
        );
        // Tampered signature byte rejected.
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0xFF;
        assert_eq!(
            kp.verify(msg, &bad_sig),
            Err(SuiteVerifyError::SignatureInvalid)
        );
        // Wrong key rejected.
        let other = MlDsa87Keypair::generate("ai:other-agent").expect("other keygen");
        assert_eq!(
            other.verify(msg, &sig),
            Err(SuiteVerifyError::SignatureInvalid)
        );
        // Malformed lengths rejected before verification.
        assert_eq!(
            verify_mldsa87(&[0u8; 32], msg, &sig),
            Err(SuiteVerifyError::MalformedPublicKey)
        );
        assert_eq!(
            verify_mldsa87(kp.public_bytes(), msg, &[0u8; 64]),
            Err(SuiteVerifyError::MalformedSignature)
        );
    }

    #[test]
    fn mldsa87_from_seed_is_deterministic_and_persists_with_0600_fstat_guard() {
        let dir = scratch_dir("persist-");
        let seed = [0x5Au8; MLDSA87_SEED_LEN];
        let kp1 = MlDsa87Keypair::from_seed("audit-witness", &seed).expect("from_seed 1");
        let kp2 = MlDsa87Keypair::from_seed("audit-witness", &seed).expect("from_seed 2");
        assert_eq!(kp1.public_bytes(), kp2.public_bytes());

        save(&kp1, dir.path()).expect("save");
        assert!(mldsa87_key_material_present("audit-witness", dir.path()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let priv_mode = fs::metadata(agent_mldsa87_priv_path(dir.path(), "audit-witness"))
                .expect("stat priv")
                .permissions()
                .mode()
                & 0o777;
            let pub_mode = fs::metadata(agent_mldsa87_pub_path(dir.path(), "audit-witness"))
                .expect("stat pub")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(priv_mode, 0o600);
            assert_eq!(pub_mode, 0o644);
        }

        let loaded = load("audit-witness", dir.path()).expect("load");
        assert!(loaded.can_sign());
        assert_eq!(loaded.public_bytes(), kp1.public_bytes());
        let sig = loaded.sign(b"reloaded-sign").expect("sign after load");
        kp1.verify(b"reloaded-sign", &sig)
            .expect("verify reloaded sig");

        // Mismatched .pub fails closed.
        let other = MlDsa87Keypair::from_seed("other", &[0x99u8; 32]).expect("other");
        save_public_only("audit-witness", other.public_bytes(), dir.path()).expect("overwrite pub");
        let mismatch_err = load("audit-witness", dir.path()).expect_err("mismatch must fail");
        assert!(
            mismatch_err.to_string().contains("does not match"),
            "unexpected error: {mismatch_err}"
        );

        // Restore pub, then test lax 0644 private key mode refusal.
        save(&kp1, dir.path()).expect("restore");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let priv_path = agent_mldsa87_priv_path(dir.path(), "audit-witness");
            fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
            let lax_err = load("audit-witness", dir.path()).expect_err("lax mode must fail");
            assert!(
                lax_err.to_string().contains("insecure permissions"),
                "unexpected error: {lax_err}"
            );

            // Symlink private key refused via O_NOFOLLOW.
            fs::remove_file(&priv_path).expect("rm priv");
            let real_target = dir.path().join("target.priv");
            {
                use std::io::Write as _;
                let mut f = fs::File::options()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&real_target)
                    .expect("open target");
                f.write_all(b"not-a-key").expect("write target");
            }
            fs::set_permissions(&real_target, fs::Permissions::from_mode(0o600))
                .expect("chmod target");
            std::os::unix::fs::symlink(&real_target, &priv_path).expect("symlink");
            let sym_err = load("audit-witness", dir.path()).expect_err("symlink must fail");
            assert!(
                sym_err.to_string().contains("opening") || sym_err.to_string().contains("symlink"),
                "unexpected symlink error: {sym_err}"
            );
        }
    }

    #[test]
    fn hybrid_ed25519_mldsa87_strict_and_verification() {
        let ed_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let pq_kp = MlDsa87Keypair::from_seed("ai:hybrid", &[0x22u8; 32]).expect("pq");
        let combined_pk = combine_hybrid_public_key(&ed_sk.verifying_key(), pq_kp.public_bytes());
        assert_eq!(combined_pk.len(), HYBRID_PUBLIC_KEY_LEN);

        let msg = b"hybrid-dual-signature-payload";
        let combined_sig = hybrid_sign(&ed_sk, &pq_kp, msg).expect("hybrid sign");
        assert_eq!(combined_sig.len(), HYBRID_SIGNATURE_LEN);
        hybrid_verify(&combined_pk, msg, &combined_sig).expect("hybrid verify passes");

        // Flip bit in Ed25519 half -> fails closed.
        let mut bad_ed = combined_sig.clone();
        bad_ed[0] ^= 0x01;
        assert_eq!(
            hybrid_verify(&combined_pk, msg, &bad_ed),
            Err(SuiteVerifyError::SignatureInvalid)
        );

        // Flip bit in ML-DSA-87 half -> fails closed.
        let mut bad_pq = combined_sig.clone();
        bad_pq[ed25519_dalek::SIGNATURE_LENGTH + 10] ^= 0x01;
        assert_eq!(
            hybrid_verify(&combined_pk, msg, &bad_pq),
            Err(SuiteVerifyError::SignatureInvalid)
        );

        // Classical-only signature length fails closed as MalformedSignature.
        assert_eq!(
            hybrid_verify(&combined_pk, msg, &combined_sig[..64]),
            Err(SuiteVerifyError::MalformedSignature)
        );
    }

    #[test]
    fn measure_mldsa87_vs_ed25519_latency_and_overhead() {
        const ITERS: u32 = 50;
        let msg = b"ai-memory-benchmark-canonical-checkpoint-payload-128-bytes-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let t0 = Instant::now();
        let ed_sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let ed_vk = ed_sk.verifying_key();
        let ed_sig = ed_sk.sign(msg).to_bytes();
        for _ in 0..ITERS {
            let s = ed_sk.sign(msg).to_bytes();
            ed_vk
                .verify_strict(msg, &EdSignature::from_bytes(&s))
                .expect("ed verify");
        }
        let ed_total_us = t0.elapsed().as_micros();

        let t_kg = Instant::now();
        let pq_kp = MlDsa87Keypair::generate("ai:bench").expect("pq keygen");
        let pq_keygen_us = t_kg.elapsed().as_micros();

        let t_sign = Instant::now();
        let mut last_sig = Vec::new();
        for _ in 0..ITERS {
            last_sig = pq_kp.sign(msg).expect("pq sign");
        }
        let pq_sign_us = t_sign.elapsed().as_micros() / u128::from(ITERS);

        let t_ver = Instant::now();
        for _ in 0..ITERS {
            pq_kp.verify(msg, &last_sig).expect("pq verify");
        }
        let pq_verify_us = t_ver.elapsed().as_micros() / u128::from(ITERS);

        assert_eq!(ed_sig.len(), 64);
        assert_eq!(last_sig.len(), MLDSA87_SIGNATURE_LEN);
        eprintln!(
            "BENCH_MLDSA87 iters={ITERS} ed25519_sign_verify_avg_us={} mldsa87_keygen_us={pq_keygen_us} mldsa87_sign_avg_us={pq_sign_us} mldsa87_verify_avg_us={pq_verify_us} pk_bytes={} sig_bytes={}",
            ed_total_us / u128::from(ITERS),
            pq_kp.public_bytes().len(),
            last_sig.len(),
        );
    }
}

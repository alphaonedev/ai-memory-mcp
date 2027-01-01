// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Post-Quantum At-Rest Envelope v3 (wire byte `0x06`, `#10521` Phase 2):
//! **ML-KEM-1024 -> HKDF-SHA-384 -> AES-256-GCM** with per-record DEK
//! (preserving `0x04` crypto-erase) and full AAD binding
//! `(version=3, suite_id, agent_id, memory_id)`.
//!
//! ## Wire Layout (`0x06`)
//!
//! ```text
//! wire_version     (1 byte  = 0x06, ENVELOPE_V3_VERSION)
//! suite_id         (1 byte  = 0x01, SUITE_MLKEM1024_HKDF_SHA384_AES256GCM)
//! kem_ct_len       (2 bytes — u16 big-endian = 1568)
//! kem_ciphertext   (1568 bytes — FIPS 203 ML-KEM-1024 ciphertext)
//! wrap_nonce       (12 bytes — AES-256-GCM nonce for DEK wrap)
//! wrapped_dek      (48 bytes — 32-byte per-record DEK + 16-byte GCM tag)
//! content_nonce    (12 bytes — AES-256-GCM nonce for inner content)
//! ciphertext       (variable — AES-256-GCM ciphertext + 16-byte GCM tag)
//! ```
//!
//! Wire byte `0x06` (`HYBRID_RECORD_ENVELOPE_VERSION` reserved in `v1.0.5`) is
//! deliberately distinct from `0x02` (legacy per-agent X25519), `0x03`
//! (classical per-record X25519), `0x04` (crypto-erased tombstone), `0x05`
//! (classical E2E scope envelope), and `0x07` (reserved for future PQC scope
//! envelopes), so envelopes of different versions can never be confused.

use std::path::Path;

use anyhow::{Context, Result, anyhow};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore as _};
use sha2::Sha384;
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize as _, Zeroizing};

use super::envelope::{ENVELOPE_VERSION, Envelope, decrypt_bytes};
use super::keypair::load_keypair_in;
use super::mlkem_keypair::{MLKEM1024_CT_LEN, MlKemPublicKey, MlKemSecretKey, mlkem_key_paths};
use super::{ERASED_ENVELOPE_VERSION, RECORD_ENVELOPE_VERSION};

/// Wire version byte for Envelope v3 (`0x06`, matching the `#10521` operator
/// directive and avoiding collision with live `0x03` classical per-record
/// envelopes).
pub const ENVELOPE_V3_VERSION: u8 = super::HYBRID_RECORD_ENVELOPE_VERSION;

/// Logical envelope generation number bound into every Envelope v3 AAD (`3`).
pub const ENVELOPE_V3_LOGICAL_VERSION: u8 = 3;

/// Suite ID for `ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM` (CNSA 2.0).
pub const SUITE_MLKEM1024_HKDF_SHA384_AES256GCM: u8 = 0x01;

/// AES-256-GCM key length in bytes (256-bit).
pub const V3_KEY_LEN: usize = 32;
/// AES-256-GCM nonce length in bytes (96-bit).
pub const V3_NONCE_LEN: usize = 12;
/// AES-256-GCM authentication tag length in bytes (128-bit).
pub const V3_TAG_LEN: usize = 16;
/// Wrapped DEK length (32-byte DEK + 16-byte GCM tag).
pub const V3_WRAPPED_DEK_LEN: usize = V3_KEY_LEN + V3_TAG_LEN;

const V3_HKDF_INFO: &[u8] = b"ai-memory/v1.1.0/at-rest-envelope/mlkem1024-hkdf-sha384-aes256gcm/v3";
const V3_AAD_DOMAIN: &[u8] = b"ai-memory:envelope:v3:aad";
const ROLE_DEK_WRAP: u8 = 0x01;
const ROLE_CONTENT_SEAL: u8 = 0x02;

/// Cryptographic AAD binding for an Envelope v3 (`0x06`) record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeV3Binding<'a> {
    /// Owning agent identity bound into AAD.
    pub agent_id: &'a str,
    /// Owning memory record identifier bound into AAD.
    pub memory_id: &'a str,
}

impl<'a> EnvelopeV3Binding<'a> {
    /// Construct a binding for `(agent_id, memory_id)`.
    #[must_use]
    pub const fn new(agent_id: &'a str, memory_id: &'a str) -> Self {
        Self {
            agent_id,
            memory_id,
        }
    }
}

/// Typed fail-closed errors for Envelope v3 (`0x06`) operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeV3Error {
    /// Caller invoked an unbound read (`open_content`) on a `0x06` envelope
    /// that requires `(agent_id, memory_id)` AAD binding (`open_content_bound`).
    BindingRequired,
    /// Unrecognized suite ID byte in the `0x06` header.
    UnsupportedSuite { suite_id: u8 },
    /// Malformed or truncated wire bytes or invalid version byte.
    Malformed(String),
    /// AEAD authentication failed (tampered ciphertext, nonce, wrapped DEK,
    /// header, wrong key, or mismatched `agent_id` / `memory_id` AAD).
    AuthenticationFailed,
}

impl std::fmt::Display for EnvelopeV3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BindingRequired => write!(
                f,
                "envelope v3 (0x06) requires (agent_id, memory_id) AAD binding; use open_content_bound"
            ),
            Self::UnsupportedSuite { suite_id } => {
                write!(
                    f,
                    "envelope v3 (0x06) unsupported suite_id 0x{suite_id:02x}"
                )
            }
            Self::Malformed(detail) => write!(f, "envelope v3 (0x06) malformed: {detail}"),
            Self::AuthenticationFailed => write!(
                f,
                "envelope v3 (0x06) AES-256-GCM authentication failed (tampered payload, wrong key, or AAD mismatch)"
            ),
        }
    }
}

impl std::error::Error for EnvelopeV3Error {}

/// Downcast an `anyhow::Error` chain to [`EnvelopeV3Error`].
#[must_use]
pub fn envelope_v3_error(err: &anyhow::Error) -> Option<&EnvelopeV3Error> {
    err.downcast_ref::<EnvelopeV3Error>()
}

/// Parsed Envelope v3 (`0x06`) structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeV3 {
    pub suite_id: u8,
    pub kem_ciphertext: Vec<u8>,
    pub wrap_nonce: [u8; V3_NONCE_LEN],
    pub wrapped_dek: [u8; V3_WRAPPED_DEK_LEN],
    pub content_nonce: [u8; V3_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl EnvelopeV3 {
    /// Serialize this Envelope v3 into its wire byte representation (`0x06...`).
    ///
    /// # Errors
    /// Returns an error if `kem_ciphertext.len()` does not match
    /// [`MLKEM1024_CT_LEN`].
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let kem_len = u16::try_from(self.kem_ciphertext.len()).map_err(|_| {
            anyhow::Error::new(EnvelopeV3Error::Malformed("kem_ct len overflow".into()))
        })?;
        let total = 1
            + 1
            + 2
            + self.kem_ciphertext.len()
            + V3_NONCE_LEN
            + V3_WRAPPED_DEK_LEN
            + V3_NONCE_LEN
            + self.ciphertext.len();
        let mut out = Vec::with_capacity(total);
        out.push(ENVELOPE_V3_VERSION);
        out.push(self.suite_id);
        out.extend_from_slice(&kem_len.to_be_bytes());
        out.extend_from_slice(&self.kem_ciphertext);
        out.extend_from_slice(&self.wrap_nonce);
        out.extend_from_slice(&self.wrapped_dek);
        out.extend_from_slice(&self.content_nonce);
        out.extend_from_slice(&self.ciphertext);
        Ok(out)
    }

    /// Parse wire bytes into a validated [`EnvelopeV3`].
    ///
    /// # Errors
    /// Fails closed with [`EnvelopeV3Error`] on wrong version, unknown suite,
    /// wrong KEM ciphertext length, or truncated buffer.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const PREFIX_LEN: usize = 1 + 1 + 2;
        let version = bytes.first().copied().unwrap_or(0);
        let suite_id = bytes.get(1).copied().unwrap_or(0);
        let kem_len_u16 = if bytes.len() >= PREFIX_LEN {
            u16::from_be_bytes([bytes[2], bytes[3]])
        } else {
            0
        };
        match ai_memory_core::trust_kernel::envelope_crypto::validate_envelope_v3_header(
            bytes.len(),
            version,
            suite_id,
            kem_len_u16,
        ) {
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeV3HeaderOutcome::TooShortPrefix => {
                return Err(anyhow::Error::new(EnvelopeV3Error::Malformed(format!(
                    "buffer too short ({} bytes, need at least {PREFIX_LEN})",
                    bytes.len()
                ))));
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeV3HeaderOutcome::WrongVersion => {
                return Err(anyhow::Error::new(EnvelopeV3Error::Malformed(format!(
                    "unexpected wire version 0x{version:02x}, expected 0x{ENVELOPE_V3_VERSION:02x}"
                ))));
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeV3HeaderOutcome::UnsupportedSuite => {
                return Err(anyhow::Error::new(EnvelopeV3Error::UnsupportedSuite {
                    suite_id,
                }));
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeV3HeaderOutcome::InvalidKemLen => {
                return Err(anyhow::Error::new(EnvelopeV3Error::Malformed(format!(
                    "invalid ML-KEM-1024 ciphertext length {kem_len_u16} (expected {MLKEM1024_CT_LEN})"
                ))));
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeV3HeaderOutcome::TruncatedBody => {
                let min_len = PREFIX_LEN
                    + MLKEM1024_CT_LEN
                    + V3_NONCE_LEN
                    + V3_WRAPPED_DEK_LEN
                    + V3_NONCE_LEN
                    + V3_TAG_LEN;
                return Err(anyhow::Error::new(EnvelopeV3Error::Malformed(format!(
                    "truncated envelope v3 ({} bytes, need at least {min_len})",
                    bytes.len()
                ))));
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeV3HeaderOutcome::Valid => {}
        }
        let kem_len = usize::from(kem_len_u16);
        let kem_end = PREFIX_LEN + kem_len;
        let wrap_nonce_end = kem_end + V3_NONCE_LEN;
        let wrapped_dek_end = wrap_nonce_end + V3_WRAPPED_DEK_LEN;
        let content_nonce_end = wrapped_dek_end + V3_NONCE_LEN;
        if bytes.len() < content_nonce_end + V3_TAG_LEN {
            return Err(anyhow::Error::new(EnvelopeV3Error::Malformed(format!(
                "buffer truncated ({} bytes, need at least {})",
                bytes.len(),
                content_nonce_end + V3_TAG_LEN
            ))));
        }
        let kem_ciphertext = bytes[PREFIX_LEN..kem_end].to_vec();
        let wrap_nonce: [u8; V3_NONCE_LEN] = bytes[kem_end..wrap_nonce_end]
            .try_into()
            .map_err(|_| anyhow::Error::new(EnvelopeV3Error::Malformed("bad wrap_nonce".into())))?;
        let wrapped_dek: [u8; V3_WRAPPED_DEK_LEN] = bytes[wrap_nonce_end..wrapped_dek_end]
            .try_into()
            .map_err(|_| {
                anyhow::Error::new(EnvelopeV3Error::Malformed("bad wrapped_dek".into()))
            })?;
        let content_nonce: [u8; V3_NONCE_LEN] = bytes[wrapped_dek_end..content_nonce_end]
            .try_into()
            .map_err(|_| {
                anyhow::Error::new(EnvelopeV3Error::Malformed("bad content_nonce".into()))
            })?;
        let ciphertext = bytes[content_nonce_end..].to_vec();
        Ok(Self {
            suite_id,
            kem_ciphertext,
            wrap_nonce,
            wrapped_dek,
            content_nonce,
            ciphertext,
        })
    }
}

/// Build the canonical length-prefixed AAD binding
/// `(version=3, wire=0x06, suite_id, agent_id, memory_id, role)`.
fn build_aad(suite_id: u8, binding: EnvelopeV3Binding<'_>, role: u8) -> Result<Vec<u8>> {
    let agent_len = u32::try_from(binding.agent_id.len())
        .map_err(|_| anyhow!("agent_id length exceeds u32"))?;
    let memory_len = u32::try_from(binding.memory_id.len())
        .map_err(|_| anyhow!("memory_id length exceeds u32"))?;
    let mut aad = Vec::with_capacity(
        V3_AAD_DOMAIN.len() + 3 + 4 + binding.agent_id.len() + 4 + binding.memory_id.len() + 1,
    );
    aad.extend_from_slice(V3_AAD_DOMAIN);
    aad.push(ENVELOPE_V3_LOGICAL_VERSION);
    aad.push(ENVELOPE_V3_VERSION);
    aad.push(suite_id);
    aad.extend_from_slice(&agent_len.to_be_bytes());
    aad.extend_from_slice(binding.agent_id.as_bytes());
    aad.extend_from_slice(&memory_len.to_be_bytes());
    aad.extend_from_slice(binding.memory_id.as_bytes());
    aad.push(role);
    Ok(aad)
}

/// Fill a fixed-size byte array directly from `OsRng.next_u64()` words so no
/// constant zero-array literal flows into key or nonce material (CodeQL
/// `rust/hard-coded-cryptographic-value`).
fn random_bytes_array<const N: usize>() -> [u8; N] {
    let mut word = OsRng.next_u64();
    std::array::from_fn(|idx| {
        let lane = idx % size_of::<u64>();
        if idx > 0 && lane == 0 {
            word = OsRng.next_u64();
        }
        word.to_le_bytes()[lane]
    })
}

/// Derive a 32-byte AES-256-GCM wrapping key via HKDF-SHA-384 from the
/// ML-KEM-1024 shared secret, salted with the KEM ciphertext.
fn derive_kek_sha384(
    shared_secret: &[u8],
    kem_ciphertext: &[u8],
) -> Result<Zeroizing<[u8; V3_KEY_LEN]>> {
    let hk = Hkdf::<Sha384>::new(Some(kem_ciphertext), shared_secret);
    let mut okm = Zeroizing::new(random_bytes_array::<V3_KEY_LEN>());
    hk.expand(V3_HKDF_INFO, okm.as_mut_slice())
        .map_err(|_| anyhow!("HKDF-SHA-384 expand failed"))?;
    Ok(okm)
}

fn aes_256_gcm_seal(
    key_bytes: &[u8; V3_KEY_LEN],
    nonce_bytes: [u8; V3_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| anyhow!("AES-256-GCM key initialization failed"))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(aad),
        &mut buf,
    )
    .map_err(|_| anyhow!("AES-256-GCM seal failed"))?;
    Ok(buf)
}

fn aes_256_gcm_open(
    key_bytes: &[u8; V3_KEY_LEN],
    nonce_bytes: [u8; V3_NONCE_LEN],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| anyhow::Error::new(EnvelopeV3Error::AuthenticationFailed))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = Zeroizing::new(ciphertext_and_tag.to_vec());
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            buf.as_mut_slice(),
        )
        .map_err(|_| anyhow::Error::new(EnvelopeV3Error::AuthenticationFailed))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Encrypt `content` into a post-quantum Envelope v3 (`0x06`) using
/// ML-KEM-1024 -> HKDF-SHA-384 -> AES-256-GCM with a per-record DEK and full
/// AAD binding `(version=3, suite_id, agent_id, memory_id)`.
///
/// # Errors
/// Returns an error if `agent_id` or `memory_id` is empty, KEM encapsulation
/// fails, KDF fails, or AES-256-GCM sealing fails.
pub fn encrypt_v3(
    content: &str,
    recipient_pk: &MlKemPublicKey,
    binding: EnvelopeV3Binding<'_>,
) -> Result<EnvelopeV3> {
    if binding.agent_id.is_empty() || binding.memory_id.is_empty() {
        return Err(anyhow::Error::new(EnvelopeV3Error::BindingRequired));
    }
    let suite_id = SUITE_MLKEM1024_HKDF_SHA384_AES256GCM;

    // 1. Fresh random 32-byte per-record DEK (preserves 0x04 crypto-erase).
    let dek = Zeroizing::new(random_bytes_array::<V3_KEY_LEN>());

    // 2. ML-KEM-1024 encapsulation -> HKDF-SHA-384 -> 32-byte KEK.
    let (kem_ciphertext, shared_secret) = recipient_pk.encapsulate()?;
    let kek = derive_kek_sha384(shared_secret.as_ref(), &kem_ciphertext)?;

    // 3. Wrap the per-record DEK under the KEK with AES-256-GCM + AAD(role=dek_wrap).
    let wrap_nonce = random_bytes_array::<V3_NONCE_LEN>();
    let wrap_aad = build_aad(suite_id, binding, ROLE_DEK_WRAP)?;
    let wrapped_vec = aes_256_gcm_seal(&kek, wrap_nonce, &wrap_aad, dek.as_ref())?;
    let wrapped_dek: [u8; V3_WRAPPED_DEK_LEN] =
        wrapped_vec.as_slice().try_into().map_err(|_| {
            anyhow!(
                "unexpected wrapped DEK length {} (expected {V3_WRAPPED_DEK_LEN})",
                wrapped_vec.len()
            )
        })?;

    // 4. Seal content under the per-record DEK with AES-256-GCM + AAD(role=content_seal).
    let content_nonce = random_bytes_array::<V3_NONCE_LEN>();
    let content_aad = build_aad(suite_id, binding, ROLE_CONTENT_SEAL)?;
    let ciphertext = aes_256_gcm_seal(&dek, content_nonce, &content_aad, content.as_bytes())?;

    Ok(EnvelopeV3 {
        suite_id,
        kem_ciphertext,
        wrap_nonce,
        wrapped_dek,
        content_nonce,
        ciphertext,
    })
}

/// Decrypt an [`EnvelopeV3`] using `recipient_sk` and the expected AAD
/// `binding`. Fails closed on any key mismatch, AAD mismatch, or tampering.
///
/// # Errors
/// Returns [`EnvelopeV3Error`] on binding absence, unsupported suite, or AEAD
/// authentication failure, or an error on invalid UTF-8 plaintext.
pub fn decrypt_v3(
    envelope: &EnvelopeV3,
    recipient_sk: &MlKemSecretKey,
    binding: EnvelopeV3Binding<'_>,
) -> Result<String> {
    if binding.agent_id.is_empty() || binding.memory_id.is_empty() {
        return Err(anyhow::Error::new(EnvelopeV3Error::BindingRequired));
    }
    if envelope.suite_id != SUITE_MLKEM1024_HKDF_SHA384_AES256GCM {
        return Err(anyhow::Error::new(EnvelopeV3Error::UnsupportedSuite {
            suite_id: envelope.suite_id,
        }));
    }

    // 1. ML-KEM-1024 decapsulation -> HKDF-SHA-384 -> KEK.
    let shared_secret = recipient_sk.decapsulate(&envelope.kem_ciphertext)?;
    let kek = derive_kek_sha384(shared_secret.as_ref(), &envelope.kem_ciphertext)?;

    // 2. Unwrap the per-record DEK.
    let wrap_aad = build_aad(envelope.suite_id, binding, ROLE_DEK_WRAP)?;
    let dek_vec = aes_256_gcm_open(&kek, envelope.wrap_nonce, &wrap_aad, &envelope.wrapped_dek)?;
    let dek_arr: [u8; V3_KEY_LEN] = dek_vec
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::Error::new(EnvelopeV3Error::AuthenticationFailed))?;
    let dek = Zeroizing::new(dek_arr);

    // 3. Decrypt the inner content.
    let content_aad = build_aad(envelope.suite_id, binding, ROLE_CONTENT_SEAL)?;
    let plaintext_bytes = aes_256_gcm_open(
        &dek,
        envelope.content_nonce,
        &content_aad,
        &envelope.ciphertext,
    )?;
    String::from_utf8(plaintext_bytes.to_vec()).context("envelope v3 plaintext is not valid UTF-8")
}

/// Seal `content` to wire-serialized Envelope v3 (`0x06`) bytes.
///
/// # Errors
/// Propagates errors from [`encrypt_v3`] and [`EnvelopeV3::to_bytes`].
pub fn seal_content_v3(
    content: &str,
    recipient_pk: &MlKemPublicKey,
    binding: EnvelopeV3Binding<'_>,
) -> Result<Vec<u8>> {
    encrypt_v3(content, recipient_pk, binding)?.to_bytes()
}

/// Parse and decrypt wire-serialized Envelope v3 (`0x06`) bytes.
///
/// # Errors
/// Propagates errors from [`EnvelopeV3::from_bytes`] and [`decrypt_v3`].
pub fn open_content_v3(
    envelope_bytes: &[u8],
    recipient_sk: &MlKemSecretKey,
    binding: EnvelopeV3Binding<'_>,
) -> Result<String> {
    let env = EnvelopeV3::from_bytes(envelope_bytes)?;
    decrypt_v3(&env, recipient_sk, binding)
}

/// Seal `content` to Envelope v3 (`0x06`) using an arbitrary [`super::keystore::KemKeyStore`]
/// boundary (e.g., [`super::keystore::FileKemKeyStore`] or an external HSM/KMS
/// implementation).
///
/// # Errors
/// Propagates keystore or AEAD sealing failures.
pub fn seal_content_v3_with_store(
    content: &str,
    agent_id: &str,
    memory_id: &str,
    store: &dyn super::keystore::KemKeyStore,
) -> Result<Vec<u8>> {
    let public = store.get_or_create_public_key(agent_id)?;
    seal_content_v3(
        content,
        &public,
        EnvelopeV3Binding::new(agent_id, memory_id),
    )
}

/// Open an Envelope v3 (`0x06`) using an arbitrary [`super::keystore::KemKeyStore`]
/// boundary (read-never-mints: returns [`super::KeyAbsent`] if missing).
///
/// Loads only the secret decapsulation key (`KemKeyStore::secret_key`), never
/// touching `.mlkem1024.pub` on file-backed stores.
///
/// # Errors
/// Returns [`super::KeyAbsent`] if the ML-KEM-1024 private key is absent in
/// `store`, or [`EnvelopeV3Error`] on parse / authentication failure.
pub fn open_content_v3_with_store(
    envelope_bytes: &[u8],
    agent_id: &str,
    memory_id: &str,
    store: &dyn super::keystore::KemKeyStore,
) -> Result<String> {
    let secret = store.secret_key(agent_id)?.ok_or_else(|| {
        let dir = super::keypair::keypair_persist_dir().unwrap_or_default();
        let (_, expected_path) = mlkem_key_paths(agent_id, &dir);
        anyhow::Error::new(super::KeyAbsent {
            agent_id: agent_id.to_string(),
            expected_path,
        })
    })?;
    open_content_v3(
        envelope_bytes,
        &secret,
        EnvelopeV3Binding::new(agent_id, memory_id),
    )
}

/// Open an Envelope v3 (`0x06`) using `agent_id`'s persisted ML-KEM-1024 key
/// from `AI_MEMORY_KEY_DIR` via [`super::keystore::FileKemKeyStore`]
/// (read-never-mints: returns [`super::KeyAbsent`] if missing).
///
/// # Errors
/// Returns [`super::KeyAbsent`] if the ML-KEM-1024 private key is absent, or
/// [`EnvelopeV3Error`] on parse / authentication failure.
pub fn open_content_v3_from_disk(
    envelope_bytes: &[u8],
    agent_id: &str,
    memory_id: &str,
) -> Result<String> {
    let dir = super::keypair::keypair_persist_dir()?;
    let store = super::keystore::FileKemKeyStore::new(dir);
    open_content_v3_with_store(envelope_bytes, agent_id, memory_id, &store)
}

/// Decrypt a classical Envelope v2 (`0x02`) or classical per-record (`0x03`)
/// envelope with `x25519_sk` and re-seal it into a post-quantum Envelope v3
/// (`0x06`: ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM) bound to `binding`.
///
/// Preserves plaintext fidelity byte-for-byte and fails closed on erased
/// (`0x04`), tampered, truncated, or unsupported envelopes.
///
/// # Errors
/// Returns an error if the source envelope cannot be decrypted with `x25519_sk`
/// or if re-sealing into Envelope v3 fails.
pub fn reseal_v2_to_v3(
    classical_envelope_bytes: &[u8],
    x25519_sk: &StaticSecret,
    mlkem_pk: &MlKemPublicKey,
    binding: EnvelopeV3Binding<'_>,
) -> Result<Vec<u8>> {
    let mut plaintext = match classical_envelope_bytes.first() {
        Some(&ENVELOPE_VERSION) => {
            let env = Envelope::from_bytes(classical_envelope_bytes)?;
            let raw = decrypt_bytes(&env, x25519_sk)?;
            String::from_utf8(raw).context("v2 envelope plaintext is not valid UTF-8")?
        }
        Some(&RECORD_ENVELOPE_VERSION) => {
            open_v3_classical_per_record_with_secret(classical_envelope_bytes, x25519_sk)?
        }
        Some(&ERASED_ENVELOPE_VERSION) => {
            return Err(anyhow!(
                "cannot reseal crypto-erased (0x04) envelope: content is permanently destroyed"
            ));
        }
        Some(&ENVELOPE_V3_VERSION) => {
            return Err(anyhow!(
                "envelope is already post-quantum Envelope v3 (0x06)"
            ));
        }
        Some(&other) => {
            return Err(anyhow!(
                "cannot reseal unsupported envelope version 0x{other:02x} to Envelope v3"
            ));
        }
        None => {
            return Err(anyhow!(
                "cannot reseal empty envelope buffer to Envelope v3"
            ));
        }
    };
    let resealed = seal_content_v3(&plaintext, mlkem_pk, binding);
    plaintext.zeroize();
    resealed
}

/// Re-seal helper backed by an explicit [`super::keystore::KemKeyStore`]
/// boundary: loads `agent_id`'s classical X25519 secret key from `key_dir`
/// (read-only) and obtains `agent_id`'s ML-KEM-1024 public key from `store`,
/// upgrading a `0x02` or `0x03` envelope to Envelope v3 (`0x06`).
///
/// # Errors
/// Returns [`super::KeyAbsent`] if the X25519 key is absent, or propagates
/// decryption / re-seal / keystore errors.
pub fn reseal_agent_envelope_to_v3_with_store(
    classical_envelope_bytes: &[u8],
    agent_id: &str,
    memory_id: &str,
    key_dir: &Path,
    store: &dyn super::keystore::KemKeyStore,
) -> Result<Vec<u8>> {
    let x25519_kp = load_keypair_in(agent_id, key_dir)?.ok_or_else(|| {
        let (_, expected_path) = super::x25519_key_paths(agent_id, key_dir);
        anyhow::Error::new(super::KeyAbsent {
            agent_id: agent_id.to_string(),
            expected_path,
        })
    })?;
    let mlkem_pk = store.get_or_create_public_key(agent_id)?;
    reseal_v2_to_v3(
        classical_envelope_bytes,
        &x25519_kp.secret,
        &mlkem_pk,
        EnvelopeV3Binding::new(agent_id, memory_id),
    )
}

/// Disk-backed convenience re-seal helper: delegates to
/// [`reseal_agent_envelope_to_v3_with_store`] over [`super::keystore::FileKemKeyStore`].
///
/// # Errors
/// Returns [`super::KeyAbsent`] if the X25519 key is absent, or propagates
/// decryption / re-seal / key-persistence errors.
pub fn reseal_agent_envelope_to_v3_in(
    classical_envelope_bytes: &[u8],
    agent_id: &str,
    memory_id: &str,
    key_dir: &Path,
) -> Result<Vec<u8>> {
    let store = super::keystore::FileKemKeyStore::new(key_dir);
    reseal_agent_envelope_to_v3_with_store(
        classical_envelope_bytes,
        agent_id,
        memory_id,
        key_dir,
        &store,
    )
}

/// Open an Envelope v3 (`0x06`) from an explicit `key_dir` via
/// [`super::keystore::FileKemKeyStore`] (for tests and non-default key-directory
/// callers).
///
/// # Errors
/// Returns [`super::KeyAbsent`] if the ML-KEM-1024 key is absent, or propagates
/// parse / authentication errors.
pub fn open_content_v3_in(
    envelope_bytes: &[u8],
    agent_id: &str,
    memory_id: &str,
    key_dir: &Path,
) -> Result<String> {
    let store = super::keystore::FileKemKeyStore::new(key_dir);
    open_content_v3_with_store(envelope_bytes, agent_id, memory_id, &store)
}

/// Helper to decrypt a `0x03` classical per-record envelope given an explicit
/// X25519 `StaticSecret` (used by [`reseal_v2_to_v3`]).
fn open_v3_classical_per_record_with_secret(
    envelope_bytes: &[u8],
    my_sk: &StaticSecret,
) -> Result<String> {
    use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce as ChaNonce};

    let header = 1 + 2;
    if envelope_bytes.len() < header {
        return Err(anyhow!("per-record envelope too short for header"));
    }
    let wrapped_len = usize::from(u16::from_be_bytes([envelope_bytes[1], envelope_bytes[2]]));
    let wrapped_end = header + wrapped_len;
    let nonce_end = wrapped_end + super::NONCE_LEN;
    if envelope_bytes.len() < nonce_end + super::TAG_LEN {
        return Err(anyhow!(
            "per-record envelope too short: len {} < {}",
            envelope_bytes.len(),
            nonce_end + super::TAG_LEN
        ));
    }
    let wrapped = &envelope_bytes[header..wrapped_end];
    let inner_nonce = &envelope_bytes[wrapped_end..nonce_end];
    let inner_ct = &envelope_bytes[nonce_end..];

    let mut dek = super::seal::unwrap_record_key(wrapped, my_sk)?;
    if dek.len() != super::RECORD_DEK_LEN {
        dek.zeroize();
        return Err(anyhow!("unwrapped DEK has wrong length"));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&dek));
    dek.zeroize();
    let plaintext = cipher
        .decrypt(
            ChaNonce::from_slice(inner_nonce),
            Payload {
                msg: inner_ct,
                aad: &[RECORD_ENVELOPE_VERSION],
            },
        )
        .map_err(|e| anyhow!("per-record content decrypt failed (authentication): {e}"))?;
    String::from_utf8(plaintext).context("envelope plaintext is not valid UTF-8")
}

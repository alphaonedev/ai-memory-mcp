// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! At-rest encryption activation, per-record (`0x03`) sealing, crypto-erase
//! predicates, and envelope-version dispatch for reads (#228, #1956, #8278).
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

use super::envelope::{Envelope, NONCE_LEN, TAG_LEN, decrypt, decrypt_bytes, encrypt_bytes};
use super::keypair::{get_or_create_keypair, key_absent_error, load_keypair};
use anyhow::{Context, Result, anyhow};
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng as AeadOsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use std::sync::atomic::Ordering;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

/// v1.0.0 (#1956) — per-record DEK length in bytes (a ChaCha20-Poly1305
/// key). Random per record; only ever persisted WRAPPED under the KEK.
pub(super) const RECORD_DEK_LEN: usize = 32;

/// v1.0.0 (#1956) — AEAD associated data for the per-record inner content
/// seal: the single scheme-version byte, so an inner ciphertext cannot be
/// reinterpreted under a different envelope version without failing the tag.
const RECORD_INNER_AAD: &[u8] = &[super::RECORD_ENVELOPE_VERSION];

/// Env var selecting the at-rest encryption envelope version (`#10521` Phase 2).
///
/// Accepted post-quantum values: `"v3"`, `"3"`, `"0x06"`, `"6"`, `"mlkem1024"`,
/// `"pqc"` (case-insensitive). Unset or `"v2"`/`"0x03"` keeps the classical
/// per-record ChaCha20-Poly1305 (`0x03`) envelope default.
pub const ENV_ENVELOPE_VERSION: &str = "AI_MEMORY_ENVELOPE_VERSION";

/// True when `AI_MEMORY_ENVELOPE_VERSION` selects post-quantum Envelope v3
/// (`0x06`: ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM) for new at-rest seals.
#[must_use]
pub fn active_envelope_v3_enabled() -> bool {
    matches!(
        std::env::var(ENV_ENVELOPE_VERSION)
            .ok()
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref(),
        Some("v3" | "3" | "0x06" | "6" | "mlkem1024" | "pqc")
    )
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
    if active_envelope_v3_enabled() {
        use super::keystore::{FileKemKeyStore, KemKeyStore as _};
        let dir = super::keypair::keypair_persist_dir()?;
        let store = FileKemKeyStore::new(dir);
        return Ok(store.public_key(agent_id)?.is_none());
    }
    Ok(load_keypair(agent_id)?.is_none())
}

/// Pre-resolved key state returned by [`seal_preflight_bound`] so guarded
/// write paths (`write_seal.rs` / `row_decode.rs`) check key presence and
/// obtain the cached recipient key in ONE single pass instead of double-loading
/// across `seal_would_mint` + `seal_content_bound`.
#[derive(Debug, Clone)]
pub enum SealPreflight {
    /// At-rest encryption is disabled or `content` is empty.
    Disabled,
    /// Encryption is enabled and no live key exists yet; caller must run the
    /// `#3718` sealed-rows count guard before minting.
    WouldMint,
    /// Envelope v3 (`0x06`) is active and the cached ML-KEM-1024 public key is
    /// already verified and ready to seal without another keystore lookup.
    ReadyV3(super::mlkem_keypair::MlKemPublicKey),
    /// Classical per-record (`0x03`) is active and the cached X25519 public key
    /// is already ready to seal without another keystore lookup.
    ReadyClassical(PublicKey),
}

impl SealPreflight {
    /// True iff sealing would mint a brand-new keypair (triggering the `#3718`
    /// sealed-row count guard).
    #[must_use]
    pub const fn would_mint(&self) -> bool {
        matches!(self, Self::WouldMint)
    }
}

/// Directory-explicit Envelope v3 preflight core used by
/// [`seal_preflight_bound`] (and hermetic unit tests with zero env mutation).
pub(super) fn seal_preflight_v3_in(
    content: &str,
    agent_id: &str,
    dir: &std::path::Path,
) -> Result<SealPreflight> {
    if content.is_empty() {
        return Ok(SealPreflight::Disabled);
    }
    if agent_id.is_empty() {
        return Err(anyhow!(
            "encryption at rest is enabled (Envelope v3) but memory has no agent_id — \
             refusing to store plaintext"
        ));
    }
    use super::keystore::{FileKemKeyStore, KemKeyStore as _};
    let store = FileKemKeyStore::new(dir);
    match store.public_key(agent_id)? {
        Some(pk) => Ok(SealPreflight::ReadyV3(pk)),
        None => Ok(SealPreflight::WouldMint),
    }
}

/// Single-pass preflight for guarded at-rest sealing: checks activation,
/// validates `agent_id`, and returns a cached public key when already present
/// (eliminating the double load between `seal_would_mint` and
/// `seal_content_bound`).
///
/// # Errors
/// Fails closed if encryption is enabled with an empty `agent_id`, or if the
/// key directory / key file fails security checks.
pub fn seal_preflight_bound(content: &str, agent_id: &str) -> Result<SealPreflight> {
    if !encryption_enabled(None) || content.is_empty() {
        return Ok(SealPreflight::Disabled);
    }
    if active_envelope_v3_enabled() {
        let dir = super::keypair::keypair_persist_dir()?;
        return seal_preflight_v3_in(content, agent_id, &dir);
    }
    if agent_id.is_empty() {
        return Err(anyhow!(
            "at-rest encryption enabled but memory has no agent_id to key encryption to (fail-closed)"
        ));
    }
    match load_keypair(agent_id)? {
        Some(kp) => Ok(SealPreflight::ReadyClassical(kp.public)),
        None => Ok(SealPreflight::WouldMint),
    }
}

/// Complete a bound at-rest seal using the pre-resolved [`SealPreflight`]
/// without re-reading keys from disk on the warm path.
///
/// # Errors
/// Fails closed on empty `memory_id` (Envelope v3), keystore persistence error,
/// or AEAD failure.
pub fn seal_content_with_preflight(
    preflight: SealPreflight,
    content: &str,
    agent_id: &str,
    memory_id: &str,
) -> Result<Option<(Vec<u8>, String)>> {
    match preflight {
        SealPreflight::Disabled => Ok(None),
        SealPreflight::ReadyV3(pk) => {
            if memory_id.is_empty() {
                return Err(anyhow!(
                    "encryption at rest is enabled (Envelope v3) but memory has no memory_id — \
                     refusing to store unbound ciphertext"
                ));
            }
            let bytes = super::envelope_v3::seal_content_v3(
                content,
                &pk,
                super::envelope_v3::EnvelopeV3Binding::new(agent_id, memory_id),
            )?;
            Ok(Some((bytes, String::new())))
        }
        SealPreflight::ReadyClassical(pk) => {
            let sealed = seal_content_per_record(content, &pk)?;
            Ok(Some((sealed, String::new())))
        }
        SealPreflight::WouldMint => seal_content_bound(content, agent_id, memory_id),
    }
}

/// `#10521` Phase 2 — seal `content` with row-identity binding (`memory_id`).
///
/// When `AI_MEMORY_ENVELOPE_VERSION=v3` (and at-rest encryption is active),
/// seals into post-quantum Envelope v3 (`0x06`: ML-KEM-1024 + HKDF-SHA-384 +
/// AES-256-GCM) through [`super::keystore::FileKemKeyStore`]; otherwise
/// delegates to [`seal_content`] (`0x03` classical per-record envelope).
///
/// # Errors
/// Fails closed if `agent_id` or `memory_id` is empty when encryption is active,
/// or on keystore / AEAD errors.
pub fn seal_content_bound(
    content: &str,
    agent_id: &str,
    memory_id: &str,
) -> Result<Option<(Vec<u8>, String)>> {
    if !encryption_enabled(None) || content.is_empty() {
        return Ok(None);
    }
    if active_envelope_v3_enabled() {
        if agent_id.is_empty() {
            return Err(anyhow!(
                "encryption at rest is enabled (Envelope v3) but memory has no agent_id — \
                 refusing to store plaintext"
            ));
        }
        if memory_id.is_empty() {
            return Err(anyhow!(
                "encryption at rest is enabled (Envelope v3) but memory has no memory_id — \
                 refusing to store unbound ciphertext"
            ));
        }
        let dir = super::keypair::keypair_persist_dir()?;
        let store = super::keystore::FileKemKeyStore::new(dir);
        let bytes =
            super::envelope_v3::seal_content_v3_with_store(content, agent_id, memory_id, &store)?;
        return Ok(Some((bytes, String::new())));
    }
    seal_content(content, agent_id)
}

/// Env var gating at-rest encryption. Named const (v1.0.0 §5.3 cutline
/// ruling) so `crate::enterprise_federation_posture` can check the
/// certified-posture requirement `AI_MEMORY_ENCRYPT_AT_REST=1` without
/// re-declaring the env-var-name literal.
pub const ENV_ENCRYPT_AT_REST: &str = "AI_MEMORY_ENCRYPT_AT_REST";

/// Consult the \[encryption\].at_rest config flag OR the
/// `AI_MEMORY_ENCRYPT_AT_REST=1` env var. Truthy env values:
/// `1` / `true` / `yes` / `on` (case-insensitive). Used by the storage
/// write path to gate the encrypt-on-insert / decrypt-on-read branches.
///
/// Either truthy source enables encryption: the explicit `config_flag`
/// argument, the process-wide [`super::set_config_at_rest`] seed (config.toml),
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
    if super::CONFIG_AT_REST.load(Ordering::Relaxed) {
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
pub fn seal_content(content: &str, agent_id: &str) -> Result<Option<(Vec<u8>, String)>> {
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

/// #1956 \[R56\] — seal `content` under a fresh random per-record DEK, wrap
/// the DEK under the recipient master KEK, and return the self-describing
/// `0x03` [`super::RECORD_ENVELOPE_VERSION`] envelope bytes for `encrypted_envelope`.
/// See [`super::RECORD_ENVELOPE_VERSION`] for the wire layout.
///
/// # Errors
/// * Returns `Err` when the inner AEAD seal or the DEK-wrap fails.
pub fn seal_content_per_record(content: &str, recipient_pk: &PublicKey) -> Result<Vec<u8>> {
    // 1. Fresh random per-record DEK.
    let mut dek: [u8; RECORD_DEK_LEN] = ChaCha20Poly1305::generate_key(&mut AeadOsRng).into();

    // 2. Seal the content under the DEK (ChaCha20-Poly1305, random nonce,
    //    scheme-version AAD).
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&dek));
    let inner_nonce_val = ChaCha20Poly1305::generate_nonce(&mut AeadOsRng);
    let inner_nonce: [u8; NONCE_LEN] = inner_nonce_val.into();
    let inner_ct = cipher
        .encrypt(
            &inner_nonce_val,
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
    out.push(super::RECORD_ENVELOPE_VERSION);
    out.extend_from_slice(&wrapped_len.to_be_bytes());
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&inner_nonce);
    out.extend_from_slice(&inner_ct);
    Ok(out)
}

/// [`super::CRYPTO_ERASABLE_ENVELOPE_VERSIONS`] as SQL integers, for the Postgres
/// `get_byte(encrypted_envelope, 0) = ANY($n::int[])` erase predicates.
#[must_use]
pub fn crypto_erasable_envelope_version_codes() -> Vec<i32> {
    super::CRYPTO_ERASABLE_ENVELOPE_VERSIONS
        .iter()
        .map(|version| i32::from(*version))
        .collect()
}

/// #1956 \[R56\] — has this `encrypted_envelope` already been crypto-erased
/// (rewritten to the `0x04` marker)? A read of such a row fails-closed.
#[must_use]
pub fn envelope_is_erased(envelope_bytes: &[u8]) -> bool {
    matches!(
        ai_memory_core::trust_kernel::envelope_crypto::classify_envelope_version(
            envelope_bytes.first().copied()
        ),
        ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::Erased
    )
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
/// * Returns the typed [`super::KeyAbsent`] (#3718) when `agent_id` has no key on
///   disk: DISTINCT from an AEAD failure, and nothing is minted — a read
///   never creates key material.
pub fn open_content(envelope_bytes: &[u8], agent_id: &str) -> Result<String> {
    let dispatch = ai_memory_core::trust_kernel::envelope_crypto::classify_envelope_version(
        envelope_bytes.first().copied(),
    );
    if !ai_memory_core::trust_kernel::envelope_crypto::unbound_open_admitted(dispatch) {
        return match dispatch {
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::Erased => {
                Err(anyhow!(
                    "record has been crypto-erased (envelope key destroyed); content is unrecoverable"
                ))
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::PqcV3 => {
                Err(anyhow::Error::new(super::EnvelopeV3Error::BindingRequired))
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::ReservedPqc => {
                let version = envelope_bytes.first().copied().unwrap_or(0);
                Err(anyhow::Error::new(super::ReservedEnvelopeVersionError {
                    version,
                }))
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::ScopeBound => {
                Err(anyhow::Error::new(
                    super::scope::ScopeEnvelopeError::BindingRequired,
                ))
            }
            ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::Unknown
            | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::LegacyAgent
            | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::PerRecord => {
                // Unknown version / empty slice: Envelope::from_bytes returns
                // the typed parse error.
                let _ = Envelope::from_bytes(envelope_bytes)?;
                Err(anyhow!("envelope version refused on unbound read"))
            }
        };
    }
    match dispatch {
        ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::PerRecord => {
            open_content_per_record(envelope_bytes, agent_id)
        }
        ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::LegacyAgent => {
            let env = Envelope::from_bytes(envelope_bytes)?;
            // #3718 — a READ never mints: absent key => typed KeyAbsent.
            let kp = load_keypair(agent_id)?.ok_or_else(|| key_absent_error(agent_id))?;
            decrypt(&env, &kp.secret)
        }
        ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::Erased
        | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::ScopeBound
        | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::PqcV3
        | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::ReservedPqc
        | ai_memory_core::trust_kernel::envelope_crypto::EnvelopeVersionDispatch::Unknown => {
            Err(anyhow!("envelope version refused"))
        }
    }
}

/// #1956 \[R56\] — recover plaintext from a per-record (`0x03`) envelope: unwrap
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

/// #1956 \[R56\] — unwrap a per-record DEK from its `0x02` wrapping envelope
/// bytes using the recipient master KEK secret.
pub(super) fn unwrap_record_key(wrapped: &[u8], my_sk: &StaticSecret) -> Result<Vec<u8>> {
    let env = Envelope::from_bytes(wrapped).context("parse wrapped DEK envelope")?;
    decrypt_bytes(&env, my_sk)
}

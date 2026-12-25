// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Scope-key record types, id-bound stanza wrapping/unwrapping, and record
//! transition helpers.

use std::path::Path;

use anyhow::{Context as _, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize as _, Zeroizing};

use super::error::{ScopeKeyStoreError, corrupt, refuse};
use crate::encryption::scope::{
    SCOPE_ENVELOPE_VERSION, SCOPE_KEY_ID_LEN, SCOPE_KEY_LEN, ScopeKey, ScopeKeyId, ScopeKeyRef,
};
use crate::encryption::{
    Envelope, Keypair, decrypt_bytes, encrypt_bytes, fingerprint_public_bytes,
};

/// On-disk record format version.
pub const SCOPE_KEY_RECORD_FORMAT: u32 = 1;
/// #10521 (`PQC-P1-4`) — reserved format version for `v1.1.0` hybrid PQC
/// scope-key records (`format: 2`). Readers in `v1.0.5` inspect `"format"`
/// BEFORE deserializing and fail closed with explicit upgrade guidance.
pub const SCOPE_KEY_RECORD_FORMAT_HYBRID_PQC_RESERVED: u32 = 2;
/// Bytes of SHA-256(namespace) rendered into the file slug.
const SLUG_BYTES: usize = 16;
/// Length of the key-check commitment.
const KEY_CHECK_LEN: usize = 16;
/// HKDF `info` label of the key-check commitment.
const KEY_CHECK_INFO: &[u8] = b"ai-memory/v1.0.0/e2e-scope/key-check/v5";

/// A reader node's KEK public key (its X25519 agent key) and agent id.
#[derive(Clone, Debug)]
pub struct ReaderKek {
    /// Agent id of the reader node (readability; the fingerprint is the key).
    pub agent_id: String,
    /// The reader's X25519 public key.
    pub public: PublicKey,
}

impl ReaderKek {
    /// The reader view of a local keypair.
    #[must_use]
    pub fn from_keypair(kp: &Keypair) -> Self {
        Self {
            agent_id: kp.agent_id.clone(),
            public: kp.public,
        }
    }

    /// Fingerprint of the KEK public key (SHA-256, first 16 bytes, hex).
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint_public_bytes(self.public.as_bytes())
    }
}

/// One reader's copy of the scope key.
///
/// `#10521` (`PQC-P1-4`): intentionally omits `#[serde(deny_unknown_fields)]`
/// so forward-compatible additive PQC metadata fields on format-1 records
/// written during `v1.0.5 -> v1.1.0` rolling upgrades do not trip decode;
/// version gating happens explicitly in [`decode_record`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientStanza {
    /// Agent id of the reader node.
    pub agent_id: String,
    /// Fingerprint of the reader's KEK public key.
    pub kek_fingerprint: String,
    /// The id-bound scope key sealed to the reader KEK (`0x02` envelope,
    /// base64url without padding).
    pub wrapped: String,
}

/// The recovery copy of the scope key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowStanza {
    /// Fingerprint of the deployment recovery public key.
    pub recovery_fingerprint: String,
    /// The id-bound scope key sealed to the recovery key.
    pub wrapped: String,
}

/// One scope-key generation of one namespace.
///
/// `#10521` (`PQC-P1-4`): version-gated in [`decode_record`] without
/// `#[serde(deny_unknown_fields)]` so rolling-upgrade additive fields on
/// format-1 records remain readable while unsupported `format != 1` records
/// still fail closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeKeyRecord {
    /// Record format ([`SCOPE_KEY_RECORD_FORMAT`]).
    pub format: u32,
    /// The namespace this key seals.
    pub namespace: String,
    /// 1-based generation; dense per namespace.
    pub epoch: u32,
    /// Hex of the random key id.
    pub key_id: String,
    /// Hex of the key-check commitment.
    pub key_check: String,
    /// RFC 3339 start of validity (inclusive).
    pub created_at: String,
    /// RFC 3339 end of validity (exclusive); `None` while current.
    pub superseded_at: Option<String>,
    /// One stanza per reader node.
    pub recipients: Vec<RecipientStanza>,
    /// The recovery stanza (always present: a key is never minted without it).
    pub escrow: EscrowStanza,
}

/// What [`super::ScopeKeyStore::mint`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintOutcome {
    /// A new epoch-1 key was minted and escrowed.
    Minted(ScopeKeyRecord),
    /// The namespace already has a key; this is its current record.
    Existing(ScopeKeyRecord),
}

impl MintOutcome {
    /// The current record either way.
    #[must_use]
    pub fn record(&self) -> &ScopeKeyRecord {
        match self {
            Self::Minted(r) | Self::Existing(r) => r,
        }
    }
}

/// What a recipient change did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientChange {
    /// A stanza was added.
    Added,
    /// The reader already held a stanza; nothing written.
    AlreadyPresent,
    /// The stanza was removed.
    Removed,
    /// The reader held no stanza; nothing written.
    Absent,
}

/// The path-safe slug of `namespace`.
#[must_use]
pub(super) fn namespace_slug(namespace: &str) -> String {
    let digest = Sha256::digest(namespace.as_bytes());
    hex::encode(&digest[..SLUG_BYTES])
}

pub(super) fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// The key-check commitment of `secret` at `key_ref` in `namespace`.
fn key_check(
    secret: &[u8; SCOPE_KEY_LEN],
    key_ref: ScopeKeyRef,
    namespace: &str,
) -> Result<[u8; KEY_CHECK_LEN]> {
    let hk = Hkdf::<Sha256>::new(None, secret);
    let mut info =
        Vec::with_capacity(KEY_CHECK_INFO.len() + SCOPE_KEY_ID_LEN + 4 + namespace.len());
    info.extend_from_slice(KEY_CHECK_INFO);
    info.extend_from_slice(&key_ref.key_id.0);
    info.extend_from_slice(&key_ref.epoch.to_be_bytes());
    info.extend_from_slice(namespace.as_bytes());
    let mut out = [0u8; KEY_CHECK_LEN];
    hk.expand(&info, &mut out)
        .map_err(|e| anyhow!("HKDF expand of the scope key check failed: {e}"))?;
    Ok(out)
}

/// The id-bound stanza plaintext. The caller zeroizes the result.
pub(super) fn stanza_plaintext(key: &ScopeKey) -> Result<Vec<u8>> {
    let ns = key.namespace().as_bytes();
    let ns_len =
        u16::try_from(ns.len()).map_err(|_| refuse(ScopeKeyStoreError::NamespaceTooLong))?;
    let key_ref = key.key_ref();
    let mut out = Vec::with_capacity(1 + SCOPE_KEY_ID_LEN + 4 + 2 + ns.len() + SCOPE_KEY_LEN);
    out.push(SCOPE_ENVELOPE_VERSION);
    out.extend_from_slice(&key_ref.key_id.0);
    out.extend_from_slice(&key_ref.epoch.to_be_bytes());
    out.extend_from_slice(&ns_len.to_be_bytes());
    out.extend_from_slice(ns);
    out.extend_from_slice(key.secret_bytes());
    Ok(out)
}

/// Seal `key` to `recipient` and render the stanza bytes.
pub(super) fn wrap_scope_key(key: &ScopeKey, recipient: &PublicKey) -> Result<String> {
    let mut plaintext = stanza_plaintext(key)?;
    let sealed = encrypt_bytes(&plaintext, recipient);
    plaintext.zeroize();
    let envelope = sealed.context("sealing a scope key to a recipient")?;
    Ok(URL_SAFE_NO_PAD.encode(envelope.to_bytes()))
}

/// Parse an id-bound stanza plaintext; `None` on any mismatch. The secret
/// copy is zeroized when the caller drops it.
pub(super) fn parse_stanza_plaintext(
    plaintext: &[u8],
    key_ref: ScopeKeyRef,
    namespace: &str,
) -> Option<Zeroizing<[u8; SCOPE_KEY_LEN]>> {
    let ns = namespace.as_bytes();
    let ns_len = u16::try_from(ns.len()).ok()?;
    let mut expected_head = Vec::with_capacity(1 + SCOPE_KEY_ID_LEN + 4 + 2 + ns.len());
    expected_head.push(SCOPE_ENVELOPE_VERSION);
    expected_head.extend_from_slice(&key_ref.key_id.0);
    expected_head.extend_from_slice(&key_ref.epoch.to_be_bytes());
    expected_head.extend_from_slice(&ns_len.to_be_bytes());
    expected_head.extend_from_slice(ns);
    if plaintext.len() != expected_head.len() + SCOPE_KEY_LEN
        || !plaintext.starts_with(&expected_head)
    {
        return None;
    }
    let secret: [u8; SCOPE_KEY_LEN] = plaintext[expected_head.len()..].try_into().ok()?;
    Some(Zeroizing::new(secret))
}

/// Build the record for a freshly generated key.
pub(super) fn build_record(
    key: &ScopeKey,
    readers: &[ReaderKek],
    recovery: &PublicKey,
    created_at: String,
) -> Result<ScopeKeyRecord> {
    let key_ref = key.key_ref();
    let mut recipients = Vec::with_capacity(readers.len());
    for reader in readers {
        let fingerprint = reader.fingerprint();
        if recipients
            .iter()
            .any(|s: &RecipientStanza| s.kek_fingerprint == fingerprint)
        {
            continue;
        }
        recipients.push(RecipientStanza {
            agent_id: reader.agent_id.clone(),
            kek_fingerprint: fingerprint,
            wrapped: wrap_scope_key(key, &reader.public)?,
        });
    }
    Ok(ScopeKeyRecord {
        format: SCOPE_KEY_RECORD_FORMAT,
        namespace: key.namespace().to_string(),
        epoch: key_ref.epoch,
        key_id: key_ref.key_id.to_hex(),
        key_check: hex::encode(key_check(key.secret_bytes(), key_ref, key.namespace())?),
        created_at,
        superseded_at: None,
        recipients,
        escrow: EscrowStanza {
            recovery_fingerprint: fingerprint_public_bytes(recovery.as_bytes()),
            wrapped: wrap_scope_key(key, recovery)?,
        },
    })
}

/// Version-gated decode and structural validation of a serialized record from
/// `path` (#10521, `PQC-P1-4`).
///
/// Inspects `"format"` FIRST on the parsed JSON object so an unsupported or
/// future hybrid-PQC record (`format: 2`) fails closed with an exact version
/// refusal before struct deserialization, while a `format: 1` record carrying
/// additive rolling-upgrade fields deserializes cleanly without tripping
/// unknown-field errors.
pub(super) fn decode_record(
    path: &Path,
    slug: &str,
    epoch: u32,
    bytes: &[u8],
) -> std::result::Result<ScopeKeyRecord, ScopeKeyStoreError> {
    let raw: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| corrupt(path, format!("malformed: {e}")))?;
    let Some(obj) = raw.as_object() else {
        return Err(corrupt(path, "malformed: expected JSON object"));
    };
    let Some(format_u64) = obj.get("format").and_then(serde_json::Value::as_u64) else {
        return Err(corrupt(path, "malformed: missing or invalid record format"));
    };
    let Ok(format) = u32::try_from(format_u64) else {
        return Err(corrupt(
            path,
            format!("unsupported record format {format_u64}"),
        ));
    };
    if format != SCOPE_KEY_RECORD_FORMAT {
        let detail = if format == SCOPE_KEY_RECORD_FORMAT_HYBRID_PQC_RESERVED {
            format!(
                "unsupported record format {format} (reserved for hybrid PQC v1.1.0; upgrade ai-memory)"
            )
        } else {
            format!("unsupported record format {format}")
        };
        return Err(corrupt(path, detail));
    }
    let record: ScopeKeyRecord =
        serde_json::from_value(raw).map_err(|e| corrupt(path, format!("malformed: {e}")))?;
    record.validate(path, slug, epoch)?;
    Ok(record)
}

/// #10521 (`PQC-P1-4`) — re-wrap `record`'s escrow stanza from
/// `old_recovery_secret` to `new_recovery_pub` after verifying the unwrapped
/// scope key against `record.key_check`.
pub(super) fn rewrap_record_escrow(
    record: &mut ScopeKeyRecord,
    old_recovery_secret: &StaticSecret,
    new_recovery_pub: &PublicKey,
) -> Result<()> {
    let scope_key = record.recover_with(old_recovery_secret)?;
    record.escrow = EscrowStanza {
        recovery_fingerprint: fingerprint_public_bytes(new_recovery_pub.as_bytes()),
        wrapped: wrap_scope_key(&scope_key, new_recovery_pub)?,
    };
    Ok(())
}

/// Generate and build a fresh epoch-1 scope-key record.
pub(super) fn build_mint_record(
    namespace: &str,
    readers: &[ReaderKek],
    recovery: &PublicKey,
) -> Result<ScopeKeyRecord> {
    let key_ref = ScopeKeyRef {
        key_id: ScopeKeyId::random(),
        epoch: 1,
    };
    let key = ScopeKey::generate(namespace, key_ref);
    build_record(&key, readers, recovery, now_rfc3339())
}

/// Add `reader`'s stanza to `record`, returning `None` if already present.
pub(super) fn add_recipient_stanza(
    record: &mut ScopeKeyRecord,
    key: &ScopeKey,
    reader: &ReaderKek,
) -> Result<Option<String>> {
    record.verify_key_check(key)?;
    let fingerprint = reader.fingerprint();
    if record.is_reader(&fingerprint) {
        return Ok(None);
    }
    record.recipients.push(RecipientStanza {
        agent_id: reader.agent_id.clone(),
        kek_fingerprint: fingerprint.clone(),
        wrapped: wrap_scope_key(key, &reader.public)?,
    });
    Ok(Some(fingerprint))
}

/// Remove `kek_fingerprint` from `record`, returning `false` if absent.
pub(super) fn remove_recipient_stanza(
    record: &mut ScopeKeyRecord,
    namespace: &str,
    epoch: u32,
    kek_fingerprint: &str,
) -> Result<bool> {
    if !record.is_reader(kek_fingerprint) {
        return Ok(false);
    }
    if record.recipients.len() == 1 {
        return Err(refuse(ScopeKeyStoreError::LastRecipient {
            namespace: namespace.to_string(),
            epoch,
        }));
    }
    record
        .recipients
        .retain(|s| s.kek_fingerprint != kek_fingerprint);
    Ok(true)
}

/// Build the next epoch record and close `current`'s validity window.
pub(super) fn build_supersede_records(
    mut current: ScopeKeyRecord,
    current_epoch: u32,
    namespace: &str,
    readers: &[ReaderKek],
    recovery: &PublicKey,
) -> Result<(ScopeKeyRecord, ScopeKeyRecord, String)> {
    let recovery_fingerprint = fingerprint_public_bytes(recovery.as_bytes());
    if recovery_fingerprint != current.escrow.recovery_fingerprint {
        return Err(refuse(ScopeKeyStoreError::RecoveryKeyChanged {
            namespace: namespace.to_string(),
            previous: current.escrow.recovery_fingerprint,
            current: recovery_fingerprint,
        }));
    }
    let epoch = current_epoch.checked_add(1).ok_or_else(|| {
        refuse(ScopeKeyStoreError::EpochExhausted {
            namespace: namespace.to_string(),
        })
    })?;
    let boundary = now_rfc3339();
    let key = ScopeKey::generate(
        namespace,
        ScopeKeyRef {
            key_id: ScopeKeyId::random(),
            epoch,
        },
    );
    let next = build_record(&key, readers, recovery, boundary.clone())?;
    current.superseded_at = Some(boundary.clone());
    Ok((next, current, boundary))
}

impl ScopeKeyRecord {
    /// The key this record holds.
    ///
    /// # Errors
    /// The stored key id is not 32 hex characters.
    pub fn key_ref(&self) -> Result<ScopeKeyRef> {
        Ok(ScopeKeyRef {
            key_id: ScopeKeyId::from_hex(&self.key_id)?,
            epoch: self.epoch,
        })
    }

    /// Whether the KEK with this fingerprint holds a stanza.
    #[must_use]
    pub fn is_reader(&self, kek_fingerprint: &str) -> bool {
        self.recipients
            .iter()
            .any(|s| s.kek_fingerprint == kek_fingerprint)
    }

    fn mismatch(&self) -> anyhow::Error {
        refuse(ScopeKeyStoreError::StanzaBindingMismatch {
            namespace: self.namespace.clone(),
            epoch: self.epoch,
        })
    }

    /// Unwrap one stanza with `secret`, then verify its binding and the
    /// key-check commitment.
    fn unwrap_stanza(&self, wrapped: &str, secret: &StaticSecret) -> Result<ScopeKey> {
        let key_ref = self.key_ref()?;
        let bytes = URL_SAFE_NO_PAD
            .decode(wrapped)
            .map_err(|_| self.mismatch())?;
        let envelope = Envelope::from_bytes(&bytes).map_err(|_| self.mismatch())?;
        let mut plaintext = decrypt_bytes(&envelope, secret)?;
        let parsed = parse_stanza_plaintext(&plaintext, key_ref, &self.namespace);
        plaintext.zeroize();
        let Some(secret_bytes) = parsed else {
            return Err(self.mismatch());
        };
        let key = ScopeKey::from_parts(&self.namespace, key_ref, *secret_bytes);
        self.verify_key_check(&key)?;
        Ok(key)
    }

    /// Verify a candidate key against this record's key-check commitment.
    ///
    /// # Errors
    /// [`ScopeKeyStoreError::StanzaBindingMismatch`] on any difference.
    pub fn verify_key_check(&self, key: &ScopeKey) -> Result<()> {
        let key_ref = self.key_ref()?;
        if key.key_ref() != key_ref || key.namespace() != self.namespace {
            return Err(self.mismatch());
        }
        let expected = hex::decode(&self.key_check).map_err(|_| self.mismatch())?;
        let actual = key_check(key.secret_bytes(), key_ref, &self.namespace)?;
        if bool::from(actual.as_slice().ct_eq(expected.as_slice())) {
            Ok(())
        } else {
            Err(self.mismatch())
        }
    }

    /// Unwrap this record's scope key with a reader's KEK.
    ///
    /// # Errors
    /// [`ScopeKeyStoreError::NotAReader`] when the KEK holds no stanza; an
    /// AEAD failure or [`ScopeKeyStoreError::StanzaBindingMismatch`] when the
    /// stanza does not unwrap to this record's key.
    pub fn unwrap_for(&self, reader: &Keypair) -> Result<ScopeKey> {
        let fingerprint = fingerprint_public_bytes(reader.public.as_bytes());
        let Some(stanza) = self
            .recipients
            .iter()
            .find(|s| s.kek_fingerprint == fingerprint)
        else {
            return Err(refuse(ScopeKeyStoreError::NotAReader {
                namespace: self.namespace.clone(),
                epoch: self.epoch,
                kek_fingerprint: fingerprint,
            }));
        };
        self.unwrap_stanza(&stanza.wrapped, &reader.secret)
    }

    /// Recover this record's scope key from its escrow stanza with the
    /// deployment recovery private key (the `keys recover` path).
    ///
    /// # Errors
    /// [`ScopeKeyStoreError::RecoveryKeyMismatch`] when `recovery_secret` is
    /// not the escrow recipient; otherwise as [`Self::unwrap_for`].
    pub fn recover_with(&self, recovery_secret: &StaticSecret) -> Result<ScopeKey> {
        let public = PublicKey::from(recovery_secret);
        if fingerprint_public_bytes(public.as_bytes()) != self.escrow.recovery_fingerprint {
            return Err(refuse(ScopeKeyStoreError::RecoveryKeyMismatch {
                namespace: self.namespace.clone(),
                epoch: self.epoch,
            }));
        }
        self.unwrap_stanza(&self.escrow.wrapped, recovery_secret)
    }

    /// Structural checks every load of the record at `path` applies: the
    /// file name's slug and epoch must be the record's own.
    ///
    /// # Errors
    /// [`ScopeKeyStoreError::RecordCorrupt`] naming `path` and the defect.
    fn validate(
        &self,
        path: &Path,
        slug: &str,
        epoch: u32,
    ) -> std::result::Result<(), ScopeKeyStoreError> {
        let record_corrupt = |detail: String| corrupt(path, detail);
        if self.format != SCOPE_KEY_RECORD_FORMAT {
            return Err(record_corrupt(format!(
                "unsupported record format {}",
                self.format
            )));
        }
        if namespace_slug(&self.namespace) != slug {
            return Err(record_corrupt(
                "record namespace does not match its file name".to_string(),
            ));
        }
        if self.epoch != epoch || epoch == 0 {
            return Err(record_corrupt(format!(
                "record epoch {} does not match its file name",
                self.epoch
            )));
        }
        ScopeKeyId::from_hex(&self.key_id).map_err(|e| record_corrupt(e.to_string()))?;
        if hex::decode(&self.key_check).map(|v| v.len()) != Ok(KEY_CHECK_LEN) {
            return Err(record_corrupt(
                "key_check is not a 16-byte hex value".to_string(),
            ));
        }
        chrono::DateTime::parse_from_rfc3339(&self.created_at)
            .map_err(|e| record_corrupt(format!("created_at: {e}")))?;
        if let Some(end) = &self.superseded_at {
            chrono::DateTime::parse_from_rfc3339(end)
                .map_err(|e| record_corrupt(format!("superseded_at: {e}")))?;
        }
        if self.recipients.is_empty() {
            return Err(record_corrupt("record has no recipient stanza".to_string()));
        }
        Ok(())
    }
}

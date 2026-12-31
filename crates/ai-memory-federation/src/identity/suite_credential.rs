// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `#10521` Phase 3 — Suite-tagged v2 federation credentials (`ed25519`,
//! `mldsa87`, and `hybrid-ed25519-mldsa87`) with fail-closed unknown-suite
//! rejection and NSA CNSA 2.0 parallel-PKI support.
//!
//! Wire format (`v2=<base64-standard-padded>`):
//! ```text
//! {
//!   "claims": bstr(<canonical-CBOR claims committing subject_suite & issuer_suite>),
//!   "issuer_suite": uint(<SuiteId::tag()>),
//!   "sig": bstr(<raw signature bytes matching issuer_suite>)
//! }
//! ```
//!
//! Security invariants:
//! - Both `subject_suite` and `issuer_suite` are committed INSIDE the signed
//!   canonical CBOR claims, preventing suite-substitution or alg-confusion.
//! - Unknown suite tags (e.g. `1`, `2`, `99`) fail closed at decode AND verify
//!   time with [`CredentialError::UnknownSuite`].
//! - Verifiers pass the ENROLLED issuer suite (`expected_issuer_suite`) as
//!   authority; wire `issuer_suite` is advisory and cross-checked via
//!   [`ai_memory_security::identity::suite::verify_suite_binding`].

use std::collections::BTreeMap;

use ai_memory_security::identity::mldsa87::{
    HYBRID_PUBLIC_KEY_LEN, MLDSA87_PUBLIC_KEY_LEN, MlDsa87Keypair, hybrid_sign,
};
use ai_memory_security::identity::suite::{SuiteId, verifier_for_suite};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};

use super::credential::CredentialError;

/// Suite-tagged credential format version (`v2=`).
pub const CRED_VERSION_V2: u16 = 2;

/// Version-agility prefix for suite-tagged v2 credentials (`v2=<base64>`).
pub const CREDENTIAL_PREFIX_V2: &str = "v2=";

/// Pre-auth base64 byte cap for `v2=` credentials (ML-DSA-87 pubkey 2,592 B +
/// ML-DSA-87 sig 4,627 B + claims ~200 B -> ~10 KiB base64; 24 KiB cap).
pub const MAX_CRED_V2_HEADER_BYTES: usize = 24 * 1024;

const FIELD_CRED_VERSION: &str = "cred_version";
const FIELD_ISSUER_ID: &str = "issuer_id";
const FIELD_ISSUER_SUITE: &str = "issuer_suite";
const FIELD_NOT_AFTER: &str = "not_after";
const FIELD_NOT_BEFORE: &str = "not_before";
const FIELD_SUBJECT_AGENT_ID: &str = "subject_agent_id";
const FIELD_SUBJECT_PUBKEY: &str = "subject_pubkey";
const FIELD_SUBJECT_SUITE: &str = "subject_suite";
const FIELD_TRUST_DOMAIN: &str = "trust_domain";

const WIRE_CLAIMS_KEY: &str = "claims";
const WIRE_ISSUER_SUITE_KEY: &str = "issuer_suite";
const WIRE_SIG_KEY: &str = "sig";

/// Suite-tagged v2 federation credential claims supporting classical Ed25519,
/// CNSA 2.0 FIPS 204 ML-DSA-87, and Hybrid Ed25519+ML-DSA-87.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteTaggedCredential {
    /// Subject node agent identifier.
    pub subject_agent_id: String,
    /// Cryptographic suite of `subject_pubkey`.
    pub subject_suite: SuiteId,
    /// Raw public key bytes matching `subject_suite` length (32 / 2,592 / 2,624).
    pub subject_pubkey: Vec<u8>,
    /// Issuer CA identifier.
    pub issuer_id: String,
    /// Cryptographic suite used by the issuer to sign these claims.
    pub issuer_suite: SuiteId,
    /// Multi-tenant trust domain.
    pub trust_domain: String,
    /// Unix seconds validity start.
    pub not_before: i64,
    /// Unix seconds validity end.
    pub not_after: i64,
    /// Credential format version (always [`CRED_VERSION_V2`]).
    pub cred_version: u16,
}

impl SuiteTaggedCredential {
    /// Validate that `subject_pubkey` has the exact raw length required by
    /// `subject_suite` (and is a valid Edwards point for Ed25519 / Hybrid).
    ///
    /// # Errors
    /// [`CredentialError::BadSubjectKey`] on wrong length or invalid curve point.
    pub fn validate_subject_key(&self) -> Result<(), CredentialError> {
        match self.subject_suite {
            SuiteId::Ed25519Sha256 => {
                let arr: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = self
                    .subject_pubkey
                    .as_slice()
                    .try_into()
                    .map_err(|_| CredentialError::BadSubjectKey)?;
                VerifyingKey::from_bytes(&arr).map_err(|_| CredentialError::BadSubjectKey)?;
                Ok(())
            }
            SuiteId::MlDsa87 => {
                if self.subject_pubkey.len() != MLDSA87_PUBLIC_KEY_LEN {
                    return Err(CredentialError::BadSubjectKey);
                }
                Ok(())
            }
            SuiteId::HybridEd25519MlDsa87 => {
                if self.subject_pubkey.len() != HYBRID_PUBLIC_KEY_LEN {
                    return Err(CredentialError::BadSubjectKey);
                }
                let arr: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH] = self.subject_pubkey
                    [..ed25519_dalek::PUBLIC_KEY_LENGTH]
                    .try_into()
                    .map_err(|_| CredentialError::BadSubjectKey)?;
                VerifyingKey::from_bytes(&arr).map_err(|_| CredentialError::BadSubjectKey)?;
                Ok(())
            }
            _ => Err(CredentialError::UnknownSuite(self.subject_suite.tag())),
        }
    }

    /// Deterministic canonical CBOR encoding of the claim set (lexicographic key order).
    ///
    /// # Errors
    /// [`CredentialError::Malformed`] on encoding fault.
    pub fn canonical_claims_bytes(&self) -> Result<Vec<u8>, CredentialError> {
        let mut map: BTreeMap<&str, ciborium::Value> = BTreeMap::new();
        map.insert(
            FIELD_CRED_VERSION,
            ciborium::Value::Integer(i64::from(self.cred_version).into()),
        );
        map.insert(
            FIELD_ISSUER_ID,
            ciborium::Value::Text(self.issuer_id.clone()),
        );
        map.insert(
            FIELD_ISSUER_SUITE,
            ciborium::Value::Integer(self.issuer_suite.tag().into()),
        );
        map.insert(
            FIELD_NOT_AFTER,
            ciborium::Value::Integer(self.not_after.into()),
        );
        map.insert(
            FIELD_NOT_BEFORE,
            ciborium::Value::Integer(self.not_before.into()),
        );
        map.insert(
            FIELD_SUBJECT_AGENT_ID,
            ciborium::Value::Text(self.subject_agent_id.clone()),
        );
        map.insert(
            FIELD_SUBJECT_PUBKEY,
            ciborium::Value::Bytes(self.subject_pubkey.clone()),
        );
        map.insert(
            FIELD_SUBJECT_SUITE,
            ciborium::Value::Integer(self.subject_suite.tag().into()),
        );
        map.insert(
            FIELD_TRUST_DOMAIN,
            ciborium::Value::Text(self.trust_domain.clone()),
        );
        let entries: Vec<(ciborium::Value, ciborium::Value)> = map
            .into_iter()
            .map(|(k, v)| (ciborium::Value::Text(k.to_string()), v))
            .collect();
        let mut out = Vec::with_capacity(self.subject_pubkey.len() + 192);
        ciborium::ser::into_writer(&ciborium::Value::Map(entries), &mut out)
            .map_err(|_| CredentialError::Malformed)?;
        Ok(out)
    }

    /// Sign this credential using an Ed25519 issuer key (`issuer_suite == Ed25519Sha256`).
    ///
    /// # Errors
    /// Fails closed if `issuer_suite != Ed25519Sha256` or subject key is invalid.
    pub fn sign_ed25519(
        &self,
        issuer_sk: &SigningKey,
    ) -> Result<SignedSuiteCredential, CredentialError> {
        if self.issuer_suite != SuiteId::Ed25519Sha256 {
            return Err(CredentialError::UnknownSuite(self.issuer_suite.tag()));
        }
        self.validate_subject_key()?;
        let claims_bytes = self.canonical_claims_bytes()?;
        let sig = issuer_sk.sign(&claims_bytes).to_bytes().to_vec();
        Ok(SignedSuiteCredential {
            credential: self.clone(),
            claims_bytes,
            issuer_suite_tag: self.issuer_suite.tag(),
            signature: sig,
        })
    }

    /// Sign this credential using a FIPS 204 ML-DSA-87 issuer key
    /// (`issuer_suite == MlDsa87`).
    ///
    /// # Errors
    /// Fails closed if `issuer_suite != MlDsa87`, subject key is invalid, or
    /// `issuer_pq` is public-only.
    pub fn sign_mldsa87(
        &self,
        issuer_pq: &MlDsa87Keypair,
    ) -> Result<SignedSuiteCredential, CredentialError> {
        if self.issuer_suite != SuiteId::MlDsa87 {
            return Err(CredentialError::UnknownSuite(self.issuer_suite.tag()));
        }
        self.validate_subject_key()?;
        let claims_bytes = self.canonical_claims_bytes()?;
        let sig = issuer_pq
            .sign(&claims_bytes)
            .map_err(|_| CredentialError::BadSignature)?;
        Ok(SignedSuiteCredential {
            credential: self.clone(),
            claims_bytes,
            issuer_suite_tag: self.issuer_suite.tag(),
            signature: sig,
        })
    }

    /// Sign this credential using Hybrid Ed25519 + ML-DSA-87 issuer keys
    /// (`issuer_suite == HybridEd25519MlDsa87`).
    ///
    /// # Errors
    /// Fails closed on suite mismatch, bad subject key, or signing fault.
    pub fn sign_hybrid(
        &self,
        issuer_ed: &SigningKey,
        issuer_pq: &MlDsa87Keypair,
    ) -> Result<SignedSuiteCredential, CredentialError> {
        if self.issuer_suite != SuiteId::HybridEd25519MlDsa87 {
            return Err(CredentialError::UnknownSuite(self.issuer_suite.tag()));
        }
        self.validate_subject_key()?;
        let claims_bytes = self.canonical_claims_bytes()?;
        let sig = hybrid_sign(issuer_ed, issuer_pq, &claims_bytes)
            .map_err(|_| CredentialError::BadSignature)?;
        Ok(SignedSuiteCredential {
            credential: self.clone(),
            claims_bytes,
            issuer_suite_tag: self.issuer_suite.tag(),
            signature: sig,
        })
    }

    fn from_claims_bytes(bytes: &[u8]) -> Result<Self, CredentialError> {
        let value: ciborium::Value =
            ciborium::de::from_reader(bytes).map_err(|_| CredentialError::Malformed)?;
        let entries = match value {
            ciborium::Value::Map(e) => e,
            _ => return Err(CredentialError::Malformed),
        };
        let mut map: BTreeMap<String, ciborium::Value> = BTreeMap::new();
        for (k, v) in entries {
            let ciborium::Value::Text(key) = k else {
                return Err(CredentialError::Malformed);
            };
            map.insert(key, v);
        }
        let cred_version = u16::try_from(take_int(&mut map, FIELD_CRED_VERSION)?)
            .map_err(|_| CredentialError::Malformed)?;
        let subject_suite_tag = take_u64(&mut map, FIELD_SUBJECT_SUITE)?;
        let subject_suite = SuiteId::from_tag(subject_suite_tag)
            .ok_or(CredentialError::UnknownSuite(subject_suite_tag))?;
        let issuer_suite_tag = take_u64(&mut map, FIELD_ISSUER_SUITE)?;
        let issuer_suite = SuiteId::from_tag(issuer_suite_tag)
            .ok_or(CredentialError::UnknownSuite(issuer_suite_tag))?;
        let cred = Self {
            subject_agent_id: take_text(&mut map, FIELD_SUBJECT_AGENT_ID)?,
            subject_suite,
            subject_pubkey: take_bytes(&mut map, FIELD_SUBJECT_PUBKEY)?,
            issuer_id: take_text(&mut map, FIELD_ISSUER_ID)?,
            issuer_suite,
            trust_domain: take_text(&mut map, FIELD_TRUST_DOMAIN)?,
            not_before: take_int(&mut map, FIELD_NOT_BEFORE)?,
            not_after: take_int(&mut map, FIELD_NOT_AFTER)?,
            cred_version,
        };
        cred.validate_subject_key()?;
        Ok(cred)
    }
}

/// A signed v2 suite-tagged credential envelope carrying verbatim signed claims.
#[derive(Debug, Clone)]
pub struct SignedSuiteCredential {
    credential: SuiteTaggedCredential,
    claims_bytes: Vec<u8>,
    issuer_suite_tag: u64,
    signature: Vec<u8>,
}

impl SignedSuiteCredential {
    /// Borrow the inner suite-tagged claims.
    #[must_use]
    pub fn credential(&self) -> &SuiteTaggedCredential {
        &self.credential
    }

    /// Encode to CBOR wire bytes `{claims, issuer_suite, sig}`.
    ///
    /// # Errors
    /// [`CredentialError::Malformed`] on encoding fault.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, CredentialError> {
        let entries = vec![
            (
                ciborium::Value::Text(WIRE_CLAIMS_KEY.to_string()),
                ciborium::Value::Bytes(self.claims_bytes.clone()),
            ),
            (
                ciborium::Value::Text(WIRE_ISSUER_SUITE_KEY.to_string()),
                ciborium::Value::Integer(self.issuer_suite_tag.into()),
            ),
            (
                ciborium::Value::Text(WIRE_SIG_KEY.to_string()),
                ciborium::Value::Bytes(self.signature.clone()),
            ),
        ];
        let mut out = Vec::with_capacity(self.claims_bytes.len() + self.signature.len() + 64);
        ciborium::ser::into_writer(&ciborium::Value::Map(entries), &mut out)
            .map_err(|_| CredentialError::Malformed)?;
        Ok(out)
    }

    /// Parse CBOR wire bytes into a [`SignedSuiteCredential`]. Fails closed on
    /// unknown suite tags or mismatch between outer `issuer_suite` and signed
    /// claims' `issuer_suite`.
    ///
    /// # Errors
    /// [`CredentialError::Malformed`] or [`CredentialError::UnknownSuite`].
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, CredentialError> {
        let value: ciborium::Value =
            ciborium::de::from_reader(bytes).map_err(|_| CredentialError::Malformed)?;
        let entries = match value {
            ciborium::Value::Map(e) => e,
            _ => return Err(CredentialError::Malformed),
        };
        let mut claims_bytes: Option<Vec<u8>> = None;
        let mut issuer_suite_tag: Option<u64> = None;
        let mut signature: Option<Vec<u8>> = None;
        for (k, v) in entries {
            let ciborium::Value::Text(key) = k else {
                return Err(CredentialError::Malformed);
            };
            match (key.as_str(), v) {
                (WIRE_CLAIMS_KEY, ciborium::Value::Bytes(b)) => claims_bytes = Some(b),
                (WIRE_ISSUER_SUITE_KEY, ciborium::Value::Integer(i)) => {
                    let tag =
                        u64::try_from(i128::from(i)).map_err(|_| CredentialError::Malformed)?;
                    issuer_suite_tag = Some(tag);
                }
                (WIRE_SIG_KEY, ciborium::Value::Bytes(b)) => signature = Some(b),
                _ => return Err(CredentialError::Malformed),
            }
        }
        let claims_bytes = claims_bytes.ok_or(CredentialError::Malformed)?;
        let issuer_suite_tag = issuer_suite_tag.ok_or(CredentialError::Malformed)?;
        if SuiteId::from_tag(issuer_suite_tag).is_none() {
            return Err(CredentialError::UnknownSuite(issuer_suite_tag));
        }
        let signature = signature.ok_or(CredentialError::Malformed)?;
        let credential = SuiteTaggedCredential::from_claims_bytes(&claims_bytes)?;
        if credential.issuer_suite.tag() != issuer_suite_tag {
            return Err(CredentialError::Malformed);
        }
        Ok(Self {
            credential,
            claims_bytes,
            issuer_suite_tag,
            signature,
        })
    }

    /// Format as `X-Memory-Cred` header value (`v2=<base64>`).
    ///
    /// # Errors
    /// [`CredentialError::Malformed`] on encoding fault.
    pub fn to_header_value(&self) -> Result<String, CredentialError> {
        let wire = self.to_wire_bytes()?;
        Ok(format!("{CREDENTIAL_PREFIX_V2}{}", B64.encode(wire)))
    }

    /// Parse a `v2=<base64>` header value with pre-auth byte cap enforcement.
    ///
    /// # Errors
    /// [`CredentialError::Malformed`], [`CredentialError::UnsupportedVersion`],
    /// or [`CredentialError::UnknownSuite`].
    pub fn from_header_value(value: &str) -> Result<Self, CredentialError> {
        let Some(b64) = value.strip_prefix(CREDENTIAL_PREFIX_V2) else {
            if let Some(rest) = value.strip_prefix('v')
                && let Some((digits, _)) = rest.split_once('=')
                && let Ok(v) = digits.parse::<u16>()
            {
                return Err(CredentialError::UnsupportedVersion(v));
            }
            return Err(CredentialError::Malformed);
        };
        if b64.len() > MAX_CRED_V2_HEADER_BYTES {
            return Err(CredentialError::Malformed);
        }
        let wire = B64.decode(b64).map_err(|_| CredentialError::Malformed)?;
        Self::from_wire_bytes(&wire)
    }

    /// Verify against an enrolled issuer suite & public key bytes + validity window.
    ///
    /// Enrolled-suite authority: dispatches strictly on `enrolled_issuer_suite`
    /// and cross-checks the wire `issuer_suite_tag` against it fail-closed.
    ///
    /// # Errors
    /// Fails closed on version mismatch, suite mismatch, bad signature, or
    /// validity-window violation.
    pub fn verify_against_suite(
        &self,
        enrolled_issuer_suite: SuiteId,
        issuer_pubkey_bytes: &[u8],
        now_unix: i64,
    ) -> Result<(), CredentialError> {
        if self.credential.cred_version != CRED_VERSION_V2 {
            return Err(CredentialError::UnsupportedVersion(
                self.credential.cred_version,
            ));
        }
        let verifier = verifier_for_suite(enrolled_issuer_suite);
        verifier
            .verify(
                self.issuer_suite_tag,
                issuer_pubkey_bytes,
                &self.claims_bytes,
                &self.signature,
            )
            .map_err(|_| CredentialError::BadSignature)?;
        if now_unix < self.credential.not_before {
            return Err(CredentialError::NotYetValid);
        }
        if now_unix > self.credential.not_after {
            return Err(CredentialError::Expired);
        }
        Ok(())
    }
}

fn take_text(
    map: &mut BTreeMap<String, ciborium::Value>,
    key: &str,
) -> Result<String, CredentialError> {
    match map.remove(key) {
        Some(ciborium::Value::Text(s)) => Ok(s),
        _ => Err(CredentialError::Malformed),
    }
}

fn take_bytes(
    map: &mut BTreeMap<String, ciborium::Value>,
    key: &str,
) -> Result<Vec<u8>, CredentialError> {
    match map.remove(key) {
        Some(ciborium::Value::Bytes(b)) => Ok(b),
        _ => Err(CredentialError::Malformed),
    }
}

fn take_int(
    map: &mut BTreeMap<String, ciborium::Value>,
    key: &str,
) -> Result<i64, CredentialError> {
    match map.remove(key) {
        Some(ciborium::Value::Integer(i)) => {
            i64::try_from(i128::from(i)).map_err(|_| CredentialError::Malformed)
        }
        _ => Err(CredentialError::Malformed),
    }
}

fn take_u64(
    map: &mut BTreeMap<String, ciborium::Value>,
    key: &str,
) -> Result<u64, CredentialError> {
    match map.remove(key) {
        Some(ciborium::Value::Integer(i)) => {
            u64::try_from(i128::from(i)).map_err(|_| CredentialError::Malformed)
        }
        _ => Err(CredentialError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa87_suite_credential_sign_header_roundtrip_and_verify() {
        let ca_pq = MlDsa87Keypair::from_seed("pqc-root-ca", &[0x33u8; 32]).expect("ca keygen");
        let subj_pq = MlDsa87Keypair::from_seed("node-pqc-1", &[0x44u8; 32]).expect("subj keygen");
        let now = 1_900_000_000;
        let cred = SuiteTaggedCredential {
            subject_agent_id: "region/us-gov/node-1".to_string(),
            subject_suite: SuiteId::MlDsa87,
            subject_pubkey: subj_pq.public_bytes().to_vec(),
            issuer_id: "pqc-root-ca".to_string(),
            issuer_suite: SuiteId::MlDsa87,
            trust_domain: "nss.example".to_string(),
            not_before: now - 10,
            not_after: now + 3600,
            cred_version: CRED_VERSION_V2,
        };
        let signed = cred.sign_mldsa87(&ca_pq).expect("sign mldsa87");
        let header = signed.to_header_value().expect("to header");
        assert!(header.starts_with(CREDENTIAL_PREFIX_V2));

        let parsed = SignedSuiteCredential::from_header_value(&header).expect("from header");
        parsed
            .verify_against_suite(SuiteId::MlDsa87, ca_pq.public_bytes(), now)
            .expect("verifies under enrolled MlDsa87 CA");

        // Enforcing Ed25519 on an ML-DSA-87 credential fails closed.
        let fake_ed = SigningKey::from_bytes(&[0x55u8; 32]).verifying_key();
        assert_eq!(
            parsed.verify_against_suite(SuiteId::Ed25519Sha256, &fake_ed.to_bytes(), now),
            Err(CredentialError::BadSignature)
        );
    }

    #[test]
    fn unknown_suite_tag_in_wire_fails_closed() {
        // Craft a v2 wire envelope with unknown suite tag 99.
        let entries = vec![
            (
                ciborium::Value::Text(WIRE_CLAIMS_KEY.to_string()),
                ciborium::Value::Bytes(vec![0xa0]),
            ),
            (
                ciborium::Value::Text(WIRE_ISSUER_SUITE_KEY.to_string()),
                ciborium::Value::Integer(99_u64.into()),
            ),
            (
                ciborium::Value::Text(WIRE_SIG_KEY.to_string()),
                ciborium::Value::Bytes(vec![0u8; 64]),
            ),
        ];
        let mut wire = Vec::new();
        ciborium::ser::into_writer(&ciborium::Value::Map(entries), &mut wire).expect("cbor");
        assert_eq!(
            SignedSuiteCredential::from_wire_bytes(&wire).unwrap_err(),
            CredentialError::UnknownSuite(99)
        );
    }
}

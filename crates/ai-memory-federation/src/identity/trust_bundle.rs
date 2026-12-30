// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Federation trust bundle — the set of issuer verifying keys a receiver
//! trusts to mint [`FederationCredential`]s.
//!
//! This is the O(1) replacement for the O(N²) per-peer `.pub` allowlist:
//! instead of enrolling every peer's key, a receiver enrols a handful of
//! *issuer* keys (typically one CA, plus region intermediates in P4) and
//! trusts any credential they sign. When a peer presents a credential,
//! [`TrustBundle::verify`] looks the credential's `issuer_id` up in the
//! bundle, verifies the issuer signature + validity window, and — if the
//! bundle is domain-scoped — enforces `trust_domain` isolation.
//!
//! ## On-disk format
//!
//! [`TrustBundle::from_dir`] reads `<dir>/<issuer_id>.pub` files, each the
//! raw 32-byte `VerifyingKey::to_bytes()` encoding used everywhere else in
//! the substrate ([`crate::identity::keypair`]). The directory is named by
//! the [`TRUST_BUNDLE_DIR_ENV`] environment variable; when unset the
//! bundle is empty and the receiver transparently falls back to the legacy
//! per-peer `.pub` verify path (no live-hive partition during rollout).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ed25519_dalek::VerifyingKey;

use super::credential::{CredentialError, FederationCredential, SignedCredential};

/// Environment variable naming the directory of trusted issuer public
/// keys (`<issuer_id>.pub`, raw 32 bytes each). Unset ⇒ empty bundle ⇒
/// the receiver keeps using the legacy per-peer `.pub` verify path.
pub const TRUST_BUNDLE_DIR_ENV: &str = "AI_MEMORY_FED_TRUST_BUNDLE_DIR";

/// Environment variable scoping a bundle to a single `trust_domain`. When
/// set, [`TrustBundle::verify`] refuses any credential whose `trust_domain`
/// differs, even if the issuer signature is valid — multi-tenant isolation
/// so a credential minted for one fleet can't be replayed into another.
pub const TRUST_DOMAIN_ENV: &str = "AI_MEMORY_FED_TRUST_DOMAIN";

/// On-disk suffix for an issuer public-key file. Mirrors
/// [`crate::identity::keypair`]'s `.pub` convention.
const ISSUER_PUB_SUFFIX: &str = ".pub";

/// `#10521` Phase 3 — on-disk suffix for a parallel-PKI FIPS 204 ML-DSA-87
/// issuer public-key file (`<issuer_id>.mldsa87.pub`, raw 2,592 bytes).
const ISSUER_MLDSA87_PUB_SUFFIX: &str = ".mldsa87.pub";

/// Length of a raw Ed25519 verifying key on disk.
const VERIFYING_KEY_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

/// A set of trusted issuer keys, optionally scoped to a single trust
/// domain. Cheap to clone the handle is not needed — it lives behind an
/// `Arc` in the federation config, built once at boot.
///
/// `#10521` Phase 3 — supports NSA CNSA 2.0 parallel PKI: an issuer may hold
/// an Ed25519 root key (`<issuer_id>.pub`), an ML-DSA-87 root key
/// (`<issuer_id>.mldsa87.pub`), or both side by side without composite certs.
#[derive(Debug, Clone, Default)]
pub struct TrustBundle {
    issuers: BTreeMap<String, VerifyingKey>,
    mldsa87_issuers: BTreeMap<String, Vec<u8>>,
    trust_domain: Option<String>,
}

impl TrustBundle {
    /// An empty bundle. A receiver holding an empty bundle verifies no
    /// credentials and falls back to the legacy per-peer path.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Scope this bundle to a single `trust_domain`. Credentials carrying a
    /// different domain are refused with [`CredentialError::WrongTrustDomain`].
    #[must_use]
    pub fn with_trust_domain(mut self, trust_domain: impl Into<String>) -> Self {
        let domain = trust_domain.into();
        self.trust_domain = if domain.is_empty() {
            None
        } else {
            Some(domain)
        };
        self
    }

    /// Add a trusted issuer key (builder form).
    #[must_use]
    pub fn with_issuer(mut self, issuer_id: impl Into<String>, key: VerifyingKey) -> Self {
        self.issuers.insert(issuer_id.into(), key);
        self
    }

    /// Add a trusted issuer key (mutating form).
    pub fn insert(&mut self, issuer_id: impl Into<String>, key: VerifyingKey) {
        self.issuers.insert(issuer_id.into(), key);
    }

    /// `#10521` Phase 3 — add a trusted FIPS 204 ML-DSA-87 issuer public key
    /// (builder form; raw 2,592 bytes).
    ///
    /// # Errors
    /// Fails closed if `pubkey_bytes.len() != 2592`.
    pub fn with_mldsa87_issuer(
        mut self,
        issuer_id: impl Into<String>,
        pubkey_bytes: Vec<u8>,
    ) -> Result<Self, CredentialError> {
        self.insert_mldsa87(issuer_id, pubkey_bytes)?;
        Ok(self)
    }

    /// `#10521` Phase 3 — add a trusted FIPS 204 ML-DSA-87 issuer public key
    /// (mutating form; raw 2,592 bytes).
    ///
    /// # Errors
    /// Fails closed if `pubkey_bytes.len() != 2592`.
    pub fn insert_mldsa87(
        &mut self,
        issuer_id: impl Into<String>,
        pubkey_bytes: Vec<u8>,
    ) -> Result<(), CredentialError> {
        if pubkey_bytes.len() != ai_memory_security::identity::mldsa87::MLDSA87_PUBLIC_KEY_LEN {
            return Err(CredentialError::BadSubjectKey);
        }
        self.mldsa87_issuers.insert(issuer_id.into(), pubkey_bytes);
        Ok(())
    }

    /// Number of trusted issuers across classical Ed25519 and ML-DSA-87 roots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.issuers.len() + self.mldsa87_issuers.len()
    }

    /// Whether the bundle trusts no issuers — the signal a receiver uses to
    /// decide it must fall back to the legacy per-peer verify path.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.issuers.is_empty() && self.mldsa87_issuers.is_empty()
    }

    /// `#10521` Phase 3 — verify a suite-tagged v2 credential against this
    /// trust bundle enforcing `expected_issuer_suite` as enrolled authority.
    ///
    /// # Errors
    /// Fails closed on trust-domain mismatch, unknown issuer for the enrolled
    /// suite, unknown suite, bad signature, or expired/not-yet-valid window.
    pub fn verify_suite_credential(
        &self,
        signed: &super::suite_credential::SignedSuiteCredential,
        expected_issuer_suite: ai_memory_security::identity::suite::SuiteId,
        now_unix: i64,
    ) -> Result<super::suite_credential::SuiteTaggedCredential, CredentialError> {
        use ai_memory_security::identity::suite::SuiteId;
        let cred = signed.credential();
        if let Some(domain) = &self.trust_domain
            && &cred.trust_domain != domain
        {
            return Err(CredentialError::WrongTrustDomain);
        }
        let issuer_pubkey_bytes: Vec<u8> = match expected_issuer_suite {
            SuiteId::Ed25519Sha256 => self
                .issuers
                .get(&cred.issuer_id)
                .ok_or(CredentialError::UnknownIssuer)?
                .to_bytes()
                .to_vec(),
            SuiteId::MlDsa87 => self
                .mldsa87_issuers
                .get(&cred.issuer_id)
                .ok_or(CredentialError::UnknownIssuer)?
                .clone(),
            SuiteId::HybridEd25519MlDsa87 => {
                let ed_vk = self
                    .issuers
                    .get(&cred.issuer_id)
                    .ok_or(CredentialError::UnknownIssuer)?;
                let pq_pk = self
                    .mldsa87_issuers
                    .get(&cred.issuer_id)
                    .ok_or(CredentialError::UnknownIssuer)?;
                ai_memory_security::identity::mldsa87::combine_hybrid_public_key(ed_vk, pq_pk)
            }
            _ => return Err(CredentialError::UnknownSuite(expected_issuer_suite.tag())),
        };
        signed.verify_against_suite(expected_issuer_suite, &issuer_pubkey_bytes, now_unix)?;
        Ok(cred.clone())
    }

    /// `#10521` Phase 3 — verify a suite-tagged `v2=` credential against the
    /// ENROLLED issuer suite authority in this trust bundle.
    ///
    /// Anti-downgrade rule: when an issuer has an enrolled `.mldsa87.pub` key
    /// in this bundle, a `v2=` credential claiming classical `Ed25519Sha256`
    /// is refused with [`CredentialError::UnknownSuite`]; `MlDsa87` and
    /// `HybridEd25519MlDsa87` are verified strictly against the enrolled
    /// issuer key(s).
    ///
    /// # Errors
    /// Propagates [`Self::verify_suite_credential`] errors or
    /// [`CredentialError::UnknownIssuer`] / [`CredentialError::UnknownSuite`].
    pub fn verify_suite_credential_for_enrolled(
        &self,
        signed: &super::suite_credential::SignedSuiteCredential,
        now_unix: i64,
    ) -> Result<super::suite_credential::SuiteTaggedCredential, CredentialError> {
        use ai_memory_security::identity::suite::SuiteId;
        let cred = signed.credential();
        let has_ed = self.issuers.contains_key(&cred.issuer_id);
        let has_pq = self.mldsa87_issuers.contains_key(&cred.issuer_id);
        if !has_ed && !has_pq {
            return Err(CredentialError::UnknownIssuer);
        }
        let expected_suite = match (has_ed, has_pq, cred.issuer_suite) {
            (true, true, SuiteId::HybridEd25519MlDsa87) => SuiteId::HybridEd25519MlDsa87,
            (_, true, SuiteId::MlDsa87) => SuiteId::MlDsa87,
            // Enrolled PQ issuer refuses classical-only downgrade!
            (_, true, other) => return Err(CredentialError::UnknownSuite(other.tag())),
            (true, false, SuiteId::Ed25519Sha256) => SuiteId::Ed25519Sha256,
            (_, false, other) => return Err(CredentialError::UnknownSuite(other.tag())),
        };
        self.verify_suite_credential(signed, expected_suite, now_unix)
    }

    /// Whether this bundle has an enrolled FIPS 204 ML-DSA-87 public key for
    /// `issuer_id` (`<issuer_id>.mldsa87.pub`). Used by the inbound federation
    /// verifier (H-6) to block classical v1 `X-Memory-Cred` downgrade attacks.
    #[must_use]
    pub fn issuer_has_mldsa87(&self, issuer_id: &str) -> bool {
        self.mldsa87_issuers.contains_key(issuer_id)
    }

    /// The trust domain this bundle is scoped to, if any.
    #[must_use]
    pub fn trust_domain(&self) -> Option<&str> {
        self.trust_domain.as_deref()
    }

    /// Verify a presented credential against this bundle: the issuer must be
    /// trusted, the issuer signature must verify over the exact carried
    /// claim bytes, the validity window must contain `now_unix`, and — when
    /// the bundle is domain-scoped — the `trust_domain` must match.
    ///
    /// On success returns the verified [`FederationCredential`] whose
    /// `subject_pubkey` the caller then uses as the peer's verifying key.
    /// Identity binding (does `subject_agent_id` match the wire `peer_id`?)
    /// stays the caller's responsibility — the same split as
    /// [`SignedCredential::verify_against`].
    ///
    /// # Errors
    /// - [`CredentialError::UnknownIssuer`] when no key is enrolled for the
    ///   credential's `issuer_id`.
    /// - [`CredentialError::WrongTrustDomain`] when the bundle is scoped and
    ///   the domains differ.
    /// - Any error surfaced by [`SignedCredential::verify_against`]
    ///   (`BadSignature`, `NotYetValid`, `Expired`, `UnsupportedVersion`).
    pub fn verify(
        &self,
        signed: &SignedCredential,
        now_unix: i64,
    ) -> Result<FederationCredential, CredentialError> {
        let cred = signed.credential();
        if let Some(domain) = &self.trust_domain
            && &cred.trust_domain != domain
        {
            return Err(CredentialError::WrongTrustDomain);
        }
        let issuer_key = self
            .issuers
            .get(&cred.issuer_id)
            .ok_or(CredentialError::UnknownIssuer)?;
        signed.verify_against(issuer_key, now_unix)?;
        Ok(cred.clone())
    }

    /// Load a bundle from a directory of `<issuer_id>.pub` files (raw
    /// 32-byte verifying keys). A missing directory yields an empty bundle
    /// (not an error) so an un-provisioned node degrades to the legacy path.
    /// Files that are not exactly [`VERIFYING_KEY_LEN`] bytes, or not valid
    /// Edwards points, are skipped with a WARN rather than failing the whole
    /// load — one corrupt key must not deny trust in every other issuer.
    ///
    /// # Errors
    /// Returns an error only when the directory exists but cannot be read
    /// (permissions, I/O fault).
    pub fn from_dir(dir: &Path) -> std::io::Result<Self> {
        let mut bundle = Self::new();
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(bundle),
            Err(err) => return Err(err),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(issuer_id) = file_name.strip_suffix(ISSUER_MLDSA87_PUB_SUFFIX) {
                let bytes = match fs::read(&path) {
                    Ok(b) => b,
                    Err(err) => {
                        tracing::warn!(issuer = issuer_id, error = %err, "skipping unreadable ml-dsa-87 issuer key");
                        continue;
                    }
                };
                if bundle.insert_mldsa87(issuer_id.to_string(), bytes).is_err() {
                    tracing::warn!(
                        issuer = issuer_id,
                        "skipping malformed ml-dsa-87 issuer key (expected 2592 raw bytes)"
                    );
                }
                continue;
            }
            let Some(issuer_id) = file_name.strip_suffix(ISSUER_PUB_SUFFIX) else {
                continue;
            };
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(err) => {
                    tracing::warn!(issuer = issuer_id, error = %err, "skipping unreadable issuer key");
                    continue;
                }
            };
            match verifying_key_from_bytes(&bytes) {
                Some(key) => {
                    bundle.insert(issuer_id.to_string(), key);
                }
                None => {
                    tracing::warn!(
                        issuer = issuer_id,
                        len = bytes.len(),
                        "skipping malformed issuer key (not a 32-byte Ed25519 point)"
                    );
                }
            }
        }
        Ok(bundle)
    }

    /// `#10830` (`DIST/SRE-P2-3`) — strict reload loader: refuses a missing
    /// directory (`NotFound`), any unreadable `.pub` / `.mldsa87.pub` file, or
    /// any malformed key file so a transient mount disappearance or partial
    /// write during `SIGHUP` / periodic reload NEVER wipes an active valid
    /// `TrustBundle` to empty.
    ///
    /// # Errors
    /// Returns `io::Error` if `dir` does not exist, cannot be read, or contains
    /// any unreadable/malformed issuer key file.
    pub fn from_dir_strict(dir: &Path) -> std::io::Result<Self> {
        let mut bundle = Self::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some(issuer_id) = file_name.strip_suffix(ISSUER_MLDSA87_PUB_SUFFIX) {
                let bytes = fs::read(&path)?;
                if bundle.insert_mldsa87(issuer_id.to_string(), bytes).is_err() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "malformed ml-dsa-87 issuer key {} (expected 2592 raw bytes)",
                            path.display()
                        ),
                    ));
                }
                continue;
            }
            let Some(issuer_id) = file_name.strip_suffix(ISSUER_PUB_SUFFIX) else {
                continue;
            };
            let bytes = fs::read(&path)?;
            let Some(key) = verifying_key_from_bytes(&bytes) else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "malformed issuer key {} (expected 32-byte Ed25519 point, got {} bytes)",
                        path.display(),
                        bytes.len()
                    ),
                ));
            };
            bundle.insert(issuer_id.to_string(), key);
        }
        Ok(bundle)
    }

    /// Build the bundle a daemon trusts at boot from the environment: the
    /// directory named by [`TRUST_BUNDLE_DIR_ENV`], scoped to the domain
    /// named by [`TRUST_DOMAIN_ENV`]. Both unset ⇒ an empty, unscoped
    /// bundle ⇒ legacy per-peer verify path.
    ///
    /// # Errors
    /// Propagates an I/O error from [`Self::from_dir`] when the configured
    /// directory exists but cannot be read.
    pub fn load_from_env() -> std::io::Result<Self> {
        let mut bundle = match std::env::var(TRUST_BUNDLE_DIR_ENV) {
            Ok(dir) if !dir.is_empty() => Self::from_dir(Path::new(&dir))?,
            _ => Self::new(),
        };
        if let Ok(domain) = std::env::var(TRUST_DOMAIN_ENV)
            && !domain.is_empty()
        {
            bundle.trust_domain = Some(domain);
        }
        Ok(bundle)
    }
}

/// Decode a raw 32-byte Ed25519 verifying key, returning `None` on a wrong
/// length or a non-canonical point.
fn verifying_key_from_bytes(bytes: &[u8]) -> Option<VerifyingKey> {
    let arr: [u8; VERIFYING_KEY_LEN] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

/// `#10830` (`DIST/SRE-P2-3`) — reloadable holder over [`TrustBundle`] backed
/// by `RwLock<Arc<TrustBundle>>` so operators can rotate or revoke federation
/// issuer CA keys (via `SIGHUP` or periodic refresh) without restarting the
/// daemon.
#[derive(Debug)]
pub struct ReloadableTrustBundle {
    inner: std::sync::RwLock<std::sync::Arc<TrustBundle>>,
}

impl ReloadableTrustBundle {
    /// Wrap an initial [`TrustBundle`].
    #[must_use]
    pub fn new(initial: TrustBundle) -> Self {
        Self {
            inner: std::sync::RwLock::new(std::sync::Arc::new(initial)),
        }
    }

    /// Cheap `Arc` snapshot of the current bundle (never holds the lock across
    /// verification or network I/O).
    #[must_use]
    pub fn current(&self) -> std::sync::Arc<TrustBundle> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Atomically replace the current bundle.
    pub fn store(&self, next: TrustBundle) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = std::sync::Arc::new(next);
    }

    /// Reload from `dir` (strict, fail-closed) and swap atomically on success.
    /// Retains the previously-loaded bundle if `dir` is missing, unreadable,
    /// contains any corrupt `.pub` file, or yields 0 issuers while a non-empty
    /// bundle is currently active (`#10830 DIST/SRE-P2-3`).
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` when `dir` cannot be read cleanly or would wipe
    /// an active non-empty bundle to empty.
    pub fn reload_from_dir(
        &self,
        dir: &Path,
        trust_domain: Option<String>,
    ) -> std::io::Result<usize> {
        let mut next = TrustBundle::from_dir_strict(dir)?;
        if let Some(domain) = trust_domain
            && !domain.is_empty()
        {
            next.trust_domain = Some(domain);
        }
        if next.is_empty() && !self.current().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "refusing to replace active federation trust bundle with empty directory {}",
                    dir.display()
                ),
            ));
        }
        let count = next.len();
        self.store(next);
        Ok(count)
    }

    /// Reload from `AI_MEMORY_FED_TRUST_BUNDLE_DIR` / `AI_MEMORY_FED_TRUST_DOMAIN`
    /// and swap atomically on success. When `AI_MEMORY_FED_TRUST_BUNDLE_DIR` is
    /// set, uses strict fail-closed loading ([`Self::reload_from_dir`]) so a
    /// transiently missing directory or corrupt `.pub` file NEVER wipes an
    /// active valid bundle.
    ///
    /// # Errors
    ///
    /// Propagates strict directory/key read/parse errors while keeping the
    /// existing bundle intact.
    pub fn reload_from_env(&self) -> std::io::Result<usize> {
        let domain = std::env::var(TRUST_DOMAIN_ENV)
            .ok()
            .filter(|d| !d.is_empty());
        match std::env::var(TRUST_BUNDLE_DIR_ENV) {
            Ok(dir) if !dir.is_empty() => self.reload_from_dir(Path::new(&dir), domain),
            _ => {
                let mut next = TrustBundle::new();
                next.trust_domain = domain;
                self.store(next);
                Ok(0)
            }
        }
    }
}

/// Process-wide reloadable [`TrustBundle`], seeded from the environment on
/// first access.
#[must_use]
pub fn shared_trust_bundle() -> &'static ReloadableTrustBundle {
    static GLOBAL: std::sync::OnceLock<ReloadableTrustBundle> = std::sync::OnceLock::new();
    GLOBAL.get_or_init(|| {
        let initial = TrustBundle::load_from_env().unwrap_or_else(|e| {
            tracing::warn!(
                target: crate::constants::SIGNING_TRACE_TARGET,
                error = %e,
                "failed to load federation trust bundle; continuing with legacy per-peer verify"
            );
            TrustBundle::new()
        });
        ReloadableTrustBundle::new(initial)
    })
}

/// Snapshot the process-wide reloadable [`TrustBundle`].
#[must_use]
pub fn current_trust_bundle() -> std::sync::Arc<TrustBundle> {
    shared_trust_bundle().current()
}

/// Reload the process-wide [`TrustBundle`] from the environment on `SIGHUP` or
/// periodic refresh, preserving the previous bundle on error.
///
/// # Errors
///
/// Propagates [`ReloadableTrustBundle::reload_from_env`].
pub fn reload_trust_bundle_from_env() -> std::io::Result<usize> {
    shared_trust_bundle().reload_from_env()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sample_signed(
        ca: &SigningKey,
        issuer_id: &str,
        trust_domain: &str,
        now: i64,
    ) -> SignedCredential {
        let subject = signing_key(200);
        FederationCredential {
            subject_agent_id: "region/nyc/node-1".to_string(),
            subject_pubkey: subject.verifying_key().to_bytes(),
            issuer_id: issuer_id.to_string(),
            trust_domain: trust_domain.to_string(),
            not_before: now - 10,
            not_after: now + 3600,
            cred_version: super::super::credential::CRED_VERSION,
        }
        .sign(ca)
        .expect("sign")
    }

    #[test]
    fn trusted_issuer_verifies() {
        let ca = signing_key(1);
        let now = 1_900_000_000;
        let bundle = TrustBundle::new().with_issuer("root", ca.verifying_key());
        let signed = sample_signed(&ca, "root", "fleet.example", now);
        let cred = bundle.verify(&signed, now).expect("verifies");
        assert_eq!(cred.issuer_id, "root");
    }

    #[test]
    fn unknown_issuer_is_rejected() {
        let ca = signing_key(2);
        let now = 1_900_000_000;
        let bundle = TrustBundle::new().with_issuer("root", ca.verifying_key());
        let signed = sample_signed(&ca, "other-ca", "fleet.example", now);
        assert_eq!(
            bundle.verify(&signed, now).unwrap_err(),
            CredentialError::UnknownIssuer
        );
    }

    #[test]
    fn wrong_issuer_key_for_known_id_is_bad_signature() {
        let real = signing_key(3);
        let attacker = signing_key(4);
        let now = 1_900_000_000;
        // Bundle trusts "root" but with the attacker's key; the credential
        // was signed by the real key, so the signature must fail.
        let bundle = TrustBundle::new().with_issuer("root", attacker.verifying_key());
        let signed = sample_signed(&real, "root", "fleet.example", now);
        assert_eq!(
            bundle.verify(&signed, now).unwrap_err(),
            CredentialError::BadSignature
        );
    }

    #[test]
    fn domain_scoped_bundle_rejects_other_domain() {
        let ca = signing_key(5);
        let now = 1_900_000_000;
        let bundle = TrustBundle::new()
            .with_issuer("root", ca.verifying_key())
            .with_trust_domain("fleet.example");
        let signed = sample_signed(&ca, "root", "other.tenant", now);
        assert_eq!(
            bundle.verify(&signed, now).unwrap_err(),
            CredentialError::WrongTrustDomain
        );
    }

    #[test]
    fn domain_scoped_bundle_accepts_matching_domain() {
        let ca = signing_key(6);
        let now = 1_900_000_000;
        let bundle = TrustBundle::new()
            .with_issuer("root", ca.verifying_key())
            .with_trust_domain("fleet.example");
        let signed = sample_signed(&ca, "root", "fleet.example", now);
        bundle
            .verify(&signed, now)
            .expect("matching domain verifies");
    }

    #[test]
    fn expired_credential_propagates_window_error() {
        let ca = signing_key(7);
        let now = 1_900_000_000;
        let bundle = TrustBundle::new().with_issuer("root", ca.verifying_key());
        let signed = sample_signed(&ca, "root", "fleet.example", now);
        assert_eq!(
            bundle.verify(&signed, now + 100_000).unwrap_err(),
            CredentialError::Expired
        );
    }

    #[test]
    fn empty_bundle_is_empty() {
        let bundle = TrustBundle::new();
        assert!(bundle.is_empty());
        assert_eq!(bundle.len(), 0);
        assert!(bundle.trust_domain().is_none());
    }

    #[test]
    fn from_dir_missing_is_empty_not_error() {
        let dir = std::path::Path::new("/nonexistent/ai-memory-trust-bundle-xyz");
        let bundle = TrustBundle::from_dir(dir).expect("missing dir is not an error");
        assert!(bundle.is_empty());
    }

    #[test]
    fn from_dir_loads_pub_files_and_skips_malformed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ca = signing_key(9);
        // Valid issuer key.
        fs::write(tmp.path().join("root.pub"), ca.verifying_key().to_bytes()).expect("write valid");
        // Malformed key (wrong length) — must be skipped, not fatal.
        fs::write(tmp.path().join("broken.pub"), [0u8; 8]).expect("write broken");
        // Non-.pub file — ignored.
        fs::write(tmp.path().join("notes.txt"), b"ignore me").expect("write txt");

        let bundle = TrustBundle::from_dir(tmp.path()).expect("read dir");
        assert_eq!(bundle.len(), 1);

        let now = 1_900_000_000;
        let signed = sample_signed(&ca, "root", "fleet.example", now);
        bundle.verify(&signed, now).expect("loaded key verifies");
    }

    #[test]
    fn parallel_pki_trust_bundle_verifies_mldsa87_and_rejects_downgrade() {
        use super::super::suite_credential::{CRED_VERSION_V2, SuiteTaggedCredential};
        use ai_memory_security::identity::mldsa87::MlDsa87Keypair;
        use ai_memory_security::identity::suite::SuiteId;

        let dir = crate::workspace_paths::workspace_local_runs().join("test-tmp");
        fs::create_dir_all(&dir).expect("scratch");
        let tmp = tempfile::tempdir_in(&dir).expect("tempdir in scratch");

        let ed_ca = signing_key(12);
        let pq_ca = MlDsa87Keypair::from_seed("root-ca", &[0x71u8; 32]).expect("pq ca");
        let subj_pq = MlDsa87Keypair::from_seed("node-9", &[0x72u8; 32]).expect("subj pq");

        {
            use std::io::Write as _;
            let mut f_ed = fs::File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .open(tmp.path().join("root-ca.pub"))
                .expect("open ed");
            f_ed.write_all(&ed_ca.verifying_key().to_bytes())
                .expect("ed");
            let mut f_pq = fs::File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .open(tmp.path().join("root-ca.mldsa87.pub"))
                .expect("open pq");
            f_pq.write_all(pq_ca.public_bytes()).expect("pq");
        }

        let bundle = TrustBundle::from_dir_strict(tmp.path())
            .expect("strict load")
            .with_trust_domain("nss.example");
        assert_eq!(bundle.len(), 2);

        let now = 1_900_000_000;
        let cred = SuiteTaggedCredential {
            subject_agent_id: "region/gov/node-9".to_string(),
            subject_suite: SuiteId::MlDsa87,
            subject_pubkey: subj_pq.public_bytes().to_vec(),
            issuer_id: "root-ca".to_string(),
            issuer_suite: SuiteId::MlDsa87,
            trust_domain: "nss.example".to_string(),
            not_before: now - 10,
            not_after: now + 3600,
            cred_version: CRED_VERSION_V2,
        };
        let signed = cred.sign_mldsa87(&pq_ca).expect("sign mldsa87");
        let verified = bundle
            .verify_suite_credential(&signed, SuiteId::MlDsa87, now)
            .expect("verifies under MlDsa87 CA");
        assert_eq!(verified.subject_suite, SuiteId::MlDsa87);

        // Wrong expected suite (downgrade/confusion) fails closed.
        assert_eq!(
            bundle
                .verify_suite_credential(&signed, SuiteId::Ed25519Sha256, now)
                .unwrap_err(),
            CredentialError::BadSignature
        );
    }
}

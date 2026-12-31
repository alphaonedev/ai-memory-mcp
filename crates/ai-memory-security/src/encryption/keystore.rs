// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pluggable KEM keystore trait boundary (`#10521` Phase 2).
//!
//! Defines [`KemKeyStore`] so external KMS / HSM / PKCS#11 backends can plug
//! into Envelope v3 (`0x06`) at-rest key management without modifying envelope
//! sealing or opening logic. The OSS default implementation is
//! [`FileKemKeyStore`], backed by `0600`/`0644` files in `AI_MEMORY_KEY_DIR`.

use std::path::{Path, PathBuf};

use anyhow::Result;

use super::mlkem_keypair::{
    MlKemKeypair, MlKemPublicKey, MlKemSecretKey, get_or_create_mlkem_keypair_in,
    get_or_create_mlkem_public_key_in, load_mlkem_keypair_in, load_mlkem_public_key_in,
    load_mlkem_secret_key_in,
};

/// Abstract keystore boundary for per-agent ML-KEM-1024 key custody
/// (`#10521` Phase 2).
///
/// Implementations MUST uphold the `#3718` read-never-mints invariant:
/// [`Self::load_keypair`] returns `Ok(None)` when no key exists for `agent_id`
/// and NEVER creates key material on read.
pub trait KemKeyStore: Send + Sync {
    /// Load an existing keypair for `agent_id`, returning `Ok(None)` if absent.
    ///
    /// # Errors
    /// Returns an error on storage I/O, permission, KMS transport, or corrupt
    /// key-material failures.
    fn load_keypair(&self, agent_id: &str) -> Result<Option<MlKemKeypair>>;

    /// Load an existing keypair or generate and persist a new one for `agent_id`.
    ///
    /// # Errors
    /// Returns an error if key generation or durable persistence fails.
    fn get_or_create_keypair(&self, agent_id: &str) -> Result<MlKemKeypair>;

    /// Fetch only the public encapsulation key for `agent_id`, if provisioned.
    ///
    /// # Errors
    /// Propagates errors from [`Self::load_keypair`].
    fn public_key(&self, agent_id: &str) -> Result<Option<MlKemPublicKey>> {
        Ok(self.load_keypair(agent_id)?.map(|kp| kp.public))
    }

    /// Fetch only the secret decapsulation key for `agent_id`, if provisioned
    /// (decrypt-only hot path — avoids loading `.pub` on file-backed stores).
    ///
    /// # Errors
    /// Propagates errors from [`Self::load_keypair`].
    fn secret_key(&self, agent_id: &str) -> Result<Option<MlKemSecretKey>> {
        Ok(self.load_keypair(agent_id)?.map(|kp| kp.secret))
    }

    /// Fetch only the public encapsulation key for `agent_id`, generating and
    /// persisting a new keypair if absent (encrypt-only hot path).
    ///
    /// # Errors
    /// Propagates errors from [`Self::get_or_create_keypair`].
    fn get_or_create_public_key(&self, agent_id: &str) -> Result<MlKemPublicKey> {
        Ok(self.get_or_create_keypair(agent_id)?.public)
    }
}

/// Default OSS file-backed [`KemKeyStore`] storing `<agent>.mlkem1024.priv`
/// (`0600`) and `<agent>.mlkem1024.pub` (`0644`) under a configured directory.
#[derive(Debug, Clone)]
pub struct FileKemKeyStore {
    dir: PathBuf,
}

impl FileKemKeyStore {
    /// Construct a file-backed KEM keystore rooted at `dir`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Root directory holding the ML-KEM-1024 key files.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl KemKeyStore for FileKemKeyStore {
    fn load_keypair(&self, agent_id: &str) -> Result<Option<MlKemKeypair>> {
        load_mlkem_keypair_in(agent_id, &self.dir)
    }

    fn get_or_create_keypair(&self, agent_id: &str) -> Result<MlKemKeypair> {
        get_or_create_mlkem_keypair_in(agent_id, &self.dir)
    }

    fn public_key(&self, agent_id: &str) -> Result<Option<MlKemPublicKey>> {
        load_mlkem_public_key_in(agent_id, &self.dir)
    }

    fn secret_key(&self, agent_id: &str) -> Result<Option<MlKemSecretKey>> {
        load_mlkem_secret_key_in(agent_id, &self.dir)
    }

    fn get_or_create_public_key(&self, agent_id: &str) -> Result<MlKemPublicKey> {
        get_or_create_mlkem_public_key_in(agent_id, &self.dir)
    }
}

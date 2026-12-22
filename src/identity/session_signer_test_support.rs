// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Narrow `test-support` seam for integration tests moved out of
//! `identity::session_signer` (#10749 Phase 3c).

use std::path::Path;

use crate::identity::attest::{SyncAttestedWriteLedger, SyncPubkeyLookup};
use crate::identity::keypair::AgentKeypair;
use crate::identity::verify::AttestLevel;
use crate::models::Memory;

pub use super::funnel::{SealDefect, StoredSealCheck, verify_row_seal_with};
pub use super::{Resealed, SessionResealStore, SessionSigner, SideRowSigner};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealSiteForTest {
    Seal,
    Reseal,
}

#[must_use]
pub fn new_signer(agent_id: impl Into<String>, keypair: AgentKeypair) -> SessionSigner {
    SessionSigner {
        agent_id: agent_id.into(),
        keypair,
    }
}

#[must_use]
pub fn signer_keypair(signer: &SessionSigner) -> &AgentKeypair {
    &signer.keypair
}

#[must_use]
pub fn install_for_test(agent_id: &str, keypair: AgentKeypair) -> &'static str {
    super::install_for_lib_test(agent_id, keypair)
}

#[must_use]
pub fn open_refusal(error: &std::io::Error) -> &'static str {
    super::open_refusal(error)
}

pub fn read_session_key(
    path: &Path,
) -> std::result::Result<ed25519_dalek::SigningKey, &'static str> {
    super::read_session_key(path)
}

pub fn side_row_decision(
    installed: Option<&SessionSigner>,
    agent_id: &str,
    strict: bool,
) -> std::result::Result<SideRowSigner, String> {
    super::side_row_decision(installed, agent_id, strict)
}

#[must_use]
pub const fn require_attested(
    level: AttestLevel,
    site: SealSiteForTest,
) -> Result<(), &'static str> {
    let inner = match site {
        SealSiteForTest::Seal => super::SealSite::Seal,
        SealSiteForTest::Reseal => super::SealSite::Reseal,
    };
    super::require_attested(level, inner)
}

pub fn seal_with_stamp<C: SyncPubkeyLookup + SyncAttestedWriteLedger + ?Sized>(
    conn: &C,
    mem: &mut Memory,
    signer: &SessionSigner,
    stamp: super::StampStep,
) -> std::result::Result<(), String> {
    super::seal_with_stamp(conn, mem, signer, stamp).map(|_| ())
}

pub fn reseal_with<C: SessionResealStore + ?Sized>(
    conn: &C,
    id: &str,
    signer: &SessionSigner,
) -> std::result::Result<Resealed, String> {
    super::reseal_with(conn, id, signer, super::SessionAuthored(()))
}

pub fn trust_anchor_for_test(
    source: &str,
    keys: &[(&str, ed25519_dalek::VerifyingKey, Option<i64>, Option<i64>)],
) -> crate::identity::row_attest_anchor::TrustAnchor {
    crate::identity::row_attest_anchor::TrustAnchor::for_test(source, keys)
}

pub fn resolved_default_key_dir_path() -> anyhow::Result<std::path::PathBuf> {
    crate::identity::keypair::resolved_default_key_dir_path()
}

#[must_use]
pub fn canonical_created_at_stamp(ts: chrono::DateTime<chrono::Utc>) -> String {
    crate::identity::attest::canonical_created_at_stamp(ts)
}

pub fn reseal_with_stamp<C: SessionResealStore + ?Sized>(
    conn: &C,
    id: &str,
    signer: &SessionSigner,
    stamp: super::StampStep,
) -> std::result::Result<Resealed, String> {
    super::reseal_with_stamp(conn, id, signer, stamp)
}

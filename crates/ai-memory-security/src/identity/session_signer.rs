// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9926 — the stdio MCP session signer.
//!
//! A stdio `ai-memory mcp` client (an AI harness) holds no Ed25519 key and
//! has no API for producing a signature over the canonical
//! [`crate::identity::sign::SignableWrite`] envelope, so before this module
//! every stdio write landed `claimed`, and under
//! `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1` every one was refused.
//!
//! With `AI_MEMORY_MCP_SIGNING_KEY_FILE` set, the `mcp` boot installs ONE
//! process-global [`SessionSigner`] for the session agent
//! (`AI_MEMORY_AGENT_ID`). Covered write funnels then call [`seal_sync`],
//! which signs the row server-side over the canonical envelope, verifies the
//! signature against the agent's CURRENT bound key and records it in the
//! attested-write replay ledger before the row is persisted.
//!
//! Invariants (3-agent vote (71472661), V2, option A, condition 3):
//! - the key file is opened once with `O_NOFOLLOW`, and every check runs on
//!   that one descriptor (`fstat`): a regular file, owned by the effective
//!   uid, no group or other permission bit, exactly 32 raw bytes;
//! - the key's public half must equal the session agent's bound public key
//!   at boot (drift check), under both REQUIRE settings;
//! - a signing failure refuses the write ([`SealOutcome::Refused`]); there is
//!   no fallback to `claimed`;
//! - with the variable unset nothing is installed and every write path runs
//!   exactly as before;
//! - there is no public constructor from raw key bytes: the only way in is
//!   [`crate::storage::session_signer::install_from_env`].
//!
//! Key bytes are never logged or put in an error message.

#![allow(unsafe_code)]
use std::io::Read as _;
use std::sync::OnceLock;

use anyhow::Result;

use crate::identity::keypair::{AgentKeypair, canonical_public_base64, encode_public_base64};
use crate::identity::verify::AttestLevel;
use crate::models::Memory;

/// The environment variable that names the session signing-key file.
pub const MCP_SIGNING_KEY_FILE_ENV: &str = "AI_MEMORY_MCP_SIGNING_KEY_FILE";

/// Length of a raw Ed25519 secret key, the only accepted file content.
const SECRET_KEY_BYTES: usize = 32;

/// The variable is set to the empty string.
pub const REFUSE_EMPTY: &str = "mcp session signer (#9926): AI_MEMORY_MCP_SIGNING_KEY_FILE is set but empty; refusing to start";
/// The variable is not valid Unicode.
pub const REFUSE_NOT_UNICODE: &str = "mcp session signer (#9926): AI_MEMORY_MCP_SIGNING_KEY_FILE is not valid Unicode; refusing to start";
/// The named file does not exist.
pub const REFUSE_MISSING: &str =
    "mcp session signer (#9926): signing key file does not exist; refusing to start";
/// The named path is a symbolic link (`O_NOFOLLOW` reported `ELOOP`).
pub const REFUSE_SYMLINK: &str =
    "mcp session signer (#9926): signing key file is a symbolic link; refusing to start";
/// Any other open failure (permission denied, I/O error).
pub const REFUSE_OPEN: &str =
    "mcp session signer (#9926): signing key file could not be opened; refusing to start";
/// `fstat` or the read on the opened descriptor failed.
pub const REFUSE_READ: &str =
    "mcp session signer (#9926): signing key file could not be read; refusing to start";
/// The path is a directory, fifo, device or anything but a regular file.
pub const REFUSE_NOT_REGULAR: &str =
    "mcp session signer (#9926): signing key file is not a regular file; refusing to start";
/// The file is owned by a user other than the effective uid.
pub const REFUSE_OWNER: &str = "mcp session signer (#9926): signing key file is not owned by the effective user; refusing to start";
/// A group or other permission bit is set.
pub const REFUSE_MODE: &str = "mcp session signer (#9926): signing key file is readable or writable by group or other; refusing to start (chmod 0600)";
/// The file does not hold exactly 32 bytes.
pub const REFUSE_LENGTH: &str = "mcp session signer (#9926): signing key file must hold exactly 32 raw secret-key bytes; refusing to start";
/// No session agent (`AI_MEMORY_AGENT_ID`) is configured.
pub const REFUSE_NO_AGENT: &str = "mcp session signer (#9926): AI_MEMORY_MCP_SIGNING_KEY_FILE requires AI_MEMORY_AGENT_ID; refusing to start";
/// The session agent has no bound public key.
pub const REFUSE_UNBOUND: &str = "mcp session signer (#9926): the session agent has no bound public key; refusing to start (bind it with `ai-memory agents bind-key`)";
/// The bound key could not be read or decoded.
pub const REFUSE_BOUND_UNREADABLE: &str = "mcp session signer (#9926): the session agent's bound public key could not be read; refusing to start";
/// The key's public half is not the bound key (drift).
pub const REFUSE_MISMATCH: &str = "mcp session signer (#9926): signing key does not match the public key bound to the session agent; refusing to start";
/// The session forwards tool calls to a federation peer, so no local write
/// would ever be sealed.
pub const REFUSE_FORWARD: &str = "mcp session signer (#9926): AI_MEMORY_MCP_SIGNING_KEY_FILE cannot be combined with an MCP federation forward URL; refusing to start";
/// A second install in one process.
pub const REFUSE_ALREADY_INSTALLED: &str =
    "mcp session signer (#9926): a session signer is already installed; refusing to start";
/// Non-Unix build where `O_NOFOLLOW` / `uid` / `mode` custody checks are unavailable (#9953 F6).
pub const REFUSE_UNSUPPORTED_PLATFORM: &str =
    "mcp session signer (#9926): signing key file custody checks require Unix; refusing to start";

pub use crate::errors::session_signer_funnel::{SEAL_REFUSAL_PREFIX, SIDE_ROW_STRICT_REFUSAL};

/// The one spelling of a per-write refusal: [`SEAL_REFUSAL_PREFIX`], then the reason.
fn seal_refusal(reason: impl std::fmt::Display) -> String {
    format!("{SEAL_REFUSAL_PREFIX}: {reason}")
}

/// Closed-vocabulary per-write refusal reasons (#9953 F5): internal SQLite /
/// storage error text is logged via `tracing::error!` and never interpolated
/// into caller-facing MCP error payloads (`#3688`, `ERRORS-15`).
pub const REFUSE_SEAL_SIGNING: &str = "signing failed";
pub const REFUSE_SEAL_BOUND_LOOKUP: &str = "bound key lookup failed";
pub const REFUSE_RESEAL_ROW_READ: &str = "merged row read failed";
pub const REFUSE_RESEAL_PERSIST: &str = "persisting the seal failed";

/// The process-global signer. Set at most once, by
/// [`crate::storage::session_signer::install_from_env`].
static SESSION_SIGNER: OnceLock<SessionSigner> = OnceLock::new();

/// The installed session signer: the session agent and its keypair.
///
/// Fields are private and there is no constructor from raw bytes; the one
/// way to obtain a `SessionSigner` is
/// [`crate::storage::session_signer::install_from_env`] followed by
/// [`session_signer`] (CBC-03).
pub struct SessionSigner {
    agent_id: String,
    keypair: AgentKeypair,
}

impl std::fmt::Debug for SessionSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material: only the agent and the public half.
        f.debug_struct("SessionSigner")
            .field("agent_id", &self.agent_id)
            .field("public", &encode_public_base64(&self.keypair.public))
            .finish_non_exhaustive()
    }
}

impl SessionSigner {
    /// The session agent this signer signs for.
    #[must_use]
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Whether a write attributed to `agent_id` is sealed by this signer.
    #[must_use]
    pub fn covers(&self, agent_id: &str) -> bool {
        self.agent_id == agent_id
    }
}

/// The installed signer, or `None` when the variable was unset at boot or
/// this process is not a stdio `mcp` session.
#[must_use]
pub fn session_signer() -> Option<&'static SessionSigner> {
    SESSION_SIGNER.get()
}

/// Test-only: install `keypair` as the session signer of `agent_id`
/// without the key-file checks of
/// [`crate::storage::session_signer::install_from_env`] (which reads an env
/// var unit tests must not set). It covers ONLY `agent_id`, so every other
/// test keeps the unkeyed path. Returns the installed signer's agent:
/// a second call is a no-op that reports the first agent.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn install_for_lib_test(agent_id: &str, keypair: AgentKeypair) -> &'static str {
    SESSION_SIGNER
        .get_or_init(|| SessionSigner {
            agent_id: agent_id.to_string(),
            keypair,
        })
        .agent_id
        .as_str()
}

/// Integration-test entry point delegating to [`install_for_lib_test`].
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn install_for_test(agent_id: &str, keypair: AgentKeypair) -> &'static str {
    install_for_lib_test(agent_id, keypair)
}

/// #10012 — the session signer's keypair, for the signed-row surfaces that
/// carry their own signature column (links, signals, checkpoints, routines,
/// skills): with a session signer installed they sign with the session key,
/// never with a key-directory key that may belong to another agent.
#[must_use]
pub fn session_keypair() -> Option<AgentKeypair> {
    session_signer().map(|signer| signer.keypair.clone())
}

/// Which key signs a side row (offload blob, link) attributed to an agent
/// (#10012, CBC-02/05).
#[must_use]
#[derive(Debug, Clone)]
pub enum SideRowSigner {
    /// No session signer is installed: the caller keeps its own key choice.
    NoSession,
    /// The session signer covers the agent: sign with this key.
    Session(AgentKeypair),
    /// A session signer is installed but does not cover the agent and strict
    /// mode is off: the row is written unsigned (a session never signs for
    /// another agent).
    NotCoveredPermissive,
}

/// Resolve the signer of a side row attributed to `agent_id` (#10012).
///
/// # Errors
///
/// [`SIDE_ROW_STRICT_REFUSAL`] when a session signer is installed, does not
/// cover `agent_id`, and strict MCP attestation is on.
pub fn side_row_signer(agent_id: &str) -> std::result::Result<SideRowSigner, String> {
    use crate::identity::attest;
    side_row_decision(
        session_signer(),
        agent_id,
        attest::require_agent_attestation_for(attest::WriteSurface::Mcp),
    )
}

/// The pure decision behind [`side_row_signer`]: the installed signer (if
/// any), the agent the side row is attributed to, and whether strict MCP
/// attestation is on (#10012).
fn side_row_decision(
    signer: Option<&SessionSigner>,
    agent_id: &str,
    strict: bool,
) -> std::result::Result<SideRowSigner, String> {
    let Some(signer) = signer else {
        return Ok(SideRowSigner::NoSession);
    };
    if signer.covers(agent_id) {
        return Ok(SideRowSigner::Session(signer.keypair.clone()));
    }
    if strict {
        Err(SIDE_ROW_STRICT_REFUSAL.to_string())
    } else {
        Ok(SideRowSigner::NotCoveredPermissive)
    }
}

/// Refusal for an invalidation of a link whose stored signature does not
/// verify against the session key over its stored fields (#10012): the
/// session never re-signs over bytes it did not seal.
pub const EDGE_TAMPERED_REFUSAL: &str = "ATTESTATION_FAILED: mcp session signer (#10012): stored link signature does not verify; refusing to re-sign";

/// Refusal for an invalidation of a link signed by, or attributed to,
/// another agent (#10012): `valid_until` is a signed field, so the write
/// would change bytes the session did not seal.
pub const EDGE_FOREIGN_SEAL_REFUSAL: &str = "ATTESTATION_FAILED: mcp session signer (#10012): the invalidation changes a link signed by another agent; refused";

/// Strict-mode refusal for an invalidation of a link with no `observed_by`
/// (#10012): no observer; the session does not re-sign.
pub const EDGE_NO_OBSERVER_STRICT_REFUSAL: &str = "ATTESTATION_FAILED: mcp session signer (#10012): under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 a link with no observer cannot be sealed: no observer; the session does not re-sign; refused";

/// Strict-mode refusal for an invalidation of the session agent's own link
/// that carries no signature (#10012): the session did not seal its bytes.
pub const EDGE_UNSIGNED_STRICT_REFUSAL: &str = "ATTESTATION_FAILED: mcp session signer (#10012): under AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1 an unsigned link the session did not seal cannot be sealed; refused";

/// What an invalidation does with the signature of the superseded link
/// under a session signer (#10012, CBC-02/05).
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeReseal {
    /// No session signer: the H5 semantics are unchanged.
    NoSession,
    /// The prior signature is the session's own and verifies: re-sign.
    Reseal,
    /// The link carries no signature and strict mode is off: it stays
    /// unsigned (a session never signs bytes it did not seal).
    LeaveUnsigned,
}

/// The decision behind a link invalidation under a session signer
/// (#10012). `prior` is the link as stored before the invalidation (its
/// `valid_until` the stored one), `signature` its stored signature.
///
/// # Errors
///
/// [`EDGE_TAMPERED_REFUSAL`] for the session agent's link whose signature
/// does not verify under the session key; [`EDGE_FOREIGN_SEAL_REFUSAL`] for
/// a signed link of another agent or of no agent (both postures). Under
/// strict mode, for an unsigned link: [`EDGE_NO_OBSERVER_STRICT_REFUSAL`]
/// (no observer), [`EDGE_UNSIGNED_STRICT_REFUSAL`] (the session agent's) or
/// [`SIDE_ROW_STRICT_REFUSAL`] (another agent's).
pub fn edge_invalidation_decision(
    session: Option<&AgentKeypair>,
    prior: &crate::identity::sign::SignableLink<'_>,
    signature: Option<&[u8]>,
    strict: bool,
) -> std::result::Result<EdgeReseal, String> {
    let prior_v2 = crate::identity::sign::SignableLinkV2 {
        v1: crate::identity::sign::SignableLink {
            src_id: prior.src_id,
            dst_id: prior.dst_id,
            relation: prior.relation,
            observed_by: prior.observed_by,
            created_at: prior.created_at,
            valid_from: prior.valid_from,
            valid_until: prior.valid_until,
        },
        source_cid: None,
        target_cid: None,
    };
    edge_invalidation_decision_v2(session, &prior_v2, signature, strict)
}

/// `#10830` (`S3-P2-4`) — v2-aware twin of [`edge_invalidation_decision`]
/// verifying either `SignableLinkV2` (with endpoint CID mirrors) or legacy v1.
///
/// # Errors
/// Same refusal codes as [`edge_invalidation_decision`].
pub fn edge_invalidation_decision_v2(
    session: Option<&AgentKeypair>,
    prior: &crate::identity::sign::SignableLinkV2<'_>,
    signature: Option<&[u8]>,
    strict: bool,
) -> std::result::Result<EdgeReseal, String> {
    let Some(session) = session else {
        return Ok(EdgeReseal::NoSession);
    };
    let owned = prior.v1.observed_by == Some(session.agent_id.as_str());
    match (signature, prior.v1.observed_by) {
        (Some(sig), _) if owned => {
            crate::identity::verify::verify_link_v2_or_v1(&session.public, prior, sig)
                .map(|()| EdgeReseal::Reseal)
                .map_err(|_| EDGE_TAMPERED_REFUSAL.to_string())
        }
        (Some(_), _) => Err(EDGE_FOREIGN_SEAL_REFUSAL.to_string()),
        (None, _) if !strict => Ok(EdgeReseal::LeaveUnsigned),
        (None, None) => Err(EDGE_NO_OBSERVER_STRICT_REFUSAL.to_string()),
        (None, Some(_)) if owned => Err(EDGE_UNSIGNED_STRICT_REFUSAL.to_string()),
        (None, Some(_)) => Err(SIDE_ROW_STRICT_REFUSAL.to_string()),
    }
}

/// Whether the installed signer covers writes attributed to `agent_id`.
#[must_use]
pub fn covers(agent_id: &str) -> bool {
    session_signer().is_some_and(|signer| signer.covers(agent_id))
}

/// The result of [`seal_sync`] (CBC-05: a decision result is never dropped).
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealOutcome {
    /// The row was signed, verified against the bound key, stamped
    /// `agent_attested` and admitted to the replay ledger.
    Signed,
    /// No signer is installed, or it signs for a different agent: the caller
    /// runs its unchanged unsigned path.
    UnsignedOtherAgent,
    /// The signer covers this agent but sealing failed: the caller MUST
    /// refuse the write with this reason.
    Refused(String),
}

/// L1 seam for row reads and row-attestation persistence during session-signer
/// re-sealing (#10011, #10012), implemented for `rusqlite::Connection` in L3
/// `crate::storage::session_signer`.
pub trait SessionResealStore:
    crate::identity::attest::SyncPubkeyLookup + crate::identity::attest::SyncAttestedWriteLedger
{
    /// Read any memory row (including quarantined/tombstoned rows) by `id`.
    ///
    /// # Errors
    /// Propagates storage read failures.
    fn get_any_memory(&self, id: &str) -> Result<Option<Memory>>;

    /// Persist `attest_level` and `write_signature_b64` onto row `id`.
    ///
    /// # Errors
    /// Propagates storage update failures.
    fn set_memory_row_attestation(
        &self,
        id: &str,
        attest_level: &str,
        write_signature_b64: &str,
    ) -> Result<()>;
}

/// Core of [`crate::storage::session_signer::install_from_env`]: read the
/// session-key file at boot, verify it against the bound key (supplied by
/// `lookup_bound`) and out-of-database trust anchor, install the
/// process-global signer, and run `arm_conn` on the boot connection.
///
/// # Errors
///
/// One of the `REFUSE_*` reasons, verbatim, as a refusal; the `mcp` boot
/// aborts before the stdio loop opens.
pub fn install_from_env_with<C: ?Sized>(
    conn: &C,
    session_agent: Option<&str>,
    forward_configured: bool,
    lookup_bound: impl FnOnce(&C, &str) -> Result<Option<String>>,
    arm_conn: impl FnOnce(&C) -> Result<()>,
) -> Result<()> {
    let raw = match std::env::var(MCP_SIGNING_KEY_FILE_ENV) {
        Ok(raw) => raw,
        Err(std::env::VarError::NotPresent) => return Ok(()),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(crate::errors::refusal(REFUSE_NOT_UNICODE));
        }
    };
    if raw.is_empty() {
        return Err(crate::errors::refusal(REFUSE_EMPTY));
    }
    if forward_configured {
        return Err(crate::errors::refusal(REFUSE_FORWARD));
    }
    let Some(agent_id) = session_agent else {
        return Err(crate::errors::refusal(REFUSE_NO_AGENT));
    };
    let signing = read_session_key(std::path::Path::new(&raw)).map_err(crate::errors::refusal)?;
    let public = signing.verifying_key();

    let bound = lookup_bound(conn, agent_id)
        .map_err(|_| crate::errors::refusal(REFUSE_BOUND_UNREADABLE))?;
    verify_session_key_binding(agent_id, &signing, bound)?;

    let signer = SessionSigner {
        agent_id: agent_id.to_string(),
        keypair: AgentKeypair {
            agent_id: agent_id.to_string(),
            public,
            private: Some(signing),
        },
    };
    SESSION_SIGNER
        .set(signer)
        .map_err(|_| crate::errors::refusal(REFUSE_ALREADY_INSTALLED))?;
    tracing::info!(
        agent_id,
        "mcp session signer (#9926): installed; covered stdio writes are signed server-side"
    );
    arm_conn(conn)
}

/// Verify that `signing` matches the agent's bound public key `bound` and that
/// the out-of-database trust anchor holds it as the agent's current key
/// (`#9926`, `#10171`, `#10801`).
pub fn verify_session_key_binding(
    agent_id: &str,
    signing: &ed25519_dalek::SigningKey,
    bound: Option<String>,
) -> Result<()> {
    let public = signing.verifying_key();
    let Some(bound) = bound else {
        return Err(crate::errors::refusal(REFUSE_UNBOUND));
    };
    let bound_canonical = canonical_public_base64(&bound)
        .map_err(|_| crate::errors::refusal(REFUSE_BOUND_UNREADABLE))?;
    if encode_public_base64(&public) != bound_canonical {
        return Err(crate::errors::refusal(REFUSE_MISMATCH));
    }
    // #10171 (F2): admit the session key only when the out-of-database trust
    // anchor is usable AND holds this key as the agent's current key (never
    // admit a bound-but-unanchored key that would fail later as `Tampered`).
    match crate::identity::row_attest_anchor::TrustAnchor::from_key_dir() {
        crate::identity::row_attest_anchor::AnchorLoad::Anchored(anchor) => {
            if !anchor.holds_current_key(agent_id, &public) {
                return Err(crate::errors::refusal(REFUSE_KEY_NOT_ANCHORED));
            }
            Ok(())
        }
        crate::identity::row_attest_anchor::AnchorLoad::Unanchored(why) => Err(
            crate::errors::refusal(format!("{REFUSE_ANCHOR_UNUSABLE}: {why}")),
        ),
    }
}

/// The row-attestation funnel could not be armed on the boot connection
/// right after the signer was installed (#10040); boot refuses.
pub const REFUSE_ROW_ATTEST_NOT_INSTALLED: &str = "row attestation (#10040): the funnel did not install on the boot connection; refusing to start";

/// #10171 (F2): the session key matches the store's bound key, but the
/// out-of-database trust anchor does not hold it as the agent's current key.
pub const REFUSE_KEY_NOT_ANCHORED: &str = "mcp session signer (#9926): signing key is not in the trust anchor for the session agent; refusing to start";

/// #10171 (F2): the out-of-database trust anchor could not be loaded at session
/// signer admission.
pub const REFUSE_ANCHOR_UNUSABLE: &str =
    "mcp session signer (#9926): trust anchor unusable; refusing to start";

/// #10173 (S1): prefix of a write-seal funnel refusal caused by an unusable
/// out-of-database trust anchor (carried through `funnel_refusal` verbatim with
/// its exact `Unanchored` reason, never collapsed to `Tampered`).
pub const REFUSE_SEAL_UNANCHORED_PREFIX: &str =
    "ATTESTATION_FAILED: mcp session signer (#10012): trust anchor unusable";

fn anchor_fault_refusal(why: &crate::identity::row_attest_anchor::Unanchored) -> String {
    format!("{REFUSE_SEAL_UNANCHORED_PREFIX}: {why}")
}

#[path = "session_signer_funnel.rs"]
mod funnel;
use funnel::row_owner;
pub use funnel::{
    FunnelState, INVALID_ROW_TAG, PEEK_FN, REFUSE_FUNNEL_NOT_INSTALLED, RowRefusal, SealDefect,
    StoredSealCheck, funnel_refusal, verify_row_seal_with,
};
pub use funnel::{SessionAuthored, install_write_seal_funnel_with, verify_row_seal};

/// Failure class when reading a custody-checked raw 32-byte Ed25519 key file
/// (#9926 / #10802). Shared so every caller keeps its own verbatim refusal text
/// without duplicating the descriptor-bound `O_NOFOLLOW`/`fstat` checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyFileError {
    #[cfg(not(unix))]
    UnsupportedPlatform,
    #[cfg(unix)]
    Missing,
    #[cfg(unix)]
    Symlink,
    #[cfg(unix)]
    Open,
    #[cfg(unix)]
    Read,
    #[cfg(unix)]
    NotRegular,
    #[cfg(unix)]
    Owner,
    #[cfg(unix)]
    Mode,
    #[cfg(unix)]
    Length,
}

/// Open `path` once with `O_NOFOLLOW`, check the descriptor with `fstat` and
/// read exactly [`SECRET_KEY_BYTES`] from it. Every intermediate buffer is
/// stack-allocated and wrapped in [`zeroize::Zeroizing`] (zero heap
/// reallocation). Non-Unix targets fail closed with
/// [`KeyFileError::UnsupportedPlatform`] (#9953 F6). Never carries key bytes.
pub(crate) fn read_raw_ed25519_key_file(
    path: &std::path::Path,
) -> std::result::Result<ed25519_dalek::SigningKey, KeyFileError> {
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(KeyFileError::UnsupportedPlatform)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        // O_NONBLOCK: a fifo planted at the path cannot park the boot.
        options
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY);
        let mut file = options
            .open(path)
            .map_err(|error| open_key_file_refusal(&error))?;
        let meta = file.metadata().map_err(|_| KeyFileError::Read)?;
        if !meta.is_file() {
            return Err(KeyFileError::NotRegular);
        }
        // SAFETY: geteuid is always defined on unix and has no preconditions (UNSAFE-01).
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(KeyFileError::Owner);
        }
        if meta.mode() & 0o077 != 0 {
            return Err(KeyFileError::Mode);
        }
        // Bounded read into a fixed stack buffer (#9953 F6): zero heap
        // allocation (so `read_to_end` can never reallocate and leave an
        // unzeroed copy on the heap), and one byte over the key length proves
        // an over-long file without reading it whole.
        let mut raw = zeroize::Zeroizing::new([0u8; SECRET_KEY_BYTES + 1]);
        let mut total = 0usize;
        while total < raw.len() {
            match file.read(&mut raw[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(KeyFileError::Read),
            }
        }
        if total != SECRET_KEY_BYTES {
            return Err(KeyFileError::Length);
        }
        let mut key = zeroize::Zeroizing::new([0u8; SECRET_KEY_BYTES]);
        key.copy_from_slice(&raw[..SECRET_KEY_BYTES]);
        Ok(ed25519_dalek::SigningKey::from_bytes(&key))
    }
}

/// #9926 session-key wrapper preserving every exact `REFUSE_*` constant.
pub fn read_session_key(
    path: &std::path::Path,
) -> std::result::Result<ed25519_dalek::SigningKey, &'static str> {
    read_raw_ed25519_key_file(path).map_err(|err| match err {
        #[cfg(not(unix))]
        KeyFileError::UnsupportedPlatform => REFUSE_UNSUPPORTED_PLATFORM,
        #[cfg(unix)]
        KeyFileError::Missing => REFUSE_MISSING,
        #[cfg(unix)]
        KeyFileError::Symlink => REFUSE_SYMLINK,
        #[cfg(unix)]
        KeyFileError::Open => REFUSE_OPEN,
        #[cfg(unix)]
        KeyFileError::Read => REFUSE_READ,
        #[cfg(unix)]
        KeyFileError::NotRegular => REFUSE_NOT_REGULAR,
        #[cfg(unix)]
        KeyFileError::Owner => REFUSE_OWNER,
        #[cfg(unix)]
        KeyFileError::Mode => REFUSE_MODE,
        #[cfg(unix)]
        KeyFileError::Length => REFUSE_LENGTH,
    })
}

/// Map an open failure to its typed [`KeyFileError`].
#[cfg(unix)]
fn open_key_file_refusal(error: &std::io::Error) -> KeyFileError {
    if error.raw_os_error() == Some(libc::ELOOP) {
        return KeyFileError::Symlink;
    }
    if error.kind() == std::io::ErrorKind::NotFound {
        KeyFileError::Missing
    } else {
        KeyFileError::Open
    }
}

/// Map an open failure to its exact `#9926` refusal string.
#[cfg(any(test, feature = "test-support"))]
fn open_refusal(error: &std::io::Error) -> &'static str {
    #[cfg(unix)]
    {
        if error.raw_os_error() == Some(libc::ELOOP) {
            return REFUSE_SYMLINK;
        }
    }
    if error.kind() == std::io::ErrorKind::NotFound {
        REFUSE_MISSING
    } else {
        REFUSE_OPEN
    }
}

/// Seal one about-to-be-persisted row with the session signer.
///
/// When the signer covers `agent_id`:
/// 1. a `created_at` that is not storage-stable is restamped with
///    [`crate::identity::attest::now_attestable_rfc3339`] (the row is being
///    minted now);
/// 2. [`crate::identity::attest::redact_before_sign`] runs, so the signed
///    bytes are the persisted bytes;
/// 3. the row is signed over the canonical envelope;
/// 4. the signature is verified against the agent's CURRENT bound key (a key
///    rebound after boot refuses) and `attest_level` is stamped;
/// 5. the envelope is admitted to the attested-write replay ledger;
/// 6. the signature is persisted into the row metadata.
///
/// Any failure returns [`SealOutcome::Refused`]; nothing falls back to
/// `claimed`. The reason never carries key material.
pub fn seal_sync<
    C: crate::identity::attest::SyncPubkeyLookup
        + crate::identity::attest::SyncAttestedWriteLedger
        + ?Sized,
>(
    conn: &C,
    mem: &mut Memory,
    agent_id: &str,
) -> SealOutcome {
    let Some(signer) = session_signer().filter(|signer| signer.covers(agent_id)) else {
        return SealOutcome::UnsignedOtherAgent;
    };
    match seal_with(conn, mem, signer) {
        Ok(Sealed) => SealOutcome::Signed,
        Err(reason) => SealOutcome::Refused(seal_refusal(reason)),
    }
}

/// Proof that [`seal_with`] signed, verified, admitted and persisted the row
/// (a typed success instead of a unit `Ok`, per CBC-05).
#[must_use]
struct Sealed;

/// Which seal path an attestation outcome belongs to; each refuses with its
/// own reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SealSite {
    /// [`seal_with`]: a row about to be inserted.
    Seal,
    /// [`reseal_with`]: a stored row re-sealed after a merge.
    Reseal,
}

/// Refusal of [`SealSite::Seal`] when the outcome is not `agent_attested`.
const SEAL_NOT_ATTESTED: &str = "the signed write did not verify as agent_attested";
/// Refusal of [`SealSite::Reseal`] when the outcome is not `agent_attested`.
const RESEAL_NOT_ATTESTED: &str = "the re-signed row did not verify as agent_attested";

/// The ONE rule both seal paths apply to the attestation outcome (#10379): a
/// row is sealed only when the outcome is exactly
/// [`AttestLevel::AgentAttested`]; every other variant refuses with the
/// site's exact reason. No wildcard arm (CBC-04), so a new variant fails to
/// compile here until it is decided.
#[must_use = "a refused outcome must stop the seal"]
const fn require_attested(level: AttestLevel, site: SealSite) -> Result<(), &'static str> {
    match level {
        AttestLevel::AgentAttested => Ok(()),
        AttestLevel::Claimed => Err(match site {
            SealSite::Seal => SEAL_NOT_ATTESTED,
            SealSite::Reseal => RESEAL_NOT_ATTESTED,
        }),
    }
}

/// The stamp step of a seal path: the shape of
/// [`crate::identity::attest::stamp_attestation`]. A parameter so tests can
/// drive the outcome check with an outcome `attest_write` cannot produce.
type StampStep =
    fn(&mut Memory, &str, Option<&str>, Option<&[u8]>, bool) -> anyhow::Result<AttestLevel>;

fn seal_with<
    C: crate::identity::attest::SyncPubkeyLookup
        + crate::identity::attest::SyncAttestedWriteLedger
        + ?Sized,
>(
    conn: &C,
    mem: &mut Memory,
    signer: &SessionSigner,
) -> std::result::Result<Sealed, String> {
    seal_with_stamp(
        conn,
        mem,
        signer,
        crate::identity::attest::stamp_attestation,
    )
}

fn seal_with_stamp<
    C: crate::identity::attest::SyncPubkeyLookup
        + crate::identity::attest::SyncAttestedWriteLedger
        + ?Sized,
>(
    conn: &C,
    mem: &mut Memory,
    signer: &SessionSigner,
    stamp: StampStep,
) -> std::result::Result<Sealed, String> {
    use crate::identity::attest;

    if !attest::created_at_is_storage_stable(&mem.created_at) {
        mem.created_at = attest::now_attestable_rfc3339();
    }
    attest::redact_before_sign(mem);
    let signature =
        attest::sign_memory_write(&signer.keypair, mem, &signer.agent_id).map_err(|e| {
            tracing::error!(
                agent_id = %signer.agent_id,
                error = %e,
                "mcp session signer (#9926): signing failed"
            );
            REFUSE_SEAL_SIGNING.to_string()
        })?;
    let bound = conn.lookup_agent_pubkey(&signer.agent_id).map_err(|e| {
        tracing::error!(
            agent_id = %signer.agent_id,
            error = %e,
            "mcp session signer (#9926): bound key lookup failed"
        );
        REFUSE_SEAL_BOUND_LOOKUP.to_string()
    })?;
    let level = stamp(
        mem,
        &signer.agent_id,
        bound.as_deref(),
        Some(&signature),
        true,
    )
    .map_err(|e| e.to_string())?;
    require_attested(level, SealSite::Seal).map_err(str::to_string)?;
    match attest::admit_attested_write_sync(conn, &signer.agent_id, &mem.created_at, &signature)? {
        attest::AttestedWriteAdmission::Fresh => {}
        attest::AttestedWriteAdmission::Replay => {
            return Err(attest::ATTESTED_WRITE_REPLAY_REFUSAL.to_string());
        }
    }
    // This row is authored here and now, so a `write_signature` key that
    // arrived in caller metadata is not an origin signature to preserve: drop
    // it so the persisted signature is the one just verified.
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.remove(crate::models::field_names::WRITE_SIGNATURE);
    }
    attest::persist_write_signature(mem, &signature);
    Ok(Sealed)
}

/// Refusal for a signed `memory_store` whose merge detour cannot be
/// re-sealed: no session signer covers the agent (#10011).
pub const MERGE_RESEAL_REFUSAL: &str = "ATTESTATION_FAILED: a signed memory_store that merges into an existing row needs the session signer of its agent to re-sign the merged row (#10011); retry with on_conflict \"version\" or a new title";

/// Refusal for a signed `memory_store` whose merge target did not carry the
/// session's own intact seal before the merge, so the merged row mixes bytes
/// the session never sealed (#10012): it is never re-signed.
pub const MERGE_UNSEALED_PRIOR_REFUSAL: &str = "ATTESTATION_FAILED: a signed memory_store that merges into an existing row needs that row to carry the session's own intact seal (#10012); retry with on_conflict \"version\" or a new title";

/// Proof that the stored row carries a session seal that verifies as
/// `agent_attested` against the bound key (CBC-05).
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resealed;

/// Check that row `id` is sealed by the session after a merge rewrote its
/// content (#10011, #10012).
///
/// The merge runs on a connection armed with the write-seal funnel
/// ([`crate::storage::session_signer::install_write_seal_funnel`]), whose AFTER UPDATE trigger already
/// re-sealed the merged row when, and only when, its prior seal was the
/// session's own and intact. This never signs: it proves the stored row now
/// verifies under the session key. A merge into a row whose prior seal was
/// absent, foreign or broken is refused here (or by the trigger, under strict
/// mode), never re-signed.
///
/// The caller runs this inside the write transaction that wrote the content,
/// so an `Err` rolls the merge back: a merged row is never committed as
/// claimed when its write was signed.
///
/// # Errors
///
/// [`MERGE_RESEAL_REFUSAL`] when no session signer covers `agent_id`;
/// [`MERGE_UNSEALED_PRIOR_REFUSAL`] when the stored row does not verify under
/// the session key; a reason starting with [`SEAL_REFUSAL_PREFIX`] when the
/// row or the bound key cannot be read.
pub fn reseal_row_sync<C: SessionResealStore + ?Sized>(
    conn: &C,
    id: &str,
    agent_id: &str,
) -> std::result::Result<Resealed, String> {
    let Some(signer) = session_signer().filter(|signer| signer.covers(agent_id)) else {
        return Err(MERGE_RESEAL_REFUSAL.to_string());
    };
    let row = conn
        .get_any_memory(id)
        .map_err(|e| format!("{SEAL_REFUSAL_PREFIX}: written row read failed: {e}"))?
        .ok_or_else(|| format!("{SEAL_REFUSAL_PREFIX}: the written row is gone"))?;
    if !row_owner(&row).is_some_and(|agent| signer.covers(agent)) {
        return Err(MERGE_UNSEALED_PRIOR_REFUSAL.to_string());
    }
    match verify_row_seal(&row) {
        StoredSealCheck::Verified { .. } => Ok(Resealed),
        StoredSealCheck::Defect(SealDefect::Unanchored(why)) => Err(anchor_fault_refusal(&why)),
        StoredSealCheck::Unsealed | StoredSealCheck::Defect(_) => {
            Err(MERGE_UNSEALED_PRIOR_REFUSAL.to_string())
        }
    }
}

/// Sign row `id` as stored with the session key. Only the funnel calls it,
/// and only with a [`SessionAuthored`] proof that the bytes are this call's.
pub fn reseal_with<C: SessionResealStore + ?Sized>(
    conn: &C,
    id: &str,
    signer: &SessionSigner,
    _authored: SessionAuthored,
) -> std::result::Result<Resealed, String> {
    reseal_with_stamp(conn, id, signer, crate::identity::attest::stamp_attestation)
}

fn reseal_with_stamp<C: SessionResealStore + ?Sized>(
    conn: &C,
    id: &str,
    signer: &SessionSigner,
    stamp: StampStep,
) -> std::result::Result<Resealed, String> {
    use crate::identity::attest;
    use base64::Engine as _;

    // `get_any`: a quarantined or tombstoned row still has an owner and a
    // stored envelope to seal (#10012); `get` would hide it.
    let mut row = conn
        .get_any_memory(id)
        .map_err(|e| {
            tracing::error!(
                agent_id = %signer.agent_id,
                row_id = %id,
                error = %e,
                "mcp session signer (#10011): merged row read failed"
            );
            REFUSE_RESEAL_ROW_READ.to_string()
        })?
        .ok_or_else(|| "the merged row is gone".to_string())?;
    let owner = row
        .metadata
        .get(crate::models::mcp_names::AGENT_ID)
        .and_then(serde_json::Value::as_str);
    if owner != Some(signer.agent_id.as_str()) {
        return Err("the merged row is not owned by the session agent".to_string());
    }
    // The row keeps its original `created_at`; restamping it here would
    // rewrite the row's identity, so an unstable value refuses instead.
    if !attest::created_at_is_storage_stable(&row.created_at) {
        return Err("the merged row created_at is not storage-stable".to_string());
    }
    let stored = (row.title.clone(), row.content.clone(), row.tags.clone());
    attest::redact_before_sign(&mut row);
    if (&row.title, &row.content, &row.tags) != (&stored.0, &stored.1, &stored.2) {
        return Err("the merged row bytes differ from their redacted form".to_string());
    }
    let signature =
        attest::sign_memory_write(&signer.keypair, &row, &signer.agent_id).map_err(|e| {
            tracing::error!(
                agent_id = %signer.agent_id,
                row_id = %id,
                error = %e,
                "mcp session signer (#10011): re-seal signing failed"
            );
            REFUSE_SEAL_SIGNING.to_string()
        })?;
    let bound = conn.lookup_agent_pubkey(&signer.agent_id).map_err(|e| {
        tracing::error!(
            agent_id = %signer.agent_id,
            row_id = %id,
            error = %e,
            "mcp session signer (#10011): re-seal bound key lookup failed"
        );
        REFUSE_SEAL_BOUND_LOOKUP.to_string()
    })?;
    let level = stamp(
        &mut row,
        &signer.agent_id,
        bound.as_deref(),
        Some(&signature),
        true,
    )
    .map_err(|e| e.to_string())?;
    require_attested(level, SealSite::Reseal).map_err(str::to_string)?;
    match attest::admit_attested_write_sync(conn, &signer.agent_id, &row.created_at, &signature)? {
        attest::AttestedWriteAdmission::Fresh | attest::AttestedWriteAdmission::Replay => {}
    }
    let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature);
    if let Some(obj) = row.metadata.as_object_mut() {
        obj.insert(
            crate::models::field_names::WRITE_SIGNATURE.to_string(),
            serde_json::Value::String(signature_b64.clone()),
        );
    }
    crate::validate::validate_metadata(&row.metadata)
        .map_err(|e| format!("persisting the seal failed: {e}"))?;
    conn.set_memory_row_attestation(id, AttestLevel::AgentAttested.as_str(), &signature_b64)
        .map_err(|e| {
            tracing::error!(
                agent_id = %signer.agent_id,
                row_id = %id,
                error = %e,
                "mcp session signer (#10011): persisting the seal failed"
            );
            REFUSE_RESEAL_PERSIST.to_string()
        })?;
    Ok(Resealed)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[path = "session_signer_test_support.rs"]
pub mod test_support;

#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::identity::attest::{SyncAttestedWriteLedger, SyncPubkeyLookup};
    use crate::identity::keypair;
    use crate::models::{ConfidenceSource, LifecycleState, MemoryKind, Tier};
    use serde_json::json;
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt as _;

    fn scratch_dir() -> tempfile::TempDir {
        let base = std::env::var_os("TMPDIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        tempfile::tempdir_in(base).expect("disk-backed tempdir")
    }

    fn sample_mem(id: &str, owner: &str, created_at: &str) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: id.to_string(),
            tier: Tier::Long,
            namespace: "ns-ss".to_string(),
            title: "title".to_string(),
            content: "clean body".to_string(),
            tags: vec!["t1".to_string()],
            priority: 5,
            confidence: 0.9,
            source: "test".to_string(),
            access_count: 0,
            created_at: created_at.to_string(),
            updated_at: created_at.to_string(),
            last_accessed_at: None,
            expires_at: None,
            metadata: json!({"agent_id": owner}),
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
            entity_id: None,
            persona_version: None,
            citations: Vec::new(),
            source_uri: None,
            source_span: None,
            confidence_source: ConfidenceSource::CallerProvided,
            confidence_signals: None,
            confidence_decayed_at: None,
            version: 1,
            lifecycle_state: LifecycleState::Open,
            authority_origin: crate::models::AuthorityOrigin::default(),
            falsifiers: Vec::new(),
        }
    }

    struct MockResealStore {
        pubkey: std::result::Result<Option<String>, String>,
        admit: std::result::Result<bool, String>,
        row: RefCell<std::result::Result<Option<Memory>, String>>,
        persist_err: Option<String>,
        persisted: RefCell<Vec<(String, String, String)>>,
    }

    impl SyncPubkeyLookup for MockResealStore {
        fn lookup_agent_pubkey(&self, _agent_id: &str) -> anyhow::Result<Option<String>> {
            self.pubkey.clone().map_err(|e| anyhow::anyhow!(e))
        }
    }

    impl SyncAttestedWriteLedger for MockResealStore {
        fn admit_attested_write_row(
            &self,
            _fingerprint: &[u8; 32],
            _agent_id: &str,
            _created_at: &str,
        ) -> anyhow::Result<bool> {
            self.admit.clone().map_err(|e| anyhow::anyhow!(e))
        }
    }

    impl SessionResealStore for MockResealStore {
        fn get_any_memory(&self, _id: &str) -> Result<Option<Memory>> {
            self.row.borrow().clone().map_err(|e| anyhow::anyhow!(e))
        }

        fn set_memory_row_attestation(
            &self,
            id: &str,
            attest_level: &str,
            write_signature_b64: &str,
        ) -> Result<()> {
            if let Some(ref e) = self.persist_err {
                anyhow::bail!("{e}");
            }
            self.persisted.borrow_mut().push((
                id.to_string(),
                attest_level.to_string(),
                write_signature_b64.to_string(),
            ));
            Ok(())
        }
    }

    fn write_private_test_file(
        dir: &std::path::Path,
        name: &str,
        bytes: &[u8],
    ) -> std::path::PathBuf {
        use std::io::Write as _;
        let dest = dir.join(name);
        let mut tmp = tempfile::Builder::new()
            .tempfile_in(dir)
            .expect("create private test tempfile");
        tmp.write_all(bytes).expect("write test bytes");
        tmp.persist(&dest).expect("persist test file");
        dest
    }

    #[test]
    fn read_session_key_and_open_refusal_cover_every_custody_check() {
        let dir = scratch_dir();

        // Missing
        assert_eq!(
            read_session_key(&dir.path().join("missing.key")).unwrap_err(),
            REFUSE_MISSING
        );

        // Directory (NotRegular)
        let sub = dir.path().join("subdir");
        std::fs::create_dir(&sub).expect("mkdir");
        assert_eq!(read_session_key(&sub).unwrap_err(), REFUSE_NOT_REGULAR);

        // Valid 32-byte key file (0600)
        let raw_bytes = [7u8; SECRET_KEY_BYTES];
        let key_path = write_private_test_file(dir.path(), "valid.key", &raw_bytes);
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("0600");
        let sk = read_session_key(&key_path).expect("valid key ok");
        assert_eq!(sk.to_bytes(), raw_bytes);

        // Symlink
        let sym = dir.path().join("sym.key");
        std::os::unix::fs::symlink(&key_path, &sym).expect("symlink");
        assert_eq!(read_session_key(&sym).unwrap_err(), REFUSE_SYMLINK);

        // Broad mode (0644)
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("0644");
        assert_eq!(read_session_key(&key_path).unwrap_err(), REFUSE_MODE);
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("0600");

        // Short & overlong lengths
        let short = write_private_test_file(dir.path(), "short.key", &[1u8; 16]);
        std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).expect("0600");
        assert_eq!(read_session_key(&short).unwrap_err(), REFUSE_LENGTH);

        let long = write_private_test_file(dir.path(), "long.key", &[2u8; 33]);
        std::fs::set_permissions(&long, std::fs::Permissions::from_mode(0o600)).expect("0600");
        assert_eq!(read_session_key(&long).unwrap_err(), REFUSE_LENGTH);

        // open_refusal direct arms (avoiding extra libc:: site for #10176 census)
        #[cfg(target_os = "linux")]
        const ELOOP_OS_CODE: i32 = 40;
        #[cfg(target_os = "macos")]
        const ELOOP_OS_CODE: i32 = 62;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(
            open_refusal(&std::io::Error::from_raw_os_error(ELOOP_OS_CODE)),
            REFUSE_SYMLINK
        );
        assert_eq!(
            open_refusal(&std::io::Error::new(std::io::ErrorKind::NotFound, "nope")),
            REFUSE_MISSING
        );
        assert_eq!(
            open_refusal(&std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied"
            )),
            REFUSE_OPEN
        );
    }

    #[test]
    fn side_row_edge_invalidation_require_attested_and_binding_cover_all_arms() {
        let kp = keypair::generate("ai:ss-owner").expect("kp");
        let other = keypair::generate("ai:ss-other").expect("other");
        let signer = SessionSigner {
            agent_id: "ai:ss-owner".to_string(),
            keypair: kp.clone(),
        };
        assert_eq!(signer.agent_id(), "ai:ss-owner");
        assert!(signer.covers("ai:ss-owner"));
        assert!(!signer.covers("ai:ss-other"));
        let dbg = format!("{signer:?}");
        assert!(dbg.contains("ai:ss-owner"));

        // side_row_decision all 4 arms
        assert!(matches!(
            side_row_decision(None, "ai:ss-owner", true).unwrap(),
            SideRowSigner::NoSession
        ));
        assert!(matches!(
            side_row_decision(Some(&signer), "ai:ss-owner", true).unwrap(),
            SideRowSigner::Session(_)
        ));
        assert!(matches!(
            side_row_decision(Some(&signer), "ai:ss-other", false).unwrap(),
            SideRowSigner::NotCoveredPermissive
        ));
        assert_eq!(
            side_row_decision(Some(&signer), "ai:ss-other", true).unwrap_err(),
            SIDE_ROW_STRICT_REFUSAL
        );

        // edge_invalidation_decision & v2 all arms
        let link = crate::identity::sign::SignableLink {
            src_id: "s1",
            dst_id: "d1",
            relation: "related_to",
            observed_by: Some("ai:ss-owner"),
            created_at: Some("2026-06-01T00:00:00Z"),
            valid_from: Some("2026-06-01T00:00:00Z"),
            valid_until: None,
        };
        assert_eq!(
            edge_invalidation_decision(None, &link, None, true).unwrap(),
            EdgeReseal::NoSession
        );
        let link_v2 = crate::identity::sign::SignableLinkV2 {
            v1: crate::identity::sign::SignableLink {
                src_id: link.src_id,
                dst_id: link.dst_id,
                relation: link.relation,
                observed_by: link.observed_by,
                created_at: link.created_at,
                valid_from: link.valid_from,
                valid_until: link.valid_until,
            },
            source_cid: None,
            target_cid: None,
        };
        let sig = crate::identity::sign::sign_link_v2(&kp, &link_v2).expect("sign link");
        assert_eq!(
            edge_invalidation_decision(Some(&kp), &link, Some(&sig), true).unwrap(),
            EdgeReseal::Reseal
        );
        assert_eq!(
            edge_invalidation_decision(Some(&kp), &link, Some(&[0u8; 64]), true).unwrap_err(),
            EDGE_TAMPERED_REFUSAL
        );
        assert_eq!(
            edge_invalidation_decision(Some(&other), &link, Some(&sig), false).unwrap_err(),
            EDGE_FOREIGN_SEAL_REFUSAL
        );
        assert_eq!(
            edge_invalidation_decision(Some(&kp), &link, None, false).unwrap(),
            EdgeReseal::LeaveUnsigned
        );
        assert_eq!(
            edge_invalidation_decision(Some(&kp), &link, None, true).unwrap_err(),
            EDGE_UNSIGNED_STRICT_REFUSAL
        );
        assert_eq!(
            edge_invalidation_decision(Some(&other), &link, None, true).unwrap_err(),
            SIDE_ROW_STRICT_REFUSAL
        );
        let no_obs_link = crate::identity::sign::SignableLink {
            observed_by: None,
            ..link
        };
        assert_eq!(
            edge_invalidation_decision(Some(&kp), &no_obs_link, None, true).unwrap_err(),
            EDGE_NO_OBSERVER_STRICT_REFUSAL
        );

        // require_attested all arms
        assert!(require_attested(AttestLevel::AgentAttested, SealSite::Seal).is_ok());
        assert_eq!(
            require_attested(AttestLevel::Claimed, SealSite::Seal).unwrap_err(),
            SEAL_NOT_ATTESTED
        );
        assert_eq!(
            require_attested(AttestLevel::Claimed, SealSite::Reseal).unwrap_err(),
            RESEAL_NOT_ATTESTED
        );

        // verify_session_key_binding error arms
        let sk = kp.private.as_ref().expect("priv");
        assert!(
            verify_session_key_binding("ai:ss-owner", sk, None)
                .unwrap_err()
                .to_string()
                .contains("no bound public key")
        );
        assert!(
            verify_session_key_binding("ai:ss-owner", sk, Some("!!!not-b64!!!".to_string()))
                .unwrap_err()
                .to_string()
                .contains("could not be read")
        );
        assert!(
            verify_session_key_binding("ai:ss-owner", sk, Some(other.public_base64()))
                .unwrap_err()
                .to_string()
                .contains("does not match")
        );
    }

    #[test]
    fn seal_with_stamp_and_reseal_with_stamp_cover_happy_and_failure_arms() {
        let kp = keypair::generate("ai:ss-seal").expect("kp");
        let signer = SessionSigner {
            agent_id: "ai:ss-seal".to_string(),
            keypair: kp.clone(),
        };
        let stable_ts = crate::identity::attest::now_attestable_rfc3339();
        let pub_b64 = kp.public_base64();

        // 1. seal_with_stamp happy path (unstable created_at restamped + caller write_signature dropped)
        let store_ok = MockResealStore {
            pubkey: Ok(Some(pub_b64.clone())),
            admit: Ok(true),
            row: RefCell::new(Ok(None)),
            persist_err: None,
            persisted: RefCell::new(Vec::new()),
        };
        let mut mem = sample_mem("m-1", "ai:ss-seal", "not-a-stable-ts");
        mem.metadata.as_object_mut().unwrap().insert(
            crate::models::field_names::WRITE_SIGNATURE.to_string(),
            json!("stale"),
        );
        assert!(seal_with(&store_ok, &mut mem, &signer).is_ok());

        // 2. seal_with_stamp replay, lookup error, and non-attested stamp
        let store_replay = MockResealStore {
            pubkey: Ok(Some(pub_b64.clone())),
            admit: Ok(false),
            row: RefCell::new(Ok(None)),
            persist_err: None,
            persisted: RefCell::new(Vec::new()),
        };
        let mut mem2 = sample_mem("m-2", "ai:ss-seal", &stable_ts);
        assert_eq!(
            seal_with(&store_replay, &mut mem2, &signer)
                .err()
                .expect("replay err"),
            crate::identity::attest::ATTESTED_WRITE_REPLAY_REFUSAL
        );

        let store_err = MockResealStore {
            pubkey: Err("db down".to_string()),
            admit: Ok(true),
            row: RefCell::new(Ok(None)),
            persist_err: None,
            persisted: RefCell::new(Vec::new()),
        };
        let mut mem3 = sample_mem("m-3", "ai:ss-seal", &stable_ts);
        assert_eq!(
            seal_with(&store_err, &mut mem3, &signer)
                .err()
                .expect("lookup err"),
            REFUSE_SEAL_BOUND_LOOKUP
        );

        fn stamp_claimed(
            _m: &mut Memory,
            _a: &str,
            _b: Option<&str>,
            _s: Option<&[u8]>,
            _r: bool,
        ) -> anyhow::Result<AttestLevel> {
            Ok(AttestLevel::Claimed)
        }
        let mut mem4 = sample_mem("m-4", "ai:ss-seal", &stable_ts);
        assert_eq!(
            seal_with_stamp(&store_ok, &mut mem4, &signer, stamp_claimed)
                .err()
                .expect("claimed err"),
            SEAL_NOT_ATTESTED
        );

        // 3. reseal_with_stamp happy path + every failure arm
        let row_ok = sample_mem("m-r1", "ai:ss-seal", &stable_ts);
        let reseal_store = MockResealStore {
            pubkey: Ok(Some(pub_b64.clone())),
            admit: Ok(true),
            row: RefCell::new(Ok(Some(row_ok))),
            persist_err: None,
            persisted: RefCell::new(Vec::new()),
        };
        assert_eq!(
            reseal_with(&reseal_store, "m-r1", &signer, SessionAuthored(())).unwrap(),
            Resealed
        );
        assert_eq!(reseal_store.persisted.borrow().len(), 1);

        // Row read error & missing row
        *reseal_store.row.borrow_mut() = Err("io".to_string());
        assert_eq!(
            reseal_with(&reseal_store, "m-r1", &signer, SessionAuthored(())).unwrap_err(),
            REFUSE_RESEAL_ROW_READ
        );
        *reseal_store.row.borrow_mut() = Ok(None);
        assert!(
            reseal_with(&reseal_store, "m-r1", &signer, SessionAuthored(()))
                .unwrap_err()
                .contains("gone")
        );

        // Wrong owner & unstable created_at
        *reseal_store.row.borrow_mut() =
            Ok(Some(sample_mem("m-r2", "ai:someone-else", &stable_ts)));
        assert!(
            reseal_with(&reseal_store, "m-r2", &signer, SessionAuthored(()))
                .unwrap_err()
                .contains("not owned")
        );
        *reseal_store.row.borrow_mut() = Ok(Some(sample_mem("m-r3", "ai:ss-seal", "bad-ts")));
        assert!(
            reseal_with(&reseal_store, "m-r3", &signer, SessionAuthored(()))
                .unwrap_err()
                .contains("storage-stable")
        );

        // Non-attested stamp & persist failure
        *reseal_store.row.borrow_mut() = Ok(Some(sample_mem("m-r4", "ai:ss-seal", &stable_ts)));
        assert_eq!(
            reseal_with_stamp(&reseal_store, "m-r4", &signer, stamp_claimed).unwrap_err(),
            RESEAL_NOT_ATTESTED
        );
        let reseal_persist_fail = MockResealStore {
            pubkey: Ok(Some(pub_b64)),
            admit: Ok(false),
            row: RefCell::new(Ok(Some(sample_mem("m-r5", "ai:ss-seal", &stable_ts)))),
            persist_err: Some("disk full".to_string()),
            persisted: RefCell::new(Vec::new()),
        };
        assert_eq!(
            reseal_with(&reseal_persist_fail, "m-r5", &signer, SessionAuthored(())).unwrap_err(),
            REFUSE_RESEAL_PERSIST
        );
    }
}

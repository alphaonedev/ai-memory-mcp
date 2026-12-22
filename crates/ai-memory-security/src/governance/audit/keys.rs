// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Daemon, witness, and signing-key provisioning, loading, and custody inspection.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI64;

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::Serialize;

use super::constants::{
    AUDIT_SIGNING_KEY_FILE_ENV, REQUIRE_CAUSE_BINDING_ENV, REQUIRE_WITNESS_ENV, WITNESS_KEY_LABEL,
    WITNESS_PUBKEY_ENV,
};

// ---------------------------------------------------------------------------
// v0.7.0 #1035 (Agent-6 #3) — process-wide signing key for the
// `signed_events` SQL audit chain
// ---------------------------------------------------------------------------
//
// The forensic JSONL chain (`ForensicSink`) already signs every row
// with the daemon's Ed25519 key when one is enrolled (see
// `try_record_decision` above). The SQL-side `signed_events` audit
// chain — populated by `agent_action::emit_check_event` and
// `deferred_audit::SqliteSignedEventsSink::append` — historically
// committed `signature: None, attest_level: "unsigned"` on every row,
// even when the daemon HAD a key on disk. The cross-row `prev_hash`
// chain remained tamper-evident, but the per-row Ed25519 sig that
// `src/signed_events.rs:53` documents as defense-in-depth was missing.
//
// Closing #1035: stash the daemon's signing key in a lock-free
// `OnceLock` at `init` time and expose a signer so
// the four production audit-row writers can sign without taking the
// `ForensicSink` mutex on the hot path. The key MUST be the same
// `SigningKey` the forensic JSONL sink uses (resolved via
// `load_daemon_signing_key` at `init_forensic_audit`) so a downstream
// auditor verifying both chains against the same `verifying_key`
// gets consistent results.
//
// When `init` is called with `signing_key: None`, the OnceLock stays
// empty and the signer returns `None`; the call sites
// fall back to `signature: None, attest_level: "unsigned"` so the
// chain stays consistent with the legacy posture (cross-row hash
// chain still pins tamper evidence).

// #10074: the key and the only signer live in
// `crate::governance::daemon_signer`; every signature there is made under a
// `DaemonDomain` tag. There is no bytes-only signer.

/// `true` when the daemon has installed a process-wide audit-row
/// signing key via `init` or `init_audit_signers`.
#[must_use]
pub fn audit_key_is_installed() -> bool {
    crate::governance::daemon_signer::is_installed()
}

/// v1.0.0 #3354 — the issue tag every "ledger is unsigned" line carries, so
/// an operator can grep one token for "why are my events unsigned".
pub const UNSIGNED_LEDGER_ISSUE: &str = "#3354";

/// #3354 — the ONE spelling of the command that provisions a signing key for
/// `agent_id`. It is the real verb (`identity generate`); there is no
/// top-level `keygen`, and a remedy that names a verb that does not exist is
/// a support ticket.
#[must_use]
pub fn signing_key_provisioning_command(agent_id: &str) -> String {
    format!("ai-memory identity generate --agent-id {agent_id}")
}

/// #3354 — the ONE spelling of the operator-visible warning a process emits
/// when it will write UNSIGNED `signed_events` rows: no `<agent_id>.priv`
/// under the key directory matches the resolved agent id, so
/// [`crate::governance::daemon_signer::sign`] has nothing to sign with and every row lands
/// `attest_level=unsigned`. Shared by the boot line, the MCP
/// `memory_session_start` response and the tests so the spelling cannot
/// drift.
#[must_use]
pub fn unsigned_ledger_warning(agent_id: &str, key_dir: &Path) -> String {
    format!(
        "WARN {UNSIGNED_LEDGER_ISSUE}: signed-events ledger is UNSIGNED — no signing key for \
         {agent_id} in {}; every signed_events row this process writes carries \
         attest_level=unsigned. Fix: run `{}` (then restart)",
        key_dir.display(),
        signing_key_provisioning_command(agent_id)
    )
}

/// #3354 — the WRITE-PATH fix: make sure the resolved agent id has a
/// signing key BEFORE the process writes its first ledger row. Loads the
/// key when it exists; when it does not, GENERATES it (the same helper the
/// `daemon` label has always used at boot — automatic generation is not
/// automatic trust, #3709: the new key signs this node's own ledger and
/// binds nothing anywhere else) and loads it. Returns the key (`None` only
/// when generation was disabled or the key could not be loaded afterwards)
/// and the generation outcome (`None` when the key already existed).
///
/// Before #3354 a fresh store whose resolved id had no key wrote every
/// `signed_events` row `unsigned` behind a debug-level log: a ledger that
/// claimed a guarantee it did not provide.
///
/// # Errors
/// The key directory cannot be resolved, or generation / persistence fails,
/// or (#10291, `asi-hard` only) the key is not confirmed durable: the typed
/// not-durable report that [`boot_key_refusal`] turns into its refusal.
pub fn ensure_daemon_signing_key(
    agent_id: &str,
) -> Result<(
    Option<SigningKey>,
    Option<crate::identity::keypair::EnsureOutcome>,
)> {
    if let Some(key) = load_daemon_signing_key(agent_id)? {
        return Ok((Some(key), None));
    }
    let dir = crate::identity::keypair::default_key_dir()?;
    ensure_daemon_signing_key_in(agent_id, &dir, crate::security_profile::is_asi_hard())
}

/// #10291 — [`ensure_daemon_signing_key`] under `dir`, pure in `asi_hard`.
/// A key written but not confirmed durable is the complete after-state:
/// outside `asi-hard` it is loaded and signs, with a WARN naming the files;
/// under `asi-hard` the typed report is the error (fail-closed, unchanged).
///
/// # Errors
/// Generation or persistence fails, or the `asi-hard` not-durable report.
pub(crate) fn ensure_daemon_signing_key_in(
    agent_id: &str,
    dir: &Path,
    asi_hard: bool,
) -> Result<(
    Option<SigningKey>,
    Option<crate::identity::keypair::EnsureOutcome>,
)> {
    let (outcome, report) =
        crate::identity::keypair::ensure_keypair_reported(agent_id, dir, false)?;
    if !report.is_empty() {
        if asi_hard {
            return Err(anyhow::Error::new(report));
        }
        tracing::warn!(
            agent_id,
            "{}",
            crate::identity::keypair::not_durable_key_warning(&report)
        );
    }
    let key = load_daemon_signing_key_at(agent_id, dir)?;
    Ok((key, Some(outcome)))
}

/// #10291 — the boot refusal for a ledger writer whose key ensure failed,
/// computed from the error's state: a key written but not confirmed durable
/// gets [`crate::identity::keypair::not_durable_key_refusal`] (never the
/// "make the key directory writable" remedy, which would be false); every
/// other cause keeps [`unsigned_ledger_refusal`].
#[must_use]
pub fn boot_key_refusal(agent_id: &str, e: &anyhow::Error) -> String {
    match crate::identity::keypair::not_durable_key_refusal_from_error(e) {
        Some(refusal) => format!(
            "{UNSIGNED_LEDGER_ISSUE}: refusing to start a ledger-writing command as \
             `{agent_id}`: {refusal}"
        ),
        None => unsigned_ledger_refusal(agent_id, &format!("{e:#}")),
    }
}

/// The signing key and the ensure outcome the boot carries on.
pub type BootSigningKey = (
    Option<SigningKey>,
    Option<crate::identity::keypair::EnsureOutcome>,
);

/// #10318 — the boot mapping of the key ensure for `agent_id` (the
/// `BootKeySetup::Ensure` arm of `main`): a ledger writer whose ensure
/// failed refuses with [`boot_key_refusal`] (computed from the error's
/// state); any other process carries on with no key, so the read-only
/// verbs stay reachable.
///
/// # Errors
/// The boot refusal, for a ledger writer whose ensure failed.
pub fn boot_signing_key(
    agent_id: &str,
    ensured: Result<BootSigningKey>,
    ledger_writer: bool,
) -> Result<BootSigningKey> {
    match ensured {
        Ok(pair) => Ok(pair),
        Err(e) if ledger_writer => Err(anyhow::anyhow!(boot_key_refusal(agent_id, &e))),
        Err(_) => Ok((None, None)),
    }
}

/// #3354 — the refusal for a ledger-writing process whose resolved agent
/// id has no signing key and could not be given one: the process must not
/// append an unsigned row, so it does not start. Names the id, the cause
/// and the remedy.
///
/// #3743 — the remedy is what is ACTIONABLE. This refusal fires only when
/// the boot ensure could not write the key directory (the resolved id's key
/// is generated automatically otherwise), so "run `identity generate`"
/// would fail the same way; the fix is to make the key directory writable
/// (or point `AI_MEMORY_KEY_DIR` at one that is) and retry — the next start
/// generates the key — with `identity generate` named only as the explicit
/// alternative once the directory is writable. A refusal whose remedy is a
/// fiction is worse than one with no remedy (the #3709 item-five class).
#[must_use]
pub fn unsigned_ledger_refusal(agent_id: &str, cause: &str) -> String {
    format!(
        "{UNSIGNED_LEDGER_ISSUE}: refusing to start a ledger-writing command as `{agent_id}`: \
         no signing key for that id is loadable and one could not be generated ({cause}). \
         An unsigned signed_events row is a guarantee the ledger did not provide, so none is \
         written. Fix: make the key directory writable by this user (or set \
         AI_MEMORY_KEY_DIR to a directory that is), then retry — the key is generated on the \
         next start; or, once the directory is writable, provision it explicitly with `{}`. \
         Read-only verbs (`doctor`, `stats`, `recall`, the `verify-*` family) stay reachable.",
        signing_key_provisioning_command(agent_id)
    )
}

/// #3354 — the one-line notice when a key was generated for the resolved
/// id at boot (loud on the daemons, tracing-only on one-shot verbs).
#[must_use]
pub fn signing_key_generated_notice(agent_id: &str, pub_path: &Path) -> String {
    format!(
        "{UNSIGNED_LEDGER_ISSUE}: generated an audit signing key for `{agent_id}` at {} — the \
         ledger this process writes is signed from its first row. Automatic generation is not \
         automatic trust: enrol the public key wherever this identity must verify.",
        pub_path.display()
    )
}

/// #3354 — content-free signing status of THIS process's ledger writer:
/// whether a daemon audit key is installed, the agent id the process signs
/// as, and the warning text when it does not. Carries no key material and
/// no path other than the key directory named in the warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerSigningStatus {
    /// `true` when [`audit_key_is_installed`]: new `signed_events` rows are
    /// `daemon_signed`. `false`: they are `unsigned`.
    pub daemon_signed_events: bool,
    /// The agent id this process resolved for signing (the same resolution
    /// the boot path uses to look up `<agent_id>.priv`).
    pub agent_id: String,
    /// The operator-facing warning when unsigned; `None` when signed.
    pub warning: Option<String>,
}

/// #3354 — read-only: resolve the ledger signing status of this process.
#[must_use]
pub fn ledger_signing_status() -> LedgerSigningStatus {
    let agent_id =
        crate::identity::resolve_agent_id(None, None).unwrap_or_else(|_| "ai-memory".to_string());
    let daemon_signed_events = audit_key_is_installed();
    let warning = if daemon_signed_events {
        None
    } else {
        let key_dir = crate::identity::keypair::resolved_default_key_dir_path()
            .unwrap_or_else(|_| PathBuf::from("<unresolved key directory>"));
        Some(unsigned_ledger_warning(&agent_id, &key_dir))
    };
    LedgerSigningStatus {
        daemon_signed_events,
        agent_id,
        warning,
    }
}

/// H-track (peer.rs:154 unsigned-on-fail) — distinguish "no signing key
/// enrolled for this agent" (the expected default: the key file simply
/// does not exist) from a genuine load failure (corrupt, wrong-length,
/// or insecure-mode key file).
///
/// The former is silent; the latter must be surfaced, because a daemon
/// that silently falls back to UNSIGNED federation/audit posts partitions
/// itself from any peer that requires signatures with no operator-visible
/// signal. Walks the full error chain so a `with_context`-wrapped
/// `io::Error` is still recognised.
pub(super) fn signing_key_load_is_absent(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Load the shared store-scoped daemon audit signing key named by
/// [`AUDIT_SIGNING_KEY_FILE_ENV`] (#10802).
///
/// - When unset: returns `Ok(None)` so single-bot callers keep their unchanged
///   per-agent `<agent_id>.priv` resolution.
/// - When set: **fail-closed** with zero fallback to `<agent_id>.priv` and
///   zero key bytes in logs or errors. Reuses the descriptor-bound `#9926`
///   `O_NOFOLLOW`/`fstat`/owner/`0600`/32-byte reader in
///   [`crate::identity::session_signer::read_raw_ed25519_key_file`].
///
/// # Errors
///
/// The variable is empty, non-UTF-8, or points at a missing, symlinked,
/// non-regular, wrong-owner, group/world-accessible, or wrong-length file.
pub fn load_shared_audit_signing_key() -> Result<Option<SigningKey>> {
    let raw = std::env::var_os(AUDIT_SIGNING_KEY_FILE_ENV);
    load_shared_audit_signing_key_from(raw.as_deref())
}

/// Pure core of [`load_shared_audit_signing_key`] so unit tests exercise every
/// custody arm without mutating process env.
pub(crate) fn load_shared_audit_signing_key_from(
    raw: Option<&std::ffi::OsStr>,
) -> Result<Option<SigningKey>> {
    use crate::identity::session_signer::{KeyFileError, read_raw_ed25519_key_file};

    let Some(raw) = raw else {
        return Ok(None);
    };
    let path_str = raw.to_str().ok_or_else(|| {
        anyhow!(
            "audit signing key (#10802): {AUDIT_SIGNING_KEY_FILE_ENV} is not valid Unicode; refusing to start"
        )
    })?;
    if path_str.is_empty() {
        anyhow::bail!(
            "audit signing key (#10802): {AUDIT_SIGNING_KEY_FILE_ENV} is set but empty; refusing to start"
        );
    }
    let key = read_raw_ed25519_key_file(Path::new(path_str)).map_err(|err| {
        let detail = match err {
            #[cfg(not(unix))]
            KeyFileError::UnsupportedPlatform => "signing key file custody checks require Unix",
            #[cfg(unix)]
            KeyFileError::Missing => "signing key file does not exist",
            #[cfg(unix)]
            KeyFileError::Symlink => "signing key file is a symbolic link",
            #[cfg(unix)]
            KeyFileError::Open => "signing key file could not be opened",
            #[cfg(unix)]
            KeyFileError::Read => "signing key file could not be read",
            #[cfg(unix)]
            KeyFileError::NotRegular => "signing key file is not a regular file",
            #[cfg(unix)]
            KeyFileError::Owner => "signing key file is not owned by the effective user",
            #[cfg(unix)]
            KeyFileError::Mode => {
                "signing key file is readable or writable by group or other (chmod 0600)"
            }
            #[cfg(unix)]
            KeyFileError::Length => "signing key file must hold exactly 32 raw secret-key bytes",
        };
        anyhow!("audit signing key (#10802): {detail}; refusing to start")
    })?;
    Ok(Some(key))
}

/// Load the daemon's signing key by agent_id. Returns `Ok(None)`
/// when no key is enrolled.
///
/// A genuine load failure (a key file that exists but is corrupt,
/// wrong-length, or has insecure mode bits) is logged at `warn` before
/// returning `Ok(None)` so the resulting unsigned-operation fallback is
/// observable rather than silent (H-track peer.rs:154).
///
/// # Errors
/// - The key dir cannot be resolved.
pub fn load_daemon_signing_key(agent_id: &str) -> Result<Option<SigningKey>> {
    let dir = crate::identity::keypair::default_key_dir()?;
    load_daemon_signing_key_at(agent_id, &dir)
}

/// [`load_daemon_signing_key`] under `dir` (#10291).
fn load_daemon_signing_key_at(agent_id: &str, dir: &Path) -> Result<Option<SigningKey>> {
    if !dir.exists() {
        return Ok(None);
    }
    let kp = match crate::identity::keypair::load(agent_id, dir) {
        Ok(k) => k,
        Err(e) => {
            if signing_key_load_is_absent(&e) {
                // #3354 — LOUD, never debug: a process that will write
                // unsigned ledger rows says so once, with the fix.
                tracing::warn!(agent_id, "{}", unsigned_ledger_warning(agent_id, dir));
            } else {
                tracing::warn!(
                    agent_id,
                    error = %e,
                    "daemon signing key is present but could not be loaded; \
                     federation/audit signing falls back to UNSIGNED — peers \
                     requiring signatures will reject posts. Fix the key file."
                );
            }
            return Ok(None);
        }
    };
    Ok(kp.private)
}

/// Load the daemon's verifying key by agent_id. Returns `Ok(None)`
/// when no key is enrolled.
///
/// # Errors
/// - The key dir cannot be resolved.
pub fn load_daemon_verifying_key(agent_id: &str) -> Result<Option<VerifyingKey>> {
    let dir = crate::identity::keypair::default_key_dir()?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load(agent_id, &dir) {
        Ok(kp) => Ok(Some(kp.public)),
        Err(_) => Ok(None),
    }
}

/// v0.7.0 #1071 (SR-2 #1, HIGH) — resolve the daemon-side verifying
/// key matching the process-installed audit signer. Mirrors
/// [`crate::governance::daemon_signer::sign`]: returns `Some` when a daemon audit
/// signing key is installed (via [`init`]) and its public half is
/// available; `None` otherwise.
///
/// Used by [`crate::signed_events::verify_chain`] to walk the
/// SQL-side `signed_events` chain and verify each row's Ed25519
/// `signature` against the daemon's `VerifyingKey` over the row's
/// `payload_hash`. Pre-#1071 the verifier docstring claimed signature
/// verification but never performed it — a tampered `signature` blob
/// passed the chain check silently.
#[must_use]
pub fn resolve_daemon_verifying_key() -> Option<VerifyingKey> {
    crate::governance::daemon_signer::verifying_key()
}

/// Process-static "last witnessed `signed_events` head". `0` = none emitted
/// yet this process. Drives the [`WATERMARK_INTERVAL`] emission throttle,
/// independent of [`LAST_WATERMARKED_SEQ`].
pub(super) static LAST_WITNESSED_SEQ: AtomicI64 = AtomicI64::new(0);

use super::forensic_io::env_flag_enabled;

/// K2 — `true` when `AI_MEMORY_REQUIRE_WITNESS` is set truthy (fail-closed on
/// a missing / unpinnable witness anchor). Default `false` (withhold posture).
#[must_use]
pub fn require_witness_enabled() -> bool {
    env_flag_enabled(REQUIRE_WITNESS_ENV)
}

/// K2 — `true` when `AI_MEMORY_REQUIRE_CAUSE_BINDING` is set truthy
/// (fail-closed on any unbound-cause row). Default `false` (withhold posture).
#[must_use]
pub fn require_cause_binding_enabled() -> bool {
    env_flag_enabled(REQUIRE_CAUSE_BINDING_ENV)
}

/// Resolve the audit-witness PRIVATE-key custody directory: the
/// [`WITNESS_KEY_DIR_ENV`] override when set + non-empty, else
/// `<config>/ai-memory/witness-keys/` (DISTINCT from the daemon key dir).
///
/// # Errors
/// The OS did not advertise a config directory (exotic platforms with no
/// HOME) and no override was set.
/// Process-wide in-memory sandbox override for [`witness_key_dir`] (#10007).
/// Armed by test harnesses via [`install_test_witness_key_dir`] so multi-threaded
/// tests never mutate process env (`UNSAFE-01` / `CONCURRENCY-04`).
static TEST_WITNESS_KEY_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Arm an in-process sandbox directory for [`witness_key_dir`] (#10007).
/// First call wins; subsequent calls return the already-installed path.
#[must_use]
pub fn install_test_witness_key_dir(dir: PathBuf) -> &'static Path {
    TEST_WITNESS_KEY_DIR.get_or_init(|| dir).as_path()
}

pub fn witness_key_dir() -> Result<PathBuf> {
    if let Some(dir) = TEST_WITNESS_KEY_DIR.get() {
        return Ok(dir.clone());
    }
    if let Ok(v) = super::forensic_io::read_witness_key_dir_env() {
        if !v.is_empty() {
            let p = PathBuf::from(v);
            #[cfg(any(test, feature = "test-support"))]
            crate::identity::test_key_dir::assert_witness_dir_not_host_default(&p, "witness-keys");
            return Ok(p);
        }
    }
    // #10421 — tests (`cfg(test)`, integration test binaries, and guarded test
    // children carrying `TEST_KEY_GUARD_ENV` or `TEST_WITNESS_GUARD_ENV`) must
    // never fall back to the live host's witness directory (`head-anchor.log` /
    // `restore-sanctions.log`). Unmarked operator CLI binaries return `None`
    // here and keep unchanged production resolution below (#3516).
    #[cfg(any(test, feature = "test-support"))]
    if let Some(sandbox) = crate::identity::test_key_dir::witness_sandbox_for_test_process() {
        return Ok(sandbox);
    }
    let base = dirs::config_dir().ok_or_else(|| {
        anyhow!("OS did not advertise a config directory for witness-key storage")
    })?;
    Ok(base.join("ai-memory").join("witness-keys"))
}

/// Load the audit-witness SIGNING keypair from the custody dir. Returns
/// `Ok(None)` when no witness key is enrolled (the default, opt-in posture —
/// witness emission is a no-op) or when only a public-only key is present
/// (cannot sign). Mirrors [`load_daemon_signing_key`]'s absent-vs-corrupt
/// disposition.
///
/// # Errors
/// The witness key dir cannot be resolved.
pub fn load_witness_signing_key() -> Result<Option<crate::identity::keypair::AgentKeypair>> {
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load(WITNESS_KEY_LABEL, &dir) {
        Ok(kp) if kp.can_sign() => Ok(Some(kp)),
        Ok(_) => {
            tracing::debug!("audit-witness key present but public-only; witness emission disabled");
            Ok(None)
        }
        Err(e) => {
            if signing_key_load_is_absent(&e) {
                tracing::debug!("no audit-witness key enrolled; witness emission disabled");
            } else {
                tracing::warn!(
                    error = %e,
                    "audit-witness key present but could not be loaded; witness emission disabled"
                );
            }
            Ok(None)
        }
    }
}

/// v1.0.0 #2004 (PR #2214 audit F4) — ceremony-grade disposition of the
/// audit-witness custody. [`load_witness_signing_key`] deliberately collapses
/// every non-signing state to `Ok(None)` (right for the THROTTLED background
/// witness cadence, where a WARN log is the only appropriate signal). An
/// EXPLICIT operator ceremony (`ai-memory audit re-anchor`) must instead
/// distinguish the three states, because "skipped: nothing enrolled" and
/// "your enrolled key is broken" demand different operator actions.
#[derive(Debug)]
pub enum WitnessCustody {
    /// No custody at all — the dir is missing or holds no key material.
    /// An opt-in feature that is simply not enrolled (skip, not an error).
    Absent,
    /// Key material EXISTS on disk but cannot produce a signature: corrupt /
    /// wrong-length / lax-mode files, or a public-only custody (no `.priv`).
    /// For an explicit ceremony this is a FAILURE to surface, never a skip —
    /// the contained string is the load error detail (never key bytes).
    Unloadable(String),
    /// A signing-capable witness keypair loaded cleanly.
    Signer(Box<crate::identity::keypair::AgentKeypair>),
}

/// Inspect the audit-witness custody for an EXPLICIT ceremony (spec §5.3).
/// See [`WitnessCustody`] for the three-state contract. The background
/// witness cadence keeps using [`load_witness_signing_key`] unchanged.
///
/// # Errors
/// The witness key dir cannot be resolved (no OS config dir and no override).
pub fn inspect_witness_custody() -> Result<WitnessCustody> {
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(WitnessCustody::Absent);
    }
    match crate::identity::keypair::load(WITNESS_KEY_LABEL, &dir) {
        Ok(kp) if kp.can_sign() => Ok(WitnessCustody::Signer(Box::new(kp))),
        Ok(_) => Ok(WitnessCustody::Unloadable(
            "public-only custody (no private key) — cannot produce the re-anchor \
             countersignature"
                .to_string(),
        )),
        Err(e) => {
            if crate::identity::keypair::key_material_present(WITNESS_KEY_LABEL, &dir) {
                // Material on disk that will not load: corrupt or half-enrolled.
                Ok(WitnessCustody::Unloadable(format!("{e:#}")))
            } else {
                Ok(WitnessCustody::Absent)
            }
        }
    }
}

/// Load the OUT-OF-BAND enrolled audit-witness VERIFYING key (the K1 pin
/// authority). Precedence: [`WITNESS_PUBKEY_ENV`] URL-safe-no-pad base64
/// (highest — injected from a secret store, never on the DB-writable disk),
/// then the `<label>.pub` file in the custody dir. Returns `Ok(None)` when
/// neither is available.
///
/// # Errors
/// The witness key dir cannot be resolved, or `AI_MEMORY_WITNESS_PUBKEY` is
/// set but does not decode to a valid 32-byte Ed25519 verifying key.
pub fn load_enrolled_witness_pubkey() -> Result<Option<VerifyingKey>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if let Ok(v) = std::env::var(WITNESS_PUBKEY_ENV) {
        let v = v.trim();
        if !v.is_empty() {
            let bytes = URL_SAFE_NO_PAD
                .decode(v.as_bytes())
                .context("decode AI_MEMORY_WITNESS_PUBKEY (expect url-safe-no-pad base64)")?;
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                anyhow!(
                    "AI_MEMORY_WITNESS_PUBKEY decoded to {} bytes, expected 32",
                    bytes.len()
                )
            })?;
            let vk = VerifyingKey::from_bytes(&arr)
                .context("AI_MEMORY_WITNESS_PUBKEY is not a valid Ed25519 verifying key")?;
            return Ok(Some(vk));
        }
    }
    let dir = witness_key_dir()?;
    if !dir.exists() {
        return Ok(None);
    }
    match crate::identity::keypair::load_public(WITNESS_KEY_LABEL, &dir) {
        Ok(public) => Ok(Some(public)),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod shared_audit_key_10802_tests {
    use super::*;

    #[cfg(unix)]
    fn write_key_file(path: &Path, bytes: &[u8], mode: u32) {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt as _;
        let mut file =
            crate::models::fs_durability::open_new_private_io(path).expect("create key file");
        file.write_all(bytes).expect("write key file");
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .expect("set key file mode");
    }

    #[test]
    fn unset_returns_none_and_empty_fails_closed() {
        assert!(
            load_shared_audit_signing_key_from(None)
                .expect("unset ok")
                .is_none()
        );
        let err = load_shared_audit_signing_key_from(Some(std::ffi::OsStr::new("")))
            .unwrap_err()
            .to_string();
        assert!(err.contains("set but empty"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn rejects_invalid_utf8_missing_symlink_dir_lax_mode_and_wrong_length() {
        use std::os::unix::ffi::OsStrExt as _;

        let non_utf8 = std::ffi::OsStr::from_bytes(&[0xff, 0xfe]);
        assert!(
            load_shared_audit_signing_key_from(Some(non_utf8))
                .unwrap_err()
                .to_string()
                .contains("not valid Unicode")
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("absent.key");
        assert!(
            load_shared_audit_signing_key_from(Some(missing.as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("does not exist")
        );

        let seed = [0x42u8; 32];
        let valid = dir.path().join("shared.key");
        write_key_file(&valid, &seed, 0o600);
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&valid, &link).expect("symlink");
        assert!(
            load_shared_audit_signing_key_from(Some(link.as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("symbolic link")
        );

        assert!(
            load_shared_audit_signing_key_from(Some(dir.path().as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("not a regular file")
        );

        let lax = dir.path().join("lax.key");
        write_key_file(&lax, &seed, 0o644);
        let lax_err = load_shared_audit_signing_key_from(Some(lax.as_os_str()))
            .unwrap_err()
            .to_string();
        assert!(lax_err.contains("chmod 0600"), "{lax_err}");
        assert!(
            !lax_err.contains("4242"),
            "error must never echo key bytes: {lax_err}"
        );

        let short = dir.path().join("short.key");
        write_key_file(&short, &[0x11u8; 31], 0o600);
        assert!(
            load_shared_audit_signing_key_from(Some(short.as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("32 raw secret-key bytes")
        );
        let long = dir.path().join("long.key");
        write_key_file(&long, &[0x11u8; 33], 0o600);
        assert!(
            load_shared_audit_signing_key_from(Some(long.as_os_str()))
                .unwrap_err()
                .to_string()
                .contains("32 raw secret-key bytes")
        );
    }

    #[test]
    #[cfg(unix)]
    fn loads_valid_0600_ed25519_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let seed = [0x7au8; 32];
        let key_path = dir.path().join("shared.key");
        write_key_file(&key_path, &seed, 0o600);
        let loaded = load_shared_audit_signing_key_from(Some(key_path.as_os_str()))
            .expect("valid key ok")
            .expect("some key");
        assert_eq!(
            loaded.verifying_key(),
            SigningKey::from_bytes(&seed).verifying_key()
        );
    }
}

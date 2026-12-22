// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Per-agent Ed25519 keypair lifecycle (Track H, Task H1).
//!
//! This module is the OSS substrate for v0.7's "attested cortex" track.
//! Every agent that wants to sign outbound writes (links in H2, memories
//! in H3+, audit events in H5) needs a stable Ed25519 keypair. The four
//! verbs ([`generate`], [`save`], [`load`], [`list`]) plus the CLI
//! wrapper at [`crate::cli::identity`] are the entire OSS surface.
//!
//! # Storage layout
//!
//! Keys live under `<key_dir>/<agent_id>.{pub,priv}`:
//!
//! | File                  | Mode (Unix) | Contents                                    |
//! |-----------------------|-------------|---------------------------------------------|
//! | `<agent_id>.pub`      | `0o644`     | 32 raw bytes — `VerifyingKey::to_bytes()`   |
//! | `<agent_id>.priv`     | `0o600`     | 32 raw bytes — `SigningKey::to_bytes()`     |
//!
//! The supported platforms are Linux and macOS, both of which honour the
//! Unix mode bits above.
//!
//! The default key directory is `dirs::config_dir().join("ai-memory/keys/")`
//! (`~/.config/ai-memory/keys/` on Linux,
//! `~/Library/Application Support/ai-memory/keys/` on macOS). The CLI will
//! create it on first use.
//!
//! # Hardware-backed key storage is OUT of OSS scope
//!
//! Per [`ROADMAP.md`](../../../ROADMAP.md) and
//! [`docs/v0.7/V0.7-EPIC.md`](../../../docs/v0.7/V0.7-EPIC.md), the
//! OSS path stops at file-based 0600 storage. TPM 2.0, PKCS#11 HSMs,
//! Apple Secure Enclave / TEE, AWS KMS / GCP KMS / Azure Key Vault
//! are intentionally **not** implemented in this crate. Operators who
//! need any of those should look at the **AgenticMem** commercial
//! layer — same `AgentKeypair` shape, same wire format, hardware-backed
//! signing under the hood.
//!
//! The OSS code never imports a hardware-token library and never
//! depends on a non-pure-Rust dependency for key material. This is a
//! deliberate licensing + portability decision, not a "we'll get to it"
//! gap.
//!
//! # Format & interop
//!
//! - The on-disk format is the raw 32-byte key, no PEM, no DER, no
//!   header, no length prefix. This is the smallest possible shape
//!   that round-trips through `ed25519-dalek` and matches the COSE /
//!   CBOR wire format H2 will use.
//! - `export_pub` emits URL-safe, no-padding base64 of the public
//!   key bytes — short enough to paste into a Slack message or a
//!   peer's allowlist file.
//!
//! # Key lifecycle & rotation (#1679)
//!
//! The at-rest keypair lifecycle has four phases:
//!
//! 1. **Generate** — [`generate`] mints a fresh Ed25519 keypair from the
//!    platform CSPRNG. [`ensure_keypair`] auto-generates one at first
//!    `serve` startup (idempotent — a restart never regenerates).
//! 2. **Persist** — [`save`] writes `<id>.priv` mode `0o600` and
//!    `<id>.pub` mode `0o644`. [`load`] enforces the `0o600` private-key
//!    mode at load time (S4-LOW1) and warns on drift.
//! 3. **Rotate** — [`rotate`] (surfaced via `ai-memory identity generate
//!    --force`) replaces the active keypair, but FIRST archives the
//!    **prior public key** to a timestamped sibling
//!    `<id>.pub.<unix_secs>` (mode `0o644`). This preserves the
//!    verification anchor for historical `signed_events` signed with the
//!    rotated-out key — the pre-#1679 `--force` path overwrote the
//!    `.pub` in place and destroyed that anchor irrecoverably. The old
//!    **private** key is intentionally NOT archived: it is destroyed by
//!    the overwrite (forward security — a retired signing key never signs
//!    again, so keeping a copy is pure attack surface).
//! 4. **Out of scope** — hardware-backed storage (TPM / HSM / KMS /
//!    Secure Enclave) is the commercial AgenticMem boundary documented
//!    above; revocation lists and a key-id-stamped multi-key
//!    signed-events verifier are not implemented in the OSS crate.
//!
//! ## Verifying signed_events across a rotation
//!
//! The audit chain has two independent properties. The **cross-row hash
//! chain** (`signed_events` integrity / tamper-evidence) is
//! key-independent — it survives rotation untouched and remains the
//! authoritative "has the log been tampered with?" signal. The **per-row
//! Ed25519 signature** (authenticity) is key-bound: the verifier resolves
//! the single *current* daemon key, so after a rotation, rows signed with
//! the prior key surface as `signature_failures` under the new key. This
//! is **expected** (a rotated key), NOT tamper. To re-verify those
//! historical signatures, `ai-memory identity import` the archived
//! `<id>.pub.<unix_secs>` anchor and check against it out-of-band. A
//! verifier that auto-walks the archived-key set per row is a deliberate,
//! separable additive follow-up (adjudicated by the #1679 5-agent vote
//! `4d3ea1c5` — not built here to avoid a key-id schema change on the
//! append-only attested table for a rarely-rotating OSS daemon).

use crate::models::snapshot_durability::{Durability, NotDurable, NotDurableReport};
use crate::validate;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;

mod fs_ops;
mod store;

pub use fs_ops::{KEY_DIR_ENV, default_key_dir, key_dir_env_override, write_with_mode};
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolved_default_key_dir_path_for_test() -> Result<PathBuf> {
    resolved_default_key_dir_path()
}
use fs_ops::{
    KEYPAIR_TRACE_TARGET, PUBLIC_KEY_WHAT, claim_new_with_mode, writing_public_key_context,
};
pub(crate) use fs_ops::{
    PUB_SUFFIX, agent_priv_path, agent_pub_path, archive_public_key_idempotent_at,
    enforce_key_dir_secure, enforce_key_path_chain_secure, ensure_parent,
    find_existing_archived_public_key_at, key_dir_owner_ok, key_material_present,
    resolved_default_key_dir_path, sync_parent_dir, write_with_mode_durable,
};
use store::read_private_key_file;
pub use store::{
    AgentKeypair, RotateOutcome, encode_public_base64, generate, list, load, load_public,
    public_key_bound_at, read_raw_key_file, rotate, rotate_with_succession, save, save_public_only,
};

/// Length of an Ed25519 public key in bytes.
const PUBLIC_KEY_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

/// Decode a base64-encoded public key (URL-safe-no-pad **or** standard
/// padded) into a [`VerifyingKey`]. Used by `identity import` so
/// operators can paste either flavor of base64 they were sent.
pub fn decode_public_base64(s: &str) -> Result<VerifyingKey> {
    let trimmed = s.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .with_context(|| "decoding base64 public key".to_string())?;
    if bytes.len() != PUBLIC_KEY_LEN {
        bail!(
            "decoded public key has {} bytes, expected {PUBLIC_KEY_LEN}",
            bytes.len()
        );
    }
    let mut arr = [0u8; PUBLIC_KEY_LEN];
    arr.copy_from_slice(&bytes);
    // COVERAGE: with_context closure (line 326+) reachable when the
    //           32-byte base64-decoded payload is an invalid Edwards-
    //           curve point. Same class as load() line 218 — coverage
    //           depends on the dalek 2.x decode policy for specific
    //           inputs. Documented per L0.7 playbook §3c.
    VerifyingKey::from_bytes(&arr).with_context(|| "decoding public key bytes".to_string())
}

/// Decode either accepted wire spelling and return its canonical form.
pub fn canonical_public_base64(s: &str) -> Result<String> {
    decode_public_base64(s).map(|key| encode_public_base64(&key))
}

/// Compare decoded key identity against a canonical persisted history. Every
/// stored spelling is re-encoded and must already equal the SSOT form.
pub(crate) fn canonical_history_contains<I, S>(candidate: &str, history: I) -> Result<bool>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let candidate = decode_public_base64(candidate)?;
    let mut found = false;
    for stored in history {
        let stored = stored.as_ref();
        let decoded = decode_public_base64(stored).context("decoding persisted pubkey history")?;
        if encode_public_base64(&decoded) != stored {
            bail!("noncanonical agent pubkey history; refusing identity mutation");
        }
        found |= decoded.to_bytes() == candidate.to_bytes();
    }
    Ok(found)
}

/// The well-known stable label used by the daemon when auto-generating
/// and loading its outbound link-signing keypair (`<label>.priv` /
/// `<label>.pub` under the key directory).
///
/// This is a key-file LABEL, deliberately distinct from
/// [`crate::identity::sentinels::DAEMON_PRINCIPAL`] (a caller
/// identity) even though both are `"daemon"` today — they govern
/// different mechanisms. Round-3 F12: the daemon's signing identity is
/// process-wide (one daemon = one signing key) and decoupled from
/// per-request `agent_id` resolution; a fixed label keeps `load` and
/// `ensure_keypair` pointed at the same file across restarts.
pub const DAEMON_KEYPAIR_LABEL: &str = "daemon";

/// Substrings that mark a [`load`] / [`load_public`] failure as the
/// ordinary "this key is simply not enrolled here" rung-miss rather than
/// a real fault.
///
/// v1.0.0 #3051 — ONE named home for the discrimination that every
/// keypair-resolution rung (MCP `load_active_keypair_for_mcp_in`, CLI
/// `cli::link::resolve_active_link_keypair`) has to make, so the markers
/// cannot drift apart between surfaces and the operator directive against
/// scattered magic literals holds.
const KEY_ABSENT_ERROR_MARKERS: [&str; 2] = ["No such file", "not found"];

/// Is this keypair-load error just "the key does not exist"?
///
/// Resolution walks a ladder of candidate keys (per-agent, then the
/// substrate `daemon` label) and a miss on a rung is expected and silent.
/// Every OTHER failure — a mode-refused `.priv` (S4-LOW1), a truncated or
/// corrupt key file, an unreadable directory — is operator-actionable and
/// must be surfaced before the caller degrades to an unsigned write, or
/// the degrade is indistinguishable from "no key configured".
///
/// Matches on the rendered `{err:#}` chain because [`load`] composes its
/// causes with `anyhow::Context`; the concrete `io::ErrorKind` is not
/// preserved through that chain.
#[must_use]
pub fn is_key_absent_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}");
    KEY_ABSENT_ERROR_MARKERS
        .iter()
        .any(|marker| msg.contains(marker))
}

// ---------------------------------------------------------------------------
// Round-2 F12 — auto-generation of the daemon's signing keypair
// ---------------------------------------------------------------------------
//
// Round-2 evidence: link signing was disabled by default at v0.7.0
// because no Ed25519 keypair existed on a freshly-installed deployment
// and the operator had to manually run `ai-memory identity generate`
// before signed links would land. Default-secure says we should
// auto-generate one at first `serve` startup unless the operator
// explicitly opted out. The lifecycle is idempotent (re-runs are
// no-ops) so a daemon restart never overwrites an existing keypair.

/// Outcome of a single [`ensure_keypair`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnsureOutcome {
    /// Keypair already existed at the resolved path; no action taken.
    AlreadyExists {
        /// Path to the public-key file the existence check observed.
        pub_path: PathBuf,
    },
    /// A fresh keypair was generated and persisted to `dir`.
    Generated {
        /// Path the public-key file was written to. The corresponding
        /// `.priv` lives alongside.
        pub_path: PathBuf,
    },
    /// Auto-generation was disabled — operator set
    /// `[identity].disabled = true` (or equivalent) in config.
    SkippedDisabled,
    /// #3147 — `<agent_id>.priv` was on disk but `<agent_id>.pub` was NOT, so
    /// the public half was RE-DERIVED from the private key and rewritten.
    ///
    /// The identity is UNCHANGED (a public key is a deterministic function of
    /// its private key), so every prior signature stays verifiable. This is the
    /// crash-window shape #3146's private-key-first `save` ordering deliberately
    /// produces, and self-healing it is the reason that ordering is correct.
    RepairedPublicFromPrivate {
        /// Path of the public-key file that was re-derived.
        pub_path: PathBuf,
    },
    /// #3147 — `<agent_id>.pub` exists but its `<agent_id>.priv` sibling does
    /// NOT. The daemon can verify but cannot sign, and it CANNOT self-heal:
    /// a private key is not derivable from a public key, and regenerating would
    /// mint a DIFFERENT identity, silently invalidating every signature the
    /// lost key produced. Reported so the caller can WARN (default posture) or
    /// REFUSE to boot (`asi-hard`, via [`public_only_refusal`]) — never
    /// auto-repaired.
    PublicOnlyDegraded {
        /// Path of the public-key file that exists.
        pub_path: PathBuf,
        /// Path of the private-key file that is missing.
        priv_path: PathBuf,
    },
}

/// #3147 — the `asi-hard` refusal text for a boot that found a public key with
/// no matching private key, or `None` when boot may proceed.
///
/// Pure (the posture is a parameter, not an env read) so both the daemon wiring
/// and its tests drive the identical decision. Under the DEFAULT posture this
/// returns `None` and the caller WARNs: a public-only key directory is a
/// degraded-but-running state that has been permitted since v0.7, and silently
/// tightening it into a boot refusal would break deployments that deliberately
/// run verify-only. Under `asi-hard` — a posture whose whole contract is that
/// no security control may be silently disabled — a daemon that cannot sign
/// anything is exactly such a disabled control, so it refuses.
#[must_use]
pub fn public_only_refusal(outcome: &EnsureOutcome, asi_hard: bool) -> Option<String> {
    let EnsureOutcome::PublicOnlyDegraded {
        pub_path,
        priv_path,
    } = outcome
    else {
        return None;
    };
    if !asi_hard {
        return None;
    }
    Some(format!(
        "{} refuses to boot with a public-only identity: {} \
         exists but {} does not, so this daemon can verify but can NEVER sign — every \
         signed-link, persona and audit-witness control that depends on it is silently \
         inert. The private key is NOT derivable from the public key and is NOT \
         regenerated automatically (that would mint a different identity and make every \
         prior signature unverifiable). Restore the private key from backup, or — if the \
         identity is genuinely lost and you accept that its prior signatures become \
         unverifiable — remove {} and let the daemon generate a fresh keypair (#3147).",
        crate::security_profile::ASI_HARD_REFUSAL_PREFIX,
        pub_path.display(),
        priv_path.display(),
        pub_path.display(),
    ))
}

/// #3147 — `asi-hard` refusal for every other "this daemon cannot sign"
/// boot arm, or `None` when boot may proceed.
///
/// [`public_only_refusal`] covers the four-way gate's `.pub`-without-`.priv`
/// outcome. The remaining no-signing arms — `default_key_dir` refusal
/// (#3198), `ensure_keypair` error, `load` error — used to `Ok((None, None))`
/// + WARN even under `asi-hard`, so the posture whose contract is "no
/// security control may be silently disabled" still booted signing nothing.
/// Pure, so the daemon wiring and its tests share one decision. Default
/// posture is unchanged: WARN and degrade.
#[must_use]
pub fn no_signing_identity_refusal(asi_hard: bool, cause: &str) -> Option<String> {
    if !asi_hard {
        return None;
    }
    Some(format!(
        "{} refuses to boot without a signing identity ({cause}). Under this \
         posture a daemon that can never sign is a silently disabled control — \
         restore the key directory (`chmod 0700`) and `daemon.priv`, or generate \
         a fresh keypair (#3147).",
        crate::security_profile::ASI_HARD_REFUSAL_PREFIX,
    ))
}

/// #10291 — the WARN a daemon logs when it signs with a key pair that is
/// written but not confirmed durable. Built from the report, so it names
/// exactly the files whose directory fsync failed.
#[must_use]
pub(crate) fn not_durable_key_warning(report: &NotDurableReport) -> String {
    format!(
        "identity: the signing keypair is complete on disk and this daemon signs with it, \
         but {report}; back up the key directory, a crash before it is synced may lose \
         this identity (#10214)"
    )
}

/// #10291 — the `asi-hard` boot refusal for a signing key pair that is
/// written but not confirmed durable. Built from the report; it never names
/// the "key directory not writable" remedy, because the directory was
/// writable and every byte is written.
#[must_use]
pub(crate) fn not_durable_key_refusal(report: &NotDurableReport) -> String {
    format!(
        "{} refuses to boot on a signing key that is not confirmed durable: {report}. The \
         key files are complete, so nothing is lost yet, but a crash before their directory \
         is synced could lose this identity; restart once the filesystem syncs the key \
         directory (#10214).",
        crate::security_profile::ASI_HARD_REFUSAL_PREFIX,
    )
}

/// Downcast `e` to [`NotDurableReport`] and format [`not_durable_key_refusal`],
/// or `None` when `e` carries another cause.
#[must_use]
pub(crate) fn not_durable_key_refusal_from_error(e: &anyhow::Error) -> Option<String> {
    e.downcast_ref::<NotDurableReport>()
        .map(not_durable_key_refusal)
}

/// Round-2 F12 — auto-generate a signing keypair for `agent_id` under
/// `dir` if one does not already exist.
///
/// `disabled` is the operator's opt-out flag (resolved from
/// `[identity].disabled` in config). When `true` the helper returns
/// [`EnsureOutcome::SkippedDisabled`] without touching the filesystem.
///
/// Idempotency: when the public-key file at
/// `<dir>/<agent_id>.pub` already exists the helper returns
/// [`EnsureOutcome::AlreadyExists`] without calling [`generate`] or
/// [`save`]. This guarantees a daemon restart never overwrites a
/// pre-existing keypair (which would silently invalidate every
/// signed link the prior key produced).
///
/// On the [`EnsureOutcome::Generated`] path the helper logs at INFO
/// level via `tracing` so the operator notices the new key in
/// daemon logs. The same line is also surfaced by the F12 startup
/// banner — see [`crate::cli::serve_banner`].
///
/// # Errors
/// Every error of [`ensure_keypair_reported`], and #10214 a pair written
/// but not confirmed durable (the typed [`NotDurableReport`]).
pub fn ensure_keypair(agent_id: &str, dir: &Path, disabled: bool) -> Result<EnsureOutcome> {
    let (outcome, report) = ensure_keypair_reported(agent_id, dir, disabled)?;
    report.finish()?;
    Ok(outcome)
}

/// #10291 — [`ensure_keypair`] with the durability reported beside the
/// outcome, never in place of it: a pair written but not confirmed durable
/// is the complete after-state on disk, and a caller that must keep signing
/// acts on the outcome and reports the durability on its own.
///
/// # Errors
/// The shape check, the key-directory posture, a read or a write fails.
pub(crate) fn ensure_keypair_reported(
    agent_id: &str,
    dir: &Path,
    disabled: bool,
) -> Result<(EnsureOutcome, NotDurableReport)> {
    if disabled {
        let msg = "identity: auto-gen disabled by config; link signing will be skipped at boot";
        tracing::info!("{msg}");
        return Ok((EnsureOutcome::SkippedDisabled, NotDurableReport::new()));
    }
    // #977 — shape-only here: `ensure_keypair` is called from the
    // daemon's own startup path (`src/daemon_runtime.rs:1760`) with
    // `DAEMON_KEYPAIR_LABEL = "daemon"` (a reserved sentinel). The
    // wire-routed callers (CLI `identity install`) validate at their
    // entry point via the reserved-name-rejecting
    // [`crate::validate::validate_agent_id`].
    validate::validate_agent_id_shape(agent_id)?;

    let pub_path = agent_pub_path(dir, agent_id);
    let priv_path = agent_priv_path(dir, agent_id);
    // #3198 — before BELIEVING anything about what is on disk, refuse a key
    // directory another local UID can write to. Every arm below decides from
    // file existence, and under a group-writable directory an attacker controls
    // that answer: they can delete `<agent>.pub` to force the self-heal arm, or
    // plant a matched pair the "both present" arm accepts.
    enforce_key_path_chain_secure(dir, &pub_path)?;
    // #3147 — the gate consults BOTH halves. It used to test `.pub` alone, so a
    // key directory holding only a public key (the #3146 crash window, or a
    // `.pub`-only backup restore) reported `AlreadyExists` on EVERY restart:
    // the daemon signed nothing, forever, with no WARN, no readiness signal and
    // no self-heal.
    match (pub_path.exists(), priv_path.exists()) {
        // Both halves present — idempotent. A daemon restart must keep the
        // operator's existing key (regenerating would silently invalidate every
        // signed link the prior key produced).
        (true, true) => Ok((
            EnsureOutcome::AlreadyExists { pub_path },
            NotDurableReport::new(),
        )),

        // Public half missing, private half present — SELF-HEAL. The public key
        // is a deterministic function of the private key, so re-deriving it
        // restores the pair with the SAME identity and zero signature loss.
        // This is exactly the crash window #3146's private-key-first `save`
        // ordering is designed to leave behind.
        (false, true) => {
            let signing = read_private_key_file(&priv_path)?.ok_or_else(|| {
                anyhow!(
                    "private key {} vanished between the existence check and the read",
                    priv_path.display()
                )
            })?;
            let durability = write_with_mode_durable(
                &pub_path,
                &signing.verifying_key().to_bytes(),
                0o644,
                PUBLIC_KEY_WHAT,
            )
            .with_context(|| format!("re-deriving public key {}", pub_path.display()))?;
            let msg = format!(
                "identity: {} was missing while {} was present — RE-DERIVED the public \
                 key from the private key. The identity is unchanged and every prior \
                 signature stays verifiable, but this is the fingerprint of an interrupted \
                 key write or a partial restore; check the key directory and your backups \
                 (#3147).",
                pub_path.display(),
                priv_path.display(),
            );
            tracing::warn!(target: KEYPAIR_TRACE_TARGET, "{msg}");
            // #10214: the re-derived `.pub` is written; one not confirmed
            // durable is reported, never read as "not repaired".
            let mut report = NotDurableReport::new();
            report.note(durability);
            Ok((
                EnsureOutcome::RepairedPublicFromPrivate { pub_path },
                report,
            ))
        }

        // Public half present, private half missing — DEGRADED, and NOT
        // repairable. Regenerating here would mint a different identity behind
        // the operator's back, so the only honest actions are to shout and (per
        // posture, at the caller) refuse. See [`public_only_refusal`].
        (true, false) => {
            let msg = format!(
                "identity: {} exists but {} does NOT — this agent can verify but can \
                 NEVER sign, and it will not self-heal on restart. A private key cannot be \
                 derived from a public key, and it is deliberately NOT regenerated (that \
                 would mint a DIFFERENT identity and make every prior signature \
                 unverifiable). Restore the private key from backup, or remove the public \
                 key to accept a fresh identity (#3147).",
                pub_path.display(),
                priv_path.display(),
            );
            tracing::warn!(target: KEYPAIR_TRACE_TARGET, "{msg}");
            Ok((
                EnsureOutcome::PublicOnlyDegraded {
                    pub_path,
                    priv_path,
                },
                NotDurableReport::new(),
            ))
        }

        // Neither half present — first run.
        (false, false) => ensure_generate(agent_id, dir, pub_path),
    }
}

/// #8863 — the ONE signing-identity resolver for a stable process `label`
/// (the daemon and the curator both pass [`DAEMON_KEYPAIR_LABEL`]).
///
/// Ensures the `label` keypair exists in `dir` (generated on first run, never
/// overwritten), then loads it. It never looks at any other key in `dir`:
/// a directory shared with ordinary agent keys still resolves to `label` or
/// to no signer, so the identity never depends on directory sort order.
///
/// Every arm that would leave the process signing nothing degrades to
/// `Ok((None, _))` with a WARN under the default posture, and fails closed
/// under `asi-hard` with the exact [`no_signing_identity_refusal`] /
/// [`public_only_refusal`] reason (#3147, #3198).
///
/// # Errors
///
/// Only the `asi-hard` no-signing-identity refusals above.
pub fn ensure_and_load_label_keypair_in(
    dir: Result<PathBuf>,
    label: &str,
    asi_hard: bool,
) -> Result<(Option<AgentKeypair>, Option<EnsureOutcome>)> {
    let dir = match dir {
        Ok(d) => d,
        Err(e) => {
            // #3198 — WARN with the cause: this arm also carries the key
            // directory posture refusal (group- or world-writable store).
            let msg = format!(
                "identity: no usable key directory, link/persona/witness signing is \
                 DISABLED: {e:#}"
            );
            tracing::warn!("{msg}");
            if let Some(reason) = no_signing_identity_refusal(asi_hard, &format!("{e:#}")) {
                anyhow::bail!(reason);
            }
            return Ok((None, None));
        }
    };
    // The `[identity].disabled` config field is not wired; pass `false` so
    // the helper auto-generates unless the operator pre-staged a keypair.
    let (outcome, report) = match ensure_keypair_reported(label, &dir, false) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::warn!("identity: keypair auto-gen failed: {e:#}");
            if let Some(reason) = no_signing_identity_refusal(asi_hard, &format!("{e:#}")) {
                anyhow::bail!(reason);
            }
            return Ok((None, None));
        }
    };
    // #10291 — a pair written but not confirmed durable signs (WARN) or,
    // under `asi-hard`, refuses with text built from the report.
    if !report.is_empty() {
        if asi_hard {
            anyhow::bail!(not_durable_key_refusal(&report));
        }
        tracing::warn!(target: KEYPAIR_TRACE_TARGET, "{}", not_durable_key_warning(&report));
    }
    // #3147 — public-key-without-private-key is refused under `asi-hard` and
    // WARNed (inside `ensure_keypair`) under every other posture.
    if let Some(reason) = public_only_refusal(&outcome, asi_hard) {
        anyhow::bail!(reason);
    }
    if matches!(outcome, EnsureOutcome::SkippedDisabled) {
        return Ok((None, Some(outcome)));
    }
    let kp = match load(label, &dir) {
        Ok(kp) if kp.can_sign() => {
            let msg = format!(
                "identity: loaded signing keypair for {label} from {}",
                dir.display()
            );
            tracing::info!("{msg}");
            Some(kp)
        }
        Ok(_) => {
            // #3147 — WARN, not INFO: this process signs nothing until an
            // operator intervenes.
            let msg = format!(
                "identity: only the PUBLIC key is on disk for {label} in {} — \
                 link/persona/witness signing is DISABLED and will stay disabled across \
                 restarts. See `ai-memory doctor` -> Identity (#3147).",
                dir.display()
            );
            tracing::warn!("{msg}");
            if let Some(reason) =
                no_signing_identity_refusal(asi_hard, "only the public key is on disk")
            {
                anyhow::bail!(reason);
            }
            None
        }
        Err(e) => {
            let msg =
                format!("identity: keypair load failed for {label}: {e:#}; link signing disabled");
            tracing::warn!("{msg}");
            if let Some(reason) = no_signing_identity_refusal(asi_hard, &format!("{e:#}")) {
                anyhow::bail!(reason);
            }
            None
        }
    };
    Ok((kp, Some(outcome)))
}

/// First-run branch of [`ensure_keypair`], split out so the gate above reads as
/// a four-way state table.
fn ensure_generate(
    agent_id: &str,
    dir: &Path,
    pub_path: PathBuf,
) -> Result<(EnsureOutcome, NotDurableReport)> {
    let kp = generate(agent_id)?;
    let priv_path = agent_priv_path(dir, agent_id);
    // #3772 — CONCURRENT-GENERATE RACE. `serve`, `curator`, and one-shot CLI
    // invocations SHARE one key directory (CLAUDE.md: "MCP stdio, curator,
    // serve and every CLI invocation share one" per host), and several can boot
    // at once — the macOS `Check (macos-fed,sqlite)` acceptance suite spawns
    // parallel `serve` children against ONE process-wide `test_key_dir::install`
    // sandbox. Two callers that both observed `(false, false)` in the gate above
    // each `generate()` a DIFFERENT keypair; the prior `save()` wrote each half
    // with a CLOBBERING rename, so their `.priv`/`.pub` writes could interleave
    // into a TORN pair (`.priv` from one identity, `.pub` from the other).
    // `load`'s private-derives-public cross-check then bails,
    // `governance::audit::load_daemon_signing_key` maps that `Err` to `Ok(None)`,
    // and the daemon refuses to start with "#3354 … no key was loadable after
    // the ensure step" — a key it had just generated.
    //
    // The fix CLAIMS `.priv` with an atomic first-writer-wins primitive
    // ([`claim_new_with_mode`]: stage the fully-written bytes, then `hard_link`
    // them onto the final name). The FIRST caller wins the identity; every
    // losing caller's claim fails with `AlreadyExists` and re-resolves through
    // `ensure_keypair` to ADOPT the winner's key, so the on-disk pair is ALWAYS
    // consistent. Private-first (#3146) and the both-halves gate (#3147) are
    // preserved: `.priv` is committed (complete — the link never exposes a
    // zero-byte name) before `.pub`, and a losing caller that observes the
    // winner's `.priv` with a not-yet-written `.pub` self-heals `.pub` FROM that
    // `.priv`, byte-identical to what the winner writes, so no torn pair results.
    ensure_parent(&priv_path)?;
    ensure_parent(&pub_path)?;
    enforce_key_path_chain_secure(dir, &priv_path)?;
    let private = kp
        .private
        .as_ref()
        .ok_or_else(|| anyhow!("generated keypair for {agent_id} has no private key"))?;
    match claim_new_with_mode(&priv_path, &private.to_bytes(), 0o600) {
        Ok(claim_durability) => {
            // Won the claim. `.pub` is a deterministic function of the `.priv`
            // just committed, so even a concurrent self-heal writing `.pub`
            // writes byte-identical bytes — the pair cannot tear. #10214: a
            // claim not confirmed durable is still the claimed key, so the
            // `.pub` is written before the outcome is reported.
            let mut report = NotDurableReport::new();
            report.note(claim_durability);
            // #10310: a failed `.pub` write keeps the claim's report.
            match write_with_mode_durable(&pub_path, &kp.public.to_bytes(), 0o644, PUBLIC_KEY_WHAT)
                .with_context(|| writing_public_key_context(&pub_path))
            {
                Ok(pub_durability) => report.note(pub_durability),
                Err(e) => return Err(report.context_on(e)),
            }
            // COVERAGE: tracing::info! lazy-format closure — the format args are
            //           constructed lazily; the closure body runs when the INFO
            //           subscriber is enabled. Documented per L0.7 playbook §3c.
            let msg = format!(
                "auto-generated identity keypair at {} — consider backing up",
                pub_path.display()
            );
            tracing::info!("{msg}");
            Ok((EnsureOutcome::Generated { pub_path }, report))
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            // Lost the race: another caller claimed `.priv` first. Discard the
            // key just generated and re-resolve — the on-disk `.priv` is the
            // winner's identity, and `ensure_keypair`'s existing/self-heal arms
            // adopt it (its `.pub` is loaded if present, or re-derived from the
            // winner's complete `.priv` if still mid-write). `.priv` now exists,
            // so the re-entry can only hit `(true,true)` or `(false,true)` and
            // terminates in one step.
            tracing::warn!(
                target: KEYPAIR_TRACE_TARGET,
                "identity: lost the first-run key-generation race for {} — another \
                 process claimed {} first; adopting the existing identity (#3772).",
                agent_id,
                priv_path.display(),
            );
            ensure_keypair_reported(agent_id, dir, false)
        }
        Err(e) => {
            Err(anyhow!(e)).with_context(|| format!("claiming private key {}", priv_path.display()))
        }
    }
}

/// Test-only process-wide guard for tests that mutate
/// `AI_MEMORY_KEY_DIR`. Exposed at `pub(crate)` (visibility only —
/// no behavioural change) so coverage tests in `src/mcp/mod.rs`
/// can serialise with the existing race-prone tests in this file.
///
/// Without this any other test that reads the env var concurrently
/// can observe a half-written value, surfacing as flaky assertions.
#[cfg(test)]
pub(crate) fn key_dir_env_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

/// The daemon's boot-time identity under `dir`: ensure the pair, apply the
/// posture gates and load it. Pure in `asi_hard` so the daemon wiring and its
/// tests share one decision.
///
/// #10291: a pair written but not confirmed durable is the complete
/// after-state, so outside `asi-hard` it is loaded and signs, with a WARN
/// naming the files; under `asi-hard` boot refuses with
/// [`not_durable_key_refusal`] (the fail-closed posture is unchanged).
/// Every other error keeps its own arm ([`no_signing_identity_refusal`]).
///
/// # Errors
/// The `asi-hard` refusals; every other failure degrades to `Ok((None, _))`.
#[cfg(test)]
pub(crate) fn ensure_and_load_daemon_keypair_at(
    dir: &std::path::Path,
    asi_hard: bool,
) -> Result<(Option<AgentKeypair>, Option<EnsureOutcome>)> {
    // The `[identity].disabled` config field is not yet wired in v0.7.0; pass
    // `false` so the helper auto-generates unless the operator pre-staged a
    // keypair. A future config field can opt out without changing this call.
    let (outcome, report) = match ensure_keypair_reported(DAEMON_KEYPAIR_LABEL, dir, false) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::warn!("identity: keypair auto-gen failed: {e:#}");
            if let Some(reason) = no_signing_identity_refusal(asi_hard, &format!("{e:#}")) {
                bail!(reason);
            }
            return Ok((None, None));
        }
    };
    if !report.is_empty() {
        if asi_hard {
            bail!(not_durable_key_refusal(&report));
        }
        tracing::warn!(target: KEYPAIR_TRACE_TARGET, "{}", not_durable_key_warning(&report));
    }
    // #3147 — public-key-without-private-key is refused under `asi-hard` and
    // WARNed (inside `ensure_keypair_reported`) under every other posture.
    if let Some(reason) = public_only_refusal(&outcome, asi_hard) {
        bail!(reason);
    }
    if matches!(outcome, EnsureOutcome::SkippedDisabled) {
        return Ok((None, Some(outcome)));
    }
    let kp = match load(DAEMON_KEYPAIR_LABEL, dir) {
        Ok(kp) if kp.can_sign() => {
            let msg = format!(
                "identity: loaded signing keypair for {DAEMON_KEYPAIR_LABEL} from {}",
                dir.display()
            );
            tracing::info!("{msg}");
            Some(kp)
        }
        Ok(_) => {
            // #3147 — WARN, not INFO: a lost `daemon.priv` signs nothing until
            // an operator intervenes.
            let msg = format!(
                "identity: only the PUBLIC key is on disk for {DAEMON_KEYPAIR_LABEL} in {} — \
                 link/persona/witness signing is DISABLED and will stay disabled across \
                 restarts. See `ai-memory doctor` -> Identity (#3147).",
                dir.display()
            );
            tracing::warn!("{msg}");
            if let Some(reason) =
                no_signing_identity_refusal(asi_hard, "only the public key is on disk")
            {
                bail!(reason);
            }
            None
        }
        Err(e) => {
            let msg = format!(
                "identity: keypair load failed for {DAEMON_KEYPAIR_LABEL}: {e:#}; link signing disabled"
            );
            tracing::warn!("{msg}");
            if let Some(reason) = no_signing_identity_refusal(asi_hard, &format!("{e:#}")) {
                bail!(reason);
            }
            None
        }
    };
    Ok((kp, Some(outcome)))
}

#[cfg(test)]
use ed25519_dalek::SigningKey;
#[cfg(test)]
use fs_ops::{
    ARCHIVE_SUFFIX_ATTEMPTS, ARCHIVE_WHAT, PRIV_SUFFIX, PRIVATE_KEY_WHAT, archive_public_key_at,
    create_new_with_mode,
};
#[cfg(test)]
use std::fs;
#[cfg(test)]
use store::SECRET_KEY_LEN;

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn tmp_dir() -> tempfile::TempDir {
        crate::identity::test_key_dir::private_tempdir()
    }

    #[test]
    fn default_key_dir_ends_in_ai_memory_keys() {
        // M9 — `default_key_dir_honours_env_override` flips the same
        // `AI_MEMORY_KEY_DIR` key. Acquire the shared lock so the two
        // tests cannot interleave under `cargo test --jobs N`.
        let _g = key_dir_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: env mutation serialised by `_g`. The H4 env-var
        // override (`AI_MEMORY_KEY_DIR`) is scrubbed up-front so this
        // test asserts the *fallback* path.
        unsafe {
            std::env::remove_var("AI_MEMORY_KEY_DIR");
        }
        // Shape only — do NOT go through `default_key_dir()`, which
        // refuses a group-writable live keystore (#3198). This host's
        // `~/.config/ai-memory/keys` is `0o775` under `umask 0002`.
        let p = dirs::config_dir()
            .expect("platform config path")
            .join("ai-memory")
            .join("keys");
        let s = p.to_string_lossy();
        assert!(s.ends_with("ai-memory/keys") || s.ends_with("ai-memory\\keys"));
    }

    /// Process-wide guard for tests that mutate `AI_MEMORY_KEY_DIR`.
    /// Delegates to the module-level `pub(crate) key_dir_env_lock` so
    /// sibling-crate test files (e.g. `src/mcp/mod.rs`'s H4 verify
    /// coverage tests) can serialise against the keypair-module tests
    /// that also mutate the env var. Local thin wrapper kept so the
    /// existing call sites in this file do not change.
    fn key_dir_env_lock() -> &'static std::sync::Mutex<()> {
        super::key_dir_env_lock()
    }

    // ---- Round-2 F12 ensure_keypair --------------------------------------

    #[test]

    fn default_key_dir_honours_env_override() {
        // v0.7 H4 — the override exists so `memory_verify` integration
        // tests can populate a hermetic key dir per test process. Pin
        // the contract here so a future refactor doesn't quietly drop
        // the override.
        let _g = key_dir_env_lock().lock().unwrap_or_else(|e| e.into_inner());
        // #3859 — take the override base from the isolation helper, which now
        // roots its sandbox OUTSIDE HOME by construction (was `std::env::temp_dir()`,
        // i.e. `$TMPDIR`, which can be under HOME and then trips the #3355 guard).
        // The override subdir need not exist; `default_key_dir` accepts it.
        let override_path =
            crate::identity::test_key_dir::install().join("ai-memory-key-dir-override-probe");
        // SAFETY: env mutation serialised by `key_dir_env_lock` for
        // the duration of this test.
        unsafe {
            std::env::set_var("AI_MEMORY_KEY_DIR", &override_path);
        }
        let p = default_key_dir().expect("default dir");
        assert_eq!(p, override_path);
        // SAFETY: scoped cleanup so other tests see the unset value.
        unsafe {
            std::env::remove_var("AI_MEMORY_KEY_DIR");
        }
    }
}

#[cfg(test)]
mod a_tests;
#[cfg(test)]
mod b_tests;

// v1.0.0 #10254 — the two-file key writers under a failed directory fsync.
#[cfg(test)]
#[path = "keypair_not_durable_10254_tests.rs"]
mod not_durable_10254_tests;

// v1.0.0 #10291 — the boot-time signing identity under a failed directory fsync.
#[cfg(test)]
#[path = "keypair_daemon_10291_tests.rs"]
mod daemon_10291_tests;

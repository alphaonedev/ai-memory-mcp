// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! CLI argument types, constants, and path/id resolution helpers for `ai-memory identity`.

use crate::cli::CliOutput;
use crate::identity::{self, keypair};
use crate::validate;
use anyhow::Result;
use clap::{Args, Subcommand};
use std::path::{Path, PathBuf};

/// JSON output field for the base64 public key (#1558 batch 6).
pub(super) const PUBLIC_KEY_B64_FIELD: &str = "public_key_b64";

/// #10110 — canonical refusal message when `identity import` targets an agent
/// that already has a different key on disk. Names the signed succession path
/// (`ai-memory identity succeed`) so operators never destroy the trust
/// anchor's verification key for historical rows.
pub(crate) const IMPORT_REFUSED_DIFFERENT_KEY: &str = "refusing to overwrite existing keypair with a different key: import carries no succession \
     proof and would orphan historical attestations under the trust anchor; rotate via \
     `ai-memory identity succeed` instead";

#[derive(Args)]
pub struct IdentityArgs {
    /// Override the default key storage directory.
    /// Default by platform:
    ///   Linux:   `~/.config/ai-memory/keys/`,
    ///   macOS:   `~/Library/Application Support/ai-memory/keys/`,
    ///   Windows: `%APPDATA%\ai-memory\keys\`.
    /// Honors `AI_MEMORY_KEY_DIR` env var when this flag is omitted.
    #[arg(long, value_name = "PATH", global = true)]
    pub key_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub action: IdentityAction,
}

#[derive(Subcommand)]
pub enum IdentityAction {
    /// Refresh the public v97 hub allowlist (expires after 60 seconds).
    /// Omit previously listed principals to revoke them; all decisions are audited.
    HubCache(crate::cli::identity_hub_cache::HubCacheArgs),
    /// Generate a fresh Ed25519 keypair for `--agent-id` (or the
    /// NHI-hardened default if omitted) and persist it under the key
    /// storage directory with strict 0600/0644 modes on Unix.
    Generate {
        /// Agent identifier. Defaults to the same NHI-hardened id the
        /// rest of the CLI synthesizes (e.g. `host:<host>:pid-<pid>-<uuid8>`).
        #[arg(long)]
        agent_id: Option<String>,
        /// Allow overwriting an existing keypair for `--agent-id`.
        /// Without this flag, `generate` refuses on an existing id —
        /// the safe default to prevent a typo from silently rotating
        /// (and irrecoverably destroying) a daemon or peer key. Pass
        /// `--force` only when you intend to rotate.
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Deprecated alias retained for backward compatibility with
        /// the v0.7.0 pre-Round-4 flag surface. The default behavior
        /// is now refuse-on-existing; this flag is a no-op. Use
        /// `--force` to opt INTO overwrite.
        #[arg(long, default_value_t = false, hide = true)]
        no_overwrite: bool,
    },
    /// Import a keypair from on-disk files written by another tool.
    /// `--pub` is required; `--priv` is optional (omit it to import a
    /// public-only handle for verification, e.g., a peer's allowlist
    /// entry).
    Import {
        /// Agent identifier the imported material will be saved under.
        #[arg(long)]
        agent_id: String,
        /// Path to a 32-byte raw Ed25519 public key file.
        #[arg(long = "pub", value_name = "PATH")]
        public: PathBuf,
        /// Optional path to a 32-byte raw Ed25519 private key file.
        #[arg(long = "priv", value_name = "PATH")]
        private: Option<PathBuf>,
    },
    /// v1.0.0 #3468 — mint a SCOPED `a2a-hub/join/v1` delegation: a
    /// short-lived certificate, signed by this agent's ENROLLED key,
    /// authorising ONE freshly-generated key to present a hello at ONE
    /// named `ai-memory wake-hub` as this agent — and nothing else.
    ///
    /// The bundle it writes carries the DELEGATED private key, never the
    /// enrolled `.priv`, so a compromised wake-listener can be woken as
    /// this agent but can never write its history. The window is bounded
    /// alongside the refreshed public revocation cache.
    Delegate {
        /// Durable identity backend; standard store URL channels take precedence.
        #[arg(long, value_name = "URL")]
        store_url: Option<String>,
        /// Agent identifier. Defaults to the NHI-hardened id.
        #[arg(long)]
        agent_id: Option<String>,
        /// Delegation scope. Only `a2a-hub` is minted by this build; an
        /// unrecognised scope is refused rather than minted with a name
        /// nothing checks.
        #[arg(long, default_value = crate::identity::hub_delegation::A2A_HUB_SCOPE)]
        scope: String,
        /// The hub this delegation is valid at. A delegation is not
        /// portable across hubs.
        #[arg(long, default_value = crate::wake_hub::DEFAULT_HUB_ID)]
        hub_id: String,
        /// Lifetime in seconds. Bounded by the delegation maximum.
        #[arg(long, default_value_t = crate::cli::identity_delegate::DEFAULT_DELEGATION_TTL_SECS)]
        ttl_secs: i64,
        /// Where to write the bundle. Defaults to
        /// `<key-dir>/<agent-id>.a2a-hub.json`. Always written 0600.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// List every keypair stored under the key storage directory.
    /// Private keys are never loaded — `list` is safe to wire into
    /// dashboards and shell autocompletion.
    List,
    /// Print a base64-encoded public key for `--agent-id` to stdout.
    /// Stable URL-safe-no-padding form so the output can be pasted
    /// into a Slack message or a peer allowlist file without binary
    /// hazards.
    ExportPub {
        /// Agent identifier whose public key should be exported.
        #[arg(long)]
        agent_id: String,
    },
    /// v0.9.0 G13 (#1828) — enroll an identity lineage: mint the
    /// epoch-0 self-signed GENESIS record anchored in the agent's
    /// current keypair, persisted atomically with its append-only
    /// `signed_events` witness. The agent must already be registered
    /// (`ai-memory agents register`). Single-node ROTATION-survival
    /// only — this is NOT key-loss protection (recovery lands in v1.0).
    EnrollLineage {
        /// Agent identifier. Defaults to the NHI-hardened id.
        #[arg(long)]
        agent_id: Option<String>,
        /// Optional base64 Ed25519 recovery public key committed into
        /// the genesis record. Carried for v1.0 forward-compat; the
        /// recovery VERIFY path does NOT exist in v0.9.0.
        #[arg(long, value_name = "PUBKEY_B64", allow_hyphen_values = true)]
        recovery_pubkey: Option<String>,
    },
    /// v0.9.0 G13 (#1828) — rotate the keypair WITH a signed lineage
    /// succession: the retiring key signs the handoff BEFORE it is
    /// destroyed, so the identity survives the rotation. Requires an
    /// enrolled lineage (`identity enroll-lineage`). The legacy
    /// `identity generate --force` rotation (no lineage) is unchanged.
    Succeed {
        /// Agent identifier. Defaults to the NHI-hardened id.
        #[arg(long)]
        agent_id: Option<String>,
    },
    /// v0.9.0 G13 (#1828) — (re-)register the cold recovery public key
    /// by appending a self-succession record (the head key re-signs
    /// itself carrying the new recovery commitment). The recovery
    /// VERIFY path lands in v1.0 — registering the key today only
    /// commits it into the signed chain for forward-compat.
    RegisterRecoveryKey {
        /// Agent identifier. Defaults to the NHI-hardened id.
        #[arg(long)]
        agent_id: Option<String>,
        /// base64 Ed25519 recovery public key (URL-safe-no-pad or
        /// standard padding accepted).
        #[arg(long, value_name = "PUBKEY_B64", allow_hyphen_values = true)]
        recovery_pubkey: String,
    },
    /// v1.0.0 G17 (#1831) — phase 1 of the M-of-N recovery ceremony: mint
    /// the prospective recovery record that hands the LOST head off to a
    /// FRESH primary key (`--successor-pubkey`), and print the base64
    /// "challenge" bytes each enrolled recovery guardian must sign offline.
    /// DB-backed (reads the current head). Echo `not_before` verbatim into
    /// `recover`. This is the key-LOSS recovery path (closes gap G13).
    RecoverPrepare {
        /// Agent identifier whose identity is being recovered.
        #[arg(long)]
        agent_id: Option<String>,
        /// base64 Ed25519 PUBLIC key of the FRESH primary key that becomes
        /// the new head (generate it with `identity generate` + export-pub).
        #[arg(long, value_name = "PUBKEY_B64", allow_hyphen_values = true)]
        successor_pubkey: String,
        /// Optional: also date a suspected key compromise from this
        /// `signed_events` witness SEQUENCE (a recovery doubling as a
        /// revocation — for the stolen-AND-lost-key case).
        #[arg(long, value_name = "SEQ")]
        from_seq: Option<u64>,
        /// Optional: (re-)register a cold recovery public key on the fresh
        /// head. Absent carries the head's existing commitment forward.
        #[arg(long, value_name = "PUBKEY_B64", allow_hyphen_values = true)]
        recovery_pubkey: Option<String>,
    },
    /// v1.0.0 G17 (#1831) — guardian side of the M-of-N recovery ceremony:
    /// sign the base64 `--challenge` emitted by `recover-prepare` with THIS
    /// guardian's keypair and print `{guardian_pubkey_b64, signature_b64}`.
    /// DB-free — a guardian never needs the recovered agent's database.
    SignRecovery {
        /// The guardian's own key label (defaults to the NHI id). The
        /// guardian signs with the private key stored under this id.
        #[arg(long)]
        agent_id: Option<String>,
        /// base64 recovery challenge from `recover-prepare`.
        // #3511: URL-safe base64 can begin with `-`, which clap would parse as
        // a flag. Plain `//` so the rationale stays out of the operator's help.
        #[arg(long, value_name = "CHALLENGE_B64", allow_hyphen_values = true)]
        challenge: String,
    },
    /// v1.0.0 G17 (#1831, #10112 Option B) — phase 2 of the M-of-N recovery
    /// ceremony: verify the M-of-N guardian quorum against the committed trust
    /// bar BEFORE any write, arm row attestation (#10040) with `K_new`'s
    /// private key from `--key-dir`, commit the lineage record, pubkey
    /// history, `_agents` update, and signed `row_attestations` row in one
    /// SQLite transaction, archive the lost `K_old` public key under the trust
    /// anchor as `<agent>.pub.<ts>`, install `K_new` as `<agent>.{pub,priv}`,
    /// and advance the anchored seal.
    ///
    /// Option B contract (#10112, vote V1-RECOVER-REBIND-ATTEST): recovery
    /// requires a signing arm holding `K_new.priv` inside `--key-dir` (either
    /// auto-matched by `--successor-pubkey` or named via `--successor-key-id`).
    /// A verify-only arm (`--verify-only`) or missing `K_new.priv` is refused
    /// preflight with zero database or anchor changes.
    Recover {
        /// Agent identifier whose identity is being recovered.
        #[arg(long)]
        agent_id: Option<String>,
        /// The SAME fresh-primary public key passed to `recover-prepare`
        /// (must equal both the guardian-signed key and the signing arm's `K_new`).
        #[arg(long, value_name = "PUBKEY_B64", allow_hyphen_values = true)]
        successor_pubkey: String,
        /// Echo the `not_before` value `recover-prepare` printed (so the
        /// re-minted record is byte-identical to what the guardians signed).
        #[arg(long, value_name = "RFC3339")]
        not_before: String,
        /// The SAME `--from-seq` (if any) passed to `recover-prepare`.
        #[arg(long, value_name = "SEQ")]
        from_seq: Option<u64>,
        /// The SAME `--recovery-pubkey` (if any) passed to `recover-prepare`.
        #[arg(long, value_name = "PUBKEY_B64", allow_hyphen_values = true)]
        recovery_pubkey: Option<String>,
        /// Optional keypair label inside `--key-dir` holding `K_new.{pub,priv}`
        /// (when omitted, `--key-dir` is scanned for the keypair whose public
        /// key matches `--successor-pubkey`).
        #[arg(long, value_name = "LABEL")]
        successor_key_id: Option<String>,
        /// Explicit verify-only arm posture (always refused on recovery under
        /// Option B with zero database or anchor changes, #10112 R-8).
        #[arg(long, default_value_t = false)]
        verify_only: bool,
        /// A guardian attestation `guardian_pubkey_b64:signature_b64` (from
        /// `sign-recovery`). Repeat once per guardian; M distinct enrolled
        /// signers must be presented.
        // #3511: URL-safe base64 can begin with `-`, which clap would parse as
        // a flag. Plain `//` so the rationale stays out of the operator's help.
        #[arg(
            long = "attestation",
            value_name = "PUBKEY_B64:SIG_B64",
            allow_hyphen_values = true
        )]
        attestations: Vec<String>,
    },
}

/// Resolve the key storage directory from `--key-dir` (caller override)
/// or the OSS default at `<config>/ai-memory/keys`.
pub(super) fn resolve_key_dir(override_dir: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = override_dir {
        return Ok(p.to_path_buf());
    }
    keypair::default_key_dir()
}

/// Resolve the agent_id for a CLI invocation: explicit `--agent-id`
/// wins, otherwise fall back to the NHI default. We pass `None` for
/// the MCP client so the resolution stops at the host-or-anonymous
/// branch (CLI is not an MCP handshake).
pub(super) fn resolve_id(explicit: Option<&str>) -> Result<String> {
    identity::resolve_agent_id(explicit, None)
}

/// Resolve the lineage-verb agent id: shape-validate an explicit id
/// (reserved sentinels allowed — same carve-out as `generate`, #1234),
/// else the NHI default.
pub(super) fn resolve_lineage_id(explicit: Option<&str>) -> Result<String> {
    match explicit {
        Some(id) if !id.is_empty() => {
            validate::validate_agent_id_shape(id)?;
            Ok(id.to_string())
        }
        _ => resolve_id(explicit),
    }
}

/// Write the shared `  head_pub_b64 = <b64>` readout line for the lineage
/// verbs — one definition so the format string is not scattered across the
/// enroll / succeed / recover handlers (pm-v3.1 no-scattered-literals).
pub(super) fn write_head_pub_line(out: &mut CliOutput<'_>, pub_b64: &str) -> std::io::Result<()> {
    writeln!(out.stdout, "  head_pub_b64 = {pub_b64}")
}

/// Decode a base64 blob accepting standard OR url-safe-no-pad spelling.
pub(super) fn decode_recovery_b64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    let t = s.trim();
    base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
        .map_err(|_| anyhow::anyhow!("value is not valid base64"))
}

pub(super) const ARCHIVED_PUB_FIELD: &str = "archived_pub";

pub(super) fn write_archived_prior_pub_line(out: &mut CliOutput<'_>, path: &Path) -> Result<()> {
    writeln!(out.stdout, "  archived_prior_pub = {}", path.display())?;
    Ok(())
}

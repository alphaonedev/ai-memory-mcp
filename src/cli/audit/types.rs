// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! CLI argument types for `ai-memory audit`.

use clap::{Args, Subcommand};

#[derive(Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub action: AuditAction,
    /// Override the audit log directory. Highest-priority layer in the
    /// resolution ladder (CLI > `AI_MEMORY_AUDIT_DIR` > `[audit] path`
    /// in config.toml > platform default). Refuses world-writable
    /// directories — see `docs/security/audit-trail.md`.
    #[arg(long, global = true, value_name = "PATH")]
    pub audit_dir: Option<std::path::PathBuf>,
}

#[derive(Subcommand)]
pub enum AuditAction {
    /// Verify the hash chain. Exits 0 on success, 2 on mismatch.
    Verify(VerifyArgs),
    /// #10040 A-3 — verify the row attestations of the store against the
    /// out-of-database trust anchor. Exits 0 clean, 2 defective, 3
    /// unanchored (no signature could be checked; never clean).
    VerifyRows(crate::cli::audit_verify_rows::VerifyRowsArgs),
    /// Print the most recent N events (default 50).
    Tail(TailArgs),
    /// Print the resolved audit log path.
    Path,
    /// v0.6.4-009 — list rows from the in-DB `audit_log` table
    /// (capability expansions, future event types). Reads the SQLite
    /// audit_log table; orthogonal to the file-based hash-chained
    /// trail surfaced by `tail` / `verify`.
    Show(ShowArgs),
    /// v1.0.0 #1946 (A1) — the SANCTIONED-RESTORE ceremony. Emit ONE
    /// operator-signed `audit.restore_sanctioned` event committing
    /// `{old_head, new_head, gap, timestamp}` so a legitimate DR
    /// snapshot-restore is distinguishable from an attack rollback at
    /// the next `db::open`. The operator signature is the ONLY
    /// discriminator (at the byte level a DR restore IS a rollback).
    RestoreAttest(RestoreAttestArgs),
    /// v1.0.0 #2004 (spec §5.3) — the crypto-agility RE-ANCHOR ceremony.
    /// Countersign the CURRENT `signed_events` chain head under the enrolled
    /// suite and persist it as a signed `re_anchor` checkpoint, so enabling a
    /// stronger / PQ suite later causes zero record rewrites and every
    /// pre-break record stays attributable. Signed by the DISTINCT off-daemon
    /// audit-witness custody key (opt-in — a no-op when none is enrolled).
    ReAnchor(ReAnchorArgs),
    /// v1.0.0 #3016/#3067 — the SINGLE IDEMPOTENT node BRING-UP ceremony.
    ///
    /// A bare store-only migration (memories/links copied, the
    /// `signed_events` audit spine left EMPTY) is NON-certifiable / born
    /// DIRTY: under the certified (`asi-hard`) require-modes an empty spine
    /// convicts on the audit-head WITNESS and identity-LINEAGE verdicts, so
    /// `verify-audit-trail` exits 1. This command runs the EXISTING
    /// operator-ceremony enrollment (identity-lineage GENESIS + audit-head
    /// witness anchor) over the LOCAL sqlite store, then REFUSES to report
    /// the node certified until `verify-audit-trail` exits 0 — printing the
    /// exact remaining ceremony on a refusal.
    ///
    /// Idempotent: re-running a brought-up node re-emits no genesis (it
    /// already exists), the witness force-emit is a no-op at a re-emitted
    /// head, and it simply re-verifies. It NEVER copies or re-signs
    /// `signed_events` across a migration (a chain-identity/`db_id` fork is
    /// irreversible-if-wrong, #3067), and it mints NO distinct-custody trust
    /// — witness / recorder / judge / stopper keys stay operator custody;
    /// bring-up VERIFIES them and names any that are missing, it never forges
    /// them. The POSTGRES spine-write twin is deferred (like the pg
    /// re-anchor twin #2217); its verify GATE already has a pg twin.
    BootstrapNode(BootstrapNodeArgs),
}

#[derive(Args)]
pub struct ShowArgs {
    /// Restrict to capability-expansion events (today the only event
    /// type written to audit_log; reserves the option for future
    /// event types).
    #[arg(long)]
    pub capability_expansions: bool,
    /// Filter by exact principal (agent id). Deliberately NOT named
    /// `--agent-id` and NOT env-backed (#3017): clap's global
    /// `--agent-id` (`env = AI_MEMORY_AGENT_ID`) would otherwise
    /// overwrite this filter under the certified posture.
    #[arg(long = "principal", value_name = "AGENT_ID")]
    pub principal: Option<String>,
    /// Maximum rows to return (default 50, max 10000).
    #[arg(long, default_value_t = 50)]
    pub limit: usize,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
pub struct VerifyArgs {
    /// Override the configured audit log path.
    #[arg(long)]
    pub path: Option<String>,
    /// Emit a JSON report instead of text.
    #[arg(long, default_value_t = false)]
    pub json: bool,
    /// v0.7.0 #697 — verify the **forensic** governance-decision log
    /// (Ed25519-signed, daily-rotated `forensic-<YYYY-MM-DD>.jsonl`)
    /// from the supplied ISO date forward. Walks every file at or
    /// after `<YYYY-MM-DD>` under the resolved forensic directory
    /// (`<audit_dir>/` by default; overridable via the global
    /// `--audit-dir` flag). Mutually exclusive with the default
    /// hash-chain verifier (which operates on the flat `audit.log`).
    #[arg(long, value_name = "ISO_DATE")]
    pub since: Option<String>,
    /// v0.7.0 #697 — agent_id whose Ed25519 public key is used to
    /// verify signatures on the forensic log. Defaults to the
    /// resolved daemon agent_id (same precedence as the rest of the
    /// CLI). Use the matching `--agent-id` if your daemon signs under
    /// a non-default identity.
    #[arg(long, value_name = "AGENT_ID")]
    pub forensic_agent_id: Option<String>,
    /// #4021 — sequence gaps (events sequenced but never written) that the
    /// operator KNOWS about and accepts, as the exact `FROM-TO` ranges verify
    /// printed, comma-separated. A gap passes only if it EQUALS a listed
    /// range; any other gap still fails, so this can never become a blanket
    /// pass. Unsigned: it records an operational decision, it is not a tamper
    /// control (see docs/security/audit-trail.md).
    #[arg(long, value_name = "FROM-TO", value_delimiter = ',')]
    pub acknowledge_gaps: Vec<crate::audit::SequenceGap>,
}

#[derive(Args)]
pub struct TailArgs {
    /// Override the configured audit log path.
    #[arg(long)]
    pub path: Option<String>,
    /// Number of trailing lines to print. Default 50.
    #[arg(long, default_value_t = 50)]
    pub lines: usize,
    /// Filter by `actor.agent_id`.
    #[arg(long)]
    pub actor: Option<String>,
    /// Filter by `target.namespace`.
    #[arg(long)]
    pub namespace: Option<String>,
    /// Filter by `action`.
    #[arg(long)]
    pub action: Option<String>,
    /// Output format: `json` (default) or `text`.
    #[arg(long, default_value = "json")]
    pub format: String,
}

/// v1.0.0 #1946 (A1) — arguments for `ai-memory audit restore-attest`.
#[derive(Args)]
pub struct RestoreAttestArgs {
    /// Actually SIGN + emit the sanction. Without `--sign` this is a
    /// dry-run that prints the `{old_head, new_head, gap}` it WOULD
    /// attest so an operator can review before committing.
    #[arg(long)]
    pub sign: bool,
    /// Operator key directory (holds `operator.key`/`operator.priv`).
    /// Defaults to the resolved key dir (`AI_MEMORY_KEY_DIR` → platform
    /// default). The operator key's private half signs the sanction.
    #[arg(long, value_name = "PATH")]
    pub key_dir: Option<std::path::PathBuf>,
    /// Store URL (`postgres://...` or `sqlite:///path`), matching `serve` and
    /// `verify-audit-trail` (`AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL`
    /// > this flag). Enables running `restore-attest` against a PostgreSQL
    /// > store (unmigrated read-only connect) or an explicit SQLite URL without
    /// > opening a throwaway local SQLite file (#10830 DR-P0-1).
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
    /// Emit a JSON summary instead of the human-readable line.
    #[arg(long)]
    pub json: bool,
}

/// v1.0.0 #2004 / #2217 / #10521 — arguments for `ai-memory audit re-anchor`.
#[derive(Args)]
pub struct ReAnchorArgs {
    /// Store URL (`postgres://...` or `sqlite:///path`), matching `serve` and
    /// `restore-attest` (`AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL` >
    /// this flag). When set to a PostgreSQL DSN, dispatches to the PostgreSQL
    /// `signed_events` re-anchor twin (#2217) instead of opening a local SQLite DB.
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
    /// Target signature suite for the re-anchor countersignature (#10521 Phase 3):
    /// `ed25519` (default), `mldsa87` (CNSA 2.0 FIPS 204), or
    /// `hybrid-ed25519-mldsa87`. Downgrading below a prior anchor fails closed.
    #[arg(long, value_name = "SUITE")]
    pub suite: Option<String>,
    /// Emit a JSON summary instead of the human-readable line.
    #[arg(long)]
    pub json: bool,
}

/// v1.0.0 #3016/#3067 — arguments for `ai-memory audit bootstrap-node`.
#[derive(Args)]
pub struct BootstrapNodeArgs {
    /// Agent identifier whose identity-lineage genesis anchors this node.
    /// Defaults to the resolved NHI daemon id (same precedence as the rest
    /// of the CLI).
    #[arg(long)]
    pub agent_id: Option<String>,
    /// Key storage directory holding the agent's Ed25519 keypair (the key
    /// that self-signs the lineage genesis). Defaults to `AI_MEMORY_KEY_DIR`
    /// → the platform key dir. Run `ai-memory identity generate` first.
    #[arg(long, value_name = "PATH")]
    pub key_dir: Option<std::path::PathBuf>,
    /// Base64 Ed25519 RECOVERY public key committed into the lineage genesis
    /// (#1949 — REQUIRED to enroll a NEW lineage so a stolen-and-lost key is
    /// recoverable). Not needed on an idempotent re-run of an
    /// already-enrolled node.
    #[arg(long, value_name = "PUBKEY_B64", allow_hyphen_values = true)]
    pub recovery_pubkey: Option<String>,
    /// v1.0.0 #3061 F3 — the store this node runs on, mirroring `serve`'s
    /// `--store-url`. Bring-up MUST target the SAME store `serve` opens, so
    /// this honours the identical resolution ladder
    /// (`AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL` > this argv). A
    /// `postgres://` DSN here (or from those env channels) FAIL-CLOSES: the pg
    /// spine-write bring-up twin is deferred (#2217-class). Omit on a local
    /// sqlite node.
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
    /// Emit a JSON summary instead of the human-readable lines.
    #[arg(long)]
    pub json: bool,
}

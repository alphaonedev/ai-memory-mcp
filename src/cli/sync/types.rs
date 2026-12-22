// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Types for `ai-memory sync` and `ai-memory sync-daemon`.

use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct SyncArgs {
    /// Path to the remote database to sync with
    pub remote_db: PathBuf,
    /// Direction: pull, push, or merge
    #[arg(long, short, default_value = "merge")]
    pub direction: String,
    /// Trust `metadata.agent_id` in remote memories (default: restamp with caller's id).
    /// Only use this when syncing between databases you fully control (e.g., your own backup).
    #[arg(long, default_value_t = false)]
    pub trust_source: bool,
    /// Phase 3 foundation (issue #224): preview what would change without
    /// writing anything. Counts new / updated / unchanged memories and
    /// links in each direction. Uses today's timestamp-aware merge
    /// semantics; CRDT-lite field-level diagnostics land with #224 Task 3a.1.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
}

#[derive(Args)]
pub struct SyncDaemonArgs {
    /// Comma-separated list of peer HTTP endpoints to mesh with.
    #[arg(long = crate::federation::shared_source::SYNC_DAEMON_PEERS_FLAG, value_delimiter = ',')]
    pub peers: Vec<String>,
    /// Seconds between sync cycles. Minimum 1.
    #[arg(long, default_value_t = 2)]
    pub interval: u64,
    /// Optional `X-API-Key` to present to peers that have api-key auth enabled
    /// (deprecated argv form: readable via `/proc/<pid>/cmdline` and `ps`).
    /// Prefer `--api-key-file` or `AI_MEMORY_SYNC_API_KEY` (#10791).
    #[arg(long, value_name = "KEY", conflicts_with = "api_key_file")]
    pub api_key: Option<String>,
    /// Path to a regular, non-symlink `0600` file holding the peer `X-API-Key`
    /// (#10791). Contents are trimmed. Conflicts with `--api-key`.
    #[arg(long = "api-key-file", value_name = "PATH", conflicts_with = "api_key")]
    pub api_key_file: Option<PathBuf>,
    /// Cap on the number of memories transferred per peer per cycle.
    #[arg(long, default_value_t = 500)]
    pub batch_size: usize,
    /// Layer 2 client-cert PEM used when the peer demands mTLS.
    #[arg(long, requires = "client_key")]
    pub client_cert: Option<PathBuf>,
    /// Layer 2 client-key PEM. Must pair with `--client-cert`.
    #[arg(long, requires = "client_cert")]
    pub client_key: Option<PathBuf>,
    /// Disable server-cert verification on outbound HTTPS to peers.
    /// **DANGEROUS** — accepts any server cert without validation.
    #[arg(long, default_value_t = false)]
    pub insecure_skip_server_verify: bool,
    /// #1794 — path to a PEM CA certificate to trust for peer server-cert
    /// validation (self-signed / private-CA peers). Mirrors the quorum
    /// client's `--quorum-ca-cert`. Without it, peers are validated against
    /// the bundled public webpki roots (the secure default). Mutually
    /// exclusive with `--insecure-skip-server-verify`.
    #[arg(long, conflicts_with = "insecure_skip_server_verify")]
    pub ca_cert: Option<PathBuf>,
}

/// #3457 — per-leg tally of what the inbound attestation reconcile decided, so
/// the CLI can report it instead of silently changing rows.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct InboundAttestTally {
    /// Rows that asserted `agent_attested` on the wire but landed `claimed`.
    pub(super) downgraded: usize,
    /// Rows SKIPPED because a presented signature was malformed or forged.
    pub(super) forged_skipped: usize,
    /// `_agents` rows whose flat key pair was refused as transport data.
    pub(super) pubkey_bindings_stripped: usize,
    /// Signed rows refused because destination key history could not be read.
    pub(super) key_history_refused: usize,
}

#[derive(Default)]
pub(super) struct SyncPreview {
    pub(super) would_pull_new: usize,
    pub(super) would_pull_update: usize,
    pub(super) would_pull_noop: usize,
    pub(super) would_push_new: usize,
    pub(super) would_push_update: usize,
    pub(super) would_push_noop: usize,
    pub(super) would_pull_links: usize,
    pub(super) would_push_links: usize,
}

pub(super) enum MergeOutcome {
    New,
    Update,
    Noop,
}

/// #8912 — the destination's verdict on one incoming row, decided BEFORE any
/// write and inside the same write transaction as the write itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SyncDisposition {
    /// The incoming row is newer than anything it would replace: write it.
    Write,
    /// The destination holds a newer (or equal) row under the same id or the
    /// same live `(title, namespace)` slot: the older incoming row loses.
    KeptDestination,
    /// The destination forgot (tombstone) or archived the id: never re-admit
    /// it (the `import` covenant, `cli/io.rs` `skipped_by_covenant`).
    Covenant,
}

/// #8912 / #10403 — the ONE newer-wins verdict for a sync write (live run AND
/// preview). Orders by instant (`rfc3339_epoch_micros`), refusing an
/// unparseable `incoming.updated_at` rather than silently classifying it as
/// `KeptDestination`. The tie-break mirrors `db::insert_if_newer`: an equal
/// instant keeps the destination unless the incoming id sorts strictly after
/// it.

#[derive(Clone, Copy)]
pub(super) enum SyncWrite {
    /// pull / push: the plain insert funnel (a primary-key clash is refused).
    Insert,
    /// merge: the last-writer-wins funnel.
    InsertIfNewer,
}

/// #8912 — the named, counted outcome of every row a sync leg offered.
#[derive(Default)]
pub(super) struct SyncWriteTally {
    pub(super) written: usize,
    pub(super) kept_destination: usize,
    pub(super) skipped_by_covenant: usize,
    pub(super) refused: usize,
}

/// v1.0.0 #3435 — refusal slug for a `sync` remote that does not exist.
pub const SYNC_REMOTE_MISSING_REFUSAL: &str =
    "sync remote database does not exist; refusing to create it";

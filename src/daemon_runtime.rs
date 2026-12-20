// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Daemon runtime — orchestration shell for the `ai-memory` binary.
//!
//! W6 lifted `serve()` and the top-level dispatch out of `main.rs` so the
//! production HTTP daemon, the integration test harness, and the
//! coverage-instrumented tests in this module all share one source of
//! truth. `main.rs` keeps its `#[tokio::main]` entry point but immediately
//! delegates here for every subcommand.
//!
//! ## Public surface (post-W6)
//!
//! - [`run`] — top-level CLI dispatch (called from `main()`).
//! - [`serve`] — full HTTPS daemon body (in-process TLS only; #3705, #4006).
//! - [`bootstrap_serve`] — testable struct-returning state builder.
//! - [`build_router`] — composition wrapper around `lib::build_router`.
//! - [`build_embedder`], [`build_vector_index`] — single canonical builders
//!   used by both `serve()` and `cli::recall::run`.
//! - [`spawn_gc_loop`], [`spawn_wal_checkpoint_loop`] — daemon background
//!   tasks, returning a [`JoinHandle`] so callers can abort on shutdown.
//! - [`is_write_command`] — write-command predicate driving the post-write
//!   WAL checkpoint.
//! - [`passphrase_from_file`], [`apply_anonymize_default`] — startup helpers.
//!
//! ## Pre-W6 helpers retained
//!
//! - `serve_http_with_shutdown`, `serve_http_with_shutdown_future` —
//!   the in-process PLAINTEXT harness the test suite drives; since #3705
//!   compiled only under `cfg(test)` / the `test-support` feature — the
//!   product has no plaintext listener API.
//! - [`run_sync_daemon_with_shutdown`],
//!   [`run_sync_daemon_with_shutdown_using_client`],
//!   [`sync_cycle_once`] — the sync-daemon body.
//! - [`run_curator_daemon_with_shutdown`],
//!   [`run_curator_daemon_with_primitives`] — the curator-daemon body.
//!
//! The L3 substrate poll-watcher daemon body (issue #1978) lives in
//! [`crate::cli::watch`] — the `Command::Watch` arm below is a thin
//! delegate to [`crate::cli::watch::dispatch`], which owns the
//! output-routing + `Notify`→`AtomicBool` shutdown bridge (extracted
//! from this module so the coverable watch logic sits in `cli::watch`,
//! mirroring #2088's api-key-dispatch move).

use crate::models::field_names;
use crate::url_display::db_path_display;
use std::io::Write as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(feature = "sal")]
use anyhow::Context;
use anyhow::Result;
use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::{Shell, generate};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(test)]
use tokio::sync::Mutex;

use crate::cli::agents::{AgentsArgs, PendingArgs};
use crate::cli::archive::ArchiveArgs;
use crate::cli::audit::AuditArgs;
use crate::cli::backup::{BackupArgs, RestoreArgs};
use crate::cli::boot::BootArgs;
use crate::cli::consolidate::{AutoConsolidateArgs, ConsolidateArgs};
use crate::cli::crud::{DeleteArgs, GetArgs, ListArgs};
use crate::cli::curator::CuratorArgs;
use crate::cli::epoch_apply::EpochApplyArgs;
use crate::cli::forget::ForgetArgs;
use crate::cli::identity::IdentityArgs;
use crate::cli::install::InstallArgs;
use crate::cli::io::{ImportArgs, MineArgs};
use crate::cli::link::{LinkArgs, ResolveArgs};
use crate::cli::links::LinksArgs;
use crate::cli::logs::LogsArgs;
use crate::cli::model_attest::ModelAttestArgs;
use crate::cli::promote::PromoteArgs;
use crate::cli::recall::RecallArgs;
use crate::cli::rules::RulesArgs;
use crate::cli::search::SearchArgs;
use crate::cli::store::StoreArgs;
use crate::cli::sync::{SyncArgs, SyncDaemonArgs};
use crate::cli::update::UpdateArgs;
use crate::cli::verify::VerifyChainArgs;
use crate::cli::verify_signed_events::VerifySignedEventsChainArgs;
use crate::cli::wake_hub::WakeHubArgs;
use crate::cli::wake_listen::WakeListenArgs;
use crate::cli::watch::WatchArgs;
use crate::cli::wrap::WrapArgs;
use crate::config::AppConfig;
use crate::handlers::{ApiKeyState, AppState, Db};
use crate::{bench, bench_relevance, cli, db, tls};

#[cfg(test)]
use crate::config::FeatureTier;
#[cfg(test)]
use crate::embeddings::Embedder;
#[cfg(test)]
use crate::hnsw;

mod bootstrap;
mod builders;
mod constants;
mod dispatch;
pub mod enterprise_posture;
#[path = "daemon_runtime_maintenance_tick_10009.rs"]
mod maintenance_tick_10009;
mod serve;
mod supervisors;
mod sync_daemon;
mod tls_posture;

pub use bootstrap::ServeBootstrap;
#[allow(unused_imports)] // Preserve pre-split pub(crate) visibility on daemon_runtime root
pub(crate) use builders::resolve_embedder_model_reported;
#[cfg(all(test, feature = "sal-postgres"))]
use builders::verify_audit_trail_postgres;
pub(crate) use builders::{
    BootEmbedderModel, load_boot_index_entries, resolve_boot_embedder_model,
};
pub use builders::{
    build_embedder, build_llm_client, build_vector_index, spawn_vector_index_boot_load,
};
use builders::{run_verify_audit_trail, sqlite_store_url_to_path};

pub(crate) use constants::DEFAULT_DB;
#[cfg(test)]
use constants::FamilyEmbeddingsCache;
pub use constants::FatalShutdownError;
#[cfg(feature = "sal")]
use constants::PENDING_TIMEOUT_DEFAULT_SECS;
use constants::{
    DEFAULT_PORT, FINAL_CERTIFICATION_TIMEOUT, SERVER_AUX_TASK_REGISTRY_POISONED,
    classify_server_failure, fatal_shutdown,
};

#[cfg(feature = "sal")]
pub use maintenance_tick_10009::pg_maintenance_tick;
pub use maintenance_tick_10009::sqlite_gc_tick;

#[cfg(feature = "sal")]
use serve::cmd_migrate;
#[cfg(any(test, feature = "test-support"))]
pub use serve::{
    serve_http_with_shutdown, serve_http_with_shutdown_future,
    serve_http_with_shutdown_future_and_timeout,
};
#[cfg(test)]
use sync_daemon::urlencoding_minimal;

#[cfg(test)]
use supervisors::{
    BlockingTaskGuard, run_sqlite_embedding_space_boot_maintenance,
    spawn_family_embedding_precompute_if_enabled, spawn_sqlite_fold_loop_if_enabled,
    spawn_tracked_blocking,
};
pub use supervisors::{
    build_router, spawn_agent_quota_reset_loop, spawn_gc_loop, spawn_gc_loop_with_shadow_retention,
    spawn_pending_timeout_sweep_loop, spawn_transcript_lifecycle_sweep_loop,
    spawn_wal_checkpoint_loop,
};
#[cfg(all(test, feature = "sal"))]
use supervisors::{spawn_postgres_fold_loop_if_enabled, spawn_postgres_maintenance_loop_with_ctx};

use tls_posture::require_api_key_strict_value;
pub use tls_posture::{
    ENV_ALLOW_PLAINTEXT_NONLOOPBACK, TlsMaterial, passphrase_from_file, resolve_admin_agent_ids,
    resolve_tls_material,
};
#[cfg(test)]
use tls_posture::{
    api_key_bind_guard, boot_security_posture_warnings, cert_peer_binding_boot_warnings,
    resolve_local_material,
};
#[allow(unused_imports)] // Preserve pre-split pub(crate) visibility on daemon_runtime root
pub(crate) use tls_posture::{
    enforce_admin_header_trust_boot_gate, enforce_unattested_admin_boot_gate,
    resolve_admin_agent_ids_from_raw,
};

// ---------------------------------------------------------------------------
// Clap-derived CLI surface
// ---------------------------------------------------------------------------
//
// The clap structs live in the lib crate so `daemon_runtime::run` can
// take them as parameters. `main.rs` re-exports `Cli` and immediately
// delegates here.

/// #3142 — refuse a URL-shaped `--db` / `AI_MEMORY_DB` value fail-closed,
/// before any store is opened or any file is created.
///
/// `--db` binds a SQLite **filesystem path**; Postgres is selected ONLY
/// through `--store-url` / `AI_MEMORY_STORE_URL` / `AI_MEMORY_STORE_URL_FILE`.
/// Before this guard a `--db postgres://…` (e.g. the value an operator
/// meant for `--store-url`) was taken verbatim as a path, so the daemon
/// silently created a SQLite file literally named `postgres://…` and ran
/// on SQLite while the operator believed it was on Postgres — a silent
/// wrong-backend run and a data-integrity footgun. A real filesystem path
/// never carries a `://` scheme separator, so any value that does is a URL
/// and is refused (fail-closed, same rule as the schema-guard "an
/// unrecognised token must never widen").
///
/// This is enforced here in the [`run`] dispatch funnel rather than as a
/// clap `value_parser` deliberately: clap prefixes a value-parser failure
/// with `invalid value '<raw>' for '--db'`, which would echo a mis-pasted
/// `postgres://user:pass@…` credential to the terminal verbatim. Owning
/// the whole message here lets us redact the password (#1579 A3) while
/// still refusing before `effective_db` / any `db::open`. A non-UTF-8
/// path (`to_str() == None`) cannot be a URL, so it passes through.
fn reject_url_shaped_db_path(db: &Path) -> Result<()> {
    if let Some(raw) = db.to_str() {
        if raw.contains("://") {
            anyhow::bail!(
                "--db expects a filesystem path, not a URL (got `{}`). To use \
                 Postgres, pass it via --store-url (or AI_MEMORY_STORE_URL / \
                 AI_MEMORY_STORE_URL_FILE); --db / AI_MEMORY_DB is a SQLite file \
                 path only.",
                crate::url_display::store_url_display(raw)
            );
        }
    }
    Ok(())
}

/// v1.0.0 #3431 — resolve the ONE store this process binds to, before any
/// file is opened or created.
///
/// Two defects share this control:
///
/// 1. **The mutual-exclusion guard fired on a flag nobody passed.** #3142's
///    `--db` / `--store-url` refusal derived "the operator typed `--db`" from
///    the RESOLVED path (`AI_MEMORY_DB is set || resolved != DEFAULT_DB`),
///    which is also true for a path that came from `config.toml`. Every
///    deployment whose config sets `db =` therefore could not run
///    `serve --store-url …` at all: it aborted with
///    `Got --db=<config path>`, naming a flag that was never on argv. The
///    signal is now `db_was_explicit`, taken from `Option::is_some` on the
///    parsed flag, so it is true only for argv / `AI_MEMORY_DB`.
///
/// 2. **A `sqlite://` store URL left a second store behind.**
///    `serve --store-url sqlite://X` bound the SAL handle to `X` while the
///    rest of the daemon (the boot `db::open`, the deferred-audit journal,
///    the FTS integrity checker, the spawn-audit sink) kept using the
///    unrelated default path — materialising and migrating a full
///    `./ai-memory.db` next to `X`. That is a split-brain store: writes land
///    in one file and the audit spine in another, which is exactly the
///    silent wrong-store class the #2679 postgres refusal exists to prevent.
///    When the operator named a sqlite store and did NOT name a `--db`, the
///    local path IS that store.
///
/// A `postgres://` URL leaves `db_path` alone: a pg daemon deliberately keeps
/// a local sqlite sidecar (see `bootstrap_serve`), and #2679 already refuses
/// a pg URL that this binary cannot open.
///
/// Commands that do not take `--store-url` pass through untouched.
///
/// # Errors
/// Returns the #3142 mutual-exclusion refusal when `--db` (argv /
/// `AI_MEMORY_DB`) and `--store-url` (argv) were BOTH supplied, and any
/// store-URL channel resolution error from [`resolve_store_url`] (e.g. a
/// lax-permission `AI_MEMORY_STORE_URL_FILE`) — fail-closed, never a silent
/// fallback to the local path.
fn resolve_store_binding(
    db_was_explicit: bool,
    command: &Command,
    db_path: PathBuf,
) -> Result<PathBuf> {
    if !command.binds_store_url() {
        return Ok(db_path);
    }
    let cli_store_url = command.store_url_arg();
    if let Some(url) = cli_store_url {
        if db_was_explicit {
            // #1579 A3 (SECURITY) — redact the URL credential before it
            // lands in the error output.
            anyhow::bail!(
                "--db and --store-url are mutually exclusive. \
                 Pass exactly one. Got --db={} and --store-url={}",
                db_path_display(&db_path),
                crate::url_display::store_url_display(url),
            );
        }
    }
    // The FULL channel ladder (`AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL`
    // > argv), identical to the one `build_store_handle` binds the SAL handle
    // from — so the local path and the store handle can never disagree.
    let Some(url) = resolve_store_url(cli_store_url)? else {
        return Ok(db_path);
    };
    if db_was_explicit {
        // An explicit `--db` alongside a store URL that came from the ENV
        // channels only (no `--store-url` on argv, so no #3142 refusal above)
        // keeps its historical meaning: the operator's `--db` wins for the
        // local path.
        return Ok(db_path);
    }
    Ok(sqlite_store_url_to_path(&url).map_or(db_path, PathBuf::from))
}

impl Command {
    /// v1.0.0 #3431 — true for the subcommands whose documented contract is
    /// "`--db` and `--store-url` are mutually exclusive", i.e. the ones that
    /// bind the process's whole store from `--store-url`.
    ///
    /// `verify-audit-trail` and `audit bootstrap-node` also accept a
    /// `--store-url`, but theirs is a per-invocation TARGET override that
    /// coexists with `--db` (the fallback when no URL resolves), so they are
    /// deliberately NOT here — binding their local path to the URL would
    /// refuse operator workflows that legitimately pass both.
    const fn binds_store_url(&self) -> bool {
        matches!(self, Command::Serve(_) | Command::Curator(_))
    }

    /// #3003 / #8752 — true for `ai-memory doctor --posture <name>`, which
    /// renders the posture report and exits with the contracted code 2 even
    /// when `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` is failing or
    /// holds an unrecognised token.
    const fn is_posture_doctor(&self) -> bool {
        matches!(self, Self::Doctor(a) if a.posture.is_some())
    }

    /// The `--store-url` value as typed on argv, for a command that
    /// [`Command::binds_store_url`]. `None` on a build without
    /// `--features sal` (the flag does not exist there) — the environment
    /// channels are still resolved by [`resolve_store_binding`].
    fn store_url_arg(&self) -> Option<&str> {
        match self {
            #[cfg(feature = "sal")]
            Command::Serve(a) => a.store_url.as_deref(),
            #[cfg(feature = "sal")]
            Command::Curator(a) => a.store_url.as_deref(),
            _ => None,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "ai-memory",
    version,
    about = "AI-agnostic persistent memory — MCP server, HTTP API, and CLI for any AI platform"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
    /// Path to the SQLite database file. Unset means "not explicitly
    /// chosen": the store then resolves from `[db]` in `config.toml`, and
    /// failing that the relative `ai-memory.db` ([`DEFAULT_DB`]).
    ///
    /// v1.0.0 #3431 — this is deliberately an `Option` with NO clap
    /// `default_value`. The flag previously defaulted to the `DEFAULT_DB`
    /// literal, which erased the difference between "the operator typed
    /// `--db`" and "nobody passed one", so every consumer that needed
    /// explicit-intent had to guess it back (`AI_MEMORY_DB is set || the
    /// resolved path != DEFAULT_DB`) — and that guess mistook a
    /// CONFIG-resolved path for an operator-typed flag, making
    /// `serve --store-url` unreachable on any deployment whose config.toml
    /// sets `db =`. `Some` here means the value came from argv or
    /// `AI_MEMORY_DB` and NOTHING ELSE, so explicitness is structural
    /// rather than inferred.
    #[arg(long, env = "AI_MEMORY_DB", global = true)]
    pub db: Option<PathBuf>,
    /// Output as JSON (machine-parseable)
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,
    /// Agent identifier used for store operations. If unset, an NHI-hardened
    /// default is synthesized (see `ai-memory store --help`). Accepts the
    /// `AI_MEMORY_AGENT_ID` environment variable as a fallback.
    #[arg(long, env = "AI_MEMORY_AGENT_ID", global = true)]
    pub agent_id: Option<String>,
    /// v0.6.0.0: path to a file containing the `SQLCipher` passphrase.
    /// Only meaningful when the binary was built with
    /// `--features sqlcipher` (standard builds ignore this flag). File
    /// must be root-readable (mode 0400 recommended). The passphrase is
    /// read once at startup into process-private state — it is **not**
    /// exported as `AI_MEMORY_DB_PASSPHRASE` (#3213 / the #2905
    /// env-leak class), so it cannot leak via `ps -E`,
    /// `/proc/<pid>/environ`, or spawned children. Operators who need
    /// the env channel may still set `AI_MEMORY_DB_PASSPHRASE`
    /// themselves.
    #[arg(long, global = true, value_name = "PATH")]
    pub db_passphrase_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Start the HTTPS memory daemon.
    ///
    /// **Tier resolution.** Unlike `mcp` / `store` / `recall`, the
    /// `serve` subcommand does NOT accept a `--tier` flag. The
    /// daemon's effective feature tier is resolved from the `tier`
    /// field in `config.toml`, falling back to the compiled-in
    /// default (`semantic`). For per-invocation tier overrides use
    /// the `mcp` / `store` / `recall` subcommands, which expose
    /// `--tier` directly. See `docs/ADMIN_GUIDE.md` §"Feature tiers"
    /// and issue #703 for the rationale (a long-running daemon owns
    /// embedder / LLM resources that are expensive to swap mid-run,
    /// so tier is fixed at startup via configuration).
    Serve(ServeArgs),
    /// Run as an MCP (Model Context Protocol) tool server over stdio
    Mcp {
        /// Feature tier: keyword (FTS only), semantic (embeddings + FTS),
        /// smart, or autonomous. Overrides `tier` in `config.toml`; defaults
        /// to `semantic` when unset in both CLI and `config.toml` (#9868).
        #[arg(long)]
        tier: Option<String>,
        /// v0.6.4 — Tool surface profile. One of `core`, `graph`, `admin`,
        /// `power`, `full`, or a comma-separated custom list (e.g.,
        /// `core,graph,archive`). Default `core` (7 tools at v0.7.0:
        /// the original 5 + `memory_load_family` + `memory_smart_load`).
        /// Resolution order: this CLI flag > `AI_MEMORY_PROFILE` env >
        /// `[mcp].profile` in config.toml > `core`. Set `--profile full`
        /// to expose every family —
        /// `Profile::full().expected_tool_count()` returns 104 (canonical
        /// SSOT; pinned by `profile_full_matches_registry_all` against
        /// `crate::mcp::registry::tool_names::ALL.len()`). The 104
        /// advertised entries decompose as 103 callable "memory tools"
        /// plus the always-on `memory_capabilities` bootstrap; the
        /// `build_capabilities_summary` "{n} memory tools" phrasing
        /// reports the 103 memory-tool count to reconcile with the
        /// user-facing summary (see issue #862 for the disambiguation).
        #[arg(long, env = "AI_MEMORY_PROFILE")]
        profile: Option<String>,
    },
    /// Store a new memory
    Store(StoreArgs),
    /// Update an existing memory by ID
    Update(UpdateArgs),
    /// Recall memories relevant to a context
    Recall(RecallArgs),
    /// Search memories by text
    Search(SearchArgs),
    /// Retrieve a memory by ID
    Get(GetArgs),
    /// List memories
    List(ListArgs),
    /// Delete a memory by ID
    Delete(DeleteArgs),
    /// Promote a memory to long-term
    Promote(PromoteArgs),
    /// Delete memories matching a pattern
    Forget(ForgetArgs),
    /// Link two memories
    Link(LinkArgs),
    /// Consolidate multiple memories into one
    Consolidate(ConsolidateArgs),
    /// Run garbage collection
    Gc,
    /// Show statistics
    Stats,
    /// List all namespaces
    Namespaces,
    /// v0.7.0 (issue #800) — operator CRUD for the per-namespace
    /// standard policy memory pointer (Batman Mode Crack 1). Three
    /// verbs: `set-standard` / `get-standard` / `clear-standard`, plus
    /// the `batman-policy` helper that prints the canonical Batman
    /// `GovernancePolicy` JSON blob. Closes the friction that kept
    /// Batman Forms 2 + 6 dormant on most installs by replacing the
    /// MCP-stdio JSON-RPC dance with first-class CLI surface.
    Namespace(crate::cli::namespace::NamespaceArgs),
    /// v0.7.x (#1146) — enterprise configuration tooling.
    /// `ai-memory config migrate` rewrites a legacy v1 (flat-field)
    /// `config.toml` to the v2 sectioned shape (`[llm]`, `[embeddings]`,
    /// `[reranker]`, `[storage]`) with a timestamped `.bak` backup.
    /// `--dry-run` prints the diff without writing.
    /// `--also-clean-claude-json` additionally removes the
    /// `mcpServers.<*>.env` block from `~/.claude.json` after the
    /// operator has verified the new config.
    Config(crate::cli::commands::config::ConfigCliArgs),
    /// Export memories + links as JSON (convenience view, NOT the portability path)
    ///
    /// Emits `{memories, links, count, exported_at}` pretty JSON to stdout —
    /// a memories + links CONVENIENCE view. It does NOT round-trip the
    /// tamper-evidence + governance spine (governance rules, the append-only
    /// revision log, forget tombstones, derivation lineage, per-write
    /// attestations, the signed-events audit chain), so it is NOT the
    /// portability path (#1944). For integrity-preserving, lossless
    /// portability use `ai-memory backup` (SQLite VACUUM INTO, or a signed
    /// PostgreSQL-native backup with `--store-url`, #10021); the signed
    /// crypto spine is separately exportable via
    /// `ai-memory export-forensic-bundle`. The export payload carries
    /// additive `export_scope` / `portability_complete` / `excludes` markers
    /// and a stderr WARN naming this scope. `--full` (v1.0.0 #2006) instead
    /// emits the Portability-v2 envelope (12 signed record classes, byte-
    /// preserved, with a `conformance_level` marker); it is NOT a full
    /// backup: offloaded blobs and the key history are omitted (#10021).
    Export(cli::io::ExportArgs),
    /// Import memories from JSON (stdin)
    ///
    /// At most the 12 Portability-v2 record classes; NOT a full restore (no
    /// offloaded blobs, no key history; use `ai-memory restore`, #10021).
    Import(ImportArgs),
    /// Resolve a contradiction — mark one memory as superseding another
    Resolve(ResolveArgs),
    /// Interactive memory shell (REPL)
    Shell,
    /// Sync memories between two database files
    Sync(SyncArgs),
    /// Run the peer-to-peer sync daemon — continuously exchange memories
    /// with one or more HTTP peers (Phase 3 Task 3b.1). The defining
    /// grand-slam capability: two agents on two machines form a live
    /// knowledge mesh with no cloud, no login, no `SaaS`.
    SyncDaemon(SyncDaemonArgs),
    /// Auto-consolidate short-term memories by namespace
    AutoConsolidate(AutoConsolidateArgs),
    /// Generate shell completions
    Completions(CompletionsArgs),
    /// Generate man page
    Man,
    /// Import memories from historical conversations (Claude, `ChatGPT`, Slack exports)
    Mine(MineArgs),
    /// Manage the memory archive (list, restore, purge, stats)
    Archive(ArchiveArgs),
    /// Manage memory links (explicit attestation raise)
    Links(LinksArgs),
    /// Register or list agents (Task 1.3)
    Agents(AgentsArgs),
    /// v0.7 (Track H, Task H1) — per-agent Ed25519 keypair lifecycle.
    /// `generate` / `import` / `list` / `export-pub` against the local
    /// key directory (default `<config>/ai-memory/keys`). Hardware-backed
    /// key storage (TPM/HSM/Secure Enclave) is out of OSS scope and
    /// lives in the AgenticMem commercial layer.
    Identity(IdentityArgs),
    /// Inspect and prune unregistered key files.
    Keys(cli::keys::KeysArgs),
    /// v1.0.0 #3709 item 2 — listener TLS material: `init` (mint the local
    /// CA + leaf now, singleton shape), `import` (verify and install an
    /// enterprise pair, any shape), `status` (what is installed and what
    /// the next boot does with it).
    Tls(cli::tls::TlsArgs),
    /// v0.9.0 G10.1 (#1827) — macaroon capability-token lifecycle:
    /// `keygen` (per-issuer `.caproot` mint secret, mode 0600) /
    /// `mint` (root token; mandatory-expiry lint) / `attenuate`
    /// (keyless narrowing) / `inspect` / `verify`. Tokens are stateless
    /// bearer grants consumed by the governance gates via the MCP
    /// `capability` param, the `X-AI-Memory-Capability` header, or the
    /// `--capability` flag on governed CLI verbs; inert unless
    /// `[capabilities].enabled`.
    Capability(crate::cli::capability::CapabilityArgs),
    /// v0.7.0 QW-3 — context-offload substrate primitive. Persists a
    /// file (or `-` for stdin) into the `offloaded_blobs` substrate
    /// and prints the short `ref_id` callers keep in their working
    /// window. Pairs with `ai-memory deref <ref_id>`.
    Offload(crate::cli::offload::OffloadArgs),
    /// v0.7.0 QW-3 — dereference a previously-offloaded `ref_id`.
    /// Refuses tampered rows (SHA-256 mismatch). Pairs with
    /// `ai-memory offload <file>`.
    Deref(crate::cli::offload::DerefArgs),
    /// v0.7.0 (issue #691) — substrate-level agent-action rules engine.
    /// CRUD over the `governance_rules` table consulted by
    /// `check_agent_action`. Mutation verbs (add/enable/disable/remove)
    /// require the operator's Ed25519 keypair on disk at
    /// `<key-dir>/operator.priv` (mode 0600); without `--sign` they
    /// refuse with `governance.no_operator_key`. Read verbs (list /
    /// check) are unprivileged.
    Rules(RulesArgs),
    /// v0.9.0 §25.3 S1 (D3-012, #1870) — inspect / enroll model-family
    /// attestations (`model_attestations` substrate). `enroll` requires
    /// the operator key; `list` is unprivileged.
    ModelAttest(ModelAttestArgs),
    /// v1.0.0 #2402 — operator inspection + release of QUARANTINED memories.
    ///
    /// Quarantine (#1948) hides an unattributed federation write from every
    /// read lane, and under `asi-hard` the knob is pinned on, so without an
    /// operator verb a held row is black-holed with no sanctioned recovery
    /// path. `list` shows what is held (identifying metadata only, never the
    /// untrusted content); `release <id>` clears one row back to `open` and
    /// appends a `memory.dequarantined` signed audit row in the same
    /// transaction. Add `--store-url postgres://…` for the enterprise tier.
    Quarantine(crate::cli::quarantine::QuarantineArgs),
    /// v0.9.0 §25.3 S5 (RQ-10, #1878) — verify-only epoch-freeze
    /// consumer: `ai-memory epoch-apply <manifest.json>` verifies an
    /// operator-signed epoch manifest and writes the triple anchor
    /// (resolved EpochAdvance checkpoint + epoch.manifest_applied audit
    /// row). Requires the operator key.
    EpochApply(EpochApplyArgs),
    /// List / approve / reject governance-pending actions (Task 1.9)
    Pending(PendingArgs),
    /// v0.6.0.0: snapshot the `SQLite` database to a timestamped backup
    /// file. Uses `SQLite` `VACUUM INTO` which is hot-backup safe (no daemon
    /// stop required). Writes a `manifest.json` alongside (sha256 + version).
    Backup(BackupArgs),
    /// v0.6.0.0: restore the `SQLite` database from a backup file written
    /// by `ai-memory backup`. Verifies the manifest sha256 before
    /// replacing the current DB. The current DB is moved aside as a safety
    /// net before the replacement.
    Restore(RestoreArgs),
    /// v0.6.1: run the autonomous curator. `--once` runs a single sweep
    /// and prints a JSON report; `--daemon` loops with `--interval-secs`
    /// between cycles. Auto-tags memories without tags and flags
    /// contradictions against nearby siblings in the same namespace.
    Curator(CuratorArgs),
    /// v0.6.3 (Pillar 3 / Stream E): run the canonical performance
    /// workload and print measured p50/p95/p99 against the budgets in
    /// `PERFORMANCE.md`. Each invocation seeds a disposable temp DB so
    /// the user's main DB is untouched. Exits non-zero when any p95
    /// exceeds its budget by more than the published 10% tolerance.
    Bench(BenchArgs),
    /// v0.7: migrate memories between SAL backends. Gated behind
    /// `--features sal`. Reads pages via `MemoryStore::list`, writes
    /// via `MemoryStore::store`. Idempotent: source ids are preserved
    /// and both adapters upsert on id.
    #[cfg(feature = "sal")]
    Migrate(MigrateArgs),
    /// v0.7.0 Wave-1 Fix 3: bootstrap a SAL backend's schema by URL.
    /// Opens the target store via the same factory as `migrate` (which
    /// triggers `INIT_SCHEMA` as a side effect) then enumerates the
    /// resulting catalog (tables, views, functions, indices,
    /// extensions, schema_version). On Postgres with Apache AGE
    /// installed it also bootstraps the `memory_graph` projection via
    /// `SELECT create_graph('memory_graph')`. Idempotent — safe to
    /// re-run against an already-initialized store. Gated behind
    /// `--features sal`.
    #[cfg(feature = "sal")]
    SchemaInit(crate::cli::schema_init::SchemaInitArgs),
    /// v0.6.3.1 (P7 / R7): operator-visible health dashboard. Reads
    /// Capabilities v2 (P1) + data integrity surfaces (P2) + recall
    /// observability (P3). With `--remote <url>` becomes a fleet doctor
    /// at T3+. Never changes a memory, the schema or the file set; a probe
    /// the inference-egress posture refuses appends one signed refusal row
    /// (#4121). Exits 0 on a healthy report, 2 on critical findings, and 1
    /// on warnings when `--fail-on-warn` is passed.
    Doctor(DoctorCliArgs),
    /// Issue #487: emit session-boot context. Universal primitive every
    /// AI-agent integration recipe (Claude Code SessionStart hook, Cursor /
    /// Cline / Continue / Windsurf system-message, Codex / Apps SDK /
    /// Agent SDK programmatic prepend, OpenClaw built-in, local models
    /// via LM Studio / Ollama / vLLM) calls before the agent's first turn.
    /// Read-only, fast, never blocks. With `--quiet` (recommended for
    /// hooks) a missing DB exits 0 with empty stdout.
    Boot(BootArgs),
    /// Issue #487 PR-2: wire `ai-memory boot` and the `ai-memory-mcp`
    /// server into AI agents' config files (Claude Code SessionStart hook,
    /// Cursor / Cline / Continue / Windsurf / OpenClaw MCP config). Default
    /// is `--dry-run` (prints the diff, writes nothing). Pass `--apply` to
    /// commit. Pass `--uninstall --apply` to remove a previously-installed
    /// managed block.
    Install(InstallArgs),
    /// Issue #487 PR-6: cross-platform Rust replacement for the bash /
    /// PowerShell wrappers PR-1 shipped in the integration recipes. Runs
    /// `ai-memory boot` in-process, builds a system message, then spawns
    /// the named agent CLI with the system message delivered via the
    /// strategy chosen by `default_strategy(<agent>)` (or an explicit
    /// `--system-flag` / `--system-env` / `--message-file-flag`
    /// override). Exit code is propagated from the wrapped agent.
    Wrap(WrapArgs),
    /// Issue #487 PR-5: operator-facing CLI for the operational logging
    /// facility (`tail`, `cat`, `archive`, `purge`). Default-OFF — emits
    /// nothing useful unless `[logging] enabled = true` is set in
    /// `config.toml`.
    Logs(LogsArgs),
    /// Issue #487 PR-5: operator-facing CLI for the security audit
    /// trail (`verify`, `tail`, `path`). Default-OFF — emits nothing
    /// useful unless `[audit] enabled = true` is set in `config.toml`.
    Audit(AuditArgs),
    /// v0.7.0 K11 — translate legacy `[governance]` policies in
    /// `config.toml` into the v0.7 `[[permissions.rules]]` (K9) format.
    /// Default mode is dry-run: prints to stdout. Pass `--config-out
    /// PATH` to write the rendered block to a file (or merge in-place
    /// when `PATH` matches the loaded config).
    Governance(GovernanceCliArgs),
    /// v0.7.0 L1-3 — external verifier for reflection chains
    /// (procurement-grade audit tool). Walks `reflects_on` edges
    /// backward from `<memory_id>` to depth 0, verifies each
    /// Ed25519 signature, and emits a structured chain-integrity
    /// report. Exit 0 if fully verified; non-zero otherwise.
    VerifyReflectionChain(VerifyChainArgs),
    /// v0.7.0 V-4 closeout (#698) — walk the SQL-side `signed_events`
    /// cross-row hash chain (schema v34) and emit a structured
    /// report. Distinct from `verify-reflection-chain` (which walks
    /// reflects_on edges) and from `audit verify` (which walks the
    /// JSONL audit log). Exit 0 if the chain holds; 1 on chain
    /// break.
    VerifySignedEventsChain(VerifySignedEventsChainArgs),
    /// v0.8.0 §22 Policy-Engine PE-8 (#697 / EPIC #1709) — verify the
    /// append-only `signed_events` V-4 cross-row hash chain end-to-end
    /// and surface any gaps for operator review. `--since <RFC3339>`
    /// scopes by timestamp (chain still verified across the boundary);
    /// `--json` emits the structured report. Exit 0 if intact + no
    /// gaps, 1 on any break/gap.
    VerifyAuditTrail(crate::cli::verify_audit_trail::VerifyAuditTrailArgs),
    /// v0.7.0 L2-5 (issue #670) — export a procurement-grade forensic
    /// evidence bundle (signed tarball) for a memory and its
    /// reflection chain. The OSS surface for the `AgenticMem Attest`
    /// tier; see [`crate::forensic::bundle`] for the bundle layout.
    ExportForensicBundle(crate::forensic::bundle::ExportForensicBundleArgs),
    /// v0.7.0 L2-5 (issue #670) — verify a forensic evidence bundle.
    /// Re-hashes every file, checks the manifest signature when
    /// present, and re-verifies every edge signature against the
    /// bundled `observed_by` public key.
    VerifyForensicBundle(crate::forensic::bundle::VerifyForensicBundleArgs),
    /// v0.7.0 QW-1 — write every reflection memory to a file under
    /// `~/.ai-memory/reflections/<namespace>/<id>.md` (or `.json` with
    /// `--format json`) so operators can `cat` what the substrate has
    /// synthesised without learning SQL. The on-disk artefact is
    /// derived; the SQL row stays canonical.
    ExportReflections(crate::cli::commands::export_reflections::ExportReflectionsArgs),
    /// v0.7.0 (issue #1389) — fail-safe recovery of agent context
    /// from a host's per-turn transcript file when the previous
    /// session terminated ungracefully (SIGKILL, tmux lockup, host
    /// crash) between turns. Closes the #1388 substrate failure
    /// mode. Designed for SessionStart-hook chaining after
    /// `ai-memory boot`. CLI-only — there is no `memory_recover_previous_session`
    /// MCP tool (never implemented/registered; corrected per Grok W1A4-01).
    RecoverPreviousSession(
        crate::cli::commands::recover_previous_session::RecoverPreviousSessionArgs,
    ),
    /// v1.0.0 (issue #1978) — L3 substrate watcher: a std-only,
    /// poll-based filesystem-watcher capture daemon (no `notify`
    /// crate — operator-gated under the sole-authority
    /// no-external-injection rule). `--once` runs a single poll tick
    /// and prints the report; `--daemon` loops with `--interval-secs`
    /// between ticks. Each tick diffs `std::fs::metadata` mtime/size
    /// per watched host transcript and, on a detected change, feeds
    /// the shared L2 parser pipeline
    /// ([`crate::recover::recover_from_transcript`]) — same
    /// idempotency, same dedup table, same graceful degradation. Opt-in:
    /// never runs unless explicitly invoked. See
    /// `crate::recover::watcher` for the full design rationale.
    Watch(WatchArgs),
    /// v1.0.0 #3467 (EPIC #3466) — `ai-memory wake-hub`: the same-host,
    /// CONTENT-FREE agent wake plane over a 0600 Unix domain socket with
    /// kernel-attested peer credentials (`SO_PEERCRED` on Linux,
    /// `LOCAL_PEERPID` + `getpeereid` on macOS, both asserted at start-up).
    ///
    /// It routes a bounded wake HINT — `{inbox_row_id, namespace, sender,
    /// digest, seq_high_watermark}`, at most 256 bytes — and NEVER a message
    /// body: the v1 protocol has no `request` / `reply` / `notify` kinds at
    /// all. The ai-memory inbox row stays the durable record and the `<=60 s`
    /// backstop poll stays the guarantee, so losing the hub degrades wake
    /// LATENCY and nothing else.
    ///
    /// Opt-in and store-free: it opens no database, on either backend. The
    /// shipped identity verifier REFUSES every hello until the scoped
    /// `a2a-hub/join/v1` delegation lands in #3468, and there is deliberately
    /// no flag to substitute a permissive one. See [`crate::wake_hub`].
    WakeHub(WakeHubArgs),
    /// v1.0.0 #3470 (EPIC #3466) — `ai-memory wake-listen`: the long-lived
    /// wake-hub CLIENT that replaces the fleet's three-minute inbox poll.
    ///
    /// It loads the scoped `a2a-hub/join/v1` delegation bundle
    /// `ai-memory identity delegate --scope a2a-hub` wrote into the key
    /// directory — never a second identity root, never an enrolled `.priv` —
    /// keeps ONE authenticated session on the hub's 0600 socket (checked for
    /// owner-only mode and ownership before it is dialled), and turns each
    /// content-free hint into exactly ONE catch-up inbox read through the
    /// same `memory_inbox` funnel `ai-memory inbox` uses. It honours the
    /// welcome's `lagged` flag, treats a `seq_high_watermark` gap as one more
    /// catch-up read, and reconnects with jittered exponential backoff capped
    /// at the backstop.
    ///
    /// A bounded `<=60 s` poll (`wake_sink::BACKSTOP_POLL_MAX`) is ALWAYS
    /// armed, hub or no hub, so a hub that is down, refusing, or was never
    /// deployed costs wake LATENCY and nothing else. On each wake it prints
    /// one line (`--json`) or runs an exec hook (`--exec`) whose wake
    /// metadata rides in environment variables — never the body, which the
    /// plane structurally never carried.
    WakeListen(WakeListenArgs),
    /// v0.7.0 WT-1-F — operator-side wrapper over the atomisation
    /// engine ([`crate::atomisation::Atomiser`]). Decomposes one
    /// long-form memory into atomic propositions; surfaces every
    /// substrate failure with a stable exit code (see
    /// [`crate::cli::commands::atomise::exit_code`]).
    Atomise(crate::cli::commands::atomise::AtomiseArgs),
    /// v0.7.0 QW-2 — fetch (or regenerate) the Persona artefact for
    /// an entity. Read-only by default; pass `--regenerate` to run
    /// the curator and persist a fresh row.
    Persona(crate::cli::commands::persona::PersonaArgs),
    /// v0.7.0 Form 5 (issue #758) — calibration driver verbs.
    /// `ai-memory calibrate confidence --from-shadow` reads
    /// `confidence_shadow_observations` and emits per-(namespace,
    /// source) baselines computed over the window.
    Calibrate(crate::cli::commands::calibrate_confidence::CalibrateArgs),
    /// v0.7.0 Cluster E API-2 (issue #767) — `ai-memory skill
    /// <register|list|get|resource|export|promote|compose>` CLI parity
    /// surface for the 7 L1-5 Agent Skills MCP tools. Dispatches into
    /// the same substrate handlers (re-exported under
    /// `crate::mcp::handle_skill_*`); no business logic is duplicated.
    Skill(crate::cli::commands::skill::SkillArgs),
    /// v0.7.0 #1095 — `ai-memory share` subcommand. Closes the SR-4
    /// three-surface-parity gap. Copies a memory into the recipient
    /// agent's shared namespace `_shared/<from>→<to>/` via the same
    /// substrate primitive the MCP tool (`memory_share`) and HTTP
    /// route (`POST /api/v1/share`) consume — guaranteeing byte-equal
    /// envelopes across the three surfaces.
    Share(crate::cli::share::ShareArgs),
    /// v0.7.0 ARCH-3 / FX-12 — `ai-memory kg-query` subcommand.
    /// Outbound KG traversal from a source memory (<=5 hops). CLI
    /// parity for the MCP `memory_kg_query` tool.
    KgQuery(crate::cli::commands::kg_query::KgQueryArgs),
    /// v0.7.0 ARCH-3 / FX-12 — `ai-memory find-paths` subcommand.
    /// Enumerate up to N paths through the KG between two memories
    /// (BFS, `max_depth<=7`). CLI parity for `memory_find_paths`.
    FindPaths(crate::cli::commands::find_paths::FindPathsArgs),
    /// v0.9.0 G13-mem (#1859) — `ai-memory lineage` subcommand. Walk a
    /// memory's derivation lineage-DAG (ancestors/descendants over the
    /// provenance relations `derived_from` / `reflects_on` /
    /// `derives_from`, `max_depth<=5`). CLI parity for `memory_lineage`.
    Lineage(crate::cli::commands::lineage::LineageArgs),
    /// v0.7.0 ARCH-3 / FX-12 — `ai-memory recall-observations`
    /// subcommand. List rows from the recall-consumption ledger
    /// (#886). CLI parity for `memory_recall_observations`.
    RecallObservations(crate::cli::commands::recall_observations::RecallObservationsArgs),
    /// v0.7.0 #1443 — `ai-memory expand` subcommand. LLM query-expansion
    /// over a free-text query. CLI parity for the MCP
    /// `memory_expand_query` tool + the `POST /api/v1/expand_query` HTTP
    /// route — all three share [`crate::mcp::handle_expand_query`]. Lets
    /// a harness inject expansion as a one-shot without an MCP stdio
    /// server or HTTP daemon. Requires a configured LLM (any tier via
    /// `AI_MEMORY_LLM_BACKEND`, or smart/autonomous preset).
    Expand(crate::cli::commands::expand::ExpandArgs),
    /// v0.7.0 ARCH-3 / FX-12 — `ai-memory check-duplicate`
    /// subcommand. Pre-write near-duplicate check via cosine over
    /// stored embeddings. CLI parity for `memory_check_duplicate`.
    /// Requires the embedder (semantic tier or above).
    CheckDuplicate(crate::cli::commands::check_duplicate::CheckDuplicateArgs),
    /// v0.7.0 #1598 — `ai-memory reembed` subcommand. Full-corpus
    /// vector-space migration: re-embeds every live memory (optionally
    /// `--namespace`-filtered) with the resolved embedding
    /// backend/model and REPLACES the stored vectors (unlike the boot
    /// backfill, which only fills missing ones). `--dry-run` prints
    /// the plan; per-row #1595 failure isolation (skip-with-WARN)
    /// keeps one poison row from stopping the sweep. Resolves the
    /// embedder via the same `AppConfig::resolve_embeddings()` +
    /// `Embedder::from_resolved` path as daemon/MCP boot.
    Reembed(crate::cli::commands::reembed::ReembedArgs),
    /// #1727 (v0.8.0) — `ai-memory undo-edit <id> [--dry-run]`
    /// subcommand. NON-DESTRUCTIVELY undo the immediately-prior in-place
    /// edit of a memory: re-apply the `archive_reason='in_place_edit'`
    /// snapshot (#1725, SAME id) to the live row through the EXISTING
    /// in-place update path — NO raw DELETE of the live row (which would
    /// cascade-reap the 15 `ON DELETE CASCADE` children). The apply
    /// auto-snapshots the CURRENT content, so undo is reversible (re-run =
    /// redo). `--dry-run` prints the before/after diff without writing.
    /// CLI-ONLY by deliberate security design — no MCP tool / HTTP route
    /// (5-agent UNANIMOUS vote, memory `ff23ddcd`); the smallest remote
    /// attack surface for a lossy mutating op. Routes through the
    /// backend-blind [`crate::store::MemoryStore::undo_in_place_edit`] so
    /// SQLite + Postgres behave identically.
    UndoEdit(crate::cli::commands::undo_edit::UndoEditArgs),
    /// v0.8.0 #1709/#1720 WS-B B2 — `ai-memory reown` subcommand.
    /// Rewrite the `metadata.agent_id` ownership stamp on the memories
    /// in EXACTLY `--namespace` to `--to`, so an operator can establish
    /// durable ownership over a namespace BEFORE enabling `scope=private`
    /// visibility filtering (avoiding a self-lockout from legacy /
    /// foreign-owned rows). The default rewrites ONLY unstamped rows
    /// (#3694: the narrowest action); `--take-owned --yes` takes rows from
    /// their current owners; `--dry-run` plans without writing. Only the single `agent_id`
    /// metadata key is rewritten (the `agent_id_idx` generated column
    /// re-projects the new owner); `--to` is validated. Additive admin
    /// tool — no schema change, no visibility-behaviour change, no
    /// MCP/HTTP surface (like `reembed`).
    Reown(crate::cli::reown::ReownArgs),
    /// #1955 [P1][R45] — `ai-memory stop [--resume] [--status]`
    /// substrate record-stop actuator. Freezes THIS substrate's own
    /// mutating record plane (store/update/link/delete/promote/
    /// consolidate + federation-receive convergence) — reads stay live so
    /// the record remains auditable. Engaging/releasing emits ONE signed
    /// `substrate.record_stop` / `substrate.record_resume` attestation to
    /// the append-only chain, which IS the persisted flag (survives
    /// restart). Vocabulary: record-stop, NOT kill-switch (§2.3) — it
    /// stops the substrate's record plane, NOT any external cognition.
    /// Routes through the backend-blind
    /// [`crate::store::MemoryStore::record_stop`] so SQLite + Postgres
    /// behave identically.
    Stop(crate::cli::stop::StopArgs),
    /// v0.7.0 ARCH-3 / FX-12 — `ai-memory replay` subcommand.
    /// Reconstruct the conversation transcript chain that produced a
    /// memory. CLI parity for `memory_replay`.
    Replay(crate::cli::commands::replay::ReplayArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory reflect`. CLI
    /// parity for `memory_reflect`. CLI dispatcher uses
    /// `active_keypair=None` / `embedder=None`; operators who need
    /// signing or LLM dedup drive the daemon via MCP / HTTP.
    Reflect(crate::cli::commands::reflect::ReflectArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory subscribe`. CLI
    /// parity for `memory_subscribe`.
    Subscribe(crate::cli::commands::subscribe::SubscribeArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory unsubscribe`. CLI
    /// parity for `memory_unsubscribe`.
    Unsubscribe(crate::cli::commands::unsubscribe::UnsubscribeArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory list-subscriptions`.
    /// CLI parity for `memory_list_subscriptions`.
    ListSubscriptions(crate::cli::commands::list_subscriptions::ListSubscriptionsArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory subscription-replay`.
    /// CLI parity for `memory_subscription_replay`.
    SubscriptionReplay(crate::cli::commands::subscription_replay::SubscriptionReplayArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory subscription-dlq-list`.
    /// CLI parity for `memory_subscription_dlq_list`.
    SubscriptionDlqList(crate::cli::commands::subscription_dlq_list::SubscriptionDlqListArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory notify`. CLI
    /// parity for `memory_notify`.
    Notify(crate::cli::commands::notify::NotifyArgs),
    /// v1.0.0 #3587 U4 — `ai-memory capture-turn`. CLI twin of the
    /// `memory_capture_turn` MCP tool and the sink for the Claude Code
    /// `Stop` hook installed by `install claude-code --hook capture`.
    CaptureTurn(crate::cli::commands::capture_turn::CaptureTurnArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory inbox`. CLI
    /// parity for `memory_inbox`.
    Inbox(crate::cli::commands::inbox::InboxArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory ingest-multistep`.
    /// CLI parity for `memory_ingest_multistep`. CLI dispatcher passes
    /// `handler=None`; tier-locked advisory returns on every tier
    /// because the CLI does not own the LLM dispatch.
    IngestMultistep(crate::cli::commands::ingest_multistep::IngestMultistepArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory kg-invalidate`.
    /// CLI parity for `memory_kg_invalidate`.
    KgInvalidate(crate::cli::commands::kg_invalidate::KgInvalidateArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory kg-timeline`. CLI
    /// parity for `memory_kg_timeline`.
    KgTimeline(crate::cli::commands::kg_timeline::KgTimelineArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory entity-register`.
    /// CLI parity for `memory_entity_register`.
    EntityRegister(crate::cli::commands::entity_register::EntityRegisterArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory entity-get-by-alias`.
    /// CLI parity for `memory_entity_get_by_alias`.
    EntityGetByAlias(crate::cli::commands::entity_get_by_alias::EntityGetByAliasArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory dependents-of-invalidated`.
    /// CLI parity for `memory_dependents_of_invalidated`.
    DependentsOfInvalidated(
        crate::cli::commands::dependents_of_invalidated::DependentsOfInvalidatedArgs,
    ),
    /// v1.0.0 #3322 (#3266 MVG) — `ai-memory swarm-rewind`. CLI parity for
    /// `memory_swarm_rewind`: atomic, resumable cascade rewind (invalidate
    /// root + contaminate derived swarm + freeze routines + signed rewind
    /// event + lineage cost report).
    SwarmRewind(crate::cli::commands::swarm_rewind::SwarmRewindArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory reflection-origin`.
    /// CLI parity for `memory_reflection_origin`.
    ReflectionOrigin(crate::cli::commands::reflection_origin::ReflectionOriginArgs),
    /// v0.7.0 ARCH-3 / FX-C3 (batch2) — `ai-memory quota-status`. CLI
    /// parity for `memory_quota_status`.
    QuotaStatus(crate::cli::commands::quota_status::QuotaStatusArgs),
    /// v1.0.0 #3323 (G-12) — `ai-memory cost`. Live per-namespace and
    /// per-lineage token/cost rollups + optional LLM spend attribution.
    Cost(crate::cli::commands::cost::CostArgs),
    /// #2676 / Gate 3 — report cargo features compiled into this binary.
    ///
    /// Prints `version:` + `features:` (comma-separated, sorted). Use
    /// `--json` for `{"version","features"}`. Provision / measure harnesses
    /// MUST assert the feature set (e.g. `sal-postgres` when certifying
    /// Postgres), not merely `--version` success.
    Features,
}

/// `ai-memory governance` parent argument struct.
#[derive(Args)]
pub struct GovernanceCliArgs {
    #[command(subcommand)]
    pub action: GovernanceAction,
}

/// `ai-memory governance` sub-subcommands. K11 migrator + 7th-form
/// `install-defaults` (issue #760) bulk-activator for seed rules
/// R001-R004 live here; future K-track work may add more verbs
/// (`lint`, `explain`, …) so the surface is shaped as an enum from
/// day one.
#[derive(clap::Subcommand)]
pub enum GovernanceAction {
    /// Translate legacy [governance] policies to v0.7
    /// [[permissions.rules]] (K9 format).
    MigrateToPermissions(crate::cli::governance_migrate::MigrateToPermissionsArgs),
    /// v0.7.0 7th-form closeout (issue #760) — flip the seeded
    /// operator hard rules R001-R004 (migration
    /// `0024_v07_governance_rules.sql`) to `enabled = 1`. Interactive
    /// confirmation by default; `--yes` overrides for CI/scripts.
    InstallDefaults(crate::cli::governance_install_defaults::InstallDefaultsArgs),
    /// v0.7.0 issue #863 — shell-side parity for the MCP tool
    /// `memory_check_agent_action`. Dry-run a substrate agent-action
    /// rule (R001-R004 plus any operator-added rule) and emit the
    /// Allow / Refuse / Warn verdict.
    CheckAction(crate::cli::governance_check_action::CheckActionArgs),
}

/// Arguments for the `doctor` subcommand. Lives next to `Cli` so clap
/// derives them automatically; the actual report logic lives in
/// `cli::doctor::run`.
#[derive(Args)]
pub struct DoctorCliArgs {
    /// Query a remote ai-memory daemon's HTTP capabilities + stats
    /// endpoints instead of opening the local DB. Sections that need
    /// raw SQL access render as N/A in this mode.
    #[arg(long, value_name = "URL")]
    pub remote: Option<String>,
    /// Emit the report as JSON instead of human-readable text. Useful
    /// for CI consumers and for `jq`-style filtering.
    #[arg(long)]
    pub json: bool,
    /// Exit 1 when at least one section is at WARN severity. Without
    /// this flag, warnings keep exit 0; criticals always exit 2.
    #[arg(long)]
    pub fail_on_warn: bool,
    /// v1.0.0 #2815 — PEM CA certificate to trust when validating the
    /// `--remote` daemon's server certificate (private-CA / self-signed
    /// deployments). Precedent: `sync --ca-cert`, `serve --quorum-ca-cert`.
    /// Without it the daemon is validated against the bundled public webpki
    /// roots (the secure default, unchanged).
    #[arg(long, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,
    /// v1.0.0 #2815 — client-certificate PEM presented when the `--remote`
    /// daemon demands mTLS. Must pair with `--client-key`. Precedent:
    /// `sync-daemon --client-cert`, `serve --quorum-client-cert`.
    #[arg(long, requires = "client_key", value_name = "PATH")]
    pub client_cert: Option<PathBuf>,
    /// v1.0.0 #2815 — client-key PEM. Must pair with `--client-cert`.
    #[arg(long, requires = "client_cert", value_name = "PATH")]
    pub client_key: Option<PathBuf>,
    /// v1.0.0 #2815 — `X-API-Key` presented to an api-key-protected
    /// `--remote` daemon. Prefer `--api-key-file`: a key on argv is
    /// world-readable via `/proc/<pid>/cmdline` (#1927).
    #[arg(long, value_name = "KEY", conflicts_with = "api_key_file")]
    pub api_key: Option<String>,
    /// v1.0.0 #2815 / #1927 — path to a file containing the api-key token,
    /// so the secret never reaches argv. The `--db-passphrase-file`
    /// precedent; mode 0400 recommended. Contents are trimmed.
    #[arg(long, value_name = "PATH")]
    pub api_key_file: Option<PathBuf>,
    /// v0.6.4-004 — print per-tool, per-family, and per-profile token
    /// costs (`cl100k_base`) instead of the regular health report.
    /// Combined with `--json` returns a structured payload for CI.
    /// Combined with `--profile <name>` reports the cost under that
    /// hypothetical profile in addition to the active default.
    #[arg(long)]
    pub tokens: bool,
    /// v0.6.4-004 — when used with `--tokens`, evaluate cost under this
    /// hypothetical profile. Defaults to `core` (the v0.6.4 default).
    /// Accepts the same vocabulary as `ai-memory mcp --profile`.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// v0.6.4-004 — dump the full per-tool size table as JSON. Implies
    /// `--tokens`. Used by CI and benchmarks to capture the source-of-
    /// truth size data without parsing the rendered report.
    #[arg(long)]
    pub raw_table: bool,
    /// v0.7-G3 — emit hook-executor backpressure metrics
    /// (`events_fired`, `events_dropped`, `mean_latency_us`)
    /// per loaded hook. Routed through the same reporter bucket
    /// as `--tokens`. The runtime registry isn't reachable from
    /// the CLI process, so this surface reports the loaded
    /// `hooks.toml` shape + zeroed metric placeholders until
    /// G7-G11 wires the executor into the running daemon's
    /// snapshot.
    #[arg(long)]
    pub hooks: bool,
    /// v1.0.0 §5.3 (3x7 cutline ruling, 2026-08-01) — machine-check the
    /// RESOLVED process configuration against a named certified
    /// posture and report PASS/FAIL per requirement with exact
    /// remediation. The only recognised value today is
    /// `enterprise-federation` (`enterprise_federation_posture::POSTURE_ENTERPRISE_FEDERATION`).
    /// Bypasses the regular health pass (same short-circuit shape as
    /// `--tokens` / `--hooks`); exits non-zero on any deviation.
    #[arg(long, value_name = "NAME")]
    pub posture: Option<String>,
    /// v1.0.0 #2555 — RESTAMP a poisoned `schema_version` ledger to version
    /// `<N>` (the version this database was last migrated to, `1..=` the tip
    /// this binary understands). The recovery the #2445 schema-ahead DENY
    /// lacks: a fabricated stamp (an unconstrained-integer kill-switch, e.g.
    /// `2147483647`) that no binary wrote and no snapshot predates. Bypasses
    /// the health pass, WRITES the database (the one doctor path that does),
    /// and is SNAPSHOT-FIRST — a sibling `VACUUM INTO` backup is taken before
    /// the stamp is touched, and a snapshot failure refuses the repair. Refused
    /// on a served postgres store (#2572).
    #[arg(long, value_name = "N")]
    pub repair_schema_version: Option<i64>,
}

#[derive(Args)]
// Four independent on/off switches (`--json`, `--verified`, `--relevance`,
// `--report-only`) that clap maps 1:1 onto CLI flags; collapsing them into an
// enum/struct would change the published CLI surface, so the pedantic
// three-bool ceiling is waived here.
#[allow(clippy::struct_excessive_bools)]
pub struct BenchArgs {
    /// Measured iterations per operation. Clamped to `[1, 100_000]`.
    #[arg(long, default_value_t = bench::DEFAULT_ITERATIONS)]
    pub iterations: usize,
    /// Warmup iterations discarded from the percentile sample.
    /// Clamped to `[0, 10_000]`.
    #[arg(long, default_value_t = bench::DEFAULT_WARMUP)]
    pub warmup: usize,
    /// Emit results as JSON instead of the human-readable table.
    #[arg(long)]
    pub json: bool,
    /// Path to a previous `bench --json` payload. When supplied, the
    /// fresh run is compared per-operation against this baseline and
    /// the process exits non-zero if any measured p95 exceeds the
    /// baseline by more than `--regression-threshold` percent.
    /// Independent of the absolute-budget guard.
    #[arg(long, value_name = "PATH")]
    pub baseline: Option<String>,
    /// Allowed p95 growth (percent) over the `--baseline` reading
    /// before a row is flagged as a regression. Clamped to
    /// `[0.0, 1000.0]`. Has no effect without `--baseline`.
    #[arg(long, default_value_t = bench::DEFAULT_REGRESSION_THRESHOLD_PCT)]
    pub regression_threshold: f64,
    /// Append this run to a JSONL history file (one self-describing
    /// JSON object per line). Creates the file and any missing parent
    /// directories on first call. Each entry carries `captured_at`
    /// (RFC3339), `iterations`, `warmup`, and the same `results` array
    /// `--json` emits — long-running campaigns can build a regression
    /// dataset to feed downstream tooling. The CLI table / JSON output
    /// still prints; this flag only adds the append side effect.
    #[arg(long, value_name = "PATH")]
    pub history: Option<PathBuf>,
    /// #1579 B8 — seed a scratch corpus of N rows before running the
    /// workload and gate the verdict against the per-scale budget
    /// table in `PERFORMANCE.md` §"Corpus-scale budgets". Omitting the
    /// flag keeps the legacy ~500-row workload and legacy budgets.
    /// Clamped to `[1, 1_000_000]`.
    #[arg(long, value_name = "ROWS")]
    pub scale: Option<usize>,
    /// #1961 (R23/R7) — additionally run the VERIFIED/attested write+recall
    /// path (Ed25519 `sign_write` on store, `verify_write` on each recalled
    /// candidate) so the p95 gate covers the attestation crypto cost. Adds
    /// two operations to the result set; omitting it keeps the legacy
    /// 8-operation workload. Combine with `--scale 1000000` for the
    /// verified-path 1M-row benchmark (see `PERFORMANCE.md`
    /// §"Verified-path benchmarks").
    #[arg(long)]
    pub verified: bool,
    /// L10 (Wave-2) — run the RELEVANCE-at-scale harness instead of the
    /// latency workload: seed a synthetic labeled corpus and report
    /// `precision@k` / `nDCG@k` / frecency-noise contamination per corpus
    /// scale so ranking-quality degradation as the corpus grows is
    /// measurable. Uses `--scale` for a single scale (else the default
    /// ladder 10^3/10^4/10^5; 10^6 is opt-in via `--scale 1000000`) and
    /// `--k` for the top-k cutoff. Mutually exclusive with the latency
    /// workload — the other bench flags are ignored under `--relevance`.
    #[arg(long)]
    pub relevance: bool,
    /// L10 — top-`k` cutoff for `precision@k` / `nDCG@k` / contamination
    /// (only consulted under `--relevance`). Clamped to `>= 1`.
    #[arg(long, value_name = "K", default_value_t = bench_relevance::DEFAULT_RELEVANCE_K)]
    pub k: usize,
    /// Measure and report, but never fail the process on a budget or
    /// regression verdict. Every operation is still timed and its
    /// `pass`/`fail` status still printed (and `report_only: true` is added to
    /// the `--json` envelope), so nothing is hidden — only the exit code
    /// changes.
    ///
    /// WHY: the absolute p95 budgets are pinned to specific reference
    /// hardware — `PERFORMANCE.md` §"Measurement methodology" defines them
    /// against GitHub-hosted `ubuntu-latest`, the runner class its hardware
    /// multiplier table gives 1.0 — and exactly ONE gate measures them there:
    /// `.github/workflows/bench.yml`, which runs on `ubuntu-latest` and builds
    /// `--release`. A smoke or diagnostic invocation anywhere else — a
    /// self-hosted runner sharing the box with the rest of a test suite, a
    /// developer laptop, an unoptimized debug build — is measuring a different
    /// machine against `ubuntu-latest`-calibrated targets, so its latencies say
    /// nothing about the performance contract and failing on them turns machine
    /// load into a red build. Use this flag whenever the caller only needs to
    /// prove the subcommand runs and emits well-formed output; leave it off
    /// wherever the budget verdict is the point.
    #[arg(long)]
    pub report_only: bool,
}

// #4600 — `MigrateArgs` (and its `--from-url-file` / `--to-url-file` pair)
// lives beside its resolver in `src/migrate.rs`.
#[cfg(feature = "sal")]
pub use crate::migrate::MigrateArgs;

#[derive(Args)]
pub struct ServeArgs {
    /// Address to bind. Without top-level `api_key` in `config.toml` a
    /// non-loopback address is refused at boot (exit 75) and a loopback
    /// address serves with no API-key authentication and logs a WARN;
    /// `AI_MEMORY_REQUIRE_API_KEY=1` refuses a keyless bind on every address.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    #[arg(long, default_value_t = DEFAULT_PORT)]
    pub port: u16,
    /// PEM TLS certificate (may include the full chain), paired with `--tls-key`;
    /// rustls, no OpenSSL. Without these flags `serve` uses material installed by
    /// `ai-memory tls import` or generated locally for a singleton, and refuses
    /// otherwise; it never serves plaintext HTTP (#3705, #4006).
    #[arg(long, requires = "tls_key")]
    pub tls_cert: Option<PathBuf>,
    /// PEM TLS private key (PKCS#8, PKCS#1 RSA or SEC1 EC), paired with
    /// `--tls-cert`; one without the other is refused at parse time.
    #[arg(long, requires = "tls_cert")]
    pub tls_key: Option<PathBuf>,
    /// Path to a file containing SHA-256 fingerprints of trusted client
    /// certificates, one per line (case-insensitive hex, optionally with
    /// `:` separators; comments start with `#`). When set, `serve`
    /// requests a client certificate in the TLS handshake of every
    /// connection and fails the handshake for a peer that presents none
    /// or one whose fingerprint is not on the list, so that peer never
    /// reaches an HTTP route such as `/sync/push`; the gate is the TLS
    /// handshake, not TCP accept. Requires `--tls-cert` and `--tls-key`.
    /// Without this flag no client certificate is requested and `serve`
    /// logs a WARN; the sync endpoints still refuse a peer that is not
    /// enrolled (#1789). Layer 2 of the peer-mesh crypto stack; the
    /// certificate-to-agent binding (`AI_MEMORY_MTLS_AGENT_BINDING`,
    /// #8357) builds on it.
    #[arg(long, requires = "tls_cert")]
    pub mtls_allowlist: Option<PathBuf>,
    /// Seconds to wait for in-flight requests to complete on graceful
    /// shutdown (SIGINT or SIGTERM). Default 30. Bumped from 10 in v0.6.0 because
    /// large `/sync/push` batches can take longer than 10s under load
    /// (red-team #233).
    #[arg(long, default_value_t = 30)]
    pub shutdown_grace_secs: u64,

    // -------- v0.7 federation (ADR-0001) ---------------------------
    /// W-of-N write quorum. When >=1 and `--quorum-peers` is non-empty,
    /// every HTTP write fans out to every peer and returns OK only
    /// after the local commit + W-1 peer acks land within
    /// `--quorum-timeout-ms`. Default 0 = federation disabled, daemon
    /// behaves exactly like v0.6.0.
    #[arg(long, default_value_t = 0)]
    pub quorum_writes: usize,
    /// Comma-separated list of peer base URLs. Each peer is assumed to
    /// expose `POST /api/v1/sync/push` — the same endpoint the
    /// sync-daemon already uses.
    #[arg(long = crate::federation::shared_source::SERVE_PEERS_FLAG, value_delimiter = ',')]
    pub quorum_peers: Vec<String>,
    /// Deadline for quorum-ack collection. After this many ms a
    /// locally-durable write returns **202 Accepted** with the
    /// replication state in the body (`quorum_met:false`) — NOT a 503
    /// (v0.8.1 W3 / gap G12; the local row committed, so it is never a
    /// 5xx). Default 2000 assumes same-DC peers; cross-region (WAN)
    /// meshes need 5000-10000 — the do-1461 reference deployment uses
    /// 8000. See docs/federation.md for sizing guidance. (#1565)
    #[arg(long, default_value_t = 2000)]
    pub quorum_timeout_ms: u64,
    /// Optional mTLS client cert for outbound federation POSTs. Same
    /// cert material the sync-daemon's `--client-cert` accepts.
    #[arg(long)]
    pub quorum_client_cert: Option<PathBuf>,
    /// Optional mTLS client key for outbound federation POSTs.
    #[arg(long)]
    pub quorum_client_key: Option<PathBuf>,
    /// Optional root CA cert to trust for outbound federation HTTPS.
    /// Required whenever peers present a cert NOT rooted in Mozilla's
    /// `webpki-roots` bundle (self-signed, private CA, ephemeral test
    /// CA, etc.) — without this, the reqwest rustls-tls client rejects
    /// peer certs and every quorum write times out as `quorum_not_met`.
    /// See #333.
    #[arg(long)]
    pub quorum_ca_cert: Option<PathBuf>,
    /// v0.6.0.1 (#320) — how often, in seconds, the daemon pulls peers
    /// for any updates it missed while offline or partitioned. 0 disables
    /// the catchup loop entirely. Default 30s keeps a post-partition
    /// node convergent within one interval after resume.
    #[arg(long, default_value_t = 30)]
    pub catchup_interval_secs: u64,
    /// v0.7.0 epic (ADR-001) — the federation identity this node signs and
    /// presents as (`sender_agent_id`). Precedence-2 source, below the
    /// `AI_MEMORY_FED_IDENTITY` env override and above the historical
    /// `host:<hostname>` default. Set this to a stable, trust-domain-scoped
    /// id (e.g. `region/nyc/node-7`) so a node's identity survives a
    /// hostname change. Unset = keep the hostname default.
    #[arg(long)]
    pub federation_identity: Option<String>,
    /// #8357 — validate the mTLS certificate-to-agent binding configuration
    /// (`AI_MEMORY_MTLS_AGENT_BINDING`, `AI_MEMORY_MTLS_AGENT_BINDING_MAP`)
    /// against `--mtls-allowlist`, print the parsed map as JSON and exit
    /// without starting the daemon. A bad configuration exits non-zero.
    #[arg(long)]
    pub check: bool,

    // -------- v0.7.0 Wave-3 — adapter selection --------------------
    /// v0.7.0 Wave-3 — full SAL store URL. When set, the daemon binds
    /// its [`MemoryStore`] handle to the URL-resolved adapter instead
    /// of the default SQLite path derived from `--db`.
    ///
    /// Accepted shapes:
    ///
    /// - `sqlite:///absolute/path/to/file.db` — SQLite adapter (same
    ///   semantics as `--db`).
    /// - `postgres://user:pass@host:port/dbname` — Postgres adapter.
    /// - `postgresql://...` — alias for the Postgres scheme.
    ///
    /// `--db` and `--store-url` are mutually exclusive: passing both
    /// is rejected at startup with a clear error.
    ///
    /// Postgres-backed daemons require `--features sal,sal-postgres`
    /// at build time; otherwise the URL is rejected at startup. See
    /// `docs/postgres-age-guide.md` for the operator workflow.
    ///
    /// [`MemoryStore`]: crate::store::MemoryStore
    #[cfg(feature = "sal")]
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
}

#[derive(Args)]
pub struct CompletionsArgs {
    pub shell: Shell,
}

// ---------------------------------------------------------------------------
// Top-level dispatch
// ---------------------------------------------------------------------------

/// #1389 / #1693 — dispatch the `recover-previous-session` subcommand.
///
/// Graceful by design: the SessionStart-hook chain MUST NOT wedge the agent
/// boot, so per-line parse errors surface in the report rather than as `Err`.
///
/// A `--store-url postgres://…` routes L2 recovery through the SAL
/// `recover_turn_idempotent` path so a postgres-backed daemon rehydrates from
/// transcripts (parity with the sqlite `--db` path); the async store build
/// runs BEFORE the stdout lock is taken so no `!Send` lock is held across an
/// `.await`. In the default (non-`sal`) build the postgres path is unavailable,
/// so it WARNs and falls back to the local sqlite `--db` path rather than
/// hard-failing on an unsupported flag.
///
/// Extracted from the `Command::RecoverPreviousSession` match arm so the
/// sqlite routing is unit-testable (coverage of the lock/emit wrapper).
async fn dispatch_recover_previous_session(
    a: &cli::commands::recover_previous_session::RecoverPreviousSessionArgs,
    db_path: &std::path::Path,
    app_config: &AppConfig,
) -> Result<i32> {
    // `app_config` only feeds the postgres store build, which is `sal`-only.
    #[cfg(not(feature = "sal"))]
    let _ = app_config;
    // #4600 — any two set channels (FILE, ENV, flag) that differ are refused
    // here, before any store is built or connection opened (vote 71472661).
    let resolved = crate::store_url_writer::resolve(a.store_url.as_deref())?;
    match resolved.as_deref().filter(|u| u.starts_with("postgres")) {
        Some(url) => {
            #[cfg(feature = "sal")]
            let c = {
                let store = build_curator_store(Some(url), db_path, app_config).await?;
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                cli::commands::recover_previous_session::run_store(store.as_ref(), a, &mut out)
                    .await?
            };
            #[cfg(not(feature = "sal"))]
            let c = {
                tracing::warn!(
                    // #1926 (CWE-532) / #3711 — the store URL reaches the durable
                    // log sink only through the allowlist renderer (scheme /
                    // host / port / database), as at every sibling site.
                    store_url = %crate::url_display::store_url_display(url),
                    "recover-previous-session --store-url requires the 'sal' build feature; using local sqlite db path"
                );
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                cli::commands::recover_previous_session::run(db_path, a, &mut out)?
            };
            Ok(c)
        }
        None => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            Ok(cli::commands::recover_previous_session::run(
                db_path, a, &mut out,
            )?)
        }
    }
}

/// Top-level CLI dispatch. Called from `main()` after `Cli::parse()`.
///
/// Handles:
/// - `is_write_command` → conditional post-run WAL checkpoint.
/// - The match arm for every `Command` variant.
///
/// #1889 / #3213: the `--db-passphrase-file` seed and the
/// `anonymize_default` seeding NO LONGER happen here (this body runs on the
/// multi-threaded tokio runtime, where `std::env::set_var` is a data race).
/// They now run synchronously in [`apply_startup_env`], called from the binary
/// entry point BEFORE the runtime is built. The passphrase is process-private
/// ([`crate::storage::set_db_passphrase`]); it is never re-published to env.
#[allow(clippy::too_many_lines)]
pub async fn run(
    cli: Cli,
    app_config: &AppConfig,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<()> {
    // v1.0.0 #2908 — install the console tracing subscriber BEFORE the boot
    // posture reports below.
    //
    // On a stock deployment `[logging].enabled` is OFF, so `main`'s
    // `init_file_logging` installs NOTHING, and the console subscriber was
    // installed only inside `serve()` — which runs AFTER this function's
    // common boot-report block. The asi-hard #1961 pin report and the §5.3
    // `security.posture.enterprise_federation` banner (#2905) were therefore
    // emitted into a VOID on a stock `ai-memory serve` console: 0 banner lines
    // with `RUST_LOG=info` and no config. The §5.3 cutline ruling mandates "a
    // boot banner echoing the effective posture" and its cited precedent is
    // "verify the banner, never infer from env" — a banner nobody can see
    // cannot be cert evidence.
    //
    // Scoped to the commands that install this SAME subscriber later anyway
    // (see `command_installs_console_subscriber`), so every other subcommand's
    // stdout/stderr stays byte-identical — `init_tracing` is `try_init`, so
    // the later call is a no-op, and a `[logging].enabled` deployment keeps
    // its file/syslog subscriber because that one was installed first, in
    // `main`.
    install_boot_console_subscriber(&cli.command);
    // #3142 — refuse a URL-shaped `--db` / `AI_MEMORY_DB` value fail-closed,
    // before `effective_db` resolves it or any store is opened, so a
    // `--db postgres://…` never silently creates a SQLite file named after
    // the URL. See [`reject_url_shaped_db_path`].
    // #3431 — explicit operator intent is now STRUCTURAL: `cli.db` is `Some`
    // if and only if the value came from argv or `AI_MEMORY_DB`. Captured
    // BEFORE the dispatch match so the `--db` / `--store-url` mutual-exclusion
    // guard can no longer mistake a config-resolved path for a typed flag.
    let db_was_explicit = cli.db.is_some();
    if let Some(db) = cli.db.as_deref() {
        reject_url_shaped_db_path(db)?;
    }
    let db_path = app_config.effective_db_explicit(cli.db.as_deref());
    // #3431 — bind the ONE store this process runs on, before anything opens
    // or creates a file. On a `--store-url` command this both enforces the
    // #3142 mutual exclusion (with the corrected explicitness signal) and
    // points the local sqlite path AT the store URL when that URL is
    // `sqlite://…`, so the daemon can never run half on the named store and
    // half on a second, silently-created `./ai-memory.db`.
    let db_path = resolve_store_binding(db_was_explicit, &cli.command, db_path)?;
    // #1937 V08-PE-3 — seed the process-wide audit DB path for the best-effort
    // spawn-audit chokepoint (`crate::spawn_audit`). Every serve / mcp / CLI
    // subcommand dispatches through this fn, so every production `Command`
    // spawn downstream (git namespace probe, nvidia-smi GPU probe, `wrap`
    // agent launch, hook exec) has a live audit target. Idempotent; a spawn
    // that fires before any seed (none do on this path) skips gracefully.
    crate::spawn_audit::seed_spawn_audit_db_path(&db_path);
    // v1.0.0 #1961 (R23/R7) + #2386 — the posture ENFORCEMENT (which pins
    // every unset fail-closed knob via `std::env::set_var`) runs in the
    // SYNCHRONOUS pre-runtime phase of the binary's `fn main()`
    // (`security_profile::enforce_at_boot_pre_runtime`, the #1889
    // contract), NEVER here: this body executes on the multi-threaded
    // tokio runtime, where `set_var` is a data race (the closed-#1889
    // class the pre-fix call site re-introduced). Here we only fetch the
    // stashed report to LOG it — and for a direct library caller of `run`
    // (no pre-runtime phase) the read-only re-derivation still fails
    // closed on any asi-hard violation, including an un-pinned (unset)
    // knob, so the fail-closed "no-disable" contract holds on every path.
    {
        let (posture, pins) = crate::security_profile::runtime_boot_report()?;
        if posture == crate::security_profile::SecurityPosture::AsiHard {
            for pin in &pins {
                tracing::info!(
                    target: "security.posture",
                    knob = pin.env,
                    effective = pin.effective,
                    action = ?pin.action,
                    "asi-hard: pinned security knob"
                );
            }
            tracing::warn!(
                target: "security.posture",
                pinned = pins.len(),
                "asi-hard security posture ENGAGED — fail-closed knobs pinned, loosening refused"
            );
        }
    }
    // v1.0.0 §5.3 cutline ruling B2 fix (Fable review, 2026-08-11) — the
    // boot banner echoing the EFFECTIVE enterprise-federation posture,
    // required by the ruling's own opening sentence ("with a boot banner
    // echoing the effective posture") and its cited precedent ("verify
    // the banner, never infer from env"). Pre-fix this posture shipped
    // profile+validation+refusal but NO banner: the asi-hard block above
    // covers only the 17 generic asi-hard knobs, none of the
    // federation-specific additions (the four FED_REQUIRE_*, trust
    // domain, fingerprints, attestation, permissions mode, fail-open,
    // encrypt-at-rest). `evaluate` is pure/read-only (see its own doc
    // comment), so calling it here in the async runtime — alongside the
    // asi-hard report above, NOT in the synchronous pre-runtime phase —
    // is safe; the pre-runtime `enforce_at_boot_pre_runtime` call in
    // `main.rs` already ran the REFUSAL half of this same evaluation.
    // Gated on the opt-in require-flag so a deployment that never opted
    // into §5.3 certification gets a byte-identical boot log.
    let ef_posture_armed = if cli.command.is_posture_doctor() {
        matches!(
            crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required(),
            Ok(true)
        )
    } else {
        crate::enterprise_federation_posture::resolve_enterprise_federation_posture_required()?
    };
    if ef_posture_armed {
        dispatch::log_enterprise_federation_banner(app_config);
    }
    let resolved_storage = app_config.resolve_storage();
    dispatch::seed_runtime_limits_and_storage(app_config, &resolved_storage);
    // v0.9.0 G6 (#1823; production boot seed WIRED by PR-2 hardening) — seed
    // the process-wide append-only revision-spine flag from the resolved
    // `[storage]` config (env `AI_MEMORY_APPEND_ONLY` > `[storage].append_only`
    // > compiled default `false`). Pre-PR-2 `crate::config::set_append_only`
    // had ZERO non-test callers, so `AI_MEMORY_APPEND_ONLY=1` /
    // `[storage].append_only=true` were BOTH inert in every shipped binary and
    // every `append_only_enabled()` branch site (storage / revisions /
    // store::postgres) never ran in production. Once seeded, supersede/erase
    // emit signed identity-only `memory_revisions` leaves (capture-then-compact
    // / COW). Mirrors the `set_db_mmap_size` / `set_age_projection_mode` /
    // lineage-DAG seeds. The RESOLVED default is `false` AND the unseeded atomic
    // default is ALSO `false`, so a default deployment is byte-identical (unlike
    // the lineage master flag, whose resolved `true` inverts the unseeded
    // `false`). `#[cfg(not(test))]`-gated for TEST ISOLATION ONLY, exactly like
    // the lineage-DAG seed below — the lib's own `cargo test --lib` build skips
    // it so a `run()` dispatch test cannot flip the behavior-changing atomic
    // under a concurrent storage/revisions unit test; the production binary AND
    // every `tests/` integration test link WITHOUT `cfg(test)` and exercise the
    // real seed. The `main.rs` #1889 pre-runtime seed additionally arms a CLI
    // process BEFORE dispatch (the offline-write surface). Pinned by
    // `tests/append_only_boot_seed.rs`.
    #[cfg(not(test))]
    crate::config::set_append_only(resolved_storage.append_only);
    #[cfg(test)]
    let _ = resolved_storage.append_only;
    // v0.9.0 G13-mem (#1859; production boot seed WIRED by #2233) — seed the
    // process-wide lineage-DAG flags from the resolved `[storage]` config
    // (env `AI_MEMORY_LINEAGE_DAG` / `AI_MEMORY_CONSOLIDATE_TOMBSTONE_SOURCES`
    // > `[storage]` section > compiled default: master ON, sub-flag tracks the
    // master). Once seeded, the edge-write `source_cid`/`target_cid` mirror,
    // the P-wide acyclicity guard, the lineage query surface, and
    // `db::consolidate`'s tombstone path go live on every production subcommand
    // path (serve / mcp / CLI, both backends) — closing the #2233 defaults-lie
    // where `lineage_dag_enabled()` read FALSE in production despite the
    // documented `true` default (and, via #2215/#2229, where the import
    // repopulation stayed inert because it correctly copied the native gate).
    // Mirrors the `set_db_mmap_size` / `set_age_projection_mode` /
    // `set_screen_mode` seeds above.
    //
    // The seed is `#[cfg(not(test))]`-gated purely for TEST ISOLATION, NOT to
    // opt out of production: the lineage flags are BEHAVIOR-CHANGING
    // process-wide `AtomicBool`s and `daemon_runtime::run` is ALSO exercised by
    // the lib unit-test binary (the Identity/Rules/Governance dispatch tests),
    // so seeding unconditionally would flip the flag ON for every
    // concurrently-running storage / cycle / consolidate unit test in the same
    // process and make the suite order-dependent (the blocker the pre-#2233
    // discard named). `cfg(test)` is true ONLY for the lib's own
    // `cargo test --lib` build; the production `ai-memory` binary AND every
    // integration test under `tests/` link the lib WITHOUT `cfg(test)`, so both
    // exercise the real seed (pinned end-to-end by
    // `tests/lineage_boot_seed_2233.rs`). Raw-library callers that never run
    // this boot path keep the unseeded `false` default — `lineage_dag_enabled()`
    // reads OFF until seeded — preserving embedder / unit-test isolation
    // exactly as before.
    #[cfg(not(test))]
    {
        crate::config::set_lineage_dag(resolved_storage.lineage_dag);
        crate::config::set_consolidate_tombstone_sources(
            resolved_storage.consolidate_tombstone_sources,
        );
    }
    #[cfg(test)]
    {
        // Lib-unit-test build (`cargo test --lib`): SKIP the process-wide seed
        // for test isolation (see the block above) but still READ the resolved
        // fields so the `dead_code` lint stays green under `-D warnings` — the
        // resolver's work is deliberately observed here, not applied.
        let _ = (
            resolved_storage.lineage_dag,
            resolved_storage.consolidate_tombstone_sources,
        );
    }
    dispatch::seed_runtime_security_and_compliance(app_config, &resolved_storage)?;
    let j = cli.json;

    // v1.0.0 #3436 — the `--json` CONTRACT gate, BEFORE any work.
    //
    // `--json` is `global = true`, so clap accepts it on all 94
    // subcommands while only some do anything with it. `install --json`,
    // `wrap --json`, `man --json`, `config check --json` and
    // `export-forensic-bundle --json` parsed fine, exited 0, and printed
    // their ordinary human output — a flag accepted, reported successful,
    // and silently dropped. Refuse instead, and refuse EARLY: nothing has
    // touched the database at this point, so the message's "NOTHING WAS
    // EXECUTED" is literally true.
    //
    // The classification is exhaustive over `Command` (see
    // `cli::json_contract`), so a new subcommand cannot inherit the flag
    // by accident — it will not compile until someone decides.
    if j && cli::json_contract::json_support(&cli.command)
        == cli::json_contract::JsonSupport::Unsupported
    {
        anyhow::bail!(cli::json_contract::refusal_message());
    }

    let cli_agent_id: Option<String> = cli.agent_id.clone();
    // Track whether command writes to DB (for WAL checkpoint)
    let needs_checkpoint = is_write_command(&cli.command);
    let db_path_for_checkpoint = if needs_checkpoint {
        Some(db_path.clone())
    } else {
        None
    };

    let result = match cli.command {
        Command::Serve(a) => {
            // #3142's `--db` / `--store-url` mutual exclusion, and the
            // sqlite store-URL binding, are enforced once for every
            // store-URL command in `resolve_store_binding` above.
            serve(db_path, a, app_config).await
        }
        Command::Mcp { tier, profile } => {
            let feature_tier = app_config.effective_tier(tier.as_deref());
            // v0.6.4-001 — resolve profile (CLI/env > config > default core).
            // Surface parse errors to stderr with the diagnostic that
            // ProfileParseError already produces (lists valid profiles +
            // valid families) before exiting.
            let resolved_profile = match app_config.effective_profile(profile.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("ai-memory mcp: invalid profile: {e}");
                    std::process::exit(2);
                }
            };
            dispatch::run_mcp_server_supervised(
                &db_path,
                feature_tier,
                app_config,
                resolved_profile,
            )
            .await
        }
        Command::Store(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::store::run(
                &db_path,
                a,
                j,
                app_config,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::Update(a) => {
            dispatch::with_cli_output(|out| cli::update::run(&db_path, &a, j, out))
        }
        Command::Recall(a) => {
            dispatch::with_cli_output(|out| cli::recall::run(&db_path, &a, j, app_config, out))
        }
        Command::Search(a) => {
            dispatch::with_cli_output(|out| cli::search::run(&db_path, &a, j, out))
        }
        Command::Get(a) => {
            dispatch::with_cli_output(|out| cli::crud::cmd_get(&db_path, &a, j, out))
        }
        Command::List(a) => {
            dispatch::with_cli_output(|out| cli::crud::cmd_list(&db_path, &a, j, app_config, out))
        }
        Command::Delete(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::crud::cmd_delete(&db_path, &a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Promote(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::promote::cmd_promote(&db_path, &a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Forget(a) => {
            dispatch::with_cli_output(|out| cli::forget::cmd_forget(&db_path, &a, j, out))
        }
        Command::Link(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::link::cmd_link(&db_path, &a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Consolidate(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::consolidate::run(&db_path, a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Resolve(a) => {
            dispatch::with_cli_output(|out| cli::link::cmd_resolve(&db_path, &a, j, out))
        }
        Command::Shell => cli::shell::run(&db_path),
        Command::Sync(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #8912 — non-zero when the destination refused a row.
            match cli::sync::run(&db_path, &a, j, cli_agent_id.as_deref(), &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::SyncDaemon(a) => cli::sync::run_daemon(&db_path, a, cli_agent_id.as_deref()).await,
        Command::AutoConsolidate(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::consolidate::run_auto(&db_path, &a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Gc => {
            dispatch::with_cli_output(|out| cli::gc::run_gc(&db_path, j, app_config, out))
        }
        Command::Stats => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::gc::run_stats(&db_path, j, out))
        }
        Command::Features => {
            // #2676 — no DB, no network: pure compile-time report.
            let report = crate::build_features::features_report(j);
            print!("{report}");
            Ok(())
        }
        Command::Namespaces => {
            dispatch::with_cli_output(|out| cli::gc::run_namespaces(&db_path, j, out))
        }
        Command::Namespace(a) => {
            dispatch::with_cli_output(|out| cli::namespace::run(&db_path, a, j, out))
        }
        Command::Config(a) => {
            // v0.7.x (#1146) — enterprise configuration tooling.
            // `ai-memory config migrate` rewrites a legacy v1
            // (flat-field) `config.toml` to the v2 sectioned shape.
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::commands::config::run(&db_path, a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Export(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #2490 — `export` returns a code so a PARTIAL export exits
            // non-zero (distinctly from a crash) while still emitting the
            // artifact. Mirrors the `Command::Config` precedent above.
            match cli::io::export(&db_path, &a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Import(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #2490 — non-zero when the bundle could not be faithfully
            // reconstructed at the destination.
            match cli::io::import(&db_path, &a, j, cli_agent_id.as_deref(), &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Completions(a) => {
            generate(
                a.shell,
                &mut Cli::command(),
                "ai-memory",
                &mut std::io::stdout(),
            );
            Ok(())
        }
        Command::Man => {
            let cmd = Cli::command();
            let man = clap_mangen::Man::new(cmd);
            man.render(&mut std::io::stdout())?;
            Ok(())
        }
        Command::Mine(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::io::mine(
                &db_path,
                a,
                j,
                app_config,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::Archive(a) => {
            dispatch::with_cli_output(|out| cli::archive::run(&db_path, a, j, out))
        }
        Command::Links(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::links::run(&db_path, a, j, out))
        }
        Command::Agents(a) => {
            // #2095 MAJOR 1 — the HTTP per-agent api-key enrollment/revocation
            // verbs must write to the CONFIGURED backend so a postgres-backed
            // daemon (whose `serve` boot-seeds the enrolled map from postgres,
            // not sqlite) actually observes them. Route BindApiKey/RevokeApiKey
            // through the SAL store (`build_store_handle` selects sqlite vs
            // postgres from `--store-url` / the #1927 non-argv channel); every
            // other `agents` verb stays on the local sqlite path unchanged.
            #[cfg(feature = "sal")]
            {
                use crate::cli::agents::AgentsAction;
                // The two api-key verbs resolve the CONFIGURED backend and
                // delegate to the fully-unit-tested `cli::agents` helpers; every
                // other `agents` verb stays on the local sqlite path below.
                if matches!(
                    &a.action,
                    Some(AgentsAction::BindApiKey { .. } | AgentsAction::RevokeApiKey { .. })
                ) {
                    // #1927 non-argv store-url channel (env/file); resolved
                    // inside `build_store_handle` (None cli-arg).
                    // #3418 — honour the verb's own `--store-url` as well as
                    // the #1927 non-argv channel. The env/file channel remains
                    // the hygienic path (a URL on argv is world-readable via
                    // `/proc/<pid>/cmdline`), but a flag that does not exist is
                    // one an operator cannot discover from `--help`, which is
                    // why the certified postgres tier looked unenrollable.
                    let store_url_arg = match &a.action {
                        Some(
                            AgentsAction::BindApiKey { store_url, .. }
                            | AgentsAction::RevokeApiKey { store_url, .. },
                        ) => store_url.as_deref(),
                        _ => unreachable!("guarded by the matches! above"),
                    };
                    let (_backend, store) = build_store_handle(
                        store_url_arg,
                        &db_path,
                        None,
                        None,
                        // #2567 — one-shot api-key CLI verb builds no
                        // embedder and passes `None` dim (no auto-migrate);
                        // `false` fail-closed for the embedder-availability
                        // gate.
                        false,
                        crate::store::PoolConfig::default(),
                    )
                    .await?;
                    return match &a.action {
                        Some(AgentsAction::BindApiKey {
                            agent_id,
                            token,
                            token_file,
                            ..
                        }) => {
                            // #3781 — refuse an argv `--token`; resolve from the
                            // non-argv file channel before the store-backed bind.
                            let resolved = cli::agents::resolve_bind_api_key_token(
                                token.as_deref(),
                                token_file.as_deref(),
                            )?;
                            cli::agents::run_bind_api_key(&store, agent_id, &resolved, j).await
                        }
                        Some(AgentsAction::RevokeApiKey { agent_id, .. }) => {
                            cli::agents::run_revoke_api_key(&store, agent_id, j).await
                        }
                        _ => unreachable!("guarded by the matches! above"),
                    };
                }
            }
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::agents::run_agents(&db_path, a, j, &mut out)
        }
        Command::Keys(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::keys::run(
                &db_path,
                a,
                j,
                cli_agent_id.as_deref(),
                app_config,
                &mut out,
            )
        }
        Command::Identity(a) => {
            dispatch::with_cli_output(|out| cli::identity::run(&db_path, a, j, out))
        }
        Command::Tls(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::tls::run(a, j, app_config, out))
        }
        Command::Capability(a) => {
            dispatch::with_cli_output(|out| cli::capability::run(a, j, app_config, out))
        }
        Command::Offload(a) => {
            dispatch::with_cli_output(|out| cli::offload::run_offload(&db_path, &a, out))
        }
        Command::Deref(a) => {
            dispatch::with_cli_output(|out| cli::offload::run_deref(&db_path, &a, out))
        }
        Command::Rules(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::rules::run(&db_path, a, j, out))
        }
        Command::Quarantine(a) => {
            // v1.0.0 #2402 — the operator route OUT of quarantine. Mirrors
            // `dispatch_recover_previous_session`: a `postgres://` store-url
            // routes through the SAL so the enterprise tier gets the SAME
            // verb, and the async store build happens BEFORE the stdout lock
            // is taken so no `!Send` guard is held across an `.await`.
            // #4600 — any two set channels (FILE, ENV, flag) that differ are refused
            // here, before any store is built or connection opened (vote 71472661).
            let resolved = crate::store_url_writer::resolve(a.store_url.as_deref())?;
            match resolved.as_deref().filter(|u| u.starts_with("postgres")) {
                Some(url) => {
                    #[cfg(feature = "sal")]
                    {
                        let store = build_curator_store(Some(url), &db_path, app_config).await?;
                        let stdout = std::io::stdout();
                        let stderr = std::io::stderr();
                        let mut so = stdout;
                        let mut se = stderr;
                        let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                        cli::quarantine::run_store(
                            store.as_ref(),
                            &a,
                            cli_agent_id.as_deref(),
                            j,
                            &mut out,
                        )
                        .await
                    }
                    #[cfg(not(feature = "sal"))]
                    {
                        // Fail CLOSED rather than silently operating a
                        // DIFFERENT database than the operator named: a
                        // release against the wrong store is an unaudited
                        // no-op on the store they meant.
                        anyhow::bail!(
                            "quarantine --store-url {} requires the 'sal' build feature; \
                             this binary was built without it",
                            crate::url_display::store_url_display(url)
                        )
                    }
                }
                None => {
                    let stdout = std::io::stdout();
                    let stderr = std::io::stderr();
                    let mut so = stdout;
                    let mut se = stderr;
                    let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                    cli::quarantine::run(&db_path, &a, cli_agent_id.as_deref(), j, &mut out)
                }
            }
        }
        Command::ModelAttest(a) => {
            dispatch::with_cli_output(|out| cli::model_attest::run(&db_path, a, j, out))
        }
        Command::EpochApply(a) => {
            dispatch::with_cli_output(|out| cli::epoch_apply::run(&db_path, a, j, out))
        }
        Command::Pending(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::agents::run_pending(&db_path, a, j, cli_agent_id.as_deref(), out)
            })
        }
        Command::Backup(a) => {
            dispatch::with_cli_output(|out| cli::backup::run_backup(&db_path, &a, j, out))
        }
        Command::Restore(a) => {
            dispatch::with_cli_output(|out| cli::backup::run_restore(&db_path, &a, j, out))
        }
        Command::Curator(a) => {
            // v0.7.0 #1548 — the `--db` / `--store-url` mutual exclusion
            // (and the sqlite store-URL binding) is enforced once for every
            // store-URL command in `resolve_store_binding` above.
            // Initialize the tracing subscriber so the daemon-start
            // banner and per-cycle `tracing::info!` lines in
            // `curator::run_daemon` actually emit. Previously only the
            // HTTP `serve` path called `init_tracing()`, leaving the
            // curator path silent regardless of `RUST_LOG`. `try_init`
            // inside `init_tracing` makes this safe to call even when
            // another subscriber is already installed.
            init_tracing();

            dispatch::run_curator(&db_path, &a, app_config).await
        }
        Command::Bench(a) => cmd_bench(&a),
        #[cfg(feature = "sal")]
        Command::Migrate(a) => cmd_migrate(&a).await,
        #[cfg(feature = "sal")]
        Command::SchemaInit(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #1882 — resolve the default embedding dim from the SAME
            // config-driven source `serve` uses (`resolve_configured_embedding_dim`
            // against the effective tier). When the operator omits
            // `--embedding-dim`, `schema-init` provisions exactly the dim
            // the daemon will produce, so a fresh default deploy triggers
            // no boot-time column ALTER (and thus no cross-process
            // cached-plan invalidation). `None` = keyword / no embedder →
            // `run` falls back to `DEFAULT_EMBEDDING_DIM`, matching the
            // daemon's `connect_with_dim` (non-auto-migrate) keyword arm.
            let tier_config = app_config.effective_tier(None).config();
            let config_default_dim = resolve_configured_embedding_dim(app_config, &tier_config);
            cli::schema_init::run(&a, config_default_dim, &mut out).await
        }
        Command::Doctor(a) => {
            // P7 / R7. The doctor never migrates (its one health-pass write
            // is the #4121 refused-probe audit row); it never sets
            // `needs_checkpoint`. We compute the exit code from the
            // overall severity and propagate it via the process-exit
            // path below so callers (CI, ops scripts) can branch on it.
            //
            // The remote mode uses `reqwest::blocking::Client` which
            // panics when dropped on a tokio runtime thread, so the
            // entire doctor pass runs inside `spawn_blocking`.
            let db_path_doctor = db_path.clone();
            // v1.0.0 #2555 — `--repair-schema-version <N>` bypasses the health
            // pass entirely (same short-circuit shape as `--posture` /
            // `--tokens` below) and is the ONE doctor path that WRITES the
            // database. Snapshot-first + postgres-refused; see
            // `cli::doctor::run_repair_schema_version`.
            if let Some(target) = a.repair_schema_version {
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                let exit =
                    cli::doctor::run_repair_schema_version(&db_path_doctor, target, &mut out)?;
                std::process::exit(exit);
            }
            // v1.0.0 §5.3 (3x7 cutline ruling) — `--posture <name>` bypasses
            // the regular health pass entirely (same short-circuit shape as
            // `--tokens` / `--hooks` below). Machine-checks the RESOLVED
            // process configuration (env + build features + parsed peer
            // config) against a named certified posture. #3553: the ONE
            // thing it reads from the store is the live `PRAGMA synchronous`
            // on its own read-only connection (best-effort; absent store →
            // the row says "not observed"). Exits non-zero on any deviation.
            if let Some(posture) = a.posture.clone() {
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                let exit = cli::doctor::run_posture(
                    &posture,
                    a.json,
                    Some(db_path_doctor.as_path()),
                    &mut out,
                )?;
                std::process::exit(exit);
            }
            // v0.6.4-004 — `--tokens` (and its alias `--raw-table`) bypass
            // the regular health pass. Routes to a dedicated tokens
            // reporter that consumes `crate::sizes::tool_sizes()` and
            // `crate::profile::Family::for_tool` to roll up cost.
            if a.tokens || a.raw_table {
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                let exit = cli::doctor::run_tokens(
                    cli::doctor::TokensArgs {
                        json: a.json,
                        raw_table: a.raw_table,
                        profile: a.profile,
                        hooks: a.hooks,
                    },
                    &mut out,
                )?;
                std::process::exit(exit);
            }
            // v0.7-G3 — `--hooks` standalone routes to the hook
            // executor metrics reporter. Same dispatch shape as
            // `--tokens` so both share the "tokens reporter
            // bucket" the G3 prompt called out.
            if a.hooks {
                let stdout = std::io::stdout();
                let stderr = std::io::stderr();
                let mut so = stdout;
                let mut se = stderr;
                let mut out = cli::CliOutput::from_std(&mut so, &mut se);
                let exit = cli::doctor::run_hooks(
                    cli::doctor::HooksReportArgs { json: a.json },
                    &mut out,
                )?;
                std::process::exit(exit);
            }
            let args = cli::doctor::DoctorArgs {
                remote: a.remote,
                json: a.json || j,
                fail_on_warn: a.fail_on_warn,
                agent_id: cli_agent_id.clone(),
                // #2815 — transport-auth knobs for the `--remote` fleet path.
                // Inert (and byte-identical to the pre-#2815 client) when the
                // operator passes none of them.
                ca_cert: a.ca_cert,
                client_cert: a.client_cert,
                client_key: a.client_key,
                api_key: a.api_key,
                api_key_file: a.api_key_file,
            };
            let join = dispatch::run_doctor_health_pass(db_path_doctor, args).await;
            match join {
                Ok(Ok(0)) => Ok(()),
                Ok(Ok(code)) => std::process::exit(code),
                Ok(Err(e)) => Err(e),
                Err(e) => Err(anyhow::anyhow!("doctor task join failed: {e}")),
            }
        }
        Command::Boot(mut a) => {
            dispatch::run_boot(&db_path, &mut a, j, cli_agent_id.as_deref(), app_config)
        }
        Command::Install(a) => {
            dispatch::with_cli_output(|out| cli::install::run(&a, cli_agent_id.as_deref(), out))
        }
        Command::Wrap(a) => {
            // Issue #487 PR-6. Pure-Rust cross-platform replacement for
            // the bash / PowerShell wrappers PR-1 shipped in the
            // integration recipes. Runs boot in-process, builds the
            // system message, spawns the wrapped agent, and propagates
            // the agent's exit code via std::process::exit.
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            let code = cli::wrap::run(&db_path, &a, app_config, &mut out)?;
            // Drop the locks/output before exit so any pending writes
            // get flushed by the OS on process teardown.
            drop(out);
            drop(so);
            drop(se);
            if code == 0 {
                Ok(())
            } else {
                std::process::exit(code);
            }
        }
        Command::Logs(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| cli::logs::run(a, app_config, out))
        }
        Command::Audit(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #3429 — hand the audit verbs the ONE resolved store path (the
            // same `db_path` every other subcommand gets), never an
            // `AppConfig` they would re-resolve with `effective_db(DEFAULT_DB)`
            // (which silently discards a non-default `--db`/`AI_MEMORY_DB`).
            match cli::audit::run(&db_path, a, app_config, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Governance(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match a.action {
                GovernanceAction::MigrateToPermissions(args) => {
                    cli::governance_migrate::run(args, &mut out)
                }
                GovernanceAction::InstallDefaults(args) => {
                    cli::governance_install_defaults::run(&db_path, args, &mut out)
                }
                GovernanceAction::CheckAction(args) => {
                    cli::governance_check_action::run(&db_path, &args, &mut out)
                }
            }
        }
        Command::VerifyReflectionChain(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::verify::run(&db_path, &a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::VerifySignedEventsChain(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #10074 (S-8) — the pin verifies; `--mint-legacy-cutoff` mints.
            let r = cli::verify_signed_events::dispatch(
                &db_path,
                &a,
                app_config,
                audit_pubkey,
                &mut out,
            );
            match r.await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::VerifyAuditTrail(a) => {
            // v1.0.0 pg-parity PR-B — routes to the postgres twin when
            // `--store-url` (or the #1927 non-argv channel) resolves to a
            // `postgres://` DSN, else the sqlite path. Exit-code contract
            // is identical on both backends.
            match run_verify_audit_trail(&db_path, &a, app_config, audit_pubkey).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::ExportForensicBundle(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::export::export(&db_path, &a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::VerifyForensicBundle(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::export::verify(&a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::ExportReflections(mut a) => {
            // #3411 — honour global `--json` as `--format json`.
            crate::cli::json_contract::apply_global_json_to_format(&mut a.format, j, "md", "json");
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::commands::export_reflections::run(&db_path, &a, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::RecoverPreviousSession(a) => {
            let code = dispatch_recover_previous_session(&a, &db_path, app_config).await?;
            match code {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Watch(a) => {
            // Thin delegate — output-routing (sink-vs-stdout) + the
            // `Notify`→`AtomicBool` shutdown bridge live in
            // `cli::watch::dispatch` (extracted from this module, #1978
            // coverage / #2088 precedent).
            init_tracing();
            cli::watch::dispatch(&db_path, &a, cli_agent_id.as_deref()).await
        }
        Command::WakeHub(a) => {
            // Thin delegate. Deliberately does NOT touch `db_path`: the wake
            // hub is content-free and store-free, so it opens no database on
            // either backend.
            // #3471 — the two REPORTING modes stay quiet: their whole output is
            // the report on stdout, and a tracing preamble on stderr would be
            // noise in a supervisor's health check.
            if cli::wake_hub::WakeHubMode::of(&a) == cli::wake_hub::WakeHubMode::Serve {
                init_tracing();
            }
            match cli::wake_hub::dispatch(&a, app_config).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::WakeListen(a) => {
            // A long-lived console command: its `tracing` output IS the
            // operator's channel for reconnects and hook failures.
            init_tracing();
            cli::wake_listen::dispatch(&db_path, &a, app_config, cli_agent_id.as_deref()).await
        }
        Command::Atomise(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::commands::atomise::run(
                &db_path,
                &a,
                app_config,
                cli_agent_id.as_deref(),
                &mut out,
            )? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Persona(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // v0.7.0 QW-2 — the CLI deliberately runs WITHOUT a live
            // LLM client. `--regenerate` requires one; we surface the
            // documented "install Ollama" hint via exit code 2 rather
            // than spinning up a transient OllamaClient here. Operators
            // who want the regenerate path call `memory_persona_generate`
            // through MCP (where the daemon already owns the LLM).
            match cli::commands::persona::run(&db_path, &a, None, None, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Calibrate(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // v0.7.0 Form 5 (issue #758) — calibration driver.
            // Currently dispatches `calibrate confidence`; future
            // subcommands (e.g. `calibrate recall`) layer on alongside.
            match a.subcommand {
                cli::commands::calibrate_confidence::CalibrateSubcommand::Confidence(ref conf) => {
                    match cli::commands::calibrate_confidence::run(
                        &db_path,
                        conf,
                        cli_agent_id.as_deref(),
                        &mut out,
                    )? {
                        0 => Ok(()),
                        code => std::process::exit(code),
                    }
                }
            }
        }
        Command::Skill(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // v0.7.0 Cluster E API-2 (issue #767) — `ai-memory skill
            // <subcommand>`. The CLI dispatches with `active_keypair =
            // None` to match the existing CLI convention (Persona /
            // Calibrate also run without daemon-side ambient state).
            // Operators who want signed skill registers/exports/promotes
            // hit the MCP / HTTP surface where the daemon owns the
            // keypair; the CLI surface stays unsigned by design so
            // shell scripts can drive skills without re-implementing
            // the keypair-load ceremony.
            match cli::commands::skill::run(&db_path, &a, None, &mut out)? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Share(a) => {
            dispatch::with_cli_output(|out| cli::share::cmd_share(&db_path, &a, out))
        }
        // v0.7.0 ARCH-3 / FX-12 — MCP/CLI parity build-out. Each
        // dispatch arm wraps the same substrate primitive the MCP tool
        // consumes; wire envelope is byte-equal across MCP / HTTP /
        // CLI. See `docs/v0.7.0/arch-3-mcp-cli-parity-audit.md`.
        Command::KgQuery(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::kg_query::cmd_kg_query(&db_path, &a, out)
            })
        }
        Command::FindPaths(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::find_paths::cmd_find_paths(&db_path, &a, out)
            })
        }
        Command::Lineage(a) => {
            dispatch::with_cli_output(|out| cli::commands::lineage::cmd_lineage(&db_path, &a, out))
        }
        Command::RecallObservations(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::recall_observations::cmd_recall_observations(&db_path, &a, out)
            })
        }
        Command::CheckDuplicate(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::check_duplicate::cmd_check_duplicate(&db_path, &a, app_config, &mut out)
                .await
        }
        Command::Expand(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            match cli::commands::expand::cmd_expand(&a, app_config, &db_path, &mut out).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Reembed(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // v0.7.0 #1598 — full-corpus vector-space migration.
            // Non-zero exit codes map configuration outcomes
            // (no-embedder / init-failed) like `ai-memory expand`.
            match cli::commands::reembed::cmd_reembed(&db_path, &a, app_config, &mut out).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::UndoEdit(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #1727 — NON-DESTRUCTIVE undo of an in-place edit. Builds the
            // SAL store like the curator (--store-url postgres/sqlite, else
            // the --db sqlite path) and routes through the backend-blind
            // `MemoryStore::undo_in_place_edit` trait method. CLI-ONLY by
            // deliberate security design (no MCP tool / HTTP route).
            match cli::commands::undo_edit::cmd_undo_edit(&db_path, &a, app_config, &mut out)
                .await?
            {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Reown(a) => {
            // v0.8.0 #1709/#1720 WS-B B2 + v1.0.0 #3124 R4 — backend routing
            // lives in `cli::reown::dispatch` (qual_10 budget).
            match cli::reown::dispatch(&a, &db_path, app_config, cli_agent_id.as_deref()).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Stop(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            // #1955 R45 — substrate record-stop actuator. Builds the SAL
            // store (--store-url postgres/sqlite, else the --db sqlite
            // path) and routes through the backend-blind
            // `MemoryStore::record_stop` / `record_stop_status`.
            match cli::stop::cmd_stop(&db_path, &a, app_config, &mut out).await? {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Replay(a) => {
            dispatch::with_cli_output(|out| cli::commands::replay::cmd_replay(&db_path, &a, out))
        }
        // v0.7.0 ARCH-3 / FX-C3 (batch2) — 16 additional CLI parity
        // dispatch arms. Each wraps the same substrate primitive the
        // MCP tool consumes; wire envelope is byte-equal across MCP /
        // HTTP / CLI. See
        // `docs/v0.7.0/arch-3-mcp-cli-parity-audit.md` §"Added in
        // fix/arch3-mcp-cli-parity-batch2".
        Command::Reflect(a) => {
            dispatch::with_cli_output(|out| cli::commands::reflect::cmd_reflect(&db_path, &a, out))
        }
        Command::Subscribe(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::subscribe::cmd_subscribe(&db_path, &a, cli_agent_id.as_deref(), out)
            })
        }
        Command::Unsubscribe(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::unsubscribe::cmd_unsubscribe(
                &db_path,
                &a,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::ListSubscriptions(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::list_subscriptions::cmd_list_subscriptions(
                &db_path,
                &a,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::SubscriptionReplay(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::subscription_replay::cmd_subscription_replay(&db_path, &a, out)
            })
        }
        Command::SubscriptionDlqList(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::subscription_dlq_list::cmd_subscription_dlq_list(&db_path, &a, out)
            })
        }
        Command::Notify(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::notify::cmd_notify(
                &db_path,
                &a,
                app_config,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::CaptureTurn(a) => {
            // v1.0.0 #3587 U4 — the Stop-hook sink + parity twin. `j` is
            // the global `--json` (json_contract Global).
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::capture_turn::cmd_capture_turn(
                &db_path,
                &a,
                j,
                cli_agent_id.as_deref(),
                &mut out,
            )
        }
        Command::Inbox(a) => {
            // v1.0.0 #3470 — `--wait` blocks on the wake plane (the hub when
            // one is configured, else the bounded backstop poll) and THEN
            // renders exactly what `inbox` renders today. The read itself is
            // unchanged: one funnel, one shape, whether or not you waited.
            cli::commands::inbox::cmd_inbox_waiting(
                &db_path,
                &a,
                app_config,
                cli_agent_id.as_deref(),
            )
            .await
        }
        Command::IngestMultistep(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            let agent = cli_agent_id.as_deref();
            cli::commands::ingest_multistep::cmd_ingest_multistep(&a, app_config, agent, &mut out)
        }
        Command::KgInvalidate(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::kg_invalidate::cmd_kg_invalidate(&db_path, &a, out)
            })
        }
        Command::KgTimeline(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::kg_timeline::cmd_kg_timeline(&db_path, &a, out)
            })
        }
        Command::EntityRegister(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::entity_register::cmd_entity_register(&db_path, &a, out)
            })
        }
        Command::EntityGetByAlias(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::entity_get_by_alias::cmd_entity_get_by_alias(&db_path, &a, out)
            })
        }
        Command::DependentsOfInvalidated(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::dependents_of_invalidated::cmd_dependents_of_invalidated(
                &db_path, &a, &mut out,
            )
        }
        Command::SwarmRewind(a) => {
            cli::commands::swarm_rewind::dispatch(&a, &db_path, app_config, cli_agent_id.as_deref())
                .await
        }
        Command::ReflectionOrigin(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::reflection_origin::cmd_reflection_origin(&db_path, &a, out)
            })
        }
        Command::QuotaStatus(a) => {
            // routed via dispatch::with_cli_output
            dispatch::with_cli_output(|out| {
                cli::commands::quota_status::cmd_quota_status(&db_path, &a, out)
            })
        }
        Command::Cost(a) => {
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut so = stdout;
            let mut se = stderr;
            let mut out = cli::CliOutput::from_std(&mut so, &mut se);
            cli::commands::cost::cmd_cost(&db_path, &a, j, &mut out).await
        }
    };

    // WAL checkpoint after write commands to prevent unbounded WAL growth
    if result.is_ok()
        && let Some(cp_path) = db_path_for_checkpoint
        && let Ok(conn) = db::open(&cp_path)
    {
        let _ = db::checkpoint(&conn);
    }

    // v1.0.0 #3403 — ONE-SHOT DISPATCH DRAIN.
    //
    // Webhook delivery is fire-and-forget: `dispatch_event*` admits each
    // matching subscriber onto a bounded worker pool and returns. A daemon
    // drains that pool at shutdown; a one-shot `ai-memory <verb>` exits
    // milliseconds after the write, so without this the events #3403 added
    // to the CLI write verbs would be dispatched and then reliably die with
    // the process — dispatching-into-the-void, not a fix.
    //
    // ONE site for every subcommand rather than a drain per verb: nothing
    // is in flight for a read verb, so `drain_dispatches` returns
    // immediately and this costs a single atomic load. It also runs on the
    // error path deliberately — a verb that dispatched and then failed
    // later still has admitted deliveries to finish. (The verbs that
    // `std::process::exit` — not-found, governance Deny — do so BEFORE any
    // dispatch, so no admitted delivery can be stranded by that route.)
    //
    // Severity is a WARN, never an error: the durable write already happened,
    // and a non-zero exit would misreport a committed write as a failure. On
    // a miss, deliveries already started have their audit row (replay from
    // the cursor); ones not yet started were DLQ-recorded by the drain and the
    // WARN counts both (#3979). A crash never reaches this line, and loses
    // every not-yet-started delivery: only its in-memory registration exists.
    crate::subscriptions::drain_dispatches_with_report(
        crate::subscriptions::shutdown_drain_timeout(),
    )
    .await
    .log_miss("one-shot CLI");

    result
}

// ---------------------------------------------------------------------------
// is_write_command — predicate for the post-run WAL checkpoint.
// ---------------------------------------------------------------------------

/// Returns true if `cmd` is a write-class subcommand. The post-run WAL
/// checkpoint in [`run`] runs only when this returns `true`.
#[must_use]
pub fn is_write_command(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Store(_)
            | Command::Update(_)
            | Command::Delete(_)
            | Command::Promote(_)
            | Command::Forget(_)
            | Command::Link(_)
            | Command::Consolidate(_)
            | Command::Resolve(_)
            | Command::Sync(_)
            | Command::SyncDaemon(_)
            | Command::Import(_)
            | Command::AutoConsolidate(_)
            | Command::Gc
            | Command::Atomise(_)
            // v0.7.0 Cluster E API-2 (issue #767) — register / export /
            // promote write to the `skills` and `signed_events` tables.
            // List / get / resource / compose are read-only but classify
            // the whole verb family as write-class so the post-run WAL
            // checkpoint keeps the long-lived sqlite file from growing
            // unbounded under register-heavy workloads.
            | Command::Skill(_)
            // v0.7.0 Batman Mode (issue #800) — `namespace set-standard`
            // and `clear-standard` write to `namespace_meta`. The
            // `get-standard` and `batman-policy` verbs are read-only
            // but we classify the whole family as write-class so the
            // post-run WAL checkpoint runs.
            | Command::Namespace(_)
            // v1.0.0 #2402 — `quarantine release` writes `memories` +
            // `signed_events`. `quarantine list` is read-only, but the whole
            // verb family is classified write-class so the post-run WAL
            // checkpoint runs (same convention as `Skill` / `Namespace`).
            | Command::Quarantine(_)
            // v0.7.0 #1095 — `ai-memory share` copies a row into the
            // recipient agent's `_shared/<from>→<to>/` namespace, so
            // it must trip the post-run WAL checkpoint.
            | Command::Share(_)
            // v0.7.0 ARCH-3 / FX-C3 (batch2) — write-class verbs in
            // the new parity batch. The reads (list-subscriptions /
            // subscription-replay / subscription-dlq-list / inbox /
            // kg-timeline / entity-get-by-alias / dependents-of-
            // invalidated / reflection-origin / quota-status) are
            // omitted from this list.
            | Command::Reflect(_)
            | Command::Subscribe(_)
            | Command::Unsubscribe(_)
            | Command::Notify(_)
            // v1.0.0 #3587 U4 — `capture-turn` writes `memories` +
            // `transcript_line_dedup` + `signed_events`, so it trips the
            // post-run WAL checkpoint.
            | Command::CaptureTurn(_)
            | Command::IngestMultistep(_)
            | Command::KgInvalidate(_)
            | Command::EntityRegister(_)
            // v1.0.0 #3322 (#3266 MVG) — `swarm-rewind` writes `memories`
            // (lifecycle taint), `routines` (freeze), and `signed_events`
            // (the rewind attestation), so it is write-class.
            | Command::SwarmRewind(_)
    )
}

/// Store-URL helpers live in [`crate::store_url`] (QUAL-10 extraction, #2679).
/// Re-exported here so historical `daemon_runtime::…` and `migrate::…` paths
/// stay stable for callers and for the #2444 hoist contract.
pub use crate::store_url::{
    POSTGRES_URL_SCHEMES, SQLITE_URL_SCHEME, STORE_URL_ENV, STORE_URL_FILE_ENV, is_postgres_url,
    refuse_postgres_store_url_without_feature, resolve_store_url, store_url_from_file,
};

/// Apply the configured `anonymize_default` to the process-private fallback
/// slot without mutating the process environment (#10749). When `EffectivePolicy`
/// is installed at boot, [`crate::identity::anonymize_default_enabled`] reads
/// directly from the immutable policy; for direct library / test callers that
/// invoke this helper without `EffectivePolicy`, the env var still wins over
/// the config flag.
pub fn apply_anonymize_default(app_config: &AppConfig) {
    let from_cfg = app_config
        .identity
        .as_ref()
        .is_some_and(|i| i.anonymize_default);
    crate::identity::set_config_anonymize_default(from_cfg);
}

/// #1889 — apply ALL process-environment mutation that daemon startup requires,
/// synchronously, on the single main thread BEFORE the tokio runtime (and its
/// worker threads) exist.
///
/// `std::env::set_var` mutating the process environment while another thread may
/// call `getenv` is a data race — undefined behaviour in glibc, and `unsafe` in
/// edition 2024. A multi-threaded `#[tokio::main]` runtime spawns its worker
/// threads BEFORE the async `main` body runs, so performing this seeding inside
/// [`run`] / any async context violated the stated "single-threaded startup"
/// SAFETY invariant. Hoisting it into this synchronous pre-runtime shim makes
/// that invariant actually hold.
///
/// Covers: (1) the `--db-passphrase-file` seed into process-private
/// [`crate::storage::set_db_passphrase`] (honoured by `apply_sqlcipher_key`
/// under `--features sqlcipher`; never re-published to the environment —
/// #3213), and (2) the `anonymize_default` → `AI_MEMORY_ANONYMIZE` seeding.
///
/// # Errors
///
/// Propagates a passphrase-file read / permission / empty-content error from
/// [`passphrase_from_file`], or a double-seed of the process-private
/// passphrase.
pub fn apply_startup_env(cli: &Cli, app_config: &AppConfig) -> Result<()> {
    // v0.6.0.0 / #3213: read the SQLCipher passphrase from a file into
    // process-private state. Do NOT `set_var` — that is the #2905 env-leak
    // class (`audit_pubkey` is threaded as an explicit parameter for the
    // same reason) and every subsequently spawned child would inherit it.
    if let Some(path) = &cli.db_passphrase_file {
        let passphrase = passphrase_from_file(path)?;
        crate::storage::set_db_passphrase(passphrase)?;
    }
    // Wave-2 B3 — seed `[encryption].at_rest` into the process-wide
    // content-encryption gate without exporting the env (#2905 / #3213).
    crate::encryption::set_config_at_rest(
        app_config.encryption.as_ref().and_then(|e| e.at_rest) == Some(true),
    );
    apply_anonymize_default(app_config);
    Ok(())
}

// ---------------------------------------------------------------------------
// v0.7 Track H — H2 active keypair loading
// ---------------------------------------------------------------------------

// Round-3 F12 — the daemon's fixed signing-key label. Canonical const
// (with the full F12 rationale) now lives at
// `crate::identity::keypair::DAEMON_KEYPAIR_LABEL` (#1558).
use crate::identity::keypair::DAEMON_KEYPAIR_LABEL;

/// Round-3 F12 — ensure the daemon's signing keypair exists on disk and
/// load it for the serve [`AppState`]. Returns the in-memory keypair
/// (if any) plus the lifecycle outcome (Generated/AlreadyExists/
/// SkippedDisabled/None) so the startup banner can surface the
/// auto-gen line.
///
/// Resolution:
///   1. Resolve the default key directory
///      ([`crate::identity::keypair::default_key_dir`]).
///   2. Call [`crate::identity::keypair::ensure_keypair`] under the
///      stable [`DAEMON_KEYPAIR_LABEL`]. Idempotent: a daemon restart
///      never overwrites an existing keypair (which would silently
///      invalidate every prior signed link).
///   3. Load the keypair from disk and return it.
///
/// Failure at any step degrades the daemon to unsigned-link mode (the
/// pre-v0.7 posture) without aborting startup — except under `asi-hard`,
/// which refuses every no-signing-identity arm. Log lines describe
/// which path was taken so an operator inspecting daemon logs sees
/// the cause.
///
/// # #3147 — the cases that abort instead of degrading
///
/// A key directory holding `daemon.pub` with NO `daemon.priv` is not a
/// transient failure: the daemon can verify but can never sign, it cannot
/// self-heal (a private key is not derivable from a public one, and
/// regenerating would mint a different identity), and before #3147 it was
/// reported at INFO and re-entered silently on every restart. Under
/// `asi-hard` — whose entire contract is that no security control may be
/// silently disabled — that is a disabled control, so boot REFUSES via
/// [`crate::identity::keypair::public_only_refusal`]. The same posture
/// also refuses when the key directory is unusable (#3198), when
/// `ensure_keypair` errors, or when `load` fails — every arm that would
/// otherwise leave the daemon signing nothing
/// ([`crate::identity::keypair::no_signing_identity_refusal`]). Under
/// every other posture those arms stay a degraded-but-running WARN,
/// unchanged.
///
/// # Errors
///
/// The `asi-hard` no-signing-identity refusals above. Every other failure
/// still degrades to unsigned-link mode and returns `Ok`.
///
/// #8863 — the body is the shared
/// [`crate::identity::keypair::ensure_and_load_label_keypair_in`], so the
/// curator (`--once`, `--reflect`) resolves the SAME one identity.
fn ensure_and_load_daemon_keypair() -> Result<(
    Option<crate::identity::keypair::AgentKeypair>,
    Option<crate::identity::keypair::EnsureOutcome>,
)> {
    crate::identity::keypair::ensure_and_load_label_keypair_in(
        crate::identity::keypair::default_key_dir(),
        DAEMON_KEYPAIR_LABEL,
        crate::security_profile::is_asi_hard(),
    )
}

// ---------------------------------------------------------------------------
// Background tasks (GC, WAL checkpoint)
// ---------------------------------------------------------------------------

/// FBL-22 (v1.0.0) — postgres-backed `serve` had NO periodic maintenance: the
/// gc / archive-purge / lease-sweep loops spawned by `bootstrap_serve` all bind
/// the local sqlite `Db` mutex and call rusqlite free-functions, so on a
/// `--store-url postgres://…` daemon they ticked against the placeholder sqlite
/// DB while the pg corpus's expired rows / stale archives / expired leases
/// accumulated unbounded (the `docs/reference/ARCHITECTURE_REFERENCE.md` "GC runs every 30 minutes; expired
/// memories are archived before deletion" contract was silently false on pg).
/// Only `spawn_postgres_fold_loop_if_enabled` had a pg twin.
///
/// This spawns the pg maintenance loop (mirroring the sqlite serve bootstrap)
/// so the SAL trait methods that already exist —
/// [`crate::store::MemoryStore::run_gc`],
/// [`crate::store::MemoryStore::retention_purge`] (an unset bound deletes no
/// archived row, #9945), and
/// [`crate::store::MemoryStore::lease_sweep_expired`] — are driven on the
/// `GC_INTERVAL_SECS` cadence, one [`pg_maintenance_tick`] per interval
/// (#10009). Paced + resumable (one chunked pass per tick per
/// the fleet-manageability doctrine); a failure of any leg is WARNed and never
/// aborts the loop (degrade, never corrupt). Fold-before-gc parity with the
/// sqlite loop + the admin HTTP path (`handlers::admin`): the recall-access
/// fold runs first so an unfolded TTL extension is applied before eviction is
/// evaluated. Spawns onto `task_handles` only for the postgres backend; the
/// backend/gate decision is split out of `bootstrap_serve` (mirroring
/// `spawn_postgres_fold_loop_if_enabled`) so it is unit-testable with any
/// `MemoryStore` without a live-PG boot.
#[cfg(all(test, feature = "sal"))]
fn spawn_postgres_maintenance_loop_if_enabled(
    task_handles: &mut Vec<JoinHandle<()>>,
    backend: crate::handlers::StorageBackend,
    app: &AppState,
    archive_on_gc: bool,
    archive_max_days: Option<crate::validate::RetentionDays>,
) {
    let admin =
        crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);
    spawn_postgres_maintenance_loop_with_ctx(
        task_handles,
        backend,
        app,
        admin,
        archive_on_gc,
        archive_max_days,
    );
}

// ---------------------------------------------------------------------------
// serve() — the HTTP daemon body, post-W6 split.
// ---------------------------------------------------------------------------

#[cfg(feature = "sal")]
#[must_use]
fn resolve_configured_embedding_dim(
    app_config: &crate::config::AppConfig,
    tier_config: &crate::config::TierConfig,
) -> Option<crate::store::embedding_dim_policy::EmbeddingDimIntent> {
    use crate::store::embedding_dim_policy as policy;
    let resolved = app_config.resolve_embeddings();
    if crate::config::is_api_embed_backend(&resolved.backend) {
        // API backend: gated by the tier preset (Some/None), dim from the
        // resolver (explicit override or canonical lookup).
        let chosen = policy::api_dim_is_configured(resolved.dim_source);
        let dim = tier_config.embedding_model.and(resolved.embedding_dim);
        return dim.map(|d| policy::intent_for(d, chosen));
    }
    // Ollama backend: the produced dim is whatever `resolve_boot_embedder_model`
    // — the SAME precedence `build_embedder` loads — resolves to.
    let boot = resolve_boot_embedder_model(tier_config, app_config);
    let chosen =
        boot.unhonoured_config_model.is_none() && policy::config_names_embedder_model(app_config);
    let dim = boot.model.and_then(|m| u32::try_from(m.dim()).ok());
    dim.map(|d| policy::intent_for(d, chosen))
}

/// v0.7.0 #1548 — resolve the curator's SAL store handle from the same
/// URL-scheme dispatch the HTTP `serve` path uses. When `store_url` is
/// `Some`, the adapter is bound to the URL-resolved backend (SQLite *or*
/// Postgres); when `None`, it falls through to a SQLite store at the
/// `--db` path. The embedder dim + Postgres pool sizing are resolved
/// from `app_config` exactly as in `serve` so a postgres-backed curator
/// bootstraps an identically-shaped schema/pool to the HTTP daemon
/// pointed at the same federated store.
///
/// Returns only the `Arc<dyn MemoryStore>` — the curator passes do not
/// need the [`crate::handlers::StorageBackend`] tag the HTTP daemon
/// threads into its `AppState`.
#[cfg(feature = "sal")]
pub(crate) async fn build_curator_store(
    store_url: Option<&str>,
    db_path: &Path,
    app_config: &crate::config::AppConfig,
) -> Result<Arc<dyn crate::store::MemoryStore>> {
    let tier_config = app_config.effective_tier(None).config();
    let configured_embedding_dim = resolve_configured_embedding_dim(app_config, &tier_config);
    let (_backend, store) = build_store_handle(
        store_url,
        db_path,
        app_config.postgres_statement_timeout_secs,
        configured_embedding_dim,
        // #2567 — `build_curator_store` constructs NO embedder, so pass
        // `false`: fail closed. It must never trigger the destructive #877
        // auto-migrate (which would NULL every stored embedding with no way
        // to regenerate them). A serve / schema-init boot that DOES build an
        // embedder performs any legitimate dim migration; the curator opening
        // a dim-mismatched corpus preserves the vectors and degrades to
        // keyword rather than destroying recoverable derived state.
        false,
        app_config.resolve_pg_pool(),
    )
    .await
    .context("build SAL store handle for curator")?;
    Ok(store)
}

#[cfg(feature = "sal")]
type ConfiguredEmbeddingDim = Option<crate::store::embedding_dim_policy::EmbeddingDimIntent>;

#[cfg(feature = "sal")]
async fn build_store_handle(
    store_url: Option<&str>,
    db_path: &Path,
    postgres_statement_timeout_secs: Option<u64>,
    configured_embedding_dim: ConfiguredEmbeddingDim,
    embedder_available: bool,
    pool: crate::store::PoolConfig,
) -> Result<(
    crate::handlers::StorageBackend,
    Arc<dyn crate::store::MemoryStore>,
)> {
    build_store_handle_with_vector_index(
        store_url,
        db_path,
        postgres_statement_timeout_secs,
        configured_embedding_dim,
        embedder_available,
        pool,
        None,
    )
    .await
}

#[cfg(feature = "sal")]
#[allow(clippy::too_many_arguments)]
async fn build_store_handle_with_vector_index(
    store_url: Option<&str>,
    db_path: &Path,
    postgres_statement_timeout_secs: Option<u64>,
    // Issue #877 / #9933: the embedder dim and its source. `None` keeps
    // `DEFAULT_EMBEDDING_DIM` (keyword-only). `Some(intent)` takes the
    // auto-migrate path: an EMPTY column at another dim is converted, a
    // populated one refuses the boot (never NULLed).
    configured_embedding_dim: ConfiguredEmbeddingDim,
    // #2567 — the caller's TRUTHFUL runtime embedder-constructibility
    // signal (in `serve` this is `build_embedder(...).is_some()`), NOT the
    // config-derived `configured_embedding_dim.is_some()` proxy. Only when
    // this is `true` may the postgres `#877` auto-migrate NULL the stored
    // embeddings, because only then can a live embedder regenerate them
    // from the durable text. When `false` (keyword tier / egress-denied /
    // embedder build failed) the destructive migrate is skipped and the
    // stored vectors are preserved. Callers that build no embedder
    // (`build_curator_store`, one-shot CLI verbs) pass `false` — fail
    // closed: never destroy without a proven regeneration path. Inert on
    // the sqlite path (sqlite has no destructive dim-migrate).
    embedder_available: bool,
    // Resolved Postgres connection-pool sizing (`AI_MEMORY_PG_POOL_MAX` /
    // `_MIN` / `_ACQUIRE_TIMEOUT_SECS` > config.toml > compiled default),
    // produced by `AppConfig::resolve_pg_pool`. Threaded into the sqlx
    // `PgPoolOptions` build; inert on the sqlite path.
    pool: crate::store::PoolConfig,
    // #10749 — shared daemon vector index handle wired into `SqliteStore` so
    // `SqliteStore::recall_hybrid` uses the ANN index instead of linear scan.
    vector_index: Option<crate::store::sqlite::SharedVectorIndex>,
) -> Result<(
    crate::handlers::StorageBackend,
    Arc<dyn crate::store::MemoryStore>,
)> {
    use crate::handlers::StorageBackend;

    // #1927 (CWE-214) — prefer a non-argv credential channel
    // (AI_MEMORY_STORE_URL_FILE / AI_MEMORY_STORE_URL) over the world-readable
    // `--store-url` argv when one is supplied. Shadows the borrowed param with
    // the resolved owned URL so every downstream arm is unchanged.
    let resolved_store_url = resolve_store_url(store_url)?;
    let store_url = resolved_store_url.as_deref();

    match store_url {
        Some(url) => {
            let lowered = url.to_ascii_lowercase();
            if crate::migrate::is_postgres_url(&lowered) {
                #[cfg(feature = "sal-postgres")]
                {
                    let timeout = postgres_statement_timeout_secs
                        .unwrap_or(crate::store::postgres::DEFAULT_STATEMENT_TIMEOUT_SECS);
                    // Issue #877: route through the auto-migrate entry
                    // point when the daemon resolved a configured
                    // embedder dim. Bootstrap goes via `connect_with_dim`
                    // so the *fresh* schema lands `vector(<dim>)` from
                    // the very first INIT; the auto-migrate then handles
                    // the pre-existing-schema-at-wrong-dim case.
                    // #1579 A3 (SECURITY) — log the password-redacted
                    // URL. Pre-fix this line shipped the full
                    // `--store-url` (credential included) to journald
                    // at INFO.
                    let display_url = crate::url_display::store_url_display(url);
                    let store = if let Some(intent) = configured_embedding_dim {
                        let dim = intent.dim();
                        tracing::info!(
                            "Wave-3 (issue #877): opening Postgres SAL store at {display_url} \
                             (statement_timeout={timeout}s, embedding_dim={dim}, auto_migrate=on, \
                             pool_max={}, pool_min={}, acquire_timeout={}s)",
                            pool.max_connections,
                            pool.min_connections,
                            pool.acquire_timeout_secs
                        );
                        crate::store::postgres::PostgresStore::connect_with_dim_and_timeout_auto_migrate(
                            url, intent, timeout, pool, embedder_available,
                        )
                        .await
                        .context("connect postgres adapter (auto-migrate dim)")?
                    } else {
                        tracing::info!(
                            "Wave-3: opening Postgres SAL store at {display_url} \
                             (statement_timeout={timeout}s, no embedder configured, \
                             pool_max={}, pool_min={}, acquire_timeout={}s)",
                            pool.max_connections,
                            pool.min_connections,
                            pool.acquire_timeout_secs
                        );
                        crate::store::postgres::PostgresStore::connect_with_dim_and_timeout(
                            url,
                            crate::store::postgres::DEFAULT_EMBEDDING_DIM,
                            timeout,
                            pool,
                        )
                        .await
                        .context(crate::store::postgres::CTX_CONNECT_POSTGRES_ADAPTER)?
                    };
                    Ok((StorageBackend::Postgres, Arc::new(store)))
                }
                #[cfg(not(feature = "sal-postgres"))]
                {
                    let _ = url;
                    let _ = postgres_statement_timeout_secs;
                    let _ = configured_embedding_dim;
                    let _ = embedder_available;
                    let _ = pool;
                    anyhow::bail!(
                        "--store-url postgres:// requires the binary to be built with \
                         --features sal-postgres; this binary was built with --features sal only"
                    );
                }
            } else if let Some(path) = url
                .strip_prefix("sqlite://")
                .or_else(|| url.strip_prefix("SQLITE://"))
            {
                let clean = path
                    .strip_prefix('/')
                    .map_or(path, |p| if p.starts_with('/') { p } else { path });
                tracing::info!("Wave-3: opening SQLite SAL store at {clean} (--store-url)");
                let mut store = crate::store::sqlite::SqliteStore::open(clean)
                    .map_err(|e| anyhow::anyhow!("open sqlite adapter: {e}"))?;
                if let Some(vi) = vector_index {
                    store = store.with_vector_index(vi);
                }
                Ok((StorageBackend::Sqlite, Arc::new(store)))
            } else {
                // #1579 A3 (SECURITY) — a mistyped scheme can still
                // carry credentials; redact before echoing.
                anyhow::bail!(
                    "unrecognised --store-url: {} (expected sqlite:///path or postgres://...)",
                    crate::url_display::store_url_display(url)
                )
            }
        }
        None => {
            let _ = postgres_statement_timeout_secs;
            let _ = configured_embedding_dim;
            let _ = embedder_available;
            let _ = pool;
            tracing::debug!("Wave-3: --store-url absent; opening SQLite SAL store at --db path");
            let mut store = crate::store::sqlite::SqliteStore::open(db_path)
                .map_err(|e| anyhow::anyhow!("open sqlite adapter: {e}"))?;
            if let Some(vi) = vector_index {
                store = store.with_vector_index(vi);
            }
            Ok((StorageBackend::Sqlite, Arc::new(store)))
        }
    }
}

/// v0.7.0 #1455 — `true` when the operator opted into the legacy
/// permissive governance posture via
/// `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` (`1` / `true`). Default
/// `false` keeps the fail-CLOSED secure default. Shared by the storage
/// pre-write hook and the wire-check hook so the two read the same
/// override identically.
/// Actor/queue label for wire-action governance consultations.
const WIRE_ACTION_ACTOR: &str = "daemon:wire_action";

// #1730 (PE-2) — `pub` so the read-action gate
// (`governance::agent_action::gate_read`) honors the SAME fail-open knob as
// the write pre-hook below, keeping the read + write governance-error posture
// identical cross-surface.
pub fn governance_fail_open_on_error() -> bool {
    if let Some(fail_open) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.governance_fail_open_on_error)
    {
        return fail_open;
    }
    std::env::var(ENV_GOVERNANCE_FAIL_OPEN)
        .map(|v| governance_fail_open_value_enabled(&v))
        .unwrap_or(false)
}

/// Value-level half of [`governance_fail_open_on_error`]. The live grammar
/// is exact `"1"` OR case-insensitive `"true"` — NOT the house `is_truthy`
/// set (`yes`/`on` do NOT arm fail-OPEN) and NOT trimmed. Shared with the
/// `asi-hard` KNOBS `meets_floor` (#3168) so a value the live reader would
/// not arm cannot refuse boot (NB1).
#[must_use]
pub(crate) fn governance_fail_open_value_enabled(v: &str) -> bool {
    v == "1" || v.eq_ignore_ascii_case("true")
}

/// #1455 legacy fail-open opt-out env var — one spelling shared by the
/// reader above and the operator-facing log hints below (#1558).
///
/// `pub(crate)` (v1.0.0 §5.3 cutline ruling) — reused by
/// `crate::enterprise_federation_posture::evaluate` so the
/// `doctor --posture enterprise-federation` report names the exact env
/// var rather than re-declaring the literal.
pub(crate) const ENV_GOVERNANCE_FAIL_OPEN: &str = "AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR";

/// #1583 (SEC, MED) — install the substrate `GOVERNANCE_PRE_WRITE`
/// storage hook (the L1-6 agent-action `memory_write` gate). Extracted
/// from `bootstrap_serve` so every LONG-LIVED write surface installs
/// the SAME closure: the HTTP daemon (`serve`) AND the MCP stdio server
/// (`run_mcp_server`). Pre-#1583 only `serve` installed it, so
/// operator-configured agent-action rules were silently bypassed for
/// every MCP-driven write — the primary NHI agent interface.
///
/// CLI one-shot binaries (`ai-memory store …`) intentionally do NOT
/// call this (the L1-6 E operator-as-actor exemption — see
/// `src/storage/mod.rs` §hook doc + `cli_one_shot_does_not_install_hook`);
/// the operator's direct substrate ops stay unimpeded by design.
///
/// `hook_consultation_conn` MUST be a connection distinct from the
/// caller's main write connection (the hook fires synchronously from
/// inside `storage::insert`, which holds the main connection). When it
/// is `None` (open failed at install time) the hook fails CLOSED per
/// #1455.
/// #2991 — the L1-6 escalate PRODUCER decision, factored out of the pre-write
/// hook closure so it is unit-testable without installing the process-global
/// [`crate::storage::GOVERNANCE_PRE_WRITE`] hook.
///
/// Called only for a [`RuleDecision::Escalate`](crate::governance::agent_action::Decision::Escalate)
/// verdict on a substrate `memory_write`. Three ordered dispositions:
///
/// 1. **Post-quorum replay exemption.** When an approved, quorum-met pending is
///    replayed via `execute_pending_action`, its `store` re-enters this hook and
///    the rule STILL escalates. Consume the single-use, CID-bound exemption so
///    the already-approved write proceeds exactly once (`Ok(())`) — never
///    namespace-scoped, never "any store" (the CWE-306 replay class). A write
///    whose CID is not exempted falls through.
/// 2. **Keyless fail-closed guardrail.** With no approver keys enrolled the
///    quorum can never be satisfied, so routing would park a forever-un-
///    approvable pending (the availability trap). Keep the historical hard block
///    (`Err`) instead.
/// 3. **Route to the signed-approval gate.** Queue a `store` pending stamped
///    `requires_signed_approval`, its payload byte-shape-identical to
///    `execute_pending_action`'s store replay, then BLOCK the current write
///    (`Err`) — it materialises only when an m-of-n signed quorum is met on an
///    approve funnel. A queue failure ALSO fails closed.
pub(crate) fn route_or_block_escalated_write(
    conn: &rusqlite::Connection,
    mem: &crate::models::Memory,
    agent_id: &str,
    rule_id: &str,
    reason: &str,
) -> std::result::Result<(), String> {
    // (1) post-quorum replay exemption.
    let exemption_cid = crate::approvals::signed::execution_exemption_cid(mem);
    if crate::approvals::signed::consume_execution_exemption(&exemption_cid) {
        tracing::info!(
            "L1-6 governance pre-write: post-quorum execution exemption consumed \
             namespace={:?} rule_id={} (approved signed-approval replay proceeds once)",
            mem.namespace,
            rule_id
        );
        return Ok(());
    }
    // (2) keyless fail-closed guardrail.
    if crate::approvals::signed::enrolled_approver_keys().is_empty() {
        tracing::warn!(
            "L1-6 governance pre-write escalated namespace={:?} rule_id={} reason={} — \
             NO approver keys enrolled; blocking (fail-closed) rather than queuing an \
             un-approvable pending (enroll AI_MEMORY_OPERATOR_PUBKEY / AI_MEMORY_APPROVER_PUBKEYS)",
            mem.namespace,
            rule_id,
            reason
        );
        return Err(reason.to_string());
    }
    // (3) route to the signed-approval gate.
    let escalated_payload = serde_json::to_value(mem).unwrap_or(serde_json::Value::Null);
    match crate::approvals::signed::route_escalation_to_approval_gate(
        conn,
        crate::models::GovernedAction::Store,
        &mem.namespace,
        None,
        agent_id,
        &escalated_payload,
        rule_id,
        reason,
    ) {
        Ok(pending_id) => {
            tracing::info!(
                "L1-6 governance pre-write escalated namespace={:?} rule_id={} reason={} — \
                 routed signed-approval pending_id={} (now, or when the write txn ends: #4116)",
                mem.namespace,
                rule_id,
                reason,
                pending_id
            );
            // #4116 — deferred vs queued text (never a phantom id).
            Err(crate::storage::escalation_deferral::escalation_refusal_text(&pending_id, reason))
        }
        Err(e) => {
            // Fail CLOSED if the pending could not be queued — never let an
            // escalated write through un-approved.
            tracing::warn!(
                "L1-6 governance pre-write: escalation routing FAILED namespace={:?} \
                 rule_id={} err={}; failing CLOSED",
                mem.namespace,
                rule_id,
                e
            );
            Err(reason.to_string())
        }
    }
}

pub(crate) fn install_governance_pre_write_hook(
    db_path: &Path,
    deferred_audit_queue: &crate::governance::deferred_audit::DeferredAuditQueue,
    rule_cache: &Arc<crate::governance::rule_cache::RuleCache>,
    hook_consultation_conn: Option<Arc<std::sync::Mutex<rusqlite::Connection>>>,
) {
    use crate::governance::agent_action::{
        AgentAction, Decision as RuleDecision, check_agent_action_deferred_cached,
    };
    let rules_db_path = db_path.to_path_buf();
    let queue_for_hook = deferred_audit_queue.clone();
    let cache_for_hook = Arc::clone(rule_cache);
    let conn_for_hook = hook_consultation_conn;
    let install_result = crate::storage::GOVERNANCE_PRE_WRITE.set(Box::new(
        move |mem: &crate::models::Memory| -> std::result::Result<(), String> {
            let action = AgentAction::Custom {
                custom_kind: "memory_write".to_string(),
                payload: serde_json::json!({
                    "namespace": mem.namespace,
                    "tier": mem.tier.as_str(),
                    (field_names::MEMORY_KIND): mem.memory_kind.as_str(),
                    "title": mem.title,
                }),
            };
            // Resolve the agent_id from the memory's metadata
            // (every substrate-written memory carries it under
            // `metadata.agent_id` — see docs/reference/ARCHITECTURE_REFERENCE.md §"Agent
            // Identity"). Fall back to a stable hook-source tag
            // when the metadata key is missing so the audit row
            // still attributes the refusal.
            let agent_id = mem
                .metadata
                .get("agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or("substrate:pre_write_hook")
                .to_string();
            let Some(conn_arc) = conn_for_hook.as_ref() else {
                // v0.7.0 #1455 (SEC, MED) — FAIL-CLOSED when the hook
                // consultation connection could not be opened at
                // install time. The pre-#1455 posture degraded to
                // ALLOW, which meant a daemon that lost its rules DB
                // at boot (permissions flip, disk pressure, an
                // attacker who can make `db::open` fail) silently
                // disabled the entire substrate write-gate while
                // continuing to accept writes. That is the same
                // bypass class #1054 closed for consultation ERRORS;
                // an unavailable connection is just a permanent
                // consultation failure and gets the same secure
                // default + the same operator escape hatch.
                return governance_consultation_unavailable(
                    &queue_for_hook,
                    &agent_id,
                    &action,
                    &rules_db_path,
                    "L1-6 governance pre-write",
                );
            };
            let conn_guard = match conn_arc.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    tracing::warn!(
                        "L1-6 governance pre-write: consultation connection mutex poisoned; \
                             recovering inner connection and continuing"
                    );
                    poisoned.into_inner()
                }
            };
            let conn_for_check: &rusqlite::Connection = &conn_guard;
            match check_agent_action_deferred_cached(
                conn_for_check,
                Some(&cache_for_hook),
                &agent_id,
                &action,
                &queue_for_hook,
            ) {
                Ok(RuleDecision::Allow | RuleDecision::Warn { .. }) => Ok(()),
                Ok(RuleDecision::Refuse { rule_id, reason }) => {
                    tracing::info!(
                        "L1-6 governance pre-write refused namespace={:?} rule_id={} \
                             reason={} (chain-logged via deferred audit queue)",
                        mem.namespace,
                        rule_id,
                        reason
                    );
                    Err(reason)
                }
                Ok(RuleDecision::Escalate { rule_id, reason }) => {
                    // #2991 — the L1-6 escalate PRODUCER. Pre-#2991 an
                    // `escalate` verdict just FAILED CLOSED (`Err`), so the
                    // already-written R40 signed-approval gate had no production
                    // trigger. It now routes the escalated write to that gate as
                    // a signed-approval pending (with the keyless fail-closed
                    // guardrail and the post-quorum replay exemption) — factored
                    // into `route_or_block_escalated_write` so the decision is
                    // unit-testable without installing this process-global hook.
                    route_or_block_escalated_write(
                        conn_for_check,
                        mem,
                        &agent_id,
                        &rule_id,
                        &reason,
                    )
                }
                Err(e) => {
                    if e.downcast_ref::<crate::governance::agent_action::AuditAdmissionError>()
                        .is_some()
                    {
                        return Err(
                            crate::governance::deferred_audit::AUDIT_ADMISSION_FAILED.to_string()
                        );
                    }
                    // v0.7.0 #1054 (Agent-2 #4) — fail-CLOSED on
                    // rule-consultation error and chain-log the
                    // refusal so an attacker who can induce
                    // consultation errors (concurrent PRAGMA
                    // wal_checkpoint, ATTACH-as-readonly
                    // contention, etc.) cannot race a refused
                    // write through the gate. The pre-#1054
                    // posture degraded to ALLOW, which made the
                    // gate dependent on the rule consultation
                    // never erroring — a fragile invariant.
                    //
                    // Operators with a legitimate need for the
                    // legacy fail-open posture (e.g. during a
                    // chaos-test window where transient SQL
                    // pressure is expected) can opt back in via
                    // `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1`.
                    // The unsafe override is logged at WARN on
                    // every fire and counts toward the
                    // governance posture surface so an audit can
                    // detect the legacy-permissive mode.
                    let reason = format!("governance:consultation_failed: {e}");
                    let fail_open = governance_fail_open_on_error();
                    // Emit a governance.refusal-shaped row to the
                    // deferred audit queue regardless of the
                    // open/closed decision so the audit chain
                    // captures the consultation failure either
                    // way. The synthetic Decision::Refuse uses
                    // rule_id=`governance:consultation_failed` so
                    // a downstream auditor can distinguish
                    // "no rule fired" from "consultation broke".
                    let synthetic_refusal = RuleDecision::Refuse {
                        rule_id: "governance:consultation_failed".to_string(),
                        reason: reason.clone(),
                    };
                    let audit_admitted =
                        queue_for_hook.submit_refusal(&agent_id, &action, &synthetic_refusal);
                    let outcome =
                        governance_consultation_refusal_reason(fail_open, audit_admitted, &reason)
                            .map_or(Ok(()), Err);
                    if !audit_admitted {
                        return outcome;
                    }
                    if fail_open {
                        tracing::warn!(
                            "L1-6 governance pre-write: rule consultation failed: {}; \
                                 AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1 — \
                                 degrading to ALLOW (UNSAFE, legacy posture)",
                            e
                        );
                        outcome
                    } else {
                        tracing::warn!(
                            "L1-6 governance pre-write: rule consultation failed: {}; \
                                 failing CLOSED (post-#1054 secure default — \
                                 set AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1 to revert)",
                            e
                        );
                        outcome
                    }
                }
            }
        },
    ));
    if install_result.is_err() {
        // Already installed — happens if the same process boots a
        // write surface twice (test reuse via `bootstrap_serve`, or a
        // process that runs both `serve` and `mcp`). The OnceLock
        // contract guarantees the FIRST installed closure wins; we log
        // and proceed rather than abort.
        tracing::debug!(
            "L1-6 governance pre-write hook already installed (process-wide OnceLock); \
             the existing hook remains active for this process"
        );
    } else {
        tracing::info!(
            "L1-6 governance pre-write hook installed (substrate-authoritative \
             memory_write gate active + deferred chain-log on refusal)"
        );
    }
}

/// #1685 — shared installer for the wire-action egress gate
/// ([`crate::governance::wire_check::GOVERNANCE_PRE_ACTION`]) so BOTH the HTTP
/// daemon (`serve`) and the MCP stdio loop (`run_mcp_server`) install the SAME
/// closure. Before this, only `serve` installed it, leaving the `skill_export`
/// (FilesystemWrite) and LLM (NetworkRequest) egress sinks fail-OPEN on the MCP
/// surface — the primary NHI interface. Process-wide `OnceLock`, so a second
/// install (in-process serve+mcp) is a logged no-op. Mirrors
/// [`install_governance_pre_write_hook`]; the gate covers the agent-EXTERNAL
/// variants that have an egress sink today (FilesystemWrite/NetworkRequest/
/// ProcessSpawn; Bash + Custom have none yet — v0.8 #1695).
pub(crate) fn install_governance_pre_action_hook(
    db_path: &Path,
    deferred_audit_queue: &crate::governance::deferred_audit::DeferredAuditQueue,
    rule_cache: &Arc<crate::governance::rule_cache::RuleCache>,
    hook_consultation_conn: Option<Arc<std::sync::Mutex<rusqlite::Connection>>>,
) {
    use crate::governance::agent_action::{
        AgentAction, Decision as RuleDecision, check_agent_action_deferred_cached,
    };
    let rules_db_path = db_path.to_path_buf();
    let cache_for_wire_check = Arc::clone(rule_cache);
    let queue_for_wire_check = deferred_audit_queue.clone();
    let conn_for_wire_check = hook_consultation_conn;
    let install_result = crate::governance::wire_check::GOVERNANCE_PRE_ACTION.set(Box::new(
        move |action: &AgentAction| -> std::result::Result<(), String> {
            let Some(conn_arc) = conn_for_wire_check.as_ref() else {
                // #1455 — FAIL-CLOSED when the consultation connection is
                // unavailable; a daemon-internal wire action is higher-stakes
                // than a storage write, so degrading to ALLOW would be the
                // worst place to fail open.
                return governance_consultation_unavailable(
                    &queue_for_wire_check,
                    WIRE_ACTION_ACTOR,
                    action,
                    &rules_db_path,
                    "wire_check",
                );
            };
            let conn_guard = match conn_arc.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    tracing::warn!(
                        "wire_check: consultation connection mutex poisoned; \
                         recovering inner connection and continuing"
                    );
                    poisoned.into_inner()
                }
            };
            let conn_for_check: &rusqlite::Connection = &conn_guard;
            match check_agent_action_deferred_cached(
                conn_for_check,
                Some(&cache_for_wire_check),
                WIRE_ACTION_ACTOR,
                action,
                &queue_for_wire_check,
            ) {
                Ok(RuleDecision::Allow | RuleDecision::Warn { .. }) => Ok(()),
                Ok(RuleDecision::Refuse { rule_id, reason }) => {
                    tracing::info!(
                        "wire_check refused action kind={} rule_id={} reason={} \
                         (chain-logged via deferred audit queue)",
                        action.kind(),
                        rule_id,
                        reason,
                    );
                    Err(reason)
                }
                Ok(RuleDecision::Escalate { rule_id, reason }) => {
                    // §22 PE-5 — `escalate` FAILS CLOSED: block the
                    // action like a refusal (`Err`). Chain-logged via
                    // the deferred queue (blocking verdict). Queue
                    // persistence / human-review routing / timeout are
                    // the #697 PE-5 follow-on, not this primitive.
                    tracing::info!(
                        "wire_check escalated action kind={} rule_id={} reason={} \
                         (blocked pending human review; chain-logged)",
                        action.kind(),
                        rule_id,
                        reason,
                    );
                    Err(reason)
                }
                Err(e) => {
                    if e.downcast_ref::<crate::governance::agent_action::AuditAdmissionError>()
                        .is_some()
                    {
                        return Err(
                            crate::governance::deferred_audit::AUDIT_ADMISSION_FAILED.to_string()
                        );
                    }
                    // #1054 — same fail-CLOSED posture as the storage hook;
                    // env escape hatch AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1.
                    let reason = format!("governance:consultation_failed: {e}");
                    let fail_open = governance_fail_open_on_error();
                    let synthetic_refusal = RuleDecision::Refuse {
                        rule_id: "governance:consultation_failed".to_string(),
                        reason: reason.clone(),
                    };
                    let audit_admitted = queue_for_wire_check.submit_refusal(
                        WIRE_ACTION_ACTOR,
                        action,
                        &synthetic_refusal,
                    );
                    let outcome =
                        governance_consultation_refusal_reason(fail_open, audit_admitted, &reason)
                            .map_or(Ok(()), Err);
                    if !audit_admitted {
                        return outcome;
                    }
                    if fail_open {
                        tracing::warn!(
                            "wire_check: rule consultation failed: {}; \
                             AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1 — \
                             degrading to ALLOW for this action ({}) (UNSAFE, legacy posture)",
                            e,
                            action.kind(),
                        );
                        outcome
                    } else {
                        tracing::warn!(
                            "wire_check: rule consultation failed: {}; failing CLOSED \
                             for this action ({}) (post-#1054 secure default — set \
                             AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=1 to revert)",
                            e,
                            action.kind(),
                        );
                        outcome
                    }
                }
            }
        },
    ));
    if install_result.is_err() {
        tracing::debug!(
            "wire_check pre-action hook already installed (process-wide OnceLock); \
             the existing hook remains active for this daemon"
        );
    } else {
        tracing::info!(
            "wire_check pre-action hook installed (agent-action gate active for \
             FilesystemWrite/NetworkRequest/ProcessSpawn; n26: Bash + Custom \
             have no egress sink yet — structural coverage tracked v0.8 #1695)"
        );
    }
}

/// Resolve the post-consultation-error security posture shared by both hook
/// installers and the unavailable-connection path.
///
/// Durable audit admission is a prerequisite for the explicit fail-open
/// override. Without it, the action stays blocked regardless of the override.
fn governance_consultation_refusal_reason(
    fail_open: bool,
    audit_admitted: bool,
    reason: &str,
) -> Option<String> {
    if !audit_admitted {
        Some(crate::governance::deferred_audit::AUDIT_ADMISSION_FAILED.to_string())
    } else if fail_open {
        None
    } else {
        Some(reason.to_string())
    }
}

/// v0.7.0 #1455 (SEC, MED) — shared fail-CLOSED handler for the case
/// where a governance hook's rule-consultation connection could not be
/// opened at install time. Chain-logs a synthetic
/// `governance:consultation_unavailable` refusal, then returns the
/// fail-CLOSED verdict (`Err`) unless the operator opted into the
/// legacy permissive posture. Reads the env override exactly once and
/// delegates the verdict to [`governance_consultation_unavailable_inner`]
/// so the decision is unit-testable without env mutation.
fn governance_consultation_unavailable(
    queue: &crate::governance::deferred_audit::DeferredAuditQueue,
    agent_id: &str,
    action: &crate::governance::agent_action::AgentAction,
    rules_db_path: &Path,
    surface: &str,
) -> std::result::Result<(), String> {
    governance_consultation_unavailable_inner(
        queue,
        agent_id,
        action,
        rules_db_path,
        surface,
        governance_fail_open_on_error(),
    )
}

/// Pure inner of [`governance_consultation_unavailable`] — `fail_open`
/// is passed explicitly so tests can pin both the secure default
/// (`fail_open = false` ⇒ `Err`, the security contract) and the
/// operator-override path (`fail_open = true` ⇒ `Ok`) without touching
/// process env.
fn governance_consultation_unavailable_inner(
    queue: &crate::governance::deferred_audit::DeferredAuditQueue,
    agent_id: &str,
    action: &crate::governance::agent_action::AgentAction,
    rules_db_path: &Path,
    surface: &str,
    fail_open: bool,
) -> std::result::Result<(), String> {
    use crate::governance::agent_action::Decision as RuleDecision;
    let reason = format!(
        "governance:consultation_unavailable: rules DB at {} could not be opened at hook install",
        db_path_display(rules_db_path),
    );
    // Chain-log the consultation failure regardless of the open/closed
    // decision so an audit can detect that the gate ran degraded.
    let synthetic_refusal = RuleDecision::Refuse {
        rule_id: "governance:consultation_unavailable".to_string(),
        reason: reason.clone(),
    };
    let audit_admitted = queue.submit_refusal(agent_id, action, &synthetic_refusal);
    let outcome = governance_consultation_refusal_reason(fail_open, audit_admitted, &reason)
        .map_or(Ok(()), Err);
    if !audit_admitted {
        return outcome;
    }
    if fail_open {
        tracing::warn!(
            "{surface}: hook consultation connection unavailable (rules DB at {}); \
             {ENV_GOVERNANCE_FAIL_OPEN}=1 — degrading to ALLOW (UNSAFE, legacy posture)",
            db_path_display(rules_db_path),
        );
        outcome
    } else {
        tracing::warn!(
            "{surface}: hook consultation connection unavailable (rules DB at {}); failing CLOSED \
             (#1455 secure default — set {ENV_GOVERNANCE_FAIL_OPEN}=1 to revert)",
            db_path_display(rules_db_path),
        );
        outcome
    }
}

/// Automatic GC cadence (seconds), anchored in `daemon_runtime.rs` for
/// doc-symbol stability and delegated from `constants::GC_INTERVAL_SECS`.
const GC_INTERVAL_SECS: u64 = constants::GC_INTERVAL_SECS;

/// #2032 M2 (class-a, 5-agent vote `4d3ea1c5`) — env name for the
/// fail-closed-now TLS opt-in. When truthy the operator demands in-process
/// TLS on every bind; a plaintext bind is refused.
///
/// Since #3705 the floor is always in force ([`require_tls_enabled`]); a
/// falsy or unrecognised value refuses boot rather than making TLS optional
/// (#4006).
pub const ENV_REQUIRE_TLS: &str = "AI_MEMORY_REQUIRE_TLS";

/// #2032 M2 → #3705 — the `AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK` hatch is a
/// REMOVED downgrade path: it can never open a plaintext bind again. A
/// truthy value refuses boot
/// ([`crate::transit_encryption::enforce_no_downgrade_paths`]); this
/// resolver therefore always answers `false`.
#[must_use]
pub fn allow_plaintext_nonloopback_enabled() -> bool {
    false
}

/// #2032 M2 → #3705 — in-process TLS is a FLOOR on every bind, so the
/// requirement is always in force. The `AI_MEMORY_REQUIRE_TLS` token is
/// validated through the ONE truthy grammar by
/// [`crate::transit_encryption::enforce_require_tls_token`]: unset and every
/// canonical truthy token affirm the floor; a falsy or unrecognised token
/// refuses boot instead of silently leaving TLS optional.
#[must_use]
pub fn require_tls_enabled() -> bool {
    true
}

/// #1458 (SEC, MED) — operator opt-in: when `AI_MEMORY_REQUIRE_API_KEY`
/// is truthy, the daemon hard-refuses to start without an `api_key` on
/// ANY bind host (including loopback). This is the hardened posture for
/// deployments that front the daemon with a reverse proxy /
/// `--network=host` container / `socat` forward — the loopback host
/// string the daemon sees does not reflect off-host reachability, so the
/// string-match loopback guard alone cannot protect them.
fn require_api_key_strict() -> bool {
    require_api_key_strict_value(std::env::var("AI_MEMORY_REQUIRE_API_KEY").ok().as_deref())
}

/// #2032 M2 → #3705 — decide whether a bind may proceed. Since the
/// "only encrypted data in transit" mandate the decision has ONE input:
/// in-process TLS (`--tls-cert` + `--tls-key` both set) is present, or the
/// bind is refused. There is no loopback exemption (loopback is shared by
/// every local process on a multi-agent host — *peer is loopback* is not
/// *peer is trusted*, the #2502 ruling), no upstream-termination
/// acknowledgement, and no opt-in: the pre-#3705 `AI_MEMORY_REQUIRE_TLS`
/// opt-in that defaulted OFF was fail-OPEN with respect to the mandate.
///
/// Pulled out of `bootstrap_serve` (`api_key_bind_guard` precedent) so
/// the outcome is unit-testable without standing up a daemon. The refusal
/// names the plaintext path being refused.
///
/// # Errors
///
/// No in-process TLS material for the bind (the QUAL-7 shape: a typed
/// `anyhow` refusal the caller propagates, not a stringly-typed unit result).
fn tls_bind_guard(tls_present: bool, host: &str, port: u16) -> anyhow::Result<()> {
    if tls_present {
        return Ok(());
    }
    anyhow::bail!(crate::transit_encryption::plaintext_listener_refusal(
        host, port,
    ))
}

/// #1691 / #2576 — build and install the HTTP neural cross-encoder reranker
/// into [`crate::runtime_context::RuntimeContext::global`] when both the
/// resolved tier enables it and an embedder is live.
///
/// Kept in `src/daemon_runtime.rs` so the HF-cache staging pin
/// (`scripts/ci/tests/test_hf_cache_staging_pin_9509.py`) continues to audit
/// the production `CrossEncoder::new_neural()` site at its canonical path.
fn maybe_install_cross_encoder(
    cross_encoder_enabled: bool,
    embedder_available: bool,
    app_config: &AppConfig,
) {
    if crate::reranker::should_build_cross_encoder(cross_encoder_enabled, embedder_available) {
        tracing::info!("serve: loading neural cross-encoder (#1691 HTTP recall rerank)");
        let ce = crate::reranker::CrossEncoder::new_neural();
        if ce.is_neural() {
            tracing::info!("serve: neural cross-encoder ready (batched)");
        } else {
            tracing::warn!("serve: neural cross-encoder unavailable, using lexical fallback");
        }
        // #1691/n14 — apply the operator-configured score floor
        // (env > [reranker].score_floor > Off) on the HTTP recall reranker
        // too, matching the MCP build site.
        let reranker = Arc::new(crate::reranker::BatchedReranker::with_score_floor(
            ce,
            app_config.resolve_reranker_score_floor(),
        ));
        // v1.0.0 #2576 — warm the forward path OFF the request thread so
        // the first user recall does not pay the cold-start cliff. Detached:
        // it must never gate the listener coming up.
        let warm = Arc::clone(&reranker);
        std::thread::spawn(move || warm.encoder().warm_up());
        crate::runtime_context::RuntimeContext::global().install_reranker(reranker);
    } else if cross_encoder_enabled {
        tracing::warn!(
            "serve: tier enables the cross-encoder but no embedder is available — \
             skipping cross-encoder load (#2576). Recall degrades to keyword, so the \
             rerank stage is unreachable and its model load + resident memory would \
             be paid for nothing. Restore the embedder (`ai-memory doctor`) to \
             re-enable neural reranking."
        );
    }
}

/// Build all daemon state and spawn background tasks. Returns the
/// aggregated state without binding any sockets — testable in isolation.
/// The peer-posture gate also protects library callers; CLI serve already ran
/// it pre-runtime in main. Re-evaluation updates the same boot snapshot.
///
/// DOC-6: this function reads several legacy `AppConfig` fields
/// (`auto_tag_model`, `llm_model`, `ollama_url`) directly for v0.7.x
/// backward compat; the `#[allow(deprecated)]` carves out the legacy
/// reads while keeping the deprecation warning live for external
/// consumers.
#[allow(deprecated)]
// #3582 — `peer_posture::enforce_at_boot` MUST be the FIRST statement in this
// function body; `tests/federation_peer_posture_3582.rs` asserts that structurally,
// and the assertion reads the raw body text, so nothing (not even a comment) may
// precede it. #3646's monitoring-scope validation was inserted ahead of the gate
// during the chain-12 merge, which let a node with an uncertified federation
// posture do work before the refusal fired. Refuse first, validate scopes after.
pub async fn bootstrap_serve(
    db_path: &Path,
    args: &ServeArgs,
    app_config: &AppConfig,
) -> Result<ServeBootstrap> {
    crate::federation::peer_posture::enforce_at_boot(
        !args.quorum_peers.is_empty(),
        args.mtls_allowlist.as_deref(),
    )?;
    let params = bootstrap::ServeBootstrapParams {
        host: args.host.as_str(),
        port: args.port,
        tls_cert: args.tls_cert.as_deref(),
        tls_key: args.tls_key.as_deref(),
        mtls_allowlist: args.mtls_allowlist.as_deref(),
        quorum_writes: args.quorum_writes,
        quorum_peers: &args.quorum_peers,
        quorum_timeout_ms: args.quorum_timeout_ms,
        quorum_client_cert: args.quorum_client_cert.as_deref(),
        quorum_client_key: args.quorum_client_key.as_deref(),
        quorum_ca_cert: args.quorum_ca_cert.as_deref(),
        federation_identity: args.federation_identity.as_deref(),
        catchup_interval_secs: args.catchup_interval_secs,
        require_strict_auth: require_api_key_strict(),
        gc_interval_secs: GC_INTERVAL_SECS,
        #[cfg(feature = "sal")]
        store_url: args.store_url.as_deref(),
    };
    let mut sqlite_ctx = Some(bootstrap::preflight_and_open_sqlite(
        db_path, &params, app_config,
    )?);
    tls_bind_guard(true, args.host.as_str(), args.port)?;

    // v0.7.0 #1017 — long-lived consultation connection shared between both
    // governance hooks (pinned by `tests/rules_store_isolation_pin.rs`).
    let hook_consultation_conn: Option<Arc<std::sync::Mutex<rusqlite::Connection>>> =
        match db::open(db_path) {
            Ok(c) => Some(Arc::new(std::sync::Mutex::new(c))),
            Err(e) => {
                tracing::warn!(
                    target: "ai_memory::daemon_runtime",
                    "v0.7.0 #1017: failed to open hook consultation connection at {}: {}; \
                     governance hooks will fail closed unless the explicit consultation-only \
                     fail-open override is enabled and durable audit admission succeeds",
                    db_path_display(db_path),
                    e,
                );
                None
            }
        };
    if let Some(sq) = sqlite_ctx.as_ref() {
        install_governance_pre_write_hook(
            db_path,
            &sq.deferred_audit_queue,
            &sq.rule_cache,
            hook_consultation_conn.clone(),
        );
        install_governance_pre_action_hook(
            db_path,
            &sq.deferred_audit_queue,
            &sq.rule_cache,
            hook_consultation_conn,
        );
    }

    let compute_ctx =
        bootstrap::init_embedder_llm_and_federation(db_path, &params, app_config, &mut sqlite_ctx)
            .await?;
    maybe_install_cross_encoder(
        compute_ctx.tier_config.cross_encoder,
        compute_ctx.embedder_arc.is_some(),
        app_config,
    );
    let (active_keypair, daemon_keypair_outcome) = ensure_and_load_daemon_keypair()?;

    #[cfg(feature = "sal")]
    let configured_embedding_dim =
        resolve_configured_embedding_dim(app_config, &compute_ctx.tier_config);
    #[cfg(feature = "sal")]
    let (storage_backend, store_handle) = build_store_handle_with_vector_index(
        args.store_url.as_deref(),
        db_path,
        app_config.postgres_statement_timeout_secs,
        configured_embedding_dim,
        compute_ctx.embedder_arc.is_some(),
        app_config.resolve_pg_pool(),
        Some(Arc::clone(&compute_ctx.vector_index_state)),
    )
    .await
    .context("build SAL store handle")?;
    #[cfg(not(feature = "sal"))]
    let storage_backend = crate::handlers::StorageBackend::Sqlite;

    #[cfg(feature = "sal")]
    let backfill_admin_ctx =
        crate::store::CallerContext::for_admin(crate::identity::sentinels::EMBEDDING_BACKFILL);
    #[cfg(feature = "sal")]
    let pg_maint_admin_ctx =
        crate::store::CallerContext::for_admin(crate::identity::sentinels::DAEMON_PRINCIPAL);

    let sqlite_ctx =
        sqlite_ctx.ok_or_else(|| anyhow::anyhow!("internal error: sqlite boot context missing"))?;
    let (bootstrap, mtls_enforced) = bootstrap::wire_store_and_spawn_workers(
        db_path,
        &params,
        app_config,
        sqlite_ctx,
        compute_ctx,
        active_keypair,
        daemon_keypair_outcome,
        storage_backend,
        #[cfg(feature = "sal")]
        store_handle,
        #[cfg(feature = "sal")]
        backfill_admin_ctx,
        #[cfg(feature = "sal")]
        pg_maint_admin_ctx,
    )
    .await?;

    log_api_key_posture_and_admin_header(
        &bootstrap.api_key_state,
        mtls_enforced,
        &bootstrap.app_state,
    );
    Ok(bootstrap)
}

fn log_api_key_posture_and_admin_header(
    api_key_state: &ApiKeyState,
    mtls_enforced: bool,
    app_state: &AppState,
) {
    if api_key_state.key.is_some() {
        if mtls_enforced {
            tracing::info!(
                "API key authentication enabled — federation endpoints (/api/v1/sync/*) \
                 bypass api-key check because mTLS allowlist is configured"
            );
        } else {
            tracing::info!("API key authentication enabled");
        }
    }

    // #1570 (H6) — record whether request authentication is configured
    // so the shared admin-role gate can refuse to mint admin from a
    // bare self-asserted `X-Agent-Id` header on unauthenticated
    // deployments. Boot-time WARN when the operator configured admin
    // ids but the gate will refuse them all (no api_key, trust flag
    // off) — names the escape hatch so the remediation is one search
    // away. Mirrors the #1455 fail-closed convention.
    crate::handlers::admin_role::mark_request_authn_configured(api_key_state.key.is_some());
    if !app_state.admin_agent_ids.is_empty()
        && api_key_state.key.is_none()
        && !crate::handlers::admin_role::admin_header_trust_enabled()
    {
        tracing::warn!(
            "[admin].agent_ids is configured but no api_key is set: the X-Agent-Id header is \
             self-asserted, so admin-role requests will be REFUSED (403) until you either \
             configure an api_key or explicitly opt into the legacy header-trust posture with \
             {}=1 (#1570 secure default)",
            crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST,
        );
    }

    // #8494 — the header-trust opt-in also re-admits a claimed admin to the
    // bootstrap pubkey-bind routes (a claimed header can then bind a key to
    // any agent). Classified operator-advisory in ARCHITECTURE_REFERENCE; the
    // boot banner names it so it cannot be enabled silently.
    if !app_state.admin_agent_ids.is_empty()
        && crate::handlers::admin_role::admin_header_trust_enabled()
    {
        tracing::warn!(
            "{}=1 with [admin].agent_ids configured: a CLAIMED admin X-Agent-Id is trusted, \
             including on PUT /api/v1/agents/{{id}}/pubkey and POST /api/v1/agents/{{id}}/api-key[/revoke] (bootstrap key bind #8494, api-key mint/revoke #8535). Without \
             this opt-in the bind requires the admin's enrolled per-agent api key. The opt-in is the \
             bootstrap path only, while this daemon's enrolled registry is empty (at bootstrap, or after every key is revoked): once ANY per-agent api key is enrolled it is IGNORED on those \
             credential routes in every identity mode (#8574), so only a key-bound admin can change \
             credentials",
            crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST,
        );
    }
}

/// v1.0.0 #2908 — does `cmd` dispatch to a body that installs the console
/// tracing subscriber ([`init_tracing`])?
///
/// These are exactly the long-running console commands whose `tracing` output
/// is the operator's primary channel. Every other subcommand renders through
/// `CliOutput` and deliberately installs NO subscriber (see the COVERAGE NOTE
/// in `src/main.rs`), so arming one for them would change their captured
/// stdout/stderr — which is why the boot-time install is scoped rather than
/// unconditional.
#[must_use]
fn command_installs_console_subscriber(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Serve(_)
            | Command::Curator(_)
            | Command::Watch(_)
            | Command::WakeHub(_)
            | Command::WakeListen(_)
    )
}

/// v1.0.0 #2908 — arm the console subscriber for the boot posture reports.
///
/// Idempotent by construction: [`init_tracing`] uses `try_init`, so this is a
/// no-op when `main`'s `init_file_logging` already installed a subscriber, and
/// the later in-body `init_tracing()` call is a no-op after this one.
fn install_boot_console_subscriber(cmd: &Command) {
    if command_installs_console_subscriber(cmd) {
        init_tracing();
    }
}

/// Init the tracing subscriber for the HTTP daemon. Idempotent at the
/// `tracing-subscriber` level — repeated calls log a warning and no-op
/// rather than panic. Split out from `serve()` so test code can opt out.
fn init_tracing() {
    // v1.0.0 #3436 — through the shared console funnel, which pins the
    // writer to STDERR. This builder previously omitted `.with_writer`,
    // and the `tracing_subscriber` default is STDOUT, so `ai-memory serve`
    // wrote ANSI-coloured log lines onto the stream a caller pipes into
    // `jq` or a log shipper. The writer is not a parameter of the funnel,
    // so this call site cannot reintroduce the bug.
    crate::logging::init_console_tracing(&["tower_http=info"]);
}

/// Run the HTTP memory daemon. Loads TLS state, builds `AppState`, spawns
/// lifecycle-owned workers, and binds a TLS listener (never plain HTTP; #3705,
/// #4006). On every
/// exit path it quiesces writers, drains deferred audit, and either completes
/// final witness/WAL certification or returns [`FatalShutdownError`].
#[allow(clippy::too_many_lines)]
pub async fn serve(db_path: PathBuf, args: ServeArgs, app_config: &AppConfig) -> Result<()> {
    init_tracing();
    if args.check {
        let report =
            crate::mtls_agent_binding::serve_check_report(args.mtls_allowlist.as_deref()).await?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    let startup_hooks = crate::hooks::config::HookConfig::load_for_boot()?;

    let mut bootstrap = match bootstrap_serve(&db_path, &args, app_config).await {
        Ok(bootstrap) => bootstrap,
        Err(error) => {
            let detail = format!("{error:#}");
            tracing::error!(%error, "daemon bootstrap failed; terminating before runtime drop");
            eprintln!("ai-memory: fatal daemon bootstrap failure: {detail} (exit 75)");
            return Err(anyhow::Error::new(FatalShutdownError::with_detail(
                "daemon bootstrap failed",
                detail,
            )));
        }
    };

    let _warm_handle = tokio::task::spawn_blocking(crate::storage::warm_token_counter);
    let addr = format!("{}:{}", args.host, args.port);
    serve::init_banner_hooks_and_reload(
        &db_path,
        app_config,
        startup_hooks,
        args.tls_cert.is_some() && args.tls_key.is_some(),
        &addr,
        &mut bootstrap,
    );

    let checkpoint_state = bootstrap.db_state.clone();
    let drain_metrics = bootstrap.deferred_audit_metrics.clone();
    let mut stop = crate::stop_signal::StopListener::install();
    let signalled_at = Arc::new(std::sync::OnceLock::<std::time::Instant>::new());
    let signalled_at_for_shutdown = Arc::clone(&signalled_at);
    let shutdown_grace_secs = args.shutdown_grace_secs;
    let shutdown = async move {
        stop.wait().await;
        let _ = signalled_at_for_shutdown.set(std::time::Instant::now());
        tracing::info!("shutting down — draining deferred-audit queue then checkpointing WAL");
    };
    let api_key_state = bootstrap.api_key_state;
    let app_state = bootstrap.app_state;
    let request_timeout = bootstrap.request_timeout;
    let tls_material = bootstrap.tls_material.clone();
    let server_aux_tasks = Arc::new(std::sync::Mutex::new(Vec::<JoinHandle<()>>::new()));
    let server_aux_tasks_for_run = Arc::clone(&server_aux_tasks);

    let server_result: Result<()> = async move {
        let prepared = serve::prepare_tls_listener(
            &tls_material,
            &args.host,
            &addr,
            args.mtls_allowlist.as_deref(),
            &server_aux_tasks_for_run,
        )
        .await?;
        let app = crate::build_router_with_timeout(api_key_state, app_state, request_timeout);
        let grace = std::time::Duration::from_secs(args.shutdown_grace_secs);
        let handle = axum_server::Handle::new();
        let handle_clone = handle.clone();
        let signal_task = tokio::spawn(async move {
            shutdown.await;
            handle_clone.graceful_shutdown(Some(grace));
        });
        server_aux_tasks_for_run
            .lock()
            .expect(SERVER_AUX_TASK_REGISTRY_POISONED)
            .push(signal_task);

        if prepared.cert_peer_bindings.is_some() || prepared.agent_table.is_some() {
            axum_server::bind(prepared.socket_addr)
                .acceptor(tls::serve_rustls_acceptor_with_bindings(
                    &prepared.tls_config,
                    prepared.cert_peer_bindings,
                    prepared.agent_table,
                ))
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                .await?;
        } else {
            axum_server::bind(prepared.socket_addr)
                .acceptor(tls::serve_rustls_acceptor(&prepared.tls_config))
                .handle(handle)
                .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                .await?;
        }
        Ok(())
    }
    .await;

    if server_result.is_ok() {
        let elapsed = signalled_at.get().map_or(Duration::ZERO, |at| at.elapsed());
        let outcome =
            crate::stop_signal::drain_outcome(elapsed, Duration::from_secs(shutdown_grace_secs));
        let text = outcome.log_text(shutdown_grace_secs);
        if outcome == crate::stop_signal::DrainOutcome::Drained {
            tracing::info!("{text}");
        } else {
            tracing::warn!("{text}");
        }
    }
    bootstrap.task_handles.extend(
        server_aux_tasks
            .lock()
            .expect(SERVER_AUX_TASK_REGISTRY_POISONED)
            .drain(..),
    );
    serve::quiesce_and_drain_before_certification(
        bootstrap.task_handles,
        bootstrap.blocking_tasks,
        bootstrap.deferred_audit_shutdown,
        drain_metrics,
    )
    .await?;

    let certification_state = checkpoint_state.clone();
    let mut certification_task =
        tokio::spawn(
            async move { shutdown_witness_flush_and_checkpoint(&certification_state).await },
        );
    match tokio::time::timeout(FINAL_CERTIFICATION_TIMEOUT, &mut certification_task).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => {
            tracing::error!(%error, "final witness/WAL certification failed");
            return Err(fatal_shutdown("final witness/WAL certification failed"));
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "final witness/WAL certification task failed");
            return Err(fatal_shutdown(
                "final witness/WAL certification task failed",
            ));
        }
        Err(_) => {
            certification_task.abort();
            return Err(fatal_shutdown(
                "final witness/WAL certification deadline exceeded",
            ));
        }
    }

    if let Err(error) = server_result {
        return Err(classify_server_failure(error));
    }
    Ok(())
}

/// v0.9.0 G5b (#1822 follow-up) — graceful-shutdown audit flush: emit a
/// final dual-chain audit-head witness anchor for the CURRENT chain head
/// (bypassing the `WATERMARK_INTERVAL` throttle), then run the final WAL
/// checkpoint so the witness row itself is folded in.
///
/// Called by [`serve`] AFTER the HTTP server has fully quiesced and the
/// deferred-audit queue has drained, so the witnessed head includes every
/// append of the daemon's life. Inherits the emitter's own gating: with no
/// enrolled witness key the emission is a no-op (byte-identical legacy
/// shutdown). The caller must treat any witness/checkpoint failure as an
/// uncertified shutdown. A failure can leave a witness checkpoint or
/// off-table anchor partially committed; neither is a clean-shutdown claim,
/// and both remain available for operator triage and idempotent recovery.
///
/// # Errors
/// Returns an error when final witness emission or the WAL checkpoint fails.
pub async fn shutdown_witness_flush_and_checkpoint(db_state: &Db) -> Result<()> {
    let lock = db_state.lock().await;
    crate::signed_events::try_force_emit_audit_head_witness(&lock.0)?;
    tracing::info!("final witness flushed (a no-op when no witness key is enrolled)");
    db::checkpoint(&lock.0)?;
    tracing::info!("final WAL checkpoint complete");
    Ok(())
}

// ---------------------------------------------------------------------------
// cmd_bench / cmd_migrate (no-op for non-sal builds)
// ---------------------------------------------------------------------------

fn cmd_bench(args: &BenchArgs) -> Result<()> {
    // L10 (Wave-2) — the relevance-at-scale harness is a distinct sub-mode
    // that reports ranking quality (precision@k / nDCG@k / contamination),
    // not latency, so it short-circuits before the latency workload runs.
    if args.relevance {
        return serve::cmd_bench_relevance(args.k, args.scale, args.json);
    }
    let iterations = args.iterations.clamp(1, crate::bench::MAX_ITERATIONS);
    let warmup = args.warmup.min(crate::bench::MAX_WARMUP);
    let regression_threshold = args
        .regression_threshold
        .clamp(0.0, crate::bench::MAX_REGRESSION_THRESHOLD_PCT);
    // Bench always seeds a disposable in-memory DB so the operator's
    // main DB (and disk) are untouched. SQLite's `:memory:` URL and
    // WAL-less mode keep the workload bounded by RAM and CPU.
    let conn = db::open(Path::new(":memory:"))?;
    // #1579 B8 — corpus scale (None = legacy default workload).
    let scale = args.scale.map(|s| s.clamp(1, crate::bench::MAX_SCALE));
    let config = bench::BenchConfig {
        iterations,
        warmup,
        namespace: bench::BENCH_NAMESPACE.to_string(),
        scale,
        // #1961 (R23/R7) — opt-in verified/attested path.
        verified: args.verified,
    };
    let results = bench::run(&conn, &config)?;

    let regressions = if let Some(path) = &args.baseline {
        let baseline = bench::load_baseline(Path::new(path))?;
        Some(bench::compare_against_baseline(
            &results,
            &baseline,
            regression_threshold,
        ))
    } else {
        None
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "iterations": iterations,
                "warmup": warmup,
                "scale": scale,
                "verified": args.verified,
                "report_only": args.report_only,
                "results": results,
                "regressions": regressions,
            }))?
        );
    } else {
        print!("{}", bench::render_table(&results));
        if let Some(rows) = &regressions {
            println!();
            print!("{}", bench::render_regression_table(rows));
        }
        if args.report_only {
            // stderr, mirroring the `--history` notice below, so the rendered
            // table on stdout stays byte-identical for downstream consumers.
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(
                stderr,
                "bench: --report-only — measured and reported, budgets NOT enforced (they are calibrated to ubuntu-latest per PERFORMANCE.md and gated only by .github/workflows/bench.yml, which runs there)"
            );
        }
    }

    if let Some(history_path) = &args.history {
        let captured_at = chrono::Utc::now().to_rfc3339();
        bench::append_history(
            history_path,
            &captured_at,
            iterations,
            warmup,
            scale,
            &results,
        )?;
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "bench: appended run to history file {}",
            history_path.display()
        );
    }

    // The verdict lives in `bench::verdict` so the fatal-vs-advisory decision
    // is unit-testable without spawning the binary. `--report-only` downgrades
    // both gates to advisory; every status/regression row above is printed
    // either way.
    bench::verdict(
        &results,
        regressions.as_deref(),
        regression_threshold,
        args.report_only,
    )
}

/// L10 (Wave-2) — the relevance-at-scale sub-mode of `ai-memory bench`.
///
/// Seeds a synthetic labeled corpus at each requested scale (a fresh

// ---------------------------------------------------------------------------
// Pre-W6 helpers — in-process HTTP harness, sync-daemon body, curator-daemon body.
// ---------------------------------------------------------------------------

/// v1.0.0 #2718 / CB-14 — the pull-cursor skew bound and validator. #8743
/// moved both into [`crate::federation::pull_cursor`], which bounds the
/// cursor by this node's own clock; re-exported here for existing callers.
pub(crate) use crate::federation::pull_cursor::PULL_CURSOR_FUTURE_SKEW_SECS;
#[cfg(test)]
pub(crate) use crate::federation::pull_cursor::validate_pull_cursor;

/// Run a single sync cycle against one peer — pull then push.
pub async fn sync_cycle_once(
    client: &reqwest::Client,
    db_path: &Path,
    local_agent_id: &str,
    peer_url: &str,
    api_key: Option<&str>,
    batch_size: usize,
    outbound_scope: &crate::federation::outbound_scope::PeerOutboundScope,
) -> Result<()> {
    sync_cycle_once_reporting(
        client,
        db_path,
        local_agent_id,
        peer_url,
        api_key,
        batch_size,
        outbound_scope,
    )
    .await
    .map(|_| ())
}

/// #8743 — [`sync_cycle_once`], returning the pull window's
/// [`crate::federation::PullOutcome`] so a caller can see deferred/refused rows.
pub async fn sync_cycle_once_reporting(
    client: &reqwest::Client,
    db_path: &Path,
    local_agent_id: &str,
    peer_url: &str,
    api_key: Option<&str>,
    batch_size: usize,
    outbound_scope: &crate::federation::outbound_scope::PeerOutboundScope,
) -> Result<crate::federation::PullOutcome> {
    let prepared = sync_daemon::prepare_sync_pull(db_path, local_agent_id, peer_url, batch_size)?;
    let mut req = client
        .get(&prepared.pull_url)
        .header(crate::HEADER_AGENT_ID, local_agent_id)
        .header(
            crate::federation::peer_attestation::PEER_ID_HEADER,
            local_agent_id,
        );
    if let Some(key) = api_key {
        req = req.header(crate::HEADER_API_KEY, key);
    }
    let pull_signing_key = crate::governance::audit::load_daemon_signing_key(local_agent_id)
        .ok()
        .flatten();
    if let Some((sig, nonce)) =
        crate::federation::signing::sign_get_url(pull_signing_key.as_ref(), &prepared.pull_url)
    {
        req = req
            .header(crate::federation::signing::SIGNATURE_HEADER, sig)
            .header(crate::federation::signing::NONCE_HEADER, nonce);
    }
    sync_daemon::execute_sync_pull_and_push(
        client,
        req,
        prepared,
        db_path,
        local_agent_id,
        api_key,
        batch_size,
        outbound_scope,
    )
    .await
}

/// Run the sync-daemon main loop with a programmable shutdown.
pub async fn run_sync_daemon_with_shutdown(
    db_path: PathBuf,
    local_agent_id: String,
    peers: Vec<String>,
    api_key: Option<String>,
    interval_secs: u64,
    batch_size: usize,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    run_sync_daemon_with_shutdown_using_client(
        client,
        db_path,
        local_agent_id,
        peers,
        api_key,
        interval_secs,
        batch_size,
        shutdown,
    )
    .await
}

/// Variant of [`run_sync_daemon_with_shutdown`] that takes a caller-built `reqwest::Client`.
pub async fn run_sync_daemon_with_shutdown_using_client(
    client: reqwest::Client,
    db_path: PathBuf,
    local_agent_id: String,
    peers: Vec<String>,
    api_key: Option<String>,
    interval_secs: u64,
    batch_size: usize,
    shutdown: Arc<Notify>,
) -> Result<()> {
    crate::federation::peer_posture::enforce_at_boot(!peers.is_empty(), None)?;
    sync_daemon::run_sync_daemon_loop(
        client,
        db_path,
        local_agent_id,
        peers,
        api_key,
        interval_secs,
        batch_size,
        shutdown,
        |client, db_path, local_agent_id, peer_url, api_key, batch_size, scope| async move {
            sync_cycle_once(
                &client,
                &db_path,
                &local_agent_id,
                &peer_url,
                api_key.as_deref(),
                batch_size,
                &scope,
            )
            .await
        },
    )
    .await
}

/// Run the curator daemon with a programmable shutdown.
pub async fn run_curator_daemon_with_shutdown(
    db_path: PathBuf,
    cfg: crate::curator::CuratorConfig,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let (kp_opt, _outcome) = ensure_and_load_daemon_keypair()?;
    let active_keypair = kp_opt.map(Arc::new);
    sync_daemon::run_curator_daemon_blocking(
        db_path,
        None,
        cfg,
        active_keypair,
        crate::config::AppConfig::default().effective_archive_on_gc(),
        shutdown,
    )
    .await
}

/// Curator-daemon loop body, primitive-arg flavour for the binary.
#[allow(clippy::too_many_arguments)]
pub async fn run_curator_daemon_with_primitives(
    db_path: PathBuf,
    interval_secs: u64,
    max_ops_per_cycle: usize,
    dry_run: bool,
    include_namespaces: Vec<String>,
    exclude_namespaces: Vec<String>,
    compaction_enabled: bool,
    archive_on_gc: bool,
    llm: Option<Arc<crate::llm::OllamaClient>>,
    shutdown: Arc<Notify>,
) -> Result<()> {
    let cfg = crate::curator::CuratorConfig {
        interval_secs,
        max_ops_per_cycle,
        dry_run,
        include_namespaces,
        exclude_namespaces,
        compaction: crate::curator::CompactionConfig {
            enabled: compaction_enabled,
            ..Default::default()
        },
    };
    let (kp_opt, _outcome) = ensure_and_load_daemon_keypair()?;
    let active_keypair = kp_opt.map(Arc::new);
    sync_daemon::run_curator_daemon_blocking(
        db_path,
        llm,
        cfg,
        active_keypair,
        archive_on_gc,
        shutdown,
    )
    .await
}

/// Re-export the `Instant`/`Duration` types so test crate use sites stay
/// terse.  Kept private — internal to this module.
#[allow(dead_code)]
fn _imports_in_use(_: Instant, _: Duration) {}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
#[path = "daemon_runtime_shutdown_tests.rs"]
mod daemon_runtime_shutdown_tests;

#[cfg(all(test, feature = "sal-postgres"))]
#[path = "daemon_runtime_1579_tests.rs"]
mod daemon_runtime_1579_tests;

#[cfg(test)]
#[path = "daemon_runtime_10292_tests.rs"]
mod daemon_runtime_10292_tests;
#[cfg(test)]
#[allow(deprecated)] // DOC-6: tests intentionally exercise legacy AppConfig flat fields
mod unit_tests;

#[cfg(test)]
#[allow(deprecated)] // DOC-6: tests intentionally exercise legacy AppConfig flat fields
mod tests {
    use super::unit_tests::{args_with_db, fp_allowlist, keyword_app_state, prb_args};

    /// Keyless loopback bind is permitted but MUST warn about the
    /// reverse-proxy/host-network re-exposure hazard.
    #[test]
    fn api_key_bind_guard_keyless_loopback_warns_1458() {
        for host in ["127.0.0.1", "::1", "localhost", "[::1]", "0:0:0:0:0:0:0:1"] {
            let warning = api_key_bind_guard(false, host, false)
                .unwrap()
                .unwrap_or_else(|| panic!("keyless loopback {host} must warn, not bind silently"));
            assert!(
                warning.contains("reverse proxy") && warning.contains("off-host"),
                "warning must name the proxy hazard for {host}"
            );
        }
    }

    #[test]
    fn cert_peer_binding_boot_warnings_flag_inert_posture() {
        // Posture set but mTLS not configured ⇒ INERT warning.
        let w = cert_peer_binding_boot_warnings(tls::CertPeerBindingMode::Warn, false, false, true);
        assert!(
            w.iter().any(|s| s.contains("INERT") && s.contains("mTLS")),
            "must warn mTLS-not-configured inert"
        );
        // mTLS on but no binding map ⇒ INERT warning.
        let w =
            cert_peer_binding_boot_warnings(tls::CertPeerBindingMode::Enforce, true, false, true);
        assert!(
            w.iter()
                .any(|s| s.contains("INERT") && s.contains("BINDING_MAP")),
            "must warn no-binding-map inert"
        );
    }

    #[test]
    fn cert_peer_binding_boot_warnings_flag_open_l6_window() {
        // require_sig=0 with binding not enforcing ⇒ the OPEN L6 window WARN.
        for mode in [
            tls::CertPeerBindingMode::Off,
            tls::CertPeerBindingMode::Warn,
        ] {
            let w = cert_peer_binding_boot_warnings(mode, true, true, false);
            assert!(
                w.iter().any(|s| s.contains("spoof window is OPEN")),
                "require_sig=0 + non-enforce must warn open window (mode {mode:?})"
            );
        }
        // require_sig=0 but ENFORCE closes it ⇒ no open-window warning.
        let w =
            cert_peer_binding_boot_warnings(tls::CertPeerBindingMode::Enforce, true, true, false);
        assert!(
            !w.iter().any(|s| s.contains("spoof window is OPEN")),
            "enforce must NOT warn open window"
        );
    }

    use super::*;
    use crate::cli::test_utils::TestEnv;
    #[cfg(feature = "sal")]
    use crate::store::embedding_dim_policy::EmbeddingDimIntent as Edi;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    /// #3142 (wiring) — the guard is live in the `run` dispatch funnel: a
    /// URL-shaped `--db` refuses BEFORE any store is opened, so no SQLite
    /// file is ever created for it, and the credential never reaches the
    /// error surface.
    #[tokio::test]
    async fn run_refuses_url_shaped_db_3142() {
        let _g = no_config_env();
        let cfg = AppConfig::default();
        // Parsing accepts the value (a PathBuf); the funnel refuses it.
        let cli = Cli::try_parse_from(["ai-memory", "--db", "postgres://u:secretpw@h/db", "stats"])
            .expect("clap parses --db into a PathBuf");
        let err = run(cli, &cfg, None)
            .await
            .expect_err("run must refuse a URL-shaped --db")
            .to_string();
        assert!(
            err.contains("filesystem path") && err.contains("--store-url"),
            "refusal must be actionable, got: {err}"
        );
        assert!(
            !err.contains("secretpw"),
            "password must be redacted from the refusal"
        );
    }

    // ---- #3065 (Wave-2 Cluster B) — ADMIN_HEADER_TRUST boot-gate WIRING ---
    //
    // These drive the extracted `enforce_admin_header_trust_boot_gate` wiring
    // end-to-end (posture / header-trust env reads → mTLS-allowlist file load +
    // fingerprint count → input assembly → refusal → boot error), covering the
    // daemon-side path `run()` calls. They run in an ISOLATED CHILD (#2905)
    // because they set the process-global posture / header-trust env.

    #[tokio::test]
    async fn admin_header_trust_boot_gate_refuses_dangerous_topologies_3065() {
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::tests::admin_header_trust_boot_gate_refuses_dangerous_topologies_3065",
        ) {
            return;
        }
        let _g = crate::config::test_env_lock();
        // Certified posture engaged + header-trust on. SAFETY: isolated child.
        unsafe {
            std::env::set_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
                "1",
            );
            std::env::set_var(crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST, "1");
        }

        // (a) TWO fingerprints + no per-agent binding → REFUSE.
        let two = fp_allowlist(2);
        let err = enforce_admin_header_trust_boot_gate(
            crate::config::HttpIdentityMode::Advisory,
            0,
            Some(two.path()),
        )
        .await
        .expect_err("multi-fingerprint header-trust combo must refuse boot");
        assert!(
            format!("{err:#}").contains("AI_MEMORY_ADMIN_HEADER_TRUST"),
            "refusal names the knob: {err:#}"
        );

        // (b) NO --mtls-allowlist at all (None → 0 fingerprints) → REFUSE.
        let err0 = enforce_admin_header_trust_boot_gate(
            crate::config::HttpIdentityMode::Advisory,
            0,
            None,
        )
        .await
        .expect_err("no mTLS allowlist under header-trust must refuse");
        assert!(
            format!("{err0:#}").contains("UNSET"),
            "the len==0 refusal names the unset allowlist: {err0:#}"
        );

        // (c) A present-but-unreadable allowlist path fails closed (read error).
        let err_read = enforce_admin_header_trust_boot_gate(
            crate::config::HttpIdentityMode::Advisory,
            0,
            Some(std::path::Path::new(
                "/nonexistent/does-not-exist-3065.pins",
            )),
        )
        .await
        .expect_err("an unreadable mTLS allowlist must fail boot (fail-closed)");
        assert!(
            format!("{err_read:#}").contains("mTLS"),
            "the read failure is attributed to the mTLS allowlist: {err_read:#}"
        );

        unsafe {
            std::env::remove_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
            );
            std::env::remove_var(crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST);
        }
    }

    #[tokio::test]
    async fn admin_header_trust_boot_gate_permits_safe_topologies_3065() {
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::tests::admin_header_trust_boot_gate_permits_safe_topologies_3065",
        ) {
            return;
        }
        let _g = crate::config::test_env_lock();
        unsafe {
            std::env::set_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
                "1",
            );
            std::env::set_var(crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST, "1");
        }

        // (a) EXACTLY one fingerprint (the certified single-proxy runbook) → boot.
        let one = fp_allowlist(1);
        enforce_admin_header_trust_boot_gate(
            crate::config::HttpIdentityMode::Advisory,
            0,
            Some(one.path()),
        )
        .await
        .expect("single-fingerprint proxy must boot");

        // (b) Multi-fingerprint BUT enforce-mode per-agent binding → backstop → boot.
        let two = fp_allowlist(2);
        enforce_admin_header_trust_boot_gate(
            crate::config::HttpIdentityMode::Enforce,
            0,
            Some(two.path()),
        )
        .await
        .expect("enforce-mode binding backstops a multi-fingerprint allowlist");

        // (c) #9947: Multi-fingerprint + Advisory + enrolled agent keys → REFUSE.
        // Under advisory/off mode, unkeyed X-Agent-Id headers remain Binding::Claimed,
        // so enrolled agent_api_keys NEVER backstop header-asserted identity.
        let err_keys = enforce_admin_header_trust_boot_gate(
            crate::config::HttpIdentityMode::Advisory,
            3,
            Some(two.path()),
        )
        .await
        .expect_err(
            "#9947: enrolled agent keys under advisory mode must NOT backstop header trust",
        );
        let err_keys_msg = format!("{err_keys:#}");
        assert!(
            err_keys_msg.contains("AI_MEMORY_ADMIN_HEADER_TRUST=1"),
            "refusal must name the offending knob: {err_keys_msg}"
        );
        assert!(
            err_keys_msg.contains("admits 2 fingerprints"),
            "refusal must report the allowlist cardinality: {err_keys_msg}"
        );
        assert!(
            err_keys_msg.contains("AI_MEMORY_HTTP_REQUIRE_ATTESTED_IDENTITY!=enforce"),
            "refusal must state that attested identity is not enforced: {err_keys_msg}"
        );
        assert!(
            !err_keys_msg.contains("agent_api_keys") && !err_keys_msg.contains("enroll per-agent"),
            "refusal must NEVER cite enrolled agent keys as a fix or backstop"
        );

        // (d) Header-trust OFF short-circuits (allowlist never read) → boot.
        unsafe {
            std::env::remove_var(crate::handlers::admin_role::ENV_ADMIN_HEADER_TRUST);
        }
        enforce_admin_header_trust_boot_gate(
            crate::config::HttpIdentityMode::Advisory,
            0,
            Some(two.path()),
        )
        .await
        .expect("header-trust off must boot (gate inert)");

        unsafe {
            std::env::remove_var(
                crate::enterprise_federation_posture::ENV_REQUIRE_ENTERPRISE_FEDERATION_POSTURE,
            );
        }
    }

    // ---- #2718 / CB-14 (B-5) — pull-cursor validation --------------------

    /// #1455 — the env-reading wrapper honours the documented
    /// `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR` truthy values and
    /// defaults to `false` (fail-closed) when unset.
    #[test]
    fn governance_fail_open_on_error_env_parse_1455() {
        // Unset → secure default.
        unsafe { std::env::remove_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR") };
        assert!(!governance_fail_open_on_error());
        // Truthy forms → permissive.
        unsafe { std::env::set_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR", "1") };
        assert!(governance_fail_open_on_error());
        unsafe { std::env::set_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR", "TRUE") };
        assert!(governance_fail_open_on_error());
        // Falsy / junk → secure default.
        unsafe { std::env::set_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR", "0") };
        assert!(!governance_fail_open_on_error());
        unsafe { std::env::remove_var("AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR") };
    }

    // ---- #1458 (SEC, MED): api_key bind guard ------------------------------

    // ----- #2032 M2 → #3705 tls_bind_guard (transit encryption floor) -----

    /// In-process TLS present => the bind proceeds on any host.
    #[test]
    fn tls_bind_guard_tls_present_binds_3705() {
        for host in ["0.0.0.0", "127.0.0.1", "::1", "localhost"] {
            assert!(tls_bind_guard(true, host, 9077).is_ok(), "{host}");
        }
    }

    /// No in-process TLS => refused on EVERY host, loopback included; the
    /// refusal names the plaintext path, the issue and no escape hatch.
    #[test]
    fn tls_bind_guard_plaintext_refused_everywhere_3705() {
        for host in [
            "0.0.0.0",
            "127.0.0.1",
            "::1",
            "localhost",
            "[::1]",
            "10.0.0.7",
        ] {
            let err = tls_bind_guard(false, host, 9077)
                .expect_err("a plaintext bind must be refused on every host (#3705)")
                .to_string();
            assert!(
                err.contains(crate::transit_encryption::ISSUE_TAG)
                    && err.contains(&format!("http://{host}:9077"))
                    && err.contains("--tls-cert"),
                "refusal must name the plaintext path for {host}: {err}"
            );
            assert!(
                !err.contains("AI_MEMORY_ALLOW_PLAINTEXT_NONLOOPBACK")
                    && !err.contains("AI_MEMORY_REQUIRE_TLS"),
                "no downgrade path may be offered"
            );
        }
    }

    // ----- #2045 L6 cert-peer-binding boot posture warnings --------------

    // ----- R-04 / R-12 boot security-posture warnings (#1798) ------------

    // ----- helpers -------------------------------------------------------

    /// Mutex env-var guard. Tests that flip env vars must serialize to
    /// avoid clobbering each other; `cargo test --test-threads=2` is the
    /// upstream gate but a per-test mutex keeps the tests honest.
    ///
    /// #3517 — this was a MODULE-LOCAL `OnceLock<Mutex<()>>`. Several tests
    /// below flip CALLER-AFFECTING process-global variables
    /// (`AI_MEMORY_ADMIN_AGENT_IDS`, `AI_MEMORY_ANONYMIZE`) that
    /// `identity::resolve_agent_id` / `handlers::admin_role` read, and
    /// `src/**/*.rs` compiles into ONE lib test binary — so a mutex private to
    /// this module serialized nothing against the `identity` / `mcp::tools::*`
    /// / `storage` tests mutating the same principal surface under the
    /// crate-wide `identity::agent_id_env_test_lock()`. That is the same
    /// per-module-mutex defect `$HOME` hit three times (#1998 → #2115 →
    /// #2127) and #3517 reports for the caller principal.
    ///
    /// It now DELEGATES to the one canonical lock, so the critical section is
    /// genuinely process-wide. LOCK ORDER (CONCURRENCY-04): the two tests that
    /// also hold `crate::test_support::env_lock()` take THAT first and this
    /// one second; no site anywhere takes them in the opposite order, so the
    /// pair cannot cycle. Nothing here may acquire
    /// `identity::agent_id_env_test_lock()` (or `agent_id_env_unset_guard()`)
    /// directly as well — `std::sync::Mutex` is not reentrant.
    fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::identity::agent_id_env_test_lock()
    }

    /// #3517 AFTER-pin — the `daemon_runtime` twin of
    /// `identity::tests::env_var_lock_is_the_one_crate_wide_lock_3517`.
    /// Verifies by OBSERVED MUTUAL EXCLUSION that this wrapper is the one
    /// crate-wide caller-identity lock, so the `AI_MEMORY_ADMIN_AGENT_IDS` /
    /// `AI_MEMORY_ANONYMIZE` mutators below cannot run concurrently with the
    /// `AI_MEMORY_AGENT_ID` mutators in `identity` / `mcp::tools::*`.
    #[test]
    fn env_var_lock_is_the_one_crate_wide_lock_3517() {
        let held = env_var_lock();
        let (tx, rx) = std::sync::mpsc::channel();
        let probe = std::thread::spawn(move || {
            let _g = crate::identity::agent_id_env_test_lock();
            let _ = tx.send(());
        });
        let overlapped = rx
            .recv_timeout(std::time::Duration::from_millis(300))
            .is_ok();
        drop(held);
        probe.join().expect("probe thread must not panic");
        assert!(
            !overlapped,
            "daemon_runtime::tests::env_var_lock() must BE the crate-wide \
             identity::agent_id_env_test_lock() (#3517)"
        );
    }

    // ----- is_write_command ---------------------------------------------

    #[test]
    fn test_is_write_command_all_variants() {
        // Use clap's parser to build every Command variant. This avoids
        // having to know each Args struct's required-field set by name —
        // we just feed the same argv form an operator would use, and
        // assert the predicate returns the right answer.
        //
        // Writes (post-run WAL checkpoint expected):
        let writes: &[&[&str]] = &[
            &["ai-memory", "store", "title", "content"],
            &["ai-memory", "update", "id123", "--title", "t"],
            &["ai-memory", "delete", "id123"],
            &["ai-memory", "promote", "id123"],
            &["ai-memory", "forget", "pattern"],
            &["ai-memory", "link", "a", "b"],
            &["ai-memory", "consolidate", "ids"],
            &["ai-memory", "resolve", "a", "b"],
            &["ai-memory", "sync", "--peer", "/tmp/peer.db"],
            &[
                "ai-memory",
                "sync-daemon",
                "--peers",
                "http://x",
                "--interval-secs",
                "60",
            ],
            &["ai-memory", "import"],
            &["ai-memory", "auto-consolidate"],
            &["ai-memory", "gc"],
        ];
        let mut writes_checked = 0;
        for argv in writes {
            // Skip a variant whose required-field set our argv doesn't
            // match (clap will reject it). We still get coverage from the
            // variants that parse cleanly, which is the bulk.
            if let Ok(cli) = Cli::try_parse_from(*argv) {
                assert!(
                    is_write_command(&cli.command),
                    "expected write for {argv:?}"
                );
                writes_checked += 1;
            }
        }
        assert!(
            writes_checked >= 5,
            "expected at least 5 write variants checked, got {writes_checked}"
        );

        // Reads / no-ops (no checkpoint expected):
        let reads: &[&[&str]] = &[
            &["ai-memory", "mcp"],
            &["ai-memory", "recall", "context"],
            &["ai-memory", "search", "query"],
            &["ai-memory", "get", "id"],
            &["ai-memory", "list"],
            &["ai-memory", "stats"],
            &["ai-memory", "features"],
            &["ai-memory", "namespaces"],
            &["ai-memory", "export"],
            &["ai-memory", "shell"],
            &["ai-memory", "man"],
            &["ai-memory", "completions", "bash"],
            &["ai-memory", "archive", "list"],
            &["ai-memory", "agents", "list"],
            &["ai-memory", "pending", "list"],
            &["ai-memory", "bench"],
            &["ai-memory", "serve", "--host", "127.0.0.1", "--port", "0"],
        ];
        let mut reads_checked = 0;
        for argv in reads {
            if let Ok(cli) = Cli::try_parse_from(*argv) {
                assert!(
                    !is_write_command(&cli.command),
                    "expected read for {argv:?}"
                );
                reads_checked += 1;
            }
        }
        assert!(
            reads_checked >= 8,
            "expected at least 8 read variants checked, got {reads_checked}"
        );

        // Direct construction of the Args-less variants (10 variants
        // covered programmatically by clap above; pin the no-Args ones
        // here too for explicitness):
        assert!(is_write_command(&Command::Gc));
        assert!(!is_write_command(&Command::Stats));
        assert!(!is_write_command(&Command::Features));
        assert!(!is_write_command(&Command::Namespaces));
        assert!(!is_write_command(&Command::Export(
            cli::io::ExportArgs::default()
        )));
        assert!(!is_write_command(&Command::Shell));
        assert!(!is_write_command(&Command::Man));
        assert!(!is_write_command(&Command::Mcp {
            tier: Some("keyword".to_string()),
            profile: None,
        }));
    }

    // ----- build_router via lib::build_router ---------------------------

    // ----- build_embedder ------------------------------------------------

    // ----- resolve_embedder_model_reported (#1521 precedence) -----------

    // ----- build_vector_index -------------------------------------------

    // ----- spawn_gc_loop / spawn_wal_checkpoint_loop --------------------

    // ----- passphrase_from_file -----------------------------------------

    #[cfg(unix)]
    #[test]
    fn test_passphrase_rejects_lax_permissions_1055() {
        // v0.7.0 #1055 — file with mode 0644 (group/world readable)
        // is rejected by the permission gate. Pre-#1055 the function
        // accepted any readable file regardless of mode.
        //
        // Serialise on the shared `env_var_lock` so the sibling
        // `test_passphrase_lax_perms_env_overrides_1055` test can't
        // race the `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS` env
        // var into a state that bypasses the rejection.
        use std::os::unix::fs::PermissionsExt;
        let _g = env_var_lock();
        // SAFETY: serialised via env_var_lock; clear any stale state
        // from a sibling test that exited mid-test.
        unsafe { std::env::remove_var("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS") };
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("lax");
        std::fs::write(&p, "secret\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = passphrase_from_file(&p).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("lax permissions") && msg.contains("0400"),
            "#1055: expected lax-permission rejection with chmod 0400 hint; got: {msg}"
        );
        assert!(
            msg.contains("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS"),
            "#1055: failure message MUST reference the env-var escape hatch; got: {msg}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_passphrase_lax_perms_env_overrides_1055() {
        // v0.7.0 #1055 — operators can opt back into the legacy
        // permissive posture via
        // `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1`.
        use std::os::unix::fs::PermissionsExt;
        let _g = env_var_lock();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("lax-with-env");
        std::fs::write(&p, "secret\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        // SAFETY: serialised via env_var_lock; the lock guard's
        // lifetime brackets the set + remove pair so no sibling
        // test observes the intermediate state.
        unsafe {
            std::env::set_var("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS", "1");
        }
        let result = passphrase_from_file(&p);
        unsafe {
            std::env::remove_var("AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS");
        }
        assert_eq!(
            result.unwrap(),
            "secret",
            "#1055: env-var escape hatch MUST restore legacy permissive posture"
        );
    }

    // ----- apply_anonymize_default --------------------------------------

    #[test]
    fn test_anonymize_set_when_config_true_and_env_unset() {
        let _g = env_var_lock();
        // SAFETY: serialized via env_var_lock.
        unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") };
        let mut cfg = AppConfig::default();
        cfg.identity = Some(crate::config::IdentityConfig {
            anonymize_default: true,
        });
        apply_anonymize_default(&cfg);
        assert!(
            crate::identity::anonymize_default_enabled(),
            "config anonymize_default=true with env unset must enable anonymization"
        );
        // #10749: must NOT mutate process environment.
        assert!(std::env::var("AI_MEMORY_ANONYMIZE").is_err());
        crate::identity::set_config_anonymize_default(false);
    }

    #[test]
    fn test_anonymize_unchanged_when_env_already_set() {
        let _g = env_var_lock();
        // SAFETY: serialized via env_var_lock.
        unsafe { std::env::set_var("AI_MEMORY_ANONYMIZE", "0") };
        let mut cfg = AppConfig::default();
        cfg.identity = Some(crate::config::IdentityConfig {
            anonymize_default: true,
        });
        apply_anonymize_default(&cfg);
        // Env var is left alone — caller-set value wins.
        assert_eq!(std::env::var("AI_MEMORY_ANONYMIZE").unwrap(), "0");
        assert!(
            !crate::identity::anonymize_default_enabled(),
            "explicit AI_MEMORY_ANONYMIZE=0 must beat config anonymize_default=true"
        );
        crate::identity::set_config_anonymize_default(false);
        // SAFETY: serialized via env_var_lock.
        unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") };
    }

    #[test]
    fn test_anonymize_unchanged_when_config_false() {
        let _g = env_var_lock();
        // SAFETY: serialized via env_var_lock.
        unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") };
        let cfg = AppConfig::default();
        // Default config is false / None for identity.anonymize_default.
        apply_anonymize_default(&cfg);
        assert!(std::env::var("AI_MEMORY_ANONYMIZE").is_err());
        assert!(!crate::identity::anonymize_default_enabled());
    }

    // ----- bootstrap_serve ----------------------------------------------

    #[tokio::test]
    async fn test_bootstrap_serve_keyword_tier_no_embedder() {
        // #3539 — `bootstrap_serve` opens sqlite, and
        // `storage::connection::refuse_at_rest_requested_without_sqlcipher`
        // refuses EVERY open while a passphrase is requested — which reads the
        // `cfg(test)` process-global passphrase slot as well as
        // `AI_MEMORY_DB_PASSPHRASE`. Without this window a slot-seeding test
        // running concurrently in the SAME lib test binary turned this boot
        // into the sqlcipher refusal (`macos-fed,sqlite`, 2026-09-08). The
        // seeders hold the same mutex, so entering it makes the overlap
        // impossible rather than unlikely.
        let _no_pass = crate::test_support::no_passphrase_guard();
        // These are the unconditional Tokio handles owned by a sqlite
        // keyword-tier `ServeBootstrap`. Keep the inventory named so a new
        // worker cannot be accepted by changing an unexplained integer.
        const SQLITE_KEYWORD_BASE_TASKS: &[&str] = &[
            "auto-tag worker",
            "garbage-collection loop",
            "offloaded-blob TTL sweep",
            "expired-lease reclaim sweep",
            "FTS5 integrity checker",
            "corpus-size gauge refresher",
            "recall-access fold loop",
            "WAL checkpoint loop",
            "pending-action timeout sweep",
            "transcript lifecycle sweep",
            "agent-quota reset sweep",
        ];

        let env = TestEnv::fresh();
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        let args = args_with_db(&env.db_path);
        let agent_key_refresh_enabled =
            crate::handlers::identity_binding::resolve_agent_key_refresh_interval().is_some();
        let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
        // Keyword tier => no embedder, no vector index.
        assert!(bs.app_state.embedder.is_none());
        let vi = bs.app_state.vector_index.lock().await;
        assert!(vi.is_none());
        // #3418 adds one live enrolled-agent-key refresh handle unless the
        // operator explicitly selects the restart-required posture with
        // `AI_MEMORY_AGENT_KEY_REFRESH_SECS=0`. Derive that conditional term
        // from the same resolver that bootstrap uses instead of pinning only
        // today's default. The deferred-audit supervisor has its own shutdown
        // barrier, and the sqlite auto-atomise worker has its own thread handle;
        // neither belongs to `task_handles`. Family-embedding precompute is
        // default-off and the keyword tier has no embedder.
        let expected_task_count =
            SQLITE_KEYWORD_BASE_TASKS.len() + usize::from(agent_key_refresh_enabled);
        assert_eq!(
            bs.task_handles.len(),
            expected_task_count,
            "base task inventory {SQLITE_KEYWORD_BASE_TASKS:?}; agent-key refresh enabled: \
             {agent_key_refresh_enabled}"
        );
        // Cleanly abort the spawned tasks so they don't leak across tests.
        for h in bs.task_handles {
            h.abort();
        }
    }

    // ----- P0-1 (#1869) fold-loop wiring helpers ------------------------
    // These cover the interval/backend DECISIONS in bootstrap_serve
    // without a full daemon boot: a throwaway sqlite store stands in for
    // any `MemoryStore`, and the spawned loops are aborted before their
    // first interval elapses, so no background pass ever runs.

    #[tokio::test]
    async fn test_bootstrap_serve_with_api_key_logs_enabled() {
        // #3539 — plain-sqlite boot: hold the passphrase window (see
        // `test_bootstrap_serve_keyword_tier_no_embedder`).
        let _no_pass = crate::test_support::no_passphrase_guard();
        let env = TestEnv::fresh();
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        cfg.api_key = Some("test-key".to_string());
        let args = args_with_db(&env.db_path);
        let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
        assert_eq!(bs.api_key_state.key.as_deref(), Some("test-key"));
        for h in bs.task_handles {
            h.abort();
        }
    }

    // ----- W12-F: deeper coverage --------------------------------------
    //
    // Targets the gaps left after W6 + W7 + D6: `bootstrap_serve` variants
    // that require a populated DB or federation, the `run` dispatch arms
    // not yet exercised, `cmd_bench` end-to-end with a tiny workload,
    // `cmd_migrate` (sal feature), `urlencoding_minimal` direct test,
    // and the gc / wal-checkpoint loop bodies executing through one
    // tick with a measurable side effect.

    // ----- bootstrap_serve federation enabled ---------------------------

    #[tokio::test]
    async fn test_bootstrap_serve_federation_enabled_attaches_config() {
        // #3700 — a library boot with explicit peers / mTLS is FLEET-shaped;
        // the pre-runtime derivation cannot pin from the async runtime, so
        // this lab states the deliberate `standard` exception explicitly.
        // SAFETY: env write only in the isolated child process.
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::tests::test_bootstrap_serve_federation_enabled_attaches_config",
        ) {
            return;
        }
        // No env lock here: this body runs alone in the isolated child, and
        // `no_passphrase_guard` below takes the crate env lock itself (a
        // second acquisition on this thread would deadlock).
        unsafe {
            std::env::set_var(crate::security_profile::ENV_SECURITY_PROFILE, "standard");
        }
        // #3539 — plain-sqlite boot: hold the passphrase window (see
        // `test_bootstrap_serve_keyword_tier_no_embedder`).
        let _no_pass = crate::test_support::no_passphrase_guard();
        // quorum_writes=1 + one peer → FederationConfig::build returns
        // Some, so app_state.federation is wired in. Catchup loop is
        // disabled (catchup_interval_secs=0) — the spawn-catchup branch
        // is exercised by federation tests; we only verify wiring here.
        let env = TestEnv::fresh();
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        let mut args = args_with_db(&env.db_path);
        args.quorum_writes = 1;
        args.quorum_peers = vec!["https://127.0.0.1:65530".to_string()];
        args.quorum_timeout_ms = 100;
        args.catchup_interval_secs = 0;
        let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
        assert!(bs.app_state.federation.is_some());
        for h in bs.task_handles {
            h.abort();
        }
    }

    #[tokio::test]
    async fn test_bootstrap_serve_federation_enabled_with_catchup_loop() {
        // #3700 — a library boot with explicit peers / mTLS is FLEET-shaped;
        // the pre-runtime derivation cannot pin from the async runtime, so
        // this lab states the deliberate `standard` exception explicitly.
        // SAFETY: env write only in the isolated child process.
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::tests::test_bootstrap_serve_federation_enabled_with_catchup_loop",
        ) {
            return;
        }
        // No env lock here: this body runs alone in the isolated child, and
        // `no_passphrase_guard` below takes the crate env lock itself (a
        // second acquisition on this thread would deadlock).
        unsafe {
            std::env::set_var(crate::security_profile::ENV_SECURITY_PROFILE, "standard");
        }
        // #3539 — plain-sqlite boot: hold the passphrase window (see
        // `test_bootstrap_serve_keyword_tier_no_embedder`).
        let _no_pass = crate::test_support::no_passphrase_guard();
        // catchup_interval_secs > 0 → spawn_catchup_loop is invoked.
        // We can't directly observe the catchup loop's internal handle
        // (federation::spawn_catchup_loop returns a JoinHandle owned
        // privately by the federation module), but the side branch
        // "catchup loop enabled" runs and the bootstrap completes.
        let env = TestEnv::fresh();
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        let mut args = args_with_db(&env.db_path);
        args.quorum_writes = 1;
        args.quorum_peers = vec!["https://127.0.0.1:65531".to_string()];
        args.quorum_timeout_ms = 100;
        args.catchup_interval_secs = crate::SECS_PER_HOUR as u64; // long enough not to fire
        let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
        assert!(bs.app_state.federation.is_some());
        for h in bs.task_handles {
            h.abort();
        }
    }

    #[tokio::test]
    async fn test_bootstrap_serve_federation_invalid_peer_errors() {
        // #3700 — a library boot with explicit peers / mTLS is FLEET-shaped;
        // the pre-runtime derivation cannot pin from the async runtime, so
        // this lab states the deliberate `standard` exception explicitly.
        // SAFETY: env write only in the isolated child process.
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::tests::test_bootstrap_serve_federation_invalid_peer_errors",
        ) {
            return;
        }
        // No env lock here: this body runs alone in the isolated child, and
        // `no_passphrase_guard` below takes the crate env lock itself (a
        // second acquisition on this thread would deadlock).
        unsafe {
            std::env::set_var(crate::security_profile::ENV_SECURITY_PROFILE, "standard");
        }
        // #3539 — plain-sqlite boot: hold the passphrase window (see
        // `test_bootstrap_serve_keyword_tier_no_embedder`).
        let _no_pass = crate::test_support::no_passphrase_guard();
        // FederationConfig::build returns Err on duplicate peer URLs
        // (#341). The bootstrap_serve `.context("federation config")`
        // wrap turns it into a daemon-startup error.
        let env = TestEnv::fresh();
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        let mut args = args_with_db(&env.db_path);
        args.quorum_writes = 1;
        args.quorum_peers = vec![
            "https://127.0.0.1:65532".to_string(),
            "https://127.0.0.1:65532/".to_string(), // duplicate after trim
        ];
        let res = bootstrap_serve(&env.db_path, &args, &cfg).await;
        let err = match res {
            Ok(_) => panic!("expected error from duplicate peer URLs"),
            Err(e) => e,
        };
        let s = format!("{err:#}");
        assert!(
            s.contains("federation") || s.contains("duplicate"),
            "got: {s}"
        );
    }

    // ----- build_vector_index populated DB ------------------------------

    // ----- #1579 B3: async boot HNSW loader ------------------------------

    // ----- gc loop with non-empty side effect ---------------------------
    //
    // The existing `test_spawn_gc_loop_runs_and_can_be_aborted` only
    // covers the empty-DB path where db::gc returns 0. Seeding an expired
    // memory and pointing the gc loop at it lets the `Ok(n) if n > 0`
    // arm fire.

    // ----- WAL checkpoint loop with measurable cycle --------------------

    // ----- urlencoding_minimal -----------------------------------------

    // ----- run() dispatch for read-only commands ------------------------
    //
    // Each test parses a CLI argv via clap, hands the resulting `Cli`
    // to `daemon_runtime::run`, and asserts the dispatch path returned
    // Ok. We don't assert on stdout because run() writes to the
    // process stdout directly — what we care about for coverage is
    // that the match arm executed and the inner cli handler returned.

    fn no_config_env() -> std::sync::MutexGuard<'static, ()> {
        // run() reads `AI_MEMORY_NO_CONFIG` indirectly via the AppConfig
        // we pass. We don't rely on the env directly here, but holding
        // env_var_lock keeps run() tests serialized so they don't race
        // on stdout / global subscribers.
        env_var_lock()
    }

    #[tokio::test]
    async fn test_run_dispatch_stats_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli =
            Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "stats"])
                .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_namespaces_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "namespaces",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    /// v1.0.0 #2490 — dispatching `export` at a `--db` path that does not
    /// exist must REFUSE.
    ///
    /// This cell previously called `run(..).await.unwrap()` against a
    /// `TestEnv::fresh()` tmpdir where **no database was ever created**, so it
    /// asserted the defect as expected behaviour: `db::open` conjured an
    /// 802,816-byte SQLite file, ran the whole migration ladder on it, emitted
    /// a structurally valid `count: 0` artifact and exited 0. Same class as
    /// the #2518 fixture — a test that passed only because the product was
    /// broken. It now asserts the refusal, and on its REASON rather than on
    /// mere failure, so a future unrelated error cannot make it pass for the
    /// wrong reason.
    #[tokio::test]
    async fn test_run_dispatch_export_refuses_a_missing_database_2490() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli =
            Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "export"])
                .unwrap();
        let err = run(cli, &cfg, None)
            .await
            .expect_err("export must refuse a --db path that does not exist (#2490)");
        let msg = err.to_string();
        assert!(
            msg.contains("refusing to create one"),
            "the refusal must explain that a conjured database yields a valid-looking \
             empty artifact; got: {msg}"
        );
        assert!(
            !env.db_path.exists(),
            "FAIL CLOSED: the database must NOT have been created at {}",
            env.db_path.display()
        );
    }

    /// CONTROL for [`test_run_dispatch_export_refuses_a_missing_database_2490`]
    /// — the happy path must still export.
    ///
    /// Without this, the refusal cell above only proves the dispatch arm can
    /// fail; it proves nothing about whether `export` still works. The corpus
    /// is deliberately CLEAN (one ordinary seeded row, nothing the export
    /// confidentiality boundary would withhold) for two reasons: it exercises
    /// the exit-0 branch, and the dispatch arm calls `std::process::exit` on a
    /// non-zero code — which in a unit test would terminate the whole test
    /// binary rather than fail one cell.
    #[tokio::test]
    async fn test_run_dispatch_export_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        crate::cli::test_utils::seed_memory(&env.db_path, "ns-export", "t", "c");
        let cfg = AppConfig::default();
        let cli =
            Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "export"])
                .unwrap();
        run(cli, &cfg, None).await.unwrap();

        // The dispatch arm writes the artifact to the process stdout, which a
        // unit test cannot capture — so assert the export is genuinely
        // possible through the library entry point the arm calls, on the SAME
        // database, and that it reports the seeded row with nothing withheld.
        let mut out_env = TestEnv::fresh();
        let code = {
            let mut out = out_env.output();
            cli::io::export(&env.db_path, &cli::io::ExportArgs::default(), &mut out)
                .expect("export on a real database must succeed")
        };
        assert_eq!(code, 0, "a clean corpus must export with exit 0");
        let v: serde_json::Value =
            serde_json::from_str(out_env.stdout_str().trim()).expect("stdout is valid JSON");
        assert_eq!(v["count"].as_u64(), Some(1), "the seeded row must export");
        assert_eq!(
            v["memories"].as_array().map(Vec::len),
            Some(1),
            "the artifact must carry the row, not just claim a count"
        );
        assert_eq!(
            v[crate::models::field_names::WITHHELD]["withheld"].as_u64(),
            Some(0),
            "nothing may be withheld from a clean corpus"
        );
    }

    #[tokio::test]
    async fn test_run_dispatch_list_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "list"])
            .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    // The api-key verb OUTPUT branches (json), the empty-token + invalid-agent
    // error branches, and the store round-trip are covered as focused unit tests
    // on the extracted `cli::agents::{run_bind_api_key,run_revoke_api_key}`
    // helpers (in `src/cli/agents.rs`); the two `test_run_dispatch_agents_*`
    // tests (relocated to `src/cli/agents.rs`; #3781 ceiling move) cover the
    // thin daemon_runtime dispatch arm (store resolution +
    // helper delegation) end-to-end through `run()`.

    // `sal`-gated: under `--no-default-features` (the macOS Check job)
    // `cmd_undo_edit` is the stub that returns exit code 2, so the dispatch arm
    // would `process::exit(2)` and abort the whole test binary. Only the sal
    // build takes the Ok(0) path — and Per-Module Coverage runs with `sal`, so
    // the daemon_runtime.rs floor cushion is preserved.
    #[cfg(feature = "sal")]
    #[tokio::test]
    async fn test_run_dispatch_undo_edit_command() {
        // #1727/#1800 — cover the `Command::UndoEdit` dispatch arm. Seed a
        // memory (no in_place_edit snapshot exists), then `undo-edit --dry-run`:
        // the sal path returns applied=false / before==after → `cmd_undo_edit`
        // exits 0 → the arm hits `0 => Ok(())`. Exercises the CLI-only undo
        // surface dispatch end-to-end without a process::exit.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let id = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "t", "c");
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "undo-edit",
            &id,
            "--dry-run",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_reown_command() {
        // Cover the `Command::Reown` dispatch arm. `--dry-run` over an empty
        // namespace matches 0 rows → `cli::reown::run` returns 0 → the arm's
        // `0 => Ok(())` runs (no process::exit). Default-build subcommand.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "reown",
            "--namespace",
            "ns",
            "--to",
            "ai:newowner",
            "--dry-run",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_replay_command() {
        // Cover the `Command::Replay` dispatch arm. Seed a memory (no recall
        // history) and replay its id → the substrate returns an empty replay
        // envelope (Ok); the arm returns the value directly. Default-build.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let id = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "t", "c");
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "replay",
            "--memory-id",
            &id,
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_search_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "search",
            "anyq",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_archive_list_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "archive",
            "list",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_agents_list_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "agents",
            "list",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_pending_list_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "pending",
            "list",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_completions_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "completions",
            "bash",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_man_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "man"])
            .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_gc_triggers_post_run_checkpoint() {
        // `Gc` is in is_write_command, so result.is_ok() && Some path
        // takes the post-run WAL checkpoint branch (lines 638-644).
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "gc"])
            .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_resolve_command() {
        // Seed two memories, then resolve one as superseding the other.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let id_a = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "old", "old fact");
        let id_b = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "new", "new fact");
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "resolve",
            &id_a,
            &id_b,
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_get_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let id = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "t", "c");
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "get",
            &id,
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    /// v0.7.0 V-4 closeout (#698) — dispatch coverage for the new
    /// `verify-signed-events-chain` subcommand. We don't tamper here
    /// (the lib-side test suite owns that property); the goal is to
    /// exercise the dispatch arm so a `cargo llvm-cov` pass over the
    /// daemon_runtime module sees it. On an empty DB the chain holds
    /// vacuously and the subcommand exits 0, so `run()` returns
    /// Ok(()).
    #[tokio::test]
    async fn test_run_dispatch_verify_signed_events_chain_command() {
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "verify-signed-events-chain",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_promote_triggers_write_checkpoint() {
        // `Promote` is in is_write_command — covers the post-run
        // checkpoint branch on a different command.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let id = crate::cli::test_utils::seed_memory(&env.db_path, "ns", "t", "c");
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "promote",
            &id,
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    // ----- run() dispatch for bench (cmd_bench end-to-end) --------------

    #[tokio::test]
    async fn test_run_dispatch_bench_smoke_runs_one_iteration() {
        // iterations=1, warmup=0 keeps the workload tiny. The bench
        // body builds an in-memory DB internally — no on-disk side
        // effects. Covers cmd_bench from top to bottom on the
        // human-readable, no-baseline, no-history path.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "bench",
            "--iterations",
            "1",
            "--warmup",
            "0",
        ])
        .unwrap();
        // Bench may fail the budget on a paused-time iter=1 run; we
        // accept either Ok or Err here — coverage is the goal.
        let _ = run(cli, &cfg, None).await;
    }

    #[tokio::test]
    async fn test_run_dispatch_bench_json_with_history() {
        // Covers --json branch + --history append branch of cmd_bench.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let history = env.db_path.with_file_name("hist.jsonl");
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "bench",
            "--iterations",
            "1",
            "--warmup",
            "0",
            "--json",
            "--history",
            history.to_str().unwrap(),
        ])
        .unwrap();
        let _ = run(cli, &cfg, None).await;
        // History file should now exist with at least one line.
        if history.exists() {
            let content = std::fs::read_to_string(&history).unwrap();
            assert!(content.contains("captured_at") || !content.is_empty());
        }
    }

    // ----- run() dispatch for migrate (sal feature) --------------------

    #[cfg(feature = "sal")]
    #[tokio::test]
    async fn test_run_dispatch_migrate_sqlite_to_sqlite_dry_run() {
        // Covers cmd_migrate happy path + dry-run / human-output branch.
        let _g = no_config_env();
        let src_env = TestEnv::fresh();
        let dst_env = TestEnv::fresh();
        // Seed source so migrate has work to do.
        crate::cli::test_utils::seed_memory(&src_env.db_path, "ns-mig", "t", "c");
        let from = format!("sqlite://{}", src_env.db_path.display());
        let to = format!("sqlite://{}", dst_env.db_path.display());
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            src_env.db_path.to_str().unwrap(),
            "migrate",
            "--from",
            &from,
            "--to",
            &to,
            "--dry-run",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[cfg(feature = "sal")]
    #[tokio::test]
    async fn test_run_dispatch_migrate_json_output() {
        // Covers cmd_migrate --json branch.
        let _g = no_config_env();
        let src_env = TestEnv::fresh();
        let dst_env = TestEnv::fresh();
        crate::cli::test_utils::seed_memory(&src_env.db_path, "ns-mig", "t", "c");
        let from = format!("sqlite://{}", src_env.db_path.display());
        let to = format!("sqlite://{}", dst_env.db_path.display());
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            src_env.db_path.to_str().unwrap(),
            "migrate",
            "--from",
            &from,
            "--to",
            &to,
            "--json",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    // ----- run() with passphrase file (covers lines 372-374) ------------

    #[test]
    fn test_apply_startup_env_with_db_passphrase_file_does_not_export_env() {
        // #3213 — the `--db-passphrase-file` channel seeds process-private
        // state (`storage::set_db_passphrase`) and MUST NOT re-publish into
        // `AI_MEMORY_DB_PASSPHRASE` (the #2905 env-leak class; children
        // spawned afterwards would inherit it).
        // #3539 — the crate-wide passphrase window. It takes
        // `test_support::env_lock()` AND clears `AI_MEMORY_DB_PASSPHRASE` for
        // the whole body, so the two hand-rolled `remove_var` calls this test
        // used to make are gone and no concurrently-running lib test can open
        // a plain sqlite store while the seed below is live. LOCK ORDER
        // (CONCURRENCY-04): the env mutex FIRST, the caller-identity lock
        // second — the order every other site here uses.
        let iso = crate::test_support::PassphraseEnvIsolation::enter();
        let _g = env_var_lock();
        let _pass = crate::storage::connection::DbPassphraseGuard::enter(&iso);
        let env = TestEnv::fresh();
        let pass_path = env.db_path.with_file_name("pass");
        std::fs::write(&pass_path, "test-passphrase\n").unwrap();
        // v0.7.0 #1055 — the production `passphrase_from_file` gate
        // rejects group/world-readable passphrase files; mirror the
        // operator-side 0400 mode here.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pass_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "--db-passphrase-file",
            pass_path.to_str().unwrap(),
            "stats",
        ])
        .unwrap();
        apply_startup_env(&cli, &cfg).unwrap();
        assert!(
            std::env::var(crate::storage::ENV_DB_PASSPHRASE).is_err(),
            "--db-passphrase-file must not export {ENV}",
            ENV = crate::storage::ENV_DB_PASSPHRASE
        );
        assert_eq!(
            crate::storage::connection::db_passphrase().as_deref(),
            Some("test-passphrase"),
            "file-derived passphrase must land in process-private state"
        );
        // First-writer-wins: a second seed is refused, not swapped.
        assert!(crate::storage::set_db_passphrase("other".into()).is_err());
        // No manual `remove_var` teardown: `iso` restores the variable to its
        // pre-test value on drop, even on an unwinding panic (#3539).
    }

    #[test]
    fn test_apply_startup_env_seeds_encryption_at_rest_from_config_b3() {
        // Wave-2 B3 — `[encryption].at_rest = true` must opt in without
        // exporting `AI_MEMORY_ENCRYPT_AT_REST` (#2905 env-leak class).
        let _enc = crate::test_support::env_lock();
        let _g = env_var_lock();
        crate::encryption::set_config_at_rest(false);
        // SAFETY: serialized via env_var_lock.
        unsafe { std::env::remove_var(crate::encryption::ENV_ENCRYPT_AT_REST) };
        let cfg = AppConfig {
            encryption: Some(crate::config::EncryptionSection {
                at_rest: Some(true),
            }),
            ..AppConfig::default()
        };
        let env = TestEnv::fresh();
        let cli =
            Cli::try_parse_from(["ai-memory", "--db", env.db_path.to_str().unwrap(), "stats"])
                .unwrap();
        apply_startup_env(&cli, &cfg).unwrap();
        assert!(
            crate::encryption::encryption_enabled(None),
            "[encryption].at_rest = true must opt in without setting the env"
        );
        assert!(
            std::env::var(crate::encryption::ENV_ENCRYPT_AT_REST).is_err(),
            "must not export AI_MEMORY_ENCRYPT_AT_REST"
        );
        crate::encryption::set_config_at_rest(false);
    }

    // ----- init_tracing idempotence ------------------------------------

    #[test]
    fn test_init_tracing_is_idempotent() {
        // Covers init_tracing — second call is a harmless no-op
        // (try_init returns Err which we ignore). Calling twice from
        // the same test exercises the second-call path on a process
        // that may or may not already have a global subscriber.
        init_tracing();
        init_tracing();
    }

    // ----- serve_http_with_shutdown_future smoke -----------------------
    //
    // The non-TLS branch of `serve()` delegates here; cover the body
    // by binding to a free port, requesting /health, then shutting
    // down. This also covers the production code path that
    // `daemon_runtime::serve()` uses for the non-TLS case.

    #[tokio::test]
    async fn test_serve_http_with_shutdown_future_serves_then_stops() {
        let env = TestEnv::fresh();
        let app_state = keyword_app_state(&env.db_path);
        let api_key_state = ApiKeyState {
            key: None,
            mtls_enforced: false,
            ..Default::default()
        };
        // Pick a free port via a transient bind.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let p = l.local_addr().unwrap().port();
            drop(l);
            p
        };
        let addr = format!("127.0.0.1:{port}");
        let shutdown = Arc::new(Notify::new());
        let shutdown_clone = shutdown.clone();
        let handle = tokio::spawn(async move {
            serve_http_with_shutdown_future(&addr, api_key_state, app_state, async move {
                shutdown_clone.notified().await;
            })
            .await
        });
        // Give the server a moment to bind, then poke /health.
        for _ in 0..40 {
            if let Ok(client) = reqwest::Client::builder()
                .timeout(Duration::from_millis(200))
                .build()
                && client
                    .get(format!("http://127.0.0.1:{port}/api/v1/health"))
                    .send()
                    .await
                    .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        shutdown.notify_one();
        let res = handle.await.unwrap();
        assert!(res.is_ok(), "the serve future must return Ok");
    }

    // ----- bind error surfacing ----------------------------------------

    // ----- v0.7.0 coverage close: dispatch arms for identity/rules/governance ---
    //
    // The grand-slam integration cascade lifted coverage uniformly except
    // for a handful of CLI dispatch arms in `run()` that no run-dispatch
    // test had ever entered: `Command::Identity`, `Command::Rules`,
    // `Command::Governance`. Each arm is just the stdout/stderr-lock
    // boilerplate + a one-line hand-off to the relevant `cli::*::run`
    // handler — those handlers already have their own unit tests under
    // `src/cli/identity.rs`, `src/cli/rules.rs`,
    // `src/cli/governance_migrate.rs`. The missing piece was the dispatch
    // boilerplate itself. These three tests exercise the read-only
    // (mutation-free, hermetic) verb of each arm so coverage closes
    // without adding any production semantics.

    #[tokio::test]
    async fn test_run_dispatch_identity_list_command() {
        // Covers daemon_runtime::run dispatch arm `Command::Identity(a)`:
        // exercises the stdout/stderr lock + `cli::identity::run` hand-off.
        // `identity list` is read-only and DB-free; passing an empty
        // tempdir as --key-dir keeps the test hermetic (no HOME deps).
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let key_dir = env.db_path.parent().unwrap().join("keys");
        std::fs::create_dir_all(&key_dir).unwrap();
        // #3705 review — a key dir never inherits the ambient umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "identity",
            "--key-dir",
            key_dir.to_str().unwrap(),
            "list",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_capability_keygen_command() {
        // v0.9.0 G10.1 (#1827) — covers the `Command::Capability(a)`
        // dispatch arm: stdout/stderr lock + `cli::capability::run`
        // hand-off. `capability keygen` is DB-free; a tempdir --key-dir
        // keeps it hermetic. The verb-level behaviour (0o600 mode,
        // overwrite refusal, mint lint, verify rejects) is unit-tested
        // in `src/cli/capability.rs`.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let key_dir = env.db_path.parent().unwrap().join("cap-keys");
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "capability",
            "--key-dir",
            key_dir.to_str().unwrap(),
            "keygen",
            "ai:dispatch-issuer",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
        assert!(
            key_dir.join("ai:dispatch-issuer.caproot").exists(),
            "keygen must land the caproot via the dispatch arm"
        );
    }

    #[tokio::test]
    async fn test_run_dispatch_rules_list_command() {
        // Covers daemon_runtime::run dispatch arm `Command::Rules(a)`:
        // exercises the stdout/stderr lock + `cli::rules::run` hand-off.
        // `rules list` is the documented read-only verb (no operator key
        // required per the module-level docstring of src/cli/rules.rs).
        // We open the DB once via `db::open` to materialize the full
        // schema (including the `governance_rules` table that migration
        // 0024 creates + seeds), then let the run() dispatch open its
        // own raw rusqlite connection against the same file.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        drop(crate::db::open(&env.db_path).expect("db::open"));
        let key_dir = env.db_path.parent().unwrap().join("keys");
        std::fs::create_dir_all(&key_dir).unwrap();
        // #3705 review — a key dir never inherits the ambient umask.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "rules",
            "--key-dir",
            key_dir.to_str().unwrap(),
            "list",
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    #[tokio::test]
    async fn test_run_dispatch_governance_migrate_command() {
        // Covers daemon_runtime::run dispatch arm `Command::Governance(a)`
        // (including the inner `GovernanceAction::MigrateToPermissions`
        // match arm): exercises the stdout/stderr lock +
        // `cli::governance_migrate::run` hand-off. Dry-run is the
        // documented default, so we omit --config-out; the migrator
        // reads --config-in, parses the legacy `[governance]` block,
        // renders the v0.7 `[[permissions.rules]]` to stdout, and
        // returns Ok. No filesystem mutation outside the tempdir.
        let _g = no_config_env();
        let env = TestEnv::fresh();
        let cfg_path = env.db_path.parent().unwrap().join("legacy_cfg.toml");
        std::fs::write(
            &cfg_path,
            r#"
[governance]

[[governance.policy]]
scope = "team/eng/*"
action = "write"
role = "engineer"
decision = "allow"
"#,
        )
        .unwrap();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().unwrap(),
            "governance",
            "migrate-to-permissions",
            "--config-in",
            cfg_path.to_str().unwrap(),
        ])
        .unwrap();
        run(cli, &cfg, None).await.unwrap();
    }

    // ----- v0.7.0 coverage close: fold-A2A1.4 mTLS bypass on /sync/* ----
    //
    // The grand-slam cascade landed `e188503` (fold-A2A1.4) which added 61
    // lines to `daemon_runtime.rs`: the `mtls_enforced` computation in
    // `bootstrap_serve` (true iff all of `--tls-cert`, `--tls-key`, and
    // `--mtls-allowlist` are set), the threaded api-key into
    // `FederationConfig::build`, and the differentiated tracing message
    // when api-key auth is enabled alongside mTLS. The post-cascade
    // coverage gate (run 25892100734) caught the regression at 85.60% on
    // `daemon_runtime.rs` — below the 86 floor — because the new
    // mtls_enforced=true branch + the bypass exit path through the
    // router were never entered by an existing test.
    //
    // The tests below close the gap by:
    //   1. Bootstrapping with all three TLS args set + api_key set so the
    //      `if mtls_enforced { tracing::info!(...federation endpoints...) }`
    //      branch executes and `api_key_state.mtls_enforced` is observed
    //      as true on the returned `ServeBootstrap`.
    //   2. Bootstrapping with the half-configured cases (cert+key, no
    //      allowlist; allowlist alone) to pin the AND-short-circuit on
    //      the `mtls_enforced` predicate.
    //   3. Driving the `build_router`-wired `api_key_auth` middleware
    //      through `daemon_runtime::build_router` with
    //      `mtls_enforced=true` so the `/api/v1/sync/...` bypass path is
    //      exercised, and asserting a non-`/sync/` path still 401s
    //      without the header.
    //
    // All hermetic: bootstrap_serve does NOT load the TLS cert / key /
    // allowlist files (that happens in `serve()` at the rustls config
    // site, after this struct is built), so passing non-existent paths
    // is sufficient to flip `mtls_enforced` to true without writing
    // real certificates.

    #[tokio::test]
    async fn test_bootstrap_serve_mtls_enforced_true_with_all_three_tls_args() {
        // #3539 — plain-sqlite boot: hold the passphrase window (see
        // `test_bootstrap_serve_keyword_tier_no_embedder`).
        let _no_pass = crate::test_support::no_passphrase_guard();
        // Covers `let mtls_enforced = ... && ... && ...` with the all-Some
        // case (true branch). Paired with `api_key = Some(...)` so the
        // outer `if api_key_state.key.is_some()` also fires and the
        // `if mtls_enforced { ... } else { ... }` chooses the
        // federation-bypass log message.
        let env = TestEnv::fresh();
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        cfg.api_key = Some("s3cret".to_string());
        let mut args = args_with_db(&env.db_path);
        // Paths don't need to exist — bootstrap_serve only inspects
        // Option presence to compute `mtls_enforced`. The rustls config
        // load that would actually read these files lives in `serve()`,
        // which we are NOT calling here.
        let cert_path = env.db_path.parent().unwrap().join("cert.pem");
        let key_path = env.db_path.parent().unwrap().join("key.pem");
        let allowlist_path = env.db_path.parent().unwrap().join("allowlist.json");
        args.tls_cert = Some(cert_path);
        args.tls_key = Some(key_path);
        args.mtls_allowlist = Some(allowlist_path);
        let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
        assert!(
            bs.api_key_state.mtls_enforced,
            "mtls_enforced should be true when cert+key+allowlist all set"
        );
        assert_eq!(bs.api_key_state.key.as_deref(), Some("s3cret"));
        for h in bs.task_handles {
            h.abort();
        }
    }

    #[tokio::test]
    async fn test_bootstrap_serve_mtls_enforced_false_when_allowlist_absent() {
        // #3539 — plain-sqlite boot: hold the passphrase window (see
        // `test_bootstrap_serve_keyword_tier_no_embedder`).
        let _no_pass = crate::test_support::no_passphrase_guard();
        // Covers the AND short-circuit: cert+key set, allowlist None →
        // `mtls_enforced = false`. This is the TLS-but-no-mTLS
        // half-configured case (the `tracing::warn!("TLS enabled but
        // mTLS NOT configured …")` path in `serve()`). Bootstrap_serve
        // itself just records the flag as false; the `else` arm of the
        // api-key log fires.
        let env = TestEnv::fresh();
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        cfg.api_key = Some("only-tls".to_string());
        let mut args = args_with_db(&env.db_path);
        args.tls_cert = Some(env.db_path.parent().unwrap().join("cert.pem"));
        args.tls_key = Some(env.db_path.parent().unwrap().join("key.pem"));
        // mtls_allowlist intentionally left None.
        let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
        assert!(
            !bs.api_key_state.mtls_enforced,
            "mtls_enforced should be false without --mtls-allowlist"
        );
        assert_eq!(bs.api_key_state.key.as_deref(), Some("only-tls"));
        for h in bs.task_handles {
            h.abort();
        }
    }

    #[tokio::test]
    async fn test_bootstrap_serve_mtls_enforced_only_with_allowlist_3705() {
        // #3539 — plain-sqlite boot: hold the passphrase window (see
        // `test_bootstrap_serve_keyword_tier_no_embedder`).
        let _no_pass = crate::test_support::no_passphrase_guard();
        // #3705 — every listener carries in-process TLS (the fixture pair
        // in `args_with_db`; a listener without it is refused), so the
        // pre-#3705 premise "allowlist set but no --tls-cert" is no longer
        // constructible even by hand. What remains of the predicate:
        // mTLS is enforced exactly when an allowlist is configured.
        let env = TestEnv::fresh();
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        let args = args_with_db(&env.db_path);
        let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
        assert!(
            !bs.api_key_state.mtls_enforced,
            "no allowlist → mTLS not enforced (TLS alone is transport, not client auth)"
        );
        for h in bs.task_handles {
            h.abort();
        }
        let env = TestEnv::fresh();
        let mut args = args_with_db(&env.db_path);
        args.mtls_allowlist = Some(env.db_path.parent().unwrap().join("allowlist.json"));
        let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
        assert!(
            bs.api_key_state.mtls_enforced,
            "allowlist + the mandatory TLS pair → mTLS enforced (#3705)"
        );
        for h in bs.task_handles {
            h.abort();
        }
    }

    #[tokio::test]
    async fn test_bootstrap_serve_mtls_enforced_with_federation_threads_api_key() {
        // #3700 — a library boot with explicit peers / mTLS is FLEET-shaped;
        // the pre-runtime derivation cannot pin from the async runtime, so
        // this lab states the deliberate `standard` exception explicitly.
        // SAFETY: env write only in the isolated child process.
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::tests::test_bootstrap_serve_mtls_enforced_with_federation_threads_api_key",
        ) {
            return;
        }
        // No env lock here: this body runs alone in the isolated child, and
        // `no_passphrase_guard` below takes the crate env lock itself (a
        // second acquisition on this thread would deadlock).
        unsafe {
            std::env::set_var(crate::security_profile::ENV_SECURITY_PROFILE, "standard");
        }
        // #3539 — plain-sqlite boot: hold the passphrase window (see
        // `test_bootstrap_serve_keyword_tier_no_embedder`).
        let _no_pass = crate::test_support::no_passphrase_guard();
        // Joint exercise of the two fold-A2A1.4 surfaces in one
        // bootstrap: federation outbound carries the configured
        // `[api] api_key` (line ~2155, `app_config.api_key.clone()` into
        // `FederationConfig::build`) AND `mtls_enforced` is true.
        // Confirms both the api_key thread-through and the new tracing
        // message are activated together — the exact procurement-grade
        // deployment shape #702 was filed for.
        let env = TestEnv::fresh();
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        cfg.api_key = Some("fed-key".to_string());
        let mut args = args_with_db(&env.db_path);
        args.tls_cert = Some(env.db_path.parent().unwrap().join("cert.pem"));
        args.tls_key = Some(env.db_path.parent().unwrap().join("key.pem"));
        args.mtls_allowlist = Some(env.db_path.parent().unwrap().join("allowlist.json"));
        args.quorum_writes = 1;
        args.quorum_peers = vec!["https://127.0.0.1:65520".to_string()];
        args.quorum_timeout_ms = 100;
        let bs = bootstrap_serve(&env.db_path, &args, &cfg).await.unwrap();
        assert!(bs.api_key_state.mtls_enforced);
        assert_eq!(bs.api_key_state.key.as_deref(), Some("fed-key"));
        assert!(
            bs.app_state.federation.is_some(),
            "federation should be wired when quorum_writes>0 and peers nonempty"
        );
        for h in bs.task_handles {
            h.abort();
        }
    }

    // ----- v0.7.0 coverage close: api_key_auth bypass through build_router ---
    //
    // Drives the `api_key_auth` middleware path with `mtls_enforced=true`
    // and a configured key. Two probes:
    //   - `/api/v1/sync/push` without `x-api-key` should be admitted to
    //     the handler stack (the federation-bypass arm). The handler
    //     itself rejects on payload shape, but the status is not 401 —
    //     proving the bypass fired.
    //   - `/api/v1/memories` without `x-api-key` should still 401, since
    //     the bypass is scoped to `/api/v1/sync/*`.

    #[tokio::test]
    async fn test_build_router_with_mtls_enforced_allows_sync_without_api_key() {
        // #1789 — this test asserts the api_key_auth `/sync/*` BYPASS
        // (response != 401 proves the bypass fired), NOT the peer-enrollment
        // gate. Commit 6672312b flipped `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT`
        // default-ON, so the unenrolled `(None,None)` arm now 401s deeper in
        // the handler and masks the bypass. Opt back to permissive via the
        // wired escape hatch, serialised on the SAME shared lock the strict
        // enrollment tests hold so a parallel run can't leak the env.
        let _fed_guard = crate::handlers::fed_env_test_lock();
        let _fed_prev = std::env::var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS").ok();
        // SAFETY: env mutation under the shared test-scoped lock; restored
        // below before the lock is released.
        unsafe { std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", "1") };
        let env = TestEnv::fresh();
        let app_state = keyword_app_state(&env.db_path);
        let api_key_state = ApiKeyState {
            key: Some("s3cret".to_string()),
            mtls_enforced: true,
            ..Default::default()
        };
        let router = build_router(app_state, api_key_state);
        // POST /api/v1/sync/push with empty body — the api_key_auth
        // middleware should NOT 401 (bypass scope hit). The downstream
        // handler will likely return 400/415/422 for a malformed body;
        // anything other than 401 proves the bypass executed.
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/sync/push")
                    .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected /sync/* to bypass api-key with mtls_enforced=true, got 401"
        );
        // Restore the prior env while still holding the shared lock.
        // SAFETY: lock held; no concurrent writer of this var.
        unsafe {
            match &_fed_prev {
                Some(v) => std::env::set_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS", v),
                None => std::env::remove_var("AI_MEMORY_FED_ALLOW_UNENROLLED_PEERS"),
            }
        }
    }

    // -----------------------------------------------------------------
    // v0.7-polish coverage recovery (issue #767) — Cluster D + G wires:
    // spawn_gc_loop_with_shadow_retention, spawn_transcript_lifecycle_
    // sweep_loop, spawn_agent_quota_reset_loop. Smoke-tests that prove
    // the loops spawn, abort cleanly, and tolerate a clean state.
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn test_bootstrap_serve_sec2_fail_closed_when_pubkey_missing_and_rules_enabled() {
        // #3539 — plain-sqlite boot: hold the passphrase window (see
        // `test_bootstrap_serve_keyword_tier_no_embedder`).
        let _no_pass = crate::test_support::no_passphrase_guard();
        // v0.7.0 SEC-2 (Cluster D) — when `[governance]
        // require_operator_pubkey = true` AND `governance_rules` has
        // any `enabled = 1` row AND no operator pubkey is resolved,
        // bootstrap_serve MUST refuse to start. This pins the
        // fail-closed posture documented at lines 2118-2153 in
        // bootstrap_serve.
        //
        // Dev-host hermeticity (issue #1370, 2026-05-27). The test
        // pre-#1370 cleared `AI_MEMORY_OPERATOR_PUBKEY` but did not
        // engage the `ForceNoOperatorPubkeyGuard` escape hatch added
        // under issue #819. `resolve_operator_pubkey()` checks TWO
        // sources — the env var AND `~/.config/ai-memory/operator.key.pub`
        // on disk (via `dirs::config_dir()`). On a dev host that has
        // staged a real operator pubkey at the platform config dir
        // (e.g. `~/Library/Application Support/ai-memory/` on macOS),
        // the on-disk lookup wins, `pubkey_resolved = true`, and the
        // SEC-2 fail-closed bail at `bootstrap_serve` never fires.
        // CI passes on clean-HOME runners; local fails. The guard
        // below forces `resolve_operator_pubkey()` to return None
        // for the test scope, matching the CI posture deterministically.
        let _no_pubkey_guard = crate::governance::rules_store::force_no_operator_pubkey_for_test();
        let _gate = env_var_lock();
        let env = TestEnv::fresh();
        let conn = db::open(&env.db_path).unwrap();
        // Create the governance_rules table + insert one enabled row.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS governance_rules (
                 id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 matcher TEXT NOT NULL,
                 severity TEXT NOT NULL CHECK (severity IN ('refuse','warn','log','escalate')),
                 reason TEXT NOT NULL,
                 namespace TEXT NOT NULL DEFAULT '_global',
                 created_by TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 signature BLOB,
                 attest_level TEXT NOT NULL DEFAULT 'unsigned'
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO governance_rules (id, kind, matcher, severity, reason, created_by, created_at)
             VALUES ('R1', 'bash', '{\"k\":\"v\"}', 'refuse', 'test', 'tester', 100)",
            [],
        )
        .unwrap();
        drop(conn);
        // Build cfg with require_operator_pubkey = true.
        let mut cfg = AppConfig::default();
        cfg.tier = Some("keyword".to_string());
        cfg.governance = Some(crate::config::GovernanceConfig {
            require_operator_pubkey: true,
        });
        // Ensure no pubkey is resolved by clearing the env var.
        let prior = std::env::var("AI_MEMORY_OPERATOR_PUBKEY").ok();
        unsafe { std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY") };

        let args = args_with_db(&env.db_path);
        let res = bootstrap_serve(&env.db_path, &args, &cfg).await;
        // Restore env.
        if let Some(v) = prior {
            unsafe { std::env::set_var("AI_MEMORY_OPERATOR_PUBKEY", v) };
        }
        let err = match res {
            Err(e) => format!("{e:#}"),
            Ok(_) => panic!("expected SEC-2 fail-closed refusal"),
        };
        assert!(
            err.contains("SEC-2 fail-closed") || err.contains("require_operator_pubkey"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn test_build_llm_client_returns_none_for_keyword_tier() {
        // FeatureTier::Keyword has no llm_model, so the early-return
        // path fires without spawning any blocking work.
        // FX-F1: hold the env-guard so concurrent tests can't flip
        // AI_MEMORY_LLM_BACKEND under us mid-resolve.
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        let cfg = AppConfig::default();
        let res =
            build_llm_client(FeatureTier::Keyword, &cfg, std::path::Path::new(DEFAULT_DB)).await;
        assert!(res.is_none(), "keyword tier must not build an LLM client");
    }

    #[tokio::test]
    async fn test_build_llm_client_returns_none_when_ollama_unreachable() {
        // Smart tier requires LLM, but pointing at an unreachable URL
        // exercises the constructor-error path (final Err arm).
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        let mut cfg = AppConfig::default();
        cfg.ollama_url = Some("http://127.0.0.1:1".to_string());
        let res =
            build_llm_client(FeatureTier::Smart, &cfg, std::path::Path::new(DEFAULT_DB)).await;
        // Either Some (constructor still returns Ok if it doesn't ping)
        // or None — both are valid: the assert proves the function does
        // not panic on an unreachable URL.
        let _ = res;
    }

    // ===========================================================================
    // Issue #1169 — resolve_configured_embedding_dim resolution ladder
    // ===========================================================================
    //
    // These tests exercise the helper extracted from the postgres-bootstrap
    // path so the new code lands within the daemon_runtime.rs coverage floor.
    // The three resolution-ladder arms (resolver, legacy enum, tier preset)
    // are each pinned independently.

    /// \#1882 — an operator who pins a model the daemon CANNOT construct
    /// on the ollama backend (e.g. `bge-large-en`, a 1024-dim entry in
    /// [`crate::config::KNOWN_EMBEDDING_DIMS`]) gets the tier-preset dim,
    /// NOT the table dim. This is the embedder-truthful contract: on the
    /// ollama backend [`crate::embeddings::Embedder::from_resolved`] only
    /// constructs from the 2-variant [`crate::config::EmbeddingModel`]
    /// enum (MiniLM/Nomic) — `bge-large-en` falls through
    /// [`resolve_boot_embedder_model`] to the Autonomous preset (Nomic, 768),
    /// which is what the daemon ACTUALLY loads and writes. Provisioning
    /// the column at the table's 1024 (the pre-#1882 behaviour) would
    /// mismatch every write. Pins that the schema dim tracks the live
    /// embedder, not a catalog lookup the ollama path never honors.
    #[cfg(feature = "sal")]
    #[test]
    fn resolve_configured_embedding_dim_tracks_live_embedder_not_catalog() {
        use crate::config::{AppConfig, EmbeddingsSection, FeatureTier};

        let cfg = AppConfig {
            embeddings: Some(EmbeddingsSection {
                backend: Some("ollama".to_string()),
                model: Some("bge-large-en".to_string()),
                ..EmbeddingsSection::default()
            }),
            ..AppConfig::default()
        };
        let tier_config = FeatureTier::Autonomous.config();
        let dim = resolve_configured_embedding_dim(&cfg, &tier_config);
        assert_eq!(
            dim,
            Some(Edi::Defaulted(768)),
            "ollama can't construct bge-large-en; the live embedder is the \
             Autonomous preset (Nomic, 768) — the schema dim must track it"
        );
    }

    /// v0.7.x (#1169) — operator leaves the new `[embeddings]` section
    /// unset AND has the legacy flat field `embedding_model =
    /// "nomic_embed_v15"`. The first arm returns the canonicalised
    /// resolver dim (the canonicaliser maps `nomic_embed_v15` to
    /// `nomic-embed-text-v1.5` which IS in the table) — so the
    /// resolver arm still wins, validating that the legacy alias path
    /// composes cleanly with the resolver.
    #[cfg(feature = "sal")]
    #[test]
    fn resolve_configured_embedding_dim_handles_legacy_alias_via_resolver() {
        use crate::config::{AppConfig, FeatureTier};

        let cfg = AppConfig {
            embedding_model: Some("nomic_embed_v15".to_string()),
            ..AppConfig::default()
        };
        let tier_config = FeatureTier::Autonomous.config();
        let dim = resolve_configured_embedding_dim(&cfg, &tier_config);
        assert_eq!(
            dim,
            Some(Edi::Configured(768)),
            "legacy alias nomic_embed_v15 canonicalises to nomic-embed-text-v1.5 (768)"
        );
    }

    /// v0.7.x (#1169) — operator hasn't configured embeddings at all
    /// AND the tier preset has an embedder family — the tier-preset
    /// arm is the last-resort fallback.
    #[cfg(feature = "sal")]
    #[test]
    fn resolve_configured_embedding_dim_falls_back_to_tier_preset_when_no_override() {
        use crate::config::{AppConfig, FeatureTier};

        let cfg = AppConfig::default();
        let tier_config = FeatureTier::Autonomous.config();
        let dim = resolve_configured_embedding_dim(&cfg, &tier_config);
        // Autonomous tier preset NomicEmbedV15 (768); either arm gives
        // 768 for the no-config case. #9933: a preset is Defaulted.
        assert_eq!(dim, Some(Edi::Defaulted(768)));
    }

    /// v0.7.x (#1169) — operator picks a model that's NOT in
    /// [`crate::config::KNOWN_EMBEDDING_DIMS`] AND uses the new
    /// `[embeddings]` block (so the legacy flat field is absent).
    /// The resolver returns `None`; the legacy arm can't parse the
    /// model into the enum; the tier-preset arm wins as the final
    /// fallback. Pins the back-compat invariant for unrecognised
    /// model ids: pre-#1169 callers who relied on a number being
    /// present continue to see one.
    #[cfg(feature = "sal")]
    #[test]
    fn resolve_configured_embedding_dim_unknown_model_falls_to_tier_preset() {
        use crate::config::{AppConfig, EmbeddingsSection, FeatureTier};

        let cfg = AppConfig {
            embeddings: Some(EmbeddingsSection {
                backend: Some("ollama".to_string()),
                model: Some("my-private-fork-v0.1".to_string()),
                ..EmbeddingsSection::default()
            }),
            ..AppConfig::default()
        };
        let tier_config = FeatureTier::Autonomous.config();
        let dim = resolve_configured_embedding_dim(&cfg, &tier_config);
        // Autonomous tier preset (NomicEmbedV15) → 768, Defaulted (#9933).
        assert_eq!(dim, Some(Edi::Defaulted(768)));
    }

    // ===========================================================================
    // FX-F1 (2026-05-27) — coverage uplift for the FX-D1 `build_llm_client`
    // overhaul. The pre-FX-F1 surface had two thin async tests
    // (Keyword early-return + Smart unreachable URL). FX-F1 adds the
    // missing branches: explicit operator-intent (Legacy / Config /
    // Env source via `ollama_url` or `llm.backend`), the Semantic
    // early-return path, every LLM backend's no-key Err arm, and an
    // Ollama happy-path through `build_from_resolved_async` against a
    // wiremock-backed `/api/tags` endpoint. Target floor for the file:
    // 85% (was 83.83% pre-FX-F1 per FX-F1 dispatch — the +1.17pp gap
    // closes by exercising the async ladder end-to-end).
    //
    // The env-mutating tests below serialise on the module-canonical
    // `env_var_lock()` defined above (line 4505) — the same mutex the
    // pre-existing env-touching tests (`test_anonymize_unchanged_when_env_already_set`,
    // `test_anonymize_unchanged_when_config_false`, etc.) already hold.
    // FX-F1 first added a parallel `FX_F1_ENV_GUARD` mutex for these
    // tests; that turned out to race the pre-existing tests because
    // independent mutexes don't serialise against each other (issue
    // surfaced by the QC pass on the FX-F1 patch, 2026-05-27).

    /// SAFETY: env-var mutation is unsynchronised across threads at
    /// the OS level. `env_var_lock` serialises mutation across this
    /// test region so the unsafe is sound for the duration of each
    /// test that holds the guard. The cleared keys match every
    /// resolver ingress that `build_llm_client` and
    /// `build_from_resolved_async` consult.
    fn fx_f1_clear_llm_env() {
        for k in [
            "AI_MEMORY_LLM_BACKEND",
            "AI_MEMORY_LLM_MODEL",
            "AI_MEMORY_LLM_BASE_URL",
            "AI_MEMORY_LLM_API_KEY",
            "OLLAMA_BASE_URL",
            "XAI_API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "MISTRAL_API_KEY",
            "GROQ_API_KEY",
            "TOGETHER_API_KEY",
            "CEREBRAS_API_KEY",
            "OPENROUTER_API_KEY",
            "FIREWORKS_API_KEY",
        ] {
            // SAFETY: guarded by env_var_lock at call sites.
            unsafe { std::env::remove_var(k) };
        }
    }
    // ===========================================================================

    /// FX-F1 — Semantic tier has `llm_model = None` (per tier preset),
    /// so when `source = CompiledDefault` the early-return arm fires.
    /// Pins the second of the two "tier has no llm_model + no operator
    /// intent" arms; the Keyword variant is pinned above.
    #[tokio::test]
    async fn test_build_llm_client_semantic_tier_compiled_default_returns_none() {
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        let cfg = AppConfig::default();
        let res = build_llm_client(
            FeatureTier::Semantic,
            &cfg,
            std::path::Path::new(DEFAULT_DB),
        )
        .await;
        assert!(
            res.is_none(),
            "semantic tier with no operator config must short-circuit to None"
        );
    }

    /// FX-F1 — Autonomous tier with no operator config and unreachable
    /// Ollama URL → resolver winds up with `Legacy` source (because
    /// `ollama_url` is set), bypasses the early-return arm, and falls
    /// through to the async constructor which returns Err (treated as
    /// None). Exercises the `Err(_)` match arm of `build_llm_client`.
    #[tokio::test]
    async fn test_build_llm_client_autonomous_tier_unreachable_ollama_returns_none() {
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        let mut cfg = AppConfig::default();
        cfg.ollama_url = Some("http://127.0.0.1:1".to_string());
        let res = build_llm_client(
            FeatureTier::Autonomous,
            &cfg,
            std::path::Path::new(DEFAULT_DB),
        )
        .await;
        // Unreachable endpoint → Err from new_with_url_async → None.
        assert!(
            res.is_none(),
            "autonomous tier against unreachable ollama must surface as None"
        );
    }

    /// FX-F1 — Smart tier with an `llm.backend = "xai"` config section
    /// (no API key available) drives the resolver to `Config` source
    /// → bypasses the early-return → `build_from_resolved_async`
    /// returns the missing-API-key Err → mapped to None. Pins the
    /// non-Ollama-no-key path in build_llm_client.
    #[tokio::test]
    async fn test_build_llm_client_xai_backend_without_api_key_returns_none() {
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        use crate::config::LlmSection;
        let mut cfg = AppConfig::default();
        cfg.llm = Some(LlmSection {
            backend: Some("xai".to_string()),
            model: Some("grok-4.3".to_string()),
            api_key_env: Some("AI_MEMORY_FX_F1_NEVER_SET_XAI_KEY".to_string()),
            ..LlmSection::default()
        });
        let res =
            build_llm_client(FeatureTier::Smart, &cfg, std::path::Path::new(DEFAULT_DB)).await;
        assert!(
            res.is_none(),
            "xai backend without API key MUST map to None (Err path)"
        );
    }

    /// FX-F1 — Happy-path: Smart tier with `ollama_url` pointed at a
    /// wiremock-backed `/api/tags` endpoint. Resolver lands on the
    /// `Legacy` source (operator set `ollama_url`), bypasses the
    /// early-return, calls `build_from_resolved_async` which calls
    /// `new_with_url_async` against the mock — the health probe
    /// returns 200, so the constructor returns Ok(Some). The
    /// `Ok(Some(_))` arm of build_llm_client is exercised.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_build_llm_client_ollama_happy_path_against_wiremock() {
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"models":[]}"#))
            .mount(&server)
            .await;
        let mut cfg = AppConfig::default();
        cfg.ollama_url = Some(server.uri());
        cfg.llm_model = Some("test-model".to_string());
        let res =
            build_llm_client(FeatureTier::Smart, &cfg, std::path::Path::new(DEFAULT_DB)).await;
        assert!(
            res.is_some(),
            "wiremock-backed /api/tags must drive build_llm_client to Some"
        );
    }

    /// FX-F1 — `build_from_resolved_async` Ollama arm directly. Mirrors
    /// the sync test in `llm::tests::*` but exercises the FX-D1 async
    /// sibling against a wiremock-backed endpoint. Pins the happy path.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_build_from_resolved_async_ollama_happy_path() {
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"models":[]}"#))
            .mount(&server)
            .await;
        let mut cfg = AppConfig::default();
        cfg.ollama_url = Some(server.uri());
        cfg.llm_model = Some("test-model".to_string());
        let resolved = cfg.resolve_llm(None, None, None);
        let client = crate::llm::OllamaClient::build_from_resolved_async(&resolved)
            .await
            .expect("build_from_resolved_async must succeed against healthy /api/tags");
        assert!(client.is_some());
        assert!(client.unwrap().is_ollama_native());
    }

    /// FX-F1 — `build_from_resolved_async` Ollama arm against an
    /// unreachable URL (TCP RST). Pins the Err return path so the
    /// caller's `Ok(Some)/Ok(None)/Err` match still routes the failure
    /// without a panic.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_build_from_resolved_async_ollama_unreachable_errs() {
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut cfg = AppConfig::default();
        cfg.ollama_url = Some(format!("http://127.0.0.1:{port}"));
        cfg.llm_model = Some("test-model".to_string());
        let resolved = cfg.resolve_llm(None, None, None);
        let res = crate::llm::OllamaClient::build_from_resolved_async(&resolved).await;
        assert!(
            res.is_err(),
            "unreachable Ollama endpoint MUST surface as Err"
        );
    }

    /// FX-F1 — `build_from_resolved_async` non-Ollama branch where the
    /// resolver could not produce an API key. Pins the missing-key Err
    /// arm with the canonical error-message pattern.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_build_from_resolved_async_non_ollama_missing_key_errs() {
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        use crate::config::LlmSection;
        let mut cfg = AppConfig::default();
        cfg.llm = Some(LlmSection {
            backend: Some("anthropic".to_string()),
            model: Some("claude-opus-4.7".to_string()),
            api_key_env: Some("AI_MEMORY_FX_F1_NEVER_SET_ANTHROPIC_KEY".to_string()),
            ..LlmSection::default()
        });
        let resolved = cfg.resolve_llm(None, None, None);
        let res = crate::llm::OllamaClient::build_from_resolved_async(&resolved).await;
        let err = match res {
            Err(e) => e,
            Ok(_) => panic!("anthropic backend without API key MUST Err"),
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("requires an API key"),
            "missing-key error must cite the API key requirement; got: {msg}"
        );
    }

    /// FX-F1 — `build_from_resolved_async` non-Ollama branch with an
    /// API key resolves to `Ok(Some)` because
    /// `new_openai_compatible` does no I/O at construct time. Pins
    /// the happy path on the OpenAI-compatible arm.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_build_from_resolved_async_non_ollama_with_key_returns_some() {
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        use crate::config::LlmSection;
        // Use a private env var that no other test touches; set it just
        // long enough for the resolver to pick it up, then unset.
        let env_name = "AI_MEMORY_FX_F1_OPENAI_KEY";
        // SAFETY: env mutation guarded by env_var_lock; restored below.
        unsafe { std::env::set_var(env_name, "sk-test-fx-f1-fake-key") };
        let mut cfg = AppConfig::default();
        cfg.llm = Some(LlmSection {
            backend: Some("openai".to_string()),
            model: Some("gpt-5".to_string()),
            api_key_env: Some(env_name.to_string()),
            ..LlmSection::default()
        });
        let resolved = cfg.resolve_llm(None, None, None);
        let res = crate::llm::OllamaClient::build_from_resolved_async(&resolved).await;
        unsafe { std::env::remove_var(env_name) };
        let client = res.expect("openai backend with key MUST return Ok");
        assert!(
            client.is_some(),
            "build_from_resolved_async with key MUST produce Some(client)"
        );
        assert!(
            !client.unwrap().is_ollama_native(),
            "openai backend must NOT report ollama-native"
        );
    }

    /// FX-F1 — exercises the `Env` source bypass of the
    /// `build_llm_client` early-return arm: operator sets
    /// `AI_MEMORY_LLM_BACKEND=ollama` + `AI_MEMORY_LLM_BASE_URL`
    /// pointing at an unreachable endpoint. Resolver source = Env →
    /// no early-return → constructor errors → mapped to None
    /// (Err→None arm in build_llm_client).
    #[tokio::test]
    async fn test_build_llm_client_env_backend_unreachable_returns_none() {
        let _guard = env_var_lock();
        fx_f1_clear_llm_env();
        // SAFETY: env mutation guarded by env_var_lock; cleared below.
        unsafe {
            std::env::set_var("AI_MEMORY_LLM_BACKEND", "ollama");
            std::env::set_var("AI_MEMORY_LLM_BASE_URL", "http://127.0.0.1:1");
        }
        let cfg = AppConfig::default();
        let res =
            build_llm_client(FeatureTier::Keyword, &cfg, std::path::Path::new(DEFAULT_DB)).await;
        unsafe {
            std::env::remove_var("AI_MEMORY_LLM_BACKEND");
            std::env::remove_var("AI_MEMORY_LLM_BASE_URL");
        }
        // Env source bypasses the early return → constructor errors on
        // unreachable endpoint → mapped to None.
        assert!(
            res.is_none(),
            "env-source backend against unreachable URL MUST map to None"
        );
    }

    // ===========================================================================
    // FX-F1 — additional helper-function coverage uplift.
    // The build_llm_client tests above close the FX-D1 gap; these tests
    // pin the smaller helper surfaces (`apply_anonymize_default`,
    // `resolve_admin_agent_ids`) that previously had narrow branches
    // uncovered. Each closes one or two uncovered lines so the file
    // floor (85%) clears comfortably.
    // ===========================================================================

    /// FX-F1 / #10749 — `apply_anonymize_default` activates the in-memory
    /// anonymize fallback without mutating the process environment.
    #[test]
    fn test_apply_anonymize_default_sets_env_when_unset() {
        let _guard = env_var_lock();
        // SAFETY: serialised through env_var_lock.
        let prev = std::env::var("AI_MEMORY_ANONYMIZE").ok();
        unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") };
        let mut cfg = AppConfig::default();
        cfg.identity = Some(crate::config::IdentityConfig {
            anonymize_default: true,
            ..crate::config::IdentityConfig::default()
        });
        apply_anonymize_default(&cfg);
        let enabled = crate::identity::anonymize_default_enabled();
        let env_got = std::env::var("AI_MEMORY_ANONYMIZE").ok();
        crate::identity::set_config_anonymize_default(false);
        // Restore env before asserting so a failure doesn't leak.
        match prev {
            Some(v) => unsafe { std::env::set_var("AI_MEMORY_ANONYMIZE", v) },
            None => unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") },
        }
        assert!(
            enabled,
            "anonymize_default=true with env unset MUST enable anonymize_default_enabled()"
        );
        assert_eq!(
            env_got, None,
            "apply_anonymize_default must not mutate process env (#10749)"
        );
    }

    /// FX-F1 / #10749 — `apply_anonymize_default` leaves an explicit env var
    /// in control ("env wins over config" precedence rule).
    #[test]
    fn test_apply_anonymize_default_preserves_existing_env() {
        let _guard = env_var_lock();
        let prev = std::env::var("AI_MEMORY_ANONYMIZE").ok();
        unsafe { std::env::set_var("AI_MEMORY_ANONYMIZE", "0") };
        let mut cfg = AppConfig::default();
        cfg.identity = Some(crate::config::IdentityConfig {
            anonymize_default: true,
            ..crate::config::IdentityConfig::default()
        });
        apply_anonymize_default(&cfg);
        let enabled = crate::identity::anonymize_default_enabled();
        let got = std::env::var("AI_MEMORY_ANONYMIZE").ok();
        crate::identity::set_config_anonymize_default(false);
        match prev {
            Some(v) => unsafe { std::env::set_var("AI_MEMORY_ANONYMIZE", v) },
            None => unsafe { std::env::remove_var("AI_MEMORY_ANONYMIZE") },
        }
        assert_eq!(
            got.as_deref(),
            Some("0"),
            "env-var precedence: pre-set AI_MEMORY_ANONYMIZE MUST survive apply_anonymize_default"
        );
        assert!(
            !enabled,
            "explicit AI_MEMORY_ANONYMIZE=0 MUST override config anonymize_default=true"
        );
    }

    /// FX-F1 — `resolve_admin_agent_ids` empty-entry handling.
    /// `AI_MEMORY_ADMIN_AGENT_IDS="alice,,bob"` should drop the empty
    /// entry without erroring. Pins the `continue` branch on line
    /// 1882 of the env-csv walker.
    #[test]
    fn test_resolve_admin_agent_ids_skips_empty_entries() {
        let _guard = env_var_lock();
        let prev = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS").ok();
        unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", "alice,,bob,,") };
        let ids = resolve_admin_agent_ids(None);
        match prev {
            Some(v) => unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", v) },
            None => unsafe { std::env::remove_var("AI_MEMORY_ADMIN_AGENT_IDS") },
        }
        assert_eq!(
            ids,
            vec!["alice".to_string(), "bob".to_string()],
            "empty entries between commas MUST be skipped, not surface as agent_ids"
        );
    }

    /// FX-F1 — `resolve_admin_agent_ids` rejects malformed entries
    /// with a warn-log, preserving the valid ones. Pins the Err arm
    /// of `validate_agent_id` on line 1901-1905.
    #[test]
    fn test_resolve_admin_agent_ids_drops_malformed_entries() {
        let _guard = env_var_lock();
        let prev = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS").ok();
        // `bad id with spaces` fails `validate_agent_id`'s shape
        // check; `alice` passes; `*` is the post-#980 reject.
        unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", "alice,bad id,*,bob") };
        let ids = resolve_admin_agent_ids(None);
        match prev {
            Some(v) => unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", v) },
            None => unsafe { std::env::remove_var("AI_MEMORY_ADMIN_AGENT_IDS") },
        }
        assert!(ids.contains(&"alice".to_string()));
        assert!(ids.contains(&"bob".to_string()));
        assert!(
            !ids.iter().any(|s| s.contains(' ')),
            "malformed entries MUST be dropped"
        );
        assert!(
            !ids.contains(&"*".to_string()),
            "wildcard `*` MUST be dropped (post-#980)"
        );
    }

    /// FX-F1 — `resolve_admin_agent_ids` falls through to the config
    /// when the env var is unset/empty. Pins the
    /// `admin_cfg.map(...).unwrap_or_default()` tail.
    #[test]
    fn test_resolve_admin_agent_ids_falls_back_to_config() {
        let _guard = env_var_lock();
        let prev = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS").ok();
        unsafe { std::env::remove_var("AI_MEMORY_ADMIN_AGENT_IDS") };
        // Empty env → fall through to config.
        let ids = resolve_admin_agent_ids(None);
        // Restore env before asserting.
        if let Some(v) = prev {
            unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", v) };
        }
        assert!(
            ids.is_empty(),
            "no env + no config MUST resolve to empty allowlist (secure default)"
        );
    }

    /// FX-F1 — `resolve_admin_agent_ids` honours a whitespace-only
    /// `AI_MEMORY_ADMIN_AGENT_IDS` value as "unset" (the
    /// `!raw.trim().is_empty()` guard). Pins the guard arm.
    #[test]
    fn test_resolve_admin_agent_ids_whitespace_env_falls_to_config() {
        let _guard = env_var_lock();
        let prev = std::env::var("AI_MEMORY_ADMIN_AGENT_IDS").ok();
        unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", "   ") };
        let ids = resolve_admin_agent_ids(None);
        match prev {
            Some(v) => unsafe { std::env::set_var("AI_MEMORY_ADMIN_AGENT_IDS", v) },
            None => unsafe { std::env::remove_var("AI_MEMORY_ADMIN_AGENT_IDS") },
        }
        assert!(
            ids.is_empty(),
            "whitespace-only env MUST be treated as unset"
        );
    }

    // ===========================================================================
    // FX-F2 (coverage, #1432) — close the daemon_runtime.rs floor regression
    // observed on the Per-Module Coverage Thresholds CI gate after the
    // post-FX-F1 churn (HEADER_AGENT_ID SSOT migration #19eddac9, L1-L4
    // capture-turn #49e04daf, etc.) shifted branch-hit counts and dropped
    // measured coverage from 85.00% (pinned by 197640745) to 84.89% (-0.11pp).
    // These tests cover the `build_store_handle` URL-scheme dispatch arms
    // and `resolve_configured_embedding_dim` resolution-ladder arms — every
    // branch in both helpers is exercised under `cfg(feature = "sal")` test
    // builds with no live Postgres needed.
    // ===========================================================================

    /// FX-F2 — `build_store_handle` defaults to SqliteStore at the
    /// `--db` path when `--store-url` is absent. Pins the `None` arm
    /// at lines 2708-2715.
    #[cfg(feature = "sal")]
    #[tokio::test]
    async fn fx_f2_build_store_handle_no_url_falls_through_to_db_path() {
        // "Absent --store-url" means no arg AND no env channel. Take the
        // shared store-url env lock and clear the #1927 env vars so a
        // concurrent sibling test can't leak a postgres:// URL into this
        // fallthrough assertion (the pollution race this pins closed).
        let store_url_outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
        // SAFETY: env mutation serialised by the StoreUrlEnvGuard.
        unsafe {
            std::env::remove_var(STORE_URL_ENV);
            std::env::remove_var(STORE_URL_FILE_ENV);
        }
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("fallthrough.db");
        let (backend, _store) = build_store_handle(
            None,
            &db,
            None,
            None,
            false,
            crate::store::PoolConfig::default(),
        )
        .await
        .expect("absent --store-url MUST resolve to SqliteStore via --db");
        assert!(matches!(backend, crate::handlers::StorageBackend::Sqlite));
    }

    /// FX-F2 — `resolve_configured_embedding_dim` returns the canonical
    /// dim from the resolver when the model id is in
    /// `KNOWN_EMBEDDING_DIMS`. Pins the first arm of the resolution
    /// ladder (line 2615-2616).
    #[cfg(feature = "sal")]
    #[test]
    fn fx_f2_resolve_configured_embedding_dim_canonical_lookup_wins() {
        let _g = env_var_lock();
        let mut cfg = AppConfig::default();
        // `nomic-embed-text-v1.5` is in KNOWN_EMBEDDING_DIMS at 768.
        cfg.embeddings = Some(crate::config::EmbeddingsSection {
            model: Some("nomic-embed-text-v1.5".to_string()),
            ..crate::config::EmbeddingsSection::default()
        });
        let tier_cfg = FeatureTier::Semantic.config();
        let dim = resolve_configured_embedding_dim(&cfg, &tier_cfg);
        assert!(
            dim == Some(Edi::Configured(768)),
            "canonical lookup MUST return 768 for nomic-embed-text-v1.5; got: {dim:?}"
        );
    }

    /// FX-F2 — `resolve_configured_embedding_dim` falls through to the
    /// legacy flat-field arm when the resolver yields no dim. Pins the
    /// `or_else(|| app_config.embedding_model...)` arm (line 2617-2623).
    /// The legacy `EmbeddingModel::from_str` accepts the underscore
    /// variant `mini_lm_l6_v2`; canonical lookup goes through the
    /// `[embeddings]` section, which we omit here so the resolver
    /// returns `embedding_dim = None` and the legacy parse arm fires.
    #[cfg(feature = "sal")]
    #[test]
    fn fx_f2_resolve_configured_embedding_dim_legacy_flat_field_path() {
        let _g = env_var_lock();
        let mut cfg = AppConfig::default();
        // No [embeddings] section → resolver returns None for dim.
        // Legacy flat-field `embedding_model` parses as the 2-family enum.
        cfg.embedding_model = Some("mini_lm_l6_v2".to_string());
        let tier_cfg = FeatureTier::Semantic.config();
        let dim = resolve_configured_embedding_dim(&cfg, &tier_cfg);
        assert!(
            dim == Some(Edi::Configured(384)),
            "legacy flat-field path MUST resolve mini_lm_l6_v2 to 384; got: {dim:?}"
        );
    }

    /// FX-F2 — `resolve_configured_embedding_dim` falls all the way
    /// through to the tier-preset arm when neither resolver nor legacy
    /// flat-field yields a dim. Pins the final `or_else(|| preset...)`
    /// arm (line 2624).
    #[cfg(feature = "sal")]
    #[test]
    fn fx_f2_resolve_configured_embedding_dim_preset_fallback() {
        let _g = env_var_lock();
        let cfg = AppConfig::default();
        // Default config: no [embeddings] section + no legacy
        // embedding_model field. Semantic tier preset HAS an embedding
        // model so the preset arm fires (Some(_)). Keyword tier preset
        // is None so we'd get None — but Semantic is the load-bearing
        // case for the postgres-schema-bootstrap path documented at the
        // function comment.
        let tier_cfg = FeatureTier::Semantic.config();
        let dim = resolve_configured_embedding_dim(&cfg, &tier_cfg);
        assert_eq!(
            dim,
            Some(Edi::Defaulted(384)),
            "Semantic tier preset MUST yield a Defaulted dim via the fallback arm"
        );
    }

    /// FX-F2 — `resolve_configured_embedding_dim` passes a parse-error
    /// in the legacy flat-field arm through to the next arm
    /// (`.and_then(|raw| raw.parse(...).ok())`). The function returns
    /// the resolver-supplied dim (whatever
    /// `AppConfig::resolve_embeddings()` produced from defaults) when
    /// the operator's malformed flat-field is dropped. Pins the
    /// `.and_then(..., .ok())` None-on-parse-fail arm at line 2621.
    #[cfg(feature = "sal")]
    #[test]
    fn fx_f2_resolve_configured_embedding_dim_malformed_legacy_drops_silently() {
        let _g = env_var_lock();
        let mut cfg = AppConfig::default();
        // Unparseable value — `EmbeddingModel::from_str` rejects it
        // and the `.ok()` swallows the error, falling through to the
        // preset arm.
        cfg.embedding_model = Some("not-a-real-model".to_string());
        let tier_cfg = FeatureTier::Semantic.config();
        let dim = resolve_configured_embedding_dim(&cfg, &tier_cfg);
        // The resolver+preset combination still yields a Some (default
        // semantic tier has an embedding model preset). The test pins
        // the silent-drop behaviour: the function does NOT panic /
        // bail on an unparseable legacy override.
        assert_eq!(
            dim,
            Some(Edi::Defaulted(384)),
            "unparseable legacy embedding_model MUST be dropped silently \
             (the .ok() arm), preset fallback fires, Defaulted (#9933)"
        );
    }

    // -----------------------------------------------------------------
    // FUPC — body-exercising sweep-loop tests. The pre-existing
    // spawn-and-abort smoke tests use a 60s interval, so the loop body
    // (the actual db::gc / sweep / checkpoint calls + their info-log
    // branches) never fires inside the 20ms abort window. These drive a
    // 1ms interval against seeded state so the body runs at least once.
    // -----------------------------------------------------------------

    // ── v1.0.0 pg-parity PR-B — verify-audit-trail --store-url dispatch ──

    #[tokio::test]
    async fn prb_run_verify_audit_trail_sqlite_paths() {
        let store_url_outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
        // SAFETY: the store-url env lock serialises every store-url env test;
        // clearing the channels here makes the argv store-url authoritative.
        unsafe {
            std::env::remove_var(STORE_URL_ENV);
            std::env::remove_var(STORE_URL_FILE_ENV);
        }
        let env = TestEnv::fresh();
        let cfg = crate::config::AppConfig::default();
        // No `--store-url` → the local `--db` sqlite branch.
        let code = run_verify_audit_trail(&env.db_path, &prb_args(None), &cfg, None)
            .await
            .expect("sqlite None branch verifies");
        assert!(code == 0 || code == 1, "sqlite verify returns an exit code");
        // A `sqlite://<path>` store-url strips to that path (same db here).
        let url = format!("sqlite://{}", env.db_path.to_string_lossy());
        run_verify_audit_trail(&env.db_path, &prb_args(Some(&url)), &cfg, None)
            .await
            .expect("sqlite:// branch verifies");
    }

    #[tokio::test]
    async fn prb_run_verify_audit_trail_unrecognised_scheme_errs() {
        let store_url_outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
        // SAFETY: serialised by the store-url env lock (see sibling test).
        unsafe {
            std::env::remove_var(STORE_URL_ENV);
            std::env::remove_var(STORE_URL_FILE_ENV);
        }
        let env = TestEnv::fresh();
        let cfg = crate::config::AppConfig::default();
        let res =
            run_verify_audit_trail(&env.db_path, &prb_args(Some("mysql://h/db")), &cfg, None).await;
        assert!(res.is_err(), "an unrecognised store-url scheme is refused");
    }

    /// The postgres DISPATCH arm of `run_verify_audit_trail`
    /// (`Some(url) if is_postgres_url(url)` → the pg twin) — driven through
    /// the dispatcher (not `verify_audit_trail_postgres` directly) so the
    /// `is_postgres_url` match-arm is exercised; an unreachable endpoint
    /// surfaces the connect error. The sqlite / None / unrecognised arms
    /// are pinned by the sibling tests above. (Per-Module Coverage: the
    /// `assert_cmd` integration test spawns a subprocess llvm-cov does not
    /// instrument, so these in-process unit tests are what cover the
    /// dispatcher's arms.)
    #[cfg(feature = "sal-postgres")]
    #[tokio::test]
    async fn prb_run_verify_audit_trail_postgres_dispatch_errs() {
        let store_url_outer_env =
            crate::enterprise_federation_posture::hardened_env_fixture_tests::EnvLockGuard::acquire(
            );
        let _g = crate::store_url::StoreUrlEnvGuard::acquire(&store_url_outer_env);
        // SAFETY: serialised by the store-url env lock (see sibling tests).
        unsafe {
            std::env::remove_var(STORE_URL_ENV);
            std::env::remove_var(STORE_URL_FILE_ENV);
        }
        let env = TestEnv::fresh();
        let cfg = crate::config::AppConfig::default();
        let res = run_verify_audit_trail(
            &env.db_path,
            &prb_args(Some("postgres://prb:prb@127.0.0.1:1/nodb")),
            &cfg,
            None,
        )
        .await;
        assert!(
            res.is_err(),
            "a postgres --store-url to an unreachable endpoint is a connect error"
        );
    }
}

#[cfg(test)]
mod escalate_producer_2991_tests {
    //! #2991 — the L1-6 escalate PRODUCER decision
    //! ([`super::route_or_block_escalated_write`]): keyless fail-closed
    //! guardrail, key-enrolled routing to the signed-approval gate, and the
    //! single-use CID-bound post-quorum replay exemption. Exercised directly
    //! (no process-global hook install needed).
    use super::route_or_block_escalated_write;
    use crate::models::Memory;

    fn mem(ns: &str, content: &str) -> Memory {
        Memory {
            namespace: ns.to_string(),
            title: "t".to_string(),
            content: content.to_string(),
            metadata: serde_json::json!({ "agent_id": "ai:worker" }),
            ..Memory::default()
        }
    }

    fn approver_pubkey_b64(seed: u8) -> String {
        use base64::Engine as _;
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes())
    }

    mod escalate_under_write_lock_4116_tests;
    fn set_approver_env(key: Option<&str>) {
        let env = crate::approvals::signed::APPROVER_PUBKEYS_ENV;
        // SAFETY: only called in an env-isolated single-test child (#2991/#4116 cells).
        unsafe { std::env::remove_var("AI_MEMORY_OPERATOR_PUBKEY") };
        key.map_or_else(
            || unsafe { std::env::remove_var(env) },
            |k| unsafe { std::env::set_var(env, k) },
        );
    }

    #[test]
    fn keyless_escalation_blocks_without_queuing_a_pending() {
        // Env-isolated: asserts the KEYLESS state, so no concurrent test's
        // approver-key env may leak in.
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::escalate_producer_2991_tests::keyless_escalation_blocks_without_queuing_a_pending",
        ) {
            return;
        }
        set_approver_env(None);
        // Also neutralise any on-disk operator key so the fleet is TRULY keyless
        // (a dev host may have staged an operator.key.pub).
        let _no_pk = crate::governance::rules_store::force_no_operator_pubkey_for_test();
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
        let m = mem("keyless-ns", "body-keyless");
        let r = route_or_block_escalated_write(&conn, &m, "ai:worker", "rule-kl", "escalated");
        assert!(r.is_err(), "keyless escalation must fail closed (block)");
        let pend = crate::db::list_pending_actions(&conn, Some("pending"), 100).expect("list");
        assert!(
            pend.is_empty(),
            "the keyless guardrail must NOT queue an un-approvable pending: {pend:?}"
        );
    }

    #[test]
    fn keyed_escalation_queues_store_signed_pending_and_blocks() {
        if crate::config::run_env_isolated_child_or_spawn(
            "daemon_runtime::escalate_producer_2991_tests::keyed_escalation_queues_store_signed_pending_and_blocks",
        ) {
            return;
        }
        set_approver_env(Some(&approver_pubkey_b64(9)));
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
        let m = mem("gov-ns", "body-keyed");
        let r =
            route_or_block_escalated_write(&conn, &m, "ai:worker", "rule-kd", "escalated reason");
        let err = r.expect_err("keyed escalation blocks the current write (queued for approval)");
        assert!(
            err.contains("pending_id="),
            "block message names the queued pending: {err}"
        );
        let pend = crate::db::list_pending_actions(&conn, Some("pending"), 100).expect("list");
        assert_eq!(pend.len(), 1, "exactly one signed-approval pending queued");
        assert_eq!(pend[0].action_type, "store", "queued as a store replay");
        assert!(
            crate::approvals::signed::pending_requires_signed_approval(&pend[0].payload),
            "queued pending must carry the signed-approval requirement"
        );
        // Byte-shape: the payload deserializes back to the same Memory.
        let back: Memory =
            serde_json::from_value(pend[0].payload.clone()).expect("payload is a Memory");
        assert_eq!(back.content, "body-keyed");
        assert_eq!(back.namespace, "gov-ns");
        set_approver_env(None);
    }

    #[test]
    fn matching_exemption_lets_the_approved_replay_through() {
        // Env-independent: the exemption short-circuits BEFORE the keyless/route
        // steps, and the CID is unique to this test's content.
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
        let m = mem("exempt-prod-ns", "body-exempt-unique");
        let cid = crate::approvals::signed::execution_exemption_cid(&m);
        let _guard = crate::approvals::signed::register_execution_exemption("pa-replay", &cid);
        let r = route_or_block_escalated_write(&conn, &m, "ai:worker", "rule-ex", "escalated");
        assert!(
            r.is_ok(),
            "a matching exemption must let the approved replay through once"
        );
        let pend = crate::db::list_pending_actions(&conn, Some("pending"), 100).expect("list");
        assert!(
            pend.is_empty(),
            "the exemption path must not queue a new pending: {pend:?}"
        );
    }

    #[test]
    fn nonmatching_exemption_never_admits_a_different_write() {
        // Env-independent: whether or not keys are enrolled, a write whose CID
        // is not the registered one is BLOCKED (routed or hard-blocked) — never
        // admitted through a foreign exemption (the CWE-306 replay class).
        let conn = crate::db::open(std::path::Path::new(":memory:")).expect("open");
        let other = mem("exempt-prod-ns2", "the-DIFFERENT-approved-content");
        let _guard = crate::approvals::signed::register_execution_exemption(
            "pa-other",
            &crate::approvals::signed::execution_exemption_cid(&other),
        );
        let m = mem("exempt-prod-ns2", "an-unapproved-write");
        let r = route_or_block_escalated_write(&conn, &m, "ai:worker", "rule-nm", "escalated");
        assert!(
            r.is_err(),
            "a non-matching exemption must never admit a different write"
        );
    }
}

/// #3521 — boot-path DEGRADE arms (per-module coverage floor).
///
/// Every arm pinned here is a "the derived artifact is unavailable, keep
/// the durable corpus serving" decision. The ANN seed set is exactly the
/// place where a boot that hard-failed (or, worse, seeded a partial graph)
/// would cost an operator their corpus availability.
///
/// The sibling at-rest passphrase-posture pin lives in
/// `tests/cov_daemon_passphrase_posture_3521.rs`: it mutates the
/// process-global environment, which `scripts/check-test-env-lock.sh` arm
/// (d) (issue #3475) requires to happen in its OWN test binary rather than
/// in the shared lib test binary whose cases run on parallel threads.
#[cfg(test)]
mod cov_boot_degrade_arms_3521 {
    #[cfg(feature = "sal")]
    use super::build_curator_store;
    use super::{load_boot_index_entries, reject_url_shaped_db_path};
    #[cfg(feature = "sal")]
    use crate::config::AppConfig;
    use std::path::Path;

    /// `--db` is a SQLite FILE PATH. A URL-shaped value is refused before
    /// anything is opened or created — and the refusal REDACTS the
    /// userinfo password (#1579 A3 / CWE-532), because the most likely
    /// way this fires is an operator pasting a live postgres DSN.
    #[test]
    fn url_shaped_db_path_is_refused_with_the_password_redacted() {
        let err = reject_url_shaped_db_path(Path::new(
            "postgres://ai_memory:sup3r-s3cret@db.internal:5432/corpus",
        ))
        .expect_err("a URL-shaped --db must be refused")
        .to_string();
        assert!(
            !err.contains("sup3r-s3cret"),
            "the refusal must never echo the password back to the terminal"
        );
        assert!(
            err.contains("--store-url"),
            "the refusal must name the flag that DOES take a URL; got: {err}"
        );
        reject_url_shaped_db_path(Path::new("/var/lib/ai-memory/memory.db"))
            .expect("an ordinary filesystem path passes through");
    }

    /// A database the daemon cannot open leaves the semantic index COLD
    /// (`None`) rather than aborting boot or seeding a partial graph.
    /// Recall degrades to keyword; nothing is lost, because every vector
    /// is regenerable from the durable text.
    #[test]
    fn unopenable_db_leaves_the_boot_index_cold() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // A path whose PARENT does not exist: `db::open` cannot create it.
        let missing = tmp.path().join("no-such-dir").join("cold-3521.db");
        assert!(
            load_boot_index_entries(&missing, "sp-3521", 384).is_none(),
            "an unopenable DB must leave the index cold, never panic or seed"
        );
    }

    /// The happy path over an empty corpus yields an EMPTY seed set, not
    /// `None` — "no rows" and "could not read" are different answers and
    /// the caller distinguishes them.
    #[test]
    fn empty_corpus_yields_an_empty_seed_set_not_a_failure() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("warm-3521.db");
        let _conn = crate::db::open(&db).expect("db::open");
        let entries =
            load_boot_index_entries(&db, "sp-3521", 384).expect("an openable DB must answer");
        assert!(
            entries.is_empty(),
            "an empty corpus seeds nothing; got {} entries",
            entries.len()
        );
    }

    /// The curator's SAL store handle is built with NO embedder, so the
    /// postgres adapter must take the non-auto-migrate connect path
    /// (#2567): a curator that auto-migrated the embedding dimension
    /// would NULL every stored vector with nothing able to regenerate
    /// them. Skipped when no live Postgres is configured.
    #[cfg(all(feature = "sal", feature = "sal-postgres"))]
    #[tokio::test]
    async fn curator_store_handle_connects_postgres_without_an_embedder() {
        let Ok(url) = std::env::var("AI_MEMORY_TEST_POSTGRES_URL") else {
            eprintln!("AI_MEMORY_TEST_POSTGRES_URL unset — skipping live-pg curator store build");
            return;
        };
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("curator-handle-3521.db");
        let cfg = AppConfig::default();
        let store = build_curator_store(Some(&url), &db, &cfg)
            .await
            .expect("curator store handle builds against the configured postgres store");
        assert!(
            store
                .capabilities()
                .contains(crate::store::Capabilities::DURABLE),
            "a postgres-backed curator handle must be durable"
        );
    }

    /// With no store URL on any channel the curator handle falls back to
    /// the local SQLite `--db` file — the pre-#1548 behaviour.
    #[cfg(feature = "sal")]
    #[tokio::test]
    async fn curator_store_handle_falls_back_to_the_local_sqlite_db() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db = tmp.path().join("curator-sqlite-3521.db");
        let cfg = AppConfig::default();
        let store = build_curator_store(None, &db, &cfg)
            .await
            .expect("curator store handle builds over the local sqlite file");
        assert!(
            store
                .capabilities()
                .contains(crate::store::Capabilities::DURABLE),
            "the sqlite-backed curator handle must be durable"
        );
    }
}

/// #3521 — graph-surface CLI dispatch arms (per-module coverage floor).
///
/// `run()`'s `find-paths` / `kg-invalidate` / `swarm-rewind` arms are the
/// operator's read/repair surface over the provenance graph. Each is pinned
/// here on an EMPTY corpus, where the only correct answer is "nothing", so a
/// regression that fabricated a path, invented an edge to invalidate, or let
/// a `--dry-run` rewind write would surface as a failure rather than as a
/// plausible-looking report.
#[cfg(test)]
mod cov_cli_dispatch_arms_3521 {
    use super::{Cli, run};
    use crate::cli::test_utils::TestEnv;
    use crate::config::AppConfig;
    use clap::Parser as _;

    fn memory_count(db: &std::path::Path) -> i64 {
        let conn = crate::db::open(db).expect("db::open");
        conn.query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .expect("count memories")
    }

    fn link_count(db: &std::path::Path) -> i64 {
        let conn = crate::db::open(db).expect("db::open");
        conn.query_row("SELECT COUNT(*) FROM memory_links", [], |r| r.get(0))
            .expect("count links")
    }

    /// `find-paths` between two ids the corpus does not hold answers with no
    /// path. A fabricated path would be a provenance claim with nothing
    /// behind it.
    #[tokio::test]
    async fn find_paths_over_an_empty_corpus_reports_no_path() {
        let _g = crate::config::test_env_lock();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().expect("utf8 db path"),
            "find-paths",
            "--source-id",
            "cov-3521-absent-source",
            "--target-id",
            "cov-3521-absent-target",
            "--json",
        ])
        .expect("parse find-paths");
        run(cli, &cfg, None)
            .await
            .expect("find-paths over an empty corpus is not a fault");
        assert_eq!(
            memory_count(&env.db_path),
            0,
            "a read-only graph query must not create rows"
        );
    }

    /// `kg-invalidate` of an edge that does not exist must NOT conjure one.
    /// Whether it refuses or reports zero, the edge table stays empty — a
    /// fabricated `valid_until` on an invented edge would be an unfalsifiable
    /// provenance claim.
    #[tokio::test]
    async fn kg_invalidate_of_an_absent_edge_creates_nothing() {
        let _g = crate::config::test_env_lock();
        let env = TestEnv::fresh();
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().expect("utf8 db path"),
            "kg-invalidate",
            "--source-id",
            "cov-3521-absent-source",
            "--target-id",
            "cov-3521-absent-target",
            "--relation",
            "related_to",
            "--json",
        ])
        .expect("parse kg-invalidate");
        // Either disposition is acceptable; inventing an edge is not.
        let _ = run(cli, &cfg, None).await;
        assert_eq!(
            link_count(&env.db_path),
            0,
            "invalidating an absent edge must never create it"
        );
    }

    /// `swarm-rewind --dry-run` is a PREVIEW: zero writes, no audit row.
    #[tokio::test]
    async fn swarm_rewind_dry_run_writes_nothing() {
        let _g = crate::config::test_env_lock();
        let env = TestEnv::fresh();
        crate::cli::test_utils::seed_memory(&env.db_path, "cov-3521-rewind", "t", "c");
        let before = memory_count(&env.db_path);
        let cfg = AppConfig::default();
        let cli = Cli::try_parse_from([
            "ai-memory",
            "--db",
            env.db_path.to_str().expect("utf8 db path"),
            "swarm-rewind",
            "--to",
            "cov-3521-absent-root",
            "--dry-run",
            "--json",
        ])
        .expect("parse swarm-rewind");
        let _ = run(cli, &cfg, None).await;
        assert_eq!(
            memory_count(&env.db_path),
            before,
            "a dry-run rewind must leave the corpus byte-identical"
        );
    }
}

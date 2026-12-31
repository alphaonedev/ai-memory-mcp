// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Top-level clap `Cli` and `Command` definitions extracted from `src/daemon_runtime.rs`.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::cli;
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
use crate::cli::witness::WitnessArgs;
use crate::cli::wrap::WrapArgs;

#[cfg(feature = "bench-cli")]
use super::cli_subargs::BenchArgs;
#[cfg(feature = "sal")]
use super::cli_subargs::MigrateArgs;
use super::cli_subargs::{CompletionsArgs, DoctorCliArgs, GovernanceCliArgs, ServeArgs};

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
    pub(super) const fn binds_store_url(&self) -> bool {
        matches!(self, Command::Serve(_) | Command::Curator(_))
    }

    /// #3003 / #8752 — true for `ai-memory doctor --posture <name>`, which
    /// renders the posture report and exits with the contracted code 2 even
    /// when `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` is failing or
    /// holds an unrecognised token.
    pub(super) const fn is_posture_doctor(&self) -> bool {
        matches!(self, Self::Doctor(a) if a.posture.is_some())
    }

    /// The `--store-url` value as typed on argv, for a command that
    /// [`Command::binds_store_url`]. `None` on a build without
    /// `--features sal` (the flag does not exist there) — the environment
    /// channels are still resolved by [`resolve_store_binding`].
    pub(super) fn store_url_arg(&self) -> Option<&str> {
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
    /// failing that the relative `ai-memory.db` (`DEFAULT_DB`).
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
        /// `Profile::full().expected_tool_count()` returns 106 (canonical
        /// SSOT; pinned by `profile_full_matches_registry_all` against
        /// `crate::mcp::registry::tool_names::ALL.len()`). The 106
        /// advertised entries decompose as 105 callable "memory tools"
        /// plus the always-on `memory_capabilities` bootstrap; the
        /// `build_capabilities_summary` "{n} memory tools" phrasing
        /// reports the 105 memory-tool count to reconcile with the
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
    #[cfg(feature = "bench-cli")]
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
    /// backend-blind [`crate::store::MemoryStoreBatchEmbed::undo_in_place_edit`] so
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
    /// [`crate::store::MemoryStoreIdentity::record_stop`] so SQLite + Postgres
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
    /// #10813 (v1.1.0, Wave 2) — `ai-memory a2a <send|inbox|watch|ack|card>`.
    A2a(crate::cli::commands::a2a::A2aArgs),
    /// #2676 / Gate 3 — report cargo features compiled into this binary.
    ///
    /// Prints `version:` + `features:` (comma-separated, sorted). Use
    /// `--json` for `{"version","features"}`. Provision / measure harnesses
    /// MUST assert the feature set (e.g. `sal-postgres` when certifying
    /// Postgres), not merely `--version` success.
    Features,
    /// v1.1.0 (#10837) — Operator Identity Bootstrap & 1-command hardened preset
    /// initialization (`ai-memory init --preset workstation|team|enterprise-fed`).
    Init(crate::cli::init::InitArgs),
    /// v1.1.0 #10841 — off-box scheduled witness push & verification
    /// (`witness push` / `witness verify`) for Tier 1 / Tier 2 workstations.
    Witness(WitnessArgs),
    /// v1.1.0 #10521 Phase 2 — migrate at-rest classical `0x02`/`0x03`
    /// envelopes to post-quantum Envelope v3 (`0x06`: ML-KEM-1024 + AES-256-GCM).
    #[command(name = "re-seal")]
    ReSeal(crate::cli::reseal::ReSealArgs),
}

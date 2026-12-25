// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Subcommand argument structs extracted from `src/daemon_runtime.rs`.

use std::path::PathBuf;

use clap::Args;
use clap_complete::Shell;

#[cfg(feature = "bench-cli")]
use crate::{bench, bench_relevance};

use super::constants::DEFAULT_PORT;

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
    /// `#10830` (`STD5-P1-2`) — explicit storage URL (`postgres://...` or
    /// `sqlite://...`) evaluated by `doctor --posture` (precedence:
    /// `AI_MEMORY_STORE_URL_FILE > AI_MEMORY_STORE_URL > --store-url`).
    #[cfg(feature = "sal")]
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
}

#[cfg(feature = "bench-cli")]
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

/// Arguments of `ai-memory migrate` (#4600; CLI `clap::Args` lives in L6
/// `daemon_runtime` so L3b `ai-memory-store-sqlite` stays free of `clap`).
#[cfg(feature = "sal")]
#[derive(Args)]
pub struct MigrateArgs {
    /// Source URL. `sqlite:///path/to/file.db` or
    /// `postgres://user:pass@host:port/dbname`. A password here is readable
    /// through `ps`; prefer `--from-url-file`. Exactly one of `--from` /
    /// `--from-url-file` is required.
    #[arg(
        long,
        conflicts_with = "from_url_file",
        required_unless_present = "from_url_file"
    )]
    pub from: Option<String>,
    /// Read the source URL from this file (mode 0600, owner-only), keeping the
    /// credential off argv (#4600). Same URL shape as `--from`.
    #[arg(long)]
    pub from_url_file: Option<PathBuf>,
    /// Destination URL. Same URL shape as `--from`. Prefer `--to-url-file`.
    /// Exactly one of `--to` / `--to-url-file` is required.
    #[arg(
        long,
        conflicts_with = "to_url_file",
        required_unless_present = "to_url_file"
    )]
    pub to: Option<String>,
    /// Read the destination URL from this file (mode 0600, owner-only),
    /// keeping the credential off argv (#4600). Same URL shape as `--to`.
    #[arg(long)]
    pub to_url_file: Option<PathBuf>,
    /// Page-size hint. Default 1000. Retained for API compatibility —
    /// the current migrator reads one page capped at `MAX_ROWS`
    /// (1,000,000) and refuses loudly past it; see `src/migrate.rs`.
    #[arg(long, default_value_t = crate::migrate::MIGRATE_BATCH_DEFAULT)]
    pub batch: usize,
    /// Only migrate memories in this namespace.
    #[arg(long)]
    pub namespace: Option<String>,
    /// Emit the report but do NOT write to the destination.
    #[arg(long)]
    pub dry_run: bool,
    /// Emit the report as JSON rather than human-readable text.
    #[arg(long)]
    pub json: bool,
}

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

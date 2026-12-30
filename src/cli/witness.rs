// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory witness push` and `ai-memory witness verify` (`#10841`).
//!
//! Packages `ai-memory`'s `signed_events` head-anchor hash + Ed25519 signature
//! into a lightweight, zero-federation CLI surface for Tier 1 / Tier 2
//! workstations so periodic off-box anchor pushes make silent DB rollback,
//! deletion, history rewrite, or wipe-and-reinit provably detectable.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{Args, Subcommand};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::cli::CliOutput;
use crate::governance::audit::{
    AUDIT_PUBKEY_ENV, WITNESS_PUBKEY_ENV, WitnessCustody, inspect_witness_custody,
    load_daemon_signing_key, load_daemon_verifying_key, load_enrolled_witness_pubkey,
};
use crate::identity::keypair::AgentKeypair;
use crate::signed_events::witness_push::{
    DEFAULT_WITNESS_ANCHOR_FILENAME, GENESIS_ANCHOR_HASH, WitnessDbSnapshot, WitnessPushAnchor,
    WitnessVerifyReport, WitnessVerifyStatus, anchor_hash_hex, append_anchor_file_durable,
    evaluate_witness_against_db, read_anchor_file, sign_witness_push_anchor, verify_anchor_chain,
};

/// Operator bearer-token environment variable for `--sink-url` pushes (never
/// accepted as a CLI value flag so secrets never appear in process `argv`).
pub const WITNESS_BEARER_TOKEN_ENV: &str = "AI_MEMORY_WITNESS_BEARER_TOKEN";

/// Timeout for off-box HTTPS webhook witness pushes.
const WITNESS_PUSH_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum response bytes read from an off-box HTTPS witness sink (64 KiB).
const WITNESS_PUSH_MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum bearer-token file size (4 KiB).
const MAX_BEARER_TOKEN_BYTES: usize = 4 * 1024;

/// Shared `.context` label for stdout/stderr report writes.
const CTX_WRITE_WITNESS_REPORT: &str = "write witness report";

/// Header carrying the anchored `signed_events` sequence on HTTPS pushes.
const HEADER_WITNESS_SEQ: &str = "x-ai-memory-witness-seq";

/// Header carrying the anchored `signed_events` head hash on HTTPS pushes.
const HEADER_WITNESS_HASH: &str = "x-ai-memory-witness-hash";

/// Top-level clap arguments for `ai-memory witness`.
#[derive(Args, Debug)]
pub struct WitnessArgs {
    #[command(subcommand)]
    pub action: WitnessAction,
}

/// Subcommands under `ai-memory witness`.
#[derive(Subcommand, Debug)]
pub enum WitnessAction {
    /// Sign the live `signed_events` chain head and push it to an off-box sink.
    Push(WitnessPushArgs),
    /// Verify an off-box witness anchor sink against the live database chain.
    Verify(WitnessVerifyArgs),
}

/// Arguments for `ai-memory witness push`.
#[derive(Args, Debug)]
pub struct WitnessPushArgs {
    /// Append-only local or mounted JSONL anchor file (air-gapped / mount sink).
    #[arg(long, value_name = "PATH", conflicts_with_all = ["sink_dir", "sink_url"])]
    pub sink_file: Option<PathBuf>,

    /// Directory sink (appends to `<DIR>/witness-anchors.jsonl`).
    #[arg(long, value_name = "DIR", conflicts_with_all = ["sink_file", "sink_url"])]
    pub sink_dir: Option<PathBuf>,

    /// Off-box HTTPS webhook endpoint (SSRF/TLS-guarded; strictly `https://`).
    #[arg(long, value_name = "HTTPS_URL", conflicts_with_all = ["sink_file", "sink_dir"])]
    pub sink_url: Option<String>,

    /// Path to a `0600` file containing the bearer token for `--sink-url`
    /// (falls back to `AI_MEMORY_WITNESS_BEARER_TOKEN`; never passed on argv).
    #[arg(long, value_name = "PATH", requires = "sink_url")]
    pub bearer_token_file: Option<PathBuf>,

    /// Optional extra PEM root CA certificate for `--sink-url` private PKI.
    #[arg(long, value_name = "PEM_PATH", requires = "sink_url")]
    pub ca_cert: Option<PathBuf>,

    /// Explicitly allow HTTPS loopback targets for `--sink-url` (for local
    /// tunnels/tests; private RFC1918/metadata IPs remain unconditionally blocked).
    #[arg(long, requires = "sink_url")]
    pub allow_loopback: bool,

    /// Optional local state file tracking the previous anchor hash when pushing
    /// to `--sink-url` so `prev_anchor_hash` chains across scheduled pushes.
    #[arg(long, value_name = "PATH", requires = "sink_url")]
    pub state_file: Option<PathBuf>,

    /// Node identifier embedded into the signed anchor payload (defaults to
    /// `--agent-id` / `AI_MEMORY_AGENT_ID` or the local hostname).
    #[arg(long, value_name = "NODE_ID")]
    pub node_id: Option<String>,

    /// Build, sign, and validate the anchor without writing or sending it.
    #[arg(long)]
    pub dry_run: bool,

    /// Push a new chained anchor even if `(chain_head_seq, head_hash)` matches
    /// the latest already-pushed anchor.
    #[arg(long)]
    pub force: bool,

    /// Optional PostgreSQL store URL (`postgres://...`); defaults to the
    /// configured store or `--db` SQLite database.
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
}

/// Arguments for `ai-memory witness verify`.
#[derive(Args, Debug)]
pub struct WitnessVerifyArgs {
    /// Local or mounted JSONL witness anchor file to verify.
    #[arg(long, value_name = "PATH", conflicts_with = "sink_dir")]
    pub sink_file: Option<PathBuf>,

    /// Directory containing `witness-anchors.jsonl` to verify.
    #[arg(long, value_name = "DIR", conflicts_with = "sink_file")]
    pub sink_dir: Option<PathBuf>,

    /// URL-safe-no-pad base64 Ed25519 verifying key pin (highest precedence;
    /// falls back to `AI_MEMORY_WITNESS_PUBKEY`, `AI_MEMORY_AUDIT_PUBKEY`,
    /// enrolled witness `.pub`, or local daemon verifying key).
    #[arg(long, value_name = "BASE64")]
    pub pubkey: Option<String>,

    /// Optional PostgreSQL store URL (`postgres://...`); defaults to the
    /// configured store or `--db` SQLite database.
    #[arg(long, value_name = "URL")]
    pub store_url: Option<String>,
}

/// Resolved off-box push sink (CBC-02 / CBC-06: parsed once at the boundary).
enum ResolvedPushSink {
    File(PathBuf),
    HttpsUrl(String),
}

/// Local tip persisted for `--sink-url --state-file`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RemotePushTipState {
    last_anchor_hash: String,
    last_chain_head_seq: i64,
    last_head_hash: String,
}

/// Result envelope emitted by `ai-memory witness push`.
#[derive(Debug, Serialize)]
pub struct WitnessPushReport {
    pub pushed: bool,
    pub dry_run: bool,
    pub unchanged: bool,
    pub sink: String,
    pub key_role: &'static str,
    pub anchor_hash: String,
    pub anchor: WitnessPushAnchor,
}

/// Entry point dispatched by `daemon_runtime`.
///
/// # Errors
/// Returns an error on invalid arguments, unreadable/tampered DB, missing
/// signing key, SSRF refusal, or sink I/O failure.
pub async fn dispatch(
    db_path: &Path,
    args: &WitnessArgs,
    agent_id: Option<&str>,
    json_output: bool,
    app_config: &crate::config::AppConfig,
    audit_pubkey: Option<&VerifyingKey>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    match &args.action {
        WitnessAction::Push(push_args) => {
            run_push(
                db_path,
                push_args,
                agent_id,
                json_output,
                app_config,
                audit_pubkey,
                out,
            )
            .await
        }
        WitnessAction::Verify(verify_args) => {
            run_verify(
                db_path,
                verify_args,
                json_output,
                app_config,
                audit_pubkey,
                out,
            )
            .await
        }
    }
}

fn resolve_push_sink(args: &WitnessPushArgs) -> Result<ResolvedPushSink> {
    if let Some(ref f) = args.sink_file {
        return Ok(ResolvedPushSink::File(f.clone()));
    }
    if let Some(ref d) = args.sink_dir {
        return Ok(ResolvedPushSink::File(
            d.join(DEFAULT_WITNESS_ANCHOR_FILENAME),
        ));
    }
    if let Some(ref url) = args.sink_url {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            anyhow::bail!("--sink-url must not be empty");
        }
        return Ok(ResolvedPushSink::HttpsUrl(trimmed.to_string()));
    }
    anyhow::bail!(
        "witness push requires exactly one sink: --sink-file <PATH>, --sink-dir <DIR>, or --sink-url <HTTPS_URL>"
    )
}

fn resolve_verify_sink_file(args: &WitnessVerifyArgs) -> Result<PathBuf> {
    if let Some(ref f) = args.sink_file {
        return Ok(f.clone());
    }
    if let Some(ref d) = args.sink_dir {
        return Ok(d.join(DEFAULT_WITNESS_ANCHOR_FILENAME));
    }
    anyhow::bail!("witness verify requires --sink-file <PATH> or --sink-dir <DIR>")
}

fn resolve_signing_key() -> Result<(AgentKeypair, &'static str)> {
    match inspect_witness_custody()? {
        WitnessCustody::Signer(kp) => Ok((*kp, "witness")),
        WitnessCustody::Unloadable(detail) => {
            anyhow::bail!("witness signing custody is enrolled but unloadable: {detail}")
        }
        WitnessCustody::Absent => {
            let label = crate::identity::keypair::DAEMON_KEYPAIR_LABEL;
            match load_daemon_signing_key(label)? {
                Some(sk) => Ok((
                    AgentKeypair {
                        agent_id: label.to_string(),
                        public: sk.verifying_key(),
                        private: Some(sk),
                    },
                    "daemon",
                )),
                None => anyhow::bail!(
                    "no signing key available for witness push (enroll a witness key or daemon signing key; refusing unsigned anchor)"
                ),
            }
        }
    }
}

fn decode_pubkey_b64(raw: &str, source: &str) -> Result<VerifyingKey> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.trim().as_bytes())
        .with_context(|| format!("decode {source} as url-safe-no-pad base64"))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("{source} decoded to {} bytes, expected 32", bytes.len()))?;
    VerifyingKey::from_bytes(&arr)
        .with_context(|| format!("{source} is not a valid Ed25519 verifying key"))
}

fn resolve_verifying_key(
    flag_pubkey: Option<&str>,
    audit_pubkey: Option<&VerifyingKey>,
) -> Result<VerifyingKey> {
    if let Some(raw) = flag_pubkey
        && !raw.trim().is_empty()
    {
        return decode_pubkey_b64(raw, "--pubkey");
    }
    if let Ok(env_val) = std::env::var(WITNESS_PUBKEY_ENV)
        && !env_val.trim().is_empty()
    {
        return decode_pubkey_b64(&env_val, WITNESS_PUBKEY_ENV);
    }
    if let Some(vk) = audit_pubkey {
        return Ok(*vk);
    }
    if let Ok(env_val) = std::env::var(AUDIT_PUBKEY_ENV)
        && !env_val.trim().is_empty()
    {
        return decode_pubkey_b64(&env_val, AUDIT_PUBKEY_ENV);
    }
    if let Some(vk) = load_enrolled_witness_pubkey()? {
        return Ok(vk);
    }
    if let Some(vk) = load_daemon_verifying_key(crate::identity::keypair::DAEMON_KEYPAIR_LABEL)? {
        return Ok(vk);
    }
    if let Some(vk) = crate::governance::audit::resolve_daemon_verifying_key() {
        return Ok(vk);
    }
    anyhow::bail!(
        "no verifying key available for witness verify (pass --pubkey <base64> or set {WITNESS_PUBKEY_ENV} / {AUDIT_PUBKEY_ENV})"
    )
}

fn resolve_node_id(flag: Option<&str>, agent_id: Option<&str>) -> String {
    if let Some(v) = flag.map(str::trim).filter(|s| !s.is_empty()) {
        return v.to_string();
    }
    if let Some(v) = agent_id.map(str::trim).filter(|s| !s.is_empty()) {
        return v.to_string();
    }
    if let Ok(host) = std::env::var("HOSTNAME")
        && !host.trim().is_empty()
    {
        return format!("host:{}", host.trim());
    }
    "workstation:local".to_string()
}

/// Read an optional operator bearer token from `--bearer-token-file` (preferred;
/// enforces non-symlink, regular file, and Unix `0600` no-group/world permissions)
/// or `AI_MEMORY_WITNESS_BEARER_TOKEN`. Never logs or echoes token contents.
pub fn load_bearer_token(token_file: Option<&Path>) -> Result<Option<String>> {
    if let Some(path) = token_file {
        let file = ai_memory_security::governance::audit::open_regular_file_nofollow_read(path)
            .with_context(|| format!("open bearer token file {}", path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("stat bearer token file {}", path.display()))?;
        if meta.len() > MAX_BEARER_TOKEN_BYTES as u64 {
            anyhow::bail!(
                "bearer token file {} exceeds maximum size ({MAX_BEARER_TOKEN_BYTES} bytes)",
                path.display()
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                anyhow::bail!(
                    "bearer token file {} has insecure mode {:04o}; chmod 0600 required",
                    path.display(),
                    mode
                );
            }
        }
        let mut raw = String::new();
        file.take(MAX_BEARER_TOKEN_BYTES as u64 + 1)
            .read_to_string(&mut raw)
            .with_context(|| format!("read bearer token file {}", path.display()))?;
        let token = raw.trim().to_string();
        if token.is_empty() {
            anyhow::bail!("bearer token file {} is empty", path.display());
        }
        if token.chars().any(char::is_control) {
            anyhow::bail!(
                "bearer token file {} contains invalid control characters",
                path.display()
            );
        }
        return Ok(Some(token));
    }

    if let Ok(env_val) = std::env::var(WITNESS_BEARER_TOKEN_ENV) {
        let token = env_val.trim().to_string();
        if !token.is_empty() {
            if token.chars().any(char::is_control) {
                anyhow::bail!("{WITNESS_BEARER_TOKEN_ENV} contains invalid control characters");
            }
            return Ok(Some(token));
        }
    }
    Ok(None)
}

async fn load_db_snapshot(
    db_path: &Path,
    explicit_store_url: Option<&str>,
    anchored_seq: Option<i64>,
    app_config: &crate::config::AppConfig,
    audit_pubkey: Option<&VerifyingKey>,
) -> Result<WitnessDbSnapshot> {
    let resolved = crate::store_url::resolve_store_url(explicit_store_url)?;
    if let Some(url) = resolved.as_deref()
        && crate::store_url::is_postgres_url(url)
    {
        return load_postgres_db_snapshot(url, anchored_seq, app_config, audit_pubkey).await;
    }
    if !db_path.exists() {
        anyhow::bail!(
            "database does not exist at {}",
            crate::url_display::db_path_display(db_path)
        );
    }
    let conn = crate::storage::open_existing_read_only(db_path).with_context(|| {
        format!(
            "open sqlite database read-only at {}",
            crate::url_display::db_path_display(db_path)
        )
    })?;
    crate::checkpoints::compaction::read_sqlite_witness_db_snapshot(
        &conn,
        anchored_seq,
        audit_pubkey,
    )
}

#[cfg(feature = "sal-postgres")]
async fn load_postgres_db_snapshot(
    url: &str,
    anchored_seq: Option<i64>,
    app_config: &crate::config::AppConfig,
    audit_pubkey: Option<&VerifyingKey>,
) -> Result<WitnessDbSnapshot> {
    use crate::store::MemoryStoreCoordination as _;
    let timeout = app_config
        .postgres_statement_timeout_secs
        .unwrap_or(crate::store::postgres::DEFAULT_STATEMENT_TIMEOUT_SECS);
    let store = crate::store::postgres::PostgresStore::connect_with_dim_and_timeout(
        url,
        crate::store::postgres::DEFAULT_EMBEDDING_DIM,
        timeout,
        app_config.resolve_pg_pool(),
    )
    .await
    .map_err(|e| anyhow!("connect postgres store for witness command: {e}"))?;
    store
        .read_witness_db_snapshot(anchored_seq, audit_pubkey)
        .await
        .map_err(|e| anyhow!("read postgres signed_events witness snapshot: {e}"))
}

#[cfg(not(feature = "sal-postgres"))]
#[allow(clippy::unused_async)]
async fn load_postgres_db_snapshot(
    url: &str,
    _anchored_seq: Option<i64>,
    _app_config: &crate::config::AppConfig,
    _audit_pubkey: Option<&VerifyingKey>,
) -> Result<WitnessDbSnapshot> {
    anyhow::bail!(
        "--store-url postgres:// requires --features sal-postgres (target {})",
        crate::url_display::store_url_display(url)
    )
}

fn validate_witness_https_url(
    url: &str,
    allow_loopback: bool,
) -> Result<(reqwest::Url, String, Vec<std::net::SocketAddr>)> {
    let target = crate::url_display::url_origin(url);
    let parsed = reqwest::Url::parse(url)
        .map_err(|_| anyhow!("witness HTTPS sink SSRF guard refused {target}: invalid URL"))?;
    if parsed.scheme() != "https" {
        anyhow::bail!(
            "witness HTTPS sink SSRF guard refused {target}: scheme must be https (plaintext http is forbidden)"
        );
    }
    let effective_loopback = allow_loopback || crate::config::allow_loopback_webhooks();
    let (resolved_host, validated_addrs) =
        crate::subscriptions::validate_url_dns_resolved(url, effective_loopback)
            .map_err(|e| anyhow!("witness HTTPS sink SSRF guard refused {target}: {e}"))?;
    Ok((parsed, resolved_host, validated_addrs))
}

fn push_to_https_sink(
    url: &str,
    anchor: &WitnessPushAnchor,
    bearer_token: Option<&str>,
    ca_cert_path: Option<&Path>,
    allow_loopback: bool,
) -> Result<()> {
    let target = crate::url_display::url_origin(url);
    let (https_url, resolved_host, validated_addrs) =
        validate_witness_https_url(url, allow_loopback)?;

    let mut builder = reqwest::blocking::Client::builder()
        .https_only(true)
        .timeout(WITNESS_PUSH_HTTP_TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if let Some(ca_path) = ca_cert_path {
        let pem = std::fs::read(ca_path)
            .with_context(|| format!("read witness CA cert {}", ca_path.display()))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .with_context(|| format!("parse witness CA cert PEM {}", ca_path.display()))?;
        builder = builder.add_root_certificate(cert);
    }
    for addr in &validated_addrs {
        builder = builder.resolve(&resolved_host, *addr);
    }
    let client = builder.build().map_err(|e| {
        anyhow!(
            "build witness HTTPS client for {target}: {}",
            ai_memory_security::url_display::classify_reqwest_error(&e)
        )
    })?;

    let body = serde_json::to_string(anchor).context("serialize witness push anchor")?;
    let mut req = client
        .post(https_url)
        .header(crate::HEADER_CONTENT_TYPE, crate::MIME_JSON)
        .header("user-agent", format!("ai-memory/{}", crate::PKG_VERSION))
        .header(HEADER_WITNESS_SEQ, anchor.chain_head_seq.to_string())
        .header(HEADER_WITNESS_HASH, &anchor.head_hash);
    if let Some(tok) = bearer_token {
        req = req.header("authorization", format!("Bearer {tok}"));
    }

    let resp = req.body(body).send().map_err(|e| {
        anyhow!(
            "witness HTTPS push to {target} failed: {}",
            ai_memory_security::url_display::network_failure(&e)
        )
    })?;
    let status = resp.status();
    // Drain up to the bounded cap cleanly so keepalive/TLS shuts down nicely;
    // never echo arbitrary response bodies into errors.
    let mut sink_buf = Vec::new();
    let _ = resp
        .take(WITNESS_PUSH_MAX_RESPONSE_BYTES as u64)
        .read_to_end(&mut sink_buf);
    if !status.is_success() {
        anyhow::bail!(
            "witness HTTPS sink {target} rejected anchor with HTTP {}",
            status.as_u16()
        );
    }
    Ok(())
}

fn read_remote_state_file(path: &Path) -> Result<Option<RemotePushTipState>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read witness state file {}", path.display()))?;
    let state: RemotePushTipState = serde_json::from_str(raw.trim())
        .with_context(|| format!("parse witness state file {}", path.display()))?;
    Ok(Some(state))
}

fn write_remote_state_file(path: &Path, state: &RemotePushTipState) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create state dir {}", parent.display()))?;
    }
    let data = serde_json::to_string_pretty(state).context("serialize witness state")?;
    let _ =
        crate::storage::snapshot_file::write_replacing(path, "witness push state", data.as_bytes())
            .with_context(|| format!("write witness state file {}", path.display()))?;
    Ok(())
}

async fn run_push(
    db_path: &Path,
    args: &WitnessPushArgs,
    agent_id: Option<&str>,
    json_output: bool,
    app_config: &crate::config::AppConfig,
    audit_pubkey: Option<&VerifyingKey>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let sink = resolve_push_sink(args)?;
    let (signing_kp, key_role) = resolve_signing_key()?;
    let db = load_db_snapshot(
        db_path,
        args.store_url.as_deref(),
        None,
        app_config,
        audit_pubkey,
    )
    .await?;

    if !db.chain_intact {
        anyhow::bail!(
            "refusing witness push: local signed_events chain failed integrity verification ({})",
            db.chain_error.as_deref().unwrap_or("tampered")
        );
    }
    if db.chain_head_seq <= 0 {
        anyhow::bail!("refusing witness push: signed_events chain is empty (chain_head_seq=0)");
    }

    let node_id = resolve_node_id(args.node_id.as_deref(), agent_id);
    let now = chrono::Utc::now().timestamp();

    match sink {
        ResolvedPushSink::File(sink_path) => {
            let existing = read_anchor_file(&sink_path)?;
            let prev_tip =
                verify_anchor_chain(&existing, &signing_kp.public).with_context(|| {
                    format!(
                        "existing witness sink {} failed verification",
                        sink_path.display()
                    )
                })?;
            let (prev_anchor_hash, unchanged) = if let Some(ref tip) = prev_tip {
                if db.chain_head_seq < tip.anchor.chain_head_seq {
                    anyhow::bail!(
                        "refusing witness push: rollback detected (live chain_head_seq={} < anchored={})",
                        db.chain_head_seq,
                        tip.anchor.chain_head_seq
                    );
                }
                if db.chain_head_seq == tip.anchor.chain_head_seq
                    && db.head_hash != tip.anchor.head_hash
                {
                    anyhow::bail!(
                        "refusing witness push: history divergence at sequence={} (live head_hash != anchored head_hash)",
                        db.chain_head_seq
                    );
                }
                let same = db.chain_head_seq == tip.anchor.chain_head_seq
                    && db.head_hash == tip.anchor.head_hash;
                (tip.anchor_hash.clone(), same)
            } else {
                (GENESIS_ANCHOR_HASH.to_string(), false)
            };

            let (anchor, anchor_hash, pushed) = if unchanged && !args.force {
                let tip = prev_tip.expect("unchanged implies previous tip exists");
                (tip.anchor, tip.anchor_hash, false)
            } else {
                let anchor = sign_witness_push_anchor(
                    db.chain_head_seq,
                    &db.head_hash,
                    &prev_anchor_hash,
                    now,
                    &node_id,
                    db.db_id.clone(),
                    &signing_kp,
                )?;
                let hash = anchor_hash_hex(&anchor);
                if !args.dry_run {
                    append_anchor_file_durable(&sink_path, &anchor)?;
                }
                (anchor, hash, !args.dry_run)
            };

            let report = WitnessPushReport {
                pushed,
                dry_run: args.dry_run,
                unchanged: unchanged && !args.force,
                sink: sink_path.display().to_string(),
                key_role,
                anchor_hash,
                anchor,
            };
            render_push_report(&report, json_output, out)?;
            Ok(0)
        }
        ResolvedPushSink::HttpsUrl(url) => {
            let target = crate::url_display::url_origin(&url);
            // Always run the HTTPS-only + SSRF/TLS guard, including during `--dry-run`.
            validate_witness_https_url(&url, args.allow_loopback)?;
            let token = load_bearer_token(args.bearer_token_file.as_deref())?;

            let prev_state = match args.state_file.as_deref() {
                Some(p) => read_remote_state_file(p)?,
                None => None,
            };
            let (prev_anchor_hash, unchanged) = if let Some(ref st) = prev_state {
                if db.chain_head_seq < st.last_chain_head_seq {
                    anyhow::bail!(
                        "refusing witness push: rollback detected against state file (live={} < anchored={})",
                        db.chain_head_seq,
                        st.last_chain_head_seq
                    );
                }
                if db.chain_head_seq == st.last_chain_head_seq && db.head_hash != st.last_head_hash
                {
                    anyhow::bail!(
                        "refusing witness push: history divergence at sequence={}",
                        db.chain_head_seq
                    );
                }
                let same = db.chain_head_seq == st.last_chain_head_seq
                    && db.head_hash == st.last_head_hash;
                (st.last_anchor_hash.clone(), same)
            } else {
                (GENESIS_ANCHOR_HASH.to_string(), false)
            };

            let anchor = sign_witness_push_anchor(
                db.chain_head_seq,
                &db.head_hash,
                &prev_anchor_hash,
                now,
                &node_id,
                db.db_id.clone(),
                &signing_kp,
            )?;
            let anchor_hash = anchor_hash_hex(&anchor);

            let pushed = if (unchanged && !args.force) || args.dry_run {
                false
            } else {
                let url_clone = url.clone();
                let anchor_clone = anchor.clone();
                let token_clone = token;
                let ca_clone = args.ca_cert.clone();
                let allow_lb = args.allow_loopback;
                tokio::task::spawn_blocking(move || {
                    push_to_https_sink(
                        &url_clone,
                        &anchor_clone,
                        token_clone.as_deref(),
                        ca_clone.as_deref(),
                        allow_lb,
                    )
                })
                .await
                .context("join witness HTTPS push task")??;
                if let Some(state_path) = args.state_file.as_deref() {
                    write_remote_state_file(
                        state_path,
                        &RemotePushTipState {
                            last_anchor_hash: anchor_hash.clone(),
                            last_chain_head_seq: anchor.chain_head_seq,
                            last_head_hash: anchor.head_hash.clone(),
                        },
                    )?;
                }
                true
            };

            let report = WitnessPushReport {
                pushed,
                dry_run: args.dry_run,
                unchanged: unchanged && !args.force,
                sink: target,
                key_role,
                anchor_hash,
                anchor,
            };
            render_push_report(&report, json_output, out)?;
            Ok(0)
        }
    }
}

async fn run_verify(
    db_path: &Path,
    args: &WitnessVerifyArgs,
    json_output: bool,
    app_config: &crate::config::AppConfig,
    audit_pubkey: Option<&VerifyingKey>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let sink_path = resolve_verify_sink_file(args)?;
    let pinned_vk = resolve_verifying_key(args.pubkey.as_deref(), audit_pubkey)?;

    let anchors = match read_anchor_file(&sink_path) {
        Ok(a) => a,
        Err(e) => {
            let report = WitnessVerifyReport {
                status: WitnessVerifyStatus::Tampered,
                intact: false,
                anchors_verified: 0,
                highest_anchored_seq: None,
                highest_anchored_hash: None,
                db_head_seq: 0,
                db_head_hash: String::new(),
                db_id: None,
                reason: format!("anchor sink unreadable or malformed: {e}"),
                defects: vec![format!("sink_corrupt: {e}")],
            };
            render_verify_report(&report, json_output, out)?;
            return Ok(report.status.exit_code());
        }
    };

    let tip = match verify_anchor_chain(&anchors, &pinned_vk) {
        Ok(t) => t,
        Err(e) => {
            let report = WitnessVerifyReport {
                status: WitnessVerifyStatus::Tampered,
                intact: false,
                anchors_verified: 0,
                highest_anchored_seq: None,
                highest_anchored_hash: None,
                db_head_seq: 0,
                db_head_hash: String::new(),
                db_id: None,
                reason: format!("off-box witness chain verification failed: {e}"),
                defects: vec![format!("anchor_chain_invalid: {e}")],
            };
            render_verify_report(&report, json_output, out)?;
            return Ok(report.status.exit_code());
        }
    };

    let anchored_seq = tip.as_ref().map(|t| t.anchor.chain_head_seq);
    let db = load_db_snapshot(
        db_path,
        args.store_url.as_deref(),
        anchored_seq,
        app_config,
        audit_pubkey.or(Some(&pinned_vk)),
    )
    .await?;

    let report = evaluate_witness_against_db(tip.as_ref(), &db);
    render_verify_report(&report, json_output, out)?;
    Ok(report.status.exit_code())
}

fn render_push_report(
    report: &WitnessPushReport,
    json_output: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if json_output {
        writeln!(
            out.stdout,
            "{}",
            serde_json::to_string_pretty(report).context("encode witness push JSON")?
        )
        .context(CTX_WRITE_WITNESS_REPORT)?;
    } else {
        let mode = if report.dry_run {
            "DRY-RUN"
        } else if report.unchanged {
            "UNCHANGED"
        } else {
            "PUSHED"
        };
        writeln!(
            out.stdout,
            "witness push {mode}: seq={} head={} anchor={} sink={} key_role={}",
            report.anchor.chain_head_seq,
            &report.anchor.head_hash[..16.min(report.anchor.head_hash.len())],
            &report.anchor_hash[..16.min(report.anchor_hash.len())],
            report.sink,
            report.key_role,
        )
        .context(CTX_WRITE_WITNESS_REPORT)?;
    }
    Ok(())
}

fn render_verify_report(
    report: &WitnessVerifyReport,
    json_output: bool,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    if json_output {
        writeln!(
            out.stdout,
            "{}",
            serde_json::to_string_pretty(report).context("encode witness verify JSON")?
        )
        .context(CTX_WRITE_WITNESS_REPORT)?;
    } else {
        let payload = json!({
            "status": report.status.as_str(),
            "intact": report.intact,
            "anchors_verified": report.anchors_verified,
            "highest_anchored_seq": report.highest_anchored_seq,
            "db_head_seq": report.db_head_seq,
        });
        writeln!(
            out.stdout,
            "witness verify {}: {} ({})",
            report.status.as_str().to_uppercase(),
            report.reason,
            payload
        )
        .context(CTX_WRITE_WITNESS_REPORT)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_bearer_token_rejects_missing_empty_and_world_readable_files() {
        let root = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(".local-runs")
            .join("witness-token-unit");
        std::fs::create_dir_all(&root).expect("mkdir");
        let dir = tempfile::tempdir_in(&root).expect("tempdir");

        let write_fixture = |p: &Path, bytes: &[u8]| {
            use std::io::Write as _;
            let mut f = std::fs::File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .open(p)
                .expect("open fixture");
            f.write_all(bytes).expect("write fixture");
        };

        // Missing file -> error
        let missing = dir.path().join("nope.tok");
        assert!(load_bearer_token(Some(&missing)).is_err());

        // Empty file (0600) -> error
        let empty = dir.path().join("empty.tok");
        write_fixture(&empty, b"   \n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
        }
        assert!(
            load_bearer_token(Some(&empty))
                .unwrap_err()
                .to_string()
                .contains("empty")
        );

        // World-readable file (0644) -> refused on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let leaky = dir.path().join("leaky.tok");
            write_fixture(&leaky, b"canary-secret-token-10841\n");
            std::fs::set_permissions(&leaky, std::fs::Permissions::from_mode(0o644))
                .expect("chmod");
            let err = load_bearer_token(Some(&leaky)).unwrap_err().to_string();
            assert!(err.contains("chmod 0600 required"), "got: {err}");
            assert!(
                !err.contains("canary-secret-token-10841"),
                "secret must never appear in error output"
            );
        }

        // Valid 0600 file -> succeeds
        let good = dir.path().join("good.tok");
        write_fixture(&good, b"valid-bearer-token-10841\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        assert_eq!(
            load_bearer_token(Some(&good)).expect("load").as_deref(),
            Some("valid-bearer-token-10841")
        );
    }

    #[test]
    fn https_sink_refuses_plaintext_and_private_ip_without_leaking_token() {
        let kp = crate::identity::keypair::generate("ai:witness-ssrf").expect("generate keypair");
        let anchor = sign_witness_push_anchor(
            1,
            &"aa".repeat(32),
            GENESIS_ANCHOR_HASH,
            1_700_000_000,
            "ws-1",
            None,
            &kp,
        )
        .expect("sign");
        let canary = "SUPER_SECRET_WITNESS_CANARY_10841";

        let err_http = validate_witness_https_url("http://example.com/witness?token=secret", false)
            .unwrap_err()
            .to_string();
        assert!(err_http.contains("SSRF guard refused"), "got: {err_http}");
        assert!(
            !err_http.contains(canary),
            "witness HTTPS refusal must not expose bearer token"
        );
        assert!(
            !err_http.contains("token=secret"),
            "witness HTTPS refusal must not expose query string"
        );

        let err_priv = push_to_https_sink(
            "https://169.254.169.254/latest/meta-data",
            &anchor,
            Some(canary),
            None,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err_priv.contains("SSRF guard refused"), "got: {err_priv}");
        assert!(
            !err_priv.contains(canary),
            "witness private-IP refusal must not expose bearer token"
        );
    }
}

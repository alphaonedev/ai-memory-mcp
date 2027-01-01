// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10813 (v1.1.0, Wave 2) — first-party `ai-memory a2a` CLI subcommands
//! (`send`, `inbox`, `watch`, `ack`, `card`).
//!
//! Security hygiene:
//! * **Zero secrets on argv:** API keys are loaded solely via
//!   `--api-key-file` (reusing [`crate::agent_key_file::read_api_key_token_file`])
//!   or the `AI_MEMORY_API_KEY` environment variable.
//! * **Zero message bodies on argv:** `send` reads message payloads exclusively
//!   from `--body-file <PATH>` or `--stdin`.
//! * Legacy `tools/a2a` scripts remain in place until Wave 3 retirement.

use std::io::{BufRead, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::a2a::{
    A2A_DELIVERY_DEFAULT_LIMIT, A2A_MLDSA87_PUBLIC_KEY_LEN, A2A_PROTOCOL_VERSION,
    A2aAttestationEnvelope, A2aAttestationSuite, A2aDeliveryEventKind, AGENT_CARD_PATH,
    HEADER_A2A_ATTESTATION, HEADER_A2A_VERSION, NewA2aDeliveryEvent, canonical_attestation_bytes,
    canonical_attestation_bytes_v2, now_timestamp, verify_raw_agent_card_jws_pqc_selective,
};
use crate::cli::CliOutput;

/// Default daemon base URL when `--url` is omitted on network subcommands.
pub const DEFAULT_A2A_BASE_URL: &str = "http://127.0.0.1:8787";
/// Environment variable holding an optional API key (fallback when `--api-key-file` is omitted).
pub const ENV_A2A_API_KEY: &str = "AI_MEMORY_API_KEY";

/// Top-level arguments for `ai-memory a2a`.
#[derive(Args, Debug, Clone)]
pub struct A2aArgs {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub action: A2aAction,
}

/// Supported `ai-memory a2a` subcommands.
#[derive(Subcommand, Debug, Clone)]
pub enum A2aAction {
    /// Send an A2A `SendMessage` RPC request (`--body-file` or `--stdin`; never on argv).
    Send(A2aSendArgs),
    /// List A2A delivery events from the local store or daemon HTTP endpoint.
    Inbox(A2aInboxArgs),
    /// Stream content-free A2A delivery events over SSE (`GET /api/v1/a2a/stream`).
    Watch(A2aWatchArgs),
    /// Record an acknowledgement delivery event for a task.
    Ack(A2aAckArgs),
    /// Fetch (and optionally JWS-verify) the public or extended A2A Agent Card.
    Card(A2aCardArgs),
}

/// Shared TLS / mTLS client options for `ai-memory a2a` network subcommands (`#10881`).
///
/// Always honors `AI_MEMORY_TLS_PROFILE` (`interop` `X25519MLKEM768`, strict
/// `cnsa2` TLS 1.3 + `MLKEM1024` + `TLS_AES_256_GCM_SHA384`, or `classical`).
#[derive(Args, Debug, Clone, Default)]
pub struct A2aTlsArgs {
    /// Custom CA certificate PEM file for validating HTTPS daemon endpoints.
    #[arg(long = "ca-cert", value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,
    /// Client certificate PEM file for mTLS authentication (requires `--client-key`).
    #[arg(long = "client-cert", value_name = "PATH")]
    pub client_cert: Option<PathBuf>,
    /// Client private key PEM file for mTLS authentication (requires `--client-cert`).
    #[arg(long = "client-key", value_name = "PATH")]
    pub client_key: Option<PathBuf>,
}

/// Arguments for `ai-memory a2a send`.
#[derive(Args, Debug, Clone)]
pub struct A2aSendArgs {
    /// Logical recipient hint (logged in client envelope metadata; server enforces credential identity).
    #[arg(long, value_name = "AGENT_ID")]
    pub to: Option<String>,
    /// Read message text from this file (zero bodies on argv).
    #[arg(long = "body-file", value_name = "PATH", conflicts_with = "stdin")]
    pub body_file: Option<PathBuf>,
    /// Read message text from standard input (zero bodies on argv).
    #[arg(long)]
    pub stdin: bool,
    /// Optional A2A `contextId` thread identifier.
    #[arg(long, value_name = "CONTEXT_ID")]
    pub thread: Option<String>,
    /// Optional non-terminal A2A `taskId` to continue.
    #[arg(long = "reply-to", value_name = "TASK_ID")]
    pub reply_to: Option<String>,
    /// Daemon base URL (default: `http://127.0.0.1:8787`).
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,
    /// Path to a private file containing the per-agent `x-api-key`.
    #[arg(long = "api-key-file", value_name = "PATH")]
    pub api_key_file: Option<PathBuf>,
    /// Sign the JSON-RPC body with `X-A2A-Attestation` (Ed25519 / Hybrid / ML-DSA-87).
    #[arg(long)]
    pub sign: bool,
    /// Directory containing agent signing keypairs (defaults to `AI_MEMORY_KEY_DIR`).
    #[arg(long = "key-dir", value_name = "PATH")]
    pub key_dir: Option<PathBuf>,
    /// Override attestation key id (`kid`; defaults to the resolved agent id).
    #[arg(long, value_name = "KID")]
    pub kid: Option<String>,
    /// Signature suite override (`ed25519`, `hybrid-ed25519-mldsa87`, `mldsa87`).
    #[arg(long, value_name = "SUITE")]
    pub suite: Option<String>,
    /// TLS / mTLS client options (honors `AI_MEMORY_TLS_PROFILE` PQC suites).
    #[command(flatten)]
    pub tls: A2aTlsArgs,
    /// Emit raw JSON response.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ai-memory a2a inbox`.
#[derive(Args, Debug, Clone)]
pub struct A2aInboxArgs {
    /// Filter to unread/unacknowledged events only.
    #[arg(long = "unread-only")]
    pub unread_only: bool,
    /// Replay delivery events strictly after this monotonic sequence number.
    #[arg(long = "since-seq", value_name = "SEQ", default_value_t = 0)]
    pub since_seq: i64,
    /// Optional namespace filter.
    #[arg(long, value_name = "NS")]
    pub namespace: Option<String>,
    /// Maximum number of events to return (1..=500).
    #[arg(long, value_name = "N", default_value_t = A2A_DELIVERY_DEFAULT_LIMIT)]
    pub limit: usize,
    /// Emit raw JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ai-memory a2a watch`.
#[derive(Args, Debug, Clone)]
pub struct A2aWatchArgs {
    /// Replay from this `Last-Event-ID` monotonic sequence cursor.
    #[arg(long = "since-seq", value_name = "SEQ", default_value_t = 0)]
    pub since_seq: i64,
    /// Optional persistent cursor file storing the last delivered `seq`
    /// across restarts (written `0600` after each real delivery event).
    #[arg(long = "cursor-file", value_name = "PATH")]
    pub cursor_file: Option<PathBuf>,
    /// Maximum reconnect attempts using `Last-Event-ID` on transient EOF
    /// (`0` disables reconnect).
    #[arg(long = "max-reconnects", value_name = "N", default_value_t = 5)]
    pub max_reconnects: u32,
    /// Optional namespace filter.
    #[arg(long, value_name = "NS")]
    pub namespace: Option<String>,
    /// Stop after printing the first real delivery SSE event frame (synthetic
    /// `event: lagged` frames advance the cursor without triggering exit).
    #[arg(long)]
    pub once: bool,
    /// Daemon base URL (default: `http://127.0.0.1:8787`).
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,
    /// Path to a private file containing the per-agent `x-api-key`.
    #[arg(long = "api-key-file", value_name = "PATH")]
    pub api_key_file: Option<PathBuf>,
    /// TLS / mTLS client options (honors `AI_MEMORY_TLS_PROFILE` PQC suites).
    #[command(flatten)]
    pub tls: A2aTlsArgs,
    /// Emit raw JSON lines.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ai-memory a2a ack`.
#[derive(Args, Debug, Clone)]
pub struct A2aAckArgs {
    /// Task id to acknowledge.
    #[arg(long, value_name = "TASK_ID")]
    pub id: String,
    /// Optional message id associated with the acknowledgement.
    #[arg(long = "message-id", value_name = "MSG_ID")]
    pub message_id: Option<String>,
    /// Optional namespace (default: `default`).
    #[arg(long, value_name = "NS")]
    pub namespace: Option<String>,
    /// Emit raw JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `ai-memory a2a card`.
#[derive(Args, Debug, Clone)]
pub struct A2aCardArgs {
    /// Daemon base URL (default: `http://127.0.0.1:8787`).
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,
    /// Fetch authenticated `GetExtendedAgentCard` instead of the public card.
    #[arg(long)]
    pub extended: bool,
    /// Path to a private file containing the per-agent `x-api-key` (for `--extended`).
    #[arg(long = "api-key-file", value_name = "PATH")]
    pub api_key_file: Option<PathBuf>,
    /// Optional base64-encoded 32-byte Ed25519 verifying key to verify the card `EdDSA` JWS.
    // #3511: URL-safe base64 can begin with `-`, which clap would parse as a flag.
    #[arg(
        long = "pubkey-b64",
        value_name = "B64",
        conflicts_with = "extended",
        allow_hyphen_values = true
    )]
    pub pubkey_b64: Option<String>,
    /// Optional path to a 2,592-byte raw or base64-encoded FIPS 204 ML-DSA-87 public key
    /// to verify the card `ML-DSA-87` JWS (`#10881`).
    #[arg(
        long = "pq-pubkey-file",
        value_name = "PATH",
        conflicts_with = "extended"
    )]
    pub pq_pubkey_file: Option<PathBuf>,
    /// TLS / mTLS client options (honors `AI_MEMORY_TLS_PROFILE` PQC suites).
    #[command(flatten)]
    pub tls: A2aTlsArgs,
    /// Emit raw JSON output.
    #[arg(long)]
    pub json: bool,
}

const MAX_CARD_BYTES: usize = 1024 * 1024;
const MAX_SSE_LINE_BYTES: u64 = 64 * 1024;
const HTTP_CONNECT_TIMEOUT_SECS: u64 = 15;
const HTTP_SEND_TIMEOUT_SECS: u64 = 30;
const FIELD_MIN_RETAINED_SEQ: &str = "min_retained_seq";
const META_RECIPIENT_HINT: &str = "recipient_hint";

fn is_loopback_host(authority: &str) -> bool {
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(h, _)| h)
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn read_bounded_sse_line<R: BufRead>(reader: &mut R, cap: u64) -> Result<Option<String>> {
    let mut line = String::new();
    let n = reader
        .by_ref()
        .take(cap.saturating_add(1))
        .read_line(&mut line)
        .context("failed reading SSE line")?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() as u64 > cap {
        bail!("SSE line exceeded {cap} byte limit");
    }
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    Ok(Some(line))
}

fn resolve_base_url(raw: Option<&str>) -> Result<String> {
    let url = raw
        .unwrap_or(DEFAULT_A2A_BASE_URL)
        .trim()
        .trim_end_matches('/');
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        let origin = crate::url_display::url_origin(url);
        bail!("--url must use https:// (or loopback http://) scheme (got {origin})");
    }
    let rest = url.split_once("://").map_or("", |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        bail!("--url must have a valid host without embedded userinfo");
    }
    if url
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        bail!("--url must not contain control characters or whitespace");
    }
    // #4193: forbid cleartext http:// to non-loopback hosts.
    if url.starts_with("http://") && !is_loopback_host(authority) {
        let origin = crate::url_display::url_origin(url);
        bail!(
            "cleartext http:// is forbidden for non-loopback host {origin}; use https:// (#4193)"
        );
    }
    Ok(url.to_string())
}

fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn read_bounded_body(
    mut resp: reqwest::blocking::Response,
    cap: usize,
) -> Result<(reqwest::StatusCode, Vec<u8>)> {
    let status = resp.status();
    let mut buf = Vec::new();
    resp.by_ref()
        .take((cap as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .context("failed reading HTTP response body")?;
    if buf.len() > cap {
        bail!("HTTP response body exceeded {cap} byte limit");
    }
    Ok((status, buf))
}

fn load_api_key(api_key_file: Option<&Path>) -> Result<Option<String>> {
    if let Some(path) = api_key_file {
        let key = crate::agent_key_file::read_api_key_token_file(path)
            .with_context(|| format!("failed to read api-key file {}", path.display()))?;
        return Ok(Some(key));
    }
    Ok(std::env::var(ENV_A2A_API_KEY)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

fn read_send_body(args: &A2aSendArgs) -> Result<String> {
    let raw = if let Some(path) = &args.body_file {
        std::fs::read_to_string(path)
            .with_context(|| format!("failed to read body file {}", path.display()))?
    } else if args.stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("failed to read message body from stdin")?;
        buf
    } else {
        bail!(
            "either --body-file <PATH> or --stdin is required (message bodies are never passed on argv)"
        );
    };
    if raw.trim().is_empty() {
        bail!("message body must not be empty");
    }
    Ok(raw)
}

fn http_client(tls: &A2aTlsArgs, timeout: Option<Duration>) -> Result<reqwest::blocking::Client> {
    if tls.client_cert.is_some() != tls.client_key.is_some() {
        bail!("--client-cert and --client-key must be provided together (both-or-neither)");
    }
    crate::tls::install_default_tls_crypto_provider();
    let tls_profile = crate::tls::resolve_tls_profile()?;
    let ca_pem_bytes = if let Some(ca_path) = &tls.ca_cert {
        let ca_pem = std::fs::read(ca_path)
            .with_context(|| format!("failed to read --ca-cert {}", ca_path.display()))?;
        let _ = crate::tls::parse_validated_ca_certificate(&ca_pem)
            .with_context(|| format!("invalid --ca-cert {}", ca_path.display()))?;
        Some(ca_pem)
    } else {
        None
    };
    let client_config = crate::tls::build_rustls_ca_client_config_with_profile(
        tls_profile,
        ca_pem_bytes.as_deref(),
        tls.client_cert.as_deref(),
        tls.client_key.as_deref(),
    )?;
    let mut builder = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS))
        .use_preconfigured_tls(client_config);
    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }
    builder.build().context("failed to build HTTP client")
}

fn build_send_attestation_header(
    args: &A2aSendArgs,
    cli_agent_id: Option<&str>,
    body_bytes: &[u8],
) -> Result<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::Signer as _;

    let agent_id = crate::identity::resolve_agent_id(cli_agent_id, None)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let key_dir = match &args.key_dir {
        Some(dir) => dir.clone(),
        None => crate::identity::keypair::default_key_dir()?,
    };
    let suite = if let Some(raw_suite) = args.suite.as_deref() {
        A2aAttestationSuite::from_name(raw_suite)
            .ok_or_else(|| anyhow::anyhow!("unsupported --suite '{raw_suite}'"))?
    } else {
        match crate::identity::suite::active_signature_suite() {
            crate::identity::suite::SuiteId::MlDsa87 => A2aAttestationSuite::MlDsa87,
            crate::identity::suite::SuiteId::HybridEd25519MlDsa87 => {
                A2aAttestationSuite::HybridEd25519MlDsa87
            }
            crate::identity::suite::SuiteId::Ed25519Sha256 => {
                if crate::identity::mldsa87::mldsa87_key_material_present(&agent_id, &key_dir) {
                    A2aAttestationSuite::HybridEd25519MlDsa87
                } else {
                    A2aAttestationSuite::Ed25519
                }
            }
            _ => A2aAttestationSuite::MlDsa87,
        }
    };
    let kid = args.kid.clone().unwrap_or_else(|| agent_id.clone());
    let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let env = match suite {
        A2aAttestationSuite::Ed25519 => {
            let kp = crate::identity::keypair::load(&agent_id, &key_dir).with_context(|| {
                format!(
                    "Ed25519 keypair for '{agent_id}' not found in {}",
                    key_dir.display()
                )
            })?;
            let sk = kp.private.as_ref().with_context(|| {
                format!("Ed25519 private key for '{agent_id}' is missing (public-only)")
            })?;
            let msg = canonical_attestation_bytes(&agent_id, &kid, &timestamp, body_bytes);
            let sig = sk.sign(&msg);
            A2aAttestationEnvelope {
                agent_id,
                kid,
                timestamp,
                signature_b64: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
                suite: None,
                pq_signature_b64: None,
            }
        }
        A2aAttestationSuite::HybridEd25519MlDsa87 => {
            let kp = crate::identity::keypair::load(&agent_id, &key_dir).with_context(|| {
                format!(
                    "Ed25519 keypair for '{agent_id}' not found in {}",
                    key_dir.display()
                )
            })?;
            let sk = kp.private.as_ref().with_context(|| {
                format!("Ed25519 private key for '{agent_id}' is missing (public-only)")
            })?;
            let pq_kp = crate::identity::mldsa87::load(&agent_id, &key_dir).with_context(|| {
                format!(
                    "ML-DSA-87 keypair for '{agent_id}' not found in {}",
                    key_dir.display()
                )
            })?;
            let msg =
                canonical_attestation_bytes_v2(&agent_id, &kid, &timestamp, suite, body_bytes);
            let ed_sig = sk.sign(&msg);
            let pq_sig = pq_kp.sign(&msg)?;
            A2aAttestationEnvelope {
                agent_id,
                kid,
                timestamp,
                signature_b64: URL_SAFE_NO_PAD.encode(ed_sig.to_bytes()),
                suite: Some(suite.as_str().to_string()),
                pq_signature_b64: Some(URL_SAFE_NO_PAD.encode(&pq_sig)),
            }
        }
        A2aAttestationSuite::MlDsa87 => {
            let pq_kp = crate::identity::mldsa87::load(&agent_id, &key_dir).with_context(|| {
                format!(
                    "ML-DSA-87 keypair for '{agent_id}' not found in {}",
                    key_dir.display()
                )
            })?;
            let msg =
                canonical_attestation_bytes_v2(&agent_id, &kid, &timestamp, suite, body_bytes);
            let pq_sig = pq_kp.sign(&msg)?;
            A2aAttestationEnvelope {
                agent_id,
                kid,
                timestamp,
                signature_b64: String::new(),
                suite: Some(suite.as_str().to_string()),
                pq_signature_b64: Some(URL_SAFE_NO_PAD.encode(&pq_sig)),
            }
        }
    };
    serde_json::to_string(&env).context("serialize X-A2A-Attestation envelope")
}

/// Dispatch entry for `ai-memory a2a`.
///
/// # Errors
///
/// Propagates I/O, validation, authentication, HTTP, or JWS verification errors.
pub fn cmd_a2a(
    db_path: &Path,
    args: &A2aArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    match &args.action {
        A2aAction::Send(a) => cmd_send(a, cli_agent_id, out),
        A2aAction::Inbox(a) => cmd_inbox(db_path, a, cli_agent_id, out),
        A2aAction::Watch(a) => cmd_watch(a, cli_agent_id, out),
        A2aAction::Ack(a) => cmd_ack(db_path, a, cli_agent_id, out),
        A2aAction::Card(a) => cmd_card(a, cli_agent_id, out),
    }
}

fn cmd_send(
    args: &A2aSendArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let text = read_send_body(args)?;
    let base = resolve_base_url(args.url.as_deref())?;
    let key = load_api_key(args.api_key_file.as_deref())?
        .context("an API key is required via --api-key-file or AI_MEMORY_API_KEY")?;
    let mut message = json!({
        "messageId": uuid::Uuid::new_v4().to_string(),
        "role": "ROLE_USER",
        "parts": [{ "text": text }],
    });
    if let Some(ctx) = &args.thread {
        message["contextId"] = Value::String(ctx.clone());
    }
    if let Some(task_id) = &args.reply_to {
        message["taskId"] = Value::String(task_id.clone());
    }
    if let Some(to) = &args.to {
        message["metadata"] = json!({
            "recipient": to,
            (META_RECIPIENT_HINT): to,
        });
    }
    let payload = json!({
        "jsonrpc": "2.0",
        "id": uuid::Uuid::new_v4().to_string(),
        "method": "SendMessage",
        "params": { "message": message },
    });
    let body_bytes = serde_json::to_vec(&payload).context("serialize A2A SendMessage payload")?;
    let client = http_client(&args.tls, Some(Duration::from_secs(HTTP_SEND_TIMEOUT_SECS)))?;
    let mut req = client
        .post(crate::a2a::rpc_url(&base))
        .header(reqwest::header::CONTENT_TYPE, crate::MIME_JSON)
        .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
        .header(crate::HEADER_API_KEY, key);
    if let Some(agent_id) = cli_agent_id {
        req = req.header(crate::HEADER_AGENT_ID, agent_id);
    }
    if args.sign {
        let attest_hdr = build_send_attestation_header(args, cli_agent_id, &body_bytes)?;
        req = req.header(HEADER_A2A_ATTESTATION, attest_hdr);
    }
    let resp = req
        .body(body_bytes)
        .send()
        .context("A2A SendMessage request failed")?;
    let (status, raw_body) = read_bounded_body(resp, MAX_CARD_BYTES)?;
    let body: Value =
        serde_json::from_slice(&raw_body).context("A2A SendMessage returned non-JSON body")?;
    if args.json {
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&body)?)?;
    } else {
        writeln!(out.stdout, "{status}: {}", serde_json::to_string(&body)?)?;
    }
    Ok(i32::from(!status.is_success()))
}

fn cmd_inbox(
    db_path: &Path,
    args: &A2aInboxArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let conn = crate::db::open(db_path)?;
    let agent = crate::identity::resolve_agent_id(cli_agent_id, None)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let page = crate::storage::a2a_delivery_events::a2a_delivery_query_since(
        &conn,
        &agent,
        args.since_seq,
        args.namespace.as_deref(),
        args.limit,
    )?;
    let events: Vec<_> = if args.unread_only {
        let acked_tasks: std::collections::HashSet<&str> = page
            .events
            .iter()
            .filter(|e| e.event_kind == A2aDeliveryEventKind::MessageAcknowledged.as_str())
            .map(|e| e.task_id.as_str())
            .collect();
        page.events
            .iter()
            .filter(|e| {
                e.event_kind != A2aDeliveryEventKind::MessageAcknowledged.as_str()
                    && !acked_tasks.contains(e.task_id.as_str())
            })
            .cloned()
            .collect()
    } else {
        page.events
    };
    if args.json {
        let body = json!({
            "events": events,
            (FIELD_MIN_RETAINED_SEQ): page.min_retained_seq,
            "lagged": page.lagged,
        });
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&body)?)?;
    } else {
        if page.lagged {
            writeln!(
                out.stderr,
                "warning: cursor {} < min_retained_seq {}; older events evicted",
                args.since_seq, page.min_retained_seq
            )?;
        }
        for evt in &events {
            writeln!(
                out.stdout,
                "seq={} kind={} task={} msg={} ns={}",
                evt.seq, evt.event_kind, evt.task_id, evt.message_id, evt.namespace
            )?;
        }
    }
    Ok(0)
}

fn load_persisted_cursor(path: &Path) -> Result<Option<i64>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read cursor file {}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let seq = trimmed
        .parse::<i64>()
        .with_context(|| format!("invalid cursor value in {}", path.display()))?;
    if seq < 0 {
        bail!("negative cursor value in {}", path.display());
    }
    Ok(Some(seq))
}

fn save_persisted_cursor(path: &Path, seq: i64) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create cursor dir {}", parent.display()))?;
    }
    let _ = crate::storage::snapshot_file::write_replacing(
        path,
        "a2a watch cursor",
        format!("{seq}\n").as_bytes(),
    )
    .with_context(|| format!("commit cursor file {}", path.display()))?;
    Ok(())
}

/// Process a single decoded SSE frame from `/api/v1/a2a/stream`.
///
/// Synthetic `event: lagged` frames advance `cursor` to `min_retained_seq`,
/// emit a warning to `stderr`, and NEVER count as a delivered message (so
/// `--once` continues waiting for a real delivery).
fn handle_sse_frame(
    event_name: Option<&str>,
    event_id: Option<&str>,
    data_lines: &[String],
    cursor: &mut i64,
    cursor_file: Option<&Path>,
    out: &mut CliOutput<'_>,
) -> Result<bool> {
    if data_lines.is_empty() {
        return Ok(false);
    }
    let payload = data_lines.join("\n");
    if event_name == Some("lagged") {
        if let Ok(v) = serde_json::from_str::<Value>(&payload)
            && let Some(floor) = v.get(FIELD_MIN_RETAINED_SEQ).and_then(Value::as_i64)
            && floor > *cursor
        {
            *cursor = floor;
            if let Some(path) = cursor_file {
                save_persisted_cursor(path, *cursor)?;
            }
        }
        writeln!(
            out.stderr,
            "warning: A2A stream lagged (cursor advanced to {}): {payload}",
            *cursor
        )?;
        return Ok(false);
    }
    writeln!(out.stdout, "{payload}")?;
    if let Some(parsed_id) = event_id
        .and_then(|s| s.trim().parse::<i64>().ok())
        .or_else(|| {
            serde_json::from_str::<Value>(&payload)
                .ok()
                .and_then(|v| v.get("seq").and_then(Value::as_i64))
        })
        && parsed_id > *cursor
    {
        *cursor = parsed_id;
        if let Some(path) = cursor_file {
            save_persisted_cursor(path, *cursor)?;
        }
    }
    Ok(true)
}

fn cmd_watch(
    args: &A2aWatchArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let base = match resolve_base_url(args.url.as_deref()) {
        Ok(b) => b,
        Err(e) => {
            writeln!(out.stderr, "{}", crate::errors::msg::error_line(&e))?;
            return Ok(2);
        }
    };
    let key = match load_api_key(args.api_key_file.as_deref()) {
        Ok(Some(k)) => k,
        Ok(None) => {
            writeln!(
                out.stderr,
                "error: an API key is required via --api-key-file or AI_MEMORY_API_KEY"
            )?;
            return Ok(2);
        }
        Err(e) => {
            writeln!(out.stderr, "{}", crate::errors::msg::error_line(&e))?;
            return Ok(2);
        }
    };
    let mut cursor = args.since_seq;
    if cursor == 0
        && let Some(ref cpath) = args.cursor_file
        && let Some(saved) = load_persisted_cursor(cpath)?
    {
        cursor = saved;
    }
    let mut url = format!("{base}{}", crate::handlers::routes::A2A_STREAM);
    if let Some(ns) = &args.namespace {
        let encoded = percent_encode_query_value(ns);
        url.push_str(&format!("?namespace={encoded}"));
    }
    // SSE streams are long-lived: omit total `.timeout()` (connect_timeout only).
    let client = http_client(&args.tls, None)?;
    let mut emitted = false;
    let mut attempt: u32 = 0;

    loop {
        let mut req = client
            .get(&url)
            .header(crate::HEADER_API_KEY, &key)
            .header("last-event-id", cursor.to_string());
        if let Some(agent_id) = cli_agent_id {
            req = req.header(crate::HEADER_AGENT_ID, agent_id);
        }
        let resp = match req.send() {
            Ok(r) => r,
            Err(e) => {
                if attempt >= args.max_reconnects {
                    return Err(anyhow::Error::new(e).context("A2A stream connection failed"));
                }
                attempt += 1;
                std::thread::sleep(Duration::from_millis(100 * u64::from(attempt)));
                continue;
            }
        };
        if !resp.status().is_success() {
            let status = resp.status();
            let (_, raw) = read_bounded_body(resp, MAX_CARD_BYTES).unwrap_or((status, Vec::new()));
            let text = String::from_utf8_lossy(&raw);
            bail!("A2A stream refused ({status}): {text}");
        }
        let mut reader = BufReader::new(resp);
        let mut cur_event: Option<String> = None;
        let mut cur_id: Option<String> = None;
        let mut cur_data: Vec<String> = Vec::new();

        while let Some(line) = read_bounded_sse_line(&mut reader, MAX_SSE_LINE_BYTES)? {
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                let delivered = handle_sse_frame(
                    cur_event.as_deref(),
                    cur_id.as_deref(),
                    &cur_data,
                    &mut cursor,
                    args.cursor_file.as_deref(),
                    out,
                )?;
                cur_event = None;
                cur_id = None;
                cur_data.clear();
                if delivered {
                    emitted = true;
                    if args.once {
                        return Ok(0);
                    }
                }
                continue;
            }
            if trimmed.starts_with(':') {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("event:") {
                cur_event = Some(rest.trim().to_string());
            } else if let Some(rest) = trimmed.strip_prefix("id:") {
                cur_id = Some(rest.trim().to_string());
            } else if let Some(rest) = trimmed.strip_prefix("data:") {
                cur_data.push(rest.trim_start().to_string());
            }
        }
        // Flush any trailing frame not followed by a blank line on EOF.
        let delivered = handle_sse_frame(
            cur_event.as_deref(),
            cur_id.as_deref(),
            &cur_data,
            &mut cursor,
            args.cursor_file.as_deref(),
            out,
        )?;
        if delivered {
            emitted = true;
            if args.once {
                return Ok(0);
            }
        }
        if attempt >= args.max_reconnects {
            break;
        }
        attempt += 1;
        std::thread::sleep(Duration::from_millis(100 * u64::from(attempt)));
    }
    if args.once && !emitted {
        return Ok(1);
    }
    Ok(0)
}

fn cmd_ack(
    db_path: &Path,
    args: &A2aAckArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    let conn = crate::db::open(db_path)?;
    let agent = crate::identity::resolve_agent_id(cli_agent_id, None)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    // M-5 (#10813): check recipient ownership via `a2a_delivery_events.recipient_agent_id`
    // rather than `a2a_tasks.agent_id` (which holds the sender on cross-agent
    // sends) so recipients can acknowledge delivered messages and senders /
    // third parties cannot spoof recipient acknowledgements.
    if !crate::storage::a2a_delivery_events::a2a_delivery_has_recipient_task(
        &conn, &agent, &args.id,
    )? {
        bail!(
            "task '{}' not found in delivery log for recipient '{agent}'",
            args.id
        );
    }
    let evt = crate::storage::a2a_delivery_events::a2a_delivery_append(
        &conn,
        &NewA2aDeliveryEvent {
            message_id: args
                .message_id
                .clone()
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            task_id: args.id.clone(),
            recipient_agent_id: agent,
            namespace: args
                .namespace
                .clone()
                .unwrap_or_else(|| "default".to_string()),
            event_kind: A2aDeliveryEventKind::MessageAcknowledged,
            created_at: now_timestamp(),
        },
    )?;
    if args.json {
        writeln!(out.stdout, "{}", serde_json::to_string_pretty(&evt)?)?;
    } else {
        writeln!(out.stdout, "acked task={} seq={}", evt.task_id, evt.seq)?;
    }
    Ok(0)
}

fn load_pq_pubkey_file(path: &Path) -> Result<Vec<u8>> {
    let raw = std::fs::read(path)
        .with_context(|| format!("failed to read --pq-pubkey-file {}", path.display()))?;
    if raw.len() == A2A_MLDSA87_PUBLIC_KEY_LEN {
        return Ok(raw);
    }
    let text = std::str::from_utf8(&raw)
        .context("--pq-pubkey-file must be 2,592 raw bytes or UTF-8 base64")?
        .trim();
    crate::identity::mldsa87::decode_mldsa87_public_base64(text)
        .with_context(|| format!("invalid ML-DSA-87 public key in {}", path.display()))
}

fn cmd_card(
    args: &A2aCardArgs,
    cli_agent_id: Option<&str>,
    out: &mut CliOutput<'_>,
) -> Result<i32> {
    if args.extended && (args.pubkey_b64.is_some() || args.pq_pubkey_file.is_some()) {
        anyhow::bail!(
            "--extended cannot be combined with --pubkey-b64 or --pq-pubkey-file: \
             extended Agent Cards are authenticated via x-api-key, not public-card detached JWS"
        );
    }
    let base = resolve_base_url(args.url.as_deref())?;
    let client = http_client(
        &args.tls,
        Some(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS)),
    )?;
    let resp = if args.extended {
        let key = load_api_key(args.api_key_file.as_deref())?
            .context("--extended requires an API key via --api-key-file or AI_MEMORY_API_KEY")?;
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "GetExtendedAgentCard",
            "params": {},
        });
        let mut req = client
            .post(crate::a2a::rpc_url(&base))
            .header(HEADER_A2A_VERSION, A2A_PROTOCOL_VERSION)
            .header(crate::HEADER_API_KEY, key);
        if let Some(agent_id) = cli_agent_id {
            req = req.header(crate::HEADER_AGENT_ID, agent_id);
        }
        req.json(&payload)
            .send()
            .context("GetExtendedAgentCard request failed")?
    } else {
        client
            .get(format!("{base}{AGENT_CARD_PATH}"))
            .send()
            .context("Agent Card fetch failed")?
    };
    let (status, raw_body) = read_bounded_body(resp, MAX_CARD_BYTES)?;
    let body: Value =
        serde_json::from_slice(&raw_body).context("Agent Card returned non-JSON body")?;
    if !status.is_success() {
        writeln!(out.stderr, "{status}: {}", serde_json::to_string(&body)?)?;
        return Ok(1);
    }
    if !args.extended && (args.pubkey_b64.is_some() || args.pq_pubkey_file.is_some()) {
        let ed_vk = match &args.pubkey_b64 {
            Some(pk_b64) => {
                let raw_pk = base64::engine::general_purpose::STANDARD
                    .decode(pk_b64.trim())
                    .or_else(|_| {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(pk_b64.trim())
                    })
                    .context("invalid --pubkey-b64 encoding")?;
                let pubkey_bytes: [u8; 32] = raw_pk
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("--pubkey-b64 must decode to 32 bytes"))?;
                Some(
                    ed25519_dalek::VerifyingKey::from_bytes(&pubkey_bytes)
                        .context("invalid Ed25519 public key")?,
                )
            }
            None => None,
        };
        let pq_pk = match &args.pq_pubkey_file {
            Some(path) => Some(load_pq_pubkey_file(path)?),
            None => None,
        };
        let require_ed = ed_vk.is_some();
        let require_pq = pq_pk.is_some();
        let (verified_card, _) = verify_raw_agent_card_jws_pqc_selective(
            &raw_body,
            require_ed,
            require_pq,
            |_| ed_vk,
            |_| pq_pk.clone(),
            |pk, msg, sig| crate::identity::mldsa87::verify_mldsa87(pk, msg, sig).is_ok(),
        )
        .map_err(|e| anyhow::anyhow!("Agent Card JWS verification failed: {e}"))?;
        writeln!(
            out.stdout,
            "{}",
            serde_json::to_string_pretty(&verified_card)?
        )?;
        return Ok(0);
    }
    writeln!(out.stdout, "{}", serde_json::to_string_pretty(&body)?)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        a2a: A2aArgs,
    }

    #[test]
    fn cli_rejects_secret_and_body_on_argv() {
        assert!(Wrapper::try_parse_from(["test", "send", "--api-key", "secret"]).is_err());
        assert!(Wrapper::try_parse_from(["test", "send", "--body", "hello"]).is_err());
        assert!(Wrapper::try_parse_from(["test", "watch", "--api-key", "secret"]).is_err());
        // Round-3 Voter 3C regression: --extended must not silently skip JWS key pins.
        assert!(
            Wrapper::try_parse_from(["test", "card", "--extended", "--pubkey-b64", "AAAA"])
                .is_err()
        );
        assert!(
            Wrapper::try_parse_from(["test", "card", "--extended", "--pq-pubkey-file", "pk.bin"])
                .is_err()
        );
    }

    #[test]
    fn url_validation_and_query_encoding_reject_unsafe_inputs() {
        assert!(resolve_base_url(Some("http://127.0.0.1:8787")).is_ok());
        assert!(resolve_base_url(Some("http://localhost:8787")).is_ok());
        assert!(resolve_base_url(Some("http://[::1]:8787")).is_ok());
        assert!(resolve_base_url(Some("https://example.com/")).is_ok());
        assert!(resolve_base_url(Some("http://peer.example:8787")).is_err());
        assert!(resolve_base_url(Some("file:///etc/passwd")).is_err());
        assert!(resolve_base_url(Some("ftp://example.com")).is_err());
        assert!(resolve_base_url(Some("http://user:pw@127.0.0.1")).is_err());
        assert!(resolve_base_url(Some("http://example.com\r\nX: y")).is_err());
        assert_eq!(percent_encode_query_value("a/b c&d=1"), "a%2Fb%20c%26d%3D1");
        let default_tls = A2aTlsArgs::default();
        assert!(http_client(&default_tls, None).is_ok());
        assert!(http_client(&default_tls, Some(Duration::from_secs(5))).is_ok());
        // Partial mTLS (cert without key or key without cert) must fail closed.
        let partial_cert = A2aTlsArgs {
            ca_cert: None,
            client_cert: Some(PathBuf::from("client.crt")),
            client_key: None,
        };
        assert!(http_client(&partial_cert, None).is_err());
        let partial_key = A2aTlsArgs {
            ca_cert: None,
            client_cert: None,
            client_key: Some(PathBuf::from("client.key")),
        };
        assert!(http_client(&partial_key, None).is_err());
    }

    #[test]
    fn sse_line_reader_enforces_byte_cap() {
        let mut ok_reader = BufReader::new(&b"data: hello\r\n\n"[..]);
        assert_eq!(
            read_bounded_sse_line(&mut ok_reader, 64)
                .unwrap()
                .as_deref(),
            Some("data: hello")
        );
        assert_eq!(
            read_bounded_sse_line(&mut ok_reader, 64)
                .unwrap()
                .as_deref(),
            Some("")
        );
        assert_eq!(read_bounded_sse_line(&mut ok_reader, 64).unwrap(), None);

        let oversized = vec![b'x'; 128];
        let mut bad_reader = BufReader::new(oversized.as_slice());
        assert!(read_bounded_sse_line(&mut bad_reader, 64).is_err());
    }

    #[test]
    fn all_five_subcommands_parse_cleanly() {
        assert!(Wrapper::try_parse_from(["test", "send", "--stdin", "--to", "bob"]).is_ok());
        assert!(Wrapper::try_parse_from(["test", "send", "--body-file", "msg.txt"]).is_ok());
        assert!(
            Wrapper::try_parse_from(["test", "send", "--stdin", "--body-file", "msg.txt"]).is_err()
        );
        assert!(Wrapper::try_parse_from(["test", "inbox", "--unread-only", "--json"]).is_ok());
        assert!(
            Wrapper::try_parse_from([
                "test",
                "watch",
                "--since-seq",
                "7",
                "--once",
                "--cursor-file",
                "cursor.seq",
                "--max-reconnects",
                "3",
            ])
            .is_ok()
        );
        assert!(Wrapper::try_parse_from(["test", "ack", "--id", "task-1"]).is_ok());
        assert!(Wrapper::try_parse_from(["test", "card", "--extended"]).is_ok());
    }

    #[test]
    fn handle_sse_frame_ignores_lagged_for_once_and_persists_cursor() {
        let _agent_id_env_guard = crate::identity::agent_id_env_test_lock();
        let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".local-runs/cli-a2a-cursor-test");
        std::fs::create_dir_all(&scratch).expect("scratch dir");
        let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
        let cursor_path = dir.path().join("watch.cursor");

        let mut cursor = 5_i64;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        // Synthetic `event: lagged` frame MUST advance cursor to `min_retained_seq`,
        // persist it, warn on stderr, emit NOTHING to stdout, and return `false`
        // so `--once` keeps waiting for a real delivery.
        let lagged_delivered = {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            handle_sse_frame(
                Some("lagged"),
                None,
                &[r#"{"lagged":true,"min_retained_seq":42}"#.to_string()],
                &mut cursor,
                Some(&cursor_path),
                &mut out,
            )
            .expect("handle lagged")
        };
        assert!(
            !lagged_delivered,
            "event: lagged must NOT satisfy --once exit"
        );
        assert_eq!(cursor, 42);
        assert!(stdout.is_empty(), "lagged must not print to stdout");
        assert!(
            String::from_utf8_lossy(&stderr).contains("lagged"),
            "lagged must warn on stderr"
        );
        assert_eq!(
            load_persisted_cursor(&cursor_path).expect("reload"),
            Some(42)
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&cursor_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "cursor file must be 0600");
        }

        // Real delivery event MUST return `true`, emit payload to stdout,
        // and advance + persist the cursor for Last-Event-ID reconnect.
        let delivered = {
            let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
            handle_sse_frame(
                Some("message"),
                Some("43"),
                &[
                    r#"{"seq":43,"message_id":"m-43","event_kind":"message_delivered"}"#
                        .to_string(),
                ],
                &mut cursor,
                Some(&cursor_path),
                &mut out,
            )
            .expect("handle delivery")
        };
        assert!(delivered, "real delivery must satisfy --once");
        assert_eq!(cursor, 43);
        assert!(String::from_utf8_lossy(&stdout).contains("m-43"));
        assert_eq!(
            load_persisted_cursor(&cursor_path).expect("reload 43"),
            Some(43)
        );
    }

    #[test]
    fn local_inbox_and_ack_round_trip() {
        let _guard = crate::identity::agent_id_env_unset_guard();
        let scratch = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".local-runs/cli-a2a-inbox-test");
        std::fs::create_dir_all(&scratch).expect("scratch dir");
        let dir = tempfile::tempdir_in(&scratch).expect("tempdir");
        let db_path = dir.path().join("a2a_cli.db");
        let conn = crate::db::open(&db_path).expect("open db");
        let now = now_timestamp();
        let agent = crate::identity::resolve_agent_id(Some("alice"), None).expect("resolve alice");
        crate::storage::a2a_tasks::a2a_task_insert(
            &conn,
            &crate::storage::a2a_tasks::A2aTaskRow {
                id: "t-cli-1".to_string(),
                context_id: "ctx".to_string(),
                agent_id: agent.clone(),
                state: "TASK_STATE_COMPLETED".to_string(),
                status_timestamp: now.clone(),
                history: json!([]),
                artifacts: json!([]),
                metadata: json!({}),
                created_at: now.clone(),
                updated_at: now.clone(),
            },
        )
        .expect("insert task");
        crate::storage::a2a_delivery_events::a2a_delivery_append(
            &conn,
            &NewA2aDeliveryEvent {
                message_id: "m-cli-1".to_string(),
                task_id: "t-cli-1".to_string(),
                recipient_agent_id: agent,
                namespace: "default".to_string(),
                event_kind: A2aDeliveryEventKind::MessageDelivered,
                created_at: now,
            },
        )
        .expect("append event");
        drop(conn);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut out = CliOutput::from_std(&mut stdout, &mut stderr);
        let rc = cmd_a2a(
            &db_path,
            &A2aArgs {
                action: A2aAction::Inbox(A2aInboxArgs {
                    unread_only: true,
                    since_seq: 0,
                    namespace: None,
                    limit: 50,
                    json: true,
                }),
            },
            Some("alice"),
            &mut out,
        )
        .expect("inbox");
        assert_eq!(rc, 0);
        let val: Value = serde_json::from_slice(&stdout).expect("json");
        assert_eq!(val["events"].as_array().unwrap().len(), 1);

        // Ack by another agent must be refused.
        let mut stdout_bad = Vec::new();
        let mut stderr_bad = Vec::new();
        let mut out_bad = CliOutput::from_std(&mut stdout_bad, &mut stderr_bad);
        assert!(
            cmd_a2a(
                &db_path,
                &A2aArgs {
                    action: A2aAction::Ack(A2aAckArgs {
                        id: "t-cli-1".to_string(),
                        message_id: None,
                        namespace: Some("default".to_string()),
                        json: true,
                    }),
                },
                Some("bob"),
                &mut out_bad,
            )
            .is_err()
        );

        // Ack the task and verify --unread-only filters it out.
        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let mut out2 = CliOutput::from_std(&mut stdout2, &mut stderr2);
        let rc2 = cmd_a2a(
            &db_path,
            &A2aArgs {
                action: A2aAction::Ack(A2aAckArgs {
                    id: "t-cli-1".to_string(),
                    message_id: None,
                    namespace: Some("default".to_string()),
                    json: true,
                }),
            },
            Some("alice"),
            &mut out2,
        )
        .expect("ack");
        assert_eq!(rc2, 0);

        let mut stdout3 = Vec::new();
        let mut stderr3 = Vec::new();
        let mut out3 = CliOutput::from_std(&mut stdout3, &mut stderr3);
        cmd_a2a(
            &db_path,
            &A2aArgs {
                action: A2aAction::Inbox(A2aInboxArgs {
                    unread_only: true,
                    since_seq: 0,
                    namespace: None,
                    limit: 50,
                    json: true,
                }),
            },
            Some("alice"),
            &mut out3,
        )
        .expect("inbox unread");
        let val3: Value = serde_json::from_slice(&stdout3).expect("json");
        assert!(val3["events"].as_array().unwrap().is_empty());
    }

    #[test]
    fn card_pubkey_b64_accepts_leading_hyphen_base64url_10881() {
        use clap::Parser as _;

        #[derive(clap::Parser)]
        struct Wrapper {
            #[command(flatten)]
            args: A2aCardArgs,
        }

        let leading_hyphen = "-fAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let parsed = Wrapper::try_parse_from(["card", "--pubkey-b64", leading_hyphen])
            .expect("base64url pubkey starting with '-' must parse (#3511)");
        assert_eq!(parsed.args.pubkey_b64.as_deref(), Some(leading_hyphen));
    }
}

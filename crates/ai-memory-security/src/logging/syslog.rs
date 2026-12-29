// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1765 Tier 2 — OS-agnostic remote syslog sink: RFC 5424 records over TCP
//! (with optional rustls TLS, RFC 5425) to a collector/SIEM. Entirely
//! `#[cfg(feature = "syslog")]`-gated so default / mobile / sal builds are
//! byte-identical to today (the zero-cost-when-off guarantee). Dep-free: reuses
//! the existing rustls 0.23 (sync `StreamOwned`), chrono (RFC 3339 timestamps),
//! and gethostname deps — no `tracing-journald` / syslog crate.

use crate::config::LoggingConfig;
use anyhow::{Context, Result, bail};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};
use tracing::Metadata;
use tracing_appender::non_blocking::NonBlocking;
use tracing_subscriber::fmt::MakeWriter;

use crate::config::{ENV_LOG_SYSLOG_ADDRESS, ENV_LOG_SYSLOG_TLS_CA_FILE, ENV_LOG_SYSLOG_TRANSPORT};

/// RFC 5424 facility `local0` (16); `PRI = facility*8 + severity`.
const SYSLOG_FACILITY_LOCAL0: u8 = 16;
/// Bounded connect timeout so a dead / blackholed collector can never stall
/// the appender worker thread indefinitely (it is lossy, never blocking).
/// #3651 — a DEADLINE shared by every resolved address, not a per-address
/// allowance.
const SYSLOG_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// #3651 — the system resolver has no timeout of its own.
const SYSLOG_DNS_TIMEOUT: Duration = Duration::from_secs(5);
/// #3651 — socket write/read bound. Covers the record write, the flush,
/// and the TLS handshake reads that ride on the first write.
const SYSLOG_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// #3651 — reconnect backoff after a failed connect or send. While it
/// holds, records are dropped at once instead of each paying a connect
/// timeout on the worker (which would fill the queue behind it).
const SYSLOG_RECONNECT_BACKOFF_MIN: Duration = Duration::from_secs(1);
const SYSLOG_RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Default RFC 5424 `APP-NAME` when the operator sets none.
const DEFAULT_APP_NAME: &str = "ai-memory";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transport {
    Tcp,
    Tls,
}

impl Transport {
    fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "tls" => Some(Self::Tls),
            _ => None,
        }
    }
}

/// Resolved syslog target (env > `[logging]` section > default).
#[derive(Debug)]
pub(super) struct SyslogSinkConfig {
    pub(super) address: String,
    pub(super) transport: Transport,
    pub(super) tls_ca_file: Option<PathBuf>,
    pub(super) app_name: String,
}

fn section_nonempty(field: Option<&String>) -> Option<String> {
    field
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Resolve the syslog target. TLS is the default transport (RFC 5425, the
/// norm for any routable collector) and REQUIRES a CA PEM — plaintext `tcp`
/// is only for a loopback / sidecar forwarder. Errors propagate to the
/// boot path so a misconfigured syslog sink fails loudly, not silently.
pub(super) fn resolve_syslog_config(
    cfg: &LoggingConfig,
    env_lookup: fn(&str) -> Option<String>,
) -> Result<SyslogSinkConfig> {
    let address = env_lookup(ENV_LOG_SYSLOG_ADDRESS)
        .or_else(|| section_nonempty(cfg.syslog_address.as_ref()))
        .context(
            "log sink 'syslog' requires a collector address \
             (AI_MEMORY_LOG_SYSLOG_ADDRESS or [logging].syslog_address), \
             e.g. logs.example.com:6514",
        )?;
    let transport_raw = env_lookup(ENV_LOG_SYSLOG_TRANSPORT)
        .or_else(|| section_nonempty(cfg.syslog_transport.as_ref()));
    let transport = match transport_raw.as_deref() {
        Some(s) => Transport::from_str_opt(s)
            .with_context(|| format!("invalid syslog transport {s:?}; expected `tls` or `tcp`"))?,
        None => Transport::Tls,
    };
    let tls_ca_file = env_lookup(ENV_LOG_SYSLOG_TLS_CA_FILE)
        .or_else(|| section_nonempty(cfg.syslog_tls_ca_file.as_ref()))
        .map(PathBuf::from);
    if transport == Transport::Tls && tls_ca_file.is_none() {
        bail!(
            "syslog transport `tls` requires the collector CA PEM \
             (AI_MEMORY_LOG_SYSLOG_TLS_CA_FILE or [logging].syslog_tls_ca_file). \
             Use transport `tcp` only for a trusted loopback / sidecar forwarder."
        );
    }
    let app_name = section_nonempty(cfg.syslog_app_name.as_ref())
        .unwrap_or_else(|| DEFAULT_APP_NAME.to_string());
    Ok(SyslogSinkConfig {
        address,
        transport,
        tls_ca_file,
        app_name,
    })
}

/// RFC 5424 §6.2.1 severity for a tracing `Level` (facility fixed at
/// `local0`): ERROR→3 WARN→4 INFO→6 DEBUG/TRACE→7.
fn severity_for(level: tracing::Level) -> u8 {
    match level {
        tracing::Level::ERROR => 3,
        tracing::Level::WARN => 4,
        tracing::Level::INFO => 6,
        tracing::Level::DEBUG | tracing::Level::TRACE => 7,
    }
}

fn pri(severity: u8) -> u16 {
    u16::from(SYSLOG_FACILITY_LOCAL0) * 8 + u16::from(severity)
}

/// Build one RFC 5424 record:
/// `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID - - <BOM>MSG`
/// (MSGID + STRUCTURED-DATA are NILVALUE `-`; MSG carries a UTF-8 BOM per
/// §6.4 to signal a UTF-8 body). PURE — no I/O — so it is unit-testable
/// against a verbatim spec example. A single trailing `\n` the fmt layer
/// appends is trimmed so the framed MSG is one clean line.
fn format_rfc5424(
    severity: u8,
    ts: &str,
    host: &str,
    app: &str,
    procid: &str,
    msg: &[u8],
) -> Vec<u8> {
    let header = format!(
        "<{}>1 {ts} {host} {app} {procid} - - \u{feff}",
        pri(severity)
    );
    let msg = msg.strip_suffix(b"\n").unwrap_or(msg);
    let mut out = Vec::with_capacity(header.len() + msg.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(msg);
    out
}

/// RFC 6587 octet-counting TCP frame: `MSG-LEN SP RFC5424-RECORD`. Robust
/// vs LF-delimited framing because a 5424 MSG can legally contain LF / BOM.
fn octet_count(record: &[u8]) -> Vec<u8> {
    let prefix = format!("{} ", record.len());
    let mut out = Vec::with_capacity(prefix.len() + record.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(record);
    out
}

/// Best-effort RFC 5424 NAME token: printable ASCII, no spaces; an empty /
/// unusable value collapses to NILVALUE `-`.
pub(super) fn nilvalue_token(s: &str) -> String {
    let t: String = s.chars().filter(|c| ('!'..='~').contains(c)).collect();
    if t.is_empty() { "-".to_string() } else { t }
}

/// Strip the `:port` from a `host:port` (handles the IPv6 bracket form) so
/// the bare host can seed the TLS `ServerName`.
pub(super) fn host_from_address(address: &str) -> String {
    match address.rsplit_once(':') {
        Some((host, _port)) => host.trim_matches(['[', ']']).to_string(),
        None => address.to_string(),
    }
}

/// Build a dep-free server-verifying rustls `ClientConfig` for the syslog
/// TLS path: the operator's CA / self-signed PEM is the trust anchor (no
/// public-roots dependency), parsed via the existing
/// [`crate::tls::rustls_pki_pem_iter_certs`] helper. No client-auth, and —
/// critically — NO cert-verification-skip escape hatch.
pub(super) fn build_tls_client_config(ca_file: &Path) -> Result<rustls::ClientConfig> {
    // rustls 0.23 needs an explicit CryptoProvider; install via the central
    // unified aws-lc-rs provider factory and enforce the active TLS profile (#10521).
    let profile = crate::tls::resolve_tls_profile()?;
    crate::tls::install_default_tls_crypto_provider();
    let ca_pem = std::fs::read(ca_file)
        .with_context(|| format!("reading syslog TLS CA file {}", ca_file.display()))?;
    let cert_ders = crate::tls::rustls_pki_pem_iter_certs(&ca_pem)?;
    if cert_ders.is_empty() {
        bail!(
            "syslog TLS CA file {} contained no PEM certificates",
            ca_file.display()
        );
    }
    let mut roots = rustls::RootCertStore::empty();
    for der in cert_ders {
        roots
            .add(der)
            .context("adding syslog TLS CA cert to the root store")?;
    }
    let provider = Arc::new(crate::tls::tls_crypto_provider_for_profile(profile));
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(profile.protocol_versions())
        .with_context(|| {
            format!(
                "configuring syslog TLS protocol versions for profile `{}`",
                profile.as_str()
            )
        })?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// A live collector connection owned by the appender worker thread.
enum Conn {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

/// `io::Write` that ships already-framed RFC-5424 records to the collector
/// over TCP/TLS. Lives behind `tracing_appender::non_blocking`, so every
/// `write` here runs on the dedicated appender worker thread — NEVER on a
/// store/recall call site. A connect/send failure clears the connection,
/// starts the reconnect backoff and RETURNS the error to the
/// `DeliveryTracker` that wraps this writer (#3651), which counts it,
/// reports it on stderr, and drops the record. Blocking on an
/// attacker-reachable/dead collector would be self-DoS, so lossy is the
/// secure posture — but no longer a silent one.
pub(super) struct SyslogSocketWriter {
    address: String,
    transport: Transport,
    tls: Option<(
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
    conn: Option<Conn>,
    retry_at: Option<Instant>,
    backoff: Duration,
}

/// Resolve `address` with the system resolver, waiting at most `timeout`.
fn resolve_bounded(address: &str, timeout: Duration) -> io::Result<Vec<SocketAddr>> {
    let owned = address.to_string();
    resolve_with_deadline(
        move || owned.to_socket_addrs().map(Iterator::collect),
        timeout,
    )
}

/// Run `resolve` on a helper thread and wait at most `timeout` for it. On
/// expiry the helper is abandoned (it exits when the resolver returns) and
/// the caller gets `TimedOut`. One helper starts per reconnect attempt and
/// attempts are spaced by the backoff (1 s doubling to 60 s), so a
/// resolver that never returns leaves at most one abandoned thread per
/// minute once the backoff is saturated.
fn resolve_with_deadline<F>(resolve: F, timeout: Duration) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("ai-memory-syslog-dns".to_string())
        .spawn(move || {
            // The receiver is gone once the caller timed out.
            let _ = tx.send(resolve());
        })?;
    match rx.recv_timeout(timeout) {
        Ok(resolved) => resolved,
        Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "syslog collector address did not resolve in time",
        )),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other(
            "syslog address resolver exited without a result",
        )),
    }
}

/// Connect to the first reachable address before `deadline`.
fn connect_any(address: &str, addrs: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    let mut last_err = None;
    for addr in addrs {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(addr, remaining) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("syslog address {address:?} resolved to no reachable socket addr"),
        )
    }))
}

impl SyslogSocketWriter {
    pub(super) fn new(
        address: String,
        transport: Transport,
        tls: Option<(
            Arc<rustls::ClientConfig>,
            rustls::pki_types::ServerName<'static>,
        )>,
    ) -> Self {
        Self {
            address,
            transport,
            tls,
            conn: None,
            retry_at: None,
            backoff: SYSLOG_RECONNECT_BACKOFF_MIN,
        }
    }

    fn connect(&self) -> io::Result<Conn> {
        let deadline = Instant::now() + SYSLOG_CONNECT_TIMEOUT;
        let addrs = resolve_bounded(&self.address, SYSLOG_DNS_TIMEOUT)?;
        let tcp = connect_any(&self.address, &addrs, deadline)?;
        tcp.set_write_timeout(Some(SYSLOG_IO_TIMEOUT))?;
        tcp.set_read_timeout(Some(SYSLOG_IO_TIMEOUT))?;
        match (self.transport, &self.tls) {
            (Transport::Tls, Some((config, server_name))) => {
                let client = rustls::ClientConnection::new(config.clone(), server_name.clone())
                    .map_err(io::Error::other)?;
                Ok(Conn::Tls(Box::new(rustls::StreamOwned::new(client, tcp))))
            }
            _ => Ok(Conn::Plain(tcp)),
        }
    }

    fn schedule_retry(&mut self) {
        self.retry_at = Some(Instant::now() + self.backoff);
        self.backoff = self
            .backoff
            .saturating_mul(2)
            .min(SYSLOG_RECONNECT_BACKOFF_MAX);
    }

    fn send(&mut self, framed: &[u8]) -> io::Result<()> {
        let mut conn = match self.conn.take() {
            Some(conn) => conn,
            None => {
                if self.retry_at.is_some_and(|at| Instant::now() < at) {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "syslog collector unreachable; reconnect backoff in effect",
                    ));
                }
                match self.connect() {
                    Ok(conn) => conn,
                    Err(e) => {
                        self.schedule_retry();
                        return Err(e);
                    }
                }
            }
        };
        let res = match &mut conn {
            Conn::Plain(s) => s.write_all(framed).and_then(|()| s.flush()),
            Conn::Tls(s) => s.write_all(framed).and_then(|()| s.flush()),
        };
        match res {
            Ok(()) => {
                self.conn = Some(conn);
                self.retry_at = None;
                self.backoff = SYSLOG_RECONNECT_BACKOFF_MIN;
                Ok(())
            }
            Err(e) => {
                self.schedule_retry();
                Err(e)
            }
        }
    }
}

impl io::Write for SyslogSocketWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // `buf` is exactly one octet-counted frame (the frame writer enqueues
        // each record with a single write; `NonBlocking` forwards it whole).
        self.send(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Level-aware `MakeWriter`: `make_writer_for(meta)` captures the event's
/// tracing `Level` so each record's RFC-5424 PRI severity is correct (the
/// fmt layer renders the level into bytes BEFORE a plain writer would see
/// them, so a non-level-aware shim could only emit a flat severity). Holds
/// a clone of the `NonBlocking` handle whose worker owns the socket.
#[derive(Clone)]
pub(super) struct SyslogMakeWriter {
    pub(super) nb: NonBlocking,
    pub(super) host: Arc<str>,
    pub(super) app: Arc<str>,
    pub(super) procid: Arc<str>,
}

impl SyslogMakeWriter {
    fn frame_writer(&self, severity: u8) -> SyslogFrameWriter {
        SyslogFrameWriter {
            nb: self.nb.clone(),
            severity,
            host: self.host.clone(),
            app: self.app.clone(),
            procid: self.procid.clone(),
            buf: Vec::new(),
        }
    }
}

impl<'a> MakeWriter<'a> for SyslogMakeWriter {
    type Writer = SyslogFrameWriter;
    fn make_writer(&'a self) -> Self::Writer {
        // No event metadata available — default to INFO severity.
        self.frame_writer(6)
    }
    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        self.frame_writer(severity_for(*meta.level()))
    }
}

/// Per-event writer handed to the fmt layer: buffers the rendered line, then
/// on Drop builds ONE RFC-5424 record (captured severity + a fresh RFC 3339
/// timestamp), octet-counts it, and enqueues it to the `NonBlocking` worker.
/// Buffer-then-frame-on-drop guarantees exactly one frame per event no
/// matter how many `write` calls the fmt layer makes.
pub(super) struct SyslogFrameWriter {
    nb: NonBlocking,
    severity: u8,
    host: Arc<str>,
    app: Arc<str>,
    procid: Arc<str>,
    buf: Vec<u8>,
}

impl io::Write for SyslogFrameWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for SyslogFrameWriter {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let record = format_rfc5424(
            self.severity,
            &ts,
            &self.host,
            &self.app,
            &self.procid,
            &self.buf,
        );
        let framed = octet_count(&record);
        // `NonBlocking::write` enqueues to the worker; lossy if the bounded
        // channel is full (back-pressure drop, never a block).
        let _ = self.nb.write(&framed);
    }
}

#[cfg(test)]
mod tests {
    use super::super::DeliveryStats;
    use super::*;
    use crate::config::{LogSink, LoggingConfig};

    // ── RFC 5424 framing (pure, no I/O) ─────────────────────────────────

    #[test]
    fn pri_is_facility_times_8_plus_severity() {
        // local0 (16) * 8 = 128; +severity. RFC 5424 §6.2.1.
        assert_eq!(pri(3), 131); // local0.error
        assert_eq!(pri(6), 134); // local0.info
        assert_eq!(pri(7), 135); // local0.debug
    }

    #[test]
    fn severity_maps_tracing_levels_per_rfc5424() {
        assert_eq!(severity_for(tracing::Level::ERROR), 3);
        assert_eq!(severity_for(tracing::Level::WARN), 4);
        assert_eq!(severity_for(tracing::Level::INFO), 6);
        assert_eq!(severity_for(tracing::Level::DEBUG), 7);
        assert_eq!(severity_for(tracing::Level::TRACE), 7);
    }

    #[test]
    fn format_rfc5424_matches_spec_shape() {
        // Shape pinned against RFC 5424 §6.5 Example 1's header layout:
        //   <34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ...
        // We assert OUR fields land in the exact §6 column order, MSGID +
        // STRUCTURED-DATA are NILVALUE "-", and the MSG carries the UTF-8 BOM.
        let frame = format_rfc5424(
            3,
            "2003-10-11T22:14:15.003Z",
            "mymachine.example.com",
            "ai-memory",
            "1234",
            b"a syslog message\n", // trailing newline must be trimmed
        );
        let s = String::from_utf8(frame).unwrap();
        assert_eq!(
            s,
            "<131>1 2003-10-11T22:14:15.003Z mymachine.example.com ai-memory 1234 - - \u{feff}a syslog message",
        );
        // No trailing newline survived into the framed MSG.
        assert!(!s.ends_with('\n'));
    }

    #[test]
    fn octet_count_prefixes_byte_length_and_space() {
        // RFC 6587 octet-counting: "<len> <record>".
        let framed = octet_count(b"hello");
        assert_eq!(framed, b"5 hello");
        // Length is the BYTE count (multibyte aware).
        let framed = octet_count("héllo".as_bytes()); // 6 bytes
        assert_eq!(&framed[..2], b"6 ");
    }

    #[test]
    fn nilvalue_token_collapses_empty_and_strips_spaces() {
        assert_eq!(nilvalue_token(""), "-");
        assert_eq!(nilvalue_token("   "), "-");
        assert_eq!(nilvalue_token("host name"), "hostname");
        assert_eq!(nilvalue_token("ok-host"), "ok-host");
    }

    #[test]
    fn host_from_address_strips_port_and_brackets() {
        assert_eq!(
            host_from_address("logs.example.com:6514"),
            "logs.example.com"
        );
        assert_eq!(host_from_address("[::1]:6514"), "::1");
        assert_eq!(host_from_address("bare-host"), "bare-host");
    }

    // ── config resolution ───────────────────────────────────────────────

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn resolve_requires_address() {
        let cfg = LoggingConfig::default();
        let err = resolve_syslog_config(&cfg, no_env).unwrap_err().to_string();
        assert!(err.contains("requires a collector address"), "got: {err}");
    }

    #[test]
    fn resolve_tls_requires_ca() {
        let cfg = LoggingConfig {
            syslog_address: Some("logs.example.com:6514".into()),
            syslog_transport: Some("tls".into()),
            ..LoggingConfig::default()
        };
        let err = resolve_syslog_config(&cfg, no_env).unwrap_err().to_string();
        assert!(err.contains("requires the collector CA PEM"), "got: {err}");
    }

    #[test]
    fn resolve_tcp_loopback_needs_no_ca() {
        let cfg = LoggingConfig {
            syslog_address: Some("127.0.0.1:5514".into()),
            syslog_transport: Some("tcp".into()),
            ..LoggingConfig::default()
        };
        let sc = resolve_syslog_config(&cfg, no_env).expect("plaintext tcp needs no CA");
        assert_eq!(sc.transport, Transport::Tcp);
        assert_eq!(sc.address, "127.0.0.1:5514");
        assert_eq!(sc.app_name, DEFAULT_APP_NAME);
    }

    #[test]
    fn resolve_default_transport_is_tls() {
        // No transport set + a CA present → defaults to TLS (the routable norm).
        let cfg = LoggingConfig {
            syslog_address: Some("logs.example.com:6514".into()),
            syslog_tls_ca_file: Some("/nonexistent/ca.pem".into()),
            ..LoggingConfig::default()
        };
        let sc = resolve_syslog_config(&cfg, no_env).expect("tls default with ca present");
        assert_eq!(sc.transport, Transport::Tls);
    }

    #[test]
    fn resolve_rejects_bad_transport() {
        let cfg = LoggingConfig {
            syslog_address: Some("h:1".into()),
            syslog_transport: Some("udp".into()),
            ..LoggingConfig::default()
        };
        let err = resolve_syslog_config(&cfg, no_env).unwrap_err().to_string();
        assert!(err.contains("invalid syslog transport"), "got: {err}");
    }

    // ── socket writer: a dead collector is reported, bounded and lossy ──

    fn plain_writer(address: &str) -> SyslogSocketWriter {
        SyslogSocketWriter::new(address.to_string(), Transport::Tcp, None)
    }

    #[test]
    fn socket_writer_reports_refused_connect_and_backs_off() {
        // #3651 — port 1 on loopback: nothing binds, so connect is refused.
        // The error must reach the caller (the `DeliveryTracker`) instead
        // of being turned into a silent `Ok`, and the backoff must make
        // the NEXT record fail at once without another connect attempt.
        let mut w = plain_writer("127.0.0.1:1");
        let framed = octet_count(&format_rfc5424(6, "t", "h", "a", "1", b"hi"));
        assert!(w.write(&framed).is_err(), "a refused connect is an error");
        assert!(w.conn.is_none(), "a failed send leaves no connection");
        assert!(w.retry_at.is_some(), "a failed connect starts the backoff");

        let started = Instant::now();
        let err = w.write(&framed).expect_err("backoff drops the record");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert!(
            started.elapsed() < SYSLOG_RECONNECT_BACKOFF_MIN,
            "a record inside the backoff must not pay a connect attempt"
        );
    }

    #[test]
    fn backoff_doubles_to_the_cap() {
        let mut w = plain_writer("127.0.0.1:1");
        for _ in 0..16 {
            w.schedule_retry();
        }
        assert_eq!(w.backoff, SYSLOG_RECONNECT_BACKOFF_MAX);
    }

    #[test]
    fn tracked_sink_counts_an_unavailable_collector() {
        // #3651 — end to end through the worker-side wrapper: the record is
        // dropped, the worker is not stopped (`Ok`), and the loss is counted
        // with no delivery recorded.
        let stats = Arc::new(DeliveryStats::default());
        let mut tracked = super::super::delivery::DeliveryTracker {
            inner: plain_writer("127.0.0.1:1"),
            sink: LogSink::Syslog,
            stats: Arc::clone(&stats),
        };
        let framed = octet_count(&format_rfc5424(6, "t", "h", "a", "1", b"hi"));
        tracked
            .write_all(&framed)
            .expect("the worker never sees the error");
        tracked
            .write_all(&framed)
            .expect("the worker never sees the error");
        assert_eq!(stats.write_failures(), 2);
        assert_eq!(stats.delivered(), 0);
        assert_eq!(stats.last_success_unix_ms(), None);
    }

    #[test]
    fn tracked_sink_counts_delivery_to_a_live_collector() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let address = listener.local_addr().expect("local addr").to_string();
        let reader = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = Vec::new();
            io::Read::read_to_end(&mut stream, &mut buf).expect("read");
            buf
        });
        let stats = Arc::new(DeliveryStats::default());
        let framed = octet_count(&format_rfc5424(6, "t", "h", "a", "1", b"hi"));
        {
            let mut tracked = super::super::delivery::DeliveryTracker {
                inner: plain_writer(&address),
                sink: LogSink::Syslog,
                stats: Arc::clone(&stats),
            };
            tracked.write_all(&framed).expect("write");
        }
        assert_eq!(reader.join().expect("reader"), framed);
        assert_eq!(stats.delivered(), 1);
        assert_eq!(stats.write_failures(), 0);
        assert!(stats.last_success_unix_ms().is_some());
    }

    #[test]
    fn address_resolution_is_bounded() {
        // #3651 — a resolver that hangs must not hold the worker past the
        // deadline.
        let started = Instant::now();
        let err = resolve_with_deadline(
            || {
                std::thread::sleep(Duration::from_secs(2));
                Ok(Vec::new())
            },
            Duration::from_millis(50),
        )
        .expect_err("a hung resolver times out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn empty_resolution_is_an_error_not_a_panic() {
        let err = connect_any("nowhere:1", &[], Instant::now() + SYSLOG_CONNECT_TIMEOUT)
            .expect_err("no addresses");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn build_tls_client_config_errors_on_missing_ca() {
        // An obviously-missing CA path errors cleanly (no panic).
        let err = build_tls_client_config(Path::new("/nonexistent/ai-memory-syslog-ca.pem"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("reading syslog TLS CA file"), "got: {err}");
    }
}

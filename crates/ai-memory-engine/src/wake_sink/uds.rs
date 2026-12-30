// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3469 — the SEPARATE-PROCESS bridge: `agent_notified` bus → the
//! hub's Unix domain socket.
//!
//! # An ordinary client, deliberately
//!
//! The forwarder speaks the hub's public protocol and nothing else: the hub
//! opens with a challenge, the forwarder answers with a signed `hello`, and
//! from then on it writes `wake` frames through the same
//! [`crate::wake_hub::codec`] every peer uses, under the same
//! [`crate::wake_hub::limits::MAX_FRAME_BYTES`] ceiling. There is no privileged
//! side channel and no second admission path — the hub applies its
//! peer-credential gate, its identity verifier, its token buckets and its queue
//! bounds to the daemon exactly as it does to an agent.
//!
//! # It joins as one unclaimable name
//!
//! The session authenticates as
//! [`crate::identity::sentinels::WAKE_HUB_PRODUCER`], and
//! [`UdsWakeSink::spawn`] REFUSES to start for a credential that claims any
//! other id. "May wake any agent on this host" is therefore an operator grant
//! to one reserved name that no wire caller can register, rather than an
//! authority an agent could talk its way into.
//!
//! # Fail closed, with no flag to open it
//!
//! The shipped [`NoJoinCredential`] refuses to sign, so
//! [`UdsWakeSink::spawn`] refuses to open a socket it could not authenticate
//! on. This mirrors [`crate::wake_hub::identity::DenyAllVerifier`] on the hub
//! side: a switch that disables identity is a switch that eventually gets set
//! in production, so there isn't one.
//!
//! # Bounded, and never backpressure onto a notify
//!
//! [`crate::inbox_wake::InboxWakeSink::on_wake`] runs on the bus pump and only
//! ever performs an encode and a `try_send` into a BOUNDED channel — no
//! `.await`, no lock, no I/O (`CONCURRENCY-20`, `CONCURRENCY-22`). A full
//! channel, an absent hub or a broken socket costs a HINT and a counter, never
//! a committed notify. Reconnects back off exponentially to
//! [`super::BACKSTOP_POLL_MAX`] and are jittered, so a hub restart cannot
//! produce a synchronised reconnect blast across a fleet.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use bytes::{Bytes, BytesMut};
use rand_core::RngCore as _;
use tokio::io::AsyncWriteExt as _;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::mpsc;
use tokio_stream::StreamExt as _;
use tokio_util::codec::{Encoder as _, FramedRead};

use super::{BACKSTOP_POLL_MAX, SinkMetrics, build_substrate_wake, record_refusal};
use crate::identity::sentinels::WAKE_HUB_PRODUCER;
use crate::inbox_wake::{InboxEvent, InboxWakeSink};
use crate::wake_hub::codec::codec;
use crate::wake_hub::frame::{
    CTX_DECODING_HUB_FRAME, CTX_HUB_CLOSED, CTX_UNPARSEABLE_REFUSAL, DEBUG_FIELD_DELEGATION_BYTES,
    ErrorCode, Frame, HelloPayload, Kind, decode_error,
};
use crate::wake_hub::identity::{hello_transcript, topics_hash};
use crate::wake_hub::limits::{
    DEFAULT_HANDSHAKE_TIMEOUT_MS, DEFAULT_RECIPIENT_QUEUE_FRAMES, DEFAULT_RECONNECT_BASE_MS,
    DEFAULT_RECONNECT_JITTER_MS, HELLO_NONCE_BYTES, PUBKEY_BYTES, SIGNATURE_BYTES,
};

// ---------------------------------------------------------------------------
// Credential
// ---------------------------------------------------------------------------

/// Why a credential could not produce a handshake signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    /// No signing material is configured. The shipped default.
    NotConfigured,
    /// Material is present but signing failed.
    SigningFailed,
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConfigured => f.write_str(
                "no wake-hub join credential is configured; enrol the producer identity and \
                 mint an a2a-hub/join/v1 delegation for it",
            ),
            Self::SigningFailed => f.write_str("wake-hub join credential could not sign"),
        }
    }
}

impl std::error::Error for CredentialError {}

/// The public half of one signed handshake: everything the hub needs and
/// nothing secret.
#[derive(Clone, PartialEq, Eq)]
pub struct HelloCredential {
    /// The DELEGATED Ed25519 public key this session authenticates with.
    pub pubkey: [u8; PUBKEY_BYTES],
    /// Signature over the hub-issued hello transcript.
    pub signature: [u8; SIGNATURE_BYTES],
    /// The scoped `a2a-hub/join/v1` delegation binding the key to the
    /// enrolled principal (#3468).
    pub delegation: Bytes,
}

impl std::fmt::Debug for HelloCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Sizes only. A Debug line is a log line, and dumping handshake
        // material into one buys nothing an operator needs.
        f.debug_struct("HelloCredential")
            .field("pubkey_bytes", &self.pubkey.len())
            .field("signature_bytes", &self.signature.len())
            .field(DEBUG_FIELD_DELEGATION_BYTES, &self.delegation.len())
            .finish()
    }
}

/// Signs the forwarder's way onto the hub.
///
/// Held behind a trait so the shipped binary contains NO usable credential:
/// production wires one from enrolled key material, and tests supply their own,
/// exactly as [`crate::wake_hub::identity::HelloVerifier`] is arranged on the
/// hub side.
pub trait JoinCredential: Send + Sync + 'static {
    /// The agent id this credential authenticates as.
    ///
    /// [`UdsWakeSink::spawn`] refuses anything but
    /// [`WAKE_HUB_PRODUCER`], so a mis-wired credential cannot make the daemon
    /// join as some other agent.
    fn agent_id(&self) -> &str;

    /// Sign one hub-issued hello transcript.
    ///
    /// # Errors
    ///
    /// [`CredentialError`] when no material is configured or signing failed.
    /// Either way the forwarder closes the connection rather than continuing
    /// unauthenticated.
    fn sign_hello(&self, transcript: &[u8]) -> Result<HelloCredential, CredentialError>;
}

/// The shipped credential: refuses.
///
/// A daemon with no enrolled producer identity must not open a socket it cannot
/// authenticate on, so this makes [`UdsWakeSink::spawn`] fail at start-up with
/// an actionable message instead of silently running a forwarder that every
/// handshake rejects.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoJoinCredential;

impl JoinCredential for NoJoinCredential {
    fn agent_id(&self) -> &str {
        ""
    }

    fn sign_hello(&self, _transcript: &[u8]) -> Result<HelloCredential, CredentialError> {
        Err(CredentialError::NotConfigured)
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Operator-tunable forwarder parameters. Every default is bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdsSinkConfig {
    /// The hub's socket.
    pub socket_path: PathBuf,
    /// The hub's identifier, bound into the handshake transcript so a signature
    /// minted for one hub cannot be replayed at another.
    pub hub_id: String,
    /// Depth of the bounded hand-off channel, in frames. This is the ONLY
    /// buffer between a committed notify and the socket; when it is full a hint
    /// is dropped and counted rather than queued without bound.
    pub queue_frames: usize,
    /// Deadline for completing the handshake.
    pub handshake_timeout: Duration,
    /// First reconnect delay. Doubles per consecutive failure, capped at
    /// [`BACKSTOP_POLL_MAX`].
    pub reconnect_base: Duration,
    /// Random span added to every reconnect delay, so a hub restart does not
    /// produce a synchronised reconnect blast.
    pub reconnect_jitter: Duration,
}

impl UdsSinkConfig {
    /// Bounded defaults for a hub listening at `socket_path`.
    #[must_use]
    pub fn with_socket_path(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            hub_id: crate::wake_hub::DEFAULT_HUB_ID.to_owned(),
            queue_frames: DEFAULT_RECIPIENT_QUEUE_FRAMES,
            handshake_timeout: Duration::from_millis(DEFAULT_HANDSHAKE_TIMEOUT_MS),
            reconnect_base: Duration::from_millis(u64::from(DEFAULT_RECONNECT_BASE_MS)),
            reconnect_jitter: Duration::from_millis(u64::from(DEFAULT_RECONNECT_JITTER_MS)),
        }
    }
}

// ---------------------------------------------------------------------------
// The sink
// ---------------------------------------------------------------------------

/// Forwards bus wakes to a hub running in another process.
pub struct UdsWakeSink {
    tx: mpsc::Sender<Bytes>,
    metrics: Arc<SinkMetrics>,
}

impl std::fmt::Debug for UdsWakeSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdsWakeSink")
            .field("queued", &(self.tx.max_capacity() - self.tx.capacity()))
            .field("metrics", &self.metrics.snapshot())
            .finish()
    }
}

impl UdsWakeSink {
    fn from_parts(tx: mpsc::Sender<Bytes>, metrics: Arc<SinkMetrics>) -> Self {
        Self { tx, metrics }
    }

    /// This sink's live counters.
    #[must_use]
    pub fn metrics(&self) -> Arc<SinkMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Start the forwarder task and return the sink that feeds it.
    ///
    /// # Errors
    ///
    /// Refuses — before any socket is opened — when the credential is not the
    /// enrolled producer identity (including the shipped [`NoJoinCredential`],
    /// whose id is empty), when the hand-off channel would be unbounded or
    /// zero-depth, or when there is no Tokio runtime to host the forwarder.
    /// Every one of these is a case where starting anyway would mean a daemon
    /// that looks attached and wakes nobody.
    pub fn spawn(cfg: UdsSinkConfig, credential: Arc<dyn JoinCredential>) -> Result<Self> {
        if credential.agent_id() != WAKE_HUB_PRODUCER {
            bail!(
                "wake sink: refusing to start — the join credential authenticates as {:?}, \
                 but a substrate wake forwarder may only join as the reserved {WAKE_HUB_PRODUCER} \
                 identity. Enrol that principal and mint it an a2a-hub/join/v1 delegation \
                 (#3468); there is deliberately no flag that relaxes this.",
                credential.agent_id()
            );
        }
        if cfg.queue_frames == 0 {
            bail!("wake sink: refusing to start — the hand-off channel must have depth");
        }
        let handle = tokio::runtime::Handle::try_current().context(
            "wake sink: refusing to start — no Tokio runtime on this thread to host the \
             wake-hub forwarder",
        )?;

        let metrics = Arc::new(SinkMetrics::default());
        let (tx, rx) = mpsc::channel::<Bytes>(cfg.queue_frames);
        let task_metrics = Arc::clone(&metrics);
        handle.spawn(async move { forwarder_loop(cfg, credential, task_metrics, rx).await });
        Ok(Self::from_parts(tx, metrics))
    }
}

impl InboxWakeSink for UdsWakeSink {
    fn on_wake(&self, event: &InboxEvent) {
        self.metrics.wakes_seen();
        let wake = match build_substrate_wake(event) {
            Ok(wake) => wake,
            Err(refusal) => {
                record_refusal(&self.metrics, event.recipient_agent_id(), &refusal);
                return;
            }
        };
        if wake.shed {
            self.metrics.meta_shed();
        }
        // `try_send` never suspends: the bus pump must not be parked by a slow
        // or absent hub.
        match self.tx.try_send(wake.frame) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.metrics.dropped_transport_full();
                tracing::warn!(
                    recipient = %wake.recipient,
                    "wake sink: hand-off channel to the wake-hub is full; hint dropped — \
                     the recipient still finds the row on its backstop poll"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.metrics.dropped_hub_down();
                tracing::warn!(
                    recipient = %wake.recipient,
                    "wake sink: the wake-hub forwarder has stopped; hint dropped"
                );
            }
        }
    }

    fn on_lagged(&self, missed: u64) {
        self.metrics.bus_lagged(missed);
        tracing::warn!(
            missed,
            "wake sink: the wake bus dropped frames before this sink saw them; those \
             recipients learn of their mail on the next backstop poll, and the NEXT \
             wake they receive carries a higher seq_high_watermark so they can collapse \
             that wait to one catch-up inbox read"
        );
    }
}

/// Attach a separate-process hub to the process-wide wake bus.
///
/// # Errors
///
/// Every refusal in [`UdsWakeSink::spawn`], plus a refusal when a wake sink is
/// already installed on this process (never a silent swap — that would strand
/// frames in the old forwarder).
pub fn install_uds(
    cfg: UdsSinkConfig,
    credential: Arc<dyn JoinCredential>,
) -> Result<Arc<SinkMetrics>> {
    let sink = UdsWakeSink::spawn(cfg, credential)?;
    let metrics = sink.metrics();
    if !crate::inbox_wake::install_sink(Arc::new(sink)) {
        // Dropping the sink closes the hand-off channel, so the forwarder task
        // we just started shuts itself down rather than lingering.
        bail!(
            "wake sink: a wake sink is already installed on this process, or there is no \
             Tokio runtime; refusing to replace it"
        );
    }
    tracing::info!(
        "wake sink: wake-hub forwarder attached to the agent_notified bus; clients must \
         still poll their inbox at least every {BACKSTOP_POLL_MAX:?}"
    );
    Ok(metrics)
}

// ---------------------------------------------------------------------------
// Forwarder
// ---------------------------------------------------------------------------

/// Reconnect delay for the `attempt`-th consecutive failure (1-based),
/// exponential and capped at [`BACKSTOP_POLL_MAX`].
///
/// The cap is the backstop itself: waiting longer than the interval at which a
/// client polls anyway would buy nothing and only widen the window in which a
/// recovered hub sits idle.
#[must_use]
pub fn backoff_for(base: Duration, attempt: u32) -> Duration {
    let shift = attempt.saturating_sub(1).min(16);
    base.saturating_mul(1u32 << shift).min(BACKSTOP_POLL_MAX)
}

/// How long a connection must LAST before it is treated as healthy and the
/// reconnect ladder resets.
///
/// Resetting on every successful connect would turn a hub that accepts and
/// immediately drops into a reconnect hot loop; never resetting at all would
/// leave a long-lived daemon permanently at the cap after one long outage, so a
/// later hub restart would take a minute to notice instead of a quarter-second.
/// Requiring a session that actually did work gives both properties.
const HEALTHY_SESSION: Duration = Duration::from_secs(30);

/// A uniformly random delay in `0..=span`.
fn jitter(span: Duration) -> Duration {
    let span_ms = u32::try_from(span.as_millis()).unwrap_or(u32::MAX);
    if span_ms == 0 {
        return Duration::ZERO;
    }
    let draw = rand_core::OsRng.next_u32() % (span_ms.saturating_add(1));
    Duration::from_millis(u64::from(draw))
}

/// Connect, serve, back off, repeat — until the sink is dropped.
async fn forwarder_loop(
    cfg: UdsSinkConfig,
    credential: Arc<dyn JoinCredential>,
    metrics: Arc<SinkMetrics>,
    mut rx: mpsc::Receiver<Bytes>,
) {
    let mut attempt: u32 = 0;
    loop {
        let started = tokio::time::Instant::now();
        match connect_and_pump(&cfg, credential.as_ref(), &metrics, &mut rx).await {
            Ok(()) => {
                tracing::info!("wake sink: forwarder stopped because the sink was dropped");
                return;
            }
            Err(e) => {
                if let Some(refusal) =
                    e.downcast_ref::<crate::wake_client::dial::DialSecurityRefusal>()
                {
                    metrics.dial_security_refused();
                    tracing::error!(
                        socket = %cfg.socket_path.display(),
                        refusal = %refusal,
                        "wake sink: permanent security refusal from hub dial preflight; \
                         halting forwarder (fix socket/directory ownership or mode and restart)"
                    );
                    return;
                }
                if started.elapsed() >= HEALTHY_SESSION {
                    // This connection carried wakes for a while before it
                    // broke, so the ladder it inherited describes an outage
                    // that is over. Resetting only HERE — and not on every
                    // successful connect — is what keeps a hub that accepts
                    // and instantly drops from becoming a reconnect hot loop.
                    attempt = 0;
                }
                attempt = attempt.saturating_add(1);
                let wait = backoff_for(cfg.reconnect_base, attempt) + jitter(cfg.reconnect_jitter);
                tracing::warn!(
                    attempt,
                    wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "wake sink: wake-hub connection failed ({e}); retrying with jittered backoff"
                );
                tokio::time::sleep(wait).await;
            }
        }
        if rx.is_closed() {
            // The sink is gone, so nothing more will be produced and no amount
            // of further retrying can matter. Whatever is still queued degrades
            // to the recipients' backstop poll, which is exactly the contract
            // this plane advertises — and a forwarder that retried forever
            // against a dead producer would be an unbounded task in a
            // long-lived daemon.
            tracing::info!("wake sink: forwarder stopping; the sink was dropped");
            return;
        }
    }
}

/// One connection's lifetime. `Ok(())` means the SINK went away (a clean stop);
/// every other outcome is an error the caller backs off on.
async fn connect_and_pump(
    cfg: &UdsSinkConfig,
    credential: &dyn JoinCredential,
    metrics: &SinkMetrics,
    rx: &mut mpsc::Receiver<Bytes>,
) -> Result<()> {
    let stream = crate::wake_client::dial::dial_hub_socket(&cfg.socket_path).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = FramedRead::new(read_half, codec());
    handshake(cfg, credential, &mut reader, &mut write_half).await?;
    tracing::info!(
        socket = %cfg.socket_path.display(),
        "wake sink: authenticated to the wake-hub as {WAKE_HUB_PRODUCER}"
    );

    loop {
        tokio::select! {
            biased;
            incoming = reader.next() => {
                match incoming {
                    None => bail!(CTX_HUB_CLOSED),
                    // The codec refuses an over-ceiling length prefix BEFORE a
                    // byte of body is buffered, so an oversize declaration
                    // lands here rather than in an allocation.
                    Some(Err(e)) => bail!("framing error from the hub: {e}"),
                    Some(Ok(body)) => handle_hub_frame(&body, &mut write_half, metrics).await?,
                }
            }
            item = rx.recv() => {
                let Some(frame) = item else { return Ok(()) };
                if let Err(e) = write_framed(&mut write_half, frame).await {
                    metrics.dropped_hub_down();
                    return Err(e);
                }
                // #3641 — this counts a frame WRITTEN to the hub (bytes out),
                // not a confirmed delivery: the forwarder is fire-and-forget with
                // no ack, and a frame the hub later refuses moves a `dropped_*`
                // counter above. `delivered` is reserved for the in-process sink,
                // which has a real delivery outcome.
                metrics.written();
            }
        }
    }
}

/// The client half of the handshake.
async fn handshake(
    cfg: &UdsSinkConfig,
    credential: &dyn JoinCredential,
    reader: &mut FramedRead<
        tokio::net::unix::OwnedReadHalf,
        tokio_util::codec::LengthDelimitedCodec,
    >,
    write_half: &mut OwnedWriteHalf,
) -> Result<()> {
    let challenge = read_one(reader, cfg.handshake_timeout)
        .await
        .context("waiting for the hub's challenge")?;
    let nonce: [u8; HELLO_NONCE_BYTES] = match (
        challenge.kind == Kind::Hello,
        <[u8; HELLO_NONCE_BYTES]>::try_from(challenge.payload.as_ref()),
    ) {
        (true, Ok(nonce)) => nonce,
        _ => bail!(
            "the hub's first frame was {} ({} payload bytes), not a {HELLO_NONCE_BYTES}-byte \
             hello challenge",
            challenge.kind,
            challenge.payload.len()
        ),
    };

    // NO topics. A substrate wake is addressed directly to the recipient, so
    // the forwarder subscribes to nothing — there is no topic it could receive
    // another agent's wake on (the sink's own-inbox addressing rule, #3468).
    let topics: Vec<String> = Vec::new();
    let transcript = hello_transcript(
        &cfg.hub_id,
        &nonce,
        WAKE_HUB_PRODUCER,
        &topics_hash(&topics),
    );
    let credential = credential
        .sign_hello(&transcript)
        .context("signing the hub's hello transcript")?;
    let payload = HelloPayload {
        pubkey: credential.pubkey,
        signature: credential.signature,
        delegation: credential.delegation,
        topics,
    }
    .encode()
    .context("encoding the hello payload")?;
    let hello = Frame::new(Kind::Hello, WAKE_HUB_PRODUCER, "", payload)
        .encode()
        .context("encoding the hello frame")?;
    write_framed(write_half, hello).await?;

    let reply = read_one(reader, cfg.handshake_timeout)
        .await
        .context("waiting for the hub's welcome")?;
    match reply.kind {
        Kind::Welcome => Ok(()),
        Kind::Error => {
            let (code, reason) =
                decode_error(&reply.payload).unwrap_or((0, CTX_UNPARSEABLE_REFUSAL.to_owned()));
            bail!("the hub refused the handshake: {code} {reason}");
        }
        other => bail!("the hub answered the hello with {other}, not a welcome"),
    }
}

/// Frames the hub sends US. The forwarder consumes nothing but liveness and
/// refusals; it is a producer, not a recipient.
async fn handle_hub_frame(
    body: &[u8],
    write_half: &mut OwnedWriteHalf,
    metrics: &SinkMetrics,
) -> Result<()> {
    // A `Frame::decode` error stays FATAL: a hub whose FRAMING is corrupt cannot
    // be trusted, so the forwarder closes and reconnects, exactly as the SERVER
    // closes on this class (`wake_hub::conn::Conn::send_error` -> false ->
    // read-loop close, pinned by
    // `wake_hub_denied_3467::denied_a_malformed_frame_is_refused_and_closes_the_connection`).
    let frame = Frame::decode(body).context(CTX_DECODING_HUB_FRAME)?;
    match frame.kind {
        Kind::Ping => {
            let pong = Frame::new(Kind::Pong, WAKE_HUB_PRODUCER, frame.from, Bytes::new())
                .encode()
                .context("encoding a pong")?;
            write_framed(write_half, pong).await
        }
        Kind::Error => {
            let (code, reason) =
                decode_error(&frame.payload).unwrap_or((0, CTX_UNPARSEABLE_REFUSAL.to_owned()));
            // #3641 — classify by the ONE shared predicate the hub SERVER uses
            // (`ErrorCode::is_session_fatal`, rule s). A per-message refusal the
            // hub keeps the connection open for — `404 UnknownDestination` (a
            // notify to an agent the hub has never seen: THE #3641 trigger),
            // `429 RateLimited`, `507 Overflow`, `403 Forbidden`, `500 Internal`
            // — is COUNTED on its own drop cause (mirroring `in_process.rs`, so
            // the two sink shapes finally agree) and SKIPPED, keeping the
            // producer connection: tearing it down on one 404 collapsed
            // host-wide wakes to the backstop. A session-fatal code
            // (`400`/`401`/`409`/`413`) is terminal, and closing here mirrors
            // the server closing on exactly that set.
            if ErrorCode::wire_is_session_fatal(code) {
                bail!("the hub refused this session: {code} {reason}");
            }
            match ErrorCode::from_wire(code) {
                Some(ErrorCode::Overflow | ErrorCode::RateLimited) => metrics.dropped_overflow(),
                Some(ErrorCode::Internal) => metrics.dropped_hub_down(),
                // 404 UnknownDestination + 403 Forbidden: the hub refused this
                // destination. `dropped_unknown` mirrors `Delivery::DroppedUnknown`.
                _ => metrics.dropped_unknown(),
            }
            // rule ll — log only `code` and OUR OWN enum label, never `reason`:
            // `decode_error` UTF-8-validates the hub reason but does not
            // length- or control-character-screen it, so it is hub-authored
            // free text that must not reach this new log sink.
            tracing::debug!(
                code,
                refusal = ?ErrorCode::from_wire(code),
                "wake sink: the hub refused one frame per-message; the producer connection survives"
            );
            Ok(())
        }
        // Nothing else is meaningful to a producer. Ignore rather than close:
        // a future hub may send frames this version has no opinion about.
        _ => Ok(()),
    }
}

/// Read exactly one decoded frame, bounded by `timeout`.
async fn read_one(
    reader: &mut FramedRead<
        tokio::net::unix::OwnedReadHalf,
        tokio_util::codec::LengthDelimitedCodec,
    >,
    timeout: Duration,
) -> Result<Frame> {
    let Ok(next) = tokio::time::timeout(timeout, reader.next()).await else {
        bail!("timed out");
    };
    match next {
        None => bail!(CTX_HUB_CLOSED),
        Some(Err(e)) => bail!("framing error: {e}"),
        Some(Ok(body)) => Frame::decode(&body).context(CTX_DECODING_HUB_FRAME),
    }
}

/// `#9639` (`CONCURRENCY-23`) — upper bound on writing + flushing a single
/// framed message to the wake-hub UDS socket so a stalled peer / full kernel
/// send buffer cannot freeze the forwarder indefinitely.
const WRITE_DEADLINE: Duration =
    Duration::from_millis(crate::wake_hub::limits::DEFAULT_HANDSHAKE_TIMEOUT_MS);

/// Write one already-encoded frame body with the hub's own length prefix,
/// bounded by [`WRITE_DEADLINE`] (`#9639`).
async fn write_framed(write_half: &mut OwnedWriteHalf, body: Bytes) -> Result<()> {
    write_framed_with_deadline(write_half, body, WRITE_DEADLINE).await
}

async fn write_framed_with_deadline(
    write_half: &mut OwnedWriteHalf,
    body: Bytes,
    deadline: Duration,
) -> Result<()> {
    let mut out = BytesMut::with_capacity(body.len() + 4);
    codec()
        .encode(body, &mut out)
        .context("length-prefixing a frame")?;
    match tokio::time::timeout(deadline, async {
        write_half
            .write_all(&out)
            .await
            .context("writing to the hub")?;
        write_half.flush().await.context("flushing to the hub")?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    {
        Ok(res) => res,
        Err(_) => bail!("timed out writing frame to the hub"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wake_hub::frame::WakeMeta;
    use tokio_util::codec::Decoder as _;

    /// A credential that signs nothing but claims an identity, so the
    /// start-up refusals can be exercised without key material.
    struct NamedCredential(String);

    impl NamedCredential {
        fn new(id: &str) -> Arc<dyn JoinCredential> {
            Arc::new(Self(id.to_owned()))
        }
    }

    impl JoinCredential for NamedCredential {
        fn agent_id(&self) -> &str {
            &self.0
        }

        fn sign_hello(&self, _transcript: &[u8]) -> Result<HelloCredential, CredentialError> {
            Err(CredentialError::SigningFailed)
        }
    }

    fn event(recipient: &str) -> InboxEvent {
        InboxEvent::AgentNotified {
            seq: 900_011,
            recipient_agent_id: recipient.into(),
            correlation_id: "sha256:corr".into(),
            inbox_row_id: "row-11".into(),
            namespace: "_inbox/bob".into(),
            sender_agent_id: "ai:alice".into(),
            content_digest: format!("sha256:{}", "22".repeat(32)),
            notified_at: "2026-09-05T00:00:00Z".into(),
            recipient_seq: 11,
        }
    }

    fn sink_with_depth(depth: usize) -> (UdsWakeSink, mpsc::Receiver<Bytes>) {
        let (tx, rx) = mpsc::channel(depth);
        (
            UdsWakeSink::from_parts(tx, Arc::new(SinkMetrics::default())),
            rx,
        )
    }

    /// DENIED: the shipped credential refuses to sign, and the sink refuses to
    /// open a socket it could not authenticate on.
    #[tokio::test]
    async fn the_shipped_credential_refuses_and_the_sink_refuses_to_start_3469() {
        assert_eq!(
            NoJoinCredential.sign_hello(b"transcript"),
            Err(CredentialError::NotConfigured)
        );
        let err = UdsWakeSink::spawn(
            UdsSinkConfig::with_socket_path(PathBuf::from("/tmp/never-opened-3469.sock")),
            Arc::new(NoJoinCredential),
        )
        .expect_err("must refuse to start");
        assert!(format!("{err}").contains(WAKE_HUB_PRODUCER), "{err}");
    }

    /// DENIED: a credential for ANY other identity is refused at start-up, so
    /// the daemon can never join the hub as an agent.
    #[tokio::test]
    async fn a_credential_for_another_identity_is_refused_at_startup_3469() {
        for claimed in ["ai:alice", "daemon", ""] {
            let err = UdsWakeSink::spawn(
                UdsSinkConfig::with_socket_path(PathBuf::from("/tmp/never-opened-3469.sock")),
                NamedCredential::new(claimed),
            )
            .expect_err("must refuse to start");
            assert!(format!("{err}").contains("may only join as"), "{err}");
        }
    }

    /// A zero-depth hand-off channel would mean an unbounded or blocking
    /// hand-off; refused.
    #[tokio::test]
    async fn a_zero_depth_handoff_is_refused_3469() {
        let mut cfg = UdsSinkConfig::with_socket_path(PathBuf::from("/tmp/never-opened-3469.sock"));
        cfg.queue_frames = 0;
        let err =
            UdsWakeSink::spawn(cfg, NamedCredential::new(WAKE_HUB_PRODUCER)).expect_err("refuse");
        assert!(format!("{err}").contains("depth"), "{err}");
    }

    /// ALLOWED: what the sink queues is a hub-legal `wake` frame, byte-identical
    /// to what the hub's own codec decodes.
    #[tokio::test]
    async fn what_is_queued_is_exactly_what_the_hub_codec_decodes_3469() {
        let (sink, mut rx) = sink_with_depth(4);
        sink.on_wake(&event("bob"));
        let body = rx.try_recv().expect("one queued frame");

        // Round-trip through the hub's own length-delimited codec.
        let mut wire = BytesMut::new();
        codec().encode(body.clone(), &mut wire).expect("encode");
        let decoded_body = codec()
            .decode(&mut wire)
            .expect("decode")
            .expect("one frame");
        assert_eq!(decoded_body, body);

        let frame = Frame::decode(&decoded_body).expect("frame");
        assert_eq!(frame.kind, Kind::Wake);
        assert_eq!(frame.from, WAKE_HUB_PRODUCER);
        assert_eq!(frame.to, "bob");
        let meta = WakeMeta::decode(&frame.payload).expect("meta");
        assert_eq!(meta.inbox_row_id, "row-11");
        assert_eq!(meta.seq_high_watermark, 11);
    }

    /// DENIED: a full hand-off channel drops and counts; it never blocks the
    /// bus pump and never fails the committed notify.
    #[tokio::test]
    async fn a_full_handoff_channel_drops_and_counts_3469() {
        let (sink, _rx) = sink_with_depth(1);
        sink.on_wake(&event("bob"));
        sink.on_wake(&event("bob"));
        let s = sink.metrics().snapshot();
        assert_eq!(s.wakes_seen, 2);
        assert_eq!(s.dropped_transport_full, 1);
        assert_eq!(s.total_dropped(), 1);
    }

    /// DENIED: a stopped forwarder drops and counts on its own line, so "the
    /// hub went away" never looks like "the fleet went quiet".
    #[tokio::test]
    async fn a_closed_forwarder_drops_on_its_own_counter_3469() {
        let (sink, rx) = sink_with_depth(4);
        drop(rx);
        sink.on_wake(&event("bob"));
        assert_eq!(sink.metrics().snapshot().dropped_hub_down, 1);
    }

    /// DENIED: an unaddressable recipient never reaches the transport.
    #[tokio::test]
    async fn an_unaddressable_recipient_never_reaches_the_transport_3469() {
        let (sink, mut rx) = sink_with_depth(4);
        sink.on_wake(&event("#_inbox/bob"));
        assert!(rx.try_recv().is_err(), "a topic must never be forwarded");
        assert_eq!(sink.metrics().snapshot().dropped_unaddressable, 1);
    }

    #[tokio::test]
    async fn bus_lag_is_counted_not_swallowed_3469() {
        let (sink, _rx) = sink_with_depth(4);
        sink.on_lagged(4);
        assert_eq!(sink.metrics().snapshot().bus_lagged, 4);
    }

    #[test]
    fn reconnect_backoff_is_exponential_and_capped_at_the_backstop_3469() {
        let base = Duration::from_millis(250);
        assert_eq!(backoff_for(base, 1), base);
        assert_eq!(backoff_for(base, 2), Duration::from_millis(500));
        assert_eq!(backoff_for(base, 3), Duration::from_secs(1));
        // Never longer than the interval the client polls at anyway.
        assert_eq!(backoff_for(base, 30), BACKSTOP_POLL_MAX);
        assert!(backoff_for(Duration::from_secs(3600), 1) <= BACKSTOP_POLL_MAX);
    }

    #[test]
    fn the_healthy_session_threshold_sits_inside_the_backstop_3469() {
        assert!(HEALTHY_SESSION > Duration::ZERO);
        assert!(
            HEALTHY_SESSION < BACKSTOP_POLL_MAX,
            "a session that outlasts the backstop poll is not the bar for 'healthy'; \
             the ladder would then never reset in the case it exists for"
        );
    }

    #[test]
    fn reconnect_jitter_is_bounded_and_not_constant_3469() {
        let span = Duration::from_millis(750);
        let draws: Vec<Duration> = (0..64).map(|_| jitter(span)).collect();
        assert!(draws.iter().all(|d| *d <= span), "jitter must stay in span");
        assert!(
            draws.iter().any(|d| *d != draws[0]),
            "a constant 'jitter' would leave a fleet reconnecting in lockstep"
        );
        assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn defaults_are_bounded_3469() {
        let cfg = UdsSinkConfig::with_socket_path(PathBuf::from("/tmp/x.sock"));
        assert!(cfg.queue_frames > 0);
        assert!(cfg.handshake_timeout > Duration::ZERO);
        assert!(cfg.reconnect_jitter > Duration::ZERO, "must be jittered");
        assert_eq!(cfg.hub_id, crate::wake_hub::DEFAULT_HUB_ID);
    }

    #[test]
    fn credential_debug_renders_sizes_not_material_3469() {
        let rendered = format!(
            "{:?}",
            HelloCredential {
                pubkey: [7u8; PUBKEY_BYTES],
                signature: [8u8; SIGNATURE_BYTES],
                delegation: Bytes::from_static(b"WIRE-MATERIAL-3469"),
            }
        );
        assert!(rendered.contains("pubkey_bytes"), "{rendered}");
        assert!(!rendered.contains("WIRE-MATERIAL-3469"), "{rendered}");
    }

    // ---------------------------------------------------------------------
    // #9638 — the forwarder verifies the socket before it sends a frame.
    // ---------------------------------------------------------------------

    /// What one dial attempt against a socket in a given posture did.
    struct DialOutcome9638 {
        /// The error `connect_and_pump` ended with (it never returns `Ok`
        /// here: the "hub" accepts and drops, or is never reached).
        error: String,
        /// Connections the listener accepted: nonzero means a connection (and
        /// so a handshake frame) reached a socket the preflight should refuse.
        accepted: usize,
        /// The socket path, for building the exact expected text.
        socket: PathBuf,
    }

    /// Bind a hub-shaped socket in a `dir_mode` directory at `socket_mode`,
    /// accept-and-drop every connection, and dial it with `connect_and_pump`.
    async fn dial_posture_9638(dir_mode: u32, socket_mode: u32) -> DialOutcome9638 {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod dir 0700 to bind");
        let socket = dir.path().join("h9638.sock");
        let listener = tokio::net::UnixListener::bind(&socket).expect("bind");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(socket_mode))
            .expect("chmod socket");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(dir_mode))
            .expect("chmod dir");
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let acceptor = tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(conn);
            }
        });

        let cfg = UdsSinkConfig::with_socket_path(socket.clone());
        let credential = NamedCredential::new(WAKE_HUB_PRODUCER);
        let metrics = SinkMetrics::default();
        let (_tx, mut rx) = mpsc::channel::<Bytes>(4);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            connect_and_pump(&cfg, credential.as_ref(), &metrics, &mut rx),
        )
        .await
        .expect("the dial attempt must end within the bound");
        tokio::time::sleep(Duration::from_millis(100)).await;
        acceptor.abort();
        // Restore so the tempdir can be removed.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("restore");
        DialOutcome9638 {
            error: format!("{:#}", result.expect_err("the attempt never succeeds")),
            accepted: accepted.load(std::sync::atomic::Ordering::SeqCst),
            socket,
        }
    }

    /// DENIED: a world-writable socket is refused with the named error, and no
    /// connection (so no handshake byte) reaches it.
    #[tokio::test]
    async fn the_sink_refuses_a_world_writable_socket_and_sends_nothing_9638() {
        let out = dial_posture_9638(0o700, 0o666).await;
        assert_eq!(
            out.error,
            format!(
                "{} is mode 0666; a wake-hub socket must be 0600",
                out.socket.display()
            )
        );
        assert_eq!(out.accepted, 0, "no connection may reach the socket");
    }

    /// DENIED: a group-writable socket.
    #[tokio::test]
    async fn the_sink_refuses_a_group_writable_socket_and_sends_nothing_9638() {
        let out = dial_posture_9638(0o700, 0o620).await;
        assert_eq!(
            out.error,
            format!(
                "{} is mode 0620; a wake-hub socket must be 0600",
                out.socket.display()
            )
        );
        assert_eq!(out.accepted, 0, "no connection may reach the socket");
    }

    /// DENIED: a socket in a directory other users can write to (they could
    /// replace the socket between the check and the dial).
    #[tokio::test]
    async fn the_sink_refuses_a_group_writable_directory_and_sends_nothing_9638() {
        let out = dial_posture_9638(0o775, 0o600).await;
        let dir = out.socket.parent().expect("parent").display().to_string();
        assert_eq!(
            out.error,
            format!(
                "{dir} is mode 0775; the wake-hub socket directory must be 0700. Another local \
                 user could otherwise replace the socket and take this listener's handshake."
            )
        );
        assert_eq!(out.accepted, 0, "no connection may reach the socket");
    }

    /// ALLOWED: the standard posture (0600 socket in a 0700 directory) still
    /// connects, so the refusals above are not a blanket failure.
    #[tokio::test]
    async fn the_sink_still_connects_to_an_owner_only_socket_9638() {
        let out = dial_posture_9638(0o700, 0o600).await;
        assert_eq!(out.accepted, 1, "the standard posture is dialled");
    }

    /// M1 (#9638): a permanent security refusal (e.g., group-writable socket
    /// 0660) halts `forwarder_loop` immediately instead of retrying forever and
    /// increments `metrics.dial_security_refused`.
    #[tokio::test]
    async fn forwarder_halts_and_counts_on_permanent_security_refusal_9638() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod dir");
        let socket = dir.path().join("refused-9638.sock");
        let _listener = tokio::net::UnixListener::bind(&socket).expect("bind");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))
            .expect("chmod socket 0660");
        let mut cfg = UdsSinkConfig::with_socket_path(socket);
        cfg.reconnect_base = Duration::from_secs(60);
        cfg.reconnect_jitter = Duration::ZERO;
        let metrics = Arc::new(SinkMetrics::default());
        let (_tx, rx) = mpsc::channel(4);
        let cred: Arc<dyn JoinCredential> = Arc::new(NoJoinCredential);
        tokio::time::timeout(
            Duration::from_secs(5),
            forwarder_loop(cfg, cred, Arc::clone(&metrics), rx),
        )
        .await
        .expect("forwarder_loop must halt immediately on DialSecurityRefusal, not retry");
        assert_eq!(
            metrics.snapshot().dial_security_refused,
            1,
            "permanent security refusal must be counted on SinkMetrics"
        );
    }

    /// `#9639` (`CONCURRENCY-23`): `write_framed_with_deadline` must time out
    /// cleanly instead of hanging forever when the peer stops draining and the
    /// UDS kernel send buffer fills up.
    #[tokio::test]
    async fn write_framed_times_out_when_peer_stalls_9639() {
        let (client, _stalled_peer) =
            tokio::net::UnixStream::pair().expect("create unix stream pair");
        let (_r, mut w) = client.into_split();
        let payload = Bytes::from(vec![b'x'; crate::wake_hub::limits::MAX_FRAME_BYTES]);
        let mut timed_out = false;
        for _ in 0..4096 {
            if let Err(err) =
                write_framed_with_deadline(&mut w, payload.clone(), Duration::from_millis(25)).await
            {
                assert!(
                    err.to_string().contains("timed out"),
                    "expected timeout error; got: {err}"
                );
                timed_out = true;
                break;
            }
        }
        assert!(
            timed_out,
            "#9639: stalled UDS peer must trigger write_framed deadline timeout"
        );
    }
}

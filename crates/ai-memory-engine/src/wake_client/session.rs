// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3470 — one wake-listener session on the hub's Unix domain socket.
//!
//! # An ordinary client, deliberately
//!
//! Exactly like the #3469 forwarder, this speaks the hub's public protocol and
//! nothing else: the hub opens with a challenge, the listener answers with a
//! signed `hello`, and every frame in both directions goes through the same
//! [`crate::wake_hub::codec`] under the same
//! [`crate::wake_hub::limits::MAX_FRAME_BYTES`] ceiling. There is no
//! privileged side channel; the hub applies its peer-credential gate, its
//! identity verifier, its token buckets and its queue bounds to a listener
//! exactly as it does to any peer.
//!
//! # No topics
//!
//! The listener asserts an EMPTY topic list. A substrate wake is addressed
//! directly to the recipient and the hub's route table is keyed by the
//! identity the hello authenticated, so this session can only ever be handed
//! wakes for its own inbox — the own-inbox scope #3468's verifier grants.
//! Subscribing to a topic would be asking for wakes the delegation does not
//! cover.
//!
//! # The socket is checked the way the hub checks it
//!
//! Before connecting, the path is required to be a socket owned by the caller
//! with no group or other bits, inside an owner-only directory — the mirror of
//! [`crate::wake_hub::startup::prepare_socket_path`] on the listening side. A
//! listener that dialled a socket some other local user could have created
//! would be handing its handshake to whoever won that race.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use bytes::{Bytes, BytesMut};
use tokio::io::AsyncWriteExt as _;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio_stream::StreamExt as _;
use tokio_util::codec::{Encoder as _, FramedRead, LengthDelimitedCodec};

use super::ClientMetrics;
use super::bundle::HubJoinBundle;
use crate::wake_hub::codec::codec;
use crate::wake_hub::frame::{
    CTX_DECODING_HUB_FRAME, CTX_HUB_CLOSED, CTX_UNPARSEABLE_REFUSAL, ErrorCode, Frame,
    HelloPayload, Kind, WakeMeta, WelcomePayload, decode_error, decode_topics, encode_topics,
};
use crate::wake_hub::identity::{hello_transcript, topics_hash};
use crate::wake_hub::limits::{DEFAULT_HANDSHAKE_TIMEOUT_MS, HELLO_NONCE_BYTES};
use crate::wake_hub::startup::{SOCKET_DIR_MODE, SOCKET_MODE, current_euid};

/// Everything one session needs, and nothing about what to do with a wake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// The hub's socket.
    pub socket_path: PathBuf,
    /// The hub's identifier, bound into the handshake transcript so a
    /// signature minted for one hub cannot be replayed at another.
    pub hub_id: String,
    /// Deadline for completing the handshake.
    pub handshake_timeout: Duration,
}

impl SessionConfig {
    /// Bounded defaults for a hub listening at `socket_path`.
    #[must_use]
    pub fn new(socket_path: PathBuf, hub_id: impl Into<String>) -> Self {
        Self {
            socket_path,
            hub_id: hub_id.into(),
            handshake_timeout: Duration::from_millis(DEFAULT_HANDSHAKE_TIMEOUT_MS),
        }
    }
}

/// What one poll of a live session produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// A wake hint addressed to this listener.
    Wake(Box<WakeMeta>),
    /// v1.0.0 #3532 — the hub ACKNOWLEDGED a subscription change: it holds
    /// (or, for an `unsubscribe`, has dropped) exactly these topics for this
    /// session, and it applied that change BEFORE minting this frame. A
    /// caller waiting for its subscription to go live waits for this, never
    /// for a timer.
    ///
    /// It is an EVENT and not the return value of
    /// [`Session::send_subscribe`] on purpose: a wake for a topic that was
    /// already live can legitimately arrive between the request and its ack,
    /// and a blocking `subscribe()` that read frames itself would have to
    /// swallow or buffer that wake. Surfacing both through the one ordered
    /// event stream means nothing is lost and nothing is reordered.
    Subscribed(Vec<String>),
    /// A frame this version has no opinion about (liveness already answered).
    /// Surfaced rather than swallowed so the caller can keep its own idle
    /// accounting honest.
    Idle,
}

/// A live, authenticated session.
pub struct Session {
    reader: FramedRead<OwnedReadHalf, LengthDelimitedCodec>,
    writer: OwnedWriteHalf,
    agent_id: String,
    welcome: WelcomePayload,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("agent_id", &self.agent_id)
            .field("welcome", &self.welcome)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// What the hub told this session at admission.
    #[must_use]
    pub const fn welcome(&self) -> &WelcomePayload {
        &self.welcome
    }

    /// Read the next event, answering liveness in place.
    ///
    /// # Errors
    ///
    /// Any framing failure, an `error` frame from the hub (terminal for this
    /// session), or EOF. Every one of them ends the session and the caller
    /// backs off; none of them can lose a durable row, because the row is
    /// already committed and the backstop poll still finds it.
    pub async fn next_event(&mut self, metrics: &ClientMetrics) -> Result<SessionEvent> {
        let Some(next) = self.reader.next().await else {
            bail!(CTX_HUB_CLOSED);
        };
        let body = next.context("framing error from the hub")?;
        let frame = Frame::decode(&body).context(CTX_DECODING_HUB_FRAME)?;
        match frame.kind {
            Kind::Wake => {
                // A `Frame::decode` error above stays FATAL (the `?`): a hub whose
                // FRAMING is corrupt cannot be trusted, so the client closes and
                // reconnects exactly as the SERVER closes on this class
                // (`wake_hub::conn::Conn::send_error` -> false -> read-loop close,
                // pinned by
                // `wake_hub_denied_3467::denied_a_malformed_frame_is_refused_and_closes_the_connection`);
                // the welcome's `pending_count` makes a reconnect lose no wake.
                // A WakeMeta payload that will not decode is the DIFFERENT class:
                // the hub framed a WHOLE `Kind::Wake` frame correctly and relayed
                // PEER-authored content whose metadata is malformed. That is one
                // bad message from a peer, not a broken hub — skip this wake
                // (count it; #2444: a degrade is never silent) and keep the
                // session so the next well-formed wake still arrives. Nothing is
                // rendered, so the #3642 hostile-content property holds.
                let meta = match WakeMeta::decode(&frame.payload) {
                    Ok(m) => m,
                    Err(e) => {
                        metrics.malformed_frame_skipped();
                        tracing::debug!(error = %e, "wake listener: skipping a wake whose peer-authored metadata will not decode; the session survives");
                        return Ok(SessionEvent::Idle);
                    }
                };
                Ok(SessionEvent::Wake(Box::new(meta)))
            }
            Kind::Ping => {
                let pong = Frame::new(Kind::Pong, self.agent_id.clone(), frame.from, Bytes::new())
                    .encode()
                    .context("encoding a pong")?;
                write_framed(&mut self.writer, pong).await?;
                Ok(SessionEvent::Idle)
            }
            // #3532 — the hub echoes an APPLIED subscription change back. An
            // ack that does not decode is reported as `Idle`, never as a
            // failure: the subscription itself is a routing hint, and dropping
            // a live session over an unreadable acknowledgement would trade a
            // durable-row-safe hint for an outage. It stays UNACKNOWLEDGED, so
            // a caller waiting on liveness keeps waiting rather than being
            // told a lie.
            Kind::Subscribe | Kind::Unsubscribe => {
                Ok(decode_topics(&frame.payload)
                    .map_or(SessionEvent::Idle, SessionEvent::Subscribed))
            }
            Kind::Error => {
                let (code, reason) =
                    decode_error(&frame.payload).unwrap_or((0, CTX_UNPARSEABLE_REFUSAL.to_owned()));
                // #3641 — the listener renders the SAME predicate the forwarder
                // and the server do (rule s, `ErrorCode::is_session_fatal`): a
                // session-fatal code (400/401/409/413, or an unknown/unparseable
                // one) ends the session; a per-message refusal the hub keeps the
                // session open for (403/404/429/507/500) is counted and SKIPPED,
                // so one per-frame error — e.g. a refused subscribe on ONE topic
                // — does not tear the whole listener down.
                if ErrorCode::wire_is_session_fatal(code) {
                    bail!("the hub refused this session: {code} {reason}");
                }
                metrics.refused_frame_skipped();
                tracing::debug!(
                    code,
                    refusal = ?ErrorCode::from_wire(code),
                    "wake listener: the hub refused one message per-message; the session survives"
                );
                Ok(SessionEvent::Idle)
            }
            // A future hub may send frames this version has no opinion about.
            // Ignore rather than close: a listener that dropped its session
            // over an unknown frame would trade wake latency for nothing.
            _ => Ok(SessionEvent::Idle),
        }
    }

    /// Ask the hub to add `topics` to this session's subscription set
    /// (v1.0.0 #3532).
    ///
    /// This only WRITES. The subscription is not live when this returns — it
    /// is live once [`Session::next_event`] yields
    /// [`SessionEvent::Subscribed`] naming these topics, which the hub emits
    /// only after its router already holds them. A caller that treats the
    /// write as liveness reintroduces exactly the race #3532 closed: a peer's
    /// topic wake in that window fans out to nobody.
    ///
    /// # Errors
    ///
    /// An invalid or over-count topic list, an encoding failure, or a write
    /// failure. None of them can lose a durable row: the inbox is the truth
    /// and the backstop poll still finds it.
    pub async fn send_subscribe(&mut self, topics: &[String]) -> Result<()> {
        self.send_subscription(Kind::Subscribe, topics).await
    }

    /// Ask the hub to drop `topics` from this session's subscription set.
    ///
    /// Acknowledged the same way as [`Session::send_subscribe`]: the removal
    /// has taken effect once the matching [`SessionEvent::Subscribed`]
    /// arrives, and not before.
    ///
    /// # Errors
    ///
    /// As [`Session::send_subscribe`].
    pub async fn send_unsubscribe(&mut self, topics: &[String]) -> Result<()> {
        self.send_subscription(Kind::Unsubscribe, topics).await
    }

    async fn send_subscription(&mut self, kind: Kind, topics: &[String]) -> Result<()> {
        let payload = encode_topics(topics).context("encoding the topic list")?;
        let body = Frame::new(kind, self.agent_id.clone(), "", payload)
            .encode()
            .with_context(|| format!("encoding a {kind} frame"))?;
        write_framed(&mut self.writer, body).await
    }
}

/// Connect, handshake, and return the live session.
///
/// # Errors
///
/// The socket preflight, any connect or I/O failure, a handshake timeout, or a
/// refusal from the hub. Every one is a case where continuing would mean a
/// listener that looks attached and is woken by nobody.
pub async fn connect(cfg: &SessionConfig, bundle: &HubJoinBundle) -> Result<Session> {
    let stream = super::dial::dial_hub_socket(&cfg.socket_path).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = FramedRead::new(read_half, codec());
    let welcome = handshake(cfg, bundle, &mut reader, &mut write_half).await?;
    Ok(Session {
        reader,
        writer: write_half,
        agent_id: bundle.agent_id().to_owned(),
        welcome,
    })
}

/// The client half of the handshake: challenge in, signed hello out, welcome
/// back — and the welcome is VERIFIED, not assumed.
async fn handshake(
    cfg: &SessionConfig,
    bundle: &HubJoinBundle,
    reader: &mut FramedRead<OwnedReadHalf, LengthDelimitedCodec>,
    write_half: &mut OwnedWriteHalf,
) -> Result<WelcomePayload> {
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

    // NO topics: own-inbox only (#3468). See the module docs.
    let topics: Vec<String> = Vec::new();
    let transcript = hello_transcript(
        &cfg.hub_id,
        &nonce,
        bundle.agent_id(),
        &topics_hash(&topics),
    );
    let signed = bundle.sign_hello(&transcript);
    let payload = HelloPayload {
        pubkey: signed.pubkey,
        signature: signed.signature,
        delegation: signed.delegation,
        topics,
    }
    .encode()
    .context("encoding the hello payload")?;
    let hello = Frame::new(Kind::Hello, bundle.agent_id(), "", payload)
        .encode()
        .context("encoding the hello frame")?;
    write_framed(write_half, hello).await?;

    let reply = read_one(reader, cfg.handshake_timeout)
        .await
        .context("waiting for the hub's welcome")?;
    match reply.kind {
        Kind::Welcome => WelcomePayload::decode(&reply.payload).map_err(|e| {
            // A welcome we cannot parse is not a welcome. Refusing here keeps
            // the listener from running against a peer whose admission it
            // never actually read.
            anyhow::anyhow!("the hub's welcome did not decode ({e})")
        }),
        Kind::Error => {
            let (code, reason) =
                decode_error(&reply.payload).unwrap_or((0, CTX_UNPARSEABLE_REFUSAL.to_owned()));
            bail!("the hub refused the handshake: {code} {reason}");
        }
        other => bail!("the hub answered the hello with {other}, not a welcome"),
    }
}

/// Read exactly one decoded frame, bounded by `timeout`.
async fn read_one(
    reader: &mut FramedRead<OwnedReadHalf, LengthDelimitedCodec>,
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
/// framed message to the wake-hub UDS socket so a stalled hub cannot freeze
/// the client session indefinitely.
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

/// Refuse to dial a socket this host does not keep private.
///
/// The mirror of the hub's own bind-time posture: an owner-only directory
/// (`0700`) holding an owner-only socket (`0600`), both owned by the caller.
///
/// # Errors
///
/// When the path is missing, is not a socket, is a symlink, is owned by
/// another uid, or carries any group/other permission bit — on the socket or
/// on its parent directory.
pub fn assert_socket_is_owner_only(path: &Path) -> Result<()> {
    assert_socket_is_owned_by(path, current_euid())
}

/// [`assert_socket_is_owner_only`] with the expected owner passed in, so a
/// test can name a uid the caller is not (the wrong-owner case needs no root).
///
/// # Errors
///
/// As [`assert_socket_is_owner_only`], with `euid` as the expected owner.
pub(crate) fn assert_socket_is_owned_by(path: &Path, euid: u32) -> Result<()> {
    use std::os::unix::fs::FileTypeExt as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let dir = std::fs::metadata(parent).with_context(|| {
            format!(
                "cannot stat {} — the wake-hub socket directory must exist and be owner-only \
                 ({SOCKET_DIR_MODE:04o})",
                parent.display()
            )
        })?;
        if dir.uid() != euid {
            return Err(anyhow::Error::new(super::dial::DialSecurityRefusal(
                format!(
                    "{} is owned by uid {}, not by the caller (uid {euid}); refusing to dial a \
                     wake-hub socket in a directory this user does not own",
                    parent.display(),
                    dir.uid()
                ),
            )));
        }
        if dir.permissions().mode() & 0o077 != 0 {
            return Err(anyhow::Error::new(super::dial::DialSecurityRefusal(
                format!(
                    "{} is mode {:04o}; the wake-hub socket directory must be {SOCKET_DIR_MODE:04o}. \
                     Another local user could otherwise replace the socket and take this listener's \
                     handshake.",
                    parent.display(),
                    dir.permissions().mode() & 0o7777
                ),
            )));
        }
    }

    let meta = std::fs::symlink_metadata(path).with_context(|| {
        format!(
            "no wake-hub socket at {}. Start one with `ai-memory wake-hub`, or point \
             --socket at the running hub.",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(anyhow::Error::new(super::dial::DialSecurityRefusal(
            format!(
                "{} is a symlink; a socket reached through a link is a socket whose ownership was \
                 checked on the wrong path",
                path.display()
            ),
        )));
    }
    if !meta.file_type().is_socket() {
        return Err(anyhow::Error::new(super::dial::DialSecurityRefusal(
            format!("{} is not a socket", path.display()),
        )));
    }
    if meta.uid() != euid {
        return Err(anyhow::Error::new(super::dial::DialSecurityRefusal(
            format!(
                "{} is owned by uid {}, not by the caller (uid {euid}); refusing to hand a \
                 handshake to another user's socket",
                path.display(),
                meta.uid()
            ),
        )));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(anyhow::Error::new(super::dial::DialSecurityRefusal(
            format!(
                "{} is mode {:04o}; a wake-hub socket must be {SOCKET_MODE:04o}",
                path.display(),
                meta.permissions().mode() & 0o7777
            ),
        )));
    }
    Ok(())
}

#[cfg(test)]
mod session_tests;

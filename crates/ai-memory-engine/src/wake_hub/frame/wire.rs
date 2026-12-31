// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Wire vocabulary for `wake-hub` frames: error codes, frame kinds, shared
//! peer-facing wording constants, and frame validation errors.

use std::fmt;

use crate::wake_hub::limits::{
    FRAME_HEADER_BYTES, MAX_DELEGATION_WIRE_BYTES, MAX_FRAME_BYTES, MAX_ID_BYTES,
    MAX_LIVENESS_PAYLOAD_BYTES, MAX_PAYLOAD_BYTES, MAX_WAKE_META_BYTES,
};

// ---------------------------------------------------------------------------
// Error codes
// ---------------------------------------------------------------------------

/// Wire error code carried in an `error` frame payload. Mirrors the HTTP
/// vocabulary the rest of ai-memory already speaks so an operator reading a hub
/// log and an API log sees one numbering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ErrorCode {
    /// Malformed frame: bad magic, bad version, reserved byte set, bad lengths.
    Malformed,
    /// Not authenticated, or the hello was refused.
    Unauthorized,
    /// Authenticated, but the frame is not permitted — notably a `from` that is
    /// not the identity bound at hello (a forged sender).
    Forbidden,
    /// No such destination agent, and none is known to the hub.
    UnknownDestination,
    /// A second session claimed this agent id; this session is being replaced.
    Replaced,
    /// Frame exceeded a length bound.
    TooLarge,
    /// The connection's token bucket is empty.
    RateLimited,
    /// The hub hit an internal error handling the frame.
    Internal,
    /// A queue (per-recipient, or the hub-wide egress budget) is full.
    Overflow,
}

impl ErrorCode {
    /// Numeric wire value.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Malformed => 400,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
            Self::UnknownDestination => 404,
            Self::Replaced => 409,
            Self::TooLarge => 413,
            Self::RateLimited => 429,
            Self::Internal => 500,
            Self::Overflow => 507,
        }
    }

    /// Whether receiving this error code on an ESTABLISHED session means the
    /// SESSION is over (close + reconnect) rather than ONE message being
    /// refused (skip + keep reading).
    ///
    /// This is the ONE predicate the whole wake plane classifies by (rule s:
    /// one predicate, two renderers). FOR AN ESTABLISHED SESSION the hub SERVER
    /// renders it in `wake_hub::conn`'s `send_error`, which stops reading a
    /// connection exactly for the fatal set; every CLIENT renders it in reverse —
    /// a fatal code ends the session, a non-fatal one is a per-message refusal
    /// the hub keeps the session open for (`403 Forbidden`, `404
    /// UnknownDestination`, `429 RateLimited`, `500 Internal`, `507 Overflow`).
    /// The two renderings are pinned to agree over every variant (`tests` below).
    ///
    /// ADMISSION EXCEPTION: during the HELLO handshake `Conn::admit` closes on
    /// some codes this predicate calls non-fatal — e.g. `403 Forbidden` for too
    /// many topics — because the SESSION was never established. That is not a
    /// contradiction: a client only reaches a `Kind::Error` through `next_event`
    /// AFTER the welcome, so on a non-fatal code it skips the message and keeps
    /// reading; if the hub then closes the stream on its own (its choice on, say,
    /// a refused subscribe), the client sees EOF next and reconnects — the same
    /// correct outcome reached by a different route, and never a rendered wake.
    ///
    /// `Replaced` (409) is fatal by classification: the server never
    /// `send_error`s it (a displacement is delivered on the prior session's
    /// egress handle and that session is then closed), but a client that
    /// receives it has been superseded and its session is done.
    #[must_use]
    pub const fn is_session_fatal(self) -> bool {
        matches!(
            self,
            Self::Malformed | Self::Unauthorized | Self::TooLarge | Self::Replaced
        )
    }

    /// Every variant, so the client/server predicate table can iterate them all.
    /// Paired with the exhaustive match in the table pin: a NEW variant that is
    /// added to the enum without a fatal disposition fails to COMPILE the pin,
    /// so no code can slip past `from_wire` and the shared predicate.
    pub const ALL: [Self; 9] = [
        Self::Malformed,
        Self::Unauthorized,
        Self::Forbidden,
        Self::UnknownDestination,
        Self::Replaced,
        Self::TooLarge,
        Self::RateLimited,
        Self::Internal,
        Self::Overflow,
    ];

    /// Map a wire error value back to its variant, so a client that just
    /// decoded a `Kind::Error` frame can classify the refusal through
    /// [`Self::is_session_fatal`]. An UNKNOWN value has no variant; the caller
    /// treats that conservatively as session-fatal (an error this version
    /// cannot name is not one to keep reading through).
    #[must_use]
    pub const fn from_wire(code: u16) -> Option<Self> {
        match code {
            400 => Some(Self::Malformed),
            401 => Some(Self::Unauthorized),
            403 => Some(Self::Forbidden),
            404 => Some(Self::UnknownDestination),
            409 => Some(Self::Replaced),
            413 => Some(Self::TooLarge),
            429 => Some(Self::RateLimited),
            500 => Some(Self::Internal),
            507 => Some(Self::Overflow),
            _ => None,
        }
    }

    /// Classify a decoded wire error value for a client: session-fatal (close +
    /// reconnect) or a per-message refusal (skip + keep the session). An
    /// unknown value is fatal (see [`Self::from_wire`]).
    #[must_use]
    pub fn wire_is_session_fatal(code: u16) -> bool {
        Self::from_wire(code).is_none_or(Self::is_session_fatal)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_u16())
    }
}

// ---------------------------------------------------------------------------
// Shared peer-facing wording
// ---------------------------------------------------------------------------
//
// Every process that speaks this wire — the #3469 producer forwarder and the
// #3470 listener alike — reports the same three conditions, and an operator
// grepping a fleet's logs for one of them must find every occurrence. One
// definition site is also what keeps the pm-v3.1 no-duplicated-literal gate
// honest: the alternative is the same sentence drifting apart across modules.

/// Context for a frame that arrived from the hub but would not decode.
pub const CTX_DECODING_HUB_FRAME: &str = "decoding a frame from the hub";

/// The peer went away. Terminal for the session, never for the durable row.
pub const CTX_HUB_CLOSED: &str = "the hub closed the connection";

/// Stand-in when an `error` frame's own payload will not decode.
pub const CTX_UNPARSEABLE_REFUSAL: &str = "unparseable refusal";

/// `Debug` field naming the SIZE of a presented delegation — never its bytes.
pub const DEBUG_FIELD_DELEGATION_BYTES: &str = "delegation_bytes";

// ---------------------------------------------------------------------------
// Kinds
// ---------------------------------------------------------------------------

/// Wire numbers permanently reserved for the payload-carrying kinds the
/// rust-a2a v2 adjusted plan REMOVED (`request` = 11, `reply` = 12,
/// `notify` = 13). They are refused by number so a pre-vote client gets a
/// legible refusal instead of silence, and so a future contributor cannot
/// reuse the number for something else and make an old client's body route.
pub const RESERVED_PAYLOAD_KINDS: [u8; 3] = [11, 12, 13];

/// Every frame kind the v1 hub understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// Handshake, in BOTH directions. Hub -> client carries the 32-byte
    /// challenge nonce; client -> hub carries public key, transcript signature
    /// and the asserted topic list.
    Hello,
    /// Hub -> client: handshake accepted. Carries the session handle, the
    /// coalesced pending summary and jittered reconnect guidance.
    Welcome,
    /// Client -> hub: signed, nonce-bound membership join.
    Join,
    /// Client -> hub: signed, nonce-bound membership end. Disconnect is NOT
    /// depart.
    Depart,
    /// Add topics to this session's subscription set, in BOTH directions.
    /// Client -> hub is the request; hub -> client is the #3532
    /// ACKNOWLEDGEMENT, echoing the topic-list bytes the router actually took.
    /// The hub emits it only AFTER the router holds the topics, so a client
    /// that has observed it knows any later peer wake is routed against a
    /// table containing this session.
    Subscribe,
    /// Remove topics from this session's subscription set, in BOTH directions.
    /// Client -> hub is the request; hub -> client is the #3532
    /// acknowledgement, emitted only after the router has dropped them.
    Unsubscribe,
    /// The wake hint itself. Payload is a [`WakeMeta`](crate::wake_hub::frame::WakeMeta), never a body.
    Wake,
    /// Liveness probe.
    Ping,
    /// Liveness response.
    Pong,
    /// Refusal, always to the sender, never a silent success.
    Error,
}

impl Kind {
    /// Numeric wire value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Hello => 1,
            Self::Welcome => 2,
            Self::Join => 3,
            Self::Depart => 4,
            Self::Subscribe => 5,
            Self::Unsubscribe => 6,
            Self::Wake => 7,
            Self::Ping => 8,
            Self::Pong => 9,
            Self::Error => 10,
        }
    }

    /// Parse a wire kind.
    ///
    /// # Errors
    ///
    /// [`FrameError::ReservedPayloadKind`] for a removed payload kind,
    /// [`FrameError::UnknownKind`] for anything else outside the table.
    pub const fn from_u8(v: u8) -> Result<Self, FrameError> {
        match v {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Welcome),
            3 => Ok(Self::Join),
            4 => Ok(Self::Depart),
            5 => Ok(Self::Subscribe),
            6 => Ok(Self::Unsubscribe),
            7 => Ok(Self::Wake),
            8 => Ok(Self::Ping),
            9 => Ok(Self::Pong),
            10 => Ok(Self::Error),
            11..=13 => Err(FrameError::ReservedPayloadKind(v)),
            other => Err(FrameError::UnknownKind(other)),
        }
    }

    /// Per-kind payload ceiling in bytes. Tighter than the codec's frame
    /// ceiling for every kind, so a `wake` can never be inflated to hello size.
    #[must_use]
    pub const fn max_payload_bytes(self) -> usize {
        match self {
            Self::Hello | Self::Join | Self::Depart | Self::Subscribe | Self::Unsubscribe => {
                MAX_PAYLOAD_BYTES
            }
            Self::Wake | Self::Welcome | Self::Error => MAX_WAKE_META_BYTES,
            Self::Ping | Self::Pong => MAX_LIVENESS_PAYLOAD_BYTES,
        }
    }

    /// Human-readable name for logs and refusal messages.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::Welcome => "welcome",
            Self::Join => "join",
            Self::Depart => "depart",
            Self::Subscribe => "subscribe",
            Self::Unsubscribe => "unsubscribe",
            Self::Wake => "wake",
            Self::Ping => "ping",
            Self::Pong => "pong",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Every way a frame can be refused. `Send + Sync + 'static` per `ERRORS-12`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// Body shorter than the fixed header.
    TooShort {
        /// Bytes actually present.
        got: usize,
    },
    /// Body did not open with [`WIRE_MAGIC`](crate::wake_hub::limits::WIRE_MAGIC).
    BadMagic,
    /// Version byte was not [`WIRE_VERSION`](crate::wake_hub::limits::WIRE_VERSION).
    UnsupportedVersion(u8),
    /// A payload kind removed from v1 by the rust-a2a v2 adjusted plan.
    ReservedPayloadKind(u8),
    /// Kind byte outside the table.
    UnknownKind(u8),
    /// A reserved header byte was non-zero.
    NonZeroReserved,
    /// `from` or `to` exceeded [`MAX_ID_BYTES`], or was empty where required.
    BadId {
        /// Which header field.
        field: &'static str,
        /// Observed length in bytes.
        len: usize,
    },
    /// An id was not valid UTF-8. Ids are refused, never lossily decoded.
    NonUtf8Id {
        /// Which header field.
        field: &'static str,
    },
    /// An id or topic carried a control character. Refused at the parse
    /// boundary so peer-supplied text can never forge a log line or emit a
    /// terminal escape sequence on an operator's console.
    ControlCharacter {
        /// Which field.
        field: &'static str,
    },
    /// Payload exceeded the kind's ceiling.
    PayloadTooLarge {
        /// Frame kind.
        kind: Kind,
        /// Observed payload length.
        len: usize,
        /// Ceiling for this kind.
        max: usize,
    },
    /// Declared lengths did not sum to the body length.
    LengthMismatch {
        /// Length the header declared.
        declared: usize,
        /// Length actually present.
        actual: usize,
    },
    /// Encoded frame exceeded [`MAX_FRAME_BYTES`].
    FrameTooLarge {
        /// Observed frame length.
        len: usize,
    },
    /// The presented delegation exceeded [`MAX_DELEGATION_WIRE_BYTES`].
    DelegationTooLarge {
        /// Observed delegation length.
        len: usize,
    },
    /// A [`WakeMeta`](crate::wake_hub::frame::WakeMeta) did not fit [`MAX_WAKE_META_BYTES`].
    MetaTooLarge {
        /// Observed metadata length.
        len: usize,
    },
    /// A [`WakeMeta`](crate::wake_hub::frame::WakeMeta) ended mid-field.
    MetaTruncated,
    /// A topic list was malformed, over-long, or over-count.
    BadTopics,
}

impl FrameError {
    /// The wire code this refusal is reported to the sender as.
    #[must_use]
    pub const fn wire_code(&self) -> ErrorCode {
        match self {
            Self::PayloadTooLarge { .. }
            | Self::FrameTooLarge { .. }
            | Self::MetaTooLarge { .. }
            | Self::DelegationTooLarge { .. } => ErrorCode::TooLarge,
            _ => ErrorCode::Malformed,
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { got } => {
                write!(
                    f,
                    "frame shorter than the {FRAME_HEADER_BYTES}-byte header ({got} B)"
                )
            }
            Self::BadMagic => f.write_str("frame did not start with the wake-hub magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::ReservedPayloadKind(v) => write!(
                f,
                "wire kind {v} is a payload kind removed from the v1 wake protocol \
                 (request/reply/notify); the hub carries no message bodies"
            ),
            Self::UnknownKind(v) => write!(f, "unknown wire kind {v}"),
            Self::NonZeroReserved => f.write_str("a reserved header byte was non-zero"),
            Self::BadId { field, len } => {
                write!(f, "`{field}` length {len} outside 1..={MAX_ID_BYTES}")
            }
            Self::NonUtf8Id { field } => write!(f, "`{field}` was not valid UTF-8"),
            Self::ControlCharacter { field } => {
                write!(f, "`{field}` contained a control character")
            }
            Self::PayloadTooLarge { kind, len, max } => {
                write!(f, "{kind} payload {len} B exceeds its {max} B ceiling")
            }
            Self::LengthMismatch { declared, actual } => {
                write!(f, "declared body length {declared} B, got {actual} B")
            }
            Self::FrameTooLarge { len } => {
                write!(f, "frame {len} B exceeds the {MAX_FRAME_BYTES} B ceiling")
            }
            Self::DelegationTooLarge { len } => write!(
                f,
                "delegation {len} B exceeds the {MAX_DELEGATION_WIRE_BYTES} B ceiling"
            ),
            Self::MetaTooLarge { len } => {
                write!(
                    f,
                    "wake metadata {len} B exceeds the {MAX_WAKE_META_BYTES} B ceiling"
                )
            }
            Self::MetaTruncated => f.write_str("wake metadata ended mid-field"),
            Self::BadTopics => f.write_str("topic list malformed, over-long, or over-count"),
        }
    }
}

impl std::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_error_codes_kinds_and_frame_errors_exhaustive_cov() {
        for code in ErrorCode::ALL {
            let num = code.as_u16();
            assert_eq!(ErrorCode::from_wire(num), Some(code));
            assert_eq!(code.to_string(), num.to_string());
            assert_eq!(
                ErrorCode::wire_is_session_fatal(num),
                code.is_session_fatal()
            );
        }
        assert_eq!(ErrorCode::from_wire(599), None);
        assert!(ErrorCode::wire_is_session_fatal(599));

        for k in 1u8..=10u8 {
            let kind = Kind::from_u8(k).expect("known kind");
            assert_eq!(kind.as_u8(), k);
            assert!(kind.max_payload_bytes() > 0);
            assert_eq!(kind.to_string(), kind.name());
        }
        for r in RESERVED_PAYLOAD_KINDS {
            assert_eq!(Kind::from_u8(r), Err(FrameError::ReservedPayloadKind(r)));
        }
        assert_eq!(Kind::from_u8(99), Err(FrameError::UnknownKind(99)));

        let errs = [
            (FrameError::TooShort { got: 3 }, ErrorCode::Malformed),
            (FrameError::BadMagic, ErrorCode::Malformed),
            (FrameError::UnsupportedVersion(9), ErrorCode::Malformed),
            (FrameError::ReservedPayloadKind(11), ErrorCode::Malformed),
            (FrameError::UnknownKind(99), ErrorCode::Malformed),
            (FrameError::NonZeroReserved, ErrorCode::Malformed),
            (
                FrameError::BadId {
                    field: "from",
                    len: 0,
                },
                ErrorCode::Malformed,
            ),
            (FrameError::NonUtf8Id { field: "to" }, ErrorCode::Malformed),
            (
                FrameError::ControlCharacter { field: "topic" },
                ErrorCode::Malformed,
            ),
            (
                FrameError::PayloadTooLarge {
                    kind: Kind::Wake,
                    len: 9999,
                    max: 100,
                },
                ErrorCode::TooLarge,
            ),
            (
                FrameError::LengthMismatch {
                    declared: 10,
                    actual: 5,
                },
                ErrorCode::Malformed,
            ),
            (
                FrameError::FrameTooLarge { len: 99999 },
                ErrorCode::TooLarge,
            ),
            (
                FrameError::DelegationTooLarge { len: 99999 },
                ErrorCode::TooLarge,
            ),
            (FrameError::MetaTooLarge { len: 99999 }, ErrorCode::TooLarge),
            (FrameError::MetaTruncated, ErrorCode::Malformed),
            (FrameError::BadTopics, ErrorCode::Malformed),
        ];
        for (err, expected_code) in errs {
            assert_eq!(err.wire_code(), expected_code);
            assert!(!err.to_string().is_empty());
        }
    }
}

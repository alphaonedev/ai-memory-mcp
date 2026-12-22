// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `wake-hub` wire format (issue
//! [#3467](https://github.com/alphaonedev/ai-memory-mcp/issues/3467)).
//!
//! # The hub carries no message bodies
//!
//! This is a STRUCTURAL guarantee, not a policy one. [`Kind`] enumerates every
//! frame the hub will parse, and none of them has a body field: the largest
//! payload is a `hello` (public key + signature + asserted topics) and the
//! largest ROUTED payload is a 256-byte [`WakeMeta`] hint. The v1 protocol
//! deliberately has NO `request` / `reply` / `notify` kinds — their historical
//! wire numbers are permanently reserved and
//! [`FrameError::ReservedPayloadKind`] refuses them by name, so a client built
//! against the pre-vote draft fails closed with a legible error instead of
//! having its body silently routed.
//!
//! Durable truth is the ai-memory inbox row. A wake is a hint; a `<=60 s`
//! backstop poll is the guarantee.
//!
//! # Body layout
//!
//! The `u32` big-endian length prefix belongs to the codec
//! ([`super::codec`]); this module owns everything after it.
//!
//! ```text
//! off  len  field
//!   0    4  magic         = b"AWH1"
//!   4    1  version       = 1
//!   5    1  kind          (see `Kind`)
//!   6    1  flags         reserved, MUST be 0
//!   7    1  from_len      0..=128
//!   8    1  to_len        0..=128
//!   9    1  reserved      MUST be 0
//!  10    2  payload_len   u16be, 0..=1024
//!  12    8  ts_ms         u64be
//!  20    4  ttl_ms        u32be (0 = no expiry)
//!  24    N  from          UTF-8 agent id
//!  24+N  M  to            UTF-8 agent id, or `#topic`
//!       P   payload       kind-specific, bounded by `Kind::max_payload_bytes`
//! ```
//!
//! Every reserved field is CHECKED, not ignored: a non-zero `flags` or
//! `reserved` byte is a `400`, so the bytes stay available for a future
//! version instead of being quietly accepted by today's parser.
//!
//! # Which kinds travel in which direction
//!
//! Most kinds have one direction, but three do not, and that is deliberate:
//! `hello` (the hub's challenge, then the client's signed answer),
//! `ping`/`pong` (either side may probe), and — since v1.0.0 #3532 —
//! `subscribe` / `unsubscribe`, whose hub-to-client form is the
//! ACKNOWLEDGEMENT that the router has applied the change.
//!
//! An ack was spelled as an echo rather than as a new wire number ON PURPOSE.
//! [`Kind::from_u8`] REFUSES an unknown byte (so does the Python SDK reader),
//! which means a brand-new kind would have ended the session of every client
//! that predates it instead of being ignored by it. Kinds 5 and 6 are already
//! in every reader's table, and every client in this tree ignores a frame kind
//! it has no opinion about — so the ack is inert for an old client and
//! meaningful to a new one, which is what "additive" has to mean on a wire
//! other people have already implemented.

mod payloads;
mod wire;

use bytes::{BufMut, Bytes, BytesMut};

use super::limits::{FRAME_HEADER_BYTES, MAX_FRAME_BYTES, MAX_ID_BYTES, WIRE_MAGIC, WIRE_VERSION};

pub use payloads::{
    HelloPayload, WakeMeta, WelcomePayload, decode_error, decode_topics, encode_error,
    encode_topics, is_topic, validate_topic,
};
pub use wire::{
    CTX_DECODING_HUB_FRAME, CTX_HUB_CLOSED, CTX_UNPARSEABLE_REFUSAL, DEBUG_FIELD_DELEGATION_BYTES,
    ErrorCode, FrameError, Kind, RESERVED_PAYLOAD_KINDS,
};

// ---------------------------------------------------------------------------
// Frame
// ---------------------------------------------------------------------------

/// One decoded wire frame.
///
/// `payload` is [`Bytes`] so a topic fan-out shares ONE heap buffer across
/// every recipient (refcounted fan-out, per the vote's delivery item 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Sender agent id. On egress the hub always stamps the id it
    /// authenticated, never the one the client claimed.
    pub from: String,
    /// Destination: an agent id, or a `#topic`.
    pub to: String,
    /// Frame kind.
    pub kind: Kind,
    /// Sender clock, milliseconds since the Unix epoch. Advisory.
    pub ts_ms: u64,
    /// Time-to-live in milliseconds; `0` means no expiry.
    pub ttl_ms: u32,
    /// Kind-specific payload. Never a message body.
    pub payload: Bytes,
}

impl Frame {
    /// Build a frame with no TTL and no timestamp.
    #[must_use]
    pub fn new(kind: Kind, from: impl Into<String>, to: impl Into<String>, payload: Bytes) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
            kind,
            ts_ms: 0,
            ttl_ms: 0,
            payload,
        }
    }

    /// Is `to` a topic (leading `#`) rather than an agent id?
    #[must_use]
    pub fn to_is_topic(&self) -> bool {
        is_topic(&self.to)
    }

    /// Encode to wire bytes.
    ///
    /// # Errors
    ///
    /// Any bound violation in [`FrameError`]. Encoding validates the SAME
    /// bounds as decoding, so the hub cannot emit a frame it would itself
    /// refuse.
    pub fn encode(&self) -> Result<Bytes, FrameError> {
        validate_id("from", &self.from, self.kind != Kind::Hello)?;
        validate_id("to", &self.to, false)?;
        let max = self.kind.max_payload_bytes();
        if self.payload.len() > max {
            return Err(FrameError::PayloadTooLarge {
                kind: self.kind,
                len: self.payload.len(),
                max,
            });
        }
        let total = FRAME_HEADER_BYTES + self.from.len() + self.to.len() + self.payload.len();
        if total > MAX_FRAME_BYTES {
            return Err(FrameError::FrameTooLarge { len: total });
        }
        // Both casts below are proven in range by the checks above, so they use
        // fallible conversion rather than `as` (`PERF-07`).
        let from_len = u8::try_from(self.from.len()).map_err(|_| FrameError::BadId {
            field: "from",
            len: self.from.len(),
        })?;
        let to_len = u8::try_from(self.to.len()).map_err(|_| FrameError::BadId {
            field: "to",
            len: self.to.len(),
        })?;
        let payload_len =
            u16::try_from(self.payload.len()).map_err(|_| FrameError::PayloadTooLarge {
                kind: self.kind,
                len: self.payload.len(),
                max,
            })?;

        let mut buf = BytesMut::with_capacity(total);
        buf.put_slice(&WIRE_MAGIC);
        buf.put_u8(WIRE_VERSION);
        buf.put_u8(self.kind.as_u8());
        buf.put_u8(0); // flags
        buf.put_u8(from_len);
        buf.put_u8(to_len);
        buf.put_u8(0); // reserved
        buf.put_u16(payload_len);
        buf.put_u64(self.ts_ms);
        buf.put_u32(self.ttl_ms);
        buf.put_slice(self.from.as_bytes());
        buf.put_slice(self.to.as_bytes());
        buf.put_slice(&self.payload);
        Ok(buf.freeze())
    }

    /// Decode wire bytes.
    ///
    /// # Errors
    ///
    /// Any bound violation in [`FrameError`]. Nothing is best-effort recovered:
    /// a frame that does not validate is refused whole.
    pub fn decode(body: &[u8]) -> Result<Self, FrameError> {
        if body.len() > MAX_FRAME_BYTES {
            return Err(FrameError::FrameTooLarge { len: body.len() });
        }
        if body.len() < FRAME_HEADER_BYTES {
            return Err(FrameError::TooShort { got: body.len() });
        }
        if body[0..4] != WIRE_MAGIC {
            return Err(FrameError::BadMagic);
        }
        if body[4] != WIRE_VERSION {
            return Err(FrameError::UnsupportedVersion(body[4]));
        }
        let kind = Kind::from_u8(body[5])?;
        if body[6] != 0 || body[9] != 0 {
            return Err(FrameError::NonZeroReserved);
        }
        let from_len = usize::from(body[7]);
        let to_len = usize::from(body[8]);
        let payload_len = usize::from(u16::from_be_bytes([body[10], body[11]]));

        let declared = FRAME_HEADER_BYTES
            .checked_add(from_len)
            .and_then(|n| n.checked_add(to_len))
            .and_then(|n| n.checked_add(payload_len))
            .ok_or(FrameError::LengthMismatch {
                declared: usize::MAX,
                actual: body.len(),
            })?;
        if declared != body.len() {
            return Err(FrameError::LengthMismatch {
                declared,
                actual: body.len(),
            });
        }
        let max = kind.max_payload_bytes();
        if payload_len > max {
            return Err(FrameError::PayloadTooLarge {
                kind,
                len: payload_len,
                max,
            });
        }

        let mut ts = [0u8; 8];
        ts.copy_from_slice(&body[12..20]);
        let mut ttl = [0u8; 4];
        ttl.copy_from_slice(&body[20..24]);

        let from_end = FRAME_HEADER_BYTES + from_len;
        let to_end = from_end + to_len;
        let from = decode_id("from", &body[FRAME_HEADER_BYTES..from_end])?;
        let to = decode_id("to", &body[from_end..to_end])?;
        validate_id("from", &from, kind != Kind::Hello)?;
        validate_id("to", &to, false)?;

        Ok(Self {
            from,
            to,
            kind,
            ts_ms: u64::from_be_bytes(ts),
            ttl_ms: u32::from_be_bytes(ttl),
            payload: Bytes::copy_from_slice(&body[to_end..]),
        })
    }
}

fn decode_id(field: &'static str, raw: &[u8]) -> Result<String, FrameError> {
    std::str::from_utf8(raw)
        .map(ToOwned::to_owned)
        .map_err(|_| FrameError::NonUtf8Id { field })
}

/// Enforce the id bounds shared by encode and decode. `require_non_empty`
/// distinguishes the hub-issued challenge (whose `from` is the hub itself and
/// may legitimately be empty before an identity exists) from every routed
/// frame.
///
/// Control characters are refused outright. An agent id is an identifier, so a
/// newline or an ANSI escape in one has no legitimate use — but it DOES reach
/// an operator's terminal and log file (the forged-`from` refusal logs the
/// claimed id), where it could forge a log line or drive a terminal escape
/// sequence. Refusing at the parse boundary is the fail-closed answer;
/// sanitising at each of the several log sites is the answer that eventually
/// misses one.
fn validate_id(field: &'static str, id: &str, require_non_empty: bool) -> Result<(), FrameError> {
    if id.len() > MAX_ID_BYTES || (require_non_empty && id.is_empty()) {
        return Err(FrameError::BadId {
            field,
            len: id.len(),
        });
    }
    if id.chars().any(char::is_control) {
        return Err(FrameError::ControlCharacter { field });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wake_hub::limits::{
        MAX_DELEGATION_WIRE_BYTES, MAX_PAYLOAD_BYTES, MAX_TOPIC_BYTES, MAX_TOPICS_PER_FRAME,
        MAX_WAKE_META_BYTES, PUBKEY_BYTES, SIGNATURE_BYTES, WAKE_DIGEST_BYTES,
    };

    /// The ONE predicate the wake plane classifies error frames by (rule s):
    /// the hub SERVER keeps a connection open for exactly the NON-fatal set
    /// (`conn::Conn::send_error` -> `!is_session_fatal`) and every CLIENT skips
    /// exactly that set (`wake_client::session`, `wake_sink::uds` -> the same
    /// predicate). This table pins the contract over EVERY variant so the two
    /// renderers can never drift: client-skip == server-keeps-open == !fatal.
    #[test]
    fn error_code_session_fatal_table_is_the_shared_client_server_predicate() {
        for code in ErrorCode::ALL {
            // EXHAUSTIVE match (no `_` arm): a tenth ErrorCode variant added
            // without a disposition here fails to compile, so it cannot slip
            // past the shared predicate. This is the F3 guard.
            let fatal = match code {
                ErrorCode::Malformed
                | ErrorCode::Unauthorized
                | ErrorCode::TooLarge
                | ErrorCode::Replaced => true,
                ErrorCode::Forbidden
                | ErrorCode::UnknownDestination
                | ErrorCode::RateLimited
                | ErrorCode::Internal
                | ErrorCode::Overflow => false,
            };
            assert_eq!(code.is_session_fatal(), fatal, "{code:?} fatal disposition");
            // The wire value round-trips and re-classifies identically, so a
            // client that only has the decoded u16 reaches the same verdict.
            assert_eq!(
                ErrorCode::from_wire(code.as_u16()),
                Some(code),
                "{code:?} round-trip"
            );
            assert_eq!(
                ErrorCode::wire_is_session_fatal(code.as_u16()),
                fatal,
                "{code:?} wire classification"
            );
        }
        // An unknown wire value has no variant and is treated conservatively as
        // session-fatal (an error this version cannot name is not one to keep
        // reading through).
        assert_eq!(ErrorCode::from_wire(499), None);
        assert!(ErrorCode::wire_is_session_fatal(499));
    }

    fn wake(from: &str, to: &str, payload: Bytes) -> Frame {
        Frame::new(Kind::Wake, from, to, payload)
    }

    fn meta() -> WakeMeta {
        WakeMeta {
            inbox_row_id: "01J8ZQ7X0000000000000000".into(),
            namespace: "hive".into(),
            sender: "agent-a".into(),
            digest: vec![0xAB; WAKE_DIGEST_BYTES],
            seq_high_watermark: 42,
        }
    }

    #[test]
    fn frame_roundtrips_every_kind() {
        for kind in [
            Kind::Hello,
            Kind::Welcome,
            Kind::Join,
            Kind::Depart,
            Kind::Subscribe,
            Kind::Unsubscribe,
            Kind::Wake,
            Kind::Ping,
            Kind::Pong,
            Kind::Error,
        ] {
            let f = Frame {
                from: "agent-a".into(),
                to: "#hive".into(),
                kind,
                ts_ms: 1_700_000_000_000,
                ttl_ms: 5_000,
                payload: Bytes::from_static(b"xyz"),
            };
            let wire = f.encode().expect("encode");
            let back = Frame::decode(&wire).expect("decode");
            assert_eq!(f, back, "roundtrip must be exact for {kind}");
        }
    }

    #[test]
    fn decode_refuses_the_removed_payload_kinds_by_name() {
        for k in RESERVED_PAYLOAD_KINDS {
            assert_eq!(
                Kind::from_u8(k),
                Err(FrameError::ReservedPayloadKind(k)),
                "wire kind {k} (request/reply/notify) must be refused by name"
            );
        }
        // And end-to-end through a real frame body.
        let mut wire = wake("a", "b", Bytes::new()).encode().unwrap().to_vec();
        wire[5] = RESERVED_PAYLOAD_KINDS[0];
        assert_eq!(
            Frame::decode(&wire),
            Err(FrameError::ReservedPayloadKind(RESERVED_PAYLOAD_KINDS[0]))
        );
    }

    #[test]
    fn decode_refuses_bad_magic_version_and_reserved_bytes() {
        let good = wake("a", "b", Bytes::new()).encode().unwrap();

        let mut bad = good.to_vec();
        bad[0] ^= 0xFF;
        assert_eq!(Frame::decode(&bad), Err(FrameError::BadMagic));

        let mut bad = good.to_vec();
        bad[4] = 2;
        assert_eq!(Frame::decode(&bad), Err(FrameError::UnsupportedVersion(2)));

        for idx in [6usize, 9] {
            let mut bad = good.to_vec();
            bad[idx] = 1;
            assert_eq!(
                Frame::decode(&bad),
                Err(FrameError::NonZeroReserved),
                "reserved header byte {idx} must be checked, not ignored"
            );
        }
    }

    #[test]
    fn decode_refuses_a_truncated_or_over_declared_body() {
        let good = wake("a", "b", Bytes::from_static(b"zz")).encode().unwrap();
        let short = &good[..good.len() - 1];
        assert!(matches!(
            Frame::decode(short),
            Err(FrameError::LengthMismatch { .. })
        ));
        assert!(matches!(
            Frame::decode(&good[..FRAME_HEADER_BYTES - 1]),
            Err(FrameError::TooShort { .. })
        ));
    }

    #[test]
    fn decode_refuses_an_oversize_frame_before_parsing_it() {
        let huge = vec![0u8; MAX_FRAME_BYTES + 1];
        assert_eq!(
            Frame::decode(&huge),
            Err(FrameError::FrameTooLarge {
                len: MAX_FRAME_BYTES + 1
            })
        );
    }

    #[test]
    fn encode_refuses_an_id_over_the_ceiling_instead_of_truncating() {
        let long = "a".repeat(MAX_ID_BYTES + 1);
        let err = wake(&long, "b", Bytes::new()).encode().unwrap_err();
        assert_eq!(
            err,
            FrameError::BadId {
                field: "from",
                len: MAX_ID_BYTES + 1
            }
        );
        // Exactly at the ceiling is legal — ai-memory ids go to 128.
        let at = "a".repeat(MAX_ID_BYTES);
        assert!(wake(&at, "b", Bytes::new()).encode().is_ok());
    }

    #[test]
    fn ids_and_topics_refuse_control_characters() {
        for bad in ["agent\na", "agent\u{1b}[2J", "agent\u{0}b", "agent\r\n"] {
            assert_eq!(
                wake(bad, "b", Bytes::new()).encode(),
                Err(FrameError::ControlCharacter { field: "from" }),
                "a control character in an id must be refused at the parse boundary, \
                 not sanitised at each of the log sites that render it"
            );
            assert_eq!(
                wake("a", bad, Bytes::new()).encode(),
                Err(FrameError::ControlCharacter { field: "to" })
            );
        }
        assert_eq!(validate_topic("#hi\nve"), Err(FrameError::BadTopics));
        // And a decode of a hand-built body carrying one is refused too.
        let mut body = wake("aa", "b", Bytes::new()).encode().unwrap().to_vec();
        body[FRAME_HEADER_BYTES] = b'\n';
        assert_eq!(
            Frame::decode(&body),
            Err(FrameError::ControlCharacter { field: "from" })
        );
    }

    #[test]
    fn wake_payload_is_capped_at_the_metadata_ceiling() {
        let over = Bytes::from(vec![0u8; MAX_WAKE_META_BYTES + 1]);
        let err = wake("a", "b", over).encode().unwrap_err();
        assert_eq!(
            err,
            FrameError::PayloadTooLarge {
                kind: Kind::Wake,
                len: MAX_WAKE_META_BYTES + 1,
                max: MAX_WAKE_META_BYTES,
            }
        );
    }

    #[test]
    fn no_kind_admits_a_message_body() {
        for kind in [
            Kind::Hello,
            Kind::Welcome,
            Kind::Join,
            Kind::Depart,
            Kind::Subscribe,
            Kind::Unsubscribe,
            Kind::Wake,
            Kind::Ping,
            Kind::Pong,
            Kind::Error,
        ] {
            assert!(
                kind.max_payload_bytes() <= MAX_PAYLOAD_BYTES,
                "{kind} must stay inside the payload ceiling"
            );
        }
        assert_eq!(Kind::Wake.max_payload_bytes(), MAX_WAKE_META_BYTES);
    }

    #[test]
    fn wake_meta_roundtrips_and_is_bounded() {
        let m = meta();
        let wire = m.encode().expect("encode");
        assert!(wire.len() <= MAX_WAKE_META_BYTES);
        assert_eq!(WakeMeta::decode(&wire).expect("decode"), m);
    }

    #[test]
    fn wake_meta_refuses_an_over_long_encoding() {
        let m = WakeMeta {
            inbox_row_id: "i".repeat(120),
            namespace: "n".repeat(120),
            sender: "s".repeat(120),
            digest: vec![0; WAKE_DIGEST_BYTES],
            seq_high_watermark: 1,
        };
        assert!(matches!(m.encode(), Err(FrameError::MetaTooLarge { .. })));
    }

    #[test]
    fn wake_meta_refuses_a_wrong_length_digest() {
        let mut m = meta();
        m.digest = vec![0; WAKE_DIGEST_BYTES - 1];
        assert_eq!(m.encode(), Err(FrameError::MetaTruncated));
        m.digest = Vec::new();
        assert!(m.encode().is_ok(), "an absent digest is legal");
    }

    #[test]
    fn wake_meta_refuses_trailing_bytes() {
        let wire = meta().encode().unwrap();
        let mut extra = wire.to_vec();
        extra.push(0);
        assert_eq!(WakeMeta::decode(&extra), Err(FrameError::MetaTruncated));
    }

    #[test]
    fn topic_list_roundtrips_and_refuses_abuse() {
        let topics = vec!["#hive".to_string(), "#swarm".to_string()];
        let wire = encode_topics(&topics).expect("encode");
        assert_eq!(decode_topics(&wire).expect("decode"), topics);

        let too_many: Vec<String> = (0..=MAX_TOPICS_PER_FRAME)
            .map(|i| format!("#t{i}"))
            .collect();
        assert_eq!(encode_topics(&too_many), Err(FrameError::BadTopics));

        assert_eq!(
            encode_topics(&["no-hash".to_string()]),
            Err(FrameError::BadTopics)
        );
        assert_eq!(
            encode_topics(&["#".to_string() + &"t".repeat(MAX_TOPIC_BYTES)]),
            Err(FrameError::BadTopics)
        );

        let mut smuggled = wire.to_vec();
        smuggled.extend_from_slice(b"body");
        assert_eq!(
            decode_topics(&smuggled),
            Err(FrameError::BadTopics),
            "trailing bytes must be refused so a body cannot ride a topic list"
        );
    }

    #[test]
    fn hello_payload_roundtrips() {
        let h = HelloPayload {
            pubkey: [7u8; PUBKEY_BYTES],
            signature: [9u8; SIGNATURE_BYTES],
            delegation: Bytes::from_static(b"delegation-bytes"),
            topics: vec!["#hive".into()],
        };
        let wire = h.encode().expect("encode");
        assert!(wire.len() <= Kind::Hello.max_payload_bytes());
        assert_eq!(HelloPayload::decode(&wire).expect("decode"), h);
        assert_eq!(
            HelloPayload::decode(&wire[..PUBKEY_BYTES]),
            Err(FrameError::MetaTruncated)
        );
    }

    #[test]
    fn hello_payload_carries_a_bounded_delegation() {
        let empty = HelloPayload {
            pubkey: [1u8; PUBKEY_BYTES],
            signature: [2u8; SIGNATURE_BYTES],
            delegation: Bytes::new(),
            topics: Vec::new(),
        };
        let wire = empty.encode().expect("encode");
        assert_eq!(HelloPayload::decode(&wire).expect("decode"), empty);

        let over = HelloPayload {
            pubkey: [1u8; PUBKEY_BYTES],
            signature: [2u8; SIGNATURE_BYTES],
            delegation: Bytes::from(vec![0u8; MAX_DELEGATION_WIRE_BYTES + 1]),
            topics: Vec::new(),
        };
        assert_eq!(
            over.encode(),
            Err(FrameError::DelegationTooLarge {
                len: MAX_DELEGATION_WIRE_BYTES + 1
            }),
            "the delegation is bounded at the wire boundary, before any parse"
        );

        // A declared length longer than the body is a truncation, not a
        // silently-short delegation.
        let mut truncated = wire.to_vec();
        truncated[PUBKEY_BYTES + SIGNATURE_BYTES] = 0;
        truncated[PUBKEY_BYTES + SIGNATURE_BYTES + 1] = 8;
        assert_eq!(
            HelloPayload::decode(&truncated),
            Err(FrameError::MetaTruncated)
        );
    }

    #[test]
    fn welcome_payload_roundtrips() {
        let w = WelcomePayload {
            session: 7,
            pending_count: 1_234,
            pending_ids: 12,
            lagged: true,
            reconnect_base_ms: 250,
            reconnect_jitter_ms: 750,
        };
        let wire = w.encode();
        assert_eq!(wire.len(), WelcomePayload::ENCODED_BYTES);
        assert_eq!(WelcomePayload::decode(&wire).expect("decode"), w);
        assert_eq!(
            WelcomePayload::decode(&wire[..3]),
            Err(FrameError::MetaTruncated)
        );
    }

    #[test]
    fn error_payload_is_bounded_and_char_boundary_safe() {
        let long = "é".repeat(MAX_WAKE_META_BYTES);
        let wire = encode_error(ErrorCode::Overflow, &long);
        assert!(wire.len() <= MAX_WAKE_META_BYTES);
        let (code, reason) = decode_error(&wire).expect("decode");
        assert_eq!(code, 507);
        assert!(
            long.starts_with(&reason),
            "truncation must land on a char boundary"
        );
    }

    #[test]
    fn error_codes_are_the_documented_numbers() {
        assert_eq!(ErrorCode::Malformed.as_u16(), 400);
        assert_eq!(ErrorCode::Unauthorized.as_u16(), 401);
        assert_eq!(ErrorCode::Forbidden.as_u16(), 403);
        assert_eq!(ErrorCode::UnknownDestination.as_u16(), 404);
        assert_eq!(ErrorCode::Replaced.as_u16(), 409);
        assert_eq!(ErrorCode::TooLarge.as_u16(), 413);
        assert_eq!(ErrorCode::RateLimited.as_u16(), 429);
        assert_eq!(ErrorCode::Internal.as_u16(), 500);
        assert_eq!(ErrorCode::Overflow.as_u16(), 507);
    }

    #[test]
    fn topic_detection_matches_the_routing_rule() {
        assert!(is_topic("#hive"));
        assert!(!is_topic("hive"));
        assert!(wake("a", "#hive", Bytes::new()).to_is_topic());
    }
}

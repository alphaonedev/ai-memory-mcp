// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Bounded payload codecs for `wake-hub` frames: topic validation and lists,
//! [`WakeMeta`], [`HelloPayload`], [`WelcomePayload`], and error payloads.

use bytes::{BufMut, Bytes, BytesMut};

use super::wire::{ErrorCode, FrameError};
use crate::wake_hub::limits::{
    MAX_DELEGATION_WIRE_BYTES, MAX_TOPIC_BYTES, MAX_TOPICS_PER_FRAME, MAX_WAKE_META_BYTES,
    PUBKEY_BYTES, SIGNATURE_BYTES, WAKE_DIGEST_BYTES,
};

// ---------------------------------------------------------------------------
// Topic validation and lists
// ---------------------------------------------------------------------------

/// Is `s` a topic reference?
#[must_use]
pub fn is_topic(s: &str) -> bool {
    s.starts_with('#')
}

/// Validate one topic string. Topics are `#`-prefixed, bounded, and never
/// truncated to fit.
///
/// # Errors
///
/// [`FrameError::BadTopics`] when the topic is empty, unprefixed, or longer
/// than [`MAX_TOPIC_BYTES`].
pub fn validate_topic(topic: &str) -> Result<(), FrameError> {
    if !is_topic(topic) || topic.len() < 2 || topic.len() > MAX_TOPIC_BYTES {
        return Err(FrameError::BadTopics);
    }
    // Same reasoning as `validate_id`: a topic reaches operator-facing output.
    if topic.chars().any(char::is_control) {
        return Err(FrameError::BadTopics);
    }
    Ok(())
}

/// Encode a topic list as `count(u8)` then `len(u8) ‖ bytes` per topic.
///
/// # Errors
///
/// [`FrameError::BadTopics`] when the list is over-count or any topic is
/// invalid.
pub fn encode_topics(topics: &[String]) -> Result<Bytes, FrameError> {
    if topics.len() > MAX_TOPICS_PER_FRAME {
        return Err(FrameError::BadTopics);
    }
    let count = u8::try_from(topics.len()).map_err(|_| FrameError::BadTopics)?;
    let mut buf = BytesMut::with_capacity(1 + topics.len() * (1 + MAX_TOPIC_BYTES));
    buf.put_u8(count);
    for t in topics {
        validate_topic(t)?;
        let len = u8::try_from(t.len()).map_err(|_| FrameError::BadTopics)?;
        buf.put_u8(len);
        buf.put_slice(t.as_bytes());
    }
    Ok(buf.freeze())
}

/// Decode a topic list written by [`encode_topics`].
///
/// # Errors
///
/// [`FrameError::BadTopics`] on truncation, over-count, a bad topic, or
/// trailing bytes. Trailing bytes are an error rather than ignored so a
/// smuggled body cannot ride along behind a valid topic list.
pub fn decode_topics(buf: &[u8]) -> Result<Vec<String>, FrameError> {
    let (&count, mut rest) = buf.split_first().ok_or(FrameError::BadTopics)?;
    let count = usize::from(count);
    if count > MAX_TOPICS_PER_FRAME {
        return Err(FrameError::BadTopics);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let (&len, tail) = rest.split_first().ok_or(FrameError::BadTopics)?;
        let len = usize::from(len);
        if tail.len() < len {
            return Err(FrameError::BadTopics);
        }
        let (raw, tail) = tail.split_at(len);
        let topic = std::str::from_utf8(raw).map_err(|_| FrameError::BadTopics)?;
        validate_topic(topic)?;
        out.push(topic.to_owned());
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(FrameError::BadTopics);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Wake metadata
// ---------------------------------------------------------------------------

/// The content-free hint a `wake` carries.
///
/// `digest` is the SHA-256 of the inbox body, so a recipient can deduplicate
/// and verify what it later reads WITHOUT the hub ever seeing the body. The
/// whole encoding is capped at [`MAX_WAKE_META_BYTES`], enforced at both encode
/// and decode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WakeMeta {
    /// ai-memory inbox row id — the durable record this wake points at.
    pub inbox_row_id: String,
    /// Namespace the row landed in.
    pub namespace: String,
    /// Agent that wrote the row.
    pub sender: String,
    /// SHA-256 of the row body: empty, or exactly [`WAKE_DIGEST_BYTES`].
    pub digest: Vec<u8>,
    /// The producer's wake sequence at the moment this hint was minted, so a
    /// client that missed wakes knows it missed them.
    ///
    /// For a SUBSTRATE wake (#3469) this is the RECIPIENT's own wake number
    /// ([`crate::inbox_wake::InboxEvent::recipient_seq`], #4125), assigned at
    /// publish time and forwarded verbatim — never the host-wide wake
    /// sequence, whose gaps would measure other tenants' notify volume. It is
    /// a count of wakes, not an inbox depth (a truthful depth would put a
    /// database read on the wake path this EPIC exists to remove). Read it as
    /// "wakes happened that you did not see" — a gap means do ONE catch-up
    /// inbox read. That is fail-safe by construction: a client may read once
    /// more than it had to, and can never conclude nothing was missed when
    /// something was.
    pub seq_high_watermark: u64,
}

impl WakeMeta {
    /// Encode to the `wake` payload form.
    ///
    /// # Errors
    ///
    /// [`FrameError::MetaTooLarge`] if the encoding would exceed
    /// [`MAX_WAKE_META_BYTES`], [`FrameError::BadId`] for an over-long field,
    /// [`FrameError::MetaTruncated`] for a digest that is neither empty nor
    /// exactly [`WAKE_DIGEST_BYTES`].
    pub fn encode(&self) -> Result<Bytes, FrameError> {
        if !self.digest.is_empty() && self.digest.len() != WAKE_DIGEST_BYTES {
            return Err(FrameError::MetaTruncated);
        }
        let mut buf = BytesMut::with_capacity(MAX_WAKE_META_BYTES);
        put_short("inbox_row_id", &mut buf, self.inbox_row_id.as_bytes())?;
        put_short("namespace", &mut buf, self.namespace.as_bytes())?;
        put_short("sender", &mut buf, self.sender.as_bytes())?;
        put_short("digest", &mut buf, &self.digest)?;
        buf.put_u64(self.seq_high_watermark);
        if buf.len() > MAX_WAKE_META_BYTES {
            return Err(FrameError::MetaTooLarge { len: buf.len() });
        }
        Ok(buf.freeze())
    }

    /// Decode a `wake` payload.
    ///
    /// # Errors
    ///
    /// [`FrameError::MetaTooLarge`] past the cap, [`FrameError::MetaTruncated`]
    /// on a short or trailing-byte encoding.
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() > MAX_WAKE_META_BYTES {
            return Err(FrameError::MetaTooLarge { len: buf.len() });
        }
        let (inbox_row_id, rest) = take_short(buf)?;
        let (namespace, rest) = take_short(rest)?;
        let (sender, rest) = take_short(rest)?;
        let (digest, rest) = take_short(rest)?;
        if !digest.is_empty() && digest.len() != WAKE_DIGEST_BYTES {
            return Err(FrameError::MetaTruncated);
        }
        if rest.len() != 8 {
            return Err(FrameError::MetaTruncated);
        }
        let mut seq = [0u8; 8];
        seq.copy_from_slice(rest);
        Ok(Self {
            inbox_row_id: str_from(inbox_row_id)?,
            namespace: str_from(namespace)?,
            sender: str_from(sender)?,
            digest: digest.to_vec(),
            seq_high_watermark: u64::from_be_bytes(seq),
        })
    }
}

fn str_from(raw: &[u8]) -> Result<String, FrameError> {
    let s = std::str::from_utf8(raw).map_err(|_| FrameError::MetaTruncated)?;
    // #9640 — reject NUL, CR, ANSI ESC, and other ASCII/Unicode control
    // characters in wake frame metadata so peers cannot inject terminal escape
    // sequences or NUL bytes; LF (`\n`) remains permitted on the wire so JSON
    // serialization preserves `#3578` literal value fidelity while human-readable
    // `wake-listen` sanitizes it via `sanitize_terminal_text`.
    if s.chars().any(|c| c.is_control() && c != '\n') {
        return Err(FrameError::MetaTruncated);
    }
    Ok(s.to_owned())
}

fn put_short(field: &'static str, buf: &mut BytesMut, raw: &[u8]) -> Result<(), FrameError> {
    let len = u8::try_from(raw.len()).map_err(|_| FrameError::BadId {
        field,
        len: raw.len(),
    })?;
    buf.put_u8(len);
    buf.put_slice(raw);
    Ok(())
}

fn take_short(buf: &[u8]) -> Result<(&[u8], &[u8]), FrameError> {
    let (&len, rest) = buf.split_first().ok_or(FrameError::MetaTruncated)?;
    let len = usize::from(len);
    if rest.len() < len {
        return Err(FrameError::MetaTruncated);
    }
    Ok(rest.split_at(len))
}

// ---------------------------------------------------------------------------
// hello / welcome payloads
// ---------------------------------------------------------------------------

/// The client half of the handshake: public key, transcript signature and the
/// asserted topic list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloPayload {
    /// Ed25519 public key the client is authenticating with. This is the
    /// DELEGATED key; the delegation below is what ties it to an enrolled
    /// agent.
    pub pubkey: [u8; PUBKEY_BYTES],
    /// Signature over the domain-separated hello transcript.
    pub signature: [u8; SIGNATURE_BYTES],
    /// The scoped `a2a-hub/join/v1` delegation authorising `pubkey` to speak
    /// for an enrolled agent at this hub (#3468). Empty means "none
    /// presented", which every production verifier refuses — the field is
    /// optional on the WIRE so a malformed or absent delegation is a clean
    /// `401` rather than a framing error that closes the connection before the
    /// identity gate can log why.
    pub delegation: Bytes,
    /// Topics the client wants at handshake time.
    pub topics: Vec<String>,
}

impl HelloPayload {
    /// Encode to the `hello` payload form.
    ///
    /// # Errors
    ///
    /// [`FrameError::BadTopics`] for an invalid topic list.
    pub fn encode(&self) -> Result<Bytes, FrameError> {
        if self.delegation.len() > MAX_DELEGATION_WIRE_BYTES {
            return Err(FrameError::DelegationTooLarge {
                len: self.delegation.len(),
            });
        }
        let delegation_len =
            u16::try_from(self.delegation.len()).map_err(|_| FrameError::DelegationTooLarge {
                len: self.delegation.len(),
            })?;
        let topics = encode_topics(&self.topics)?;
        let mut buf = BytesMut::with_capacity(
            PUBKEY_BYTES + SIGNATURE_BYTES + 2 + self.delegation.len() + topics.len(),
        );
        buf.put_slice(&self.pubkey);
        buf.put_slice(&self.signature);
        buf.put_u16(delegation_len);
        buf.put_slice(&self.delegation);
        buf.put_slice(&topics);
        Ok(buf.freeze())
    }

    /// Decode a `hello` payload.
    ///
    /// # Errors
    ///
    /// [`FrameError::MetaTruncated`] when shorter than key + signature,
    /// [`FrameError::BadTopics`] for an invalid topic list.
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        const FIXED: usize = PUBKEY_BYTES + SIGNATURE_BYTES + 2;
        if buf.len() < FIXED {
            return Err(FrameError::MetaTruncated);
        }
        let mut pubkey = [0u8; PUBKEY_BYTES];
        pubkey.copy_from_slice(&buf[..PUBKEY_BYTES]);
        let mut signature = [0u8; SIGNATURE_BYTES];
        signature.copy_from_slice(&buf[PUBKEY_BYTES..PUBKEY_BYTES + SIGNATURE_BYTES]);
        let delegation_len = usize::from(u16::from_be_bytes([buf[FIXED - 2], buf[FIXED - 1]]));
        if delegation_len > MAX_DELEGATION_WIRE_BYTES {
            return Err(FrameError::DelegationTooLarge {
                len: delegation_len,
            });
        }
        let delegation_end = FIXED
            .checked_add(delegation_len)
            .ok_or(FrameError::MetaTruncated)?;
        if buf.len() < delegation_end {
            return Err(FrameError::MetaTruncated);
        }
        Ok(Self {
            pubkey,
            signature,
            delegation: Bytes::copy_from_slice(&buf[FIXED..delegation_end]),
            // The topic list stays TRAILING so its no-trailing-bytes rule still
            // holds: a body cannot ride along behind it.
            topics: decode_topics(&buf[delegation_end..])?,
        })
    }
}

/// What the hub tells an accepted session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WelcomePayload {
    /// Session handle assigned to this connection.
    pub session: u32,
    /// Coalesced count of wakes that arrived while the agent was offline.
    pub pending_count: u64,
    /// Distinct inbox-row ids retained from that window.
    pub pending_ids: u32,
    /// `true` when the pending set stopped retaining ids: the client MUST do a
    /// catch-up inbox read rather than trust the id set.
    pub lagged: bool,
    /// Base reconnect backoff to use, in milliseconds.
    pub reconnect_base_ms: u32,
    /// Jitter span to add to the base, in milliseconds.
    pub reconnect_jitter_ms: u32,
}

impl WelcomePayload {
    /// Fixed encoded size in bytes.
    pub const ENCODED_BYTES: usize = 4 + 8 + 4 + 1 + 4 + 4;

    /// Encode to the `welcome` payload form.
    #[must_use]
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(Self::ENCODED_BYTES);
        buf.put_u32(self.session);
        buf.put_u64(self.pending_count);
        buf.put_u32(self.pending_ids);
        buf.put_u8(u8::from(self.lagged));
        buf.put_u32(self.reconnect_base_ms);
        buf.put_u32(self.reconnect_jitter_ms);
        buf.freeze()
    }

    /// Decode a `welcome` payload.
    ///
    /// # Errors
    ///
    /// [`FrameError::MetaTruncated`] when the length is not exactly
    /// [`Self::ENCODED_BYTES`].
    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() != Self::ENCODED_BYTES {
            return Err(FrameError::MetaTruncated);
        }
        let mut session = [0u8; 4];
        session.copy_from_slice(&buf[0..4]);
        let mut count = [0u8; 8];
        count.copy_from_slice(&buf[4..12]);
        let mut ids = [0u8; 4];
        ids.copy_from_slice(&buf[12..16]);
        let mut base = [0u8; 4];
        base.copy_from_slice(&buf[17..21]);
        let mut jitter = [0u8; 4];
        jitter.copy_from_slice(&buf[21..25]);
        Ok(Self {
            session: u32::from_be_bytes(session),
            pending_count: u64::from_be_bytes(count),
            pending_ids: u32::from_be_bytes(ids),
            lagged: buf[16] != 0,
            reconnect_base_ms: u32::from_be_bytes(base),
            reconnect_jitter_ms: u32::from_be_bytes(jitter),
        })
    }
}

/// Encode an `error` payload: `code(u16be)` then a bounded UTF-8 reason.
///
/// The reason is a FIXED string chosen by the hub, never an echo of peer input
/// and never a detail that would turn the refusal into an identity oracle.
#[must_use]
pub fn encode_error(code: ErrorCode, reason: &str) -> Bytes {
    let budget = MAX_WAKE_META_BYTES.saturating_sub(2);
    let mut end = reason.len().min(budget);
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    let mut buf = BytesMut::with_capacity(2 + end);
    buf.put_u16(code.as_u16());
    buf.put_slice(&reason.as_bytes()[..end]);
    buf.freeze()
}

/// Decode an `error` payload into `(code, reason)`.
///
/// # Errors
///
/// [`FrameError::MetaTruncated`] when shorter than the two-byte code or the
/// reason is not UTF-8.
pub fn decode_error(buf: &[u8]) -> Result<(u16, String), FrameError> {
    if buf.len() < 2 {
        return Err(FrameError::MetaTruncated);
    }
    let code = u16::from_be_bytes([buf[0], buf[1]]);
    let reason = std::str::from_utf8(&buf[2..])
        .map_err(|_| FrameError::MetaTruncated)?
        .to_owned();
    Ok((code, reason))
}

#[cfg(test)]
mod tests_9640 {
    use super::*;

    #[test]
    fn wake_meta_decode_rejects_control_chars_in_any_string_field_9640() {
        let valid = WakeMeta {
            inbox_row_id: "row-1".into(),
            namespace: "team/ops".into(),
            sender: "ai:alice".into(),
            digest: vec![0xAB; WAKE_DIGEST_BYTES],
            seq_high_watermark: 7,
        };
        let wire = valid.encode().expect("encode valid");
        assert_eq!(WakeMeta::decode(&wire).expect("decode valid"), valid);

        for bad_meta in [
            WakeMeta {
                inbox_row_id: "row-\x1b[31m1".into(),
                ..valid.clone()
            },
            WakeMeta {
                namespace: "team\r\nfake".into(),
                ..valid.clone()
            },
            WakeMeta {
                sender: "ai:evil\0null".into(),
                ..valid.clone()
            },
        ] {
            let encoded = bad_meta.encode().expect("encode raw payload");
            assert!(
                matches!(WakeMeta::decode(&encoded), Err(FrameError::MetaTruncated)),
                "#9640: WakeMeta::decode must reject control chars in {bad_meta:?}"
            );
        }
    }
}

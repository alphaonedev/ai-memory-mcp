// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use tokio::net::UnixStream;
// #3641 F1 — `encode_error` is used only by the refusal-frame fixtures in
// this module; keep it out of the production import so the non-test build
// carries no unused import (all five clippy forms).
use crate::wake_hub::frame::encode_error;
use std::os::unix::fs::PermissionsExt as _;

// A hostile peer after admission: socketpair isolates the actual production
// event decoder without bypassing it. This is not credential evidence.
fn session_pair_3578() -> (Session, OwnedWriteHalf) {
    let (client, peer) = UnixStream::pair().expect("socket pair");
    let (reader, writer) = client.into_split();
    let session = Session {
        reader: FramedRead::new(reader, codec()),
        writer,
        agent_id: "ai:listener-3578".into(),
        welcome: WelcomePayload {
            session: 1,
            pending_count: 0,
            pending_ids: 0,
            lagged: false,
            reconnect_base_ms: 25,
            reconnect_jitter_ms: 0,
        },
    };
    let (_, peer_writer) = peer.into_split();
    (session, peer_writer)
}

async fn received_event_3578(body: Bytes) -> Result<SessionEvent> {
    let (mut session, mut peer_writer) = session_pair_3578();
    write_framed(&mut peer_writer, body)
        .await
        .expect("send hostile frame");
    tokio::time::timeout(
        Duration::from_secs(5),
        session.next_event(&ClientMetrics::default()),
    )
    .await
    .expect("bounded event read")
}

#[tokio::test]
async fn valid_binary_hints_reach_the_renderable_event_boundary_3578() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("AI_MEMORY_WORKSPACE_ROOT"),
        "/sdk/fixtures/wake_meta_3578.json"
    )))
    .expect("shared vectors");
    for case in vectors["allowed"].as_array().expect("allowed cases") {
        let raw = hex::decode(case["hex"].as_str().expect("hex")).expect("bytes");
        let expected = WakeMeta::decode(&raw).expect("allowed hint");
        let body = Frame::new(Kind::Wake, "producer", "ai:listener-3578", raw.into())
            .encode()
            .expect("allowed frame");
        assert_eq!(
            received_event_3578(body).await.expect("wake event"),
            SessionEvent::Wake(Box::new(expected))
        );
    }
}

/// The peer-authored-content class (#3642 / #3578): a whole, well-framed
/// `Kind::Wake` whose WakeMeta payload does not decode is SKIPPED (`Idle`),
/// counted, and the session SURVIVES so the next well-formed wake still
/// renders. Nothing hostile is ever rendered as a Wake. Only the four
/// sub-256 metadata fixtures reach this path; the oversize + reserved-kind
/// cases fail `Frame::decode` and are the fatal class asserted below.
#[tokio::test]
async fn wake_frames_with_bad_metadata_are_skipped_and_the_next_wake_arrives_3578_3642() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("AI_MEMORY_WORKSPACE_ROOT"),
        "/sdk/fixtures/wake_meta_3578.json"
    )))
    .expect("shared vectors");
    let good_raw = hex::decode(vectors["allowed"][1]["hex"].as_str().expect("hex")).expect("bytes");
    let good_meta = WakeMeta::decode(&good_raw).expect("allowed hint");
    let valid = Frame::new(
        Kind::Wake,
        "producer",
        "ai:listener-3578",
        good_raw.clone().into(),
    )
    .encode()
    .expect("valid frame");

    let mut bad_meta = Vec::new();
    for case in vectors["denied"].as_array().expect("denied cases") {
        let payload = hex::decode(case["hex"].as_str().expect("hex")).expect("bytes");
        if payload.len() > 256 {
            continue; // Frame::decode-fatal (PayloadTooLarge) — asserted in the sibling test.
        }
        let mut body = valid[..valid.len() - good_raw.len()].to_vec();
        body[10..12].copy_from_slice(&u16::try_from(payload.len()).expect("len").to_be_bytes());
        body.extend_from_slice(&payload);
        // It FRAMES correctly (Frame::decode Ok); the refusal is at WakeMeta.
        assert_eq!(
            Frame::decode(&body)
                .expect("valid frame wrapping bad metadata")
                .payload
                .as_ref(),
            payload
        );
        bad_meta.push((case["name"].to_string(), Bytes::from(body)));
    }
    assert_eq!(
        bad_meta.len(),
        4,
        "four sub-256 metadata refusals frame correctly and fail WakeMeta::decode"
    );

    let (mut session, mut peer_writer) = session_pair_3578();
    let metrics = ClientMetrics::default();
    for (name, body) in &bad_meta {
        write_framed(&mut peer_writer, body.clone())
            .await
            .expect("send bad-meta wake");
        let event = tokio::time::timeout(Duration::from_secs(5), session.next_event(&metrics))
            .await
            .expect("bounded read");
        assert!(
            matches!(event, Ok(SessionEvent::Idle)),
            "{name} must skip to Idle, got {event:?}"
        );
    }
    assert_eq!(
        metrics.snapshot().malformed_frames_skipped,
        4,
        "every bad-metadata wake is counted; a degrade is never silent"
    );

    // PRESENCE on the SAME session: the next well-formed wake IS delivered.
    let good = Frame::new(Kind::Wake, "producer", "ai:listener-3578", good_raw.into())
        .encode()
        .expect("good frame");
    write_framed(&mut peer_writer, good)
        .await
        .expect("send good wake");
    let event = tokio::time::timeout(Duration::from_secs(5), session.next_event(&metrics))
        .await
        .expect("bounded read");
    assert_eq!(
        event.expect("wake"),
        SessionEvent::Wake(Box::new(good_meta)),
        "the next well-formed wake survives the hostile burst"
    );
    assert_eq!(
        metrics.snapshot().malformed_frames_skipped,
        4,
        "a good wake does not move the skip counter"
    );
}

/// The hub-framing-corruption class (#3578 fatal boundary): a `Frame::decode`
/// error — an oversize payload, a reserved kind, or an over-long LENGTH
/// PREFIX the codec refuses before buffering — ENDS the session (close +
/// reconnect), never a per-message skip. This mirrors the SERVER, which
/// closes on exactly this class (`send_error` -> false -> read-loop close,
/// pinned by
/// `wake_hub_denied_3467::denied_a_malformed_frame_is_refused_and_closes_the_connection`);
/// the welcome's `pending_count` makes the reconnect lose no wake. The skip
/// counter never moves.
#[tokio::test]
async fn frame_decode_and_framing_errors_close_the_session_3578() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("AI_MEMORY_WORKSPACE_ROOT"),
        "/sdk/fixtures/wake_meta_3578.json"
    )))
    .expect("shared vectors");
    let raw = hex::decode(vectors["allowed"][1]["hex"].as_str().expect("hex")).expect("bytes");
    let valid = Frame::new(
        Kind::Wake,
        "producer",
        "ai:listener-3578",
        raw.clone().into(),
    )
    .encode()
    .expect("valid frame");

    let mut fatal = Vec::new();
    for case in vectors["denied"].as_array().expect("denied cases") {
        let payload = hex::decode(case["hex"].as_str().expect("hex")).expect("bytes");
        if payload.len() <= 256 {
            continue; // WakeMeta-skip — asserted in the sibling test.
        }
        let mut body = valid[..valid.len() - raw.len()].to_vec();
        body[10..12].copy_from_slice(&u16::try_from(payload.len()).expect("len").to_be_bytes());
        body.extend_from_slice(&payload);
        assert!(matches!(
            Frame::decode(&body),
            Err(crate::wake_hub::frame::FrameError::PayloadTooLarge { .. })
        ));
        fatal.push((case["name"].to_string(), Bytes::from(body)));
    }
    for kind in [11u8, 12, 13] {
        let mut body = valid.to_vec();
        body[5] = kind;
        fatal.push((format!("reserved kind {kind}"), Bytes::from(body)));
    }
    assert_eq!(
        fatal.len(),
        4,
        "one oversize payload and three reserved kinds fail Frame::decode"
    );

    for (name, body) in fatal {
        let (mut session, mut peer_writer) = session_pair_3578();
        let metrics = ClientMetrics::default();
        write_framed(&mut peer_writer, body)
            .await
            .expect("send fatal frame");
        let event = tokio::time::timeout(Duration::from_secs(5), session.next_event(&metrics))
            .await
            .expect("bounded read");
        assert!(
            event.is_err(),
            "{name} must END the session (Frame::decode is fatal), got {event:?}"
        );
        assert_eq!(
            metrics.snapshot().malformed_frames_skipped,
            0,
            "{name} is fatal, never counted as a per-message skip"
        );
    }

    // f2r §5 — the one unresyncable case the fixture cannot express through a
    // decoded body: an over-long LENGTH PREFIX the codec refuses BEFORE it
    // buffers a body, surfacing as `reader.next() -> Some(Err)`. Also fatal,
    // also uncounted. This is the boundary the whole classification leans on.
    let (mut session, mut peer_writer) = session_pair_3578();
    let metrics = ClientMetrics::default();
    peer_writer
        .write_all(&[0xFF, 0xFF, 0xFF, 0xFF])
        .await
        .expect("write over-long length prefix");
    peer_writer.flush().await.expect("flush");
    let event = tokio::time::timeout(Duration::from_secs(5), session.next_event(&metrics))
        .await
        .expect("bounded read");
    assert!(
        event.is_err(),
        "an over-long length prefix is a framing error and ends the session"
    );
    assert_eq!(
        metrics.snapshot().malformed_frames_skipped,
        0,
        "the unresyncable framing error is not a per-message skip"
    );
}

/// #3641 (F1) — the listener renders the SAME predicate the forwarder and
/// the server do: a per-message hub refusal (`Kind::Error`) whose code the
/// hub keeps the session open for is counted and SKIPPED (Ok(Idle)); a
/// session-fatal code ends the session (Err). Not just DESCRIBED as mirrored
/// — actually mirrored, over every code.
#[tokio::test]
async fn a_per_message_hub_refusal_is_skipped_and_a_fatal_one_ends_the_session_3641() {
    for (code, fatal) in [
        (ErrorCode::Forbidden, false),
        (ErrorCode::UnknownDestination, false),
        (ErrorCode::RateLimited, false),
        (ErrorCode::Overflow, false),
        (ErrorCode::Internal, false),
        (ErrorCode::Malformed, true),
        (ErrorCode::Unauthorized, true),
        (ErrorCode::Replaced, true),
        (ErrorCode::TooLarge, true),
    ] {
        let (mut session, mut peer_writer) = session_pair_3578();
        let metrics = ClientMetrics::default();
        let body = Frame::new(
            Kind::Error,
            "hub",
            "ai:listener-3578",
            encode_error(code, "refused"),
        )
        .encode()
        .expect("error frame");
        write_framed(&mut peer_writer, body)
            .await
            .expect("send error frame");
        let event = tokio::time::timeout(Duration::from_secs(5), session.next_event(&metrics))
            .await
            .expect("bounded read");
        if fatal {
            assert!(
                event.is_err(),
                "{code:?} must END the session, got {event:?}"
            );
            assert_eq!(
                metrics.snapshot().refused_frames_skipped,
                0,
                "{code:?} is fatal, never a per-message skip"
            );
        } else {
            assert!(
                matches!(event, Ok(SessionEvent::Idle)),
                "{code:?} must skip to Idle, got {event:?}"
            );
            assert_eq!(
                metrics.snapshot().refused_frames_skipped,
                1,
                "{code:?} is counted as a per-message refusal skip"
            );
        }
    }
}

/// DENIED: every socket posture that would let another local user take a
/// listener's handshake. The listener checks the same two objects the hub
/// hardened when it bound.
#[tokio::test]
async fn the_socket_preflight_refuses_every_non_private_posture_3470() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod dir");
    let path = dir.path().join("h.sock");

    // Missing socket.
    let err = assert_socket_is_owner_only(&path).expect_err("no socket, no listener");
    assert!(format!("{err:#}").contains("wake-hub"), "{err:#}");

    // A regular file is not a socket.
    std::fs::write(&path, b"").expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let err = assert_socket_is_owner_only(&path).expect_err("a file is not a hub");
    assert!(format!("{err:#}").contains("not a socket"), "{err:#}");
    std::fs::remove_file(&path).expect("rm");

    // A real socket at 0600 in a 0700 directory is the accepted posture.
    let listener = tokio::net::UnixListener::bind(&path).expect("bind");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert_socket_is_owner_only(&path).expect("0600 socket in a 0700 dir is the standard");

    // Group/other bits on the socket.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("chmod");
    let err = assert_socket_is_owner_only(&path).expect_err("a 0666 socket is refused");
    assert!(format!("{err:#}").contains("0666"), "{err:#}");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    // Group/other bits on the directory.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
        .expect("chmod dir");
    let err = assert_socket_is_owner_only(&path).expect_err("a 0755 dir is refused");
    assert!(format!("{err:#}").contains("directory"), "{err:#}");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("restore");
    drop(listener);
}

#[test]
fn the_session_config_defaults_are_bounded_3470() {
    let cfg = SessionConfig::new(PathBuf::from("/x/h.sock"), "hub");
    assert_eq!(
        cfg.handshake_timeout,
        Duration::from_millis(DEFAULT_HANDSHAKE_TIMEOUT_MS),
        "a handshake with no deadline is a session that can hang forever"
    );
    assert!(!cfg.handshake_timeout.is_zero());
}

/// `#9639` (`CONCURRENCY-23`): `write_framed_with_deadline` on the wake-client
/// session must time out cleanly instead of hanging forever when the peer
/// stalls and the UDS send buffer fills up.
#[tokio::test]
async fn session_write_framed_times_out_when_peer_stalls_9639() {
    let (client, _stalled_peer) = tokio::net::UnixStream::pair().expect("create unix stream pair");
    let (_r, mut w) = client.into_split();
    let payload = Bytes::from(vec![b'y'; crate::wake_hub::limits::MAX_FRAME_BYTES]);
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
        "#9639: stalled UDS peer must trigger session write_framed deadline timeout"
    );
}

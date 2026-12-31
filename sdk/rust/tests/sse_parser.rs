// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use ai_memory_sdk::{SseEvent, SseParser};

#[test]
fn parses_events_across_arbitrary_byte_splits_and_line_endings() {
    let raw = concat!(
        ": heartbeat\r\n",
        "\r\n",
        "id: 1\r\n",
        "event: task.updated\r\n",
        "data: line1\r\n",
        "data: line2\r\n",
        "\r\n",
        "id: 2\n",
        "data: {\"ok\":true}\n",
        "\n",
        "id: 3\r",
        "data: cr-only\r",
        "\r",
    );

    let mut parser = SseParser::new(4096);
    let mut out = Vec::new();
    for chunk in raw.as_bytes().chunks(3) {
        out.extend(parser.push(chunk).expect("valid chunk"));
    }

    assert_eq!(
        out,
        vec![
            SseEvent::Message {
                seq: 1,
                event: "task.updated".into(),
                data: "line1\nline2".into(),
            },
            SseEvent::Message {
                seq: 2,
                event: "message".into(),
                data: "{\"ok\":true}".into(),
            },
            SseEvent::Message {
                seq: 3,
                event: "message".into(),
                data: "cr-only".into(),
            },
        ]
    );
}

#[test]
fn keepalive_comments_do_not_accumulate_frame_bytes() {
    let mut parser = SseParser::new(32);
    for _ in 0..200 {
        let evs = parser.push(b": keepalive\n").expect("heartbeat accepted");
        assert_eq!(evs, []);
    }
    let evs = parser
        .push(b"id: 1\ndata: ok\n\n")
        .expect("event after keepalives");
    assert_eq!(
        evs,
        vec![SseEvent::Message {
            seq: 1,
            event: "message".into(),
            data: "ok".into(),
        }]
    );

    // Single oversized comment line is still bounded fail-closed.
    assert!(parser.push(&[b':'; 33]).is_err());
}

#[test]
fn parses_lagged_watermark_and_rejects_malformed_frames() {
    let mut parser = SseParser::new(1024);
    let lagged = parser
        .push(b"id: 50\nevent: lagged\ndata: {\"min_retained_seq\":50,\"requested_seq\":12}\n\n")
        .expect("lagged with id");
    assert_eq!(
        lagged,
        vec![SseEvent::Lagged {
            seq: Some(50),
            min_retained_seq: 50,
            requested_seq: Some(12),
            data: "{\"min_retained_seq\":50,\"requested_seq\":12}".into(),
        }]
    );

    let lagged_no_id = parser
        .push(b"event: lagged\ndata: {\"min_retained_seq\":75}\n\n")
        .expect("lagged without id");
    assert_eq!(
        lagged_no_id,
        vec![SseEvent::Lagged {
            seq: None,
            min_retained_seq: 75,
            requested_seq: None,
            data: "{\"min_retained_seq\":75}".into(),
        }]
    );

    let ignored = parser
        .push(b"retry: 100\nfoo\nid: bad\0id\n\n")
        .expect("ignored empty frame");
    assert_eq!(ignored, []);

    assert!(
        parser
            .push(b"event: lagged\ndata: {\"oops\":true}\n\n")
            .is_err()
    );
    assert!(parser.push(b"id: abc\ndata: x\n\n").is_err());
    assert!(parser.push(b"data: missing-id\n\n").is_err());
    assert!(parser.push(&[0xff, 0xfe, b'\n']).is_err());

    let mut tiny = SseParser::new(8);
    assert!(tiny.push(b"data: 123456789\n\n").is_err());
}

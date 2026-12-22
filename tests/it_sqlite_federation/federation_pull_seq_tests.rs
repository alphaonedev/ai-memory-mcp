// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Relocated from `ai_memory::federation::pull_seq` (#10749 Phase 3C A13).

use ai_memory::federation::pull_seq_test_api::{SEQ_EPOCH_MAX_LEN, SeqParse, SeqReply};
use ai_memory::storage::sync_seq::PullSeqCursor;
use serde_json::json;

const EPOCH: &str = "0123456789abcdef0123456789abcdef";

fn reply(after: i64, next: i64) -> SeqReply {
    SeqReply {
        effective_after: after,
        next_seq: next,
        epoch: EPOCH.to_string(),
    }
}

#[test]
fn parse_table_9082() {
    let long = "a".repeat(SEQ_EPOCH_MAX_LEN + 1);
    let cases: Vec<(serde_json::Value, i64, SeqParse)> = vec![
        (json!({"next_since": null}), 5, SeqParse::Absent),
        (json!({"next_seq": null}), 5, SeqParse::Absent),
        (
            json!({"next_seq": 9, "after_seq": 5, "seq_epoch": EPOCH}),
            5,
            SeqParse::Seq(reply(5, 9)),
        ),
        (
            json!({"next_seq": 3, "after_seq": 0, "seq_epoch": EPOCH}),
            5,
            SeqParse::Seq(reply(0, 3)),
        ),
        (
            json!({"next_seq": -1, "after_seq": 0, "seq_epoch": EPOCH}),
            0,
            SeqParse::Malformed("next_seq is not an integer >= 0"),
        ),
        (
            json!({"next_seq": "9", "after_seq": 0, "seq_epoch": EPOCH}),
            0,
            SeqParse::Malformed("next_seq is not an integer >= 0"),
        ),
        (
            json!({"next_seq": 9, "seq_epoch": EPOCH}),
            0,
            SeqParse::Malformed("after_seq is missing or not an integer >= 0"),
        ),
        (
            json!({"next_seq": 9, "after_seq": 4, "seq_epoch": EPOCH}),
            5,
            SeqParse::Malformed("after_seq is neither the sent value nor 0"),
        ),
        (
            json!({"next_seq": 4, "after_seq": 5, "seq_epoch": EPOCH}),
            5,
            SeqParse::Malformed("next_seq is below the walked after_seq"),
        ),
        (
            json!({"next_seq": 9, "after_seq": 5}),
            5,
            SeqParse::Malformed("seq_epoch is missing or not a string"),
        ),
        (
            json!({"next_seq": 9, "after_seq": 5, "seq_epoch": ""}),
            5,
            SeqParse::Malformed("seq_epoch is not 1..=64 ASCII alphanumerics"),
        ),
        (
            json!({"next_seq": 9, "after_seq": 5, "seq_epoch": long}),
            5,
            SeqParse::Malformed("seq_epoch is not 1..=64 ASCII alphanumerics"),
        ),
        (
            json!({"next_seq": 9, "after_seq": 5, "seq_epoch": "ab\ncd"}),
            5,
            SeqParse::Malformed("seq_epoch is not 1..=64 ASCII alphanumerics"),
        ),
    ];
    for (body, sent, want) in cases {
        assert_eq!(SeqReply::parse(&body, sent), want, "body {body}");
    }
}

#[test]
fn foreign_epoch_rewalks_from_zero_9082() {
    let stored = PullSeqCursor {
        last_seq: Some(5),
        seq_epoch: Some("other".to_string()),
    };
    assert!(reply(5, 9).needs_rewalk(&stored));
    // The peer already walked from 0 under its new epoch: keep the walk.
    assert!(!reply(0, 3).needs_rewalk(&stored));
    let same = PullSeqCursor {
        last_seq: Some(5),
        seq_epoch: Some(EPOCH.to_string()),
    };
    assert!(!reply(5, 9).needs_rewalk(&same));
    assert!(!reply(5, 9).needs_rewalk(&PullSeqCursor::default()));
}

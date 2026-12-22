// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests for #10813 Wave 2 HTTP surfaces (CV-A2 attestation, CV-A3 SSE
//! push stream, CV-A4 leak-free JCS+JWS public Agent Card & extended card).

use super::*;
use crate::a2a::verify_signed_agent_card;
use ed25519_dalek::{SigningKey, VerifyingKey};

#[test]
fn public_card_builds_leak_free_and_verifies_jws_signature() {
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let vk: VerifyingKey = sk.verifying_key();
    set_agent_card_signing_key("daemon-k1".to_string(), sk);

    let val = build_public_card_json("https://agent.example").expect("build signed public card");
    let card: crate::a2a::wire::AgentCard =
        serde_json::from_value(val.clone()).expect("deserialize AgentCard");
    assert_eq!(card.capabilities.extended_agent_card, Some(false));
    assert!(card.signatures.as_ref().is_some_and(|s| !s.is_empty()));

    let verified_kids = verify_signed_agent_card(&card, |kid| (kid == "daemon-k1").then_some(vk))
        .expect("signed public card must verify");
    assert_eq!(verified_kids, vec!["daemon-k1"]);

    // Second call hits cache identically.
    let val2 = build_public_card_json("https://agent.example").expect("cached card");
    assert_eq!(val, val2);

    // Clear signing slot for test isolation.
    if let Ok(mut g) = card_signing_slot().write() {
        *g = None;
    }
    if let Ok(mut c) = card_cache_slot().write() {
        *c = None;
    }
}

#[test]
fn extended_card_exposes_delivery_stream_skill() {
    let val = get_extended_agent_card().expect("extended card");
    let resp: crate::a2a::ExtendedAgentCardResponse =
        serde_json::from_value(val).expect("deserialize ExtendedAgentCardResponse");
    assert_eq!(resp.card.capabilities.extended_agent_card, Some(true));
    assert!(resp.card.skills.iter().any(|s| s.id == "delivery-stream"));
}

#[test]
fn public_card_toggle_defaults_true_and_opts_out() {
    assert!(public_agent_card_enabled());
    set_public_agent_card_enabled(false);
    assert!(!public_agent_card_enabled());
    set_public_agent_card_enabled(true);
    assert!(public_agent_card_enabled());
}

#[test]
fn public_card_rate_limit_blocks_after_cap() {
    let bucket_a = "test-ip-a";
    let bucket_b = "test-ip-b";
    let limiter = CARD_RATE_LIMITER.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    limiter.lock().expect("lock").clear();
    assert!(check_public_card_rate_limit(bucket_a, 2));
    assert!(check_public_card_rate_limit(bucket_a, 2));
    assert!(!check_public_card_rate_limit(bucket_a, 2));
    // Distinct IP bucket stays unaffected.
    assert!(check_public_card_rate_limit(bucket_b, 2));
    limiter.lock().expect("lock").clear();
}

#[test]
fn sse_cursor_parser_prefers_last_event_id_and_rejects_bad_values() {
    let mut headers = HeaderMap::new();
    assert_eq!(stream::parse_cursor(&headers, None), Ok(0));
    assert_eq!(stream::parse_cursor(&headers, Some(42)), Ok(42));
    assert!(stream::parse_cursor(&headers, Some(-1)).is_err());

    headers.insert(stream::HEADER_LAST_EVENT_ID, HeaderValue::from_static("99"));
    assert_eq!(stream::parse_cursor(&headers, Some(42)), Ok(99));

    headers.insert(stream::HEADER_LAST_EVENT_ID, HeaderValue::from_static("-5"));
    assert!(stream::parse_cursor(&headers, None).is_err());

    headers.insert(
        stream::HEADER_LAST_EVENT_ID,
        HeaderValue::from_static("abc"),
    );
    assert!(stream::parse_cursor(&headers, None).is_err());
}

#[tokio::test]
async fn sse_broadcast_filters_recipients_and_deduplicates_seq() {
    use futures_core::Stream as _;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    let rx = subscribe_delivery_events();
    let bob_evt = crate::a2a::A2aDeliveryEvent {
        seq: 10,
        message_id: "m-bob".to_string(),
        task_id: "t-bob".to_string(),
        recipient_agent_id: "bob".to_string(),
        namespace: "default".to_string(),
        event_kind: "message_delivered".to_string(),
        created_at: "2026-12-22T00:00:00.000Z".to_string(),
    };
    let alice_old = crate::a2a::A2aDeliveryEvent {
        seq: 5,
        recipient_agent_id: "alice".to_string(),
        message_id: "m-old".to_string(),
        ..bob_evt.clone()
    };
    let alice_new = crate::a2a::A2aDeliveryEvent {
        seq: 12,
        recipient_agent_id: "alice".to_string(),
        message_id: "m-new".to_string(),
        ..bob_evt.clone()
    };
    publish_delivery_event(&bob_evt);
    publish_delivery_event(&alice_old);
    publish_delivery_event(&alice_new);

    let mut s = tokio_stream::wrappers::BroadcastStream::new(rx);
    let mut got_ids = Vec::new();
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut last_seq = 8i64;
    while let Poll::Ready(Some(Ok(evt))) = Pin::new(&mut s).poll_next(&mut cx) {
        if evt.recipient_agent_id == "alice" && evt.seq > last_seq {
            last_seq = evt.seq;
            got_ids.push(evt.message_id);
        }
    }
    assert_eq!(got_ids, vec!["m-new"]);
}

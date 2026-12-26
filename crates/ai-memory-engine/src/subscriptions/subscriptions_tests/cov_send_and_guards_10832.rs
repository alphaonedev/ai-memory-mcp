// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Targeted coverage for `subscriptions.rs`: `DispatchInFlightGuard::default`,
//! DNS SSRF failure in `send`, and all ACK size/read/decode/status/correlation
//! refusal branches.

#![cfg(test)]

use super::*;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;

#[test]
fn dispatch_in_flight_guard_default_tracks_count() {
    let before = dispatch_in_flight();
    let guard = DispatchInFlightGuard::default();
    assert!(
        dispatch_in_flight() > before,
        "DispatchInFlightGuard::default must increment DISPATCH_IN_FLIGHT"
    );
    drop(guard);
}

#[test]
fn send_returns_dns_ssrf_rejected_on_invalid_hostname_shape() {
    let oversized = format!("https://{}.invalid/hook", "a".repeat(70));
    let err = send(&oversized, "{}", "1700000000", None, "corr-dns-shape")
        .expect_err("oversized RFC 1035 label must fail DNS SSRF guard in send()");
    assert_eq!(err, dlq_reason::DNS_SSRF_REJECTED);
}

async fn ack_error_handler(request: axum::extract::Request) -> axum::response::Response {
    match request.uri().path() {
        "/ack-cl-too-large" => {
            let body = "x".repeat(WEBHOOK_ACK_MAX_BYTES + 16);
            (StatusCode::OK, body).into_response()
        }
        "/ack-invalid-utf8" => (StatusCode::OK, vec![0xFF_u8, 0xFE_u8]).into_response(),
        "/ack-stream-too-large" => {
            let half = (WEBHOOK_ACK_MAX_BYTES / 2) + 32;
            let c1 = axum::body::Bytes::from(vec![b'a'; half]);
            let c2 = axum::body::Bytes::from(vec![b'b'; half]);
            let stream = tokio_stream::iter([Ok::<_, std::io::Error>(c1), Ok(c2)]);
            let mut resp = (StatusCode::OK, axum::body::Body::from_stream(stream)).into_response();
            resp.headers_mut().remove(header::CONTENT_LENGTH);
            resp
        }
        "/ack-not-json" => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            "not-valid-json",
        )
            .into_response(),
        "/ack-bad-status" => (
            StatusCode::OK,
            axum::Json(serde_json::json!({
                "status": "nack",
                "correlation_id": "corr-10832",
            })),
        )
            .into_response(),
        "/ack-bad-corr" => (
            StatusCode::OK,
            axum::Json(serde_json::json!({
                "status": "ack",
                "correlation_id": "different-correlation-id",
            })),
        )
            .into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn send_ack_validation_error_paths() {
    crate::config::set_allow_loopback_webhooks(true);
    let pki = crate::test_support::tls_test_pki();
    let ca_pem = std::fs::read(&pki.ca_pem).expect("read test CA");
    install_dispatch_root_certificate(&ca_pem).expect("install test CA");

    let app = axum::Router::new().fallback(ack_error_handler);
    let base = crate::test_support::spawn_tls_mock(app).await;

    let cases = [
        ("/ack-cl-too-large", dlq_reason::ACK_TOO_LARGE),
        ("/ack-invalid-utf8", dlq_reason::ACK_READ),
        ("/ack-stream-too-large", dlq_reason::ACK_TOO_LARGE),
        ("/ack-not-json", dlq_reason::ACK_DECODE),
        ("/ack-bad-status", dlq_reason::ACK_STATUS_NOT_ACK),
        ("/ack-bad-corr", dlq_reason::ACK_CORR_MISMATCH),
    ];

    for (path, expected_reason) in cases {
        let url = format!("{base}{path}");
        let err =
            tokio::task::spawn_blocking(move || send(&url, "{}", "1700000000", None, "corr-10832"))
                .await
                .expect("join blocking send")
                .expect_err("invalid ACK response must fail send()");
        assert_eq!(err, expected_reason, "path {path}");
    }
}

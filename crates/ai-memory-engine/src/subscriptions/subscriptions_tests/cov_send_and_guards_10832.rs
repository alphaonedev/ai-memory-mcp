// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Targeted coverage for `subscriptions.rs`: `DispatchInFlightGuard::default`,
//! DNS SSRF failure in `send`, ACK size/decode/status/correlation refusals,
//! DNS resolver fail-open posture, and dispatch concurrency env parsing.

#![cfg(test)]

use super::*;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;

const CHILD_ROLE_ENV: &str = "AI_MEMORY_TEST_SUB_COV_10832_ROLE";

fn with_sink_tracing<T>(f: impl FnOnce() -> T) -> T {
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::sink)
        .finish();
    tracing::subscriber::with_default(subscriber, f)
}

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
    let err = with_sink_tracing(|| send(&oversized, "{}", "1700000000", None, "corr-dns-shape"))
        .expect_err("oversized RFC 1035 label must fail DNS SSRF guard in send()");
    assert_eq!(err, dlq_reason::DNS_SSRF_REJECTED);
}

async fn ack_cl_too_large() -> axum::response::Response {
    let body = "x".repeat(WEBHOOK_ACK_MAX_BYTES + 16);
    (StatusCode::OK, body).into_response()
}

async fn ack_stream_too_large() -> axum::response::Response {
    let half = (WEBHOOK_ACK_MAX_BYTES / 2) + 32;
    let c1 = axum::body::Bytes::from(vec![b'a'; half]);
    let c2 = axum::body::Bytes::from(vec![b'b'; half]);
    let stream = tokio_stream::iter([Ok::<_, std::io::Error>(c1), Ok(c2)]);
    let mut resp = (StatusCode::OK, axum::body::Body::from_stream(stream)).into_response();
    resp.headers_mut().remove(header::CONTENT_LENGTH);
    resp
}

async fn ack_not_json() -> axum::response::Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        "not-valid-json",
    )
        .into_response()
}

async fn ack_bad_status() -> axum::response::Response {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "status": "nack",
            "correlation_id": "corr-10832",
        })),
    )
        .into_response()
}

async fn ack_bad_corr() -> axum::response::Response {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "status": "ack",
            "correlation_id": "different-correlation-id",
        })),
    )
        .into_response()
}

#[tokio::test(flavor = "multi_thread")]
async fn send_ack_validation_error_paths() {
    crate::config::set_allow_loopback_webhooks(true);
    let pki = crate::test_support::tls_test_pki();
    let ca_pem = std::fs::read(&pki.ca_pem).expect("read test CA");
    install_dispatch_root_certificate(&ca_pem).expect("install test CA");

    let app = axum::Router::new()
        .route("/ack-cl-too-large", axum::routing::post(ack_cl_too_large))
        .route(
            "/ack-stream-too-large",
            axum::routing::post(ack_stream_too_large),
        )
        .route("/ack-not-json", axum::routing::post(ack_not_json))
        .route("/ack-bad-status", axum::routing::post(ack_bad_status))
        .route("/ack-bad-corr", axum::routing::post(ack_bad_corr));
    let base = crate::test_support::spawn_tls_mock(app).await;

    let cases = [
        ("/ack-cl-too-large", dlq_reason::ACK_TOO_LARGE),
        ("/ack-stream-too-large", dlq_reason::ACK_TOO_LARGE),
        ("/ack-not-json", dlq_reason::ACK_DECODE),
        ("/ack-bad-status", dlq_reason::ACK_STATUS_NOT_ACK),
        ("/ack-bad-corr", dlq_reason::ACK_CORR_MISMATCH),
    ];

    for (path, expected_reason) in cases {
        let url = format!("{base}{path}");
        let err = tokio::task::spawn_blocking(move || {
            with_sink_tracing(|| send(&url, "{}", "1700000000", None, "corr-10832"))
        })
        .await
        .expect("join blocking send")
        .expect_err("invalid ACK response must fail send()");
        assert_eq!(err, expected_reason, "path {path}");
    }
}

fn spawn_isolated_role(test_name: &str, role: &str, extra_env: &[(&str, &str)]) {
    let module = module_path!().split_once("::").expect("crate module").1;
    let filter = format!("{module}::{test_name}");
    let sandbox = crate::test_support::TestSandbox::new();
    let mut child = crate::test_support::SandboxedTestChild::new(
        "cov_send_and_guards_10832::spawn_isolated_role",
        &sandbox,
    )
    .args(["--exact", &filter, "--nocapture", "--test-threads=1"])
    .env(CHILD_ROLE_ENV, role);
    for (k, v) in extra_env {
        child = child.env(k, v);
    }
    let output = child
        .run_bounded(crate::test_support::TEST_CHILD_TIMEOUT, &filter)
        .expect("run isolated subscription child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed") && !stdout.contains("0 passed"),
        "isolated role {role} failed:\n{stdout}\n{stderr}"
    );
}

#[test]
fn validate_url_dns_fail_open_on_resolver_error_10832() {
    if std::env::var(CHILD_ROLE_ENV).as_deref() != Ok("dns-fail-open") {
        spawn_isolated_role(
            "validate_url_dns_fail_open_on_resolver_error_10832",
            "dns-fail-open",
            &[("AI_MEMORY_SSRF_GUARD_ALLOW_DNS_FAIL", "1")],
        );
        return;
    }
    super::webhook_ssrf_8203_tests::DNS_ANSWER.with_borrow_mut(|slot| {
        let prev = slot.replace((
            "fail-open-resolver.invalid:443".to_string(),
            Err(std::io::ErrorKind::TimedOut.into()),
        ));
        assert!(prev.is_none());
    });
    let (host, addrs) = with_sink_tracing(|| {
        validate_url_dns_with("https://fail-open-resolver.invalid:443/hook", false)
    })
    .expect("fail-open env must degrade resolver error to allow");
    assert_eq!(host, "fail-open-resolver.invalid");
    assert_eq!(addrs.len(), 0);
}

#[test]
fn dispatch_concurrency_bound_parses_env_and_override_10832() {
    match std::env::var(CHILD_ROLE_ENV).as_deref() {
        Ok("conc-valid") => {
            assert_eq!(dispatch_concurrency_bound(), 16);
        }
        Ok("conc-invalid") => {
            let bound = with_sink_tracing(dispatch_concurrency_bound);
            assert_eq!(bound, DEFAULT_WEBHOOK_DISPATCH_CONCURRENCY);
        }
        Ok("conc-override") => {
            assert_eq!(override_dispatch_concurrency_for_tests(12), Ok(()));
            assert_eq!(dispatch_concurrency_bound(), 12);
            assert_eq!(dispatch_semaphore_available_permits(), 12);
        }
        _ => {
            spawn_isolated_role(
                "dispatch_concurrency_bound_parses_env_and_override_10832",
                "conc-valid",
                &[("AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY", "16")],
            );
            spawn_isolated_role(
                "dispatch_concurrency_bound_parses_env_and_override_10832",
                "conc-invalid",
                &[("AI_MEMORY_WEBHOOK_DISPATCH_CONCURRENCY", "0")],
            );
            spawn_isolated_role(
                "dispatch_concurrency_bound_parses_env_and_override_10832",
                "conc-override",
                &[],
            );
        }
    }
}

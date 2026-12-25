// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![cfg(test)]

use super::*;

mod cov_send_and_guards_10832;
mod crud_and_signing_tests;
mod delivery_and_e2e_tests;
mod k6_dlq_and_replay_tests;
mod url_and_ssrf_tests;

pub(super) mod hex {
    pub fn encode_fallback(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

use crate::test_tmp_retain::SidecarTempFile;

/// #8119 — wall-clock deadline for a detached dispatcher thread to reach
/// its observable effect (ack row, receiver POST, DLQ row). The bound is
/// the dispatcher never acting, not a tight timing guess: a load-starved
/// runner can take many seconds for the thread, TLS round trip and
/// sqlite write.
pub(super) const K6_ACK_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// #8119 — interval between polls of the dispatcher's observable effect.
pub(super) const DISPATCH_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(100);

/// #8133, #8134 — observe-then-check-deadline poll shared by every
/// dispatcher test. Order per round: observe, return on success, break
/// once `deadline` has elapsed, then sleep. The final observation is
/// therefore never skipped by the deadline check. `Err` carries the
/// elapsed time; the caller's `observe` closure owns the last observed
/// state and reports it in the failure message.
///
/// Blocks the calling thread: call it from `spawn_blocking` or wrap it
/// in `tokio::task::block_in_place` on a multi-thread runtime.
pub(super) fn poll_until<T>(
    deadline: std::time::Duration,
    poll: std::time::Duration,
    mut observe: impl FnMut() -> Option<T>,
) -> Result<T, std::time::Duration> {
    let started = std::time::Instant::now();
    loop {
        if let Some(found) = observe() {
            return Ok(found);
        }
        if started.elapsed() >= deadline {
            return Err(started.elapsed());
        }
        std::thread::sleep(poll);
    }
}

/// Stand up a fresh on-disk SQLite at a tempfile path with the
/// production schema applied. Returns the path and keeps the file
/// alive via the returned `SidecarTempFile` (drop deletes it).
pub(super) fn fresh_db() -> (SidecarTempFile, std::path::PathBuf) {
    let f = SidecarTempFile::new().expect("tempfile");
    let p = f.path().to_path_buf();
    // Apply schema via the production opener so migrations run.
    let _ = crate::db::open(&p).expect("db::open");
    (f, p)
}

/// #3705 — how the in-process TLS receiver answers a delivery.
#[derive(Clone, Copy)]
pub(super) enum Reply {
    /// v0.7.0 K6 — a 2xx JSON ACK body whose `correlation_id` echoes
    /// the dispatched id from the `x-ai-memory-correlation-id` request
    /// header, so the legacy "2xx → success" tests satisfy K6's strict
    /// ACK contract without coupling to the exact UUID value.
    AckEcho,
    /// A bare status (4xx / 5xx ladders).
    Status(u16),
    /// `302` to `location` — the SSRF-pin-bypass shape.
    Redirect(&'static str),
}

/// One request the TLS receiver recorded.
#[derive(Clone, Debug)]
pub(super) struct Received {
    pub(super) path: String,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

#[derive(Clone)]
struct ReceiverState {
    reply: Reply,
    pub(super) received: std::sync::Arc<std::sync::Mutex<Vec<Received>>>,
}

/// #3705 — "only encrypted data in transit": an in-process TLS webhook
/// receiver. Serves the per-process test PKI leaf
/// (`crate::test_support::tls_test_pki`, SANs `127.0.0.1`/`localhost`)
/// through the SAME `crate::tls::serve_rustls_acceptor` the daemon
/// uses, and records every request so each assertion keeps its
/// subject (2xx → ok, 5xx → failure ladder, signature header present /
/// absent, correlation id, redirect NOT followed). `wiremock` is
/// plaintext-only and can no longer stand in: `validate_url` refuses
/// an `http://` target.
pub(super) struct TlsReceiver {
    pub(super) base: String,
    pub(super) received: std::sync::Arc<std::sync::Mutex<Vec<Received>>>,
}

impl TlsReceiver {
    fn hook_url(&self) -> String {
        format!("{}/hook", self.base)
    }

    fn received(&self) -> Vec<Received> {
        self.received
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

async fn receiver_handler(
    axum::extract::State(state): axum::extract::State<ReceiverState>,
    request: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let (parts, body) = request.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20)
        .await
        .unwrap_or_default();
    state
        .received
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(Received {
            path: parts.uri.path().to_string(),
            headers: parts.headers.clone(),
            body: bytes.to_vec(),
        });
    match state.reply {
        Reply::AckEcho => {
            let corr = parts
                .headers
                .get("x-ai-memory-correlation-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            (
                axum::http::StatusCode::OK,
                axum::Json(serde_json::json!({
                    "status": "ack",
                    "correlation_id": corr,
                })),
            )
                .into_response()
        }
        Reply::Status(code) => axum::http::StatusCode::from_u16(code)
            .expect("a valid status code")
            .into_response(),
        Reply::Redirect(location) => (
            axum::http::StatusCode::FOUND,
            [(axum::http::header::LOCATION, location)],
        )
            .into_response(),
    }
}

/// Stand up a TLS receiver answering `reply`, and install the test CA
/// as the dispatcher's extra root (`install_dispatch_root_certificate`:
/// first install wins, process-wide — every receiver in this binary
/// serves the ONE test PKI, so the first install is the right one).
pub(super) async fn spawn_tls_receiver(reply: Reply) -> TlsReceiver {
    crate::config::set_allow_loopback_webhooks(true);
    let pki = crate::test_support::tls_test_pki();
    let ca_pem = std::fs::read(&pki.ca_pem).expect("read the test CA");
    install_dispatch_root_certificate(&ca_pem)
        .expect("install the test CA as the dispatcher root (#3705)");
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = axum::Router::new()
        .fallback(receiver_handler)
        .with_state(ReceiverState {
            reply,
            received: received.clone(),
        });
    let base = crate::test_support::spawn_tls_mock(app).await;
    TlsReceiver { base, received }
}

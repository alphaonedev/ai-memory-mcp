// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! L1 `reqwest::Error` transport failure classification layered atop pure L0
//! [`ai_memory_core::url_display`].

pub use ai_memory_core::url_display::*;

/// Classify a `reqwest::Error` without retaining it — the error's `Display`
/// and its `source` chain both carry the full request URL (#3710).
#[must_use]
pub fn classify_reqwest_error(e: &reqwest::Error) -> TransportFailure {
    if e.is_builder() {
        TransportFailure::Builder
    } else if e.is_timeout() {
        TransportFailure::Timeout
    } else if e.is_connect() {
        TransportFailure::Connect
    } else if let Some(status) = e.status() {
        TransportFailure::Status(status.as_u16())
    } else if e.is_redirect() {
        TransportFailure::Redirect
    } else if e.is_decode() {
        TransportFailure::Decode
    } else if e.is_body() {
        TransportFailure::Body
    } else {
        TransportFailure::Request
    }
}

/// Extension trait restoring `TransportFailure::classify(&reqwest::Error)` at
/// every L1+ call site while keeping L0 `ai-memory-core` free of `reqwest`.
pub trait TransportFailureClassifyExt {
    /// Classify a `reqwest::Error` into the closed [`TransportFailure`] vocabulary.
    #[must_use]
    fn classify(e: &reqwest::Error) -> TransportFailure;
}

impl TransportFailureClassifyExt for TransportFailure {
    fn classify(e: &reqwest::Error) -> TransportFailure {
        classify_reqwest_error(e)
    }
}

/// `"network: <class>"` — the ONE rendering of a `reqwest::Error` for a
/// log line, an `anyhow` context or a stored record (#3710).
#[must_use]
pub fn network_failure(e: &reqwest::Error) -> String {
    crate::errors::msg::network(classify_reqwest_error(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREDS: &[&str] = &[
        "alice",
        "s3cr3t",
        "hooktoken",
        "qpw",
        "sslpw",
        "/etc/pg/client.key",
    ];

    fn assert_clean(rendered: &str) {
        for c in CREDS {
            assert!(!rendered.contains(c), "{c:?} leaked into {rendered:?}");
        }
    }

    #[test]
    fn network_failure_never_carries_the_request_url_3710() {
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .expect("client");
        let err = client
            .get("https://alice:s3cr3t@127.0.0.1:9/hooktoken?token=qpw")
            .send()
            .expect_err("closed port refuses");
        let raw = err.to_string();
        assert!(
            raw.contains("127.0.0.1:9"),
            "precondition: reqwest Display names the URL: {raw}"
        );
        let rendered = network_failure(&err);
        assert_clean(&rendered);
        assert!(!rendered.contains("127.0.0.1"), "{rendered}");
        assert!(rendered.starts_with("network: "), "{rendered}");
        assert!(
            matches!(
                classify_reqwest_error(&err),
                TransportFailure::Connect | TransportFailure::Request
            ),
            "{:?}",
            classify_reqwest_error(&err)
        );
    }
}

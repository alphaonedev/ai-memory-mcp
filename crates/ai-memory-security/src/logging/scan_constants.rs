// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared URL/credential scanner constants and span helper for `crate::logging`.
//!
//! Leaf submodule extracted from `src/logging.rs` so `bare_target_scan`,
//! `credential_scan`, `scan_charge`, and `url_scan` share one definition
//! without creating upward import cycles to `src/logging.rs`.

/// Mask substituted for the userinfo password portion of a URL by
/// `redact_url_password` / `redact_urls_in_message`. The username
/// and host stay readable so operators can still correlate the log
/// line with the deployment; only the secret is destroyed.
pub const URL_PASSWORD_MASK: &str = "****";

/// Delimiter between a URL scheme and its authority.
pub(super) const SCHEME_SEPARATOR: &str = "://";
/// Delimiters ending a host/port after any userinfo has been consumed.
pub(super) const AUTHORITY_TERMINATORS: [char; 3] = ['/', '?', '#'];
/// The generic credential noun used in compound option names.
const CREDENTIAL_OPTION_NOUN: &str = "credential";
/// Normalized substrings identifying credential-bearing option names.
pub(super) const CREDENTIAL_OPTION_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "pw",
    "secret",
    "token",
    "apikey",
    "apisecret",
    CREDENTIAL_OPTION_NOUN,
    "authorization",
    "authtoken",
    "bearer",
    "accesskey",
    "secretkey",
    "privatekey",
    "clientsecret",
    "session",
    "cookie",
    "jwt",
];
/// These short names are credentials only when the whole normalized key matches.
pub(super) const EXACT_CREDENTIAL_KEYS: &[&str] = &["key", "auth"];
/// Closing punctuation ends a keyless URL, but never an identified secret value.
pub(super) const KEYLESS_URL_TERMINATORS: [char; 3] = ['\'', ')', '>'];
/// Credential spans stop at physical line endings unless a quote owns the span.
pub(super) const CREDENTIAL_LINE_ENDS: [char; 2] = ['\n', '\r'];

/// Consume the entire ruled credential span, including whitespace and later assignments.
pub(super) fn connection_value_end(value: &str) -> usize {
    let quote = value.chars().next().filter(|ch| matches!(*ch, '\'' | '"'));
    let mut escaped = false;
    for (offset, ch) in value.char_indices() {
        if offset == 0 && quote.is_some() {
            continue;
        }
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if quote == Some(ch) {
            return offset + ch.len_utf8();
        } else if quote.is_none() && CREDENTIAL_LINE_ENDS.contains(&ch) {
            return offset;
        }
    }
    value.len()
}

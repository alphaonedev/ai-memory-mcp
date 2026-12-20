// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Single-pass detectors for URL userinfo passwords, Slack tokens/webhooks,
//! and Stripe secret keys (#8855).

use super::super::token_at;
use super::{at_word_start, find_ascii_ci, is_placeholder_value, merge_spans};

/// The separator between a URL scheme and its authority.
const URL_SCHEME_SEPARATOR: &str = "://";
/// The documentation pair `user:password` with the literal words accepted.
const DOC_URL_USER: &str = "user";
const DOC_URL_PASSWORD: &str = "password";

const SLACK_PREFIX: &[u8] = b"xox";
/// The Slack token type letters allowed after [`SLACK_PREFIX`].
const SLACK_TYPE_CHARS: &[u8] = b"abeprs";
const SLACK_TYPE_SEPARATOR: u8 = b'-';
/// The Slack app-level token prefix.
const SLACK_APP_PREFIX: &[u8] = b"xapp-";
/// Minimum token-character run after a Slack prefix for a Slack token.
const MIN_SLACK_BODY_LEN: usize = 10;
/// The Slack incoming-webhook path; the path after it is the secret.
const SLACK_WEBHOOK_PATH: &[u8] = b"hooks.slack.com/services/";

/// Stripe secret-key prefixes (compared case-insensitively). Publishable
/// keys (`pk_`) are public by design and are not listed.
const STRIPE_SECRET_PREFIXES: [&[u8]; 5] = [
    b"sk_live_",
    b"rk_live_",
    b"sk_test_",
    b"rk_test_",
    b"whsec_",
];
/// Minimum token-character run after a Stripe prefix.
const MIN_STRIPE_BODY_LEN: usize = 16;

// ── 1. URL userinfo password ──────────────────────────────────────────────

/// A byte of an RFC 3986 scheme: `ALPHA / DIGIT / "+" / "-" / "."`.
fn is_scheme_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-')
}

/// True when a scheme ends right before `sep`: the run of scheme bytes
/// before it (walked back no further than `floor`, the previous scan point,
/// so the walk is linear) holds an ASCII letter, i.e. its longest
/// ALPHA-led suffix is a non-empty RFC 3986 scheme.
///
/// decision: judge any RFC 3986 scheme (longest ALPHA-led suffix) over a
/// scheme list because the scheme grammar is the invariant (c).
fn scheme_before(bytes: &[u8], sep: usize, floor: usize) -> bool {
    let mut start = sep;
    while start > floor && is_scheme_byte(bytes[start - 1]) {
        start -= 1;
    }
    bytes[start..sep].iter().any(u8::is_ascii_alphabetic)
}

/// End of the URL token that starts at `from`: the first ASCII whitespace,
/// else the end of input. No other byte ends it (#8855): a password may hold
/// any byte, so a per-byte terminator (`/` `?` `#` a quote) would hide its
/// `@` and pass the URL whole. The userinfo then ends at the LAST `@` of
/// the token; a neighbour `@` in a path, query or JSON tail only widens the
/// mask of a line that is refused anyway.
fn authority_end(bytes: &[u8], from: usize) -> usize {
    let mut end = from;
    while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
        end += 1;
    }
    end
}

/// True when the authority opens with an RFC 3986 IP-literal host
/// (`[` hex digits, `:` and `.` `]`), then an optional all-digit port, then
/// the end or a path / query / fragment. Userinfo always precedes the host,
/// so such an authority holds none and a later `@` is in its path
/// (`http://[::1]:8080/a@b`). A bracket run of any other shape is judged
/// as userinfo as before.
fn ip_literal_host_first(authority: &[u8]) -> bool {
    let Some(rest) = authority.strip_prefix(b"[") else {
        return false;
    };
    let Some(close) = rest.iter().position(|&c| c == b']') else {
        return false;
    };
    if !rest[..close]
        .iter()
        .all(|&c| c.is_ascii_hexdigit() || matches!(c, b':' | b'.'))
    {
        return false;
    }
    let after = &rest[close + 1..];
    let mut k = 0usize;
    if after.first() == Some(&b':') {
        k = 1;
        while after.get(k).is_some_and(u8::is_ascii_digit) {
            k += 1;
        }
    }
    after.get(k).is_none_or(|c| matches!(c, b'/' | b'?' | b'#'))
}

pub(super) fn url_userinfo_password_spans(content: &str) -> Vec<(usize, usize)> {
    let bytes = content.as_bytes();
    let mut spans = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = content[from..].find(URL_SCHEME_SEPARATOR) {
        let sep = from + rel;
        let auth_start = sep + URL_SCHEME_SEPARATOR.len();
        if !scheme_before(bytes, sep, from) {
            from = auth_start;
            continue;
        }
        let auth_end = authority_end(bytes, auth_start);
        let authority = &bytes[auth_start..auth_end];
        if ip_literal_host_first(authority) {
            from = auth_end;
            continue;
        }
        // Userinfo ends at the LAST `@` of the authority; the password is
        // everything after the first `:` of the userinfo.
        if let Some(at) = authority.iter().rposition(|&c| c == b'@')
            && let Some(colon) = authority[..at].iter().position(|&c| c == b':')
        {
            let user = &content[auth_start..auth_start + colon];
            let pw_start = auth_start + colon + 1;
            let pw_end = auth_start + at;
            let password = &content[pw_start..pw_end];
            let doc_pair = user == DOC_URL_USER && password == DOC_URL_PASSWORD;
            if !password.is_empty() && !doc_pair && !is_placeholder_value(password) {
                spans.push((pw_start, pw_end));
            }
        }
        from = auth_end;
    }
    spans
}

// ── 3 + 4. Slack token / Stripe secret key ────────────────────────────────

/// Spans of `prefix` (ASCII case-insensitive, at a word start) followed by
/// at least `min_body` token characters.
fn prefixed_token_spans(
    content: &str,
    prefix: &[u8],
    min_body: usize,
    spans: &mut Vec<(usize, usize)>,
) {
    let bytes = content.as_bytes();
    let mut from = 0usize;
    while let Some(start) = find_ascii_ci(bytes, from, prefix) {
        let body_start = start + prefix.len();
        let body_end = body_start + token_at(content, body_start).len();
        if at_word_start(bytes, start) && body_end - body_start >= min_body {
            spans.push((start, body_end));
            from = body_end;
        } else {
            // `start` is an ASCII byte, so `start + 1` is a char boundary.
            from = start + 1;
        }
    }
}

pub(super) fn slack_token_spans(content: &str) -> Vec<(usize, usize)> {
    let bytes = content.as_bytes();
    let mut spans = Vec::new();
    let mut from = 0usize;
    while let Some(start) = find_ascii_ci(bytes, from, SLACK_PREFIX) {
        let type_at = start + SLACK_PREFIX.len();
        let typed = bytes
            .get(type_at)
            .is_some_and(|c| SLACK_TYPE_CHARS.contains(&c.to_ascii_lowercase()))
            && bytes.get(type_at + 1) == Some(&SLACK_TYPE_SEPARATOR);
        if !(typed && at_word_start(bytes, start)) {
            from = start + 1;
            continue;
        }
        let body_start = type_at + 2;
        let body_end = body_start + token_at(content, body_start).len();
        if body_end - body_start >= MIN_SLACK_BODY_LEN {
            spans.push((start, body_end));
            from = body_end;
        } else {
            from = start + 1;
        }
    }
    prefixed_token_spans(content, SLACK_APP_PREFIX, MIN_SLACK_BODY_LEN, &mut spans);
    // The webhook path after `hooks.slack.com/services/` is the secret.
    let mut from = 0usize;
    while let Some(at) = find_ascii_ci(bytes, from, SLACK_WEBHOOK_PATH) {
        let body_start = at + SLACK_WEBHOOK_PATH.len();
        let body_end = body_start + token_at(content, body_start).len();
        if body_end > body_start {
            spans.push((body_start, body_end));
        }
        from = body_end;
    }
    merge_spans(spans)
}

pub(super) fn stripe_live_key_spans(content: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for prefix in STRIPE_SECRET_PREFIXES {
        prefixed_token_spans(content, prefix, MIN_STRIPE_BODY_LEN, &mut spans);
    }
    merge_spans(spans)
}

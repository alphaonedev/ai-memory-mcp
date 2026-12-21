// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #8855 — detectors for four common credential forms the anchored prefix
//! table in the parent module does not cover. Round 2 makes each one fail
//! closed by construction instead of by a list of forms:
//!
//! 1. a URL userinfo password (`scheme://user:pass@host`) for ANY RFC 3986
//!    scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`), not a scheme
//!    list (invariant (c));
//! 2. a credential-named key with a value (invariants (a) and (b)): a key is
//!    credential-named when its normalised name (ASCII case folded,
//!    [`KEY_SEPARATORS`] dropped) CONTAINS a [`CREDENTIAL_KEY_WORDS`] entry,
//!    so no prefix or suffix clears it; its non-empty value is a finding
//!    unless the WHOLE value is proven a pure reference with no literal part
//!    ([`is_pure_reference`]). A default, a fallback, a literal beside a
//!    reference, a value on the next line, a block scalar and a continuation
//!    line are all findings, and the mask covers the whole logical value;
//! 3. a Slack token (`xox[abeprs]-`, `xapp-`, case-insensitive) and a Slack
//!    incoming-webhook path;
//! 4. a Stripe secret key (`sk_` / `rk_` live or test, `whsec_`,
//!    case-insensitive).
//!
//! Every scan is a single forward pass over ASCII bytes: each cursor only
//! moves forward and a scanned value or token is never re-scanned, so the
//! cost is linear in the input (the #8854 quadratic shape is not reproduced
//! here). Every slice boundary is an ASCII byte position, so multi-byte UTF-8
//! input can never split a code point. Forms that hide behind escapes,
//! invisible characters, fullwidth or homoglyph letters and `%XX` escapes
//! are caught by the decoded views of the parent's screen (`views.rs`,
//! invariant (d)), and the redacted copy is screened again there
//! (invariant (e)).

use super::{REDACTION_PLACEHOLDER, token_at};

pub(super) const KIND_URL_USERINFO_PASSWORD: &str = "url_userinfo_password";
pub(super) const KIND_PASSWORD_ASSIGNMENT: &str = "password_assignment";
pub(super) const KIND_SLACK_TOKEN: &str = "slack_token";
pub(super) const KIND_STRIPE_LIVE_KEY: &str = "stripe_live_key";

/// The separator between a URL scheme and its authority.
const URL_SCHEME_SEPARATOR: &str = "://";
/// The documentation pair `user:password` with the literal words accepted.
const DOC_URL_USER: &str = "user";
const DOC_URL_PASSWORD: &str = "password";

/// Credential words a normalised key name is screened for (invariant (a)).
const CREDENTIAL_KEY_WORDS: [&[u8]; 3] = [b"password", b"passwd", b"pwd"];
/// Longest [`CREDENTIAL_KEY_WORDS`] entry: the rolling window of the
/// normalised-name match.
const MAX_CREDENTIAL_WORD_LEN: usize = 8;
/// Bytes a key name may hold that its normalised form drops.
const KEY_SEPARATORS: [u8; 3] = [b'_', b'.', b'-'];
/// A key led by this byte is a command-line flag (`--password VALUE`).
const CLI_FLAG_SIGIL: u8 = b'-';
/// An operator-less key (`machine h login u password VALUE`) masks the next
/// token when it is secret-shaped: at least this many bytes, with an ASCII
/// letter and an ASCII digit. Prose words after a key stay clean.
const MIN_SECRET_SHAPED_LEN: usize = 8;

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

/// A masked value made only of `*` with at least this many characters.
const MIN_MASK_RUN: usize = 3;
const MASK_CHAR: u8 = b'*';
/// The sigil of a shell parameter reference.
const DOLLAR: char = '$';

/// A detector: returns the byte spans to replace, ascending, non-overlapping.
type Detector = fn(&str) -> Vec<(usize, usize)>;

/// Run the four detectors in order (each over the previous one's output, as
/// the parent table does) and return the rewritten content when any fired.
pub(crate) fn redact_credential_forms(
    content: &str,
    kinds: &mut Vec<&'static str>,
) -> Option<String> {
    let detectors: [(Detector, &'static str); 4] = [
        (stripe_live_key_spans, KIND_STRIPE_LIVE_KEY),
        (slack_token_spans, KIND_SLACK_TOKEN),
        (url_userinfo_password_spans, KIND_URL_USERINFO_PASSWORD),
        (password_assignment_spans, KIND_PASSWORD_ASSIGNMENT),
    ];
    let mut current: Option<String> = None;
    for (detect, kind) in detectors {
        let text = current.as_deref().unwrap_or(content);
        let spans = detect(text);
        if !spans.is_empty() {
            kinds.push(kind);
            current = Some(replace_spans(text, &spans));
        }
    }
    current
}

/// Replace each span with [`REDACTION_PLACEHOLDER`].
fn replace_spans(content: &str, spans: &[(usize, usize)]) -> String {
    let mut out = String::with_capacity(content.len());
    let mut cursor = 0usize;
    for &(start, end) in spans {
        out.push_str(&content[cursor..start]);
        out.push_str(REDACTION_PLACEHOLDER);
        cursor = end;
    }
    out.push_str(&content[cursor..]);
    out
}

/// Sort spans and drop any span that starts inside an earlier one, so
/// [`replace_spans`] gets ascending, non-overlapping input.
fn merge_spans(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            Some(last) if span.0 < last.1 => last.1 = last.1.max(span.1),
            _ => merged.push(span),
        }
    }
    merged
}

/// True when the byte before `at` cannot continue an identifier (so a
/// prefix inside a word, e.g. `risk_live_`, is not a Stripe key).
fn at_word_start(bytes: &[u8], at: usize) -> bool {
    at == 0 || !bytes[at - 1].is_ascii_alphanumeric()
}

/// The first position at or after `from` where `needle` starts, ASCII
/// case-insensitively. The needle is a short constant, so the walk is
/// linear in the input.
fn find_ascii_ci(bytes: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let last = bytes.len().checked_sub(needle.len())?;
    (from..=last).find(|&i| bytes[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

/// Named placeholder shapes accepted as a URL userinfo password: the
/// redaction placeholder itself (so a stored masked row re-screens clean),
/// `<…>`, `${IDENT}`, `$IDENT`, and a run of at least [`MIN_MASK_RUN`] `*`.
///
/// Each shape is judged over the WHOLE value (#9351): `<…>` holds no inner
/// `<` / `>`, and `${…}` is exactly `${IDENT}`.
fn is_placeholder_value(v: &str) -> bool {
    v == REDACTION_PLACEHOLDER
        || is_mask_run(v)
        || shape_grammar::is_angle_placeholder(v)
        || shape_grammar::is_brace_reference(v)
        || is_env_reference(v)
}

fn is_mask_run(v: &str) -> bool {
    v.len() >= MIN_MASK_RUN && v.bytes().all(|c| c == MASK_CHAR)
}

/// `$` followed by a shell identifier (`[A-Za-z_][A-Za-z0-9_]*`).
fn is_env_reference(v: &str) -> bool {
    let Some(name) = v.strip_prefix(DOLLAR) else {
        return false;
    };
    let mut chars = name.bytes();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// An environment-variable name in UPPER_SNAKE form (`[A-Z_][A-Z0-9_]*`).
fn is_upper_snake(name: &str) -> bool {
    let mut b = name.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_uppercase() || c == b'_')
        && b.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

/// `$NAME` or `${NAME}` with an UPPER_SNAKE name and nothing else.
///
/// decision: a pure reference names an UPPER_SNAKE variable over any
/// identifier because a literal glued to a reference (`$A<literal>`) is
/// otherwise indistinguishable from a longer name.
fn is_upper_reference(v: &str) -> bool {
    v.strip_prefix(DOLLAR).is_some_and(|rest| {
        is_upper_snake(rest)
            || rest
                .strip_prefix('{')
                .and_then(|r| r.strip_suffix('}'))
                .is_some_and(is_upper_snake)
    })
}

/// Invariant (b): true only when the WHOLE value is proven to carry no
/// literal part: the redaction placeholder, a `*` mask run, an UPPER_SNAKE
/// `$NAME` / `${NAME}` reference; and, unquoted only, one whole env lookup
/// ([`shape_grammar::env_lookup_shape`]), a null literal or an ellipsis.
/// A quoted value is a literal string, so a lookup or `null` inside quotes
/// is not a reference. Everything else is a finding.
fn is_pure_reference(v: &str, quoted: bool) -> bool {
    if v == REDACTION_PLACEHOLDER || is_mask_run(v) || is_upper_reference(v) {
        return true;
    }
    !quoted
        && (shape_grammar::env_lookup_shape(v) == shape_grammar::EnvShape::Whole
            || NULL_LITERALS.contains(&v)
            || ELLIPSIS_PLACEHOLDERS.contains(&v))
}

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

fn url_userinfo_password_spans(content: &str) -> Vec<(usize, usize)> {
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

use password_assignments::{
    ANNOTATION_TYPE_NAMES, ELLIPSIS_PLACEHOLDERS, ENV_LOOKUP_PREFIXES, JUDGED_TRAILERS,
    LIFETIME_SIGIL, NULL_LITERALS, ident_end, is_ident_byte, password_assignment_spans,
};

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

fn slack_token_spans(content: &str) -> Vec<(usize, usize)> {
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

fn stripe_live_key_spans(content: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for prefix in STRIPE_SECRET_PREFIXES {
        prefixed_token_spans(content, prefix, MIN_STRIPE_BODY_LEN, &mut spans);
    }
    merge_spans(spans)
}

mod password_assignments;
mod shape_grammar;

#[cfg(test)]
mod tests_9351;

#[cfg(test)]
mod tests {
    use super::{ENV_LOOKUP_PREFIXES, is_ident_byte};

    /// #8855 class invariant: an env-lookup prefix is matched with
    /// `starts_with`, so an entry ending in an identifier byte would accept
    /// any value that merely extends it (`os.environ_<secret>`). Every entry
    /// must end in the delimiter its lookup grammar requires, so a future
    /// bare entry is red here by construction.
    #[test]
    fn no_env_lookup_prefix_ends_in_an_identifier_character_8855() {
        for prefix in ENV_LOOKUP_PREFIXES {
            let last = prefix.as_bytes().last().copied();
            assert!(
                last.is_some_and(|c| !is_ident_byte(c)),
                "8855: env-lookup prefix {prefix:?} ends in an identifier character"
            );
        }
    }
}

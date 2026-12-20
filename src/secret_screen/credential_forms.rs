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

use super::REDACTION_PLACEHOLDER;

pub(super) const KIND_URL_USERINFO_PASSWORD: &str = "url_userinfo_password";
pub(super) const KIND_PASSWORD_ASSIGNMENT: &str = "password_assignment";
pub(super) const KIND_SLACK_TOKEN: &str = "slack_token";
pub(super) const KIND_STRIPE_LIVE_KEY: &str = "stripe_live_key";

/// Credential words a normalised key name is screened for (invariant (a)).
const CREDENTIAL_KEY_WORDS: [&[u8]; 3] = [b"password", b"passwd", b"pwd"];
/// Longest [`CREDENTIAL_KEY_WORDS`] entry: the rolling window of the
/// normalised-name match.
const MAX_CREDENTIAL_WORD_LEN: usize = 8;
/// Bytes a key name may hold that its normalised form drops.
const KEY_SEPARATORS: [u8; 3] = [b'_', b'.', b'-'];

/// A masked value made only of `*` with at least this many characters.
const MIN_MASK_RUN: usize = 3;
const MASK_CHAR: u8 = b'*';
/// The sigil of a shell parameter reference.
const DOLLAR: char = '$';

/// Base type names (before any `<` / `[`) that mark an unquoted value after
/// `:` as a type annotation (`password: String`), not a credential.
const ANNOTATION_TYPE_NAMES: [&str; 16] = [
    "String",
    "str",
    "string",
    "Option",
    "Secret",
    "SecretString",
    "SecretBox",
    "Zeroizing",
    "Vec",
    "Box",
    "Cow",
    "Arc",
    "bool",
    "bytes",
    "Bytes",
    "number",
];
/// Prefixes of an unquoted value that reads the secret from the environment
/// at run time instead of holding it. Every entry ends in the delimiter its
/// lookup grammar requires (`[` `(` `.` `{`), never in an identifier byte: a
/// bare `os.environ` would accept `os.environ_<secret>` (#8855). An entry
/// only names the HEAD of the grammar [`shape_grammar::env_lookup_shape`]
/// walks over the whole value (#9351); a head match alone accepts nothing.
/// Pinned by the child test modules.
const ENV_LOOKUP_PREFIXES: [&str; 12] = [
    "os.environ[",
    "os.environ.get(",
    "os.getenv(",
    "getenv(",
    "env::var(",
    "std::env::var(",
    "process.env.",
    "ENV[",
    "ENV.fetch(",
    "System.getenv(",
    "Environment.GetEnvironmentVariable(",
    "$ENV{",
];
/// Unquoted null literals: an absent value, not a credential.
const NULL_LITERALS: [&str; 5] = ["null", "None", "nil", "undefined", "NULL"];
/// Documentation ellipses standing in for an elided value.
const ELLIPSIS_PLACEHOLDERS: [&str; 2] = ["…", "..."];

/// The markdown code-span delimiter.
const CODE_SPAN_DELIMITER: char = '`';
/// The lifetime marker of a reference type (`&'a str`).
const LIFETIME_SIGIL: u8 = b'\'';
/// Bytes a judged value may carry at its right edge without being part of
/// it: the closing backtick of a markdown code span (`` `pwd=$X` ``) and a
/// list separator (`password: null,`).
const JUDGED_TRAILERS: [char; 3] = [CODE_SPAN_DELIMITER, ',', ';'];

/// A detector: returns the byte spans to replace, ascending, non-overlapping.
type Detector = fn(&str) -> Vec<(usize, usize)>;

/// Run the four detectors in order (each over the previous one's output, as
/// the parent table does) and return the rewritten content when any fired.
pub(super) fn redact_credential_forms(
    content: &str,
    kinds: &mut Vec<&'static str>,
) -> Option<String> {
    let detectors: [(Detector, &'static str); 4] = [
        (token_and_url::stripe_live_key_spans, KIND_STRIPE_LIVE_KEY),
        (token_and_url::slack_token_spans, KIND_SLACK_TOKEN),
        (
            token_and_url::url_userinfo_password_spans,
            KIND_URL_USERINFO_PASSWORD,
        ),
        (
            password_assignment::password_assignment_spans,
            KIND_PASSWORD_ASSIGNMENT,
        ),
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

fn skip_blanks(bytes: &[u8], mut at: usize) -> usize {
    while at < bytes.len() && matches!(bytes[at], b' ' | b'\t') {
        at += 1;
    }
    at
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn ident_end(bytes: &[u8], mut at: usize) -> usize {
    while at < bytes.len() && is_ident_byte(bytes[at]) {
        at += 1;
    }
    at
}

fn is_line_end(c: u8) -> bool {
    matches!(c, b'\n' | b'\r')
}

/// End of the line that holds `from`, without the trailing blanks.
fn line_content_end(bytes: &[u8], from: usize) -> usize {
    let mut line_end = from;
    while line_end < bytes.len() && bytes[line_end] != b'\n' {
        line_end += 1;
    }
    let mut end = line_end;
    while end > from && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    end
}

/// The first line-end byte (LF or CR) at or after `from`, else the end.
fn line_break_from(bytes: &[u8], mut from: usize) -> usize {
    while from < bytes.len() && !is_line_end(bytes[from]) {
        from += 1;
    }
    from
}

/// The start of the line after the line-end byte at `at` (CRLF aware).
fn line_start_after(bytes: &[u8], at: usize) -> usize {
    if bytes.get(at) == Some(&b'\r') && bytes.get(at + 1) == Some(&b'\n') {
        at + 2
    } else {
        at + 1
    }
}

/// Indentation (leading blanks) of the line that holds `at`. Called only
/// for a key whose value is empty on its line, so each line is walked back
/// at most once.
fn line_indent(bytes: &[u8], at: usize) -> usize {
    let line_start = bytes[..at]
        .iter()
        .rposition(|&c| is_line_end(c))
        .map_or(0, |p| p + 1);
    skip_blanks(bytes, line_start) - line_start
}

mod password_assignment;
mod shape_grammar;
mod token_and_url;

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

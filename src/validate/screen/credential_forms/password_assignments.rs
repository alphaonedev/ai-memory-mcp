// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Section 2 of `#8855` credential-form detection: credential-named key
//! assignments (split from `credential_forms.rs` to stay strictly under 800 LOC).

use super::{
    CLI_FLAG_SIGIL, CREDENTIAL_KEY_WORDS, KEY_SEPARATORS, MAX_CREDENTIAL_WORD_LEN,
    MIN_SECRET_SHAPED_LEN, is_pure_reference, shape_grammar,
};

// ── 2. credential-named key assignment ────────────────────────────────────

pub(super) fn skip_blanks(bytes: &[u8], mut at: usize) -> usize {
    while at < bytes.len() && matches!(bytes[at], b' ' | b'\t') {
        at += 1;
    }
    at
}

/// Base type names (before any `<` / `[`) that mark an unquoted value after
/// `:` as a type annotation (`password: String`), not a credential.
pub(super) const ANNOTATION_TYPE_NAMES: [&str; 16] = [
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
/// Rust reference-type sigil: `password: &str`, `password: &'a str`.
const REFERENCE_TYPE_SIGIL: u8 = b'&';
/// Prefixes of an unquoted value that reads the secret from the environment
/// at run time instead of holding it. Every entry ends in the delimiter its
/// lookup grammar requires (`[` `(` `.` `{`), never in an identifier byte: a
/// bare `os.environ` would accept `os.environ_<secret>` (#8855). An entry
/// only names the HEAD of the grammar [`shape_grammar::env_lookup_shape`]
/// walks over the whole value (#9351); a head match alone accepts nothing.
/// Pinned by the child test modules.
pub(super) const ENV_LOOKUP_PREFIXES: [&str; 12] = [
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
pub(super) const NULL_LITERALS: [&str; 5] = ["null", "None", "nil", "undefined", "NULL"];
/// Documentation ellipses standing in for an elided value.
pub(super) const ELLIPSIS_PLACEHOLDERS: [&str; 2] = ["…", "..."];

/// The markdown code-span delimiter.
const CODE_SPAN_DELIMITER: char = '`';
/// The lifetime marker of a reference type (`&'a str`).
pub(super) const LIFETIME_SIGIL: u8 = b'\'';
/// The mutability keyword of a reference type (`&mut String`).
const MUT_KEYWORD: &[u8] = b"mut";

pub(super) fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

pub(super) fn ident_end(bytes: &[u8], mut at: usize) -> usize {
    while at < bytes.len() && is_ident_byte(bytes[at]) {
        at += 1;
    }
    at
}

/// For a value led by [`REFERENCE_TYPE_SIGIL`] at `at`: the end of the type
/// expression when the shape is `&` [`'lifetime` blanks] [`mut` blanks] TYPE
/// with TYPE a whole [`shape_grammar::walk_type`] expression followed only by
/// what [`shape_grammar::annotation_suffix_ok`] allows (#9351: `&str.x`,
/// `&str@x` and `&String<X>x` are not annotations); `None` for anything else
/// (a credential such as `&S3cr3t`, or a YAML anchor). Each byte is read once.
fn reference_annotation_end(bytes: &[u8], at: usize) -> Option<usize> {
    let mut k = at + 1;
    if bytes.get(k) == Some(&LIFETIME_SIGIL) {
        let lifetime_end = ident_end(bytes, k + 1);
        let after = skip_blanks(bytes, lifetime_end);
        if lifetime_end == k + 1 || after == lifetime_end {
            return None;
        }
        k = after;
    }
    let mut_end = k + MUT_KEYWORD.len();
    if bytes.get(k..mut_end) == Some(MUT_KEYWORD) {
        let after = skip_blanks(bytes, mut_end);
        if after > mut_end {
            k = after;
        }
    }
    match shape_grammar::walk_type(bytes, k) {
        shape_grammar::TypeWalk::End(e) if shape_grammar::annotation_suffix_ok(bytes, e) => Some(e),
        _ => None,
    }
}

/// The escape byte inside a quoted value: `\q` and `\\` never close it.
const QUOTE_ESCAPE: u8 = b'\\';

fn is_line_end(c: u8) -> bool {
    matches!(c, b'\n' | b'\r')
}

/// The value that starts at `j` (after blanks): `(start, end, quoted)`.
/// The only ways a value ends (#8855): ASCII whitespace or the end of input
/// for an unquoted value; for a value that OPENED with a quote, only that
/// quote, a line end (LF or CR) or the end of input. Inside a quoted value
/// an escaped byte ([`QUOTE_ESCAPE`] then any byte but a line end) and a
/// doubled quote are part of the value, so `"a\"b"` and `'a''b'` are masked
/// whole. No other byte ends a value, so a byte inside a credential never
/// cuts the mask short (a per-byte terminator list fails open for every
/// byte it forgets). Every end is an ASCII byte or the end of input, so it
/// is a char boundary; each byte is read once.
fn value_at(bytes: &[u8], j: usize) -> (usize, usize, bool) {
    let j = skip_blanks(bytes, j);
    let quote = match bytes.get(j) {
        Some(&q @ (b'"' | b'\'')) => Some(q),
        _ => None,
    };
    let start = if quote.is_some() { j + 1 } else { j };
    let mut end = start;
    while end < bytes.len() {
        let c = bytes[end];
        match quote {
            None if c.is_ascii_whitespace() => break,
            None => end += 1,
            Some(_) if is_line_end(c) => break,
            Some(q) => {
                let next = bytes.get(end + 1).copied();
                let escaped = c == QUOTE_ESCAPE && next.is_some_and(|n| !is_line_end(n));
                if escaped || (c == q && next == Some(q)) {
                    end += 2;
                } else if c == q {
                    break;
                } else {
                    end += 1;
                }
            }
        }
    }
    (start, end, quote.is_some())
}

/// A byte of a key name: identifier bytes plus [`KEY_SEPARATORS`].
fn is_key_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || KEY_SEPARATORS.contains(&c)
}

fn key_run_end(bytes: &[u8], mut at: usize) -> usize {
    while at < bytes.len() && is_key_byte(bytes[at]) {
        at += 1;
    }
    at
}

/// Invariant (a): true when the key name, ASCII case folded with
/// [`KEY_SEPARATORS`] dropped, CONTAINS a [`CREDENTIAL_KEY_WORDS`] entry
/// (`DB_PASSWORD_PROD`, `password2`, `passwordConfirm`, `user-password`).
/// One forward walk with a fixed window.
fn is_credential_key(name: &[u8]) -> bool {
    let mut window = [0u8; MAX_CREDENTIAL_WORD_LEN];
    let mut filled = 0usize;
    for &c in name {
        if KEY_SEPARATORS.contains(&c) {
            continue;
        }
        window.copy_within(1.., 0);
        window[MAX_CREDENTIAL_WORD_LEN - 1] = c.to_ascii_lowercase();
        filled = (filled + 1).min(MAX_CREDENTIAL_WORD_LEN);
        let tail = &window[MAX_CREDENTIAL_WORD_LEN - filled..];
        if CREDENTIAL_KEY_WORDS.iter().any(|w| tail.ends_with(w)) {
            return true;
        }
    }
    false
}

/// The operator after a credential key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Operator {
    /// First byte after the operator.
    end: usize,
    /// A single `:` (YAML / JSON / struct field): only this operator can
    /// lead a type annotation or a block scalar.
    colon: bool,
    /// A comparison (`==` `===` `!=` `!==`): a bare identifier after it
    /// names a variable, not a literal.
    comparison: bool,
}

/// The operator after a key `key_start..key_end`: an optional closing quote
/// (plain or escaped, for JSON keys) and subscript bracket
/// (`config['password']`), optional blanks, then `=`, `:`, `:=`, `=>`, a
/// comparison (`==` `===` `!=` `!==`: the value compared is a literal too),
/// `,` after a quoted key (a function argument), or `>` after `<key` (an XML
/// element). `::` is a path separator, not an operator.
fn operator_after_key(bytes: &[u8], key_start: usize, key_end: usize) -> Option<Operator> {
    let mut j = key_end;
    let mut quoted_key = false;
    match (bytes.get(j), bytes.get(j + 1)) {
        (Some(b'"' | b'\''), _) => {
            j += 1;
            quoted_key = true;
        }
        (Some(&QUOTE_ESCAPE), Some(b'"' | b'\'')) => {
            j += 2;
            quoted_key = true;
        }
        _ => {}
    }
    if bytes.get(j) == Some(&b']') {
        j += 1;
    }
    j = skip_blanks(bytes, j);
    let rest = bytes.get(j..).unwrap_or_default();
    let op = |len: usize, colon: bool| {
        Some(Operator {
            end: j + len,
            colon,
            comparison: false,
        })
    };
    let comparison = |len: usize| {
        Some(Operator {
            end: j + len,
            colon: false,
            comparison: true,
        })
    };
    if rest.starts_with(b"===") || rest.starts_with(b"!==") {
        return comparison(3);
    }
    if rest.starts_with(b"==") || rest.starts_with(b"!=") {
        return comparison(2);
    }
    if rest.starts_with(b":=") || rest.starts_with(b"=>") {
        return op(2, false);
    }
    if rest.starts_with(b"::") {
        return None;
    }
    let xml_element = key_start > 0 && bytes[key_start - 1] == b'<';
    match rest.first() {
        Some(b'=') => op(1, false),
        Some(b':') => op(1, true),
        Some(b',') if quoted_key => op(1, false),
        Some(b'>') if xml_element && xml_element_closes(bytes, j + 1) => op(1, false),
        _ => None,
    }
}

/// True when the element text from `from` runs to a closing tag: the next
/// `<` opens `</`. `<password>` as a bare placeholder is no element. The
/// walk stops at the next `<`, which every later `<key` needs, so the
/// probes never overlap and the scan stays linear.
fn xml_element_closes(bytes: &[u8], from: usize) -> bool {
    bytes
        .get(from..)
        .and_then(|rest| rest.iter().position(|&c| c == b'<'))
        .is_some_and(|p| bytes.get(from + p + 1) == Some(&b'/'))
}

/// True when `bytes[start..end]` holds a credential assignment of its own
/// (`Option<&pwd=X>`). Such a value is never accepted as a type annotation:
/// the annotation would otherwise swallow the nested secret, since the
/// outer scan resumes past the whole value. One forward walk.
fn holds_password_assignment(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut k = start;
    while k < end {
        if !is_key_byte(bytes[k]) {
            k += 1;
            continue;
        }
        let run_end = key_run_end(bytes, k).min(end);
        if is_credential_key(&bytes[k..run_end])
            && operator_after_key(bytes, k, run_end).is_some_and(|op| op.end <= end)
        {
            return true;
        }
        k = run_end;
    }
    false
}

/// Bytes a judged value may carry at its right edge without being part of
/// it: the closing backtick of a markdown code span (`` `pwd=$X` ``) and a
/// list separator (`password: null,`).
pub(super) const JUDGED_TRAILERS: [char; 3] = [CODE_SPAN_DELIMITER, ',', ';'];

/// The unquoted value as [`is_pure_reference`] judges it: without the
/// [`JUDGED_TRAILERS`] at its end. Only the judgement drops them; the
/// masked span still covers the whole value.
fn judged_value(v: &str) -> &str {
    v.trim_end_matches(JUDGED_TRAILERS)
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

/// True when the bytes after a value ending at `at` close the statement:
/// after blanks, the end of input, a line end, a comment, or a separator
/// or closer of the enclosing construct. Anything else after a value is a
/// literal beside it (a fallback, a default, a concatenation).
fn tail_terminates(bytes: &[u8], at: usize) -> bool {
    let k = skip_blanks(bytes, at);
    bytes
        .get(k)
        .is_none_or(|&c| matches!(c, b'\n' | b'\r' | b'#' | b';' | b',' | b')' | b'}' | b']'))
}

/// Words that join a second value to the one before them
/// (`$X or "pw"`, `os.environ["X"] or "pw"`): after a value they make the
/// tail part of the value.
const FALLBACK_KEYWORDS: [&[u8]; 4] = [b"or", b"and", b"if", b"else"];

/// True when the bytes after a value ending at `at` are context, not more of
/// the value: they close the statement ([`tail_terminates`]), or, after at
/// least one blank, they start a word that is not a [`FALLBACK_KEYWORDS`]
/// entry, a shell `&&` list or a single `|` pipe. Anything else (a glued
/// byte, a quote, `+`, `||`, `??`, `.`, `(`, a fallback word) joins a second
/// part to the value, and the whole line is then the value.
fn tail_is_context(bytes: &[u8], at: usize) -> bool {
    if tail_terminates(bytes, at) {
        return true;
    }
    let k = skip_blanks(bytes, at);
    if k == at {
        return false;
    }
    let rest = &bytes[k..];
    if rest.starts_with(b"&&") {
        return true;
    }
    match rest.first() {
        Some(b'|') => rest.get(1) != Some(&b'|'),
        Some(&c) if is_ident_byte(c) => {
            let word = &rest[..ident_end(rest, 0)];
            !FALLBACK_KEYWORDS
                .iter()
                .any(|w| word.eq_ignore_ascii_case(w))
        }
        Some(&c) => !c.is_ascii(),
        None => true,
    }
}

/// True when the value opens more brackets than it closes: the value runs
/// on past its blank (`${X:- pw}`, `os.environ["X" pw]`), so the line from
/// the value is masked (the #9351 ruling for a broken lookup).
fn has_unclosed_opener(v: &[u8]) -> bool {
    let open = v.iter().filter(|c| matches!(c, b'(' | b'[' | b'{')).count();
    let close = v.iter().filter(|c| matches!(c, b')' | b']' | b'}')).count();
    open > close
}

/// Mask from `from` to the end of its line (at least to `min_end`); returns
/// the resume position.
fn mask_line(bytes: &[u8], from: usize, min_end: usize, spans: &mut Vec<(usize, usize)>) -> usize {
    let end = line_content_end(bytes, from).max(min_end);
    spans.push((from, end));
    end
}

/// The scan: every key run that is credential-named is judged; the cursor
/// only moves forward and never re-enters a judged value.
pub(super) fn password_assignment_spans(content: &str) -> Vec<(usize, usize)> {
    let bytes = content.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_key_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let key_end = key_run_end(bytes, i);
        let resume = if is_credential_key(&bytes[i..key_end]) {
            screen_key(content, i, key_end, &mut spans)
        } else {
            key_end
        };
        i = resume.max(key_end);
    }
    spans
}

/// Judge one credential key; returns the resume position.
fn screen_key(
    content: &str,
    key_start: usize,
    key_end: usize,
    spans: &mut Vec<(usize, usize)>,
) -> usize {
    let bytes = content.as_bytes();
    if let Some(op) = operator_after_key(bytes, key_start, key_end) {
        return value_after_operator(content, key_start, op, spans);
    }
    if !bytes
        .get(key_end)
        .is_some_and(|&c| matches!(c, b' ' | b'\t'))
    {
        return key_end;
    }
    let v = skip_blanks(bytes, key_end);
    if bytes.get(v).is_none_or(|&c| is_line_end(c)) {
        return key_end;
    }
    if bytes[key_start] == CLI_FLAG_SIGIL {
        return inline_value(content, v, false, spans);
    }
    let token_end = shape_grammar::token_end(bytes, v);
    let token = &content[v..token_end];
    if is_secret_shaped(token) && !is_pure_reference(token, false) {
        spans.push((v, token_end));
        return token_end;
    }
    key_end
}

/// A token that looks like a credential: at least [`MIN_SECRET_SHAPED_LEN`]
/// bytes with an ASCII letter and an ASCII digit.
fn is_secret_shaped(token: &str) -> bool {
    token.len() >= MIN_SECRET_SHAPED_LEN
        && token.bytes().any(|c| c.is_ascii_digit())
        && token.bytes().any(|c| c.is_ascii_alphabetic())
}

/// The value after an operator: a value on the next line, a continuation
/// line, a block scalar, or an inline value (invariant (b): every form
/// whose whole value is not a pure reference is masked whole).
fn value_after_operator(
    content: &str,
    key_start: usize,
    op: Operator,
    spans: &mut Vec<(usize, usize)>,
) -> usize {
    let bytes = content.as_bytes();
    let v = skip_blanks(bytes, op.end);
    let Some(&c) = bytes.get(v) else {
        return v;
    };
    if is_line_end(c) {
        return next_line_value(content, key_start, v, op.colon, spans);
    }
    if c == QUOTE_ESCAPE && bytes.get(v + 1).is_some_and(|&n| is_line_end(n)) {
        // `password = \` then the value on the continuation line.
        let next = line_start_after(bytes, v + 1);
        let end = line_content_end(bytes, next.min(bytes.len())).max(v + 1);
        spans.push((v, end));
        return end;
    }
    if op.comparison
        && let Some(end) = compared_variable_end(bytes, v)
    {
        return end;
    }
    if op.colon
        && let Some(header_end) = block_header_end(bytes, v)
    {
        return block_scalar(content, key_start, header_end, spans);
    }
    inline_value(content, v, op.colon, spans)
}

/// After a comparison: the end of a bare variable name at `v` (an ASCII
/// letter or `_`, then identifier bytes and `.`) that is not secret-shaped
/// and is followed by a blank, a closer or the end. A quoted value, a
/// number and a secret-shaped token stay literals and are judged as values.
fn compared_variable_end(bytes: &[u8], v: usize) -> Option<usize> {
    let first = *bytes.get(v)?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let mut end = v;
    while bytes
        .get(end)
        .is_some_and(|&c| is_ident_byte(c) || c == b'.')
    {
        end += 1;
    }
    let name = std::str::from_utf8(&bytes[v..end]).ok()?;
    let closed = bytes.get(end).is_none_or(|&c| {
        c.is_ascii_whitespace() || matches!(c, b')' | b'{' | b';' | b',' | b'&' | b'|')
    });
    (closed && !is_secret_shaped(name)).then_some(end)
}

/// A YAML block-scalar header at `v` (`|` or `>`, then chomping and
/// indentation indicators, then blanks and a line end): the header end.
fn block_header_end(bytes: &[u8], v: usize) -> Option<usize> {
    if !matches!(bytes.get(v), Some(b'|' | b'>')) {
        return None;
    }
    let mut k = v + 1;
    while bytes
        .get(k)
        .is_some_and(|&c| matches!(c, b'-' | b'+') || c.is_ascii_digit())
    {
        k += 1;
    }
    let k = skip_blanks(bytes, k);
    bytes.get(k).is_none_or(|&c| is_line_end(c)).then_some(k)
}

/// The block scalar after a header ending at `header_end`: the following
/// lines indented deeper than the key's line (blank lines inside). The
/// whole content, first byte to last, is judged as one value and masked as
/// one span.
fn block_scalar(
    content: &str,
    key_start: usize,
    header_end: usize,
    spans: &mut Vec<(usize, usize)>,
) -> usize {
    let bytes = content.as_bytes();
    let indent = line_indent(bytes, key_start);
    let mut first: Option<usize> = None;
    let mut last = header_end;
    let mut k = header_end;
    while k < bytes.len() {
        let line_start = line_start_after(bytes, k);
        let first_byte = skip_blanks(bytes, line_start);
        let line_break = line_break_from(bytes, first_byte);
        if first_byte == line_break {
            k = line_break;
            continue;
        }
        if first_byte - line_start <= indent {
            break;
        }
        first.get_or_insert(first_byte);
        last = line_content_end(bytes, first_byte).min(line_break);
        k = line_break;
    }
    let Some(first) = first else {
        return header_end;
    };
    if !is_pure_reference(&content[first..last], false) {
        spans.push((first, last));
    }
    last
}

/// The value on the line after a key whose value is empty on its own line:
/// taken when that line is indented deeper than the key's line, or when it
/// is a single token with no `=` that does not end in `:` (a key of its
/// own). Returns the resume position.
fn next_line_value(
    content: &str,
    key_start: usize,
    line_end: usize,
    colon: bool,
    spans: &mut Vec<(usize, usize)>,
) -> usize {
    let bytes = content.as_bytes();
    let line_start = line_start_after(bytes, line_end);
    let first_byte = skip_blanks(bytes, line_start);
    let line_break = line_break_from(bytes, first_byte);
    if first_byte == line_break {
        return line_end;
    }
    let line = &bytes[first_byte..line_content_end(bytes, first_byte).min(line_break)];
    let deeper = first_byte - line_start > line_indent(bytes, key_start);
    let single_token = !line.iter().any(u8::is_ascii_whitespace)
        && !line.contains(&b'=')
        && line.last() != Some(&b':');
    if !(deeper || single_token) {
        return line_end;
    }
    inline_value(content, first_byte, colon, spans)
}

/// Judge the value that starts at `v` on its line. Returns the resume
/// position.
fn inline_value(content: &str, v: usize, colon: bool, spans: &mut Vec<(usize, usize)>) -> usize {
    let bytes = content.as_bytes();
    let Some(&c) = bytes.get(v) else {
        return v;
    };
    if is_line_end(c) {
        return v;
    }
    if c == QUOTE_ESCAPE && matches!(bytes.get(v + 1), Some(b'"' | b'\'')) {
        // An escaped quote (a JSON string inside a string): the extent is
        // the escape grammar of the outer string, so the line is the value.
        return mask_line(bytes, v, v + 2, spans);
    }
    if matches!(c, b'"' | b'\'') {
        let (start, end, _) = value_at(bytes, v);
        let close_end = if bytes.get(end) == Some(&c) {
            end + 1
        } else {
            end
        };
        if !tail_is_context(bytes, close_end) {
            return mask_line(bytes, start, end, spans);
        }
        let literal = &content[start..end];
        if !literal.is_empty() && !is_pure_reference(literal, true) {
            spans.push((start, end));
        }
        return close_end;
    }
    let token_end = shape_grammar::token_end(bytes, v);
    let token = &content[v..token_end];
    let judged = judged_value(token);
    if judged.is_empty() {
        // Only trailers (`` `password=` `` in prose): no value at all.
        return token_end;
    }
    // A closing code-span backtick ends the statement: what follows is prose.
    let context = token.ends_with(CODE_SPAN_DELIMITER) || tail_is_context(bytes, token_end);
    if is_pure_reference(judged, false) {
        if context {
            return token_end;
        }
        return mask_line(bytes, v, token_end, spans);
    }
    if colon && let Some(resume) = annotation(content, v, token_end, spans) {
        return resume;
    }
    if context && !has_unclosed_opener(token.as_bytes()) {
        spans.push((v, token_end));
        return token_end;
    }
    mask_line(bytes, v, token_end, spans)
}

/// A type annotation after `:` (`password: String`, `pwd: &str`): `None`
/// when the value names no type. An accepted annotation resumes right after
/// the type, so a key later on the same line is still screened; an
/// initializer (`password: String = "x"`) is judged as the value. A broken
/// or suffixed type is masked.
fn annotation(
    content: &str,
    v: usize,
    token_end: usize,
    spans: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    let bytes = content.as_bytes();
    let end = if bytes[v] == REFERENCE_TYPE_SIGIL {
        // `&` naming no whole type: a credential, or a YAML anchor whose
        // anchored value follows on the same line; mask to the line end.
        let Some(e) = reference_annotation_end(bytes, v) else {
            return Some(mask_line(bytes, v, token_end, spans));
        };
        e
    } else {
        if holds_password_assignment(bytes, v, token_end) {
            return None;
        }
        match shape_grammar::walk_type(bytes, v) {
            shape_grammar::TypeWalk::NotType => return None,
            shape_grammar::TypeWalk::End(e) if shape_grammar::annotation_suffix_ok(bytes, e) => e,
            // A complete type then bytes no annotation holds: the token
            // from the type start is the finding.
            shape_grammar::TypeWalk::End(e) => {
                let mask_end = shape_grammar::token_end(bytes, e).max(token_end);
                spans.push((v, mask_end));
                return Some(mask_end);
            }
            // Unclosed, mismatched or over-nested: the line is the finding.
            shape_grammar::TypeWalk::Broken => {
                return Some(mask_line(bytes, v, token_end, spans));
            }
        }
    };
    let k = skip_blanks(bytes, end);
    if bytes.get(k) == Some(&b'=') && bytes.get(k + 1) != Some(&b'=') {
        let at = skip_blanks(bytes, k + 1);
        return Some(inline_value(content, at, false, spans));
    }
    Some(end)
}

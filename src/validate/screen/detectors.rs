// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::{
    AWS_AKIA_PREFIX, AWS_KEY_BODY_LEN, BEARER_PREFIX, BYTE_VALUE_BINS, KIND_AWS_ACCESS_KEY,
    KIND_JWT, MIN_PREFIXED_TOKEN_LEN, MIN_TOKEN_ENTROPY_BITS, PEM_BEGIN_MARKER,
    PEM_PRIVATE_KEY_MARKER, REDACTION_PLACEHOLDER, charge_scan,
};

/// `content[from..].find(pat)`, metered: charges the bytes up to the end of
/// the match (or the whole remainder when there is none).
pub(super) fn find_from(content: &str, from: usize, pat: &str) -> Option<usize> {
    let hay = &content[from..];
    let found = hay.find(pat);
    charge_scan(found.map_or(hay.len(), |rel| rel + pat.len()));
    found
}

/// Shannon entropy (bits/char) of a byte histogram over `len` bytes. The
/// bins are summed in index order, so one histogram always yields
/// bit-identical bits however it was built (#9599: the prefix detectors
/// maintain it incrementally instead of rebuilding it per candidate).
#[must_use]
pub(super) fn entropy_from_counts(counts: &[usize; BYTE_VALUE_BINS], len: usize) -> f64 {
    if len == 0 {
        return 0.0;
    }
    charge_scan(BYTE_VALUE_BINS);
    let len = len as f64;
    let mut h = 0.0;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

/// True for the token charset used by the prefix-based detectors
/// (base64url-ish: alnum plus `-`, `_`, `+`, `/`, `.`, `=`).
pub(super) fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '/' | '.' | '=')
}

/// True for the RFC 6750 `token68` charset of a `Bearer` credential: the
/// [`is_token_char`] set plus `~`. Only the Bearer detector uses it, so the
/// other prefix tokens (and the JWT segment count) keep their charset.
pub(super) fn is_token68_char(c: char) -> bool {
    is_token_char(c) || c == '~'
}

/// The contiguous token starting at byte offset `start` (over
/// [`is_token_char`]). Every accepted byte is ASCII, so the end is a char
/// boundary.
pub(super) fn token_at(content: &str, start: usize) -> &str {
    let bytes = content.as_bytes();
    let mut end = start;
    while end < bytes.len() && is_token_char(bytes[end] as char) {
        end += 1;
    }
    &content[start..end]
}

/// #9599 — the maximal token-char run, memoised for one content string.
/// Bytes `[from, end)` satisfy the caller's charset predicate and the byte
/// at `end` does not (or `end` is the input length), so the run starting at
/// ANY offset in `[from, end]` ends at `end`. Detector candidates only move
/// right, so a pass scans each run once: O(len) instead of one rescan per
/// candidate.
#[derive(Debug, Default)]
pub(super) struct TokenRun {
    from: usize,
    end: usize,
    valid: bool,
}

impl TokenRun {
    /// End offset of the [`is_token_char`] run starting at byte offset `pos`
    /// (equal to `pos` when the byte there is not a token char).
    fn end_at(&mut self, content: &str, pos: usize) -> usize {
        self.end_at_over(content, pos, is_token_char)
    }

    /// End offset of the `is_char` run starting at byte offset `pos`.
    /// Callers must pass the same `is_char` predicate for a given `TokenRun`.
    fn end_at_over(&mut self, content: &str, pos: usize, is_char: fn(char) -> bool) -> usize {
        if !(self.valid && self.from <= pos && pos <= self.end) {
            let bytes = content.as_bytes();
            let mut end = pos;
            while end < bytes.len() && is_char(bytes[end] as char) {
                end += 1;
            }
            charge_scan(end - pos);
            *self = Self {
                from: pos,
                end,
                valid: true,
            };
        }
        self.end
    }
}

/// #9599 — byte histogram of the suffix `content[pos..end]` of one token
/// run. A later candidate in the same run (same `end`, larger `pos`) drops
/// the bytes it skipped instead of recounting the whole suffix, so a pass
/// counts each byte at most twice.
#[derive(Debug)]
pub(super) struct SuffixCounts {
    pos: usize,
    end: usize,
    counts: [usize; BYTE_VALUE_BINS],
    valid: bool,
}

impl SuffixCounts {
    fn new() -> Self {
        Self {
            pos: 0,
            end: 0,
            counts: [0; BYTE_VALUE_BINS],
            valid: false,
        }
    }

    /// Shannon entropy of `content[pos..end]` (`pos <= end`), bit-identical
    /// to a fresh histogram of that slice.
    fn entropy(&mut self, content: &str, pos: usize, end: usize) -> f64 {
        let bytes = content.as_bytes();
        if self.valid && self.end == end && self.pos <= pos {
            // The histogram covers `[self.pos, end)` and `pos <= end`, so
            // every byte dropped here was counted: no count goes below 0.
            for &b in &bytes[self.pos..pos] {
                self.counts[b as usize] -= 1;
            }
            charge_scan(pos - self.pos);
        } else {
            self.counts = [0; BYTE_VALUE_BINS];
            for &b in &bytes[pos..end] {
                self.counts[b as usize] += 1;
            }
            charge_scan(end - pos);
            self.end = end;
            self.valid = true;
        }
        self.pos = pos;
        entropy_from_counts(&self.counts, end - pos)
    }
}

/// ASCII whitespace bytes that end a word run: space, tab, CR, LF, form feed
/// and vertical tab.
pub(super) fn is_run_break(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c | 0x0b)
}

/// Monotonic forward cursor for prefix token-boundary checks (#8452 / #9599).
///
/// The prefix at byte offset `pfx_start` is glued inside a plain word, and the
/// detector is suppressed, only when the byte before it is an ASCII letter or
/// digit and every byte of the run back to the previous whitespace byte (or
/// the start of the text) is an ASCII letter, digit, hyphen or underscore
/// (`task-` carries `sk-`, `v2sk-` carries `sk-`). Every other lead is a
/// boundary and the detector runs (fail closed): start of text, whitespace, a
/// hyphen or underscore right before the prefix (the #1844 contract:
/// `tag-sk-...` is masked), and any other ASCII or non-ASCII byte anywhere in
/// the run, so an escape, percent code, colour code or entity before a key is
/// never enumerated and never missed (3-agent vote 6def5ab6).
///
/// Advancing `cursor` strictly left-to-right inspects each byte at most once
/// across a full detector pass ($O(N)$ worst-case, composing cleanly with
/// `#9599` `scan_meter`).
pub(super) struct TokenBoundaryCursor {
    cursor: usize,
    run_plain: bool,
}

impl TokenBoundaryCursor {
    const fn new() -> Self {
        Self {
            cursor: 0,
            run_plain: true,
        }
    }

    /// True when the prefix at byte offset `pfx_start` (`pfx_start >= self.cursor`)
    /// begins a token.
    fn at_boundary(&mut self, content: &str, pfx_start: usize) -> bool {
        let bytes = content.as_bytes();
        let target = pfx_start.min(bytes.len());
        if self.cursor < target {
            for &b in &bytes[self.cursor..target] {
                if is_run_break(b) {
                    self.run_plain = true;
                } else if !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
                    self.run_plain = false;
                }
            }
            charge_scan(target - self.cursor);
            self.cursor = target;
        }
        let glued = self.run_plain && target > 0 && bytes[target - 1].is_ascii_alphanumeric();
        !glued
    }
}

/// Redact every `<prefix><token>` whose token clears the length + entropy
/// floor. Returns the rewritten string when at least one was redacted (and
/// pushes `kind`), else `None`.
///
/// #9599: every candidate is still judged on its own full token (the run
/// from its token start), exactly as before; the run end and the suffix
/// histogram are memoised per run, so the pass is linear in the input.
pub(super) fn redact_prefixed_tokens(
    content: &str,
    prefix: &str,
    kind: &'static str,
    kinds: &mut Vec<&'static str>,
) -> Option<String> {
    let mut out = String::with_capacity(content.len());
    let mut search_from = 0usize;
    let mut hit = false;
    let mut run = TokenRun::default();
    let mut suffix = SuffixCounts::new();
    let mut boundary = TokenBoundaryCursor::new();
    while let Some(rel) = find_from(content, search_from, prefix) {
        let pfx_start = search_from + rel;
        let token_start = pfx_start + prefix.len();
        // A Bearer credential is token68 (`~` included), so a `~` inside
        // it never ends the mask early (#8855), while preserving #9599 O(len)
        // run memoisation.
        let token_end = if prefix == BEARER_PREFIX {
            run.end_at_over(content, token_start, is_token68_char)
        } else {
            run.end_at(content, token_start)
        };
        // Bearer's prefix includes the space; its token starts after it.
        if boundary.at_boundary(content, pfx_start)
            && token_end - token_start >= MIN_PREFIXED_TOKEN_LEN
            && suffix.entropy(content, token_start, token_end) >= MIN_TOKEN_ENTROPY_BITS
        {
            out.push_str(&content[search_from..pfx_start]);
            out.push_str(REDACTION_PLACEHOLDER);
            search_from = token_end;
            hit = true;
        } else {
            // Not a secret — keep the prefix, advance past it.
            out.push_str(&content[search_from..token_start]);
            search_from = token_start;
        }
    }
    if hit {
        out.push_str(&content[search_from..]);
        kinds.push(kind);
        Some(out)
    } else {
        None
    }
}

/// Redact `AKIA` + 16 uppercase-alnum access-key ids.
///
/// #9599: the verdict reads only the 16-byte window after `AKIA` (uppercase
/// and digits are token chars, so "the token there is at least 16 long and
/// its first 16 bytes are uppercase-alnum" is exactly "the 16-byte window
/// exists and is uppercase-alnum"); no run is scanned.
pub(super) fn redact_aws_keys(content: &str, kinds: &mut Vec<&'static str>) -> Option<String> {
    let mut out = String::with_capacity(content.len());
    let mut search_from = 0usize;
    let mut hit = false;
    let mut boundary = TokenBoundaryCursor::new();
    while let Some(rel) = find_from(content, search_from, AWS_AKIA_PREFIX) {
        let start = search_from + rel;
        let body_start = start + AWS_AKIA_PREFIX.len();
        let body_end = body_start.saturating_add(AWS_KEY_BODY_LEN);
        let is_key = boundary.at_boundary(content, start)
            && content
                .as_bytes()
                .get(body_start..body_end)
                .is_some_and(|body| {
                    charge_scan(AWS_KEY_BODY_LEN);
                    body.iter()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                });
        if is_key {
            out.push_str(&content[search_from..start]);
            out.push_str(REDACTION_PLACEHOLDER);
            search_from = body_end;
            hit = true;
        } else {
            out.push_str(&content[search_from..body_start]);
            search_from = body_start;
        }
    }
    if hit {
        out.push_str(&content[search_from..]);
        kinds.push(KIND_AWS_ACCESS_KEY);
        Some(out)
    } else {
        None
    }
}

/// The JOSE header marker every compact JWS starts with (`{"` base64url).
pub(super) const JWT_HEADER_MARKER: &str = "eyJ";
/// Minimum length of each of the three JWS segments.
pub(super) const JWT_MIN_SEGMENT_LEN: usize = 8;

/// True when `token` is a strict compact JWS: `eyJ` header + exactly three
/// base64url (`[A-Za-z0-9_-]`) segments each ≥ 8 chars. Shared by the
/// attestation-leaf carve-out ([`carveout_string_is_attestation_leaf`], #9362 /
/// Wave-2 B1); [`redact_jwts`] applies the same shape through [`jwt_shape`].
#[must_use]
pub(super) fn looks_like_jwt(token: &str) -> bool {
    if !token.starts_with(JWT_HEADER_MARKER) {
        return false;
    }
    let mut n = 0usize;
    for seg in token.split('.') {
        if seg.len() < JWT_MIN_SEGMENT_LEN
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
        n += 1;
        if n > 3 {
            return false;
        }
    }
    n == 3
}

/// [`looks_like_jwt`] for the token `content[start..end]` that starts with
/// [`JWT_HEADER_MARKER`], given the offsets of the dots inside it: exactly
/// two dots and three segments of at least [`JWT_MIN_SEGMENT_LEN`] each.
pub(super) fn jwt_shape(start: usize, end: usize, dots: &[usize]) -> bool {
    match dots {
        [first, second] => {
            first - start >= JWT_MIN_SEGMENT_LEN
                && second - first - 1 >= JWT_MIN_SEGMENT_LEN
                && end - second - 1 >= JWT_MIN_SEGMENT_LEN
        }
        _ => false,
    }
}

/// #9599 — the token run under the JWT detector plus the offsets of its
/// dots, memoised like [`TokenRun`]. The dots inside the token at a
/// candidate are the suffix of `dots` from the first dot at or after it;
/// `next_dot` is a cursor that only moves right to that dot, one dot per
/// step, so all the lookups of one run cost at most its dot count and the
/// pass stays linear. `from` is the last position served: a call at a
/// smaller position rescans instead of reading a cursor already past it.
#[derive(Debug, Default)]
pub(crate) struct DottedRun {
    /// The last position served (the cursor is valid for any `pos >= from`).
    from: usize,
    end: usize,
    valid: bool,
    dots: Vec<usize>,
    next_dot: usize,
}

impl DottedRun {
    /// `(end, dots in [pos, end))` of the token run starting at `pos`.
    pub(crate) fn at(&mut self, content: &str, pos: usize) -> (usize, &[usize]) {
        if !(self.valid && self.from <= pos && pos <= self.end) {
            let bytes = content.as_bytes();
            self.dots.clear();
            let mut end = pos;
            while end < bytes.len() && is_token_char(bytes[end] as char) {
                if bytes[end] == b'.' {
                    self.dots.push(end);
                }
                end += 1;
            }
            charge_scan(end - pos);
            self.from = pos;
            self.end = end;
            self.valid = true;
            self.next_dot = 0;
        }
        // Forward-only cursor: each dot is stepped over at most once per run.
        // The meter charges the steps the loop takes, not how far the cursor
        // moved, so a cursor that restarted would be charged its real cost.
        let mut next = self.next_dot;
        let mut steps = 0usize;
        while self.dots.get(next).is_some_and(|&d| d < pos) {
            next += 1;
            steps += 1;
        }
        charge_scan(steps);
        self.next_dot = next;
        self.from = pos;
        (self.end, &self.dots[self.next_dot..])
    }
}

/// Redact JWTs: `<seg>.<seg>.<seg>` of base64url chars, each ≥ 8 long, the
/// first segment starting with `eyJ` (the `{"` JOSE header marker) so we do
/// not flag arbitrary dotted identifiers.
///
/// #9599: each candidate is judged on its own full token exactly as before;
/// the run end and its dot offsets are memoised per run and the dot lookup
/// is a forward-only cursor ([`DottedRun`]), so the pass is linear in the
/// input (pinned by `jwt_dotted_run_cost_is_linear_9599`).
pub(crate) fn redact_jwts(content: &str, kinds: &mut Vec<&'static str>) -> Option<String> {
    let mut out = String::with_capacity(content.len());
    let mut search_from = 0usize;
    let mut hit = false;
    let mut run = DottedRun::default();
    while let Some(rel) = find_from(content, search_from, JWT_HEADER_MARKER) {
        let start = search_from + rel;
        let (token_end, dots) = run.at(content, start);
        if jwt_shape(start, token_end, dots) {
            out.push_str(&content[search_from..start]);
            out.push_str(REDACTION_PLACEHOLDER);
            search_from = token_end;
            hit = true;
        } else {
            out.push_str(&content[search_from..start + JWT_HEADER_MARKER.len()]);
            search_from = start + JWT_HEADER_MARKER.len();
        }
    }
    if hit {
        out.push_str(&content[search_from..]);
        kinds.push(KIND_JWT);
        Some(out)
    } else {
        None
    }
}

/// Redact every PEM PRIVATE-KEY block (`-----BEGIN … PRIVATE KEY-----` …
/// `-----END … PRIVATE KEY-----`), each span bounded to its OWN block
/// (#2387): a non-key PEM block (e.g. `-----BEGIN CERTIFICATE-----`) and
/// all surrounding prose are preserved byte-for-byte, and a truncated key
/// block (header, no footer) is redacted only up to the next `-----BEGIN`
/// marker (or the end of input when none follows) — a later block can
/// never be swallowed into a key's span.
///
/// Pre-#2387 the scan looked for the SECOND `PRIVATE KEY-----` occurrence
/// after ANY `-----BEGIN` across the WHOLE remainder, so a certificate
/// followed by a key folded into ONE redacted span, and a non-key `BEGIN`
/// after a key block hit the no-footer fallback and wiped the ENTIRE
/// remainder including non-secret prose. Both shapes are funnel-FORCED on
/// the federation-receive / import redact path (`redact_for_storage` —
/// `refuse` degrades to `redact` there), so the over-redaction destroyed
/// non-secret durable content and diverged replicas.
pub(super) fn redact_pem_blocks(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut rest = content;
    while let Some(begin) = find_from(rest, 0, PEM_BEGIN_MARKER) {
        out.push_str(&rest[..begin]);
        // The scan advances within `rest` — NOT re-sliced from the original
        // `content` (FBL-16: re-basing to `content` reproduced the same tail
        // on the 2nd equal-length block, looping forever). Every arm below
        // strictly shrinks `rest`, so the scan is bounded O(len).
        rest = &rest[begin..];
        // #2387 — bound this block's span at the NEXT `-----BEGIN` so a
        // later block (key or not) can never be folded into this one.
        let region_end = find_from(rest, PEM_BEGIN_MARKER.len(), PEM_BEGIN_MARKER)
            .map_or(rest.len(), |rel| PEM_BEGIN_MARKER.len() + rel);
        let region = &rest[..region_end];
        charge_scan(region.len());
        // Within the bounded region the FIRST `PRIVATE KEY-----` closes a
        // key HEADER and the SECOND closes the FOOTER (the pre-#2387 scan
        // used the same first/second rule, just unbounded).
        let mut key_markers = region.match_indices(PEM_PRIVATE_KEY_MARKER);
        let header = key_markers.next();
        let footer = key_markers.next();
        match (header, footer) {
            (Some(_), Some((footer_at, _))) => {
                // Complete private-key block: redact through its OWN footer.
                // Region text after the footer (prose before the next BEGIN)
                // is preserved by the next iteration's prefix copy.
                out.push_str(REDACTION_PLACEHOLDER);
                rest = &rest[footer_at + PEM_PRIVATE_KEY_MARKER.len()..];
            }
            (Some(_), None) => {
                // Truncated key block (header, no footer): redact the
                // bounded region only — never past the next `-----BEGIN`.
                out.push_str(REDACTION_PLACEHOLDER);
                rest = &rest[region_end..];
            }
            (None, _) => {
                // Non-key PEM block (certificate, CSR, public key, …) or a
                // dangling `-----BEGIN` fragment: not credential material —
                // preserved verbatim.
                out.push_str(region);
                rest = &rest[region_end..];
            }
        }
    }
    out.push_str(rest);
    out
}

// ── Process-wide resolved mode ───────────────────────────────────────────

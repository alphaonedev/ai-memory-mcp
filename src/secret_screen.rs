// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.8.1 W1 / gap G29 — pre-write credential screening.
//!
//! Every store surface (`memory_store` MCP, `POST /api/v1/memories`, CLI)
//! historically accepted caller content with **zero credential screening**:
//! `validate::validate_content` checks shape + length only, so a pasted
//! private key / API token / passphrase was persisted, FTS-indexed,
//! embedded, federated, and surfaced verbatim on recall + forensic export.
//! This module is the **best-effort** screen that closes that leak on the
//! write path (and, via [`crate::secret_screen`] callers, at egress).
//!
//! # Design (5-agent crossroads vote `4d3ea1c5`)
//!
//! * **Anchored structural detectors first; entropy is only a TIEBREAK.**
//!   Shannon entropy alone cannot tell a base64 image thumbnail, a 40-hex
//!   git SHA, or a dashed UUID from a credential, so this module NEVER
//!   refuses on entropy alone. Each detector is a named, anchored pattern
//!   (a vendor/format prefix + a charset + a length floor); entropy is
//!   consulted only to confirm a prefix match is high-density enough to be
//!   a real secret (so `sk-example` / `ghp_REDACTED_in_docs` do not trip).
//!   Benign high-entropy content (UUID / hex hash / base64 blob) passes by
//!   construction — it matches no anchored prefix.
//!
//! * **Origin-aware disposition is the CALLER's choice, not this module's.**
//!   This module reports WHAT it found ([`ScreenOutcome`]); the SAL write
//!   sites decide REFUSE (caller-origin writes) vs REDACT (federation
//!   receive / L2 recovery / internal re-store, where a refusal would break
//!   CRDT convergence or the capture-first guarantee). See
//!   [`SecretScreenMode`].
//!
//! * **Credential forms without a vendor prefix (#8855).** The submodule
//!   `credential_forms` adds four single-pass detectors run after the
//!   prefix table: a URL userinfo password for database and broker schemes
//!   (`postgres://user:pass@host`), a `password` / `passwd` / `pwd`
//!   assignment (`:`, `=`, `:=`, `=>`), a Slack `xox[abprs]-` token and a
//!   Stripe `sk_live_` / `rk_live_` key. Placeholders, type annotations,
//!   environment lookups and comparisons are accepted by named shape only.
//!
//! The patterns are named consts (pm-v3.1: no scattered magic literals).
//! This file is on the `check-vendor-literals.sh` allow-list because the
//! detector table legitimately names vendor token prefixes (`xai-`, `sk-`,
//! `ghp_`) — they are the routing key of a credential pattern, exactly the
//! `src/mine.rs::Format::Claude` precedent.

use std::sync::OnceLock;

/// Per-write screening disposition.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    serde::Deserialize,
    serde::Serialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SecretScreenMode {
    /// No screening — byte-identical to the pre-W1 write path. The explicit
    /// opt-out (mirrors the secure-default convention of
    /// `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`).
    Off,
    /// Store the row but replace each detected credential span with a
    /// redaction placeholder; emit a `secret.redacted` audit row. The
    /// forced mode on federation-receive / recovery / internal re-store
    /// paths (a refusal there would break convergence / capture-first).
    Redact,
    /// Refuse the write with a typed error; emit a `secret.refused` audit
    /// row. The secure default for caller-origin writes.
    #[default]
    Refuse,
}

impl SecretScreenMode {
    /// Parse the `AI_MEMORY_SECRET_SCREEN_MODE` token (case-insensitive,
    /// trimmed). Unrecognized → `None` so the resolver can fall through to
    /// the next precedence layer.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "redact" => Some(Self::Redact),
            "refuse" => Some(Self::Refuse),
            _ => None,
        }
    }

    /// The canonical lowercase token (for config echo / audit).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Redact => "redact",
            Self::Refuse => "refuse",
        }
    }

    /// Strictness ordering for signed-store reconciliation (#9555):
    /// `Off (0) < Redact (1) < Refuse (2)`.
    #[must_use]
    pub const fn strictness(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Redact => 1,
            Self::Refuse => 2,
        }
    }
}

/// The result of screening one content string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScreenOutcome {
    /// No credential pattern detected — store the content unchanged.
    Clean,
    /// One or more credential patterns detected.
    Hit {
        /// The distinct detector kinds that fired (sorted, deduped) — for
        /// the audit row + the refusal reason.
        kinds: Vec<&'static str>,
        /// The content with every detected span replaced by
        /// [`REDACTION_PLACEHOLDER`] (used by REDACT mode).
        redacted: String,
    },
}

/// The span replacement used in REDACT mode.
pub const REDACTION_PLACEHOLDER: &str = "[REDACTED:secret]";

mod credential_forms;
mod views;

pub use views::{
    KIND_DEPTH_BOUND, KIND_RESIDUAL, KIND_SIZE_BOUND, MAX_NESTED_SCREEN_DEPTH,
    MAX_VIEW_SCREEN_BYTES,
};

/// #8855 round 2 (ruling (e)) — a write funnel's refusal of a row whose
/// redacted copy still screens as a hit ([`KIND_RESIDUAL`]). No row is
/// stored from such a copy; the [`std::fmt::Display`] text is the exact
/// reason the funnels return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidualRefusal {
    /// The sorted, deduplicated kinds of every residual field.
    pub kinds: Vec<&'static str>,
}

impl std::fmt::Display for ResidualRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "content rejected: credential material remains after redaction ({}); \
             the write is refused and no row is stored",
            self.kinds.join(", ")
        )
    }
}

impl std::error::Error for ResidualRefusal {}

// ── Detector kind tags (named; surfaced in the audit row + refusal) ──────
const KIND_PEM_PRIVATE_KEY: &str = "pem_private_key";
const KIND_AWS_ACCESS_KEY: &str = "aws_access_key_id";
const KIND_GITHUB_TOKEN: &str = "github_token";
const KIND_OPENAI_KEY: &str = "openai_style_key";
const KIND_XAI_KEY: &str = "xai_key";
const KIND_JWT: &str = "jwt";
const KIND_BEARER_TOKEN: &str = "bearer_token";

// ── Anchored markers (named consts — pm-v3.1) ────────────────────────────
const PEM_BEGIN_MARKER: &str = "-----BEGIN";
const PEM_PRIVATE_KEY_MARKER: &str = "PRIVATE KEY-----";
const AWS_AKIA_PREFIX: &str = "AKIA";
const GITHUB_PAT_PREFIX: &str = "ghp_";
const GITHUB_FINEGRAINED_PREFIX: &str = "github_pat_";
const OPENAI_KEY_PREFIX: &str = "sk-";
const XAI_KEY_PREFIX: &str = "xai-";
const BEARER_PREFIX: &str = "Bearer ";

/// Minimum token length after a `sk-` / `xai-` / `ghp_` / `Bearer ` prefix
/// for it to be considered a real secret (filters short doc placeholders).
const MIN_PREFIXED_TOKEN_LEN: usize = 20;
/// Shannon-entropy floor (bits/char) a prefixed token must clear to count
/// as a real secret. ~3.5 keeps base64/hex tokens in while rejecting
/// `sk-example_placeholder_value` style low-entropy fillers.
const MIN_TOKEN_ENTROPY_BITS: f64 = 3.5;
/// AWS access-key id is exactly `AKIA` + 16 uppercase-alnum chars.
const AWS_KEY_BODY_LEN: usize = 16;
/// One histogram bin per byte value (the entropy confirmation's table).
const BYTE_VALUE_BINS: usize = 256;

/// Screen a content string for embedded credentials.
///
/// Anchored detectors run first; for prefix-based detectors a Shannon
/// entropy + length check confirms the candidate is a real secret (entropy
/// is never a standalone trigger). Returns [`ScreenOutcome::Clean`] when
/// nothing fires.
///
/// #8855 round 2: fail closed by construction. The redacted copy and its
/// decoded views (escapes, invisible characters, fullwidth / homoglyph
/// letters, `%XX`) are screened again (see [`views`]); a copy that still
/// screens as a hit is reported with [`KIND_RESIDUAL`] and becomes the
/// placeholder whole, and the write funnels refuse it
/// ([`ResidualRefusal`]).
#[must_use]
pub fn screen(content: &str) -> ScreenOutcome {
    let (kinds, redacted) = views::screen_with_views(content, screen_once);
    if kinds.is_empty() {
        ScreenOutcome::Clean
    } else {
        ScreenOutcome::Hit { kinds, redacted }
    }
}

/// One pass of every detector over `content`: the kinds found (unsorted)
/// and the redacted copy.
fn screen_once(content: &str) -> (Vec<&'static str>, String) {
    let mut kinds: Vec<&'static str> = Vec::new();
    let mut redacted = content.to_string();

    // 1. PEM private key block (any algorithm) — structural, no entropy gate.
    // Two `contains` passes over the input (#9599 meter).
    charge_scan(content.len().saturating_mul(2));
    if content.contains(PEM_BEGIN_MARKER) && content.contains(PEM_PRIVATE_KEY_MARKER) {
        kinds.push(KIND_PEM_PRIVATE_KEY);
        redacted = redact_pem_blocks(&redacted);
    }

    // 2. Prefix-anchored token detectors (each entropy+length confirmed).
    let prefix_detectors: [(&str, &'static str); 5] = [
        (GITHUB_FINEGRAINED_PREFIX, KIND_GITHUB_TOKEN),
        (GITHUB_PAT_PREFIX, KIND_GITHUB_TOKEN),
        (OPENAI_KEY_PREFIX, KIND_OPENAI_KEY),
        (XAI_KEY_PREFIX, KIND_XAI_KEY),
        (BEARER_PREFIX, KIND_BEARER_TOKEN),
    ];
    for (prefix, kind) in prefix_detectors {
        if let Some(redacted_after) = redact_prefixed_tokens(&redacted, prefix, kind, &mut kinds) {
            redacted = redacted_after;
        }
    }

    // 3. AWS access-key id: AKIA + exactly 16 uppercase-alnum chars.
    if let Some(after) = redact_aws_keys(&redacted, &mut kinds) {
        redacted = after;
    }

    // 4. #8855 credential forms: URL userinfo password, password
    //    assignment, Slack token, Stripe live key (single-pass scans).
    //    Runs before `redact_jwts` so Slack/Stripe tokens placed inside
    //    fake 3-segment `eyJ...` runs are recorded in `kinds` before
    //    `redact_jwts` masks dotted runs (#9362).
    if let Some(after) = credential_forms::redact_credential_forms(&redacted, &mut kinds) {
        redacted = after;
    }

    // 5. JWT: three base64url segments separated by dots, each long enough.
    if let Some(after) = redact_jwts(&redacted, &mut kinds) {
        redacted = after;
    }

    (kinds, redacted)
}

/// #9599 — test-only cost meter for the detectors. Every detector reports
/// the bytes it examines through [`charge_scan`]; a lib test arms a budget
/// and reads the total, which turns "no screened input takes more than
/// linear time" into a deterministic op-count assertion. Release builds
/// compile [`charge_scan`] to nothing.
#[cfg(test)]
pub(crate) mod scan_meter {
    use std::cell::Cell;

    /// The panic text the meter raises when an armed budget is exceeded.
    pub(crate) const BUDGET_EXCEEDED: &str = "secret-screen scan budget exceeded (#9599)";

    thread_local! {
        static COST: Cell<u64> = const { Cell::new(0) };
        static BUDGET: Cell<u64> = const { Cell::new(u64::MAX) };
    }

    /// Add `bytes` examined bytes; panics with [`BUDGET_EXCEEDED`] once the
    /// armed budget is passed so a super-linear detector fails fast.
    pub(crate) fn charge(bytes: usize) {
        let add = u64::try_from(bytes).unwrap_or(u64::MAX);
        let total = COST.with(|c| {
            let v = c.get().saturating_add(add);
            c.set(v);
            v
        });
        if total > BUDGET.with(Cell::get) {
            panic!("{BUDGET_EXCEEDED}");
        }
    }

    /// Reset the counter and arm `budget` for this thread.
    pub(crate) fn arm(budget: u64) {
        COST.with(|c| c.set(0));
        BUDGET.with(|b| b.set(budget));
    }

    /// Disarm the budget and return the cost charged since [`arm`].
    pub(crate) fn disarm() -> u64 {
        BUDGET.with(|b| b.set(u64::MAX));
        COST.with(Cell::get)
    }
}

/// Report `bytes` examined bytes to the #9599 test meter (no-op outside
/// tests).
#[inline]
fn charge_scan(bytes: usize) {
    #[cfg(test)]
    scan_meter::charge(bytes);
    #[cfg(not(test))]
    let _ = bytes;
}

/// `content[from..].find(pat)`, metered: charges the bytes up to the end of
/// the match (or the whole remainder when there is none).
fn find_from(content: &str, from: usize, pat: &str) -> Option<usize> {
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
fn entropy_from_counts(counts: &[usize; BYTE_VALUE_BINS], len: usize) -> f64 {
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
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '/' | '.' | '=')
}

/// True for the RFC 6750 `token68` charset of a `Bearer` credential: the
/// [`is_token_char`] set plus `~`. Only the Bearer detector uses it, so the
/// other prefix tokens (and the JWT segment count) keep their charset.
fn is_token68_char(c: char) -> bool {
    is_token_char(c) || c == '~'
}

/// The contiguous token starting at byte offset `start` (over
/// [`is_token_char`]). Every accepted byte is ASCII, so the end is a char
/// boundary.
fn token_at(content: &str, start: usize) -> &str {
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
struct TokenRun {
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
struct SuffixCounts {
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
fn is_run_break(b: u8) -> bool {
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
struct TokenBoundaryCursor {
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
fn redact_prefixed_tokens(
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
fn redact_aws_keys(content: &str, kinds: &mut Vec<&'static str>) -> Option<String> {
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
const JWT_HEADER_MARKER: &str = "eyJ";
/// Minimum length of each of the three JWS segments.
const JWT_MIN_SEGMENT_LEN: usize = 8;

/// True when `token` is a strict compact JWS: `eyJ` header + exactly three
/// base64url (`[A-Za-z0-9_-]`) segments each ≥ 8 chars. Shared by the
/// attestation-leaf carve-out ([`carveout_string_is_attestation_leaf`], #9362 /
/// Wave-2 B1); [`redact_jwts`] applies the same shape through [`jwt_shape`].
#[must_use]
fn looks_like_jwt(token: &str) -> bool {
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
fn jwt_shape(start: usize, end: usize, dots: &[usize]) -> bool {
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
struct DottedRun {
    /// The last position served (the cursor is valid for any `pos >= from`).
    from: usize,
    end: usize,
    valid: bool,
    dots: Vec<usize>,
    next_dot: usize,
}

impl DottedRun {
    /// `(end, dots in [pos, end))` of the token run starting at `pos`.
    fn at(&mut self, content: &str, pos: usize) -> (usize, &[usize]) {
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
fn redact_jwts(content: &str, kinds: &mut Vec<&'static str>) -> Option<String> {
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
fn redact_pem_blocks(content: &str) -> String {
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

/// The process-wide resolved [`SecretScreenMode`], seeded once at boot from
/// `AppConfig::resolve_secret_screen_mode()` (env > `[security]` > compiled
/// `Refuse`). UNSEEDED it reads as [`SecretScreenMode::Off`] — a raw library
/// embedder that writes via `db::insert` without booting through the config
/// path gets NO surprise content mutation; every real daemon / CLI boots
/// through `daemon_runtime::run`, which seeds the resolved mode (default
/// `Refuse`). Mirrors the `set_db_mmap_size` / `set_age_projection_mode`
/// process-wide-knob pattern.
static SCREEN_MODE: OnceLock<SecretScreenMode> = OnceLock::new();

/// Seed the process-wide screen mode (idempotent — first writer wins, like
/// the other boot-seeded knobs).
pub fn set_screen_mode(mode: SecretScreenMode) {
    let _ = SCREEN_MODE.set(mode);
}

/// The resolved process-wide screen mode (`EffectivePolicy` when installed, else
/// `SCREEN_MODE` fallback / `Off` until seeded).
#[must_use]
pub fn screen_mode() -> SecretScreenMode {
    if let Some(mode) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.secret_screen_mode)
    {
        return mode;
    }
    SCREEN_MODE.get().copied().unwrap_or(SecretScreenMode::Off)
}

/// A caller-origin write refused because it carried credential material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRefusal {
    /// The detector kinds that fired (sorted, deduped).
    pub kinds: Vec<&'static str>,
}

impl std::fmt::Display for SecretRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "content rejected: appears to contain credential material ({}); \
             set AI_MEMORY_SECRET_SCREEN_MODE=redact to store a masked copy, \
             or =off to disable screening",
            self.kinds.join(", ")
        )
    }
}

impl std::error::Error for SecretRefusal {}

/// CALLER-origin screen (HTTP / MCP / CLI store + update, via
/// `validate::validate_content`). Refuses the write ONLY under
/// [`SecretScreenMode::Refuse`]; `Redact`/`Off` return `Ok` (a `Redact`
/// caller write is masked at the storage funnel, not refused here).
///
/// # Errors
/// [`SecretRefusal`] when the mode is `Refuse` and a credential is detected.
pub fn screen_for_caller(content: &str) -> Result<(), SecretRefusal> {
    if screen_mode() != SecretScreenMode::Refuse {
        return Ok(());
    }
    match screen(content) {
        ScreenOutcome::Clean => Ok(()),
        ScreenOutcome::Hit { kinds, .. } => {
            tracing::warn!(
                target: "secret.refused",
                kinds = ?kinds,
                "refused a caller write that appears to carry credential material"
            );
            Err(SecretRefusal { kinds })
        }
    }
}

/// STORAGE-funnel screen for ONE string. When the mode is not `Off` and a
/// credential is detected, returns the REDACTED content to persist instead —
/// NEVER refuses, so federation-receive / recovery / internal re-store paths
/// preserve CRDT convergence + the capture-first guarantee (the 5-agent
/// vote's killer objection). Returns `None` when the content is clean or
/// screening is `Off`.
///
/// # What is (and is not) wired to this function — #3049 claims-truth fix
///
/// This is the per-STRING primitive, NOT the memory-row funnel. The
/// origin-blind backstop the memory lane runs is the whole-row wrapper
/// [`redact_memory_for_storage`], which is what is actually wired into
/// `db::insert` (`storage::insert_inner`), `db::insert_if_newer`,
/// `storage::merge_inbound`, the postgres store path
/// (`store::postgres::screen_storage_memory`), and the forensic bundle.
/// Before #3049 this doc claimed THIS function was "wired into `db::insert` /
/// `db::insert_if_newer` and the postgres store path", which is false and
/// invited the reading that any surface reaching a `db::*` insert inherits a
/// string-level screen. Its own direct non-test callers are the entity-alias
/// canonicalization (`storage::entity_register` on both backends), the
/// forensic bundle's decrypted-content arm, the whole-row / metadata
/// recursions in this module, and the coordination helpers at the bottom of
/// this file. Everything else screens through one of those wrappers or is
/// NOT screened at all — the coordination plane (#2994 caller arm, #3049
/// federation-receive arm) is screened only because it calls the helpers
/// below explicitly.
#[must_use]
pub fn redact_for_storage(content: &str) -> Option<String> {
    redact_string_noting(content, &mut Vec::new())
}

fn redact_string_always(content: &str, residual: &mut Vec<&'static str>) -> Option<String> {
    match screen(content) {
        ScreenOutcome::Clean => None,
        ScreenOutcome::Hit { kinds, redacted } => {
            if kinds.contains(&KIND_RESIDUAL) {
                residual.extend(kinds.iter().copied());
            }
            tracing::warn!(
                target: "secret.redacted",
                kinds = ?kinds,
                "redacted credential material from stored content (origin-blind funnel)"
            );
            Some(redacted)
        }
    }
}

/// [`redact_for_storage`], noting the kinds of a residual hit (one that
/// carries [`KIND_RESIDUAL`]) in `residual` for the checked funnels.
fn redact_string_noting(content: &str, residual: &mut Vec<&'static str>) -> Option<String> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    redact_string_always(content, residual)
}

// ── #1844 (CWE-312) — title / tags / metadata screening ──────────────────
//
// G29 (above) closed the leak on memory `content` only. Finding #1844 is
// that `title`, `tags`, and `metadata` are equally stored cleartext, FTS-
// indexed, federated, and forensic-exported — so a credential pasted into
// any of them leaks exactly the way a content-credential did pre-G29. The
// 5-agent vote (`4d3ea1c5`) chose OPTION C: extend the SAME screen to those
// fields, with ONE structural carve-out so the legitimate base64 Ed25519
// signatures / attestation JWTs / pubkeys that the #626 / #1464 attestation
// machinery writes into `metadata` are NOT false-refused or mangled (which
// would break federation convergence + the signed-write contract).

/// Metadata keys eligible for the #1844 / #9362 attestation string-leaf
/// carve-out — the canonical crypto/system field set.
///
/// #9362: the former wildcard `_b64` suffix exemption is REMOVED. Only keys on
/// the exact closed allowlist ([`METADATA_SCREEN_CARVE_OUT_KEYS`] plus
/// [`METADATA_SCREEN_ATTESTATION_B64_KEYS`]) may be exempted, and ONLY for
/// flat leaf string values matching the canonical attestation shape
/// ([`carveout_string_is_attestation_leaf`]). Nested objects/arrays and
/// arbitrary caller-chosen `*_b64` keys are ALWAYS screened and redacted.
pub const METADATA_SCREEN_CARVE_OUT_KEYS: &[&str] = &[
    "write_signature",
    "host_signature_b64",
    "host_pubkey_b64",
    "agent_pubkey",
    "agent_id",
    "signature",
    "citations",
    // Reference the canonical metadata-key const (SSOT) rather than re-scatter
    // the literal — keeps the no-hardcoded-literals gate green (pm-v3.1).
    crate::META_KEY_CONSOLIDATED_FROM_AGENTS,
    "imported_from_agent_id",
    "model_family",
];

/// #9362 — closed exact allowlist of system `*_b64` attestation metadata keys
/// outside [`METADATA_SCREEN_CARVE_OUT_KEYS`]. Replaces the former wildcard
/// `_b64` suffix rule (`CARVE_OUT_B64_SUFFIX`).
pub const METADATA_SCREEN_ATTESTATION_B64_KEYS: &[&str] = &["attestation_b64"];

/// #9362 — exact closed subset of allowlisted keys that may legitimately carry
/// a compact JWS (`eyJ...`) attestation token. All other allowlisted keys
/// (including Ed25519 signature fields like `write_signature`, `signature`,
/// `host_signature_b64`, which carry raw base64/hex signatures, not JWTs) only
/// pass when [`screen`] reports [`ScreenOutcome::Clean`].
const ATTESTATION_JWT_CARVE_OUT_KEYS: &[&str] = &["attestation_b64"];

/// #9362 — maximum base64url byte length accepted for segment 1 (JOSE header)
/// of an allowlisted attestation JWT leaf (decodes to ≤ 3 KiB, strictly ≤ 4 KiB).
const ATTESTATION_JWT_MAX_HEADER_B64_LEN: usize = 4096;

/// #9362 — maximum base64url byte length accepted for segment 2 (JWT payload)
/// of an allowlisted attestation JWT leaf (decodes to ≤ 48 KiB, strictly ≤ 64 KiB).
const ATTESTATION_JWT_MAX_PAYLOAD_B64_LEN: usize = 65_536;

/// True iff `key` is on the exact closed attestation carve-out allowlist
/// ([`METADATA_SCREEN_CARVE_OUT_KEYS`] or [`METADATA_SCREEN_ATTESTATION_B64_KEYS`]).
/// Never matches arbitrary `*_b64` caller keys (#9362).
#[must_use]
fn metadata_key_is_carved_out(key: &str) -> bool {
    METADATA_SCREEN_CARVE_OUT_KEYS.contains(&key)
        || METADATA_SCREEN_ATTESTATION_B64_KEYS.contains(&key)
}

/// CALLER-origin metadata screen (#1844 / #9362): recurses the structured
/// value and runs [`screen_for_caller`] on every STRING LEAF except flat
/// leaf strings under the closed attestation allowlist that match the
/// canonical attestation shape ([`carveout_string_is_attestation_leaf`]).
/// Nested objects/arrays under ANY key (including allowlisted keys) are
/// always screened with zero carve-outs. Refuses ONLY under
/// [`SecretScreenMode::Refuse`].
///
/// # Errors
/// [`SecretRefusal`] for the first unexempted string leaf that, under `Refuse`
/// mode, carries credential material.
pub fn screen_metadata_values_for_caller(meta: &serde_json::Value) -> Result<(), SecretRefusal> {
    if screen_mode() != SecretScreenMode::Refuse {
        return Ok(());
    }
    screen_value_leaves(meta)
}

/// Recursive worker for [`screen_metadata_values_for_caller`].
fn screen_value_leaves(val: &serde_json::Value) -> Result<(), SecretRefusal> {
    screen_value_leaves_with_mode(val, CarveOutMode::AttestationLeaves)
}

/// Mode-aware caller-screen recursion mirroring [`redact_value_leaves_noting`]:
/// only TOP-LEVEL flat leaf string values under an exact closed-allowlist key
/// matching [`carveout_string_is_attestation_leaf`] are exempted; every child
/// descent into a nested object or array unconditionally switches to
/// [`CarveOutMode::ScreenAll`].
fn screen_value_leaves_with_mode(
    val: &serde_json::Value,
    mode: CarveOutMode,
) -> Result<(), SecretRefusal> {
    match val {
        serde_json::Value::String(s) => screen_for_caller(s),
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let carved = metadata_key_is_carved_out(k);
                let exempt = match mode {
                    CarveOutMode::AttestationLeaves
                        if carved
                            && v.as_str()
                                .is_some_and(|s| carveout_string_is_attestation_leaf(k, s)) =>
                    {
                        true
                    }
                    CarveOutMode::AttestationLeaves | CarveOutMode::ScreenAll => false,
                };
                if exempt {
                    continue;
                }
                screen_value_leaves_with_mode(v, CarveOutMode::ScreenAll)?;
            }
            Ok(())
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                screen_value_leaves_with_mode(v, CarveOutMode::ScreenAll)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// STORAGE-funnel metadata redact (#1844 / #9362): the redact-only sibling of
/// [`screen_metadata_values_for_caller`], sharing the EXACT SAME closed
/// allowlist and flat attestation-leaf rule. Returns a rebuilt value with
/// every credential-bearing string leaf masked when at least one leaf changed,
/// else `None` (clean / `Off`). NEVER refuses — federation-receive / recovery
/// / internal paths must converge.
#[must_use]
pub fn redact_metadata_values(meta: &serde_json::Value) -> Option<serde_json::Value> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    redact_value_leaves(meta, CarveOutMode::AttestationLeaves)
}

/// #3269 / #9362 — the trust disposition the JSON-leaf recursion applies to the
/// closed attestation allowlist ([`metadata_key_is_carved_out`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CarveOutMode {
    /// Closed-allowlist attestation leaf exemption (#9362 / #3299 / Wave-2 B1):
    /// strictly TOP-LEVEL flat STRING leaves under an exact allowlisted key are
    /// preserved ONLY when [`carveout_string_is_attestation_leaf`] holds (a
    /// validated compact JWS on `attestation_b64` with clean decoded JOSE
    /// header + payload and no other secret kinds, or a detector-clean non-PEM
    /// string). Credential-shaped strings, arbitrary `*_b64` caller keys, and
    /// nested OBJECT/ARRAY subtrees under ANY key are NEVER exempted; every
    /// descent into a child value switches to [`Self::ScreenAll`].
    AttestationLeaves,
    /// Coordination receive path (#3269): the allowlist is DISABLED — every
    /// string leaf is screened and every subtree recursed, regardless of key
    /// name. Used on the coordination receive path (signal `body` /
    /// `reference_ids`, checkpoint `condition` / `metadata`, pending action
    /// `payload`), where attestation lives in dedicated columns, and inside
    /// every nested object/array subtree.
    ScreenAll,
}

/// #9362 — mode-independent recursive cleanliness check over a decoded JSON
/// value (JOSE header or JWT payload) so JSON-escaped credentials inside
/// decoded string leaves or keys cannot bypass [`screen`].
#[must_use]
fn value_leaves_screen_clean(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => screen(s) == ScreenOutcome::Clean,
        serde_json::Value::Object(map) => map
            .iter()
            .all(|(k, v)| screen(k) == ScreenOutcome::Clean && value_leaves_screen_clean(v)),
        serde_json::Value::Array(arr) => arr.iter().all(value_leaves_screen_clean),
        _ => true,
    }
}

/// #9362 — validates segments 1 and 2 of a compact JWS (`looks_like_jwt`
/// already confirmed 3 base64url segments):
/// - segment 1 (bounded `<= ATTESTATION_JWT_MAX_HEADER_B64_LEN`) base64url-
///   decodes to a UTF-8 JSON object with a non-empty string `"alg"` claim and
///   screens `ScreenOutcome::Clean`;
/// - segment 2 (bounded `<= ATTESTATION_JWT_MAX_PAYLOAD_B64_LEN`) base64url-
///   decodes to a UTF-8 JSON object whose raw decoded text and JSON leaves
///   screen `ScreenOutcome::Clean`.
#[must_use]
fn attestation_jwt_segments_valid(token: &str) -> bool {
    use base64::Engine as _;

    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(_sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if header_b64.len() > ATTESTATION_JWT_MAX_HEADER_B64_LEN
        || payload_b64.len() > ATTESTATION_JWT_MAX_PAYLOAD_B64_LEN
    {
        return false;
    }

    let Ok(header_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(header_b64)
    else {
        return false;
    };
    let Ok(header_str) = std::str::from_utf8(&header_bytes) else {
        return false;
    };
    let Ok(header_val) = serde_json::from_str::<serde_json::Value>(header_str) else {
        return false;
    };
    let Some(header_obj) = header_val.as_object() else {
        return false;
    };
    let has_non_empty_alg = header_obj
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|alg| !alg.trim().is_empty());
    if !has_non_empty_alg
        || screen(header_str) != ScreenOutcome::Clean
        || !value_leaves_screen_clean(&header_val)
    {
        return false;
    }

    let Ok(payload_bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64)
    else {
        return false;
    };
    let Ok(payload_str) = std::str::from_utf8(&payload_bytes) else {
        return false;
    };
    let Ok(payload_val) = serde_json::from_str::<serde_json::Value>(payload_str) else {
        return false;
    };
    payload_val.is_object()
        && screen(payload_str) == ScreenOutcome::Clean
        && value_leaves_screen_clean(&payload_val)
}

/// #9362 / Wave-2 B1 — a flat STRING leaf under an exact closed-allowlist key
/// is preserved iff it carries no `-----BEGIN` marker AND either:
/// - [`screen`] reports [`ScreenOutcome::Clean`] (e.g. a bare-base64 Ed25519
///   signature/pubkey or clean agent id), OR
/// - `key` is in [`ATTESTATION_JWT_CARVE_OUT_KEYS`] (`"attestation_b64"`), the
///   trimmed value is a strict base64url compact JWS ([`looks_like_jwt`]),
///   every detector hit is solely [`KIND_JWT`], and
///   [`attestation_jwt_segments_valid`] proves segments 1 and 2 decode to clean
///   JSON objects (blocking both segment-1 gluing and base64url secret
///   smuggling).
#[must_use]
fn carveout_string_is_attestation_leaf(key: &str, s: &str) -> bool {
    let t = s.trim();
    if t.contains(PEM_BEGIN_MARKER) {
        return false;
    }
    match screen(s) {
        ScreenOutcome::Clean => true,
        ScreenOutcome::Hit { kinds, .. } => {
            ATTESTATION_JWT_CARVE_OUT_KEYS.contains(&key)
                && looks_like_jwt(t)
                && kinds.iter().all(|k| *k == KIND_JWT)
                && attestation_jwt_segments_valid(t)
        }
    }
}

/// Backwards-compatible wrapper for internal unit tests checking the leaf
/// predicate directly under an attestation JWT key (`"attestation_b64"`).
#[cfg(test)]
fn receive_carveout_string_is_attestation_leaf(s: &str) -> bool {
    carveout_string_is_attestation_leaf("attestation_b64", s)
}

/// Recursive worker for [`redact_metadata_values`]. Returns `Some(rebuilt)`
/// only when a descendant string leaf was actually redacted, so the clean
/// path keeps the caller's original value (zero rebuild). `mode` selects
/// whether the closed attestation-leaf allowlist is active (see
/// [`CarveOutMode`]).
fn redact_value_leaves(val: &serde_json::Value, mode: CarveOutMode) -> Option<serde_json::Value> {
    redact_value_leaves_noting(val, mode, &mut Vec::new())
}

/// [`redact_value_leaves`], noting residual kinds (see
/// [`redact_string_noting`]).
fn redact_value_leaves_noting(
    val: &serde_json::Value,
    mode: CarveOutMode,
    residual: &mut Vec<&'static str>,
) -> Option<serde_json::Value> {
    redact_value_leaves_inner(val, mode, residual, false)
}

fn redact_value_leaves_inner(
    val: &serde_json::Value,
    mode: CarveOutMode,
    residual: &mut Vec<&'static str>,
    ignore_off_mode: bool,
) -> Option<serde_json::Value> {
    match val {
        serde_json::Value::String(s) => {
            let red = if ignore_off_mode {
                redact_string_always(s, residual)
            } else {
                redact_string_noting(s, residual)
            };
            red.map(serde_json::Value::String)
        }
        serde_json::Value::Object(map) => {
            let mut changed = false;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let carved = metadata_key_is_carved_out(k);
                let preserve = match mode {
                    CarveOutMode::AttestationLeaves
                        if carved
                            && v.as_str()
                                .is_some_and(|s| carveout_string_is_attestation_leaf(k, s)) =>
                    {
                        true
                    }
                    CarveOutMode::AttestationLeaves | CarveOutMode::ScreenAll => false,
                };
                if preserve {
                    out.insert(k.clone(), v.clone());
                    continue;
                }
                if let Some(red) =
                    redact_value_leaves_inner(v, CarveOutMode::ScreenAll, residual, ignore_off_mode)
                {
                    changed = true;
                    out.insert(k.clone(), red);
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
            changed.then(|| serde_json::Value::Object(out))
        }
        serde_json::Value::Array(arr) => {
            let mut changed = false;
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                if let Some(red) =
                    redact_value_leaves_inner(v, CarveOutMode::ScreenAll, residual, ignore_off_mode)
                {
                    changed = true;
                    out.push(red);
                } else {
                    out.push(v.clone());
                }
            }
            changed.then(|| serde_json::Value::Array(out))
        }
        _ => None,
    }
}

/// #3269 — federation-RECEIVE JSON redact: screens EVERY string leaf with the
/// #1844 name carve-out DISABLED ([`CarveOutMode::ScreenAll`]), so a hostile
/// peer cannot smuggle a credential past the screen under an attacker-chosen
/// `*_b64` / carve-out key name (as a bare string leaf OR a nested object
/// subtree). Returns `Some(rebuilt)` only when a leaf actually changed.
///
/// The caller MUST gate on `screen_mode() == Off` first (the coordination
/// entrypoints [`redact_signal_for_storage`] / [`redact_checkpoint_for_storage`]
/// / [`redact_pending_action_for_storage`] already do), so this helper is only
/// reached under a non-`Off` mode.
#[must_use]
fn redact_json_for_receive(val: &serde_json::Value) -> Option<serde_json::Value> {
    redact_value_leaves(val, CarveOutMode::ScreenAll)
}

/// STORAGE-funnel WHOLE-ROW redact (#1844): masks credential material in
/// EVERY cleartext-indexed field the screen historically missed — `content`,
/// `title`, each `tag`, and `metadata` string-leaf values (minus the
/// [`METADATA_SCREEN_CARVE_OUT_KEYS`] carve-out) — rebuilding the row only
/// when something changed. It never refuses by itself; the write funnels of
/// both backends call [`redact_memory_for_storage_checked`], which refuses
/// a row whose redacted copy still screens as a hit (#8855 round 2, ruling
/// (e)). Returns `None` (zero-copy) when the row is clean or screening is
/// `Off`.
#[must_use]
pub fn redact_memory_for_storage(mem: &crate::models::Memory) -> Option<crate::models::Memory> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    redact_memory_with_carveout(mem, CarveOutMode::AttestationLeaves)
}

/// #9555 — unconditional storage redaction independent of the process's
/// active [`screen_mode`]. Used by signed-store verification when a daemon
/// running `off` verifies a payload signed by a stricter (`redact`/`refuse`)
/// process. Returns `None` when the row is clean.
#[must_use]
pub fn redact_memory_for_storage_forced(
    mem: &crate::models::Memory,
) -> Option<crate::models::Memory> {
    redact_memory_noting_inner(mem, CarveOutMode::AttestationLeaves, &mut Vec::new(), true)
}

/// #3299 / Wave-2 B1 / #9362 — federation-RECEIVE memory redact. Shares the
/// same closed-allowlist [`CarveOutMode::AttestationLeaves`] rule as storage
/// redaction: only flat attestation string leaves under the exact closed
/// allowlist survive; arbitrary `*_b64` keys, credential-shaped string leaves,
/// and hostile object/array subtrees are screened. Wire this into receive
/// funnels (`insert_if_newer` / `merge_inbound` / `apply_remote_memory` /
/// `redact_inbound_before_attestation`).
#[must_use]
pub fn redact_memory_for_receive(mem: &crate::models::Memory) -> Option<crate::models::Memory> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    redact_memory_with_carveout(mem, CarveOutMode::AttestationLeaves)
}

/// #8855 round 2 (ruling (e)) — [`redact_memory_for_storage`] for the
/// write funnels: `Err` when any field's redacted copy (content, title, a
/// tag, a metadata leaf) still screens as a hit, so no row is stored from
/// it. `Ok(None)` when the row is clean or screening is `Off`.
///
/// # Errors
/// [`ResidualRefusal`] naming every residual kind.
pub fn redact_memory_for_storage_checked(
    mem: &crate::models::Memory,
) -> Result<Option<crate::models::Memory>, ResidualRefusal> {
    redact_memory_checked(mem, CarveOutMode::AttestationLeaves)
}

/// #8855 round 2 (ruling (e)) — [`redact_memory_for_receive`] for the
/// federation-receive funnels; same refusal as
/// [`redact_memory_for_storage_checked`].
///
/// # Errors
/// [`ResidualRefusal`] naming every residual kind.
pub fn redact_memory_for_receive_checked(
    mem: &crate::models::Memory,
) -> Result<Option<crate::models::Memory>, ResidualRefusal> {
    redact_memory_checked(mem, CarveOutMode::AttestationLeaves)
}

fn redact_memory_checked(
    mem: &crate::models::Memory,
    meta_mode: CarveOutMode,
) -> Result<Option<crate::models::Memory>, ResidualRefusal> {
    if screen_mode() == SecretScreenMode::Off {
        return Ok(None);
    }
    let mut residual = Vec::new();
    let screened = redact_memory_noting(mem, meta_mode, &mut residual);
    if residual.is_empty() {
        return Ok(screened);
    }
    residual.sort_unstable();
    residual.dedup();
    Err(ResidualRefusal { kinds: residual })
}

fn redact_memory_with_carveout(
    mem: &crate::models::Memory,
    meta_mode: CarveOutMode,
) -> Option<crate::models::Memory> {
    redact_memory_noting(mem, meta_mode, &mut Vec::new())
}

fn redact_memory_noting(
    mem: &crate::models::Memory,
    meta_mode: CarveOutMode,
    residual: &mut Vec<&'static str>,
) -> Option<crate::models::Memory> {
    redact_memory_noting_inner(mem, meta_mode, residual, false)
}

fn redact_memory_noting_inner(
    mem: &crate::models::Memory,
    meta_mode: CarveOutMode,
    residual: &mut Vec<&'static str>,
    ignore_off_mode: bool,
) -> Option<crate::models::Memory> {
    let redact_str = |s: &str, res: &mut Vec<&'static str>| {
        if ignore_off_mode {
            redact_string_always(s, res)
        } else {
            redact_string_noting(s, res)
        }
    };
    let content = redact_str(&mem.content, residual);
    let title = redact_str(&mem.title, residual);
    let tags: Option<Vec<String>> = {
        let mut changed = false;
        let rebuilt: Vec<String> = mem
            .tags
            .iter()
            .map(|t| {
                redact_str(t, residual).map_or_else(
                    || t.clone(),
                    |red| {
                        changed = true;
                        red
                    },
                )
            })
            .collect();
        changed.then_some(rebuilt)
    };
    let metadata = if !ignore_off_mode && screen_mode() == SecretScreenMode::Off {
        None
    } else {
        redact_value_leaves_inner(&mem.metadata, meta_mode, residual, ignore_off_mode)
    };

    if content.is_none() && title.is_none() && tags.is_none() && metadata.is_none() {
        return None;
    }
    Some(crate::models::Memory {
        content: content.unwrap_or_else(|| mem.content.clone()),
        title: title.unwrap_or_else(|| mem.title.clone()),
        tags: tags.unwrap_or_else(|| mem.tags.clone()),
        metadata: metadata.unwrap_or_else(|| mem.metadata.clone()),
        ..mem.clone()
    })
}

// ── #2994 — coordination-plane caller screen ─────────────────────────────
//
// The coordination write plane (actions / signals / checkpoints / routines)
// inserts caller content DIRECTLY via the `crate::{actions,signals,
// checkpoints}` free-functions — it never crosses the `db::insert` /
// `insert_if_newer` storage funnel that carries the origin-blind redact
// backstop for the memory lane. So under the certified `refuse` posture a
// pasted credential in an action title / signal body / checkpoint condition
// was persisted verbatim (and a signal EGRESSES over `/sync/push`). These
// two helpers close that leak on the CALLER-origin coordination path with
// the SAME disposition the memory lane uses (`refuse` refuses, `redact`
// stores a masked copy, `off` is byte-identical): `screen_for_caller`
// enforces the refusal, then `redact_for_storage` / `redact_metadata_values`
// apply the mask so the two non-refusing modes still strip the credential
// before the direct insert. Federation-RECEIVE of a coordination row must
// NOT refuse (it would diverge replicas) — that arm calls
// `redact_for_storage` / `redact_metadata_values` directly.

/// CALLER-origin coordination screen for a plain-text field (an action /
/// checkpoint title, a signal subject, a routine name). Refuses under
/// [`SecretScreenMode::Refuse`]; masks the span in place under
/// [`SecretScreenMode::Redact`]; leaves the field byte-identical under
/// [`SecretScreenMode::Off`] (or when no credential is detected).
///
/// # Errors
/// [`SecretRefusal`] when the mode is `Refuse` and a credential is detected.
pub fn screen_text_field_for_caller(field: &mut String) -> Result<(), SecretRefusal> {
    screen_for_caller(field)?;
    if let Some(redacted) = redact_for_storage(field) {
        *field = redacted;
    }
    Ok(())
}

/// CALLER-origin coordination screen for a structured (JSON) field (an
/// action payload, a signal body, a checkpoint condition, a routine
/// template). Screens every string leaf outside the crypto/system carve-out
/// ([`METADATA_SCREEN_CARVE_OUT_KEYS`]) so a legitimate base64 signature /
/// pubkey is never false-refused or mangled. Same three-mode disposition as
/// [`screen_text_field_for_caller`].
///
/// # Errors
/// [`SecretRefusal`] for the first carve-out-eligible string leaf that, under
/// `Refuse` mode, carries a credential.
pub fn screen_json_field_for_caller(field: &mut serde_json::Value) -> Result<(), SecretRefusal> {
    screen_metadata_values_for_caller(field)?;
    if let Some(redacted) = redact_metadata_values(field) {
        *field = redacted;
    }
    Ok(())
}

// ── #3049 — coordination-plane FEDERATION-RECEIVE screen ─────────────────
//
// #2994 (above) closed the CALLER-origin coordination leak. The federation
// RECEIVE arm — `POST /sync/push` `signals[]` / `checkpoints[]` — had ZERO
// screening at v1.0.0 base: neither apply loop in
// `handlers::federation_receive` called any `secret_screen` entry point, so
// a peer running `AI_MEMORY_SECRET_SCREEN_MODE=off` (or a hostile peer)
// could land a credential verbatim in this node's `signals` /
// `checkpoints` tables, where it is queryable on this node. It is NOT
// forensic-exported and is NOT re-egressed on the next `/sync/push`
// (those two claims were overstated; #3297).
//
// Disposition is REDACT-ONLY, never refuse — a refused inbound row would
// diverge replicas (the #1821 lesson, and the same rule the memory lane's
// `redact_memory_for_storage` follows). The screen runs AFTER the lane's
// authorization gates (signature / authorship / namespace-scope), because
// those gates answer "did this peer really send these bytes" and must see
// exactly the bytes the peer signed — screening first would false-accuse a
// legitimately-signed secret-bearing row of forgery and silently drop it.
//
// Because the screen mutates bytes that are INSIDE the signed canonical
// surface, it carries the #2340 discipline: when the redaction touches a
// signed field, the presented attestation can no longer cover any bytes
// this node will persist, so it is DROPPED (loud WARN) and the row lands
// honestly UNSIGNED rather than carrying a signature that silently fails
// against its own stored content.

/// Tracing target for a federation-receive coordination redaction that also
/// had to drop the presented attestation (#3049 / #2340 discipline).
const COORD_SCREEN_TRACE_TARGET: &str = "secret.redacted";

/// FEDERATION-RECEIVE screen for an inbound `/sync/push` signal (#3049).
///
/// Screens the two caller-controlled credential vectors the #2994 caller arm
/// screens — [`crate::models::Signal::subject`] (plain text) and
/// [`crate::models::Signal::body`] (JSON string leaves, minus the
/// [`METADATA_SCREEN_CARVE_OUT_KEYS`] crypto carve-out) — and returns the
/// row to persist. NEVER refuses. Returns `None` (zero-copy) when the signal
/// is clean or screening is `Off`.
///
/// `subject` and `sha256(body)` are both inside
/// [`crate::identity::sign::SignableSignal`], so a redaction of EITHER
/// invalidates the wire signature: the returned clone then has `signature` and
/// `sender_pubkey` CLEARED (#2340 discipline — an honestly-unsigned row beats
/// one whose signature cannot cover its own stored bytes).
///
/// `reference_ids` (#3278) is an arbitrary peer-controlled JSON value that is
/// **not** a [`crate::identity::sign::SignableSignal`] field, so it is screened
/// too and a hit there is FREE — it never touches the signed surface, so the
/// attestation is preserved when only `reference_ids` changes. `body` /
/// `reference_ids` are screened with the name carve-out DISABLED
/// ([`redact_json_for_receive`]) — a signal's attestation is in
/// `signature`/`sender_pubkey`, never inside this JSON, so the #1844 carve-out
/// protects nothing here and would only reopen the #3269 renamed-key bypass.
#[must_use]
pub fn redact_signal_for_storage(sig: &crate::models::Signal) -> Option<crate::models::Signal> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    fold_screened_signal(
        sig,
        redact_for_storage(&sig.subject),
        redact_json_for_receive(&sig.body),
        redact_json_for_receive(&sig.reference_ids),
    )
}

/// Pure core of [`redact_signal_for_storage`] — split out so the
/// attestation-drop disposition is unit-testable without touching the
/// process-global screen-mode `OnceLock` (the `apply_screened_inbound`
/// precedent).
fn fold_screened_signal(
    sig: &crate::models::Signal,
    subject: Option<String>,
    body: Option<serde_json::Value>,
    reference_ids: Option<serde_json::Value>,
) -> Option<crate::models::Signal> {
    if subject.is_none() && body.is_none() && reference_ids.is_none() {
        return None;
    }
    // Only `subject` + `body` are inside the signed canonical bytes; a
    // `reference_ids`-only hit must NOT drop the still-valid attestation.
    let signed_surface_mutated = subject.is_some() || body.is_some();
    let mut out = sig.clone();
    if let Some(subject) = subject {
        out.subject = subject;
    }
    if let Some(body) = body {
        out.body = body;
    }
    if let Some(reference_ids) = reference_ids {
        out.reference_ids = reference_ids;
    }
    // A redaction of a SIGNED signal field invalidates the presented signature.
    if signed_surface_mutated && (!out.signature.is_empty() || !out.sender_pubkey.is_empty()) {
        tracing::warn!(
            target: COORD_SCREEN_TRACE_TARGET,
            signal_id = %sig.id,
            "sync_push: secret screen redacted the SIGNED surface of an inbound \
             signal; dropping the presented signature (it covers raw bytes this \
             node will not persist) so the row cannot read as tampered (#3049 / \
             #2340). Origin should redact-before-sign (#1801)."
        );
        out.signature.clear();
        out.sender_pubkey.clear();
    }
    Some(out)
}

/// FEDERATION-RECEIVE screen for an inbound `/sync/push` resolved checkpoint
/// (#3049).
///
/// Screens every free-text / structured field
/// [`crate::checkpoints::apply_inbound_resolution`] can persist from the
/// wire: `title`, `condition`, `resolution`, `resolution_note`, and
/// `metadata`. That is a SUPERSET of the #2994 caller arm (`title` /
/// `condition` / `metadata`) because the resolution CAS additionally
/// persists the wire `resolution` + `resolution_note` onto a locally-pending
/// anchor. NEVER refuses. Returns `None` (zero-copy) when the checkpoint is
/// clean or screening is `Off`.
///
/// Only `resolution` is inside
/// [`crate::identity::sign::SignableCheckpointResolution`]; when THAT field
/// is redacted the presented resolution attestation (`signature` /
/// `resolver_pubkey`) is CLEARED for the same #2340 reason as
/// [`redact_signal_for_storage`]. A hit confined to the unsigned fields
/// keeps the attestation intact — it still covers exactly the bytes it
/// signed.
#[must_use]
pub fn redact_checkpoint_for_storage(
    cp: &crate::models::Checkpoint,
) -> Option<crate::models::Checkpoint> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    fold_screened_checkpoint(
        cp,
        redact_for_storage(&cp.title),
        // #3269 — `condition` / `metadata` are unsigned peer-controlled JSON
        // (only `resolution` is inside `SignableCheckpointResolution`), so they
        // are screened with the name carve-out DISABLED to close the renamed-key
        // bypass. No attestation lives in this JSON, so nothing is mangled.
        redact_json_for_receive(&cp.condition),
        cp.resolution.as_deref().and_then(redact_for_storage),
        cp.resolution_note.as_deref().and_then(redact_for_storage),
        redact_json_for_receive(&cp.metadata),
    )
}

/// Pure core of [`redact_checkpoint_for_storage`] (see
/// [`fold_screened_signal`] for why the fold is split out).
fn fold_screened_checkpoint(
    cp: &crate::models::Checkpoint,
    title: Option<String>,
    condition: Option<serde_json::Value>,
    resolution: Option<String>,
    resolution_note: Option<String>,
    metadata: Option<serde_json::Value>,
) -> Option<crate::models::Checkpoint> {
    if title.is_none()
        && condition.is_none()
        && resolution.is_none()
        && resolution_note.is_none()
        && metadata.is_none()
    {
        return None;
    }
    let signed_surface_mutated = resolution.is_some();
    let mut out = cp.clone();
    if let Some(title) = title {
        out.title = title;
    }
    if let Some(condition) = condition {
        out.condition = condition;
    }
    if let Some(resolution) = resolution {
        out.resolution = Some(resolution);
    }
    if let Some(note) = resolution_note {
        out.resolution_note = Some(note);
    }
    if let Some(metadata) = metadata {
        out.metadata = metadata;
    }
    if signed_surface_mutated && (!out.signature.is_empty() || !out.resolver_pubkey.is_empty()) {
        tracing::warn!(
            target: COORD_SCREEN_TRACE_TARGET,
            checkpoint_id = %cp.id,
            "sync_push: secret screen redacted the SIGNED `resolution` of an inbound \
             checkpoint; dropping the presented resolution attestation (it covers raw \
             bytes this node will not persist) so the row cannot read as tampered \
             (#3049 / #2340). Origin should redact-before-sign (#1801)."
        );
        out.signature.clear();
        out.resolver_pubkey.clear();
    }
    Some(out)
}

/// FEDERATION-RECEIVE screen for an inbound `/sync/push` pending action
/// (#3278).
///
/// The `pendings[]` lane persists the arbitrary peer-controlled `payload` JSON
/// (an approve-later governance request) via [`crate::db::upsert_pending_action`]
/// — surfaced by the approvals API and the K10 SSE stream, and whose executor
/// sink is, by the lane's own comment, "strictly more destructive than
/// `memories[]`" — with NO secret screen before this. Screens every `payload`
/// string leaf with the name carve-out DISABLED ([`redact_json_for_receive`]):
/// a [`crate::models::PendingAction`] carries NO signed canonical bytes, so
/// there is no attestation to drop and the redaction is FREE. NEVER refuses (a
/// refused inbound row would diverge replicas — the #1821 lesson the sibling
/// coordination helpers follow). Returns `None` (zero-copy) when the payload is
/// clean or screening is `Off`.
///
/// Screen the row AFTER the lane's authorship / namespace-scope gates
/// ([`crate::handlers::federation_receive::pending_author_authorized`] and the
/// namespace confinement) so those still read the exact bytes the peer sent —
/// credential-shaped agent-ids / namespaces are not detector matches, so the
/// screen leaves the gate-relevant keys intact regardless.
#[must_use]
pub fn redact_pending_action_for_storage(
    pa: &crate::models::PendingAction,
) -> Option<crate::models::PendingAction> {
    if screen_mode() == SecretScreenMode::Off {
        return None;
    }
    let payload = redact_json_for_receive(&pa.payload)?;
    tracing::warn!(
        target: COORD_SCREEN_TRACE_TARGET,
        pending_id = %pa.id,
        "sync_push: secret screen redacted credential material from an inbound pending \
         action payload (#3278) before upsert"
    );
    let mut out = pa.clone();
    out.payload = payload;
    Some(out)
}

#[cfg(test)]
#[path = "secret_screen_linear_9599_tests.rs"]
mod linear_9599_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds_of(content: &str) -> Vec<&'static str> {
        match screen(content) {
            ScreenOutcome::Clean => vec![],
            ScreenOutcome::Hit { kinds, .. } => kinds,
        }
    }

    fn redacted_of(content: &str) -> String {
        match screen(content) {
            ScreenOutcome::Clean => content.to_string(),
            ScreenOutcome::Hit { redacted, .. } => redacted,
        }
    }

    #[test]
    fn detects_pem_private_key() {
        let c = "here is my key\n-----BEGIN RSA PRIVATE KEY-----\nMIIEbody+lines/AAAA\n-----END RSA PRIVATE KEY-----\nthanks";
        assert_eq!(kinds_of(c), vec![KIND_PEM_PRIVATE_KEY]);
        let r = redacted_of(c);
        assert!(r.contains(REDACTION_PLACEHOLDER), "{r}");
        assert!(!r.contains("MIIEbody"), "key body must be gone: {r}");
        assert!(r.contains("here is my key") && r.contains("thanks"));
    }

    #[test]
    fn detects_aws_access_key() {
        let c = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE rest";
        assert_eq!(kinds_of(c), vec![KIND_AWS_ACCESS_KEY]);
        assert!(!redacted_of(c).contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn detects_github_pat() {
        let c = "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        assert_eq!(kinds_of(c), vec![KIND_GITHUB_TOKEN]);
        assert!(!redacted_of(c).contains("ghp_abcdefghij"));
    }

    #[test]
    fn detects_openai_and_xai_keys() {
        let c = "OPENAI=sk-proj-AbCdEf0123456789AbCdEf0123 and XAI=xai-AbCdEf0123456789AbCdEf0123";
        let k = kinds_of(c);
        assert!(k.contains(&KIND_OPENAI_KEY), "{k:?}");
        assert!(k.contains(&KIND_XAI_KEY), "{k:?}");
        let r = redacted_of(c);
        assert!(!r.contains("sk-proj-AbCdEf"), "{r}");
        assert!(!r.contains("xai-AbCdEf"), "{r}");
    }

    #[test]
    fn detects_bearer_token() {
        let c = "Authorization: Bearer aGVsbG8td29ybGQtdG9rZW4tMTIzNDU2Nzg5";
        assert_eq!(kinds_of(c), vec![KIND_BEARER_TOKEN]);
    }

    #[test]
    fn detects_jwt() {
        let c = "session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N";
        assert_eq!(kinds_of(c), vec![KIND_JWT]);
    }

    // ── Benign content must NOT be flagged (entropy is a tiebreak only) ──

    #[test]
    fn benign_uuid_not_flagged() {
        assert_eq!(
            screen("id = 550e8400-e29b-41d4-a716-446655440000"),
            ScreenOutcome::Clean
        );
    }

    #[test]
    fn benign_git_sha_not_flagged() {
        assert_eq!(
            screen("commit d984544df68353b5f7baf203b73f917483742510"),
            ScreenOutcome::Clean
        );
        assert_eq!(screen("short sha aa03bc84"), ScreenOutcome::Clean);
    }

    #[test]
    fn benign_base64_blob_not_flagged() {
        // A base64 image-thumbnail-shaped blob with no credential prefix.
        let c = "thumb=iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
        assert_eq!(screen(c), ScreenOutcome::Clean, "base64 blob must pass");
    }

    #[test]
    fn benign_sk_low_entropy_placeholder_not_flagged() {
        // Doc placeholder: has the sk- prefix but low entropy / short.
        assert_eq!(screen("set sk-xxxxxxxxxxxxxxxxxxxx"), ScreenOutcome::Clean);
        assert_eq!(screen("example sk-your-key-here"), ScreenOutcome::Clean);
    }

    #[test]
    fn benign_prose_not_flagged() {
        assert_eq!(
            screen("The quick brown fox jumps over the lazy dog. Bearer of bad news."),
            ScreenOutcome::Clean
        );
    }

    #[test]
    fn mode_parse_roundtrip() {
        assert_eq!(SecretScreenMode::parse("OFF"), Some(SecretScreenMode::Off));
        assert_eq!(
            SecretScreenMode::parse(" redact "),
            Some(SecretScreenMode::Redact)
        );
        assert_eq!(
            SecretScreenMode::parse("Refuse"),
            Some(SecretScreenMode::Refuse)
        );
        assert_eq!(SecretScreenMode::parse("garbage"), None);
        assert_eq!(SecretScreenMode::default(), SecretScreenMode::Refuse);
    }

    #[test]
    fn looks_like_jwt_pins_compact_jws() {
        assert!(looks_like_jwt(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"
        ));
        assert!(!looks_like_jwt("eyJtoo-short"));
        assert!(!looks_like_jwt("not-a-jwt"));
    }

    #[test]
    fn receive_carveout_leaf_preserves_jwt_and_clean_b64_not_credentials() {
        let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhaTp0ZXN0IiwiaWF0IjoxNzAwMDAwMDAwfQ.aGVsbG8td29ybGQtc2lnbmF0dXJl";
        let sig = "MEUCIQDk3l2bQm9xY7vN4pR8sT1uW0zA6cF5gH7jK9lM2nO3pQ==";
        let sk = "sk-proj-AbCdEf0123456789AbCdEf0123";
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEbody+AAAA\n-----END RSA PRIVATE KEY-----";
        assert!(receive_carveout_string_is_attestation_leaf(jwt));
        assert!(receive_carveout_string_is_attestation_leaf(sig));
        assert!(!receive_carveout_string_is_attestation_leaf(sk));
        assert!(!receive_carveout_string_is_attestation_leaf(pem));
        assert!(!receive_carveout_string_is_attestation_leaf(
            "-----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----"
        ));
    }

    #[test]
    fn receive_redacts_credential_string_under_b64_key_b1() {
        // First-writer OnceLock: lib tests never seed the mode otherwise.
        set_screen_mode(SecretScreenMode::Redact);
        let jwt = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhaTp0ZXN0IiwiaWF0IjoxNzAwMDAwMDAwfQ.aGVsbG8td29ybGQtc2lnbmF0dXJl";
        let sig = "MEUCIQDk3l2bQm9xY7vN4pR8sT1uW0zA6cF5gH7jK9lM2nO3pQ==";
        let sk = "sk-proj-AbCdEf0123456789AbCdEf0123";
        let mem = crate::models::Memory {
            metadata: serde_json::json!({
                "attestation_b64": jwt,
                "host_signature_b64": sig,
                "api_key_b64": sk,
            }),
            ..Default::default()
        };
        let out = redact_memory_for_receive(&mem).expect("credential string leaf must change");
        assert_eq!(
            out.metadata
                .get("attestation_b64")
                .and_then(serde_json::Value::as_str),
            Some(jwt),
            "JWT string leaf must survive receive"
        );
        assert_eq!(
            out.metadata
                .get("host_signature_b64")
                .and_then(serde_json::Value::as_str),
            Some(sig),
            "bare-base64 signature must survive receive"
        );
        let leaked = out.metadata.to_string();
        assert!(
            !leaked.contains(sk),
            "credential-shaped *_b64 string must not persist; got {leaked}"
        );
        assert!(
            leaked.contains(REDACTION_PLACEHOLDER),
            "credential-shaped *_b64 string must be redacted; got {leaked}"
        );
    }

    #[test]
    fn multiple_kinds_deduped_sorted() {
        let c = "k1 AKIAIOSFODNN7EXAMPLE k2 ghp_abcdefghijklmnopqrstuvwxyz0123456789 k3 ghp_zzzzzzzzzzzzzzzzzzzzzzzzzzaaaaaa1234";
        let k = kinds_of(c);
        // github appears twice but is deduped; sorted order.
        assert_eq!(k, vec![KIND_AWS_ACCESS_KEY, KIND_GITHUB_TOKEN]);
    }

    // ── FBL-16 regression: multi-PEM-block scan must terminate ──────────
    //
    // Pre-fix, `redact_pem_blocks` applied a rest-relative offset to the
    // ORIGINAL `content` slice when advancing past a redacted block, so any
    // content with 2+ equal-length PEM private-key blocks reproduced the
    // identical `rest` forever — an infinite loop on the default caller
    // write path (screen_for_caller runs on every store). Every hang-prone
    // case below runs the screen on a worker thread and bounds it with
    // `recv_timeout` so a regression FAILS (loudly) instead of wedging the
    // test suite.

    /// Timeout budget for the bounded-termination tests. Generous vs. the
    /// microseconds the fixed O(n) scan needs, tight vs. a real hang.
    const PEM_SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    /// One synthetic PEM private-key block. `body` varies the payload so
    /// tests can cover equal-length AND unequal-length block sequences.
    fn pem_key_block(body: &str) -> String {
        format!("-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----")
    }

    /// Run `screen` on a worker thread with a hang bound; returns the
    /// redacted content (or the input for a Clean outcome).
    fn redacted_of_bounded(content: &str) -> String {
        let owned = content.to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let out = match screen(&owned) {
                ScreenOutcome::Clean => owned,
                ScreenOutcome::Hit { redacted, .. } => redacted,
            };
            // A send after the receiver timed out is fine — ignore it.
            let _ = tx.send(out);
        });
        rx.recv_timeout(PEM_SCAN_TIMEOUT)
            .expect("FBL-16 regression: redact_pem_blocks failed to terminate within the bound")
    }

    #[test]
    fn fbl16_two_equal_adjacent_pem_blocks_terminate_and_redact() {
        // Two EQUAL-LENGTH blocks back-to-back — the exact non-advancing
        // cursor shape that looped forever pre-fix.
        let block = pem_key_block("AAAAAAAA");
        let c = format!("{block}{block}");
        let r = redacted_of_bounded(&c);
        assert_eq!(
            r.matches(REDACTION_PLACEHOLDER).count(),
            2,
            "both blocks redacted: {r}"
        );
        assert!(!r.contains("AAAAAAAA"), "no key bytes survive: {r}");
        assert!(!r.contains(PEM_BEGIN_MARKER), "no marker survives: {r}");
    }

    #[test]
    fn fbl16_two_separated_pem_blocks_preserve_surrounding_text() {
        let c = format!(
            "prefix\n{}\nmiddle\n{}\nsuffix",
            pem_key_block("AAAAAAAA"),
            pem_key_block("AAAAAAAA")
        );
        let r = redacted_of_bounded(&c);
        assert_eq!(r.matches(REDACTION_PLACEHOLDER).count(), 2, "{r}");
        assert!(!r.contains("AAAAAAAA"), "{r}");
        assert!(
            r.contains("prefix") && r.contains("middle") && r.contains("suffix"),
            "benign text between blocks survives: {r}"
        );
    }

    #[test]
    fn fbl16_three_and_many_pem_blocks_all_redacted() {
        // 3 blocks with distinct bodies (unequal lengths), then N=8 blocks
        // mixing adjacent and separated placements.
        let c3 = format!(
            "{} a {} b {}",
            pem_key_block("SHORT"),
            pem_key_block("MEDIUMMEDIUMMEDIUM"),
            pem_key_block("LONGLONGLONGLONGLONGLONGLONGLONG")
        );
        let r3 = redacted_of_bounded(&c3);
        assert_eq!(r3.matches(REDACTION_PLACEHOLDER).count(), 3, "{r3}");
        assert!(!r3.contains("SHORT") && !r3.contains("MEDIUM") && !r3.contains("LONG"));

        let n = 8;
        let mut cn = String::new();
        for i in 0..n {
            cn.push_str(&pem_key_block(&format!("KEYBODY{i:02}")));
            if i % 2 == 0 {
                cn.push_str("\nsep\n"); // alternate separated / adjacent
            }
        }
        let rn = redacted_of_bounded(&cn);
        assert_eq!(rn.matches(REDACTION_PLACEHOLDER).count(), n, "{rn}");
        assert!(!rn.contains("KEYBODY"), "no key bytes survive: {rn}");
    }

    #[test]
    fn fbl16_benign_pem_certificate_untouched() {
        // PEM-looking NON-key content: no `PRIVATE KEY-----` marker, so the
        // screen never fires and the content passes through untouched.
        let c = "-----BEGIN CERTIFICATE-----\nMIIBcert+payload/AAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMIIBcert+payload/BBBB\n-----END CERTIFICATE-----";
        assert_eq!(screen(c), ScreenOutcome::Clean, "cert-only PEM must pass");
    }

    #[test]
    fn fbl16_fuzz_interleaved_partial_begin_markers_no_hang() {
        // Fuzz-style adversarial shapes: real key blocks interleaved with
        // PARTIAL / dangling BEGIN markers, header-only fragments, and
        // marker-adjacent noise. Assert bounded termination + no key bytes
        // surviving; exact placeholder placement is the fallback branch's
        // concern, not this test's.
        let cases = [
            // Dangling BEGIN before a full block.
            format!("-----BEGIN {}", pem_key_block("FUZZBODY1")),
            // Full block, then a header-only fragment (1 END marker — hits
            // the truncated-paste fallback).
            format!(
                "{}\n-----BEGIN EC PRIVATE KEY-----\ntruncated",
                pem_key_block("FUZZBODY2")
            ),
            // Partial BEGIN markers between two full equal blocks.
            format!(
                "-----BEGIN\n{}\n-----BEGIN NOISE\n{}\n-----BEGIN",
                pem_key_block("FUZZBODY3"),
                pem_key_block("FUZZBODY3")
            ),
            // Marker soup: repeated BEGIN fragments with no END at all.
            "-----BEGIN -----BEGIN -----BEGIN PRIVATE KEY-----".repeat(5),
            // Adjacent equal blocks wrapped in partial markers on both ends.
            format!(
                "-----BEGIN{}{}-----BEGIN",
                pem_key_block("FUZZBODY4"),
                pem_key_block("FUZZBODY4")
            ),
        ];
        for (i, c) in cases.iter().enumerate() {
            let r = redacted_of_bounded(c);
            assert!(
                !r.contains("FUZZBODY"),
                "case {i}: key bytes must not survive: {r}"
            );
        }
    }

    // ── #3049 — federation-receive coordination-plane folds ──────────
    //
    // These drive the PURE cores (`fold_screened_signal` /
    // `fold_screened_checkpoint`) so they do not touch the process-global
    // `SCREEN_MODE` OnceLock. The integration binary
    // `tests/federation_receive_coord_screen_3049.rs` is the load-bearing
    // `/sync/push` proof.

    fn sample_signal(subject: &str) -> crate::models::Signal {
        crate::models::Signal {
            id: "sig-3049-unit".to_string(),
            namespace: "coord/screen".to_string(),
            from_agent: "ai:peer".to_string(),
            to_agent: None,
            subject: subject.to_string(),
            body: serde_json::json!({"hello": "world"}),
            signal_type: crate::models::SignalType::Notify,
            in_reply_to: None,
            correlation_id: None,
            reference_ids: serde_json::json!([]),
            created_at: 1_700_000_000,
            expires_at: None,
            delivered_at: None,
            read_at: None,
            acknowledged_at: None,
            signature: vec![0xAB; 64],
            sender_pubkey: vec![0xCD; 32],
        }
    }

    fn sample_checkpoint() -> crate::models::Checkpoint {
        crate::models::Checkpoint {
            id: "cp-3049-unit".to_string(),
            namespace: "coord/screen".to_string(),
            title: "needs approval".to_string(),
            condition_type: crate::models::ConditionType::Approval,
            condition: serde_json::json!({}),
            state: crate::models::CheckpointState::Resolved,
            created_by: "ai:peer".to_string(),
            resolved_by: Some("ai:peer".to_string()),
            resolution: Some("approved".to_string()),
            resolution_note: None,
            signature: vec![0xAB; 64],
            resolver_pubkey: vec![0xCD; 32],
            created_at: 1_700_000_000,
            deadline_at: None,
            resolved_at: Some(1_700_000_900),
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn fold_screened_signal_redacted_subject_clears_attestation_3049() {
        let sig = sample_signal("clean subject");
        let out = fold_screened_signal(&sig, Some(REDACTION_PLACEHOLDER.to_string()), None, None)
            .expect("hit must clone");
        assert_eq!(out.subject, REDACTION_PLACEHOLDER);
        assert!(
            out.signature.is_empty() && out.sender_pubkey.is_empty(),
            "signed surface mutation MUST drop the presented attestation (#2340)"
        );
        assert_eq!(out.body, sig.body, "un-hit body is preserved");
    }

    #[test]
    fn fold_screened_signal_clean_is_none_3049() {
        let sig = sample_signal("clean subject");
        assert!(
            fold_screened_signal(&sig, None, None, None).is_none(),
            "clean signal is a zero-copy None so the receive loop binds the original"
        );
        assert!(!sig.signature.is_empty(), "fixture itself stays signed");
    }

    /// #3278 — a hit confined to `reference_ids` (NOT a `SignableSignal` field)
    /// updates the field but PRESERVES the still-valid attestation.
    #[test]
    fn fold_screened_signal_reference_ids_only_hit_preserves_attestation_3278() {
        let sig = sample_signal("clean subject");
        let redacted_refs = serde_json::json!([REDACTION_PLACEHOLDER]);
        let out = fold_screened_signal(&sig, None, None, Some(redacted_refs.clone()))
            .expect("reference_ids hit must clone");
        assert_eq!(out.reference_ids, redacted_refs);
        assert_eq!(
            out.signature, sig.signature,
            "a reference_ids-only hit is outside the signed surface and MUST keep the signature"
        );
        assert_eq!(out.sender_pubkey, sig.sender_pubkey);
        assert_eq!(out.subject, sig.subject, "un-hit subject preserved");
        assert_eq!(out.body, sig.body, "un-hit body preserved");
    }

    #[test]
    fn fold_screened_checkpoint_resolution_hit_clears_attestation_3049() {
        let cp = sample_checkpoint();
        let out = fold_screened_checkpoint(
            &cp,
            None,
            None,
            Some(REDACTION_PLACEHOLDER.to_string()),
            None,
            None,
        )
        .expect("hit must clone");
        assert_eq!(out.resolution.as_deref(), Some(REDACTION_PLACEHOLDER));
        assert!(
            out.signature.is_empty() && out.resolver_pubkey.is_empty(),
            "redacting the SIGNED `resolution` MUST drop the presented attestation"
        );
    }

    #[test]
    fn fold_screened_checkpoint_title_hit_preserves_attestation_3049() {
        let cp = sample_checkpoint();
        let out = fold_screened_checkpoint(
            &cp,
            Some(REDACTION_PLACEHOLDER.to_string()),
            None,
            None,
            None,
            None,
        )
        .expect("hit must clone");
        assert_eq!(out.title, REDACTION_PLACEHOLDER);
        assert_eq!(
            out.signature, cp.signature,
            "a hit confined to unsigned fields (title) MUST keep the resolution attestation"
        );
        assert_eq!(out.resolver_pubkey, cp.resolver_pubkey);
        assert_eq!(out.resolution, cp.resolution);
    }

    /// Deterministic base62 body of `len` chars from a fixed seed (xorshift),
    /// so entropy clears the floor without a random source.
    fn seeded_body(seed: u64, len: usize) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut state = seed;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                ALPHABET[(state % ALPHABET.len() as u64) as usize] as char
            })
            .collect()
    }

    fn seeded_upper_alnum(seed: u64, len: usize) -> String {
        seeded_body(seed, len * 8)
            .chars()
            .filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            .take(len)
            .collect()
    }

    #[test]
    fn prefix_inside_a_word_is_not_a_secret_8452() {
        let aws_tail = seeded_upper_alnum(11, AWS_KEY_BODY_LEN);
        let ghp_tail = seeded_body(12, 24);
        let xai_tail = seeded_body(13, 24);
        // The issue reproductions (task-, disk-, kiosk-, whisk-) carry `sk-`
        // inside a plain word: the byte before the prefix is a letter and
        // the whole run is letters, digits, hyphens and underscores.
        let cases = [
            "task-ownership-scoping-r3".to_string(),
            "disk-partition-layout-v2-main".to_string(),
            "kiosk-provisioning-2026-rollout".to_string(),
            "whisk-ingestion-pipeline-run".to_string(),
            "foo-bar-task-ownership-scoping-r3".to_string(),
            format!("xAKIA{aws_tail}"),
            format!("pAKIA{aws_tail}"),
            format!("fooxai-{xai_tail}"),
            format!("fooghp_{ghp_tail}"),
            format!("xgithub_pat_{ghp_tail}"),
            format!("fooBearer {xai_tail}"),
            // A digit before the prefix is part of the word (version tag).
            format!("v2sk-{xai_tail}"),
            format!("9AKIA{aws_tail}"),
            format!("build2ghp_{ghp_tail}"),
            format!("foo-bar2xai-{xai_tail}"),
        ];
        for text in &cases {
            assert_eq!(
                screen(text),
                ScreenOutcome::Clean,
                "mid-word prefix flagged: {text}"
            );
            assert!(
                screen_for_caller(text).is_ok(),
                "caller screen refused: {text}"
            );
            assert_eq!(
                redact_for_storage(text),
                None,
                "storage redact changed: {text}"
            );
        }
    }

    /// The run is the text since the last whitespace byte: each of the five
    /// whitespace bytes ends it, an underscore stays inside it and a slash
    /// ends the "plain word" property.
    #[test]
    fn run_structure_whitespace_underscore_slash_8452() {
        let body = seeded_body(21, 40);
        // A hyphen-joined word before a whitespace byte does not make the
        // run after it glued: `task-<key>` after the break is a plain word.
        for ws in ["\t", "\r", "\n", "\u{c}", "\u{b}", " "] {
            let text = format!("a/b{ws}task-ownership-scoping-r3");
            assert_eq!(screen(&text), ScreenOutcome::Clean, "ws break: {text:?}");
            let glued = format!("a/b{ws}xsk-{body}");
            assert_eq!(
                screen(&glued),
                ScreenOutcome::Clean,
                "ws run glued: {glued:?}"
            );
        }
        // An underscore inside the plain word keeps the run glued.
        let under = format!("my_xsk-{body}");
        assert_eq!(screen(&under), ScreenOutcome::Clean, "underscore: {under}");
        // A slash anywhere in the run makes the key a boundary.
        let slash = format!("path/xsk-{body}");
        assert!(
            matches!(screen(&slash), ScreenOutcome::Hit { .. }),
            "slash run must be detected: {slash}"
        );
        // Without the whitespace break the same word stays a boundary.
        let no_break = format!("a/bxsk-{body}");
        assert!(
            matches!(screen(&no_break), ScreenOutcome::Hit { .. }),
            "slash run must be detected: {no_break}"
        );
    }

    /// Fail-closed run rule (#8452, 3-agent vote 6def5ab6, memory 21ac4df1):
    /// the detector is suppressed only for a plain word run. The leads below
    /// include the six shapes earlier rounds pinned as benign (50%zz, a
    /// backslash-xzz, a backslash-uwxyz, a backslash-q, a backslash-U with
    /// non-hex digits, =zz): the rule now treats every one as a boundary.
    #[test]
    fn real_keys_after_a_separator_still_detected_8452() {
        let body = seeded_body(7, 40);
        let aws = format!("AKIA{}", seeded_upper_alnum(9, AWS_KEY_BODY_LEN));
        let secrets = [
            (format!("sk-{body}"), KIND_OPENAI_KEY),
            (format!("xai-{body}"), KIND_XAI_KEY),
            (format!("ghp_{body}"), KIND_GITHUB_TOKEN),
            (format!("github_pat_{body}"), KIND_GITHUB_TOKEN),
            (format!("Bearer {body}"), KIND_BEARER_TOKEN),
            (aws, KIND_AWS_ACCESS_KEY),
        ];
        let leads = [
            // separators and whitespace
            " ",
            "\t",
            "\r\n",
            "\"",
            "=",
            ":",
            "\n",
            "(",
            // hyphen and underscore are boundaries (#1844 contract)
            "-",
            "_",
            "tag-",
            "my_",
            "foo-bar-",
            // C, JSON and shell escapes
            "\\n",
            "\\t",
            "\\r",
            "\\f",
            "\\b",
            "\\0",
            "\\v",
            "\\a",
            "\\e",
            "\\042",
            "\\x22",
            "\\x1",
            "\\u0022",
            "\\U00000022",
            "\\3D",
            "\\N{ESC}",
            "\\",
            "\\q",
            // percent codes, quoted-printable, entities
            "%3D",
            "%22",
            "%2F",
            "%253D",
            "%2520",
            "%25253D",
            "%u0022",
            "%3",
            "%",
            "=3D",
            "=3d",
            "=20",
            "&#61",
            "&equals;",
            // terminal control sequences, raw, spelled out and caret form
            "\u{1b}[1m",
            "\u{1b}[0;32m",
            "\u{1b}[K",
            "\u{1b}[2K",
            "\u{1b}[?25l",
            "\u{1b}[H",
            "\r\u{1b}[2K",
            "\u{1b}[38:5:196m",
            "\u{1b}(B",
            "\\033[1m",
            "\\033[2K",
            "\\e[1m",
            "\\x1b[1m",
            "\\u001b[1m",
            "[1m",
            "^[[K",
            // base64 padding, non-ASCII, and the former benign spellings
            "AAAA==",
            "caf\u{e9}",
            "50%zz",
            "\\xzz",
            "\\uwxyz",
            "\\U0000zzzz",
            "=zz",
        ];
        for lead in leads {
            for (secret, kind) in &secrets {
                let text = format!("note{lead}{secret}");
                assert_eq!(kinds_of(&text), vec![*kind], "lead {lead:?} missed {kind}");
                assert!(!redacted_of(&text).contains(&body), "body leaked: {lead:?}");
            }
        }
        // Line start (no preceding byte at all).
        for (secret, kind) in &secrets {
            assert_eq!(kinds_of(secret), vec![*kind], "start of text missed {kind}");
        }
        // Whole-run property: a trigger byte far back in the run counts, a
        // word-only run does not.
        for far in [
            format!("a=bcdefg-task-{}", &secrets[0].0),
            format!("path/to/task-{}", &secrets[0].0),
            format!("a.b.c.d.e.f.xtask{}", &secrets[2].0),
        ] {
            assert!(!kinds_of(&far).is_empty(), "far trigger missed: {far}");
        }
    }

    /// Golden pin of the screened output (it feeds the cid and v2 attestation
    /// preimages): representative fixtures, one per boundary class the
    /// changelog names (#8452).
    #[test]
    fn screened_output_golden_per_boundary_class_8452() {
        let body = seeded_body(7, 40);
        let ph = "[REDACTED:secret]";
        let mut golden = vec![
            (format!("sk-{body}"), ph.to_string()),
            (format!("note sk-{body}"), format!("note {ph}")),
            (format!("KEY=ghp_{body}"), format!("KEY={ph}")),
            (format!("tag-sk-{body}"), format!("tag-{ph}")),
            (format!("my_ghp_{body}"), format!("my_{ph}")),
            (format!("a\u{1b}[1msk-{body}"), format!("a\u{1b}[1m{ph}")),
            (format!("[1msk-{body}"), format!("[1m{ph}")),
        ];
        // escapes, percent codes, quoted-printable, spelled colour codes and
        // a non-ASCII lead: `a<lead>sk-<body>` becomes `a<lead><placeholder>`
        for lead in [
            "\\n",
            "\\t",
            "\\r",
            "\\b",
            "\\f",
            "\\v",
            "\\0",
            "\\a",
            "\\e",
            "\\042",
            "\\x22",
            "\\u0022",
            "\\U00000022",
            "%3D",
            "%253D",
            "%2520",
            "%u0022",
            "=3D",
            "=20",
            "\\033[1m",
            "\\e[1m",
            "caf\u{e9}",
        ] {
            golden.push((format!("a{lead}sk-{body}"), format!("a{lead}{ph}")));
        }
        for (input, want) in &golden {
            assert_eq!(&redacted_of(input), want, "golden drifted for {input}");
        }
        // Mid-word: passes through byte-identical.
        for benign in [
            format!("task-{body} and fooxai-{body}"),
            format!("v2sk-{body}"),
            format!("build2ghp_{body}"),
        ] {
            assert_eq!(screen(&benign), ScreenOutcome::Clean, "{benign}");
            assert_eq!(redacted_of(&benign), benign);
        }
    }

    /// #8452 M1 / #9599 — whitespace-free repeated-prefix payloads at
    /// `MAX_CONTENT_SIZE` (65,536 bytes) must stay strictly $O(N)$ under
    /// `scan_meter`, never $\Theta(N^2)$.
    #[test]
    fn boundary_cursor_is_linear_on_whitespace_free_repeated_prefixes_8452() {
        let sk_payload = format!("a{}", "sk-".repeat(21_845));
        let akia_payload = format!("a{}", "AKIA".repeat(16_383));
        for payload in [&sk_payload, &akia_payload] {
            // Linear ceiling: generous constant multiple of payload.len()
            // (entropy_from_counts charges 256 bins per boundary candidate,
            // ~95 * len on `sk-` repeats), orders of magnitude below the
            // ~1.43e9 quadratic scan cost.
            let budget = (payload.len() as u64) * 128;
            scan_meter::arm(budget);
            let outcome = screen(payload);
            let cost = scan_meter::disarm();
            assert!(
                cost <= budget,
                "scan cost {cost} exceeded linear budget {budget}"
            );
            // Every prefix is glued after an ASCII alphanumeric in a plain
            // run (no whitespace, only [A-Za-z0-9-]), so nothing is redacted.
            assert_eq!(outcome, ScreenOutcome::Clean);
        }
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure L0 BPE token-counting helpers (`cl100k_base`) lifted from
//! `src/storage/tokens.rs` so `cost` (L1) depends downward on `models` (L0)
//! instead of upward on `storage` (L3).
//!
//! `src/storage/tokens.rs` retains `pub use` shims for backward compatibility.

use crate::models::Memory;

/// Upper bound (in UTF-8 bytes) on any single contiguous same-class run
/// passed directly to `tiktoken_rs::CoreBPE::encode_with_special_tokens`.
///
/// `tiktoken-rs`'s `byte_pair_merge` is O(L^2) in the byte length L of a
/// single regex piece. Splitting only inside contiguous `Letter` / `Space` /
/// `Other` runs longer than 128 bytes matches every unbounded `+` quantifier
/// in `cl100k_base`'s regex, restoring linear O(N) time while keeping normal
/// text byte-identical to an unchunked `cl100k_base` call.
const MAX_UNBROKEN_BPE_RUN_BYTES: usize = 128;

#[derive(Copy, Clone, Eq, PartialEq)]
enum BpeRunClass {
    Letter,
    Space,
    Digit,
    Other,
}

#[inline]
fn bpe_run_class(c: char) -> BpeRunClass {
    if c.is_alphabetic() {
        BpeRunClass::Letter
    } else if c.is_whitespace() {
        BpeRunClass::Space
    } else if c.is_numeric() {
        BpeRunClass::Digit
    } else {
        BpeRunClass::Other
    }
}

fn count_tokens_cl100k_linear(bpe: &tiktoken_rs::CoreBPE, text: &str) -> usize {
    if text.len() <= MAX_UNBROKEN_BPE_RUN_BYTES {
        return bpe.encode_with_special_tokens(text).len();
    }
    let mut total = 0usize;
    let mut chunk_start = 0usize;
    let mut prev_class: Option<BpeRunClass> = None;
    let mut prev_ch: Option<char> = None;
    let mut run_bytes = 0usize;
    for (idx, ch) in text.char_indices() {
        let cls = bpe_run_class(ch);
        let ch_len = ch.len_utf8();
        let splitting_special_open = prev_ch == Some('<') && ch == '|';
        // `cl100k_base` caps numeric runs at 1..=3 digits (`\p{N}{1,3}`), so
        // only Letter / Space / Other runs can form oversized regex pieces.
        if cls != BpeRunClass::Digit && prev_class == Some(cls) {
            if run_bytes + ch_len > MAX_UNBROKEN_BPE_RUN_BYTES && !splitting_special_open {
                total = total.saturating_add(
                    bpe.encode_with_special_tokens(&text[chunk_start..idx])
                        .len(),
                );
                chunk_start = idx;
                run_bytes = ch_len;
                prev_ch = Some(ch);
                continue;
            }
            run_bytes += ch_len;
        } else {
            prev_class = Some(cls);
            run_bytes = ch_len;
        }
        prev_ch = Some(ch);
    }
    if chunk_start < text.len() {
        total = total.saturating_add(bpe.encode_with_special_tokens(&text[chunk_start..]).len());
    }
    total
}

/// Phase P6 (R1) — count tokens in `text` using OpenAI's `cl100k_base`
/// BPE encoding (offline-deterministic, cached process-wide via `OnceLock`).
///
/// Falls back to `text.len() / 4` only if `cl100k_base` initialization fails.
#[must_use]
pub fn count_tokens_cl100k(text: &str) -> usize {
    use std::sync::OnceLock;
    static BPE: OnceLock<Option<tiktoken_rs::CoreBPE>> = OnceLock::new();
    let bpe = BPE.get_or_init(|| tiktoken_rs::cl100k_base().ok());
    if let Some(bpe) = bpe.as_ref() {
        count_tokens_cl100k_linear(bpe, text)
    } else {
        text.len() / 4
    }
}

/// #10733 (`PERF-4B`) — pre-warm the process-wide `cl100k_base` BPE table.
pub fn warm_token_counter() {
    let _ = count_tokens_cl100k("");
}

/// Phase P6 — token cost of a memory's `content` only (not title).
#[must_use]
pub fn count_memory_tokens(mem: &Memory) -> usize {
    count_tokens_cl100k(&mem.content)
}

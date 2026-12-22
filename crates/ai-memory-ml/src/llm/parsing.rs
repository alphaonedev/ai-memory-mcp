// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Capped response readers, embedding/kind parsers, contradiction pre-check, and circuit breaker.

use super::provider::ProviderFailure;
use anyhow::{Result, anyhow};
use serde_json::Value;
use std::time::{Duration, Instant};

/// v0.7.0 F6 — circuit-breaker window. After [`CIRCUIT_BREAKER_THRESHOLD`]
/// consecutive failures the client fast-fails until this window elapses.
/// Re-establishes a probe attempt after the window.
pub(super) const CIRCUIT_BREAKER_COOLDOWN: Duration = Duration::from_secs(30);
/// v0.7.0 F6 — failures within the same cooldown window required to trip
/// the breaker. Single transient failure does not flip the switch.
pub(super) const CIRCUIT_BREAKER_THRESHOLD: u32 = 3;

/// #1866 — `anyhow` context prefix for a failed outbound chat send.
/// Named so the three chat wire paths (`generate_async`,
/// `generate_with_model_override_async`, `generate_with_tools_async`)
/// share one source of truth (no scattered literal).
pub(super) const ERR_SEND_CHAT: &str = "Failed to send chat request";
/// #1866 — `anyhow` context prefix for a chat response that is not
/// valid JSON. Shared across the three chat wire paths.
pub(super) const ERR_PARSE_CHAT: &str = "Failed to parse chat response";

/// #1866 — Ollama chat endpoint path suffix, appended to `base_url`.
/// Named so the three chat wire paths share one source of truth (a
/// `format!` string must be a literal, so the sites concatenate this
/// const rather than interpolating it).
pub(super) const OLLAMA_CHAT_PATH: &str = "/api/chat";
/// #1866 — OpenAI-compatible chat endpoint path suffix, appended to
/// `base_url`. Shared across the three chat wire paths.
pub(super) const OPENAI_CHAT_PATH: &str = "/chat/completions";

/// #1603 — max texts per batched OpenAI-compatible `/embeddings`
/// request ([`super::OllamaClient::embed_texts_async`]). 100 matches the A4
/// backfill chunk default ([`crate::config`]
/// `DEFAULT_EMBED_BACKFILL_BATCH`) so a stock backfill chunk is ONE
/// request; vendors commonly cap embed batches well above this.
pub(super) const EMBED_BATCH_MAX_INPUTS: usize = 100;
/// #1603 — max total input bytes per batched `/embeddings` request.
/// Keeps a batch of near-[`crate::embeddings::EMBED_MAX_BYTES`] rows
/// from composing a multi-megabyte payload a vendor gateway rejects;
/// overflow rolls into the next sub-batch.
pub(super) const EMBED_BATCH_MAX_BYTES: usize = 256 * 1024;

/// #1459 (SEC, LOW) — hard cap on the number of bytes buffered from an
/// LLM/embedder HTTP response before it is parsed. A hostile or
/// misbehaving endpoint (or a compromised proxy in front of one) could
/// otherwise stream an unbounded body and exhaust process memory, since
/// `reqwest::Response::json`/`text` buffer the *entire* body with no
/// ceiling. 16 MiB comfortably covers the largest legitimate completion
/// or embedding response (a 4096-dim f32 vector serialised as JSON is
/// well under 100 KiB; a 30s-timeout text completion is a few hundred
/// KiB at most).
pub(super) const MAX_LLM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Buffer a response body, aborting as soon as the accumulated length
/// would exceed [`MAX_LLM_RESPONSE_BYTES`]. Streams chunk-by-chunk so an
/// oversize body is rejected *without* first being fully buffered (an
/// honest `Content-Length` is rejected before a single byte is read).
pub(super) async fn read_capped_bytes(resp: reqwest::Response) -> Result<Vec<u8>> {
    read_capped_bytes_inner(resp, MAX_LLM_RESPONSE_BYTES).await
}

/// Cap-parameterised core of [`read_capped_bytes`], split out so tests
/// can exercise the rejection logic against a tiny `cap` without having
/// to stream a real 16 MiB body.
pub(super) async fn read_capped_bytes_inner(
    mut resp: reqwest::Response,
    cap: usize,
) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > cap as u64 {
            return Err(anyhow!(
                "LLM response too large: Content-Length {len} exceeds cap of {cap} bytes"
            ));
        }
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        // #3648: transport sources can carry sensitive URLs; discard at this boundary.
        .map_err(|_| ProviderFailure::Read)?
    {
        if buf.len().saturating_add(chunk.len()) > cap {
            return Err(anyhow!(
                "LLM response exceeded cap of {cap} bytes while streaming"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Buffer a response body under [`MAX_LLM_RESPONSE_BYTES`] and parse it
/// as JSON. Drop-in replacement for `resp.json().await` that bounds
/// memory.
pub(super) async fn read_capped_json(resp: reqwest::Response) -> Result<Value> {
    let bytes = read_capped_bytes(resp).await?;
    // #3648: parser diagnostics are downstream data, not safe log metadata.
    serde_json::from_slice(&bytes).map_err(|_| ProviderFailure::InvalidJson.into())
}

/// Build the per-memory classification user prompt (#1393).
pub(super) fn classify_kind_prompt(title: &str, content: &str) -> String {
    format!("Title: {title}\nContent: {content}\n\nKind:")
}

/// #1393 — parse a classifier completion into a [`crate::models::MemoryKind`].
/// Scans alphabetic tokens and returns the first that names a valid kind, so a
/// chatty reply ("This is a decision.") still resolves. Returns `None` when no
/// token names a kind — the caller then ABSTAINS (keeps the existing kind).
pub(crate) fn parse_classified_kind(text: &str) -> Option<crate::models::MemoryKind> {
    text.split(|c: char| !c.is_ascii_alphabetic())
        .filter(|t| !t.is_empty())
        .find_map(|tok| crate::models::MemoryKind::from_str(&tok.to_ascii_lowercase()))
}

/// #4341 — convert one embedding array to `f32`, refusing the WHOLE vector
/// when any element is not a JSON number or does not fit a finite `f32` (an
/// `as` cast saturates an out-of-range value to +/-inf). Dropping a bad
/// element instead would return a vector shorter than the model's dimension
/// as a success. `None` means the envelope is malformed.
pub(super) fn embedding_floats(values: &[Value]) -> Option<Vec<f32>> {
    values
        .iter()
        .map(|v| {
            #[allow(clippy::cast_possible_truncation)]
            let f = v.as_f64()? as f32;
            f.is_finite().then_some(f)
        })
        .collect()
}

/// #1603 — parse a batched OpenAI-compatible `/embeddings` response
/// (`{"data": [{"index": i, "embedding": [...]}, ...]}`) into one
/// vector per input, in INPUT order. The spec allows providers to
/// reorder `data`, so each element's `index` field places its vector;
/// elements without an `index` fall back to positional order. Errors on
/// a missing/short `data` array, a missing `embedding`, an
/// out-of-range/duplicate `index`, an empty vector, a non-numeric or
/// non-finite element (#4341), or a final count
/// that does not match `expected_len` — a misaligned batch must fail
/// loudly rather than pair texts with the wrong vectors.
pub(super) fn parse_openai_embeddings_batch(
    body: &Value,
    expected_len: usize,
) -> Result<Vec<Vec<f32>>> {
    let data = body["data"]
        .as_array()
        .ok_or_else(|| anyhow!("Missing 'data' array in OpenAI-compatible embed response"))?;
    if data.len() != expected_len {
        return Err(anyhow!(
            "Embed response carried {} vector(s) for {expected_len} input(s)",
            data.len()
        ));
    }
    let mut out: Vec<Option<Vec<f32>>> = vec![None; expected_len];
    for (pos, item) in data.iter().enumerate() {
        let idx = match item["index"].as_u64() {
            Some(i) => usize::try_from(i)
                .map_err(|_| anyhow!("Embed response 'index' {i} does not fit usize"))?,
            None => pos,
        };
        if idx >= expected_len {
            return Err(anyhow!(
                "Embed response 'index' {idx} out of range for {expected_len} input(s)"
            ));
        }
        if out[idx].is_some() {
            return Err(anyhow!("Embed response carried duplicate 'index' {idx}"));
        }
        let arr = item["embedding"].as_array().ok_or_else(|| {
            anyhow!("Missing 'data[{pos}].embedding' in OpenAI-compatible embed response")
        })?;
        let floats = embedding_floats(arr).ok_or_else(|| {
            anyhow!("Non-numeric or non-finite element at index {idx} in embed response")
        })?;
        if floats.is_empty() {
            return Err(anyhow!("Empty embedding at index {idx} in embed response"));
        }
        out[idx] = Some(floats);
    }
    // Every slot is provably Some: data.len() == expected_len and each
    // element landed in a distinct in-range slot.
    Ok(out.into_iter().flatten().collect())
}

/// F-L1 — minimum length (in bytes) for a token to count as a "subject"
/// token. Drops single-character noise (`a`, `I`, stray digits) that carries
/// no subject discrimination. Numeric tokens like `200` / `500` (length 3)
/// are retained, which is load-bearing for the genuine-contradiction control.
pub(super) const MIN_SUBJECT_TOKEN_LEN: usize = 2;

/// F-L1 — conservative stopword set for the contradiction subject-overlap
/// pre-check. Deliberately MODEST: articles, pronouns, prepositions,
/// conjunctions, copula/auxiliary verbs, negations, and a few discourse
/// words — NOT domain nouns, adjectives, or main verbs. Over-stopwording
/// would strip a shared subject and cause the pre-check to over-suppress a
/// genuine contradiction; under-stopwording only costs an extra LLM call the
/// model then adjudicates. Negations (`not`/`no`/`never`) are stopped because
/// a contradiction's subject anchor is a shared NOUN, never the negation
/// itself, and two unrelated statements both containing "not" must not be
/// passed through on that basis alone.
pub(super) const CONTRADICTION_STOPWORDS: &[&str] = &[
    "a", "an", "the", "this", "that", "these", "those", "is", "are", "was", "were", "be", "been",
    "being", "am", "will", "would", "shall", "should", "can", "could", "may", "might", "must",
    "do", "does", "did", "done", "has", "have", "had", "i", "you", "he", "she", "it", "we", "they",
    "me", "him", "her", "us", "them", "my", "your", "his", "its", "our", "their", "and", "or",
    "but", "nor", "so", "yet", "of", "to", "in", "on", "at", "by", "for", "with", "from", "as",
    "into", "onto", "than", "then", "not", "no", "never", "if", "when", "while", "which", "who",
    "whom", "whose", "what", "where", "why", "how", "there", "here", "now", "just", "also", "very",
    "too", "about", "over", "under", "out", "off",
];

/// F-L1 — extract the set of meaningful "subject" tokens from a statement:
/// lowercase alphanumeric content words with stopwords and sub-`MIN_SUBJECT_TOKEN_LEN`
/// tokens removed. Pure. Over-including a token can only cost an LLM call,
/// never a wrong edge, so the extraction leans permissive.
pub(super) fn subject_tokens(statement: &str) -> std::collections::HashSet<String> {
    statement
        .split(|c: char| !c.is_alphanumeric())
        .filter_map(|word| {
            let lowered = word.to_lowercase();
            if lowered.len() < MIN_SUBJECT_TOKEN_LEN
                || CONTRADICTION_STOPWORDS.contains(&lowered.as_str())
            {
                None
            } else {
                Some(lowered)
            }
        })
        .collect()
}

/// F-L1 — deterministic subject-overlap pre-check for contradiction
/// detection. Returns `true` when the two statements share at least one
/// meaningful subject token (i.e. they are "possibly related" and the LLM
/// SHOULD be consulted), and `false` when they share no meaningful token, in
/// which case the caller short-circuits to `contradicts = false` WITHOUT an
/// LLM round-trip.
///
/// This is the cheapest, most robust guard against a weak local model crying
/// wolf on different-subject pairs: two statements with no shared subject
/// cannot contradict each other, regardless of model strength. It is
/// deliberately conservative — ANY shared content word (or a degenerate
/// statement with no discriminating tokens) passes the pair THROUGH to the
/// LLM — because a false negative here only suppresses one contradiction edge
/// (the safe direction: fewer edges, never WRONG results, per the North
/// Star), while a false positive merely pays one LLM call the model then
/// adjudicates against the hardened prompt above.
pub(super) fn shares_subject_token(a: &str, b: &str) -> bool {
    let tokens_a = subject_tokens(a);
    if tokens_a.is_empty() {
        // No discriminating tokens on one side — do NOT suppress; let the LLM
        // decide. Preserves the historical behaviour for degenerate inputs.
        return true;
    }
    let tokens_b = subject_tokens(b);
    if tokens_b.is_empty() {
        return true;
    }
    tokens_a.iter().any(|token| tokens_b.contains(token))
}

/// v0.7.0 F6 — lightweight circuit-breaker state. Tracks the last failure
/// and a rolling consecutive-failure count. When the count crosses
/// [`CIRCUIT_BREAKER_THRESHOLD`] within [`CIRCUIT_BREAKER_COOLDOWN`] the
/// breaker is considered "open": [`super::OllamaClient::generate`] returns a
/// fast-fail error instead of issuing the HTTP request, preventing
/// repeated 30-second timeouts from pegging the daemon's CPU and locking
/// up the MCP dispatch loop.
#[derive(Debug)]
pub(super) struct BreakerState {
    pub(super) consecutive_failures: u32,
    last_failure_at: Option<Instant>,
}

impl BreakerState {
    pub(super) const fn new() -> Self {
        Self {
            consecutive_failures: 0,
            last_failure_at: None,
        }
    }

    /// Returns true when the breaker is open (fast-fail).
    pub(super) fn is_open(&self) -> bool {
        if self.consecutive_failures < CIRCUIT_BREAKER_THRESHOLD {
            return false;
        }
        match self.last_failure_at {
            Some(t) => t.elapsed() < CIRCUIT_BREAKER_COOLDOWN,
            None => false,
        }
    }

    pub(super) fn record_failure(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_failure_at = Some(Instant::now());
    }

    pub(super) fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.last_failure_at = None;
    }
}

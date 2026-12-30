// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3806 / #10646 (G-07) — Calibrated `[decision]` Provider Slot.
//!
//! Replaces brittle free-form `starts_with("yes")` LLM parsing with a
//! calibrated, fail-closed [`DecisionProvider`] abstraction supporting
//! `Choice`, `Score`, and `Judge` tasks. Every decision carries a calibrated
//! `confidence` in `[0.0, 1.0]` and fails closed with `abstained = true`
//! whenever `confidence < abstain_threshold` or an upstream response cannot be
//! parsed into structured JSON.
//!
//! Ships with a deterministic, zero-network [`HeuristicDecisionProvider`]
//! (negation polarity, antonym/opposing-state, and numeric-value conflict
//! analysis on overlapping subjects) plus calibrated [`OllamaDecisionProvider`]
//! and [`HttpDecisionProvider`] adapters, so contradiction detection works 100%
//! offline without requiring Ollama.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::Result;
use serde::Deserialize;

/// Maximum allowed response body size from a networked decision provider (256 KiB).
pub const MAX_DECISION_RESPONSE_BYTES: usize = 256 * 1024;

/// Default fail-closed abstention threshold (`0.65`).
pub use crate::models::decision_provider::DEFAULT_ABSTAIN_THRESHOLD;
/// Default provider timeout in milliseconds (`5_000` ms).
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;
/// Minimum allowed provider timeout in milliseconds.
pub const MIN_TIMEOUT_MS: u64 = 100;
/// Maximum allowed provider timeout in milliseconds.
pub const MAX_TIMEOUT_MS: u64 = 120_000;

/// Verdict label when the provider fails closed (below threshold or ambiguous).
pub use crate::models::decision_provider::VERDICT_ABSTAIN;
/// Verdict label when two claims are consistent.
pub use crate::models::decision_provider::VERDICT_CONSISTENT;
/// Verdict label for a detected contradiction.
pub use crate::models::decision_provider::VERDICT_CONTRADICTS;

/// Env var overriding `[decision].provider` (`heuristic` | `ollama` | `http`).
pub const ENV_DECISION_PROVIDER: &str = "AI_MEMORY_DECISION_PROVIDER";
/// Env var overriding `[decision].abstain_threshold` (`0.0..=1.0`).
pub const ENV_DECISION_ABSTAIN_THRESHOLD: &str = "AI_MEMORY_DECISION_ABSTAIN_THRESHOLD";
/// Env var overriding `[decision].timeout_ms`.
pub const ENV_DECISION_TIMEOUT_MS: &str = "AI_MEMORY_DECISION_TIMEOUT_MS";
/// Env var overriding `[decision].endpoint`.
pub const ENV_DECISION_ENDPOINT: &str = "AI_MEMORY_DECISION_ENDPOINT";
/// Env var overriding `[decision].model`.
pub const ENV_DECISION_MODEL: &str = "AI_MEMORY_DECISION_MODEL";

pub use crate::models::config_section_types::DecisionSection;

/// Supported `[decision]` provider backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DecisionProviderKind {
    /// Deterministic, zero-network built-in heuristic judge (default).
    #[default]
    Heuristic,
    /// Calibrated JSON judge over an Ollama `/api/chat` endpoint.
    Ollama,
    /// Calibrated JSON judge over a generic HTTP JSON endpoint.
    Http,
}

impl DecisionProviderKind {
    /// Parse a provider label (unknown values fall back safely to `Heuristic`).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            crate::llm::BACKEND_OLLAMA => Self::Ollama,
            "http" => Self::Http,
            _ => Self::Heuristic,
        }
    }

    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Heuristic => "heuristic",
            Self::Ollama => crate::llm::BACKEND_OLLAMA,
            Self::Http => "http",
        }
    }
}

/// Resolved runtime `[decision]` configuration (TOML + env overrides).
#[derive(Debug, Clone, PartialEq)]
pub struct DecisionConfig {
    /// Selected provider backend.
    pub provider: DecisionProviderKind,
    /// Minimum confidence in `[0.0, 1.0]` required to avoid abstaining.
    pub abstain_threshold: f64,
    /// Request timeout for networked providers.
    pub timeout_ms: u64,
    /// Optional endpoint URL for networked providers.
    pub endpoint: Option<String>,
    /// Optional model identifier for networked providers.
    pub model: Option<String>,
}

impl Default for DecisionConfig {
    fn default() -> Self {
        Self {
            provider: DecisionProviderKind::Heuristic,
            abstain_threshold: DEFAULT_ABSTAIN_THRESHOLD,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            endpoint: None,
            model: None,
        }
    }
}

impl DecisionConfig {
    /// Resolve from an optional `[decision]` TOML section plus environment
    /// variable overrides (`AI_MEMORY_DECISION_*`).
    #[must_use]
    pub fn resolve(section: Option<&DecisionSection>) -> Self {
        let mut cfg = Self::default();
        if let Some(sec) = section {
            if let Some(ref p) = sec.provider {
                cfg.provider = DecisionProviderKind::parse(p);
            }
            if let Some(t) = sec.abstain_threshold
                && t.is_finite()
            {
                cfg.abstain_threshold = t.clamp(0.0, 1.0);
            }
            if let Some(ms) = sec.timeout_ms {
                cfg.timeout_ms = ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
            }
            if let Some(ref ep) = sec.endpoint
                && !ep.trim().is_empty()
            {
                cfg.endpoint = Some(ep.trim().to_string());
            }
            if let Some(ref m) = sec.model
                && !m.trim().is_empty()
            {
                cfg.model = Some(m.trim().to_string());
            }
        }
        if let Ok(p) = std::env::var(ENV_DECISION_PROVIDER)
            && !p.trim().is_empty()
        {
            cfg.provider = DecisionProviderKind::parse(&p);
        }
        if let Ok(t) = std::env::var(ENV_DECISION_ABSTAIN_THRESHOLD)
            && let Ok(parsed) = t.trim().parse::<f64>()
            && parsed.is_finite()
        {
            cfg.abstain_threshold = parsed.clamp(0.0, 1.0);
        }
        if let Ok(ms) = std::env::var(ENV_DECISION_TIMEOUT_MS)
            && let Ok(parsed) = ms.trim().parse::<u64>()
        {
            cfg.timeout_ms = parsed.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
        }
        if let Ok(ep) = std::env::var(ENV_DECISION_ENDPOINT)
            && !ep.trim().is_empty()
        {
            cfg.endpoint = Some(ep.trim().to_string());
        }
        if let Ok(m) = std::env::var(ENV_DECISION_MODEL)
            && !m.trim().is_empty()
        {
            cfg.model = Some(m.trim().to_string());
        }
        cfg
    }

    /// Resolve solely from environment overrides + defaults.
    #[must_use]
    pub fn from_env() -> Self {
        Self::resolve(None)
    }
}

pub use crate::models::decision_provider::{DecisionOutcome, DecisionProvider, DecisionTask};

/// Deterministic, zero-network built-in calibrated decision judge.
#[derive(Debug, Default, Clone, Copy)]
pub struct HeuristicDecisionProvider;

const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have", "in", "is",
    "it", "its", "of", "on", "or", "that", "the", "this", "to", "was", "were", "will", "with",
];

const NEGATION_TOKENS: &[&str] = &[
    "not",
    "never",
    "no",
    "cannot",
    "cant",
    "wont",
    "dont",
    "doesnt",
    "isnt",
    "arent",
    "disabled",
    "disable",
    "false",
    "off",
    "deprecated",
    "removed",
    "forbidden",
    "prohibited",
    "deny",
    "denied",
    "rejected",
    "revoked",
    "disallowed",
];

const ANTONYM_PAIRS: &[(&str, &str)] = &[
    ("enable", "disable"),
    ("enabled", "disabled"),
    ("allow", "deny"),
    ("allowed", "denied"),
    ("true", "false"),
    ("on", "off"),
    ("public", "private"),
    ("open", "closed"),
    ("active", "inactive"),
    ("always", "never"),
    ("increase", "decrease"),
    ("required", "optional"),
    ("supported", "unsupported"),
    ("safe", "unsafe"),
    ("valid", "invalid"),
    ("healthy", "unhealthy"),
    ("pass", "fail"),
    ("accept", "reject"),
    ("accepted", "rejected"),
    ("before", "after"),
    ("up", "down"),
    ("encrypted", "plaintext"),
    ("tls", "plaintext"),
    ("primary", "replica"),
    ("sync", "async"),
];

fn tokenize_raw(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric() && c != '.' && c != '-' && c != '_')
        .map(|t| t.trim_matches('.').to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// #10839 — operational/memory boilerplate tokens excluded from heuristic
/// subject overlap so unrelated memories sharing generic meta-phrasing (e.g.
/// `"re-stored"`, `"memory"`, `"status"`, `"bridge"`) never trigger false-
/// positive contradiction alerts.
const BOILERPLATE_TOKENS: &[&str] = &[
    "re-stored",
    "restored",
    "stored",
    "memory",
    "memories",
    "recorded",
    "logged",
    "noted",
    "note",
    "notes",
    "entry",
    "entries",
    "claim",
    "claims",
    "update",
    "updated",
    "status",
    "report",
    "reported",
    "confirmed",
    "verified",
    "check",
    "checked",
    "system",
    "agent",
    "session",
    "data",
    "state",
    "info",
    "item",
    "items",
    "record",
    "records",
];

/// Minimum subject Jaccard overlap for a multi-token contradiction verdict.
const MIN_CONTRADICTION_OVERLAP: f64 = 0.20;
/// Minimum subject Jaccard overlap required when only 1 subject token overlaps
/// (guards short statements like `"TLS is enabled"` vs `"TLS is disabled"` while
/// rejecting incidental single-word collisions across longer unrelated claims).
const MIN_SINGLE_TOKEN_OVERLAP: f64 = 0.35;

fn content_tokens(tokens: &[String]) -> HashSet<String> {
    tokens
        .iter()
        .filter(|t| {
            t.len() >= 2
                && !STOP_WORDS.contains(&t.as_str())
                && !BOILERPLATE_TOKENS.contains(&t.as_str())
                && !NEGATION_TOKENS.contains(&t.as_str())
                && !is_numeric_token(t)
        })
        .cloned()
        .collect()
}

fn is_numeric_token(tok: &str) -> bool {
    let stripped = tok.strip_prefix('v').unwrap_or(tok);
    !stripped.is_empty()
        && stripped.chars().any(|c| c.is_ascii_digit())
        && stripped
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == '-')
}

fn numeric_tokens(tokens: &[String]) -> HashSet<String> {
    tokens
        .iter()
        .filter(|t| is_numeric_token(t))
        .cloned()
        .collect()
}

fn has_negation(tokens: &[String]) -> bool {
    tokens.iter().any(|t| NEGATION_TOKENS.contains(&t.as_str()))
}

fn antonym_conflict(a: &[String], b: &[String]) -> Option<(&'static str, &'static str)> {
    let set_a: HashSet<&str> = a.iter().map(String::as_str).collect();
    let set_b: HashSet<&str> = b.iter().map(String::as_str).collect();
    for &(left, right) in ANTONYM_PAIRS {
        if (set_a.contains(left) && set_b.contains(right))
            || (set_a.contains(right) && set_b.contains(left))
        {
            return Some((left, right));
        }
    }
    None
}

#[allow(clippy::cast_precision_loss)]
fn jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    if union <= 0.0 { 0.0 } else { inter / union }
}

impl HeuristicDecisionProvider {
    fn decide_judge(
        &self,
        claim_a: &str,
        claim_b: &str,
        abstain_threshold: f64,
    ) -> DecisionOutcome {
        let tok_a = tokenize_raw(claim_a);
        let tok_b = tokenize_raw(claim_b);
        if tok_a.is_empty() || tok_b.is_empty() {
            return DecisionOutcome::abstain(0.0, "empty claim text", self.name());
        }

        let subj_a = content_tokens(&tok_a);
        let subj_b = content_tokens(&tok_b);
        let shared = subj_a.intersection(&subj_b).count();
        let overlap = jaccard(&subj_a, &subj_b);

        let insufficient_subject = shared == 0
            || overlap < MIN_CONTRADICTION_OVERLAP
            || (shared == 1 && overlap < MIN_SINGLE_TOKEN_OVERLAP);
        if insufficient_subject {
            return DecisionOutcome::abstain(
                (0.25 + overlap).clamp(0.0, 0.45),
                format!(
                    "insufficient subject overlap ({shared} shared terms, jaccard={overlap:.2})"
                ),
                self.name(),
            );
        }

        let neg_conflict = has_negation(&tok_a) != has_negation(&tok_b);
        let ant_conflict = antonym_conflict(&tok_a, &tok_b);
        let nums_a = numeric_tokens(&tok_a);
        let nums_b = numeric_tokens(&tok_b);
        let num_conflict =
            !nums_a.is_empty() && !nums_b.is_empty() && nums_a.is_disjoint(&nums_b) && shared >= 2;

        let mut signals: Vec<String> = Vec::new();
        let mut score: f64 = 0.0;
        if let Some((l, r)) = ant_conflict {
            signals.push(format!("antonym pair ({l}/{r})"));
            score += 0.55;
        }
        if neg_conflict {
            signals.push("negation polarity mismatch".to_string());
            score += 0.50;
        }
        if num_conflict {
            signals.push("conflicting numeric values on shared subject".to_string());
            score += 0.52;
        }

        if !signals.is_empty() {
            // Boost by topic overlap up to 0.96.
            let conf = (score + 0.35 * overlap.min(1.0) + 0.15).clamp(0.0, 0.96);
            return DecisionOutcome::calibrated(
                VERDICT_CONTRADICTS,
                conf,
                abstain_threshold,
                format!("{} (overlap={overlap:.2})", signals.join(" + ")),
                self.name(),
            );
        }

        // No conflict signals: strong overlap -> consistent, weak overlap -> abstain.
        if overlap >= 0.45 && shared >= 2 {
            let conf = (0.72 + 0.20 * overlap).clamp(0.0, 0.92);
            DecisionOutcome::calibrated(
                VERDICT_CONSISTENT,
                conf,
                abstain_threshold,
                format!("aligned polarity/values (overlap={overlap:.2})"),
                self.name(),
            )
        } else {
            DecisionOutcome::abstain(
                (0.35 + 0.40 * overlap).clamp(0.0, 0.58),
                format!("ambiguous overlap without decisive signal (overlap={overlap:.2})"),
                self.name(),
            )
        }
    }

    fn decide_choice(
        &self,
        prompt: &str,
        options: &[String],
        abstain_threshold: f64,
    ) -> DecisionOutcome {
        if options.is_empty() {
            return DecisionOutcome::abstain(0.0, "no options supplied", self.name());
        }
        let prompt_toks = content_tokens(&tokenize_raw(prompt));
        let mut scored: Vec<(&String, f64)> = options
            .iter()
            .map(|opt| {
                let opt_toks = content_tokens(&tokenize_raw(opt));
                (opt, jaccard(&prompt_toks, &opt_toks))
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1));
        let (best_opt, best_score) = scored[0];
        let runner_up = scored.get(1).map_or(0.0, |(_, s)| *s);
        let margin = (best_score - runner_up).max(0.0);
        let conf = if best_score <= 0.0 {
            0.0
        } else {
            (0.45 + 0.35 * best_score + 0.35 * margin).clamp(0.0, 0.95)
        };
        DecisionOutcome::calibrated(
            best_opt.clone(),
            conf,
            abstain_threshold,
            format!("top choice overlap={best_score:.2}, margin={margin:.2}"),
            self.name(),
        )
    }

    fn decide_score(&self, prompt: &str, text: &str, abstain_threshold: f64) -> DecisionOutcome {
        let p_toks = content_tokens(&tokenize_raw(prompt));
        let t_toks = content_tokens(&tokenize_raw(text));
        let overlap = jaccard(&p_toks, &t_toks);
        DecisionOutcome::calibrated(
            "scored",
            overlap,
            abstain_threshold,
            format!("token jaccard={overlap:.2}"),
            self.name(),
        )
    }
}

impl DecisionProvider for HeuristicDecisionProvider {
    fn name(&self) -> &'static str {
        DecisionProviderKind::Heuristic.as_str()
    }

    fn decide(&self, task: &DecisionTask, abstain_threshold: f64) -> Result<DecisionOutcome> {
        Ok(match task {
            DecisionTask::Judge { claim_a, claim_b } => {
                self.decide_judge(claim_a, claim_b, abstain_threshold)
            }
            DecisionTask::Choice { prompt, options } => {
                self.decide_choice(prompt, options, abstain_threshold)
            }
            DecisionTask::Score { prompt, text } => {
                self.decide_score(prompt, text, abstain_threshold)
            }
        })
    }
}

/// Calibrated JSON payload expected from networked decision providers.
#[derive(Debug, Deserialize)]
struct WireDecisionJson {
    verdict: Option<String>,
    confidence: Option<f64>,
    rationale: Option<String>,
}

/// Parse a structured JSON decision response from an LLM/HTTP provider.
///
/// NEVER falls back to brittle `starts_with("yes")`: any non-JSON, missing
/// `verdict`, or missing/non-finite `confidence` fails closed as
/// `DecisionOutcome { abstained: true, verdict: "abstain", .. }`.
#[must_use]
pub fn parse_calibrated_json_response(
    raw: &str,
    abstain_threshold: f64,
    provider: &str,
) -> DecisionOutcome {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(str::trim)
        .and_then(|s| s.strip_suffix("```"))
        .map_or(trimmed, str::trim);

    let json_slice = if let (Some(start), Some(end)) = (stripped.find('{'), stripped.rfind('}'))
        && start < end
    {
        &stripped[start..=end]
    } else {
        return DecisionOutcome::abstain(
            0.0,
            "uncalibrated non-JSON provider response (fail-closed)",
            provider,
        );
    };

    let Ok(parsed) = serde_json::from_str::<WireDecisionJson>(json_slice) else {
        return DecisionOutcome::abstain(
            0.0,
            "malformed JSON provider response (fail-closed)",
            provider,
        );
    };

    let Some(verdict_raw) = parsed.verdict.as_deref().map(str::trim) else {
        return DecisionOutcome::abstain(0.0, "missing verdict field (fail-closed)", provider);
    };
    let Some(confidence) = parsed.confidence.filter(|c| c.is_finite()) else {
        return DecisionOutcome::abstain(
            0.0,
            "missing calibrated confidence (fail-closed)",
            provider,
        );
    };

    let canonical_verdict = match verdict_raw.to_ascii_lowercase().as_str() {
        "contradicts" | "contradiction" => VERDICT_CONTRADICTS.to_string(),
        "consistent" | "no_contradiction" => VERDICT_CONSISTENT.to_string(),
        "abstain" | "unknown" | "uncertain" => VERDICT_ABSTAIN.to_string(),
        other if !other.is_empty() => other.to_string(),
        _ => return DecisionOutcome::abstain(0.0, "empty verdict (fail-closed)", provider),
    };
    let rationale = parsed
        .rationale
        .unwrap_or_else(|| "calibrated provider response".to_string());
    DecisionOutcome::calibrated(
        canonical_verdict,
        confidence,
        abstain_threshold,
        rationale,
        provider,
    )
}

const DECISION_JSON_SPEC: &str =
    r#"Respond ONLY with JSON {"verdict":"...","confidence":0.0..1.0,"rationale":"..."}."#;

fn build_task_prompt(task: &DecisionTask) -> String {
    match task {
        DecisionTask::Judge { claim_a, claim_b } => format!(
            "Compare Claim A and Claim B (verdict: contradicts|consistent|abstain). \
             {DECISION_JSON_SPEC}\nClaim A: {claim_a}\nClaim B: {claim_b}"
        ),
        DecisionTask::Choice { prompt, options } => format!(
            "Choose one option from {options:?} (or abstain). {DECISION_JSON_SPEC}\nPrompt: {prompt}"
        ),
        DecisionTask::Score { prompt, text } => format!(
            "Score relevance in [0.0,1.0] (verdict: scored|abstain). \
             {DECISION_JSON_SPEC}\nPrompt: {prompt}\nText: {text}"
        ),
    }
}

/// Calibrated Ollama `/api/chat` decision provider (#3806).
/// Validate a networked decision provider target URL (HTTP/HTTPS scheme +
/// non-empty host) and enforce the `#1963` inference egress policy fail-closed.
///
/// # Errors
///
/// Returns an error if the URL is malformed, uses a non-HTTP(S) scheme, or is
/// refused by `mode` (`deny`, `loopback-only`, `internal-only`, or off-host
/// plaintext HTTP under `allow`).
pub fn validate_decision_target_with_mode(
    url: &str,
    mode: crate::egress::InferenceEgressMode,
) -> Result<Option<crate::egress::PinnedTarget>> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| anyhow::anyhow!("invalid decision provider URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => anyhow::bail!("decision provider URL scheme '{other}' is not allowed"),
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        anyhow::bail!("decision provider URL is missing a host");
    }
    crate::egress::admit_inference_target(mode, crate::egress::EgressClass::InferenceLlm, url)
        .map_err(|decision| anyhow::anyhow!("decision provider egress refused: {decision:?}"))
}

fn build_gated_decision_client(url: &str, timeout: Duration) -> Result<reqwest::blocking::Client> {
    let mode = crate::egress::resolve_inference_egress_mode();
    let pinned = validate_decision_target_with_mode(url, mode)?;
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if mode != crate::egress::InferenceEgressMode::Allow {
        builder = builder.no_proxy();
    }
    if let Some(pin) = pinned {
        builder = builder.resolve_to_addrs(&pin.host, &pin.addrs);
    }
    builder.build().map_err(Into::into)
}

fn read_bounded_body<R: std::io::Read>(mut reader: R, max_bytes: usize) -> Result<Option<String>> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    reader.by_ref().take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

#[derive(Debug, Clone)]
pub struct OllamaDecisionProvider {
    endpoint: String,
    model: String,
    request_timeout: Duration,
}

impl OllamaDecisionProvider {
    /// Create a new Ollama decision provider.
    #[must_use]
    pub fn new(endpoint: String, model: String, timeout_ms: u64) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            model,
            request_timeout: Duration::from_millis(
                timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
            ),
        }
    }
}

impl DecisionProvider for OllamaDecisionProvider {
    fn name(&self) -> &'static str {
        DecisionProviderKind::Ollama.as_str()
    }

    fn decide(&self, task: &DecisionTask, abstain_threshold: f64) -> Result<DecisionOutcome> {
        let url = format!("{}/api/chat", self.endpoint);
        let client = build_gated_decision_client(&url, self.request_timeout)?;
        let body = serde_json::json!({
            "model": self.model,
            "stream": false,
            "format": "json",
            "messages": [{"role": "user", "content": build_task_prompt(task)}],
        });
        let resp = client.post(&url).json(&body).send()?.error_for_status()?;
        let Some(raw) = read_bounded_body(resp, MAX_DECISION_RESPONSE_BYTES)? else {
            return Ok(DecisionOutcome::abstain(
                0.0,
                "ollama response exceeded 256 KiB cap (fail-closed)",
                self.name(),
            ));
        };
        let parsed: serde_json::Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(_) => {
                return Ok(DecisionOutcome::abstain(
                    0.0,
                    "malformed ollama envelope JSON (fail-closed)",
                    self.name(),
                ));
            }
        };
        let content = parsed
            .pointer("/message/content")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        Ok(parse_calibrated_json_response(
            content,
            abstain_threshold,
            self.name(),
        ))
    }
}

/// Calibrated generic HTTP JSON decision provider (#3806).
#[derive(Debug, Clone)]
pub struct HttpDecisionProvider {
    endpoint: String,
    model: Option<String>,
    request_timeout: Duration,
}

impl HttpDecisionProvider {
    /// Create a new HTTP JSON decision provider.
    #[must_use]
    pub fn new(endpoint: String, model: Option<String>, timeout_ms: u64) -> Self {
        Self {
            endpoint,
            model,
            request_timeout: Duration::from_millis(
                timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
            ),
        }
    }
}

impl DecisionProvider for HttpDecisionProvider {
    fn name(&self) -> &'static str {
        DecisionProviderKind::Http.as_str()
    }

    fn decide(&self, task: &DecisionTask, abstain_threshold: f64) -> Result<DecisionOutcome> {
        let client = build_gated_decision_client(&self.endpoint, self.request_timeout)?;
        let body = serde_json::json!({
            "model": self.model,
            "prompt": build_task_prompt(task),
        });
        let resp = client
            .post(&self.endpoint)
            .json(&body)
            .send()?
            .error_for_status()?;
        let Some(raw) = read_bounded_body(resp, MAX_DECISION_RESPONSE_BYTES)? else {
            return Ok(DecisionOutcome::abstain(
                0.0,
                "http response exceeded 256 KiB cap (fail-closed)",
                self.name(),
            ));
        };
        Ok(parse_calibrated_json_response(
            &raw,
            abstain_threshold,
            self.name(),
        ))
    }
}

pub use crate::models::decision_provider::{
    CONTRADICTION_SCORE_KEY, pick_contradiction_winner_loser,
};

/// Construct the configured [`DecisionProvider`] from [`DecisionConfig`].
///
/// Falls back cleanly to [`HeuristicDecisionProvider`] if `"ollama"` / `"http"`
/// is selected without an endpoint.
#[must_use]
pub fn build_provider(cfg: &DecisionConfig) -> Box<dyn DecisionProvider> {
    match cfg.provider {
        DecisionProviderKind::Heuristic => Box::new(HeuristicDecisionProvider),
        DecisionProviderKind::Ollama => match &cfg.endpoint {
            Some(ep) => Box::new(OllamaDecisionProvider::new(
                ep.clone(),
                cfg.model
                    .clone()
                    .unwrap_or_else(|| "llama3.2:3b".to_string()),
                cfg.timeout_ms,
            )),
            None => Box::new(HeuristicDecisionProvider),
        },
        DecisionProviderKind::Http => match &cfg.endpoint {
            Some(ep) => Box::new(HttpDecisionProvider::new(
                ep.clone(),
                cfg.model.clone(),
                cfg.timeout_ms,
            )),
            None => Box::new(HeuristicDecisionProvider),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heuristic_detects_negation_antonym_and_numeric_contradictions() {
        let p = HeuristicDecisionProvider;

        let neg = p
            .judge_contradiction(
                "Federation write signing is required for production nodes",
                "Federation write signing is not required for production nodes",
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("judge negation");
        assert!(neg.is_contradiction(), "got: {neg:?}");
        assert!(!neg.abstained);
        assert!(neg.confidence >= DEFAULT_ABSTAIN_THRESHOLD);

        let ant = p
            .judge_contradiction(
                "TLS encryption is enabled on the postgres cluster",
                "TLS encryption is disabled on the postgres cluster",
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("judge antonym");
        assert!(ant.is_contradiction(), "got: {ant:?}");

        let num = p
            .judge_contradiction(
                "Postgres federation server listens on port 5445",
                "Postgres federation server listens on port 5432",
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("judge numeric");
        assert!(num.is_contradiction(), "got: {num:?}");
    }

    #[test]
    fn heuristic_abstains_on_ambiguous_or_unrelated_inputs() {
        let p = HeuristicDecisionProvider;
        let unrelated = p
            .judge_contradiction(
                "Deploy backup cron at midnight",
                "Quantum error correction threshold",
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("judge unrelated");
        assert!(unrelated.abstained);
        assert_eq!(unrelated.verdict, VERDICT_ABSTAIN);
        assert!(!unrelated.is_contradiction());

        let empty = p
            .judge_contradiction("", "something", DEFAULT_ABSTAIN_THRESHOLD)
            .expect("judge empty");
        assert!(empty.abstained);
    }

    #[test]
    fn heuristic_recognizes_consistent_claims_choice_and_score() {
        let p = HeuristicDecisionProvider;
        let consistent = p
            .judge_contradiction(
                "Postgres cluster runs on port 5445 with TLS enabled",
                "Postgres cluster runs on port 5445 with TLS enabled in production",
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("consistent");
        assert!(!consistent.abstained);
        assert_eq!(consistent.verdict, VERDICT_CONSISTENT);
        assert!(!consistent.is_contradiction());

        let choice = p
            .decide(
                &DecisionTask::Choice {
                    prompt: "Select postgres database migration tool".to_string(),
                    options: vec![
                        "postgres database migration runner".to_string(),
                        "frontend css linter".to_string(),
                    ],
                },
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("choice");
        assert!(!choice.abstained);
        assert!(choice.verdict.contains("postgres"));

        let score = p
            .decide(
                &DecisionTask::Score {
                    prompt: "postgres lineage rewind".to_string(),
                    text: "postgres lineage rewind".to_string(),
                },
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("score");
        assert!(!score.abstained);
        assert!(score.confidence > 0.9);
    }

    #[test]
    fn calibrated_json_parser_never_uses_brittle_starts_with_yes() {
        // Free-form "yes" without calibrated JSON MUST fail closed as abstained.
        let freeform = parse_calibrated_json_response("yes, they contradict", 0.65, "ollama");
        assert!(freeform.abstained);
        assert_eq!(freeform.verdict, VERDICT_ABSTAIN);

        // Below-threshold JSON MUST fail closed as abstained.
        let low = parse_calibrated_json_response(
            r#"{"verdict":"contradicts","confidence":0.42,"rationale":"weak"}"#,
            0.65,
            "ollama",
        );
        assert!(low.abstained);
        assert_eq!(low.verdict, VERDICT_ABSTAIN);

        // Valid fenced JSON above threshold succeeds.
        let ok = parse_calibrated_json_response(
            "```json\n{\"verdict\":\"contradicts\",\"confidence\":0.91,\"rationale\":\"direct conflict\"}\n```",
            0.65,
            "ollama",
        );
        assert!(!ok.abstained);
        assert!(ok.is_contradiction());
        assert!((ok.confidence - 0.91).abs() < 1e-9);
    }

    #[test]
    fn config_resolution_and_factory_defaults_offline() {
        let sec = DecisionSection {
            provider: Some("ollama".to_string()),
            abstain_threshold: Some(0.80),
            timeout_ms: Some(2_500),
            endpoint: None,
            model: Some("llama3.2:3b".to_string()),
        };
        let cfg = DecisionConfig::resolve(Some(&sec));
        assert_eq!(cfg.provider, DecisionProviderKind::Ollama);
        assert!((cfg.abstain_threshold - 0.80).abs() < 1e-9);
        assert_eq!(cfg.timeout_ms, 2_500);
        // Without an endpoint, build_provider falls back cleanly to offline heuristic.
        let prov = build_provider(&cfg);
        assert_eq!(prov.name(), "heuristic");
    }

    #[test]
    fn egress_gate_refuses_deny_non_http_and_oversized_body() {
        use crate::egress::InferenceEgressMode;
        assert!(
            validate_decision_target_with_mode(
                "http://127.0.0.1:11434/api/chat",
                InferenceEgressMode::Deny
            )
            .is_err()
        );
        assert!(
            validate_decision_target_with_mode(
                "https://example.com/decide",
                InferenceEgressMode::LoopbackOnly
            )
            .is_err()
        );
        assert!(
            validate_decision_target_with_mode("file:///etc/passwd", InferenceEgressMode::Allow)
                .is_err()
        );
        assert!(
            validate_decision_target_with_mode(
                "http://127.0.0.1:11434/api/chat",
                InferenceEgressMode::LoopbackOnly
            )
            .is_ok()
        );

        let big = vec![b'a'; MAX_DECISION_RESPONSE_BYTES + 16];
        let capped = read_bounded_body(std::io::Cursor::new(big), MAX_DECISION_RESPONSE_BYTES)
            .expect("read bounded");
        assert!(capped.is_none(), "oversized body must fail closed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn async_tokio_spawn_blocking_http_provider_does_not_panic() {
        let prov = HttpDecisionProvider::new("file:///etc/passwd".to_string(), None, 1_000);
        let res = tokio::task::spawn_blocking(move || {
            prov.judge_contradiction("claim a", "claim b", DEFAULT_ABSTAIN_THRESHOLD)
        })
        .await
        .expect("spawn_blocking must not panic Tokio");
        assert!(res.is_err(), "non-http scheme must be refused fail-closed");
    }

    fn spawn_one_shot_http(status_line: &str, body: Vec<u8>) -> String {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let status = status_line.to_string();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf);
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn provider_kind_config_factory_and_parser_cover_all_branches() {
        assert_eq!(
            DecisionProviderKind::parse("ollama"),
            DecisionProviderKind::Ollama
        );
        assert_eq!(
            DecisionProviderKind::parse(" HTTP "),
            DecisionProviderKind::Http
        );
        assert_eq!(
            DecisionProviderKind::parse("other"),
            DecisionProviderKind::Heuristic
        );
        assert_eq!(DecisionProviderKind::Heuristic.as_str(), "heuristic");
        assert_eq!(DecisionProviderKind::Ollama.as_str(), "ollama");
        assert_eq!(DecisionProviderKind::Http.as_str(), "http");

        let sec_all = DecisionSection {
            provider: Some("http".to_string()),
            abstain_threshold: Some(1.5),
            timeout_ms: Some(10),
            endpoint: Some("  http://127.0.0.1:9999/decide  ".to_string()),
            model: Some("  judge-v1  ".to_string()),
        };
        let cfg_http = DecisionConfig::resolve(Some(&sec_all));
        assert_eq!(cfg_http.provider, DecisionProviderKind::Http);
        assert!((cfg_http.abstain_threshold - 1.0).abs() < 1e-9);
        assert_eq!(cfg_http.timeout_ms, MIN_TIMEOUT_MS);
        assert_eq!(
            cfg_http.endpoint.as_deref(),
            Some("http://127.0.0.1:9999/decide")
        );
        assert_eq!(cfg_http.model.as_deref(), Some("judge-v1"));
        assert_eq!(build_provider(&cfg_http).name(), "http");

        let cfg_http_no_ep = DecisionConfig {
            endpoint: None,
            ..cfg_http.clone()
        };
        assert_eq!(build_provider(&cfg_http_no_ep).name(), "heuristic");

        let cfg_ollama_ep = DecisionConfig {
            provider: DecisionProviderKind::Ollama,
            endpoint: Some("http://127.0.0.1:11434/".to_string()),
            model: None,
            ..DecisionConfig::default()
        };
        assert_eq!(build_provider(&cfg_ollama_ep).name(), "ollama");

        let _ = DecisionConfig::from_env();

        // Heuristic edge branches: ambiguous overlap, empty choice options, zero-overlap choice
        let h = HeuristicDecisionProvider;
        let amb = h
            .judge_contradiction(
                "alpha beta gamma delta epsilon",
                "alpha zeta eta theta iota",
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("ambiguous");
        assert!(amb.abstained);

        let empty_opts = h
            .decide(
                &DecisionTask::Choice {
                    prompt: "pick".to_string(),
                    options: vec![],
                },
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("empty opts");
        assert!(empty_opts.abstained);

        let zero_opt = h
            .decide(
                &DecisionTask::Choice {
                    prompt: "quantum gravity".to_string(),
                    options: vec!["banana smoothie".to_string()],
                },
                DEFAULT_ABSTAIN_THRESHOLD,
            )
            .expect("zero opt");
        assert!(zero_opt.abstained);

        // parse_calibrated_json_response edge arms
        assert!(parse_calibrated_json_response("no braces here", 0.65, "http").abstained);
        assert!(parse_calibrated_json_response("{not valid json}", 0.65, "http").abstained);
        assert!(parse_calibrated_json_response(r#"{"confidence":0.9}"#, 0.65, "http").abstained);
        assert!(
            parse_calibrated_json_response(r#"{"verdict":"consistent"}"#, 0.65, "http").abstained
        );
        assert!(
            parse_calibrated_json_response(r#"{"verdict":"  ","confidence":0.9}"#, 0.65, "http")
                .abstained
        );
        let cons = parse_calibrated_json_response(
            "```\n{\"verdict\":\"no_contradiction\",\"confidence\":0.88}\n```",
            0.65,
            "http",
        );
        assert_eq!(cons.verdict, VERDICT_CONSISTENT);
        assert!(!cons.abstained);
        let abst = parse_calibrated_json_response(
            r#"{"verdict":"uncertain","confidence":0.9,"rationale":"unsure"}"#,
            0.65,
            "http",
        );
        assert_eq!(abst.verdict, VERDICT_ABSTAIN);
        let custom = parse_calibrated_json_response(
            r#"{"verdict":"option_a","confidence":0.92,"rationale":"matched"}"#,
            0.65,
            "http",
        );
        assert_eq!(custom.verdict, "option_a");
        assert!(!custom.abstained);

        // build_task_prompt all 3 variants + validate_decision_target_with_mode error arms
        assert!(
            build_task_prompt(&DecisionTask::Judge {
                claim_a: "a".to_string(),
                claim_b: "b".to_string(),
            })
            .contains("Claim A")
        );
        assert!(
            build_task_prompt(&DecisionTask::Choice {
                prompt: "p".to_string(),
                options: vec!["x".to_string()],
            })
            .contains("Choose one option")
        );
        assert!(
            build_task_prompt(&DecisionTask::Score {
                prompt: "p".to_string(),
                text: "t".to_string(),
            })
            .contains("Score relevance")
        );

        assert!(
            validate_decision_target_with_mode(
                "not-a-url",
                crate::egress::InferenceEgressMode::Allow
            )
            .is_err()
        );
    }

    #[test]
    fn ollama_and_http_decision_providers_exercise_loopback_success_malformed_oversized_and_error()
    {
        let task = DecisionTask::Judge {
            claim_a: "port is 5445".to_string(),
            claim_b: "port is 5432".to_string(),
        };

        // 1. Ollama success
        let ollama_body = serde_json::json!({
            "message": {
                "content": r#"{"verdict":"contradicts","confidence":0.93,"rationale":"ports differ"}"#
            }
        })
        .to_string()
        .into_bytes();
        let ep_ok = spawn_one_shot_http("200 OK", ollama_body);
        let ollama_ok = OllamaDecisionProvider::new(ep_ok, "m1".to_string(), 3_000);
        assert_eq!(ollama_ok.name(), "ollama");
        let out_ok = ollama_ok.decide(&task, 0.65).expect("ollama ok");
        assert!(out_ok.is_contradiction());

        // 2. Ollama malformed JSON envelope -> abstain
        let ep_bad = spawn_one_shot_http("200 OK", b"not-json".to_vec());
        let out_bad = OllamaDecisionProvider::new(ep_bad, "m1".to_string(), 3_000)
            .decide(&task, 0.65)
            .expect("ollama bad envelope");
        assert!(out_bad.abstained);

        // 3. Ollama oversized body -> abstain
        let ep_big = spawn_one_shot_http("200 OK", vec![b'x'; MAX_DECISION_RESPONSE_BYTES + 32]);
        let out_big = OllamaDecisionProvider::new(ep_big, "m1".to_string(), 3_000)
            .decide(&task, 0.65)
            .expect("ollama big body");
        assert!(out_big.abstained);

        // 4. Http success
        let http_ok_ep = spawn_one_shot_http(
            "200 OK",
            br#"{"verdict":"consistent","confidence":0.87,"rationale":"aligned"}"#.to_vec(),
        );
        let http_prov = HttpDecisionProvider::new(http_ok_ep, Some("m2".to_string()), 3_000);
        assert_eq!(http_prov.name(), "http");
        let http_out = http_prov.decide(&task, 0.65).expect("http ok");
        assert_eq!(http_out.verdict, VERDICT_CONSISTENT);
        assert!(!http_out.abstained);

        // 5. Http oversized body -> abstain
        let http_big_ep =
            spawn_one_shot_http("200 OK", vec![b'y'; MAX_DECISION_RESPONSE_BYTES + 32]);
        let http_big = HttpDecisionProvider::new(http_big_ep, None, 3_000)
            .decide(&task, 0.65)
            .expect("http big");
        assert!(http_big.abstained);

        // 6. Http 500 error -> Err
        let http_err_ep = spawn_one_shot_http("500 Internal Server Error", b"{}".to_vec());
        assert!(
            HttpDecisionProvider::new(http_err_ep, None, 3_000)
                .decide(&task, 0.65)
                .is_err()
        );
    }
}

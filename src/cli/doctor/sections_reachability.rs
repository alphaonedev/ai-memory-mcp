// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! LLM and Embeddings endpoint reachability probes (egress-admission gated, #4121).

use super::probe::{
    DiagnosticProbe, EFFECTIVE_MODEL_FACT, EMBED_LANE_FACT, EMBED_LANE_LOCAL,
    EMBED_LANE_LOCAL_NOTE, MSG_HTTP_CLIENT_BUILD_FAILED, PROBE_TIMEOUT, ReportSection,
    SECTION_EMBEDDINGS_REACHABILITY, SECTION_LLM_REACHABILITY, Severity, severity_max,
};
use crate::models::field_names;
use std::path::Path;

/// v0.7.x (#1146) — LLM reachability probe.
///
/// Resolves the canonical LLM configuration via
/// [`crate::config::AppConfig::resolve_llm`] (the same path used by
/// MCP, HTTP daemon, atomise, curator, and the boot banner) and
/// fires a lightweight HTTP probe at the resolved `base_url`. Maps
/// the response to a Severity per the #1146 spec:
///
/// | Status   | HTTP outcomes                          |
/// |----------|----------------------------------------|
/// | INFO     | 200 (vendor reachable + auth OK)       |
/// | WARN     | 401 / 403 (auth issue; URL reachable)  |
/// | WARN     | 429 (rate-limited; reachable)          |
/// | WARN     | 5xx (vendor outage; reachable)         |
/// | CRIT     | 4xx other (likely wrong base_url)      |
/// | CRIT     | network/DNS/connect-refused/TLS error  |
///
/// Probe endpoint per backend:
/// - `ollama` → `GET <base_url>/api/tags` (no auth)
/// - any OpenAI-compatible → `GET <base_url>/models` (Bearer auth)
///
/// The section's `facts` carry the resolver's full provenance
/// (`backend`, `model`, `base_url`, `config_source`, `key_source`)
/// plus the HTTP status code + observed latency, so operators can
/// see WHERE the wiring came from and WHY the probe lands where it
/// does.
///
/// `audit_db` is the store a refused probe records its signed refusal in
/// (#4122 parity with boot and `reembed`); `None` records nothing.
pub(super) fn section_llm_reachability_1146(audit_db: Option<&Path>) -> ReportSection {
    let app_config = crate::config::AppConfig::load();
    let resolved = app_config.resolve_llm(None, None, None);
    section_llm_reachability_from_resolved(&resolved, audit_db)
}

/// #4121 — the section a reachability probe returns when the
/// inference-egress posture refused its target. Nothing was sent: the
/// admission ran before any client existed. With an `audit_db` the refusal
/// is recorded through
/// [`crate::egress::refuse_inference_egress_audited_existing`]: the same
/// signed row boot and `reembed` append (#4122), on the existing file only
/// (no create, no migration, refused on a schema stamp ahead of or behind
/// the binary, #9175 D-M1); the row carries a hash of the target, never the
/// URL. When the row could not be appended, the exact NOT-recorded line is
/// appended to the note, because doctor installs no tracing subscriber
/// (#9175 D-L2).
pub(super) fn probe_refused_section(
    name: &str,
    noun: &str,
    mut facts: Vec<(String, String)>,
    base_url: &str,
    mode: crate::egress::InferenceEgressMode,
    reason: String,
    audit: (crate::egress::EgressClass, Option<&Path>),
) -> ReportSection {
    let unrecorded = match audit {
        (class, Some(db)) => {
            crate::storage::egress_audit::refuse_inference_egress_audited_existing(
                db, class, base_url, &reason,
            )
        }
        (_, None) => None,
    };
    let mut note = format!(
        "probe NOT sent (#4121): inference-plane egress refused the {noun} target {} under \
         {}={}; no connection was opened and no API key left the process. {reason}",
        crate::url_display::url_origin(base_url),
        crate::egress::ENV_INFERENCE_EGRESS,
        mode.as_str(),
    );
    if let Some(line) = unrecorded {
        note.push(' ');
        note.push_str(&line);
    }
    facts.push(("inference_egress".into(), reason));
    facts.push(("inference_egress_mode".into(), mode.as_str().to_string()));
    ReportSection {
        name: name.into(),
        severity: Severity::Warning,
        facts,
        note: Some(note),
    }
}

pub(super) fn section_llm_reachability_from_resolved(
    resolved: &crate::config::ResolvedLlm,
    audit_db: Option<&Path>,
) -> ReportSection {
    use crate::config::{ConfigSource, KeySource};

    let mut facts = vec![
        ("backend".into(), resolved.backend.clone()),
        ("model".into(), resolved.model.clone()),
        // #3667/#3711 — a doctor fact is a sink (text, --json, pasted reports):
        // the endpoint an operator needs is the origin; the userinfo/query a
        // base URL routinely carries is the credential.
        (
            "base_url".into(),
            crate::url_display::url_origin(&resolved.base_url),
        ),
        ("config_source".into(), resolved.source.as_str().to_string()),
        (
            field_names::KEY_SOURCE.into(),
            resolved.api_key_source.as_str().to_string(),
        ),
    ];

    // #3811/#3860: enforce the same selector gate as both LLM builders
    // before any credential or request is attached, even when the operator
    // supplied an explicit URL (#4121: the client itself comes from the
    // inference-egress admission funnel below).
    if !crate::config::is_recognized_llm_backend(&resolved.backend) {
        return ReportSection {
            name: SECTION_LLM_REACHABILITY.into(),
            severity: Severity::Critical,
            facts,
            note: Some(
                crate::config::unrecognized_llm_backend_error(&resolved.backend).to_string(),
            ),
        };
    }
    if resolved.base_url.trim().is_empty() {
        return ReportSection {
            name: SECTION_LLM_REACHABILITY.into(),
            severity: Severity::Critical,
            facts,
            note: Some(
                "LLM backend has no default URL; configure [llm].base_url before probing".into(),
            ),
        };
    }

    // If the key resolution surfaced an error during resolve (file
    // perms / missing env / etc.), call it out — but still try the
    // probe so the operator sees if the URL is at least reachable.
    if let KeySource::Error(reason) = &resolved.api_key_source {
        facts.push(("key_error".into(), reason.clone()));
    }

    // Compiled-default — operator has no LLM configuration anywhere
    // (a fresh install or a keyword-tier-only deployment). This is a
    // legitimate state, not a misconfiguration: emit INFO with a
    // pointer at how to enable LLM features rather than WARN (which
    // would break the "fresh-DB doctor report = all INFO" invariant
    // pinned by `tests/doctor_cli.rs::doctor_reports_clean_on_fresh_db`).
    if matches!(resolved.source, ConfigSource::CompiledDefault) {
        return ReportSection {
            name: SECTION_LLM_REACHABILITY.into(),
            severity: Severity::Info,
            facts,
            note: Some(
                "no operator LLM configuration found (CLI / env / [llm] section / \
                 legacy flat fields all absent); LLM-powered features will be \
                 inactive. To enable, set AI_MEMORY_LLM_BACKEND in the process \
                 env or write a [llm] section in config.toml. See \
                 docs/CONFIG_SCHEMA.md for the canonical schema."
                    .into(),
            ),
        };
    }

    // Build the probe URL.
    let (probe_url, bearer) = if resolved.is_ollama_native() {
        (crate::llm::ollama_tags_url(&resolved.base_url), None)
    } else {
        (
            format!("{}/models", resolved.base_url),
            resolved.api_key().map(str::to_string),
        )
    };
    facts.push((
        "probe_url".into(),
        crate::url_display::url_origin_and_path(&probe_url),
    ));

    let started = std::time::Instant::now();
    // #4121 — admission and the endpoint pin run BEFORE the client exists:
    // a refused posture opens no connection and attaches no key.
    let client = match crate::egress::admitted_blocking_client(
        crate::egress::EgressClass::InferenceLlm,
        &resolved.base_url,
        PROBE_TIMEOUT,
    ) {
        Ok(c) => c,
        Err(crate::egress::AdmittedClientError::Refused { mode, reason }) => {
            return probe_refused_section(
                SECTION_LLM_REACHABILITY,
                "LLM",
                facts,
                &resolved.base_url,
                mode,
                reason,
                (crate::egress::EgressClass::InferenceLlm, audit_db),
            );
        }
        Err(crate::egress::AdmittedClientError::Build(e)) => {
            facts.push((
                "error".into(),
                format!("{MSG_HTTP_CLIENT_BUILD_FAILED}: {e}"),
            ));
            return ReportSection {
                name: SECTION_LLM_REACHABILITY.into(),
                severity: Severity::Critical,
                facts,
                note: Some("could not build HTTP client for probe".into()),
            };
        }
    };

    let mut req = client.get(&probe_url);
    if let Some(k) = bearer {
        req = req.bearer_auth(k);
    }

    let (severity, note) = match req.send() {
        Ok(resp) => {
            let status = resp.status();
            let elapsed_ms = started.elapsed().as_millis();
            facts.push(("http_status".into(), status.as_u16().to_string()));
            facts.push((field_names::LATENCY_MS.into(), elapsed_ms.to_string()));

            if status.is_success() {
                (Severity::Info, None)
            } else if status.as_u16() == 401 || status.as_u16() == 403 {
                (
                    Severity::Warning,
                    Some(format!(
                        "auth failed (status {}); URL is reachable but the \
                         resolved API key was rejected — check [llm].api_key_env / \
                         [llm].api_key_file / process env",
                        status.as_u16()
                    )),
                )
            } else if status.as_u16() == 429 {
                (
                    Severity::Warning,
                    Some("rate-limited (status 429); vendor reachable but throttling".into()),
                )
            } else if status.is_server_error() {
                (
                    Severity::Warning,
                    Some(format!(
                        "vendor 5xx (status {}); reachable but currently degraded",
                        status.as_u16()
                    )),
                )
            } else {
                (
                    Severity::Critical,
                    Some(format!(
                        "unexpected status {} from {} — verify base_url + endpoint shape",
                        status.as_u16(),
                        crate::url_display::url_origin_and_path(&probe_url)
                    )),
                )
            }
        }
        Err(e) => {
            let elapsed_ms = started.elapsed().as_millis();
            facts.push((field_names::LATENCY_MS.into(), elapsed_ms.to_string()));
            // #3667/#3711 — a doctor fact and note are sinks (text, `--json`,
            // every pasted report). `reqwest::Error`'s Display appends the
            // request URL — userinfo stripped, query VERBATIM — so the fact
            // carries the failure CLASS, and the note names the probe from
            // the allowlist (origin + path), never the raw URL.
            let failure = ai_memory_security::url_display::classify_reqwest_error(&e);
            facts.push((
                "error".into(),
                ai_memory_security::url_display::network_failure(&e),
            ));
            (
                Severity::Critical,
                Some(format!(
                    "network/{failure} error contacting {} — verify \
                     base_url and connectivity",
                    crate::url_display::url_origin_and_path(&probe_url)
                )),
            )
        }
    };

    ReportSection {
        name: SECTION_LLM_REACHABILITY.into(),
        severity,
        facts,
        note,
    }
}

/// #1598 — should the operator GPU-policy WARN fire? Pure predicate
/// (unit-testable without probing the host): the warn applies when the
/// resolved embedding backend is the local Ollama wire shape on a host
/// with no compatible GPU — operator policy prefers API embeddings on
/// CPU-only nodes.
pub(super) fn gpu_policy_warn_applicable(backend: &str, gpu_detected: bool) -> bool {
    !crate::config::is_api_embed_backend(backend) && !gpu_detected
}

/// #1598 — Embeddings Reachability section. Mirrors
/// [`section_llm_reachability_1146`] for the embedding endpoint:
///
/// Resolves the canonical embeddings configuration via
/// [`crate::config::AppConfig::resolve_embeddings`] (the same ladder
/// the MCP stdio init + daemon `build_embedder` consume per #1598)
/// and fires a lightweight probe at the resolved URL:
///
/// - `ollama` backend → `GET <url>/api/tags` (no auth)
/// - API backends → `POST <url>/embeddings` with a 1-char input +
///   the resolved Bearer key
///
/// Severity mapping matches the LLM section: INFO on 2xx; WARN on
/// 401/403/429/5xx (reachable but degraded/auth issue); CRIT on
/// other 4xx / network / DNS errors. The section facts carry the
/// resolver's full provenance (backend / model / base_url /
/// config_source / key_source — NEVER the key itself).
///
/// Additionally emits the operator GPU-policy WARN
/// ([`gpu_policy_warn_applicable`]) when the resolved backend is
/// `ollama` on a host with no detectable NVIDIA GPU.
pub(super) fn section_embeddings_reachability_1598(
    audit_db: Option<&Path>,
    gpu_detected: fn() -> bool,
) -> ReportSection {
    use crate::config::{AppConfig, ConfigSource, KeySource};

    let app_config = AppConfig::load();
    let resolved = app_config.resolve_embeddings();

    let mut facts = vec![
        ("backend".into(), resolved.backend.clone()),
        ("model".into(), resolved.model.clone()),
        (
            "base_url".into(),
            crate::url_display::url_origin(&resolved.url),
        ),
        ("config_source".into(), resolved.source.as_str().to_string()),
        (
            field_names::KEY_SOURCE.into(),
            resolved.key_source.as_str().to_string(),
        ),
    ];

    // If the key resolution surfaced an error during resolve (file
    // perms / missing env / etc.), call it out — but still try the
    // probe so the operator sees if the URL is at least reachable.
    if let KeySource::Error(reason) = &resolved.key_source {
        facts.push(("key_error".into(), reason.clone()));
    }

    // Compiled-default — operator has no embeddings configuration
    // anywhere (a fresh install; the tier preset governs). Legitimate
    // state, not a misconfiguration: emit INFO without probing so the
    // "fresh-DB doctor report = all INFO" invariant holds (mirrors
    // the LLM section's early return).
    if matches!(resolved.source, ConfigSource::CompiledDefault) {
        return ReportSection {
            name: SECTION_EMBEDDINGS_REACHABILITY.into(),
            severity: Severity::Info,
            facts,
            note: Some(
                "no operator embeddings configuration found (env / [embeddings] \
                 section / legacy flat fields all absent); the tier preset \
                 governs the embedder. To wire an API embedding backend, set \
                 AI_MEMORY_EMBED_BACKEND or write an [embeddings] section in \
                 config.toml (#1598)."
                    .into(),
            ),
        };
    }

    let is_api = crate::config::is_api_embed_backend(&resolved.backend);
    // v1.0.0 #2972 — the model this binary will LOAD (the tier preset when the
    // configured id is not constructible); the same resolver `reembed` uses.
    let boot_model = crate::daemon_runtime::resolve_boot_embedder_model(
        &app_config.effective_tier(None).config(),
        &app_config,
    );

    // #3933 / #4121 — gate on TRANSPORT like boot and `reembed`: a lane that
    // opens no socket (ollama + the local in-process MiniLM embedder) has no
    // endpoint to probe, so nothing is admitted, refused or sent.
    if !crate::config::embed_lane_egresses(&resolved.backend, boot_model.model) {
        facts.push((EMBED_LANE_FACT.into(), EMBED_LANE_LOCAL.into()));
        return finish_embeddings_section(
            &resolved,
            &boot_model,
            facts,
            Severity::Info,
            Some(EMBED_LANE_LOCAL_NOTE.into()),
            gpu_detected,
        );
    }

    let started = std::time::Instant::now();
    // #4121 — admission and the endpoint pin run BEFORE the client exists:
    // a refused posture opens no connection and attaches no key.
    let client = match crate::egress::admitted_blocking_client(
        crate::egress::EgressClass::InferenceEmbedding,
        &resolved.url,
        PROBE_TIMEOUT,
    ) {
        Ok(c) => c,
        Err(crate::egress::AdmittedClientError::Refused { mode, reason }) => {
            return probe_refused_section(
                SECTION_EMBEDDINGS_REACHABILITY,
                crate::config::config_keys::SECTION_EMBEDDINGS,
                facts,
                &resolved.url,
                mode,
                reason,
                (crate::egress::EgressClass::InferenceEmbedding, audit_db),
            );
        }
        Err(crate::egress::AdmittedClientError::Build(e)) => {
            facts.push((
                "error".into(),
                format!("{MSG_HTTP_CLIENT_BUILD_FAILED}: {e}"),
            ));
            return ReportSection {
                name: SECTION_EMBEDDINGS_REACHABILITY.into(),
                severity: Severity::Critical,
                facts,
                note: Some("could not build HTTP client for probe".into()),
            };
        }
    };

    // Build the probe request: a no-auth model listing for the
    // Ollama wire shape, a minimal 1-char embed for API backends.
    let (probe_url, req) = if is_api {
        let url = format!(
            "{}{}",
            resolved.url,
            crate::llm::OPENAI_COMPAT_EMBEDDINGS_PATH
        );
        let mut req = client
            .post(&url)
            .json(&serde_json::json!({ "model": resolved.model, "input": "a" }));
        if let Some(key) = resolved.api_key() {
            req = req.bearer_auth(key);
        }
        (url, req)
    } else {
        let url = crate::llm::ollama_tags_url(&resolved.url);
        let req = client.get(&url);
        (url, req)
    };
    facts.push((
        "probe_url".into(),
        crate::url_display::url_origin_and_path(&probe_url),
    ));

    let (severity, note) = match req.send() {
        Ok(resp) => {
            let status = resp.status();
            let elapsed_ms = started.elapsed().as_millis();
            facts.push(("http_status".into(), status.as_u16().to_string()));
            facts.push((field_names::LATENCY_MS.into(), elapsed_ms.to_string()));

            if status.is_success() {
                (Severity::Info, None)
            } else if status.as_u16() == 401 || status.as_u16() == 403 {
                (
                    Severity::Warning,
                    Some(format!(
                        "auth failed (status {}); URL is reachable but the \
                         resolved embedding API key was rejected — check \
                         [embeddings].api_key_env / [embeddings].api_key_file / process env",
                        status.as_u16()
                    )),
                )
            } else if status.as_u16() == 429 {
                (
                    Severity::Warning,
                    Some("rate-limited (status 429); vendor reachable but throttling".into()),
                )
            } else if status.is_server_error() {
                (
                    Severity::Warning,
                    Some(format!(
                        "vendor 5xx (status {}); reachable but currently degraded",
                        status.as_u16()
                    )),
                )
            } else {
                (
                    Severity::Critical,
                    Some(format!(
                        "unexpected status {} from {} — verify base_url + endpoint shape",
                        status.as_u16(),
                        crate::url_display::url_origin_and_path(&probe_url)
                    )),
                )
            }
        }
        Err(e) => {
            let elapsed_ms = started.elapsed().as_millis();
            facts.push((field_names::LATENCY_MS.into(), elapsed_ms.to_string()));
            // #3667/#3711 — a doctor fact and note are sinks (text, `--json`,
            // every pasted report). `reqwest::Error`'s Display appends the
            // request URL — userinfo stripped, query VERBATIM — so the fact
            // carries the failure CLASS, and the note names the probe from
            // the allowlist (origin + path), never the raw URL.
            let failure = ai_memory_security::url_display::classify_reqwest_error(&e);
            facts.push((
                "error".into(),
                ai_memory_security::url_display::network_failure(&e),
            ));
            (
                Severity::Critical,
                Some(format!(
                    "network/{failure} error contacting {} — verify \
                     base_url and connectivity",
                    crate::url_display::url_origin_and_path(&probe_url)
                )),
            )
        }
    };

    finish_embeddings_section(&resolved, &boot_model, facts, severity, note, gpu_detected)
}

/// The model-honoured and GPU-policy findings every embeddings section
/// carries, whether or not a probe ran.
pub(super) fn finish_embeddings_section(
    resolved: &crate::config::ResolvedEmbeddings,
    boot_model: &crate::daemon_runtime::BootEmbedderModel,
    mut facts: Vec<(String, String)>,
    mut severity: Severity,
    mut note: Option<String>,
    gpu_detected: fn() -> bool,
) -> ReportSection {
    // v1.0.0 #2972 — the `model` fact above is the CONFIGURED id, not
    // necessarily the one this binary will LOAD. On a non-API backend
    // `Embedder::from_resolved` constructs only from the compiled
    // `EmbeddingModel` families, so any other id is silently swapped for the
    // tier preset behind a `tracing::warn!` a CLI one-shot renders nowhere.
    // That is exactly how the #2972 reporter came to believe `doctor` and
    // `reembed` disagreed: `doctor` echoed `unlisted-embedder:4b` while the
    // daemon (and `reembed`) used `all-MiniLM-L6-v2`. Report the EFFECTIVE
    // model whenever it differs from the configured one — a doctor that
    // states a model the binary will not load is a false claim, not a
    // cosmetic gap.
    if let Some(raw) = boot_model.unhonoured_config_model.as_deref() {
        let effective = boot_model.model.map_or_else(
            || "(none — keyword-only tier)".to_string(),
            |m| m.hf_model_id().to_string(),
        );
        severity = severity_max(severity, Severity::Warning);
        let model_note = format!(
            "configured [embeddings].model {raw:?} is NOT constructible by this binary \
             (backend '{}' builds only the compiled families); the EFFECTIVE model is \
             {effective}. `ai-memory reembed` REFUSES rather than rewriting every vector \
             under the substitute (#2972) — set a supported model id, or use an API \
             backend, whose model id is wired verbatim",
            resolved.backend
        );
        facts.push((EFFECTIVE_MODEL_FACT.into(), effective));
        facts.push(("model_honoured".into(), "false".into()));
        note = Some(match note {
            Some(existing) => format!("{existing}; {model_note}"),
            None => model_note,
        });
    }

    // Operator GPU-policy WARN (#1598): local-Ollama embeddings on a
    // CPU-only host — operator policy prefers API embeddings there.
    if gpu_policy_warn_applicable(&resolved.backend, gpu_detected()) {
        severity = severity_max(severity, Severity::Warning);
        let gpu_note = format!(
            "embeddings backend '{}' on a host with no compatible GPU — \
             operator policy prefers API embeddings on CPU-only nodes (#1598)",
            resolved.backend
        );
        facts.push(("gpu_policy".into(), gpu_note.clone()));
        note = Some(match note {
            Some(existing) => format!("{existing}; {gpu_note}"),
            None => gpu_note,
        });
    }

    ReportSection {
        name: SECTION_EMBEDDINGS_REACHABILITY.into(),
        severity,
        facts,
        note,
    }
}

/// Probe for [`section_llm_reachability_1146`].
pub(super) struct LlmReachabilityProbe<'a>(pub(super) Option<&'a Path>);

impl DiagnosticProbe for LlmReachabilityProbe<'_> {
    fn run(&self) -> ReportSection {
        section_llm_reachability_1146(self.0)
    }
}

/// Probe for [`section_embeddings_reachability_1598`].
pub(super) struct EmbeddingsReachabilityProbe<'a> {
    pub(super) audit_db: Option<&'a Path>,
    pub(super) gpu_detected: fn() -> bool,
}

impl DiagnosticProbe for EmbeddingsReachabilityProbe<'_> {
    fn run(&self) -> ReportSection {
        section_embeddings_reachability_1598(self.audit_db, self.gpu_detected)
    }
}

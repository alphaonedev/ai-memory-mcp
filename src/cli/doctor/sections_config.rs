// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Configuration, deployment-shape, local recall/capabilities, reflection,
//! and atomisation/curator diagnostic probes.

use super::probe::{
    DiagnosticProbe, FACT_ARCHIVE_ON_GC_SOURCE, FACT_CONFIG_PATH, NOT_OBSERVED_PRE_P3,
    ReportSection, SECTION_DEPLOYMENT_SHAPE_DETECTOR, Severity, severity_max,
};
use crate::db;
use crate::models::field_names;

/// v1.0.0 #3700 — the deployment-shape DETECTOR.
///
/// Read-only: observes the argv-free shape signals (env + config, and the
/// agent registry when `registered_agents` is known), compares their floor
/// with the DECLARED `[deployment] shape` (#3714) and reports the boot
/// verdict that comparison implies. Promotion is an operator act — the
/// daemon WARNS (and records) an undeclared promotion, it never re-postures
/// — so the one thing this section must never do is claim a posture the
/// node does not run. A hardened DECLARED shape with knobs below its floor
/// is the refusal case. Doctor itself never refuses.
pub(super) fn section_deployment_shape_detector_3700_with(
    registered_agents: Option<usize>,
    unset_pinned_knobs: &[&str],
) -> ReportSection {
    use crate::config::shape::detector::{self, ISSUE_TAG};
    use crate::security_profile::SecurityPosture;
    let app_config = if crate::config::skip_config() {
        crate::config::AppConfig::default()
    } else {
        crate::config::AppConfig::load_for_boot().unwrap_or_default()
    };
    let peers = crate::federation::peer_posture::observe(None);
    let mut observed = detector::observe(Some(&app_config), &peers);
    if let Some(n) = registered_agents {
        observed = observed.with_registry(n);
    }
    let assessment = match detector::assess(&app_config, observed) {
        Ok(a) => a,
        Err(e) => {
            return ReportSection {
                name: SECTION_DEPLOYMENT_SHAPE_DETECTOR.into(),
                severity: Severity::Critical,
                facts: vec![
                    ("posture".into(), "unresolvable".into()),
                    ("error".into(), e.to_string()),
                ],
                note: Some(format!(
                    "{ISSUE_TAG}: the posture selector carries an unrecognised token; the \
                     daemon refuses to boot on it (fail-loud). Set it to `standard` or \
                     `asi-hard`, or unset it so the declared shape's floor applies."
                )),
            };
        }
    };
    let list = |names: Vec<&str>| {
        if names.is_empty() {
            "none".to_string()
        } else {
            names.join(", ")
        }
    };
    let below = crate::security_profile::asi_hard_below_floor();
    let mut off: Vec<&str> = below.iter().map(|(env, _, _)| *env).collect();
    if assessment.posture() == SecurityPosture::Standard {
        off.extend(unset_pinned_knobs.iter().copied());
    }
    let line = assessment.promotion_line();
    let hardened_below = assessment.declared.is_hardened() && !below.is_empty();
    let (verdict, severity) = if hardened_below {
        (
            "REFUSES at next boot (hardened declared shape with knobs below floor)".to_string(),
            Severity::Critical,
        )
    } else if assessment.unprotected_fleet() {
        (
            format!(
                "boots UNPROTECTED — configuration looks like {}; declare {line}",
                assessment.observed.observed_floor
            ),
            Severity::Critical,
        )
    } else if assessment.undeclared_promotion {
        (
            format!("boots — signals exceed the declared shape (declare {line})"),
            Severity::Warning,
        )
    } else {
        ("boots".to_string(), Severity::Info)
    };
    let facts = vec![
        ("declared_shape".into(), assessment.declared.as_str().into()),
        (
            "observed_floor".into(),
            assessment.observed.observed_floor.as_str().into(),
        ),
        (
            "signals_present".into(),
            list(assessment.observed.present()),
        ),
        (
            "signals_unobservable".into(),
            list(assessment.observed.unobservable()),
        ),
        (
            "registered_agents".into(),
            assessment.observed.registered_agents.map_or_else(
                || {
                    crate::config::shape::detector::SignalState::Unobservable
                        .as_str()
                        .to_string()
                },
                |n| n.to_string(),
            ),
        ),
        (
            "undeclared_promotion".into(),
            assessment.undeclared_promotion.to_string(),
        ),
        (
            "promotion_line".into(),
            if assessment.undeclared_promotion {
                line.clone()
            } else {
                "none".to_string()
            },
        ),
        ("posture".into(), assessment.posture.clone()),
        ("posture_origin".into(), assessment.origin.as_str().into()),
        ("protections_off".into(), off.len().to_string()),
        ("protections_off_list".into(), list(off)),
        ("boot_verdict".into(), verdict),
    ];
    let note = match severity {
        Severity::Info => None,
        _ if hardened_below => Some(format!(
            "{ISSUE_TAG}: {} declares a shape whose floor is asi-hard, and {} protection(s) \
             are set BELOW that floor ({}); the daemon refuses to boot until each is raised \
             or unset (so the shape pins it). `ai-memory doctor` is the pre-upgrade \
             detector.",
            assessment.declared.config_line(),
            below.len(),
            below
                .iter()
                .map(|(env, _, _)| *env)
                .collect::<Vec<_>>()
                .join(", ")
        )),
        _ => Some(format!(
            "{ISSUE_TAG}: this node declares `{}` but its configuration looks like `{}` \
             (signals: {}). Promotion is an operator act: nothing is re-postured; declare \
             {line} to run it as what it is (the shape then pins the hardened posture). \
             `ai-memory doctor` is the pre-upgrade detector.",
            assessment.declared,
            assessment.observed.observed_floor,
            list(assessment.observed.present())
        )),
    };
    ReportSection {
        name: SECTION_DEPLOYMENT_SHAPE_DETECTOR.into(),
        severity,
        facts,
        note,
    }
}

/// #3166 — config-health section.
///
/// `doctor` is one of the few subcommands deliberately allowed to keep running
/// on compiled defaults when `config.toml` cannot be honoured (see
/// `config_tolerant_command` in `src/main.rs`) — precisely so that it can NAME
/// the fault instead of hiding it. This section re-resolves the config through
/// the same PROPAGATING `AppConfig::load_for_boot` the daemon boot uses and
/// reports the error verbatim, so an operator staring at an unexpectedly empty
/// corpus learns that `ai-memory serve` would have refused, and why.
///
/// v1.0.0 #3385 — also reports the EFFECTIVE `archive_on_gc` policy and the
/// layer that supplied it ([`FACT_ARCHIVE_ON_GC_SOURCE`]). That single flag
/// decides whether TTL expiry is reversible (archive-then-delete) or a
/// permanent hard delete, and it is resolved from two keys of differing
/// precedence, so "which value is actually in force, and who set it" is not
/// something an operator can read off `config.toml` by eye. An UNUSABLE
/// config reports the load error instead: no config was resolved, so there is
/// no honest effective value to print.
pub(super) fn section_config_health_3166() -> ReportSection {
    const NAME: &str = "Configuration";
    let config_path = crate::config::AppConfig::config_path().map_or_else(
        || "(unresolved — $HOME unset)".to_string(),
        |p| p.display().to_string(),
    );
    if crate::config::skip_config() {
        return ReportSection {
            name: NAME.into(),
            severity: Severity::Info,
            facts: vec![
                (FACT_CONFIG_PATH.into(), config_path),
                (
                    "status".into(),
                    "skipped (AI_MEMORY_NO_CONFIG is truthy)".into(),
                ),
                (
                    crate::config::config_keys::ARCHIVE_ON_GC.into(),
                    crate::config::AppConfig::default()
                        .effective_archive_on_gc()
                        .to_string(),
                ),
                (
                    FACT_ARCHIVE_ON_GC_SOURCE.into(),
                    crate::config::AppConfig::default()
                        .archive_on_gc_source()
                        .as_str()
                        .into(),
                ),
            ],
            note: None,
        };
    }
    match crate::config::AppConfig::load_for_boot() {
        Ok(config) => ReportSection {
            name: NAME.into(),
            severity: Severity::Info,
            facts: vec![
                (FACT_CONFIG_PATH.into(), config_path),
                ("status".into(), "ok (or absent — compiled defaults)".into()),
                (
                    crate::config::config_keys::ARCHIVE_ON_GC.into(),
                    config.effective_archive_on_gc().to_string(),
                ),
                (
                    FACT_ARCHIVE_ON_GC_SOURCE.into(),
                    config.archive_on_gc_source().as_str().into(),
                ),
            ],
            note: None,
        },
        Err(e) => ReportSection {
            name: NAME.into(),
            severity: Severity::Critical,
            facts: vec![
                (FACT_CONFIG_PATH.into(), config_path),
                ("status".into(), "UNUSABLE".into()),
                ("error".into(), format!("{e:#}")),
            ],
            note: Some(
                "config.toml exists but cannot be honoured — `ai-memory serve` REFUSES \
                 to boot on it (exit 78, #3166) rather than silently opening the \
                 relative `ai-memory.db` in the current directory. Every section below \
                 reflects COMPILED DEFAULTS, not your configuration."
                    .into(),
            ),
        },
    }
}

/// #3714 — the deployment shape and the two floors v1.0.0 enforces from
/// it (posture, at-rest), rendered with their markers so an operator sees
/// what the shape requires versus suggests. `None` when the config could
/// not be loaded (the Configuration section above already reports that)
/// or when config loading is skipped.
pub(super) fn section_deployment_shape_3714() -> Option<ReportSection> {
    const NAME: &str = "Deployment shape (#3714)";
    if crate::config::skip_config() {
        return None;
    }
    let config = crate::config::AppConfig::load_for_boot().ok()?;
    let shape = config.effective_shape();
    let derived = shape.derive();
    let mut facts: Vec<(String, String)> = vec![(
        crate::models::field_names::SHAPE.into(),
        shape.as_str().into(),
    )];
    for row in derived.rows() {
        let [setting, marker, value, _enforced_by] = row;
        facts.push((setting, format!("{value} ({marker})")));
    }
    let env = std::env::var(crate::security_profile::ENV_SECURITY_PROFILE).ok();
    match crate::config::shape::evaluate_boot(&config, env.as_deref()) {
        Ok((report, pin)) => {
            let mut severity = Severity::Info;
            let mut notes = Vec::new();
            if let Some(value) = pin {
                facts.push((
                    "security_posture_at_boot".into(),
                    format!("pinned to {value} by the shape (env unset)"),
                ));
            }
            if report.at_rest_pending_escrow {
                severity = severity_max(severity, Severity::Warning);
                facts.push((
                    "at_rest_status".into(),
                    "required, NOT enabled by the shape (escrow gate #3717 S4)".into(),
                ));
                notes.push(crate::config::shape::at_rest_pending_escrow_warning(shape));
            }
            if report.at_rest_on_without_escrow {
                severity = severity_max(severity, Severity::Warning);
                facts.push((
                    "at_rest_status".into(),
                    "enabled ahead of the shape-driven escrow gate (#3717 S4)".into(),
                ));
                notes.push(
                    "see \"Key posture (#3717)\": an at-rest key without its recovery escrow \
                     loses `content` when it is lost"
                        .into(),
                );
            }
            Some(ReportSection {
                name: NAME.into(),
                severity,
                facts,
                note: (!notes.is_empty()).then(|| notes.join(" ")),
            })
        }
        Err(e) => {
            facts.push(("boot".into(), "REFUSED".into()));
            Some(ReportSection {
                name: NAME.into(),
                severity: Severity::Critical,
                facts,
                note: Some(format!("{e:#}")),
            })
        }
    }
}

pub(super) fn section_recall_local() -> ReportSection {
    // Without P3's rolling window, the local doctor can only report the
    // tier configuration that *would* drive recall today. The remote
    // doctor (--remote) gets the live `recall_mode_active` from the v2
    // capabilities endpoint when P1 lands.
    ReportSection {
        name: "Recall".into(),
        severity: Severity::Info,
        facts: vec![
            (
                "recall_mode_distribution".into(),
                NOT_OBSERVED_PRE_P3.into(),
            ),
            (
                "reranker_used_distribution".into(),
                NOT_OBSERVED_PRE_P3.into(),
            ),
            (
                "hint".into(),
                "use --remote to read the live capabilities endpoint".into(),
            ),
        ],
        note: None,
    }
}

pub(super) fn section_capabilities_local() -> ReportSection {
    // The local doctor doesn't construct a TierConfig (would require
    // loading user config). Surface the capability state via the remote
    // mode against `--remote http://localhost:9077` instead. This local
    // section just documents the gap.
    ReportSection {
        name: "Capabilities".into(),
        severity: Severity::NotAvailable,
        facts: vec![(
            field_names::CAPABILITIES.into(),
            "use --remote <url> to query the live capabilities endpoint".into(),
        )],
        note: None,
    }
}

/// L1-4 — Reflection Health section.
///
/// Reports:
/// - depth distribution per namespace (depth-0 / depth-1 / depth-2 / depth-3+)
/// - reflection totals last 24h, 7d, all-time per namespace
/// - depth-limit refusals in the last 24h (from `signed_events`)
/// - average + max reflection chain depth per namespace (informational)
///
/// Severity rules:
/// - INFO: any reflection activity (at least one reflected memory exists)
/// - WARN: depth-limit refusals > 0 last 24h
/// - WARN: any namespace where `max_depth` is within 1 of the compiled
///   default cap (max_reflection_depth = 3, i.e. max_depth >= 2)
///
/// An empty namespace set renders as INFO with a "no reflections" note.
pub(super) fn section_reflection_health(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut notes: Vec<String> = Vec::new();

    // ── depth-distribution per namespace (#4780: read fault => Critical) ──
    match db::doctor_reflection_depth_distribution(conn) {
        Ok(dist_rows) => {
            if dist_rows.is_empty() {
                facts.push(("reflections_observed".into(), "none".into()));
            } else {
                for row in &dist_rows {
                    facts.push((
                        format!("ns::{}::dist", row.namespace),
                        format!(
                            "depth-0={} depth-1={} depth-2={} depth-3+={} avg={:.2} max={}",
                            row.depth0,
                            row.depth1,
                            row.depth2,
                            row.depth3_plus,
                            row.avg_depth,
                            row.max_depth
                        ),
                    ));
                    const WARN_DEPTH_THRESHOLD: i64 = 2;
                    if row.max_depth >= WARN_DEPTH_THRESHOLD {
                        severity = severity_max(severity, Severity::Warning);
                        notes.push(format!(
                            "namespace '{}' max_depth={} approaches default cap (max_reflection_depth=3)",
                            row.namespace, row.max_depth
                        ));
                    }
                }
            }
        }
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("reflections_observed".into(), format!("unavailable ({e})")));
            notes.push(format!(
                "#4780: reflection depth distribution query failed ({e}) — reflection health is unknown"
            ));
        }
    }

    // ── per-namespace totals (24h / 7d / all-time) ───────────────────
    match db::doctor_reflection_totals_by_namespace(conn) {
        Ok(totals) => {
            for (ns, last_24h, last_7d, all_time) in &totals {
                facts.push((
                    format!("ns::{}::totals", ns),
                    format!("24h={last_24h} 7d={last_7d} all_time={all_time}"),
                ));
            }
        }
        Err(e) => {
            severity = Severity::Critical;
            facts.push(("reflection_totals".into(), format!("unavailable ({e})")));
            notes.push(format!(
                "#4780: reflection totals query failed ({e}) — reflection counts are unknown"
            ));
        }
    }

    // ── depth-limit refusals last 24h ────────────────────────────────
    let last_day_cutoff = (chrono::Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
    match db::doctor_reflection_depth_exceeded_count(conn, &last_day_cutoff) {
        Ok(refusals_24h) => {
            facts.push(("depth_limit_refusals_24h".into(), refusals_24h.to_string()));
            if refusals_24h > 0 {
                severity = severity_max(severity, Severity::Warning);
                notes.push(format!(
                    "{refusals_24h} depth-limit refusal(s) in the last 24h \
                     (event_type='reflection.depth_exceeded' in signed_events)"
                ));
            }
        }
        Err(e) => {
            severity = Severity::Critical;
            facts.push((
                "depth_limit_refusals_24h".into(),
                format!("unavailable ({e})"),
            ));
            notes.push(format!(
                "#4780: reflection depth_exceeded 24h query failed ({e})"
            ));
        }
    }

    // All-time refusals as an informational counter.
    match db::doctor_reflection_depth_exceeded_count(conn, "1970-01-01T00:00:00Z") {
        Ok(refusals_all) => {
            facts.push((
                "depth_limit_refusals_all_time".into(),
                refusals_all.to_string(),
            ));
        }
        Err(e) => {
            severity = Severity::Critical;
            facts.push((
                "depth_limit_refusals_all_time".into(),
                format!("unavailable ({e})"),
            ));
            notes.push(format!(
                "#4780: reflection depth_exceeded all-time query failed ({e})"
            ));
        }
    }

    let note = if notes.is_empty() {
        None
    } else {
        Some(notes.join("; "))
    };

    ReportSection {
        name: "Reflection Health".into(),
        severity,
        facts,
        note,
    }
}

/// v1.0.0 #2985 — the Batman auto-atomisation curator readiness section.
///
/// `LlmCurator` is the ONLY production `Curator` impl, so a daemon with
/// no `[llm]` backend (or with `AI_MEMORY_INFERENCE_EGRESS` refusing the
/// resolved target) structurally CANNOT atomise — and until v1.0.0 no
/// surface said so: `auto_atomise: true` on a namespace standard was a
/// dead knob that reported nothing. This section names the condition on
/// demand; the boot path emits the same diagnosis as a WARN, and the
/// write path reports the distinct `skipped_no_curator` outcome token.
///
/// The unanimous half of the Q3 verdict is what this section replaces: a
/// deterministic splitter must NEVER be a silent fallback, because
/// `atomise_sync` ARCHIVES the parent (`atomised_into`, and
/// `AlreadyAtomised` makes the first split the last), so a heuristic
/// substitute is the unintentional-data-loss class. Visibility is the
/// remedy, not a fallback.
///
/// Deliberately NOT a check in `src/enterprise_federation_posture.rs`: a
/// FAIL-capable addition there flips certified deployments to exit 2, so it is
/// reserved for DELIBERATE, ratified re-certs only (e.g. #2954 raised
/// `ENTERPRISE_FEDERATION_CHECK_COUNT` 18 → 19 for the append-only-audit-spine
/// pairing) — this atomisation-curator report is NOT such a case.
pub(super) fn section_atomisation_curator_2985(conn: &rusqlite::Connection) -> ReportSection {
    let mut facts = Vec::new();
    let mut severity = Severity::Info;
    let mut note: Option<String> = None;

    let requesting = crate::hooks::pre_store::namespaces_requesting_auto_atomise(conn);
    facts.push((
        "namespaces_requesting_auto_atomise".into(),
        requesting.len().to_string(),
    ));
    if !requesting.is_empty() {
        facts.push(("auto_atomise_namespaces".into(), requesting.join(", ")));
    }

    // Resolve the SAME `[llm]` ladder every production curator build site
    // consumes, so this section cannot disagree with what the daemon does.
    let app_config = crate::config::AppConfig::load();
    let resolved = app_config.resolve_llm(None, None, None);
    let curator_backend = resolved.backend.clone();
    let curator_model = resolved.model.clone();
    // A curator exists only when the resolved client would actually be
    // constructed: an LLM must be configured AND the #1963 inference-egress
    // gate must permit the resolved target.
    // #3822 (A2) — under `internal-only` this RESOLVES the target (a doctor
    // diagnostic probe) so the reported availability matches what the daemon
    // would admit; the returned decision drives the fact below.
    let egress = match crate::egress::admit_inference_target(
        crate::egress::resolve_inference_egress_mode(),
        crate::egress::EgressClass::InferenceLlm,
        &resolved.base_url,
    ) {
        Ok(_) => crate::egress::EgressDecision::Allow,
        Err(decision) => decision,
    };
    let curator_available = !curator_model.trim().is_empty() && !egress.is_refused();

    facts.push(("curator_impl".into(), "LlmCurator".into()));
    facts.push(("llm_backend".into(), curator_backend));
    facts.push(("llm_model".into(), curator_model));
    facts.push(("curator_available".into(), curator_available.to_string()));
    if let crate::egress::EgressDecision::Refuse { reason, .. } = &egress {
        facts.push(("inference_egress".into(), reason.clone()));
    }

    if !requesting.is_empty() && !curator_available {
        severity = severity_max(severity, Severity::Warning);
        note = Some(format!(
            "{} namespace standard(s) request auto_atomise but this daemon has NO curator — \
             Batman atomisation CANNOT run and those writes land whole with \
             atomise_outcome=skipped_no_curator. auto_atomise REQUIRES a wired curator; a \
             loopback Ollama satisfies the certified loopback-only egress posture \
             (AI_MEMORY_INFERENCE_EGRESS=loopback-only). Either wire an [llm] backend or \
             clear auto_atomise on those standards.",
            requesting.len()
        ));
    } else if !requesting.is_empty() {
        note = Some(
            "auto_atomise is opted in and a curator is wired. Form-2 \
             atoms-before-the-response is an MCP-stdio + sqlite property at v1.0.0; the HTTP \
             create funnel always runs DEFERRED (bounded worker), and a postgres-backed \
             daemon reports skipped_backend_unsupported."
                .to_string(),
        );
    }

    ReportSection {
        name: "Atomisation Curator".into(),
        severity,
        facts,
        note,
    }
}

/// Probe for [`section_config_health_3166`].
pub(super) struct ConfigHealthProbe;

impl DiagnosticProbe for ConfigHealthProbe {
    fn run(&self) -> ReportSection {
        section_config_health_3166()
    }
}

/// Probe for [`section_deployment_shape_detector_3700_with`].
pub(super) struct DeploymentShapeDetectorProbe<'a> {
    pub(super) registered_agents: Option<usize>,
    pub(super) unset_pinned_knobs: &'a [&'static str],
}

impl DiagnosticProbe for DeploymentShapeDetectorProbe<'_> {
    fn run(&self) -> ReportSection {
        section_deployment_shape_detector_3700_with(self.registered_agents, self.unset_pinned_knobs)
    }
}

/// Probe for [`section_recall_local`].
pub(super) struct RecallLocalProbe;

impl DiagnosticProbe for RecallLocalProbe {
    fn run(&self) -> ReportSection {
        section_recall_local()
    }
}

/// Probe for [`section_capabilities_local`].
pub(super) struct CapabilitiesLocalProbe;

impl DiagnosticProbe for CapabilitiesLocalProbe {
    fn run(&self) -> ReportSection {
        section_capabilities_local()
    }
}

/// Probe for [`section_reflection_health`].
pub(super) struct ReflectionHealthProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for ReflectionHealthProbe<'_> {
    fn run(&self) -> ReportSection {
        section_reflection_health(self.0)
    }
}

/// Probe for [`section_atomisation_curator_2985`].
pub(super) struct AtomisationCuratorProbe<'a>(pub(super) &'a rusqlite::Connection);

impl DiagnosticProbe for AtomisationCuratorProbe<'_> {
    fn run(&self) -> ReportSection {
        section_atomisation_curator_2985(self.0)
    }
}

#[cfg(test)]
mod reflection_fault_tests_4780 {
    use super::*;

    #[test]
    fn reflection_section_reports_critical_on_storage_fault_4780() {
        // Fresh bare rusqlite connection with no memories/signed_events tables
        // forces storage read faults in all reflection doctor queries.
        let conn =
            crate::storage::open_unmigrated(std::path::Path::new(":memory:")).expect("bare sqlite");
        let section = section_reflection_health(&conn);
        assert_eq!(
            section.severity,
            Severity::Critical,
            "#4780: storage read faults must escalate Reflection section to Critical; got: {section:?}"
        );
        assert!(
            section.note.as_deref().is_some_and(|n| n.contains("#4780")),
            "expected actionable #4780 note; got: {:?}",
            section.note
        );
    }
}

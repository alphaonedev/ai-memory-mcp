// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Remote (`--remote`) diagnostic section formatters for `ai-memory doctor`.

use super::probe::{
    FACT_ACTION_TRANSITION_NONCES, FACT_DIM_VIOLATIONS, FACT_FEDERATION_SECURITY,
    FACT_RECALL_MODE_ACTIVE, FACT_RERANKER_ACTIVE, MSG_RAW_SQL_DB_MODE, NOT_IN_RESPONSE,
    NOT_OBSERVED_PRE_P3, RemoteAuth, ReportSection, Severity, append_note, severity_max,
};
use super::sections_federation::section_peer_allowlist_3582;
use crate::models::field_names;
use anyhow::Result;
use serde_json::Value;

pub(super) fn unavailable_remote_sections() -> Vec<ReportSection> {
    ["Index", "Governance", "Sync", "Webhook"]
        .into_iter()
        .map(|name| ReportSection {
            name: name.into(),
            severity: Severity::NotAvailable,
            facts: vec![("hint".into(), MSG_RAW_SQL_DB_MODE.into())],
            note: None,
        })
        .collect()
}

pub(super) fn parse_capabilities_remote_payload(
    v: &Value,
    facts: &mut Vec<(String, String)>,
    severity: &mut Severity,
    note: &mut Option<String>,
) {
    if let Some(value) = v.get(FACT_FEDERATION_SECURITY) {
        match serde_json::from_value::<crate::federation::peer_posture::Report>(value.clone()) {
            Ok(report) => {
                let section = section_peer_allowlist_3582(&report);
                *severity = severity_max(*severity, section.severity);
                facts.extend(section.facts);
                if let Some(message) = section.note {
                    append_note(note, &message);
                }
            }
            Err(_) => {
                *severity = Severity::Warning;
                facts.push((
                    FACT_FEDERATION_SECURITY.into(),
                    "unreadable daemon evaluation".into(),
                ));
            }
        }
    } else {
        facts.push((FACT_FEDERATION_SECURITY.into(), NOT_IN_RESPONSE.into()));
    }
    let schema = v
        .get(field_names::SCHEMA_VERSION)
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    facts.push((field_names::SCHEMA_VERSION.into(), schema.to_string()));

    let recall_mode = v
        .get("features")
        .and_then(|f| f.get(FACT_RECALL_MODE_ACTIVE))
        .and_then(Value::as_str)
        .unwrap_or(NOT_IN_RESPONSE);
    facts.push((FACT_RECALL_MODE_ACTIVE.into(), recall_mode.to_string()));

    let reranker = v
        .get("features")
        .and_then(|f| f.get(FACT_RERANKER_ACTIVE))
        .and_then(Value::as_str)
        .unwrap_or(NOT_IN_RESPONSE);
    facts.push((FACT_RERANKER_ACTIVE.into(), reranker.to_string()));

    if matches!(recall_mode, "degraded" | "disabled" | "keyword_only") {
        let tier = v.get("feature_tier").and_then(Value::as_str).unwrap_or("");
        if [
            crate::config::FeatureTier::Semantic.as_str(),
            crate::config::FeatureTier::Smart.as_str(),
            crate::config::FeatureTier::Autonomous.as_str(),
        ]
        .contains(&tier)
        {
            *severity = severity_max(*severity, Severity::Warning);
            append_note(
                note,
                &format!("tier={tier} but recall_mode_active={recall_mode} — silent degradation"),
            );
        }
    }
}

pub(super) fn section_recall_remote(
    cap_url: &str,
    auth: &RemoteAuth,
    get_json: fn(&str, &RemoteAuth) -> Result<Value>,
) -> ReportSection {
    let mut facts = Vec::new();
    let severity = Severity::Info;

    if let Ok(v) = get_json(cap_url, auth) {
        let recall_mode = v
            .get("features")
            .and_then(|f| f.get(FACT_RECALL_MODE_ACTIVE))
            .and_then(Value::as_str)
            .unwrap_or(NOT_IN_RESPONSE);
        facts.push(("active_recall_mode".into(), recall_mode.to_string()));
        let reranker = v
            .get("features")
            .and_then(|f| f.get(FACT_RERANKER_ACTIVE))
            .and_then(Value::as_str)
            .unwrap_or(NOT_IN_RESPONSE);
        facts.push(("active_reranker".into(), reranker.to_string()));
        facts.push((
            "recall_mode_distribution".into(),
            NOT_OBSERVED_PRE_P3.into(),
        ));
    } else {
        facts.push(("error".into(), "could not fetch capabilities".into()));
    }

    ReportSection {
        name: "Recall".into(),
        severity,
        facts,
        note: None,
    }
}

pub(super) fn section_storage_remote(
    stats_url: &str,
    auth: &RemoteAuth,
    get_json: fn(&str, &RemoteAuth) -> Result<Value>,
) -> ReportSection {
    let mut facts = Vec::new();
    let severity = Severity::Info;

    match get_json(stats_url, auth) {
        Ok(v) => {
            if let Some(total) = v.get("total").and_then(Value::as_u64) {
                facts.push((field_names::TOTAL_MEMORIES.into(), total.to_string()));
            }
            if let Some(exp) = v.get("expiring_soon").and_then(Value::as_u64) {
                facts.push(("expiring_within_1h".into(), exp.to_string()));
            }
            if let Some(links) = v.get("links_count").and_then(Value::as_u64) {
                facts.push(("links".into(), links.to_string()));
            }
            if let Some(n) = v.get(FACT_ACTION_TRANSITION_NONCES).and_then(Value::as_u64) {
                facts.push((FACT_ACTION_TRANSITION_NONCES.into(), n.to_string()));
            }
            facts.push((
                FACT_DIM_VIOLATIONS.into(),
                "not_in_remote_response (P2 surface lands at /api/v1/stats)".into(),
            ));
        }
        Err(e) => {
            facts.push(("error".into(), e.to_string()));
        }
    }

    ReportSection {
        name: "Storage".into(),
        severity,
        facts,
        note: None,
    }
}

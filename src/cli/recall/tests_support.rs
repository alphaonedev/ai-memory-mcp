// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared fixture helpers for `cli::recall` unit tests.

use super::args::RecallArgs;
use crate::config::AppConfig;

pub(super) fn default_args() -> RecallArgs {
    RecallArgs {
        context: "needle".to_string(),
        namespace: None,
        limit: 10,
        tags: None,
        since: None,
        until: None,
        valid_at: None,
        tier: Some("keyword".to_string()),
        as_agent: None,
        budget_tokens: None,
        context_tokens: None,
        session_default: false,
        include_archived: false,
        has_citations: false,
        source_uri_prefix: None,
        kind: None,
        // v0.7.0 #1098 — three CLI parity flags wired in via
        // `RecallRequest::from_cli_args`. Test fixtures default
        // to None / false / "human" so existing tests keep their
        // pre-#1098 semantics.
        confidence_tier: None,
        verbose_provenance: false,
        format: "human".to_string(),
        // v0.7.0 #1257 — CLI parity for session_id (DTO C2 #967).
        // Test fixtures default to None so existing tests keep
        // their pre-#1257 semantics (no in-session boost).
        session_id: None,
        min_score: None,
        retracted_only: false,
    }
}

/// Build an AppConfig with a recall_scope so `--session-default`
/// has something to splice in. Uses TOML parsing because
/// `AppConfig` does not directly expose builder methods for the
/// nested defaults block.
pub(super) fn app_config_with_recall_scope() -> AppConfig {
    let toml = r#"
tier = "keyword"

[agents.defaults.recall_scope]
namespaces = ["scope-ns"]
since = "1d"
tier = "long"
limit = 25
"#;
    toml::from_str(toml).expect("parse test config")
}

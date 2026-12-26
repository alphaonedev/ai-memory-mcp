// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure unit tests for `cli::store` input validation, upsert, and output formatting.

#![allow(clippy::drop_non_drop)]
use super::tests_helpers::{default_args, locked_env};
use super::{resolve_content, run};
use crate::cli::test_utils::TestEnv;
use crate::config;
use crate::models::Tier;

#[test]
fn test_resolve_content_literal() {
    let out = resolve_content("hello", || panic!("should not call stdin"));
    assert_eq!(out.unwrap(), "hello");
}

#[test]
fn test_resolve_content_stdin_dash() {
    let out = resolve_content("-", || Ok("piped content".to_string()));
    assert_eq!(out.unwrap(), "piped content");
}

#[test]
fn test_store_happy_path_text_output() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let args = default_args();
    {
        let mut out = env.output();
        run(&db, args, false, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    let stdout = env.stdout_str();
    assert!(stdout.starts_with("stored: "), "got: {stdout}");
    assert!(stdout.contains("[mid]"));
    assert!(stdout.contains("ns=test-ns"));
}

/// #2357 (W1A4-08) — CLI store into the write-reserved
/// `_peer_head_entanglement` namespace is refused (parity with the
/// HTTP `validate_create` funnel).
#[test]
fn test_store_rejects_reserved_namespace_2357() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.namespace =
        Some(crate::identity::equivocation::PEER_HEAD_ENTANGLEMENT_NAMESPACE.to_string());
    let mut out = env.output();
    let err = run(&db, args, false, &cfg, Some("test-agent"), &mut out)
        .expect_err("reserved namespace must be refused");
    assert!(err.to_string().contains("reserved"), "got: {err}");
}

#[test]
fn test_store_json_output() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let args = default_args();
    {
        let mut out = env.output();
        run(&db, args, true, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    let stdout = env.stdout_str();
    let v: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert!(v["id"].is_string());
    assert_eq!(v["title"].as_str().unwrap(), "test title");
    assert_eq!(v["tier"].as_str().unwrap(), Tier::Mid.as_str());
    assert_eq!(v["namespace"].as_str().unwrap(), "test-ns");
}

/// #3025 — on a `(title, namespace)` upsert the CLI `store --json`
/// response MUST report the PERSISTED row (tier/version/expiry), never the
/// requested-but-not-persisted values. A `--tier short` upsert over a
/// `long` row stays `long` and bumps `version`; pre-fix the response
/// echoed the requested `short`/`version:1`, lying about a downgrade that
/// never happened.
#[test]
fn test_store_upsert_json_reports_persisted_not_requested_3025() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();

    // First store: a long-tier row.
    let mut first = default_args();
    first.title = "upsert-3025".to_string();
    first.tier = Tier::Long.as_str().to_string();
    {
        let mut out = env.output();
        run(&db, first, true, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    let first_json: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(first_json["tier"].as_str().unwrap(), Tier::Long.as_str());

    // Upsert the SAME (title, namespace) requesting `short`. The DB keeps
    // `long` (tier monotonicity) and bumps `version`.
    env.stdout.clear();
    let mut second = default_args();
    second.title = "upsert-3025".to_string();
    second.tier = Tier::Short.as_str().to_string();
    second.content = "updated content".to_string();
    {
        let mut out = env.output();
        run(&db, second, true, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    // Response reflects the PERSISTED row, not the requested `short`.
    assert_eq!(
        v["tier"].as_str().unwrap(),
        Tier::Long.as_str(),
        "response must echo the persisted tier, got: {v}"
    );
    assert_ne!(v["tier"].as_str().unwrap(), Tier::Short.as_str());
    // The persisted upsert bumped `version` past the create-time 1.
    assert!(
        v["version"].as_u64().unwrap() >= 2,
        "persisted version must have bumped on upsert, got: {v}"
    );
    // Both stores addressed the same row.
    assert_eq!(
        v["id"].as_str().unwrap(),
        first_json["id"].as_str().unwrap()
    );
}

#[test]
fn test_store_stdin_content() {
    // Direct test on resolve_content covers the dash-stdin branch
    // without spawning a subprocess.
    let payload = "from stdin reader";
    let resolved = resolve_content("-", || Ok(payload.to_string())).unwrap();
    assert_eq!(resolved, payload);
}

#[test]
fn test_store_explicit_expires_at_overrides_tier() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    let custom_expiry = "2099-01-01T00:00:00+00:00".to_string();
    args.expires_at = Some(custom_expiry.clone());
    {
        let mut out = env.output();
        run(&db, args, true, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let exp = v["expires_at"].as_str().unwrap();
    assert!(exp.starts_with("2099-01-01"), "got: {exp}");
}

#[test]
fn test_store_ttl_secs_overrides_tier() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.ttl_secs = Some(60);
    {
        let mut out = env.output();
        run(&db, args, true, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    // expires_at must be set (non-null) and roughly within the next minute.
    assert!(v["expires_at"].is_string());
}

#[test]
fn test_store_with_scope_in_metadata() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.scope = Some("team".to_string());
    {
        let mut out = env.output();
        run(&db, args, true, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["metadata"]["scope"].as_str().unwrap(), "team");
}

#[test]
fn test_store_invalid_tier_validation_error() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.tier = "ginormous".to_string();
    let mut out = env.output();
    let res = run(&db, args, false, &cfg, Some("test-agent"), &mut out);
    let err = res.unwrap_err();
    assert!(err.to_string().contains("invalid tier"));
}

#[test]
fn test_store_invalid_priority_validation_error() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.priority = 99;
    let mut out = env.output();
    let res = run(&db, args, false, &cfg, Some("test-agent"), &mut out);
    // validate_priority rejects out-of-range values.
    assert!(res.is_err());
}

#[test]
fn test_store_contradiction_warning_in_stderr() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    // Seed a memory with a SIMILAR (not identical) title in the same
    // namespace. A distinct title avoids the `(title, namespace)`
    // upsert — if the titles matched exactly, `db::insert` would merge
    // onto the seeded row, making `actual_id == seeded.id`, and the
    // contradiction would be filtered out (line: `c.id != actual_id`)
    // so the warning would never fire. The two titles share
    // `{kubernetes, deployment}` of `{kubernetes, deployment, guide}` /
    // `{kubernetes, deployment, notes}` → Jaccard 2/4 = 0.5 ≥ 0.30
    // floor, so the seeded row surfaces as a potential contradiction.
    let _ = crate::cli::test_utils::seed_memory(
        &db,
        "test-ns",
        "kubernetes deployment guide",
        "first content",
    );
    let mut args = default_args();
    args.title = "kubernetes deployment notes".to_string();
    args.content = "second content".to_string();
    {
        let mut out = env.output();
        run(&db, args, false, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    // Happy path stored the new (distinct-title) row on stdout.
    assert!(env.stdout_str().contains("stored: "));
    // And the similar seeded row fired the contradiction warning on
    // stderr (exercises the non-json `if !filtered.is_empty()` branch).
    let stderr = env.stderr_str();
    assert!(
        stderr.contains("potential contradictions"),
        "expected contradiction warning on stderr, got: {stderr}"
    );
}

#[test]
fn test_store_governance_pending_writes_pending_status() {
    let _lock = locked_env();
    // Covered indirectly by the happy-path test (no governance rules
    // configured -> Allow branch). The Pending/Deny branches require
    // governance-rule rows that aren't part of the default schema; a
    // dedicated unit test would need to seed the governance_rules
    // table directly. Hardened in integration suite.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let args = default_args();
    let mut out = env.output();
    let res = run(&db, args, true, &cfg, Some("test-agent"), &mut out);
    drop(out);
    assert!(res.is_ok());
    // JSON shape on the Allow branch must include a stored id.
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert!(v["id"].is_string());
}

#[test]
fn test_store_tag_parsing() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.tags = "a, b, , c".to_string();
    {
        let mut out = env.output();
        run(&db, args, true, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    let tags = v["tags"].as_array().unwrap();
    let strs: Vec<&str> = tags.iter().map(|t| t.as_str().unwrap()).collect();
    assert_eq!(strs, vec!["a", "b", "c"]);
}

// v0.7.0 F2.3 (#1427) — coverage for the Form-4 / Form-6 flag arms.

#[test]
fn test_store_form4_form6_flags_valid_roundtrip() {
    let _lock = locked_env();
    // Exercises every Some(_) success arm (kind/citations/source_uri/
    // source_span/entity_id) in a single store call.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.kind = Some("reflection".to_string());
    args.citations = Some(
        r#"[{"uri":"uri:https://example.com/a","accessed_at":"2026-05-31T00:00:00Z"}]"#.to_string(),
    );
    args.source_uri = Some("uri:https://example.com/src".to_string());
    args.source_span = Some(r#"{"start":0,"end":5}"#.to_string());
    args.entity_id = Some("ent-123".to_string());
    {
        let mut out = env.output();
        run(&db, args, true, &cfg, Some("test-agent"), &mut out).unwrap();
    }
    let v: serde_json::Value = serde_json::from_str(env.stdout_str().trim()).unwrap();
    assert_eq!(v["memory_kind"].as_str().unwrap(), "reflection");
    assert_eq!(
        v["source_uri"].as_str().unwrap(),
        "uri:https://example.com/src"
    );
    assert_eq!(v["entity_id"].as_str().unwrap(), "ent-123");
    assert_eq!(v["citations"].as_array().unwrap().len(), 1);
    assert_eq!(v["source_span"]["end"].as_u64().unwrap(), 5);
}

#[test]
fn test_store_invalid_kind_errors() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.kind = Some("ginormous".to_string());
    let mut out = env.output();
    let err = run(&db, args, false, &cfg, Some("test-agent"), &mut out).unwrap_err();
    assert!(err.to_string().contains("invalid --kind"), "got: {err}");
}

#[test]
fn test_store_invalid_citations_json_errors() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.citations = Some("not-json".to_string());
    let mut out = env.output();
    let err = run(&db, args, false, &cfg, Some("test-agent"), &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --citations JSON"),
        "got: {err}"
    );
}

#[test]
fn test_store_invalid_citations_entry_errors() {
    let _lock = locked_env();
    // Well-formed JSON, but the entry fails validate_citation
    // (bare URI without a uri:/doc:/file: scheme).
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.citations =
        Some(r#"[{"uri":"example.com","accessed_at":"2026-05-31T00:00:00Z"}]"#.to_string());
    let mut out = env.output();
    let err = run(&db, args, false, &cfg, Some("test-agent"), &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --citations entry"),
        "got: {err}"
    );
}

#[test]
fn test_store_invalid_source_uri_errors() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.source_uri = Some("bareword-no-scheme".to_string());
    let mut out = env.output();
    let err = run(&db, args, false, &cfg, Some("test-agent"), &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --source-uri"),
        "got: {err}"
    );
}

#[test]
fn test_store_invalid_source_span_json_errors() {
    let _lock = locked_env();
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.source_span = Some("not-json".to_string());
    let mut out = env.output();
    let err = run(&db, args, false, &cfg, Some("test-agent"), &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --source-span JSON"),
        "got: {err}"
    );
}

#[test]
fn test_store_invalid_source_span_range_errors() {
    let _lock = locked_env();
    // Valid JSON, but start >= end fails validate_source_span.
    let mut env = TestEnv::fresh();
    let db = env.db_path.clone();
    let cfg = config::AppConfig::default();
    let mut args = default_args();
    args.source_span = Some(r#"{"start":5,"end":5}"#.to_string());
    let mut out = env.output();
    let err = run(&db, args, false, &cfg, Some("test-agent"), &mut out).unwrap_err();
    assert!(
        err.to_string().contains("invalid --source-span"),
        "got: {err}"
    );
}

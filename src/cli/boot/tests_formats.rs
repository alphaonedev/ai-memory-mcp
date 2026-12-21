// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Additional unit tests for `ai-memory boot` (formats, redaction, cwd override).

use super::run;
use super::tests::{
    clear_boot_enabled_env, config_with_boot, default_args, default_config, test_lock,
};
use super::types::{REDACTED_CONTENT, REDACTED_TITLE};
use crate::cli::test_utils::{TestEnv, seed_memory};
use crate::config::AppConfig;

#[test]
fn boot_default_config_unchanged_behavior() {
    let _g = test_lock();
    clear_boot_enabled_env(&_g);
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-default", "visible-title", "x");
    let db_path = env.db_path.clone();
    let cfg = AppConfig::default();
    let mut args = default_args();
    args.namespace = Some("ns-default".to_string());
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(
        stdout.contains("# ai-memory boot: ok"),
        "default config → manifest header: {stdout}"
    );
    assert!(
        stdout.contains("visible-title"),
        "default config → title surfaces verbatim: {stdout}"
    );
    assert!(
        !stdout.contains(REDACTED_TITLE),
        "default config must NOT redact"
    );
}

#[test]
fn boot_toon_format_emits_compact_body_with_header() {
    let _g = test_lock();
    clear_boot_enabled_env(&_g);
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-toon", "toon-row", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-toon".to_string());
    args.format = "toon".to_string();
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(stdout.contains("# ai-memory boot: ok"));
    assert!(stdout.contains("toon-row"));
}

#[test]
fn boot_toon_format_no_header_emits_body_only() {
    let _g = test_lock();
    clear_boot_enabled_env(&_g);
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-toon-nh", "row-x", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-toon-nh".to_string());
    args.format = "toon".to_string();
    args.no_header = true;
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(!stdout.contains("# ai-memory boot"));
    assert!(stdout.contains("row-x"));
}

#[test]
fn boot_json_no_header_emits_memories_only() {
    let _g = test_lock();
    clear_boot_enabled_env(&_g);
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-json-nh", "json-nh-row", "x");
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.namespace = Some("ns-json-nh".to_string());
    args.format = "json".to_string();
    args.no_header = true;
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert!(parsed.get("memories").is_some());
    assert!(parsed.get("status").is_none());
    assert!(parsed.get("version").is_none());
}

#[test]
fn boot_resolve_namespace_with_cwd_override() {
    let _g = test_lock();
    clear_boot_enabled_env(&_g);
    let tmp = tempfile::tempdir().unwrap();
    let mut env = TestEnv::fresh();
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.cwd = Some(tmp.path().to_path_buf());
    let saved_cwd = std::env::current_dir().unwrap();
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    std::env::set_current_dir(&saved_cwd).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(stdout.contains("# ai-memory boot"));
}

#[test]
fn boot_redact_titles_json_output_replaces_titles() {
    let _g = test_lock();
    clear_boot_enabled_env(&_g);
    let mut env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-rj", "private-jt", "x");
    let db_path = env.db_path.clone();
    let cfg = config_with_boot(Some(true), Some(true));
    let mut args = default_args();
    args.namespace = Some("ns-rj".to_string());
    args.format = "json".to_string();
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    let memories = parsed["memories"].as_array().expect("memories array");
    assert_eq!(memories.len(), 1);
    assert_eq!(memories[0]["title"].as_str().unwrap(), REDACTED_TITLE);
}

#[test]
fn boot_redact_titles_json_output_redacts_content_tags_and_metadata() {
    let _g = test_lock();
    clear_boot_enabled_env(&_g);
    let mut env = TestEnv::fresh();
    seed_memory(
        &env.db_path,
        "ns-rc",
        "private-title",
        "super-secret-memory-subject-content",
    );
    let db_path = env.db_path.clone();
    let cfg = config_with_boot(Some(true), Some(true));
    let mut args = default_args();
    args.namespace = Some("ns-rc".to_string());
    args.format = "json".to_string();
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    let memories = parsed["memories"].as_array().expect("memories array");
    assert_eq!(memories.len(), 1);
    assert_eq!(memories[0]["title"].as_str().unwrap(), REDACTED_TITLE);
    assert_eq!(memories[0]["content"].as_str().unwrap(), REDACTED_CONTENT);
    assert!(
        memories[0]["tags"].as_array().unwrap().is_empty(),
        "tags should be scrubbed: {stdout}"
    );
    assert_eq!(
        memories[0]["metadata"],
        serde_json::json!({}),
        "metadata should be scrubbed: {stdout}"
    );
    assert!(
        !stdout.contains("super-secret-memory-subject-content"),
        "content leaked despite redact_titles=true"
    );
}

#[test]
fn boot_redact_titles_toon_output_redacts_content() {
    let _g = test_lock();
    clear_boot_enabled_env(&_g);
    let mut env = TestEnv::fresh();
    seed_memory(
        &env.db_path,
        "ns-rt-toon",
        "toon-private-title",
        "toon-secret-subject-payload",
    );
    let db_path = env.db_path.clone();
    let cfg = config_with_boot(Some(true), Some(true));
    let mut args = default_args();
    args.namespace = Some("ns-rt-toon".to_string());
    args.format = "toon".to_string();
    let mut out = env.output();
    run(&db_path, &args, &cfg, &mut out).unwrap();
    let stdout = std::str::from_utf8(&env.stdout).unwrap();
    assert!(
        !stdout.contains("toon-secret-subject-payload"),
        "content leaked in toon output despite redact_titles=true"
    );
    assert!(
        !stdout.contains("toon-private-title"),
        "title leaked in toon output despite redact_titles=true"
    );
}

#[test]
fn boot_format_parse_unknown_value_propagates() {
    let _g = test_lock();
    clear_boot_enabled_env(&_g);
    let mut env = TestEnv::fresh();
    let db_path = env.db_path.clone();
    let cfg = default_config();
    let mut args = default_args();
    args.format = "xml".to_string();
    let mut out = env.output();
    let res = run(&db_path, &args, &cfg, &mut out);
    assert!(res.is_err());
    assert!(res.unwrap_err().to_string().contains("unknown --format"));
}

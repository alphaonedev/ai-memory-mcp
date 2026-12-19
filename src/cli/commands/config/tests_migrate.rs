// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure (non-env-mutating, non-raw-write) unit tests for
//! `cli::commands::config`.

use super::migrate_table::{LEGACY_FIELDS, build_migrated_table};
use super::tests::run_migrate_capture;
use super::tests::run_migrate_with_home;
use super::tests_helpers::{S_LEGACY_TOP, run_check_file, v2_body_partial};

/// ALLOWED path: the dry-run is still worth running — the structure,
/// the non-secret values, the secret field NAMES and the `_env`
/// pointer all survive, with the mask standing in for the values.
#[test]
fn migrate_dry_run_stays_useful_after_redaction_3432() {
    let (code, _stdout, stderr, _on_disk) = run_migrate_capture(&v2_body_partial(), true);
    assert_eq!(code, 1);
    for expected in [
        "tier = \"smart\"",
        "[reranker]",
        "enabled = true",
        // The pointer an operator migrates TO must stay readable.
        "api_key_env = \"XAI_API_KEY\"",
        // The legacy flat field really did move into [storage].
        "default_namespace",
        // The masked fields are still named, so the mapping is visible.
        "api_key",
        "hmac_secret",
        crate::config_redact::CONFIG_REDACTION_MASK,
    ] {
        assert!(
            stderr.contains(expected),
            "dry-run lost {expected}; a redactor nobody can use gets bypassed:\n{stderr}"
        );
    }
}

/// DENIED path, parse arm: the `toml` Display renders the offending
/// SOURCE LINE, so a malformed secret line must not be echoed back —
/// the same guarantee `config check` (#3197) makes.
#[test]
fn migrate_parse_error_does_not_echo_the_offending_line_3432() {
    let body = format!("api_key = \"{S_LEGACY_TOP}\"unclosed\n");
    let (code, stdout, stderr, on_disk) = run_migrate_capture(&body, true);
    assert_eq!(code, 3, "stderr: {stderr}");
    assert!(!stdout.contains(S_LEGACY_TOP), "leaked on");
    assert!(!stderr.contains(S_LEGACY_TOP), "leaked on");
    assert!(stderr.contains("not valid TOML"), "{stderr}");
    assert_eq!(on_disk, body, "a parse failure must write nothing");
}

#[test]
fn run_migrate_missing_file_returns_two() {
    let (code, _stdout, stderr, _on_disk) = run_migrate_with_home(None, false, false);
    assert_eq!(code, 2);
    assert!(stderr.contains("no config file"), "got: {stderr}");
}

#[test]
fn run_migrate_invalid_toml_returns_three() {
    let (code, _stdout, stderr, _on_disk) =
        run_migrate_with_home(Some("this is { not valid toml"), false, false);
    assert_eq!(code, 3);
    assert!(stderr.contains("not valid TOML"), "got: {stderr}");
}

#[test]
fn run_migrate_already_v2_is_noop() {
    let body = "schema_version = 2\ntier = \"autonomous\"\n\n[llm]\nbackend = \"xai\"\n";
    let (code, _stdout, stderr, _on_disk) = run_migrate_with_home(Some(body), false, false);
    assert_eq!(code, 0);
    assert!(stderr.contains("no migration needed"), "got: {stderr}");
}

#[test]
fn run_migrate_dry_run_returns_one() {
    let body = "llm_model = \"gemma\"\nollama_url = \"http://localhost:11434\"\n";
    let (code, _stdout, stderr, _on_disk) = run_migrate_with_home(Some(body), true, true);
    assert_eq!(code, 1);
    assert!(stderr.contains("DRY RUN"), "got: {stderr}");
    assert!(
        stderr.contains("also-clean-claude-json also skipped"),
        "got: {stderr}"
    );
}

#[test]
fn run_migrate_apply_writes_backup_and_succeeds() {
    let body = "llm_model = \"gemma\"\nollama_url = \"http://localhost:11434\"\n";
    let (code, _stdout, stderr, _on_disk) = run_migrate_with_home(Some(body), false, false);
    assert_eq!(code, 0);
    assert!(stderr.contains("OK: migrated"), "got: {stderr}");
    assert!(stderr.contains("backup:"), "got: {stderr}");
    // The non-clean branch advises re-running with the clean flag.
    assert!(stderr.contains("--also-clean-claude-json"), "got: {stderr}");
}

#[test]
fn run_migrate_apply_with_clean_no_claude_json() {
    let body = "embedding_model = \"nomic_embed_v15\"\n";
    let (code, _stdout, stderr, _on_disk) = run_migrate_with_home(Some(body), false, true);
    assert_eq!(code, 0);
    // No ~/.claude.json in the tempdir HOME → INFO no-change line.
    assert!(stderr.contains("no mcpServers env block"), "got: {stderr}");
}

#[test]
fn migrate_v1_legacy_fields_to_sections() {
    let toml_text = r#"
tier = "autonomous"
db = "/tmp/test.db"
llm_model = "gemma4:e4b"
ollama_url = "http://localhost:11434"
embed_url = "http://localhost:11434"
embedding_model = "nomic_embed_v15"
cross_encoder = true
default_namespace = "alphaone"
archive_on_gc = true
"#;
    let value: toml::Value = toml::from_str(toml_text).unwrap();
    let original = value.as_table().unwrap().clone();

    let migrated = build_migrated_table(&original);

    assert_eq!(
        migrated
            .get("schema_version")
            .and_then(toml::Value::as_integer),
        Some(2),
        "schema_version must land at 2"
    );

    // Legacy fields stripped from top-level.
    for k in LEGACY_FIELDS {
        assert!(
            !migrated.contains_key(*k),
            "legacy field {k} should have been removed"
        );
    }

    // [llm] section populated.
    let llm = migrated.get("llm").and_then(toml::Value::as_table).unwrap();
    assert_eq!(
        llm.get("backend").and_then(toml::Value::as_str),
        Some("ollama")
    );
    assert_eq!(
        llm.get("model").and_then(toml::Value::as_str),
        Some("gemma4:e4b")
    );
    assert_eq!(
        llm.get("base_url").and_then(toml::Value::as_str),
        Some("http://localhost:11434")
    );

    // [embeddings] section populated.
    let emb = migrated
        .get("embeddings")
        .and_then(toml::Value::as_table)
        .unwrap();
    assert_eq!(
        emb.get("model").and_then(toml::Value::as_str),
        Some("nomic_embed_v15")
    );

    // [reranker] section populated.
    let rerank = migrated
        .get("reranker")
        .and_then(toml::Value::as_table)
        .unwrap();
    assert_eq!(
        rerank.get("enabled").and_then(toml::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        rerank.get("model").and_then(toml::Value::as_str),
        Some("ms-marco-MiniLM-L-6-v2")
    );

    // [storage] section populated.
    let storage = migrated
        .get("storage")
        .and_then(toml::Value::as_table)
        .unwrap();
    assert_eq!(
        storage
            .get("default_namespace")
            .and_then(toml::Value::as_str),
        Some("alphaone")
    );
    assert_eq!(
        storage.get("archive_on_gc").and_then(toml::Value::as_bool),
        Some(true)
    );

    // Top-level non-legacy fields preserved.
    assert_eq!(
        migrated.get("tier").and_then(toml::Value::as_str),
        Some("autonomous")
    );
    assert_eq!(
        migrated.get("db").and_then(toml::Value::as_str),
        Some("/tmp/test.db")
    );
}

#[test]
fn migrate_idempotent_on_already_v2() {
    let toml_text = r#"
schema_version = 2
tier = "autonomous"

[llm]
backend = "xai"
model = "grok-4.3"
api_key_env = "XAI_API_KEY"

[storage]
default_namespace = "alphaone"
"#;
    let value: toml::Value = toml::from_str(toml_text).unwrap();
    let original = value.as_table().unwrap().clone();

    let migrated = build_migrated_table(&original);

    // schema_version stays 2.
    assert_eq!(
        migrated
            .get("schema_version")
            .and_then(toml::Value::as_integer),
        Some(2)
    );

    // Existing [llm] preserved verbatim.
    let llm = migrated.get("llm").and_then(toml::Value::as_table).unwrap();
    assert_eq!(
        llm.get("backend").and_then(toml::Value::as_str),
        Some("xai")
    );
    assert_eq!(
        llm.get("model").and_then(toml::Value::as_str),
        Some("grok-4.3")
    );
}

#[test]
fn migrate_does_not_overwrite_existing_sections() {
    // Pathological: operator left both legacy AND v2 fields. The
    // migrator should preserve the existing [llm] section and drop
    // the legacy field rather than clobbering.
    let toml_text = r#"
llm_model = "legacy-model"
ollama_url = "http://stale:9999"

[llm]
backend = "xai"
model = "grok-4.3"
"#;
    let value: toml::Value = toml::from_str(toml_text).unwrap();
    let original = value.as_table().unwrap().clone();

    let migrated = build_migrated_table(&original);

    // Legacy fields stripped.
    assert!(!migrated.contains_key("llm_model"));
    assert!(!migrated.contains_key("ollama_url"));

    // [llm] section preserved verbatim.
    let llm = migrated.get("llm").and_then(toml::Value::as_table).unwrap();
    assert_eq!(
        llm.get("backend").and_then(toml::Value::as_str),
        Some("xai")
    );
    assert_eq!(
        llm.get("model").and_then(toml::Value::as_str),
        Some("grok-4.3")
    );
}

#[test]
fn check_missing_file_returns_two() {
    let path = std::path::PathBuf::from("/no/such/config-3197.toml");
    let (code, _stdout, _stderr) = run_check_file(path);
    assert_eq!(code, 2);
}

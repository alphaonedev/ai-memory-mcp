// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! `ai-memory boot` — universal session-boot context primitive (issue #487).
//!
//! Every AI-agent integration recipe (Claude Code SessionStart hook, Cursor
//! `.cursorrules` boot directive, Cline / Continue / Windsurf system-message,
//! Codex CLI / Claude Agent SDK / OpenAI Apps SDK programmatic prepend,
//! OpenClaw built-in, local models via LM Studio / Ollama / vLLM) calls this
//! same subcommand and consumes its stdout as the agent's first-turn context.
//!
//! Boot deliberately does **not** load the embedder. It returns the
//! most-recently-accessed memories in the inferred namespace, falls back to
//! the most-recently-accessed memories globally if the namespace is empty,
//! clusters near-duplicates (#3352) so a `--limit` budget prefers distinct
//! facts, and clamps output to a token budget so a misconfigured agent
//! can't bloat its first turn.
//!
//! Failure modes are graceful by default:
//! - DB unavailable + `--quiet`: exit 0, empty stdout (a hook that fails
//!   here would otherwise wedge the agent's session).
//! - DB unavailable + no `--quiet`: write the error to stderr, emit only
//!   the header on stdout, still exit 0.
//! - No memories found: emit the header (or nothing with `--no-header`),
//!   exit 0.
//!
//! ## Diagnostic manifest (PR-4 of #487)
//!
//! Boot's header is a transparent, multi-field manifest — never a black box.
//! Every field reflects a fact about *this* invocation so agents and humans
//! always know exactly what was loaded and what's configured. Fields:
//! - `version` / `db` / `tier` / `latency` / `namespace`

mod manifest;
mod query;
mod render;
mod types;

pub use types::{
    BootArgs, BootFormat, MAX_SUPPORTED_SCHEMA, MIN_SUPPORTED_SCHEMA, schema_in_supported_range,
};

use crate::boot_cluster::{
    BOOT_PAYLOAD_LIST_CAP, ClusteredMemory, cluster_payload, overfetch_limit,
};
use crate::cli::CliOutput;
use crate::config::AppConfig;
use crate::{db, toon};
use anyhow::Result;
use manifest::{
    BootManifest, BootStatus, classify_open_error, count_live_memories, read_schema_version,
};
use query::{clamp_clustered, fetch_boot_memories, resolve_namespace};
use render::{
    emit_json_memories_only, emit_json_with_status, emit_status_header, emit_text,
    render_clustered_for_emit,
};
use std::path::Path;
use std::time::Instant;
use types::UNAVAILABLE;

/// `ai-memory boot` entry point.
#[allow(clippy::too_many_lines)]
pub fn run(
    db_path: &Path,
    args: &BootArgs,
    app_config: &AppConfig,
    out: &mut CliOutput<'_>,
) -> Result<()> {
    let start = Instant::now();
    // PR-9h (#487 PR #497 req #73) — privacy kill-switch before any side effect.
    let boot_cfg = app_config.effective_boot();
    if !boot_cfg.effective_enabled() {
        return Ok(());
    }
    let redact_titles = boot_cfg.effective_redact_titles();
    let format = BootFormat::parse(&args.format)?;
    let limit = args.limit.clamp(1, BOOT_PAYLOAD_LIST_CAP);
    let namespace = resolve_namespace(args);

    // Open read-only (#3411). Missing path is a refusal, never create-and-migrate.
    let conn = match db::open_existing_read_only(db_path) {
        Ok(c) => c,
        Err(e) => {
            if args.quiet {
                return Ok(());
            }
            writeln!(
                out.stderr,
                "ai-memory boot: db unavailable at {}: {e}",
                db_path.display()
            )?;
            if !args.no_header {
                let (status, note_override) = classify_open_error(&e);
                let mut manifest = BootManifest::build(
                    status,
                    &namespace,
                    0,
                    db_path,
                    app_config,
                    UNAVAILABLE.to_string(),
                    UNAVAILABLE.to_string(),
                    start.elapsed().as_millis(),
                    false,
                );
                if let Some(detail) = note_override {
                    manifest.note = detail;
                }
                emit_status_header(out, &manifest, format)?;
            }
            return Ok(());
        }
    };

    let (schema_version, schema_int) = read_schema_version(&conn);
    let total_memories = count_live_memories(&conn);
    let schema_supported = schema_int.is_some_and(schema_in_supported_range);
    if let Some(v) = schema_int
        && !schema_in_supported_range(v)
    {
        if !args.no_header {
            let manifest = BootManifest::build(
                BootStatus::WarnSchemaUnsupported { db_schema: v },
                &namespace,
                0,
                db_path,
                app_config,
                schema_version,
                total_memories,
                start.elapsed().as_millis(),
                false,
            );
            emit_status_header(out, &manifest, format)?;
        }
        return Ok(());
    }

    // #9645 — map query/fetch errors to warn-DB-unavailable header and exit 0.
    let (mems, used_namespace) =
        match fetch_boot_memories(&conn, &namespace, overfetch_limit(limit)) {
            Ok(res) => res,
            Err(e) => {
                if args.quiet {
                    return Ok(());
                }
                writeln!(
                    out.stderr,
                    "ai-memory boot: db query failed at {}: {e}",
                    db_path.display()
                )?;
                if !args.no_header {
                    let manifest = BootManifest::build(
                        BootStatus::WarnDbUnavailable,
                        &namespace,
                        0,
                        db_path,
                        app_config,
                        schema_version,
                        total_memories,
                        start.elapsed().as_millis(),
                        schema_supported,
                    );
                    emit_status_header(out, &manifest, format)?;
                }
                return Ok(());
            }
        };
    let mems = clamp_clustered(cluster_payload(mems, limit, None), args.budget_tokens);
    let fell_back = !mems.is_empty() && used_namespace.is_empty();
    if mems.is_empty() {
        if !args.no_header {
            let manifest = BootManifest::build(
                BootStatus::InfoEmpty,
                &namespace,
                0,
                db_path,
                app_config,
                schema_version,
                total_memories,
                start.elapsed().as_millis(),
                schema_supported,
            );
            emit_status_header(out, &manifest, format)?;
        }
        return Ok(());
    }

    let displayed_ns = if fell_back {
        crate::DEFAULT_NAMESPACE
    } else {
        &namespace
    };
    let status = if fell_back {
        BootStatus::InfoFallback
    } else {
        BootStatus::OkLoaded
    };
    let make_manifest = |elapsed_ms: u128| {
        BootManifest::build(
            status,
            displayed_ns,
            mems.len(),
            db_path,
            app_config,
            schema_version,
            total_memories,
            elapsed_ms,
            schema_supported,
        )
    };
    match format {
        BootFormat::Json if args.no_header => emit_json_memories_only(out, &mems, redact_titles)?,
        BootFormat::Json => {
            let manifest = make_manifest(start.elapsed().as_millis());
            emit_json_with_status(out, &manifest, &mems, fell_back, redact_titles)?;
        }
        BootFormat::Text => {
            if !args.no_header {
                let manifest = make_manifest(start.elapsed().as_millis());
                emit_status_header(out, &manifest, format)?;
            }
            emit_text(out, &mems, redact_titles)?;
        }
        BootFormat::Toon => {
            if !args.no_header {
                let manifest = make_manifest(start.elapsed().as_millis());
                emit_status_header(out, &manifest, format)?;
            }
            let reader = crate::identity::resolve_read_visibility_caller();
            emit_toon(out, &mems, redact_titles, reader.as_deref())?;
        }
    }
    Ok(())
}

fn emit_toon(
    out: &mut CliOutput<'_>,
    mems: &[ClusteredMemory],
    redact_titles: bool,
    reader: Option<&str>,
) -> Result<()> {
    let rendered = render_clustered_for_emit(mems, redact_titles);
    let body = serde_json::json!({ "memories": rendered, "count": rendered.len() });
    let toon_str = toon::memories_to_toon_for(&body, true, reader);
    writeln!(out.stdout, "{toon_str}")?;
    Ok(())
}

#[cfg(test)]
mod tests_core;

#[cfg(test)]
mod tests {
    use super::types::{DEFAULT_BUDGET_TOKENS, REDACTED_CONTENT, REDACTED_TITLE};
    use super::*;
    use crate::cli::test_utils::{TestEnv, seed_memory};

    pub(super) fn default_args() -> BootArgs {
        BootArgs {
            namespace: None,
            limit: 10,
            budget_tokens: DEFAULT_BUDGET_TOKENS,
            format: "text".to_string(),
            no_header: false,
            quiet: false,
            cwd: None,
        }
    }

    pub(super) fn default_config() -> AppConfig {
        AppConfig::default()
    }

    /// Process-wide guard for the boot-test suite (`AI_MEMORY_BOOT_ENABLED`).
    pub(super) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        use std::sync::{Mutex, OnceLock};
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Force-set on-disk `schema_version` after `seed_memory` migrated to MAX.
    pub(super) fn override_schema_version(db_path: &std::path::Path, v: i64) {
        let conn = rusqlite::Connection::open(db_path).expect("rusqlite::open");
        conn.execute("DELETE FROM schema_version", []).unwrap();
        conn.execute(
            "INSERT INTO schema_version (version) VALUES (?1)",
            rusqlite::params![v],
        )
        .unwrap();
    }

    fn config_with_boot(enabled: Option<bool>, redact_titles: Option<bool>) -> AppConfig {
        let mut cfg = AppConfig::default();
        cfg.boot = Some(crate::config::BootConfig {
            enabled,
            redact_titles,
        });
        cfg
    }

    #[test]
    fn boot_warns_on_schema_above_max() {
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-drift", "row", "x");
        override_schema_version(&env.db_path, i64::from(MAX_SUPPORTED_SCHEMA) + 1);
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-drift".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: warn"),
            "expected warn header for schema drift: {stdout}"
        );
        assert!(
            stdout.contains("database schema is AHEAD of this binary"),
            "expected the shared schema-ahead refusal text: {stdout}"
        );
        assert!(
            stdout.contains("upgrade ai-memory to the build that wrote this database"),
            "expected the shared remediation: {stdout}"
        );
    }

    #[test]
    fn boot_warns_on_schema_stamp_invalid() {
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-stamp", "row", "x");
        {
            let conn = rusqlite::Connection::open(&env.db_path).expect("rusqlite::open");
            conn.execute("DELETE FROM schema_version", [])
                .expect("zero the stamp");
        }
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-stamp".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: warn"),
            "expected warn header for an invalid stamp: {stdout}"
        );
        assert!(
            stdout.contains("schema stamp invalid"),
            "expected the invalid-stamp diagnosis, not generic unavailability: {stdout}"
        );
        assert!(
            stdout.contains("ai-memory backup"),
            "expected backup-first remedy: {stdout}"
        );
        assert!(
            stdout.contains("schema_version"),
            "expected restore-the-stamp remedy: {stdout}"
        );
        assert!(
            !stdout.contains("unsupported by binary"),
            "must not print the schema-ahead upgrade remedy for a destroyed stamp"
        );
        assert!(
            !stdout.contains("consider upgrading"),
            "must not tell the operator to upgrade a binary that is already current"
        );
    }

    #[test]
    fn boot_warns_on_schema_version_poisoned_2555() {
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-poison", "row", "x");
        {
            let conn = rusqlite::Connection::open(&env.db_path).expect("rusqlite::open");
            conn.execute_batch(
                "DROP TABLE schema_version; \
                 CREATE TABLE schema_version (version INTEGER NOT NULL);",
            )
            .expect("recreate legacy check-less schema_version");
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (2147483647)",
                [],
            )
            .expect("plant the poison stamp");
        }
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-poison".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: warn"),
            "expected warn header for a poisoned stamp: {stdout}"
        );
        assert!(
            stdout.to_lowercase().contains("poison"),
            "expected the poisoned-stamp diagnosis by name: {stdout}"
        );
        assert!(
            stdout.contains("--repair-schema-version"),
            "expected the repair verb remedy: {stdout}"
        );
        assert!(
            !stdout.contains("consider upgrading"),
            "must not tell the operator to upgrade — no binary wrote this version"
        );
    }

    #[test]
    fn boot_json_schema_stamp_invalid_does_not_recommend_upgrade() {
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-stamp-json", "row", "x");
        {
            let conn = rusqlite::Connection::open(&env.db_path).expect("rusqlite::open");
            conn.execute("DELETE FROM schema_version", [])
                .expect("zero the stamp");
        }
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-stamp-json".to_string());
        args.format = "json".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(parsed["status"], "warn");
        assert_eq!(parsed["schema_supported"], false);
        let note = parsed["note"].as_str().unwrap_or_default();
        assert!(
            note.contains("schema stamp invalid"),
            "JSON note must name the invalid stamp, got: {note}"
        );
        assert!(
            note.contains("ai-memory backup"),
            "JSON note must lead with backup, got: {note}"
        );
        assert!(
            !note.contains("unsupported by binary") && !note.contains("consider upgrading"),
            "JSON note must not print the schema-ahead upgrade remedy"
        );
    }

    #[test]
    fn boot_warns_on_schema_behind_read_only_3411() {
        let _g = test_lock();
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-behind", "row", "x");
        let supported = crate::storage::migrations::current_schema_version();
        let behind = supported - 1;
        override_schema_version(&env.db_path, behind);
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-behind".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: warn"),
            "expected schema-drift warn header: {stdout}"
        );
        assert!(
            stdout.contains(&format!("v{behind}")) && stdout.contains(&format!("v{supported}")),
            "expected both versions in the warn: {stdout}"
        );
        assert!(
            stdout.contains(&crate::storage::schema_guard::schema_behind_repair_clause(
                crate::storage::schema_guard::BACKEND_SQLITE
            )),
            "expected the repair verb: {stdout}"
        );
        assert!(
            !stdout.contains("consider upgrading"),
            "must not print the schema-ahead upgrade remedy for a behind stamp"
        );
        let still: i64 = rusqlite::Connection::open(&db_path)
            .expect("raw reopen")
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .expect("stamp readable");
        assert_eq!(still, behind, "boot must not migrate a behind stamp");
    }

    #[test]
    fn boot_json_includes_schema_supported_flag() {
        let _g = test_lock();
        let _guard_env = crate::storage::schema_guard::test_env_lock();
        // SAFETY: process-wide env mutation, serialised by `_guard_env`.
        unsafe {
            std::env::remove_var(crate::storage::schema_guard::ENV_ALLOW_SCHEMA_AHEAD);
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-ssj", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = default_config();
        let mut args = default_args();
        args.namespace = Some("ns-ssj".to_string());
        args.format = "json".to_string();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_eq!(
            parsed["schema_supported"], true,
            "happy path → schema_supported=true: {stdout}"
        );

        let mut env2 = TestEnv::fresh();
        seed_memory(&env2.db_path, "ns-ssj2", "row", "x");
        override_schema_version(&env2.db_path, i64::from(MAX_SUPPORTED_SCHEMA) + 1);
        let expected_ahead = crate::storage::schema_guard::schema_ahead_of(
            &db::open(&env2.db_path).expect_err("an ahead database is refused"),
        )
        .expect("typed refusal")
        .detail
        .clone();
        let db_path2 = env2.db_path.clone();
        let mut args2 = default_args();
        args2.namespace = Some("ns-ssj2".to_string());
        args2.format = "json".to_string();
        let mut out2 = env2.output();
        run(&db_path2, &args2, &cfg, &mut out2).unwrap();
        let stdout2 = std::str::from_utf8(&env2.stdout).unwrap();
        let parsed2: serde_json::Value = serde_json::from_str(stdout2.trim()).unwrap();
        assert_eq!(
            parsed2["schema_supported"], false,
            "drift path → schema_supported=false: {stdout2}"
        );
        assert_eq!(parsed2["status"], "warn");
        assert_eq!(
            parsed2["note"].as_str().unwrap_or_default(),
            expected_ahead,
            "drift path must report SCHEMA drift, not generic unavailability: {stdout2}"
        );
    }

    #[test]
    fn boot_disabled_emits_nothing_at_all() {
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-silent", "private-title", "secret");
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(false), None);
        let args = default_args();
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        assert!(
            env.stdout.is_empty(),
            "stdout must be empty when boot is disabled: {:?}",
            std::str::from_utf8(&env.stdout)
        );
        assert!(
            env.stderr.is_empty(),
            "stderr must be empty when boot is disabled: {:?}",
            std::str::from_utf8(&env.stderr)
        );
    }

    #[test]
    fn boot_disabled_via_env_var_overrides_config() {
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::set_var("AI_MEMORY_BOOT_ENABLED", "0");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-envoff", "row", "x");
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(true), None);
        let args = default_args();
        let mut out = env.output();
        let result = run(&db_path, &args, &cfg, &mut out);
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        result.unwrap();
        assert!(
            env.stdout.is_empty(),
            "env-var off must override config: stdout={:?}",
            std::str::from_utf8(&env.stdout)
        );
        assert!(env.stderr.is_empty());
    }

    #[test]
    fn boot_redact_titles_replaces_titles_in_body() {
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-redact", "secret-subject-alpha", "x");
        seed_memory(&env.db_path, "ns-redact", "secret-subject-beta", "y");
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(true), Some(true));
        let mut args = default_args();
        args.namespace = Some("ns-redact".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("# ai-memory boot: ok"),
            "manifest header should still appear when only redacting titles: {stdout}"
        );
        assert_eq!(
            stdout.lines().filter(|l| l.starts_with("- [")).count(),
            2,
            "expected 2 body rows: {stdout}"
        );
        assert!(
            stdout.contains(REDACTED_TITLE),
            "expected redacted sentinel in body: {stdout}"
        );
        assert!(
            !stdout.contains("secret-subject-alpha"),
            "title leaked despite redact_titles=true"
        );
        assert!(
            !stdout.contains("secret-subject-beta"),
            "title leaked despite redact_titles=true"
        );
    }

    #[test]
    fn boot_redact_titles_keeps_other_fields() {
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
        let mut env = TestEnv::fresh();
        seed_memory(&env.db_path, "ns-redact-keep", "private-title", "x");
        let db_path = env.db_path.clone();
        let cfg = config_with_boot(Some(true), Some(true));
        let mut args = default_args();
        args.namespace = Some("ns-redact-keep".to_string());
        let mut out = env.output();
        run(&db_path, &args, &cfg, &mut out).unwrap();
        let stdout = std::str::from_utf8(&env.stdout).unwrap();
        assert!(
            stdout.contains("ns-redact-keep"),
            "namespace must still surface under redact_titles: {stdout}"
        );
        let row_line = stdout
            .lines()
            .find(|l| l.starts_with("- ["))
            .expect("body row must exist");
        assert!(
            row_line.starts_with("- [mid/"),
            "tier + id_short prefix must remain: {row_line}"
        );
        assert!(row_line.contains("p=5"), "priority must remain: {row_line}");
        assert!(
            row_line.contains(REDACTED_TITLE),
            "title slot must carry the redaction sentinel: {row_line}"
        );
        assert!(!stdout.contains("private-title"), "raw title must not leak");
    }

    #[test]
    fn boot_default_config_unchanged_behavior() {
        let _g = test_lock();
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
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
        // SAFETY: process-wide env mutation; serialized by `_g`.
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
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
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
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
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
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
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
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
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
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
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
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
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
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
        unsafe {
            std::env::remove_var("AI_MEMORY_BOOT_ENABLED");
        }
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
}

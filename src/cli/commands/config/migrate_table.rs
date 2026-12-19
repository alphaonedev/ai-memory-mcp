// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Pure migration transformation, pre-write validation, and reporting
//! helpers for `ai-memory config migrate` (#1146, #3001, #3215, #3432).

use std::path::Path;

use anyhow::Result;

use super::check::write_not_valid_toml;
use crate::cli::CliOutput;
use crate::config::config_keys;
use crate::models::field_names;

/// Outcome of stat-and-read for the target `config.toml` before migration.
#[must_use]
pub(super) enum ReadConfigOutcome {
    Ready(String),
    Exit(i32),
}

/// Stat and read `path`, reporting missing, dangling-symlink, stat, and read
/// failures with the exact exit codes documented for `config migrate`.
pub(super) fn read_existing_config(path: &Path, out: &mut CliOutput) -> ReadConfigOutcome {
    match std::fs::metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(path).is_ok() {
                let _ = writeln!(
                    out.stderr,
                    "ERROR: could not stat {} (dangling symbolic link): {}",
                    path.display(),
                    e
                );
                return ReadConfigOutcome::Exit(4);
            }
            let _ = writeln!(
                out.stderr,
                "ERROR: no config file at {} — nothing to migrate.",
                path.display()
            );
            return ReadConfigOutcome::Exit(2);
        }
        Err(e) => {
            let _ = writeln!(
                out.stderr,
                "ERROR: could not stat {}: {}",
                path.display(),
                e
            );
            return ReadConfigOutcome::Exit(4);
        }
    }

    match std::fs::read_to_string(path) {
        Ok(c) => ReadConfigOutcome::Ready(c),
        Err(e) => {
            let _ = writeln!(
                out.stderr,
                "ERROR: could not read {}: {}",
                path.display(),
                e
            );
            ReadConfigOutcome::Exit(4)
        }
    }
}

/// Parse `contents` as a top-level TOML table, routing parse failures through
/// the #3432 redacted error funnel.
pub(super) fn parse_legacy_table(
    path: &Path,
    contents: &str,
    out: &mut CliOutput,
) -> std::result::Result<toml::map::Map<String, toml::Value>, i32> {
    let original_value: toml::Value = match toml::from_str(contents) {
        Ok(v) => v,
        Err(e) => {
            // #3432 — the `toml` Display renders the OFFENDING SOURCE LINE
            // under a gutter, so interpolating it raw echoes whatever the
            // operator wrote on that line (typically an `api_key`). This is
            // the same leak `config check` (#3197) declined to take; route
            // it through the shared funnel, which keeps the position and
            // drops the echoed source.
            write_not_valid_toml(out, path, &e);
            return Err(3);
        }
    };

    match original_value.as_table() {
        Some(t) => Ok(t.clone()),
        None => {
            let _ = writeln!(
                out.stderr,
                "ERROR: {} is valid TOML but not a top-level table.",
                path.display()
            );
            Err(3)
        }
    }
}

/// Detect idempotent no-op: `schema_version >= 2` AND no legacy fields present.
pub(super) fn is_already_v2(original_table: &toml::map::Map<String, toml::Value>) -> bool {
    let v2_already = original_table
        .get(field_names::SCHEMA_VERSION)
        .and_then(toml::Value::as_integer)
        .is_some_and(|v| v >= 2);
    let has_legacy = LEGACY_FIELDS
        .iter()
        .any(|k| original_table.contains_key(*k));
    v2_already && !has_legacy
}

/// Print the redacted dry-run preview without modifying disk (#3432).
pub(super) fn print_dry_run(
    path: &Path,
    migrated_table_for_display: &toml::map::Map<String, toml::Value>,
    also_clean_claude_json: bool,
    out: &mut CliOutput,
) {
    // #3432 — print the REDACTED rendering, never `migrated_text`.
    // `migrated_text` is the byte-exact thing a real `migrate` writes
    // to disk and it carries every inline credential in the source
    // config verbatim (`[reranker] api_key`, the legacy top-level
    // `api_key`, `[hooks.subscription] hmac_secret`, …). Printing it
    // was the exact leak `config check` (#3197) was added to prevent —
    // one verb hardened while its sibling echoed the same file.
    //
    // The redaction is DISPLAY-ONLY: `migrated_text` above is
    // untouched, so the write path below still persists the real
    // secrets. A masked value written back would be silent credential
    // destruction.
    let redacted_text = crate::config_redact::render_redacted_toml(migrated_table_for_display);
    let _ = writeln!(
        out.stderr,
        "--- DRY RUN — {} would be rewritten as (secret values masked as `{}`): ---",
        path.display(),
        crate::config_redact::CONFIG_REDACTION_MASK,
    );
    let _ = writeln!(out.stderr, "{redacted_text}");
    let _ = writeln!(out.stderr, "--- end dry run ---");
    if also_clean_claude_json {
        let _ = writeln!(
            out.stderr,
            "(--also-clean-claude-json also skipped in dry-run.)"
        );
    }
}

/// Outcome of round-trip and secret-handling validation before writing.
#[must_use]
pub(super) enum ValidationOutcome {
    Valid,
    Refused(i32),
}

/// #3001 — FAIL LOUD, never fail-open. The migrator is SUPPOSED to
/// produce a valid v2 file; a malformed legacy value (e.g. a string
/// where `[reranker].enabled` expects a bool) would otherwise be
/// laundered verbatim into the v2 output, we would print "OK: migrated"
/// and exit 0, and the NEXT process would fail to parse it and silently
/// fall back to `AppConfig::default()` — tier / db / llm / namespace all
/// discarded. Validate that the migrated text round-trips through the
/// SAME parser the daemon uses BEFORE writing anything; on failure,
/// refuse with a non-zero exit and leave the original config untouched.
/// #3001 / #3215 Fable MED — same validating tail the daemon uses
/// (`from_toml_contents` = parse + `validate_secret_handling`). A
/// migrated file that parses but carries an inline secret must not
/// print "OK: migrated" and then 78 on the next boot.
pub(super) fn validate_migrated_toml(
    path: &Path,
    migrated_text: &str,
    out: &mut CliOutput,
) -> ValidationOutcome {
    use crate::config::AppConfig;

    match toml::from_str::<AppConfig>(migrated_text) {
        Err(e) => {
            let _ = writeln!(
                out.stderr,
                "ERROR: refusing to write {} — the migrated config does not parse \
                 ({}). No file was written and your original config is untouched. \
                 This usually means a legacy field in {} holds a value of the wrong \
                 type; fix it and re-run.",
                path.display(),
                // #3432 — same source-echo hazard as the parse arm above.
                crate::config_redact::redact_parse_error(&e),
                path.display()
            );
            ValidationOutcome::Refused(3)
        }
        Ok(cfg) => {
            if let Err(reason) = cfg.validate_secret_handling() {
                let _ = writeln!(
                    out.stderr,
                    "ERROR: refusing to write {} — the migrated config is rejected \
                     by the daemon's secret-handling validator ({reason}). No file \
                     was written and your original config is untouched.",
                    path.display()
                );
                return ValidationOutcome::Refused(3);
            }
            ValidationOutcome::Valid
        }
    }
}

/// Emit the post-migration status line for `~/.claude.json` cleanup.
pub(super) fn report_claude_clean(result: Result<Option<String>>, out: &mut CliOutput) {
    match result {
        Ok(Some(claude_path)) => {
            let _ = writeln!(
                out.stderr,
                "OK: cleaned ~/.claude.json (backup: {claude_path})"
            );
        }
        Ok(None) => {
            let _ = writeln!(
                out.stderr,
                "INFO: ~/.claude.json had no mcpServers env block referencing ai-memory; no changes."
            );
        }
        Err(e) => {
            let _ = writeln!(out.stderr, "WARN: ~/.claude.json clean failed: {e}");
        }
    }
}

/// Remove every `mcpServers.<*>.env` block whose `command` resolves to an
/// `ai-memory` binary. Returns `true` when at least one block was removed.
pub(super) fn strip_ai_memory_env_blocks(value: &mut serde_json::Value) -> bool {
    let mut changed = false;
    if let Some(servers) = value
        .get_mut(crate::cli::install::KEY_MCP_SERVERS)
        .and_then(serde_json::Value::as_object_mut)
    {
        for (_name, entry) in servers.iter_mut() {
            let is_ai_memory = entry
                .get("command")
                .and_then(serde_json::Value::as_str)
                .map(|c| c.ends_with("/ai-memory") || c == "ai-memory")
                .unwrap_or(false);
            if !is_ai_memory {
                continue;
            }
            if let Some(obj) = entry.as_object_mut() {
                if obj.remove("env").is_some() {
                    changed = true;
                }
            }
        }
    }
    changed
}

/// Legacy v1 flat-field names that the migrator folds into v2 sections.
pub(super) const LEGACY_FIELDS: &[&str] = &[
    "llm_model",
    config_keys::OLLAMA_URL,
    "embed_url",
    config_keys::EMBEDDING_MODEL,
    config_keys::CROSS_ENCODER,
    config_keys::DEFAULT_NAMESPACE,
    config_keys::ARCHIVE_ON_GC,
    config_keys::ARCHIVE_MAX_DAYS,
    config_keys::MAX_MEMORY_MB,
    config_keys::AUTO_TAG_MODEL,
];

/// Construct the v2 migrated table from a parsed v1 table. Pure (no
/// I/O) so the dry-run path and the apply path share one implementation.
pub(super) fn build_migrated_table(
    original: &toml::map::Map<String, toml::Value>,
) -> toml::map::Map<String, toml::Value> {
    let mut migrated = original.clone();

    // Remove legacy fields from the top-level.
    let mut llm_model: Option<toml::Value> = None;
    let mut ollama_url: Option<toml::Value> = None;
    let mut embed_url: Option<toml::Value> = None;
    let mut embedding_model: Option<toml::Value> = None;
    let mut cross_encoder: Option<toml::Value> = None;
    let mut default_namespace: Option<toml::Value> = None;
    let mut archive_on_gc: Option<toml::Value> = None;
    let mut archive_max_days: Option<toml::Value> = None;
    let mut max_memory_mb: Option<toml::Value> = None;
    let mut auto_tag_model: Option<toml::Value> = None;

    macro_rules! take {
        ($name:expr, $target:ident) => {
            if let Some(v) = migrated.remove($name) {
                $target = Some(v);
            }
        };
    }

    take!("llm_model", llm_model);
    take!(config_keys::OLLAMA_URL, ollama_url);
    take!("embed_url", embed_url);
    take!(config_keys::EMBEDDING_MODEL, embedding_model);
    take!(config_keys::CROSS_ENCODER, cross_encoder);
    take!(config_keys::DEFAULT_NAMESPACE, default_namespace);
    take!(config_keys::ARCHIVE_ON_GC, archive_on_gc);
    take!(config_keys::ARCHIVE_MAX_DAYS, archive_max_days);
    take!(config_keys::MAX_MEMORY_MB, max_memory_mb);
    take!(config_keys::AUTO_TAG_MODEL, auto_tag_model);

    // schema_version = 2 (highest priority on insert).
    migrated.insert(
        field_names::SCHEMA_VERSION.to_string(),
        toml::Value::Integer(2),
    );

    // [llm] section — synthesise only if a legacy LLM field was present
    // OR the existing [llm] section is missing. (When the existing
    // [llm] section is present, the v1 legacy llm_model/ollama_url
    // were either redundant or operator drift; drop them.)
    if !migrated.contains_key("llm") && llm_model.is_some() {
        let mut llm = toml::map::Map::new();
        // Legacy v1 configs implied the Ollama-native backend
        // (`llm_model` + `ollama_url` were the only LLM knobs).
        // Reference the canonical backend-name const in `llm.rs`
        // (issue #1174 PR4 — substrate-vendor cleanup) so the
        // migrator never re-names the vendor.
        llm.insert(
            "backend".to_string(),
            toml::Value::String(crate::llm::BACKEND_OLLAMA.to_string()),
        );
        if let Some(v) = llm_model {
            llm.insert("model".to_string(), v);
        }
        if let Some(v) = ollama_url {
            llm.insert("base_url".to_string(), v);
        }
        // [llm.auto_tag] if legacy `auto_tag_model` was set.
        if let Some(v) = auto_tag_model {
            let mut sub = toml::map::Map::new();
            sub.insert("model".to_string(), v);
            llm.insert("auto_tag".to_string(), toml::Value::Table(sub));
        }
        migrated.insert("llm".to_string(), toml::Value::Table(llm));
    }

    // [embeddings] section.
    if !migrated.contains_key(config_keys::SECTION_EMBEDDINGS)
        && (embed_url.is_some() || embedding_model.is_some())
    {
        let mut emb = toml::map::Map::new();
        // Same legacy implication for embeddings — pre-v0.7.x configs
        // only spoke to Ollama for embedding generation.
        emb.insert(
            "backend".to_string(),
            toml::Value::String(crate::llm::BACKEND_OLLAMA.to_string()),
        );
        if let Some(v) = embed_url {
            emb.insert("url".to_string(), v);
        }
        if let Some(v) = embedding_model {
            emb.insert("model".to_string(), v);
        }
        migrated.insert(
            config_keys::SECTION_EMBEDDINGS.to_string(),
            toml::Value::Table(emb),
        );
    }

    // [reranker] section.
    if !migrated.contains_key("reranker") && cross_encoder.is_some() {
        let mut rerank = toml::map::Map::new();
        if let Some(v) = cross_encoder.clone() {
            rerank.insert("enabled".to_string(), v);
        }
        rerank.insert(
            "model".to_string(),
            toml::Value::String(crate::reranker::DEFAULT_RERANKER_MODEL.to_string()),
        );
        migrated.insert("reranker".to_string(), toml::Value::Table(rerank));
    }

    // [storage] section.
    if !migrated.contains_key("storage")
        && (default_namespace.is_some()
            || archive_on_gc.is_some()
            || archive_max_days.is_some()
            || max_memory_mb.is_some())
    {
        let mut storage = toml::map::Map::new();
        if let Some(v) = default_namespace {
            storage.insert(config_keys::DEFAULT_NAMESPACE.to_string(), v);
        }
        if let Some(v) = archive_on_gc {
            storage.insert(config_keys::ARCHIVE_ON_GC.to_string(), v);
        }
        if let Some(v) = archive_max_days {
            storage.insert(config_keys::ARCHIVE_MAX_DAYS.to_string(), v);
        }
        if let Some(v) = max_memory_mb {
            storage.insert(config_keys::MAX_MEMORY_MB.to_string(), v);
        }
        migrated.insert("storage".to_string(), toml::Value::Table(storage));
    }

    migrated
}

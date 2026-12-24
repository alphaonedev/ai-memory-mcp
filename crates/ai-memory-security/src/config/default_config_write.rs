// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9620 — the default config write (`AppConfig::write_default_at`).
//!
//! Invariant: the write has two outcomes and no third. Either the complete
//! default file exists at the path as a regular file, or the path is byte for
//! byte as it was and the caller gets one named error. No run treats a
//! partial file or a non-regular path as the user's config.
//!
//! How: the path is examined with `symlink_metadata` (lstat: it never follows
//! a symlink and never opens the entry, so a FIFO is never opened). A regular
//! file, or a valid symlink resolving to a regular file (dotfiles layout), is
//! left alone silently; any other entry (dangling symlink, symlink to a
//! non-regular target, directory, FIFO, socket, device) is refused with
//! [`ErrorKind::AlreadyExists`] and a message naming its kind. A missing path
//! is staged and published through [`crate::storage::snapshot_file::stage_beside`]
//! and [`crate::storage::snapshot_file::NoFollowStage::publish`] (#8950), so
//! the destination only ever holds the complete file and staging artifacts are
//! removed on every outcome.

use std::fs::{self, File, FileType};
use std::io::{self, ErrorKind, Write};
use std::path::Path;

/// Retry budget if two concurrent threads in the same process collide on the
/// nanosecond staging-directory name inside `stage_beside`.
const STAGE_COLLISION_ATTEMPTS: u32 = 16;

/// The default config template a writing command seeds on a host with none.
pub(super) const DEFAULT_CONFIG_TOML: &str = r#"# ai-memory configuration
# See: https://github.com/alphaonedev/ai-memory-mcp

# Feature tier: keyword, semantic, smart, autonomous
# tier = "semantic"

# Path to SQLite database
# db = "~/.claude/ai-memory.db"

# App-level ChaCha20-Poly1305 content encryption (NOT SQLCipher whole-DB).
# Either this or AI_MEMORY_ENCRYPT_AT_REST=1 engages at-rest content sealing.
# Default off. Whole-DB SQLCipher still needs --features sqlcipher + a passphrase.
# [encryption]
# at_rest = false

# Ollama base URL (for smart/autonomous tiers)
# ollama_url = "http://localhost:11434"

# Embedding model: mini_lm_l6_v2 (384-dim) or nomic_embed_v15 (768-dim)
# embedding_model = "mini_lm_l6_v2"

# LLM model tag for Ollama
# llm_model = "gemma4:e2b"

# Dedicated model for auto_tag (short structured output).
# Defaults to gemma3:4b. Reasoning-heavy features still use llm_model.
# auto_tag_model = "gemma3:4b"

# Enable neural cross-encoder reranking (autonomous tier)
# cross_encoder = true

# Default namespace for new memories
# default_namespace = "global"

# Archive expired memories before GC deletion (default: true)
# archive_on_gc = true

# Postgres connection-pool sizing (postgres store only; sqlite ignores).
# Precedence per field: AI_MEMORY_PG_POOL_MAX / _MIN /
# _ACQUIRE_TIMEOUT_SECS env > these fields > compiled default.
# Non-positive / unparseable values fall through to the default.
# postgres_pool_max_connections = 32        # hard ceiling on open connections (default: clamp(cores * 4, 32, 128))
# postgres_pool_min_connections = 2         # always-open warm-connection floor
# postgres_acquire_timeout_secs = 30        # acquire() wait before erroring (secs)

# Per-tier TTL overrides (uncomment to customize)
# [ttl]
# short_ttl_secs = 21600        # 6 hours (default)
# mid_ttl_secs = 604800         # 7 days (default)
# long_ttl_secs = 0             # 0 = never expires (default)
# short_extend_secs = 3600      # +1h on access (default)
# mid_extend_secs = 86400       # +1d on access (default)

# v0.6.3.1 (PR-5 / issue #487) — operational logging facility.
# Default-OFF. Uncomment + set enabled = true to capture every
# `tracing::*` call site to a rotating on-disk log file. See
# `docs/security/audit-trail.md` §SIEM ingestion guide for Splunk /
# Datadog / Elastic / Loki recipes.
# [logging]
# enabled = false
# path = "~/.local/state/ai-memory/logs/"
# max_size_mb = 100
# max_files = 30
# retention_days = 90
# structured = false              # true = emit JSON lines for SIEM ingest
# level = "info"                  # tracing EnvFilter directive
# rotation = "daily"              # minutely | hourly | daily | never

# v0.6.3.1 (PR-5 / issue #487) — security audit trail. Default-OFF.
# When enabled, every memory mutation emits one hash-chained JSON
# line per event suitable for SOC2 / HIPAA / GDPR / FedRAMP evidence.
# `ai-memory audit verify` walks the chain; `ai-memory logs tail`
# streams events. The forensic log (integrity rows and screened governance
# decision rows: keyed commitments, never request content) is written
# regardless. redact_content=false is unsupported and ignored with a warning.
# [audit]
# enabled = false
# path = "~/.local/state/ai-memory/audit/"
# schema_version = 1
# redact_content = true            # v1 schema never emits content; reserved
# hash_chain = true
# attestation_cadence_minutes = 60
# append_only = true               # best-effort chflags(2) / FS_IOC_SETFLAGS

# Compliance presets. Set `applied = true` and the documented retention
# / cadence values override the defaults above. See
# `docs/security/audit-trail.md` §Compliance.
# [audit.compliance.soc2]
# applied = false
# retention_days = 730
# redact_content = true
# attestation_cadence_minutes = 60
#
# [audit.compliance.hipaa]
# applied = false
# retention_days = 2190
# redact_content = true
# # encrypt_at_rest is an ENFORCEMENT-GATED CLAIM, not a switch (#2401): it does
# # NOT turn on at-rest encryption. That requires AI_MEMORY_ENCRYPT_AT_REST=1
# # (env #37) or [encryption].at_rest = true; an applied preset asserting it
# # without the gate REFUSES to boot (a compliance defaults-lie is a hard error)
# # rather than silently storing content in PLAINTEXT. Whole-DB SQLCipher is a
# # separate control (--features sqlcipher + passphrase).
# # encrypt_at_rest = true
#
# [audit.compliance.gdpr]
# applied = false
# retention_days = 1095
# redact_content = true
# # pseudonymize_actors is RESERVED / NOT IMPLEMENTED at v1.0.0 (#2401): the knob
# # has no consumer, actor ids are recorded verbatim, and an applied preset
# # asserting it REFUSES to boot (unsatisfiable). Do not set it; retired from the
# # shipped presets.
# # pseudonymize_actors = true
#
# [audit.compliance.fedramp]
# applied = false
# retention_days = 1095
# redact_content = true
# attestation_cadence_minutes = 30

# v0.6.3.1 (PR-9h / issue #487 PR #497 req #73) — boot privacy controls.
# Default-ON (omit the section entirely for the historical pre-v0.6.3.1
# behavior). Two knobs:
#
# - `enabled = false` silences `ai-memory boot` entirely: empty stdout,
#   empty stderr, exit 0. The SessionStart hook injects nothing. Use on
#   privacy-sensitive hosts where memory titles must never enter CI
#   logs. The env var `AI_MEMORY_BOOT_ENABLED=0` takes precedence over
#   this config (same precedence pattern as PR-5's log-dir resolution).
#
# - `redact_titles = true` keeps the manifest header but replaces row
#   `title` fields with `<redacted>` — useful for compliance contexts
#   that need the audit-trail signal of "boot ran with N memories"
#   without exposing memory subjects.
# [boot]
# enabled = true
# redact_titles = false
"#;

/// Write the default template to `path` unless an entry is already there.
pub(super) fn write_default_at(path: &Path) -> io::Result<()> {
    publish_new_file_with(path, DEFAULT_CONFIG_TOML.as_bytes(), |file, bytes| {
        file.write_all(bytes)
    })
}

/// Whether the entry at `path` is the user's config (`true`), absent
/// (`false`), or a non-regular entry (the named refusal).
fn existing_entry(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                // Valid dotfiles symlink resolving to a regular file: leave it
                // untouched silently. Dangling or non-regular targets stay
                // refused with the named symbolic-link error.
                return match fs::metadata(path) {
                    Ok(target) if target.file_type().is_file() => Ok(true),
                    _ => Err(refusal("symbolic link")),
                };
            }
            match non_regular_kind(ft) {
                None => Ok(true),
                Some(kind) => Err(refusal(kind)),
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The kind word for a non-regular entry; `None` for a regular file.
fn non_regular_kind(ft: FileType) -> Option<&'static str> {
    if ft.is_file() {
        return None;
    }
    if ft.is_symlink() {
        return Some("symbolic link");
    }
    if ft.is_dir() {
        return Some("directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if ft.is_fifo() {
            return Some("FIFO");
        }
        if ft.is_socket() {
            return Some("socket");
        }
        if ft.is_block_device() {
            return Some("block device");
        }
        if ft.is_char_device() {
            return Some("character device");
        }
    }
    Some("file of unknown type")
}

/// The one named error for a non-regular entry at the config path.
fn refusal(kind: &str) -> io::Error {
    io::Error::new(
        ErrorKind::AlreadyExists,
        format!("config path exists and is a {kind}, not a regular file; it was left unchanged"),
    )
}

/// Publish `bytes` at `path` as a new regular file via the #8950 no-follow
/// staging helper, or leave the path as it was. `fill` writes the bytes into
/// the staged handle (a seam for the injected failure test).
fn publish_new_file_with<F>(path: &Path, bytes: &[u8], fill: F) -> io::Result<()>
where
    F: FnOnce(&mut &File, &[u8]) -> io::Result<()>,
{
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    if existing_entry(path)? {
        return Ok(());
    }
    let stage = stage_with_retry(path)?;
    let Some(stage) = stage else {
        // Another writer published a valid config while we were staging.
        return Ok(());
    };
    let mut handle = stage.file();
    fill(&mut handle, bytes)?;
    stage.file().sync_all()?;
    match stage.publish() {
        Ok(file) => {
            drop(file);
            Ok(())
        }
        Err(e) => match existing_entry(path) {
            Ok(true) => Ok(()),
            Ok(false) => Err(io::Error::other(e)),
            Err(refused) => Err(refused),
        },
    }
}

/// Stage a private file beside `path`, handling concurrent first-run races
/// where either another writer already published `path` (`Ok(None)`) or two
/// threads in the same process collided on the nanosecond stage-dir name.
fn stage_with_retry(
    path: &Path,
) -> io::Result<Option<crate::models::fs_durability::NoFollowStage>> {
    for attempt in 0..STAGE_COLLISION_ATTEMPTS {
        match crate::models::fs_durability::stage_beside(path, "default config") {
            Ok(stage) => return Ok(Some(stage)),
            Err(e) => match existing_entry(path) {
                Ok(true) => return Ok(None),
                Err(refused) => return Err(refused),
                Ok(false) => {
                    let is_stage_dir_collision = e.chain().any(|cause| {
                        cause
                            .downcast_ref::<io::Error>()
                            .is_some_and(|io_e| io_e.kind() == ErrorKind::AlreadyExists)
                    });
                    if is_stage_dir_collision && attempt + 1 < STAGE_COLLISION_ATTEMPTS {
                        std::thread::yield_now();
                        continue;
                    }
                    return Err(io::Error::other(e));
                }
            },
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        format!("could not stage default config beside {}", path.display()),
    ))
}

#[cfg(test)]
#[path = "default_config_write_tests.rs"]
mod tests;

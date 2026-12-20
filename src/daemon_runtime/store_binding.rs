// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Store URL / `--db` binding validation extracted from `src/daemon_runtime.rs`.

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::store_url::resolve_store_url;
use crate::url_display::db_path_display;

use super::builders::sqlite_store_url_to_path;
use super::cli_command::Command;

/// #3142 — refuse a URL-shaped `--db` / `AI_MEMORY_DB` value fail-closed,
/// before any store is opened or any file is created.
///
/// `--db` binds a SQLite **filesystem path**; Postgres is selected ONLY
/// through `--store-url` / `AI_MEMORY_STORE_URL` / `AI_MEMORY_STORE_URL_FILE`.
/// Before this guard a `--db postgres://…` (e.g. the value an operator
/// meant for `--store-url`) was taken verbatim as a path, so the daemon
/// silently created a SQLite file literally named `postgres://…` and ran
/// on SQLite while the operator believed it was on Postgres — a silent
/// wrong-backend run and a data-integrity footgun. A real filesystem path
/// never carries a `://` scheme separator, so any value that does is a URL
/// and is refused (fail-closed, same rule as the schema-guard "an
/// unrecognised token must never widen").
///
/// This is enforced here in the [`run`] dispatch funnel rather than as a
/// clap `value_parser` deliberately: clap prefixes a value-parser failure
/// with `invalid value '<raw>' for '--db'`, which would echo a mis-pasted
/// `postgres://user:pass@…` credential to the terminal verbatim. Owning
/// the whole message here lets us redact the password (#1579 A3) while
/// still refusing before `effective_db` / any `db::open`. A non-UTF-8
/// path (`to_str() == None`) cannot be a URL, so it passes through.
pub(super) fn reject_url_shaped_db_path(db: &Path) -> Result<()> {
    if let Some(raw) = db.to_str() {
        if raw.contains("://") {
            anyhow::bail!(
                "--db expects a filesystem path, not a URL (got `{}`). To use \
                 Postgres, pass it via --store-url (or AI_MEMORY_STORE_URL / \
                 AI_MEMORY_STORE_URL_FILE); --db / AI_MEMORY_DB is a SQLite file \
                 path only.",
                crate::url_display::store_url_display(raw)
            );
        }
    }
    Ok(())
}

/// v1.0.0 #3431 — resolve the ONE store this process binds to, before any
/// file is opened or created.
///
/// Two defects share this control:
///
/// 1. **The mutual-exclusion guard fired on a flag nobody passed.** #3142's
///    `--db` / `--store-url` refusal derived "the operator typed `--db`" from
///    the RESOLVED path (`AI_MEMORY_DB is set || resolved != DEFAULT_DB`),
///    which is also true for a path that came from `config.toml`. Every
///    deployment whose config sets `db =` therefore could not run
///    `serve --store-url …` at all: it aborted with
///    `Got --db=<config path>`, naming a flag that was never on argv. The
///    signal is now `db_was_explicit`, taken from `Option::is_some` on the
///    parsed flag, so it is true only for argv / `AI_MEMORY_DB`.
///
/// 2. **A `sqlite://` store URL left a second store behind.**
///    `serve --store-url sqlite://X` bound the SAL handle to `X` while the
///    rest of the daemon (the boot `db::open`, the deferred-audit journal,
///    the FTS integrity checker, the spawn-audit sink) kept using the
///    unrelated default path — materialising and migrating a full
///    `./ai-memory.db` next to `X`. That is a split-brain store: writes land
///    in one file and the audit spine in another, which is exactly the
///    silent wrong-store class the #2679 postgres refusal exists to prevent.
///    When the operator named a sqlite store and did NOT name a `--db`, the
///    local path IS that store.
///
/// A `postgres://` URL leaves `db_path` alone: a pg daemon deliberately keeps
/// a local sqlite sidecar (see `bootstrap_serve`), and #2679 already refuses
/// a pg URL that this binary cannot open.
///
/// Commands that do not take `--store-url` pass through untouched.
///
/// # Errors
/// Returns the #3142 mutual-exclusion refusal when `--db` (argv /
/// `AI_MEMORY_DB`) and `--store-url` (argv) were BOTH supplied, and any
/// store-URL channel resolution error from [`resolve_store_url`] (e.g. a
/// lax-permission `AI_MEMORY_STORE_URL_FILE`) — fail-closed, never a silent
/// fallback to the local path.
pub(super) fn resolve_store_binding(
    db_was_explicit: bool,
    command: &Command,
    db_path: PathBuf,
) -> Result<PathBuf> {
    if !command.binds_store_url() {
        return Ok(db_path);
    }
    let cli_store_url = command.store_url_arg();
    if let Some(url) = cli_store_url {
        if db_was_explicit {
            // #1579 A3 (SECURITY) — redact the URL credential before it
            // lands in the error output.
            anyhow::bail!(
                "--db and --store-url are mutually exclusive. \
                 Pass exactly one. Got --db={} and --store-url={}",
                db_path_display(&db_path),
                crate::url_display::store_url_display(url),
            );
        }
    }
    // The FULL channel ladder (`AI_MEMORY_STORE_URL_FILE` > `AI_MEMORY_STORE_URL`
    // > argv), identical to the one `build_store_handle` binds the SAL handle
    // from — so the local path and the store handle can never disagree.
    let Some(url) = resolve_store_url(cli_store_url)? else {
        return Ok(db_path);
    };
    if db_was_explicit {
        // An explicit `--db` alongside a store URL that came from the ENV
        // channels only (no `--store-url` on argv, so no #3142 refusal above)
        // keeps its historical meaning: the operator's `--db` wins for the
        // local path.
        return Ok(db_path);
    }
    Ok(sqlite_store_url_to_path(&url).map_or(db_path, PathBuf::from))
}

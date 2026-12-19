// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3357 export jail root resolution and target confinement for
//! `memory_skill_export`.

use std::path::{Component, Path, PathBuf};

use crate::errors::msg::{SkillsJail, skills_root_label};

/// #3357 — mode the default export root is CREATED with. `0o700` is unaffected
/// by any umask that only clears group/other bits, so the fresh directory is
/// owner-only even under the `umask 0002` this fleet runs. Same posture and
/// rationale as the #3198 key-directory mode
/// (`crate::identity::keypair`): exported skills are executable instructions
/// for an agent, so a second local UID must not be able to plant or rewrite
/// them.
#[cfg(unix)]
pub(super) const EXPORT_ROOT_MODE: u32 = 0o700;

/// #3357 — the in-memory sqlite sentinel, which has no directory to anchor a
/// default export root on.
pub(super) const IN_MEMORY_DB: &str = ":memory:";

/// #3357 — `create_dir_all` that gives every directory it CREATES mode
/// [`EXPORT_ROOT_MODE`].
///
/// `DirBuilder::mode` applies at `mkdir(2)` time, so the window in which a
/// freshly-created export root is group-writable does not exist — unlike a
/// `create_dir_all` followed by a `chmod`. A pre-existing directory is left
/// exactly as the operator made it. Mirrors #3198's `create_dir_all_secure`.
fn create_dir_all_secure(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(EXPORT_ROOT_MODE);
    }
    builder.create(dir)
}

/// #3357 — resolve the export jail root, fail-closed.
///
/// Ladder:
/// 1. `configured_root` — the `SKILLS_EXPORT_ROOT_ENV` value when the
///    operator set one. It must ALREADY resolve to an existing directory; it is
///    never created here.
/// 2. Otherwise `DEFAULT_EXPORT_DIR_NAME` beside the resolved store — the
///    parent of `db_path`, the same store path threaded to every other
///    path-taking handler — created `0o700` on first export.
///
/// The result is CANONICAL (every symlink component resolved), so the
/// containment check in `confine_export_target` compares real paths rather than
/// spellings. Nothing falls back to an unconfined export: if neither rung
/// resolves to an existing directory the export is REFUSED.
///
/// Split from the env read (mirroring #1923's `resolve_import_root`) so the
/// ladder is deterministically unit-testable without mutating process env.
///
/// # Errors
/// A configured root that does not resolve to an existing directory; an
/// in-memory / parentless store with no configured root; a default root that
/// cannot be created or canonicalized.
pub(super) fn resolve_export_root(
    configured_root: Option<&str>,
    db_path: &Path,
    root_env: &str,
    default_dir_name: &str,
) -> Result<PathBuf, String> {
    if let Some(root) = configured_root.map(str::trim).filter(|s| !s.is_empty()) {
        // #3713 — the configured root is OPERATOR config: its path goes to the
        // operator log, the caller gets the verdict.
        // #3762 — bind the raw io::Result first, so `?` below propagates only the mapped error.
        let raw_root = std::fs::canonicalize(Path::new(root));
        let canonical = raw_root.map_err(|e| {
            tracing::error!(
                target: crate::mcp::error_text::TRACE_TARGET,
                root,
                error = %e,
                "{root_env} is not a directory or does not exist"
            );
            format!(
                "{root_env} is not a directory or does not exist \
                 (it is never created for you)"
            )
        })?;
        if !canonical.is_dir() {
            tracing::error!(
                target: crate::mcp::error_text::TRACE_TARGET,
                root,
                "{root_env} is not a directory"
            );
            return Err(format!("{root_env} is not a directory"));
        }
        return Ok(canonical);
    }

    if db_path == Path::new(IN_MEMORY_DB) {
        return Err(format!(
            "an in-memory store has no directory to anchor the default \
             '{default_dir_name}' export root on; set {root_env} to an \
             existing directory"
        ));
    }
    // A bare filename (`--db ai-memory.db`) yields an EMPTY parent; the store
    // then genuinely lives in the working directory, so `.` is the store dir
    // here — not a CWD fallback for a store that lives elsewhere.
    let store_dir = match db_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let default_root = store_dir.join(default_dir_name);
    // #3713 — the default root sits beside the store: an operator path. Each
    // failure names it on the operator log and tells the caller only which
    // step failed and the remedy.
    if !default_root.exists() {
        create_dir_all_secure(&default_root).map_err(|e| {
            tracing::error!(
                target: crate::mcp::error_text::TRACE_TARGET,
                root = %default_root.display(),
                error = %e,
                "cannot create the default skills-export root"
            );
            format!(
                "cannot create the default skills-export root; \
                 set {root_env} to an existing directory"
            )
        })?;
    }
    // #3762 — bind the raw io::Result first, so `?` below propagates only the mapped error.
    let raw_default = std::fs::canonicalize(&default_root);
    let canonical = raw_default.map_err(|e| {
        tracing::error!(
            target: crate::mcp::error_text::TRACE_TARGET,
            root = %default_root.display(),
            error = %e,
            "cannot resolve the default skills-export root"
        );
        format!(
            "cannot resolve the default skills-export root; \
             set {root_env} to an existing directory"
        )
    })?;
    if !canonical.is_dir() {
        tracing::error!(
            target: crate::mcp::error_text::TRACE_TARGET,
            root = %default_root.display(),
            "the default skills-export root is not a directory"
        );
        return Err("the default skills-export root is not a directory".to_owned());
    }
    Ok(canonical)
}

/// #3357 — resolve the deepest EXISTING ancestor of `path` to its canonical
/// form and re-append the not-yet-existing tail.
///
/// `std::fs::canonicalize` refuses a path that does not exist yet, and an
/// export legitimately names a folder it is about to create. Canonicalizing
/// the existing prefix still resolves EVERY symlink on the part of the path
/// that exists — which is the part an attacker can have planted — and the
/// remaining tail is `..`-free by construction (the caller rejects
/// `Component::ParentDir` first), so re-appending it cannot climb back
/// out of the resolved prefix.
///
/// # Errors
/// When the walk runs out of ancestors without finding one that resolves.
fn resolve_existing_prefix(path: &Path, target_str: &str) -> Result<PathBuf, String> {
    // #3762 amend — `path` is the root-anchored (resolved) spelling: operator
    // log only; the caller gets its own `target_folder` echo. Unreachable on
    // Unix (`/` always canonicalizes) but the same rule as every other site.
    fn unresolvable(path: &Path, target_str: &str) -> String {
        tracing::error!(
            target: crate::mcp::error_text::TRACE_TARGET,
            requested = target_str,
            anchored = %path.display(),
            "cannot resolve target_folder: no existing parent directory"
        );
        format!("cannot resolve target_folder '{target_str}': no existing parent directory")
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    loop {
        if let Ok(base) = std::fs::canonicalize(cursor) {
            let mut resolved = base;
            for segment in tail.iter().rev() {
                resolved.push(segment);
            }
            return Ok(resolved);
        }
        let name = cursor
            .file_name()
            .ok_or_else(|| unresolvable(path, target_str))?;
        tail.push(name.to_os_string());
        cursor = cursor
            .parent()
            .ok_or_else(|| unresolvable(path, target_str))?;
    }
}

/// #3357 — confine a caller-supplied `target_folder` to `root`, fail-closed
/// and BEFORE any filesystem mutation.
///
/// Order matters, and every step refuses rather than sanitising:
/// 1. A `Component::ParentDir` (`..`) anywhere in the request is refused
///    outright — purely lexical, so it costs no I/O and cannot be defeated by
///    a race. This is the reported #3357 repro
///    (`<workdir>/../jail-escape-probe`).
/// 2. A RELATIVE target is anchored at `root`; an ABSOLUTE target is taken as
///    given (and then has to survive step 4 on its own merits, which
///    `/etc/cron.d` does not).
/// 3. The deepest existing ancestor is canonicalized
///    (`resolve_existing_prefix`), which resolves symlink traversal — a
///    planted `link -> /etc` inside the root collapses to `/etc` here.
/// 4. The resolved path must be `root` itself or live under it.
///
/// Returns the RESOLVED absolute target the caller must use for every
/// subsequent path join and write (using the raw string again would re-open
/// the escape this function just closed).
///
/// # Errors
/// On a `..` component, an unresolvable path, or a resolved location outside
/// `root`.
pub(super) fn confine_export_target(
    target_str: &str,
    root: &Path,
    root_env: &str,
) -> Result<PathBuf, String> {
    let requested = Path::new(target_str);
    if requested
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "refusing target_folder '{target_str}': parent-directory ('..') components are \
             not allowed (path-escape refused)"
        ));
    }
    let anchored = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        root.join(requested)
    };
    let resolved = resolve_existing_prefix(&anchored, target_str)?;
    if !resolved.starts_with(root) {
        // #3762 — the resolved ROOT is operator detail: it goes to the
        // operator log, the caller gets the jail label.
        tracing::error!(
            target: crate::mcp::error_text::TRACE_TARGET,
            requested = target_str,
            root = %root.display(),
            "confine_export_target: path-escape refused (resolved target outside the jail)"
        );
        return Err(format!(
            "refusing target_folder '{target_str}': resolves outside the {} \
             (path-escape refused; set {root_env} to export elsewhere)",
            skills_root_label(SkillsJail::Export)
        ));
    }
    Ok(resolved)
}

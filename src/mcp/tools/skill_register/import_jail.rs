// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #1923 folder-import containment helpers (budget, symlink refusal, and
//! recursive resource collection) for `memory_skill_register`.

use std::path::Path;

/// #1923 — hard ceilings on a single `folder_path` import so a hostile tree
/// cannot exhaust memory / inodes even from inside the jail.
const MAX_IMPORT_FILES: usize = 4_096;
const MAX_IMPORT_BYTES: u64 = 64 * 1024 * 1024;

/// #1923 — running file/byte tally for one import, enforcing the ceilings.
pub(super) struct ImportBudget {
    files: usize,
    bytes: u64,
}

impl ImportBudget {
    pub(super) fn new() -> Self {
        Self { files: 0, bytes: 0 }
    }

    pub(super) fn charge(&mut self, n: u64) -> Result<(), String> {
        self.files += 1;
        if self.files > MAX_IMPORT_FILES {
            return Err(format!(
                "skill import exceeds the max resource file count ({MAX_IMPORT_FILES})"
            ));
        }
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > MAX_IMPORT_BYTES {
            return Err(format!(
                "skill import exceeds the max resource byte budget ({MAX_IMPORT_BYTES})"
            ));
        }
        Ok(())
    }
}

/// #1923 — refuse a symlinked path outright (do NOT follow it) and assert
/// its fully-resolved location stays under `root`. `symlink_metadata` does
/// not follow the final component, so a planted symlink is detected here
/// instead of being silently dereferenced by a later `std::fs::read`. A
/// non-existent path is treated as "nothing to guard" so the caller's own
/// read surfaces the real (e.g. missing-SKILL.md) error.
pub(super) fn reject_symlink_escape(path: &Path, root: &Path) -> Result<(), String> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        // #3713 — the resolved path carries the operator's import root; the
        // caller learns the verdict, the operator log names the entry.
        tracing::warn!(
            target: crate::mcp::error_text::TRACE_TARGET,
            path = %path.display(),
            "refusing symlinked skill path: symlinks are not followed (path-escape defence)"
        );
        return Err(
            "refusing symlinked skill path: symlinks are not followed (path-escape defence)"
                .to_owned(),
        );
    }
    // #3762 — bind the raw io::Result first, so `?` below propagates only the mapped error.
    let raw_path = std::fs::canonicalize(path);
    let resolved = raw_path
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("cannot resolve skill path", e))?;
    if !resolved.starts_with(root) {
        tracing::warn!(
            target: crate::mcp::error_text::TRACE_TARGET,
            path = %path.display(),
            "refusing skill path: resolved path escapes the import root"
        );
        return Err("refusing skill path: resolved path escapes the import root".to_owned());
    }
    Ok(())
}

/// #3762 amend — the caller-facing name of a resource entry: its path RELATIVE
/// to the resources folder, forward-slash joined (the same form the success
/// path stores as `resource_path`), never the canonicalized absolute
/// spelling. Falls back to the entry's file name when the entry is not under
/// `base` (cannot happen for a `read_dir` child, kept total).
fn relative_resource_path(base: &Path, path: &Path) -> String {
    path.strip_prefix(base).map_or_else(
        |_| {
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        },
        |rel| {
            rel.components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        },
    )
}

// ---------------------------------------------------------------------------
// Recursive resource directory walker
// ---------------------------------------------------------------------------

pub(super) fn collect_resources(
    base: &Path,
    dir: &Path,
    out: &mut Vec<(String, String, Vec<u8>)>,
    budget: &mut ImportBudget,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| crate::mcp::error_text::mcp_foreign_err("read_dir", e))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| crate::mcp::error_text::mcp_foreign_err("dir entry error", e))?;
        let path = entry.path();
        // #1923 — inspect the entry WITHOUT following it. A symlink (to a
        // dir OR a file) is refused so a planted
        // `resources/loot -> /etc/shadow` cannot be read; walking only
        // real directories keeps the traversal inside `base`.
        let md = std::fs::symlink_metadata(&path)
            .map_err(|e| crate::mcp::error_text::mcp_foreign_err("stat resource", e))?;
        if md.file_type().is_symlink() {
            // #3762 amend — `path` is the entry under the canonicalized
            // folder (its RESOLVED spelling): operator log only; the caller
            // gets the entry's name relative to its own folder plus the jail
            // label from the ONE renderer.
            tracing::warn!(
                target: crate::mcp::error_text::TRACE_TARGET,
                path = %path.display(),
                "refusing symlinked resource: symlinks are not followed (path-escape defence)"
            );
            return Err(format!(
                "refusing symlinked resource '{}' under the {}: symlinks are not followed \
                 (path-escape defence)",
                relative_resource_path(base, &path),
                crate::errors::msg::skills_root_label(crate::errors::msg::SkillsJail::Import)
            ));
        }
        if md.is_dir() {
            collect_resources(base, &path, out, budget)?;
        } else {
            // Always emit forward-slash-joined relative paths regardless of
            // host OS. `to_string_lossy()` on Windows produces backslashes
            // ("scripts\\run.sh") which then fail every downstream
            // `WHERE resource_path = 'scripts/run.sh'` lookup — the wire
            // format (and the `memory_skill_resource` MCP contract) is
            // forward-slash-only. Issue #797 sibling fix.
            let rel = path
                .strip_prefix(base)
                .map_err(|_| "path prefix error".to_string())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            // Defense-in-depth: the fully-resolved regular file MUST remain
            // under the import root (catches any escape the symlink check
            // above could miss on an exotic filesystem).
            // #3762 — bind the raw io::Result first, so `?` below propagates only the mapped error.
            let raw_res = std::fs::canonicalize(&path);
            let resolved = raw_res.map_err(|e| {
                crate::mcp::error_text::mcp_foreign_err("cannot resolve resource", e)
            })?;
            if !resolved.starts_with(base) {
                // #3762 amend — same rule: resolved spelling to the operator
                // log, the folder-relative name + the jail label to the caller.
                tracing::warn!(
                    target: crate::mcp::error_text::TRACE_TARGET,
                    path = %path.display(),
                    resolved = %resolved.display(),
                    "refusing resource: resolved path escapes the import root"
                );
                return Err(format!(
                    "refusing resource '{}': resolves outside the {} (path-escape refused)",
                    relative_resource_path(base, &path),
                    crate::errors::msg::skills_root_label(crate::errors::msg::SkillsJail::Import)
                ));
            }
            let content = std::fs::read(&path)
                .map_err(|e| crate::mcp::error_text::mcp_foreign_err("read resource", e))?;
            budget.charge(content.len() as u64)?;
            // Determine kind from sub-directory name or file extension.
            let kind = infer_kind(&rel);
            out.push((rel, kind, content));
        }
    }
    Ok(())
}

pub(super) fn infer_kind(rel_path: &str) -> String {
    if rel_path.starts_with("scripts/") || rel_path.ends_with(".sh") || rel_path.ends_with(".py") {
        "script".to_string()
    } else if rel_path.starts_with("reference/") || rel_path.starts_with("references/") {
        "reference".to_string()
    } else {
        "asset".to_string()
    }
}

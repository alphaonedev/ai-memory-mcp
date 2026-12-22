// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Workspace-root and multi-crate source-root discovery for Stage A tests.
//!
//! Zero external dependencies and zero `static` items so every crate layer
//! (including L0 `models` and `feature = "test-support"`) can resolve
//! workspace-root assets (`.local-runs/`, `tests/fixtures/`, `migrations/`,
//! `packaging/`) and walk `src/` plus `crates/*/src/` identically in both
//! single-crate and multi-crate workspace layouts (#10749).

use std::path::{Component, Path, PathBuf};

/// Strip an unquoted TOML `# ...` inline comment from a single line.
fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Returns `true` when `toml_path` is a readable `Cargo.toml` containing a
/// `[workspace]` table header line (ignoring leading/trailing whitespace,
/// interior bracket whitespace, and `#` comments).
fn cargo_toml_declares_workspace(toml_path: &Path) -> bool {
    let Ok(body) = std::fs::read_to_string(toml_path) else {
        return false;
    };
    body.lines().any(|line| {
        let code = strip_toml_comment(line).trim();
        code.strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|table| table.trim() == "workspace")
    })
}

/// Returns `true` when `path` is a real (non-symlink) directory.
fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
}

/// Pure upward ancestor walk from `manifest_dir` looking for the highest
/// `Cargo.toml` declaring `[workspace]`, optionally stopping after visiting
/// `stop_at`. Falls back to `manifest_dir.to_path_buf()`.
fn workspace_root_from_bounded(manifest_dir: &Path, stop_at: Option<&Path>) -> PathBuf {
    let mut found: Option<PathBuf> = None;
    for ancestor in manifest_dir.ancestors() {
        if cargo_toml_declares_workspace(&ancestor.join("Cargo.toml")) {
            found = Some(ancestor.to_path_buf());
        }
        if stop_at.is_some_and(|bound| ancestor == bound) {
            break;
        }
    }
    found.unwrap_or_else(|| manifest_dir.to_path_buf())
}

/// Resolve the workspace root by walking upward from `manifest_dir` for the
/// highest `Cargo.toml` declaring `[workspace]`, falling back to
/// `manifest_dir` itself in single-crate layouts.
///
/// Deliberately ignores `AI_MEMORY_WORKSPACE_ROOT` so callers and unit tests
/// passing an explicit `manifest_dir` always exercise the ancestor walk.
#[must_use]
pub fn workspace_root_from(manifest_dir: &Path) -> PathBuf {
    workspace_root_from_bounded(manifest_dir, None)
}

/// Resolve the workspace root preferring a non-empty existing directory from
/// `env_root` before delegating to [`workspace_root_from`].
#[must_use]
fn workspace_root_with_env(env_root: Option<&str>, manifest_dir: &Path) -> PathBuf {
    if let Some(ws) = env_root
        && !ws.is_empty()
    {
        let candidate = PathBuf::from(ws);
        if candidate.is_dir() {
            return candidate;
        }
    }
    workspace_root_from(manifest_dir)
}

/// Resolve the repository/workspace root directory for the current crate.
///
/// Order of precedence:
/// 1. Compile-time `AI_MEMORY_WORKSPACE_ROOT` from `.cargo/config.toml`
///    (when non-empty and pointing to an existing directory).
/// 2. Upward walk from `CARGO_MANIFEST_DIR` for the highest `Cargo.toml`
///    declaring `[workspace]`.
/// 3. Fallback to `CARGO_MANIFEST_DIR` itself (single-crate layout).
#[must_use]
pub fn workspace_root() -> PathBuf {
    workspace_root_with_env(
        option_env!("AI_MEMORY_WORKSPACE_ROOT"),
        Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}

/// Disk-backed `.local-runs` scratch root at the workspace root (never `/tmp`).
#[must_use]
pub fn workspace_local_runs() -> PathBuf {
    workspace_root().join(".local-runs")
}

/// All active Rust source roots under `root`: `root/src` (if a non-symlink
/// directory) followed by sorted `root/crates/*/src` non-symlink directories
/// (skipping non-directory entries and dot-prefixed directories).
///
/// # Panics
/// Panics (fail-closed) if `root/crates` exists as a symlink or non-directory,
/// or if reading `root/crates` fails with any I/O error other than `NotFound`.
#[must_use]
pub fn workspace_source_roots(root: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let top_src = root.join("src");
    if is_real_dir(&top_src) {
        roots.push(top_src);
    }
    let crates_dir = root.join("crates");
    match std::fs::symlink_metadata(&crates_dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return roots,
        Err(err) => panic!(
            "workspace_source_roots: stat {}: {err}",
            crates_dir.display()
        ),
        Ok(meta) => {
            assert!(
                !meta.file_type().is_symlink(),
                "workspace_source_roots: refusing symlink at {}",
                crates_dir.display()
            );
            assert!(
                meta.file_type().is_dir(),
                "workspace_source_roots: expected directory at {}",
                crates_dir.display()
            );
        }
    }
    let entries = std::fs::read_dir(&crates_dir).unwrap_or_else(|err| {
        panic!(
            "workspace_source_roots: read_dir {}: {err}",
            crates_dir.display()
        )
    });
    let mut member_srcs = Vec::new();
    for entry_res in entries {
        let entry = entry_res.unwrap_or_else(|err| {
            panic!(
                "workspace_source_roots: directory entry in {}: {err}",
                crates_dir.display()
            )
        });
        let name = entry.file_name();
        if name.as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let file_type = entry.file_type().unwrap_or_else(|err| {
            panic!(
                "workspace_source_roots: file_type {}: {err}",
                entry.path().display()
            )
        });
        if !file_type.is_dir() {
            continue;
        }
        let src_path = entry.path().join("src");
        if is_real_dir(&src_path) {
            member_srcs.push(src_path);
        }
    }
    member_srcs.sort();
    roots.extend(member_srcs);
    roots
}

/// Validate that `rel_under_src` is a non-empty relative path made solely of
/// normal path components (blocking absolute paths, `..`, `.`, and prefixes).
fn validate_rel_under_src(rel_under_src: &str) -> Option<&Path> {
    if rel_under_src.is_empty() {
        return None;
    }
    let rel = Path::new(rel_under_src);
    let mut count = 0_usize;
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => count += 1,
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => return None,
        }
    }
    (count > 0).then_some(rel)
}

/// Resolve `src_root / rel` only when every intermediate component is a real
/// (non-symlink) directory and the final component is a real (non-symlink) file.
fn resolve_non_symlink_file(src_root: &Path, rel: &Path) -> Option<PathBuf> {
    let comps: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => s,
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => unreachable!("validated normal components"),
        })
        .collect();
    let mut cur = src_root.to_path_buf();
    for (idx, part) in comps.iter().enumerate() {
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        let ft = meta.file_type();
        if idx + 1 < comps.len() {
            if !ft.is_dir() {
                return None;
            }
        } else if !ft.is_file() {
            return None;
        }
    }
    Some(cur)
}

/// Locate every matching regular (non-symlink) source file at `rel_under_src`
/// across all workspace source roots (`root/src` first, then sorted
/// `root/crates/*/src`).
///
/// Rejects empty, absolute, `.`, or `..` paths by returning an empty `Vec`.
#[must_use]
pub fn find_all_workspace_src_files(root: &Path, rel_under_src: &str) -> Vec<PathBuf> {
    let Some(rel) = validate_rel_under_src(rel_under_src) else {
        return Vec::new();
    };
    workspace_source_roots(root)
        .into_iter()
        .filter_map(|src_root| resolve_non_symlink_file(&src_root, rel))
        .collect()
}

/// Locate the first matching regular (non-symlink) source file relative to any
/// workspace source root (e.g. `"mcp/tools/check_agent_action.rs"`), searching
/// `root/src` first and then sorted `root/crates/*/src` directories.
///
/// Rejects empty, absolute, `.`, or `..` paths by returning `None`.
#[must_use]
pub fn find_workspace_src_file(root: &Path, rel_under_src: &str) -> Option<PathBuf> {
    find_all_workspace_src_files(root, rel_under_src)
        .into_iter()
        .next()
}

/// Convert a file `path` under `src_root` into its logical `"src/<rest>"` path
/// with `/` separators, so both `src/storage/foo.rs` and
/// `crates/<member>/src/storage/foo.rs` map to `"src/storage/foo.rs"`.
#[must_use]
pub fn logical_src_rel(src_root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(src_root).ok()?;
    let norm = rel.to_string_lossy().replace('\\', "/");
    if norm.is_empty() {
        return None;
    }
    Some(format!("src/{norm}"))
}

/// Normalize a `/`-separated repository-relative path by stripping a leading
/// `"crates/<member>/"` prefix when immediately followed by `"src/"`, returning
/// `"src/<rest>"`. Paths outside `crates/<member>/src/` (such as `"src/..."`,
/// `"tests/..."`, `"benches/..."`, `"crates/<member>/build.rs"`) are returned
/// unchanged.
#[must_use]
pub fn normalize_workspace_src_rel(repo_rel: &str) -> &str {
    if let Some(after_crates) = repo_rel.strip_prefix("crates/")
        && let Some((member, rest)) = after_crates.split_once('/')
        && !member.is_empty()
        && !member.starts_with('.')
        && rest.starts_with("src/")
    {
        return rest;
    }
    repo_rel
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher as _;
    use std::io::Write as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// RAII scratch directory under workspace `.local-runs/` (never `/tmp`).
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        /// Create an exclusively owned leaf directory with `fs::create_dir`
        /// (never `create_dir_all` on the leaf) and per-call OS entropy from
        /// `RandomState` (zero `static` items, zero external deps, and no
        /// `process` token added to the `#10176`/`#10286` census tables).
        fn new(label: &str) -> Self {
            let base = workspace_local_runs().join("workspace-paths-tests");
            std::fs::create_dir_all(&base).expect("create .local-runs scratch base");
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_nanos();
            let nonce = RandomState::new().hash_one(nanos);
            for attempt in 0_u32..1024 {
                let dir = base.join(format!("{label}-{nonce:016x}-{nanos}-{attempt}"));
                match std::fs::create_dir(&dir) {
                    Ok(()) => return Self(dir),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("create synthetic test dir {}: {err}", dir.display()),
                }
            }
            panic!("failed to create unique synthetic test dir for {label}");
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_new_file(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        let mut file = std::fs::File::create_new(path).expect("create synthetic file");
        file.write_all(contents.as_bytes())
            .expect("write synthetic file");
    }

    #[test]
    fn workspace_root_from_finds_highest_workspace_ancestor() {
        let scratch = ScratchDir::new("highest-ws");
        let ws_root = scratch.path().join("repo");
        let member_dir = ws_root.join("crates").join("member");
        write_new_file(
            &ws_root.join("Cargo.toml"),
            "[workspace] # Stage A multi-crate root\nmembers = [\"crates/member\"]\n",
        );
        // Commented `[workspace]` in the member manifest must be ignored.
        write_new_file(
            &member_dir.join("Cargo.toml"),
            "# [workspace]\n[package] # [workspace]\nname = \"member\"\n",
        );

        let resolved = workspace_root_from_bounded(&member_dir, Some(scratch.path()));
        assert_eq!(resolved, ws_root);

        // Even if an intermediate dir also declares `[ workspace ]`, the highest
        // ancestor inside the bound wins.
        let nested_ws = ws_root.join("crates");
        write_new_file(&nested_ws.join("Cargo.toml"), "  [ workspace ]  \n");
        let resolved_highest = workspace_root_from_bounded(&member_dir, Some(scratch.path()));
        assert_eq!(resolved_highest, ws_root);
    }

    #[test]
    fn cargo_toml_declares_workspace_handles_toml_comments_and_whitespace() {
        let scratch = ScratchDir::new("toml-ws-header");
        let cases: &[(&str, &str, bool)] = &[
            ("plain.toml", "[workspace]\n", true),
            ("inline-comment.toml", "[workspace] # Stage A root\n", true),
            ("spaced.toml", "  [ workspace ]  # comment\n", true),
            ("commented.toml", "# [workspace]\n", false),
            ("package-comment.toml", "[package] # [workspace]\n", false),
            ("subtable.toml", "[workspace.dependencies]\n", false),
            ("string-val.toml", "name = \"[workspace]\"\n", false),
        ];
        for (name, body, want) in cases {
            let path = scratch.path().join(name);
            write_new_file(&path, body);
            assert_eq!(
                cargo_toml_declares_workspace(&path),
                *want,
                "case {name}: {body:?}"
            );
        }
    }

    #[test]
    fn workspace_root_from_single_crate_fallback_returns_manifest_dir() {
        let scratch = ScratchDir::new("single-crate");
        let single_dir = scratch.path().join("solo");
        write_new_file(
            &single_dir.join("Cargo.toml"),
            "[package] # [workspace]\nname = \"solo\"\n# [workspace]\n",
        );

        let resolved = workspace_root_from_bounded(&single_dir, Some(scratch.path()));
        assert_eq!(resolved, single_dir);
    }

    #[test]
    fn workspace_root_with_env_uses_valid_dir_and_falls_back_otherwise() {
        let scratch = ScratchDir::new("env-precedence");
        let env_dir = scratch.path().join("env-root");
        std::fs::create_dir_all(&env_dir).expect("create env root dir");
        let env_file = scratch.path().join("not-a-dir.txt");
        write_new_file(&env_file, "file");
        let missing_dir = scratch.path().join("does-not-exist");

        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let expected_walk = workspace_root_from(manifest_dir);

        // Valid existing directory takes precedence over manifest walk.
        assert_eq!(
            workspace_root_with_env(Some(env_dir.to_str().expect("utf8")), manifest_dir),
            env_dir
        );
        // Empty string falls back to ancestor walk.
        assert_eq!(
            workspace_root_with_env(Some(""), manifest_dir),
            expected_walk
        );
        // Non-existent path falls back to ancestor walk.
        assert_eq!(
            workspace_root_with_env(Some(missing_dir.to_str().expect("utf8")), manifest_dir),
            expected_walk
        );
        // Regular file (not a directory) falls back to ancestor walk.
        assert_eq!(
            workspace_root_with_env(Some(env_file.to_str().expect("utf8")), manifest_dir),
            expected_walk
        );
        // Absent env falls back to ancestor walk.
        assert_eq!(workspace_root_with_env(None, manifest_dir), expected_walk);
    }

    #[test]
    fn workspace_source_roots_returns_src_and_sorted_member_srcs() {
        let scratch = ScratchDir::new("source-roots");
        let root = scratch.path();
        std::fs::create_dir_all(root.join("src")).expect("mkdir src");
        std::fs::create_dir_all(root.join("crates/b/src")).expect("mkdir crates/b/src");
        std::fs::create_dir_all(root.join("crates/a/src")).expect("mkdir crates/a/src");
        std::fs::create_dir_all(root.join("crates/.hidden/src")).expect("mkdir hidden");
        std::fs::create_dir_all(root.join("crates/no-src")).expect("mkdir no-src");
        write_new_file(&root.join("crates/not-a-dir.txt"), "skip");
        #[cfg(unix)]
        {
            std::fs::create_dir_all(root.join("elsewhere/src")).expect("mkdir elsewhere/src");
            std::os::unix::fs::symlink(root.join("elsewhere"), root.join("crates/symlink-member"))
                .expect("symlink member dir");
            std::fs::create_dir_all(root.join("crates/symlink-src")).expect("mkdir symlink-src");
            std::os::unix::fs::symlink(
                root.join("elsewhere/src"),
                root.join("crates/symlink-src/src"),
            )
            .expect("symlink member src");
        }

        let got = workspace_source_roots(root);
        assert_eq!(
            got,
            vec![
                root.join("src"),
                root.join("crates/a/src"),
                root.join("crates/b/src"),
            ]
        );
    }

    #[test]
    fn find_workspace_src_file_locates_files_and_rejects_traversal_and_symlinks() {
        let scratch = ScratchDir::new("find-src-file");
        let root = scratch.path();
        write_new_file(&root.join("Cargo.toml"), "[workspace]\n");
        let top_file = root.join("src/top/only.rs");
        let shared_top = root.join("src/storage/connection.rs");
        let shared_member = root.join("crates/ai-memory-store/src/storage/connection.rs");
        let member_file = root.join("crates/ai-memory-surface/src/mcp/tools/check.rs");
        write_new_file(&top_file, "fn top() {}\n");
        write_new_file(&shared_top, "pub use ai_memory_store::connection;\n");
        write_new_file(&shared_member, "fn impl_conn() {}\n");
        write_new_file(&member_file, "fn member() {}\n");

        assert_eq!(find_workspace_src_file(root, "top/only.rs"), Some(top_file));
        assert_eq!(
            find_workspace_src_file(root, "mcp/tools/check.rs"),
            Some(member_file)
        );
        assert_eq!(find_workspace_src_file(root, "does/not/exist.rs"), None);

        // `find_all_workspace_src_files` returns BOTH the root shim and the member file.
        assert_eq!(
            find_all_workspace_src_files(root, "storage/connection.rs"),
            vec![shared_top, shared_member]
        );

        // Traversal, current-dir, empty, and absolute paths are refused.
        for bad in [
            "",
            "../Cargo.toml",
            "top/../../Cargo.toml",
            "./top/only.rs",
            "/etc/hosts",
        ] {
            assert_eq!(
                find_workspace_src_file(root, bad),
                None,
                "must refuse invalid relative path {bad:?}"
            );
            assert!(
                find_all_workspace_src_files(root, bad).is_empty(),
                "find_all must refuse invalid relative path {bad:?}"
            );
        }

        #[cfg(unix)]
        {
            let target = root.join("outside.rs");
            write_new_file(&target, "fn outside() {}\n");
            std::os::unix::fs::symlink(&target, root.join("src/top/link.rs"))
                .expect("symlink file");
            assert_eq!(
                find_workspace_src_file(root, "top/link.rs"),
                None,
                "must refuse symlinked target file"
            );

            let outside_dir = root.join("outside_dir");
            write_new_file(&outside_dir.join("inner.rs"), "fn inner() {}\n");
            std::os::unix::fs::symlink(&outside_dir, root.join("src/link_dir"))
                .expect("symlink dir");
            assert_eq!(
                find_workspace_src_file(root, "link_dir/inner.rs"),
                None,
                "must refuse file through symlinked parent dir"
            );
        }
    }

    #[test]
    fn logical_src_rel_and_normalize_workspace_src_rel_match_stage_a_paths() {
        let root = Path::new("/repo");
        assert_eq!(
            logical_src_rel(
                &root.join("src"),
                &root.join("src/storage/row_attest/sqlite.rs")
            ),
            Some("src/storage/row_attest/sqlite.rs".to_string())
        );
        assert_eq!(
            logical_src_rel(
                &root.join("crates/ai-memory-store/src"),
                &root.join("crates/ai-memory-store/src/storage/row_attest/sqlite.rs")
            ),
            Some("src/storage/row_attest/sqlite.rs".to_string())
        );
        assert_eq!(logical_src_rel(&root.join("src"), &root.join("src")), None);
        assert_eq!(
            logical_src_rel(&root.join("src"), &root.join("tests/foo.rs")),
            None
        );

        assert_eq!(
            normalize_workspace_src_rel("src/storage/row_attest/sqlite.rs"),
            "src/storage/row_attest/sqlite.rs"
        );
        assert_eq!(
            normalize_workspace_src_rel("crates/ai-memory-store/src/storage/row_attest/sqlite.rs"),
            "src/storage/row_attest/sqlite.rs"
        );
        assert_eq!(
            normalize_workspace_src_rel("crates/ai-memory-store/build.rs"),
            "crates/ai-memory-store/build.rs"
        );
        assert_eq!(
            normalize_workspace_src_rel("crates/.hidden/src/foo.rs"),
            "crates/.hidden/src/foo.rs"
        );
        assert_eq!(
            normalize_workspace_src_rel("crates/a/b/src/foo.rs"),
            "crates/a/b/src/foo.rs"
        );
        assert_eq!(
            normalize_workspace_src_rel("tests/it_pg_pool_core/foo.rs"),
            "tests/it_pg_pool_core/foo.rs"
        );
    }

    #[test]
    fn live_workspace_root_and_local_runs_resolve_repo_layout() {
        let root = workspace_root();
        assert!(
            root.join("migrations").is_dir(),
            "workspace_root() must contain migrations/: {}",
            root.display()
        );
        assert!(
            root.join("Cargo.toml").is_file(),
            "workspace_root() must contain Cargo.toml: {}",
            root.display()
        );
        assert_eq!(workspace_local_runs(), root.join(".local-runs"));

        let from_manifest = workspace_root_from(Path::new(env!("CARGO_MANIFEST_DIR")));
        assert!(
            from_manifest.join("migrations").is_dir(),
            "workspace_root_from(CARGO_MANIFEST_DIR) must contain migrations/: {}",
            from_manifest.display()
        );
        assert!(
            !workspace_source_roots(&root).is_empty(),
            "workspace_source_roots(&workspace_root()) must find at least one source root"
        );
    }
}

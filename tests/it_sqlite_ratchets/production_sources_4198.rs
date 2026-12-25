// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4198 — cells for the ONE production view of `src/` that every
//! structural scanner shares (`tests/common/cfg_test_modules.rs`). The
//! helpers are included by `#[path]` into each scanner; their own cells live
//! here so they run once.

//
#[allow(unused_imports)]
use crate::cfg_test_modules;

//
#[allow(unused_imports)]
use crate::pathpin;

use cfg_test_modules::{cfg_requires_test, production_sources, strip_cfg_test_inline_mods};

fn root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The real tree lexes end to end (no unclosed test module panics), a
/// parent-declared test-only file is excluded (the #4200 module), and an
/// ordinary production file is present.
#[test]
fn the_real_src_tree_has_one_production_view_4198() {
    let view = production_sources(&root());
    let has = |rel: &str| view.iter().any(|(r, _)| r == rel);
    assert!(
        !has("crates/ai-memory-store-sqlite/src/sqlite/owner_gate_txn_3957.rs"),
        "a module its parent declares #[cfg(test)] is not production"
    );
    assert!(
        has("crates/ai-memory-store-sqlite/src/sqlite.rs"),
        "its parent is production"
    );
    assert!(has("src/lib.rs"));
    // No inline cfg(test) module header survives in the production view.
    for (rel, text) in &view {
        let lines: Vec<&str> = text.lines().collect();
        for w in lines.windows(2) {
            assert!(
                !(w[0].trim() == "#[cfg(test)]"
                    && w[1].trim_start().starts_with("mod ")
                    && w[1].trim_end().ends_with('{')),
                "{rel}: an inline cfg(test) module survived the strip"
            );
        }
    }
}

/// A test-looking NAME is never a reason to skip (#4054): a file the tree
/// declares normally stays in the view whatever it is called.
#[test]
fn a_test_looking_name_alone_is_production_4198() {
    let view = production_sources(&root());
    let test_named: Vec<&String> = view
        .iter()
        .map(|(r, _)| r)
        .filter(|r| r.rsplit('/').next().is_some_and(|f| f.contains("test")))
        .collect();
    // crates/ai-memory-mcp/src/dispatch_test_hook.rs is production per #4054; if it exists it
    // must be in the view.
    if std::path::Path::new(&root().join("crates/ai-memory-mcp/src/dispatch_test_hook.rs")).exists()
    {
        assert!(
            test_named
                .iter()
                .any(|r| r.as_str() == "crates/ai-memory-mcp/src/dispatch_test_hook.rs"),
            "dispatch_test_hook.rs is production (#4054): {test_named:?}"
        );
    }
}

#[test]
fn cfg_requires_test_is_top_level_only_4198() {
    assert!(cfg_requires_test("#[cfg(test)]"));
    assert!(cfg_requires_test(r#"#[cfg(all(test, feature = "sal"))]"#));
    assert!(!cfg_requires_test(r#"#[cfg(any(test, feature = "x"))]"#));
    assert!(!cfg_requires_test("#[cfg(not(test))]"));
    assert!(!cfg_requires_test(r#"#[cfg(feature = "sal")]"#));
}

#[test]
fn strip_keeps_callers_after_test_modules_and_handles_strings_4198() {
    let src = "fn a() {}\n#[cfg(test)]\nmod tests {\n    const R: &str = r#\" \" { \"#;\n    const M: &str = \"line one\n { line two\";\n    let _c = '}';\n}\nfn late() { x.call(); }\n#[cfg(any(test, feature = \"x\"))]\nmod maybe {\n    fn m() {}\n}\n";
    let kept = strip_cfg_test_inline_mods(src);
    assert!(kept.contains("fn late() { x.call(); }"), "{kept}");
    assert!(
        kept.contains("fn m() {}"),
        "any(test, ..) is production: {kept}"
    );
    assert!(!kept.contains("const R"), "{kept}");
}

#[test]
#[should_panic(expected = "never closes")]
fn strip_fails_closed_on_an_unclosed_test_module_4198() {
    let _ = strip_cfg_test_inline_mods("#[cfg(test)]\nmod tests {\n    fn x() {}\nfn late() {}\n");
}

/// #4198 f2r review — the real tree's parent-declared test-only files are
/// test-only, including the two shapes the first resolver missed:
/// `#[cfg(test)] #[path = ".."] mod x;` and a `mod x;` declared INSIDE an
/// inline `#[cfg(test)] mod tests { .. }`. Every one of them was returned as
/// production by the 1e19ce2d0 resolver.
#[test]
fn every_parent_declared_test_module_in_src_is_test_only_4198() {
    let view = production_sources(&root());
    let prod: std::collections::HashSet<&str> = view.iter().map(|(r, _)| r.as_str()).collect();
    for rel in [
        // #[cfg(test)] + #[path]
        "crates/ai-memory-http/src/tests.rs",
        "crates/ai-memory-engine/src/tools/store/tests.rs",
        "src/daemon_runtime_shutdown_tests.rs",
        "crates/ai-memory-engine/src/tools/d1_4_985_helpers.rs",
        "crates/ai-memory-engine/src/tools/routine/freeze_3616.rs",
        // declared inside an inline #[cfg(test)] mod tests
        "src/cli/backup/tests/publish_3550.rs",
        "src/cli/backup/tests/signed_manifest_3199.rs",
        // the #4149 / #4200 shape
        "crates/ai-memory-store-sqlite/src/sqlite/owner_gate_txn_3957.rs",
    ] {
        assert!(
            std::path::Path::new(&root().join(rel)).exists(),
            "fixture drift: {rel} no longer exists; update this cell"
        );
        assert!(
            !prod.contains(rel),
            "{rel} is test-only and must not be production"
        );
    }
    // A production #[path] module is still production (crates/ai-memory-mcp/src/lib.rs loads
    // the tool modules through #[path]).
    assert!(prod.contains("crates/ai-memory-engine/src/tools/action.rs"));
}

/// The module graph on synthetic trees: #[path] under cfg(test), children
/// inside an inline test module, an intervening attribute, and a production
/// #[path]; strict mode reports an orphan.
#[test]
fn module_graph_follows_path_attrs_and_inline_children_4198() {
    let f = |p: &str, s: &str| (p.to_string(), s.to_string());
    let files = vec![
        f(
            "src/lib.rs",
            "mod a;\n#[cfg(test)]\n#[path = \"a_tests.rs\"]\nmod a_tests;\n#[path = \"tools/b.rs\"]\nmod b;\n",
        ),
        f(
            "src/a.rs",
            "#[cfg(test)]\n#[allow(dead_code)]\nmod tests {\n    mod child;\n}\n",
        ),
        f("src/a/tests/child.rs", "fn c() {}\n"),
        f("src/a_tests.rs", "fn t() {}\n"),
        f("src/tools/b.rs", "fn prod() {}\n"),
        f("src/orphan.rs", "fn o() {}\n"),
    ];
    let g = cfg_test_modules::module_graph(&files, true);
    assert!(g.test_only.contains("src/a_tests.rs"), "{g:?}");
    assert!(g.test_only.contains("src/a/tests/child.rs"), "{g:?}");
    assert!(g.production.contains("src/tools/b.rs"), "{g:?}");
    assert!(g.production.contains("src/a.rs"), "{g:?}");
    assert_eq!(g.orphans, vec!["src/orphan.rs".to_string()], "{g:?}");
}

#[test]
#[should_panic(expected = "which is not a src file")]
fn an_unresolved_production_declaration_panics_4198() {
    let files = vec![("src/lib.rs".to_string(), "mod missing;\n".to_string())];
    let _ = cfg_test_modules::module_graph(&files, true);
}

#[test]
fn module_graph_supports_hybrid_workspace_crates_4198() {
    let f = |p: &str, s: &str| (p.to_string(), s.to_string());
    let root_lib = ["src", "lib.rs"].join("/");
    let root_mod = ["src", "root_mod.rs"].join("/");
    let files = vec![
        f(&root_lib, "mod root_mod;\n"),
        f(&root_mod, "pub fn root_fn() {}\n"),
        f(
            "crates/ai-memory-core/src/lib.rs",
            "mod foo;\n#[cfg(test)]\nmod foo_tests;\n",
        ),
        f("crates/ai-memory-core/src/foo.rs", "pub fn f() {}\n"),
        f("crates/ai-memory-core/src/foo_tests.rs", "fn t() {}\n"),
        f("crates/ai-memory-core/src/bin/tool.rs", "fn main() {}\n"),
        f(
            "crates/ai-memory-core/src/bin/nested/main.rs",
            "mod helper;\nfn main() {}\n",
        ),
        f(
            "crates/ai-memory-core/src/bin/nested/helper.rs",
            "pub fn h() {}\n",
        ),
        f("crates/ai-memory-core/src/orphan.rs", "fn orphan() {}\n"),
    ];
    let g = cfg_test_modules::module_graph(&files, true);
    assert!(g.production.contains(&root_lib), "{g:?}");
    assert!(g.production.contains(&root_mod), "{g:?}");
    assert!(
        g.production.contains("crates/ai-memory-core/src/lib.rs"),
        "{g:?}"
    );
    assert!(
        g.production.contains("crates/ai-memory-core/src/foo.rs"),
        "{g:?}"
    );
    assert!(
        g.production
            .contains("crates/ai-memory-core/src/bin/tool.rs"),
        "{g:?}"
    );
    assert!(
        g.production
            .contains("crates/ai-memory-core/src/bin/nested/main.rs"),
        "{g:?}"
    );
    assert!(
        g.production
            .contains("crates/ai-memory-core/src/bin/nested/helper.rs"),
        "{g:?}"
    );
    assert!(
        g.test_only
            .contains("crates/ai-memory-core/src/foo_tests.rs"),
        "{g:?}"
    );
    assert!(
        !g.production
            .contains("crates/ai-memory-core/src/foo_tests.rs"),
        "{g:?}"
    );
    assert_eq!(
        g.orphans,
        vec!["crates/ai-memory-core/src/orphan.rs".to_string()],
        "{g:?}"
    );
}

#[test]
fn cross_crate_cfg_test_path_cannot_poison_production_4198() {
    let f = |p: &str, s: &str| (p.to_string(), s.to_string());
    let files = vec![
        f(
            "crates/ai-memory-a/src/lib.rs",
            "#[cfg(test)]\n#[path = \"../../ai-memory-b/src/prod.rs\"]\nmod borrowed;\n",
        ),
        f("crates/ai-memory-b/src/lib.rs", "mod prod;\n"),
        f("crates/ai-memory-b/src/prod.rs", "pub fn p() {}\n"),
    ];
    let g = cfg_test_modules::module_graph(&files, true);
    assert!(
        g.production.contains("crates/ai-memory-b/src/prod.rs"),
        "production reachability must win over cross-crate cfg(test) #[path]: {g:?}"
    );
    assert!(
        !g.test_only.contains("crates/ai-memory-b/src/prod.rs"),
        "{g:?}"
    );
    assert!(g.orphans.is_empty(), "{g:?}");
}

#[test]
#[should_panic(expected = "which is not a src file")]
fn unresolved_mod_in_workspace_crate_panics_4198() {
    let files = vec![(
        "crates/ai-memory-core/src/lib.rs".to_string(),
        "mod missing;\n".to_string(),
    )];
    let _ = cfg_test_modules::module_graph(&files, true);
}

#[test]
#[should_panic(expected = "which is not a src file")]
fn unresolved_cfg_test_mod_inside_workspace_crate_panics_4198() {
    let files = vec![(
        "crates/ai-memory-core/src/lib.rs".to_string(),
        "#[cfg(test)]\nmod missing_test;\n".to_string(),
    )];
    let _ = cfg_test_modules::module_graph(&files, true);
}

#[test]
fn invalid_workspace_crate_segments_are_not_crate_roots_4198() {
    let f = |p: &str, s: &str| (p.to_string(), s.to_string());
    let files = vec![
        f("crates/../src/lib.rs", "pub fn a() {}\n"),
        f("crates/./src/lib.rs", "pub fn b() {}\n"),
        f("crates//src/lib.rs", "pub fn c() {}\n"),
        f("crates/ai-memory-core/src/bin/.rs", "fn main() {}\n"),
        f("crates/ai-memory-core/src/bin/..rs", "fn main() {}\n"),
        f("crates/ai-memory-core/src/bin/...rs", "fn main() {}\n"),
    ];
    let g = cfg_test_modules::module_graph(&files, true);
    assert!(g.production.is_empty(), "{g:?}");
    // `.rs` has no `Path::extension()` in std; the other five are `.rs` orphans.
    assert_eq!(g.orphans.len(), 5, "{g:?}");
}

struct DiskFixture4198(std::path::PathBuf);

impl DiskFixture4198 {
    fn new(label: &str) -> Self {
        use std::hash::BuildHasher as _;
        let base = root().join(".local-runs").join("production-sources-4198");
        std::fs::create_dir_all(&base).expect("create .local-runs scratch base");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let nonce = std::collections::hash_map::RandomState::new().hash_one(nanos);
        for attempt in 0_u32..1024 {
            let dir = base.join(format!("{label}-{nonce:016x}-{nanos}-{attempt}"));
            match std::fs::create_dir(&dir) {
                Ok(()) => return Self(dir),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => panic!("create synthetic test dir {}: {err}", dir.display()),
            }
        }
        panic!("failed to create unique synthetic test dir for {label}");
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(&p, body).expect("write");
    }
}

impl Drop for DiskFixture4198 {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn production_sources_disk_walk_includes_crates_and_dot_prefixed_crates_4198() {
    let fx = DiskFixture4198::new("hybrid-walk");
    let root_lib = ["src", "lib.rs"].join("/");
    fx.write(&root_lib, "pub fn root_prod() {}\n");
    fx.write("crates/.DS_Store", "ignored regular file\n");
    fx.write(
        "crates/ai-memory-core/src/lib.rs",
        "mod prod;\n#[cfg(test)]\nmod tests_only;\n",
    );
    fx.write("crates/ai-memory-core/src/prod.rs", "pub fn p() {}\n");
    fx.write("crates/ai-memory-core/src/tests_only.rs", "fn t() {}\n");
    fx.write(
        "crates/.hidden/src/lib.rs",
        "pub fn hidden_crate_cannot_evade() {}\n",
    );

    let view = cfg_test_modules::production_sources_with_min(fx.path(), 4);
    let paths: Vec<&str> = view.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "crates/.hidden/src/lib.rs",
            "crates/ai-memory-core/src/lib.rs",
            "crates/ai-memory-core/src/prod.rs",
            root_lib.as_str(),
        ]
    );
}

#[test]
#[should_panic(expected = "pathpin: missing directory")]
fn production_sources_non_dir_crates_fails_closed_4198() {
    let fx = DiskFixture4198::new("crates-file");
    let root_lib = ["src", "lib.rs"].join("/");
    fx.write(&root_lib, "pub fn ok() {}\n");
    fx.write("crates", "not a dir\n");
    let _ = cfg_test_modules::production_sources_with_min(fx.path(), 1);
}

#[cfg(unix)]
#[test]
#[should_panic(expected = "crates dir must not be a symlink")]
fn production_sources_symlinked_crates_root_fails_closed_4198() {
    let fx = DiskFixture4198::new("crates-root-sym");
    let root_lib = ["src", "lib.rs"].join("/");
    fx.write(&root_lib, "pub fn ok() {}\n");
    let real = fx.path().join("real_crates");
    std::fs::create_dir_all(&real).expect("mkdir real_crates");
    std::os::unix::fs::symlink(&real, fx.path().join("crates")).expect("symlink crates");
    let _ = cfg_test_modules::production_sources_with_min(fx.path(), 1);
}

#[cfg(unix)]
#[test]
#[should_panic(expected = "workspace crate dir must not be a symlink")]
fn production_sources_dot_prefixed_symlink_in_crates_fails_closed_4198() {
    let fx = DiskFixture4198::new("crates-dot-sym");
    let root_lib = ["src", "lib.rs"].join("/");
    fx.write(&root_lib, "pub fn ok() {}\n");
    fx.write("crates/ai-memory-core/src/lib.rs", "pub fn c() {}\n");
    let ext = fx.path().join("outside");
    std::fs::create_dir_all(ext.join("src")).expect("mkdir outside");
    std::os::unix::fs::symlink(&ext, fx.path().join("crates/.sym")).expect("symlink .sym");
    let _ = cfg_test_modules::production_sources_with_min(fx.path(), 1);
}

#[cfg(unix)]
#[test]
#[should_panic(expected = "crate source dir must not be a symlink")]
fn production_sources_symlinked_member_src_fails_closed_4198() {
    let fx = DiskFixture4198::new("crates-member-src-sym");
    let root_lib = ["src", "lib.rs"].join("/");
    fx.write(&root_lib, "pub fn ok() {}\n");
    let real_src = fx.path().join("outside_src");
    std::fs::create_dir_all(&real_src).expect("mkdir outside_src");
    let member = fx.path().join("crates/ai-memory-core");
    std::fs::create_dir_all(&member).expect("mkdir member");
    std::os::unix::fs::symlink(&real_src, member.join("src")).expect("symlink member src");
    let _ = cfg_test_modules::production_sources_with_min(fx.path(), 1);
}

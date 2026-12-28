// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #9945 / #10009 — source ratchet: the store-wide purge-all primitive is
//! named only at the sites listed here, over the whole source tree.
//!
//! # Why
//!
//! `MemoryStore::archive_purge_all` deletes every archived row. Issue #9945
//! was an unset retention bound reaching that behaviour from the maintenance
//! loop; #10009 was that nothing turned red when the loop called the purge-all
//! primitive directly. The behaviour cells (`tests/archive_purge_unset_bound_9945.rs`)
//! pin the two loop ticks; this ratchet pins every OTHER site in the tree, so a
//! new caller of that name anywhere (a second loop, a handler, a CLI verb, an
//! example) fails here before it can run. The same statement under any other
//! name is caught by the statement ratchet below (#10380).
//!
//! # The rule
//!
//! Every file under the repository root is read as bytes, whatever its
//! extension (an `include!` target need not end in `.rs`), and the identifier
//! is counted at identifier boundaries. Every form that reaches the method
//! names it: a method call, a UFCS call, a `use ... as` alias, a fn-pointer
//! binding, a raw identifier. The per-file counts must equal [`ALLOWED`]
//! exactly; every other file must count 0. A moved, added or removed site
//! changes a count and fails until the table is edited in the same commit.
//!
//! An identifier can also be synthesised by a macro that concatenates
//! fragments. In this tree the only proc-macro crate is the vendored `paste`
//! ([`PROC_MACRO_CRATES`]) and nothing outside its own directory invokes it
//! ([`paste_is_invoked_nowhere_outside_its_vendor_dir_9945`]); a new
//! proc-macro crate or a first `paste` invocation fails here and must be
//! reviewed against this rule. `macro_rules!` cannot join identifiers on
//! stable Rust.
//!
//! Left out, each with its reason, in [`SKIPPED_ROOT_ENTRIES`] and
//! [`SELF_PATH`].
//!
//! # The statement ratchet (#10380)
//!
//! Counting one function name is a forbidden spelling, not an allowlist: a
//! new function that runs `DELETE FROM archived_memories` under another name
//! passed the identifier ratchet. The second ratchet below
//! ([`archive_purge_statements_only_at_allowlisted_sites_10380`]) reads the
//! same whole tree and finds every SQL statement that can remove every row of
//! the archive table, whatever the function around it is called:
//!
//! * `DELETE FROM <target>` with no row bound in the statement (no `WHERE`,
//!   or a `WHERE` whose predicate is a placeholder, a number or a
//!   `TRUE`/`FALSE`/`NOT`/`NULL`/`EXISTS` keyword);
//! * `TRUNCATE [TABLE] <target>[, ...]` (always unbounded);
//! * `DROP TABLE [IF EXISTS] <target>[, ...]` (always unbounded);
//! * `DROP SCHEMA` and `DROP DATABASE` with any target (a schema or database
//!   holds the archive table, so every one is a site);
//!
//! where `<target>` is the archive table written literally (any case, quoted
//! or schema-qualified, after an optional `ONLY`) or a target that is not a
//! plain identifier at all: a `format!` placeholder holding a constant, a
//! string that ends before the table name (`concat!`, `+`), a bind
//! parameter. A non-literal target is fail-closed: it could name the archive.
//! Keywords match in any case, across whitespace, line continuations, `\n`
//! escapes and short `/* */` comments, and after an escape such as `\n`.
//!
//! Each site is keyed by its file and its enclosing item (the last `fn`,
//! `const` or `static` name before it in a `.rs` file; `-` elsewhere), and the
//! count per key must equal [`ALLOWED_PURGE_SITES`] exactly. The expected set
//! is written out by hand, never derived from the code under test. A failure
//! names each offending site as `path:line`.
//!
//! Not matched, by design: a keyword split across two string literals
//! (`"DELE" "TE"`), which no code path in the tree builds.

// consolidated: promoted inner attribute to parent module

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The guarded identifier.
const NAME: &str = "archive_purge_all";

/// This file: it names the identifier in its own tables and fixtures.
const SELF_PATH: &str = "tests/it_pg_residual/archive_purge_all_callers_allowlist_9945.rs";

/// Root entries that are not source, with the reason each is left out.
const SKIPPED_ROOT_ENTRIES: &[(&str, &str)] = &[
    (
        ".git",
        "git metadata (a worktree link file or the object store)",
    ),
    (
        ".local-runs",
        "gitignored local scratch (repository hard rule)",
    ),
    (".codegraph", "gitignored per-developer CodeGraph index"),
    ("target", "cargo build output"),
];

/// Nested directory names that are build caches, never source.
const SKIPPED_DIR_NAMES: &[(&str, &str)] = &[(
    "__pycache__",
    "gitignored Python bytecode cache written when Python tests run",
)];

/// The floor of files scanned: the tree holds more than 4000 files and 1809
/// tracked `.rs` files, so a walk that drifted (a wrong root, a skip that
/// swallowed `src/`) fails instead of passing on an empty tree.
const MIN_FILES_SCANNED: usize = 1500;

/// Shared path constants for files appearing in multiple tables below.
const PG_ARCHIVE_PURGE_FILE: &str =
    "crates/ai-memory-store-postgres/src/postgres/archive_purge_9945.rs";
const PG_PUBKEY_HISTORY_FILE: &str =
    "crates/ai-memory-store-postgres/src/postgres/pubkey_history.rs";
const PG_INBOX_TESTS_FILE: &str = "crates/ai-memory-store-postgres/src/postgres_inbox_tests.rs";

/// Every permitted site: (path, exact token count, reason).
const ALLOWED: &[(&str, usize, &str)] = &[
    (
        "crates/ai-memory-http/src/archive.rs",
        1,
        "the ONLY production caller: the admin HTTP purge with an explicit AllRows bound",
    ),
    (
        "crates/ai-memory-sal/src/traits/archive_portability.rs",
        2,
        "archive_purge doc link and the archive_purge_all trait method",
    ),
    (
        "crates/ai-memory-sal/src/traits.rs",
        1,
        "retention_purge doc link",
    ),
    (
        "src/store/mod_tests/trait_defaults_core_tests.rs",
        1,
        "the trait-default refusal unit test",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/memory_store_impl.rs",
        1,
        "the PostgresStore trait impl",
    ),
    (
        PG_ARCHIVE_PURGE_FILE,
        2,
        "module docs of the gated pg helper",
    ),
    (
        "crates/ai-memory-store-sqlite/src/sqlite/trait_impl.rs",
        1,
        "the SqliteStore trait impl",
    ),
    (
        "crates/ai-memory-store-sqlite/src/sqlite/quarantine_archive.rs",
        1,
        "doc link on SqliteStore::archive_purge_bounded",
    ),
    (
        "crates/ai-memory-store-sqlite/src/sqlite/sqlite_tests/federation_and_archive_tests.rs",
        2,
        "the SqliteStore unit test",
    ),
    (
        "tests/it_pg_pool_core/archive_purge_unset_bound_9945.rs",
        2,
        "the explicit purge-all behaviour cell and its module doc",
    ),
    (
        "tests/it_pg_pool_parity/parity_x7_archive_contract.rs",
        2,
        "Campaign X7 archive contract parity test",
    ),
    (
        "tests/it_pg_pool_core/patch5_w2e_signed_writes_nhi_pg_10830.rs",
        1,
        "Wave 2E S3-P1-2 PG archive_purge_all audit verification test (#10830)",
    ),
    (
        "changelog.d/9945.fixed.md",
        1,
        "the changelog entry of #9945",
    ),
];

/// Test files that mention `paste!` / `paste::` only inside doc comments or
/// string-literal scanner test fixtures (never invoking the proc-macro).
const PASTE_DOC_OR_FIXTURE_ONLY: &[(&str, &str)] = &[
    (
        "tests/it_pg_residual/federation_pull_read_sites_10037.rs",
        "module doc comment referencing `paste!`",
    ),
    (
        "tests/it_pg_residual/process_start_census_10176.rs",
        "string-literal scanner test fixture for pasted identifiers",
    ),
    (
        "tests/it_pg_residual/test_child_spawner_isolation_10176.rs",
        "string-literal scanner test fixture for pasted attributes",
    ),
];

/// Every proc-macro crate in the tree: (Cargo.toml path, reason).
const PROC_MACRO_CRATES: &[(&str, &str)] = &[
    (
        "vendor/paste/Cargo.toml",
        "the vendored paste crate (#2050)",
    ),
    (
        "vendor/paste/tests/macros/Cargo.toml",
        "the vendored paste crate's own test fixture",
    ),
];

/// The vendored paste crate's directory: the only place it is invoked.
const PASTE_HOME: &str = "vendor/paste/";

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Count `needle` in `hay` at identifier boundaries. Linear in `hay`.
fn count_ident(hay: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || hay.len() < needle.len() {
        return 0;
    }
    let mut n = 0;
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            let before_ok = i == 0 || !is_ident_byte(hay[i - 1]);
            let end = i + needle.len();
            let after_ok = end == hay.len() || !is_ident_byte(hay[end]);
            if before_ok && after_ok {
                n += 1;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    n
}

/// A `paste` macro invocation or path: `paste!`, `paste ::`, `crate paste`.
fn invokes_paste(hay: &[u8]) -> bool {
    let needle = b"paste";
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle
            && (i == 0 || !is_ident_byte(hay[i - 1]))
            && hay.get(i + needle.len()).is_none_or(|b| !is_ident_byte(*b))
        {
            let rest = &hay[i + needle.len()..];
            let next = rest.iter().find(|b| !b.is_ascii_whitespace());
            if matches!(next, Some(b'!')) || rest.trim_ascii_start().starts_with(b"::") {
                return true;
            }
            let head = hay[..i].trim_ascii_end();
            if head.ends_with(b"crate") {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every regular file under the root (minus the skipped root entries), as
/// `/`-separated relative paths. A symlink fails the walk: following it could
/// loop or leave the tree, and skipping it could hide a site.
fn walk() -> Vec<(String, PathBuf)> {
    let base = root();
    let mut out = Vec::new();
    let mut stack = vec![base.clone()];
    while let Some(dir) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap_or_else(|e| panic!("dir entry in {}: {e}", dir.display()));
            let path = entry.path();
            let rel = path
                .strip_prefix(&base)
                .expect("walk stays under the root")
                .to_string_lossy()
                .replace('\\', "/");
            if dir == base && SKIPPED_ROOT_ENTRIES.iter().any(|(name, _)| *name == rel) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path)
                .unwrap_or_else(|e| panic!("lstat {}: {e}", path.display()));
            let kind = meta.file_type();
            assert!(
                !kind.is_symlink(),
                "{rel}: a symlink in the source tree; list it with a reason or remove it"
            );
            if kind.is_dir() {
                let dir_name = path.file_name().and_then(|n| n.to_str());
                if dir_name.is_some_and(|n| SKIPPED_DIR_NAMES.iter().any(|(skip, _)| *skip == n)) {
                    continue;
                }
                stack.push(path);
            } else if kind.is_file() {
                out.push((rel, path));
            }
        }
    }
    out.sort();
    out
}

/// `relative path -> token count` for every file that names [`NAME`].
fn census() -> (BTreeMap<String, usize>, usize) {
    let files = walk();
    let mut hits = BTreeMap::new();
    for (rel, path) in &files {
        if rel == SELF_PATH {
            continue;
        }
        let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let n = count_ident(&bytes, NAME.as_bytes());
        if n > 0 {
            hits.insert(rel.clone(), n);
        }
    }
    (hits, files.len())
}

#[test]
fn purge_all_is_named_only_at_allowlisted_sites_9945() {
    let (hits, scanned) = census();
    assert!(
        scanned >= MIN_FILES_SCANNED,
        "scanned {scanned} files, floor {MIN_FILES_SCANNED}: the walk drifted"
    );
    let allowed: BTreeMap<String, usize> = ALLOWED
        .iter()
        .map(|(path, n, _)| ((*path).to_string(), *n))
        .collect();
    let mut problems = Vec::new();
    for (path, n) in &hits {
        match allowed.get(path) {
            None => problems.push(format!(
                "{path}: names `{NAME}` {n} time(s) and is not an allowlisted site"
            )),
            Some(want) if want != n => problems.push(format!(
                "{path}: names `{NAME}` {n} time(s), allowlisted {want}"
            )),
            Some(_) => {}
        }
    }
    for (path, want) in &allowed {
        if !hits.contains_key(path) {
            problems.push(format!(
                "{path}: allowlisted {want} site(s), found 0 (stale row: remove it)"
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "#10009: the store-wide archive purge-all is reachable from a site \
         nobody reviewed:\n  {}",
        problems.join("\n  ")
    );
}

#[test]
fn paste_is_invoked_nowhere_outside_its_vendor_dir_9945() {
    let mut proc_macro = Vec::new();
    let mut paste_users = Vec::new();
    for (rel, path) in walk() {
        if rel == SELF_PATH {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        if rel.ends_with("Cargo.toml") {
            let text = String::from_utf8_lossy(&bytes);
            if text
                .lines()
                .any(|l| l.split('#').next().unwrap_or("").replace(' ', "") == "proc-macro=true")
            {
                proc_macro.push(rel.clone());
            }
        }
        // Any case: a `#[path]` attribute can name a `.RS` file as a module.
        let is_rust = Path::new(&rel)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
        if is_rust
            && !rel.starts_with(PASTE_HOME)
            && !PASTE_DOC_OR_FIXTURE_ONLY.iter().any(|(p, _)| *p == rel)
            && invokes_paste(&bytes)
        {
            paste_users.push(rel);
        }
    }
    proc_macro.sort();
    let want: Vec<String> = PROC_MACRO_CRATES
        .iter()
        .map(|(p, _)| (*p).to_string())
        .collect();
    assert_eq!(
        proc_macro, want,
        "#10009: the proc-macro crates of the tree changed; a macro can join \
         identifier fragments into `{NAME}`, so review it against this ratchet"
    );
    assert!(
        paste_users.is_empty(),
        "#10009: `paste` is invoked outside {PASTE_HOME}; it can join \
         identifier fragments into `{NAME}`: {paste_users:?}"
    );
}

/// The matcher counts every call form and no longer or shorter identifier.
#[test]
fn matcher_counts_every_form_and_only_the_identifier_9945() {
    let table: &[(&str, usize)] = &[
        ("app.store.archive_purge_all(&admin).await", 1),
        (
            "crate::store::MemoryStore::archive_purge_all(&*app.store, admin)",
            1,
        ),
        ("<dyn MemoryStore>::archive_purge_all", 1),
        ("let wipe = MemoryStore::archive_purge_all;", 1),
        (
            "use crate::store::MemoryStore::archive_purge_all as wipe;",
            1,
        ),
        ("s.r#archive_purge_all(&c)", 1),
        ("store\n    .archive_purge_all(\n&c)", 1),
        ("archive_purge_all", 1),
        ("archive_purge_all archive_purge_all", 2),
        ("\"archive_purge_all\"", 1),
        ("archive_purge_allowed(&c)", 0),
        ("my_archive_purge_all(&c)", 0),
        ("archive_purge_al(&c)", 0),
        ("archive_purge(&c, days)", 0),
        ("ARCHIVE_PURGE_ALL", 0),
        ("", 0),
    ];
    for (src, want) in table {
        assert_eq!(
            count_ident(src.as_bytes(), NAME.as_bytes()),
            *want,
            "{src:?}"
        );
    }
    let paste_table: &[(&str, bool)] = &[
        ("paste::paste! { [<archive_purge _all>] }", true),
        ("paste ! { x }", true),
        ("use paste::paste as p;", true),
        ("extern crate paste as p;", true),
        ("// copy/paste from docs", false),
        ("a paste error", false),
        ("copypaste!()", false),
    ];
    for (src, want) in paste_table {
        assert_eq!(invokes_paste(src.as_bytes()), *want, "{src:?}");
    }
}

/// The scan is linear: a 4 MiB input near-miss on every byte finishes fast.
#[test]
fn matcher_is_linear_on_a_large_input_9945() {
    const SIZE: usize = 4 * 1024 * 1024;
    const CEILING: std::time::Duration = std::time::Duration::from_secs(5);
    let mut hay = b"archive_purge_al".repeat(SIZE / 16);
    hay.extend_from_slice(b" archive_purge_all");
    let started = std::time::Instant::now();
    assert_eq!(count_ident(&hay, NAME.as_bytes()), 1);
    assert!(!invokes_paste(&hay));
    assert!(
        started.elapsed() < CEILING,
        "scan of {SIZE} bytes took {:?}",
        started.elapsed()
    );
}

#[test]
fn every_skip_and_allow_row_has_a_reason_9945() {
    for (name, why) in SKIPPED_ROOT_ENTRIES {
        assert!(!why.trim().is_empty(), "{name}: no reason");
        assert!(!name.contains('/'), "{name}: skips are root entries only");
    }
    for (name, why) in SKIPPED_DIR_NAMES {
        assert!(!why.trim().is_empty(), "{name}: no reason");
        assert!(!name.contains('/'), "{name}: skipped dir names only");
    }
    for (path, n, why) in ALLOWED {
        assert!(*n > 0, "{path}: a zero row is a stale row");
        assert!(!why.trim().is_empty(), "{path}: no reason");
        assert!(
            Path::new(&root().join(path)).is_file(),
            "{path}: not a file"
        );
    }
}

// ---------------------------------------------------------------------------
// #10380 — the statement ratchet: every archive purge statement, any name.
// ---------------------------------------------------------------------------

/// The archive table the statement ratchet guards.
const ARCHIVE_TABLE: &[u8] = b"archived_memories";

/// Longest statement tail read after a target while looking for its bound,
/// and longest `/* */` comment skipped between keywords, in bytes. A bound
/// further away than this is not seen, so the statement counts as unbounded
/// (fail closed).
const STATEMENT_SCAN_MAX: usize = 512;

/// Most targets read from one `TRUNCATE` or `DROP` list.
const TARGET_LIST_MAX: usize = 64;

/// Predicate words that bound no row: `WHERE TRUE`, `WHERE NOT FALSE`, ...
const NON_BOUND_PREDICATE_WORDS: &[&[u8]] = &[b"TRUE", b"FALSE", b"NOT", b"NULL", b"EXISTS"];

/// Rust items whose name keys a site: the last one before it encloses it.
const ITEM_KEYWORDS: &[&[u8]] = &[b"fn", b"const", b"static"];

/// The key of a site outside a `.rs` file.
const NO_SYMBOL: &str = "-";

/// Every permitted archive purge statement: (path, enclosing item, exact
/// count, reason). Written out by hand from the tree at the #10380 head. The
/// count is the number of statements the scan finds under that key; one
/// source line can hold two.
const ALLOWED_PURGE_SITES: &[(&str, &str, usize, &str)] = &[
    // --- The two permitted archive purges: the explicit operator order. ---
    (
        "crates/ai-memory-store-sqlite/src/storage/archive_purge_export.rs",
        "purge_archive_matching",
        1,
        "SQLite purge primitive; the all-rows predicate comes only from ArchivePurgeBound::AllRows (#9945)",
    ),
    (
        PG_ARCHIVE_PURGE_FILE,
        "archive_purge_bounded",
        1,
        "PostgreSQL purge; the unpredicated arm is ArchivePurgeBound::AllRows, the explicit admin purge (#9945)",
    ),
    // --- Prose: a doc comment, a comment or a document, never executed. ---
    (
        PG_ARCHIVE_PURGE_FILE,
        NO_SYMBOL,
        1,
        "module doc describing the #9945 defect",
    ),
    (
        "tests/it_pg_pool_core/archive_purge_unset_bound_9945.rs",
        NO_SYMBOL,
        1,
        "module doc describing the #9945 defect",
    ),
    (
        "docs/kg-backend-fallback.md",
        NO_SYMBOL,
        1,
        "prose naming DROP SCHEMA as an orphan cause",
    ),
    (
        "docs/reviews/gpt6-astra-20260905-evidence/issues-coverage.csv",
        NO_SYMBOL,
        1,
        "issue title text (#1785)",
    ),
    (
        "docs/superpowers/handoff/2026-09-03-codex-conductor-handoff.md",
        NO_SYMBOL,
        1,
        "prose on per-run scratch test databases",
    ),
    (
        "docs/v0.7.0/test-campaign-2026-05-18-dogfood/a2a-non-corpus-round1.md",
        NO_SYMBOL,
        1,
        "campaign notes on a scratch test database",
    ),
    (
        "tests/common/pg_isolate.rs",
        "RETRY_PAUSE",
        1,
        "doc comment on scratch database drop retries",
    ),
    (
        "tests/common/postgres_env.rs",
        NO_SYMBOL,
        1,
        "module doc on the per-test schema cleanup",
    ),
    (
        "tests/common/postgres_env.rs",
        "schema_name",
        1,
        "doc comment on the per-test schema cleanup",
    ),
    (
        "tests/it_pg_pool_kg_engine/kg_age_orphan_graph_3883.rs",
        "heal_the_graph",
        2,
        "comment and orphaned AGE graph schema drop",
    ),
    (
        "tests/it_pg_pool_kg_engine/pg_age_schema_placement_3055.rs",
        "drop_extension_age_cascade_spares_public_app_data_3055",
        1,
        "comment on the ag_catalog data-loss vector",
    ),
    (
        "tests/it_pg_pool_core/postgres_ladder_replay.rs",
        "SCRATCH_PREFIX",
        1,
        "doc comment on the scratch database sweep",
    ),
    // --- CI and ops: scratch databases, or an operator reinit behind a confirmation. ---
    (
        ".github/workflows/c8-precheck.yml",
        NO_SYMBOL,
        1,
        "CI workflow check on scratch database cleanup",
    ),
    (
        ".github/workflows/cert-postgres-age.yml",
        NO_SYMBOL,
        3,
        "two comments and the drop of the job's own scratch federation database",
    ),
    (
        ".github/workflows/ci.yml",
        NO_SYMBOL,
        3,
        "two comments and the drop of the job's own scratch federation database",
    ),
    (
        ".github/workflows/postgres-ignored.yml",
        NO_SYMBOL,
        1,
        "drop of the job's own scratch federation database",
    ),
    (
        "docs/ci/PG-ISOLATION.md",
        NO_SYMBOL,
        1,
        "CI documentation on scratch database drop",
    ),
    (
        "benchmarks/swarm_bench/run_swarm_bench.py",
        NO_SYMBOL,
        1,
        "SWARM-BENCH harness: drops the ephemeral per-run scratch database it minted (#10646 G-10)",
    ),
    (
        "benchmarks/v1.0.0-ga/common.py",
        NO_SYMBOL,
        1,
        "v1.0.0 GA benchmark harness: drops only ephemeral ai_memory_bench_* scratch databases it minted (#10728)",
    ),
    (
        "benchmarks/v1.0.0-ga/tests/test_bench_v100_harness.py",
        NO_SYMBOL,
        1,
        "unit tests of benchmarks/v1.0.0-ga/common.py: mocked DROP DATABASE assertion on KeyboardInterrupt cleanup (#10728)",
    ),
    (
        "deploy/do-v100/tests/test_p2_3_to_5_swarm_boid_chaos.py",
        NO_SYMBOL,
        2,
        "Phase 2 DO cloud DR parity harness: drops its own ephemeral ai_memory_dr_verify scratch database (#10687)",
    ),
    (
        "infra/lan-parity-test/run-parity-tests.py",
        NO_SYMBOL,
        4,
        "parity harness: comments and ordinary drops of its own ephemeral databases (#7086)",
    ),
    (
        "scripts/postgres-droplet-reinit.sh",
        NO_SYMBOL,
        6,
        "operator reinit script; the drop needs interactive confirmation or --yes (#1785)",
    ),
    (
        "scripts/ci/impact/build_index.py",
        NO_SYMBOL,
        1,
        "rebuilds the tables of its own impact index database, never a memory store",
    ),
    (
        "scripts/test/pg_isolated_binary.py",
        NO_SYMBOL,
        5,
        "CI per-binary isolation: drops the scratch databases it minted",
    ),
    (
        "scripts/test/test_run_parity_tests_7086.py",
        NO_SYMBOL,
        4,
        "unit tests of run-parity-tests.py: mocked SQL drop assertions (#7086)",
    ),
    (
        "scripts/ci/tests/test_pg_isolated_binary.py",
        NO_SYMBOL,
        18,
        "tests of the isolation wrapper: recorded SQL assertions and fixture drops",
    ),
    (
        "scripts/ci/tests/test_pg_isolated_binary_hygiene_6983.py",
        NO_SYMBOL,
        23,
        "tests of PG isolation hygiene: recorded SQL assertions and fixture drops (#6983)",
    ),
    (
        "scripts/ci/tests/test_pg_workflows_fed_label_8174.py",
        NO_SYMBOL,
        2,
        "workflow fixture strings for PG federation jobs (#8174)",
    ),
    (
        "scripts/test/test_check_shared_test_db_refs_7031.py",
        NO_SYMBOL,
        5,
        "tests of shared-test-db reference checker (#7031)",
    ),
    (
        "scripts/test/test_ci_tier_password_check_6181.py",
        NO_SYMBOL,
        1,
        "fixture string for tier password check (#6181)",
    ),
    (
        "scripts/test/test_postgres_droplet_reinit.py",
        NO_SYMBOL,
        1,
        "test fixture for droplet reinit script",
    ),
    (
        "scripts/test/test_tier_credential_8187.py",
        NO_SYMBOL,
        1,
        "test fixture for tier credential wrapper (#8187)",
    ),
    (
        "scripts/ci/tests/test_check_pg_isolate_invariants.py",
        NO_SYMBOL,
        1,
        "fixture string fed to the invariant checker",
    ),
    // --- PgTestPool (#10749 Phase 2.3): throwaway slot database reset/drop. ---
    (
        "scripts/ci/pg_pool_bootstrap.py",
        NO_SYMBOL,
        4,
        "PgTestPool CI bootstrap/teardown for throwaway slot databases (#10749)",
    ),
    (
        "scripts/ci/pg_pool_slot_exec.py",
        NO_SYMBOL,
        2,
        "PgTestPool nextest slot wrapper fast TRUNCATE reset on throwaway slot DB (#10749)",
    ),
    (
        "scripts/ci/tests/test_pg_pool_bootstrap.py",
        NO_SYMBOL,
        4,
        "unit test fixtures for PgTestPool bootstrap SQL (#10749)",
    ),
    (
        "crates/ai-memory-test-support/src/pg_test_pool.rs",
        NO_SYMBOL,
        2,
        "module docs describing PgTestPool throwaway slot reset and DROP DATABASE (#10749)",
    ),
    (
        "crates/ai-memory-test-support/src/pg_test_pool.rs",
        "CLONE_RETRY_BASE_DELAY",
        1,
        "doc comment on PgTestPool fast TRUNCATE reset (#10749)",
    ),
    (
        "crates/ai-memory-test-support/src/pg_test_pool.rs",
        "FAST_SLOT_RESET_SQL",
        3,
        "PgTestPool throwaway slot database TRUNCATE + AGE graph reset SQL (#10749)",
    ),
    (
        "crates/ai-memory-test-support/src/pg_test_pool.rs",
        "acquire_ddl_isolated",
        1,
        "PgTestPool DDL-isolated throwaway clone DROP DATABASE cleanup (#10749)",
    ),
    (
        "crates/ai-memory-test-support/src/pg_test_pool.rs",
        "drop",
        1,
        "PgTestPool DDL-isolated throwaway clone DROP DATABASE on Drop (#10749)",
    ),
    (
        "crates/ai-memory-test-support/src/pg_test_pool.rs",
        "drop_database_force_async",
        1,
        "PgTestPool throwaway clone DROP DATABASE WITH (FORCE) helper (#10749)",
    ),
    (
        "tests/it_pg_pool_core/pg_test_pool_isolation_10749.rs",
        "pg_pool_ddl_isolated_clones_and_drops_on_drop",
        1,
        "test asserting DDL-isolated throwaway clone is dropped on guard drop (#10749)",
    ),
    // --- Tests: drops of a scratch database, schema or table the test made. ---
    (
        "src/cli/doctor.rs",
        "storage_section_is_critical_when_a_core_relation_was_lost",
        1,
        "test drops a relation in its own temp database to prove doctor flags it",
    ),
    (
        "src/failure_hook_tests/scenarios.rs",
        "fault_pg_cleanup",
        1,
        "test cleanup drops its own scratch PG database",
    ),
    (
        "crates/ai-memory-engine/src/portability/import_lineage_rebind_10027_tests.rs",
        "unreadable_prior_state_source_is_refused_10027",
        1,
        "test drops table in its own temp database to force probe error (#10027)",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/delete_link_owner_9466_tests.rs",
        "drop",
        1,
        "test guard drops its own scratch database (#9466)",
    ),
    (
        PG_PUBKEY_HISTORY_FILE,
        "append_pubkey_version_tx_flat_only_same_key_returns_backfill_unchanged_10231",
        1,
        "test drops table in its own scratch database (#10231)",
    ),
    (
        PG_PUBKEY_HISTORY_FILE,
        "append_pubkey_version_tx_same_key_decided_by_authorize_layer_10109",
        1,
        "test drops table in its own scratch database (#10109)",
    ),
    (
        PG_PUBKEY_HISTORY_FILE,
        "history_write_gate_does_not_reacquire_exhausted_pool_3464",
        1,
        "test drops table in its own scratch database (#3464)",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/tests_part3.rs",
        "live_schema_stamp_zero_corroboration_probe_is_valid_sql_2564",
        1,
        "test drops its own scratch schema",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/bootstrap_ddl.rs",
        "a_schema_scoped_connect_creates_its_own_relations_3520",
        1,
        "test drops its own scratch schema",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/pgvector_preflight_tests_3264.rs",
        "database_name_is_escaped_before_it_reaches_an_operator",
        1,
        "hostile string fixture for an escaping test, never executed",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/tx_retry.rs",
        "drop_scratch",
        1,
        "cfg(test) cleanup of per-run uuid scratch tables",
    ),
    (
        PG_INBOX_TESTS_FILE,
        "create",
        1,
        "test fixture: replaces its own scratch database",
    ),
    (
        PG_INBOX_TESTS_FILE,
        "destroy",
        1,
        "test fixture: drops its own scratch database",
    ),
    (
        "tests/common/pg_barrier.rs",
        "drop_scratch_blocking",
        1,
        "test helper: drops its own scratch database",
    ),
    (
        "tests/common/pg_barrier.rs",
        "sweep_stale_scratch_dbs",
        1,
        "test helper: sweeps stale scratch databases by prefix",
    ),
    (
        "tests/common/pg_isolate.rs",
        "drop_database_blocking",
        1,
        "test helper: drops its own scratch database",
    ),
    (
        "tests/common/pg_isolate.rs",
        "sweep_run_stale",
        1,
        "test helper: sweeps stale scratch databases by run prefix",
    ),
    (
        "tests/common/postgres_env.rs",
        "SCHEMA_DROP_LOCK_TIMEOUT",
        1,
        "doc comment on bounded per-test schema drop",
    ),
    (
        "tests/common/postgres_env.rs",
        "drop",
        1,
        "per-test schema cleanup guard",
    ),
    (
        "tests/common/postgres_env.rs",
        "drop_schema_bounded",
        3,
        "per-test schema cleanup helper: bounded drop and error text",
    ),
    (
        "tests/common/postgres_env.rs",
        "new",
        2,
        "per-test scratch schema setup cleanup",
    ),
    (
        "tests/common/postgres_env.rs",
        "quota_tablespace",
        1,
        "per-test scratch schema cleanup",
    ),
    (
        "tests/it_pg_pool_kg_engine/curator_owner_scope_partition_8758_pg.rs",
        "drop",
        1,
        "test guard drops its own scratch database (#8758)",
    ),
    (
        "tests/it_pg_pool_kg_engine/curator_owner_scope_partition_8758_pg.rs",
        "drop_db",
        1,
        "test helper drops its own scratch database (#8758)",
    ),
    (
        "tests/it_pg_pool_protocol/doctor_over_depth_4715.rs",
        "drop",
        1,
        "test guard drops its own scratch database",
    ),
    (
        "tests/it_pg_pool_core/embedding_dim_migration.rs",
        "reset_schema",
        1,
        "test resets its own scratch schema",
    ),
    (
        "tests/it_pg_pool_core/embedding_dim_no_null_9933.rs",
        "reset_schema",
        1,
        "test resets its own scratch schema (#9933)",
    ),
    (
        "tests/it_pg_pool_core/std2_self_protection_pg_10830.rs",
        "create",
        1,
        "test drops its own scratch database before creating it (#10830)",
    ),
    (
        "tests/it_pg_pool_core/std2_self_protection_pg_10830.rs",
        "destroy",
        1,
        "test cleans up its own scratch database (#10830)",
    ),
    (
        "tests/it_pg_pool_core/embedding_dim_no_null_9952.rs",
        "reset_schema",
        1,
        "test resets its own scratch schema (#9952)",
    ),
    (
        "tests/it_pg_residual/enforce_identity_funnel_9341.rs",
        "BODY_READ_TIMEOUT",
        1,
        "comment on test fixture cleanup (#9341)",
    ),
    (
        "tests/it_sqlite_federation/erasure_cold_tier_2064.rs",
        "row_probe_error_skips_bundle_instead_of_classifying_it_as_rowless",
        1,
        "test drops the table in its own temp database to force a probe error",
    ),
    (
        "tests/it_pg_pool_federation/federation_delete_wins_8744.rs",
        "drop",
        2,
        "test guard drops its own scratch database (#8744)",
    ),
    (
        "tests/it_pg_pool_federation/federation_nonce_claims_9192.rs",
        "break_store",
        1,
        "test drops nonce table in its own temp database (#9192)",
    ),
    (
        "tests/it_sqlite_federation/federation_nonce_claims_ladder_9187.rs",
        "federation_nonce_claims_ladders_below_v103_and_rerun_is_idempotent",
        1,
        "test drops nonce table in its own temp database (#9187)",
    ),
    (
        "tests/it_pg_residual/governance_agent_id_forms_8760.rs",
        "drop",
        1,
        "test guard drops its own scratch database (#8760)",
    ),
    (
        "tests/it_pg_residual/governance_agent_id_forms_8760.rs",
        "drop_db",
        1,
        "test helper drops its own scratch database (#8760)",
    ),
    (
        "tests/it_pg_residual/identity_lineage_succession.rs",
        "v97_cutover_scenario",
        1,
        "test drops its own scratch schema",
    ),
    (
        "tests/it_pg_pool_kg_engine/issue_1213_atttypmod_age_schema_scope.rs",
        "cleanup",
        3,
        "test cleanup of its own scratch schemas and tables",
    ),
    (
        "tests/it_pg_pool_kg_engine/kg_age_fallback.rs",
        "restore_age_extension",
        1,
        "test drops the AGE graph schema it orphaned",
    ),
    (
        "tests/it_sqlite_auth_identity/identity_replay_sqlite.rs",
        "cache_hit_with_a_lost_row_is_a_replay_9192",
        1,
        "test drops replay table in its own temp database (#9192)",
    ),
    (
        "tests/it_sqlite_auth_identity/identity_replay_sqlite.rs",
        "store_outage_is_unavailable_for_cached_and_new_nonces_9192",
        1,
        "test drops replay table in its own temp database (#9192)",
    ),
    (
        "tests/it_pg_pool_kg_engine/lineage_schema_masks_loss_3172.rs",
        "postgres_connect_refuses_when_agent_lineage_regressed",
        3,
        "test empties a lineage table and drops its own scratch schema",
    ),
    (
        "tests/it_sqlite_core/migration_core_relation_empty_corpus_3113.rs",
        "enforced_posture_never_bricks_an_empty_corpus",
        2,
        "test drops core relations in its own temp database",
    ),
    (
        "tests/it_sqlite_core/migration_core_relation_integrity_3113.rs",
        "populated_db_missing",
        1,
        "test drops a core relation in its own temp database",
    ),
    (
        "tests/it_pg_residual/migration_guard_trigger_rebuild_8341.rs",
        "scanner_flags_every_guard_breaking_form_8341",
        2,
        "migration-scanner fixture strings, never executed",
    ),
    (
        "tests/it_sqlite_ratchets/no_truncating_write_ratchet_10257.rs",
        "g",
        1,
        "fixture string in ratchet test (#10257)",
    ),
    (
        "tests/it_pg_pool_kg_engine/pg_age_schema_placement_3055.rs",
        "after_connect_demotes_ag_catalog_so_creates_land_in_public_3055",
        4,
        "test drops its own probe tables",
    ),
    (
        "tests/it_pg_pool_kg_engine/pg_age_schema_placement_3055.rs",
        "creates_land_in_public_not_user_schema_3055",
        3,
        "test drops its own probe tables and role schema",
    ),
    (
        "tests/it_pg_pool_kg_engine/pg_age_schema_placement_3055.rs",
        "relocation_guard_moves_and_is_idempotent_3055",
        4,
        "test drops its own probe tables",
    ),
    (
        "tests/it_pg_pool_kg_engine/pg_age_search_path_schema_isolation_7101.rs",
        "cleanup",
        1,
        "test cleanup drops its own scratch schema (#7101)",
    ),
    (
        "tests/it_pg_pool_kg_engine/pg_age_search_path_schema_isolation_7101.rs",
        "drop",
        1,
        "test guard drops its own scratch schema (#7101)",
    ),
    (
        "tests/it_pg_pool_core/pg_blocking_ddl_boot_brick_2614.rs",
        "a_blocking_ddl_arm_refuses_bounded_under_contention_then_recovers_2614",
        2,
        "test drops its own scratch database",
    ),
    (
        "tests/it_pg_pool_core/pg_bootstrap_lock_no_snapshot_pin_3519.rs",
        "concurrent_boots_on_a_fresh_database_do_not_deadlock_the_ladder_3519",
        2,
        "test drops its own scratch database",
    ),
    (
        "tests/it_pg_pool_core/pg_cold_connect_barrier_4336.rs",
        "drop_fixture_dbs_blocking",
        1,
        "test helper drops its own fixture databases (#4336)",
    ),
    (
        "tests/it_pg_pool_core/pg_cold_connect_barrier_4336.rs",
        "sweep_cycle_4489",
        2,
        "test drops its own scratch databases (#4489)",
    ),
    (
        "tests/it_pg_residual/pg_native_backup_restore_10021.rs",
        "non_empty_target_is_refused_for_every_table_10021",
        1,
        "test drops/truncates in its own scratch database (#10021)",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/native_backup_10830_tests.rs",
        "native_backup_restore_768d_roundtrip_and_384d_mismatch_refusal_10830",
        1,
        "test drops its own scratch databases (#10830)",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/row_attest_pg_tests.rs",
        "pg_row_attestations_arm_guard_write_and_verify_10830",
        1,
        "test drops its own scratch schema (#10830)",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/row_attest_pg_tests.rs",
        "pg_update_and_delete_cascade_recall_observations_verify_clean_10830",
        1,
        "test drops its own scratch schema (#10830)",
    ),
    (
        "crates/ai-memory-store-postgres/src/postgres/row_attest_pg_tests.rs",
        "pg_row_attestations_all_tables_and_zero_row_guard_10830",
        1,
        "test drops its own scratch schema (#10830)",
    ),
    (
        "tests/it_pg_pool_kg_engine/pg_promote_atomic_8890_4034.rs",
        "drop",
        1,
        "test guard drops its own scratch database (#8890)",
    ),
    (
        "tests/it_pg_pool_kg_engine/pg_promote_atomic_8890_4034.rs",
        "drop_db",
        1,
        "test helper drops its own scratch database (#8890)",
    ),
    (
        "tests/it_pg_pool_core/pg_schema_guard_lifetime_5035.rs",
        "create",
        1,
        "test fixture replaces its own scratch database (#5035)",
    ),
    (
        "tests/it_pg_pool_core/pg_schema_guard_lifetime_5035.rs",
        "destroy",
        1,
        "test fixture drops its own scratch database (#5035)",
    ),
    (
        "tests/it_pg_residual/postgres_env_cleanup_7031_n1.rs",
        NO_SYMBOL,
        2,
        "module doc on scratch schema cleanup (#7031)",
    ),
    (
        "tests/it_pg_residual/postgres_env_cleanup_7031_n1.rs",
        "cleanup_7031_n1_a_held_transaction_makes_the_drop_wait_then_it_completes",
        2,
        "test verifies bounded schema drop (#7031)",
    ),
    (
        "tests/it_pg_pool_core/postgres_ladder_replay.rs",
        "create",
        1,
        "test fixture: replaces its own scratch database",
    ),
    (
        "tests/it_pg_pool_core/postgres_ladder_replay.rs",
        "destroy",
        1,
        "test fixture: drops its own scratch database",
    ),
    (
        "tests/it_pg_pool_core/postgres_ladder_replay.rs",
        "federation_nonce_claims_ladders_from_v101_and_rerun_is_idempotent",
        2,
        "test drops nonce table in its own scratch database (#9187)",
    ),
    (
        "tests/it_pg_pool_core/postgres_ladder_replay.rs",
        "reap_stale_scratch_dbs",
        1,
        "test helper: sweeps stale scratch databases by prefix",
    ),
    (
        "tests/it_pg_pool_core/postgres_ladder_replay.rs",
        "rewind_to_version",
        2,
        "test rewinds its own scratch database: the drop and its error text",
    ),
    (
        "tests/it_pg_pool_core/pg_lock_order_4209_4210.rs",
        "drop_scratch_db",
        1,
        "test drops its own en_US.UTF-8 scratch database (#4459)",
    ),
    (
        "tests/it_pg_pool_core/postgres_memory_kind_backfill.rs",
        "migrate_v36_restores_memory_kind_column_and_backfills_legacy_rows",
        1,
        "test resets its own scratch schema",
    ),
    (
        "tests/it_pg_pool_core/postgres_schema_downgrade_guard_2445.rs",
        "create",
        1,
        "test fixture: replaces its own scratch database",
    ),
    (
        "tests/it_pg_pool_core/postgres_schema_downgrade_guard_2445.rs",
        "destroy",
        1,
        "test fixture: drops its own scratch database",
    ),
    (
        "tests/it_pg_pool_core/postgres_schema_version_poison_guard_2555.rs",
        "create",
        1,
        "test fixture: replaces its own scratch database",
    ),
    (
        "tests/it_pg_pool_core/postgres_schema_version_poison_guard_2555.rs",
        "destroy",
        1,
        "test fixture: drops its own scratch database",
    ),
    (
        "tests/it_pg_pool_federation/quarantine_operator_surface_2402.rs",
        "postgres_operator_quarantine_surface_parity_2402",
        1,
        "test drops its own scratch database",
    ),
    (
        "tests/it_pg_residual/row_attestations_10040.rs",
        "the_unmigrated_handle_refuses_every_attested_write_10091",
        1,
        "test drops table in its own temp database (#10091)",
    ),
    (
        "tests/it_pg_pool_kg_engine/age_cte_equivalence.rs",
        "drop_scratch_db_once",
        1,
        "test fixture: drops its own vanilla-PG scratch database",
    ),
    (
        "tests/it_pg_pool_core/embed_skip_upgrade_4078.rs",
        "drop_scratch_db_once",
        1,
        "test fixture: drops its own upgrade-pool scratch database",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PurgeKind {
    Delete,
    Truncate,
    DropTable,
    DropSchemaOrDatabase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Archive,
    Dynamic,
    Other,
}

/// One statement that can remove every archived row, at a byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PurgeSite {
    offset: usize,
    kind: PurgeKind,
}

/// A word boundary before `i`: start of input, a non-identifier byte, or a
/// `\n` / `\t` / `\r` escape inside a string literal.
fn boundary_before(hay: &[u8], i: usize) -> bool {
    if i == 0 || !is_ident_byte(hay[i - 1]) {
        return true;
    }
    i >= 2 && hay[i - 2] == b'\\' && matches!(hay[i - 1], b'n' | b't' | b'r')
}

/// `word` (ASCII, any case) at `i` with a boundary on both sides.
fn word_at(hay: &[u8], i: usize, word: &[u8]) -> bool {
    let end = i + word.len();
    end <= hay.len()
        && hay[i..end].eq_ignore_ascii_case(word)
        && boundary_before(hay, i)
        && hay.get(end).is_none_or(|b| !is_ident_byte(*b))
}

/// Skip SQL separators: whitespace, a `\`-newline continuation, a `\n` /
/// `\t` / `\r` escape and a `/* */` comment shorter than the scan limit.
fn skip_sep(hay: &[u8], mut i: usize) -> usize {
    loop {
        match hay.get(i) {
            Some(b) if b.is_ascii_whitespace() => i += 1,
            Some(b'\\') => match hay.get(i + 1) {
                Some(b'n' | b't' | b'r') => i += 2,
                Some(c) if c.is_ascii_whitespace() => i += 2,
                _ => return i,
            },
            Some(b'/') if hay.get(i + 1) == Some(&b'*') => {
                let window_end = (i + 2 + STATEMENT_SCAN_MAX).min(hay.len());
                match hay[i + 2..window_end].windows(2).position(|w| w == b"*/") {
                    Some(p) => i = i + 2 + p + 2,
                    None => return i,
                }
            }
            _ => return i,
        }
    }
}

/// After `word` and its separators, the next offset; `None` if `word` is not
/// at `i`.
fn after_word(hay: &[u8], i: usize, word: &[u8]) -> Option<usize> {
    word_at(hay, i, word).then(|| skip_sep(hay, i + word.len()))
}

/// Skip one identifier quote (`"`, `\"`, `` ` ``, `[`); the closing quote to
/// expect, if one was skipped.
fn open_quote(hay: &[u8], i: usize) -> (usize, Option<&'static [u8]>) {
    match hay.get(i) {
        Some(b'"') => (i + 1, Some(b"\"")),
        Some(b'`') => (i + 1, Some(b"`")),
        Some(b'\'') => (i + 1, Some(b"'")),
        Some(b'[') => (i + 1, Some(b"]")),
        Some(b'\\') if hay.get(i + 1) == Some(&b'"') => (i + 2, Some(b"\\\"")),
        _ => (i, None),
    }
}

/// Read one target: optional quotes, optional schema qualifiers. Anything
/// that is not an identifier is [`Target::Dynamic`].
fn parse_target(hay: &[u8], mut i: usize) -> (Target, usize) {
    loop {
        let (start, close) = open_quote(hay, i);
        let mut end = start;
        while end < hay.len() && is_ident_byte(hay[end]) {
            end += 1;
        }
        if end == start {
            // A target built at run time (a format placeholder, a shell or
            // printf variable, or a string closed for concatenation) cannot
            // be read here: fail closed. Any other byte (`(`, `;`, `.`) means
            // the keyword is not a statement (`.truncate(n)`).
            // A closed string counts only after a separator (`"TRUNCATE " +
            // t`); a bare word in quotes (`"truncate": true`) is not SQL. A
            // `{` is a placeholder only when a name or `}` follows it (`{t}`,
            // `{}`); `if truncate {` opens a Rust block.
            let concatenated = close.is_some() && i > 0 && hay[i - 1].is_ascii_whitespace();
            let placeholder = hay.get(start) == Some(&b'{')
                && hay
                    .get(start + 1)
                    .is_some_and(|b| is_ident_byte(*b) || *b == b'}');
            let dynamic =
                concatenated || placeholder || matches!(hay.get(start), Some(b'$' | b'%'));
            let target = if dynamic {
                Target::Dynamic
            } else {
                Target::Other
            };
            return (target, end);
        }
        let ident = &hay[start..end];
        let mut next = end;
        if let Some(close) = close {
            if hay[next..].starts_with(close) {
                next += close.len();
            } else {
                return (Target::Dynamic, next);
            }
        }
        if hay.get(next) == Some(&b'.') {
            i = next + 1;
            continue;
        }
        let target = if ident.eq_ignore_ascii_case(ARCHIVE_TABLE) {
            Target::Archive
        } else {
            Target::Other
        };
        return (target, next);
    }
}

/// Read a comma-separated target list: the first archive or dynamic target
/// decides it, and a list of only other tables is [`Target::Other`].
fn parse_target_list(hay: &[u8], mut i: usize) -> Target {
    for _ in 0..TARGET_LIST_MAX {
        let (target, end) = parse_target(hay, i);
        if target != Target::Other {
            return target;
        }
        let j = skip_sep(hay, end);
        if hay.get(j) != Some(&b',') {
            return Target::Other;
        }
        i = skip_sep(hay, j + 1);
    }
    // A list longer than the limit is not read to its end: fail closed.
    Target::Dynamic
}

/// Whether the statement tail from `i` bounds its rows: a `WHERE` before the
/// statement or the string literal ends, followed by a real predicate.
fn delete_is_bounded(hay: &[u8], i: usize) -> bool {
    let end = (i + STATEMENT_SCAN_MAX).min(hay.len());
    let mut k = i;
    while k < end {
        match hay[k] {
            b';' => return false,
            b'"' if k == 0 || hay[k - 1] != b'\\' => return false,
            b'w' | b'W' if word_at(hay, k, b"WHERE") => {
                return predicate_is_real(hay, skip_sep(hay, k + b"WHERE".len()));
            }
            _ => {}
        }
        k += 1;
    }
    false
}

/// A predicate bounds rows when it starts with a column name (optionally in
/// parentheses or quotes) and not a constant or a placeholder.
fn predicate_is_real(hay: &[u8], mut i: usize) -> bool {
    while hay.get(i) == Some(&b'(') {
        i = skip_sep(hay, i + 1);
    }
    let (start, _) = open_quote(hay, i);
    match hay.get(start) {
        Some(b) if b.is_ascii_alphabetic() || *b == b'_' => {
            let mut end = start;
            while end < hay.len() && is_ident_byte(hay[end]) {
                end += 1;
            }
            let word = &hay[start..end];
            !NON_BOUND_PREDICATE_WORDS
                .iter()
                .any(|w| word.eq_ignore_ascii_case(w))
        }
        _ => false,
    }
}

/// The purge kind of a statement starting at `i`, if it is one.
fn purge_at(hay: &[u8], i: usize) -> Option<PurgeKind> {
    if let Some(j) = after_word(hay, i, b"DELETE").and_then(|j| after_word(hay, j, b"FROM")) {
        let j = after_word(hay, j, b"ONLY").unwrap_or(j);
        let (target, end) = parse_target(hay, j);
        return (target != Target::Other && !delete_is_bounded(hay, end))
            .then_some(PurgeKind::Delete);
    }
    if let Some(j) = after_word(hay, i, b"DROP") {
        if let Some(k) = after_word(hay, j, b"TABLE") {
            let k = after_word(hay, k, b"IF")
                .and_then(|k| after_word(hay, k, b"EXISTS"))
                .unwrap_or(k);
            return (parse_target_list(hay, k) != Target::Other).then_some(PurgeKind::DropTable);
        }
        return (word_at(hay, j, b"SCHEMA") || word_at(hay, j, b"DATABASE"))
            .then_some(PurgeKind::DropSchemaOrDatabase);
    }
    let j = after_word(hay, i, b"TRUNCATE")?;
    let j = after_word(hay, j, b"TABLE").unwrap_or(j);
    let j = after_word(hay, j, b"ONLY").unwrap_or(j);
    (parse_target_list(hay, j) != Target::Other).then_some(PurgeKind::Truncate)
}

/// Every archive purge statement in `hay`. Each offset is examined once with
/// a bounded look-ahead, so the scan is linear in `hay`.
fn find_purge_sites(hay: &[u8]) -> Vec<PurgeSite> {
    (0..hay.len())
        .filter(|i| matches!(hay[*i], b'd' | b'D' | b't' | b'T'))
        .filter_map(|offset| purge_at(hay, offset).map(|kind| PurgeSite { offset, kind }))
        .collect()
}

/// `(offset, name)` of every `fn` / `const` / `static` item in Rust source.
fn rust_items(hay: &[u8]) -> Vec<(usize, String)> {
    let mut items = Vec::new();
    let mut i = 0;
    while i < hay.len() {
        // Skip `//` line comments (including `///` / `//!` doc comments) so
        // prose or doc-example items never mask the enclosing real symbol.
        if hay[i..].starts_with(b"//") {
            while i < hay.len() && hay[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let Some(kw) = ITEM_KEYWORDS.iter().find(|kw| {
            hay[i..].starts_with(kw)
                && (i == 0
                    || !(is_ident_byte(hay[i - 1]) || (*kw == b"static" && hay[i - 1] == b'\'')))
                && hay.get(i + kw.len()).is_some_and(u8::is_ascii_whitespace)
        }) else {
            i += 1;
            continue;
        };
        let mut j = i + kw.len();
        loop {
            while hay.get(j).is_some_and(u8::is_ascii_whitespace) {
                j += 1;
            }
            let start = j;
            while j < hay.len() && is_ident_byte(hay[j]) {
                j += 1;
            }
            match &hay[start..j] {
                b"mut" => {}
                b"" | b"fn" | b"unsafe" | b"async" | b"extern" => break,
                name => {
                    items.push((i, String::from_utf8_lossy(name).into_owned()));
                    break;
                }
            }
        }
        i += 1;
    }
    items
}

/// The name of the last item that starts before `offset`.
fn enclosing_item(items: &[(usize, String)], offset: usize) -> &str {
    items
        .iter()
        .rev()
        .find(|(at, _)| *at < offset)
        .map_or(NO_SYMBOL, |(_, name)| name.as_str())
}

/// The 1-based line of `offset`.
fn line_of(hay: &[u8], offset: usize) -> usize {
    // One more segment than there are newlines before `offset`.
    hay[..offset].split(|b| *b == b'\n').count()
}

/// `(path, symbol) -> lines` of every archive purge statement in the tree.
fn purge_census() -> (BTreeMap<(String, String), Vec<usize>>, usize) {
    let files = walk();
    let mut found: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (rel, path) in &files {
        if rel == SELF_PATH {
            continue;
        }
        let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let sites = find_purge_sites(&bytes);
        if sites.is_empty() {
            continue;
        }
        let is_rust = Path::new(rel)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
        let items = if is_rust {
            rust_items(&bytes)
        } else {
            Vec::new()
        };
        for site in sites {
            found
                .entry((rel.clone(), enclosing_item(&items, site.offset).to_string()))
                .or_default()
                .push(line_of(&bytes, site.offset));
        }
    }
    (found, files.len())
}

#[test]
fn archive_purge_statements_only_at_allowlisted_sites_10380() {
    let (found, scanned) = purge_census();
    assert!(
        scanned >= MIN_FILES_SCANNED,
        "scanned {scanned} files, floor {MIN_FILES_SCANNED}: the walk drifted"
    );
    let mut allowed: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (path, symbol, n, _) in ALLOWED_PURGE_SITES {
        let prior = allowed.insert(((*path).to_string(), (*symbol).to_string()), *n);
        assert!(
            prior.is_none(),
            "{path} `{symbol}`: duplicate allowlist row"
        );
    }
    let mut problems = Vec::new();
    for ((path, symbol), lines) in &found {
        let at: Vec<String> = lines.iter().map(|l| format!("{path}:{l}")).collect();
        match allowed.get(&(path.clone(), symbol.clone())) {
            None => problems.push(format!(
                "{}: archive purge statement in `{symbol}` is not an allowlisted site",
                at.join(", ")
            )),
            Some(want) if *want != lines.len() => problems.push(format!(
                "{}: {} archive purge statement(s) in `{symbol}`, allowlisted {want}",
                at.join(", "),
                lines.len()
            )),
            Some(_) => {}
        }
    }
    for ((path, symbol), want) in &allowed {
        if !found.contains_key(&(path.clone(), symbol.clone())) {
            problems.push(format!(
                "{path} `{symbol}`: allowlisted {want} site(s), found 0 (stale row: remove it)"
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "#10380: a statement that can remove every archived row sits at a site \
         nobody reviewed:\n  {}",
        problems.join("\n  ")
    );
}

/// Every form the construct can take is a site, and the bounded or unrelated
/// near misses are not. Expected kinds are written out per row.
#[test]
fn purge_matcher_finds_every_form_10380() {
    use PurgeKind::{Delete, DropSchemaOrDatabase, DropTable, Truncate};
    let table: &[(&str, &[PurgeKind])] = &[
        // (a) the same SQL under any function name.
        (
            r#"fn wipe(c: &Connection) { c.execute("DELETE FROM archived_memories", []) }"#,
            &[Delete],
        ),
        // (b) the SQL, or only the table name, held in a constant.
        (
            r#"const WIPE: &str = "DELETE FROM archived_memories";"#,
            &[Delete],
        ),
        (
            r#"const T: &str = "archived_memories"; format!("DELETE FROM {T}")"#,
            &[Delete],
        ),
        (r#"format!("DELETE FROM {}", T)"#, &[Delete]),
        (r#"concat!("DELETE FROM ", "archived_memories")"#, &[Delete]),
        (r#""DELETE FROM ".to_owned() + T"#, &[Delete]),
        // The table list in another container form, deleted by a loop.
        (
            r#"for t in ["memories", "archived_memories"] { q(&format!("DELETE FROM {t}")) }"#,
            &[Delete],
        ),
        (
            r#"static TABLES: &[&str] = &["archived_memories"]; match t { _ => format!("TRUNCATE {t}") }"#,
            &[Truncate],
        ),
        // (c) TRUNCATE and DROP, alone and in lists.
        ("TRUNCATE archived_memories", &[Truncate]),
        (
            "truncate table only public.archived_memories cascade",
            &[Truncate],
        ),
        ("TRUNCATE memories, archived_memories", &[Truncate]),
        ("TRUNCATE {tables}", &[Truncate]),
        ("DROP TABLE archived_memories", &[DropTable]),
        (
            "DROP TABLE IF EXISTS memories, archived_memories CASCADE",
            &[DropTable],
        ),
        (
            "DROP SCHEMA IF EXISTS public CASCADE",
            &[DropSchemaOrDatabase],
        ),
        ("drop database mem", &[DropSchemaOrDatabase]),
        // Spelling, quoting and layout forms.
        ("delete from Archived_Memories", &[Delete]),
        ("DELETE FROM main.archived_memories", &[Delete]),
        (r#"DELETE FROM "archived_memories""#, &[Delete]),
        (r#""DELETE FROM \"archived_memories\"""#, &[Delete]),
        ("DELETE FROM `archived_memories`", &[Delete]),
        ("DELETE FROM [archived_memories]", &[Delete]),
        ("DELETE FROM ONLY archived_memories", &[Delete]),
        ("DELETE\n    FROM\tarchived_memories", &[Delete]),
        (
            "\"DELETE \\\n           FROM archived_memories\"",
            &[Delete],
        ),
        (r#""DELETE\nFROM archived_memories""#, &[Delete]),
        (r#""x;\nDELETE FROM archived_memories""#, &[Delete]),
        ("DELETE /* all */ FROM archived_memories", &[Delete]),
        ("DELETE FROM archived_memories RETURNING id", &[Delete]),
        // A WHERE that bounds nothing, or one past the end of the statement.
        ("DELETE FROM archived_memories WHERE 1=1", &[Delete]),
        ("DELETE FROM archived_memories WHERE TRUE", &[Delete]),
        ("DELETE FROM archived_memories WHERE (NOT FALSE)", &[Delete]),
        (
            r#"format!("DELETE FROM archived_memories WHERE {clause}")"#,
            &[Delete],
        ),
        (
            r#"c.execute("DELETE FROM archived_memories", []) // where id"#,
            &[Delete],
        ),
        // Near misses: bounded, another table, another word.
        ("DELETE FROM archived_memories WHERE id = ?1", &[]),
        (
            "DELETE FROM archived_memories WHERE (archived_at < $1)",
            &[],
        ),
        (
            "\"DELETE FROM archived_memories \\\n           WHERE namespace = $1\"",
            &[],
        ),
        (r#"format!("DELETE FROM {t} WHERE id = ?1")"#, &[]),
        ("DELETE FROM memories", &[]),
        ("DELETE FROM archived_memories_old", &[]),
        ("TRUNCATE memories, memory_links", &[]),
        ("DROP TABLE memories_fts", &[]),
        ("DROP INDEX idx_archived_memories_ns", &[]),
        ("undelete from archived_memories", &[]),
        ("SELECT * FROM archived_memories", &[]),
        ("if truncate {\n    body.truncate(n);\n}", &[]),
        (r#"json!({ "truncate": true })"#, &[]),
        ("s.truncate(MAX_LEN)", &[]),
        ("", &[]),
    ];
    for (src, want) in table {
        let got: Vec<PurgeKind> = find_purge_sites(src.as_bytes())
            .iter()
            .map(|s| s.kind)
            .collect();
        assert_eq!(&got, want, "{src:?}");
    }
}

/// A site is keyed by its enclosing item and placed on its own line.
#[test]
fn purge_site_symbol_and_line_10380() {
    let src = "const A: u8 = 1;\n\
               // comment mentioning fn bogus() and static BAD: u8\n\
               fn keep() -> &'static str { \"ok\" }\n\
               pub(crate) async fn wipe_it() -> &'static str {\n    \
                   q(\"DELETE FROM archived_memories\");\n\
                   \"done\"\n\
               }\n\
               static mut S: &str = \"TRUNCATE archived_memories\";\n";
    let bytes = src.as_bytes();
    let items = rust_items(bytes);
    let names: Vec<&str> = items.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(names, ["A", "keep", "wipe_it", "S"]);
    let placed: Vec<(usize, &str)> = find_purge_sites(bytes)
        .iter()
        .map(|s| (line_of(bytes, s.offset), enclosing_item(&items, s.offset)))
        .collect();
    assert_eq!(placed, [(5, "wipe_it"), (8, "S")]);
}

/// The statement scan is linear: 4 MiB of unbounded near-hits, unterminated
/// comments and long lists finishes under the ceiling.
#[test]
fn purge_matcher_is_linear_on_a_large_input_10380() {
    const SIZE: usize = 4 * 1024 * 1024;
    const CEILING: std::time::Duration = std::time::Duration::from_secs(10);
    let unit: &[u8] = b"DELETE /* FROM archived_memories, TRUNCATE a, b, c, ";
    let mut hay = unit.repeat(SIZE / unit.len());
    hay.extend_from_slice(b" DELETE FROM archived_memories");
    let started = std::time::Instant::now();
    let sites = find_purge_sites(&hay);
    assert_eq!(sites.len(), 1, "only the final statement is a site");
    assert!(
        started.elapsed() < CEILING,
        "scan of {SIZE} bytes took {:?}",
        started.elapsed()
    );
}

#[test]
fn every_purge_allow_row_has_a_reason_10380() {
    for (path, symbol, n, why) in ALLOWED_PURGE_SITES {
        assert!(*n > 0, "{path} `{symbol}`: a zero row is a stale row");
        assert!(!symbol.trim().is_empty(), "{path}: no symbol");
        assert!(!why.trim().is_empty(), "{path} `{symbol}`: no reason");
        assert!(root().join(path).is_file(), "{path}: not a file");
    }
}

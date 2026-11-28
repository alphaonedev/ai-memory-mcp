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
//! new caller anywhere (a second loop, a handler, a CLI verb, an example) fails
//! here before it can run.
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

#![allow(clippy::missing_panics_doc, clippy::doc_markdown)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The guarded identifier.
const NAME: &str = "archive_purge_all";

/// This file: it names the identifier in its own tables and fixtures.
const SELF_PATH: &str = "tests/archive_purge_all_callers_allowlist_9945.rs";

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

/// The floor of files scanned: the tree holds more than 4000 files and 1809
/// tracked `.rs` files, so a walk that drifted (a wrong root, a skip that
/// swallowed `src/`) fails instead of passing on an empty tree.
const MIN_FILES_SCANNED: usize = 1500;

/// Every permitted site: (path, exact token count, reason).
const ALLOWED: &[(&str, usize, &str)] = &[
    (
        "src/handlers/archive.rs",
        1,
        "the ONLY production caller: the admin HTTP purge with an explicit AllRows bound",
    ),
    (
        "src/store/mod.rs",
        4,
        "the trait method, its default body, two doc links and its refusal test",
    ),
    ("src/store/postgres.rs", 1, "the PostgresStore trait impl"),
    (
        "src/store/postgres/archive_purge_9945.rs",
        2,
        "module docs of the gated pg helper",
    ),
    (
        "src/store/sqlite.rs",
        4,
        "the SqliteStore trait impl, a doc link and its unit test",
    ),
    (
        "tests/archive_purge_unset_bound_9945.rs",
        2,
        "the explicit purge-all behaviour cell and its module doc",
    ),
    (
        "changelog.d/9945.fixed.md",
        1,
        "the changelog entry of #9945",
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
        if is_rust && !rel.starts_with(PASTE_HOME) && invokes_paste(&bytes) {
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
/// count, reason). Written out by hand from the tree at the #10380 head.
const ALLOWED_PURGE_SITES: &[(&str, &str, usize, &str)] = &[];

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
    for i in 0..hay.len() {
        let Some(kw) = ITEM_KEYWORDS.iter().find(|kw| {
            hay[i..].starts_with(kw)
                && (i == 0 || !is_ident_byte(hay[i - 1]))
                && hay.get(i + kw.len()).is_some_and(u8::is_ascii_whitespace)
        }) else {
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
    hay[..offset].iter().filter(|b| **b == b'\n').count() + 1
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
    let src = "const A: u8 = 1;\nfn keep() {}\npub(crate) async fn wipe_it() {\n    \
               q(\"DELETE FROM archived_memories\");\n}\n\
               static mut S: &str = \"TRUNCATE archived_memories\";\n";
    let bytes = src.as_bytes();
    let items = rust_items(bytes);
    let names: Vec<&str> = items.iter().map(|(_, n)| n.as_str()).collect();
    assert_eq!(names, ["A", "keep", "wipe_it", "S"]);
    let placed: Vec<(usize, &str)> = find_purge_sites(bytes)
        .iter()
        .map(|s| (line_of(bytes, s.offset), enclosing_item(&items, s.offset)))
        .collect();
    assert_eq!(placed, [(4, "wipe_it"), (6, "S")]);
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

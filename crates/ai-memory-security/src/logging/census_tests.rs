// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3650 / #3685 tracing-target census helpers and filter policy tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::build_log_filter;

fn census_src_dirs_3650() -> Vec<PathBuf> {
    let root = crate::workspace_paths::workspace_root();
    crate::workspace_paths::workspace_source_roots(&root)
}

fn walk_rs_files_3650(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("read src dir {}: {err}", dir.display()));
    let mut entries: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            walk_rs_files_3650(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn is_word_char_3650(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn skip_ws_3650(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'\n' | b'\r') {
        idx += 1;
    }
    idx
}

fn read_ident_3650(bytes: &[u8], mut idx: usize) -> (String, usize) {
    let start = idx;
    while idx < bytes.len() && is_word_char_3650(bytes[idx]) {
        idx += 1;
    }
    (
        String::from_utf8_lossy(&bytes[start..idx]).into_owned(),
        idx,
    )
}

/// SCREAMING_SNAKE_CASE with at least one letter: the shape every
/// tracing-target const in the tree uses (`TRACE_TARGET`,
/// `SIGNING_TRACE_TARGET`, `LOG_TARGET`, …). Struct fields, locals
/// and macro metavariables (`target`, `id`, `snapshot`, `$target`)
/// never have this shape, so they are out of the census population
/// by construction.
fn is_screaming_3650(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        && name.bytes().any(|byte| byte.is_ascii_uppercase())
}

/// Strip `//` line comments and `/* … */` block comments (which
/// nest in Rust), preserving newlines so line numbers survive.
/// String and char literals are honoured, so a `//` inside a URL or
/// test data stays intact while real prose comments — the source of
/// false `target:` sites like `(source=A, target=B)` — are removed.
fn strip_comments_3650(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        let byte = bytes[idx];
        if byte == b'"' {
            out.push(byte);
            idx += 1;
            while idx < bytes.len() {
                let inner = bytes[idx];
                out.push(inner);
                idx += 1;
                if inner == b'\\' && idx < bytes.len() {
                    out.push(bytes[idx]);
                    idx += 1;
                } else if inner == b'"' {
                    break;
                }
            }
        } else if byte == b'\'' {
            // Heuristic char literal (`'x'`, `'\n'`). A lifetime
            // (`'a`) is never followed by a closing quote in the
            // char-literal shape, so only that shape is consumed.
            let mut end = idx + 1;
            if end < bytes.len() && bytes[end] == b'\\' {
                end += 2;
            } else {
                end += 1;
            }
            if end < bytes.len() && bytes[end] == b'\'' {
                while idx <= end {
                    out.push(bytes[idx]);
                    idx += 1;
                }
            } else {
                out.push(byte);
                idx += 1;
            }
        } else if byte == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
            while idx < bytes.len() && bytes[idx] != b'\n' {
                idx += 1;
            }
        } else if byte == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'*' {
            let mut depth = 1;
            idx += 2;
            while idx < bytes.len() && depth > 0 {
                if bytes[idx] == b'\n' {
                    out.push(b'\n');
                    idx += 1;
                } else if idx + 1 < bytes.len() && bytes[idx] == b'/' && bytes[idx + 1] == b'*' {
                    depth += 1;
                    idx += 2;
                } else if idx + 1 < bytes.len() && bytes[idx] == b'*' && bytes[idx + 1] == b'/' {
                    depth -= 1;
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
        } else {
            out.push(byte);
            idx += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Every `const NAME [: Type] = "literal"` (into `lits`) and every
/// `const NAME [: Type] = path::TO::OTHER;` (into `aliases`) in one
/// file. Paths are resolved transitively by [`resolve_const_3650`]:
/// `SMART_LOAD_LOG_TARGET` aliases a `tool_names` const rather than
/// holding its own literal.
fn collect_consts_3650(
    text: &str,
    lits: &mut BTreeMap<String, Vec<String>>,
    aliases: &mut BTreeMap<String, Vec<String>>,
) {
    let bytes = text.as_bytes();
    let mut idx = 0;
    while idx + 5 <= bytes.len() {
        if &bytes[idx..idx + 5] == b"const"
            && (idx == 0 || !is_word_char_3650(bytes[idx - 1]))
            && (idx + 5 >= bytes.len() || !is_word_char_3650(bytes[idx + 5]))
        {
            let mut cur = skip_ws_3650(bytes, idx + 5);
            let (name, next) = read_ident_3650(bytes, cur);
            cur = skip_ws_3650(bytes, next);
            if name.is_empty() {
                idx += 5;
                continue;
            }
            if cur < bytes.len() && bytes[cur] == b':' {
                cur = skip_ws_3650(bytes, cur + 1);
                while cur < bytes.len() && !matches!(bytes[cur], b'=' | b';' | b'{' | b'(') {
                    cur += 1;
                }
                if cur >= bytes.len() || bytes[cur] != b'=' {
                    idx += 5;
                    continue;
                }
            } else if cur >= bytes.len() || bytes[cur] != b'=' {
                idx += 5;
                continue;
            }
            cur = skip_ws_3650(bytes, cur + 1);
            if cur < bytes.len() && bytes[cur] == b'"' {
                cur += 1;
                let start = cur;
                let mut closed = false;
                while cur < bytes.len() {
                    if bytes[cur] == b'\\' && cur + 1 < bytes.len() {
                        cur += 2;
                        continue;
                    }
                    if bytes[cur] == b'"' {
                        closed = true;
                        break;
                    }
                    cur += 1;
                }
                if closed {
                    let value = String::from_utf8_lossy(&bytes[start..cur]).into_owned();
                    // One const name can hold different values in
                    // different modules (`MEMORY_SMART_LOAD` is both a
                    // route and a tool name); every candidate joins
                    // the population so import order cannot hide one.
                    let slot = lits.entry(name).or_default();
                    if !slot.contains(&value) {
                        slot.push(value);
                    }
                    idx = cur + 1;
                    continue;
                }
            } else {
                let mut cur = cur;
                let mut last = String::new();
                loop {
                    let (segment, next) = read_ident_3650(bytes, cur);
                    if segment.is_empty() {
                        break;
                    }
                    last = segment;
                    cur = next;
                    if cur + 1 < bytes.len() && bytes[cur] == b':' && bytes[cur + 1] == b':' {
                        cur += 2;
                    } else {
                        break;
                    }
                }
                // A bare `NAME;` value is a const alias
                // (`= crate::…::OTHER;`); calls (`foo();`) and
                // numbers are not.
                if !last.is_empty()
                    && is_screaming_3650(&last)
                    && cur < bytes.len()
                    && bytes[cur] == b';'
                {
                    let slot = aliases.entry(name).or_default();
                    if !slot.contains(&last) {
                        slot.push(last);
                    }
                    idx = cur + 1;
                    continue;
                }
            }
            idx += 5;
        } else {
            idx += 1;
        }
    }
}

/// Follow `aliases` from `name` to every literal it can denote
/// (bounded, cycle-safe: an alias cycle contributes what it reached
/// rather than looping). Multi-valued because one const name may
/// hold different literals in different modules.
fn resolve_const_3650(
    name: &str,
    lits: &BTreeMap<String, Vec<String>>,
    aliases: &BTreeMap<String, Vec<String>>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut frontier = vec![name.to_string()];
    let mut visited: BTreeSet<String> = BTreeSet::new();
    for _ in 0..8 {
        let mut next_frontier = Vec::new();
        for current in frontier {
            if !visited.insert(current.clone()) {
                continue;
            }
            if let Some(values) = lits.get(&current) {
                out.extend(values.iter().cloned());
            }
            if let Some(names) = aliases.get(&current) {
                next_frontier.extend(names.iter().cloned());
            }
        }
        if next_frontier.is_empty() {
            break;
        }
        frontier = next_frontier;
    }
    out
}

/// Collect every explicit tracing target in one (comment-stripped)
/// file: the `target: "literal"` inline form and the
/// `target = "literal"` field form, plus `target: CONST` /
/// `target: path::CONST` resolved through `lits`/`aliases`. A
/// `target:` path followed by `.` is a method call on a value
/// (`target: NS.to_string()` — a struct field, not an event target)
/// and is ignored; `let target = EXPR` bindings are not event
/// targets either. A SCREAMING ident with no resolvable const is
/// reported in `unresolved` (fail-closed: a renamed const or a
/// genuinely dynamic target must be investigated, never silently
/// dropped from the census).
fn collect_file_targets_3650(
    path: &Path,
    text: &str,
    lits: &BTreeMap<String, Vec<String>>,
    aliases: &BTreeMap<String, Vec<String>>,
    targets: &mut BTreeSet<String>,
    unresolved: &mut Vec<String>,
) {
    let bytes = text.as_bytes();
    let mut idx = 0;
    while idx + 6 <= bytes.len() {
        if &bytes[idx..idx + 6] == b"target" && (idx == 0 || !is_word_char_3650(bytes[idx - 1])) {
            let mut cur = skip_ws_3650(bytes, idx + 6);
            if cur >= bytes.len() {
                break;
            }
            let delimiter = bytes[cur];
            if delimiter != b':' && delimiter != b'=' {
                idx += 1;
                continue;
            }
            cur = skip_ws_3650(bytes, cur + 1);
            if cur < bytes.len() && bytes[cur] == b'"' {
                cur += 1;
                let start = cur;
                let mut closed = false;
                while cur < bytes.len() {
                    if bytes[cur] == b'\\' && cur + 1 < bytes.len() {
                        cur += 2;
                        continue;
                    }
                    if bytes[cur] == b'"' {
                        closed = true;
                        break;
                    }
                    cur += 1;
                }
                if closed {
                    targets.insert(String::from_utf8_lossy(&bytes[start..cur]).into_owned());
                }
                idx = cur + 1;
                continue;
            }
            if delimiter == b':' {
                let mut cur = cur;
                let mut last = String::new();
                loop {
                    let (segment, next) = read_ident_3650(bytes, cur);
                    if segment.is_empty() {
                        break;
                    }
                    last = segment;
                    cur = next;
                    if cur + 1 < bytes.len() && bytes[cur] == b':' && bytes[cur + 1] == b':' {
                        cur += 2;
                    } else {
                        break;
                    }
                }
                // `target: VALUE.method()` is a struct field holding
                // a computed value, not an event target.
                let is_call = cur < bytes.len() && bytes[cur] == b'.';
                if !is_call && is_screaming_3650(&last) {
                    let resolved = resolve_const_3650(&last, lits, aliases);
                    if resolved.is_empty() {
                        let line = bytes[..idx].iter().filter(|byte| **byte == b'\n').count() + 1;
                        unresolved.push(format!("{}:{line}: {last}", path.display()));
                    } else {
                        targets.extend(resolved);
                    }
                }
                idx = cur.max(idx + 1);
                continue;
            }
        }
        idx += 1;
    }
}

/// Walk `src/` and collect every explicit tracing target literal or resolved
/// `*TARGET*` const for the #3650 default-filter census.
pub(super) fn collect_all_targets_3650() -> BTreeSet<String> {
    let src_dirs = census_src_dirs_3650();
    let mut files = Vec::new();
    for src in &src_dirs {
        walk_rs_files_3650(src, &mut files);
    }
    assert!(
        !files.is_empty(),
        "#3650 census: no .rs files under {src_dirs:?}"
    );
    let mut lits: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut texts = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        // Comments are prose, not events: `(source=A, target=B)` and
        // `outbound target: LLM` read as false `target:` sites.
        let stripped = strip_comments_3650(&text);
        collect_consts_3650(&stripped, &mut lits, &mut aliases);
        texts.push(stripped);
    }
    let mut targets: BTreeSet<String> = BTreeSet::new();
    let mut unresolved = Vec::new();
    for (path, text) in files.iter().zip(texts.iter()) {
        collect_file_targets_3650(
            path,
            text,
            &lits,
            &mut aliases,
            &mut targets,
            &mut unresolved,
        );
    }
    assert!(
        unresolved.is_empty(),
        "#3650 census: SCREAMING `target:` idents with no resolvable const \
         definition (renamed const or dynamic target — investigate, do \
         not silently drop):\n{}",
        unresolved.join("\n")
    );
    assert!(
        !targets.is_empty(),
        "#3650 census: empty population means the scanner is broken, not \
         that the filter is complete"
    );
    targets
}

/// #3650 ruling 2 — ONE SSOT for the default filter string:
/// `src/logging.rs` owns it; the shipped systemd units must carry
/// exactly it. The default must additionally be a BARE level (no
/// `target=` prefix): a targeted default is the defect — it
/// discards every explicit target outside its prefix.
/// Design lock (#3650 review NIT-2): this pin asserts the directive is a
/// BARE level (no `=`). A future family-directive redesign must change
/// this pin deliberately, together with the census above.
#[test]
fn shipped_units_agree_with_default_filter_ssot_3650() {
    assert!(
        !crate::logging::DEFAULT_LOG_DIRECTIVE.contains('='),
        "#3650: DEFAULT_LOG_DIRECTIVE must be a bare global level (e.g. \
         `info`) covering every target, got {:?}",
        crate::logging::DEFAULT_LOG_DIRECTIVE
    );
    let root = crate::workspace_paths::workspace_root();
    let units = [
        "packaging/systemd/ai-memory.service",
        "packaging/systemd/ai-memory-sync.service",
        "packaging/systemd/ai-memory-wake-hub.service",
    ];
    for unit in units {
        let text = std::fs::read_to_string(root.join(unit))
            .unwrap_or_else(|err| panic!("read {unit}: {err}"));
        let values: Vec<String> = text
            .lines()
            .filter_map(|line| line.strip_prefix("Environment=RUST_LOG="))
            .map(|value| value.trim().to_string())
            .collect();
        assert_eq!(
            values.len(),
            1,
            "#3650: {unit} must export exactly one RUST_LOG value, got \
             {values:?}"
        );
        assert_eq!(
            values[0],
            crate::logging::DEFAULT_LOG_DIRECTIVE,
            "#3650: {unit} RUST_LOG must equal DEFAULT_LOG_DIRECTIVE"
        );
    }
    tracing_subscriber::EnvFilter::try_new(crate::logging::DEFAULT_LOG_DIRECTIVE)
        .unwrap_or_else(|err| panic!("DEFAULT_LOG_DIRECTIVE must parse: {err}"));
}

/// #3650 — the operator wins for the target it names: `RUST_LOG`
/// layers LAST, after the base and the caller extras.
#[test]
fn default_filter_builder_layers_rust_log_last_3650() {
    let built = build_log_filter("info", &["tower_http=info"], Some("ai_memory=debug"));
    assert!(
        built.rejected.is_empty(),
        "valid directives must not produce rejects, got {:?}",
        built.rejected
    );
    assert!(
        super::tests::filter_admits_3650(
            built.filter,
            "ai_memory::storage::migrations",
            tracing::Level::DEBUG
        ),
        "RUST_LOG=ai_memory=debug must enable ai_memory DEBUG over an info base"
    );
    // The allowed-path control on the same sink: a global
    // `RUST_LOG=error` still narrows everything (absence), while
    // ERROR itself stays admitted (presence).
    let built = build_log_filter("info", &[], Some("error"));
    assert!(
        !super::tests::filter_admits_3650(
            built.filter,
            "ai_memory::storage::migrations",
            tracing::Level::INFO
        ),
        "RUST_LOG=error must still suppress INFO on the same sink"
    );
    let built = build_log_filter("info", &[], Some("error"));
    assert!(
        super::tests::filter_admits_3650(
            built.filter,
            "ai_memory::storage::migrations",
            tracing::Level::ERROR
        ),
        "RUST_LOG=error must still admit ERROR on the same sink"
    );
}

/// #3650 — unparseable pieces are recorded, never fatal; empty pieces
/// (including an empty `RUST_LOG`) stay warn-free.
#[test]
fn default_filter_builder_records_rejects_3650() {
    let built = build_log_filter("info", &["@invalid@directive@"], Some(""));
    assert_eq!(
        built.rejected.len(),
        1,
        "one garbage directive must produce exactly one reject, got {:?}",
        built.rejected
    );
    // Not vacuous: valid extras produce no rejects.
    let clean = build_log_filter("info", &["tower_http=info"], None);
    assert!(
        clean.rejected.is_empty(),
        "valid extras must not produce rejects, got {:?}",
        clean.rejected
    );
}

/// #3650 — a garbage base level still falls back to `info`, matching
/// the [`super::filter::level_filter_or_info_fallback`] contract.
#[test]
fn default_filter_builder_falls_back_to_info_on_garbage_base_3650() {
    let garbage = build_log_filter("@invalid@directive@", &[], None);
    assert!(
        garbage.rejected.is_empty(),
        "the base fallback is silent, got {:?}",
        garbage.rejected
    );
    assert_eq!(
        garbage.filter.to_string(),
        build_log_filter("info", &[], None).filter.to_string(),
        "a garbage base must degrade to the `info` filter"
    );
}
/// #3685 / #3674 — the sqlx targets that can render a credential (a whole
/// malformed `.pgpass` line; an unrecognised DSN parameter's value) are
/// capped at `error` by EVERY filter the production builder returns, and
/// no `RUST_LOG` — global, or naming the exact target — re-opens them.
/// R-203 control: the bare `info` filter that shipped with #3650 (what
/// the builder produced before the floor) DOES admit the pgpass WARN, so
/// the absence below is the floor's doing, not a blind admission check.
#[test]
fn sqlx_secret_bearing_targets_are_floored_in_every_built_filter_3685() {
    const PGPASS: &str = "sqlx_postgres::options::pgpass";
    const PARSE: &str = "sqlx_postgres::options::parse";
    assert!(
        super::tests::filter_admits_3650(
            tracing_subscriber::EnvFilter::try_new(crate::logging::DEFAULT_LOG_DIRECTIVE)
                .expect("default parses"),
            PGPASS,
            tracing::Level::WARN
        ),
        "control: the pre-floor #3650 default admits the pgpass WARN (the leak)"
    );
    for rust_log in [
        None,
        Some("debug"),
        Some("trace"),
        Some("sqlx_postgres=trace"),
        Some("sqlx_postgres::options::pgpass=trace"),
        Some("sqlx_postgres::options::parse=trace,sqlx_postgres::options::pgpass=warn"),
    ] {
        for target in [PGPASS, PARSE] {
            let built = build_log_filter(crate::logging::DEFAULT_LOG_DIRECTIVE, &[], rust_log);
            assert!(
                !super::tests::filter_admits_3650(built.filter, target, tracing::Level::WARN),
                "#3685: {target} WARN admitted under RUST_LOG={rust_log:?} — a \
                 credential-bearing sqlx line would reach the sink"
            );
        }
    }
    // Scope: the floor names two targets and nothing else — sqlx's other
    // events (e.g. the slow-statement WARN) keep the operator's level.
    let built = build_log_filter(crate::logging::DEFAULT_LOG_DIRECTIVE, &[], None);
    assert!(
        super::tests::filter_admits_3650(built.filter, "sqlx::query", tracing::Level::WARN),
        "the floor must not silence unrelated sqlx targets"
    );
}

#[test]
fn u2065_in_credential_key_is_still_redacted() {
    let out =
        super::credential_scan::redact_connection_options("pass\u{2065}word=CANARY_U2065_SECRET");
    assert!(
        !out.contains("CANARY_U2065_SECRET"),
        "U+2065 default-ignorable inside credential key must not bypass redaction: {out}"
    );
    assert!(
        out.contains(super::URL_PASSWORD_MASK),
        "expected mask in: {out}"
    );
}

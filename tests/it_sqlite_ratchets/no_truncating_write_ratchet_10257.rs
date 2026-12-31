// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #10257 (GA standard 1) — whole-`src/` production allowlist ratchet
//! forbidding untracked truncating file writes (`std::fs::write`, `fs::write`,
//! `File::create`, `OpenOptions::truncate(true)`, and their `use`/`type` aliases).
//!
//! Uses the repository's shared `#4198` compiler-accurate production view
//! (`tests/common/cfg_test_modules.rs::production_sources`), which walks the
//! full module graph from `src/lib.rs` and `src/main.rs`, rejects orphan `.rs`
//! files, excludes only modules declared under `#[cfg(test)]`, and strips
//! inline `#[cfg(test)]` modules fail-closed.
//!
//! `src/cli/governance_migrate.rs` is NOT on `ALLOWLIST`: every config write
//! there routes through `snapshot_file::write_replacing` with a prior
//! `snapshot_file::write_new_private_unique` backup.
//!
//! The allowlist is exact in both directions: adding a new truncating write,
//! increasing a file's count, or retiring a site without shrinking the table
//! fails the ratchet.

//
#[allow(unused_imports)]
use crate::cfg_test_modules;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Non-`src/` top-level directories excluded from this production-code ratchet,
/// each with its reason (per whole-source-tree ratchet discipline).
const EXCLUDED_NON_PRODUCTION_DIRS: &[(&str, &str)] = &[
    (
        "tests",
        "integration test binaries; seed/tamper sandbox fixtures, never shipped",
    ),
    ("benches", "criterion benchmark harnesses, never shipped"),
    (
        "benchmarks",
        "offline reflection benchmark harnesses, never shipped",
    ),
    ("examples", "standalone example binaries, never shipped"),
    ("fuzz", "cargo-fuzz targets, never shipped"),
    ("loadtest", "standalone load-generator crate, never shipped"),
    (
        "sdk",
        "standalone client SDK crates, never shipped inside the daemon binary",
    ),
    (
        "tools",
        "internal offline developer and orchestration CLI crates, never shipped",
    ),
    ("target", "cargo build output, generated, never tracked"),
    (".git", "git object store, not source"),
    (
        ".local-runs",
        "gitignored agent scratch (project no-tmp rule)",
    ),
    (".codegraph", "gitignored navigation index"),
    (
        "node_modules",
        "gitignored JavaScript dependencies of site tooling",
    ),
    (
        "vendor",
        "vendored third-party crates, not first-party ai-memory source",
    ),
];

/// Exact allowlist of permitted production truncating-write sites under `src/`:
/// `(relative_path, exact_site_count, reason_with_issue_where_applicable)`.
///
/// `src/cli/governance_migrate.rs` is deliberately absent (#10257).
const ALLOWLIST: &[(&str, usize, &str)] = &[
    (
        "crates/ai-memory-security/src/audit.rs",
        1,
        "temp-then-rename high-water mark write to .tmp followed by sync_all + rename (src/audit.rs:705-712)",
    ),
    (
        "crates/ai-memory-engine/src/background/fts_integrity.rs",
        1,
        "tracked sibling lane #10256: FTS integrity verdict sidecar write (crates/ai-memory-engine/src/background/fts_integrity.rs:439)",
    ),
    (
        "src/cli/commands/config.rs",
        2,
        "tracked sibling lanes #10282 / #10334: config migrate and clean_claude_json writes (src/cli/commands/config.rs:674,928)",
    ),
    (
        "src/cli/logs.rs",
        1,
        "operator CLI `logs archive` writing new .zst output archive beside rotated log (src/cli/logs.rs:1022; reported to conductor)",
    ),
    (
        "src/cli/offload.rs",
        1,
        "operator CLI `deref --out PATH` writing dereferenced content to operator-chosen output path (src/cli/offload.rs:129)",
    ),
    (
        "crates/ai-memory-store-sqlite/src/erasure/store.rs",
        2,
        "temp-dir-then-rename erasure bundle publish: writes shard and manifest inside unique tmp_dir, fsyncs both + tmp_dir, then renames dir (src/erasure/store.rs:420,431)",
    ),
    (
        "crates/ai-memory-federation/src/erasure_outbox.rs",
        1,
        "erasure-outbox drainability marker sidecar write (crates/ai-memory-federation/src/erasure_outbox.rs:246; reported to conductor)",
    ),
    (
        "crates/ai-memory-engine/src/forensic/bundle.rs",
        1,
        "operator CLI `export-forensic-bundle` writing ustar tarball to operator-chosen output path (crates/ai-memory-engine/src/forensic/bundle.rs:1448)",
    ),
    (
        "crates/ai-memory-mcp/src/shutdown.rs",
        1,
        "#[cfg(any(test, debug_assertions))] test-hold synchronization marker `entered`, compiled to no-op in release builds (crates/ai-memory-mcp/src/shutdown.rs:557)",
    ),
    (
        "crates/ai-memory-engine/src/tools/skill_export.rs",
        2,
        "operator/caller-requested skill export writing SKILL.md and resource files inside jailed export directory (crates/ai-memory-engine/src/tools/skill_export.rs:650,754)",
    ),
];

/// Strip Rust line comments, nested block comments, string / byte-string /
/// C-string / raw-string literals, and char / byte literals while preserving
/// newlines and lifetimes (`'a`).
fn strip_comments_and_literals(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let is_ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if ch == '/' && next == Some('*') {
            let mut depth = 0usize;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(if c[i] == '\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
            continue;
        }
        let prev_ident = i > 0 && is_ident(c[i - 1]);
        let raw_at = if ch == 'r' && !prev_ident {
            Some(i + 1)
        } else if matches!(ch, 'b' | 'c') && next == Some('r') && !prev_ident {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_at {
            let mut hashes = 0usize;
            while c.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if c.get(j) == Some(&'"') {
                for _ in i..=j {
                    out.push(' ');
                }
                i = j + 1;
                while i < c.len() {
                    if c[i] == '"' && (1..=hashes).all(|h| c.get(i + h) == Some(&'#')) {
                        for _ in 0..=hashes {
                            out.push(' ');
                        }
                        i += 1 + hashes;
                        break;
                    }
                    out.push(if c[i] == '\n' { '\n' } else { ' ' });
                    i += 1;
                }
                continue;
            }
        }
        if matches!(ch, 'b' | 'c') && next == Some('"') && !prev_ident {
            out.push_str("  ");
            i += 2;
            while i < c.len() {
                if c[i] == '\\' {
                    out.push(' ');
                    if let Some(&e) = c.get(i + 1) {
                        out.push(if e == '\n' { '\n' } else { ' ' });
                    }
                    i += 2;
                    continue;
                }
                if c[i] == '"' {
                    out.push(' ');
                    i += 1;
                    break;
                }
                out.push(if c[i] == '\n' { '\n' } else { ' ' });
                i += 1;
            }
            continue;
        }
        if ch == '"' {
            out.push(' ');
            i += 1;
            while i < c.len() {
                if c[i] == '\\' {
                    out.push(' ');
                    if let Some(&e) = c.get(i + 1) {
                        out.push(if e == '\n' { '\n' } else { ' ' });
                    }
                    i += 2;
                    continue;
                }
                if c[i] == '"' {
                    out.push(' ');
                    i += 1;
                    break;
                }
                out.push(if c[i] == '\n' { '\n' } else { ' ' });
                i += 1;
            }
            continue;
        }
        // Byte/char literal: `'x'`, `'\n'`, `b'x'`, `b'\x00'`; keep lifetimes like `'a`.
        let char_start = if ch == 'b' && next == Some('\'') && !prev_ident {
            Some(i + 1)
        } else if ch == '\'' {
            Some(i)
        } else {
            None
        };
        if let Some(q) = char_start {
            let after_q = c.get(q + 1).copied();
            let is_char_lit = after_q == Some('\\') || c.get(q + 2) == Some(&'\'');
            if is_char_lit {
                for _ in i..=q {
                    out.push(' ');
                }
                i = q + 1;
                while i < c.len() {
                    if c[i] == '\\' {
                        out.push_str("  ");
                        i += 2;
                        continue;
                    }
                    if c[i] == '\'' {
                        out.push(' ');
                        i += 1;
                        break;
                    }
                    out.push(if c[i] == '\n' { '\n' } else { ' ' });
                    i += 1;
                }
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    ColonColon,
    Dot,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LAngle,
    RAngle,
    Semi,
    Comma,
    Eq,
    Other(char),
}

fn tokenize(stripped: &str) -> Vec<(Tok, usize)> {
    let bytes = stripped.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    let mut line = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'r'
            && bytes.get(i + 1) == Some(&b'#')
            && bytes
                .get(i + 2)
                .is_some_and(|next| next.is_ascii_alphabetic() || *next == b'_')
        {
            i += 2;
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push((Tok::Ident(stripped[start..i].to_string()), line));
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push((Tok::Ident(stripped[start..i].to_string()), line));
            continue;
        }
        if b == b':' && bytes.get(i + 1) == Some(&b':') {
            toks.push((Tok::ColonColon, line));
            i += 2;
            continue;
        }
        let tok = match b {
            b'.' => Tok::Dot,
            b'(' => Tok::LParen,
            b')' => Tok::RParen,
            b'{' => Tok::LBrace,
            b'}' => Tok::RBrace,
            b'<' => Tok::LAngle,
            b'>' => Tok::RAngle,
            b';' => Tok::Semi,
            b',' => Tok::Comma,
            b'=' => Tok::Eq,
            other => Tok::Other(other as char),
        };
        toks.push((tok, line));
        i += 1;
    }
    toks
}

#[derive(Default)]
struct Aliases {
    fs_mods: BTreeSet<String>,
    file_types: BTreeSet<String>,
    open_options_types: BTreeSet<String>,
    write_fns: BTreeSet<String>,
    o_trunc_consts: BTreeSet<String>,
}

impl Aliases {
    fn total_len(&self) -> usize {
        self.fs_mods.len()
            + self.file_types.len()
            + self.open_options_types.len()
            + self.write_fns.len()
            + self.o_trunc_consts.len()
    }
}

/// Recursively parse a `use` tree (after the `use` keyword up to `;`) to
/// capture `fs`, `File`, `OpenOptions`, `fs::write`, and `fs::*` glob imports.
fn parse_use_tree(toks: &[(Tok, usize)], pos: &mut usize, prefix: &[String], out: &mut Aliases) {
    let mut segs: Vec<String> = prefix.to_vec();
    while *pos < toks.len() {
        match &toks[*pos].0 {
            Tok::Ident(name) => {
                let name = name.clone();
                *pos += 1;
                if *pos < toks.len() && toks[*pos].0 == Tok::ColonColon {
                    segs.push(name);
                    *pos += 1;
                    if *pos < toks.len() && toks[*pos].0 == Tok::LBrace {
                        *pos += 1;
                        while *pos < toks.len() && toks[*pos].0 != Tok::RBrace {
                            parse_use_tree(toks, pos, &segs, out);
                            if *pos < toks.len() && toks[*pos].0 == Tok::Comma {
                                *pos += 1;
                            }
                        }
                        if *pos < toks.len() && toks[*pos].0 == Tok::RBrace {
                            *pos += 1;
                        }
                        return;
                    }
                    continue;
                }
                let mut leaf = segs.clone();
                if name != "self" {
                    leaf.push(name);
                }
                let alias = if *pos + 1 < toks.len()
                    && matches!(&toks[*pos].0, Tok::Ident(kw) if kw == "as")
                {
                    *pos += 1;
                    if let Tok::Ident(a) = &toks[*pos].0 {
                        let a = a.clone();
                        *pos += 1;
                        Some(a)
                    } else {
                        None
                    }
                } else {
                    None
                };
                record_use_leaf(&leaf, alias.as_deref(), out);
                return;
            }
            Tok::Other('*') => {
                if segs
                    .last()
                    .is_some_and(|s| s == "fs" || out.fs_mods.contains(s))
                {
                    out.write_fns.insert("write".to_string());
                    out.file_types.insert("File".to_string());
                    out.open_options_types.insert("OpenOptions".to_string());
                }
                *pos += 1;
                return;
            }
            Tok::LBrace => {
                *pos += 1;
                while *pos < toks.len() && toks[*pos].0 != Tok::RBrace {
                    parse_use_tree(toks, pos, &segs, out);
                    if *pos < toks.len() && toks[*pos].0 == Tok::Comma {
                        *pos += 1;
                    }
                }
                if *pos < toks.len() && toks[*pos].0 == Tok::RBrace {
                    *pos += 1;
                }
                return;
            }
            Tok::Semi | Tok::Comma | Tok::RBrace => return,
            _ => {
                *pos += 1;
            }
        }
    }
}

fn record_use_leaf(path: &[String], alias: Option<&str>, out: &mut Aliases) {
    let Some(last) = path.last().map(String::as_str) else {
        return;
    };
    let prev = path
        .len()
        .checked_sub(2)
        .and_then(|idx| path.get(idx))
        .map(String::as_str);
    let bound = alias.unwrap_or(last);
    if bound == "_" {
        return;
    }
    let prev_is_fs = prev.is_some_and(|p| p == "fs" || out.fs_mods.contains(p));
    let prev_is_local = matches!(prev, None | Some("self" | "super" | "crate")) || prev_is_fs;
    if last == "fs" || (prev_is_local && out.fs_mods.contains(last)) {
        out.fs_mods.insert(bound.to_string());
    }
    if (last == "File" && (prev.is_none() || prev_is_fs))
        || (prev_is_local && out.file_types.contains(last))
    {
        out.file_types.insert(bound.to_string());
    }
    if (last == "OpenOptions" && (prev.is_none() || prev_is_fs))
        || (prev_is_local && out.open_options_types.contains(last))
    {
        out.open_options_types.insert(bound.to_string());
    }
    if (last == "write" && prev_is_fs) || (prev_is_local && out.write_fns.contains(last)) {
        out.write_fns.insert(bound.to_string());
    }
    if last == "O_TRUNC" || (prev_is_local && out.o_trunc_consts.contains(last)) {
        out.o_trunc_consts.insert(bound.to_string());
    }
}

fn collect_aliases(toks: &[(Tok, usize)]) -> Aliases {
    let mut out = Aliases::default();
    out.fs_mods.insert("fs".to_string());
    out.file_types.insert("File".to_string());
    out.open_options_types.insert("OpenOptions".to_string());
    out.o_trunc_consts.insert("O_TRUNC".to_string());

    // Fixed-point loop so `type` aliases declared before `use` statements,
    // chained `type H = G; type G = F;`, `use f::*;`, and chained `use`
    // re-aliases (`use self::w1 as w2;`) resolve regardless of order.
    loop {
        let before = out.total_len();
        let mut i = 0;
        while i < toks.len() {
            match &toks[i].0 {
                Tok::Ident(kw) if kw == "use" => {
                    i += 1;
                    parse_use_tree(toks, &mut i, &[], &mut out);
                    while i < toks.len() && toks[i].0 != Tok::Semi {
                        i += 1;
                    }
                    if i < toks.len() {
                        i += 1;
                    }
                }
                Tok::Ident(kw) if kw == "type" => {
                    // `type Alias[<...>] = ...::File[<...>][ where ...];`
                    if let Some((Tok::Ident(alias), _)) = toks.get(i + 1) {
                        let mut k = i + 2;
                        if toks.get(k).is_some_and(|(t, _)| *t == Tok::LAngle) {
                            let mut angle_depth = 1usize;
                            k += 1;
                            while k < toks.len() && angle_depth > 0 {
                                match toks[k].0 {
                                    Tok::LAngle => angle_depth += 1,
                                    Tok::RAngle => angle_depth -= 1,
                                    _ => {}
                                }
                                k += 1;
                            }
                        }
                        if toks.get(k).is_some_and(|(t, _)| *t == Tok::Eq) {
                            let mut j = k + 1;
                            let mut rhs_angle_depth = 0usize;
                            let mut last_ident: Option<&str> = None;
                            while j < toks.len() && toks[j].0 != Tok::Semi {
                                match &toks[j].0 {
                                    Tok::LAngle => rhs_angle_depth += 1,
                                    Tok::RAngle => {
                                        rhs_angle_depth = rhs_angle_depth.saturating_sub(1);
                                    }
                                    Tok::Ident(kw) if rhs_angle_depth == 0 && kw == "where" => {
                                        while j < toks.len() && toks[j].0 != Tok::Semi {
                                            j += 1;
                                        }
                                        break;
                                    }
                                    Tok::Ident(id) if rhs_angle_depth == 0 => {
                                        last_ident = Some(id.as_str());
                                    }
                                    _ => {}
                                }
                                j += 1;
                            }
                            if let Some(id) = last_ident {
                                if out.file_types.contains(id) {
                                    out.file_types.insert(alias.clone());
                                }
                                if out.open_options_types.contains(id) {
                                    out.open_options_types.insert(alias.clone());
                                }
                            }
                            i = j + usize::from(j < toks.len());
                        } else {
                            i += 1;
                        }
                    } else {
                        i += 1;
                    }
                }
                _ => i += 1,
            }
        }
        if out.total_len() == before {
            break;
        }
    }
    out
}

/// Unwrap outer balanced parentheses and trailing commas around a `.truncate(...)`
/// argument so `(true,)`, `((true))`, and `((false,))` normalize cleanly.
fn unwrap_single_arg(mut slice: &[(Tok, usize)]) -> &[(Tok, usize)] {
    loop {
        while slice.last().is_some_and(|(t, _)| *t == Tok::Comma) {
            slice = &slice[..slice.len() - 1];
        }
        if slice.len() >= 2
            && slice.first().is_some_and(|(t, _)| *t == Tok::LParen)
            && slice.last().is_some_and(|(t, _)| *t == Tok::RParen)
        {
            // Only unwrap if the opening `(` matches the final `)`.
            let mut depth = 0usize;
            let mut closes_at_end = true;
            for (idx, (tok, _)) in slice.iter().enumerate() {
                match tok {
                    Tok::LParen => depth += 1,
                    Tok::RParen => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 && idx + 1 < slice.len() {
                            closes_at_end = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if closes_at_end && depth == 0 {
                slice = &slice[1..slice.len() - 1];
                continue;
            }
        }
        return slice;
    }
}

/// If `toks[idx]` begins a `<...>::` turbofish after an initial `::`, advance
/// past the balanced generic argument list and its trailing `::`.
fn skip_turbofish(toks: &[(Tok, usize)], idx: usize) -> usize {
    if !toks.get(idx).is_some_and(|(t, _)| *t == Tok::LAngle) {
        return idx;
    }
    let mut depth = 1usize;
    let mut k = idx + 1;
    while k < toks.len() && depth > 0 {
        match toks[k].0 {
            Tok::LAngle => depth += 1,
            Tok::RAngle => depth -= 1,
            _ => {}
        }
        k += 1;
    }
    if depth == 0 && toks.get(k).is_some_and(|(t, _)| *t == Tok::ColonColon) {
        k + 1
    } else {
        idx
    }
}

/// Given `rangle_idx` pointing to the closing `>` of a UFCS path `<...>::member`,
/// return the type identifier immediately before any optional generic arguments
/// (e.g. `<std::fs::File>::create`, `<MyFile<'a>>::create`, `<MyFile<0>>::options`).
fn qual_before_ufcs_close(toks: &[(Tok, usize)], rangle_idx: usize) -> Option<&str> {
    let mut k = rangle_idx.checked_sub(1)?;
    while toks[k].0 == Tok::RAngle {
        let mut depth = 1usize;
        while depth > 0 {
            k = k.checked_sub(1)?;
            match toks[k].0 {
                Tok::RAngle => depth += 1,
                Tok::LAngle => depth -= 1,
                _ => {}
            }
        }
        k = k.checked_sub(1)?;
    }
    match &toks[k].0 {
        Tok::Ident(qual) => Some(qual.as_str()),
        _ => None,
    }
}

/// True when `toks[i]` is either an unqualified identifier or a local-module
/// qualified path (`self::x`, `super::x`, `crate::x`), and is neither a `.`
/// method/field access nor a `fn` declaration name.
fn is_unqualified_or_local_ident(toks: &[(Tok, usize)], i: usize) -> bool {
    let prev = i.checked_sub(1).and_then(|p| toks.get(p)).map(|(t, _)| t);
    match prev {
        Some(Tok::Dot) => false,
        Some(Tok::Ident(kw)) if kw == "fn" => false,
        Some(Tok::ColonColon) => i.checked_sub(2).and_then(|p| toks.get(p)).is_some_and(
            |(t, _)| matches!(t, Tok::Ident(m) if matches!(m.as_str(), "self" | "super" | "crate")),
        ),
        _ => true,
    }
}

/// Return true if `toks` references `OpenOptions` (directly or by alias) or
/// `<File_or_alias>[::<...>]::options` / `<File_or_alias[<...>]>::options`,
/// in which case any non-`false` 1-arg `.truncate(...)` fails closed.
fn file_references_open_options(toks: &[(Tok, usize)], aliases: &Aliases) -> bool {
    for (i, (tok, _)) in toks.iter().enumerate() {
        if let Tok::Ident(id) = tok {
            if aliases.open_options_types.contains(id) {
                return true;
            }
            if aliases.file_types.contains(id)
                && toks.get(i + 1).is_some_and(|(t, _)| *t == Tok::ColonColon)
            {
                let next_idx = skip_turbofish(toks, i + 2);
                if matches!(toks.get(next_idx), Some((Tok::Ident(m), _)) if m == "options") {
                    return true;
                }
            }
        }
        if *tok == Tok::RAngle
            && qual_before_ufcs_close(toks, i).is_some_and(|q| aliases.file_types.contains(q))
            && toks.get(i + 1).is_some_and(|(t, _)| *t == Tok::ColonColon)
            && matches!(toks.get(i + 2), Some((Tok::Ident(m), _)) if m == "options")
        {
            return true;
        }
    }
    false
}

/// Return line numbers of every truncating file write in `src` (outside `use`
/// declarations):
/// - `<fs_or_alias>::write` (call, fn pointer, table entry, match arm)
/// - directly imported or glob-imported `std::fs::write` (or alias)
/// - `<File_or_alias>::create` or `<...::File>::create`
/// - `<OpenOptions_or_alias>::truncate` or `<...::OpenOptions>::truncate`
/// - `.truncate(true)` (including trailing commas / parens) and any unclassifiable
///   non-`false` 1-arg `.truncate(<expr>)` in a file referencing `OpenOptions` or `File::options`
/// - `O_TRUNC` flag usage (e.g. `custom_flags(libc::O_TRUNC)`)
fn find_truncating_write_lines(src: &str) -> Vec<usize> {
    let stripped = strip_comments_and_literals(src);
    let toks = tokenize(&stripped);
    let aliases = collect_aliases(&toks);
    let uses_open_options = file_references_open_options(&toks, &aliases);

    let mut hits = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        // Skip `use ...;` statements so `use std::fs::write;` itself is not
        // counted as a write site.
        if matches!(&toks[i].0, Tok::Ident(kw) if kw == "use") {
            while i < toks.len() && toks[i].0 != Tok::Semi {
                i += 1;
            }
            if i < toks.len() {
                i += 1;
            }
            continue;
        }

        // Pattern A: `<fs_alias>::write`, `<File_alias>[::<...>]::create`,
        // or `<OpenOptions_alias>[::<...>]::truncate`
        if let Tok::Ident(qual) = &toks[i].0
            && toks.get(i + 1).is_some_and(|(t, _)| *t == Tok::ColonColon)
        {
            let next_idx = skip_turbofish(&toks, i + 2);
            if let Some((Tok::Ident(member), line)) = toks.get(next_idx) {
                if member == "write" && aliases.fs_mods.contains(qual) {
                    hits.push(*line);
                    i = next_idx + 1;
                    continue;
                }
                if member == "create" && aliases.file_types.contains(qual) {
                    hits.push(*line);
                    i = next_idx + 1;
                    continue;
                }
                if member == "truncate" && aliases.open_options_types.contains(qual) {
                    hits.push(*line);
                    i = next_idx + 1;
                    continue;
                }
            }
        }

        // Pattern B: UFCS `<File>::create`, `<std::fs::File>::create`,
        // `<MyFile<'a>>::create`, `<MyFile<0>>::create`, or `<OpenOptions>::truncate`
        if toks[i].0 == Tok::RAngle
            && let Some(qual) = qual_before_ufcs_close(&toks, i)
            && toks.get(i + 1).is_some_and(|(t, _)| *t == Tok::ColonColon)
            && let Some((Tok::Ident(member), line)) = toks.get(i + 2)
            && ((member == "create" && aliases.file_types.contains(qual))
                || (member == "truncate" && aliases.open_options_types.contains(qual)))
        {
            hits.push(*line);
            i += 3;
            continue;
        }

        // Pattern C: `.truncate(...)`
        if toks[i].0 == Tok::Dot
            && matches!(toks.get(i + 1), Some((Tok::Ident(m), _)) if m == "truncate")
            && toks.get(i + 2).is_some_and(|(t, _)| *t == Tok::LParen)
        {
            let hit_line = toks[i + 1].1;
            let mut depth = 1usize;
            let mut j = i + 3;
            while j < toks.len() && depth > 0 {
                match toks[j].0 {
                    Tok::LParen => depth += 1,
                    Tok::RParen => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            if depth != 0 {
                // Unbalanced parens: fail closed.
                hits.push(hit_line);
                i += 3;
                continue;
            }
            let close_idx = j - 1;
            let inner = unwrap_single_arg(&toks[i + 3..close_idx]);
            let is_literal_true = matches!(inner, [(Tok::Ident(v), _)] if v == "true");
            let is_literal_false = matches!(inner, [(Tok::Ident(v), _)] if v == "false");
            // Rust has no implicit int-to-bool coercion, so a bare integer
            // literal (e.g. `vec.truncate(10)`) cannot compile as
            // `OpenOptions::truncate(bool)`. Any other non-`false` argument
            // (identifier, constant, expression) in a file referencing
            // `OpenOptions` or `File::options` fails closed.
            let is_integer_literal = !inner.is_empty()
                && matches!(inner[0].0, Tok::Other(c) if c.is_ascii_digit())
                && inner.iter().all(|(t, _)| match t {
                    Tok::Other(c) => c.is_ascii_digit() || *c == '_',
                    Tok::Ident(s) => s == "usize",
                    _ => false,
                });
            if is_literal_true
                || (!inner.is_empty()
                    && !is_literal_false
                    && !is_integer_literal
                    && uses_open_options)
            {
                hits.push(hit_line);
            }
            // Advance past `.truncate(` only so any expression nested inside the
            // argument list (e.g. `v.truncate({ std::fs::write(...); 0 })`) is
            // still scanned by Patterns A-E.
            i += 3;
            continue;
        }

        // Pattern D: `O_TRUNC` flag or `use`-aliased `O_TRUNC` constant
        // (e.g. `libc::O_TRUNC`, `use libc::O_TRUNC as T; custom_flags(T)`).
        if let Tok::Ident(id) = &toks[i].0
            && aliases.o_trunc_consts.contains(id)
            && (id == "O_TRUNC" || is_unqualified_or_local_ident(&toks, i))
        {
            hits.push(toks[i].1);
            i += 1;
            continue;
        }

        // Pattern E: bare or local-module-qualified imported `write` (or alias
        // of `std::fs::write`), e.g. `write(...)`, `self::write(...)`, `super::w1(...)`.
        if let Tok::Ident(name) = &toks[i].0
            && aliases.write_fns.contains(name)
            && is_unqualified_or_local_ident(&toks, i)
        {
            hits.push(toks[i].1);
            i += 1;
            continue;
        }

        i += 1;
    }
    hits
}

/// Strip standalone `#[cfg(test)]` / `#[cfg(all(..., test, ...))]` or `#[test]`
/// functions/modules (e.g. `#[cfg(test)] fn recovery_test_barrier` or a
/// top-level `#[test] fn`) that `cfg_test_modules::strip_cfg_test_inline_mods`
/// leaves in place. Only `fn` and `mod` declarations are stripped (never struct
/// fields or statements), blanking ONLY the exact character span of the test
/// item up to its closing `}` (or `;`) while preserving newlines and any
/// production code that follows on the closing line. Fails closed if braces are
/// unbalanced.
fn strip_test_only_items(src: &str) -> String {
    let masked = strip_comments_and_literals(src);
    let orig_chars: Vec<char> = src.chars().collect();
    let masked_chars: Vec<char> = masked.chars().collect();
    assert_eq!(
        orig_chars.len(),
        masked_chars.len(),
        "strip_comments_and_literals must preserve 1:1 char offsets"
    );
    let mut out_chars = orig_chars;

    // Record (char_start, char_end) for each line (excluding trailing '\n').
    let mut line_spans: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for (idx, &ch) in masked_chars.iter().enumerate() {
        if ch == '\n' {
            line_spans.push((start, idx));
            start = idx + 1;
        }
    }
    if start < masked_chars.len() {
        line_spans.push((start, masked_chars.len()));
    }

    let line_str = |li: usize| -> String {
        let (a, b) = line_spans[li];
        masked_chars[a..b].iter().collect()
    };

    let mut i = 0;
    while i < line_spans.len() {
        let line_text = line_str(i);
        let trimmed = line_text.trim();
        let is_test_attr = cfg_test_modules::cfg_requires_test(trimmed)
            || trimmed == "#[test]"
            || trimmed == "#[tokio::test]"
            || trimmed.starts_with("#[tokio::test(");
        if is_test_attr {
            let mut d_at = i + 1;
            while d_at < line_spans.len() {
                let t = line_str(d_at);
                let tr = t.trim();
                if tr.is_empty() || tr.starts_with("#[") {
                    d_at += 1;
                } else {
                    break;
                }
            }
            if d_at < line_spans.len() {
                let decl_line = line_str(d_at);
                let mut rest = decl_line.trim();
                if let Some(after_pub) = rest.strip_prefix("pub(") {
                    if let Some(close) = after_pub.find(')') {
                        rest = after_pub[close + 1..].trim_start();
                    }
                } else if let Some(after_pub) = rest.strip_prefix("pub ") {
                    rest = after_pub.trim_start();
                }
                for kw in ["async ", "const ", "unsafe "] {
                    if let Some(after) = rest.strip_prefix(kw) {
                        rest = after.trim_start();
                    }
                }
                if rest.starts_with("fn ") || rest.starts_with("mod ") {
                    let item_start = line_spans[i].0;
                    let decl_start = line_spans[d_at].0;
                    // Scan forward from `decl_start` to the first `{` or `;`.
                    let mut p = decl_start;
                    while p < masked_chars.len() && masked_chars[p] != '{' && masked_chars[p] != ';'
                    {
                        p += 1;
                    }
                    let item_end = if masked_chars.get(p) == Some(&'{') {
                        let mut depth = 0usize;
                        let mut q = p;
                        let mut found = None;
                        while q < masked_chars.len() {
                            match masked_chars[q] {
                                '{' => depth += 1,
                                '}' => {
                                    depth -= 1;
                                    if depth == 0 {
                                        found = Some(q);
                                        break;
                                    }
                                }
                                _ => {}
                            }
                            q += 1;
                        }
                        found
                    } else if masked_chars.get(p) == Some(&';') {
                        Some(p)
                    } else {
                        None
                    };

                    if let Some(end_char) = item_end {
                        for ch in &mut out_chars[item_start..=end_char] {
                            if *ch != '\n' {
                                *ch = ' ';
                            }
                        }
                        // Advance to the line strictly after `end_char`.
                        while i < line_spans.len() && line_spans[i].1 <= end_char {
                            i += 1;
                        }
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out_chars.into_iter().collect()
}

fn check_sources(
    sources: &[(String, String)],
    allowlist: &[(&str, usize, &str)],
) -> Result<(), Vec<String>> {
    let mut expected: BTreeMap<&str, (usize, &str)> = BTreeMap::new();
    for &(path, count, reason) in allowlist {
        assert!(
            !reason.trim().is_empty(),
            "allowlist entry {path} lacks a reason"
        );
        assert!(
            expected.insert(path, (count, reason)).is_none(),
            "duplicate allowlist entry for {path}"
        );
    }

    let mut actual: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (rel, text) in sources {
        let prod_only = strip_test_only_items(text);
        let lines = find_truncating_write_lines(&prod_only);
        if !lines.is_empty() {
            actual.insert(rel.as_str(), lines);
        }
    }

    let mut violations = Vec::new();
    for (&path, lines) in &actual {
        match expected.get(path) {
            None => violations.push(format!(
                "{path}: {} truncating write site(s) at lines {lines:?} not in ALLOWLIST \
                 (route through snapshot_file::write_replacing)",
                lines.len()
            )),
            Some(&(ceiling, _)) if lines.len() != ceiling => violations.push(format!(
                "{path}: found {} truncating write site(s) at lines {lines:?}, allowlist pins {ceiling}",
                lines.len()
            )),
            Some(_) => {}
        }
    }
    for &path in expected.keys() {
        if !actual.contains_key(path) {
            violations.push(format!(
                "{path}: pinned in ALLOWLIST but has 0 production truncating write sites (remove stale entry)"
            ));
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn dir_contains_rs_file(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return true; // fail closed on unreadable directory
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return true; // fail closed on unreadable entry
        };
        let path = entry.path();
        if path.is_dir() {
            if dir_contains_rs_file(&path) {
                return true;
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            return true;
        }
    }
    false
}

#[test]
fn no_truncating_write_outside_allowlist_10257() {
    assert!(
        !ALLOWLIST
            .iter()
            .any(|(path, _, _)| *path == "src/cli/governance_migrate.rs"),
        "src/cli/governance_migrate.rs must never be on the truncating-write allowlist"
    );
    for &(dir, reason) in EXCLUDED_NON_PRODUCTION_DIRS {
        assert_ne!(
            dir, "src",
            "src/ must never be in EXCLUDED_NON_PRODUCTION_DIRS"
        );
        assert_ne!(
            dir, "crates",
            "crates/ must never be in EXCLUDED_NON_PRODUCTION_DIRS"
        );
        assert!(
            !reason.trim().is_empty(),
            "excluded dir {dir} lacks a reason"
        );
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let excluded_set: BTreeSet<&str> = EXCLUDED_NON_PRODUCTION_DIRS
        .iter()
        .map(|(dir, _)| *dir)
        .collect();
    let mut unlisted_rs_dirs = Vec::new();
    for entry in std::fs::read_dir(root).expect("read crate root") {
        let entry = entry.expect("root dir entry");
        if !entry.file_type().expect("entry type").is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "src" || name_str == "crates" || excluded_set.contains(name_str.as_ref()) {
            continue;
        }
        if dir_contains_rs_file(&entry.path()) {
            unlisted_rs_dirs.push(name_str.into_owned());
        }
    }
    assert!(
        unlisted_rs_dirs.is_empty(),
        "top-level directories containing .rs files must be scanned or listed in \
         EXCLUDED_NON_PRODUCTION_DIRS with a reason: {unlisted_rs_dirs:?}"
    );
    let sources = cfg_test_modules::production_sources(root);
    if let Err(violations) = check_sources(&sources, ALLOWLIST) {
        panic!(
            "#10257 truncating-write ratchet failed:\n{}",
            violations.join("\n")
        );
    }
}

/// Mutant matrix proving every required spelling, alias, container form, and
/// out-of-directory file trips the ratchet, while non-truncating controls pass.
#[test]
fn ratchet_catches_every_truncating_write_spelling_and_container_10257() {
    let empty_allowlist: &[(&str, usize, &str)] = &[];
    let mutants: &[(&str, &str, &str)] = &[
        (
            "std::fs::write direct",
            "src/cli/governance_migrate.rs",
            "pub fn f(p: &std::path::Path) { let _ = std::fs::write(p, b\"x\"); }",
        ),
        (
            "fs::write via use std::fs",
            "src/cli/governance_migrate.rs",
            "use std::fs;\npub fn f(p: &std::path::Path) { let _ = fs::write(p, b\"x\"); }",
        ),
        (
            "direct use std::fs::write",
            "src/cli/governance_migrate.rs",
            "use std::fs::write;\npub fn f(p: &std::path::Path) { let _ = write(p, b\"x\"); }",
        ),
        (
            "File::create via use std::fs::File",
            "src/cli/governance_migrate.rs",
            "use std::fs::File;\npub fn f(p: &std::path::Path) { let _ = File::create(p); }",
        ),
        (
            "OpenOptions::new().write(true).truncate(true)",
            "src/cli/governance_migrate.rs",
            "use std::fs::OpenOptions;\npub fn f(p: &std::path::Path) {\n    let _ = OpenOptions::new()\n        .write(true)\n        .truncate(true)\n        .open(p);\n}",
        ),
        (
            "alias use std::fs as f; f::write",
            "src/cli/governance_migrate.rs",
            "use std::fs as f;\npub fn g(p: &std::path::Path) { let _ = f::write(p, b\"x\"); }",
        ),
        (
            "alias use std::fs::write as w; w(...)",
            "src/cli/governance_migrate.rs",
            "use std::fs::{self, write as w};\npub fn g(p: &std::path::Path) { let _ = w(p, b\"x\"); }",
        ),
        (
            "File alias via use std::fs::File as F",
            "src/cli/governance_migrate.rs",
            "use std::fs::File as F;\npub fn g(p: &std::path::Path) { let _ = F::create(p); }",
        ),
        (
            "reversed chained type alias before use",
            "src/cli/governance_migrate.rs",
            "type H = G;\ntype G = F;\npub fn g(p: &std::path::Path) { let _ = H::create(p); }\nuse std::fs::File as F;",
        ),
        (
            "glob import use std::fs::*",
            "src/cli/governance_migrate.rs",
            "use std::fs::*;\npub fn g(p: &std::path::Path) { let _ = write(p, b\"x\"); }",
        ),
        (
            "UFCS OpenOptions::truncate",
            "src/cli/governance_migrate.rs",
            "use std::fs::OpenOptions;\npub fn g(p: &std::path::Path) {\n    let mut o = OpenOptions::new();\n    let _ = OpenOptions::truncate(&mut o, true).write(true).open(p);\n}",
        ),
        (
            "aliased OpenOptions::truncate via use + type",
            "src/cli/governance_migrate.rs",
            "type Opts = O;\npub fn g(p: &std::path::Path) {\n    let mut o = Opts::new();\n    let _ = Opts::truncate(&mut o, true).write(true).open(p);\n}\nuse std::fs::OpenOptions as O;",
        ),
        (
            "OpenOptions .truncate(true,) with trailing comma",
            "src/cli/governance_migrate.rs",
            "use std::fs::OpenOptions;\npub fn g(p: &std::path::Path) {\n    let _ = OpenOptions::new().write(true).truncate(true,).open(p);\n}",
        ),
        (
            "OpenOptions .truncate((true)) parenthesized",
            "src/cli/governance_migrate.rs",
            "use std::fs::OpenOptions;\npub fn g(p: &std::path::Path) {\n    let _ = OpenOptions::new().write(true).truncate((true)).open(p);\n}",
        ),
        (
            "OpenOptions .truncate(CONST) via bool constant",
            "src/cli/governance_migrate.rs",
            "use std::fs::OpenOptions;\nconst DO_TRUNCATE: bool = true;\npub fn g(p: &std::path::Path) {\n    let _ = OpenOptions::new().write(true).truncate(DO_TRUNCATE).open(p);\n}",
        ),
        (
            "OpenOptions .truncate(flag) non-literal variable fail-closed",
            "src/cli/governance_migrate.rs",
            "use std::fs::OpenOptions;\npub fn g(p: &std::path::Path, flag: bool) {\n    let _ = OpenOptions::new().write(true).truncate(flag).open(p);\n}",
        ),
        (
            "File::options().truncate(flag) fail-closed",
            "src/cli/governance_migrate.rs",
            "use std::fs::File;\npub fn g(p: &std::path::Path, flag: bool) {\n    let _ = File::options().write(true).truncate(flag).open(p);\n}",
        ),
        (
            "OpenOptions custom_flags(libc::O_TRUNC)",
            "src/cli/governance_migrate.rs",
            "use std::fs::OpenOptions;\nuse std::os::unix::fs::OpenOptionsExt;\npub fn g(p: &std::path::Path) {\n    let _ = OpenOptions::new().write(true).custom_flags(libc::O_TRUNC).open(p);\n}",
        ),
        (
            "raw identifier std::fs::r#write",
            "src/cli/governance_migrate.rs",
            "pub fn g(p: &std::path::Path) { let _ = std::fs::r#write(p, b\"x\"); }",
        ),
        (
            "raw identifier File::r#create",
            "src/cli/governance_migrate.rs",
            "use std::fs::File;\npub fn g(p: &std::path::Path) { let _ = File::r#create(p); }",
        ),
        (
            "raw identifier .r#truncate(true)",
            "src/cli/governance_migrate.rs",
            "use std::fs::OpenOptions;\npub fn g(p: &std::path::Path) {\n    let _ = OpenOptions::new().write(true).r#truncate(true).open(p);\n}",
        ),
        (
            "const/static/slice/array/match container form",
            "src/cli/governance_migrate.rs",
            "const FNS: &[fn(&std::path::Path) -> std::io::Result<std::fs::File>] = &[std::fs::File::create];\nstatic TBL: [fn(&std::path::Path) -> std::io::Result<std::fs::File>; 1] = [std::fs::File::create];\npub fn g(k: bool) {\n    let _ = match k { true => FNS[0], false => TBL[0] };\n}",
        ),
        (
            "trailing production code on closing brace line of #[test] fn",
            "src/cli/governance_migrate.rs",
            "#[test]\nfn unit_test_fn() { let _ = std::fs::write(\"x\", b\"test-only\"); } pub fn prod(p: &std::path::Path) { let _ = std::fs::write(p, b\"prod-leak\"); }",
        ),
        (
            "nested std::fs::write inside Vec::truncate argument",
            "src/cli/governance_migrate.rs",
            "pub fn g(p: &std::path::Path, v: &mut Vec<u8>) { v.truncate({ let _ = std::fs::write(p, b\"x\"); 0 }); }",
        ),
        (
            "chained use re-aliasing self::w1 as w2",
            "src/cli/governance_migrate.rs",
            "use std::fs::write as w1;\nuse self::w1 as w2;\npub fn g(p: &std::path::Path) { let _ = w2(p, b\"x\"); }",
        ),
        (
            "chained use re-aliasing fs module self::f1 as f2",
            "src/cli/governance_migrate.rs",
            "use std::fs as f1;\nuse self::f1 as f2;\npub fn g(p: &std::path::Path) { let _ = f2::write(p, b\"x\"); }",
        ),
        (
            "module-qualified self::write for imported std::fs::write",
            "src/cli/governance_migrate.rs",
            "use std::fs::write;\npub fn g(p: &std::path::Path) { let _ = self::write(p, b\"x\"); }",
        ),
        (
            "module-qualified self::w1 and super::w1 for aliased write",
            "src/cli/governance_migrate.rs",
            "use std::fs::write as w1;\nmod inner { pub fn g(p: &std::path::Path) { let _ = super::w1(p, b\"x\"); } }",
        ),
        (
            "parameterized lifetime type alias <MyFile<'a>>::create",
            "src/cli/governance_migrate.rs",
            "type MyFile<'a> = std::fs::File;\npub fn g<'a>(p: &'a std::path::Path) { let _ = <MyFile<'a>>::create(p); }",
        ),
        (
            "parameterized const-generic type alias <MyFile<0>>::create and turbofish",
            "src/cli/governance_migrate.rs",
            "type MyFile<const N: usize = 0> = std::fs::File;\npub fn g(p: &std::path::Path) { let _ = <MyFile<0>>::create(p); let _ = MyFile::<0>::create(p); }",
        ),
        (
            "chained parameterized type alias type M2<'a> = MyFile<'a>",
            "src/cli/governance_migrate.rs",
            "type MyFile<'a> = std::fs::File;\ntype M2<'a> = MyFile<'a>;\npub fn g<'a>(p: &'a std::path::Path) { let _ = M2::create(p); }",
        ),
        (
            "parameterized File alias MyFile::<0>::options().truncate(flag)",
            "src/cli/governance_migrate.rs",
            "type MyFile<const N: usize = 0> = std::fs::File;\npub fn g(p: &std::path::Path, flag: bool) { let _ = MyFile::<0>::options().write(true).truncate(flag).open(p); }",
        ),
        (
            "parameterized File alias <MyFile<'a>>::options().truncate(flag)",
            "src/cli/governance_migrate.rs",
            "type MyFile<'a> = std::fs::File;\npub fn g<'a>(p: &'a std::path::Path, flag: bool) { let _ = <MyFile<'a>>::options().write(true).truncate(flag).open(p); }",
        ),
        (
            "use-aliased libc::O_TRUNC as T and chained self::T as T2",
            "src/cli/governance_migrate.rs",
            "use libc::O_TRUNC as T1;\nuse self::T1 as T2;\nuse std::fs::OpenOptions;\nuse std::os::unix::fs::OpenOptionsExt;\npub fn g(p: &std::path::Path) { let _ = OpenOptions::new().write(true).custom_flags(self::T2).open(p); }",
        ),
        (
            "site in another directory outside src/cli/",
            "src/storage/other_dir/writer.rs",
            "pub fn g(p: &std::path::Path) { let _ = std::fs::write(p, b\"x\"); }",
        ),
    ];

    let mut missed = Vec::new();
    for &(label, path, body) in mutants {
        let sources = vec![(path.to_string(), body.to_string())];
        match check_sources(&sources, empty_allowlist) {
            Ok(()) => missed.push(label),
            Err(err) => assert!(
                err.iter().any(|msg| msg.starts_with(path)),
                "mutant `{label}` must name `{path}`, got {err:?}"
            ),
        }
    }
    assert!(
        missed.is_empty(),
        "mutants bypassed A11 ratchet: {missed:?}"
    );

    // Non-truncating controls + #[test] / #[cfg(test)] items must report 0 sites,
    // while a production write directly after a #[test] fn must still be caught.
    let clean = vec![(
        "src/cli/governance_migrate.rs".to_string(),
        r#"
// std::fs::write(p, b"comment")
/* File::create(p) */
const DOC: &str = "std::fs::write OpenOptions::new().truncate(true)";
#[cfg(test)]
fn test_helper(p: &std::path::Path) {
    let _ = std::fs::write(p, b"test-only");
}
#[test]
fn unit_test_fn() {
    let _ = std::fs::write("x", b"test-only");
}
pub fn safe(p: &std::path::Path, v: &mut Vec<u8>) {
    v.truncate(10);
    let _ = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(p);
    let _ = std::fs::OpenOptions::new().write(true).create(true).truncate((false,)).open(p);
}
"#
        .to_string(),
    )];
    check_sources(&clean, empty_allowlist).expect("non-truncating controls must pass");

    let after_test_mutant = vec![(
        "src/cli/governance_migrate.rs".to_string(),
        r#"
#[test]
fn unit_test_fn() {
    let _ = std::fs::write("x", b"test-only");
}
pub fn leaked_prod(p: &std::path::Path) {
    let _ = std::fs::write(p, b"prod-leak");
}
"#
        .to_string(),
    )];
    let err = check_sources(&after_test_mutant, empty_allowlist)
        .expect_err("production write after #[test] fn must still fail the ratchet");
    assert!(
        err.iter()
            .any(|msg| msg.starts_with("src/cli/governance_migrate.rs: 1 truncating write")),
        "expected exactly 1 prod site after #[test] fn, got {err:?}"
    );

    // Table-swap mutant: pinning a different path or wrong count must fail.
    let swapped_allowlist: &[(&str, usize, &str)] = &[("src/other/file.rs", 1, "swapped member")];
    let err = check_sources(&after_test_mutant, swapped_allowlist)
        .expect_err("swapped allowlist member must fail the ratchet");
    assert_eq!(
        err.len(),
        2,
        "expected unallowlisted + stale entry, got {err:?}"
    );
}

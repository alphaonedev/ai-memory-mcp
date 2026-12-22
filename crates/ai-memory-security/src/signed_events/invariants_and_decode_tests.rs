//! Unit tests for `payload_hash` invariants and the repo-wide append-only check.

use super::*;

#[test]
fn payload_hash_is_sha256_32_bytes() {
    let h = payload_hash(b"hello world");
    assert_eq!(h.len(), 32, "SHA-256 digest is 32 bytes");
    // Stable across calls.
    assert_eq!(h, payload_hash(b"hello world"));
    // Sensitive to input.
    assert_ne!(h, payload_hash(b"hello worle"));
}

#[test]
fn payload_hash_known_vector() {
    // SHA-256 of the empty input must be the well-known constant
    // e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855.
    let h = payload_hash(b"");
    let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

/// Append-only invariant: there's no public function to UPDATE
/// or DELETE rows from `signed_events`, and no `UPDATE
/// signed_events` / `DELETE FROM signed_events` SQL string
/// appears in any *non-comment* source line under `src/`.
///
/// The check strips Rust line comments (`//...`) and intra-line
/// `/* ... */` blocks before searching, so the doc-comments in
/// this module and in `db.rs` that *describe* the contract
/// (and therefore must contain the forbidden phrases verbatim)
/// don't trigger a false positive. A real SQL-string call site
/// — `conn.execute("UPDATE signed_events SET ...", ...)` —
/// would survive the comment strip and trip the assertion.
///
/// # v34 migration backfill carve-out
///
/// `src/storage/migrations.rs::migrate_v34_backfill_chain` and
/// `src/store/postgres.rs::migrate_v33` each issue a
/// `UPDATE signed_events SET prev_hash = ?, sequence = ?` to
/// stamp the cross-row chain columns on pre-existing rows. These
/// are migration-time one-shot updates against rows whose
/// `sequence` column is still NULL (i.e. never-stamped) — they
/// do NOT mutate post-backfill rows. The carve-out is path-
/// scoped: the test still flags any UPDATE/DELETE in non-
/// migration files (the production write paths under
/// `signed_events.rs`, the MCP/HTTP handlers, etc.).
#[test]
fn append_only_invariant_no_mutators_in_src() {
    let ws_root = crate::workspace_paths::workspace_root();
    let src_roots = crate::workspace_paths::workspace_source_roots(&ws_root);
    assert!(
        !src_roots.is_empty(),
        "workspace_source_roots must not be empty"
    );
    // Two forbidden patterns. We split each into halves and
    // concat at runtime so the grep still flags real call sites
    // even if a future contributor copy-pastes a literal needle
    // into a doc comment elsewhere.
    let forbidden: [String; 2] = [
        format!("{} signed_events", "UPDATE"),
        format!("{} signed_events", "DELETE FROM"),
    ];
    // Files allowed to contain the v34 backfill UPDATE — these
    // are the migration paths described in the doc comment above.
    // Matched by canonical logical `src/...` path across all workspace
    // source roots so single-crate and Stage-A layouts match identically.
    let migration_carveouts: [&str; 2] = [
        "src/storage/migrations/backup_and_backfill.rs",
        "crates/ai-memory-store-postgres/src/postgres/migrations_v27_v42.rs",
    ];
    // Test-only tamper fixtures (`#[cfg(test)]`) that intentionally
    // mutate `signed_events` to verify tamper detection.
    let test_tamper_carveouts: [&str; 1] = ["src/portability/import_lineage_rebind_10027_tests.rs"];
    let mut hits: Vec<String> = Vec::new();
    let mut scanned = 0_usize;
    for src_root in &src_roots {
        walk_rs_files(src_root, &mut |path, contents| {
            scanned += 1;
            let logical = crate::workspace_paths::logical_src_rel(src_root, path)
                .expect("walked path under src_root");
            // Skip the v34 backfill UPDATE in migration paths.
            if test_tamper_carveouts.contains(&logical.as_str()) {
                return;
            }
            let is_carveout = migration_carveouts.contains(&logical.as_str());
            let stripped = strip_rust_comments(contents);
            for needle in &forbidden {
                if !stripped.contains(needle.as_str()) {
                    continue;
                }
                if is_carveout && needle.starts_with("UPDATE") {
                    // Carve-out: backfill is allowed to UPDATE.
                    // DELETE FROM is still flagged.
                    continue;
                }
                hits.push(format!("{}: {}", path.display(), needle));
            }
        });
    }
    assert!(
        scanned > 100,
        "append-only invariant scan must see the whole source tree (got {scanned} files)"
    );
    assert!(
        hits.is_empty(),
        "found forbidden mutator(s) on signed_events: {hits:?} \
         — append-only invariant requires zero UPDATE/DELETE call sites in production code \
         (the v34 backfill UPDATE in migrations.rs / postgres.rs is the only allowed exception)"
    );
}

/// Strip Rust line comments (`//...`) and single-line block
/// comments (`/* ... */`). Multi-line block comments are
/// rare in this codebase; an unmatched `/*` falls through and
/// leaves the rest of the file intact, which is fine — the
/// grep is a guard, not a parser.
fn strip_rust_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        // Drop everything from the first `//` onward. We don't
        // try to honour `//` inside a string literal — none of
        // the production code under `src/` quotes these
        // forbidden phrases inside a string except the
        // legitimate signed_events.sql include path, which the
        // outer needle ("UPDATE signed_events") doesn't match.
        let line_no_line_comment = match line.find("//") {
            Some(idx) => &line[..idx],
            None => line,
        };
        // Strip /* ... */ blocks that open and close on the
        // same line. Good enough for the doc-comment patterns
        // that exist today.
        let mut buf = String::from(line_no_line_comment);
        while let (Some(start), Some(end_rel)) = (buf.find("/*"), buf.find("*/").map(|i| i + 2)) {
            if end_rel <= start {
                break;
            }
            buf.replace_range(start..end_rel, "");
        }
        out.push_str(&buf);
        out.push('\n');
    }
    out
}

fn walk_rs_files(dir: &std::path::Path, visit: &mut dyn FnMut(&std::path::Path, &str)) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_rs_files(&path, visit);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            if let Ok(contents) = std::fs::read_to_string(&path) {
                visit(&path, &contents);
            }
        }
    }
}

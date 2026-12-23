// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #4090 — every lib-test that CAPTURES `tracing` output must run its body
//! alone in a re-exec'd child process.
//!
//! The `tracing` callsite-interest cache and the global max-level hint are
//! process-global. In the shared lib test binary a sibling test on another
//! thread (no subscriber, or a lower-level one) can race a thread-local
//! `set_default` / `with_default` capture so the capture reads NOTHING (the
//! #3426 / #4088 mechanism). A present-plus-absent capture then flakes red;
//! an absence-only capture passes VACUOUSLY — for a secret-redaction guard
//! such as #1579 A3 that is the worst direction.
//!
//! #4088 isolated seven sites with `crate::config::run_env_isolated_child_or_spawn`
//! and #4090 isolates the last one (`daemon_runtime`). This census closes the
//! CLASS: it scans `src/` for every thread-local subscriber install and
//! requires, for the enclosing function, one of:
//!
//! 1. an isolation guard `run_env_isolated_child_or_spawn("<path>")` that
//!    appears BEFORE the install and whose exact path ends in
//!    `::<enclosing fn name>` (a copy-pasted guard naming another test fails);
//! 2. the enclosing function is a capture HELPER: then every call of that
//!    helper in the same file must itself satisfy (1);
//! 3. the site is listed as IMMUNE with a written reason (it never reads a
//!    capture through the callsite cache).
//!
//! Stale allowlist entries fail too, so the lists cannot rot — including a
//! PENDING entry whose test has since been guarded (#4327).

//
#[allow(unused_imports)]
use crate::pathpin;

use std::fs;
use std::path::{Path, PathBuf};

/// Thread-local subscriber installs that start a capture.
const INSTALL_PATTERNS: &[&str] = &[
    "subscriber::set_default(",
    "subscriber::with_default(",
    "dispatcher::set_default(",
    "dispatcher::with_default(",
    // Bare forms after a `use` (`set_default(sub)`) and the builder method
    // `SubscriberInitExt::set_default` (`fmt().with_writer(..).set_default()`):
    // a qualified-path-only list would pass vacuously on a new unguarded site.
    "set_default(",
    "with_default(",
];

/// Bare imports and builder methods must start at an identifier boundary.
/// Qualified install patterns keep their existing matching semantics (#8652).
fn contains_install(line: &str) -> bool {
    INSTALL_PATTERNS.iter().any(|pattern| {
        line.match_indices(pattern).any(|(start, _)| {
            pattern.contains("::")
                || start == 0
                || !line.as_bytes()[start - 1].is_ascii_alphanumeric()
                    && line.as_bytes()[start - 1] != b'_'
        })
    })
}

const GUARD: &str = "run_env_isolated_child_or_spawn(";

/// (file, fn): capture helpers whose CALLERS must be isolated. A caller that
/// is itself listed here is followed in turn (same file).
const HELPERS: &[(&str, &str)] = &[
    (
        "crates/ai-memory-mcp/src/span_capture_4088_tests.rs",
        "run_with_capture",
    ),
    (
        "crates/ai-memory-mcp/src/provider_echo_sinks_3648_tests.rs",
        "assert_sink",
    ),
    (
        "crates/ai-memory-mcp/src/provider_echo_sinks_3648_tests.rs",
        "run_matrix",
    ),
    (
        "crates/ai-memory-engine/src/subscriptions/scan_failure_tests.rs",
        "captured",
    ),
];

/// (file, enclosing fn, tracking): known-unguarded sites whose guard is
/// already written but rides another landing unit. Accepted ONLY while no
/// isolation guard (exact path or not) precedes the site: once any guard
/// lands the entry is stale and the census fails (#4327), so the landing unit
/// must remove it in the same change.
const PENDING: &[(&str, &str, &str)] = &[(
    "crates/ai-memory-federation/src/tests/quorum_broadcast.rs",
    "broadcast_emits_entry_line_log_for_track_d_grep",
    "#4088 guard f57aa7e05 rides the lane A federation-wire batch (a watched \
     cert path, not editable outside that batch)",
)];

/// (file, enclosing fn, reason): installs that never read a capture through
/// the process-global callsite cache.
const IMMUNE: &[(&str, &str, &str)] = &[
    (
        "crates/ai-memory-security/src/logging.rs",
        "build_log_pipeline",
        "production fn, not a test: the scoped dispatcher only EMITS the one-shot \
         unrecognised-sink warning into the pipeline's own sink and reads no \
         capture back through the callsite-interest cache; a test cannot be \
         guarded inside production code, and every lib test that reads the \
         pipeline's output carries its own #4090 guard (#3651, #4090)",
    ),
    (
        "crates/ai-memory-security/src/logging.rs",
        "filter_admits_3650",
        "writer is io::sink; asserts dispatch.enabled() on synthetic metadata, \
         which never consults the callsite-interest cache (f2r, #4088 review)",
    ),
    (
        "crates/ai-memory-security/src/logging.rs",
        "default_filter_admits_every_explicit_target_3650",
        "#3650 census: writer is io::sink; asserts dispatch.enabled() on \
         synthetic metadata (f2r, #4088 review)",
    ),
    (
        "crates/ai-memory-security/src/runtime_context.rs",
        "spawn_blocking_with_tracing",
        "production helper, not a test: propagates the caller's existing \
         dispatcher and current span onto Tokio's blocking pool so scoped \
         subscribers observe events across spawn_blocking without installing \
         or reading a test capture (#10749, #3426, #7596, #4090)",
    ),
];

fn walk_rs(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Name of the fn declared on `line`, if any (`fn`, `async fn`, `pub fn`, ...).
fn fn_name(line: &str) -> Option<&str> {
    let t = line.trim_start();
    if t.starts_with("//") {
        return None;
    }
    let idx = t.find("fn ")?;
    let prefix = &t[..idx];
    let prefix_ok = prefix
        .split_whitespace()
        .all(|w| matches!(w, "pub" | "async" | "const" | "unsafe") || w.starts_with("pub("));
    if !prefix_ok {
        return None;
    }
    let rest = &t[idx + 3..];
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// The innermost fn that ENCLOSES line `at`: the nearest preceding fn
/// declaration with a strictly smaller indentation (skips nested helper
/// impls such as `fn write` inside a test body).
fn enclosing_fn(lines: &[&str], at: usize) -> Option<(usize, String)> {
    let site_indent = indent_of(lines[at]);
    (0..at).rev().find_map(|i| {
        let l = lines[i];
        if indent_of(l) < site_indent {
            fn_name(l).map(|n| (i, n.to_string()))
        } else {
            None
        }
    })
}

/// Does the text between the fn declaration and the site carry a guard whose
/// exact path names this very fn?
fn guarded(lines: &[&str], fn_line: usize, site: usize, name: &str) -> Result<(), String> {
    let body = lines[fn_line..site].join("\n");
    let Some(pos) = body.find(GUARD) else {
        return Err("no run_env_isolated_child_or_spawn guard before the capture".into());
    };
    let after = &body[pos + GUARD.len()..];
    let lit = after
        .split('"')
        .nth(1)
        .ok_or_else(|| "guard has no string-literal exact path".to_string())?;
    let want = format!("::{name}");
    if lit.ends_with(&want) {
        Ok(())
    } else {
        Err(format!("guard exact path `{lit}` does not end in `{want}`"))
    }
}

/// Does ANY isolation guard (whatever its path) appear between the fn
/// declaration and the site? Used only for the stale-PENDING check; the
/// guarded-site check itself still requires the exact path ([`guarded`]).
fn has_any_guard(lines: &[&str], fn_line: usize, site: usize) -> bool {
    lines[fn_line..site]
        .iter()
        .any(|l| !l.trim_start().starts_with("//") && l.contains(GUARD))
}

/// Check one call site of a capture helper: the enclosing fn must be
/// guarded, or itself be a helper whose callers are (followed recursively).
fn check_caller(
    rel: &str,
    lines: &[&str],
    at: usize,
    helper: &str,
    depth: usize,
    failures: &mut Vec<String>,
) -> usize {
    let Some((cl, cname)) = enclosing_fn(lines, at) else {
        failures.push(format!(
            "{rel}:{}: call of `{helper}` outside any fn",
            at + 1
        ));
        return 0;
    };
    if HELPERS.iter().any(|(f, n)| *f == rel && *n == cname) {
        return check_helper(rel, lines, &cname, depth + 1, failures);
    }
    match guarded(lines, cl, at, &cname) {
        Ok(()) => 1,
        Err(e) => {
            failures.push(format!(
                "{rel}:{}: `{cname}` calls capture helper `{helper}`: {e}",
                at + 1
            ));
            0
        }
    }
}

/// Every call of `helper` in the file must reach a guarded test.
fn check_helper(
    rel: &str,
    lines: &[&str],
    helper: &str,
    depth: usize,
    failures: &mut Vec<String>,
) -> usize {
    if depth > 4 {
        failures.push(format!(
            "{rel}: helper chain through `{helper}` is too deep"
        ));
        return 0;
    }
    let call = format!("{helper}(");
    let mut guarded_calls = 0usize;
    let mut callers = 0usize;
    for (j, l) in lines.iter().enumerate() {
        if !l.contains(&call) || fn_name(l).is_some() || l.trim_start().starts_with("//") {
            continue;
        }
        callers += 1;
        guarded_calls += check_caller(rel, lines, j, helper, depth, failures);
    }
    if callers == 0 {
        failures.push(format!("{rel}: capture helper `{helper}` has no callers"));
    }
    guarded_calls
}

/// Classify one install site at line `i`: returns the enclosing fn name (for
/// the stale-allowlist sweep) and how many guarded tests it accounts for.
/// `pending` is a parameter so the self-test can drive it with synthetic
/// entries.
fn check_install(
    rel: &str,
    lines: &[&str],
    i: usize,
    pending: &[(&str, &str, &str)],
    failures: &mut Vec<String>,
) -> (Option<String>, usize) {
    let Some((fn_line, name)) = enclosing_fn(lines, i) else {
        failures.push(format!("{rel}:{}: install outside any fn", i + 1));
        return (None, 0);
    };
    if IMMUNE.iter().any(|(f, n, _)| *f == rel && *n == name) {
        return (Some(name), 0);
    }
    if pending.iter().any(|(f, n, _)| *f == rel && *n == name) {
        // #4327: PENDING means "guard not landed yet". ANY guard before the
        // site makes the entry stale, exact path or not: a wrong-path guard
        // must not hide behind the entry, and once the entry is removed the
        // exact-path check below reports the wrong path.
        if has_any_guard(lines, fn_line, i) {
            failures.push(format!(
                "{rel}:{}: stale PENDING entry: `{name}` now has an isolation \
                 guard; remove it from PENDING",
                i + 1
            ));
        }
        return (Some(name), 0);
    }
    if HELPERS.iter().any(|(f, n)| *f == rel && *n == name) {
        let g = check_helper(rel, lines, &name, 0, failures);
        return (Some(name), g);
    }
    match guarded(lines, fn_line, i, &name) {
        Ok(()) => (Some(name), 1),
        Err(e) => {
            failures.push(format!(
                "{rel}:{}: `{name}` captures tracing in the shared lib binary: {e}",
                i + 1
            ));
            (Some(name), 0)
        }
    }
}

#[test]
fn every_lib_tracing_capture_runs_in_an_isolated_child_4090() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    walk_rs(
        &pathpin::pin_rs_root(root.join("src"), pathpin::SRC_RS_MIN),
        &mut files,
    );
    if let Ok(entries) = fs::read_dir(root.join("crates")) {
        for entry in entries.flatten() {
            let crate_src = entry.path().join("src");
            if crate_src.is_dir() {
                walk_rs(&crate_src, &mut files);
            }
        }
    }
    files.sort();

    let mut failures = Vec::new();
    let mut sites = 0usize;
    let mut guarded_sites = 0usize;
    let mut seen: Vec<(String, String)> = Vec::new();

    for path in &files {
        let rel = path
            .strip_prefix(root)
            .expect("under manifest dir")
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(path).expect("read src file");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if line.trim_start().starts_with("//") || !contains_install(line) {
                continue;
            }
            sites += 1;
            let (name, g) = check_install(&rel, &lines, i, PENDING, &mut failures);
            guarded_sites += g;
            if let Some(name) = name {
                seen.push((rel.clone(), name));
            }
        }
    }

    let installs = |f: &str, n: &str| seen.iter().any(|(sf, sn)| sf == f && sn == n);
    for (f, n, _) in IMMUNE.iter().chain(PENDING) {
        if !installs(f, n) {
            failures.push(format!(
                "stale allowlist entry: {f} `{n}` installs no subscriber"
            ));
        }
    }
    for (f, n) in HELPERS {
        let text = fs::read_to_string(root.join(f)).unwrap_or_default();
        if !text.lines().any(|l| fn_name(l) == Some(n)) {
            failures.push(format!("stale HELPERS entry: {f} has no fn `{n}`"));
        }
    }

    assert!(
        failures.is_empty(),
        "#4090: tracing-capture lib tests must run alone in a re-exec'd child \
         (`if crate::config::run_env_isolated_child_or_spawn(\"<exact path>\") {{ return; }}` \
         as the first statement), or be listed with a reason:\n{}",
        failures.join("\n")
    );
    // Anti-vacuous: the scanner must see the known population (10 installs;
    // 11 guarded tests counting each helper call).
    assert!(
        sites >= 10 && guarded_sites >= 10,
        "#4090 census scanner found too few sites ({sites} installs, {guarded_sites} \
         guarded) — the scanner is broken, not the class closed"
    );
}

/// Self-test: every install SHAPE must be matched by `INSTALL_PATTERNS`, so the
/// census cannot pass vacuously on a bare-call or builder-method install.
#[test]
fn install_patterns_match_every_install_shape_4090() {
    let shapes = [
        "let _g = tracing::subscriber::set_default(sub);",
        "tracing::subscriber::with_default(sub, || f());",
        "subscriber::with_default(sub, || f());",
        "dispatcher::with_default(&d, || f());",
        "let _g = tracing::dispatcher::set_default(&d);",
        "tracing::dispatcher::with_default(&d, || f());",
        "let _g = set_default(sub);",
        "with_default(sub, || f());",
        "let _g = fmt().with_writer(w).set_default();",
    ];
    for shape in shapes {
        assert!(
            contains_install(shape),
            "INSTALL_PATTERNS misses the install shape: {shape}"
        );
    }
}

/// #8652: unrelated identifiers ending in an install name are not captures.
#[test]
fn install_patterns_require_identifier_boundary_8652() {
    for shape in [
        "fn webhook_host_port_with_default(url: &str) {}",
        "webhook_host_port_with_default(url);",
        "awith_default(value);",
        "Zwith_default(value);",
        "9with_default(value);",
        "_with_default(value);",
        "reset_default(value);",
    ] {
        assert!(
            !contains_install(shape),
            "identifier suffix is not a tracing install: {shape}"
        );
    }
    for shape in [
        "with_default(sub, || f());",
        "(with_default(sub, || f()));",
        "webhook_host_port_with_default(url); with_default(sub, || f());",
    ] {
        assert!(
            contains_install(shape),
            "actual install must remain visible: {shape}"
        );
    }
}

/// #4327 self-test: a PENDING entry is a promise that the guard has NOT
/// landed yet. Once the test IS guarded the entry is stale and must fail the
/// census (otherwise it rots silently and would keep excusing a later
/// regression that removes the guard again). An unguarded pending test stays
/// accepted.
#[test]
fn pending_entry_fails_once_its_test_is_guarded_4327() {
    const FILE: &str = "src/synthetic_4327.rs";
    let guarded_src = [
        "#[test]",
        "fn cap_test() {",
        "    if crate::config::run_env_isolated_child_or_spawn(\"m::tests::cap_test\") {",
        "        return;",
        "    }",
        "    let _g = tracing::subscriber::set_default(sub);",
        "}",
    ];
    let unguarded_src = [
        "#[test]",
        "fn cap_test() {",
        "    let _g = tracing::subscriber::set_default(sub);",
        "}",
    ];
    let pending: &[(&str, &str, &str)] = &[(FILE, "cap_test", "synthetic")];

    let mut failures = Vec::new();
    let (name, _) = check_install(FILE, &guarded_src, 5, pending, &mut failures);
    assert_eq!(name.as_deref(), Some("cap_test"));
    assert!(
        failures
            .iter()
            .any(|f| f.contains("stale PENDING") && f.contains("cap_test")),
        "a PENDING entry whose test is already guarded must fail the census as \
         stale; got failures: {failures:?}"
    );

    let mut failures = Vec::new();
    let (name, g) = check_install(FILE, &unguarded_src, 2, pending, &mut failures);
    assert_eq!(name.as_deref(), Some("cap_test"));
    assert_eq!(g, 0);
    assert!(
        failures.is_empty(),
        "an unguarded PENDING test must stay accepted; got: {failures:?}"
    );
}

/// #4327 review follow-up: a PENDING site that gains a guard with the WRONG
/// exact path (copy-pasted from another test) is still no longer "guard not
/// landed yet". The entry is stale either way and must fail the census; the
/// wrong path itself is then reported by the ordinary guarded-site check once
/// the entry is removed.
#[test]
fn pending_entry_fails_once_any_guard_precedes_its_site_4327() {
    const FILE: &str = "src/synthetic_4327.rs";
    let wrong_path_src = [
        "#[test]",
        "fn cap_test() {",
        "    if crate::config::run_env_isolated_child_or_spawn(\"m::tests::other_test\") {",
        "        return;",
        "    }",
        "    let _g = tracing::subscriber::set_default(sub);",
        "}",
    ];
    let pending: &[(&str, &str, &str)] = &[(FILE, "cap_test", "synthetic")];

    let mut failures = Vec::new();
    let (name, g) = check_install(FILE, &wrong_path_src, 5, pending, &mut failures);
    assert_eq!(name.as_deref(), Some("cap_test"));
    assert_eq!(g, 0);
    assert!(
        failures
            .iter()
            .any(|f| f.contains("stale PENDING") && f.contains("cap_test")),
        "a PENDING entry whose site has ANY guard (even a wrong-path one) must \
         fail the census as stale; got failures: {failures:?}"
    );

    // Off the PENDING list the same site fails the exact-path check, so the
    // wrong path is still caught after the stale entry is removed.
    let mut failures = Vec::new();
    let (_, g) = check_install(FILE, &wrong_path_src, 5, &[], &mut failures);
    assert_eq!(g, 0);
    assert!(
        failures
            .iter()
            .any(|f| f.contains("does not end in `::cap_test`")),
        "a wrong-path guard on a non-PENDING site must still fail the exact-path \
         check; got failures: {failures:?}"
    );
}

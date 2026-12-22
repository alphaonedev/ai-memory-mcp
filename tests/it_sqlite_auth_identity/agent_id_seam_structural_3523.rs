// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 (issue #3523, item 4) — the caller-principal injection seam is
//! TEST-ONLY, STRUCTURALLY, and it actually works.
//!
//! # What the seam is
//!
//! Until #3523 the ONLY way a test could influence
//! [`ai_memory::identity::resolve_agent_id`] /
//! [`ai_memory::identity::resolve_read_visibility_caller`] was to write
//! `AI_MEMORY_AGENT_ID` into the PROCESS environment. `src/**/*.rs` compiles
//! into ONE `cargo test --lib` binary whose tests run in PARALLEL THREADS, so
//! that write is both unsound (rust-1.98 UNSAFE-01/03) and globally VISIBLE:
//! every concurrently-running reader resolves the foreign principal for as
//! long as it is installed. That is the #3475 / #3517 flake class, and
//! serializing the mutators cannot fix it because the victims are READERS
//! that take no lock.
//!
//! `identity::test_agent_id::AgentIdOverride` replaces the process write with
//! a THREAD-LOCAL override consulted by the one `agent_id_env()` chokepoint.
//! A value installed on one test thread is invisible to every other by
//! construction — no lock, no window, no way to steer a sibling.
//!
//! # The security claim, and what proves it
//!
//! The claim is UNREACHABILITY IN PRODUCTION, and it rests on TWO
//! independent properties, because the first alone is not enough:
//!
//! 1. **Structural absence from the shipped binary.**
//!    [`seam_is_cfg_gated_to_test_builds_3523`] asserts by source walk that
//!    the `pub mod test_agent_id` declaration AND the `agent_id_env()` line
//!    that consults it are each attributed
//!    `#[cfg(any(test, feature = "test-support"))]`. Under
//!    `cargo build --release` (default features) neither exists, so
//!    `agent_id_env()` compiles to exactly `std::env::var(ENV_AGENT_ID)`.
//!    This is a `cfg` gate, NOT a runtime flag: there is no branch to
//!    mis-set and no environment variable that arms it.
//!
//! 2. **No production caller, even where the seam IS compiled.** Property 1
//!    is insufficient on its own, and #3516 is why: `Cargo.toml` carries a
//!    self dev-dependency (`ai-memory = { path = ".", features =
//!    ["test-support"] }`), so EVERY `cargo test` unifies `test-support`
//!    into the whole build — including the `ai-memory` BIN that overwrites
//!    `target/{debug,release}/ai-memory`. In that binary the seam module IS
//!    compiled. It is inert there for two reasons: the thread-local defaults
//!    to `None`, so an unarmed process behaves byte-identically to one
//!    without the seam; and nothing production-side ever arms it.
//!    [`no_production_code_arms_the_agent_id_seam_3523`] asserts the second
//!    by source walk over all of `src/`, so the day someone wires the setter
//!    into a handler this gate fires.
//!
//! # And that it is not decorative
//!
//! A `cfg`-gated module nothing consults would pass both structural tests
//! while doing nothing. [`the_seam_steers_the_read_visibility_caller_3523`]
//! and [`the_seam_is_thread_local_and_cannot_steer_a_sibling_3523`] pin the
//! RUNTIME behaviour: the override reaches the resolver on the installing
//! thread, is restored on drop, and is NOT visible to a probe thread — which
//! is the whole property that makes it safe where the environment was not.
//!
//! The `detector_*` cases drive the source-walk predicates over synthetic
//! buffers so the gate is proven to CATCH an un-gated seam and an armed
//! production call site, rather than passing vacuously on today's tree
//! (M-TAUTOLOGICAL-TESTS).

//
#[allow(unused_imports)]
use crate::cfg_test_modules;
//
#[allow(unused_imports)]
use crate::pathpin;

use std::path::{Path, PathBuf};

/// The `cfg` attribute both halves of the seam must carry, verbatim.
const SEAM_CFG: &str = r#"#[cfg(any(test, feature = "test-support"))]"#;

/// The seam module's declaration line in `src/identity/mod.rs`.
const SEAM_MODULE_DECL: &str = "pub mod test_agent_id {";

/// The line inside `agent_id_env()` that consults the seam.
const SEAM_CONSULT: &str = "if let Some(override_value) = test_agent_id::current_override()";

/// The only file allowed to mention the seam's arming API: the file that
/// DEFINES it.
const SEAM_DEFINITION_FILE: &str = "crates/ai-memory-security/src/identity/mod.rs";

/// Tokens that ARM the seam. A production call site of any of these would
/// make a test-only override reachable from a shipped code path.
/// v1.0.0 #3523 follow-up (#3509 load-flake class) — the TEST-ONLY probe-free
/// LLM constructor the five `*_3387` cases take. It carries the SAME structural
/// contract as the caller-principal seam below: `cfg`-gated, and never called
/// from production.
///
/// It exists because `new_with_url`'s `GET /api/tags` probe crosses the
/// sync->async bridge under a 10 s construction budget and times out under
/// concurrent build load. The shipped `new_with_url_no_health_check` could NOT
/// be gated in its place — it has production callers (`new_with_url_async`,
/// `handlers::http`, `atomisation::curator`) — so the gated door delegates to
/// it rather than duplicating the builder.
const PROBE_FREE_CTOR_DECL: &str = "pub fn new_for_tests_without_probe(";
const PROBE_FREE_CTOR_TOKEN: &str = "new_for_tests_without_probe";
const PROBE_FREE_DEFINITION_FILE: &str = "crates/ai-memory-ml/src/llm.rs";

const SEAM_ARMING_TOKENS: [&str; 3] = [
    "AgentIdOverride::set",
    "AgentIdOverride::unset",
    "test_agent_id::AgentIdOverride",
];

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // Dot-prefixed scratch files are never compiled (they are the
        // `scripts/check-*.sh` self-test fixtures).
        if name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("*/")
}

/// Is the line carrying `needle` immediately preceded by [`SEAM_CFG`]?
///
/// "Immediately preceded" skips blank lines, comments, and a lone `{`,
/// because a documented item legitimately carries prose between its attribute
/// and its signature, and the seam's consult sits inside a `#[cfg]`-attributed
/// BLOCK (an attribute on a bare expression-statement is still unstable, so
/// the block is the stable spelling). It does NOT skip real code, so an
/// attribute cannot be borrowed from an unrelated item further up.
fn line_is_cfg_gated(source: &str, needle: &str) -> Option<bool> {
    let lines: Vec<&str> = source.lines().collect();
    let idx = lines.iter().position(|l| l.contains(needle))?;
    for candidate in lines[..idx].iter().rev() {
        let trimmed = candidate.trim();
        if trimmed.is_empty() || is_comment_line(trimmed) || trimmed == "{" {
            continue;
        }
        return Some(trimmed == SEAM_CFG);
    }
    Some(false)
}

/// `"<rel>:<line-number>: <trimmed line>"` for every NON-COMMENT line in
/// `source` that arms the seam.
///
/// Factored out of the filesystem walk so the self-tests can drive it over
/// synthetic buffers.
/// Call sites of the TEST-ONLY probe-free constructor, in the shape
/// [`arming_call_sites`] uses, so the walk is unit-testable over a synthetic
/// buffer rather than only over the tree it happens to find.
/// The attribute that makes the item it decorates a UNIT-TEST region:
/// `#[cfg(test)]`, exactly. `#[cfg(any(test, feature = "test-support"))]`
/// is deliberately NOT one — that is the seam's own gate, compiled into
/// every `cargo test` binary including the `ai-memory` BIN (the #3516
/// lesson), which is precisely the build these scans exist to police.
/// The whole-file inner form `#![cfg(test)]` (leading position only, exactly
/// that spelling) is recognised too: see [`has_leading_inner_cfg_test`] (#8249).
const CFG_TEST_ATTR: &str = "#[cfg(test)]";

/// The whole-file form of the same exclusion: the inner attribute
/// `#![cfg(test)]`, exactly (#8249).
const INNER_CFG_TEST_ATTR: &str = "#![cfg(test)]";

/// Does `source` open with the inner attribute `#![cfg(test)]`?
///
/// Only the LEADING position counts: blank lines, comments (including `//!`
/// docs) and other inner attributes (`#![allow(..)]`) may precede it, but the
/// first line of anything else (a `use`, an item) ends the leading block,
/// because the compiler rejects an inner attribute after an item and this
/// detector must not be more generous than the compiler. The recognised form
/// is exactly `#![cfg(test)]`; `#![cfg(any(test, feature = "test-support"))]`
/// is compiled into the `test-support`-unified BIN (#3516) and is not one.
fn has_leading_inner_cfg_test(source: &str) -> bool {
    for line in source.lines() {
        let t = line.trim();
        if t.is_empty() || is_comment_line(t) {
            continue;
        }
        if t == INNER_CFG_TEST_ATTR {
            return true;
        }
        if !t.starts_with("#![") {
            return false;
        }
    }
    false
}

/// Per line of `source`: is the line inside a `#[cfg(test)]` region?
///
/// A file whose leading inner attribute is `#![cfg(test)]` (see
/// [`has_leading_inner_cfg_test`]) is one region end to end: the compiler
/// excludes the whole file from production, so every line is in the region.
///
/// A region is the brace-balanced body of the item that FOLLOWS a
/// `#[cfg(test)]` attribute (skipping blank lines, comments and further
/// attributes) — `mod handler_tests { … }` is the common shape, a single
/// `#[cfg(test)] fn` the other. Such an item is NOT compiled into any
/// shipped binary, not even the `test-support`-unified `ai-memory` BIN,
/// so a call inside it is a unit test arming the seam on its own thread,
/// not production code arming it. Without this the walk was a name search
/// wearing a structural-check costume: it could not tell an in-module unit
/// test from production code in the same file, and its only two outcomes
/// were blocking legitimate tests or being switched off.
///
/// Brace counting is textual (a `{` or `}` inside a string literal or
/// comment would miscount). That errs toward a SHORTER region — an early
/// `}` ends the region and re-exposes what follows to the scan — never a
/// longer one, so the failure mode is a false positive on a unit test, not
/// a silently exempted production site. Comment lines are skipped when
/// counting, so a brace in a `//` line never opens or closes a region.
fn cfg_test_region_lines(source: &str) -> Vec<bool> {
    let lines: Vec<&str> = source.lines().collect();
    if has_leading_inner_cfg_test(source) {
        return vec![true; lines.len()];
    }
    let mut in_region = vec![false; lines.len()];
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() != CFG_TEST_ATTR {
            i += 1;
            continue;
        }
        // Walk to the item the attribute decorates.
        let mut j = i + 1;
        while j < lines.len() {
            let t = lines[j].trim();
            if t.is_empty() || is_comment_line(t) || t.starts_with("#[") {
                j += 1;
            } else {
                break;
            }
        }
        // The region is the brace-balanced body starting at that item.
        let mut depth: i64 = 0;
        let mut opened = false;
        let mut k = j;
        while k < lines.len() {
            let t = lines[k].trim();
            in_region[k] = true;
            if !is_comment_line(t) {
                for ch in t.chars() {
                    match ch {
                        '{' => {
                            depth += 1;
                            opened = true;
                        }
                        '}' => depth -= 1,
                        _ => {}
                    }
                }
            }
            if opened && depth <= 0 {
                break;
            }
            // A `;`-terminated item with no body (`#[cfg(test)] use …;`,
            // `mod tests;`) is the one line.
            if !opened && t.ends_with(';') {
                break;
            }
            k += 1;
        }
        i = k + 1;
    }
    in_region
}

/// The NON-COMMENT, NON-`#[cfg(test)]`-region lines of `source` carrying
/// any of `tokens`, as `"<rel>:<line-number>: <trimmed line>"`.
fn production_lines_with(rel: &str, source: &str, tokens: &[&str]) -> Vec<String> {
    let test_region = cfg_test_region_lines(source);
    source
        .lines()
        .enumerate()
        .filter(|(i, line)| {
            let trimmed = line.trim_start();
            !test_region[*i] && !is_comment_line(trimmed) && tokens.iter().any(|t| line.contains(t))
        })
        .map(|(i, line)| format!("{rel}:{}: {}", i + 1, line.trim()))
        .collect()
}

fn probe_free_call_sites(rel: &str, source: &str) -> Vec<String> {
    production_lines_with(rel, source, &[PROBE_FREE_CTOR_TOKEN])
}

fn arming_call_sites(rel: &str, source: &str) -> Vec<String> {
    production_lines_with(rel, source, &SEAM_ARMING_TOKENS)
}

/// STRUCTURE 1. Both halves of the seam are `cfg`-gated to test builds, so
/// `cargo build --release` compiles neither.
#[test]
fn seam_is_cfg_gated_to_test_builds_3523() {
    let source =
        std::fs::read_to_string(pathpin::pin_file(manifest_dir().join(SEAM_DEFINITION_FILE)))
            .unwrap_or_else(|e| panic!("read {SEAM_DEFINITION_FILE}: {e}"));

    for needle in [SEAM_MODULE_DECL, SEAM_CONSULT] {
        let gated = line_is_cfg_gated(&source, needle).unwrap_or_else(|| {
            panic!(
                "{SEAM_DEFINITION_FILE}: the seam anchor `{needle}` was not found. \
                 If it was renamed, rename it HERE too — this gate is the only \
                 thing asserting the #3523 seam stays out of a release build."
            )
        });
        assert!(
            gated,
            "{SEAM_DEFINITION_FILE}: `{needle}` is NOT immediately preceded by\n  \
             {SEAM_CFG}\n\n\
             The caller-principal injection seam must be STRUCTURALLY absent from a \
             production build (#3523) — a runtime flag would not do, because a flag \
             can be set. Without the cfg the shipped `ai-memory` binary carries a \
             thread-local that can replace the resolved caller identity."
        );
    }
}

/// STRUCTURE 2. Nothing in `src/` outside the seam's own file ARMS it, so the
/// seam is inert even in the `test-support`-unified build the #3516 self
/// dev-dependency produces.
#[test]
fn no_production_code_arms_the_agent_id_seam_3523() {
    let manifest = manifest_dir();
    let prod_files: std::collections::HashSet<String> =
        cfg_test_modules::production_sources(&manifest)
            .into_iter()
            .map(|(rel, _)| rel)
            .collect();
    let mut files = Vec::new();
    collect_rs_files(
        &pathpin::pin_rs_root(manifest.join("src"), pathpin::SRC_RS_MIN),
        &mut files,
    );
    collect_rs_files(&manifest.join("crates/ai-memory-ml/src"), &mut files);
    assert!(!files.is_empty(), "no src/**/*.rs files found");

    let mut violations = Vec::new();
    for file in &files {
        let rel = file
            .strip_prefix(&manifest)
            .unwrap_or(file.as_path())
            .to_string_lossy()
            .replace('\\', "/");
        let is_ml_crate = rel.starts_with("crates/ai-memory-ml/src/")
            && !rel.ends_with("_tests.rs")
            && !rel.ends_with("/test_support.rs");
        if rel == SEAM_DEFINITION_FILE || (!prod_files.contains(&rel) && !is_ml_crate) {
            continue;
        }
        let source = std::fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        violations.extend(arming_call_sites(&rel, &source));
    }

    assert!(
        violations.is_empty(),
        "the TEST-ONLY caller-principal seam is armed from `src/` (#3523):\n  {}\n\n\
         `identity::test_agent_id::AgentIdOverride` replaces the resolved caller \
         identity on the calling thread. Its safety claim is that NO production path \
         ever arms it — the cfg gate alone is not enough, because every `cargo test` \
         unifies `test-support` into the whole build INCLUDING the `ai-memory` BIN \
         (the #3516 lesson), so the module IS compiled there.\n\n\
         A test that needs a specific caller should build the guard in its own test \
         module, or pass an EXPLICIT caller argument.",
        violations.join("\n  ")
    );
}

/// STRUCTURE 3 (#3509 hardening). The probe-free constructor is gated with the
/// SAME attribute as the seam, so a release build compiles neither it nor any
/// call to it.
#[test]
fn probe_free_ctor_is_cfg_gated_to_test_builds_3523() {
    let path = pathpin::pin_file(manifest_dir().join(PROBE_FREE_DEFINITION_FILE));
    let source =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert!(
        source.contains(PROBE_FREE_CTOR_DECL),
        "`{PROBE_FREE_CTOR_DECL}` is missing from {PROBE_FREE_DEFINITION_FILE}: the \
         `*_3387` cases construct their mock client through it (#3523/#3509)"
    );
    assert_eq!(
        line_is_cfg_gated(&source, PROBE_FREE_CTOR_DECL),
        Some(true),
        "the probe-free constructor MUST carry `{SEAM_CFG}` immediately above it. \
         Ungated, it becomes a production API that silently skips the health \
         probe — the opposite of what the shipped, deliberately UNGATED \
         `new_with_url_no_health_check` documents about itself."
    );
}

/// STRUCTURE 4 (#3509 hardening). No production path calls it. This is the
/// invariant the `cfg` gate alone cannot carry: every `cargo test` unifies
/// `test-support` into the whole build INCLUDING the `ai-memory` BIN (the
/// #3516 lesson), so the fn IS compiled there and a stray call would link.
#[test]
fn no_production_code_calls_the_probe_free_ctor_3523() {
    let manifest = manifest_dir();
    let mut files = Vec::new();
    collect_rs_files(
        &pathpin::pin_rs_root(manifest.join("src"), pathpin::SRC_RS_MIN),
        &mut files,
    );
    collect_rs_files(&manifest.join("crates/ai-memory-ml/src"), &mut files);
    assert!(!files.is_empty(), "no src/**/*.rs files found");

    let mut violations = Vec::new();
    for file in &files {
        let rel = file
            .strip_prefix(&manifest)
            .unwrap_or(file.as_path())
            .to_string_lossy()
            .replace('\\', "/");
        if rel == PROBE_FREE_DEFINITION_FILE {
            continue;
        }
        let source = std::fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        violations.extend(probe_free_call_sites(&rel, &source));
    }

    assert!(
        violations.is_empty(),
        "the TEST-ONLY probe-free LLM constructor is called from `src/` (#3523):\n  {}\n\n\
         `new_for_tests_without_probe` exists ONLY so the `*_3387` cases can skip a \
         health probe that flakes under build load. A production path that wants to \
         defer the probe already has a supported, documented door: \
         `new_with_url_no_health_check`. Call that instead.",
        violations.join("\n  ")
    );
}

/// BEHAVIOUR 1. The seam is not decorative: it steers the resolver on the
/// installing thread, and the previous state is restored on drop.
#[test]
fn the_seam_steers_the_read_visibility_caller_3523() {
    use ai_memory::identity::test_agent_id::AgentIdOverride;

    // This is its OWN test binary (its own process), so the environment is
    // whatever cargo handed it. Assert the precondition rather than assume
    // it: a harness that pre-set the variable would make the restore leg
    // below assert the wrong thing.
    let ambient = ai_memory::identity::resolve_read_visibility_caller();

    {
        let _guard = AgentIdOverride::set("ai:seam-probe-3523");
        assert_eq!(
            ai_memory::identity::resolve_read_visibility_caller().as_deref(),
            Some("ai:seam-probe-3523"),
            "#3523: an armed override must reach `resolve_read_visibility_caller`"
        );
    }
    assert_eq!(
        ai_memory::identity::resolve_read_visibility_caller(),
        ambient,
        "#3523: the guard must restore the pre-guard state on drop"
    );

    {
        let _guard = AgentIdOverride::unset();
        assert_eq!(
            ai_memory::identity::resolve_read_visibility_caller(),
            None,
            "#3523: `unset()` must resolve the single-tenant trust-all posture \
             regardless of the real environment"
        );
    }
    assert_eq!(
        ai_memory::identity::resolve_read_visibility_caller(),
        ambient,
        "#3523: the guard must restore the pre-guard state on drop"
    );
}

/// BEHAVIOUR 2 — the property that makes the seam SAFE where the process
/// environment was not: an override is invisible to another thread.
///
/// This is the whole point. An `AI_MEMORY_AGENT_ID` write steers every
/// concurrently-running reader in the process (#3475 / #3517); a
/// thread-local steers exactly one thread, so a test using this seam cannot
/// make a sibling test resolve a foreign principal no matter how they are
/// scheduled.
#[test]
fn the_seam_is_thread_local_and_cannot_steer_a_sibling_3523() {
    use ai_memory::identity::test_agent_id::AgentIdOverride;

    let _guard = AgentIdOverride::set("ai:must-not-escape-3523");
    assert_eq!(
        ai_memory::identity::resolve_read_visibility_caller().as_deref(),
        Some("ai:must-not-escape-3523"),
        "precondition: the override is armed on THIS thread"
    );

    let observed_by_probe = std::thread::spawn(ai_memory::identity::resolve_read_visibility_caller)
        .join()
        .expect("probe thread must not panic");

    assert_ne!(
        observed_by_probe.as_deref(),
        Some("ai:must-not-escape-3523"),
        "#3523: a caller principal installed on one thread LEAKED to another. \
         The seam's entire safety argument is that it is thread-local — if it \
         crosses threads it is just `set_var` with extra steps, and the \
         #3475 / #3517 flake class is reopened."
    );
}

// ---------------------------------------------------------------------------
// Detector self-tests. Without these, both structural tests could pass
// VACUOUSLY — a predicate that never matches is green on every tree
// (M-TAUTOLOGICAL-TESTS). Each case is a separate `#[test]` so a regression
// names the SHAPE it broke.
// ---------------------------------------------------------------------------

/// The regression this gate exists for: the seam module loses its `cfg` and
/// ships in the release binary.
#[test]
fn detector_catches_an_ungated_seam_module_3523() {
    let src = r"
/// Some prose.
pub mod test_agent_id {
    // ...
}
";
    assert_eq!(
        line_is_cfg_gated(src, SEAM_MODULE_DECL),
        Some(false),
        "an un-gated seam module must be caught"
    );
}

/// The correctly-gated shape is spared — including with doc comments between
/// the attribute and the declaration, which is how the real seam is written.
#[test]
fn detector_spares_a_gated_seam_module_3523() {
    let src = r#"
#[cfg(any(test, feature = "test-support"))]
/// Some prose.
/// More prose.
pub mod test_agent_id {
    // ...
}
"#;
    assert_eq!(
        line_is_cfg_gated(src, SEAM_MODULE_DECL),
        Some(true),
        "the gated shape must be spared"
    );
}

/// An attribute belonging to an UNRELATED earlier item must not be borrowed:
/// only blank lines, comments and a lone `{` may sit between the gate and the
/// item — never real code.
#[test]
fn detector_catches_a_borrowed_attribute_3523() {
    let src = r#"
#[cfg(any(test, feature = "test-support"))]
pub fn something_else() {}

pub mod test_agent_id {
    // ...
}
"#;
    assert_eq!(
        line_is_cfg_gated(src, SEAM_MODULE_DECL),
        Some(false),
        "a cfg attached to an unrelated earlier item must not count"
    );
}

/// The BLOCK form the real seam uses — `#[cfg]` on a block statement, the
/// consult one line inside it — is spared. Without the lone-`{` skip this
/// would read the `{` as real code and report the seam as un-gated, which
/// would red the gate on a correctly-written tree.
#[test]
fn detector_spares_the_cfg_block_form_3523() {
    let src = r#"
fn agent_id_env() -> Result<String, std::env::VarError> {
    #[cfg(any(test, feature = "test-support"))]
    {
        if let Some(override_value) = test_agent_id::current_override() {
            return override_value.ok_or(std::env::VarError::NotPresent);
        }
    }
    std::env::var(ENV_AGENT_ID)
}
"#;
    assert_eq!(
        line_is_cfg_gated(src, SEAM_CONSULT),
        Some(true),
        "the cfg-attributed BLOCK form the real seam uses must be spared"
    );
}

/// A production call site that ARMS the seam is caught.
#[test]
fn detector_catches_a_production_arming_call_site_3523() {
    let src = r#"
pub fn handle_something() {
    let _g = crate::identity::test_agent_id::AgentIdOverride::set("ai:oops");
}
"#;
    assert_eq!(
        arming_call_sites("src/contrived.rs", src).len(),
        1,
        "a production call site arming the seam must be caught"
    );
}

/// The #3393 shape: an IN-MODULE unit test (`#[cfg(test)] mod handler_tests
/// { … }`) arming the seam on its own thread is a test, not production code
/// — it is compiled into no shipped binary, not even the
/// `test-support`-unified BIN — and must not be flagged.
#[test]
fn detector_spares_an_in_module_unit_test_3523() {
    let src = r#"
pub fn handle_something() {}

#[cfg(test)]
mod handler_tests {
    use super::*;

    #[test]
    fn env_owner_wins() {
        let _id = crate::identity::test_agent_id::AgentIdOverride::set("ai:env-owner");
        let _un = crate::identity::test_agent_id::AgentIdOverride::unset();
        let c = OllamaClient::new_for_tests_without_probe("http://127.0.0.1:1", "m");
    }
}
"#;
    assert!(
        arming_call_sites("src/contrived.rs", src).is_empty(),
        "a `#[cfg(test)]` unit test arming the seam is not a production site"
    );
    assert!(
        probe_free_call_sites("src/contrived.rs", src).is_empty(),
        "nor is its call to the probe-free constructor"
    );
}

/// The region ENDS where the test module's brace closes: a production site
/// AFTER it is still caught — the exemption is the module, not the file.
#[test]
fn detector_catches_a_production_site_after_a_cfg_test_module_3523() {
    let src = r#"
#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        let _g = crate::identity::test_agent_id::AgentIdOverride::set("ai:in-test");
    }
}

pub fn handle_something() {
    let _g = crate::identity::test_agent_id::AgentIdOverride::set("ai:oops");
}
"#;
    let hits = arming_call_sites("src/contrived.rs", src);
    assert_eq!(
        hits.len(),
        1,
        "only the production site after the module: {hits:?}"
    );
    assert!(hits[0].contains("ai:oops"), "{hits:?}");
}

/// Only `#[cfg(test)]` opens a region. The seam's own
/// `#[cfg(any(test, feature = "test-support"))]` does NOT: that code IS
/// compiled into the `test-support`-unified `ai-memory` BIN (#3516), which
/// is exactly what this scan polices. Nor does any feature cfg.
#[test]
fn detector_does_not_treat_the_test_support_cfg_as_a_test_region_3523() {
    let src = r#"
#[cfg(any(test, feature = "test-support"))]
mod seam_consumers {
    pub fn arm() {
        let _g = crate::identity::test_agent_id::AgentIdOverride::set("ai:bin");
    }
}
#[cfg(feature = "sal")]
pub fn other() {
    let _g = crate::identity::test_agent_id::AgentIdOverride::set("ai:feature");
}
"#;
    assert_eq!(
        arming_call_sites("src/contrived.rs", src).len(),
        2,
        "a feature-gated or test-support-gated site is compiled into a shipped test binary"
    );
}

/// #8249 (a): a file whose LEADING inner attribute is exactly
/// `#![cfg(test)]` is wholly excluded from production by the compiler, so
/// arming the seam anywhere in it is not a production site. Leading doc
/// comments, blank lines and other inner attributes may precede it.
#[test]
fn detector_exempts_a_whole_file_inner_cfg_test_8249() {
    let src = r#"// Copyright 2026 AlphaOne LLC
//! module docs

#![allow(clippy::unwrap_used)]
#![cfg(test)]

fn t() {
    let _g = crate::identity::test_agent_id::AgentIdOverride::unset();
    let _h = crate::identity::test_agent_id::AgentIdOverride::set("ai:in-test");
}
"#;
    assert!(
        arming_call_sites("src/contrived.rs", src).is_empty(),
        "a file gated by a leading #![cfg(test)] is not compiled into production"
    );
    assert!(
        probe_free_call_sites("src/contrived.rs", src).is_empty(),
        "nor are its probe-free constructor calls production sites"
    );
}

/// #8249 (b): only the exact form `#![cfg(test)]` exempts a file. The seam's
/// own `any(test, feature = "test-support")` gate is compiled into the
/// `test-support`-unified BIN (#3516), so it is NOT an exemption.
#[test]
fn detector_does_not_exempt_an_inner_any_test_support_cfg_8249() {
    let src = r#"#![cfg(any(test, feature = "test-support"))]

fn arm() {
    let _g = crate::identity::test_agent_id::AgentIdOverride::set("ai:bin");
}
"#;
    assert_eq!(
        arming_call_sites("src/contrived.rs", src).len(),
        1,
        "only the exact #![cfg(test)] form is a whole-file test exemption"
    );
}

/// #8249 (c): the compiler rejects an inner attribute after an item, so a
/// `#![cfg(test)]` that follows a `use` (or any item) is not a region
/// opener; the detector must not be more generous than the compiler.
#[test]
fn detector_ignores_an_inner_cfg_test_after_an_item_8249() {
    let src = r#"use std::fmt;
#![cfg(test)]

fn arm() {
    let _g = crate::identity::test_agent_id::AgentIdOverride::set("ai:late");
}
"#;
    assert_eq!(
        arming_call_sites("src/contrived.rs", src).len(),
        1,
        "an inner attribute after an item is not a leading attribute"
    );
}

/// A brace inside a comment neither opens nor closes a region, and an early
/// `}` only ever SHORTENS a region (a false positive on a test, never a
/// silently exempted production site).
#[test]
fn detector_region_ignores_braces_in_comments_3523() {
    let src = r#"
#[cfg(test)]
mod tests {
    // a stray } in a comment
    fn t() {
        let _g = crate::identity::test_agent_id::AgentIdOverride::set("ai:in-test");
    }
}
"#;
    assert!(
        arming_call_sites("src/contrived.rs", src).is_empty(),
        "the comment brace must not end the region early"
    );
}

/// A COMMENTED-OUT mention is not a call site — this gate's own module header
/// names the arming API verbatim while describing the defect, and a rule that
/// could not tell prose from code would fire on documentation.
#[test]
fn detector_spares_a_commented_out_mention_3523() {
    let src = r"
// Nothing here calls AgentIdOverride::set — it is only described.
/// See `test_agent_id::AgentIdOverride` for the test-only seam.
pub fn handle_something() {}
";
    assert!(
        arming_call_sites("src/contrived.rs", src).is_empty(),
        "a commented-out mention must not be flagged"
    );
}

/// The STRUCTURE 4 walk is not vacuous: it catches a production call planted
/// in a synthetic buffer.
#[test]
fn detector_catches_a_production_probe_free_call_3523() {
    let src = r#"
pub fn build_llm() -> OllamaClient {
    OllamaClient::new_for_tests_without_probe("http://127.0.0.1:11434", "m").unwrap()
}
"#;
    let hits = probe_free_call_sites("src/oops.rs", src);
    assert_eq!(
        hits.len(),
        1,
        "a production call to the test-only constructor must be caught, got {hits:?}"
    );
}

/// ... and does not fire on the SHIPPED production door, whose whole purpose
/// is to let production skip the probe legitimately. Confusing the two would
/// make the gate unusable: `new_with_url_no_health_check` has many production
/// callers by design.
#[test]
fn detector_spares_the_shipped_no_health_check_ctor_3523() {
    let src = r#"
pub fn build_llm() -> OllamaClient {
    OllamaClient::new_with_url_no_health_check("http://127.0.0.1:11434", "m").unwrap()
}
"#;
    assert!(
        probe_free_call_sites("src/fine.rs", src).is_empty(),
        "the shipped `new_with_url_no_health_check` is a production API and must \
         never be flagged by the test-only-constructor gate"
    );
}

/// A commented-out mention is not a call.
#[test]
fn detector_spares_a_commented_out_probe_free_mention_3523() {
    let src = "    // OllamaClient::new_for_tests_without_probe(&uri, \"m\");\n";
    assert_eq!(
        probe_free_call_sites("src/doc.rs", src),
        [] as [std::string::String; 0]
    );
}

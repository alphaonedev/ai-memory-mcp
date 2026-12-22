// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #3822 (5-agent vote 4d3ea1c5) — builder pin for the `internal-only`
//! inference-egress posture: the `InternalOnly` reqwest client MUST be built
//! with (a) `resolve_to_addrs` pinned to the admitted addresses, (b)
//! redirects DISABLED (`redirect::Policy::none()` — a redirect could reach
//! an un-pinned address), and (c) `.no_proxy()` (A3 — a pin binds an address
//! the daemon connects to directly; a proxy would defeat it).
//!
//! reqwest's `ClientBuilder` exposes NO config getters, so the builder
//! configuration cannot be read back off a built `Client`, and a behavioural
//! `no_proxy` proof would require setting `HTTP(S)_PROXY` in the environment
//! — which the #3822 pin contract forbids ("assert on the builder config,
//! not on env"; no `set_var`). This is therefore a SOURCE-STRUCTURAL pin
//! (the `record_stop_structural_b7` precedent): it asserts on the exact
//! builder-config code that IS the client's configuration.
//!
//! Load-bearing: the single composition point is
//! `OllamaClient::apply_internal_egress_pin`; every `*_pinned` constructor
//! routes through it (the two base constructors call it directly, the other
//! four delegate to those), so pinning the helper pins every `InternalOnly`
//! client. The specificity control asserts the NON-pinned constructors do
//! NOT carry the pin (it is unique to the `InternalOnly` path, not global).

use std::path::Path;

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|e| panic!("dir entry in {}: {e}", dir.display()))
                .path()
        })
        .collect();
    entries.sort();
    for path in entries {
        let meta =
            std::fs::metadata(&path).unwrap_or_else(|e| panic!("metadata {}: {e}", path.display()));
        if meta.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn llm_src() -> String {
    const LLM_ROOT: &str = "crates/ai-memory-ml/src/llm.rs";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(LLM_ROOT);
    let mut out =
        std::fs::read_to_string(&root).unwrap_or_else(|e| panic!("read {}: {e}", root.display()));
    let sub_dir = root.with_extension("");
    let mut entries = Vec::new();
    collect_rs_files(&sub_dir, &mut entries);
    assert!(
        !entries.is_empty(),
        "expected at least one submodule under {}",
        sub_dir.display()
    );
    entries.sort();
    for path in entries {
        out.push('\n');
        out.push_str(
            &std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display())),
        );
    }
    out
}

/// Extract the body of a `fn <name>(` … matching-brace region.
fn fn_body(src: &str, sig_prefix: &str) -> String {
    let matches = src.matches(sig_prefix).count();
    assert_eq!(
        matches, 1,
        "expected unique fn signature `{sig_prefix}`, found {matches}"
    );
    let start = src
        .find(sig_prefix)
        .unwrap_or_else(|| panic!("fn not found: {sig_prefix}"));
    // Find the opening brace of the body.
    let brace = src[start..]
        .find('{')
        .map(|i| start + i)
        .expect("fn body brace");
    let bytes = src.as_bytes();
    let mut depth = 0i32;
    let mut end = brace;
    for (i, &b) in bytes.iter().enumerate().skip(brace) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    end = i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(
        depth == 0 && end > brace,
        "unbalanced braces while scanning fn body for `{sig_prefix}`"
    );
    src[brace..end].to_string()
}

#[test]
fn internal_egress_pin_builder_carries_resolve_none_redirect_and_no_proxy_3822() {
    let src = llm_src();
    let body = fn_body(&src, "fn apply_internal_egress_pin(");

    assert!(
        body.contains(".resolve_to_addrs("),
        "InternalOnly client must pin DNS via resolve_to_addrs; body:\n{body}"
    );
    assert!(
        body.contains(".redirect(reqwest::redirect::Policy::none())"),
        "InternalOnly client must DISABLE redirects (Policy::none); body:\n{body}"
    );
    assert!(
        body.contains(".no_proxy()"),
        "InternalOnly client must build with no_proxy (A3); body:\n{body}"
    );
}

#[test]
fn every_pinned_constructor_routes_through_the_pin_helper_3822() {
    let src = llm_src();
    // The two base constructors call the helper directly.
    for base in [
        "fn new_openai_compatible_pinned(",
        "fn new_with_url_no_health_check_pinned(",
    ] {
        let body = fn_body(&src, base);
        assert!(
            body.contains("apply_internal_egress_pin("),
            "{base} must apply the pin directly"
        );
    }
    // The remaining pinned constructors delegate to a base pinned ctor, so
    // the pin applies transitively. Assert each delegates to a `*_pinned`.
    for deleg in [
        "fn new_with_url_async_pinned(",
        "fn new_with_url_pinned(",
        "fn build_from_resolved_pinned(",
        "fn build_from_resolved_async_pinned(",
    ] {
        let body = fn_body(&src, deleg);
        assert!(
            body.contains("_pinned("),
            "{deleg} must delegate to a *_pinned constructor (transitive pin)"
        );
    }
}

#[test]
fn non_pinned_constructors_do_not_carry_the_pin_3822() {
    // Specificity control: the ADDRESS pin (resolve_to_addrs) is UNIQUE to
    // the InternalOnly path, and the non-pinned constructors must not carry
    // an UNCONDITIONAL no_proxy/none of their own. #4193 later gave every
    // constructor a POSTURE-CONDITIONED policy through
    // `egress_policy::inference_client_builder` (no_proxy + Policy::none
    // outside `allow`; `allow` byte-identical legacy) — that lives in the
    // policy module, keyed on the posture, never inline in a constructor.
    let src = llm_src();
    for base in [
        "fn new_openai_compatible(",
        "fn new_with_url_no_health_check(",
    ] {
        let body = fn_body(&src, base);
        assert!(
            !body.contains(".no_proxy()") && !body.contains(".resolve_to_addrs("),
            "{base} (non-pinned) must NOT carry an inline pin — the address pin is \
             InternalOnly-only and the posture policy lives in egress_policy"
        );
        assert!(
            body.contains("inference_client_builder("),
            "{base} (non-pinned) builds through the #4193 posture policy"
        );
    }
}

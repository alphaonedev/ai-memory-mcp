// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! V-1 — structural-integrity pin for the `wire_check` sole-path claim
//! (issue #698 commercial-claim validation pass).
//!
//! Claim being validated: "the `wire_check` helper (and
//! `GOVERNANCE_PRE_WRITE` for the `storage::insert` path) is the ONLY
//! path through which a hook-installed daemon's agent-driven
//! mutations may reach the host."
//!
//! This test is a structural-integrity PIN, not a behavioural test.
//! It reads the source of each load-bearing wire-point and verifies:
//!
//!   1. `GOVERNANCE_PRE_ACTION: OnceLock<WireCheckHook>` is declared
//!      in `src/governance/wire_check.rs`.
//!   2. `GOVERNANCE_PRE_WRITE: OnceLock<...>` is declared in
//!      `crates/ai-memory-sal/src/sal_types/governance_helpers.rs` and re-exported from
//!      `src/storage/mod.rs`.
//!   3. `crates/ai-memory-engine/src/hooks/executor.rs` calls `wire_check::check_governed(...)`
//!      before `Command::new(...).spawn()` (daemon-only `ProcessSpawn`).
//!   4. `src/federation/sync/` calls `wire_check::check_governed(...)`
//!      (directly or via `build_governed_peer_post`) before every outbound peer
//!      POST (daemon-only `NetworkRequest`).
//!   5. `src/llm.rs` calls `wire_check::check_anyhow(...)` before the
//!      Ollama HTTP request.
//!   6. `crates/ai-memory-engine/src/tools/skill_export.rs` calls `wire_check::check(...)`
//!      before each filesystem write.
//!
//! A future refactor that REMOVES a wire-point call without
//! consciously updating this test will fail at PR time, surfacing
//! the regression before merge. This is intentionally a textual /
//! structural check — runtime tests for the SAME invariants live in
//! `tests/governance_wire_points.rs` (refuse path) and
//! `tests/governance_storage_insert_hook.rs` (`PRE_WRITE` path).

#[allow(unused_imports)]
use crate::pathpin;

use std::path::{Path, PathBuf};

fn src(file: &str) -> String {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let path: PathBuf = [manifest_dir, file].iter().collect();
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "wire_check_sole_path_pin: failed to read {}: {}",
            path.display(),
            e
        )
    });
    // Normalise CRLF -> LF: Windows git checkouts can convert .rs to
    // CRLF; the literal-string searches below contain bare `\n` so the
    // CRLF form misses every match. Normalising here keeps the test
    // platform-independent without changing the production source.
    raw.replace("\r\n", "\n")
}

#[test]
fn governance_pre_action_oncelock_present_in_wire_check() {
    let body = src("crates/ai-memory-security/src/governance/wire_check.rs");
    assert!(
        body.contains("pub static GOVERNANCE_PRE_ACTION"),
        "expected `pub static GOVERNANCE_PRE_ACTION` in src/governance/wire_check.rs"
    );
    assert!(
        body.contains("OnceLock"),
        "expected OnceLock declaration adjacent to GOVERNANCE_PRE_ACTION"
    );
    assert!(
        body.contains("pub fn check"),
        "expected `pub fn check` helper in src/governance/wire_check.rs"
    );
}

#[test]
fn governance_pre_write_oncelock_present_in_storage() {
    let helpers_body = src("crates/ai-memory-sal/src/sal_types/governance_helpers.rs");
    assert!(
        helpers_body.contains("pub static GOVERNANCE_PRE_WRITE"),
        "expected `pub static GOVERNANCE_PRE_WRITE` in crates/ai-memory-sal/src/sal_types/governance_helpers.rs"
    );
    assert!(
        helpers_body.contains("OnceLock"),
        "expected OnceLock declaration adjacent to GOVERNANCE_PRE_WRITE"
    );
    let storage_body = src("crates/ai-memory-store-sqlite/src/storage/mod.rs");
    assert!(
        storage_body
            .contains("pub use crate::store::sal_types::governance_helpers::GOVERNANCE_PRE_WRITE;"),
        "expected `pub use crate::store::sal_types::governance_helpers::GOVERNANCE_PRE_WRITE;` in src/storage/mod.rs"
    );
}

#[test]
fn hooks_executor_invokes_wire_check_before_command_spawn() {
    let body = src("crates/ai-memory-engine/src/hooks/executor.rs");
    // Daemon-only ProcessSpawn: check_governed (fail-closed if the hook
    // is unset). CLI-reachable sinks keep `check`.
    assert!(
        body.contains("wire_check::check_governed(&spawn_action)"),
        "crates/ai-memory-engine/src/hooks/executor.rs must call wire_check::check_governed(&spawn_action) before Command::spawn"
    );
    // Validate textual ordering: the gate appears before the
    // subsequent Command::new(&self.config.command).spawn().
    let wire_idx = body
        .find("wire_check::check_governed(&spawn_action)")
        .expect("wire_check::check_governed call must exist");
    // The CODE spawn() (vs. the doc-comment mention) is a multi-line
    // chain ending in `.spawn()\n` at the indentation of the chain. We
    // match `.kill_on_drop(true)\n` `.spawn()` shape that's stable
    // across rustfmt; the first such hit is the production call.
    let spawn_idx = body
        .find(".kill_on_drop(true)\n                .spawn()")
        .expect("Command::spawn (code) must exist");
    assert!(
        wire_idx < spawn_idx,
        "wire_check::check_governed must precede Command::spawn in crates/ai-memory-engine/src/hooks/executor.rs"
    );
}

#[test]
fn federation_sync_invokes_wire_check_before_peer_post() {
    let sync_dir = pathpin::pin_rs_root(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("crates")
            .join("ai-memory-federation")
            .join("src")
            .join("sync"),
        5,
    );
    let transport_path = pathpin::pin_file(sync_dir.join("transport.rs"));
    let transport_rel = transport_path
        .strip_prefix(env!("CARGO_MANIFEST_DIR"))
        .unwrap_or(&transport_path)
        .display()
        .to_string();
    let transport_body = src(&transport_rel);
    assert!(
        transport_body.contains("wire_check::check_governed(&net_action)"),
        "{transport_rel} must call wire_check::check_governed(&net_action) before peer POST"
    );
    // `build_governed_peer_post` itself must invoke `check_governed(&net_action)`
    // before any `req.send()` in `transport.rs`.
    let builder_idx = transport_body
        .find("fn build_governed_peer_post(")
        .unwrap_or_else(|| panic!("build_governed_peer_post must exist in {transport_rel}"));
    let wire_idx = transport_body
        .find("wire_check::check_governed(&net_action)")
        .expect("wire_check::check_governed call must exist");
    assert!(
        builder_idx < wire_idx,
        "wire_check::check_governed must live inside build_governed_peer_post in {transport_rel}"
    );

    // Walk every `.rs` file in the federation sync directory and verify that
    // every outbound `req.send()` is preceded by either
    // `wire_check::check_governed` or `build_governed_peer_post`.
    let rs_files = pathpin::pin_files(&sync_dir, pathpin::RS_GLOB, 5);

    let mut total_send_sites = 0usize;
    for path in &rs_files {
        let rel = path
            .strip_prefix(env!("CARGO_MANIFEST_DIR"))
            .unwrap_or(path)
            .display()
            .to_string();
        let body = src(&rel);
        for (send_idx, _) in body.match_indices("req.send()") {
            total_send_sites += 1;
            let prefix = &body[..send_idx];
            let has_direct_check = prefix.contains("wire_check::check_governed(&net_action)");
            let has_governed_builder = prefix.contains("build_governed_peer_post(");
            assert!(
                has_direct_check || has_governed_builder,
                "{rel}: outbound req.send() at byte {send_idx} must be preceded by \
                 wire_check::check_governed(&net_action) or build_governed_peer_post("
            );
        }
    }
    assert!(
        total_send_sites >= 2,
        "expected at least 2 governed req.send() sites across {} \
         (transport.rs + broadcast_control.rs), found {total_send_sites}",
        sync_dir.display()
    );
}

fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("wire_check_sole_path_pin: read_dir {}: {e}", dir.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|e| {
                    panic!(
                        "wire_check_sole_path_pin: dir entry in {}: {e}",
                        dir.display()
                    )
                })
                .path()
        })
        .collect();
    entries.sort();
    for path in entries {
        let meta = std::fs::metadata(&path).unwrap_or_else(|e| {
            panic!("wire_check_sole_path_pin: metadata {}: {e}", path.display())
        });
        if meta.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn llm_src() -> String {
    const LLM_ROOT: &str = "crates/ai-memory-ml/src/llm.rs";
    let mut out = src(LLM_ROOT);
    let sub_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(LLM_ROOT)
        .with_extension("");
    let mut entries = Vec::new();
    collect_rs_files(&sub_dir, &mut entries);
    assert!(
        !entries.is_empty(),
        "wire_check_sole_path_pin: expected at least one submodule under {}",
        sub_dir.display()
    );
    entries.sort();
    for path in entries {
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "wire_check_sole_path_pin: failed to read {}: {}",
                path.display(),
                e
            )
        });
        out.push('\n');
        out.push_str(&raw.replace("\r\n", "\n"));
    }
    out
}

#[test]
fn llm_invokes_wire_check_before_ollama_request() {
    let body = llm_src();
    // The LLM client uses check_anyhow to wrap the refusal into the
    // anyhow-chain expected by the Ollama caller.
    assert!(
        body.contains("wire_check::check_anyhow(&action)"),
        "src/llm.rs must call wire_check::check_anyhow(&action) before the Ollama HTTP request"
    );
    // check_outbound() is invoked before the post(...) in generate_with_body.
    let check_idx = body
        .find("self.check_outbound()")
        .expect("self.check_outbound() must exist");
    // Look for the first .post( call that follows the check_outbound call.
    let post_idx = body[check_idx..]
        .find(".post(")
        .map(|i| check_idx + i)
        .expect(".client.post(...) must follow check_outbound");
    assert!(
        check_idx < post_idx,
        "check_outbound must precede .client.post(...) in src/llm.rs"
    );
}

/// v0.7.0 (issue #1237) — extend the wire-point pin to cover the
/// post-#1067 production chat surfaces. Both `OllamaClient::generate`
/// and `OllamaClient::generate_with_model_override` MUST invoke
/// `self.check_outbound()` immediately after the `breaker_is_open()`
/// short-circuit and BEFORE the outbound `reqwest::post`. The
/// pre-#1237 code shipped both fns without the gate, so an operator
/// `refuse` rule against the LLM host was silently ignored on every
/// vendor (Ollama + OpenAI-compatible) — a governance bypass.
fn fn_body(src: &str, sig_prefix: &str) -> String {
    let matches = src.matches(sig_prefix).count();
    assert_eq!(
        matches, 1,
        "expected unique fn signature `{sig_prefix}`, found {matches}"
    );
    let start = src
        .find(sig_prefix)
        .unwrap_or_else(|| panic!("fn not found: {sig_prefix}"));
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
fn llm_generate_invokes_wire_check_before_post_1237() {
    let body = llm_src();
    let sync_body = fn_body(
        &body,
        "pub fn generate(&self, prompt: &str, system: Option<&str>)",
    );
    assert!(
        sync_body.contains("self.generate_async("),
        "OllamaClient::generate must delegate to self.generate_async("
    );
    assert!(
        !sync_body.contains(".post("),
        "OllamaClient::generate sync wrapper must not issue .post( directly"
    );
    let generate_body = fn_body(
        &body,
        "pub async fn generate_async(&self, prompt: &str, system: Option<&str>)",
    );

    let check_idx = generate_body.find("self.check_outbound()").expect(
        "OllamaClient::generate_async must call self.check_outbound() before the outbound HTTP \
         (#1237 fix)",
    );
    let post_idx = generate_body
        .find(".post(")
        .expect(".client.post(...) must exist in OllamaClient::generate_async");
    assert!(
        check_idx < post_idx,
        "check_outbound must precede .client.post(...) in OllamaClient::generate_async \
         (#1237)"
    );
}

#[test]
fn llm_generate_with_model_override_invokes_wire_check_before_post_1237() {
    let body = llm_src();
    let sync_body = fn_body(&body, "fn generate_with_model_override(");
    assert!(
        sync_body.contains("self.generate_with_model_override_async("),
        "OllamaClient::generate_with_model_override must delegate to \
         self.generate_with_model_override_async("
    );
    assert!(
        !sync_body.contains(".post("),
        "OllamaClient::generate_with_model_override sync wrapper must not issue .post( directly"
    );
    let override_body = fn_body(&body, "pub async fn generate_with_model_override_async(");

    let check_idx = override_body.find("self.check_outbound()").expect(
        "OllamaClient::generate_with_model_override_async must call self.check_outbound() before \
         the outbound HTTP (#1237 fix)",
    );
    let post_idx = override_body
        .find(".post(")
        .expect(".client.post(...) must exist in generate_with_model_override_async");
    assert!(
        check_idx < post_idx,
        "check_outbound must precede .client.post(...) in \
         OllamaClient::generate_with_model_override_async (#1237)"
    );
}

#[test]
fn skill_export_invokes_wire_check_before_each_filesystem_write() {
    let body = src("crates/ai-memory-engine/src/tools/skill_export.rs");
    assert!(
        body.contains("wire_check::check(&skill_md_action)"),
        "crates/ai-memory-engine/src/tools/skill_export.rs must call wire_check::check(&skill_md_action) before SKILL.md write"
    );
    assert!(
        body.contains("wire_check::check(&res_action)"),
        "crates/ai-memory-engine/src/tools/skill_export.rs must call wire_check::check(&res_action) before each resource write"
    );
    // Ordering: SKILL.md gate precedes the SKILL.md write
    let skill_gate_idx = body
        .find("wire_check::check(&skill_md_action)")
        .expect("SKILL.md gate must exist");
    let skill_write_idx = body
        .find("std::fs::write(&skill_md_path")
        .expect("SKILL.md std::fs::write must exist");
    assert!(
        skill_gate_idx < skill_write_idx,
        "wire_check::check(&skill_md_action) must precede the SKILL.md write"
    );
    // Ordering: per-resource gate precedes the per-resource write
    let res_gate_idx = body
        .find("wire_check::check(&res_action)")
        .expect("resource gate must exist");
    let res_write_idx = body
        .find("std::fs::write(&res_file")
        .expect("resource std::fs::write must exist");
    assert!(
        res_gate_idx < res_write_idx,
        "wire_check::check(&res_action) must precede the resource write"
    );
}

#[test]
fn bootstrap_serve_installs_governance_pre_action_hook_exactly_once() {
    let body = src("crates/ai-memory-engine/src/hooks/governance_install.rs");
    // The OnceLock is set inside install_governance_pre_action_hook (called by bootstrap_serve).
    // We pin the exact call shape — a future refactor that moves the install elsewhere
    // (or installs it twice) trips this assertion.
    assert!(
        body.contains("GOVERNANCE_PRE_ACTION.set(Box::new("),
        "crates/ai-memory-engine/src/hooks/governance_install.rs must call GOVERNANCE_PRE_ACTION.set"
    );
    // .set() is the only mutation API on OnceLock (there is no take/replace
    // in std). Asserting `.set(` is sufficient to pin the immutability —
    // a subsequent call would unconditionally return Err per std semantics.
    let installs: Vec<_> = body.match_indices("GOVERNANCE_PRE_ACTION.set(").collect();
    assert_eq!(
        installs.len(),
        1,
        "expected exactly one GOVERNANCE_PRE_ACTION.set call in hooks/governance_install.rs (found {})",
        installs.len()
    );
}

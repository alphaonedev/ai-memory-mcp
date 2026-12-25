//! #3713 — an own refusal in an MCP tool must have a TYPED root.
//!
//! The MCP funnel renders from a closed vocabulary: an `anyhow` chain whose
//! root is not one of ours classifies as `DatabaseError` and reaches the
//! caller as "internal storage error". That is correct for a driver fault and
//! wrong for our own text — and the day the funnel landed, fourteen bare
//! `anyhow!("…")` / `bail!("…")` / `map_err(anyhow::Error::msg)` refusals in
//! `crates/ai-memory-mcp/src/tools` went opaque, five of them pinned by message
//! (`skill_promote_test`), nine of them not. This scan is the gate: every
//! string carrier in `crates/ai-memory-mcp/src/tools` is a violation unless it is listed
//! below with its exact line text and the reason it is NOT own text. A line
//! that ends with the macro opener (`anyhow!(` / `bail!(`) carries its literal
//! on the next line and counts too — three promote refusals had that shape.

//
#[allow(unused_imports)]
use crate::pathpin;

use std::path::{Path, PathBuf};

/// (relative path from the tools root, exact trimmed line — with the next
/// trimmed line appended when the line ends with an opener — reason). Every
/// entry must still match exactly ONE line — a stale or duplicated allowance
/// is a failure, so the list cannot rot into a blanket.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "skill_promote.rs",
        r#".map_err(|e| anyhow::anyhow!("parameters_schema serialize: {e}"))?;"#,
        "serde_json error text is foreign; opaque is correct",
    ),
    (
        "capture_turn.rs",
        ".map_err(anyhow::Error::msg)?",
        "capture_turn_idempotent_auto returns Result<_, String> built by idempotent_err(ERR_*, e) with \
         the driver error inside; opaque is correct — type the storage error (follow-up)",
    ),
    (
        "capture_turn.rs",
        "crate::storage::capture_turn_idempotent(conn, &write, false).map_err(anyhow::Error::msg)?",
        "same population as the _auto twin above",
    ),
    (
        "capture_turn.rs",
        r#".map_err(|e| anyhow::anyhow!("{e}"))?"#,
        "pre-existing flatten of enforce_governance's error; classify in v1.0.1",
    ),
    (
        "store/mod.rs",
        "anyhow::bail!( pending_seal_refusal",
        "in_write_txn rollback sentinel intercepted by `if let Some(reason) = pending_seal_refusal` \
         and returned verbatim at store/mod.rs:873-874 (never reaches mcp_foreign_err)",
    ),
    (
        "store/mod.rs",
        "anyhow::bail!( seal_refusal",
        "in_write_txn rollback sentinel intercepted by `if let Some(reason) = seal_refusal` \
         and returned verbatim at store/mod.rs:1381-1382 (never reaches mcp_foreign_err)",
    ),
];

const CARRIERS: &[&str] = &[
    "anyhow::anyhow!(\"",
    " anyhow!(\"",
    "anyhow::bail!(\"",
    " bail!(\"",
    ".map_err(anyhow::Error::msg)",
];

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read tools directory")
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(std::ffi::OsStr::to_str) == Some("rs") {
            out.push(path);
        }
    }
}

fn is_test_only_path(rel: &Path) -> bool {
    if rel
        .parent()
        .is_some_and(|p| p.components().any(|c| c.as_os_str() == "tests"))
    {
        return true;
    }
    let Some(name) = rel.file_name().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    name == "tests.rs" || name.starts_with("tests_") || name.ends_with("_tests.rs")
}

fn is_crate_cfg_test_file(src: &str) -> bool {
    src.lines()
        .take(24)
        .any(|line| line.trim() == "#![cfg(test)]")
}

#[test]
fn every_string_carrier_in_mcp_tools_is_a_typed_root_or_an_allowed_foreign_wrap_3713() {
    let dir = pathpin::pin_rs_root(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/ai-memory-engine/src/tools"),
        10,
    );
    let mut rs_files = Vec::new();
    collect_rs_files(&dir, &mut rs_files);

    let mut violations = Vec::new();
    let mut seen_allowed = vec![0usize; ALLOWED.len()];
    let mut files = 0usize;
    let mut saw_store_mod = false;
    let mut saw_update_schema = false;

    for path in rs_files {
        let rel = path.strip_prefix(&dir).expect("under tools root");
        if is_test_only_path(rel) {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("read tool source");
        if is_crate_cfg_test_file(&src) {
            continue;
        }
        let name = rel.to_string_lossy().replace('\\', "/");
        if name == "store/mod.rs" {
            saw_store_mod = true;
        } else if name == "update/schema.rs" {
            saw_update_schema = true;
        }
        files += 1;
        let lines: Vec<&str> = src.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let opener_only = {
                let t = line.trim_end();
                t.ends_with("anyhow::anyhow!(") || t.ends_with(" anyhow!(") || t.ends_with("bail!(")
            };
            if !opener_only && !CARRIERS.iter().any(|c| line.contains(c)) {
                continue;
            }
            let match_key = if opener_only {
                let next = lines.get(i + 1).copied().map_or("", str::trim);
                format!("{} {next}", line.trim())
            } else {
                line.trim().to_string()
            };
            if let Some(k) = ALLOWED
                .iter()
                .position(|(f, l, _)| *f == name && *l == match_key)
            {
                seen_allowed[k] += 1;
                continue;
            }
            violations.push(format!("{name}:{}: {match_key}", i + 1));
        }
    }
    assert!(
        files > 25,
        "parser drift: only {files} production files under crates/ai-memory-engine/src/tools"
    );
    assert!(
        saw_store_mod && saw_update_schema,
        "recursive walk missed nested production files (store/mod.rs={saw_store_mod}, update/schema.rs={saw_update_schema})"
    );
    for (k, (f, l, _)) in ALLOWED.iter().enumerate() {
        assert_eq!(
            seen_allowed[k], 1,
            "#3713: allowed entry {f} `{l}` must match exactly ONE line (matched {}); a stale or \
             duplicated allowance is a hole in the gate",
            seen_allowed[k]
        );
    }
    assert!(
        violations.is_empty(),
        "#3713: these MCP-tool refusals are bare string carriers — the funnel will render \
         them as \"internal storage error\". Plant `crate::errors::invalid_input(..)` / \
         `refusal(..)`, or list the line here with the reason it is foreign text:\n  {}",
        violations.join("\n  ")
    );
}

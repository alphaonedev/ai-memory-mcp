//! #9638 — every wake-plane client dials the hub socket through ONE preflight.
//!
//! A `UnixStream::connect` in `src` that does not go through
//! `ai_memory::wake_client::dial` is a dialer that can hand a frame to a socket
//! another local user owns or can write to. This census fails on any such
//! site, and on a growth of the two reviewed exceptions.

use std::fs;
use std::path::{Path, PathBuf};

/// The constructs that open a client stream to a Unix socket.
const DIAL_PATTERNS: [&str; 3] = [
    "UnixStream::connect",
    "UnixStream::from_std",
    "UnixSocket::new",
];

/// The one file that may dial: the shared preflight helper.
const HELPER: &str = "crates/ai-memory-engine/src/wake_client/dial.rs";

/// Reviewed exceptions: (file, exact count). Each opens a connection to a hub
/// socket and sends NOTHING on it (a liveness probe), so the preflight has no
/// frame to protect.
const SEND_NOTHING_PROBES: [(&str, usize); 2] = [
    // The health probe: connect, then drop (`crates/ai-memory-engine/src/wake_hub/health.rs`).
    ("crates/ai-memory-engine/src/wake_hub/health.rs", 1),
    // The hub's own stale-socket probe before it unlinks (`startup.rs`).
    ("crates/ai-memory-engine/src/wake_hub/startup.rs", 1),
];

/// Strip `//` line comments and `/* ... */` block comments (respecting string
/// literals) so comment mentions never trigger false positives.
fn strip_comments(source: &str) -> String {
    let b = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'"' {
            out.push('"');
            i += 1;
            while i < b.len() {
                let c = b[i];
                out.push(c as char);
                i += 1;
                if c == b'\\' && i < b.len() {
                    out.push(b[i] as char);
                    i += 1;
                } else if c == b'"' {
                    break;
                }
            }
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < b.len() && depth > 0 {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// Collect alias identifiers bound to `target` via `use ...::target as Alias`
/// or `type Alias = ...target...;`.
fn collect_aliases(code: &str, target: &str) -> Vec<String> {
    let mut aliases = Vec::new();
    let tokens: Vec<&str> = code
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .collect();
    for w in tokens.windows(3) {
        if w[0] == target && w[1] == "as" && w[2] != "_" {
            aliases.push(w[2].to_string());
        }
    }
    for stmt in code.split(';') {
        let trimmed = stmt.trim();
        if let Some(rest) = trimmed.strip_prefix("type ")
            && let Some((lhs, rhs)) = rest.split_once('=')
            && rhs.contains(target)
        {
            let name = lhs
                .trim()
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                aliases.push(name.to_string());
            }
        }
    }
    aliases
}

/// Normalize whitespace around `::` and angle-bracketed UFCS forms
/// (`<tokio::net::UnixStream>::connect` -> `UnixStream::connect`,
/// `UnixStream::\nconnect` -> `UnixStream::connect`).
fn normalize_calls(code: &str) -> String {
    let mut compact = String::with_capacity(code.len());
    let mut prev_ws = false;
    for c in code.chars() {
        if c.is_whitespace() {
            if !prev_ws {
                compact.push(' ');
                prev_ws = true;
            }
        } else {
            compact.push(c);
            prev_ws = false;
        }
    }
    compact
        .replace(" ::", "::")
        .replace(":: ", "::")
        .replace(">::", "::")
}

/// Count dial constructs outside comments, catching multi-line `::`, UFCS
/// `<...::UnixStream>::connect`, and `use ... as` / `type ... =` aliases.
fn dial_sites(source: &str) -> usize {
    let code = strip_comments(source);
    let norm = normalize_calls(&code);
    let mut patterns: Vec<String> = DIAL_PATTERNS.iter().map(|p| (*p).to_string()).collect();
    for alias in collect_aliases(&code, "UnixStream") {
        patterns.push(format!("{alias}::connect"));
        patterns.push(format!("{alias}::from_std"));
    }
    for alias in collect_aliases(&code, "UnixSocket") {
        patterns.push(format!("{alias}::new"));
    }
    patterns.sort();
    patterns.dedup();
    patterns
        .iter()
        .map(|pattern| norm.matches(pattern.as_str()).count())
        .sum()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read_dir");
    for entry in entries {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_census_scan_sees_a_dial_and_ignores_a_comment_9638() {
    assert_eq!(dial_sites("let s = UnixStream::connect(p).await?;"), 1);
    assert_eq!(
        dial_sites("let s = std::os::unix::net::UnixStream::connect(p)?;"),
        1
    );
    assert_eq!(dial_sites("let s = UnixStream::from_std(raw)?;"), 1);
    assert_eq!(
        dial_sites("let s = tokio::net::UnixSocket::new_stream()?;"),
        1
    );
    assert_eq!(dial_sites("SslmodeFloor::UnixSocket { dir } => {"), 0);
    assert_eq!(
        dial_sites("    // UnixStream::connect is only named here"),
        0
    );
    assert_eq!(dial_sites("let ok = 1;"), 0);
    // L1 (#9638): bypass forms (multi-line, UFCS, use-as alias, type alias).
    assert_eq!(
        dial_sites("let s = UnixStream::\n    connect(p).await?;"),
        1
    );
    assert_eq!(
        dial_sites("let s = <tokio::net::UnixStream>::connect(p).await?;"),
        1
    );
    assert_eq!(
        dial_sites("use tokio::net::UnixStream as MySock;\nlet s = MySock::connect(p).await?;"),
        1
    );
    assert_eq!(
        dial_sites("type RawUds = tokio::net::UnixStream;\nlet s = RawUds::connect(p).await?;"),
        1
    );
}

#[test]
fn every_wake_plane_dialer_goes_through_the_shared_preflight_9638() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for ws_src in ai_memory::workspace_paths::workspace_source_roots(root) {
        rust_files(&ws_src, &mut files);
    }
    assert!(files.len() > 100, "the scan must really walk src");

    let mut offenders = Vec::new();
    let mut helper_sites = 0;
    for file in files {
        let rel = file
            .strip_prefix(root)
            .expect("under root")
            .to_string_lossy()
            .replace('\\', "/");
        let count = dial_sites(&fs::read_to_string(&file).expect("read"));
        if count == 0 {
            continue;
        }
        if rel == HELPER {
            helper_sites = count;
            continue;
        }
        let allowed = SEND_NOTHING_PROBES
            .iter()
            .find(|(path, _)| *path == rel)
            .map_or(0, |(_, n)| *n);
        if count != allowed {
            offenders.push(format!("{rel}: {count} dial site(s), {allowed} allowed"));
        }
    }
    assert!(
        offenders.is_empty(),
        "a Unix-socket dial outside {HELPER}: {offenders:?}"
    );
    assert_eq!(
        helper_sites, 1,
        "{HELPER} must hold exactly 1 dial site, so the census cannot pass by deleting or duplicating it"
    );
}

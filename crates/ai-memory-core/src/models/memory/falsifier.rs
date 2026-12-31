// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.1.0 (`#10835`) — first-class per-record falsifier fields (`Memory::falsifiers`)
//! and evidence-bound `source_ref` staleness evaluation.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Maximum number of falsifiers permitted on a single [`super::Memory`].
pub const MAX_FALSIFIERS_PER_MEMORY: usize = 16;

/// Maximum UTF-8 byte length of [`Falsifier::condition`].
pub const MAX_FALSIFIER_CONDITION_BYTES: usize = 1024;

/// Maximum UTF-8 byte length of [`Falsifier::evidence_kind`].
pub const MAX_FALSIFIER_EVIDENCE_KIND_BYTES: usize = 64;

/// Maximum UTF-8 byte length of [`Falsifier::source_ref`].
pub const MAX_FALSIFIER_SOURCE_REF_BYTES: usize = 256;

/// Maximum UTF-8 byte length of [`Falsifier::check_uri`].
pub const MAX_FALSIFIER_CHECK_URI_BYTES: usize = 4_096;

// Lifecycle state of one structured Falsifier attached to a memory.
// Plain `//` comments keep the derived `schemars` JSON schema compact (`enum: [...]`
// rather than an expanded `oneOf`) to stay within the MCP per-tool token budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(description = "active|triggered|retired|needs_recheck")]
pub enum FalsifierStatus {
    // Disconfirming condition is monitored and has not fired.
    #[default]
    Active,
    // Disconfirming evidence observed; parent claim is falsified.
    Triggered,
    // Condition no longer applicable.
    Retired,
    // Bound source_ref diverged from active codebase/artifact version.
    NeedsRecheck,
}

impl FalsifierStatus {
    /// Exhaustive list of all variants.
    pub const ALL: [Self; 4] = [
        Self::Active,
        Self::Triggered,
        Self::Retired,
        Self::NeedsRecheck,
    ];

    /// Stable wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Triggered => "triggered",
            Self::Retired => "retired",
            Self::NeedsRecheck => "needs_recheck",
        }
    }

    /// Strict wire token parser.
    #[must_use]
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "triggered" => Some(Self::Triggered),
            "retired" => Some(Self::Retired),
            "needs_recheck" => Some(Self::NeedsRecheck),
            _ => None,
        }
    }
}

impl std::fmt::Display for FalsifierStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// Structured disconfirming condition attached to a Memory (plain `//` keeps
// schemars JSON schema concise for MCP token-budget compliance).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Falsifier {
    pub condition: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_uri: Option<String>,
    #[serde(default)]
    pub status: FalsifierStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
}

impl Falsifier {
    /// Returns `true` when this falsifier is `Active` and its `source_ref`
    /// differs from `active_source_ref`.
    #[must_use]
    pub fn is_stale_against(&self, active_source_ref: &str) -> bool {
        if self.status != FalsifierStatus::Active {
            return false;
        }
        self.source_ref
            .as_deref()
            .is_some_and(|bound| bound != active_source_ref)
    }

    /// Evaluate effective [`FalsifierStatus`] against a map of active source refs.
    ///
    /// Lookup precedence for a bound `source_ref`:
    /// 1. If `source_ref` has a `<scope>:<value>` prefix (e.g. `git:abc123`,
    ///    `binary:v1.0.5`, `file:src/lib.rs@sha256:...`), looks up `<scope>`
    ///    (and for `file:<path>@<hash>`, looks up `file:<path>`) in `current_refs`.
    /// 2. Falls back to the `"*"` wildcard key in `current_refs` if present.
    ///
    /// If a matching current ref exists and differs from the bound `source_ref`,
    /// an `Active` falsifier evaluates to [`FalsifierStatus::NeedsRecheck`].
    #[must_use]
    pub fn effective_status(&self, current_refs: &BTreeMap<String, String>) -> FalsifierStatus {
        if self.status != FalsifierStatus::Active {
            return self.status;
        }
        let Some(bound) = self.source_ref.as_deref() else {
            return self.status;
        };
        if let Some((prefix, _rest)) = bound.split_once('@')
            && let Some(active) = current_refs.get(prefix)
        {
            return if source_ref_matches(active, bound) {
                FalsifierStatus::Active
            } else {
                FalsifierStatus::NeedsRecheck
            };
        }
        if let Some((scheme, _val)) = bound.split_once(':')
            && let Some(active) = current_refs.get(scheme)
        {
            return if source_ref_matches(active, bound) {
                FalsifierStatus::Active
            } else {
                FalsifierStatus::NeedsRecheck
            };
        }
        if let Some(active) = current_refs.get("*") {
            return if source_ref_matches(active, bound) {
                FalsifierStatus::Active
            } else {
                FalsifierStatus::NeedsRecheck
            };
        }
        self.status
    }
}

fn is_nonempty_ascii_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn source_ref_matches(active: &str, bound: &str) -> bool {
    if active == bound {
        return true;
    }
    if let (Some(active_hex), Some(bound_hex)) =
        (active.strip_prefix("git:"), bound.strip_prefix("git:"))
        && is_nonempty_ascii_hex(active_hex)
        && is_nonempty_ascii_hex(bound_hex)
    {
        return active_hex.starts_with(bound_hex);
    }
    if let (Some((a_prefix, a_hex)), Some((b_prefix, b_hex))) =
        (active.split_once("@sha256:"), bound.split_once("@sha256:"))
        && a_prefix == b_prefix
        && a_prefix.starts_with("file:")
        && is_nonempty_ascii_hex(a_hex)
        && is_nonempty_ascii_hex(b_hex)
    {
        return a_hex.starts_with(b_hex);
    }
    false
}

/// Summary of falsifier states for a single memory (for recall/verify surfaces).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct FalsifierSummary {
    pub total: usize,
    pub active: usize,
    pub triggered: usize,
    pub retired: usize,
    pub needs_recheck: usize,
    /// Indices into `Memory::falsifiers` whose `source_ref` diverged from `current_refs`
    /// or whose stored status is already `NeedsRecheck`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_indices: Vec<usize>,
}

/// Evaluate all falsifiers on a memory against `current_refs`.
#[must_use]
pub fn evaluate_falsifiers(
    falsifiers: &[Falsifier],
    current_refs: &BTreeMap<String, String>,
) -> FalsifierSummary {
    let mut summary = FalsifierSummary {
        total: falsifiers.len(),
        ..FalsifierSummary::default()
    };
    for (idx, f) in falsifiers.iter().enumerate() {
        match f.effective_status(current_refs) {
            FalsifierStatus::Active => summary.active += 1,
            FalsifierStatus::Triggered => summary.triggered += 1,
            FalsifierStatus::Retired => summary.retired += 1,
            FalsifierStatus::NeedsRecheck => {
                summary.needs_recheck += 1;
                summary.stale_indices.push(idx);
            }
        }
    }
    summary
}

/// Optional comma-separated list of active `source_ref` entries used by
/// [`resolve_live_source_refs`] (for example:
/// `git:abc1234,binary:v1.1.0,file:src/lib.rs@sha256:...,*:override`).
pub const ACTIVE_SOURCE_REFS_ENV: &str = "AI_MEMORY_ACTIVE_SOURCE_REFS";

/// Maximum file size hashed by [`resolve_live_source_refs`] for `file:<path>@sha256:<hex>`.
const MAX_SOURCE_REF_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum parent directories ascended when locating `.git/HEAD` for `git:<sha>` refs.
const MAX_GIT_HEAD_ASCENT_DEPTH: usize = 8;

/// Resolve live active `source_ref` values for a batch of falsifiers across
/// one or more memories without spawning subprocesses or risking unbounded I/O.
///
/// Reads `AI_MEMORY_ACTIVE_SOURCE_REFS` once, resolves `.git/HEAD` at most
/// once, canonicalizes the working directory at most once, and hashes each
/// unique `file:<rel>` path at most once per call (preserving per-segment
/// `symlink_metadata`, `O_NOFOLLOW | O_NONBLOCK`, and the 4 MiB file cap).
///
/// Sources consulted (in increasing precedence, so explicit env overrides win):
/// 1. Current binary version (`"binary"` -> `"binary:v<CARGO_PKG_VERSION>"`).
/// 2. Current repo `HEAD` commit SHA from `.git/HEAD` (pure file read) when any
///    `Active` falsifier binds a `git:<sha>` ref.
/// 3. Relative workspace file SHA-256 (bounded to 4 MiB, rejecting absolute
///    paths and `..` segments) when any `Active` falsifier binds a
///    `file:<rel>@sha256:<hex>` ref; a missing file resolves to
///    `file:<rel>@missing` so staleness triggers `NeedsRecheck`.
/// 4. Explicit entries in `AI_MEMORY_ACTIVE_SOURCE_REFS`.
#[must_use]
pub fn resolve_live_source_refs_batch<'a>(
    falsifiers: impl Iterator<Item = &'a Falsifier>,
) -> BTreeMap<String, String> {
    let mut refs = BTreeMap::new();
    refs.insert(
        "binary".to_string(),
        format!("binary:v{}", crate::build_features::PKG_VERSION),
    );

    if let Ok(raw) = std::env::var(ACTIVE_SOURCE_REFS_ENV) {
        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((prefix, _)) = entry.split_once('@') {
                refs.insert(prefix.to_string(), entry.to_string());
            } else if let Some((scheme, _)) = entry.split_once(':') {
                refs.insert(scheme.to_string(), entry.to_string());
            } else {
                refs.insert("*".to_string(), entry.to_string());
            }
        }
    }

    let mut need_git_len: Option<usize> = None;
    let mut file_max_hex_len: BTreeMap<&'a str, (&'a str, usize)> = BTreeMap::new();

    for f in falsifiers {
        if f.status != FalsifierStatus::Active {
            continue;
        }
        let Some(bound) = f.source_ref.as_deref() else {
            continue;
        };
        if let Some(sha_part) = bound.strip_prefix("git:")
            && !refs.contains_key("git")
            && !sha_part.is_empty()
        {
            need_git_len = Some(need_git_len.map_or(sha_part.len(), |n| n.max(sha_part.len())));
        } else if let Some((prefix, rest)) = bound.split_once('@')
            && let Some(rel_path) = prefix.strip_prefix("file:")
            && let Some(bound_hex) = rest.strip_prefix("sha256:")
            && !refs.contains_key(prefix)
        {
            let target_len = if bound_hex.is_empty() {
                64
            } else {
                bound_hex.len()
            };
            file_max_hex_len
                .entry(prefix)
                .and_modify(|(_, len)| *len = (*len).max(target_len))
                .or_insert((rel_path, target_len));
        }
    }

    if !file_max_hex_len.is_empty()
        && let Some(cwd) = std::env::current_dir()
            .ok()
            .and_then(|d| std::fs::canonicalize(d).ok())
    {
        for (prefix, (rel_path, hex_len)) in file_max_hex_len {
            if let Some(resolved) = hash_safe_relative_file_in(&cwd, rel_path, hex_len) {
                refs.insert(prefix.to_string(), format!("{prefix}@{resolved}"));
            }
        }
    }

    if let Some(sha_len) = need_git_len
        && let Some(head_sha) = read_cwd_git_head_sha()
    {
        let cut = sha_len.min(head_sha.len());
        refs.insert("git".to_string(), format!("git:{}", &head_sha[..cut]));
    }

    refs
}

/// Resolve live active `source_ref` values for a slice of falsifiers without
/// spawning subprocesses or risking unbounded I/O.
///
/// Convenience wrapper over [`resolve_live_source_refs_batch`].
#[must_use]
pub fn resolve_live_source_refs(falsifiers: &[Falsifier]) -> BTreeMap<String, String> {
    resolve_live_source_refs_batch(falsifiers.iter())
}

fn read_cwd_git_head_sha() -> Option<String> {
    let mut dir = std::env::current_dir().ok()?;
    for _ in 0..=MAX_GIT_HEAD_ASCENT_DEPTH {
        let dot_git = dir.join(".git");
        let git_dir = if dot_git.is_dir() {
            Some(dot_git)
        } else if dot_git.is_file() {
            std::fs::read_to_string(&dot_git)
                .ok()
                .and_then(|s| {
                    s.trim()
                        .strip_prefix("gitdir:")
                        .map(str::trim)
                        .map(str::to_string)
                })
                .map(|p| {
                    let pb = std::path::PathBuf::from(p);
                    if pb.is_absolute() { pb } else { dir.join(pb) }
                })
        } else {
            None
        };
        if let Some(gd) = git_dir {
            let head = std::fs::read_to_string(gd.join("HEAD")).ok()?;
            let trimmed = head.trim();
            if let Some(ref_name) = trimmed.strip_prefix("ref:") {
                let ref_rel = ref_name.trim();
                let mut search_dirs = vec![gd.clone()];
                if let Ok(cd) = std::fs::read_to_string(gd.join("commondir")) {
                    let cd_trimmed = cd.trim();
                    if !cd_trimmed.is_empty() {
                        let pb = std::path::PathBuf::from(cd_trimmed);
                        search_dirs.push(if pb.is_absolute() { pb } else { gd.join(pb) });
                    }
                }
                for base in &search_dirs {
                    if let Ok(sha) = std::fs::read_to_string(base.join(ref_rel)) {
                        let s = sha.trim();
                        if s.len() >= 7 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Some(s.to_ascii_lowercase());
                        }
                    }
                    if let Ok(packed) = std::fs::read_to_string(base.join("packed-refs")) {
                        for line in packed.lines() {
                            if let Some((sha, name)) = line.split_once(' ')
                                && name.trim() == ref_rel
                                && sha.len() >= 7
                                && sha.bytes().all(|b| b.is_ascii_hexdigit())
                            {
                                return Some(sha.to_ascii_lowercase());
                            }
                        }
                    }
                }
                return None;
            }
            if trimmed.len() >= 7 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(trimmed.to_ascii_lowercase());
            }
            return None;
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

#[cfg(test)]
fn hash_safe_relative_file(rel_path: &str, hex_len: usize) -> Option<String> {
    let cwd = std::fs::canonicalize(std::env::current_dir().ok()?).ok()?;
    hash_safe_relative_file_in(&cwd, rel_path, hex_len)
}

fn hash_safe_relative_file_in(
    cwd: &std::path::Path,
    rel_path: &str,
    hex_len: usize,
) -> Option<String> {
    use std::io::Read as _;
    use std::path::{Component, Path};
    if rel_path.is_empty() {
        return None;
    }
    let path = Path::new(rel_path);
    if path.is_absolute()
        || path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return None;
    }
    // M-1: verify no intermediate or leaf symlink escapes the workspace root.
    let mut walk = cwd.to_path_buf();
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            walk.push(seg);
            match std::fs::symlink_metadata(&walk) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        return None;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Some("missing".to_string());
                }
                Err(_) => return None,
            }
        }
    }
    let canon = match std::fs::canonicalize(&walk) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some("missing".to_string()),
        Err(_) => return None,
    };
    if !canon.starts_with(cwd) {
        return None;
    }
    // M-1: open with O_NOFOLLOW | O_NONBLOCK and fstat() on the opened fd to
    // eliminate TOCTOU and block FIFOs/devices/symlinks atomically.
    let mut opts = std::fs::File::options();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match opts.open(&canon) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some("missing".to_string()),
        Err(_) => return None,
    };
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_SOURCE_REF_FILE_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    let read_len = file
        .take(MAX_SOURCE_REF_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if (read_len as u64) > MAX_SOURCE_REF_FILE_BYTES {
        return None;
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let mut full_hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut full_hex, "{byte:02x}");
    }
    let cut = if hex_len == 0 {
        full_hex.len()
    } else {
        hex_len.min(full_hex.len())
    };
    Some(format!("sha256:{}", &full_hex[..cut]))
}

/// Attach additive `falsifiers_triggered` and `needs_recheck` fields onto a
/// serialized memory JSON object whenever any falsifier is triggered or stale.
pub fn attach_falsifier_signals(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    falsifiers: &[Falsifier],
    current_refs: &BTreeMap<String, String>,
) -> FalsifierSummary {
    if falsifiers.is_empty() {
        return FalsifierSummary::default();
    }
    let summary = evaluate_falsifiers(falsifiers, current_refs);
    if summary.triggered > 0 {
        obj.insert(
            "falsifiers_triggered".to_string(),
            serde_json::json!(summary.triggered),
        );
    }
    if summary.needs_recheck > 0 {
        obj.insert(
            crate::models::field_names::NEEDS_RECHECK.to_string(),
            serde_json::json!(true),
        );
    }
    summary
}

/// Deterministic SHA-256 digest of a memory's `falsifiers` slice for inclusion
/// in cryptographic write envelopes (`SignableWriteV2Attrs`).
#[must_use]
pub fn canonical_falsifiers_sha256(falsifiers: &[Falsifier]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ai-memory/falsifiers/v1\0");
    let canonical = serde_json::to_vec(falsifiers).unwrap_or_default();
    hasher.update(&canonical);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_roundtrip_exhaustive() {
        for status in FalsifierStatus::ALL {
            let s = status.as_str();
            assert_eq!(FalsifierStatus::parse_str(s), Some(status));
            assert_eq!(status.to_string(), s);
            let json = serde_json::to_string(&status).expect("serialize");
            let back: FalsifierStatus = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, status);
        }
        assert_eq!(FalsifierStatus::default(), FalsifierStatus::Active);
        assert!(FalsifierStatus::parse_str("unknown").is_none());
    }

    #[test]
    fn source_ref_staleness_flags_needs_recheck() {
        let f_git = Falsifier {
            condition: "Benchmark p99 exceeds 10ms".to_string(),
            evidence_kind: Some("benchmark".to_string()),
            check_uri: Some("doc:bench-suite".to_string()),
            status: FalsifierStatus::Active,
            source_ref: Some("git:abc1234".to_string()),
        };
        let f_file = Falsifier {
            condition: "Schema file hash changes".to_string(),
            evidence_kind: Some("schema".to_string()),
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some("file:src/schema.rs@sha256:1111".to_string()),
        };
        let f_triggered = Falsifier {
            condition: "Already falsified".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Triggered,
            source_ref: Some("git:abc1234".to_string()),
        };

        assert!(!f_git.is_stale_against("git:abc1234"));
        assert!(f_git.is_stale_against("git:def5678"));
        assert!(!f_triggered.is_stale_against("git:def5678"));

        let mut refs = BTreeMap::new();
        refs.insert("git".to_string(), "git:def5678".to_string());
        refs.insert(
            "file:src/schema.rs".to_string(),
            "file:src/schema.rs@sha256:1111".to_string(),
        );

        let summary = evaluate_falsifiers(&[f_git.clone(), f_file, f_triggered], &refs);
        assert_eq!(summary.total, 3);
        assert_eq!(summary.active, 1);
        assert_eq!(summary.triggered, 1);
        assert_eq!(summary.needs_recheck, 1);
        assert_eq!(summary.stale_indices, vec![0]);

        // Digest changes whenever any field changes.
        let h1 = canonical_falsifiers_sha256(std::slice::from_ref(&f_git));
        let mut f_git_mod = f_git;
        f_git_mod.source_ref = Some("git:def5678".to_string());
        let h2 = canonical_falsifiers_sha256(&[f_git_mod]);
        assert_ne!(h1, h2);
    }

    #[test]
    fn effective_status_wildcard_retired_and_attach_signals() {
        let f_none = Falsifier {
            condition: "No ref bound".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: None,
        };
        let f_wild_ok = Falsifier {
            condition: "Wildcard match".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some("custom-token".to_string()),
        };
        let f_wild_stale = Falsifier {
            condition: "Wildcard stale".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some("other-token".to_string()),
        };
        let f_retired = Falsifier {
            condition: "Old".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Retired,
            source_ref: Some("git:1111111".to_string()),
        };
        let f_file_stale = Falsifier {
            condition: "File drifted".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some("file:src/a.rs@sha256:aaaa".to_string()),
        };
        let f_scheme_match = Falsifier {
            condition: "Binary matches".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some("binary:v1.0.5".to_string()),
        };
        let f_unmatched = Falsifier {
            condition: "Unmatched scheme".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some("docker:sha256abc".to_string()),
        };

        let mut refs = BTreeMap::new();
        refs.insert("*".to_string(), "custom-token".to_string());
        refs.insert(
            "file:src/a.rs".to_string(),
            "file:src/a.rs@sha256:bbbb".to_string(),
        );
        refs.insert("binary".to_string(), "binary:v1.0.5".to_string());

        assert_eq!(f_none.effective_status(&refs), FalsifierStatus::Active);
        assert_eq!(f_wild_ok.effective_status(&refs), FalsifierStatus::Active);
        assert_eq!(
            f_wild_stale.effective_status(&refs),
            FalsifierStatus::NeedsRecheck
        );
        assert_eq!(f_retired.effective_status(&refs), FalsifierStatus::Retired);
        assert_eq!(
            f_file_stale.effective_status(&refs),
            FalsifierStatus::NeedsRecheck
        );
        assert_eq!(
            f_scheme_match.effective_status(&refs),
            FalsifierStatus::Active
        );
        assert_eq!(
            f_unmatched.effective_status(&BTreeMap::new()),
            FalsifierStatus::Active
        );

        let mut empty_obj = serde_json::Map::new();
        let empty_sum = attach_falsifier_signals(&mut empty_obj, &[], &refs);
        assert_eq!(empty_sum.total, 0);
        assert!(empty_obj.is_empty());

        let mut clean_obj = serde_json::Map::new();
        let clean_sum = attach_falsifier_signals(&mut clean_obj, &[f_none, f_retired], &refs);
        assert_eq!(clean_sum.active, 1);
        assert_eq!(clean_sum.retired, 1);
        assert!(clean_obj.is_empty());

        let f_trig = Falsifier {
            condition: "Fired".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Triggered,
            source_ref: None,
        };
        let mut sig_obj = serde_json::Map::new();
        let sig_sum =
            attach_falsifier_signals(&mut sig_obj, &[f_trig, f_wild_stale, f_file_stale], &refs);
        assert_eq!(sig_sum.triggered, 1);
        assert_eq!(sig_sum.needs_recheck, 2);
        assert_eq!(sig_obj["falsifiers_triggered"], serde_json::json!(1));
        assert_eq!(
            sig_obj[crate::models::field_names::NEEDS_RECHECK],
            serde_json::json!(true)
        );
    }

    #[test]
    fn resolve_live_source_refs_git_and_safe_file_paths() {
        let falsifiers = vec![
            Falsifier {
                condition: "git head".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("git:000000000000".to_string()),
            },
            Falsifier {
                condition: "existing cargo toml".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("file:Cargo.toml@sha256:00000000".to_string()),
            },
            Falsifier {
                condition: "missing file".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some(
                    "file:nonexistent-falsifier-probe-99999.txt@sha256:abcd".to_string(),
                ),
            },
            Falsifier {
                condition: "traversal refused".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("file:../escape.txt@sha256:abcd".to_string()),
            },
            Falsifier {
                condition: "retired skipped".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Retired,
                source_ref: Some("file:Cargo.toml@sha256:1234".to_string()),
            },
            Falsifier {
                condition: "no source_ref skipped".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: None,
            },
        ];

        let refs = resolve_live_source_refs(&falsifiers);
        assert!(refs.contains_key("binary"));
        assert!(refs.get("git").is_some_and(|v| v.starts_with("git:")));
        assert_eq!(
            refs.get("file:nonexistent-falsifier-probe-99999.txt")
                .map(String::as_str),
            Some("file:nonexistent-falsifier-probe-99999.txt@missing")
        );
        assert!(!refs.contains_key("file:../escape.txt"));

        // Direct hash_safe_relative_file edge cases.
        assert!(hash_safe_relative_file("", 8).is_none());
        assert!(hash_safe_relative_file("/etc/hosts", 8).is_none());
        assert!(hash_safe_relative_file("../Cargo.toml", 8).is_none());
        assert_eq!(
            hash_safe_relative_file("does-not-exist-88888.rs", 8).as_deref(),
            Some("missing")
        );
        if let Some(full) = hash_safe_relative_file("Cargo.toml", 0) {
            assert!(full.starts_with("sha256:"));
            assert_eq!(full.len(), 7 + 64);
        }
        if let Some(short) = hash_safe_relative_file("Cargo.toml", 12) {
            assert!(short.starts_with("sha256:"));
            assert_eq!(short.len(), 7 + 12);
        }
    }

    #[test]
    fn resolve_live_source_refs_batch_dedups_across_memories() {
        let mem1 = vec![
            Falsifier {
                condition: "m1 git".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("git:0000000".to_string()),
            },
            Falsifier {
                condition: "m1 cargo".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("file:Cargo.toml@sha256:00000000".to_string()),
            },
            Falsifier {
                condition: "m1 traversal".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("file:../escape.txt@sha256:abcd".to_string()),
            },
        ];
        let mem2 = vec![
            Falsifier {
                condition: "m2 git longer".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("git:000000000000".to_string()),
            },
            Falsifier {
                condition: "m2 duplicate cargo".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("file:Cargo.toml@sha256:11111111".to_string()),
            },
            Falsifier {
                condition: "m2 duplicate traversal".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("file:../escape.txt@sha256:ef01".to_string()),
            },
            Falsifier {
                condition: "m2 missing".to_string(),
                evidence_kind: None,
                check_uri: None,
                status: FalsifierStatus::Active,
                source_ref: Some("file:nonexistent-batch-probe-77777.txt@sha256:abcd".to_string()),
            },
        ];

        let batches = [mem1.as_slice(), mem2.as_slice()];
        let batch_refs =
            resolve_live_source_refs_batch(batches.iter().flat_map(|slice| slice.iter()));
        let combined: Vec<Falsifier> = mem1.into_iter().chain(mem2).collect();
        let single_refs = resolve_live_source_refs(&combined);

        assert_eq!(batch_refs, single_refs);
        assert!(batch_refs.contains_key("binary"));
        assert!(
            batch_refs
                .get("git")
                .is_some_and(|v| v.starts_with("git:") && v.len() == "git:".len() + 12)
        );
        assert!(!batch_refs.contains_key("file:../escape.txt"));
        assert_eq!(
            batch_refs
                .get("file:nonexistent-batch-probe-77777.txt")
                .map(String::as_str),
            Some("file:nonexistent-batch-probe-77777.txt@missing")
        );

        let empty_refs = resolve_live_source_refs_batch(std::iter::empty());
        assert!(empty_refs.contains_key("binary"));
        assert!(!empty_refs.contains_key("git"));
    }

    #[test]
    fn resolve_live_source_refs_batch_handles_mixed_hex_lengths_without_false_recheck() {
        let head = read_cwd_git_head_sha().expect("test runs inside git worktree");
        let cwd = std::fs::canonicalize(std::env::current_dir().expect("cwd")).expect("canon");
        let full_file_ref =
            hash_safe_relative_file_in(&cwd, "Cargo.toml", 64).expect("hash Cargo.toml");
        let full_file_hex = full_file_ref
            .strip_prefix("sha256:")
            .expect("sha256 prefix");

        let git_short = Falsifier {
            condition: "short git".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some(format!("git:{}", &head[..7])),
        };
        let git_full = Falsifier {
            condition: "full git".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some(format!("git:{head}")),
        };
        let git_stale = Falsifier {
            condition: "stale git".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some("git:0000000".to_string()),
        };
        let file_short = Falsifier {
            condition: "short file".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some(format!("file:Cargo.toml@sha256:{}", &full_file_hex[..8])),
        };
        let file_full = Falsifier {
            condition: "full file".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some(format!("file:Cargo.toml@sha256:{full_file_hex}")),
        };
        let file_stale = Falsifier {
            condition: "stale file".to_string(),
            evidence_kind: None,
            check_uri: None,
            status: FalsifierStatus::Active,
            source_ref: Some("file:Cargo.toml@sha256:ffffffff".to_string()),
        };

        let all = [
            &git_short,
            &git_full,
            &git_stale,
            &file_short,
            &file_full,
            &file_stale,
        ];
        let refs = resolve_live_source_refs_batch(all.into_iter());

        assert_eq!(git_short.effective_status(&refs), FalsifierStatus::Active);
        assert_eq!(git_full.effective_status(&refs), FalsifierStatus::Active);
        assert_eq!(
            git_stale.effective_status(&refs),
            FalsifierStatus::NeedsRecheck
        );
        assert_eq!(file_short.effective_status(&refs), FalsifierStatus::Active);
        assert_eq!(file_full.effective_status(&refs), FalsifierStatus::Active);
        assert_eq!(
            file_stale.effective_status(&refs),
            FalsifierStatus::NeedsRecheck
        );
    }
}

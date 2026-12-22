// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// v0.7 Track G — Task G1: hook configuration schema + SIGHUP hot reload.
//
// # Canonical `hooks.toml` schema
//
// ```toml
// [[hook]]
// event = "post_store"
// command = "/usr/local/bin/auto-link-detector"
// priority = 100
// timeout_ms = 5000
// mode = "daemon"
// enabled = true
// namespace = "team/*"
// ```
//
// Multiple `[[hook]]` blocks may target the same event; insertion
// order is preserved so G5's chain-ordering pass can apply
// priority-descending sort deterministically.
//
// # Default config path
//
// `dirs::config_dir().join("ai-memory/hooks.toml")`. On Linux that
// resolves to `~/.config/ai-memory/hooks.toml`; on macOS,
// `~/Library/Application Support/ai-memory/hooks.toml`.
//
// # Hot reload
//
// `spawn_reload_task` listens for `SIGHUP` and atomically swaps
// the config snapshot held behind an `Arc<RwLock<…>>`. In-flight
// hook executions (landing in G3) read the snapshot once at
// dispatch time, so a reload mid-fire never tears.
//
// # Validation rules (G1)
//
// * `priority` — any `i32` (descending sort lives in G5).
// * `timeout_ms` — `u32`, capped at 30_000ms. Larger values are
//   rejected with a named [`HooksConfigError::Validation`].
// * `command` — must be non-empty. Path existence is *not*
//   checked here; the executor (G3) is the right layer for that
//   so a missing binary surfaces as an executor error with full
//   context, not a config-parse error before the daemon boots.
// * `namespace` — non-empty string. Shape-only check here; the
//   runtime matcher is `HookConfig::matches_namespace` (`*`,
//   exact, or `prefix/*` glob), so no pattern is parsed at load.
// * Parse errors include the failing TOML span (line:col) via
//   `toml::de::Error::span()` when the underlying error carries
//   one.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

// ---------------------------------------------------------------------------
// HookEvent
// ---------------------------------------------------------------------------
//
// G1 shipped a 20-variant stub of `HookEvent` here so the
// configuration loader had a tag type to deserialize against.
// G2 lifts the canonical definition into `crate::hooks::events`
// and attaches a payload struct to every variant. The re-export
// below preserves `use crate::hooks::config::HookEvent` for any
// caller that landed against the G1 path.

pub use super::events::HookEvent;

// ---------------------------------------------------------------------------
// HookMode
// ---------------------------------------------------------------------------

/// Execution mode for a hook entry.
///
/// * [`HookMode::Exec`] — subprocess per fire; JSON over stdio.
/// * [`HookMode::Daemon`] — long-lived child; JSON-RPC framed.
///
/// G3 implements both. Hot-path events (`post_recall`,
/// `post_search`) default to `daemon` to preserve the v0.6.3
/// 50ms recall budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookMode {
    Exec,
    Daemon,
}

// ---------------------------------------------------------------------------
// FailMode
// ---------------------------------------------------------------------------

/// Hook crash-handling posture, consumed by G5's chain runner.
///
/// * [`FailMode::Open`] — when the executor returns `Err` (spawn
///   failure, decode failure, timeout, daemon unavailable, …) the
///   chain logs a warning and treats the failed fire as `Allow`. This
///   is the v0.7 default because the bias on the request path is
///   "fail open, log loudly" — a buggy hook must not brick recall.
/// * [`FailMode::Closed`] — the chain converts the executor error
///   into `ChainResult::Deny` and short-circuits the chain. Reserved
///   for hooks that gate compliance-critical paths (PII redaction,
///   regulated-tenant access control) where a silent fail-open is
///   worse than a hard refusal.
///
/// The field is optional in `hooks.toml`; missing entries default to
/// [`FailMode::Open`] so G3-era configs keep their behaviour after
/// G5 lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    Open,
    Closed,
}

impl Default for FailMode {
    fn default() -> Self {
        FailMode::Open
    }
}

/// Serde default helper — `serde(default)` only reaches for `Default::default`
/// on the *field type*; this named function lets the
/// `#[serde(default = "...")]` form work without a wrapper newtype.
fn default_fail_mode() -> FailMode {
    FailMode::Open
}

// ---------------------------------------------------------------------------
// HookConfig
// ---------------------------------------------------------------------------

/// Maximum allowed `timeout_ms`. A hook taking longer than 30s
/// is almost certainly a bug; the chain-orchestrator (G5/G6)
/// would otherwise stall the memory operation that fired it.
pub const MAX_TIMEOUT_MS: u32 = 30_000;

/// v0.7.0 R3-S3 — default execution mode for a given event.
///
/// `docs/hook-pipeline.md` ("Hot-path constraint") requires that hot-path events
/// must default to `mode = "daemon"` so a configured-but-unspecified
/// hook does not pay subprocess spawn cost on every recall / search.
/// Pre-R3 this was a documentation-only assertion: `HookConfig.mode`
/// was a required field, so omitting it produced a parse error rather
/// than the documented daemon default. R3-S3 closes the gap by
/// making `mode` optional in TOML and selecting daemon-mode for hot-
/// path events (`post_recall`, `post_search`, `pre_recall_expand`)
/// when the operator did not supply one.
///
/// Non-hot-path events default to `Exec` — the subprocess-per-fire
/// posture is the historical and lower-risk choice for cold-path
/// hooks that may not be written defensively against a long-lived
/// JSON-RPC framed lifecycle.
#[must_use]
pub fn default_mode_for_event(event: HookEvent) -> HookMode {
    match event {
        HookEvent::PostRecall | HookEvent::PostSearch | HookEvent::PreRecallExpand => {
            HookMode::Daemon
        }
        _ => HookMode::Exec,
    }
}

/// One `[[hook]]` block from `hooks.toml`.
///
/// v0.7.0 R3-S3 — `mode` is now optional in TOML; missing values are
/// resolved via [`default_mode_for_event`] (daemon for hot-path
/// events, exec otherwise). The struct field stays required so the
/// in-memory representation is unambiguous; only the wire shape is
/// relaxed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookConfig {
    pub event: HookEvent,
    pub command: PathBuf,
    pub priority: i32,
    pub timeout_ms: u32,
    pub mode: HookMode,
    pub enabled: bool,
    pub namespace: String,
    /// G5 — chain crash-handling posture. Defaults to
    /// [`FailMode::Open`] so existing G3-era configs keep firing
    /// fail-open even after G5 wires the chain runner in. Hooks
    /// that gate compliance-critical paths set
    /// `fail_mode = "closed"` to convert executor errors into a
    /// chain-level `Deny`.
    #[serde(default = "default_fail_mode")]
    pub fail_mode: FailMode,
}

impl HookConfig {
    /// FBL-29 (v1.0.0) — does this hook fire for an in-flight payload whose
    /// namespace is `namespace`?
    ///
    /// Before this shipped, the per-hook `namespace` field was parsed +
    /// validated but NEVER matched against the payload, so a hook scoped
    /// `namespace = "team/secure/*"` fired (Modify / Deny) in EVERY namespace —
    /// a documented operator-scoping knob that silently mutated / blocked writes
    /// contrary to explicit scope. This restores the intended semantics.
    ///
    /// Matching (mirrors [`crate::config::TranscriptsConfig::auto_extract_for`]):
    /// a `*` pattern matches everything (the field is required, so there is no schema
    /// default; load-time validation rejects empty, and an empty pattern would match
    /// all anyway), so a config that already uses `namespace = "*"` is byte-identical
    /// to the pre-fix behaviour. A non-wildcard pattern matches EXACTLY, or as a
    /// `prefix/*` glob (the prefix itself and any child under `prefix/`). A
    /// scoped hook fired against a payload that carries NO namespace (`None` —
    /// eviction / some recall shapes) does NOT fire: the operator scoped it to
    /// specific namespaces and there is none to match, so it stays scoped OUT.
    #[must_use]
    pub fn matches_namespace(&self, namespace: Option<&str>) -> bool {
        let pat = self.namespace.trim();
        if pat.is_empty() || pat == "*" {
            return true;
        }
        let Some(ns) = namespace else {
            return false;
        };
        if pat == ns {
            return true;
        }
        if let Some(prefix) = pat.strip_suffix("/*") {
            return ns == prefix || ns.starts_with(&format!("{prefix}/"));
        }
        false
    }

    /// #2390 (N9) — `true` when this hook covers ANY namespace in `namespaces`.
    ///
    /// Multi-namespace companion to [`Self::matches_namespace`], for operations
    /// that legitimately span more than one namespace: a link (its SOURCE and
    /// TARGET memories may live in different namespaces), a consolidation (N
    /// source ids), a bulk store (N bodies). Fire-if-ANY is the fail-closed
    /// reading — a hook scoped to `prod` MUST fire on a link that touches `prod`
    /// regardless of which endpoint is the source, otherwise a caller picks
    /// which guard hook runs simply by swapping `source_id`/`target_id`.
    ///
    /// An EMPTY slice means "no in-flight namespace could be resolved" and is
    /// deliberately equivalent to `matches_namespace(None)`: a `*`/empty pattern
    /// still matches (unscoped hooks are namespace-blind by construction), a
    /// scoped hook still does not. Callers that must not silently skip a scoped
    /// hook in that case use [`super::enforce::unresolved_namespace_deny`] to
    /// fail closed instead.
    #[must_use]
    pub fn matches_any_namespace(&self, namespaces: &[String]) -> bool {
        if namespaces.is_empty() {
            return self.matches_namespace(None);
        }
        namespaces
            .iter()
            .any(|ns| self.matches_namespace(Some(ns.as_str())))
    }

    /// #2390 (N9) — `true` when this hook carries an operator-set namespace
    /// SCOPE (a non-wildcard, non-empty `namespace` pattern).
    ///
    /// A scoped hook is one whose firing decision DEPENDS on the in-flight
    /// namespace, so it cannot be evaluated truthfully when that namespace is
    /// unresolvable. [`super::enforce::unresolved_namespace_deny`] uses this to
    /// tell "the namespace does not matter here" (all hooks wildcard → proceed)
    /// from "we would be silently skipping a control" (→ fail closed).
    #[must_use]
    pub fn is_namespace_scoped(&self) -> bool {
        let pat = self.namespace.trim();
        !(pat.is_empty() || pat == "*")
    }
}

/// Wire-shape mirror of [`HookConfig`] used only for TOML
/// deserialization. `mode` is `Option<HookMode>` so missing values
/// can be filled in from [`default_mode_for_event`] at parse time
/// (serde defaults can't see sibling fields). The compiled
/// representation in [`HookConfig`] is unambiguous — the operator-
/// facing relaxation lives in this struct only.
///
/// `deny_unknown_fields` (#9637): a key the schema does not know (a
/// misspelt `fail_mode`, say) refuses the file instead of being
/// dropped, so no file loads a weaker fail mode than its text asks for.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HookConfigRaw {
    event: HookEvent,
    command: PathBuf,
    priority: i32,
    timeout_ms: u32,
    /// v0.7.0 R3-S3 — optional; falls back to
    /// [`default_mode_for_event`] when missing.
    #[serde(default)]
    mode: Option<HookMode>,
    enabled: bool,
    namespace: String,
    #[serde(default = "default_fail_mode")]
    fail_mode: FailMode,
}

impl From<HookConfigRaw> for HookConfig {
    fn from(raw: HookConfigRaw) -> Self {
        let mode = raw
            .mode
            .unwrap_or_else(|| default_mode_for_event(raw.event));
        HookConfig {
            event: raw.event,
            command: raw.command,
            priority: raw.priority,
            timeout_ms: raw.timeout_ms,
            mode,
            enabled: raw.enabled,
            namespace: raw.namespace,
            fail_mode: raw.fail_mode,
        }
    }
}

/// Adapter shape implementing `Deserialize` via [`HookConfigRaw`].
/// Kept separate from [`HookConfig`] so the public type stays
/// derive-`Deserialize`-able (callers that build a `HookConfig`
/// in-memory and then `serde_json::from_value` still work).
impl<'de> serde::Deserialize<'de> for HookConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        HookConfigRaw::deserialize(deserializer).map(Into::into)
    }
}

/// Top-level TOML shape: `[[hook]]` blocks collect into
/// `hooks: Vec<HookConfig>`. `deny_unknown_fields` (#9637): a table
/// or key other than `hook` (a misspelt `[[hooks]]`, say) refuses the
/// file instead of loading zero hooks.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HooksFile {
    #[serde(default, rename = "hook")]
    hooks: Vec<HookConfig>,
}

impl HookConfig {
    /// Load and validate the hook config file at `path`.
    ///
    /// Returns the hook entries in their original on-disk order;
    /// G5's chain ordering pass is responsible for the
    /// priority-descending sort.
    ///
    /// Reads through [`Self::try_load_from_optional`], so the size cap,
    /// the regular-file check and the FIFO-safe open hold here too; a
    /// path with nothing at it is an [`HooksConfigError::Io`] `NotFound`.
    pub fn load_from_file(path: &Path) -> Result<Vec<HookConfig>, HooksConfigError> {
        match Self::try_load_from_optional(path) {
            Ok(Some(hooks)) => Ok(hooks),
            Ok(None) => Err(HooksConfigError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no hooks file at the path",
            ))),
            Err(refused) => Err(refused.error),
        }
    }

    /// Parse + validate from a TOML string. Split out from
    /// [`Self::load_from_file`] so unit tests can exercise the
    /// parser without touching disk.
    pub fn load_from_str(contents: &str) -> Result<Vec<HookConfig>, HooksConfigError> {
        let parsed: HooksFile = toml::from_str(contents).map_err(|e| {
            // toml 0.8's `de::Error::span()` returns a byte range
            // into the input; convert to (line, col) for the
            // operator-facing error message.
            let (line, col) = e
                .span()
                .map(|s| byte_offset_to_line_col(contents, s.start))
                .unwrap_or((0, 0));
            // `message()` is the parser reason alone; `to_string()`
            // would quote the offending source lines into the
            // operator-facing error (#9637). The reason is then
            // stripped of echoed values, escaped and bounded.
            HooksConfigError::Toml {
                line,
                column: col,
                message: sanitize_toml_message(e.message()),
            }
        })?;

        for (idx, h) in parsed.hooks.iter().enumerate() {
            validate_hook(idx, h)?;
        }

        Ok(parsed.hooks)
    }

    /// `dirs::config_dir().join("ai-memory/hooks.toml")` — the
    /// platform-correct default location.
    pub fn default_path() -> Option<PathBuf> {
        dirs::config_dir().map(|p| p.join("ai-memory/hooks.toml"))
    }

    /// The one fail-closed door for loading a hooks file at a
    /// startup or call site (#9637, ERRORS-02 / ERRORS-19).
    ///
    /// * `Ok(None)` — nothing exists at `path` (no file and no
    ///   symlink). This is the ONLY "no hooks" outcome.
    /// * `Ok(Some(hooks))` — a regular file that read, parsed and
    ///   validated (an empty file is valid with zero hooks).
    /// * `Err(_)` — anything else: a dangling symlink, a directory or
    ///   other non-regular file, a read or permission error, a file
    ///   over [`MAX_HOOKS_FILE_BYTES`], or a TOML / validation error.
    ///   The error names the path and the reason.
    ///
    /// The file type and size are checked once, on the opened handle
    /// (`fstat`), so the object checked is the object read. On unix the
    /// open uses `O_NONBLOCK`: opening a FIFO for reading then returns
    /// at once instead of waiting for a writer, and the handle check
    /// refuses it as not a regular file. A regular file ignores the
    /// flag.
    ///
    /// Named and shaped after the #3166 `AppConfig::try_load_from_optional`
    /// (only "no entry" is absent), with the dangling-symlink arm added.
    pub fn try_load_from_optional(path: &Path) -> Result<Option<Vec<HookConfig>>, HooksFileError> {
        let refuse = |error: HooksConfigError| HooksFileError {
            path: path.to_path_buf(),
            error,
        };
        let file = match open_for_read_without_waiting(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // `open` follows links, so a dangling symlink is
                // NotFound too; only a path with no entry is absent.
                return match std::fs::symlink_metadata(path) {
                    Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Ok(_) => Err(refuse(HooksConfigError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "dangling symlink (its target does not exist)",
                    )))),
                    Err(e2) => Err(refuse(HooksConfigError::Io(e2))),
                };
            }
            Err(e) => return Err(refuse(HooksConfigError::Io(e))),
        };
        let opened = file
            .metadata()
            .map_err(|e| refuse(HooksConfigError::Io(e)))?;
        if !opened.is_file() {
            return Err(refuse(not_a_regular_file()));
        }
        if opened.len() > MAX_HOOKS_FILE_BYTES {
            return Err(refuse(too_large()));
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(file, MAX_HOOKS_FILE_BYTES + 1),
            &mut bytes,
        )
        .map_err(|e| refuse(HooksConfigError::Io(e)))?;
        if !u64::try_from(bytes.len()).is_ok_and(|n| n <= MAX_HOOKS_FILE_BYTES) {
            return Err(refuse(too_large()));
        }
        let contents = String::from_utf8(bytes).map_err(|_| refuse(not_utf8()))?;
        Self::load_from_str(&contents).map(Some).map_err(refuse)
    }

    /// [`Self::try_load_from_optional`] on [`Self::default_path`], named
    /// after the #3166 `AppConfig::load_for_boot`: zero hooks when no
    /// config directory resolves (logged once) or nothing exists at the
    /// path, an error for every file that exists but cannot be honoured.
    /// Every startup site (serve, mcp, curator) uses this. There is no
    /// environment variable or flag that turns the refusal off.
    pub fn load_for_boot() -> Result<Vec<HookConfig>, HooksFileError> {
        Self::resolve_for_boot(Self::default_path())
    }

    /// [`Self::load_for_boot`] with the default path passed in, so the
    /// "no config directory" arm is testable.
    pub(crate) fn resolve_for_boot(
        path: Option<PathBuf>,
    ) -> Result<Vec<HookConfig>, HooksFileError> {
        match path {
            Some(path) => Ok(Self::try_load_from_optional(&path)?.unwrap_or_default()),
            None => {
                note_no_config_dir();
                Ok(Vec::new())
            }
        }
    }
}

static NO_CONFIG_DIR_NOTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Logs, once per process, that no config directory resolves so no
/// hooks file can exist (#9637 V-6). Returns `true` on the call that
/// logged.
fn note_no_config_dir() -> bool {
    let first = !NO_CONFIG_DIR_NOTED.swap(true, std::sync::atomic::Ordering::Relaxed);
    if first {
        eprintln!("ai-memory: hooks: no config directory resolves; starting with no hooks");
    }
    first
}

/// Size ceiling for a hooks file. A hooks file is a few `[[hook]]`
/// rows; anything larger is refused rather than read unbounded.
pub const MAX_HOOKS_FILE_BYTES: u64 = 1024 * 1024;

/// Ceiling, in characters, on the parser message carried in a
/// [`HooksConfigError::Toml`], so a refusal is bounded.
const MAX_TOML_MESSAGE_CHARS: usize = 200;

/// Open `path` for reading without waiting on a FIFO (#9637): with
/// `O_NONBLOCK` a FIFO with no writer opens at once, so the caller's
/// `fstat` check refuses it instead of the open blocking startup.
#[cfg(unix)]
fn open_for_read_without_waiting(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

/// Non-unix platforms have no FIFO special files at a config path.
#[cfg(not(unix))]
fn open_for_read_without_waiting(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// Prefixes of the serde data-model messages that quote a value or a
/// key taken from the file (`unknown field `<key>``, `invalid type:
/// string "<value>"`, ...). For these only the kind and the static
/// `expected ...` text are kept (#9637).
const VALUE_ECHOING_KINDS: &[(&str, &str)] = &[
    ("unknown field ", "unknown field"),
    ("unknown variant ", "unknown variant"),
    ("invalid type: ", "invalid type"),
    ("invalid value: ", "invalid value"),
    ("invalid length ", "invalid length"),
];

/// The separator serde puts before its static description of what it
/// expected.
const EXPECTED_SEPARATOR: &str = ", expected ";

/// The operator-facing form of a TOML / serde parse message (#9637):
/// a message that quotes a file value is cut to its kind plus the
/// static `expected ...` text; every other message is kept. Either is
/// then escaped ([`push_escaped`]) and bounded to
/// [`MAX_TOML_MESSAGE_CHARS`] characters, cut only between whole
/// escape units.
fn sanitize_toml_message(message: &str) -> String {
    let mut out = String::new();
    for (prefix, kind) in VALUE_ECHOING_KINDS {
        if message.starts_with(prefix) {
            out.push_str(kind);
            // The LAST separator: a quoted key or value may itself
            // contain the separator text, serde's static tail never does.
            if let Some(at) = message.rfind(EXPECTED_SEPARATOR) {
                push_escaped(&mut out, &message[at..], MAX_TOML_MESSAGE_CHARS);
            }
            return out;
        }
    }
    push_escaped(&mut out, message, MAX_TOML_MESSAGE_CHARS);
    out
}

/// Append `text` to `out` with every control character, every
/// [`crate::yaml_frontmatter::is_hidden_text_char`] character and the
/// backslash escaped, so a refusal line is one line and shows exactly what it
/// says (#9637, #9636). Stops before the escape unit that would take `out`
/// past `max_chars` characters, so a cut never splits a character or an
/// escape.
fn push_escaped(out: &mut String, text: &str, max_chars: usize) {
    let mut len = out.chars().count();
    for c in text.chars() {
        let unit: String = if c == '\\' {
            "\\\\".to_owned()
        } else if c.is_control() {
            c.escape_default().collect()
        } else if crate::yaml_frontmatter::is_hidden_text_char(c) {
            c.escape_unicode().collect()
        } else {
            let mut s = String::with_capacity(c.len_utf8());
            s.push(c);
            s
        };
        let unit_len = unit.chars().count();
        if len.saturating_add(unit_len) > max_chars {
            return;
        }
        out.push_str(&unit);
        len += unit_len;
    }
}

/// `path` for an operator-facing line, escaped like a parse message
/// and not shortened.
fn escaped_path(path: &Path) -> String {
    let mut out = String::new();
    push_escaped(&mut out, &path.display().to_string(), usize::MAX);
    out
}

/// The reason a path that is not a regular file (a directory, FIFO,
/// socket or device) is refused with (#9637).
const NOT_A_REGULAR_FILE: &str = "not a regular file";

fn not_a_regular_file() -> HooksConfigError {
    HooksConfigError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        NOT_A_REGULAR_FILE,
    ))
}

fn not_utf8() -> HooksConfigError {
    HooksConfigError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "not valid UTF-8",
    ))
}

fn too_large() -> HooksConfigError {
    HooksConfigError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("file is larger than {MAX_HOOKS_FILE_BYTES} bytes"),
    ))
}

/// A hooks file that exists but cannot be loaded, with its path
/// (#9637). Startup sites propagate this so the process refuses to
/// start; `main` maps it to `EX_CONFIG`.
#[derive(Debug)]
pub struct HooksFileError {
    /// The hooks file path that was refused.
    pub path: PathBuf,
    /// Why it was refused.
    pub error: HooksConfigError,
}

impl fmt::Display for HooksFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hooks file {} cannot be loaded: {}",
            escaped_path(&self.path),
            self.error
        )
    }
}

impl std::error::Error for HooksFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

fn validate_hook(idx: usize, h: &HookConfig) -> Result<(), HooksConfigError> {
    if h.timeout_ms > MAX_TIMEOUT_MS {
        return Err(HooksConfigError::Validation {
            field: format!("hook[{idx}].timeout_ms"),
            reason: format!("{} exceeds maximum {MAX_TIMEOUT_MS}ms", h.timeout_ms),
        });
    }
    if h.command.as_os_str().is_empty() {
        return Err(HooksConfigError::Validation {
            field: format!("hook[{idx}].command"),
            reason: "must be a non-empty path".into(),
        });
    }
    // Shape-only validation: any non-empty string is accepted here. The runtime
    // matcher, `HookConfig::matches_namespace` (`*`, exact match, or `prefix/*`
    // glob), decides at fire time whether a hook covers a namespace; load does
    // not parse the pattern.
    if h.namespace.trim().is_empty() {
        return Err(HooksConfigError::Validation {
            field: format!("hook[{idx}].namespace"),
            reason: "must be a non-empty pattern (use \"*\" to match all)".into(),
        });
    }
    Ok(())
}

/// Convert a byte offset into a 1-indexed (line, column) pair
/// suitable for human-facing error messages.
fn byte_offset_to_line_col(s: &str, offset: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut col = 1usize;
    for (i, ch) in s.char_indices() {
        if i >= offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

// ---------------------------------------------------------------------------
// HooksConfigError
// ---------------------------------------------------------------------------

/// Errors surfaced by the hook config loader.
#[derive(Debug)]
pub enum HooksConfigError {
    /// Could not read the config file.
    Io(std::io::Error),
    /// TOML parse failure. `line` / `column` are 1-indexed when
    /// the underlying error carried a span; otherwise both are
    /// `0` to signal "location unknown".
    Toml {
        line: usize,
        column: usize,
        message: String,
    },
    /// Schema-level validation failure (e.g. `timeout_ms` over
    /// the 30s ceiling). `field` names the offending entry using
    /// `hook[<idx>].<field>` so operators can locate it in the
    /// source TOML.
    Validation { field: String, reason: String },
}

impl fmt::Display for HooksConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HooksConfigError::Io(e) => write!(f, "hooks.toml read error: {e}"),
            HooksConfigError::Toml {
                line,
                column,
                message,
            } => {
                if *line == 0 {
                    write!(f, "hooks.toml parse error: {message}")
                } else {
                    write!(
                        f,
                        "hooks.toml parse error at line {line}, column {column}: {message}"
                    )
                }
            }
            HooksConfigError::Validation { field, reason } => {
                write!(f, "hooks.toml validation error in {field}: {reason}")
            }
        }
    }
}

impl std::error::Error for HooksConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HooksConfigError::Io(e) => Some(e),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Hot reload (SIGHUP)
// ---------------------------------------------------------------------------

/// Shared, hot-swappable snapshot of the loaded hook config. The
/// executor (G3) holds an `Arc<HookConfigSnapshot>` and reads it
/// once per dispatch so an in-flight execution always lands on a
/// consistent view of the config — even if SIGHUP arrives mid-fire.
pub type HookConfigSnapshot = RwLock<Vec<HookConfig>>;

/// Spawn a tokio task that listens for `SIGHUP` and reloads
/// `path` into `snapshot` on every signal.
///
/// Each reload goes through the same door as startup,
/// [`HookConfig::try_load_from_optional`], on a blocking thread
/// (CONCURRENCY-22). Only a file that loads in full replaces the
/// snapshot; an absent file, a refused file or a failed load task
/// keeps the previous snapshot and logs an error (#9637).
///
/// No shipped entry point spawns this task yet (issue #9779): a
/// running daemon picks up a changed hooks file on restart.
///
/// Returns the [`tokio::task::JoinHandle`] so the daemon main
/// loop can shut the task down on graceful exit.
#[cfg(unix)]
pub fn spawn_reload_task(
    path: PathBuf,
    snapshot: Arc<HookConfigSnapshot>,
) -> tokio::task::JoinHandle<()> {
    use tokio::signal::unix::{SignalKind, signal};

    tokio::spawn(async move {
        let mut sighup = match signal(SignalKind::hangup()) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "hooks: failed to install SIGHUP handler");
                return;
            }
        };

        while sighup.recv().await.is_some() {
            let load_path = path.clone();
            let loaded =
                tokio::task::spawn_blocking(move || HookConfig::try_load_from_optional(&load_path))
                    .await;
            // Every arm but a full load leaves the previous snapshot in
            // place: the running daemon keeps its last-known-good hooks.
            match loaded {
                Ok(Ok(Some(new_cfg))) => {
                    let count = new_cfg.len();
                    let mut guard = snapshot.write().await;
                    *guard = new_cfg;
                    tracing::info!(
                        path = %escaped_path(&path),
                        hooks = count,
                        "hooks: reloaded config on SIGHUP"
                    );
                }
                Ok(Ok(None)) => {
                    tracing::error!(
                        path = %escaped_path(&path),
                        "hooks: SIGHUP reload found no hooks file; keeping previous config"
                    );
                }
                Ok(Err(e)) => {
                    tracing::error!(
                        error = %e,
                        "hooks: SIGHUP reload failed; keeping previous config"
                    );
                }
                Err(e) => {
                    tracing::error!(
                        path = %escaped_path(&path),
                        error = %e,
                        "hooks: SIGHUP reload task failed; keeping previous config"
                    );
                }
            }
        }
    })
}

// On non-unix platforms SIGHUP doesn't exist. The daemon is
// unix-only in practice (the Linux/macOS systemd + launchd
// units are the only supported deployments), so this is a
// defensive stub kept for any non-unix `cargo check`.
#[cfg(not(unix))]
pub fn spawn_reload_task(
    _path: PathBuf,
    _snapshot: Arc<HookConfigSnapshot>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tracing::warn!("hooks: SIGHUP reload not supported on this platform");
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "config_door_9637_tests.rs"]
mod door_9637_tests;

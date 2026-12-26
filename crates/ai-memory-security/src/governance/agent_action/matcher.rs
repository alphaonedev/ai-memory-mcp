// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Per-kind JSON matcher evaluation and validation for agent-action rules.

#![allow(unsafe_code)]
use super::types::{
    AgentAction, MATCHER_COMMAND_REGEX, MATCHER_COMMAND_SUBSTRING, MatcherStatus, Severity,
    action_kinds,
};
use crate::governance::rules_store::Rule;

// ---------------------------------------------------------------------------
// Matchers — per-kind JSON evaluators
// ---------------------------------------------------------------------------

/// Evaluate whether `rule`'s `matcher` JSON applies to `action`.
///
/// Per-kind matcher shapes:
///
/// | AgentAction          | Matcher JSON shape                                                      |
/// |----------------------|-------------------------------------------------------------------------|
/// | `Bash`               | `{"command_substring":"..."}` — literal substring match on `command`    |
/// | `FilesystemWrite`    | `{"glob":"/tmp/**"}` — tiny glob over `path`                            |
/// | `NetworkRequest`     | `{"host":"*.evil.example.com"}` — glob host match (plain host = exact)   |
/// | `ProcessSpawn`       | `{"binary":"cargo","disk_free_min_gib":20,"args_contain":"..."}` — binary + disk + optional argv substring |
/// | `Custom`             | `{"kind":"<kind>","namespace_glob":"secure/**","tier":"long","title_contains":"..."}` — kind + optional payload predicates (ANDed) |
/// | `Read` (`read_action`) | `{"surface":"...","namespace":"...","query_substring":"..."}` or `{"all":true}` — PE-2 read gating |
///
/// # Bash field naming (SEC-12 / COR-10, Cluster D, issue #767)
///
/// The substring-match field is `command_substring`. The legacy name
/// `command_regex` is accepted as a SILENT alias for one ship cycle
/// so existing operator configs continue to load — the engine never
/// treated the value as a regex (always a literal substring). New
/// configs MUST use `command_substring`. The CLI loader emits a
/// deprecation warning when it sees the legacy name. See
/// [`validate_command_substring`] for the regex-metacharacter
/// rejection that the CLI add path enforces.
///
/// Returns `false` on a kind/matcher mismatch (e.g. a `bash` rule
/// against a `FilesystemWrite` action) — the caller pre-filters on
/// `kind` so this should not happen, but the engine is defensive.
///
/// v1.0.0 #3031 — this predicate means "the matcher POSITIVELY selected this
/// action", and nothing more. It deliberately does NOT distinguish "was
/// evaluated and did not match" from "could not be evaluated at all"; use
/// [`matcher_status`] for that (and [`RuleEngine::evaluate`] does, so a broken
/// BLOCKING rule fails closed instead of silently allowing). Keeping this
/// signature honest is what lets [`count_matching_rules`] stay a count of real
/// matches.
#[must_use]
pub fn matcher_applies(rule: &Rule, action: &AgentAction) -> bool {
    matches!(matcher_status(rule, action), MatcherStatus::Applies)
}

/// v1.0.0 #3031 — evaluate `rule`'s matcher against `action`, distinguishing
/// "did not match" from "could not be evaluated" (see [`MatcherStatus`]).
///
/// [`RuleEngine::evaluate`] uses this to FAIL CLOSED: an enabled `refuse` /
/// `escalate` rule whose matcher is [`MatcherStatus::Inert`] blocks the
/// action (loudly) instead of silently permitting it.
#[must_use]
pub fn matcher_status(rule: &Rule, action: &AgentAction) -> MatcherStatus {
    if rule.kind != action.kind() {
        return MatcherStatus::DoesNotApply;
    }
    let Ok(matcher) = serde_json::from_str::<serde_json::Value>(&rule.matcher) else {
        // Malformed matcher JSON. `ai-memory rules add` refuses this at write
        // time, so reaching here means the row was written by an older binary
        // or edited outside the CLI — it is INERT, not "does not match".
        return MatcherStatus::Inert;
    };
    if matcher_is_inert_for_kind(&rule.kind, &matcher) {
        return MatcherStatus::Inert;
    }
    if let AgentAction::NetworkRequest { host, scheme } = action {
        // The evaluated host is canonicalised ONCE per rule here and the
        // result handed to the matcher (no second pass).
        let Ok(request) = crate::governance::host::canonicalize_host(host) else {
            // #4300 — the evaluated host cannot be canonicalised (empty label,
            // whitespace/control/NUL, over-long, bad IDNA...). Never allow by
            // default: it matches every BLOCKING network_request rule (so a
            // deny is never skipped by a malformed spelling) and no warn/log
            // rule.
            return match Severity::from_str(&rule.severity) {
                Some(Severity::Refuse | Severity::Escalate) => MatcherStatus::Applies,
                _ => MatcherStatus::DoesNotApply,
            };
        };
        return if match_network_canonical(&matcher, &request, scheme) {
            MatcherStatus::Applies
        } else {
            MatcherStatus::DoesNotApply
        };
    }
    if matcher_applies_inner(&matcher, action) {
        MatcherStatus::Applies
    } else {
        MatcherStatus::DoesNotApply
    }
}

/// #3031 — per-kind recognised matcher keys. The FIRST tuple element is the
/// set of keys whose presence makes the matcher evaluable (at least one is
/// REQUIRED); the second is the additional OPTIONAL narrowing keys. Returns
/// `None` for a kind this binary does not know (forward-compatible: a rule
/// authored for a newer binary is left alone rather than declared broken).
///
/// This table is the SSOT for both the engine's inert-detection and the CLI's
/// write-time schema validation, so the two can never disagree about what a
/// well-formed matcher is.
#[must_use]
fn matcher_key_schema(kind: &str) -> Option<(&'static [MatcherKey], &'static [MatcherKey])> {
    use MatcherValueKind::{Bool, Str, Uint};
    match kind {
        action_kinds::BASH => Some((
            &[
                (MATCHER_COMMAND_SUBSTRING, Str),
                (MATCHER_COMMAND_REGEX, Str),
            ],
            &[],
        )),
        action_kinds::FILESYSTEM_WRITE => Some((&[("glob", Str)], &[])),
        action_kinds::NETWORK_REQUEST => Some((&[("host", Str)], &[])),
        action_kinds::PROCESS_SPAWN => Some((
            &[("binary", Str)],
            &[("args_contain", Str), ("disk_free_min_gib", Uint)],
        )),
        action_kinds::CUSTOM => Some((
            &[("kind", Str)],
            &[
                ("namespace_glob", Str),
                ("tier", Str),
                ("title_contains", Str),
            ],
        )),
        action_kinds::READ_ACTION => Some((
            &[
                ("surface", Str),
                ("namespace", Str),
                ("query_substring", Str),
                ("all", Bool),
            ],
            &[],
        )),
        _ => None,
    }
}

/// #3031 — one recognised matcher key: its name and the JSON value type the
/// engine's `match_*` reader accepts for it.
type MatcherKey = (&'static str, MatcherValueKind);

/// #3031 — the JSON value type a matcher key's reader accepts.
///
/// The type is load-bearing, not cosmetic: every `match_*` reader pulls its
/// value with a TYPED accessor (`as_str` / `as_u64` / `as_bool`) and treats a
/// type mismatch as "field absent". So `{"glob": 123}` is exactly as INERT as
/// `{"totally_bogus_key": 123}` — the rule can never fire — which is why the
/// write-time validator and the inert detector both check the type, not just
/// the key name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatcherValueKind {
    /// Read with `serde_json::Value::as_str`.
    Str,
    /// Read with `serde_json::Value::as_u64`.
    Uint,
    /// Read with `serde_json::Value::as_bool`.
    Bool,
}

impl MatcherValueKind {
    /// Would the engine's reader for this key actually get a value out of `v`?
    #[must_use]
    fn accepts(self, v: &serde_json::Value) -> bool {
        match self {
            MatcherValueKind::Str => v.is_string(),
            MatcherValueKind::Uint => v.as_u64().is_some(),
            MatcherValueKind::Bool => v.is_boolean(),
        }
    }

    /// Operator-facing name of the accepted JSON type.
    #[must_use]
    fn label(self) -> &'static str {
        match self {
            MatcherValueKind::Str => "string",
            MatcherValueKind::Uint => "non-negative integer",
            MatcherValueKind::Bool => "boolean",
        }
    }
}

/// #3031 — render a recognised-key set as `name:type` for an operator message.
fn render_key_set(keys: &[MatcherKey]) -> String {
    if keys.is_empty() {
        return "(none)".to_string();
    }
    keys.iter()
        .map(|(name, kind)| format!("{name}:{}", kind.label()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// #3031 — is `matcher` structurally unable to ever fire for `kind`?
///
/// True when the body is not a JSON object, or carries no required key WITH A
/// VALUE THE ENGINE'S READER ACCEPTS. The type check is not pedantry:
/// `match_filesystem_write` pulls `glob` with `as_str`, so `{"glob": 123}`
/// never narrows anything and the rule can never fire — the same silent
/// inertness as an unrecognised key.
///
/// A `read_action` matcher whose only required key is `{"all": false}` is
/// deliberately NOT inert: the operator wrote an explicit blanket opt-OUT,
/// which is an evaluable (always-false) policy, not a typo.
#[must_use]
fn matcher_is_inert_for_kind(kind: &str, matcher: &serde_json::Value) -> bool {
    let Some((required, _optional)) = matcher_key_schema(kind) else {
        // Unknown kind — this binary cannot judge the shape. The kind-scoped
        // rule load means such a rule never reaches an action anyway.
        return false;
    };
    let Some(obj) = matcher.as_object() else {
        return true;
    };
    if kind == action_kinds::NETWORK_REQUEST
        && let Some(host) = obj.get("host").and_then(|v| v.as_str())
        && crate::governance::host::canonicalize_host_pattern(host).is_err()
    {
        // #4300 — a host pattern that cannot be canonicalised can never match
        // a canonical host: INERT, so a blocking rule fails closed (#3031).
        return true;
    }
    !required
        .iter()
        .any(|(name, kind)| obj.get(*name).is_some_and(|v| kind.accepts(v)))
}

/// v1.0.0 #3031 — operator-facing write-time matcher SCHEMA validation for
/// `ai-memory rules add`.
///
/// Pre-#3031 the CLI validated only that the matcher parsed as JSON, so
/// `--kind bash --matcher '{"totally_bogus_key":123}' --severity refuse --sign`
/// happily minted an ENABLED, operator-signed rule that enforced NOTHING. This
/// refuses at input time on:
/// - a non-object matcher body;
/// - a matcher carrying NONE of the kind's required narrowing keys;
/// - any key the kind does not recognise (catches `command_substrng` typos,
///   which would otherwise produce a silently inert rule);
/// - a recognised key whose VALUE TYPE the engine's reader would reject
///   (`{"glob": 123}` — `match_filesystem_write` pulls `glob` with `as_str`,
///   so a number reads as ABSENT and the rule is just as inert as a typo).
///
/// A kind this binary does not know is accepted unvalidated (forward
/// compatibility with rules authored for a newer binary).
///
/// # Errors
///
/// Returns `Err(String)` with an operator-facing explanation naming the kind,
/// the offending key(s), and the recognised key set.
pub fn validate_matcher_for_kind(kind: &str, matcher: &serde_json::Value) -> Result<(), String> {
    let Some((required, optional)) = matcher_key_schema(kind) else {
        return Ok(());
    };
    let Some(obj) = matcher.as_object() else {
        return Err(format!(
            "matcher for kind {kind:?} must be a JSON OBJECT (got {}); recognised keys: {}",
            matcher_type_name(matcher),
            render_key_set(required)
        ));
    };
    let known = |name: &str| -> Option<MatcherValueKind> {
        required
            .iter()
            .chain(optional.iter())
            .find(|(k, _)| *k == name)
            .map(|(_, kind)| *kind)
    };
    let mut unknown: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| known(k).is_none())
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return Err(format!(
            "matcher for kind {kind:?} carries unrecognised key(s) {unknown:?}; the engine \
             ignores them, so the rule would be silently INERT (enforce nothing). \
             Recognised: required one of [{}], optional [{}]",
            render_key_set(required),
            render_key_set(optional)
        ));
    }
    // #3031 — a recognised key with the WRONG VALUE TYPE is read as absent by
    // the engine (`as_str` / `as_u64` / `as_bool` all yield None), so it is
    // just as inert as a typo. Refuse it by name and say what was expected.
    for (name, value) in obj {
        if let Some(want) = known(name)
            && !want.accepts(value)
        {
            return Err(format!(
                "matcher for kind {kind:?} key {name:?} must be a {} (got {}); the engine \
                 reads it with a typed accessor and treats a mismatch as ABSENT, so the \
                 rule would be silently INERT (enforce nothing)",
                want.label(),
                matcher_type_name(value)
            ));
        }
    }
    if !required.iter().any(|(name, _)| obj.contains_key(*name)) {
        return Err(format!(
            "matcher for kind {kind:?} carries none of the required key(s) [{}], \
             so the rule could never fire (silently INERT). Add one of them",
            render_key_set(required)
        ));
    }
    if kind == action_kinds::NETWORK_REQUEST
        && let Some(host) = obj.get("host").and_then(|v| v.as_str())
        && let Err(e) = crate::governance::host::canonicalize_host_pattern(host)
    {
        return Err(format!(
            "matcher for kind {kind:?} key \"host\" is not a valid host pattern ({e}); \
             the engine canonicalises hosts (lowercase, one trailing dot, A-label) and \
             could never match it (silently INERT)"
        ));
    }
    Ok(())
}

/// v1.0.0 #3031 — is this rule structurally INERT (able to fire for NO action
/// of its kind)?
///
/// Surfaced by `ai-memory rules list` as the `inert` flag so an operator can
/// SEE a broken rule without having to guess from a `rules check` that
/// unexpectedly returned `allow`. Kind-only (no action needed): a malformed
/// matcher, a non-object body, or one carrying none of the kind's required
/// keys can never fire regardless of the action.
#[must_use]
pub fn rule_matcher_is_inert(rule: &Rule) -> bool {
    match serde_json::from_str::<serde_json::Value>(&rule.matcher) {
        Ok(v) => matcher_is_inert_for_kind(&rule.kind, &v),
        Err(_) => true,
    }
}

/// #3031 — JSON type name for the operator-facing validation message.
fn matcher_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// #3031 — the per-kind positive-match dispatch, split out of
/// [`matcher_applies`] so [`matcher_status`] can run it AFTER the
/// inert-detection pass without duplicating the match arms.
fn matcher_applies_inner(matcher: &serde_json::Value, action: &AgentAction) -> bool {
    match action {
        AgentAction::Bash { command, .. } => match_bash(matcher, command),
        AgentAction::FilesystemWrite { path, .. } => match_filesystem_write(matcher, path),
        AgentAction::NetworkRequest { host, scheme } => {
            match_network_request(matcher, host, scheme)
        }
        AgentAction::ProcessSpawn { binary, args } => match_process_spawn(matcher, binary, args),
        AgentAction::Custom {
            custom_kind,
            payload,
        } => match_custom(matcher, custom_kind, payload),
        AgentAction::Read {
            surface,
            namespace,
            query,
        } => match_read(matcher, surface, namespace.as_deref(), query.as_deref()),
    }
}

/// PE-2 (§5.5 / #1730) — match a `read_action` rule against a read.
/// Recognized matcher fields (all optional, AND-combined when present):
/// `surface` (glob on the read entry point), `namespace` (glob on the
/// read's namespace), `query_substring` (literal substring on the query).
/// A matcher carrying NONE of these is a blanket read rule ONLY when it
/// sets `{"all": true}`. A `namespace` / `query_substring` matcher against a
/// read that carries no namespace / query does NOT match (the dimension is
/// absent to narrow on).
///
/// # v1.0.0 #3031 — the typo carve-out, narrowed
///
/// This function used to be the whole story for "an empty / unrecognized
/// matcher matches nothing, so an operator can't accidentally deny every read
/// with a typo". That property is KEPT for the non-blocking severities, but
/// [`RuleEngine::evaluate`] no longer reaches here for a matcher it cannot
/// evaluate: an ENABLED `refuse` / `escalate` rule whose matcher carries no
/// recognised, correctly-typed key is [`MatcherStatus::Inert`] and now BLOCKS
/// loudly instead of silently allowing. A typo that DISABLES an intended
/// refusal is the worse failure, and `ai-memory rules add` refuses to mint one
/// in the first place. `{"all": false}` stays an evaluable (always-false)
/// blanket opt-OUT, not a typo.
fn match_read(
    matcher: &serde_json::Value,
    surface: &str,
    namespace: Option<&str>,
    query: Option<&str>,
) -> bool {
    let mut saw_field = false;
    if let Some(glob) = matcher.get("surface").and_then(|v| v.as_str()) {
        saw_field = true;
        if !crate::governance::glob_matches(glob, surface) {
            return false;
        }
    }
    if let Some(glob) = matcher.get("namespace").and_then(|v| v.as_str()) {
        saw_field = true;
        match namespace {
            Some(ns) if crate::governance::glob_matches(glob, ns) => {}
            _ => return false,
        }
    }
    if let Some(needle) = matcher.get("query_substring").and_then(|v| v.as_str()) {
        saw_field = true;
        match query {
            Some(q) if q.contains(needle) => {}
            _ => return false,
        }
    }
    if saw_field {
        // Every present narrowing field matched.
        true
    } else {
        // No narrowing field — only an explicit blanket opt-in matches.
        matcher
            .get("all")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    }
}

/// SEC-12 (Cluster D, issue #767) — operator-facing validator for
/// the `command_substring` matcher value. Rejects any regex
/// metacharacter the field name (`command_regex` pre-rename) used to
/// suggest the engine supported — `. * + ? [ ] ( ) ^ $ |`. The
/// engine has always treated the value as a literal substring; the
/// validator catches an operator who pastes a real regex expecting
/// it to work and would otherwise silently produce a never-matching
/// rule (e.g. `rm\s+-rf` is never a substring of `rm -rf /`).
///
/// Backslash is permitted (Windows paths, escape sequences in
/// operator-authored shell snippets) but a backslash followed by a
/// regex metacharacter is still flagged — the operator likely meant
/// "literal `.`" expecting the engine to honour the escape, which it
/// does not.
///
/// # Errors
///
/// Returns `Err(String)` describing the offending character (and
/// position) for the operator-facing CLI message. The caller surfaces
/// the error verbatim to stderr + exits non-zero.
pub fn validate_command_substring(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("command_substring must not be empty".to_string());
    }
    // Regex metacharacters the legacy `command_regex` name suggested
    // the engine honoured. The engine has always done substring; the
    // validator catches the operator misuse.
    const FORBIDDEN: &[char] = &['.', '*', '+', '?', '[', ']', '(', ')', '^', '$', '|', '\\'];
    if let Some(pos) = value.find(|c: char| FORBIDDEN.contains(&c)) {
        let offending = value.as_bytes()[pos] as char;
        return Err(format!(
            "command_substring rejects regex metacharacter {offending:?} at byte {pos}: \
             the matcher is a LITERAL substring match (despite the legacy `command_regex` \
             field name). Quote the literal text you want to match, e.g. `\"rm -rf\"` \
             rather than `\"rm\\s+-rf\"`. If you need true regex semantics, file an issue \
             — the engine will gain a typed `command_regex` discriminator in a future ship."
        ));
    }
    Ok(())
}

fn match_bash(matcher: &serde_json::Value, command: &str) -> bool {
    // SEC-12 (Cluster D, issue #767) — accept the new canonical
    // `command_substring` AND the legacy alias `command_regex` so
    // existing operator configs continue to load through the ship
    // cycle that renames the field. New configs MUST use
    // `command_substring`; the CLI add path warns when it sees the
    // legacy name.
    let needle = matcher
        .get(MATCHER_COMMAND_SUBSTRING)
        .or_else(|| matcher.get(MATCHER_COMMAND_REGEX))
        .and_then(|v| v.as_str());
    let Some(needle) = needle else {
        return false;
    };
    // The matcher value is a LITERAL substring (never a regex —
    // despite the legacy field name). The CLI add path validates
    // operator-supplied values with [`validate_command_substring`].
    command.contains(needle)
}

fn match_filesystem_write(matcher: &serde_json::Value, path: &std::path::Path) -> bool {
    let Some(glob) = matcher.get("glob").and_then(|v| v.as_str()) else {
        return false;
    };
    let path_str = path.to_string_lossy();
    crate::governance::glob_matches(glob, &path_str)
}

fn match_network_request(matcher: &serde_json::Value, host: &str, scheme: &str) -> bool {
    // #4300 — canonicalise BOTH sides through the one shared function before
    // the glob engine runs (ASCII-lowercase, one trailing root dot, A-label,
    // canonical IPs; see `governance::host`). Pre-fix the comparison was
    // byte-literal, so `EVIL.example.com` / `evil.example.com.` slipped past a
    // `refuse` rule for `evil.example.com` (fail-open).
    //
    // Fail closed: an un-canonicalisable pattern or host NEVER matches here.
    // The engine routes both cases to a blocking outcome in
    // [`matcher_status`] (inert pattern, #3031; invalid host, #4300) before
    // this function is reached, so `false` is only the defense-in-depth arm.
    //
    // Glob semantics are unchanged: a plain host matches exactly, `*` spans
    // any run of bytes (dots included), so `*.example.com` matches a
    // subdomain at any depth but not the bare apex.
    let Ok(request) = crate::governance::host::canonicalize_host(host) else {
        return false;
    };
    match_network_canonical(matcher, &request, scheme)
}

/// [`match_network_request`] with the request already canonicalised (so
/// [`matcher_status`] canonicalises it once per evaluation, not per rule pass).
fn match_network_canonical(
    matcher: &serde_json::Value,
    request: &crate::governance::host::CanonHost,
    scheme: &str,
) -> bool {
    let Some(target_host) = matcher.get("host").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(pattern) = crate::governance::host::canonicalize_host_pattern(target_host) else {
        return false;
    };
    // #4414 — a portless rule matches any port; a port rule needs the same
    // effective port (explicit, else the scheme default).
    if !crate::governance::host::port_matches(pattern.port(), request.port(), scheme) {
        return false;
    }
    // #4300 — match the A-label form AND (when it differs) the Unicode form,
    // so an in-label ASCII wildcard (`evil*.com`) still catches `evilü.com`.
    crate::governance::glob_matches(pattern.host(), request.host())
        || request
            .unicode_form()
            .is_some_and(|u| crate::governance::glob_matches(pattern.host(), &u))
}

fn match_process_spawn(matcher: &serde_json::Value, binary: &str, args: &[String]) -> bool {
    let Some(target_binary) = matcher.get("binary").and_then(|v| v.as_str()) else {
        return false;
    };
    if target_binary != binary {
        return false;
    }
    // SEC-13 (Cluster D, issue #767) — optional `args_contain`
    // matcher. When present, the rule fires ONLY if the joined argv
    // tail (space-separated, lossy String) contains the substring.
    // Same literal-substring contract as the bash matcher — full
    // regex is intentionally out of scope.
    if let Some(needle) = matcher.get("args_contain").and_then(|v| v.as_str()) {
        let joined = args.join(" ");
        if !joined.contains(needle) {
            return false;
        }
    }
    // Optional `disk_free_min_gib`: refuse spawn when free disk on
    // the working volume drops below the threshold. The engine
    // probes `/` (root volume) via `statvfs`-equivalent and converts
    // to GiB. If the probe fails, we treat the rule as NOT matching
    // (avoid spurious refusals on systems where the probe is
    // unsupported); the caller can layer a stricter "refuse on
    // probe failure" policy later.
    if let Some(threshold) = matcher
        .get("disk_free_min_gib")
        .and_then(serde_json::Value::as_u64)
    {
        let free_gib = match disk_free_gib_at_root() {
            Some(g) => g,
            None => return false,
        };
        return free_gib < threshold;
    }
    true
}

fn match_custom(matcher: &serde_json::Value, kind: &str, payload: &serde_json::Value) -> bool {
    let Some(target_kind) = matcher.get("kind").and_then(|v| v.as_str()) else {
        return false;
    };
    if target_kind != kind {
        return false;
    }
    // #1457 (SEC, MED-HIGH) — optional payload predicates. Before this
    // change a `custom` rule could only key off the opaque `kind`
    // string, so an operator could not write a governance rule that
    // refuses, e.g., long-tier writes into a protected namespace even
    // though the substrate pre-write hook already publishes
    // `namespace`/`tier`/`memory_kind`/`title` in the Custom payload
    // (see `bootstrap_serve`'s GOVERNANCE_PRE_WRITE closure). Each
    // predicate below is ANDed with the others; an absent predicate is
    // simply not constraining. All predicates must match for the rule
    // to fire. A predicate that references a field missing from the
    // payload makes the rule NOT match (fail-safe: the rule can only
    // *refuse* a write it can positively identify).

    // `namespace_glob`: glob over the payload `namespace` string,
    // reusing the same engine as the FilesystemWrite `glob` matcher.
    if let Some(ns_glob) = matcher.get("namespace_glob").and_then(|v| v.as_str()) {
        let Some(ns) = payload.get("namespace").and_then(|v| v.as_str()) else {
            return false;
        };
        if !crate::governance::glob_matches(ns_glob, ns) {
            return false;
        }
    }

    // `tier`: exact match on the payload `tier` string (e.g. "long").
    if let Some(target_tier) = matcher.get("tier").and_then(|v| v.as_str()) {
        let Some(tier) = payload.get("tier").and_then(|v| v.as_str()) else {
            return false;
        };
        if target_tier != tier {
            return false;
        }
    }

    // `title_contains`: literal substring over the payload `title`,
    // same contract as the bash/process-spawn substring matchers (no
    // regex by design).
    if let Some(needle) = matcher.get("title_contains").and_then(|v| v.as_str()) {
        let Some(title) = payload.get("title").and_then(|v| v.as_str()) else {
            return false;
        };
        if !title.contains(needle) {
            return false;
        }
    }

    true
}

/// Probe free disk space at `/` in GiB. Returns `None` when the
/// platform does not expose the `statvfs` API or the call fails.
/// Used by [`match_process_spawn`] to evaluate the
/// `disk_free_min_gib` threshold on R004 (cargo refused on low-disk
/// system).
#[must_use]
fn disk_free_gib_at_root() -> Option<u64> {
    disk_free_gib_at_path(std::path::Path::new("/"))
}

/// Probe free disk space at `path` in GiB. Pulled out as a function
/// so tests can exercise the conversion logic against a known path
/// without depending on the root filesystem layout.
#[cfg(unix)]
fn disk_free_gib_at_path(path: &std::path::Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` reads through the C-string pointer and
    // writes to the libc::statvfs struct passed by mutable reference.
    // The struct is zeroed first; the pointer outlives the call.
    let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path.as_ptr()` is a valid NUL-terminated C string
    // for the duration of the call; `&mut buf` is a valid mutable
    // reference. The call writes to `buf` and returns 0 on success.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &raw mut buf) };
    if rc != 0 {
        return None;
    }
    // Free blocks for unprivileged users × fragment size = free bytes.
    // On Darwin (macOS/iOS), `f_bavail` is `u32` and `f_frsize` is `usize`,
    // whereas on 64-bit Linux both are `u64`.
    #[allow(clippy::useless_conversion)]
    let bavail = u64::from(buf.f_bavail);
    #[allow(clippy::useless_conversion)]
    let frsize = u64::try_from(buf.f_frsize).unwrap_or(u64::MAX);
    let free_bytes = bavail.saturating_mul(frsize);
    Some(free_bytes / (1024 * 1024 * 1024))
}

/// Windows / wasm / other-target stub. The seed rule R004 is a
/// no-op on these targets (the `cargo` refusal is a unix-host
/// concern; CI on Windows has its own disk discipline).
#[cfg(not(unix))]
fn disk_free_gib_at_path(_path: &std::path::Path) -> Option<u64> {
    None
}

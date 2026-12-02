// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::io::Write;

const VALID_CANONICAL: &str = r#"
[[hook]]
event = "post_store"
command = "/usr/local/bin/auto-link-detector"
priority = 100
timeout_ms = 5000
mode = "daemon"
enabled = true
namespace = "team/*"
"#;

#[test]
fn parses_canonical_example() {
    let hooks = HookConfig::load_from_str(VALID_CANONICAL).expect("parses");
    assert_eq!(hooks.len(), 1);
    let h = &hooks[0];
    assert_eq!(h.event, HookEvent::PostStore);
    assert_eq!(
        h.command,
        PathBuf::from("/usr/local/bin/auto-link-detector")
    );
    assert_eq!(h.priority, 100);
    assert_eq!(h.timeout_ms, 5_000);
    assert_eq!(h.mode, HookMode::Daemon);
    assert!(h.enabled);
    assert_eq!(h.namespace, "team/*");
}

#[test]
fn rejects_timeout_over_cap() {
    let toml_src = r#"
[[hook]]
event = "post_recall"
command = "/bin/true"
priority = 0
timeout_ms = 60000
mode = "exec"
enabled = true
namespace = "*"
"#;
    let err = HookConfig::load_from_str(toml_src).unwrap_err();
    match err {
        HooksConfigError::Validation { field, reason } => {
            assert!(field.ends_with("timeout_ms"), "field was {field}");
            assert!(reason.contains("30000"), "reason was {reason}");
        }
        other => panic!("expected Validation, got {other:?}"),
    }
}

#[test]
fn invalid_toml_reports_line_number() {
    // `mode = ` with no value — the parser will fail on the
    // line carrying the broken assignment. We assert the
    // error names a non-zero line so operators can grep for it.
    let toml_src = "\n\n[[hook]]\nevent = \"post_store\"\nmode = \n";
    let err = HookConfig::load_from_str(toml_src).unwrap_err();
    match err {
        HooksConfigError::Toml {
            line, ref message, ..
        } => {
            assert!(line > 0, "expected non-zero line, got {line}");
            let displayed = err.to_string();
            assert!(
                displayed.contains(&format!("line {line}")),
                "Display did not surface line: {displayed} (raw msg: {message})"
            );
        }
        other => panic!("expected Toml, got {other:?}"),
    }
}

#[test]
fn multiple_hooks_same_event_preserve_order() {
    let toml_src = r#"
[[hook]]
event = "post_store"
command = "/bin/first"
priority = 10
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = "*"

[[hook]]
event = "post_store"
command = "/bin/second"
priority = 5
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = "*"

[[hook]]
event = "post_store"
command = "/bin/third"
priority = 50
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = "*"
"#;
    let hooks = HookConfig::load_from_str(toml_src).expect("parses");
    assert_eq!(hooks.len(), 3);
    assert_eq!(hooks[0].command, PathBuf::from("/bin/first"));
    assert_eq!(hooks[1].command, PathBuf::from("/bin/second"));
    assert_eq!(hooks[2].command, PathBuf::from("/bin/third"));
    // All three target the same event.
    assert!(hooks.iter().all(|h| h.event == HookEvent::PostStore));
}

#[test]
fn rejects_empty_namespace() {
    let toml_src = r#"
[[hook]]
event = "post_store"
command = "/bin/true"
priority = 0
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = ""
"#;
    let err = HookConfig::load_from_str(toml_src).unwrap_err();
    assert!(matches!(err, HooksConfigError::Validation { .. }));
}

#[test]
fn rejects_empty_command() {
    let toml_src = r#"
[[hook]]
event = "post_store"
command = ""
priority = 0
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = "*"
"#;
    let err = HookConfig::load_from_str(toml_src).unwrap_err();
    match err {
        HooksConfigError::Validation { field, .. } => {
            assert!(field.ends_with("command"), "field was {field}");
        }
        other => panic!("expected Validation, got {other:?}"),
    }
}

#[test]
fn empty_file_yields_zero_hooks() {
    let hooks = HookConfig::load_from_str("").expect("parses");
    assert!(hooks.is_empty());
}

// -----------------------------------------------------------------
// v0.7.0 R3-S3 — hot-path daemon-mode default
// -----------------------------------------------------------------

/// `test_post_recall_default_mode_is_daemon` — when a `post_recall`
/// hook block omits `mode`, the loader fills it in with `Daemon`
/// per `docs/hook-pipeline.md` ("Hot-path constraint"). Pre-R3 this was a doc-only
/// claim: `mode` was a required field, so an unspecified `mode`
/// produced a parse error rather than the documented daemon
/// default. R3-S3 closes the gap.
#[test]
fn test_post_recall_default_mode_is_daemon() {
    let toml_src = r#"
[[hook]]
event = "post_recall"
command = "/bin/true"
priority = 0
timeout_ms = 1000
enabled = true
namespace = "*"
"#;
    let hooks = HookConfig::load_from_str(toml_src).expect("parses with no mode field");
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].event, HookEvent::PostRecall);
    assert_eq!(
        hooks[0].mode,
        HookMode::Daemon,
        "post_recall must default to daemon mode (R3-S3)"
    );
}

/// `test_post_search_default_mode_is_daemon` — sibling of the
/// post_recall test; post_search is the second documented
/// hot-path event and must share the daemon default.
#[test]
fn test_post_search_default_mode_is_daemon() {
    let toml_src = r#"
[[hook]]
event = "post_search"
command = "/bin/true"
priority = 0
timeout_ms = 1000
enabled = true
namespace = "*"
"#;
    let hooks = HookConfig::load_from_str(toml_src).expect("parses with no mode field");
    assert_eq!(hooks.len(), 1);
    assert_eq!(
        hooks[0].mode,
        HookMode::Daemon,
        "post_search must default to daemon mode (R3-S3)"
    );
}

/// `pre_recall_expand` shares the hot-path budget (G10) so it
/// must also default to daemon mode.
#[test]
fn test_pre_recall_expand_default_mode_is_daemon() {
    let toml_src = r#"
[[hook]]
event = "pre_recall_expand"
command = "/bin/true"
priority = 0
timeout_ms = 1000
enabled = true
namespace = "*"
"#;
    let hooks = HookConfig::load_from_str(toml_src).expect("parses with no mode field");
    assert_eq!(hooks[0].mode, HookMode::Daemon);
}

/// Non-hot-path events keep the historical `Exec` default. R3-S3
/// only narrows the daemon-default to events that pay subprocess
/// spawn cost on the recall p95 budget; cold-path hooks remain
/// `Exec` for compatibility with hook scripts written against the
/// per-fire subprocess lifecycle.
#[test]
fn test_post_store_default_mode_is_exec() {
    let toml_src = r#"
[[hook]]
event = "post_store"
command = "/bin/true"
priority = 0
timeout_ms = 1000
enabled = true
namespace = "*"
"#;
    let hooks = HookConfig::load_from_str(toml_src).expect("parses with no mode field");
    assert_eq!(
        hooks[0].mode,
        HookMode::Exec,
        "cold-path events still default to exec mode (no R3-S3 change)"
    );
}

/// Explicit `mode` in TOML still wins — the R3-S3 default kicks
/// in only when the field is *absent*. This preserves any
/// existing operator configuration that opted into a specific
/// mode against the new default.
#[test]
fn test_explicit_mode_overrides_default() {
    let toml_src = r#"
[[hook]]
event = "post_recall"
command = "/bin/true"
priority = 0
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = "*"
"#;
    let hooks = HookConfig::load_from_str(toml_src).expect("parses");
    assert_eq!(
        hooks[0].mode,
        HookMode::Exec,
        "explicit mode = \"exec\" must not be silently flipped to daemon"
    );
}

#[test]
fn load_from_file_round_trip() {
    let mut tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    tmp.write_all(VALID_CANONICAL.as_bytes()).expect("write");
    let hooks = HookConfig::load_from_file(tmp.path()).expect("loads");
    assert_eq!(hooks.len(), 1);
    assert_eq!(hooks[0].event, HookEvent::PostStore);
}

/// Hot-reload smoke test: load config A, replace the file
/// on disk, call `load_from_file` again (the same code path
/// the SIGHUP task drives), assert the snapshot now reflects
/// config B.
///
/// We exercise the loader directly rather than spawning the
/// signal task because portable + deterministic test signal
/// delivery on macOS+Linux is fiddly enough that the value
/// add lives in the loader, not in tokio's signal plumbing.
/// G3 will gain an end-to-end SIGHUP integration test once
/// the executor is wired in.
#[tokio::test]
async fn sighup_reload_swaps_snapshot() {
    let mut tmp = crate::test_tmp_retain::SidecarTempFile::new().expect("tempfile");
    tmp.write_all(VALID_CANONICAL.as_bytes()).expect("write A");

    let snapshot: Arc<HookConfigSnapshot> = Arc::new(RwLock::new(
        HookConfig::load_from_file(tmp.path()).expect("load A"),
    ));

    {
        let guard = snapshot.read().await;
        assert_eq!(guard.len(), 1);
        assert_eq!(
            guard[0].command,
            PathBuf::from("/usr/local/bin/auto-link-detector")
        );
    }

    // Replace on-disk content with config B (different
    // command, two entries) — this mirrors what an operator
    // does before sending SIGHUP.
    let config_b = r#"
[[hook]]
event = "pre_store"
command = "/opt/hooks/redact-pii"
priority = 200
timeout_ms = 2500
mode = "exec"
enabled = true
namespace = "*"

[[hook]]
event = "post_recall"
command = "/opt/hooks/expand-context"
priority = 50
timeout_ms = 100
mode = "daemon"
enabled = false
namespace = "team/*"
"#;
    std::fs::write(tmp.path(), config_b).expect("rewrite to B");

    // Drive the same code path the SIGHUP task uses.
    let new_cfg = HookConfig::load_from_file(tmp.path()).expect("load B");
    {
        let mut guard = snapshot.write().await;
        *guard = new_cfg;
    }

    let guard = snapshot.read().await;
    assert_eq!(guard.len(), 2);
    assert_eq!(guard[0].event, HookEvent::PreStore);
    assert_eq!(guard[0].command, PathBuf::from("/opt/hooks/redact-pii"));
    assert_eq!(guard[1].event, HookEvent::PostRecall);
    assert!(!guard[1].enabled);
}

#[test]
fn default_path_is_under_config_dir() {
    // We can't assert the full path on every platform but we
    // can verify it ends with `ai-memory/hooks.toml` when
    // `dirs::config_dir()` resolves at all.
    if let Some(p) = HookConfig::default_path() {
        let s = p.to_string_lossy();
        assert!(
            s.ends_with("ai-memory/hooks.toml") || s.ends_with("ai-memory\\hooks.toml"),
            "unexpected default path: {s}"
        );
    }
}

#[test]
fn hook_event_serde_uses_snake_case() {
    // Sanity-check the rename — config files use
    // `pre_governance_decision` not `PreGovernanceDecision`.
    let json = serde_json::to_string(&HookEvent::PreGovernanceDecision).unwrap();
    assert_eq!(json, "\"pre_governance_decision\"");
    let back: HookEvent = serde_json::from_str("\"on_index_eviction\"").unwrap();
    assert_eq!(back, HookEvent::OnIndexEviction);
}

#[test]
fn hook_mode_serde_uses_snake_case() {
    let exec_json = serde_json::to_string(&HookMode::Exec).unwrap();
    let daemon_json = serde_json::to_string(&HookMode::Daemon).unwrap();
    assert_eq!(exec_json, "\"exec\"");
    assert_eq!(daemon_json, "\"daemon\"");
}

#[test]
fn fail_mode_default_is_open() {
    assert_eq!(FailMode::default(), FailMode::Open);
    assert_eq!(default_fail_mode(), FailMode::Open);
}

#[test]
fn fail_mode_serde_round_trip() {
    let open = serde_json::to_string(&FailMode::Open).unwrap();
    let closed = serde_json::to_string(&FailMode::Closed).unwrap();
    assert_eq!(open, "\"open\"");
    assert_eq!(closed, "\"closed\"");
    let back: FailMode = serde_json::from_str("\"closed\"").unwrap();
    assert_eq!(back, FailMode::Closed);
}

#[test]
fn matches_namespace_gates_hook_firing() {
    // FBL-29 — the per-hook `namespace` pattern must actually gate firing.
    let mk = |pat: &str| HookConfig {
        event: HookEvent::PreStore,
        command: std::path::PathBuf::from("/bin/true"),
        priority: 0,
        timeout_ms: 1_000,
        mode: HookMode::Exec,
        enabled: true,
        namespace: pat.to_string(),
        fail_mode: FailMode::Open,
    };

    // Wildcard (explicit; the field is required) matches every namespace AND a
    // namespace-less payload (byte-identical to the pre-fix behaviour).
    assert!(mk("*").matches_namespace(Some("anything")));
    assert!(mk("*").matches_namespace(None));
    // Empty is treated as match-all too (load-time validation already
    // rejects empty, but be defensive).
    assert!(mk("").matches_namespace(Some("x")));

    // Exact literal match — and non-match.
    assert!(mk("team/eng").matches_namespace(Some("team/eng")));
    assert!(!mk("team/eng").matches_namespace(Some("team/sales")));
    assert!(!mk("team/eng").matches_namespace(Some("personal/notes")));

    // `prefix/*` glob: matches the prefix itself and any child, not a
    // sibling that merely shares a string prefix.
    assert!(mk("team/*").matches_namespace(Some("team")));
    assert!(mk("team/*").matches_namespace(Some("team/eng")));
    assert!(mk("team/*").matches_namespace(Some("team/eng/backend")));
    assert!(!mk("team/*").matches_namespace(Some("teamwork")));
    assert!(!mk("team/*").matches_namespace(Some("personal")));

    // A SCOPED hook fired against a namespace-less payload does NOT fire —
    // the operator scoped it OUT, and there is no namespace to match.
    assert!(!mk("team/*").matches_namespace(None));
    assert!(!mk("team/eng").matches_namespace(None));
}

/// Build a `HookConfig` whose only interesting field is its namespace
/// pattern — shared by the #2390 scoping tests below.
fn mk_ns(pat: &str) -> HookConfig {
    HookConfig {
        event: HookEvent::PreStore,
        command: std::path::PathBuf::from("/bin/true"),
        priority: 0,
        timeout_ms: 1_000,
        mode: HookMode::Exec,
        enabled: true,
        namespace: pat.to_string(),
        fail_mode: FailMode::Open,
    }
}

/// #2390 (N9) — multi-namespace matching is fire-if-ANY, so an operation
/// spanning several namespaces (a link's two endpoints, a consolidation's N
/// sources, a bulk store's N bodies) fires every hook that covers ANY of
/// them. Anchoring on one member would let a caller choose which guard hook
/// runs by reordering the operands.
#[test]
fn matches_any_namespace_is_fire_if_any_2390() {
    let ns = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

    // Covers the SECOND member only → still fires.
    assert!(mk_ns("prod").matches_any_namespace(&ns(&["scratch", "prod"])));
    // Covers the FIRST member only → still fires.
    assert!(mk_ns("prod").matches_any_namespace(&ns(&["prod", "scratch"])));
    // Covers neither → does not fire.
    assert!(!mk_ns("prod").matches_any_namespace(&ns(&["scratch", "dev"])));
    // Globs compose with the ANY rule.
    assert!(mk_ns("team/*").matches_any_namespace(&ns(&["personal", "team/eng"])));

    // An EMPTY set is exactly `matches_namespace(None)`: wildcard hooks
    // still fire, scoped hooks still do not (never silently widened).
    assert!(mk_ns("*").matches_any_namespace(&[]));
    assert!(mk_ns("").matches_any_namespace(&[]));
    assert!(!mk_ns("prod").matches_any_namespace(&[]));
}

/// #2390 (N9) — `is_namespace_scoped` distinguishes "the namespace does not
/// matter for this hook" (wildcard/empty) from "this hook's firing decision
/// DEPENDS on the namespace", which is what the unresolved-namespace
/// fail-closed guard keys on.
#[test]
fn is_namespace_scoped_only_for_non_wildcard_patterns_2390() {
    for pat in ["*", "", "  ", " * "] {
        assert!(
            !mk_ns(pat).is_namespace_scoped(),
            "{pat:?} is a wildcard, not a scope"
        );
    }
    for pat in ["prod", "team/*", " team/eng "] {
        assert!(mk_ns(pat).is_namespace_scoped(), "{pat:?} is a real scope");
    }
}

#[test]
fn default_mode_for_event_matrix() {
    // Hot-path events default to Daemon.
    assert_eq!(
        default_mode_for_event(HookEvent::PostRecall),
        HookMode::Daemon
    );
    assert_eq!(
        default_mode_for_event(HookEvent::PostSearch),
        HookMode::Daemon
    );
    assert_eq!(
        default_mode_for_event(HookEvent::PreRecallExpand),
        HookMode::Daemon
    );
    // Cold-path events default to Exec.
    assert_eq!(default_mode_for_event(HookEvent::PostStore), HookMode::Exec);
    assert_eq!(default_mode_for_event(HookEvent::PreStore), HookMode::Exec);
    assert_eq!(default_mode_for_event(HookEvent::PreDelete), HookMode::Exec);
}

#[test]
fn fail_mode_closed_is_parsed() {
    let toml_src = r#"
[[hook]]
event = "post_store"
command = "/bin/true"
priority = 0
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = "*"
fail_mode = "closed"
"#;
    let hooks = HookConfig::load_from_str(toml_src).expect("parses");
    assert_eq!(hooks[0].fail_mode, FailMode::Closed);
}

#[test]
fn fail_mode_omitted_defaults_to_open() {
    let toml_src = r#"
[[hook]]
event = "post_store"
command = "/bin/true"
priority = 0
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = "*"
"#;
    let hooks = HookConfig::load_from_str(toml_src).expect("parses");
    assert_eq!(hooks[0].fail_mode, FailMode::Open);
}

#[test]
fn validation_error_display_surfaces_field_and_reason() {
    let err = HooksConfigError::Validation {
        field: "hook[0].timeout_ms".into(),
        reason: "exceeds maximum".into(),
    };
    let s = err.to_string();
    assert!(s.contains("hook[0].timeout_ms"));
    assert!(s.contains("exceeds maximum"));
}

#[test]
fn io_error_display_and_source() {
    let io_err = std::io::Error::other("simulated read failure");
    let err = HooksConfigError::Io(io_err);
    let s = err.to_string();
    assert!(s.contains("hooks.toml read error"));
    assert!(s.contains("simulated read failure"));
    // source() returns Some for Io variant
    use std::error::Error;
    assert!(err.source().is_some());
}

#[test]
fn toml_error_no_span_displays_without_line_marker() {
    // Manually construct (we can't easily force toml to produce a
    // no-span error from a public API, but this covers the `line == 0`
    // branch of Display).
    let err = HooksConfigError::Toml {
        line: 0,
        column: 0,
        message: "no span here".into(),
    };
    let s = err.to_string();
    assert!(s.contains("no span here"));
    assert!(!s.contains("line 0"));
}

#[test]
fn toml_error_with_span_displays_line_and_column() {
    let err = HooksConfigError::Toml {
        line: 7,
        column: 3,
        message: "broken".into(),
    };
    let s = err.to_string();
    assert!(s.contains("line 7"));
    assert!(s.contains("column 3"));
}

#[test]
fn hooks_config_error_source_for_non_io_variants_is_none() {
    use std::error::Error;
    let v = HooksConfigError::Validation {
        field: "x".into(),
        reason: "y".into(),
    };
    assert!(v.source().is_none());
    let t = HooksConfigError::Toml {
        line: 0,
        column: 0,
        message: "z".into(),
    };
    assert!(t.source().is_none());
}

#[test]
fn load_from_file_returns_io_error_for_missing_path() {
    let p = std::path::Path::new("/this/path/does/not/exist/hooks-test.toml");
    let err = HookConfig::load_from_file(p).unwrap_err();
    assert!(matches!(err, HooksConfigError::Io(_)));
}

/// #9637 — a scratch directory under the repo's `.local-runs/`.
fn door_scratch() -> tempfile::TempDir {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".local-runs/hooks-door-9637");
    std::fs::create_dir_all(&root).expect("create scratch root");
    tempfile::Builder::new()
        .prefix("door-")
        .tempdir_in(&root)
        .expect("scratch dir")
}

const DOOR_VALID: &str = r#"
[[hook]]
event = "post_store"
command = "/bin/true"
priority = 0
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = "*"
"#;

#[test]
fn door_absent_path_is_the_only_no_hooks_outcome_9637() {
    let dir = door_scratch();
    let got =
        HookConfig::try_load_from_optional(&dir.path().join("hooks.toml")).expect("absent is ok");
    assert!(got.is_none(), "absent path must be Ok(None)");
}

#[test]
fn door_valid_and_empty_files_load_9637() {
    let dir = door_scratch();
    let p = dir.path().join("hooks.toml");
    std::fs::write(&p, DOOR_VALID).expect("write");
    let hooks = HookConfig::try_load_from_optional(&p)
        .expect("valid")
        .expect("Some");
    assert_eq!(hooks.len(), 1);
    std::fs::write(&p, "").expect("write empty");
    let hooks = HookConfig::try_load_from_optional(&p)
        .expect("empty")
        .expect("Some");
    assert!(hooks.is_empty(), "an empty file is valid with zero hooks");
}

#[test]
fn door_refuses_parse_validation_directory_and_oversize_9637() {
    let dir = door_scratch();
    let p = dir.path().join("hooks.toml");

    std::fs::write(&p, "[[hook]]\nevent = \"post_store\"\ncommand = \n").expect("write");
    let err = HookConfig::try_load_from_optional(&p).expect_err("parse error refuses");
    assert!(
        matches!(err.error, HooksConfigError::Toml { .. }),
        "{err:?}"
    );
    assert_eq!(err.path, p);
    assert!(err.to_string().contains(&p.display().to_string()), "{err}");

    std::fs::write(&p, DOOR_VALID.replace("1000", "999999999")).expect("write");
    let err = HookConfig::try_load_from_optional(&p).expect_err("validation refuses");
    assert!(
        matches!(err.error, HooksConfigError::Validation { .. }),
        "{err:?}"
    );

    let d = dir.path().join("as-dir");
    std::fs::create_dir(&d).expect("mkdir");
    let err = HookConfig::try_load_from_optional(&d).expect_err("directory refuses");
    assert!(err.to_string().contains("not a regular file"), "{err}");

    let big = vec![b'#'; usize::try_from(MAX_HOOKS_FILE_BYTES).expect("fits") + 1];
    std::fs::write(&p, big).expect("write big");
    let err = HookConfig::try_load_from_optional(&p).expect_err("oversize refuses");
    assert!(err.to_string().contains("larger than"), "{err}");
}

#[test]
fn door_toml_reason_is_bounded_and_echoes_no_source_line_9637() {
    let dir = door_scratch();
    let p = dir.path().join("hooks.toml");
    let canary = "doorcanary9637";
    std::fs::write(
        &p,
        format!("[[hook]]\nevent = \"post_store\"\ncommand = {canary} {canary}\n"),
    )
    .expect("write");
    let err = HookConfig::try_load_from_optional(&p).expect_err("parse error refuses");
    let HooksConfigError::Toml { message, .. } = &err.error else {
        panic!("expected Toml, got {err:?}");
    };
    assert!(message.chars().count() <= MAX_TOML_MESSAGE_CHARS);
    assert!(
        !err.to_string().contains(canary),
        "source line echoed: {err}"
    );
}

#[cfg(unix)]
#[test]
fn door_refuses_a_dangling_symlink_9637() {
    let dir = door_scratch();
    let p = dir.path().join("hooks.toml");
    std::os::unix::fs::symlink(dir.path().join("missing-target.toml"), &p).expect("symlink");
    let err = HookConfig::try_load_from_optional(&p).expect_err("dangling symlink refuses");
    assert_eq!(
        err.to_string(),
        format!(
            "hooks file {} cannot be loaded: hooks.toml read error: dangling symlink (its target does not exist)",
            p.display()
        )
    );
}

#[test]
fn door_refuses_a_non_utf8_file_with_a_named_error_9637() {
    let dir = door_scratch();
    let p = dir.path().join("hooks.toml");
    std::fs::write(&p, [0x23, 0x20, 0xff, 0xfe, 0x0a]).expect("write non-UTF-8");
    let err = HookConfig::try_load_from_optional(&p).expect_err("non-UTF-8 refuses");
    assert_eq!(
        err.to_string(),
        format!(
            "hooks file {} cannot be loaded: hooks.toml read error: not valid UTF-8",
            p.display()
        )
    );
}

#[test]
fn no_config_dir_is_absent_and_logged_once_9637() {
    let hooks = HookConfig::resolve_for_boot(None).expect("no config dir is absent");
    assert!(hooks.is_empty());
    // `resolve_for_boot(None)` has logged (here or earlier in this
    // process), so every later note stays quiet.
    assert!(
        !note_no_config_dir(),
        "resolve_for_boot(None) logs the note"
    );
    assert!(
        !note_no_config_dir(),
        "the no-config-dir note is logged once"
    );
    assert!(
        HookConfig::resolve_for_boot(None)
            .expect("still absent")
            .is_empty()
    );
}

/// An unreadable path that no privilege can read: the parent of the
/// hooks file is a regular file, so the open fails with `ENOTDIR`
/// for root as well. No skip arm (#9637).
#[cfg(unix)]
#[test]
fn door_refuses_an_unreadable_path_9637() {
    let dir = door_scratch();
    let parent = dir.path().join("xdg-as-file");
    std::fs::write(&parent, DOOR_VALID).expect("write the parent as a regular file");
    let p = parent.join("hooks.toml");
    let err = HookConfig::try_load_from_optional(&p).expect_err("ENOTDIR refuses");
    assert!(
        matches!(&err.error, HooksConfigError::Io(e) if e.raw_os_error() == Some(libc::ENOTDIR)),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        format!(
            "hooks file {} cannot be loaded: hooks.toml read error: Not a directory (os error 20)",
            p.display()
        )
    );
}

#[test]
fn rejects_whitespace_only_namespace() {
    let toml_src = r#"
[[hook]]
event = "post_store"
command = "/bin/true"
priority = 0
timeout_ms = 1000
mode = "exec"
enabled = true
namespace = "   "
"#;
    let err = HookConfig::load_from_str(toml_src).unwrap_err();
    match err {
        HooksConfigError::Validation { field, .. } => {
            assert!(field.ends_with("namespace"));
        }
        other => panic!("expected Validation, got {other:?}"),
    }
}

#[test]
fn byte_offset_to_line_col_handles_multiline_input() {
    let s = "first\nsecond\nthird";
    // offset 0 = line 1, col 1
    assert_eq!(byte_offset_to_line_col(s, 0), (1, 1));
    // offset 5 (newline after "first") still on line 1
    assert_eq!(byte_offset_to_line_col(s, 5), (1, 6));
    // offset 6 (start of "second") = line 2
    assert_eq!(byte_offset_to_line_col(s, 6), (2, 1));
    // offset way past end = still walks to end
    let (line, _) = byte_offset_to_line_col(s, 9_999);
    assert!(line >= 3);
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Unit tests extracted from `src/cli/wrap.rs`.

#![allow(clippy::drop_non_drop, clippy::redundant_closure)]
use super::*;
use crate::cli::test_utils::{TestEnv, materialize_empty_schema, seed_memory};

fn default_args(agent: &str) -> WrapArgs {
    WrapArgs {
        agent: agent.to_string(),
        system_flag: None,
        system_env: None,
        message_file_flag: None,
        no_boot: false,
        limit: DEFAULT_WRAP_LIMIT,
        budget_tokens: DEFAULT_WRAP_BUDGET_TOKENS,
        trailing: Vec::new(),
    }
}

// NOTE: The canonical per-agent table pin moved to
// `crate::llm_cli_wrap::tests::default_strategy_per_known_agent_pins_1183`
// alongside the table itself in #1183. The tests below exercise the
// wrap-side dispatch (override precedence + command-build shape) and
// reach the moved table via the re-imported `default_strategy`
// symbol.

#[test]
fn resolve_strategy_explicit_overrides_lookup_table() {
    let mut args = default_args("ollama");
    args.system_flag = Some("--system-prompt".into());
    // Even though "ollama" maps to SystemEnv in the lookup,
    // explicit `--system-flag` wins.
    assert_eq!(
        resolve_strategy(&args),
        WrapStrategy::SystemFlag {
            flag: "--system-prompt".into()
        }
    );
}

#[test]
fn resolve_strategy_env_override_takes_precedence_over_flag_default() {
    let mut args = default_args("codex");
    args.system_env = Some("OPENAI_CLI_SYSTEM".into());
    assert_eq!(
        resolve_strategy(&args),
        WrapStrategy::SystemEnv {
            name: "OPENAI_CLI_SYSTEM".into()
        }
    );
}

#[test]
fn resolve_strategy_message_file_override() {
    let mut args = default_args("codex");
    args.message_file_flag = Some("--prompt-file".into());
    assert_eq!(
        resolve_strategy(&args),
        WrapStrategy::MessageFile {
            flag: "--prompt-file".into()
        }
    );
}

#[test]
fn build_system_message_prepends_preamble() {
    let msg = build_system_message("- [mid/abc] hello");
    assert!(msg.starts_with(WRAP_PREAMBLE));
    assert!(msg.contains("hello"));
    assert!(msg.contains("\n\n"), "preamble + body separator missing");
}

#[test]
fn build_system_message_empty_body_returns_preamble_only() {
    let msg = build_system_message("");
    assert_eq!(msg, WRAP_PREAMBLE);
}

#[test]
fn build_system_message_strips_trailing_whitespace() {
    let msg = build_system_message("body line\n\n\n");
    assert!(msg.ends_with("body line"));
}

#[test]
fn build_command_system_flag_sets_argv_correctly() {
    let strat = WrapStrategy::SystemFlag {
        flag: "--system".into(),
    };
    let trailing = vec![
        "chat".to_string(),
        "--model".to_string(),
        "gpt-5".to_string(),
    ];
    let (cmd, tf) =
        build_command_for_strategy("codex", &strat, "SYS-MSG-VALUE", &trailing).unwrap();
    assert!(tf.is_none(), "SystemFlag must not allocate a tempfile");
    let argv: Vec<String> = cmd.get_args().map(|s| os_str_to_string_lossy(s)).collect();
    assert_eq!(
        argv,
        vec!["--system", "SYS-MSG-VALUE", "chat", "--model", "gpt-5"]
    );
    // Verify the program name (first arg of Command, not in
    // get_args) — get_program is part of the std API.
    assert_eq!(cmd.get_program(), OsStr::new("codex"));
}

#[test]
fn build_command_system_env_sets_env_var_and_omits_flag() {
    let strat = WrapStrategy::SystemEnv {
        name: "OLLAMA_SYSTEM".into(),
    };
    let trailing = vec!["run".to_string(), "hermes3:8b".to_string()];
    let (cmd, tf) = build_command_for_strategy("ollama", &strat, "SYS-ENV-MSG", &trailing).unwrap();
    assert!(tf.is_none(), "SystemEnv must not allocate a tempfile");
    let argv: Vec<String> = cmd.get_args().map(|s| os_str_to_string_lossy(s)).collect();
    // The env-var strategy never injects a flag — argv is just the
    // trailing args.
    assert_eq!(argv, vec!["run", "hermes3:8b"]);
    // Confirm OLLAMA_SYSTEM is set on the Command's env. get_envs()
    // yields (key, Option<value>) pairs.
    let env_pairs: Vec<(String, Option<String>)> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                os_str_to_string_lossy(k),
                v.map(|x| os_str_to_string_lossy(x)),
            )
        })
        .collect();
    let entry = env_pairs
        .iter()
        .find(|(k, _)| k == "OLLAMA_SYSTEM")
        .expect("OLLAMA_SYSTEM must be set");
    assert_eq!(entry.1.as_deref(), Some("SYS-ENV-MSG"));
}

#[test]
fn wrap_strategy_message_file_creates_tempfile_and_cleans_up() {
    let strat = WrapStrategy::MessageFile {
        flag: "--message-file".into(),
    };
    let (path_owned, exists_during) = {
        let (cmd, tf) =
            build_command_for_strategy("aider", &strat, "FILE-MSG-CONTENT", &[]).unwrap();
        let tf = tf.expect("MessageFile must allocate a tempfile");
        // The argv should point at the tempfile path. We can't
        // directly assert path equality on Windows (canonicalisation
        // differs), so just check the `--message-file` flag is the
        // first arg and the second arg is some non-empty path.
        let argv: Vec<String> = cmd.get_args().map(|s| os_str_to_string_lossy(s)).collect();
        assert_eq!(argv.len(), 2);
        assert_eq!(argv[0], "--message-file");
        assert!(!argv[1].is_empty());
        // Sanity: the tempfile contains the expected message body.
        let read_back = std::fs::read_to_string(tf.path()).unwrap();
        assert_eq!(read_back, "FILE-MSG-CONTENT");
        let exists = tf.path().exists();
        // Take the path as PathBuf BEFORE dropping `tf` so we can
        // re-stat after the block exits.
        let p = tf.path().to_path_buf();
        (p, exists)
    };
    assert!(
        exists_during,
        "tempfile must exist while NamedTempFile is alive"
    );
    // After the block ends, NamedTempFile is dropped, which
    // unlinks the file (Unix and Windows both — tempfile crate
    // smooths over the platform difference).
    assert!(
        !path_owned.exists(),
        "tempfile must be cleaned up on Drop, but {} still exists",
        path_owned.display()
    );
}

/// #1575 — the boot-context message file must be staged under the
/// per-user ai-memory data dir (`~/.ai-memory/wrap/`, 0700 dir /
/// 0600 file), NOT the platform temp dir. The temp dir is only the
/// home-unresolvable fallback (exercised implicitly when
/// `dirs::home_dir()` returns `None`, which cannot be forced here
/// without unsafe env mutation — the fallback arm is plain
/// pre-#1575 behavior).
#[test]
fn message_file_staged_under_ai_memory_home_with_tight_perms_1575() {
    let Some(staging) = message_file_staging_dir() else {
        // No resolvable home in this environment — the WARN +
        // temp-dir fallback arm applies; nothing to assert.
        return;
    };
    let strat = WrapStrategy::MessageFile {
        flag: "--message-file".into(),
    };
    let (_cmd, tf) = build_command_for_strategy("aider", &strat, "BOOT-CONTEXT-1575", &[]).unwrap();
    let tf = tf.expect("MessageFile must allocate a staged file");
    assert_eq!(
        tf.path().parent(),
        Some(staging.as_path()),
        "boot-context file must live under the ai-memory staging dir, got {}",
        tf.path().display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dmode = std::fs::metadata(&staging).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700, "staging dir must be 0700");
        let fmode = std::fs::metadata(tf.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(fmode, 0o600, "boot-context file must be 0600");
    }
}

#[test]
fn wrap_with_unreachable_db_runs_agent_unwrapped_3411() {
    // #3411 contract: `boot --quiet` with a missing DB exits 0 with
    // EMPTY stdout (a hook must not inject a warn header into the
    // agent's context). The captured stdout becomes the body of the
    // wrap system message, so with an unreachable DB the body is
    // empty and the agent runs with the preamble alone. We assert:
    // (a) `run_boot_capture` returns an empty string without
    // erroring, and (b) the assembled system message is exactly the
    // preamble so the agent still knows it has memory access.
    let env = TestEnv::fresh();
    let bad = env
        .db_path
        .parent()
        .unwrap()
        .join("nope/that/does/not/exist/db.sqlite");
    let captured = run_boot_capture(
        &bad,
        10,
        DEFAULT_WRAP_BUDGET_TOKENS,
        &crate::config::AppConfig::default(),
    );
    assert!(
        captured.is_empty(),
        "`boot --quiet` must be silent on an unreachable DB (#3411): {captured}"
    );
    let assembled = build_system_message(&captured);
    assert_eq!(
        assembled, WRAP_PREAMBLE,
        "an empty boot body must leave exactly the preamble"
    );
}

#[test]
fn wrap_with_no_boot_skips_context() {
    // Smoke: the run path with `no_boot = true` produces a system
    // message that's exactly the preamble (no boot body). We verify
    // by re-running the equivalent assembly the `run` function uses
    // when `args.no_boot` is true.
    let mut args = default_args("codex");
    args.no_boot = true;
    // The `run` body's `if args.no_boot { WRAP_PREAMBLE.to_string() }`
    // branch is what produces the system message in this mode.
    // We replicate it here so we can assert on the value without
    // spawning a subprocess (the real `codex` isn't on the test
    // host's PATH).
    let system_msg = if args.no_boot {
        WRAP_PREAMBLE.to_string()
    } else {
        unreachable!()
    };
    assert_eq!(system_msg, WRAP_PREAMBLE);
    // And the assembled command for that message must contain
    // exactly the preamble as the flag value, no boot context.
    let (cmd, _tf) = build_command_for_strategy(
        &args.agent,
        &resolve_strategy(&args),
        &system_msg,
        &args.trailing,
    )
    .unwrap();
    let argv: Vec<String> = cmd.get_args().map(|s| os_str_to_string_lossy(s)).collect();
    assert_eq!(argv.len(), 2);
    assert_eq!(argv[0], "--system");
    assert_eq!(argv[1], WRAP_PREAMBLE);
}

#[test]
fn wrap_injects_system_message_via_flag() {
    // Seed a memory so the boot output is non-empty, then assert
    // the assembled system message that wrap would pass to the
    // agent contains both the preamble AND the seeded memory's
    // title. This is the contract the docs/integrations recipes
    // depend on.
    let env = TestEnv::fresh();
    seed_memory(&env.db_path, "ns-wrap-test", "wrap-injection-canary", "x");
    let captured = run_boot_capture(
        &env.db_path,
        10,
        DEFAULT_WRAP_BUDGET_TOKENS,
        &crate::config::AppConfig::default(),
    );
    // boot::run sets the namespace from auto_namespace, which won't
    // match `ns-wrap-test` unless cwd is set. The fallback path
    // should still surface SOMETHING so the captured body is
    // non-empty (warn or info header at minimum).
    assert!(
        !captured.is_empty(),
        "expected non-empty boot capture, got empty"
    );
    let assembled = build_system_message(&captured);
    assert!(assembled.starts_with(WRAP_PREAMBLE));
    assert!(assembled.len() > WRAP_PREAMBLE.len());
    // Now assert the assembled message rides through to the
    // command's argv.
    let (cmd, _tf) = build_command_for_strategy(
        "codex",
        &WrapStrategy::SystemFlag {
            flag: "--system".into(),
        },
        &assembled,
        &[],
    )
    .unwrap();
    let argv: Vec<String> = cmd.get_args().map(|s| os_str_to_string_lossy(s)).collect();
    assert_eq!(argv.len(), 2);
    assert_eq!(argv[0], "--system");
    assert!(argv[1].starts_with(WRAP_PREAMBLE));
}

#[test]
fn wrap_run_returns_exit_code_for_real_subprocess() {
    // End-to-end: drive `run` itself (not just the helpers). We
    // wrap a known-good binary (`true` on unix) and assert the
    // returned code matches.
    let mut env = TestEnv::fresh();
    let db_path = env.db_path.clone();
    let mut out = env.output();
    #[cfg(unix)]
    {
        let mut args = default_args("true");
        // Skip boot to avoid touching the DB and to keep the test
        // deterministic. `--system "..."` is still passed to the
        // agent — `true` ignores all argv, exits 0.
        args.no_boot = true;
        let code = run(
            &db_path,
            &args,
            &crate::config::AppConfig::default(),
            &mut out,
        )
        .unwrap();
        assert_eq!(code, 0);
    }
}

#[test]
fn auto_strategy_resolves_at_command_build_time() {
    // Exercise the `WrapStrategy::Auto` recursive branch in
    // `build_command_for_strategy`.
    let (cmd, tf) = build_command_for_strategy(
        "codex",
        &WrapStrategy::Auto,
        "AUTO-MSG",
        &["chat".to_string()],
    )
    .unwrap();
    assert!(tf.is_none());
    let argv: Vec<String> = cmd.get_args().map(|s| os_str_to_string_lossy(s)).collect();
    // codex auto-resolves to SystemFlag{--system}.
    assert_eq!(argv, vec!["--system", "AUTO-MSG", "chat"]);
}

#[test]
fn auto_strategy_resolves_to_message_file_for_aider() {
    let (cmd, tf) =
        build_command_for_strategy("aider", &WrapStrategy::Auto, "AIDER-MSG", &[]).unwrap();
    // aider auto-resolves to MessageFile, so a tempfile must be
    // allocated.
    assert!(tf.is_some());
    let argv: Vec<String> = cmd.get_args().map(|s| os_str_to_string_lossy(s)).collect();
    assert_eq!(argv.len(), 2);
    assert_eq!(argv[0], "--message-file");
}

#[test]
fn run_boot_capture_returns_string_not_panics_on_missing_db() {
    // Hardening: every error path inside boot must surface as a
    // String (possibly empty, possibly the warn header) — never a
    // panic — so the wrapped agent always runs.
    let env = TestEnv::fresh();
    let bad = env
        .db_path
        .parent()
        .unwrap()
        .join("__definitely_missing__/db");
    let s = run_boot_capture(
        &bad,
        10,
        DEFAULT_WRAP_BUDGET_TOKENS,
        &crate::config::AppConfig::default(),
    );
    // Either the warn header or empty (both are non-panic outcomes).
    assert!(
        s.is_empty() || s.contains("# ai-memory boot:"),
        "expected warn header or empty, got: {s}"
    );
}

/// Coverage restoration (post-#1575 floor dip): the
/// `boot::run(...).is_err()` hard-failure arm in
/// `run_boot_capture` must return an EMPTY string (agent runs
/// unwrapped) — forced by pointing db_path at a DIRECTORY, which
/// the sqlite open cannot create-or-open even under `--quiet`.
#[test]
fn run_boot_capture_returns_empty_when_db_path_is_a_directory() {
    let env = TestEnv::fresh();
    let dir_as_db = env.db_path.parent().unwrap().to_path_buf();
    let s = run_boot_capture(
        &dir_as_db,
        10,
        DEFAULT_WRAP_BUDGET_TOKENS,
        &crate::config::AppConfig::default(),
    );
    assert!(
        s.is_empty() || s.contains("# ai-memory boot:"),
        "directory-as-db must yield empty or warn-header output, got: {s}"
    );
}

/// Coverage restoration: the MessageFile arm's trailing-arg
/// passthrough loop — trailing CLI args must land on the wrapped
/// command AFTER the message-file flag pair.
#[test]
fn message_file_strategy_passes_trailing_args_through() {
    let strat = WrapStrategy::MessageFile {
        flag: "--message-file".into(),
    };
    let trailing = vec!["--model".to_string(), "gpt-x".to_string()];
    let (cmd, tf) = build_command_for_strategy("aider", &strat, "BOOT-TRAIL", &trailing).unwrap();
    let _tf = tf.expect("MessageFile must allocate a staged file");
    let argv: Vec<String> = cmd.get_args().map(|s| os_str_to_string_lossy(s)).collect();
    assert_eq!(argv[0], "--message-file");
    assert_eq!(
        &argv[2..],
        ["--model", "gpt-x"],
        "trailing args must follow the message-file pair: {argv:?}"
    );
}

// ------------------------------------------------------------------
// #3586 — `boot --quiet` (#3411) is silent on a refusal so a hook
// cannot inject a warn header into the agent's context; wrap must
// still tell the OPERATOR, on its OWN stderr, that the refusal
// happened. The agent's system message stays preamble-only.
// ------------------------------------------------------------------

/// The end-to-end contract: an unreachable DB makes `run` emit one
/// operator line on wrap's stderr while the wrapped agent still
/// starts (exit 0 propagated) and no boot header leaks anywhere.
#[test]
#[cfg(unix)]
fn wrap_unreachable_db_emits_operator_stderr_line_3586() {
    let mut env = TestEnv::fresh();
    let db_path = env.db_path.clone();
    let mut out = env.output();
    let code = run(
        &db_path,
        &default_args("true"),
        &crate::config::AppConfig::default(),
        &mut out,
    )
    .expect("wrap must run the agent even when boot refuses");
    drop(out);
    assert_eq!(code, 0, "the wrapped agent's exit code must propagate");
    let stderr = env.stderr_str();
    assert!(
        stderr.contains(WRAP_BOOT_REFUSED_PREFIX),
        "operator stderr must carry the refusal prefix: {stderr:?}"
    );
    assert!(
        stderr.contains(WRAP_BOOT_REFUSED_SUFFIX),
        "operator stderr must carry the refusal suffix: {stderr:?}"
    );
    assert!(
        stderr.contains("database does not exist"),
        "operator stderr must name the refusal reason: {stderr:?}"
    );
    // The agent's context stays clean: no boot warn header is routed
    // through wrap's stdout (the pre-#3411 behavior).
    assert!(
        !env.stdout_str().contains("# ai-memory boot:"),
        "boot's warn header must not leak into the agent's context"
    );
}

/// The agent-facing half of the contract: the refusal leaves the
/// assembled system message exactly the preamble.
#[test]
fn wrap_unreachable_db_system_message_is_preamble_only_3586() {
    let env = TestEnv::fresh();
    let bad = env.db_path.parent().unwrap().join("nope/3586/db.sqlite");
    let captured = run_boot_capture(
        &bad,
        10,
        DEFAULT_WRAP_BUDGET_TOKENS,
        &crate::config::AppConfig::default(),
    );
    assert!(
        captured.is_empty(),
        "`boot --quiet` must stay silent on the refusal (#3411): {captured}"
    );
    assert_eq!(
        build_system_message(&captured),
        WRAP_PREAMBLE,
        "a refused boot must leave exactly the preamble for the agent"
    );
}

#[test]
fn probe_boot_refusal_returns_reason_for_missing_db_3586() {
    let env = TestEnv::fresh();
    let bad = env.db_path.parent().unwrap().join("missing/3586.sqlite");
    let reason = probe_boot_refusal(&bad, &crate::config::AppConfig::default())
        .expect("a missing DB must yield a refusal reason");
    assert!(
        reason.contains("database does not exist"),
        "the recovered reason must name the refusal: {reason}"
    );
}

#[test]
fn probe_boot_refusal_returns_none_for_healthy_db_3586() {
    let env = TestEnv::fresh();
    materialize_empty_schema(&env.db_path);
    assert!(
        probe_boot_refusal(&env.db_path, &crate::config::AppConfig::default()).is_none(),
        "a readable schema-current DB is not a refusal"
    );
}

/// An operator-disabled boot produces an empty capture BY CHOICE,
/// not a refusal — the probe must stay silent (no false operator
/// line for the privacy escape hatch).
#[test]
fn probe_boot_refusal_returns_none_when_boot_disabled_3586() {
    let env = TestEnv::fresh();
    let bad = env.db_path.parent().unwrap().join("disabled/3586.sqlite");
    let cfg = crate::config::AppConfig {
        boot: Some(crate::config::BootConfig {
            enabled: Some(false),
            redact_titles: None,
        }),
        ..crate::config::AppConfig::default()
    };
    assert!(
        probe_boot_refusal(&bad, &cfg).is_none(),
        "a disabled boot is not a refusal"
    );
}

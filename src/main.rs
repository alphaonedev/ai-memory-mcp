// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

// v0.7.0 ARCH-12 (med/low review batch) — match the lib crate's
// `recursion_limit = "512"` so macro-heavy code (clap derive, schemars
// derive, etc.) that lands in `main.rs` does not surprise-hit a tighter
// cap than the same code compiled through the lib target. The 256 default
// historically sufficed when `main.rs` was a near-empty shim; keeping the
// two compile units in lockstep prevents drift surprises.
#![recursion_limit = "512"]

// W6 reduced `main.rs` to a thin shim: every CLI subcommand and the HTTP
// daemon body now live in `ai_memory::daemon_runtime`. The bin keeps its
// `#[tokio::main]` entry point + the bootstrap calls (color init, config
// load, env-var seeding, clap parse) and immediately delegates. Coverage
// for serve()/dispatch is now attributed to the lib crate.
use ai_memory::daemon_runtime::Cli;
use ai_memory::{audit, color, config, daemon_runtime, logging, permissions};
use anyhow::Result;
use clap::Parser;

#[cfg(test)]
use ai_memory::cli::helpers::{human_age, id_short};
#[cfg(test)]
use ai_memory::tls;

// #6122 — test-only sidecar-clean temp files from `ai-memory-test-support` (#10749).
#[cfg(test)]
use ai_memory_test_support::tmp_retain as test_tmp_retain;

// COVERAGE NOTE (FUPC): the `#[tokio::main] async fn main()` body
// (lines ~30-97 below) is the real process entry point. It is
// UNREACHABLE from any in-process test — it performs `Cli::parse()`
// (reads the live process argv), installs process-wide singletons
// (color init, OnceLock-backed permissions/hmac/audit posture) and
// can call `std::process::exit(78)` on a bad hmac secret, which would
// abort the test harness. Its individual steps are covered indirectly:
//   - `config::AppConfig::load_for_boot` / `write_default_if_missing` — config tests (writing commands only, #9620)
//     (+ `tests/boot_fail_closed_config_3166.rs` drives the real binary)
//   - `daemon_runtime::apply_startup_env` / `apply_anonymize_default` — daemon_runtime tests
//   - `config::set_active_permissions_mode` / `set_active_hooks_hmac_secret`
//     / `set_allow_loopback_webhooks` — config tests
//   - `subscriptions::validate_hmac_secret_hex` — subscriptions tests
//   - `permissions::set_active_permission_rules` — permissions tests
//   - `logging::init_file_logging` / `audit::init_from_config` — their
//     own module tests; the #3651 sink-failure refusal (exit 78) and its
//     `doctor` exception drive the real binary in `tests/logging_pipeline_3651.rs`
//   - `init_forensic_audit` — see `tests::init_forensic_audit_*` below
//   - `daemon_runtime::run` — the serve_*/cli_*/cov_* integration suite
// The `std::process::exit(78)` arm (invalid hmac secret) is documented
// as uncoverable: exercising it would terminate the test process.
// #1889 — the entry point is a SYNCHRONOUS `fn main()`, not `#[tokio::main]`.
// `#[tokio::main]` expands to a `fn main()` that builds a multi-threaded runtime
// (spawning worker threads) and only THEN runs the async body — so any
// `std::env::set_var` in that body races with those workers (glibc UB; `unsafe`
// in edition 2024). Doing config-load + `Cli::parse` + ALL process-environment
// seeding (`apply_startup_env`) here, on the single main thread BEFORE
// `Runtime::block_on`, makes the "no other thread touches the environment"
// invariant actually true. The async daemon body then runs under a manually
// built runtime that mirrors the previous `#[tokio::main]` default
// (multi-thread + all drivers enabled).
/// #3971 W-3 / W-10 — the packaging-internal snapshot hand-off runs as
/// root, so it is the FIRST action after parsing: before the config,
/// logging, audit, key material or any store is touched, and with no
/// environment variable read. clap has already refused it beside any other
/// wake-hub mode or serving flag.
fn maybe_run_publish_snapshot(command: &daemon_runtime::Command) {
    if let daemon_runtime::Command::WakeHub(args) = command
        && let (Some(source), Some(dest)) = (&args.publish_snapshot, &args.allowlist)
    {
        std::process::exit(ai_memory::cli::wake_hub::run_publish_snapshot(source, dest));
    }
}

/// v1.0.0 #3705 — install the webhook dispatcher's configured extra root CA
/// certificate (`[subscriptions] ca_cert`) before any runtime worker spawns.
fn install_subscription_ca_cert(app_config: &config::AppConfig) -> Result<()> {
    if let Some(path) = app_config
        .subscriptions
        .as_ref()
        .and_then(|s| s.ca_cert.as_deref())
    {
        let pem = std::fs::read(path).map_err(|e| {
            anyhow::anyhow!(
                "[subscriptions] ca_cert {}: cannot read: {e} (#3705)",
                path.display()
            )
        })?;
        ai_memory::subscriptions::install_dispatch_root_certificate(&pem)?;
    }
    Ok(())
}

/// `#10830` (`STD5-P1-2` / `STD5-P1-7`) — enforce the opt-in enterprise-federation
/// certified-posture boot gate pre-runtime, threading CLI `--store-url` and
/// `--mtls-allowlist` posture flags. Bypassed for `doctor --posture` (`#3003`).
fn enforce_pre_runtime_enterprise_posture(
    command: &daemon_runtime::Command,
    app_config: &config::AppConfig,
) -> Result<()> {
    let is_posture_doctor = matches!(
        command,
        daemon_runtime::Command::Doctor(a) if a.posture.is_some()
    );
    if is_posture_doctor {
        return Ok(());
    }
    #[cfg(feature = "sal")]
    let cli_store_url: Option<&str> = match command {
        daemon_runtime::Command::Serve(a) => a.store_url.as_deref(),
        daemon_runtime::Command::Doctor(a) => a.store_url.as_deref(),
        daemon_runtime::Command::Stop(a) => a.store_url.as_deref(),
        _ => None,
    };
    #[cfg(not(feature = "sal"))]
    let cli_store_url: Option<&str> = None;
    let cli_mtls_configured: Option<bool> = match command {
        daemon_runtime::Command::Serve(a) => Some(a.mtls_allowlist.is_some()),
        _ => None,
    };
    ai_memory::daemon_runtime::enterprise_posture::enforce_at_boot_pre_runtime_with_cli(
        app_config,
        cli_store_url,
        cli_mtls_configured,
    )
}

fn init_boot_policies(app_config: &config::AppConfig) {
    config::set_active_permissions_mode(app_config.effective_permissions_mode());
    // `#10830` (`STD5-P1-8`) — strict `env > TOML > posture` precedence:
    // `asi-hard` defaults to `enterprise_defaults()`, `[swarm_guard]` TOML
    // overlays the posture default, and `AI_MEMORY_SWARM_GUARD_*` env vars
    // always override TOML.
    let sg_cfg = ai_memory::swarm_guard::SwarmGuardConfig::resolve(
        app_config.swarm_guard.as_ref(),
        ai_memory::security_profile::is_asi_hard(),
    );
    ai_memory::swarm_guard::global_guard().reconfigure(sg_cfg);
    ai_memory::corroboration::set_boot_corroboration_config(app_config.corroboration.as_ref());
}

/// `#8258` (HIGH) — refuse boot on unknown `AI_MEMORY_*` environment variables
/// (a misspelled security knob must never silently leave the daemon in a
/// permissive default). `doctor` stays runnable and emits a warning so it can
/// still render its full diagnostic report.
fn enforce_unknown_env_boot_gate_8258(
    boot_env: &ai_memory::effective_policy::EnvSnapshot,
    is_doctor: bool,
) -> Result<()> {
    match ai_memory::effective_policy::check_unknown_ai_memory_env_vars(boot_env) {
        Ok(findings) if !findings.is_empty() => {
            for f in &findings {
                if let Some(hint) = f.nearest_known {
                    eprintln!(
                        "ai-memory: WARN unknown env {} (did you mean {}?; allowed via AI_MEMORY_ALLOW_UNKNOWN_ENV=1)",
                        f.name, hint
                    );
                } else {
                    eprintln!(
                        "ai-memory: WARN unknown env {} (allowed via AI_MEMORY_ALLOW_UNKNOWN_ENV=1)",
                        f.name
                    );
                }
            }
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(msg) if is_doctor => {
            eprintln!("ai-memory: WARN {msg}");
            Ok(())
        }
        Err(msg) => anyhow::bail!("{msg}"),
    }
}

fn main() -> Result<()> {
    // #10421 / #3516 — identify this process as the shipped CLI binary before
    // any config or witness resolution runs so the `test-support` feature
    // unified by `cargo test` never redirects an unmarked operator binary away
    // from `<config>/ai-memory/witness-keys/`.
    #[cfg(feature = "test-support")]
    ai_memory::identity::test_key_dir::mark_cli_binary();

    color::init();

    // #3166 — parse argv FIRST. `Cli::parse()` reads only the process argv
    // (and exits on its own for `--version` / `--help` / a usage error), so it
    // has no dependency on the config. Doing it before the config load means
    // (a) a malformed `config.toml` can never make `ai-memory --version`
    // unusable, and (b) the boot-refusal below knows WHICH subcommand was
    // asked for. It also still runs up front so `apply_startup_env` can read
    // `--db-passphrase-file`.
    let cli = Cli::parse();

    maybe_run_publish_snapshot(&cli.command);

    // #3329 / TASK-01 — config-path advisories are emitted before tracing is
    // initialised, so an explicitly quiet boot seeds the one-way suppression
    // latch before config resolution. Path selection remains unchanged.
    if matches!(
        &cli.command,
        daemon_runtime::Command::Boot(args) if args.quiet
    ) {
        config::suppress_config_boot_warnings();
    }

    // #3166 — FAIL CLOSED on a config that exists but cannot be honoured.
    //
    // The pre-#3166 `AppConfig::load()` swallowed a TOML syntax error, a
    // secret-validation rejection, and every io error (EACCES/EIO were
    // indistinguishable from the documented ENOENT) and returned
    // `AppConfig::default()`. `effective_db` then resolved the RELATIVE
    // `ai-memory.db`, so a one-character typo in a config carrying
    // `db = "/var/lib/ai-memory/prod.db"` made the daemon open/create a fresh
    // empty database in `$PWD`, report healthy, and accept writes into that
    // orphan — corpus split-brain, the prime-directive violation. In the same
    // stroke `[storage].append_only`, `[governance].require_operator_pubkey`
    // and `[[permissions.rules]]` silently reverted to their defaults.
    //
    // A MISSING config file is still the documented "compiled defaults" case
    // (`AppConfig::load_for_boot` matches `ErrorKind::NotFound` explicitly),
    // and `AI_MEMORY_NO_CONFIG=1` still short-circuits to defaults, so CI and
    // the test suite are byte-identical.
    // #3715 carve-out 1 — the `config` verbs (`check` / `migrate` / `show`)
    // are the repair tools for a refused config: they read the file through
    // `toml::Value` themselves and never depend on the boot loader, so they
    // do not run it (running it would print the refusal they exist to
    // explain, ahead of their own report).
    let is_config_verb = matches!(&cli.command, daemon_runtime::Command::Config(_));
    // #3715 / the #2445 disposition — `backup` / `export` take the durable
    // text OUT and must not be locked behind a config key the daemon refuses:
    // they load with the KNOWN keys applied (so `db` is the configured one,
    // never the relative default) and the refusal text as a loud WARN.
    let is_egress_verb = is_egress_verb(&cli.command);
    let app_config = match if is_config_verb {
        Ok(config::AppConfig::default())
    } else if is_egress_verb && !config::skip_config() {
        config::AppConfig::config_path().map_or_else(
            || Ok(config::AppConfig::default()),
            |p| {
                config::AppConfig::try_load_from_optional_for_egress(&p).map(|(cfg, warn)| {
                    if let Some(w) = warn {
                        eprintln!(
                            "ai-memory: WARN {w}\nai-memory: continuing for this EGRESS verb with \
                             the KNOWN keys applied (#3715 / #2445 disposition): your durable \
                             text is taken from the CONFIGURED `db`, but `serve` / `mcp` and \
                             every writing verb REFUSE this config until the key is fixed."
                        );
                    }
                    cfg
                })
            },
        )
    } else {
        config::AppConfig::load_for_boot()
    } {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("ai-memory: config is UNUSABLE — {e:#}");
            if config_tolerant_command(&cli.command) {
                eprintln!(
                    "ai-memory: continuing on COMPILED DEFAULTS for this read-only \
                     diagnostic / config-repair subcommand — every config-backed \
                     setting (including `db`) is being IGNORED, so treat its output \
                     as describing the defaults, not your configuration (#3166)."
                );
                config::AppConfig::default()
            } else {
                eprintln!(
                    "ai-memory: boot REFUSED (#3166) — nothing was started and no \
                     database was opened. Continuing on compiled defaults would open \
                     the relative `ai-memory.db` in the current directory instead of \
                     the configured `db` (corpus split-brain) and would revert \
                     [storage].append_only, [governance].require_operator_pubkey and \
                     [[permissions.rules]]. Fix the file, then re-run. \
                     `ai-memory doctor` and `ai-memory config` still run."
                );
                std::process::exit(config::EX_CONFIG);
            }
        }
    };
    // #7192 + #9620 — under `AI_MEMORY_NO_CONFIG` no config file is consulted,
    // so none is created either (mirrors `AppConfig::load`). Otherwise only a
    // command that WRITES state seeds the default config, and a refused write
    // is reported by path (rust-1-98 ERRORS-19), never dropped.
    if !config::skip_config()
        && writes_default_config(&cli.command)
        && let Err(e) = config::AppConfig::write_default_if_missing()
    {
        let path = config::AppConfig::config_path()
            .map_or_else(|| "<unresolved>".to_string(), |p| p.display().to_string());
        eprintln!("ai-memory: WARN could not write the default config {path}: {e}");
    }

    // #1889 — ALL env mutation (passphrase-file export + anonymize seeding)
    // happens HERE, synchronously, before any thread (tracing appender worker,
    // tokio runtime workers) exists. See `daemon_runtime::apply_startup_env`.
    daemon_runtime::apply_startup_env(&cli, &app_config)?;

    // Wave-1 S1 / Wave-2 B3 — singleton-sqlite fail-closed at-rest gate.
    // After `--db-passphrase-file` has been seeded. Passphrase without
    // sqlcipher refuses; ENCRYPT_AT_REST engages ChaCha and boots.
    // `doctor` still opens so it can surface a passphrase refusal as a
    // Storage Critical (plus a WARN on default-plaintext standalone).
    let is_doctor = matches!(&cli.command, daemon_runtime::Command::Doctor(_));
    if !is_doctor {
        ai_memory::storage::refuse_at_rest_requested_without_sqlcipher()?;
    }

    // #2386 / #3714 / #10749 — capture the process environment ONCE and resolve
    // deployment shape + security posture + typed policy into an immutable
    // `Arc<EffectivePolicy>` installed on `RuntimeContext::global().policy`
    // (zero `std::env::set_var` mutation). `doctor` still runs on a shape
    // refusal so it can render its diagnostic report.
    let boot_env = ai_memory::effective_policy::EnvSnapshot::from_process();
    enforce_unknown_env_boot_gate_8258(&boot_env, is_doctor)?;
    let shape_ok = match ai_memory::config::shape::enforce_at_boot_pre_runtime(&app_config) {
        Ok(_) => true,
        // `doctor` reports a shape refusal in its "Deployment shape"
        // section instead of dying on it (the pin is simply not applied).
        Err(e) if is_doctor => {
            eprintln!("ai-memory: WARN shape enforcement: {e:#}");
            false
        }
        Err(e) => return Err(e),
    };

    // v1.0.0 #3700 — the deployment-shape DETECTOR (read-only): holds the
    // configured signals (peers, bindings, allowlist, forward URL, wake hub,
    // monitoring scopes) against the DECLARED shape. A hardened declared
    // shape with any pinned knob below its floor refuses here, naming EVERY
    // disabled knob; configuration that looks like a stricter shape than
    // declared is WARNED and recorded, never re-postured (promotion is an
    // operator act). `doctor` never refuses — it reports the detector.
    if !is_doctor {
        let argv = match &cli.command {
            daemon_runtime::Command::Serve(args) => Some((
                !args.quorum_peers.is_empty(),
                args.mtls_allowlist.as_deref(),
            )),
            daemon_runtime::Command::SyncDaemon(args) => Some((!args.peers.is_empty(), None)),
            _ => None,
        };
        // Daemon entry points announce an undeclared promotion on stderr;
        // one-shot verbs stay quiet (hooks capture stderr).
        let announce = argv.is_some();
        let peers = ai_memory::federation::peer_posture::observe(argv);
        ai_memory::config::shape::detector::assess_pre_runtime(&app_config, &peers, announce)?;
    }

    // #10749 / #10830 (`STD5-P1-4`) — resolve and install the immutable
    // `Arc<EffectivePolicy>` once for the lifetime of the process. `doctor`
    // ALWAYS uses `resolve_for_doctor` and skips `security_profile::enforce_at_boot_pre_runtime`
    // so below-floor knobs or an invalid `AI_MEMORY_SECURITY_PROFILE` never
    // abort before `doctor --posture` renders all 25 rows and exits `2` (#3003).
    let effective_policy = if is_doctor || !shape_ok {
        ai_memory::effective_policy::EffectivePolicy::resolve_for_doctor(&app_config, &boot_env)?
    } else {
        ai_memory::effective_policy::EffectivePolicy::resolve(&app_config, &boot_env)?
    };
    ai_memory::effective_policy::EffectivePolicy::install_global(effective_policy).map_err(
        |_| anyhow::anyhow!("EffectivePolicy already installed before pre-runtime boot"),
    )?;
    if !is_doctor {
        ai_memory::security_profile::enforce_at_boot_pre_runtime()?;
    }

    // v1.0.0 #3124 — the unstamped-row mutation posture is a mandate-class
    // knob: an unrecognised token refuses boot (naming the knob, the token and
    // the grammar) instead of being guessed. `doctor` stays runnable so it can
    // report the bad value.
    if !is_doctor {
        ai_memory::identity::owner_stamp::validate_boot_token()?;
    }

    // v1.0.0 #3705 — "only encrypted data in transit": the selector token
    // (one grammar; falsy or unrecognised REFUSES, never proceeds in
    // cleartext), the removed downgrade paths (a set hatch refuses) and the
    // config-carried outbound URLs. Read-only. `doctor` never refuses — it
    // reports the transit posture of every surface instead.
    if !is_doctor {
        ai_memory::transit_encryption::enforce_process_floor()?;
        ai_memory::transit_encryption::enforce_config_urls(&app_config)?;
    }

    // #3582: evaluate the argv peer lists even with quorum_writes=0, before
    // workers or stores start. Doctor must remain able to diagnose refusal.
    match &cli.command {
        daemon_runtime::Command::Serve(args) => {
            ai_memory::federation::peer_posture::enforce_at_boot(
                !args.quorum_peers.is_empty(),
                args.mtls_allowlist.as_deref(),
            )?;
            // v1.0.0 #3705 — a plaintext peer URL is refused pre-runtime, even
            // with quorum_writes=0 (where FederationConfig::build never runs).
            for peer in &args.quorum_peers {
                ai_memory::tls::validate_peer_url_scheme(peer)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            announce_peer_binding(
                ai_memory::federation::shared_source::SERVE_PEERS_FLAG,
                &args.quorum_peers,
            )?;
        }
        daemon_runtime::Command::SyncDaemon(args) => {
            ai_memory::federation::peer_posture::enforce_at_boot(!args.peers.is_empty(), None)?;
            for peer in &args.peers {
                ai_memory::tls::validate_peer_url_scheme(peer)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            announce_peer_binding(
                ai_memory::federation::shared_source::SYNC_DAEMON_PEERS_FLAG,
                &args.peers,
            )?;
        }
        _ => {}
    }

    // v1.0.0 §5.3 (3x7 cutline ruling, 2026-08-01) — the opt-in
    // enterprise-federation certified-posture boot gate. Same #1889
    // pre-runtime contract as the call directly above (this function is
    // itself read-only, but is kept in the same synchronous phase for a
    // single boot-refusal call site). No-op (byte-identical legacy boot)
    // unless `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` is truthy.
    // Runs AFTER the asi-hard enforcement above so it observes the
    // already-pinned asi-hard knobs. See
    // `src/enterprise_federation_posture.rs`.
    //
    // #3003 — `ai-memory doctor --posture <name>` is THE read-only diagnostic
    // for this very gate: it renders the per-control PASS/FAIL report the boot
    // refusal points the operator at, and it computes the contracted exit
    // codes itself (`cli::doctor::run_posture` → 0 PASS / 2 FAIL). It MUST NOT
    // be caught by the boot refusal — otherwise, with the gate armed+failing,
    // the diagnostic the remediation names exits 1 (a generic anyhow-bail CLI
    // error) instead of the contracted 2, and the operator is told to re-run
    // the command that just refused. Bypass the gate for that one subcommand
    // so the report always renders and the exit code is the contracted 2.
    enforce_pre_runtime_enterprise_posture(&cli.command, &app_config)?;

    // v0.7.0 K3 / #10646 — pin process-wide governance, swarm-guard, and
    // corroboration policy before any subcommand touches storage.
    init_boot_policies(&app_config);

    // v0.7.0 K7 — pin the process-wide webhook HMAC override (if any)
    // before the daemon spawns any subscription-dispatch worker thread.
    // Idempotent; the dispatcher reads via
    // `crate::config::active_hooks_hmac_secret` and falls back to the
    // per-subscription secret when unset.
    //
    // v0.7.0 #1048 (Agent-5 #8) — validate that the operator-supplied
    // `hmac_secret` is valid hex BEFORE installing it. The runtime
    // `subscriptions::hmac_sha256_hex` falls back to using the raw
    // config bytes as HMAC key material when the hex decode fails —
    // wire-stable but the WEAK-key posture is not what the operator
    // configured. Surface the misconfiguration at boot so the
    // operator fixes it before traffic flows.
    let resolved_hmac_secret = app_config.effective_hooks_hmac_secret();
    if let Err(msg) =
        ai_memory::subscriptions::validate_hmac_secret_hex(resolved_hmac_secret.as_deref())
    {
        eprintln!("ai-memory: boot refused — #1048 invalid hmac_secret\n  {msg}");
        std::process::exit(config::EX_CONFIG); // sysexits.h EX_CONFIG (#3166)
    }
    config::set_active_hooks_hmac_secret(resolved_hmac_secret);

    // v0.7.0 H11 (#628 blocker) — pin the loopback-webhook opt-in. The
    // SSRF guard in `validate_url` rejects loopback URLs by default;
    // operators who need to point a webhook at a local listener (CI,
    // dev) set `[subscriptions] allow_loopback_webhooks = true`.
    config::set_allow_loopback_webhooks(app_config.effective_allow_loopback_webhooks());
    // v1.0.0 #3705 — the webhook dispatcher's extra root certificate
    // (`[subscriptions] ca_cert`): a configured file that cannot be read or
    // parsed refuses boot — an unreachable receiver is loud, never silent.
    install_subscription_ca_cert(&app_config)?;

    // v0.7.0 K9 — load `[[permissions.rules]]` into the process-wide
    // registry consulted by `Permissions::evaluate`. Empty by default
    // (pre-K9 behaviour: mode + hooks + governance gate decide
    // everything).
    permissions::set_active_permission_rules(app_config.effective_permission_rules());

    // v0.9.0 G6 (#1823) / PR-2 — arm the append-only revision spine in the
    // #1889 synchronous pre-runtime phase, BEFORE the tokio runtime is built
    // and BEFORE any CLI subcommand dispatches through `daemon_runtime::run`.
    // A CLI write (`ai-memory store` / `undo-edit` / `curator`, the real
    // offline-write attack surface) is armed the moment `main` resolves config,
    // not only the direct library callers of `run`. Resolves
    // `AI_MEMORY_APPEND_ONLY` env > `[storage].append_only` > compiled `false`;
    // the resolved default is `false`, so a default deployment is byte-identical.
    // Idempotent with the (`#[cfg(not(test))]`-gated) seed inside `run`. Pinned
    // by `tests/append_only_boot_seed.rs`.
    config::set_append_only(app_config.resolve_storage().append_only);

    // PR-5 (issue #487): bootstrap operational logging + security
    // audit trail. Both are default-OFF; init returns silently when
    // disabled. The `log_guard` MUST stay in scope for the lifetime
    // of the process — when dropped it flushes the non-blocking
    // tracing writer to disk.
    //
    // #3651 (5-agent vote, 5/5): an operator who enabled logging and whose
    // selected sink cannot be initialised gets a refusal, not a process
    // that runs while its collector receives nothing. `doctor` is the one
    // exception, so the failure stays diagnosable (the #2386 precedent).
    let log_guard = match logging::init_file_logging(&app_config.effective_logging()) {
        Ok(guard) => guard,
        Err(e) if is_doctor => {
            eprintln!(
                "ai-memory: the configured log sink failed to initialise; `doctor` \
                 continues so it can report it: {e:#}"
            );
            None
        }
        Err(e) => {
            eprintln!("{}", logging::boot_refusal_message(&e));
            std::process::exit(config::EX_CONFIG);
        }
    };
    // #3651 audit half (5-agent vote, 5/5 A, decision memory 25844fe7): the
    // audit trail is off unless the operator enables it, so an enabled trail
    // that cannot initialise (an explicit `hash_chain = false`, a mismatched
    // `schema_version`, or an audit directory / file that cannot be created or
    // opened) refuses boot exactly like the log sink above. Before this it
    // printed "continuing without" and ran with NO audit trail, the opposite
    // of every documented outcome. `doctor` stays runnable.
    if let Err(e) = audit::init_from_config(&app_config.effective_audit()) {
        if is_doctor {
            eprintln!(
                "ai-memory: the audit trail failed to initialise; `doctor` \
                 continues so the rest of its report is available: {e:#}"
            );
        } else {
            eprintln!("{}", audit::boot_refusal_message(&e));
            drop(log_guard);
            std::process::exit(config::EX_CONFIG);
        }
    }

    // v0.7.0 #697 — bootstrap the Ed25519-signed forensic governance
    // log alongside the flat audit chain. Same resolved directory as
    // the flat audit log; daily-rotated `forensic-<YYYY-MM-DD>.jsonl`
    // files chained + signed by the daemon's Ed25519 key (when one is
    // enrolled). The sink is process-wide; failures here are logged
    // and swallowed so a missing key never blocks daemon startup.
    // #3354 — the WRITE PATH: a ledger-writing command gets its signing key
    // ensured (generated when absent) before its first row, or does not start.
    // #4319 (vote 5c424459) — only the long-running request servers queue
    // forensic rows on a background writer (#1472: no per-request file I/O on
    // their request path), drained at exit. Every other process writes each
    // row before recording it returns, so a short-lived command can never
    // exit with its row still queued.
    if uses_background_forensic_writer(&cli.command) {
        ai_memory::governance::audit::use_background_writer();
    }
    if let Err(e) = init_forensic_audit(
        &app_config,
        hosts_ledger_writers(&cli.command),
        ledger_writer(&cli.command),
        boot_key_setup(&cli.command),
        &app_config.effective_db_explicit(cli.db.as_deref()),
    ) {
        // #4199 — only under AI_MEMORY_REQUIRE_FORENSIC_SINK (pinned by
        // asi-hard) does an unavailable forensic sink reach here: refuse,
        // like the flat trail (#3651/#4190); `doctor` still runs.
        if e.downcast_ref::<ai_memory::governance::audit::ForensicTailUnreadable>()
            .is_none()
        {
            return Err(e);
        }
        if is_doctor {
            eprintln!(
                "ai-memory: the forensic audit log failed to initialise; `doctor` \
                 continues so the rest of its report is available: {e:#}"
            );
        } else {
            eprintln!("{}", ai_memory::governance::audit::boot_refusal_message(&e));
            drop(log_guard);
            std::process::exit(config::EX_CONFIG);
        }
    }

    // v1.0.0 L4 (PR-3) — resolve the out-of-band audit pin HERE, in the same
    // SYNCHRONOUS pre-runtime phase as the posture enforcement above (the #1889
    // contract). The `--audit-pubkey` flag (highest precedence) or the
    // `AI_MEMORY_AUDIT_PUBKEY` env is decoded to an `Option<VerifyingKey>` ONCE
    // and threaded as an explicit parameter into `daemon_runtime::run` — never
    // re-published to the process environment via `set_var` (the #2905 env-leak
    // class). A malformed pin aborts the boot here rather than silently
    // verifying against nothing. Only the `verify-audit-trail` subcommand
    // carries the flag; every other command resolves the pin from the env alone
    // (or `None`), which is inert for them.
    let audit_pubkey_flag = match &cli.command {
        daemon_runtime::Command::VerifyAuditTrail(a) => a.audit_pubkey.as_deref(),
        // #10074 (S-8) — the same pin for the signed_events chain walk.
        daemon_runtime::Command::VerifySignedEventsChain(a) => a.audit_pubkey.as_deref(),
        _ => None,
    };
    let audit_pubkey = ai_memory::governance::audit::resolve_audit_pubkey(audit_pubkey_flag)?;

    // #1889 — build the async runtime AFTER all env seeding is done, then hand
    // off to the daemon body. Mirrors the `#[tokio::main]` default (multi-thread
    // scheduler, all drivers enabled). `log_guard` stays in scope across the
    // whole `block_on` so the non-blocking tracing writer flushes on exit.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(daemon_runtime::run(cli, &app_config, audit_pubkey.as_ref()));
    // #4347 — a signal stopped `mcp` and its exit drain already ran. Exit with
    // the conventional 128 + signal code before the runtime drops: the stdio
    // reader is an uncancellable blocking read that would stall the drop.
    if let Some(stop) = result
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<ai_memory::mcp::shutdown::SignalExit>())
    {
        let code = stop.code();
        // #4347 F-2 — non-unix has no `atexit` hook, so run the follow-up
        // drain barrier here (unix runs the same function from its hook).
        #[cfg(not(unix))]
        // The outcome is logged inside the hook.
        let _ = ai_memory::governance::audit::exit_drain_hook();
        // `process::exit` skips destructors: flush the buffered file log.
        drop(log_guard);
        std::process::exit(code);
    }
    // #4319 — on unix the exit drain is an `atexit` hook (it also covers every
    // `std::process::exit` inside the commands); elsewhere drain here, bounded.
    #[cfg(not(unix))]
    // The outcome is logged inside the hook.
    let _ = ai_memory::governance::audit::exit_drain_hook();
    // #9637 — a hooks file that exists but cannot be honoured refused startup
    // before anything was served: EX_CONFIG, the #3166 config-refusal code.
    if let Some(refused) = result
        .as_ref()
        .err()
        .and_then(|e| e.downcast_ref::<ai_memory::hooks::config::HooksFileError>())
    {
        eprintln!("ai-memory: boot refused — {refused}");
        drop(log_guard);
        std::process::exit(config::EX_CONFIG);
    }
    if result.as_ref().err().is_some_and(|error| {
        error
            .downcast_ref::<daemon_runtime::FatalShutdownError>()
            .is_some()
    }) {
        // EX_TEMPFAIL. Flush the buffered file log before exiting; exit before
        // dropping the runtime: a synchronous writer that missed its shutdown
        // deadline may be uncancellable, while its fsynced deferred-audit spool
        // remains boot-recoverable (`#10830` `SRE-P1-4`).
        drop(log_guard);
        std::process::exit(75);
    }
    result
}

/// #10059 — bind a daemon's argv peer list to the shared source before any
/// worker starts. Outside the enterprise-federation posture this is a no-op
/// (the flag is used unchanged); under it the flag must name exactly the
/// `AI_MEMORY_FED_QUORUM_PEERS` peers or boot refuses with the key and the
/// fix, and a bound boot prints the source digest a fresh doctor prints.
/// `flag_name` is the entry point's own flag, named in a refusal (#10065).
fn announce_peer_binding(flag_name: &'static str, flag: &[String]) -> Result<()> {
    use ai_memory::federation::shared_source::{ServePeerSet, boot_line, resolve_peers};
    match resolve_peers(flag_name, flag).map_err(|e| anyhow::anyhow!("{e}"))? {
        ServePeerSet::Bound(source) => eprintln!("{}", boot_line(&source)),
        ServePeerSet::Unbound(_) => {}
    }
    Ok(())
}

/// #3166 — the ONLY subcommands allowed to keep running on compiled defaults
/// when `config.toml` exists but cannot be honoured.
///
/// The set is deliberately tiny and justified per member:
///
/// * `doctor` — the verb an operator reaches for BECAUSE the config is
///   broken. Refusing it would hide the very fault it exists to surface; it
///   instead REPORTS the breakage in its own `Configuration` section
///   (`cli::doctor::section_config_health_3166`).
/// * `config` — the repair verb (`config migrate`), which reads and rewrites
///   the broken file directly and has its own parse-error exit codes.
/// * `completions` / `man` — pure argv-to-stdout generators. They open no
///   database and read no config-backed setting.
///
/// Everything else — including `boot`, which would otherwise serve an agent
/// its first-turn context out of the WRONG database — fails closed. Reading
/// the wrong corpus is a wrong ANSWER, which the data-integrity directive
/// ranks with corruption, not with degraded function.
fn config_tolerant_command(cmd: &daemon_runtime::Command) -> bool {
    matches!(
        cmd,
        daemon_runtime::Command::Doctor(_)
            | daemon_runtime::Command::Config(_)
            | daemon_runtime::Command::Completions(_)
            | daemon_runtime::Command::Man
            // #3715 carve-out 1 — the K11 `[[governance.policy]]` translator
            // is a config REPAIR tool (parses via `toml::Value`); a
            // fail-closed loader whose repair path sits behind the same
            // gate is a lockout, not a control.
            | daemon_runtime::Command::Governance(daemon_runtime::GovernanceCliArgs {
                action: daemon_runtime::GovernanceAction::MigrateToPermissions(_),
                ..
            })
    )
}

/// #9620 — the commands that seed `<config dir>/ai-memory/config.toml` on a
/// host that has none. An ALLOW-list of WRITING commands: a verb not listed
/// here (every read-only and diagnostic verb, and any verb added later)
/// does not write the default config file at start (other start-up writes:
/// #9574, #9663, #9776). A new `Command` variant needs a verdict in
/// `writes_default_config_has_a_verdict_for_every_command_9620`.
fn writes_default_config(cmd: &daemon_runtime::Command) -> bool {
    matches!(
        cmd,
        daemon_runtime::Command::Serve(_)
            | daemon_runtime::Command::Mcp { .. }
            | daemon_runtime::Command::SyncDaemon(_)
            | daemon_runtime::Command::Boot(_)
            | daemon_runtime::Command::Install(_)
            | daemon_runtime::Command::Wrap(_)
            | daemon_runtime::Command::Store(_)
            | daemon_runtime::Command::CaptureTurn(_)
            | daemon_runtime::Command::Import(_)
            | daemon_runtime::Command::Restore(_)
            | daemon_runtime::Command::Mine(_)
    )
}

/// v1.0.0 #3354 — the long-running entry points that HOST the ledger
/// writers (the HTTP daemon, the MCP stdio server, the sync daemon) print
/// the one-line unsigned-ledger warning at boot. One-shot verbs stay quiet
/// on stderr (hook-driven `boot` / `capture-turn --quiet` pin an empty
/// stderr; the diagnostics report the state instead): the caller-visible
/// surfaces are `memory_session_start.signing`, capabilities
/// `signing_key_installed`, `/health.signed_events_signing` and `doctor`.
/// #4319 — the commands whose forensic rows go through the background writer:
/// the long-running request servers only, where per-request file I/O on the
/// request path is what #1472 removed. Anything else writes inline, which is
/// the safe side of a misclassification.
fn uses_background_forensic_writer(cmd: &daemon_runtime::Command) -> bool {
    matches!(
        cmd,
        daemon_runtime::Command::Serve(_) | daemon_runtime::Command::Mcp { .. }
    )
}

fn hosts_ledger_writers(cmd: &daemon_runtime::Command) -> bool {
    matches!(
        cmd,
        daemon_runtime::Command::Serve(_)
            | daemon_runtime::Command::Mcp { .. }
            | daemon_runtime::Command::SyncDaemon(_)
    )
}

/// #3715 / the #2445 disposition — the EGRESS verbs: the ones that take the
/// operator's durable text OUT of the store. This is the single definition
/// of that set; every posture that must not stand between an operator and
/// their data (the refused-config loader, the #3354 unsigned-ledger refusal)
/// reads it from here rather than re-listing the verbs.
fn is_egress_verb(cmd: &daemon_runtime::Command) -> bool {
    matches!(
        cmd,
        daemon_runtime::Command::Backup(_)
            | daemon_runtime::Command::Export(_)
            | daemon_runtime::Command::ExportForensicBundle(_)
    )
}

/// #3354 review — the REMEDIATION verbs: the way BACK IN for a broken store.
/// Same reasoning as [`is_egress_verb`] — a posture that diagnoses an
/// unwritable key dir must not lock the operator out of restoring / migrating
/// the data the posture exists to protect. `migrate` only exists under the
/// `sal` feature, hence the split arm.
fn is_remediation_verb(cmd: &daemon_runtime::Command) -> bool {
    #[cfg(feature = "sal")]
    if matches!(cmd, daemon_runtime::Command::Migrate(_)) {
        return true;
    }
    matches!(cmd, daemon_runtime::Command::Restore(_))
}

/// v1.0.0 #3354 — every command that can append a `signed_events` row is a
/// LEDGER WRITER and must not start without a signing key for the resolved
/// agent id (the key is generated when absent; only a failed generation
/// refuses). The read-only and remediation verbs are enumerated instead —
/// they open no write funnel, so the posture can always be diagnosed and
/// fixed from them. An unknown new verb is a writer by default: the safe
/// side of the default is the signed one. `boot` stays a writer on purpose:
/// it recovers memories into the store, so its rows must be signed like any
/// other writer's.
/// #3743 — the key-PROVISIONING verbs: `identity generate` (mint a keypair)
/// and `identity import` (bring one in from disk). They ARE the provisioning
/// the #3354 boot ensure exists to make unnecessary, so running the ensure
/// ahead of them is the defect: with the resolved id, the boot minted the
/// key first and `identity generate` then refused to overwrite it — the very
/// command the #3354 refusal names as the remedy could never succeed, and
/// its own `--force` suggestion would ROTATE a key that was already signing.
///
/// Skipping the ensure here cannot reopen #3354: `src/cli/identity.rs`
/// emits no forensic or audit row (zero `record_decision` / `audit::`
/// sites), so these verbs have nothing that could land unsigned. Every
/// other verb — every ledger writer in particular — still ensures.
fn is_key_provisioning_verb(cmd: &daemon_runtime::Command) -> bool {
    use ai_memory::cli::identity::IdentityAction;
    use ai_memory::cli::keys::KeysAction;
    matches!(
        cmd,
        daemon_runtime::Command::Identity(ai_memory::cli::identity::IdentityArgs {
            action: IdentityAction::Generate { .. } | IdentityAction::Import { .. },
            ..
        })
        // #3717 — `keys init` / `status` / `recover` ARE the provisioning
        // surface: they must observe the key directory as the operator left
        // it (the refuse-before-write plan, `--dry-run` and `status` all
        // depend on that), so the boot-time ensure of the resolved id's key
        // stays out of their way. They write no ledger row.
        | daemon_runtime::Command::Keys(ai_memory::cli::keys::KeysArgs {
            action:
                KeysAction::Init { .. }
                | KeysAction::Status
                | KeysAction::Recover { .. }
                | KeysAction::RotateRecovery { .. },
            ..
        })
        | daemon_runtime::Command::Init(_)
    )
}

/// #10040 A-3 — `audit verify-rows` takes the deployment's key directory as
/// its trust anchor. The boot ensure would mint a key into that directory
/// before the verifier reads it, so a missing or empty anchor would come
/// back "anchored" to a key the verify run made itself. The verb loads only
/// and, writing no ledger row, is no ledger writer: it observes the key
/// directory as the operator left it.
fn is_anchor_reading_verb(cmd: &daemon_runtime::Command) -> bool {
    use ai_memory::cli::audit::{AuditAction, AuditArgs};
    matches!(
        cmd,
        daemon_runtime::Command::Audit(AuditArgs {
            action: AuditAction::VerifyRows(_),
            ..
        })
    )
}

/// How the boot sets up the resolved id's signing key
/// ([`init_forensic_audit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BootKeySetup {
    /// #3354 — load the key, or generate it when absent; a ledger writer
    /// whose key cannot be ensured refuses to start.
    Ensure,
    /// #3743 / #3717 — a key-provisioning verb: load only, generate nothing.
    LoadOnly,
    /// #9562 — a `wake-hub` mode that writes no ledger row: no key is
    /// loaded, ensured or generated, no audit signer is installed, and the
    /// forensic sink starts keyless.
    Skip,
}

/// #9562, 3-agent vote (71472661) T-3 — the key setup of the boot, per
/// command. Only the non-writer `wake-hub` modes skip it, by the same
/// derivation their dispatch and [`ledger_writer`] use. The other
/// `ledger_writer`-false verbs keep the ensure: `verify-signed-events-chain`
/// verifies with the in-process key the ensure loads, so a general gate
/// would turn its check fail-open (#9574 stays open for them).
fn boot_key_setup(cmd: &daemon_runtime::Command) -> BootKeySetup {
    if let daemon_runtime::Command::WakeHub(args) = cmd
        && !ai_memory::cli::wake_hub::WakeHubMode::of(args).writes_ledger()
    {
        return BootKeySetup::Skip;
    }
    if is_key_provisioning_verb(cmd)
        || is_anchor_reading_verb(cmd)
        || matches!(cmd, daemon_runtime::Command::Witness(_))
    {
        BootKeySetup::LoadOnly
    } else {
        BootKeySetup::Ensure
    }
}

/// #9562 — `wake-hub` is classified per MODE, not as one verb, by the same
/// derivation its dispatch uses ([`ai_memory::cli::wake_hub::WakeHubMode`]),
/// so the default-true rule above cannot reach it by omission again
/// (3-agent vote (71472661), T-1..T-9). Read of every function each mode
/// reaches (T-3, facts in the #9562 lane; pin
/// `tests/wake_hub_readonly_modes_9562.rs`):
///
/// - posture (`--json`, `--require-admits` inherit it): `resolve_config`,
///   `print_posture`, `IdentityPosture::resolve`, `SnapshotFreshness::observe`,
///   `AdmitReadiness::observe`, `fd_budget_facts` (getrlimit only),
///   `SocketPosture::read` (stat only). Reads only.
/// - health (`--json` inherits it): `run_health` -> `health::probe` (connect,
///   read the hub's challenge, close; no frame sent). Reads only.
/// - serve: `AllowlistCache::load_from_file` and `ReloadingAllowlist` (public
///   keys only), `StopListener`, `WakeHub::bind` / `serve` / drain (the socket
///   directory and socket file are its only writes), the routing, pending and
///   connection modules (frames in memory and on the socket).
///
/// None emits a `signed_events` row or an `audit::` or `record_decision`
/// row. The boot skips the key setup for every mode ([`boot_key_setup`],
/// T-3): no signing key is loaded, ensured or generated and no audit signer
/// is installed, whatever the home and key directory permit; the forensic
/// sink starts keyless and creates only its directory, never a forensic file.
/// A hub user whose home is unwritable starts every mode; a forensic sink
/// that cannot start prints the one degraded-boot warning and, as a
/// non-writer, records no outage row.
/// A new mode does not compile until `WakeHubMode::writes_ledger` names it.
fn ledger_writer(cmd: &daemon_runtime::Command) -> bool {
    if let daemon_runtime::Command::WakeHub(args) = cmd {
        // #9562, 3-agent vote (71472661): per mode, via the dispatch derivation.
        return ai_memory::cli::wake_hub::WakeHubMode::of(args).writes_ledger();
    }
    // #10074 (S-3, S-8) — the explicit legacy cutoff mint writes one signed
    // row and one forensic anchor, so it boots as a writer (daemon key
    // installed, forensic sink up); the plain chain walk stays read-only.
    if let daemon_runtime::Command::VerifySignedEventsChain(a) = cmd {
        return a.mint_legacy_cutoff;
    }
    !(is_egress_verb(cmd)
        || is_remediation_verb(cmd)
        || is_anchor_reading_verb(cmd)
        || matches!(
            cmd,
            // Read-only and diagnostic verbs: no write funnel.
            daemon_runtime::Command::Doctor(_)
                | daemon_runtime::Command::Config(_)
                | daemon_runtime::Command::Completions(_)
                | daemon_runtime::Command::Man
                | daemon_runtime::Command::Identity(_)
                | daemon_runtime::Command::Keys(_)
                | daemon_runtime::Command::Init(_)
                | daemon_runtime::Command::Tls(_)
                | daemon_runtime::Command::Stats
                | daemon_runtime::Command::Cost(_)
                | daemon_runtime::Command::Namespaces
                | daemon_runtime::Command::Get(_)
                | daemon_runtime::Command::List(_)
                | daemon_runtime::Command::Recall(_)
                | daemon_runtime::Command::Search(_)
                | daemon_runtime::Command::Inbox(_)
                | daemon_runtime::Command::Logs(_)
                | daemon_runtime::Command::Features
                | daemon_runtime::Command::VerifyReflectionChain(_)
                | daemon_runtime::Command::VerifySignedEventsChain(_)
                | daemon_runtime::Command::VerifyAuditTrail(_)
                | daemon_runtime::Command::VerifyForensicBundle(_)
                | daemon_runtime::Command::Witness(_)
        ))
}

/// v0.7.0 #697 / v1.0.0 #3647 / v1.0.0 #3354 — init of the forensic log on
/// the directory parallel to the flat audit log, and of the database audit
/// signers.
///
/// The ORDER of this function is semantic, not cosmetic (#3354 / #3647
/// reconciliation):
///
/// 1. The resolved agent id's signing key is ENSURED first (#3354: loaded,
///    or generated when absent). A ledger-writing verb whose key cannot be
///    ensured REFUSES here, before any row can be written — that refusal
///    is the diagnostic an operator sees, and nothing below runs.
///    `key_setup` ([`boot_key_setup`]) narrows this: a key-provisioning verb
///    loads only (#3743); a non-writer `wake-hub` mode (#9562) loads,
///    ensures and installs nothing and starts the sink keyless
///    (`governance::audit::init_keyless`), which creates only the forensic
///    directory.
/// 2. The database audit signers are installed from the ENSURED key
///    (#3647: they must not depend on the forensic directory resolving or
///    being creatable). Installing them from a plain load, before the
///    ensure step, would hand a fresh store an unsigned first row — the
///    exact #3354 hole through a different door.
/// 3. Only then is the forensic directory resolved; the sink comes up on
///    every boot so its content-free integrity rows (the #1850 truncation
///    watermark, the #3199 unverified-restore record) and the screened
///    governance decision rows are written by default (Conductor ruling on
///    #3647). The plaintext-retention diagnostic (#3647) fires here, after
///    the refusal point: an operator whose writer cannot start sees the
///    refusal, not a note about a sink that will not start.
///
/// A missing key on a NON-writer gives unsigned rows and withheld
/// commitments — never a fatal error, but since #3354 never a SILENT one
/// either: the hosts of the ledger writers print the one-line operator
/// warning (with the provisioning command).
fn init_forensic_audit(
    app_config: &config::AppConfig,
    hosts_writers: bool,
    ledger_writer: bool,
    key_setup: BootKeySetup,
    db_path: &std::path::Path,
) -> Result<()> {
    let audit_cfg = app_config.effective_audit();
    // Resolve the daemon's agent_id with the standard precedence chain.
    let agent_id = ai_memory::identity::resolve_agent_id(None, None)
        .unwrap_or_else(|_| "ai-memory".to_string());
    // #3354 — the WRITE PATH never accepts an unsigned append: the resolved
    // id gets its key ENSURED here (loaded, or generated when absent — the
    // `daemon` label has always been generated at boot; this closes the gap
    // for a resolved id that differs from it). Only a ledger writer whose
    // key cannot be ensured refuses to start; read-only verbs carry on so
    // the posture can be diagnosed and fixed.
    // #3743 — a key-PROVISIONING verb (`identity generate` / `identity
    // import`) is the provisioning; it must find the key directory as the
    // operator left it, never pre-empted by a boot-minted pair. Load only,
    // generate nothing: these verbs write no ledger row (see
    // `is_key_provisioning_verb`), so there is nothing here to sign.
    // #9562 — a non-writer `wake-hub` mode touches no key material at all.
    // #10802 — when AI_MEMORY_AUDIT_SIGNING_KEY_FILE is set, every non-keyless
    // command uses that single store-scoped daemon audit key instead of the
    // per-bot `<agent_id>.priv` key, with zero silent fallback on error.
    let (signing_key, generated) = match key_setup {
        BootKeySetup::Skip => (None, None),
        BootKeySetup::LoadOnly => {
            if let Some(shared) = ai_memory::governance::audit::load_shared_audit_signing_key()? {
                (Some(shared), None)
            } else {
                (
                    ai_memory::governance::audit::load_daemon_signing_key(&agent_id)
                        .unwrap_or(None),
                    None,
                )
            }
        }
        // #10291 / #10318 — the refusal text is computed from the error's
        // state (a not-durable key is not "unwritable"), in the library so
        // a test pins it.
        BootKeySetup::Ensure => {
            if let Some(shared) = ai_memory::governance::audit::load_shared_audit_signing_key()? {
                (Some(shared), None)
            } else {
                ai_memory::governance::audit::boot_signing_key(
                    &agent_id,
                    ai_memory::governance::audit::ensure_daemon_signing_key(&agent_id),
                    ledger_writer,
                )?
            }
        }
    };
    if let Some(ai_memory::identity::keypair::EnsureOutcome::Generated { pub_path }) = &generated {
        let notice =
            ai_memory::governance::audit::signing_key_generated_notice(&agent_id, pub_path);
        if hosts_writers {
            eprintln!("ai-memory: {notice}");
        } else {
            tracing::info!("{notice}");
        }
    }
    if signing_key.is_none() {
        if ledger_writer {
            anyhow::bail!(ai_memory::governance::audit::unsigned_ledger_refusal(
                &agent_id,
                "no key was loadable after the ensure step"
            ));
        }
        if hosts_writers
            && let Some(warning) = ai_memory::governance::audit::ledger_signing_status().warning
        {
            eprintln!("ai-memory: {warning}");
        }
    }
    // The database audit signers must not depend on the forensic directory
    // resolving or being creatable (#3647) — and they take the ENSURED key
    // (#3354), never a plain load that could predate generation. #9562: a
    // keyless mode installs none (the recorder key file is never read).
    if key_setup != BootKeySetup::Skip {
        ai_memory::governance::audit::init_audit_signers(signing_key.as_ref());
    }
    let log_path = ai_memory::audit::resolve_audit_path(&audit_cfg);
    let record = hosts_writers || ledger_writer;
    let Some(dir) = log_path.parent() else {
        // #4272 — no forensic directory means no sink: the same outcome as any
        // other failure to start it, never a silent skip.
        return forensic_sink_unavailable(
            ai_memory::governance::audit::ForensicTailUnreadable {
                path: log_path.clone(),
                cause: "the forensic audit directory could not be resolved".to_string(),
            },
            record,
            db_path,
        );
    };
    warn_if_plaintext_retention_requested(&audit_cfg);
    let init_result = if key_setup == BootKeySetup::Skip {
        ai_memory::governance::audit::init_keyless(dir)
    } else {
        ai_memory::governance::audit::init(dir, signing_key)
    };
    report_future_dated_forensic_files(dir, record, db_path);
    if let Err(e) = init_result {
        // #4272 — EVERY failure to start the sink is "forensic sink
        // unavailable", not only an unreadable tail: an uncreatable directory,
        // a writer that cannot be spawned, a poisoned lock. It used to print
        // "continuing unsigned" and exit 0 with NO sink, even under
        // AI_MEMORY_REQUIRE_FORENSIC_SINK.
        let unavailable = match e.downcast::<ai_memory::governance::audit::ForensicTailUnreadable>()
        {
            Ok(typed) => typed,
            Err(other) => ai_memory::governance::audit::ForensicTailUnreadable {
                path: dir.to_path_buf(),
                cause: format!("{other:#}"),
            },
        };
        return forensic_sink_unavailable(unavailable, record, db_path);
    }
    Ok(())
}

/// #4199 / #4272 — the forensic sink could not be started. Under
/// `AI_MEMORY_REQUIRE_FORENSIC_SINK` (pinned by `asi-hard`) this is the typed
/// refusal the caller turns into exit 78 (`doctor` exempt). Otherwise the
/// process runs WITHOUT the sink (never a genesis fork) and says so four ways:
/// an ERROR, the metric, the doctor Critical, and (from the ledger-writing
/// verbs only) the signed outage row.
fn forensic_sink_unavailable(
    unavailable: ai_memory::governance::audit::ForensicTailUnreadable,
    record: bool,
    db_path: &std::path::Path,
) -> Result<()> {
    use ai_memory::governance::audit as forensic;
    if forensic::require_forensic_sink_enabled() {
        return Err(anyhow::Error::new(unavailable));
    }
    let e = anyhow::Error::new(unavailable.clone());
    eprintln!("{}", forensic::degraded_boot_message(&e));
    tracing::error!(target: "ai_memory::audit", "forensic sink unavailable: {e:#}");
    ai_memory::metrics::inc_forensic_sink_unavailable();
    // The signed outage row is written only by the verbs that write the
    // ledger (f2r review of 15fde1499): `doctor`, the egress and remediation
    // verbs and the read-only verbs must never open, let alone migrate, the
    // store from here.
    if record {
        record_forensic_outage(db_path, &unavailable);
    }
    Ok(())
}

/// #4203 (f2r review of 15fde1499) — a future-dated forensic file is never
/// the tail. Reported on every verb (ERROR + metric; `doctor` reports it as
/// Critical) and, from the ledger-writing verbs only, attested by the same
/// deduplicated signed outage row, because a backward clock step can make it
/// the cause of a fork.
fn report_future_dated_forensic_files(
    dir: &std::path::Path,
    record: bool,
    db_path: &std::path::Path,
) {
    use ai_memory::governance::audit as forensic;
    for file in forensic::future_dated_forensic_files(dir) {
        eprintln!(
            "ai-memory: ERROR: forensic file {} is dated after today (UTC); it is never used \
             as the chain tail and is left in place. Check the system clock.",
            file.display()
        );
        ai_memory::metrics::inc_forensic_sink_unavailable();
        if record {
            record_forensic_outage(db_path, &forensic::future_dated_outage(&file));
        }
    }
}

/// #4199 — append the signed `audit.forensic_sink_unavailable` row to the
/// EXISTING database (best-effort). The library call opens without migrating,
/// writes only on a store already at this binary's schema, and appends nothing
/// when the newest outage row records the same `(path, cause)`.
fn record_forensic_outage(
    db_path: &std::path::Path,
    err: &ai_memory::governance::audit::ForensicTailUnreadable,
) {
    use ai_memory::governance::audit::OutageRecord;
    use ai_memory::storage::record_forensic_sink_unavailable;
    if process_store_is_postgres() {
        // #4199 A1 (GOD ruling) — deferred to the postgres store this process
        // opens: `PostgresStore` attests it right after it connects. A verb
        // that never opens its store records nothing, and the note says so.
        eprintln!(
            "ai-memory: the forensic-sink outage is recorded in the postgres signed_events \
             chain when this process opens its store; a command that does not open the store \
             does not record it (reported on stderr, by the metric and by `ai-memory doctor`)"
        );
        ai_memory::governance::audit::defer_forensic_outage(err.clone());
        return;
    }
    match record_forensic_sink_unavailable(db_path, err) {
        Ok(OutageRecord::Recorded | OutageRecord::Duplicate) => {}
        Ok(OutageRecord::Skipped(why)) => {
            eprintln!(
                "ai-memory: the forensic-sink outage was NOT recorded in signed_events: {why}"
            );
        }
        Err(e) => eprintln!(
            "ai-memory: the forensic-sink outage was NOT recorded in signed_events ({}): {e:#}",
            ai_memory::url_display::db_path_display(db_path)
        ),
    }
}

/// #4199 (f2r review of 15fde1499) — is this process's store postgres? Checks
/// the two env channels and any `--store-url` on the command line, whichever
/// verb carries it: a postgres-backed process must never have its outage
/// written into a stray local sqlite file instead.
fn process_store_is_postgres() -> bool {
    use ai_memory::store_url::{is_postgres_url, resolve_store_url};
    if resolve_store_url(None)
        .ok()
        .flatten()
        .is_some_and(|u| is_postgres_url(&u))
    {
        return true;
    }
    let mut args = std::env::args();
    while let Some(arg) = args.next() {
        let url = if let Some(value) = arg.strip_prefix("--store-url=") {
            Some(value.to_string())
        } else if arg == "--store-url" {
            args.next()
        } else {
            None
        };
        if url.is_some_and(|u| is_postgres_url(&u)) {
            return true;
        }
    }
    false
}

/// #3647 — `audit.redact_content = false` asks for plaintext retention, which
/// is unsupported. It is ignored with a diagnostic rather than silently: the
/// forensic decision rows stay written and stay screened (keyed commitments
/// only). Removing the operator's evidence is never the answer to a
/// disclosure concern (Conductor ruling on #3647). Returns whether the
/// diagnostic fired.
fn warn_if_plaintext_retention_requested(audit_cfg: &config::AuditConfig) -> bool {
    if audit_cfg.redact_content != Some(false) {
        return false;
    }
    eprintln!(
        "ai-memory: audit.redact_content=false (plaintext retention) is unsupported and \
         ignored: forensic governance decision rows record keyed commitments only (#3647)"
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// #9620 — the verdict for EVERY top-level verb: does it seed the default
    /// config? Adding a `Command` variant without a row here fails
    /// `writes_default_config_has_a_verdict_for_every_command_9620`.
    const DEFAULT_CONFIG_VERDICTS: &[(&str, bool)] = &[
        ("serve", true),
        ("mcp", true),
        ("store", true),
        ("update", false),
        ("recall", false),
        ("search", false),
        ("get", false),
        ("list", false),
        ("delete", false),
        ("promote", false),
        ("forget", false),
        ("link", false),
        ("links", false),
        ("consolidate", false),
        ("gc", false),
        ("stats", false),
        ("cost", false),
        ("namespaces", false),
        ("namespace", false),
        ("config", false),
        ("init", false),
        ("export", false),
        ("import", true),
        ("resolve", false),
        ("shell", false),
        ("sync", false),
        ("sync-daemon", true),
        ("auto-consolidate", false),
        ("completions", false),
        ("man", false),
        ("mine", true),
        ("archive", false),
        ("agents", false),
        ("identity", false),
        ("keys", false),
        ("tls", false),
        ("capability", false),
        ("offload", false),
        ("deref", false),
        ("rules", false),
        ("model-attest", false),
        ("quarantine", false),
        ("epoch-apply", false),
        ("pending", false),
        ("backup", false),
        ("restore", true),
        ("curator", false),
        ("bench", false),
        ("migrate", false),
        ("schema-init", false),
        ("doctor", false),
        ("boot", true),
        ("install", true),
        ("wrap", true),
        ("logs", false),
        ("audit", false),
        ("governance", false),
        ("verify-reflection-chain", false),
        ("verify-signed-events-chain", false),
        ("verify-audit-trail", false),
        ("export-forensic-bundle", false),
        ("verify-forensic-bundle", false),
        ("export-reflections", false),
        ("recover-previous-session", false),
        ("watch", false),
        ("wake-hub", false),
        ("wake-listen", false),
        ("atomise", false),
        ("persona", false),
        ("calibrate", false),
        ("skill", false),
        ("share", false),
        ("kg-query", false),
        ("find-paths", false),
        ("lineage", false),
        ("recall-observations", false),
        ("expand", false),
        ("check-duplicate", false),
        ("reembed", false),
        ("undo-edit", false),
        ("reown", false),
        ("stop", false),
        ("replay", false),
        ("reflect", false),
        ("subscribe", false),
        ("unsubscribe", false),
        ("list-subscriptions", false),
        ("subscription-replay", false),
        ("subscription-dlq-list", false),
        ("notify", false),
        ("a2a", false),
        ("capture-turn", true),
        ("inbox", false),
        ("ingest-multistep", false),
        ("kg-invalidate", false),
        ("kg-timeline", false),
        ("entity-register", false),
        ("entity-get-by-alias", false),
        ("dependents-of-invalidated", false),
        ("swarm-rewind", false),
        ("reflection-origin", false),
        ("quota-status", false),
        ("features", false),
        ("witness", false),
        ("re-seal", false),
    ];

    /// Verbs that exist only behind the `sal` feature.
    const SAL_ONLY_VERBS: &[&str] = &["migrate", "schema-init"];

    /// Build an argv for `sub` that satisfies its required arguments, trying
    /// each filler in turn (`x` for text, `1` for numbers).
    fn argv_for(sub: &clap::Command, filler: &str) -> Vec<String> {
        let mut argv = vec![sub.get_name().to_string()];
        for arg in sub.get_arguments() {
            if !arg.is_required_set() || arg.is_global_set() {
                continue;
            }
            match arg.get_long() {
                Some(long) => {
                    argv.push(format!("--{long}"));
                    if arg.get_action().takes_values() {
                        argv.push(filler.to_string());
                    }
                }
                None => argv.push(filler.to_string()),
            }
        }
        if sub.is_subcommand_required_set()
            && let Some(first) = sub.get_subcommands().next()
        {
            argv.extend(argv_for(first, filler));
        }
        argv
    }

    /// Verbs whose required arguments are an enum value or a conditional
    /// requirement the generator cannot infer.
    const ARGV_OVERRIDES: &[(&str, &[&str])] = &[
        ("completions", &["completions", "bash"]),
        (
            "notify",
            &[
                "notify",
                "--target-agent-id",
                "x",
                "--title",
                "x",
                "--stdin",
            ],
        ),
        ("reown", &["reown", "--all-namespaces", "--to", "ai:x"]),
        (
            "migrate",
            &[
                "migrate",
                "--from",
                "sqlite:///x.db",
                "--to",
                "sqlite:///y.db",
            ],
        ),
        ("witness", &["witness", "push", "--sink-file", "x.jsonl"]),
    ];

    fn parse_verb(sub: &clap::Command) -> Option<daemon_runtime::Command> {
        if let Some((_, argv)) = ARGV_OVERRIDES.iter().find(|(n, _)| *n == sub.get_name()) {
            let full = std::iter::once("ai-memory").chain(argv.iter().copied());
            return Cli::try_parse_from(full).ok().map(|cli| cli.command);
        }
        ["x", "1", "0"].iter().find_map(|filler| {
            let mut full = vec!["ai-memory".to_string()];
            full.extend(argv_for(sub, filler));
            Cli::try_parse_from(full).ok().map(|cli| cli.command)
        })
    }

    /// #9620 (e) — a table over the WHOLE `Command` enum. The table and
    /// clap's subcommand list must name exactly the same verbs (a new
    /// variant without a verdict, or a stale row, fails), and the real
    /// classifier must agree with the verdict for each parsed verb.
    #[test]
    fn writes_default_config_has_a_verdict_for_every_command_9620() {
        let root = Cli::command();
        let actual: std::collections::BTreeSet<String> = root
            .get_subcommands()
            .map(|s| s.get_name().to_string())
            .filter(|n| n != "help")
            .collect();
        let tabled: std::collections::BTreeSet<String> = DEFAULT_CONFIG_VERDICTS
            .iter()
            .map(|(n, _)| (*n).to_string())
            .filter(|n| cfg!(feature = "sal") || !SAL_ONLY_VERBS.contains(&n.as_str()))
            .collect();
        let missing: Vec<_> = actual.difference(&tabled).collect();
        let stale: Vec<_> = tabled.difference(&actual).collect();
        assert!(
            missing.is_empty() && stale.is_empty(),
            "#9620: every Command variant needs a default-config verdict; \
             missing from the table: {missing:?}; stale rows: {stale:?}"
        );
        let mut unparsed = Vec::new();
        for sub in root.get_subcommands().filter(|s| s.get_name() != "help") {
            let name = sub.get_name();
            let Some(expected) = DEFAULT_CONFIG_VERDICTS
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, w)| *w)
            else {
                continue;
            };
            let Some(cmd) = parse_verb(sub) else {
                unparsed.push(name.to_string());
                continue;
            };
            assert_eq!(
                writes_default_config(&cmd),
                expected,
                "#9620: `{name}` default-config verdict disagrees with the table"
            );
        }
        assert!(
            unparsed.is_empty(),
            "#9620: the argv generator could not build these verbs: {unparsed:?}"
        );
    }

    /// #4319 — only the long-running request servers queue forensic rows on
    /// the background writer; every other command writes inline, so a
    /// short-lived process cannot exit with a row still queued.
    #[test]
    fn only_serve_and_mcp_use_the_background_forensic_writer_4319() {
        let parse = |argv: &[&str]| Cli::try_parse_from(argv).expect("argv parses").command;
        for argv in [&["ai-memory", "serve"][..], &["ai-memory", "mcp"][..]] {
            assert!(uses_background_forensic_writer(&parse(argv)), "{argv:?}");
        }
        for argv in [
            &["ai-memory", "archive", "purge", "--namespace", "n"][..],
            &["ai-memory", "store", "--title", "t", "--content", "c"][..],
            &["ai-memory", "sync-daemon", "--peers", "https://p"][..],
            &["ai-memory", "export"][..],
        ] {
            assert!(!uses_background_forensic_writer(&parse(argv)), "{argv:?}");
        }
    }

    /// #3354 review — the egress verbs are ONE definition, and the unsigned-
    /// ledger refusal reads it: an operator whose key dir is unwritable can
    /// always get their data OUT (and back IN via the remediation verbs),
    /// while the writers stay behind the posture.
    #[test]
    fn egress_and_remediation_verbs_are_never_ledger_writers_3354() {
        let parse = |argv: &[&str]| Cli::try_parse_from(argv).expect("argv parses").command;
        for argv in [
            &["ai-memory", "backup", "--to", "/nonexistent"][..],
            &["ai-memory", "export"][..],
            &["ai-memory", "export-forensic-bundle", "--memory-id", "m1"][..],
        ] {
            let cmd = parse(argv);
            assert!(is_egress_verb(&cmd), "{argv:?} is an egress verb");
            assert!(
                !ledger_writer(&cmd),
                "{argv:?} is never refused for a key it cannot mint"
            );
        }
        #[cfg(feature = "sal")]
        let migrate = Some(&["ai-memory", "migrate", "--from", "a", "--to", "b"][..]);
        #[cfg(not(feature = "sal"))]
        let migrate: Option<&[&str]> = None;
        let non_writers = [
            &["ai-memory", "restore", "--from", "/nonexistent", "--latest"][..],
            &["ai-memory", "stats"][..],
        ];
        for argv in non_writers.into_iter().chain(migrate) {
            let cmd = parse(argv);
            assert!(!is_egress_verb(&cmd), "{argv:?} is not egress");
            assert!(
                !ledger_writer(&cmd),
                "{argv:?} is remediation / read-only, never refused"
            );
        }
        // #10074 — the chain walk is read-only; the explicit mint writes.
        let walk = parse(&["ai-memory", "verify-signed-events-chain"]);
        assert!(!ledger_writer(&walk), "the chain walk is read-only");
        for argv in [
            &["ai-memory", "serve"][..],
            &["ai-memory", "capture-turn"][..],
            &[
                "ai-memory",
                "verify-signed-events-chain",
                "--mint-legacy-cutoff",
            ][..],
        ] {
            let cmd = parse(argv);
            assert!(
                ledger_writer(&cmd),
                "{argv:?} writes the ledger and stays behind the posture"
            );
            assert!(
                !is_key_provisioning_verb(&cmd),
                "{argv:?} is not provisioning: the boot ensure still runs for it (#3743)"
            );
        }
        // #3743 — exactly the two provisioning verbs skip the boot ensure;
        // their siblings under `identity` (which include the audited
        // `hub-cache`) do not.
        for argv in [
            &["ai-memory", "identity", "generate", "--agent-id", "ai:x"][..],
            &[
                "ai-memory",
                "identity",
                "import",
                "--agent-id",
                "ai:x",
                "--pub",
                "/p",
            ][..],
        ] {
            let cmd = parse(argv);
            assert!(
                is_key_provisioning_verb(&cmd),
                "{argv:?} IS the provisioning"
            );
        }
        for argv in [
            &["ai-memory", "identity", "list"][..],
            &["ai-memory", "identity", "export-pub", "--agent-id", "ai:x"][..],
        ] {
            let cmd = parse(argv);
            assert!(
                !is_key_provisioning_verb(&cmd),
                "{argv:?} is not provisioning (#3743)"
            );
        }
    }

    /// #9562, 3-agent vote (71472661) T-3 — every non-writer `wake-hub` argv
    /// skips the boot key setup; writers keep the ensure, provisioning verbs
    /// load only, and the other `ledger_writer`-false verbs keep the ensure
    /// (`verify-signed-events-chain` verifies with the ensured key, #9574).
    #[test]
    fn boot_key_setup_skips_only_non_writer_wake_hub_modes_9562() {
        let parse = |argv: &[&str]| Cli::try_parse_from(argv).expect("argv parses").command;
        let table: [(&[&str], BootKeySetup); 13] = [
            (&["ai-memory", "wake-hub", "--posture"], BootKeySetup::Skip),
            (
                &["ai-memory", "wake-hub", "--posture", "--json"],
                BootKeySetup::Skip,
            ),
            (
                &["ai-memory", "wake-hub", "--posture", "--require-admits"],
                BootKeySetup::Skip,
            ),
            (&["ai-memory", "wake-hub", "--health"], BootKeySetup::Skip),
            (
                &["ai-memory", "wake-hub", "--health", "--json"],
                BootKeySetup::Skip,
            ),
            (&["ai-memory", "wake-hub"], BootKeySetup::Skip),
            (&["ai-memory", "serve"], BootKeySetup::Ensure),
            (&["ai-memory", "capture-turn"], BootKeySetup::Ensure),
            (&["ai-memory", "stats"], BootKeySetup::Ensure),
            (
                &["ai-memory", "verify-signed-events-chain"],
                BootKeySetup::Ensure,
            ),
            (
                &["ai-memory", "identity", "generate", "--agent-id", "ai:x"],
                BootKeySetup::LoadOnly,
            ),
            // #10040 A-3: the row verifier reads the key dir as its anchor.
            (
                &["ai-memory", "audit", "verify-rows"],
                BootKeySetup::LoadOnly,
            ),
            (&["ai-memory", "audit", "verify"], BootKeySetup::Ensure),
        ];
        for (argv, want) in table {
            let cmd = parse(argv);
            assert_eq!(boot_key_setup(&cmd), want, "{argv:?}");
            if argv.ends_with(&["verify-rows"]) {
                assert!(!ledger_writer(&cmd), "{argv:?} writes no ledger row");
            }
            if want == BootKeySetup::Skip {
                assert!(!ledger_writer(&cmd), "{argv:?} skips only as a non-writer");
            }
        }
    }

    fn forensic_boot_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    const ISSUE_3647_BOOT_SECRET: &str = "ISSUE_3647_DEFAULT_BOOT_SECRET";

    /// Boot `init_forensic_audit` on a scratch audit directory, then emit one
    /// sentinel-bearing decision row and one watermark, and return every row
    /// the real JSONL holds (plus the raw text).
    fn boot_and_emit_3647(
        enabled: Option<bool>,
        redact_content: Option<bool>,
    ) -> (Vec<ai_memory::governance::audit::ForensicDecision>, String) {
        let _ = ai_memory::identity::test_key_dir::install();
        let tmp = tempfile::tempdir().expect("scratch audit directory");
        let app_config = config::AppConfig {
            audit: Some(config::AuditConfig {
                path: Some(tmp.path().join("audit.log").to_string_lossy().into_owned()),
                enabled,
                redact_content,
                ..Default::default()
            }),
            ..Default::default()
        };
        ai_memory::governance::audit::shutdown();
        // A non-writer, non-host boot (#3354 reconciliation): the key is
        // ENSURED in the installed test key dir, so the sink signs.
        init_forensic_audit(
            &app_config,
            false,
            false,
            BootKeySetup::Ensure,
            std::path::Path::new("does-not-exist-4199.db"),
        )
        .expect("forensic boot");
        assert!(
            ai_memory::governance::audit::is_enabled(),
            "the sink comes up on every boot (#1850 watermark lane)"
        );
        ai_memory::governance::audit::record_decision(
            "agent:3647",
            "refuse",
            "bash",
            "R3647",
            ai_memory::governance::audit::ForensicPayload::new()
                .commit("reason", ISSUE_3647_BOOT_SECRET),
        );
        ai_memory::governance::audit::record_audit_watermark(64, &"ab".repeat(32), Some("db3647"));
        ai_memory::governance::audit::shutdown();
        let mut body = String::new();
        for entry in std::fs::read_dir(tmp.path()).expect("directory") {
            let path = entry.expect("entry").path();
            if path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("forensic-"))
            {
                body.push_str(&std::fs::read_to_string(path).expect("JSONL"));
            }
        }
        let rows = body
            .lines()
            .map(|line| serde_json::from_str(line).expect("row"))
            .collect();
        (rows, body)
    }

    /// Conductor ruling on #3647: every boot, whatever `audit.enabled` says,
    /// writes the screened decision row next to the integrity row.
    #[test]
    fn issue_3647_every_boot_writes_screened_decision_rows_and_integrity_rows() {
        let _guard = forensic_boot_lock();
        for enabled in [None, Some(false), Some(true)] {
            let (rows, body) = boot_and_emit_3647(enabled, None);
            assert_screened_decision_then_watermark(&rows, &body);
        }
    }

    /// `redact_content = false` is ignored with a diagnostic; the decision row
    /// is still written, and still screened.
    #[test]
    fn issue_3647_plaintext_request_is_ignored_and_rows_stay_screened() {
        let _guard = forensic_boot_lock();
        assert!(warn_if_plaintext_retention_requested(
            &config::AuditConfig {
                redact_content: Some(false),
                ..Default::default()
            }
        ));
        assert!(!warn_if_plaintext_retention_requested(
            &config::AuditConfig::default()
        ));
        let (rows, body) = boot_and_emit_3647(Some(true), Some(false));
        assert_screened_decision_then_watermark(&rows, &body);
    }

    fn assert_screened_decision_then_watermark(
        rows: &[ai_memory::governance::audit::ForensicDecision],
        body: &str,
    ) {
        assert!(!body.contains(ISSUE_3647_BOOT_SECRET));
        assert_eq!(rows.len(), 2, "decision + watermark: {rows:?}");
        assert_eq!(rows[0].actor, "agent:3647");
        assert_eq!(rows[0].decision, "refuse");
        assert_eq!(rows[0].rule_id, "R3647");
        // Keyed when a daemon key resolves, withheld when unsigned; never text.
        let reason = rows[0].payload["reason"].as_str().expect("reason");
        assert!(
            reason == ai_memory::governance::audit::FORENSIC_COMMITMENT_WITHHELD
                || reason.starts_with(ai_memory::governance::audit::FORENSIC_COMMITMENT_PREFIX),
            "reason must be a commitment: {reason}"
        );
        assert_eq!(
            rows[1].kind,
            ai_memory::governance::audit::AUDIT_WATERMARK_KIND
        );
        assert_eq!(rows[1].payload["head_sequence"], 64);
        assert_eq!(rows[1].payload["db_id"], "db3647");
    }

    #[test]
    fn id_short_truncates() {
        assert_eq!(id_short("abcdefghijklmnop"), "abcdefgh");
    }

    #[test]
    fn id_short_short_input() {
        assert_eq!(id_short("abc"), "abc");
    }

    #[test]
    fn id_short_empty() {
        assert_eq!(id_short(""), "");
    }

    #[test]
    fn human_age_just_now() {
        let now = chrono::Utc::now().to_rfc3339();
        assert_eq!(human_age(&now), "just now");
    }

    #[test]
    fn human_age_minutes() {
        let past = (chrono::Utc::now() - chrono::Duration::minutes(5)).to_rfc3339();
        let age = human_age(&past);
        assert!(age.contains("m ago"), "got: {age}");
    }

    #[test]
    fn human_age_hours() {
        let past = (chrono::Utc::now() - chrono::Duration::hours(3)).to_rfc3339();
        let age = human_age(&past);
        assert!(age.contains("h ago"), "got: {age}");
    }

    #[test]
    fn human_age_days() {
        let past = (chrono::Utc::now() - chrono::Duration::days(5)).to_rfc3339();
        let age = human_age(&past);
        assert!(age.contains("d ago"), "got: {age}");
    }

    #[test]
    fn human_age_invalid_returns_input() {
        assert_eq!(human_age("not-a-date"), "not-a-date");
    }

    #[test]
    fn auto_namespace_returns_nonempty() {
        let ns = ai_memory::cli::helpers::auto_namespace();
        assert_ne!(ns, "");
    }

    // Issue #358: parser must accept inline trailing comments after a
    // fingerprint, in addition to the existing full-line `#` comment skip.
    #[tokio::test]
    async fn fingerprint_allowlist_tolerates_trailing_comments() {
        let fp_a = "a".repeat(64);
        let fp_b = "b".repeat(64);
        let fp_c = format!("{}:{}", "c".repeat(32), "c".repeat(32));
        let body = format!(
            "# authorised mTLS peers\n\
             {fp_a}  # node-1\n\
             \n\
             sha256:{fp_b}\t# node-2 with tab\n\
             {fp_c}\n"
        );
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        std::fs::write(tmp.path(), body).unwrap();
        let set = tls::load_fingerprint_allowlist(tmp.path()).await.unwrap();
        assert_eq!(set.len(), 3, "expected 3 fingerprints, got {}", set.len());
        assert!(set.contains(&[0xaa; 32]));
        assert!(set.contains(&[0xbb; 32]));
        assert!(set.contains(&[0xcc; 32]));
    }

    /// FUPC — `init_forensic_audit` resolves the audit dir (here pinned
    /// to a temp path via `AI_MEMORY_AUDIT_DIR`), loads the (absent)
    /// daemon signing key, and brings the sink up. A missing key is a
    /// non-fatal unsigned-rows posture, never a panic. Exercises the
    /// happy path through `resolve_audit_path` → `dir.parent()` →
    /// `governance::audit::init`.
    #[test]
    fn init_forensic_audit_with_temp_dir_does_not_panic() {
        let _guard = forensic_boot_lock();
        let _ = ai_memory::identity::test_key_dir::install();
        // Scratch under the repo's gitignored .local-runs/ per the
        // project no-/tmp HARD RULE.
        let root = std::env::current_dir()
            .unwrap_or_else(|_| std::path::PathBuf::from("."))
            .join(".local-runs")
            .join("main-init-forensic-audit");
        std::fs::create_dir_all(&root).ok();
        let tmp = tempfile::tempdir_in(&root).expect("tempdir under .local-runs");
        let prev = std::env::var("AI_MEMORY_AUDIT_DIR").ok();
        // SAFETY: single-threaded test process; env set/restore is local.
        unsafe { std::env::set_var("AI_MEMORY_AUDIT_DIR", tmp.path()) };

        let app_config = config::AppConfig::default();
        // Must not panic and must leave the process bootable (unsigned).
        init_forensic_audit(
            &app_config,
            false,
            false,
            BootKeySetup::Ensure,
            std::path::Path::new("does-not-exist-4199.db"),
        )
        .expect("init");

        match prev {
            Some(v) => unsafe { std::env::set_var("AI_MEMORY_AUDIT_DIR", v) },
            None => unsafe { std::env::remove_var("AI_MEMORY_AUDIT_DIR") },
        }
    }

    #[tokio::test]
    async fn fingerprint_allowlist_rejects_embedded_whitespace() {
        // Ultrareview #338 strictness preserved — whitespace before the
        // `#` is fine (gets trimmed), but whitespace inside the hex run
        // still errors so soft-wrap copy-paste artefacts are caught.
        let body = format!("{} {}\n", "a".repeat(32), "a".repeat(32));
        let tmp = crate::test_tmp_retain::SidecarTempFile::new().unwrap();
        std::fs::write(tmp.path(), body).unwrap();
        let err = tls::load_fingerprint_allowlist(tmp.path())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("unexpected character"),
            "expected strict char-set error, got: {err}"
        );
    }
}

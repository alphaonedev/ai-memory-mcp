// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Startup environment, write-command classification, and tracing initialization extracted from `src/daemon_runtime.rs`.

use anyhow::Result;

use crate::config::AppConfig;

use super::cli_command::{Cli, Command};
use super::tls_posture::passphrase_from_file;

/// Returns true if `cmd` is a write-class subcommand. The post-run WAL
/// checkpoint in [`super::run`] runs only when this returns `true`.
#[must_use]
pub fn is_write_command(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Store(_)
            | Command::Update(_)
            | Command::Delete(_)
            | Command::Promote(_)
            | Command::Forget(_)
            | Command::Link(_)
            | Command::Consolidate(_)
            | Command::Resolve(_)
            | Command::Sync(_)
            | Command::SyncDaemon(_)
            | Command::Import(_)
            | Command::AutoConsolidate(_)
            | Command::Gc
            | Command::Atomise(_)
            // v0.7.0 Cluster E API-2 (issue #767) — register / export /
            // promote write to the `skills` and `signed_events` tables.
            // List / get / resource / compose are read-only but classify
            // the whole verb family as write-class so the post-run WAL
            // checkpoint keeps the long-lived sqlite file from growing
            // unbounded under register-heavy workloads.
            | Command::Skill(_)
            // v0.7.0 Batman Mode (issue #800) — `namespace set-standard`
            // and `clear-standard` write to `namespace_meta`. The
            // `get-standard` and `batman-policy` verbs are read-only
            // but we classify the whole family as write-class so the
            // post-run WAL checkpoint runs.
            | Command::Namespace(_)
            // v1.0.0 #2402 — `quarantine release` writes `memories` +
            // `signed_events`. `quarantine list` is read-only, but the whole
            // verb family is classified write-class so the post-run WAL
            // checkpoint runs (same convention as `Skill` / `Namespace`).
            | Command::Quarantine(_)
            // v0.7.0 #1095 — `ai-memory share` copies a row into the
            // recipient agent's `_shared/<from>→<to>/` namespace, so
            // it must trip the post-run WAL checkpoint.
            | Command::Share(_)
            // v0.7.0 ARCH-3 / FX-C3 (batch2) — write-class verbs in
            // the new parity batch. The reads (list-subscriptions /
            // subscription-replay / subscription-dlq-list / inbox /
            // kg-timeline / entity-get-by-alias / dependents-of-
            // invalidated / reflection-origin / quota-status) are
            // omitted from this list.
            | Command::Reflect(_)
            | Command::Subscribe(_)
            | Command::Unsubscribe(_)
            | Command::Notify(_)
            | Command::A2a(_)
            | Command::ReSeal(_)
            // v1.0.0 #3587 U4 — `capture-turn` writes `memories` +
            // `transcript_line_dedup` + `signed_events`, so it trips the
            // post-run WAL checkpoint.
            | Command::CaptureTurn(_)
            | Command::IngestMultistep(_)
            | Command::KgInvalidate(_)
            | Command::EntityRegister(_)
            // v1.0.0 #3322 (#3266 MVG) — `swarm-rewind` writes `memories`
            // (lifecycle taint), `routines` (freeze), and `signed_events`
            // (the rewind attestation), so it is write-class.
            | Command::SwarmRewind(_)
    )
}

/// Apply the configured `anonymize_default` to the process-private fallback
/// slot without mutating the process environment (#10749). When `EffectivePolicy`
/// is installed at boot, [`crate::identity::anonymize_default_enabled`] reads
/// directly from the immutable policy; for direct library / test callers that
/// invoke this helper without `EffectivePolicy`, the env var still wins over
/// the config flag.
pub fn apply_anonymize_default(app_config: &AppConfig) {
    let from_cfg = app_config
        .identity
        .as_ref()
        .is_some_and(|i| i.anonymize_default);
    crate::identity::set_config_anonymize_default(from_cfg);
}

/// #1889 — apply ALL process-environment mutation that daemon startup requires,
/// synchronously, on the single main thread BEFORE the tokio runtime (and its
/// worker threads) exist.
///
/// `std::env::set_var` mutating the process environment while another thread may
/// call `getenv` is a data race — undefined behaviour in glibc, and `unsafe` in
/// edition 2024. A multi-threaded `#[tokio::main]` runtime spawns its worker
/// threads BEFORE the async `main` body runs, so performing this seeding inside
/// [`super::run`] / any async context violated the stated "single-threaded startup"
/// SAFETY invariant. Hoisting it into this synchronous pre-runtime shim makes
/// that invariant actually hold.
///
/// Covers: (1) the `--db-passphrase-file` seed into process-private
/// [`crate::storage::set_db_passphrase`] (honoured by `apply_sqlcipher_key`
/// under `--features sqlcipher`; never re-published to the environment —
/// #3213), and (2) the `anonymize_default` → `AI_MEMORY_ANONYMIZE` seeding.
///
/// # Errors
///
/// Propagates a passphrase-file read / permission / empty-content error from
/// [`passphrase_from_file`], or a double-seed of the process-private
/// passphrase.
pub fn apply_startup_env(cli: &Cli, app_config: &AppConfig) -> Result<()> {
    // v0.6.0.0 / #3213: read the SQLCipher passphrase from a file into
    // process-private state. Do NOT `set_var` — that is the #2905 env-leak
    // class (`audit_pubkey` is threaded as an explicit parameter for the
    // same reason) and every subsequently spawned child would inherit it.
    if let Some(path) = &cli.db_passphrase_file {
        let passphrase = passphrase_from_file(path)?;
        crate::storage::set_db_passphrase(passphrase)?;
    }
    // Wave-2 B3 — seed `[encryption].at_rest` into the process-wide
    // content-encryption gate without exporting the env (#2905 / #3213).
    crate::encryption::set_config_at_rest(
        app_config.encryption.as_ref().and_then(|e| e.at_rest) == Some(true),
    );
    // #10521 Phase 1 — parse & seed `[tls].profile` (fail-closed on typo) and
    // validate any `AI_MEMORY_TLS_PROFILE` env override before binding sockets.
    let seeded_tls_profile = match app_config.tls.as_ref().and_then(|t| t.profile.as_deref()) {
        Some(raw) => Some(crate::tls::TlsProfile::parse(raw)?),
        None => None,
    };
    crate::tls::set_config_tls_profile(seeded_tls_profile);
    let _ = crate::tls::resolve_tls_profile()?;
    apply_anonymize_default(app_config);
    Ok(())
}

/// v1.0.0 #2908 — does `cmd` dispatch to a body that installs the console
/// tracing subscriber ([`init_tracing`])?
///
/// These are exactly the long-running console commands whose `tracing` output
/// is the operator's primary channel. Every other subcommand renders through
/// `CliOutput` and deliberately installs NO subscriber (see the COVERAGE NOTE
/// in `src/main.rs`), so arming one for them would change their captured
/// stdout/stderr — which is why the boot-time install is scoped rather than
/// unconditional.
#[must_use]
pub(super) fn command_installs_console_subscriber(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Serve(_)
            | Command::Curator(_)
            | Command::Watch(_)
            | Command::WakeHub(_)
            | Command::WakeListen(_)
    )
}

/// v1.0.0 #2908 — arm the console subscriber for the boot posture reports.
///
/// Idempotent by construction: [`init_tracing`] uses `try_init`, so this is a
/// no-op when `main`'s `init_file_logging` already installed a subscriber, and
/// the later in-body `init_tracing()` call is a no-op after this one.
pub(super) fn install_boot_console_subscriber(cmd: &Command) {
    if command_installs_console_subscriber(cmd) {
        init_tracing();
    }
}

/// Init the tracing subscriber for the HTTP daemon. Idempotent at the
/// `tracing-subscriber` level — repeated calls log a warning and no-op
/// rather than panic. Split out from `serve()` so test code can opt out.
pub(super) fn init_tracing() {
    // v1.0.0 #3436 — through the shared console funnel, which pins the
    // writer to STDERR. This builder previously omitted `.with_writer`,
    // and the `tracing_subscriber` default is STDOUT, so `ai-memory serve`
    // wrote ANSI-coloured log lines onto the stream a caller pipes into
    // `jq` or a log shipper. The writer is not a parameter of the funnel,
    // so this call site cannot reintroduce the bug.
    crate::logging::init_console_tracing(&["tower_http=info"]);
}

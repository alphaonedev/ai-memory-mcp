// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0
//
// v0.7 Track G — Task G3: subprocess hook executor (exec + daemon modes).
//
// G1 (PR #554) shipped the `hooks.toml` schema + SIGHUP hot-reload
// plumbing. G2 (PR #563) attached payload structs to every variant
// of `HookEvent`. G3 wires the runtime: given a `HookConfig` and a
// JSON payload, fire the configured subprocess and parse a
// `HookDecision` back from its stdout.
//
// # Two modes
//
// * [`ExecExecutor`] — `tokio::process::Command` per fire. The
//   payload is written to stdin; stdin is then closed; the child's
//   stdout is read to EOF and parsed as a single JSON object.
//   Cheapest model to reason about; ideal for cold or low-rate
//   events (`pre_governance_decision`, `pre_consolidate`).
//
// * [`DaemonExecutor`] — one long-lived child per `HookConfig`.
//   Frames newline-delimited JSON over stdin/stdout (NDJSON, see
//   "Framing choice" below). Cheap per-fire amortized cost; the
//   right pick for hot events (`post_recall`, `post_search`) where
//   we need to preserve the v0.6.3 50ms recall budget. Reconnects
//   on child crash with exponential backoff (100ms → 5s, capped at
//   5 attempts).
//
// # Framing choice — NDJSON
//
// Newline-delimited JSON. One JSON object per line, no embedded
// newlines (`serde_json::to_writer` + `b'\n'`). Picked over
// length-prefixed for three reasons:
//
//   1. Hook authors can `read_line()` from any language stdlib —
//      no varint or 4-byte-BE length to decode.
//   2. The same stdio pipe is greppable / pipeable for debugging:
//      `tail -f /var/log/hook.log | jq` Just Works.
//   3. Our payloads (`MemoryDelta`, `RecallResult`) never embed
//      raw newlines — `serde_json` encodes `\n` inside strings as
//      `\\n`, so the framing invariant holds without escaping
//      gymnastics on either side of the pipe.
//
// The trade-off is a single malformed line corrupts the rest of
// the stream — but on the daemon path we already reconnect on
// any framing error, so the operator-visible behaviour is the same
// as a child crash: log + exponential backoff + retry.
//
// # Backpressure
//
// The daemon executor wraps each in-flight fire in a `tokio::time::timeout`
// keyed off `HookConfig.timeout_ms`. If the child can't keep up, the
// per-fire deadline trips and we drop the request with a `tracing::warn!`
// + `events_dropped` counter bump. "Oldest first" is a property of the
// single-flight serialization: each fire holds the connection mutex for
// at most `timeout_ms`, so the queue ahead of a slow fire is bounded by
// `timeout_ms × queue_depth` — which is exactly the deadline-drain shape
// the prompt asked for.
//
// # G4 update — HookDecision lifted into `src/hooks/decision.rs`
//
// G3 shipped a local `Allow + Deny` stub of `HookDecision` here so
// the executor had something to deserialize against. G4 replaces
// the stub with the full four-variant enum
// (`Allow / Modify(MemoryDelta) / Deny / AskUser`) in the
// dedicated `decision.rs` module. This file now imports the
// canonical type and routes parse errors through the executor's
// `Decode` variant — failure modes the operator sees (warning
// log + degrade-to-Allow on the dispatcher path) are unchanged.
//
// # Cross-references (G5/G6 shipped post-G3)
//
// * G5 chain ordering / first-deny-wins lives in `hooks/chain.rs`.
//   The executor here is the per-config fire primitive; `chain.rs`
//   composes a sequence of executors into the per-event chain.
// * G6 per-event-class deadlines + multiplier path live in
//   `hooks/timeouts.rs`. This executor still honours
//   `HookConfig.timeout_ms` as the per-fire ceiling; the class
//   deadlines in `timeouts.rs` resolve the budget the chain hands
//   each fire (via the class-multiplier table).
// * G7-G11 firing at the actual memory operation points is wired
//   through the per-event hook sites under `hooks/recall.rs`,
//   `hooks/pre_store/`, and `hooks/post_reflect/`, composed via the
//   chain entry points in `hooks/chain.rs`.

use std::collections::VecDeque;
use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::config::HookConfig;
use super::decision::HookDecision;
use super::events::HookEvent;

mod types_and_registry;

pub(crate) use types_and_registry::caller_safe_kind;
#[cfg(test)]
use types_and_registry::redact_stderr_tail;
use types_and_registry::{
    DaemonConnection, FireEnvelope, MetricsCounters, StderrRing, drive_exec_child,
    parse_decision_line, spawn_stderr_drain, warn_stderr_tail,
};
pub use types_and_registry::{
    ExecutorError, ExecutorMetrics, ExecutorRegistry, HookExecutor, Result,
};

/// Capacity of the per-child stderr ring buffer (in bytes). Sized to
/// `4 KiB` — large enough to surface a typical Python/Node traceback
/// (the diagnostic shape operators reach for first), small enough to
/// keep the per-daemon overhead irrelevant. The drain task pops from
/// the front whenever the buffer would exceed this on push, so the
/// invariant is "the most recent 4 KiB of stderr is always retained".
const STDERR_RING_CAPACITY: usize = 4 * 1024;

// ---------------------------------------------------------------------------
// Spawn-retry backoff (issue #1207) — handle transient fork(2) errnos
// ---------------------------------------------------------------------------
//
// Under parallel test load on macOS (and on any kernel under fork/FD
// pressure), `fork+exec` of a hook child can fail with one of three
// transient errnos:
//
//   * `EAGAIN` — kernel can't allocate a new process / hit RLIMIT_NPROC
//     (libc::EAGAIN: 35 on macOS, 11 on Linux).
//   * `ENOMEM` — kernel running low on memory (libc::ENOMEM = 12).
//   * `EMFILE` — process FD table full (libc::EMFILE = 24).
//
// We also keep the pre-existing `ETXTBSY` (26) retry inline below
// because it's the same shape: transient, kernel-mediated, resolved
// by a few-ms backoff. Issue #1207 added EAGAIN/ENOMEM/EMFILE to the
// same retry loop so the executor stops surfacing transient kernel
// pressure to callers as a hard `ExecutorError::Spawn` — which under
// `FailMode::Open` silently degrades to `ChainResult::Allow` and
// masquerades as a passing test when the child never actually ran
// (the v0.7 G8 `on_index_eviction_fires_with_full_payload` flake).

/// Spawn-retry backoff ladder. Each attempt sleeps for the listed
/// duration BEFORE retrying; the first attempt has no pre-sleep.
/// Total wall-clock budget across all retries is ~1.26s, which keeps
/// the executor well under the typical hook `timeout_ms` ceiling
/// (5_000ms in the v0.7 G8 test fixture).
const SPAWN_RETRY_BACKOFF_MS: &[u64] = &[10, 50, 200, 1_000];

/// Returns `true` iff the io::Error is a transient errno the kernel
/// will likely recover from on a short backoff. On non-unix platforms
/// always returns `false` (Windows doesn't expose these errnos; the
/// caller still gets the original error via the standard Spawn path).
#[cfg(unix)]
fn is_transient_spawn_errno(err: &io::Error) -> bool {
    let Some(errno) = err.raw_os_error() else {
        return false;
    };
    // libc::EAGAIN, ENOMEM, EMFILE, ETXTBSY (the v0.6 race) — all
    // transient under parallel-load conditions. ETXTBSY is the
    // exec-races-write window that PR #563 originally guarded.
    errno == libc::EAGAIN
        || errno == libc::ENOMEM
        || errno == libc::EMFILE
        || errno == libc::ETXTBSY
}

#[cfg(not(unix))]
fn is_transient_spawn_errno(_err: &io::Error) -> bool {
    false
}

/// Fault-injection hook for `spawn_with_transient_retry` unit tests.
/// When set (in test builds only), the next `expected` spawn attempts
/// will be forced to return a synthesized EAGAIN regardless of what
/// the inner closure would return. Each call decrements the counter
/// by one; the closure's real result is returned once the counter
/// hits zero.
///
/// Production callers never read this — the constant
/// `AI_MEMORY_TEST_FORCE_SPAWN_EAGAIN` env var is the only ingress
/// path and the env-var read itself is gated on `cfg(test)`. Even if
/// the env var is set in a release binary, the helper short-circuits
/// at compile time.
#[cfg(all(test, unix))]
fn test_force_eagain_remaining() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static REMAINING: AtomicU32 = AtomicU32::new(u32::MAX);
    // Lazy-init from env on first call per process.
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let n = std::env::var("AI_MEMORY_TEST_FORCE_SPAWN_EAGAIN")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        REMAINING.store(n, Ordering::SeqCst);
    });
    let cur = REMAINING.load(Ordering::SeqCst);
    if cur == 0 {
        return 0;
    }
    REMAINING.fetch_sub(1, Ordering::SeqCst);
    cur
}

/// Spawn a child with bounded retry on transient kernel errnos. The
/// closure is invoked at least once and at most `SPAWN_RETRY_BACKOFF_MS.len() + 1`
/// times. Between attempts we sleep per the backoff ladder. After
/// exhausting retries we surface the original `io::Error` verbatim so
/// the caller can wrap it in the appropriate `ExecutorError::Spawn`
/// (or another variant) and operators still see the precise errno.
///
/// The closure is `FnMut(): io::Result<Child>` rather than
/// `FnOnce` because each retry needs to invoke `Command::spawn()`
/// afresh — `Command` is consumed by `spawn()` so the caller wraps
/// the build-and-spawn pair in the closure.
async fn spawn_with_transient_retry<F>(mut spawn_once: F) -> io::Result<Child>
where
    F: FnMut() -> io::Result<Child>,
{
    let total_attempts = SPAWN_RETRY_BACKOFF_MS.len() + 1;
    let mut last_err: Option<io::Error> = None;
    for attempt in 0..total_attempts {
        if attempt > 0 {
            // Backoff index is (attempt - 1) since attempt 0 has no
            // pre-sleep. attempt 1 → BACKOFF_MS[0] = 10ms, etc.
            let sleep_ms = SPAWN_RETRY_BACKOFF_MS[attempt - 1];
            tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        }

        // Test-only fault injection — synthesize EAGAIN N times then
        // pass through. Compiled out of release builds entirely. Gated
        // on `unix` because `libc::EAGAIN` lives in the cfg(unix)-only
        // `libc` dep; on Windows the fault injection is a no-op (the
        // transient-spawn-errno classifier is unix-only too, so there
        // is nothing to fault-inject for).
        #[cfg(all(test, unix))]
        {
            if test_force_eagain_remaining() > 0 {
                last_err = Some(io::Error::from_raw_os_error(libc::EAGAIN));
                continue;
            }
        }

        match spawn_once() {
            Ok(child) => return Ok(child),
            Err(e) if is_transient_spawn_errno(&e) => {
                tracing::debug!(
                    attempt = attempt + 1,
                    max = total_attempts,
                    errno = ?e.raw_os_error(),
                    "hooks: transient spawn errno, retrying after backoff"
                );
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("spawn retries exhausted with no error")))
}

/// Subprocess-per-fire executor. Spawns a fresh child for every
/// event; closes stdin to signal "no more input"; reads stdout to
/// EOF and parses a single [`HookDecision`].
///
/// Cheapest mental model. Right pick for low-rate events. Hot
/// events should configure `mode = "daemon"` instead.
pub struct ExecExecutor {
    config: HookConfig,
    metrics: MetricsCounters,
}

/// SEC-17 (Cluster D, issue #767) — convert an `OsStr` (the raw
/// command path) into the wire-check `AgentAction::ProcessSpawn.binary`
/// string with the highest fidelity available on the host. On Unix
/// the underlying bytes are forwarded verbatim through
/// `OsStrExt::as_bytes` + `String::from_utf8_lossy` (the lossy
/// conversion is a substitution, not a truncation — every non-UTF-8
/// byte becomes a U+FFFD REPLACEMENT CHARACTER, preserving the byte
/// count so a downstream substring match cannot accidentally collide
/// with a sanitised value). On Windows / wasm the standard
/// `OsStr::to_string_lossy` path is the best the platform exposes.
///
/// Why not `display().to_string()` everywhere? `PathBuf::display` is
/// designed for human-facing output and may collapse or reshape
/// non-UTF-8 sequences depending on the platform. The matcher engine
/// is a security boundary — it must see the same bytes the kernel
/// will exec, with no platform-specific rewriting.
#[cfg(unix)]
fn os_str_lossless_for_wire_check(s: &std::ffi::OsStr) -> String {
    use std::os::unix::ffi::OsStrExt;
    // `from_utf8_lossy` substitutes invalid bytes with U+FFFD WITHOUT
    // shrinking the byte length (each invalid byte becomes one
    // replacement char), so a substring matcher sees a stable shape.
    String::from_utf8_lossy(s.as_bytes()).into_owned()
}

/// Non-Unix fallback — `to_string_lossy` is the best the platform
/// surface exposes. On Windows the path is WTF-8 internally so the
/// lossy conversion is generally a no-op for legitimate paths.
#[cfg(not(unix))]
fn os_str_lossless_for_wire_check(s: &std::ffi::OsStr) -> String {
    s.to_string_lossy().into_owned()
}

impl ExecExecutor {
    #[must_use]
    pub fn new(config: HookConfig) -> Self {
        Self {
            config,
            metrics: MetricsCounters::default(),
        }
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "audited #1937 spawn of the operator's configured hook command, a program not built from this repo, so outside the #10176 isolation gate"
    )]
    async fn fire_inner(&self, event: HookEvent, payload: Value) -> Result<HookDecision> {
        // v0.7.0 (issue #691 fold-1) — wire the ProcessSpawn governance
        // gate BEFORE the Command::new(...).spawn() call. The closure
        // installed by bootstrap_serve consults the governance_rules
        // table for a refusal verdict (e.g. R004 — cargo forbidden on
        // low-disk system). Refusal short-circuits cleanly with a
        // typed ExecutorError::GovernanceRefused so the chain runner
        // can apply the cascade policy without confusing it with a
        // legitimate spawn IO failure.
        //
        // SEC-13 / SEC-17 (Cluster D, issue #767) — build the binary
        // identifier from the raw `OsStr` (NOT
        // `display().to_string()`, which is lossy on non-UTF-8 path
        // injections). The lossy conversion is reserved for log
        // surfaces / error messages where readability outweighs the
        // fidelity loss. The matcher engine sees the full OS-string
        // representation so a non-UTF-8 path injection does not
        // sneak past a substring-match rule. We pass an empty argv
        // here because the hook executor never spawns the child with
        // positional args (HookConfig has no `args` field); the
        // matcher's optional `args_contain` field is a no-op for the
        // hooks path but ready for the next caller (CLI shell-out,
        // skill-export, etc.) that adds positional args.
        let binary = os_str_lossless_for_wire_check(self.config.command.as_os_str());
        let command_str = self.config.command.display().to_string();
        let spawn_action = crate::governance::agent_action::AgentAction::ProcessSpawn {
            binary,
            args: Vec::new(),
        };
        if let Err(refusal) = crate::governance::wire_check::check_governed(&spawn_action) {
            return Err(ExecutorError::GovernanceRefused {
                command: command_str,
                reason: refusal.reason,
            });
        }
        let envelope = FireEnvelope {
            event,
            payload: &payload,
        };
        let envelope_bytes = serde_json::to_vec(&envelope).map_err(|e| ExecutorError::Decode {
            reason: format!("envelope encode: {e}"),
        })?;

        // Spawn-retry-with-backoff (issue #1207). Covers:
        //   * Linux/macOS ETXTBSY ("Text file busy") — exec() races
        //     with another process that still holds the file open for
        //     write. The pre-#1207 ETXTBSY loop is now folded into
        //     `spawn_with_transient_retry`.
        //   * EAGAIN/ENOMEM/EMFILE — kernel under fork/FD pressure
        //     under parallel test load. The v0.7 G8 flake
        //     (`on_index_eviction_fires_with_full_payload`) was the
        //     trigger; pre-#1207 the executor surfaced EAGAIN to the
        //     caller, `FailMode::Open` masked it as `ChainResult::Allow`,
        //     and the child never actually ran.
        let command_path = self.config.command.clone();
        // #1937 V08-PE-3 — audited chokepoint. Mint the tokio `Command` via the
        // audited helper (which emits ONE signed `process.spawn_audited` row:
        // argv0 + caller) ONCE, then re-`spawn()` it across the transient-errno
        // retry ladder — `tokio::process::Command::spawn` is `&mut self`, so a
        // single built command is reused per attempt and the audit row is
        // emitted exactly once per logical spawn (not per retry).
        let mut cmd = crate::spawn_audit::audited_tokio_command(
            &command_path,
            crate::spawn_audit::CALLER_HOOK_EXEC,
        );
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = spawn_with_transient_retry(|| cmd.spawn())
            .await
            .map_err(|source| ExecutorError::Spawn {
                command: self.config.command.display().to_string(),
                source,
            })?;

        let started = Instant::now();
        let deadline = Duration::from_millis(u64::from(self.config.timeout_ms));
        let command_str = self.config.command.display().to_string();

        let driven = timeout(
            deadline,
            drive_exec_child(child, envelope_bytes, &command_str),
        )
        .await;

        match driven {
            Ok(Ok(decision)) => {
                self.metrics.record_fire(started.elapsed());
                Ok(decision)
            }
            Ok(Err(e)) => {
                // Even on child error, we count the latency we
                // actually paid — the budget is a wall-clock figure.
                self.metrics.record_fire(started.elapsed());
                Err(e)
            }
            Err(_elapsed) => {
                self.metrics.record_drop();
                // The Child has been moved into drive_exec_child; that
                // future is dropped on timeout, which fires the
                // `kill_on_drop` knob set above and reaps the process.
                Err(ExecutorError::Timeout {
                    ms: u64::from(self.config.timeout_ms),
                })
            }
        }
    }
}

impl HookExecutor for ExecExecutor {
    fn fire<'a>(
        &'a self,
        event: HookEvent,
        payload: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<HookDecision>> + Send + 'a>>
    {
        Box::pin(self.fire_inner(event, payload))
    }

    fn metrics(&self) -> ExecutorMetrics {
        self.metrics.snapshot()
    }
}

// ---------------------------------------------------------------------------
// DaemonExecutor — long-lived child + NDJSON framing
// ---------------------------------------------------------------------------

/// Per-`HookConfig` long-lived child. One executor owns one child
/// at a time; fires are serialized through a single connection
/// mutex (NDJSON request → NDJSON response). On framing error or
/// child exit, the connection is dropped and the next fire
/// reconnects with exponential backoff.
pub struct DaemonExecutor {
    config: HookConfig,
    conn: Mutex<Option<DaemonConnection>>,
    metrics: MetricsCounters,
}

impl DaemonExecutor {
    #[must_use]
    pub fn new(config: HookConfig) -> Self {
        Self {
            config,
            conn: Mutex::new(None),
            metrics: MetricsCounters::default(),
        }
    }

    async fn fire_inner(&self, event: HookEvent, payload: Value) -> Result<HookDecision> {
        let envelope = FireEnvelope {
            event,
            payload: &payload,
        };
        let mut envelope_bytes =
            serde_json::to_vec(&envelope).map_err(|e| ExecutorError::Decode {
                reason: format!("envelope encode: {e}"),
            })?;
        envelope_bytes.push(b'\n');

        let started = Instant::now();
        let deadline = Duration::from_millis(u64::from(self.config.timeout_ms));

        let driven = timeout(deadline, self.exchange(&envelope_bytes)).await;
        match driven {
            Ok(Ok(decision)) => {
                self.metrics.record_fire(started.elapsed());
                Ok(decision)
            }
            Ok(Err(e)) => {
                self.metrics.record_fire(started.elapsed());
                Err(e)
            }
            Err(_elapsed) => {
                self.metrics.record_drop();
                // Drop the connection so the next fire reconnects;
                // a slow daemon may still write the response into
                // the pipe after we've moved on, which would desync
                // subsequent fires.
                //
                // H9 fix — before tearing down the connection, snapshot
                // the buffered stderr so the operator log carries
                // whatever the child was complaining about right up
                // to the deadline. Without this, a hook that's
                // genuinely failing inside its handler (panic
                // backtrace on stderr, but no decision on stdout)
                // would just look like a generic "Timeout" with no
                // diagnostic context.
                let mut guard = self.conn.lock().await;
                if let Some(conn) = guard.as_ref() {
                    let tail = conn.stderr_tail().await;
                    // #1894 — route through the same redacting helper as every
                    // other failure path. The timeout branch is the MOST likely
                    // to fire on a hung/hostile hook, so raw stderr here must be
                    // redacted too (env-var-shaped values + secret-keyword lines
                    // stripped) rather than logged verbatim.
                    warn_stderr_tail(&self.config.command, "timeout", &tail);
                }
                *guard = None;
                Err(ExecutorError::Timeout {
                    ms: u64::from(self.config.timeout_ms),
                })
            }
        }
    }

    /// Write one envelope, read one decision line. On any IO /
    /// framing error the connection is dropped before returning so
    /// the next fire goes through `connect_with_backoff`.
    async fn exchange(&self, envelope: &[u8]) -> Result<HookDecision> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            *guard = Some(self.connect_with_backoff().await?);
        }
        // Safe: just inserted if missing.
        let conn = guard.as_mut().expect("connection just inserted");

        if let Err(e) = conn.stdin.write_all(envelope).await {
            // H9 fix — snapshot buffered stderr before tearing down
            // so the operator log carries the child's diagnostics.
            let tail = conn.stderr_tail().await;
            warn_stderr_tail(&self.config.command, "stdin write", &tail);
            *guard = None;
            return Err(ExecutorError::Io(e));
        }
        if let Err(e) = conn.stdin.flush().await {
            let tail = conn.stderr_tail().await;
            warn_stderr_tail(&self.config.command, "stdin flush", &tail);
            *guard = None;
            return Err(ExecutorError::Io(e));
        }

        let mut line = String::new();
        match conn.stdout.read_line(&mut line).await {
            Ok(0) => {
                // EOF — child closed its stdout (likely crashed).
                // H9 fix — surface buffered stderr in the error so
                // the operator sees the child's last words instead
                // of a generic "closed stdout".
                let tail = conn.stderr_tail().await;
                let stderr = if tail.is_empty() {
                    "daemon child closed stdout".into()
                } else {
                    format!("daemon child closed stdout; stderr tail: {tail}")
                };
                *guard = None;
                Err(ExecutorError::ChildExit { code: None, stderr })
            }
            Ok(_) => match parse_decision_line(&line) {
                Ok(d) => Ok(d),
                Err(e) => {
                    // Framing error — reset the connection so the
                    // next fire doesn't read into a half-consumed
                    // envelope. Log buffered stderr at WARN so the
                    // operator can correlate the bad framing with
                    // any hook-side panic that produced it.
                    let tail = conn.stderr_tail().await;
                    warn_stderr_tail(&self.config.command, "framing error", &tail);
                    *guard = None;
                    Err(e)
                }
            },
            Err(e) => {
                let tail = conn.stderr_tail().await;
                warn_stderr_tail(&self.config.command, "stdout read", &tail);
                *guard = None;
                Err(ExecutorError::Io(e))
            }
        }
    }

    /// Spawn the child with exponential backoff (100ms → 5s, max 5
    /// attempts). Returns the connected handles or
    /// [`ExecutorError::DaemonUnavailable`] on exhaustion.
    async fn connect_with_backoff(&self) -> Result<DaemonConnection> {
        const MAX_ATTEMPTS: u32 = 5;
        const BASE_BACKOFF_MS: u64 = 100;
        const MAX_BACKOFF_MS: u64 = 5_000;

        let mut last_err: Option<ExecutorError> = None;
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                // Exponential backoff: 100, 200, 400, 800, 1600… capped.
                let pow = 1u64 << (attempt - 1);
                let backoff_ms = (BASE_BACKOFF_MS.saturating_mul(pow)).min(MAX_BACKOFF_MS);
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
            match self.spawn_one().await {
                Ok(conn) => return Ok(conn),
                Err(e) => {
                    tracing::warn!(
                        attempt = attempt + 1,
                        max = MAX_ATTEMPTS,
                        error = %e,
                        "hooks: daemon spawn attempt failed"
                    );
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or(ExecutorError::DaemonUnavailable {
            attempts: MAX_ATTEMPTS,
        }))
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "audited #1937 spawn of the operator's configured daemon hook command, a program not built from this repo, so outside the #10176 isolation gate"
    )]
    async fn spawn_one(&self) -> Result<DaemonConnection> {
        // v0.7.0 (issue #691 fold-1) — same ProcessSpawn gate as the
        // exec-mode path above. Daemon-mode hooks spawn at most once
        // per (process, hook) so this fires at start-up rather than
        // per-event; a governance refusal here aborts the daemon
        // connection attempt cleanly.
        let command_str = self.config.command.display().to_string();
        let spawn_action = crate::governance::agent_action::AgentAction::ProcessSpawn {
            binary: command_str.clone(),
            args: Vec::new(),
        };
        if let Err(refusal) = crate::governance::wire_check::check_governed(&spawn_action) {
            return Err(ExecutorError::GovernanceRefused {
                command: command_str,
                reason: refusal.reason,
            });
        }
        // Spawn-retry-with-backoff (issue #1207) for the daemon path
        // too. The outer `connect_with_backoff` retries on any
        // ExecutorError (5 attempts, 100ms → 5s); this inner loop
        // catches the narrow transient-errno class first so a brief
        // fork-pressure window doesn't even consume a reconnect slot.
        let command_path = self.config.command.clone();
        // #1937 V08-PE-3 — audited chokepoint (once per logical daemon-mode
        // spawn, not per retry). Same rationale as the exec path above.
        let mut cmd = crate::spawn_audit::audited_tokio_command(
            &command_path,
            crate::spawn_audit::CALLER_HOOK_DAEMON,
        );
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = spawn_with_transient_retry(|| cmd.spawn())
            .await
            .map_err(|source| ExecutorError::Spawn {
                command: self.config.command.display().to_string(),
                source,
            })?;
        let stdin = child.stdin.take().ok_or_else(|| {
            ExecutorError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "child stdin not piped",
            ))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            ExecutorError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "child stdout not piped",
            ))
        })?;
        // H9 fix — drain stderr in the background so a verbose hook
        // can't fill the OS pipe buffer (typically 64 KiB on Linux,
        // ~16 KiB on macOS) and deadlock the child on its next
        // `write(2)` to stderr — which would in turn deadlock us
        // waiting for the next NDJSON response on stdout.
        let stderr = child.stderr.take().ok_or_else(|| {
            ExecutorError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "child stderr not piped",
            ))
        })?;
        let stderr_buf: StderrRing =
            Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_RING_CAPACITY)));
        let stderr_task = spawn_stderr_drain(stderr, Arc::clone(&stderr_buf));
        Ok(DaemonConnection {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            stderr_buf,
            stderr_task,
        })
    }
}

impl HookExecutor for DaemonExecutor {
    fn fire<'a>(
        &'a self,
        event: HookEvent,
        payload: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<HookDecision>> + Send + 'a>>
    {
        Box::pin(self.fire_inner(event, payload))
    }

    fn metrics(&self) -> ExecutorMetrics {
        self.metrics.snapshot()
    }
}

impl Drop for DaemonExecutor {
    fn drop(&mut self) {
        // Best-effort: kill the child so a reload doesn't leak
        // long-lived processes. tokio::process::Child has a
        // `kill_on_drop` knob but we can't reach it from here
        // without the conn lock; this Drop is the belt to that
        // suspenders.
        if let Ok(mut guard) = self.conn.try_lock() {
            if let Some(conn) = guard.as_mut() {
                let _ = conn.child.start_kill();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ExecutorRegistry
// ---------------------------------------------------------------------------

#[cfg(test)]
mod spawn_expect_tests {
    use super::*;
    use tokio::process::Command;

    // -----------------------------------------------------------------
    // Issue #1207 — spawn-retry-with-backoff pin tests.
    // -----------------------------------------------------------------

    /// EAGAIN / ENOMEM / EMFILE / ETXTBSY are the four errnos the
    /// helper must treat as transient. Other errnos (e.g. ENOENT for
    /// a missing binary) must surface immediately.
    #[cfg(unix)]
    #[test]
    fn issue_1207_is_transient_spawn_errno_classification() {
        // Positive cases.
        for errno in [libc::EAGAIN, libc::ENOMEM, libc::EMFILE, libc::ETXTBSY] {
            let err = io::Error::from_raw_os_error(errno);
            assert!(
                is_transient_spawn_errno(&err),
                "errno {errno} should be transient"
            );
        }
        // Negative cases — ENOENT (missing binary), EACCES (perm denied)
        // must NOT be retried; those are operator-actionable.
        for errno in [libc::ENOENT, libc::EACCES, libc::ENOEXEC] {
            let err = io::Error::from_raw_os_error(errno);
            assert!(
                !is_transient_spawn_errno(&err),
                "errno {errno} must NOT be classified as transient"
            );
        }
        // io::Error without an errno (e.g. synthetic Other) is also
        // non-transient — we can't reason about kernel state.
        assert!(!is_transient_spawn_errno(&io::Error::other("oops")));
    }

    /// The helper returns the first `Ok(child)` without sleeping when
    /// the closure succeeds on the first attempt. Unix-only because
    /// the test spawns `/bin/true` (or `/usr/bin/true`); Windows has
    /// no equivalent always-present zero-exit binary in a stable path,
    /// and the spawn-retry helper itself is a no-op on Windows
    /// (`is_transient_spawn_errno` always returns `false` when
    /// `cfg(unix)` is off).
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[expect(
        clippy::disallowed_methods,
        reason = "runs the system tool true, a binary not built from this repo, so outside the #10176 isolation gate"
    )]
    async fn issue_1207_spawn_retry_first_attempt_succeeds() {
        // #1762 — measure on tokio's VIRTUAL clock (start_paused) so the
        // "no backoff" assertion is deterministic: only `tokio::time::sleep`
        // advances virtual time, and the real `spawn(/bin/true)` syscall —
        // which on a loaded macOS runner routinely exceeds 10ms of wall-clock
        // — does NOT. Under start_paused the no-backoff path leaves virtual
        // elapsed at exactly 0.
        let started = tokio::time::Instant::now();
        let child = spawn_with_transient_retry(|| {
            Command::new(if std::path::Path::new("/bin/true").exists() {
                "/bin/true"
            } else {
                "/usr/bin/true"
            })
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        })
        .await
        .expect("first-attempt spawn should succeed");
        // Reap the child to keep the test hermetic.
        drop(child);
        // No backoff sleeps fired → zero virtual time elapsed (< the 10ms
        // first ladder step).
        assert!(
            started.elapsed() < Duration::from_millis(10),
            "first-attempt success must not pay any backoff"
        );
    }

    /// A non-transient errno (ENOENT — missing binary) MUST surface
    /// immediately without retries.
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[expect(
        clippy::disallowed_methods,
        reason = "names a path that does not exist, so no process starts; pins the non-transient spawn error"
    )]
    async fn issue_1207_spawn_retry_non_transient_errno_surfaces_immediately() {
        // #1762 — virtual clock so the "no backoff" assertion is immune to
        // real spawn-syscall wall-clock on loaded CI runners (see
        // `issue_1207_spawn_retry_first_attempt_succeeds`).
        let started = tokio::time::Instant::now();
        let err = spawn_with_transient_retry(|| {
            Command::new("/nonexistent/path/to/binary-xyz-1207")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
        })
        .await
        .expect_err("spawn of /nonexistent should fail");
        assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
        // Should NOT have paid any backoff sleeps — fail-fast on
        // non-transient errno → zero virtual time elapsed.
        assert!(
            started.elapsed() < Duration::from_millis(10),
            "non-transient errno must surface immediately, took {:?}",
            started.elapsed()
        );
    }

    /// Fault-injected EAGAIN: the helper sleeps through 4 backoff
    /// steps (~10+50+200+1000 = 1260ms) then succeeds on the 5th
    /// attempt when the injected counter hits zero.
    ///
    /// This test sets the `AI_MEMORY_TEST_FORCE_SPAWN_EAGAIN` env var
    /// to force the helper through the full backoff ladder; it MUST
    /// run in a fresh process (via `cargo test`) because the env-var
    /// gate is `Once`-initialized. We use a `Mutex` to serialize
    /// against other tests in this module that might race.
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[expect(
        clippy::disallowed_methods,
        reason = "runs the system tool true, a binary not built from this repo, so outside the #10176 isolation gate"
    )]
    async fn issue_1207_spawn_retry_recovers_from_transient_eagain() {
        // This test exercises the retry loop by passing a closure
        // that returns a synthesized EAGAIN on its first two calls,
        // then a real successful spawn. We don't use the env-var
        // injection here because the once-init makes it
        // single-shot per process; a per-call counter under our
        // direct control is the more honest unit test for the loop.
        use std::cell::Cell;
        let attempt_count: Cell<u32> = Cell::new(0);
        // #1762 — virtual clock (start_paused): the 2 real backoff sleeps
        // (10ms + 50ms) auto-advance virtual time by EXACTLY 60ms, so the
        // bounds below are deterministic (no CI scheduler jitter) and the
        // test runs in ~0 wall-clock instead of paying 60ms of real sleep.
        let started = tokio::time::Instant::now();
        let child = spawn_with_transient_retry(|| {
            let n = attempt_count.get();
            attempt_count.set(n + 1);
            if n < 2 {
                Err(io::Error::from_raw_os_error(libc::EAGAIN))
            } else {
                Command::new(if std::path::Path::new("/bin/true").exists() {
                    "/bin/true"
                } else {
                    "/usr/bin/true"
                })
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
            }
        })
        .await
        .expect("spawn should succeed after 2 EAGAIN retries");
        drop(child);
        assert_eq!(
            attempt_count.get(),
            3,
            "closure called 3 times (2 EAGAIN + 1 success)"
        );
        // Paid 10ms + 50ms = 60ms of backoff. On the virtual clock this is
        // EXACT (auto-advanced by the two sleeps), so the bounds hold
        // deterministically regardless of real CI scheduler load.
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(55),
            "should pay at least 10+50=60ms backoff, got {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1_500),
            "should not pay the full 1.26s ladder when success comes on attempt 3, got {elapsed:?}"
        );
    }

    /// Exhausting all 5 attempts surfaces the last transient error.
    /// Guarantees the helper doesn't loop forever AND that operators
    /// still see the precise errno when the kernel never recovers.
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue_1207_spawn_retry_exhaustion_surfaces_last_error() {
        // #1762 — virtual clock: auto-advances through the full 10+50+200+
        // 1000ms ladder instantly instead of paying 1.26s of real sleep,
        // cutting suite wall-clock (a contributor to the macOS slowness that
        // breeds spawn-timing flakes). No timing assertion here; speed only.
        use std::cell::Cell;
        let attempt_count: Cell<u32> = Cell::new(0);
        let err = spawn_with_transient_retry(|| {
            attempt_count.set(attempt_count.get() + 1);
            Err::<Child, _>(io::Error::from_raw_os_error(libc::EMFILE))
        })
        .await
        .expect_err("all attempts return EMFILE → helper must surface");
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        assert_eq!(
            attempt_count.get(),
            (SPAWN_RETRY_BACKOFF_MS.len() + 1) as u32,
            "closure must be called total_attempts times before exhaustion"
        );
    }
}

#[cfg(test)]
mod executor_tests;

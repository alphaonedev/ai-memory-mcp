// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// Bounded ring buffer used by the daemon-mode stderr drain. Wrapped
/// in an `Arc<Mutex<…>>` so the drain task and the executor (which
/// snapshots the contents on timeout / drop) can both reach it without
/// fighting over ownership of the underlying `ChildStderr` handle.
pub(super) type StderrRing = Arc<Mutex<VecDeque<u8>>>;

/// Spawn a background task that drains `stderr` into `ring`, bounding
/// the retained bytes at [`STDERR_RING_CAPACITY`]. The task exits when
/// the child closes its stderr (EOF) or on any read error — both
/// terminal cases the executor will rediscover on the next exchange,
/// so silent task exit here does not desync the caller.
///
/// Returning the `JoinHandle` lets the caller await/abort on shutdown
/// if it wants to (the daemon executor stores it on the connection so
/// the buffered bytes are still snapshot-able after the child dies).
pub(super) fn spawn_stderr_drain(mut stderr: ChildStderr, ring: StderrRing) -> JoinHandle<()> {
    tokio::spawn(async move {
        // 4 KiB read buffer matches the ring capacity — one read at
        // most fills the ring, so the worst case is a single
        // pop-from-front pass per chunk.
        let mut chunk = [0u8; 4 * 1024];
        loop {
            match stderr.read(&mut chunk).await {
                Ok(0) => break, // EOF — child closed stderr.
                Ok(n) => {
                    let mut guard = ring.lock().await;
                    guard.extend(&chunk[..n]);
                    // Drop oldest bytes until we're back under cap.
                    // VecDeque's pop_front is O(1) amortised so this
                    // stays cheap even on a flood.
                    while guard.len() > STDERR_RING_CAPACITY {
                        guard.pop_front();
                    }
                }
                Err(_) => break, // Read error — surface as silent EOF; the
                                 // executor will rediscover the failure on
                                 // the next stdout exchange.
            }
        }
    })
}

/// Redact patterns that look like secrets from a stderr tail before
/// it reaches the operator log. Hook authors are already trusted at
/// filesystem scope, but a hostile hook running `printenv >&2; exit 1`
/// should not be able to exfiltrate environment variables (or other
/// secret-shaped strings) into the operator log feed, which may be
/// ingested by less-trusted aggregation systems.
///
/// Two filters: (1) replace the value half of any `VAR=value`
/// assignment where the variable name is shell-identifier-shaped,
/// (2) drop any line matching one of the well-known secret keywords.
/// Conservative — favours over-redaction over leaking.
pub(super) fn redact_stderr_tail(tail: &str) -> String {
    const SECRET_KEYWORDS: &[&str] = &[
        "secret",
        "password",
        "passwd",
        "token",
        "api_key",
        "apikey",
        "bearer",
        "private_key",
        "private-key",
        " auth",
        "credential",
        "cookie",
        "x-amz-",
        "aws_",
        "ssh-rsa",
        "ssh-ed25519",
        "begin private",
        "begin rsa",
        "begin ec",
        "begin openssh",
    ];
    tail.lines()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            if let Some(eq_pos) = line.find('=') {
                let prefix: &str = &line[..eq_pos];
                if !prefix.is_empty()
                    && prefix
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && prefix
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                {
                    return format!("{prefix}=<redacted>");
                }
            }
            if SECRET_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
                return "<redacted: matched secret-keyword filter>".to_string();
            }
            line.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Emit a WARN log carrying the redacted stderr tail iff non-empty.
/// Free function (rather than a method) so it can be called from the
/// `exchange` failure arms without re-borrowing `&self` or the
/// connection guard — the borrow-checker won't let us hold `conn`
/// (a `&mut DaemonConnection` from `guard.as_mut()`) and call a
/// method on `&self` that would also need to read `self.config` while
/// `conn` is live.
pub(super) fn warn_stderr_tail(command: &std::path::Path, stage: &str, tail: &str) {
    if !tail.is_empty() {
        let redacted = redact_stderr_tail(tail);
        tracing::warn!(
            command = %command.display(),
            stage,
            stderr_tail = %redacted,
            "hooks: daemon child stderr at failure (redacted — env-var-shaped values + secret-keyword lines stripped)"
        );
    }
}

/// Snapshot the current contents of a stderr ring as a UTF-8 string.
/// Lossy decoding so a stray non-UTF-8 byte (a hook author's binary
/// dump, an emoji split mid-sequence by the ring's pop_front) doesn't
/// suppress the diagnostic — operators get the closest readable
/// rendering of what the child actually wrote.
pub(super) async fn snapshot_stderr_ring(ring: &StderrRing) -> String {
    let guard = ring.lock().await;
    let bytes: Vec<u8> = guard.iter().copied().collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Adapter from the G4 strict-parse path into the executor's
/// existing `Decode` error surface. Keeps `drive_exec_child` /
/// `exchange` callers using one error type while letting the
/// dispatcher (G5) reach for `DecisionParseError`'s named
/// variants when it wants to log the precise failure mode.
pub(super) fn parse_decision_line(line: &str) -> Result<HookDecision> {
    HookDecision::parse(line).map_err(|e| ExecutorError::Decode {
        reason: e.to_string(),
    })
}

// ---------------------------------------------------------------------------
// HookExecutor trait
// ---------------------------------------------------------------------------

/// Errors surfaced by the executor layer. Hand-rolled `Display +
/// Error` per the v0.7 lesson (no `thiserror` in this crate's hot
/// dependency tree).
#[derive(Debug)]
pub enum ExecutorError {
    /// The configured `command` could not be spawned (missing
    /// binary, permissions, etc.).
    Spawn { command: String, source: io::Error },
    /// I/O failure talking to the child's stdio pipes.
    Io(io::Error),
    /// The child returned non-zero or closed its stdout without
    /// writing a decision.
    ChildExit { code: Option<i32>, stderr: String },
    /// The child wrote a payload we could not parse as a
    /// [`HookDecision`].
    Decode { reason: String },
    /// The fire deadline (`HookConfig.timeout_ms`) elapsed before
    /// the child returned a decision.
    Timeout { ms: u64 },
    /// The daemon child crashed or was unreachable after exhausting
    /// the reconnect budget.
    DaemonUnavailable { attempts: u32 },
    /// v0.7.0 (issue #691 fold-1) — the governance pre-action wire
    /// hook refused the `ProcessSpawn` action. `reason` carries the
    /// operator-authored explanation from the matched rule. Surfaced
    /// to the chain runner so the cascade policy can treat it as a
    /// distinct outcome from a Spawn / Io error.
    GovernanceRefused { command: String, reason: String },
}

/// #3708 — the CLOSED VOCABULARY a CALLER may see when a hook fails.
///
/// A hook subprocess is FOREIGN TEXT BY DEFINITION. Its stdout is whatever the
/// hook chose to print (`Decode.reason` embeds it verbatim via
/// `DecisionParseError::UnknownAction`), its stderr rides on `ChildExit`, and
/// the `command` on `Spawn` / `GovernanceRefused` is OPERATOR CONFIG — a
/// filesystem path the caller is not entitled to. `ChainResult::Deny.reason`
/// crosses to the JSON-RPC / HTTP caller, so none of that may travel on it.
///
/// This renders from the VARIANT ALONE. The detail is not masked or redacted —
/// it never enters the string. It still reaches the operator through the
/// `tracing` line at each call site, which is the deliberate split: the
/// operator reading logs may see more than the caller receiving an error.
pub(crate) fn caller_safe_kind(e: &ExecutorError) -> &'static str {
    match e {
        ExecutorError::Spawn { .. } => "the hook command could not be spawned",
        ExecutorError::Io(_) => "an I/O error occurred talking to the hook",
        ExecutorError::ChildExit { .. } => "the hook exited without a decision",
        ExecutorError::Decode { .. } => "the hook returned an undecodable decision",
        ExecutorError::Timeout { .. } => "the hook timed out",
        ExecutorError::DaemonUnavailable { .. } => "the hook daemon was unreachable",
        ExecutorError::GovernanceRefused { .. } => "the hook was refused by governance",
    }
}

impl std::fmt::Display for ExecutorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecutorError::Spawn { command, source } => {
                write!(f, "hook spawn failed for {command}: {source}")
            }
            ExecutorError::Io(e) => write!(f, "hook io error: {e}"),
            ExecutorError::ChildExit { code, stderr: _ } => {
                // P2 (#628 agent-5): the stderr tail is in the operator
                // log (redacted via `redact_stderr_tail`) — do not
                // include it here. `Display for ExecutorError` flows
                // into `ChainResult::Deny.reason`, which is sent back
                // to the JSON-RPC caller; surfacing raw stderr there
                // is a credential-exfiltration vector for hostile
                // hooks (`printenv >&2; exit 1`).
                let code_str = code.map_or_else(|| "<signaled>".into(), |c| c.to_string());
                write!(
                    f,
                    "hook child exited (code {code_str}); see operator log for redacted stderr"
                )
            }
            ExecutorError::Decode { reason } => {
                write!(f, "hook decision decode failed: {reason}")
            }
            ExecutorError::Timeout { ms } => {
                write!(f, "hook timed out after {ms}ms")
            }
            ExecutorError::DaemonUnavailable { attempts } => {
                write!(
                    f,
                    "hook daemon unavailable after {attempts} reconnect attempts"
                )
            }
            ExecutorError::GovernanceRefused { command, reason } => {
                write!(
                    f,
                    "hook spawn refused by governance for {command}: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for ExecutorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ExecutorError::Spawn { source, .. } | ExecutorError::Io(source) => Some(source),
            _ => None,
        }
    }
}

impl From<io::Error> for ExecutorError {
    fn from(value: io::Error) -> Self {
        ExecutorError::Io(value)
    }
}

/// `Result` alias used across the executor surface.
pub type Result<T> = std::result::Result<T, ExecutorError>;

/// Trait every executor implementation satisfies. `fire` is the
/// single hot-path method G5 will iterate over when stitching
/// chains together.
///
/// `Send + Sync` is mandatory: the registry hands out
/// `Arc<dyn HookExecutor>` and the chain runner (G5) drives fires
/// from arbitrary tokio worker threads.
pub trait HookExecutor: Send + Sync {
    /// Fire the hook for `event` with `payload`. Returns the
    /// child's [`HookDecision`] or an [`ExecutorError`] on
    /// spawn / IO / decode / timeout failure.
    ///
    /// This is `async` via the `BoxFuture` shape because trait
    /// objects + `async fn in trait` is still rough on stable
    /// (the auto-trait inference for `Send` doesn't carry across
    /// the dyn boundary). `BoxFuture<'_, Result<HookDecision>>`
    /// is the same shape `tower::Service` settled on.
    fn fire<'a>(
        &'a self,
        event: HookEvent,
        payload: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<HookDecision>> + Send + 'a>>;

    /// Snapshot of executor metrics. Surfaced by `ai-memory doctor
    /// --tokens --hooks` (see `src/cli/doctor.rs`).
    fn metrics(&self) -> ExecutorMetrics;
}

// ---------------------------------------------------------------------------
// ExecutorMetrics — backpressure observability
// ---------------------------------------------------------------------------

/// Per-executor metrics surfaced by `ai-memory doctor`.
///
/// These are *snapshots*; the executor accumulates raw counters
/// internally and projects to this struct on demand. See
/// [`MetricsCounters`] for the live atomics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExecutorMetrics {
    pub events_fired: u64,
    pub events_dropped: u64,
    pub mean_latency_us: u64,
}

#[derive(Debug, Default)]
pub(super) struct MetricsCounters {
    fired: AtomicU64,
    dropped: AtomicU64,
    latency_sum_us: AtomicU64,
    latency_n: AtomicU64,
}

impl MetricsCounters {
    pub(super) fn record_fire(&self, latency: Duration) {
        self.fired.fetch_add(1, Ordering::Relaxed);
        let us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
        self.latency_sum_us.fetch_add(us, Ordering::Relaxed);
        self.latency_n.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn record_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn snapshot(&self) -> ExecutorMetrics {
        let fired = self.fired.load(Ordering::Relaxed);
        let dropped = self.dropped.load(Ordering::Relaxed);
        let n = self.latency_n.load(Ordering::Relaxed);
        let sum = self.latency_sum_us.load(Ordering::Relaxed);
        let mean_latency_us = if n == 0 { 0 } else { sum / n };
        ExecutorMetrics {
            events_fired: fired,
            events_dropped: dropped,
            mean_latency_us,
        }
    }
}

// ---------------------------------------------------------------------------
// FireEnvelope — wire shape sent to the child
// ---------------------------------------------------------------------------

/// JSON envelope written to a hook subprocess on every fire.
///
/// Keeping `event` separate from `payload` lets the child route
/// without re-parsing the payload bag — useful for daemon mode,
/// where one child might subscribe to several events.
#[derive(Debug, Serialize)]
pub(super) struct FireEnvelope<'a> {
    pub(super) event: HookEvent,
    pub(super) payload: &'a Value,
}

// ---------------------------------------------------------------------------
// ExecExecutor — subprocess per fire
// ---------------------------------------------------------------------------

pub(super) struct DaemonConnection {
    pub(super) child: Child,
    pub(super) stdin: ChildStdin,
    pub(super) stdout: BufReader<ChildStdout>,
    /// Bounded ring of the most recent [`STDERR_RING_CAPACITY`] bytes
    /// the child wrote to stderr. Populated by `stderr_drain` in the
    /// background; snapshotted by the executor on timeout / error /
    /// drop so operators see the child's diagnostics next to the
    /// failure that surfaced them.
    pub(super) stderr_buf: StderrRing,
    /// Handle to the stderr-drain task. Held so we can `abort()` it
    /// when the connection is torn down — without this the task
    /// would linger until the kernel closes stderr after the child's
    /// reaping, which is racy under stress.
    pub(super) stderr_task: JoinHandle<()>,
}

impl DaemonConnection {
    /// Snapshot the buffered stderr (lossy UTF-8) for inclusion in a
    /// failure log. Only called on the slow / failure paths; the
    /// happy path never touches the ring.
    pub(super) async fn stderr_tail(&self) -> String {
        snapshot_stderr_ring(&self.stderr_buf).await
    }
}

impl Drop for DaemonConnection {
    fn drop(&mut self) {
        // Abort the drain task — the ChildStderr it owns is going
        // out of scope and the OS will close the pipe; no point
        // waiting for the EOF roundtrip.
        self.stderr_task.abort();
    }
}

/// Maps `HookConfig` → `Arc<dyn HookExecutor>`. Built once per
/// `hooks.toml` load (see `src/hooks/config.rs::spawn_reload_task`)
/// and held behind the same `Arc<RwLock<…>>` that owns the config
/// snapshot. G5's chain runner consumes the registry's outputs.
///
/// The cache is keyed on `HookConfig` (full struct equality) so two
/// different hooks pointing at the same binary still get distinct
/// executors — one daemon child per `[[hook]]` block, never shared.
/// Sharing would let one event's slow fire starve another's
/// connection mutex, which is the opposite of what daemon mode
/// buys us.
///
/// Backed by a `Vec<(HookConfig, …)>` rather than a `HashMap`:
/// `HookConfig` carries a `PathBuf` and a `String` (no `Hash`
/// derivation today), and the cache cardinality is bounded by the
/// number of `[[hook]]` blocks in `hooks.toml` — a linear scan over
/// a few dozen entries is dwarfed by the spawn cost it gates.
pub struct ExecutorRegistry {
    cache: Vec<(HookConfig, Arc<dyn HookExecutor>)>,
}

impl ExecutorRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self { cache: Vec::new() }
    }

    /// Build a registry pre-populated with one executor per entry
    /// in `hooks`. Convenience for the bootstrap path; callers
    /// driving the SIGHUP reload should call [`Self::get`] lazily
    /// instead so dropping a `[[hook]]` from the config tears down
    /// its long-lived child.
    #[must_use]
    pub fn from_hooks(hooks: &[HookConfig]) -> Self {
        let mut me = Self::new();
        for h in hooks {
            let _ = me.get(h);
        }
        me
    }

    /// Return the executor for `hook`, constructing one on first
    /// touch. Subsequent calls with an *equal* `HookConfig` return
    /// the same `Arc`.
    pub fn get(&mut self, hook: &HookConfig) -> Arc<dyn HookExecutor> {
        if let Some((_, existing)) = self.cache.iter().find(|(cfg, _)| cfg == hook) {
            return Arc::clone(existing);
        }
        let executor: Arc<dyn HookExecutor> = match hook.mode {
            super::super::config::HookMode::Exec => Arc::new(ExecExecutor::new(hook.clone())),
            super::super::config::HookMode::Daemon => Arc::new(DaemonExecutor::new(hook.clone())),
        };
        self.cache.push((hook.clone(), Arc::clone(&executor)));
        executor
    }

    /// Iterate `(HookConfig, ExecutorMetrics)` pairs. `ai-memory
    /// doctor --tokens --hooks` calls this to render the
    /// per-executor backpressure table.
    pub fn metrics(&self) -> Vec<(HookConfig, ExecutorMetrics)> {
        self.cache
            .iter()
            .map(|(cfg, ex)| (cfg.clone(), ex.metrics()))
            .collect()
    }

    /// Number of cached executors. Cheap accessor for tests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// Whether the registry is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }
}

impl Default for ExecutorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) async fn drive_exec_child(
    mut child: Child,
    envelope: Vec<u8>,
    command: &str,
) -> Result<HookDecision> {
    // Write the envelope, then close stdin so the child knows it
    // can finish. `take()` drops the handle on the way out.
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&envelope).await?;
        stdin.write_all(b"\n").await?;
        stdin.shutdown().await?;
    }

    let output = child.wait_with_output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        return Err(ExecutorError::ChildExit {
            code: output.status.code(),
            stderr,
        });
    }

    // H9 fix — surface stderr on the success path too. Operators
    // debugging a flapping hook need to see whatever diagnostics the
    // child wrote even when the decision parses cleanly; silently
    // dropping stderr here was the v0.7.0 review #628 blocker. Cap
    // the logged slice at the same `STDERR_RING_CAPACITY` the daemon
    // path uses so an over-eager hook can't pin tracing's allocator.
    if !output.stderr.is_empty() {
        let trimmed_len = output.stderr.len().min(STDERR_RING_CAPACITY);
        let start = output.stderr.len() - trimmed_len;
        // #3708 — screen the tail through `redact_stderr_tail`, the same
        // treatment the daemon path applies at `warn_stderr_tail`. The exec
        // path had been logging it RAW, which also made the doc comment above
        // ("in the operator log (redacted)") untrue for this branch. A hook
        // that echoes its environment before its verdict must not plant a
        // credential in the operator log verbatim.
        let stderr_tail = redact_stderr_tail(&String::from_utf8_lossy(&output.stderr[start..]));
        tracing::debug!(
            command,
            stderr_bytes = output.stderr.len(),
            stderr = %stderr_tail,
            "hooks: exec child wrote stderr on success path"
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    // The child may write multiple newlines; the decision is the
    // last non-empty line. Hooks that print debug output to stdout
    // before their decision Just Work this way.
    let decision_line = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .next_back()
        .unwrap_or("");
    parse_decision_line(decision_line)
}

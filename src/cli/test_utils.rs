// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! # Public API
//!
//! Shared CLI test fixtures. **Stable contract** for downstream W5
//! closers (R5/C5/X5).
//!
//! ## Surface
//!
//! ```ignore
//! pub struct TestEnv {
//!     pub db_path: PathBuf,
//!     pub stdout: Vec<u8>,
//!     pub stderr: Vec<u8>,
//!     // _tmp keeps the TempDir alive — DO NOT drop it before the test
//!     // finishes inspecting db_path.
//! }
//!
//! impl TestEnv {
//!     /// Allocate a fresh tempdir + DB path. Schema is NOT initialized;
//!     /// write funnels (`db::open`) materialize it. Read-only verbs
//!     /// (`boot`, `doctor`) refuse a missing file — call
//!     /// [`materialize_empty_schema`] first when the test wants a
//!     /// healthy empty store (#3411 / #3434).
//!     pub fn fresh() -> Self;
//!
//!     /// Returns a `CliOutput` borrowing `self.stdout` / `self.stderr`
//!     /// so a `cmd_*` handler can write into the captured buffers.
//!     pub fn output(&mut self) -> CliOutput<'_>;
//!
//!     /// Read captured stdout as UTF-8.
//!     pub fn stdout_str(&self) -> &str;
//!     /// Read captured stderr as UTF-8.
//!     pub fn stderr_str(&self) -> &str;
//! }
//!
//! /// Insert a single deterministic memory row directly via `db::insert`
//! /// (bypasses the CLI entirely). Returns the actual stored ID.
//! pub fn seed_memory(
//!     db_path: &Path,
//!     namespace: &str,
//!     title: &str,
//!     content: &str,
//! ) -> String;
//! ```
//!
//! ## Notes for downstream closers
//!
//! - `TestEnv::fresh()` uses `tempfile::TempDir`; the TempDir is held in
//!   `_tmp` and cleaned up on Drop. Don't replace `db_path` with a path
//!   that would outlive `_tmp` if the test relies on cleanup.
//! - `seed_memory` produces a row with deterministic agent_id
//!   ("test-agent"), tier=mid, priority=5, source=test. Use `db::insert`
//!   directly if you need different shape.
//! - `output()` returns a borrow with the env's lifetime; standard Rust
//!   borrow rules apply (no second mutable borrow of `self.stdout` while
//!   the `CliOutput` is alive).

#![cfg(test)]

use crate::cli::io_writer::CliOutput;
use crate::models::ConfidenceSource;
use crate::{db, models};
use chrono::Utc;
use std::path::{Path, PathBuf};

/// TEST-5 — Pin `AI_MEMORY_NO_CONFIG=1` for the lifetime of the test
/// process before any test calls `AppConfig::load()`. Without this,
/// CLI tests that build a curator / atomiser / reflect pipeline read
/// the developer host's `~/.config/ai-memory/config.toml` (which often
/// points at xAI / Ollama / Anthropic). On hosts where that config
/// exists AND its `[llm]` stanza resolves to a non-Ollama backend,
/// `build_from_resolved` builds a `reqwest::blocking::Client` —
/// which spins up an inner tokio current-thread runtime that, when
/// dropped at the end of a `#[tokio::test]` body, panics with
/// "Cannot drop a runtime in a context where blocking is not
/// allowed" (TEST-6). Setting the env var once before any test body
/// short-circuits `AppConfig::load()` to `Default::default()` and
/// closes both TEST-5 (assertion drift) and TEST-6 (runtime drop
/// panic) in a single place. Idempotent and `Once`-gated so the
/// `unsafe` env-var write happens exactly once per test binary.
pub fn ensure_no_config_env() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = crate::identity::test_key_dir::install();
        // SAFETY: `std::env::set_var` is `unsafe` on the 2024 edition
        // because env mutation is process-global. We gate it through
        // `Once` so it runs at most once per test binary, before any
        // test thread can read `AI_MEMORY_NO_CONFIG`, which removes
        // the data-race window the unsafety contract is guarding
        // against.
        // #3198 — doctor Identity (and any other TestEnv consumer) must not
        // inspect the host `~/.config/ai-memory/keys` (0o775 on umask-0002
        // self-hosted runners). A missing sandbox would make Identity
        // CRITICAL and flip doctor exit codes. Never chmod the real store.
        unsafe {
            std::env::set_var("AI_MEMORY_NO_CONFIG", "1");
        }
    });
}

/// Per-test fixture: scratch DB path + captured output buffers.
pub struct TestEnv {
    pub db_path: PathBuf,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    // Held to keep the temp dir alive for the duration of the test.
    _tmp: tempfile::TempDir,
}

impl TestEnv {
    /// Allocate a fresh tempdir + DB path. The DB file is *not* created;
    /// `db::open` will materialize it on first use. Read-only verbs
    /// (`boot`, `doctor`) refuse a missing file — use
    /// [`materialize_empty_schema`] when the test needs an empty store.
    pub fn fresh() -> Self {
        // TEST-5 + TEST-6 — pin `AI_MEMORY_NO_CONFIG=1` for the test
        // process so `AppConfig::load()` never reads the developer's
        // real config. See `ensure_no_config_env` for the full
        // rationale.
        ensure_no_config_env();
        // #1751 — pin the lib-test binary to the explicit permissive
        // attestation opt-out so unsigned CLI store fixtures keep
        // exercising their actual subject matter (same Once discipline
        // as `ensure_no_config_env` above).
        crate::identity::attest::permissive_attestation_for_lib_tests();
        let _tmp = crate::identity::test_key_dir::private_tempdir();
        let db_path = _tmp.path().join("ai-memory.db");
        Self {
            db_path,
            stdout: Vec::new(),
            stderr: Vec::new(),
            _tmp,
        }
    }

    /// Borrow self.stdout / self.stderr as a `CliOutput<'_>`.
    ///
    /// Note: this borrows the env mutably *only* for the stdout/stderr
    /// fields. To pass `&self.db_path` alongside the returned
    /// `CliOutput`, take a snapshot of `db_path` *before* calling
    /// `output()` (e.g. `let db = env.db_path.clone();`). The borrow
    /// checker won't let you intersperse `&env.db_path` with a live
    /// `CliOutput<'_>` returned from this method even though the
    /// underlying fields are disjoint.
    pub fn output(&mut self) -> CliOutput<'_> {
        CliOutput::from_std(&mut self.stdout, &mut self.stderr)
    }

    /// Captured stdout, decoded as UTF-8.
    pub fn stdout_str(&self) -> &str {
        std::str::from_utf8(&self.stdout).expect("stdout utf-8")
    }

    /// Captured stderr, decoded as UTF-8.
    pub fn stderr_str(&self) -> &str {
        std::str::from_utf8(&self.stderr).expect("stderr utf-8")
    }
}

/// Materialize an empty schema at `db_path` via the write funnel, then
/// drop the connection. Read-only verbs (`boot`, `doctor`) refuse a
/// missing `--db` (#3411 / #3434); tests that want a healthy empty
/// store must create it here first.
pub fn materialize_empty_schema(db_path: &Path) {
    drop(db::open(db_path).expect("materialize empty schema"));
}

/// Insert one deterministic memory row directly via `db::insert`.
/// Returns the stored ID (may equal the generated UUID, or a pre-existing
/// row's id if the upsert merged on hash). Bypasses the CLI entirely.
pub fn seed_memory(db_path: &Path, namespace: &str, title: &str, content: &str) -> String {
    let conn = db::open(db_path).expect("db::open");
    seed_memory_on(&conn, namespace, title, content)
}

/// [`seed_memory`] on a connection the caller already holds (and has
/// configured — e.g. one whose close must leave its frames in the `-wal`).
pub fn seed_memory_on(
    conn: &rusqlite::Connection,
    namespace: &str,
    title: &str,
    content: &str,
) -> String {
    let now = Utc::now().to_rfc3339();
    let mut metadata = models::default_metadata();
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            "agent_id".to_string(),
            serde_json::Value::String("test-agent".to_string()),
        );
        // #3176 / Fable #3237 item 4 — CLI reflect routes through MCP
        // handle_reflect, which now scopes source reads. `collective`
        // is world-readable so fixtures survive any resolved caller.
        obj.insert(
            "scope".to_string(),
            serde_json::Value::String("collective".to_string()),
        );
    }
    let mem = models::Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: models::Tier::Mid,
        namespace: namespace.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "import".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata,
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    };
    db::insert(conn, &mem).expect("db::insert")
}

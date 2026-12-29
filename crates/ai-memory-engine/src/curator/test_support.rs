// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared unit-test fixtures for `crate::curator`.
//!
//! Pure structural split from `src/curator/mod.rs`.

use rusqlite::Connection;

use crate::db;
use crate::models::{Memory, Tier};

pub(super) fn make_test_memory(ns: &str, title: &str, content: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: content.to_string(),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "api".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

// ---- Wave 9 (Closer A9) — `run_once` decision-branch matrix
// exercised against an in-process fake Ollama HTTP server. The
// existing `run_once_*` tests pass `None` as the LLM client; the
// tests below stand up a synchronous std::net::TcpListener that
// mimics just enough of the Ollama API (`GET /api/tags` for
// is_available, `POST /api/chat` for generate) to drive the LLM
// branches inside `run_once`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::Arc as StdArc;
pub(super) use std::sync::atomic::Ordering as StdOrdering;
use std::sync::atomic::{AtomicBool as StdAtomicBool, AtomicUsize};
use std::thread::JoinHandle;

/// Behaviour knobs for the fake Ollama server.
#[derive(Clone)]
pub(super) struct FakeOllamaCfg {
    /// Tag list returned for prompts that contain "tags".
    pub(super) tag_response: String,
    /// Contradiction answer ("yes" or "no") for "contradict" prompts.
    pub(super) contradiction_answer: String,
    /// Summary returned for "Summarize" prompts.
    pub(super) summary_response: String,
    /// If `true`, every `POST /api/chat` returns HTTP 500.
    pub(super) chat_returns_error: bool,
}

impl Default for FakeOllamaCfg {
    fn default() -> Self {
        Self {
            tag_response: "alpha\nbeta\ngamma".to_string(),
            contradiction_answer: "no".to_string(),
            summary_response: "consolidated summary".to_string(),
            chat_returns_error: false,
        }
    }
}

/// Handle to a running fake-Ollama server. Drop signals shutdown.
pub(super) struct FakeOllama {
    pub(super) url: String,
    shutdown: StdArc<StdAtomicBool>,
    handle: Option<JoinHandle<()>>,
    pub(super) chat_calls: StdArc<AtomicUsize>,
}

impl FakeOllama {
    pub(super) fn start(cfg: FakeOllamaCfg) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
        let addr = listener.local_addr().unwrap();
        // 50ms accept poll so shutdown is responsive.
        listener.set_nonblocking(true).unwrap();
        let shutdown = StdArc::new(StdAtomicBool::new(false));
        let chat_calls = StdArc::new(AtomicUsize::new(0));
        let shutdown_for_thread = shutdown.clone();
        let chat_calls_for_thread = chat_calls.clone();
        let cfg_for_thread = cfg;

        let handle = std::thread::spawn(move || {
            while !shutdown_for_thread.load(StdOrdering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        stream.set_nonblocking(false).ok();
                        stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                            .ok();
                        let cfg = cfg_for_thread.clone();
                        let chat_calls = chat_calls_for_thread.clone();
                        std::thread::spawn(move || {
                            handle_one(&mut stream, &cfg, &chat_calls);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            url: format!("http://127.0.0.1:{}", addr.port()),
            shutdown,
            handle: Some(handle),
            chat_calls,
        }
    }
}

impl Drop for FakeOllama {
    fn drop(&mut self) {
        self.shutdown.store(true, StdOrdering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Read one HTTP/1.1 request from `stream`, route by path, write a
/// canned response, and close. Designed for a single round-trip per
/// connection — sufficient for the blocking reqwest client.
fn handle_one(stream: &mut std::net::TcpStream, cfg: &FakeOllamaCfg, chat_calls: &AtomicUsize) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone tcp"));
    // Parse request line.
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1];

    // Drain headers; track Content-Length.
    let mut content_length: usize = 0;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).is_err() {
            return;
        }
        if header == "\r\n" || header.is_empty() {
            break;
        }
        let lower = header.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            content_length = rest.trim().parse().unwrap_or(0);
        }
    }

    // Slurp the body if any.
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body);
    }
    let body_str = String::from_utf8_lossy(&body).to_string();

    let (status, body): (&str, String) = if method == "GET" && path == "/api/tags" {
        // is_available + ensure_model probe — return a non-empty model list.
        (
            "200 OK",
            serde_json::json!({"models": [{"name": "fake-model:latest"}]}).to_string(),
        )
    } else if method == "POST" && path == "/api/chat" {
        chat_calls.fetch_add(1, StdOrdering::Relaxed);
        if cfg.chat_returns_error {
            (
                "500 Internal Server Error",
                "{\"error\":\"forced fault\"}".to_string(),
            )
        } else {
            // Pick a response based on the prompt content.
            let response = if body_str.contains("contradict") {
                cfg.contradiction_answer.clone()
            } else if body_str.contains("Summarize") || body_str.contains("summari") {
                cfg.summary_response.clone()
            } else if body_str.contains("tags") {
                cfg.tag_response.clone()
            } else {
                "ok".to_string()
            };
            (
                "200 OK",
                serde_json::json!({"message": {"content": response}, "done_reason": "stop"})
                    .to_string(),
            )
        }
    } else if method == "POST" && path == "/api/generate" {
        // v0.7.0 L15 — `OllamaClient::auto_tag` switched to
        // `/api/generate` (with a num_predict ceiling) so the fake
        // server has to honour that surface too. We treat
        // /api/generate the same way the /api/chat path treats
        // tag-shaped prompts, since auto_tag is the only caller of
        // /api/generate today.
        chat_calls.fetch_add(1, StdOrdering::Relaxed);
        if cfg.chat_returns_error {
            (
                "500 Internal Server Error",
                "{\"error\":\"forced fault\"}".to_string(),
            )
        } else {
            let response = cfg.tag_response.clone();
            (
                "200 OK",
                serde_json::json!({"response": response}).to_string(),
            )
        }
    } else {
        ("404 Not Found", "{}".to_string())
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

/// v1.0.0 #3140 — outer wall-clock guard for a curator test that drives
/// the sync↔async LLM bridge.
///
/// `run_once_with_llm_dry_run_skips_writes` is a plain `#[test]`, so every
/// `auto_tag` / `detect_contradiction` call reaches the no-runtime arm of
/// the sync↔async bridge. That bridge is now bounded structurally
/// ([`crate::llm::block_on_local_bounded`]); this is the test-level
/// backstop so a future wedge fails in a minute with a message instead of
/// burning the whole CI job cap the way #3140 did (72 min on macOS).
const HUNG_TEST_GUARD: std::time::Duration = std::time::Duration::from_mins(1);

/// v1.0.0 #3140 — run `body` on its own thread and give up waiting after
/// [`HUNG_TEST_GUARD`].
///
/// The thread is deliberately detached (not scoped) on expiry: abandoning
/// a wedged worker is what lets the assertion fire at all. A panic inside
/// `body` drops the sender, so it is re-raised immediately via `join`
/// rather than being misreported as a hang — and re-raised with
/// `resume_unwind`, which carries the ORIGINAL payload through, so a failed
/// assertion inside `body` is reported by the harness verbatim rather than
/// being flattened into this wrapper's message.
pub(super) fn run_under_hung_test_guard<F>(what: &str, body: F)
where
    F: FnOnce() + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
    let worker = std::thread::spawn(move || {
        body();
        let _ = tx.send(());
    });
    match rx.recv_timeout(HUNG_TEST_GUARD) {
        Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            if let Err(payload) = worker.join() {
                std::panic::resume_unwind(payload);
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("{what} still running after {HUNG_TEST_GUARD:?} — hung (#3140)")
        }
    }
}

/// Build an `OllamaClient` pointed at a running fake server.
pub(super) fn ollama_for(server: &FakeOllama) -> crate::llm::OllamaClient {
    crate::llm::OllamaClient::new_with_url(&server.url, "fake-model")
        .expect("client must reach fake server")
}

pub(super) fn make_eligible_memory(ns: &str, title: &str) -> Memory {
    let now = chrono::Utc::now().to_rfc3339();
    Memory {
        cid: None,
        valid_from: None,
        valid_until: None,
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        namespace: ns.to_string(),
        title: title.to_string(),
        content: "a".repeat(120),
        tags: vec![],
        priority: 5,
        confidence: 1.0,
        source: "api".to_string(),
        access_count: 0,
        created_at: now.clone(),
        updated_at: now,
        last_accessed_at: None,
        expires_at: None,
        metadata: serde_json::json!({}),
        reflection_depth: 0,
        memory_kind: crate::models::MemoryKind::Observation,
        entity_id: None,
        persona_version: None,
        citations: Vec::new(),
        source_uri: None,
        source_span: None,
        confidence_source: crate::models::ConfidenceSource::CallerProvided,
        confidence_signals: None,
        confidence_decayed_at: None,
        version: 1,
        lifecycle_state: crate::models::LifecycleState::Open,
        authority_origin: crate::models::AuthorityOrigin::default(),
        falsifiers: Vec::new(),
    }
}

/// Build a long-tier row with `content_len` bytes of payload in `ns`
/// at the given priority — predictable corpus arithmetic for the cap.
pub(super) fn make_sized_curator_memory(
    ns: &str,
    title: &str,
    priority: i32,
    content_len: usize,
) -> Memory {
    let mut m = make_eligible_memory(ns, title);
    m.priority = priority;
    m.content = "x".repeat(content_len);
    m
}

/// Insert one reflection carrying `mentioned_entity_id` in `ns` and
/// return the entity id. Mirrors the fixture used by the existing
/// persona-sweep tests: the column is patched post-insert because the
/// public `Memory` struct does not expose it.
pub(super) fn seed_reflection_with_entity(conn: &Connection, ns: &str, entity_id: &str) {
    let obs = make_eligible_memory(ns, "observation");
    let obs_id = db::insert(conn, &obs).unwrap();
    let mut rfl = make_eligible_memory(ns, "reflection-of-obs");
    rfl.memory_kind = crate::models::MemoryKind::Reflection;
    rfl.reflection_depth = 1;
    rfl.content = "This reflection mentions the entity under test.".to_string();
    let rfl_id = db::insert(conn, &rfl).unwrap();
    conn.execute(
        "UPDATE memories SET mentioned_entity_id = ?1 WHERE id = ?2",
        rusqlite::params![entity_id, &rfl_id],
    )
    .unwrap();
    db::create_link(conn, &rfl_id, &obs_id, "reflects_on").unwrap();
}

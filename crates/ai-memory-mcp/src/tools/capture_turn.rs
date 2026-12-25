// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.7.0 (#1389) — MCP `memory_capture_turn` handler. Substrate-side
//! implementation of the L4 layer of the layered-capture architecture
//! per RFC-0001 (`docs/rfc/RFC-0001-mcp-turn-capture.md`).
//!
//! # What this tool does
//!
//! Hosts (Claude Code / Codex CLI / Gemini CLI / IDE plugins / future
//! MCP-aware harnesses) call `memory_capture_turn` once per
//! conversation turn to volunteer the turn content directly into the
//! substrate. The substrate stores it idempotently by
//! `(host_session_id, host_turn_index)` and writes a `signed_events`
//! row tagged `layer = "L4"` so audit can prove which layer caught
//! each turn.
//!
//! # Why L4 is THE FIX
//!
//! Layered defense (per architecture memo `f62cb182`):
//!
//! - **L1** — agent discipline (`memory_capture_nag`) catches the
//!   common case "agent forgot."
//! - **L2** — `recover-previous-session` catches SIGKILL between
//!   sessions on the same host.
//! - **L3** — substrate filesystem-notify watcher catches mid-session
//!   crashes + concurrent multi-session capture.
//! - **L4** — THIS tool — host volunteers turns directly via MCP
//!   protocol. No transcript scraping. No format coupling. The trust
//!   boundary is the protocol contract. **Survives 50 years of
//!   vendor churn** because the substrate doesn't depend on any
//!   single host's implementation details.
//!
//! # Performance contract
//!
//! Per issue #1394 + the operator's "optimal performance" directive:
//! synchronous dispatch < 10 ms p95 under release-build conditions.
//! Substrate path: sha256 of canonical bytes + dedup-table SELECT on
//! `(host_session_id, host_turn_index)` + (on miss) memory INSERT +
//! `transcript_line_dedup` INSERT + `signed_events` chain row in a
//! single transaction.
//!
//! # Idempotency contract (per RFC-0001 §"Idempotency contract")
//!
//! Two calls with the same `(host_session_id, host_turn_index)`
//! produce exactly one memory. The second call returns
//! `dedup_hit: true` + the existing memory_id. Re-delivery on host
//! reconnect is safe.
//!
//! # Status (v0.7.0 ship slice)
//!
//! The Request struct + Tool impl + dispatch wiring land first
//! (this commit). The substantive storage transaction lands in a
//! follow-up slice on the same branch (`feat/1389-layered-capture`)
//! — the skeleton handler returns a stub envelope with
//! `dedup_hit: false` + a placeholder memory_id so the wire shape
//! is exercisable from MCP clients during the implementation cycle.

use std::time::Instant;

use serde_json::{Value, json};

use crate::models::field_names;
use crate::param_names;
use crate::tool_schema::McpTool;

#[path = "capture_turn/prepare.rs"]
mod prepare;

pub use prepare::{
    CAPTURE_TURN_TTL_SECS_ENV, CAPTURE_TURN_V2_DST, DEFAULT_CAPTURE_TURN_TTL_SECS,
    MemoryCaptureTurnRequest, SignableCaptureTurnV2, ToolCallSummary,
    resolve_capture_turn_ttl_secs,
};

/// Env var carrying the operator's per-host Ed25519 pubkey allowlist
/// for L4 `memory_capture_turn` signature verification (#1414).
/// Comma-separated base64-encoded 32-byte pubkeys. Unset / empty =
/// no host signatures accepted (every `host_signature_b64` +
/// `host_pubkey_b64` payload errors with `HOST_PUBKEY_NOT_ENROLLED`).
///
/// Mirrors the `AI_MEMORY_ADMIN_AGENT_IDS` shape — an operator-
/// curated allowlist read at call time, no daemon-restart required
/// for enrollment changes (each call re-reads the env). Documented
/// in `docs/reference/ARCHITECTURE_REFERENCE.md` §"Environment Variables".
pub(crate) const L4_HOST_PUBKEY_ALLOWLIST_ENV: &str = "AI_MEMORY_L4_HOST_PUBKEY_ALLOWLIST";

/// #1558 batch 5 wave 3 — action label for the L4 capture-turn write
/// gate (deny-message verb + the `action` field on ask/pending
/// envelopes). File-local: no other surface uses this label.
const ACTION_CAPTURE_TURN: &str = "capture_turn";

/// Zero-sized `McpTool` registration for the v0.7.0 D1.6 recipe.
pub struct MemoryCaptureTurnTool;

impl McpTool for MemoryCaptureTurnTool {
    fn name() -> &'static str {
        crate::tool_schema::tool_names::MEMORY_CAPTURE_TURN
    }

    fn description() -> &'static str {
        "L4 host-volunteered turn capture per RFC-0001 (mcp-turn-capture). \
         Idempotent by (host_session_id, host_turn_index)."
    }

    fn docs() -> &'static str {
        "v0.7.0 #1389 L4: host volunteers each conversation turn directly \
         via the MCP protocol. Substrate stores it idempotently and writes \
         a signed_events row tagged layer=L4. Replaces transcript-file \
         scraping with a clean protocol-level contract. Full design at \
         docs/rfc/RFC-0001-mcp-turn-capture.md. Closes the #1388 substrate \
         failure mode at the protocol layer."
    }

    fn input_schema() -> Value {
        crate::tool_schema::input_schema_for::<MemoryCaptureTurnRequest>()
    }

    fn family() -> &'static str {
        // Lifecycle — capture is a substrate-lifecycle primitive
        // (every host-volunteered turn produces one memory row).
        crate::profile::Family::Lifecycle.name()
    }
}

/// Handler entrypoint dispatched from `crate::handle_request`.
///
/// Performs the L4 idempotent capture per RFC-0001 §"Idempotency
/// contract":
///
/// 1. SELECT `memory_id` FROM `transcript_line_dedup` WHERE
///    `(host_session_id, host_turn_index) = (?, ?)` — the canonical
///    dedup key.
/// 2. On hit: return `{memory_id, dedup_hit: true, layer: "L4",
///    elapsed_ms}`. No DB write.
/// 3. On miss: compute sha256 of canonical-bytes, `BEGIN IMMEDIATE`
///    transaction → `memories` INSERT via the canonical
///    `storage::insert` path → `transcript_line_dedup` INSERT →
///    COMMIT (or ROLLBACK on any failure with the transaction
///    rolled back atomically).
///
/// # Errors
///
/// Returns a string-stable error code per the MCP-spec error
/// convention (see `crate::handle_request`'s 2025-03-26
/// `§"Tool result"` comment):
///
/// - `INVALID_INPUT: <reason>` — request failed deserialization or
///   schema validation.
/// - `DEDUP_QUERY_FAILED: <detail>` — `transcript_line_dedup`
///   SELECT I/O failure.
/// - `MEMORY_INSERT_FAILED: <detail>` — `storage::insert` returned
///   an error (governance refusal, validation failure, SQL error).
/// - `DEDUP_INSERT_FAILED: <detail>` — `transcript_line_dedup`
///   INSERT failed; transaction rolled back, no row written.
/// - `TX_BEGIN_FAILED: <detail>` / `TX_COMMIT_FAILED: <detail>` —
///   transaction lifecycle errors.
/// - `HOST_PUBKEY_NOT_ENROLLED: <pubkey>` — `host_pubkey_b64` is not
///   on the operator's L4 host-pubkey allowlist
///   (`AI_MEMORY_L4_HOST_PUBKEY_ALLOWLIST` env). Per #1414.
/// - `SIGNED_EVENTS_APPEND_FAILED: <detail>` — substrate failed to
///   write the L4 audit row. Per #1415.
///
/// # Security (post-#1413 critical fix)
///
/// - **agent_id agreement** — when `req.metadata.agent_id` is present
///   it MUST equal the resolved `caller_agent_id` (mirroring
///   `resolve_http_agent_id`'s body-header agreement contract).
///   Mismatch returns `INVALID_INPUT` and refuses the write.
/// - **Signature verification** — when `host_signature_b64` and
///   `host_pubkey_b64` are present, the pubkey is checked against the
///   `AI_MEMORY_L4_HOST_PUBKEY_ALLOWLIST` env-var allowlist
///   (`HOST_PUBKEY_NOT_ENROLLED` on miss) and the signature is verified
///   via Ed25519 over the canonical-bytes encoding
///   `host_session_id || 0x00 || host_turn_index || 0x00 || role ||
///   0x00 || content` (`INVALID_INPUT: signature_verification_failed`
///   on mismatch). On success the L4 audit row carries
///   `attest_level = "signed_by_peer"`; absent both fields yields
///   `attest_level = "self_signed"`; exactly one of the two fields
///   present errors with `INVALID_INPUT`.
/// - **`signed_events` chain row** — the substrate writes one row per
///   successful capture inside the BEGIN IMMEDIATE transaction with
///   `event_type = "memory_capture_turn"`, the resolved `attest_level`,
///   and `payload_hash = sha256(canonical bytes)` so audit can prove
///   which layer caught each turn (#1415).
pub fn handle_capture_turn(
    conn: &rusqlite::Connection,
    params: &Value,
    caller_agent_id: Option<&str>,
) -> Result<Value, String> {
    // #3587 U4 — the shared implementation is `anyhow`-typed so the new
    // auto-index surface adds NO legacy String-typed handler signature
    // (QUAL-6 ratchet: new handlers must use `anyhow`/`MemoryError`). The
    // legacy MCP envelope keeps its `String` error via `Display`.
    handle_capture_turn_inner(conn, params, caller_agent_id, false)
        .map_err(|e| crate::error_text::mcp_foreign_err("handle_capture_turn_inner", e))
}

/// v1.0.0 #3587 U4 — auto-index twin of [`handle_capture_turn`] for the
/// `ai-memory capture-turn` CLI surface when the host Stop payload
/// carries no turn index.
///
/// Identical gates and envelope; the only difference is that the
/// per-session `host_turn_index` is derived inside the write
/// transaction (`crate::storage::capture_turn_idempotent_auto`) so two
/// concurrent Stop hooks on one session cannot collide.
///
/// # Errors
///
/// Same contract as [`handle_capture_turn`].
pub fn handle_capture_turn_auto(
    conn: &rusqlite::Connection,
    params: &Value,
    caller_agent_id: Option<&str>,
) -> anyhow::Result<Value> {
    handle_capture_turn_inner(conn, params, caller_agent_id, true)
}

fn handle_capture_turn_inner(
    conn: &rusqlite::Connection,
    params: &Value,
    caller_agent_id: Option<&str>,
    auto_index: bool,
) -> anyhow::Result<Value> {
    let mut receipt = capture_turn_write(conn, params, caller_agent_id, auto_index)?;
    crate::storage::connection::synchronous::sqlite_write_durability(conn)?.attach(&mut receipt)?;
    Ok(receipt)
}

#[allow(clippy::too_many_lines)]
fn capture_turn_write(
    conn: &rusqlite::Connection,
    params: &Value,
    caller_agent_id: Option<&str>,
    auto_index: bool,
) -> anyhow::Result<Value> {
    let start = Instant::now();
    let req: MemoryCaptureTurnRequest = serde_json::from_value(params.clone())
        .map_err(|e| crate::errors::invalid_input(format!("INVALID_INPUT: {e}")))?;

    // v0.7.0 #1413 → v1.0.0 #3393 — the caller is the RESOLVED principal,
    // never a client-chosen string. MCP dispatch hands in the #3549
    // authority principal (env/config first; the handshake
    // `clientInfo.name` only through the canonical durable derivation);
    // the CLI hands in its clap/env-resolved id. A caller that is not a
    // valid agent id is REFUSED, never stamped; an absent caller resolves
    // through the same canonical ladder (env > host > anonymous) instead of
    // a sentinel that no identity can ever read back.
    let resolved_caller: String = match caller_agent_id {
        Some(id) => {
            crate::validate::validate_agent_id_shape(id).map_err(|e| {
                crate::errors::invalid_input(format!(
                    "INVALID_INPUT: caller {id:?} is not a usable agent identity ({e}); set \
                     AI_MEMORY_AGENT_ID (#3393)"
                ))
            })?;
            id.to_string()
        }
        None => crate::identity::resolve_agent_id(None, None).map_err(|e| {
            crate::errors::invalid_input(format!(
                "INVALID_INPUT: caller identity could not be resolved ({e}); set \
                 AI_MEMORY_AGENT_ID (#3393)"
            ))
        })?,
    };
    let caller = resolved_caller.as_str();

    // v0.7.0 #1416 — all validation (agent_id agreement #1413,
    // signature verification #1414) + Memory/SignedEvent construction
    // is backend-agnostic and lives in `prepare_capture_turn`; the
    // dedup-lookup + atomic three-row transaction is the sqlite SSOT
    // `crate::storage::capture_turn_idempotent` (also reached by
    // `SqliteStore::capture_turn_idempotent` through the SAL trait).
    // #3713 — `prepare_capture_turn`'s errors are OUR slugs (`INVALID_INPUT:`,
    // `HOST_PUBKEY_NOT_ENROLLED:`); a typed root keeps them on the wire.
    let write = prepare_capture_turn(&req, caller).map_err(crate::errors::invalid_input)?;
    let attest_level = write.signed_event.attest_level.clone();

    // #10830 (`S3-P1-1` + `S3-P1-3`) — MCP host-signature admission &
    // caller-key binding (parity with HTTP `capture_turn/attestation.rs`):
    // - When `host_pubkey_b64` is PRESENT, verify it matches the caller's bound
    //   key in `_agents`/`agent_pubkey_history` (fail closed if unbound or
    //   mismatched).
    // - When `host_pubkey_b64` is ABSENT, enforce `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1`
    //   / `asi-hard` (`WriteSurface::Mcp`) unless the stdio session signer
    //   covers `caller`.
    if let Some(presented) = req.host_pubkey_b64.as_deref() {
        let bound = crate::db::agent_pubkey(conn, caller).map_err(|_| {
            crate::errors::refusal(
                "ATTESTATION_FAILED: cannot resolve caller bound host key; capture refused.",
            )
        })?;
        let matches = bound.as_deref().is_some_and(|bound| {
            let decode = crate::identity::keypair::decode_public_base64;
            match (decode(presented), decode(bound)) {
                (Ok(p), Ok(b)) => p == b,
                _ => false,
            }
        });
        if !matches {
            return Err(crate::errors::refusal(
                "ATTESTATION_FAILED: MCP capture host key is not bound to the resolved caller; capture refused.",
            ));
        }
    } else if crate::identity::attest::require_agent_attestation_for(
        crate::identity::attest::WriteSurface::Mcp,
    ) && !crate::identity::session_signer::covers(caller)
    {
        return Err(crate::errors::refusal(
            crate::identity::attest::ATTESTATION_REFUSED_UNSIGNED_SURFACE,
        ));
    }

    // #10830 (`NHI-P1-2`) — wire SwarmGuard circuit breaker on MCP turn capture
    // (parity with `memory_store`).
    let guard_ns = write.memory.namespace.clone();
    let guard_tokens =
        crate::swarm_guard::estimate_tokens(write.memory.title.len() + write.memory.content.len());
    let mut guard_probe = match crate::swarm_guard::global_guard().acquire_write_probe(&guard_ns) {
        Ok(probe) => probe,
        Err(snap) => {
            return Err(crate::errors::refusal(format!(
                "{}: swarm circuit breaker tripped for namespace '{}' (reason={}, cooldown_until={})",
                crate::swarm_guard::CODE_SWARM_GUARD_TRIPPED,
                snap.namespace,
                snap.reason.tag(),
                snap.cooldown_until_secs
            )));
        }
    };

    // v0.7.0 H1 (HIGH) — write-gate parity for the mutating
    // `capture_turn` verb. Pre-fix, L4 turn capture persisted a Memory
    // row WITHOUT passing through the K9 permission gate or the
    // K3/Task-1.9 governance gate that `memory_store` enforces, so a
    // governed namespace could be written via `memory_capture_turn`
    // ungated. L4 capture is a store-class write: we gate it under the
    // same `Op::MemoryStore` / `GovernedAction::Store` policy surface as
    // `memory_store`, against the resolved target namespace. A dedup-hit
    // is a no-op write, so gating before the idempotent transaction is
    // safe — a denied namespace refuses uniformly whether or not the
    // turn was already captured.
    {
        let gate_namespace = write.memory.namespace.clone();
        let gate_payload = json!({
            "id": write.memory.id,
            "title": write.memory.title,
            "namespace": gate_namespace,
        });

        use crate::permissions::{Op, PermissionContext};
        let ctx = PermissionContext {
            op: Op::MemoryStore,
            namespace: gate_namespace.clone(),
            agent_id: caller.to_string(),
            payload: gate_payload.clone(),
        };
        match crate::hooks::permission_eval::evaluate_permissions(&ctx, &[]) {
            crate::permissions::Decision::Allow | crate::permissions::Decision::Modify(_) => {}
            crate::permissions::Decision::Deny(reason) => {
                return Err(anyhow::Error::msg(crate::governance::deny_message(
                    ACTION_CAPTURE_TURN,
                    crate::governance::DenyGate::PermissionRule,
                    &reason,
                )));
            }
            crate::permissions::Decision::Ask(prompt) => {
                return Ok(json!({
                    "status": "ask",
                    "reason": prompt,
                    "action": ACTION_CAPTURE_TURN,
                    "namespace": gate_namespace,
                }));
            }
        }

        use crate::models::{GovernanceDecision, GovernedAction};
        // v0.9.0 G10.1 (#1827) — edge-parse the optional `capability`
        // param ONCE; inert unless `[capabilities].enabled`.
        let capability =
            crate::governance::capability::parse_presented_token(req.capability.as_deref(), caller)
                .map_err(|rej| {
                    crate::errors::refusal(crate::governance::capability::edge_reject_message(&rej))
                })?;
        // #2356 (W1A6-03) — `pre_governance_decision` mandatory-hook-presence
        // consult BEFORE the governance decision dispatches.
        crate::governance_gates::consult_pre_governance_decision_gate(
            &gate_namespace,
            "store",
            caller,
            Some(&write.memory.id),
        )
        .map_err(crate::errors::refusal)?;
        match crate::db::enforce_governance(
            conn,
            GovernedAction::Store,
            &gate_namespace,
            caller,
            Some(&write.memory.id),
            Some(caller),
            &gate_payload,
            capability.as_ref(),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?
        {
            GovernanceDecision::Allow => {}
            GovernanceDecision::Deny(refusal) => {
                // #3292 M7 — unowned-standard remedy: Owner + no resolvable
                // ns owner must not lock capture_turn for every caller.
                if !refusal.is_unowned_owner_lock() {
                    return Err(crate::errors::refusal(crate::governance::deny_message(
                        ACTION_CAPTURE_TURN,
                        crate::governance::DenyGate::Governance,
                        &refusal.reason,
                    )));
                }
            }
            GovernanceDecision::Pending(pending_id) => {
                return Ok(json!({
                    "status": "pending",
                    (field_names::PENDING_ID): pending_id,
                    "reason": crate::errors::msg::GOVERNANCE_REQUIRES_APPROVAL,
                    "action": ACTION_CAPTURE_TURN,
                    "namespace": gate_namespace,
                }));
            }
        }
    }

    // #2121 — `memory_capture_turn` is a TENANT-callable tool storing
    // verbatim caller content, so it never claims the substrate-authored
    // why_trace exemption (`substrate_authored = false`); under
    // AI_MEMORY_REQUIRE_WHY_TRACE=1 the caller supplies
    // `metadata.why_trace` or the write is refused at the insert gate.
    //
    // v1.0.0 #3587 U4 — the auto path derives the per-session index inside
    // the transaction; every gate above ran on the placeholder-index
    // `write`, which is identical in namespace + content (the only fields
    // the gates read), so gating stays uniform across both paths.
    let result = if auto_index {
        let req_for_build = req.clone();
        crate::storage::capture_turn_idempotent_auto(
            conn,
            &req.host_session_id,
            &req.content,
            false,
            |derived_index| {
                let mut indexed = req_for_build.clone();
                indexed.host_turn_index = derived_index;
                prepare_capture_turn(&indexed, caller)
            },
        )
        .map_err(anyhow::Error::msg)?
    } else {
        crate::storage::capture_turn_idempotent(conn, &write, false).map_err(anyhow::Error::msg)?
    };
    if !result.dedup_hit {
        guard_probe.disarm();
        if let Some(snap) = crate::swarm_guard::global_guard().record_write(&guard_ns, guard_tokens)
        {
            crate::storage::swarm_guard_stop::emit_trip_audit_sqlite(conn, &snap);
        }
    }
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    // #3393 — the envelope names the identity the row was attributed to,
    // so a caller can SEE what was stamped instead of trusting it.
    if result.dedup_hit {
        Ok(json!({
            "memory_id": result.memory_id,
            "dedup_hit": true,
            "layer": "L4",
            (param_names::AGENT_ID): caller,
            (field_names::ELAPSED_MS): elapsed_ms,
        }))
    } else {
        Ok(json!({
            "memory_id": result.memory_id,
            "dedup_hit": false,
            "layer": "L4",
            (param_names::AGENT_ID): caller,
            (field_names::ATTEST_LEVEL): attest_level,
            (field_names::ELAPSED_MS): elapsed_ms,
        }))
    }
}

/// v1.0.0 #3393 — the MCP `tools/call` entry: the caller is the #3549
/// authority principal (`AI_MEMORY_AGENT_ID` first; the handshake
/// `clientInfo.name` only through the canonical `ai:<client>@<hostname>`
/// derivation), exactly like every other write tool — never the raw
/// handshake string.
///
/// # Errors
/// Same contract as [`handle_capture_turn`], typed: this entry returns the
/// `anyhow`-typed inner result directly (the #3587 U4 shape — a new handler
/// adds NO legacy String-typed signature, QUAL-6); the MCP dispatcher in
/// `src/mcp/mod.rs` renders it into the legacy envelope via `Display` at
/// the one String-typed boundary.
pub(crate) fn handle_capture_turn_mcp(
    conn: &rusqlite::Connection,
    params: &Value,
    authority: &crate::identity::authority::Authority,
) -> anyhow::Result<Value> {
    handle_capture_turn_inner(conn, params, Some(authority.principal()), false)
}

/// v0.7.0 #1416 — backend-agnostic preparation of an L4 capture write.
///
/// Delegates to [`prepare::prepare_capture_turn_with_enrolled`] using
/// [`is_host_pubkey_enrolled`] (backed by [`L4_HOST_PUBKEY_ALLOWLIST_ENV`]).
pub fn prepare_capture_turn(
    req: &MemoryCaptureTurnRequest,
    caller: &str,
) -> Result<crate::models::CaptureTurnWrite, String> {
    prepare::prepare_capture_turn_with_enrolled(req, caller, is_host_pubkey_enrolled)
}

/// Variant of [`prepare_capture_turn`] accepting an explicit `is_operator` flag
/// for HTTP/CLI callers that have verified admin/operator trust (`NHI-P1-2`).
pub fn prepare_capture_turn_for_role(
    req: &MemoryCaptureTurnRequest,
    caller: &str,
    is_operator: bool,
) -> Result<crate::models::CaptureTurnWrite, String> {
    prepare::prepare_capture_turn_with_options(req, caller, is_operator, is_host_pubkey_enrolled)
}

/// Check the env-var allowlist for a host pubkey. Re-reads the env
/// on every call so operators can adjust enrollment without daemon
/// restart. An unset / empty env means no host signatures are
/// accepted (every signed-path call yields `HOST_PUBKEY_NOT_ENROLLED`)
/// — the conservative default per the v0.7.0 sole-authority rule.
fn is_host_pubkey_enrolled(pubkey: &[u8; 32]) -> bool {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64_STD;

    let Ok(raw) = std::env::var(L4_HOST_PUBKEY_ALLOWLIST_ENV) else {
        return false;
    };
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(bytes) = B64_STD.decode(entry)
            && bytes.len() == 32
            && bytes.as_slice() == pubkey
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod d1_6_1389_tests {
    //! D1.6 (#987) parity tests for the L4 `memory_capture_turn` tool.
    //! Shared helpers live at [`crate::parity_test_helpers`].
    use super::*;

    #[test]
    fn capture_turn_tool_metadata() {
        assert_eq!(MemoryCaptureTurnTool::name(), "memory_capture_turn");
        assert_eq!(MemoryCaptureTurnTool::family(), "lifecycle");
        // Description + docs are non-empty so the MCP capability
        // surface advertises a meaningful tool to discovery callers.
        assert!(!MemoryCaptureTurnTool::description().is_empty());
        assert!(!MemoryCaptureTurnTool::docs().is_empty());
    }

    #[test]
    fn input_schema_is_valid_json() {
        let schema = MemoryCaptureTurnTool::input_schema();
        // The schemars-derived schema must serialize as a JSON
        // object with required + properties keys per the JSON Schema
        // draft spec.
        let obj = schema.as_object().expect("schema is an object");
        assert!(
            obj.contains_key("properties"),
            "schema must advertise properties"
        );
        // Sanity-check that the four required fields are required.
        let required = obj
            .get("required")
            .and_then(Value::as_array)
            .expect("required is an array");
        let required_names: Vec<&str> = required.iter().filter_map(Value::as_str).collect();
        for name in &["host_session_id", "host_turn_index", "role", "content"] {
            assert!(
                required_names.contains(name),
                "required must include {name}"
            );
        }
    }
}

#[cfg(test)]
#[allow(unsafe_code)]
mod handler_tests {
    //! Root test fixtures + pinned #3393 / #3475 / #8168 items.
    //! Remaining handler, signature, and identity tests live in
    //! `capture_turn/capture_turn_tests.rs`.
    use super::*;

    pub(super) fn fresh_conn() -> rusqlite::Connection {
        crate::storage::open(std::path::Path::new(":memory:")).expect("open in-memory db")
    }

    /// Serialize the allowlist-env mutations across these tests.
    pub(super) fn allowlist_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(super) struct AllowlistGuard {
        prev: Option<String>,
    }
    impl AllowlistGuard {
        pub(super) fn set(value: Option<&str>) -> Self {
            let prev = std::env::var(L4_HOST_PUBKEY_ALLOWLIST_ENV).ok();
            unsafe {
                match value {
                    Some(v) => std::env::set_var(L4_HOST_PUBKEY_ALLOWLIST_ENV, v),
                    None => std::env::remove_var(L4_HOST_PUBKEY_ALLOWLIST_ENV),
                }
            }
            Self { prev }
        }
    }
    impl Drop for AllowlistGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.prev {
                    Some(v) => std::env::set_var(L4_HOST_PUBKEY_ALLOWLIST_ENV, v),
                    None => std::env::remove_var(L4_HOST_PUBKEY_ALLOWLIST_ENV),
                }
            }
        }
    }

    /// #3393 — a caller string that is not a valid agent id is REFUSED,
    /// not stamped. FAILS ON HEAD: the raw string lands in `metadata.agent_id`.
    #[test]
    fn capture_turn_invalid_raw_caller_is_refused_not_stamped_3393() {
        let conn = fresh_conn();
        let err = handle_capture_turn(
            &conn,
            &json!({
                "host_session_id": "s3393-raw",
                "host_turn_index": 0,
                "role": "user",
                "content": "raw handshake name"
            }),
            Some("Claude Code (beta)!"),
        )
        .expect_err("a non-identity caller must be refused");
        assert!(err.contains("INVALID_INPUT"), "{err}");
        assert!(err.contains("AI_MEMORY_AGENT_ID"), "{err}");
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM memories", [], |r| r.get(0))
            .expect("count");
        assert_eq!(n, 0, "nothing may be stamped on refusal");
    }
}

#[cfg(test)]
#[path = "capture_turn/capture_turn_tests.rs"]
mod capture_turn_tests;

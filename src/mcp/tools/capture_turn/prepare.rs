// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Request schema and backend-agnostic preparation for L4 `memory_capture_turn`.
//!
//! Extracted from `src/mcp/tools/capture_turn.rs` to keep the root handler
//! module under its QUAL-10 size ceiling while preserving the exact wire
//! schema, validation, Ed25519 signature verification, and `SignedEvent`
//! construction shared by MCP, CLI, and HTTP surfaces across both backends.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::mcp::param_names;
use crate::models::{Memory, MemoryKind, Tier, field_names};
use crate::signed_events::{self, SignedEvent};

/// `memory_capture_turn` request body per RFC-0001 §"Tool input schema".
///
/// Field-by-field doc comments become the schemars-generated
/// `description` strings in the MCP `inputSchema`. The schema doubles
/// as the wire contract for every MCP-aware host that volunteers
/// turns.
// Per the #1052 wire-truthfulness decision (Agent-4 F2): no MCP
// tool-request struct carries `deny_unknown_fields`. The wire schema
// must not advertise `additionalProperties: false` while the runtime
// stays permissive. For an L4 multi-host ingest surface this is
// load-bearing — a host that adds a top-level field must not have its
// turns rejected wholesale (the #1052 rationale cites exactly "clients
// with newer field sets"). Unknown extra fields are tolerated and
// ignored; missing REQUIRED fields still error via serde. Arbitrary
// host-specific data belongs in `metadata`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct MemoryCaptureTurnRequest {
    /// Opaque identifier the host issues per conversation session.
    /// Stable across turns within a session; distinct across
    /// sessions. Used as one half of the dedup key
    /// `(host_session_id, host_turn_index)`.
    pub host_session_id: String,

    /// Monotonically increasing per-`(host_session_id)` turn counter.
    /// Starts at 0 for the first turn. The substrate uses
    /// `(host_session_id, host_turn_index)` as the canonical dedup
    /// key so re-delivery of the same turn is idempotent.
    pub host_turn_index: i64,

    /// Speaker classification — `user` / `assistant` / `tool_use` /
    /// `tool_result` / `system` / `other`. Drives downstream
    /// memory_kind assignment in the v0.8 decision-detector
    /// classifier.
    pub role: String,

    /// Verbatim turn text. The substrate preserves this byte-for-byte;
    /// classifiers run separately downstream via the existing
    /// atomiser / curator surface.
    pub content: String,

    /// Identifier for the host implementation (e.g. `"claude-code"`,
    /// `"codex"`, `"gemini"`, `"cursor"`, `"cline"`). Surfaced in the
    /// audit trail + the operator-facing per-host coverage report.
    /// When omitted, defaults to `"unknown"`.
    #[serde(default)]
    pub host_kind: Option<String>,

    /// Version string for the host implementation. Surfaced in the
    /// audit trail so future format drift can be diagnosed by host
    /// version.
    #[serde(default)]
    pub host_version: Option<String>,

    /// Summaries of tool calls made during this turn. Each entry is
    /// `{tool: string, brief: string}`. Non-empty lists are persisted
    /// verbatim under `metadata.tool_calls` (matching L2/L3 recovery
    /// in `recover::mod`).
    #[serde(default)]
    pub tool_calls: Vec<ToolCallSummary>,

    /// RFC339 instant the host emitted the turn. Used as the
    /// recovered memory's `created_at` so the timeline matches the
    /// original conversation rather than the capture-call wall-clock.
    /// When omitted, the substrate stamps with its current clock.
    #[serde(default)]
    pub timestamp_iso: Option<String>,

    /// Optional Ed25519 signature over the canonical-bytes encoding
    /// `host_session_id || 0x00 || host_turn_index || 0x00 || role ||
    /// 0x00 || content`. When present + verified, the substrate
    /// writes `attest_level = "signed_by_peer"` on the resulting
    /// memory. When absent, `attest_level = "self_signed"`.
    #[serde(default)]
    pub host_signature_b64: Option<String>,

    /// Ed25519 pubkey the substrate should verify
    /// `host_signature_b64` against. The pubkey MUST be pre-enrolled
    /// via the existing federation peer-allowlist mechanism.
    /// Unenrolled pubkeys cause the call to fail with
    /// `HOST_PUBKEY_NOT_ENROLLED`.
    #[serde(default)]
    pub host_pubkey_b64: Option<String>,

    /// Substrate namespace the turn lands in. Defaults to the
    /// agent's resolved default namespace per the calling context.
    #[serde(default)]
    pub namespace: Option<String>,

    /// Optional arbitrary metadata the host wants to preserve
    /// alongside the turn. Reserved keys (`agent_id`, `entity_id`,
    /// `mentioned_entity_id`) follow the existing
    /// `crate::validate::RequestValidator` rules.
    #[serde(default)]
    pub metadata: Option<Value>,

    // v0.9.0 G10.1 (#1827) — optional macaroon capability token. Plain `//`
    // so schemars emits only the concise attribute description.
    #[serde(default)]
    #[schemars(
        description = "#1827 capability token (cap1:..) — may flip a governance Deny/Pending on this turn capture to Allow within its caveats."
    )]
    pub capability: Option<String>,
}

/// Summary of one tool call within an assistant turn. Mirrors the
/// `crate::recover::parsers::ToolCallSummary` shape so L2/L3 +
/// L4 capture surfaces produce the same downstream memory shape.
// Wire-truthful permissive per #1052 (see MemoryCaptureTurnRequest).
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct ToolCallSummary {
    /// Tool name (e.g. `"Bash"`, `"Read"`,
    /// `"mcp__memory__memory_store"`).
    pub tool: String,
    /// One-line target/brief. For `Bash`, the `description` arg; for
    /// `Read`, the file path; for an MCP tool, the first 1-2 fields
    /// of the request struct. Truncated to 200 chars by convention.
    pub brief: String,
}

/// v0.7.0 #1416 — backend-agnostic preparation of an L4 capture write.
///
/// Performs every step that does NOT touch the database — agent_id
/// agreement (#1413), canonical-bytes hashing, host-signature
/// verification (#1414), and construction of the [`Memory`] plus the
/// [`SignedEvent`] audit row (#1415) — and returns a ready-to-write
/// [`crate::models::CaptureTurnWrite`]. Both surfaces hand the bundle to
/// the dedup-keyed transaction: the MCP sqlite handler via
/// `crate::storage::capture_turn_idempotent`, the HTTP route via
/// `app.store.capture_turn_idempotent` (sqlite OR postgres). Keeping the
/// verification here means it is enforced identically across both
/// surfaces and both backends — no adapter can skip it.
pub(super) fn prepare_capture_turn_with_enrolled(
    req: &MemoryCaptureTurnRequest,
    caller: &str,
    is_enrolled: impl Fn(&[u8; 32]) -> bool,
) -> Result<crate::models::CaptureTurnWrite, String> {
    // #1413 — agent_id agreement. A caller-stamped `metadata.agent_id`
    // MUST equal the resolved caller, else an attacker with access to
    // the surface could forge memories attributed to other identities.
    if let Some(meta_agent) = req
        .metadata
        .as_ref()
        .and_then(|v| v.get(param_names::AGENT_ID))
        .and_then(|v| v.as_str())
        && meta_agent != caller
    {
        return Err(format!(
            "INVALID_INPUT: metadata.agent_id ({meta_agent:?}) does not match resolved caller ({caller:?})"
        ));
    }

    // #1414 — canonical-bytes + host-signature verification. Cases:
    //   (sig, pubkey) both Some → check allowlist + verify Ed25519
    //   exactly one Some → INVALID_INPUT (paired-fields contract)
    //   both None → unsigned ("self_signed") capture path
    let canonical = format!(
        "{}\0{}\0{}\0{}",
        &req.host_session_id, req.host_turn_index, &req.role, &req.content
    );
    let sha_vec = {
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        hasher.finalize().to_vec()
    };

    let (sig_bytes_opt, attest_level): (Option<Vec<u8>>, String) =
        verify_host_signature(req, canonical.as_bytes(), is_enrolled)?;

    let host_kind = req.host_kind.as_deref().unwrap_or("unknown").to_string();
    let now_iso = chrono::Utc::now().to_rfc3339();
    let created_at = req.timestamp_iso.clone().unwrap_or_else(|| now_iso.clone());

    let mut tags = vec![
        "captured-via-l4".to_string(),
        format!("host:{host_kind}"),
        format!("role:{}", req.role),
        format!("attest:{attest_level}"),
    ];
    if let Some(hv) = req.host_version.as_deref() {
        tags.push(format!("host-version:{hv}"));
    }

    // Title MUST be unique per (host_session_id, host_turn_index)
    // because the substrate's `storage::insert` upserts on
    // `(title, namespace)`; without host_session_id in the title,
    // two distinct sessions whose turn N has the same role would
    // collide on the same memory row.
    let title = format!(
        "L4 capture {} {} turn {} ({})",
        host_kind, req.host_session_id, req.host_turn_index, req.role
    );

    // #1413 — stamp `metadata.agent_id` with the resolved caller so the
    // inserted memory carries the authenticated identity. Synthesize an
    // object when absent; patch when present without agent_id; preserve
    // verbatim when present with a matching agent_id (checked above).
    let metadata = {
        let mut m = req.metadata.clone().unwrap_or_else(|| json!({}));
        // #8443 (arXiv 2610.38209): `content_principal` is server-stamped; a
        // caller-supplied value is dropped on this ingress too (MCP, HTTP, CLI
        // and both backends share this builder).
        crate::role_grounding::strip_content_principal(&mut m);
        if let Some(obj) = m.as_object_mut() {
            // #10787 — persist non-empty `tool_calls` under `metadata.tool_calls`
            // matching L2/L3 `recover::mod`. Empty lists leave metadata untouched.
            if !req.tool_calls.is_empty() {
                let serialized = serde_json::to_value(&req.tool_calls)
                    .map_err(|e| format!("INVALID_INPUT: failed to serialize tool_calls: {e}"))?;
                obj.insert(field_names::TOOL_CALLS.to_string(), serialized);
            }
            obj.entry("agent_id".to_string())
                .or_insert_with(|| Value::String(caller.to_string()));
            // #3548 — persist the L4 write attestation this path COMPUTES
            // (`self_signed` for an unsigned capture, `signed_by_peer` for a
            // host-signed one) onto the memory's OWN `metadata.attest_level`,
            // matching this fn's documented contract and the `signed_events`
            // row / response envelope that already carry it. Before this the
            // captured memory carried NO attest_level, so recall's
            // `content_attestation` (a verbatim pass-through of this field)
            // under-reported every captured turn as `claimed` — the stamp was
            // missing at the WRITER, not misread at the reader.
            // The value passes the OWNER's gate (`identity::verify`): a member
            // of the closed memory stamp set or a refused write — never an
            // unlisted fifth value stamped by accident (#3548).
            let stamped = crate::identity::verify::memory_stamp_value(&attest_level)?;
            obj.insert(
                field_names::ATTEST_LEVEL.to_string(),
                Value::String(stamped.to_string()),
            );
        }
        // v1.0.0 (#1945, spec §4) — a captured turn's `Observation` kind is
        // assigned by the L4 capture channel, not caller-declared:
        // `channel_derived` provenance.
        crate::models::KindProvenance::ChannelDerived.stamp(&mut m);
        m
    };

    let mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Long,
        // v0.7.0 F-E4 fix (#1436): route through DEFAULT_NAMESPACE
        // SSOT at src/lib.rs:266 instead of the bare literal.
        namespace: req
            .namespace
            .clone()
            .unwrap_or_else(|| crate::DEFAULT_NAMESPACE.to_string()),
        title,
        content: req.content.clone(),
        tags,
        priority: 5,
        confidence: 1.0,
        source: "host".to_string(),
        metadata,
        created_at,
        updated_at: now_iso.clone(),
        last_accessed_at: Some(now_iso.clone()),
        memory_kind: MemoryKind::Observation,
        ..Memory::default()
    };

    // v0.7.0 #1415 — audit-chain row appended inside the same tx as the
    // data rows (by the store method) so audit can prove L4 caught the
    // turn; attest_level reflects whether the host provided a verified
    // Ed25519 signature (#1414).
    let signed_event = SignedEvent {
        id: uuid::Uuid::new_v4().to_string(),
        agent_id: caller.to_string(),
        event_type: signed_events::event_types::MEMORY_CAPTURE_TURN.to_string(),
        payload_hash: sha_vec.clone(),
        signature: sig_bytes_opt,
        attest_level,
        timestamp: now_iso,
        ..SignedEvent::default()
    };

    Ok(crate::models::CaptureTurnWrite {
        memory: mem,
        sha256: sha_vec,
        host_kind,
        host_session_id: req.host_session_id.clone(),
        host_turn_index: req.host_turn_index,
        recovered_at_ms: chrono::Utc::now().timestamp_millis(),
        signed_event,
    })
}

/// v0.7.0 #1414 — parse + verify the host signature pair, returning
/// `(sig_bytes_opt, attest_level)` for downstream use in the
/// signed_events row.
///
/// Contract:
/// - both `host_signature_b64` and `host_pubkey_b64` present →
///   pubkey allowlist check → Ed25519 verify → ("signed_by_peer")
/// - exactly one of the two present → `INVALID_INPUT` (paired-fields)
/// - both absent → (`None`, "self_signed")
fn verify_host_signature(
    req: &MemoryCaptureTurnRequest,
    canonical_bytes: &[u8],
    is_enrolled: impl Fn(&[u8; 32]) -> bool,
) -> Result<(Option<Vec<u8>>, String), String> {
    match (
        req.host_signature_b64.as_deref(),
        req.host_pubkey_b64.as_deref(),
    ) {
        (None, None) => Ok((
            None,
            crate::models::AttestLevel::SelfSigned.as_str().to_string(),
        )),
        (Some(_), None) | (None, Some(_)) => Err(
            "INVALID_INPUT: host_signature_b64 and host_pubkey_b64 must both be present or both absent"
                .to_string(),
        ),
        (Some(sig_b64), Some(pubkey_b64)) => {
            let pubkey_bytes = B64_STD
                .decode(pubkey_b64)
                .map_err(|e| format!("INVALID_INPUT: host_pubkey_b64 not valid base64: {e}"))?;
            let pubkey_arr: [u8; 32] = pubkey_bytes.try_into().map_err(|_| {
                "INVALID_INPUT: host_pubkey_b64 must decode to 32 bytes (Ed25519)".to_string()
            })?;

            if !is_enrolled(&pubkey_arr) {
                return Err(format!("HOST_PUBKEY_NOT_ENROLLED: {pubkey_b64}"));
            }

            let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pubkey_arr).map_err(
                |e| format!("INVALID_INPUT: host_pubkey_b64 not a valid Ed25519 key: {e}"),
            )?;

            let sig_bytes = B64_STD
                .decode(sig_b64)
                .map_err(|e| format!("INVALID_INPUT: host_signature_b64 not valid base64: {e}"))?;
            let sig_arr: [u8; 64] = sig_bytes.clone().try_into().map_err(|_| {
                "INVALID_INPUT: host_signature_b64 must decode to 64 bytes (Ed25519)".to_string()
            })?;
            let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);

            verifying_key
                .verify_strict(canonical_bytes, &signature)
                .map_err(|e| format!("INVALID_INPUT: signature_verification_failed: {e}"))?;

            Ok((
                Some(sig_bytes),
                crate::models::AttestLevel::SignedByPeer
                    .as_str()
                    .to_string(),
            ))
        }
    }
}

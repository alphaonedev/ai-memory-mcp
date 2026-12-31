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

use crate::models::{Memory, MemoryKind, Tier, field_names};
use crate::param_names;
use crate::signed_events::{self, SignedEvent};

/// #10830 (`S3-P1-3`) — domain-separation tag for v2 canonical CBOR
/// `memory_capture_turn` host signatures covering every security-relevant
/// field (`namespace`, `agent_id`, `timestamp_iso`, `tool_calls`, `metadata`).
pub const CAPTURE_TURN_V2_DST: &str = "ai-memory/capture-turn/v2";

/// #10843 — closed set of accepted `memory_capture_turn.role` wire values.
/// Shared by both runtime validation (`prepare_capture_turn_with_options`) and
/// the MCP JSON Schema inline `enum` (`schema_enum::capture_turn_role`).
pub const VALID_CAPTURE_TURN_ROLES: [&str; 6] = [
    crate::recover::parsers::TurnRole::User.as_str(),
    crate::recover::parsers::TurnRole::Assistant.as_str(),
    crate::recover::parsers::TurnRole::ToolUse.as_str(),
    crate::recover::parsers::TurnRole::ToolResult.as_str(),
    "system",
    crate::recover::parsers::TurnRole::Other.as_str(),
];

/// #10830 (`NHI-P1-2`) — optional environment override for `memory_capture_turn`
/// retention TTL in seconds (`0` disables expiry; unset defaults to
/// [`DEFAULT_CAPTURE_TURN_TTL_SECS`]).
pub const CAPTURE_TURN_TTL_SECS_ENV: &str = "AI_MEMORY_CAPTURE_TURN_TTL_SECS";

/// #10830 (`NHI-P1-2`) — default retention TTL for `memory_capture_turn`
/// `Tier::Mid` rows: 30 days, sourced from [`crate::SECS_PER_DAY`].
pub const DEFAULT_CAPTURE_TURN_TTL_SECS: i64 = 30 * crate::SECS_PER_DAY;

/// #10830 (`S3-P1-3`) — canonical CBOR v2 signable surface for
/// `memory_capture_turn` (`_dst = "ai-memory/capture-turn/v2"`).
#[derive(Debug, Clone)]
pub struct SignableCaptureTurnV2<'a> {
    pub host_session_id: &'a str,
    pub host_turn_index: i64,
    pub role: &'a str,
    pub content: &'a str,
    pub namespace: &'a str,
    pub agent_id: &'a str,
    pub timestamp_iso: Option<&'a str>,
    pub tool_calls: &'a [ToolCallSummary],
    pub metadata: Option<&'a Value>,
}

impl SignableCaptureTurnV2<'_> {
    /// Encode as RFC 8949 §4.2.1 length-first deterministic CBOR.
    ///
    /// # Errors
    /// Returns a caller-facing `INVALID_INPUT` error if JSON/CBOR encoding fails.
    pub fn canonical_cbor(&self) -> Result<Vec<u8>, String> {
        let metadata_val = match self.metadata {
            Some(v) => {
                let canon = canonicalize_json(v);
                let s = serde_json::to_string(&canon).map_err(|e| {
                    format!("INVALID_INPUT: failed to encode canonical metadata: {e}")
                })?;
                ciborium::Value::Text(s)
            }
            None => ciborium::Value::Null,
        };
        let tool_calls_val = ciborium::Value::Array(
            self.tool_calls
                .iter()
                .map(|tc| {
                    // RFC 8949 §4.2.1 key order: "tool" (len 4), "brief" (len 5).
                    ciborium::Value::Map(vec![
                        (
                            ciborium::Value::Text("tool".to_string()),
                            ciborium::Value::Text(tc.tool.clone()),
                        ),
                        (
                            ciborium::Value::Text("brief".to_string()),
                            ciborium::Value::Text(tc.brief.clone()),
                        ),
                    ])
                })
                .collect(),
        );
        let ts_val = match self.timestamp_iso {
            Some(ts) => ciborium::Value::Text(ts.to_string()),
            None => ciborium::Value::Null,
        };
        // RFC 8949 §4.2.1 canonical map key order (UTF-8 byte length first,
        // then bytewise lexicographical order):
        //   4: _dst, role | 7: content | 8: agent_id, metadata | 9: namespace
        //  10: tool_calls | 13: timestamp_iso | 15: host_session_id, host_turn_index
        const KEY_TOOL_CALLS: &str = "tool_calls";
        let map = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("_dst".to_string()),
                ciborium::Value::Text(CAPTURE_TURN_V2_DST.to_string()),
            ),
            (
                ciborium::Value::Text("role".to_string()),
                ciborium::Value::Text(self.role.to_string()),
            ),
            (
                ciborium::Value::Text("content".to_string()),
                ciborium::Value::Text(self.content.to_string()),
            ),
            (
                ciborium::Value::Text("agent_id".to_string()),
                ciborium::Value::Text(self.agent_id.to_string()),
            ),
            (ciborium::Value::Text("metadata".to_string()), metadata_val),
            (
                ciborium::Value::Text("namespace".to_string()),
                ciborium::Value::Text(self.namespace.to_string()),
            ),
            (
                ciborium::Value::Text(KEY_TOOL_CALLS.to_string()),
                tool_calls_val,
            ),
            (ciborium::Value::Text("timestamp_iso".to_string()), ts_val),
            (
                ciborium::Value::Text("host_session_id".to_string()),
                ciborium::Value::Text(self.host_session_id.to_string()),
            ),
            (
                ciborium::Value::Text("host_turn_index".to_string()),
                ciborium::Value::Integer(self.host_turn_index.into()),
            ),
        ]);
        let mut buf = Vec::new();
        ciborium::into_writer(&map, &mut buf)
            .map_err(|e| format!("INVALID_INPUT: encode SignableCaptureTurnV2 CBOR: {e}"))?;
        Ok(buf)
    }
}

/// Recursively sort JSON object keys so `metadata` produces byte-identical
/// canonical output independent of insertion order.
fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::with_capacity(map.len());
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), canonicalize_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Resolve the configured `memory_capture_turn` retention TTL in seconds
/// (`NHI-P1-2`). Unset, non-positive (`<= 0`), or unparseable values fail
/// closed to [`DEFAULT_CAPTURE_TURN_TTL_SECS`] (matching
/// `ARCHITECTURE_REFERENCE.md` row 216; never grants unbounded retention on `0`).
#[must_use]
pub fn resolve_capture_turn_ttl_secs(raw: Option<&str>) -> Option<i64> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(v) => match v.parse::<i64>() {
            Ok(n) if n > 0 => Some(n),
            _ => Some(DEFAULT_CAPTURE_TURN_TTL_SECS),
        },
        None => Some(DEFAULT_CAPTURE_TURN_TTL_SECS),
    }
}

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
    #[schemars(schema_with = "crate::schema_enum::capture_turn_role")]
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
    prepare_capture_turn_with_options(req, caller, false, is_enrolled)
}

pub(super) fn prepare_capture_turn_with_options(
    req: &MemoryCaptureTurnRequest,
    caller: &str,
    is_operator: bool,
    is_enrolled: impl Fn(&[u8; 32]) -> bool,
) -> Result<crate::models::CaptureTurnWrite, String> {
    // #10843 — validate `role` against the closed vocabulary before signature
    // verification or storage writes (covers MCP, HTTP, and CLI surfaces).
    if !VALID_CAPTURE_TURN_ROLES.contains(&req.role.as_str()) {
        return Err(format!(
            "INVALID_INPUT: invalid role {:?}; expected one of: {}",
            req.role,
            VALID_CAPTURE_TURN_ROLES.join(", ")
        ));
    }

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

    let resolved_namespace = req
        .namespace
        .clone()
        .unwrap_or_else(|| crate::DEFAULT_NAMESPACE.to_string());

    // #1414 + #10830 (`S3-P1-3`) — build BOTH the v2 length-first CBOR bundle
    // covering `namespace`, `agent_id`, `timestamp_iso`, `tool_calls`, and
    // `metadata` AND the legacy v1 byte string (which rejects embedded NUL
    // bytes to prevent delimiter injection).
    let signable_v2 = SignableCaptureTurnV2 {
        host_session_id: &req.host_session_id,
        host_turn_index: req.host_turn_index,
        role: &req.role,
        content: &req.content,
        namespace: &resolved_namespace,
        agent_id: caller,
        timestamp_iso: req.timestamp_iso.as_deref(),
        tool_calls: &req.tool_calls,
        metadata: req.metadata.as_ref(),
    };
    let canonical_v2 = signable_v2.canonical_cbor()?;
    let canonical_v1 = format!(
        "{}\0{}\0{}\0{}",
        req.host_session_id, req.host_turn_index, req.role, req.content
    );
    let has_nul_in_v1 =
        req.host_session_id.contains('\0') || req.role.contains('\0') || req.content.contains('\0');

    let (sig_bytes_opt, attest_level, used_v2): (Option<Vec<u8>>, String, bool) =
        verify_host_signature(
            req,
            &canonical_v2,
            canonical_v1.as_bytes(),
            has_nul_in_v1,
            is_enrolled,
        )?;

    let sha_vec = {
        let mut hasher = Sha256::new();
        if used_v2 {
            hasher.update(&canonical_v2);
        } else {
            hasher.update(canonical_v1.as_bytes());
        }
        hasher.finalize().to_vec()
    };

    let host_kind = req.host_kind.as_deref().unwrap_or("unknown").to_string();
    let now_dt = chrono::Utc::now();
    let now_iso = now_dt.to_rfc3339();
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

    let title = format!(
        "L4 capture {} {} turn {} ({})",
        host_kind, req.host_session_id, req.host_turn_index, req.role
    );

    let metadata = {
        let mut m = req.metadata.clone().unwrap_or_else(|| json!({}));
        crate::role_grounding::strip_content_principal(&mut m);
        if let Some(obj) = m.as_object_mut() {
            if !req.tool_calls.is_empty() {
                let serialized = serde_json::to_value(&req.tool_calls)
                    .map_err(|e| format!("INVALID_INPUT: failed to serialize tool_calls: {e}"))?;
                obj.insert(field_names::TOOL_CALLS.to_string(), serialized);
            }
            obj.entry("agent_id".to_string())
                .or_insert_with(|| Value::String(caller.to_string()));
            let stamped = crate::identity::verify::memory_stamp_value(&attest_level)?;
            obj.insert(
                field_names::ATTEST_LEVEL.to_string(),
                Value::String(stamped.to_string()),
            );
        }
        crate::models::KindProvenance::ChannelDerived.stamp(&mut m);
        m
    };

    // #10830 (`NHI-P1-2`) — default `memory_capture_turn` to `Tier::Mid` with
    // configurable retention TTL (`AI_MEMORY_CAPTURE_TURN_TTL_SECS`, default
    // 30 days) and enforce non-operator caps (`G-03b`).
    let ttl_env = std::env::var(CAPTURE_TURN_TTL_SECS_ENV).ok();
    let ttl_secs = resolve_capture_turn_ttl_secs(ttl_env.as_deref());
    let expires_at = ttl_secs.map(|s| {
        chrono::TimeDelta::try_seconds(s)
            .and_then(|delta| now_dt.checked_add_signed(delta))
            .unwrap_or_else(|| now_dt + chrono::TimeDelta::seconds(DEFAULT_CAPTURE_TURN_TTL_SECS))
            .to_rfc3339()
    });

    let mut mem = Memory {
        id: uuid::Uuid::new_v4().to_string(),
        tier: Tier::Mid,
        namespace: resolved_namespace,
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
        expires_at,
        memory_kind: MemoryKind::Observation,
        ..Memory::default()
    };

    // #10830 (`NHI-P1-2`) — enforce non-operator caps (`G-03b`) so raw captured
    // turns cannot bypass corroboration confidence / priority / tier caps.
    let _ = crate::corroboration::apply_create_corroboration_policy(
        &mut mem,
        caller,
        is_operator,
        crate::corroboration::active_corroboration_config(),
        ttl_secs,
        &now_dt,
    );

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

/// v0.7.0 #1414 + #10830 (`S3-P1-3`) — parse + verify the host signature pair,
/// returning `(sig_bytes_opt, attest_level, used_v2)`.
///
/// Verifies `SignableCaptureTurnV2` CBOR first with `verify_strict`; falls
/// back to legacy v1 ONLY when none of `(host_session_id, role, content)`
/// contains an embedded NUL byte (`\0`).
fn verify_host_signature(
    req: &MemoryCaptureTurnRequest,
    canonical_v2: &[u8],
    canonical_v1: &[u8],
    has_nul_in_v1: bool,
    is_enrolled: impl Fn(&[u8; 32]) -> bool,
) -> Result<(Option<Vec<u8>>, String, bool), String> {
    match (
        req.host_signature_b64.as_deref(),
        req.host_pubkey_b64.as_deref(),
    ) {
        (None, None) => Ok((
            None,
            crate::models::AttestLevel::SelfSigned.as_str().to_string(),
            false,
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

            if verifying_key.verify_strict(canonical_v2, &signature).is_ok() {
                return Ok((
                    Some(sig_bytes),
                    crate::models::AttestLevel::SignedByPeer
                        .as_str()
                        .to_string(),
                    true,
                ));
            }

            if has_nul_in_v1 {
                return Err(
                    "INVALID_INPUT: NUL byte rejected in legacy v1 capture_turn signature; \
                     use SignableCaptureTurnV2"
                        .to_string(),
                );
            }

            verifying_key
                .verify_strict(canonical_v1, &signature)
                .map_err(|e| format!("INVALID_INPUT: signature_verification_failed: {e}"))?;

            Ok((
                Some(sig_bytes),
                crate::models::AttestLevel::SignedByPeer
                    .as_str()
                    .to_string(),
                false,
            ))
        }
    }
}

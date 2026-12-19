// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! MCP `memory_atomise` handler — v0.7.0 WT-1-C.
//!
//! Wraps the [`crate::atomisation::Atomiser`] substrate primitive from
//! WT-1-B (the engine that decomposes a coarse-grained memory into
//! atomic propositions and re-writes them as first-class memories with
//! `derives_from` provenance) as a curator-pass MCP tool in the same
//! family / profile group as `memory_consolidate` and `memory_reflect`.
//!
//! # Tier gating
//!
//! Atomisation requires the curator LLM, so:
//!
//! * `Keyword` → returns the "tier-locked" advisory envelope
//!   (informational; not a JSON-RPC error). The advisory shape mirrors
//!   the rest of the v0.7 tier-gated tools.
//! * `Semantic` / `Smart` / `Autonomous` → forwarded to
//!   `atomiser.atomise()`. The atomiser itself short-circuits with
//!   `AtomiseError::TierLocked` when the engine's resolved tier is
//!   `Keyword`, but the dispatcher only calls into this handler with
//!   an Atomiser if the daemon has LLM, so the second guard is the
//!   defense-in-depth layer.
//!
//! # Error mapping
//!
//! Per the WT-1-C brief:
//!
//! * `NotFound` → `Err("MEMORY_NOT_FOUND: ...")` (collapses to MCP
//!   `isError: true` per the spec; the prefix is the wire-stable
//!   code clients branch on).
//! * `AlreadyAtomised` → 200 OK with `{already_atomised: true,
//!   existing_atom_ids: [...]}` — INFORMATIONAL, not an error. This is
//!   load-bearing: idempotent re-calls are the happy path on the
//!   curator-pass retry contract.
//! * `TierLocked` → 200 OK with a tier-locked advisory envelope
//!   (`{tier-locked: "memory_atomise requires smart tier or higher",
//!   current_tier, required_tier}`).
//! * `CuratorFailed` → `Err("CURATOR_FAILED: ...")` with the parser
//!   diagnostic.
//! * `SourceTooSmall` → 200 OK with `{source_too_small: true,
//!   message}`.
//! * `GovernanceRefused` → `Err("GOVERNANCE_REFUSED atom[N]: ...")`
//!   carrying the refused atom index. Prior atoms in the batch were
//!   committed; the caller can list them via `memory_atomise`'s next
//!   call with `force_re_atomise=false` (the AlreadyAtomised path) if
//!   it wants to see what made it through before the refusal.
//!
//! # MCP error-envelope convention
//!
//! Per the v0.7 MCP-spec compliance work (see `mcp::handle_request`'s
//! 2025-03-26 §"Tool result" comment), handler-level errors collapse
//! to a successful JSON-RPC result with `isError: true` and a text
//! body. The string codes (`MEMORY_NOT_FOUND`, `CURATOR_FAILED`,
//! `GOVERNANCE_REFUSED`) are the wire-stable discriminators clients
//! key off. The brief's reference to "JSON-RPC -32602/-32603" is the
//! pre-MCP-spec semantic intent; the on-wire shape follows
//! `crate::mcp::tools::reflect`'s `REFLECTION_DEPTH_EXCEEDED`
//! convention.

use crate::models::field_names;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::atomisation::{AtomiseError, Atomiser};
use crate::config::FeatureTier;
use crate::mcp::param_names;

/// Handler-side bundle. Keeps the [`Atomiser`] (the WT-1-B engine)
/// behind an `Arc` so the dispatcher can construct one at server boot
/// and re-use it across every `memory_atomise` call.
///
/// `tier` is the daemon's resolved feature tier. The handler consults
/// it BEFORE asking the atomiser to do any work so the keyword-tier
/// short-circuit doesn't need a DB read.
pub struct AtomiseToolHandler {
    pub atomiser: Arc<Atomiser>,
    /// Daemon's resolved feature tier. Retained as defense-in-depth
    /// so a future caller that wires the handler outside the
    /// MCP-server context (e.g. an HTTP daemon surface) still has the
    /// tier available without re-plumbing the resolver. The MCP path
    /// passes its own `tier` to [`handle_atomise`] which short-
    /// circuits BEFORE consulting the handler, so the two values are
    /// kept in sync by construction.
    #[allow(dead_code)]
    pub tier: FeatureTier,
}

impl AtomiseToolHandler {
    /// Construct a handler with the supplied atomiser and tier.
    #[must_use]
    pub fn new(atomiser: Arc<Atomiser>, tier: FeatureTier) -> Self {
        Self { atomiser, tier }
    }
}

/// Required-tier label for the tier-locked advisory envelope. Surfaced
/// in the response so an agent on the keyword tier knows which tier
/// hint to pass on restart.
const REQUIRED_TIER: &str = "smart";

/// #3064 lane L-PGP family F5 — the validated `memory_atomise` arguments the
/// atomisation ENGINE needs once the tier gate has cleared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomiseArgs {
    /// The memory to atomise. Non-empty; validated by [`atomise_precheck`].
    pub memory_id: String,
    /// Target atom size, defaulted and range-checked by [`atomise_precheck`].
    pub max_atom_tokens: u32,
    /// Re-atomise a source that already has atoms.
    pub force_re_atomise: bool,
}

/// #3064 lane L-PGP family F5 — the outcome of the DB-FREE `memory_atomise`
/// prologue.
#[derive(Debug, Clone, PartialEq)]
pub enum AtomisePrecheck {
    /// The call is fully answered WITHOUT any storage access — the tier-locked
    /// advisory envelope.
    TierLocked(Value),
    /// The tier gate cleared AND a handler is present, so the
    /// `rusqlite::Connection`-bound atomisation engine must run.
    EngineRequired(AtomiseArgs),
}

/// The substrate-wide tier-locked advisory envelope for `memory_atomise`
/// (200 OK, NOT a JSON-RPC error — the v0.7 tier-gated-surface convention).
/// One construction site so every surface emits byte-identical bytes.
fn tier_locked_envelope(tier: FeatureTier) -> Value {
    json!({
        (field_names::TIER_LOCKED): "memory_atomise requires smart tier or higher",
        (field_names::CURRENT_TIER): tier.as_str(),
        (field_names::REQUIRED_TIER): REQUIRED_TIER,
    })
}

/// #3064 lane L-PGP family F5 — the DB-FREE prologue of [`handle_atomise`]:
/// argument validation followed by the tier / handler short-circuit.
///
/// Extracted so a surface that provably owns NO [`AtomiseToolHandler`] can
/// answer the request without taking a storage connection at all. That is
/// precisely what makes `POST /api/v1/memory_atomise` safe on a
/// postgres-backed daemon: not a port of the engine (which is
/// `rusqlite::Connection`-bound and lives on the MCP dispatch path), but the
/// STRUCTURAL fact that the HTTP path never reaches it — its call site has
/// always passed `handler: None`.
///
/// Reaching `EngineRequired` REQUIRES `handler_present`, so a caller passing
/// `false` can rely on `TierLocked` (or an `Err`) being the only outcomes —
/// and if that ever stops holding, such a caller is confronted with a variant
/// it must handle rather than silently acquiring a connection to whichever
/// database happens to be wired up.
///
/// # Errors
///
/// The same argument-validation refusals `handle_atomise` has always
/// returned, in the same order, with the same messages.
pub fn atomise_precheck(
    params: &Value,
    tier: FeatureTier,
    handler_present: bool,
) -> Result<AtomisePrecheck, String> {
    // ── Argument validation ─────────────────────────────────────────
    let memory_id = params
        .get(param_names::MEMORY_ID)
        .ok_or(crate::errors::msg::MEMORY_ID_REQUIRED)?
        .as_str()
        .ok_or("memory_id must be a string")?;
    if memory_id.is_empty() {
        return Err("memory_id must not be empty".to_string());
    }

    // max_atom_tokens — default 200, range [50, 1000]. We reject
    // non-integer (string, bool, null) values explicitly so the agent
    // sees a clean validation error rather than a silent default.
    let max_atom_tokens: u32 = if let Some(v) = params.get(param_names::MAX_ATOM_TOKENS) {
        if v.is_null() {
            crate::atomisation::DEFAULT_ATOM_TOKENS
        } else {
            let n = v.as_i64().ok_or_else(|| {
                format!(
                    "max_atom_tokens must be an integer in [{}, {}] (default {})",
                    crate::atomisation::MIN_ATOM_TOKENS,
                    crate::atomisation::MAX_ATOM_TOKENS,
                    crate::atomisation::DEFAULT_ATOM_TOKENS
                )
            })?;
            if !(i64::from(crate::atomisation::MIN_ATOM_TOKENS)
                ..=i64::from(crate::atomisation::MAX_ATOM_TOKENS))
                .contains(&n)
            {
                return Err(format!(
                    "max_atom_tokens out of range [{}, {}]: {n}",
                    crate::atomisation::MIN_ATOM_TOKENS,
                    crate::atomisation::MAX_ATOM_TOKENS
                ));
            }
            // The range check above proves this fits, but `expect` in a
            // production path is a panic waiting for a future edit to the
            // bounds (ERRORS-06); refuse with the SAME out-of-range message
            // instead, so the conversion is total by construction.
            u32::try_from(n).map_err(|_| {
                format!(
                    "max_atom_tokens out of range [{}, {}]: {n}",
                    crate::atomisation::MIN_ATOM_TOKENS,
                    crate::atomisation::MAX_ATOM_TOKENS
                )
            })?
        }
    } else {
        crate::atomisation::DEFAULT_ATOM_TOKENS
    };

    // force_re_atomise — default false. Type-strict: reject anything
    // that isn't a JSON bool (the brief calls out `force_re_atomise="yes"`
    // as an explicit rejection case).
    let force_re_atomise: bool = if let Some(v) = params.get(param_names::FORCE_RE_ATOMISE) {
        if v.is_null() {
            false
        } else {
            v.as_bool().ok_or("force_re_atomise must be a boolean")?
        }
    } else {
        false
    };

    // ── Tier gate (keyword short-circuit) ───────────────────────────
    // Resolved BEFORE the handler dispatch so the keyword tier never
    // touches the DB.
    if tier == FeatureTier::Keyword || !handler_present {
        return Ok(AtomisePrecheck::TierLocked(tier_locked_envelope(tier)));
    }
    Ok(AtomisePrecheck::EngineRequired(AtomiseArgs {
        memory_id: memory_id.to_string(),
        max_atom_tokens,
        force_re_atomise,
    }))
}

/// Handle a `memory_atomise` MCP tool call.
///
/// The handler shape mirrors the other curator-pass tools
/// (`memory_consolidate`, `memory_reflect`): synchronous + threaded
/// `&rusqlite::Connection`, params bag is a `&Value`. Errors are
/// returned as `Err(String)`; the dispatcher wraps them into the
/// MCP `isError: true` envelope.
///
/// # Arguments
///
/// * `conn` — substrate connection (write path).
/// * `params` — the JSON-RPC `arguments` object. Schema:
///   `{ memory_id: string, max_atom_tokens?: int, force_re_atomise?: bool }`.
/// * `handler` — pre-built handler (or `None` when the daemon has no
///   LLM, which collapses to the tier-locked advisory).
/// * `tier` — fallback tier when `handler` is `None` (so the
///   tier-locked envelope still carries the correct `current_tier`).
/// * `mcp_client` — captured `clientInfo.name` for the calling-agent
///   resolution chain.
pub fn handle_atomise(
    conn: &rusqlite::Connection,
    params: &Value,
    handler: Option<&AtomiseToolHandler>,
    tier: FeatureTier,
    mcp_client: Option<&str>,
) -> Result<Value, String> {
    // #8753 — a direct caller of this pub entry resolves the read caller the
    // way the MCP stdio surface does; a configured-but-unusable identity
    // fails CLOSED here instead of collapsing to trust-all. With no engine
    // (the HTTP twin) no source is ever loaded, so nothing is resolved and
    // the tier-locked answer is unchanged.
    let read_caller = if handler.is_some() {
        crate::identity::resolve_mcp_read_visibility_caller().map_err(|e| e.to_string())?
    } else {
        None
    };
    handle_atomise_for_caller(
        conn,
        params,
        handler,
        tier,
        mcp_client,
        read_caller.as_deref(),
    )
    .map_err(|e| e.to_string())
}

/// #8753 — [`handle_atomise`] bound to the dispatcher's resolved read caller
/// (`Authority::read_caller`). The source passes the caller-bound engine
/// gate ([`Atomiser::atomise_sync_as_caller`]): hidden → the absent-id
/// `MEMORY_NOT_FOUND` answer; readable but not owned → `GOVERNANCE_REFUSED`.
pub(crate) fn handle_atomise_for_caller(
    conn: &rusqlite::Connection,
    params: &Value,
    handler: Option<&AtomiseToolHandler>,
    tier: FeatureTier,
    mcp_client: Option<&str>,
    read_caller: Option<&str>,
) -> anyhow::Result<Value> {
    let args = match atomise_precheck(params, tier, handler.is_some())
        .map_err(crate::errors::invalid_input)?
    {
        AtomisePrecheck::TierLocked(envelope) => return Ok(envelope),
        AtomisePrecheck::EngineRequired(args) => args,
    };
    let Some(handler) = handler else {
        // UNREACHABLE by construction: `atomise_precheck` returns
        // `EngineRequired` only when `handler_present` is true. Fail CLOSED to
        // the tier-locked envelope rather than `.expect()`-ing (ERRORS-06) — a
        // panic here would take down the whole single-threaded MCP stdio loop.
        return Ok(tier_locked_envelope(tier));
    };
    let (memory_id, max_atom_tokens, force_re_atomise) = (
        args.memory_id.as_str(),
        args.max_atom_tokens,
        args.force_re_atomise,
    );

    // ── Calling agent resolution (NHI) ──────────────────────────────
    let explicit_agent_id = params.get(param_names::AGENT_ID).and_then(Value::as_str);
    // #3171 — `atomise_sync` runs the governance gate against this id (it can
    // return `AtomiseError::GovernanceRefused`) and stamps it as the owner of
    // every minted atom, so it is an authz SUBJECT, not attribution. Bind it to
    // the enforced-read caller; single-operator default unchanged.
    let calling_agent_id =
        crate::identity::resolve_governance_subject(explicit_agent_id, mcp_client, "atomise")
            .map_err(|e| anyhow::Error::msg(e.to_string()))?;

    // ── Engine dispatch ─────────────────────────────────────────────
    match handler.atomiser.atomise_sync_as_caller(
        conn,
        memory_id,
        max_atom_tokens,
        force_re_atomise,
        &calling_agent_id,
        read_caller,
    ) {
        Ok(result) => Ok(json!({
            "source_id": result.source_id,
            "atom_ids": result.atom_ids,
            (field_names::ATOM_COUNT): result.atom_count,
            (field_names::ARCHIVED_AT): result.archived_at,
        })),
        Err(AtomiseError::NotFound) => Err(crate::errors::refusal(format!(
            "MEMORY_NOT_FOUND: {memory_id}"
        ))),
        Err(AtomiseError::AlreadyAtomised {
            source_id,
            existing_atom_ids,
        }) => Ok(json!({
            "already_atomised": true,
            "source_id": source_id,
            "existing_atom_ids": existing_atom_ids,
            (field_names::ATOM_COUNT): existing_atom_ids.len(),
        })),
        Err(AtomiseError::TierLocked) => Ok(json!({
            (field_names::TIER_LOCKED): "memory_atomise requires smart tier or higher",
            (field_names::CURRENT_TIER): tier.as_str(),
            (field_names::REQUIRED_TIER): REQUIRED_TIER,
        })),
        // #3713 — the stable slug stays (the CLI / HTTP twins key on it); the
        // detail behind it is the curator's own text and goes to the operator
        // log through the ONE funnel, which renders the class to the caller.
        Err(AtomiseError::CuratorFailed(detail)) => Err(crate::errors::refusal(format!(
            "CURATOR_FAILED: {}",
            crate::mcp::error_text::mcp_foreign_err(
                "atomise curator",
                crate::mcp::error_text::llm(detail)
            )
        ))),
        Err(AtomiseError::SourceTooSmall) => Ok(json!({
            "source_too_small": true,
            "source_id": memory_id,
            "message": "source body is already at or under max_atom_tokens — no decomposition possible",
        })),
        Err(AtomiseError::GovernanceRefused(detail)) => {
            // The atomiser embeds the failing atom index in the
            // diagnostic as `atom[N]: <reason>` (see
            // `Atomiser::atomise_sync` step 8). We surface it
            // verbatim so the operator's log analyser sees the
            // index without a second roundtrip.
            Err(crate::errors::refusal(format!(
                "GOVERNANCE_REFUSED: {detail}"
            )))
        }
        Err(AtomiseError::SignerError(detail)) => {
            tracing::error!(
                target: crate::mcp::error_text::TRACE_TARGET,
                context = "atomise signer",
                detail,
                "#3713: signer failure kept on the operator log"
            );
            Err(anyhow::Error::msg(
                "SIGNER_ERROR: signing the atomisation record failed",
            ))
        }
        Err(AtomiseError::DbError(detail)) => Err(crate::errors::refusal(format!(
            "DB_ERROR: {}",
            crate::mcp::error_text::mcp_foreign_err(
                "atomise store",
                crate::errors::MemoryError::DatabaseError(detail)
            )
        ))),
        // ARCH-5 (FX-6) — recursive-primitive refusal mirroring the
        // `REFLECTION_DEPTH_EXCEEDED` / `SYNTHESIS_DEPTH_EXCEEDED` wire
        // shape on the MCP surface (Err string prefixed with the stable
        // slug). Downstream MCP clients can switch on the slug without
        // parsing the prose.
        Err(AtomiseError::DepthExceeded { attempted, cap }) => {
            Err(crate::errors::refusal(format!(
                "ATOMISATION_DEPTH_EXCEEDED: atomisation depth {attempted} would exceed \
                 compiled max_atomisation_depth {cap}"
            )))
        }
    }
}

// --- D1.5 (#986): per-tool McpTool impl for memory_atomise ---

use crate::mcp::tool_schema::McpTool;
use schemars::JsonSchema;
use serde::Deserialize;

/// v0.7.0 #972 D1.5 (#986) — request body for `memory_atomise`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[allow(dead_code)]
pub struct AtomiseRequest {
    /// Source memory UUID.
    pub memory_id: String,

    /// Per-atom cl100k budget.
    #[serde(default)]
    pub max_atom_tokens: Option<i64>,

    /// Skip idempotency; mint fresh atoms (old retained).
    #[serde(default)]
    pub force_re_atomise: Option<bool>,

    /// #3171 — the id stamped as the owner/actor on every minted atom and
    /// used as the governance subject of each atom write. Honoured but
    /// undeclared until the tool-contract audit.
    #[serde(default)]
    pub agent_id: Option<String>,
}

/// v0.7.0 #972 D1.5 (#986) — `McpTool` impl for `memory_atomise`.
#[allow(dead_code)]
pub struct AtomiseTool;

impl McpTool for AtomiseTool {
    fn name() -> &'static str {
        crate::mcp::tool_schema::tool_names::MEMORY_ATOMISE
    }
    fn description() -> &'static str {
        "Decompose a memory into 2-10 atomic propositions; source archived. Smart+ tier."
    }
    fn docs() -> &'static str {
        "WT-1-C: atomise via WT-1-B engine. Atoms = Observation memories with metadata.atom_source_id + derives_from link. Source archived (atomised_into=N). Returns {source_id, atom_ids, atom_count, archived_at}. Idempotent (use force_re_atomise to mint fresh). Too-small sources => {source_too_small:true}. Failures => CURATOR_FAILED / GOVERNANCE_REFUSED envelopes."
    }
    fn input_schema() -> Value {
        crate::mcp::tool_schema::input_schema_for::<AtomiseRequest>()
    }
    fn family() -> &'static str {
        crate::profile::Family::Power.name()
    }
}

#[cfg(test)]
mod d1_5_986_tests {
    //! D1.5 (#986) — schema parity for `memory_atomise`.
    //! Shared helpers live at [`crate::mcp::parity_test_helpers`].
    use super::*;
    use crate::mcp::parity_test_helpers::{
        assert_descriptions_match, assert_property_set_parity, derived_props_for,
    };

    #[test]
    fn atomise_parity_986() {
        let derived = derived_props_for::<AtomiseRequest>();
        assert_property_set_parity("memory_atomise", &derived);
        assert_descriptions_match("memory_atomise", &derived);
    }

    #[test]
    fn atomise_tool_metadata_986() {
        assert_eq!(AtomiseTool::name(), "memory_atomise");
        assert_eq!(AtomiseTool::family(), "power");
    }
}

// ---------------------------------------------------------------------------
// Unit tests — focus on the argument-parsing and tier-gate branches
// (which do NOT require a live atomiser / DB). The full happy-path
// and error-path coverage lives in the integration suite at
// `tests/wt1c_mcp_atomise.rs`.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomisation::AtomiserConfig;
    use crate::atomisation::curator::{Atom, Curator, CuratorError};
    use crate::storage as db;
    use crate::test_tmp_retain::SidecarTempFile;
    use std::sync::Mutex;

    /// Deterministic mock — pops a canned response queue. Mirrors the
    /// shape used by `tests/atomisation/core.rs` so the engine sees a
    /// familiar trait object.
    struct MockCurator {
        responses: Mutex<Vec<Result<Vec<Atom>, CuratorError>>>,
    }

    impl MockCurator {
        fn new(responses: Vec<Result<Vec<Atom>, CuratorError>>) -> Self {
            Self {
                responses: Mutex::new(responses),
            }
        }
    }

    impl Curator for MockCurator {
        fn decompose(
            &self,
            _body: &str,
            _max_atom_tokens: u32,
            _max_retries: u32,
        ) -> Result<Vec<Atom>, CuratorError> {
            let mut q = self.responses.lock().unwrap();
            if q.is_empty() {
                return Err(CuratorError::MalformedResponse(
                    "mock: queue exhausted".into(),
                ));
            }
            q.remove(0)
        }
    }

    fn fresh_db() -> (SidecarTempFile, rusqlite::Connection) {
        let tmp = SidecarTempFile::new().expect("tempfile");
        let conn = db::open(tmp.path()).expect("db::open");
        (tmp, conn)
    }

    fn handler(tier: FeatureTier) -> AtomiseToolHandler {
        let curator: Box<dyn Curator> = Box::new(MockCurator::new(vec![]));
        let atomiser = Arc::new(Atomiser::new(
            curator,
            None,
            AtomiserConfig::default(),
            tier,
        ));
        AtomiseToolHandler::new(atomiser, tier)
    }

    #[test]
    fn missing_memory_id_errors() {
        let (_tmp, conn) = fresh_db();
        let h = handler(FeatureTier::Smart);
        let err =
            handle_atomise(&conn, &json!({}), Some(&h), FeatureTier::Smart, None).unwrap_err();
        assert!(err.contains("memory_id is required"), "got: {err}");
    }

    #[test]
    fn non_string_memory_id_errors() {
        let (_tmp, conn) = fresh_db();
        let h = handler(FeatureTier::Smart);
        let err = handle_atomise(
            &conn,
            &json!({"memory_id": 42}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .unwrap_err();
        assert!(err.contains("must be a string"), "got: {err}");
    }

    #[test]
    fn empty_memory_id_errors() {
        let (_tmp, conn) = fresh_db();
        let h = handler(FeatureTier::Smart);
        let err = handle_atomise(
            &conn,
            &json!({"memory_id": ""}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .unwrap_err();
        assert!(err.contains("must not be empty"), "got: {err}");
    }

    #[test]
    fn max_atom_tokens_zero_rejected() {
        let (_tmp, conn) = fresh_db();
        let h = handler(FeatureTier::Smart);
        let err = handle_atomise(
            &conn,
            &json!({"memory_id": "11111111-2222-3333-4444-555555555555", "max_atom_tokens": 0}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .unwrap_err();
        assert!(err.contains("out of range"), "got: {err}");
    }

    #[test]
    fn max_atom_tokens_below_range_rejected() {
        let (_tmp, conn) = fresh_db();
        let h = handler(FeatureTier::Smart);
        let err = handle_atomise(
            &conn,
            &json!({"memory_id": "11111111-2222-3333-4444-555555555555", "max_atom_tokens": 49}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .unwrap_err();
        assert!(err.contains("out of range"), "got: {err}");
    }

    #[test]
    fn max_atom_tokens_above_range_rejected() {
        let (_tmp, conn) = fresh_db();
        let h = handler(FeatureTier::Smart);
        let err = handle_atomise(
            &conn,
            &json!({"memory_id": "11111111-2222-3333-4444-555555555555", "max_atom_tokens": 1001}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .unwrap_err();
        assert!(err.contains("out of range"), "got: {err}");
    }

    #[test]
    fn max_atom_tokens_non_int_rejected() {
        let (_tmp, conn) = fresh_db();
        let h = handler(FeatureTier::Smart);
        let err = handle_atomise(
            &conn,
            &json!({
                "memory_id": "11111111-2222-3333-4444-555555555555",
                "max_atom_tokens": "200"
            }),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .unwrap_err();
        assert!(err.contains("integer"), "got: {err}");
    }

    #[test]
    fn force_re_atomise_string_rejected() {
        let (_tmp, conn) = fresh_db();
        let h = handler(FeatureTier::Smart);
        let err = handle_atomise(
            &conn,
            &json!({
                "memory_id": "11111111-2222-3333-4444-555555555555",
                "force_re_atomise": "yes"
            }),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .unwrap_err();
        assert!(err.contains("boolean"), "got: {err}");
    }

    #[test]
    fn keyword_tier_returns_tier_locked_advisory() {
        let (_tmp, conn) = fresh_db();
        let resp = handle_atomise(
            &conn,
            &json!({"memory_id": "11111111-2222-3333-4444-555555555555"}),
            None,
            FeatureTier::Keyword,
            None,
        )
        .expect("tier-locked is informational, not an error");
        assert_eq!(
            resp["tier-locked"].as_str(),
            Some("memory_atomise requires smart tier or higher")
        );
        assert_eq!(resp["current_tier"].as_str(), Some("keyword"));
        assert_eq!(resp["required_tier"].as_str(), Some("smart"));
    }

    #[test]
    fn handler_none_at_higher_tier_still_tier_locked() {
        // Defense in depth — if the dispatcher fails to construct a
        // handler (no LLM available even at semantic tier), surface
        // the tier-locked envelope rather than a panic.
        let (_tmp, conn) = fresh_db();
        let resp = handle_atomise(
            &conn,
            &json!({"memory_id": "11111111-2222-3333-4444-555555555555"}),
            None,
            FeatureTier::Semantic,
            None,
        )
        .expect("absence of handler collapses to tier-locked, not error");
        assert!(resp["tier-locked"].is_string());
    }

    #[test]
    fn memory_not_found_returns_typed_error() {
        let (_tmp, conn) = fresh_db();
        let h = handler(FeatureTier::Smart);
        // No row inserted; the engine will return NotFound.
        let err = handle_atomise(
            &conn,
            &json!({"memory_id": "11111111-2222-3333-4444-555555555555"}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .unwrap_err();
        assert!(err.starts_with("MEMORY_NOT_FOUND:"), "got: {err}");
    }

    // ------------------------------------------------------------------
    // Engine-dispatch result-arm coverage (2026-06-11): drive the match
    // arms of handle_atomise that map AtomiseError / AtomiseResult onto
    // the MCP wire shape. Each uses a MockCurator with a canned response
    // + a seeded source memory.
    // ------------------------------------------------------------------

    /// Build a handler whose atomiser uses the supplied canned curator
    /// responses.
    fn handler_with(
        tier: FeatureTier,
        responses: Vec<Result<Vec<Atom>, CuratorError>>,
    ) -> AtomiseToolHandler {
        let curator: Box<dyn Curator> = Box::new(MockCurator::new(responses));
        let atomiser = Arc::new(Atomiser::new(
            curator,
            None,
            AtomiserConfig::default(),
            tier,
        ));
        AtomiseToolHandler::new(atomiser, tier)
    }

    /// Seed a source memory whose body is comfortably over the atom
    /// token budget so the engine's pre-flight check does not
    /// short-circuit to SourceTooSmall.
    fn seed_big(conn: &rusqlite::Connection, ns: &str) -> String {
        use crate::models::{Memory, MemoryKind, Tier};
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: ns.to_string(),
            title: format!("src-{}", uuid::Uuid::new_v4().simple()),
            content: "proposition token padding here. ".repeat(400),
            created_at: now.clone(),
            updated_at: now,
            metadata: serde_json::json!({"agent_id": "ai:test"}),
            memory_kind: MemoryKind::Observation,
            ..Default::default()
        };
        db::insert(conn, &mem).unwrap()
    }

    #[test]
    fn successful_atomise_returns_atom_ids_and_count() {
        let (_tmp, conn) = fresh_db();
        let id = seed_big(&conn, "atomise-ok");
        let h = handler_with(
            FeatureTier::Smart,
            vec![Ok(vec![
                Atom {
                    text: "first proposition".into(),
                },
                Atom {
                    text: "second proposition".into(),
                },
            ])],
        );
        let resp = handle_atomise(
            &conn,
            &json!({"memory_id": id, "max_atom_tokens": 50}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .expect("atomise ok");
        assert_eq!(resp["source_id"].as_str(), Some(id.as_str()));
        assert!(resp["atom_count"].as_u64().unwrap() >= 2);
        assert!(resp["atom_ids"].as_array().unwrap().len() >= 2);
    }

    #[test]
    fn already_atomised_returns_existing_envelope() {
        let (_tmp, conn) = fresh_db();
        let id = seed_big(&conn, "atomise-twice");
        // First pass atomises; second (force=false) hits AlreadyAtomised.
        let h = handler_with(
            FeatureTier::Smart,
            vec![Ok(vec![
                Atom {
                    text: "a one".into(),
                },
                Atom {
                    text: "a two".into(),
                },
            ])],
        );
        handle_atomise(
            &conn,
            &json!({"memory_id": id, "max_atom_tokens": 50}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .expect("first atomise ok");
        // Second call: handler's curator queue is now empty, but the
        // idempotency check fires BEFORE the curator round-trip, so we
        // get the AlreadyAtomised envelope.
        let resp = handle_atomise(
            &conn,
            &json!({"memory_id": id, "max_atom_tokens": 50}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .expect("already-atomised is informational");
        assert_eq!(resp["already_atomised"].as_bool(), Some(true));
        assert_eq!(resp["source_id"].as_str(), Some(id.as_str()));
        assert!(resp["existing_atom_ids"].as_array().unwrap().len() >= 2);
    }

    #[test]
    fn source_too_small_returns_advisory() {
        let (_tmp, conn) = fresh_db();
        use crate::models::{Memory, MemoryKind, Tier};
        let now = chrono::Utc::now().to_rfc3339();
        let mem = Memory {
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "tiny".into(),
            title: "tiny-src".into(),
            content: "tiny".into(),
            created_at: now.clone(),
            updated_at: now,
            metadata: serde_json::json!({"agent_id": "ai:test"}),
            memory_kind: MemoryKind::Observation,
            ..Default::default()
        };
        let id = db::insert(&conn, &mem).unwrap();
        let h = handler_with(FeatureTier::Smart, vec![]);
        let resp = handle_atomise(
            &conn,
            &json!({"memory_id": id, "max_atom_tokens": 200}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .expect("source-too-small is informational");
        assert_eq!(resp["source_too_small"].as_bool(), Some(true));
        assert_eq!(resp["source_id"].as_str(), Some(id.as_str()));
    }

    #[test]
    fn curator_failure_returns_typed_error() {
        let (_tmp, conn) = fresh_db();
        let id = seed_big(&conn, "atomise-curfail");
        let h = handler_with(
            FeatureTier::Smart,
            vec![Err(CuratorError::LlmUnavailable("down".into()))],
        );
        let err = handle_atomise(
            &conn,
            &json!({"memory_id": id, "max_atom_tokens": 50}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .unwrap_err();
        assert!(err.starts_with("CURATOR_FAILED:"), "got: {err}");
    }

    #[test]
    fn null_max_atom_tokens_uses_default() {
        // Exercises the `v.is_null()` branch of the max_atom_tokens
        // parser (explicit JSON null → compiled default).
        let (_tmp, conn) = fresh_db();
        let id = seed_big(&conn, "atomise-null");
        let h = handler_with(
            FeatureTier::Smart,
            vec![Ok(vec![
                Atom {
                    text: "n one".into(),
                },
                Atom {
                    text: "n two".into(),
                },
            ])],
        );
        let resp = handle_atomise(
            &conn,
            &json!({"memory_id": id, "max_atom_tokens": null, "force_re_atomise": null}),
            Some(&h),
            FeatureTier::Smart,
            None,
        )
        .expect("null tokens defaults cleanly");
        assert!(resp["atom_count"].as_u64().unwrap() >= 2);
    }

    /// #8753 — the dispatcher-bound entry (`Authority::read_caller`): a row
    /// `memory_get` hides answers exactly like an absent id, a readable row
    /// the caller does not own is refused, and in both cases the source is
    /// unchanged; only the owner (or the trust-all `None`) atomises.
    #[test]
    fn atomise_for_caller_admits_by_memory_get_and_ownership_8753() {
        let _agent_id_env_guard = crate::identity::agent_id_env_unset_guard();
        const OWNER: &str = "ai:atomise-owner-8753";
        const OTHER: &str = "ai:atomise-other-8753";
        const ATOMISE_NS_8753: &str = "atomise-gate-8753";
        // `collective` is the broad scope; an unknown token such as `public`
        // fails closed to private (#2633), so it would not test the not-owned arm.
        for scope in ["private", "collective"] {
            for caller in [Some(OWNER), Some(OTHER), None] {
                let (_tmp, conn) = fresh_db();
                let id = seed_big(&conn, ATOMISE_NS_8753);
                conn.execute(
                    "UPDATE memories SET metadata = ?1 WHERE id = ?2",
                    rusqlite::params![json!({"agent_id": OWNER, "scope": scope}).to_string(), id],
                )
                .unwrap();
                let cell = format!("scope={scope} caller={caller:?}");
                let visible =
                    super::super::get::handle_get(&conn, &json!({"id": id}), caller).is_ok();
                let h = handler_with(
                    FeatureTier::Smart,
                    vec![Ok(vec![
                        Atom {
                            text: "first proposition".into(),
                        },
                        Atom {
                            text: "second proposition".into(),
                        },
                    ])],
                );
                let out = handle_atomise_for_caller(
                    &conn,
                    &json!({"memory_id": id, "max_atom_tokens": 50}),
                    Some(&h),
                    FeatureTier::Smart,
                    None,
                    caller,
                );
                let owns = caller != Some(OTHER);
                match (visible, owns) {
                    (true, true) => {
                        let resp = out.unwrap_or_else(|e| panic!("{cell}: {e}"));
                        assert_eq!(resp["source_id"].as_str(), Some(id.as_str()), "{cell}");
                    }
                    (false, _) => {
                        assert_eq!(
                            out.unwrap_err().to_string(),
                            format!("MEMORY_NOT_FOUND: {id}"),
                            "{cell}"
                        );
                    }
                    (true, false) => {
                        assert_eq!(
                            out.unwrap_err().to_string(),
                            format!(
                                "GOVERNANCE_REFUSED: {}",
                                crate::errors::msg::CALLER_DOES_NOT_OWN_MEMORY
                            ),
                            "{cell}"
                        );
                    }
                }
                if !(visible && owns) {
                    let row = db::get(&conn, &id).unwrap().expect("source row kept");
                    assert!(
                        row.metadata.get("atomised_into").is_none(),
                        "{cell}: refused source must not be archived"
                    );
                    let atoms: i64 = conn
                        .query_row(
                            "SELECT COUNT(*) FROM memories WHERE id != ?1",
                            rusqlite::params![id],
                            |r| r.get(0),
                        )
                        .unwrap();
                    assert_eq!(atoms, 0, "{cell}: refused call minted atoms");
                }
                assert_eq!(
                    scope == "private" && caller == Some(OTHER),
                    !visible,
                    "{cell}"
                );
            }
        }
    }
}

// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

#![recursion_limit = "512"]
// #10830 (`ARCH-06`) — blanket `#![allow(clippy::all)]` removed so all
// `clippy::all` lints (correctness, suspicious, style, complexity, perf) are
// enforced on the library target as well as the binary target.
// #10176 process-start gate, layer 1: keep `clippy::disallowed_methods`
// explicitly denied. Layer 2 (`tests/it_pg_residual/test_child_spawner_isolation_10176.rs`)
// pins this exact line.
#![allow(clippy::pedantic)]
#![allow(
    clippy::doc_lazy_continuation,
    clippy::large_enum_variant,
    clippy::result_large_err,
    clippy::too_many_arguments,
    clippy::type_complexity
)]
#![deny(clippy::disallowed_methods)]

// Library interface for ai-memory. Exposes public modules for testing and external use.

// ---------------------------------------------------------------------------
// v0.7.x (issue #1174 PR3 — pm-v3.1 time-secs sweep) — common time-unit
// conversions to seconds. Replaces ~50 inline literals (`3600`,
// `86_400`, `604_800`) across the codebase. The substrate is large
// enough that magic numeric literals are a debt accelerator; named
// constants make time-unit math grep-able and refactor-safe.
//
// `i64` matches the column type the values feed into (TTL seconds,
// `chrono::Duration::seconds`, lifecycle thresholds). `u64` callers
// (`std::time::Duration::from_secs`, prometheus counters) cast at the
// use site via `SECS_PER_HOUR as u64` etc. — the byte-equal value is
// preserved either way.
// ---------------------------------------------------------------------------

pub const SECS_PER_MINUTE: i64 = 60;
pub use ai_memory_core::SECS_PER_DAY;
pub use ai_memory_core::SECS_PER_HOUR;
pub use ai_memory_core::SECS_PER_WEEK;

/// Milliseconds per second — for secs→ms conversions feeding wire/SQL
/// surfaces that take milliseconds (e.g. postgres `statement_timeout`).
/// `u64` matches the `*_timeout_secs` config field type; `i64`/`u128`
/// callers cast at the use site like the `SECS_PER_*` family above.
pub use ai_memory_core::MILLIS_PER_SEC;

/// Rounding factor for similarity/score values surfaced on wire
/// responses (HTTP handlers + MCP tools) — `1000.0` keeps three
/// decimal places via `(score * FACTOR).round() / FACTOR`.
pub const SCORE_DISPLAY_ROUND_FACTOR: f64 = 1000.0;

/// Default ceiling for reflection recursion depth — the single source of
/// truth for BOTH the governance-enforced max
/// ([`models::namespace::GovernancePolicy::effective_max_reflection_depth`])
/// AND the reflection-aware reranker boost cap
/// ([`reranker::DEFAULT_REFLECTION_MAX_DEPTH_CAP`], a re-export of this).
/// #1680 — these were previously two independent literal `3`s; hoisted
/// here so the advertised cap and the governance default can never drift.
pub use ai_memory_core::DEFAULT_REFLECTION_MAX_DEPTH_CAP;

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner B finding F-B7) — byte-unit
// consts so substrate-wide size math is grep-able and refactor-safe.
// Pre-sweep ~10 production sites used bare `1024` / `1024 * 1024`
// arithmetic; named consts make memory-cap intents explicit at the
// callsite.
// ---------------------------------------------------------------------------

pub const KIB: usize = 1024;
pub const MIB: usize = KIB * KIB;
pub const GIB: usize = MIB * KIB;

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner B findings F-B6/F-B9/F-B10) —
// named consts for the genuinely-duplicated, load-bearing values so they are
// grep-able and refactor-safe. Each equals the literal it replaces
// byte-for-byte; this is a naming refactor, never a value change.
//
// Deliberately NOT promoted (per-site semantic audit, F-B1..F-B5/F-B8):
//   * `Duration::from_secs(30 | 60 | 5)` and `from_millis(500)` are NOT one
//     semantic — the 30s sites alone span `GENERATE_TIMEOUT`,
//     `CIRCUIT_BREAKER_COOLDOWN`, `QuorumPolicy` total-timeout, an embeddings
//     retry sleep, and several HTTP-client `.timeout(..)` calls, and most
//     already carry a proper local name. Folding them into one
//     `DEFAULT_NETWORK_TIMEOUT` would couple unrelated knobs and erase those
//     local names — a false SSOT. These small-int timeouts are exactly the
//     legitimate-literal class the vendor-literal gate carves out
//     (docs/reference/CODE_STYLE.md §"Lint gates"), so they are left in place.
//   * F-B5 `from_millis(10)` poll ticks — almost entirely test-region noise.
//   * F-B7 KIB/MIB/GIB landed above.
// ---------------------------------------------------------------------------

/// F-B6 — Axum production request-body cap (2 MiB).
pub use ai_memory_http::router::HTTP_BODY_LIMIT_BYTES;
/// F-B6 — test-side body read cap; pinned equal to the production limit so
/// tests exercise the full `0..=2 MiB` envelope production accepts (was an
/// asymmetric 1 MiB across 90+ `to_bytes(.., 1024 * 1024)` call sites).
pub const TEST_BODY_READ_CAP: usize = HTTP_BODY_LIMIT_BYTES;
/// F-B9 — recall primary-context semantic blend weight. Named to disambiguate
/// from `ConfidenceTier::LIKELY_MIN` (also 0.7, a different concept).
pub const RECALL_PRIMARY_CTX_BLEND: f32 = 0.7;
/// F-B10 — recall cosine-similarity gate (relaxed 0.3 → 0.2 in v0.6.2 Patch 2,
/// scenario-18; load-bearing per `docs/reference/ARCHITECTURE_REFERENCE.md` §"Recall Pipeline").
pub const RECALL_COSINE_GATE: f64 = 0.2;

/// #1558 batch 5 wave 3 — canonical secret-redaction placeholder
/// rendered by every `Debug` impl that masks credential material
/// (`AppConfig.api_key`, `[llm].api_key`, `ResolvedLlm.api_key`,
/// `HooksSubscriptionConfig.hmac_secret`, x25519 `Keypair.secret`,
/// `RuntimeContext.hooks_hmac_secret`). One spelling, hoist-only;
/// `src/llm.rs` keeps its own site per the vendor carve-out.
pub use ai_memory_security::REDACTED_PLACEHOLDER;

/// Canonical "how many memories carry a non-NULL embedding" COUNT query.
/// Backend-agnostic (the text is identical on sqlite + postgres), so it is
/// hoisted here and referenced by name at every site: the sqlite HNSW-size
/// doctor probe (`src/cli/doctor.rs`), `storage::count_embedded_memories`,
/// and the #1781 postgres destructive-conversion guard
/// (`PostgresStore::migrate_embedding_dim_for`). One spelling, per the pm-v3.1
/// no-hardcoded-literal-duplication discipline.
pub use ai_memory_core::SQL_COUNT_EMBEDDED_MEMORIES;

/// Canonical corpus-size COUNT. v1.0.0 #2583 hoisted it here when the
/// `/metrics` scrape path stopped calling `db::stats` (eight statements, of
/// which it used one) and started reading this single count from a paced
/// background refresher — so `storage::stats` and
/// `background::memories_gauge` now spell it once, by name, per the pm-v3.1
/// no-hardcoded-literal-duplication discipline.
pub const SQL_COUNT_MEMORIES: &str = "SELECT COUNT(*) FROM memories";

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner F finding F-F-ROUTE-1) —
// canonical HTTP route-path consts. The substrate's HTTP router
// (`build_router_with_timeout` in `src/lib.rs`) registers ~87
// `.route(...)` calls at `/api/v1/`; pre-sweep, callers / tests built
// these path strings via `format!("/api/v1/...")` or inline `"/api/v1/..."`
// literals at thousands of sites. The consts below carve out the
// stable surfaces so a future rename (or a hypothetical `/api/v2/`
// transition) is a const edit instead of a substrate-wide grep.
//
// Naming: `ROUTE_<DOMAIN>_<VERB?>` for static paths; templates with
// `{id}`-style axum placeholders kept as separate `_TEMPLATE` const
// to make the template-vs-concrete distinction explicit.
//
// Operator directive 2026-05-31 (FIX IT NOW — no AI NHI defers) per
// memory `f57da43e`: F-F-ROUTE-1 was previously deferred for design
// review; this commit lands the minimum viable subset (the 19
// highest-traffic surfaces from the audit) leaving the
// `format!(handlers::routes::MEMORIES_ID, ...)` consumer-side helper as a
// follow-up surface refactor.
// ---------------------------------------------------------------------------

pub const ROUTE_HEALTH: &str = handlers::routes::HEALTH;
pub const ROUTE_METRICS: &str = handlers::routes::METRICS_BARE;
pub const ROUTE_METRICS_V1: &str = handlers::routes::METRICS;
pub const ROUTE_CAPABILITIES: &str = handlers::routes::CAPABILITIES;
pub const ROUTE_MEMORIES: &str = handlers::routes::MEMORIES;
pub const ROUTE_MEMORIES_BULK: &str = handlers::routes::MEMORIES_BULK;
pub const ROUTE_MEMORY_BY_ID_TEMPLATE: &str = handlers::routes::MEMORIES_ID;
pub const ROUTE_RECALL: &str = handlers::routes::RECALL;
pub const ROUTE_SEARCH: &str = handlers::routes::SEARCH;
pub const ROUTE_SESSION_START: &str = handlers::routes::SESSION_START;
pub const ROUTE_SYNC_PUSH: &str = handlers::routes::SYNC_PUSH;
pub const ROUTE_SYNC_SINCE: &str = handlers::routes::SYNC_SINCE;
pub const ROUTE_NOTIFY: &str = handlers::routes::NOTIFY;
pub const ROUTE_A2A: &str = handlers::routes::A2A;
pub const ROUTE_A2A_STREAM: &str = handlers::routes::A2A_STREAM;
pub const ROUTE_AGENT_CARD: &str = handlers::routes::AGENT_CARD;
pub const ROUTE_INBOX: &str = handlers::routes::INBOX;
pub const ROUTE_SUBSCRIPTIONS: &str = handlers::routes::SUBSCRIPTIONS;
pub const ROUTE_NAMESPACES: &str = handlers::routes::NAMESPACES;
pub const ROUTE_ARCHIVE: &str = handlers::routes::ARCHIVE;
pub const ROUTE_PROMOTE_TEMPLATE: &str = handlers::routes::MEMORIES_ID_PROMOTE;
pub const ROUTE_LINKS: &str = handlers::routes::LINKS;

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner F finding F-F-METHOD-1) —
// canonical MCP JSON-RPC method names. Pre-sweep, 13+ sites in
// `src/mcp/mod.rs` hardcoded the method names; a future MCP spec bump
// would touch every match arm. Centralised here so the dispatch
// loop's match arms point at named consts.
// ---------------------------------------------------------------------------

// #1558 batch 3 — these crate-root aliases now point at the
// domain-canonical SSOT in `crate::mcp::jsonrpc` (version tag,
// reserved error codes, method names, protocol revision all live
// there); kept so existing consumers/tests keep compiling.
pub const METHOD_INITIALIZE: &str = mcp::jsonrpc::METHOD_INITIALIZE;
pub const METHOD_TOOLS_LIST: &str = mcp::jsonrpc::METHOD_TOOLS_LIST;
pub const METHOD_TOOLS_CALL: &str = mcp::jsonrpc::METHOD_TOOLS_CALL;
pub const METHOD_PROMPTS_LIST: &str = mcp::jsonrpc::METHOD_PROMPTS_LIST;
pub const METHOD_PROMPTS_GET: &str = mcp::jsonrpc::METHOD_PROMPTS_GET;
pub const METHOD_RESOURCES_LIST: &str = mcp::jsonrpc::METHOD_RESOURCES_LIST;
pub const METHOD_RESOURCES_READ: &str = mcp::jsonrpc::METHOD_RESOURCES_READ;

// ---------------------------------------------------------------------------
// v0.7.x (issue #1174 PR2 — pm-v3.1 HTTP const sweep) — canonical
// constants for the most-used HTTP header / MIME literals. Replaces
// ~210 inline string literals across handler tests, federation
// requests, subscription dispatch, and the HTTP daemon bootstrap.
//
// Naming follows the conventional Rust HTTP-crate style:
// SCREAMING_SNAKE_CASE, separated by the field they represent.
//
// Byte-equal preservation: the wire still emits exactly
// `"content-type"` / `"application/json"`. The consts merely
// centralise the literals so a rename or typed-header migration is
// a one-line edit rather than a 210-site grep.
//
// Out of scope for these consts: `hyper::header::CONTENT_TYPE` /
// `axum::http::header::CONTENT_TYPE` typed-header sites stay on the
// typed constant; `#[serde(rename = "...")]` attributes stay as
// compile-time literals.
// ---------------------------------------------------------------------------

pub const HEADER_CONTENT_TYPE: &str = "content-type";
pub const MIME_JSON: &str = "application/json";

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (operator directive `4f1f258b`,
// scanners C+F) — canonical HTTP header constants for the most-
// trafficked custom header that previously had NO centralised
// declaration. `X-Agent-Id` is the substrate's identity-resolution
// header per docs/reference/ARCHITECTURE_REFERENCE.md §"Agent Identity"; pre-sweep it appeared
// hardcoded in 140+ production + test sites with a case-mismatch
// (`X-Agent-Id` vs `x-agent-id`) already in tree. axum lowercases
// header names server-side, so the canonical wire form is lowercase
// — this matches the existing `HEADER_CONTENT_TYPE` (`"content-type"`),
// `SIGNATURE_HEADER` (`"x-memory-sig"` in `federation/signing.rs`),
// `NONCE_HEADER` (`"x-memory-nonce"`), and `PEER_ID_HEADER`
// (`"x-peer-id"` in `federation/peer_attestation.rs`).
// ---------------------------------------------------------------------------

pub use ai_memory_security::HEADER_AGENT_ID;

/// API-key auth header consumed by the HTTP daemon's auth middleware
/// (`handlers/transport.rs`) and SENT by every internal client
/// (federation push/receive, CLI remote commands). Client and server
/// must agree byte-for-byte — a drifted copy is a silent auth break
/// (#1558 batch 4).
pub const HEADER_API_KEY: &str = "x-api-key";

/// HMAC signature header on signed webhook/approval callbacks
/// (`subscriptions.rs` dispatch ⇄ `handlers/approvals.rs` verify).
pub use ai_memory_core::HEADER_AI_MEMORY_SIGNATURE;

/// Timestamp header paired with [`HEADER_AI_MEMORY_SIGNATURE`] for
/// HMAC replay-window checks.
pub use ai_memory_core::HEADER_AI_MEMORY_TIMESTAMP;

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner B finding F-B7.x) —
// canonical metadata-JSON-key consts.
//
// `Memory::metadata` is a free-form `serde_json::Value` blob; the
// substrate INTERPRETS specific keys to enforce identity, visibility,
// and provenance. Pre-sweep, these load-bearing key names appeared as
// scattered string literals across handlers / MCP tools / federation /
// CLI / storage — 100+ sites for `"agent_id"` alone. The consts below
// centralise ONLY the keys that carry substrate semantics (NHI
// attribution, visibility scope, governance policy, provenance edge
// labels). Bare JSON field-name literals used for wire-protocol
// shaping (e.g. `"name"`, `"description"`, `"properties"` in MCP
// tool-schema JSON) are intentionally left as inline string literals
// — those are protocol-driven, not substrate semantics, and changing
// the key would be a wire break.
//
// A rename of any const below is a single-line edit + a multi-call-
// site `grep` + replace; pre-sweep it was a substrate-wide search.
// ---------------------------------------------------------------------------

pub use crate::models::vocab::META_KEY_AGENT_ID;

/// `metadata.scope` — visibility marker (one of [`MemoryScope::all_strs`]
/// at `crate::models::namespace::MemoryScope`). Controls which agents
/// can see a memory via hierarchical namespace matching per Task 1.5.
/// Memories without this key are treated as `"private"` by the query
/// layer (see `crate::models::namespace::MemoryScope::default()`).
pub use ai_memory_core::META_KEY_SCOPE;

/// `metadata.governance` — embedded governance policy blob
/// (`GovernancePolicy::from_metadata`). Read by the substrate
/// governance engine (`db::enforce_governance`) to evaluate rules
/// before the canonical write path; honoured by Allow / Deny / Pending
/// decision tree.
pub use ai_memory_core::META_KEY_GOVERNANCE;

/// `metadata.imported_from_agent_id` — original NHI claim preserved
/// when `ai-memory import` restamps `agent_id` with the importing
/// caller's id (absent when `--trust-source` is passed). Documented at
/// `docs/reference/ARCHITECTURE_REFERENCE.md` §"Agent Identity (NHI)" → "Special metadata keys".
pub const META_KEY_IMPORTED_FROM_AGENT_ID: &str = "imported_from_agent_id";

/// `metadata.consolidated_from_agents` — array of source authors,
/// preserved on `memory_consolidate` (the consolidator's id becomes
/// `agent_id`; the original authors stay readable from this array).
/// Documented at `docs/reference/ARCHITECTURE_REFERENCE.md` §"Agent Identity (NHI)" → "Special metadata
/// keys".
pub use ai_memory_core::META_KEY_CONSOLIDATED_FROM_AGENTS;

/// `metadata.derived_from` — the source memory ids a consolidation /
/// reflection row was synthesised from. Preserved across upsert alongside
/// [`META_KEY_CONSOLIDATED_FROM_AGENTS`] (#1784) so a re-store of the same
/// `(title, namespace)` cannot erase the lineage pointer back to the rows
/// this one summarises.
pub const META_KEY_DERIVED_FROM: &str = "derived_from";

/// v1.0.0 #2941 — the `metadata` keys an upsert MUST carry over from the
/// STORED row instead of adopting the incoming row's value.
///
/// `db::insert`'s `ON CONFLICT … DO UPDATE` overwrites `metadata`
/// wholesale, so any key not named here is silently ERASED by a re-store
/// of the same `(title, namespace)` that does not happen to carry it.
/// That is a durable-provenance loss, not a stale read: nothing in the
/// cycle reports it and nothing regenerates the key.
///
/// The #1784 set (agent_id + the consolidation lineage arrays) is
/// extended here with the agent-registration key pair
/// ([`field_names::AGENT_PUBKEY`] / [`field_names::PUBKEY_BOUND_AT`]).
/// `storage::register_agent` is documented as "register or refresh" and
/// builds FRESH metadata with no pubkey, so before #2941 ANY idempotent
/// re-register — MCP `memory_agent`, `POST /agents`, the SAL trait, the
/// CLI — silently unbound the agent's key on both backends. Downstream
/// (`identity::verify::attest_write`) the strict posture then 403s every
/// signed write, and the DEFAULT permissive posture is worse: a genuinely
/// signed write is persisted as `claimed` instead of `agent_attested`,
/// with no error, no WARN and no counter. Preserving the pair in the
/// upsert itself — rather than only re-reading it in `register_agent` —
/// is what makes the fix race-free: a `bind-key` landing between a
/// caller's pre-read and its upsert cannot be clobbered, because the
/// preserve is evaluated INSIDE the conflicting statement.
///
/// Rotation and revocation are unaffected: `bind_agent_pubkey` and
/// `revoke_agent_pubkey` write through their own explicit `UPDATE`
/// (sqlite `json_set` / postgres `jsonb` set-and-strip), never through
/// this upsert funnel, so "existing wins" here never freezes a key.
///
/// [`field_names::AGENT_PUBKEY`]: crate::models::field_names::AGENT_PUBKEY
/// [`field_names::PUBKEY_BOUND_AT`]: crate::models::field_names::PUBKEY_BOUND_AT
pub const RESERVED_UPSERT_METADATA_KEYS: [&str; 6] = [
    META_KEY_AGENT_ID,
    META_KEY_DERIVED_FROM,
    META_KEY_CONSOLIDATED_FROM_AGENTS,
    // #8443 (arXiv 2610.38209): whose content a row is survives an upsert, so
    // a re-store onto a foreign row cannot launder it into owner content.
    crate::role_grounding::META_CONTENT_PRINCIPAL,
    crate::models::field_names::AGENT_PUBKEY,
    crate::models::field_names::PUBKEY_BOUND_AT,
];

/// The [`RESERVED_UPSERT_METADATA_KEYS`] set rendered as a SQL quoted
/// element list, for splicing into the `IN (…)` of BOTH backends' upsert
/// preserve-clause (sqlite `json_group_object`/`json_patch`, postgres
/// `jsonb_object_agg`/`||`).
///
/// The set is open-coded in THIRTEEN separate SQL literals across the two
/// backends (3 sqlite: the insert funnel, the `memory_update` metadata
/// patch, the newer-wins federation merge; 10 postgres). Restructuring all
/// thirteen to splice this text at compile time would touch far more of the
/// hot write path than the #2941 fix warrants, so `tests/
/// reserved_upsert_metadata_keys_2941.rs` scans both source files instead
/// and asserts EVERY preserve-site renders exactly this list, and that this
/// list names exactly [`RESERVED_UPSERT_METADATA_KEYS`]. Drift between any
/// two sites, or between the SQL and the typed set, is therefore not
/// mergeable.
#[macro_export]
macro_rules! reserved_upsert_metadata_keys_sql {
    () => {
        "'agent_id', 'derived_from', 'consolidated_from_agents', 'content_principal', 'agent_pubkey', 'pubkey_bound_at'"
    };
}

/// `metadata.mined_from` — source-format tag (`claude` / `chatgpt` /
/// `slack`) stamped by `ai-memory mine` alongside the caller's
/// `agent_id`. Documented at `docs/reference/ARCHITECTURE_REFERENCE.md` §"Agent Identity (NHI)" →
/// "Special metadata keys".
pub const META_KEY_MINED_FROM: &str = "mined_from";

/// `metadata.target_agent_id` — recipient NHI for memories that
/// represent agent-to-agent shares / notifications. Read by the
/// canonical visibility predicate `is_visible_to_caller` to permit
/// the named target to see otherwise-private rows alongside the owner.
pub use ai_memory_core::META_KEY_TARGET_AGENT_ID;

/// `metadata.recipient_agent_id` — the legacy inbox recipient key. Read by
/// the visibility predicate's legacy-inbox arm (a row in the recipient's
/// `_inbox/` namespace with no `target_agent_id`) and by `memory_notify`.
pub use ai_memory_core::META_KEY_RECIPIENT_AGENT_ID;

/// `metadata.family` — the MCP TOOL-family tag (`core` / `lifecycle` /
/// `graph` / `governance` / `power` / `meta` / `archive` / `other`, per
/// `crate::profile::Family`; issue #864 — NOT the `memory_kind`
/// taxonomy). It is the sole selector of the always-on core-profile
/// `memory_load_family` / `memory_smart_load` loaders, and since #2580 it
/// is the key the postgres branch pushes into SQL through the SAL
/// `Filter::metadata_eq` axis instead of materialising 1000 rows and
/// filtering them in Rust.
pub const META_KEY_FAMILY: &str = "family";

// ---------------------------------------------------------------------------
// ARCH-14 (FX-C4-batch2, 2026-05-26) — canonical route-count constant.
//
// The daemon's `build_router_with_timeout` registers exactly this
// many production `.route(...)` calls at `/api/v1/`. The constant is
// load-bearing for the docs (docs/reference/ARCHITECTURE_REFERENCE.md §"Architecture") and is
// mechanically pinned by `tests/route_count_invariant.rs` so any
// addition / removal of a route surface requires bumping this
// constant in lockstep with the test failing.
//
// The `/slow` slowloris-test route in `h7_timeout_tests` is gated by
// `#[cfg(test)]` — that, plus the `/slow` + `/health` routes in the
// `admission_control_1733_tests` helper router (#1733 Pillar-4 4.A), are
// counted by `EXPECTED_TEST_ROUTES_COUNT` below. The ARCH-14 scan counts
// `.route(` lines from the FIRST `#[cfg(test)] mod` after
// `build_router_with_timeout` to EOF, so every inline test-router route
// contributes regardless of which test module declares it.
// ---------------------------------------------------------------------------

// 2026-07-01 (#1859 G13-mem) — bumped 91 → 92: the derivation lineage-DAG
// read surface `GET /api/v1/memories/{id}/lineage` (`handlers::get_lineage`).
// 2026-07-14 (#2024) — bumped 92 → 93: the skill retire/unretire write
// surface `POST /api/v1/skill/{id}/retire` (`handlers::skill_retire_route`).
// 2026-07-28 (#2391) — bumped 93 → 94: the commit-checkpoint resolve write
// surface `POST /api/v1/checkpoints/{id}/resolve`
// (`handlers::resolve_checkpoint`) — local resolve + W-of-N federation fanout.
// 2026-08-22 (#2402) — bumped 94 → 96: the operator quarantine route-OUT pair
// `GET /api/v1/admin/quarantine` (`handlers::list_quarantined`) +
// `POST /api/v1/admin/quarantine/{id}/release`
// (`handlers::release_quarantined`) — admin-gated inspect + audited release of
// rows the #1948 federation containment posture holds. Both are new PATHS, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 2 as well.
// 2026-09-02 (#3464) — bumped 96 → 97: the proof-of-possession bind challenge
// `POST /api/v1/agents/{id}/pubkey/challenge`
// (`handlers::bind_agent_pubkey_challenge`) — admin-gated issue of the
// single-use nonce the candidate key must sign before
// `PUT /api/v1/agents/{id}/pubkey` will bind it. A new PATH, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-09-05 (#3465) — bumped 97 → 98: the agent-facing inbox wake
// stream `GET /api/v1/inbox/stream` (`handlers::inbox_sse`) — SSE over
// the in-process `inbox_wake` broadcast bus. A new PATH, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-09-06 (#3474) — bumped 98 → 100: the admin per-agent api-key enrolment
// pair `POST /api/v1/agents/{id}/api-key` (`handlers::agent_api_key::
// mint_agent_api_key` — mint-or-bind, the minted token returned exactly once)
// and `POST /api/v1/agents/{id}/api-key/revoke`
// (`handlers::agent_api_key::revoke_agent_api_key` — immediate for your own
// key, approval-gated for another principal's or the last enrolled key). Both
// are new PATHS, so EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 2 as well.
// Re-derived from the ACTUAL count on the rebase base rather than carried
// forward: the pre-rebase branch read 99/85 against a 97/83 base, and adding
// its own delta to a moved base is exactly how a route-count SSOT drifts.
// 2026-09-24 (Boids item 3, #3266, vote `4d3ea1c5`) — bumped 102 → 103:
// `POST /api/v1/memory_swarm_rewind` (`handlers::swarm_rewind_http::
// handle_swarm_rewind_http`), the admin-gated #1111 mirror of
// `memory_swarm_rewind` on both backends. A new PATH, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-10-31 (#8444) - bumped 103 -> 105: `GET /.well-known/agent-card.json`
// (`handlers::agent_card`) and `POST /api/v1/a2a` (`handlers::a2a_rpc`), the
// Agent2Agent (A2A 1.0) standard binding; two new PATHS, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 2 as well.
// 2026-12-03 (#10410) - bumped 105 -> 106: `POST /api/v1/links/raise-attest`
// (`handlers::raise_link_attest_handler`), explicit link attestation raising;
// one new PATH, so EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-12-06 (#10646 G-13b) - bumped 106 -> 107:
// `POST /api/v1/admin/quarantine/{id}/release-subtree`
// (`handlers::release_quarantined_subtree`), atomic subtree decontamination;
// one new PATH, so EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-12-06 (#10646 G-02) - bumped 107 -> 108:
// `GET/POST /api/v1/admin/record-stop` (`handlers::record_stop_http`),
// admin-gated HTTP record-stop (+ read-freeze + fleet); one new PATH.
// 2026-12-06 (#10646 G-07 / #3806) - bumped 108 -> 109: `POST /api/v1/memories/detect-contradiction`
// (`handlers::detect_contradiction_http::detect_contradiction_http`), calibrated contradiction check
// + optional conservation; one new PATH, so EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-12-06 (#3323, G-12) - bumped 109 -> 110: `GET /api/v1/cost`
// (`handlers::get_cost`), live per-namespace / per-lineage cost observability
// across SQLite and PostgreSQL; one new PATH, so
// EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT moves by 1 as well.
// 2026-12-06 (#10646 G-03b) - bumped 110 -> 111: `POST /api/v1/memories/{id}/corroborate`
// (`handlers::corroborate_memory`), multi-writer corroboration gate; one new PATH.
// 2026-12-22 (#10816 Track B) - bumped 116 -> 117: `POST /api/v1/memories/resolve`
// (`handlers::resolve_memory`), atomic supersede+demote/archive+TTL touch; one new PATH.
// 2026-12-22 (#10813, v1.1.0 Wave 2) - bumped 117 -> 118: `GET /api/v1/a2a/stream`
// (`handlers::a2a::a2a_stream_sse`), authenticated SSE push plane; one new PATH.
// 2026-12-30 (#10765/#10806, v1.1.0 P0-6) - bumped 118 -> 124 (+6 routes, +5 unique paths):
// `POST`/`GET /api/v1/memories/{id}/payload`, `POST /api/v1/skills/{id}/outcomes`,
// `POST /api/v1/skills/{id}/rollback`, `POST /api/v1/sovereign/agreements/verify`,
// `POST /api/v1/sovereign/erase-receipts/verify`.
pub const EXPECTED_PRODUCTION_ROUTES_COUNT: usize = 124;
// 2026-06-22 (#1718 Commit C) — bumped 89 → 90: the coordination
// action-transition write surface `POST /api/v1/actions/{id}/transition`
// (`handlers::transition_action`) — local CAS write + W-of-N federation fanout.
// 2026-06-22 (#1718 Commit C2) — bumped 90 → 91: the signal send write surface
// `POST /api/v1/signals` (`handlers::send_signal`) — local write + W-of-N fanout.
// 2026-06-18 (#1733 Pillar-4 4.A) — bumped 1 → 3: the
// `admission_control_1733_tests` helper router adds a `/slow` (blocking
// handler for the concurrency test) + a `/health` (exemption assertion)
// test-only route alongside the pre-existing `h7_timeout_tests` `/slow`.
pub const EXPECTED_TEST_ROUTES_COUNT: usize = 3;

/// Number of distinct URL paths (multi-line-aware) registered by the
/// production router. Derived via
/// `awk '/\.route\(/{in=1}in&&/"\/[^"]*"/{match($0,/"\/[^"]*"/);print substr($0,RSTART,RLENGTH);in=0}' src/lib.rs | sort -u | wc -l`
/// excluding the `#[cfg(test)]`-gated `/slow` slowloris route. Pinned
/// by `tests/route_count_invariant.rs` so the docs surface count
/// cannot drift silently. v0.7.0 multi-agent literal-sweep (scanner
/// A, finding F-A4.1) — previously the `73 unique URL paths` count
/// was cited in 30+ doc sites with no const.
// 2026-06-22 (#1718 Commit C) — bumped 75 → 76: the new unique path
// `/api/v1/actions/{id}/transition` (coordination action-transition write).
// 2026-06-22 (#1718 Commit C2) — bumped 76 → 77: the new unique path
// `/api/v1/signals` (signal send write surface).
// 2026-07-01 (#1859 G13-mem) — bumped 77 → 78: the new unique path
// `/api/v1/memories/{id}/lineage` (derivation lineage-DAG read surface).
// 2026-07-14 (#2024) — bumped 78 → 79: the new unique path
// `/api/v1/skill/{id}/retire` (skill retire/unretire write surface).
// 2026-07-28 (#2391) — bumped 79 → 80: the new unique path
// `/api/v1/checkpoints/{id}/resolve` (commit-checkpoint resolve write surface).
// 2026-08-22 (#2402) — bumped 80 → 82: the two new unique paths
// `/api/v1/admin/quarantine` (operator inspect) and
// `/api/v1/admin/quarantine/{id}/release` (audited operator release).
// 2026-09-02 (#3464) — bumped 82 → 83: the new unique path
// `/api/v1/agents/{id}/pubkey/challenge` (proof-of-possession bind challenge).
// 2026-09-05 (#3465) — bumped 83 → 84: the new unique path
// `/api/v1/inbox/stream` (agent-facing inbox wake stream).
// 2026-09-06 (#3474) — bumped 84 → 86: the two new unique paths
// `/api/v1/agents/{id}/api-key` (admin mint/bind) and
// `/api/v1/agents/{id}/api-key/revoke` (admin revoke, approval-gated).
// #3646 adds authenticated monitoring status and numeric exposition.
// 2026-09-24 (Boids item 3, #3266) — bumped 88 → 89: `/api/v1/memory_swarm_rewind`.
// 2026-10-31 (#8444) - bumped 89 -> 91: `/api/v1/a2a` and
// `/.well-known/agent-card.json` (Agent2Agent standard binding).
// 2026-12-03 (#10410) - bumped 91 -> 92: `/api/v1/links/raise-attest`.
// 2026-12-06 (#10646 G-13b) - bumped 92 -> 93: `/api/v1/admin/quarantine/{id}/release-subtree`.
// 2026-12-06 (#10646 G-02) - bumped 93 -> 94: `/api/v1/admin/record-stop`.
// 2026-12-06 (#10646 G-07 / #3806) - bumped 94 -> 95: `/api/v1/memories/detect-contradiction`.
// 2026-12-06 (#3323, G-12) - bumped 95 -> 96: `/api/v1/cost`.
// 2026-12-06 (#10646 G-03b) - bumped 96 -> 97: `/api/v1/memories/{id}/corroborate`.
// 2026-12-25 (#10830 ARCH-03) - bumped 97 -> 102: `/api/v1/actions/frontier`,
// `/api/v1/leases`, `/api/v1/leases/renew`, `/api/v1/leases/release`, `/api/v1/leases/{action_id}`.
// 2026-12-22 (#10816 Track B) - bumped 102 -> 103: `/api/v1/memories/resolve`.
// 2026-12-22 (#10813, v1.1.0 Wave 2) - bumped 103 -> 104: `/api/v1/a2a/stream`.
// 2026-12-30 (#10765/#10806, v1.1.0 P0-6) - bumped 104 -> 109 (+5 unique paths):
// `/api/v1/memories/{id}/payload`, `/api/v1/skills/{id}/outcomes`,
// `/api/v1/skills/{id}/rollback`, `/api/v1/sovereign/agreements/verify`,
// `/api/v1/sovereign/erase-receipts/verify`.
pub const EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT: usize = 109;

// ---------------------------------------------------------------------------
// v0.7.0 multi-agent literal-sweep (scanner A, finding F-A3.1) —
// canonical CLI subcommand counts. The source `pub enum Command` in
// `src/daemon_runtime.rs` declares 92 variants at v1.0.0; two
// (`Migrate`, `SchemaInit`) are `#[cfg(feature = "sal")]`-gated, so the
// default build compiles 90 and `--features sal` OR
// `--features sal-postgres` unlocks the full 92. (The "82 / 80 / 82"
// figures this block carried were the v0.7.0-era counts and were never
// re-synced as the enum grew — corrected 2026-08-22 by claims audit
// against the two consts below, which are the machine-checked SSOT.)
// Pre-sweep, the count was cited in 24+ doc
// surfaces with zero machine-checkable anchor — CLAUDE.md alone had 7
// different historical counts (40, 57, 58, 63, 79, 80, 82). Pinned by
// `tests/cli_subcommand_count_invariant.rs`.
// ---------------------------------------------------------------------------

/// Variants in `pub enum Command` (src/daemon_runtime.rs) that
/// COMPILE under the default build. The source file declares 92
/// variants; two (`Migrate`, `SchemaInit`) are `#[cfg(feature =
/// "sal")]`-gated and excluded from default builds, leaving 90.
/// (v0.7.0 #1443 added `Expand` for the `ai-memory expand` CLI parity
/// surface, bumping 78 → 79; #1598 added `Reembed` for the
/// `ai-memory reembed` vector-space migration, bumping 79 → 80;
/// v0.8.0 §22 PE-8 (#697 / EPIC #1709) added `VerifyAuditTrail` for
/// the `ai-memory verify-audit-trail` CLI, bumping 80 → 81; v0.8.0
/// #1709/#1720 WS-B B2 added `Reown` for the `ai-memory reown`
/// namespace-ownership re-stamp CLI, bumping 81 → 82; #1727 added
/// `UndoEdit` for the CLI-ONLY `ai-memory undo-edit` NON-DESTRUCTIVE
/// in-place-edit undo, bumping 82 → 83; v0.9.0 G13-mem #1859 added
/// `Lineage` for the `ai-memory lineage` derivation lineage-DAG walk,
/// bumping 83 → 84; v0.9.0 G10.1 #1827 added `Capability` for the
/// `ai-memory capability keygen|mint|attenuate|inspect|verify`
/// macaroon capability-token lifecycle, bumping 84 → 85; v0.9.0 §25.3
/// S1 #1870 added `ModelAttest` for the `ai-memory model-attest
/// list|enroll` model-family attestation substrate CLI, bumping
/// 85 → 86; v0.9.0 §25.3 S5 #1878 added `EpochApply` for the
/// `ai-memory epoch-apply <manifest.json>` verify-only epoch-freeze
/// consumer, bumping 86 → 87; v1.0.0 [P1][R45] #1955 added `Stop` for
/// the `ai-memory stop [--resume] [--status]` substrate record-stop
/// actuator, bumping 87 → 88; v1.0.0 #1978 added `Watch` for the
/// `ai-memory watch [--once|--daemon]` L3 substrate poll-based
/// filesystem-watcher capture daemon, bumping 88 → 89; v1.0.0 #2676
/// added `Features` for the `ai-memory features` build-feature
/// self-report, bumping 89 → 90; v1.0.0 #2402 added `Quarantine` for
/// the `ai-memory quarantine list|release <id>` operator route-OUT of the
/// #1948 federation quarantine, bumping 90 → 91; v1.0.0 #3322 (#3266 MVG)
/// added `SwarmRewind` for the `ai-memory swarm-rewind` atomic cascade-rewind
/// operator command, bumping 91 → 92; v1.0.0 #3467 (EPIC #3466) added
/// `WakeHub` for the `ai-memory wake-hub` same-host CONTENT-FREE agent wake
/// plane (a 0600 Unix-domain-socket wake switch that carries a bounded hint
/// and never a message body), bumping 92 → 93; v1.0.0 #3470 (EPIC #3466)
/// added `WakeListen` for the `ai-memory wake-listen` long-lived wake-hub
/// CLIENT (one authenticated session, one catch-up inbox read per hint, a
/// bounded `<=60 s` backstop poll), bumping 93 → 94; v1.0.0 #3587 U4
/// added `CaptureTurn` for the `ai-memory capture-turn` CLI twin of the
/// `memory_capture_turn` MCP tool + the Claude Code `Stop` hook sink,
/// bumping 95 → 96; v1.0.0 #3709 item 2 added `Tls` for the `ai-memory tls
/// init|import|status` listener-material verbs, bumping 96 → 97; #10410 added
/// `Links` for `ai-memory links raise-attest`, bumping 97 → 98; #3323 (G-12)
/// added `Cost` for `ai-memory cost`, bumping 98 → 99; v1.1.0 #10837 added
/// `Init` for `ai-memory init`, bumping 99 → 100; v1.1.0 #10841 added
/// `Witness` for `ai-memory witness push|verify`, bumping 100 → 101; #10813
/// (v1.1.0 Wave 2) added `A2a` for `ai-memory a2a send|inbox|watch|ack|card`,
/// bumping 101 → 102; #10521 Phase 2 added `ReSeal` for `ai-memory re-seal`,
/// bumping 102 → 103.)
pub const EXPECTED_CLI_SUBCOMMANDS_DEFAULT: usize = 103;

/// Variants in `pub enum Command` that COMPILE under `--features sal`
/// (or `sal-postgres`, which implies sal in `Cargo.toml`). Equals the
/// awk-canonical source-file count: every variant declared in the
/// enum body (including `Migrate` + `SchemaInit`). v0.7.0 #1443 added
/// `Expand`, bumping 80 → 81; #1598 added `Reembed`, bumping 81 → 82;
/// v0.8.0 §22 PE-8 (#697 / EPIC #1709) added `VerifyAuditTrail`,
/// bumping 82 → 83; v0.8.0 #1709/#1720 WS-B B2 added `Reown`, bumping
/// 83 → 84; #1727 added `UndoEdit` for the CLI-ONLY `ai-memory
/// undo-edit` NON-DESTRUCTIVE in-place-edit undo, bumping 84 → 85;
/// v0.9.0 G13-mem #1859 added `Lineage`, bumping 85 → 86; v0.9.0
/// G10.1 #1827 added `Capability` (macaroon capability-token
/// lifecycle), bumping 86 → 87; v0.9.0 §25.3 S1 #1870 added
/// `ModelAttest`, bumping 87 → 88; v0.9.0 §25.3 S5 #1878 added
/// `EpochApply`, bumping 88 → 89; v1.0.0 [P1][R45] #1955 added `Stop`
/// (substrate record-stop actuator), bumping 89 → 90; v1.0.0 #1978
/// added `Watch` (L3 substrate poll-based filesystem-watcher capture
/// daemon), bumping 90 → 91; v1.0.0 #2676 added `Features` (build-feature
/// self-report), bumping 91 → 92; v1.0.0 #2402 added `Quarantine` (operator
/// route-OUT of the #1948 federation quarantine), bumping 92 → 93; v1.0.0
/// #3322 (#3266 MVG) added `SwarmRewind` (atomic cascade-rewind operator
/// command), bumping 93 → 94; v1.0.0 #3467 (EPIC #3466) added `WakeHub`
/// (same-host CONTENT-FREE agent wake plane over a 0600 Unix domain socket),
/// bumping 94 → 95; v1.0.0 #3470 (EPIC #3466) added `WakeListen` (the
/// long-lived wake-hub client behind `ai-memory wake-listen`), bumping
/// 95 → 96; v1.0.0 #3587 U4 added `CaptureTurn` (CLI twin of the
/// `memory_capture_turn` MCP tool + the Claude Code `Stop` hook sink),
/// bumping 97 → 98; v1.0.0 #3709 item 2 added `Tls` (the `ai-memory tls
/// init|import|status` listener-material verbs), bumping 98 → 99; #10410 added
/// `Links` (`ai-memory links raise-attest`), bumping 99 → 100; #3323 (G-12)
/// added `Cost` (`ai-memory cost`), bumping 100 → 101; v1.1.0 #10837 added
/// `Init` (`ai-memory init`), bumping 101 → 102; v1.1.0 #10841 added
/// `Witness` (`ai-memory witness push|verify`), bumping 102 → 103; #10813
/// (v1.1.0 Wave 2) added `A2a` (`ai-memory a2a send|inbox|watch|ack|card`),
/// bumping 103 → 104; #10521 Phase 2 added `ReSeal` (`ai-memory re-seal`),
/// bumping 104 → 105.
pub const EXPECTED_CLI_SUBCOMMANDS_SAL: usize = 105;

// ARCH-10 (FX-C4-batch2, 2026-05-26) — minimal FFI self-identification
// symbol, owned by the `ai-memory-ffi` workspace crate (#10749) and
// re-exported at the root crate boundary for backward compatibility.
pub use ai_memory_ffi::ai_memory_version;

/// The crate version (compile-time `CARGO_PKG_VERSION`) as one named
/// const — wire surfaces (capabilities, serverInfo, backup manifests,
/// boot banners, webhook user-agent) all report it from here instead
/// of nine scattered `env!` calls (#1558 batch 5).
pub const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

// ---------------------------------------------------------------------------
// v0.7.x (issue #1174 PR5 — pm-v3.1 namespace-sentinel sweep) — the
// default namespace for AI-NHI memory writes when the caller omits
// the `namespace` parameter. Bare value: `"global"`.
//
// Distinguished from [`GLOBAL_NAMESPACE`] (underscored `"_global"`),
// which is the system-reserved namespace for substrate-internal
// rows (governance, quotas, audit). NEVER conflate these — they
// are different namespaces with different semantics. The
// underscore prefix is the reserved-namespace convention.
//
// Replaces ~25 inline literal `"global"` sites across config,
// storage, handlers, MCP tools, and models. The wire value is
// preserved byte-for-byte (`"global"` stays `"global"` on every
// JSON-RPC and HTTP response); only the literal's source location
// changes.
// ---------------------------------------------------------------------------

/// v0.7.x (issue #1174 PR5 — pm-v3.1 namespace-sentinel sweep) — the
/// default namespace for AI-NHI memory writes when the caller omits
/// the `namespace` parameter. Bare value: `"global"`.
///
/// Distinguished from [`GLOBAL_NAMESPACE`] (underscored `"_global"`),
/// which is the system-reserved namespace for substrate-internal
/// rows (governance, quotas, audit). NEVER conflate these — they
/// are different namespaces with different semantics. The
/// underscore prefix is the reserved-namespace convention.
pub use ai_memory_core::DEFAULT_NAMESPACE;

/// Per-user ai-memory data directory name (`~/.ai-memory`) — home of
/// reflection exports + persona artefacts (#1558 batch 6).
pub use ai_memory_core::AI_MEMORY_HOME_DIR_NAME;

/// v0.7.x (issue #1174 PR5) — re-export of the system-reserved
/// namespace constant defined originally at `src/quotas.rs:70`.
/// Centralised here so other modules don't independently re-define
/// the literal. SEPARATE from [`DEFAULT_NAMESPACE`] — see that
/// doc-comment for the disambiguation.
pub use crate::quotas::GLOBAL_NAMESPACE;

/// `_inbox/` namespace prefix for agent-to-agent notification routing.
/// Reserved-namespace convention; the recipient's `target_agent` id
/// is appended to form the canonical inbox namespace
/// (`_inbox/<target>`).
///
/// v0.7.0 multi-agent literal-sweep (scanner E finding F-E5 / #1436):
/// pre-fix 4 production sites hand-formatted the string
/// (`format!("_inbox/{target}")`); see [`inbox_namespace`] for the
/// canonical helper.
pub use ai_memory_core::INBOX_NAMESPACE_PREFIX;
/// Legacy signed inbox namespace, retained through v98 read aliases.
pub use ai_memory_core::LEGACY_INBOX_NAMESPACE_PREFIX;

/// Build the canonical inbox namespace for a target agent id.
pub use ai_memory_core::inbox_namespace;

/// v1.0.0 #3639 — metadata key that carries the caller's ORIGINAL notify
/// title (the "subject" a recipient reads) on every inbox row.
pub use ai_memory_core::INBOX_SUBJECT_META_KEY;

/// v1.0.0 #3639 — how many leading characters of the row id the stored
/// inbox title carries as its uniqueness suffix.
pub use ai_memory_core::INBOX_TITLE_ID_CHARS;

/// v1.0.0 #3639 — the STORED title of an inbox row: `<subject> [<id prefix>]`.
pub use ai_memory_core::inbox_stored_title;

pub mod approvals;
// v0.7.0 WT-1-B — substrate-level atomisation engine. Decomposes
// long-form memories into atomic propositions with full provenance
// (atom_of FK, derives_from edge, signed_events trail). The first
// downstream consumer landing on the WT-1-A schema v36 foundation.
pub mod actions;
pub use ai_memory_engine::atomisation;
pub mod audit;
pub use ai_memory_engine::autonomy;
#[cfg(feature = "bench-cli")]
pub mod bench;
/// L10 (Wave-2) relevance-at-scale measurement harness — a sibling of
/// [`bench`] that scores recall ranking quality (`precision@k` / `nDCG@k`
/// / frecency-noise contamination) over a synthetic labeled corpus at
/// configurable scale. Additive measurement apparatus; never touches
/// production recall scoring.
#[cfg(feature = "bench-cli")]
pub mod bench_relevance;
/// #3352 — cluster near-duplicate rows in `boot` / `session_start`
/// payloads so a slot budget prefers distinct facts. Display-only
/// (never deletes or merges stored rows).
pub use ai_memory_engine::boot_cluster;
// v0.7.0 QW-3 — daemon-side background tasks. Carries the TTL sweep
// loop for `offloaded_blobs`; future v0.8.0 substrate tasks land
// here without churning `daemon_runtime`.
pub use ai_memory_engine::background;
pub mod build_features;
// v0.8.0 Pillar 1 (#1709) — attested-checkpoint sqlite free-functions
// (mirrors `crate::signals`); backs the SAL `checkpoint_*` surface + the
// future MCP `memory_checkpoint_*` handlers over a bare rusqlite Connection.
pub mod checkpoints;
// v1.0.0 #1836 (TRACT-gap G22) — non-authoritative Claim view + divergence record.
/// #9367 — the per-agent api-key file: env names and readers shared by the
/// CLI and the MCP federation forwarder.
pub(crate) mod agent_key_file;
pub mod claim;
pub mod cli;
pub mod color;
/// v0.7.0 Form 5 (issue #758) — auto-confidence + shadow-mode +
/// freshness-decay + calibration tooling. Closes the FORM 5 PARTIAL
/// audit finding by adding deterministic auto-derivation, opt-in
/// shadow-mode telemetry, half-life-driven freshness decay, and a
/// per-source baseline calibration sweep on top of the legacy
/// caller-provided `confidence` field.
pub mod confidence;
pub mod config;
/// v1.0.0 #3432 — the shared config-REDACTION funnel. Every surface that
/// prints config content (`config migrate --dry-run`, `config check`'s
/// parse error, `install`'s dry-run diff) renders through this module, so
/// a secret-bearing field can never be echoed by one verb because another
/// verb was the one that got hardened.
pub mod config_redact;
/// #1974 — content patch primitive (append / unique-match replace) for
/// `memory_update`: pure read-modify-write assembly shared across surfaces.
pub mod content_patch;
/// v0.8.0 Pillar 1 (#1722) — coordination-substrate `signed_events`
/// observability. The single shared writer that appends a
/// tamper-evident `coordination.<op>` audit row to the append-only chain
/// after every coordination state-mutation (signal / action / lease /
/// checkpoint / routine).
pub mod coordination_audit;
/// #2994 / #2998 — caller-origin input guards shared by the coordination write
/// plane (actions / signals / checkpoints / routines): namespace validation,
/// text / payload length caps, and ambient-actor resolution so every create
/// surface enforces one set of bounds and is always attributed + quota-charged.
pub mod coordination_guard;
/// `#10646` `G-03b` — multi-writer / distinct-model corroboration gate and
/// non-operator confidence/priority/tier write caps.
pub mod corroboration;
/// v1.0.0 #3323 — per-lineage + per-namespace token/cost accounting
/// (advisory, self-contained; gives a runaway cascade a dollar figure).
pub mod cost;
pub use ai_memory_engine::curator;
pub mod daemon_runtime;
pub use ai_memory_engine::decision;
pub mod durability;
pub mod effective_policy;
/// Durability evidence carried by write receipts (#3555).
pub mod write_receipt;
// v1.0.0 #2064 (TRACT-gap G16, #1830) — opt-in erasure-coded archive
// cold-tier redundancy layer (operator-authorized reed-solomon-simd dep).
pub mod erasure;
// v0.7.0 L0.5-3 — module renamed from `db` → `storage` as part of
// the flat-to-modular refactor. The `pub use storage as db;` shim
// below preserves every `crate::db::*` path across the codebase
// (handlers, mcp, cli, autonomy, bench, store, curator, transcripts,
// tests) so the rename is a pure refactor with zero callsite churn.
pub mod storage;
/// #1927/#2444/#2679 — store-URL channel resolution + fail-closed postgres scheme guard.
pub mod store_url;
/// #4600 — the one-shot writer verbs' store-URL funnel (flag/channel conflict refusal).
pub mod store_url_writer;
pub mod swarm_guard;
/// v1.0.0 #3711 family — allowlist rendering of URLs (scheme / host / port /
/// database) and the closed-vocabulary transport-failure class, for every
/// log line, refusal, doctor fact and stored record that used to print a
/// masked DSN or a `reqwest::Error`.
pub mod url_display;

// Backward-compat shim from L0.5-3 rename — preserves
// `crate::db::*` paths used elsewhere in the codebase. To be
// removed in v0.8.0 once all callsites migrate to
// `crate::storage::*` AND external consumers migrate to the
// `crate::store::MemoryStore` SAL trait surface.
//
// ARCH-13 (FX-C4-batch2, 2026-05-26): marked `#[deprecated]` on the
// public re-export so any out-of-tree consumer pinning
// `ai_memory::db::*` gets a compile-time deprecation warning. The
// integration-test crate under `tests/` uses `ai_memory::db::*`
// extensively (open / insert / set_namespace_standard / etc.) so a
// hard downgrade to `pub(crate) use` would break those tests; the
// deprecation attribute is the load-bearing signal for the v0.8.0
// migration. External consumers should reach for the
// `crate::store::MemoryStore` SAL trait instead (the canonical
// public surface), and the in-tree handlers continue to use the
// short `db::*` path until the ARCH-2 SAL boundary cleanup migrates
// the remaining 40+ handler sites.
#[allow(dead_code)]
#[deprecated(
    since = "0.7.0",
    note = "use `ai_memory::store::MemoryStore` (the SAL trait surface) instead; the sqlite-only legacy `db` alias is slated for removal in v0.8.0"
)]
pub use storage as db;
pub mod embeddings;
// v0.7.0 (issue #228) — E2E memory content encryption at rest.
// Per-agent X25519 keypair + ChaCha20-Poly1305 AEAD. Gated behind
// `[encryption].at_rest = true` in config OR
// `AI_MEMORY_ENCRYPT_AT_REST=1`. See `src/encryption/mod.rs`.
pub mod encryption;
// v1.0.0 §5.3 (3x7 cutline ruling, 2026-08-01,
// `docs/audit/3x7-v1-cutline-ruling-2026-08-01.md`) — machine-checked,
// boot-refusing ENTERPRISE-FEDERATION certified posture. `ai-memory
// doctor --posture enterprise-federation` and the opt-in
// `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE` boot gate both
// consume `evaluate()` here as the single source of truth.
pub mod enterprise_federation_posture {
    pub use ai_memory_security::enterprise_federation_posture::*;

    /// #10121 — the one hardened-posture test fixture (kept in root shim; refs L4/L5 and #8168 pin).
    #[cfg(test)]
    pub(crate) mod hardened_env_fixture_tests;

    #[cfg(test)]
    mod tests;
}
pub mod errors;
pub mod federation;
// v0.7.0 L2-5 (issue #670) — forensic evidence bundle assembly +
// verification. OSS surface for the AgenticMem Attest tier.
pub use ai_memory_engine::forensic;
pub mod handlers;
// v0.7 Track B — harness detection. B4 reads the MCP `clientInfo.name`
// captured at the JSON-RPC `initialize` handshake and maps it to a
// `Harness` enum so downstream paths (capabilities-v3, B1's
// `memory_load_family`, B2's `memory_smart_load`) can shape responses
// based on whether the harness supports deferred-tool registration.
pub mod harness;
pub mod hnsw;
// v1.0.0 #1860 — opt-in vectorlite ANN backend scaffolding behind the
// OFF-by-default `vectorlite` feature (runtime-loaded operator-acquired
// SQLite extension; fails closed to the default HNSW backend).
#[cfg(feature = "vectorlite")]
pub mod vectorlite;
// v0.7 Track G — programmable lifecycle hook pipeline. G1 lands
// the config schema + SIGHUP hot-reload plumbing; the executor
// (G3) and the actual fire points (G7+) layer on top of this
// module without touching call sites in `handlers.rs` etc.
// v1.0.0 #1963 (R68/D14) — inference-plane egress-class gate + signed
// refusals. Extends the substrate's default-deny-able egress posture to
// outbound LLM/embedding vendor POSTs at the semantic/smart tiers.
pub mod egress;
// v1.0.0 G28 (#1838) — forbidden-export-class taxonomy + fail-closed
// export-boundary enforcement (private key material / master-threshold
// secrets / governance signing keys / biometric-behavioral embeddings must
// never cross the export boundary in the clear).
pub mod export_taxonomy;
// #1944 (B_WARN de-silencing) — SSOT for the `ai-memory export` scope
// markers (stderr WARN + additive in-payload `export_scope` / `excludes`
// fields) so the CLI + HTTP export surfaces cannot drift.
pub mod export_scope;
// v1.0.0 #3288 — bounded, keyset-paged admin export: opaque cursor, page
// ranges, and the pure edge-ownership decision shared by both backends.
pub mod export_paging;
// v1.0.0 #10028 / #10032 / #10033 — the export boundary refuses a row sealed
// at rest (no export format carries the at-rest envelope).
pub mod export_sealed;
pub use ai_memory_engine::hooks;
pub mod identity;
// v1.0.0 #3465 — the in-process agent WAKE bus for `memory_notify`.
// Feeds `GET /api/v1/inbox/stream` (SSE) and the fire-and-forget
// `InboxWakeSink` seam the `ai-memory wake-hub` (#3467/#3469) attaches
// to. Deliberately NOT the webhook lane (`subscriptions`), whose global
// semaphore + subscription-scan cliff must never gate a recipient's
// wake latency.
pub use ai_memory_engine::inbox_wake;
// v0.7.0 L1-2 — knowledge-graph substrate helpers (anti-cycle check).
pub mod kg;
// v1.0.0 #3717 — the key-role table: every role a deployment needs, its
// typed on-disk state, and the ONE plan `keys init` / `keys status` / the
// doctor consume (refuse-before-write on a lost private half).
pub mod keys;
// v0.7.0 (issue #651) — pluggable inference backend trait pulled
// forward from v0.8 RFC per operator directive
// `28860423-d12c-4959-bc8b-8fa9a94a33d9`. Unifies the
// `embeddings::Embed` + `llm::OllamaClient` surface behind one trait
// so a future GPU/MTP backend (v0.8 Phase 1) drops in transparently.
pub mod inference;
pub mod llm;
// v0.7.x (#1183, split out of #1174 PR4) — per-CLI-binary WrapStrategy
// table for `ai-memory wrap <agent>`. Sibling to `llm.rs` so the
// per-vendor substrate has one home per concern (HTTP wire shape in
// `llm.rs`, CLI ABI in `llm_cli_wrap.rs`). The CLI-binary-name
// detection logic that PICKS a WrapStrategy stays in `cli/wrap.rs`.
/// #8444 - Google Agent2Agent (A2A 1.0) standard binding: pure protocol layer.
pub mod a2a;
pub mod llm_cli_wrap;
pub mod log_paths;
pub mod logging;
pub mod mcp;
pub mod metrics;
pub use ai_memory_engine::mine;
pub mod models;
// #7029: active fault evidence lives only in the private library test harness.
#[cfg(all(test, unix))]
mod failure_hook_tests;
pub mod mtls_agent_binding;
/// Crate-internal, test-only isolation helpers: process-wide env lock +
/// snapshot/restore `EnvGuard` (#3301, #2905 class) and `LineageDagIsolation`
/// for the process-global `LINEAGE_DAG` atomic (#3577).
#[cfg(test)]
mod test_support;
/// Workspace-root & multi-crate source-root discovery for Stage A tests (#10749).
#[cfg(any(test, feature = "test-support"))]
pub use crate::models::workspace_paths;
/// Test-only process-lifetime temp retention that unlinks at exit (#6122),
/// provided by the internal `ai-memory-test-support` workspace crate (#10749).
#[cfg(any(test, feature = "test-support"))]
#[allow(unused_imports)]
pub(crate) use ai_memory_test_support::tmp_retain as test_tmp_retain;
// #9367 — the lib's ONE include of the cfg(test) resolver (#4198/#4200).
#[cfg(test)]
mod test_resolver;
// v0.7.0 Form 3 (issue #756) — multi-step ingest orchestrator. Batman
// closeout: deterministic helpers run first (Jaccard, cosine, FTS
// classifier), then LLM stages prepend a SHARED PREFIX and consume
// helper outputs through explicit-trust slots. Stages within a run
// share the prompt-cache key so reasoning-class LLMs hit the cache.
pub use ai_memory_engine::multistep_ingest;
// v0.7.0 L2-3 (issue #668) — reflection invalidation propagation.
// Notification (not cascade) when a Reflection→Reflection supersedes
// edge lands: walks `reflects_on` edges from dependents and writes
// notification memories into `<namespace>/_invalidations`.
pub use ai_memory_engine::notification;
// v0.7.0 Gap 3 (#886) — recall-consumption observation tier. Writes
// one row per returned candidate at recall time and flips the
// `consumed` flag when a subsequent store/link request cites the
// candidate. Backed by the `recall_observations` table (schema v47).
pub mod observations;
// v0.7.0 QW-3 — context-offload substrate primitive. Offload+deref
// store with Ed25519-signed audit events; v0.8.0 short-term-context-
// compression (Mermaid canvas + auto-cadence + node_id integration)
// builds on this plumbing.
pub mod offload;
// v0.7.0 QW-2 — Persona-as-artifact substrate primitive. Curator-
// generated Markdown profile of an entity, derived from a cluster
// of Reflection-kind memories. First-class MemoryKind variant +
// MCP tools + namespace-policy cadence + optional filesystem export.
pub use ai_memory_engine::persona;
pub(crate) mod yaml_frontmatter;
// v0.7.0 L1-5 — SKILL.md parser and structured-document ingestion pipelines.
pub mod parsing;
// v1.0.0 #2006 — the integrity-complete Portability-v2 exporter + importer
// (`ai-memory export --full` / the symmetric `import`).
pub use ai_memory_engine::portability;
// v0.7.0 K9 — unified permission system. Composes declarative
// `[permissions.rules]` matchers, the K3 `[permissions].mode`
// knob, and G1-G11 hook decisions into a single `Decision`.
// Wired into the five op paths (store, link, delete, archive,
// consolidate) so callers consult one evaluator regardless of
// which source produced the outcome.
//
// v0.7.0 L0.5-4 — module renamed from `permissions` → `governance`
// as part of the flat-to-modular refactor. The `pub use governance
// as permissions;` shim below preserves every `crate::permissions::*`
// path across the codebase (handlers, mcp, config, cli, tests) so the
// rename is a pure refactor with zero callsite churn.
pub mod governance;

// Backward-compat shim from L0.5-4 rename — preserves
// `crate::permissions::*` paths used elsewhere in the codebase.
// To be removed in a future cleanup once all callsites migrate
// to `crate::governance::*`.
pub use ai_memory_core::profile;
#[allow(dead_code)]
pub use governance as permissions;
// v0.7 Track K, Task K8 — per-agent rate limits + storage caps.
// `agent_quotas` table backs three counters (memories/day, storage
// bytes, links/day) consulted by the store_memory + memory_link write
// paths; daily counters reset at UTC midnight via a sweep loop.
pub mod notify_dedup;
pub mod quotas;
// v0.7.0 (issue #1389) — fail-safe recovery of agent context from
// host-written transcript files (Claude Code JSONL, Codex CLI,
// Gemini CLI). Closes the #1388 substrate failure mode where an
// AI agent session terminated by SIGKILL between conversation
// turns loses every decision / agreed plan it didn't volunteer-
// `memory_store`. SessionStart-hook calls the CLI verb; in-session
// agents call the MCP tool; both route through the canonical
// `recover_from_transcript` handler in this module.
pub use ai_memory_engine::recover;
pub use ai_memory_engine::reload;
pub mod replication;
pub mod reranker;
// v1.0.0 #1829 (TRACT-gap G15) — retention-model anchor (discrete TTL tiers; no
// cost-of-access gradient). `Tier::default_ttl_secs` routes through it.
pub mod retention;
pub mod revisions;
pub mod role_grounding;
pub use ai_memory_security::role_grounding_placeholder;
pub mod secret_screen;
// v1.0.0 #1961 (R23/R7) — the `asi-hard` hardened, no-disable security posture.
pub use ai_memory_security::security_profile;
pub mod sequencer;
// v0.7.x (issue #1174 follow-up #1192 / #1196) — cross-surface
// substrate state (HMAC override, decompression cap, audit chain,
// session-recall tracker, keypair cache). Held as `Arc<RuntimeContext>`
// by every long-lived runtime so the HTTP daemon, MCP stdio binary,
// and CLI all share one source of truth. The legacy free-fn surface
// (`config::active_hooks_hmac_secret`, `audit::emit`,
// `reranker::global_session_recall_tracker`, …) delegates here so the
// wire / chain / cache semantics stay byte-equivalent.
pub mod runtime_context;
// v0.8.0 Pillar 1 (#1709) — routine + routine-run sqlite free-functions
// (mirrors `crate::checkpoints`); backs the SAL `routine_*` surface + the
// future MCP `memory_routine_*` handlers over a bare rusqlite Connection.
pub mod routines;
// v0.8.0 Pillar 1 (#1709) — signed-signal sqlite free-functions (mirrors
// `crate::actions`); backs the SAL `signal_*` surface + the future MCP
// `memory_signal_*` handlers over a bare rusqlite Connection.
pub mod signals;
pub mod signed_events;
pub mod sizes;
pub mod stop_signal;
// v1.0.0 V08-PE-3 (#1937) — MINIMAL signed spawn-audit chokepoint: exactly one
// signed `process.spawn_audited` row per production `Command` spawn (argv0 +
// caller), routing every production subprocess launch through one audited
// helper so a new un-audited spawn site fails the CI gate.
mod eval_clock;
pub mod spawn_audit;
pub use ai_memory_engine::subscriptions;
pub use ai_memory_engine::synthesis;
pub mod tls;
// v1.0.0 #3705 — the operator mandate "only encrypted data in transit": the
// one floor every transit surface consults (daemon listener, federation
// peers, webhook targets, the PostgreSQL DSN, the MCP forward URL), the one
// truthy grammar, and the refusals. Plaintext is impossible to select.
pub mod toon;
pub use ai_memory_engine::transcripts;
pub mod transit_encryption;
// v1.0.0 #3709 item 1 — zero-config TLS: local CA + server certificate
// generated into the key directory on first boot, renewed automatically.
pub mod loopback_key_bootstrap;
/// #4356 — the ancestor-owner gate on the first bind of a namespace standard.
pub mod ns_standard_ancestor;
/// #8758 — the `(namespace, owner, scope)` partition autonomous passes group by.
pub(crate) mod partition;
pub mod tls_bootstrap;
pub mod trust;
pub mod validate;
/// #951 (Track A QC sweep, 2026-05-20) — canonical
/// `is_visible_to_caller` helper, non-sal-gated so both feature
/// flag profiles share the same predicate. See module docstring
/// for the drift history that motivated the consolidation.
pub mod visibility;
/// v1.0.0 #3467 (EPIC #3466) — `ai-memory wake-hub`: a same-host,
/// CONTENT-FREE agent wake plane over a 0600 Unix domain socket with
/// kernel-attested peer credentials. Carries a bounded wake HINT
/// (`{inbox_row_id, namespace, sender, digest, seq_high_watermark}`, <=256 B)
/// and never a message body — the v1 protocol has no `request`/`reply`/
/// `notify` kinds at all. Holds no durable truth and never touches the store:
/// the ai-memory inbox row is the record, the wake is a hint, and the <=60 s
/// backstop poll stays the guarantee, so losing the hub degrades wake LATENCY
/// and nothing else. Identity verification is a trait boundary: the live hub
/// wires the scoped `a2a-hub/join/v1` delegation verifier (#3468) when an
/// allowlist is configured; `DenyAllVerifier` is the fallback otherwise and in
/// tests.
/// v1.0.0 #3470 (EPIC #3466) — the wake-hub CLIENT half: bundle loading,
/// one authenticated UDS session, and the state machine that turns a hint
/// into exactly ONE catch-up inbox read. Loads the scoped delegation
/// `identity delegate --scope a2a-hub` wrote and NEVER a second identity
/// root; refuses a bundle that is not 0600, not this hub's, not signed by
/// the agent's enrolled key, or outside its window — with no flag that skips
/// any of it. The `<=60 s` backstop poll is always armed, so a hub that is
/// down, refusing, or absent costs LATENCY and nothing else.
pub use ai_memory_engine::wake_client;
pub use ai_memory_engine::wake_hub;
/// v1.0.0 #3469 (EPIC #3466) — the bridge from the #3465 `agent_notified`
/// wake bus to the #3467 wake-hub: an in-process sink when the hub is
/// co-hosted with the daemon, and a Unix-domain-socket forwarder when it runs
/// as a separate process. Fire-and-forget with bounded buffering, so a slow or
/// absent hub costs a HINT and a counter, never a committed notify; wakes are
/// addressed directly to the recipient (never a topic, never the webhook
/// lane), carry `{inbox_row_id, namespace, sender, digest, seq_high_watermark}`
/// and never a body, and a lost wake self-heals through the watermark plus the
/// normative `<=60 s` backstop poll.
pub use ai_memory_engine::wake_sink;
/// v1.0.0 #3403 — the shared memory-write EVENT funnel: one typed emitter
/// per lifecycle event, binding the canonical event name to the canonical
/// details type in ONE place, so every write surface (MCP, CLI) dispatches
/// the same event with the same shape instead of re-pairing them per site.
pub use ai_memory_engine::write_events;

#[cfg(feature = "sal")]
pub mod migrate;

// Always compiled so `crate::store::sal_*` pure leaf modules are available to
// non-`sal` SQLite builds; SAL traits and concrete adapters stay gated inside
// `src/store/mod.rs` on `#[cfg(feature = "sal")]`, and `store` stays
// crate-private when `sal` is disabled so default builds do not expand the
// public semver surface.
#[cfg(feature = "sal")]
pub mod store;
#[cfg(not(feature = "sal"))]
pub(crate) mod store;

// ---------------------------------------------------------------------------
// Router construction (#10830 ARCH-10 — owned by L5 `ai-memory-http::router`)
// ---------------------------------------------------------------------------

pub use crate::models::page_limits::{max_page_size, set_max_page_size};
pub use ai_memory_http::router::{
    HTTP_SPAN_TARGET, HTTP_SPAN_UNMATCHED_ROUTE, build_router, build_router_with_timeout,
    max_inflight_requests, set_max_inflight_requests,
};

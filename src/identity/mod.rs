// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Non-Human Identity (NHI) resolution for `agent_id`.
//!
//! Every stored memory carries `metadata.agent_id` — a best-effort identifier
//! for the agent (AI, human, or system) that wrote it. This module encapsulates
//! the precedence chain and default-id synthesis for all three entry points
//! (CLI, MCP, HTTP) so that the identity format is uniform.
//!
//! # Precedence (CLI / MCP)
//!
//! 1. Explicit id passed by the caller (`--agent-id`, MCP tool param)
//! 2. `AI_MEMORY_AGENT_ID` environment variable
//! 3. (MCP only) `initialize.clientInfo.name` captured at handshake time
//!    → `ai:<client>@<hostname>` (durable; #1720 B1)
//! 4. `host:<hostname>` — durable host-scoped default (#1720 B1)
//! 5. `anonymous:pid-<pid>-<uuid8>` — fallback if hostname is unavailable
//!
//! # Precedence (HTTP)
//!
//! HTTP `serve` is multi-tenant; no process-level default is ever cached.
//!
//! 1. Request body `agent_id` field
//! 2. `X-Agent-Id` request header
//! 3. Per-request `anonymous:req-<uuid8>` (emits a `WARN` log line)
//!
//! # Owner-stamp durability — Op-0 posture (#1720 B1)
//!
//! The owner-stamp fallbacks (steps 3 + 4) are **stable across process
//! restarts**: they intentionally OMIT the live `pid` discriminator. This
//! is the Op-0 posture — the substrate's default is **single-operator,
//! trust-all** reads (`resolve_read_visibility_caller` returns `None` when
//! `AI_MEMORY_AGENT_ID` is unset, so general read-path ownership filters are
//! skipped). `memory_inbox` is the security-sensitive exception as of #3356:
//! unresolved callers are refused unless `[mcp] single_tenant_trust_all = true`
//! explicitly restores that legacy posture. Under the general default the
//! host-scoped owner id need not
//! be unique-per-process; it needs to be *durable*, so that a memory written
//! by one process (e.g. `host:laptop`) is still owned by that same id after
//! a restart. A pid-suffixed stamp would change every boot, which — the
//! moment an operator opts in to enforced multi-agent reads by setting
//! `AI_MEMORY_AGENT_ID` — would orphan every pre-existing `scope=private`
//! row (the row's owner `host:laptop:pid-123` can never again equal a live
//! caller), locking the operator out of their own private memories (#1720).
//!
//! Safe opt-in to enforced-multi-agent therefore rests on three pieces:
//! durable owner stamps (this B1 change), the `ai-memory reown` tool (B2)
//! to re-own legacy pid-suffixed rows, and the boot lockout guard (B3) that
//! warns when `AI_MEMORY_AGENT_ID` is set but live rows are owned by a
//! different / pid-suffixed id. Per-agent isolation across processes on one
//! host is achieved by giving each agent a distinct explicit
//! `AI_MEMORY_AGENT_ID` (step 2), NOT by the process discriminator.
//! `process_discriminator()` is unchanged and still backs the anonymous
//! fallback (step 5) + anonymous HTTP request ids, which are deliberately
//! ephemeral / non-attributable.
//!
//! # Trust
//!
//! `agent_id` is a *claimed* identity, not an *attested* one. On the store
//! path that claim is no longer trusted on its own: as of v0.9 (#1751)
//! signed store-path attestations have shipped and are REQUIRED by default.
//! [`crate::identity::verify::attest_write`] rejects an unsigned write (or
//! one whose agent has no bound key) unless
//! `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` restores the pre-v0.9 permissive
//! posture. Pair `agent_id` with agent registration (Task 1.3) and that
//! default-on attestation gate before relying on it for security decisions.

use std::sync::OnceLock;

use anyhow::Result;

use crate::validate;

// v0.7 Track H — Ed25519 attested identity. The keypair lifecycle
// (generate / save / load / list / export-pub) lives in its own
// submodule so this file stays focused on `agent_id` resolution. H2+
// will plumb the loaded `AgentKeypair` through `AppState` for outbound
// link signing.
pub mod entity_owner;
pub mod key_inventory;
pub mod keypair;
#[cfg(any(test, feature = "test-support"))]
pub mod test_key_dir;

/// v0.9.0 §25.3 S1 (D3-012, #1870) — conservative model-family
/// normalizer for the model-attestation substrate.
pub mod model_family;
// H2 — outbound link signing. Canonical CBOR + Ed25519 sign over the
// seven signable link fields. Consumed by `db::create_link_signed` to
// fill the previously-dead `signature` BLOB column on `memory_links`.
pub mod sign;
// H3 — inbound link verification. Mirror of `sign`: re-derives the
// canonical CBOR bytes from a wire `SignableLink` and verifies the
// 64-byte signature against the public key associated with the link's
// `observed_by` claim. Consumed by federation `sync_push` link replay
// so tampered or forged links never land in `memory_links`.
pub mod verify;
// H5 (v0.7.0 round-2) — Ed25519 verify-link replay protection.
// Bounded in-memory LRU keyed on `(link_id, signature, nonce)`. Sits
// in front of `verify_link_handler` and rejects exact-repeat requests
// with 409 Conflict so an attacker cannot replay a captured verify
// indefinitely. See module docs for the threat model + memory bound.
pub mod replay;
// #626 Layer-3 (Task 1.3 / C4) — store-path agent attestation glue.
// Ties SignableWrite (C1) + bound-key lookup (C3) + the attest_write gate
// (C4) into stamp_attestation_{sync,async}, which the write surfaces call
// to resolve metadata.attest_level (claimed / agent_attested) before
// persisting. Required-by-default since v0.9 (#1751): an unsigned/unbound
// direct write is REJECTED unless AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0;
// a presented-but-bad sig is always fail-closed regardless of the flag.
pub mod attest;
/// v1.0.0 #3549 — the ONE caller-authority resolver beneath every handler
/// (MCP `tools/call` dispatch + HTTP `authority_layer`).
pub mod authority;
/// #9926 — the stdio MCP session signer: a process-global key, installed
/// only by the `mcp` boot, that signs covered stdio writes server-side.
pub mod session_signer;
/// #9554 & #9555 — shared signed-store conflict-rename and secret-screen
/// mode reconciliation policy across HTTP create, HTTP bulk, and MCP store.
pub mod signed_store_policy;
// v1.0.0 crypto-core stage 3 (#1942/#1941) — live v2 write-attestation
// path: composes the stage-1 cbor_array encoder + stage-2 SubkeyCert chain
// + suite binding into the store-path `write_v2` presentation gate. Additive
// and opt-in by presentation; absent → today's v1/claimed behaviour.
pub mod attest_v2;
// #1558 — reserved caller-identity sentinel SSOT. Every internal /
// system principal string (privileged carve-outs, resolve-failure
// sentinels, daemon agent ids) lives here as one named const;
// `crate::validate::RESERVED_AGENT_IDS` is built from these.
pub mod sentinels;
// v0.9.0 G8 (#1825) — additive, content-addressed BLAKE3 content-id (CID)
// for a memory's GENESIS identity. Sits ALONGSIDE the UUID PK (which stays
// the PK / every FK / the federation LWW tiebreak); the cid is a second,
// content-derived name minted once at the genesis INSERT. BLAKE3 is the
// OUTER address hash only — the inner content digest + the audit spine stay
// on SHA-256.
pub mod cid;
// Pure L1 delegation-bundle DTO/path lifted from `cli::identity_delegate` (#3468).
pub mod delegation_bundle;
// v0.9.0 G13 (#1828) — identity lineage: signed key-succession chains
// (single-node ROTATION-survival core). Opt-in/additive: no lineage
// enrolled ⇒ byte-identical legacy resolution through the flat
// `metadata.agent_pubkey`. The recovery VERIFY path, time-windowed
// resolution, and cross-host federation are deferred to v1.0 — G13
// stays OPEN this train (see the module docs' honest-scope section).
pub mod lineage;
// v1.0.0 crypto-core stage 1 (#1942, epic #1940) — pinned, in-house,
// profile-enforcing CBOR *array* encoder for the v2 `Signable*` record
// family (spec `docs/v1.0.0/format-decisions/SIGNABLE-WRITE-V2-AND-VERIFIER-SPEC-DRAFT.md`
// §1/§2.2/Appendix A). FORMAT layer only: additive, no store/verify wiring
// and no schema migration this stage. The v1 map-based `sign` path is
// untouched and never cross-verifies with v2 (distinct domain tag).
pub mod cbor_array;
pub mod checkpoint_attest;
pub mod hub_authority;
pub mod hub_cache;
/// v1.0.0 #3468 (EPIC #3466) — the scoped `a2a-hub/join/v1` delegation: a
/// short-lived certificate, minted by an agent's ENROLLED key, authorising ONE
/// delegated key to present a hello at ONE named wake-hub as that agent, and
/// nothing else. A separate domain from the sub-key cert on purpose: that tag
/// already confers `agent_attested` write authority and has no scope element.
pub mod hub_delegation;
// v1.0.0 crypto-core stage 2 (#1942/#1941, epic #1940) — the SubkeyCert
// instance-certification layer (spec §2.3) and the algorithm-suite
// binding + anti-downgrade verifier rule (spec §2.4). Pure functions +
// record types + golden vectors ONLY; no store/ingest/receive wiring this
// stage (that is stage 3). Both build ON the stage-1 `cbor_array` encoder.
pub mod subkey_cert;
pub mod suite;
// v1.0.0 crypto-core close-out (#1942, epic #1940) — the PQ re-anchor
// ceremony record (spec §5.3, decision `129ca73f` R75): the new-suite key
// countersigns the prior chain head at checkpoint granularity, with an
// unknown-suite-tolerant structural decoder and a fail-closed verify.
// FORMAT + sign/verify + golden vectors ONLY — ZERO wiring this lane
// (checkpoint-granularity emission is post-v1.0-flip work).
pub mod re_anchor;
// v1.0.0 R22 (#1947, epic #1940) — equivocation-proof format spine (spec
// §5.2): the subject-signed `SignableHeadAttestation` + the self-contained,
// offline-verifiable `EquivocationProof`, both on the stage-1 `cbor_array`
// encoder. FORMAT + offline verifier ONLY — no federation/transport (#1936)
// or eviction-runtime (FED-RQ-02/03) wiring, no schema migration this lane.
pub mod equivocation;
// v1.0.0 #3464 (security-high) — proof of possession for agent public-key
// binding. Pre-#3464 `bind_agent_pubkey` took a SELF-ASSERTED key, so anyone
// holding the admin role could bind a key they controlled to another agent's
// id and mint `agent_attested` writes as that agent. This module carries the
// domain-separated challenge transcript, the bounded partitioned challenge
// store, and — the actual control — the `PossessionProof` witness type that
// makes an unproven bind unrepresentable at the storage funnel.
pub mod pubkey_bind;

// v1.0.0 #3124 — the ONE cross-backend definition of an unstamped
// (legacy-unowned) row and the `AI_MEMORY_UNSTAMPED_MUTATION` posture knob
// governing caller-scoped mutations of such rows.
pub mod owner_stamp;

// #8771 / #8772 / #8774 / #8775 — the ONE owner gate for mutations of stored
// non-memory objects (skill lineages, routines, agent roster entries).
pub mod node_id;
pub mod object_owner;

/// Environment variable override for `agent_id` (used by CLI via clap's
/// `env = "AI_MEMORY_AGENT_ID"`; read directly for MCP fallback).
pub(crate) const ENV_AGENT_ID: &str = "AI_MEMORY_AGENT_ID";

/// v1.0.0 #3523 — the ONE read of [`ENV_AGENT_ID`] on the caller-resolution
/// path, and the only place the test-only injection seam is consulted.
///
/// Mirrors `std::env::var`'s signature exactly (including the
/// `NotPresent` / `NotUnicode` split [`resolve_mcp_read_visibility_caller`]
/// fails closed on) so the three resolvers below are byte-for-byte the
/// functions they were, with one call swapped.
///
/// # Production builds
///
/// Under `cargo build --release` (default features) the `cfg` block below
/// does not exist, so this function compiles to exactly
/// `std::env::var(ENV_AGENT_ID)`. The seam is STRUCTURAL, not a runtime
/// flag: there is no branch to mis-set, no environment variable that arms
/// it, and no symbol to call.
fn agent_id_env() -> Result<String, std::env::VarError> {
    // The `#[cfg]` sits on a BLOCK statement rather than directly on the `if`:
    // an attribute on a bare expression-statement is still unstable
    // (`stmt_expr_attributes`), while a block statement takes one on stable.
    // Under a release build the whole block is stripped before type-checking.
    #[cfg(any(test, feature = "test-support"))]
    {
        if let Some(override_value) = test_agent_id::current_override() {
            return override_value.ok_or(std::env::VarError::NotPresent);
        }
    }
    std::env::var(ENV_AGENT_ID)
}

/// v1.0.0 #3523 — TEST-ONLY injection seam for the caller principal.
///
/// # The problem this replaces
///
/// `src/**/*.rs` compiles into ONE `cargo test --lib` binary whose `#[test]`
/// functions run in PARALLEL THREADS, and until #3523 the ONLY way a test
/// could influence [`resolve_agent_id`] / [`resolve_read_visibility_caller`]
/// was to write `AI_MEMORY_AGENT_ID` into the PROCESS environment. That
/// write is (a) unsound under concurrency (rust-1.98 UNSAFE-01/03) and
/// (b) globally VISIBLE — for as long as it is installed, every
/// concurrently-running reader in the binary resolves the foreign principal.
/// That is the #3475 / #3517 flake class, and serializing the mutators does
/// not fix it because the victims are READERS that take no lock.
///
/// # Why a THREAD-LOCAL is the fix, not merely a nicer API
///
/// The override lives in a `thread_local!`, so an installed value is
/// invisible to every other test thread BY CONSTRUCTION. There is no lock to
/// take, no window to interleave with, and no way for one test to steer
/// another — the property the process environment cannot provide at any
/// price. A test that uses this seam needs no serialization at all.
///
/// # Bounds (documented, not worked around)
///
/// The override does NOT cross a thread boundary: a value installed on the
/// test thread is not seen inside `std::thread::spawn`,
/// `tokio::task::spawn_blocking`, or a multi-thread runtime's worker. That
/// is the same property that makes it safe, so a test whose handler runs on
/// another thread must pass an EXPLICIT caller (as
/// `tests/detect_contradiction_3387.rs` does) rather than reach for this.
///
/// # Security
///
/// The whole module is `cfg(any(test, feature = "test-support"))`. It is
/// absent from `cargo build --release` — the shipped binary contains neither
/// the thread-local nor the setter, so there is nothing to reach. In a
/// `cargo test` build (where `Cargo.toml`'s self dev-dependency unifies
/// `test-support` into the whole graph, including the `ai-memory` BIN — the
/// #3516 lesson) the module IS compiled, and its safety then rests on two
/// properties: the override defaults to `None`, so an unarmed process
/// behaves byte-identically to one without the seam; and it can only be
/// armed by calling [`AgentIdOverride::set`] / [`AgentIdOverride::unset`],
/// which NO production path does.
/// `tests/agent_id_seam_structural_3523.rs` asserts both — the `cfg` gate
/// and the absence of any production caller — by source walk, so neither
/// can erode silently.
#[cfg(any(test, feature = "test-support"))]
pub mod test_agent_id {
    use std::cell::RefCell;

    thread_local! {
        /// `None` = seam DISARMED (fall through to the real environment).
        /// `Some(None)` = resolve as if `AI_MEMORY_AGENT_ID` were ABSENT.
        /// `Some(Some(v))` = resolve as if it held `v`.
        static OVERRIDE: RefCell<Option<Option<String>>> = const { RefCell::new(None) };
    }

    /// The current thread's override, if the seam is armed on this thread.
    pub(super) fn current_override() -> Option<Option<String>> {
        OVERRIDE.with(|cell| cell.borrow().clone())
    }

    /// RAII fixture: install a caller principal for the CURRENT THREAD only,
    /// and restore the previous state on drop (including on unwind, so a
    /// panicking test cannot leak it into a later test on the same thread).
    ///
    /// Nested guards restore correctly because each captures the state it
    /// replaced.
    #[must_use = "the override is restored the moment this guard is dropped"]
    pub struct AgentIdOverride {
        prev: Option<Option<String>>,
    }

    impl AgentIdOverride {
        /// Resolve `value` as the caller principal on this thread.
        pub fn set(value: &str) -> Self {
            Self::install(Some(value.to_string()))
        }

        /// Resolve as if `AI_MEMORY_AGENT_ID` were ABSENT on this thread —
        /// the single-tenant trust-all read posture — regardless of what the
        /// real process environment holds.
        pub fn unset() -> Self {
            Self::install(None)
        }

        fn install(value: Option<String>) -> Self {
            let prev = OVERRIDE.with(|cell| cell.replace(Some(value)));
            Self { prev }
        }
    }

    impl Drop for AgentIdOverride {
        fn drop(&mut self) {
            let prev = self.prev.take();
            OVERRIDE.with(|cell| {
                *cell.borrow_mut() = prev;
            });
        }
    }
}

/// Environment variable opt-out for the hostname-revealing default (#198).
/// When truthy (`1`, `true`, `yes`, `on`), the `host:<hostname>:pid-...`
/// fallback is skipped and `anonymous:pid-...` is used instead.
/// `pub` since #1558 so the daemon bootstrap (which maps the config
/// flag onto this env var) shares the spelling.
/// `AppConfig::effective_anonymize_default()` mirrors the same semantics
/// from the config file, and CLI startup maps config → this env var so
/// the downstream resolution stays env-only.
pub const ENV_ANONYMIZE: &str = "AI_MEMORY_ANONYMIZE";

/// Process-private fallback for `[identity].anonymize_default = true` when
/// [`crate::effective_policy::EffectivePolicy`] is not installed (#10749).
static CONFIG_ANONYMIZE_DEFAULT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Seed the process-private `anonymize_default` fallback without mutating the
/// process environment (#10749).
pub(crate) fn set_config_anonymize_default(enabled: bool) {
    CONFIG_ANONYMIZE_DEFAULT.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Returns true when the hostname-revealing default should be suppressed.
#[must_use]
pub fn anonymize_default_enabled() -> bool {
    if let Some(enabled) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.anonymize_default)
    {
        return enabled;
    }
    if let Ok(v) = std::env::var(ENV_ANONYMIZE) {
        return matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
    }
    CONFIG_ANONYMIZE_DEFAULT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Returns a stable-for-this-process discriminator of the form
/// `pid-<pid>-<uuid8>`. Backs the **ephemeral / non-attributable**
/// principals only: the `anonymous:` fallback (step 5) and the anonymous
/// HTTP request id. Since #1720 B1 the durable owner stamps (steps 3 + 4)
/// no longer use it — they are intentionally pid-free so they survive a
/// process restart (see the module-level "Op-0 posture" docs). Per-process
/// uniqueness for attributable identities is the operator's job via an
/// explicit `AI_MEMORY_AGENT_ID`, not this discriminator.
pub fn process_discriminator() -> &'static str {
    static DISCRIMINATOR: OnceLock<String> = OnceLock::new();
    DISCRIMINATOR.get_or_init(|| {
        let pid = std::process::id();
        let hex8 = random_hex8();
        format!("pid-{pid}-{hex8}")
    })
}

/// Returns the machine hostname (OS-reported) or `None` when unavailable.
/// Errors or empty hostnames collapse to `None`.
fn hostname_opt() -> Option<String> {
    let os = gethostname::gethostname();
    let s = os.to_string_lossy().to_string();
    let s = s.trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

/// 8 lowercase hex characters derived from a fresh `UUIDv4`.
fn random_hex8() -> String {
    let id = uuid::Uuid::new_v4();
    let simple = id.simple().to_string(); // 32 hex chars, no hyphens
    simple[..8].to_string()
}

/// Sanitize a string for embedding into an `agent_id`.
///
/// Replaces any character not in the allowlist with `-` and collapses runs.
/// This lets us fold arbitrary client names or hostnames (which may contain
/// dots, spaces, etc.) into valid `agent_id` components without rejecting them.
fn sanitize_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_dash = false;
    for c in input.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    // Trim leading/trailing dashes
    out.trim_matches('-').to_string()
}

/// Resolve `agent_id` for CLI and MCP paths.
///
/// See module docs for precedence. Returned id is always valid per
/// [`validate::validate_agent_id`].
pub fn resolve_agent_id(explicit: Option<&str>, mcp_client: Option<&str>) -> Result<String> {
    // 1. Explicit caller value (already env-merged by clap for CLI)
    if let Some(id) = explicit
        && !id.is_empty()
    {
        validate::validate_agent_id(id)?;
        return Ok(id.to_string());
    }

    // 2. AI_MEMORY_AGENT_ID env var (for MCP path; CLI clap merges this already,
    //    but MCP callers that don't pass it explicitly need this fallback).
    //
    //    Uses [`validate::validate_agent_id_shape`] (shape-only) rather than
    //    [`validate::validate_agent_id`] (wire-strict, also rejects
    //    [`validate::RESERVED_AGENT_IDS`]) because the env-var path is an
    //    internal-bootstrap surface: the daemon's own self-signing keypair
    //    label (`DAEMON_KEYPAIR_LABEL` = "daemon" at
    //    `src/daemon_runtime.rs`) legitimately resolves through this path
    //    when the operator (or `entrypoint.plan-c.sh` pre-#1231) injects
    //    `AI_MEMORY_AGENT_ID=daemon` for daemon-process startup. Wire-side
    //    callers (HTTP body `agent_id`, MCP `agent_id` tool param) still
    //    flow through the strict `validate_agent_id` at their own ingress
    //    boundary — the env-var carve-out does not loosen the wire posture.
    //    Closes #1234 (RCA: this site was missed when #977 introduced
    //    RESERVED_AGENT_IDS + the shape/wire split).
    if let Ok(v) = agent_id_env()
        && !v.is_empty()
    {
        validate::validate_agent_id_shape(&v)?;
        return Ok(v);
    }

    // 3. MCP clientInfo-synthesized id (only when the MCP server captured it).
    //    DURABLE: omits the live pid so the same client on the same host
    //    resolves to the SAME owner id across process restarts (#1720 B1 —
    //    a pid-suffixed stamp orphans the owner's own private rows the
    //    moment enforced-multi-agent reads are enabled). Per-agent isolation
    //    is via an explicit `AI_MEMORY_AGENT_ID` (step 2), not the pid.
    if let Some(client) = mcp_client
        && !client.is_empty()
    {
        let client_s = sanitize_component(client);
        let host_s =
            hostname_opt().map_or_else(|| "unknown".to_string(), |h| sanitize_component(&h));
        let id = format!("ai:{client_s}@{host_s}");
        if validate::validate_agent_id(&id).is_ok() {
            return Ok(id);
        }
        // Fall through to host: default if the synthesized id is somehow invalid
    }

    // 4. host:<hostname> — durable host-scoped default, unless operator opted
    //    out (#198). DURABLE: omits the pid/uuid discriminator (#1720 B1) for
    //    the same reason as step 3 — stability across restarts so an opt-in to
    //    enforced reads doesn't lock the operator out of pre-existing rows.
    if !anonymize_default_enabled()
        && let Some(host) = hostname_opt()
    {
        let host_s = sanitize_component(&host);
        if !host_s.is_empty() {
            let id = format!("host:{host_s}");
            if validate::validate_agent_id(&id).is_ok() {
                return Ok(id);
            }
        }
    }

    // 5. anonymous:<discriminator>
    let discriminator = process_discriminator();
    let id = format!("anonymous:{discriminator}");
    validate::validate_agent_id(&id)?;
    Ok(id)
}

/// v0.7.0 #1468/#1469 — resolve the visibility *caller* for MCP read
/// paths (`memory_session_start` / `memory_list` / `memory_search` /
/// `memory_recall`).
///
/// Returns ONLY the stable `AI_MEMORY_AGENT_ID` env override — the exact
/// same step-2 value the write ladder in [`resolve_agent_id`] stamps into
/// `metadata.agent_id` — or `None`.
///
/// This deliberately does NOT fall through to the clientInfo/host
/// synthesized ids (steps 3-5). Those embed the live `pid`, so a caller
/// id minted this process can NEVER equal the owner stamped by a *prior*
/// process. Threading such an id as the read-path caller both (a) hides an
/// env-pinned agent's own `scope=private` rows on a fresh-process resume
/// (#1469) and (b) fails to scope a multi-agent deployment that relies on
/// the env override for stable identity (#1468). Returning `None` when the
/// env is unset preserves the single-tenant "trust the local caller"
/// read posture: the handler skips the ownership post-filter entirely.
#[must_use]
pub fn resolve_read_visibility_caller() -> Option<String> {
    let v = agent_id_env().ok()?;
    if v.is_empty() {
        return None;
    }
    // Match the write path's shape gate so the caller string is identical
    // to the owner the store stamped via the same env var. A
    // shape-invalid env value never became an owner, so it can never be a
    // legitimate caller — drop to None (trust-all) rather than filter
    // against a value nothing is owned by.
    validate::validate_agent_id_shape(&v).ok()?;
    Some(v)
}

/// #3356 — resolve the MCP read caller without collapsing a configured but
/// unusable process identity into the unset/single-tenant posture.
///
/// `AI_MEMORY_AGENT_ID` being absent is a legitimate `None`. An empty,
/// non-Unicode, or shape-invalid value is operator configuration, not absence,
/// and must fail closed before MCP serves requests.
///
/// # Errors
/// Returns an error when `AI_MEMORY_AGENT_ID` is present but cannot be used as
/// a stable agent identity.
pub fn resolve_mcp_read_visibility_caller() -> Result<Option<String>> {
    let value = match agent_id_env() {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("AI_MEMORY_AGENT_ID is not valid Unicode")
        }
    };
    if value.is_empty() {
        anyhow::bail!("AI_MEMORY_AGENT_ID must not be empty");
    }
    validate::validate_agent_id_shape(&value)
        .map_err(|error| anyhow::anyhow!("AI_MEMORY_AGENT_ID is invalid: {error}"))?;
    Ok(Some(value))
}

/// #3171 — resolve the SUBJECT of a governance / permission / quota /
/// ownership decision from a SELF-ASSERTED wire `agent_id`, BOUND to the
/// enforced-read caller whenever the multi-tenant posture is engaged.
///
/// [`resolve_agent_id`] gives the EXPLICIT argument precedence (step 1) over
/// the `AI_MEMORY_AGENT_ID` env identity (step 2). That is correct for an
/// operator-as-actor ATTRIBUTION field, and wrong for an authz SUBJECT: a
/// handler that feeds a wire `params.agent_id` into
/// `Permissions::evaluate` / `enforce_governance` / a capability-token
/// binding / a quota key lets the caller CHOOSE the principal its own request
/// is judged as. The #3171 audit found that shape on fourteen tools, where the
/// ownership predicate is keyed on the ENV caller but the governance subject is
/// keyed on the WIRE value — two controls that can never agree by construction:
/// `memory_promote`, `memory_kg_invalidate`, `memory_archive_purge`,
/// `memory_pending_approve`, `memory_pending_reject`, `memory_delete`,
/// `memory_update`, `memory_store` (local and forward-to-HTTP),
/// `memory_consolidate`, `memory_link`, `memory_atomise`, `memory_reflect`,
/// `memory_offload` and `memory_deref`. The namespace-standard pair applies the
/// same rule inline (`resolve_namespace_standard_caller`), because its
/// single-operator fallback must degrade to a sentinel rather than error.
///
/// #3363 extended the SAME control to the eight tools the audit missed —
/// `memory_agent_register` (`caller_agent_id`), `memory_skill_retire`,
/// `memory_skill_delete`, `memory_skill_get`, `memory_skill_promote_from_reflection`,
/// `memory_check_agent_action`, `memory_action_create` and `memory_routine_create`
/// (the last three via [`crate::coordination_guard::resolve_actor`]). Those
/// handlers stamped the wire value into the forensic audit chain / the
/// `retired_by` + `purged_by` provenance columns / the `signed_events`
/// `SKILL_INVOKED` actor / the coordination quota key, so `AI_MEMORY_AGENT_ID=`
/// `ai:realcaller` plus `agent_id: "ai:forged"` on the wire wrote a FORGED
/// principal into durable evidence. They now bind here and refuse, and the
/// pre-#3363 `unwrap_or_else(|_| ANONYMOUS_INVALID)` swallow is gone: a
/// resolution failure REFUSES the call instead of silently re-attributing it.
///
/// Semantics (the shipped `handle_inbox` #1557 / `handle_replay` #1571
/// pattern, generalised):
/// - **Multi-tenant posture** ([`resolve_read_visibility_caller`] is `Some`):
///   the subject IS the caller. A wire `agent_id` that disagrees is REFUSED
///   rather than honoured.
/// - **Single-operator default** (env unset): unchanged — the legacy
///   [`resolve_agent_id`] ladder runs, so zero-config deployments are
///   byte-identical.
///
/// `op` names the operation in the refusal (e.g. `"promote"`).
///
/// #3363 — the wire value is ALWAYS run through the wire-strict
/// [`validate::validate_agent_id`] first, whatever the posture. Pre-#3363 a
/// present-but-malformed principal (`"../../etc"`, a `RESERVED_AGENT_IDS`
/// sentinel that happened to equal the env caller) only met a validator on the
/// single-operator fallback branch, so under the multi-tenant posture a
/// shape-invalid value could reach the comparison unchecked. Validating at the
/// top makes the "every WIRE entry point MUST call `validate_agent_id`"
/// contract (see that function's docs) structural for every caller of this
/// helper rather than a per-handler habit.
///
/// # Errors
/// A wire-`agent_id` validation failure, a mismatch refusal, or the
/// [`resolve_agent_id`] resolution error.
pub fn resolve_governance_subject(
    explicit: Option<&str>,
    mcp_client: Option<&str>,
    op: &str,
) -> Result<String> {
    let requested = explicit.filter(|s| !s.is_empty());
    if let Some(requested) = requested {
        validate::validate_agent_id(requested)?;
    }
    if let Some(caller) = resolve_read_visibility_caller() {
        if let Some(requested) = requested
            && requested != caller
        {
            anyhow::bail!(
                "agent_id mismatch: caller '{caller}' may only {op} as itself \
                 (requested '{requested}')"
            );
        }
        return Ok(caller);
    }
    resolve_agent_id(explicit, mcp_client)
}

/// #1772 — crate-wide, test-only process serialization guard for any test
/// that mutates `AI_MEMORY_AGENT_ID` (`ENV_AGENT_ID`). `cargo test` runs
/// test fns in parallel, so a `set_var`/`remove_var` in one test can leak
/// into a sibling that resolves the same var mid-run (e.g. an owner-scoped
/// `memory_forget` test setting the var while an env-unset count assertion
/// reads it). The pre-existing per-module `agent_id_env_lock` helpers
/// (delete.rs/promote.rs) only serialize WITHIN one module; this single
/// shared `OnceLock<Mutex>` serializes ACROSS modules so the owner-scoped
/// forget tests (`src/mcp/tools/forget.rs`) and the env-sensitive forget
/// count tests (`src/mcp/mod.rs`) can never observe each other's mutation.
/// Acquire it before any env mutation OR any env-sensitive assertion.
#[cfg(test)]
#[must_use]
pub(crate) fn agent_id_env_test_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::{Mutex, OnceLock};
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// #1874 — RAII fixture for lib tests that DEPEND on `AI_MEMORY_AGENT_ID`
/// being UNSET (the single-operator trust-all default that skips the
/// #1786 owner gates, e.g. the `mcp::link` supersedes/invalidation-walk
/// tests). Such a test previously ran lock-free, so a sibling test
/// setting the var process-wide (`promote.rs`/`delete.rs`/`forget.rs`
/// owner-gate tests) could leak `ai:alice`/`ai:bob` into its
/// `resolve_read_visibility_caller()` window → spurious
/// "caller does not own this memory" refusals.
///
/// Acquires the crate-wide [`agent_id_env_test_lock`] for its lifetime
/// (serialising against every well-behaved mutator), REMOVES any value —
/// including one leaked by a mutator that panicked before its manual
/// restore — and restores the pre-guard state on drop. Same RAII
/// discipline as the #1853 HMAC fix (`tests/cov_ga2_r4_handlers.rs`).
#[cfg(test)]
pub(crate) struct AgentIdEnvUnsetGuard {
    prev: Option<std::ffi::OsString>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
#[must_use]
pub(crate) fn agent_id_env_unset_guard() -> AgentIdEnvUnsetGuard {
    let lock = agent_id_env_test_lock();
    let prev = std::env::var_os(ENV_AGENT_ID);
    // SAFETY: process-global env mutation serialized on the crate-wide
    // test lock; every mutator of this var acquires the same lock.
    unsafe { std::env::remove_var(ENV_AGENT_ID) };
    AgentIdEnvUnsetGuard { prev, _lock: lock }
}

#[cfg(test)]
impl Drop for AgentIdEnvUnsetGuard {
    fn drop(&mut self) {
        match self.prev.take() {
            // SAFETY: still holding the crate-wide test lock (`_lock`
            // outlives this restore within the same struct drop).
            Some(v) => unsafe { std::env::set_var(ENV_AGENT_ID, v) },
            None => unsafe { std::env::remove_var(ENV_AGENT_ID) },
        }
    }
}

/// v1.0.0 #3383 — the operator-configured admin allowlist, seeded ONCE at
/// process boot for the surfaces that have no `AppState` to read it from
/// (MCP stdio, CLI).
///
/// The HTTP surface resolves the same allowlist into
/// `AppState.admin_agent_ids` at daemon boot and gates on it via
/// [`crate::handlers::admin_role::is_admin_caller`]. MCP stdio has no
/// `AppState`, which is precisely why `memory_archive_purge`'s `as_admin`
/// escalation was never checked against anything (#3383): the parameter was
/// self-asserted, so a non-admin got `owner_scope: "admin"` and destroyed
/// every tenant's archive.
static ADMIN_AGENT_IDS: OnceLock<Vec<String>> = OnceLock::new();

/// v1.0.0 #3383 — seed the process-wide admin allowlist from the resolved
/// operator configuration. Called once at MCP-server boot; later calls are
/// no-ops (the allowlist is a boot decision, never a per-request flip, so a
/// running process cannot have its admin set widened underneath it).
pub fn set_admin_agent_ids(ids: Vec<String>) {
    if ADMIN_AGENT_IDS.set(ids).is_err() {
        tracing::debug!("admin allowlist already seeded; ignoring re-seed (#3383)");
    }
}

/// v1.0.0 #3383 — the resolved admin allowlist for this process.
///
/// Returns the boot-seeded list when [`set_admin_agent_ids`] ran, else falls
/// back to the env-only resolution (`AI_MEMORY_ADMIN_AGENT_IDS`) so a CLI or
/// test process that never booted an MCP server still honours the operator's
/// environment. Empty in both cases when nothing is configured — which is the
/// SECURE default: no caller is an admin (the post-#946 posture).
#[must_use]
pub fn admin_agent_ids() -> Vec<String> {
    if let Some(ids) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.admin_agent_ids.to_vec())
    {
        return ids;
    }
    match ADMIN_AGENT_IDS.get() {
        Some(ids) => ids.clone(),
        None => crate::config::admin_ids::resolve_admin_agent_ids(None),
    }
}

/// v1.0.0 #3383 — the PURE admin predicate: `true` iff `caller` appears
/// verbatim in `allowlist`.
///
/// Fail-closed by construction:
/// * an EMPTY allowlist admits nobody (operators must opt callers in via
///   `[admin] agent_ids = [...]` or `AI_MEMORY_ADMIN_AGENT_IDS`);
/// * the privileged / anonymous sentinels
///   ([`crate::validate::RESERVED_AGENT_IDS`], and any `anonymous:` id) can
///   NEVER be admin, even if an allowlist entry names one — a caller that
///   failed identity resolution must not be escalated by that failure;
/// * there is no `*` wildcard (removed in #980; the resolver drops the entry).
///
/// Matching is verbatim, mirroring
/// [`crate::handlers::admin_role::is_admin_caller`] — no glob, no prefix.
#[must_use]
pub fn is_admin_agent_in(caller: &str, allowlist: &[String]) -> bool {
    if validate::validate_agent_id_shape(caller).is_err()
        || caller.starts_with("anonymous:")
        || validate::RESERVED_AGENT_IDS.contains(&caller)
    {
        return false;
    }
    allowlist.iter().any(|id| id == caller)
}

/// v1.0.0 #3383 — `true` iff `caller` is an operator-configured admin for this
/// process. Thin binding of [`is_admin_agent_in`] to [`admin_agent_ids`].
#[must_use]
pub fn is_admin_agent(caller: &str) -> bool {
    is_admin_agent_in(caller, &admin_agent_ids())
}

/// #1720 B3 — env flag that turns a detected boot-time owner-lockout into a
/// hard REFUSAL instead of a WARN. Truthy (`1`/`true`/`yes`/`on`) makes
/// [`enforce_owner_lockout_guard`] return an error (aborting MCP boot) when
/// `AI_MEMORY_AGENT_ID` is set but pre-existing private rows are owned by a
/// different / pid-suffixed / unowned id. Default (unset) = WARN-only.
pub const ENV_REQUIRE_OWNED_ROWS: &str = "AI_MEMORY_REQUIRE_OWNED_ROWS";

/// Returns true when [`ENV_REQUIRE_OWNED_ROWS`] is truthy.
#[must_use]
pub fn require_owned_rows_enabled() -> bool {
    if let Some(enabled) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.require_owned_rows)
    {
        return enabled;
    }
    let Ok(v) = std::env::var(ENV_REQUIRE_OWNED_ROWS) else {
        return false;
    };
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// #1720 B3 — boot-time operator self-lockout guard.
///
/// The lockout trap: an operator sets `AI_MEMORY_AGENT_ID` (so read-path
/// ownership filtering scopes private rows to that caller) on a database
/// whose pre-existing `scope=private` rows were stamped with a DIFFERENT id
/// — e.g. a legacy pid-suffixed owner from before #1720 B1, or another
/// agent's id, or no owner at all. Under enforcement those rows are
/// invisible to the new caller: the operator is locked out of their own
/// memories without any signal.
///
/// This guard runs once at MCP boot (the primary interactive NHI surface,
/// and the only one that honors `AI_MEMORY_AGENT_ID` for reads — the HTTP
/// daemon is multi-tenant and ignores the env id). When the env caller is
/// unset it is a no-op (trust-all; no lockout is possible). Otherwise it
/// runs a single indexed COUNT
/// ([`crate::storage::count_private_rows_hidden_from`]); a non-zero result
/// emits a loud stderr WARN naming `ai-memory reown` as the fix. If
/// [`require_owned_rows_enabled`] is set, the same condition is a hard
/// refusal (returns `Err`) so a strict operator cannot silently boot into a
/// locked-out state.
///
/// Filtering itself is NOT changed here — this is purely an advisory probe
/// over the rows the existing predicate would hide.
///
/// # Errors
///
/// Returns an error only when a lockout is detected AND
/// [`require_owned_rows_enabled`] is true (refuse-on-lockout posture), or
/// when the underlying COUNT query fails.
pub fn enforce_owner_lockout_guard(conn: &rusqlite::Connection) -> Result<()> {
    let Some(caller) = resolve_read_visibility_caller() else {
        return Ok(());
    };
    let (hidden, sample) = crate::storage::count_private_rows_hidden_from(conn, &caller)?;
    if hidden == 0 {
        return Ok(());
    }
    let owned_by = sample.map_or_else(
        || "(unowned rows)".to_string(),
        |s| format!("e.g. owned by `{s}`"),
    );
    let detail = format!(
        "AI_MEMORY_AGENT_ID is set to `{caller}`, but {hidden} private \
         row(s) in this database are NOT owned by it ({owned_by}). With \
         read-path ownership filtering those rows are HIDDEN from `{caller}` \
         — the operator self-lockout trap (#1720). Re-own them first:\n    \
         ai-memory reown --namespace <ns> --to {caller} --take-owned --yes\n  \
         (the bare command adopts only rows with NO owner, #3694; --dry-run \
         to preview what would move and from whom)."
    );
    if require_owned_rows_enabled() {
        anyhow::bail!(
            "ai-memory: refusing to start ({} set) — {detail}",
            ENV_REQUIRE_OWNED_ROWS
        );
    }
    eprintln!("ai-memory: WARN (#1720 B3 owner-lockout) — {detail}");
    Ok(())
}

/// Resolve `agent_id` for a single HTTP request.
///
/// `body` is the (optional) `agent_id` field from `CreateMemory`;
/// `header` is the value of the `X-Agent-Id` request header. If neither
/// is present a per-request `anonymous:req-<uuid8>` id is synthesized
/// and a `WARN` is logged so operators notice unauthenticated writes.
///
/// # SECURITY (v0.7.0 — header-first; body must match)
///
/// This primitive is **safe by default**: the request header
/// `X-Agent-Id` is the AUTHORITATIVE identity slot, and any body-side
/// `agent_id` is a REFINEMENT that MUST agree with the header. The
/// body slot is caller-controlled — historically it had PRECEDENCE
/// over the header, which was the cross-tenant spoof vector closed by
/// the v0.7.0 #874/#901/#905-#910 issue series (#874 unsubscribe +
/// list_subscriptions, #901 notify + subscribe + get_inbox, #905
/// power_consolidation, #907 create_memory, #909 quota_status, #910
/// list_memories + kg_query visibility filter). Those per-handler
/// patches each had to pass `body: None` as a workaround because the
/// primitive itself trusted body-first. This fn now closes the
/// underlying primitive so ANY future caller is structurally safe
/// regardless of what they pass for `body`.
///
/// Resolution rules:
///
/// 1. The header is resolved first (or the per-request anonymous
///    fallback is synthesized when no header is present).
/// 2. If `body` is `Some(non-empty)` it is validated and compared
///    against the header-resolved id. A MISMATCH returns an error
///    tagged `agent_id_body_header_mismatch` so handlers can map it
///    to `403 Forbidden`. An empty `body` is treated as "no claim"
///    (same as `None`).
/// 3. Validation errors on either side surface unchanged.
///
/// New callers SHOULD pass `body: None` and rely on header-only
/// authentication; the body-refinement slot is preserved only for
/// the existing federation receiver path (where the body carries an
/// envelope-attributed identity, gated by
/// `AI_MEMORY_FED_TRUST_BODY_AGENT_ID`) and for backwards-compatible
/// callers that want defense-in-depth checks at this layer.
/// Synthesize the per-request anonymous HTTP principal —
/// `anonymous:req-<uuid8>`. The ONE synthesis path for every HTTP
/// fallback site (#1560: before this helper, eight handler sites
/// drifted to a full 36-char uuid suffix while the documented contract
/// and this module's resolver used uuid8).
pub fn anonymous_request_id() -> String {
    format!("{}{}", sentinels::ANONYMOUS_REQ_PREFIX, random_hex8())
}

/// #3775 — the ONE predicate for "this HTTP principal was minted by
/// [`anonymous_request_id`], not asserted by the caller". A per-request
/// anonymous id is fresh on every request, so it can never be the durable
/// OWNER of anything that a later request must be able to find again;
/// every write that stores the caller as an owner (webhook subscriptions,
/// #3775) refuses through this predicate, and every read of the same
/// question (`identity::authority::Authority::is_anonymous`) delegates to
/// it, so create and delete cannot disagree about what "anonymous" means.
#[must_use]
pub fn is_anonymous_request_id(id: &str) -> bool {
    id.starts_with(sentinels::ANONYMOUS_REQ_PREFIX)
}

pub fn resolve_http_agent_id(body: Option<&str>, header: Option<&str>) -> Result<String> {
    // 1. Header is authoritative — resolve it first (validate if
    //    present; synthesize anonymous fallback otherwise).
    let resolved = if let Some(id) = header
        && !id.is_empty()
    {
        validate::validate_agent_id(id)?;
        id.to_string()
    } else {
        let anon = anonymous_request_id();
        tracing::warn!(
            "HTTP memory write without agent_id body field or X-Agent-Id header; assigned {anon}"
        );
        validate::validate_agent_id(&anon)?;
        anon
    };

    // 2. Body, when non-empty, is a refinement that MUST match the
    //    authoritative header-resolved id. Validate the body shape
    //    first so a malformed claim surfaces as a 400 rather than a
    //    403 mismatch (the validation error is the more informative
    //    diagnostic).
    if let Some(claim) = body
        && !claim.is_empty()
    {
        validate::validate_agent_id(claim)?;
        if claim != resolved {
            anyhow::bail!(
                "agent_id_body_header_mismatch: body-supplied agent_id {claim:?} disagrees \
                 with authenticated header-resolved id {resolved:?}"
            );
        }
    }

    Ok(resolved)
}

/// Preserve `existing.agent_id` through update/dedup.
///
/// Returns a `serde_json::Value` equal to `incoming` with one override:
/// if `existing` carries `metadata.agent_id`, that value is copied into the
/// result (`agent_id` is provenance — immutable after first write).
pub fn preserve_agent_id(
    existing: &serde_json::Value,
    incoming: &serde_json::Value,
) -> serde_json::Value {
    let mut merged = if incoming.is_object() {
        incoming.clone()
    } else {
        serde_json::Value::Object(serde_json::Map::new())
    };
    if let (Some(existing_id), Some(obj)) =
        (existing.get("agent_id").cloned(), merged.as_object_mut())
    {
        obj.insert("agent_id".to_string(), existing_id);
    }
    merged
}

/// #1784 — immutable provenance metadata keys preserved across an
/// update / dedup metadata whole-object overwrite (existing-wins).
/// `agent_id` is the author (immutable after first write);
/// `derived_from` + `consolidated_from_agents` are consolidation
/// provenance — the set of source memories a `consolidate` merged and
/// their original authors. A whole-object metadata replace (e.g. a
/// re-consolidation or a `memory_update` that doesn't re-supply these
/// keys) would otherwise silently drop them — the #1784 defect, since
/// the sources are hard-deleted and the pointer cannot be reconstructed.
pub const IMMUTABLE_PROVENANCE_KEYS: [&str; 3] = [
    "agent_id",
    crate::models::MemoryLinkRelation::DerivedFrom.as_str(),
    crate::META_KEY_CONSOLIDATED_FROM_AGENTS,
];

/// v0.9.0 §25.3 S1 (D3-012, #1870) — metadata key carrying the
/// normalized model family that produced a memory/reflection.
pub const META_KEY_MODEL_FAMILY: &str = "model_family";
/// v0.9.0 §25.3 S1 — metadata key carrying the ATTESTATION LEVEL of
/// [`META_KEY_MODEL_FAMILY`]: `"loader_observed"` (stamped by the
/// substrate at generation time) vs `"claimed"` (caller-supplied,
/// untrusted). Absent ⇒ claimed.
pub const META_KEY_MODEL_FAMILY_ATTEST: &str = "model_family_attest";
/// Attest level stamped by the substrate at the LLM-client boundary.
pub const ATTEST_MODEL_LOADER_OBSERVED: &str = "loader_observed";
/// Attest level for caller-supplied / downgraded family stamps.
pub const ATTEST_MODEL_CLAIMED: &str = "claimed";

/// v0.9.0 §25.3 S1 (D3-012, #1870) — fail-safe metadata mutation guard.
/// When a CALLER mutates a memory's metadata (e.g. via `memory_update`),
/// any `model_family_attest = "loader_observed"` stamp MUST be
/// downgraded to `"claimed"`: only the substrate loader may assert
/// `loader_observed`, so a caller who rewrites metadata cannot preserve
/// (or forge) a loader attestation. This is the strip/downgrade idiom
/// (amendment 3) — the fail-SAFE direction (attestation is only ever
/// LOST across a caller mutation, never gained). Operates in place on
/// the already-merged metadata object.
pub fn downgrade_loader_attest_on_caller_mutation(merged: &mut serde_json::Value) {
    let Some(obj) = merged.as_object_mut() else {
        return;
    };
    if obj
        .get(META_KEY_MODEL_FAMILY_ATTEST)
        .and_then(serde_json::Value::as_str)
        == Some(ATTEST_MODEL_LOADER_OBSERVED)
    {
        obj.insert(
            META_KEY_MODEL_FAMILY_ATTEST.to_string(),
            serde_json::Value::String(ATTEST_MODEL_CLAIMED.to_string()),
        );
    }
}

/// Preserve the immutable provenance keys ([`IMMUTABLE_PROVENANCE_KEYS`])
/// from `existing` through an update/dedup metadata overwrite. Returns
/// `incoming` with each provenance key that `existing` carries copied
/// over it (existing-wins) — the superset of the historical
/// [`preserve_agent_id`] behavior, extended for #1784 consolidation
/// provenance.
#[must_use]
pub fn preserve_provenance_keys(
    existing: &serde_json::Value,
    incoming: &serde_json::Value,
) -> serde_json::Value {
    let mut merged = if incoming.is_object() {
        incoming.clone()
    } else {
        serde_json::Value::Object(serde_json::Map::new())
    };
    let Some(obj) = merged.as_object_mut() else {
        return merged;
    };
    for key in IMMUTABLE_PROVENANCE_KEYS {
        if let Some(existing_val) = existing.get(key).cloned() {
            obj.insert(key.to_string(), existing_val);
        }
    }
    // #8443 (arXiv 2610.38209): `content_principal` is server-stamped, never
    // caller-owned. The existing row's value wins; a value only the incoming
    // blob carries is dropped, so a merge, update or dedup re-store can
    // neither launder a foreign row into owner content nor forge a label.
    match existing.get(crate::role_grounding::META_CONTENT_PRINCIPAL) {
        Some(existing_val) => {
            obj.insert(
                crate::role_grounding::META_CONTENT_PRINCIPAL.to_string(),
                existing_val.clone(),
            );
        }
        None => {
            obj.remove(crate::role_grounding::META_CONTENT_PRINCIPAL);
        }
    }
    merged
}

/// #3626 — [`preserve_provenance_keys`] for a MERGE ONTO AN EXISTING ROW
/// (the `memory_store` dedup update and the Form-1 synthesis merge /
/// supersede pool): the narrow 3-key immutable set (so a signed re-store may
/// still upgrade `claimed` → `agent_attested`, unlike the UPDATE funnel's
/// [`preserve_update_provenance_keys`]) PLUS the #3124 R3 missing-key rule —
/// an existing row that carries NO `metadata.agent_id` is not claimed by the
/// merging caller's id. Pre-#3626 only the UPDATE funnels applied that rule,
/// so a dedup / synthesis merge was a silent first-writer claim of a
/// legacy-unowned row (claiming stays `ai-memory reown`). The SQL upsert
/// arms apply the same rule in-statement
/// (`owner_stamp::sqlite_upsert_unstamped_owner_patch` /
/// `pg_upsert_unstamped_owner_drop`).
#[must_use]
pub fn preserve_provenance_keys_for_merge(
    existing: &serde_json::Value,
    incoming: &serde_json::Value,
) -> serde_json::Value {
    let mut merged = preserve_provenance_keys(existing, incoming);
    if owner_stamp::OwnerStamp::of(existing).is_unstamped()
        && let Some(obj) = merged.as_object_mut()
        && let Some(claimed) = obj.remove(crate::META_KEY_AGENT_ID)
    {
        tracing::warn!(
            target: owner_stamp::TRACE_TARGET,
            claimed = %claimed,
            "merge tried to stamp an owner onto an UNSTAMPED row; the caller-supplied \
             metadata.agent_id was dropped (claiming an unowned row is `ai-memory reown` only)"
        );
    }
    merged
}

/// Substrate-stamped attestation / federation-state provenance keys preserved
/// through an UPDATE-funnel metadata overwrite ON TOP OF
/// [`IMMUTABLE_PROVENANCE_KEYS`] (#3015).
///
/// A `memory_update --metadata` / `PUT /memories/{id}` metadata patch is a
/// whole-blob REPLACE; before #3015 it silently wiped an attested row's
/// `attest_level` (attestation census loss), `write_signature` (the row
/// became un-relayable as `agent_attested` under
/// `AI_MEMORY_FED_REQUIRE_WRITE_SIG=1`), `kind_provenance`, and
/// `version_vector` (federation LWW state) — with no refusal, no WARN.
///
/// Scoped to the UPDATE funnel ONLY. The store / dedup / synthesis paths
/// ([`preserve_provenance_keys`]) must let a FRESH re-store's attestation win
/// (a signed re-store upgrading `claimed`→`agent_attested`), so they keep the
/// narrower 3-key immutable set.
pub const UPDATE_PRESERVED_ATTESTATION_KEYS: [&str; 4] = [
    crate::models::field_names::ATTEST_LEVEL,
    crate::models::field_names::WRITE_SIGNATURE,
    crate::models::memory::METADATA_KIND_PROVENANCE_KEY,
    crate::models::field_names::VERSION_VECTOR,
];

/// [`preserve_provenance_keys`] extended for the UPDATE funnel: preserves the
/// [`IMMUTABLE_PROVENANCE_KEYS`] AND the substrate-stamped
/// [`UPDATE_PRESERVED_ATTESTATION_KEYS`] from `existing` through a metadata
/// overwrite (existing-wins), so an attested row keeps its attestation across
/// `memory_update` / `PUT /memories/{id}` (#3015).
///
/// v1.0.0 #3124 (R3) — an update can never WRITE an owner onto a row that has
/// none. `agent_id` is provenance (immutable after first write), and the
/// existing-wins copy above only protects a row that already carries the key:
/// on a row with NO `agent_id` key the caller's `metadata.agent_id` used to
/// win, so any caller that could mutate an unstamped row (the legacy
/// carve-out) could silently CLAIM it. The incoming `agent_id` is now dropped
/// (with a WARN) and the row stays unstamped; claiming is the operator-run
/// `ai-memory reown` path only. This holds in both
/// `AI_MEMORY_UNSTAMPED_MUTATION` postures — it closes the claim without
/// refusing the legacy writer's update.
#[must_use]
pub fn preserve_update_provenance_keys(
    existing: &serde_json::Value,
    incoming: &serde_json::Value,
) -> serde_json::Value {
    let mut merged = preserve_provenance_keys(existing, incoming);
    if let Some(obj) = merged.as_object_mut() {
        for key in UPDATE_PRESERVED_ATTESTATION_KEYS {
            if let Some(existing_val) = existing.get(key).cloned() {
                obj.insert(key.to_string(), existing_val);
            }
        }
        if existing.get(crate::META_KEY_AGENT_ID).is_none()
            && let Some(claimed) = obj.remove(crate::META_KEY_AGENT_ID)
        {
            tracing::warn!(
                target: owner_stamp::TRACE_TARGET,
                claimed = %claimed,
                "update tried to stamp an owner onto an UNSTAMPED row; the caller-supplied \
                 metadata.agent_id was dropped (claiming an unowned row is `ai-memory reown` only)"
            );
        }
    }
    merged
}

// #3356's `AgentIdEnvSetGuard` / `agent_id_env_set_guard` are GONE (#3475).
//
// They were the crate's only sanctioned way for a LIB test to INSTALL a value
// into the process-global `AI_MEMORY_AGENT_ID`, and the guard's crate-wide
// lock made that look safe. It is not: the lock serializes the MUTATORS, while
// the several hundred lib tests that merely RESOLVE identity never take it.
// `visibility::is_visible_by_fields` treats a row with no `metadata.scope` as
// `private` and therefore owner-keyed, so while such a guard was held EVERY
// concurrent reader in the same process stopped seeing rows carrying no
// `metadata.agent_id` — `mcp::tests::handle_get_*` failed nondeterministically
// on `Check (macos-fed,sqlite)` (#3475, CI run 33662095277).
//
// A test that genuinely needs a configured identity belongs in its OWN test
// binary (own process): `tests/mcp_agent_id_env_isolation_3475.rs`. Deleting
// the fixture rather than documenting it away is deliberate — the absent
// affordance is the control (ERRORS-09: make the illegal state
// unrepresentable). `scripts/check-test-env-lock.sh` arm (d) covers the raw
// `set_var("AI_MEMORY_AGENT_ID", ..)` spelling.
//
// [`agent_id_env_unset_guard`] STAYS: clearing the variable can never make a
// concurrent reader resolve a foreign identity, so it is the sanctioned way
// for an env-sensitive READER to pin the trust-all posture it asserts against.

#[cfg(test)]
mod tests {

    /// #8443 (arXiv 2610.38209) - `preserve_update_provenance_keys` alone:
    /// the existing row's `content_principal` wins, and a value only the
    /// incoming blob carries is dropped (never adopted, never forged).
    #[test]
    fn preserve_update_provenance_keys_pins_content_principal_8443() {
        let key = crate::role_grounding::META_CONTENT_PRINCIPAL;
        // Row with NO principal: an incoming-only forged value is dropped.
        let existing = serde_json::json!({"agent_id": "ai:owner"});
        let incoming = serde_json::json!({"agent_id": "ai:owner", key: "ai:forged"});
        let merged = super::preserve_update_provenance_keys(&existing, &incoming);
        assert!(merged.get(key).is_none(), "incoming-only principal kept");
        // Row WITH a principal: the stored value wins over a different claim.
        let existing = serde_json::json!({"agent_id": "ai:owner", key: "ai:author"});
        let incoming = serde_json::json!({"agent_id": "ai:owner", key: "ai:forged"});
        let merged = super::preserve_update_provenance_keys(&existing, &incoming);
        assert_eq!(merged.get(key).and_then(|v| v.as_str()), Some("ai:author"));
        // Row WITH a principal, incoming silent: the stored value is restored.
        let incoming = serde_json::json!({"agent_id": "ai:owner"});
        let merged = super::preserve_update_provenance_keys(&existing, &incoming);
        assert_eq!(merged.get(key).and_then(|v| v.as_str()), Some("ai:author"));
    }

    /// v1.0.0 #3383 — the admin predicate is PURE and fail-closed. These pin
    /// the three refusal arms that make `as_admin` un-forgeable on a surface
    /// with no `AppState`.
    #[test]
    fn is_admin_agent_in_is_fail_closed_3383() {
        let allow = vec!["ai:root".to_string(), "ai:ops".to_string()];
        // ALLOWED: verbatim membership.
        assert!(super::is_admin_agent_in("ai:root", &allow));
        assert!(super::is_admin_agent_in("ai:ops", &allow));
        // DENIED: a non-member, however similar.
        assert!(!super::is_admin_agent_in("ai:bob", &allow));
        assert!(!super::is_admin_agent_in("ai:root2", &allow));
        assert!(!super::is_admin_agent_in("ai:roo", &allow));
        // DENIED: an EMPTY allowlist admits nobody — the default posture.
        assert!(!super::is_admin_agent_in("ai:root", &[]));
        // DENIED: an empty caller can never be admin.
        assert!(!super::is_admin_agent_in("", &allow));
        // DENIED: there is no `*` wildcard on this surface (#980).
        assert!(!super::is_admin_agent_in("ai:bob", &["*".to_string()]));
        assert!(!super::is_admin_agent_in("*", &["*".to_string()]));
        // DENIED: a privileged / anonymous sentinel is never admin, even when
        // an allowlist entry names it — a caller whose identity resolution
        // FAILED must not be escalated by that failure.
        let sentinel_allow = vec![
            super::sentinels::DAEMON_PRINCIPAL.to_string(),
            super::sentinels::ANONYMOUS_INVALID.to_string(),
        ];
        assert!(!super::is_admin_agent_in(
            super::sentinels::DAEMON_PRINCIPAL,
            &sentinel_allow
        ));
        assert!(!super::is_admin_agent_in(
            super::sentinels::ANONYMOUS_INVALID,
            &sentinel_allow
        ));
        assert!(!super::is_admin_agent_in(
            "anonymous:req-deadbeef",
            &["anonymous:req-deadbeef".to_string()]
        ));
    }
    use super::*;

    /// M9 — process-wide guard for every test below that mutates
    /// `ENV_AGENT_ID`. `cargo test --jobs N` runs the test functions in
    /// parallel by default, so an unguarded `remove_var` race can
    /// surface as a flake when a sibling test reads the same var
    /// mid-mutation. Acquire this mutex before every env-mutating step.
    ///
    /// #3517 — this was a MODULE-LOCAL `OnceLock<Mutex<()>>`, a second,
    /// independent mutex over the SAME process-global variable that the
    /// crate-wide [`agent_id_env_test_lock`] guards. `src/**/*.rs` compiles
    /// into ONE lib test binary, so `identity::tests` mutating `ENV_AGENT_ID`
    /// under this mutex ran genuinely CONCURRENTLY with
    /// `mcp::tools::pending` / `coordination_guard` / `storage` mutating the
    /// same variable under the crate-wide one — the exact cross-module race
    /// #1998 → #2115 → #2127 fixed for `$HOME` and #3517 reports for the
    /// caller principal (`agent_id mismatch: caller 'ai:bob' …`).
    ///
    /// It is now a DELEGATE to the one canonical lock (the same shape
    /// `config::tests::env_var_lock` uses for `config::test_env_lock`), so the
    /// critical section is genuinely process-wide. Nothing below may ALSO
    /// acquire [`agent_id_env_test_lock`] directly: `std::sync::Mutex` is not
    /// reentrant, so a double acquisition would self-deadlock (CONCURRENCY-04).
    fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
        super::agent_id_env_test_lock()
    }

    /// #3517 AFTER-pin — `env_var_lock()` and the crate-wide
    /// [`agent_id_env_test_lock`] are ONE mutex, verified by OBSERVED MUTUAL
    /// EXCLUSION rather than by reading the delegate's source.
    ///
    /// While this thread holds the module wrapper, a second thread taking the
    /// crate-wide helper must NOT get through. On the pre-#3517 tree — two
    /// independent `OnceLock<Mutex<()>>` over the same
    /// `AI_MEMORY_AGENT_ID` — it got through immediately, which is precisely
    /// how `identity::tests` and `mcp::tools::pending::tests` came to install
    /// different principals at the same instant.
    ///
    /// Not timing-flaky in the failing direction: the probe thread can only
    /// complete early if the exclusion is genuinely absent.
    #[test]
    fn env_var_lock_is_the_one_crate_wide_lock_3517() {
        let held = env_var_lock();
        let (tx, rx) = std::sync::mpsc::channel();
        let probe = std::thread::spawn(move || {
            let _g = super::agent_id_env_test_lock();
            let _ = tx.send(());
        });
        let overlapped = rx
            .recv_timeout(std::time::Duration::from_millis(300))
            .is_ok();
        // Release BEFORE asserting so a failure can never wedge the probe
        // thread (or the crate-wide lock) for every sibling test.
        drop(held);
        probe.join().expect("probe thread must not panic");
        assert!(
            !overlapped,
            "identity::tests::env_var_lock() must BE the crate-wide \
             agent_id_env_test_lock(): a second thread acquired the crate-wide \
             lock while this one was held, so AI_MEMORY_AGENT_ID is guarded by \
             two independent mutexes again (#3517)"
        );
    }

    #[test]
    fn process_discriminator_is_stable() {
        let a = process_discriminator();
        let b = process_discriminator();
        assert_eq!(
            a, b,
            "discriminator must be stable for the process lifetime"
        );
        assert!(a.starts_with("pid-"));
        assert!(a.len() >= "pid-1-0000000a".len());
    }

    #[test]
    fn random_hex8_is_8_hex_chars() {
        let s = random_hex8();
        assert_eq!(s.len(), 8);
        assert!(
            s.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn sanitize_component_preserves_safe_chars() {
        assert_eq!(sanitize_component("claude-code"), "claude-code");
        assert_eq!(sanitize_component("host.example.com"), "host.example.com");
        assert_eq!(sanitize_component("devbox_1"), "devbox_1");
    }

    #[test]
    fn sanitize_component_replaces_unsafe_chars() {
        assert_eq!(sanitize_component("my host"), "my-host");
        assert_eq!(sanitize_component("a/b"), "a-b");
        assert_eq!(sanitize_component("a   b"), "a-b"); // collapses runs
        assert_eq!(sanitize_component("a;b|c"), "a-b-c");
        assert_eq!(sanitize_component("---foo---"), "foo");
    }

    #[test]
    fn resolve_explicit_caller_wins() {
        let id = resolve_agent_id(Some("alice"), Some("claude-code")).unwrap();
        assert_eq!(id, "alice");
    }

    #[test]
    fn resolve_validates_explicit_caller() {
        assert!(resolve_agent_id(Some("alice bob"), None).is_err());
        assert!(resolve_agent_id(Some("a\0null"), None).is_err());
    }

    #[test]
    fn resolve_empty_explicit_falls_through() {
        // Empty explicit should be treated as "not provided" and fall through
        // to the MCP client / host / anonymous branches.
        // M9 — process-wide serialization via env_var_lock.
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`. Scrub env so step 2
        // doesn't short-circuit.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
        let id = resolve_agent_id(Some(""), None).unwrap();
        assert!(id.starts_with("host:") || id.starts_with("anonymous:"));
    }

    #[test]
    fn resolve_mcp_client_synthesizes_ai_prefix() {
        // M9 — process-wide serialization via env_var_lock.
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
        let id = resolve_agent_id(None, Some("claude-code")).unwrap();
        assert!(id.starts_with("ai:claude-code@"));
        // #1720 B1 — the clientInfo owner stamp is DURABLE: it must NOT embed
        // the live pid, so it is stable across process restarts and a future
        // enforced-read opt-in does not orphan the owner's own private rows.
        assert!(
            !id.contains(":pid-"),
            "clientInfo stamp must be pid-free (durable) per #1720 B1; got: {id}"
        );
    }

    #[test]
    fn resolve_default_host_id_is_durable_pid_free() {
        // #1720 B1 — the host-scoped fallback (step 4) must be stable across
        // restarts: no pid/uuid discriminator. Skip when the host opts into
        // the anonymize default (which legitimately yields anonymous:pid-…).
        // M9 — process-wide serialization via env_var_lock.
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
            std::env::remove_var(ENV_ANONYMIZE);
        }
        let id = resolve_agent_id(None, None).unwrap();
        if let Some(rest) = id.strip_prefix("host:") {
            assert!(
                !rest.contains(":pid-") && !rest.contains("pid-"),
                "host fallback must be pid-free (durable) per #1720 B1; got: {id}"
            );
        } else {
            // No hostname available → anonymous fallback, which is allowed to
            // carry the ephemeral discriminator.
            assert!(id.starts_with("anonymous:"), "got: {id}");
        }
    }

    #[test]
    fn resolve_mcp_client_sanitizes_name() {
        // M9 — process-wide serialization via env_var_lock.
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
        let id = resolve_agent_id(None, Some("weird client!")).unwrap();
        assert!(id.starts_with("ai:weird-client@"));
    }

    #[test]
    fn resolve_default_is_host_or_anonymous() {
        // M9 — process-wide serialization via env_var_lock.
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
        let id = resolve_agent_id(None, None).unwrap();
        assert!(
            id.starts_with("host:") || id.starts_with("anonymous:"),
            "got: {id}"
        );
    }

    // --- v0.7.0 #1468/#1469 — read-path visibility caller resolution ------

    #[test]
    fn read_visibility_caller_returns_env_when_set() {
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::set_var(ENV_AGENT_ID, "ai:alice");
        }
        let got = resolve_read_visibility_caller();
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
        assert_eq!(got.as_deref(), Some("ai:alice"));
    }

    #[test]
    fn read_visibility_caller_none_when_unset() {
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
        assert_eq!(resolve_read_visibility_caller(), None);
    }

    #[test]
    fn read_visibility_caller_none_when_empty_or_shape_invalid() {
        let _g = env_var_lock();
        // Empty → None (treated as unset).
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::set_var(ENV_AGENT_ID, "");
        }
        assert_eq!(resolve_read_visibility_caller(), None);
        // Shape-invalid (whitespace) → None: a value the write path would
        // have rejected can never be a legitimate owner, so do not filter
        // against it (drop to trust-all rather than hide everything).
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::set_var(ENV_AGENT_ID, "has space");
        }
        assert_eq!(resolve_read_visibility_caller(), None);
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
    }

    #[test]
    fn mcp_read_visibility_caller_refuses_empty_or_shape_invalid_3356() {
        // #3517 — `env_var_lock()` IS the crate-wide `agent_id_env_test_lock()`
        // now; acquiring both would self-deadlock on a non-reentrant mutex.
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::set_var(ENV_AGENT_ID, "");
        }
        assert_eq!(
            resolve_mcp_read_visibility_caller()
                .unwrap_err()
                .to_string(),
            "AI_MEMORY_AGENT_ID must not be empty"
        );

        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::set_var(ENV_AGENT_ID, "has space");
        }
        let error = resolve_mcp_read_visibility_caller()
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with("AI_MEMORY_AGENT_ID is invalid:"),
            "unexpected error: {error}"
        );
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
    }

    // --- #1720 B3 — boot owner-lockout guard -----------------------------

    #[test]
    fn require_owned_rows_flag_parses() {
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::remove_var(ENV_REQUIRE_OWNED_ROWS);
        }
        assert!(!require_owned_rows_enabled());
        for truthy in ["1", "true", "YES", "On"] {
            unsafe {
                std::env::set_var(ENV_REQUIRE_OWNED_ROWS, truthy);
            }
            assert!(require_owned_rows_enabled(), "{truthy} should be truthy");
        }
        unsafe {
            std::env::set_var(ENV_REQUIRE_OWNED_ROWS, "0");
        }
        assert!(!require_owned_rows_enabled());
        unsafe {
            std::env::remove_var(ENV_REQUIRE_OWNED_ROWS);
        }
    }

    /// Insert one `scope=private` row owned by `owner` into a fresh
    /// in-memory DB (migrations applied by `storage::open`). The VIRTUAL
    /// generated columns project the metadata at query time, so a raw
    /// INSERT carrying a metadata JSON is sufficient.
    fn db_with_private_row(owner: &str) -> rusqlite::Connection {
        let conn = crate::storage::open(std::path::Path::new(":memory:")).unwrap();
        conn.execute(
            "INSERT INTO memories \
                 (id, tier, namespace, title, content, created_at, updated_at, metadata) \
             VALUES ('r1','long','ns','t','c','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z', \
                 json_object('agent_id', ?1, 'scope', 'private'))",
            [owner],
        )
        .unwrap();
        conn
    }

    #[test]
    fn lockout_guard_noop_when_env_unset() {
        let _g = env_var_lock();
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
            std::env::remove_var(ENV_REQUIRE_OWNED_ROWS);
        }
        // A row exists that WOULD be hidden, but with no env caller the guard
        // never queries — single-operator trust-all default.
        let conn = db_with_private_row("host:laptop:pid-9");
        assert!(enforce_owner_lockout_guard(&conn).is_ok());
    }

    #[test]
    fn lockout_guard_warns_then_refuses_b3() {
        let _g = env_var_lock();
        let conn = db_with_private_row("host:laptop:pid-9");
        // Caller `bob` does not own the private row.
        // SAFETY: env mutation serialised by `_g`.
        unsafe {
            std::env::set_var(ENV_AGENT_ID, "bob");
            std::env::remove_var(ENV_REQUIRE_OWNED_ROWS);
        }
        // WARN-only posture: returns Ok (the warning goes to stderr).
        assert!(
            enforce_owner_lockout_guard(&conn).is_ok(),
            "default posture must WARN, not refuse"
        );
        // Refuse posture: hard error naming reown.
        unsafe {
            std::env::set_var(ENV_REQUIRE_OWNED_ROWS, "1");
        }
        let err = enforce_owner_lockout_guard(&conn).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("reown"), "error must name the fix; got: {msg}");
        assert!(msg.contains("host:laptop:pid-9"), "got: {msg}");
        // A caller that DOES own the row clears the guard even under refuse.
        unsafe {
            std::env::set_var(ENV_AGENT_ID, "host:laptop:pid-9");
        }
        assert!(enforce_owner_lockout_guard(&conn).is_ok());
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
            std::env::remove_var(ENV_REQUIRE_OWNED_ROWS);
        }
    }

    /// v0.7.0 SECURITY regression — primitive-level closure of the
    /// #874-class agent_id spoof. Previously `body` had PRECEDENCE
    /// over `header`, so a caller authenticated as `bob` (via
    /// `X-Agent-Id`) could pass `body=Some("alice")` and the resolver
    /// would return `"alice"`. Post-fix the header is authoritative
    /// and a body-vs-header mismatch is a typed error so handlers
    /// can map to `403 Forbidden`.
    #[test]
    fn resolve_http_body_mismatch_is_err() {
        let r = resolve_http_agent_id(Some("alice"), Some("bob"));
        assert!(r.is_err(), "mismatch must be Err, got Ok({r:?})");
        let msg = r.unwrap_err().to_string();
        assert!(
            msg.contains("agent_id_body_header_mismatch"),
            "error must carry tag agent_id_body_header_mismatch, got: {msg}"
        );
        // Header value MUST NOT leak into the resolver's return on
        // mismatch — the contract is "error, not silent override".
        assert!(!msg.is_empty());
    }

    #[test]
    fn resolve_http_body_matching_header_is_ok() {
        // Body is a defense-in-depth refinement — when it matches the
        // header the resolver returns the agreed id.
        let id = resolve_http_agent_id(Some("alice"), Some("alice")).unwrap();
        assert_eq!(id, "alice");
    }

    #[test]
    fn resolve_http_empty_body_is_no_claim() {
        // Empty body MUST be treated as "no body-side claim" — same
        // contract as None. Header wins, no mismatch error.
        let id = resolve_http_agent_id(Some(""), Some("bob")).unwrap();
        assert_eq!(id, "bob");
    }

    #[test]
    fn resolve_http_body_without_header_uses_anonymous_and_mismatches() {
        // No header → anonymous fallback id is synthesized. A body
        // claim then mismatches the anonymous id → typed error.
        // This is the strict posture: a caller cannot launder a body
        // claim through an absent-header request.
        let r = resolve_http_agent_id(Some("alice"), None);
        assert!(r.is_err(), "body without header must be Err, got Ok({r:?})");
        let msg = r.unwrap_err().to_string();
        assert!(
            msg.contains("agent_id_body_header_mismatch"),
            "error must carry tag agent_id_body_header_mismatch, got: {msg}"
        );
    }

    #[test]
    fn resolve_http_header_used_when_body_missing() {
        let id = resolve_http_agent_id(None, Some("bob")).unwrap();
        assert_eq!(id, "bob");
    }

    #[test]
    fn resolve_http_fallback_is_anonymous_req() {
        let id = resolve_http_agent_id(None, None).unwrap();
        assert!(id.starts_with("anonymous:req-"), "got: {id}");
        // Two calls produce distinct request-scoped ids
        let id2 = resolve_http_agent_id(None, None).unwrap();
        assert_ne!(id, id2);
    }

    #[test]
    fn resolve_http_validates_caller_input() {
        assert!(resolve_http_agent_id(Some("has space"), None).is_err());
        assert!(resolve_http_agent_id(None, Some("has\0null")).is_err());
    }

    #[test]
    fn preserve_agent_id_copies_existing() {
        let existing = serde_json::json!({"agent_id": "alice", "foo": "old"});
        let incoming = serde_json::json!({"agent_id": "bob", "foo": "new", "bar": 1});
        let merged = preserve_agent_id(&existing, &incoming);
        assert_eq!(merged["agent_id"], "alice");
        assert_eq!(merged["foo"], "new");
        assert_eq!(merged["bar"], 1);
    }

    #[test]
    fn preserve_agent_id_no_op_when_existing_has_none() {
        let existing = serde_json::json!({"foo": "x"});
        let incoming = serde_json::json!({"agent_id": "bob"});
        let merged = preserve_agent_id(&existing, &incoming);
        assert_eq!(merged["agent_id"], "bob");
    }

    #[test]
    fn preserve_agent_id_handles_non_object_incoming() {
        let existing = serde_json::json!({"agent_id": "alice"});
        let incoming = serde_json::json!("not-an-object");
        let merged = preserve_agent_id(&existing, &incoming);
        assert!(merged.is_object());
        assert_eq!(merged["agent_id"], "alice");
    }

    #[test]
    fn preserve_update_provenance_keys_never_claims_an_unstamped_row_3124() {
        // F3: pre-#3124 the caller's agent_id won on a row with no key.
        let merged = preserve_update_provenance_keys(
            &serde_json::json!({"note": "legacy"}),
            &serde_json::json!({"agent_id": "ai:mallory", "note": "edited"}),
        );
        assert!(merged.get("agent_id").is_none(), "{merged}");
        assert_eq!(merged["note"], "edited");
        // A stamped row keeps its owner (existing-wins, unchanged).
        let merged = preserve_update_provenance_keys(
            &serde_json::json!({"agent_id": "ai:alice"}),
            &serde_json::json!({"agent_id": "ai:mallory"}),
        );
        assert_eq!(merged["agent_id"], "ai:alice");
        // An update that does not name an owner is untouched.
        let merged =
            preserve_update_provenance_keys(&serde_json::json!({}), &serde_json::json!({"x": 1}));
        assert!(merged.get("agent_id").is_none());
    }

    #[test]
    fn preserve_update_provenance_keys_keeps_attestation_3015() {
        // #3015 — a `memory_update --metadata` / `PUT /memories/{id}` metadata
        // patch is a whole-blob REPLACE. The update funnel must carry an
        // attested row's substrate-stamped provenance (attest_level /
        // write_signature / kind_provenance / version_vector) plus the #1784
        // immutable keys through the overwrite, so the row stays relayable as
        // `agent_attested` and the attestation census stays truthful.
        let existing = serde_json::json!({
            "agent_id": "author-a",
            "attest_level": "agent_attested",
            "write_signature": "ZmFrZS1zaWc",
            "kind_provenance": "declared",
            "version_vector": { "entries": { "node-a": "2026-08-16T00:00:00.000000Z" } },
            "derived_from": ["s1"],
            "consolidated_from_agents": ["author-a"],
            "note": "old",
        });
        // A caller patch that supplies ONLY a note (the #3015 evidence shape).
        let incoming = serde_json::json!({ "note": "hello" });
        let merged = preserve_update_provenance_keys(&existing, &incoming);
        // Attestation provenance survives (existing-wins).
        assert_eq!(merged["attest_level"], "agent_attested");
        assert_eq!(merged["write_signature"], "ZmFrZS1zaWc");
        assert_eq!(merged["kind_provenance"], "declared");
        assert_eq!(
            merged["version_vector"]["entries"]["node-a"],
            "2026-08-16T00:00:00.000000Z"
        );
        // #1784 immutable keys survive too.
        assert_eq!(merged["agent_id"], "author-a");
        assert_eq!(merged["derived_from"][0], "s1");
        // The caller's non-provenance patch key still lands.
        assert_eq!(merged["note"], "hello");
    }

    #[test]
    fn preserve_provenance_keys_does_not_pin_attestation_3015() {
        // The store / dedup / synthesis path keeps the NARROWER 3-key set so a
        // FRESH re-store's attestation wins (a signed re-store upgrading
        // claimed→agent_attested). Only the UPDATE funnel pins attestation.
        let existing = serde_json::json!({ "agent_id": "a", "attest_level": "claimed" });
        let incoming = serde_json::json!({ "attest_level": "agent_attested" });
        let merged = preserve_provenance_keys(&existing, &incoming);
        assert_eq!(
            merged["attest_level"], "agent_attested",
            "the 3-key store/dedup helper must let a fresh re-store's attestation win"
        );
    }

    #[test]
    fn preserve_provenance_keys_keeps_all_three_1784() {
        // #1784 — agent_id + the consolidation provenance arrays
        // (derived_from / consolidated_from_agents) survive a metadata
        // overwrite (existing-wins); non-provenance keys take incoming.
        let existing = serde_json::json!({
            "agent_id": "author-a",
            "derived_from": ["s1", "s2"],
            "consolidated_from_agents": ["author-a", "author-b"],
            "other": "old",
        });
        let incoming = serde_json::json!({ "other": "new" });
        let merged = preserve_provenance_keys(&existing, &incoming);
        assert_eq!(merged["agent_id"], "author-a");
        assert_eq!(merged["derived_from"], serde_json::json!(["s1", "s2"]));
        assert_eq!(
            merged["consolidated_from_agents"],
            serde_json::json!(["author-a", "author-b"])
        );
        assert_eq!(merged["other"], "new", "non-provenance keys: incoming wins");
    }

    #[test]
    fn preserve_provenance_keys_existing_wins_immutable_1784() {
        // Provenance is immutable: even an incoming that re-supplies a
        // provenance key is overridden by the existing value.
        let existing = serde_json::json!({ "derived_from": ["s1"] });
        let incoming = serde_json::json!({ "derived_from": ["DIFFERENT"] });
        let merged = preserve_provenance_keys(&existing, &incoming);
        assert_eq!(
            merged["derived_from"],
            serde_json::json!(["s1"]),
            "existing provenance wins (immutable)"
        );
    }

    #[test]
    fn preserve_provenance_keys_no_op_when_existing_absent_1784() {
        // When existing carries no provenance, incoming is untouched.
        let existing = serde_json::json!({ "foo": "x" });
        let incoming = serde_json::json!({ "derived_from": ["kept"], "bar": 1 });
        let merged = preserve_provenance_keys(&existing, &incoming);
        assert_eq!(merged["derived_from"], serde_json::json!(["kept"]));
        assert_eq!(merged["bar"], 1);
    }

    // -----------------------------------------------------------------
    // L0.7-2 Tier A — ENV_ANONYMIZE truthy/falsy + env-var fallback
    // + anonymize-forced default
    // -----------------------------------------------------------------

    #[test]
    fn anonymize_default_enabled_truthy_variants() {
        let _g = env_var_lock();
        for v in ["1", "true", "yes", "on", "TRUE", " yes ", "On", "YES"] {
            // SAFETY: env mutation serialised via env_var_lock guard.
            unsafe {
                std::env::set_var(ENV_ANONYMIZE, v);
            }
            assert!(anonymize_default_enabled(), "value {v:?} must be truthy");
        }
        // SAFETY: env mutation serialised.
        unsafe {
            std::env::remove_var(ENV_ANONYMIZE);
        }
    }

    #[test]
    fn anonymize_default_enabled_falsy_variants() {
        let _g = env_var_lock();
        for v in ["0", "false", "no", "off", "", "garbage"] {
            // SAFETY: env mutation serialised via env_var_lock guard.
            unsafe {
                std::env::set_var(ENV_ANONYMIZE, v);
            }
            assert!(!anonymize_default_enabled(), "value {v:?} must be falsy");
        }
        // SAFETY: env mutation serialised.
        unsafe {
            std::env::remove_var(ENV_ANONYMIZE);
        }
    }

    #[test]
    fn anonymize_default_enabled_unset_is_falsy() {
        let _g = env_var_lock();
        // SAFETY: env mutation serialised.
        unsafe {
            std::env::remove_var(ENV_ANONYMIZE);
        }
        assert!(!anonymize_default_enabled());
    }

    #[test]
    fn resolve_uses_env_agent_id_when_no_explicit_no_mcp() {
        let _g = env_var_lock();
        // SAFETY: env mutation serialised.
        unsafe {
            std::env::set_var(ENV_AGENT_ID, "env-alice");
        }
        let id = resolve_agent_id(None, None).unwrap();
        assert_eq!(id, "env-alice");
        // SAFETY: env mutation serialised.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
    }

    #[test]
    fn resolve_anonymize_forces_anonymous_prefix() {
        let _g = env_var_lock();
        // SAFETY: env mutation serialised.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
            std::env::set_var(ENV_ANONYMIZE, "1");
        }
        let id = resolve_agent_id(None, None).unwrap();
        assert!(
            id.starts_with("anonymous:"),
            "AI_MEMORY_ANONYMIZE=1 must skip host: default, got: {id}"
        );
        // SAFETY: env mutation serialised.
        unsafe {
            std::env::remove_var(ENV_ANONYMIZE);
        }
    }

    #[test]
    fn resolve_empty_env_falls_through() {
        // Empty env var should be treated as "not set" and continue
        // down the precedence chain.
        let _g = env_var_lock();
        // SAFETY: env mutation serialised.
        unsafe {
            std::env::set_var(ENV_AGENT_ID, "");
        }
        let id = resolve_agent_id(None, None).unwrap();
        assert!(
            id.starts_with("host:") || id.starts_with("anonymous:") || id.starts_with("ai:"),
            "empty env must fall through to host/anonymous default, got: {id}"
        );
        // SAFETY: env mutation serialised.
        unsafe {
            std::env::remove_var(ENV_AGENT_ID);
        }
    }

    #[test]
    fn governance_subject_always_validates_the_wire_principal_3363() {
        // #3363 — pre-fix the wire value only met a validator on the
        // single-operator FALLBACK branch (via `resolve_agent_id`), so under
        // the multi-tenant posture a malformed / reserved principal reached the
        // comparison unchecked and, on the sites that swallowed the error,
        // degraded into a sentinel. Validation now runs FIRST, under every
        // posture, per `validate_agent_id`'s "every WIRE entry point" contract.
        //
        // ONE lock: `env_var_lock()` delegates to the crate-wide
        // `agent_id_env_test_lock()` (#3517), which every cross-module mutator
        // takes, so neither a sibling here nor a sibling elsewhere can observe
        // a half-applied env. Taking both would self-deadlock (CONCURRENCY-04).
        let _g = env_var_lock();

        // MULTI-TENANT posture.
        // SAFETY: env mutation serialised by the guard held above.
        unsafe { std::env::set_var(ENV_AGENT_ID, "ai:realcaller") };

        // DENIED — malformed principal (path traversal), refused BEFORE the
        // mismatch comparison so the failure names the validation, not the
        // binding.
        let err = resolve_governance_subject(Some("../../etc"), None, "probe")
            .expect_err("a path-traversal principal must refuse");
        assert!(err.to_string().contains(".."), "got: {err}");

        // DENIED — a well-formed principal that is not the caller.
        let err = resolve_governance_subject(Some("ai:forged-2"), None, "probe")
            .expect_err("a differing principal must refuse");
        assert!(err.to_string().contains("agent_id mismatch"), "got: {err}");

        // ALLOWED — the caller as itself, and the absent case.
        assert_eq!(
            resolve_governance_subject(Some("ai:realcaller"), None, "probe").expect("self"),
            "ai:realcaller"
        );
        assert_eq!(
            resolve_governance_subject(None, None, "probe").expect("absent"),
            "ai:realcaller"
        );

        // SINGLE-OPERATOR default — unchanged ladder, still validated.
        // SAFETY: env mutation serialised by the guard held above.
        unsafe { std::env::remove_var(ENV_AGENT_ID) };
        assert!(
            resolve_governance_subject(Some("../../etc"), None, "probe").is_err(),
            "the wire validator applies on the fallback branch too"
        );
        assert_eq!(
            resolve_governance_subject(Some("ai:alice"), None, "probe").expect("valid wire id"),
            "ai:alice"
        );
    }
}

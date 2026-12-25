// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Store-path agent attestation glue (#626 Layer-3, Task 1.3 / C4).
//!
//! Ties the C1-C4 primitives into a single surface the write paths call:
//!
//! - C1 [`crate::identity::sign::SignableWrite`] — the signed surface.
//! - C3 [`crate::db::agent_pubkey`] / [`crate::store::MemoryStoreIdentity::agent_pubkey`]
//!   — the bound key the signature is checked against.
//! - C4 [`crate::identity::verify::attest_write`] — the decision gate.
//!
//! The two public wrappers ([`stamp_attestation_sync`] for the CLI's
//! direct `rusqlite::Connection` path and [`stamp_attestation_async`] for
//! the MCP/HTTP `MemoryStore` path) resolve the bound key, run the gate,
//! and stamp `metadata.attest_level` on the `Memory` before it is
//! persisted. Both delegate to the I/O-free [`stamp_attestation`] core so
//! the decision logic is unit-tested without a database.
//!
//! # Surface-scoped default (v1.0, #1985)
//!
//! The STORE-path default for `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` is
//! *surface-scoped*. With the env unset, an unsigned write is REJECTED only
//! on the HTTP direct-write surface ([`WriteSurface::HttpDirect`] —
//! `POST /api/v1/memories` + `/memories/bulk` + `/capture_turn`); on the MCP and CLI surfaces
//! ([`WriteSurface::Mcp`] / [`WriteSurface::Cli`]) an unsigned write is the
//! permissive operator-as-actor path (#1621/#1675) and lands unstamped (a
//! bare `claimed`-level write). The compiled default is resolved by
//! [`require_agent_attestation_for`].
//!
//! This corrects the v0.9.0 #1751 default, which required attestation on
//! *every* surface — an unsatisfiable posture on MCP hosts (no MCP client
//! can construct/sign the canonical [`SignableWrite`] envelope), the #1981
//! break. Env still wins over the compiled default: `=1`/`=true` forces
//! strict on every surface (the v0.9.0 posture) and `=0`/`=false` forces
//! permissive on every surface (the v0.8 posture). A *presented* signature
//! that fails to verify is ALWAYS rejected (see
//! [`crate::identity::verify::attest_write`]) on every surface regardless of
//! the flag.
//!
//! SCOPE: this gate covers the direct CLI/MCP/HTTP store surfaces only.
//! The federation receive path attests via the per-peer authorship
//! allowlist (`resolve_inbound_attribution`, #1464), NOT this flag — the
//! flip does not change the network boundary. Curator/autonomy self-writes
//! go through the SAL `store()` surface (`CallerContext::for_admin`) and
//! never traverse this gate.

use crate::identity::verify::AttestLevel;
use crate::models::Memory;
use anyhow::Result;

mod admission;
mod import;
mod timestamp;
mod write_sign;

pub use admission::{
    ATTESTED_WRITE_LEDGER_UNAVAILABLE, ATTESTED_WRITE_REPLAY_CODE, ATTESTED_WRITE_REPLAY_REFUSAL,
    AttestedWriteAdmission, EntitledAttestation, SignedEnvelopeFields, SyncAttestedWriteLedger,
    admit_attested_write_sync, apply_entitled_attestation, attested_write_fingerprint,
    entitled_update_attestation,
};
#[cfg(feature = "sal")]
pub use admission::{AsyncAttestedWriteLedger, admit_attested_write_async};
pub use import::{
    ImportAttestDisposition, ImportAttestOutcome, ImportClaimedCause, ImportSkipCause,
    presented_attestation_author_needing_bound_key, reconcile_imported_attestation,
};
pub use timestamp::canonical_created_at_stamp;
pub use timestamp::{
    ATTEST_CREATED_AT_SKEW_SECS, canonicalize_attested_created_at,
    consolidate_edge_audit_payload_hash, created_at_is_storage_stable, now_attestable_rfc3339,
};
pub(crate) use write_sign::{build_write_v2_attrs, canonical_write_temporal_fields};
pub use write_sign::{
    content_sha256, prepare_signed_store, redact_before_sign,
    resolve_historical_write_attest_level, resolve_write_attest_level, sign_memory_write,
    stamp_attestation, stamp_historical_attestation,
};

/// The API surface a store-path write arrived on (#1985).
///
/// The compiled default for `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` is
/// *surface-scoped*: with the env unset, only [`Self::HttpDirect`] requires
/// attestation. [`Self::Mcp`] and [`Self::Cli`] are the operator-as-actor
/// path (#1621/#1675) — the MCP host / shell user IS the operator and has no
/// way to construct and sign the canonical [`SignableWrite`] envelope — so
/// their compiled default is permissive. Scope is chosen by the *API
/// surface* the write entered on, NEVER by transport or bind address: a
/// postgres deployment that proxies MCP through the HTTP daemon still
/// classifies those writes as [`Self::Mcp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteSurface {
    /// HTTP direct-write handlers: `POST /api/v1/memories` and
    /// `POST /api/v1/memories/bulk` and `/api/v1/capture_turn`.
    /// Attestation is REQUIRED by default
    /// (fail-closed) — an unauthenticated network client is not the
    /// operator, so an unsigned direct write is rejected unless the operator
    /// opts out with `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0`.
    HttpDirect,
    /// MCP `memory_store` dispatch. Permissive by default (operator-as-actor,
    /// #1621/#1675): an MCP host cannot sign the canonical envelope, so an
    /// unsigned write lands as a bare `claimed`-level write.
    Mcp,
    /// CLI `ai-memory store`. Permissive by default (operator-as-actor): the
    /// human at the shell is the operator. `store --sign` still upgrades a
    /// write to `agent_attested` when a bound keypair is present.
    Cli,
}

/// Resolve whether a store-path write on `surface` must be attested (#1985).
///
/// Tri-state read of `AI_MEMORY_REQUIRE_AGENT_ATTESTATION`:
///
/// | env value            | `HttpDirect` | `Mcp` / `Cli` |
/// |----------------------|--------------|---------------|
/// | `1` / `true`         | required     | required      |
/// | `0` / `false`        | permissive   | permissive    |
/// | unset / unrecognized | required     | permissive    |
///
/// Env still wins over the compiled default — the standard
/// `CLI flag > env > config > compiled default` ladder. Forged-signature
/// rejection is unconditional on every surface regardless of this value (see
/// [`crate::identity::verify::attest_write`]).
///
/// SCOPE: direct CLI/MCP/HTTP store writes only; the federation receive
/// boundary attests via the peer-authorship allowlist
/// (`resolve_inbound_attribution`, #1464), not this flag.
/// Test-only in-process override for [`require_agent_attestation_for`] and
/// [`global_strict_attestation_enabled`] (#9390 M1): lets integration tests
/// opt into permissive attestation without calling `unsafe { std::env::set_var }`
/// inside multi-threaded Tokio runtimes. Tri-state: 0 = read env (production
/// default), 1 = force permissive (`false`), 2 = force global-strict (`true`).
static REQUIRE_ATTESTATION_TEST_OVERRIDE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);

/// Test-only in-process override for store-path attestation posture (#9390 M1).
/// `Some(false)` forces permissive; `Some(true)` forces global-strict; `None`
/// restores reading `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` from the environment.
#[doc(hidden)]
pub fn set_require_agent_attestation_for_test(forced: Option<bool>) {
    let v = match forced {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    };
    REQUIRE_ATTESTATION_TEST_OVERRIDE.store(v, std::sync::atomic::Ordering::Release);
}

#[must_use]
pub fn require_agent_attestation_for(surface: WriteSurface) -> bool {
    match REQUIRE_ATTESTATION_TEST_OVERRIDE.load(std::sync::atomic::Ordering::Acquire) {
        1 => return false,
        2 => return true,
        _ => {}
    }
    if let Some(required) = crate::effective_policy::EffectivePolicy::with_current(|p| {
        p.require_agent_attestation_for(surface)
    }) {
        return required;
    }
    if crate::security_profile::is_asi_hard() {
        return true;
    }
    resolve_require_agent_attestation(
        std::env::var(ENV_REQUIRE_AGENT_ATTESTATION).ok().as_deref(),
        surface,
    )
}

/// Single SSOT literal for the tri-state store-path attestation knob so the
/// env name is not scattered across sites (pm-v3.1 no-hardcoded-literal).
pub const ENV_REQUIRE_AGENT_ATTESTATION: &str = "AI_MEMORY_REQUIRE_AGENT_ATTESTATION";

/// True iff `AI_MEMORY_REQUIRE_AGENT_ATTESTATION` is set to an explicit
/// truthy value (`1`/`true`), i.e. attestation is mandated on EVERY write
/// surface (global-strict), as opposed to the surface-scoped compiled
/// default (HTTP-direct strict, MCP/CLI permissive).
///
/// This distinguishes the global-strict posture from the surface default so
/// (a) the [`crate::identity::verify::AttestError::AttestationRequired`]
/// refusal message can name the accurate posture (#3024), and (b) the
/// memory-creating surfaces that present NO caller signature
/// (`entity_register` / `reflect` / `consolidate`) can refuse only when the
/// operator has GLOBALLY mandated attestation (#3014). Those surfaces have
/// no signature channel, so applying the HTTP-direct surface default would
/// permanently brick them; they refuse only under this explicit global
/// mandate and otherwise land `attest_level="claimed"`, exactly like an
/// unsigned MCP/CLI store.
#[must_use]
pub fn global_strict_attestation_enabled() -> bool {
    match REQUIRE_ATTESTATION_TEST_OVERRIDE.load(std::sync::atomic::Ordering::Acquire) {
        1 => return false,
        2 => return true,
        _ => {}
    }
    if let Some(strict) =
        crate::effective_policy::EffectivePolicy::with_current(|p| p.global_strict_attestation)
    {
        return strict;
    }
    if crate::security_profile::is_asi_hard() {
        return true;
    }
    matches!(
        std::env::var(ENV_REQUIRE_AGENT_ATTESTATION).ok().as_deref(),
        Some(v) if crate::security_profile::is_truthy(v)
    )
}

/// Stable refusal string for a memory-creating surface that presents no
/// caller signature (`entity_register` / `reflect` / `consolidate`) when
/// global-strict attestation is engaged. Carries the `ATTESTATION_FAILED`
/// slug so HTTP handlers can map it to `403` (mirroring the store path).
pub const ATTESTATION_REFUSED_UNSIGNED_SURFACE: &str = "ATTESTATION_FAILED: agent attestation is required \
     (AI_MEMORY_REQUIRE_AGENT_ATTESTATION=1) but this surface presents no caller \
     signature and cannot attest — the write is refused. Set \
     AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0 (or unset) to restore the permissive \
     posture, under which the write lands attest_level=\"claimed\".";

/// Cross the attestation posture on a memory-creating surface that presents
/// NO caller Ed25519 signature (`entity_register` / `reflect` / `consolidate`).
///
/// Under global-strict attestation ([`global_strict_attestation_enabled`])
/// the surface cannot attest, so the write is REFUSED (fail-closed) — closing
/// the #3014 bypass where these funnels wrote provenance-less durable rows
/// under a posture that promised attestation. Otherwise `attest_level="claimed"`
/// is stamped into `metadata` so an attestation census is truthful (#3018),
/// exactly like an unsigned MCP/CLI store.
///
/// `metadata` MUST be the created memory's metadata object; only the
/// permissive path mutates it. Curator / substrate self-writes never reach
/// this gate (they go through the SAL `store()` / `for_admin` surface, per
/// env #48) — callers gate ONLY the tenant-facing surface.
///
/// # Errors
///
/// Returns [`ATTESTATION_REFUSED_UNSIGNED_SURFACE`] when global-strict
/// attestation is engaged.
pub fn gate_unsigned_surface_attestation(
    metadata: &mut serde_json::Value,
) -> Result<crate::identity::verify::AttestLevel> {
    if global_strict_attestation_enabled() {
        // #3713 — a typed root so the MCP funnel passes the slug through.
        return Err(crate::errors::refusal(ATTESTATION_REFUSED_UNSIGNED_SURFACE));
    }
    if let Some(obj) = metadata.as_object_mut() {
        obj.insert(
            crate::models::field_names::ATTEST_LEVEL.to_string(),
            serde_json::Value::String(AttestLevel::Claimed.as_str().to_string()),
        );
    }
    Ok(AttestLevel::Claimed)
}

/// Stamp `metadata.attest_level = "claimed"` INSERT-IF-ABSENT — set it ONLY
/// when the key is UNSET, NEVER overwrite an existing value.
///
/// The durable-write funnel for a memory-creating surface that presents no
/// caller signature (`db::reflect_with_hooks`, #3018 census) uses this so a
/// reflection created directly AND one created via approve→execute both land
/// an explicit `attest_level` on the durable row. Insert-if-absent (never
/// overwrite) is the fail-safe direction: a value already present (e.g. the
/// SAL reflect gate stamped `claimed` on its clone before the funnel, or a
/// verified signed write stamped `agent_attested` upstream) is preserved, so
/// this stamp can never DOWNGRADE `agent_attested`→`claimed` (#3018/#3014).
///
/// Because it is insert-if-absent, callers MUST ensure a caller-FORGED
/// `attest_level` never reaches this funnel (the tenant reflect surfaces do:
/// `mcp::handle_reflect` scrubs any caller-supplied `attest_level`, and the
/// SAL `SqliteStore`/`PostgresStore::reflect` gate OVERWRITES it via
/// [`gate_unsigned_surface_attestation`] before this runs) — reflections are
/// never cryptographically signed, so their only legitimate level is
/// `claimed`. A non-object `metadata` is left untouched (write paths always
/// build an object metadata).
pub fn stamp_claimed_if_absent(metadata: &mut serde_json::Value) {
    if let Some(obj) = metadata.as_object_mut() {
        obj.entry(crate::models::field_names::ATTEST_LEVEL)
            .or_insert_with(|| {
                serde_json::Value::String(AttestLevel::Claimed.as_str().to_string())
            });
    }
}

/// Which clone path re-owned a row (#8513).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReownKind {
    /// `memory_share` copy into the shared namespace.
    Share,
    /// Atomisation: one atom row per decomposed proposition.
    Atomise,
    /// Vertical promotion clone into an ancestor namespace.
    Promote,
    /// `memory_consolidate` merge of N source rows into one consolidator-owned row.
    Consolidate,
}

impl ReownKind {
    /// Every variant, for exhaustive tables.
    pub const ALL_REOWN_KINDS: [Self; 4] =
        [Self::Share, Self::Atomise, Self::Promote, Self::Consolidate];

    /// The clone path an `attest_reset_reason` value names, or `None` for
    /// any other text (#10012: the write-seal funnel reads it back).
    #[must_use]
    pub fn from_reason(text: &str) -> Option<Self> {
        Self::ALL_REOWN_KINDS
            .into_iter()
            .find(|kind| kind.reason() == text)
    }

    /// Provenance key naming the source row. `None` for consolidate: its
    /// lineage already lives in `derived_from` / `consolidated_from_agents`.
    pub(crate) const fn provenance_key(self) -> Option<&'static str> {
        match self {
            Self::Share => Some(crate::models::field_names::SHARED_FROM),
            Self::Atomise => Some(crate::models::field_names::ATOMISED_FROM),
            Self::Promote => Some(crate::models::field_names::PROMOTED_FROM),
            Self::Consolidate => None,
        }
    }

    /// Provenance key naming the source row's owner (`None` for consolidate).
    const fn provenance_owner_key(self) -> Option<&'static str> {
        match self {
            Self::Share => Some(crate::models::field_names::SHARED_FROM_AGENT_ID),
            Self::Atomise => Some(crate::models::field_names::ATOMISED_FROM_AGENT_ID),
            Self::Promote => Some(crate::models::field_names::PROMOTED_FROM_AGENT_ID),
            Self::Consolidate => None,
        }
    }

    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Share => "reowned_by_share",
            Self::Atomise => "reowned_by_atomise",
            Self::Promote => "reowned_by_promote",
            Self::Consolidate => "reowned_by_consolidate",
        }
    }
}

/// Source side of a re-owned row: the clone path plus the source row's id and
/// owner, recorded as provenance (#8513).
#[derive(Debug, Clone, Copy)]
pub struct ReownProvenance<'a> {
    /// Which clone path ran.
    pub kind: ReownKind,
    /// Id of the source row (ignored for [`ReownKind::Consolidate`], which has
    /// many sources recorded in `derived_from`).
    pub source_id: &'a str,
    /// Owner (`metadata.agent_id`) of the source row, when it had one.
    pub source_owner: Option<&'a str>,
}

/// #8532 — true for a source-row metadata key that carries attestation and
/// must never be merged onto a row re-owned by another principal
/// (consolidate merge-loop deny-list; same key set the reset strips).
#[must_use]
pub fn is_source_attestation_key(key: &str) -> bool {
    use crate::models::field_names as f;
    [
        f::WRITE_SIGNATURE,
        f::AGENT_PUBKEY,
        f::PUBKEY_BOUND_AT,
        f::ATTESTATION_DOWNGRADED,
        f::FORGED_SIGNATURE_SKIPPED,
        f::ATTEST_LEVEL,
    ]
    .contains(&key)
}

/// #8513 (umbrella #8493, data F1) — normalise the metadata of a row that is
/// CLONED to a new owner (share, atomise, promote, consolidate).
///
/// The source row's attestation (`write_signature`, `agent_pubkey`,
/// `pubkey_bound_at`, `attestation_downgraded`, `forged_signature_skipped`,
/// `attest_level`) was computed over the SOURCE owner's signed envelope
/// (agent id, namespace, title, kind, `created_at`, content). A clone changes
/// the owner and at least the namespace and `created_at`, so that attestation
/// can never be re-derived from the clone; carrying it makes every trust
/// surface believe an `agent_attested` row for an agent that never signed it.
/// This is the rule #3420 applies to update: the clone drops to `claimed`. The
/// new owner's principal is not available here (the target of a share cannot
/// sign), so the clone is never re-signed: an honest `claimed`.
///
/// `new_owner = None` keeps the existing `agent_id` (a promotion with no acting
/// principal). Provenance (`<kind>_from`, `<kind>_from_agent_id`) names the
/// source row and its owner. A non-object `metadata` is left untouched.
pub fn reset_for_reowned_row(
    metadata: &mut serde_json::Value,
    new_owner: Option<&str>,
    provenance: &ReownProvenance<'_>,
) {
    use crate::models::field_names as f;
    let Some(obj) = metadata.as_object_mut() else {
        return;
    };
    for key in [
        f::WRITE_SIGNATURE,
        f::AGENT_PUBKEY,
        f::PUBKEY_BOUND_AT,
        f::ATTESTATION_DOWNGRADED,
        f::FORGED_SIGNATURE_SKIPPED,
        crate::models::config_section_types::CORROBORATION_METADATA_KEY,
        crate::identity::META_KEY_MODEL_FAMILY_ATTEST,
    ] {
        obj.remove(key);
    }
    obj.insert(
        f::ATTEST_LEVEL.to_string(),
        serde_json::Value::String(AttestLevel::Claimed.as_str().to_string()),
    );
    obj.insert(
        f::ATTEST_RESET_REASON.to_string(),
        serde_json::Value::String(provenance.kind.reason().to_string()),
    );
    if let Some(key) = provenance.kind.provenance_key() {
        obj.insert(
            key.to_string(),
            serde_json::Value::String(provenance.source_id.to_string()),
        );
    }
    if let (Some(key), Some(owner)) = (
        provenance.kind.provenance_owner_key(),
        provenance.source_owner,
    ) {
        obj.insert(
            key.to_string(),
            serde_json::Value::String(owner.to_string()),
        );
    }
    if let Some(owner) = new_owner {
        obj.insert(
            crate::models::mcp_names::AGENT_ID.to_string(),
            serde_json::Value::String(owner.to_string()),
        );
    }
}

/// I/O-free parse core for [`require_agent_attestation_for`] (#1985).
///
/// Explicit falsy (`0`/`false`, case-insensitive) → permissive on every
/// surface; explicit truthy (`1`/`true`, case-insensitive) → required on
/// every surface; unset or any unrecognized value → the surface-scoped
/// compiled default (HTTP-direct fails CLOSED, MCP/CLI operator-as-actor stay
/// permissive) so a typo fails closed on the network surface.
pub(crate) fn resolve_require_agent_attestation(
    value: Option<&str>,
    surface: WriteSurface,
) -> bool {
    match value {
        Some(v) if v == "0" || v.eq_ignore_ascii_case("false") => false,
        Some(v) if crate::security_profile::is_truthy(v) => true,
        _ => matches!(surface, WriteSurface::HttpDirect),
    }
}

/// CLI / direct-connection wrapper: resolve the bound key via
/// L1 seam for synchronous bound-key lookup (implemented for
/// `rusqlite::Connection` in L3 `crate::storage::attest_admission`).
pub trait SyncPubkeyLookup {
    /// Resolve `agent_id`'s currently bound public key (base64), if any.
    ///
    /// # Errors
    /// Propagates storage lookup failures (fail-closed, #3145).
    fn lookup_agent_pubkey(&self, agent_id: &str) -> Result<Option<String>>;
}

/// L1 seam for async bound-key lookup (implemented for `dyn MemoryStore` in
/// L3 `crate::store::identity_sal`).
#[cfg(feature = "sal")]
pub trait AsyncPubkeyLookup: Sync {
    /// Resolve `agent_id`'s currently bound public key (base64), if any.
    fn lookup_agent_pubkey<'a>(
        &'a self,
        agent_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<String>>> + Send + 'a>>;
}

/// CLI / direct-connection wrapper: resolve the bound key via
/// [`SyncPubkeyLookup`] (implemented for `rusqlite::Connection` via
/// `crate::db::agent_pubkey`) and stamp the attestation on `mem`.
///
/// # Errors
///
/// Propagates a key-lookup failure or a gate rejection.
pub fn stamp_attestation_sync<C: SyncPubkeyLookup + ?Sized>(
    conn: &C,
    mem: &mut Memory,
    agent_id: &str,
    signature: Option<&[u8]>,
    surface: WriteSurface,
) -> Result<AttestLevel> {
    let bound = conn.lookup_agent_pubkey(agent_id)?;
    let require = require_agent_attestation_for(surface);
    stamp_attestation(mem, agent_id, bound.as_deref(), signature, require)
}

/// MCP / HTTP wrapper: resolve the bound key via [`AsyncPubkeyLookup`]
/// (implemented for `dyn crate::store::MemoryStore` in L3) and stamp the
/// attestation on `mem`.
///
/// Gated on the `sal` feature because the `MemoryStore` adapter lives under
/// the SAL boundary (`#[cfg(feature = "sal")] pub mod store`).
///
/// # Errors
///
/// Propagates a key-lookup failure or a gate rejection.
#[cfg(feature = "sal")]
pub async fn stamp_attestation_async<S: AsyncPubkeyLookup + ?Sized>(
    store: &S,
    mem: &mut Memory,
    agent_id: &str,
    signature: Option<&[u8]>,
    surface: WriteSurface,
) -> Result<AttestLevel> {
    let bound = store.lookup_agent_pubkey(agent_id).await?;
    let require = require_agent_attestation_for(surface);
    stamp_attestation(mem, agent_id, bound.as_deref(), signature, require)
}

/// Persist the author's detached Ed25519 write-signature into
/// `metadata.write_signature` (standard base64) at STORE time so it
/// propagates verbatim across every federation relay hop and re-verifies at
/// [`crate::handlers::federation_receive::apply_inbound_write_attestation`].
///
/// This is the sender-EMIT half of #1801→#1954 (ratified MINIMAL scope,
/// 5-agent vote `w9mr01vi8`): the signature MUST be minted+persisted at the
/// AUTHORING node, never re-minted on a relay hop (a relayer signing over a
/// third-party attribution yields a signature that fails verification against
/// the author's enrolled key — Forged, strictly worse than absent). The
/// standard-base64 encoding byte-matches the receiver's decode
/// (`general_purpose::STANDARD` in `apply_inbound_write_attestation`).
///
/// Idempotent and non-clobbering: an EXISTING `metadata.write_signature`
/// (a relayed third-party row carrying the origin author's signature) is left
/// UNTOUCHED, so an intermediate relay never overwrites a propagated origin
/// signature (item 3). Only self-authored rows that do not already carry a
/// signature get stamped.
//
// M-STRONG-TYPES-GUARD: the field-name is the single `field_names` SSOT const,
// never a scattered literal (pm-v3.1 no-hardcoded-literals). num-* n/a — no
// lossy casts. err-* n/a — infallible (a non-object metadata simply no-ops;
// every write path builds `metadata` as a JSON object).
pub fn persist_write_signature(mem: &mut Memory, signature: &[u8]) {
    use base64::Engine as _;
    let Some(obj) = mem.metadata.as_object_mut() else {
        return;
    };
    // Never clobber a propagated origin signature (item 3).
    if obj.contains_key(crate::models::field_names::WRITE_SIGNATURE) {
        return;
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(signature);
    obj.insert(
        crate::models::field_names::WRITE_SIGNATURE.to_string(),
        serde_json::Value::String(b64),
    );
}

/// #9510 — finish a caller-signed write after [`stamp_attestation_sync`].
///
/// A write signature is admitted to the replay ledger and persisted into
/// `mem.metadata.write_signature` ONLY when `level == AttestLevel::AgentAttested`
/// (verified against a locally bound public key). When `level` is anything else
/// (e.g. `AttestLevel::Claimed` because the agent has no bound key and
/// attestation is not required on the surface), the signature is NEITHER
/// admitted to the replay ledger NOR persisted, and any caller-supplied
/// `metadata.write_signature` is scrubbed so a `claimed` row never carries a
/// stored write signature.
///
/// # Errors
///
/// Propagates [`admit_attested_write_sync`] failures when `level == AgentAttested`.
pub fn finalize_signed_write_sync<C: SyncAttestedWriteLedger + ?Sized>(
    conn: &C,
    mem: &mut Memory,
    agent_id: &str,
    signature: &[u8],
    level: crate::identity::verify::AttestLevel,
) -> std::result::Result<AttestedWriteAdmission, String> {
    if level != crate::identity::verify::AttestLevel::AgentAttested {
        if let Some(obj) = mem.metadata.as_object_mut() {
            obj.remove(crate::models::field_names::WRITE_SIGNATURE);
        }
        return Ok(AttestedWriteAdmission::Fresh);
    }
    let admission = admit_attested_write_sync(conn, agent_id, &mem.created_at, signature)?;
    if matches!(admission, AttestedWriteAdmission::Fresh) {
        if let Some(obj) = mem.metadata.as_object_mut() {
            obj.remove(crate::models::field_names::WRITE_SIGNATURE);
        }
        persist_write_signature(mem, signature);
    }
    Ok(admission)
}

/// #9510 — SAL async twin of [`finalize_signed_write_sync`].
///
/// # Errors
///
/// Propagates [`admit_attested_write_async`] failures when `level == AgentAttested`.
#[cfg(feature = "sal")]
pub async fn finalize_signed_write_async<S: AsyncAttestedWriteLedger + ?Sized>(
    store: &S,
    mem: &mut Memory,
    agent_id: &str,
    signature: &[u8],
    level: crate::identity::verify::AttestLevel,
) -> std::result::Result<AttestedWriteAdmission, String> {
    if level != crate::identity::verify::AttestLevel::AgentAttested {
        if let Some(obj) = mem.metadata.as_object_mut() {
            obj.remove(crate::models::field_names::WRITE_SIGNATURE);
        }
        return Ok(AttestedWriteAdmission::Fresh);
    }
    let admission = admit_attested_write_async(store, agent_id, &mem.created_at, signature).await?;
    if matches!(admission, AttestedWriteAdmission::Fresh) {
        if let Some(obj) = mem.metadata.as_object_mut() {
            obj.remove(crate::models::field_names::WRITE_SIGNATURE);
        }
        persist_write_signature(mem, signature);
    }
    Ok(admission)
}

// ---------------------------------------------------------------------------
// #9948 / #10388 — the ONE attestation rule for an imported link
// ---------------------------------------------------------------------------

/// #10388 — why an imported link landed `unsigned` below the level its bundle
/// claimed. Its signature and `observed_by` bytes are kept either way (3-agent
/// vote (71472661) L-5); only the level is lowered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkLowerCause {
    /// The claim is above `unsigned` but the link carries no signature.
    NoSignature,
    /// The link is signed but the destination holds no public key for its
    /// `observed_by` (or the link names no observer).
    NoEnrolledKey,
    /// The claim is not a level an imported link can prove: an unknown
    /// string, or a level the `memory_links` CHECK triggers refuse
    /// (`signed_by_peer`, `daemon_signed`, `recorder_signed`,
    /// `lineage_signed`). Fail closed: lowered and counted.
    UnprovableLevel,
}

impl std::fmt::Display for LinkLowerCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoSignature => "the link claims a signed level but carries no signature",
            Self::NoEnrolledKey => {
                "the destination holds no enrolled public key for the link's observed_by"
            }
            Self::UnprovableLevel => "the claimed level is not one an imported link can prove",
        })
    }
}

/// #9948 / #10388 — what [`reconcile_imported_link_attestation`] decided for
/// one imported link. The level a link lands at is the level the DESTINATION
/// proves by verifying the signature again; a bundle claim never raises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum LinkAttestDisposition {
    /// The bundle claimed `unsigned` or nothing: the link lands `unsigned`.
    Unsigned,
    /// The signature verified against the destination-held key for
    /// `observed_by` and the claim names the level that key proves.
    Proven(crate::models::AttestLevel),
    /// #10414 M-2 — the signature verified, but the bundle claimed the other
    /// proven level. The link lands at `proven` (derived from whose key
    /// verified), never at the claim; the caller counts it in
    /// `links_attest_relabeled` (3-agent vote (71472661) V-4, V-5).
    Relabeled {
        /// The level the bundle claimed.
        claimed: crate::models::AttestLevel,
        /// The level the destination proves and stores.
        proven: crate::models::AttestLevel,
    },
    /// The claim could not be proven here: the link lands `unsigned` and the
    /// caller counts and names it.
    Lowered(LinkLowerCause),
    /// The signature FAILED against the destination-enrolled key. The link is
    /// never stored at a lower level (the #1464 invariant): the caller skips
    /// it and counts it.
    Forged,
}

impl LinkAttestDisposition {
    /// The level to store, or `None` when the caller must skip the link.
    #[must_use]
    pub fn level(self) -> Option<crate::models::AttestLevel> {
        match self {
            Self::Unsigned | Self::Lowered(_) => Some(crate::models::AttestLevel::Unsigned),
            Self::Proven(level) | Self::Relabeled { proven: level, .. } => Some(level),
            Self::Forged => None,
        }
    }
}

/// #9948 / #10388 — the attestation CLAIM one imported link row makes: the
/// level the bundle states, the signature bytes it carries and the exact
/// pre-image those bytes sign. A live `memory_links` row and an
/// `archived_memory_links` row both reduce to this view, so the ONE rule
/// ([`reconcile_imported_link_claim_with`]) judges every lane alike.
#[derive(Debug, Clone)]
pub struct ImportedLinkClaim<'a> {
    /// The `attest_level` the bundle states, verbatim.
    pub attest_level: Option<&'a str>,
    /// The signature bytes the bundle carries.
    pub signature: Option<&'a [u8]>,
    /// The canonical pre-image the signature must cover.
    pub signable: crate::identity::sign::SignableLink<'a>,
    /// `#10830` (`S3-P2-4`) — endpoint CID mirrors committed in `SignableLinkV2`.
    pub source_cid: Option<&'a str>,
    /// `#10830` (`S3-P2-4`) — endpoint CID mirrors committed in `SignableLinkV2`.
    pub target_cid: Option<&'a str>,
}

impl<'a> ImportedLinkClaim<'a> {
    /// The claim of a live [`crate::models::MemoryLink`]. `created_at` is part
    /// of the pre-image (#3291), exactly as every link writer signs it.
    #[must_use]
    pub fn of_link(link: &'a crate::models::MemoryLink) -> Self {
        Self {
            attest_level: link.attest_level.as_deref(),
            signature: link.signature.as_deref(),
            signable: crate::identity::sign::SignableLink {
                src_id: &link.source_id,
                dst_id: &link.target_id,
                relation: link.relation.as_str(),
                observed_by: link.observed_by.as_deref(),
                created_at: Some(link.created_at.as_str()),
                valid_from: link.valid_from.as_deref(),
                valid_until: link.valid_until.as_deref(),
            },
            source_cid: link.source_cid.as_deref(),
            target_cid: link.target_cid.as_deref(),
        }
    }
}

/// #10414 M-2 — who holds the destination key that verifies a link: the
/// destination's own writer (its private half is in the key directory) or an
/// enrolled peer (only the public half is).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCustody {
    /// The destination holds the private half: a link it verifies was signed
    /// by this destination's own writer key, so it proves `self_signed`.
    Own,
    /// Only the public half is enrolled: the link proves `peer_attested`.
    Peer,
}

impl KeyCustody {
    /// The one level a verified signature under this custody proves.
    #[must_use]
    pub const fn proven_level(self) -> crate::models::AttestLevel {
        match self {
            Self::Own => crate::models::AttestLevel::SelfSigned,
            Self::Peer => crate::models::AttestLevel::PeerAttested,
        }
    }
}

/// #10414 M-2 — a destination-held verifying key and its custody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DestinationKey {
    /// The verifying key enrolled for the link's `observed_by`.
    pub key: ed25519_dalek::VerifyingKey,
    /// Whether the destination also holds its private half.
    pub custody: KeyCustody,
}

/// #10414 M-2 — the destination key for `observed_by` in `dir`, or `None`
/// when no public key is enrolled. The public key is read through
/// [`crate::identity::verify::lookup_peer_public_key_in`] (never the bundle);
/// custody is [`KeyCustody::Own`] only when `<observed_by>.priv` loads and its
/// verifying half equals that public key. Any fault proving the private half
/// (absent, loose mode, unreadable, a mismatched pair) gives
/// [`KeyCustody::Peer`], the lower of the two proven levels (fail closed).
///
/// decision: custody of the private half over equality with the destination's
/// agent id because a restore with the original key under a new agent id would
/// otherwise relabel every link (3-agent vote (71472661) Q2 = A, V-4).
#[must_use]
pub fn destination_link_key_in(observed_by: &str, dir: &std::path::Path) -> Option<DestinationKey> {
    let key = crate::identity::verify::lookup_peer_public_key_in(observed_by, dir)?;
    let own = crate::identity::keypair::load(observed_by, dir).is_ok_and(|kp| {
        kp.private
            .as_ref()
            .is_some_and(|private| private.verifying_key() == key)
    });
    let custody = if own {
        KeyCustody::Own
    } else {
        KeyCustody::Peer
    };
    Some(DestinationKey { key, custody })
}

/// [`destination_link_key_in`] over the destination's default key directory.
#[must_use]
pub fn destination_link_key(observed_by: &str) -> Option<DestinationKey> {
    if observed_by.is_empty() {
        return None;
    }
    let dir = crate::identity::keypair::default_key_dir().ok()?;
    destination_link_key_in(observed_by, &dir)
}

/// #9948 / #10388 — the ONE attestation rule every link-import lane calls
/// (3-agent vote (71472661) V2 / L-3), for a live link. Looks the observer's
/// key up in the destination key directory ([`destination_link_key`]).
pub fn reconcile_imported_link_attestation(
    link: &crate::models::MemoryLink,
) -> LinkAttestDisposition {
    reconcile_imported_link_claim_with(&ImportedLinkClaim::of_link(link), destination_link_key)
}

/// The ONE attestation rule, over a claim view and with the key lookup
/// injected, so the archived lane (string relation, hex signature) and a
/// test naming its own key directory share it.
///
/// #10414 N-3 — a non-empty signature is verified against the destination
/// key first, whatever the claim: one that does not verify is
/// [`LinkAttestDisposition::Forged`] even under an absent or `unsigned`
/// claim, so a forged link is never stored.
///
/// #10414 M-2 — the proven level is derived from whose key verified
/// ([`KeyCustody::proven_level`]); the claim never chooses it. A verified
/// claim naming the other proven level is [`LinkAttestDisposition::Relabeled`].
/// An absent or `unsigned` claim is never raised.
///
/// decision: the destination key directory is the link trust root over
/// bundle-carried `_agents` bindings because #3464 strips unproven bindings
/// on import, so a bundle can never enrol the key that proves its own link.
pub fn reconcile_imported_link_claim_with(
    link: &ImportedLinkClaim<'_>,
    lookup: impl FnOnce(&str) -> Option<DestinationKey>,
) -> LinkAttestDisposition {
    use crate::models::AttestLevel;
    let signature = link.signature.filter(|s| !s.is_empty());
    let mut verified = None;
    if let Some(signature) = signature
        && let Some(dest) = link.signable.observed_by.and_then(lookup)
    {
        let signable_v2 = crate::identity::sign::SignableLinkV2 {
            v1: link.signable.clone(),
            source_cid: link.source_cid,
            target_cid: link.target_cid,
        };
        if crate::identity::verify::verify_link_v2_or_v1(&dest.key, &signable_v2, signature)
            .is_err()
        {
            return LinkAttestDisposition::Forged;
        }
        verified = Some(dest.custody);
    }
    let Some(claim) = link.attest_level else {
        return LinkAttestDisposition::Unsigned;
    };
    let Some(level) = AttestLevel::from_str(claim) else {
        return LinkAttestDisposition::Lowered(LinkLowerCause::UnprovableLevel);
    };
    match level {
        AttestLevel::Unsigned => LinkAttestDisposition::Unsigned,
        AttestLevel::SignedByPeer
        | AttestLevel::DaemonSigned
        | AttestLevel::RecorderSigned
        | AttestLevel::LineageSigned => {
            LinkAttestDisposition::Lowered(LinkLowerCause::UnprovableLevel)
        }
        AttestLevel::SelfSigned | AttestLevel::PeerAttested => {
            if signature.is_none() {
                return LinkAttestDisposition::Lowered(LinkLowerCause::NoSignature);
            }
            let Some(custody) = verified else {
                return LinkAttestDisposition::Lowered(LinkLowerCause::NoEnrolledKey);
            };
            let proven = custody.proven_level();
            if proven == level {
                LinkAttestDisposition::Proven(proven)
            } else {
                LinkAttestDisposition::Relabeled {
                    claimed: level,
                    proven,
                }
            }
        }
    }
}

/// #1751/#1985 — pin the parallel lib-test binary to the explicit
/// permissive opt-out (`AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0`), exactly
/// once per process.
///
/// The #1985 surface-scoped default is REQUIRED on
/// [`WriteSurface::HttpDirect`], so every lib unit test that incidentally
/// stores unsigned through the HTTP create handlers would otherwise be
/// rejected (MCP/CLI unit tests would pass under the unset default, but
/// the pin keeps ALL lib tests deterministic against ambient operator
/// env). The strict-posture rejection paths are covered by the dedicated
/// env-serialised integration binaries
/// (`tests/agent_attestation_integrity.rs`, `tests/config_precedence.rs`,
/// `tests/agent_attestation_postgres.rs`) which own their child-process /
/// guarded env.
///
/// Monotonic set-once discipline (the #1609 rule, updated for the flip):
/// the lib-test binary never sets the flag to a STRICT value and never
/// clears it — every concurrent reader observes either "unset" (before
/// the first gated fixture runs, at which point no gated store has been
/// issued yet) or the stable `"0"`, so no set/restore window can leak a
/// strict posture into a sibling test.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub fn permissive_attestation_for_lib_tests() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: single-shot, before the calling test issues any gated
        // store; the value is never mutated again for the process
        // lifetime, matching the crate's accepted env-in-tests discipline
        // (see `src/cli/store.rs` env-test notes).
        unsafe { std::env::set_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0") };
    });
}

#[cfg(test)]
use write_sign::prepare_signed_store_at;
#[cfg(test)]
#[allow(unsafe_code)]
mod core_tests;
#[cfg(test)]
#[allow(unsafe_code)]
mod import_tests;

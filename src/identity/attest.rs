// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Store-path agent attestation glue (#626 Layer-3, Task 1.3 / C4).
//!
//! Ties the C1-C4 primitives into a single surface the write paths call:
//!
//! - C1 [`crate::identity::sign::SignableWrite`] — the signed surface.
//! - C3 [`crate::db::agent_pubkey`] / [`crate::store::MemoryStore::agent_pubkey`]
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

use anyhow::Result;
use sha2::{Digest, Sha256};

use crate::identity::sign::SignableWrite;
use crate::identity::verify::AttestLevel;
use crate::models::Memory;

/// Bounded freshness window (seconds) for a remote-caller-supplied
/// `created_at` on a *signed* store (#626 Layer-3, C7).
///
/// The signed [`SignableWrite`] envelope commits to `created_at`, which the
/// server normally stamps with `now()`. A remote signer therefore cannot
/// predict it and must supply the timestamp it actually signed. The server
/// adopts that value verbatim only when it falls within ±this many seconds
/// of `now()` — bounding both replay (a stale timestamp) and post-dating (a
/// future timestamp) while leaving room for ordinary clock skew + transit.
pub const ATTEST_CREATED_AT_SKEW_SECS: i64 = 300;

/// #3422 (data-integrity, cross-backend signature stability) — canonicalize a
/// `created_at` into the ONE byte-form BOTH storage backends persist and return
/// verbatim.
///
/// The divergence this closes: [`SignableWrite`] commits to `created_at` as
/// TEXT, and every re-verification (the store gate itself, and
/// `federation_receive::apply_inbound_write_attestation` on a relayed row)
/// re-derives the envelope from the PERSISTED row. SQLite stores `created_at`
/// in a `TEXT` column and returns the attested string byte-for-byte; postgres
/// stores it in `TIMESTAMPTZ` (microsecond int8) and re-renders the readback
/// through `chrono::DateTime::<Utc>::to_rfc3339()`. So a write attested with
/// `"2026-09-01T12:00:00Z"` (or with chrono's 9-digit nanosecond rendering)
/// comes back out of postgres as `"2026-09-01T12:00:00+00:00"` — different
/// bytes, a different canonical CBOR pre-image, and an Ed25519 signature that
/// can never be re-derived from the row again. The receive path then reads the
/// author's genuine signature as FORGED and SKIPS the row: silent, unrecoverable
/// data loss on a value the peer sent correctly.
///
/// The canonical form is `parse-as-RFC3339 → UTC → truncate to microseconds →
/// to_rfc3339()`, i.e. chrono's `SecondsFormat::AutoSi` fractional digits with
/// the `+00:00` offset. That is *exactly* what the postgres readback emits
/// (`store/postgres.rs` maps every `created_at` column through `to_rfc3339()`),
/// so a string equal to its own canonical form survives BOTH backends
/// unchanged: sqlite stores the bytes verbatim, and postgres truncates nothing
/// it has not already truncated and re-renders identically.
///
/// This deliberately differs from #3281's `storage::canonicalize_valid_until_stamp`,
/// which renders the `Z` (zulu) suffix: `valid_until`'s audit-leaf pre-image is
/// derived from the canonical STRING on both backends (never from a DB
/// readback), so #3281 was free to pick the wire-friendlier `Z`. `created_at`
/// has no such freedom — the postgres readback IS the pre-image, and it emits
/// `+00:00`. Rendering `Z` here would re-introduce the very divergence this
/// closes.
///
/// Returns `None` for an unparseable timestamp (the caller refuses; a value
/// postgres would reject at its `::TIMESTAMPTZ` bind must never enter a signed
/// envelope).
#[must_use]
pub fn canonicalize_attested_created_at(raw: &str) -> Option<String> {
    chrono::DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| canonical_created_at_stamp(dt.with_timezone(&chrono::Utc)))
}

/// #3422 — the ONE rendering of an instant, shared by
/// [`canonicalize_attested_created_at`], [`now_attestable_rfc3339`] and the
/// signed-write funnels, so no caller can drift from the storage-stable form.
///
/// Microsecond truncation matches what `TIMESTAMPTZ` durably keeps; `to_rfc3339`
/// (`SecondsFormat::AutoSi`, `+00:00`) matches what the postgres readback
/// re-renders.
#[must_use]
pub(crate) fn canonical_created_at_stamp(instant: chrono::DateTime<chrono::Utc>) -> String {
    crate::storage::truncate_to_microseconds(instant).to_rfc3339()
}

/// #3422 — is `raw` byte-identical to its own canonical form, i.e. will BOTH
/// backends return exactly these bytes after a store/read round-trip?
///
/// This is the fail-closed predicate the signing and signature-adoption funnels
/// gate on: a `created_at` that fails it CANNOT carry a re-derivable signature
/// on postgres, so no signature is ever minted over it and no presented
/// signature is ever accepted for it.
#[must_use]
pub fn created_at_is_storage_stable(raw: &str) -> bool {
    canonicalize_attested_created_at(raw).is_some_and(|canonical| canonical == raw)
}

/// #3422 — `now` in the one storage-stable `created_at` form, for every write
/// funnel that mints a row which may later be signed (directly, or by the
/// federated-consolidate self-attestation on the read-back row).
///
/// `chrono::Utc::now().to_rfc3339()` renders nanoseconds on Linux; postgres
/// `TIMESTAMPTZ` cannot store them, so a row stamped that way is unsignable on
/// a postgres deployment (and a sqlite-authored one becomes unverifiable the
/// moment it federates to a postgres peer).
#[must_use]
pub fn now_attestable_rfc3339() -> String {
    canonical_created_at_stamp(chrono::Utc::now())
}

/// #7565 / #7658 — payload hash of the `memory_link.created` audit row for a
/// consolidate tombstone `derived_from` edge written at `edge_instant`.
///
/// The edge column keeps microseconds, so the pre-image commits to the
/// microsecond-truncated stamp (for `created_at` and `valid_from`); a hash over
/// the untruncated `to_rfc3339()` could not be re-derived from the stored edge.
/// Pure, so a test can feed a fixed instant with sub-microsecond nanoseconds.
///
/// # Errors
///
/// Returns the CBOR encode error.
pub fn consolidate_edge_audit_payload_hash(
    src_id: &str,
    dst_id: &str,
    edge_instant: chrono::DateTime<chrono::Utc>,
) -> Result<Vec<u8>> {
    let stamp = canonical_created_at_stamp(edge_instant);
    let signable = crate::identity::sign::SignableLink {
        src_id,
        dst_id,
        relation: crate::models::MemoryLinkRelation::DerivedFrom.as_str(),
        observed_by: None,
        created_at: Some(stamp.as_str()),
        valid_from: Some(stamp.as_str()),
        valid_until: None,
    };
    let cbor = crate::identity::sign::canonical_cbor(&signable)?;
    Ok(crate::signed_events::payload_hash(&cbor))
}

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
            crate::mcp::param_names::AGENT_ID.to_string(),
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
#[cfg(test)]
pub(crate) fn permissive_attestation_for_lib_tests() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: single-shot, before the calling test issues any gated
        // store; the value is never mutated again for the process
        // lifetime, matching the crate's accepted env-in-tests discipline
        // (see `src/cli/store.rs` env-test notes).
        unsafe { std::env::set_var("AI_MEMORY_REQUIRE_AGENT_ATTESTATION", "0") };
    });
}

/// Validate the transport fields of a *signed* remote store (#626
/// Layer-3, C7) — shared by every write surface that accepts a
/// caller-presented signature (MCP `memory_store`, HTTP
/// `POST /api/v1/memories`, …).
///
/// Decodes the standard-base64 `signature_b64` and checks the paired
/// `created_at` (the signer cannot predict the server clock, so it must
/// supply the timestamp it signed) against the [`ATTEST_CREATED_AT_SKEW_SECS`]
/// freshness window — bounding both replay (a stale timestamp) and
/// post-dating (a future one). On success returns the decoded signature
/// bytes plus the verbatim `created_at` the caller must adopt so the
/// verifier re-derives the identical [`SignableWrite`] envelope.
///
/// #3422 — the accepted set is narrowed to timestamps that are byte-identical
/// to their own [`canonicalize_attested_created_at`] form, i.e. the ONE
/// rendering BOTH backends return unchanged. A `…Z`-suffixed or
/// nanosecond-precision `created_at` is REFUSED with the canonical string to
/// sign instead: postgres stores `created_at` as `TIMESTAMPTZ` and re-renders
/// the readback, so adopting such a value persists a row whose genuine
/// signature can never be re-derived — a silently unverifiable write that the
/// federation receive path drops as forged.
///
/// # Errors
///
/// Returns a human-readable string (suitable for a 4xx wire envelope)
/// when the signature is not valid base64, `created_at` is absent /
/// not RFC3339, the timestamp falls outside the freshness window, or (#3422)
/// it is not the canonical storage-stable rendering of its instant.
pub fn prepare_signed_store<'a>(
    signature_b64: &str,
    created_at: Option<&'a str>,
) -> std::result::Result<(Vec<u8>, &'a str), String> {
    prepare_signed_store_at(signature_b64, created_at, chrono::Utc::now())
}

fn prepare_signed_store_at<'a>(
    signature_b64: &str,
    created_at: Option<&'a str>,
    now: chrono::DateTime<chrono::Utc>,
) -> std::result::Result<(Vec<u8>, &'a str), String> {
    use base64::Engine as _;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .map_err(|e| format!("invalid `signature` (expected standard base64): {e}"))?;
    let created_at = created_at
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "`signature` requires the matching `created_at` (RFC3339) the caller signed".to_string()
        })?;
    let parsed = chrono::DateTime::parse_from_rfc3339(created_at)
        .map_err(|e| format!("invalid `created_at` (expected RFC3339): {e}"))?;
    let delta = now.signed_duration_since(parsed.with_timezone(&chrono::Utc));
    let limit = chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS);
    if delta > limit || delta < -limit {
        return Err(format!(
            "`created_at` is outside the ±{ATTEST_CREATED_AT_SKEW_SECS}s attestation freshness \
             window; refusing to attest a stale or post-dated write"
        ));
    }
    // #3422 — FAIL CLOSED on a `created_at` the storage layer cannot return
    // byte-for-byte. The signed envelope commits to this string as TEXT and
    // every later re-derivation (this gate, and the federation receive path)
    // rebuilds it from the PERSISTED row: sqlite returns the TEXT verbatim,
    // postgres round-trips it through `TIMESTAMPTZ` (microseconds) and
    // re-renders `to_rfc3339()`. Adopting a non-round-trippable string would
    // persist a row whose genuine signature can never be re-derived again —
    // which the receive path reads as FORGED and SKIPS, losing the row. Refuse
    // at the door instead, naming the exact string to sign. Only the CANONICAL
    // form is echoed back (never the caller's raw bytes) so the 4xx envelope
    // cannot be used to reflect arbitrary attacker-chosen text.
    let canonical = canonical_created_at_stamp(parsed.with_timezone(&chrono::Utc));
    if canonical != created_at {
        return Err(format!(
            "`created_at` must be the canonical UTC form both storage backends round-trip \
             byte-for-byte (`{canonical}`): the signed envelope commits to it as TEXT and \
             postgres `TIMESTAMPTZ` cannot return any other rendering of the same instant. \
             Sign and send `{canonical}`"
        ));
    }
    Ok((sig_bytes, created_at))
}

/// SHA-256 over the UTF-8 bytes of `content` — the bounded body commitment
/// that enters the signed [`SignableWrite`] envelope.
#[must_use]
pub fn content_sha256(content: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hasher.finalize().into()
}

/// Sign the attestable surface of `mem` with `keypair`, producing the
/// detached Ed25519 signature the write path presents to the gate (#626
/// Layer-3, Task 1.3 / C5).
///
/// Builds the *same* [`SignableWrite`] envelope that [`stamp_attestation`]
/// re-derives — `agent_id + namespace + title + kind + created_at +
/// sha256(content)` — so the signer and the verifier never drift. The
/// caller passes the resolved `agent_id` explicitly (it already has it)
/// rather than re-reading it from metadata.
///
/// #3422 — FAIL CLOSED: refuses to mint a signature over a `created_at` the
/// storage layer cannot return byte-for-byte
/// ([`created_at_is_storage_stable`]). A signature whose pre-image cannot be
/// re-derived from the persisted row is strictly WORSE than no signature: every
/// receiver re-derives from its own row and reads the author's genuine
/// signature as FORGED, which drops the row. Callers that mint a row
/// themselves must stamp [`now_attestable_rfc3339`] (see `cli::store`,
/// `storage::consolidate`); a caller signing a row read back from storage
/// (`handlers::consolidate_federation`) degrades to an UNSIGNED `claimed` row
/// for a legacy non-canonical timestamp — reduced attestation, never a
/// forged-looking one.
///
/// # Errors
///
/// Surfaces a signing failure (e.g. the keypair is public-only) from
/// [`crate::identity::sign::sign_write`], or (#3422) a `created_at` that is not
/// the canonical storage-stable rendering of its instant.
pub fn sign_memory_write(
    keypair: &crate::identity::keypair::AgentKeypair,
    mem: &Memory,
    agent_id: &str,
) -> Result<Vec<u8>> {
    if !created_at_is_storage_stable(&mem.created_at) {
        return Err(crate::errors::refusal(
            "refusing to sign a write whose `created_at` is not the canonical \
             storage-stable RFC3339 UTC form (#3422): the signature could never be \
             re-derived from the persisted row on a postgres backend",
        ));
    }
    let content_hash = content_sha256(&mem.content);
    let write = SignableWrite {
        agent_id,
        namespace: &mem.namespace,
        title: &mem.title,
        kind: mem.memory_kind.as_str(),
        created_at: &mem.created_at,
        content_sha256: &content_hash,
    };
    crate::identity::sign::sign_write(keypair, &write)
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

/// Fold the storage-funnel credential redaction into `mem` BEFORE the write is
/// signed, so the signed [`SignableWrite`] envelope commits to the SAME
/// `title`/`content` bytes the storage layer will persist.
///
/// Item 4 of the #1801→#1954 corrected design (5-agent vote `w9mr01vi8`): the
/// secret-screen redact (`db::insert` → [`crate::secret_screen::redact_memory_for_storage`])
/// mutates `content` (and `title`/`tags`) AFTER a naive sign, so the signature
/// (over `sha256(content)`) would become UNCONDITIONALLY Forged at every
/// receiver once the stored bytes diverge from the signed bytes. Redacting
/// FIRST guarantees `signed bytes == persisted bytes`; the storage funnel then
/// re-redacts idempotently (a no-op on already-clean bytes).
///
/// Zero-copy on the overwhelmingly common clean path:
/// [`crate::secret_screen::redact_memory_for_storage`] returns `None` (no
/// credential detected, or screening `Off`) and `mem` is left untouched.
pub fn redact_before_sign(mem: &mut Memory) {
    if let Some(redacted) = crate::secret_screen::redact_memory_for_storage(mem) {
        *mem = redacted;
    }
}

/// I/O-free core: resolve the [`AttestLevel`] for `mem` written by
/// `agent_id`, given the agent's bound key + an optional presented signature.
/// Does NOT mutate `mem` (the sibling [`stamp_attestation`] writes the level).
///
/// The signed surface is built from the memory itself —
/// `agent_id + namespace + title + kind + created_at + sha256(content)` —
/// recomputing `sha256(content)` over the PERSISTED bytes (never a presented
/// digest) so the signature commits to the row's identity-bearing fields. The
/// caller supplies `agent_id` explicitly (every write surface already resolved
/// it) rather than re-deriving it from metadata.
///
/// #2863 — factored out of [`stamp_attestation`] so the federation receive path
/// can reuse the EXACT same verification to decide whether to HONOR a
/// cryptographically-attested third-party claim; sharing this one function
/// guarantees the honor decision and the stamped `attest_level` cannot disagree.
///
/// # Errors
///
/// Surfaces [`crate::identity::verify::AttestError`] (forged signature,
/// attestation required but absent, malformed signature, corrupt bound
/// key) as an `anyhow::Error` so the write path rejects the store.
pub fn resolve_write_attest_level(
    mem: &Memory,
    agent_id: &str,
    bound_pubkey_b64: Option<&str>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel> {
    let content_hash = content_sha256(&mem.content);
    let write = SignableWrite {
        agent_id,
        namespace: &mem.namespace,
        title: &mem.title,
        kind: mem.memory_kind.as_str(),
        created_at: &mem.created_at,
        content_sha256: &content_hash,
    };
    crate::identity::verify::attest_write(&write, bound_pubkey_b64, signature, require)
        .map_err(|e| crate::errors::refusal(format!("agent attestation failed: {e}")))
}

/// Resolve the [`AttestLevel`] for `mem` written by `agent_id` (via
/// [`resolve_write_attest_level`]) and, on success, stamp
/// `metadata.attest_level`.
///
/// # Errors
///
/// Surfaces [`crate::identity::verify::AttestError`] (forged signature,
/// attestation required but absent, malformed signature, corrupt bound
/// key) as an `anyhow::Error` so the write path rejects the store.
pub fn stamp_attestation(
    mem: &mut Memory,
    agent_id: &str,
    bound_pubkey_b64: Option<&str>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel> {
    let level = resolve_write_attest_level(mem, agent_id, bound_pubkey_b64, signature, require)?;

    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert(
            "attest_level".to_string(),
            serde_json::Value::String(level.as_str().to_string()),
        );
    }
    Ok(level)
}

/// Re-verify a persisted/imported signature against timestamp-eligible key
/// history. Expanded eligibility can expose the predecessor and successor
/// around a rotation boundary; the signature itself must select exactly one.
/// Live admission must continue to use [`resolve_write_attest_level`] with the
/// current binding instead.
pub fn resolve_historical_write_attest_level(
    mem: &Memory,
    agent_id: &str,
    resolved: Option<&crate::storage::AttestationPubkeyAt>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel> {
    let Some(signature) = signature else {
        return resolve_write_attest_level(mem, agent_id, None, None, require);
    };
    let Some(resolved) = resolved else {
        return resolve_write_attest_level(mem, agent_id, None, Some(signature), require);
    };
    if !resolved.history_exists {
        if resolved.candidate_pubkeys_b64.len() > 1 {
            return Err(crate::errors::refusal(
                "legacy attestation lookup returned multiple keys",
            ));
        }
        return resolve_write_attest_level(
            mem,
            agent_id,
            resolved.candidate_pubkeys_b64.first().map(String::as_str),
            Some(signature),
            require,
        );
    }

    let mut verified = 0_u8;
    for candidate in &resolved.candidate_pubkeys_b64 {
        crate::identity::keypair::decode_public_base64(candidate)
            .map_err(|_| crate::errors::refusal("corrupt pubkey history candidate"))?;
        if resolve_write_attest_level(mem, agent_id, Some(candidate), Some(signature), true).is_ok()
        {
            verified = verified.saturating_add(1);
        }
    }
    match verified {
        1 => Ok(AttestLevel::AgentAttested),
        0 => Err(crate::errors::refusal(
            "no timestamp-eligible history key verifies the write signature",
        )),
        _ => Err(crate::errors::refusal(
            "ambiguous pubkey history: multiple eligible keys verify the signature",
        )),
    }
}

/// [`stamp_attestation`] for persisted/imported historical re-verification.
pub fn stamp_historical_attestation(
    mem: &mut Memory,
    agent_id: &str,
    resolved: Option<&crate::storage::AttestationPubkeyAt>,
    signature: Option<&[u8]>,
    require: bool,
) -> Result<AttestLevel> {
    let level = resolve_historical_write_attest_level(mem, agent_id, resolved, signature, require)?;
    if let Some(obj) = mem.metadata.as_object_mut() {
        obj.insert(
            crate::models::field_names::ATTEST_LEVEL.to_string(),
            serde_json::Value::String(level.as_str().to_string()),
        );
    }
    Ok(level)
}

/// CLI / direct-connection wrapper: resolve the bound key via
/// [`crate::db::agent_pubkey`] and stamp the attestation on `mem`.
///
/// # Errors
///
/// Propagates a key-lookup failure or a gate rejection.
pub fn stamp_attestation_sync(
    conn: &rusqlite::Connection,
    mem: &mut Memory,
    agent_id: &str,
    signature: Option<&[u8]>,
    surface: WriteSurface,
) -> Result<AttestLevel> {
    let bound = crate::db::agent_pubkey(conn, agent_id)?;
    let require = require_agent_attestation_for(surface);
    stamp_attestation(mem, agent_id, bound.as_deref(), signature, require)
}

/// MCP / HTTP wrapper: resolve the bound key via
/// [`crate::store::MemoryStore::agent_pubkey`] and stamp the attestation
/// on `mem`.
///
/// Gated on the `sal` feature because the `MemoryStore` trait lives
/// under the SAL boundary (`#[cfg(feature = "sal")] pub mod store`).
///
/// # Errors
///
/// Propagates a key-lookup failure or a gate rejection.
#[cfg(feature = "sal")]
pub async fn stamp_attestation_async(
    store: &dyn crate::store::MemoryStore,
    mem: &mut Memory,
    agent_id: &str,
    signature: Option<&[u8]>,
    surface: WriteSurface,
) -> Result<AttestLevel> {
    let bound = store
        .agent_pubkey(agent_id)
        .await
        .map_err(|e| anyhow::anyhow!("resolve bound agent pubkey: {e}"))?;
    let require = require_agent_attestation_for(surface);
    stamp_attestation(mem, agent_id, bound.as_deref(), signature, require)
}
// ---------------------------------------------------------------------------
// #3421 — the ONE import-attestation reconciliation funnel
// ---------------------------------------------------------------------------

/// #3421 — why an imported row could NOT keep the attestation the wire
/// asserted, and therefore landed `attest_level="claimed"` with any presented
/// `write_signature` dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportClaimedCause {
    /// The staged row carries no non-empty `metadata.agent_id`, so there is no
    /// principal whose enrolled key could verify anything.
    NoAttributedAuthor,
    /// The row was RE-OWNED by the import (`original_claim != attributed`).
    /// The [`SignableWrite`] envelope commits to `agent_id`, so the ORIGINAL
    /// author's signature can never re-derive from the re-owned row — keeping
    /// it would assert an attestation no principal ever minted.
    Reattributed,
    /// The attributed author has no destination-enrolled key, or the row
    /// presented no signature at all.
    Unverifiable,
}

impl std::fmt::Display for ImportClaimedCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::NoAttributedAuthor => "the row carries no attributed author",
            Self::Reattributed => {
                "the row was re-owned by the import, so the original author's signature \
                 can never re-derive from it"
            }
            Self::Unverifiable => {
                "the destination has no enrolled key for the attributed author, or no \
                 signature was presented"
            }
        };
        f.write_str(s)
    }
}

/// #3421 — why an imported row must be SKIPPED entirely rather than landed at
/// a lower attestation level.
///
/// A presented-but-bad signature is NEVER silently downgraded (the #1464
/// invariant): a deliberately bad signature must not launder into a stored row
/// as a merely-`claimed` write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportSkipCause {
    /// `metadata.write_signature` is present but is not a JSON string.
    NonStringSignature,
    /// `metadata.write_signature` is a string but is not standard base64, or
    /// does not decode to exactly [`crate::identity::verify::SIGNATURE_LEN`]
    /// bytes.
    MalformedSignature,
    /// The presented signature was verified against the destination-enrolled
    /// key for the attributed author and FAILED.
    ForgedSignature,
}

impl std::fmt::Display for ImportSkipCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::NonStringSignature => "presented write_signature has a non-string shape",
            Self::MalformedSignature => "presented write_signature is malformed",
            Self::ForgedSignature => {
                "presented write_signature failed verification against the \
                 destination-enrolled author key (forged; never downgraded)"
            }
        };
        f.write_str(s)
    }
}

/// #3421 — what [`reconcile_imported_attestation`] decided for one staged row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportAttestDisposition {
    /// The row asserted no `attest_level` and presented no `write_signature`,
    /// so the attestation keys were left exactly as they arrived (absent reads
    /// as `claimed` on every trust surface). Note the wire identity-key claim
    /// may still have been stripped — see `strip_wire_identity_key`.
    LeftAsIs,
    /// The row landed `attest_level="claimed"` and any presented
    /// `write_signature` was removed.
    Claimed(ImportClaimedCause),
    /// The presented signature verified against the destination-enrolled key
    /// for the attributed author: `attest_level="agent_attested"` is genuine
    /// and the signature was kept.
    Attested,
    /// The row must NOT be stored. The caller skips it (per-row disposition).
    Skipped(ImportSkipCause),
}

/// #3421 — the decision [`reconcile_imported_attestation`] reached, plus the
/// one fact every caller needs for its own reporting: whether the WIRE claimed
/// `agent_attested` (so a `Claimed` disposition is a DOWNGRADE worth counting
/// and warning about, not a routine absence).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportAttestOutcome {
    /// What was decided for the row.
    pub disposition: ImportAttestDisposition,
    /// `true` when the incoming (unauthenticated) metadata asserted
    /// `attest_level = "agent_attested"`.
    pub wire_asserted_attested: bool,
}

impl ImportAttestOutcome {
    /// `true` when the row may be stored; `false` when the caller MUST skip it.
    #[must_use]
    pub fn keep_row(self) -> bool {
        !matches!(self.disposition, ImportAttestDisposition::Skipped(_))
    }

    /// `Some(cause)` when the wire asserted `agent_attested` but the row landed
    /// `claimed` — the countable, warn-worthy downgrade.
    #[must_use]
    pub fn downgraded(self) -> Option<ImportClaimedCause> {
        match self.disposition {
            ImportAttestDisposition::Claimed(cause) if self.wire_asserted_attested => Some(cause),
            _ => None,
        }
    }

    /// `Some(cause)` when the row must be skipped.
    #[must_use]
    pub fn skipped(self) -> Option<ImportSkipCause> {
        match self.disposition {
            ImportAttestDisposition::Skipped(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Return the attributed author only when inbound-attestation reconciliation
/// can reach cryptographic verification and therefore needs a destination
/// history lookup.
///
/// Callers run this only after all signed-field sanitization. Unsigned rows,
/// malformed/non-string signatures, author-less rows, and re-attributed rows
/// have deterministic dispositions that do not consult a key. Avoiding that
/// unnecessary lookup prevents attacker-controlled `created_at` or unrelated
/// history corruption from turning those per-row dispositions into a
/// batch-wide denial of service. Import, sync, and federation callers share
/// this predicate after their surface-specific signed-field sanitization.
#[must_use]
pub fn presented_attestation_author_needing_bound_key<'a>(
    staged: &'a Memory,
    original_claim: Option<&str>,
) -> Option<&'a str> {
    use base64::Engine as _;

    let attributed = staged
        .metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .filter(|author| !author.is_empty());
    let Some(attributed) = attributed else {
        return None;
    };
    if original_claim.is_some_and(|claim| claim != attributed) {
        return None;
    }
    staged
        .metadata
        .get(crate::models::field_names::WRITE_SIGNATURE)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|encoded| encoded.len() == 4 * crate::identity::verify::SIGNATURE_LEN.div_ceil(3))
        .and_then(|encoded| {
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .ok()
        })
        .filter(|signature| signature.len() == crate::identity::verify::SIGNATURE_LEN)
        .map(|_| attributed)
}

/// #3421 — re-derive a staged IMPORTED row's attestation from what the
/// DESTINATION can verify, never from the wire.
///
/// This is the ONE funnel every import surface calls (the CLI/portability
/// bundle route via `portability::import::apply_import_attestation`, the HTTP
/// `POST /api/v1/import` admin route via `handlers::admin::import_memories`),
/// so a new import surface cannot re-introduce the #3421 forge primitive: an
/// unauthenticated body that carries `attest_level="agent_attested"` plus some
/// other principal's `write_signature`, re-owned to the importing admin, is a
/// durable attestation NO principal ever minted.
///
/// Behaviour, in order (the federation
/// `federation_receive::apply_inbound_write_attestation` discipline, reused
/// through the same [`stamp_attestation`] gate):
///
/// 1. When `strip_wire_identity_key`, the wire `metadata.agent_pubkey` claim is
///    REMOVED — unauthenticated input must never seed the destination's
///    enrolled-key lookup surface.
/// 2. Fast path: a row that neither asserts an `attest_level` nor presents a
///    `write_signature` is left byte-identical
///    ([`ImportAttestDisposition::LeftAsIs`]).
/// 3. A presented `write_signature` that is not a string, not base64, or not
///    exactly [`crate::identity::verify::SIGNATURE_LEN`] bytes SKIPS the row —
///    a bad signature is never read as an absent one.
/// 4. The re-attribution rule: a row whose identity was restamped
///    (`original_claim != attributed`) can never verify the ORIGINAL claimant's
///    signature against the new attribution — it lands `claimed`.
/// 5. Otherwise the presented signature is verified against
///    `resolved_pubkeys`, which the caller resolved from destination key
///    history at this row's signed `created_at` immediately before invoking
///    this funnel. Exactly one timestamp-eligible key must verify: valid →
///    `agent_attested`
///    with the signature kept; absent signature / unenrolled author →
///    `claimed`; presented-but-FORGED → the row is SKIPPED, never downgraded.
///
/// `staged.metadata` is mutated in place for every disposition except
/// [`ImportAttestDisposition::LeftAsIs`] (and the step-1 strip). A SKIPPED
/// row's metadata may already have been touched — callers must discard the row,
/// not store it.
#[must_use]
pub fn reconcile_imported_attestation(
    staged: &mut Memory,
    original_claim: Option<&str>,
    strip_wire_identity_key: bool,
    resolved_pubkeys: Option<&crate::storage::AttestationPubkeyAt>,
) -> ImportAttestOutcome {
    use crate::models::field_names;

    let wire_asserted_attested = staged
        .metadata
        .get(field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str)
        == Some(AttestLevel::AgentAttested.as_str());
    let wire_has_attest_level = staged.metadata.get(field_names::ATTEST_LEVEL).is_some();
    let outcome = |disposition| ImportAttestOutcome {
        disposition,
        wire_asserted_attested,
    };

    // (1) Strip the wire identity-key claim under the restamp posture.
    if strip_wire_identity_key
        && let Some(obj) = staged.metadata.as_object_mut()
        && obj.remove(field_names::AGENT_PUBKEY).is_some()
    {
        tracing::warn!(
            target: "ai_memory::identity::attest",
            memory_id = %staged.id,
            "imported memory carried a wire agent_pubkey identity-key claim — stripped \
             (unauthenticated input must not seed the enrolled-key surface; #3421)"
        );
    }

    let presented_sig: Option<Vec<u8>> = match staged.metadata.get(field_names::WRITE_SIGNATURE) {
        None => None,
        Some(serde_json::Value::String(encoded)) => {
            use base64::Engine as _;
            match base64::engine::general_purpose::STANDARD.decode(encoded.trim()) {
                Ok(signature) if signature.len() == crate::identity::verify::SIGNATURE_LEN => {
                    Some(signature)
                }
                Ok(_) | Err(_) => {
                    return outcome(ImportAttestDisposition::Skipped(
                        ImportSkipCause::MalformedSignature,
                    ));
                }
            }
        }
        Some(_) => {
            return outcome(ImportAttestDisposition::Skipped(
                ImportSkipCause::NonStringSignature,
            ));
        }
    };

    // (2) Byte-preserving fast path: nothing asserted, nothing presented.
    if !wire_has_attest_level && presented_sig.is_none() {
        return outcome(ImportAttestDisposition::LeftAsIs);
    }

    let land_claimed = |staged: &mut Memory| {
        if let Some(obj) = staged.metadata.as_object_mut() {
            obj.remove(field_names::WRITE_SIGNATURE);
            obj.insert(
                field_names::ATTEST_LEVEL.to_string(),
                serde_json::Value::String(AttestLevel::Claimed.as_str().to_string()),
            );
        }
    };

    let attributed = staged
        .metadata
        .get(crate::META_KEY_AGENT_ID)
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string);
    let Some(attributed) = attributed.filter(|a| !a.is_empty()) else {
        land_claimed(staged);
        return outcome(ImportAttestDisposition::Claimed(
            ImportClaimedCause::NoAttributedAuthor,
        ));
    };

    // (4) The re-attribution rule.
    if original_claim.is_some_and(|c| c != attributed) {
        land_claimed(staged);
        return outcome(ImportAttestDisposition::Claimed(
            ImportClaimedCause::Reattributed,
        ));
    }

    // (5) The caller resolves this row's authoritative history window
    // immediately before verification. Once v97 history exists the resolver
    // never substitutes a different current key for this instant; only a
    // legacy identity with no history at all may contribute its flat key.
    match stamp_historical_attestation(
        staged,
        &attributed,
        resolved_pubkeys,
        presented_sig.as_deref(),
        false,
    ) {
        Ok(AttestLevel::AgentAttested) => outcome(ImportAttestDisposition::Attested),
        Ok(_) => {
            // `stamp_attestation` already stamped `claimed`; drop the
            // signature it could not stand behind.
            if let Some(obj) = staged.metadata.as_object_mut() {
                obj.remove(field_names::WRITE_SIGNATURE);
            }
            outcome(ImportAttestDisposition::Claimed(
                ImportClaimedCause::Unverifiable,
            ))
        }
        Err(_) => outcome(ImportAttestDisposition::Skipped(
            ImportSkipCause::ForgedSignature,
        )),
    }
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
        }
    }

    /// The claim of an `archived_memory_links` bundle row. Its relation is
    /// the free string the archive table holds and its signature is hex on
    /// the wire; the pre-image is the same one the live row signed.
    #[must_use]
    pub fn of_archived(link: &'a crate::portability::dto::ArchivedMemoryLinkDto) -> Self {
        Self {
            attest_level: link.attest_level.as_deref(),
            signature: link.signature.as_ref().map(|s| s.0.as_slice()),
            signable: crate::identity::sign::SignableLink {
                src_id: &link.source_id,
                dst_id: &link.target_id,
                relation: &link.relation,
                observed_by: link.observed_by.as_deref(),
                created_at: Some(link.created_at.as_str()),
                valid_from: link.valid_from.as_deref(),
                valid_until: link.valid_until.as_deref(),
            },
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
        if crate::identity::verify::verify(&dest.key, &link.signable, signature).is_err() {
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

// ---------------------------------------------------------------------------
// #3419 — admit-once replay guard for attested direct writes
// ---------------------------------------------------------------------------

/// #3419 — stable error slug for a refused REPLAY of an attested write
/// envelope. Handlers map it to `409 CONFLICT`; the MCP surface returns it as
/// a plain error string.
pub const ATTESTED_WRITE_REPLAY_CODE: &str = "ATTESTED_WRITE_REPLAY";

/// #3419 — the wire refusal for a replayed attested write. Names the remedy
/// (re-sign with a fresh `created_at`) so a legitimate client that lost its
/// response can make progress instead of guessing.
pub const ATTESTED_WRITE_REPLAY_REFUSAL: &str = "ATTESTED_WRITE_REPLAY: this signed write envelope has already been accepted by this \
     node. An Ed25519 signature is re-verifiable forever, so a signed envelope is \
     SINGLE-USE: re-sign the write with a fresh `created_at` to submit it again.";

/// #3419 — the wire refusal when the durable replay ledger cannot be consulted.
///
/// Fail CLOSED: with no ledger there is no way to tell a first submission from
/// a captured replay, and admitting the write would mint an `agent_attested`
/// row this node cannot stand behind. Degrade (refuse the write), never corrupt
/// (accept a possible replay).
pub const ATTESTED_WRITE_LEDGER_UNAVAILABLE: &str = "ATTESTED_WRITE_LEDGER_UNAVAILABLE: the durable \
     attested-write replay ledger could not be consulted, so this node cannot tell a first \
     submission from a replay; refusing the signed write (fail-closed).";

/// #3419 — outcome of consulting the durable attested-write replay ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestedWriteAdmission {
    /// The first time this node has seen this envelope. It was recorded; the
    /// write may proceed.
    Fresh,
    /// This exact envelope was already accepted. The caller MUST refuse the
    /// write.
    Replay,
}

/// #3419 — the 32-byte fingerprint of ONE attested write envelope.
///
/// `SHA-256` over the length-prefixed `(agent_id, created_at, signature)`
/// triple, matching the [`crate::identity::replay::ReplayCache`] house style:
/// every component is prefixed with its big-endian `u32` length so
/// `("ab", "c")` and `("a", "bc")` can never collide.
///
/// The signature alone would already identify the envelope — Ed25519 signing is
/// deterministic (RFC 8032), so re-submitting a captured body presents
/// byte-identical signature bytes, and any HONEST second write differs in at
/// least one signed field and therefore signs differently. `agent_id` and
/// `created_at` are folded in anyway so the ledger row is self-describing for
/// forensics and so a signature captured from one signer can never be charged
/// to another.
#[must_use]
pub fn attested_write_fingerprint(agent_id: &str, created_at: &str, signature: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in [agent_id.as_bytes(), created_at.as_bytes(), signature] {
        // A component longer than u32::MAX cannot occur: `agent_id` is capped
        // by `validate_agent_id`, `created_at` is an RFC3339 stamp, and the
        // signature is a fixed 64 bytes. Saturate rather than truncate so the
        // length prefix can never wrap into a colliding value.
        let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
        hasher.update(len.to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// #3419 — SQLite / direct-connection admit-once gate for an attested write.
///
/// Consults (and, on a first sighting, extends) the durable
/// `attested_write_ledger` so a captured signed body cannot be re-submitted
/// inside the ±[`ATTEST_CREATED_AT_SKEW_SECS`] freshness window. This is the
/// piece [`prepare_signed_store`] structurally cannot provide: that funnel is
/// I/O-free and only bounds the envelope's AGE, and an Ed25519 signature stays
/// verifiable forever — so before #3419 the same captured
/// `POST /api/v1/memories` body verified an unbounded number of times inside
/// the window, minting duplicate rows or RESURRECTING a deleted memory, each
/// landing `attest_level="agent_attested"` with a genuine signature.
///
/// Call it AFTER the signature has verified ([`stamp_attestation_sync`]) and
/// immediately BEFORE the row is stored, so a forged or malformed submission
/// never reaches the ledger.
///
/// # Single-use envelopes
///
/// Admission is recorded before the store lands, which is the fail-CLOSED
/// direction: a crash (or a downstream refusal) between admission and the write
/// leaves the envelope spent, so a retry is REFUSED with
/// [`ATTESTED_WRITE_REPLAY_REFUSAL`] naming the remedy — loudly losing an
/// envelope, never silently admitting a replay. Clients re-sign with a fresh
/// `created_at`; that is what a nonce is.
///
/// # Errors
///
/// Returns [`ATTESTED_WRITE_LEDGER_UNAVAILABLE`] when the ledger cannot be
/// consulted. Callers MUST refuse the write on this error.
pub fn admit_attested_write_sync(
    conn: &rusqlite::Connection,
    agent_id: &str,
    created_at: &str,
    signature: &[u8],
) -> std::result::Result<AttestedWriteAdmission, String> {
    let fingerprint = attested_write_fingerprint(agent_id, created_at, signature);
    match crate::storage::admit_attested_write(conn, &fingerprint, agent_id, created_at) {
        Ok(true) => Ok(AttestedWriteAdmission::Fresh),
        Ok(false) => Ok(AttestedWriteAdmission::Replay),
        Err(e) => {
            tracing::error!(
                target: "ai_memory::identity::attest",
                agent_id = %agent_id,
                err = %e,
                "#3419: attested-write replay ledger unavailable; refusing the signed write \
                 (fail-closed)"
            );
            Err(ATTESTED_WRITE_LEDGER_UNAVAILABLE.to_string())
        }
    }
}

/// #3419 — SAL admit-once gate for an attested write, the async twin of
/// [`admit_attested_write_sync`].
///
/// Routes through [`crate::store::MemoryStore::admit_attested_write`] so the
/// ledger lives in the SAME backend as the memories it protects: a postgres
/// deployment gets a postgres ledger, not a sqlite sidecar that would leave the
/// SAL write surfaces unguarded.
///
/// # Errors
///
/// Returns [`ATTESTED_WRITE_LEDGER_UNAVAILABLE`] when the ledger cannot be
/// consulted — including a backend whose adapter does not implement it, whose
/// trait default REFUSES rather than permitting. Callers MUST refuse the write.
#[cfg(feature = "sal")]
pub async fn admit_attested_write_async(
    store: &dyn crate::store::MemoryStore,
    agent_id: &str,
    created_at: &str,
    signature: &[u8],
) -> std::result::Result<AttestedWriteAdmission, String> {
    let fingerprint = attested_write_fingerprint(agent_id, created_at, signature);
    match store
        .admit_attested_write(&fingerprint, agent_id, created_at)
        .await
    {
        Ok(true) => Ok(AttestedWriteAdmission::Fresh),
        Ok(false) => Ok(AttestedWriteAdmission::Replay),
        Err(e) => {
            tracing::error!(
                target: "ai_memory::identity::attest",
                agent_id = %agent_id,
                err = %e,
                "#3419: attested-write replay ledger unavailable; refusing the signed write \
                 (fail-closed)"
            );
            Err(ATTESTED_WRITE_LEDGER_UNAVAILABLE.to_string())
        }
    }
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
pub fn finalize_signed_write_sync(
    conn: &rusqlite::Connection,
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
pub async fn finalize_signed_write_async(
    store: &dyn crate::store::MemoryStore,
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
// #3420 — attestation reconciliation across an UPDATE
// ---------------------------------------------------------------------------

/// #3420 — the exact field set the signed [`SignableWrite`] envelope commits
/// to, captured BEFORE and AFTER an update so a funnel can decide whether a
/// carried `write_signature` can still be re-derived from the row it now
/// describes.
///
/// The envelope commits to
/// `agent_id + namespace + title + kind + created_at + sha256(content)`
/// (see [`sign_memory_write`] / [`resolve_write_attest_level`]);
/// `content` is compared verbatim here rather than by digest because equal
/// bytes trivially imply an equal digest and an unequal one is what matters.
/// Every update funnel supplies both snapshots so no site can silently forget
/// a field the envelope covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedEnvelopeFields<'a> {
    /// `metadata.agent_id` — the row's immutable author.
    pub agent_id: &'a str,
    /// The row's namespace.
    pub namespace: &'a str,
    /// The row's title.
    pub title: &'a str,
    /// [`crate::models::MemoryKind::as_str`] for the row.
    pub kind: &'a str,
    /// The row's `created_at` (RFC3339, as persisted).
    pub created_at: &'a str,
    /// The row's persisted content bytes.
    pub content: &'a str,
}

/// #3420 — the attestation an updated row is ENTITLED to carry.
///
/// The substrate — never the caller — decides this. An update can only ever
/// PRESERVE the attestation the stored row already had (when the signed
/// envelope is untouched) or LOSE it (when the envelope is rewritten). It can
/// never mint one: a caller-supplied `attest_level` / `write_signature` in an
/// update patch is not evidence of anything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntitledAttestation {
    /// The `metadata.attest_level` the row may carry, if any.
    pub attest_level: Option<String>,
    /// The `metadata.write_signature` the row may carry, if any.
    pub write_signature: Option<String>,
}

impl EntitledAttestation {
    /// The JSON object to overlay onto a row's metadata after the update's own
    /// attestation keys have been removed. `{}` when the row is entitled to no
    /// attestation at all.
    #[must_use]
    pub fn as_overlay(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        if let Some(level) = &self.attest_level {
            obj.insert(
                crate::models::field_names::ATTEST_LEVEL.to_string(),
                serde_json::Value::String(level.clone()),
            );
        }
        if let Some(sig) = &self.write_signature {
            obj.insert(
                crate::models::field_names::WRITE_SIGNATURE.to_string(),
                serde_json::Value::String(sig.clone()),
            );
        }
        serde_json::Value::Object(obj)
    }

    /// `true` when the stored row carried an attestation that this update
    /// DROPS — the warn-worthy, audit-worthy transition.
    #[must_use]
    pub fn is_downgrade_from(&self, existing_metadata: &serde_json::Value) -> bool {
        let had_attested = existing_metadata
            .get(crate::models::field_names::ATTEST_LEVEL)
            .and_then(serde_json::Value::as_str)
            == Some(AttestLevel::AgentAttested.as_str());
        had_attested && self.attest_level.as_deref() != Some(AttestLevel::AgentAttested.as_str())
    }
}

/// #3420 — decide the attestation an updated row is entitled to.
///
/// `PUT /api/v1/memories/{id}` (and its MCP / CLI twins) can rewrite `title`,
/// `content` and `namespace` — all of which sit INSIDE the signed
/// [`SignableWrite`] envelope — while #3015 deliberately preserves
/// `metadata.attest_level` / `metadata.write_signature` across the patch. The
/// combination stored a row asserting `agent_attested` beside a signature that
/// can never again be re-derived from it: unverifiable-by-construction, yet
/// believed by every trust surface that reads `attest_level`
/// (`row_is_agent_attested`, federation relay under
/// `AI_MEMORY_FED_REQUIRE_WRITE_SIG=1`, the attestation census).
///
/// The rule, in one line: **an update preserves the stored row's attestation
/// while the signed envelope is intact, drops it to `claimed` when the
/// envelope is rewritten, and can never mint one.**
///
/// * envelope intact → the STORED row's `(attest_level, write_signature)`,
///   verbatim (this is the #3015 preservation, now stated as an entitlement so
///   a caller-supplied value can never stand in for it);
/// * envelope rewritten and the stored row carried an attestation → `claimed`
///   with NO signature (degrade, never corrupt: attestation is only ever lost
///   across a caller mutation, exactly like
///   [`crate::identity::downgrade_loader_attest_on_caller_mutation`]);
/// * envelope rewritten and the stored row carried nothing → nothing.
///
/// The caller re-attests a rewritten row by re-storing it through a signed
/// write funnel; an update surface has no signature channel and must never
/// pretend otherwise.
#[must_use]
pub fn entitled_update_attestation(
    existing_metadata: &serde_json::Value,
    before: SignedEnvelopeFields<'_>,
    after: SignedEnvelopeFields<'_>,
) -> EntitledAttestation {
    let stored_level = existing_metadata
        .get(crate::models::field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string);
    let stored_sig = existing_metadata
        .get(crate::models::field_names::WRITE_SIGNATURE)
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string);
    if before == after {
        return EntitledAttestation {
            attest_level: stored_level,
            write_signature: stored_sig,
        };
    }
    if stored_level.is_none() && stored_sig.is_none() {
        return EntitledAttestation::default();
    }
    EntitledAttestation {
        attest_level: Some(AttestLevel::Claimed.as_str().to_string()),
        write_signature: None,
    }
}

/// #3420 — force `metadata`'s attestation keys to `entitled`.
///
/// Returns `None` when `metadata` already carries EXACTLY the entitled pair —
/// the overwhelmingly common path, kept zero-copy (the
/// [`redact_before_sign`] idiom). Otherwise returns the corrected clone the
/// update funnel must persist instead.
///
/// A non-object `metadata` that is entitled to nothing is left alone; one that
/// is entitled to an attestation is promoted to an object carrying it, so the
/// entitlement can never be silently dropped by a malformed patch.
#[must_use]
pub fn apply_entitled_attestation(
    metadata: &serde_json::Value,
    entitled: &EntitledAttestation,
) -> Option<serde_json::Value> {
    use crate::models::field_names;
    let current_level = metadata
        .get(field_names::ATTEST_LEVEL)
        .and_then(serde_json::Value::as_str);
    let current_sig = metadata
        .get(field_names::WRITE_SIGNATURE)
        .and_then(serde_json::Value::as_str);
    if current_level == entitled.attest_level.as_deref()
        && current_sig == entitled.write_signature.as_deref()
    {
        return None;
    }
    let mut corrected = if metadata.is_object() {
        metadata.clone()
    } else {
        serde_json::Value::Object(serde_json::Map::new())
    };
    let obj = corrected.as_object_mut()?;
    obj.remove(field_names::ATTEST_LEVEL);
    obj.remove(field_names::WRITE_SIGNATURE);
    if let Some(level) = &entitled.attest_level {
        obj.insert(
            field_names::ATTEST_LEVEL.to_string(),
            serde_json::Value::String(level.clone()),
        );
    }
    if let Some(sig) = &entitled.write_signature {
        obj.insert(
            field_names::WRITE_SIGNATURE.to_string(),
            serde_json::Value::String(sig.clone()),
        );
    }
    Some(corrected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::keypair;
    use crate::identity::sign;
    use crate::models::{MemoryKind, Tier};

    /// #3018 (4) — the durable reflect-funnel stamp fills an UNSET
    /// `attest_level` with `claimed`, but NEVER overwrites an existing value
    /// (insert-if-absent). This is the structural downgrade guard: a stamp
    /// that runs after an upstream `agent_attested` cannot demote it, and the
    /// fail-closed reject a verified signed write produced is never masked.
    #[test]
    fn stamp_claimed_if_absent_fills_only_when_unset_3018() {
        // Unset → filled with claimed.
        let mut empty = serde_json::json!({});
        stamp_claimed_if_absent(&mut empty);
        assert_eq!(empty["attest_level"].as_str(), Some("claimed"));

        // Already claimed → left claimed (idempotent, no double work).
        let mut claimed = serde_json::json!({ "attest_level": "claimed" });
        stamp_claimed_if_absent(&mut claimed);
        assert_eq!(claimed["attest_level"].as_str(), Some("claimed"));

        // Already agent_attested → NEVER downgraded to claimed.
        let mut attested = serde_json::json!({ "attest_level": "agent_attested" });
        stamp_claimed_if_absent(&mut attested);
        assert_eq!(
            attested["attest_level"].as_str(),
            Some("agent_attested"),
            "insert-if-absent must never downgrade agent_attested -> claimed"
        );

        // Non-object metadata is left untouched (never panics).
        let mut arr = serde_json::json!([1, 2, 3]);
        stamp_claimed_if_absent(&mut arr);
        assert!(arr.is_array());
    }

    // ---- #3422: cross-backend `created_at` byte-stability -------------------

    /// #3422 — the canonical form is EXACTLY what the postgres readback emits:
    /// `+00:00` offset, `AutoSi` fractional digits, microsecond precision.
    /// Every non-canonical rendering of the same instant maps onto it.
    #[test]
    fn canonicalize_attested_created_at_maps_every_rendering_onto_one_form_3422() {
        for raw in [
            // `Z` (zulu) suffix — the shape the HTTP sweep caught.
            "2026-09-01T12:00:00Z",
            // Non-UTC offset: the same instant, a different local rendering.
            "2026-09-01T14:00:00+02:00",
            // Already canonical.
            "2026-09-01T12:00:00+00:00",
        ] {
            assert_eq!(
                canonicalize_attested_created_at(raw).as_deref(),
                Some("2026-09-01T12:00:00+00:00"),
                "{raw} must canonicalize onto the postgres readback form"
            );
        }
        // Sub-microsecond digits cannot survive `TIMESTAMPTZ`; they truncate.
        assert_eq!(
            canonicalize_attested_created_at("2026-09-01T12:00:00.123456789Z").as_deref(),
            Some("2026-09-01T12:00:00.123456+00:00")
        );
        // `AutoSi` renders the shortest exact width (0/3/6 digits).
        assert_eq!(
            canonicalize_attested_created_at("2026-09-01T12:00:00.000Z").as_deref(),
            Some("2026-09-01T12:00:00+00:00")
        );
        assert_eq!(
            canonicalize_attested_created_at("2026-09-01T12:00:00.100000Z").as_deref(),
            Some("2026-09-01T12:00:00.100+00:00")
        );
        // Unparseable → None (postgres would reject it at the bind anyway).
        assert!(canonicalize_attested_created_at("2026-09-01 noon").is_none());
        assert!(canonicalize_attested_created_at("").is_none());
    }

    /// #3422 — canonicalization is IDEMPOTENT, which is what makes
    /// `created_at_is_storage_stable` a fixpoint test rather than a
    /// hand-enumerated pattern list.
    #[test]
    fn canonicalize_attested_created_at_is_idempotent_3422() {
        for raw in [
            "2026-09-01T12:00:00Z",
            "2026-09-01T14:00:00+02:00",
            "2026-09-01T12:00:00.123456789Z",
            "2026-09-01T12:00:00.000Z",
            "1999-12-31T23:59:59.999999Z",
        ] {
            let once = canonicalize_attested_created_at(raw).expect("parses");
            let twice = canonicalize_attested_created_at(&once).expect("re-parses");
            assert_eq!(once, twice, "canonicalization must be a fixpoint for {raw}");
            assert!(
                created_at_is_storage_stable(&once),
                "the canonical form must itself be storage-stable"
            );
        }
    }

    /// #3422 — `now_attestable_rfc3339` is storage-stable by construction, so
    /// every row minted with it is signable on BOTH backends. (The bare
    /// `chrono::Utc::now().to_rfc3339()` it replaces is NOT: on Linux it
    /// renders nanoseconds, which postgres `TIMESTAMPTZ` silently drops.)
    #[test]
    fn now_attestable_rfc3339_is_storage_stable_3422() {
        let now = now_attestable_rfc3339();
        assert!(
            created_at_is_storage_stable(&now),
            "minted `now` must round-trip both backends: {now}"
        );
        assert!(now.ends_with("+00:00"), "canonical offset rendering: {now}");
    }

    /// #3422 DENIED path — a caller-signed `created_at` that postgres cannot
    /// return byte-for-byte is refused at the funnel, and the refusal names the
    /// canonical string to sign (never echoing the caller's raw bytes back).
    #[test]
    fn prepare_signed_store_refuses_non_storage_stable_created_at_3422() {
        use base64::Engine as _;
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 64]);
        // A `Z`-suffixed stamp inside the freshness window.
        let z_form = crate::identity::attest::now_attestable_rfc3339().replace("+00:00", "Z");
        let err = prepare_signed_store(&sig_b64, Some(&z_form))
            .expect_err("a non-round-trippable created_at must be refused");
        assert!(
            err.contains("canonical UTC form"),
            "the refusal must state the contract; got: {err}"
        );
        assert!(
            err.contains("+00:00") && !err.contains(&z_form),
            "the refusal must name the canonical form and NOT reflect the raw input; got: {err}"
        );
        // Nanosecond precision is equally refused (chrono's own default
        // `Utc::now().to_rfc3339()` rendering).
        let nanos = "2026-09-01T12:00:00.123456789+00:00";
        let err = prepare_signed_store(&sig_b64, Some(nanos));
        assert!(
            err.is_err(),
            "nanosecond precision cannot survive TIMESTAMPTZ and must be refused"
        );
    }

    /// #3422 ALLOWED path — the canonical form is accepted verbatim and adopted
    /// unchanged, so the persisted row and the signed envelope stay byte-equal.
    #[test]
    fn prepare_signed_store_accepts_the_canonical_created_at_3422() {
        use base64::Engine as _;
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 64]);
        let canonical = now_attestable_rfc3339();
        let (_sig, adopted) =
            prepare_signed_store(&sig_b64, Some(&canonical)).expect("canonical form is accepted");
        assert_eq!(
            adopted, canonical,
            "the canonical timestamp must be adopted verbatim"
        );
    }

    /// #3422 DENIED path (signer half) — the daemon REFUSES to mint a signature
    /// over a `created_at` it could not re-derive from a postgres row. A
    /// signature that reads FORGED at every receiver is strictly worse than no
    /// signature: the receive path drops the row instead of landing it
    /// `claimed`.
    #[test]
    fn sign_memory_write_refuses_non_storage_stable_created_at_3422() {
        let kp = keypair::generate("ai:carol").expect("generate");
        let mut mem = make_memory("scale the deployment to three replicas");
        mem.created_at = "2026-09-01T12:00:00.123456789+00:00".to_string();
        let err = sign_memory_write(&kp, &mem, "ai:carol")
            .expect_err("a nanosecond created_at must not be signed");
        assert!(
            format!("{err:#}").contains("#3422"),
            "the refusal must cite the control; got: {err:#}"
        );
        // ALLOWED: the canonical rendering of the same instant signs, and the
        // signature re-derives from the (unchanged) row.
        mem.created_at = "2026-09-01T12:00:00.123456+00:00".to_string();
        let sig = sign_memory_write(&kp, &mem, "ai:carol").expect("canonical created_at signs");
        let level = resolve_write_attest_level(
            &mem,
            "ai:carol",
            Some(&kp.public_base64()),
            Some(&sig),
            true,
        )
        .expect("the minted signature must re-derive from the row");
        assert_eq!(level, crate::identity::verify::AttestLevel::AgentAttested);
    }

    /// #3422 — THE BUG, reproduced at the unit level without a database: the
    /// postgres readback of `created_at` is `TIMESTAMPTZ → to_rfc3339()`. Feed a
    /// `Z`-attested row through that transformation and the signature no longer
    /// re-derives; feed the canonical form through it and the row is unchanged,
    /// so the signature still verifies. This is exactly what
    /// `federation_receive::apply_inbound_write_attestation` does to a relayed
    /// row on a postgres node.
    #[test]
    fn postgres_readback_breaks_a_z_attested_row_but_not_a_canonical_one_3422() {
        /// The postgres readback, verbatim: `TIMESTAMPTZ` keeps microseconds
        /// and `store/postgres.rs` renders `DateTime<Utc>::to_rfc3339()`.
        fn postgres_round_trip(created_at: &str) -> String {
            let dt = chrono::DateTime::parse_from_rfc3339(created_at).expect("pg parses");
            crate::storage::truncate_to_microseconds(dt.with_timezone(&chrono::Utc)).to_rfc3339()
        }

        let kp = keypair::generate("ai:carol").expect("generate");
        let mut mem = make_memory("scale the deployment to three replicas");

        // (a) The `Z` form the HTTP sweep attested with. Signing it directly
        //     bypasses the new guard the way pre-#3422 code did.
        mem.created_at = "2026-09-01T12:00:00Z".to_string();
        let content_hash = content_sha256(&mem.content);
        let legacy_sig = sign::sign_write(
            &kp,
            &SignableWrite {
                agent_id: "ai:carol",
                namespace: &mem.namespace,
                title: &mem.title,
                kind: mem.memory_kind.as_str(),
                created_at: &mem.created_at,
                content_sha256: &content_hash,
            },
        )
        .expect("sign");
        // Verifies against the row as authored…
        assert!(
            resolve_write_attest_level(
                &mem,
                "ai:carol",
                Some(&kp.public_base64()),
                Some(&legacy_sig),
                true
            )
            .is_ok(),
            "the signature verifies before the storage hop"
        );
        // …and is unverifiable the moment postgres has returned the row.
        let mut from_pg = mem.clone();
        from_pg.created_at = postgres_round_trip(&mem.created_at);
        assert_ne!(from_pg.created_at, mem.created_at, "pg re-renders `…Z`");
        assert!(
            resolve_write_attest_level(
                &from_pg,
                "ai:carol",
                Some(&kp.public_base64()),
                Some(&legacy_sig),
                true
            )
            .is_err(),
            "#3422: the pg readback must break re-derivation of a `…Z` attested row"
        );

        // (b) The canonical form the funnel now enforces survives the hop.
        mem.created_at = "2026-09-01T12:00:00+00:00".to_string();
        let sig = sign_memory_write(&kp, &mem, "ai:carol").expect("canonical signs");
        let mut from_pg = mem.clone();
        from_pg.created_at = postgres_round_trip(&mem.created_at);
        assert_eq!(
            from_pg.created_at, mem.created_at,
            "the canonical form is a postgres fixpoint"
        );
        assert!(
            resolve_write_attest_level(
                &from_pg,
                "ai:carol",
                Some(&kp.public_base64()),
                Some(&sig),
                true
            )
            .is_ok(),
            "#3422: the canonical form must re-derive after the storage hop"
        );
    }

    fn make_memory(content: &str) -> Memory {
        Memory {
            cid: None,
            valid_from: None,
            valid_until: None,
            id: uuid::Uuid::new_v4().to_string(),
            tier: Tier::Mid,
            namespace: "team/alpha".to_string(),
            title: "kubernetes deployment guide".to_string(),
            content: content.to_string(),
            tags: Vec::new(),
            priority: 5,
            confidence: 1.0,
            source: "cli".to_string(),
            access_count: 0,
            created_at: "2026-06-01T12:00:00+00:00".to_string(),
            updated_at: "2026-06-01T12:00:00+00:00".to_string(),
            last_accessed_at: None,
            expires_at: None,
            metadata: serde_json::json!({}),
            reflection_depth: 0,
            memory_kind: MemoryKind::Observation,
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
        }
    }

    /// Build a SignableWrite matching `make_memory`'s fields so a test can
    /// produce a valid signature over the exact bytes the gate re-derives.
    fn sign_for(kp: &keypair::AgentKeypair, mem: &Memory, agent_id: &str) -> Vec<u8> {
        let hash = content_sha256(&mem.content);
        let write = SignableWrite {
            agent_id,
            namespace: &mem.namespace,
            title: &mem.title,
            kind: mem.memory_kind.as_str(),
            created_at: &mem.created_at,
            content_sha256: &hash,
        };
        sign::sign_write(kp, &write).unwrap()
    }

    #[test]
    fn content_sha256_is_deterministic_and_bound() {
        let a = content_sha256("hello");
        let b = content_sha256("hello");
        let c = content_sha256("world");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn unsigned_write_permissive_stamps_claimed() {
        let mut mem = make_memory("first content");
        let level = stamp_attestation(&mut mem, "ai:curator", None, None, false).unwrap();
        assert_eq!(level, AttestLevel::Claimed);
        assert_eq!(
            mem.metadata.get("attest_level").and_then(|v| v.as_str()),
            Some("claimed")
        );
    }

    #[test]
    fn unsigned_write_required_is_rejected_and_not_stamped() {
        let mut mem = make_memory("first content");
        let kp = keypair::generate("ai:curator").unwrap();
        let pk = kp.public_base64();
        let err = stamp_attestation(&mut mem, "ai:curator", Some(&pk), None, true).unwrap_err();
        assert!(err.to_string().contains("attestation"), "got: {err}");
        // Rejected writes must NOT carry a stamp.
        assert!(mem.metadata.get("attest_level").is_none());
    }

    #[test]
    fn signed_write_with_bound_key_stamps_agent_attested() {
        let kp = keypair::generate("ai:curator").unwrap();
        let mem_for_sig = make_memory("first content");
        let sig = sign_for(&kp, &mem_for_sig, "ai:curator");
        let pk = kp.public_base64();

        let mut mem = make_memory("first content");
        let level =
            stamp_attestation(&mut mem, "ai:curator", Some(&pk), Some(&sig), false).unwrap();
        assert_eq!(level, AttestLevel::AgentAttested);
        assert_eq!(
            mem.metadata.get("attest_level").and_then(|v| v.as_str()),
            Some("agent_attested")
        );
    }

    #[test]
    fn forged_signature_is_rejected_even_when_permissive() {
        let kp = keypair::generate("ai:curator").unwrap();
        let other = keypair::generate("ai:other").unwrap();
        let mem_for_sig = make_memory("first content");
        // Sign with `other`, present `kp`'s key as bound → forged.
        let sig = sign_for(&other, &mem_for_sig, "ai:curator");
        let pk = kp.public_base64();

        let mut mem = make_memory("first content");
        let err =
            stamp_attestation(&mut mem, "ai:curator", Some(&pk), Some(&sig), false).unwrap_err();
        assert!(err.to_string().contains("attestation failed"), "got: {err}");
        assert!(mem.metadata.get("attest_level").is_none());
    }

    #[test]
    fn tampered_content_breaks_attestation() {
        let kp = keypair::generate("ai:curator").unwrap();
        // Sign over "first content"…
        let mem_for_sig = make_memory("first content");
        let sig = sign_for(&kp, &mem_for_sig, "ai:curator");
        let pk = kp.public_base64();
        // …but persist a memory whose content was swapped.
        let mut mem = make_memory("TAMPERED content");
        let err =
            stamp_attestation(&mut mem, "ai:curator", Some(&pk), Some(&sig), false).unwrap_err();
        assert!(err.to_string().contains("attestation failed"), "got: {err}");
    }

    /// #1985 — the I/O-free parse core behind
    /// `require_agent_attestation_for`, over the tri-state × surface matrix.
    /// No process-env mutation here (the parallel lib-test binary must never
    /// set the require flag — see `src/mcp/tools/store/tests.rs` §#626); the
    /// env-backed reader is covered by the env-serialised
    /// `tests/config_precedence.rs`.
    #[test]
    fn require_flag_parse_core_surface_scoped_default() {
        use WriteSurface::{Cli, HttpDirect, Mcp};

        // ---- Explicit opt-OUT spellings → permissive on EVERY surface. ----
        for v in ["0", "false", "FALSE", "False"] {
            for surface in [HttpDirect, Mcp, Cli] {
                assert!(
                    !resolve_require_agent_attestation(Some(v), surface),
                    "{v} must read as the global permissive opt-out on {surface:?}"
                );
            }
        }

        // ---- Explicit opt-IN spellings → required on EVERY surface. ----
        for v in ["1", "true", "TRUE", "True"] {
            for surface in [HttpDirect, Mcp, Cli] {
                assert!(
                    resolve_require_agent_attestation(Some(v), surface),
                    "{v} must read as global strict on {surface:?}"
                );
            }
        }

        // ---- Unset / unrecognized → surface-scoped compiled default:
        // HttpDirect fails CLOSED, MCP/CLI operator-as-actor stay permissive.
        for value in [None, Some("no"), Some(""), Some("yes-please"), Some("2")] {
            assert!(
                resolve_require_agent_attestation(value, HttpDirect),
                "{value:?} must require attestation on the HTTP-direct surface (fail-closed)"
            );
            assert!(
                !resolve_require_agent_attestation(value, Mcp),
                "{value:?} must stay permissive on the MCP surface (operator-as-actor)"
            );
            assert!(
                !resolve_require_agent_attestation(value, Cli),
                "{value:?} must stay permissive on the CLI surface (operator-as-actor)"
            );
        }
    }

    #[test]
    fn prepare_signed_store_accepts_fresh_envelope() {
        use base64::Engine as _;
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 64]);
        // #3422 — the freshness window accepts only the canonical
        // storage-stable rendering; `Utc::now().to_rfc3339()` renders
        // nanoseconds, which no postgres `TIMESTAMPTZ` round-trip preserves.
        let created_at = now_attestable_rfc3339();
        let (bytes, ts) =
            prepare_signed_store(&sig_b64, Some(&created_at)).expect("fresh envelope ok");
        assert_eq!(bytes, vec![7u8; 64]);
        assert_eq!(ts, created_at.trim());
    }

    #[test]
    fn prepare_signed_store_rejects_bad_base64() {
        let err = prepare_signed_store("not base64!!!", Some("2026-06-01T12:00:00+00:00"))
            .expect_err("malformed base64 must error");
        assert!(err.contains("base64"), "got: {err}");
    }

    #[test]
    fn prepare_signed_store_requires_created_at() {
        use base64::Engine as _;
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        let err = prepare_signed_store(&sig_b64, None).expect_err("missing created_at must error");
        assert!(err.contains("created_at"), "got: {err}");
    }

    #[test]
    fn prepare_signed_store_rejects_non_rfc3339_created_at() {
        use base64::Engine as _;
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        let err = prepare_signed_store(&sig_b64, Some("2026-06-01 noon"))
            .expect_err("non-RFC3339 created_at must error");
        assert!(err.contains("RFC3339"), "got: {err}");
    }

    #[test]
    fn prepare_signed_store_rejects_stale_and_postdated_created_at() {
        use base64::Engine as _;
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        let stale = (chrono::Utc::now()
            - chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS + 60))
        .to_rfc3339();
        let future = (chrono::Utc::now()
            + chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS + 60))
        .to_rfc3339();
        for ts in [stale, future] {
            let err = prepare_signed_store(&sig_b64, Some(&ts))
                .expect_err("out-of-window created_at must error");
            assert!(err.contains("freshness window"), "got: {err}");
        }
    }

    #[test]
    fn prepare_signed_store_enforces_exact_inclusive_skew_boundary() {
        use base64::Engine as _;
        let sig = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        let now = chrono::DateTime::parse_from_rfc3339("2026-09-04T10:00:00.000000+00:00")
            .expect("fixed now")
            .with_timezone(&chrono::Utc);
        for delta in [
            chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS),
            -chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS),
        ] {
            let timestamp = canonical_created_at_stamp(now + delta);
            prepare_signed_store_at(&sig, Some(&timestamp), now)
                .expect("the exact inclusive 300-second endpoint is admitted");
        }
        for delta in [
            chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS)
                + chrono::Duration::microseconds(1),
            -chrono::Duration::seconds(ATTEST_CREATED_AT_SKEW_SECS)
                - chrono::Duration::microseconds(1),
        ] {
            let timestamp = canonical_created_at_stamp(now + delta);
            let error = prepare_signed_store_at(&sig, Some(&timestamp), now)
                .expect_err("300 seconds plus one microsecond is outside the window");
            assert!(error.contains("freshness window"), "got: {error}");
        }
    }

    // ── #1801→#1954 sender-EMIT helper unit tests ────────────────────────────

    /// The store-time EMIT persists the detached signature under the canonical
    /// `write_signature` key as STANDARD base64 — the exact encoding the
    /// receiver decodes — and it round-trips back to the signed bytes.
    #[test]
    fn persist_write_signature_encodes_standard_base64_1801() {
        use base64::Engine as _;
        let kp = keypair::generate("ai:curator").unwrap();
        let mem = make_memory("scale the deployment");
        let sig = sign_memory_write(&kp, &mem, "ai:curator").unwrap();
        let mut m = mem.clone();
        persist_write_signature(&mut m, &sig);
        let stored = m.metadata[crate::models::field_names::WRITE_SIGNATURE]
            .as_str()
            .expect("write_signature is a string leaf");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(stored)
            .expect("standard base64");
        assert_eq!(decoded, sig, "persisted signature must round-trip");
    }

    /// EMIT is non-clobbering: an already-present signature (a propagated
    /// origin signature on a relayed row) is never overwritten (item 3).
    #[test]
    fn persist_write_signature_never_clobbers_existing_1801() {
        let kp = keypair::generate("ai:curator").unwrap();
        let mem = make_memory("scale the deployment");
        let origin = sign_memory_write(&kp, &mem, "ai:curator").unwrap();
        let mut m = mem.clone();
        persist_write_signature(&mut m, &origin);
        let first = m.metadata[crate::models::field_names::WRITE_SIGNATURE].clone();
        persist_write_signature(&mut m, b"different-bytes-must-be-ignored");
        assert_eq!(
            m.metadata[crate::models::field_names::WRITE_SIGNATURE],
            first,
            "existing signature must be preserved verbatim"
        );
    }

    /// `redact_before_sign` is a no-op (zero-copy) on clean content, so the
    /// signature commits to the unchanged bytes in the common case.
    #[test]
    fn redact_before_sign_is_noop_on_clean_content_1801() {
        let mem = make_memory("perfectly clean content, no secrets here");
        let mut m = mem.clone();
        redact_before_sign(&mut m);
        assert_eq!(m.content, mem.content, "clean content is left untouched");
        assert_eq!(m.title, mem.title);
    }

    // -- #3421: the shared import-attestation reconciliation funnel ---------

    fn sig_b64(kp: &keypair::AgentKeypair, mem: &Memory, agent_id: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(sign_for(kp, mem, agent_id))
    }

    fn legacy_attestation_key(pubkey_b64: String) -> crate::storage::AttestationPubkeyAt {
        crate::storage::AttestationPubkeyAt {
            candidate_pubkeys_b64: vec![pubkey_b64],
            history_exists: false,
        }
    }

    #[test]
    fn historical_candidate_verifier_requires_exactly_one_cryptographic_match_3464() {
        let signer = keypair::generate("ai:alice").expect("signer");
        let other = keypair::generate("ai:alice-other").expect("other");
        let mem = make_memory("candidate selection");
        let signature = sign_for(&signer, &mem, "ai:alice");
        let candidates = crate::storage::AttestationPubkeyAt {
            candidate_pubkeys_b64: vec![other.public_base64(), signer.public_base64()],
            history_exists: true,
        };
        assert_eq!(
            resolve_historical_write_attest_level(
                &mem,
                "ai:alice",
                Some(&candidates),
                Some(&signature),
                false,
            )
            .expect("one candidate verifies"),
            AttestLevel::AgentAttested
        );

        let no_match = crate::storage::AttestationPubkeyAt {
            candidate_pubkeys_b64: vec![other.public_base64()],
            history_exists: true,
        };
        assert!(
            resolve_historical_write_attest_level(
                &mem,
                "ai:alice",
                Some(&no_match),
                Some(&signature),
                false,
            )
            .is_err()
        );
        let ambiguous = crate::storage::AttestationPubkeyAt {
            candidate_pubkeys_b64: vec![signer.public_base64(), signer.public_base64()],
            history_exists: true,
        };
        assert!(
            resolve_historical_write_attest_level(
                &mem,
                "ai:alice",
                Some(&ambiguous),
                Some(&signature),
                false,
            )
            .expect_err("duplicate/reintroduced key corruption must fail closed")
            .to_string()
            .contains("ambiguous")
        );
        let corrupt = crate::storage::AttestationPubkeyAt {
            candidate_pubkeys_b64: vec!["not-a-key".to_string(), signer.public_base64()],
            history_exists: true,
        };
        assert!(
            resolve_historical_write_attest_level(
                &mem,
                "ai:alice",
                Some(&corrupt),
                Some(&signature),
                false,
            )
            .expect_err("one corrupt history candidate poisons the resolution")
            .to_string()
            .contains("corrupt")
        );
    }

    /// ALLOWED (byte-preserving) — a row that asserts nothing and presents
    /// nothing keeps its metadata exactly as it arrived.
    #[test]
    fn reconcile_imported_attestation_leaves_a_plain_row_as_is_3421() {
        let mut mem = make_memory("plain body");
        mem.metadata = serde_json::json!({ "agent_id": "ai:alice" });
        mem.created_at = "attacker-controlled-not-rfc3339".to_string();
        assert!(
            presented_attestation_author_needing_bound_key(&mem, Some("ai:alice")).is_none(),
            "an unsigned row must not parse created_at through key history"
        );
        let before = mem.metadata.clone();
        let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, None);
        assert_eq!(out.disposition, ImportAttestDisposition::LeftAsIs);
        assert!(out.keep_row());
        assert_eq!(
            mem.metadata, before,
            "the fast path must not touch metadata"
        );
    }

    /// DENIED — a RE-OWNED row can never keep the original author's
    /// attestation: the signed envelope commits to `agent_id`, so the retained
    /// signature could never re-derive. It lands `claimed` with the stale
    /// signature dropped, and the wire identity-key claim is stripped.
    #[test]
    fn reconcile_imported_attestation_lands_claimed_on_reattribution_3421() {
        let victim = keypair::generate("ai:victim").unwrap();
        let mut mem = make_memory("re-owned body");
        let signature = sig_b64(&victim, &mem, "ai:victim");
        mem.metadata = serde_json::json!({
            "agent_id": "ops:admin",
            "attest_level": "agent_attested",
            "write_signature": signature,
            "agent_pubkey": victim.public_base64(),
        });
        // The row's ORIGINAL claim was the victim; the import already
        // restamped `agent_id` to the importing admin.
        let out = reconcile_imported_attestation(&mut mem, Some("ai:victim"), true, None);
        assert_eq!(
            out.disposition,
            ImportAttestDisposition::Claimed(ImportClaimedCause::Reattributed)
        );
        assert!(out.keep_row());
        assert_eq!(out.downgraded(), Some(ImportClaimedCause::Reattributed));
        assert_eq!(mem.metadata["attest_level"].as_str(), Some("claimed"));
        assert!(mem.metadata.get("write_signature").is_none());
        assert!(
            mem.metadata.get("agent_pubkey").is_none(),
            "an unauthenticated wire identity-key claim must never survive"
        );
    }

    /// DENIED — a presented-but-FORGED signature SKIPS the row entirely; it is
    /// never silently downgraded into storage (#1464 invariant).
    #[test]
    fn reconcile_imported_attestation_skips_a_forged_signature_3421() {
        let enrolled_kp = keypair::generate("ai:alice").unwrap();
        let attacker = keypair::generate("ai:alice").unwrap();
        let mut mem = make_memory("forged body");
        let forged = sig_b64(&attacker, &mem, "ai:alice");
        mem.metadata = serde_json::json!({
            "agent_id": "ai:alice",
            "attest_level": "agent_attested",
            "write_signature": forged,
        });
        let key = legacy_attestation_key(enrolled_kp.public_base64());
        let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, Some(&key));
        assert_eq!(
            out.disposition,
            ImportAttestDisposition::Skipped(ImportSkipCause::ForgedSignature)
        );
        assert!(!out.keep_row());
        assert_eq!(out.skipped(), Some(ImportSkipCause::ForgedSignature));
    }

    /// DENIED — a malformed `write_signature` is never read as an absent one.
    #[test]
    fn reconcile_imported_attestation_skips_a_malformed_signature_3421() {
        let mut mem = make_memory("malformed body");
        mem.created_at = "attacker-controlled-not-rfc3339".to_string();
        mem.metadata = serde_json::json!({
            "agent_id": "ai:alice",
            "write_signature": "not base64!!!",
        });
        assert!(
            presented_attestation_author_needing_bound_key(&mem, Some("ai:alice")).is_none(),
            "a malformed signature is refused before any history/timestamp lookup"
        );
        let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, None);
        assert_eq!(
            out.disposition,
            ImportAttestDisposition::Skipped(ImportSkipCause::MalformedSignature)
        );

        let mut mem = make_memory("non-string body");
        mem.metadata = serde_json::json!({
            "agent_id": "ai:alice",
            "write_signature": 42,
        });
        let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, None);
        assert_eq!(
            out.disposition,
            ImportAttestDisposition::Skipped(ImportSkipCause::NonStringSignature)
        );
    }

    /// ALLOWED — a genuinely self-authored signature the DESTINATION can
    /// verify keeps `agent_attested` and its signature verbatim.
    #[test]
    fn reconcile_imported_attestation_keeps_a_verified_self_signed_row_3421() {
        let kp = keypair::generate("ai:alice").unwrap();
        let mut mem = make_memory("self-signed body");
        let signature = sig_b64(&kp, &mem, "ai:alice");
        mem.metadata = serde_json::json!({
            "agent_id": "ai:alice",
            "attest_level": "agent_attested",
            "write_signature": signature.clone(),
        });
        let key = legacy_attestation_key(kp.public_base64());
        let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, Some(&key));
        assert_eq!(out.disposition, ImportAttestDisposition::Attested);
        assert!(out.keep_row());
        assert_eq!(out.downgraded(), None);
        assert_eq!(
            mem.metadata["attest_level"].as_str(),
            Some("agent_attested")
        );
        assert_eq!(
            mem.metadata["write_signature"].as_str(),
            Some(signature.as_str())
        );
    }

    /// DENIED (degraded, not skipped) — an author the destination has no
    /// enrolled key for cannot be verified, so the asserted attestation is
    /// dropped rather than believed.
    #[test]
    fn reconcile_imported_attestation_lands_claimed_for_an_unenrolled_author_3421() {
        let kp = keypair::generate("ai:alice").unwrap();
        let mut mem = make_memory("unenrolled body");
        let signature = sig_b64(&kp, &mem, "ai:alice");
        mem.metadata = serde_json::json!({
            "agent_id": "ai:alice",
            "attest_level": "agent_attested",
            "write_signature": signature,
        });
        let out = reconcile_imported_attestation(&mut mem, Some("ai:alice"), true, None);
        assert_eq!(
            out.disposition,
            ImportAttestDisposition::Claimed(ImportClaimedCause::Unverifiable)
        );
        assert_eq!(mem.metadata["attest_level"].as_str(), Some("claimed"));
        assert!(mem.metadata.get("write_signature").is_none());
    }

    /// DENIED — a row with no attributed author cannot carry an attestation.
    #[test]
    fn reconcile_imported_attestation_lands_claimed_without_an_author_3421() {
        let mut mem = make_memory("authorless body");
        mem.metadata = serde_json::json!({ "attest_level": "agent_attested" });
        let out = reconcile_imported_attestation(&mut mem, None, true, None);
        assert_eq!(
            out.disposition,
            ImportAttestDisposition::Claimed(ImportClaimedCause::NoAttributedAuthor)
        );
        assert_eq!(mem.metadata["attest_level"].as_str(), Some("claimed"));
    }

    // -- #3420: attestation entitlement across an UPDATE --------------------

    fn envelope<'a>(
        namespace: &'a str,
        title: &'a str,
        content: &'a str,
    ) -> SignedEnvelopeFields<'a> {
        SignedEnvelopeFields {
            agent_id: "ai:alice",
            namespace,
            title,
            kind: "observation",
            created_at: "2026-06-01T12:00:00+00:00",
            content,
        }
    }

    fn attested_meta() -> serde_json::Value {
        serde_json::json!({
            "agent_id": "ai:alice",
            "attest_level": "agent_attested",
            "write_signature": "c2ln",
        })
    }

    /// ALLOWED — an update that touches nothing inside the signed envelope
    /// preserves the STORED attestation verbatim (the #3015 contract).
    #[test]
    fn entitled_update_attestation_preserves_an_intact_envelope_3420() {
        let existing = attested_meta();
        let e = entitled_update_attestation(
            &existing,
            envelope("ns", "title", "body"),
            envelope("ns", "title", "body"),
        );
        assert_eq!(e.attest_level.as_deref(), Some("agent_attested"));
        assert_eq!(e.write_signature.as_deref(), Some("c2ln"));
        assert!(!e.is_downgrade_from(&existing));
        assert_eq!(
            apply_entitled_attestation(&existing, &e),
            None,
            "already entitled — the common path must stay zero-copy"
        );
    }

    /// DENIED — rewriting ANY envelope field drops the attestation to
    /// `claimed` and removes the signature it invalidated.
    #[test]
    fn entitled_update_attestation_drops_on_a_rewritten_envelope_3420() {
        let existing = attested_meta();
        for after in [
            envelope("ns", "title", "REWRITTEN body"),
            envelope("ns", "REWRITTEN title", "body"),
            envelope("REWRITTEN-ns", "title", "body"),
            SignedEnvelopeFields {
                created_at: "2026-06-01T12:00:01+00:00",
                ..envelope("ns", "title", "body")
            },
            SignedEnvelopeFields {
                kind: "decision",
                ..envelope("ns", "title", "body")
            },
            SignedEnvelopeFields {
                agent_id: "ai:mallory",
                ..envelope("ns", "title", "body")
            },
        ] {
            let e = entitled_update_attestation(&existing, envelope("ns", "title", "body"), after);
            assert_eq!(e.attest_level.as_deref(), Some("claimed"), "{after:?}");
            assert_eq!(e.write_signature, None, "{after:?}");
            assert!(e.is_downgrade_from(&existing), "{after:?}");
            let corrected =
                apply_entitled_attestation(&existing, &e).expect("must correct the metadata");
            assert_eq!(corrected["attest_level"].as_str(), Some("claimed"));
            assert!(corrected.get("write_signature").is_none());
            assert_eq!(
                corrected["agent_id"].as_str(),
                Some("ai:alice"),
                "only the attestation keys are touched"
            );
        }
    }

    /// DENIED — an update can never MINT an attestation: a row that stored
    /// none is entitled to none, whatever the caller's patch asserts.
    #[test]
    fn entitled_update_attestation_never_mints_3420() {
        let existing = serde_json::json!({ "agent_id": "ai:alice" });
        // Intact envelope, forged patch.
        let e = entitled_update_attestation(
            &existing,
            envelope("ns", "title", "body"),
            envelope("ns", "title", "body"),
        );
        assert_eq!(e, EntitledAttestation::default());
        let forged = serde_json::json!({
            "agent_id": "ai:alice",
            "attest_level": "agent_attested",
            "write_signature": "c2ln",
        });
        let corrected = apply_entitled_attestation(&forged, &e).expect("must scrub");
        assert!(corrected.get("attest_level").is_none());
        assert!(corrected.get("write_signature").is_none());

        // Rewritten envelope on an unattested row stays unattested — no
        // spurious `claimed` stamp appears where nothing was asserted.
        let e = entitled_update_attestation(
            &existing,
            envelope("ns", "title", "body"),
            envelope("ns", "title", "REWRITTEN"),
        );
        assert_eq!(e, EntitledAttestation::default());
        assert!(!e.is_downgrade_from(&existing));
    }

    /// The overlay the postgres funnels bind is exactly the entitled pair.
    #[test]
    fn entitled_attestation_overlay_matches_the_pair_3420() {
        let none = EntitledAttestation::default();
        assert_eq!(none.as_overlay(), serde_json::json!({}));
        let claimed = EntitledAttestation {
            attest_level: Some("claimed".to_string()),
            write_signature: None,
        };
        assert_eq!(
            claimed.as_overlay(),
            serde_json::json!({ "attest_level": "claimed" })
        );
        let kept = EntitledAttestation {
            attest_level: Some("agent_attested".to_string()),
            write_signature: Some("c2ln".to_string()),
        };
        assert_eq!(
            kept.as_overlay(),
            serde_json::json!({
                "attest_level": "agent_attested",
                "write_signature": "c2ln",
            })
        );
    }
}

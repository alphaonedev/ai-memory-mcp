// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Admit-once replay guard (#3419) and entitled-update attestation overlay
//! (#3420) for [`crate::identity::attest`].

use crate::identity::verify::AttestLevel;
use sha2::{Digest, Sha256};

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

/// L1 seam for synchronous attested-write replay ledger admission (#3419),
/// implemented for `rusqlite::Connection` in L3
/// `crate::storage::attest_admission`.
pub trait SyncAttestedWriteLedger {
    /// Record `fingerprint` if unseen (`Ok(true)` = fresh, `Ok(false)` = replay).
    ///
    /// # Errors
    /// Propagates storage errors (fail-closed).
    fn admit_attested_write_row(
        &self,
        fingerprint: &[u8; 32],
        agent_id: &str,
        created_at: &str,
    ) -> anyhow::Result<bool>;
}

/// L1 seam for async attested-write replay ledger admission (#3419),
/// implemented for `dyn MemoryStore` in L3 `crate::store::identity_sal`.
#[cfg(feature = "sal")]
pub trait AsyncAttestedWriteLedger: Sync {
    /// Record `fingerprint` if unseen (`Ok(true)` = fresh, `Ok(false)` = replay).
    fn admit_attested_write_row<'a>(
        &'a self,
        fingerprint: &'a [u8; 32],
        agent_id: &'a str,
        created_at: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<bool>> + Send + 'a>>;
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
pub fn admit_attested_write_sync<C: SyncAttestedWriteLedger + ?Sized>(
    conn: &C,
    agent_id: &str,
    created_at: &str,
    signature: &[u8],
) -> std::result::Result<AttestedWriteAdmission, String> {
    let fingerprint = attested_write_fingerprint(agent_id, created_at, signature);
    match conn.admit_attested_write_row(&fingerprint, agent_id, created_at) {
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
/// Routes through [`AsyncAttestedWriteLedger`] (implemented for
/// `dyn crate::store::MemoryStore` in L3) so the ledger lives in the SAME
/// backend as the memories it protects: a postgres deployment gets a postgres
/// ledger, not a sqlite sidecar that would leave the SAL write surfaces
/// unguarded.
///
/// # Errors
///
/// Returns [`ATTESTED_WRITE_LEDGER_UNAVAILABLE`] when the ledger cannot be
/// consulted — including a backend whose adapter does not implement it, whose
/// trait default REFUSES rather than permitting. Callers MUST refuse the write.
#[cfg(feature = "sal")]
pub async fn admit_attested_write_async<S: AsyncAttestedWriteLedger + ?Sized>(
    store: &S,
    agent_id: &str,
    created_at: &str,
    signature: &[u8],
) -> std::result::Result<AttestedWriteAdmission, String> {
    let fingerprint = attested_write_fingerprint(agent_id, created_at, signature);
    match store
        .admit_attested_write_row(&fingerprint, agent_id, created_at)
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

// ---------------------------------------------------------------------------
// #3420 — attestation reconciliation across an UPDATE
// ---------------------------------------------------------------------------

/// #3420 / S3-P0-3 (#10830) — the exact field set the signed `SignableWrite`
/// v2 envelope commits to, captured BEFORE and AFTER an update so every update
/// funnel invalidates any carried `write_signature` when ANY security-critical
/// attribute is mutated without re-signing.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// S3-P0-3: `metadata.scope`.
    pub scope: Option<&'a str>,
    /// S3-P0-3: [`crate::models::Tier::as_str`].
    pub tier: &'a str,
    /// S3-P0-3: priority.
    pub priority: i32,
    /// S3-P0-3: canonical IEEE-754 confidence bits.
    pub confidence_bits: u64,
    /// S3-P0-3: tag list.
    pub tags: &'a [String],
    /// S3-P0-3: SHA-256 of canonical user metadata (including `scope`).
    pub user_metadata_sha256: [u8; 32],
    /// S3-P0-3: canonical expiry timestamp (including `Short`/`Mid` default TTL).
    pub expires_at: Option<std::borrow::Cow<'a, str>>,
    /// S3-P0-3: source URI.
    pub source_uri: Option<&'a str>,
    /// S3-P0-3: canonical temporal validity start.
    pub valid_from: Option<std::borrow::Cow<'a, str>>,
    /// S3-P0-3: canonical temporal validity end.
    pub valid_until: Option<std::borrow::Cow<'a, str>>,
    /// S3-P0-3: [`crate::models::LifecycleState::as_str`].
    pub lifecycle_state: &'a str,
    /// `#10838` (v1.1.0): [`crate::models::AuthorityOrigin::as_str`].
    pub authority_origin: &'a str,
    /// `#10835` (v1.1.0): canonical SHA-256 of non-empty `Memory::falsifiers`.
    pub falsifiers_sha256: Option<[u8; 32]>,
}

impl<'a> SignedEnvelopeFields<'a> {
    /// Canonical optional SHA-256 digest of a memory's `falsifiers` slice
    /// matching [`crate::identity::attest::write_sign::build_write_v2_attrs`].
    #[must_use]
    pub fn falsifiers_sha256_for(falsifiers: &[crate::models::Falsifier]) -> Option<[u8; 32]> {
        (!falsifiers.is_empty()).then(|| crate::models::canonical_falsifiers_sha256(falsifiers))
    }

    /// Capture every covered security-critical attribute from a [`crate::models::Memory`],
    /// using the same canonical `effective_expires_at` / `valid_from` / `valid_until`
    /// rendering that `sign_memory_write` signs over.
    #[must_use]
    pub fn from_memory(mem: &'a crate::models::Memory, agent_id: &'a str) -> Self {
        let effective_exp = mem.effective_expires_at();
        Self {
            agent_id,
            namespace: &mem.namespace,
            title: &mem.title,
            kind: mem.memory_kind.as_str(),
            created_at: &mem.created_at,
            content: &mem.content,
            scope: mem
                .metadata
                .get("scope")
                .and_then(serde_json::Value::as_str),
            tier: mem.tier.as_str(),
            priority: mem.priority,
            confidence_bits: crate::identity::sign::canonical_confidence_bits(mem.confidence),
            tags: &mem.tags,
            user_metadata_sha256: crate::identity::sign::canonical_user_metadata_sha256(
                &mem.metadata,
            ),
            expires_at: crate::validate::canonical_valid_time_opt(effective_exp.as_deref())
                .map(std::borrow::Cow::Owned),
            source_uri: mem.source_uri.as_deref(),
            valid_from: crate::validate::canonical_valid_time_opt(mem.valid_from.as_deref())
                .map(std::borrow::Cow::Owned),
            valid_until: crate::validate::canonical_valid_time_opt(mem.valid_until.as_deref())
                .map(std::borrow::Cow::Owned),
            lifecycle_state: mem.lifecycle_state.as_str(),
            authority_origin: mem.authority_origin.as_str(),
            falsifiers_sha256: crate::identity::attest::write_sign::canonical_falsifiers_hash_opt(
                mem,
            ),
        }
    }

    /// Compare two envelopes with canonical temporal normalization on
    /// `expires_at`, `valid_from`, and `valid_until`.
    #[must_use]
    pub fn equals_canonical(&self, other: &Self) -> bool {
        self.agent_id == other.agent_id
            && self.namespace == other.namespace
            && self.title == other.title
            && self.kind == other.kind
            && self.created_at == other.created_at
            && self.content == other.content
            && self.scope == other.scope
            && self.tier == other.tier
            && self.priority == other.priority
            && self.confidence_bits == other.confidence_bits
            && self.tags == other.tags
            && self.user_metadata_sha256 == other.user_metadata_sha256
            && self.source_uri == other.source_uri
            && self.lifecycle_state == other.lifecycle_state
            && self.authority_origin == other.authority_origin
            && self.falsifiers_sha256 == other.falsifiers_sha256
            && crate::validate::canonical_valid_time_opt(self.expires_at.as_deref())
                == crate::validate::canonical_valid_time_opt(other.expires_at.as_deref())
            && crate::validate::canonical_valid_time_opt(self.valid_from.as_deref())
                == crate::validate::canonical_valid_time_opt(other.valid_from.as_deref())
            && crate::validate::canonical_valid_time_opt(self.valid_until.as_deref())
                == crate::validate::canonical_valid_time_opt(other.valid_until.as_deref())
    }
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
    if before.equals_canonical(&after) {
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

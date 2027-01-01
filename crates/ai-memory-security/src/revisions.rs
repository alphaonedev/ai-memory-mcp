// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v0.9.0 G6 (#1823) — the append-only spine's signed revision ledger.
//!
//! Every supersede / tombstone / forget / archive / expire / evict /
//! consolidate transition appends ONE signed, identity-only leaf to the
//! `memory_revisions` table via [`append_revision_leaf`] (sqlite) or
//! `pg_append_revision_leaf_in_tx` (postgres). The leaf carries the
//! memory's IDENTITY (`memory_id`, `kind`, `prior_version`, `namespace`,
//! `agent_id`, `created_at`) and NEVER its content — a content
//! fingerprint would re-leak an erased row, the same posture as
//! [`crate::storage::forget_tombstone_signable_bytes`].
//!
//! Each leaf carries a `prev_hash` + `sequence` pair mirroring
//! [`crate::signed_events`], so the ledger is a verifiable hash chain an
//! auditor can replay from the stored columns alone.
//!
//! STEP 1 (foundation): this module exposes the [`RecordKind`] vocabulary
//! and the leaf-append primitive. The mutation sites are NOT yet routed
//! through it — that is step 2+.

use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::signed_events::{ZERO_HASH, chain_hash_v2_enabled};

/// Field separator formerly used by [`canonical_revision_chain_bytes`] (v1).
/// Retained strictly for v1 backward verification; v2
/// ([`canonical_revision_chain_bytes_v2`]) uses injective length-prefixing and
/// commits to `prev_hash`.
const FIELD_SEP: u8 = 0x1F;

/// S3-P0-1 (#10830) — domain-separation prefix for transitive, length-prefixed
/// `memory_revisions` chain bytes ([`canonical_revision_chain_bytes_v2`]).
const REVISION_CHAIN_V2_DOMAIN: &[u8] = b"ai-memory/memory-revisions/chain-v2\0";

fn push_len_prefixed(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
    out.extend_from_slice(field);
}

/// The seven append-only revision kinds. Mirrors the `kind` CHECK
/// constraint on `memory_revisions` (sqlite migration v72 / postgres
/// `0031_v07_memory_revisions.sql`) — the on-wire string and this enum
/// are a single source of truth and MUST stay in lockstep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordKind {
    /// A new version superseded the prior one (the prior row is archived).
    Supersede,
    /// The memory was tombstoned (logical delete, identity retained).
    Tombstone,
    /// The memory was forgotten (erasure — content gone, identity kept).
    Forget,
    /// The memory was archived (moved to cold storage).
    Archive,
    /// The memory expired (TTL reached).
    Expire,
    /// The memory was evicted (capacity / quota pressure).
    Evict,
    /// The memory was consolidated into / merged with another.
    Consolidate,
}

impl RecordKind {
    /// All seven kinds, in declaration order. The CHECK constraint on
    /// `memory_revisions.kind` is pinned to exactly these strings.
    pub const ALL: [RecordKind; 7] = [
        RecordKind::Supersede,
        RecordKind::Tombstone,
        RecordKind::Forget,
        RecordKind::Archive,
        RecordKind::Expire,
        RecordKind::Evict,
        RecordKind::Consolidate,
    ];

    /// The canonical on-wire / on-disk string (the `kind` column value).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RecordKind::Supersede => "SUPERSEDE",
            RecordKind::Tombstone => "TOMBSTONE",
            RecordKind::Forget => "FORGET",
            RecordKind::Archive => "ARCHIVE",
            RecordKind::Expire => "EXPIRE",
            RecordKind::Evict => "EVICT",
            RecordKind::Consolidate => "CONSOLIDATE",
        }
    }

    /// Parse a `kind` column value back into the enum. Returns `None` for
    /// any string outside the CHECK-constrained vocabulary.
    #[must_use]
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "SUPERSEDE" => Some(RecordKind::Supersede),
            "TOMBSTONE" => Some(RecordKind::Tombstone),
            "FORGET" => Some(RecordKind::Forget),
            "ARCHIVE" => Some(RecordKind::Archive),
            "EXPIRE" => Some(RecordKind::Expire),
            "EVICT" => Some(RecordKind::Evict),
            "CONSOLIDATE" => Some(RecordKind::Consolidate),
            _ => None,
        }
    }
}

/// An identity-only revision leaf. The `prev_hash` + `sequence` chain
/// columns are NOT carried here — they are computed by the append
/// primitive at insert time (callers MUST NOT pre-populate them), exactly
/// as [`crate::signed_events::SignedEvent`] does for the audit chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionLeaf {
    /// Stable id for this revision leaf (the primary key).
    pub id: String,
    /// The memory this transition concerns.
    pub memory_id: String,
    /// Which append-only transition this leaf records.
    pub kind: RecordKind,
    /// The `version` of the memory immediately before this transition, or
    /// `None` when not applicable / unknown.
    pub prior_version: Option<i64>,
    /// The memory's namespace.
    pub namespace: String,
    /// The agent that caused the transition, or `None` for an
    /// unidentified caller.
    pub agent_id: Option<String>,
    /// RFC3339 instant the transition occurred.
    pub created_at: String,
    /// Ed25519 signature over [`Self::signable_bytes`], or `None` when the
    /// daemon has no audit key installed (same posture as
    /// `signed_events` / `forget_tombstones`).
    pub signature: Option<Vec<u8>>,
}

impl RevisionLeaf {
    /// Build an UNSIGNED leaf. Call [`Self::signed`] to attach the
    /// Ed25519 signature with the daemon audit key.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        memory_id: impl Into<String>,
        kind: RecordKind,
        prior_version: Option<i64>,
        namespace: impl Into<String>,
        agent_id: Option<String>,
        created_at: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            memory_id: memory_id.into(),
            kind,
            prior_version,
            namespace: namespace.into(),
            agent_id,
            created_at: created_at.into(),
            signature: None,
        }
    }

    /// The canonical IDENTITY-ONLY signable bytes for this leaf. NEVER
    /// includes content (a content fingerprint would re-leak an erased
    /// row). See [`revision_leaf_signable_bytes`].
    #[must_use]
    pub fn signable_bytes(&self) -> Vec<u8> {
        revision_leaf_signable_bytes(
            &self.memory_id,
            self.kind,
            self.prior_version,
            &self.namespace,
            self.agent_id.as_deref(),
            &self.created_at,
        )
    }

    /// Attach the Ed25519 signature using the same daemon audit key the
    /// `signed_events` + `forget_tombstones` paths use, under
    /// [`crate::governance::daemon_signer::DaemonDomain::RevisionLeaf`]. When the
    /// daemon has no audit key the leaf stays unsigned (`signature =
    /// None`), exactly as the audit chain does.
    #[must_use]
    pub fn signed(mut self) -> Self {
        let body = revision_leaf_signing_body(
            &self.memory_id,
            self.kind,
            self.prior_version,
            &self.namespace,
            self.agent_id.as_deref(),
            &self.created_at,
        );
        self.signature = crate::governance::daemon_signer::sign(
            crate::governance::daemon_signer::DaemonDomain::RevisionLeaf,
            &body,
        )
        .map(|(sig, _)| sig);
        self
    }
}

/// The canonical IDENTITY-ONLY signable bytes for a revision leaf —
/// mirrors [`crate::storage::forget_tombstone_signable_bytes`]: a
/// versioned domain-separation prefix followed by the delimiter-joined
/// identity fields. Deterministic, so a receiver can recompute + verify
/// the Ed25519 signature against the signer's enrolled key. NEVER carries
/// content.
#[must_use]
pub fn revision_leaf_signable_bytes(
    memory_id: &str,
    kind: RecordKind,
    prior_version: Option<i64>,
    namespace: &str,
    agent_id: Option<&str>,
    created_at: &str,
) -> Vec<u8> {
    crate::governance::daemon_signer::preimage(
        crate::governance::daemon_signer::DaemonDomain::RevisionLeaf,
        &revision_leaf_signing_body(
            memory_id,
            kind,
            prior_version,
            namespace,
            agent_id,
            created_at,
        ),
    )
}

/// #10074 — the revision-leaf body the daemon signs under
/// [`crate::governance::daemon_signer::DaemonDomain::RevisionLeaf`]; tag plus body is byte-identical to
/// [`revision_leaf_signable_bytes`], so every stored leaf signature still
/// verifies.
#[must_use]
pub fn revision_leaf_signing_body(
    memory_id: &str,
    kind: RecordKind,
    prior_version: Option<i64>,
    namespace: &str,
    agent_id: Option<&str>,
    created_at: &str,
) -> Vec<u8> {
    let prior = prior_version.map(|v| v.to_string()).unwrap_or_default();
    let agent = agent_id.unwrap_or("");
    let mut bytes = Vec::with_capacity(
        memory_id.len()
            + kind.as_str().len()
            + prior.len()
            + namespace.len()
            + agent.len()
            + created_at.len()
            + 5,
    );
    bytes.extend_from_slice(memory_id.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(kind.as_str().as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(prior.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(namespace.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(agent.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(created_at.as_bytes());
    bytes
}

/// Canonical chain-bytes encoding of a stored leaf at a given `sequence`,
/// over which the NEXT row's `prev_hash` is computed. Mirrors
/// [`crate::signed_events::canonical_chain_bytes`] — byte-stable so an
/// auditor can replay the chain from the stored columns alone.
#[must_use]
pub fn canonical_revision_chain_bytes(leaf: &RevisionLeaf, sequence: i64) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(
        leaf.id.len()
            + leaf.memory_id.len()
            + leaf.kind.as_str().len()
            + leaf.namespace.len()
            + leaf.agent_id.as_deref().map_or(0, str::len)
            + leaf.created_at.len()
            + leaf.signature.as_ref().map_or(0, Vec::len)
            + 16
            + 8, // eight separators + headroom
    );
    out.extend_from_slice(leaf.id.as_bytes());
    out.push(FIELD_SEP);
    out.extend_from_slice(leaf.memory_id.as_bytes());
    out.push(FIELD_SEP);
    out.extend_from_slice(leaf.kind.as_str().as_bytes());
    out.push(FIELD_SEP);
    if let Some(v) = leaf.prior_version {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.push(FIELD_SEP);
    out.extend_from_slice(leaf.namespace.as_bytes());
    out.push(FIELD_SEP);
    out.extend_from_slice(leaf.agent_id.as_deref().unwrap_or("").as_bytes());
    out.push(FIELD_SEP);
    out.extend_from_slice(leaf.created_at.as_bytes());
    out.push(FIELD_SEP);
    if let Some(sig) = leaf.signature.as_ref() {
        out.extend_from_slice(sig);
    }
    out.push(FIELD_SEP);
    out.extend_from_slice(&sequence.to_be_bytes());
    out
}

/// S3-P0-1 (#10830) — transitive, length-prefixed v2 canonical chain-bytes
/// encoding of a `memory_revisions` row at `(sequence, prev_hash)`.
///
/// Replaces the legacy `0x1F` delimiter format (vulnerable to CWE-345
/// delimiter collision in arbitrary signature / text bytes) with injective
/// u64-BE length-prefixing + explicit presence tags for optional columns, AND
/// commits to `prev_hash` (32 bytes) so the revision chain is cryptographically
/// transitive.
#[must_use]
pub fn canonical_revision_chain_bytes_v2(
    leaf: &RevisionLeaf,
    sequence: i64,
    prev_hash: &[u8],
) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(
        REVISION_CHAIN_V2_DOMAIN.len()
            + leaf.id.len()
            + leaf.memory_id.len()
            + leaf.kind.as_str().len()
            + leaf.namespace.len()
            + leaf.agent_id.as_deref().map_or(0, str::len)
            + leaf.created_at.len()
            + leaf.signature.as_ref().map_or(0, Vec::len)
            + prev_hash.len()
            + 96,
    );
    out.extend_from_slice(REVISION_CHAIN_V2_DOMAIN);
    push_len_prefixed(&mut out, leaf.id.as_bytes());
    push_len_prefixed(&mut out, leaf.memory_id.as_bytes());
    push_len_prefixed(&mut out, leaf.kind.as_str().as_bytes());
    match leaf.prior_version {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_be_bytes());
        }
        None => out.push(0),
    }
    push_len_prefixed(&mut out, leaf.namespace.as_bytes());
    match leaf.agent_id.as_deref() {
        Some(a) => {
            out.push(1);
            push_len_prefixed(&mut out, a.as_bytes());
        }
        None => out.push(0),
    }
    push_len_prefixed(&mut out, leaf.created_at.as_bytes());
    match leaf.signature.as_deref() {
        Some(sig) => {
            out.push(1);
            push_len_prefixed(&mut out, sig);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&sequence.to_be_bytes());
    push_len_prefixed(&mut out, prev_hash);
    out
}

/// Read the `memory_revisions` chain head — `(max_sequence,
/// prev_canonical_hash)`. Returns `(0, ZERO_HASH)` on an empty table.
/// Mirrors [`crate::signed_events`]' `read_chain_head`.
///
/// v0.9.0 G5b (#1822) — `pub` so the audit-head witness emitter
/// ([`crate::governance::audit`]) can bind the `memory_revisions` head into
/// the dual-chain [`crate::models::ConditionType::AuditHeadWitness`] anchor
/// alongside the `signed_events` head.
pub fn read_revision_chain_head(conn: &Connection) -> Result<(i64, [u8; 32])> {
    #[allow(clippy::type_complexity)]
    let head: Option<(
        String,
        String,
        String,
        Option<i64>,
        String,
        Option<String>,
        String,
        Option<Vec<u8>>,
        i64,
        Vec<u8>,
    )> = conn
        .query_row(
            "SELECT id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
                    signature, sequence, prev_hash \
             FROM memory_revisions \
             ORDER BY sequence DESC \
             LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
                ))
            },
        )
        .optional()
        .context("read memory_revisions chain head")?;

    match head {
        None => Ok((0, ZERO_HASH)),
        Some((
            id,
            memory_id,
            kind_s,
            prior_version,
            namespace,
            agent_id,
            created_at,
            signature,
            sequence,
            prev_hash,
        )) => {
            let kind = RecordKind::from_str_opt(&kind_s).ok_or_else(|| {
                anyhow!("memory_revisions chain head has unknown kind {kind_s:?}")
            })?;
            let leaf = RevisionLeaf {
                id,
                memory_id,
                kind,
                prior_version,
                namespace,
                agent_id,
                created_at,
                signature,
            };
            let canon = if chain_hash_v2_enabled() {
                canonical_revision_chain_bytes_v2(&leaf, sequence, &prev_hash)
            } else {
                canonical_revision_chain_bytes(&leaf, sequence)
            };
            let mut hasher = Sha256::new();
            hasher.update(&canon);
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&hasher.finalize());
            Ok((sequence, digest))
        }
    }
}

/// S3-P0-1 (#10830) — recompute BOTH the transitive v2 hash and legacy v1 hash
/// (lowercase hex) for the surviving `memory_revisions` row at `sequence`, or
/// `None` when absent / unknown kind.
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn recompute_revision_row_hashes_at(
    conn: &Connection,
    sequence: i64,
) -> Result<Option<(String, String)>> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        String,
        String,
        Option<i64>,
        String,
        Option<String>,
        String,
        Option<Vec<u8>>,
        Vec<u8>,
    )> = conn
        .query_row(
            "SELECT id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
                    signature, prev_hash \
             FROM memory_revisions \
             WHERE sequence = ?1 \
             LIMIT 1",
            [sequence],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get::<_, Option<Vec<u8>>>(8)?.unwrap_or_default(),
                ))
            },
        )
        .optional()
        .context("recompute memory_revisions row at sequence")?;
    let Some((
        id,
        memory_id,
        kind_s,
        prior_version,
        namespace,
        agent_id,
        created_at,
        signature,
        prev_hash,
    )) = row
    else {
        return Ok(None);
    };
    let Some(kind) = RecordKind::from_str_opt(&kind_s) else {
        return Ok(None);
    };
    let leaf = RevisionLeaf {
        id,
        memory_id,
        kind,
        prior_version,
        namespace,
        agent_id,
        created_at,
        signature,
    };
    let mut h2 = Sha256::new();
    h2.update(canonical_revision_chain_bytes_v2(
        &leaf, sequence, &prev_hash,
    ));
    let v2_hex = crate::signed_events::hex_lower(h2.finalize().as_slice());
    let mut h1 = Sha256::new();
    h1.update(canonical_revision_chain_bytes(&leaf, sequence));
    let v1_hex = crate::signed_events::hex_lower(h1.finalize().as_slice());
    Ok(Some((v2_hex, v1_hex)))
}

/// Backward-compatible single-hash wrapper over
/// [`recompute_revision_row_hashes_at`].
///
/// # Errors
/// Propagates the `rusqlite` query error.
pub fn recompute_revision_row_hash_at(conn: &Connection, sequence: i64) -> Result<Option<String>> {
    Ok(recompute_revision_row_hashes_at(conn, sequence)?
        .map(|(v2, v1)| if chain_hash_v2_enabled() { v2 } else { v1 }))
}

/// S3-P0-2 (#10830) — outcome of walking the full `memory_revisions` hash chain
/// (shared across SQLite and Postgres).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub struct RevisionChainReport {
    /// Total rows walked in `memory_revisions`.
    pub rows_checked: u64,
    /// `true` when every row had a valid positive contiguous sequence, valid
    /// `RecordKind`, and verified `prev_hash` chain link (with monotonic v1->v2
    /// cutover, no downgrade).
    pub chain_intact: bool,
    /// First sequence where a chain or structural break was observed.
    pub first_break_sequence: Option<i64>,
    /// Inclusive `(from, to)` missing sequence ranges.
    pub sequence_gaps: Vec<(i64, i64)>,
    /// Highest valid sequence present (`0` when empty).
    pub head_sequence: i64,
    /// Sequences whose Ed25519 signature failed verification or was malformed.
    pub signature_failures: Vec<i64>,
}

impl RevisionChainReport {
    /// Empty clean report (vacuously valid when no revision rows exist).
    #[must_use]
    pub const fn empty_clean() -> Self {
        Self {
            rows_checked: 0,
            chain_intact: true,
            first_break_sequence: None,
            sequence_gaps: Vec::new(),
            head_sequence: 0,
            signature_failures: Vec::new(),
        }
    }

    /// `true` iff the `memory_revisions` chain held with no gaps and no
    /// signature failures.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.chain_intact && self.sequence_gaps.is_empty() && self.signature_failures.is_empty()
    }
}

/// One raw stored `memory_revisions` row fed to [`RevisionChainWalker`].
#[derive(Debug, Clone)]
pub struct StoredRevisionRow {
    pub id: String,
    pub memory_id: String,
    pub kind_raw: String,
    pub prior_version: Option<i64>,
    pub namespace: String,
    pub agent_id: Option<String>,
    pub created_at: String,
    pub signature: Option<Vec<u8>>,
    pub prev_hash: Vec<u8>,
    pub sequence: i64,
}

/// S3-P0-2 (#10830) — shared streaming verifier for `memory_revisions` used by
/// both SQLite ([`verify_revisions_chain`]) and Postgres (K3 parity).
pub struct RevisionChainWalker<'a> {
    verifier: Option<&'a ed25519_dalek::VerifyingKey>,
    pin_enrolled: bool,
    local_anchor: Option<&'a crate::identity::row_attest_anchor::TrustAnchor>,
    local_host_ids: Vec<String>,
    rows_checked: u64,
    chain_intact: bool,
    first_break_sequence: Option<i64>,
    sequence_gaps: Vec<(i64, i64)>,
    head_sequence: i64,
    signature_failures: Vec<i64>,
    expected_seq: i64,
    prev_hash_v2: [u8; 32],
    prev_hash_v1: [u8; 32],
    seen_v2_link: bool,
}

impl<'a> RevisionChainWalker<'a> {
    /// Start a new full-table revision-chain walk.
    #[must_use]
    pub fn new(
        verifier: Option<&'a ed25519_dalek::VerifyingKey>,
        pin_enrolled: bool,
        invalid_sequence_sample: Option<i64>,
    ) -> Self {
        Self {
            verifier,
            pin_enrolled,
            local_anchor: None,
            local_host_ids: Vec::new(),
            rows_checked: 0,
            chain_intact: invalid_sequence_sample.is_none(),
            first_break_sequence: invalid_sequence_sample,
            sequence_gaps: Vec::new(),
            head_sequence: 0,
            signature_failures: Vec::new(),
            expected_seq: 1,
            prev_hash_v2: ZERO_HASH,
            prev_hash_v1: ZERO_HASH,
            seen_v2_link: false,
        }
    }

    /// Attach an out-of-database local [`crate::identity::row_attest_anchor::TrustAnchor`]
    /// for unpinned local verification (`QUAL-B2`). Ignored when `pin_enrolled`
    /// is true.
    #[must_use]
    pub fn with_local_anchor(
        mut self,
        anchor: &'a crate::identity::row_attest_anchor::TrustAnchor,
        local_host_ids: Vec<String>,
    ) -> Self {
        if !self.pin_enrolled {
            self.local_anchor = Some(anchor);
            self.local_host_ids = local_host_ids;
        }
        self
    }

    /// Feed the next row ordered by `sequence ASC`.
    pub fn feed(&mut self, row: &StoredRevisionRow) {
        self.rows_checked = self.rows_checked.saturating_add(1);
        let seq = row.sequence;
        if seq > self.head_sequence {
            self.head_sequence = seq;
        }
        let step = ai_memory_core::trust_kernel::audit_chain::evaluate_audit_chain_step(
            seq,
            self.expected_seq,
            0,
            row.prev_hash.len(),
            row.prev_hash.as_slice() == ZERO_HASH.as_slice(),
            row.prev_hash.as_slice() == self.prev_hash_v2.as_slice(),
            row.prev_hash.as_slice() == self.prev_hash_v1.as_slice(),
            self.seen_v2_link,
        );
        self.seen_v2_link = step.next_seen_v2_link;
        if !step.seq_ok {
            if seq > self.expected_seq {
                self.sequence_gaps.push((self.expected_seq, seq - 1));
            }
            self.chain_intact = false;
            if self.first_break_sequence.is_none() {
                self.first_break_sequence = Some(seq);
            }
            self.expected_seq = seq;
        }
        if !step.link_ok {
            self.chain_intact = false;
            if self.first_break_sequence.is_none() {
                self.first_break_sequence = Some(seq);
            }
        }

        let Some(kind) = RecordKind::from_str_opt(&row.kind_raw) else {
            self.chain_intact = false;
            if self.first_break_sequence.is_none() {
                self.first_break_sequence = Some(seq);
            }
            self.expected_seq = self.expected_seq.saturating_add(1);
            return;
        };

        let leaf = RevisionLeaf {
            id: row.id.clone(),
            memory_id: row.memory_id.clone(),
            kind,
            prior_version: row.prior_version,
            namespace: row.namespace.clone(),
            agent_id: row.agent_id.clone(),
            created_at: row.created_at.clone(),
            signature: row.signature.clone(),
        };

        // Per-row signature verification (when a signature is present, or when
        // an audit pin is enrolled and signature is missing).
        match row.signature.as_deref() {
            Some(sig) if sig.len() != ed25519_dalek::SIGNATURE_LENGTH => {
                self.signature_failures.push(seq);
            }
            Some(sig) => {
                if let Some(vk) = self.verifier {
                    let body = revision_leaf_signing_body(
                        &leaf.memory_id,
                        leaf.kind,
                        leaf.prior_version,
                        &leaf.namespace,
                        leaf.agent_id.as_deref(),
                        &leaf.created_at,
                    );
                    let primary_ok = crate::governance::daemon_signer::verify(
                        vk,
                        crate::governance::daemon_signer::DaemonDomain::RevisionLeaf,
                        &body,
                        sig,
                    );
                    if !primary_ok {
                        let anchor_ok = !self.pin_enrolled
                            && self.local_anchor.is_some_and(|anchor| {
                                let verify_agent = |agent: &str| {
                                    anchor.verify_key_for_agent_span_only(
                                        agent,
                                        &leaf.created_at,
                                        |cand| {
                                            crate::governance::daemon_signer::verify(
                                                cand,
                                                crate::governance::daemon_signer::DaemonDomain::RevisionLeaf,
                                                &body,
                                                sig,
                                            )
                                        },
                                    )
                                };
                                leaf.agent_id
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .is_some_and(verify_agent)
                                    || self
                                        .local_host_ids
                                        .iter()
                                        .any(|host_id| verify_agent(host_id))
                            });
                        if !anchor_ok {
                            self.signature_failures.push(seq);
                        }
                    }
                }
            }
            None => {
                if self.pin_enrolled {
                    self.signature_failures.push(seq);
                }
            }
        }

        let mut h2 = Sha256::new();
        h2.update(canonical_revision_chain_bytes_v2(
            &leaf,
            seq,
            &row.prev_hash,
        ));
        self.prev_hash_v2.copy_from_slice(&h2.finalize());
        let mut h1 = Sha256::new();
        h1.update(canonical_revision_chain_bytes(&leaf, seq));
        self.prev_hash_v1.copy_from_slice(&h1.finalize());

        self.expected_seq = self.expected_seq.saturating_add(1);
    }

    /// Finalize the walk into a [`RevisionChainReport`].
    #[must_use]
    pub fn finish(self) -> RevisionChainReport {
        RevisionChainReport {
            rows_checked: self.rows_checked,
            chain_intact: self.chain_intact,
            first_break_sequence: self.first_break_sequence,
            sequence_gaps: self.sequence_gaps,
            head_sequence: self.head_sequence,
            signature_failures: self.signature_failures,
        }
    }
}

/// S3-P0-2 (#10830) — full SQLite `memory_revisions` hash-chain + signature
/// walk. Returns an empty clean report if the table does not exist (legacy
/// minimal schema); otherwise walks every row in `sequence ASC` order.
///
/// # Errors
/// Propagates underlying SQLite read errors.
pub fn verify_revisions_chain(
    conn: &Connection,
    audit_pubkey: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<RevisionChainReport> {
    let table_exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master \
             WHERE type = 'table' AND name = 'memory_revisions')",
            [],
            |r| r.get(0),
        )
        .context("verify_revisions_chain: check table existence")?;
    if !table_exists {
        return Ok(RevisionChainReport::empty_clean());
    }

    let (bad_count, bad_sample): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MIN(sequence), 0) \
             FROM memory_revisions \
             WHERE sequence IS NULL OR sequence <= 0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .context("verify_revisions_chain: check invalid sequence rows")?;

    let in_process = crate::governance::audit::resolve_daemon_verifying_key();
    let verifier = audit_pubkey.or(in_process.as_ref());
    let local_anchor =
        crate::signed_events::resolve_local_audit_anchor(audit_pubkey, in_process.as_ref());
    let mut walker = RevisionChainWalker::new(
        verifier,
        audit_pubkey.is_some(),
        (bad_count > 0).then_some(bad_sample),
    );
    if let Some((ref anchor, ref host_ids)) = local_anchor {
        walker = walker.with_local_anchor(anchor, host_ids.clone());
    }

    let mut stmt = conn
        .prepare(
            "SELECT id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
                    signature, prev_hash, sequence \
             FROM memory_revisions \
             WHERE sequence IS NOT NULL AND sequence > 0 \
             ORDER BY sequence ASC",
        )
        .context("verify_revisions_chain: prepare")?;
    let mut rows = stmt.query([]).context("verify_revisions_chain: query")?;
    while let Some(row) = rows.next().context("verify_revisions_chain: next row")? {
        let stored = StoredRevisionRow {
            id: row.get(0).context("verify_revisions_chain: id")?,
            memory_id: row.get(1).context("verify_revisions_chain: memory_id")?,
            kind_raw: row.get(2).context("verify_revisions_chain: kind")?,
            prior_version: row
                .get(3)
                .context("verify_revisions_chain: prior_version")?,
            namespace: row.get(4).context("verify_revisions_chain: namespace")?,
            agent_id: row.get(5).context("verify_revisions_chain: agent_id")?,
            created_at: row.get(6).context("verify_revisions_chain: created_at")?,
            signature: row.get(7).context("verify_revisions_chain: signature")?,
            prev_hash: row
                .get::<_, Option<Vec<u8>>>(8)
                .context("verify_revisions_chain: prev_hash")?
                .unwrap_or_default(),
            sequence: row.get(9).context("verify_revisions_chain: sequence")?,
        };
        walker.feed(&stored);
    }
    Ok(walker.finish())
}

/// Append ONE signed identity-only leaf to `memory_revisions`, computing
/// the `prev_hash` + `sequence` chain columns at insert time. The caller
/// owns the transaction (this is the `_no_tx` / in-tx shape, mirroring
/// [`crate::signed_events::append_signed_event_no_tx`]) so the leaf can be
/// appended in the SAME transaction as the data mutation it records — the
/// chain never lags the data and a rollback discards both.
///
/// # Errors
///
/// Propagates the chain-head read error or the INSERT error. Callers MUST
/// roll back their own transaction on error.
pub fn append_revision_leaf(conn: &Connection, leaf: &RevisionLeaf) -> Result<()> {
    let (max_seq, prev_hash) =
        read_revision_chain_head(conn).context("append revision leaf: read head")?;
    let next_seq = max_seq + 1;
    conn.execute(
        "INSERT INTO memory_revisions \
            (id, memory_id, kind, prior_version, namespace, agent_id, created_at, \
             signature, prev_hash, sequence) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            leaf.id,
            leaf.memory_id,
            leaf.kind.as_str(),
            leaf.prior_version,
            leaf.namespace,
            leaf.agent_id,
            leaf.created_at,
            leaf.signature,
            prev_hash.to_vec(),
            next_seq,
        ],
    )
    .context("append revision leaf: insert")?;
    Ok(())
}

/// v0.9.0 G6 (#1823) STEP 2 — the gated sqlite convenience used by every
/// sanctioned mutation primitive. When the append-only spine is OFF (the
/// default) this is a NO-OP, so the legacy mutation path stays
/// BYTE-IDENTICAL. When ON it mints a fresh leaf id, signs the
/// identity-only bytes with the daemon audit key (unsigned when no key is
/// installed, same posture as `signed_events`), and appends ONE leaf in
/// the caller's transaction via [`append_revision_leaf`].
///
/// Callers hold the surrounding transaction and MUST emit the leaf in the
/// SAME tx as the mutation it records — BEFORE a destructive delete
/// (capture-then-compact) or alongside an in-place content UPDATE (COW
/// supersede) — so the chain never lags the data and a rollback discards
/// both. Content is NEVER carried (an erased row must not be re-leaked).
///
/// # Errors
///
/// Propagates the chain-head read / INSERT error from
/// [`append_revision_leaf`]. The caller MUST roll back its own transaction.
pub fn emit_revision_leaf_if_enabled(
    conn: &Connection,
    memory_id: &str,
    kind: RecordKind,
    prior_version: Option<i64>,
    namespace: &str,
    agent_id: Option<&str>,
    created_at: &str,
) -> Result<()> {
    if !crate::config::append_only_enabled() {
        return Ok(());
    }
    let leaf = RevisionLeaf::new(
        uuid::Uuid::new_v4().to_string(),
        memory_id,
        kind,
        prior_version,
        namespace,
        agent_id.map(str::to_string),
        created_at,
    )
    .signed();
    append_revision_leaf(conn, &leaf)
}

/// v0.9.0 G13-mem (#1859, COND 1) — the SINGLE predicate that decides
/// whether `consolidate` appends its per-source `CONSOLIDATE` leaf, shared
/// verbatim by BOTH backends (`db::consolidate` here and
/// `PostgresStore::consolidate` via `pg_emit_consolidate_leaf_if_enabled`).
///
/// A leaf is emitted when EITHER spine is on:
///   * `append_only` (#1823 G6) — the capture-then-compact discipline that
///     already emitted the Postgres CONSOLIDATE leaf pre-#1859, OR
///   * `consolidate_tombstone_sources` (#1859 G13) — the lineage-DAG
///     tombstone path, whose acceptance invariant ("a CONSOLIDATE leaf is
///     appended") must hold even when the append-only spine is off. This
///     is the DELIBERATE decoupling COND 1 requires: the gated
///     [`emit_revision_leaf_if_enabled`] helper hard-returns unless
///     `append_only_enabled()`, so routing the lineage emission through it
///     would silently no-op.
///
/// Keying every consolidate emission to this ONE predicate — and calling
/// [`emit_consolidate_leaf`] exactly once per source — is what guarantees
/// EXACTLY ONE leaf per source under every flag combination (never zero
/// when either spine is on, never two when both are).
#[must_use]
pub fn consolidate_leaf_enabled() -> bool {
    crate::config::append_only_enabled() || crate::config::consolidate_tombstone_sources_enabled()
}

/// v0.9.0 G13-mem (#1859, COND 1) — append EXACTLY ONE signed
/// `CONSOLIDATE` leaf for one merged-away source, in the caller's open
/// transaction. The sqlite half of the single emission site; callers gate
/// on [`consolidate_leaf_enabled`] and call this at most once per source.
///
/// # Errors
///
/// Propagates the chain-head read / INSERT error from
/// [`append_revision_leaf`]. The caller MUST roll back its own transaction.
pub fn emit_consolidate_leaf(
    conn: &Connection,
    memory_id: &str,
    prior_version: Option<i64>,
    namespace: &str,
    agent_id: Option<&str>,
    created_at: &str,
) -> Result<()> {
    let leaf = RevisionLeaf::new(
        uuid::Uuid::new_v4().to_string(),
        memory_id,
        RecordKind::Consolidate,
        prior_version,
        namespace,
        agent_id.map(str::to_string),
        created_at,
    )
    .signed();
    append_revision_leaf(conn, &leaf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_kind_roundtrips_all_seven() {
        for k in RecordKind::ALL {
            assert_eq!(RecordKind::from_str_opt(k.as_str()), Some(k));
        }
        assert_eq!(RecordKind::ALL.len(), 7);
        assert!(RecordKind::from_str_opt("NOPE").is_none());
    }

    #[test]
    fn signable_bytes_are_identity_only_and_domain_prefixed() {
        let b = revision_leaf_signable_bytes(
            "mem-1",
            RecordKind::Supersede,
            Some(3),
            "global",
            Some("ai:alice"),
            "2026-06-30T00:00:00Z",
        );
        assert!(b.starts_with(b"memory-revision-v1\x00"));
        // Identity fields present; no content anywhere in scope.
        let s = String::from_utf8_lossy(&b);
        assert!(s.contains("mem-1"));
        assert!(s.contains("SUPERSEDE"));
        assert!(s.contains("global"));
        assert!(s.contains("ai:alice"));
    }

    #[test]
    fn append_revision_leaf_chains_prev_hash_and_sequence() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE memory_revisions (\
                 id TEXT PRIMARY KEY, memory_id TEXT NOT NULL, kind TEXT NOT NULL, \
                 prior_version INTEGER, namespace TEXT NOT NULL, agent_id TEXT, \
                 created_at TEXT NOT NULL, signature BLOB, prev_hash BLOB NOT NULL, \
                 sequence INTEGER NOT NULL);",
        )
        .unwrap();

        let leaf1 = RevisionLeaf::new(
            "rev-1",
            "mem-1",
            RecordKind::Supersede,
            Some(1),
            "global",
            Some("ai:alice".to_string()),
            "2026-06-30T00:00:00Z",
        );
        append_revision_leaf(&conn, &leaf1).unwrap();
        let leaf2 = RevisionLeaf::new(
            "rev-2",
            "mem-1",
            RecordKind::Tombstone,
            Some(2),
            "global",
            Some("ai:alice".to_string()),
            "2026-06-30T00:00:01Z",
        );
        append_revision_leaf(&conn, &leaf2).unwrap();

        let (seq1, ph1): (i64, Vec<u8>) = conn
            .query_row(
                "SELECT sequence, prev_hash FROM memory_revisions WHERE id = 'rev-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let (seq2, ph2): (i64, Vec<u8>) = conn
            .query_row(
                "SELECT sequence, prev_hash FROM memory_revisions WHERE id = 'rev-2'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();

        assert_eq!(seq1, 1);
        assert_eq!(seq2, 2);
        // First row anchors to the all-zero head.
        assert_eq!(ph1, ZERO_HASH.to_vec());
        // Second row's prev_hash is the SHA-256 over leaf1's transitive v2
        // canonical chain bytes at (sequence=1, prev_hash=ZERO_HASH).
        let mut hasher = Sha256::new();
        hasher.update(canonical_revision_chain_bytes_v2(&leaf1, 1, &ZERO_HASH));
        assert_eq!(ph2, hasher.finalize().as_slice());
    }

    #[test]
    fn s3_p0_1_revision_chain_is_transitive() {
        let setup = |first_mem_id: &str| {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(
                "CREATE TABLE memory_revisions (\
                     id TEXT PRIMARY KEY, memory_id TEXT NOT NULL, kind TEXT NOT NULL, \
                     prior_version INTEGER, namespace TEXT NOT NULL, agent_id TEXT, \
                     created_at TEXT NOT NULL, signature BLOB, prev_hash BLOB NOT NULL, \
                     sequence INTEGER NOT NULL);",
            )
            .unwrap();
            let leaf1 = RevisionLeaf::new(
                "rev-1",
                first_mem_id,
                RecordKind::Supersede,
                Some(1),
                "global",
                Some("ai:alice".to_string()),
                "2026-06-30T00:00:00Z",
            );
            append_revision_leaf(&conn, &leaf1).unwrap();
            let leaf2 = RevisionLeaf::new(
                "rev-2",
                "mem-2",
                RecordKind::Tombstone,
                Some(2),
                "global",
                Some("ai:alice".to_string()),
                "2026-06-30T00:00:01Z",
            );
            append_revision_leaf(&conn, &leaf2).unwrap();
            let leaf3 = RevisionLeaf::new(
                "rev-3",
                "mem-3",
                RecordKind::Archive,
                Some(3),
                "global",
                Some("ai:alice".to_string()),
                "2026-06-30T00:00:02Z",
            );
            append_revision_leaf(&conn, &leaf3).unwrap();
            conn.query_row(
                "SELECT prev_hash FROM memory_revisions WHERE sequence = 3",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .unwrap()
        };
        assert_ne!(
            setup("mem-1"),
            setup("mem-1-TAMPERED"),
            "S3-P0-1: revision 3's prev_hash must transitively commit to revision 1 via revision 2's prev_hash"
        );
    }

    #[test]
    fn s3_p0_1_revision_v2_prevents_0x1f_delimiter_collision() {
        let a = RevisionLeaf::new(
            "a\x1fb",
            "c",
            RecordKind::Supersede,
            None,
            "ns",
            None,
            "2026-06-30T00:00:00Z",
        );
        let b = RevisionLeaf::new(
            "a",
            "b\x1fc",
            RecordKind::Supersede,
            None,
            "ns",
            None,
            "2026-06-30T00:00:00Z",
        );
        // Legacy v1 collided on 0x1F; v2 length-prefixing is injective!
        assert_eq!(
            canonical_revision_chain_bytes(&a, 1),
            canonical_revision_chain_bytes(&b, 1),
            "v1 demonstrably suffered 0x1F delimiter collision"
        );
        assert_ne!(
            canonical_revision_chain_bytes_v2(&a, 1, &ZERO_HASH),
            canonical_revision_chain_bytes_v2(&b, 1, &ZERO_HASH),
            "S3-P0-1: v2 must be injective and immune to 0x1F delimiter collisions"
        );
    }

    #[test]
    fn s3_p0_2_verify_revisions_chain_detects_tamper_gaps_and_bad_sig() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE memory_revisions (\
                 id TEXT PRIMARY KEY, memory_id TEXT NOT NULL, kind TEXT NOT NULL, \
                 prior_version INTEGER, namespace TEXT NOT NULL, agent_id TEXT, \
                 created_at TEXT NOT NULL, signature BLOB, prev_hash BLOB NOT NULL, \
                 sequence INTEGER NOT NULL);",
        )
        .unwrap();
        for i in 1..=3 {
            let leaf = RevisionLeaf::new(
                format!("rev-{i}"),
                format!("mem-{i}"),
                RecordKind::Supersede,
                Some(i),
                "global",
                Some("ai:alice".to_string()),
                "2026-06-30T00:00:00Z",
            );
            append_revision_leaf(&conn, &leaf).unwrap();
        }
        let clean = verify_revisions_chain(&conn, None).unwrap();
        assert!(clean.is_clean(), "clean chain must verify: {clean:?}");
        assert_eq!(clean.rows_checked, 3);
        assert_eq!(clean.head_sequence, 3);

        // Tamper a middle row's memory_id -> breaks sequence 3's prev_hash!
        conn.execute(
            "UPDATE memory_revisions SET memory_id = 'tampered' WHERE sequence = 2",
            [],
        )
        .unwrap();
        let broken = verify_revisions_chain(&conn, None).unwrap();
        assert!(
            !broken.is_clean(),
            "tampered revision chain must fail closed"
        );
        assert_eq!(broken.first_break_sequence, Some(3));

        // Malformed signature length -> recorded in signature_failures!
        conn.execute(
            "UPDATE memory_revisions SET signature = X'deadbeef' WHERE sequence = 1",
            [],
        )
        .unwrap();
        let bad_sig = verify_revisions_chain(&conn, None).unwrap();
        assert_eq!(bad_sig.signature_failures, vec![1]);
    }
}

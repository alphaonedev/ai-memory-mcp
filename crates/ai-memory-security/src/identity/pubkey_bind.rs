// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! v1.0.0 #3464 — proof of possession for agent public-key binding.
//!
//! Before this module, `PUT /api/v1/agents/{id}/pubkey` (and the CLI/storage
//! twins) took a **self-asserted** base64 key and wrote it onto the agent's
//! `_agents` registration row. The key was validated as a curve point,
//! admin-gated and audited — but nothing proved the caller controlled the
//! matching PRIVATE key. So anyone holding the admin role could bind a key
//! they owned to somebody else's agent id and then mint `agent_attested`
//! writes as that agent: the strongest provenance claim the substrate makes,
//! forgeable from a role claim alone.
//!
//! The fix is a challenge-response, and — more importantly — a TYPE that
//! makes the unproven bind unrepresentable. [`PossessionProof`] has no public
//! constructor: the only ways to obtain one are
//! [`PossessionProof::verify_challenge_response`] (a signature by the
//! candidate key over a storage-consumed, single-use, domain-separated
//! transcript; accepted only for first bootstrap or same-key reassertion) and
//! the crate-internal lineage constructors: predecessor-signed succession may
//! advance only an OPEN head, while independently verified M-of-N guardian
//! recovery may also advance a CLOSED/revoked head.
//! `storage::bind_agent_pubkey` consumes the [`PossessionProof`] and atomically
//! checks its private target/key claims against current storage state, so a
//! witness cannot be reused or retargeted and candidate possession cannot
//! replace an anchored identity. That is the control: a structural prevention,
//! not an enumerated set of guarded entry points.
//!
//! # Transcript
//!
//! The bytes the candidate key signs are domain-separated and
//! LENGTH-PREFIXED, so no field boundary can be shifted to make one
//! transcript read as another (`agent_id="a"`, `pubkey="bc"` and
//! `agent_id="ab"`, `pubkey="c"` produce different bytes):
//!
//! ```text
//! "ai-memory/bind-pubkey/v1"
//!   || u32be(len(agent_id))   || agent_id
//!   || u32be(len(pubkey_b64)) || pubkey_b64
//!   || u32be(len(nonce_b64))  || nonce_b64
//!   || u32be(len(expires_at)) || expires_at
//! ```
//!
//! Binding `agent_id` AND `pubkey_b64` into the signed bytes means a proof
//! captured for one (agent, key) pair cannot be replayed onto another, and
//! binding `expires_at` means the freshness bound the server issued is itself
//! covered by the signature.
//!
//! # Freshness and single use
//!
//! The nonce is minted by the daemon and stored DURABLY in
//! `agent_pubkey_challenges` (see `storage::issue_pubkey_bind_challenge`);
//! consuming it is one atomic conditional `UPDATE` whose `consumed_at IS NULL`
//! predicate IS the admit-once decision, so a challenge can authorize at most
//! one proof-verification attempt even under concurrent submission. A bad
//! answer burns the nonce and authorizes no bind.
//!
//! Durable rather than in-process, deliberately: the certified Postgres tier
//! supports SEVERAL DAEMONS ON ONE SHARED STORE, so issuing the challenge on
//! one replica and answering it on another is a SUPPORTED deployment shape,
//! not an edge case. An in-process cache would fail those binds closed with an
//! opaque 403 and no in-product remedy, would void every outstanding enrolment
//! on a rolling deploy, and could not serve the CLI, which holds no daemon at
//! all.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::Signature;

mod backfill;
mod challenge;
mod refusal;

pub use backfill::BackfillBoundAt;
pub use backfill::BackfillBoundAtError;
pub use challenge::{
    BIND_CHALLENGE_NONCE_LEN, BIND_CHALLENGE_TTL_SECS, BIND_CHALLENGE_V1_DOMAIN, BindChallenge,
    bind_challenge_transcript, new_challenge_id, new_challenge_nonce, sign_bind_challenge,
};
pub use refusal::{BindAuthority, BindProofError, StorageAuthRefusal};

/// Storage-issued receipt proving a durable challenge won the atomic
/// single-use consume.
///
/// Its field is private and it is deliberately neither [`Clone`] nor
/// constructible by callers. The only constructors live in the SQLite and
/// PostgreSQL consume funnels, so a caller-built [`BindChallenge`] can be
/// signed but can never mint a [`PossessionProof`]. Consuming this value in
/// [`PossessionProof::verify_challenge_response`] and then consuming that
/// witness in the bind funnel makes admit-once structural across the public
/// Rust API too, not just an HTTP/CLI convention.
#[derive(Debug)]
pub struct ConsumedBindChallenge(BindChallenge);

impl ConsumedBindChallenge {
    /// Minted only after the backend's conditional consume wins.
    #[must_use]
    pub fn from_storage(challenge: BindChallenge) -> Self {
        Self(challenge)
    }

    /// Crate-internal inspection for exact stored-expiry matching on the CLI.
    #[must_use]
    pub fn challenge(&self) -> &BindChallenge {
        &self.0
    }
}

/// Unforgeable witness that a key binding is authorised.
///
/// Constructible ONLY by [`Self::verify_challenge_response`] (external
/// bootstrap/same-key surfaces), [`Self::from_verified_lineage_succession`]
/// (crate-internal predecessor rotation), or
/// [`Self::from_verified_guardian_recovery`] (crate-internal M-of-N recovery).
/// Private tuple claims make retargeting a valid witness unrepresentable rather
/// than merely discouraged (rust-1.98 ERRORS-09).
#[derive(Debug)]
pub struct PossessionProof {
    authority: BindAuthority,
    /// Exact target tuple this witness authorizes. Keeping these claims on
    /// the unforgeable value prevents a valid proof from being passed to the
    /// storage funnel with different bind arguments.
    agent_id: String,
    pubkey_b64: String,
    /// Current/history key that authorized a verified lineage transition.
    /// External candidate-possession proofs never carry one and therefore
    /// cannot authorize replacement of an anchored identity.
    predecessor_pubkey_b64: Option<String>,
    /// The consumed challenge nonce, for the audit row. `None` for the
    /// lineage authority, which carries its own signed record.
    nonce_b64: Option<String>,
}

/// Single-use private write-capability token issued by
/// [`PossessionProof::authorize_storage_state`] only when storage state must
/// change (first bind, lineage succession rotation, or guardian recovery,
/// #10109). Deliberately neither `Copy` nor `Clone`.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct BindWriteCap(());

/// Single-use private capability token issued only when an agent has a
/// canonical flat `_agents.metadata.agent_pubkey` matching the presented key
/// but zero rows in `agent_pubkey_history` (#10231). Authorizes inserting the
/// backfill history row while making any `_agents` rewrite unrepresentable.
/// Deliberately neither `Copy` nor `Clone`.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct HistoryBackfillCap(());

/// Outcome of checking a [`PossessionProof`] against locked storage state (#10109, #10231).
///
/// `AlreadyBound` carries no write capability so both SQLite and PostgreSQL
/// short-circuit before touching `memories`, `agent_pubkey_history`,
/// `memory_revisions`, or `row_attestations`. `BackfillHistoryOnly` carries
/// only [`HistoryBackfillCap`], authorizing a single history backfill row while
/// keeping `_agents` (`write_signature`, `attest_level`, `updated_at`,
/// `pubkey_bound_at`) byte-identical.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum BindAuthorization {
    /// The exact candidate key is already the live open history binding and
    /// flat `_agents` binding; perform zero writes.
    AlreadyBound,
    /// Flat-only legacy state: canonical flat `_agents` key already equals the
    /// presented key, but `agent_pubkey_history` is empty (#10231). Backfill
    /// one open history row without touching `_agents` or `memory_revisions`.
    BackfillHistoryOnly(HistoryBackfillCap),
    /// Storage state must change; carries the single-use private write capability.
    WriteRequired(BindWriteCap),
}

/// Which guard layer proved the agent's key is already bound and unchanged
/// (#10109 r1 item 3, #10231). Lets tests assert that the primary authorization
/// gate decided upfront while keeping the inner history-reuse check as defence
/// in depth.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUnchangedSource {
    /// Decided upfront by [`PossessionProof::authorize_storage_state`].
    AuthorizedAlreadyBound,
    /// Flat-only legacy agent backfilled into `agent_pubkey_history` (`0 -> 1`)
    /// without mutating `_agents` (#10231).
    FlatOnlyBackfill,
    /// Caught by the inner history-reuse defence-in-depth check.
    HistoryReuseDefenseInDepth,
}

/// Typed outcome of synchronizing an agent's bound key during a bind or lineage
/// append (#10109, #10196, #10197): names the two lawful cases so no caller can
/// turn "already bound to the same key" into an error or a redundant write.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum LineageKeySync {
    /// Key state changed (or history/flat state was bootstrapped); carries the
    /// single-use [`BindWriteCap`] authorizing the flat `_agents` projection write.
    KeyWritten(BindWriteCap),
    /// The exact key is already live and bound in both history and `_agents`;
    /// record the lineage row if requested and skip all key writes.
    KeyUnchanged(KeyUnchangedSource),
}

impl PossessionProof {
    /// The authority that admitted this binding.
    #[must_use]
    pub const fn authority(&self) -> BindAuthority {
        self.authority
    }

    /// The consumed challenge nonce, when the authority is a possession
    /// proof.
    #[must_use]
    pub fn nonce_b64(&self) -> Option<&str> {
        self.nonce_b64.as_deref()
    }

    /// Verify `signature_b64` as a signature by the challenge's candidate key
    /// over [`bind_challenge_transcript`], and mint the witness.
    ///
    /// `consumed` is an opaque receipt constructible only by a durable
    /// backend's atomic consume funnel. Taking it by value means this verifier
    /// cannot be reached with a caller-built challenge or invoked twice for
    /// the same receipt.
    ///
    /// `agent_id` / `pubkey_b64` are the values the BIND will use. They are
    /// re-checked against the challenge here so a challenge minted for one
    /// pair can never admit a bind of another — the confused-deputy step that
    /// would otherwise reopen the whole defect.
    ///
    /// Freshness is evaluated against this process's current UTC clock. The
    /// clock is intentionally not an API argument: a caller that already won
    /// the atomic storage consume must not be able to delay verification and
    /// then supply an earlier instant to revive the expired receipt.
    ///
    /// # Errors
    ///
    /// [`BindProofError`] — mismatch, expiry, malformed material, or a
    /// signature that does not verify. Fail-closed in every case.
    pub fn verify_challenge_response(
        consumed: ConsumedBindChallenge,
        agent_id: &str,
        pubkey_b64: &str,
        signature_b64: &str,
    ) -> Result<Self, BindProofError> {
        Self::verify_challenge_response_at(
            consumed,
            agent_id,
            pubkey_b64,
            signature_b64,
            chrono::Utc::now().fixed_offset(),
        )
    }

    /// Private clock-injected core. Production callers cannot choose the
    /// freshness clock; keeping injection private permits exact-boundary unit
    /// tests without reopening the direct Rust API bypass.
    fn verify_challenge_response_at(
        consumed: ConsumedBindChallenge,
        agent_id: &str,
        pubkey_b64: &str,
        signature_b64: &str,
        now: chrono::DateTime<chrono::FixedOffset>,
    ) -> Result<Self, BindProofError> {
        let challenge = &consumed.0;
        let canonical_pubkey = crate::identity::keypair::canonical_public_base64(pubkey_b64)
            .map_err(|_| BindProofError::MalformedPubkey)?;
        if challenge.agent_id != agent_id || challenge.pubkey_b64 != canonical_pubkey {
            return Err(BindProofError::ChallengeMismatch);
        }
        let expires = chrono::DateTime::parse_from_rfc3339(&challenge.expires_at)
            .map_err(|_| BindProofError::Expired)?;
        if now >= expires {
            return Err(BindProofError::Expired);
        }
        // Bound the window from ABOVE as well. A first-party backend always
        // issues within the TTL; retaining the check fails closed if durable
        // state is corrupted or a future adapter returns an invalid receipt.
        if expires - now > chrono::Duration::seconds(BIND_CHALLENGE_TTL_SECS) {
            return Err(BindProofError::Expired);
        }
        let key = crate::identity::keypair::decode_public_base64(&canonical_pubkey)
            .map_err(|_| BindProofError::MalformedPubkey)?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(signature_b64.trim())
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(signature_b64.trim()))
            .map_err(|_| BindProofError::MalformedSignature)?;
        let sig_arr: [u8; ed25519_dalek::SIGNATURE_LENGTH] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| BindProofError::MalformedSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        let transcript = bind_challenge_transcript(
            agent_id,
            &canonical_pubkey,
            &challenge.nonce_b64,
            &challenge.expires_at,
        );
        key.verify_strict(&transcript, &sig)
            .map_err(|_| BindProofError::ProofInvalid)?;
        Ok(Self {
            authority: BindAuthority::PossessionProof,
            agent_id: agent_id.to_string(),
            pubkey_b64: canonical_pubkey,
            predecessor_pubkey_b64: None,
            nonce_b64: Some(consumed.0.nonce_b64),
        })
    }

    /// Mint the witness for a lineage rotation whose succession signature the
    /// caller has ALREADY verified under the predecessor key
    /// (`storage::append_lineage_record`).
    ///
    /// `pub(crate)` on purpose: no external surface may reach this authority,
    /// so the only externally-driven way to bind a key stays the
    /// challenge-response.
    pub fn from_verified_lineage_succession(
        agent_id: &str,
        predecessor_pubkey_b64: &str,
        successor_pubkey_b64: &str,
    ) -> Result<Self, BindProofError> {
        Ok(Self {
            authority: BindAuthority::LineageSuccession,
            agent_id: agent_id.to_string(),
            pubkey_b64: crate::identity::keypair::canonical_public_base64(successor_pubkey_b64)
                .map_err(|_| BindProofError::MalformedPubkey)?,
            predecessor_pubkey_b64: Some(
                crate::identity::keypair::canonical_public_base64(predecessor_pubkey_b64)
                    .map_err(|_| BindProofError::MalformedPubkey)?,
            ),
            nonce_b64: None,
        })
    }

    /// Mint the witness for a recovery record whose M-of-N guardian quorum
    /// the caller has already verified.
    ///
    /// This is deliberately distinct from predecessor-signed succession:
    /// only guardian recovery may advance from a closed/revoked history head.
    pub fn from_verified_guardian_recovery(
        agent_id: &str,
        predecessor_pubkey_b64: &str,
        successor_pubkey_b64: &str,
    ) -> Result<Self, BindProofError> {
        Ok(Self {
            authority: BindAuthority::GuardianRecovery,
            agent_id: agent_id.to_string(),
            pubkey_b64: crate::identity::keypair::canonical_public_base64(successor_pubkey_b64)
                .map_err(|_| BindProofError::MalformedPubkey)?,
            predecessor_pubkey_b64: Some(
                crate::identity::keypair::canonical_public_base64(predecessor_pubkey_b64)
                    .map_err(|_| BindProofError::MalformedPubkey)?,
            ),
            nonce_b64: None,
        })
    }

    /// Re-check this witness against the exact storage state that will be
    /// mutated.
    ///
    /// `latest_history` is `(key, is_open)`. Candidate possession permits
    /// only a first, unanchored bootstrap or an idempotent reassertion of the
    /// same still-live key. Every distinct replacement requires the
    /// crate-private lineage authority, whose predecessor must match the
    /// latest durable anchor. A closed history is deliberately not reopenable
    /// by candidate possession: recovery goes through the signed lineage /
    /// guardian-quorum path.
    #[cfg(test)]
    pub(crate) fn authorize_storage_state(
        &self,
        agent_id: &str,
        pubkey_b64: &str,
        flat_pubkey_b64: Option<&str>,
        latest_history: Option<(&str, bool)>,
    ) -> Result<BindAuthorization, BindProofError> {
        self.authorize_storage_state_with_cause(
            agent_id,
            pubkey_b64,
            flat_pubkey_b64,
            latest_history,
        )
        .map_err(|(err, _cause)| err)
    }

    /// Same decision as [`Self::authorize_storage_state`], also returning the
    /// exact internal [`StorageAuthRefusal`] for operator logging and forensic
    /// audit reasons (#10109 r1 item 5). Wire responses stay opaque `403`.
    pub fn authorize_storage_state_with_cause(
        &self,
        agent_id: &str,
        pubkey_b64: &str,
        flat_pubkey_b64: Option<&str>,
        latest_history: Option<(&str, bool)>,
    ) -> Result<BindAuthorization, (BindProofError, StorageAuthRefusal)> {
        let canonical_pubkey = crate::identity::keypair::canonical_public_base64(pubkey_b64)
            .map_err(|_| {
                (
                    BindProofError::BindingNotAuthorized,
                    StorageAuthRefusal::BindingNotAuthorized,
                )
            })?;
        if self.agent_id != agent_id || self.pubkey_b64 != canonical_pubkey {
            return Err((
                BindProofError::BindingNotAuthorized,
                StorageAuthRefusal::BindingNotAuthorized,
            ));
        }
        // #10830 (`SEC-P2-3`) — compare stored canonical keys against the
        // canonicalized candidate key (never the raw caller-supplied spelling).
        let pubkey_b64 = canonical_pubkey.as_str();
        for stored in flat_pubkey_b64
            .into_iter()
            .chain(latest_history.map(|(key, _)| key))
        {
            let canonical =
                crate::identity::keypair::canonical_public_base64(stored).map_err(|_| {
                    (
                        BindProofError::BindingNotAuthorized,
                        StorageAuthRefusal::NonCanonicalStoredKey,
                    )
                })?;
            if canonical != stored {
                return Err((
                    BindProofError::BindingNotAuthorized,
                    StorageAuthRefusal::NonCanonicalStoredKey,
                ));
            }
        }

        match self.authority {
            BindAuthority::PossessionProof => match latest_history {
                // #10231: flat-only legacy agent whose canonical flat key already
                // matches the presented key — backfill history only; keep `_agents`
                // (`write_signature`, `attest_level`, `updated_at`) byte-equal.
                None if flat_pubkey_b64 == Some(pubkey_b64) => Ok(
                    BindAuthorization::BackfillHistoryOnly(HistoryBackfillCap(())),
                ),
                None if flat_pubkey_b64.is_none() => {
                    Ok(BindAuthorization::WriteRequired(BindWriteCap(())))
                }
                Some((latest, true))
                    if latest == pubkey_b64 && flat_pubkey_b64 == Some(pubkey_b64) =>
                {
                    Ok(BindAuthorization::AlreadyBound)
                }
                Some((_, false)) => Err((
                    BindProofError::BindingNotAuthorized,
                    StorageAuthRefusal::ClosedIdentityRequiresRecovery,
                )),
                Some((_, true)) => Err((
                    BindProofError::BindingNotAuthorized,
                    StorageAuthRefusal::ExistingIdentityRequiresLineage,
                )),
                None => Err((
                    BindProofError::BindingNotAuthorized,
                    StorageAuthRefusal::ExistingIdentityRequiresLineage,
                )),
            },
            BindAuthority::LineageSuccession => {
                let predecessor = self.predecessor_pubkey_b64.as_deref().ok_or((
                    BindProofError::BindingNotAuthorized,
                    StorageAuthRefusal::BindingNotAuthorized,
                ))?;
                match latest_history {
                    // #10196/#10197: same-key genesis or self-succession on an
                    // already-bound agent keeps `_agents` and history untouched.
                    Some((latest, true))
                        if latest == predecessor
                            && latest == pubkey_b64
                            && flat_pubkey_b64 == Some(pubkey_b64) =>
                    {
                        Ok(BindAuthorization::AlreadyBound)
                    }
                    Some((latest, true)) if latest == predecessor => {
                        Ok(BindAuthorization::WriteRequired(BindWriteCap(())))
                    }
                    // #10231: same-key genesis/self-succession on a flat-only
                    // legacy agent backfills history (`0 -> 1`) without
                    // rewriting `_agents` or stripping `write_signature`.
                    None if flat_pubkey_b64 == Some(predecessor) && predecessor == pubkey_b64 => {
                        Ok(BindAuthorization::BackfillHistoryOnly(HistoryBackfillCap(
                            (),
                        )))
                    }
                    None if flat_pubkey_b64 == Some(predecessor) => {
                        Ok(BindAuthorization::WriteRequired(BindWriteCap(())))
                    }
                    // A verified self-signed genesis is the only lineage bind
                    // that may create the first anchor from empty state.
                    None if flat_pubkey_b64.is_none() && predecessor == pubkey_b64 => {
                        Ok(BindAuthorization::WriteRequired(BindWriteCap(())))
                    }
                    Some((_, false)) => Err((
                        BindProofError::BindingNotAuthorized,
                        StorageAuthRefusal::ClosedIdentityRequiresRecovery,
                    )),
                    None | Some(_) => Err((
                        BindProofError::BindingNotAuthorized,
                        StorageAuthRefusal::BindingNotAuthorized,
                    )),
                }
            }
            BindAuthority::GuardianRecovery => {
                let predecessor = self.predecessor_pubkey_b64.as_deref().ok_or((
                    BindProofError::BindingNotAuthorized,
                    StorageAuthRefusal::BindingNotAuthorized,
                ))?;
                match latest_history {
                    // #10368: same-key guardian recovery on an already-open
                    // matching key is a pure no-op (`AlreadyBound`), matching
                    // `PossessionProof` and `LineageSuccession`. Closed heads
                    // (`(_, false)`) fall through to `WriteRequired` where the
                    // history-reuse check refuses key reactivation.
                    Some((latest, true))
                        if latest == predecessor
                            && latest == pubkey_b64
                            && flat_pubkey_b64 == Some(pubkey_b64) =>
                    {
                        Ok(BindAuthorization::AlreadyBound)
                    }
                    Some((latest, _)) if latest == predecessor => {
                        Ok(BindAuthorization::WriteRequired(BindWriteCap(())))
                    }
                    // #10368: same-key guardian recovery on a flat-only legacy
                    // agent backfills history (`0 -> 1`) without rewriting
                    // `_agents` or stripping `write_signature`.
                    None if flat_pubkey_b64 == Some(predecessor) && predecessor == pubkey_b64 => {
                        Ok(BindAuthorization::BackfillHistoryOnly(HistoryBackfillCap(
                            (),
                        )))
                    }
                    None if flat_pubkey_b64 == Some(predecessor) => {
                        Ok(BindAuthorization::WriteRequired(BindWriteCap(())))
                    }
                    None | Some(_) => Err((
                        BindProofError::BindingNotAuthorized,
                        StorageAuthRefusal::BindingNotAuthorized,
                    )),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

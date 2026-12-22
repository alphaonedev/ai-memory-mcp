// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! The scoped `a2a-hub/join/v1` delegation verifier (issue
//! [#3468](https://github.com/alphaonedev/ai-memory-mcp/issues/3468)).
//!
//! This is what replaces [`super::identity::DenyAllVerifier`] in production.
//!
//! # What the hub holds, and what it does not
//!
//! The hub holds ONLY public material: a derived allowlist cache mapping an
//! agent id to its current proven ENROLLED public key and delegated-key
//! revocations. It never holds a private key or opens the database. The
//! `identity hub-cache` exporter derives that snapshot from v97 on either
//! backend and audits publication intent. Expired snapshots fail closed.
//!
//! # The chain, in order
//!
//! 1. `claimed_agent_id` bounds — **before any lookup**. `Frame::decode`
//!    deliberately admits an empty `from` on a `hello` (the hub's own challenge
//!    frame carries an empty `to`), so an empty or over-long id must die here or
//!    it reaches a map lookup as an attacker-chosen key.
//! 2. Decode the presented delegation, bounded at every element.
//! 3. The delegation must name THIS agent, THIS hub, and THIS hello key —
//!    binding `from` to the key that authenticated, per the vote's item 7.
//! 4. Resolve the enrolled root key for the agent.
//! 5. Refuse an UNPROVEN root: a `legacy_unproven` binding predates #3464's
//!    proof of possession, and letting one mint a hub delegation would reopen
//!    that defect exactly one hop out.
//! 6. Verify the delegation under the enrolled root (`verify_strict`).
//! 7. Check the window: bounded lifetime, then `now` inside it.
//! 8. Verify the hello transcript under the DELEGATED key (`verify_strict`).
//!
//! Every failure returns a distinct [`DenyReason`] for the LOG; the wire sees
//! one `401 unauthorized` regardless (`DenyReason::wire_reason`), so a peer
//! cannot learn which step failed by probing.
//!
//! # Topics (#3505)
//!
//! [`HelloVerifier::verify_topics`] admits two shapes and nothing else:
//!
//! 1. `#_inbox/<agent-id>` for the authenticated principal — the
//!    unconditional own-inbox proof #3468 shipped, unchanged.
//! 2. `#<namespace>` for a namespace covered by one of the exporter-proven
//!    read PREFIXES the snapshot carries for the principal
//!    ([`AllowlistEntry::readable_prefixes`]).
//!
//! The prefixes are derived out of band by the exporter from the caller's own
//! id ([`crate::visibility::namespace_read_scope_prefixes`]: the #1921
//! `team` / `unit` / `org` ancestors), and the hub applies the STORE'S OWN
//! containment test to them ([`crate::visibility::namespace_subtree_contains`])
//! plus the #3348 substrate exclusion. Both halves are the shared predicate the
//! store uses, so nothing re-widens: `acme/eng` never admits
//! `acme/engineering`, and a substrate namespace is never admitted at all.
//!
//! The hub therefore still opens NO database at verify time, and the snapshot
//! stays O(1) in the agent's id rather than O(corpus) in its namespaces — an
//! exact expanded list would grow with the corpus and make a large-scope agent
//! unexportable, which after the snapshot TTL is a fleet-wide hello refusal.

use ed25519_dalek::{Signature, VerifyingKey};

use crate::identity::hub_delegation::{
    DelegationWire, check_ttl, check_validity, verify_hub_delegation,
};

pub(crate) use super::allowlist_cache::MAX_ALLOWLIST_BYTES;
pub use super::allowlist_cache::{
    ALLOWLIST_FILE_VERSION, AllowlistCache, AllowlistEntry, AllowlistFile,
    DAEMON_KEY_DIR_AUTHORITY, EnrolledRoot, LEGACY_UNPROVEN_AUTHORITY, RootBindAuthority,
    RootKeyResolver,
};
use super::identity::{
    DenyReason, HelloRequest, HelloVerifier, MembershipRequest, VerifiedAgent,
    membership_transcript,
};
use super::limits::MAX_ID_BYTES;

// The store-free resolver that serves this cache to the live hub lives in
// [`super::allowlist_reload`] (#3504) and is re-exported here so the path every
// caller and test already uses keeps working.
pub use super::allowlist_reload::ReloadingAllowlist;

/// Verifies a scoped `a2a-hub/join/v1` delegation and the hello signature made
/// under the key it delegates to.
#[derive(Debug)]
pub struct ScopedDelegationVerifier<R: RootKeyResolver> {
    resolver: R,
    /// Injected so the validity check is deterministic in tests; production
    /// passes `None` and reads the wall clock.
    fixed_now: Option<String>,
}

impl<R: RootKeyResolver> ScopedDelegationVerifier<R> {
    /// Build a verifier over a root-key resolver.
    #[must_use]
    pub const fn new(resolver: R) -> Self {
        Self {
            resolver,
            fixed_now: None,
        }
    }

    /// The root-key resolver this verifier reads.
    ///
    /// Observability seam (#3504): a caller that built a
    /// [`ReloadingAllowlist`] can read its open / parse counters after the
    /// hub has taken ownership of the verifier, which is what makes
    /// "an unchanged snapshot is parsed once" provable END TO END over a real
    /// socket rather than only at the resolver in isolation.
    #[must_use]
    pub const fn resolver(&self) -> &R {
        &self.resolver
    }

    /// Pin the clock. Test-only in practice; the validity window is the one
    /// part of this chain that is not otherwise deterministic.
    #[must_use]
    pub fn with_fixed_now(mut self, now_rfc3339: impl Into<String>) -> Self {
        self.fixed_now = Some(now_rfc3339.into());
        self
    }

    fn now(&self) -> String {
        self.fixed_now.clone().unwrap_or_else(|| {
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        })
    }

    /// Bounds on the claimed id, BEFORE any lookup or crypto.
    fn check_claimed_agent_id(claimed: &str) -> Result<(), DenyReason> {
        if claimed.is_empty() || claimed.len() > MAX_ID_BYTES {
            return Err(DenyReason::MalformedAgentId);
        }
        Ok(())
    }
}

impl<R: RootKeyResolver> HelloVerifier for ScopedDelegationVerifier<R> {
    fn verify(&self, req: &HelloRequest<'_>) -> Result<VerifiedAgent, DenyReason> {
        // (1) bounds first — never let an attacker-chosen id reach a lookup.
        Self::check_claimed_agent_id(req.claimed_agent_id)?;

        // (2) decode, bounded at every element.
        let wire =
            DelegationWire::decode(req.delegation).map_err(|_| DenyReason::DelegationInvalid)?;
        let delegation = wire.as_delegation();

        // (3) this agent, this hub, this hello key.
        if delegation.principal != req.claimed_agent_id
            || delegation.hub_id != req.hub_id
            || wire.delegate_key_id != *req.pubkey
        {
            return Err(DenyReason::DelegationInvalid);
        }

        // (4) the enrolled root.
        let root = self.resolver.resolve_delegate(
            req.claimed_agent_id,
            req.pubkey,
            delegation.not_before,
        )?;
        self.verify_topics(req.claimed_agent_id, req.topics)?;

        // (5) an UNPROVEN root may not delegate — and a root bound from the
        // host key directory (#3469) may delegate for the reserved producer
        // principal and for nothing else.
        if !root.authority.may_delegate_for(req.claimed_agent_id) {
            return Err(DenyReason::DelegationInvalid);
        }

        // (6) the delegation itself.
        verify_hub_delegation(&root.pubkey, &delegation, &wire.signature)
            .map_err(|_| DenyReason::DelegationInvalid)?;

        // (7) the window: bounded, then current.
        check_ttl(&delegation).map_err(|_| DenyReason::DelegationInvalid)?;
        check_validity(&delegation, &self.now()).map_err(|_| DenyReason::DelegationInvalid)?;

        // (8) the hello transcript, under the DELEGATED key.
        let delegate =
            VerifyingKey::from_bytes(req.pubkey).map_err(|_| DenyReason::BadSignature)?;
        let sig_bytes: [u8; 64] = req
            .signature
            .try_into()
            .map_err(|_| DenyReason::BadSignature)?;
        delegate
            .verify_strict(&req.transcript(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| DenyReason::BadSignature)?;

        Ok(VerifiedAgent {
            agent_id: req.claimed_agent_id.to_owned(),
            pubkey: *req.pubkey,
        })
    }

    fn verify_topics(&self, agent_id: &str, topics: &[String]) -> Result<(), DenyReason> {
        // A namespace may contain private rows belonging to multiple agents.
        // Only the principal's own inbox has an UNCONDITIONAL read-scope
        // proof; never infer whole-namespace access from one readable row.
        let own_inbox = format!("#_inbox/{agent_id}");
        if topics.iter().all(|topic| *topic == own_inbox) {
            // The overwhelmingly common case, and the one #3468 shipped. It
            // costs no resolver lookup, so a fleet of own-inbox listeners pays
            // exactly what it paid before #3505.
            return Ok(());
        }

        // v1.0.0 #3505 — anything else must be a namespace the CURRENT
        // snapshot proves this principal reads. The prefixes are resolved
        // ONCE, from the snapshot the hub already holds; the hub opens no
        // database.
        let proven = self.resolver.readable_prefixes(agent_id)?;
        for topic in topics {
            if *topic == own_inbox {
                continue;
            }
            let Some(namespace) = topic.strip_prefix('#') else {
                return Err(DenyReason::TopicsRefused);
            };
            // Defense in depth, INDEPENDENT of the exporter: a substrate
            // namespace is another agent's mail or the substrate's own
            // bookkeeping (#3348), and the ONLY substrate topic this chain
            // ever admits is the own-inbox arm above. A snapshot that named
            // one — through a bug, or through a compromised exporter — still
            // cannot hand over `#_inbox/<someone-else>`.
            if crate::visibility::is_substrate_namespace(namespace) {
                return Err(DenyReason::TopicsRefused);
            }
            // The STORE'S OWN containment test, reused verbatim — never a
            // second copy and never a bare `starts_with`, which would widen
            // `acme/eng` to `acme/engineering`. A namespace is admitted iff it
            // IS a proven prefix or is nested under one, exactly as the
            // #1921 subtree scope reads it in `crate::storage`.
            if !proven
                .iter()
                .any(|prefix| crate::visibility::namespace_subtree_contains(prefix, namespace))
            {
                return Err(DenyReason::TopicsRefused);
            }
        }
        Ok(())
    }

    fn verify_membership(&self, req: &MembershipRequest<'_>) -> Result<(), DenyReason> {
        Self::check_claimed_agent_id(req.agent_id)?;
        let key = VerifyingKey::from_bytes(req.pubkey).map_err(|_| DenyReason::BadSignature)?;
        let sig_bytes: [u8; 64] = req
            .signature
            .try_into()
            .map_err(|_| DenyReason::BadSignature)?;
        let transcript = membership_transcript(req.action, req.hub_id, req.nonce, req.agent_id);
        key.verify_strict(&transcript, &Signature::from_bytes(&sig_bytes))
            .map_err(|_| DenyReason::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v1.0.0 #3469 — the daemon-key-dir binding is honest about what it is:
    /// NOT a proven authority in general, and delegating for exactly one
    /// reserved principal.
    #[test]
    fn the_daemon_key_dir_authority_delegates_for_the_producer_and_nothing_else_3469() {
        let a = RootBindAuthority::from_column(DAEMON_KEY_DIR_AUTHORITY);
        assert_eq!(a, RootBindAuthority::DaemonKeyDir);
        assert!(
            !a.may_delegate(),
            "it answered no possession challenge and has no v97 row; the general \
             answer must stay NO"
        );
        assert!(a.may_delegate_for(crate::identity::sentinels::WAKE_HUB_PRODUCER));
        for other in [
            "ai:alice",
            "daemon",
            crate::identity::sentinels::DAEMON_PRINCIPAL,
            "",
        ] {
            assert!(
                !a.may_delegate_for(other),
                "the carve-out must not widen to {other}"
            );
        }
    }

    /// The carve-out never NARROWS a genuinely proven authority, and never
    /// widens the unproven ones.
    #[test]
    fn the_principal_aware_gate_agrees_with_the_general_one_elsewhere_3469() {
        for proven in [
            RootBindAuthority::PossessionProof,
            RootBindAuthority::LineageSuccession,
            RootBindAuthority::GuardianRecovery,
        ] {
            assert!(proven.may_delegate());
            assert!(proven.may_delegate_for("ai:alice"));
            assert!(proven.may_delegate_for(crate::identity::sentinels::WAKE_HUB_PRODUCER));
        }
        for unproven in [
            RootBindAuthority::LegacyUnproven,
            RootBindAuthority::Unrecognised,
        ] {
            assert!(!unproven.may_delegate());
            assert!(!unproven.may_delegate_for("ai:alice"));
            assert!(
                !unproven.may_delegate_for(crate::identity::sentinels::WAKE_HUB_PRODUCER),
                "an unproven binding must not reach the producer carve-out either"
            );
        }
    }

    /// An older hub reading a newer snapshot must FAIL CLOSED.
    #[test]
    fn an_unknown_authority_string_cannot_delegate_3469() {
        let future = RootBindAuthority::from_column("some_authority_from_2027");
        assert_eq!(future, RootBindAuthority::Unrecognised);
        assert!(!future.may_delegate());
        assert!(!future.may_delegate_for(crate::identity::sentinels::WAKE_HUB_PRODUCER));
    }

    use crate::identity::hub_delegation::{A2A_HUB_SCOPE, sign_hub_delegation};
    use crate::wake_hub::identity::{PeerCred, hello_transcript, topics_hash};
    use crate::wake_hub::limits::{HELLO_NONCE_BYTES, PUBKEY_BYTES};
    use ed25519_dalek::{Signer, SigningKey};

    const HUB: &str = "ai-memory-wake-hub";
    const AGENT: &str = "agent-a";
    const NONCE: [u8; HELLO_NONCE_BYTES] = [5u8; HELLO_NONCE_BYTES];
    const NB: &str = "2026-09-03T11:00:00Z";
    const NA: &str = "2026-09-03T13:00:00Z";
    const NOW: &str = "2026-09-03T12:00:00Z";

    fn root_key() -> SigningKey {
        SigningKey::from_bytes(&[11u8; 32])
    }

    fn delegate_key() -> SigningKey {
        SigningKey::from_bytes(&[12u8; 32])
    }

    fn resolver(authority: RootBindAuthority) -> AllowlistCache {
        let mut cache = AllowlistCache::new();
        cache.insert(
            AGENT,
            EnrolledRoot {
                pubkey: root_key().verifying_key(),
                authority,
            },
        );
        cache
    }

    /// A delegation minted by `root_key` for `delegate_key`, wire-encoded.
    fn delegation_bytes(principal: &str, hub_id: &str, not_after: &str) -> Vec<u8> {
        let mut wire = DelegationWire {
            principal: principal.to_owned(),
            scope: A2A_HUB_SCOPE.to_owned(),
            delegate_key_id: delegate_key().verifying_key().to_bytes(),
            hub_id: hub_id.to_owned(),
            not_before: NB.to_owned(),
            not_after: not_after.to_owned(),
            signature: [0u8; 64],
        };
        wire.signature = sign_hub_delegation(&root_key(), &wire.as_delegation()).expect("mint");
        wire.encode().expect("encode")
    }

    fn hello_signature(topics: &[String]) -> [u8; 64] {
        let transcript = hello_transcript(HUB, &NONCE, AGENT, &topics_hash(topics));
        delegate_key().sign(&transcript).to_bytes()
    }

    struct Fixture {
        delegation: Vec<u8>,
        pubkey: [u8; PUBKEY_BYTES],
        signature: [u8; 64],
        topics: Vec<String>,
    }

    fn fixture() -> Fixture {
        let topics = vec![format!("#_inbox/{AGENT}")];
        Fixture {
            delegation: delegation_bytes(AGENT, HUB, NA),
            pubkey: delegate_key().verifying_key().to_bytes(),
            signature: hello_signature(&topics),
            topics,
        }
    }

    fn request<'a>(fixture: &'a Fixture, claimed: &'a str) -> HelloRequest<'a> {
        HelloRequest {
            hub_id: HUB,
            nonce: &NONCE,
            claimed_agent_id: claimed,
            pubkey: &fixture.pubkey,
            signature: &fixture.signature,
            delegation: &fixture.delegation,
            topics: &fixture.topics,
            peer: PeerCred {
                uid: 1_000,
                gid: 1_000,
                pid: Some(42),
            },
        }
    }

    fn verifier(authority: RootBindAuthority) -> ScopedDelegationVerifier<AllowlistCache> {
        ScopedDelegationVerifier::new(resolver(authority)).with_fixed_now(NOW)
    }

    // --- ALLOWED ---------------------------------------------------------

    #[test]
    fn allowed_a_proven_root_delegation_admits_the_hello() {
        let fixture = fixture();
        let verified = verifier(RootBindAuthority::PossessionProof)
            .verify(&request(&fixture, AGENT))
            .expect("a well-formed delegation must be admitted");
        assert_eq!(verified.agent_id, AGENT);
        assert_eq!(
            verified.pubkey, fixture.pubkey,
            "the session binds to the DELEGATED key, not the enrolled root"
        );
    }

    #[test]
    fn allowed_a_lineage_succession_root_may_also_delegate() {
        let fixture = fixture();
        assert!(
            verifier(RootBindAuthority::LineageSuccession)
                .verify(&request(&fixture, AGENT))
                .is_ok()
        );
    }

    // --- DENIED: the claimed id, before any lookup -----------------------

    #[test]
    fn denied_an_empty_claimed_agent_id_is_refused_before_any_lookup() {
        // `Frame::decode` deliberately admits an empty `from` on a hello, so
        // this is the gate that stops it reaching a map lookup as an
        // attacker-chosen key.
        let fixture = fixture();
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, "")),
            Err(DenyReason::MalformedAgentId)
        );
    }

    #[test]
    fn denied_an_over_long_claimed_agent_id_is_refused_before_any_lookup() {
        let fixture = fixture();
        let too_long = "a".repeat(MAX_ID_BYTES + 1);
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, &too_long)),
            Err(DenyReason::MalformedAgentId)
        );
        // Exactly at the ceiling is a normal unknown agent, not malformed —
        // proving the bound is `> MAX_ID_BYTES`, not `>=`.
        let at_ceiling = "a".repeat(MAX_ID_BYTES);
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, &at_ceiling)),
            Err(DenyReason::DelegationInvalid),
            "a 128-byte id is well-formed; it fails later, on the delegation"
        );
    }

    // --- DENIED: an unproven root ----------------------------------------

    #[test]
    fn denied_an_unproven_root_may_not_mint_a_hub_delegation() {
        // A `legacy_unproven` binding predates #3464's proof of possession.
        // Letting one delegate would reopen that defect exactly one hop out.
        let fixture = fixture();
        assert_eq!(
            verifier(RootBindAuthority::LegacyUnproven).verify(&request(&fixture, AGENT)),
            Err(DenyReason::DelegationInvalid)
        );
    }

    #[test]
    fn denied_an_unrecognised_bind_authority_is_treated_as_unproven() {
        let fixture = fixture();
        assert_eq!(
            verifier(RootBindAuthority::Unrecognised).verify(&request(&fixture, AGENT)),
            Err(DenyReason::DelegationInvalid),
            "an authority string this build has never heard of is not a proven one"
        );
        assert!(!RootBindAuthority::from_column("something_new").may_delegate());
        assert!(RootBindAuthority::from_column("possession_proof").may_delegate());
        assert!(RootBindAuthority::from_column("lineage_succession").may_delegate());
        assert!(!RootBindAuthority::from_column("legacy_unproven").may_delegate());
    }

    // --- DENIED: the delegation binding ----------------------------------

    #[test]
    fn denied_a_delegation_naming_another_agent_is_refused() {
        let mut fixture = fixture();
        fixture.delegation = delegation_bytes("agent-b", HUB, NA);
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, AGENT)),
            Err(DenyReason::DelegationInvalid)
        );
    }

    #[test]
    fn denied_a_delegation_minted_for_another_hub_is_refused() {
        // Not portable across hubs: a delegation harvested at one hub must not
        // admit its holder at another.
        let mut fixture = fixture();
        fixture.delegation = delegation_bytes(AGENT, "some-other-hub", NA);
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, AGENT)),
            Err(DenyReason::DelegationInvalid)
        );
    }

    #[test]
    fn denied_a_delegation_for_a_different_key_cannot_be_replayed() {
        // The delegation names ONE hello key. Presenting it alongside a key it
        // does not name is the "from bound to the hello key" gate.
        let mut fixture = fixture();
        let other = SigningKey::from_bytes(&[99u8; 32]);
        fixture.pubkey = other.verifying_key().to_bytes();
        let transcript = hello_transcript(HUB, &NONCE, AGENT, &topics_hash(&fixture.topics));
        fixture.signature = other.sign(&transcript).to_bytes();
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, AGENT)),
            Err(DenyReason::DelegationInvalid)
        );
    }

    #[test]
    fn denied_an_absent_delegation_is_refused() {
        let mut fixture = fixture();
        fixture.delegation = Vec::new();
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, AGENT)),
            Err(DenyReason::DelegationInvalid)
        );
    }

    #[test]
    fn denied_an_unknown_agent_is_refused() {
        let fixture = fixture();
        let empty = ScopedDelegationVerifier::new(AllowlistCache::new()).with_fixed_now(NOW);
        assert_eq!(
            empty.verify(&request(&fixture, AGENT)),
            Err(DenyReason::UnknownAgent)
        );
    }

    // --- DENIED: window and signature ------------------------------------

    #[test]
    fn denied_an_expired_delegation_is_refused() {
        let fixture = fixture();
        let expired = ScopedDelegationVerifier::new(resolver(RootBindAuthority::PossessionProof))
            .with_fixed_now("2026-09-03T13:00:01Z");
        assert_eq!(
            expired.verify(&request(&fixture, AGENT)),
            Err(DenyReason::DelegationInvalid),
            "expiry IS the revocation mechanism, so an expired delegation must not admit"
        );
    }

    #[test]
    fn denied_an_over_long_window_is_refused_even_though_it_verifies() {
        // Signature-valid but un-revocable: the TTL bound must still refuse it.
        let mut fixture = fixture();
        fixture.delegation = delegation_bytes(AGENT, HUB, "2026-09-10T11:00:00Z");
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, AGENT)),
            Err(DenyReason::DelegationInvalid)
        );
    }

    #[test]
    fn denied_a_hello_signature_by_the_wrong_key_is_refused() {
        let mut fixture = fixture();
        fixture.signature = SigningKey::from_bytes(&[77u8; 32])
            .sign(b"not the transcript")
            .to_bytes();
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, AGENT)),
            Err(DenyReason::BadSignature)
        );
    }

    #[test]
    fn denied_a_hello_signed_over_a_different_topic_set_is_refused() {
        // The transcript commits to the topics, so a signature harvested for
        // one topic set cannot be presented with another.
        let mut fixture = fixture();
        // Empty subscriptions are permitted: this must fail on transcript
        // binding, rather than being intercepted by the read-scope gate.
        fixture.topics.clear();
        assert_eq!(
            verifier(RootBindAuthority::PossessionProof).verify(&request(&fixture, AGENT)),
            Err(DenyReason::BadSignature)
        );
    }

    #[test]
    fn every_refusal_looks_identical_on_the_wire() {
        // Distinct reasons exist for the LOG. A peer must not be able to tell
        // "unknown agent" from "bad signature" from "unproven root".
        for reason in [
            DenyReason::MalformedAgentId,
            DenyReason::UnknownAgent,
            DenyReason::DelegationInvalid,
            DenyReason::BadSignature,
        ] {
            assert_eq!(reason.wire_reason(), "unauthorized");
        }
    }

    // --- v1.0.0 #3540: the binding-order check, at the snapshot row --------

    /// The sub-second `bound_at` an `agents bind-key` / `identity hub-cache`
    /// row actually carries, and the second-floored `not_before` the shipped
    /// `identity delegate` ceremony mints in that same second.
    const BOUND_AT_SUBSECOND: &str = "2026-09-08T15:27:39.859989219+00:00";
    const ISSUED_SAME_SECOND: &str = "2026-09-08T15:27:39Z";
    const ISSUED_ONE_SECOND_EARLIER: &str = "2026-09-08T15:27:38Z";

    /// A cache holding both the enrolled root AND the snapshot row, which is
    /// what makes `check_delegate` reach its comparison at all — a cache with
    /// no row for the agent short-circuits to `Ok`.
    fn cache_with_entry(bound_at: &str, revoked: Vec<String>) -> AllowlistCache {
        let mut cache = resolver(RootBindAuthority::PossessionProof);
        cache.insert_entry(AllowlistEntry {
            agent_id: AGENT.to_owned(),
            pubkey_b64: crate::identity::keypair::encode_public_base64(&root_key().verifying_key()),
            bind_authority: "possession_proof".to_owned(),
            bound_at: bound_at.to_owned(),
            revoked_keys: revoked,
            readable_prefixes: Vec::new(),
        });
        cache
    }

    fn delegate_key_id_b64() -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(delegate_key().verifying_key().to_bytes())
    }

    /// ALLOWED (#3540 facet 1): the documented ceremony mints the delegation in
    /// the SAME wall-clock second as the key binding. The stamps are the two
    /// the f2 acceptance run produced, and before this fix the sub-second
    /// remainder alone refused every one of them.
    #[test]
    fn allowed_a_delegation_minted_in_the_binding_second_is_admitted_3540() {
        let cache = cache_with_entry(BOUND_AT_SUBSECOND, Vec::new());
        let key = delegate_key().verifying_key().to_bytes();
        assert_eq!(
            cache.check_delegate(AGENT, &key, ISSUED_SAME_SECOND),
            Ok(()),
            "generate -> register -> bind-key -> delegate back to back is the SHIPPED \
             ceremony; the hub must admit what it tells operators to mint"
        );
        // And the whole chain agrees, not merely the leaf check.
        assert!(
            cache
                .resolve_delegate(AGENT, &key, ISSUED_SAME_SECOND)
                .is_ok()
        );
    }

    /// DENIED (#3540 facet 1): the property the check exists for survives — a
    /// delegation minted one second BEFORE the binding is still refused, so a
    /// bundle harvested under a superseded root cannot ride a newer binding.
    #[test]
    fn denied_a_delegation_minted_before_the_binding_is_still_refused_3540() {
        let cache = cache_with_entry(BOUND_AT_SUBSECOND, Vec::new());
        let key = delegate_key().verifying_key().to_bytes();
        assert_eq!(
            cache.check_delegate(AGENT, &key, ISSUED_ONE_SECOND_EARLIER),
            Err(DenyReason::DelegationInvalid),
            "the fix must not widen the window past the second the delegation names"
        );
        // `EnrolledRoot` is deliberately not `PartialEq` (it wraps a key), so
        // the whole-chain assertion compares the refusal itself.
        assert_eq!(
            cache
                .resolve_delegate(AGENT, &key, ISSUED_ONE_SECOND_EARLIER)
                .err(),
            Some(DenyReason::DelegationInvalid)
        );
        // A malformed stamp on either side is a refusal, never an assumption.
        assert_eq!(
            cache.check_delegate(AGENT, &key, "not-a-timestamp"),
            Err(DenyReason::DelegationInvalid)
        );
        assert_eq!(
            cache_with_entry("not-a-timestamp", Vec::new()).check_delegate(
                AGENT,
                &key,
                ISSUED_SAME_SECOND
            ),
            Err(DenyReason::DelegationInvalid)
        );
    }

    /// DENIED (#3540 facet 1): revocation is untouched by the precision fix. A
    /// revoked delegated key is refused even when the binding order is
    /// impeccable — the two conditions stayed independent.
    #[test]
    fn denied_a_revoked_delegated_key_is_refused_regardless_of_the_binding_second_3540() {
        let cache = cache_with_entry(BOUND_AT_SUBSECOND, vec![delegate_key_id_b64()]);
        let key = delegate_key().verifying_key().to_bytes();
        assert_eq!(
            cache.check_delegate(AGENT, &key, ISSUED_SAME_SECOND),
            Err(DenyReason::DelegationInvalid),
            "revocation must not become reachable-only-through-the-ordering-check"
        );
        // A DIFFERENT delegated key under the same row is unaffected.
        let other = SigningKey::from_bytes(&[123u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            cache.check_delegate(AGENT, &other, ISSUED_SAME_SECOND),
            Ok(())
        );
    }

    // --- membership ------------------------------------------------------

    #[test]
    fn membership_is_verified_under_the_session_key() {
        use crate::wake_hub::identity::MembershipAction;
        let pubkey = delegate_key().verifying_key().to_bytes();
        let transcript = membership_transcript(MembershipAction::Depart, HUB, &NONCE, AGENT);
        let good = delegate_key().sign(&transcript).to_bytes();
        let verifier = verifier(RootBindAuthority::PossessionProof);
        // A named fn, not a closure: the closure form makes rustc infer one
        // lifetime for the borrowed signature and the returned request.
        fn req<'a>(pubkey: &'a [u8; PUBKEY_BYTES], sig: &'a [u8]) -> MembershipRequest<'a> {
            MembershipRequest {
                action: MembershipAction::Depart,
                hub_id: HUB,
                nonce: &NONCE,
                agent_id: AGENT,
                pubkey,
                signature: sig,
                peer: PeerCred {
                    uid: 1_000,
                    gid: 1_000,
                    pid: Some(42),
                },
            }
        }
        assert!(verifier.verify_membership(&req(&pubkey, &good)).is_ok());
        assert_eq!(
            verifier.verify_membership(&req(&pubkey, &[0u8; 64])),
            Err(DenyReason::BadSignature)
        );
        // A JOIN signature must not pass as a DEPART — the domains differ.
        let join = delegate_key()
            .sign(&membership_transcript(
                MembershipAction::Join,
                HUB,
                &NONCE,
                AGENT,
            ))
            .to_bytes();
        assert_eq!(
            verifier.verify_membership(&req(&pubkey, &join)),
            Err(DenyReason::BadSignature)
        );
    }
}

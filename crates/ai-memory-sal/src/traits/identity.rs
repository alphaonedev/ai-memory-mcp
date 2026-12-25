// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Agent identity, key binding, attestation, API key, lineage, and record-stop surface of [`super::MemoryStore`].

#![allow(clippy::doc_lazy_continuation)]

use crate::models::AgentRegistration;
use crate::{
    CallerContext, FEDERATION_NONCE_CLAIM_CAPABILITY, StoreError, StoreResult, record_stop,
};

#[async_trait::async_trait]
pub trait MemoryStoreIdentity: Send + Sync {
    /// Register an agent in the adapter's `_agents` namespace (Task
    /// 1.3).
    async fn register_agent(
        &self,
        ctx: &CallerContext,
        agent: &AgentRegistration,
    ) -> StoreResult<()>;

    /// Bind an agent's Ed25519 public key into its
    /// registration metadata (#626 Layer-3, Task 1.3 / C3).
    ///
    /// The bound key is the anchor the write-path attestation gate
    /// verifies a signed write against — upgrading the write's
    /// `agent_id` from *claimed* to *attested*. The agent must already
    /// be registered. Candidate proof bootstraps or reasserts the live key;
    /// distinct replacement requires a current-key-authorized lineage
    /// transition.
    ///
    /// v1.0.0 #3464 — `proof` is the control. A
    /// [`crate::identity::pubkey_bind::PossessionProof`] has no public
    /// constructor, carries private exact-tuple claims, and is consumed by
    /// this call. Implementors must atomically compare it to current/history
    /// state so candidate possession cannot replace an anchored identity.
    /// Pre-#3464 this took a self-asserted key, which let anyone with the admin
    /// role bind a key they controlled to another agent's id and then mint
    /// `agent_attested` writes as that agent.
    /// Implementors MUST also preserve the append-only key history the
    /// `agent_pubkey_history` ledger holds — rebinding must never destroy the
    /// anchor prior attested rows were signed under.
    ///
    /// Default returns `UnsupportedCapability` so an adapter that has
    /// not wired key provisioning fails loudly rather than silently
    /// dropping a key an operator believes is bound.
    async fn bind_agent_pubkey(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _pubkey_b64: &str,
        _proof: crate::identity::pubkey_bind::PossessionProof,
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "BIND_AGENT_PUBKEY".to_string(),
        })
    }

    /// v1.0.0 #3464 — mint and PERSIST a proof-of-possession bind challenge.
    ///
    /// Durable, not in-process: this tier supports several daemons on one
    /// SHARED store, so issuing the challenge on one replica and answering it
    /// on another is a supported shape. The candidate key is pinned by the
    /// issuer here and re-checked at consume time.
    ///
    /// Default returns `UnsupportedCapability` (mirrors `bind_agent_pubkey`):
    /// an adapter without key provisioning must fail loudly rather than hand
    /// back a challenge no `consume` will ever honour.
    async fn issue_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _pubkey_b64: &str,
        _issuer_daemon_id: &str,
    ) -> StoreResult<crate::identity::pubkey_bind::BindChallenge> {
        Err(StoreError::UnsupportedCapability {
            capability: "ISSUE_PUBKEY_BIND_CHALLENGE".to_string(),
        })
    }

    /// v1.0.0 #3464 — atomically CONSUME a bind challenge by its nonce.
    ///
    /// Single use is the `consumed_at IS NULL` predicate of one conditional
    /// `UPDATE`, so the row-level write IS the admit-once decision and two
    /// concurrent submissions of the same answer can never both be admitted.
    /// The same statement enforces expiry and binds the row to `agent_id`.
    ///
    /// `Ok(None)` means unknown / already consumed / expired / wrong agent —
    /// the caller MUST treat all four alike and refuse opaquely, so the
    /// surface is not an oracle.
    ///
    /// Default returns `UnsupportedCapability`, never `Ok(None)`: an adapter
    /// that cannot consume must not look like a legitimately refused bind.
    async fn consume_pubkey_bind_challenge(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _nonce_b64: &str,
    ) -> StoreResult<Option<crate::identity::pubkey_bind::ConsumedBindChallenge>> {
        Err(StoreError::UnsupportedCapability {
            capability: "CONSUME_PUBKEY_BIND_CHALLENGE".to_string(),
        })
    }

    /// v1.0.0 #3464 — every key `agent_id` has ever been bound to, oldest
    /// first, from the append-only `agent_pubkey_history` ledger.
    ///
    /// The anchor set an `agent_attested` row is re-verified against: a write
    /// signed under a key that has since been rotated away must still verify
    /// against the key that actually signed it, not merely against whichever
    /// key is live today. Each row carries a dense 1-based `version`, which is
    /// the stable handle a delegation or capability grant cites to say WHICH
    /// key issued it.
    ///
    /// Default returns `UnsupportedCapability` (mirrors `bind_agent_pubkey`):
    /// an adapter without key provisioning must fail loudly rather than
    /// report an EMPTY history, which a caller would read as "this agent
    /// never had a key" — a wrong answer about durable provenance.
    async fn agent_pubkey_versions(
        &self,
        _agent_id: &str,
    ) -> StoreResult<Vec<crate::sal_types::AgentPubkeyVersion>> {
        Err(StoreError::UnsupportedCapability {
            capability: "AGENT_PUBKEY_VERSIONS".to_string(),
        })
    }

    /// v1.0.0 #3464 — resolve the key allowed to re-verify a persisted
    /// attestation at its signed envelope timestamp.
    ///
    /// Once history exists, implementations return every key whose strict
    /// half-open `[bound_at, superseded_at)` window, expanded by the live
    /// verifier's inclusive ±300-second created-at allowance, contains
    /// `at_rfc3339`. The signature must select exactly one candidate: no match
    /// or multiple matches fail closed, and a miss never falls back to the
    /// current flat key. Only a legacy identity with zero history rows may
    /// return a flat-key candidate. Missing, overlapping, noncanonical, or
    /// malformed history also fails closed.
    ///
    /// Live admission must call [`Self::agent_pubkey`] instead so a new write
    /// is authorized only by the current open key.
    async fn agent_pubkey_for_attestation_at(
        &self,
        _agent_id: &str,
        _at_rfc3339: &str,
    ) -> StoreResult<crate::sal_types::AttestationPubkeyAt> {
        Err(StoreError::UnsupportedCapability {
            capability: "AGENT_PUBKEY_FOR_ATTESTATION_AT".to_string(),
        })
    }

    /// NHI-P0-3 + NHI-P0-2 (`#10830`) — resolve all non-revoked verifying keys
    /// for `agent_id` covering `at_ts` (DB `agent_pubkey_history` +
    /// `agent_lineage` revocations + on-disk active/archived `.pub.<ts>` keys).
    ///
    /// Fails closed on backend errors (only `UnsupportedCapability` falls back
    /// to disk-only keys for stores without identity tables).
    async fn lookup_verifying_keys_at(
        &self,
        agent_id: &str,
        at_ts: Option<i64>,
    ) -> StoreResult<Vec<ed25519_dalek::VerifyingKey>> {
        let versions = match self.agent_pubkey_versions(agent_id).await {
            Ok(v) => Some(v),
            Err(StoreError::UnsupportedCapability { .. }) => None,
            Err(e) => return Err(e),
        };
        let at_rfc3339 = at_ts
            .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339();
        let extra_revoked = match self
            .agent_pubkey_for_attestation_at(agent_id, &at_rfc3339)
            .await
        {
            Ok(resolved) => resolved.revoked_pubkeys_b64,
            Err(StoreError::UnsupportedCapability { .. }) => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(
            ai_memory_security::identity::verify::lookup_verifying_keys_at_with_history_and_revocations(
                agent_id,
                at_ts,
                None,
                versions.as_deref(),
                &extra_revoked,
            ),
        )
    }

    /// Fetch the Ed25519 public key bound to `agent_id`, if any (#626
    /// Layer-3, Task 1.3 / C3).
    ///
    /// `Ok(None)` means "no key to verify against" — the agent is
    /// registered without a key OR is not registered at all. The verifier
    /// treats both alike: under required attestation (the v0.9 default,
    /// #1751) an unsigned write with no key is rejected; under the
    /// explicit `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` opt-out it lands
    /// *claimed*.
    ///
    /// Default returns `Ok(None)`: an adapter without key provisioning
    /// behaves as "no agent has an attestable key", so the gate's
    /// require/opt-out disposition decides the write's fate.
    async fn agent_pubkey(&self, _agent_id: &str) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// #3419 (security-high) — admit ONE attested write envelope, exactly once.
    ///
    /// `fingerprint` is
    /// [`crate::identity::attest::attested_write_fingerprint`] over the
    /// `(agent_id, created_at, signature)` triple the caller presented.
    /// Returns `Ok(true)` the first time this backend sees it (the ledger row
    /// is recorded as a side effect) and `Ok(false)` on every later sighting —
    /// a REPLAY the write path must refuse.
    ///
    /// Adapters MUST make the decision the storage engine's own uniqueness
    /// constraint (`attested_write_ledger.fingerprint` is the PRIMARY KEY; the
    /// statement is one `INSERT ... ON CONFLICT DO NOTHING`), never a
    /// check-then-act read: two concurrent submissions of the same captured
    /// body must never BOTH observe "fresh". They MUST also prune rows older
    /// than [`crate::storage::ATTESTED_WRITE_LEDGER_RETAIN_SECS`] on each
    /// admission, so the ledger stays bounded by the attested-write RATE rather
    /// than by history and needs no background sweep.
    ///
    /// The default REFUSES. A backend that has not implemented the ledger
    /// cannot tell a first submission from a replay, and the write path treats
    /// this error as a refusal — degrade (no attested write) rather than
    /// corrupt (an admitted replay). It must never be softened to `Ok(true)`.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] by default; adapters propagate
    /// their backend error. Callers MUST refuse the write on any error.
    async fn admit_attested_write(
        &self,
        _fingerprint: &[u8],
        _agent_id: &str,
        _created_at: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "ATTESTED_WRITE_REPLAY_LEDGER".to_string(),
        })
    }

    /// #9192 (C2 + C3) — claim one verified federation nonce in the DURABLE
    /// store every daemon over this backend shares: `Ok(Claimed)` when this
    /// call inserted the row (the nonce is fresh for every daemon),
    /// `Ok(AlreadyClaimed)` when a row already existed (a replay), and `Err`
    /// when the store could not decide (the caller answers 503; nothing is
    /// admitted).
    ///
    /// Claims live for the signing key's lifetime (Ruling R, vote 71472661):
    /// there is no prune, no cap and no delete. The decision MUST be the
    /// engine's uniqueness constraint (one `INSERT ... ON CONFLICT DO
    /// NOTHING` on `(key_fp, nonce_fp)`, committed before `Ok`), never a
    /// check-then-act read. A hit in the read-only legacy v51 table is
    /// `AlreadyClaimed` (sqlite only; the PostgreSQL v51 table never shipped).
    ///
    /// The default REFUSES: a backend without the durable claim cannot tell a
    /// sibling's replay from a fresh request. It must never be softened to
    /// `Ok(Claimed)`.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] by default; adapters propagate
    /// their backend error, including a failed commit.
    async fn federation_nonce_claim(
        &self,
        _key: &crate::identity::replay::NonceClaimKey,
    ) -> StoreResult<crate::identity::replay::NonceClaim> {
        Err(StoreError::UnsupportedCapability {
            capability: FEDERATION_NONCE_CLAIM_CAPABILITY.to_string(),
        })
    }

    /// #2044 (v1.0.0, #2032-A / H1 IDOR + M1 admin spoof) — bind a per-agent
    /// api-key to `agent_id` by its `sha256(token)` digest. The RAW token is
    /// NEVER passed here or stored (only its lowercase-hex sha256), so the DB
    /// cannot leak the bearer secret. This is the server-held secret the
    /// HTTP `X-Agent-Id` principal binds against.
    ///
    /// v1.0.0 #3535 — re-binding the SAME `(agent, digest)` pair is an
    /// idempotent success, but a digest already bound to a DIFFERENT agent is
    /// REFUSED with
    /// [`crate::storage::BindApiKeyOutcome::DigestBoundToAnotherAgent`] and
    /// NOTHING is written. The pre-#3535 upsert silently RE-POINTED such a
    /// binding, so one live bearer credential changed which principal it
    /// authenticates as with no signal and no second principal consulted —
    /// see [`crate::storage::bind_agent_api_key`] for the sqlite SSOT and the
    /// reasoning; the postgres twin serializes the same check-and-act with the
    /// registry advisory lock it shares with
    /// [`Self::revoke_agent_api_key_unless_last`].
    ///
    /// Default returns `UnsupportedCapability` (mirrors `bind_agent_pubkey`) so
    /// an adapter without key provisioning fails loudly rather than silently
    /// dropping a binding an operator believes is enrolled.
    ///
    /// # Errors
    ///
    /// Surfaces adapter/transport failures and the record-stop refusal.
    async fn bind_agent_api_key(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _token_sha256: &str,
    ) -> StoreResult<crate::sal_types::BindApiKeyOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "BIND_AGENT_API_KEY".to_string(),
        })
    }

    /// #2044 — resolve the `agent_id` bound to a per-agent api-key by its
    /// `sha256(token)` digest, if any. `Ok(None)` means the presented key is
    /// not an enrolled per-agent key (e.g. the shared transport `api_key`), in
    /// which case the caller's principal stays merely *claimed*.
    ///
    /// Default returns `Ok(None)`: an adapter without key provisioning behaves
    /// as "no per-agent keys enrolled" (the inert single-operator posture).
    async fn agent_id_for_api_key(&self, _token_sha256: &str) -> StoreResult<Option<String>> {
        Ok(None)
    }

    /// #2095 (v1.0.0) — revoke EVERY enrolled per-agent api-key bound to
    /// `agent_id` (invalidate a leaked key). Returns the number of bindings
    /// removed; revoking an unbound agent is `Ok(0)` (idempotent). v1.0.0 #3418
    /// — takes effect within the daemon's live-refresh window
    /// (`AI_MEMORY_AGENT_KEY_REFRESH_SECS`, default 15s), NOT at the next
    /// restart; that window is the upper bound on how long a leaked key stays
    /// live.
    ///
    /// Default returns `UnsupportedCapability` so an adapter without key
    /// provisioning fails loudly rather than silently leaving a leaked key live.
    async fn revoke_agent_api_key(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
    ) -> StoreResult<usize> {
        Err(StoreError::UnsupportedCapability {
            capability: "REVOKE_AGENT_API_KEY".to_string(),
        })
    }

    /// v1.0.0 #3529 — revoke every key bound to `agent_id`, but ONLY if that
    /// leaves at least one key enrolled somewhere on the deployment, with the
    /// count and the delete inside ONE transaction.
    ///
    /// The two-step read-then-revoke this replaces on the admin HTTP surface
    /// let two concurrent self-revokes by the last two key-holders each
    /// observe the other's key, each decide it was not the last, and both
    /// apply — emptying the registry (and so making the identity gate inert in
    /// every mode, #1985) with no second approver. See
    /// [`crate::storage::revoke_agent_api_key_unless_last`] for the sqlite
    /// SSOT and the reasoning; the postgres twin takes a transaction-scoped
    /// advisory lock so the same check-and-act is mutually exclusive there.
    ///
    /// [`crate::storage::RevokeUnlessLastOutcome::WouldEmptyRegistry`] means
    /// NOTHING was removed and the caller must route the request through the
    /// two-person approval gate; it is not an error, and it is deliberately
    /// not reported as a zero-row success.
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// [`Self::revoke_agent_api_key`]) so an adapter without key
    /// provisioning fails loudly rather than silently answering "revoked" for
    /// a binding that is still live.
    ///
    /// # Errors
    ///
    /// Surfaces adapter/transport failures and the record-stop refusal.
    async fn revoke_agent_api_key_unless_last(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
    ) -> StoreResult<crate::sal_types::RevokeUnlessLastOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "REVOKE_AGENT_API_KEY_UNLESS_LAST".to_string(),
        })
    }

    /// #2044 — enumerate every enrolled per-agent api-key as
    /// `(token_sha256, agent_id)`. Seeds the in-memory principal-binding map
    /// ([`crate::handlers::ApiKeyState`]) so the hot-path middleware resolves
    /// principals without a per-request DB hit (respecting the #2032 M3/L2
    /// expensive-verify-DoS layering). v1.0.0 #3418 — read at boot AND on a
    /// bounded refresh cadence, so enrollment and REVOCATION reach a running
    /// daemon; the result funnels through
    /// [`crate::handlers::identity_binding::refresh_agent_keys`], which
    /// keeps the last known snapshot when this read fails (degrade, never
    /// disarm).
    ///
    /// Default returns an empty vec (no enrolled keys — inert).
    async fn list_agent_api_keys(&self) -> StoreResult<Vec<(String, String)>> {
        Ok(Vec::new())
    }

    /// Revoke the Ed25519 public key bound to `agent_id` (#626 Layer-3,
    /// Task 1.3 / C5).
    ///
    /// Clears the bound key so the agent reverts to the permissive
    /// *claimed* posture. A closed identity can be restored only through its
    /// signed-lineage recovery path; candidate proof cannot reopen it. The agent must
    /// already be registered; revoking an agent that never bound a key
    /// is a no-op success (idempotent).
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// `bind_agent_pubkey`) so an adapter without key provisioning fails
    /// loudly rather than silently leaving a key an operator believes
    /// is revoked.
    async fn revoke_agent_pubkey(&self, _ctx: &CallerContext, _agent_id: &str) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "REVOKE_AGENT_PUBKEY".to_string(),
        })
    }

    /// v0.9.0 G13 (#1828) — append one signed identity-lineage record
    /// ATOMICALLY: `agent_lineage` body INSERT + flat
    /// `metadata.agent_pubkey` sync + append-only `signed_events`
    /// witness in ONE transaction (C4; the `(agent_id, epoch)` PK is
    /// the C5 anti-equivocation constraint). Sqlite delegates to the
    /// `db::append_lineage_record` SSOT; postgres implements the twin.
    ///
    /// Default returns `UnsupportedCapability` so an adapter without
    /// lineage wiring fails loudly rather than silently dropping a
    /// succession an operator believes is recorded.
    async fn append_lineage_record(
        &self,
        _ctx: &CallerContext,
        _agent_id: &str,
        _record: &crate::identity::lineage::LineageRecord,
        _signature: &[u8],
    ) -> StoreResult<()> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPEND_LINEAGE_RECORD".to_string(),
        })
    }

    /// v0.9.0 G13 (#1828) — read an agent's lineage records (ascending
    /// epoch) with their stored signatures. `Ok(vec![])` = no lineage
    /// enrolled (the byte-identical legacy posture).
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// `append_lineage_record`) so a lineage-unaware adapter is loud.
    async fn read_lineage(
        &self,
        _agent_id: &str,
    ) -> StoreResult<Vec<(crate::identity::lineage::LineageRecord, Vec<u8>)>> {
        Err(StoreError::UnsupportedCapability {
            capability: "READ_LINEAGE".to_string(),
        })
    }

    /// v0.9.0 G13 (#1828) — the `payload_hash` blobs of the agent's
    /// `identity.lineage.*` witness rows in the append-only
    /// `signed_events` chain (the C1/C3 anchor set).
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// `append_lineage_record`).
    async fn lineage_witness_hashes(&self, _agent_id: &str) -> StoreResult<Vec<Vec<u8>>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LINEAGE_WITNESS_HASHES".to_string(),
        })
    }

    /// v0.9.0 G13 (#1828) — the lineage-aware authoritative-key
    /// resolver (URL-safe-no-pad base64), ADVISORY/verdict-only this
    /// train (C6 — `attest_write` does not call this):
    ///
    /// - no lineage enrolled → byte-identical fall-through to
    ///   [`Self::agent_pubkey`];
    /// - lineage present → the full genesis→head walk (C1 witness
    ///   anchor + C3 truncation reconciliation + head-key cross-check);
    ///   a broken chain resolves `Ok(None)` (fail-closed), never the
    ///   flat key.
    ///
    /// Default returns `UnsupportedCapability` (mirrors
    /// `append_lineage_record`).
    async fn current_authoritative_key(&self, _agent_id: &str) -> StoreResult<Option<String>> {
        Err(StoreError::UnsupportedCapability {
            capability: "CURRENT_AUTHORITATIVE_KEY".to_string(),
        })
    }

    /// `#10830` (`NHI-P1-6`) — list signed `agent_lineage` records created at
    /// or after `since` (ordered `(agent_id ASC, epoch ASC)`) for federation
    /// replication via `/sync/since` and `/sync/push`.
    async fn list_lineage_records_since(
        &self,
        _since: Option<&str>,
        _limit: usize,
    ) -> StoreResult<Vec<crate::identity::lineage::WireLineageRecord>> {
        Err(StoreError::UnsupportedCapability {
            capability: "LIST_LINEAGE_RECORDS_SINCE".to_string(),
        })
    }

    /// `#10830` (`NHI-P1-6`) — verify and apply one federated signed
    /// `agent_lineage` record (replay-safe idempotent `Noop`, anti-equivocation
    /// and genesis anti-takeover `Rejected`, unregistered `DeferredUnregistered`).
    async fn apply_inbound_lineage_record(
        &self,
        _ctx: &CallerContext,
        _record: &crate::identity::lineage::WireLineageRecord,
    ) -> StoreResult<crate::identity::lineage::InboundLineageOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "APPLY_INBOUND_LINEAGE_RECORD".to_string(),
        })
    }

    /// #10112 (C-F3 / Option B, R-1..R-14) — execute an armed guardian-quorum
    /// key recovery rebind (`recovery_preconditions` + single-tx DB commit +
    /// atomic anchor swap + seal advance).
    ///
    /// Default returns `UnsupportedCapability`; [`crate::store::sqlite::SqliteStore`]
    /// delegates to the `storage::recovery_rebind` SSOT and
    /// [`crate::store::postgres::PostgresStore`] refuses armed PG recovery with
    /// [`crate::storage::row_attest::sqlite::REFUSE_PG_RECOVERY_ARMED_UNSUPPORTED`].
    async fn recover_rebind(
        &self,
        _ctx: &CallerContext,
        _anchor_dir: &std::path::Path,
        _req: &crate::sal_attest::RecoveryRequest<'_>,
        _arm: crate::sal_attest::RecoveryArm<'_>,
    ) -> StoreResult<crate::sal_attest::RecoveryOutcome> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECOVER_REBIND".to_string(),
        })
    }

    /// #1955 [P1][R45] — engage (`engage=true`) or release
    /// (`engage=false`) the substrate record-stop. Emits ONE signed
    /// `substrate.record_stop` / `substrate.record_resume` attestation
    /// (the persisted flag) and flips the in-process cache so the next
    /// write refuses / proceeds. Returns `true` when the state changed
    /// (a no-op re-stop / re-resume returns `false` and emits nothing).
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] on adapters that do not
    /// implement the actuator; else propagates the attestation-append
    /// error.
    async fn record_stop(
        &self,
        _ctx: &CallerContext,
        _engage: bool,
        _issued_by: &str,
        _scope: &str,
    ) -> StoreResult<bool> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECORD_STOP".to_string(),
        })
    }

    /// #1955 [P1][R45] — current record-stop status (stopped?, who,
    /// scope), derived from the audit chain.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedCapability`] on adapters that do not
    /// implement the actuator; else propagates the read error.
    async fn record_stop_status(
        &self,
        _ctx: &CallerContext,
    ) -> StoreResult<record_stop::RecordStopStatus> {
        Err(StoreError::UnsupportedCapability {
            capability: "RECORD_STOP".to_string(),
        })
    }

    /// `#10730` — read-freeze status check for hot caller read paths
    /// (`get`/`list`/`search`/`recall`). Defaults to [`Self::record_stop_status`];
    /// `PostgresStore` overrides to ride the `#3276` single-flight TTL refresh
    /// (zero stale window for in-process actuation, bounded 1 s cross-pool
    /// refresh, matching `gate_record_stop`).
    async fn read_freeze_status(
        &self,
        ctx: &CallerContext,
    ) -> StoreResult<record_stop::RecordStopStatus> {
        self.record_stop_status(ctx).await
    }

    /// `#10830` (`SEC-P1-5` + `PERF-P1-1`) — lock-free shared handle to this
    /// store's [`record_stop::RecordStopFlag`] so HTTP read-freeze middleware
    /// can check `freeze_reads` without acquiring a SQLite writer mutex or
    /// querying storage on every read.
    fn record_stop_flag(&self) -> Option<record_stop::RecordStopFlag> {
        None
    }

    /// `#10830` (`SEC-P1-4`) — persist a `swarm.circuit_breaker.tripped` row in
    /// `signed_events` and, when `snap.auto_record_stop` is armed, engage
    /// `record_stop` on this store.
    ///
    /// # Errors
    ///
    /// Propagates storage/audit errors; callers on the hot path treat this as
    /// best-effort and log warnings without dropping the trip refusal.
    async fn emit_swarm_guard_trip(
        &self,
        _snap: &ai_memory_security::swarm_guard::TripSnapshot,
    ) -> StoreResult<()> {
        Ok(())
    }

    /// `#10830` (`STD5-P1-1`) — force-emit a dual-chain audit-head witness
    /// anchor for the current chain head (bypassing interval throttling) on
    /// graceful daemon shutdown. Default no-op for non-PG adapters (SQLite
    /// uses `shutdown_witness_flush_and_checkpoint`).
    ///
    /// # Errors
    ///
    /// Returns an error if witness signing, checkpoint insert, or off-table
    /// head-anchor persistence fails.
    async fn force_emit_audit_head_witness(&self) -> StoreResult<()> {
        Ok(())
    }

    /// `#10830` (`SRE-P1-4`) — gracefully close pooled backend connections
    /// (`PgPool::close`) on daemon shutdown. Default no-op for non-pooled
    /// adapters.
    async fn close(&self) {}
}

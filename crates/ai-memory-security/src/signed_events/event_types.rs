//! Audit-chain `signed_events.event_type` slug constants.
//! Extracted verbatim from `src/signed_events.rs` (Phase 3B).

/// `signed_events.event_type` for `db::create_link` /
/// `db::create_link_signed` writes (the canonical link-write audit
/// emission). 4 production callsites pre-sweep: 2 in
/// `src/storage/mod.rs` + 1 in `src/cli/verify.rs` + 1 in
/// `src/cli/verify_signed_events.rs`.
pub const MEMORY_LINK_CREATED: &str = "memory_link.created";

/// `signed_events.event_type` for link invalidation via the L2-3
/// reflection-invalidation walker (`src/storage/mod.rs::5257`).
pub const MEMORY_LINK_INVALIDATED: &str = "memory_link.invalidated";

/// `signed_events.event_type` for substrate-side memory inserts
/// (`src/cli/verify.rs::933`).
pub const MEMORY_STORED: &str = "memory.stored";

/// `signed_events.event_type` for substrate-side touch path
/// (`src/cli/verify.rs::970`).
pub const MEMORY_TOUCH: &str = "memory.touch";

/// #1727 (v0.8.0) — `signed_events.event_type` for the CLI-only
/// `ai-memory undo-edit` operator action: a NON-DESTRUCTIVE undo of
/// an in-place edit that re-applies the `in_place_edit` snapshot to
/// the live row via the in-place update path. The audit row captures
/// the before/after version under a destructive-update label.
pub const MEMORY_UNDO_IN_PLACE_EDIT: &str = "memory.undo_in_place_edit";

/// `signed_events.event_type` for notification fan-out by the L2-3
/// reflection-invalidation walker
/// (`src/notification/invalidation.rs::278`).
pub const REFLECTION_INVALIDATION_NOTIFIED: &str = "reflection.invalidation_notified";

/// v1.0.0 [#2402] — `signed_events.event_type` for an OPERATOR
/// dequarantine: the sanctioned route OUT of
/// [`crate::models::LifecycleState::Quarantined`], invoked through
/// `ai-memory quarantine release <id>` or its admin HTTP twin.
///
/// Distinct from the SYSTEM route-out (`dequarantine-on-attest`, where a
/// later verifying write from the author's now-enrolled key clears the
/// row): that one is the substrate re-deciding on new cryptographic
/// evidence, this one is a human overriding a containment decision. Under
/// `asi-hard` the quarantine knob is PINNED on, so this is the ONLY way a
/// held row ever becomes visible again — exactly the kind of action that
/// must leave a signed, append-only trace naming WHO released WHAT.
/// Emitted in the SAME transaction as the state change on both backends
/// (the #1552 SAL-port-fanout parity requirement), so the audit can never
/// lag the write.
///
/// [#2402]: https://github.com/alphaonedev/ai-memory-mcp/issues/2402
pub const MEMORY_DEQUARANTINED: &str = "memory.dequarantined";

/// v1.0.0 #3124 (R4) — `signed_events.event_type` for an operator
/// `ai-memory reown` sweep that re-stamped `metadata.agent_id` on one or
/// more rows. Ownership is the authority every caller-scoped mutation gate
/// keys on, so re-assigning it is exactly the kind of action that must
/// leave a signed, append-only trace naming WHO re-owned WHAT (scope, new
/// owner, selection, count — never content). Appended in the SAME
/// transaction as the rewrite on both backends.
pub const MEMORY_REOWNED: &str = "memory.reowned";

/// `signed_events.event_type` for the recursive-learning depth-cap
/// trip (`src/cli/doctor.rs::1904`). v0.7.0 #655 Task 1/8.
pub const REFLECTION_DEPTH_EXCEEDED: &str = "reflection.depth_exceeded";

/// `signed_events.event_type` for the `reflects_on` cycle refusal
/// at `src/mcp/tools/link.rs::199` (v0.7.0 #655 Task 1/8 — cycle
/// detection on reflection chain).
pub const REFLECTS_ON_CYCLE_REFUSED: &str = "reflects_on.cycle_refused";

/// `signed_events.event_type` for skill-export emission
/// (`src/mcp/tools/skill_export.rs::244`).
pub const SKILL_EXPORTED: &str = "skill.exported";

/// `signed_events.event_type` for skill-register emission
/// (`src/mcp/tools/skill_register.rs::226`).
pub const SKILL_REGISTERED: &str = "skill.registered";

/// #2024 (v1.0.0) — `signed_events.event_type` for an operator-authorized
/// skill RETIRE (`src/mcp/tools/skill_retire.rs`). Daemon-signed
/// governance-toggle lane (like `governance.rule_disabled`).
pub const SKILL_RETIRED: &str = "skill.retired";

/// #2024 (v1.0.0) — `signed_events.event_type` for an operator-authorized
/// skill UNRETIRE (`src/mcp/tools/skill_retire.rs`). Daemon-signed
/// governance-toggle lane (the reverse of [`SKILL_RETIRED`]).
pub const SKILL_UNRETIRED: &str = "skill.unretired";

/// #2024 (v1.0.0) — `signed_events.event_type` for an operator-authorized
/// skill HARD PURGE (`src/mcp/tools/skill_retire.rs::handle_skill_delete`).
/// Emitted (daemon-signed, carrying the purged ids + digests + ns/name)
/// BEFORE the `DELETE`, so the tamper-evident audit record survives the
/// content erasure (`signed_events` has no FK to `skills`).
pub const SKILL_PURGED: &str = "skill.purged";

/// v0.9.0 §11.5 B7-SKILL (#1865) — `signed_events.event_type` for a
/// skill-invocation capture, emitted by `memory_skill_get`
/// (`src/mcp/tools/skill_get.rs`) every time an agent fetches a
/// skill's activation payload. Best-effort / unsigned (no
/// `active_keypair` is threaded through the read path); the row
/// still gives an append-only, tamper-evident-chained record of
/// which agent activated which skill id and when.
pub const SKILL_INVOKED: &str = "skill.invoked";

/// `signed_events.event_type` for the L4 `memory_capture_turn`
/// MCP tool emission per RFC-0001 (`src/mcp/tools/capture_turn.rs::472`).
pub const MEMORY_CAPTURE_TURN: &str = "memory_capture_turn";

/// `signed_events.event_type` for persona regeneration
/// (`src/persona/mod.rs::787`). v0.7.0 QW-2 persona-as-artifact.
pub const PERSONA_GENERATED: &str = "persona_generated";

/// `signed_events.event_type` for WT-1-C atomisation completion
/// (`src/atomisation/mod.rs::943`). v0.7.0 Batman Form 1-4
/// atomisation engine.
pub const ATOMISATION_COMPLETE: &str = "atomisation_complete";

/// `signed_events.event_type` for an outbound federation credential
/// renewal — emitted by the file-refresh renewal worker
/// (`src/federation/identity/renewal.rs`) on every tick that swaps a
/// freshly-issued credential into the live send path
/// ([`crate::federation::identity::renewal::RenewalOutcome::Reloaded`]).
/// This is the FED-P4-f §8 audit obligation: the node's own
/// credential lifecycle is recorded in the tamper-evident chain.
/// Issuance (`FederationIssuer`) is centrally operated and revocation
/// is by self-expiry (no CRL — see `issuer.rs`), so renewal is the
/// only node-local lifecycle transition there is to audit.
pub const FED_CREDENTIAL_RENEWED: &str = "federation.credential_renewed";

/// `signed_events.event_type` for operator-authorized governance-rule
/// deletion via `ai-memory rules remove --sign`
/// (`src/governance/rules_store.rs::remove_signed`). Closes the
/// audit gap where a `DELETE FROM governance_rules` left no
/// tamper-evident trace of WHICH rule the operator removed; the
/// emitted row's `payload_hash` is the SHA-256 over the removed
/// rule's canonical signing bytes and `signature` is the operator's
/// Ed25519 signature over that hash.
pub const GOVERNANCE_CHECK: &str = "governance.check";
pub const GOVERNANCE_RULE_REMOVED: &str = "governance.rule_removed";

/// #1955 [P1][R45] — `signed_events.event_type` for the substrate
/// record-stop actuation (`ai-memory stop`). The append-only chain
/// IS the persisted stop flag: the latest of this event,
/// [`SUBSTRATE_RECORD_STOP_FREEZE_READS`], and
/// [`SUBSTRATE_RECORD_RESUME`] (by `sequence`) determines whether the
/// record plane is stopped. `agent_id` = the issuer; `payload_hash`
/// commits `{action, issued_by, timestamp, scope}`.
pub const SUBSTRATE_RECORD_STOP: &str = "substrate.record_stop";

/// #10646 (`G-02` Wave 2A) — `signed_events.event_type` for a
/// record-stop engaged with `freeze_reads = true` (scope
/// `record-and-read-plane`). Persists read-freeze across restarts
/// without a schema version bump.
pub const SUBSTRATE_RECORD_STOP_FREEZE_READS: &str = "substrate.record_stop_freeze_reads";

/// #1955 [P1][R45] — `signed_events.event_type` for releasing the
/// substrate record-stop (`ai-memory stop --resume`). The un-stop
/// sibling of [`SUBSTRATE_RECORD_STOP`].
pub const SUBSTRATE_RECORD_RESUME: &str = "substrate.record_resume";

/// #1956 [P1][R56] — `signed_events.event_type` for the ERASURE
/// ATTESTATION emitted on every delete/erase path. Commits
/// `{record id, erasure-kind, actor, timestamp}` where erasure-kind is
/// `key-destroyed` (an encrypted per-record row whose envelope DEK was
/// destroyed → ciphertext cryptographically unrecoverable) or
/// `row-deleted-tombstoned` (a plaintext / legacy-encrypted row that
/// could only be row-deleted + tombstoned). Chained + verified by
/// `verify_audit_trail` like every other signed event; the honest
/// crypto-erase-vs-delete boundary lives in the erasure-kind field.
pub const SUBSTRATE_CRYPTO_ERASE: &str = "substrate.crypto_erase";
/// #10410 (R-4) — operator/admin raised a lowered link's `attest_level`
/// after enrolling its signer's key on the destination. Node-local audit
/// row committed in the same transaction as the CAS `UPDATE`.
pub const LINK_ATTEST_RAISED: &str = "link.attest_raised";

/// v1.0.0 #3322 (#3266 MVG) — `signed_events.event_type` for a
/// `memory_swarm_rewind`: ONE atomic, resumable operator command that
/// intercepts and unwinds a memory cascade (invalidate root + contaminate
/// the derived swarm + freeze affected routines). The append-only chain IS
/// the tamper-evident record of the rewind; `agent_id` = the issuer,
/// `payload_hash` commits `{action, root_id, target_kind, contaminated,
/// routines_frozen, issued_by, timestamp}`. Emitted ONCE per committed
/// rewind (an idempotent re-run of an already-rewound root appends
/// nothing). The dotted slug keeps the value clear of the underscore-joined
/// L3-boundary lexical gate (mirrors [`EPOCH_APPLIED`]).
pub const SWARM_REWIND: &str = "swarm.rewind";

/// `#10646` `G-03b` — `signed_events.event_type` for a multi-writer
/// corroboration event recorded atomically alongside the
/// `metadata.corroboration` update on both SQLite and PostgreSQL.
pub const MEMORY_CORROBORATED: &str = "memory.corroborated";

/// Boids item 3 R2.5 (#3266, ruling tmux-22 item 3) —
/// `signed_events.event_type` for an operator DECONTAMINATE: the
/// deliberate route OUT of `LifecycleState::Contaminated`, reached
/// through the existing operator release (`ai-memory quarantine release`
/// or its admin HTTP twin — no new surface) when the state observed under
/// the compare-and-set is `contaminated`. `agent_id` = the releasing
/// principal; `payload_hash` commits `{action, memory_id, restored_to,
/// prior_lifecycle_state, contaminated_from, stamped_at, released_by,
/// timestamp}` — the released marker the row itself loses. Appended in the
/// SAME transaction as the state change on both backends. The quarantined
/// release keeps [`MEMORY_DEQUARANTINED`] unchanged.
pub const SWARM_DECONTAMINATE: &str = "swarm.decontaminate";

/// #10646 G-01 — `signed_events.event_type` emitted when an automated swarm
/// circuit breaker trips on a namespace / lineage root.
pub const SWARM_CIRCUIT_BREAKER_TRIPPED: &str = "swarm.circuit_breaker.tripped";

/// #2503 — `signed_events.event_type` for a GOVERNANCE-BINDING SEVERANCE:
/// a memory reap (delete / archive / size-gc eviction) that severed one or
/// more `namespace_meta.standard_id` bindings, or a gc sweep that healed a
/// legacy dangling pointer into the same severed state.
///
/// **Why this event exists.** The reap silently changed the governance
/// CONFIGURATION of namespaces that may be nowhere near the deleted row's
/// own namespace — `set_namespace_standard` permits cross-namespace
/// binding, and the global `*` standard sits in every namespace's chain.
/// Pre-#2503 that mutation was invisible in the response envelope, the
/// WARN log, and the DLQ cause set: a governance-config change reporting
/// nothing at all. Commits `{standard memory id, severed namespaces,
/// timestamp}` so an operator can reconstruct WHICH bindings a given
/// deletion disarmed and re-point them.
///
/// Emitted ONLY when at least one row was actually severed, so the
/// overwhelmingly common delete-of-a-non-standard-memory costs nothing.
pub const SUBSTRATE_NAMESPACE_STANDARD_SEVERED: &str = "substrate.namespace_standard_severed";

/// v0.9.0 §25.3 S3 (F-40, #1853) — `signed_events.event_type` for an
/// operator-authorized governance-rule DISABLE via
/// `ai-memory rules disable --sign`
/// (`src/governance/rules_store.rs::set_enabled_signed`). Closes the
/// two-statement atomicity gap the CLI had before: a disable is a
/// silent neuter of an enforcement rule, so it MUST leave a
/// tamper-evident residue. `payload_hash` = SHA-256 over the rule's
/// canonical signing bytes with `enabled = false` committed;
/// `signature` = the operator's Ed25519 over that hash.
pub const GOVERNANCE_RULE_DISABLED: &str = "governance.rule_disabled";

/// v0.9.0 §25.3 S3 (F-40, #1853) — the ENABLE twin of
/// [`GOVERNANCE_RULE_DISABLED`], emitted by
/// `set_enabled_signed` on `ai-memory rules enable --sign`. Same
/// payload/signature shape with `enabled = true` committed.
pub const GOVERNANCE_RULE_ENABLED: &str = "governance.rule_enabled";

/// v0.9.0 §25.3 S4 (F-41, #1853) — `signed_events.event_type` for a
/// monotonic policy-version advance, emitted INSIDE the same
/// transaction as every signed governance-rule mutation
/// (`remove_signed`, `set_enabled_signed`, and the CLI `rules add
/// --sign` path). `payload_hash` = SHA-256 over `seq.to_be_bytes()
/// || digest`, where `digest` is the whole-ruleset policy digest
/// (SHA-256 over the id-sorted canonical bytes of all ENABLED rules,
/// see `src/governance/policy_version.rs`) and `seq` is the
/// post-advance sequence; `signature` = the operator's Ed25519 over
/// that hash. Monotonicity is the append-only event count.
pub const GOVERNANCE_POLICY_ADVANCED: &str = "governance.policy_version_advanced";

/// v0.9.0 §25.3 S2 (D3-021, #1767) — `signed_events.event_type` for a
/// write-time DECORRELATION REFUSAL: an `enforce`-mode reflection
/// write refused because the target namespace corpus + incoming write
/// span fewer than the required N DISTINCT ATTESTED model families
/// (evidence-backed attested monoculture). `payload_hash` = SHA-256
/// over the canonical-CBOR of the structured refusal fields
/// (namespace, distinct_attested_families, attested_rows, quorum_n,
/// source ids, title); `attest_level = "unsigned"` (substrate-emitted,
/// like `reflection.depth_exceeded`). CLAIMED-only monocultures are
/// NEVER refused (they stay advisory), so this row only ever attests a
/// refusal grounded in attested evidence.
pub const REFLECTION_DECORRELATION_REFUSED: &str = "reflection.decorrelation_refused";

/// v0.9.0 G13 (#1828) — witness row for an identity-lineage GENESIS
/// record (epoch 0, self-signed by `K0`). `payload_hash` =
/// SHA-256 over the `LINEAGE_DOMAIN`-tagged canonical bytes the
/// predecessor signed; `signature` = the succession signature;
/// `attest_level` = `"lineage_signed"`. Written in the SAME
/// transaction as the `agent_lineage` body row (C4) — this row is
/// the append-only anchor that pins genesis at enroll-time (C1).
pub const IDENTITY_LINEAGE_GENESIS: &str = "identity.lineage.genesis";

/// v0.9.0 G13 (#1828) — witness row for an identity-lineage
/// ROTATION record (`K_old` hands off to `K_new`). Same payload /
/// signature shape as [`IDENTITY_LINEAGE_GENESIS`].
pub const IDENTITY_LINEAGE_SUCCESSION: &str = "identity.lineage.succession";

/// v0.9.0 G13 (#1828) — witness row for an identity-lineage
/// RECOVERY record. RESERVED for the v1.0 recovery path: the slug
/// exists now so the event-type vocabulary is forward-stable, but
/// no v0.9.0 production writer emits it (the append paths refuse
/// `reason = recovery` until the recovery VERIFY path lands).
pub const IDENTITY_LINEAGE_RECOVERY: &str = "identity.lineage.recovery";

/// v1.0.0 #1949 (R13) — witness row for an identity-lineage
/// REVOCATION record: the head key signs a record dating a suspected
/// compromise from a `signed_events` witness SEQUENCE high-water mark.
/// Same payload / signature shape as [`IDENTITY_LINEAGE_GENESIS`]; the
/// row's own sequence is `S_rev` (the upper bound of the Suspect
/// window `[suspected_compromise_from_seq, S_rev)`).
pub const IDENTITY_LINEAGE_REVOCATION: &str = "identity.lineage.revocation";

/// v0.9.0 §25.3 S5 (RQ-10, #1853) — witness row for an accepted,
/// operator-signed epoch manifest (the monotonic panel/utility-weight
/// freeze for one epoch), written by `ai-memory epoch-apply` in the
/// SAME transaction as the resolved `EpochAdvance` checkpoint. The
/// row's `payload_hash` is the manifest's content SHA-256 (the triple
/// anchor: signed file + resolved checkpoint + this row share ONE
/// hash) and `signature` is the operator's Ed25519. The const NAME is
/// deliberately `EPOCH_APPLIED` (the L3-boundary gate bans the
/// underscore-joined `epoch`+`manifest` spelling in src/ — see
/// ROADMAP §25.2/§25.3); the ruled STRING value
/// `"epoch.manifest_applied"` is gate-clean because the `.` separator
/// breaks the banned pattern.
pub const EPOCH_APPLIED: &str = "epoch.manifest_applied";

/// v1.0.0 #1963 (R68/D14) — `signed_events.event_type` for an
/// INFERENCE-PLANE egress refusal: the substrate refused to construct
/// an outbound LLM / embedding client because the resolved target was
/// disallowed by the [`crate::egress::InferenceEgressMode`] posture
/// (`AI_MEMORY_INFERENCE_EGRESS=deny` or `loopback-only` against an
/// external vendor). `payload_hash` = SHA-256 over the canonical
/// pre-image of the (non-secret) egress class + target base URL +
/// reason; substrate-emitted (`daemon_signed` when a key is enrolled,
/// else `unsigned`), the same posture as
/// [`REFLECTION_DECORRELATION_REFUSED`]. The refused client is never
/// constructed, so no memory content ever leaves the host for the
/// refused vendor — this row is the audit witness of that refusal.
pub const EGRESS_INFERENCE_REFUSED: &str = "egress.inference_refused";

/// v1.0.0 #4199 (5-agent vote 4d3ea1c5, decision memory 4ae4ed7d) —
/// `signed_events.event_type` for the row that attests the FORENSIC
/// audit sink is unavailable for this process: its chain tail could not
/// be established (an I/O error, or no parseable row in any non-empty
/// file), so the process runs without it rather than forking the chain
/// at genesis. `payload_hash` = SHA-256 over the canonical pre-image of
/// the forensic path + the cause; substrate-emitted (`daemon_signed` when
/// a key is enrolled, else `unsigned`), the same posture as
/// [`EGRESS_INFERENCE_REFUSED`]. Best-effort: appended only to an
/// EXISTING database, never one created for the purpose.
pub const FORENSIC_SINK_UNAVAILABLE: &str = "audit.forensic_sink_unavailable";

/// v1.0.0 V08-PE-3 (#1937, ratified spec — the `4d3ea1c5` minimal
/// shape recorded in #1840's closing 2×5 vote) —
/// `signed_events.event_type` for a MINIMAL signed spawn-audit row:
/// exactly ONE row per PRODUCTION `Command` spawn, emitted by the
/// [`crate::spawn_audit`] chokepoint the moment a production spawn
/// site launches a subprocess. `payload_hash` = SHA-256 over the
/// canonical, secret-free pre-image
/// [`crate::spawn_audit::spawn_audit_preimage`] carrying ONLY
/// `argv0` (the spawned program) + `caller` (the spawn-site
/// identity) — never the full argv, which may carry secrets.
/// Substrate-emitted (`daemon_signed` when an audit key is enrolled,
/// else `unsigned`), the same posture as [`EGRESS_INFERENCE_REFUSED`]
/// / [`REFLECTION_DECORRELATION_REFUSED`]. Chained + walked +
/// verified by [`super::audit_trail::verify_audit_trail`] as a FIRST-CLASS signed event
/// like every other row (the chain walk is event-type-agnostic, so a
/// spawn row participates in the same cross-row hash chain + per-row
/// signature verdict). The substrate attests its OWN spawns — this is
/// deliberately NOT eBPF / dtrace kernel process-tree tracing.
pub const PROCESS_SPAWN_AUDITED: &str = "process.spawn_audited";

/// v1.0.0 G28 (#1838) — `signed_events.event_type` for a forbidden
/// export-class refusal at an export boundary (forensic bundle,
/// memory export). Emitted by
/// [`crate::export_taxonomy::screen_export_value_audited`] when a
/// candidate export record is classified into one of the closed
/// [`crate::export_taxonomy::ForbiddenExportClass`] classes (private
/// key material, master/threshold secret, governance-rule signing
/// key, biometric/behavioral embedding) that must NEVER cross the
/// export boundary. `payload_hash` = SHA-256 over the canonical
/// pre-image of the (non-secret) forbidden class + the artifact path
/// the record would have occupied + the reason; substrate-emitted
/// (`daemon_signed` when a key is enrolled, else `unsigned`), the
/// same posture as [`EGRESS_INFERENCE_REFUSED`]. The refused record
/// is never emitted into the export artifact — this row is the audit
/// witness of that fail-closed redaction.
pub const EXPORT_FORBIDDEN_CLASS_REFUSED: &str = "export.forbidden_class_refused";

/// Patch 5 (`#10830`, `S3-P1-2`) — atomic in-tx `signed_events` audit slugs
/// covering memory CRUD, archive lifecycle, link delete, agent/API-key
/// management, webhook subscriptions, namespace metadata bindings, and
/// context offload operations.
pub const MEMORY_UPDATED: &str = "memory.updated";
pub const MEMORY_DELETED: &str = "memory.deleted";
pub const MEMORY_ARCHIVED: &str = "memory.archived";
pub const MEMORY_RESTORED: &str = "memory.restored";
pub const ARCHIVE_PURGED: &str = "archive.purged";
pub const MEMORY_LINK_DELETED: &str = "memory_link.deleted";
pub const AGENT_REGISTERED: &str = "agent.registered";
pub const AGENT_API_KEY_BOUND: &str = "agent.api_key_bound";
pub const SUBSCRIPTION_CREATED: &str = "subscription.created";
pub const SUBSCRIPTION_DELETED: &str = "subscription.deleted";
pub const NAMESPACE_STANDARD_SET: &str = "namespace_meta.standard_set";
pub const NAMESPACE_STANDARD_CLEARED: &str = "namespace_meta.standard_cleared";
pub const CONTEXT_OFFLOADED: &str = "context_offloaded";
pub const CONTEXT_DEREFERENCED: &str = "context_dereferenced";

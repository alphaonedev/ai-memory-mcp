// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! Shared constants for forensic audit files, watermarks, witnesses, roles, and rollback checks.

/// Tracing target for the forensic audit sink (#1558 tracing-target SSOT).
pub(crate) const AUDIT_TRACE_TARGET: &str = "ai_memory::governance::audit";

/// Sentinel `prev_hash` for the first line of a fresh chain.
pub const CHAIN_HEAD_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// File-name prefix for the daily-rotated forensic log files.
pub const FORENSIC_FILE_PREFIX: &str = "forensic-";

/// File-name suffix for the daily-rotated forensic log files.
pub const FORENSIC_FILE_SUFFIX: &str = ".jsonl";

/// #4304 — the cross-process lock file inside the forensic directory. Its
/// name does not match the daily-file pattern, so no reader treats it as a
/// log file.
pub const FORENSIC_LOCK_FILE: &str = "forensic.lock";

/// `ForensicDecision.kind` for the #1850 audit-trail truncation anchor.
/// Read back by [`last_audit_watermark`] and matched verbatim.
pub const AUDIT_WATERMARK_KIND: &str = "audit_watermark";

/// `ForensicDecision.actor` stamped on watermark rows. Distinct, reserved
/// pseudo-actor so an auditor can grep the anchors apart from governance
/// decisions.
pub(super) const AUDIT_WATERMARK_ACTOR: &str = "audit:watermark";

/// `ForensicDecision.decision` stamped on watermark rows. The watermark is
/// informational (not an allow/refuse/warn governance verdict); the verify
/// path never interprets this slot, but the chain still signs over it.
pub(super) const AUDIT_WATERMARK_DECISION: &str = "watermark";

/// Schema version embedded in the watermark `payload` (`"v": N`). Bump
/// only with a forward-compatible reader change in [`last_audit_watermark`].
pub(super) const AUDIT_WATERMARK_PAYLOAD_VERSION: i64 = 1;

/// Emit a watermark only once the `signed_events` chain head has advanced
/// by at least this many sequences since the last emission. Amortizes the
/// forensic file write off the per-append hot path (the throttle in
/// [`maybe_record_audit_watermark`]).
pub const WATERMARK_INTERVAL: i64 = 64;

/// Env override for the shared store-scoped daemon audit signing-key file
/// (#10802): raw 32-byte Ed25519 secret key, owner-only `0600` (`O_NOFOLLOW` +
/// `fstat` discipline matching `#9926`). Decouples `DAEMON_AUDIT_KEY` from
/// per-bot `AI_MEMORY_AGENT_ID` in multi-bot shared-SQLite deployments.
pub const AUDIT_SIGNING_KEY_FILE_ENV: &str = "AI_MEMORY_AUDIT_SIGNING_KEY_FILE";

/// Env override for the audit-witness PRIVATE-key custody directory.
/// Distinct from [`crate::identity::keypair::KEY_DIR_ENV`] so the witness
/// signer's custody is physically separable from the daemon signer's.
pub const WITNESS_KEY_DIR_ENV: &str = "AI_MEMORY_WITNESS_KEY_DIR";

/// Env carrying the OUT-OF-BAND enrolled audit-witness PUBLIC key
/// (URL-safe-no-pad base64 of the 32 raw verifying-key bytes). The K1 pin
/// authority — highest precedence over the custody-dir `.pub` file.
pub const WITNESS_PUBKEY_ENV: &str = "AI_MEMORY_WITNESS_PUBKEY";

/// Reserved keypair label the witness key files are stored under
/// (`<label>.pub` / `<label>.priv`) inside the witness custody dir.
pub const WITNESS_KEY_LABEL: &str = "audit-witness";

/// Reserved `checkpoints.namespace` the audit-head witness anchors live in.
/// Distinct so an operator can grep the anchors apart from coordination
/// checkpoints and `verify_audit_trail` can scope its "latest witness" read.
pub const WITNESS_CHECKPOINT_NAMESPACE: &str = "_audit_witness";

/// `checkpoints.title` stamped on every audit-head witness anchor.
pub(super) const WITNESS_CHECKPOINT_TITLE: &str = "audit head witness";

/// `checkpoints.created_by` / `resolved_by` pseudo-actor for witness anchors.
pub const WITNESS_RESOLVED_BY: &str = "audit:witness";

/// Schema version embedded in the witness `resolution` JSON (`"v": N`).
pub(super) const WITNESS_RESOLUTION_VERSION: i64 = 1;

/// v1.0.0 #1946 A (§5.1) — schema version stamped when the witness
/// `resolution` carries the present-only [`RollbackWire`] sub-object. A v1
/// record (rollback absent) serialises to the EXACT v1 byte layout — its
/// signature keeps verifying unchanged — while a v2-aware reader
/// ([`parse_witness_dual_head`]) accepts BOTH `v: 1` and `v: 2`.
pub(super) const WITNESS_RESOLUTION_VERSION_V2: i64 = 2;

/// v1.0.0 #2370 — schema version stamped when the witness `resolution`
/// carries the present-only per-database `db_id` (the genesis-derived
/// database identity, [`crate::signed_events::db_id_from_genesis_parts`]).
/// Mirrors the v2 `rollback` precedent exactly: a db_id-less record
/// serialises to the v1/v2 byte layout unchanged (its signature keeps
/// verifying), while a v3-aware reader accepts `v: 1`, `v: 2`, AND `v: 3`.
pub(super) const WITNESS_RESOLUTION_VERSION_V3: i64 = 3;

/// Env that flips the witness verdict to FAIL-CLOSED (require-mode, K2):
/// when set truthy, a missing / unpinnable witness anchor makes
/// `verify_audit_trail` dirty instead of withholding judgement (`Unknown`).
pub const REQUIRE_WITNESS_ENV: &str = "AI_MEMORY_REQUIRE_WITNESS";

/// Env that flips the cause-binding verdict to FAIL-CLOSED (require-mode,
/// K2): when set truthy, any `signed_events` row with `cause_hash IS NULL`
/// makes `verify_audit_trail` dirty instead of withholding (`Unknown`).
pub const REQUIRE_CAUSE_BINDING_ENV: &str = "AI_MEMORY_REQUIRE_CAUSE_BINDING";

/// Env override for the RECORDER PRIVATE-key custody directory.
pub const RECORDER_KEY_DIR_ENV: &str = "AI_MEMORY_RECORDER_KEY_DIR";
/// Env carrying the OUT-OF-BAND enrolled RECORDER PUBLIC key (K1 pin
/// authority; URL-safe-no-pad base64 of the 32 raw verifying-key bytes).
pub const RECORDER_PUBKEY_ENV: &str = "AI_MEMORY_RECORDER_PUBKEY";
/// Reserved keypair label the recorder key files are stored under.
pub const RECORDER_KEY_LABEL: &str = "governance-recorder";
/// Default custody sub-directory (under `<config>/ai-memory/`) for the
/// recorder key when [`RECORDER_KEY_DIR_ENV`] is unset.
pub(super) const RECORDER_KEY_SUBDIR: &str = "recorder-keys";

/// Env override for the JUDGE PRIVATE-key custody directory.
pub const JUDGE_KEY_DIR_ENV: &str = "AI_MEMORY_JUDGE_KEY_DIR";
/// Env carrying the OUT-OF-BAND enrolled JUDGE PUBLIC key (K1 pin authority).
pub const JUDGE_PUBKEY_ENV: &str = "AI_MEMORY_JUDGE_PUBKEY";
/// Reserved keypair label the judge key files are stored under.
pub const JUDGE_KEY_LABEL: &str = "governance-judge";
/// Default custody sub-directory for the judge key.
pub(super) const JUDGE_KEY_SUBDIR: &str = "judge-keys";

/// Env override for the STOPPER PRIVATE-key custody directory.
pub const STOPPER_KEY_DIR_ENV: &str = "AI_MEMORY_STOPPER_KEY_DIR";
/// Env carrying the OUT-OF-BAND enrolled STOPPER PUBLIC key (K1 pin authority).
pub const STOPPER_PUBKEY_ENV: &str = "AI_MEMORY_STOPPER_PUBKEY";
/// Reserved keypair label the stopper key files are stored under.
pub const STOPPER_KEY_LABEL: &str = "governance-stopper";
/// Default custody sub-directory for the stopper key.
pub(super) const STOPPER_KEY_SUBDIR: &str = "stopper-keys";

/// Env that flips role-separation verification to FAIL-CLOSED: when set
/// truthy, `verify_audit_trail` treats a MISSING / unpinnable role-separation
/// posture as DIRTY ([`crate::signed_events::RoleSeparationCheck::Missing`])
/// instead of withholding judgement (`Unknown`). Default `false`.
pub const REQUIRE_ROLE_SEPARATION_ENV: &str = "AI_MEMORY_REQUIRE_ROLE_SEPARATION";

/// Domain-separation tag folded into the RECORDER row signing preimage so a
/// recorder signature can never be replayed as (or forged from) a daemon /
/// judge / stopper signature over the same `payload_hash`. Trailing 0x1F unit
/// separator keeps the concatenation unambiguous.
pub const DOMAIN_RECORDER: &[u8] = b"ai-memory:gov-recorder:v1\x1f";

/// `checkpoints.namespace` for JUDGE governance-verdict anchors.
pub const GOVERNANCE_VERDICT_NAMESPACE: &str = "_governance_verdict";
/// `checkpoints.namespace` for STOPPER governance-enforcement anchors.
pub const GOVERNANCE_ENFORCEMENT_NAMESPACE: &str = "_governance_enforcement";
/// `checkpoints.title` stamped on a judge governance-verdict anchor.
pub(super) const GOVERNANCE_VERDICT_TITLE: &str = "governance verdict";
/// `checkpoints.title` stamped on a stopper governance-enforcement anchor.
pub(super) const GOVERNANCE_ENFORCEMENT_TITLE: &str = "governance enforcement";
/// `created_by` / `resolved_by` pseudo-actor for judge anchors.
pub const JUDGE_RESOLVED_BY: &str = "governance:judge";
/// `created_by` / `resolved_by` pseudo-actor for stopper anchors.
pub const STOPPER_RESOLVED_BY: &str = "governance:stopper";
/// Schema version embedded in the verdict / enforcement `resolution` JSON.
///
/// v0.9.0 §25.3 S4 (F-41, #1853) — bumped 1 → 2 when `policy_seq` +
/// `policy_digest_hex` were added to the verdict/enforcement wire so a
/// resolved verdict records WHICH governance policy version evaluated it.
/// Back-compat is preserved: old (`v: 1`) resolved checkpoints were
/// signed over their exact stored `resolution` JSON string (which never
/// carried the new fields), and verification re-checks the operator/role
/// signature over that stored string verbatim — it never re-serialises
/// from this struct — so pre-bump checkpoints continue to verify
/// unchanged. The new fields deserialise with `#[serde(default)]` for any
/// reader that parses a legacy tuple.
pub(super) const ROLE_RESOLUTION_VERSION: i64 = 2;

/// v1.0.0 #1946 A — OSS default rollback-counter source: the witness-signed
/// off-table head-anchor log on the [`WITNESS_KEY_DIR_ENV`] mount. This is the
/// only source the OSS build emits.
pub const ROLLBACK_SOURCE_WITNESS_LOG: &str = "witness-head-anchor-log";

/// v1.0.0 #1946 A — RESERVED-when-present rollback-counter source (format
/// only): a hardware-monotonic TPM2 NV counter. The OSS build never emits or
/// trusts this value; it is frozen in the wire vocab so a future commercial
/// build can populate it without a format break.
pub const ROLLBACK_SOURCE_TPM2_NV: &str = "tpm2-nv";

/// File name of the off-table, append-only, witness-signed head-anchor log
/// (one serialised [`crate::models::ConditionType::AuditHeadWitness`]
/// checkpoint per line) on the [`WITNESS_KEY_DIR_ENV`] mount.
pub const HEAD_ANCHOR_LOG_FILENAME: &str = "head-anchor.log";

/// File name of the off-table, append-only, OPERATOR-signed sanctioned-restore
/// log on the [`WITNESS_KEY_DIR_ENV`] mount (one [`SanctionedRestoreWire`]
/// record per line — the DR-vs-attack discriminator).
pub const RESTORE_SANCTION_LOG_FILENAME: &str = "restore-sanctions.log";

/// Env that flips the open-time rollback check to FAIL-CLOSED (require-mode):
/// when set truthy, a rollback EVIDENCE verdict — or an unpinnable/absent
/// off-table anchor — refuses `db::open` instead of emitting evidence and
/// continuing. Default `false` (emit-evidence-and-continue; no self-DOS on a
/// legitimate DR). Mirrors [`REQUIRE_WITNESS_ENV`].
pub const REQUIRE_ROLLBACK_CHECK_ENV: &str = "AI_MEMORY_REQUIRE_ROLLBACK_CHECK";

/// Domain-separation tag committed inside the operator-signed
/// [`SanctionedRestoreWire`] pre-image (a leading `_dst`-style prefix so the
/// bytes can never be reinterpreted under another protocol).
pub const RESTORE_SANCTION_DOMAIN: &str = "ai-memory/audit-restore-sanction/v1";

/// Schema version embedded in the sanctioned-restore record (`"v": N`).
pub(super) const RESTORE_SANCTION_VERSION: i64 = 1;

/// `ForensicDecision.kind` for the #1946 open-time rollback-evidence event.
pub const AUDIT_ROLLBACK_EVIDENCE_KIND: &str = "audit.rollback_evidence";

/// `ForensicDecision.actor` stamped on rollback-evidence rows (a reserved
/// pseudo-actor so an auditor can grep them apart from governance decisions).
pub(super) const AUDIT_ROLLBACK_EVIDENCE_ACTOR: &str = "audit:rollback";

/// `ForensicDecision.decision` slot for rollback-evidence rows (informational).
pub(super) const AUDIT_ROLLBACK_EVIDENCE_DECISION: &str = "rollback_evidence";

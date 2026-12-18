// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! SQL queries and refusal message constants for the SQLite row-attestation funnel.

/// The v103 DDL (additive: one new table and its indexes).
pub const MIGRATION_V103_SQLITE: &str =
    include_str!("../../../../migrations/sqlite/0087_v104_row_attestations.sql");

// L-3 (PR 10083): every statement that filters `row_attestations` on `op`.
// Each one must be an index search, never a table scan: the Supersede
// prunes run on every attested write, and the cutover probes on every arm.
// `query_plans_of_op_filters_are_index_searches_l3` pins their plans.

/// Supersede prune 1: the older attestations of the row just written.
pub(in crate::storage::row_attest) const PRUNE_SUPERSEDED_SQL: &str =
    "DELETE FROM row_attestations WHERE table_name = ?1 AND row_key = ?2 AND seq < ?3";
/// Supersede prune 2: the delete tombstones of every other row of the table.
pub(in crate::storage::row_attest) const PRUNE_TOMBSTONES_SQL: &str =
    "DELETE FROM row_attestations WHERE table_name = ?1 AND op = 'delete' AND row_key <> ?2";
/// Any signed cutover (the database was armed once).
pub(in crate::storage::row_attest) const SIGNED_CUTOVER_SQL: &str =
    "SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL LIMIT 1";
/// The first unsigned cutover of any table.
pub(in crate::storage::row_attest) const UNSIGNED_CUTOVER_SQL: &str = "SELECT table_name FROM row_attestations \
     WHERE op = 'cutover' AND signature IS NULL ORDER BY id LIMIT 1";
/// The unsigned cutover of one table.
pub(in crate::storage::row_attest) const TABLE_UNSIGNED_CUTOVER_SQL: &str = "SELECT id FROM row_attestations \
     WHERE table_name = ?1 AND op = 'cutover' AND signature IS NULL";

/// Name of the scalar function the TEMP triggers call.
pub const ATTEST_FN: &str = "ai_memory_row_attest_10040";

/// Prefix of every refusal the funnel returns (C-4 exact error).
pub const ROW_ATTEST_REFUSAL_PREFIX: &str =
    "ATTESTATION_FAILED: row attestation (#10040) refused this write";

/// Refusal: the database has no `row_attestations` cutover for the table.
pub const REFUSE_NO_CUTOVER: &str = "the table has no cutover watermark";
/// Refusal: the session key no longer matches the agent's bound key.
pub const REFUSE_KEY_MISMATCH: &str = "the session key is not the agent's bound key";
/// Refusal (#10171): the session key is bound in the store but not held as a
/// current key in the out-of-database trust anchor.
pub const REFUSE_KEY_NOT_ANCHORED: &str =
    "the session key is not in the trust anchor for this agent";
/// Refusal prefix (#10171 / #10173): the out-of-database trust anchor is
/// unreadable, missing, empty, or malformed.
pub const REFUSE_ANCHOR_UNUSABLE: &str = "trust anchor unusable";
/// Refusal: no session signer is installed.
pub const REFUSE_NO_SIGNER: &str = "no session signer is installed";
/// Refusal (A-8): a cutover watermark lost the signature it was given; it
/// is never signed again at arm time.
pub const REFUSE_STRIPPED_CUTOVER: &str =
    "a signed cutover watermark lost its signature and is not signed again";
/// Refusal (#10088): the trust anchor holds a seal for this database file,
/// so it was armed, and a cutover in it is unsigned. An unsigned cutover in a
/// sealed file is a removed signature (however pristine it looks) and is
/// never signed: nothing unsigned decides what must be signed.
pub const REFUSE_SEALED_UNSIGNED_CUTOVER: &str = "the trust anchor records this database as \
     armed, so an unsigned cutover is a removed signature and is never signed";
/// Refusal (#10087): the anchored seal of this database cannot be read.
pub const REFUSE_SEAL_UNREADABLE: &str = "the anchored seal of this database cannot be read";
/// Refusal: the row changed outside the funnel since its last attestation.
pub const REFUSE_ROW_DRIFT: &str =
    "the row changed outside the funnel since its latest attestation";
/// Refusal (#10112 Option B, vote V1-RECOVER-REBIND-ATTEST R-8 / R-13):
/// guardian recovery rebinds `_agents` on an attested store and requires a
/// signing arm holding `K_new.priv`; a verify-only arm or backend without a
/// `K_new` signing arm is refused with zero writes.
pub const REFUSE_RECOVERY_VERIFY_ONLY: &str = "recovery rebind requires a signing arm holding K_new.priv \
     (verify-only arm refused; Option B, #10112)";
/// Refusal (#10112 R-8): `K_new.priv` is missing from the key directory.
pub const REFUSE_RECOVERY_MISSING_PRIV: &str =
    "recovery rebind requires K_new private key inside the key directory (Option B, #10112)";
/// Refusal (#10112 R-4): signing arm's `K_new` public key disagrees with `--successor-pubkey`.
pub const REFUSE_RECOVERY_KEY_MISMATCH: &str =
    "recovery signing arm K_new public key does not match --successor-pubkey (#10112)";
/// Refusal (#10112 R-9): replaying an already-applied recovery record or epoch.
pub const REFUSE_RECOVERY_REPLAY: &str =
    "recovery record or epoch already applied (replay refused; #10112)";
/// Refusal (#10112 R-2): guardian set or threshold disagrees with a prior signed lineage record.
pub const REFUSE_RECOVERY_QUORUM_DRIFT: &str =
    "recovery guardian set does not match prior signed lineage record (#10112 R-2)";
/// Refusal (#10112 R-7): anchor current key is not backed by a quorum-verified lineage record.
pub const REFUSE_ANCHOR_UNATTESTED_KEY_SWAP: &str =
    "anchor current key is not backed by a quorum-verified lineage record (#10112 R-7)";
/// Refusal (#10112 R-8 / C-F14): direct `db::append_recovery` on an armed SQLite store.
pub const REFUSE_DIRECT_RECOVERY_ON_ARMED_STORE: &str = "armed store: use `ai-memory identity recover` with a signing arm instead of direct `append_recovery` (#10112 R-8)";
/// Refusal (#10112 R-13 / C-F2): PostgreSQL armed-store guardian recovery is not yet supported.
pub const REFUSE_PG_RECOVERY_ARMED_UNSUPPORTED: &str = "PostgreSQL armed-store guardian recovery is not yet supported (no PG row-attestation K_new signing arm; #10112 R-13)";

/// Refusal (#10091): a connection opened without the arming constructor
/// tried to write an attested table.
pub const REFUSE_UNARMED_HANDLE: &str = "this connection is not armed for attested writes";

/// Refusal (#10375 / #10141): disarm/reconcile of the temporary arming funnel
/// failed; the connection has been poisoned with refusal triggers so no
/// unattested write can slip through.
pub const REFUSE_FUNNEL_POISONED: &str =
    "row attestation funnel reconcile failed; connection poisoned against unattested writes";

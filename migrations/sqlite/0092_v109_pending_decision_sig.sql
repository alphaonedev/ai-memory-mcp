-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v109 (#8542, v1.0.0, security): add at-rest daemon signature columns to
-- `pending_actions` so `decided_by`, `decided_at`, `status`, and `approvals`
-- are cryptographically verifiable on read (`decision_attestation`:
-- `verified` | `invalid` | `legacy_unsigned`).
-- Both columns are nullable (both set on signed writes; both NULL on
-- pre-migration rows, which read as `legacy_unsigned`, never `verified`).
-- Additive, idempotent (executed via pragma_table_info guard in
-- `pending_decision_sig_8542::migrate_v109`), NoLoss.
-- Postgres twin: `migrations/postgres/0065_v109_pending_decision_sig.sql`.
ALTER TABLE pending_actions ADD COLUMN decision_sig BLOB;
ALTER TABLE pending_actions ADD COLUMN decision_sig_version INTEGER;

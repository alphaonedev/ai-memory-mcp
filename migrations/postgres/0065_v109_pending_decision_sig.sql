-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v109 (#8542, v1.0.0, security): postgres twin of
-- `migrations/sqlite/0092_v109_pending_decision_sig.sql`.
-- Adds nullable `decision_sig` (BYTEA) and `decision_sig_version` (INTEGER)
-- to `pending_actions` so stored approval/rejection decisions and consensus
-- votes are cryptographically verifiable at rest (`decision_attestation`:
-- `verified` | `invalid` | `legacy_unsigned`). Additive, idempotent, NoLoss.
ALTER TABLE pending_actions ADD COLUMN IF NOT EXISTS decision_sig BYTEA;
ALTER TABLE pending_actions ADD COLUMN IF NOT EXISTS decision_sig_version INTEGER;

-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v110 (#10835, #10837, #10838, v1.1.0, Day-1 Continuity Core):
-- Postgres twin of `migrations/sqlite/0093_v110_continuity_core.sql`.
-- Additive, idempotent (`ADD COLUMN IF NOT EXISTS` / `CREATE TABLE IF NOT EXISTS`),
-- rolling-upgrade safe, NoLoss.

ALTER TABLE memories
    ADD COLUMN IF NOT EXISTS authority_origin TEXT NOT NULL DEFAULT 'agent_inference';
ALTER TABLE memories
    ADD COLUMN IF NOT EXISTS falsifiers TEXT NOT NULL DEFAULT '[]';

ALTER TABLE archived_memories
    ADD COLUMN IF NOT EXISTS authority_origin TEXT NOT NULL DEFAULT 'agent_inference';
ALTER TABLE archived_memories
    ADD COLUMN IF NOT EXISTS falsifiers TEXT NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS governance_rules (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    matcher      TEXT NOT NULL,
    severity     TEXT NOT NULL CHECK (severity IN ('refuse', 'warn', 'log', 'escalate')),
    reason       TEXT NOT NULL,
    namespace    TEXT NOT NULL DEFAULT '*',
    created_by   TEXT NOT NULL,
    created_at   BIGINT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT FALSE,
    signature    BYTEA,
    attest_level TEXT NOT NULL DEFAULT 'unsigned',
    pinned       BOOLEAN NOT NULL DEFAULT FALSE
);

ALTER TABLE governance_rules
    ADD COLUMN IF NOT EXISTS pinned BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_governance_rules_pinned
    ON governance_rules(pinned, enabled, namespace, id);

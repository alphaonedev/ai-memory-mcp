-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v110 (#10835, #10837, #10838, v1.1.0, Day-1 Continuity Core):
-- SQLite doc twin; Postgres twin: `migrations/postgres/0066_v110_continuity_core.sql`.
--
-- Additive, idempotent (guarded by `PRAGMA table_info` in
-- `continuity_core_v110::migrate_v110`), rolling-upgrade safe, NoLoss:
--   1. `memories.authority_origin TEXT NOT NULL DEFAULT 'agent_inference'` (#10838)
--   2. `memories.falsifiers TEXT NOT NULL DEFAULT '[]'` (#10835)
--   3. `archived_memories.authority_origin TEXT NOT NULL DEFAULT 'agent_inference'` (#10838)
--   4. `archived_memories.falsifiers TEXT NOT NULL DEFAULT '[]'` (#10835)
--   5. `governance_rules.pinned INTEGER NOT NULL DEFAULT 0` (#10837)

ALTER TABLE memories ADD COLUMN authority_origin TEXT NOT NULL DEFAULT 'agent_inference';
ALTER TABLE memories ADD COLUMN falsifiers TEXT NOT NULL DEFAULT '[]';
ALTER TABLE archived_memories ADD COLUMN authority_origin TEXT NOT NULL DEFAULT 'agent_inference';
ALTER TABLE archived_memories ADD COLUMN falsifiers TEXT NOT NULL DEFAULT '[]';
ALTER TABLE governance_rules ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_governance_rules_pinned
    ON governance_rules(pinned, enabled, namespace, id);

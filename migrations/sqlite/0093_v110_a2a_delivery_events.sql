-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v110 (#10813, v1.1.0, CV-A3 Option B): content-free append-only delivery
-- event log for the A2A SSE push plane (`GET /api/v1/a2a/stream`).
--
-- NEVER stores message content, titles, or payloads: only routing identifiers
-- and the monotonic sequence cursor (`seq`). Deleting a task in `a2a_tasks`
-- cascades to its delivery events in the same statement (`ON DELETE CASCADE`).
-- `a2a_delivery_meta.min_retained_seq` records the bounded-retention floor so
-- reconnecting clients presenting `Last-Event-ID < min_retained_seq` receive
-- an explicit `lagged` marker instead of silently missing evicted deliveries.
--
-- Additive `CREATE TABLE IF NOT EXISTS`, idempotent, reversible (NoLoss: new
-- tables only, no existing row is touched). The postgres twin is
-- `PostgresStore::migrate_v110`
-- (`migrations/postgres/0066_v110_a2a_delivery_events.sql`).
CREATE TABLE IF NOT EXISTS a2a_delivery_events (
    seq                INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id         TEXT NOT NULL,
    task_id            TEXT NOT NULL REFERENCES a2a_tasks(id) ON DELETE CASCADE,
    recipient_agent_id TEXT NOT NULL,
    namespace          TEXT NOT NULL,
    event_kind         TEXT NOT NULL,
    created_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_a2a_delivery_events_recipient_seq
    ON a2a_delivery_events (recipient_agent_id, seq);
CREATE INDEX IF NOT EXISTS idx_a2a_delivery_events_task
    ON a2a_delivery_events (task_id);

CREATE TABLE IF NOT EXISTS a2a_delivery_meta (
    singleton        INTEGER PRIMARY KEY CHECK (singleton = 1),
    min_retained_seq INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO a2a_delivery_meta (singleton, min_retained_seq) VALUES (1, 0);

CREATE TRIGGER IF NOT EXISTS trg_a2a_delivery_events_no_update
BEFORE UPDATE ON a2a_delivery_events
BEGIN
    SELECT RAISE(ABORT, 'a2a_delivery_events is append-only');
END;

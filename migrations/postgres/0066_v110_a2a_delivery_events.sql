-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v110 (#10813, v1.1.0, CV-A3 Option B): content-free append-only delivery
-- event log for the A2A SSE push plane (`GET /api/v1/a2a/stream`).
-- Postgres twin of `migrations/sqlite/0093_v110_a2a_delivery_events.sql`.
--
-- Security & MVCC notes:
-- * Content-free: stores only routing ids and monotonic `seq` (no bodies).
-- * `ON DELETE CASCADE` ties every event to its owning `a2a_tasks` row.
-- * `ENABLE` + `FORCE ROW LEVEL SECURITY` isolates rows per authenticated
--   recipient (`app.agent_id`), failing closed when no session GUC is set.
-- * `a2a_delivery_append` takes `pg_advisory_xact_lock` before INSERT so
--   commit order matches IDENTITY `seq` order and MVCC snapshots never skip
--   an uncommitted lower sequence number.
-- Additive, idempotent, NoLoss.
CREATE TABLE IF NOT EXISTS a2a_delivery_events (
    seq                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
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

ALTER TABLE a2a_delivery_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE a2a_delivery_events FORCE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_policies
         WHERE schemaname = current_schema()
           AND tablename = 'a2a_delivery_events'
           AND policyname = 'a2a_delivery_events_recipient_isolation'
    ) THEN
        CREATE POLICY a2a_delivery_events_recipient_isolation
            ON a2a_delivery_events
            USING (
                recipient_agent_id = current_setting('app.agent_id', true)
                OR current_setting('app.is_admin', true) = 'true'
            )
            WITH CHECK (
                recipient_agent_id = current_setting('app.agent_id', true)
                OR current_setting('app.is_admin', true) = 'true'
            );
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS a2a_delivery_meta (
    singleton        INTEGER PRIMARY KEY CHECK (singleton = 1),
    min_retained_seq BIGINT NOT NULL DEFAULT 0
);
INSERT INTO a2a_delivery_meta (singleton, min_retained_seq)
VALUES (1, 0)
ON CONFLICT (singleton) DO NOTHING;

CREATE OR REPLACE FUNCTION a2a_delivery_events_forbid_update()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'a2a_delivery_events is append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_a2a_delivery_events_no_update ON a2a_delivery_events;
CREATE TRIGGER trg_a2a_delivery_events_no_update
    BEFORE UPDATE ON a2a_delivery_events
    FOR EACH ROW
    EXECUTE FUNCTION a2a_delivery_events_forbid_update();

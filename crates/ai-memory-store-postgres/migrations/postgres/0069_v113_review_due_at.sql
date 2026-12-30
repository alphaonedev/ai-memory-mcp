-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v113 (#10817, #10765):
-- PostgreSQL parity twin of `migrations/sqlite/0096_v113_review_due_at.sql`.
-- Strictly additive & idempotent: adds `memories.review_due_at TEXT` (+ archive
-- parity), backfills from `metadata->>'review_due_at'`, creates partial index
-- `idx_memories_review_due_at`, installs lockstep sync triggers, and extends
-- `memories_v112_validate()` to admit `raw_f32_le`.

ALTER TABLE memories ADD COLUMN IF NOT EXISTS review_due_at TEXT;

DO $$
BEGIN
    IF to_regclass('archived_memories') IS NOT NULL THEN
        ALTER TABLE archived_memories ADD COLUMN IF NOT EXISTS review_due_at TEXT;
    END IF;
END $$;

UPDATE memories
SET review_due_at = NULLIF(btrim(metadata->>'review_due_at'), '')
WHERE review_due_at IS NULL
  AND metadata IS NOT NULL
  AND jsonb_typeof(metadata->'review_due_at') = 'string'
  AND length(btrim(metadata->>'review_due_at')) > 0;

CREATE INDEX IF NOT EXISTS idx_memories_review_due_at
    ON memories(review_due_at)
    WHERE review_due_at IS NOT NULL;

CREATE OR REPLACE FUNCTION memories_review_due_at_sync_insert_v113_fn() RETURNS trigger AS $$
BEGIN
    IF NEW.review_due_at IS NULL
       AND NEW.metadata IS NOT NULL
       AND jsonb_typeof(NEW.metadata->'review_due_at') = 'string'
    THEN
        NEW.review_due_at := NULLIF(btrim(NEW.metadata->>'review_due_at'), '');
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS memories_review_due_at_sync_insert_v113 ON memories;
CREATE TRIGGER memories_review_due_at_sync_insert_v113
BEFORE INSERT ON memories
FOR EACH ROW EXECUTE FUNCTION memories_review_due_at_sync_insert_v113_fn();

CREATE OR REPLACE FUNCTION memories_review_due_at_sync_update_v113_fn() RETURNS trigger AS $$
BEGIN
    IF NEW.metadata IS NOT NULL
       AND jsonb_typeof(NEW.metadata->'review_due_at') = 'string'
    THEN
        NEW.review_due_at := NULLIF(btrim(NEW.metadata->>'review_due_at'), '');
    ELSE
        NEW.review_due_at := NULL;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS memories_review_due_at_sync_update_v113 ON memories;
CREATE TRIGGER memories_review_due_at_sync_update_v113
BEFORE UPDATE OF metadata ON memories
FOR EACH ROW EXECUTE FUNCTION memories_review_due_at_sync_update_v113_fn();

-- Extend v112 payload_encoding validation function to admit `raw_f32_le`.
CREATE OR REPLACE FUNCTION memories_v112_validate() RETURNS trigger AS $$
BEGIN
    IF NEW.payload_encoding NOT IN (
        'utf8_text', 'typed_json', 'structured_cbor', 'binary_blob',
        'arrow_ipc', 'flatbuf_tensor', 'raw_f32_le', 'raw_f16_le', 'raw_bf16_le',
        'raw_f8_e4m3', 'raw_i8_quant', 'raw_bit_packed'
    ) THEN
        RAISE EXCEPTION 'v112 memories validation failed: unknown payload_encoding %', NEW.payload_encoding;
    END IF;
    IF NEW.sovereign_class NOT IN ('public', 'internal', 'confidential', 'restricted') THEN
        RAISE EXCEPTION 'v112 memories validation failed: unknown sovereign_class %', NEW.sovereign_class;
    END IF;
    IF NEW.verifier_kind IS NOT NULL AND NEW.verifier_kind NOT IN (1, 2, 3, 4) THEN
        RAISE EXCEPTION 'v112 memories validation failed: unknown verifier_kind %', NEW.verifier_kind;
    END IF;
    IF NEW.payload_blake3_digest IS NOT NULL AND octet_length(NEW.payload_blake3_digest) <> 32 THEN
        RAISE EXCEPTION 'v112 memories validation failed: payload_blake3_digest must be 32 bytes';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

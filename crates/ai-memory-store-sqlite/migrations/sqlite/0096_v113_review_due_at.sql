-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v113 (#10817, #10765):
-- Additive, idempotent storage schema for:
--   1. `#10817`: `memories.review_due_at TEXT` (added via PRAGMA table_info
--      guard in `cv_b2_b5_b6::migrate_v113`), one-time backfill from
--      `metadata.review_due_at`, and partial index `idx_memories_review_due_at`.
--      `review_due_at` is kept in sync directly by the Rust SQLite write paths
--      (never via `AFTER` triggers rewriting `memories`, which corrupt the
--      external-content FTS5 index `memories_fts` per `#9273` / `#8341`).
--   2. `#10765`: extend `memories_v112_validate_insert` / `_update` triggers to
--      admit the `raw_f32_le` tensor payload encoding alongside `raw_f16_le`..`raw_bit_packed`.
-- Postgres twin: `migrations/postgres/0069_v113_review_due_at.sql`.

UPDATE memories
SET review_due_at = trim(json_extract(metadata, '$.review_due_at'))
WHERE review_due_at IS NULL
  AND json_valid(metadata)
  AND json_type(metadata, '$.review_due_at') = 'text'
  AND length(trim(json_extract(metadata, '$.review_due_at'))) > 0;

CREATE INDEX IF NOT EXISTS idx_memories_review_due_at
    ON memories(review_due_at)
    WHERE review_due_at IS NOT NULL;

-- Drop any legacy self-updating v113 triggers (`#9273` / `#8341`: no trigger on
-- `memories` may `UPDATE memories`, or FTS5 `memories_fts` desyncs with code 267).
DROP TRIGGER IF EXISTS memories_review_due_at_sync_insert_v113;
DROP TRIGGER IF EXISTS memories_review_due_at_sync_update_v113;

-- Extend v112 payload_encoding validation triggers to admit `raw_f32_le`.
DROP TRIGGER IF EXISTS memories_v112_validate_insert;
CREATE TRIGGER memories_v112_validate_insert
BEFORE INSERT ON memories
FOR EACH ROW
WHEN NEW.payload_encoding NOT IN (
        'utf8_text', 'typed_json', 'structured_cbor', 'binary_blob',
        'arrow_ipc', 'flatbuf_tensor', 'raw_f32_le', 'raw_f16_le', 'raw_bf16_le',
        'raw_f8_e4m3', 'raw_i8_quant', 'raw_bit_packed'
     )
  OR NEW.sovereign_class NOT IN ('public', 'internal', 'confidential', 'restricted')
  OR (NEW.verifier_kind IS NOT NULL AND NEW.verifier_kind NOT IN (1, 2, 3, 4))
  OR (NEW.payload_blake3_digest IS NOT NULL AND length(NEW.payload_blake3_digest) <> 32)
BEGIN
    SELECT RAISE(ABORT, 'v112 memories validation failed (payload_encoding/sovereign_class/verifier_kind/digest)');
END;

DROP TRIGGER IF EXISTS memories_v112_validate_update;
CREATE TRIGGER memories_v112_validate_update
BEFORE UPDATE OF payload_encoding, sovereign_class, verifier_kind, payload_blake3_digest ON memories
FOR EACH ROW
WHEN NEW.payload_encoding NOT IN (
        'utf8_text', 'typed_json', 'structured_cbor', 'binary_blob',
        'arrow_ipc', 'flatbuf_tensor', 'raw_f32_le', 'raw_f16_le', 'raw_bf16_le',
        'raw_f8_e4m3', 'raw_i8_quant', 'raw_bit_packed'
     )
  OR NEW.sovereign_class NOT IN ('public', 'internal', 'confidential', 'restricted')
  OR (NEW.verifier_kind IS NOT NULL AND NEW.verifier_kind NOT IN (1, 2, 3, 4))
  OR (NEW.payload_blake3_digest IS NOT NULL AND length(NEW.payload_blake3_digest) <> 32)
BEGIN
    SELECT RAISE(ABORT, 'v112 memories validation failed (payload_encoding/sovereign_class/verifier_kind/digest)');
END;

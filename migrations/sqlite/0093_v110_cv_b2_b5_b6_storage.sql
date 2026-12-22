-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v110 (#10765, #10806, CV-B2/CV-B5/CV-B6):
-- Additive, idempotent storage schema for:
--   1. CV-B2 Option B: keep `memories.content TEXT NOT NULL DEFAULT ''` intact,
--      add metadata columns (`payload_encoding`, `payload_blake3_digest`,
--      `sovereign_class`, `verifier_kind`, `verifier_model_family`) via
--      PRAGMA table_info guards in `cv_b2_b5_b6::migrate_v110`, plus 1:1
--      `memory_payloads` BLOB sidecar with ON DELETE CASCADE, BEFORE
--      INSERT/UPDATE validation triggers, and orphan-sidecar protection on
--      `memories.payload_encoding` -> `utf8_text`.
--   2. CV-B5 Option A: append-only `sovereign_clearance_grants` +
--      single-use `sovereign_clearance_consumptions` ledger + BEFORE UPDATE OF
--      `sovereign_class` monotonic lattice trigger refusing silent or replayed
--      classification downgrades.
--   3. CV-B6 Option A: additive `skills` rollback/protection columns
--      (`rollback_of`, `operator_signed`, `quarantined_until`) + append-only
--      `skill_outcomes` evidence table (`ON DELETE RESTRICT`, fixed-point
--      `score_delta_fixed`, closed `verifier_kind` 1..=4).
-- Postgres twin: `migrations/postgres/0066_v110_cv_b2_b5_b6_storage.sql`.

CREATE TABLE IF NOT EXISTS memory_payloads (
    memory_id     TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
    payload_bytes BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS sovereign_clearance_grants (
    id             TEXT PRIMARY KEY,
    memory_id      TEXT NOT NULL,
    target_class   TEXT NOT NULL CHECK (target_class IN ('public', 'internal', 'confidential', 'restricted')),
    op1_pubkey     BLOB NOT NULL CHECK (length(op1_pubkey) > 0),
    op2_pubkey     BLOB NOT NULL CHECK (length(op2_pubkey) > 0),
    audit_event_id TEXT NOT NULL CHECK (length(trim(audit_event_id)) > 0),
    created_at     TEXT NOT NULL,
    CHECK (op1_pubkey <> op2_pubkey)
);

CREATE INDEX IF NOT EXISTS idx_sovereign_clearance_grants_mem_class
    ON sovereign_clearance_grants(memory_id, target_class);

DROP TRIGGER IF EXISTS sovereign_clearance_grants_no_update_v110;
CREATE TRIGGER sovereign_clearance_grants_no_update_v110
BEFORE UPDATE ON sovereign_clearance_grants
BEGIN
    SELECT RAISE(ABORT, 'sovereign_clearance_grants is append-only');
END;

DROP TRIGGER IF EXISTS sovereign_clearance_grants_no_delete_v110;
CREATE TRIGGER sovereign_clearance_grants_no_delete_v110
BEFORE DELETE ON sovereign_clearance_grants
BEGIN
    SELECT RAISE(ABORT, 'sovereign_clearance_grants is append-only');
END;

-- Single-use consumption ledger preventing replay of a clearance grant.
CREATE TABLE IF NOT EXISTS sovereign_clearance_consumptions (
    grant_id     TEXT PRIMARY KEY REFERENCES sovereign_clearance_grants(id),
    memory_id    TEXT NOT NULL,
    target_class TEXT NOT NULL CHECK (target_class IN ('public', 'internal', 'confidential', 'restricted')),
    consumed_at  TEXT NOT NULL
);

DROP TRIGGER IF EXISTS sovereign_clearance_consumptions_no_update_v110;
CREATE TRIGGER sovereign_clearance_consumptions_no_update_v110
BEFORE UPDATE ON sovereign_clearance_consumptions
BEGIN
    SELECT RAISE(ABORT, 'sovereign_clearance_consumptions is append-only');
END;

DROP TRIGGER IF EXISTS sovereign_clearance_consumptions_no_delete_v110;
CREATE TRIGGER sovereign_clearance_consumptions_no_delete_v110
BEFORE DELETE ON sovereign_clearance_consumptions
BEGIN
    SELECT RAISE(ABORT, 'sovereign_clearance_consumptions is append-only');
END;

-- CV-B2: validate additive metadata columns on INSERT.
DROP TRIGGER IF EXISTS memories_v110_validate_insert;
CREATE TRIGGER memories_v110_validate_insert
BEFORE INSERT ON memories
FOR EACH ROW
WHEN NEW.payload_encoding NOT IN (
        'utf8_text', 'typed_json', 'structured_cbor', 'binary_blob',
        'arrow_ipc', 'flatbuf_tensor', 'raw_f16_le', 'raw_bf16_le',
        'raw_f8_e4m3', 'raw_i8_quant', 'raw_bit_packed'
     )
  OR NEW.sovereign_class NOT IN ('public', 'internal', 'confidential', 'restricted')
  OR (NEW.verifier_kind IS NOT NULL AND NEW.verifier_kind NOT IN (1, 2, 3, 4))
  OR (NEW.payload_blake3_digest IS NOT NULL AND length(NEW.payload_blake3_digest) <> 32)
BEGIN
    SELECT RAISE(ABORT, 'v110 memories validation failed (payload_encoding/sovereign_class/verifier_kind/digest)');
END;

-- CV-B2: validate additive metadata columns on UPDATE.
DROP TRIGGER IF EXISTS memories_v110_validate_update;
CREATE TRIGGER memories_v110_validate_update
BEFORE UPDATE OF payload_encoding, sovereign_class, verifier_kind, payload_blake3_digest ON memories
FOR EACH ROW
WHEN NEW.payload_encoding NOT IN (
        'utf8_text', 'typed_json', 'structured_cbor', 'binary_blob',
        'arrow_ipc', 'flatbuf_tensor', 'raw_f16_le', 'raw_bf16_le',
        'raw_f8_e4m3', 'raw_i8_quant', 'raw_bit_packed'
     )
  OR NEW.sovereign_class NOT IN ('public', 'internal', 'confidential', 'restricted')
  OR (NEW.verifier_kind IS NOT NULL AND NEW.verifier_kind NOT IN (1, 2, 3, 4))
  OR (NEW.payload_blake3_digest IS NOT NULL AND length(NEW.payload_blake3_digest) <> 32)
BEGIN
    SELECT RAISE(ABORT, 'v110 memories validation failed (payload_encoding/sovereign_class/verifier_kind/digest)');
END;

-- CV-B2: refuse switching `payload_encoding` to `utf8_text` while a sidecar row exists.
DROP TRIGGER IF EXISTS memories_payload_encoding_no_sidecar_orphan_v110;
CREATE TRIGGER memories_payload_encoding_no_sidecar_orphan_v110
BEFORE UPDATE OF payload_encoding ON memories
FOR EACH ROW
WHEN NEW.payload_encoding = 'utf8_text'
  AND EXISTS (
      SELECT 1 FROM memory_payloads p WHERE p.memory_id = NEW.id
  )
BEGIN
    SELECT RAISE(ABORT, 'cannot change payload_encoding to utf8_text while memory_payloads sidecar exists');
END;

-- CV-B2: refuse attaching a binary sidecar row to a `utf8_text` memory.
DROP TRIGGER IF EXISTS memory_payloads_v110_validate_insert;
CREATE TRIGGER memory_payloads_v110_validate_insert
BEFORE INSERT ON memory_payloads
FOR EACH ROW
WHEN EXISTS (
    SELECT 1 FROM memories
    WHERE id = NEW.memory_id AND payload_encoding = 'utf8_text'
)
BEGIN
    SELECT RAISE(ABORT, 'memory_payloads sidecar forbidden for utf8_text payload_encoding');
END;

DROP TRIGGER IF EXISTS memory_payloads_v110_validate_update;
CREATE TRIGGER memory_payloads_v110_validate_update
BEFORE UPDATE ON memory_payloads
FOR EACH ROW
WHEN EXISTS (
    SELECT 1 FROM memories
    WHERE id = NEW.memory_id AND payload_encoding = 'utf8_text'
)
BEGIN
    SELECT RAISE(ABORT, 'memory_payloads sidecar forbidden for utf8_text payload_encoding');
END;

-- CV-B5: refuse silent or replayed `sovereign_class` downgrade without an
-- unconsumed dual-operator clearance grant with a non-empty `audit_event_id`.
DROP TRIGGER IF EXISTS memories_sovereign_class_monotonic_v110;
CREATE TRIGGER memories_sovereign_class_monotonic_v110
BEFORE UPDATE OF sovereign_class ON memories
FOR EACH ROW
WHEN (
    CASE NEW.sovereign_class
        WHEN 'public' THEN 0
        WHEN 'internal' THEN 1
        WHEN 'confidential' THEN 2
        WHEN 'restricted' THEN 3
        ELSE -1
    END
) < (
    CASE OLD.sovereign_class
        WHEN 'public' THEN 0
        WHEN 'internal' THEN 1
        WHEN 'confidential' THEN 2
        WHEN 'restricted' THEN 3
        ELSE 3
    END
)
AND NOT EXISTS (
    SELECT 1 FROM sovereign_clearance_grants g
    WHERE g.memory_id = NEW.id
      AND g.target_class = NEW.sovereign_class
      AND g.op1_pubkey <> g.op2_pubkey
      AND length(g.audit_event_id) > 0
      AND NOT EXISTS (
          SELECT 1 FROM sovereign_clearance_consumptions c
          WHERE c.grant_id = g.id
      )
)
BEGIN
    SELECT RAISE(ABORT, 'sovereign_class downgrade refused without dual-operator clearance grant');
END;

-- CV-B5: consume the oldest matching clearance grant atomically on downgrade.
DROP TRIGGER IF EXISTS memories_sovereign_class_consume_grant_v110;
CREATE TRIGGER memories_sovereign_class_consume_grant_v110
AFTER UPDATE OF sovereign_class ON memories
FOR EACH ROW
WHEN (
    CASE NEW.sovereign_class
        WHEN 'public' THEN 0
        WHEN 'internal' THEN 1
        WHEN 'confidential' THEN 2
        WHEN 'restricted' THEN 3
        ELSE -1
    END
) < (
    CASE OLD.sovereign_class
        WHEN 'public' THEN 0
        WHEN 'internal' THEN 1
        WHEN 'confidential' THEN 2
        WHEN 'restricted' THEN 3
        ELSE 3
    END
)
BEGIN
    INSERT INTO sovereign_clearance_consumptions (grant_id, memory_id, target_class, consumed_at)
    SELECT g.id, NEW.id, NEW.sovereign_class, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
    FROM sovereign_clearance_grants g
    WHERE g.memory_id = NEW.id
      AND g.target_class = NEW.sovereign_class
      AND g.op1_pubkey <> g.op2_pubkey
      AND length(g.audit_event_id) > 0
      AND NOT EXISTS (
          SELECT 1 FROM sovereign_clearance_consumptions c
          WHERE c.grant_id = g.id
      )
    ORDER BY g.created_at ASC, g.id ASC
    LIMIT 1;
END;

-- CV-B6: append-only `skill_outcomes` evidence table (D7 fixed-point i64).
CREATE TABLE IF NOT EXISTS skill_outcomes (
    id                TEXT PRIMARY KEY,
    skill_id          TEXT NOT NULL REFERENCES skills(id) ON DELETE RESTRICT,
    skill_version     INTEGER NOT NULL,
    verifier_kind     INTEGER NOT NULL CHECK (verifier_kind IN (1, 2, 3, 4)),
    pass              INTEGER NOT NULL CHECK (pass IN (0, 1)),
    metric_ref        TEXT NOT NULL,
    score_delta_fixed INTEGER NOT NULL,
    model_family      TEXT,
    family_attested   INTEGER NOT NULL DEFAULT 0 CHECK (family_attested IN (0, 1)),
    verifier_pubkey   BLOB NOT NULL CHECK (length(verifier_pubkey) > 0),
    model_generation  TEXT NOT NULL DEFAULT '',
    suite_tag         INTEGER NOT NULL DEFAULT 0,
    signature         BLOB,
    created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_skill_outcomes_skill_id
    ON skill_outcomes(skill_id);

DROP TRIGGER IF EXISTS skill_outcomes_no_update_v110;
CREATE TRIGGER skill_outcomes_no_update_v110
BEFORE UPDATE ON skill_outcomes
BEGIN
    SELECT RAISE(ABORT, 'skill_outcomes is append-only');
END;

DROP TRIGGER IF EXISTS skill_outcomes_no_delete_v110;
CREATE TRIGGER skill_outcomes_no_delete_v110
BEFORE DELETE ON skill_outcomes
BEGIN
    SELECT RAISE(ABORT, 'skill_outcomes is append-only');
END;

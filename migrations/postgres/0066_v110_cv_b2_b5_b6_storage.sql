-- Copyright 2026 AlphaOne LLC
-- SPDX-License-Identifier: Apache-2.0
-- v110 (#10765, #10806, CV-B2/CV-B5/CV-B6):
-- PostgreSQL parity twin of `migrations/sqlite/0093_v110_cv_b2_b5_b6_storage.sql`.
-- Strictly additive & idempotent: keeps `memories.content TEXT NOT NULL DEFAULT ''`
-- intact (zero ACCESS EXCLUSIVE `tsv` rewrite).

ALTER TABLE memories ADD COLUMN IF NOT EXISTS payload_encoding TEXT NOT NULL DEFAULT 'utf8_text';
ALTER TABLE memories ADD COLUMN IF NOT EXISTS payload_blake3_digest BYTEA;
ALTER TABLE memories ADD COLUMN IF NOT EXISTS sovereign_class TEXT NOT NULL DEFAULT 'restricted';
ALTER TABLE memories ADD COLUMN IF NOT EXISTS verifier_kind SMALLINT;
ALTER TABLE memories ADD COLUMN IF NOT EXISTS verifier_model_family TEXT;

CREATE TABLE IF NOT EXISTS memory_payloads (
    memory_id     TEXT PRIMARY KEY REFERENCES memories(id) ON DELETE CASCADE,
    payload_bytes BYTEA NOT NULL
);

CREATE TABLE IF NOT EXISTS sovereign_clearance_grants (
    id             TEXT PRIMARY KEY,
    memory_id      TEXT NOT NULL,
    target_class   TEXT NOT NULL CHECK (target_class IN ('public', 'internal', 'confidential', 'restricted')),
    op1_pubkey     BYTEA NOT NULL CHECK (octet_length(op1_pubkey) > 0),
    op2_pubkey     BYTEA NOT NULL CHECK (octet_length(op2_pubkey) > 0),
    audit_event_id TEXT NOT NULL CHECK (length(trim(audit_event_id)) > 0),
    created_at     TEXT NOT NULL,
    CHECK (op1_pubkey <> op2_pubkey)
);

CREATE INDEX IF NOT EXISTS idx_sovereign_clearance_grants_mem_class
    ON sovereign_clearance_grants(memory_id, target_class);

CREATE OR REPLACE FUNCTION sovereign_clearance_grants_append_only_v110() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'sovereign_clearance_grants is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS sovereign_clearance_grants_no_update_v110 ON sovereign_clearance_grants;
CREATE TRIGGER sovereign_clearance_grants_no_update_v110
BEFORE UPDATE ON sovereign_clearance_grants
FOR EACH ROW EXECUTE FUNCTION sovereign_clearance_grants_append_only_v110();

DROP TRIGGER IF EXISTS sovereign_clearance_grants_no_delete_v110 ON sovereign_clearance_grants;
CREATE TRIGGER sovereign_clearance_grants_no_delete_v110
BEFORE DELETE ON sovereign_clearance_grants
FOR EACH ROW EXECUTE FUNCTION sovereign_clearance_grants_append_only_v110();

-- Single-use consumption ledger preventing replay of a clearance grant.
CREATE TABLE IF NOT EXISTS sovereign_clearance_consumptions (
    grant_id     TEXT PRIMARY KEY REFERENCES sovereign_clearance_grants(id),
    memory_id    TEXT NOT NULL,
    target_class TEXT NOT NULL CHECK (target_class IN ('public', 'internal', 'confidential', 'restricted')),
    consumed_at  TEXT NOT NULL
);

CREATE OR REPLACE FUNCTION sovereign_clearance_consumptions_append_only_v110() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'sovereign_clearance_consumptions is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS sovereign_clearance_consumptions_no_update_v110 ON sovereign_clearance_consumptions;
CREATE TRIGGER sovereign_clearance_consumptions_no_update_v110
BEFORE UPDATE ON sovereign_clearance_consumptions
FOR EACH ROW EXECUTE FUNCTION sovereign_clearance_consumptions_append_only_v110();

DROP TRIGGER IF EXISTS sovereign_clearance_consumptions_no_delete_v110 ON sovereign_clearance_consumptions;
CREATE TRIGGER sovereign_clearance_consumptions_no_delete_v110
BEFORE DELETE ON sovereign_clearance_consumptions
FOR EACH ROW EXECUTE FUNCTION sovereign_clearance_consumptions_append_only_v110();

-- CV-B2: validate additive metadata columns on INSERT/UPDATE.
CREATE OR REPLACE FUNCTION memories_v110_validate() RETURNS trigger AS $$
BEGIN
    IF NEW.payload_encoding NOT IN (
        'utf8_text', 'typed_json', 'structured_cbor', 'binary_blob',
        'arrow_ipc', 'flatbuf_tensor', 'raw_f16_le', 'raw_bf16_le',
        'raw_f8_e4m3', 'raw_i8_quant', 'raw_bit_packed'
    ) THEN
        RAISE EXCEPTION 'v110 memories validation failed: unknown payload_encoding %', NEW.payload_encoding;
    END IF;
    IF NEW.sovereign_class NOT IN ('public', 'internal', 'confidential', 'restricted') THEN
        RAISE EXCEPTION 'v110 memories validation failed: unknown sovereign_class %', NEW.sovereign_class;
    END IF;
    IF NEW.verifier_kind IS NOT NULL AND NEW.verifier_kind NOT IN (1, 2, 3, 4) THEN
        RAISE EXCEPTION 'v110 memories validation failed: unknown verifier_kind %', NEW.verifier_kind;
    END IF;
    IF NEW.payload_blake3_digest IS NOT NULL AND octet_length(NEW.payload_blake3_digest) <> 32 THEN
        RAISE EXCEPTION 'v110 memories validation failed: payload_blake3_digest must be 32 bytes';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS memories_v110_validate_insert ON memories;
CREATE TRIGGER memories_v110_validate_insert
BEFORE INSERT ON memories
FOR EACH ROW EXECUTE FUNCTION memories_v110_validate();

DROP TRIGGER IF EXISTS memories_v110_validate_update ON memories;
CREATE TRIGGER memories_v110_validate_update
BEFORE UPDATE OF payload_encoding, sovereign_class, verifier_kind, payload_blake3_digest ON memories
FOR EACH ROW EXECUTE FUNCTION memories_v110_validate();

-- CV-B2: refuse switching `payload_encoding` to `utf8_text` while a sidecar row exists.
CREATE OR REPLACE FUNCTION memories_payload_encoding_no_sidecar_orphan_v110_fn() RETURNS trigger AS $$
BEGIN
    IF NEW.payload_encoding = 'utf8_text' AND EXISTS (
        SELECT 1 FROM memory_payloads p WHERE p.memory_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'cannot change payload_encoding to utf8_text while memory_payloads sidecar exists';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS memories_payload_encoding_no_sidecar_orphan_v110 ON memories;
CREATE TRIGGER memories_payload_encoding_no_sidecar_orphan_v110
BEFORE UPDATE OF payload_encoding ON memories
FOR EACH ROW EXECUTE FUNCTION memories_payload_encoding_no_sidecar_orphan_v110_fn();

-- CV-B2: refuse attaching a binary sidecar row to a `utf8_text` memory.
CREATE OR REPLACE FUNCTION memory_payloads_v110_validate() RETURNS trigger AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM memories
        WHERE id = NEW.memory_id AND payload_encoding = 'utf8_text'
    ) THEN
        RAISE EXCEPTION 'memory_payloads sidecar forbidden for utf8_text payload_encoding';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS memory_payloads_v110_validate_insert ON memory_payloads;
CREATE TRIGGER memory_payloads_v110_validate_insert
BEFORE INSERT ON memory_payloads
FOR EACH ROW EXECUTE FUNCTION memory_payloads_v110_validate();

DROP TRIGGER IF EXISTS memory_payloads_v110_validate_update ON memory_payloads;
CREATE TRIGGER memory_payloads_v110_validate_update
BEFORE UPDATE ON memory_payloads
FOR EACH ROW EXECUTE FUNCTION memory_payloads_v110_validate();

-- CV-B5: refuse silent or replayed `sovereign_class` downgrade without an
-- unconsumed dual-operator clearance grant with a non-empty `audit_event_id`.
CREATE OR REPLACE FUNCTION memories_sovereign_class_monotonic_v110_fn() RETURNS trigger AS $$
DECLARE
    old_rank INT;
    new_rank INT;
BEGIN
    old_rank := CASE OLD.sovereign_class
        WHEN 'public' THEN 0
        WHEN 'internal' THEN 1
        WHEN 'confidential' THEN 2
        WHEN 'restricted' THEN 3
        ELSE 3
    END;
    new_rank := CASE NEW.sovereign_class
        WHEN 'public' THEN 0
        WHEN 'internal' THEN 1
        WHEN 'confidential' THEN 2
        WHEN 'restricted' THEN 3
        ELSE -1
    END;
    IF new_rank < old_rank AND NOT EXISTS (
        SELECT 1 FROM sovereign_clearance_grants g
        WHERE g.memory_id = NEW.id
          AND g.target_class = NEW.sovereign_class
          AND g.op1_pubkey <> g.op2_pubkey
          AND length(g.audit_event_id) > 0
          AND NOT EXISTS (
              SELECT 1 FROM sovereign_clearance_consumptions c
              WHERE c.grant_id = g.id
          )
    ) THEN
        RAISE EXCEPTION 'sovereign_class downgrade refused without dual-operator clearance grant';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS memories_sovereign_class_monotonic_v110 ON memories;
CREATE TRIGGER memories_sovereign_class_monotonic_v110
BEFORE UPDATE OF sovereign_class ON memories
FOR EACH ROW EXECUTE FUNCTION memories_sovereign_class_monotonic_v110_fn();

-- CV-B5: consume the oldest matching clearance grant atomically on downgrade.
CREATE OR REPLACE FUNCTION memories_sovereign_class_consume_grant_v110_fn() RETURNS trigger AS $$
DECLARE
    old_rank INT;
    new_rank INT;
BEGIN
    old_rank := CASE OLD.sovereign_class
        WHEN 'public' THEN 0
        WHEN 'internal' THEN 1
        WHEN 'confidential' THEN 2
        WHEN 'restricted' THEN 3
        ELSE 3
    END;
    new_rank := CASE NEW.sovereign_class
        WHEN 'public' THEN 0
        WHEN 'internal' THEN 1
        WHEN 'confidential' THEN 2
        WHEN 'restricted' THEN 3
        ELSE -1
    END;
    IF new_rank < old_rank THEN
        INSERT INTO sovereign_clearance_consumptions (grant_id, memory_id, target_class, consumed_at)
        SELECT g.id, NEW.id, NEW.sovereign_class, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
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
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS memories_sovereign_class_consume_grant_v110 ON memories;
CREATE TRIGGER memories_sovereign_class_consume_grant_v110
AFTER UPDATE OF sovereign_class ON memories
FOR EACH ROW EXECUTE FUNCTION memories_sovereign_class_consume_grant_v110_fn();

-- CV-B6: parity `skills` (incl. v82 retire columns) + `skill_resources` + append-only `skill_outcomes`.
CREATE TABLE IF NOT EXISTS skills (
    id                TEXT PRIMARY KEY,
    namespace         TEXT NOT NULL,
    name              TEXT NOT NULL,
    description       TEXT NOT NULL,
    license           TEXT,
    compatibility     TEXT,
    allowed_tools     TEXT,
    metadata          TEXT NOT NULL DEFAULT '{}',
    body_blob         BYTEA NOT NULL,
    digest            BYTEA NOT NULL,
    signature         BYTEA,
    signing_agent     TEXT,
    created_at        BIGINT NOT NULL,
    superseded_by     TEXT REFERENCES skills(id),
    rollback_of       TEXT REFERENCES skills(id),
    operator_signed   SMALLINT NOT NULL DEFAULT 0 CHECK (operator_signed IN (0, 1)),
    quarantined_until BIGINT,
    retired_at        BIGINT,
    retired_by        TEXT,
    retire_reason     TEXT
);

ALTER TABLE skills ADD COLUMN IF NOT EXISTS retired_at BIGINT;
ALTER TABLE skills ADD COLUMN IF NOT EXISTS retired_by TEXT;
ALTER TABLE skills ADD COLUMN IF NOT EXISTS retire_reason TEXT;

CREATE INDEX IF NOT EXISTS skills_namespace_name
    ON skills(namespace, name);

CREATE INDEX IF NOT EXISTS skills_supersedes
    ON skills(superseded_by);

CREATE TABLE IF NOT EXISTS skill_resources (
    skill_id      TEXT NOT NULL REFERENCES skills(id) ON DELETE CASCADE,
    resource_path TEXT NOT NULL,
    resource_kind TEXT NOT NULL,
    content_blob  BYTEA,
    digest        BYTEA,
    signature     BYTEA,
    PRIMARY KEY (skill_id, resource_path)
);

CREATE TABLE IF NOT EXISTS skill_outcomes (
    id                TEXT PRIMARY KEY,
    skill_id          TEXT NOT NULL REFERENCES skills(id) ON DELETE RESTRICT,
    skill_version     BIGINT NOT NULL,
    verifier_kind     SMALLINT NOT NULL CHECK (verifier_kind IN (1, 2, 3, 4)),
    pass              SMALLINT NOT NULL CHECK (pass IN (0, 1)),
    metric_ref        TEXT NOT NULL,
    score_delta_fixed BIGINT NOT NULL,
    model_family      TEXT,
    family_attested   SMALLINT NOT NULL DEFAULT 0 CHECK (family_attested IN (0, 1)),
    verifier_pubkey   BYTEA NOT NULL CHECK (octet_length(verifier_pubkey) > 0),
    model_generation  TEXT NOT NULL DEFAULT '',
    suite_tag         BIGINT NOT NULL DEFAULT 0,
    signature         BYTEA,
    created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_skill_outcomes_skill_id
    ON skill_outcomes(skill_id);

CREATE OR REPLACE FUNCTION skill_outcomes_append_only_v110() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'skill_outcomes is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS skill_outcomes_no_update_v110 ON skill_outcomes;
CREATE TRIGGER skill_outcomes_no_update_v110
BEFORE UPDATE ON skill_outcomes
FOR EACH ROW EXECUTE FUNCTION skill_outcomes_append_only_v110();

DROP TRIGGER IF EXISTS skill_outcomes_no_delete_v110 ON skill_outcomes;
CREATE TRIGGER skill_outcomes_no_delete_v110
BEFORE DELETE ON skill_outcomes
FOR EACH ROW EXECUTE FUNCTION skill_outcomes_append_only_v110();

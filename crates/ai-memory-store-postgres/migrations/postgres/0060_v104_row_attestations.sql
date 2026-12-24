-- v103 (#10040, 3-agent vote (71472661) V1-10040): the additive
-- `row_attestations` side table, column-for-column parity with the SQLite
-- 0087 migration. No existing table or row is altered.
CREATE TABLE IF NOT EXISTS row_attestations (
    id BIGSERIAL PRIMARY KEY,
    table_name TEXT NOT NULL,
    row_key BYTEA NOT NULL,
    seq BIGINT NOT NULL,
    op TEXT NOT NULL,
    row_digest BYTEA,
    prior_digest BYTEA NOT NULL,
    agent_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    attested_at TEXT NOT NULL,
    format_version BIGINT NOT NULL,
    covered_columns TEXT NOT NULL,
    store_id TEXT NOT NULL,
    table_seq BIGINT NOT NULL,
    table_acc BYTEA NOT NULL,
    signature BYTEA,
    attestation_digest BYTEA NOT NULL,
    UNIQUE (table_name, row_key, seq)
);
CREATE INDEX IF NOT EXISTS idx_row_attestations_table_seq
    ON row_attestations (table_name, table_seq);
-- PR 10083 L-3: the Supersede tombstone prune and the cutover probes filter
-- on `op` (and `op` plus `table_name`); `op` leads so both are searches.
-- Parity with the sqlite 0087 twin.
CREATE INDEX IF NOT EXISTS idx_row_attestations_op_table
    ON row_attestations (op, table_name);

-- S3-P0-4 (#10830): fail-closed PostgreSQL write-guard trigger function.
-- No-op on an unarmed database (no signed cutover watermark); once armed,
-- refuses any direct SQL mutation that bypassed the Rust attestation funnel
-- (where `ai_memory.row_attest_armed` is unset).
CREATE OR REPLACE FUNCTION ai_memory_row_attest_guard_pg() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL) THEN
        IF COALESCE(current_setting('ai_memory.row_attest_armed', true), '') <> '1' THEN
            RAISE EXCEPTION 'row attestation refused: unattested direct write on armed PostgreSQL table % (S3-P0-4)', TG_TABLE_NAME
                USING ERRCODE = 'P0001';
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

-- S3-P0-4 (#10830): self-table write-guard trigger function on row_attestations.
-- Unconditionally blocks TRUNCATE and mutation/deletion of signed cutover
-- watermarks, and blocks unattested direct writes once the store is armed.
CREATE OR REPLACE FUNCTION ai_memory_row_attest_self_guard_pg() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        IF EXISTS (SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL) THEN
            RAISE EXCEPTION 'row attestation refused: TRUNCATE on row_attestations is forbidden (S3-P0-4)'
                USING ERRCODE = 'P0001';
        END IF;
        RETURN NULL;
    END IF;
    IF TG_OP IN ('UPDATE', 'DELETE') AND OLD.op = 'cutover' AND OLD.signature IS NOT NULL THEN
        RAISE EXCEPTION 'row attestation refused: signed cutover watermark cannot be mutated or deleted (S3-P0-4)'
            USING ERRCODE = 'P0001';
    END IF;
    IF EXISTS (SELECT 1 FROM row_attestations WHERE op = 'cutover' AND signature IS NOT NULL) THEN
        IF COALESCE(current_setting('ai_memory.row_attest_armed', true), '') <> '1' THEN
            RAISE EXCEPTION 'row attestation refused: unattested direct write on row_attestations (S3-P0-4)'
                USING ERRCODE = 'P0001';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

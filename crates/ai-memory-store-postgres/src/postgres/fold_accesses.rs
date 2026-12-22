// Copyright 2026 AlphaOne LLC
// SPDX-License-Identifier: Apache-2.0

//! #10646 G-06 (#3930) — PostgreSQL `fold_recall_accesses` SQL statement
//! (per-DISTINCT-reader trust weighting + single-agent TTL floor-extension cap).
//! Extracted from `src/store/postgres.rs` to stay well under `qual_10_module_size_ceiling`.

pub(super) const FOLD_RECALL_ACCESSES_PG_SQL: &str = "WITH batch AS (
    SELECT memory_id
      FROM recall_observations
     WHERE NOT folded
     GROUP BY memory_id
     ORDER BY memory_id
     LIMIT $1
),
prior_readers AS (
    SELECT DISTINCT ro.memory_id, ro.agent_id
      FROM recall_observations ro
      JOIN batch b ON b.memory_id = ro.memory_id
     WHERE ro.folded
       AND ro.agent_id IS NOT NULL
       AND BTRIM(ro.agent_id) <> ''
       AND LOWER(BTRIM(ro.agent_id)) <> 'anonymous'
       AND LOWER(BTRIM(ro.agent_id)) NOT LIKE 'anonymous:%'
),
marked AS (
    UPDATE recall_observations ro
       SET folded = TRUE
      FROM batch b
     WHERE ro.memory_id = b.memory_id AND NOT ro.folded
    RETURNING ro.memory_id, ro.agent_id, ro.observed_at
),
agg AS (
    SELECT m.memory_id,
           COUNT(DISTINCT CASE
               WHEN m.agent_id IS NOT NULL
                    AND BTRIM(m.agent_id) <> ''
                    AND LOWER(BTRIM(m.agent_id)) <> 'anonymous'
                    AND LOWER(BTRIM(m.agent_id)) NOT LIKE 'anonymous:%'
                    AND NOT EXISTS (
                        SELECT 1 FROM prior_readers pr
                         WHERE pr.memory_id = m.memory_id
                           AND pr.agent_id = m.agent_id
                    )
               THEN m.agent_id
           END) AS new_distinct_readers,
           COUNT(DISTINCT CASE
               WHEN m.agent_id IS NOT NULL
                    AND BTRIM(m.agent_id) <> ''
                    AND LOWER(BTRIM(m.agent_id)) <> 'anonymous'
                    AND LOWER(BTRIM(m.agent_id)) NOT LIKE 'anonymous:%'
               THEN m.agent_id
           END) AS batch_attributed_readers,
           (SELECT COUNT(DISTINCT pr.agent_id)
              FROM prior_readers pr
             WHERE pr.memory_id = m.memory_id) AS prior_distinct_readers,
           MAX(m.observed_at) AS t_max
      FROM marked m
     GROUP BY m.memory_id
)
UPDATE memories m SET
    access_count = LEAST(LEAST(m.access_count, 1000000) + a.new_distinct_readers, 1000000),
    last_accessed_at = GREATEST(
        COALESCE(m.last_accessed_at, a.t_max), a.t_max),
    expires_at = CASE
        WHEN m.tier = 'long' OR a.batch_attributed_readers = 0 THEN m.expires_at
        WHEN m.tier = 'short' AND m.expires_at IS NOT NULL THEN
            GREATEST(
                m.expires_at,
                LEAST(
                    a.t_max + INTERVAL '1 hour',
                    m.created_at + CASE
                        WHEN (a.prior_distinct_readers + a.new_distinct_readers) >= 2
                            THEN INTERVAL '24 hours'
                        ELSE INTERVAL '1 hour'
                    END
                )
            )
        WHEN m.tier = 'mid' AND m.expires_at IS NOT NULL THEN
            GREATEST(
                m.expires_at,
                LEAST(
                    a.t_max + INTERVAL '1 day',
                    m.created_at + CASE
                        WHEN (a.prior_distinct_readers + a.new_distinct_readers) >= 2
                            THEN INTERVAL '14 days'
                        ELSE INTERVAL '1 day'
                    END
                )
            )
        ELSE m.expires_at
    END
 FROM agg a
 WHERE m.id = a.memory_id
RETURNING m.id";

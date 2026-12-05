# Campaign F (`#7029`) — Failure Injection & Fault-Mode Proof

Proves Data Integrity and Reliability across **14 cells** (7 SQLite + 7 PostgreSQL) under hostile conditions: disk full (`ENOSPC`), mid-batch `SIGKILL`, clock skew (`±1h`, `±1d`), mid-session backend unavailability, and corrupted on-disk state.

## Architecture

- **Private library-test hooks (`#7103`):** `AI_MEMORY_TEST_FAIL_BEFORE_SIGNED_COMMIT` (H1) and `AI_MEMORY_TEST_CLOCK_OFFSET_SECS` (H2) are compiled strictly under `#[cfg(test)]` inside the `ai-memory` library crate and remain inert in ordinary debug and release artifacts. Cells **F1e, F1f, F3a, F3b** therefore run via `cargo test --lib` (`src/failure_hook_tests/campaign_f_cells.rs`).
- **Live integration cells:** Cells **F1a–F1d, F2a–F2b, F4a–F4b, F5a–F5b** run as `#[ignore]`-gated integration tests (`tests/failure_injection_{enospc,sigkill,backend_unreachable,corruption}.rs`).
- **Orchestrator:** `scripts/test/failure_injection.py` (Python 3.9+ stdlib only) mounts bounded ext4 loop-file quota images strictly under `.local-runs/failure-injection/` (never `/tmp` or `tmpfs`), creates/drops a temporary PostgreSQL quota tablespace (`AI_MEMORY_TEST_PG_QUOTA_TABLESPACE`, H4), runs all 14 cells, and unmounts/cleans up in `finally`.

## Running All 14 Cells

```bash
export TMPDIR="$PWD/.local-runs/tmp"
mkdir -p "$TMPDIR"
export AI_MEMORY_TEST_POSTGRES_URL="<isolated-postgres-url>"
python3 -I scripts/test/failure_injection.py --report .local-runs/campaign-f-report.json
```

## Cell Map

| Cell | Backend | Test Function |
|---|---|---|
| F1a | SQLite | `tests/failure_injection_enospc.rs::f1a_store_enospc_sqlite` |
| F1b | Postgres | `tests/failure_injection_enospc.rs::f1b_store_enospc_postgres` |
| F1c | SQLite | `tests/failure_injection_enospc.rs::f1c_wal_checkpoint_enospc_sqlite` |
| F1d | Postgres | `tests/failure_injection_enospc.rs::f1d_wal_checkpoint_enospc_postgres` |
| F1e | SQLite | `src/failure_hook_tests/campaign_f_cells.rs::f1e_signed_commit_enospc_sqlite` |
| F1f | Postgres | `src/failure_hook_tests/campaign_f_cells.rs::f1f_signed_commit_enospc_postgres` |
| F2a | SQLite | `tests/failure_injection_sigkill.rs::f2a_sigkill_mid_batch_sqlite` |
| F2b | Postgres | `tests/failure_injection_sigkill.rs::f2b_sigkill_mid_batch_postgres` |
| F3a | SQLite | `src/failure_hook_tests/campaign_f_cells.rs::f3a_clock_skew_1h_1d_sqlite` |
| F3b | Postgres | `src/failure_hook_tests/campaign_f_cells.rs::f3b_clock_skew_1h_1d_postgres` |
| F4a | SQLite | `tests/failure_injection_backend_unreachable.rs::f4a_sqlite_locked_fails_closed` |
| F4b | Postgres | `tests/failure_injection_backend_unreachable.rs::f4b_postgres_drop_fails_closed` |
| F5a | SQLite | `tests/failure_injection_corruption.rs::f5a_corrupted_state_refused_sqlite` |
| F5b | Postgres | `tests/failure_injection_corruption.rs::f5b_corrupted_state_refused_postgres` |

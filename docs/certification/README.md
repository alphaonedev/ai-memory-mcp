# GA Trust-Standards Certification Sign-Off (`#9941`)

Every release tag and publish pipeline (`release.yml`, `publish-sdks.yml`, `publish-sdk-shims.yml`) enforces a **fail-closed GA sign-off gate** (`scripts/ci/check_ga_signoff.py --enforce`) before any artifact is built or published.

No CLI flag, environment variable, or PR label can bypass `--enforce`.

## The Five GA Trust Standards

1. **`std1_no_data_destruction`** — *No data destruction*: no boot, migrate, upgrade, or config path ever drops or alters stored memory without an explicit order.
2. **`std2_self_protection`** — *Self-protection*: a wrong-version binary is refused and the database stays intact.
3. **`std3_signed_writes`** — *Signed writes*: every write is signed and attributable, on every path.
4. **`std4_proven_restore`** — *Proven restore*: backup and restore pass exact round-trip tests on both SQLite and PostgreSQL backends.
5. **`std5_hardened_mode`** — *Hardened mode passes*: `ai-memory doctor --posture enterprise-federation` returns zero failing rows on a fresh process.

## Sign-Off Record Format

For each release commit `<sha>` (40-character lowercase hex), place two regular files (never symlinks) under `docs/certification/`:

- `docs/certification/signoff-<sha>.json` — strict closed-schema JSON record
- `docs/certification/signoff-<sha>.json.sig` — detached OpenSSH signature produced with:

```bash
ssh-keygen -Y sign -f <private-key> -n ai-memory-ga-signoff-v1 docs/certification/signoff-<sha>.json
```

### Required JSON Schema (`schema_version = 1`)

Unknown/extra fields at top level or inside any standard object are **rejected fail-closed**:

```json
{
  "schema_version": 1,
  "release_sha": "<40-char lowercase hex commit sha>",
  "signer_principal": "<principal enrolled in docs/certification/allowed_signers>",
  "signed_at": "2026-12-03T00:00:00Z",
  "standards": {
    "std1_no_data_destruction": {
      "status": "PASS",
      "tests": ["tests/backup_never_migrates_4207.rs"],
      "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/123456789"
    },
    "std2_self_protection": {
      "status": "PASS",
      "tests": ["tests/cross_build_db_compat_8677.rs", "tests/postgres_schema_downgrade_guard_2445.rs"],
      "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/123456789"
    },
    "std3_signed_writes": {
      "status": "PASS",
      "tests": ["tests/version_vector_parity_9949.rs"],
      "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/123456789"
    },
    "std4_proven_restore": {
      "status": "PASS",
      "tests": ["tests/restore_fidelity_9944.rs", "tests/restore_fidelity_9944_pg.rs"],
      "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/123456789"
    },
    "std5_hardened_mode": {
      "status": "PASS",
      "tests": ["tests/doctor_posture_exit_code_3003.rs", "tests/posture_pg_data_tier_9921.rs"],
      "ci_run": "https://github.com/alphaonedev/ai-memory-mcp/actions/runs/123456789",
      "doctor_output": "enterprise-federation: 25/25 PASS (0 FAIL)"
    }
  }
}
```

## Live Phase 1 Verification Status (`#10681` + `#10684`, `9f6e509929e2`)

All five GA Trust Standards passed live in Phase 1 Stage 3 (`#10684` CLOSED at `release/v1.0.0 @ 9f6e509929e2`) across heterogeneous `Linux x86_64` ↔ `macOS arm64` hardware running native PostgreSQL `19.0` + Apache AGE `1.7.0` + pgvector `0.8.7` (`sslmode=verify-full`), `asi-hard`, bidirectional mTLS + cert-to-agent binding + peer pins, 4-role separation, and Batman-Active Mode Forms 1–7 (`25/25` posture PASS on both nodes, `106/106` MCP tools PASS, `69/69` cluster + `12/12` MCP/sync PASS, 4 real bugs caught & fixed in `#10682`, `#10683`, `#10685`), culminating in formal **AI NHI Existence-Bet Certification (`CERTIFIED YES — 100%`)**.

Per release governance, the `v1.0.0` GA tag cut remains **operator-gated** pending fresh `#9941` Commit B cryptographic sign-off on the final release commit and explicit biologic operator approval.

## Verification & PR Visibility

- **Release / publish workflows (fail-closed)**:
  `python3 -I scripts/ci/check_ga_signoff.py --enforce --sha <release-sha>`
- **PR CI visibility (`.github/workflows/ga-signoff-report.yml`)**:
  `python3 -I scripts/ci/check_ga_signoff.py --report --sha <head-sha>`

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).

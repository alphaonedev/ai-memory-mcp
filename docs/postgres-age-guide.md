---
layout: doc
---
# PostgreSQL + Apache AGE operator guide (ai-memory v1.0.0)

> **Audience.** Operators running `ai-memory` who want PostgreSQL as the
> live storage backend, with Apache AGE for graph queries and pgvector
> for semantic recall. Since v0.7.0, postgres+AGE is a supported
> production storage backend — `ai-memory serve --store-url postgres://…`
> is the supported deployment shape.
>
> **It is not a parity backend, and this guide does not claim it is.** At
> v1.0.0 postgres serves **85 of the 98** unique production HTTP paths
> (`98` of `112` route registrations);
> the other **13 return `501 NOT IMPLEMENTED`**, and the **stdio MCP path
> is SQLite-only** (`ai-memory mcp` always opens a local rusqlite
> connection, so a postgres deployment serves MCP clients through the
> HTTP daemon instead). Read "The 13 fully-501 paths" and
> "Tools unavailable on the PostgreSQL backend (v1.0.0)" below and
> [Backend parity](../README.md#backend-parity) before committing to
> postgres.
>
> If you only want sqlite, you don't need any of this — the default
> `ai-memory serve` continues to work exactly as it did in v0.6.x. The
> postgres path is opt-in.
>
> See also: [`migration-v0.7.0-postgres.md`](migration-v0.7.0-postgres.html)
> for the sqlite → postgres migration runbook, and
> [`RUNBOOK-adapter-selection.md`](RUNBOOK-adapter-selection.html) for
> the adapter-selection design notes.

## Why postgres+AGE

ai-memory's sqlite path is fast, simple, and has zero operational
overhead — for a single workstation or a single daemon, it is the right
choice. Switch to postgres+AGE when one or more of these is true:

- **Multi-tenant scale.** A single sqlite file behind a single
  `Mutex<Connection>` becomes the bottleneck once you cross ~5
  concurrent writers. Postgres' MVCC removes that ceiling.
- **Larger than RAM.** sqlite + HNSW keeps the full vector index in
  memory. pgvector's HNSW lives on disk and pages on demand —
  practical for 10M+ memory corpora.
- **AGE Cypher KG.** ai-memory's KG operations `kg_query`,
  `kg_timeline`, and `kg_invalidate` compile to native Cypher on AGE
  (with recursive-CTE fallback when the extension is absent).
  `find_paths` is **not** AGE Cypher: it is the relational recursive-CTE
  (bounded BFS) on both backends (#2582 / #3297), even when
  `KgBackend::Age` is engaged. The AGE-vs-CTE ≥30% depth=5 comparison
  (S76) applies to `kg_query`, not to `find_paths`.
- **Multi-daemon A2A.** Two or more `ai-memory serve` processes
  sharing the same store. Postgres is the supported topology;
  sqlite-over-NFS is not.

The two backends are at **schema parity at v109**
(`CURRENT_SCHEMA_VERSION = 109` on both ladders — the postgres upgrade
ladder ends at `migrate_v109()`).

**Schema parity is NOT feature parity.** Some postgres ladder arms are
version-stamp no-ops rather than real DDL, so a matching version number
does not mean a matching set of tables: postgres ships no `skills` table
(`migrate_v82` is a no-op) and no `governance_rules` table. Concretely,
**85 of the 98 unique production HTTP paths (98 of 112 route registrations)
are served on postgres and 13 paths return a uniform `501 NOT IMPLEMENTED`**
(fail-closed — never a silent read/write against the wrong database), and
the **stdio MCP path is SQLite-only**. All 5 `#10646` Boid Poisoning routes
(`GET /api/v1/cost`, `POST /api/v1/memories/detect-contradiction`,
`POST /api/v1/memories/{id}/corroborate`,
`POST /api/v1/admin/quarantine/{id}/release-subtree`, and
`GET`/`POST /api/v1/admin/record-stop`) plus CLI `--store-url` parity for
`cost`, `swarm-rewind`, `quarantine`, and `stop` are **PG-supported**.
See "The 13 fully-501 paths" below for the exact inventory, which is
frozen against regression by
`tests/pg_supported_route_inventory_gate_2799.rs`.

## Prerequisites

| Component | Version | Notes |
|---|---|---|
| PostgreSQL | **19.0** (certified) | The recommended Enterprise Federated substrate. SSOT: `deploy/docker-1461/provision/lib.sh` (`EXPECTED_PG_VERSION=19.0`, `PG_MAJOR=19`, `PG_APT_VERSION=19.0-2.pgdg13+1`). PG 16.x + AGE 1.6.0 remains the tested alternate matrix (`infra/lan-parity-test/`). |
| Apache AGE | **1.7.0** (certified extversion) | Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19). SSOT `AGE_SOURCE_COMMIT=c6b043d1c8f4909331b9080d6640b487782fc958`, `EXPECTED_AGE_VERSION=1.7.0`. Built unmodified from that commit (checked with `git rev-parse HEAD`); `CREATE EXTENSION age` reports extversion 1.7.0. Use the bundled `deploy/docker-1461/Dockerfile.pg-age-vector` or the source build below. |
| pgvector | **1.0.0** (certified) | Iterative HNSW scans enabled by default (`hnsw.iterative_scan = strict_order`) plus PG 19 async index I/O. SSOT: `PGVECTOR_APT_VERSION=1.0.0-1.pgdg13+1`. **Required**: the `sal-postgres` Cargo feature pulls `dep:pgvector` (Rust binding crate `pgvector = "0.4"`) which maps Rust vectors to the Postgres `vector` column type. |
| ai-memory | v1.0.0 with `--features sal-postgres` | The `sal-postgres` feature is **off by default** to keep the no-postgres build hermetic. |

> **CI evidence (#2548 / #2512 / #9927).** The **one certified triple** —
> PostgreSQL **19.0** + Apache AGE **1.7.0** + pgvector **1.0.0** — is
> exercised **in-PR on `release/**`** by
> `.github/workflows/cert-postgres-age.yml` against the node's native tier,
> whose versions are read from `deploy/docker-1461/provision/lib.sh` (the ONE
> declaration source — no literal is re-typed in the workflow); it runs the
> `#[ignore]`-gated postgres cells AND the AGE-backed cells and **hard-fails on
> ANY drift from the exact pinned versions** — PostgreSQL 19.0, Apache AGE
> 1.7.0, pgvector 1.0.0 — so the certified tier is proven by execution, never
> merely claimed (2026-08-01 cutline ruling §5.4(3): "you cannot certify a tier
> CI does not run"; PG 19 by operator directive 2026-11-22). The
> `infra/lan-parity-test/` alternate matrix (PG 16 + AGE 1.6.0) is what the
> `coverage.yml` line-coverage measurement runs; that is a coverage
> measurement, not cert evidence.

### Bundled Dockerfile (Apache AGE + pgvector on PostgreSQL 19, #1065, #9927)

The upstream Apache AGE images carry no PostgreSQL 19 build, and none of them
ships pgvector. Because the ai-memory SAL postgres adapter REQUIRES pgvector
(the `sal-postgres` Cargo feature pulls `dep:pgvector` which maps Rust vectors
to Postgres `vector` columns), the repo ships a ready-made stacked image at
[`deploy/docker-1461/Dockerfile.pg-age-vector`](../deploy/docker-1461/Dockerfile.pg-age-vector)
(#1065). Its first stage builds Apache AGE from `AGE_SOURCE_COMMIT` on the
official PostgreSQL 19 base image, pinned by digest (`PG_BASE_IMAGE`; pinned
`postgresql-19` and `postgresql-server-dev-19` `.deb`s), refusing the build unless
`git rev-parse HEAD` equals the pinned commit and
`deploy/docker-1461/provision/apply_age_patch.py` accepts the one pinned upstream
fix (#9965); the final stage installs the
pinned pgdg `postgresql-19-pgvector` package and copies the AGE build in. Use
this image for any deployment that backs ai-memory onto Postgres+AGE. (The
`infra/lan-parity-test/` image — PG 16 + AGE 1.6.0 + pgvector 0.8.2 — remains
the tested alternate matrix.)

> **Cypher parameter binding.** ai-memory's production code interpolates
> parameters into the Cypher string through the AGE-recommended
> `cypher()` SQL-function form, which is portable across AGE releases —
> if you write your own SQL probes, prefer the SQL-function form. (A
> historical AGE 1.5.0 + PG 16 quirk could emit "could not find
> parameter $N" for some bind shapes against the raw `prepare`-path;
> the SQL-function form sidesteps it entirely and the certified AGE 1.7.0 on
> PostgreSQL 19 is unaffected. Wave 1 Stream C fixed our equivalence test
> harness to use the safe form; production code never needed the fix.)

## Install — Ubuntu 24.04 example

```bash
# 1. PostgreSQL 19 from PGDG.
sudo apt install -y curl ca-certificates gnupg lsb-release
sudo install -d /usr/share/postgresql-common/pgdg
sudo curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
     -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] \
     https://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main" \
     | sudo tee /etc/apt/sources.list.d/pgdg.list
sudo apt update
sudo apt install -y postgresql-19 postgresql-server-dev-19 \
                    postgresql-contrib-19 build-essential bison flex git

# 2. pgvector 1.0.0 from the upstream release tag.
git clone --depth 1 --branch v1.0.0 https://github.com/pgvector/pgvector.git
cd pgvector
sudo make USE_PGXS=1 PG_CONFIG=/usr/lib/postgresql/19/bin/pg_config install
cd ..

# 3. Apache AGE 1.7.0: upstream PG19 branch commit c6b043d plus upstream fix
#    06ce678d (apache/age#2581), applied by apply_age_patch.py from a checkout
#    of this repository at REPO (#9965). The bundled Dockerfile and the do-1461
#    native lane build the same tree; extversion is 1.7.0.
git init age && cd age
git remote add origin https://github.com/apache/age.git
git fetch --depth 1 origin c6b043d1c8f4909331b9080d6640b487782fc958
git checkout --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = c6b043d1c8f4909331b9080d6640b487782fc958
python3 "$REPO/deploy/docker-1461/provision/apply_age_patch.py" \
  --ssot "$REPO/deploy/docker-1461/provision/lib.sh" --src .
make PG_CONFIG=/usr/lib/postgresql/19/bin/pg_config
sudo make PG_CONFIG=/usr/lib/postgresql/19/bin/pg_config install
python3 "$REPO/deploy/docker-1461/provision/apply_age_patch.py" \
  --ssot "$REPO/deploy/docker-1461/provision/lib.sh" --src . --verify
cd ..

# 4. Restart postgres to pick up the shared libraries.
sudo systemctl restart postgresql@19-main
```

For RHEL / Fedora / Amazon Linux: replace the `apt` lines with the
PGDG yum repo equivalents and ensure `postgresql19-devel` /
`postgresql19-contrib` are installed before building AGE.

### Docker — pgvector is required, not optional ([#1065](https://github.com/alphaonedev/ai-memory-mcp/issues/1065))

The upstream Apache AGE Docker images **do not bundle pgvector**. The SAL
postgres adapter's `init schema` step calls
`CREATE EXTENSION IF NOT EXISTS vector` and fails-fast on missing
extension with the message `extension "vector" is not available` —
restarting the daemon container indefinitely on Plan C and any
Compose / K8s deploy.

The fix is the bundled two-stage Dockerfile, which builds AGE at the pinned
commit plus the one pinned upstream fix and layers pgvector on the official
PostgreSQL 19 image, pinned by digest. Build it with the SSOT pins as build
arguments (`deploy/docker-1461/provision/10_build.sh` and
`.github/workflows/publish-ci-image.yml` pass them from `lib.sh`):

```bash
docker build -f deploy/docker-1461/Dockerfile.pg-age-vector \
  --build-arg PG_BASE_IMAGE=postgres:19-trixie@sha256:bb6e70add742cd868fb62cb3b2f67d1dd2bdd2b65a521e778420748753687c60 \
  --build-arg PG_MAJOR=19 \
  --build-arg PG_APT_VERSION=19.0-2.pgdg13+1 \
  --build-arg AGE_SOURCE_REPO=https://github.com/apache/age.git \
  --build-arg AGE_SOURCE_COMMIT=c6b043d1c8f4909331b9080d6640b487782fc958 \
  --build-arg PGVECTOR_APT_VERSION=1.0.0-1.pgdg13+1 \
  -t pg-age-vector:PG19.0-1.7.0-pgvector1.0.0 deploy/docker-1461
```

The lan-parity compose file uses its PG 16 + AGE 1.6.0 alternate counterpart via:

```yaml
services:
  pg-age:
    build:
      context: .
      dockerfile: Dockerfile.pg-age-vector
```

Plan C operators running on K8s / ECS / Cloud Run build this image
once, tag it (`pg-age-vector:PG19.0-1.7.0-pgvector1.0.0`), and reference
the tag from their workload manifests instead of the bare upstream
image.

## Database setup

```bash
sudo -u postgres psql <<'SQL'
CREATE ROLE aimemory WITH LOGIN PASSWORD 'changeme-please';
CREATE DATABASE aimemory OWNER aimemory;
\c aimemory
CREATE EXTENSION IF NOT EXISTS age;
CREATE EXTENSION IF NOT EXISTS vector;
GRANT USAGE ON SCHEMA ag_catalog TO aimemory;
GRANT ALL ON ALL TABLES IN SCHEMA public TO aimemory;
ALTER DATABASE aimemory SET search_path = ag_catalog, "$user", public;
SQL
```

Notes:

- `aimemory` is the role the daemon runs as. Pick a strong password and
  store it in your secret manager. As of v0.9.0 ([#1927](https://github.com/alphaonedev/ai-memory-mcp/issues/1927)), prefer a
  non-argv channel over `--store-url` for the credential: `AI_MEMORY_STORE_URL`
  (read from the owner-only process environment) or `AI_MEMORY_STORE_URL_FILE`
  (a `0600` file holding the URL) — both were (re-)added specifically to
  keep the password off world-readable `/proc/<pid>/cmdline` and `ps
  auxww`. See "Daemon configuration" below for the resolution order.
- `ag_catalog` must be on the search path so AGE's `cypher()` SQL
  function resolves without a schema prefix on every call.
- The role only needs `USAGE` on `ag_catalog` (read of the AGE
  function definitions); the AGE projection objects ai-memory creates
  live in the `aimemory` schema by default.

### Managed / non-superuser Postgres (CloudNativePG, RDS, Cloud SQL)

The `psql` block above runs as the `postgres` superuser. On a managed or
operator-provisioned Postgres you usually cannot: CloudNativePG,
RDS/Aurora and Cloud SQL hand you an owner role that has `LOGIN` and
`CREATE` on its own database but is **not** a `rolsuper` superuser. Such
a role often cannot run `CREATE EXTENSION vector` — and when it cannot,
per [#3264](https://github.com/alphaonedev/ai-memory-mcp/issues/3264) the
daemon fails closed with the classified remedy rather than an opaque
driver error.

Why the refusal happens: **pgvector is not a `trusted` extension.**
`vector.control` carries no `trusted = true` line (neither does
`age.control`), and PostgreSQL only lets a non-superuser with `CREATE`
on the database install *trusted* extensions. A `CREATE EXTENSION vector`
from a role without the privilege is therefore refused with
`SQLSTATE 42501 — permission denied to create extension "vector"`.

**`rolsuper` is not the whole story, and the daemon does not treat it as
such.** Every managed platform delegates extension creation to an admin
role that is *not* `rolsuper`: `rds_superuser` (RDS / Aurora),
`cloudsqlsuperuser` (Cloud SQL), `azure_pg_admin` (Azure Database for
PostgreSQL), and the DigitalOcean / Neon / Timescale / Aiven
equivalents. So ai-memory **never refuses on `pg_roles.rolsuper` alone**:
it logs a WARN, attempts `CREATE EXTENSION vector`, and classifies the
result. Only the server-side `42501` is treated as the privilege fault.
(The one fault it *does* refuse pre-emptively is `0A000` — an image that
ships no `vector.so` at all, which no role can fix.)

**The supported remedy — a one-time superuser pre-create:**

```sql
-- run ONCE, as a superuser, in the ai-memory database
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS age;              -- only if you want the AGE KG
GRANT USAGE ON SCHEMA ag_catalog TO aimemory;    -- only if you installed age
```

*Why this makes the plain LOGIN role work.* Once the extension exists in
the database, the daemon's own bootstrap statement
(`CREATE EXTENSION IF NOT EXISTS vector`) resolves to a **privilege-free**
`NOTICE: extension "vector" already exists, skipping`. No privilege is
consulted, so the non-superuser role boots unchanged. This is why every
shipped kit pre-creates the extensions
(`deploy/do-1461/provision/20_pg_age.sh`,
`deploy/enterprise-federation-repro/initdb/01-extensions.sql`,
`deploy/docker-1461/provision/00_seed.sh`, and the CI Postgres step)
rather than granting the daemon role extra privilege.

Where to put the one-time step:

| Platform | Where the superuser pre-create goes |
| --- | --- |
| **CloudNativePG** | the `Cluster` spec's `bootstrap.initdb.postInitApplicationSQL`, or the `Database` CR's `extensions` field |
| **RDS / Aurora PostgreSQL** | connect as a member of `rds_superuser` and run the block once |
| **Cloud SQL for PostgreSQL** | connect as the `cloudsqlsuperuser` role (the default admin user) and run the block once |
| **Self-managed / container** | `sudo -u postgres psql -d aimemory -f extensions.sql`, or an `initdb` entrypoint script |
| **Kubernetes operators generally** | a one-shot `Job` running as the admin role, ordered before the ai-memory Deployment |

`GRANT USAGE ON SCHEMA ag_catalog` is the AGE half of the same problem: a
role that can *see* the `age` extension but has no `USAGE` on
`ag_catalog` silently skips the AGE projection while `kg_backend` still
reports `age`. `ai-memory doctor` reports that pairing as a WARN.

If the server image ships no `vector.so` at all, no amount of privilege
helps: `CREATE EXTENSION` fails with `SQLSTATE 0A000 — extension "vector"
is not available`. That is the
[#1065](https://github.com/alphaonedev/ai-memory-mcp/issues/1065) case —
use an image that bundles pgvector 0.8.x (see the
"Docker — pgvector is required, not optional" section above and
`deploy/docker-1461/Dockerfile.pg-age-vector`).

**Check it before you deploy — use `doctor`.** `ai-memory doctor` is the
read-only pre-deploy probe: it opens the configured DSN, reads the live
catalog, names the exact database, and needs no superuser. It never runs
bootstrap DDL, so it reports on a backend that would fail:

```bash
# "Postgres extensions (#3264)" section, with
# pgvector_available / pgvector_installed / pgvector_version /
# role_is_superuser / age_installed / ag_catalog_usage / pgvector_verdict
ai-memory doctor
```

Severity contract for that section:

| Situation | Severity |
| --- | --- |
| pgvector neither installed nor available (`0A000`, #1065 image) | **CRITICAL** (`doctor` exits 2) |
| pgvector available, not installed, role is not `rolsuper` | **WARNING** — the daemon will attempt the create; it succeeds on managed admin roles |
| AGE installed but no `USAGE` on `ag_catalog` | **WARNING** |
| otherwise | INFO |

`ai-memory schema-init --json` reports the same four catalog fields
(`pgvector_available`, `pgvector_installed`, `role_is_superuser`,
`age_catalog_usage`) — but it is **not** a pre-deploy check for a failing
backend: `schema-init` opens the store, which runs the bootstrap, so on a
backend that cannot be bootstrapped it refuses at connect with the same
classified remedy and emits no JSON at all. Use it to record the facts of
a backend that *does* come up; use `doctor` to diagnose one that does not.

## Bootstrap the schema

`ai-memory schema-init` (Wave 1 Stream B deliverable) is the supported
way to bootstrap a fresh postgres backend:

```bash
# /etc/ai-memory/store-url: one line, mode 0600:
#   postgres://aimemory:changeme-please@localhost:5432/aimemory?sslmode=verify-full&sslrootcert=/etc/ai-memory/pg-ca.crt
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store-url ai-memory schema-init
```

`schema-init` reads its URL from `AI_MEMORY_STORE_URL_FILE` (a `0600` file) first, then `AI_MEMORY_STORE_URL`, then `--store-url`; any two set channels (file, env, `--store-url`) that name different stores are refused by channel name before any connection, instead of one being silently picked (`src/store_url_writer.rs::resolve`, over `src/store_url.rs::resolve_store_url`), so the password never has to be on argv ([#4600](https://github.com/alphaonedev/ai-memory-mcp/issues/4600)); `migrate` takes each side from `--from` / `--to` or from `--from-url-file` / `--to-url-file` (a `0600` file; it never reads the store-url env channels), so a Postgres password stays off argv there too.

Since v1.0.0 (#3705, "only encrypted data in transit") every DSN the
daemon or CLI opens MUST pin `sslmode=verify-full&sslrootcert=<ca>`; a DSN
without it is refused at the connect funnel before any socket is opened —
there is no plaintext or `require`-only posture to select.

What it does (see `src/cli/schema_init.rs`):

1. Connects to the `--store-url` via the same `open_store` factory the
   `migrate` verb uses — the open itself runs `INIT_SCHEMA` (the
   bundled `src/store/postgres_schema.sql`, idempotent `CREATE TABLE
   IF NOT EXISTS` throughout) plus the in-process upgrade ladder up to
   schema v109 (the current `CURRENT_SCHEMA_VERSION`) as a side effect. The
   `vector` (pgvector) extension is
   **required** — `CREATE EXTENSION IF NOT EXISTS vector` failing
   aborts the bootstrap.
2. If the `age` extension is installed, additionally bootstraps the
   AGE `memory_graph` projection via `SELECT
   create_graph('memory_graph')` (idempotent — "graph already exists"
   is treated as success). **AGE is opt-in**: a missing extension is
   NOT fatal; the JSON report just carries
   `age_projection_created: false` and KG queries use the
   recursive-CTE fallback.
3. Applies the `--embedding-dim` contract: when the flag is omitted
   the dim resolves from the SAME config-driven source the daemon uses
   for its embedder (the effective tier's embedder dim; 384 for the
   keyword / no-embedder case), so a default deploy provisions exactly
   what `serve` will produce (#1882). A fresh schema is initialised with
   `vector(<dim>)` columns; an existing schema whose dim differs is
   converted in place (HNSW indexes dropped + recreated, existing
   embedding values NULLed — re-embed afterwards; `embedding_dim_migrated:
   true` in the JSON report).
4. Enumerates the resulting catalog and prints the human summary
   (tables / indices / views / functions / extensions /
   `schema_version: 109`) or the `--json` report.

Idempotent on rerun — safe to invoke from a deploy script. Exit code
0 on success, non-zero on connection / bootstrap failure.

There is no `--skip-age` flag — AGE is auto-detected; when absent the
recursive-CTE fallback serves `kg_query`/`kg_timeline`/etc.

## Daemon configuration

`--store-url` on `serve` is still accepted, but as of v0.9.0 ([#1927](https://github.com/alphaonedev/ai-memory-mcp/issues/1927)) two
non-argv channels exist and are preferred, since a password on
`--store-url` is exposed via world-readable `/proc/<pid>/cmdline` and
`ps auxww` to any local UID. `resolve_store_url()` (`src/store_url.rs:137`)
resolves the store URL in this order, first hit wins (when more than one is set the others are ignored, with no error):

1. `AI_MEMORY_STORE_URL_FILE` — a `0600` file whose sole contents are the store URL (the most restrictive channel).
2. `AI_MEMORY_STORE_URL` — the owner-only process environment (`/proc/<pid>/environ` is mode `0400`, strictly better than argv).
3. the `--store-url` CLI argument (unchanged; a userinfo password on this flag emits a warning pointing at the non-argv alternatives).

```bash
# Preferred (v0.9.0+): a 0600 file, created without the URL touching a command line
( umask 077; cat > /etc/ai-memory/store-url )   # paste the URL, then Ctrl-D
# file content (one line):
#   postgres://aimemory:PASSWORD@HOST:5432/aimemory?sslmode=verify-full&sslrootcert=/etc/ai-memory/pg-ca.crt
AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store-url ai-memory serve
```

The file is read once and its surrounding whitespace, including the trailing newline, is trimmed
(`src/store_url.rs:116`); an empty file is refused (`src/store_url.rs:117-118`). A file with any
group or world permission bit is refused fail-closed (`src/store_url.rs:87-103`); only the mode is
checked, not the owner, so make the service user the owner (`chown aimemory:aimemory`, `chmod 0600`).
`AI_MEMORY_STORE_URL` (the environment channel) is the fallback when a file is not practical.

URL shapes accepted by `--store-url` (and the env/file channels above):

- `postgres://user:pass@host:port/dbname?sslmode=verify-full&sslrootcert=<ca.crt>`
- `postgresql://user:pass@host:port/dbname?sslmode=verify-full&sslrootcert=<ca.crt>` (alias)
- (#3705) the `sslmode=verify-full` + `sslrootcert` pair is mandatory on both
- `sqlite:///absolute/path/to/file.db` (also valid — same semantics as `--db`)

`--db` and `--store-url` are **mutually exclusive**. Passing both
when `--db` is explicit (set on the command line OR via the
`AI_MEMORY_DB` env var) errors at startup:

```
Error: --db and --store-url are mutually exclusive. Pass exactly one.
       Got --db=/var/lib/ai-memory/db.sqlite and
       --store-url=postgres://aimemory:...@10.20.0.4:5432/aimemory
```

When `--store-url` is **unset**, the daemon falls back to its sqlite
path (`AI_MEMORY_DB` or `--db`'s default). This preserves
byte-for-byte v0.6.x behavior on the default build.

The daemon logs the resolved backend at startup. For postgres:

```
INFO  ai_memory::daemon_runtime: Wave-3: opening Postgres SAL store at postgres://aimemory:...
WARN  ai_memory::daemon_runtime: v0.7.0 Wave-3: postgres-backed daemon — handlers
       that have not yet migrated to the SAL trait surface 501 Not Implemented.
```

A second probe of `/api/v1/capabilities` confirms it:

```bash
curl -s http://HOST:9077/api/v1/capabilities | jq .storage_backend
# "postgres"
```

If AGE is detected, KG queries dispatch through the Cypher path; if
not, the fallback recursive-CTE path runs against the
`memory_links` table on postgres exactly as it does on sqlite.

## HTTPS / mTLS configuration

`ai-memory serve` ships with two-layer transport security:

| Layer | Flag                  | Effect                                         |
|------:|-----------------------|------------------------------------------------|
|     1 | `--tls-cert <path>`   | Server cert (PEM, ECDSA P-256 or RSA)          |
|     1 | `--tls-key <path>`    | Server private key (PKCS#8, RSA, or SEC1 PEM)  |
|     2 | `--mtls-allowlist <path>` | Per-line SHA-256 fingerprint allowlist for client certs |

Layer 1 alone gives you HTTPS — peers verify the server's identity
through the supplied cert chain. Layer 2 layers mTLS on top: the
server requires every client to present a certificate whose SHA-256
DER fingerprint matches an entry in `--mtls-allowlist`. Combined,
they implement the SSH `known_hosts` pin model — the cert chain is
not the trust anchor; the fingerprint pin is.

### Step 1 — generate a CA, server certs, and client certs

The campaign repo ships a one-shot generator at
[`/tmp/a2a-v07-tls/regen.sh`](https://github.com/alphaonedev/ai-memory-a2a-v0.7.0/blob/main/scripts/...);
the underlying openssl invocations look like:

```sh
# 1. test CA (10y, ECDSA P-256). Substitute a stronger key + a real
#    DN for production deployments.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl req -x509 -new -nodes -key ca.key -days 3650 \
    -subj "/CN=my-ai-memory-fleet" -out ca.pem

# 2. server cert. SANs MUST cover every IP/DNS the daemon listens on.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out server.key
cat > server.cnf <<EOF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
[dn]
CN = ai-memory.internal
[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
DNS.1 = ai-memory.internal
IP.1 = 10.20.0.2
IP.2 = 127.0.0.1
EOF
openssl req -new -key server.key -out server.csr -config server.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out server.pem -days 3650 -extfile server.cnf -extensions v3_req

# 3. client cert(s). Repeat per agent identity; the server allowlist
#    pins each client's fingerprint.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out client-alice.key
# ... same shape as server.cnf with `extendedKeyUsage = clientAuth`.

# 4. compute each client cert's SHA-256 DER fingerprint.
for c in client-*.pem; do
    fp=$(openssl x509 -in "$c" -noout -fingerprint -sha256 \
         | sed 's/.*=//' | tr -d ':' | tr 'A-F' 'a-f')
    echo "$fp"
done > mtls-allowlist.txt
```

Allowlist format (`src/tls.rs::load_fingerprint_allowlist`):

- one fingerprint per line, hex digits, optional `:` separators
- `sha256:` prefix is accepted
- `#` comments (full-line + inline) are stripped before parsing
- empty lines are ignored

### Step 2 — wire the daemon's systemd unit

Edit `/etc/systemd/system/ai-memory.service` (or its drop-in equivalent)
and append the three flags to the `ExecStart=` line:

```ini
[Service]
Environment=AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store-url
ExecStart=/usr/local/bin/ai-memory serve \
    --tls-cert /etc/ai-memory/tls/server.pem \
    --tls-key  /etc/ai-memory/tls/server.key \
    --mtls-allowlist /etc/ai-memory/tls/mtls-allowlist.txt
```

The store URL is deliberately not in `ExecStart=`: a unit file is normally mode `0644` and the argv of a running service is readable by any local UID, so the DSN password goes in the `0600` file named by `AI_MEMORY_STORE_URL_FILE` ([#4577](https://github.com/alphaonedev/ai-memory-mcp/issues/4577), see [Daemon configuration](#daemon-configuration)).

Reload + restart:

```sh
systemctl daemon-reload
systemctl restart ai-memory
```

The `deploy_wave4.sh` helper in the campaign repo does this
automatically when invoked with `DEPLOY_TLS=1` (and, for mTLS,
`DEPLOY_MTLS=1` which is the default when DEPLOY_TLS=1):

```sh
DEPLOY_TLS=1 DEPLOY_MTLS=1 \
TLS_LOCAL_DIR=/tmp/a2a-v07-tls \
TLS_REMOTE_DIR=/etc/ai-memory-a2a/tls \
scripts/deploy_wave4.sh
```

### Step 3 — verify with curl

```sh
# (from the same VPC; --resolve picks the right SAN)
curl -sS \
    --cacert /etc/ai-memory/tls/ca.pem \
    --cert   /etc/ai-memory/tls/client-alice.pem \
    --key    /etc/ai-memory/tls/client-alice.key \
    https://ai-memory.internal:9077/api/v1/capabilities | jq .storage_backend
# "postgres"
```

A failed handshake (wrong CA, missing client cert, fingerprint not on
allowlist) surfaces as a curl `(35) error:0A000412:SSL routines::sslv3
alert bad certificate` — the server log carries the structured reason.

### Step 4 — wire the campaign harness

The harness picks a per-agent client cert from env vars:

```sh
export TLS_MODE=mtls
export TLS_CA_PEM=/etc/ai-memory-a2a/tls/ca.pem
export TLS_CLIENT_CERT_ALICE=/etc/ai-memory-a2a/tls/client-alice.pem
export TLS_CLIENT_KEY_ALICE=/etc/ai-memory-a2a/tls/client-alice.key
export TLS_CLIENT_CERT_BOB=/etc/ai-memory-a2a/tls/client-bob.pem
export TLS_CLIENT_KEY_BOB=/etc/ai-memory-a2a/tls/client-bob.key
# ... per-agent pairs for every identity the campaign uses.
# Optional process-wide default (used when no per-agent var matches):
export TLS_DEFAULT_CLIENT_CERT=/etc/ai-memory-a2a/tls/client-default.pem
export TLS_DEFAULT_CLIENT_KEY=/etc/ai-memory-a2a/tls/client-default.key
```

The agent suffix is the upper-cased `agent_id` with non-alphanumerics
collapsed to `_` (so `ai:alice@nyc3-droplet-1` becomes
`AI_ALICE_NYC3_DROPLET_1`). The Python campaign harness
(`a2a_harness.py` under `scripts/`, `Harness.client_cert_for`) that implemented
this lookup has been retired from the repo; the live mTLS leg checks
are the shell harness at `deploy/do-1461/test/encrypted_legs.sh`
(`MTLS_CLIENT_CERT` / `MTLS_CLIENT_KEY` convention — see
`deploy/docker-1461/provision/lib.sh`).

Each scenario report now carries a `tls_handshake` block:

```json
{
    "scenario": "20",
    "tls_mode": "mtls",
    "tls_handshake": {
        "count": 17,
        "min_seconds": 0.013,
        "mean_seconds": 0.022,
        "max_seconds": 0.054,
        "total_seconds": 0.379
    }
}
```

Plain-HTTP runs omit the block. The orchestrator's perf-vs-baseline
diff (Phase 7 of the cert closure) reads `tls_handshake.total_seconds`
to compute the per-scenario TLS overhead.

### Cert closure run reference

The Continuation-6 cert closure run (commit `<orchestrator-fills-in>`)
exercises this configuration end-to-end against the wave-4 droplet
fleet. Compare its `runs/<id>/aggregate.json` against the plain-HTTP
baseline at
[`runs/v0.7.0-a2a-wave4r2-r1-20260509-1858/`](https://github.com/alphaonedev/ai-memory-a2a-v0.7.0/tree/main/runs/v0.7.0-a2a-wave4r2-r1-20260509-1858)
to read the perf overhead.

## Operator surfaces that "just work" identically on both backends

The point of the SAL trait is that no caller needs to know which
backend is mounted. As of v0.7.0 Wave-3 + Wave-3 Continuation the
following **HTTP endpoints** route through the SAL trait
identically on sqlite and postgres:

### Core CRUD (Wave-3 Phase 3 — commit `c049500`)

| HTTP method | Path | Trait method |
|---|---|---|
| `POST` | `/api/v1/memories` | `MemoryStore::store` |
| `GET` | `/api/v1/memories/:id` | `MemoryStore::get` + `list_links` |
| `PUT` | `/api/v1/memories/:id` | `MemoryStore::update` |
| `DELETE` | `/api/v1/memories/:id` | `MemoryStore::delete` |
| `GET` | `/api/v1/memories` | `MemoryStore::list` |
| `GET` | `/api/v1/search` | `MemoryStore::search` |
| `POST` | `/api/v1/links` | `MemoryStore::link_signed` |
| `GET` | `/api/v1/memories/{id}` (links are returned inline) | `MemoryStore::list_links` |
| `GET` | `/api/v1/capabilities` | reports `storage_backend` |
| `GET` | `/api/v1/health` | (no storage I/O) |

### Wave-3 Continuation (Phase 4 + 5)

| HTTP method | Path | SAL dispatch |
|---|---|---|
| `POST` | `/api/v1/memories/bulk` | streams each row through `MemoryStore::store` |
| `GET` | `/api/v1/agents` | projects `_agents` namespace via `MemoryStore::list` |
| `POST` | `/api/v1/agents` | `MemoryStore::register_agent` |
| `GET` | `/api/v1/namespaces` | aggregates from `MemoryStore::list` |
| `GET` | `/api/v1/stats` | counts + per-tier histogram via `MemoryStore::list` |
| `GET` | `/api/v1/taxonomy` | flat per-namespace tree via `MemoryStore::list` |
| `GET` | `/api/v1/archive` | projects from `archived_memories` (postgres helper) |
| `GET` | `/api/v1/archive/stats` | aggregates from `archived_memories` (postgres helper) |
| `POST` | `/api/v1/entities` | `MemoryStore::store` with `metadata.kind=entity` |
| `GET` | `/api/v1/entities/by_alias` | walks namespace via `MemoryStore::list` + alias match |
| `GET` | `/api/v1/pending` | empty list with `storage_backend: postgres` note |
| `POST` | `/api/v1/kg/query` | `PostgresStore::kg_query` (AGE Cypher / CTE fallback) |
| `GET` | `/api/v1/kg/timeline` | `PostgresStore::kg_timeline` |
| `POST` | `/api/v1/kg/invalidate` | `PostgresStore::kg_invalidate` |
| `GET` | `/api/v1/inbox` | empty list with structured note |
| `GET` | `/api/v1/subscriptions` | empty list with structured note |
| `POST` | `/api/v1/check_duplicate` | structured no-match envelope (semantic scan is sqlite-only) |

### Wave-3 Continuation 2 (Phase 8 + 9 + 10 + 11)

The four critical surfaces gated for v0.7.0 land here. After
Continuation 2, postgres-backed daemons run as first-class peers in
federation, fire the same audit chain as sqlite, run the full
hybrid recall pipeline, and accept governance write paths.

| HTTP method | Path | SAL dispatch |
|---|---|---|
| `POST` | `/api/v1/sync/push` | per-row `MemoryStore::apply_remote_memory` / `apply_remote_link` / `apply_remote_deletion`. Heterogeneous federation (sqlite ↔ postgres) round-trips. |
| `GET` | `/api/v1/sync/since` | `MemoryStore::list_memories_updated_since` |
| `GET` | `/api/v1/recall` and `POST /api/v1/recall` | `MemoryStore::recall_hybrid` (FTS + pgvector cosine + adaptive blend; mode=hybrid when embedder loaded). PURE read (#1953) — no touch on the recall path; access ladders folded from the `recall_observations` ledger out of band by `MemoryStore::fold_recall_accesses`. |
| `POST` | `/api/v1/pending/{id}/approve` | (Continuation 3 / Phase 20) full consensus state machine via `MemoryStore::governance_approve_with_consensus` — Human / Agent(required) / Consensus(N) variations + registered-agent gating + threshold transition. |
| `POST` | `/api/v1/pending/{id}/reject` | `MemoryStore::pending_decide(approve=false)` + audit emit. |
| `POST` | `/api/v1/namespaces/{ns}/standard` and `POST /api/v1/namespaces` | auto-seeds placeholder via `MemoryStore::store`, then `MemoryStore::set_namespace_standard` |
| `DELETE` | `/api/v1/namespaces/{ns}/standard` and `DELETE /api/v1/namespaces` | `MemoryStore::clear_namespace_standard` |

### Wave-3 Continuation 3 (Phase 13 + 14 + 15 + 16 + 17 + 18 + 19 + 20)

The eight remaining sqlite-only surfaces land here.

> **Scope correction (#2799 / [#2803](https://github.com/alphaonedev/ai-memory-mcp/issues/2803)).**
> An earlier revision of this section claimed that after Continuation 3
> **every** HTTP endpoint working on a sqlite-backed daemon also works
> on a postgres-backed daemon, with "no residual 501 envelope on
> standard endpoints" — the 501 being merely a safety net for unknown
> or future routes. That OVERSTATED the delivered surface and is
> **RETRACTED**. The measured, gate-pinned inventory is **84
> pg-supported unique paths, 13 fully-501 paths, 98 unique paths
> total** (`EXPECTED_PG_SUPPORTED_UNIQUE_PATHS = 84` /
> `EXPECTED_FULLY_501_PATHS = 13` / `EXPECTED_TOTAL_UNIQUE_PATHS = 97`,
> `tests/pg_supported_route_inventory_gate_2799.rs`), and the
> same gate freezes the allow-list membership so a silent match-arm
> add or remove fails until the SSOT is updated in a reviewed edit. The
> 501 envelope is therefore a LIVE, load-bearing refusal on 13 standard
> paths on a postgres-backed daemon — fail-closed, never a silent
> wrong-answer. Closing the remainder is tracked by
> [#2803](https://github.com/alphaonedev/ai-memory-mcp/issues/2803).
> The tables below list what Continuation 3 DID land.

| HTTP method | Path | SAL dispatch |
|---|---|---|
| `POST` | `/api/v1/forget` | `MemoryStore::forget` — namespace + ILIKE pattern + tier filters; archive-on-forget moves rows to `archived_memories` with `archive_reason='forget'` before deletion. |
| `POST` | `/api/v1/consolidate` | `MemoryStore::consolidate` — atomic transaction merges sources (tags / metadata / max-priority / sum-access_count), preserves `consolidated_from_agents` provenance, deletes source rows. |
| `GET` | `/api/v1/contradictions` | `MemoryStore::list` + `MemoryStore::list_links` — non-LLM heuristic (pairwise differing-content detection) runs identically on both backends. |
| `POST` | `/api/v1/notify` | `MemoryStore::notify` — lands a memory in `_inbox/<target>` with `metadata.target_agent_id`. |
| `POST` | `/api/v1/gc` | `MemoryStore::run_gc` — deletes (or archives-then-deletes) every row whose `expires_at` is in the past. |
| `POST` | `/api/v1/import` | `MemoryStore::store` per memory + `MemoryStore::link` per link. |
| `GET` | `/api/v1/export` | `MemoryStore::export_memories` + `MemoryStore::export_links`. |
| `POST` | `/api/v1/archive` | `MemoryStore::archive_by_ids` — preserves original tier + expiry + embedding via `original_tier`/`original_expires_at` columns. |
| `DELETE` | `/api/v1/archive` | `MemoryStore::archive_purge`. |
| `POST` | `/api/v1/archive/{id}/restore` | `MemoryStore::archive_restore` — atomic move back to active; rejects (Conflict) when the id already exists in active memories. |
| `POST` | `/api/v1/memories` (writes only) | inheritance-chain walk via `MemoryStore::enforce_governance_action` BEFORE store; Allow/Deny/Pending decisions surface as 201/403/202 respectively. |

### Wave-3 Continuation 6 — F7 closure (S52, S61, S65)

Three new HTTP endpoints close the Wave 4 cert-harness gaps surfaced
post-Continuation-5. Each routes through the SAL trait so postgres-backed
and sqlite-backed daemons project byte-identical wire shapes.

| HTTP method | Path | SAL dispatch |
|---|---|---|
| `POST` | `/api/v1/quota/status` | `MemoryStore::quota_status(agent_id)` (single-agent) or `MemoryStore::quota_status_list()` (operator-facing list). Postgres reads from the `agent_quotas` table directly — no fallthrough to the empty scratch sqlite. Auto-inserts the default row on first call. Body `{agent_id?, namespace?}`; returns the canonical `QuotaStatus` projection (`max_memories_per_day`, `max_storage_bytes`, `max_links_per_day`, `current_*`, `day_started_at`, ...). |
| `POST` | `/api/v1/kg/find_paths` | `MemoryStore::find_paths(source, target, max_depth?, max_results?)`. Relational recursive-CTE (bounded BFS) on **both** SQLite (`db::find_paths`) and Postgres (`find_paths_cte`) — including when Apache AGE is installed. Not an AGE Cypher walk (#2582 / #3297). Body `{source_id, target_id, max_depth?, max_results?}`; returns `{paths: [[id, ...], ...], count, source_id, target_id}`. 422 when `max_depth` exceeds the supported ceiling. |
| `POST` | `/api/v1/links/verify` | `MemoryStore::verify_link(VerifyFilter)`. Resolves the `(source, target?, relation?)` triple from the body and re-verifies the canonical-CBOR signature against the enrolled peer key when one is present. Body `{source_id?, target_id?, link_id?}` — at least one of `source_id` or `link_id` is required (`link_id` format is `source_id|target_id|relation`). Returns `{verified, attest_level, signature_present, observed_by, source_id, target_id, relation, findings}`. |

#### Phase 20 — full governance pipeline

Postgres-backed daemons now run the **full** governance pipeline that
sqlite-backed daemons run:

- `MemoryStore::build_namespace_chain` walks `namespace_meta` for
  explicit-parent ancestors (bounded by 8 hops + cycle-safe) +
  `/`-derived hierarchy.
- `MemoryStore::resolve_governance_policy` walks leaf-first and
  returns the most-specific policy with `inherit=true` honored.
- `MemoryStore::enforce_governance_action` evaluates Any /
  Registered / Owner / Approve levels; `Approve` queues a
  `pending_actions` row and returns the canonical pending id.
- `MemoryStore::governance_approve_with_consensus` runs the full
  multi-vote state machine: Human accepts any caller, Agent requires
  the named id, Consensus requires registered-agent voters with
  case-insensitive duplicate-vote dedup; threshold transition stamps
  `decided_by` + `decided_at` and returns Approved.

The post-approval `execute_pending_action` payload-replay path
remains sqlite-only — postgres operators on Approved actions
re-issue the underlying write via the standard CRUD path. This is
the only residual scope difference between sqlite and postgres for
governance.

Federation fanout for governance decisions / archive / restore /
purge stays sqlite-only (the `broadcast_*_quorum` paths use
sqlite-coupled fed-tracker state); postgres operators relying on
multi-node consistency for these subcollections should poll peers
or pin to sqlite for v0.7.0.

### Concurrent audit-chain appends (#3527)

The postgres `signed_events` chain allocates each row's `sequence` by
reading the current chain head and inserting `head + 1`. Under
postgres' default READ COMMITTED isolation those are two statements
with two snapshots, so two agents appending at the same moment derive
the same `sequence` and the UNIQUE index
`idx_signed_events_sequence` refuses one of them.

That refusal is what makes a silent chain break impossible, and it is
kept. What changed at v1.0.0 is who absorbs it: the append names
`sequence` as its `ON CONFLICT` arbiter, so the losing appender inserts
zero rows and simply re-derives `sequence` from a fresh head read,
rather than aborting the caller's entire transaction. An ordinary
write (`apply_remote_deletion`, `forget`, and every other funnel that
appends an audit row in-tx) no longer fails because a second agent
happened to append at the same instant.

The general rule that a unique violation is PERMANENT is unchanged and
still enforced: only `sequence` — a value the substrate derives, and
re-derives per attempt — is absorbed. A replayed event `id` conflicts
on the primary key, which is not the arbiter, and still fails at once.

Contention is bounded and visible. After eight lost races the append
REFUSES rather than writing an unchained row, and every re-derivation
emits a WARN under the `store::postgres::chain_append` target carrying
the table, the index and the SQLSTATE `23505` class an operator would
grep for:

```
RUST_LOG=store::postgres::chain_append=warn AI_MEMORY_STORE_URL_FILE=/etc/ai-memory/store-url ai-memory serve
```

Sustained WARNs mean genuine audit-append contention on that database,
not a defect. The identical treatment applies to the `memory_revisions`
revision ledger, which carries the same allocation shape and the same
kind of UNIQUE index.

The audit module is file-based with no SQLite coupling, so
`ai-memory audit verify --audit-dir <path>` works on a
postgres-backed daemon's log unchanged. The F2 fix
(cross-restart sequence persistence via the chain-tail walk in
`audit::init`) lights up for postgres through the new emit sites
in `create_memory` / `delete_memory` / `create_link` /
`approve_pending` / `reject_pending` / `sync_push`.

The full hybrid recall pipeline mirrors `db::recall_hybrid` (sqlite
path) over pgvector + tsvector + ts_rank: 6-factor FTS sub-score
(priority \* 0.5 + min(access_count, 10) \* 0.1 + provenance-aware
confidence \* 2.0 + tier_bonus + recency_factor; v1.0.0 Boids item 1,
vote 4d3ea1c5: popularity capped at ACCESS_SCORE_CAP=10, unassessed/NULL
confidence scored neutral 0.5), 0.2 cosine gate, adaptive blend
(`semantic_weight = 0.50` for ≤500 chars, lerp to `0.15` at ≥5000
chars), atomic touch ops (++access_count + TTL floor extension;
v1.0.0 Boids item 1 removed the mid→long auto-promotion and the
priority ladder, so tier changes only through `memory_promote`).

### Postgres route gate

Wave-3 Continuation also installs a route-gate middleware at the
router layer (`handlers::postgres_route_gate`). On a postgres-backed
daemon, any (method, path) tuple **not** in the supported list above
is short-circuited with a structured 501 envelope before reaching
the legacy SQLite handler — closing the silent-corruption gap where
un-migrated handlers would otherwise read from / write to the empty
in-memory scratch SQLite database that `bootstrap_serve` opens
against `--db`. On sqlite-backed daemons the gate is a pure
pass-through.

#### Defence in depth: the skills plane refuses at the handler too (#3183)

The route gate is the *first* line, not the only one. The 8
`/api/v1/skill/*` paths are the sharpest case: their substrate
(`crate::mcp::handle_skill_*`) is typed on a `rusqlite::Connection`, so
`handlers/skills.rs` takes `app.db.lock()` — which on a postgres daemon is
the node-local scratch SQLite file, not the operator's store. Before
#3183 a caller who reached those handlers with the middleware absent,
reordered, or bypassed (a custom router, an in-process call) would have
written an executable artefact into a file that is invisible to every peer
and discarded on container restart. Each of the 9 skill handlers now
re-checks `StorageBackend::Postgres` **first** — ahead of the #949 admin
gate, mirroring the middleware's own ordering — and returns the same
documented 501 envelope. Pinned by
`tests/skills_fail_closed_on_postgres_3183.rs`, which includes a removal
proof that calls `skill_register_route` directly with no router at all.

`/api/v1/capabilities` discloses the gap in the same release: on a
postgres-backed daemon `skills.implemented` is `false` and the block
carries an additive `unsupported_on_postgres: true` plus an
`unsupported_reason` naming the hard 501 and the tracking issue. The
`skills.tools` list is unchanged, so a client reading it for the canonical
tool names is unaffected. On sqlite nothing changes.

### What still returns 501 on postgres

Of the **98 unique production URL paths** (over **111 `.route(...)`
registrations in `src/lib.rs`**, surfaced through
`/api/v1/capabilities`), **84 are served on a postgres-backed daemon
and 13 are fully fail-closed** — every HTTP method on those 13 paths
returns a uniform `501 NOT IMPLEMENTED`. The gate FAILS CLOSED by
design: an un-migrated handler can never fall through to the empty
in-memory scratch SQLite database that `bootstrap_serve` opens against
`--db`, so the worst case on Postgres is a loud 501, never a silent
read/write against the wrong database (data-integrity North Star:
degrade, never corrupt). This inventory is pinned against regression by
`tests/pg_supported_route_inventory_gate_2799.rs`, which freezes the
exact 84-supported / 13-fully-501 partition and fails CI if the router
and the `postgres_endpoint_supported()` allow-list ever drift.

> **v1.0.0 update ([#3064](https://github.com/alphaonedev/ai-memory-mcp/issues/3064)).**
> Four routes that previously 501'd on Postgres now SAL-dispatch and are
> **supported** — `memory_verify` (`/api/v1/memory_verify`),
> `memory_dependents_of_invalidated`
> (`/api/v1/memory_dependents_of_invalidated`), `memory_export_reflection`
> (`/api/v1/memory_export_reflection`), and `memory_replay`
> (`/api/v1/memory_replay`). This moved the partition from 61/21 to 65/17.
> Lane L-PGP (2026-09-05) then opened the bare `/api/v1/find_paths` alias,
> which `src/lib.rs` routes to the SAME already-supported
> `handlers::kg_find_paths` handler — an allow-list omission, not a
> missing SAL method. Partition 66/17 -> 67/16. `memory_smart_load`
> followed (67/16 -> 68/15): its family PICK is a pure function of the
> intent string and its family-tagged READ is the SAME SAL `list` +
> `Filter::metadata_eq` path the already-supported `memory_load_family`
> uses, shared through one helper rather than duplicated.
> `memory_calibrate_confidence` followed (68/15 -> 69/14) on the SAL
> `calibrate_confidence_report` method: the pg
> `confidence_shadow_observations` table has shipped in the bootstrap
> schema since v0.7.0, so the sweep needed a port, not a new relation.
> **Caller-gate caveat.** That port deliberately reproduced the sqlite
> sweep's existing posture, and that posture has NO caller gate on
> either backend: the aggregation spans every namespace, so the report
> discloses per-namespace names and aggregate confidence statistics to
> any caller who can reach the route. Opening the route on postgres
> did not widen that exposure — the same report was already reachable
> on a sqlite daemon — but it does mean a postgres deployment now
> shares it. Tracked in [#3507](https://github.com/alphaonedev/ai-memory-mcp/issues/3507); the fix belongs on BOTH backends
> at once, exactly as with `/api/v1/share` and #3379.
> `memory_atomise` followed last (69/14 -> 70/13) with NO port at all: its
> HTTP surface never had storage access to port — the call site owns no
> `AtomiseToolHandler`, so every HTTP call terminates in the tier-locked
> advisory envelope before touching a database, identically on both
> backends. A 501 there was the LESS truthful answer, since it implied the
> route works on a sqlite daemon.
> The remaining 13 fully-501 paths below are the accepted v1.0.0 gaps.

**The 13 fully-501 paths (honest v1.0 gaps — do NOT expect these to
work on Postgres; closing them is tracked under the v1.x Postgres
surface-parity EPIC [#2803](https://github.com/alphaonedev/ai-memory-mcp/issues/2803)
and [#3064](https://github.com/alphaonedev/ai-memory-mcp/issues/3064)):**

- **Agent Skills surface** — `/api/v1/skill/*` (8 paths): postgres ships
  no skills table (`migrate_v82` is a version-stamp no-op). *(v1.x:
  postgres skills storage.)* The **exact** unsupported surface — every
  HTTP method on each of these 8 paths returns `501 NOT IMPLEMENTED` on a
  postgres-backed daemon, and the 9 `memory_skill_*` MCP tools they mirror
  are **SQLite-only**; they read and write `app.db`, never the postgres
  store, so a postgres deployment has no skills plane at all:

  | HTTP path | Methods | MCP tool |
  |---|---|---|
  | `/api/v1/skill/register` | `POST` | `memory_skill_register` |
  | `/api/v1/skill/list` | `GET` | `memory_skill_list` |
  | `/api/v1/skill/{id}` | `GET`, `DELETE` | `memory_skill_get`, `memory_skill_delete` |
  | `/api/v1/skill/{id}/resource` | `GET` | `memory_skill_resource` |
  | `/api/v1/skill/{id}/export` | `POST` | `memory_skill_export` |
  | `/api/v1/skill/{id}/promote` | `POST` | `memory_skill_promote_from_reflection` |
  | `/api/v1/skill/{id}/compose` | `POST` | `memory_skill_compositional_context` |
  | `/api/v1/skill/{id}/retire` | `POST` | `memory_skill_retire` |

  Operators running postgres MUST NOT plan on the skills plane in v1.0:
  it is a hard 501, not a degraded mode. Use a sqlite-backed daemon for
  skills, or wait for the v1.x postgres skills storage.
- **`/api/v1/share`** — blocked on
  [#3379](https://github.com/alphaonedev/ai-memory-mcp/issues/3379), not on a
  missing pg SAL method. `mcp::tools::share::handle_share` applies **no
  caller-owns-source gate at all**, so a postgres port must choose a
  `CallerContext` for the source read: `for_admin` would faithfully
  reproduce that hole as a cross-tenant read primitive, and the
  header-derived caller would close it while making postgres deliberately
  stricter than sqlite on a data-plane write. The sqlite gate is fixed
  first (#3379); the route then opens on BOTH backends together, so they
  converge on the safe semantics instead of diverging. *(v1.x.)*
- **`memory_*` MCP-parity routes with no pg SAL method / app.db binding**
  (4 paths): `memory_subscription_replay`,
  `memory_subscription_dlq_list`, and `memory_rule_list` +
  `memory_check_agent_action` — the last two 501 only the governance
  **INSPECTION / read** API because postgres ships no `governance_rules`
  table (governance **enforcement** itself works on Postgres).
  *(v1.x: pg SAL methods + governance_rules table.)* Note `memory_verify`,
  `memory_replay`, `memory_export_reflection`, and
  `memory_dependents_of_invalidated` are **no longer** in this set — they
  SAL-dispatch on Postgres as of #3064 (compact link-verify rides
  `MemoryStore::verify_link`; `/api/v1/links/verify` is also supported).

### Tools unavailable on the PostgreSQL backend (v1.0.0)

The path table above is REST-centric. The same gaps expressed as **MCP
tools** are listed here, because that is how most callers reach
ai-memory. On a **postgres deployment these tools are unreachable via
any interface**:

- their **REST mirror returns `501 NOT IMPLEMENTED`** (the documented
  fail-closed envelope) on a postgres-backed daemon, and
- the **stdio MCP loop is SQLite-only** (`ai-memory mcp` always opens a
  local rusqlite connection — it never talks to postgres — so a postgres
  deployment serves MCP clients through the HTTP daemon, where the 501
  applies).

This is an **accepted v1.0.0 limitation** — a loud, safe 501, never a
silent write to the wrong database (data-integrity North Star: degrade,
never corrupt). SAL migration for the remaining tools is tracked for a
future release under
[#3064](https://github.com/alphaonedev/ai-memory-mcp/issues/3064) (the
v1.x Postgres surface-parity EPIC is
[#2803](https://github.com/alphaonedev/ai-memory-mcp/issues/2803);
postgres skills storage specifically is
[#2804](https://github.com/alphaonedev/ai-memory-mcp/issues/2804)).

**14 MCP tools are unavailable on a postgres-backed daemon** — the 9
`memory_skill_*` tools plus 5 others:

| MCP tool | REST mirror (501 on postgres) | Notes |
|---|---|---|
| `memory_skill_register` | `POST /api/v1/skill/register` | Skills plane — postgres ships no skills table (`migrate_v82` no-op). |
| `memory_skill_list` | `GET /api/v1/skill/list` | Skills plane. |
| `memory_skill_get` | `GET /api/v1/skill/{id}` | Skills plane. |
| `memory_skill_delete` | `DELETE /api/v1/skill/{id}` | Skills plane. |
| `memory_skill_resource` | `GET /api/v1/skill/{id}/resource` | Skills plane. |
| `memory_skill_export` | `POST /api/v1/skill/{id}/export` | Skills plane. |
| `memory_skill_promote_from_reflection` | `POST /api/v1/skill/{id}/promote` | Skills plane. |
| `memory_skill_compositional_context` | `POST /api/v1/skill/{id}/compose` | Skills plane. |
| `memory_skill_retire` | `POST /api/v1/skill/{id}/retire` | Skills plane. |
| `memory_share` | `POST /api/v1/share` | Blocked on [#3379](https://github.com/alphaonedev/ai-memory-mcp/issues/3379) (sqlite has no caller-owns-source gate), not on a missing pg SAL method — see the path list above. |
| `memory_subscription_replay` | `POST /api/v1/memory_subscription_replay` | No pg SAL method — `app.db`-bound. |
| `memory_subscription_dlq_list` | `POST /api/v1/memory_subscription_dlq_list` | No pg SAL method — `app.db`-bound. |
| `memory_rule_list` | `POST /api/v1/memory_rule_list` | Governance **inspection/read** only (no `governance_rules` table); enforcement itself works on postgres. |
| `memory_check_agent_action` | `POST /api/v1/memory_check_agent_action` | Governance **inspection/read** only; enforcement itself works on postgres. |

The 9 `memory_skill_*` tools map onto **8** `/api/v1/skill/*` paths
(`/api/v1/skill/{id}` serves both `memory_skill_get` via `GET` and
`memory_skill_delete` via `DELETE`). `/api/v1/capabilities` discloses
the same fact at runtime: on postgres, `skills.implemented` is `false`
with an additive `unsupported_on_postgres: true` /
`unsupported_reason` (states the hard-501 failure mode).

The bare legacy alias `/api/v1/find_paths` is **no longer** fully-501: as
of [#3064](https://github.com/alphaonedev/ai-memory-mcp/issues/3064) lane
L-PGP it is allow-listed alongside its canonical twin
`/api/v1/kg/find_paths` (both paths are wired to the same
`handlers::kg_find_paths` handler, which dispatches through
`MemoryStore::find_paths` on postgres), and the arithmetic that
reconciles **14 unavailable tools** with **13 fully-501 paths** is the
skills mapping noted above: 9 `memory_skill_*` tools ride 8
`/api/v1/skill/*` paths, so 9 + 5 tools correspond to 8 + 5 paths.

### SQLite-only substrate planes on a postgres daemon

These are NOT route-gated 501s — they are capability gaps in the
substrate below the route layer. They are listed here so a postgres
operator is never silently uncovered (data-integrity North Star:
disclose, never let an operator believe a plane is protected when it is
not).

- **Persona mint / read** — `memory_persona` and
  `memory_persona_generate` are typed on a `rusqlite::Connection`
  (`crate::mcp::tools::persona`, `crate::persona::get_latest_persona`,
  `crate::hooks::post_reflect::auto_persona::PersonaGenerator`). The
  postgres store carries the persona SCHEMA (the `persona_version` /
  `entity_id` columns and `idx_personas_by_entity` exist from
  `MIGRATION_V36_PERSONA`), but there is no postgres executor or reader,
  so auto-persona never runs on a postgres-backed daemon. *(v1.x: a SAL
  `persona_latest` method + a typed `UnsupportedCapability` refusal so
  the gap is a loud error rather than a missing behaviour.)*

- **Erasure COLD TIER (bundle / quarantine / reconcile)** —
  `crate::erasure::archive_sync` resolves its bundle directory from
  `conn.path()` (`resolve_dir_for_conn`), so it is structurally
  SQLite-bound. Two consequences on postgres:
  - `archive_restore` for a row missing from `archived_memories` returns
    `Ok(false)` permanently, where sqlite RE-MATERIALIZES the row from a
    verified erasure bundle inside the same transaction (self-heal after
    partial DB loss);
  - the purge-intent refusal (`is_purge_intended`) that sqlite performs
    before a bundle restore has no postgres counterpart.

  The crypto-erase INVARIANT itself is NOT missing on postgres —
  `PostgresStore::forget` performs the identical envelope destroy-marker
  update and emits signed `substrate.crypto_erase` events. What is
  sqlite-only is the standalone per-id `crypto_erase_and_attest` funnel
  and the cold tier above. *(v1.x: parameterize the erasure store over a
  backend-agnostic DB reference.)*

Conversely, several surfaces that once 501'd on Postgres are now
supported: `kg_query` / `kg_invalidate` / `kg_timeline` traverse all 9
relations, `/api/v1/capabilities` reports the `kg_backend` field,
verbose recall carries `latest_link_attest_level`, and
`verify-audit-trail --store-url` verifies the postgres audit chain. As
of #3064, `memory_verify`, `memory_replay`, `memory_export_reflection`,
and `memory_dependents_of_invalidated` also SAL-dispatch on Postgres.

The route gate retains its 501 envelope as a safety net for:

- Unknown / future endpoints not yet in the allow-list.
- Operator-installed handlers (custom plugins) that have not been
  classified.

Two **degraded-mode** behaviors remain documented but do not block
endpoint availability:

- `execute_pending_action` payload-replay (the post-Approved write
  fanout) — sqlite-only. Postgres-backed daemons return 200 +
  `{approved: true, executed: false}` on consensus threshold; the
  approving caller re-issues the underlying write via the standard
  CRUD path. The full state machine runs identically on both
  backends — only the auto-replay step is gated.
- Federation SEND-side fanout that rides sqlite-only fed-tracker
  state: archive / restore / purge / pending-decision broadcast. (The
  RECEIVE lane is a separate concern — archives / restores are
  trait-covered on a pg receiver since #3075; see the coverage table
  above.)
  Memories / deletions / links / sync_push core round-trip through
  the trait. Postgres operators relying on multi-node consistency
  for these subcollections should poll peers or pin sqlite for v0.7.0.

Schema parity at v109 means `ai-memory migrate` sqlite → postgres
carries every row across cleanly.

The recall **score breakdown** is the same 6-factor formula on both
backends:

```
score = semantic_weight * cosine
      + (1 - semantic_weight) * fts_norm
      + priority * 0.05
      + access_count * 0.01
      + confidence * 0.20
      + tier_bonus
      + recency_factor
```

(Wave 1 Stream A's `tests/recall_scoring_parity.rs` pins this
contract — same query, same top-K, same per-factor breakdown
within FP tolerance.)

### Federation subcollection coverage on a PostgreSQL receiver

When a PostgreSQL-backed daemon is the **receiver** on a federated
`/sync/push`, **every** subcollection is now **APPLIED** — trait-covered,
with the postgres funnel running the SAME `receive_auth` verdict the
sqlite funnel runs before writing through the `MemoryStore` trait
([#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075)
completed the migration). The `unsupported_on_postgres` field remains on
the wire and reports **0**: it is the honest, sender-visible non-ack
counter, and a future subcollection that lands without a postgres apply
must report itself there rather than being silently dropped.

| Subcollection | Federated lane | Postgres receiver | Tracked |
|---|---|---|---|
| `memories` | Memory replication | **applied** | — |
| `deletions` | Federated delete | **applied** | [#2488](https://github.com/alphaonedev/ai-memory-mcp/issues/2488) |
| `links` | Link replication | **applied** | — |
| `signals` | Signed inter-agent signals | **applied** | [#1718](https://github.com/alphaonedev/ai-memory-mcp/issues/1718) |
| `action_transitions` | Coordination-action CAS | **applied** | [#1718](https://github.com/alphaonedev/ai-memory-mcp/issues/1718) |
| `pendings` | Governance PENDING-action broadcast | **applied** (since [#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075)) | [#2478](https://github.com/alphaonedev/ai-memory-mcp/issues/2478) / [#2529](https://github.com/alphaonedev/ai-memory-mcp/issues/2529) |
| `pending_decisions` | Governance pending-DECISION broadcast | **applied** (since [#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075)) | [#2478](https://github.com/alphaonedev/ai-memory-mcp/issues/2478) / [#2532](https://github.com/alphaonedev/ai-memory-mcp/issues/2532) |
| `checkpoints` | Federated commit-checkpoint RESOLUTION (the separation-of-duties freeze anchor) | **applied** (since [#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075)) | [#125](https://github.com/alphaonedev/ai-memory-mcp/issues/125) / FED-RQ-01 [#1936](https://github.com/alphaonedev/ai-memory-mcp/issues/1936) |
| `archives` | Archive fanout (soft move into `archived_memories`) | **applied** (since [#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075)) | [#2447](https://github.com/alphaonedev/ai-memory-mcp/issues/2447) |
| `restores` | Restore fanout (archive -> live) | **applied** (since [#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075)) | [#2447](https://github.com/alphaonedev/ai-memory-mcp/issues/2447) / [#1848](https://github.com/alphaonedev/ai-memory-mcp/issues/1848) |
| `namespace_meta` | Governance-STANDARD (namespace-standard rebind) | **applied** (since [#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075)) | [#2479](https://github.com/alphaonedev/ai-memory-mcp/issues/2479) |
| `namespace_meta_clears` | Governance-STANDARD clear | **applied** (since [#3075](https://github.com/alphaonedev/ai-memory-mcp/issues/3075)) | [#2479](https://github.com/alphaonedev/ai-memory-mcp/issues/2479) |

What this means for an operator:

- **An APPLIED lane carries the sqlite receiver's authorization,
  unchanged.** The governance-STANDARD lanes route through the SAME
  backend-blind `receive_auth::inbound_namespace_meta_authorized` verdict
  the sqlite funnel calls — including the #2479 Amendment E
  UNCONDITIONAL refusal on the global `*` standard for any peer that did
  not declare `**`, the declared-parent check, and the #2536
  deep-descendant probe. A refusal is reported to the sender in the
  additive `namespace_meta_refused` counter, alongside
  `namespace_meta_applied` / `namespace_meta_cleared`. The archive /
  restore lanes carry the #2447 by-id confinement on the row's STORED
  namespace (resolved through a scalar projection, fail-closed on an
  unresolvable probe) and, on `restores[]`, the #1848 / G30
  forget-tombstone gate — so a peer still cannot undo a local forget by
  pushing a restore, on either backend. Their counters are `archived` /
  `restored`. The `checkpoints` lane carries the FULL FED-RQ-01 chain: the
  resolved-only filter, the #2708 claimed-AND-stored namespace confinement, the
  `AI_MEMORY_FED_REQUIRE_CHECKPOINT_SIG` (#125) verification of the resolver's
  attestation against the resolver's locally-ENROLLED key (never the wire
  `resolver_pubkey`), the L5 substrate-reserved-anchor refusal, and
  first-resolution-wins. The receiver NEVER re-signs — the sender's
  `signature` / `resolver_pubkey` are persisted verbatim, which is what keeps
  the freeze anchor verifiable downstream. Counters: `checkpoints_applied` /
  `checkpoints_conflicted`.
  The governance-QUEUE lanes carry the #2529 status refusals (a wire row
  claiming a terminal status is refused; a replay cannot clobber a
  locally-decided row), the #1920 authorship gate, the #2478
  effect-namespace gate (whose subject is the UNION of every namespace the
  EXECUTION would touch, not the row's declared namespace), the #3278
  payload secret screen, the hardened `approve_with_approver_type` on the
  APPROVE arm, and the #2720 decider rebinding on the REJECT arm.
  Counters: `pendings_applied` / `pending_decisions_applied`.
- **A refusal is reported, never silently dropped.** Every gate's refusal
  increments a sender-visible counter (`skipped`, or the additive
  `namespace_meta_refused`), so a heterogeneous federation never mistakes
  "not applied" for "applied" (data-integrity North Star: fail closed,
  disclose, never corrupt). This is not bypassable by an inbound peer.
- **Single-node deployments and sqlite-receiver deployments are
  unaffected.** Every lane applies on both backends, and the same
  governance and checkpoint operations also remain reachable on a
  postgres daemon through its LOCAL surfaces (governed by local authz
  rather than peer scope).
- **The receive-side signature/authority gates hold on every lane, on
  both backends.** They are the SAME shared `receive_auth` verdicts — a
  postgres receiver does not carry a second implementation that could
  drift from the sqlite one.

## Performance notes

### pgvector HNSW

The postgres adapter creates an HNSW index on `memories.embedding`
during `schema-init`:

```sql
CREATE INDEX IF NOT EXISTS memories_embedding_hnsw
    ON memories USING hnsw (embedding vector_cosine_ops);
```

Default tuning is the pgvector default (`m=16`, `ef_construction=64`).
For corpora >1M memories, raising `ef_construction` to 128 at index
build time and `hnsw.ef_search` to 80 at query time is the standard
recommendation; the v0.7.0 release does not yet expose these as
`ai-memory schema-init` flags — set them via SQL post-bootstrap.

### AGE Cypher vs CTE fallback

The four KG operations dispatch on the `KgBackend` tag the postgres
adapter probes at connect time:

| Op | AGE 1.7.0 (executed engine) | CTE / other | Speedup at depth=5 |
|---|---|---|---|
| `kg_query` | AGE Cypher `MATCH (a)-[*1..d]->(b) WHERE a.id = $1` | recursive `WITH` join (fallback) | ≥30% threshold in the manual `benches/age_vs_cte.rs` bench (not run in CI) |
| `kg_timeline` | AGE Cypher `MATCH ... WHERE valid_from < $1 AND (valid_until IS NULL OR valid_until > $1)` | recursive temporal join (fallback) | not measured (the bench covers `kg_query` only) |
| `kg_invalidate` | AGE Cypher `MATCH ... SET valid_until = $1` | `UPDATE memory_links` (fallback) | parity |
| `find_paths` | **relational recursive-CTE (bounded BFS) on both `KgBackend` values** — not AGE Cypher (#2582 / #3297) | (this **is** the production engine) | n/a (no AGE walk) |

`benches/age_vs_cte.rs` exits non-zero if AGE is reported as engaged
but the AGE p95 is **not** at least 30% faster than the CTE p95, measured
on a 200-node / ~800-edge fixture at depth 5. It is a manually run bench:
it skips itself when no Postgres+AGE URL is set and no CI job runs it
(see `PERFORMANCE.md` §"AGE-vs-CTE speedup"). The comparison is honest about AGE vs CTE
on the **same** postgres host — comparing AGE-on-postgres to
CTE-on-sqlite is a different question and not the speedup we claim.

### AGE projection mode (sync vs deferred) — #1735

Postgres link writes project edges into the AGE `memory_graph` so Cypher
traversals see them. `AI_MEMORY_AGE_PROJECTION_MODE` selects the posture
(postgres-only; SQLite ignores it):

- `sync` (default) runs the inline `project_link_into_age` Cypher MERGE
  inside the link-write transaction — byte-identical to the
  pre-#1735 behaviour.
- `deferred` enqueues a `kg_projection_outbox` row (schema v69) in the
  same transaction as the relational `memory_links` INSERT and skips the
  inline MERGE; a cold drainer worker (spawned by `serve`, with a
  drain-once boot-recovery pass plus an interval loop) projects the
  pending rows into `memory_graph` out-of-band, taking the synchronous
  AGE round-trips off the link-write hot path. Failed projections retry
  up to `MAX_AGE_PROJECTION_ATTEMPTS` then quarantine.

Under `deferred`, postgres `find_paths` routes through the
always-current relational recursive-CTE so reads stay read-your-own-write
correct during the projection window; `kg_query` / `kg_timeline` may
observe a bounded staleness window until the drainer catches up.
Observability: `ai_memory_age_projection_{pending_depth,failed_total,quarantined_total}`.
Resolved via `AppConfig::resolve_storage()` (env > `[storage].age_projection_mode`
> compiled `sync`).

### Connection pool

The postgres adapter uses sqlx's connection pool. The defaults are
min=2, max=16, with a 30-second connection-acquire timeout. For
high-fanout multi-tenant deployments, raise `max` to 32-64; for
single-daemon deployments the defaults are appropriate. Pool sizing and
the acquire timeout are exposed via three env vars (each resolved by
`AppConfig::resolve_pg_pool()`, env > `[storage]`-adjacent config field
> compiled default):

| Env var | Default | Effect |
|---|---|---|
| `AI_MEMORY_PG_POOL_MAX` | `16` (`DEFAULT_MAX_CONNECTIONS`) | `PgPoolOptions::max_connections` ceiling |
| `AI_MEMORY_PG_POOL_MIN` | `2` (`DEFAULT_MIN_CONNECTIONS`) | `PgPoolOptions::min_connections` warm floor |
| `AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS` | `30` (`DEFAULT_ACQUIRE_TIMEOUT_SECS`) | `PgPoolOptions::acquire_timeout`, whole seconds |

Non-positive / unparseable values fall through to the compiled default.

### Migration advisory lock — connect latency under contention (#3519 / #3525)

Every `PostgresStore::connect` takes a session-scoped advisory lock before it
reads `schema_version`, so that only one process runs the schema ladder at a
time. Before v1.0.0 that wait was a blocking `SELECT pg_advisory_lock($1)`,
which is a data-tier availability defect: a waiter blocks *inside* an in-flight
statement and therefore holds a transaction snapshot, while the holder's ladder
runs `CREATE INDEX CONCURRENTLY`, whose phase 2/3 waits for exactly those
snapshots to end. The cycle closes through the application, so PostgreSQL's
deadlock detector never fires and every process in it hangs indefinitely —
reproduced on the certified tier with as few as **four** concurrent boots
against one fresh database. #3519 replaced the blocking wait with a poll of
short `pg_try_advisory_lock` probes, each its own immediately-returning
statement, so a waiter pins no snapshot and can never stall a peer's index
build. If you are diagnosing a stuck bootstrap, `pg_locks` (`locktype =
'advisory'`) plus `pg_stat_activity` will show the holder and the queue.

Polling trades wake-up latency for that snapshot safety — a waiter learns the
lock is free at its next probe, not the instant it is released — so what matters
is not when the first probe happens but the RATIO between consecutive probes,
because that ratio bounds how far past the actual release a waiter can sleep.
The probe gap is therefore a fraction of the wait already served:
`sleep = clamp(elapsed / 8, 5 ms, 1000 ms)` (#3525). The first probe is
immediate, so a single connector never sleeps at all; the first re-probe follows
after 5 ms; and the gap widens with the wait, bounding the overshoot at ~12.5 %
of the elapsed wait rather than the ~100 % a doubling ladder allows. Once a wait
passes ~8 s the gap is one probe per second and stays there, so the steady-state
cost is one trivial `pg_try_advisory_lock` per waiter per second even when a
whole fleet boots together. A waiter that rides the entire wait budget issues
roughly 1,845 probes, about 41 more than the previous doubling schedule — each a
shared-memory lock-table check with no I/O.

Measured on the certified tier at 4-way concurrency against an already-migrated
database, this returns the median contended connect to within ~3 % of its
pre-#3519 latency (p90 within ~10 %) without reintroducing the blocking wait.
The residual is the price of polling and is not zero.

The **total** wait is bounded and independent of this schedule: a caller that
does not obtain the lock within `MIGRATION_LOCK_WAIT_TIMEOUT_MS` (two full
`INDEX_BUILD_TIMEOUT_MS` budgets, i.e. the longest legitimate ladder a holder
can run) fails closed with a clear, retryable refusal naming the lock key and
the elapsed wait. It never hangs, and a refusing peer has applied nothing.
### Deadlock handling — SQLSTATE `40P01` / `40001` ([#3520](https://github.com/alphaonedev/ai-memory-mcp/issues/3520))

A PostgreSQL-backed fleet has two kinds of session touching the same
relations at the same time: ordinary **writers** (a `size_gc` eviction, a
`forget`, an `archive`, a `delete` — each one transaction spanning several
tables) and **booting daemons**, because `PostgresStore::connect` replays the
bundled idempotent schema on every start and self-heal. Those two can take
the same two relation locks in opposite orders, and PostgreSQL resolves the
cycle by aborting one side. Before v1.0.0 #3520 the aborted side was the
writer, and the store surfaced the abort verbatim:

```
BackendUnavailable { backend: "postgres",
  detail: "size_gc delete victim: error returned from database: deadlock detected" }
```

Two independent changes address it, and they compose:

**1. The bootstrap no longer takes relation-level DDL locks on a migrated
database.** `CREATE INDEX IF NOT EXISTS` takes a `ShareLock` on the table
*before* it discovers the index already exists — so ~70 such statements
locked ~40 relations on every boot, for nothing, and `ShareLock` conflicts
with the `RowExclusiveLock` every writer holds. `connect` now asks the
catalog once (`pg_class` / `pg_extension` — catalog reads only, no relation
locks) which of the script's objects already exist, and replays only the
statements whose object is genuinely absent. On a fully-migrated database no
`CREATE TABLE` and no `CREATE INDEX` survives, so **connecting takes no
relation-level DDL lock at all**. The script stays idempotent and
self-healing (a missing index is still created), the migration ladder is
untouched, and a fresh database still receives every statement.
Definition-carrying statements (`CREATE OR REPLACE VIEW` / `FUNCTION`, the
`DO` corruption-refusal block) are never skipped — existence does not imply
currency — and they are not part of this class: replacing a view takes
`AccessExclusiveLock` on the *view*, and only `AccessShareLock` on the tables
it reads, which does not conflict with a writer's `RowExclusiveLock`. A
catalog probe that itself fails degrades to replaying the full script, i.e.
exactly the pre-#3520 boot.

**2. A writer that still loses a race is retried, not failed.** On `40P01`
(`deadlock_detected`) and `40001` (`serialization_failure`) PostgreSQL has
already rolled the whole transaction back atomically, so re-running it is a
first attempt against an unchanged database, never a partial replay. The
store's destructive transaction funnels — `size_gc`, `run_gc`, `forget`,
`archive_by_ids`, `archive_restore`, `delete` — route through one shared
bounded-retry driver:

| Constant | Value | Meaning |
|---|---|---|
| `TX_RETRY_MAX_ATTEMPTS` | `3` | total attempts, first try included |
| `TX_RETRY_BASE_BACKOFF_MS` | `20` | backoff before the first retry, doubled per attempt |
| `TX_RETRY_MAX_BACKOFF_MS` | `320` | ceiling for the doubling backoff |
| `TX_RETRY_JITTER_PERCENT` | `50` | symmetric jitter, so a fleet's victims do not re-collide |

There is no env knob: the budget is a few tens of milliseconds and a
deployment that needs it tuned has a different problem. Every retry logs at
`WARN` under the `store::postgres::tx_retry` target with the SQLSTATE and the
attempt number, so `RUST_LOG=store::postgres::tx_retry=warn` shows exactly
how often a fleet is colliding:

```
WARN store::postgres::tx_retry: #3520: postgres rolled this transaction back as a
     concurrency victim; retrying op="size_gc victim tx" sqlstate="40P01" attempt=1
     max_attempts=3 backoff_ms=27
```

Two properties are load-bearing and deliberate:

* **Classification is structural, never textual.** The decision reads the
  SQLSTATE the driver reported (now carried on
  `StoreError::BackendUnavailable`), not the rendered message. Message text
  is an operator-facing rendering that changes across server versions and
  locales; branching control flow on it is how a transient abort gets
  mistaken for a permanent one.
* **The budget is bounded and the terminal state is fail-CLOSED.** After
  three attempts the original `BackendUnavailable` is returned unchanged, so
  a genuinely wedged database still produces a prompt, honest refusal — never
  a silent partial application and never an unbounded stall. Only these two
  SQLSTATEs are retried: `55P03` (`lock_not_available`), a constraint
  violation, or a disk-full each fail on the first attempt, as they should.

## Troubleshooting

### AGE not installed

A missing `age` extension is non-fatal — `ai-memory schema-init`
completes, reports `age_projection_created: false` in its `--json`
output, and the daemon serves KG queries through the recursive-CTE
fallback. Install AGE (see "Install" above) and re-run `schema-init`
to enable the Cypher path. The `vector` extension is **not** optional
— pgvector is required for embeddings, and its absence aborts the
bootstrap.

### Old postgres schema version detected

If you're pointing at a v0.7-alpha postgres database (schema v15),
run `ai-memory schema-init --store-url postgres://…` with a current
binary — opening the store applies the upgrade ladder to v109
idempotently. (See `migration-v0.7.0-postgres.md` for the full
migration guide.)

### "could not find parameter $N" against a Cypher query

This is the historical AGE 1.5.0 + PG 16 binding quirk mentioned above
(the certified AGE 1.7.0 on PostgreSQL 19 is unaffected). ai-memory's production code never
hits it — if you see it, you're running a custom psql probe. Use the
AGE-recommended SQL-function shape:

```sql
SELECT * FROM cypher('memory_graph', $$
  MATCH (a)-[r:RELATED_TO]->(b)
  WHERE a.id = $node_id
  RETURN b
$$, $$ {"node_id": "abc123"} $$) AS (b agtype);
```

### "permission denied for schema ag_catalog"

The `aimemory` role needs `USAGE` on `ag_catalog`. The "Database
setup" section above grants it; if you bootstrapped by hand, run
`GRANT USAGE ON SCHEMA ag_catalog TO aimemory;` as the postgres
superuser.

### Recall scores differ between sqlite and postgres

If you observe this, file an issue and reference
`tests/recall_scoring_parity.rs` (Wave 1 Stream A). The contract is
that the same query returns the same top-K with the same per-factor
score breakdown within FP tolerance. Drift is a regression — the
parity test is the gate that prevents it.

## What's in scope vs out of scope (v0.7.0)

| | sqlite | postgres |
|---|---|---|
| Live daemon | ✓ (default) | ✓ (Wave 3) |
| Schema parity | v109 | v109 (`CURRENT_SCHEMA_VERSION` pinned in lockstep) |
| `link()` | ✓ | ✓ (Wave 1 Stream A) |
| `register_agent()` | ✓ | ✓ (Wave 1 Stream A) |
| Recall 6-factor scoring (SAL `search`) | ✓ | ✓ (Wave 1 Stream A) |
| `kg_query` / `kg_timeline` / `kg_invalidate` | CTE | AGE Cypher (CTE fallback) — sqlite-bound HTTP handlers in v0.7.0; trait routing in v0.7.x |
| `find_paths` | CTE (bounded BFS) | **relational CTE on both backends** (not AGE Cypher — #2582 / #3297) |
| HTTP CRUD on SAL trait (Wave-3 subset) | ✓ | ✓ (8 endpoints — see table above) |
| HTTP read paths (agents/stats/namespaces/taxonomy/archive/entities/inbox/subs) | ✓ | ✓ (Wave-3 Continuation — Phase 4 + 5) |
| HTTP KG handlers (kg_query/kg_timeline/kg_invalidate) | ✓ | ✓ (Wave-3 Continuation — Phase 5) |
| HTTP federation push/pull (sync/push, sync/since) | ✓ | ✓ (Wave-3 Continuation 2 — Phase 8) |
| HTTP audit chain emit + cross-restart sequence persistence | ✓ | ✓ (Wave-3 Continuation 2 — Phase 9) |
| HTTP full hybrid recall pipeline (FTS + pgvector + adaptive blend; pure read + out-of-band ledger fold) | ✓ | ✓ (Wave-3 Continuation 2 — Phase 10) |
| HTTP governance write paths (pending decide, namespace standard) | ✓ | ✓ (Wave-3 Continuation 2 — Phase 11) |
| HTTP full governance pipeline (multi-vote consensus + approver_type + inheritance walk on writes) | ✓ | ✓ (Wave-3 Continuation 3 — Phase 20) |
| HTTP forget / consolidate / contradictions / notify / gc / import / export / archive write paths | ✓ | ✓ (Wave-3 Continuation 3 — Phase 13/14/15/16/17/18/19) |
| `execute_pending_action` payload-replay on Approved | ✓ | sqlite-only — postgres returns `{approved: true, executed: false}`; caller re-issues underlying write |
| Federation SEND-side fanout (archive / restore / pending-decision broadcast) | ✓ | sqlite-only fed-tracker state (the RECEIVE lane for archives / restores is trait-covered since #3075) |
| Migration tool both directions | ✓ | ✓ |
| `schema-init` CLI | n/a (auto-create) | ✓ (Wave 1 Stream B) |
| `--store-url <URL>` flag on `serve` | ✓ (sqlite://) | ✓ (postgres://, postgresql://) |
| `--db` and `--store-url` mutual exclusion | ✓ (Wave 3) | ✓ (Wave 3) |
| `/api/v1/capabilities.storage_backend` | ✓ → `"sqlite"` | ✓ → `"postgres"` |
| Cross-backend live replication | ✗ | ✗ (v0.7.1+) |

## References

- Apache AGE 1.7.0 docs: https://age.apache.org/ (certified build: upstream PG19 branch commit c6b043d)
- pgvector 1.0.0 docs: https://github.com/pgvector/pgvector
- ai-memory v0.7.0 release notes: [`v0.7.0/release-notes.md`](v0.7.0/release-notes.html)
- A2A campaign Pages: https://alphaonedev.github.io/ai-memory-a2a-v0.7.0/
- Adapter-selection design: [`RUNBOOK-adapter-selection.md`](RUNBOOK-adapter-selection.html)
- Migration runbook: [`migration-v0.7.0-postgres.md`](migration-v0.7.0-postgres.html)
- F6 issue (in-flight Wave 1 closure): https://github.com/alphaonedev/ai-memory-mcp/issues/646

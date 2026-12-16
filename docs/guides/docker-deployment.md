<!--
Copyright 2026 AlphaOne LLC
SPDX-License-Identifier: Apache-2.0
-->
# Full-Spectrum Docker Deployment Guide (`ghcr.io/alphaonedev/ai-memory:1.0.1`)

> **Audience:** Human operators, DevOps/SRE teams, and autonomous AI agents (NHIs) deploying `ai-memory v1.0.1` (Patch 1, `schema v109`) via Docker or OCI containers.
> **Related:** [Agent-First Autonomous Setup Guide](agent-first-setup.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/agent-first-setup.html)) · [AI Agent User Guide](ai-agent-user-guide.md) ([HTML](https://alphaonedev.github.io/ai-memory-mcp/ai-agent-user-guide.html)) · [`llms.txt`](https://alphaonedev.github.io/ai-memory-mcp/llms.txt) · [`llms-full.txt`](https://alphaonedev.github.io/ai-memory-mcp/llms-full.txt)

---

## 1. What Ships Inside `ghcr.io/alphaonedev/ai-memory:1.0.1`

The official GHCR image (`ghcr.io/alphaonedev/ai-memory:1.0.1`, built from the repository [`Dockerfile`](../../Dockerfile)) compiles the exact full release binary declared in `scripts/release-features.sh` (`--features sal,sal-postgres`, plus default `sqlite-bundled`) and strictly verifies compiled capabilities during the image build via `scripts/assert-compiled-features.sh --strict`:

| Capability | Included in `ghcr.io/alphaonedev/ai-memory:1.0.1`? | Exact Technical Basis |
|---|---|---|
| **Enterprise Federation (PostgreSQL 19 + AGE + pgvector)** | **YES (100% compiled in)** | `--features sal,sal-postgres` using pure-Rust `sqlx` over `rustls` (zero `libpq` or system OpenSSL dependency). Supports `serve`, `schema-init`, `migrate`, `doctor --posture enterprise-federation` (`25/25`), quorum writes, mTLS, Ed25519 PoP attestation, 4-role separation, and Google A2A 1.0. |
| **Full Profile (`106` MCP Tools)** | **YES (100% compiled in)** | Override container command to `mcp --tier autonomous --profile full` (all `106` tools) or `--profile core` (`7` core tools + `memory_capabilities`). |
| **Full Security (`asi-hard`)** | **YES (100% compiled in)** | Set `AI_MEMORY_SECURITY_PROFILE=asi-hard` (`32/32` pinned knobs) and `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1` (boot-refusal gate on posture drift). |
| **Batman-Active Mode (Forms 1-7)** | **YES (100% compiled in)** | `--tier autonomous` (Forms 1, 3, 4), Form 5 confidence/shadow/decay env vars, Form 7 operator-signed rules (`rules keygen`, `rules sign-seed`, `rules enable`, `rules check`), and `curator --daemon` (Forms 1, 5, 6). |
| **Container Hardening & Supply Chain** | **YES** | Non-root `USER aimem` on `debian:bookworm-slim`, `STOPSIGNAL SIGTERM` (drains cleanly with `docker stop -t 90` / `stop_grace_period: 90s`), and Sigstore build-provenance attestation on the pushed OCI digest. |

Pull the image, verify its Sigstore provenance, and inspect compiled features:

```bash
docker pull ghcr.io/alphaonedev/ai-memory:1.0.1
```

```bash
gh attestation verify oci://ghcr.io/alphaonedev/ai-memory:1.0.1 --repo alphaonedev/ai-memory-mcp
```

```bash
docker run --rm ghcr.io/alphaonedev/ai-memory:1.0.1 features
```

---

## 2. Two Explicit Container Boundaries (Zero Surprises)

Before deploying in Docker, note two deliberate architecture boundaries:

1. **No database is bundled inside the `ai-memory` app container:**
   `ghcr.io/alphaonedev/ai-memory:1.0.1` is a lean `debian:bookworm-slim` runtime containing only `/usr/local/bin/ai-memory` and `ca-certificates` (for SQLite local-first mode, embedded SQLite lives inside `/data/ai-memory.db`). For containerized **PostgreSQL 19.0 + Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19) + pgvector 0.8.7**, pair the app container with the companion data-tier image in `deploy/docker-1461/Dockerfile.pg-age-vector` and `deploy/docker-1461/docker-compose.yml` (or connect to native PostgreSQL 19 hosts).
2. **Hardened security posture is activated via mounted keys/certs + env (never baked into the public image):**
   The image default is `ENTRYPOINT ["ai-memory"]`, `CMD ["serve", "--host", "0.0.0.0"]`, and `AI_MEMORY_DB=/data/ai-memory.db`. Because `ai-memory` fails closed on keyless non-loopback binds (`0.0.0.0`), running `docker run` without mounting credentials/TLS or overriding the command is refused by design. Activate Track 1 or Track 2 explicitly as shown below.

---

## 3. Track 1 in Docker: Singleton MCP (`--profile full` / `core`) + Batman-Active Mode (Forms 1-7)

Run `ai-memory` as an isolated stdio MCP server over Docker (`docker run -i --rm`) backed by persistent volumes for `/data` and `/home/aimem` (mount `/home/aimem` -- not `/home/aimem/.config/ai-memory` -- so Docker inherits the image's non-root `aimem:aimem` ownership and `rules keygen` can write `/home/aimem/.config/ai-memory/operator.key` without `EACCES`):

```json
{
  "mcpServers": {
    "memory": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-v", "ai-memory-data:/data",
        "-v", "ai-memory-home:/home/aimem",
        "-e", "AI_MEMORY_AGENT_ID=ai:my-agent@docker",
        "-e", "AI_MEMORY_AUTO_CONFIDENCE=1",
        "-e", "AI_MEMORY_CONFIDENCE_SHADOW=1",
        "-e", "AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE=1.0",
        "-e", "AI_MEMORY_CONFIDENCE_DECAY=1",
        "-e", "AI_MEMORY_PERMISSIONS_MODE=enforce",
        "-e", "AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=0",
        "-e", "AI_MEMORY_SECRET_SCREEN_MODE=refuse",
        "-e", "AI_MEMORY_APPEND_ONLY=1",
        "-e", "AI_MEMORY_DB_SYNCHRONOUS=FULL",
        "ghcr.io/alphaonedev/ai-memory:1.0.1",
        "--db", "/data/ai-memory.db",
        "mcp", "--tier", "autonomous", "--profile", "full"
      ]
    }
  }
}
```

Initialize Batman Form 7 operator-signed hard rules (`R001`-`R004`) inside the same volumes:

```bash
docker run --rm -v ai-memory-data:/data -v ai-memory-home:/home/aimem ghcr.io/alphaonedev/ai-memory:1.0.1 --db /data/ai-memory.db rules keygen
docker run --rm -v ai-memory-data:/data -v ai-memory-home:/home/aimem ghcr.io/alphaonedev/ai-memory:1.0.1 --db /data/ai-memory.db rules sign-seed --json
for r in R001 R002 R003 R004; do
  docker run --rm -v ai-memory-data:/data -v ai-memory-home:/home/aimem ghcr.io/alphaonedev/ai-memory:1.0.1 --db /data/ai-memory.db rules enable --id "$r" --sign --json
done
```

Verify Form 7 refusal (`result.decision == "refuse"`, `result.rule_id == "R001"`) and optionally launch the background curator container (always stop with `-t 90` / `stop_grace_period: 90s`):

```bash
docker run --rm -v ai-memory-data:/data -v ai-memory-home:/home/aimem ghcr.io/alphaonedev/ai-memory:1.0.1 --db /data/ai-memory.db rules check --kind filesystem_write --payload '{"path":"/tmp/probe.txt"}' --agent-id verify --json
```

```bash
docker run -d --name ai-memory-curator --stop-timeout 90 -v ai-memory-data:/data -v ai-memory-home:/home/aimem ghcr.io/alphaonedev/ai-memory:1.0.1 --db /data/ai-memory.db curator --daemon --interval-secs 300 --max-ops 100
```

---

## 4. Track 2 in Docker: Enterprise Federation Full Profile + Full Security (`asi-hard`) + Batman-Active Mode

Pair `ghcr.io/alphaonedev/ai-memory:1.0.1` with a separate **PostgreSQL 19.0 + Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19) + pgvector 0.8.7** service built from `deploy/docker-1461/Dockerfile.pg-age-vector` (complete reference stack in `deploy/docker-1461/docker-compose.yml`).

### 4.1 Build the Companion PG 19 + AGE + pgvector Data-Tier Image

`deploy/docker-1461/Dockerfile.pg-age-vector` intentionally carries zero hardcoded build defaults (fail-closed on missing pins). Source `deploy/docker-1461/provision/lib.sh` and pass all 6 pinned `--build-arg` values (or run `deploy/docker-1461/provision/10_build.sh`):

```bash
bash -euo pipefail -c '. deploy/docker-1461/provision/lib.sh && docker build --build-arg "PG_BASE_IMAGE=$PG_BASE_IMAGE" --build-arg "PG_MAJOR=$PG_MAJOR" --build-arg "PG_APT_VERSION=$PG_APT_VERSION" --build-arg "AGE_SOURCE_REPO=$AGE_SOURCE_REPO" --build-arg "AGE_SOURCE_COMMIT=$AGE_SOURCE_COMMIT" --build-arg "PGVECTOR_APT_VERSION=$PGVECTOR_APT_VERSION" -f deploy/docker-1461/Dockerfile.pg-age-vector -t "$PG_AGE_VECTOR_IMAGE" deploy/docker-1461'
```

### 4.2 Mount Custody Secrets Read-Only & Initialize Schema `v109`

Mount host-provisioned `0700` custody key directories, ECDSA P-256 (`prime256v1`) TLS/mTLS certs (never Ed25519 for PostgreSQL `SCRAM-SHA-256-PLUS` channel binding), mode-`0400` `store.url` (`AI_MEMORY_STORE_URL_FILE=/run/secrets/store.url` inside `enterprise-federation.env`), and `/etc/ai-memory/config.toml` (holding the top-level `api_key` required for non-loopback `serve --host 0.0.0.0`, since `api_key` is read from `config.toml` rather than an env var). Ensure host `0400`/`0700` secrets are readable by the container UID (own them by the `aimem` UID or pass `--user "$(id -u):$(id -g)"` matching the host owner of the secret files).

Bootstrap schema `v109` with only `AI_MEMORY_STORE_URL_FILE` and the PostgreSQL CA cert mounted (or pass `--env-file` together with `-v /etc/ai-memory/keys:/etc/ai-memory/keys:ro` so the `enforce_at_boot_pre_runtime` posture gate can verify custody keys):

```bash
docker run --rm --user "$(id -u):$(id -g)" -e AI_MEMORY_STORE_URL_FILE=/run/secrets/store.url -v /etc/ai-memory/store.url:/run/secrets/store.url:ro -v /etc/ai-memory/certs:/etc/ai-memory/certs:ro ghcr.io/alphaonedev/ai-memory:1.0.1 schema-init --json
```

### 4.3 Gate Boot on `25/25 PASS` & Start the Hardened Daemon (`--stop-timeout 90`)

Run `doctor --posture enterprise-federation --json` inside the exact container image and environment before starting `serve` (expect exit `0`, `"pass": true`, `25/25` checks PASS, `32/32` `asi-hard` knobs):

```bash
docker run --rm --user "$(id -u):$(id -g)" --env-file /etc/ai-memory/enterprise-federation.env -v /etc/ai-memory/config.toml:/home/aimem/.config/ai-memory/config.toml:ro -v /etc/ai-memory/store.url:/run/secrets/store.url:ro -v /etc/ai-memory/keys:/etc/ai-memory/keys:ro -v /etc/ai-memory/certs:/etc/ai-memory/certs:ro -v ai-memory-sidecar:/data ghcr.io/alphaonedev/ai-memory:1.0.1 doctor --posture enterprise-federation --json
```

Start the hardened Enterprise Federation daemon container with `config.toml` mounted (`api_key`), TLS cert/key + mTLS allowlist, `--quorum-peers` matching `AI_MEMORY_FED_QUORUM_PEERS` (plus `--quorum-ca-cert`, `--quorum-client-cert`, and `--quorum-client-key` for private-CA mTLS peer meshes), and `--stop-timeout 90` honoring the 90-second `SIGTERM` drain budget:

```bash
docker run -d --name ai-memory-fed --stop-timeout 90 --user "$(id -u):$(id -g)" -p 9443:9443 --env-file /etc/ai-memory/enterprise-federation.env -v /etc/ai-memory/config.toml:/home/aimem/.config/ai-memory/config.toml:ro -v /etc/ai-memory/store.url:/run/secrets/store.url:ro -v /etc/ai-memory/keys:/etc/ai-memory/keys:ro -v /etc/ai-memory/certs:/etc/ai-memory/certs:ro -v ai-memory-sidecar:/data ghcr.io/alphaonedev/ai-memory:1.0.1 --db /data/fed-pg-sidecar.db serve --host 0.0.0.0 --port 9443 --tls-cert /etc/ai-memory/certs/server.crt --tls-key /etc/ai-memory/certs/server.key --mtls-allowlist /etc/ai-memory/certs/mtls-allowlist.txt --quorum-peers https://fed-node-b.internal:9443 --quorum-ca-cert /etc/ai-memory/certs/ca.crt --quorum-client-cert /etc/ai-memory/certs/server.crt --quorum-client-key /etc/ai-memory/certs/server.key
```

For full dual-surface autonomous agent operation (local `106`-tool Batman-Active MCP + federated PG 19 HTTPS/mTLS + Ed25519 PoP), follow [Agent-First Autonomous Setup Guide](agent-first-setup.md) and [AI Agent User Guide](ai-agent-user-guide.md).

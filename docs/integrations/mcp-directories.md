---
layout: doc
---
# MCP Registries & External Directory Metadata (`#10740`, `#7252`)

This page is the single source of truth for external directory, package-registry, and MCP marketplace metadata describing **`ai-memory v1.1.0`** (`Apache-2.0`). All external listings must match the repo manifests ([`server.json`](../../server.json), [`glama.json`](../../glama.json), [`LICENSE`](../../LICENSE), [`README.md`](../../README.md)) and follow project claims discipline (`scripts/check-benchmark-claims.sh`, pinned `< 65%` TOON fixture invariant — never unpinned `"79%"`, `"17 MCP tools"`, `"161 tests"`, or `"MIT licensed"`).

---

## 1. Canonical Directory Metadata (`v1.1.0`)

| Field | Canonical Value |
|---|---|
| **Package / Registry ID** | `io.github.alphaonedev/ai-memory` (`server.json`, MCP schema `2025-12-11`) |
| **Version** | `1.1.0` (schema `v113` lockstep SQLite + PostgreSQL 19.0) |
| **License** | `Apache-2.0` (confirmed in root `LICENSE`) |
| **MCP Surface** | `8` advertised entries at `--profile core` (`7` core + `memory_capabilities`), `107` advertised entries at `--profile full` (`106` callable + `memory_capabilities`) |
| **HTTP / CLI / Doctor Surface** | `124` HTTP routes (`109` unique paths, `109/109` PG-supported), `105` `sal` / `103` default CLI subcommands, `29` `doctor` sections, `25` Enterprise Federation posture checks, `18` cert-removal controls, `41` `asi-hard` pinned knobs, `199` `config.toml` leaf keys, `32` `Memory` fields |
| **Canonical Benchmark Citation** | **`96.4%` Recall@5 (`482/500`)** on LongMemEval-S (binary-faithful keyword tier, `benchmarks/longmemeval/results.md`); **`77.33%` (`464/600`)** official `--check` validated on DolphinBench (`$0` memory-layer spend) |
| **TOON Wire-Format Wording** | Compact pipe-delimited TOON (`toon_compact`, mechanically held `< 65%` of JSON bytes on the pinned 5-memory fixture in `crates/ai-memory-core/src/toon/tests.rs`) |

### Copy-Paste Directory Summary (`<= 220` chars tagline + full blurb)

- **Short tagline (144 chars):**
  > Persistent, cryptographically attested local-first & federated memory substrate for AI agents over MCP, HTTP, CLI & Native A2A 1.0 (Apache-2.0).
- **Full directory summary:**
  > **ai-memory (`v1.1.0`, Apache-2.0)** — Persistent, cryptographically attested local-first & federated memory substrate for AI agents over MCP (`107` full / `8` core advertised entries), HTTP (`124` routes / `109` paths), CLI (`105`/`103` subcommands), and Native A2A 1.0 SSE push + JCS+JWS AgentCard. Zero memory content in context until recall; compact pipe-delimited TOON output (`toon_compact`); `96.4%` Recall@5 (`482/500`) on LongMemEval-S (binary-faithful keyword tier); PQC Phases 1–4 (`ML-KEM-1024`, `ML-DSA-87`, CNSA 2.0 TLS); M-13 anti-echo/Sybil quorum; supports singleton SQLite and Enterprise Federation on PostgreSQL 19.0 + Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19) + pgvector 1.0.0.

---

## 2. Registry & Directory Sync Status

| Registry / Directory | Manifest / Source | Status & Operator Action at `v1.1.0` Tag |
|---|---|---|
| **Official MCP Registry** | Root [`server.json`](../../server.json) (`version: "1.1.0"`, `ghcr.io/alphaonedev/ai-memory:1.1.0`) | Manifest aligned to `1.1.0`; publish entry at `v1.1.0` tag cut (operator-gated release step per `#7252`). |
| **Glama MCP Directory** | Root [`glama.json`](../../glama.json) | Clean (`Apache-2.0`, zero stale counts). |
| **crates.io / PyPI / npm / Homebrew / GHCR** | `.github/workflows/release.yml` + `publish-sdks*.yml` | Automated & Sigstore-attested on operator-cut `v1.1.0` tag. |
| **Fedora / EPEL COPR** | `alpha-one-ai/ai-memory` on `copr.fedorainfracloud.org` | Operator updates project description at `v1.1.0` tag using the canonical blurb above (replacing any pre-GA `MIT` / `17 MCP tools` / `97.8%` text). |
| **`mcp.so` (and downstream scrapers)** | External web UI (Cloudflare-gated, GitHub OAuth) | Repo metadata is 100% clean. External edit form is currently blocked upstream by `mcp.so`'s own missing-`tagline`-input validation bug (`code: -1, fieldErrors.tagline: expected <=220 characters`, `#10740`). Re-test via Claim/Edit after upstream fixes the form, applying the 144-char tagline and full blurb above. |

---

## 3. Canonical Registry Manifest Snippet (`server.json` & `glama.json`)

```json
{
  "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
  "name": "io.github.alphaonedev/ai-memory",
  "description": "Persistent memory for any AI — zero token cost until recall",
  "version": "1.1.0",
  "repository": {
    "url": "https://github.com/alphaonedev/ai-memory-mcp",
    "source": "github"
  },
  "packages": [
    {
      "registryType": "oci",
      "identifier": "ghcr.io/alphaonedev/ai-memory:1.1.0",
      "runtimeHint": "docker",
      "transport": {
        "type": "stdio"
      }
    }
  ]
}
```

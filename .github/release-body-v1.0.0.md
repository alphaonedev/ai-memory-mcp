<div align="center">

# ai-memory v1.0.0 GA — High-Assurance Cognitive Memory for AI Agents & Swarms

### The cryptographically attested, self-defending, recoverable cognitive memory substrate for AI agents, swarms, and enterprises.

**Every secure default is live.** **5 / 5 GA Trust Standards PASS.** **AI NHI Existence-Bet Certified YES.** **17 / 17 Boid Poisoning defenses shipped.** **§7 Enterprise-Federation `STATUS=LIVE` (`246fec10e`).** **3-Continent 1,000-NHI Cloud V&V 100% reproducible for peer review.**

[![crates.io](https://img.shields.io/crates/v/ai-memory?logo=rust&label=crates.io&color=e43717)](https://crates.io/crates/ai-memory)
[![PyPI](https://img.shields.io/pypi/v/ai-memory-mcp?logo=pypi&logoColor=white&label=PyPI&color=3776AB)](https://pypi.org/project/ai-memory-mcp/)
[![npm](https://img.shields.io/npm/v/%40alphaone%2Fai-memory?logo=npm&label=npm&color=cb3837)](https://www.npmjs.com/package/@alphaone/ai-memory)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Schema](https://img.shields.io/badge/schema-v109-6f42c1)
![Backends](https://img.shields.io/badge/backends-SQLite%20%7C%20PostgreSQL%2019%2BAGE%2Bpgvector-2ea44f)
![Standards](https://img.shields.io/badge/GA%20Standards-5%2F5%20PASS-16a34a)
![Cert](https://img.shields.io/badge/%C2%A77%20Enterprise--Fed-STATUS%3DLIVE-16a34a)

**[📓 Release Notes](https://alphaonedev.github.io/ai-memory-mcp/v1.0.0/release-notes.html) · [🗺️ What's New](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html) · [🧪 Test Results & Peer-Review Kit](https://alphaonedev.github.io/ai-memory-mcp/testing/) · [🏛️ Enterprise PG 19 Guide](https://alphaonedev.github.io/ai-memory-mcp/enterprise-federation-pg19.html) · [🛡️ §7 Certification](https://github.com/alphaonedev/ai-memory-mcp/blob/main/docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md) · [📜 Changelog](https://github.com/alphaonedev/ai-memory-mcp/blob/main/CHANGELOG.md)**

</div>

---

## 🚨 Read first — `v1.0.0` secure-default flips (breaking changes)

`v1.0.0` completes the **Gate 1′ — *defaults stop lying*** program. Controls that shipped advisory or off through `v0.10.0` now fail closed by default. Review this table before upgrading:

| Flip | New `v1.0.0` Default | Migration / Action |
|---|---|---|
| **Unknown config keys refused** ([#3715](https://github.com/alphaonedev/ai-memory-mcp/issues/3715)) | Unrecognized keys anywhere in `config.toml` refuse boot (`exit 78`) instead of being silently dropped. | Run **`ai-memory config check`** before upgrading. |
| **TLS-only daemon HTTPS & federation** ([#3705](https://github.com/alphaonedev/ai-memory-mcp/issues/3705), [#3709](https://github.com/alphaonedev/ai-memory-mcp/issues/3709)) | Plaintext `http://` listeners and `http://` federation peers are **refused unconditionally everywhere** (loopback included). `AI_MEMORY_FED_ALLOW_PLAINTEXT_PEERS=1` is removed and refuses boot. | Singleton `serve` auto-generates `<key_dir>/tls/local-ca.pem` on first boot. Non-singleton shapes require enterprise PKI (`--tls-cert`/`--tls-key` or `ai-memory tls import`). |
| **Surface-scoped agent attestation** ([#1985](https://github.com/alphaonedev/ai-memory-mcp/issues/1985)) | Unsigned HTTP `POST /api/v1/memories` (+`/bulk`) returns **`403 ATTESTATION_FAILED`**; MCP `memory_store` and CLI `store` stay permissive by default (operator-as-actor), while forged signatures fail closed everywhere. | Sign HTTP writes (RFC 8949 canonical CBOR + Ed25519) or set `AI_MEMORY_REQUIRE_AGENT_ATTESTATION=0` for a dev opt-out. |
| **Federation signatures, nonces & namespace scope** ([#1954](https://github.com/alphaonedev/ai-memory-mcp/issues/1954), [#2447](https://github.com/alphaonedev/ai-memory-mcp/issues/2447), [#3582](https://github.com/alphaonedev/ai-memory-mcp/issues/3582)) | Per-write content attestation (`AI_MEMORY_FED_REQUIRE_WRITE_SIG=1`), signal attestation, server-cert verification (`#2448`), policy-currency (`#1947`), and peer namespace confinement (`#2447`) all default **ON**. | Enroll peer Ed25519 keys / zero-touch CA credentials and declare explicit `allowed_namespaces` per peer. |
| **Unconditionally pure recall** ([#1953](https://github.com/alphaonedev/ai-memory-mcp/issues/1953)) | `AI_MEMORY_RECALL_TOUCH_SYNC` is **removed**. Reads never mutate memory tier, priority, or content. | Use `memory_promote` for explicit tier promotion. |
| **Operator-signed backup manifests** ([#3199](https://github.com/alphaonedev/ai-memory-mcp/issues/3199)) | `ai-memory restore` refuses unsigned manifests and bare `--from <dir>` without `--snapshot <id>` or `--latest`. | Take a fresh `ai-memory backup --to <dir>` (signed by operator key) before upgrading; legacy restores use `--allow-unsigned-manifest` under `standard` posture only. |
| **Schema auto-migration (`v78 → v109`)** | Automatic on first open, preceded by an automatic `VACUUM INTO` pre-migration snapshot on SQLite (`#1576`). | Take an explicit backup first (`v86`/`v87` normalize timestamps; `v97` migrates `_agents` rows into `agent_pubkey_history`). |

---

## Executive brief — what `v1.0.0 GA` means, for four audiences

<table>
<tr>
<td width="50%" valign="top">

### 👤 End Users & Solo Builders
***"One private binary. Zero cloud lock-in. Memory that survives crashes and model swaps."***

Install one static Rust binary with **7 core MCP tools** (expandable on demand to **106**). Every memory stays on hardware you control, encrypts at rest, backs up atomically, and carries across Claude, Codex, Gemini, Cursor, and local models under **Apache-2.0**.

</td>
<td width="50%" valign="top">

### 🏢 C-Level, CISOs & Procurement
***"Evidence-bound, fail-closed, peer-reviewable — not security theater."***

All **5 GA Trust Standards** passed live across heterogeneous architectures; **§7 Enterprise-Federation Certification** is **`STATUS=LIVE`** (`25/25` posture checks, `15/15` mutation-proven security controls); every binary ships with **SHA-256**, **CycloneDX SBOM**, and **Sigstore OIDC provenance**.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### 🛠️ SME Engineers & Security Architects
***"Every boundary binds — crypto, schema, federation, and swarm containment."***

**31** pinned `asi-hard` knobs, **17/17** Boid Poisoning defenses (`[swarm_guard]`, `[corroboration]`, `[decision]`, `503 RECORD_STOPPED`, 256-hop rewind), **Batman Mode Forms 1–7**, zero-touch CA PKI, 3-leg TLS, and native **PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7**.

</td>
<td width="50%" valign="top">

### 🤖 Autonomous AI NHIs & Agent Swarms
***"AI NHI Existence-Bet Certified YES (100%) — memory IS identity and continuity."***

Autonomously verified across **106/106 MCP tools**, **Linux x86_64 ↔ macOS arm64**, and a **3-continent, 15-droplet, 1,000-NHI cloud federation** (`68/68` PASS, `7,855/7,855` Atlas corpus, `0` daemon errors under continuous soak). Silent memory loss, forged injections, and swarm cascades fail closed by default.

</td>
</tr>
</table>

---

## 🧪 Live Verification, 5 GA Standards & Reproducible Peer-Review Proof

Every claim in `v1.0.0 GA` is backed by committed, reproducible evidence — **6/6** Phase 1–3 bugs fixed (**0 open**) and **0 open** GitHub code-scanning alerts:

| Verification Gate | Result | Measured Evidence & Reproducibility |
|---|---|---|
| **5 / 5 GA Trust Standards & AI NHI Certification** ([`#10681`](https://github.com/alphaonedev/ai-memory-mcp/issues/10681), [`#10684`](https://github.com/alphaonedev/ai-memory-mcp/issues/10684)) | **100% PASS · CERTIFIED YES** | Standard 1 (No Data Destruction), Standard 2 (Self-Protection), Standard 3 (Signed Writes), Standard 4 (Proven Restore), Standard 5 (Hardened Mode `25/25` PASS) verified live on **Linux x86_64 & macOS arm64**: **`106/106`** MCP tools + **`18/18`** SQLite + **`69/69`** PG 19 Enterprise Federation + **`12/12`** Batman Forms 1–7 / mTLS `sync-daemon` / signed PG backup PASS. |
| **Phase 2 & Phase 3 3-Continent DigitalOcean Cloud V&V** ([`#10687`](https://github.com/alphaonedev/ai-memory-mcp/issues/10687)) | **100% PASS · Reproducible** | 15 native Ubuntu 24.04 droplets / 9 federation peers across **`nyc1` · `ams3` · `sgp1`** on native PG 19.0 + AGE 1.7.0 + pgvector 0.8.7: **`68/68` PASS** (9/9 `25/25` posture, 9/9 cross-continent convergence `<3.3s`), **`7,855/7,855` Atlas corpus** (`100%` stored, attested, 768d embedded + live Boid quarantine-at-the-door), **`1,000` concurrent NHIs (`216 ops/s`, `9/9` convergence)**, **9/9 live zero-touch CA rotation**, **10m + 3m continuous soak (`0` daemon errors, flat RSS/FDs)**, bit-identical PG 19 DR parity (`8,425/8,425` rows). **Reproduce 0 → 60:** [`deploy/do-v100/`](https://github.com/alphaonedev/ai-memory-mcp/tree/main/deploy/do-v100) · [`phase2-phase3-do-cloud-peer-review.md`](https://github.com/alphaonedev/ai-memory-mcp/blob/main/docs/v1.0.0/phase2-phase3-do-cloud-peer-review.md). |
| **Boid Poisoning Epic (`#10646`) & `SWARM-BENCH`** | **17 / 17 Controls · 18 / 18 PASS** | All 4 waves complete across SQLite & PG 19.0; 500- & 1,000-agent synthetic monoculture cascade benchmark passes **18/18 cells** with **`0`** post-rewind contaminated recall hits ([`docs/bench/swarm-bench-500-v1.0.0.md`](https://github.com/alphaonedev/ai-memory-mcp/blob/main/docs/bench/swarm-bench-500-v1.0.0.md)). |
| **§7 Enterprise-Federation Live Certification** ([PR `#10698`](https://github.com/alphaonedev/ai-memory-mcp/pull/10698)) | **`STATUS=LIVE` (`246fec10e`)** | Full §5.4(2)–(5) chain (`0` failures): 4 release posture legs exiting `2/2/1/0` (**`25/25 PASS`**), **`196/196`** acceptance + **`65/65`** `sal-postgres` PASS, **`15/15`** removal proofs `PROVEN`, live PG 19.0 `bootstrap-cert-gate PASS` ([`docs/compliance/evidence/cert-246fec10e/`](https://github.com/alphaonedev/ai-memory-mcp/tree/main/docs/compliance/evidence/cert-246fec10e), `MANIFEST.sha256` `12/12 OK`). |
| **Release Bugs Caught & Remediated** | **6 / 6 FIXED · 0 OPEN** | [#10682](https://github.com/alphaonedev/ai-memory-mcp/pull/10682), [#10683](https://github.com/alphaonedev/ai-memory-mcp/pull/10683), [#10685](https://github.com/alphaonedev/ai-memory-mcp/pull/10685), [#10690](https://github.com/alphaonedev/ai-memory-mcp/pull/10690), [#10695](https://github.com/alphaonedev/ai-memory-mcp/pull/10695) (`#10692` closed), [#10698](https://github.com/alphaonedev/ai-memory-mcp/pull/10698) (`#10691` closed) — zero open release defects, zero open CodeQL alerts. |

---

## 📦 Install & Cryptographic Verification

**Package managers & registries (all shipping `1.0.0`):**

| Channel | Command |
|---|---|
| **Cargo** (any platform) | `cargo install ai-memory --version 1.0.0` |
| **Homebrew** (macOS / Linux) | `brew install alphaonedev/tap/ai-memory` |
| **Docker** (GHCR + OIDC provenance) | `docker pull ghcr.io/alphaonedev/ai-memory:1.0.0` |
| **Fedora / RHEL / Rocky** (COPR) | `sudo dnf copr enable alpha-one-ai/ai-memory && sudo dnf install ai-memory` |
| **Debian / Ubuntu** | Download `.deb` below → `sudo dpkg -i ai-memory_1.0.0_*.deb` |
| **Python SDK** (PyPI, OIDC Trusted) | `pip install ai-memory-mcp==1.0.0` *(import name: `ai_memory`)* |
| **TypeScript SDK** (npm, `--provenance`) | `npm install @alphaone/ai-memory@1.0.0` |

<details>
<summary><b>⬇️ Direct downloads, SHA-256 checksums, CycloneDX SBOM & Sigstore OIDC provenance verification (click to expand)</b></summary>

Every release artifact ships with a `.sha256` sidecar **and** a Rekor-logged, GitHub OIDC-bound Sigstore build provenance attestation (`actions/attest-build-provenance`, [#2487](https://github.com/alphaonedev/ai-memory-mcp/issues/2487)):

| Platform / Artifact | Assets |
|---|---|
| **Linux x86_64** (`sal,sal-postgres`) | `ai-memory-x86_64-unknown-linux-gnu.tar.gz` · `ai-memory_1.0.0_amd64.deb` · `ai-memory-1.0.0-1.x86_64.rpm` *(each + `.sha256`)* |
| **Linux aarch64** (`sal,sal-postgres`) | `ai-memory-aarch64-unknown-linux-gnu.tar.gz` · `ai-memory_1.0.0_arm64.deb` · `ai-memory-1.0.0-1.aarch64.rpm` *(each + `.sha256`)* |
| **macOS Apple Silicon** (`sal,sal-postgres`) | `ai-memory-aarch64-apple-darwin.tar.gz` *(+ `.sha256`)* |
| **macOS Intel** (`sal,sal-postgres`) | `ai-memory-x86_64-apple-darwin.tar.gz` *(+ `.sha256`)* |
| **iOS** (`AiMemory.xcframework`) | `ai-memory-ios.xcframework.tar.gz` *(+ `.sha256`)* |
| **Android** (`jniLibs/` 4 ABIs) | `ai-memory-android.tar.gz` *(+ `.sha256`)* |
| **CycloneDX SBOM** (`Cargo.lock` JSON) | `ai-memory.cdx.json` *(+ `.sha256`)* |

**Verify both checksum and Sigstore OIDC build provenance:**
```bash
# 1. Verify SHA-256 integrity
sha256sum -c ai-memory-x86_64-unknown-linux-gnu.tar.gz.sha256

# 2. Verify Sigstore/Rekor OIDC build provenance against this repository
gh attestation verify ai-memory-x86_64-unknown-linux-gnu.tar.gz \
  --repo alphaonedev/ai-memory-mcp

# 3. Verify GHCR Docker image provenance
gh attestation verify oci://ghcr.io/alphaonedev/ai-memory:1.0.0 \
  --repo alphaonedev/ai-memory-mcp
```

</details>

---

## ✨ What's New in `v1.0.0 GA`

- **🛡️ Gate 1′ Hardened Posture (`asi-hard` & `enterprise-federation`):** **31** pinned no-disable security knobs (`src/security_profile.rs::KNOBS`), **25** machine-checked `ai-memory doctor --posture enterprise-federation` controls (`AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1`), `ai-memory config check` unknown-key refusal (`#3715`), `ai-memory serve --check` offline pre-flight, and TLS-only daemon HTTPS (`#3705`/`#3709`).
- **🐝 Boid Poisoning Defense Suite (`#10646` — 17/17 Controls, SQLite + PG 19 Parity):**
  - `[swarm_guard]` 4 deterministic LLM-free circuit breakers (`429 SWARM_GUARD_TRIPPED` + Prometheus gauges)
  - `[corroboration]` multi-writer / distinct-model-family progression (`memory_corroborate`, self-corroboration `409`) & per-DISTINCT-reader recall weighting (`#3930`)
  - Calibrated `[decision]` contradiction conservation (`POST /api/v1/memories/detect-contradiction` + PG parity)
  - Signed cross-node **`SignedFleetRecordStop`** (`503 RECORD_STOPPED` with reads live or `--freeze-reads`) & **`SignedRewindIntent`**
  - 256-hop atomic cascade `memory_swarm_rewind`, `kg_invalidate --cascade`, atomic subtree decontamination (`quarantine release --subtree`), `InboundTaintOp` + peer-reputation quarantine-at-the-door, and live cost observability (`memory_cost` / `ai-memory cost` / `GET /api/v1/cost`).
- **🔐 Crypto-Core, Zero-Touch CA PKI & Key Custody:** Zero-touch CA federation identity with live credential rotation (including `/sync/since` on both standalone `sync-daemon` `#10690` and embedded catch-up `#10691`/`#10698`), mTLS client-cert-to-agent binding (`#8357`), append-only `agent_pubkey_history` (`v97`) + PoP challenges (`#3464`), out-of-DB `TrustAnchor` write-seal verification (`#10111`), M-of-N guardian threshold recovery (`#1831`/`#10112`), at-rest content envelopes (`0x02`–`0x05`, crypto-erase `0x03`/`0x05`) + recovery escrow (`ai-memory keys`, `#3717`), and `pending_actions` at-rest decision signatures (`v109`).
- **🏛️ Certified Enterprise Data Tier & A2A 1.0:** Native **PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7** (`sslmode=verify-full`, P-256 `SCRAM-SHA-256-PLUS`, non-`public` schema backup isolation `#10695`), Google A2A 1.0 (`POST /api/v1/a2a`, `GET /.well-known/agent-card.json`, `a2a_tasks` `v101`), and content-free UDS wake plane (`ai-memory wake-hub` / `wake-listen`).

---

## 📐 Surface & Honest Boundaries

| Surface | `v1.0.0 GA` |
|---|---|
| **Schema** | **`v109`** (SQLite + PostgreSQL lockstep; 50+ tables) |
| **MCP tools** | **`106`** advertised at `--profile full` (105 callable + `memory_capabilities`) / **`7`** Core (`8` advertised w/ bootstrap) |
| **HTTP routes** | **`111`** production `.route(...)` registrations / **`97`** unique paths (**`84/97`** PG-supported; `13` fail closed `501`) |
| **CLI subcommands** | **`99`** default build / **`101`** with `--features sal` / `sal-postgres` |
| **Configuration** | **`31`** TOML sections · **`194`** accepted leaf keys · **`31`** `asi-hard` knobs · **`25`** Enterprise-Federation posture checks |
| **Data model** | **`30`**-field `Memory` · **`16`** `MemoryKind` variants · **`9`** typed `MemoryLink` relations · **`22`** `HookEvent` variants |
| **Certified data tier** | Embedded **SQLite / SQLCipher** + **PostgreSQL `19.0` + Apache AGE `1.7.0` + pgvector `0.8.7`** |
| **Toolchain & Codebase** | Rust **`1.99.1`** (MSRV `1.98`) · `1.5M` LOC Rust (`2.27M` total lines · `10,335` commits) · **Apache License 2.0** |

> **Honest GA boundaries (stated plainly):** `ai-memory mcp` (stdio) is SQLite-only (`#1675`; bridges into PostgreSQL federation via `#9926` session signing + mTLS `sync-daemon`); federation transport is mTLS-encrypted while end-to-end wire content encryption is tracked in [`#8278`](https://github.com/alphaonedev/ai-memory-mcp/issues/8278); PG Form 2 inline atomisation (`#8255`) and spine-write bring-up ceremonies (`#2217`) live on the SQLite sidecar while PG `verify-audit-trail` verifies chain/signatures; mobile C-ABI ships `ai_memory_version()` in `v1.0.0` (`#1976`); certification claims are vendor self-assessed engineering proof, not third-party accreditation. See [`docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md`](https://github.com/alphaonedev/ai-memory-mcp/blob/main/docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md) & [`docs/compliance/honest-limitations.md`](https://github.com/alphaonedev/ai-memory-mcp/blob/main/docs/compliance/honest-limitations.md).

---

<div align="center">
<sub>

**[Release Notes](https://alphaonedev.github.io/ai-memory-mcp/v1.0.0/release-notes.html)** ·
**[What's New](https://alphaonedev.github.io/ai-memory-mcp/whats-new-v10.html)** ·
**[Testing & Peer-Review Kit](https://alphaonedev.github.io/ai-memory-mcp/testing/)** ·
**[Enterprise PG 19](https://alphaonedev.github.io/ai-memory-mcp/enterprise-federation-pg19.html)** ·
**[Security](https://alphaonedev.github.io/ai-memory-mcp/SECURITY.html)** ·
**[Docs](https://alphaonedev.github.io/ai-memory-mcp/)**

Apache-2.0 · © 2026 AlphaOne LLC

**Legal Disclaimer, Assumption of Risk & Indemnification (Apache-2.0 §§7–9):** `ai-memory` is provided **"AS IS"** and **"AS AVAILABLE"**, without warranty of any kind, express or implied. To the maximum extent permitted by applicable law, AlphaOne LLC, its officers, affiliates, contributors, and maintainers are **not responsible or liable** for any direct, indirect, incidental, special, exemplary, punitive, or consequential damages — including without limitation **data loss, data corruption, data erasure, data destruction, system failure, or security breach** — arising from the use or inability to use this software or automated AI agent actions. By downloading, deploying, or using `ai-memory`, you assume **sole and full responsibility** for testing, securing, backing up, and ensuring strictly **lawful use** in compliance with all applicable laws, and — to the fullest extent permitted by applicable law — agree to **indemnify, defend, and hold harmless** AlphaOne LLC and its contributors from any claims, liabilities, damages, or expenses arising from your deployment or use. See [`LICENSE`](https://github.com/alphaonedev/ai-memory-mcp/blob/main/LICENSE) and [`NOTICE`](https://github.com/alphaonedev/ai-memory-mcp/blob/main/NOTICE).

</sub>
</div>

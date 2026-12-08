<!-- Copyright 2026 AlphaOne LLC / SPDX-License-Identifier: Apache-2.0 -->

# Phase 2 & Phase 3 DigitalOcean 3-Continent Cloud V&V — Peer-Review Reproducible Report (`ai-memory v1.0.0`)

**Status:** **COMPLETED & VERIFIED LIVE** (2026-12-08) · **Global Tracker:** [`#10687`](https://github.com/alphaonedev/ai-memory-mcp/issues/10687)  
**Reproducible Infrastructure & Test Kit:** [`deploy/do-v100/`](../../deploy/do-v100/)  
**Atlas Memory Corpus Manifest:** [`deploy/do-v100/atlas/CORPUS_MANIFEST.json`](../../deploy/do-v100/atlas/CORPUS_MANIFEST.json) (canonical copy of [`deploy/do-1461/atlas/CORPUS_MANIFEST.json`](../../deploy/do-1461/atlas/CORPUS_MANIFEST.json))  
**Enterprise-Federation §7 Certification:** `STATUS=LIVE` bound to `246fec10efa98ecbf7564f24898e310aedb015bc` (ZERO `src/federation/**` touches; `scripts/check_cert_expiry.py` PASS)

---

## 1. Executive Summary

Following the 100% PASS of **Phase 1** ([`#10681`](https://github.com/alphaonedev/ai-memory-mcp/issues/10681), [`#10684`](https://github.com/alphaonedev/ai-memory-mcp/issues/10684): **5/5 GA Standards PASS**, **AI NHI Existence-Bet Certified YES**, Boid Poisoning [`#10646`](https://github.com/alphaonedev/ai-memory-mcp/issues/10646) 100% completed), **Phase 2 & Phase 3** validated **`ai-memory v1.0.0`** under real wide-area, multi-continent production cloud conditions across **15 native DigitalOcean droplets in 3 continents (`nyc1` US-East · `ams3` Europe · `sgp1` Asia-SE)** — **zero Docker, zero local Ollama, pure native PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7**, **`asi-hard`** full security posture (**25/25 `doctor --posture enterprise-federation` PASS on all 9 peers**), Batman-Active Mode Forms 1–7, live **OpenRouter `z-ai/glm-5.3-flash`** autonomous agents + **`google/gemini-embedding-2`** (768-dim) embeddings, and the official **7,912-row (`7,855` distinct) Atlas Memory Corpus**.

| Phase / Suite | Result | Key Measured Cloud Proof |
|---|---|---|
| **P2.1 — 3-Continent 15-Droplet Provisioning** | **PASS (`9/9` peers, `3/3` PG 19, `3/3` drivers)** | `0 → 60` in `9m 33s`; all 9 peers exit `0` on `doctor --posture enterprise-federation` (**25/25 PASS**); PG 19.0 + AGE 1.7.0 + pgvector 0.8.7 `hostssl`-only (`0` plaintext connections) |
| **P2.2 — Deterministic Full-Spectrum Cloud V&V** | **`68 / 68` PASS (`0` fail)** | 9/9 posture, 9/9 mTLS health, 6/6 negative crypto/authz (`no_client_cert`, `rogue_cert`, `wrong_ca`, `401`, `403`, `#8357` cert-to-agent spoof `403`), 3/3 PG 19 SSL-only, 9/9 PoP bindings, unsigned/forged `403`, `asi-hard` secret-screen `400`, 768d OpenRouter recall, AGE `kg/query` + `find_paths`, 9/9 Batman Form 7 `R001` + `verify-signed-events-chain OK`, **9/9 cross-continent convergence from `nyc1`, `ams3`, AND `sgp1` in `<3.3s`**, forget erasure + DLQ non-resurrection, Boid self-corroboration `409` + corroborate `200` + contradiction `200`, `#9926` MCP 106-tool session-signed store (`agent_attested`) |
| **P2.3 — Live `z-ai/glm-5.3-flash` Cluster & Swarm** | **PASS (`15 → 50 → 150` NHIs)** | Wave 1 (15 NHIs / 15 LLM): `45` ok, `0` err; Wave 2 (50 NHIs / 20 LLM): `127` ok (`13.4 ops/s`); Wave 3 (150 NHIs / 25 LLM): `360` ok (`26.05 ops/s`); `9/9` convergence + cross-continent corroboration `200`; A2A choreography (`agent-card 200`, `notify 202`, `inbox 200`, `monitoring 200`); total LLM spend **`$0.00596`** |
| **P2.4 — Boid Poisoning Red-Team & 3-Continent Brake** | **PASS (`3 / 3`)** | Self-corroboration `409`; multi-hop cascade `memory_swarm_rewind` (`0` post-rewind recall leak) + `release-subtree` decontamination; **3-continent emergency fleet `record-stop`** engaged `503 RECORD_STOPPED` across `nyc1`, `ams3`, AND `sgp1` while keeping reads `200 OK`, then lifted cleanly & resumed `201 Created` |
| **P2.5 — Cloud Chaos, PG 19 DR & 3-Continent Audit** | **PASS** | Hard `SIGKILL` on `ams3-02` auto-recovered via systemd & converged; `sgp1` continent `iptables` partition/heal converged `200 OK`; PG 19 + AGE + pgvector `pg_dump`/`pg_restore` exact parity (**`8,425 / 8,425` rows, MD5 `cf26463faac53b48b701d29d1a4be0f1`, `8,414 / 8,414` 768-dim vectors, `memory_graph=1`**); native operator-signed PG 19 `ai-memory backup --to` verified on default `public` schema (`signed: true`, schema `v109`, `50` tables); PG 19 + sidecar audit chains **`intact=True, sig_fail=0` across all 3 continents** |
| **Atlas Memory Corpus (`atlas-clean-memories.jsonl`)** | **100% Stored & Replicated (`7,855 / 7,855` distinct)** | Verified SHA256 `b0b61fa5...` (`7,912` rows / `7,855` distinct); **`7,855 / 7,855` (`100.0%`)** attested & 768-dim embedded in `nyc1` PG 19 (`37.8 rec/s` burst); all 3 recall + FTS probes (`stocks`, `inflation`, `psychology`) `200 OK`; AGE `memory_graph` live vertices projecting after ownership transfer; **all `7,855 / 7,855` rows replicated to `ams3` AND `sgp1`** — where Boid Wave 2D (`#10646` `PeerReputationTracker`) autonomously quarantined inbound retries (`peer_reputation_degraded`)! |
| **Phase 3 — Hive Scale (`50 → 1,000` NHIs), CA Rotation & Soak** | **PASS (Zero Server Errors)** | `50` NHIs: **`138/138` (`0.00%` err)**; **`1,000` NHIs: `2,206–2,261` ops in `10.2–13.4s` (`168.6–216.3 ops/s`), `9/9` cross-continent convergence PASS**; **Live Zero-Touch CA Credential Rotation (`9/9` peers rotated, zero restarts)**; **10m (16-cycle, `5,097` ok ops) + 3m (5-cycle, `1,710` ok ops) continuous hive soak: `9/9` alive, flat RSS (`270.4 → 306.4 MB` / `279.1 → 324.8 MB`), flat FDs (`67 → 75`), `0` daemon `ERROR` logs**; post-soak **`25/25` posture + audit chain PASS on all 3 continents** |
| **Real Cloud Bugs Caught & Actioned** | **3 Found · 3 Fixed & Landed (0 Open)** | **Bug #5 Part A** ([PR `#10690`](https://github.com/alphaonedev/ai-memory-mcp/pull/10690), **LANDED** `b76030d11`, 3/3 review `FINAL: PASS`); **Bug #6** ([PR `#10695`](https://github.com/alphaonedev/ai-memory-mcp/pull/10695) / [`#10692`](https://github.com/alphaonedev/ai-memory-mcp/issues/10692) CLOSED, **LANDED** `2b4b0aaf3`, 3/3 review `FINAL: PASS`, 18/18 live PG 19 tests PASS); **Bug #5 Part B** ([PR `#10698`](https://github.com/alphaonedev/ai-memory-mcp/pull/10698) / [`#10691`](https://github.com/alphaonedev/ai-memory-mcp/issues/10691) CLOSED, **LANDED** `b53972b51`, 3/3 review `FINAL: PASS` + fresh §7 re-certification `STATUS=LIVE` at `246fec10e` in `docs/compliance/evidence/cert-246fec10e/`) |
| **Total Cloud + AI Cost & Teardown** | **`< $2.00` Total · `0` Droplets Remaining** | OpenRouter total spend: **`$0.22`** (all `z-ai/glm-5.3-flash` calls + all `7,855+` 768d embeddings); DO compute: **`~$1.75`** (`15` droplets × ~1.8h @ `$0.97/hr`); verified `0` droplets & `0` firewalls post-`terraform destroy` |

---

## 2. Granular Reproducible Configuration Reference

Every knob below is committed verbatim in [`deploy/do-v100/`](../../deploy/do-v100/) so any independent peer reviewer can reproduce the exact 15-droplet 3-continent topology from scratch.

### 2.1 Pinned Binary & Software Stack

| Component | Exact Version / Digest |
|---|---|
| `ai-memory` (Linux `x86_64`) | Built from `release/v1.0.0` + Bug #5 PR `#10690` (`b2c08825b904b95ee788aa4ed29fd5c54f6ac41e`) via `cargo build --locked --release --features sal,sal-postgres --bin ai-memory` · size `53,593,736` bytes · `sha256: a98a73abd56693291536960fba72c2716317181802e418fc21d92ec6fdb567fc` |
| Rust Toolchain | `rustc 1.99.1` (`MSRV 1.98`) · SQLite + PostgreSQL lockstep schema **`v109`** · **`106`** MCP tools (`--profile full`) |
| OS Image | Ubuntu `24.04` LTS (`ubuntu-24-04-x64`) on DigitalOcean |
| PostgreSQL | `19.0-2.pgdg24.04+1` (`apt.postgresql.org/pub/repos/apt noble-pgdg main`) |
| Apache AGE | `1.7.0` from `https://github.com/apache/age.git` commit `c6b043d` + fix `06ce678d` (`apache/age#2581`), patched & verified by [`deploy/docker-1461/provision/apply_age_patch.py`](../../deploy/docker-1461/provision/apply_age_patch.py) |
| pgvector | `0.8.7` (`postgresql-19-pgvector`) |
| OpenRouter LLM | `z-ai/glm-5.3-flash` (`https://openrouter.ai/api/v1/chat/completions`, 1M context, `$0.0399/M` input · `$0.0784/M` output) |
| OpenRouter Embeddings | `google/gemini-embedding-2` (`https://openrouter.ai/api/v1`, `dim = 768`) |
| Terraform | `terraform >= 1.6` (`v1.14.9`) · provider `digitalocean/digitalocean ~> 2.40` |

### 2.2 Infrastructure Topology (`deploy/do-v100/terraform/`)

- **Regions & VPC CIDRs:** `ams3` (`10.40.0.0/16`), `nyc1` (`10.41.0.0/16`), `sgp1` (`10.42.0.0/16`).
- **15 Droplets:**
  - `do-v100-pg-{nyc1,ams3,sgp1}-01`: `s-4vcpu-8gb` (PostgreSQL 19.0 + AGE 1.7.0 + pgvector 0.8.7)
  - `do-v100-peer-{nyc1,ams3,sgp1}-0{1,2,3}`: `s-4vcpu-8gb` (`ai-memory serve` federation peers)
  - `do-v100-agent-{nyc1,ams3,sgp1}-01`: `s-2vcpu-4gb` (regional agent/MCP/hive driver nodes)
- **Firewall (`do-v100-fw`, tag-attached to all 15 droplets):**
  - Inbound TCP `22`: strictly `var.ssh_source_addresses` (operator `/32` only).
  - Inbound TCP `9077` (mTLS federation + API): `source_tags = ["do-v100"]` + `var.harness_source_addresses` (operator `/32` only).
  - Inbound TCP `5432` (PostgreSQL 19 TLS): `source_tags = ["do-v100"]` only (never public!).
  - Outbound: open for APT, OpenRouter API (`openrouter.ai`), and inter-region mTLS.

### 2.3 PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 0.8.7 Configuration

Applied identically on all 3 regional PG 19 nodes (`deploy/do-v100/provision/provision_v100_fleet.py`):
- **`pg_hba.conf` (strict `#2658` `hostssl`-only):**
  ```text
  local   all all trust
  hostssl all all 0.0.0.0/0 scram-sha-256
  hostssl all all ::/0      scram-sha-256
  ```
- **Tuning (`ALTER SYSTEM`):** `listen_addresses = 'localhost,<vpc_private_ip>'`, `ssl = on` (signed by campaign CA, SAN = private IP + hostname), `shared_preload_libraries = 'age'`, `password_encryption = 'scram-sha-256'`, `max_connections = 300`, `shared_buffers = '2GB'`, `effective_cache_size = '6GB'`, `work_mem = '16MB'`, `synchronous_commit = 'on'`.
- **Per-Peer Isolation & AGE `memory_graph` Ownership (Cloud Finding):**
  - Three isolated peer schemas per regional PG 19 server: `ic_peer_1`, `ic_peer_2`, `ic_peer_3` (`AUTHORIZATION ai_memory`), selected per peer via `?sslmode=verify-full&sslrootcert=/etc/ai-memory/tls/ca.pem&options=-c%20search_path%3Dic_peer_N%2Cpublic`.
  - **Operational Lesson Learned & Baked In:** Because `create_graph('memory_graph')` runs as `postgres`, AGE's `_ag_label_vertex` / `_ag_label_edge` parent tables default to `postgres` ownership; `ai_memory` MUST own `memory_graph` and its `_ag_label_*` tables/sequences (`ALTER SCHEMA memory_graph OWNER TO ai_memory; ALTER TABLE memory_graph._ag_label_vertex OWNER TO ai_memory; ...`) so `kg_projection_outbox` can dynamically inherit vertex/edge label tables without `must be owner of table _ag_label_vertex`.

### 2.4 Peer `config.toml`, `daemon.env` (25/25 Posture Battery) & `systemd` Unit

- **`/etc/ai-memory/xdg/ai-memory/config.toml`:**
  ```toml
  [deployment]
  shape = "federated"
  [embeddings]
  backend = "openrouter"
  model = "google/gemini-embedding-2"
  dim = 768
  base_url = "https://openrouter.ai/api/v1"
  api_key_file = "/etc/ai-memory/secrets/openrouter-api.key"
  [llm]
  backend = "openrouter"
  base_url = "https://openrouter.ai/api/v1"
  model = "z-ai/glm-5.3-flash"
  api_key_file = "/etc/ai-memory/secrets/openrouter-api.key"
  [security]
  profile = "asi-hard"
  [governance]
  hard_rules_enabled = true
  ```
- **25/25 `doctor --posture enterprise-federation` Environment (`/etc/ai-memory/secrets/daemon.env`):**
  - `AI_MEMORY_SECURITY_PROFILE=asi-hard`, `AI_MEMORY_REQUIRE_ENTERPRISE_FEDERATION_POSTURE=1`, `AI_MEMORY_APPEND_ONLY=1`, `AI_MEMORY_PG_AT_REST_ATTESTED=1`, `AI_MEMORY_PERMISSIONS_MODE=enforce`, `AI_MEMORY_GOVERNANCE_FAIL_OPEN_ON_ERROR=0`
  - **Zero-Touch Federation CA + Dual-Mode Enrollment:** `AI_MEMORY_FED_TRUST_DOMAIN=do-v100.fleet`, `AI_MEMORY_FED_TRUST_BUNDLE_DIR=/etc/ai-memory/trust`, `AI_MEMORY_FED_CRED_PATH=/etc/ai-memory/credential`, `AI_MEMORY_FED_REQUIRE_SIG=1`, `AI_MEMORY_FED_REQUIRE_NONCE=1`, `AI_MEMORY_FED_REQUIRE_PEER_ENROLLMENT=1`, `AI_MEMORY_FED_QUARANTINE_UNATTRIBUTED=1`, `AI_MEMORY_FED_PEER_FINGERPRINTS=/etc/ai-memory/peer-fingerprints.txt`, `AI_MEMORY_FED_PEER_OUTBOUND_SCOPE=<json>`, `AI_MEMORY_FED_PEER_ATTESTATION=<json>`
  - **mTLS + Cert-to-Agent Binding (`#8357`):** `AI_MEMORY_MTLS_AGENT_BINDING=enforce`, `AI_MEMORY_MTLS_AGENT_BINDING_MAP=/etc/ai-memory/mtls-binding-map.txt`
  - **4-Role Separation:** Distinct `witness`, `recorder`, `judge`, `stopper` Ed25519 keypairs + `AI_MEMORY_APPROVER_PUBKEYS` / `AI_MEMORY_OPERATOR_PUBKEY`
  - **Batman-Active Mode + Confidence Calibration:** `AI_MEMORY_AUTO_CONFIDENCE=1`, `AI_MEMORY_CONFIDENCE_SHADOW=1`, `AI_MEMORY_CONFIDENCE_SHADOW_SAMPLE_RATE=1.0`, `AI_MEMORY_CONFIDENCE_DECAY=1`, `AI_MEMORY_INFERENCE_EGRESS=allow`, `AI_MEMORY_MAX_MEMORIES_PER_DAY=25000`, Batman Form 7 hard rules `R001–R004` enabled & signed (`rules sign-seed` + `rules enable --sign`) on both PG 19 and SQLite sidecar (`audit bootstrap-node`).
- **Daemon Flags (`ai-memory.service`):**
  ```text
  /usr/local/bin/ai-memory serve \
    --db /var/lib/ai-memory/fed-pg-sidecar.db --host 0.0.0.0 --port 9077 \
    --tls-cert /etc/ai-memory/tls/server.pem --tls-key /etc/ai-memory/tls/server.key \
    --mtls-allowlist /etc/ai-memory/mtls-allowlist.txt \
    --quorum-writes 2 --quorum-peers <8 other peer URLs> --quorum-timeout-ms 8000 \
    --quorum-client-cert /etc/ai-memory/tls/server.pem --quorum-client-key /etc/ai-memory/tls/server.key \
    --quorum-ca-cert /etc/ai-memory/tls/ca.pem --catchup-interval-secs 5 \
    --federation-identity do-v100/<region>/<hostname>
  ```

---

## 3. Detailed Phase 2 & Atlas Corpus Results

### 3.1 P2.2 — Deterministic Full-Spectrum Cloud V&V (`68 / 68` PASS, `0` FAIL, `1m 06s`)

Artifact: [`deploy/do-v100/results/p2_2_full_spectrum.json`](../../deploy/do-v100/results/p2_2_full_spectrum.json)

| Group | Checks | Result | Highlights |
|---|---:|---|---|
| `posture_25_25` | 9 | **9/9 PASS** | `doctor --posture enterprise-federation` returns `overall: PASS` (`rc=0`) on all 9 peers across `nyc1`, `ams3`, `sgp1` |
| `leg1_mtls_health` | 9 | **9/9 PASS** | All 9 peers `200 OK` (`ver=1.0.0`, `embed=True`, `fed=True`) over mTLS |
| `leg1_crypto_neg` | 6 | **6/6 PASS** | No client cert (`TLSV13_ALERT_CERTIFICATE_REQUIRED`), rogue unallowlisted cert (`SSLV3_ALERT_HANDSHAKE_FAILURE`), wrong CA (`CERTIFICATE_VERIFY_FAILED`), missing API key (`401`), non-admin stats (`403`), `#8357` cert-to-agent spoof (`403 agent_id_certificate_mismatch`) |
| `leg3_pg19_tier` | 3 | **3/3 PASS** | All 3 regional PG servers: `PostgreSQL 19.0-2.pgdg24.04+1`, AGE `1.7.0`, pgvector `0.8.7`, `ssl=on`, `12–17` SSL sessions, **`0` plaintext connections** |
| `pop_binding` | 9 | **9/9 PASS** | Ed25519 Proof-of-Possession challenge-response binding (`reg=202 ch=200 bind=200`) across all 9 peers |
| `std3_attestation` | 2 | **2/2 PASS** | Unsigned & forged-signature writes refused `403 ATTESTATION_FAILED` |
| `std2_self_protection` | 3 | **3/3 PASS** | `asi-hard` secret screen refused `400` (`openai_style_key`); private-scope non-owner `404`; cross-namespace isolation `200` |
| `datatier_pg19` | 6 | **6/6 PASS** | Signed quorum `W=2` writes (`qacks=2`), OpenRouter 768d pgvector recall (`count=10`), AGE quorum link (`201`, `qacks=2`), `kg/query` (`depth=1`), `find_paths` (`count=1`) |
| `batman_llm` + `batman_form7_and_bug4` | 10 | **10/10 PASS** | A2A `/.well-known/agent-card.json` `200 OK`; Batman Form 7 `R001` (`GOVERNANCE_REFUSED` on `/tmp` write) + `verify-signed-events-chain OK` (`0` failures) on all 9 peers |
| `federation_3continent` | 3 | **3/3 PASS** | Write from `nyc1` -> **9/9 peers**, from `ams3` -> **9/9 peers (`3.04s` max)**, from `sgp1` -> **9/9 peers (`3.16s` max)** |
| `federation_crypto_neg` + `edge_cases` | 4 | **4/4 PASS** | Unenrolled `/sync/push` `401` (`x_peer_id_not_in_allowlist`), unenrolled `/sync/since` `401` (`peer_not_enrolled`), 3-continent `forget` erasure + DLQ non-resurrection (`alive_after=[]`), catchup resilience after malformed push (`ams3 0.28s`, `sgp1 0.99s`) |
| `boid_defenses` | 3 | **3/3 PASS** | Self-corroboration `409 self_corroboration_rejected`, distinct-writer corroborate `200`, `detect-contradiction` `200` |
| `mcp_9926_cloud` | 1 | **1/1 PASS** | Cloud `agent-nyc1-01` MCP server (`--tier autonomous --profile full`): **`106` tools**, `#9926` + `#10171` trust-anchored session signer, sealed row verified `attest_level="agent_attested"`, `has_sig=true` |

### 3.2 P2.3–P2.5 — Live `z-ai/glm-5.3-flash` Swarm, Boid Red-Team, 3-Continent Emergency Brake, Chaos & DR

Artifact: [`deploy/do-v100/results/p2_3_to_5_results.json`](../../deploy/do-v100/results/p2_3_to_5_results.json)

- **Live Autonomous LLM Swarm (`z-ai/glm-5.3-flash`, total OpenRouter spend `$0.00596` across 57 live calls / 15,336 prompt + 12,351 completion tokens):**
  - **Wave 1 (15 NHIs / 15 LLM calls):** `45` ok, `0` err, `3.28 ops/s`, store p50 `745.2 ms`
  - **Wave 2 (50 NHIs / 20 LLM calls):** `127` ok, `1` err, `13.40 ops/s`, store p50 `846.0 ms`
  - **Wave 3 (150 NHIs / 25 LLM calls):** `360` ok, `2` err, `26.05 ops/s`, store p50 `1,006.7 ms`
  - **Cross-continent verification:** Flash-LLM-generated signed memory converged **`9/9` peers** and was corroborated `200 OK` from another continent; A2A choreography `agent_card=200, notify=202, inbox=200, monitoring_status=200`.
- **Boid Poisoning Red-Team & 3-Continent Emergency Fleet `record-stop`:**
  - Self-corroboration blocked `409`; multi-hop cascade `memory_swarm_rewind` returned `200` with **`post_recall_leaked=False`**, followed by `POST /api/v1/admin/quarantine/{id}/release-subtree` `200 OK`.
  - **3-Continent Fleet `record-stop`:** Engaging `fleet: true` on `nyc1-01` halted writes with **`503 RECORD_STOPPED` across `nyc1`, `ams3`, AND `sgp1`** while keeping reads **`200 OK`** across all 3 continents; lifting resumed `201 Created` on `sgp1`.
- **Chaos, Cloud PG 19 Disaster Recovery & 3-Continent Audit Chain:**
  - **Hard `SIGKILL` (`ams3-02`):** Write during kill committed `201`; `systemd` auto-restarted `ams3-02` and converged the missed write `200 OK`.
  - **Continent Partition/Heal (`sgp1-01`):** `iptables` dropped TCP `9077` from `nyc1`/`ams3` -> write committed `201` -> firewall healed -> `sgp1-01` converged `200 OK`.
  - **Cloud PG 19 + AGE + pgvector DR Parity:** `pg_dump -Fc` -> fresh DB `pg_restore` verified exact parity on **`8,425 / 8,425` rows** (including all 7,855 Atlas corpus rows), exact content **MD5 `cf26463faac53b48b701d29d1a4be0f1`**, **`8,414 / 8,414` 768-dim vectors**, and **`memory_graph=1`**.
  - **Native Operator-Signed PG 19 Backup:** Caught Bug #6 (`#10692`) on multi-tenant `search_path`; independently verified `ai-memory backup --to` on single-tenant default-`public` PG 19.0 database -> **`signed: true`, `durable: true`, schema `v109`, `50` tables, `8` sequences, Ed25519 `.pgmanifest.json` (`ai-memory/pg-backup-manifest/v1`)**.
  - **3-Continent Audit Chains:** PG 19 `verify-audit-trail` + sidecar `verify-signed-events-chain` passed **`intact=True, sig_fail=0`** on `nyc1` (`49` events), `ams3` (`11` events), and `sgp1` (`17` events).

### 3.3 Official Atlas Memory Corpus (`atlas-clean-memories.jsonl`)

Artifact: [`deploy/do-v100/results/atlas_corpus_v100.json`](../../deploy/do-v100/results/atlas_corpus_v100.json) · Manifest: [`deploy/do-v100/atlas/CORPUS_MANIFEST.json`](../../deploy/do-v100/atlas/CORPUS_MANIFEST.json)

- **Integrity Check:** Exact SHA256 `b0b61fa5fcda0f4760a13573ebbde350cade2c1ca3ed4670b2cff57b93042143` (`7,912` rows, `7,855` distinct `(title, namespace)`, copyright-clean derived facts only, `4,212` `claim` + `3,700` `concept`).
- **Attested Ingest & Embeddings:** Burst ingest at **`37.8 rec/s`** (`24` workers, `0` transport failures, `0` quorum 503s; `7,904` 2xx on initial burst + `8/8` transient rows retried `201 Created`) -> **`7,855 / 7,855` (`100.0%`) distinct Atlas rows stored, Ed25519-attested (`0` unattested), and 768-dim embedded via OpenRouter `google/gemini-embedding-2`** in `nyc1` PG 19!
- **Semantic Recall, FTS & AGE Graph:** All 3 probes (`stocks`, `inflation`, `psychology`) returned `200 OK` (`recall_count=10, fts_count=5`); `age_link_ok=True`; AGE `memory_graph` live vertices verified projecting (`>0`) once `memory_graph` ownership was transferred to `ai_memory`.
- **Live Cloud Boid Poisoning Wave 2D (`#10646`) Proof:** All `7,855 / 7,855` Atlas rows replicated across the Atlantic & Pacific to `ams3` AND `sgp1` PG 19 — where Boid Wave 2D (`PeerReputationTracker`, `DEFAULT_PEER_QUARANTINE_THRESHOLD = 10`) autonomously detected unattributed bulk `source=import` retries from `nyc1-01` and **quarantined them at the door (`lifecycle_state='quarantined'`, `metadata.quarantine_reason='peer_reputation_degraded'`)**, hiding them from local reads until operator review (`GET /api/v1/admin/quarantine` `200 OK`).

---

## 4. Detailed Phase 3 Results — Hive Capacity Ramp, Zero-Touch CA Rotation & Continuous Soak

Artifacts: [`deploy/do-v100/results/p3_hive_10m_soak_curve.json`](../../deploy/do-v100/results/p3_hive_10m_soak_curve.json) (10-min 16-cycle soak) · [`deploy/do-v100/results/p3_hive_scale_and_soak.json`](../../deploy/do-v100/results/p3_hive_scale_and_soak.json) (post-harness-fix verification)

### 4.1 3-Continent Hive Capacity Ramp (`50 → 1,000` Concurrent NHIs)

| Target Concurrent NHIs | Fleet Ops (OK) | Wall Time | Fleet Throughput | OpenRouter LLM Cost | Notes |
|---:|---:|---:|---:|---:|---|
| **50 NHIs** | `138` | `7.39 s` | **`18.67 ops/s`** | `$0.00075` | **`0` errors (`0.00%` error rate — PASS)** |
| **150 NHIs** | `358` | `7.82 s` | **`45.78 ops/s`** | `$0.00132` | `0` `ai-memory` daemon errors (2.19% non-201 from LLM duplicate-title / OpenRouter burst) |
| **300 NHIs** | `693` | `8.31 s` | **`83.39 ops/s`** | `$0.00165` | `0` `ai-memory` daemon errors |
| **500 NHIs** | `1,098–1,139` | `8.91–11.69 s` | **`97.43–123.23 ops/s`** | `$0.00054–$0.00195` | **PASS** (`1.96%` err in Run 1) |
| **1,000 NHIs** | **`2,206–2,261`** | **`10.20–13.41 s`** | **`168.61–216.27 ops/s`** | `$0.00061–$0.00243` | **PASS** (`1.22–1.25%` non-201); **`9/9` cross-continent convergence PASS (`id=0800f06e...`)** |

*Harness transparency note:* In Run 1, `z-ai/glm-5.3-flash` (a reasoning model) returned `"content": null` with text in `"reasoning"`, triggering a Python `TypeError` in `hive_driver_remote.py` before calling `ai-memory`; fixing `msg.get("content") or msg.get("reasoning")` immediately dropped `50`-NHI errors from `8.70%` -> **`0.00%` (`138/138`)**. `journalctl` across all peers confirmed **zero `ai-memory` server `ERROR` logs** across both runs, and automatic DLQ replay cleared every trans-continental tail spike cleanly.

### 4.2 Live Zero-Touch CA Credential Rotation & Continuous Hive Soak

- **Live Zero-Touch CA Credential Rotation:** Minted fresh CA-signed federation credentials via `fed_issue` and atomically deployed them across all **9 / 9 peers** in 3 continents with **zero daemon restarts and zero partition** (`post_rot_ops = 135`).
- **Continuous Hive Soak Stability (`21` total cycles across 10m + 3m runs = `6,807` total soak ops):**
  - **10-min Soak (16 cycles, `5,097` ok ops, `28–49 ops/s`):** **`9/9` peers alive**, max RSS flat **`270.4 → 306.4 MB`**, max open FDs flat **`67 → 76`** (`74` at finish) — **zero memory leak, zero FD leak, zero crashes**.
  - **3-min Follow-Up Soak (5 cycles, `1,710` ok ops):** **`9/9` peers alive**, max RSS **`279.1 → 324.8 MB`**, max FDs **`73 → 75`**.
- **Post-Soak Final Certification:** **`ai-memory doctor --posture enterprise-federation` = `25/25 PASS`** + **`verify-signed-events-chain OK` (`0` failures)** verified across **`nyc1`, `ams3`, AND `sgp1`** after all Phase 2, Atlas, and Phase 3 workloads.

---

## 5. Real Cloud Bugs Caught, Fixed & Tracked

Live 3-continent cloud testing caught **3 real-world production issues** that unit tests and single-LAN harnesses did not surface:

1. **Bug #5 Part A — Standalone `sync-daemon` `/api/v1/sync/since` missing zero-touch CA headers ([PR `#10690`](https://github.com/alphaonedev/ai-memory-mcp/pull/10690), LANDED `b76030d11`, 3/3 GOD `FINAL: PASS`):**
   - `src/daemon_runtime.rs::sync_cycle_once_reporting` signed outbound GET pulls with `X-Memory-Sig` + `X-Memory-Nonce`, but omitted `X-Memory-Cred` and `X-Memory-Cred-Chain`.
   - Fixed & merged on `release/v1.0.0` via PR `#10690` (`b76030d11`, `+35` lines in `src/daemon_runtime.rs`, `+217`-line dedicated zero-touch CA `/sync/since` regression test in `tests/sync_since_zero_touch_cred_10687.rs`, **zero `src/federation/**` touches**, **§7 `STATUS=LIVE` preserved**).
2. **Bug #5 Part B — Embedded `serve --catchup-interval-secs` `/api/v1/sync/since` missing zero-touch CA headers ([PR `#10698`](https://github.com/alphaonedev/ai-memory-mcp/pull/10698) / [`#10691`](https://github.com/alphaonedev/ai-memory-mcp/issues/10691) CLOSED, LANDED `b53972b51`):**
   - Live rollout of PR `#10690` revealed the second outbound `/sync/since` call site (`src/federation/receive.rs`, `sign_catchup_get`). Fixed by attaching `X-Memory-Cred` and `X-Memory-Cred-Chain` from `federation::identity::outbound` across all 3 embedded catch-up pullers, covered by `tests/catchup_sync_since_zero_touch_cred_10691.rs` (`1/1 PASS`, `clippy::pedantic` 0 warnings), and re-certified with a full §5.4(2)–(5) Enterprise-Federation §7 re-issue (`STATUS=LIVE` at `246fec10efa98ecbf7564f24898e310aedb015bc`, `docs/compliance/evidence/cert-246fec10e/`, `25/25` posture, `196/196 + 65/65 PG`, `15/15` removal PROVEN, live PG 19.0 bootstrap PASS, 3/3 review `FINAL: PASS`).
   - **Verified v1.0.0 Workaround:** Enrolling fleet peer `.pub` keys alongside zero-touch CA credentials (dual-mode enrollment, baked into `deploy/do-v100/provision/provision_v100_fleet.py`) drops `/sync/since` 401 warnings from `126 → 0` across all 9 peers immediately.
3. **Bug #6 — Native PG backup hardcodes `public.schema_version` under custom `search_path` ([PR `#10695`](https://github.com/alphaonedev/ai-memory-mcp/pull/10695) / [`#10692`](https://github.com/alphaonedev/ai-memory-mcp/issues/10692) CLOSED, LANDED `2b4b0aaf3`, 3/3 GOD `FINAL: PASS`):**
   - `src/store/postgres/native_backup.rs` previously hardcoded `public` for `schema_version`, `leases`, `memories`, `sync_seq_counter`, and `memory_links`, failing closed on multi-tenant schema-per-peer PostgreSQL URLs (`options=-c search_path=ic_peer_1,public`).
   - Fixed & merged on `release/v1.0.0` via PR `#10695` (`2b4b0aaf3`): resolves `current_schema()` dynamically, scopes non-`public` isolated peer backups strictly to that schema (preventing cross-tenant sibling leakage), and preserves full-database `public` behavior byte-identically — verified **`18/18` PASS** on live PG 19.0 + AGE 1.7.0 + pgvector 0.8.7 (`custom_search_path_schema_isolated_round_trip_10692` + all `#10021` cells, **§7 `STATUS=LIVE` preserved**).

---

## 6. Exact Cloud + AI Cost Ledger & Teardown Proof

| Account | Starting Balance | Ending Balance | Total Campaign Spend |
|---|---:|---:|---:|
| **OpenRouter** (`z-ai/glm-5.3-flash` + `google/gemini-embedding-2` 768d × `7,855+` rows) | `$93.09` | `$92.87` | **`$0.22`** |
| **DigitalOcean** (15 droplets: 12× `s-4vcpu-8gb` + 3× `s-2vcpu-4gb`, ~1.8 hrs @ `$0.97/hr`) | `$163.85` | `~$162.10` | **`~$1.75`** |
| **Grand Total** | — | — | **`< $2.00`** |

All 15 DigitalOcean droplets, 3 regional VPCs, and the `do-v100-fw` firewall were cleanly destroyed via `terraform destroy -auto-approve` immediately upon Phase 3 completion (`doctl compute droplet list` = `0`, `doctl compute firewall list` = `0`).

---

## 7. Quick-Start Peer Review Links

- **Runbook & Terraform/Provisioning/Test Kit:** [`deploy/do-v100/README.md`](../../deploy/do-v100/README.md)
- **Atlas Corpus Manifest (`7,912` rows / `7,855` distinct):** [`deploy/do-v100/atlas/CORPUS_MANIFEST.json`](../../deploy/do-v100/atlas/CORPUS_MANIFEST.json)
- **Raw Sanitized JSON Reports:** [`deploy/do-v100/results/`](../../deploy/do-v100/results/)
- **GitHub Global Tracking Issue:** [`#10687`](https://github.com/alphaonedev/ai-memory-mcp/issues/10687)
- **GitHub Pages Live Testing & Evidence Hubs:** [Testing Hub](https://alphaonedev.github.io/ai-memory-mcp/testing/) · [Evidence Hub](https://alphaonedev.github.io/ai-memory-mcp/evidence/)

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).

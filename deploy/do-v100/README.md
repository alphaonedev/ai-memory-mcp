<!-- Copyright 2026 AlphaOne LLC / SPDX-License-Identifier: Apache-2.0 -->

# `deploy/do-v100` — Reproducible DigitalOcean 3-Continent Cloud V&V Kit (Phase 2 & Phase 3 Peer Review)

This directory contains the complete, self-contained, peer-reviewable infrastructure-as-code, provisioning automation, test harnesses, Atlas corpus manifest, and sanitized result artifacts used to execute **Phase 2 & Phase 3 Cloud Enterprise Federation Cluster, Swarm, and Hive V&V** (`#10687`) for **`ai-memory v1.0.0`** across **15 DigitalOcean droplets in 3 continents (`nyc1` US-East · `ams3` Europe · `sgp1` Asia-SE)** for under **$2.00 total cloud + AI spend**.

> **Full Peer-Review Report & Granular Configuration Reference:** [`docs/v1.0.0/phase2-phase3-do-cloud-peer-review.md`](../../docs/v1.0.0/phase2-phase3-do-cloud-peer-review.md)  
> **Global Tracking Issue:** [`#10687`](https://github.com/alphaonedev/ai-memory-mcp/issues/10687)  
> **Atlas Corpus Manifest:** [`atlas/CORPUS_MANIFEST.json`](atlas/CORPUS_MANIFEST.json) (mirrors [`deploy/do-1461/atlas/CORPUS_MANIFEST.json`](../do-1461/atlas/CORPUS_MANIFEST.json))

---

## 1. Fleet Topology (15 Droplets · 3 Continents · Zero Docker)

| Role | Count | Regions | Droplet Size | Software Substrate |
|---|---:|---|---|---|
| **Federation Peers** (`do-v100-peer-{nyc1,ams3,sgp1}-0{1..3}`) | 9 | `nyc1`, `ams3`, `sgp1` (3/region) | `s-4vcpu-8gb` (4 vCPU / 8 GB RAM) | Native `ai-memory v1.0.0` systemd daemon, `asi-hard`, `doctor --posture enterprise-federation` **25/25**, mTLS port `9077`, `W=2` quorum across 8 peers, 4-role separation, Batman Form 7 (`R001–R004`), zero-touch CA + dual-mode `.pub`, `postgresql-client-19` |
| **Regional PG 19 Data Nodes** (`do-v100-pg-{nyc1,ams3,sgp1}-01`) | 3 | `nyc1`, `ams3`, `sgp1` (1/region) | `s-4vcpu-8gb` (4 vCPU / 8 GB RAM) | Native **PostgreSQL `19.0-2.pgdg24.04+1`** + **Apache AGE `1.7.0`** (`c6b043d` + `#2581` patch via `deploy/docker-1461/provision`) + **pgvector `0.8.7`**, `hostssl`-only (`scram-sha-256`, `ssl=on`, `synchronous_commit=on`), 3 isolated schemas (`ic_peer_1..3`) + `memory_graph` |
| **Regional Agent / Hive Drivers** (`do-v100-agent-{nyc1,ams3,sgp1}-01`) | 3 | `nyc1`, `ams3`, `sgp1` (1/region) | `s-2vcpu-4gb` (2 vCPU / 4 GB RAM) | `ai-memory v1.0.0` CLI/MCP + Python 3 mTLS/Ed25519 drivers driving `50 → 1,000` concurrent NHIs + Atlas `7,912`-row ingest + live OpenRouter `z-ai/glm-5.3-flash` |

- **Networking:** 3 regional VPCs (`10.40.0.0/16`, `10.41.0.0/16`, `10.42.0.0/16`) for peer↔PG private TLS traffic; cross-continent federation over public IPs secured by mandatory mTLS + campaign firewall tag (`do-v100`) + operator egress `/32` lock.
- **Zero local Ollama / zero Docker:** Embeddings use OpenRouter `google/gemini-embedding-2` (768-dim); live autonomous agent reasoning uses OpenRouter `z-ai/glm-5.3-flash` (`$0.0399 / $0.0784` per 1M tokens).

---

## 2. Prerequisites & Pinned Software Versions

| Component | Exact Pinned Version / Commit |
|---|---|
| `ai-memory` binary (Linux `x86_64`) | `release/v1.0.0` + Bug #5 PR `#10690` (`b2c08825b904`), built with `cargo build --locked --release --features sal,sal-postgres --bin ai-memory` (`sha256: a98a73abd56693291536960fba72c2716317181802e418fc21d92ec6fdb567fc`) |
| `fed_issue` helper | Compiled from `examples/fed_issue.rs` (zero-touch CA credential minting) |
| Base OS | Ubuntu `24.04` LTS (`ubuntu-24-04-x64`) |
| PostgreSQL | `19.0-2.pgdg24.04+1` (`apt.postgresql.org` `noble-pgdg`) |
| Apache AGE | `1.7.0` from `apache/age` commit `c6b043d` + `06ce678d` (`apache/age#2581`), applied & verified via `deploy/docker-1461/provision/apply_age_patch.py` |
| pgvector | `0.8.7` (`postgresql-19-pgvector`) |
| Terraform / `doctl` | Terraform `>= 1.6` (tested `v1.14.9`), `digitalocean/digitalocean ~> 2.40`, `doctl` |
| OpenRouter models | LLM: `z-ai/glm-5.3-flash` · Embeddings: `google/gemini-embedding-2` (`dim = 768`) |
| Atlas Corpus | `atlas-clean-memories.jsonl` — `7,912` rows (`7,855` distinct title+namespace), `sha256: b0b61fa5fcda0f4760a13573ebbde350cade2c1ca3ed4670b2cff57b93042143` (see [`atlas/CORPUS_MANIFEST.json`](atlas/CORPUS_MANIFEST.json)) |

---

## 3. Exact 0 → 60 Reproduction Runbook

### Step 0 — Build Linux `x86_64` binaries & set environment

```bash
cargo build --locked --release --features sal,sal-postgres --bin ai-memory
cargo build --locked --release --example fed_issue

export DO_V100_WORK_DIR="$(pwd)/work"
export AI_MEMORY_BIN="$(pwd)/../../target/release/ai-memory"
export AGE_PROVISION_DIR="$(pwd)/../docker-1461/provision"
export ATLAS_CORPUS_PATH="/path/to/atlas-clean-memories.jsonl"
export DIGITALOCEAN_TOKEN="<your-do-api-token>"
export OPENROUTER_API_KEY="<your-openrouter-api-key>"
mkdir -p "$DO_V100_WORK_DIR/bin"
cp ../../target/release/examples/fed_issue "$DO_V100_WORK_DIR/bin/fed_issue"
```

### Step 1 — Provision 15 DigitalOcean droplets, 3 VPCs & firewall (~2 min)

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your DO SSH key MD5 fingerprint and your egress IP/32
terraform init
TF_VAR_do_token="$DIGITALOCEAN_TOKEN" terraform apply -auto-approve
terraform output -json inventory > "$DO_V100_WORK_DIR/inventory.json"
cd ..
```

### Step 2 — Zero-to-60 Enterprise Federation Provisioning (~9.5 min)

Generates ephemeral mTLS CA + leaf certs, zero-touch federation CA (`do-v100-ca`), 4-role separation keys (`witness`, `recorder`, `judge`, `stopper`), installs native PG 19.0 + AGE 1.7.0 + pgvector 0.8.7 (`hostssl`-only + `memory_graph` ownership transfer to `ai_memory`), configures `asi-hard` + Batman Form 7 (`R001–R004`), and enforces **`ai-memory doctor --posture enterprise-federation` = `25/25 PASS`** on all 9 peers before starting systemd:

```bash
python3 provision/provision_v100_fleet.py
```

### Step 3 — Execute Phase 2 Full-Spectrum V&V, Live Swarm, Boid Red-Team, Chaos/DR & Atlas Corpus

```bash
mkdir -p "$DO_V100_WORK_DIR/reports"

# P2.2 — 68-check full-spectrum V&V (25/25 posture, mTLS neg, PG19, PoP, AGE, Batman Form 7, 3-continent 9/9 convergence, Boid, MCP #9926)
python3 tests/test_p2_2_full_spectrum.py --out "$DO_V100_WORK_DIR/reports/p2_2_full_spectrum.json"

# P2.3–P2.5 — Live z-ai/glm-5.3-flash Swarm (15->50->150 NHIs), Boid red-team, 3-continent fleet record-stop, SIGKILL, sgp1 partition/heal, PG19 DR parity, 3-continent audit chain
python3 tests/test_p2_3_to_5_swarm_boid_chaos.py --out "$DO_V100_WORK_DIR/reports/p2_3_to_5_results.json"

# Atlas Corpus — Full 7,912-row (7,855 distinct) attested ingest, 768d OpenRouter recall + FTS + AGE link + 3-continent replication
python3 tests/test_atlas_corpus_v100.py --out "$DO_V100_WORK_DIR/reports/atlas_corpus_v100.json"
```

### Step 4 — Execute Phase 3 Hive Capacity Ramp (`50 → 1,000` NHIs), Zero-Touch CA Rotation & Continuous Soak

```bash
python3 tests/test_p3_hive_scale_and_soak.py \
  --soak-mins 10 \
  --out "$DO_V100_WORK_DIR/reports/p3_hive_scale_and_soak.json"
```

### Step 5 — Mandatory Clean Cloud Teardown (`$0/hr` idle burn)

```bash
cd terraform
TF_VAR_do_token="$DIGITALOCEAN_TOKEN" terraform destroy -auto-approve
DIGITALOCEAN_ACCESS_TOKEN="$DIGITALOCEAN_TOKEN" doctl compute droplet list
DIGITALOCEAN_ACCESS_TOKEN="$DIGITALOCEAN_TOKEN" doctl compute firewall list
```

---

## 4. Committed Sanitized Artifacts (`results/`)

| File | Contents |
|---|---|
| [`results/p2_2_full_spectrum.json`](results/p2_2_full_spectrum.json) | **68 / 68 PASS (`0` fail)** deterministic full-spectrum 3-continent cloud V&V |
| [`results/p2_3_to_5_results.json`](results/p2_3_to_5_results.json) | Live `z-ai/glm-5.3-flash` swarm (`15→50→150` NHIs, `$0.00596`), Boid red-team, 3-continent fleet `record-stop`, chaos (`SIGKILL` + `sgp1` partition/heal), PG 19 + AGE + pgvector DR parity (`8,425/8,425` rows), 3-continent audit chains (`0` failures) |
| [`results/atlas_corpus_v100.json`](results/atlas_corpus_v100.json) | Official Atlas Memory Corpus (`7,912` rows / `7,855` distinct, `sha256 b0b61fa5...`) ingest, 768d recall + FTS + AGE link + live Boid `#10646` `peer_reputation_degraded` proof |
| [`results/p3_hive_10m_soak_curve.json`](results/p3_hive_10m_soak_curve.json) | Phase 3 `50 → 1,000` NHI ramp (`216.27 ops/s` at 1,000 NHIs, `9/9` convergence) + 10-minute 16-cycle continuous soak (`5,097` ok ops, `9/9` alive, flat RSS `270.4 → 306.4 MB`, FDs `67 → 74`) + post-soak `25/25` posture & audit |
| [`results/p3_hive_scale_and_soak.json`](results/p3_hive_scale_and_soak.json) | Phase 3 post-harness-fix verification (`50` NHIs **`138/138` `0.00%` err**, `1,000` NHIs `2,261` ops `9/9` convergence, `9/9` live zero-touch CA rotation, 3-min soak + post-soak `25/25` posture & audit) |

> **Certified data-tier provenance (#9927):** Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19).

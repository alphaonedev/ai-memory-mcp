# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# Shared library for the push-based provisioning + validation toolkit.
# Sourced by every provision/*.sh and validate/*.sh script. bash-3.2 safe
# (macOS default): indexed arrays only, no associative arrays, no process
# substitution (the #66 SIGTRAP class), no `mapfile`.

set -euo pipefail

HIVE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Run-state (inventory, generated TLS, render artifacts) lives in the gitignored
# project-local scratch dir per the no-/tmp hard rule. NEVER under /tmp.
RUN_DIR="${HIVE_RUN_DIR:-$HIVE_ROOT/../../.local-runs/hive-1461}"
mkdir -p "$RUN_DIR"

TF_DIR="$HIVE_ROOT/terraform"
INV_JSON="$RUN_DIR/inventory.json"

# Campaign + pinned-artifact constants (single source of truth for the toolkit).
CAMPAIGN="${CAMPAIGN:-hive-1461}"
FEDERATION_PORT="${FEDERATION_PORT:-9077}"

# Zero-touch first-party trust constants (45_zero_touch.sh). Derived from
# CAMPAIGN so there is a single source of truth and no bare literal.
#   * FED_ISSUER_ID  — the campaign CA identity. MUST be slash-free: a trust
#     bundle is non-recursive, so a slashed issuer-id would nest the published
#     `<issuer-id>.pub` in a skipped sub-dir → empty bundle → UnknownIssuer.
#   * FED_TRUST_DOMAIN — scopes every minted credential; a receiver bound to a
#     different domain rejects it (TrustBundle::with_trust_domain isolation).
FED_ISSUER_ID="${FED_ISSUER_ID:-$CAMPAIGN-ca}"
FED_TRUST_DOMAIN="${FED_TRUST_DOMAIN:-$CAMPAIGN.fleet}"
GOLDEN_SHA256="${GOLDEN_SHA256:-5e86de3ab0be6a19e02f760390651d9c425ba7ca73b9b8c7db0ce3b6f25a0aa7}"
EXPECTED_VERSION="${EXPECTED_VERSION:-0.7.0}"
EXPECTED_SCHEMA="${EXPECTED_SCHEMA:-55}"

# Pinned third-party images / refs (reproducibility anchors).
AGE_IMAGE="${AGE_IMAGE:-apache/age:release_PG16_1.6.0}"
OLLAMA_IMAGE="${OLLAMA_IMAGE:-ollama/ollama:0.6.8}"

# Autonomous-tier substrate model wiring (matches entrypoint.plan-c.sh's
# proven shape: cloud LLM + local CPU Ollama nomic embedder + cross-encoder).
# The peers run NO GPU: the chat LLM is a cloud OpenAI-compatible endpoint
# (OpenRouter Gemma 4 26B) while the 768-dim nomic embedder runs on a pinned
# CPU Ollama sidecar bound to localhost. The embedder is selected by the
# autonomous tier preset (NomicEmbedV15) and pointed at the sidecar via the
# legacy flat `embed_url`/`ollama_url` fields — `build_embedder` reads those,
# NOT the v2 `[embeddings].url` section (src/config.rs::effective_embed_url).
EMBED_MODEL="${EMBED_MODEL:-nomic-embed-text}"          # Ollama-registry id (768-dim)
# Embedding column dimension for the peer pgvector schema. MUST match the
# embedder's output width or every embedding insert fails the vector(N) check.
# nomic-embed-text (v1.5) emits 768; the ai-memory baseline schema defaults to
# 384 (MiniLM), so `schema-init` is invoked with --embedding-dim "$EMBED_DIM"
# to template `vector(768)`. Override in lockstep with EMBED_MODEL for forks.
EMBED_DIM="${EMBED_DIM:-768}"
EMBED_OLLAMA_URL="${EMBED_OLLAMA_URL:-http://127.0.0.1:11434}"
PEER_LLM_MODEL="${PEER_LLM_MODEL:-google/gemma-4-26b-a4b-it}"  # OpenRouter chat id
AGENT_LLM_MODEL="${AGENT_LLM_MODEL:-grok-4.3}"                 # xAI chat id (agent NHI)
DEFAULT_NAMESPACE="${DEFAULT_NAMESPACE:-hive-1461}"

SSH_KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519}"
SSH_OPTS="-i $SSH_KEY -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=4"

log()  { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die()  { printf 'FATAL: %s\n' "$*" >&2; exit 1; }

# require_min_version <floor> <reason>: EXPECTED_VERSION must be a strict
# MAJOR.MINOR.PATCH release (no v prefix, no pre-release suffix, no partial
# 7.0 that a substring check would match inside 0.7.0) at or above <floor>.
# Unset or empty is refused, never skipped (#4798). Fail closed.
require_min_version() {
  local floor="$1" reason="$2" lowest
  [[ "${EXPECTED_VERSION:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "EXPECTED_VERSION='${EXPECTED_VERSION:-}' is not a strict X.Y.Z release version; refusing ($reason)"
  lowest="$(printf '%s\n%s\n' "$floor" "$EXPECTED_VERSION" | sort -V | head -n1)"
  [ "$lowest" = "$floor" ] || die "EXPECTED_VERSION=$EXPECTED_VERSION is below $floor: $reason"
}

# #4603: the units pass the store URL through AI_MEMORY_STORE_URL (the
# EnvironmentFile), never as a `--store-url` argv word. That env channel
# exists from 0.9.0 (#1927); an older pinned binary would ignore it and fall
# back to the default sqlite store, so refuse (fail closed) instead.
require_store_url_env_channel() {
  require_min_version 0.9.0 "no AI_MEMORY_STORE_URL env channel (#4603); refusing to render a unit that would silently fall back to sqlite"
}

# #4600 / #4797: schema-init reads AI_MEMORY_STORE_URL_FILE only from 1.0.0.
# Refuse before any Postgres secret is staged for a binary that cannot read it.
require_schema_init_store_url_channel() {
  require_min_version 1.0.0 "schema-init reads AI_MEMORY_STORE_URL_FILE only from 1.0.0 (#4600); refusing to stage Postgres secrets for a binary that cannot read them"
}

# ssh_node <ip> <remote-command-string>
# -n protects stdin so loops over `inv_*` output don't get consumed by ssh.
ssh_node() {
  local ip="$1"; shift
  # shellcheck disable=SC2086
  ssh -n $SSH_OPTS "root@${ip}" "$@"
}

# #4871: the admin API key never rides an argv. api_key_curl_config prints a curl config
# line (printf is a shell builtin, so the key is not an exec argument); ssh_node_with_key
# pipes it to the remote command's stdin, where `curl --config -` reads it. A caller adds
# the non-secret word `--config -` to the curl arguments; curl reads stdin only then.
api_key_curl_config() {
  local k="${1-}"
  [ -n "$k" ] || return 0
  k=${k//\\/\\\\}; k=${k//\"/\\\"}
  printf 'header = "x-api-key: %s"\n' "$k"
}
ssh_node_with_key() {
  local k="$1" ip="$2"; shift 2
  # shellcheck disable=SC2086
  api_key_curl_config "$k" | ssh $SSH_OPTS "root@${ip}" "$@"
}
ssh_node_keyed() {
  local ip="$1"; shift
  ssh_node_with_key "${API_KEY:-}" "$ip" "$@"
}

# scp_to <local> <ip> <remote>
scp_to() {
  local src="$1" ip="$2" dst="$3"
  # shellcheck disable=SC2086
  scp $SSH_OPTS "$src" "root@${ip}:${dst}"
}

require_inventory() {
  [ -s "$INV_JSON" ] || die "inventory missing ($INV_JSON) — run provision/00_render_inventory.sh after terraform apply"
}

# Inventory accessors. One node per line where applicable.
inv_all()           { require_inventory; jq -r 'to_entries[] | "\(.key)\t\(.value.role)\t\(.value.region)\t\(.value.public_ip)\t\(.value.private_ip)"' "$INV_JSON"; }
inv_ips_by_role()   { require_inventory; jq -r --arg r "$1" 'to_entries[]|select(.value.role==$r)|.value.public_ip' "$INV_JSON"; }
inv_names_by_role() { require_inventory; jq -r --arg r "$1" 'to_entries[]|select(.value.role==$r)|.key' "$INV_JSON"; }
inv_name_for_ip()   { require_inventory; jq -r --arg ip "$1" 'to_entries[]|select(.value.public_ip==$ip)|.key' "$INV_JSON"; }
inv_all_ips()       { require_inventory; jq -r 'to_entries[]|.value.public_ip' "$INV_JSON"; }
inv_peer_urls()     { require_inventory; jq -r --arg p "$FEDERATION_PORT" 'to_entries[]|select(.value.role=="peer")|"https://\(.value.public_ip):\($p)"' "$INV_JSON"; }

---
layout: doc
---
# `ai-memory` configuration schema reference

This is the canonical reference for the v0.7.x schema-versioned
sectioned configuration format introduced in
[#1146](https://github.com/alphaonedev/ai-memory-mcp/issues/1146).
Every deployment of `ai-memory` (MCP server, HTTP daemon, CLI) reads
configuration from a single file at `~/.config/ai-memory/config.toml`.

> **No GPU required.** Nothing in this schema is hard-wired to a GPU,
> to Ollama, or to Gemma — those are the local-first default, not a
> requirement. Post-[#1067](https://github.com/alphaonedev/ai-memory-mcp/issues/1067)
> + #1146 the autonomous tier drives every feature through **any
> OpenAI-compatible endpoint**: a remote cloud API (e.g. OpenRouter as
> a low-cost example) *where you have API access*, or an internal
> air-gapped HA inference VIP *where you have systems with no GPUs* and
> want to run ai-memory in autonomous mode with `--profile full`. Set
> `[llm].backend` to a cloud/`openai-compatible` value and the daemon
> host carries no model weight at all (only the ~90 MB CPU
> cross-encoder if `[reranker].enabled = true`). The model names below
> are examples — substitute whatever your provider or endpoint serves.

## Quick reference

```toml
schema_version = 2

# Top-level operational settings.
tier = "autonomous"
db   = "<home>/.claude/ai-memory.db"

# ---------------------------------------------------------------------
# [llm] — chat-completion LLM configuration.
# ---------------------------------------------------------------------
[llm]
backend     = "xai"           # ollama | openai | xai | anthropic | gemini |
                              # mistral | groq |
                              # together | cerebras | openrouter |
                              # fireworks | lmstudio | vllm | openai-compatible
model       = "grok-4.3"      # vendor-specific identifier
base_url    = "https://api.x.ai/v1"   # optional; vendor-default if unset

# Exactly one of api_key_env / api_key_file (or neither — falls back to
# the per-vendor env-var chain). Inline `api_key = "<literal>"` is
# REJECTED at parse time.
api_key_env = "XAI_API_KEY"
# api_key_file = "/etc/ai-memory/keys/xai.key"   # mode 0400 enforced

# Fast structured-output sibling (auto_tag, query expansion,
# contradiction detection). At v1.0.0 ONLY `model` is consumed.
# `backend` / `base_url` / `api_key_env` / `api_key_file` are parsed
# but IGNORED — production threads the model string through the
# PRIMARY [llm] client — and setting any of them emits a boot WARN
# naming the ignored key (#3808). There is no second auto_tag
# endpoint at v1.0.0.
[llm.auto_tag]
model   = "gemma3:4b"

# ---------------------------------------------------------------------
# [embeddings] — embedding-model configuration.
#
# #1598 — fully API-capable: `backend` accepts the same vendor-alias
# vocabulary as [llm].backend — `ollama` (the default; native
# /api/embed wire shape), any #1067 alias (`openrouter`, `openai`,
# `gemini`, `xai`, `mistral`, …), or the generic `openai-compatible`
# escape hatch for self-hosted OpenAI-compatible /v1/embeddings
# endpoints (HuggingFace text-embeddings-inference, vLLM, llama.cpp
# server). Per-field precedence:
#   AI_MEMORY_EMBED_* env > [embeddings] section > legacy flat fields
#   (embed_url / embedding_model / ollama_url) > compiled default.
# ---------------------------------------------------------------------
[embeddings]
backend        = "ollama"
url            = "http://localhost:11434"  # synonym of base_url; base_url
                                           # wins when both are set
# base_url     = "https://openrouter.ai/api/v1"  # API backends; vendor
                                           # default when omitted for a
                                           # named alias
model          = "nomic-embed-text-v1.5"   # e.g. "google/gemini-embedding-001"
                                           # on openrouter (native 3072-dim;
                                           # honours dim = 768 — see below)

# Exactly one of api_key_env / api_key_file for API backends (or
# neither — falls back to the per-vendor env-var chain, highest
# precedence AI_MEMORY_EMBED_API_KEY). Inline `api_key = "<literal>"`
# is REJECTED at parse time, same as [llm].api_key.
# api_key_env  = "OPENROUTER_API_KEY"
# api_key_file = "/etc/ai-memory/keys/embed.key"  # mode 0400 enforced

dim            = 768             # env override: AI_MEMORY_EMBED_DIM (#2626 —
#                                 # env BEATS this field; a non-positive /
#                                 # unparseable env value FAILS CLOSED to an
#                                 # UNKNOWN dim rather than falling through to
#                                 # the compiled table, which would resolve the
#                                 # exact width the operator was overriding).
#                                 # SUPPORTED_EMBEDDING_DIMS = [384, 768]. The
#                                 # `dim = 768` FLEET PIN (#2626) is the
#                                 # recommended default for any pgvector-backed
#                                 # federated fleet: pgvector ANN indexes cap at
#                                 # 2000 dims and the fleet schemas template
#                                 # vector(768), so every node MUST agree on 768.
#                                 # It is not only for models outside
#                                 # KNOWN_EMBEDDING_DIMS — it also pins a
#                                 # Matryoshka-capable API model to the fleet
#                                 # width: for OpenAI-compatible backends an
#                                 # EXPLICIT dim is sent as the wire `dimensions`
#                                 # request param, so models like
#                                 # google/gemini-embedding-001 (native 3072) and
#                                 # text-embedding-3-* truncate server-side to 768.
backfill_batch = 100             # env override: AI_MEMORY_EMBED_BACKFILL_BATCH

# WHEN the boot embedding backfill runs relative to the MCP `initialize`
# handshake (#3329). Env override: AI_MEMORY_EMBED_BACKFILL_ON_BOOT.
#   background (DEFAULT) — expose the full MCP tool surface immediately and
#                          drain the embedding backlog on a background task.
#                          Semantic recall degrades to keyword for not-yet-
#                          embedded rows until their vectors exist (the same
#                          already-supported partial-embed state as a
#                          federation import / partial reembed). Recommended
#                          for the autonomous tier against an un-drained corpus.
#   blocking             — drain the backlog BEFORE completing the handshake
#                          (the pre-#3329 behaviour), BOUNDED by a ~20 s startup
#                          budget so it can never block the handshake
#                          unboundedly — the remainder then drains in the
#                          background and a WARN is logged.
#   off                  — skip the boot sweep entirely; heal out-of-band with
#                          `ai-memory reembed`.
# backfill_on_boot = "background"

# ---------------------------------------------------------------------
# [reranker] — cross-encoder rerank configuration.
# ---------------------------------------------------------------------
[reranker]
enabled = true
model   = "ms-marco-MiniLM-L-6-v2"
max_seq_tokens = 256             # rerank input-sequence cap (#1604).
                                 # Compiled default 256; admissible
                                 # range 1..=512 (the model ceiling) —
                                 # zero / out-of-range values fall
                                 # through. Env override:
                                 # AI_MEMORY_RERANK_MAX_SEQ (env > this
                                 # field > compiled default).

# ---------------------------------------------------------------------
# [storage] — storage configuration.
# ---------------------------------------------------------------------
[storage]
default_namespace = "alphaone"
archive_on_gc     = true         # archive expired memories into
                                 # `archived_memories` BEFORE the TTL sweep
                                 # deletes them, so eviction stays reversible.
                                 # `false` = PERMANENT hard delete, no archive,
                                 # no rollback (crypto-erase-on-expiry) and the
                                 # daemon emits a boot WARN. Precedence (#3385):
                                 # THIS key > the deprecated flat top-level
                                 # `archive_on_gc` > compiled default `true`.
                                 # Setting both emits a one-shot stderr WARN;
                                 # `ai-memory doctor` reports the effective
                                 # value and its source.
archive_max_days  = 90         # 1..=36500: the maintenance loop purges
                                 # archived rows older than N days (both
                                 # backends). Unset, 0, negative or over
                                 # the cap disables the purge (#9945).
                                 # THIS key > the deprecated flat key.
max_memory_mb     = 4096        # PARSED BUT NOT ENFORCED (FBL-13): caps
                                # neither memory nor storage, and is not
                                # an auto-tier-selection input on any live
                                # path. Setting it emits a one-shot WARN.
                                # Use [limits].max_storage_bytes for a
                                # real per-agent storage ceiling; nothing
                                # caps process RAM.
db_mmap_size_bytes = 268435456  # sqlite PRAGMA mmap_size (#1579 B7).
                                # 256 MiB compiled default; 0 disables
                                # memory-mapped I/O. Env override:
                                # AI_MEMORY_DB_MMAP_SIZE (env > this
                                # field > compiled default).

# ---------------------------------------------------------------------
# [limits] — operator-tunable resource caps (#1156 follow-up; #1733
# added max_inflight_requests at v0.8.0, #2032 M3 made it default-ON).
# Precedence per field:
#   AI_MEMORY_MAX_* env > [limits] section > compiled default.
# Absent / non-positive / unparseable values fall through to the compiled
# default — EXCEPT max_inflight_requests, whose tri-state resolver has no
# `> 0` filter and honours an explicit 0 as DISABLED.
# ---------------------------------------------------------------------
[limits]
max_memories_per_day = 1000        # per-agent daily memory-write quota
max_storage_bytes    = 104857600   # per-agent storage cap (bytes; 100 MiB)
max_links_per_day    = 5000        # per-agent daily link-write quota
max_page_size        = 1000        # list/bulk/sync page-size cap (OOM guard)
# max_inflight_requests            # #1733 HTTP admission cap, TRI-STATE since
                                   # #2032 M3 — LEAVE UNSET for the secure
                                   # default. UNSET = ON, CPU-scaled to
                                   # clamp(cores*64, 256, 4096). Positive n =
                                   # that exact cap (sheds >n concurrent
                                   # in-flight requests with a typed 503).
                                   # An EXPLICIT 0 = DISABLED. Do not paste
                                   # `= 0` here: it turns the DoS admission
                                   # guard OFF, it is not "the default".
                                   # Env: AI_MEMORY_MAX_INFLIGHT_REQUESTS.
vector_index_capacity = 100000     # #1005 G2 in-memory vector-index residency
                                   # cap (entries); default = compiled 100k.
                                   # Env: AI_MEMORY_VECTOR_INDEX_CAPACITY.
vector_index_hard_fail_at_cap = false  # #1005 G2 opt-in: reject inserts AT cap
                                   # (ERROR log) instead of evicting oldest.
                                   # Env: AI_MEMORY_VECTOR_INDEX_HARD_FAIL.

# ---------------------------------------------------------------------
# Existing sections at v0.7.x — see env-var table in docs/reference/ARCHITECTURE_REFERENCE.md.
# ---------------------------------------------------------------------
[mcp]
profile = "full"

[permissions]
mode = "enforce"
```

## Substrate component versions (Enterprise Federated)

The postgres-backed Enterprise Federated substrate pins an exact,
tested component matrix. These versions are the **single source of
truth** in
[`deploy/docker-1461/provision/lib.sh`](../deploy/docker-1461/provision/lib.sh)
and are asserted at bring-up by the validate harness (the daemon refuses
to certify a stack whose probed versions drift from the pins below).

| Component | Canonical version | SSOT pin (`deploy/docker-1461/provision/lib.sh`) |
|---|---|---|
| PostgreSQL | **19.0** | `PG_BASE_IMAGE=postgres:19-trixie@sha256:bb6e70add742cd868fb62cb3b2f67d1dd2bdd2b65a521e778420748753687c60`, `PG_MAJOR=19`, `PG_APT_VERSION=19.0-2.pgdg13+1`, `EXPECTED_PG_VERSION=19.0` |
| Apache AGE | **1.7.0** | Apache AGE 1.7.0, built from upstream PG19 branch commit c6b043d plus upstream fix commit 06ce678d (apache/age#2581) (not a tagged Apache release; upstream has no 1.7.0 release for PostgreSQL 19): `AGE_SOURCE_REPO=https://github.com/apache/age.git`, `AGE_SOURCE_COMMIT=c6b043d1c8f4909331b9080d6640b487782fc958`, `AGE_PATCH_UPSTREAM_COMMIT=06ce678d74210539705c77e2dc7c9fa861e2a331`, `AGE_PATCH_SHA256=7efe593224097d43bd6779075388e16ae793f555da0ff3c5ced951d9b906d20c` (the build checks `git rev-parse HEAD` and applies the patch with `apply_age_patch.py`, #9965; `CREATE EXTENSION age` reports extversion 1.7.0), `EXPECTED_AGE_VERSION=1.7.0` |
| pgvector (server extension) | **1.0.0** | `PGVECTOR_APT_VERSION=1.0.0-1.pgdg13+1` |
| pgvector (Rust binding crate) | **0.4** | `Cargo.toml` → `pgvector = "0.4"` |
| ai-memory postgres schema | **v113** | postgres ladder pinned in lockstep with SQLite `CURRENT_SCHEMA_VERSION = 113` (`src/storage/migrations.rs`). NOTE: the `deploy/docker-1461` / `deploy/do-1461` provisioning configs are reproducibility anchors **pinned to the v0.7.0 release** (`EXPECTED_VERSION=0.7.0`, `EXPECTED_SCHEMA=57`, golden SHA), so their `57` is correct *for that pinned release* — it is not a stale copy of the current tip (`CURRENT_SCHEMA_VERSION = 113`). A deployment-validation anchor at the current schema would be a separate config. |

The bundled stacked image at
[`deploy/docker-1461/Dockerfile.pg-age-vector`](../deploy/docker-1461/Dockerfile.pg-age-vector)
(`ARG PG_BASE_IMAGE`, `ARG PG_MAJOR`, `ARG AGE_SOURCE_COMMIT`, each passed from the SSOT; the base image is pinned by digest)
builds AGE at the pinned commit in its first stage and layers pgvector 1.0.0
in the final stage, so K8s / ECS / Cloud Run operators do not build AGE by hand. See
[`postgres-age-guide.md`](postgres-age-guide.md) for the from-source
install recipe and the Docker layering rationale (#1065).

> **Alternate tested matrix.** `infra/lan-parity-test/` and the
> lan-parity compose harness legitimately run
> **PG 16 + AGE 1.6.0 + pgvector 0.8.2 (the lan-parity pin)**
> as a second tested combination. Those references are
> factual (not drift); the *recommended* Enterprise Federated install
> targets the PG 19.0 / AGE 1.7.0 / pgvector 1.0.0 matrix above.

## Enterprise & operational sections

Beyond the four #1146 sectioned blocks (`[llm]` / `[embeddings]` /
`[reranker]` / `[storage]`) and `[limits]` shown in the Quick reference,
`AppConfig` (`src/config.rs`) parses the following operator-facing
sections. Each is **default-safe** — absent blocks select the compiled
default and preserve the pre-existing behaviour. Field names are given as
the SSOT struct declares them.

> **Coverage caveat (v1.0.0 lane-1 config sweep).** This page is not yet
> an exhaustive enumeration, and until v1.0.0 it claimed to be ("Fields
> are listed exactly as the SSOT struct declares them"). Sections that
> `AppConfig` resolves but this page does not define below — while the
> shipped `docs/deploy/config.asi-hard.toml` template sets several of
> them — include at least: `[security].secret_screen_mode` (compiled
> default `refuse`), `[capabilities].enabled` (compiled default **`true`**
> since R9 #1960) + `[capabilities.issuers]`, `[hooks].enforce_mode` +
> `[hooks].required_events` (#1734 PE-1; the `[hooks]` section below
> documents only `hooks.subscription.hmac_secret`), the `[curator]`
> fields (`transcript_classify_enabled`, `[curator.compaction]`
> `enabled` / `cosine_threshold`), `[logging]` (incl. `sink`,
> `syslog_address`, `syslog_transport`, `syslog_tls_ca_file`),
> `[reranker].score_floor`, and the `[storage]` data-integrity switches
> `append_only` / `lineage_dag` / `consolidate_tombstone_sources` /
> `age_projection_mode`. Every one of them IS documented per-knob in the
> docs/reference/ARCHITECTURE_REFERENCE.md environment-variable table (each names its `[section].field`
> twin); treat that table as the exhaustive index until these sections
> land here.

### Top-level operational fields

```toml
schema_version = 2          # shape MARKER, not a parser selector: omitted/1 =
                            # legacy shape, >=2 = sectioned shape + enables the
                            # mixed-legacy-field warning (see below)

# Postgres connection-pool + query bounds (resolved by AppConfig::resolve_pg_pool).
postgres_pool_max_connections   = 32    # env: AI_MEMORY_PG_POOL_MAX (default: clamp(cores * 4, 32, 128))
postgres_pool_min_connections   = 2     # env: AI_MEMORY_PG_POOL_MIN
postgres_acquire_timeout_secs   = 30    # env: AI_MEMORY_PG_ACQUIRE_TIMEOUT_SECS
postgres_statement_timeout_secs = 30    # after_connect SET statement_timeout; 0 = disable

# Per-request / per-LLM-call wall-clock timeouts (DoS bounds).
request_timeout_secs  = 60    # axum middleware ceiling (slowloris guard)
llm_call_timeout_secs = 30    # wraps every spawn_blocking LLM call in tokio timeout

# MCP-stdio → HTTP daemon write forwarder (federation fanout).
mcp_federation_forward_url = "https://localhost:9077"
```

| Field | Type | Default | Purpose |
|---|---|---|---|
| `schema_version` | `u32?` | `None` (omitted — DENOTES the legacy shape; not stored as `1`) | Advisory shape marker; `>= 2` enables the mixed-legacy-field warning. Does NOT select a parser — see the note below this table. |
| `postgres_pool_max_connections` | `u32?` | `DEFAULT_MAX_CONNECTIONS` | sqlx `max_connections`; non-positive falls through to default. |
| `postgres_pool_min_connections` | `u32?` | `DEFAULT_MIN_CONNECTIONS` | sqlx `min_connections` (warm floor). |
| `postgres_acquire_timeout_secs` | `u64?` | derived from `DEFAULT_ACQUIRE_TIMEOUT` | sqlx `acquire_timeout`, whole seconds. |
| `postgres_statement_timeout_secs` | `u64?` | `30` | per-connection `statement_timeout`; `0` disables. |
| `request_timeout_secs` | `u64?` | `60` | per-HTTP-request wall-clock cap (H7). |
| `llm_call_timeout_secs` | `u64?` | `30` | per-LLM-call timeout; on timeout falls back to the LLM-absent path (H8). |
| `mcp_federation_forward_url` | `String?` | unset (direct SQLite) | when set, MCP-stdio write tools POST to this daemon so federation fanout runs (#318). |

**`schema_version` is an advisory marker, not a parser selector (#4241).**

```text
schema_version is an optional configuration-shape marker. Omitted/1 denotes
the legacy shape; values >=2 denote the sectioned shape and enable the
mixed-legacy-field warning. The loader accepts known flat and sectioned
fields through the same AppConfig parser, and the resolver precedence
applies regardless of this marker. It does not by itself select a separate
parser or prove a future schema is supported.
```

There is exactly one deserialization on this path: `AppConfig::from_toml_contents`
runs the deprecation and unknown-key validation
(`src/config.rs::refuse_unknown_keys`) and then a single
`toml::from_str` (`src/config/loader_helpers.rs:107`) for every marker value. The
inspected version predicate (`src/config/loader_helpers.rs:275`) selects only the drift
WARN, and `AppConfig::resolve_llm` (`src/config/app_config_resolvers.rs:404`) resolves sectioned
`[llm]` values without consulting the marker at all. The field is
`Option<u32>` (`src/config/app_config.rs:370`), so omitting it is not the same as
storing the integer `1`.

### `[identity]` — identity-resolution fallback (#198)

```toml
[identity]
anonymize_default = false   # true → anonymous:pid-<pid>-<uuid8> instead of host:<hostname>:...
```

`anonymize_default = true` swaps the hostname-revealing default
`agent_id` fallback for `anonymous:pid-<pid>-<uuid8>` (the persistent
equivalent of `AI_MEMORY_ANONYMIZE=1`).

### `[audit]` — tamper-evident audit trail (#487)

Default-OFF. When enabled, emits a hash-chained, append-only JSON audit
log suitable for SIEM ingestion and SOC2 / HIPAA / GDPR / FedRAMP
evidence. See [`security/audit-trail.md`](security/audit-trail.md).

```toml
[audit]
enabled                     = true
path                        = "~/.local/state/ai-memory/audit/"   # dir or file
schema_version              = 1       # reserved; must equal the binary's emitted version
redact_content              = true    # v1 only supports true (no content field on the wire)
hash_chain                  = true    # per-line hash chain (load-bearing tamper evidence)
attestation_cadence_minutes = 60      # reserved: v1.0.0 emits no periodic CHECKPOINT.sig marker;
                                      # a nonzero effective cadence warns when audit is enabled,
                                      # and an effective 0 suppresses that warning. Compliance
                                      # cadence overrides only change the reserved value.
                                      # Anti-truncation evidence uses the separate signed_events
                                      # witness/watermark mechanism.
append_only                 = true    # best-effort platform append-only file flag
retention_days              = 90      # purge/verify horizon; compliance presets override

  [audit.compliance]
  # Industry presets layered on top of the base config. The strictest
  # (longest retention / most-frequent attestation) applied preset wins.
  [audit.compliance.soc2]
  applied                     = true
  retention_days              = 365
  [audit.compliance.hipaa]
  applied                     = false
  retention_days              = 2190    # 6 years
  # encrypt_at_rest is an ENFORCEMENT-GATED CLAIM, not a switch (see below).
  # encrypt_at_rest           = true
  [audit.compliance.gdpr]
  applied                     = false
  # pseudonymize_actors is RESERVED / NOT IMPLEMENTED at v1.0.0 (see below).
  # pseudonymize_actors       = true
  [audit.compliance.fedramp]
  applied                     = false
  attestation_cadence_minutes = 15   # reserved: changes only the warned value; no marker is emitted
```

Each `[audit.compliance.<preset>]` table is a `CompliancePreset`:
`applied` / `retention_days` / `redact_content` /
`attestation_cadence_minutes` / `encrypt_at_rest` /
`pseudonymize_actors`. `AuditConfig::effective_retention_days()` and
`effective_attestation_cadence_minutes()` resolve the strictest active
policy.

**`encrypt_at_rest` and `pseudonymize_actors` are enforcement-gated
claims — the preset does NOT turn them on (#2401).** Setting either
`true` on an `applied` preset does not, by itself, make the daemon
perform the control:

- `encrypt_at_rest = true` records the *intent* to encrypt memory
  content at rest, but at-rest content encryption is only ACTIVE when
  the binary is built with `--features sqlcipher` **and**
  `AI_MEMORY_ENCRYPT_AT_REST=1` is set (env #37). Absent that gate,
  memory content is persisted in PLAINTEXT.
- `pseudonymize_actors = true` is **RESERVED and has no consumer at
  v1.0.0** — audit actor ids are recorded verbatim regardless of this
  flag. It is **retired from the shipped presets**; do not set it, and
  do not rely on it for compliance until a future release implements it.

To keep the substrate from advertising a control it does not perform,
an `applied` preset that sets `encrypt_at_rest = true` while the real
gate is inactive, or that sets `pseudonymize_actors = true` at all
(unsatisfiable at v1.0.0), **REFUSES to boot** — a hard boot ERROR
(non-zero exit; `tracing` target `compliance.unenforced`) naming the
preset, the unenforced field, what the daemon does NOT do, and the
remediation. It does not boot while silently failing to perform a
claimed compliance control. This is the operator cutline ruling
(2026-08-01, §1-condition-2: a compliance defaults-lie is a hard boot
ERROR); a compliance surface must fail closed, not serve while lying.
Only `retention_days` and `attestation_cadence_minutes` are actually
consumed by the preset resolver today — and the resolved cadence is
consumed only by the one-shot reserved-feature WARN (`src/audit.rs`
`warn_attestation_reserved_once`); no `CHECKPOINT.sig` marker is
emitted at v1.0.0.

### `[transcripts]` — transcript lifecycle sweeper (I3)

```toml
[transcripts]
default_ttl_secs       = 2592000     # 30d archive-eligibility; None → DEFAULT_TRANSCRIPT_TTL_SECS
archive_grace_secs     = 604800      # 7d linger before prune; None → DEFAULT_..._ARCHIVE_GRACE_SECS
max_decompressed_bytes = 16777216    # 16 MiB decompression-bomb cap (per fetch call)

  # Per-namespace overrides. Literal match first; trailing "/*" = subtree; "*" = catch-all (last).
  [transcripts.namespaces."projects/atlas"]
  default_ttl_secs   = 7776000       # 90d for this namespace
  archive_grace_secs = 1209600       # 14d
  auto_extract       = true          # opt into the R5 pre_store transcript-extractor hook
```

### `[hooks]` — outgoing-webhook signing (K7)

```toml
[hooks]
  [hooks.subscription]
  hmac_secret = "..."   # server-wide HMAC override; signs every webhook payload
```

`hmac_secret` is a secret: it is `skip_serializing`, redacted to
`<redacted>` in `Debug`, and zeroized on drop. Keep the config file
`chmod 600`. When unset, only per-subscription secrets apply.

### `[subscriptions]` — webhook SSRF guard (H11, #628) and private-PKI trust (#3705)

```toml
[subscriptions]
allow_loopback_webhooks = false   # default false closes an authenticated SSRF gadget
ca_cert = "/etc/ai-memory/webhook-ca.pem"   # optional: PEM certificate/CA trusted IN ADDITION to the public roots
```

`ca_cert` (v1.0.0 #3705) — webhook targets are `https://` only (plaintext
is refused everywhere, loopback included), so a receiver behind a private
PKI is reached by naming its certificate or CA here; the dispatcher trusts
it in addition to the public roots (explicit trust, never a downgrade). It
is installed once at boot; a configured file that cannot be read or parsed
REFUSES boot — never silently ignored. Unset keeps the public roots only.

Default-OFF rejects webhook URLs resolving to `127.0.0.0/8` /
`localhost` / `::1` (which are reachable from the daemon and would
expose locally-bound services such as Postgres on 5432). Set `true`
only for CI / dev.

### `[verify]` — link-verification replay protection (H5)

```toml
[verify]
require_nonce = false   # true → every POST /api/v1/links/verify must carry verification_nonce
```

When `true`, missing nonces → 400; replayed `(link_id, signature,
nonce)` tuples → 409 Conflict. Default-OFF preserves v0.6.x
verify-anytime semantics.

### `[agents]` — session-default recall scope (#518)

```toml
[agents]
  [agents.defaults]
    [agents.defaults.recall_scope]
    namespaces = ["projects/atlas"]   # default namespace filter (first applied today)
    since      = "24h"                # duration → since = now() - 24h
    tier       = "long"              # "short" / "mid" / "long"
    limit      = 50                  # default cap (still clamped to per-tool max 50)
```

Splices defaults into recall requests that pass `session_default=true`
and omit a field. Resolution: **explicit request args > recall_scope
defaults > compiled defaults** — the splice never overrides an explicit
filter.

### `[governance]` — fail-closed rule enforcement (SEC-2, #767)

```toml
[governance]
require_operator_pubkey = false   # true → refuse boot if enabled rules exist but no operator pubkey
```

When `true`, daemon `serve` refuses to start if `governance_rules`
contains any `enabled = 1` row AND no operator pubkey is resolved (env
`AI_MEMORY_OPERATOR_PUBKEY` or `~/.config/ai-memory/operator.key.pub`),
closing the fail-OPEN gap where a SQL-write gadget could install
unsigned enabled rules.

### `[confidence]` — shadow-observation retention (Cluster G, #767)

```toml
[confidence]
shadow_retention_days = 30   # GC purge window; None → 30; 0/negative → sweep is a no-op
```

### `[admin]` — admin-class caller allowlist (SHIP cluster, #946/#957/#960/#961)

```toml
[admin]
agent_ids = ["ops:admin", "ai:claude@workstation"]
```

**Default-closed.** When absent, every admin-class endpoint
(`GET /api/v1/export`, `GET /api/v1/agents`, `GET /api/v1/stats`, the
`POST /api/v1/quota/status` list path) returns `403 Forbidden`. Entries
must match a caller's resolved `agent_id` verbatim (no glob); entries
failing `validate_agent_id` are logged at `warn` and dropped so a typo
cannot lock the operator out. The role gate runs **after**
`api_key_auth` — set `api_key` too for sensitive corpora.

### `[a2a]` — Agent2Agent (A2A 1.0) discovery (CV-A4 Option B, #10813)

```toml
[a2a]
public_agent_card = true   # default true; set false to return 404 on /.well-known/agent-card.json
```

Controls whether the strict-allowlist, RFC 8785 JCS + detached JWS (`EdDSA`)
public Agent Card endpoint `GET /.well-known/agent-card.json` is served
unauthenticated. Set `public_agent_card = false` to opt out (the endpoint
returns `404 Not Found`); authenticated `GetExtendedAgentCard` on
`POST /api/v1/a2a` remains available to credential-bound callers.

## Canonical resolver

Every LLM / embedder / reranker / storage decision in the binary
consumes the corresponding `Resolved*` struct produced by these
methods:

- `AppConfig::resolve_llm(cli_backend, cli_model, cli_base_url)`
- `AppConfig::resolve_llm_auto_tag()` — the one EXCEPTION to the sentence
  above: at v1.0.0 it has no production caller (test-only, `src/config/sections_tests.rs:627`
  / `:639`, and `tests/it_sqlite_core/config_sections_cross_crate.rs:68`). Production consumes only `[llm.auto_tag].model`,
  threaded through the PRIMARY `[llm]` client; its `backend` / `base_url` /
  `api_key_env` / `api_key_file` are parsed, WARNed about at boot, and
  otherwise ignored (#3808, #3902).
- `AppConfig::resolve_embeddings()` — #1598: full per-field ladder
  (`AI_MEMORY_EMBED_*` env > `[embeddings]` section > legacy flat
  `embed_url`/`embedding_model`/`ollama_url` > compiled default), embed
  API key via `AI_MEMORY_EMBED_API_KEY` > per-vendor alias env >
  `api_key_env` > `api_key_file` (0400), vector dim via
  `[embeddings].dim` override > `KNOWN_EMBEDDING_DIMS` table. Consumed
  by the MCP stdio init, daemon `build_embedder`, `ai-memory doctor`
  ("Embeddings Reachability (#1598)" section), and `ai-memory reembed`.
- `AppConfig::resolve_reranker()`
- `AppConfig::resolve_storage()`
- `AppConfig::resolve_limits()` — resource caps; produces `ResolvedLimits`
  (`max_memories_per_day` / `max_storage_bytes` / `max_links_per_day`
  as `i64`, `max_page_size` and the #1733 `max_inflight_requests` as
  `usize`). The three quota fields seed the
  process-wide `crate::quotas::QuotaDefaults` OnceLock once at boot (the
  `agent_quotas`-row SQL binds have no `AppConfig` in scope);
  `max_page_size` lands on `AppState.max_page_size`, read by every Axum
  handler via `State(app)`. Precedence ladder for this section is
  `AI_MEMORY_MAX_* env > [limits] > compiled default` (no CLI flag, no
  legacy flat field). Non-positive / unparseable values are filtered so
  a stray `0` `max_page_size` cannot clamp every list response to empty —
  **except `max_inflight_requests`**, which is resolved by
  `env_tristate_usize` (no `> 0` filter) precisely so an explicit `0` can
  mean "operator disabled admission control", distinct from unset. Do not
  read the filtering sentence as covering that knob.

**Uniform precedence ladder** (CLI > env > config > legacy > compiled):

```
CLI flag  >  AI_MEMORY_LLM_* env  >  [llm] section  >  legacy flat fields  >  compiled default
```

**Precedence exception 1 — the store-URL inversion (#1927 / CWE-214).**
`AppConfig::resolve_store_url` (`src/store_url.rs`) deliberately
INVERTS the ladder above: `AI_MEMORY_STORE_URL_FILE` (env #158) >
`AI_MEMORY_STORE_URL` (env #157) > the `--store-url` CLI flag. Here
**env beats flag** — the reverse of every other knob. This is
intentional: argv is world-readable via `/proc/<pid>/cmdline` and
`ps auxww`, so the leakier channel (`--store-url`, which can carry a
Postgres DSN password) must NOT be able to override the safer ones
(the owner-only env block, or a `0600` file). `--store-url` carries no
`#[arg(env = …)]`, so clap does not merge the flag and the env into one
slot; passing a password-bearing `--store-url` while an env channel is
set logs a WARN naming both. Source:
`src/store_url.rs::{STORE_URL_FILE_ENV, STORE_URL_ENV, resolve_store_url}`.

**Precedence exception 2 — additive encryption enabling.** Application
content encryption is enabled by a true `[encryption].at_rest` config/seed
OR a truthy `AI_MEMORY_ENCRYPT_AT_REST` value
(`src/encryption/seal.rs::encryption_enabled`); a falsy env value does not
override an enabled config. This is an OR, not an env-over-config
override.

Resolvers are pure (no network I/O). File reads for `api_key_file`
happen at resolve time; permission-bit enforcement is non-fatal and
surfaces via `KeySource::Error(reason)` so the daemon can boot and
report the problem through `ai-memory doctor` rather than failing
at load time.

The `Resolved*` structs carry provenance tags:

- `ConfigSource` — which layer of the precedence ladder won
  (`Cli` / `Env` / `Config` / `Legacy` / `CompiledDefault`).
- `KeySource` — where the resolved API key came from
  (`ProcessEnv` / `AliasFallback(name)` / `ConfigEnvVar(name)` /
  `ConfigFile(path)` / `None` / `Error(reason)`).

The `ResolvedLlm::Debug` impl redacts the resolved `api_key` to
`<redacted>` so accidental `{:?}` prints never leak credentials.

## Secret handling discipline

`[llm].api_key = "<literal>"` is **REJECTED at parse time** with a
clear stderr error. **[#3166]** The daemon no longer falls back to
`AppConfig::default()` on rejection — that fail-OPEN behaviour meant a
rejected (or merely typo'd) config silently repointed `db` at the relative
`ai-memory.db` in the working directory. Boot now REFUSES with exit `78`
(`EX_CONFIG`) and nothing is started; the operator sees:

```
ai-memory: config rejected (~/.config/ai-memory/config.toml): inline
`api_key = "<literal>"` in [llm] is forbidden — use
`api_key_env = "<ENV_VAR_NAME>"` to reference a process env var, or
`api_key_file = "/path/to/key"` to reference a file (mode 0400
enforced). Inline secrets in config.toml (typically world-readable)
are a credential leak.
```

`[llm].api_key_env` and `[llm].api_key_file` are mutually exclusive
— the daemon refuses to load a config that sets both. Same mutex
applies to `[llm.auto_tag]`.

`[llm].api_key_file` requires `mode 0400` (or stricter). The check
is skipped on non-Unix platforms. To opt out (operator-advisory,
NOT recommended for production):

```bash
export AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS=1
```

This is the same escape hatch [#1055](https://github.com/alphaonedev/ai-memory-mcp/issues/1055)
introduced for `--db-passphrase-file` (CLI flag; env var for the passphrase value itself is `AI_MEMORY_DB_PASSPHRASE`).

## Migration from v0.6.x (legacy flat fields)

The v0.6.x flat-field shape (`llm_model`, `ollama_url`, `embed_url`,
`embedding_model`, `cross_encoder`, `default_namespace`,
`archive_on_gc`, `archive_max_days`, `max_memory_mb`,
`auto_tag_model`) still parse at v1.0.0 and feed the
resolver's `Legacy` arm. Loading a legacy config emits a one-shot
stderr WARN pointing operators at the migration tool. **These fields
remain parseable at v1.0.0.**

**Most** legacy flat fields remain lower-precedence **fallbacks** to
their sectioned replacements, not inert: the
sectioned value wins where it is set, and the flat field still decides
any key the sections leave unset. For `archive_on_gc` that difference
governs whether TTL expiry is reversible, so [#3385](https://github.com/alphaonedev/ai-memory-mcp/issues/3385)
adds a dedicated one-shot stderr WARN whenever the flat key is the one
in effect, or the two keys disagree, and makes `ai-memory doctor` report
the effective `archive_on_gc` value alongside its `archive_on_gc_source`
(`config` / `legacy` / `compiled-default`). They were slated for removal in v0.8.0
(the `#[deprecated(note = "… slated for removal in v0.8.0")]`
attribute in `src/config.rs` still says so), but that hard removal
has not yet shipped — migrate off them with `ai-memory config
migrate` rather than relying on the stale target.

`max_memory_mb` is the **exception** to that fallback rule. Both its
flat and its `[storage]` form are parsed and carried for compatibility
but enforce **no memory or storage limit** and emit a warning: the
resolver carries the value and fires a one-shot WARN on `target:
config.max_memory_mb` whenever it is set (`src/config.rs:213`, fired
from `src/config/app_config_resolvers.rs:613`), and the deprecated-key ledger records the
same exception (`src/config/deprecated_keys.rs:103`). Use
`[limits].max_storage_bytes` / `AI_MEMORY_MAX_STORAGE_BYTES` for a
per-agent storage quota; it is **not** a process RAM limit. Nothing
caps process RAM at v1.0.0.

To migrate in place:

The first command writes `<file>.bak.<ts>` and rewrites the file; with `--dry-run` it prints the diff and writes nothing. With `--also-clean-claude-json` it additionally removes `mcpServers.<*>.env` from `~/.claude.json`.

```bash
ai-memory config migrate
ai-memory config migrate --dry-run
ai-memory config migrate \
    --also-clean-claude-json
```

The migrator is **idempotent** — running against an already-v2 file
is a no-op INFO log.

## Reachability probe

`ai-memory doctor` emits a section `LLM Reachability (#1146)` that
resolves the canonical LLM config and probes the endpoint with the
resolved Bearer key:

- `ollama` → `GET <base_url>/api/tags` (no auth)
- any OpenAI-compatible → `GET <base_url>/models` (Bearer auth)

Severity partition:

| Severity | HTTP outcomes                                    |
|----------|--------------------------------------------------|
| INFO     | 200 (vendor reachable + auth OK)                 |
| WARN     | 401 / 403 (auth issue; URL reachable)            |
| WARN     | 429 (rate-limited; reachable)                    |
| WARN     | 5xx (vendor outage; reachable)                   |
| CRIT     | 4xx other (likely wrong base_url / endpoint)     |
| CRIT     | network / DNS / connect-refused / TLS error      |

Surfaces the resolved provenance facts (`backend`, `model`,
`base_url`, `config_source`, `key_source`) so the operator can see
WHICH precedence layer won.

## API-key resolution chain

For non-Ollama backends, the resolver consults these layers in
order:

1. `AI_MEMORY_LLM_API_KEY` (process env) — universal escape hatch.
2. Per-vendor process env-var fallback:
   - `xai` → `XAI_API_KEY`
   - `openai` → `OPENAI_API_KEY`
   - `anthropic` → `ANTHROPIC_API_KEY`
   - `gemini` → `GEMINI_API_KEY` (or `GOOGLE_API_KEY`)
   - `mistral` → `MISTRAL_API_KEY`
   - `groq` → `GROQ_API_KEY`
   - `together` → `TOGETHER_API_KEY`
   - `cerebras` → `CEREBRAS_API_KEY`
   - `openrouter` → `OPENROUTER_API_KEY`
   - `fireworks` → `FIREWORKS_API_KEY`
3. `[llm].api_key_env = "<NAME>"` — config-pointed env var.
4. `[llm].api_key_file = "/path"` — file (mode 0400 enforced).

If all four return empty, the resolver returns `KeySource::None`
(correct for `backend = "ollama"`; a misconfiguration for any
OpenAI-compatible backend — `ai-memory doctor` surfaces this).

## Backend defaults

For each backend, the resolver applies these defaults when the
operator does not override:

| Backend          | Default base URL                                  | Default model                                   |
|------------------|---------------------------------------------------|-------------------------------------------------|
| `ollama`         | `http://localhost:11434`                          | `gemma3:4b`                                     |
| `openai`         | `https://api.openai.com/v1`                       | `gpt-5`                                         |
| `xai`            | `https://api.x.ai/v1`                             | `grok-4.3`                                      |
| `anthropic`      | `https://api.anthropic.com/v1`                    | `claude-opus-4.7`                               |
| `gemini`         | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-2.0-flash`                      |
| `mistral`        | `https://api.mistral.ai/v1`                       | `mistral-large-latest`                          |
| `groq`           | `https://api.groq.com/openai/v1`                  | `llama-3.3-70b-versatile`                       |
| `together`       | `https://api.together.xyz/v1`                     | `meta-llama/Llama-3.3-70B-Instruct-Turbo`       |
| `cerebras`       | `https://api.cerebras.ai/v1`                      | `llama-3.3-70b`                                 |
| `openrouter`     | `https://openrouter.ai/api/v1`                    | `openai/gpt-5`                                  |
| `fireworks`      | `https://api.fireworks.ai/inference/v1`           | `accounts/fireworks/models/llama-v3p3-70b-instruct` |
| `lmstudio`       | `http://localhost:1234/v1`                        | `local-model`                                   |
| `vllm`           | `http://localhost:8000/v1`                        | `local-model`                                   |
| `openai-compatible` | _(no meaningful default — operator must set `base_url`; the env-var path errors without it)_ | `gemma3:4b` (legacy fallthrough)                |

Alias URLs for `[llm]` are resolved from the same canonical table as the
environment-based client. At v1.0.0 that resolution reaches production for
`[llm]` ONLY: `AppConfig::resolve_llm_auto_tag` (`src/config/app_config_resolvers.rs:430`) does
resolve an alias URL from the same canonical table for `[llm.auto_tag]`, but
it has no production caller — its only callers are test cells inside the
`#[cfg(test)] mod tests` block that begins at `src/config.rs:578`
(`src/config/sections_tests.rs:627`, `:639`),
`tests/it_sqlite_core/config_sections_cross_crate.rs:68`, and
`tests/it_sqlite_core/retired_provider_aliases.rs:706`, `:717`. Production threads only the
`[llm.auto_tag].model` string through the PRIMARY `[llm]` client, so setting
`[llm.auto_tag].base_url` — or an aliased `[llm.auto_tag].backend` — does NOT
point auto-tagging at a different endpoint, and the daemon WARNs at boot that
the key is ignored (#3808, #3811, #3902). Only `ollama` defaults to
port 11434; `vllm` defaults to port 8000 with `/v1`. `openai-compatible`
requires an explicit `base_url`. An unknown or misspelled backend has no
default URL and is refused by client construction and the LLM reachability
probe in `doctor`, including when an explicit URL and API key are present.
`doctor` reports the invalid backend without sending a request (#3811, #3860).

The model defaults are intentionally aggressive — operators MUST
verify the chosen model exists on their account before relying on it.

## Optional vector-index backend — `vectorlite` (off-by-default)

By default ai-memory serves approximate-nearest-neighbour recall from a
**built-in pure-Rust HNSW index** (`src/hnsw.rs`) — no native dependency,
no extra build step, works everywhere the binary works. For deployments
that want a SQLite-native ANN backend, an **off-by-default cargo feature**
`vectorlite` ([#1860](https://github.com/alphaonedev/ai-memory-mcp/issues/1860)
/ [#2219](https://github.com/alphaonedev/ai-memory-mcp/issues/2219)) wires
the [vectorlite](https://github.com/1yefuwang1/vectorlite) SQLite loadable
extension in as an alternate index.

It is opt-in in **three** independent steps — none of which a stock build
performs — because the extension is a **native shared library** that ships
outside the Rust dependency graph:

1. **Compile the feature in.** `vectorlite = ["rusqlite/load_extension"]`
   in `Cargo.toml` is OFF by default:

   ```bash
   cargo build --release --features vectorlite
   ```

   A stock (`--features`-less) build never reads the env var below and
   never loads any extension. There is **no Rust `vectorlite` crate** — the
   crates.io name of that spelling is unrelated to this project — so the
   native library is acquired out-of-band, not via `cargo`.

2. **Acquire the native library out-of-band.** The `.so` / `.dylib` /
   `.dll` is fetched by the repo's helper script rather than a package
   manager:

   The helper writes the library to `/opt/ai-memory/vectorlite.{so|dylib|dll}`:

   ```bash
   scripts/fetch-vectorlite.sh /opt/ai-memory
   ```

   The helper downloads the correct per-platform artefact (from the
   Apache-2.0 [vectorlite](https://github.com/1yefuwang1/vectorlite)
   project — there is no Rust crate) and prints the
   `export AI_MEMORY_VECTORLITE_EXTENSION=<path>` line to use. The filename
   **MUST keep the `vectorlite` stem** — SQLite derives the
   `sqlite3_vectorlite_init` entry-point name from the file stem, so a
   renamed library will not load.

3. **Point the runtime at it.** Set the path at daemon / MCP startup:

   ```bash
   export AI_MEMORY_VECTORLITE_EXTENSION=/opt/ai-memory/vectorlite.so
   ```

   (env-var row #145 in the docs/reference/ARCHITECTURE_REFERENCE.md environment-variable table.)

**Fail-closed-to-pure-Rust-HNSW behaviour.** This is the data-integrity
guarantee: when the feature is compiled AND the path is set, the
vector-index funnel loads the extension as the ANN backend; but if the var
is **unset / empty**, if the library **fails to load or fails its
construction-time smoke test**, or if it **hard-fails mid-life**, the
substrate silently **degrades to the built-in pure-Rust HNSW index**. The
durable memory **text** is never at risk — an ANN index is derived,
regenerable data (the North-Star "degrade, never corrupt; worst case is
fewer results, never wrong results"). A misconfigured extension therefore
never takes the substrate down; it only forgoes the acceleration.

Sibling off-by-default cargo feature: `fs-notify`
([#1978](https://github.com/alphaonedev/ai-memory-mcp/issues/1978) /
[#2220](https://github.com/alphaonedev/ai-memory-mcp/issues/2220)) — the
event-driven (`inotify` / FSEvents / ReadDirectoryChangesW) watch path for
the L3 `ai-memory watch` capture daemon, which likewise degrades to the
dependency-free std-only poll loop when absent or on init failure.

Source: `src/vectorlite.rs::{VECTORLITE_EXTENSION_ENV,from_env}` +
`src/hnsw.rs`.

## `[wake_hub]` — same-host agent wake plane (off unless invoked)

Operator knobs for `ai-memory wake-hub`
([#3467](https://github.com/alphaonedev/ai-memory-mcp/issues/3467), EPIC
[#3466](https://github.com/alphaonedev/ai-memory-mcp/issues/3466)). The block is
**inert on its own** — nothing here starts a hub; only the subcommand does.

```toml
[wake_hub]
socket = "/run/user/1000/ai-memory/wake-hub.sock"
hub_id = "ai-memory-wake-hub"
max_connections = 256          # further clamped at start-up by RLIMIT_NOFILE
queue_bytes = 65536            # per recipient — the bound that caps memory
global_egress_bytes = 33554432 # hub-wide ceiling on queued egress
rate_per_sec = 500             # authenticated frames/s, per connection
rate_burst = 2000              # fan-out is charged to the SENDER
pending_max_agents = 1024      # coalesced offline state, bounded
pending_max_ids = 64           # ids retained per offline agent, then `lagged`
allowlist = "/run/user/1000/ai-memory/wake-hub-allow.json"   # #3468
sink_socket = "/run/user/1000/ai-memory/wake-hub.sock"       # #3469
```

**`sink_socket`** (#3469) is the client end, and the only key in this block
that `ai-memory serve` reads. Set it and the daemon forwards a content-free
wake to that hub every time a `memory_notify` commits, so a recipient learns it
has mail in about a millisecond instead of on its next poll. Leave it unset —
the default — and no forwarder is started, no socket is opened and no identity
is loaded; recipients fall back to their backstop inbox poll, which remains the
guarantee either way.

Setting it also requires two things to be true, and the daemon says exactly
which one is missing if not:

1. this host has the daemon's enrolled keypair (`daemon.priv`) in the ai-memory
   key directory — it is auto-generated on first start; and
2. the hub's allowlist carries a row binding `wake-hub-producer` to that
   daemon public key, published with
   `identity hub-cache --daemon-producer` (off by default; it reads only the
   public key and records the grant on the audit spine, and omitting it on the
   next refresh revokes the daemon's wake authority).

The daemon issues its own short-lived `a2a-hub/join/v1` delegation for the
reserved `wake-hub-producer` session under that enrolled key, minting a fresh
in-memory session key per connection; no second private key exists and nothing
is written to disk. A configured-but-unstartable forwarder is an ERROR log and
no socket, never a silent skip — and it never takes `serve` down with it,
because the wake is a hint and the durable inbox row is the record.

**`allowlist`** (#3468) is the version-2 public snapshot produced by
`identity hub-cache`: enrolled public keys, proven v97 binding authority and
binding time, revoked delegated keys, and a mandatory refresh timestamp. The
hub loads only a regular file owned by its uid, with exact mode 0600, through
one descriptor; symlinks, duplicate ids and unsupported formats are refused.
Refresh the complete snapshot more frequently than its 60-second maximum age.
The hub revalidates established sessions every second, including idle listeners.
No private key or store handle is needed in the hub. Cache publication is
preceded by allow/revoke events in the durable audit spine on SQLite or PostgreSQL.

**Unset means the hub admits NOBODY.** That is the fail-closed default, not a
degraded mode: a wake plane with no identity source must refuse rather than
trust whoever can reach the socket. If the key IS set and the file cannot be
loaded, the hub REFUSES TO START rather than falling back — reporting
`delegation/v1` in `--posture` while actually admitting nobody would be worse
than either posture stated honestly. `ai-memory wake-hub --posture` prints which
of the two verifiers a given configuration installs.

Precedence per field: **CLI flag > `[wake_hub]` > compiled bound**
(`src/wake_hub/limits.rs`). Every field is optional, and an unset field falls
through to the compiled bound — so a partial block can never widen a limit by
omission.

The block is `deny_unknown_fields`: an invented or misspelled key is a hard
config error, not a silently-ignored line. That matters here more than
elsewhere, because every key in this block is a *limit* — an operator who
believes they tightened one must not be wrong about it (same #3166 fail-closed
posture as the rest of the boot contract).

**What is deliberately NOT configurable.** There is no key that disables
identity verification, none that lets the hub carry a message body, and none
that removes a bound. The socket mode (0600), its parent directory mode (0700),
the wake-metadata ceiling (256 B), the wire frame ceiling and the pre-auth rate
limit are all compiled invariants. The hub carries no durable truth — the
ai-memory inbox row is the record and the `<=60 s` backstop poll is the
guarantee — so every limit here degrades wake latency and never correctness.

Source: `src/config/agent_sections.rs::WakeHubConfig` + `src/wake_hub/limits.rs`;
`ai-memory wake-hub --posture --json` prints the resolved values.

## Boot contract — what happens to a config the daemon cannot honour

**[#3166]** Boot FAILS CLOSED. The rule is one sentence: *a boot must never
silently open a different database than the one configured.*

| Config state | Behaviour |
|---|---|
| File ABSENT | Compiled defaults. Documented, unchanged. |
| `AI_MEMORY_NO_CONFIG` truthy (`1`/`true`/`yes`/`on`) | File skipped, compiled defaults. Unchanged. |
| File parses and validates | Loaded. `ai-memory: loaded config from <path>` on stderr. |
| TOML syntax error | **Boot REFUSED.** Error printed, exit `78` (`EX_CONFIG`). No database opened. |
| Secret-handling rejection (inline `api_key`, `api_key_env`+`api_key_file` both set, lax key-file mode) | **Boot REFUSED.** Exit `78`. |
| File unreadable (`EACCES`, `EIO`, a directory in its place) | **Boot REFUSED.** The io error is surfaced with its `ErrorKind`, never flattened into the "missing file" arm. Exit `78`. |

### Where `config.toml` is looked for

`config.toml` lives at **`~/.config/ai-memory/config.toml`** on every platform —
this is the single documented location. Resolution differs by OS:

**Linux / Windows [#3002].** The path resolves through the platform config dir
(`dirs::config_dir()`) — the SAME resolver the identity key dir
(`<config-dir>/ai-memory/keys`) and the hooks file
(`<config-dir>/ai-memory/hooks.toml`) use. On Linux that is
`$XDG_CONFIG_HOME/ai-memory/config.toml` when `XDG_CONFIG_HOME` is set, else
`~/.config/ai-memory/config.toml`:

| `XDG_CONFIG_HOME` | Resolved path |
|---|---|
| unset | `~/.config/ai-memory/config.toml` (unchanged) |
| set, and it carries `ai-memory/config.toml` | `$XDG_CONFIG_HOME/ai-memory/config.toml` |
| set, empty, but `~/.config/ai-memory/config.toml` exists | **the legacy `~/.config` file, plus a one-shot stderr WARN** |
| set, and neither file exists | `$XDG_CONFIG_HOME/ai-memory/config.toml` (where a default is written by a writing command, see "When the default config is written" below) |

**macOS [#3329].** `dirs::config_dir()` on macOS is
`~/Library/Application Support`, which is where the identity **keys** and hooks
live — but the config file is resolved at the DOCUMENTED
`~/.config/ai-memory/config.toml`, NOT under `~/Library`. (This is the
keys-in-Library / config-in-`~/.config` split described in
[`batman-active-mode.md`](batman-active-mode.md).) Precedence, so a config is
never silently ignored:

| State | Resolved path |
|---|---|
| `~/.config/ai-memory/config.toml` exists | **`~/.config/…` (documented) wins.** If a `~/Library/Application Support/ai-memory/config.toml` also exists it is SHADOWED with a loud stderr WARN — delete or merge it. |
| only `~/Library/Application Support/ai-memory/config.toml` exists | It is HONOURED (a config is never dropped) with a one-shot WARN asking you to move it to `~/.config`. |
| neither exists | `~/.config/ai-memory/config.toml` — the default config a writing command seeds (`write_default_if_missing`) lands here. |

**When the default config is written [#9620].** Only a command that writes
state seeds the default `config.toml` on a host that has none: `serve`, `mcp`,
`sync-daemon`, `boot`, `install`, `wrap`, `store`, `capture-turn`, `import`,
`restore` and `mine`. Every other verb — the read-only and diagnostic ones
(`wake-hub --posture` and `--health`, `doctor`, `config check` and `show`, the
`verify-*` family, `stats`, `list`, `get`, `recall`, `search`, `completions`,
`man`) and any verb added later — does not create, change or truncate the
config file at start. This statement covers the config file only: other
start-up writes are tracked separately (the key pair, #9574; the audit and
forensic log directory, #9663; the database file, #9776).

The write has two outcomes. Either the complete default file exists at the
path as a regular file, or the path is left exactly as it was and the command
reports one error. A regular file already at the path is kept byte for byte.
Any other entry there (a symbolic link, dangling or not, a directory, a FIFO,
a socket or a device) is refused with
`config path exists and is a <kind>, not a regular file; it was left unchanged`
and is never followed or opened by the write (the config loader, which runs
before it, waiting on a FIFO at the path is tracked as #9784). A missing path is filled through a temp file
in the same directory, created exclusive, written and synced, then published
with a hard link that refuses an existing path, so the config file appears
atomically and complete or not at all; the temp file is removed on every
outcome. On a filesystem without hard links the write fails, and the command
runs on compiled defaults. A refused or failed write is reported on stderr as
`ai-memory: WARN could not write the default config <path>: <error>` while the
command still runs.

`ai-memory config check` with no `--file` on a host with no config file exits
`0` and prints
`OK: no config file at <path>; the daemon starts on compiled defaults (nothing to check)`;
a missing `--file` path still exits `2`.

With a truthy `AI_MEMORY_NO_CONFIG` no config file is read, so none of the
config-path WARNs in either table (legacy `~/.config`, shadowed Library file,
Library-only file) is printed [#3603]. The path resolution itself is
unchanged.

> **macOS upgrade note (#3329).** Before this fix the macOS binary preferred the
> `~/Library/Application Support` path, so an operator who followed the docs and
> wrote `~/.config/ai-memory/config.toml` had it silently ignored whenever a
> Library default existed — a dangerous silent revert to compiled defaults
> (MiniLM-384, no LLM). If your macOS node previously kept its real config at
> `~/Library/Application Support/ai-memory/config.toml`, it is still honoured
> (with a WARN); move it to `~/.config/ai-memory/config.toml` to match the docs.
> The boot banner (`ai-memory: loaded config from <path>`) always prints the
> resolved path — check it if in doubt.

The XDG "legacy `~/.config`, plus WARN" row above is a deliberate migration
guard, not sloppiness. Before #3002
the path was hardcoded to `$HOME/.config`; making it XDG-aware without a
fallback would mean that on any host setting `XDG_CONFIG_HOME` the operator's
existing config simply stops being found. An ABSENT config is the documented
"compiled defaults" case, so the #3166 boot refusal does NOT fire — `db` would
silently revert to the relative `ai-memory.db` in the working directory, which
is exactly the corpus split-brain #3166 exists to prevent. Honouring the legacy
file (loudly) keeps the upgrade lossless; move it to the XDG root to
consolidate with the keys and hooks.

Why refusing is the safe answer: on a fall-back to compiled defaults, `db`
becomes the RELATIVE `ai-memory.db` resolved against the process working
directory, so the daemon opens/creates a fresh empty database, serves
`count=0`, and accepts writes into that orphan — corpus split-brain against
the real corpus at the configured path. `[storage].append_only`,
`[governance].require_operator_pubkey` and `[[permissions.rules]]` revert in
the same stroke.

Four subcommands deliberately keep running on compiled defaults, because
refusing them would remove the operator's ability to diagnose or repair the
fault:

- `ai-memory doctor` — reports the breakage in its `Configuration` section
  (severity `Critical`, with the parse/io error verbatim) and states that every
  other section reflects compiled defaults.
- `ai-memory config` — the repair verb; it reads and rewrites the file directly
  and has its own parse-error exit codes.
- `ai-memory completions` / `ai-memory man` — pure argv-to-stdout generators.

`--version` and `--help` are unaffected: argv is parsed before the config is
resolved.

Everything else — including `ai-memory boot` — fails closed. Serving an agent
its first-turn context out of the wrong database is a WRONG ANSWER, which the
data-integrity directive ranks with corruption, not with degraded function.

## Quality-gate module-size ceilings (not runtime config)

[#3587](https://github.com/alphaonedev/ai-memory-mcp/issues/3587) U5a
bumped three QUAL-10 **test** ceilings so later swarm anti-drift units
can land without fighting
`tests/qual_10_module_size_ceiling.rs`. That commit added **no**
`config.toml` keys, no `[qual]` / `[autonomy]` / extra `[curator]`
fields, and no env knobs. Do not look for these numbers in this schema
file's TOML examples — they are lockstep rows in the QUAL-10 table:

| Module | Ceiling after U5a |
|---|---|
| `src/storage/mod.rs` | 35_200 |
| `src/config.rs` | 15_500 |
| `src/cli/install.rs` | 3_900 |

QUAL-6 stays 132. Full dated rationale:
[`ENGINEERING_STANDARDS.md`](ENGINEERING_STANDARDS.html) §2.7.
Line-file watch capture (U2) is documented in
[`anti-drift.md`](anti-drift.html); it is a CLI `--host file:<path>`
source, not a config section.

## Related

- [#1146](https://github.com/alphaonedev/ai-memory-mcp/issues/1146) —
  umbrella issue for this schema (QC-amended 2026-05-22).
- [#1067](https://github.com/alphaonedev/ai-memory-mcp/issues/1067) —
  the underlying provider-agnostic LLM substrate this schema configures.
- [#1143](https://github.com/alphaonedev/ai-memory-mcp/issues/1143) —
  the sibling-site cleanup this schema subsumed (embed-client wire-shape
  disambiguation; its boot-site behaviour is superseded by #1598's
  API-capable `[embeddings]` resolver).
- [#1598](https://github.com/alphaonedev/ai-memory-mcp/issues/1598) —
  API-wired embeddings: `[embeddings]` backend/base_url/api_key/dim
  fields, `AI_MEMORY_EMBED_*` env vars, fail-closed embedder boot
  (#1593), truthful capabilities (#1594), resilient backfill (#1595),
  `ai-memory reembed`, doctor "Embeddings Reachability" section.
- [#1055](https://github.com/alphaonedev/ai-memory-mcp/issues/1055) —
  the `AI_MEMORY_PASSPHRASE_FILE_ALLOW_LAX_PERMS` escape hatch
  reused by `api_key_file`.
- docs/reference/ARCHITECTURE_REFERENCE.md `### Environment Variables` — full env-var table with
  precedence ladder and classification (`secret` / `config` /
  `test-only`).

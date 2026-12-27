#!/usr/bin/env bash
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# v1.0.0 guardrail-D (2x5-vote decision memory b682c76a) — FAIL-CLOSED
# MIGRATION-LADDER-UNIQUENESS gate.
#
# THE DEFECT THIS CLOSES (the silent migration-ladder-collision class).
# Migration SQL is loaded by `include_str!` at explicit paths in
# `crates/ai-memory-store-sqlite/src/storage/migrations.rs` (sqlite) + `crates/ai-memory-store-postgres/src/postgres.rs` (postgres)
# with NO uniqueness enforcement anywhere. A PR built on an OLD base can add
# `migrations/postgres/0041_v82_archived_valid_time.sql` (#2036) while release
# already carries `migrations/postgres/0041_v84_embedding_space.sql` — SAME
# numeric prefix, DIFFERENT filename => ZERO git conflict. git silently keeps
# BOTH, the build succeeds, and a CORRUPTED / ambiguous ladder ships fleet-wide.
# Probe-guarded ALTERs make a double-apply a silent no-op (non-fail-closed).
# #2192 renumbered the collider to `0042_v85_*`; THIS gate structurally
# prevents the whole class from ever re-landing silently.
#
# DATA-INTEGRITY posture (North Star): a mixed / ambiguous schema ladder is a
# corruption vector; this gate DEGRADES a colliding PR to a loud non-zero exit
# rather than letting it corrupt the ladder. Fail-closed, not fail-silent.
#
# DETECTION RULES (any one => non-zero exit):
#   (a) two files in migrations/<backend>/ sharing the same 4-digit numeric
#       prefix (e.g. two `0041_*`) — the EXACT #2036-vs-#2192 collision shape.
#   (b) two ladder ARMS declaring the same schema VERSION (a duplicate
#       `if version < N {` in migrations.rs, or a duplicate `migrate_vN` /
#       `if current_version < N {` in postgres.rs). Arm-lane hardening (#2198,
#       Fable audit of #2197): the CURRENT house convention phrases the TAIL
#       arms against the const — `if version < CURRENT_SCHEMA_VERSION {` — which
#       is INVISIBLE to a literal-`N` scan (three demonstrated escapes: a 2nd
#       const-phrased arm; a literal `if version < 85` that duplicates the
#       const-phrased v85 tip; a postgres `fn migrate_v85_extra` name-variant).
#       So rule (b) now ALSO: (b1) NORMALIZES symbolic arms — a literal /
#       resolved-arithmetic (`CURRENT_SCHEMA_VERSION - K`) arm AT OR ABOVE the
#       const tip collides with the const-phrased cohort; (b2) PINS the exact
#       count of bare const-phrased arms per adapter (a silent add moves the
#       count and fails — bump the pin in lockstep, module-size-ceiling style);
#       (b3) flags a DUPLICATE migrate_vN VERSION even under a name-variant
#       (`migrate_vNN_suffix`) the exact-name dup regex misses.
#   (c) a GAP (outside the documented historical allow-list) OR a
#       non-monotonic jump in the ladder numbering: file prefixes must be
#       gap-free per backend, and the literal `if version < N` arm sequence
#       must be strictly increasing.
#   (d) cross-adapter DISAGREEMENT: the sqlite `CURRENT_SCHEMA_VERSION` must
#       equal the postgres `CURRENT_SCHEMA_VERSION`, the highest-prefix
#       migration file in each backend must carry that same `vNN` tag, and the
#       postgres ladder tip (`migrate_vN`) must equal it too.
#   (e) an ORPHAN migration file (present on disk but referenced NOWHERE under
#       src/, and not on the documented exempt list), or an `include_str!`
#       arm referencing a file that is missing on disk.
#   (f) a BOOTSTRAP↔LADDER FORWARD REFERENCE (#2424, the GA-blocker class): a
#       `CREATE [UNIQUE] INDEX` in a backend's BOOTSTRAP schema that references
#       a column the LADDER adds via `ALTER TABLE <t> ADD COLUMN <c>`. Both
#       adapters replay the bootstrap on EVERY open — `db::open` (sqlite) and
#       `PostgresStore::connect` (postgres) apply it BEFORE `migrate` — so on a
#       LEGACY database the pre-existing table makes `CREATE TABLE IF NOT
#       EXISTS` a no-op, the ALTER-added column is absent, and the inline index
#       CRASHES the open. `CREATE INDEX IF NOT EXISTS` does NOT save you: the
#       `IF NOT EXISTS` is keyed on the INDEX NAME, so a legacy DB that never
#       reached the arm which creates it takes the CREATE path and errors on
#       the missing column. This is exactly #1861 (sqlite, `idx_memories_cid`)
#       and #2424 (postgres: v67 `idx_memories_target_agent_id`, v74
#       `idx_memories_cid`, v84 `idx_memories_embedding_space` — two live
#       deployments bricked). An index on a ladder-added column belongs
#       EXCLUSIVELY in its `migrate_vN` arm / migration .sql file, which runs
#       AFTER the ALTER on legacy DBs and still runs on fresh installs (they
#       enter the ladder at version 0 and execute every arm) — so
#       `bootstrap(fresh)` and `ladder(v0→tip)` converge on the same schema.
#       That equivalence is the invariant; this rule is its static enforcement.
#   (g) a MISSING or SYMBOLICALLY-KEYED per-migration METADATA row (#3158, the
#       claims-truth class). `crates/ai-memory-store-sqlite/src/storage/migration_meta.rs::MIGRATION_LADDER`
#       is the operator-facing answer to "is this migration reversible? does it
#       lose data? is it idempotent?" — the input to every rollback plan. It
#       drifted silently to the point where the tail row was keyed to
#       `current_schema_version()` (so it re-labelled itself on every bump,
#       `meta_for(54)` returned None, `meta_for(89)` returned v54's semantics,
#       and there were NO rows at all for v54–v88 — 35 arms including three
#       full-table rebuilds), while its own lockstep test asserted
#       `last().version == current_schema_version()`, TRUE BY CONSTRUCTION.
#       This rule enforces, from the shell lane: (g1) exactly ONE meta row per
#       sqlite ladder arm — literal arms AND const-phrased arms, the latter
#       resolved from the mandatory `// vNN` comment that opens the arm body;
#       (g2) NO row keyed to `current_schema_version()` (every row is a
#       LITERAL, the same literalize-on-settle convention the postgres
#       `record_schema_version(&mut tx, 88)` stamps follow); (g3) the matrix is
#       gap-free from v2 to CURRENT_SCHEMA_VERSION, since every number in that
#       range is a real ladder step on at least one adapter. Mirrored by the
#       `arch_8_*` unit tests in migration_meta.rs, which additionally check
#       each row's NAME is grounded in the arm it describes.
#
# Mirrors the structure + `--self-test` convention of the sibling gates
# (`scripts/check-vendor-literals.sh`, `scripts/check-l3-boundary.sh`).
#
# CLI:
#   scripts/check-migration-ladder.sh              — run the gate (exit 0/1)
#   scripts/check-migration-ladder.sh --self-test  — plant the #2036/#2192
#       same-prefix-different-name shape AND a same-version-two-arms case AND
#       the #2424 v84 bootstrap-inline-index shape (both backends) in a
#       throwaway copy UNDER the repo (never system /tmp) AND the #3158
#       metadata-matrix escapes (a ladder arm with no meta row; a tail row
#       re-keyed to `current_schema_version()`) AND the #3608 rule-(e)
#       SIGPIPE false-ORPHAN class (long first-line-match reference list)
#       and confirm the gate rejects EACH, plus a clean-tree control —
#       proving it is load-bearing.
#
# Path inputs (env-overridable so --self-test can point at planted fixtures):
#   LADDER_MIGRATIONS_DIR  (default <root>/migrations)
#   LADDER_MIGRATIONS_RS   (default <root>/crates/ai-memory-store-sqlite/src/storage/migrations.rs)
#   LADDER_POSTGRES_RS     (default <root>/crates/ai-memory-store-postgres/src/postgres.rs)
#   LADDER_PG_SCHEMA_SQL   (default <root>/crates/ai-memory-store-postgres/src/postgres_schema.sql)
#   LADDER_SRC_DIR         (default <root>/src)  — orphan reference scan root
#   LADDER_MIGRATION_META_RS (default <root>/crates/ai-memory-store-sqlite/src/storage/migration_meta.rs)
#
# Requires bash >= 4 (Grok W2-bash3): this gate uses associative arrays
# (`declare -A`) and negative array indexing (`${arr[-1]}`), both absent
# from bash 3.2 (stock on macOS — Apple has shipped no post-3.2 bash since
# the GPLv3 switch). Running under 3.2 previously died with an opaque
# "bad array subscript" / syntax error deep in the script; the guard below
# fails fast with an actionable message instead.

if [[ -z "${BASH_VERSINFO:-}" || "${BASH_VERSINFO[0]}" -lt 4 ]]; then
    echo "check-migration-ladder.sh: requires bash >= 4 (found ${BASH_VERSION:-unknown}) — this gate uses associative arrays + negative array indexing that stock macOS bash 3.2 cannot run. Install a modern bash (e.g. 'brew install bash') and re-run explicitly, e.g. '/opt/homebrew/bin/bash $0 --self-test'." >&2
    exit 1
fi

set -euo pipefail

# Membership test that is safe under `set -o pipefail`.
# `printf | grep -q` is a SIGPIPE footgun: grep -q closes the pipe on the
# first match, printf gets EPIPE, and pipefail makes a HIT look like a miss
# (CI on 02ee71f8: "NO row for v32" while MIGRATION_LADDER carries v32).
array_contains() {
    local needle="$1"
    shift
    local item
    for item in "$@"; do
        [[ "$item" == "$needle" ]] && return 0
    done
    return 1
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

BACKENDS=(sqlite postgres)

# --- Documented historical exceptions (real tree, dated) -------------------
#
# KNOWN_PREFIX_GAPS: prefixes that are legitimately ABSENT from a backend's
# sequence. `sqlite:48` — the `0048_v58_recall_observations_identity.sql`
# file was removed after the v58 sqlite migration was folded into an inline
# probe-guarded arm; only a comment reference survives (crates/ai-memory-store-postgres/src/postgres.rs).
# A NEW gap anywhere else still fails rule (c).
KNOWN_PREFIX_GAPS=("sqlite:48")
#
# LADDER_EXEMPT_FILES: migration files that legitimately live on disk without
# an `include_str!` / inline-arm reference under src/ (superseded / never-wired
# greenfield-era postgres files that predate the current ladder). A NEW
# unreferenced file still fails rule (e) until it is either wired or added
# here with a justification.
LADDER_EXEMPT_FILES=(
    "postgres/0011_v0631_data_integrity.sql"
    "postgres/0012_v0700_metadata_object_check.sql"
)
#
# EXPECTED_CONST_ARMS_<backend>: the exact count of bare const-phrased ladder
# arms — `if version < CURRENT_SCHEMA_VERSION {` (sqlite) /
# `if current_version < CURRENT_SCHEMA_VERSION {` (postgres) — that a
# convention-following tree carries (#2198). These arms are the idempotent,
# probe-guarded TAIL steps that run on any legacy upgrade; they gate on the
# symbolic const rather than a literal, so the literal-`N` duplicate/monotonic
# scan cannot see them. Pinning the count makes a silent ADD move the number
# and FAIL — the author must either renumber the previous tip arm to a literal
# (which then enters the monotonic lane) or bump this pin in lockstep with a
# dated comment. Same discipline as the qual_10 module-size ceilings. Mirrored
# in tests/migration_ladder_integrity.rs (EXPECTED_CONST_ARMS_*), bump both.
# 2026-07-18 (#2198): sqlite=8 (the v74/v75/v76/v77/v78/v79/v80/v85-era arms),
#                     postgres=1 (the single `if current_version < CSV` tail arm).
# 2026-07-19 (#1834 pre-ship 3x7 / PR #2265): sqlite stays 8 — the v86
#                     VALID-time rendering-normalization arm joins the
#                     const-phrased cohort AND the settled v85 arm is
#                     LITERALIZED to `if version < 85` (the #2218 convention:
#                     settled arms enter the monotonic literal lane, only the
#                     current tip stays symbolic), so the count is unchanged.
#                     postgres stays 1 (v85 renumbered to a literal arm,
#                     migrate_v86 takes the const tail slot).
# 2026-07-23 (#2333 FBL-03): counts UNCHANGED — the settled v86 arm is
#                     LITERALIZED on both backends (`if version < 86` /
#                     `if current_version < 86`) and the new v87 tip arm
#                     (archived_memories.kind_provenance + the #2332
#                     expiry-rendering heal) takes the const slot.
# 2026-07-31 (#2578): sqlite 8 -> 7 — v88 lands composite list indexes on
#                     POSTGRES only (sqlite has had them since v56), so there
#                     is NO sqlite v88 arm; the settled v87 arm is LITERALIZED
#                     to `if version < 87` and nothing takes the const slot.
#                     postgres stays 1 (v87 literalized, migrate_v88 takes the
#                     const tail slot).
# 2026-08-22 (#2385): sqlite 7 -> 8 — the v90 archive cid-parity arm takes the
# const-phrased tip slot sqlite left empty at v88/v89. Bumped in lockstep with
# tests/migration_ladder_integrity.rs::EXPECTED_CONST_ARMS_SQLITE.
# 2026-08-29 (#3250): counts UNCHANGED — settled v90 is LITERALIZED and v91
# (archived_memory_links cid pins) takes the const tip slot on both backends.
# 2026-12-25 (#10830 STD1-P3): literalized legacy SQLite rungs v74-v80 from
# `CURRENT_SCHEMA_VERSION` to explicit `74..80`; only the tip arm remains const.
EXPECTED_CONST_ARMS_SQLITE=1
EXPECTED_CONST_ARMS_POSTGRES=1

# --- Helpers ----------------------------------------------------------------

# extract_prefix <filename> -> 4-digit numeric prefix as a base-10 int, or empty.
extract_prefix() {
    local base="$1"
    if [[ "$base" =~ ^([0-9]{4})_ ]]; then
        # Strip leading zeros via base-10 arithmetic (10#) so `0048` -> 48.
        echo $((10#${BASH_REMATCH[1]}))
    fi
}

# extract_vtag <filename> -> the schema version from the FIRST `_vNN_` tag
# (leading zeros stripped), or empty when the file carries no numeric v-tag.
extract_vtag() {
    local base="$1"
    if [[ "$base" =~ _v0*([0-9]+)_ ]]; then
        echo $((10#${BASH_REMATCH[1]}))
    fi
}

# is_known_prefix_gap <backend> <int-prefix>
is_known_prefix_gap() {
    local key="$1:$2"
    local g
    for g in "${KNOWN_PREFIX_GAPS[@]}"; do
        [[ "$g" == "$key" ]] && return 0
    done
    return 1
}

# is_exempt_file <backend/filename>
is_exempt_file() {
    local rel="$1"
    local e
    for e in "${LADDER_EXEMPT_FILES[@]}"; do
        [[ "$e" == "$rel" ]] && return 0
    done
    return 1
}

# read_current_schema_version <rust-file> — parses `CURRENT_SCHEMA_VERSION: iNN = M`.
read_current_schema_version() {
    local f="$1"
    grep -oE 'CURRENT_SCHEMA_VERSION: i(32|64) = [0-9]+' "$f" 2>/dev/null \
        | head -1 | grep -oE '[0-9]+$' || true
}

# collect_arm_versions <rust-file> — echoes the schema version of each REAL
# ladder arm, in file order. Anchored to a code line that OPENS the arm block
# (`^<ws>if version < N {`) so a `///` doc-comment that merely mentions an arm
# (e.g. "the `if version < 34` arm only on a downgrade-replay path") is NOT
# mistaken for an out-of-order arm.
collect_arm_versions() {
    local f="$1"
    grep -E '^[[:space:]]*if version < [0-9]+ \{' "$f" 2>/dev/null \
        | grep -oE 'version < [0-9]+' | grep -oE '[0-9]+' || true
}

# extract_include_migration_paths <rust-file...> — extract repo-relative
# `migrations/(sqlite|postgres)/NNNN_*.sql` paths from both legacy single-line
# `include_str!("...migrations/...")` and single-/multi-line Phase 3C
# `include_str!(concat!(env!("AI_MEMORY_WORKSPACE_ROOT"), "/migrations/..."))`
# forms, ignoring `//` comments outside string literals (#10749 Phase 3C).
extract_include_migration_paths() {
    (( $# == 0 )) && return 0
    awk '
        function strip_comment(s,    i, n, ch, in_s, esc, out) {
            in_s = 0; esc = 0; out = ""; n = length(s)
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (in_s) {
                    out = out ch
                    if (esc) { esc = 0 }
                    else if (ch == "\\") { esc = 1 }
                    else if (ch == "\"") { in_s = 0 }
                } else {
                    if (ch == "/" && substr(s, i + 1, 1) == "/") { break }
                    if (ch == "\"") { in_s = 1 }
                    out = out ch
                }
            }
            return out
        }
        function emit_if_migration(raw,    compact) {
            compact = raw
            gsub(/[[:space:]]+/, "", compact)
            if (compact ~ /^include_str!\("[^"]*migrations\/(sqlite|postgres)\/[0-9][0-9][0-9][0-9]_[A-Za-z0-9_]+\.sql"\)$/ ||
                compact ~ /^include_str!\(concat!\(env!\("(AI_MEMORY_WORKSPACE_ROOT|CARGO_MANIFEST_DIR)"\),"\/migrations\/(sqlite|postgres)\/[0-9][0-9][0-9][0-9]_[A-Za-z0-9_]+\.sql",?\)\)$/) {
                if (match(compact, /migrations\/(sqlite|postgres)\/[0-9][0-9][0-9][0-9]_[A-Za-z0-9_]+\.sql/)) {
                    print substr(compact, RSTART, RLENGTH)
                }
            }
        }
        {
            line = strip_comment($0)
            i = 1
            n = length(line)
            while (i <= n) {
                if (!in_inc) {
                    # Skip string literals outside include_str!(...) so a literal
                    # mentioning include_str!( does not start a capture.
                    ch = substr(line, i, 1)
                    if (ch == "\"") {
                        i++
                        while (i <= n) {
                            c2 = substr(line, i, 1)
                            if (c2 == "\\") { i += 2; continue }
                            if (c2 == "\"") { i++; break }
                            i++
                        }
                        continue
                    }
                    if (substr(line, i, 13) == "include_str!(") {
                        in_inc = 1
                        depth = 1
                        in_str = 0
                        esc = 0
                        buf = "include_str!("
                        i += 13
                        continue
                    }
                    i++
                } else {
                    ch = substr(line, i, 1)
                    buf = buf ch
                    if (in_str) {
                        if (esc) { esc = 0 }
                        else if (ch == "\\") { esc = 1 }
                        else if (ch == "\"") { in_str = 0 }
                    } else {
                        if (ch == "\"") { in_str = 1 }
                        else if (ch == "(") { depth++ }
                        else if (ch == ")") {
                            depth--
                            if (depth == 0) {
                                emit_if_migration(buf)
                                in_inc = 0
                                buf = ""
                            }
                        }
                    }
                    i++
                }
            }
        }
    ' "$@" 2>/dev/null | LC_ALL=C sort -u || true
}

# collect_rust_ladder_files <root-rust-file> — emits the root file plus any
# decomposed sibling `<stem>/migrations_*.rs` submodules (#10749 Phase 3B).
collect_rust_ladder_files() {
    local f="$1"
    [[ -f "$f" ]] || return 0
    printf '%s\n' "$f"
    local sub_dir="${f%.rs}"
    if [[ -d "$sub_dir" ]]; then
        find "$sub_dir" -maxdepth 1 -type f \( -name 'migrations_*.rs' -o -name 'rungs_*.rs' -o -name 'schema.rs' -o -name 'sql_consts.rs' -o -name 'backup_and_backfill.rs' \) | LC_ALL=C sort
    fi
}

# collect_literal_arm_versions <rust-file> <arm-var> — the generic form of
# `collect_arm_versions` for either adapter's arm variable (`version` for
# sqlite migrations.rs, `current_version` for postgres.rs). Literal-`N` arms
# only, in file order.
collect_literal_arm_versions() {
    local f="$1" var="$2"
    local -a files=()
    while IFS= read -r _rf; do [[ -n "$_rf" ]] && files+=("$_rf"); done < <(collect_rust_ladder_files "$f")
    (( ${#files[@]} == 0 )) && return 0
    grep -hE "^[[:space:]]*if ${var} < [0-9]+ \{" "${files[@]}" 2>/dev/null \
        | grep -oE "${var} < [0-9]+" | grep -oE '[0-9]+' || true
}

# count_bare_const_arms <rust-file> <arm-var> — how many arms gate on the BARE
# symbolic const `if <var> < CURRENT_SCHEMA_VERSION {` (the count-pinned tail
# cohort). Arithmetic forms (`… - K`) are deliberately EXCLUDED here — those are
# resolved to a concrete numeric and treated as literal-equivalent arms.
count_bare_const_arms() {
    local f="$1" var="$2" n
    local -a files=()
    while IFS= read -r _rf; do [[ -n "$_rf" ]] && files+=("$_rf"); done < <(collect_rust_ladder_files "$f")
    (( ${#files[@]} == 0 )) && { echo 0; return 0; }
    n="$(grep -hE "^[[:space:]]*if ${var} < CURRENT_SCHEMA_VERSION \{" "${files[@]}" 2>/dev/null | wc -l | tr -d ' ')"
    echo "${n:-0}"
}

# collect_resolved_arithmetic_arms <rust-file> <arm-var> <csv> — NORMALIZATION:
# resolve `if <var> < CURRENT_SCHEMA_VERSION - K {` / `+ K` to its concrete
# numeric (csv-K / csv+K) so a symbolic-arithmetic arm cannot smuggle a
# duplicate of a literal arm past the scan. Emits one concrete version per such
# arm, in file order. (None exist in the tree today — this is the fail-closed
# generalization the #2198 normalization mandate asks for.)
collect_resolved_arithmetic_arms() {
    local f="$1" var="$2" csv="$3" line op num
    local -a files=()
    while IFS= read -r _rf; do [[ -n "$_rf" ]] && files+=("$_rf"); done < <(collect_rust_ladder_files "$f")
    (( ${#files[@]} == 0 )) && return 0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        op="$(printf '%s' "$line" | grep -oE '[-+] *[0-9]+' | grep -oE '[-+]' | head -1)"
        num="$(printf '%s' "$line" | grep -oE '[-+] *[0-9]+' | grep -oE '[0-9]+' | head -1)"
        [[ -z "$op" || -z "$num" ]] && continue
        if [[ "$op" == "-" ]]; then echo $((csv - num)); else echo $((csv + num)); fi
    done < <(grep -hoE "^[[:space:]]*if ${var} < CURRENT_SCHEMA_VERSION *[-+] *[0-9]+ \{" "${files[@]}" 2>/dev/null || true)
}

# --- Rule (g) helpers: per-migration metadata coverage (#3158) ---------------

# collect_const_arm_versions <rust-file> — the schema version of every
# CONST-PHRASED sqlite arm (`if version < CURRENT_SCHEMA_VERSION {`), resolved
# from the MANDATORY `// vNN` comment that opens the arm body (the house
# convention for the tip cohort). Emits `?` for an arm that carries no such
# comment so rule (g) can FAIL LOUDLY rather than silently skipping an arm —
# a skipped arm is a missing meta row nobody would ever notice.
collect_const_arm_versions() {
    local f="$1"
    awk '
        /^[[:space:]]*if version < CURRENT_SCHEMA_VERSION \{/ { inarm = 1; found = 0; next }
        inarm && !found && /^[[:space:]]*\/\/ v[0-9]+/ {
            line = $0
            sub(/^[[:space:]]*\/\/ v/, "", line)
            n = ""
            for (i = 1; i <= length(line); i++) {
                c = substr(line, i, 1)
                if (c ~ /[0-9]/) { n = n c } else { break }
            }
            print n
            found = 1
            inarm = 0
            next
        }
        # An arm that opens another arm before yielding a `// vNN` comment.
        inarm && /^[[:space:]]*if version < / { print "?"; inarm = 0 }
    ' "$f" 2>/dev/null || true
}

# collect_meta_versions <migration_meta.rs> — the schema version of every
# MIGRATION_LADDER row (`meta(<N>, "NAME", …)` table entries).
collect_meta_versions() {
    local f="$1"
    grep -oE '^[[:space:]]*meta\([0-9]+,' "$f" 2>/dev/null \
        | grep -oE '[0-9]+' || true
}

# --- Rule (f) helpers: bootstrap↔ladder forward-reference (#2424) ------------
#
# strip_comments — drop `//`-style Rust comment lines and `--`-to-EOL SQL
# comments so DDL quoted in PROSE (a doc-comment describing an arm, a `--`
# rationale header in a .sql file) can never be mistaken for real DDL. Also
# neutralises Rust string-literal punctuation (`"` and the `\` line
# continuation) so a multi-line `sqlx::query("ALTER TABLE … \` statement scans
# the same as plain SQL.
strip_comments() {
    sed -e 's|^[[:space:]]*//.*$||' -e 's|//.*$||' -e 's|--.*$||' \
        -e 's|["\\]| |g' "$@" 2>/dev/null || true
}

# collect_ladder_added_columns <backend> <mig-dir> <ladder-rust-file>
#   Emits one `<table>.<column>` per ALTER-ADD-COLUMN found anywhere in the
#   backend's ladder (its migrations/<backend>/*.sql files AND the inline
#   `ALTER TABLE … ADD COLUMN` statements in the adapter's migrate arms).
#   Handles the multi-clause form
#       ALTER TABLE memory_links
#           ADD COLUMN IF NOT EXISTS valid_from  TIMESTAMPTZ,
#           ADD COLUMN IF NOT EXISTS valid_until TIMESTAMPTZ;
#   by carrying the most-recent `ALTER TABLE <t>` forward as the current
#   target. Table-QUALIFIED on purpose: `namespace` is ladder-added on
#   `agent_quotas` but original on `memories`, so an unqualified column-name
#   match would false-positive on `memories_namespace_idx`.
collect_ladder_added_columns() {
    local backend="$1" mig_dir="$2" ladder_rs="$3"
    local -a inputs=()
    [[ -d "$mig_dir/$backend" ]] && while IFS= read -r f; do
        inputs+=("$f")
    done < <(find "$mig_dir/$backend" -maxdepth 1 -type f -name '*.sql' | LC_ALL=C sort)
    while IFS= read -r _rf; do [[ -n "$_rf" ]] && inputs+=("$_rf"); done < <(collect_rust_ladder_files "$ladder_rs")
    (( ${#inputs[@]} == 0 )) && return 0

    strip_comments "${inputs[@]}" | awk '
        {
            line = $0
            if (match(line, /ALTER[ \t]+TABLE[ \t]+(IF[ \t]+EXISTS[ \t]+)?[A-Za-z_][A-Za-z0-9_]*/)) {
                s = substr(line, RSTART, RLENGTH)
                n = split(s, a, /[ \t]+/)
                cur = a[n]
            }
            rest = line
            while (cur != "" && match(rest, /ADD[ \t]+COLUMN[ \t]+(IF[ \t]+NOT[ \t]+EXISTS[ \t]+)?[A-Za-z_][A-Za-z0-9_]*/)) {
                s = substr(rest, RSTART, RLENGTH)
                n = split(s, a, /[ \t]+/)
                print cur "." a[n]
                rest = substr(rest, RSTART + RLENGTH)
            }
        }
    ' | LC_ALL=C sort -u
}

# extract_bootstrap <backend> <pg-schema-sql> <sqlite-migrations-rs>
#   Emits the backend's BOOTSTRAP schema text on stdout. Postgres keeps it in a
#   standalone .sql file; sqlite embeds it as the `const SCHEMA: &str = r"…";`
#   raw-string block at the top of migrations.rs (the rest of that file is
#   ladder arms, which must NOT be scanned as bootstrap).
extract_bootstrap() {
    local backend="$1" pg_sql="$2" sqlite_rs="$3"
    if [[ "$backend" == "postgres" ]]; then
        [[ -f "$pg_sql" ]] && cat "$pg_sql"
    else
        local schema_src=""
        if [[ -n "${LADDER_SQLITE_SCHEMA_RS:-}" && -f "${LADDER_SQLITE_SCHEMA_RS}" ]]; then
            schema_src="${LADDER_SQLITE_SCHEMA_RS}"
        elif [[ -f "$sqlite_rs" ]] && grep -qE 'const SCHEMA: *&str *= *r"' "$sqlite_rs"; then
            schema_src="$sqlite_rs"
        elif [[ -f "${sqlite_rs%.rs}/schema.rs" ]]; then
            schema_src="${sqlite_rs%.rs}/schema.rs"
        elif [[ -f "$ROOT/crates/ai-memory-store-sqlite/src/storage/migrations/schema.rs" ]]; then
            schema_src="$ROOT/crates/ai-memory-store-sqlite/src/storage/migrations/schema.rs"
        else
            return 0
        fi
        awk '/const SCHEMA: *&str *= *r"/ { inblock = 1; next }
             inblock && /^";$/          { inblock = 0; next }
             inblock                    { print }' "$schema_src"
    fi
}

# collect_bootstrap_indexes  (stdin = bootstrap schema text)
#   Emits one `<index-name>|<table>|<rest-of-statement>` per CREATE INDEX,
#   re-joining statements that wrap across lines (every in-tree bootstrap
#   wraps the `ON <table> (<cols>)` clause onto its own line).
collect_bootstrap_indexes() {
    sed -e 's|--.*$||' | awk '
        BEGIN { acc = "" }
        {
            if (acc != "")                                    { acc = acc " " $0 }
            else if ($0 ~ /CREATE[ \t]+(UNIQUE[ \t]+)?INDEX/)  { acc = $0 }
            if (acc != "" && acc ~ /;/)                        { print acc; acc = "" }
        }
        END { if (acc != "") print acc }
    ' | awk '
        {
            if (!match($0, /CREATE[ \t]+(UNIQUE[ \t]+)?INDEX[ \t]+(IF[ \t]+NOT[ \t]+EXISTS[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]+ON[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) next
            head = substr($0, RSTART, RLENGTH)
            rest = substr($0, RSTART + RLENGTH)
            n = split(head, a, /[ \t]+/)
            # …INDEX [IF NOT EXISTS] <name> ON <table> => a[n-2]=name, a[n]=table
            print a[n-2] "|" a[n] "|" rest
        }
    '
}

# --- The gate ---------------------------------------------------------------

_ladder_check_tree_safe() {
    local _dir="$1" _e
    if [[ -L "$_dir" || ! -d "$_dir" || ! -r "$_dir" || ! -x "$_dir" ]]; then
        return 1
    fi
    if ! find "$_dir" >/dev/null 2>&1; then
        return 1
    fi
    while IFS= read -r -d '' _e; do
        if [[ -L "$_e" ]]; then
            return 1
        elif [[ -d "$_e" ]]; then
            if [[ ! -r "$_e" || ! -x "$_e" ]]; then
                return 1
            fi
        elif [[ -f "$_e" ]]; then
            if [[ ! -r "$_e" ]]; then
                return 1
            fi
        else
            return 1
        fi
    done < <(find "$_dir" -print0 2>/dev/null)
    return 0
}

run_gate() {
    local mig_dir="${LADDER_MIGRATIONS_DIR:-$ROOT/migrations}"
    local mig_rs="${LADDER_MIGRATIONS_RS:-$ROOT/crates/ai-memory-store-sqlite/src/storage/migrations.rs}"
    local pg_rs="${LADDER_POSTGRES_RS:-$ROOT/crates/ai-memory-store-postgres/src/postgres.rs}"
    local pg_schema_sql="${LADDER_PG_SCHEMA_SQL:-$ROOT/crates/ai-memory-store-postgres/src/postgres_schema.sql}"
    local src_dir="${LADDER_SRC_DIR:-$ROOT/src}"

    local violations=0
    local backend dir

    # CURRENT_SCHEMA_VERSION per adapter — read once up front so the arm-lane
    # normalization (rule b1) can resolve the const-phrased tip; rule (d)
    # cross-adapter agreement re-uses the same values.
    local cv_sqlite cv_pg
    cv_sqlite="$(read_current_schema_version "$mig_rs")"
    cv_pg="$(read_current_schema_version "$pg_rs")"

    # ---- Rule (a) + (c-gap): per-backend prefix uniqueness + gap-free -------
    for backend in "${BACKENDS[@]}"; do
        dir="$mig_dir/$backend"
        [[ -d "$dir" ]] || continue

        local -a prefixes=()
        local f base pfx
        local seen_dup=0
        # Map prefix -> first filename, to name a collision precisely.
        declare -A first_for=()
        while IFS= read -r f; do
            base="$(basename "$f")"
            pfx="$(extract_prefix "$base")"
            if [[ -z "$pfx" ]]; then
                echo "❌ migration-ladder [$backend]: file does not match NNNN_* convention: $base" >&2
                violations=$((violations + 1))
                continue
            fi
            if [[ -n "${first_for[$pfx]:-}" ]]; then
                echo "❌ migration-ladder [$backend]: RULE (a) DUPLICATE PREFIX $(printf '%04d' "$pfx") — the #2036/#2192 collision shape:" >&2
                echo "     ${first_for[$pfx]}" >&2
                echo "     ${base}" >&2
                echo "     Two files share one numeric prefix => an ambiguous ladder that ships silently. Renumber one." >&2
                violations=$((violations + 1))
                seen_dup=1
            else
                first_for[$pfx]="$base"
                prefixes+=("$pfx")
            fi
        done < <(find "$dir" -maxdepth 1 -type f -name '*.sql' | LC_ALL=C sort)
        unset first_for

        # Gap check over the sorted unique prefix set.
        if (( seen_dup == 0 )) && (( ${#prefixes[@]} > 0 )); then
            local sorted min max i
            IFS=$'\n' sorted=($(printf '%s\n' "${prefixes[@]}" | LC_ALL=C sort -n)); unset IFS
            min="${sorted[0]}"; max="${sorted[-1]}"
            for (( i = min; i <= max; i++ )); do
                if ! array_contains "$i" "${sorted[@]}"; then
                    if is_known_prefix_gap "$backend" "$i"; then
                        continue
                    fi
                    echo "❌ migration-ladder [$backend]: RULE (c) GAP in prefix sequence at $(printf '%04d' "$i") (present: ${min}..${max})." >&2
                    echo "     A skipped number hides a lost/renamed migration; renumber contiguously or document the gap in KNOWN_PREFIX_GAPS." >&2
                    violations=$((violations + 1))
                fi
            done
        fi
    done

    # ---- Rule (b) + (c-monotonic): sqlite arm versions ----------------------
    if [[ -f "$mig_rs" ]]; then
        local -a arms=()
        local v prev=""
        while IFS= read -r v; do
            [[ -z "$v" ]] && continue
            arms+=("$v")
            if [[ -n "$prev" ]] && (( v <= prev )); then
                echo "❌ migration-ladder [sqlite]: RULE (b)/(c) arm \`if version < $v\` is not strictly greater than the preceding \`if version < $prev\` (duplicate or out-of-order arm)." >&2
                violations=$((violations + 1))
            fi
            prev="$v"
        done < <(collect_arm_versions "$mig_rs")

        # (b1) NORMALIZATION + tip-cohort ceiling (#2198): a literal or
        #      resolved-arithmetic arm AT OR ABOVE CURRENT_SCHEMA_VERSION
        #      duplicates the const-phrased `if version < CURRENT_SCHEMA_VERSION`
        #      tip cohort. Catches the D1b escape (a literal `if version < 85`
        #      alongside the const-phrased v85 tip — invisible to the monotonic
        #      scan because 85 > 84 reads as "increasing").
        if [[ -n "$cv_sqlite" ]]; then
            local eff
            while IFS= read -r eff; do
                [[ -z "$eff" ]] && continue
                if (( eff >= cv_sqlite )); then
                    echo "❌ migration-ladder [sqlite]: RULE (b) arm \`if version < $eff\` is at/above CURRENT_SCHEMA_VERSION=$cv_sqlite — it duplicates the const-phrased \`if version < CURRENT_SCHEMA_VERSION\` tip cohort. Renumber below the tip, or bump the const AND the tip migration file in lockstep." >&2
                    violations=$((violations + 1))
                fi
            done < <( { collect_literal_arm_versions "$mig_rs" version; \
                        collect_resolved_arithmetic_arms "$mig_rs" version "$cv_sqlite"; } )

            # (b2) const-phrased tip-cohort COUNT pin: catches the D1a escape
            #      (a silently-added 2nd `if version < CURRENT_SCHEMA_VERSION`
            #      arm the literal scan never sees).
            local nconst
            nconst="$(count_bare_const_arms "$mig_rs" version)"
            if (( nconst != EXPECTED_CONST_ARMS_SQLITE )); then
                echo "❌ migration-ladder [sqlite]: RULE (b) const-phrased arm count is $nconst but the pin is $EXPECTED_CONST_ARMS_SQLITE — a bare \`if version < CURRENT_SCHEMA_VERSION\` arm was added or removed (invisible to the literal-arm scan). Renumber the previous tip arm to a literal, or bump EXPECTED_CONST_ARMS_SQLITE in lockstep with a dated comment." >&2
                violations=$((violations + 1))
            fi
        fi
    else
        echo "❌ migration-ladder: sqlite ladder source not found: $mig_rs" >&2
        violations=$((violations + 1))
    fi

    # ---- Rule (b): postgres duplicate migrate_vN / arm ----------------------
    if [[ -f "$pg_rs" ]]; then
        local -a pg_files=()
        while IFS= read -r _rf; do [[ -n "$_rf" ]] && pg_files+=("$_rf"); done < <(collect_rust_ladder_files "$pg_rs")
        local dupfn
        # Match fn DEFINITIONS (`fn migrate_vN(`), not doc-comment mentions.
        dupfn="$(grep -hoE 'fn migrate_v[0-9]+\(' "${pg_files[@]}" 2>/dev/null | LC_ALL=C sort | uniq -d || true)"
        if [[ -n "$dupfn" ]]; then
            echo "❌ migration-ladder [postgres]: RULE (b) DUPLICATE migrate fn(s):" >&2
            printf '%s\n' "$dupfn" | sed -E 's/^/     /' >&2
            violations=$((violations + 1))
        fi
        local duparm
        # Anchor to arm-opening code lines so a comment mention is not a false dup.
        duparm="$(grep -hE '^[[:space:]]*if current_version < [0-9]+ \{' "${pg_files[@]}" 2>/dev/null | grep -oE 'current_version < [0-9]+' | LC_ALL=C sort | uniq -d || true)"
        if [[ -n "$duparm" ]]; then
            echo "❌ migration-ladder [postgres]: RULE (b) DUPLICATE arm(s):" >&2
            printf '%s\n' "$duparm" | sed -E 's/^/     /' >&2
            violations=$((violations + 1))
        fi

        # (b3) DUPLICATE migrate fn VERSION under a name-variant (#2198): the
        #      exact-name dup regex above (`fn migrate_vN(`) misses a variant
        #      like `fn migrate_v85_extra(` (precedent in-tree: migrate_v29_stamp).
        #      Scan the NUMERIC after `fn migrate_v` across ALL variants and flag
        #      a repeated version. Catches the D2 escape.
        local dupfnnum
        dupfnnum="$(grep -hoE 'fn migrate_v[0-9]+' "${pg_files[@]}" 2>/dev/null | grep -oE '[0-9]+' | LC_ALL=C sort -n | uniq -d || true)"
        if [[ -n "$dupfnnum" ]]; then
            echo "❌ migration-ladder [postgres]: RULE (b) DUPLICATE migrate fn VERSION(s) (a name-variant like migrate_vNN_suffix escapes the exact-name dup check):" >&2
            printf '%s\n' "$dupfnnum" | sed -E 's/^/     v/' >&2
            violations=$((violations + 1))
        fi

        # (b1)+(b2) NORMALIZATION ceiling + const-phrased cohort COUNT pin,
        #      mirroring the sqlite arm lane.
        if [[ -n "$cv_pg" ]]; then
            local peff
            while IFS= read -r peff; do
                [[ -z "$peff" ]] && continue
                if (( peff >= cv_pg )); then
                    echo "❌ migration-ladder [postgres]: RULE (b) arm \`if current_version < $peff\` is at/above CURRENT_SCHEMA_VERSION=$cv_pg — it duplicates the const-phrased tip cohort. Renumber below the tip, or bump the const AND the tip migration in lockstep." >&2
                    violations=$((violations + 1))
                fi
            done < <( { collect_literal_arm_versions "$pg_rs" current_version; \
                        collect_resolved_arithmetic_arms "$pg_rs" current_version "$cv_pg"; } )

            local npgconst
            npgconst="$(count_bare_const_arms "$pg_rs" current_version)"
            if (( npgconst != EXPECTED_CONST_ARMS_POSTGRES )); then
                echo "❌ migration-ladder [postgres]: RULE (b) const-phrased arm count is $npgconst but the pin is $EXPECTED_CONST_ARMS_POSTGRES — a bare \`if current_version < CURRENT_SCHEMA_VERSION\` arm was added or removed (invisible to the literal-arm scan). Renumber the previous tip arm to a literal, or bump EXPECTED_CONST_ARMS_POSTGRES in lockstep with a dated comment." >&2
                violations=$((violations + 1))
            fi
        fi
    else
        echo "❌ migration-ladder: postgres ladder source not found: $pg_rs" >&2
        violations=$((violations + 1))
    fi

    # ---- Rule (d): cross-adapter tip agreement ------------------------------
    # (cv_sqlite / cv_pg were read once at the top of run_gate for the arm-lane
    # normalization; rule (d) re-uses them.)
    if [[ -z "$cv_sqlite" ]]; then
        echo "❌ migration-ladder: could not read CURRENT_SCHEMA_VERSION from $mig_rs" >&2
        violations=$((violations + 1))
    fi
    if [[ -z "$cv_pg" ]]; then
        echo "❌ migration-ladder: could not read CURRENT_SCHEMA_VERSION from $pg_rs" >&2
        violations=$((violations + 1))
    fi
    if [[ -n "$cv_sqlite" && -n "$cv_pg" && "$cv_sqlite" != "$cv_pg" ]]; then
        echo "❌ migration-ladder: RULE (d) cross-adapter CURRENT_SCHEMA_VERSION mismatch — sqlite=$cv_sqlite postgres=$cv_pg." >&2
        violations=$((violations + 1))
    fi

    # Highest-prefix file per backend must carry the CURRENT_SCHEMA_VERSION vtag.
    if [[ -n "$cv_sqlite" ]]; then
        for backend in "${BACKENDS[@]}"; do
            dir="$mig_dir/$backend"
            [[ -d "$dir" ]] || continue
            local tip tip_base tip_v
            tip="$(find "$dir" -maxdepth 1 -type f -name '*.sql' | LC_ALL=C sort | tail -1)"
            [[ -z "$tip" ]] && continue
            tip_base="$(basename "$tip")"
            tip_v="$(extract_vtag "$tip_base")"
            if [[ -z "$tip_v" ]]; then
                echo "❌ migration-ladder [$backend]: RULE (d) tip file carries no vNN tag: $tip_base" >&2
                violations=$((violations + 1))
            elif [[ "$tip_v" != "$cv_sqlite" ]]; then
                echo "❌ migration-ladder [$backend]: RULE (d) tip file $tip_base is v$tip_v but CURRENT_SCHEMA_VERSION=$cv_sqlite — bump the const AND the file in lockstep." >&2
                violations=$((violations + 1))
            fi
        done
    fi

    # Postgres ladder tip (`migrate_vN`) must equal CURRENT_SCHEMA_VERSION.
    if [[ -n "$cv_pg" && -f "$pg_rs" ]]; then
        local -a pg_tip_files=()
        while IFS= read -r _rf; do [[ -n "$_rf" ]] && pg_tip_files+=("$_rf"); done < <(collect_rust_ladder_files "$pg_rs")
        local pg_tip
        pg_tip="$(grep -hoE 'fn migrate_v[0-9]+\(' "${pg_tip_files[@]}" 2>/dev/null | grep -oE '[0-9]+' | LC_ALL=C sort -n | tail -1 || true)"
        if [[ -n "$pg_tip" && "$pg_tip" != "$cv_pg" ]]; then
            echo "❌ migration-ladder [postgres]: RULE (d) ladder tip migrate_v$pg_tip != CURRENT_SCHEMA_VERSION=$cv_pg." >&2
            violations=$((violations + 1))
        fi
    fi

    # ---- Rule (e): orphan / missing -----------------------------------------
    # All migration path strings referenced ANYWHERE under src/ or crates/*/src
    # (include_str! or an inline-arm "canonical DDL" comment). Fail closed on
    # symlinks, non-dirs, or chmod 000/444 dirs under either root.
    local referenced=""
    local -a rule_e_dirs=()
    if [[ -L "$src_dir" || ! -d "$src_dir" ]] || ! _ladder_check_tree_safe "$src_dir"; then
        echo "❌ migration-ladder: RULE (e) unreadable, symlinked, or missing source root: $src_dir" >&2
        violations=$((violations + 1))
    else
        rule_e_dirs+=("$src_dir")
    fi
    local crates_dir="${LADDER_CRATES_DIR:-$(dirname "$src_dir")/crates}"
    if [[ -L "$crates_dir" ]]; then
        echo "❌ migration-ladder: RULE (e) symlink refused at $crates_dir" >&2
        violations=$((violations + 1))
    elif [[ -e "$crates_dir" ]]; then
        if [[ ! -d "$crates_dir" || ! -r "$crates_dir" || ! -x "$crates_dir" ]] || ! find "$crates_dir" -mindepth 1 -maxdepth 1 >/dev/null 2>&1; then
            echo "❌ migration-ladder: RULE (e) $crates_dir is not a readable/searchable directory" >&2
            violations=$((violations + 1))
        else
            local _member _msrc
            while IFS= read -r -d '' _member; do
                if [[ -L "$_member" || ! -d "$_member" || ! -r "$_member" || ! -x "$_member" ]]; then
                    echo "❌ migration-ladder: RULE (e) invalid or unreadable crate entry: $_member" >&2
                    violations=$((violations + 1))
                    continue
                fi
                _msrc="${_member}/src"
                if [[ -L "$_msrc" ]]; then
                    echo "❌ migration-ladder: RULE (e) symlink refused at $_msrc" >&2
                    violations=$((violations + 1))
                elif [[ -e "$_msrc" ]]; then
                    if ! _ladder_check_tree_safe "$_msrc"; then
                        echo "❌ migration-ladder: RULE (e) unreadable, symlinked, or non-directory crate source: $_msrc" >&2
                        violations=$((violations + 1))
                    else
                        rule_e_dirs+=("$_msrc")
                    fi
                fi
            done < <(find "$crates_dir" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)
        fi
    fi
    if (( ${#rule_e_dirs[@]} > 0 )); then
        local grep_out="" grep_rc=0
        grep_out="$(grep -rhoE -e 'migrations/(sqlite|postgres)/[0-9]{4}_[A-Za-z0-9_]+\.sql' -- "${rule_e_dirs[@]}" 2>/dev/null)" || grep_rc=$?
        if (( grep_rc >= 2 )); then
            echo "❌ migration-ladder: RULE (e) grep failed (rc=$grep_rc) — refusing to report clean" >&2
            violations=$((violations + 1))
        elif (( grep_rc == 0 )); then
            referenced="$(printf '%s\n' "$grep_out" | LC_ALL=C sort -u)"
        fi
    fi
    # Pipe-free membership (#3608 / #2414): `printf | grep -qx` under
    # pipefail turns a first-line HIT into a miss when grep -q closes the
    # pipe and printf gets EPIPE (false ORPHAN on a referenced file).
    local -a refs=()
    if [[ -n "$referenced" ]]; then
        mapfile -t refs <<<"$referenced"
    fi
    for backend in "${BACKENDS[@]}"; do
        dir="$mig_dir/$backend"
        [[ -d "$dir" ]] || continue
        local f base rel
        while IFS= read -r f; do
            base="$(basename "$f")"
            rel="$backend/$base"
            is_exempt_file "$rel" && continue
            if ! array_contains "migrations/$rel" "${refs[@]}"; then
                echo "❌ migration-ladder [$backend]: RULE (e) ORPHAN file (referenced nowhere under src/): $base" >&2
                echo "     Wire it into the ladder (include_str! or an inline arm), or add it to LADDER_EXEMPT_FILES with a reason." >&2
                violations=$((violations + 1))
            fi
        done < <(find "$dir" -maxdepth 1 -type f -name '*.sql' | LC_ALL=C sort)
    done
    # include_str! arms referencing a missing file (compiler-enforced; belt).
    local ref_path
    local -a inc_files=()
    while IFS= read -r _rf; do [[ -n "$_rf" ]] && inc_files+=("$_rf"); done < <(collect_rust_ladder_files "$mig_rs")
    while IFS= read -r _rf; do [[ -n "$_rf" ]] && inc_files+=("$_rf"); done < <(collect_rust_ladder_files "$pg_rs")
    local inc_ref_count=0
    while IFS= read -r ref_path; do
        [[ -z "$ref_path" ]] && continue
        inc_ref_count=$((inc_ref_count + 1))
        if [[ ! -f "$mig_dir/${ref_path#migrations/}" ]]; then
            echo "❌ migration-ladder: RULE (e) include_str! references a missing file: $ref_path" >&2
            violations=$((violations + 1))
        fi
    done < <(extract_include_migration_paths "${inc_files[@]}")
    if (( inc_ref_count == 0 )); then
        echo "❌ migration-ladder: RULE (e) extracted ZERO include_str! migration paths — parser failed closed" >&2
        violations=$((violations + 1))
    fi

    # ---- Rule (f): BOOTSTRAP↔LADDER forward reference (#2424) ---------------
    # The bootstrap replays over LEGACY databases BEFORE the ladder runs, so an
    # inline index on a ladder-ALTER-added column crashes every legacy open.
    # Enforced on BOTH adapters: the invariant is `bootstrap(fresh)` ≡
    # `ladder(v0→tip)`, and a bootstrap-only index on a ladder column is exactly
    # the shape that breaks it.
    local fb_backend fb_ladder_rs
    for fb_backend in "${BACKENDS[@]}"; do
        if [[ "$fb_backend" == "postgres" ]]; then fb_ladder_rs="$pg_rs"; else fb_ladder_rs="$mig_rs"; fi

        local fb_bootstrap fb_cols
        fb_bootstrap="$(extract_bootstrap "$fb_backend" "$pg_schema_sql" "$mig_rs")"
        [[ -z "$fb_bootstrap" ]] && continue
        fb_cols="$(collect_ladder_added_columns "$fb_backend" "$mig_dir" "$fb_ladder_rs")"
        [[ -z "$fb_cols" ]] && continue

        local fb_stmt fb_idx fb_tbl fb_rest fb_pair fb_ptbl fb_pcol
        while IFS= read -r fb_stmt; do
            [[ -z "$fb_stmt" ]] && continue
            fb_idx="${fb_stmt%%|*}"
            fb_rest="${fb_stmt#*|}"
            fb_tbl="${fb_rest%%|*}"
            fb_rest="${fb_rest#*|}"
            while IFS= read -r fb_pair; do
                [[ -z "$fb_pair" ]] && continue
                fb_ptbl="${fb_pair%%.*}"
                fb_pcol="${fb_pair#*.}"
                [[ "$fb_ptbl" == "$fb_tbl" ]] || continue
                if grep -qE "(^|[^A-Za-z0-9_])${fb_pcol}([^A-Za-z0-9_]|$)" <<<"$fb_rest"; then
                    echo "❌ migration-ladder [$fb_backend]: RULE (f) BOOTSTRAP↔LADDER FORWARD REFERENCE — bootstrap index \`$fb_idx\` ON $fb_tbl references \`$fb_pcol\`, a column the LADDER adds via ALTER TABLE (#2424 / #1861 class)." >&2
                    echo "     The bootstrap schema replays over LEGACY databases BEFORE the ladder runs; the pre-existing \`$fb_tbl\` makes CREATE TABLE IF NOT EXISTS a no-op, \`$fb_pcol\` is absent, and this CREATE INDEX crashes the open. (CREATE INDEX IF NOT EXISTS does not help — it keys on the INDEX NAME, which a legacy DB below the owning arm does not have.)" >&2
                    echo "     FIX: delete it from the bootstrap and create it ONLY in the migrate arm / migration .sql that adds \`$fb_pcol\`. Fresh installs still get it — they enter the ladder at version 0 and execute every arm, so bootstrap(fresh) stays equivalent to ladder(v0→tip)." >&2
                    violations=$((violations + 1))
                fi
            done <<< "$fb_cols"
        done < <(printf '%s\n' "$fb_bootstrap" | collect_bootstrap_indexes)
    done

    # ---- Rule (g): per-migration METADATA coverage (#3158) ------------------
    local meta_rs="${LADDER_MIGRATION_META_RS:-$ROOT/crates/ai-memory-store-sqlite/src/storage/migration_meta.rs}"
    if [[ ! -f "$meta_rs" ]]; then
        echo "❌ migration-ladder: RULE (g) migration-metadata matrix not found: $meta_rs" >&2
        violations=$((violations + 1))
    elif [[ -f "$mig_rs" && -n "$cv_sqlite" ]]; then
        # (g2) NO symbolic key. A row keyed to `current_schema_version()`
        #      re-labels itself on every bump and makes the matrix's own
        #      lockstep test a tautology.
        local meta_table
        meta_table="$(awk '/^pub const MIGRATION_LADDER:/ { intable = 1 } intable { print } intable && /^\];/ { exit }' "$meta_rs")"
        if grep -q 'current_schema_version()' <<<"$meta_table"; then
            echo "❌ migration-ladder: RULE (g) MIGRATION_LADDER carries a row keyed to \`current_schema_version()\` — a SYMBOLIC tail key silently re-labels the new tip with the OLD arm's semantics and makes the lockstep assertion true by construction (#3158). Key every row to a LITERAL version." >&2
            violations=$((violations + 1))
        fi

        # (g1) exactly one meta row per sqlite arm (literal + const-phrased).
        local -a g_arms=() g_metas=()
        local gv
        while IFS= read -r gv; do
            [[ -z "$gv" ]] && continue
            g_arms+=("$gv")
        done < <( { collect_arm_versions "$mig_rs"; collect_const_arm_versions "$mig_rs"; } )
        while IFS= read -r gv; do
            [[ -z "$gv" ]] && continue
            g_metas+=("$gv")
        done < <(collect_meta_versions "$meta_rs")

        if (( ${#g_metas[@]} == 0 )); then
            echo "❌ migration-ladder: RULE (g) parsed ZERO MIGRATION_LADDER rows out of $meta_rs — the matrix parser lost its anchor (\`meta(<N>, \"NAME\", …)\`); fix the parser before trusting this gate." >&2
            violations=$((violations + 1))
        else
            local ga
            for ga in "${g_arms[@]}"; do
                if [[ "$ga" == "?" ]]; then
                    echo "❌ migration-ladder [sqlite]: RULE (g) a const-phrased arm (\`if version < CURRENT_SCHEMA_VERSION\`) does not open with the mandatory \`// vNN …\` comment, so its schema version cannot be resolved and its meta row cannot be checked. Add the comment, or LITERALIZE the guard now that the arm has settled." >&2
                    violations=$((violations + 1))
                    continue
                fi
                if ! array_contains "$ga" "${g_metas[@]}"; then
                    echo "❌ migration-ladder: RULE (g) sqlite ladder arm v$ga has NO row in MIGRATION_LADDER (crates/ai-memory-store-sqlite/src/storage/migration_meta.rs). Its reversibility / data-loss / idempotency contract is operator-facing truth and is the input to every rollback plan — add the row, DERIVED from the arm's SQL, never guessed." >&2
                    violations=$((violations + 1))
                fi
            done
            # Duplicate rows.
            local gdup
            gdup="$(printf '%s\n' "${g_metas[@]}" | LC_ALL=C sort -n | uniq -d || true)"
            if [[ -n "$gdup" ]]; then
                echo "❌ migration-ladder: RULE (g) DUPLICATE MIGRATION_LADDER row(s) for version(s):" >&2
                printf '%s\n' "$gdup" | sed -E 's/^/     v/' >&2
                violations=$((violations + 1))
            fi
            # (g3) gap-free v2..CURRENT_SCHEMA_VERSION.
            local gi
            for (( gi = 2; gi <= cv_sqlite; gi++ )); do
                if ! array_contains "$gi" "${g_metas[@]}"; then
                    echo "❌ migration-ladder: RULE (g) MIGRATION_LADDER has NO row for v$gi — every number from 2 to CURRENT_SCHEMA_VERSION=$cv_sqlite is a real ladder step on at least one adapter (a postgres-only step still needs a row flagged \`LadderArm::PostgresOnly\`)." >&2
                    violations=$((violations + 1))
                fi
            done
        fi
    fi

    # ---- Rule (h): crate-local migration SQL mirror byte-identity (#10830) --
    # `cargo publish` requires crate-local copies under
    # `crates/ai-memory-store-{postgres,sqlite}/migrations/`. Every mirrored
    # `.sql` file MUST exist at the matching path under root `migrations/` AND
    # be byte-for-byte identical so crate packages can never drift from root.
    if [[ -z "${LADDER_MIGRATIONS_DIR:-}" ]]; then
        local _mirror_pair _crate_sub _mirror_dir _mfile _mrel _root_file _mcount
        for _mirror_pair in \
            "postgres:crates/ai-memory-store-postgres/migrations" \
            "sqlite:crates/ai-memory-store-sqlite/migrations"; do
            _crate_sub="${_mirror_pair#*:}"
            _mirror_dir="$ROOT/$_crate_sub"
            if [[ -L "$_mirror_dir" || ! -d "$_mirror_dir" ]]; then
                echo "❌ migration-ladder: RULE (h) crate-local mirror directory missing or symlinked: $_crate_sub" >&2
                violations=$((violations + 1))
                continue
            fi
            _mcount=0
            while IFS= read -r _mfile; do
                [[ -z "$_mfile" ]] && continue
                _mcount=$((_mcount + 1))
                _mrel="${_mfile#$_mirror_dir/}"
                _root_file="$mig_dir/$_mrel"
                if [[ -L "$_mfile" ]]; then
                    echo "❌ migration-ladder: RULE (h) crate-local mirror $_crate_sub/$_mrel is a symlink (must be a regular file copy)." >&2
                    violations=$((violations + 1))
                elif [[ ! -f "$_root_file" ]]; then
                    echo "❌ migration-ladder: RULE (h) crate-local mirror $_crate_sub/$_mrel has NO matching root file migrations/$_mrel." >&2
                    violations=$((violations + 1))
                elif ! cmp -s "$_mfile" "$_root_file"; then
                    echo "❌ migration-ladder: RULE (h) crate-local mirror $_crate_sub/$_mrel drifted from root migrations/$_mrel (must be byte-for-byte identical)." >&2
                    violations=$((violations + 1))
                fi
            done < <(find "$_mirror_dir" \( -type f -o -type l \) -name '*.sql' | LC_ALL=C sort)
            if (( _mcount == 0 )); then
                echo "❌ migration-ladder: RULE (h) crate-local mirror $_crate_sub contains 0 .sql files (fail-closed)." >&2
                violations=$((violations + 1))
            fi
        done
    fi

    if (( violations > 0 )); then
        return 1
    fi
    return 0
}

# --- Self-test --------------------------------------------------------------

run_self_test() {
    echo "migration-ladder gate: self-test (clean control -> PASS; #2036/#2192 same-prefix collision -> FAIL; same-version-two-arms -> FAIL; #2198 arm-lane const-phrase escapes D1a/D1b/D2 -> FAIL; #2424 bootstrap-inline index on a ladder-added column, postgres v84 + sqlite cid -> FAIL; #3158 metadata-matrix missing row + symbolic tail key -> FAIL; #3608 rule-(e) SIGPIPE false-ORPHAN class -> helper still hits)"
    local scratch
    # Project hard rule: scratch UNDER the repo, never system /tmp.
    scratch="$(mktemp -d "$ROOT/.migration-ladder-selftest.XXXXXX")"
    trap 'rm -rf "$scratch"' RETURN

    local fail=0
    local mig_rs_orig="$ROOT/crates/ai-memory-store-sqlite/src/storage/migrations.rs"
    # CURRENT_SCHEMA_VERSION of the real tree — the #2198 escapes are phrased
    # against it, so resolve it dynamically (never hard-code the tip version).
    local csv
    csv="$(read_current_schema_version "$mig_rs_orig")"

    # (0) Clean control — the real tree must PASS.
    if run_gate >/dev/null 2>&1; then
        echo "  [0] clean control (real tree): PASS"
    else
        echo "  [0] clean control (real tree): UNEXPECTED FAIL — the shipped ladder is dirty" >&2
        run_gate >&2 || true
        fail=1
    fi

    # (a) Same-prefix-different-name collision (the EXACT #2036/#2192 shape):
    #     plant a second file at sqlite prefix 0041 with a DIFFERENT name.
    local dupdir="$scratch/mig-dup"
    cp -R "$ROOT/migrations" "$dupdir"
    # Real sqlite 0041 is 0041_v07_federation_push_dlq.sql; add a colliding sibling.
    printf -- '-- self-test collider (same 0041 prefix, different name)\n' \
        > "$dupdir/sqlite/0041_v99_selftest_collision.sql"
    local out_a
    if out_a="$(LADDER_MIGRATIONS_DIR="$dupdir" run_gate 2>&1)"; then
        echo "  [a] same-prefix collision: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    elif grep -q 'RULE (a) DUPLICATE PREFIX 0041' <<<"$out_a"; then
        echo "  [a] same-prefix collision (#2036/#2192 shape): CAUGHT"
    else
        echo "  [a] same-prefix collision: gate failed but without the rule-(a) message — FAIL" >&2
        printf '%s\n' "$out_a" >&2
        fail=1
    fi

    # (b) Same-version-two-arms: copy migrations.rs, inject a DUPLICATE
    #     `if version < 84 {` arm so two arms declare version 84.
    local duprs="$scratch/migrations_dup.rs"
    cp "$mig_rs_orig" "$duprs"
    printf '\n// self-test injected duplicate arm\n        if version < 84 {\n            // duplicate v84 arm\n        }\n' >> "$duprs"
    local out_b
    if out_b="$(LADDER_MIGRATIONS_RS="$duprs" run_gate 2>&1)"; then
        echo "  [b] same-version-two-arms: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    elif grep -q 'RULE (b)/(c) arm .if version < 84' <<<"$out_b"; then
        echo "  [b] same-version-two-arms: CAUGHT"
    else
        echo "  [b] same-version-two-arms: gate failed but without the rule-(b) message — FAIL" >&2
        printf '%s\n' "$out_b" >&2
        fail=1
    fi

    # ---- #2198 arm-lane const-phrase escapes (Fable audit of #2197) ----------
    #
    # These three shapes ALL exited 0 on the pre-#2198 gate because rule (b)
    # only saw LITERAL-number arms and the CURRENT house convention phrases the
    # tail arms against `CURRENT_SCHEMA_VERSION`.

    # (c) D1a — append a SECOND bare `if version < CURRENT_SCHEMA_VERSION {` arm
    #     to migrations.rs. Invisible to the literal scan; caught by the
    #     const-cohort COUNT pin (b2).
    local duprs_c="$scratch/migrations_d1a.rs"
    cp "$mig_rs_orig" "$duprs_c"
    printf '\n// self-test injected 2nd const-phrased arm (D1a)\n        if version < CURRENT_SCHEMA_VERSION {\n            // duplicate const-phrased tip arm\n        }\n' >> "$duprs_c"
    local out_c
    if out_c="$(LADDER_MIGRATIONS_RS="$duprs_c" run_gate 2>&1)"; then
        echo "  [c] D1a extra const-phrased arm: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    # The expected counts are DERIVED from the live pin, never hard-coded:
    # injecting one extra arm must report (pin + 1) against the pin. The
    # literal form ("9 but the pin is 8") went stale the first time the pin
    # moved (#2578: 8 -> 7), which made the self-test report FAIL while the
    # gate underneath was working perfectly — a self-test that cries wolf on
    # a correct gate is worse than none.
    elif grep -q "const-phrased arm count is $((EXPECTED_CONST_ARMS_SQLITE + 1)) but the pin is $EXPECTED_CONST_ARMS_SQLITE" <<<"$out_c"; then
        echo "  [c] D1a extra const-phrased arm (invisible to literal scan): CAUGHT"
    else
        echo "  [c] D1a extra const-phrased arm: gate failed but without the count-pin message — FAIL" >&2
        printf '%s\n' "$out_c" >&2
        fail=1
    fi

    # (d) D1b — append a LITERAL `if version < <csv> {` arm that duplicates the
    #     const-phrased tip. Monotonic scan reads it as "increasing" (csv > 84);
    #     caught by the normalization tip-cohort ceiling (b1).
    local duprs_d="$scratch/migrations_d1b.rs"
    cp "$mig_rs_orig" "$duprs_d"
    printf '\n// self-test injected literal-at-ceiling arm (D1b)\n        if version < %s {\n            // literal duplicate of the const-phrased tip\n        }\n' "$csv" >> "$duprs_d"
    local out_d
    if out_d="$(LADDER_MIGRATIONS_RS="$duprs_d" run_gate 2>&1)"; then
        echo "  [d] D1b literal-at-ceiling arm: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    elif grep -q "RULE (b) arm .if version < ${csv}. is at/above CURRENT_SCHEMA_VERSION" <<<"$out_d"; then
        echo "  [d] D1b literal duplicate of const-phrased tip: CAUGHT"
    else
        echo "  [d] D1b literal-at-ceiling arm: gate failed but without the ceiling message — FAIL" >&2
        printf '%s\n' "$out_d" >&2
        fail=1
    fi

    # (e) D2 — postgres `fn migrate_v<csv>_extra(` name-variant (precedent:
    #     migrate_v29_stamp) escapes the exact-name `fn migrate_vN(` dup regex.
    #     Caught by the numeric-version dup scan (b3).
    local dupg_e="$scratch/postgres_d2.rs"
    cat "$ROOT/crates/ai-memory-store-postgres/src/postgres.rs" "$ROOT"/crates/ai-memory-store-postgres/src/postgres/migrations_*.rs > "$dupg_e"
    printf '\nfn migrate_v%s_extra(conn: &SelfTestConn) -> SelfTestResult {\n    // name-variant duplicate of migrate_v%s (D2)\n    Ok(())\n}\n' "$csv" "$csv" >> "$dupg_e"
    local out_e
    if out_e="$(LADDER_POSTGRES_RS="$dupg_e" run_gate 2>&1)"; then
        echo "  [e] D2 postgres fn name-variant: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    elif grep -q 'DUPLICATE migrate fn VERSION' <<<"$out_e"; then
        echo "  [e] D2 postgres migrate_vNN_suffix name-variant: CAUGHT"
    else
        echo "  [e] D2 postgres fn name-variant: gate failed but without the fn-version-dup message — FAIL" >&2
        printf '%s\n' "$out_e" >&2
        fail=1
    fi

    # ---- #2424 bootstrap↔ladder forward reference (rule f) ------------------
    #
    # The GA-blocker class. Both cases plant the EXACT shape that shipped:
    # an inline `CREATE INDEX` in the bootstrap over a column the ladder
    # ALTER-adds. Pre-rule-(f) the gate exited 0 on both.

    # (f1) POSTGRES — re-plant the v84 `idx_memories_embedding_space` shape
    #      (`embedding_space` is ALTER-added by migrations/postgres/0041_v84_*).
    #      This is verbatim what bricked the v74–v83 deployments.
    local pgsql_f1="$scratch/postgres_schema_v84_shape.sql"
    cp "$ROOT/crates/ai-memory-store-postgres/src/postgres_schema.sql" "$pgsql_f1"
    printf '\nCREATE INDEX IF NOT EXISTS idx_memories_embedding_space\n    ON memories (embedding_space) WHERE embedding_space IS NOT NULL;\n' >> "$pgsql_f1"
    local out_f1
    if out_f1="$(LADDER_PG_SCHEMA_SQL="$pgsql_f1" run_gate 2>&1)"; then
        echo "  [f1] #2424 postgres v84 bootstrap-inline index: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    elif grep -q 'RULE (f) BOOTSTRAP.*idx_memories_embedding_space.*embedding_space' <<<"$out_f1"; then
        echo "  [f1] #2424 postgres v84 bootstrap-inline index (the confirmed brick): CAUGHT"
    else
        echo "  [f1] #2424 postgres v84 shape: gate failed but without the rule-(f) message — FAIL" >&2
        printf '%s\n' "$out_f1" >&2
        fail=1
    fi

    # (f2) SQLITE — the same class on the other adapter (#1861's original
    #      shape): re-plant `idx_memories_cid` inside the bootstrap `SCHEMA`
    #      const. Proves rule (f) is not postgres-only.
    local mig_schema_src="$ROOT/crates/ai-memory-store-sqlite/src/storage/migrations.rs"
    [[ -f "$ROOT/crates/ai-memory-store-sqlite/src/storage/migrations/schema.rs" ]] && mig_schema_src="$ROOT/crates/ai-memory-store-sqlite/src/storage/migrations/schema.rs"
    local mig_rs_f2="$scratch/migrations_cid_shape.rs"
    awk '{ print }
         /^CREATE INDEX IF NOT EXISTS idx_memories_tier ON memories\(tier\);$/ {
             print "CREATE INDEX IF NOT EXISTS idx_memories_cid ON memories(cid);"
         }' "$mig_schema_src" > "$mig_rs_f2"
    local out_f2
    if out_f2="$(LADDER_SQLITE_SCHEMA_RS="$mig_rs_f2" run_gate 2>&1)"; then
        echo "  [f2] #1861/#2424 sqlite bootstrap-inline index: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    elif grep -q 'migration-ladder \[sqlite\]: RULE (f) BOOTSTRAP.*idx_memories_cid' <<<"$out_f2"; then
        echo "  [f2] #1861/#2424 sqlite bootstrap-inline index (cross-adapter): CAUGHT"
    else
        echo "  [f2] #1861/#2424 sqlite shape: gate failed but without the rule-(f) message — FAIL" >&2
        printf '%s\n' "$out_f2" >&2
        fail=1
    fi

    # ---- #3158 per-migration metadata coverage (rule g) ---------------------
    #
    # Both cases re-plant the EXACT shapes that shipped: a ladder arm with no
    # metadata row, and a tail row keyed to the moving const.

    # (g1) MISSING META ROW — delete the v43 row (the issue's headline row:
    #      the arm that irreversibly rewrites `memory_links.attest_level`).
    local meta_g1="$scratch/migration_meta_missing_row.rs"
    grep -v '^[[:space:]]*meta(43,' "$ROOT/crates/ai-memory-store-sqlite/src/storage/migration_meta.rs" > "$meta_g1"
    local out_g1
    if out_g1="$(LADDER_MIGRATION_META_RS="$meta_g1" run_gate 2>&1)"; then
        echo "  [g1] #3158 missing meta row: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    elif grep -q 'RULE (g) sqlite ladder arm v43 has NO row in MIGRATION_LADDER' <<<"$out_g1"; then
        echo "  [g1] #3158 ladder arm with no metadata row: CAUGHT"
    else
        echo "  [g1] #3158 missing meta row: gate failed but without the rule-(g) coverage message — FAIL" >&2
        printf '%s\n' "$out_g1" >&2
        fail=1
    fi

    # (g2) SYMBOLIC TAIL KEY — re-key the tail row to the moving const, the
    #      exact pre-#3158 shape that made `meta_for(54)` None, `meta_for(89)`
    #      return v54's semantics, and the lockstep test unfailable.
    local meta_g2="$scratch/migration_meta_symbolic_tail.rs"
    sed -E "s/^([[:space:]]*)meta\\(${csv},/\\1meta(crate::storage::migrations::current_schema_version(),/" \
        "$ROOT/crates/ai-memory-store-sqlite/src/storage/migration_meta.rs" > "$meta_g2"
    local out_g2
    if out_g2="$(LADDER_MIGRATION_META_RS="$meta_g2" run_gate 2>&1)"; then
        echo "  [g2] #3158 symbolic tail key: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    elif grep -q 'RULE (g) MIGRATION_LADDER carries a row keyed to' <<<"$out_g2"; then
        echo "  [g2] #3158 tail row keyed to current_schema_version(): CAUGHT"
    else
        echo "  [g2] #3158 symbolic tail key: gate failed but without the rule-(g) symbolic-key message — FAIL" >&2
        printf '%s\n' "$out_g2" >&2
        fail=1
    fi

    # ---- #3608 rule-(e) SIGPIPE false-ORPHAN class --------------------------
    #
    # `printf | grep -qx` under pipefail: grep -q closes on the first match,
    # printf gets EPIPE, pipefail turns a HIT into a miss (a referenced file
    # reported as ORPHAN). The production path now uses array_contains; this
    # leg plants a long reference list whose FIRST line matches and proves
    # (h1) the old pipeline can false-miss and (h2) the helper still hits
    # both the first and last entries. (h1) is the flake class; if this
    # host does not SIGPIPE, (h2) is still the load-bearing proof the fix
    # is pipe-free.
    local match_h="migrations/postgres/0034_v75_memory_links_lineage_cid.sql"
    local last_h="migrations/postgres/pad_07999_padding.sql"
    local payload_h="$match_h"
    local hi
    for (( hi = 0; hi < 8000; hi++ )); do
        payload_h+=$'\n'"migrations/postgres/pad_$(printf '%05d' "$hi")_padding.sql"
    done
    local st_old=0
    set +e
    printf '%s\n' "$payload_h" | grep -qx "$match_h"
    st_old=$?
    set -e
    # Force the writer past the pipe buffer after grep -q has closed, so
    # the false-miss is not load/timing dependent on this host.
    local st_forced=0
    set +e
    {
        printf '%s\n' "$match_h"
        head -c 1048576 /dev/zero 2>/dev/null
    } | grep -qx "$match_h"
    st_forced=$?
    set -e
    local -a refs_h=()
    mapfile -t refs_h <<<"$payload_h"
    if ! array_contains "$match_h" "${refs_h[@]}"; then
        echo "  [h] #3608 array_contains missed a first-line hit on a long list — FAIL" >&2
        fail=1
    elif ! array_contains "$last_h" "${refs_h[@]}"; then
        echo "  [h] #3608 array_contains missed a last-line hit on a long list — FAIL" >&2
        fail=1
    elif (( st_forced != 0 )); then
        echo "  [h] #3608 SIGPIPE false-miss reproduced (forced writer-after-close exit=$st_forced, unforced printf|grep -qx exit=$st_old); array_contains hits first+last of 8001-line list: CAUGHT"
    else
        echo "  [h] #3608 array_contains hits first+last of 8001-line list (forced pipeline did not SIGPIPE this run; helper is still pipe-free): CAUGHT"
    fi

    # ---- #10749 Phase 3C rule-(e) missing workspace-root migration include ---
    #
    # Re-plant a missing migration referenced via multiline
    # `include_str!(concat!(env!("AI_MEMORY_WORKSPACE_ROOT"), "/migrations/..."))`
    # and prove RULE (e) catches it rather than silently matching 0 sites.
    local duprs_i="$scratch/migrations_missing_p3c.rs"
    cp "$mig_rs_orig" "$duprs_i"
    printf '\n// self-test injected missing Phase 3C workspace-root migration include\nconst SELFTEST_MISSING_P3C: &str = include_str!(concat!(\n    env!("AI_MEMORY_WORKSPACE_ROOT"),\n    "/migrations/sqlite/9999_v999_selftest_missing.sql"\n));\n' >> "$duprs_i"
    local out_i
    if out_i="$(LADDER_MIGRATIONS_RS="$duprs_i" run_gate 2>&1)"; then
        echo "  [i] #10749 Phase 3C missing workspace-root migration include: NOT CAUGHT (gate passed) — FAIL" >&2
        fail=1
    elif grep -q 'RULE (e) include_str! references a missing file: migrations/sqlite/9999_v999_selftest_missing.sql' <<<"$out_i"; then
        echo "  [i] #10749 Phase 3C missing workspace-root migration include: CAUGHT"
    else
        echo "  [i] #10749 Phase 3C missing workspace-root migration include: gate failed but without the rule-(e) message — FAIL" >&2
        printf '%s\n' "$out_i" >&2
        fail=1
    fi

    if (( fail == 0 )); then
        echo "migration-ladder gate self-test: PASS (load-bearing — catches the prefix collision, the dup-arm shapes, the #2198 const-phrase arm-lane escapes D1a/D1b/D2, the #2424 bootstrap↔ladder forward reference on BOTH adapters, the #3158 metadata-matrix escapes (missing row / symbolic tail key), AND the #3608 rule-(e) SIGPIPE false-ORPHAN class; spares a clean tree)"
        return 0
    fi
    echo "migration-ladder gate self-test: FAIL" >&2
    return 1
}

# --- Entry ------------------------------------------------------------------

main() {
    if [[ "${1:-}" == "--self-test" ]]; then
        run_self_test
        exit $?
    fi
    if run_gate; then
        echo "✅ migration-ladder-uniqueness gate: PASS (prefixes unique + gap-free, arms strictly monotonic incl. normalized const-phrased tip cohort, cross-adapter tip agrees, no orphans, no bootstrap↔ladder forward references on either adapter, every ladder arm carries a literally-keyed migration_meta row)"
        exit 0
    else
        echo "" >&2
        echo "migration-ladder-uniqueness gate: FAIL — see the rule violations above (guardrail-D, 2x5 vote b682c76a)." >&2
        exit 1
    fi
}

main "$@"

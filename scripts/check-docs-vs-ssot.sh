#!/usr/bin/env bash
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# scripts/check-docs-vs-ssot.sh
#
# v0.7.0 operator directive 2026-05-31 — "can we use variables in
# documentation for versions instead of literals?"
#
# Markdown doesn't have native variables; the canonical Rust consts
# (`CURRENT_SCHEMA_VERSION`, `EXPECTED_*`, `Memory::FIELD_COUNT`, etc.)
# aren't accessible from `.md` files at render time. This gate is the
# minimal-infra answer: instead of templating + rendering, we
# DETECT drift between the canonical SSOTs (in Rust source) and any
# narrative-counted value cited in the operator-facing docs.
#
# When a Rust const changes, the gate fails on the next CI run if any
# doc file still cites the old value, telling the contributor exactly
# which lines to update. A template-render pipeline can land at v0.8;
# this gate gives us the safety property today without the build
# infra cost.
#
# # What it checks
#
# Each rule below pairs a CANONICAL SSOT (where the value lives in
# Rust source) with the patterns the operator-facing docs use to
# narrate that value. The gate parses the SSOT, walks the docs for
# matching patterns, and asserts every captured value matches the
# canonical.
#
# Rules:
#  - CURRENT_SCHEMA_VERSION → docs claims of "schema v<N>",
#    "CURRENT_SCHEMA_VERSION = <N>", "schema_version=<N>",
#    "schema_version = <N>", the release-notes.md markdown-table row
#    "| Schema | **v<N>** (`CURRENT_SCHEMA_VERSION`", and ROADMAP's
#    scoped plain-prose "the current substrate has advanced to schema
#    <N>" phrasing (#2282). Historical "v52 added X" / "v51 added X"
#    narrative refs are LEFT ALONE (they describe past ladder events,
#    not the current canonical state).
#  - EXPECTED_PRODUCTION_ROUTES_COUNT → docs claims of
#    "<N> production HTTP routes" / "<N> .route(" / "<N> production
#    route registrations".
#  - EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT → docs claims of "<N>
#    unique URL paths".
#  - EXPECTED_CLI_SUBCOMMANDS_DEFAULT / _SAL → docs claims of "<N> CLI
#    subcommands" + "<N> in default build" / "<N> under --features sal".
#  - Profile::full().expected_tool_count() (=74) → docs claims of
#    "74 advertised entries", "74 MCP tools", etc. The 73-vs-74
#    disambiguation (73 callable tools + 1 memory_capabilities
#    bootstrap) is the documented exception and is allowlisted.
#  - Cargo.toml `version` (current release) → the "<N> advertised
#    entries at `--profile full`** at v<X>" narrative form must
#    attribute the CURRENT release, never a stale prior one (#12
#    doc-drift finding: CLAUDE.md cited the v1.0.0 103/102 split but
#    attributed it "at v0.9.0").
#  - Memory::FIELD_COUNT → docs claims of "<N>-field struct".
#  - HookEvent variant count (=25) → docs claims of "<N> hook lifecycle
#    events".
#  - MemoryLinkRelation::COUNT (=6) → docs claims of "<N> variants" /
#    "<N> typed link relations".
#  - MemoryScope::COUNT (=5) → docs claims of "<N> visibility scopes".
#  - `src/security_profile.rs::KNOBS` entry count -> the asi-hard
#    pinned-knob narration in SECURITY.md / README.md / docs/deploy/*
#    / docs/enterprise-deployment.md ("is **N** knobs", "N-knob",
#    "N-entry pin-and-refuse", "PINS **N** security env knobs", "all
#    **N** `KNOBS` entries"). CHANGELOG + the cert doc's evidence notes
#    are EXCLUDED: their 17-knob text is a true pre-#3033 record.
#  - `enterprise_federation_posture::ENTERPRISE_FEDERATION_CHECK_COUNT`
#    -> the cert doc's normative exit contract ("returns **0 iff all N
#    checks pass, else 2**"). The same doc's 18/19-check EVIDENCE notes
#    are deliberately NOT anchored - they record a past capture.
#  - pgvector certified PATCH (deploy/docker-1461/provision/lib.sh
#    DOCKER_1461_PGVECTOR_APT_VERSION, reduced x.y.z — the SAME SSOT
#    tests/provisioning_pgvector_pin_parity.rs reads) → current-cert doc
#    claims of "pgvector | **X.Y.Z**", "pgvector X.Y.Z",
#    "PGVECTOR_APT_VERSION=X.Y.Z-". The alternate PG16/AGE1.6 tested-matrix
#    mentions (pgvector 0.8.2/0.8.4) and the SHIPPED-record docs
#    (release-notes.md, CHANGELOG) are LEFT ALONE.
#
# # Output
#
# Exit 0 on success. Exit 1 on any drift, with one stderr line per
# offending file:line emitting `FAIL: <file>:<line> claims <count> but
# canonical is <count>`. The CI workflow consumes the exit code +
# stderr to produce a clear annotation.
#
# # CLI
#
#   ./scripts/check-docs-vs-ssot.sh                — run the gate
#   ./scripts/check-docs-vs-ssot.sh --self-test    — exercise each rule

set -euo pipefail

# Discover repo root.
# Honor AI_MEMORY_DOCS_GATE_ROOT env override for the self-test, which
# stages a contrived fixture tree in a tmpdir and needs the gate to
# resolve canonical SSOTs + doc files against the fixture rather than
# the real checkout.
# The self-test re-invokes THIS file (not a path under the checkout), so a
# scratch copy with a check deleted is what the fixture runs (mutation proofs, #4856).
GATE_SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
if [[ -n "${AI_MEMORY_DOCS_GATE_ROOT:-}" ]]; then
    REPO_ROOT="$AI_MEMORY_DOCS_GATE_ROOT"
else
    REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fi
cd "$REPO_ROOT"

# #4507 R3-6 - FAIL CLOSED on a missing reference file. The Architecture and
# Code Style bodies moved out of CLAUDE.md into these two files; the DOC_FILES
# loop below skips an absent file (`[[ -f ]] || continue`) and the env-var
# census greps one of them, so deleting either made this gate exit 0 (or fail
# only by accident). Unconditional, fixture included: a check waived under the
# --self-test is a check the self-test cannot prove.
# R3-F7: the shared reference check refuses a symlink at EVERY level of each path
# (docs, docs/reference, the file), not only the leaf.
if ! python3 -I "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-claude-md-size.py" "$REPO_ROOT" --refs-only >&2; then
    printf 'FAIL: check-docs-vs-ssot: reference file check failed (#4507 fail-closed)\n' >&2
    exit 1
fi

# --------------------------------------------------------------------
# Resolve canonical SSOT values from Rust source
# --------------------------------------------------------------------

_has_symlink_component() {
    local rel="$1" cur="" part
    local -a _parts=()
    IFS='/' read -r -a _parts <<< "$rel"
    for part in ${_parts[@]+"${_parts[@]}"}; do
        [[ -z "$part" ]] && continue
        cur="${cur:+${cur}/}${part}"
        if [[ -L "$cur" ]]; then
            return 0
        fi
    done
    return 1
}

# Check that a directory tree has no unreadable or non-searchable (e.g. chmod
# 000 or chmod 444) subdirectories, and no unreadable `*.rs` regular files.
_check_dir_tree_readable() {
    local _root="$1" _d _f
    if ! find "$_root" -type d >/dev/null 2>&1; then
        return 1
    fi
    while IFS= read -r -d '' _d; do
        if [[ ! -r "$_d" || ! -x "$_d" ]]; then
            return 1
        fi
    done < <(find "$_root" -type d -print0 2>/dev/null)
    while IFS= read -r -d '' _f; do
        if [[ ! -r "$_f" ]]; then
            return 1
        fi
    done < <(find "$_root" -type f -name '*.rs' -print0 2>/dev/null)
    return 0
}

# Validate root src and crates/ directory integrity when present (fail-closed
# on symlinks, non-directories, or unreadable entries/subdirectories;
# dot-prefixed crate dirs are inspected).
_validate_crates_root() {
    if [[ -L src ]]; then
        printf 'FAIL: check-docs-vs-ssot: symlink refused at src\n' >&2
        return 2
    fi
    if [[ -e src ]]; then
        if [[ ! -d src || ! -r src || ! -x src ]]; then
            printf 'FAIL: check-docs-vs-ssot: src is not a readable directory\n' >&2
            return 2
        fi
        if ! _check_dir_tree_readable src; then
            printf 'FAIL: check-docs-vs-ssot: unreadable subdirectory under src\n' >&2
            return 2
        fi
    fi
    if [[ -L crates ]]; then
        printf 'FAIL: check-docs-vs-ssot: symlink refused at crates\n' >&2
        return 2
    fi
    [[ ! -e crates ]] && return 0
    if [[ ! -d crates || ! -r crates || ! -x crates ]]; then
        printf 'FAIL: check-docs-vs-ssot: crates is not a readable directory\n' >&2
        return 2
    fi
    local member msrc sym
    while IFS= read -r -d '' member; do
        if [[ -L "$member" ]]; then
            printf 'FAIL: check-docs-vs-ssot: symlink refused at %s\n' "$member" >&2
            return 2
        fi
        if [[ ! -d "$member" || ! -r "$member" || ! -x "$member" ]]; then
            printf 'FAIL: check-docs-vs-ssot: non-directory or unreadable crate entry %s\n' "$member" >&2
            return 2
        fi
        msrc="${member}/src"
        if [[ -L "$msrc" ]]; then
            printf 'FAIL: check-docs-vs-ssot: symlink refused at %s\n' "$msrc" >&2
            return 2
        fi
        if [[ -e "$msrc" ]]; then
            if [[ ! -d "$msrc" || ! -r "$msrc" || ! -x "$msrc" ]]; then
                printf 'FAIL: check-docs-vs-ssot: %s is not a readable directory\n' "$msrc" >&2
                return 2
            fi
            if ! _check_dir_tree_readable "$msrc"; then
                printf 'FAIL: check-docs-vs-ssot: unreadable subdirectory under %s\n' "$msrc" >&2
                return 2
            fi
            sym="$(find "$msrc" -type l -print 2>/dev/null | head -1 || true)"
            if [[ -n "$sym" ]]; then
                printf 'FAIL: check-docs-vs-ssot: symlink refused at %s\n' "$sym" >&2
                return 2
            fi
        fi
    done < <(find crates -mindepth 1 -maxdepth 1 -print0)
    return 0
}

# resolve_src_file <path>
# Given a canonical source path `s""rc/<rel>`, search BOTH root and
# `crates/*/src/<rel>` (refusing symlinks, non-dir/unreadable roots, 0 matches
# [rc=1], or >1 ambiguous matches across root+crates or multiple crates [rc=2]).
resolve_src_file() {
    local target="$1"
    if [[ -z "$target" || "$target" == /* ]]; then
        printf 'FAIL: check-docs-vs-ssot: invalid source path %s\n' "$target" >&2
        return 2
    fi
    local -a _parts=()
    local _p
    IFS='/' read -r -a _parts <<< "$target"
    for _p in ${_parts[@]+"${_parts[@]}"}; do
        if [[ "$_p" == ".." || "$_p" == "." ]]; then
            printf 'FAIL: check-docs-vs-ssot: path traversal refused at %s\n' "$target" >&2
            return 2
        fi
    done
    if _has_symlink_component "$target"; then
        printf 'FAIL: check-docs-vs-ssot: symlink refused at %s\n' "$target" >&2
        return 2
    fi
    if [[ "$target" == "s""rc/"* ]]; then
        _validate_crates_root || return 2
        local sub="${target#*/}" member cand
        local -a matches=()
        if [[ -f "$target" ]]; then
            matches+=("$target")
        fi
        if [[ "$sub" == mcp/* && -d crates/ai-memory-mcp/src ]]; then
            cand="crates/ai-memory-mcp/src/${sub#mcp/}"
            if _has_symlink_component "$cand"; then
                printf 'FAIL: check-docs-vs-ssot: symlink refused at %s\n' "$cand" >&2
                return 2
            fi
            if [[ -f "$cand" ]]; then
                matches+=("$cand")
            elif [[ -d crates/ai-memory-engine/src ]]; then
                cand="crates/ai-memory-engine/src/${sub#mcp/}"
                if _has_symlink_component "$cand"; then
                    printf 'FAIL: check-docs-vs-ssot: symlink refused at %s\n' "$cand" >&2
                    return 2
                fi
                if [[ -f "$cand" ]]; then
                    matches+=("$cand")
                fi
            fi
        fi
        if [[ -d crates ]]; then
            while IFS= read -r -d '' member; do
                cand="${member}/src/${sub}"
                if _has_symlink_component "$cand"; then
                    printf 'FAIL: check-docs-vs-ssot: symlink refused at %s\n' "$cand" >&2
                    return 2
                fi
                if [[ -f "$cand" ]]; then
                    matches+=("$cand")
                fi
            done < <(find crates -mindepth 1 -maxdepth 1 -print0)
        fi
        if (( ${#matches[@]} == 0 )); then
            return 1
        fi
        if (( ${#matches[@]} > 1 )); then
            printf 'FAIL: check-docs-vs-ssot: ambiguous SSOT source %s matches multiple roots: %s\n' \
                "$target" "${matches[*]}" >&2
            return 2
        fi
        printf '%s\n' "${matches[0]}"
        return 0
    fi
    if [[ -f "$target" ]]; then
        printf '%s\n' "$target"
        return 0
    fi
    return 1
}

_validate_crates_root || exit 1

extract_const_value() {
    # $1 = file, $2 = const name, $3 = pattern (e.g. "i64|usize|i32")
    local file="$1" name="$2" types="$3" resolved="" rc=0
    # Crate roots (`lib.rs`, `main.rs`) naturally exist in every workspace member
    # crate under `crates/*/`; disambiguate by which crate root actually declares
    # the SSOT constant while still failing closed on symlinks, 0 hits, or >1 hits.
    if [[ "$file" == "s""rc/lib.rs" || "$file" == "s""rc/main.rs" ]]; then
        _validate_crates_root || return 2
        local member cand val
        local -a root_cands=() matched_files=() matched_vals=()
        if _has_symlink_component "$file"; then
            printf 'FAIL: check-docs-vs-ssot: symlink refused at %s\n' "$file" >&2
            return 2
        fi
        if [[ -f "$file" ]]; then
            if [[ ! -r "$file" ]]; then
                printf 'FAIL: check-docs-vs-ssot: unreadable SSOT source %s\n' "$file" >&2
                return 2
            fi
            root_cands+=("$file")
        fi
        if [[ -d crates ]]; then
            while IFS= read -r -d '' member; do
                cand="${member}/${file}"
                if _has_symlink_component "$cand"; then
                    printf 'FAIL: check-docs-vs-ssot: symlink refused at %s\n' "$cand" >&2
                    return 2
                fi
                if [[ -f "$cand" ]]; then
                    if [[ ! -r "$cand" ]]; then
                        printf 'FAIL: check-docs-vs-ssot: unreadable SSOT source %s\n' "$cand" >&2
                        return 2
                    fi
                    root_cands+=("$cand")
                fi
            done < <(find crates -mindepth 1 -maxdepth 1 -print0)
        fi
        for cand in ${root_cands[@]+"${root_cands[@]}"}; do
            if [[ ! -r "$cand" ]]; then
                printf 'FAIL: check-docs-vs-ssot: unreadable SSOT source %s\n' "$cand" >&2
                return 2
            fi
            val="$(grep -oE "(pub )?const ${name}: *(${types}) *= *[0-9_]+" "$cand" 2>/dev/null \
                | head -1 \
                | grep -oE '[0-9_]+$' \
                | tr -d '_' || true)"
            if [[ -n "$val" ]]; then
                matched_files+=("$cand")
                matched_vals+=("$val")
            fi
        done
        if (( ${#matched_files[@]} == 0 )); then
            return 1
        fi
        if (( ${#matched_files[@]} > 1 )); then
            printf 'FAIL: check-docs-vs-ssot: ambiguous SSOT constant %s in %s matches multiple roots: %s\n' \
                "$name" "$file" "${matched_files[*]}" >&2
            return 2
        fi
        printf '%s\n' "${matched_vals[0]}"
        return 0
    fi
    resolved="$(resolve_src_file "$file")" || rc=$?
    if (( rc != 0 )); then
        return "$rc"
    fi
    grep -oE "(pub )?const ${name}: *(${types}) *= *[0-9_]+" "$resolved" 2>/dev/null \
        | head -1 \
        | grep -oE '[0-9_]+$' \
        | tr -d '_'
}

# Current release version (#12 doc-drift finding) — the SSOT for any
# doc claim that attributes a count "at v<X>". Docs must never narrate
# a count against a stale prior-release attribution (e.g. citing the
# v1.0.0 103/102 full-tool-count split but attributing it "at v0.9.0",
# the release that actually shipped 101/100).
# A constant that cannot be read (file missing, file empty, constant renamed)
# FAILS CLOSED and names itself. Before #5703 the failing pipeline ended the
# script under set -e with no output at all, which reads like a crash.
require_const() {
    # $1 = file, $2 = const name, $3 = type pattern; prints the value.
    local value="" rc=0
    value="$(extract_const_value "$1" "$2" "$3")" || rc=$?
    if (( rc == 2 )); then
        exit 1
    fi
    if [[ -z "$value" ]]; then
        printf 'FAIL: check-docs-vs-ssot: cannot resolve SSOT constant %s from %s (missing file, empty, or renamed) — refusing to run (#5703 fail-closed)\n' \
            "$2" "$1" >&2
        exit 1
    fi
    printf '%s\n' "$value"
}

CANONICAL_RELEASE_VERSION=$(grep -oE '^version = "[0-9]+\.[0-9]+\.[0-9]+"' Cargo.toml 2>/dev/null \
    | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || true)
if [[ -z "$CANONICAL_RELEASE_VERSION" ]]; then
    printf 'FAIL: check-docs-vs-ssot: cannot resolve SSOT constant version from Cargo.toml (missing file, empty, or renamed) — refusing to run (#5703 fail-closed)\n' >&2
    exit 1
fi

CANONICAL_SCHEMA_VERSION=$(require_const src/storage/migrations.rs CURRENT_SCHEMA_VERSION 'i64|usize|i32')
CANONICAL_ROUTES_COUNT=$(require_const src/lib.rs EXPECTED_PRODUCTION_ROUTES_COUNT 'usize')
CANONICAL_UNIQUE_PATHS_COUNT=$(require_const src/lib.rs EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT 'usize')
CANONICAL_CLI_DEFAULT=$(require_const src/lib.rs EXPECTED_CLI_SUBCOMMANDS_DEFAULT 'usize')
CANONICAL_CLI_SAL=$(require_const src/lib.rs EXPECTED_CLI_SUBCOMMANDS_SAL 'usize')
CANONICAL_MEMORY_FIELDS=$(require_const src/models/memory.rs FIELD_COUNT 'usize')
CANONICAL_LINK_COUNT=$(require_const src/models/link.rs COUNT 'usize')
CANONICAL_SCOPE_COUNT=$(require_const src/models/namespace.rs COUNT 'usize')

# asi-hard pinned-knob count — the `KnobSpec` entries in
# `src/security_profile.rs::KNOBS`, which IS the no-disable contract:
# every knob in that table is pinned ON at boot and a value below its
# hard floor REFUSES boot. Five operator-facing surfaces narrate the
# count (SECURITY.md twice, README.md, docs/deploy/README.md,
# docs/deploy/enterprise-federation.env, docs/enterprise-deployment.md)
# and ALL FIVE shipped `17` after #3033 raised the table to 21 by adding
# the four outer federation-transport gates — a procurement-read
# understatement of the hardened posture that no gate saw. Counted from
# the table BODY (`^const KNOBS: &[KnobSpec] = &[` .. `^];`) so the
# `struct KnobSpec {` definition above it is never counted.
#
# `|| true` + the empty-normalisation below keep a genuinely-absent SSOT
# (the --self-test fixture tree) from aborting the gate under
# `set -euo pipefail`; an unresolved canonical then FAILS CLOSED inside
# the rule, but ONLY if a scan-set doc actually narrates a count (no
# claim to validate = nothing to fail).
# enterprise-federation posture check count — the SSOT the doctor
# posture asserts against (`evaluate()` must return exactly this many
# checks). The cert doc states it as the normative exit contract
# ("returns **0 iff all N checks pass, else 2**"), and that one sentence
# is what a procurement reader treats as the gate. It has moved four
# times (16 -> 18 -> 19 -> 20) and each move had to be caught by hand.
_ef_rc=0
CANONICAL_EF_CHECK_COUNT="$(
    extract_const_value src/enterprise_federation_posture.rs \
        ENTERPRISE_FEDERATION_CHECK_COUNT 'usize'
)" || _ef_rc=$?
if (( _ef_rc == 2 )); then
    exit 1
fi
if [[ -z "$CANONICAL_EF_CHECK_COUNT" ]]; then
    CANONICAL_EF_CHECK_COUNT="<unresolved>"
fi

# Certified pgvector PATCH — the single fleet-wide provisioning pin. It
# lives ONCE, in the docker-1461 lane's `DOCKER_1461_PGVECTOR_APT_VERSION`
# default in deploy/docker-1461/provision/lib.sh, reduced to its bare
# upstream x.y.z (`1.0.0-1.pgdg13+1` -> `1.0.0`). This is the SAME SSOT
# default tests/provisioning_pgvector_pin_parity.rs reads (and asserts the
# do-1461 lane agrees on), so the gate introduces NO third source of
# truth — it reuses the parity test's extraction shape (first live
# `${var:-<default>}`, take everything before the first `-`). Trailing
# `|| true` keeps a genuinely-absent SSOT file from aborting the whole
# gate under `set -euo pipefail`; an empty result FAILS CLOSED inside the
# rule (never a silent pass) when a pgvector doc is present to validate.
CANONICAL_PGVECTOR_PATCH="$(
    grep -oE '\$\{DOCKER_1461_PGVECTOR_APT_VERSION:-[0-9][0-9.]*[^}]*\}' \
        deploy/docker-1461/provision/lib.sh 2>/dev/null \
    | head -1 \
    | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' \
    | head -1 || true
)"

# #3756 — the Apache AGE pins. SSOT for the CANONICAL pin is the same
# provisioning library as the pgvector patch above (`EXPECTED_AGE_VERSION`
# default, the value the cert-postgres-age lane refuses to certify away
# from); SSOT for the tested FLOOR is the alternate matrix's base image
# (`infra/lan-parity-test/Dockerfile.pg-age-vector`, `FROM
# apache/age:release_PG16_<floor>`). The Rust comparator
# `src/store/postgres/age_version.rs` MIRRORS both as named consts so the
# doctor's RED/YELLOW/GREEN verdict cannot drift from the certified
# matrix; `check_age_version_consts_rule` binds the mirror to the SSOTs.
CANONICAL_AGE_VERSION="$(
    grep -oE '\$\{DOCKER_1461_EXPECTED_AGE_VERSION:-[0-9]+\.[0-9]+\.[0-9]+\}' \
        deploy/docker-1461/provision/lib.sh 2>/dev/null \
    | head -1 \
    | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' \
    | head -1 || true
)"
CANONICAL_AGE_FLOOR="$(
    grep -oE '^FROM[[:space:]]+apache/age:release_PG[0-9]+_[0-9]+\.[0-9]+\.[0-9]+' \
        infra/lan-parity-test/Dockerfile.pg-age-vector 2>/dev/null \
    | head -1 \
    | grep -oE '[0-9]+\.[0-9]+\.[0-9]+$' \
    | head -1 || true
)"
AGE_VERSION_RS="crates/ai-memory-store-postgres/src/postgres/age_version.rs"
_rc=0; _resolved_age="$(resolve_src_file "$AGE_VERSION_RS")" || _rc=$?
(( _rc == 2 )) && exit 1
[[ "$_rc" -eq 0 ]] && AGE_VERSION_RS="$_resolved_age"

# Profile::full().expected_tool_count() — count of RegisteredTool::of::<>() entries
# grep -c prints its count AND exits 1 on zero matches, so `|| echo 0` would
# append a second 0 ("0<newline>0"); `|| true` keeps the one count, and an
# absent file (no output) reads as 0 (#5811).
_rc=0; _registry_rs="$(resolve_src_file src/mcp/registry.rs)" || _rc=$?
(( _rc == 2 )) && exit 1
CANONICAL_FULL_TOOL_COUNT=$(grep -cE '^\s*RegisteredTool::of::<' "${_registry_rs:-/dev/null}" 2>/dev/null || true)
CANONICAL_FULL_TOOL_COUNT="${CANONICAL_FULL_TOOL_COUNT:-0}"
# asi-hard pinned-knob count (#3113). SSOT = the `KnobSpec` entries in the
# `KNOBS` table (mirrored by the derived const
# `security_profile::PINNED_KNOB_COUNT`). Counted from source for the same
# reason as the tool count above: the entries ARE the definition, so a knob
# cannot be added without moving this number.
_rc=0; _sec_profile_rs="$(resolve_src_file src/security_profile.rs)" || _rc=$?
(( _rc == 2 )) && exit 1
CANONICAL_ASI_HARD_KNOBS=$(grep -cE '^[[:space:]]*KnobSpec \{' "${_sec_profile_rs:-/dev/null}" 2>/dev/null || true)
CANONICAL_ASI_HARD_KNOBS="${CANONICAL_ASI_HARD_KNOBS:-0}"  # same grep -c shape as above (#5811)

# Profile::core().expected_tool_count() — count of tn::* refs in the
# `Self::Core => &[ ... ]` arm of Profile::tool_names(). 7 at v0.7.0.
_rc=0; _profile_rs="$(resolve_src_file src/profile.rs)" || _rc=$?
(( _rc == 2 )) && exit 1
CANONICAL_CORE_TOOL_COUNT=$(
    awk '/Self::Core => &\[/,/\]/' "${_profile_rs:-/dev/null}" 2>/dev/null \
        | grep -cE '^\s+tn::'
)

# HookEvent variants — count `pub enum HookEvent` body lines
_rc=0; _hook_events_rs="$(resolve_src_file src/models/config_section_types.rs)" || _rc=$?
(( _rc == 2 )) && exit 1
CANONICAL_HOOK_EVENTS=$(
    awk '/^pub enum HookEvent/,/^}/' "${_hook_events_rs:-/dev/null}" 2>/dev/null \
        | grep -cE '^    [A-Z][a-zA-Z0-9]*,$'
)

# --------------------------------------------------------------------
# Doc surfaces to scan
# --------------------------------------------------------------------

DOC_FILES=(
    CLAUDE.md
    # #4507 — the Architecture / Code Style bodies moved out of CLAUDE.md
    # (eager-loaded into every agent session) into these two files, verbatim.
    # They are walked here so the narrative-count rules still see that content.
    docs/reference/ARCHITECTURE_REFERENCE.md
    docs/reference/CODE_STYLE.md
    README.md
    ROADMAP.md
    docs/spec/PORTABILITY-V2.md
    docs/MIGRATION_QUICKSTART.md
    docs/API_REFERENCE.md
    docs/DEVELOPER_GUIDE.md
    docs/a2a-harness-integration.md
    docs/compliance/_inventory/v0.7.x-code-changes-test-plan.md
    docs/compliance/nsa-csi-mcp-security-mapping.md
    docs/integrations/README.md
    docs/integrations/claude-code.md
    docs/v1.0.0/release-notes.md
    docs/CONFIG_SCHEMA.md
    docs/production-deployment.md
    docs/enterprise-deployment.md
    # #2796 — the committed NHI dogfood playbook opens with an explicit
    # "v1.0.0 SSOT values used below" block (schema, tool counts, Memory
    # fields, link relations, route/CLI counts, HookEvent variants) that a
    # tester reads as the pass/fail bar. It was not walked, so its
    # `--profile core` count drifted unnoticed. It is a CURRENT-release
    # doc, not a frozen snapshot, so it belongs in the gate.
    docs/v1.0.0/nhi-playbook-P0-P11.md
)

# #2839 (3x7 lane-2 register §E) — WIDEN the scan set. #2492 correctly
# generalised the PATTERN set from hand-written regexes to noun-phrase
# anchors but did NOT widen DOC_FILES, so ~130 wrong live counts shipped in
# CURRENT operator-facing reference docs this gate never opened. The split
# was the file set, not authorship: files at/near canon were IN the curated
# list, files a full release behind were not. This widening is an EXPLICIT
# additive list of the CURRENT reference docs #2839 enumerated (plus the
# already-canon CLI_REFERENCE.md, whose tool/route/CLI counts belong under
# this gate) — NOT a blanket `docs/**/*.md` glob. A blanket glob drags in the
# historical "when-added schema vN" ladder references (docs/coordination.md's
# "lifecycle_state column (schema v64)"), v0.7.0-scoped verification
# statements (docs/cli-design-rationale.md "at release/v0.7.0 HEAD ... 79
# subcommands"), frozen per-release summaries (docs/compliance/_inventory/
# v0.7.0-summary.md), analysis/adjudication artifacts (docs/reviews/,
# docs/design/ — 3x7 / TRACT / RED-QUEEN), and the v0.7-scoped ADMIN_GUIDE /
# migration guides — all of which carry TRUE HISTORICAL numbers whose
# phrasings the gate's current-state historical guards do not all recognise,
# so a blanket walk would false-positive on legitimate history. Closing the
# blanket-glob path cleanly needs the CURRENT_SCHEMA_VERSION rule's
# "vN added X" historical guard broadened to the "(schema **vN**; Feature)"
# phrasing first (a follow-up on the gate's core rule logic, deliberately not
# bundled into this doc-perfection wave). The list below is de-duped against
# the curated entries above so their inline rationale survives.
WIDENED_DOC_FILES=(
    docs/USER_GUIDE.md
    docs/CLI_REFERENCE.md
    docs/GLOSSARY.md
    docs/SECURITY.md
    docs/INSTALL.md
    docs/install-quickstart.md
    docs/integration-guide.md
    docs/postgres-age-guide.md
    docs/compliance/honest-limitations.md
    docs/hook-pipeline.md
    docs/agent-skills.md
    docs/batman-active-mode.md
    docs/governance.md
)
for _wf in "${WIDENED_DOC_FILES[@]}"; do
    # Skipped here only to keep the merge total; a missing entry FAILS at the
    # enrolled-doc check below (#5702) unless a self-test fixture enrols a subset.
    [[ -f "$_wf" ]] || continue
    _dup=0
    for _e in "${DOC_FILES[@]}"; do [[ "$_e" == "$_wf" ]] && { _dup=1; break; }; done
    [[ "$_dup" == 0 ]] && DOC_FILES+=("$_wf")
done

# Operator-facing HTML surfaces (rendered GitHub Pages). Markdown is the
# primary narrative form, but the published .html pages restate the same
# mechanically-pinned SSOT counts and drift INDEPENDENTLY of their .md
# siblings when an SSOT moves — #2729 / CB-32: nsa-csi-mcp.html shipped
# stale 89/91 CLI counts vs SSOT 90/92 while
# nsa-csi-mcp-security-mapping.md was already correct at 90/92. The gate
# had ZERO html references (same class as #2668 E-20 for benchmark.svg),
# so the rendered surface was invisible.
#
# #2977 — WIDENED from the one-file allowlist to the whole operator-facing
# `docs/**/*.html` surface. The one-file allowlist was itself the defect:
# ~70 hand-authored Jekyll pages were ungated, and the v1.0.0 doc-drift
# campaign (Waves 1-3) found stale schema versions, a sitewide v0.9.0
# chrome stamp, a false sub-10ms recall claim, a bench-as-merge-blocker
# claim and a kind-count 10-vs-16 across them WHILE THIS GATE STAYED
# GREEN. An enumerated allowlist cannot close that class: the rot is
# exactly that a NEW page lands ungated, so the scan set has to be
# ENROLL-BY-DEFAULT and the EXEMPTIONS have to be the enumerated thing.
#
# That inverts the #2839 `.md` argument, and deliberately so. The `.md`
# side stayed an additive list because a blanket `docs/**/*.md` glob drags
# in the historical ladder references, the frozen per-release summaries,
# and the analysis/adjudication artefacts under docs/reviews|design|audit
# — surfaces whose numbers are TRUE STATEMENTS ABOUT A PAST RELEASE. The
# .html tree has no such sprawl: its frozen surfaces are a small, named,
# structurally-obvious set (per-release trees, whats-new pages, release
# narratives, dated assessments), which is precisely the shape an
# exemption list can carry honestly. Every exemption below names WHY the
# page is frozen, so a reviewer can audit the boundary in one read.
#
# The exemption set is NOT declared here. It lives ONCE, in
# scripts/qc-allowlists/html-doc-frozen-exempt.txt, because
# scripts/check-ci-job-claims.sh walks the SAME html surface and two
# copies of a frozen-vs-live boundary would silently disagree the first
# time one is edited. That file's header carries the per-entry rationale
# and the test for admitting an entry.
#
# FAIL-CLOSED: a missing exemption file, or an EMPTY resolved set outside
# the --self-test fixture, is a hard failure — never a silent green
# (#2444 "reports success while doing nothing").
HTML_FROZEN_EXEMPT_FILE="$REPO_ROOT/scripts/qc-allowlists/html-doc-frozen-exempt.txt"
HTML_FROZEN_EXEMPT=()
if [[ -f "$HTML_FROZEN_EXEMPT_FILE" ]]; then
    while IFS= read -r _fx; do
        _fx="${_fx%%#*}"
        _fx="$(printf '%s' "$_fx" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        [[ -z "$_fx" ]] && continue
        HTML_FROZEN_EXEMPT+=("$_fx")
    done < "$HTML_FROZEN_EXEMPT_FILE"
else
    # Unconditional, fixture included: resolving the html scan set without
    # its frozen boundary would either red every frozen page or silently
    # drop the widening. Both are worse than refusing, and a check that is
    # waived under --self-test is a check the self-test cannot prove.
    printf 'FAIL: check-docs-vs-ssot: missing %s — refusing to resolve the html scan set without its frozen-page exemption SSOT (#2977 fail-closed)\n' \
        "$HTML_FROZEN_EXEMPT_FILE" >&2
    exit 1
fi

html_is_frozen() {
    local f="$1" pat
    for pat in "${HTML_FROZEN_EXEMPT[@]:-}"; do
        [[ -z "$pat" ]] && continue
        [[ "$f" == *"$pat"* ]] && return 0
    done
    return 1
}

HTML_DOC_FILES=()
while IFS= read -r _hf; do
    [[ -z "$_hf" ]] && continue
    _hf="${_hf#./}"
    html_is_frozen "$_hf" && continue
    HTML_DOC_FILES+=("$_hf")
done < <(find docs -name '*.html' -type f 2>/dev/null | LC_ALL=C sort)

if [[ ${#HTML_DOC_FILES[@]} -eq 0 && -z "${AI_MEMORY_DOCS_GATE_ROOT:-}" ]]; then
    printf 'FAIL: check-docs-vs-ssot: resolved ZERO operator-facing docs/**/*.html pages — the html rules would be a silent no-op (#2444)\n' >&2
    exit 1
fi

# Additional surfaces walked ONLY by the HookEvent rule (3x7 lane-3,
# 2026-08-09). The HookEvent rule was the last legacy hand-regex left
# behind when #2492 generalised the other SSOT rules, and it was ALSO
# scoped to DOC_FILES/HTML_DOC_FILES -- so it missed the class twice.
# At f7399cfb the gate reported hooks=22 and PASSED while five live
# surfaces published 25 or 27, two of them naming pre_recall, an event
# #2758 REMOVED precisely because advertising a hook that never fires
# is a false enforcement claim.
#
# Deliberately a SEPARATE list, not an extension of DOC_FILES /
# HTML_DOC_FILES: those are shared by the route / tool / CLI-count
# rules, and widening them here would enroll pages whose OTHER counts
# belong to a different correction lane, redding this gate on drift it
# is not the subject of. One rule, one scan set.
# De-duped (#2977): docs/audience/developer.html and
# docs/essays/brass-tacks-3-why.html were hand-added here when
# HTML_DOC_FILES held one file; the widened glob now already carries
# them, and a duplicate entry would report the same drift twice.
HOOK_EXTRA_DOC_FILES=(
    docs/production-deployment.md
    docs/strategy/coala-mapping.md
    docs/audience/developer.html
    docs/essays/brass-tacks-3-why.html
)
HOOK_DOC_FILES=()
for _hd in "${DOC_FILES[@]}" "${HTML_DOC_FILES[@]}" "${HOOK_EXTRA_DOC_FILES[@]}"; do
    _dup=0
    for _e in "${HOOK_DOC_FILES[@]:-}"; do [[ "$_e" == "$_hd" ]] && { _dup=1; break; }; done
    [[ "$_dup" == 0 ]] && HOOK_DOC_FILES+=("$_hd")
done

# Additional surfaces walked ONLY by the boot-banner `schema=vNN` check
# (#3248 item 4): the integration pages and the quickstart that render the
# `ai-memory boot` status block as sample output. Like HOOK_DOC_FILES this is
# a SEPARATE list, not an extension of DOC_FILES (their other counts belong
# to other lanes). Files already in DOC_FILES / HTML_DOC_FILES are skipped
# here because the generalised scanner already runs the banner check on them
# (a duplicate would report the same drift twice). Dated records
# (docs/releases/, docs/audit/, docs/reviews/) are deliberately NOT globbed:
# they quote the `schema=v19` banner of the release they describe.
BANNER_DOC_FILES=()
while IFS= read -r _bd; do
    [[ -z "$_bd" ]] && continue
    _bd="${_bd#./}"
    _dup=0
    for _e in "${DOC_FILES[@]}" "${HTML_DOC_FILES[@]}"; do [[ "$_e" == "$_bd" ]] && { _dup=1; break; }; done
    [[ "$_dup" == 0 ]] && BANNER_DOC_FILES+=("$_bd")
done < <({ find docs/integrations -maxdepth 1 -name '*.md' -type f 2>/dev/null; [[ -f docs/QUICKSTART.md ]] && echo docs/QUICKSTART.md; } | LC_ALL=C sort)

# Doc surfaces the pgvector-certified-patch rule walks. Its own EXPLICIT
# allowlist (the "one rule, one scan set" discipline the HookEvent /
# HTML rules follow), NOT a shared list — the current-cert docs that cite
# the certified pgvector pin as a PRESENT fact. Deliberately EXCLUDES the
# history surfaces the coordinator called out: CHANGELOG.md (never in any
# scan set), docs/v1.0.0/release-notes.md (the SHIPPED v1.0.0 stack was
# pgvector 0.8.5 — a true past-release record), the v1.0.0 test-campaign
# artifacts, docs/audit/* (the frozen 2026-08-01 claims register), and
# docs/architectures-t3.html (a frozen 0.8.2 mention). Those describe a
# past-shipped or alternate stack, not the current provisioning pin.
# docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md is also excluded:
# check-cert-expiry holds it byte-identical while VOID or EXPIRED (#6124);
# the current tier enters it only through re-certification.
PGVECTOR_DOC_FILES=(
    docs/CONFIG_SCHEMA.md
    docs/enterprise-deployment.md
    docs/postgres-age-guide.md
)

# Doc surface the enterprise-federation posture check-count rule walks.
CERT_CHECK_DOC_FILES=(
    docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md
)

# Surfaces the asi-hard pinned-knob count rule walks (the rule's own list; the
# coverage note at its call site says what each one carries). Hoisted into a
# named array so the enrolled-input check below sees it (#5811).
# docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md is excluded while
# VOID or EXPIRED: check-cert-expiry holds its pre-marker region byte-identical
# (#6124, matching the PGVECTOR_DOC_FILES exclusion in 7ebcf8f02); the updated
# asi-hard knob count enters it only through re-certification.
ASI_HARD_DOC_FILES=(
    CLAUDE.md
    docs/reference/ARCHITECTURE_REFERENCE.md
    README.md
    SECURITY.md
    PERFORMANCE.md
    docs/deploy/README.md
    docs/deploy/asi-hard.env
    docs/deploy/enterprise-federation.env
    docs/enterprise-deployment.md
    src/security_profile.rs
    src/enterprise_federation_posture.rs
    scripts/check-bootstrap-cert-gate.sh
)
ASI_HARD_DOC_FILES_RAW=("${ASI_HARD_DOC_FILES[@]}")
_resolved_asi_docs=()
for _asi_p in "${ASI_HARD_DOC_FILES[@]}"; do
    if [[ "$_asi_p" == "s""rc/"* ]]; then
        _rc=0; _asi_r="$(resolve_src_file "$_asi_p")" || _rc=$?
        (( _rc == 2 )) && exit 1
        [[ "$_rc" -eq 0 ]] && _resolved_asi_docs+=("$_asi_r") || _resolved_asi_docs+=("$_asi_p")
    else
        _resolved_asi_docs+=("$_asi_p")
    fi
done
ASI_HARD_DOC_FILES=("${_resolved_asi_docs[@]}")

# Every hand-enrolled input must exist, be readable and hold text (#5702, #5811).
# Before #5702 a rule skipped an enrolled file that was not there, so a renamed,
# moved or deleted input shrank the closed world each rule claims to police and
# the gate still printed PASS. No rule skips an absent input any more: outside a
# self-test fixture every enrolled list (and the AGE comparator mirror) is checked
# here, and a missing, unreadable or whitespace-only input is refused by name. A
# deliberate removal is a one-line edit to the list it is enrolled in. An empty
# boot-banner scan set is refused here too (its pages come from a glob). A
# self-test fixture enrols a subset, so under AI_MEMORY_DOCS_GATE_ROOT the check
# runs only when AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1 (the #2444 precedent), and
# otherwise each list drops its absent entries before any rule reads it.
if [[ -z "${AI_MEMORY_DOCS_GATE_ROOT:-}" || "${AI_MEMORY_DOCS_GATE_REQUIRE_DOCS:-}" == 1 ]]; then
    for _ed in "${DOC_FILES[@]}" "${WIDENED_DOC_FILES[@]}" "${HOOK_EXTRA_DOC_FILES[@]}" \
               "${PGVECTOR_DOC_FILES[@]}" "${CERT_CHECK_DOC_FILES[@]}" "${ASI_HARD_DOC_FILES[@]}" \
               "$AGE_VERSION_RS"; do
        if [[ ! -f "$_ed" ]]; then
            _why=missing
        elif [[ ! -r "$_ed" ]]; then
            _why=unreadable
        elif ! grep -q '[^[:space:]]' "$_ed"; then
            _why=empty
        else
            continue
        fi
        printf 'FAIL: check-docs-vs-ssot: enrolled doc %s is %s — refusing to report PASS on a shrunken closed world (#5702, #5811 fail-closed)\n' \
            "$_ed" "$_why" >&2
        exit 1
    done
    if [[ ${#BANNER_DOC_FILES[@]} -eq 0 ]]; then
        printf 'FAIL: check-docs-vs-ssot: the boot-banner scan set resolved ZERO docs (docs/integrations/*.md outside DOC_FILES, docs/QUICKSTART.md) — the banner check would be a silent no-op (#5811 fail-closed)\n' >&2
        exit 1
    fi
else
    _kept=(); for _p in "${DOC_FILES[@]}"; do [[ -f "$_p" ]] && _kept+=("$_p"); done
    DOC_FILES=(${_kept[@]+"${_kept[@]}"})
    _kept=(); for _p in "${HOOK_DOC_FILES[@]}"; do [[ -f "$_p" ]] && _kept+=("$_p"); done
    HOOK_DOC_FILES=(${_kept[@]+"${_kept[@]}"})
    _kept=(); for _p in "${PGVECTOR_DOC_FILES[@]}"; do [[ -f "$_p" ]] && _kept+=("$_p"); done
    PGVECTOR_DOC_FILES=(${_kept[@]+"${_kept[@]}"})
    _kept=(); for _p in "${CERT_CHECK_DOC_FILES[@]}"; do [[ -f "$_p" ]] && _kept+=("$_p"); done
    CERT_CHECK_DOC_FILES=(${_kept[@]+"${_kept[@]}"})
    _kept=(); for _p in "${ASI_HARD_DOC_FILES[@]}"; do [[ -f "$_p" ]] && _kept+=("$_p"); done
    ASI_HARD_DOC_FILES=(${_kept[@]+"${_kept[@]}"})
fi

# CHANGELOG.md is intentionally excluded — every entry is a historical
# snapshot at landing time, so claims like "Both adapters now at
# CURRENT_SCHEMA_VERSION = 50" are CORRECT historical state, not drift.
# RFC files (docs/rfc/RFC-0001-*.md) similarly narrate past schema bumps.
# The heterogeneous-AI-NHI assessment reports are historical analysis
# artifacts.
#
# The three v0.7 migration guides — docs/MIGRATION_v0.7.md (the v20→v57
# ladder), docs/migration-v0.7.0-postgres.md (schema_version=57 end
# state), and docs/migration-v064-to-v070.md (schema_version=57 ladder
# complete) — are likewise excluded: each describes the v0.7 migration
# ENDING at schema 57, a TRUE historical end-state. Re-pointing them at
# the live CURRENT_SCHEMA_VERSION (61 at v0.8.0-dev) would falsify the
# v0.7 migration story, so they are frozen-doc snapshots like CHANGELOG.

# --------------------------------------------------------------------
# Rule executor
# --------------------------------------------------------------------

fail_count=0

emit_fail() {
    local rule="$1" file="$2" line="$3" claim="$4" canonical="$5" context="$6"
    printf 'FAIL: %s: %s:%s claims "%s" but canonical %s is %s\n' \
        "$rule" "$file" "$line" "$claim" "$rule" "$canonical" >&2
    if [[ -n "${context:-}" ]]; then
        printf '       context: %s\n' "$context" >&2
    fi
    fail_count=$((fail_count + 1))
}

# CURRENT_SCHEMA_VERSION rule (fail-closed; #3248 items 3-4, review rounds 2-3).
#
# THE CLAIM SUBJECT. A schema-ladder position is claimed wherever a doc names
# the ladder constant or the ladder table together with a number. The rule is
# therefore CLOSED-WORLD on the subject, not a list of recognised wordings:
# every enrolled line (DOC_FILES + HTML_DOC_FILES; html is tag-stripped and a
# card under a `PRIOR RELEASE` eyebrow is history) that mentions the identifier
# `CURRENT_SCHEMA_VERSION` or `schema_version` is checked, and every ladder
# number (two or three digits) within SUBJECT_WINDOW characters of it, before
# or after, is a claim that must equal the canonical constant. Typed constants
# (`: i64 =`), quotes, backticks, bold, `=`/`:` separators and the schema-init
# --json form are all just text between the identifier and the number. Round 2
# found five wordings the old pattern list let through; the precedent for
# replacing a recogniser with a closed-world check is ai-memory decision
# 19497ef6-14f9-4482-86f0-a8a92219c930 (copying a recorded precedent, so no
# crossroads vote).
#   * A value below 10 is not a ladder claim: the capabilities envelope
#     (`schema_version: 2|3`) and the config-file marker are different SSOTs
#     and the ladder has been above 10 for the whole documented life of the
#     product. This replaces the old whole-line pin-word skip, which a stale
#     claim could hide behind by saying "pinned" (#4724).
#   * The ONLY other exemption is the explicit history ledger
#     scripts/qc-allowlists/schema-claim-history.txt (tab-separated `file`,
#     `needle`, `#issue note`). A hit whose matched span (identifier, the gap
#     and the number) contains the needle is true history; the exemption is
#     per hit, so it never shields a real claim sharing the line. The FROM side
#     of a version transition (`CURRENT_SCHEMA_VERSION 71→72`) is history by
#     construction; its TO side is a claim like any other.
#     A malformed entry FAILS (a needle with no subject text beyond the value,
#     #5808, or with a character that does not read as written, #5809), a
#     STALE entry (it shields no hit) FAILS, an
#     entry that shields two or more hits FAILS naming each file:line, a hit
#     that two entries shield FAILS naming both (one entry, one hit; #5809),
#     a missing ledger FAILS, and a scan that reads zero files FAILS outside
#     --self-test.
# Ident-less phrasings (prose that says "schema" and a number without naming
# the identifier) cannot be swept closed-world, because the ladder history is
# narrated everywhere; they are covered by the explicit ANCHORS list in the
# engine below. That residual gap is stated, not hidden.
check_schema_version_rule() {
    local rule_name="CURRENT_SCHEMA_VERSION"
    local ledger="$REPO_ROOT/scripts/qc-allowlists/schema-claim-history.txt"
    if [[ ! -f "$ledger" ]]; then
        printf 'FAIL: check-docs-vs-ssot: missing %s — refusing to run the closed-world schema-claim sweep without its history ledger (#3248 fail-closed)\n' \
            "$ledger" >&2
        exit 1
    fi
    local scan_files=() f
    for f in "${DOC_FILES[@]}" "${HTML_DOC_FILES[@]:-}"; do
        [[ -n "$f" ]] && scan_files+=("$f")
    done
    if [[ ${#scan_files[@]} -eq 0 && -z "${AI_MEMORY_DOCS_GATE_ROOT:-}" ]]; then
        printf 'FAIL: check-docs-vs-ssot: the CURRENT_SCHEMA_VERSION sweep resolved ZERO files — refusing to report PASS (#2444 fail-closed)\n' >&2
        exit 2
    fi
    # Capture-then-check rather than `done < <(python3 …)`: under
    # `set -euo pipefail` a process-substitution's exit status is NOT
    # observed, so a crashing engine (a non-UTF-8 byte → the unguarded
    # `open()` raises UnicodeDecodeError) yielded an EMPTY row set and the
    # rule silently passed — the #2713 swallowed-error shape. The engine
    # reads its inputs from the environment through a QUOTED heredoc, so no
    # bash interpolation can reach the python source.
    local schema_rows
    schema_rows="$(
        GATE_SCHEMA_FILES="${scan_files[*]:-}" GATE_SCHEMA_LEDGER="$ledger" \
            GATE_SCHEMA_CANON="$CANONICAL_SCHEMA_VERSION" python3 -I - <<'SCHEMAPY'
import html as htmlmod
import os
import re
import unicodedata

# Characters either side of the identifier in which a number still belongs to
# the claim (the longest real wording, the schema.html version row, is ~35).
SUBJECT_WINDOW = 60
IDENT = r'\b(?:CURRENT_SCHEMA_VERSION|schema_version)\b'
# A ladder number: two or three digits, not part of a path, a line ref, an
# issue ref, a version triple or a longer number. A leading `v` is skipped.
NUM = r'(?<![\w.:#/-])v?([0-9]{2,3})(?![\w:/]|\.[0-9]|[0-9])'
# An issue ref (`#2555`) or a release triple (`v1.0.0`) between the identifier
# and its value is one gap token, never a value.
GAP = r'(?:#[0-9]+|[0-9]+(?:\.[0-9]+){2}|[^0-9\n]){0,%d}?' % SUBJECT_WINDOW
SWEEP = [re.compile(IDENT + GAP + NUM), re.compile(NUM + GAP + IDENT)]
# The identifier glued to its value by `:`/`=` (compact json `"schema_version":99`).
ADJ_SEP = r'["\x60\'*]*[ \t]*[:=][ \t]*["\x60\'*]*'
SWEEP.append(re.compile(IDENT + ADJ_SEP + r'v?([0-9]{2,3})(?![\w:/]|\.[0-9]|[0-9])'))
# A transition (`CURRENT_SCHEMA_VERSION 71→72`): the FROM side is history, the
# TO side is a claim (a stale `98 → 99` is stale); true past bumps are ledgered.
SWEEP.append(re.compile(IDENT + GAP + r'v?[0-9]{2,3}[ \t]*(?:→|->)[ \t]*' + NUM))
# `CURRENT_SCHEMA_VERSION: i64 = 90` -> the width suffix is not a claim.
TYPED = re.compile(r'(?<=[A-Za-z_]): *[iu](?:16|32|64|size)\b')

# Explicit ident-less anchors (the residual, stated in the header). \x60 is
# the backtick, spelled as an escape so the source stays readable in a heredoc.
ANCHORS = [
    re.compile(r'Current schema = v([0-9]+)'),
    re.compile(r'schema \*\*v([0-9]+)\*\* sqlite'),
    re.compile(r'logical schema \*\*v([0-9]+)\*\*'),
    # release-notes.md table row: | Schema | **v86** (CURRENT_SCHEMA_VERSION ...
    re.compile(r'\| *Schema *\| *\*\*v([0-9]+)\*\* *\(\x60CURRENT_SCHEMA_VERSION'),
    # ROADMAP plain-prose current-state phrasing (#2282); scoped to the exact
    # phrase because a bare schema-N pattern false-positives on history.
    re.compile(r'the current (?:v[0-9]+\.[0-9]+\.[0-9]+ )?substrate has advanced to schema \**([0-9]+)'),
    # Ident-less table row: | Schema version | v99 |
    re.compile(r'\| *Schema version *\| *\**v?([0-9]{2,3})\** *\|'),
    # at-a-glance schema card (applied to the tag-stripped line).
    re.compile(r'\bSchema v([0-9]+) \(was v'),
    re.compile(r'\bv([0-9]+) current \(v[0-9]+–v[0-9]+ add'),  # #4845 second wording on the same card
    # compliance index tagline: re-stamped to v1.0.0 (schema v100)
    re.compile(r'\bre-stamped to v[0-9.]+ \(schema v([0-9]+)\)'),
    # ROADMAP header parenthetical: (schema v100 on `release/v1.0.0` ...
    re.compile(r'\(schema v([0-9]+) on \x60release/v1\.0\.0\x60'),
    # at-a-glance stat tile: <span class="stat-num">v100</span> Schema version (v1.0.0)
    re.compile(r'\bv([0-9]+) Schema version \(v[0-9.]+\)'),
    # index.html upgrade paragraph: "steps up to v100 on the first ..." and
    # "a v0.8.x DB steps v70 -> v100" (tag-stripped, entity-decoded).
    re.compile(r'\bv([0-9]+) on the first ai-memory serve after the upgrade'),
    re.compile(r'\bsteps\s+v[0-9]+\s*(?:→|->)\s*v([0-9]+)'),
    # CONFIG_SCHEMA postgres row: | ai-memory postgres schema | **v93** |
    re.compile(r'ai-memory postgres schema *\| *\*\*v([0-9]+)\*\*'),
    # schema.html phrasings.
    re.compile(r'\bCurrent version: ([0-9]+) at v[0-9]'),
    re.compile(r'\bCurrently ([0-9]+) \(v[0-9]+\.[0-9]+\.[0-9]+\)'),
    re.compile(r'\bSchema version \([^)]*\) v([0-9]+) Constant'),
    re.compile(r'\bSchema version: v([0-9]+) at v[0-9]'),
    re.compile(r'\bversion = ([0-9]+) \(v[0-9]+\.[0-9]+\.[0-9]+\)'),
]
# The html pill chip (`<span class="pill">v98 schema</span>`) is matched on the
# RAW line: scoped to the chip so ladder prose never matches.
PILL = re.compile(r'class="pill"[^>]*>\s*v([0-9]+)\s+schema\s*<')

TAG = re.compile(r'<[^>]+>')
WS = re.compile(r'\s+')
# Markdown emphasis and code-span markers (\x60 is the backtick). An underscore is
# a marker only at a word edge: between alphanumerics it is part of an identifier
# (CURRENT_SCHEMA_VERSION, v4_0) and the folded view must not rewrite it (#5338).
MARKS = re.compile(r'[*\x60]+|(?<![A-Za-z0-9])_+|_+(?![A-Za-z0-9])')
PRIOR = re.compile(r'PRIOR RELEASE', re.IGNORECASE)
# A block that ends a claim's paragraph. Not `br` (a break inside the paragraph)
# and not `td`/`th` (a subject cell and its value cell are one row's claim; #5195).
BLOCK_TAG = re.compile(r'</?(?:p|div|li|ul|ol|tr|table|h[1-6]|section)\b', re.IGNORECASE)
# Two adjacent block elements are two claims (#5199): the previous raw line ends
# with a closing block tag, or this raw line opens with a block tag.
BLOCK_END = re.compile(r'</(?:p|div|li|ul|ol|tr|table|h[1-6]|section)\s*>\s*$', re.IGNORECASE)
BLOCK_OPEN = re.compile(r'\s*</?(?:p|div|li|ul|ol|tr|table|h[1-6]|section)\b', re.IGNORECASE)
# A value block: an html line whose whole text is one ladder number
# (`<div class="value">52</div>`). It has no subject of its own, so the #5199
# reset does not apply to it: it is read as the value of the block before it,
# a label/value card's two lines (#5700). Fail-closed: a list item that is only
# a number after an identifier item is read the same way.
BARE = re.compile(r'v?[0-9]{2,3}')


def plain(s):
    return WS.sub(' ', htmlmod.unescape(TAG.sub(' ', s))).strip()


DIGITS = re.compile(r'[0-9]+')


def occ(prefix):
    # Which number of its line a hit's value is (#5809): the count of digit runs
    # before it, read with whitespace, markers and width suffixes folded out.
    # Every view of a line (raw, marker-folded, anchor, wrapped-line join, the html
    # pill read with its entities decoded once) gives the same count for the same
    # number, so one number seen in several views is one hit, and two copies of a
    # phrase on one line are two. Tags are not folded (#5947): every view carries
    # the same tag text (html views read the line after plain() strips real tags),
    # and a copy inside markup (a tag attribute, escaped markup) is still a number
    # of its line, so the copy after it counts as a second hit.
    return len(DIGITS.findall(TYPED.sub('', MARKS.sub('', WS.sub(' ', prefix)))))


def raw_cut(raw, upre):
    # The raw prefix that decodes to upre (#5809). The pill is matched on the
    # decoded line, but its count must read the raw prefix as the sweep reads the
    # line (tags out, then entities decoded once): a second decode would turn an
    # escaped entity (&amp;#49;) into a digit the sweep never sees, or an escaped
    # &amp;#1234; into a letter where the sweep sees a digit run. upre ends just
    # before the pill's value, after a whole decoded character, so a raw prefix
    # that decodes to it exists; were none found, the decoded text is read.
    for j in range(len(upre), len(raw) + 1):
        if htmlmod.unescape(raw[:j]) == upre:
            return raw[:j]
    return upre


def shields(nd, val, span, src):
    # Does ledger needle nd exempt the hit (val, span)? src is None for a hit
    # matched in a raw view, else the unfolded text of the marker-folded view it
    # was matched in. A raw hit is shielded by the needle as written or whitespace
    # folded (#5334); a folded hit only by the marker-folded needle (#5335), and
    # only when the whitespace-folded needle occurs in src, so a bold needle never
    # shields a plain claim elsewhere in its file (#5699). The shielding form must
    # also name the hit's value as a whole number.
    ws = WS.sub(' ', nd)
    if src is None:
        forms = (nd, ws)
    elif ws in src:
        forms = (MARKS.sub('', ws),)
    else:
        return False
    num = re.compile(r'(?<![0-9])' + re.escape(val) + r'(?![0-9])')
    return any(f in span and num.search(f) for f in forms)


canon = os.environ['GATE_SCHEMA_CANON']
# A version TRANSITION (`CURRENT_SCHEMA_VERSION 71→72`) narrates a past bump:
# the number before the arrow is history by construction, never a claim of the
# current position.
ARROW = re.compile(r'\s*(?:→|->)')

rows = []
# ---- the history ledger -------------------------------------------------


def readable(ch):
    # A character a reviewer reads as written (#5809): printable ASCII, or a
    # non-ASCII letter, punctuation mark or symbol.
    return ' ' <= ch <= '~' or (ord(ch) > 0x7f and unicodedata.category(ch)[0] in 'LPS')


def spell(text):
    # Every other character is spelled as \uXXXX (tabs kept) in a refusal, so the
    # log shows what the ledger line really holds and never carries a control
    # or format character itself (#5809).
    return ''.join(ch if ch == '\t' or readable(ch) else '\\u%04x' % ord(ch) for ch in text)


ledger = {}
for n, raw in enumerate(open(os.environ['GATE_SCHEMA_LEDGER'], encoding='utf-8').read().splitlines(), 1):
    if not raw.strip() or raw.lstrip().startswith('#'):
        continue
    parts = raw.split('\t')
    if len(parts) != 3 or not parts[0].strip() or not parts[1].strip() \
            or not re.search(r'#[0-9]+', parts[2]):
        rows.append(('LEDGER_BAD', 'schema-claim-history.txt', n, '-', spell(raw.strip())[:160]))
        continue
    if parts[1] in ledger.get(parts[0].strip(), {}):
        rows.append(('LEDGER_BAD', 'schema-claim-history.txt', n, '-', 'duplicate entry: ' + spell(raw.strip())[:140]))
        continue
    # A needle must name the ladder number it exempts. One with no ASCII digit
    # (markers, whitespace, format characters, punctuation or words only) names
    # none: an all-marker needle folds to '', sat inside every span of its file
    # and could never go stale. Folding never adds a digit, so the raw needle is
    # tested (#5699).
    if not re.search(r'[0-9]', parts[1]):
        rows.append(('LEDGER_BAD', 'schema-claim-history.txt', n, '-',
                     'vacuous needle, names no ladder number (#5699): ' + spell(raw.strip())[:120]))
        continue
    # A needle must also carry subject text beyond the value (#5808). A needle that
    # is the bare value sits inside every span that claims that value, so one row
    # shielded every stale claim of it in its file. The rule is positive: in both
    # forms shields() can match (whitespace folded, and also marker folded) the
    # needle must hold a word token, a maximal run of ASCII letters, digits and
    # underscores, that has three or more letters and no digit. Anything else
    # (v52, 52a, two letters, two numbers, markers or padding around the value)
    # is refused by name.
    if not all(any(len(re.findall(r'[A-Za-z]', t)) >= 3 and not re.search(r'[0-9]', t)
                   for t in re.findall(r'[A-Za-z0-9_]+', v))
               for v in (WS.sub(' ', parts[1]), MARKS.sub('', WS.sub(' ', parts[1])))):
        rows.append(('LEDGER_BAD', 'schema-claim-history.txt', n, '-',
                     'needle carries no subject text beyond the value (#5808): ' + spell(raw.strip())[:120]))
        continue
    # A needle must read as written (#5809). The rule is positive: every character
    # is printable ASCII, or a non-ASCII letter, punctuation or symbol (the real
    # entries use an em dash and an arrow). A format character (ZWSP, a BOM), a
    # control, a combining mark, a non-ASCII space or a non-ASCII digit can glue a
    # word to the value, or change the value, without showing it, so a reviewer
    # reads a needle that is not the one shields() matches. It is refused by name.
    bad = [ch for ch in parts[1] if not readable(ch)]
    if bad:
        rows.append(('LEDGER_BAD', 'schema-claim-history.txt', n, '-',
                     'needle carries a character that does not read as written (U+%04X %s, #5809): %s'
                     % (ord(bad[0]), unicodedata.category(bad[0]), spell(raw.strip())[:120])))
        continue
    ledger.setdefault(parts[0].strip(), {})[parts[1]] = [n, set()]

files = os.environ.get('GATE_SCHEMA_FILES', '').split()
owners = {}  # (path, line, occ) -> (value, ledger lines of the rows that shield it)
for path in files:
    is_html = path.endswith('.html')
    lines = open(path, encoding='utf-8').read().splitlines()
    entries = ledger.get(path, {})
    for ln, raw in enumerate(lines, 1):
        line = plain(raw) if is_html else raw
        if is_html:
            # Release-card guard (mirrors html_window_historical in the
            # numeric scanner): a card under `PRIOR RELEASE` is history.
            window = ' '.join(plain(w) for w in lines[max(0, ln - 4):ln])
            if PRIOR.search(window):
                continue
        probe = TYPED.sub('', line)
        hits = []  # (value, matched span, unfolded source of a marker-folded view, occ)
        for rx in SWEEP:
            for m in rx.finditer(probe):
                if ARROW.match(probe, m.end(1)):
                    continue
                hits.append((m.group(1), m.group(0), None, occ(probe[:m.start(1)])))
        # A claim wrapped across two source lines: the subject ends the previous
        # line, the value opens this one. Only values on THIS line count.
        if ln > 1:
            # The nearest previous line with text: an html line that is only a
            # tag (`<strong>`) is empty once plain()ed and must not break the join.
            # At most 3 such lines are skipped, and only in html: a blank
            # markdown line is a paragraph break (#4511-R6 pins both).
            back = ln - 2
            prev = plain(lines[back]) if is_html else lines[back]
            # A block-boundary line (`</div>`, `<p>`, `<li>`) ends the claim's
            # paragraph: the walk stops there (#5154).
            while is_html and not prev and back > 0 and ln - 2 - back < 3 \
                    and not BLOCK_TAG.search(lines[back]):
                back -= 1
                prev = plain(lines[back])
            # Whitespace at the wrap point is not part of the claim: markdown
            # hard-break spaces, list-continuation indents and tabs are folded.
            body = WS.sub(' ', probe).strip()
            # The anchor form below joins across the #5199 reset: its subject words
            # (a v0.8.x DB steps / v40 -> v52) name the claim on their own, so a
            # transition split over two blocks is still one claim (#5700).
            aprev = WS.sub(' ', TYPED.sub('', prev)).strip()
            if is_html and (BLOCK_END.search(lines[back]) or BLOCK_OPEN.match(raw)) \
                    and not BARE.fullmatch(body):
                prev = ''
            prev = WS.sub(' ', TYPED.sub('', prev)).strip()
            # Identifier form (#4850, window per #5080): the last identifier on
            # the previous line stands alone and the SUBJECT_WINDOW is counted
            # from the START of this line, so the previous line's tail (a
            # trailing word or two, never more than one window) does not eat
            # the window of the value it introduces.
            idents = list(re.finditer(IDENT, prev))
            # A tail that already carries a number is a claim of its own (flagged
            # on that line), not a subject waiting for a value.
            # An issue ref (#2555) or a release triple (v1.0.0) in the tail is a
            # GAP token, not a value, so only a ladder NUM disqualifies the tail.
            if idents and len(prev) - idents[-1].end() <= SUBJECT_WINDOW \
                    and not re.search(NUM, prev[idents[-1].end():]):
                stub = idents[-1].group(0) + ' '
                for m in SWEEP[0].finditer(stub + body):
                    if m.start() == 0 and m.start(1) >= len(stub) \
                            and not ARROW.match(stub + body, m.end(1)):
                        hits.append((m.group(1), m.group(0), None, occ(body[:m.start(1) - len(stub)])))
            # Anchor form (#5026): an anchor whose subject words end the previous
            # line and whose value opens this one (docs/index.html "a v0.8.x DB
            # steps" / "v70 -> v100"). The match must start on the previous line
            # and its value on this one; same-line matches are counted below.
            joined = aprev + ' ' + body
            for rx in ANCHORS:
                for m in rx.finditer(joined):
                    if m.start() < len(aprev) < m.start(1):
                        hits.append((m.group(1), m.group(0), None, occ(body[:m.start(1) - len(aprev) - 1])))
            # Markdown only: the same join with the emphasis / code-span markers
            # folded out of both lines, so a bold or code-span transition wrapped
            # across the line break is seen too (#5340). The marker fold reaches one
            # line back, like the join itself.
            if not is_html:
                fprev = MARKS.sub('', prev)
                fbody = MARKS.sub('', body)
                fjoined = fprev + ' ' + fbody
                for rx in ANCHORS:
                    for m in rx.finditer(fjoined):
                        if m.start() < len(fprev) < m.start(1):
                            hits.append((m.group(1), m.group(0), joined, occ(fbody[:m.start(1) - len(fprev) - 1])))
        # Every anchor spells a gap as one space, so match it against the
        # whitespace-folded line (html is already folded by plain(); #5200).
        aline = WS.sub(' ', line)
        # A markdown claim wrapped in emphasis or a code span (`steps **v40 -> v52**`)
        # is also matched with those markers folded out (#5261); html lost its
        # tags in plain(). The raw view stays, so anchors that spell markers still match.
        # Same-line view; the wrapped-across-a-line view is the markdown fold in the
        # join block above (#5340).
        # Bounds pinned by the self-test (#5337): html literal markers (a backtick span
        # typed into html text) are NOT folded, and the html join reset above is html-only.
        views = [(aline, None)] if is_html else [(aline, None), (MARKS.sub('', aline), aline)]
        for rx in ANCHORS:
            for view, src in views:
                hits.extend((m.group(1), m.group(0), src, occ(view[:m.start(1)])) for m in rx.finditer(view))
        if is_html:
            uraw = htmlmod.unescape(raw)
            hits.extend((m.group(1), m.group(0), None, occ(plain(raw_cut(raw, uraw[:m.start(1)]))))
                        for m in PILL.finditer(uraw))
        seen = set()
        for val, span, src, k in hits:
            if val == canon or val in seen:
                continue
            # A ledger row exempts a hit only when its needle sits inside the
            # hit's matched span, so a history phrase never shields a real claim
            # that shares its line (schema.html carries both on one line). A row
            # exempts exactly one hit (#5809): a hit is one number of one line (occ),
            # however many views see it; a row that shields two or more hits, on one
            # line or on several, FAILS and names each, and so does a hit that two
            # rows shield. A needle with a doubled space or a marker still sits
            # inside the folded span it exempts (#5334, #5335); shields() bounds the
            # fold (#5699).
            hit_entry = [st for nd, st in entries.items() if shields(nd, val, span, src)]
            if hit_entry:
                for st in hit_entry:
                    st[1].add((ln, k))
                    owners.setdefault((path, ln, k), (val, set()))[1].add(st[0])
                continue
            seen.add(val)
            rows.append(('CLAIM', path, ln, val, line.strip()[:160]))

for (path, ln, k), (val, ns) in sorted(owners.items()):
    if len(ns) > 1:
        rows.append(('LEDGER_SHARED', path, ln, val, ' and '.join(str(x) for x in sorted(ns))))
for path, entries in ledger.items():
    for needle, (n, used) in entries.items():
        if not used:
            rows.append(('LEDGER_STALE', path, n, '-', needle[:160]))
        elif len(used) > 1:
            rows.append(('LEDGER_MULTI', path, n, len(used), '"%s" at %s' % (
                needle[:120], ', '.join('%s:%d' % (path, x) for x, _ in sorted(used)))))
for r in rows:
    print('\t'.join(str(c) for c in r))
SCHEMAPY
    )" || {
        printf 'FAIL: check-docs-vs-ssot: CURRENT_SCHEMA_VERSION analysis engine errored (python exited non-zero) — refusing to report PASS (#2713 fail-closed)\n' >&2
        exit 2
    }
    local kind file ln val context
    while IFS=$'\t' read -r kind file ln val context; do
        [[ -z "$kind" ]] && continue
        case "$kind" in
            CLAIM)
                if [[ "$val" != "$CANONICAL_SCHEMA_VERSION" ]]; then
                    emit_fail "$rule_name" "$file" "$ln" "$val" "$CANONICAL_SCHEMA_VERSION" "$context"
                fi
                ;;
            LEDGER_BAD)
                printf 'FAIL: schema-claim-history ledger: malformed entry at line %s "%s" (expected: <file><TAB><needle><TAB>#<issue> <note>)\n' "$ln" "$context" >&2
                fail_count=$((fail_count + 1))
                ;;
            LEDGER_STALE)
                printf 'FAIL: schema-claim-history ledger: STALE entry at line %s (%s no longer carries "%s") — delete it\n' "$ln" "$file" "$context" >&2
                fail_count=$((fail_count + 1))
                ;;
            LEDGER_MULTI)
                printf 'FAIL: schema-claim-history ledger: entry at line %s shields %s hits, exactly one is allowed (#5809): %s — reword all but one occurrence in the doc and give each its own entry\n' "$ln" "$val" "$context" >&2
                fail_count=$((fail_count + 1))
                ;;
            LEDGER_SHARED)
                printf 'FAIL: schema-claim-history ledger: the hit "%s" at %s:%s is shielded by the entries at lines %s, exactly one is allowed (#5809) — delete or narrow the extra entry\n' "$val" "$file" "$ln" "$context" >&2
                fail_count=$((fail_count + 1))
                ;;
            *)
                printf 'FAIL: check-docs-vs-ssot: CURRENT_SCHEMA_VERSION engine emitted an unknown row kind "%s" — refusing to report PASS (#5809 fail-closed)\n' "$kind" >&2
                fail_count=$((fail_count + 1))
                ;;
        esac
    done <<< "$schema_rows"
}

# Generic narrative-count rule.
# $1 = rule name, $2 = canonical value, $3 = regex pattern (must contain
# one capture group `([0-9]+)`), $4..N = doc files (defaults to DOC_FILES)
check_narrative_count_rule() {
    local rule_name="$1" canonical="$2" pattern="$3"
    shift 3
    local files=("${DOC_FILES[@]}")
    if [[ $# -gt 0 ]]; then
        files=("$@")
    fi
    # ONE python per RULE, not per FILE (#2977). The scan sets grew from a
    # handful of curated .md files to ~90 (the widened html surface), and a
    # per-file spawn made the gate's cost linear in interpreter startups
    # rather than in work. Batching is also why the fail-closed contract is
    # stated per-RULE below: a crash anywhere in the batch refuses the
    # whole rule, which is strictly safer than refusing one file.
    #
    # Capture-then-check, never `done < <(python3 …)`: a process
    # substitution's exit status is unobserved under `set -euo pipefail`,
    # so a crashing engine (a non-UTF-8 byte reaching an unguarded
    # `open()`) silently yields no rows and the rule PASSES — the #2713
    # fail-open shape.
    local narrative_rows
    narrative_rows="$(
        GATE_NC_FILES="${files[*]}" \
        GATE_NC_PATTERN="$pattern" \
        GATE_NC_RELEASE="$CANONICAL_RELEASE_VERSION" \
        python3 -I - <<'NCPY'
import html as htmlmod
import os
import re

pat = re.compile(os.environ["GATE_NC_PATTERN"])
release = os.environ["GATE_NC_RELEASE"]

if os.environ.get("AI_MEMORY_DOCS_GATE_SELFTEST_FAULT"):
    raise RuntimeError("check-docs-vs-ssot self-test: injected analysis-engine fault (#2713)")

# HISTORICAL GUARD -- 3x7 lane-3, 2026-08-09. Mirrors is_historical in
# the #2492 generalised scanner below. Principle: a TRUE statement about
# a PAST release must never be re-pointed at the canonical, or the gate
# destroys the record it exists to protect. This legacy per-rule function
# never had the guard -- harmless only while every rule regex was narrow
# enough to miss history by accident. Generalising the HookEvent anchors
# made that accident stop holding: the README prior-release paragraph and
# the ROADMAP frozen v0.7.1 baseline both legitimately say 25.
PARA_LEAD = re.compile(r"^\s*\*\*v([0-9]+\.[0-9]+\.[0-9]+)")
# MARKDOWN-ONLY (#3113). A leading `#` is a HEADING in .md/.html prose, but
# it is the COMMENT marker in .sh / .env / .toml / .yml. Held in the shared
# `HIST` ladder this anchor silently swallowed EVERY comment line of a
# non-markdown scan file, so a rule that listed such a file covered nothing
# in it and still reported PASS -- the fail-open shape this gate exists to
# refuse. Harmless until now only because every previous scan set was
# .md/.html; the asi-hard pinned-knob rule below is the first to walk a
# shell script and an env template. Rust is unaffected either way (`#[...]`
# / `#![...]` attributes are not `#` + space, and `//! # Heading` starts
# with `//!`), but it is scoped by the same test rather than by luck.
MD_HEADING = re.compile(r"^\s*#{1,6}\s")
HIST = [
    re.compile(r"\b[Aa]t the v[0-9]+\.[0-9]+\.[0-9]+ release\b"),
    re.compile(r"\brelease, surface was\b"),
    re.compile(r"\bv[0-9]+ added\b"),
    re.compile(r"\bwas [0-9]+ at v[0-9]"),
    re.compile(r"\bShip state at v[0-9]+\.[0-9]+"),
    re.compile(r"\bFrozen v[0-9]+\.[0-9]+[^ ]* baseline\b"),
]

# HTML HISTORICAL GUARD (#2977). Two things differ on the rendered .html
# surface and BOTH are load-bearing:
#   1. MARKUP SPLITS THE SENTENCE. `schema <strong>vNN</strong> added ...`
#      never matches the bare `vNN added` ladder guard, so a TRUE
#      historical ladder mention would be reported as drift. The guard is
#      therefore evaluated over a TAG-STRIPPED, entity-decoded,
#      WHITESPACE-COLLAPSED view (collapsing matters: a tag replaced by a
#      space leaves two spaces, which the single-space guard still misses
#      — a guard that looks present and does nothing).
#   2. THE RELEASE ATTRIBUTION LIVES IN A SIBLING ELEMENT. A markdown
#      release-narrative paragraph opens with its own
#      `**vX.Y.Z ... prior release.**` lead; an html release CARD puts
#      `PRIOR RELEASE` and `What's New in v0.7.0` in the two divs ABOVE
#      the card body carrying the numbers. So the two card markers are
#      evaluated over a SMALL PRECEDING WINDOW — the same shape
#      scripts/check-doc-symbol-anchors.py uses for its hard-wrapped
#      absent-path disclaimers. Three lines: enough for eyebrow + title,
#      too short to reach into an unrelated block.
TAG = re.compile(r"<[^>]+>")
WS = re.compile(r"\s+")
HTML_WINDOW = 3
HTML_HIST_PRIOR = re.compile(r"PRIOR RELEASE", re.IGNORECASE)
HTML_HIST_WHATSNEW = re.compile(
    r"What.s New in v([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)


def plain(s):
    return WS.sub(" ", htmlmod.unescape(TAG.sub(" ", s))).strip()


def is_historical(line, markdownish=True):
    m = PARA_LEAD.match(line)
    if m and m.group(1) != release:
        return True
    if markdownish and MD_HEADING.search(line):
        return True
    return any(p.search(line) for p in HIST)


def html_window_historical(window):
    joined = " ".join(plain(w) for w in window)
    if HTML_HIST_PRIOR.search(joined):
        return True
    return any(m.group(1) != release
               for m in HTML_HIST_WHATSNEW.finditer(joined))


for f in os.environ["GATE_NC_FILES"].split():
    is_html = f.endswith(".html")
    markdownish = f.endswith((".md", ".html"))
    lines = open(f, encoding="utf-8").read().splitlines()
    for ln, line in enumerate(lines, 1):
        if is_html:
            if is_historical(plain(line), markdownish):
                continue
            if html_window_historical(lines[max(0, ln - 1 - HTML_WINDOW):ln]):
                continue
        elif is_historical(line, markdownish):
            continue
        for m in pat.finditer(line):
            # Alternation groups: take the FIRST non-None capture
            val = next((g for g in m.groups() if g is not None), "")
            if not val:
                continue
            ctx = line.strip()[:160].replace("\t", " ")
            print(f"{f}\t{ln}\t{val}\t{ctx}")
NCPY
    )" || {
        printf 'FAIL: check-docs-vs-ssot: %s analysis engine errored (python exited non-zero) — refusing to report PASS (#2713 fail-closed)\n' "$rule_name" >&2
        exit 2
    }
    local f ln val context
    while IFS=$'\t' read -r f ln val context; do
        [[ -z "$val" ]] && continue
        if [[ "$val" != "$canonical" ]]; then
            emit_fail "$rule_name" "$f" "$ln" "$val" "$canonical" "$context"
        fi
    done <<< "$narrative_rows"
}

# pgvector certified-patch rule.
# The certified pgvector PATCH is pinned ONCE, in the docker-1461 lane's
# `DOCKER_1461_PGVECTOR_APT_VERSION` default (reduced x.y.z) — the SAME
# SSOT default tests/provisioning_pgvector_pin_parity.rs reads. Every
# current-cert doc citation must agree; this rule HARD-BLOCKS any doc that
# cites a pgvector version != the SSOT patch.
#
# THREE anchor forms (mirroring the #2492 noun-phrase discipline):
#   A. SSOT table cell:  `pgvector | **X.Y.Z**` / `pgvector (server extension) | **X.Y.Z**`
#   B. prose:            `pgvector X.Y.Z` / `pgvector **X.Y.Z**` / `pgvector \x60X.Y.Z\x60`
#   C. apt pin literal:  `PGVECTOR_APT_VERSION=X.Y.Z-`
# The two-part Rust binding-crate figure (`pgvector = "0.4"`, `pgvector
# (Rust binding crate) | **0.4**`) is NEVER matched: every anchor requires
# a full THREE-component x.y.z.
#
# ALTERNATE-STACK GUARD (load-bearing). Three of these current-cert docs
# legitimately name the DISJOINT alternate/campaign matrix — the
# `infra/lan-parity-test` PG 16 + AGE 1.6.0 + pgvector 0.8.2 combination
# and the 2-node DO campaign's PG 16 / AGE 1.6.0 / pgvector 0.8.4 — as
# EXPLICITLY-LABELLED non-certified evidence. A line asserting a pgvector
# figure alongside the alternate PG16/AGE1.6 stack, or self-labelled
# `alternate matrix` / `second tested combination`, is definitionally not
# the certified pin, so it is skipped. The certified pin is PG 19.0 / AGE
# 1.7.0, so these markers never appear on a genuine certified line — the
# guard's only failure mode is a rare false-NEGATIVE, never a false drift
# report. (The register's F9 findings-row form `pgvector0.8.5` — no space,
# slash-joined — matches no anchor at all and needs no guard.)
check_pgvector_version_rule() {
    local rule_name="PGVECTOR_APT_VERSION (certified pgvector patch)"
    local canonical="$CANONICAL_PGVECTOR_PATCH"
    for f in "${PGVECTOR_DOC_FILES[@]}"; do
        # Empty canonical + a doc to validate = the SSOT file was
        # unreadable. FAIL CLOSED (#2713 discipline) rather than flag
        # every citation as drift OR silently pass.
        if [[ -z "$canonical" ]]; then
            printf 'FAIL: %s: could not resolve the pgvector SSOT patch from deploy/docker-1461/provision/lib.sh (DOCKER_1461_PGVECTOR_APT_VERSION) — refusing to validate %s (#2713 fail-closed)\n' \
                "$rule_name" "$f" >&2
            fail_count=$((fail_count + 1))
            continue
        fi
        # Capture-then-check (never `done < <(python3 …)`): a
        # process-substitution's exit status is unobserved under
        # `set -euo pipefail`, so a crashing engine would silently pass.
        local pgv_rows
        pgv_rows="$(
            python3 -I -c "
import re
pats = [
    re.compile(r'pgvector[^|]*\|[ ]*\*\*([0-9]+\.[0-9]+\.[0-9]+)\*\*'),
    re.compile(r'pgvector[ ]+(?:\*\*|\x60)?([0-9]+\.[0-9]+\.[0-9]+)'),
    re.compile(r'PGVECTOR_APT_VERSION=([0-9]+\.[0-9]+\.[0-9]+)-'),
]
# Standard historical guard (paragraph-lead attributed to a non-current
# release; headings; unconditional past-tense) — mirrors is_historical in
# the generalised scanner. Single-quoted regexes only (this python is
# embedded in a double-quoted shell string).
_release = '''$CANONICAL_RELEASE_VERSION'''
_PARA_LEAD = re.compile(r'^\s*\*\*v([0-9]+\.[0-9]+\.[0-9]+)')
_HIST = [
    re.compile(r'^\s*#{1,6}\s'),
    re.compile(r'\b[Aa]t the v[0-9]+\.[0-9]+\.[0-9]+ release\b'),
    re.compile(r'\brelease, surface was\b'),
]
# ALTERNATE / campaign-stack markers (see the function header): a pgvector
# figure sharing a line with the disjoint PG16/AGE1.6 stack, or a
# self-labelled alternate/second matrix, is NOT the certified pin.
_ALT = [
    re.compile(r'AGE 1\.6\.0'),
    re.compile(r'PostgreSQL 16\b'),
    re.compile(r'\bPG 16\b'),
    re.compile(r'alternate matrix'),
    re.compile(r'second tested combination'),
]
def _skip(line):
    m = _PARA_LEAD.match(line)
    if m and m.group(1) != _release:
        return True
    if any(p.search(line) for p in _HIST):
        return True
    return any(p.search(line) for p in _ALT)
for ln, line in enumerate(open('$f', encoding='utf-8').read().splitlines(), 1):
    if _skip(line):
        continue
    for p in pats:
        for m in p.finditer(line):
            ctx = line.strip()[:160].replace('\t', ' ')
            print(f'{ln}\t{m.group(1)}\t{ctx}')
"
        )" || {
            printf 'FAIL: check-docs-vs-ssot: pgvector-patch analysis engine errored on %s (python exited non-zero) — refusing to report PASS (#2713 fail-closed)\n' "$f" >&2
            exit 2
        }
        while IFS=$'\t' read -r ln val context; do
            [[ -z "$val" ]] && continue
            if [[ "$val" != "$canonical" ]]; then
                emit_fail "$rule_name" "$f" "$ln" "$val" "$canonical" "$context"
            fi
        done <<< "$pgv_rows"
    done
}

# Sitewide HTML CHROME version-stamp rule (#2977).
#
# THE DEFECT. The v1.0.0 doc-drift campaign found the published site's
# chrome carrying `v0.9.0` across 38 pages while every gate stayed green.
# Chrome is the highest-leverage claim on the whole site — it is the
# version an operator reads on EVERY page — and it was the one claim
# nothing checked.
#
# THE ANCHOR is CHROME, not prose. Two shapes, both of which are
# per-page furniture rather than narrative:
#   * the footer stamp, scoped to the text INSIDE a `<footer>` element:
#     `ai-memory v1.0.0 · Apache 2.0 · …`, `© 2026 AlphaOne LLC.
#     Licensed Apache-2.0. ai-memory v1.0.0 — …`
#   * the hero/nav release badge: `<span class="badge">v1.0.0 · …`
# Scoping to the chrome is what keeps the rule off legitimate prose. A
# page may say "v0.9.0 shipped the attestation default" in its body all
# day; that is history, and the rule never reads it.
#
# PUBLISHED-INSTALL REFERENCES ARE SKIPPED, deliberately and by name. The
# v1.0.0 TAG-CUT IS OPERATOR-GATED (CLAUDE.md §release gate), so the last
# PUBLISHED artefact is still v0.9.0 and an install/download line that
# says so is CORRECT — flagging it would push a doc author to publish an
# install command for a tag that does not exist, which is worse than the
# drift the rule is here to catch. Footer scoping already excludes almost
# all of these; the keyword skip below is the belt for the rare footer
# that carries a download link.
#
# Frozen pages never reach this rule: they are filtered out of
# HTML_DOC_FILES by HTML_FROZEN_EXEMPT at the top of this script, which is
# exactly why a `whats-new-v0.8.0` page may keep stamping v0.8.0.
# #3756 — bind the Rust AGE-version pins to their SSOTs. Fails CLOSED when
# the mirror exists but a SSOT is unreadable. An absent mirror is refused
# by name at the enrolled-input check (#5811); the skip below is reached
# only in a self-test fixture that does not enrol it. A mismatch names both
# values.
check_age_version_consts_rule() {
    local rule_name="AGE_VERSION_* (comparator pins mirror the SSOT)"
    [[ -f "$AGE_VERSION_RS" ]] || return 0
    local rs_canonical rs_floor
    rs_canonical="$(grep -oE 'pub const AGE_VERSION_CANONICAL: &str = "[0-9]+\.[0-9]+\.[0-9]+"' "$AGE_VERSION_RS" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
    rs_floor="$(grep -oE 'pub const AGE_VERSION_FLOOR: &str = "[0-9]+\.[0-9]+\.[0-9]+"' "$AGE_VERSION_RS" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
    if [[ -z "$rs_canonical" || -z "$rs_floor" ]]; then
        printf 'FAIL: %s: could not read AGE_VERSION_CANONICAL / AGE_VERSION_FLOOR from %s (#2713 fail-closed)\n' "$rule_name" "$AGE_VERSION_RS" >&2
        fail_count=$((fail_count + 1))
        return 0
    fi
    if [[ -z "$CANONICAL_AGE_VERSION" ]]; then
        printf 'FAIL: %s: could not resolve EXPECTED_AGE_VERSION from deploy/docker-1461/provision/lib.sh — refusing to validate %s (#2713 fail-closed)\n' "$rule_name" "$AGE_VERSION_RS" >&2
        fail_count=$((fail_count + 1))
        return 0
    fi
    if [[ -z "$CANONICAL_AGE_FLOOR" ]]; then
        printf 'FAIL: %s: could not resolve the alternate-matrix AGE from infra/lan-parity-test/Dockerfile.pg-age-vector — refusing to validate %s (#2713 fail-closed)\n' "$rule_name" "$AGE_VERSION_RS" >&2
        fail_count=$((fail_count + 1))
        return 0
    fi
    if [[ "$rs_canonical" != "$CANONICAL_AGE_VERSION" ]]; then
        printf 'FAIL: %s: %s: AGE_VERSION_CANONICAL = %s but deploy/docker-1461/provision/lib.sh EXPECTED_AGE_VERSION = %s\n' "$rule_name" "$AGE_VERSION_RS" "$rs_canonical" "$CANONICAL_AGE_VERSION" >&2
        fail_count=$((fail_count + 1))
    fi
    if [[ "$rs_floor" != "$CANONICAL_AGE_FLOOR" ]]; then
        printf 'FAIL: %s: %s: AGE_VERSION_FLOOR = %s but infra/lan-parity-test/Dockerfile.pg-age-vector pins AGE %s\n' "$rule_name" "$AGE_VERSION_RS" "$rs_floor" "$CANONICAL_AGE_FLOOR" >&2
        fail_count=$((fail_count + 1))
    fi
}

check_html_version_stamp_rule() {
    local rule_name="HTML_CHROME_VERSION_STAMP"
    local canonical="$CANONICAL_RELEASE_VERSION"
    if [[ -z "$canonical" ]]; then
        printf 'FAIL: %s: could not resolve the release version from Cargo.toml — refusing to validate (#2713 fail-closed)\n' \
            "$rule_name" >&2
        fail_count=$((fail_count + 1))
        return
    fi
    # ONE python for the whole scan set (the check_narrative_count_rule
    # batching rationale): 53 interpreter startups to read 53 footers is
    # cost with no work in it.
    local rows
    rows="$(
        GATE_STAMP_FILES="${HTML_DOC_FILES[*]:-}" python3 -I - <<'PY'
import os
import re

if os.environ.get("AI_MEMORY_DOCS_GATE_SELFTEST_FAULT"):
    raise RuntimeError("check-docs-vs-ssot self-test: injected analysis-engine fault (#2713)")

FOOTER_OPEN = re.compile(r"<footer\b", re.IGNORECASE)
FOOTER_CLOSE = re.compile(r"</footer\s*>", re.IGNORECASE)
# `ai-memory v1.0.0` / `ai-memory&trade; v1.0.0` / `ai-memory™ v1.0.0`
FOOTER_STAMP = re.compile(
    r"ai-memory(?:&trade;|&#8482;|™)?\s+v([0-9]+\.[0-9]+\.[0-9]+)")
# The hero/nav release badge: `<span class="badge">v1.0.0 &middot; …`
BADGE_STAMP = re.compile(
    r'class="badge"[^>]*>\s*v([0-9]+\.[0-9]+\.[0-9]+)')
# Published-install / download references legitimately trail the last
# PUBLISHED tag while the tag-cut is operator-gated.
INSTALL_REF = re.compile(
    r"install|download|releases/download|/tag/|git\s+checkout|"
    r"cargo\s+add|crates\.io|homebrew|brew\s|docker\s+pull|"
    r"npm\s+i(?:nstall)?\b|pip\s+install|ghcr\.io|apt-get",
    re.IGNORECASE,
)

for path in os.environ.get("GATE_STAMP_FILES", "").split():
    lines = open(path, encoding="utf-8").read().splitlines()
    depth = 0
    for ln, line in enumerate(lines, 1):
        opens = len(FOOTER_OPEN.findall(line))
        closes = len(FOOTER_CLOSE.findall(line))
        in_footer = depth > 0 or opens > 0
        depth += opens - closes
        if depth < 0:
            depth = 0
        if INSTALL_REF.search(line):
            continue
        hits = []
        if in_footer:
            hits += [("footer", m) for m in FOOTER_STAMP.finditer(line)]
        hits += [("badge", m) for m in BADGE_STAMP.finditer(line)]
        for kind, m in hits:
            ctx = line.strip()[:160].replace("\t", " ")
            print(f"{path}\t{ln}\t{m.group(1)}\t{kind}\t{ctx}")
PY
    )" || {
        printf 'FAIL: check-docs-vs-ssot: html chrome version-stamp engine errored (python exited non-zero) — refusing to report PASS (#2713 fail-closed)\n' >&2
        exit 2
    }
    local f ln val kind context
    while IFS=$'\t' read -r f ln val kind context; do
        [[ -z "$val" ]] && continue
        if [[ "$val" != "$canonical" ]]; then
            emit_fail "$rule_name ($kind)" "$f" "$ln" "v$val" "v$canonical" "$context"
        fi
    done <<< "$rows"
}

# Env-var census rule (#836 3B / 2026-06-09 GA drive). Every
# AI_MEMORY_* env var READ by production code must appear somewhere in
# docs/reference/ARCHITECTURE_REFERENCE.md (the env-var table moved there from
# CLAUDE.md in #4507; it is the operator-facing contract; 13
# missing rows were found by hand on 2026-06-09 — this makes the class
# mechanical). Intentionally one-directional — extra rows in
# docs/reference/ARCHITECTURE_REFERENCE.md
# for removed vars are caught by the symbol census, and vars only set
# (not read) by code are not operator knobs.
#
# WIDENED (#2830, 2026-08-09 lane-1 config sweep). The rule censused
# 102 of the 155 env vars production code actually reads, in three
# independent ways, and the seven knobs that were missing from the table
# had ALL slipped through one of them:
#
#   1. The const shape required the name to START with `ENV_`. The tree
#      uses TWO conventions — `ENV_FOO` and the `FOO_ENV` suffix — and
#      the suffix style is the majority style for the security /
#      federation knobs (`REQUIRE_WRITE_SIG_ENV`, `STORE_URL_ENV`,
#      `WITNESS_KEY_DIR_ENV`, …). 68 declarations were invisible.
#   2. Clap-bound flags (`#[arg(long, env = "AI_MEMORY_PROFILE")]`) were
#      not a recognised read shape at all.
#   3. The production boundary the comment CLAIMED ("skip *test* files
#      and lines below the first `mod tests {`") was never implemented —
#      the greps walked whole files. It is implemented for real below,
#      because widening 1+2 without it would newly red the gate on the
#      `#[cfg(test)]`-gated `AI_MEMORY_TEST_*` fixtures.
#
# The boundary skips a `#[cfg(test)]`-gated item by BRACE DEPTH (so a
# gated `fn` mid-file resumes production scanning after its body) rather
# than skipping to EOF, which would have dropped 40+ real production
# declarations. The filename filter matches `tests.rs` / `*_test.rs` /
# `*_tests.rs` / `test_*.rs` and deliberately NOT the looser `*test*.rs`
# the sibling gates use: that glob excludes `peer_attestation.rs` and
# `attest.rs` ("at-TEST-ation"), which declare live security knobs.
# Known residual: a const whose `= "AI_MEMORY_…"` wraps to a second line
# is still unseen (one var today, itself already documented).
check_env_var_census_rule() {
    local rule_name="ENV_VAR_CENSUS" var
    local code_vars
    # `|| true` guards against `set -e`/`pipefail`: when the scanned tree
    # has ZERO matches (e.g. the --self-test fixture's tiny src/ tree),
    # every grep stage in the pipe exits 1 (no-match), which under
    # pipefail propagates as the assignment's exit status and silently
    # aborts the whole gate before any later rule runs. Zero matches is a
    # legitimate (if rare) state, not a script error.
    _census_production_lines() {
        local -a _roots=()
        [[ -d "$REPO_ROOT/src" ]] && _roots+=("$REPO_ROOT/src")
        if [[ -d "$REPO_ROOT/crates" ]]; then
            local _m
            while IFS= read -r -d '' _m; do
                # `ai-memory-test-support` is a test-only internal crate
                # (`publish = false`, compiled only under `cfg(test)` or
                # `feature = "test-support"`), never shipped in production.
                [[ "$(basename "$_m")" == "ai-memory-test-support" ]] && continue
                [[ -d "${_m}/src" ]] && _roots+=("${_m}/src")
            done < <(find "$REPO_ROOT/crates" -mindepth 1 -maxdepth 1 -print0)
        fi
        (( ${#_roots[@]} == 0 )) && return 0
        find "${_roots[@]}" -type f -name '*.rs' \
            ! -name 'tests.rs' ! -name '*_test.rs' ! -name '*_tests.rs' \
            ! -name 'test_*.rs' ! -path '*/tests/*' -print0 2>/dev/null \
        | xargs -0 -r awk '
            FNR==1 { skip=0; depth=0; armed=0 }
            !skip && /^[[:space:]]*#\[cfg\(test\)\]/ { skip=1; armed=0; depth=0; next }
            skip {
                n=gsub(/\{/,"{"); m=gsub(/\}/,"}")
                depth += n - m
                if (n > 0) armed=1
                if (armed && depth <= 0) { skip=0; next }
                if (!armed && /;[[:space:]]*$/) { skip=0 }
                next
            }
            { print }' 2>/dev/null
    }
    code_vars=$( { _census_production_lines | grep -oE 'env::var(_os)?\("AI_MEMORY_[A-Z0-9_]+"'; \
        _census_production_lines | grep -oE 'const [A-Z][A-Z0-9_]*: *&str *= *"AI_MEMORY_[A-Z0-9_]+"'; \
        _census_production_lines | grep -oE 'env *= *"AI_MEMORY_[A-Z0-9_]+"'; } \
        | grep -oE 'AI_MEMORY_[A-Z0-9_]+' | LC_ALL=C sort -u) || true
    # Zero vars is legitimate only in a self-test fixture that enrols no src tree;
    # outside one (or under AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1) it means the census
    # read nothing, so it is refused by name rather than passed (#5811).
    if [[ -z "$code_vars" ]] && [[ -z "${AI_MEMORY_DOCS_GATE_ROOT:-}" || "${AI_MEMORY_DOCS_GATE_REQUIRE_DOCS:-}" == 1 ]]; then
        printf 'FAIL: %s: resolved ZERO AI_MEMORY_* env vars from the production src/ tree — the census would be a silent no-op (#5811 fail-closed)\n' "$rule_name" >&2
        exit 1
    fi
    for var in $code_vars; do
        # Word-boundaried: a bare `grep -q` lets a LONGER var's mention
        # satisfy a shorter one (`AI_MEMORY_STORE_URL` would be answered
        # by `AI_MEMORY_STORE_URL_FILE_ALLOW_LAX_PERMS`).
        if ! grep -qE "${var}([^A-Z0-9_]|\$)" "$REPO_ROOT/docs/reference/ARCHITECTURE_REFERENCE.md"; then
            printf 'FAIL: %s: src reads %s but docs/reference/ARCHITECTURE_REFERENCE.md never mentions it (env-var table drift)\n' \
                "$rule_name" "$var" >&2
            fail_count=$((fail_count + 1))
        fi
    done
}

# --------------------------------------------------------------------
# #2492 — GENERALISED NUMERIC-CLAIM SCANNER + CURRENT-RELEASE ATTRIBUTION
# --------------------------------------------------------------------
#
# THE DEFECT THIS CLOSES. The 3x7 claims audit
# (docs/audit/3x7-claims-register-2026-08-01.md 3.3.1) found README.md
# carrying FIVE stale SSOT values — 94→92/93 routes, 88→78 schema,
# 30→28 Memory fields, 103→101 tools, 91/89→89/87 CLI subcommands —
# WITH THIS GATE GREEN. README is, and was, in DOC_FILES, so the gap
# was never the file walk: it was the PATTERN SET. Every rule above is
# a hand-written regex pinned to one exact phrasing
# (`\*\*N production \`\.route\(\.\.\.\)\` registrations\*\*`), and a
# document that says the same thing in the seventh way nobody enumerated
# is invisible. A gate that greens a page carrying five stale SSOT
# values is the #2444 "reports success while doing nothing" shape.
#
# THE METHOD, chosen so it does not rot the way the hand-written set
# did: for each SSOT const, match a small set of NOUN-PHRASE ANCHORS
# (`HTTP route registrations`, `unique URL paths`, `unique paths`,
# `MCP tools`, `-entry surface`, `CLI subcommands`, `-field \`Memory\``,
# `schema **v`) and extract ANY adjacent integer in bold / code / plain
# form. A new phrasing of an EXISTING claim is caught by the anchor;
# only a genuinely new NOUN gets past, and that is a much rarer event
# than a re-worded sentence.
#
# THE HISTORICAL GUARD IS LOAD-BEARING and must not be weakened. The
# register notes the drift direction is "consistently toward MORE
# CLAIMED ENFORCEMENT THAN EXISTS" — but README ALSO carries legitimate
# release-narrative paragraphs (`**v0.8.0 (…) — prior release.** … At
# the v0.8.0 release, surface was: schema **v70**, **100** MCP tools …,
# **91** HTTP route registrations …, a **27-field** `Memory`.`) whose
# numbers are TRUE STATEMENTS ABOUT A PAST RELEASE. Re-pointing them at
# the live canonical would FALSIFY the release history — the same
# reasoning that keeps CHANGELOG.md, the RFC files, and the three
# frozen v0.7 migration guides out of DOC_FILES entirely. So a line
# that OPENS a release-narrative paragraph (`^**v<semver>`) attributed
# to a NON-current release, or that says `At the v<x> release` /
# `release, surface was`, is skipped by the numeric rules.
#
# That guard would be a hole on its own — a stale paragraph could keep
# calling itself "current release" forever and buy silence for every
# number in it. RULE N1 closes it: a paragraph labelled `— current
# release` MUST attribute the Cargo.toml version. That is the mechanism
# that catches README's `**v0.9.0 — current release.** … schema **v78**,
# **101** MCP tools …, **92** HTTP route registrations …, **89** CLI
# subcommands … (**87** in the default build), a **28-field** `Memory`` —
# the exact paragraph carrying four of the register's five shapes. Once
# it is honestly relabelled `prior release` (or replaced by a v1.0.0
# paragraph) the numbers are either history (skipped) or current
# (checked). It is the same discipline as the #12 doc-drift
# release-version-attribution rule above, applied to the paragraph lead
# instead of the tool-count sentence.
check_generalised_numeric_claims() {
    local out
    if ! out="$(
        GATE_DOC_FILES="${DOC_FILES[*]}" \
        GATE_HTML_FILES="${HTML_DOC_FILES[*]:-}" \
        GATE_BANNER_FILES="${BANNER_DOC_FILES[*]:-}" \
        C_ROUTES="$CANONICAL_ROUTES_COUNT" \
        C_PATHS="$CANONICAL_UNIQUE_PATHS_COUNT" \
        C_SCHEMA="$CANONICAL_SCHEMA_VERSION" \
        C_FIELDS="$CANONICAL_MEMORY_FIELDS" \
        C_FULL_TOOLS="$CANONICAL_FULL_TOOL_COUNT" \
        C_CLI_SAL="$CANONICAL_CLI_SAL" \
        C_CLI_DEFAULT="$CANONICAL_CLI_DEFAULT" \
        C_RELEASE="$CANONICAL_RELEASE_VERSION" \
        python3 -I - <<'PY'
import html as htmlmod
import os
import re

docs = os.environ["GATE_DOC_FILES"].split()
# #2977 — the operator-facing docs/**/*.html surface, resolved by the
# enroll-by-default glob + frozen-exemption list at the top of this
# script. Scanned by the SAME rule table as the .md set (see the markup
# dialect note below) but under an html-aware historical guard.
html_docs = os.environ.get("GATE_HTML_FILES", "").split()
release = os.environ["C_RELEASE"]

# Self-test fault-injection (#2713): when this env var is set the analysis
# engine raises, so the gate's own --self-test can prove the gate FAILS
# CLOSED (exits non-zero, prints no PASS) on an engine error instead of
# swallowing it into an empty violation set. Never set in production / CI.
if os.environ.get("AI_MEMORY_DOCS_GATE_SELFTEST_FAULT"):
    raise RuntimeError("check-docs-vs-ssot self-test: injected analysis-engine fault (#2713)")

canon = {
    "EXPECTED_PRODUCTION_ROUTES_COUNT": os.environ["C_ROUTES"],
    "EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT": os.environ["C_PATHS"],
    "CURRENT_SCHEMA_VERSION": os.environ["C_SCHEMA"],
    "Memory::FIELD_COUNT": os.environ["C_FIELDS"],
    "Profile::full().expected_tool_count()": os.environ["C_FULL_TOOLS"],
    "EXPECTED_CLI_SUBCOMMANDS_SAL": os.environ["C_CLI_SAL"],
    "EXPECTED_CLI_SUBCOMMANDS_DEFAULT": os.environ["C_CLI_DEFAULT"],
}

# MARKUP DIALECT (#2977). ONE anchor grammar, two dialects. The rendered
# .html pages restate the same noun-phrase anchors as the .md sources, but
# with `<strong>`/`<code>` where markdown writes `**`/`` ` ``, and with
# `&nbsp;` where markdown writes a space. Writing a SECOND html rule table
# would give two definitions that can silently disagree (the standing
# CLAUDE.md objection: "two definitions that can disagree teach reviewers
# to ignore both"), so the delimiters below simply admit BOTH spellings and
# the SAME table serves both file types. A .md file never contains
# `<strong>` and a .html file never contains `**`, so neither dialect
# widens the other's match set.
#
# Each alternative inside MK is NON-EMPTY on purpose: a `*`-quantified
# alternative nested inside a `+`-quantified group is the classic
# catastrophic-backtracking shape.
MK = r"(?:</?(?:strong|b|code|em|i)>|\*\*|`)"
# SP1 keeps the "at least one separator" requirement the markdown `[ ]+`
# positions carried; SP0 replaces the `[ ]*(?:\*\*)?[ ]*` runs.
SP0 = r"(?:[ ]|&nbsp;|" + MK + r")*"
SP1 = r"(?:[ ]|&nbsp;|" + MK + r")+"
BOLD_OPEN = r"(?:\*\*|<strong>|<b>)"
BOLD_CLOSE = r"(?:\*\*|</strong>|</b>)"
CODE_OPEN = r"(?:`|<code>)"
CODE_CLOSE = r"(?:`|</code>)"
# `**92**` / `92` / `` `92` `` / `<strong>92</strong>` / `<code>92</code>`
NUM = (r"(?:" + BOLD_OPEN + r"|" + CODE_OPEN + r")?([0-9]+)"
       r"(?:" + BOLD_CLOSE + r"|" + CODE_CLOSE + r")?")

RULES = [
    ("EXPECTED_PRODUCTION_ROUTES_COUNT", [
        NUM + SP0 + r"(?:production" + SP1 + r")?(?:HTTP|REST)" + SP1 + r"routes?" + SP1 + r"registrations",
        NUM + SP0 + r"(?:production" + SP1 + r")?HTTP" + SP1 + r"routes\b",
        NUM + SP0 + r"production" + SP1 + CODE_OPEN + r"\.route\(\.\.\.\)" + CODE_CLOSE + SP1 + r"registrations",
        NUM + SP0 + r"route" + SP1 + r"registrations",
    ]),
    ("EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT", [
        NUM + SP0 + r"unique" + SP1 + r"(?:URL" + SP1 + r")?paths",
    ]),
    # BOLD-ONLY, deliberately. A bare `schema v52` is the ladder-history
    # phrasing the pre-existing CURRENT_SCHEMA_VERSION rule above already
    # refuses to touch ("v52 added X", RFC back-references, the three
    # frozen v0.7 migration guides); a bare-word anchor here would
    # red-line ~30 lines of legitimate history across ROADMAP, the
    # PORTABILITY spec, and the compliance inventory. `schema **vNN**`
    # is the SURFACE-SUMMARY phrasing — the register's own stale shape.
    # CODE-span is deliberately NOT admitted here either: the html twin of
    # a bare `schema v52` is `schema <code>v52</code>`, which is exactly
    # the pinned-artefact / ladder-history spelling the bold-only rule
    # exists to spare (docs/reference-architecture/index.html pins the
    # do-1461 golden fleet at `schema <code>v78</code>`).
    ("CURRENT_SCHEMA_VERSION", [
        r"schema" + SP1 + BOLD_OPEN + r"v([0-9]+)" + BOLD_CLOSE,
    ]),
    ("Memory::FIELD_COUNT", [
        NUM + r"-field" + SP0 + r"(?:" + CODE_OPEN + r"Memory" + CODE_CLOSE + r"|struct)",
    ]),
    # `--profile full`-anchored, deliberately. A bare `N MCP tools`
    # matches the per-release capability ladder ("5 MCP tools", "4 MCP
    # tools") and per-family subset counts, none of which are claims
    # about the full-profile total.
    ("Profile::full().expected_tool_count()", [
        NUM + SP0 + r"MCP" + SP1 + r"tools" + SP1 + r"at" + SP1 + CODE_OPEN + r"--profile" + SP1 + r"full" + CODE_CLOSE,
        NUM + r"-entry" + SP1 + r"surface",
        NUM + SP0 + r"advertised" + SP1 + r"entries" + SP1 + r"at" + SP1 + CODE_OPEN + r"--profile" + SP1 + r"full" + CODE_CLOSE,
    ]),
    ("EXPECTED_CLI_SUBCOMMANDS_SAL", [
        NUM + SP0 + r"(?:CLI" + SP1 + r"|top-level" + SP1 + r")?subcommands" + SP1 + r"under" + SP1 + CODE_OPEN + r"--features" + SP1 + r"sal",
        r"yields" + SP1 + BOLD_OPEN + r"([0-9]+)" + BOLD_CLOSE + SP1 + r"by" + SP1 + r"unlocking",
    ]),
    ("EXPECTED_CLI_SUBCOMMANDS_DEFAULT", [
        NUM + SP0 + r"(?:CLI" + SP1 + r"|top-level" + SP1 + r")?subcommands" + SP1 + r"in" + SP1 + r"the" + SP1 + r"default" + SP1 + r"build",
        NUM + SP0 + r"in" + SP1 + r"the" + SP1 + r"default" + SP1 + r"build",
    ]),
]
RULES = [(k, [re.compile(p) for p in ps]) for k, ps in RULES]

# `— current release` paragraph lead. RULE N1.
CURRENT_RELEASE = re.compile(
    r"\*\*v([0-9]+\.[0-9]+\.[0-9]+)[^*\n]{0,120}?[-—]{1,2}[ ]*current release"
)
# Release-narrative paragraph lead: `**v0.8.0 (`x`) — prior release.**`
PARA_LEAD = re.compile(r"^\s*\*\*v([0-9]+\.[0-9]+\.[0-9]+)")
# Unconditionally past-tense phrasings.
# The version atom takes 3 OR 4 numeric parts: a 4-part patch release
# (`v0.6.3.1`) is a real release and a real past-tense record (#3248 F6).
PAST_TENSE = [
    re.compile(r"\bAt the v[0-9]+(?:\.[0-9]+){2,3} release\b"),
    re.compile(r"\brelease, surface was\b"),
    re.compile(r"\bat the v[0-9]+(?:\.[0-9]+){2,3} release\b"),
]
# Pre-existing historical-claim exclusions, preserved verbatim in intent
# from the CURRENT_SCHEMA_VERSION rule above: `v52 added X`,
# changelog-style headers, RFC back-references.
# The markdown-heading guard is a NAMED constant, not list element 0, so a
# reorder of the lists below cannot silently swap which guard the boot-banner
# check drops (#3248 F7).
MD_HEADING_GUARD = re.compile(r"^\s*#{1,6}\s")
NON_HEADING_HISTORICAL = [
    re.compile(r"\bv[0-9]+ added\b"),
    re.compile(r"\bwas [0-9]+ at v[0-9]"),
    re.compile(r"\bwas (?:four|five|six|seven|eight|nine|ten) at v[0-9]"),
    # ROADMAP 11.3.1 self-declares its frozen baselines and even
    # self-corrects inline ("the current substrate has advanced to
    # schema 88, 103 MCP tools"). Re-pointing those numbers at the
    # canonical would DESTROY the historical record they exist to keep.
    re.compile(r"\bShip state at v[0-9]+\.[0-9]+"),
    re.compile(r"\bFrozen v[0-9]+\.[0-9]+[^ ]* baseline\b"),
]
HISTORICAL = [MD_HEADING_GUARD, *NON_HEADING_HISTORICAL]


def is_historical(line, heading=True):
    # heading=False drops ONLY the markdown-heading guard (see the boot-banner
    # note below); every other guard still applies.
    m = PARA_LEAD.match(line)
    if m and m.group(1) != release:
        return True
    if any(p.search(line) for p in PAST_TENSE):
        return True
    guards = HISTORICAL if heading else NON_HEADING_HISTORICAL
    return any(p.search(line) for p in guards)


# ---- HTML HISTORICAL GUARD (#2977) ----------------------------------
# The markdown guards above are line-scoped because a markdown
# release-narrative paragraph IS one line, opening with its own
# `**v0.8.0 … prior release.**` lead. The rendered .html surface breaks
# that assumption in two independent ways, and BOTH would turn TRUE
# history into reported drift:
#
#   1. MARKUP SPLITS THE SENTENCE. `schema <strong>v67</strong> added the
#      target_agent_id_idx column` never matches the bare `vNN added`
#      ladder guard, because the tags sit between the two words. The guard
#      is therefore evaluated over a TAG-STRIPPED, entity-decoded view of
#      the line. (This is not hypothetical: it is the single hit the
#      widened scan produced on the tree at 57b7fe35.)
#
#   2. THE RELEASE ATTRIBUTION LIVES IN A SIBLING ELEMENT. An HTML release
#      CARD puts `▸ PRIOR RELEASE` and `What's New in v0.7.0` in the two
#      divs ABOVE the card body that carries the numbers, so nothing on
#      the number-bearing line says which release it describes. The two
#      card markers are therefore evaluated over a SMALL PRECEDING WINDOW
#      — the same shape scripts/check-doc-symbol-anchors.py uses for its
#      hard-wrapped absent-path disclaimers. THREE lines: enough for
#      eyebrow + title, too short to reach into an unrelated block.
#
# `What's New in vX.Y.Z` is historical only when X.Y.Z is NOT the current
# release, so a card describing the CURRENT release keeps being checked.
TAG = re.compile(r"<[^>]+>")
WS = re.compile(r"\s+")
HTML_WINDOW = 3
HTML_HIST_PRIOR = re.compile(r"PRIOR RELEASE", re.IGNORECASE)
HTML_HIST_WHATSNEW = re.compile(
    r"What.s New in v([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)


def plain(s):
    # Whitespace is COLLAPSED, not merely substituted: replacing a tag
    # with a space leaves `v67  added` (two spaces), which the ladder
    # guard's single-space `\bv[0-9]+ added\b` would still miss — the
    # guard would look present and do nothing.
    return WS.sub(" ", htmlmod.unescape(TAG.sub(" ", s))).strip()


def html_window_historical(window):
    joined = " ".join(plain(w) for w in window)
    if HTML_HIST_PRIOR.search(joined):
        return True
    return any(m.group(1) != release
               for m in HTML_HIST_WHATSNEW.finditer(joined))


# BOOT-BANNER SAMPLE OUTPUT (#3248 item 4). The integration docs show the
# `ai-memory boot` status block as a `#`-prefixed transcript, e.g.
# `#   db: ~/.claude/ai-memory.db (schema=v90, 161 memories)`. The shared
# markdown-heading guard treats that `#` as a heading and skips the line (and
# after tag-stripping so does an html `<pre># db: ...` line), so a stale
# `schema=vNN` went unpoliced. The `schema=vNN` spelling is a present-tense
# statement about what the current binary prints, so it is matched with every
# historical guard EXCEPT the heading one.
#   * Spacing, case, a code-span around the number and emphasis / escape
#     markup are tolerated (`schema = V90`, `SCHEMA=v90`, `schema=`v90``,
#     `schema\=v90`, `schema=**v90**`; see MD_MARKUP); the `v` stays MANDATORY
#     because `schema_version = 2` (a config-file marker, a different SSOT)
#     would otherwise be flagged 17 times.
#   * The `=` form IS used in dated records (docs/releases/v0.6.3.1.md,
#     docs/audit/e2e-smoke-report-v0631-issue-487.md,
#     docs/reviews/v1.0.0-3x7-GROK-4.5-DOGFOOD-FULL-SPECTRUM.md), which carry
#     TRUE history. They are safe ONLY because they are not enrolled; in an
#     enrolled file a banner under a past release must say so on its own line
#     (`At the vX.Y.Z[.W] release ...` or a `**vX.Y.Z` lead) to be spared.
#   * Beyond DOC_FILES/HTML_DOC_FILES, the check also walks the pages that
#     render the banner (GATE_BANNER_FILES, resolved at the top of the
#     script), so a stale sample there cannot ship green.
BOOT_BANNER_SCHEMA = re.compile(r"(?i)\bschema\s*=\s*v([0-9]+)\b(?!\.[0-9])")
# Markdown markup that renders away (#4723): a backslash escape before
# punctuation, emphasis (`*`, `_`) and code-span backticks of any width. The
# matcher runs on the markup-stripped copy so `schema\=v90`, `schema=**v90**`,
# `schema=_v90_` and a double-backtick span all read as the `schema=v90` they
# render to. The original line stays the reported context.
MD_MARKUP = re.compile(r"\\(?=[^\w\s])|[*_\x60]")
banner_docs = os.environ.get("GATE_BANNER_FILES", "").split()


def banner_scan(f, ln, text, hist_window):
    if hist_window or is_historical(text, heading=False):
        return
    ctx = text.strip()[:160].replace("\t", " ")
    for hit in BOOT_BANNER_SCHEMA.finditer(MD_MARKUP.sub("", text)):
        if hit.group(1) != canon["CURRENT_SCHEMA_VERSION"]:
            print(
                "CURRENT_SCHEMA_VERSION\t"
                f"{f}\t{ln}\t{hit.group(1)}\t"
                f"{canon['CURRENT_SCHEMA_VERSION']}\t{ctx}"
            )


def scan_banner_only(f):
    text = open(f, encoding="utf-8").read()
    for ln, line in enumerate(text.splitlines(), 1):
        banner_scan(f, ln, line, False)


def scan(f, is_html):
    text = open(f, encoding="utf-8").read()
    lines = text.splitlines()
    for ln, line in enumerate(lines, 1):
        ctx = line.strip()[:160].replace("\t", " ")
        if is_html:
            pl = plain(line)
            window_hist = html_window_historical(
                lines[max(0, ln - 1 - HTML_WINDOW):ln])
            # The banner is checked BEFORE the numeric guards below: the
            # heading guard would swallow a `<pre># db: ...` transcript line.
            banner_scan(f, ln, pl, window_hist)
            if is_historical(pl) or window_hist:
                continue
        else:
            # RULE N1 is a MARKDOWN paragraph-lead rule; the html surface
            # has no `**vX — current release.**` shape. Its html analogue
            # is the footer/nav chrome stamp, policed by its own rule.
            m = CURRENT_RELEASE.search(line)
            if m and m.group(1) != release:
                print(
                    "CURRENT_RELEASE_ATTRIBUTION\t"
                    f"{f}\t{ln}\tv{m.group(1)}\tv{release}\t{ctx}"
                )
            banner_scan(f, ln, line, False)
            if is_historical(line):
                continue
        for key, pats in RULES:
            for pat in pats:
                for hit in pat.finditer(line):
                    val = hit.group(1)
                    if val != canon[key]:
                        print(f"{key}\t{f}\t{ln}\t{val}\t{canon[key]}\t{ctx}")


for f in docs:
    scan(f, False)
for f in html_docs:
    scan(f, True)
for f in banner_docs:
    scan_banner_only(f)
PY
    )"; then
        # FAIL CLOSED (#2713): the numeric-claim analysis engine exited
        # non-zero (an uncaught exception — a UnicodeDecodeError on one
        # non-UTF-8 byte in a scanned doc, or the injected self-test
        # fault). The pre-fix `|| true` swallowed that into an empty
        # violation set and printed a FALSE "PASS" (the count in the pass
        # banner comes from a bash-side scan, attesting to work never run).
        printf 'FAIL: check-docs-vs-ssot: numeric-claim analysis engine errored (python exited non-zero) — refusing to report PASS (#2713 fail-closed)\n' >&2
        exit 2
    fi

    # ---- PENDING-FIX ledger -------------------------------------------
    # Format, one per line: `<doc-file> <RULE_KEY> <claimed-value> #<issue>`
    # A MALFORMED entry HARD-FAILS (the ledger cannot rot into prose).
    # A STALE entry — one that suppresses nothing — is a loud NOTICE and
    # NOT a failure, exactly as `dual-trigger-cancel-allow.txt` handles
    # `token-budget.yml`: a stale entry can only suppress a failure that
    # no longer happens, and failing on it would red whichever PR lost
    # the race to the document-correction lane that removed the claim.
    # Five sibling lanes are correcting these documents concurrently; a
    # stale-fails ledger would guarantee exactly that collision.
    # The key is `<file> <rule> <value>` and NOT a line number precisely
    # so a lane's reflow does not silently re-open a suppression.
    local ledger="$REPO_ROOT/scripts/qc-allowlists/doc-numeric-claims-pending.txt"
    local ledger_keys="" ledger_used="" bad_entry=0
    if [[ -f "$ledger" ]]; then
        while IFS= read -r raw; do
            local entry="${raw%%#*}"
            entry="$(printf '%s' "$entry" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
            [[ -z "$entry" ]] && continue
            # shellcheck disable=SC2086
            set -- $entry
            if [[ $# -ne 3 ]] || ! [[ "$3" =~ ^v?[0-9][0-9.]*$ ]] || ! grep -qE '#[0-9]+' <<<"$raw"; then
                printf 'FAIL: doc-numeric-claims ledger: malformed entry "%s"\n' "$raw" >&2
                printf '       expected: <doc-file> <RULE_KEY> <claimed-value> #<issue>\n' >&2
                bad_entry=1
                continue
            fi
            ledger_keys="${ledger_keys}${1}|${2}|${3}"$'\n'
        done < "$ledger"
    fi
    if [[ "$bad_entry" -ne 0 ]]; then
        fail_count=$((fail_count + 1))
    fi

    if [[ -n "$out" ]]; then
        while IFS=$'\t' read -r rule f ln val expect ctx; do
            [[ -z "${rule:-}" ]] && continue
            local key="${f}|${rule}|${val}"
            if [[ -n "$ledger_keys" ]] && grep -Fxq "$key" <<<"$ledger_keys"; then
                ledger_used="${ledger_used}${key}"$'\n'
                continue
            fi
            emit_fail "$rule" "$f" "$ln" "$val" "$expect" "$ctx"
        done <<<"$out"
    fi

    if [[ -n "$ledger_keys" ]]; then
        local k
        while IFS= read -r k; do
            [[ -z "$k" ]] && continue
            if ! grep -Fxq "$k" <<<"$ledger_used"; then
                printf 'NOTICE: doc-numeric-claims ledger entry is STALE (suppresses nothing) — delete it: %s\n' \
                    "$(tr '|' ' ' <<<"$k")" >&2
            fi
        done < <(LC_ALL=C sort -u <<<"$ledger_keys")
    fi
}

# READ_PATH_SIDE_EFFECTS (#3566) - the recall purity kill-test
# (tests/recall_purity_p01.rs) cites the doc section that declares the
# read-path side-effect set in its assertion message. The citation must
# resolve: the cited heading must exist in the cited doc, and the section
# body must name every member of the declared set, so the test message
# cannot point at a heading that was renamed or emptied. Only the --self-test
# fixture tree (AI_MEMORY_DOCS_GATE_ROOT set) may lack the test file and skip;
# a real checkout without it FAILS, so a renamed or deleted test cannot switch
# the rule off (#3566 r2).
check_read_path_side_effects_rule() {
    local rule_name="READ_PATH_SIDE_EFFECTS"
    local test_rs="$REPO_ROOT/tests/it_sqlite_core/recall_purity_p01.rs"
    if [[ ! -f "$test_rs" ]]; then
        [[ -n "${AI_MEMORY_DOCS_GATE_ROOT:-}" ]] && return 0
        printf 'FAIL: %s: tests/it_sqlite_core/recall_purity_p01.rs missing: READ_PATH_SIDE_EFFECTS cannot resolve its citation\n' "$rule_name" >&2
        fail_count=$((fail_count + 1))
        return 0
    fi
    local out rc=0
    out="$(python3 -I - "$REPO_ROOT" <<'RPSEPY'
import re
import sys

root = sys.argv[1]
test_src = open(f"{root}/tests/it_sqlite_core/recall_purity_p01.rs", encoding="utf-8").read()
cite = re.search(r"docs/[A-Za-z0-9_./-]+\.md, section '([^']+)'", test_src)
if not cite:
    print("tests/it_sqlite_core/recall_purity_p01.rs cites no \"<doc>, section '<heading>'\" for the read-path side-effect set")
    sys.exit(1)
doc = re.search(r"(docs/[A-Za-z0-9_./-]+\.md), section '", cite.group(0)).group(1)
heading = cite.group(1)
try:
    lines = open(f"{root}/{doc}", encoding="utf-8").read().splitlines()
except OSError as exc:
    print(f"cannot read {doc}: {exc}")
    sys.exit(1)
body, found, level = [], False, 0
for line in lines:
    m = re.match(r"^(#{1,6})\s+(.*?)\s*$", line)
    if found:
        if m and len(m.group(1)) <= level:
            break
        body.append(line)
    elif m and m.group(2) == heading:
        found, level = True, len(m.group(1))
if not found:
    print(f"{doc} has no heading '{heading}' that tests/recall_purity_p01.rs cites")
    sys.exit(1)
text = "\n".join(body)
missing = [t for t in ("gc_if_needed", "record_recall_observations", "fold_recall_accesses", "EXPECTED_REFUSAL") if t not in text]
if missing:
    print(f"{doc} section '{heading}' does not name: {', '.join(missing)}")
    sys.exit(1)
RPSEPY
)" || rc=$?
    if [[ "$rc" != 0 ]]; then
        printf 'FAIL: %s: %s\n' "$rule_name" "$out" >&2
        fail_count=$((fail_count + 1))
    fi
}

run_all_rules() {
    fail_count=0
    check_schema_version_rule
    check_env_var_census_rule
    check_read_path_side_effects_rule
    # asi-hard pinned-knob count (#3113). The count is quoted in PROSE across
    # six files that cannot derive it; the module doc table sat two rows behind
    # `KNOBS` for a full release with nothing failing. Set equality of the
    # TABLE is pinned in-code by
    # `security_profile::tests::pinned_knobs_doc_table_matches_the_knobs_ssot_exactly`;
    # this rule pins the NARRATIVE count everywhere else.
    # Known limitation (stated, not hidden): a NEW phrasing that none of these
    # alternatives match would evade the rule. Add its shape here in the same
    # commit that introduces it.
    # CANONICAL AND ONLY RULE for this SSOT (#3248 item 3). A second,
    # overlapping rule over a 6-file subset (five of this
    # rule's thirteen anchors) used to report every drift twice; it was removed
    # because this rule walks a strict superset of its surfaces and anchors.
    # One rule, one SSOT, one scan set.
    # DELIBERATELY NOT WALKED (the rationale the removed rule documented, kept):
    #   * CHANGELOG.md - every entry is a landing-time snapshot; "the existing
    #     17-knob asi-hard hardened set" was TRUE when written.
    #   * infra/federation-lab/README.md - a campaign log, same class. Its one
    #     live-looking prose claims (the "all of them" knob walk) carry no
    #     number, so they cannot go stale; its captured run transcript prints a
    #     count as OUTPUT, which is a record, not a claim (#5123).
    # The certification doc IS walked: its signed 17-knob EVIDENCE note records
    # what the captured artifacts rendered pre-#3033 and is spared by the
    # historical guards (is_historical), not by omission from the scan set.
    # Coverage as verified at this commit (a rule whose regex matches nothing
    # in a listed file is a no-op that still reports PASS, so this is stated
    # rather than assumed, and re-verified whenever a file is enrolled):
    # 17 anchored citations across 11 of the 12 surfaces, all reading the
    # canonical — CLAUDE.md + docs/reference/ARCHITECTURE_REFERENCE.md (the
    # citations moved there in #4507) 3, README.md 1, SECURITY.md 2, PERFORMANCE.md 1,
    # docs/deploy/README.md 1, docs/deploy/enterprise-federation.env 1, the
    # certification doc 2, docs/enterprise-deployment.md 1,
    # src/security_profile.rs 2, src/enterprise_federation_posture.rs 2,
    # scripts/check-bootstrap-cert-gate.sh 1.
    # Two of the twelve surfaces are reachable ONLY because the markdown-heading
    # anchor is now scoped to .md/.html (see MD_HEADING above): the `#` shell
    # comment in scripts/check-bootstrap-cert-gate.sh and the `#` env-template
    # comment in docs/deploy/enterprise-federation.env — the latter being
    # precisely the line whose 17-vs-current drift went unseen.
    # docs/deploy/asi-hard.env quotes NO count today and is enrolled so that a
    # future one is policed on arrival; the knob NAMES in that template are
    # pinned instead by
    # tests/deploy_templates.rs::asi_hard_env_names_every_pinned_knob, and the
    # two documented pinned-knob TABLES (this module's and PERFORMANCE.md's)
    # by set equality in security_profile's own tests.
    check_narrative_count_rule \
        "ASI_HARD_PINNED_KNOB_COUNT" \
        "$CANONICAL_ASI_HARD_KNOBS" \
        '([0-9]+)-knob|(?:auto-)?[Pp]ins the ([0-9]+)(?: asi-hard)? knobs|holds \*\*([0-9]+)\*\* entries|names all ([0-9]+) correctly|SSOT for the ([0-9]+)|\*\*([0-9]+)\*\* post-#|shows `([0-9]+)/[0-9]+`|`PINNED_KNOB_COUNT` \(([0-9]+)\)|is \*\*([0-9]+) knobs\*\*|PINS \*\*([0-9]+)\*\* security env knobs|([0-9]+)-entry pin-and-refuse|all \*\*([0-9]+)\*\* `KNOBS` entries|All \*\*([0-9]+)\*\* of them' \
        "${ASI_HARD_DOC_FILES[@]}"
    check_generalised_numeric_claims
    check_pgvector_version_rule
    check_age_version_consts_rule
    check_html_version_stamp_rule
    # MCP tool count at --profile full
    check_narrative_count_rule \
        "Profile::full().expected_tool_count() (registry tools)" \
        "$CANONICAL_FULL_TOOL_COUNT" \
        '\*\*([0-9]+) MCP tools at `--profile full`\*\*|([0-9]+) advertised entries at `--profile full`|\(([0-9]+) at `full`, [0-9]+ at `core`\)|Tool count remains ([0-9]+) at full|([0-9]+) MCP tools at `--profile full`;'
    # MCP tool count at --profile core
    check_narrative_count_rule \
        "Profile::core().expected_tool_count()" \
        "$CANONICAL_CORE_TOOL_COUNT" \
        '([0-9]+) at `--profile core`|\([0-9]+ at `full`, ([0-9]+) at `core`\)|Tool count remains [0-9]+ at full / ([0-9]+) at core'
    # Full-tool-count VERSION ATTRIBUTION (#12 doc-drift finding): the
    # "<N> advertised entries at `--profile full`** at v<X>" narrative
    # form must attribute the CURRENT release, never a stale prior one
    # (e.g. citing the v1.0.0 103/102 split but attributing "at v0.9.0",
    # the release that actually shipped 101/100 — CLAUDE.md's own
    # architecture section carried this exact drift).
    check_narrative_count_rule \
        "release-version attribution (full-tool-count)" \
        "$CANONICAL_RELEASE_VERSION" \
        'advertised entries at `--profile full`\*\* at v([0-9]+\.[0-9]+\.[0-9]+)'
    # Memory::FIELD_COUNT
    # Matches the CLAUDE.md narrative form ("**26-field struct at v0.7.0**")
    # AND the normative docs/spec/PORTABILITY-V2.md field-count contract
    # citations ("Memory::FIELD_COUNT = 30", "the 30-field Memory record",
    # "The 30 fields, in struct order", "all 30 struct fields"). The
    # PORTABILITY-V2 field list is a data-integrity contract: an importer
    # coded to a stale count silently drops the #1834 valid_from/valid_until
    # claim-validity interval, so the gate must police it (this citation
    # was previously invisible — the gate did not scan the spec file).
    check_narrative_count_rule \
        "Memory::FIELD_COUNT" \
        "$CANONICAL_MEMORY_FIELDS" \
        '\*\*([0-9]+)-field struct at v0\.7\.0\*\*|Memory::FIELD_COUNT *= *([0-9]+)|the ([0-9]+)-field Memory record|The ([0-9]+) fields, in struct order|all ([0-9]+) struct fields'
    # MemoryLinkRelation::COUNT
    check_narrative_count_rule \
        "MemoryLinkRelation::COUNT" \
        "$CANONICAL_LINK_COUNT" \
        '\*\*([0-9]+) variants at v0\.7\.0\*\* \(was four at v0\.6\.x\)'
    # HookEvent count -- GENERALISED noun-phrase anchors (3x7 lane-3,
    # 2026-08-09), replacing the two hand-written phrasings this rule
    # shipped with. Per the #2492 diagnosis: a document that says the
    # same thing in the seventh way nobody enumerated is invisible.
    # Anchors are NOUNS + any adjacent integer, so a re-worded sentence
    # is still caught.
    #
    # The (?<![0-9])(?<!ships ) guard on the bare "lifecycle events"
    # anchor is load-bearing: ROADMAP opens its v0.8.0 planning row with
    # "v0.7.0 grand-slam ships 25 lifecycle events." -- a TRUE past-release
    # statement. The digit lookbehind is required too: without it the
    # engine simply re-anchors one character right and matches "5".
    # "variants total" is deliberately NOT an anchor for the same reason:
    # that same line legitimately carries "27 variants total AT v0.8.0".
    #
    # 3x7 lane-1 (#2780) UNION: the two `HookEvent`-SYMBOL phrasings below
    # are ADDITIVE to the lane-3 noun-phrase anchors — the generalised set
    # above does NOT cover the compliance-doc phrasing "**N** `HookEvent`
    # variants" (docs/compliance/nsa-csi-mcp-security-mapping.md:115, which
    # named the exact SSOT test it contradicted while shipping 27). They
    # stay BOLD-anchored + symbol-specific so the ROADMAP §11.3.1 frozen
    # v0.7.1 baseline's legitimate historical prose and the "27 variants
    # total AT v0.8.0" line are untouched.
    check_narrative_count_rule \
        "HookEvent variants" \
        "$CANONICAL_HOOK_EVENTS" \
        '([0-9]+)[- ]event hook pipeline|([0-9]+) named substrate events|([0-9]+) hook lifecycle events|(?<![0-9])(?<!ships )([0-9]+) lifecycle events|\*\*([0-9]+)\*\* `HookEvent` variants|`HookEvent` SSOT \(\*\*([0-9]+)\*\* variants' \
        "${HOOK_DOC_FILES[@]}"
    # Routes count
    check_narrative_count_rule \
        "EXPECTED_PRODUCTION_ROUTES_COUNT" \
        "$CANONICAL_ROUTES_COUNT" \
        '\*\*([0-9]+) production `\.route\(\.\.\.\)` registrations\*\*|\*\*([0-9]+) production HTTP route registrations\*\*'
    # Unique paths count
    check_narrative_count_rule \
        "EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT" \
        "$CANONICAL_UNIQUE_PATHS_COUNT" \
        '([0-9]+) unique URL paths'
    # CLI subcommand counts (default + sal)
    check_narrative_count_rule \
        "EXPECTED_CLI_SUBCOMMANDS_DEFAULT" \
        "$CANONICAL_CLI_DEFAULT" \
        '\*\*([0-9]+) top-level subcommands in the default build\*\*|([0-9]+) in the default build —'
    check_narrative_count_rule \
        "EXPECTED_CLI_SUBCOMMANDS_SAL" \
        "$CANONICAL_CLI_SAL" \
        'yields \*\*([0-9]+)\*\* by unlocking|([0-9]+) CLI subcommands\*\* under `--features sal`'
    # CLI subcommand counts on operator-facing HTML surfaces (#2729 /
    # CB-32). The markdown rules above never see rendered .html pages;
    # these sibling rules police the same two anchors on the HTML
    # compliance docs (HTML_DOC_FILES). The default-build anchor is
    # "<N> CLI subcommands in the default build"; the sal anchor is the
    # "<N> under `sal`" figure that immediately follows it
    # ("... default build / <N> under <code>sal</code>"). Both survive
    # the code-span markup and match all three procurement-page uses
    # (the surface-table cell, the addresses-it paragraph, and the
    # operator-runbook `# Expected:` comment).
    check_narrative_count_rule \
        "EXPECTED_CLI_SUBCOMMANDS_DEFAULT (html)" \
        "$CANONICAL_CLI_DEFAULT" \
        '([0-9]+) CLI subcommands in the default build' \
        "${HTML_DOC_FILES[@]}"
    check_narrative_count_rule \
        "EXPECTED_CLI_SUBCOMMANDS_SAL (html)" \
        "$CANONICAL_CLI_SAL" \
        'default build / ([0-9]+) under' \
        "${HTML_DOC_FILES[@]}"
    # enterprise-federation posture check count
    # (enterprise_federation_posture::ENTERPRISE_FEDERATION_CHECK_COUNT).
    # ONE anchor: the cert doc's NORMATIVE exit contract. Scoped that
    # tightly on purpose — the same document carries `18`/`19`-check
    # EVIDENCE NOTES describing what the committed `cert-54/*.out`
    # captures actually rendered at the tree they were taken on. Those
    # are TRUE statements about a past capture; a broader anchor would
    # "fix" them into a lie about the evidence bundle.
    # #6124 freezes the pre-marker region of a cert doc whose banner is
    # `STATUS=VOID` (`## STATUS — **VOID`), so skip VOID cert docs here
    # while keeping every LIVE cert doc strictly enforced.
    local live_cert_check_docs=()
    local _cert_doc
    for _cert_doc in "${CERT_CHECK_DOC_FILES[@]}"; do
        if [[ -f "$_cert_doc" ]] && grep -qE '^## STATUS — \*\*VOID\b' "$_cert_doc"; then
            continue
        fi
        live_cert_check_docs+=("$_cert_doc")
    done
    if [[ ${#live_cert_check_docs[@]} -gt 0 ]]; then
        check_narrative_count_rule \
            "ENTERPRISE_FEDERATION_CHECK_COUNT" \
            "$CANONICAL_EF_CHECK_COUNT" \
            'returns \*\*0 iff all ([0-9]+) checks pass' \
            "${live_cert_check_docs[@]}"
    fi

    if [[ "$fail_count" -gt 0 ]]; then
        printf '\n❌ docs-vs-SSOT drift gate: %d violation(s)\n' "$fail_count" >&2
        printf '   Canonical values resolved from source:\n' >&2
        printf '     CURRENT_SCHEMA_VERSION = %s (src/storage/migrations.rs)\n' "$CANONICAL_SCHEMA_VERSION" >&2
        printf '     Profile::full() tool count = %s (registry RegisteredTool::of entries)\n' "$CANONICAL_FULL_TOOL_COUNT" >&2
        printf '     asi-hard pinned knobs = %s (security_profile KNOBS entries / PINNED_KNOB_COUNT)\n' "$CANONICAL_ASI_HARD_KNOBS" >&2
        printf '     EXPECTED_PRODUCTION_ROUTES_COUNT = %s\n' "$CANONICAL_ROUTES_COUNT" >&2
        printf '     EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT = %s\n' "$CANONICAL_UNIQUE_PATHS_COUNT" >&2
        printf '     EXPECTED_CLI_SUBCOMMANDS_DEFAULT = %s\n' "$CANONICAL_CLI_DEFAULT" >&2
        printf '     EXPECTED_CLI_SUBCOMMANDS_SAL = %s\n' "$CANONICAL_CLI_SAL" >&2
        printf '     Memory::FIELD_COUNT = %s\n' "$CANONICAL_MEMORY_FIELDS" >&2
        printf '     MemoryLinkRelation::COUNT = %s\n' "$CANONICAL_LINK_COUNT" >&2
        printf '     MemoryScope::COUNT = %s\n' "$CANONICAL_SCOPE_COUNT" >&2
        printf '     HookEvent variants = %s\n' "$CANONICAL_HOOK_EVENTS" >&2
        printf '     pgvector patch = %s (deploy/docker-1461/provision/lib.sh DOCKER_1461_PGVECTOR_APT_VERSION)\n' "$CANONICAL_PGVECTOR_PATCH" >&2
        printf '     Current release version (Cargo.toml) = %s\n' "$CANONICAL_RELEASE_VERSION" >&2
        printf '     asi-hard KNOBS entries = %s (src/security_profile.rs::KNOBS)\n' "$CANONICAL_ASI_HARD_KNOBS" >&2
        printf '     ENTERPRISE_FEDERATION_CHECK_COUNT = %s\n' "$CANONICAL_EF_CHECK_COUNT" >&2
        exit 1
    fi
    printf '✅ docs-vs-SSOT drift gate: PASS\n'
    printf '   Canonical values: schema=%s, full_tools=%s, core_tools=%s, routes=%s, paths=%s, cli_default=%s, cli_sal=%s, mem_fields=%s, link=%s, scope=%s, hooks=%s, pgvector=%s, release=%s, asi_hard_knobs=%s, ef_checks=%s\n' \
        "$CANONICAL_SCHEMA_VERSION" \
        "$CANONICAL_FULL_TOOL_COUNT" \
        "$CANONICAL_CORE_TOOL_COUNT" \
        "$CANONICAL_ROUTES_COUNT" \
        "$CANONICAL_UNIQUE_PATHS_COUNT" \
        "$CANONICAL_CLI_DEFAULT" \
        "$CANONICAL_CLI_SAL" \
        "$CANONICAL_MEMORY_FIELDS" \
        "$CANONICAL_LINK_COUNT" \
        "$CANONICAL_SCOPE_COUNT" \
        "$CANONICAL_HOOK_EVENTS" \
        "$CANONICAL_PGVECTOR_PATCH" \
        "$CANONICAL_RELEASE_VERSION" \
        "$CANONICAL_ASI_HARD_KNOBS" \
        "$CANONICAL_EF_CHECK_COUNT"
}

# --------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------
# Inject a contrived stale claim into a temp file + run gate; verify
# it surfaces the violation; clean up. Mirrors the
# scripts/check-vendor-literals.sh self-test convention.

run_self_test() {
    # Scratch lives UNDER the repo, never system /tmp and never
    # `mktemp -d` (CLAUDE.md project hard rule; the #2494 /
    # migration-ladder gates set the precedent).
    local tmpdir="$REPO_ROOT/.local-runs/docs-ssot-selftest-$$"
    rm -rf "$tmpdir"
    mkdir -p "$tmpdir"
    trap 'chmod -R u+rwx "$tmpdir" 2>/dev/null || true; rm -rf "$tmpdir"' RETURN

    cd "$tmpdir"
    mkdir -p src/storage src/lib src/models src/mcp src/hooks
    # #2977 — the frozen-page exemption SSOT the html scan set resolves
    # against. A REAL one (not an empty stub) so the html legs below can
    # prove BOTH directions of the boundary.
    # #4507 R3-6 - the gate refuses a tree without the two reference files, so
    # the fixture carries real (stub) ones; the missing/symlink cases below
    # remove or replace them one at a time.
    mkdir -p docs/reference
    printf '# Architecture reference (fixture)\nFixture body line.\n' > docs/reference/ARCHITECTURE_REFERENCE.md
    printf '# Code style reference (fixture)\nFixture body line.\n' > docs/reference/CODE_STYLE.md
    mkdir -p scripts/qc-allowlists
    cat > scripts/qc-allowlists/html-doc-frozen-exempt.txt <<'FROZENEOF'
# fixture exemption SSOT
docs/whats-new-v
FROZENEOF
    # #3248 (r3): the schema-claim history ledger the CURRENT_SCHEMA_VERSION
    # sweep resolves against. One real entry so the allowlist direction is
    # proven; the tabs are literal (file, needle, #issue note).
    printf '# fixture ledger (comment-only; the schema phase seeds one real entry)\n' \
        > scripts/qc-allowlists/schema-claim-history.txt
    # Minimal canonical fixture: CURRENT_SCHEMA_VERSION = 53
    cat > src/storage/migrations.rs <<EOF
const CURRENT_SCHEMA_VERSION: i64 = 53;
EOF
    cat > src/lib.rs <<EOF
pub const EXPECTED_PRODUCTION_ROUTES_COUNT: usize = 87;
pub const EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT: usize = 73;
pub const EXPECTED_CLI_SUBCOMMANDS_DEFAULT: usize = 78;
pub const EXPECTED_CLI_SUBCOMMANDS_SAL: usize = 80;
EOF
    mkdir -p src/models src/mcp src/hooks
    echo 'pub const FIELD_COUNT: usize = 26;' > src/models/memory.rs
    echo 'pub const COUNT: usize = 6;' > src/models/link.rs
    echo 'pub const COUNT: usize = 5;' > src/models/namespace.rs
    # Same latent-abort class as the HookEvent fix below: CANONICAL_CORE_TOOL_COUNT
    # greps `Self::Core => &[ ... tn::* ... ]` out of src/profile.rs. An absent
    # file made `awk ... src/profile.rs 2>/dev/null | grep -cE '^\s+tn::'` match
    # zero lines — grep -c's no-match exit 1 silently aborted the whole gate
    # under `set -e`/`pipefail`, before CANONICAL_HOOK_EVENTS or any narrative
    # rule ever ran.
    cat > src/profile.rs <<'PROFILEEOF'
        Self::Core => &[
            tn::A,
            tn::B,
            tn::C,
            tn::D,
            tn::E,
            tn::F,
            tn::G,
        ],
PROFILEEOF
    # One variant per line (matching the real config_section_types.rs shape) so
    # the CANONICAL_HOOK_EVENTS `awk | grep -c '^    [A-Z]...,$'` extraction
    # actually matches >0 lines. A single joined line here (the pre-#12
    # fixture shape) makes that grep -c return zero matches; grep exits 1
    # on no-match, and under `set -e` that silently aborts the whole gate
    # BEFORE any narrative rule ever runs — the self-test was then only
    # "passing" because a nonzero exit from that unrelated abort looked
    # identical to "the gate caught the contrived drift".
    # Write both paths so the frozen pre-fix #2492 fixture still finds hooks/events.rs.
    tee src/models/config_section_types.rs > src/hooks/events.rs <<'HOOKEOF'
pub enum HookEvent {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    P,
    Q,
    R,
    S,
    T,
    U,
    V,
    W,
    X,
    Y,
}
HOOKEOF
    : > src/mcp/registry.rs
    # ~12 RegisteredTool::of entries → tool count = 12
    for i in $(seq 1 12); do
        echo "        RegisteredTool::of::<Tool$i>()," >> src/mcp/registry.rs
    done
    # Fixture "current release" = 9.9.9 (#12 doc-drift version-attribution rule)
    cat > Cargo.toml <<EOF
[package]
name = "fixture"
version = "9.9.9"
EOF

    # Contrived BAD docs (claims wrong values). The last line isolates the
    # release-version-attribution rule: the count (12) matches the fixture
    # canonical tool count exactly (so the pre-existing tool-count rule does
    # NOT also fire), but the "at v0.9.0" attribution does not match the
    # fixture's Cargo.toml version (9.9.9) — the #12 doc-drift shape.
    cat > CLAUDE.md <<EOF
**Current schema = v99** (would-be-stale-claim test).
**74 MCP tools at \`--profile full\`** — this should fail because fixture is 12.
**12 advertised entries at \`--profile full\`** at v0.9.0 (contrived stale-version-attribution test).
EOF

    # Run the gate as a subprocess with the tmpdir as the root, so it
    # resolves SSOTs + doc files against the fixture (not the real
    # checkout).
    local gate_output
    if gate_output=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — gate did NOT catch the contrived drift"
        cd "$REPO_ROOT"
        exit 1
    elif ! grep -q "release-version attribution (full-tool-count)" <<<"$gate_output"; then
        echo "FAIL: self-test — gate did not specifically flag the contrived release-version-attribution drift"
        cd "$REPO_ROOT"
        exit 1
    else
        echo "PASS: self-test — gate correctly caught the contrived drift"
    fi

    # ================================================================
    # #2492 R-203 — the five README shapes that SLIPPED PAST THIS GATE
    # ================================================================
    #
    # This leg is the whole point. It plants the EXACT pre-fix README
    # phrasings the 3x7 claims audit found
    # (docs/audit/3x7-claims-register-2026-08-01.md 3.3.1) and asserts
    # BOTH directions:
    #
    #   * the FROZEN pre-fix gate (scripts/test/fixtures/
    #     docs-vs-ssot-prefix-2492.sh, verbatim at 03bbd556) ACCEPTS
    #     them — reproducing the defect, so the leg is not tautological
    #   * the LIVE gate REJECTS them
    #
    # Every number that the PRE-FIX pattern set CAN see is set to the
    # fixture canonical on purpose (e.g. `73 unique URL paths`), so the
    # old gate's pass is a real pass on the planted text and not an
    # accident of some unrelated rule staying quiet.
    local prefix_gate="$REPO_ROOT/scripts/test/fixtures/docs-vs-ssot-prefix-2492.sh"
    if [[ ! -x "$prefix_gate" ]]; then
        echo "FAIL: self-test — frozen pre-fix gate missing at $prefix_gate" >&2
        cd "$REPO_ROOT"
        exit 1
    fi

    # A CLAUDE.md that BOTH gates consider clean, so each leg below
    # isolates exactly the README text it plants.
    cat > CLAUDE.md <<'CLEANEOF'
Fixture CLAUDE.md — deliberately carries no narrative counts.
CLEANEOF

    # Fixture canonicals: routes 87 · paths 73 · schema 53 · fields 26
    #                     tools 12 · cli 78 default / 80 sal · release 9.9.9
    cat > README.md <<'STALEEOF'
Surface: **92** HTTP route registrations (73 unique URL paths).
2. **HTTP / mTLS daemon** -- 93 REST route registrations (73 unique URL paths) on `127.0.0.1:9077`.
- **92 HTTP routes (78 unique paths)** -- full REST API.
Surface: schema **v78**, **101** MCP tools at `--profile full`.
| **keyword** | FTS5 only | Baseline 101-entry surface | 0 MB |
| **smart** | Hybrid | full **101-entry** surface | ~1 GB |
The **CLI** (**89** CLI subcommands under `--features sal`/`sal-postgres` (**87** in the default build)).
a **28-field** `Memory`.
STALEEOF

    local prefix_out new_out
    if ! prefix_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$prefix_gate" 2>&1); then
        echo "FAIL: self-test R-203 — the FROZEN pre-fix gate REJECTED the planted shapes." >&2
        echo "       The whole finding was that it accepted them; this leg is broken, not the gate." >&2
        printf '%s\n' "$prefix_out" >&2
        cd "$REPO_ROOT"
        exit 1
    fi
    echo "PASS: self-test R-203 — frozen pre-fix gate ACCEPTS all five stale README shapes (the #2492 defect, reproduced)"

    if new_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — the WIDENED gate accepted the stale README shapes" >&2
        cd "$REPO_ROOT"
        exit 1
    fi
    local shape rules_missing=0
    for shape in \
        "EXPECTED_PRODUCTION_ROUTES_COUNT: README.md:1 claims \"92\"" \
        "EXPECTED_PRODUCTION_ROUTES_COUNT: README.md:2 claims \"93\"" \
        "EXPECTED_PRODUCTION_ROUTES_COUNT: README.md:3 claims \"92\"" \
        "EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT: README.md:3 claims \"78\"" \
        "CURRENT_SCHEMA_VERSION: README.md:4 claims \"78\"" \
        "Profile::full().expected_tool_count(): README.md:4 claims \"101\"" \
        "Profile::full().expected_tool_count(): README.md:5 claims \"101\"" \
        "Profile::full().expected_tool_count(): README.md:6 claims \"101\"" \
        "EXPECTED_CLI_SUBCOMMANDS_SAL: README.md:7 claims \"89\"" \
        "EXPECTED_CLI_SUBCOMMANDS_DEFAULT: README.md:7 claims \"87\"" \
        "Memory::FIELD_COUNT: README.md:8 claims \"28\"" \
    ; do
        if ! grep -qF "$shape" <<<"$new_out"; then
            echo "FAIL: self-test — widened gate did not flag: $shape" >&2
            rules_missing=1
        fi
    done
    if [[ "$rules_missing" -ne 0 ]]; then
        printf '%s\n' "$new_out" >&2
        cd "$REPO_ROOT"
        exit 1
    fi
    echo "PASS: self-test — widened gate REJECTS all 11 planted claims across the five register shapes"

    # ---- HISTORICAL CONTROL: a legitimate past-release mention PASSES.
    # The register's own guidance and this gate's original design both
    # depend on it: README carries `**v0.8.0 (…) — prior release.** …
    # surface was: schema **v70**, **100** MCP tools …` and ROADMAP
    # 11.3.1 carries a self-correcting frozen v0.7.1 baseline. Firing on
    # those would falsify the release history, so a regression HERE is a
    # data-integrity defect in its own right.
    cat > README.md <<'HISTEOF'
**v9.8.6 (`legacy`) — prior release.** At the v9.8.6 release, surface was: schema **v41**, **99** MCP tools at `--profile full`, **77** HTTP route registrations (70 unique paths), **60** CLI subcommands under `--features sal` (**58** in the default build), a **21-field** `Memory`.
**Ship state at v9.8.5 (frozen).** _(Frozen v9.8.5 baseline.)_ **55** HTTP route registrations / 44 unique paths, **90** MCP tools at `--profile full`.
schema v41 added the widget table; v40 added the gadget table.
### schema v39 — historical heading
HISTEOF
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test — the widened gate fired on LEGITIMATE HISTORICAL mentions." >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"
        exit 1
    fi
    echo "PASS: self-test — historical release-narrative / frozen-baseline / ladder mentions still PASS"

    # ---- CURRENT-RELEASE ATTRIBUTION (rule N1): a paragraph that calls
    # itself the current release must name the Cargo.toml version. This
    # is what stops the historical guard above from becoming a hole a
    # stale "current release" paragraph could hide behind forever.
    cat > README.md <<'ATTREOF'
**v9.8.7 — current release.** A perfectly ordinary paragraph.
ATTREOF
    if new_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — gate accepted a stale '— current release' attribution" >&2
        cd "$REPO_ROOT"
        exit 1
    fi
    grep -q 'CURRENT_RELEASE_ATTRIBUTION' <<<"$new_out" || {
        echo "FAIL: self-test — stale current-release paragraph not flagged by its own rule" >&2
        cd "$REPO_ROOT"; exit 1; }
    echo "PASS: self-test — a '— current release' paragraph naming a stale version is REJECTED"

    # ---- PENDING-FIX LEDGER, all three directions.
    mkdir -p "$tmpdir/scripts/qc-allowlists"
    local led="$tmpdir/scripts/qc-allowlists/doc-numeric-claims-pending.txt"
    cat > README.md <<'LEDEOF'
Surface: **92** HTTP route registrations (73 unique URL paths).
a **28-field** `Memory`.
LEDEOF
    printf 'README.md EXPECTED_PRODUCTION_ROUTES_COUNT 92 #1\n' > "$led"
    new_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) && {
        echo "FAIL: self-test — ledger suppressed an UNLEDGERED claim (28-field Memory)" >&2
        cd "$REPO_ROOT"; exit 1; }
    grep -q 'FAIL: EXPECTED_PRODUCTION_ROUTES_COUNT:' <<<"$new_out" && {
        echo "FAIL: self-test — a LEDGERED claim was still reported as a failure" >&2
        cd "$REPO_ROOT"; exit 1; }
    grep -q 'FAIL: Memory::FIELD_COUNT:' <<<"$new_out" || {
        echo "FAIL: self-test — the unledgered claim was not reported" >&2
        cd "$REPO_ROOT"; exit 1; }
    echo "PASS: self-test — ledger suppresses exactly its own key and nothing else"

    # STALE entry => loud NOTICE, exit 0 (the dual-trigger-cancel-allow
    # precedent: it can only suppress a failure that no longer happens,
    # and failing on it would red whichever PR lost the race to the
    # document-correction lane).
    cat > README.md <<'CLEANDOC'
Nothing to see here.
CLEANDOC
    printf 'README.md EXPECTED_PRODUCTION_ROUTES_COUNT 92 #1\n' > "$led"
    if ! new_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — a STALE ledger entry FAILED the gate (must be a NOTICE)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    grep -q 'NOTICE: doc-numeric-claims ledger entry is STALE' <<<"$new_out" || {
        echo "FAIL: self-test — a STALE ledger entry produced no NOTICE (the ledger can rot)" >&2
        cd "$REPO_ROOT"; exit 1; }
    echo "PASS: self-test — a STALE ledger entry is a loud NOTICE, not a failure"

    # MALFORMED entry => HARD FAIL (the ledger cannot rot into prose).
    printf 'README.md EXPECTED_PRODUCTION_ROUTES_COUNT\n' > "$led"
    new_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) && {
        echo "FAIL: self-test — a MALFORMED ledger entry did not fail the gate" >&2
        cd "$REPO_ROOT"; exit 1; }
    grep -q 'malformed entry' <<<"$new_out" || {
        echo "FAIL: self-test — malformed ledger entry not named in the failure" >&2
        cd "$REPO_ROOT"; exit 1; }
    echo "PASS: self-test — a MALFORMED ledger entry HARD-FAILS"

    # ---- fail CLOSED on an analysis-engine error (CB-2 / #2713) -------
    # An internal engine error (a UnicodeDecodeError on one non-UTF-8 byte
    # in a scanned doc; a logic bug) must NEVER print PASS — the pre-fix
    # `|| true` on the numeric-claim heredoc did exactly that, and the
    # pass banner's count comes from a bash-side `find`, attesting to work
    # never run. R-203: first reproduce the pre-fix SHAPE, then prove the
    # FIXED gate fails closed under an injected engine fault.
    cat > README.md <<'CLEANDOC'
Nothing to see here.
CLEANDOC
    rm -f "$led"
    prefix_shape="$(v="$(python3 -I -c 'import sys; sys.exit(3)')" || true; [[ -z "$v" ]] && echo "WOULD-PRINT-PASS")"
    [[ "$prefix_shape" == "WOULD-PRINT-PASS" ]] || {
        echo "FAIL: self-test R-203 — the pre-fix \`|| true\` shape did not reproduce the false-PASS fail-open" >&2
        cd "$REPO_ROOT"; exit 1; }
    fault_rc=0
    fault_out="$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" AI_MEMORY_DOCS_GATE_SELFTEST_FAULT=1 "$GATE_SELF" 2>&1)" || fault_rc=$?
    [[ "$fault_rc" -ne 0 ]] || {
        echo "FAIL: self-test #2713 — the gate exited 0 on an injected analysis-engine fault (fail-OPEN)" >&2
        printf '%s\n' "$fault_out" | sed 's/^/       /' >&2; cd "$REPO_ROOT"; exit 1; }
    grep -q 'gate: PASS' <<<"$fault_out" && {
        echo "FAIL: self-test #2713 — the gate printed a PASS banner despite an engine fault" >&2
        cd "$REPO_ROOT"; exit 1; }
    grep -q 'analysis engine errored' <<<"$fault_out" || {
        echo "FAIL: self-test #2713 — engine fault did not produce the distinct fail-closed message" >&2
        cd "$REPO_ROOT"; exit 1; }
    echo "PASS: self-test #2713 — an analysis-engine error FAILS CLOSED (exit $fault_rc, distinct message, no PASS banner)"
    # ---- HTML SURFACE COVERAGE (#2729 / CB-32, R-203). Before this
    # extension the gate had ZERO html coverage, so nsa-csi-mcp.html
    # shipped stale 89/91 CLI counts while its .md sibling was correct.
    # Plant a stale HTML count under the fixture and assert BOTH
    # html-aware CLI rules REJECT it. Clean the md docs + remove the
    # ledger first so this leg isolates exactly the planted HTML.
    rm -f "$led"
    cat > CLAUDE.md <<'HTMLCLEANCLAUDE'
Fixture CLAUDE.md — deliberately carries no narrative counts.
HTMLCLEANCLAUDE
    cat > README.md <<'HTMLCLEANREADME'
Fixture README — deliberately carries no narrative counts.
HTMLCLEANREADME
    mkdir -p "$tmpdir/docs/compliance"
    # Fixture canonicals: cli 78 default / 80 sal. Plant 89/91 — the exact
    # pre-fix nsa-csi-mcp.html shape — so the assertion reproduces CB-32.
    cat > "$tmpdir/docs/compliance/nsa-csi-mcp.html" <<'HTMLSTALEEOF'
<td>RequestValidator surface (94 production HTTP route registrations over 80 unique paths + 103 advertised MCP entries at <code>--profile full</code> + 89 CLI subcommands in the default build / 91 under <code>sal</code>)</td>
<span class="com"># Expected: 89 CLI subcommands in the default build / 91 under `sal`</span>
HTMLSTALEEOF
    if new_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — gate did NOT catch the stale HTML CLI counts (89/91 vs fixture 78/80)" >&2
        printf '%s\n' "$new_out" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    grep -q 'EXPECTED_CLI_SUBCOMMANDS_DEFAULT (html): docs/compliance/nsa-csi-mcp.html' <<<"$new_out" || {
        echo "FAIL: self-test — stale HTML default-build CLI count not flagged by the html rule" >&2
        printf '%s\n' "$new_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    grep -q 'EXPECTED_CLI_SUBCOMMANDS_SAL (html): docs/compliance/nsa-csi-mcp.html' <<<"$new_out" || {
        echo "FAIL: self-test — stale HTML sal CLI count not flagged by the html rule" >&2
        printf '%s\n' "$new_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    echo "PASS: self-test — html-aware gate REJECTS stale HTML CLI counts (#2729 / CB-32)"

    # ---- HTML CONTROL: correct HTML counts (matching the fixture
    # canonical 78/80) must PASS, proving the html rule is not a
    # blanket-fail on any html file it touches.
    cat > "$tmpdir/docs/compliance/nsa-csi-mcp.html" <<'HTMLGOODEOF'
<td>RequestValidator surface (78 CLI subcommands in the default build / 80 under <code>sal</code>)</td>
HTMLGOODEOF
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test — html rule fired on CORRECT HTML CLI counts (78/80)" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test — correct HTML CLI counts (78/80) still PASS"

    # ---- HOOKEVENT WIDENING (3x7 lane-3, 2026-08-09). Before this
    # widening the HookEvent rule matched exactly TWO hand-written
    # phrasings and scanned only DOC_FILES/HTML_DOC_FILES, so at
    # f7399cfb it reported hooks=22 and PASSED while five live surfaces
    # published 25 or 27 -- including docs/audience/developer.html
    # naming pre_recall, an event #2758 REMOVED. Plant all five VERBATIM
    # pre-fix phrasings (fixture canonical is 25, so 27 is drift) and
    # assert the widened rule REJECTS every one, naming its file.
    rm -f "$led"
    mkdir -p "$tmpdir/docs/audience" "$tmpdir/docs/essays" "$tmpdir/docs/strategy"
    cat > README.md <<'HOOKSTALEREADME'
- **Hook pipeline (27 lifecycle events).** A programmable extension surface.
HOOKSTALEREADME
    cat > "$tmpdir/docs/production-deployment.md" <<'HOOKSTALEPD'
Hooks (`pre_store`, `post_store`, etc. — 27 lifecycle events, see hook-pipeline.md) are the supported extension surface.
HOOKSTALEPD
    cat > "$tmpdir/docs/strategy/coala-mapping.md" <<'HOOKSTALECOALA'
| Working memory | ... | `src/hooks/events.rs` (27 lifecycle events with typed payloads) |
HOOKSTALECOALA
    cat > "$tmpdir/docs/audience/developer.html" <<'HOOKSTALEDEV'
  <h2>27-event hook pipeline + HMAC subscriptions.</h2>
  <p>The hook pipeline fires on 27 named substrate events.</p>
HOOKSTALEDEV
    cat > "$tmpdir/docs/essays/brass-tacks-3-why.html" <<'HOOKSTALEBT'
  <p>The hook pipeline fires on 27 named substrate events.</p>
HOOKSTALEBT
    if hook_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — widened HookEvent rule did NOT catch the five planted 27-vs-25 claims" >&2
        printf '%s\n' "$hook_out" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    for hf in README.md docs/production-deployment.md docs/strategy/coala-mapping.md \
              docs/audience/developer.html docs/essays/brass-tacks-3-why.html; do
        grep -q "HookEvent variants: $hf" <<<"$hook_out" || {
            echo "FAIL: self-test — widened HookEvent rule missed the planted claim in $hf" >&2
            printf '%s\n' "$hook_out" >&2
            cd "$REPO_ROOT"; exit 1; }
    done
    echo "PASS: self-test — widened HookEvent rule REJECTS all five pre-fix phrasings across md + html"

    # ---- HOOKEVENT HISTORICAL CONTROL. The generalised anchors would be
    # unusable without the guard: ROADMAP legitimately opens a planning
    # row "v0.7.0 grand-slam ships 25 lifecycle events." and carries a
    # frozen v0.7.1 baseline, and README carries prior-release paragraph
    # leads. All must PASS even though their numbers differ from the
    # canonical. The bare digit lookbehind matters here too -- without
    # (?<![0-9]) the engine re-anchors one char right and matches "7".
    cat > README.md <<'HOOKHISTREADME'
**v9.8.6 (`legacy`) — prior release.** Shipped a programmable 27-event hook pipeline.
HOOKHISTREADME
    cat > "$tmpdir/docs/production-deployment.md" <<'HOOKHISTPD'
v0.7.0 grand-slam ships 27 lifecycle events.
**Ship state at v9.8.5 (frozen).** _(Frozen v9.8.5 baseline.)_ 27 hook lifecycle events at v9.8.5.
HOOKHISTPD
    rm -f "$tmpdir/docs/strategy/coala-mapping.md" \
          "$tmpdir/docs/audience/developer.html" \
          "$tmpdir/docs/essays/brass-tacks-3-why.html"
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test — widened HookEvent rule fired on LEGITIMATE HISTORICAL hook mentions" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test — historical hook mentions (prior-release lead, 'ships N', frozen baseline) still PASS"

    # ---- PGVECTOR CERTIFIED-PATCH RULE. The certified pgvector patch is
    # pinned ONCE in deploy/docker-1461/provision/lib.sh's
    # DOCKER_1461_PGVECTOR_APT_VERSION default (the SAME default
    # tests/provisioning_pgvector_pin_parity.rs reads); ~15 current-cert
    # doc citations must agree. Plant the SSOT at 1.0.0, then plant a doc
    # citing a STALE 0.8.5 across all three anchor forms and assert the
    # gate REJECTS it; the correct 1.0.0 must PASS. Clean the leftover
    # HookEvent fixtures first so this leg isolates exactly the planted
    # pgvector doc.
    rm -f "$led" "$tmpdir/docs/production-deployment.md"
    mkdir -p "$tmpdir/deploy/docker-1461/provision"
    cat > "$tmpdir/deploy/docker-1461/provision/lib.sh" <<'PGVECSSOT'
PGVECTOR_APT_VERSION="${DOCKER_1461_PGVECTOR_APT_VERSION:-1.0.0-1.pgdg13+1}"
PGVECSSOT
    cat > CLAUDE.md <<'PGVECCLEANCLAUDE'
Fixture CLAUDE.md — deliberately carries no narrative counts.
PGVECCLEANCLAUDE
    cat > README.md <<'PGVECCLEANREADME'
Fixture README — deliberately carries no narrative counts.
PGVECCLEANREADME
    # Fixture SSOT patch = 1.0.0; plant a stale 0.8.5 across all three
    # anchors (table cell, prose, apt literal).
    cat > "$tmpdir/docs/CONFIG_SCHEMA.md" <<'PGVECSTALE'
| pgvector (server extension) | **0.8.5** | `PGVECTOR_APT_VERSION=0.8.5-1.pgdg13+1` |
| pgvector (Rust binding crate) | **0.4** | `pgvector = "0.4"` |
The image layers pgvector 0.8.5 onto the AGE base.
> Alternate tested matrix: PG 16 + AGE 1.6.0 + pgvector 0.8.2 is a second tested combination.
PGVECSTALE
    if pgv_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — gate did NOT catch the stale pgvector patch (0.8.5 vs SSOT 1.0.0)" >&2
        printf '%s\n' "$pgv_out" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    grep -qF 'PGVECTOR_APT_VERSION (certified pgvector patch): docs/CONFIG_SCHEMA.md' <<<"$pgv_out" || {
        echo "FAIL: self-test — stale pgvector patch not flagged by the pgvector rule" >&2
        printf '%s\n' "$pgv_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    # The two-part Rust binding-crate figure (0.4) and the alternate-matrix
    # 0.8.2 must NOT be flagged — a match on either is a false positive.
    if grep -qF 'pgvector patch): docs/CONFIG_SCHEMA.md:2' <<<"$pgv_out"; then
        echo "FAIL: self-test — pgvector rule falsely flagged the two-part Rust crate figure (0.4)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    if grep -qF 'pgvector patch): docs/CONFIG_SCHEMA.md:4' <<<"$pgv_out"; then
        echo "FAIL: self-test — pgvector rule falsely flagged the alternate PG16/AGE1.6 matrix (0.8.2)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test — pgvector rule REJECTS a stale patch across all three anchors, spares the Rust-crate + alternate-matrix figures"

    # ---- PGVECTOR CONTROL: the correct patch (matching SSOT 1.0.0) PASSES.
    cat > "$tmpdir/docs/CONFIG_SCHEMA.md" <<'PGVECGOOD'
| pgvector (server extension) | **1.0.0** | `PGVECTOR_APT_VERSION=1.0.0-1.pgdg13+1` |
The image layers pgvector 1.0.0 onto the AGE base.
> Alternate tested matrix: PG 16 + AGE 1.6.0 + pgvector 0.8.2 is a second tested combination.
PGVECGOOD
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test — pgvector rule fired on the CORRECT patch (1.0.0)" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test — the certified pgvector patch (1.0.0) still PASSES"

    # ---- ASI-HARD PINNED-KNOB COUNT + THE MARKDOWN-HEADING SCOPING (#3113).
    # Two directions in one leg, because the SECOND is what makes the first
    # real:
    #
    #   (a) A stale count in a SHELL COMMENT must be REJECTED. This rule is
    #       the first to walk a .sh / .env scan target, and until #3113 the
    #       historical-line guard treated a leading `#` as a markdown HEADING
    #       for EVERY file type — so in a shell script every comment line was
    #       skipped, the rule covered NOTHING in it, and the gate still
    #       printed PASS. That is the #2444 "reports success while doing
    #       nothing" shape, arrived at by accident rather than by decision.
    #
    #   (b) A stale count in a genuine MARKDOWN HEADING must still be SPARED.
    #       The scoping narrowed the anchor to .md/.html; it did not delete
    #       it. Without this direction the leg would pass just as well if the
    #       guard had been removed outright, which would re-point true
    #       historical headings at the canonical — the record-destroying
    #       failure the guard exists to prevent.
    #
    # Fixture SSOT = 3 `KnobSpec` entries; both planted claims say 9.
    rm -f "$tmpdir/docs/CONFIG_SCHEMA.md"
    cat > "$tmpdir/src/security_profile.rs" <<'KNOBSSOT'
const KNOBS: &[KnobSpec] = &[
    KnobSpec {
        env: "A",
    },
    KnobSpec {
        env: "B",
    },
    KnobSpec {
        env: "C",
    },
];
KNOBSSOT
    mkdir -p "$tmpdir/scripts"
    cat > "$tmpdir/scripts/check-bootstrap-cert-gate.sh" <<'KNOBSTALESH'
#!/bin/bash
# Shared certified env for a pg backend. asi-hard auto-pins the 9 knobs in
# the binary's pre-runtime phase.
KNOBSTALESH
    cat > CLAUDE.md <<'KNOBHEADINGMD'
## The 9-knob era — a heading, and a TRUE statement about the past

Fixture CLAUDE.md — deliberately carries no CURRENT narrative counts.
KNOBHEADINGMD
    if knob_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — gate did NOT catch the stale knob count in a SHELL COMMENT (9 vs SSOT 3)" >&2
        printf '%s\n' "$knob_out" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    grep -qF 'ASI_HARD_PINNED_KNOB_COUNT: scripts/check-bootstrap-cert-gate.sh' <<<"$knob_out" || {
        echo "FAIL: self-test — a shell COMMENT line is still being skipped as a markdown heading (#3113 fail-open)" >&2
        printf '%s\n' "$knob_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    if grep -qF 'ASI_HARD_PINNED_KNOB_COUNT: CLAUDE.md' <<<"$knob_out"; then
        echo "FAIL: self-test — the markdown-heading historical guard was LOST, not scoped (a true past-tense heading was re-pointed)" >&2
        printf '%s\n' "$knob_out" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #3113 — a stale count in a SHELL COMMENT is REJECTED; the same count in a MARKDOWN HEADING is still spared"

    # ---- ASI-HARD CONTROL: the correct count (matching the fixture SSOT)
    # PASSES, so the leg above proves a real rejection rather than a rule
    # that fires on everything.
    cat > "$tmpdir/scripts/check-bootstrap-cert-gate.sh" <<'KNOBGOODSH'
#!/bin/bash
# Shared certified env for a pg backend. asi-hard auto-pins the 3 knobs in
# the binary's pre-runtime phase.
KNOBGOODSH
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test — the asi-hard knob-count rule fired on the CORRECT count (3)" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #3113 — the correct asi-hard knob count still PASSES"
    rm -f "$tmpdir/scripts/check-bootstrap-cert-gate.sh" "$tmpdir/src/security_profile.rs"

    # ================================================================
    # asi-hard KNOBS count + ENTERPRISE_FEDERATION_CHECK_COUNT
    # ================================================================
    # Until this wave neither number had an SSOT rule, and both drifted:
    # five live surfaces said the asi-hard profile pins 17 knobs after
    # #3033 raised `KNOBS` to 21. Fixture SSOTs: 3 knobs / 5 checks, so a
    # planted 4 / 6 must be REJECTED and the true values ACCEPTED.
    mkdir -p "$tmpdir/docs/deploy" "$tmpdir/docs/compliance"
    cat > "$tmpdir/src/security_profile.rs" <<'KNOBSSSOT'
struct KnobSpec {
    env: &'static str,
}
const KNOBS: &[KnobSpec] = &[
    KnobSpec {
        env: "A",
    },
    KnobSpec {
        env: "B",
    },
    KnobSpec {
        env: "C",
    },
];
KNOBSSSOT
    cat > "$tmpdir/src/enterprise_federation_posture.rs" <<'EFSSOT'
pub const ENTERPRISE_FEDERATION_CHECK_COUNT: usize = 5;
EFSSOT
    cat > "$tmpdir/SECURITY.md" <<'KNOBSTALE'
- The pinned SSOT (`src/security_profile.rs::KNOBS`) is **4 knobs** — see the deploy template.
Last updated: 2026-08-21 (`asi-hard` 4-knob hardened profile cross-referenced).
KNOBSTALE
    cat > "$tmpdir/docs/deploy/README.md" <<'KNOBSTALEDEPLOY'
This template layers the config-backed PE-1 knobs and the egress posture on top.
(That list is all **4** `KNOBS` entries.)
KNOBSTALEDEPLOY
    cat > "$tmpdir/docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md" <<'EFSTALE'
`run_posture` returns **0 iff all 6 checks pass, else 2**.
> Evidence note: the captures below PREDATE the last two checks and reflect the 4-check posture.
EFSTALE
    if knob_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — gate did NOT catch the stale asi-hard knob / EF check counts" >&2
        printf '%s\n' "$knob_out" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    for _want in \
        'ASI_HARD_PINNED_KNOB_COUNT: SECURITY.md:1 claims "4"' \
        'ASI_HARD_PINNED_KNOB_COUNT: SECURITY.md:2 claims "4"' \
        'ASI_HARD_PINNED_KNOB_COUNT: docs/deploy/README.md:2 claims "4"' \
        'ENTERPRISE_FEDERATION_CHECK_COUNT: docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md:1 claims "6"'
    do
        grep -qF "$_want" <<<"$knob_out" || {
            echo "FAIL: self-test — expected drift not flagged: $_want" >&2
            printf '%s\n' "$knob_out" >&2
            cd "$REPO_ROOT"; exit 1; }
    done
    # The `PE-1 knobs` prose must NOT match: a bare `([0-9]+) knobs`
    # anchor would capture the `1` out of `PE-1` and report phantom drift.
    # (Anchored on the SINGLE surviving rule name; #3248 item 3 collapsed the
    # pair, and the old `KNOBS): ...` suffix literal went dead with it.)
    if grep -qF 'ASI_HARD_PINNED_KNOB_COUNT: docs/deploy/README.md:1 claims' <<<"$knob_out"; then
        echo "FAIL: self-test — the knob rule falsely matched 'PE-1 knobs' prose" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    # The cert doc's EVIDENCE NOTE (a true record of a past capture) must
    # NOT be re-pointed at the canonical.
    if grep -qF 'ENTERPRISE_FEDERATION_CHECK_COUNT: docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md:2' <<<"$knob_out"; then
        echo "FAIL: self-test — the EF check rule falsely flagged a historical evidence note" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test — asi-hard KNOBS + EF check-count rules REJECT stale counts, spare 'PE-1 knobs' and the evidence note"

    # ---- CONTROL: the canonical counts (3 knobs / 5 checks) PASS.
    cat > "$tmpdir/SECURITY.md" <<'KNOBGOOD'
- The pinned SSOT (`src/security_profile.rs::KNOBS`) is **3 knobs** — see the deploy template.
Last updated: 2026-08-21 (`asi-hard` 3-knob hardened profile cross-referenced).
KNOBGOOD
    cat > "$tmpdir/docs/deploy/README.md" <<'KNOBGOODDEPLOY'
This template layers the config-backed PE-1 knobs and the egress posture on top.
(That list is all **3** `KNOBS` entries.)
KNOBGOODDEPLOY
    cat > "$tmpdir/docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md" <<'EFGOOD'
`run_posture` returns **0 iff all 5 checks pass, else 2**.
EFGOOD
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test — the knob / EF check rules fired on the CANONICAL counts" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test — the canonical asi-hard knob (3) + EF check (5) counts PASS"

    # ---- #3248 item 4: boot-banner `schema=vNN` in a `#`-prefixed transcript.
    # Fixture canonical: schema 53. The `#   db:` transcript line opens with
    # a `#` that the markdown-heading guard would treat as a heading, so the
    # banner check must run past that guard (and past html `<pre>` markup),
    # tolerate spacing / case / code-span variants, and still spare dated
    # history. Lines 1,2,6 (md), the html line and the cursor.md line are
    # STALE and must be flagged; lines 3,4,5 must NOT be.
    mkdir -p "$tmpdir/docs/integrations"
    cat > "$tmpdir/docs/integrations/README.md" <<'BOOTBANNER'
#   db:         /home/u/.claude/ai-memory.db (schema=v52, 161 memories)
#   db:         /home/u/.claude/ai-memory.db (schema = V52, 161 memories)
#   db:         /home/u/.claude/ai-memory.db (schema=v53, 161 memories)
**v0.6.3** boot sample: (schema=v19, 3 memories)
At the v0.6.3.1 release the banner showed (schema=v19, 3 memories)
#   db:         /home/u/.claude/ai-memory.db (schema=`v52`, 161 memories)
#   db:         /home/u/.claude/ai-memory.db (schema\=v52, 161 memories)
#   db:         /home/u/.claude/ai-memory.db (schema=**v52**, 161 memories)
#   db:         /home/u/.claude/ai-memory.db (schema=_v52_, 161 memories)
#   db:         /home/u/.claude/ai-memory.db (schema=``v52``, 161 memories)
BOOTBANNER
    printf '<pre># db: /x.db (schema=v52, 1 memories)</pre>\n' > "$tmpdir/docs/banner-fixture.html"
    # An integration page that is NOT in DOC_FILES: enrolled for this check only.
    printf '#   db:         /home/u/.claude/ai-memory.db (schema=v52, 161 memories)\n' > "$tmpdir/docs/integrations/cursor.md"
    bb_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) && {
        echo "FAIL: self-test #3248 - stale boot-banner schema=vNN not rejected" >&2; cd "$REPO_ROOT"; exit 1; }
    for _want in \
        'CURRENT_SCHEMA_VERSION: docs/integrations/README.md:1 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/integrations/README.md:2 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/integrations/README.md:6 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/integrations/README.md:7 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/integrations/README.md:8 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/integrations/README.md:9 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/integrations/README.md:10 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/banner-fixture.html:1 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/integrations/cursor.md:1 claims "52"'
    do grep -qF "$_want" <<<"$bb_out" || { echo "FAIL: self-test #3248 - not flagged: $_want" >&2; cd "$REPO_ROOT"; exit 1; }; done
    for _not in 'docs/integrations/README.md:3 ' 'docs/integrations/README.md:4 ' 'docs/integrations/README.md:5 '; do
        grep -qF "$_not" <<<"$bb_out" && { echo "FAIL: self-test #3248 - canonical/historical banner flagged: $_not" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    echo "PASS: self-test #3248 - boot-banner schema=vNN: stale REJECTED (md, html, spacing/case/code-span, escaped-equals/bold/italic/double-backtick markup, banner-only page), canonical and dated history ACCEPTED"
    rm -f "$tmpdir/docs/integrations/README.md" "$tmpdir/docs/integrations/cursor.md" "$tmpdir/docs/banner-fixture.html"

    # ---- #3248 item 4: the schema-version rule reads the .html surface and the
    # `schema_version: N` / `postgres schema | **vN**` / `Currently N (vX)`
    # anchors. Fixture canonical: schema 53. Stale lines must be flagged, the
    # canonical value, a capabilities-envelope pin and a PRIOR RELEASE card
    # must not be.
    mkdir -p "$tmpdir/docs"
    printf '# fixture ledger\ndocs/postgres-age-guide.md\tv52 rewrote the schema_version\t#3248 fixture history line\n' \
        > scripts/qc-allowlists/schema-claim-history.txt
    cat > "$tmpdir/docs/postgres-age-guide.md" <<'SCHEMAMD'
   `schema_version: 52`) or the `--json` report.
   `schema_version: 53`) or the `--json` report.
Clients that pin `schema_version: 2` keep receiving the v2 shape.
the server pinned the ladder at schema_version: 52 today
{"schema_version": 52, "tables": 35}
doctor reports schema_version=52 for this db
Tracks migration state. Current version: **52** (`CURRENT_SCHEMA_VERSION` in src/x.rs).
the in-process upgrade ladder up to schema v52 (the current `CURRENT_SCHEMA_VERSION`) as a side effect
# Expected: const CURRENT_SCHEMA_VERSION: i64 = 52;   (sqlite)
# Expected: const CURRENT_SCHEMA_VERSION: i32 = 53;   (postgres)
an unlisted wording: the ladder identifier schema_version sits at 52 on this host
history: v52 rewrote the schema_version table
{"schema_version": "3", "tier": "smart"}
SCHEMAMD
    cat > "$tmpdir/docs/CONFIG_SCHEMA.md" <<'SCHEMACFG'
| ai-memory postgres schema | **v52** | postgres ladder pinned in lockstep |
| ai-memory postgres schema | **v53** | postgres ladder pinned in lockstep |
SCHEMACFG
    cat > "$tmpdir/docs/schema-fixture.html" <<'SCHEMAHTML'
<td class="note"><strong>Currently 52 (v1.0.0)</strong>. Canonical: <code>CURRENT_SCHEMA_VERSION = 53</code></td>
<tr><td>Schema version (sqlite + postgres)</td><td class="num">v52</td><td class="src">Constant <code>CURRENT_SCHEMA_VERSION = 53</code> in x</td></tr>
<p><strong>Current version: 52 at v1.0.0</strong> (was 40 at v0.9.0)</p>
<p>Canonical: <code>CURRENT_SCHEMA_VERSION = 53</code></p>
<div class="eyebrow">&#9656; PRIOR RELEASE</div>
<div class="title">What's New in v0.5.0</div>
<p>Then <code>CURRENT_SCHEMA_VERSION = 40</code></p>
<p>filler line so the earlier release card has closed</p>
<p>filler line so the earlier release card has closed</p>
<p><strong>Schema version: v52 at v1.0.0</strong> (was v40 at v0.9.0)</p>
<span class="pill">v52 schema</span>
<text x="1" y="2">version = 52 (v1.0.0)</text>
<p><strong>Schema version: v53 at v1.0.0</strong></p>
<span class="pill">v53 schema</span>
<text x="1" y="2">version = 53 (v1.0.0)</text>
SCHEMAHTML
    sch_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) && {
        echo "FAIL: self-test #3248 - stale schema claims (md anchors + html) not rejected" >&2; cd "$REPO_ROOT"; exit 1; }
    for _want in \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:1 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/CONFIG_SCHEMA.md:1 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/schema-fixture.html:1 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/schema-fixture.html:2 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/schema-fixture.html:3 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/schema-fixture.html:10 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/schema-fixture.html:11 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/schema-fixture.html:12 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:4 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:5 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:6 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:7 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:8 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:9 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:11 claims "52"'
    do grep -qF "$_want" <<<"$sch_out" || { echo "FAIL: self-test #3248 - not flagged: $_want" >&2; cd "$REPO_ROOT"; exit 1; }; done
    for _not in \
        'docs/postgres-age-guide.md:2 ' 'docs/postgres-age-guide.md:3 ' \
        'docs/CONFIG_SCHEMA.md:2 ' \
        'docs/schema-fixture.html:4 ' 'docs/schema-fixture.html:7 ' \
        'docs/schema-fixture.html:13 ' 'docs/schema-fixture.html:14 ' 'docs/schema-fixture.html:15 ' \
        'docs/postgres-age-guide.md:10 ' 'docs/postgres-age-guide.md:12 ' 'docs/postgres-age-guide.md:13 '
    do grep -qF "$_not" <<<"$sch_out" && { echo "FAIL: self-test #3248 - canonical/pin/history line flagged: $_not" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    echo "PASS: self-test #3248 - schema-version rule: stale md anchors + html + json/bare/typed/pinned/unlisted wordings REJECTED; canonical, capability pin (value < 10), ledger history line and PRIOR RELEASE card ACCEPTED"
    # Ledger fail-closed controls: malformed, stale and missing ledgers go red.
    _led=scripts/qc-allowlists/schema-claim-history.txt
    cp "$_led" "$_led.keep"
    printf 'docs/postgres-age-guide.md\tneedle-without-issue-or-note\n' >> "$_led"
    _led_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 || true)
    grep -qF 'malformed entry' <<<"$_led_out" \
        || { echo "FAIL: self-test #3248 - malformed ledger entry not rejected" >&2; cd "$REPO_ROOT"; exit 1; }
    cp "$_led.keep" "$_led"
    # The needle names a number (v4242) so it is refused as stale, not as vacuous (#5699).
    printf 'docs/postgres-age-guide.md\tno such span anywhere v4242\t#3248 stale on purpose\n' >> "$_led"
    _led_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 || true)
    grep -qF 'STALE entry' <<<"$_led_out" \
        || { echo "FAIL: self-test #3248 - stale ledger entry not rejected" >&2; cd "$REPO_ROOT"; exit 1; }
    rm -f "$_led"
    _led_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        && { echo "FAIL: self-test #3248 - missing ledger not rejected" >&2; cd "$REPO_ROOT"; exit 1; }
    # The fixture tree already carries planted claims, so a non-zero exit alone
    # would pass with the missing-ledger check deleted (#4856): require the
    # ledger check's own message.
    grep -qF 'without its history ledger' <<<"$_led_out" \
        || { echo "FAIL: self-test #3248 - missing ledger rejected for another reason, not by the ledger check" >&2; cd "$REPO_ROOT"; exit 1; }
    mv "$_led.keep" "$_led"
    # A duplicate file+needle entry must FAIL, never silently overwrite (#4858).
    cp "$_led" "$_led.keep"
    tail -n 1 "$_led" >> "$_led"
    _led_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        && { echo "FAIL: self-test #4858 - duplicate ledger entry not rejected (rc 0)" >&2; cd "$REPO_ROOT"; exit 1; }
    grep -qF 'duplicate entry' <<<"$_led_out" \
        || { echo "FAIL: self-test #4858 - duplicate ledger entry rejected for another reason" >&2; cd "$REPO_ROOT"; exit 1; }
    mv "$_led.keep" "$_led"
    echo "PASS: self-test #4858 - duplicate ledger entry (same file + needle) REJECTED with 'duplicate entry'"
    echo "PASS: self-test #3248 - schema sweep closed-world: planted wrong wordings (md, json, bare, typed-const, html tagline/pill/svg) REJECTED; ledger history and canonical ACCEPTED; malformed, stale and missing ledger REJECTED"

    # ---- #3248 round 4 (#4849-#4855, #4845, #4846, #4844): wordings the sweep
    # missed. Fixture canonical: schema 53. Every line below marked REJECT
    # carries a stale 52 (or 51 in a transition) and must be flagged by line
    # number; every line marked ACCEPT must not. Red without the round-4 gate
    # changes: each REJECT line passed green before them.
    printf 'docs/postgres-age-guide.md\tCURRENT_SCHEMA_VERSION 49→50\t#3248 fixture past bump\n' \
        > scripts/qc-allowlists/schema-claim-history.txt
    # Ledgered history written in a shape the engine folds before matching must stay
    # exempt in every view (#5334 doubled space; the ledger needle is matched against the
    # span as the engine saw it, folded the same way). A needle cannot hold a tab: the
    # ledger is tab-separated.
    printf 'docs/postgres-age-guide.md\tsteps  v40 → v57\t#5334 ledgered doubled-space history\n' \
        >> scripts/qc-allowlists/schema-claim-history.txt
    # The marker-folded markdown view (#5261) must keep the exemption too (#5335): a
    # needle with a code span or bold markers sits inside the span only once folded.
    printf 'docs/postgres-age-guide.md\tsteps `v40 -> v59`\t#5335 ledgered code-span history\n' \
        >> scripts/qc-allowlists/schema-claim-history.txt
    printf 'docs/postgres-age-guide.md\t| Schema version | **v58** |\t#5335 ledgered bold history\n' \
        >> scripts/qc-allowlists/schema-claim-history.txt
    # A needle with BOTH a doubled space and a marker is exempt only when the whitespace
    # fold runs before the marker fold: the folded view has one space, so folding markers
    # out of the raw needle (two spaces) would not sit inside it (#5390).
    printf 'docs/postgres-age-guide.md\tsteps  **v40** → v60\t#5390 ledgered doubled-space bold history\n' \
        >> scripts/qc-allowlists/schema-claim-history.txt
    cat > "$tmpdir/docs/postgres-age-guide.md" <<'R4MD'
The current `CURRENT_SCHEMA_VERSION` is
52 on both backends.
The current `CURRENT_SCHEMA_VERSION` is
53 on both backends.
{"schema_version":52,"ok":true}
{"schema_version":53,"ok":true}
the `CURRENT_SCHEMA_VERSION` constant (#2555) is 52
the `CURRENT_SCHEMA_VERSION` constant (#2555) is 53
schema_version at v1.0.0: 52
schema_version at v1.0.0: 53
bumps `CURRENT_SCHEMA_VERSION` 51 → 52 on both
bumps `CURRENT_SCHEMA_VERSION` 52 -> 53 on both
past CURRENT_SCHEMA_VERSION 49→50 is ledgered history
| Schema version | v52 |
| Schema version | **v53** |
the current v1.0.0 substrate has advanced to schema **52**
the current v1.0.0 substrate has advanced to schema **53**
> **Current release:** v1.0.0 (schema v52 on `release/v1.0.0`, 104 tools)
> **Current release:** v1.0.0 (schema v53 on `release/v1.0.0`, 104 tools)
the value is read from `CURRENT_SCHEMA_VERSION` in
`src/storage/migrations.rs`); an older DB is brought up to v52
the value is read from `CURRENT_SCHEMA_VERSION` in
`src/storage/migrations.rs`); an older DB is brought up to v53
probe: `CURRENT_SCHEMA_VERSION` (#2555) at v1.0.0 is
v52 on this build.
probe: `CURRENT_SCHEMA_VERSION` (#2555) at v1.0.0 is
v53 on this build.
a v0.8.x DB steps  
	v40 → v52 on boot.
a v0.8.x DB steps  
	v40 → v53 on boot.
a v0.8.x DB steps v40->v52 on boot.
a v0.8.x DB steps v40->v53 on boot.
probe: `CURRENT_SCHEMA_VERSION` is

v52 was the schema before #2555.
a v0.8.x DB steps  v40 → v52 on boot.
a v0.8.x DB steps  v40 → v53 on boot.
a v0.8.x DB steps	v40 → v52 on boot.
a v0.8.x DB steps	v40 → v53 on boot.
re-stamped to v1.0.0  (schema v52)
re-stamped to v1.0.0  (schema v53)
Schema v52  (was v51)
Schema v53  (was v51)
Current version:	52 at v1.0.0
Current version:	53 at v1.0.0
a v0.8.x DB steps **v40 → v52** on boot.
a v0.8.x DB steps **v40 → v53** on boot.
a v0.8.x DB steps `v40 -> v52` on boot.
a v0.8.x DB steps `v40 -> v53` on boot.
a v0.6 DB steps  v40 → v57 on boot.
a v0.6 DB steps `v40 -> v59` on boot.
| Schema version | **v58** |
See CURRENT_SCHEMA_VERSION</p>
52 tools ship here.
See CURRENT_SCHEMA_VERSION
<p>52 tools ship here.</p>
a v0.8.x DB steps _v40 -> v52_ on boot.
a v0.8.x DB steps _v40 -> v53_ on boot.
a v0.8.x DB steps v4_0 -> v52 on boot.
a v0.8.x DB steps __v40 -> v52__ on boot.
re-stamped to v1.0.0	(schema v52)
re-stamped to v1.0.0	(schema v53)
Schema v52	(was v51)
Schema v53	(was v51)
Current version:  52 at v1.0.0
Current version:  53 at v1.0.0
a v0.8.x DB steps **v40 →
v52** on boot.
a v0.8.x DB steps **v40 →
v53** on boot.
a v0.8.x DB steps `v40 ->
v52` on boot.
a v0.8.x DB steps `v40 ->
v53` on boot.
| Schema version | _v52_ |
| Schema version | _v53_ |
a v0.8.x DB steps **v40** →
**v52** on boot.
a v0.8.x DB steps **v40** →
**v53** on boot.
a v0.6 DB steps  **v40** → v60 on boot.
R4MD
    cat > "$tmpdir/docs/schema-fixture.html" <<'R4HTML'
<span class="pill">v52&nbsp;schema</span>
<span class="pill">v53&nbsp;schema</span>
<p><strong>Schema v52</strong> (was v33 at v0.6.4)</p>
<p><strong>Schema v53</strong> (was v33 at v0.6.4)</p>
<p><strong>The pair is re-stamped to v1.0.0 (schema v52);</strong></p>
<p><strong>The pair is re-stamped to v1.0.0 (schema v53);</strong></p>
<div class="stat-item"><span class="stat-num">v52</span><span class="stat-label">Schema version (v1.0.0)</span></div>
<div class="stat-item"><span class="stat-num">v53</span><span class="stat-label">Schema version (v1.0.0)</span></div>
<p>steps <strong>v40&nbsp;&rarr;&nbsp;v52</strong> on the first</p>
<p>steps <strong>v40&nbsp;&rarr;&nbsp;v53</strong> on the first</p>
<p>v52 current (v58–v71 add the typed-cognition layer)</p>
<p>v53 current (v58–v71 add the typed-cognition layer)</p>
<p>an older DB steps to <strong>v52</strong> on the first ai-memory serve after the upgrade</p>
<p>an older DB steps to <strong>v53</strong> on the first ai-memory serve after the upgrade</p>
<p>(a v0.8.x DB steps
<strong>v40&nbsp;&rarr;&nbsp;v52</strong>; a v0.7.x DB)</p>
<p>(a v0.8.x DB steps
<strong>v40&nbsp;&rarr;&nbsp;v53</strong>; a v0.7.x DB)</p>
<p>(a v0.8.x DB steps
<strong>
v40&nbsp;&rarr;&nbsp;v52</strong>)</p>
<p>(a v0.8.x DB steps
<strong>
v40&nbsp;&rarr;&nbsp;v53</strong>)</p>
<p>(a v0.8.x DB steps <strong>v40&rarr;v52</strong>)</p>
<p>(a v0.8.x DB steps <strong>v40&rarr;v53</strong>)</p>
<p>(a v0.8.x DB steps
<strong>
<em>
<span>
v40&nbsp;&rarr;&nbsp;v52</span></em></strong>)</p>
<p>(a v0.8.x DB steps
<strong>
<em>
<span>
v40&nbsp;&rarr;&nbsp;v53</span></em></strong>)</p>
<h3><code>CURRENT_SCHEMA_VERSION</code></h3>
<div>
<ul>
<li>
<p>
v52 added the audit table.</p>
<p>See CURRENT_SCHEMA_VERSION</p>
</div>
<div>
<p>52 tools ship today.</p>
<p>The live CURRENT_SCHEMA_VERSION is
<br>
52 on both backends.</p>
<p>The live CURRENT_SCHEMA_VERSION is
<br>
53 on both backends.</p>
<td>
<code>CURRENT_SCHEMA_VERSION</code>
</td>
<td>
52</td>
<td>
<code>CURRENT_SCHEMA_VERSION</code>
</td>
<td>
53</td>
<p>(a v0.8.x DB steps
<br>
v40&nbsp;&rarr;&nbsp;v52 on boot.)</p>
<p>(a v0.8.x DB steps
<br>
v40&nbsp;&rarr;&nbsp;v53 on boot.)</p>
<p>(CURRENT_SCHEMA_VERSION is
<strong>
<em>
<span>
<a>
v52</a></span></em></strong>)</p>
<p>(CURRENT_SCHEMA_VERSION is
<strong>
<em>
<span>
v52</span></em></strong>)</p>
<p>See CURRENT_SCHEMA_VERSION</p>
<p>52 tools ship today.</p>
<p>The CURRENT_SCHEMA_VERSION is
52 on both backends.</p>
<p>The CURRENT_SCHEMA_VERSION is
53 on both backends.</p>
See CURRENT_SCHEMA_VERSION
<p>52 tools ship here.</p>
<p>See CURRENT_SCHEMA_VERSION</p>
52 tools ship today.
<p>a</p><p>The CURRENT_SCHEMA_VERSION is
52 on both backends.</p>
See CURRENT_SCHEMA_VERSION<p>
52 tools ship here.
<p>a v0.8.x DB steps `v40 -> v52` on boot.</p>
<p>a v0.8.x DB steps `v40 ->
v52` on boot.</p>
<p>See CURRENT_SCHEMA_VERSION
</p>52 tools ship here.
R4HTML
    # #5196: every block tag, opening and closing, stops the look-back; every inline or
    # in-row tag does not. One triple per tag (subject, tag-only line, value). block-fixture.html
    # must raise nothing; block-control.html (same triples, inline tags) must flag every value.
    : > "$tmpdir/docs/block-fixture.html"; : > "$tmpdir/docs/block-control.html"
    for _bt in p div li ul ol tr table h1 h2 h3 h4 h5 h6 section P 'div class="x"' \
               /p /div /li /ul /ol /tr /table /h1 /h2 /h3 /h4 /h5 /h6 /section /DIV; do
        printf '<i>See CURRENT_SCHEMA_VERSION</i>\n<%s>\n52 rows.\n' "$_bt" >> "$tmpdir/docs/block-fixture.html"
    done
    # pre, link and track (lines 48, 51, 54) begin with p, li and tr but are not block
    # tags: they pin the trailing \b of BLOCK_TAG, without which each would stop the
    # look-back and hide the inline subject's 52 (#5419).
    for _bt in em span strong a code b br td th /td /th /em /span /strong /br pre link track; do
        printf '<i>See CURRENT_SCHEMA_VERSION</i>\n<%s>\n52 rows.\n' "$_bt" >> "$tmpdir/docs/block-control.html"
    done
    # The same inline subject followed by a value line that OPENS with pre, link or track
    # (lines 56, 58, 60): none is a block tag, so the #5199 reset must not fire and the
    # 52 is joined. They pin the trailing \b of BLOCK_OPEN (#5701).
    for _bt in pre link track; do
        printf '<i>See CURRENT_SCHEMA_VERSION</i>\n<%s>52 rows.\n' "$_bt" >> "$tmpdir/docs/block-control.html"
    done
    # dd and dt (lines 61-72, values on 63, 66, 69, 72) are not in BLOCK_TAG: a tag-only
    # dd / dt line does not stop the look-back, so the inline subject's 52 is still joined
    # and flagged. This pins the current fail-closed reading; moving dd / dt into
    # BLOCK_TAG is the open #5229 question and must change these cells deliberately.
    for _bt in dd dt /dd /dt; do
        printf '<i>See CURRENT_SCHEMA_VERSION</i>\n<%s>\n52 rows.\n' "$_bt" >> "$tmpdir/docs/block-control.html"
    done
    # #5700: a label/value card is one claim across two block elements. A value block
    # whose whole text is one ladder number (52, v52) is read with the block before it
    # (lines 2, 4, 14 flag; a list item that is only a number is refused the same way,
    # fail-closed); a transition split over two blocks is still joined by its anchor
    # (line 6 flags, line 8 is canon). A block with words after its number is a new
    # claim of its own, so the #5199 reset holds for it (line 12).
    cat > "$tmpdir/docs/card-fixture.html" <<'R4CARD'
<div class="stat"><div class="label">CURRENT_SCHEMA_VERSION</div>
<div class="value">52</div></div>
<li><strong>CURRENT_SCHEMA_VERSION</strong></li>
<li>52</li>
<div>a v0.8.x DB steps</div>
<div>v40 -&gt; v52 on boot.</div>
<div>a v0.8.x DB steps</div>
<div>v40 -&gt; v53 on boot.</div>
<div class="label">CURRENT_SCHEMA_VERSION</div>
<div class="value">53</div>
<p>See CURRENT_SCHEMA_VERSION</p>
<p>52 tools ship today.</p>
<div class="label">CURRENT_SCHEMA_VERSION</div>
<div class="value">v52</div>
R4CARD
    r4_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) && {
        echo "FAIL: self-test #3248 r4 - stale wordings not rejected" >&2; cd "$REPO_ROOT"; exit 1; }
    for _want in \
        'docs/postgres-age-guide.md:2 claims "52"' \
        'docs/postgres-age-guide.md:5 claims "52"' \
        'docs/postgres-age-guide.md:7 claims "52"' \
        'docs/postgres-age-guide.md:9 claims "52"' \
        'docs/postgres-age-guide.md:11 claims "52"' \
        'docs/postgres-age-guide.md:14 claims "52"' \
        'docs/postgres-age-guide.md:16 claims "52"' \
        'docs/postgres-age-guide.md:18 claims "52"' \
        'docs/schema-fixture.html:1 claims "52"' \
        'docs/schema-fixture.html:3 claims "52"' \
        'docs/schema-fixture.html:5 claims "52"' \
        'docs/schema-fixture.html:7 claims "52"' \
        'docs/schema-fixture.html:9 claims "52"' \
        'docs/schema-fixture.html:11 claims "52"' \
        'docs/schema-fixture.html:13 claims "52"' \
        'docs/schema-fixture.html:16 claims "52"' \
        'docs/postgres-age-guide.md:21 claims "52"' \
        'docs/postgres-age-guide.md:25 claims "52"' \
        'docs/postgres-age-guide.md:29 claims "52"' \
        'docs/schema-fixture.html:21 claims "52"' \
        'docs/postgres-age-guide.md:32 claims "52"' \
        'docs/postgres-age-guide.md:37 claims "52"' \
        'docs/postgres-age-guide.md:39 claims "52"' \
        'docs/schema-fixture.html:25 claims "52"' \
        'docs/schema-fixture.html:31 claims "52"' \
        'docs/schema-fixture.html:49 claims "52"' \
        'docs/schema-fixture.html:57 claims "52"' \
        'docs/schema-fixture.html:65 claims "52"' \
        'docs/block-control.html:3 claims "52"' \
        'docs/block-control.html:6 claims "52"' \
        'docs/block-control.html:9 claims "52"' \
        'docs/block-control.html:12 claims "52"' \
        'docs/block-control.html:15 claims "52"' \
        'docs/block-control.html:18 claims "52"' \
        'docs/block-control.html:21 claims "52"' \
        'docs/block-control.html:24 claims "52"' \
        'docs/block-control.html:27 claims "52"' \
        'docs/block-control.html:30 claims "52"' \
        'docs/block-control.html:33 claims "52"' \
        'docs/block-control.html:36 claims "52"' \
        'docs/block-control.html:39 claims "52"' \
        'docs/block-control.html:42 claims "52"' \
        'docs/block-control.html:45 claims "52"' \
        'docs/block-control.html:48 claims "52"' 'docs/block-control.html:51 claims "52"' \
        'docs/block-control.html:54 claims "52"' \
        'docs/block-control.html:56 claims "52"' 'docs/block-control.html:58 claims "52"' \
        'docs/block-control.html:60 claims "52"' \
        'docs/block-control.html:63 claims "52"' 'docs/block-control.html:66 claims "52"' \
        'docs/block-control.html:69 claims "52"' 'docs/block-control.html:72 claims "52"' \
        'docs/schema-fixture.html:79 claims "52"' \
        'docs/schema-fixture.html:83 claims "52"' \
        'docs/schema-fixture.html:91 claims "52"' \
        'docs/schema-fixture.html:93 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:55 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:57 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:58 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:61 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:62 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:64 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:66 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:69 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:73 claims "52"' \
        'docs/postgres-age-guide.md:76 claims "52"' \
        'docs/postgres-age-guide.md:79 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:41 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:43 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:45 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:47 claims "52"' \
        'CURRENT_SCHEMA_VERSION: docs/postgres-age-guide.md:49 claims "52"' \
        'docs/card-fixture.html:2 claims "52"' 'docs/card-fixture.html:4 claims "52"' \
        'docs/card-fixture.html:6 claims "52"' 'docs/card-fixture.html:14 claims "52"'
    do grep -qF "$_want" <<<"$r4_out" || { echo "FAIL: self-test #3248 r4 - not flagged: $_want" >&2; cd "$REPO_ROOT"; exit 1; }; done
    for _not in \
        'docs/postgres-age-guide.md:3 ' 'docs/postgres-age-guide.md:4 ' \
        'docs/postgres-age-guide.md:6 ' 'docs/postgres-age-guide.md:8 ' \
        'docs/postgres-age-guide.md:10 ' 'docs/postgres-age-guide.md:12 ' \
        'docs/postgres-age-guide.md:13 ' 'docs/postgres-age-guide.md:15 ' \
        'docs/postgres-age-guide.md:17 ' 'docs/postgres-age-guide.md:19 ' \
        'docs/schema-fixture.html:2 ' 'docs/schema-fixture.html:4 ' \
        'docs/schema-fixture.html:6 ' 'docs/schema-fixture.html:8 ' \
        'docs/schema-fixture.html:10 ' 'docs/schema-fixture.html:12 ' 'docs/schema-fixture.html:14 ' \
        'docs/schema-fixture.html:15 ' 'docs/schema-fixture.html:17 ' 'docs/schema-fixture.html:18 ' \
        'docs/postgres-age-guide.md:20 ' 'docs/postgres-age-guide.md:22 ' 'docs/postgres-age-guide.md:23 ' \
        'docs/postgres-age-guide.md:27 ' 'docs/postgres-age-guide.md:31 ' 'docs/schema-fixture.html:24 ' \
        'docs/postgres-age-guide.md:33 ' 'docs/schema-fixture.html:26 ' \
        'docs/postgres-age-guide.md:36 ' 'docs/schema-fixture.html:36 ' \
        'docs/schema-fixture.html:42 ' \
        'docs/postgres-age-guide.md:38 ' 'docs/postgres-age-guide.md:40 ' 'docs/schema-fixture.html:46 ' \
        'docs/schema-fixture.html:52 ' 'docs/schema-fixture.html:62 ' 'docs/schema-fixture.html:68 ' \
        'docs/schema-fixture.html:74 ' 'docs/block-fixture.html:' \
        'docs/schema-fixture.html:81 ' 'docs/schema-fixture.html:85 ' 'docs/schema-fixture.html:87 ' 'docs/schema-fixture.html:89 ' 'docs/schema-fixture.html:94 ' 'docs/postgres-age-guide.md:59 ' 'docs/postgres-age-guide.md:60 ' \
        'docs/postgres-age-guide.md:63 ' 'docs/postgres-age-guide.md:65 ' 'docs/postgres-age-guide.md:67 ' \
        'docs/postgres-age-guide.md:71 ' 'docs/postgres-age-guide.md:75 ' \
        'docs/postgres-age-guide.md:42 ' 'docs/postgres-age-guide.md:44 ' 'docs/postgres-age-guide.md:46 ' \
        'docs/postgres-age-guide.md:48 ' 'docs/postgres-age-guide.md:50 ' 'docs/postgres-age-guide.md:51 ' \
        'docs/postgres-age-guide.md:52 ' 'docs/postgres-age-guide.md:53 ' \
        'docs/postgres-age-guide.md:77 ' \
        'docs/postgres-age-guide.md:81 ' \
        'docs/postgres-age-guide.md:82 ' \
        'docs/schema-fixture.html:96 ' \
        'docs/schema-fixture.html:98 ' \
        'docs/card-fixture.html:8 ' 'docs/card-fixture.html:10 ' 'docs/card-fixture.html:12 '
    do grep -qF "$_not" <<<"$r4_out" && { echo "FAIL: self-test #3248 r4 - canonical/history line flagged: $_not" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    grep -qF 'STALE entry' <<<"$r4_out" && { echo "FAIL: self-test #3248 r4 - a ledger entry reported STALE although its line is present" >&2; cd "$REPO_ROOT"; exit 1; }
    echo "PASS: self-test #4850 - claim wrapped across two lines: planted 52 REJECTED, 53 ACCEPTED"
    echo "PASS: self-test #5026/#5080 - anchor wrapped across two lines (steps / v40 -> v52) and identifier value more than 60 chars after the identifier: planted 52 REJECTED, 53 ACCEPTED"
    echo "PASS: self-test #4511-R5 - wrapped claim with an issue ref / release triple in the subject tail, whitespace at the wrap point, and a tag-only middle line: planted 52 REJECTED, 53 ACCEPTED"
    echo "PASS: self-test #5140 - steps anchor with two spaces or a tab before the FROM version: planted 52 REJECTED, 53 ACCEPTED"
    echo "PASS: self-test #5154/#5196 - html look-back stops at every block-boundary tag, opening and closing (p div li ul ol tr table h1-h6 section, any case, with attributes): the unrelated 52 is not joined; an inline, br or table-cell tag-only line does not stop it (52 REJECTED)"
    echo "PASS: self-test #5199 - two adjacent html block elements are two claims: a paragraph ending with the identifier does not join the next paragraph's 52 (also when the next line opens with a block tag, and when the previous line ends with a closing block tag and the next line carries no tag); a closing tag in the MIDDLE of the previous line does not cut a claim wrapped inside the next paragraph; a claim wrapped inside one paragraph is still joined (52 REJECTED, 53 ACCEPTED)"
    echo "PASS: self-test #5200/#5339 - ident-less anchors (re-stamped to v1.0.0 (schema vN), Schema vN (was vM), Current version: N at v1.0.0) each match a markdown claim in BOTH a doubled-space and a tab variant: planted 52 REJECTED, 53 ACCEPTED"
    echo "PASS: self-test #5419 - a tag-only line whose tag only begins like a block tag (pre, link, track) does not stop the look-back from the inline subject (52 REJECTED); pins the trailing \\b of BLOCK_TAG"
    echo "PASS: self-test #5701 - a value line that opens with a tag that only begins like a block tag (pre, link, track) is not a new block: the inline subject is joined (52 REJECTED); pins the trailing \\b of BLOCK_OPEN"
    echo "PASS: self-test #5229 pin - a tag-only dd / dt line (open or closing) does not stop the look-back from the inline subject (52 REJECTED): the fail-closed reading of dd and dt is pinned until #5229 is decided"
    echo "PASS: self-test #5700 - a label/value card is one claim: a value block that is only a ladder number (52, v52) after the identifier block is joined (52 REJECTED, 53 ACCEPTED; a bare-number list item is refused the same way, fail-closed); a steps transition split over two blocks is joined by its anchor (52 REJECTED, 53 ACCEPTED); a block with words after its number keeps the #5199 reset"
    echo "PASS: self-test #5337 - join boundaries pinned: a line ending with an OPENING block tag still joins (52 REJECTED), markdown is not tag-aware (a closing tag at the end of a markdown line, or an opening tag at the start of the next, still joins; 52 REJECTED), html literal backticks are not folded (documented bound)"
    echo "PASS: self-test #5340 - a markdown transition in bold or a code span wrapped across a line break (steps **v40 -> / v52**): planted 52 REJECTED, 53 ACCEPTED"
    echo "PASS: self-test #5386 - a bare underscore-emphasis table cell (| Schema version | _v52_ |): planted 52 REJECTED, 53 ACCEPTED; pins the trailing underscore arm of MARKS"
    echo "PASS: self-test #5387 - a markdown transition with markers on BOTH versions wrapped across a line break (steps **v40** -> / **v52**): planted 52 REJECTED, 53 ACCEPTED; pins the fold of the continuation line"
    echo "PASS: self-test #5390 - a ledger needle with BOTH a doubled space and a marker stays exempt (the whitespace fold runs before the marker fold); no STALE row"
    echo "PASS: self-test #5388 - html literal backticks wrapped across a line break are NOT joined (the marker fold of the join is markdown-only)"
    echo "PASS: self-test #5389 - a line that OPENS with a closing block tag (</p>52 tools) does not join the previous line's identifier"
    echo "PASS: self-test #5261/#5338 - markdown steps anchor wrapped in bold, a code span or underscore emphasis (steps **v40 -> v52**, a backtick span, _v40 -> v52_, __v40 -> v52__): planted 52 REJECTED, 53 ACCEPTED; an identifier with an inner underscore (v4_0) is not rewritten by the fold"
    echo "PASS: self-test #5195 - a claim wrapped across a <br> line or split across table cells is still joined: planted 52 REJECTED, 53 ACCEPTED"
    echo "PASS: self-test #5196 - the look-back bound is pinned both ways: 3 inline tag-only lines join (52 REJECTED), 4 do not"
    echo "PASS: self-test #4511-R6 - html look-back skips up to 3 tag-only lines (52 REJECTED, 53 ACCEPTED), stops past 3, and markdown never looks back past a blank line"
    echo "PASS: self-test #4851 - compact json schema_version:52 REJECTED, :53 ACCEPTED"
    echo "PASS: self-test #4852 - issue ref / release triple between identifier and value: planted 52 REJECTED, 53 ACCEPTED"
    echo "PASS: self-test #4853 - transition 51 -> 52 REJECTED (TO side), 52 -> 53 ACCEPTED, ledgered 49→50 history ACCEPTED"
    echo "PASS: self-test #4854 - html pill with a non-breaking space REJECTED, canonical ACCEPTED"
    echo "PASS: self-test #4855 - ident-less table row | Schema version | v52 | REJECTED, **v53** ACCEPTED"
    echo "PASS: self-test #4849 - drifted current-state wording (v1.0.0 substrate, bold value) REJECTED, canonical ACCEPTED"
    echo "PASS: self-test #4844/#4845/#4846 - ROADMAP header parenthetical, at-a-glance card + stat tile, compliance tagline, index upgrade paragraph: stale REJECTED, canonical ACCEPTED"
    rm -f "$tmpdir/docs/postgres-age-guide.md" "$tmpdir/docs/schema-fixture.html"
    rm -f "$tmpdir/docs/block-fixture.html" "$tmpdir/docs/block-control.html" "$tmpdir/docs/card-fixture.html"
    rm -f "$tmpdir/docs/CONFIG_SCHEMA.md" "$tmpdir/docs/schema-fixture.html"

    # ---- #5699: a ledger needle must name the ladder number it exempts. A needle
    # that folds to nothing (markers, whitespace, format characters) once sat inside
    # every span of its file, so one such row exempted every claim and could never
    # go stale. Rows 1-3, 19-21 and 22-23 are real needles; rows 4-18 are each refused by
    # line number (row 17 is a fullwidth digit, not an ASCII one; row 18 is an empty
    # needle cell, the format validator's arm). The planted claim on line 1 must still
    # be flagged; a bold needle must not shield the plain claim on line 3; a needle
    # without the hit's number as a whole number (Schema v5, #152, #521) must not shield 52;
    # a bold history wrapped across two lines (lines 8-9) stays exempt. Rows 22-23
    # are bold needles whose only candidate is a claim the bold needle does not
    # spell: a code-span v59 seen only in the marker-folded view (line 10), and a
    # plain v58 in an html file, which has no folded view. Both are flagged and both
    # rows are reported STALE.
    _v=scripts/qc-allowlists/schema-claim-history.txt
    {
        printf 'docs/postgres-age-guide.md\tSchema **v58**\t#5699 ledgered bold history\n'
        printf 'docs/postgres-age-guide.md\tSchema version  | **v60**\t#5390 doubled-space table history\n'
        printf 'docs/postgres-age-guide.md\tSchema v5\t#5699 a digit that is not the value\n'
        printf 'docs/postgres-age-guide.md\t**\t#5699 vacuous\n'
        printf 'docs/postgres-age-guide.md\t``\t#5699 vacuous\n'
        printf 'docs/postgres-age-guide.md\t_\t#5699 vacuous\n'
        printf 'docs/postgres-age-guide.md\t__\t#5699 vacuous\n'
        printf 'docs/postgres-age-guide.md\t*_*\t#5699 vacuous\n'
        printf 'docs/postgres-age-guide.md\t** **\t#5699 vacuous\n'
        printf 'docs/postgres-age-guide.md\t**\xc2\xa0**\t#5699 vacuous NBSP\n'
        printf 'docs/postgres-age-guide.md\t**\xe2\x80\x8b**\t#5699 vacuous ZWSP\n'
        printf 'docs/postgres-age-guide.md\t`\xe3\x80\x80`\t#5699 vacuous ideographic space\n'
        printf 'docs/postgres-age-guide.md\t\xef\xbb\xbf\t#5699 vacuous BOM\n'
        printf 'docs/postgres-age-guide.md\t...\t#5699 vacuous punctuation\n'
        printf 'docs/postgres-age-guide.md\t\xe2\x86\x92\t#5699 vacuous arrow\n'
        printf 'docs/postgres-age-guide.md\tschema\t#5699 vacuous word\n'
        printf 'docs/postgres-age-guide.md\t**\xef\xbc\x95**\t#5699 vacuous fullwidth digit\n'
        printf 'docs/postgres-age-guide.md\t\t#5699 empty needle cell\n'
        printf 'docs/postgres-age-guide.md\tCURRENT_SCHEMA_VERSION constant (#152)\t#5699 52 only inside 152\n'
        printf 'docs/postgres-age-guide.md\tCURRENT_SCHEMA_VERSION constant (#521)\t#5699 52 only inside 521\n'
        printf 'docs/postgres-age-guide.md\tsteps **v40 -> v61**\t#5699 ledgered bold history wrapped\n'
        printf 'docs/postgres-age-guide.md\tSchema **v59**\t#5699 bold needle, code-span line\n'
        printf 'docs/vacuous-fixture.html\tSchema **v58**\t#5699 bold needle, html line\n'
    } > "$_v"
    cat > "$tmpdir/docs/postgres-age-guide.md" <<'R5MD'
The CURRENT_SCHEMA_VERSION is 52 here.
Schema **v58** (was v51)
Schema v58 (was v51)
| Schema version  | **v60** |
Schema v52 (was v51)
the CURRENT_SCHEMA_VERSION constant (#152) is 52
the CURRENT_SCHEMA_VERSION constant (#521) is 52
a v0.6 DB steps **v40 ->
v61** on boot.
Schema `v59` (was v51)
R5MD
    printf '<p>Schema v58 (was v51)</p>\n' > "$tmpdir/docs/vacuous-fixture.html"
    _v_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        && { echo "FAIL: self-test #5699 - vacuous ledger needles not rejected (rc 0)" >&2; cd "$REPO_ROOT"; exit 1; }
    for _want in \
        'docs/postgres-age-guide.md:1 claims "52"' \
        'docs/postgres-age-guide.md:3 claims "58"' \
        'docs/postgres-age-guide.md:5 claims "52"' \
        'docs/postgres-age-guide.md:6 claims "52"' \
        'docs/postgres-age-guide.md:7 claims "52"' \
        'docs/postgres-age-guide.md:10 claims "59"' 'docs/vacuous-fixture.html:1 claims "58"' \
        'line 22 (docs/postgres-age-guide.md no longer carries "Schema **v59**")' \
        'line 23 (docs/vacuous-fixture.html no longer carries "Schema **v58**")' \
        'no longer carries "Schema v5")' \
        'no longer carries "CURRENT_SCHEMA_VERSION constant (#152)")' \
        'no longer carries "CURRENT_SCHEMA_VERSION constant (#521)")'
    do grep -qF "$_want" <<<"$_v_out" || { echo "FAIL: self-test #5699 - not flagged: $_want" >&2; cd "$REPO_ROOT"; exit 1; }; done
    for _n in 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do
        grep -qF "malformed entry at line $_n \"vacuous needle" <<<"$_v_out" \
            || { echo "FAIL: self-test #5699 - vacuous ledger needle at line $_n not refused by name" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    grep -qF 'malformed entry at line 18 ' <<<"$_v_out" \
        || { echo "FAIL: self-test #5699 - empty needle cell at line 18 not refused" >&2; cd "$REPO_ROOT"; exit 1; }
    for _not in 'docs/postgres-age-guide.md:2 ' 'docs/postgres-age-guide.md:4 ' \
        'docs/postgres-age-guide.md:8 ' 'docs/postgres-age-guide.md:9 ' \
        'docs/postgres-age-guide.md no longer carries "Schema **v58**")' 'no longer carries "Schema version  | **v60**")' \
        'no longer carries "steps **v40 -> v61**")'
    do grep -qF "$_not" <<<"$_v_out" && { echo "FAIL: self-test #5699 - ledgered history flagged or reported stale: $_not" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    echo "PASS: self-test #5699 - a ledger needle that names no ladder number (markers only, mixed markers, markers with a space / NBSP / ZWSP / ideographic space, a BOM, punctuation, an arrow, a bare word) is REFUSED by line number; the planted 52 is still REJECTED; a bold needle shields its own bold line but not a plain v58 on another line, a code-span v59, or a plain v58 in an html file; a needle without the hit's number as a whole number (Schema v5, #152, #521) does not shield it and is reported STALE; a ledgered bold transition wrapped across two lines stays exempt"
    echo "PASS: self-test #5390 - the whitespace-folded needle form is pinned: Schema version  | **v60** (doubled space) exempts its table row only through the whitespace fold"
    rm -f "$tmpdir/docs/postgres-age-guide.md" "$tmpdir/docs/vacuous-fixture.html"
    printf '# fixture ledger (comment-only)\n' > scripts/qc-allowlists/schema-claim-history.txt

    # ---- #5808: a ledger needle must carry subject text beyond the value. A needle
    # that is the bare value (or the value with a prefix letter, punctuation, markers,
    # padding, a second number or a short word) sits inside every span that claims
    # that value, so one row shielded every stale claim in its file. Rows 1-19 are
    # such needles and each is refused by line number; row 20 (fullwidth digits) is
    # refused by the #5699 rule first; row 21 carries a subject word and is accepted.
    # Row 22 has a word only before marker folding (the fold glues it to the value),
    # so it is refused; row 23's one subject word has exactly three letters and is
    # accepted. Rows 21 and 23 each shield their own line (3 and 5), one hit each (#5809).
    # The stale claims on lines 1, 2 and 4 must be flagged; the history on lines 3 and 5 stays exempt.
    _s=scripts/qc-allowlists/schema-claim-history.txt
    {
        for _nd in '52' 'v52' 'V52' '52.' '(52)' '**52**' '`52`' '   52   ' '** 52 **' \
                   '52a' 'v52a' '52 ab' '52 51' '52→53' '#52' 'abc52' '52_abc' '52 **ab**' 'a*b*c 52'; do
            printf 'docs/postgres-age-guide.md\t%s\t#5808 no subject text\n' "$_nd"
        done
        printf 'docs/postgres-age-guide.md\t\xef\xbc\x95\xef\xbc\x92 abc\t#5808 fullwidth digits\n'
        printf 'docs/postgres-age-guide.md\tschema_version was 54\t#5808 subject text, accepted\n'
        printf 'docs/postgres-age-guide.md\tabc`52\t#5808 word glued to the value by the fold\n'
        printf 'docs/postgres-age-guide.md\twas 51\t#5808 a three-letter subject word, accepted\n'
    } > "$_s"
    cat > "$tmpdir/docs/postgres-age-guide.md" <<'R5808MD'
The CURRENT_SCHEMA_VERSION is 52 here.
CURRENT_SCHEMA_VERSION = 52
the schema_version was 54 at v0.6
a `CURRENT_SCHEMA_VERSION` of **52**
the schema_version was 51 at v0.5
R5808MD
    _s_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        && { echo "FAIL: self-test #5808 - subject-less ledger needles not refused (rc 0)" >&2; cd "$REPO_ROOT"; exit 1; }
    for _want in 'docs/postgres-age-guide.md:1 claims "52"' 'docs/postgres-age-guide.md:2 claims "52"' \
                 'docs/postgres-age-guide.md:4 claims "52"' 'malformed entry at line 20 "vacuous needle'; do
        grep -qF "$_want" <<<"$_s_out" || { echo "FAIL: self-test #5808 - not flagged: $_want" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    for _n in {1..19} 22; do
        grep -qF "malformed entry at line $_n \"needle carries no subject text" <<<"$_s_out" \
            || { echo "FAIL: self-test #5808 - subject-less ledger needle at line $_n not refused by name" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    for _not in 'docs/postgres-age-guide.md:3 ' 'docs/postgres-age-guide.md:5 ' 'line 21 ' 'malformed entry at line 21 ' \
                'line 23 ' 'malformed entry at line 23 ' 'exactly one is allowed'; do
        grep -qF "$_not" <<<"$_s_out" && { echo "FAIL: self-test #5808 - a needle with subject text was refused or its history flagged: $_not" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    echo "PASS: self-test #5808 - a ledger needle without subject text beyond the value (the bare value, v52, V52, 52., (52), bold, code span, padding, bold padding, a number plus a letter, two letters, two numbers, an arrow, an issue ref, a word glued to the number by letters or an underscore, a short bold word, single letters split by markers, a word the marker fold glues to the value) is REFUSED by line number and the stale claims it would have shielded are flagged; fullwidth digits are refused by the #5699 rule; a needle with a subject word (three letters is enough) is accepted"
    # ---- #5809 (5-agent vote 4d3ea1c5): one ledger row exempts exactly ONE hit, one
    # number on one line however many views see it. Row 1 shields the same phrase on
    # two lines and row 2 the same phrase twice on one line: each FAILS and names
    # every file:line. Rows 6 and 7 shield one hit together: it FAILS naming both
    # rows. Rows 3, 4 and 5 each shield one hit that two views see (raw and
    # marker-folded, a sweep and an anchor, a wrapped-line join raw and folded):
    # one hit each, so they pass; so does row 8, one html hit that the pill and the
    # sweep both see after escaped markup that carries a digit. The stale claim on
    # line 3 is still flagged.
    # This replaces the #5810 pin of the old unbounded rule.
    {
        printf 'docs/postgres-age-guide.md\tschema_version was 54\t#5809 one row, two lines\n'
        printf 'docs/postgres-age-guide.md\tschema_version was 44\t#5809 one row, two hits on one line\n'
        printf 'docs/postgres-age-guide.md\tsteps v40 -> v45\t#5809 one hit, raw and folded views\n'
        printf 'docs/postgres-age-guide.md\tv46** (`CURRENT_SCHEMA_VERSION\t#5809 one hit, a sweep and an anchor\n'
        printf 'docs/postgres-age-guide.md\tsteps v40 -> v47\t#5809 one hit, wrapped-line join in two views\n'
        printf 'docs/postgres-age-guide.md\tCURRENT_SCHEMA_VERSION` set 48\t#5809 two rows, one hit (A)\n'
        printf 'docs/postgres-age-guide.md\tSCHEMA_VERSION` set 48\t#5809 two rows, one hit (B)\n'
        printf 'docs/schema-fixture.html\tv47 schema\t#5809 one hit, html pill and sweep after escaped markup\n'
    } > "$_s"
    printf '<p>&lt;h2&gt; <span class="pill">v47 schema</span> was the schema_version then</p>\n' \
        > "$tmpdir/docs/schema-fixture.html"
    cat > "$tmpdir/docs/postgres-age-guide.md" <<'R5809MD'
the schema_version was 54 at v0.6
again, the schema_version was 54 at v0.6
CURRENT_SCHEMA_VERSION = 52
a schema_version was 44 and then, well past the claim window, in a different clause of the same line, b schema_version was 44
a v0.6 DB steps v40 -> v45 on boot
| Schema | **v46** (`CURRENT_SCHEMA_VERSION`, both) |
a v0.6 DB steps v40 ->
v47 on boot
the `CURRENT_SCHEMA_VERSION` set 48 then
R5809MD
    _s_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        && { echo "FAIL: self-test #5809 - a ledger row shielding two hits passed (rc 0)" >&2; cd "$REPO_ROOT"; exit 1; }
    for _want in 'docs/postgres-age-guide.md:3 claims "52"' \
        'entry at line 1 shields 2 hits, exactly one is allowed (#5809): "schema_version was 54" at docs/postgres-age-guide.md:1, docs/postgres-age-guide.md:2 ' \
        'entry at line 2 shields 2 hits, exactly one is allowed (#5809): "schema_version was 44" at docs/postgres-age-guide.md:4, docs/postgres-age-guide.md:4 ' \
        'the hit "48" at docs/postgres-age-guide.md:9 is shielded by the entries at lines 6 and 7, exactly one is allowed'
    do grep -qF "$_want" <<<"$_s_out" || { echo "FAIL: self-test #5809 - not flagged: $_want" >&2; cd "$REPO_ROOT"; exit 1; }; done
    for _n in 1 2 4 5 6 7 8 9; do
        grep -qF "docs/postgres-age-guide.md:$_n claims" <<<"$_s_out" \
            && { echo "FAIL: self-test #5809 - a ledgered hit was flagged as a claim: line $_n" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    for _not in 'malformed entry' 'STALE entry' \
        'entry at line 3 ' 'entry at line 4 ' 'entry at line 5 ' 'entry at line 6 ' 'entry at line 7 ' \
        'entry at line 8 ' 'docs/schema-fixture.html:1 '
    do grep -qF "$_not" <<<"$_s_out" && { echo "FAIL: self-test #5809 - a one-hit row was refused or a ledgered hit flagged: $_not" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    [[ $(grep -c 'exactly one is allowed' <<<"$_s_out") -eq 3 ]] \
        || { echo "FAIL: self-test #5809 - expected exactly 3 one-hit refusals" >&2; cd "$REPO_ROOT"; exit 1; }
    rm -f "$tmpdir/docs/schema-fixture.html"
    echo "PASS: self-test #5809 - a ledger row that shields the same phrase on two lines, or twice on one line, FAILS naming every file:line; a hit two rows shield FAILS naming both rows; one hit seen in two views (raw and folded, sweep and anchor, wrapped-line join, html pill and sweep) counts once; a stale claim beside them is still flagged"
    # ---- #5809 item 2: a needle must read as written. Rows 1, 4, 5, 6, 8 and 13 each
    # carry subject text and a ladder number, but a zero-width space glues the word
    # to the value, or a no-break space (with a later zero-width space: the first
    # is named), a combining mark, a BOM, a DEL or a non-ASCII digit hides inside:
    # each is refused by name and its claim stays flagged. Rows 2, 3 and 7 (arrow,
    # em dash, tilde) are accepted. Rows 9 to 12 are refused for another reason (two
    # fields, no digit, no subject text, a duplicate with a zero-width space in its
    # note); every refusal spells the unreadable character as \uXXXX and never
    # echoes it.
    {
        printf 'docs/postgres-age-guide.md\twas\xe2\x80\x8b51\t#5809 zero-width space\n'
        printf 'docs/postgres-age-guide.md\tCURRENT_SCHEMA_VERSION 50\xe2\x86\x9251\t#5809 arrow, accepted\n'
        printf 'docs/postgres-age-guide.md\tv51 \xe2\x80\x94 the schema_version\t#5809 em dash, accepted\n'
        printf 'docs/postgres-age-guide.md\tschema_version\xc2\xa0was\xe2\x80\x8b 51\t#5809 no-break space, then a zero-width space\n'
        printf 'docs/postgres-age-guide.md\tschema_version wa\xcc\x81s 51\t#5809 combining mark\n'
        printf 'docs/postgres-age-guide.md\tschema_version\xef\xbb\xbf was 51\t#5809 BOM\n'
        printf 'docs/postgres-age-guide.md\tschema_version ~51\t#5809 tilde, accepted\n'
        printf 'docs/postgres-age-guide.md\tschema_version was\x7f 51\t#5809 DEL\n'
        printf 'docs/postgres-age-guide.md\twas\xe2\x80\x8b52\n'
        printf 'docs/postgres-age-guide.md\twas\xe2\x80\x8b\t#5809 no digit\n'
        printf 'docs/postgres-age-guide.md\t\xe2\x80\x8b52\t#5809 no subject text\n'
        printf 'docs/postgres-age-guide.md\tCURRENT_SCHEMA_VERSION 50\xe2\x86\x9251\t#5809 arrow\xe2\x80\x8b dup\n'
        printf 'docs/postgres-age-guide.md\tschema_version was\xd9\xa3 51\t#5809 non-ASCII digit\n'
    } > "$_s"
    printf 'the schema_version was\xe2\x80\x8b51 then\na CURRENT_SCHEMA_VERSION 50\xe2\x86\x9251 past bump\nv51 \xe2\x80\x94 the schema_version of v0.5\nthe schema_version\xc2\xa0was 51 then\nthe schema_version wa\xcc\x81s 51 then\nthe schema_version\xef\xbb\xbf was 51 then\nthe schema_version ~51 then\nthe schema_version was\x7f 51 then\nthe schema_version was\xd9\xa3 51 then\n' \
        > "$tmpdir/docs/postgres-age-guide.md"
    _s_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        && { echo "FAIL: self-test #5809 - needles that do not read as written were accepted (rc 0)" >&2; cd "$REPO_ROOT"; exit 1; }
    for _want in 'malformed entry at line 1 "needle carries a character that does not read as written (U+200B Cf' \
        'malformed entry at line 4 "needle carries a character that does not read as written (U+00A0 Zs' \
        'malformed entry at line 5 "needle carries a character that does not read as written (U+0301 Mn' \
        'malformed entry at line 6 "needle carries a character that does not read as written (U+FEFF Cf' \
        'docs/postgres-age-guide.md:1 claims "51"' 'docs/postgres-age-guide.md:4 claims "51"' \
        'malformed entry at line 8 "needle carries a character that does not read as written (U+007F Cc' \
        'docs/postgres-age-guide.md:5 claims "51"' 'docs/postgres-age-guide.md:6 claims "51"' \
        'docs/postgres-age-guide.md:8 claims "51"' \
        'malformed entry at line 13 "needle carries a character that does not read as written (U+0663 Nd' \
        'docs/postgres-age-guide.md:9 claims "51"' \
        $'docs/postgres-age-guide.md\twas\\u200b51\t#5809' 'schema_version\u00a0was\u200b 51' 'wa\u0301s 51' \
        'schema_version\ufeff was 51' 'schema_version was\u007f 51' 'schema_version was\u0663 51' \
        $'malformed entry at line 9 "docs/postgres-age-guide.md\twas\\u200b52"' \
        $'vacuous needle, names no ladder number (#5699): docs/postgres-age-guide.md\twas\\u200b\t#5809' \
        $'needle carries no subject text beyond the value (#5808): docs/postgres-age-guide.md\t\\u200b52\t#5809' \
        $'duplicate entry: docs/postgres-age-guide.md\tCURRENT_SCHEMA_VERSION 50\xe2\x86\x9251\t#5809 arrow\\u200b dup'
    do grep -qF "$_want" <<<"$_s_out" || { echo "FAIL: self-test #5809 - not refused or not flagged: $_want" >&2; cd "$REPO_ROOT"; exit 1; }; done
    for _raw in '\xe2\x80\x8b' '\xc2\xa0' '\xcc\x81' '\xef\xbb\xbf' '\x7f' '\xd9\xa3'; do
        grep -F 'malformed entry' <<<"$_s_out" | grep -qF "$(printf "$_raw")" \
            && { echo "FAIL: self-test #5809 - a ledger refusal echoed $_raw instead of spelling it" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    for _not in 'malformed entry at line 2 ' 'malformed entry at line 3 ' 'malformed entry at line 7 ' \
        'docs/postgres-age-guide.md:2 ' 'docs/postgres-age-guide.md:3 ' 'docs/postgres-age-guide.md:7 ' \
        'STALE entry' 'exactly one is allowed'
    do grep -qF "$_not" <<<"$_s_out" && { echo "FAIL: self-test #5809 - a readable needle was refused or its history flagged: $_not" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    echo "PASS: self-test #5809 - a ledger needle with a zero-width space, a no-break space, a combining mark, a BOM, a DEL or a non-ASCII digit is refused naming its first such character and its claim stays flagged; an arrow, an em dash or a tilde is accepted; every ledger refusal spells such characters and never echoes them"
    rm -f "$tmpdir/docs/postgres-age-guide.md"
    printf '# fixture ledger (comment-only)\n' > "$_s"
    # ---- #5809 views: one number seen in two views is one hit even when the text
    # before it differs between the views. Line 1: a transition sweep whose span
    # carries the FROM number, and the steps anchor. Line 2: digits split by bold
    # markers before the value (raw and marker-folded views). Lines 3 and 4: a width
    # suffix before the value, spaced and tab-spaced (the sweep reads the line with
    # the suffix folded out, the anchor reads it whitespace-folded). Line 1 of the
    # html: an escaped entity before the pill, decoded once as the sweep decodes it;
    # line 2: an entity before the pill, decoded as the sweep decodes it.
    # Every row shields one hit, so the gate passes (rc 0).
    {
        printf 'docs/postgres-age-guide.md\tsteps v40 -> v45\t#5809 transition sweep and anchor\n'
        printf 'docs/postgres-age-guide.md\tsteps v40 -> v46\t#5809 marker-split digits before\n'
        printf 'docs/postgres-age-guide.md\tv47** (`CURRENT_SCHEMA_VERSION\t#5809 width suffix before\n'
        printf 'docs/postgres-age-guide.md\tv48** (`CURRENT_SCHEMA_VERSION\t#5809 tab-spaced width suffix before\n'
        printf 'docs/schema-fixture.html\tv49 schema\t#5809 escaped entity before the pill\n'
        printf 'docs/schema-fixture.html\tv50 schema\t#5809 entity before the pill\n'
    } > "$_s"
    printf 'a v0.6 DB schema_version steps v40 -> v45 on boot\na v0.6 DB with 1**2** rows steps v40 -> v46 on boot\n| x: u64 | Schema | **v47** (`CURRENT_SCHEMA_VERSION`, both) |\n| x:\tu64 | Schema | **v48** (`CURRENT_SCHEMA_VERSION`, both) |\n' \
        > "$tmpdir/docs/postgres-age-guide.md"
    printf '<p>&amp;#49;&amp;#50; <span class="pill">v49 schema</span> was the schema_version then</p>\n<p>&#65; <span class="pill">v50 schema</span> was the schema_version then</p>\n' \
        > "$tmpdir/docs/schema-fixture.html"
    _s_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        || { echo "FAIL: self-test #5809 - one hit seen in two views was refused (rc $?): $(grep -F 'FAIL' <<<"$_s_out" | head -3)" >&2; cd "$REPO_ROOT"; exit 1; }
    # ---- #5809 arms: a row shielding two hits, alone, and a hit two rows shield,
    # alone, each fail the gate (rc 1); neither is only printed.
    printf 'docs/postgres-age-guide.md\tschema_version was 54\t#5809 one row, two hits, alone\n' > "$_s"
    printf 'the schema_version was 54 at v0.6\nagain, the schema_version was 54 at v0.6\n' \
        > "$tmpdir/docs/postgres-age-guide.md"
    rm -f "$tmpdir/docs/schema-fixture.html"
    _s_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        && { echo "FAIL: self-test #5809 - a row shielding two hits, alone, passed (rc 0)" >&2; cd "$REPO_ROOT"; exit 1; }
    grep -qF 'entry at line 1 shields 2 hits' <<<"$_s_out" \
        || { echo "FAIL: self-test #5809 - the lone two-hit row was not named" >&2; cd "$REPO_ROOT"; exit 1; }
    {
        printf 'docs/postgres-age-guide.md\tCURRENT_SCHEMA_VERSION` set 48\t#5809 two rows, one hit, alone (A)\n'
        printf 'docs/postgres-age-guide.md\tSCHEMA_VERSION` set 48\t#5809 two rows, one hit, alone (B)\n'
    } > "$_s"
    printf 'the `CURRENT_SCHEMA_VERSION` set 48 then\n' > "$tmpdir/docs/postgres-age-guide.md"
    _s_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        && { echo "FAIL: self-test #5809 - a hit two rows shield, alone, passed (rc 0)" >&2; cd "$REPO_ROOT"; exit 1; }
    grep -qF 'is shielded by the entries at lines 1 and 2' <<<"$_s_out" \
        || { echo "FAIL: self-test #5809 - the lone shared hit was not named" >&2; cd "$REPO_ROOT"; exit 1; }
    # ---- #5947: a copy inside markup is still a number of its line. One row against
    # a markdown line whose first copy sits in a tag attribute, and an html line whose
    # first copy sits in escaped markup, shields 2 hits on each line and fails.
    {
        printf 'docs/postgres-age-guide.md\tschema_version was 54\t#5947 first copy inside a tag\n'
        printf 'docs/schema-fixture.html\tschema_version was 54\t#5947 first copy inside escaped markup\n'
    } > "$_s"
    printf '<a title="the schema_version was 54 at v0.6">and then, well past the claim window, in a different clause of the same line, the schema_version was 54</a> then\n' \
        > "$tmpdir/docs/postgres-age-guide.md"
    printf '<p>&lt;a title="the schema_version was 54 at v0.6"&gt; and then, well past the claim window, in a different clause of the same line, the schema_version was 54&lt;/a&gt;</p>\n' \
        > "$tmpdir/docs/schema-fixture.html"
    _s_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) \
        && { echo "FAIL: self-test #5947 - a row shielding a copy inside markup and a copy after it passed (rc 0)" >&2; cd "$REPO_ROOT"; exit 1; }
    for _want in 'entry at line 1 shields 2 hits, exactly one is allowed (#5809): "schema_version was 54" at docs/postgres-age-guide.md:1, docs/postgres-age-guide.md:1 ' \
        'entry at line 2 shields 2 hits, exactly one is allowed (#5809): "schema_version was 54" at docs/schema-fixture.html:1, docs/schema-fixture.html:1 '; do
        grep -qF "$_want" <<<"$_s_out" \
            || { echo "FAIL: self-test #5947 - missing: $_want" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    rm -f "$tmpdir/docs/schema-fixture.html"
    echo "PASS: self-test #5809 - one hit seen in two views counts once when the views read different text before it (a transition span, marker-split digits, a width suffix, an escaped entity before an html pill); a row shielding two hits, or a hit two rows shield, fails the gate on its own, and so does a row shielding a copy inside markup and a copy after it (#5947)"
    rm -f "$tmpdir/docs/postgres-age-guide.md"
    printf '# fixture ledger (comment-only)\n' > "$_s"

    # ---- #5702: every hand-enrolled doc must exist. The fixture enrols a subset, so
    # the arm opts in with AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1, fills the enrolled set
    # with one line of text each (an empty input is refused too, #5811), then moves
    # one entry of each list away: the gate must refuse by name. The control (all
    # present) must not raise the refusal. Every pgvector entry is also on another
    # list today, so that list has no entry of its own to move. The control also
    # holds one boot-banner doc and one production env var, so the #5811 empty-set
    # refusals stay quiet until an arm below takes them away.
    _made=()
    for _ed in "${DOC_FILES[@]}" "${WIDENED_DOC_FILES[@]}" "${HOOK_EXTRA_DOC_FILES[@]}" \
               "${PGVECTOR_DOC_FILES[@]}" "${CERT_CHECK_DOC_FILES[@]}" "${ASI_HARD_DOC_FILES_RAW[@]}" \
               "$AGE_VERSION_RS" docs/QUICKSTART.md src/fixture_env_5811.rs; do
        [[ -e "$tmpdir/$_ed" ]] && continue
        mkdir -p "$(dirname "$tmpdir/$_ed")"
        printf 'fixture enrolled input\n' > "$tmpdir/$_ed"
        _made+=("$_ed")
    done
    printf 'fn f() { let _ = std::env::var("AI_MEMORY_FIXTURE_5811"); }\n' > "$tmpdir/src/fixture_env_5811.rs"
    _e_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1 "$GATE_SELF" 2>&1) || true
    for _not in 'enrolled doc ' 'boot-banner scan set resolved ZERO' 'resolved ZERO AI_MEMORY_'; do
        grep -qF "$_not" <<<"$_e_out" && {
            echo "FAIL: self-test #5702 - a complete enrolled set raised a refusal: $_not" >&2; cd "$REPO_ROOT"; exit 1; }
    done
    # A knob SSOT that holds no KnobSpec, and a tool registry that holds no
    # RegisteredTool entry, each read as one 0, not grep -c's 0 plus a fallback 0
    # (#5811); the run's ENV_VAR_CENSUS and AGE refusals print the canonical
    # summary this greps.
    cp "$tmpdir/src/security_profile.rs" "$tmpdir/src/security_profile.rs.keep"
    cp "$tmpdir/src/mcp/registry.rs" "$tmpdir/src/mcp/registry.rs.keep"
    printf 'no knob entries here\n' > "$tmpdir/src/security_profile.rs"
    printf 'no registered tools here\n' > "$tmpdir/src/mcp/registry.rs"
    _e_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1 "$GATE_SELF" 2>&1) || true
    mv "$tmpdir/src/security_profile.rs.keep" "$tmpdir/src/security_profile.rs"
    mv "$tmpdir/src/mcp/registry.rs.keep" "$tmpdir/src/mcp/registry.rs"
    grep -qF 'asi-hard pinned knobs = 0 (' <<<"$_e_out" || {
        echo "FAIL: self-test #5811 - a knob SSOT with zero KnobSpec entries did not read as one 0" >&2; cd "$REPO_ROOT"; exit 1; }
    grep -qF 'Profile::full() tool count = 0 (' <<<"$_e_out" || {
        echo "FAIL: self-test #5811 - a tool registry with zero RegisteredTool entries did not read as one 0" >&2; cd "$REPO_ROOT"; exit 1; }
    for _ed in docs/v1.0.0/nhi-playbook-P0-P11.md docs/USER_GUIDE.md docs/postgres-age-guide.md \
               docs/strategy/coala-mapping.md docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md; do
        mv "$tmpdir/$_ed" "$tmpdir/$_ed.away"
        _e_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1 "$GATE_SELF" 2>&1) && {
            echo "FAIL: self-test #5702 - a missing enrolled doc ($_ed) did not fail the gate" >&2; cd "$REPO_ROOT"; exit 1; }
        grep -qE "(enrolled doc $_ed is missing|cannot stat $_ed:)" <<<"$_e_out" || {
            echo "FAIL: self-test #5702 - the refusal for a missing enrolled doc does not name $_ed" >&2; cd "$REPO_ROOT"; exit 1; }
        mv "$tmpdir/$_ed.away" "$tmpdir/$_ed"
    done
    # ---- #5811: every input the rules read is enrolled and checked, not skipped.
    # Each asi-hard surface and the AGE comparator mirror, moved away, fails the gate
    # by name (docs/deploy/enterprise-federation.env is the file whose 17-vs-current
    # drift once went unseen); a whitespace-only input and an unreadable one fail by
    # name; an empty boot-banner scan set and an empty env-var census fail by name.
    for _ed in "${ASI_HARD_DOC_FILES_RAW[@]}" "$AGE_VERSION_RS"; do
        mv "$tmpdir/$_ed" "$tmpdir/$_ed.away"
        _e_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1 "$GATE_SELF" 2>&1) && {
            echo "FAIL: self-test #5811 - a missing enrolled input ($_ed) did not fail the gate" >&2; cd "$REPO_ROOT"; exit 1; }
        grep -qE "(enrolled doc $_ed is missing|cannot stat $_ed:)" <<<"$_e_out" || {
            echo "FAIL: self-test #5811 - the refusal for a missing enrolled input does not name $_ed" >&2; cd "$REPO_ROOT"; exit 1; }
        mv "$tmpdir/$_ed.away" "$tmpdir/$_ed"
    done
    _ed=docs/deploy/enterprise-federation.env
    cp "$tmpdir/$_ed" "$tmpdir/$_ed.keep"
    printf '  \n\t\n' > "$tmpdir/$_ed"
    _e_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1 "$GATE_SELF" 2>&1) && {
        echo "FAIL: self-test #5811 - a whitespace-only enrolled input did not fail the gate" >&2; cd "$REPO_ROOT"; exit 1; }
    grep -qF "enrolled doc $_ed is empty" <<<"$_e_out" || {
        echo "FAIL: self-test #5811 - the refusal for an empty enrolled input does not name $_ed" >&2; cd "$REPO_ROOT"; exit 1; }
    mv "$tmpdir/$_ed.keep" "$tmpdir/$_ed"
    chmod 000 "$tmpdir/$_ed"
    if [[ -r "$tmpdir/$_ed" ]]; then
        chmod 644 "$tmpdir/$_ed"
        echo "NOTE: self-test #5811 - the unreadable-input arm needs a user that file modes bind (uid $(id -u) reads a mode-000 file); the missing and empty arms ran"
    else
        _e_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1 "$GATE_SELF" 2>&1) && {
            chmod 644 "$tmpdir/$_ed"; echo "FAIL: self-test #5811 - an unreadable enrolled input did not fail the gate" >&2; cd "$REPO_ROOT"; exit 1; }
        chmod 644 "$tmpdir/$_ed"
        grep -qF "enrolled doc $_ed is unreadable" <<<"$_e_out" || {
            echo "FAIL: self-test #5811 - the refusal for an unreadable enrolled input does not name $_ed" >&2; cd "$REPO_ROOT"; exit 1; }
    fi
    mv "$tmpdir/docs/QUICKSTART.md" "$tmpdir/docs/QUICKSTART.md.away"
    _e_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1 "$GATE_SELF" 2>&1) && {
        echo "FAIL: self-test #5811 - an empty boot-banner scan set did not fail the gate" >&2; cd "$REPO_ROOT"; exit 1; }
    grep -qF 'boot-banner scan set resolved ZERO' <<<"$_e_out" || {
        echo "FAIL: self-test #5811 - the refusal for an empty boot-banner scan set is not named" >&2; cd "$REPO_ROOT"; exit 1; }
    mv "$tmpdir/docs/QUICKSTART.md.away" "$tmpdir/docs/QUICKSTART.md"
    mv "$tmpdir/src/fixture_env_5811.rs" "$tmpdir/src/fixture_env_5811.rs.away"
    _e_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" AI_MEMORY_DOCS_GATE_REQUIRE_DOCS=1 "$GATE_SELF" 2>&1) && {
        echo "FAIL: self-test #5811 - an empty env-var census did not fail the gate" >&2; cd "$REPO_ROOT"; exit 1; }
    grep -qF 'resolved ZERO AI_MEMORY_' <<<"$_e_out" || {
        echo "FAIL: self-test #5811 - the refusal for an empty env-var census is not named" >&2; cd "$REPO_ROOT"; exit 1; }
    mv "$tmpdir/src/fixture_env_5811.rs.away" "$tmpdir/src/fixture_env_5811.rs"
    echo "PASS: self-test #5811 - every asi-hard surface and the AGE comparator mirror, moved away, FAILS the gate by name (enterprise-federation.env among them); a whitespace-only and an unreadable enrolled input fail by name; an empty boot-banner scan set and an empty env-var census fail by name; a knob SSOT and a tool registry with zero entries each read as one 0"
    for _ed in "${_made[@]}"; do rm -f "$tmpdir/$_ed"; done
    echo "PASS: self-test #5702 - a missing hand-enrolled doc FAILS the gate and names the path: one entry each of curated DOC_FILES (nhi-playbook), the widened list (USER_GUIDE, and postgres-age-guide, also on the pgvector list), the hook extras (coala-mapping) and the cert list (ENTERPRISE-FEDERATION-CERTIFICATION, also on the pgvector list); a complete enrolled set does not raise it"

    # ---- #5703: an SSOT constant that cannot be read FAILS CLOSED and names the
    # constant and its file: the file missing, the file empty, the constant renamed,
    # and the Cargo.toml version renamed.
    for _sf in src/storage/migrations.rs src/lib.rs src/models/memory.rs Cargo.toml; do
        cp "$tmpdir/$_sf" "$tmpdir/$_sf.keep"
    done
    _c_arm() {
        # $1 = arm label, $2 = text the refusal must carry
        local out
        out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) && {
            echo "FAIL: self-test #5703 - $1 did not fail the gate" >&2; return 1; }
        grep -qF "$2" <<<"$out" || {
            echo "FAIL: self-test #5703 - $1 failed without naming it ($2)" >&2; return 1; }
    }
    rm -f "$tmpdir/src/storage/migrations.rs"
    _c_arm 'missing migrations.rs' 'cannot resolve SSOT constant CURRENT_SCHEMA_VERSION from src/storage/migrations.rs' \
        || { cd "$REPO_ROOT"; exit 1; }
    cp "$tmpdir/src/storage/migrations.rs.keep" "$tmpdir/src/storage/migrations.rs"
    : > "$tmpdir/src/lib.rs"
    _c_arm 'empty lib.rs' 'cannot resolve SSOT constant EXPECTED_PRODUCTION_ROUTES_COUNT from src/lib.rs' \
        || { cd "$REPO_ROOT"; exit 1; }
    cp "$tmpdir/src/lib.rs.keep" "$tmpdir/src/lib.rs"
    sed 's/FIELD_COUNT/FIELD_COUNTX/' "$tmpdir/src/models/memory.rs.keep" > "$tmpdir/src/models/memory.rs"
    _c_arm 'renamed FIELD_COUNT' 'cannot resolve SSOT constant FIELD_COUNT from src/models/memory.rs' \
        || { cd "$REPO_ROOT"; exit 1; }
    cp "$tmpdir/src/models/memory.rs.keep" "$tmpdir/src/models/memory.rs"
    sed 's/^version = /versionx = /' "$tmpdir/Cargo.toml.keep" > "$tmpdir/Cargo.toml"
    _c_arm 'renamed Cargo.toml version' 'cannot resolve SSOT constant version from Cargo.toml' \
        || { cd "$REPO_ROOT"; exit 1; }
    for _sf in src/storage/migrations.rs src/lib.rs src/models/memory.rs Cargo.toml; do
        mv "$tmpdir/$_sf.keep" "$tmpdir/$_sf"
    done
    echo "PASS: self-test #5703 - an SSOT constant that cannot be read (migrations.rs missing, lib.rs empty, FIELD_COUNT renamed, the Cargo.toml version renamed) FAILS CLOSED and names the constant and its file"

    # ---- FAIL-CLOSED-ONLY-WITH-A-CLAIM: remove both SSOTs. A doc that
    # narrates NO count has nothing to validate and must stay green;
    # a doc that DOES narrate one must fail rather than silently pass.
    rm -f "$tmpdir/src/security_profile.rs" "$tmpdir/src/enterprise_federation_posture.rs"
    rm -f "$tmpdir/SECURITY.md" "$tmpdir/docs/deploy/README.md"
    rm -f "$tmpdir/docs/compliance/ENTERPRISE-FEDERATION-CERTIFICATION.md"
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test — an ABSENT knob/EF SSOT with no claim to validate did not stay green" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    cat > "$tmpdir/SECURITY.md" <<'KNOBORPHAN'
- The pinned SSOT (`src/security_profile.rs::KNOBS`) is **3 knobs** — see the deploy template.
KNOBORPHAN
    if orphan_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test — a knob claim with an UNRESOLVABLE SSOT passed silently (fail-open)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    grep -qF '<unresolved>' <<<"$orphan_out" || {
        echo "FAIL: self-test — the unresolved-SSOT failure did not name the unresolved canonical" >&2
        printf '%s\n' "$orphan_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    rm -f "$tmpdir/SECURITY.md"
    echo "PASS: self-test — an unresolvable knob SSOT FAILS CLOSED only when a doc actually narrates the count"

    # ================================================================
    # #2977 — THE GITHUB-PAGES (.html) SURFACE
    # ================================================================
    # Before #2977 the html scan set was ONE file, so ~70 hand-authored
    # Jekyll pages were ungated and drifted invisibly through the whole
    # v1.0.0 campaign. These legs pin the three properties the widening
    # rests on: the html dialect is really READ (RED), a corrected page
    # really PASSES (GREEN), and the two historical guards that make the
    # widening survivable are load-bearing rather than decorative.
    #
    # Fixture canonicals: schema 53 · routes 87 · paths 73 · tools 12 ·
    #                     cli 78 default / 80 sal · fields 26 · hooks 25 ·
    #                     release 9.9.9
    rm -f "$led" "$tmpdir/docs/CONFIG_SCHEMA.md" "$tmpdir/docs/compliance/nsa-csi-mcp.html"
    cat > CLAUDE.md <<'HTML2977CLAUDE'
Fixture CLAUDE.md — deliberately carries no narrative counts.
HTML2977CLAUDE
    cat > README.md <<'HTML2977README'
Fixture README — deliberately carries no narrative counts.
HTML2977README

    # ---- RED: the html markup dialect is really read. Every claim below
    # is the html twin of a shape the .md scanner already catches, and NOT
    # ONE of them matches a markdown-only anchor.
    cat > "$tmpdir/docs/at-a-glance.html" <<'HTMLSTALECLAIMS'
<p>Surface: schema <strong>v78</strong>, <strong>101</strong> MCP tools at <code>--profile full</code>.</p>
<p><strong>92</strong> HTTP route registrations over <strong>78</strong> unique URL paths.</p>
<p>The record is a <strong>28-field</strong> <code>Memory</code>.</p>
<p>The CLI ships <strong>89</strong> subcommands under <code>--features sal</code>.</p>
HTMLSTALECLAIMS
    if html_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test #2977 — the widened gate ACCEPTED html-dialect stale SSOT claims" >&2
        printf '%s\n' "$html_out" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    html_missing=0
    for shape in \
        "CURRENT_SCHEMA_VERSION: docs/at-a-glance.html:1 claims \"78\"" \
        "Profile::full().expected_tool_count(): docs/at-a-glance.html:1 claims \"101\"" \
        "EXPECTED_PRODUCTION_ROUTES_COUNT: docs/at-a-glance.html:2 claims \"92\"" \
        "EXPECTED_PRODUCTION_UNIQUE_PATHS_COUNT: docs/at-a-glance.html:2 claims \"78\"" \
        "Memory::FIELD_COUNT: docs/at-a-glance.html:3 claims \"28\"" \
        "EXPECTED_CLI_SUBCOMMANDS_SAL: docs/at-a-glance.html:4 claims \"89\"" \
    ; do
        if ! grep -qF "$shape" <<<"$html_out"; then
            echo "FAIL: self-test #2977 — widened gate did not flag: $shape" >&2
            html_missing=1
        fi
    done
    if [[ "$html_missing" -ne 0 ]]; then
        printf '%s\n' "$html_out" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #2977 RED — six html-dialect SSOT claims (<strong>/<code> spans) are REJECTED on an enroll-by-default page"

    # ---- GREEN-on-fixed: the SAME page with the fixture canonicals.
    cat > "$tmpdir/docs/at-a-glance.html" <<'HTMLGOODCLAIMS'
<p>Surface: schema <strong>v53</strong>, <strong>12</strong> MCP tools at <code>--profile full</code>.</p>
<p><strong>87</strong> HTTP route registrations over <strong>73</strong> unique URL paths.</p>
<p>The record is a <strong>26-field</strong> <code>Memory</code>.</p>
<p>The CLI ships <strong>80</strong> subcommands under <code>--features sal</code>.</p>
HTMLGOODCLAIMS
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test #2977 GREEN — the CORRECTED html page was still rejected" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #2977 GREEN — the same html page carrying the canonical values PASSES"

    # ---- HISTORICAL GUARD 1: TAG-STRIPPING. The verbatim
    # docs/agent-identity.html shape. `schema <strong>v67</strong> added`
    # is a TRUE ladder statement; without the tag-stripped view the guard
    # never sees the `vNN added` phrase and the gate reports history as
    # drift. This is the ONE hit the widened scan produced at 57b7fe35.
    cat > "$tmpdir/docs/at-a-glance.html" <<'HTMLLADDER'
<p>Backing this, schema <strong>v67</strong> added the <code>target_agent_id_idx</code> column.</p>
HTMLLADDER
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test #2977 — the html guard fired on a LEGITIMATE tag-split ladder mention" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #2977 — a tag-split 'schema <strong>vNN</strong> added' ladder mention still PASSES"

    # ---- HISTORICAL GUARD 2: THE PRECEDING-LINE WINDOW. An html release
    # CARD puts its attribution in the two divs ABOVE the numbers, so
    # nothing on the number-bearing line says which release it describes.
    # BOTH directions are asserted, because a window guard that fired
    # unconditionally would be indistinguishable from not scanning at all.
    cat > "$tmpdir/docs/at-a-glance.html" <<'HTMLCARD'
<div class="card-eyebrow">&#9656; PRIOR RELEASE</div>
<div class="card-title">What's New in v0.7.0 — attested-cortex</div>
<p class="card-body"><strong>74</strong> MCP tools at <code>--profile full</code>, 27-event hook pipeline.</p>
HTMLCARD
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test #2977 — the window guard did NOT spare an html PRIOR-RELEASE card" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #2977 — an html release CARD (eyebrow + title in the divs above) is spared"

    cat > "$tmpdir/docs/at-a-glance.html" <<'HTMLCARDLESS'
<p class="card-body"><strong>74</strong> MCP tools at <code>--profile full</code>, 27-event hook pipeline.</p>
HTMLCARDLESS
    if card_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test #2977 — the SAME numbers WITHOUT the release-card markers were accepted." >&2
        echo "       The window guard would then be a blanket exemption, not a guard." >&2
        cd "$REPO_ROOT"; exit 1
    fi
    grep -qF 'Profile::full().expected_tool_count(): docs/at-a-glance.html:1 claims "74"' <<<"$card_out" || {
        echo "FAIL: self-test #2977 — card-less stale tool count not flagged" >&2
        printf '%s\n' "$card_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    grep -qF 'HookEvent variants: docs/at-a-glance.html:1 claims "27"' <<<"$card_out" || {
        echo "FAIL: self-test #2977 — card-less stale hook count not flagged (the widened HookEvent scan set)" >&2
        printf '%s\n' "$card_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    echo "PASS: self-test #2977 — the SAME numbers with the card markers REMOVED are REJECTED (the window is a guard, not a blanket)"

    # ---- FROZEN EXEMPTION, both directions. A page named in
    # scripts/qc-allowlists/html-doc-frozen-exempt.txt carries the very
    # same stale claims and must PASS: "what's new in vN" is, by
    # construction, a statement about vN.
    rm -f "$tmpdir/docs/at-a-glance.html"
    cat > "$tmpdir/docs/whats-new-v09.html" <<'HTMLFROZEN'
<p>Surface: schema <strong>v78</strong>, <strong>101</strong> MCP tools at <code>--profile full</code>.</p>
HTMLFROZEN
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test #2977 — a FROZEN page (html-doc-frozen-exempt.txt) was scanned" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #2977 — a page named in html-doc-frozen-exempt.txt is EXEMPT (the same claims pass there)"
    rm -f "$tmpdir/docs/whats-new-v09.html"

    # ---- THE EXEMPTION SSOT IS REQUIRED. A gate that silently resolves
    # its scan set without the frozen boundary either reds every frozen
    # page or drops the widening; refuse instead. Asserted here rather
    # than waived under --self-test, because a check the self-test cannot
    # reach is a check nobody has proven.
    mv "$tmpdir/scripts/qc-allowlists/html-doc-frozen-exempt.txt" "$tmpdir/exempt.bak"
    if ex_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test #2977 — a MISSING frozen-exemption SSOT did not fail the gate" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    grep -q 'html-doc-frozen-exempt.txt' <<<"$ex_out" || {
        echo "FAIL: self-test #2977 — the missing-SSOT failure did not name the file" >&2
        cd "$REPO_ROOT"; exit 1; }
    mv "$tmpdir/exempt.bak" "$tmpdir/scripts/qc-allowlists/html-doc-frozen-exempt.txt"
    echo "PASS: self-test #2977 — a missing frozen-exemption SSOT FAILS CLOSED"

    # ---- SITEWIDE CHROME VERSION STAMP. The campaign found v0.9.0 chrome
    # on 38 pages while every gate stayed green. Fixture release: 9.9.9.
    cat > "$tmpdir/docs/at-a-glance.html" <<'HTMLSTAMPBAD'
<span class="badge">v0.9.0 &middot; Apache-2.0</span>
<p>ai-memory v0.7.0 shipped the attested cortex.</p>
<footer>
  <p>© 2026 AlphaOne LLC. Licensed Apache-2.0. ai-memory v0.9.0 — source on GitHub</p>
</footer>
HTMLSTAMPBAD
    if stamp_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1); then
        echo "FAIL: self-test #2977 — a stale sitewide chrome version stamp was ACCEPTED" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    grep -qF 'HTML_CHROME_VERSION_STAMP (footer): docs/at-a-glance.html:4 claims "v0.9.0"' <<<"$stamp_out" || {
        echo "FAIL: self-test #2977 — the stale FOOTER chrome stamp was not flagged" >&2
        printf '%s\n' "$stamp_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    grep -qF 'HTML_CHROME_VERSION_STAMP (badge): docs/at-a-glance.html:1 claims "v0.9.0"' <<<"$stamp_out" || {
        echo "FAIL: self-test #2977 — the stale hero/nav BADGE chrome stamp was not flagged" >&2
        printf '%s\n' "$stamp_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    # ...and the PROSE mention OUTSIDE the footer must NOT be flagged: a
    # page saying what v0.7.0 shipped is history, not chrome.
    grep -qF 'docs/at-a-glance.html:2' <<<"$stamp_out" && {
        echo "FAIL: self-test #2977 — the chrome rule fired on PROSE outside the footer" >&2
        printf '%s\n' "$stamp_out" >&2
        cd "$REPO_ROOT"; exit 1; }
    echo "PASS: self-test #2977 — stale FOOTER + BADGE chrome stamps are REJECTED, body prose is spared"

    # ---- GREEN-on-fixed + the PUBLISHED-INSTALL carve-out. The v1.0.0
    # tag-cut is operator-gated, so an install/download line pinned at the
    # last PUBLISHED tag is CORRECT; flagging it would push a doc author
    # to publish an install command for a tag that does not exist.
    cat > "$tmpdir/docs/at-a-glance.html" <<'HTMLSTAMPGOOD'
<span class="badge">v9.9.9 &middot; Apache-2.0</span>
<footer>
  <p>© 2026 AlphaOne LLC. Licensed Apache-2.0. ai-memory v9.9.9 — source on GitHub</p>
  <p>Install the published build: <code>cargo install ai-memory v0.9.0</code></p>
</footer>
HTMLSTAMPGOOD
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test #2977 GREEN — a current chrome stamp + a published-install reference were rejected" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 >/dev/null | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #2977 GREEN — a current chrome stamp PASSES and a published-install reference is SKIPPED"

    # ---- and a FROZEN page keeps its own historical chrome stamp.
    rm -f "$tmpdir/docs/at-a-glance.html"
    cat > "$tmpdir/docs/whats-new-v09.html" <<'HTMLSTAMPFROZEN'
<footer><p>ai-memory v0.9.0 — what shipped in v0.9.0</p></footer>
HTMLSTAMPFROZEN
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test #2977 — the chrome rule fired on a FROZEN per-release page" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #2977 — a frozen per-release page keeps its own historical chrome stamp"

    # ---- #4507 R3-6: a missing or symlinked reference file FAILS CLOSED.
    local _rf _out _rc
    for _rf in ARCHITECTURE_REFERENCE CODE_STYLE; do
        mv "$tmpdir/docs/reference/$_rf.md" "$tmpdir/docs/reference/$_rf.md.aside"
        _rc=0
        _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$REPO_ROOT/scripts/check-docs-vs-ssot.sh" 2>&1) || _rc=$?
        if [[ "$_rc" == 0 ]] || ! grep -q "docs/reference/$_rf.md" <<<"$_out"; then
            echo "FAIL: self-test #4507 R3-6 — a MISSING $_rf.md did not fail closed (rc=$_rc)" >&2
            cd "$REPO_ROOT"; exit 1
        fi
        echo "PASS: self-test #4507 R3-6 — a missing $_rf.md FAILS CLOSED (rc=$_rc, names the file)"
        ln -s "$_rf.md.aside" "$tmpdir/docs/reference/$_rf.md"
        _rc=0
        _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$REPO_ROOT/scripts/check-docs-vs-ssot.sh" 2>&1) || _rc=$?
        if [[ "$_rc" == 0 ]] || ! grep -q "docs/reference/$_rf.md" <<<"$_out"; then
            echo "FAIL: self-test #4507 R3-6 — a SYMLINKED $_rf.md did not fail closed (rc=$_rc)" >&2
            cd "$REPO_ROOT"; exit 1
        fi
        echo "PASS: self-test #4507 R3-6 — a symlinked $_rf.md FAILS CLOSED (rc=$_rc)"
        rm -f "$tmpdir/docs/reference/$_rf.md"
        mv "$tmpdir/docs/reference/$_rf.md.aside" "$tmpdir/docs/reference/$_rf.md"
    done

    # ---- #4507 R3-F8: an empty, heading-only or unreadable reference file FAILS CLOSED (clean FAIL, no traceback).
    for _rf in ARCHITECTURE_REFERENCE CODE_STYLE; do
        cp "$tmpdir/docs/reference/$_rf.md" "$tmpdir/docs/reference/$_rf.md.aside"
        : > "$tmpdir/docs/reference/$_rf.md"
        _rc=0
        _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$REPO_ROOT/scripts/check-docs-vs-ssot.sh" 2>&1) || _rc=$?
        if [[ "$_rc" == 0 ]] || ! grep -q "$_rf.md is empty" <<<"$_out"; then
            echo "FAIL: self-test #4507 R3-F8 — an EMPTY $_rf.md did not fail closed (rc=$_rc)" >&2
            cd "$REPO_ROOT"; exit 1
        fi
        printf '# Heading only\n\n## Sub\n' > "$tmpdir/docs/reference/$_rf.md"
        _rc=0
        _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$REPO_ROOT/scripts/check-docs-vs-ssot.sh" 2>&1) || _rc=$?
        if [[ "$_rc" == 0 ]] || ! grep -q "$_rf.md has only headings" <<<"$_out"; then
            echo "FAIL: self-test #4507 R3-F8 — a HEADING-ONLY $_rf.md did not fail closed (rc=$_rc)" >&2
            cd "$REPO_ROOT"; exit 1
        fi
        if [[ "$(id -u)" != 0 ]]; then
            chmod 000 "$tmpdir/docs/reference/$_rf.md"
            _rc=0
            _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$REPO_ROOT/scripts/check-docs-vs-ssot.sh" 2>&1) || _rc=$?
            chmod 644 "$tmpdir/docs/reference/$_rf.md"
            if [[ "$_rc" == 0 ]] || grep -q "Traceback" <<<"$_out" || ! grep -q "cannot read docs/reference/$_rf.md" <<<"$_out"; then
                echo "FAIL: self-test #4507 R3-F8 — an UNREADABLE $_rf.md did not fail cleanly (rc=$_rc)" >&2
                cd "$REPO_ROOT"; exit 1
            fi
        fi
        mv "$tmpdir/docs/reference/$_rf.md.aside" "$tmpdir/docs/reference/$_rf.md"
        echo "PASS: self-test #4507 R3-F8 — an empty, heading-only and unreadable $_rf.md FAIL CLOSED with a clean message"
    done

    # ---- #4507 R3-F7: a symlink ABOVE the file (docs/reference -> elsewhere) FAILS CLOSED.
    mv "$tmpdir/docs/reference" "$tmpdir/docs/reference.aside"
    ln -s reference.aside "$tmpdir/docs/reference"
    _rc=0
    _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$REPO_ROOT/scripts/check-docs-vs-ssot.sh" 2>&1) || _rc=$?
    if [[ "$_rc" == 0 ]] || ! grep -q "is a symlink" <<<"$_out"; then
        echo "FAIL: self-test #4507 R3-F7 — a SYMLINKED docs/reference did not fail closed (rc=$_rc)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    echo "PASS: self-test #4507 R3-F7 — a symlinked docs/reference FAILS CLOSED (rc=$_rc)"
    rm -f "$tmpdir/docs/reference"
    mv "$tmpdir/docs/reference.aside" "$tmpdir/docs/reference"

    # ---- #3566 r2: READ_PATH_SIDE_EFFECTS resolves the purity test's doc citation.
    mkdir -p "$tmpdir/tests/it_sqlite_core"
    printf '%s\n' "const D: &str = \"docs/RPSE_FIXTURE.md, section 'Read-path side effects'\";" \
        > "$tmpdir/tests/it_sqlite_core/recall_purity_p01.rs"
    printf '# Doc\n\n## Other heading\n\ngc_if_needed record_recall_observations fold_recall_accesses EXPECTED_REFUSAL\n' \
        > "$tmpdir/docs/RPSE_FIXTURE.md"
    rpse_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 || true)
    grep -q "READ_PATH_SIDE_EFFECTS: docs/RPSE_FIXTURE.md has no heading 'Read-path side effects'" <<<"$rpse_out" || {
        echo "FAIL: self-test #3566 r2 - a cited heading missing from the doc was not REJECTED" >&2
        cd "$REPO_ROOT"; exit 1; }
    printf '# Doc\n\n## Read-path side effects\n\ngc_if_needed record_recall_observations fold_recall_accesses EXPECTED_REFUSAL\n' \
        > "$tmpdir/docs/RPSE_FIXTURE.md"
    rpse_out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 || true)
    if grep -q "READ_PATH_SIDE_EFFECTS" <<<"$rpse_out"; then
        echo "FAIL: self-test #3566 r2 - the cited heading with all member tokens was still REJECTED" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    rm -rf "$tmpdir/tests" "$tmpdir/docs/RPSE_FIXTURE.md"
    echo "PASS: self-test #3566 r2 - READ_PATH_SIDE_EFFECTS: a cited heading missing from the doc is REJECTED; the heading with all member tokens is ACCEPTED"

    # ---- #10749 Stage-A: resolve_src_file() resolves moved SSOT files under
    # crates/*/src/, fails closed on missing files, fails closed on ambiguous
    # duplicates across crates, and fails closed on symlinks.
    local _mem_bak="$tmpdir/.memory.rs.bak"
    cp "$tmpdir/src/models/memory.rs" "$_mem_bak"
    rm -f "$tmpdir/src/models/memory.rs"
    mkdir -p "$tmpdir/crates/ai-memory-core/src/models"
    cp "$_mem_bak" "$tmpdir/crates/ai-memory-core/src/models/memory.rs"
    if ! AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" >/dev/null 2>&1; then
        echo "FAIL: self-test #10749 - resolve_src_file did not resolve moved crates/ai-memory-core/src/models/memory.rs" >&2
        AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1 | sed 's/^/       /' >&2
        cd "$REPO_ROOT"; exit 1
    fi
    # Ambiguous duplicate across two crates must fail closed.
    mkdir -p "$tmpdir/crates/ai-memory-other/src/models"
    cp "$_mem_bak" "$tmpdir/crates/ai-memory-other/src/models/memory.rs"
    _rc=0
    _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) || _rc=$?
    if [[ "$_rc" == 0 ]] || ! grep -q "ambiguous SSOT source" <<<"$_out"; then
        echo "FAIL: self-test #10749 - ambiguous duplicate crate SSOT did not fail closed (rc=$_rc)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    rm -rf "$tmpdir/crates/ai-memory-other"
    # Root + crate coexistence duplicate must fail closed.
    cp "$_mem_bak" "$tmpdir/src/models/memory.rs"
    _rc=0
    _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) || _rc=$?
    rm -f "$tmpdir/src/models/memory.rs"
    if [[ "$_rc" == 0 ]] || ! grep -q "ambiguous SSOT source" <<<"$_out"; then
        echo "FAIL: self-test #10749 - root + crate duplicate SSOT did not fail closed (rc=$_rc)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    # Missing from both root and crates must fail closed.
    rm -f "$tmpdir/crates/ai-memory-core/src/models/memory.rs"
    _rc=0
    _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) || _rc=$?
    if [[ "$_rc" == 0 ]] || ! grep -q "cannot resolve SSOT constant FIELD_COUNT" <<<"$_out"; then
        echo "FAIL: self-test #10749 - missing SSOT in both root and crates did not fail closed (rc=$_rc)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    # Symlinked crate SSOT file must fail closed.
    ln -s "$_mem_bak" "$tmpdir/crates/ai-memory-core/src/models/memory.rs"
    _rc=0
    _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) || _rc=$?
    if [[ "$_rc" == 0 ]] || ! grep -q "symlink refused" <<<"$_out"; then
        echo "FAIL: self-test #10749 - symlinked crate SSOT file did not fail closed (rc=$_rc)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    rm -f "$tmpdir/crates/ai-memory-core/src/models/memory.rs"
    cp "$_mem_bak" "$tmpdir/crates/ai-memory-core/src/models/memory.rs"
    # Symlinked dot-prefixed crate dir must fail closed.
    ln -s ai-memory-core "$tmpdir/crates/.sym"
    _rc=0
    _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) || _rc=$?
    if [[ "$_rc" == 0 ]] || ! grep -q "symlink refused" <<<"$_out"; then
        echo "FAIL: self-test #10749 - symlinked crates/.sym did not fail closed (rc=$_rc)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    rm -f "$tmpdir/crates/.sym"
    # Nested symlinked .rs file inside crates/ai-memory-core/src/ must fail closed.
    printf 'pub fn evil() { let _ = std::env::var("AI_MEMORY_SYMLINK_BYPASS"); }\n' > "$tmpdir/.outside_env.rs"
    ln -s "$tmpdir/.outside_env.rs" "$tmpdir/crates/ai-memory-core/src/evil.rs"
    _rc=0
    _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) || _rc=$?
    rm -f "$tmpdir/crates/ai-memory-core/src/evil.rs" "$tmpdir/.outside_env.rs"
    if [[ "$_rc" == 0 ]] || ! grep -q "symlink refused" <<<"$_out"; then
        echo "FAIL: self-test #10749 - symlinked file crates/ai-memory-core/src/evil.rs did not fail closed (rc=$_rc)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    # Nested symlinked subdirectory inside crates/ai-memory-core/src/ must fail closed.
    mkdir -p "$tmpdir/.outside_sub"
    ln -s "$tmpdir/.outside_sub" "$tmpdir/crates/ai-memory-core/src/sub"
    _rc=0
    _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) || _rc=$?
    rm -rf "$tmpdir/crates/ai-memory-core/src/sub" "$tmpdir/.outside_sub"
    if [[ "$_rc" == 0 ]] || ! grep -q "symlink refused" <<<"$_out"; then
        echo "FAIL: self-test #10749 - symlinked subdir crates/ai-memory-core/src/sub did not fail closed (rc=$_rc)" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    # Unreadable (chmod 000) and non-searchable (chmod 444) subdirectories inside crates/ai-memory-core/src/ must fail closed.
    if [[ "$(id -u)" != "0" ]]; then
        local _mode
        for _mode in 000 444; do
            mkdir -p "$tmpdir/crates/ai-memory-core/src/unreadable"
            printf 'pub fn hidden() { let _ = std::env::var("AI_MEMORY_UNREADABLE_BYPASS"); }\n' \
                > "$tmpdir/crates/ai-memory-core/src/unreadable/p.rs"
            chmod "$_mode" "$tmpdir/crates/ai-memory-core/src/unreadable"
            _rc=0
            _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) || _rc=$?
            chmod 700 "$tmpdir/crates/ai-memory-core/src/unreadable"
            rm -rf "$tmpdir/crates/ai-memory-core/src/unreadable"
            if [[ "$_rc" == 0 ]] || ! grep -q "unreadable subdirectory" <<<"$_out"; then
                echo "FAIL: self-test #10749 - chmod $_mode subdir under crates/ai-memory-core/src did not fail closed (rc=$_rc)" >&2
                cd "$REPO_ROOT"; exit 1
            fi
        done
    fi
    # Env-var census also scans crates/*/src/.
    printf 'pub fn probe() { let _ = std::env::var("AI_MEMORY_CRATE_STAGE_A_UNDOC"); }\n' \
        > "$tmpdir/crates/ai-memory-core/src/env_probe.rs"
    _rc=0
    _out=$(AI_MEMORY_DOCS_GATE_ROOT="$tmpdir" "$GATE_SELF" 2>&1) || _rc=$?
    if [[ "$_rc" == 0 ]] || ! grep -q "AI_MEMORY_CRATE_STAGE_A_UNDOC" <<<"$_out"; then
        echo "FAIL: self-test #10749 - ENV_VAR_CENSUS did not catch undocumented var in crates/ai-memory-core/src" >&2
        cd "$REPO_ROOT"; exit 1
    fi
    rm -rf "$tmpdir/crates"
    mv "$_mem_bak" "$tmpdir/src/models/memory.rs"
    echo "PASS: self-test #10749 - resolve_src_file resolves crates/ai-memory-core/src, fails closed on missing/ambiguous/symlinked crate paths, and ENV_VAR_CENSUS scans crates/*/src"

    cd "$REPO_ROOT"
}

# --------------------------------------------------------------------
# Main
# --------------------------------------------------------------------

if [[ "${1:-}" == "--self-test" ]]; then
    run_self_test
    exit 0
fi

run_all_rules

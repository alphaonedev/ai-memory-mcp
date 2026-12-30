#!/usr/bin/env bash
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# v0.7.x (issue #1174 PR10 — pm-v3.1 lint-gate).
#
# HARD-BLOCK any new vendor-identifier literal outside the allowed
# substrate locations, AND any new magic-number SECS_PER_* literal
# passed to `Duration::from_secs()`. Enforced in CI per the pm-v3.1
# prime-directive addendum (ai-memory global/policies memory
# f5334545-c1f5-4f5c-9efb-a0ec3a0c1fcd).
#
# Two checks:
#
#   (A) Vendor-monoculture gate. Every `"claude" | "openai" | "xai" |
#       "anthropic" | "gemini" | "groq" | "ollama" |
#       "grok" | "mistral" | "cohere" | "huggingface"` literal outside
#       the 9-file substrate allowlist is a HARD-BLOCK. Vendor strings
#       are legitimate only in:
#         - `src/llm.rs`           (canonical alias tables, default URLs)
#         - `src/config.rs`        (per-vendor URL/key/model defaults)
#         - `src/mine.rs`          (Format::Claude conversation-mining enum)
#         - `src/validate.rs`      (VALID_SOURCES back-compat allowlist)
#         - `src/cli/wrap.rs`      (CLI-binary-name → WrapStrategy picker)
#         - `src/llm_cli_wrap.rs`  (per-vendor CLI-binary WrapStrategy table; #1183 split from src/cli/wrap.rs)
#         - `src/harness.rs`       (harness vendor-variant enum)
#         - `src/recover/transcript_paths.rs`              (per-AI-host transcript dir router; #1389 L2)
#         - `src/cli/commands/recover_previous_session.rs` (per-AI-host CLI dispatcher; #1389 L2)
#         - `src/secret_screen.rs` (W1/G29 credential-detector table; vendor token PREFIXES `xai-`/`sk-`/`ghp_` ARE the routing key of a credential pattern — same precedent as `src/mine.rs::Format::Claude`)
#
#   (B) SECS_PER_* regression gate. PR3 (#1188 lineage) extracted
#       named constants `SECS_PER_HOUR` / `SECS_PER_DAY` / `SECS_PER_WEEK`
#       in `src/lib.rs` so duration computations carry semantic intent
#       at the call site. Any new `Duration::from_secs(3600)` /
#       `Duration::from_secs(86400)` / `Duration::from_secs(604800)`
#       (with or without underscore separators) is a HARD-BLOCK.
#
# Production-vs-test boundary heuristic (mirrors
# `scripts/qc-codegraph-precheck.py`):
#   - Test files (basename `*test*.rs` or `tests.rs`) are skipped entirely.
#   - Per-file, the first occurrence of `mod tests {` (or
#     `pub mod tests {`) starts the test region; lines at or below that
#     are skipped. The `#[cfg(test)]` attribute alone is too noisy
#     because it also guards single-item test-helper declarations near
#     the top of files.
#   - Single-line comments (`//` and `///`) and block-comment lines
#     (`*`) are skipped.
#
# Why no codegraph dependency: codegraph indexes live under .codegraph/
# (gitignored, per-developer; not available in CI). `grep` works on
# every checkout and is sufficient for literal-site enumeration.
#
# Usage:
#   scripts/check-vendor-literals.sh
#     - exit 0 on clean, exit 1 on any violation
#   scripts/check-vendor-literals.sh --self-test
#     - injects a contrived violation, verifies the gate catches it,
#       removes the violation. Proves the gate is load-bearing
#       (pm-v3.2 NO FAIL MISSION closure discipline). Exit 0 on
#       PASS, exit 1 on FAIL.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCAN_ROOT="$ROOT"
source "${ROOT}/scripts/lib/production-lines.sh"

# 10-file allowlist. Repo-root-relative paths.
# Two entries for #1389 L2 host-adapter surface (transcript paths
# differ per AI host: claude/codex/gemini/opencode/grok-cli — vendor
# identifier IS the routing key, so the carve-out matches the
# `src/mine.rs::Format::Claude` precedent for vendor-keyed enums).
# One entry for tools/t0-orchestrate/ which is publish=false test-
# harness binary that legitimately needs vendor-identifying literals
# for routing across heterogeneous-NHI surfaces (per F-D1 closure;
# operator directive 2026-05-31 "FIX IT NOW" withdrew the prior
# AI-NHI defer).
ALLOWED_FILES=(
    "crates/ai-memory-ml/src/llm.rs"
    "crates/ai-memory-security/src/config.rs"
    "crates/ai-memory-security/src/config/backend_models.rs"
    "crates/ai-memory-security/src/config/capabilities_core.rs"
    "crates/ai-memory-security/src/config/env_consts.rs"
    "crates/ai-memory-security/src/config/resolve_inference.rs"
    "crates/ai-memory-security/src/config/resolved_inference.rs"
    "crates/ai-memory-engine/src/mine.rs"
    "crates/ai-memory-core/src/validate.rs"
    "src/cli/wrap.rs"
    "crates/ai-memory-ml/src/llm_cli_wrap.rs"
    "src/harness.rs"
    "crates/ai-memory-engine/src/recover/transcript_paths.rs"
    "src/cli/commands/recover_previous_session.rs"
    "src/secret_screen.rs"
    "tools/t0-orchestrate/src/main.rs"
    # v0.9.0 §25.3 S1 (#1870) — the conservative model-FAMILY normalizer
    # table (`family_of`): the vendor-family stems (claude/anthropic/grok/
    # mistral/gemini/…) ARE the routing key of the normalization,
    # exactly the `src/mine.rs::Format::Claude` vendor-keyed-enum precedent.
    "crates/ai-memory-security/src/identity/model_family.rs"
    # v1.1.0 CV-B1 (#10765/#10806) — L0 SSOT `canonical_model_family` lifted
    # from `model_family.rs` (which re-exports it). Same vendor-keyed routing
    # table precedent.
    "crates/ai-memory-core/src/models/verifier_kind.rs"
)

# Vendor identifiers to gate. Keep this list narrow — over-broad gates
# create reviewer friction. Add a new vendor only when an actual
# alias-table entry lands in `src/llm.rs`.
# #3627 (2026-09-18): the retired provider's token left this pattern in
# lockstep with its alias-table arm leaving `src/llm.rs` (the documented
# contract above: "Add a new vendor only when an actual alias-table entry
# lands in src/llm.rs").
#
# The replacement is stricter OVER THIS GATE'S OWN SCOPE, which is what
# GOVERNANCE §3.2 item 7 requires of a pattern removal. This gate walks
# `src/` and `tools/` (the single `find` below), skipping comments,
# `mod tests` regions and the 13 allowlisted files.
# `tests/issue_3627_retired_llm_alias.rs::retired_alias_is_absent_from_
# every_current_surface_3627` walks `src/` and `tools/` too — plus
# `tests/`, `scripts/`, `docs/`, `changelog.d/` and four root docs — and
# skips NONE of those exclusions, so every path this pattern covered for
# the retired token is still covered, and more. It is NOT a full
# mechanisation of the issue's repo-wide grep (`sdk/`, `clients/`,
# `deploy/`, `migrations/` and most root files are outside both scopes);
# that wider claim is not made and is not needed here.
VENDOR_PATTERN='(claude|openai|xai|anthropic|gemini|groq|ollama|grok|mistral|cohere|huggingface)'

# SECS_PER_* magic numbers. Catches the literal forms PR3 extracted
# named constants for — both unseparated (`3600`) and underscore-
# separated (`3_600`) variants, plus the common hour multiples
# (`7200`, `21600`).
SECS_LITERAL_PATTERN='Duration::from_secs\((3600|86400|604800|3_600|86_400|604_800|7200|21600|172800|172_800)\)'

# is_allowed_file <repo-root-relative-path>
is_allowed_file () {
    local f="$1"
    local allowed
    for allowed in "${ALLOWED_FILES[@]}"; do
        if [[ "$f" == "$allowed" ]]; then
            return 0
        fi
    done
    return 1
}

# scan_production_lines <file> <regex>
# Emits "<repo-relative-file>:<lineno>:<content>" for matches in
# production code. Blanks individual test items and skips test filenames
# through the shared #3623 filter; also skips comment lines.
scan_production_lines () {
    local f="$1" pattern="$2"
    local rel="${f#"${SCAN_ROOT}/"}"
    local rel_in_src="$rel"
    local src_prefix="src"
    case "$rel_in_src" in
        crates/*/src/*) rel_in_src="${rel_in_src#crates/*/src/}" ;;
        tools/*/src/*)  rel_in_src="${rel_in_src#tools/*/src/}" ;;
        "${src_prefix}/"*) rel_in_src="${rel_in_src#"${src_prefix}/"}" ;;
    esac
    local stem
    stem="$(basename "$f" .rs)"
    if [[ "$stem" =~ (^|_)tests?(_|$) ]] || [[ "$rel_in_src" == tests/*.rs || "$rel_in_src" == */tests/*.rs ]]; then
        return 0
    fi
    # NOTE: the inner match list is captured into a variable and fed to
    # the loop via a here-string (`<<<`) rather than a process
    # substitution. A `done < <(grep …)` nested inside the caller's
    # outer `done < <(find …)` process substitution reliably SIGTRAPs
    # (exit 133) under macOS system bash 3.2.57 on arm64 once enough
    # sub-processes fork; the here-string is behaviour-identical and
    # runs the loop in the current shell. Mirrors the same fix applied
    # to scripts/qc-codegraph-precheck.py (#1486 / 941b5a706).
    local matches
    local production
    production="$("${AWK_BIN:-awk}" -f "${ROOT}/scripts/lib/production-lines.awk" "$f")"
    matches="$(printf '%s\n' "$production" | grep -En "$pattern" || true)"
    [[ -z "$matches" ]] && return 0
    while IFS=: read -r lineno content; do
        [[ -z "$lineno" ]] && continue
        # Skip comments and doc-comment lines.
        local stripped
        stripped=$(printf '%s' "$content" | sed -E 's/^[[:space:]]+//')
        case "$stripped" in
            //*|/\**|\**) continue ;;
        esac
        printf '%s:%s:%s\n' "$rel" "$lineno" "$content"
    done <<< "$matches"
}

# Self-test mode — inject a contrived violation, run the gate, confirm
# it catches the violation, then clean up.
if [[ "${1:-}" == "--self-test" ]]; then
    python3 -I "${ROOT}/scripts/tests/gate-production-3623.py" "$(basename "$0")"
    echo "Vendor-literal gate: self-test mode (contrived violation -> expect HARD-BLOCK -> cleanup)"
    # Plant a production file for the original vendor-literal probe.
    contrived="${ROOT}/src/.vendor_literal_gate_probe.rs"
    if [[ -e "$contrived" ]]; then
        echo "ERROR: self-test scratch file already exists: $contrived" >&2
        echo "(cleanup may have failed in a prior run — remove manually)" >&2
        exit 2
    fi
    # #4292: the probe is removed on ANY exit, including an interrupted one,
    # and INT/TERM re-raise. See scripts/lib/selftest-probes.sh.
    source "${ROOT}/scripts/lib/selftest-probes.sh"
    selftest_probes_arm "$contrived"
    # Deliberately write a vendor literal at a "production" line (no
    # tests boundary above it) outside the allowlist.
    cat > "$contrived" <<'EOF'
// CONTRIVED VIOLATION for scripts/check-vendor-literals.sh --self-test.
// This file is created + deleted by the self-test; if it persists,
// the self-test was killed mid-run — remove it manually.
pub const BACKEND_PROBE: &str = "anthropic";
EOF
    # Run the gate. Expect non-zero exit + a violation message. Capture
    # the combined output so we can pattern-match on it deterministically
    # (a piped `tee /dev/stderr | grep -q` would race + drop status).
    set +e
    selftest_run gate_output gate_exit "$0"
    set -e
    selftest_probes_disarm
    printf '%s\n' "$gate_output"
    if (( gate_exit != 0 )) && printf '%s' "$gate_output" | grep -q 'Vendor monoculture violation'; then
        echo ""
        echo "Vendor-literal gate self-test: PASS (gate caught the contrived violation; exit=${gate_exit})"
        exit 0
    else
        echo "" >&2
        echo "Vendor-literal gate self-test: FAIL (gate did not catch the contrived violation; exit=${gate_exit})" >&2
        exit 1
    fi
fi

case "${1:-}" in
    "") ;;
    --root)
        if [[ $# -ne 2 || -z "${2:-}" ]]; then
            echo "Vendor-literal gate: --root requires exactly one directory argument" >&2
            exit 2
        fi
        if [[ ! -d "$2" ]] || ! SCAN_ROOT="$(cd "$2" 2>/dev/null && pwd)"; then
            echo "Vendor-literal gate: --root directory not accessible: $2" >&2
            exit 2
        fi
        shift 2
        ;;
    *)
        echo "Vendor-literal gate: unknown argument: $1" >&2
        exit 2
        ;;
esac

_check_tree_safe () {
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

SCAN_ROOTS=()
discover_scan_roots () {
    SCAN_ROOTS=()
    local root_src="${SCAN_ROOT}/src"
    if ! _check_tree_safe "$root_src"; then
        echo "Vendor-literal gate: unreadable, symlinked, or missing source root at ${root_src}" >&2
        return 2
    fi
    SCAN_ROOTS+=("$root_src")

    local root_tools="${SCAN_ROOT}/tools"
    if [[ -L "$root_tools" ]]; then
        echo "Vendor-literal gate: symlink refused at ${root_tools}" >&2
        return 2
    fi
    if [[ -e "$root_tools" ]]; then
        if ! _check_tree_safe "$root_tools"; then
            echo "Vendor-literal gate: unreadable, symlinked, or non-directory tools root at ${root_tools}" >&2
            return 2
        fi
        SCAN_ROOTS+=("$root_tools")
    fi

    local crates_dir="${SCAN_ROOT}/crates"
    if [[ -L "$crates_dir" ]]; then
        echo "Vendor-literal gate: symlink refused at ${crates_dir}" >&2
        return 2
    fi
    if [[ -e "$crates_dir" ]]; then
        if [[ ! -d "$crates_dir" || ! -r "$crates_dir" || ! -x "$crates_dir" ]]; then
            echo "Vendor-literal gate: ${crates_dir} is not a readable/searchable directory" >&2
            return 2
        fi
        if ! find "$crates_dir" -mindepth 1 -maxdepth 1 >/dev/null 2>&1; then
            echo "Vendor-literal gate: cannot enumerate ${crates_dir}" >&2
            return 2
        fi
        local member member_src
        while IFS= read -r -d '' member; do
            if [[ -L "$member" || ! -d "$member" || ! -r "$member" || ! -x "$member" ]]; then
                echo "Vendor-literal gate: non-directory or unreadable crate entry ${member}" >&2
                return 2
            fi
            member_src="${member}/src"
            if [[ -L "$member_src" ]]; then
                echo "Vendor-literal gate: symlink refused at ${member_src}" >&2
                return 2
            fi
            if [[ -e "$member_src" ]]; then
                if ! _check_tree_safe "$member_src"; then
                    echo "Vendor-literal gate: unreadable, symlinked, or non-directory crate source at ${member_src}" >&2
                    return 2
                fi
                SCAN_ROOTS+=("$member_src")
            fi
        done < <(find "$crates_dir" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)
    fi
    return 0
}

# Main check.
cd "$SCAN_ROOT"

if ! discover_scan_roots; then
    exit 2
fi

vendor_violations=""
secs_violations=""

while IFS= read -r -d '' f; do
    rel="${f#"${SCAN_ROOT}/"}"
    # Vendor scan: skip files in the allowlist; the file itself is the
    # carve-out, not individual line entries.
    if ! is_allowed_file "$rel"; then
        v=$(scan_production_lines "$f" "\"${VENDOR_PATTERN}\"")
        if [[ -n "$v" ]]; then
            vendor_violations+="$v"$'\n'
        fi
    fi
    # SECS_PER_* scan: applies to every file (no per-file carve-out).
    # PR3 cleaned up every production site; any new one is a regression.
    s=$(scan_production_lines "$f" "$SECS_LITERAL_PATTERN")
    if [[ -n "$s" ]]; then
        secs_violations+="$s"$'\n'
    fi
done < <(
    # v0.7.0 F-D1 fix (operator directive 2026-05-31 "FIX IT NOW"):
    # extend gate scope to also walk tools/*/src/** so the t0-orchestrate
    # vendor-routing literals get gated. tools/t0-orchestrate/src/main.rs
    # is carved out as the 10th allowlist entry above (publish=false
    # test-harness binary, vendor IS the routing key).
    # Phase 3C (#10749): SCAN_ROOTS also includes validated crates/*/src.
    find "${SCAN_ROOTS[@]}" -type f -name '*.rs' -print0
)

violations=0

if [[ -n "${vendor_violations//[[:space:]]/}" ]]; then
    {
        echo "Vendor monoculture violation (issue #1174 PR10 pm-v3.1 lint-gate):"
        # `vendor_violations` is a multi-line "file:line:content" payload;
        # print each line as-is with a two-space indent.
        printf '%s' "$vendor_violations" | sed -E 's/^/  /'
        echo ""
        echo "Vendor identifiers are only allowed in:"
        printf '  - %s\n' "${ALLOWED_FILES[@]}"
        echo ""
        echo "Per pm-v3.1 (ai-memory global/policies memory f5334545-c1f5-4f5c-9efb-a0ec3a0c1fcd):"
        echo "vendor identifiers in substrate/wire code violate the heterogeneous-NHI design."
        echo "Move new vendor-specific code into one of the allowed locations, or refactor"
        echo "the call site to read the vendor string from \`crate::llm::*\` / \`crate::config::*\`"
        echo "(e.g. \`crate::llm::BACKEND_OLLAMA\` instead of the literal \"ollama\")."
    } >&2
    violations=$(( violations + 1 ))
fi

if [[ -n "${secs_violations//[[:space:]]/}" ]]; then
    {
        echo "SECS_PER_* magic-number regression (issue #1174 PR3 / PR10 pm-v3.1 lint-gate):"
        printf '%s' "$secs_violations" | sed -E 's/^/  /'
        echo ""
        echo "Use a named const from src/lib.rs instead of a magic number:"
        echo "  - SECS_PER_HOUR = 3_600"
        echo "  - SECS_PER_DAY  = 86_400"
        echo "  - SECS_PER_WEEK = 604_800"
        echo ""
        echo "Example: \`Duration::from_secs(SECS_PER_HOUR as u64)\`."
    } >&2
    violations=$(( violations + 1 ))
fi

if (( violations > 0 )); then
    echo "" >&2
    echo "Vendor-literal gate: FAIL (${violations} category/categories of violation)" >&2
    exit 1
fi

echo "Vendor-literal gate: PASS (no vendor-monoculture or SECS_PER_* regressions detected)"

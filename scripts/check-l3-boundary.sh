#!/usr/bin/env bash
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# v0.9.0 §25.3 S5 (RQ-10, #1853) — L3 BOUNDARY perma-ban gate.
#
# The §25.2/§25.3 epoch-closure lane ships a VERIFY-ONLY consumer under
# strictly RULED public identifiers. Certain internal design-doc
# identifiers are PERMANENTLY BANNED from src/ (any src/ string literal —
# clap help, error messages, tracing text — and any comment): they must
# never leak into the shipped binary's symbol/string surface.
#
# This gate HARD-BLOCKS any occurrence in src/ of the case-insensitive
# pattern below. The ruled public identifiers are gate-clean by
# construction (verified in the design proof table): `SignableEpochManifest`
# (no underscore), `epoch.manifest_applied` (dot, not underscore),
# `EpochAdvance`, `EPOCH_APPLIED`, `epoch_seq`, `prior_epoch_id`.
#
# The banned pattern is intentionally identical to the one the impl agent
# runs pre-commit every pass. The pattern string lives ONLY in this
# script + the CI workflow (both OUTSIDE src/), so the gate can name what
# it bans without tripping itself.
#
# CLI:
#   ./scripts/check-l3-boundary.sh              — run the gate
#   ./scripts/check-l3-boundary.sh --self-test  — prove the gate is live
set -euo pipefail

# The ruled perma-ban pattern (byte-identical to the pre-commit grep).
PATTERN='rqgm|epoch_manifest|red.?queen'

repo_root() {
    cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

_check_tree_safe() {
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
discover_scan_roots() {
    local root="$1"
    SCAN_ROOTS=()
    local root_src="${root}/src"
    if ! _check_tree_safe "$root_src"; then
        echo "❌ L3-boundary gate: unreadable, symlinked, or missing source root at ${root_src} — refusing to report clean" >&2
        return 2
    fi
    SCAN_ROOTS+=("$root_src")

    local crates_dir="${root}/crates"
    if [[ -L "$crates_dir" ]]; then
        echo "❌ L3-boundary gate: symlink refused at ${crates_dir}" >&2
        return 2
    fi
    if [[ -e "$crates_dir" ]]; then
        if [[ ! -d "$crates_dir" || ! -r "$crates_dir" || ! -x "$crates_dir" ]]; then
            echo "❌ L3-boundary gate: ${crates_dir} is not a readable/searchable directory" >&2
            return 2
        fi
        if ! find "$crates_dir" -mindepth 1 -maxdepth 1 >/dev/null 2>&1; then
            echo "❌ L3-boundary gate: cannot enumerate ${crates_dir}" >&2
            return 2
        fi
        local member member_src
        while IFS= read -r -d '' member; do
            if [[ -L "$member" ]]; then
                echo "❌ L3-boundary gate: symlink refused at ${member}" >&2
                return 2
            fi
            if [[ ! -d "$member" || ! -r "$member" || ! -x "$member" ]]; then
                echo "❌ L3-boundary gate: non-directory or unreadable crate entry ${member}" >&2
                return 2
            fi
            member_src="${member}/src"
            if [[ -L "$member_src" ]]; then
                echo "❌ L3-boundary gate: symlink refused at ${member_src}" >&2
                return 2
            fi
            if [[ -e "$member_src" ]]; then
                if ! _check_tree_safe "$member_src"; then
                    echo "❌ L3-boundary gate: unreadable, symlinked, or non-directory crate source at ${member_src}" >&2
                    return 2
                fi
                SCAN_ROOTS+=("$member_src")
            fi
        done < <(find "$crates_dir" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)
    fi
    return 0
}

run_gate() {
    local root="$1"
    local drc=0
    discover_scan_roots "$root" || drc=$?
    if [[ "$drc" -ne 0 ]]; then
        return 2
    fi
    local rc=0
    if [[ "${L3_BOUNDARY_NO_RG:-0}" != "1" ]] && rg --version >/dev/null 2>&1; then
        rg --hidden --no-ignore --glob '!.git' -i -e "$PATTERN" -- "${SCAN_ROOTS[@]}" >/dev/null 2>&1 || rc=$?
        case "$rc" in
            0)
                echo "❌ L3-boundary gate: banned identifier found in src/:" >&2
                rg --hidden --no-ignore --glob '!.git' -i -n -e "$PATTERN" -- "${SCAN_ROOTS[@]}" >&2 || true
                return 1
                ;;
            1) return 0 ;;
            *)
                echo "❌ L3-boundary gate: scan failed (rg rc=$rc) — refusing to report clean" >&2
                return 2
                ;;
        esac
    else
        # Fallback to grep -rEi when ripgrep is unavailable.
        grep -rEil --exclude-dir=.git -e "$PATTERN" -- "${SCAN_ROOTS[@]}" >/dev/null 2>&1 || rc=$?
        case "$rc" in
            0)
                echo "❌ L3-boundary gate: banned identifier found in src/:" >&2
                grep -rEin --exclude-dir=.git -e "$PATTERN" -- "${SCAN_ROOTS[@]}" >&2 || true
                return 1
                ;;
            1) return 0 ;;
            *)
                echo "❌ L3-boundary gate: scan failed (grep rc=$rc) — refusing to report clean" >&2
                return 2
                ;;
        esac
    fi
}

run_self_test() {
    local root
    root="$(repo_root)"
    local tmpdir
    mkdir -p "$root/.local-runs"
    tmpdir="$(mktemp -d "$root/.local-runs/l3-boundary-selftest.XXXXXX")"
    trap 'chmod -R u+rwx "$tmpdir" 2>/dev/null || true; rm -rf "$tmpdir"' RETURN
    mkdir -p "$tmpdir/src/subdir"

    # (1) Clean tree passes.
    printf 'fn ok() { let epoch_seq = 1; let _ = epoch_seq; }\n' > "$tmpdir/src/clean.rs"
    if ! run_gate "$tmpdir" >/dev/null 2>&1; then
        echo "FAIL: self-test — gate wrongly flagged a clean tree"
        exit 1
    fi

    # (2) Planted violation fails.
    printf '// this comment mentions epoch_manifest and must trip the gate\n' \
        > "$tmpdir/src/subdir/violation.rs"
    if run_gate "$tmpdir" >/dev/null 2>&1; then
        echo "FAIL: self-test — gate did NOT catch the planted violation"
        exit 1
    fi
    rm -f "$tmpdir/src/subdir/violation.rs"

    # (3) Workspace crate violation (including dot-prefixed crate) fails in both rg and grep modes.
    mkdir -p "$tmpdir/crates/.hidden/src"
    printf '// epoch_manifest in hidden crate\n' > "$tmpdir/crates/.hidden/src/lib.rs"
    local wrc=0
    run_gate "$tmpdir" >/dev/null 2>&1 || wrc=$?
    if [[ "$wrc" -ne 1 ]]; then
        echo "FAIL: self-test — gate did NOT catch crates/.hidden/src violation (rc=$wrc)"
        exit 1
    fi
    wrc=0
    L3_BOUNDARY_NO_RG=1 run_gate "$tmpdir" >/dev/null 2>&1 || wrc=$?
    if [[ "$wrc" -ne 1 ]]; then
        echo "FAIL: self-test — grep fallback did NOT catch crates/.hidden/src violation (rc=$wrc)"
        exit 1
    fi
    printf 'fn ok_crate() {}\n' > "$tmpdir/crates/.hidden/src/lib.rs"

    # (4) Fail-closed on chmod 444 empty subdir (rc=2).
    mkdir -p "$tmpdir/crates/.hidden/src/locked"
    chmod 444 "$tmpdir/crates/.hidden/src/locked"
    local lrc=0
    run_gate "$tmpdir" >/dev/null 2>&1 || lrc=$?
    chmod 700 "$tmpdir/crates/.hidden/src/locked"
    if [[ "$lrc" -ne 2 ]]; then
        echo "FAIL: self-test — chmod 444 dir must fail closed with rc=2 (got $lrc)"
        exit 1
    fi

    echo "PASS: self-test — gate passes clean, fails on planted violations (root + crates/.hidden), and fails closed on unreadable dirs"
}

main() {
    local root
    root="$(repo_root)"
    case "${1:-}" in
        "") ;;
        --self-test)
            if [[ $# -gt 1 ]]; then
                echo "❌ L3-boundary gate: unexpected argument: $2" >&2
                exit 2
            fi
            run_self_test
            exit 0
            ;;
        --root)
            if [[ $# -ne 2 || -z "${2:-}" ]]; then
                echo "❌ L3-boundary gate: --root requires exactly one directory argument" >&2
                exit 2
            fi
            if [[ ! -d "$2" ]] || ! root="$(cd "$2" 2>/dev/null && pwd)"; then
                echo "❌ L3-boundary gate: --root directory not accessible: $2" >&2
                exit 2
            fi
            ;;
        *)
            echo "❌ L3-boundary gate: unknown argument: $1" >&2
            exit 2
            ;;
    esac
    local rc=0
    run_gate "$root" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        echo "✅ L3-boundary perma-ban gate: PASS (0 hits in src/)"
    elif [[ "$rc" -eq 2 ]]; then
        exit 2
    else
        echo "" >&2
        echo "The §25.2/§25.3 ruled identifiers are gate-clean by construction;" >&2
        echo "cite \"ROADMAP §25.2/§25.3\" or an issue number in src/ comments" >&2
        echo "instead of a banned identifier." >&2
        exit 1
    fi
}

main "$@"

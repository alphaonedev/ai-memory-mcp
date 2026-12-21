#!/usr/bin/env bash
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# v1.0.0 (#3119) — CERT REMOVAL-PROOF MUTATION MARKER perma-ban gate.
#
# WHY THIS EXISTS. `scripts/check-cert-removal-proof.sh` is a mutation-testing
# harness: for each cited security control it REWRITES the production source
# in place to an always-allow disposition, runs the control's lane test, and
# asserts the test goes RED. Every such rewrite is stamped with a single
# marker comment. On 2026-08-22 (#3118, never merged) an aborted run — killed
# at a two-minute timeout — left one of those rewrites in the working tree:
# `inbound_write_namespace_authorized` short-circuited to always-allow, i.e. a
# cross-tenant inbound federated-write authorization BYPASS. A later
# `git add -A` swept it into a pushed commit, where it sat on a PR branch for
# ~25 minutes. Nothing in `git status` reads as "a security control is off".
#
# #3119 fixed the harness (it now restores under an EXIT/INT/TERM/HUP trap and
# refuses to start on a stale marker). THIS GATE IS THE INDEPENDENT SECOND
# LINE: whatever leaves a mutation in the tree — a crash the trap could not
# catch, a `git add -A`, a hand-edited cherry-pick, a rebase that resurrects a
# dropped hunk — the marker can never reach a merged commit under `src/`.
# Defence in depth, per the North Star: a disabled security control is a
# WRONG-RESULT posture, not a degraded one, so this fails CLOSED and loudly.
#
# WHY IT DOES NOT TRIP ITSELF. The gate scans `src/` ONLY. The marker string
# lives exclusively OUTSIDE `src/` — in this script, in the harness under
# `scripts/`, and in the archived evidence logs under `docs/compliance/` — so
# the gate can name what it bans without banning itself. (Same construction as
# `scripts/check-l3-boundary.sh`, whose pattern likewise lives only in the
# script + workflow.) A self-test fixture is staged under `.local-runs/`,
# never under the real `src/`.
#
# CLI:
#   ./scripts/check-mutation-marker.sh              — run the gate
#   ./scripts/check-mutation-marker.sh --self-test  — prove the gate is live
set -euo pipefail

# The banned marker. SSOT for this gate; the harness carries the same literal
# in its payloads (both files are outside src/, so neither trips this gate).
MARKER='CERT-REMOVAL-PROOF-MUTATION'

repo_root() {
    cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

# Scan production + test surfaces for the marker. Returns 0 = clean,
# 1 = marker found, 2 = could not scan (fail CLOSED: an unscannable
# tree is never "clean"). `grep` as an `if` condition used to treat
# rc=2 (unreadable file) as PASS — capture rc instead. Scan set is
# src/ tests/ conformance/ examples/ sdk/ (scripts/ is excluded so
# this gate and the harness can name the marker).
SCAN_REL=(src crates tests conformance examples sdk)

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

_validate_crates_tree() {
    local crates_dir="$1"
    if [[ -L "$crates_dir" ]]; then
        echo "❌ mutation-marker gate: symlink refused at ${crates_dir}" >&2
        return 2
    fi
    if [[ ! -e "$crates_dir" ]]; then
        return 0
    fi
    if [[ ! -d "$crates_dir" || ! -r "$crates_dir" || ! -x "$crates_dir" ]]; then
        echo "❌ mutation-marker gate: ${crates_dir} is not a readable/searchable directory" >&2
        return 2
    fi
    if ! find "$crates_dir" -mindepth 1 -maxdepth 1 >/dev/null 2>&1; then
        echo "❌ mutation-marker gate: cannot enumerate ${crates_dir}" >&2
        return 2
    fi
    local member member_src
    while IFS= read -r -d '' member; do
        if [[ -L "$member" ]]; then
            echo "❌ mutation-marker gate: symlink refused at ${member}" >&2
            return 2
        fi
        if [[ ! -d "$member" || ! -r "$member" || ! -x "$member" ]]; then
            echo "❌ mutation-marker gate: non-directory or unreadable crate entry ${member}" >&2
            return 2
        fi
        member_src="${member}/src"
        if [[ -L "$member_src" ]]; then
            echo "❌ mutation-marker gate: symlink refused at ${member_src}" >&2
            return 2
        fi
        if [[ -e "$member_src" && ( ! -d "$member_src" || ! -r "$member_src" || ! -x "$member_src" ) ]]; then
            echo "❌ mutation-marker gate: ${member_src} is not a readable/searchable directory" >&2
            return 2
        fi
    done < <(find "$crates_dir" -mindepth 1 -maxdepth 1 -print0 2>/dev/null)
    if ! _check_tree_safe "$crates_dir"; then
        echo "❌ mutation-marker gate: unreadable, non-searchable, or symlinked entry under ${crates_dir}" >&2
        return 2
    fi
    return 0
}

run_gate() {
    local root="$1"
    if [[ -L "$root/src" || ! -d "$root/src" ]]; then
        echo "❌ mutation-marker gate: no src/ under $root — refusing to report clean" >&2
        return 2
    fi
    if ! _check_tree_safe "$root/src"; then
        echo "❌ mutation-marker gate: unreadable, non-searchable, or symlinked entry under $root/src — refusing to report clean" >&2
        return 2
    fi
    if ! _validate_crates_tree "$root/crates"; then
        return 2
    fi
    local paths=() p
    for p in "${SCAN_REL[@]}"; do
        if [[ "$p" == "crates" ]]; then
            [[ -d "$root/$p" ]] && paths+=("$root/$p")
            continue
        fi
        if [[ -L "$root/$p" ]]; then
            echo "❌ mutation-marker gate: symlink refused at $root/$p" >&2
            return 2
        fi
        if [[ -e "$root/$p" ]]; then
            if ! _check_tree_safe "$root/$p"; then
                echo "❌ mutation-marker gate: unreadable, non-searchable, or unsafe entry under $root/$p" >&2
                return 2
            fi
            paths+=("$root/$p")
        fi
    done
    local rc=0
    grep -rIl --exclude-dir=.git -e "$MARKER" -- "${paths[@]}" >/dev/null 2>&1 || rc=$?
    case $rc in
        0)
            echo "" >&2
            echo "══════════════════════════════════════════════════════════════════════" >&2
            echo "SECURITY: cert removal-proof mutation marker found" >&2
            echo "" >&2
            grep -rIn --exclude-dir=.git -e "$MARKER" -- "${paths[@]}" >&2 || true
            echo "" >&2
            echo "A marked line is a DELIBERATELY DISABLED security control left behind" >&2
            echo "by scripts/check-cert-removal-proof.sh (see #3118/#3119). It must" >&2
            echo "never be committed. Restore the tree with:" >&2
            echo "" >&2
            echo "    scripts/check-cert-removal-proof.sh --force-restore" >&2
            echo "" >&2
            echo "then re-stage EXPLICITLY (never 'git add -A' after a gate script)." >&2
            echo "══════════════════════════════════════════════════════════════════════" >&2
            return 1
            ;;
        1) return 0 ;;
        *)
            echo "❌ mutation-marker gate: scan failed (grep rc=$rc) — refusing to report clean" >&2
            return 2
            ;;
    esac
}

run_self_test() {
    local root
    root="$(repo_root)"
    local dir
    mkdir -p "$root/.local-runs"
    dir="$(mktemp -d "$root/.local-runs/mutation-marker-gate-selftest.XXXXXX")"
    trap 'chmod -R u+rwx "$dir" 2>/dev/null || true; rm -rf "$dir"' RETURN
    mkdir -p "$dir/src/federation"

    # (1) A clean tree PASSES — including near-miss text that names the harness
    #     and the concept without carrying the literal marker.
    cat >"$dir/src/federation/clean.rs" <<'RS'
// Proven load-bearing by the cert removal-proof harness (scripts/).
pub fn inbound_write_namespace_authorized(ok: bool) -> bool {
    ok
}
RS
    if ! run_gate "$dir" >/dev/null 2>&1; then
        echo "FAIL: self-test — gate wrongly flagged a clean tree" >&2
        exit 1
    fi

    # (2) The EXACT #3118 artefact FAILS: an always-allow first statement
    #     carrying the marker comment, in the real file's real function.
    printf 'pub fn inbound_write_namespace_authorized() -> bool {\n    return true; // %s\n}\n' \
        "$MARKER" >"$dir/src/federation/receive_auth.rs"
    if run_gate "$dir" >/dev/null 2>&1; then
        echo "FAIL: self-test — gate did NOT catch the planted #3118 mutation" >&2
        exit 1
    fi

    # (3) FAIL CLOSED on an unscannable tree — an empty scan set must never
    #     green a no-op (the #2839 fail-closed discipline).
    rm -rf "$dir/src"
    if run_gate "$dir" >/dev/null 2>&1; then
        echo "FAIL: self-test — gate reported clean with no src/ to scan" >&2
        exit 1
    fi

    # (4) grep rc=2 (unreadable file) must fail CLOSED, not PASS.
    mkdir -p "$dir/src"
    printf 'fn ok() {}\n' >"$dir/src/unreadable.rs"
    chmod 000 "$dir/src/unreadable.rs"
    local urc=0
    run_gate "$dir" >/dev/null 2>&1 || urc=$?
    chmod u+r "$dir/src/unreadable.rs" || true
    if [[ $urc -ne 2 ]]; then
        echo "FAIL: self-test — unreadable file must exit 2, got $urc" >&2
        exit 1
    fi

    # (5) Workspace crates/* (including dot-prefixed crates/.hidden) catches marker and fails closed on 444 dir.
    mkdir -p "$dir/crates/.hidden/src"
    printf '// %s\n' "$MARKER" >"$dir/crates/.hidden/src/mut.rs"
    local crc=0
    run_gate "$dir" >/dev/null 2>&1 || crc=$?
    if [[ $crc -ne 1 ]]; then
        echo "FAIL: self-test — marker in crates/.hidden/src must exit 1, got $crc" >&2
        exit 1
    fi
    printf 'fn ok_crate() {}\n' >"$dir/crates/.hidden/src/mut.rs"
    mkdir -p "$dir/crates/.hidden/src/locked"
    chmod 444 "$dir/crates/.hidden/src/locked"
    local lrc=0
    run_gate "$dir" >/dev/null 2>&1 || lrc=$?
    chmod 700 "$dir/crates/.hidden/src/locked"
    if [[ $lrc -ne 2 ]]; then
        echo "FAIL: self-test — chmod 444 dir under crates must exit 2, got $lrc" >&2
        exit 1
    fi

    # (6) the banned MARKER literal still appears in the harness (so this
    #     gate and the harness cannot drift apart).
    if ! grep -qF "$MARKER" "$root/scripts/check-cert-removal-proof.sh"; then
        echo "FAIL: self-test — MARKER literal missing from the harness" >&2
        exit 1
    fi

    echo "PASS: self-test — clean tree passes, planted #3118 mutation fails (root + crates/.hidden), missing src/ fails closed, unreadable/444 fails closed, harness still names the marker"
}

main() {
    local root
    root="$(repo_root)"
    case "${1:-}" in
        "") ;;
        --self-test)
            if [[ $# -gt 1 ]]; then
                echo "❌ mutation-marker gate: unexpected argument: $2" >&2
                exit 2
            fi
            run_self_test
            exit 0
            ;;
        --root)
            if [[ $# -ne 2 || -z "${2:-}" ]]; then
                echo "❌ mutation-marker gate: --root requires exactly one directory argument" >&2
                exit 2
            fi
            if [[ ! -d "$2" ]] || ! root="$(cd "$2" 2>/dev/null && pwd)"; then
                echo "❌ mutation-marker gate: --root directory not accessible: $2" >&2
                exit 2
            fi
            ;;
        *)
            echo "❌ mutation-marker gate: unknown argument: $1" >&2
            exit 2
            ;;
    esac
    local rc=0
    run_gate "$root" || rc=$?
    if [[ $rc -eq 0 ]]; then
        echo "✅ cert removal-proof mutation-marker gate: PASS (0 hits in src/)"
        exit 0
    fi
    exit "$rc"
}

main "$@"

#!/usr/bin/env bash
# coverage/check-thresholds.sh — v0.7.0 L0.7-7 discipline keystone.
#
# Reads coverage/thresholds.toml + a cargo llvm-cov --json output and
# fails (exit 1) if any module's current line coverage dropped below
# its threshold. Passes (exit 0) when all per-module thresholds hold
# AND the global floor is met.
#
# Also emits non-fatal CANARY warnings (#1424) for any module that clears
# its floor by less than 0.5pp — a proactive flag for fragile floors that
# are one unrelated-churn commit away from a CI regression.
#
# Usage:
#   bash coverage/check-thresholds.sh [thresholds.toml] [cov.json]
#
# Defaults:
#   thresholds.toml = coverage/thresholds.toml
#   cov.json        = coverage/current.json
#
# Discipline (per playbook §8):
#   Thresholds rise across releases; NEVER fall.
#   If a module drops below its threshold in a future release, CI fails
#   and the offending commit cannot merge until coverage is restored.
#   Lowering a threshold requires explicit operator approval.

set -eu

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

THRESHOLDS_TOML="${1:-coverage/thresholds.toml}"
COV_JSON="${2:-coverage/current.json}"

if [ ! -f "$THRESHOLDS_TOML" ]; then
  echo "ERROR: thresholds file not found: $THRESHOLDS_TOML" >&2
  exit 2
fi

if [ ! -f "$COV_JSON" ]; then
  echo "ERROR: coverage JSON not found: $COV_JSON" >&2
  echo "  hint: run 'cargo llvm-cov --features sal,sal-postgres --lib --tests --json --output-path $COV_JSON --workspace'" >&2
  exit 2
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "ERROR: jq is required but not installed" >&2
  exit 2
fi

# ---- Global floor ---------------------------------------------------------
global_min=$(grep -E '^min_line_coverage[[:space:]]*=' "$THRESHOLDS_TOML" \
  | head -1 | awk -F= '{print $2}' | awk '{print $1}' | tr -d ' ')

if [ -z "$global_min" ]; then
  echo "ERROR: could not parse min_line_coverage from $THRESHOLDS_TOML" >&2
  exit 2
fi

global_actual=$(jq -r '.data[0].totals.lines.percent' "$COV_JSON")
if [ -z "$global_actual" ] || [ "$global_actual" = "null" ]; then
  echo "ERROR: could not parse global line coverage from $COV_JSON" >&2
  exit 2
fi

if awk "BEGIN { exit !($global_actual >= $global_min) }"; then
  printf 'GLOBAL: %.2f%% >= %.2f%%  PASS\n' "$global_actual" "$global_min"
else
  printf 'GLOBAL: %.2f%% <  %.2f%%  FAIL\n' "$global_actual" "$global_min"
  exit 1
fi

# ---- Per-module checks ----------------------------------------------------
# Format expected in thresholds.toml:
#   "<path>" = <pct>  # optional comment
# Lines outside the [modules] table are ignored; only lines that match
# the quoted-key = number pattern are evaluated.

exit_code=0
pass_count=0
fail_count=0
warn_count=0

# Read coverage JSON once and produce a tabbed (path \t pct \t covered \t count)
# stream we can look up cheaply. We anchor on '/src/<path>' so the relative key
# in the toml matches whether the workspace path is /Users/.../src/foo.rs or
# /home/runner/.../src/foo.rs.
cov_table=$(jq -r '
  .data[0].files[]
  | [
      (.filename | sub(".*/src/"; "")),
      (.summary.lines.percent),
      (.summary.lines.covered),
      (.summary.lines.count)
    ]
  | @tsv
' "$COV_JSON")

# Read every quoted module key in thresholds.toml once so */mod.rs aggregation
# can exclude descendants owned by their own floor entry (no double-counting).
tracked_modules=$(awk '
  /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
  match($0, /^[[:space:]]*"[^"]+"[[:space:]]*=[[:space:]]*[0-9]+(\.[0-9]+)?/) {
    s = substr($0, RSTART, RLENGTH)
    sub(/^[[:space:]]*"/, "", s)
    sub(/".*$/, "", s)
    print s
  }
' "$THRESHOLDS_TOML")

lookup_pct() {
  # $1: module path (relative to src/)
  # Exact file match ALWAYS wins when present so instrumented namespace facades
  # (e.g. `handlers/mod.rs`, `store/mod.rs`) and files with pre-existing
  # untracked sibling subdirs (e.g. `cli/backup.rs` + `cli/backup/pg_native.rs`)
  # never regress on unrelated files.
  # When the exact file is absent (e.g. replaced by `<dir>/mod.rs` + submodules
  # or a pure re-export `mod.rs` omitted by `cargo llvm-cov --json`), fall back
  # to the exact line-weighted aggregate across `<dir>/**/*.rs`, symmetrically
  # excluding any descendant owned by another entry in `thresholds.toml`.
  # Fails closed with ZERO_COUNT if the fallback directory has count == 0.
  local p="$1"
  local mod_on_disk=0
  if [[ "$p" == *.rs && "$p" != "mod.rs" && "$p" != */mod.rs && -f "${REPO_ROOT}/src/${p%.rs}/mod.rs" ]]; then
    mod_on_disk=1
  elif [[ "$p" == */mod.rs && -f "${REPO_ROOT}/src/${p}" ]]; then
    mod_on_disk=1
  fi
  printf '%s\n' "$cov_table" | TRACKED_MODULES="$tracked_modules" awk -F'\t' -v p="$p" -v mod_on_disk="$mod_on_disk" '
    function is_excluded_descendant(path,    i, ex) {
      for (i = 1; i <= n_excl_exact; i++) {
        if (path == excl_exact[i]) return 1;
      }
      for (i = 1; i <= n_excl_pref; i++) {
        ex = excl_pref[i];
        if (index(path, ex) == 1) return 1;
      }
      return 0;
    }
    BEGIN {
      exact = "";
      found_exact = 0;
      is_rs = (p ~ /\.rs$/ && p !~ /(^|\/)mod\.rs$/);
      is_dir_mod = (p ~ /\/mod\.rs$/);
      dir_prefix = "";
      if (is_rs) {
        stem = p;
        sub(/\.rs$/, "", stem);
        dir_prefix = stem "/";
      } else if (is_dir_mod) {
        dir_prefix = p;
        sub(/mod\.rs$/, "", dir_prefix);
      }
      n_excl_exact = 0;
      n_excl_pref = 0;
      if (is_rs || is_dir_mod) {
        n_keys = split(ENVIRON["TRACKED_MODULES"], all_keys, "\n");
        for (i = 1; i <= n_keys; i++) {
          k = all_keys[i];
          if (k == "" || k == p) continue;
          if (index(k, dir_prefix) != 1) continue;
          if (k ~ /\/mod\.rs$/) {
            kdir = k;
            sub(/mod\.rs$/, "", kdir);
            excl_exact[++n_excl_exact] = k;
            excl_pref[++n_excl_pref] = kdir;
          } else if (k ~ /\.rs$/) {
            kstem = k;
            sub(/\.rs$/, "", kstem);
            excl_exact[++n_excl_exact] = k;
            excl_pref[++n_excl_pref] = kstem "/";
          }
        }
      }
      has_dir_files = 0;
      sum_cov = 0;
      sum_cnt = 0;
    }
    $1 == p {
      exact = $2;
      found_exact = 1;
      exit;
    }
    (is_rs || is_dir_mod) && index($1, dir_prefix) == 1 && $1 ~ /\.rs$/ {
      if (is_excluded_descendant($1)) next;
      has_dir_files = 1;
      sum_cov += $3;
      sum_cnt += $4;
    }
    END {
      if (found_exact) {
        print exact;
      } else if ((is_rs || is_dir_mod) && (has_dir_files || mod_on_disk)) {
        if (sum_cnt <= 0) {
          print "ZERO_COUNT";
        } else {
          printf "%.6f\n", (100.0 * sum_cov) / sum_cnt;
        }
      }
    }
  '
}

while IFS= read -r line; do
  # Strip leading whitespace + skip pure comment / blank lines fast.
  case "$line" in
    \#*|"") continue ;;
  esac
  # Match: "<path>" = <pct>  with optional trailing comment
  if [[ "$line" =~ ^[[:space:]]*\"([^\"]+)\"[[:space:]]*=[[:space:]]*([0-9]+(\.[0-9]+)?) ]]; then
    path="${BASH_REMATCH[1]}"
    threshold="${BASH_REMATCH[2]}"

    current=$(lookup_pct "$path")

    if [ -z "$current" ]; then
      printf 'WARN: %-44s not in coverage report (skipping)\n' "$path"
      warn_count=$((warn_count + 1))
      continue
    fi

    if [ "$current" = "ZERO_COUNT" ]; then
      printf 'FAIL: %-44s decomposed directory module has 0 instrumented lines (fail-closed)\n' "$path"
      fail_count=$((fail_count + 1))
      exit_code=1
      continue
    fi

    if awk "BEGIN { exit !($current >= $threshold) }"; then
      pass_count=$((pass_count + 1))
      # Canary (#1424): a module that clears its floor by <0.5pp is one churn
      # commit away from a fragile-floor CI regression (the failure mode that
      # filed #1424 — daemon_runtime.rs slipping 85.88%→84.89% on unrelated
      # whole-workspace branch-count drift). Warn, never fail: this is a
      # proactive flag for maintainers to add headroom before it trips.
      if awk "BEGIN { exit !(($current - $threshold) < 0.5) }"; then
        headroom=$(awk "BEGIN { printf \"%.2f\", $current - $threshold }")
        printf 'CANARY: %-44s measured %.2f%% clears floor %s%% by only %spp (<0.5pp)\n' \
          "$path" "$current" "$threshold" "$headroom"
        warn_count=$((warn_count + 1))
      fi
    else
      printf 'FAIL: %-44s measured %.2f%% < threshold %s%%\n' \
        "$path" "$current" "$threshold"
      fail_count=$((fail_count + 1))
      exit_code=1
    fi
  fi
done < "$THRESHOLDS_TOML"

echo "---"
printf 'PER-MODULE: %d pass, %d fail, %d warn\n' \
  "$pass_count" "$fail_count" "$warn_count"

if [ "$exit_code" -eq 0 ]; then
  echo "All per-module thresholds: PASS"
else
  echo "Per-module thresholds: FAIL — at least one module dropped below its floor."
  echo "Per playbook §8: thresholds rise across releases; NEVER fall."
  echo "Lowering a threshold requires explicit operator approval in the PR description."
fi

exit "$exit_code"

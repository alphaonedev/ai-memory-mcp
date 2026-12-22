#!/usr/bin/env bash
# #3200 — one house truthy/falsy grammar. The narrow 2-term forms
#   v == "1" || <id>.eq_ignore_ascii_case("true")   (drops yes/on, no trim)
#   v == "0" || <id>.eq_ignore_ascii_case("false")  (drops no/off)
# silently ignore half the house 1/true/yes/on convention (e.g. REQUIRE_TLS=yes
# was inert). Every truthy/falsy env check must route through the ONE grammar in
# security_profile::{is_truthy,is_falsy}. This gate DERIVES the offending site
# list by grep and HARD-BLOCKS any narrow form outside the documented
# deliberate-narrow allowlist. Toolchain-free (grep only).
set -euo pipefail

# --self-test (rule m): prove the gate still catches its target. Plant a narrow
# form at a production path in a throwaway copy UNDER .local-runs (never /tmp),
# assert the gate rejects it, then clean up.
if [ "${1:-}" = "--self-test" ]; then
  base="$(pwd)"; work="$base/.local-runs/truthy-gate-selftest.$$"
  trap 'chmod -R u+rwx "$work" 2>/dev/null || true; rm -rf "$work"' EXIT
  rm -rf "$work"; mkdir -p "$work/src/handlers" "$work/scripts/qc-allowlists"
  cp "$base/scripts/check-truthy-grammar.sh" "$work/scripts/"
  cp "$base/scripts/qc-allowlists/truthy-grammar-narrow-allow.txt" "$work/scripts/qc-allowlists/"
  cat > "$work/src/handlers/plant.rs" <<'RS'
pub fn plant() -> bool {
    std::env::var("X").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false)
}
RS
  if "${BASH:-bash}" "$work/scripts/check-truthy-grammar.sh" "$work" >/dev/null 2>&1; then
    echo "check-truthy-grammar --self-test: FAIL (gate did NOT catch a planted narrow form)"; exit 1
  fi
  # Clean root src, then verify Stage-A workspace crate scanning & fail-closed symlink checks.
  printf 'pub fn ok() -> bool { true }\n' > "$work/src/handlers/plant.rs"
  mkdir -p "$work/crates/ai-memory-surface/src/handlers"
  cat > "$work/crates/ai-memory-surface/src/handlers/plant.rs" <<'RS'
pub fn plant_crate() -> bool {
    std::env::var("X").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false)
}
RS
  if "${BASH:-bash}" "$work/scripts/check-truthy-grammar.sh" "$work" >/dev/null 2>&1; then
    echo "check-truthy-grammar --self-test: FAIL (gate did NOT catch planted narrow form under crates/ai-memory-surface/src)"; exit 1
  fi
  printf 'pub fn ok() -> bool { true }\n' > "$work/crates/ai-memory-surface/src/handlers/plant.rs"
  if ! "${BASH:-bash}" "$work/scripts/check-truthy-grammar.sh" "$work" >/dev/null 2>&1; then
    echo "check-truthy-grammar --self-test: FAIL (clean crates/ai-memory-surface/src rejected)"; exit 1
  fi
  # Dot-prefixed crate dir must be scanned (never skipped).
  mkdir -p "$work/crates/.hidden/src"
  cat > "$work/crates/.hidden/src/plant.rs" <<'RS'
pub fn plant_hidden() -> bool {
    std::env::var("X").map(|v| v == "0" || v.eq_ignore_ascii_case("false")).unwrap_or(false)
}
RS
  if "${BASH:-bash}" "$work/scripts/check-truthy-grammar.sh" "$work" >/dev/null 2>&1; then
    echo "check-truthy-grammar --self-test: FAIL (gate did NOT scan dot-prefixed crates/.hidden/src)"; exit 1
  fi
  rm -rf "$work/crates/.hidden"
  # Symlinked crate member (.sym) must fail closed.
  ln -s ai-memory-surface "$work/crates/.sym"
  if "${BASH:-bash}" "$work/scripts/check-truthy-grammar.sh" "$work" >/dev/null 2>&1; then
    echo "check-truthy-grammar --self-test: FAIL (symlinked crates/.sym did not fail closed)"; exit 1
  fi
  rm -f "$work/crates/.sym"
  # Symlinked member src dir must fail closed.
  mv "$work/crates/ai-memory-surface/src" "$work/crates/ai-memory-surface/src_aside"
  ln -s src_aside "$work/crates/ai-memory-surface/src"
  if "${BASH:-bash}" "$work/scripts/check-truthy-grammar.sh" "$work" >/dev/null 2>&1; then
    echo "check-truthy-grammar --self-test: FAIL (symlinked crates/ai-memory-surface/src did not fail closed)"; exit 1
  fi
  rm -f "$work/crates/ai-memory-surface/src"
  mv "$work/crates/ai-memory-surface/src_aside" "$work/crates/ai-memory-surface/src"
  # Symlinked crates root must fail closed.
  mv "$work/crates" "$work/crates_aside"
  ln -s crates_aside "$work/crates"
  if "${BASH:-bash}" "$work/scripts/check-truthy-grammar.sh" "$work" >/dev/null 2>&1; then
    echo "check-truthy-grammar --self-test: FAIL (symlinked crates root did not fail closed)"; exit 1
  fi
  rm -f "$work/crates"
  # Non-dir crates root must fail closed.
  printf 'not a dir\n' > "$work/crates"
  if "${BASH:-bash}" "$work/scripts/check-truthy-grammar.sh" "$work" >/dev/null 2>&1; then
    echo "check-truthy-grammar --self-test: FAIL (non-dir crates root did not fail closed)"; exit 1
  fi
  rm -f "$work/crates"
  # Unreadable (chmod 000) and non-searchable (chmod 444) subdirectories under crates/ai-memory-surface/src must fail closed.
  if [ "$(id -u)" != "0" ]; then
    for _mode in 000 444; do
      mkdir -p "$work/crates/ai-memory-surface/src/unreadable"
      cat > "$work/crates/ai-memory-surface/src/unreadable/plant.rs" <<'RS'
pub fn hidden() -> bool {
    std::env::var("X").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false)
}
RS
      chmod "$_mode" "$work/crates/ai-memory-surface/src/unreadable"
      if "${BASH:-bash}" "$work/scripts/check-truthy-grammar.sh" "$work" >/dev/null 2>&1; then
        chmod 700 "$work/crates/ai-memory-surface/src/unreadable"
        echo "check-truthy-grammar --self-test: FAIL (chmod $_mode subdir under crates/ai-memory-surface/src did not fail closed)"; exit 1
      fi
      chmod 700 "$work/crates/ai-memory-surface/src/unreadable"
      rm -rf "$work/crates/ai-memory-surface/src/unreadable"
    done
    rm -rf "$work/crates"
  fi
  echo "check-truthy-grammar --self-test: OK (planted root, crate, dot-crate narrow forms and symlink/non-dir/unreadable shapes rejected)"; exit 0
fi

ROOT="${1:-.}"; cd "$ROOT"
ALLOW="scripts/qc-allowlists/truthy-grammar-narrow-allow.txt"
NARROW_T='== *"1" *\|\| *[A-Za-z_][A-Za-z0-9_]*\.eq_ignore_ascii_case\("true"\)'
NARROW_F='== *"0" *\|\| *[A-Za-z_][A-Za-z0-9_]*\.eq_ignore_ascii_case\("false"\)'

# Discover scan roots: root src plus every workspace member crates/<crate>/src
# (fail-closed on symlinks, non-dirs, or unreadable directories; dot-prefixed
# crate directories are never skipped).
_check_dir_tree_readable() {
  local _root="$1" _d
  if ! find "$_root" -type d >/dev/null 2>&1; then
    return 1
  fi
  while IFS= read -r -d '' _d; do
    if [ ! -r "$_d" ] || [ ! -x "$_d" ]; then
      return 1
    fi
  done < <(find "$_root" -type d -print0 2>/dev/null)
  return 0
}

SCAN_ROOTS=()
discover_scan_roots() {
  if [ -L src ]; then
    echo "::error::#3200 symlink refused at src" >&2
    return 1
  fi
  if [ -e src ]; then
    if [ ! -d src ] || [ ! -r src ] || [ ! -x src ]; then
      echo "::error::#3200 src is not a readable directory" >&2
      return 1
    fi
    if ! _check_dir_tree_readable src; then
      echo "::error::#3200 unreadable subdirectory under src" >&2
      return 1
    fi
    SCAN_ROOTS+=(src)
  fi
  if [ -L crates ]; then
    echo "::error::#3200 symlink refused at crates" >&2
    return 1
  fi
  if [ -e crates ]; then
    if [ ! -d crates ] || [ ! -r crates ] || [ ! -x crates ]; then
      echo "::error::#3200 crates is not a readable directory" >&2
      return 1
    fi
    local member msrc sym
    while IFS= read -r -d '' member; do
      if [ -L "$member" ]; then
        echo "::error::#3200 symlink refused at $member" >&2
        return 1
      fi
      if [ ! -d "$member" ] || [ ! -r "$member" ] || [ ! -x "$member" ]; then
        echo "::error::#3200 non-directory or unreadable crate entry $member" >&2
        return 1
      fi
      msrc="$member/src"
      if [ -L "$msrc" ]; then
        echo "::error::#3200 symlink refused at $msrc" >&2
        return 1
      fi
      if [ -e "$msrc" ]; then
        if [ ! -d "$msrc" ] || [ ! -r "$msrc" ] || [ ! -x "$msrc" ]; then
          echo "::error::#3200 $msrc is not a readable directory" >&2
          return 1
        fi
        if ! _check_dir_tree_readable "$msrc"; then
          echo "::error::#3200 unreadable subdirectory under $msrc" >&2
          return 1
        fi
        sym="$(find "$msrc" -type l -print 2>/dev/null | head -1 || true)"
        if [ -n "$sym" ]; then
          echo "::error::#3200 symlink refused at $sym" >&2
          return 1
        fi
        SCAN_ROOTS+=("$msrc")
      fi
    done < <(find crates -mindepth 1 -maxdepth 1 -print0)
  fi
  if [ "${#SCAN_ROOTS[@]}" -eq 0 ]; then
    echo "::error::#3200 no source directories found to scan" >&2
    return 1
  fi
}
discover_scan_roots || exit 1

# Production-vs-test boundary mirrors check-vendor-literals.sh: skip *test*.rs
# and every line at/below the first `mod tests {` in each file.
prod_hits() {  # $1 = regex
  local re="$1" hits=""
  while IFS= read -r f; do
    case "$(basename "$f")" in *test*.rs|tests.rs) continue;; esac
    local cut; cut=$(grep -nE '^\s*(pub )?mod tests\b' "$f" | head -1 | cut -d: -f1 || true)
    local body; if [ -n "$cut" ]; then body=$(sed -n "1,$((cut-1))p" "$f"); else body=$(cat "$f"); fi
    while IFS= read -r m; do [ -n "$m" ] && hits+="$f:$m"$'\n'; done < <(printf '%s\n' "$body" | grep -nE "$re" || true)
  done < <(find "${SCAN_ROOTS[@]}" -type f -name '*.rs' | LC_ALL=C sort)
  printf '%s' "$hits"
}
# The allowlist names deliberate-narrow SYMBOLS; a hit is exempt only if its
# enclosing fn is allowlisted. Simplest robust check: the ONLY sanctioned narrow
# site is governance_fail_open_value_enabled's body — exempt a hit iff the file's
# nearest preceding `fn <name>` is allowlisted for that file.
allowed_syms() { grep -vE '^\s*#|^\s*$' "$ALLOW" | awk '{print $1}'; }  # file::sym
rc=0
for kind in T F; do
  re="NARROW_$kind"; re="${!re}"
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    f="${line%%:*}"; rest="${line#*:}"; lno="${rest%%:*}"
    # nearest preceding `fn <name>` at column 0..8
    sym=$(sed -n "1,${lno}p" "$f" | grep -oE 'fn [A-Za-z_][A-Za-z0-9_]*' | tail -1 | awk '{print $2}')
    key="$f::$sym"
    if allowed_syms | grep -qxF "$key"; then continue; fi
    echo "::error::#3200 narrow truthy/falsy grammar (drops yes/on|no/off) at $f:$lno — route through security_profile::{is_truthy,is_falsy}"
    rc=1
  done < <(prod_hits "$re")
done
[ "$rc" = 0 ] && echo "check-truthy-grammar: OK (no un-allowlisted narrow grammar)"
exit "$rc"

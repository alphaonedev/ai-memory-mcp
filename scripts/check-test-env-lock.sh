#!/usr/bin/env bash
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
#
# v1.0.0 (issue #2146 -- the grep-gate half of issue #2127's Fix section,
# not delivered by PR #2142; filed by the Fable pre-merge audit of #2142).
#
# HARD-BLOCK any src/**/*.rs or tests/**/*.rs file that mutates the
# process-global $HOME environment variable (`std::env::set_var("HOME"`
# / `std::env::remove_var("HOME"`) without also referencing the
# crate-canonical `crate::config::test_env_lock()` serialization guard
# somewhere in the SAME file.
#
# WHY THIS GATE EXISTS. `std::env::set_var` is unsound under concurrent
# access -- two cargo-test threads mutating $HOME at the same time is a
# real data race, not merely a style nit. This defect class has
# recurred THREE times: #1998 -> #2115 -> #2127, each time because a
# new module hand-rolled its own module-local `static LOCK: Mutex<()>`
# instead of reusing the ONE canonical `crate::config::test_env_lock()`
# -- so two DIFFERENT modules' $HOME-mutating tests could still race
# each other cross-module even though each was individually serialized
# within its own file. PR #2142 (fix/2127-test-env-lock) migrated every
# then-existing $HOME site onto the shared lock but shipped WITHOUT the
# mechanical gate issue #2127's Fix section also specified. Issue #2146
# (the Fable audit of #2142) is that residual; this script closes it.
#
# SCOPE: FILE-scoped presence-pairing, deliberately NOT function-scoped.
# A brace-balanced per-fn scan (the naively "more precise" structural
# option) produces a real FALSE POSITIVE against this exact codebase:
# src/config.rs's test module defines a local one-line delegate
#
#     fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
#         super::test_env_lock()
#     }
#
# and several $HOME-mutating tests in that same file call
# `env_var_lock()`, never the literal token `test_env_lock` -- a
# per-fn scan would flag those as violations even though they ARE
# correctly serialized (transitively, through the delegate). File-scope
# presence-pairing has no such false positive: the delegate's OWN body
# cites `test_env_lock`, so the FILE satisfies the pairing even though
# an individual call site's tokens do not. This mirrors the Fable
# audit's own proposed fix verbatim ("file-scope grep pairing is
# sufficient at this codebase's scale: every current file with a HOME
# mutation also contains the test_env_lock token") -- verified true
# against every current site as of this gate's authorship.
#
# CLOSED-BY-#2153 RESIDUAL: the file-scope pairing above only proves the
# literal token `test_env_lock` appears SOMEWHERE in the file -- it does
# not distinguish a real call from a bare MENTION inside a `//` comment
# (issue #2153a: a file could hand-roll its own local lock while merely
# commenting "unlike test_env_lock, we use our own local mutex here" and
# still pass), nor did it catch the KNOWN RESIDUAL GAP #2146 originally
# flagged: a NEW test fn added to a file that is ALREADY compliant
# (contains test_env_lock somewhere, for its OTHER tests) hand-rolling
# its own unserialized $HOME mutation nearby -- in EITHER of two shapes:
# a nearby hand-rolled `static ... Mutex<()>` lock, OR (the #2163 Fable-
# audit residual) NO lock at all, a truly NAKED $HOME mutation. Three
# arms close both:
#
#   (a) Comment-insensitive pairing. The token search now runs over
#       comment-STRIPPED content (`//` to end-of-line removed per line,
#       mirroring the sibling stdin gate's per-line strip) before the
#       whole-file `grep -q` -- a comment-only mention of the token no
#       longer satisfies the pairing. This is a single-line strip: it
#       does not understand block comments (`/* ... */`) or a `//`
#       inside a string literal (e.g. a URL) -- both out of scope for
#       this bash gate, same bound as the stdin gate's twin.
#
#   (b) Module-local-lock adjacency arm (the #2146-proposed detector
#       arm PR #2149 did not deliver). Independent of whole-file
#       pairing, any `static <NAME>: ...Mutex<()>`-style module-local
#       lock declaration WITHIN A WINDOW_LINES-line window of a $HOME
#       mutation, with no (comment-stripped) `test_env_lock` reference
#       in that SAME window, is flagged -- even in a file that is
#       otherwise file-scope-compliant for its OTHER tests. The window
#       (not a whole-file "any local lock anywhere" check) is what lets
#       this arm coexist with src/config.rs, which legitimately declares
#       several UNRELATED module-local locks (GATE_LOCK, CAP_LOCK, and
#       test_env_lock()'s own internal static) thousands of lines away
#       from its $HOME-mutating tests -- a whole-file check would
#       false-positive there; a windowed one does not (verified against
#       the live tree at authorship).
#
#   (c) Fn-scoped naked-mutation arm (issue #2163 -- the Fable audit's
#       residual, the fn/block-scoped follow-up arm (b)'s NARROWER
#       RESIDUAL note sketched, now delivered). For each brace-balanced
#       `#[test]`-attributed fn body that mutates $HOME, the SAME fn body
#       MUST also acquire a guard: either the literal `test_env_lock`
#       token OR a call to a local delegate-wrapper fn (a fn whose own
#       body cites the token, e.g. src/config.rs's `env_var_lock()` --
#       resolved by guard_wrapper_names). A `#[test]` fn that mutates
#       $HOME with NO guard token anywhere in its own body is flagged --
#       even in a file that is file-scope-compliant for its OTHER tests,
#       and even when NO local lock declaration exists to make arm (b)
#       fire. This closes the naked-mutation shape (arm (a) passed because
#       the file has the token for its other tests; arm (b) never fired
#       because there was no local lock decl to be adjacent to). Being
#       fn-scoped rather than windowed, it neither splits a long
#       save/restore body from its guard acquisition nor consults
#       config.rs's UNRELATED module-local statics at all -- only the
#       mutating fn's OWN body matters, which is why the delegate-wrapper
#       carve-out (a `#[test]` fn calling `env_var_lock()`) is honoured
#       rather than false-positived. Scoping to `#[test]` entry points
#       (rather than every fn) is also what keeps arm (c) off the
#       legitimate RAII-guard pattern in src/recover/transcript_paths.rs,
#       where the $HOME mutation sits in a `HomeGuard::set` / `Drop::drop`
#       HELPER method serialized by its CALLER (every test acquires
#       `home_lock()` before constructing the guard), not in the `#[test]`
#       fn itself.
#
# Every one of the six production sites (src/embeddings.rs,
# src/reranker.rs, src/config.rs, src/cli/commands/config.rs,
# src/cli/rules.rs, src/recover/transcript_paths.rs) is correctly gated
# under all three arms, and any wholesale-NEW file that mutates $HOME
# without EVER mentioning test_env_lock in real code is caught
# unconditionally -- the class the issue's recurrence history
# (#1998/#2115/#2127) actually exhibited each time.
#
# NARROWER RESIDUAL (documented, not silently overclaimed): arm (c) is
# scoped to `#[test]` entry points so it does not false-positive the
# legitimate RAII-guard-HELPER pattern (a `HomeGuard::set` method
# serialized by its caller). The cost is a strictly-narrower residual: a
# naked $HOME mutation HIDDEN inside a NON-`#[test]` helper fn that a
# separate `#[test]` fn calls WITHOUT acquiring the lock would evade arm
# (c) -- but that is (i) a different, narrower shape than the #2163 naked-
# `#[test]`-fn shape it closes, (ii) equally invisible to arms (a) and
# (b), and (iii) indistinguishable by any grep gate from the legitimate
# caller-serialized RAII helper it must spare. guard_wrapper_names also
# resolves only ONE level of delegate indirection (matching the config.rs
# `env_var_lock` pattern; a wrapper-of-a-wrapper is not chased), and the
# per-line string-literal strip cannot see a multi-line raw string
# (`r#"..."#`) whose body carries an unbalanced brace -- the same
# documented bound as the sibling stdin gate's cfg_test_ranges. None of
# these shapes exists in the live tree at authorship (the clean-tree run
# is the load-bearing check).
#
# ALLOWLIST (a structural exception, not a denylist of bad patterns): a
# SEPARATE TEST BINARY that documents its own out-of-process
# serialization is exempt -- `tests/form_7_agent_external_wiring.rs`
# documents `--test-threads=1` inline and is a distinct compiled test
# target from the `src/`-embedded #[cfg(test)] cohort, so it cannot
# race those tests regardless of whether it references the crate-
# internal lock (which it structurally cannot reach -- `test_env_lock`
# is `pub(crate)`, not exported across the test-binary boundary).
#
# ARM (d) -- issue #3475 (2026-09-02). Arms (a)-(c) above police HOW a
# $HOME mutation is serialized. Arm (d) polices WHETHER a `src/**` test may
# mutate the process environment AT ALL, because #3475 proved the
# serialization answer does not generalize: a lock only helps when every
# READER takes it too, and the readers here are several hundred lib tests
# that resolve `AI_MEMORY_AGENT_ID` transitively. It is a per-file CENSUS
# RATCHET against scripts/qc-allowlists/test-env-mutation-baseline.txt -- counts may fall
# freely and never rise. Its full rationale sits with the code, below the
# arms (a)-(c) main loop.
#
# ARM (e) -- issue #3523 (2026-09-06). Arm (d) counts LITERAL
# `set_var(` / `remove_var(` LINES per file, so an env write routed through
# a CROSS-FILE HELPER is invisible to it: the file spells neither verb, its
# count stays 0, and a file that mutates the environment on every test can
# be absent from the arm (d) baseline entirely. That is not hypothetical --
# `src/log_paths.rs` (73 helper-routed writes) and `src/encryption/mod.rs`
# route every mutation through `crate::test_support::EnvGuard` and neither
# appears in the arm (d) baseline at all.
#
# ENUMERATION (the #3523 ask: grep `set_var` under src/ and list every
# wrapper). ~50 non-`#[test]` functions in `src/` call `std::env::set_var`
# or `remove_var`. They split cleanly:
#
#   * FILE-LOCAL wrappers (the large majority) -- `clear_witness_env`,
#     `scrub_llm_env`, `clear_posture_env`, `set_fully_hardened_env`,
#     `with_mult`, `with_hatch`, `clear_llm_env_1143`, and the many
#     per-module RAII `set` / `drop` pairs (`src/cli/store.rs`,
#     `src/cli/doctor.rs`, `src/mcp/tools/capture_turn.rs`,
#     `src/handlers/federation_receive.rs`,
#     `src/federation/identity/resolver.rs`,
#     `src/recover/transcript_paths.rs`, ...). These need NO new arm: the
#     wrapper's own `set_var` line lives in the SAME file as its callers, so
#     arm (d) already counts the file. Arm (e) would only re-count them.
#
#   * CROSS-FILE helpers -- the wrapper is defined in one file and called
#     from others, so the CALLING file carries no countable line. These are
#     what arm (e) exists for. Counted:
#       - `crate::test_support::EnvGuard` (`capture` / `set` / `unset`) --
#         the #3523 subject; writes a CALLER-CHOSEN value to a
#         CALLER-CHOSEN key.
#       - `identity::agent_id_env_set_guard` / `agent_id_env_unset_guard` --
#         the #3475 caller principal (the set guard is ALSO counted by arm
#         (d)'s AGENT_ID_INSTALL_PATTERN; double duty is harmless in a
#         ratchet).
#       - `identity::attest::permissive_attestation_for_lib_tests` and
#         `handlers::tests::install_security_bypass_for_legacy_tests` --
#         fixed-value, but they RELAX a security posture process-wide, so a
#         new call site is exactly what a reviewer should see.
#
#   * DOCUMENTED-EXEMPT cross-file fixtures -- `identity::test_key_dir`
#     (`install` / `arm` / `bind_key_dir_env`, #3584) and
#     `cli::test_utils::ensure_no_config_env`. Both write a FIXED,
#     isolation-PRESERVING value (a per-process test key directory, now
#     also `AI_MEMORY_KEY_DIR` pointed at that sandbox so an ambient
#     harness override cannot leak in; `AI_MEMORY_NO_CONFIG=1`) and both
#     are near-mandatory boilerplate on new tests. Counting them would
#     make arm (e) fire on almost every added test -- the shape that gets
#     a gate switched off within a week -- while catching nothing an
#     operator would act on. They are named here so the exemption is a
#     decision, not an oversight. The helper file's OWN set_var lines
#     still count in arm (d); only CALL SITES of install() are exempt
#     from arm (e).
#
# Like arm (d) this is a per-file CENSUS RATCHET, against its OWN baseline
# (scripts/qc-allowlists/test-env-helper-mutation-baseline.txt) so the
# #3475 baseline stays byte-identical: counts may fall freely and never
# rise. Seeded at the #3523 commit, which is why it is green on a tree that
# already carries 26 helper-routed files.
#
# ARM (f) -- issue #3539 (2026-09-08). The SQLCipher passphrase channel.
#
# Arms (a)-(e) police the process ENVIRONMENT. Arm (f) polices a second
# process-global that behaves exactly like one but is invisible to them:
# the `cfg(test)` passphrase slot
# (`storage::connection::DB_PASSPHRASE`, a
# `static RwLock<Option<String>>` under `cfg(test)`, a never-clearable
# `OnceLock` in production).
#
# WHAT #3539 WAS. `refuse_at_rest_requested_without_sqlcipher()` runs on
# EVERY sqlite open and refuses when `passphrase_requested()` is true --
# and that consults BOTH `AI_MEMORY_DB_PASSPHRASE` AND the slot. Two lib
# tests seed the slot (`storage::connection::tests::
# db_passphrase_test_reset_does_not_poison_later_open_b11` and
# `daemon_runtime::tests::
# test_apply_startup_env_with_db_passphrase_file_does_not_export_env`).
# The old `DbPassphraseGuard` only RESET the slot on enter and on drop --
# a bound, not an exclusion -- so `daemon_runtime::tests::
# test_bootstrap_serve_keyword_tier_no_embedder`, which took NO lock and
# opens sqlite through `bootstrap_serve`, could land inside a live seed
# window and take the sqlcipher refusal (`Check (macos-fed,sqlite)`,
# 2026-09-08). Same shape as #3517/#3523: a process-global written under
# a lock that the READERS do not take.
#
# THE FIX THIS ARM PINS. One funnel, `test_support::PassphraseEnvIsolation`
# -- it takes the crate-canonical env mutex AND clears
# `AI_MEMORY_DB_PASSPHRASE` for its lifetime. Seeders cannot bypass it in
# Rust at all (`DbPassphraseGuard::enter` takes `&PassphraseEnvIsolation`,
# so the illegal state is unrepresentable); readers enter it through
# `test_support::no_passphrase_guard()`, which also asserts the slot is
# empty. This arm is the grep-level twin for the shapes a type signature
# cannot reach.
#
# WHAT IT FLAGS -- in `src/**` only (that is the ONE lib test binary whose
# threads share the slot; every `tests/*.rs` is its own process, so gating
# it would invert the control, exactly as for arms (d)/(e)). For each
# brace-balanced `#[test]`-attributed fn body, reusing arm (c)'s fn-scoped
# detector verbatim:
#
#   * SEED half -- a call to `set_db_passphrase(`, a
#     `set_var`/`remove_var` of `ENV_DB_PASSPHRASE` /
#     `"AI_MEMORY_DB_PASSPHRASE"`, or an `EnvGuard::capture(` of that
#     variable, with no guard token in the same fn body.
#   * READER half -- a call to `bootstrap_serve(` (the plain-sqlite daemon
#     boot; the #3539 victim cohort) with no guard token in the same fn
#     body. On the #3539 tip ALL ELEVEN of those call sites were naked,
#     which is what made the failure a scheduling coin-flip.
#
# GUARD TOKENS: `PassphraseEnvIsolation`, `no_passphrase_guard`, and
# `env_lock` -- the last one because the crate-canonical mutex is spelled
# `test_support::env_lock()` / `config::test_env_lock()` (both contain the
# substring) and holding IT is what provides the exclusion. The
# caller-identity lock `env_var_lock()` deliberately does NOT match: it is
# a different mutex. `DbPassphraseGuard` alone is deliberately NOT a token
# either -- it is the thing being funnelled, not the funnel.
#
# BOUNDS (documented, not overclaimed). Line-based and fn-scoped, so it
# shares every lexical bound of arm (c) (one level of delegate
# indirection is NOT chased here -- the token list is literal). It pins
# the two seed sites and the `bootstrap_serve` reader cohort; a lib test
# that opens a plain sqlite store by some OTHER route and takes no window
# is still theoretically exposed to a seeder, and closing that would mean
# either sweeping every sqlite-opening test onto the mutex or making the
# slot thread-local -- the latter would silently stop the S1 fail-closed
# gate from firing on a worker thread, which is a worse trade than the
# residual. Widen the READER pattern here if a new victim cohort appears.
#
# ARM (h) -- issue #3517 (2026-09-16). The READER census. Arms (d)/(e)
# ratchet the WRITERS of AI_MEMORY_AGENT_ID; a lib test that READS it through
# an identity-resolving entry point (`resolve_actor` / `resolve_agent_id` /
# `resolve_governance_subject` / a `handle_*` of a file that calls one /
# `handle_request`) while assuming it is ABSENT is exposed to the same race
# and was ungated. Per-file ratchet of unguarded reader TESTS against
# scripts/qc-allowlists/test-agent-id-reader-baseline.txt; a reader retires
# by MOVING to its own test binary (the arm (e) remedy) when its entry point
# is `pub`, else by holding a token plus an explicit, reviewed
# `--update-baseline` widening. See the arm (h) header block below.
#
# Usage:
#   scripts/check-test-env-lock.sh
#     - exit 0 on clean, exit 1 on any violation (arms (a)-(h))
#   scripts/check-test-env-lock.sh --reader-census
#     - list every unguarded reader test arm (h) counts (`path:line:test`)
#   scripts/check-test-env-lock.sh --update-baseline
#     - rewrite the THREE census baselines (arm (d) #3475, arm (e) #3523,
#       arm (h) #3517). Any number it RAISES is a deliberate widening of the
#       control and must be justified in review; lowering one is always safe.
#   scripts/check-test-env-lock.sh --self-test
#     - injects: a violating fixture ($HOME mutation, zero test_env_lock
#       reference anywhere in the file), a compliant fixture (same
#       shape, but the file also references test_env_lock), a
#       hand-rolled-local-lock fixture (defines its own static
#       Mutex<()> and never references test_env_lock -- exercises the
#       #1998/#2115/#2127 recurrent class directly), a comment-only-
#       mention fixture (issue #2153a -- the token appears ONLY inside
#       a `//` comment), a module-local-lock-adjacency fixture
#       (issue #2153b -- file-scope-compliant for its FIRST test, but a
#       SECOND test >WINDOW_LINES away hand-rolls its own local lock for
#       its own $HOME mutation), a NAKED-mutation fixture (issue #2163 --
#       file-scope-compliant for its FIRST test, but a SECOND test far
#       below mutates $HOME with NO lock of any kind -- caught by arm (c)
#       only), and a DELEGATE-WRAPPER compliant fixture (issue #2163
#       over-widen guard -- a test acquiring its guard via a local
#       delegate wrapper that transitively cites the token, which arm (c)
#       must NOT false-positive), an ARM-(d) fixture (issue #3475 -- a
#       wholly-new `src/**` file that INSTALLS a value into the
#       process-global AI_MEMORY_AGENT_ID, invisible to arms (a)-(c)
#       because it never touches $HOME), an ARM-(e) fixture (issue #3523
#       -- helper-routed EnvGuard write), and an ARM-(f) fixture (issue
#       #3577 -- qualified config::set_lineage_dag( outside the funnel);
#       verifies the gate catches all eight violators and spares the
#       compliant fixtures, then cleans up. Exit 0 on PASS.

set -euo pipefail

# Membership test that is safe under `set -o pipefail` (#3608 / #2414).
# `printf | grep -q` is a SIGPIPE footgun: grep -q closes the pipe on the
# first match, printf gets EPIPE, and pipefail makes a HIT look like a miss
# (the --self-test then reports FAIL even though every probe is in the
# captured output).
hay_has() {
    grep -q "$1" <<<"$2"
}

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Structural allowlist: files that are NOT required to reference
# test_env_lock because they run in a separately-compiled test BINARY
# with their own documented serialization discipline (see header).
ALLOWLISTED_FILES=(
    "tests/form_7_agent_external_wiring.rs"
    "tests/hf_cache_staged_3788.rs"
)

is_allowlisted () {
    local rel="$1"
    local f
    for f in "${ALLOWLISTED_FILES[@]}"; do
        [[ "$rel" == "$f" ]] && return 0
    done
    return 1
}

# HOME_PATTERN matches the two mutation forms this gate cares about:
# set_var("HOME" and remove_var("HOME" (both take the literal "HOME"
# string argument). A bare read via std::env::var("HOME") is NOT a
# mutation and is intentionally NOT gated.
HOME_PATTERN='(set_var|remove_var)\("HOME"'

# The crate-canonical guard token. A file passes when this literal
# substring appears ANYWHERE in its NON-COMMENT content -- either a
# direct `crate::config::test_env_lock()` call, or (per the config.rs
# delegate pattern documented above) a local wrapper fn whose own body
# cites it.
LOCK_TOKEN='test_env_lock'

# strip_line_comments <file>
# Echoes <file> with everything from the first `//` to end-of-line
# removed on every line (issue #2153a comment-insensitivity fix, mirrors
# the sibling scripts/check-test-stdin-reads.sh per-line strip). A
# single-line heuristic: it does not understand block comments
# (`/* ... */`) and does not special-case a `//` occurring inside a
# string literal (e.g. a URL) -- both are out of scope for this bash
# gate. `LOCK_TOKEN` has no legitimate reason to appear only after a
# `//` inside a URL-bearing string in this codebase, so the residual
# false-negative surface is negligible.
strip_line_comments () {
    sed -E 's#//.*$##' "$1" 2>/dev/null
}

# WINDOW_LINES: the adjacency window (in source lines) the module-
# local-lock detector arm (issue #2153b) uses to decide whether a
# hand-rolled static lock declaration is "adjacent to" a $HOME mutation
# site, as opposed to merely co-resident somewhere else in a large file.
# src/config.rs legitimately declares several UNRELATED module-local
# locks (GATE_LOCK, CAP_LOCK, and test_env_lock()'s own internal static)
# thousands of lines away from its $HOME-mutating tests -- a whole-file
# "any local lock anywhere" check would false-positive on that file; a
# windowed check does not (the nearest unrelated static in that file is
# ~870 lines from the nearest $HOME mutation, verified at authorship).
# 50 lines comfortably covers the recurrent shape (a static declared a
# handful of lines above the #[test] fn that acquires it).
WINDOW_LINES=50

# LOCAL_LOCK_PATTERN matches a module-local lock declaration in any of
# its shapes observed in this codebase: a bare `static X: Mutex<()>`, a
# `static X: std::sync::Mutex<()>` / `StdMutex<()>` / `tokio::sync::
# Mutex<()>` alias, or an `OnceLock<Mutex<()>>`-wrapped lazy-init (all
# contain the literal substring `Mutex<()>`, which the trailing `.*`
# reaches regardless of prefix -- this also structurally covers a
# `Lazy<Mutex<()>>` (once_cell-style) shape, per issue #2153b's ask,
# even though no live site of that exact spelling exists in this repo
# today). The canonical test_env_lock() function's OWN internal
# `static LOCK: OnceLock<Mutex<()>>` self-protects against a false
# match: that declaration line sits inside the SAME function body as
# the literal `fn test_env_lock` name, so any window reaching it also
# reaches the token itself.
LOCAL_LOCK_PATTERN='static[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*:.*Mutex<\(\)>'

# guard_wrapper_names <file>
# Echoes the NAME of every local delegate-wrapper fn whose brace-balanced
# body cites the crate-canonical LOCK_TOKEN -- e.g. src/config.rs's
#
#     fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
#         super::test_env_lock()
#     }
#
# so a $HOME-mutating test that acquires its guard by CALLING env_var_lock()
# (never spelling the literal `test_env_lock` in the test fn itself) is
# recognised as serialized. This is the fn-scoped generalization of the
# config.rs delegate-wrapper carve-out the arm (c) header sketches: without
# it, the fn-scoped naked-mutation arm (c) below would false-positive every
# config.rs delegate test (~40 sites at authorship). The canonical
# `fn test_env_lock` itself is excluded (its own name IS the token). Same
# per-line lexical bounds as the sibling scans: `//` comments stripped, then
# string literals stripped before brace-counting (a multi-line raw string
# with an unbalanced brace is out of scope, the documented sibling bound).
guard_wrapper_names () {
    awk -v tok="$LOCK_TOKEN" '
    { line = $0; sub(/\/\/.*$/, "", line) }
    !active && match(line, /(^|[^A-Za-z0-9_])fn[[:space:]]+[A-Za-z_][A-Za-z0-9_]*/) {
        name = substr(line, RSTART, RLENGTH); sub(/^.*fn[[:space:]]+/, "", name)
        active = 1; depth = 0; opened = 0; cited = 0; curname = name
    }
    active {
        if (index(line, tok) > 0) cited = 1
        counted = line; gsub(/"[^"]*"/, "", counted)
        o = gsub(/\{/, "{", counted); depth += o; if (o > 0) opened = 1
        c = gsub(/\}/, "}", counted); depth -= c
        if (opened && depth <= 0) {
            if (cited && curname != tok) print curname
            active = 0
        }
    }
    ' "$1" 2>/dev/null | LC_ALL=C sort -u
}

# naked_home_mutations <file> <guard-tokens-COMMA-list> <mut-linenos-csv>
#
# SEPARATOR (#3523): the guard-token list is COMMA-separated, not
# newline-separated. `awk -v name=value` with a value containing a real
# NEWLINE is rejected outright by one-true-awk (`awk: newline in string ...`,
# exit 2) — the awk macOS ships and therefore the awk every local `--self-test`
# run used — while gawk/mawk (Linux, CI) accept it. The old newline form made
# this whole function exit 2 and emit NOTHING for any file whose
# `guard_wrapper_names` returned a name (i.e. whenever a delegate wrapper
# exists at all: `src/config.rs`, `src/recover/transcript_paths.rs`, and every
# self-test fixture that pairs a compliant test with a naked one). The caller
# consumed it through `< <(...)`, which discards the exit status, so arm (c)
# reported CLEAN while doing nothing — the #2444 shape, inside the gate built
# to catch that shape. Guard-token values are Rust identifiers, so a comma can
# never occur inside one. The caller now also CHECKS the exit status, so a
# future detector failure fails the gate instead of passing silently.
# Arm (c) -- the fn-scoped naked-mutation detector (issue #2163). For each
# brace-balanced `#[test]`-attributed fn body that contains a $HOME mutation
# line (linenos passed in from the caller's grep so the mutation forms stay
# defined in ONE place, HOME_PATTERN), require the SAME fn body to also
# contain a guard token -- the canonical `test_env_lock` OR a delegate-
# wrapper name from guard_wrapper_names. A TEST fn that mutates $HOME with NO
# guard token anywhere in its own body -- an ALREADY-file-scope-compliant
# file's NEW naked test with no lock of any kind, the exact #2163 residual
# that evaded BOTH prior arms (arm (a) whole-file pairing passes because the
# file DOES contain the token for its OTHER tests; arm (b) never fires
# because there is no local lock declaration to be adjacent to) -- is
# flagged. Emits `<lineno>:<raw line>` per flagged mutation, byte-identical
# to the `grep -n` shape the other arms format, so dedup against them is
# exact. Fn-scoped (not windowed): a long save/restore body never splits a
# mutation from its guard acquisition (the window false-negative the NARROWER
# RESIDUAL note flags for arm (b) cannot arise here), and config.rs's
# UNRELATED module-local statics are irrelevant because only the mutating
# fn's OWN body is consulted.
#
# The `#[test]`-attribute scoping is what keeps arm (c) off the legitimate
# RAII-guard pattern (src/recover/transcript_paths.rs): there, the $HOME
# mutation lives in a `HomeGuard::set` / `Drop::drop` HELPER method (NOT a
# `#[test]` fn) whose serialization is the CALLER's responsibility -- every
# test constructs it only after acquiring `home_lock()` (a delegate wrapper).
# A helper method carrying no guard token in its own body is therefore NOT a
# naked test; only a `#[test]` entry point that mutates $HOME with no guard
# in its own body is the #2163 shape. A test-attribute stack (any
# `#[..::test]` / `#[test]` line, with intervening `#[..]` attributes and
# doc-comment/blank lines tolerated) is tracked so `#[tokio::test]` etc.
# count too.
naked_home_mutations () {
    awk -v tokens="$2" -v muts="$3" '
    BEGIN {
        ntok = split(tokens, T, ",")
        nm = split(muts, M, ",")
        for (i = 1; i <= nm; i++) if (M[i] != "") is_mut[M[i] + 0] = 1
    }
    { line = $0; sub(/\/\/.*$/, "", line) }
    # Test-attribute adjacency: set the pending flag on any `#[..::test]` /
    # `#[test]` line; hold it across further `#[..]` attribute lines and
    # blank/doc-comment-stripped lines; clear it on any other real code
    # line. Only consulted when a fn signature is reached (below).
    !active && line ~ /^[[:space:]]*#\[([A-Za-z_][A-Za-z0-9_]*::)*test[]( ]/ { pending_test = 1; next }
    !active && match(line, /(^|[^A-Za-z0-9_])fn[[:space:]]+[A-Za-z_][A-Za-z0-9_]*/) {
        active = 1; is_test = pending_test; pending_test = 0
        depth = 0; opened = 0; has_guard = 0; mc = 0
    }
    !active && line !~ /^[[:space:]]*$/ && line !~ /^[[:space:]]*#\[/ { pending_test = 0 }
    active {
        for (i = 1; i <= ntok; i++) if (T[i] != "" && index(line, T[i]) > 0) has_guard = 1
        if (is_mut[FNR]) fmut[++mc] = FNR ":" $0
        counted = line; gsub(/"[^"]*"/, "", counted)
        o = gsub(/\{/, "{", counted); depth += o; if (o > 0) opened = 1
        c = gsub(/\}/, "}", counted); depth -= c
        if (opened && depth <= 0) {
            if (is_test && !has_guard) for (i = 1; i <= mc; i++) print fmut[i]
            active = 0
        }
    }
    ' "$1" 2>/dev/null
}

# Self-test mode -- inject contrived fixtures, run the gate, confirm it
# catches the violators and spares the compliant fixture, then clean up.
if [[ "${1:-}" == "--self-test" ]]; then
    echo "Test-env-lock gate: self-test mode (contrived violations -> expect HARD-BLOCK -> cleanup)"

    probe_violation="${ROOT}/src/.check_home_lock_violation_probe.rs"
    probe_compliant="${ROOT}/src/.check_home_lock_compliant_probe.rs"
    probe_handrolled="${ROOT}/src/.check_home_lock_handrolled_probe.rs"
    probe_comment_only="${ROOT}/src/.check_home_lock_comment_only_probe.rs"
    probe_arm_b="${ROOT}/src/.check_home_lock_arm_b_probe.rs"
    probe_naked="${ROOT}/src/.check_home_lock_naked_probe.rs"
    probe_delegate="${ROOT}/src/.check_home_lock_delegate_probe.rs"
    # Arm (d) (#3475) probe. Deliberately NOT dot-prefixed: arm (d) skips
    # dot-prefixed basenames (they can never be a compiled Rust module), so a
    # `.`-named fixture could not exercise it.
    probe_arm_d="${ROOT}/src/check_test_env_arm_d_probe_3475.rs"
    # Arm (e) (#3523) probes. Also NOT dot-prefixed, for the same reason.
    # The VIOLATOR routes its env write through `crate::test_support::EnvGuard`
    # and spells NEITHER `set_var` NOR `remove_var`, so it is invisible to
    # arms (a)-(d) by construction -- that invisibility IS the defect.
    # The EXEMPT probe uses the documented-exempt isolation fixture and must
    # be SPARED, so the exemption is proven deliberate rather than accidental.
    probe_arm_e="${ROOT}/src/check_test_env_arm_e_probe_3523.rs"
    probe_arm_e_exempt="${ROOT}/src/check_test_env_arm_e_exempt_probe_3523.rs"
    # Arm (e) NEAR MISS (#10204): a file that names only a type whose name
    # ENDS in the crate guard's name (the store-url guard) and calls a bare
    # `.set(`. The guard-name match is word-bounded, so it must be SPARED.
    probe_arm_e_wordbound="${ROOT}/src/check_test_env_arm_e_wordbound_probe_10204.rs"
    # Arm (f) (#3539) probes. Dot-prefixed like the arms (a)-(c) fixtures:
    # arm (f) scans dot-prefixed files (they are the only shape a scratch
    # fixture can take without also tripping arms (d)/(e), which skip them).
    probe_arm_f="${ROOT}/src/.check_passphrase_window_probe_3539.rs"
    probe_arm_f_compliant="${ROOT}/src/.check_passphrase_window_compliant_probe_3539.rs"


    # Arm (g) (#3577) probe. NOT dot-prefixed (arms (d)-(g) skip those).
    # A qualified config::set_lineage_dag( call in a new src/** file is
    # the seeder-leak shape; a method call on LineageDagIsolation is NOT.
    probe_arm_g="${ROOT}/src/check_test_env_arm_g_probe_3577.rs"
    # Arm (h) (#3517): an UNGUARDED reader test of an entry point (REJECT),
    # the same test holding the crate-wide lock (PASS), and a test of a
    # handler that takes the resolved caller as a PARAMETER and never reads
    # the env (PASS -- not reader-exposed).
    probe_arm_h="${ROOT}/src/check_test_env_arm_h_probe_3517.rs"
    probe_arm_h_compliant="${ROOT}/src/check_test_env_arm_h_compliant_probe_3517.rs"
    probe_arm_h_param="${ROOT}/src/check_test_env_arm_h_param_probe_3517.rs"

    for p in "$probe_violation" "$probe_compliant" "$probe_handrolled" "$probe_comment_only" "$probe_arm_b" "$probe_naked" "$probe_delegate" "$probe_arm_d" "$probe_arm_e" "$probe_arm_e_exempt" "$probe_arm_e_wordbound" "$probe_arm_f" "$probe_arm_f_compliant" "$probe_arm_g" "$probe_arm_h" "$probe_arm_h_compliant" "$probe_arm_h_param"; do
        if [[ -e "$p" ]]; then
            echo "ERROR: self-test scratch file already exists: $p" >&2
            echo "(cleanup may have failed in a prior run -- remove manually)" >&2
            exit 2
        fi
    done

    # #4292: every probe is removed on ANY exit, including an interrupted
    # one, and INT/TERM re-raise. See scripts/lib/selftest-probes.sh.
    source "${ROOT}/scripts/lib/selftest-probes.sh"
    selftest_probes_arm "$probe_violation" "$probe_compliant" "$probe_handrolled" "$probe_comment_only" "$probe_arm_b" "$probe_naked" "$probe_delegate" "$probe_arm_d" "$probe_arm_e" "$probe_arm_e_exempt" "$probe_arm_e_wordbound" "$probe_arm_f" "$probe_arm_f_compliant" "$probe_arm_g" "$probe_arm_h" "$probe_arm_h_compliant" "$probe_arm_h_param"

    # Case 1: a plain $HOME mutation with NO test_env_lock reference
    # anywhere in the file -- the "nobody serialized it at all" shape
    # (#1998's original defect).
    cat > "$probe_violation" <<'EOF'
// CONTRIVED VIOLATION for scripts/check-test-env-lock.sh --self-test.
// Mutates $HOME with NO reference to the shared env-lock guard
// anywhere in this file -- must be caught. (Deliberately NOT spelling
// the guard's literal identifier in this comment -- the gate's pairing
// check greps the whole file for that token, and this fixture must
// stay a genuine negative.)
#[test]
fn contrived_home_mutation_without_lock() {
    let prev = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", "/tmp/contrived");
    }
    match prev {
        Some(p) => unsafe { std::env::set_var("HOME", p) },
        None => unsafe { std::env::remove_var("HOME") },
    }
}
EOF

    # Case 2: a $HOME mutation whose FILE also references the shared
    # guard -- must NOT be flagged (proves the pairing isn't
    # over-widened to reject the compliant shape).
    cat > "$probe_compliant" <<'EOF'
// CONTRIVED COMPLIANT FIXTURE for scripts/check-test-env-lock.sh
// --self-test. Mutates $HOME but the same FILE also references the
// canonical crate::config::test_env_lock() guard -- must NOT be
// flagged.
#[test]
fn contrived_home_mutation_with_lock() {
    let _guard = crate::config::test_env_lock();
    let prev = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", "/tmp/contrived");
    }
    match prev {
        Some(p) => unsafe { std::env::set_var("HOME", p) },
        None => unsafe { std::env::remove_var("HOME") },
    }
}
EOF

    # Case 3: a hand-rolled MODULE-LOCAL lock instead of the shared
    # crate-canonical one -- the #1998 -> #2115 -> #2127 recurrent
    # defect class exactly. No reference to test_env_lock anywhere in
    # this file -- must be caught identically to case 1 (the gate does
    # not special-case "some lock exists"; it requires THE canonical
    # one to be reachable, per issue #2146's second bullet).
    cat > "$probe_handrolled" <<'EOF'
// CONTRIVED VIOLATION for scripts/check-test-env-lock.sh --self-test.
// A hand-rolled module-local lock instead of the shared crate-
// canonical guard -- the recurrent #1998/#2115/#2127 defect class. No
// reference to that shared guard's identifier anywhere in this file --
// must be caught exactly like the no-lock-at-all case. (Deliberately
// NOT spelling the guard's literal identifier in this comment -- see
// the sibling violation fixture for why.)
static CONTRIVED_LOCAL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[test]
fn contrived_home_mutation_with_handrolled_lock() {
    let _guard = CONTRIVED_LOCAL_LOCK.lock().unwrap();
    let prev = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", "/tmp/contrived");
    }
    match prev {
        Some(p) => unsafe { std::env::set_var("HOME", p) },
        None => unsafe { std::env::remove_var("HOME") },
    }
}
EOF

    # Case 4 (issue #2153a): the shared guard's identifier appears ONLY
    # inside a `//` comment -- never actually called. Pre-fix, the naive
    # whole-file `grep -q test_env_lock` pairing treated ANY textual
    # occurrence (including this comment) as compliant; the
    # comment-stripped pairing check must still catch this.
    cat > "$probe_comment_only" <<'EOF'
// CONTRIVED VIOLATION for scripts/check-test-env-lock.sh --self-test.
// Exercises issue #2153a: this file mentions the canonical guard's
// name only inside a comment -- unlike test_env_lock, this test uses
// its own local mutex, and never actually calls the shared guard.
static CONTRIVED_COMMENT_ONLY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[test]
fn contrived_home_mutation_comment_only_mention() {
    let _guard = CONTRIVED_COMMENT_ONLY_LOCK.lock().unwrap();
    let prev = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", "/tmp/contrived_comment_only");
    }
    match prev {
        Some(p) => unsafe { std::env::set_var("HOME", p) },
        None => unsafe { std::env::remove_var("HOME") },
    }
}
EOF

    # Case 5 (issue #2153b): a file that IS file-scope-compliant for its
    # FIRST test (references the canonical guard for real, non-comment,
    # code) but whose SECOND test -- far enough below that it falls
    # outside the module-local-lock adjacency window -- hand-rolls its
    # own local lock for its own $HOME mutation instead of reusing the
    # shared guard. Whole-file pairing alone (arm a) would NOT catch
    # this (the file DOES contain the token); the module-local-lock
    # adjacency arm (b) must catch it independently. The padding block
    # below is deliberately > WINDOW_LINES lines so the first test's
    # token reference cannot be "seen" from the second test's window.
    {
        cat <<'EOF'
// CONTRIVED FIXTURE for scripts/check-test-env-lock.sh --self-test.
// Exercises issue #2153b: file-scope-compliant for its FIRST test (this
// one, which correctly uses the shared guard); a SECOND test far below
// hand-rolls its own module-local lock instead -- the "already-
// compliant file gains a new hand-rolled lock" residual the #2146
// header originally documented as open. Only the module-local-lock
// adjacency arm (b) catches the second test; whole-file pairing (a)
// alone would not, since the file DOES contain the token (right here).
#[test]
fn contrived_compliant_first_test() {
    let _guard = crate::config::test_env_lock();
    let prev = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", "/tmp/contrived_b_first");
    }
    match prev {
        Some(p) => unsafe { std::env::set_var("HOME", p) },
        None => unsafe { std::env::remove_var("HOME") },
    }
}
EOF
        for i in $(seq 1 60); do
            printf '// padding line %d -- pushes the second test outside the WINDOW_LINES adjacency window used by arm (b)\n' "$i"
        done
        cat <<'EOF'

static CONTRIVED_LOCAL_LOCK_ARM_B: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[test]
fn contrived_handrolled_second_test() {
    let _guard = CONTRIVED_LOCAL_LOCK_ARM_B.lock().unwrap();
    let prev = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", "/tmp/contrived_b_second");
    }
    match prev {
        Some(p) => unsafe { std::env::set_var("HOME", p) },
        None => unsafe { std::env::remove_var("HOME") },
    }
}
EOF
    } > "$probe_arm_b"

    # Case 6 (issue #2163): a file that IS file-scope-compliant for its
    # FIRST test (uses the shared guard for real, non-comment code) whose
    # SECOND test -- far below -- mutates $HOME with NO lock of ANY kind:
    # no local static, no guard call, nothing. This is the EXACT #2163
    # residual. Arm (a) passes (the file contains the token, in the first
    # test). Arm (b) never fires (there is no local lock declaration to be
    # adjacent to). ONLY the fn-scoped arm (c) catches the naked second
    # test. The padding block is deliberately > WINDOW_LINES so the fix
    # cannot lean on adjacency to the first test's token.
    {
        cat <<'EOF'
// CONTRIVED FIXTURE for scripts/check-test-env-lock.sh --self-test.
// Exercises issue #2163: file-scope-compliant for its FIRST test; a
// SECOND test far below mutates $HOME with NO lock at all -- the naked-
// mutation residual that evaded BOTH the whole-file pairing (arm a: the
// file DOES contain the token, right here) AND the module-local-lock
// adjacency arm (b: there is no local lock declaration to be adjacent
// to). Only the fn-scoped arm (c) catches the naked second test.
#[test]
fn contrived_naked_first_test() {
    let _guard = crate::config::test_env_lock();
    let prev = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", "/tmp/contrived_naked_first");
    }
    match prev {
        Some(p) => unsafe { std::env::set_var("HOME", p) },
        None => unsafe { std::env::remove_var("HOME") },
    }
}
EOF
        for i in $(seq 1 60); do
            printf '// padding line %d -- pushes the naked second test well past any adjacency window\n' "$i"
        done
        cat <<'EOF'

#[test]
fn contrived_naked_second_test() {
    unsafe {
        std::env::set_var("HOME", "/tmp/contrived_naked_second");
    }
    unsafe {
        std::env::remove_var("HOME");
    }
}
EOF
    } > "$probe_naked"

    # Case 7 (issue #2163, over-widen guard): the config.rs delegate-
    # wrapper carve-out arm (c) must NOT false-positive. A $HOME-mutating
    # test acquires its guard by CALLING a local delegate wrapper
    # (env_var_lock) whose OWN body cites the shared guard, never spelling
    # the literal token in the test fn itself -- exactly the ~40 config.rs
    # sites. Must NOT be flagged: guard_wrapper_names recognises the
    # delegate name as a guard token, so arm (c) treats the test as
    # serialized.
    cat > "$probe_delegate" <<'EOF'
// CONTRIVED COMPLIANT FIXTURE for scripts/check-test-env-lock.sh
// --self-test. Exercises the config.rs delegate-wrapper carve-out arm
// (c) must NOT false-positive: the $HOME-mutating test calls a local
// delegate wrapper (env_var_lock) that transitively cites the shared
// guard -- must NOT be flagged.
fn env_var_lock() -> std::sync::MutexGuard<'static, ()> {
    crate::config::test_env_lock()
}
#[test]
fn contrived_delegate_wrapper_test() {
    let _g = env_var_lock();
    let prev = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", "/tmp/contrived_delegate");
    }
    match prev {
        Some(p) => unsafe { std::env::set_var("HOME", p) },
        None => unsafe { std::env::remove_var("HOME") },
    }
}
EOF

    # Case 8 (arm (d), issue #3475): a WHOLLY-NEW src/** file that installs a
    # value into the process-global AI_MEMORY_AGENT_ID. It is not in the
    # ratchet baseline, so arm (d) must flag it as a NEW OFFENDER -- even
    # though it never touches $HOME and is therefore invisible to arms (a)-(c).
    cat > "$probe_arm_d" <<'EOF'
// CONTRIVED VIOLATION for scripts/check-test-env-lock.sh --self-test.
// Installs a value into the process-global AI_MEMORY_AGENT_ID inside the
// lib test binary -- the issue #3475 defect class. Must be caught by arm (d).
#[test]
fn contrived_agent_id_env_install() {
    unsafe {
        std::env::set_var("AI_MEMORY_AGENT_ID", "ai:contrived");
    }
    unsafe {
        std::env::remove_var("AI_MEMORY_AGENT_ID");
    }
}
EOF

    # Case 9 (arm (e), issue #3523): a WHOLLY-NEW src/** file that mutates the
    # process environment ENTIRELY through the cross-file
    # `crate::test_support::EnvGuard` helper. It spells neither `set_var` nor
    # `remove_var`, so arms (a)-(d) see NOTHING -- its arm (d) count is 0 and
    # it never appears in that census at all. Arm (e) must flag it.
    cat > "$probe_arm_e" <<'EOF'
// CONTRIVED VIOLATION for scripts/check-test-env-lock.sh --self-test.
// Mutates the process-global environment through the cross-file EnvGuard
// helper and spells no literal mutation verb -- the issue #3523 bypass.
use crate::test_support::{EnvGuard, env_lock};
#[test]
fn contrived_helper_routed_env_install() {
    let _g = env_lock();
    let guard = EnvGuard::capture("AI_MEMORY_CONTRIVED_3523");
    guard.set("contrived");
    guard.unset();
}
EOF

    # Case 10 (arm (e) NEAR MISS): the documented-exempt isolation fixture.
    # `test_key_dir::install()` writes a FIXED, isolation-PRESERVING value
    # (the sandbox path, plus `AI_MEMORY_KEY_DIR` pointed at it — #3584)
    # and is near-mandatory boilerplate on new tests, so counting it would
    # fire on almost every added test. It must be SPARED -- a gate that
    # flags this is over-widened and will be switched off.
    cat > "$probe_arm_e_exempt" <<'EOF'
// CONTRIVED COMPLIANT FIXTURE for scripts/check-test-env-lock.sh
// --self-test. Uses ONLY the documented-exempt isolation fixture; arm (e)
// must NOT flag it.
#[test]
fn contrived_exempt_isolation_fixture() {
    let _ = crate::identity::test_key_dir::install();
}
EOF

    # Case 10b (arm (e) NEAR MISS, #10204): the store-url guard's name holds
    # the crate guard's name as a suffix. A substring match counted this
    # file's `.set(` call as a helper-routed write; it must be SPARED.
    cat > "$probe_arm_e_wordbound" <<'EOF'
// CONTRIVED COMPLIANT FIXTURE for scripts/check-test-env-lock.sh
// --self-test. Names only the store-url guard, whose name ends in the
// crate guard's name, and calls a bare set method; arm (e) must NOT flag it.
#[test]
fn contrived_store_url_guard_user() {
    let _g = crate::store_url::StoreUrlEnvGuard::acquire(&outer);
    let _ = cell.set(1);
}
EOF

    # Case 11 (arm (f), issue #3539): a `#[test]` fn that SEEDS the passphrase
    # channel and a second one that BOOTS a plain sqlite daemon, both with no
    # passphrase window of any kind -- the exact #3539 shape. Invisible to arms
    # (a)-(e): it never touches $HOME, spells no bare set_var/remove_var that
    # arm (d) counts for a dot-prefixed file, and routes nothing through the
    # arm (e) helpers.
    cat > "$probe_arm_f" <<'EOF'
// CONTRIVED VIOLATION for scripts/check-test-env-lock.sh --self-test.
// Seeds the process-global SQLCipher passphrase slot, and separately boots a
// plain sqlite daemon, with NO crate-wide passphrase window held -- the issue
// #3539 defect class. Both must be caught by arm (f).
#[test]
fn contrived_naked_passphrase_seed() {
    let _ = crate::storage::set_db_passphrase("contrived-3539".to_string());
}
#[tokio::test]
async fn contrived_naked_plain_sqlite_boot() {
    let _ = bootstrap_serve(&path, &args, &cfg).await;
}
EOF

    # Case 12 (arm (f) NEAR MISS): the SAME two shapes, correctly funnelled
    # through the crate-wide window. Must be SPARED, so the arm is proven not
    # to be a blanket ban on touching the passphrase channel at all.
    cat > "$probe_arm_f_compliant" <<'EOF'
// CONTRIVED COMPLIANT FIXTURE for scripts/check-test-env-lock.sh --self-test.
// Both shapes are funnelled through the ONE crate-wide passphrase window;
// arm (f) must NOT flag either.
#[test]
fn contrived_guarded_passphrase_seed() {
    let iso = crate::test_support::PassphraseEnvIsolation::enter();
    let _pass = crate::storage::connection::DbPassphraseGuard::enter(&iso);
    let _ = crate::storage::set_db_passphrase("contrived-3539".to_string());
}
#[tokio::test]
async fn contrived_guarded_plain_sqlite_boot() {
    let _no_pass = crate::test_support::no_passphrase_guard();
    let _ = bootstrap_serve(&path, &args, &cfg).await;
}
EOF

    # Case 13 (arm (g), issue #3577): a WHOLLY-NEW src/** file that seeds
    # LINEAGE_DAG via the qualified config setter, not the isolation
    # funnel. Invisible to arms (a)-(f). Arm (g) must flag it.
    cat > "$probe_arm_g" <<'EOF'
// CONTRIVED VIOLATION for scripts/check-test-env-lock.sh --self-test.
// Seeds the process-global LINEAGE_DAG atomic via the qualified setter
// with no LineageDagIsolation restore-on-drop — the issue #3577 class.
#[test]
fn contrived_lineage_dag_seed_without_funnel() {
    crate::config::set_lineage_dag(true);
    crate::config::set_consolidate_tombstone_sources(true);
}
EOF

    cat > "$probe_arm_h" <<'EOF'
// CONTRIVED VIOLATION for scripts/check-test-env-lock.sh --self-test.
// A handler that resolves the caller through the env-reading entry point,
// and a test that calls it supplying an actor with NO reader token in its
// body — the issue #3517 routine race shape.
pub fn handle_arm_h_probe(actor: Option<&str>) -> Result<String, String> {
    crate::coordination_guard::resolve_actor(actor)
}
#[test]
fn contrived_unguarded_reader_test() {
    let r = handle_arm_h_probe(Some("agent-a"));
    assert!(r.is_ok());
}
EOF

    cat > "$probe_arm_h_compliant" <<'EOF'
// CONTRIVED COMPLIANT FIXTURE for scripts/check-test-env-lock.sh
// --self-test. The same reader shape, holding the crate-wide lock for the
// whole test body — arm (h) must NOT flag it. (The lock token rather than
// the unset guard so this fixture is not an arm (e) helper-routed write.)
pub fn handle_arm_h_compliant_probe(actor: Option<&str>) -> Result<String, String> {
    crate::coordination_guard::resolve_actor(actor)
}
#[test]
fn contrived_lock_holding_reader_test() {
    let _g = crate::identity::agent_id_env_test_lock();
    let r = handle_arm_h_compliant_probe(Some("agent-a"));
    assert!(r.is_ok());
}
EOF

    cat > "$probe_arm_h_param" <<'EOF'
// CONTRIVED COMPLIANT FIXTURE for scripts/check-test-env-lock.sh
// --self-test. The handler takes the ALREADY-RESOLVED caller as a
// parameter and never reads the env, so a test passing an actor to it is
// not reader-exposed — arm (h) must NOT flag it.
pub fn handle_arm_h_param_probe(caller: Option<&str>) -> bool {
    caller.is_some()
}
#[test]
fn contrived_param_caller_test() {
    assert!(handle_arm_h_param_probe(Some("agent-a")));
}
EOF

    set +e
    selftest_run gate_output gate_exit "$0"
    set -e

    selftest_probes_disarm
    printf '%s\n' "$gate_output"

    # PASS requires: non-zero exit, ALL EIGHT violators reported (no-lock,
    # hand-rolled-lock, comment-only-mention #2153a, the module-local-lock-
    # adjacency #2153b shape, the naked-mutation #2163 shape, the arm-(d)
    # AI_MEMORY_AGENT_ID install #3475, the arm-(e) helper-routed bypass
    # #3523, and the arm-(f) LINEAGE_DAG setter #3577), and the compliant
    # fixtures (plain, delegate-wrapper, arm-(e) exempt) NOT reported.
    ok=1
    (( gate_exit != 0 )) || ok=0
    hay_has '\.check_home_lock_violation_probe\.rs' "$gate_output" || ok=0
    hay_has '\.check_home_lock_handrolled_probe\.rs' "$gate_output" || ok=0
    hay_has '\.check_home_lock_comment_only_probe\.rs' "$gate_output" || ok=0
    hay_has 'contrived_handrolled_second_test\|\.check_home_lock_arm_b_probe\.rs' "$gate_output" || ok=0
    hay_has 'contrived_naked_second_test\|\.check_home_lock_naked_probe\.rs' "$gate_output" || ok=0
    hay_has 'check_test_env_arm_d_probe_3475\.rs' "$gate_output" || ok=0
    hay_has 'check_test_env_arm_e_probe_3523\.rs' "$gate_output" || ok=0
    hay_has 'contrived_naked_passphrase_seed\|\.check_passphrase_window_probe_3539\.rs' "$gate_output" || ok=0
    hay_has 'contrived_naked_plain_sqlite_boot\|bootstrap_serve' "$gate_output" || ok=0
    hay_has 'check_test_env_arm_g_probe_3577\.rs' "$gate_output" || ok=0
    hay_has 'NEW OFFENDER  src/check_test_env_arm_h_probe_3517\.rs' "$gate_output" || ok=0
    if hay_has '\.check_home_lock_compliant_probe\.rs' "$gate_output"; then
        echo "" >&2
        echo "Test-env-lock gate self-test: FAIL (over-widened: the compliant fixture was flagged)" >&2
        exit 1
    fi
    if hay_has 'contrived_compliant_first_test' "$gate_output"; then
        echo "" >&2
        echo "Test-env-lock gate self-test: FAIL (over-widened: arm (b) flagged the ARM-B probe's own compliant FIRST test, not just the hand-rolled second one)" >&2
        exit 1
    fi
    if hay_has 'contrived_naked_first_test' "$gate_output"; then
        echo "" >&2
        echo "Test-env-lock gate self-test: FAIL (over-widened: arm (c) flagged the NAKED probe's own compliant FIRST test, not just the naked second one)" >&2
        exit 1
    fi
    if hay_has '\.check_home_lock_delegate_probe\.rs\|contrived_delegate_wrapper_test' "$gate_output"; then
        echo "" >&2
        echo "Test-env-lock gate self-test: FAIL (over-widened: arm (c) false-positived the config.rs delegate-wrapper carve-out)" >&2
        exit 1
    fi
    if hay_has 'check_test_env_arm_e_exempt_probe_3523\.rs' "$gate_output"; then
        echo "" >&2
        echo "Test-env-lock gate self-test: FAIL (over-widened: arm (e) flagged the documented-exempt isolation fixture -- a gate that fires on test_key_dir::install() will be switched off)" >&2
        exit 1
    fi
    if hay_has 'check_test_env_arm_e_wordbound_probe_10204\.rs' "$gate_output"; then
        echo "" >&2
        echo "Test-env-lock gate self-test: FAIL (over-widened: arm (e) counted a file that names only StoreUrlEnvGuard -- the guard-name match must be word-bounded, #10204)" >&2
        exit 1
    fi
    if hay_has 'check_test_env_arm_h_compliant_probe_3517\.rs' "$gate_output"; then
        echo "FAIL: self-test -- arm (h) flagged the LOCK-HOLDING reader fixture (over-widening)" >&2
        exit 1
    fi
    if hay_has 'check_test_env_arm_h_param_probe_3517\.rs' "$gate_output"; then
        echo "FAIL: self-test -- arm (h) flagged a handler that takes the caller as a PARAMETER (not reader-exposed)" >&2
        exit 1
    fi
    if hay_has '\.check_passphrase_window_compliant_probe_3539\.rs\|contrived_guarded_' "$gate_output"; then
        echo "" >&2
        echo "Test-env-lock gate self-test: FAIL (over-widened: arm (f) flagged the correctly-funnelled passphrase fixture)" >&2
        exit 1
    fi
    if (( ok == 1 )); then
        # Stage-A workspace crates/*/src and crates/*/tests self-test in a
        # tiny isolated scratch tree under .local-runs (never /tmp).
        crate_work="${ROOT}/.local-runs/test-env-lock-crates-$$"
        if [[ -e "$crate_work" || -L "$crate_work" ]]; then
            echo "ERROR: self-test scratch already exists: $crate_work" >&2
            exit 2
        fi
        trap 'chmod -R u+rwx "$crate_work" 2>/dev/null || true; rm -rf "$crate_work"; selftest_cleanup' EXIT
        trap 'chmod -R u+rwx "$crate_work" 2>/dev/null || true; rm -rf "$crate_work"; selftest_cleanup; trap - INT; kill -INT $$' INT
        trap 'chmod -R u+rwx "$crate_work" 2>/dev/null || true; rm -rf "$crate_work"; selftest_cleanup; trap - TERM; kill -TERM $$' TERM
        mkdir -p "$crate_work/src" "$crate_work/tests" "$crate_work/scripts/qc-allowlists" \
                 "$crate_work/crates/ai-memory-core/src"
        cp "$0" "$crate_work/scripts/check-test-env-lock.sh"
        cp "${ROOT}/scripts/qc-allowlists/test-env-mutation-baseline.txt" \
           "${ROOT}/scripts/qc-allowlists/test-env-helper-mutation-baseline.txt" \
           "${ROOT}/scripts/qc-allowlists/test-agent-id-reader-baseline.txt" \
           "$crate_work/scripts/qc-allowlists/"
        printf 'pub fn clean() {}\n' > "$crate_work/src/lib.rs"
        cat > "$crate_work/crates/ai-memory-core/src/bad_env_probe.rs" <<'EOF'
#[test]
fn unguarded_crate_env_mutation() {
    unsafe {
        std::env::set_var("AI_MEMORY_AGENT_ID", "ai:crate-probe");
    }
}
EOF
        crate_rc=0
        crate_out="$("${BASH:-bash}" "$crate_work/scripts/check-test-env-lock.sh" 2>&1)" || crate_rc=$?
        if (( crate_rc == 0 )) || ! hay_has 'crates/ai-memory-core/src/bad_env_probe\.rs' "$crate_out"; then
            echo "" >&2
            echo "Test-env-lock gate self-test: FAIL (unguarded set_var in crates/ai-memory-core/src was not blocked; exit=${crate_rc})" >&2
            exit 1
        fi
        rm -f "$crate_work/crates/ai-memory-core/src/bad_env_probe.rs"
        ln -s ai-memory-core "$crate_work/crates/.sym"
        crate_rc=0
        crate_out="$("${BASH:-bash}" "$crate_work/scripts/check-test-env-lock.sh" 2>&1)" || crate_rc=$?
        if (( crate_rc == 0 )) || ! hay_has 'symlink' "$crate_out"; then
            echo "" >&2
            echo "Test-env-lock gate self-test: FAIL (symlinked crates/.sym did not fail closed; exit=${crate_rc})" >&2
            exit 1
        fi
        rm -f "$crate_work/crates/.sym"
        if [[ "$(id -u)" != "0" ]]; then
            for _mode in 000 444; do
                mkdir -p "$crate_work/crates/ai-memory-core/src/unreadable"
                printf '#[test]\nfn f() { unsafe { std::env::set_var("HOME", "/x"); } }\n' \
                    > "$crate_work/crates/ai-memory-core/src/unreadable/p.rs"
                chmod "$_mode" "$crate_work/crates/ai-memory-core/src/unreadable"
                crate_rc=0
                crate_out="$("${BASH:-bash}" "$crate_work/scripts/check-test-env-lock.sh" 2>&1)" || crate_rc=$?
                chmod 700 "$crate_work/crates/ai-memory-core/src/unreadable"
                rm -rf "$crate_work/crates/ai-memory-core/src/unreadable"
                if (( crate_rc == 0 )) || ! hay_has 'unreadable' "$crate_out"; then
                    echo "" >&2
                    echo "Test-env-lock gate self-test: FAIL (chmod ${_mode} subdir under crates/ai-memory-core/src did not fail closed; exit=${crate_rc})" >&2
                    exit 1
                fi
            done
        fi
        rm -rf "$crate_work"
        trap - EXIT

        echo ""
        echo "Test-env-lock gate self-test: PASS (caught all eleven contrived violations -- five \$HOME shapes, the #3475 arm (d) AI_MEMORY_AGENT_ID install, the #3523 arm (e) helper-routed bypass, BOTH #3539 arm (f) shapes (naked passphrase seed, naked plain-sqlite boot), the #3577 arm (g) LINEAGE_DAG setter, and the #3517 arm (h) unguarded reader -- spared all seven compliant fixtures, and blocked crates/ai-memory-core/src + symlinked crates/.sym; exit=${gate_exit})"
        exit 0
    else
        echo "" >&2
        echo "Test-env-lock gate self-test: FAIL (gate did not catch a contrived violation; exit=${gate_exit})" >&2
        exit 1
    fi
fi

# Discover scan roots: root src and tests plus workspace member crates/*/src and
# crates/*/tests (fail-closed on symlinks, non-dirs, or unreadable directories;
# dot-prefixed crate directories are never skipped).
SRC_SCAN_ROOTS=()
ALL_SCAN_ROOTS=()
_check_dir_tree_readable () {
    local _root="$1" _d
    if ! find "$_root" -type d >/dev/null 2>&1; then
        return 1
    fi
    while IFS= read -r -d '' _d; do
        if [[ ! -r "$_d" || ! -x "$_d" ]]; then
            return 1
        fi
    done < <(find "$_root" -type d -print0 2>/dev/null)
    return 0
}

discover_env_lock_roots () {
    SRC_SCAN_ROOTS=()
    ALL_SCAN_ROOTS=()
    local root_sub root_path
    for root_sub in src tests; do
        root_path="${ROOT}/${root_sub}"
        if [[ -L "$root_path" ]]; then
            echo "Test-env-lock gate: symlink refused at ${root_sub}" >&2
            return 1
        fi
        if [[ -e "$root_path" ]]; then
            if [[ ! -d "$root_path" || ! -r "$root_path" || ! -x "$root_path" ]]; then
                echo "Test-env-lock gate: ${root_sub} is not a readable directory" >&2
                return 1
            fi
            if ! _check_dir_tree_readable "$root_path"; then
                echo "Test-env-lock gate: unreadable subdirectory under ${root_sub}" >&2
                return 1
            fi
            ALL_SCAN_ROOTS+=("$root_path")
            if [[ "$root_sub" == "src" ]]; then
                SRC_SCAN_ROOTS+=("$root_path")
            fi
        fi
    done
    local crates_dir="${ROOT}/crates"
    if [[ -L "$crates_dir" ]]; then
        echo "Test-env-lock gate: symlink refused at crates/" >&2
        return 1
    fi
    if [[ -e "$crates_dir" ]]; then
        if [[ ! -d "$crates_dir" || ! -r "$crates_dir" || ! -x "$crates_dir" ]]; then
            echo "Test-env-lock gate: crates/ is not a readable directory" >&2
            return 1
        fi
        local member sub mdir sym
        while IFS= read -r -d '' member; do
            if [[ -L "$member" ]]; then
                echo "Test-env-lock gate: symlink refused at ${member#"${ROOT}/"}" >&2
                return 1
            fi
            if [[ ! -d "$member" || ! -r "$member" || ! -x "$member" ]]; then
                echo "Test-env-lock gate: non-directory or unreadable crate entry ${member#"${ROOT}/"}" >&2
                return 1
            fi
            for sub in src tests; do
                mdir="${member}/${sub}"
                if [[ -L "$mdir" ]]; then
                    echo "Test-env-lock gate: symlink refused at ${mdir#"${ROOT}/"}" >&2
                    return 1
                fi
                if [[ -e "$mdir" ]]; then
                    if [[ ! -d "$mdir" || ! -r "$mdir" || ! -x "$mdir" ]]; then
                        echo "Test-env-lock gate: ${mdir#"${ROOT}/"} is not a readable directory" >&2
                        return 1
                    fi
                    if ! _check_dir_tree_readable "$mdir"; then
                        echo "Test-env-lock gate: unreadable subdirectory under ${mdir#"${ROOT}/"}" >&2
                        return 1
                    fi
                    sym="$(find "$mdir" -type l -print 2>/dev/null | head -1 || true)"
                    if [[ -n "$sym" ]]; then
                        echo "Test-env-lock gate: symlink refused at ${sym#"${ROOT}/"}" >&2
                        return 1
                    fi
                    ALL_SCAN_ROOTS+=("$mdir")
                    if [[ "$sub" == "src" ]]; then
                        SRC_SCAN_ROOTS+=("$mdir")
                    fi
                fi
            done
        done < <(find "$crates_dir" -mindepth 1 -maxdepth 1 -print0)
    fi
    if (( ${#SRC_SCAN_ROOTS[@]} == 0 )); then
        echo "Test-env-lock gate: no source directories found to scan" >&2
        return 1
    fi
}

# Main check.
cd "$ROOT"
discover_env_lock_roots || exit 1

violations=""
# Arms (a)-(c) record their verdict here rather than exiting immediately, so
# arm (d) (issue #3475) always runs and a single invocation reports BOTH
# defect classes instead of hiding the second behind the first.
home_fail=0

while IFS= read -r -d '' f; do
    rel="${f#"${ROOT}/"}"
    is_allowlisted "$rel" && continue

    home_lines="$(grep -nE "$HOME_PATTERN" "$f" 2>/dev/null || true)"
    [[ -z "$home_lines" ]] && continue

    # Materialize the comment-stripped content ONCE per file and reuse
    # it via here-strings (`<<<`) below, rather than piping a live
    # `strip_line_comments "$f" | grep -q ...` process substitution
    # directly into `grep -q`. `grep -q` exits the instant it finds its
    # first match, which -- under this script's `set -o pipefail` --
    # can SIGPIPE the still-writing `sed` upstream of it; pipefail then
    # reports the PIPELINE's exit status as sed's SIGPIPE failure (a
    # nonzero/signal status) even though grep DID find a real match,
    # false-flagging every $HOME line in an otherwise fully-compliant
    # file (verified: this exact shape false-positived on the live
    # src/reranker.rs / src/cli/rules.rs / src/config.rs / src/
    # embeddings.rs sites during this fix's own authorship -- caught by
    # the mandatory clean-tree false-positive check before merge). A
    # here-string reads from an already-fully-materialized temp
    # file/fd, so `grep -q` reading it early never signals a live
    # writer process.
    stripped_content="$(strip_line_comments "$f")"

    # Arm (a): file-scope pairing over comment-stripped content (issue
    # #2153a). A whole-file miss flags every $HOME line in the file and
    # skips arm (b) for it -- no point double-checking adjacency in a
    # file that has no real reference to the guard at all.
    if ! grep -q "$LOCK_TOKEN" <<< "$stripped_content"; then
        while IFS=: read -r lineno content; do
            [[ -z "$lineno" ]] && continue
            violations+="${rel}:${lineno}:${content}"$'\n'
        done <<< "$home_lines"
        continue
    fi

    # Arm (c): fn-scoped naked-mutation detector (issue #2163). Reached
    # only for arm-(a)-passing files (the file references the guard for
    # real somewhere). Run BEFORE arm (b) because arm (b) `continue`s the
    # loop when the file has no local lock declaration -- the exact shape
    # of the naked-mutation evasion -- so arm (c) must fire first or it
    # would be skipped. The guard-token set is the canonical token plus
    # any delegate-wrapper fn names, so the config.rs `env_var_lock()`
    # delegate tests are NOT false-positived. Lines flagged here that arm
    # (b) also flags are de-duplicated below.
    guard_tokens="$LOCK_TOKEN"
    # COMMA-joined, never newline-joined -- see the #3523 SEPARATOR note on
    # `naked_home_mutations`. Guard tokens are Rust identifiers, so a comma
    # cannot occur inside one.
    wrapper_names="$(guard_wrapper_names "$f" | paste -sd, -)"
    [[ -n "$wrapper_names" ]] && guard_tokens="${guard_tokens},${wrapper_names}"
    mut_csv="$(printf '%s\n' "$home_lines" | cut -d: -f1 | paste -sd, -)"
    # The detector's exit status is CHECKED, not discarded: the pre-#3523
    # `< <(...)` form swallowed it, so a detector that failed to start looked
    # exactly like a file with no violations.
    naked_rc=0
    naked_flagged="$(naked_home_mutations "$f" "$guard_tokens" "$mut_csv")" || naked_rc=$?
    if (( naked_rc != 0 )); then
        echo "Test-env-lock gate arm (c): the naked-mutation detector FAILED on ${rel} (exit ${naked_rc}) -- refusing to report a clean arm (c)" >&2
        home_fail=1
    fi
    while IFS= read -r flagged; do
        [[ -z "$flagged" ]] && continue
        violations+="${rel}:${flagged}"$'\n'
    done <<< "$naked_flagged"

    # Arm (b): module-local-lock adjacency (issue #2153b). Only reached
    # for files that PASSED arm (a) -- i.e. the file references the
    # shared guard somewhere for real, but a specific $HOME mutation may
    # still be guarded by its own nearby hand-rolled lock instead.
    # `|| true` on the `grep | cut` pipeline: under `set -o pipefail`
    # (in effect via the script's `set -euo pipefail`), a `grep` that
    # matches nothing exits 1, which -- for a bare `$(pipeline)`
    # assignment -- trips `set -e` and kills the WHOLE script on the
    # very first file with no local-lock declarations (the common
    # case). `|| true` neutralizes that without masking a genuine
    # pattern/regex error, since grep's only failure mode here is "no
    # match" (2>/dev/null already swallows any file-read error) or "no
    # match" propagated through `cut`. Neither `grep -n` here nor `cut`
    # exits early the way `grep -q` does, so no SIGPIPE risk on this
    # pipeline even with a live writer.
    lock_decl_lines="$(grep -nE "$LOCAL_LOCK_PATTERN" "$f" 2>/dev/null | cut -d: -f1 || true)"
    [[ -z "$lock_decl_lines" ]] && continue

    token_lines="$(grep -n "$LOCK_TOKEN" <<< "$stripped_content" | cut -d: -f1 || true)"

    while IFS=: read -r lineno content; do
        [[ -z "$lineno" ]] && continue
        adjacent_lock=0
        for d in $lock_decl_lines; do
            diff=$(( d - lineno )); (( diff < 0 )) && diff=$(( -diff ))
            if (( diff <= WINDOW_LINES )); then
                adjacent_lock=1
                break
            fi
        done
        (( adjacent_lock == 0 )) && continue

        token_nearby=0
        for t in $token_lines; do
            diff=$(( t - lineno )); (( diff < 0 )) && diff=$(( -diff ))
            if (( diff <= WINDOW_LINES )); then
                token_nearby=1
                break
            fi
        done
        if (( token_nearby == 0 )); then
            violations+="${rel}:${lineno}:${content}"$'\n'
        fi
    done <<< "$home_lines"
done < <(
    find "${ALL_SCAN_ROOTS[@]}" -type f -name '*.rs' -print0 2>/dev/null
)

# De-duplicate: a naked-in-a-hand-rolled-lock-fn mutation can be flagged by
# BOTH arm (b) (windowed local-lock adjacency) and arm (c) (fn-scoped), and
# both emit the identical `rel:lineno:content` line -- collapse to one.
violations="$(printf '%s' "$violations" | awk 'NF { if (!seen[$0]++) print }')"

if [[ -n "${violations//[[:space:]]/}" ]]; then
    {
        echo "\$HOME mutation without the shared test_env_lock guard (issue #2146 -- the #1998 -> #2115 -> #2127 recurrent defect class):"
        printf '%s' "$violations" | sed -E 's/^/  /'
        echo ""
        echo "std::env::set_var / remove_var is UNSOUND under concurrent access:"
        echo "two test threads mutating \$HOME at the same time is a real data"
        echo "race, not merely a style nit. Route the guard through the"
        echo "crate-canonical lock so cross-module \$HOME-mutating tests"
        echo "serialize against EACH OTHER, not just within one file:"
        echo ""
        echo "  let _guard = crate::config::test_env_lock();"
        echo ""
        echo "See src/embeddings.rs / src/reranker.rs for the established"
        echo "pattern (save+restore \$HOME under the guard, a SAFETY comment"
        echo "citing serialization by the lock)."
    } >&2
    home_fail=1
fi

if (( home_fail == 0 )); then
    echo "Test-env-lock gate: PASS (every \$HOME-mutating file references the shared test_env_lock guard)"
fi

# ---------------------------------------------------------------------
# Arm (d) -- issue #3475: NO NEW process-global env mutation inside the
# LIB TEST BINARY (src/**/*.rs).
#
# Arms (a)-(c) above police HOW a $HOME mutation is serialized. Arm (d)
# polices WHETHER a src/** test may mutate the process environment at
# all, because #3475 proved the serialization answer does not generalize.
#
# WHAT #3475 WAS. #3356 added two lib tests to src/mcp/mod.rs that
# installed a shape-VALID identity into the process-global
# AI_MEMORY_AGENT_ID (`agent_id_env_set_guard("test-bot")`) under the
# crate-wide `identity::agent_id_env_test_lock()`. That lock serializes
# the MUTATORS against each other -- but `visibility::is_visible_by_fields`
# treats a row with no `metadata.scope` as `private` and therefore
# OWNER-KEYED, and every MCP read dispatch feeds it
# `identity::resolve_read_visibility_caller()`, which reads that same
# variable. So for as long as the guard was held, EVERY CONCURRENT reader
# in the process stopped seeing rows carrying no `metadata.agent_id`:
# `memory_get` masked them as not-found and `memory_get_links` filtered
# their neighbours away. `mcp::tests::handle_get_happy_returns_memory`,
# `handle_get_resolves_by_prefix_and_includes_links` and
# `handle_get_links_returns_outbound_and_inbound` began failing
# nondeterministically on `Check (macos-fed,sqlite)` (run 33662095277).
#
# WHY A LOCK CANNOT BE THE ANSWER HERE. The victims are READERS. To make
# the lock sufficient, every one of the several hundred lib tests that
# transitively resolves identity would have to take it -- unreviewable,
# and one test added tomorrow without it reopens the hole. The sound
# control is PROCESS isolation: a `tests/*.rs` file compiles to its own
# test binary and therefore its own process, so nothing it does to the
# environment can be observed by the `src/**`-embedded `#[cfg(test)]`
# cohort under any scheduling. See tests/mcp_agent_id_env_isolation_3475.rs
# for the pattern (RAII set/unset guard + a binary-local mutex).
#
# HOW THE ARM WORKS (a RATCHET, not a flag day). This repository already
# carried 849 `set_var`/`remove_var` sites across 79 `src/**` files when
# #3475 was fixed; converting all of them is a migration, not a bug fix,
# and a gate that demanded it in one step would simply be switched off.
# So the arm pins a per-file CENSUS baseline
# (scripts/qc-allowlists/test-env-mutation-baseline.txt) and refuses only what
# things WORSE:
#
#   * any src/** file that mutates the environment and is NOT in the
#     baseline (a wholly-new offender -- the common shape),
#   * any baselined file whose total env-mutation count INCREASES,
#   * any baselined file whose AI_MEMORY_AGENT_ID INSTALL count increases
#     (the #3475 shape specifically: `set_var(ENV_AGENT_ID, ..)`,
#     `set_var("AI_MEMORY_AGENT_ID", ..)`, or `agent_id_env_set_guard(..)`
#     -- a `remove_var` / unset guard is NOT an install and is not counted,
#     because clearing the variable can never make a concurrent reader
#     resolve a foreign identity).
#
# Counts going DOWN always pass; the baseline is never auto-relaxed. A
# genuine need to add a site (e.g. a production `set_var` outside any
# test) is a deliberate, reviewed edit: `--update-baseline` rewrites the
# census, and the diff has to be justified in review like any other.
#
# SCOPE / BOUNDS. src/** only -- `tests/**` is exactly the sanctioned
# destination, so gating it would invert the control. Dot-prefixed
# basenames are skipped: a `.foo.rs` can never be a Rust module, so it is
# never compiled into the lib test binary (this is also what keeps the
# arms (a)-(c) self-test fixtures, which are dot-prefixed scratch files,
# from tripping this arm). Line-count based, like every other arm here: a
# `//`-commented mutation counts, which is a deliberate over- rather than
# under-approximation.
# ---------------------------------------------------------------------

# Lines that INSTALL a value into AI_MEMORY_AGENT_ID -- the #3475 shape.
# `remove_var` / the unset guard is deliberately absent (see header).
AGENT_ID_INSTALL_PATTERN='set_var\(([A-Za-z_][A-Za-z0-9_]*::)*ENV_AGENT_ID|set_var\("AI_MEMORY_AGENT_ID"|agent_id_env_set_guard\('

# Any process-global environment mutation.
ENV_MUTATION_PATTERN='(set_var|remove_var)\('

BASELINE_FILE="${ROOT}/scripts/qc-allowlists/test-env-mutation-baseline.txt"

# env_mutation_census
# Emits `<agent_id_installs> <env_mutations> <path>` for every src/**/*.rs
# file with at least one env mutation, sorted by path.
env_mutation_census () {
    while IFS= read -r -d '' f; do
        local base="${f##*/}"
        case "$base" in .*) continue ;; esac
        local e a rel
        e="$(grep -cE "$ENV_MUTATION_PATTERN" "$f" 2>/dev/null || true)"
        a="$(grep -cE "$AGENT_ID_INSTALL_PATTERN" "$f" 2>/dev/null || true)"
        # Skip only when BOTH counters are zero: an identity INSTALL routed
        # through a helper (`agent_id_env_set_guard(..)`) is a #3475 offender
        # even in a file that spells no `set_var`/`remove_var` of its own.
        [[ "${e:-0}" -eq 0 && "${a:-0}" -eq 0 ]] && continue
        rel="${f#"${ROOT}/"}"
        printf '%s %s %s\n' "${a:-0}" "$e" "$rel"
    done < <(find "${SRC_SCAN_ROOTS[@]}" -type f -name '*.rs' -print0 2>/dev/null) | LC_ALL=C sort -k3,3
}

# ---------------------------------------------------------------------
# ARM (e) -- issue #3523. Helper-routed env mutation census.
# See the arm (e) header block for the full wrapper enumeration and the
# rationale for what is counted and what is documented-exempt.
# ---------------------------------------------------------------------

# CROSS-FILE env-mutating helpers whose CALL SITES arm (d) cannot see,
# because the `set_var` line lives in the helper's own (different) file.
# `test_key_dir::install` / `::arm` and `ensure_no_config_env` are
# DELIBERATELY absent -- see the header's DOCUMENTED-EXEMPT paragraph.
HELPER_MUTATION_PATTERN='EnvGuard::(capture|set|unset)\(|agent_id_env_set_guard\(|agent_id_env_unset_guard\(|permissive_attestation_for_lib_tests\(|install_security_bypass_for_legacy_tests\('

# `EnvGuard`'s mutating METHODS are called on a bound guard
# (`guard.set("/x")`), so the receiver's type is not on the line. Counting
# a bare `.set(` / `.unset(` ONLY inside files that name `EnvGuard` at all
# keeps the over-approximation confined to the ~5 files that use the guard,
# where over-counting merely pins a higher (harmless) ratchet number --
# counts may always fall.
HELPER_GUARD_METHOD_PATTERN='\.(set|unset)\('

HELPER_BASELINE_FILE="${ROOT}/scripts/qc-allowlists/test-env-helper-mutation-baseline.txt"

# helper_mutation_census
# Emits `<helper_mutations> <path>` for every src/**/*.rs file with at
# least one helper-routed env mutation, sorted by path.
helper_mutation_census () {
    while IFS= read -r -d '' f; do
        local base="${f##*/}"
        case "$base" in .*) continue ;; esac
        local named guard total rel
        named="$(grep -cE "$HELPER_MUTATION_PATTERN" "$f" 2>/dev/null || true)"
        guard=0
        if grep -qw 'EnvGuard' "$f" 2>/dev/null; then
            guard="$(grep -cE "$HELPER_GUARD_METHOD_PATTERN" "$f" 2>/dev/null || true)"
        fi
        total=$(( ${named:-0} + ${guard:-0} ))
        [[ "$total" -eq 0 ]] && continue
        rel="${f#"${ROOT}/"}"
        printf '%s %s\n' "$total" "$rel"
    done < <(find "${SRC_SCAN_ROOTS[@]}" -type f -name '*.rs' -print0 2>/dev/null) | LC_ALL=C sort -k2,2
}

# ---------------------------------------------------------------------
# ARM (h) -- issue #3517 (2026-09-16). The READER census.
#
# Arms (d)/(e) ratchet the WRITERS of AI_MEMORY_AGENT_ID. A READER that
# assumes the variable is ABSENT is just as exposed: the lib default run on
# 539a5b845 lost `mcp::routine::handler_tests::
# create_freeze_run_status_list_roundtrips_over_mcp` because a sibling test
# installed `ai:bob` under `agent_id_env_test_lock` while this one supplied
# `created_by = "agent-a"` and held NO lock -- `resolve_actor` compared the
# two and refused. Every such reader must hold one of the canonical tokens
# for its whole body:
#   * identity::agent_id_env_unset_guard   (RAII: lock + remove + restore)
#   * identity::agent_id_env_test_lock     (the crate-wide mutex itself)
#   * identity::test_agent_id::            (#3523 thread-local override that
#                                            shadows the env for the thread)
# plus any SAME-FILE helper whose signature RETURNS one of those guards (a
# delegate wrapper such as `fn single_operator_posture() ->
# crate::identity::AgentIdEnvUnsetGuard`), which is the only shape in which a
# token outside the test body still spans the test.
#
# WHAT IS COUNTED. A `#[test]`/`#[tokio::test]` fn body under src/** that
# calls an ENTRY POINT and cites no token. The entry set is DERIVED, never
# a module list: the three callers of the ONE env reader
# `identity::agent_id_env()` (`resolve_agent_id`,
# `resolve_read_visibility_caller`, `resolve_mcp_read_visibility_caller`),
# their transitive wrappers (`resolve_governance_subject`, `resolve_actor`,
# `prepare_action`, `resolve_mcp_agent_id`, `Authority::resolve_mcp[_in]`),
# every `handle_*` fn DEFINED in a file whose PRODUCTION text (above the
# first `#[cfg(test)]`) calls one of those, and the MCP top-level dispatch
# (`handle_request`). File-level reachability over-approximates (a
# `handle_*` in a reaching file that itself never resolves counts) -- the
# ratchet absorbs that: the over-count is frozen in the baseline and only
# MOVEMENT is judged.
#
# RATCHET. Per-file count of unguarded reader TESTS against
# scripts/qc-allowlists/test-agent-id-reader-baseline.txt (`<count> <path>`;
# the arm (d)/(e) shape). Counts may fall, never rise; a file absent from
# the baseline is a NEW OFFENDER. Burn it down to zero; the arm then IS the
# hard rule. `--update-baseline` rewrites it alongside the other two.
# ---------------------------------------------------------------------

# The nine entry points (the callers of `identity::agent_id_env()` and
# their wrappers). A new resolver is a one-name addition here.
READER_ENTRY_PATTERN='\b(resolve_agent_id|resolve_read_visibility_caller|resolve_mcp_read_visibility_caller|resolve_governance_subject|resolve_actor|prepare_action|resolve_mcp_agent_id|resolve_mcp|resolve_mcp_in)\('
# The top-level MCP dispatch resolves the caller for every tool.
READER_DISPATCH_PATTERN='\b(handle_request|dispatch_tool|call_tool)\('
# COMMA-joined guard tokens (the #3523 SEPARATOR note on naked_home_mutations).
READER_GUARD_TOKENS='agent_id_env_unset_guard,agent_id_env_test_lock,test_agent_id::'
READER_BASELINE_FILE="${ROOT}/scripts/qc-allowlists/test-agent-id-reader-baseline.txt"

# reader_handle_defs <file>
# Emits the `|`-joined names of every `handle_*` fn DEFINED in <file> whose
# attribute stack carries no `#[test]` / `#[..::test]` — the production
# handlers, wherever they sit relative to the file's test modules.
reader_handle_defs () {
    python3 -I - "$1" <<'PY'
import re, sys
src = open(sys.argv[1], encoding='utf-8', errors='replace').read()
src = '\n'.join(re.sub(r'//.*$', '', l) for l in src.split('\n'))
sig = re.compile(r'\b(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const)\s+)*fn\s+(handle_[a-z0-9_]+)\s*[<(]')
test_attr = re.compile(r'#\[(?:[A-Za-z_][A-Za-z0-9_]*::)*test(?:\([^)]*\))?\]')
names = set()
for m in sig.finditer(src):
    # the attribute stack: walk back over blank lines and `#[..]` lines
    head = src[:m.start()]
    lines = head.split('\n')
    stack = []
    for l in reversed(lines[:-1] if lines and lines[-1].strip() == '' else lines):
        t = l.strip()
        if t == '' or t.startswith('#['):
            stack.append(t)
            continue
        break
    if any(test_attr.search(a) for a in stack):
        continue
    names.add(m.group(1))
print('|'.join(sorted(names)))
PY
}

# reader_handle_pattern
# Emits the alternation of every `handle_*` fn DEFINED in a src/** file whose
# production text (above its first `#[cfg(test)]`) calls an entry point --
# the ONE-HOP reach. Empty when no such file exists (the --self-test
# fixture tree), in which case only the direct entry points are matched.
reader_handle_pattern () {
    local names=""
    while IFS= read -r -d '' f; do
        local prod
        # Reach is judged over the WHOLE comment-stripped file (not only the
        # text above `#[cfg(test)]`): `#[cfg(test)]` also gates single items
        # early in a file (mcp/mod.rs:67, check_agent_action.rs:329), so a
        # text cut there hid the production call below it. A test-module
        # call making its file "reaching" is an over-approximation the
        # ratchet absorbs (see the header).
        prod="$(sed -E 's#//.*$##' "$f" 2>/dev/null)"
        grep -qE "$READER_ENTRY_PATTERN" <<< "$prod" || continue
        # The `handle_*` DEFINITIONS are the NON-test fns of the file (a test
        # fn named `handle_gc_dry_run_…` must never become an entry point).
        # Test modules interleave with production code in this repo
        # (mcp/tools/pending.rs defines `handle_pending_reject` BELOW a
        # `#[cfg(test)] mod`), so a text cut at the first test module is
        # wrong in both directions; the attribute stack decides instead.
        local h
        h="$(reader_handle_defs "$f" || true)"
        [[ -n "$h" ]] && names="${names:+${names}|}${h}"
    done < <(find "${SRC_SCAN_ROOTS[@]}" -type f -name '*.rs' -print0 2>/dev/null)
    printf '%s' "$names"
}

# naked_reader_tests <file> <tokens-csv> <linenos-csv>
# Arm (c)'s fn-scoped idea with TWO changes, so it is a sibling and not a
# reuse: it prints each flagged `#[test]` fn NAME once (the ratchet unit is
# the test, so the baseline counts agree with the #3517 census), and it
# walks braces in python3 rather than awk. The awk walker strips string
# literals line-by-line, and src/mcp/mod.rs carries hundreds of MULTI-LINE
# raw-string JSON fixtures whose braces then desynchronise the fn tracking
# (arm (c) is safe from this only because $HOME mutations sit in short
# fns). Braces inside string literals are BALANCED in every fixture this
# repo ships, so counting them is the more robust walk here; a genuinely
# unbalanced literal would only mis-scope ONE fn, never abort the gate.
# python3 is already a gate dependency (scripts/check-docs-vs-ssot.sh).
naked_reader_tests () {
    python3 -I - "$1" "$2" "$3" <<'PY'
import re, sys
path, tokens, linenos = sys.argv[1], sys.argv[2], sys.argv[3]
tokens = [t for t in tokens.split(',') if t]
hits = {int(n) for n in linenos.split(',') if n}
src = open(path, encoding='utf-8', errors='replace').read()
# line-comment strip that keeps line numbers (one output line per input
# line) and is STRING-AWARE: a `//` inside a literal (`"https://…"`) is not
# a comment. The arm (c) awk stripper is not, and a URL literal there eats
# the rest of its line — including the `})` that closes a `json!({…})` —
# which desynchronises the brace walk for the rest of the file.
def strip_comment(line):
    out = []
    in_str = False
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if in_str:
            # Blank the literal's CONTENT (keep the quotes) so a `{` inside a
            # string — `Body::from("{not json")` — never enters the brace walk.
            if c == '\\' and i + 1 < n:
                out.append('  ')
                i += 2
                continue
            if c == '"':
                in_str = False
                out.append(c)
            else:
                out.append(' ')
        else:
            if c == "'" and i + 2 < n and line[i + 2] == "'":
                out.append(line[i:i + 3])
                i += 3
                continue
            if c == '"':
                in_str = True
            elif c == '/' and i + 1 < n and line[i + 1] == '/':
                break
            out.append(c)
        i += 1
    return ''.join(out)

src = '\n'.join(strip_comment(l) for l in src.split('\n'))
attr = re.compile(r'#\[(?:[A-Za-z_][A-Za-z0-9_]*::)*test(?:\([^)]*\))?\]')
sig = re.compile(r'\b(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const|extern\s+"[^"]*")\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)')

def body_at(pos):
    """brace-balanced body starting at the first `{` at/after pos -> (i, j)."""
    i = src.find('{', pos)
    if i < 0:
        return None
    depth = 0
    j = i
    while j < len(src):
        c = src[j]
        if c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                break
        j += 1
    return i, j

# SAME-FILE delegate wrappers: a fn whose own body cites a canonical token
# (`fn single_operator_posture() -> AgentIdEnvUnsetGuard { agent_id_env_unset_guard() }`)
# is itself a token — the guard it returns spans the calling test. Keyed on
# the token in the BODY, never on a return type: `fn forensic_lock() ->
# MutexGuard<..>` guards a different mutex and must not count.
# ONE pass against the CANONICAL tokens (a snapshot): a wrapper is never
# derived from another wrapper, so the reader seam `agent_id_env()` (whose
# body cites the override) cannot transitively bless `resolve_agent_id`.
canonical = list(tokens)
entry = re.compile(r'^(agent_id_env|resolve_agent_id|resolve_read_visibility_caller|'
                   r'resolve_mcp_read_visibility_caller|resolve_governance_subject|'
                   r'resolve_actor|prepare_action|resolve_mcp_agent_id|resolve_mcp|resolve_mcp_in)$')
for fm in sig.finditer(src):
    if entry.match(fm.group(1)):
        continue
    span = body_at(fm.end())
    if span and any(t in src[span[0]:span[1] + 1] for t in canonical):
        tokens.append(fm.group(1) + '(')
for m in attr.finditer(src):
    fm = sig.search(src, m.end())
    if not fm:
        continue
    # the attribute stack must reach the fn with only attributes / blank
    # lines in between (a `#[test]` followed by a non-fn item is not a test)
    between = src[m.end():fm.start()]
    if re.search(r'^\s*[^\s#\]]', between, re.M):
        continue
    span = body_at(fm.end())
    if not span:
        continue
    i, j = span
    body = src[i:j + 1]
    first = src.count('\n', 0, i) + 1
    last = src.count('\n', 0, j) + 1
    if not any(first <= h <= last for h in hits):
        continue
    if any(t in body for t in tokens):
        continue
    print(f"{src.count(chr(10), 0, fm.start()) + 1}:{fm.group(1)}")
PY
}

# reader_census [--list]
# Emits `<unguarded reader tests> <path>` per src/** file (sorted by path);
# with --list, emits `<path>:<line>:<test>` per flagged test instead.
reader_census () {
    local mode="${1:-}"
    local handles reader_pattern
    handles="$(reader_handle_pattern)"
    reader_pattern="${READER_ENTRY_PATTERN}|${READER_DISPATCH_PATTERN}"
    [[ -n "$handles" ]] && reader_pattern="${reader_pattern}|\b(${handles})\("
    while IFS= read -r -d '' f; do
        local base="${f##*/}"
        case "$base" in .*) continue ;; esac
        local rel stripped hits csv tokens helpers flagged
        rel="${f#"${ROOT}/"}"
        stripped="$(strip_line_comments "$f")"
        hits="$(grep -nE "$reader_pattern" <<< "$stripped" || true)"
        [[ -z "${hits//[[:space:]]/}" ]] && continue
        csv="$(printf '%s\n' "$hits" | cut -d: -f1 | paste -sd, -)"
        tokens="$READER_GUARD_TOKENS"
        flagged="$(naked_reader_tests "$f" "$tokens" "$csv" || true)"
        [[ -z "${flagged//[[:space:]]/}" ]] && continue
        if [[ "$mode" == "--list" ]]; then
            while IFS= read -r t; do [[ -n "$t" ]] && printf '%s:%s\n' "$rel" "$t"; done <<< "$flagged"
        else
            printf '%s %s\n' "$(printf '%s\n' "$flagged" | grep -c . || true)" "$rel"
        fi
    done < <(find "${SRC_SCAN_ROOTS[@]}" -type f -name '*.rs' -print0 2>/dev/null) | LC_ALL=C sort -k2,2
}

if [[ "${1:-}" == "--reader-census" ]]; then
    reader_census --list
    exit 0
fi

if [[ "${1:-}" == "--update-baseline" ]]; then
    {
        echo "# scripts/qc-allowlists/test-env-mutation-baseline.txt -- issue #3475 ratchet baseline."
        echo "#"
        echo "# Format: <AI_MEMORY_AGENT_ID installs> <total env mutations> <path>"
        echo "#"
        echo "# Regenerate with: scripts/check-test-env-lock.sh --update-baseline"
        echo "# A regenerated baseline that RAISES any number is a deliberate,"
        echo "# reviewable widening of the #3475 control -- justify it in review."
        echo "# See the arm (d) header in scripts/check-test-env-lock.sh."
        env_mutation_census
    } > "$BASELINE_FILE"
    echo "Test-env-lock gate: baseline rewritten -> ${BASELINE_FILE#"${ROOT}/"}"
    {
        echo "# scripts/qc-allowlists/test-env-helper-mutation-baseline.txt -- issue #3523 ratchet baseline."
        echo "#"
        echo "# Format: <helper-routed env mutations> <path>"
        echo "#"
        echo "# Arm (d) counts LITERAL set_var/remove_var lines, so an env write"
        echo "# routed through a CROSS-FILE helper (crate::test_support::EnvGuard,"
        echo "# identity::agent_id_env_*_guard, ...) is invisible to it. This is the"
        echo "# sibling census that closes that bypass. Regenerate with:"
        echo "#   scripts/check-test-env-lock.sh --update-baseline"
        echo "# A regenerated baseline that RAISES any number is a deliberate,"
        echo "# reviewable widening -- justify it in review."
        echo "# See the arm (e) header in scripts/check-test-env-lock.sh for the"
        echo "# full wrapper enumeration and the documented-exempt fixtures."
        helper_mutation_census
    } > "$HELPER_BASELINE_FILE"
    echo "Test-env-lock gate: helper baseline rewritten -> ${HELPER_BASELINE_FILE#"${ROOT}/"}"
    {
        echo "# scripts/qc-allowlists/test-agent-id-reader-baseline.txt -- issue #3517 ratchet baseline."
        echo "#"
        echo "# Format: <unguarded AI_MEMORY_AGENT_ID reader tests> <path>"
        echo "#"
        echo "# A lib test that reaches an identity-resolving entry point (see the"
        echo "# arm (h) header in scripts/check-test-env-lock.sh) and cites none of"
        echo "# agent_id_env_unset_guard / agent_id_env_test_lock / test_agent_id::"
        echo "# in its own body. Counts may fall, never rise; burn down to zero."
        echo "# Regenerate with: scripts/check-test-env-lock.sh --update-baseline"
        echo "# A regenerated baseline that RAISES any number is a deliberate,"
        echo "# reviewable widening -- justify it in review."
        reader_census
    } > "$READER_BASELINE_FILE"
    echo "Test-env-lock gate: reader baseline rewritten -> ${READER_BASELINE_FILE#"${ROOT}/"}"
    # Propagate an arms-(a)-(c) failure: rewriting the census baselines must
    # never launder a $HOME-serialization violation into a green exit.
    exit "$home_fail"
fi

if [[ ! -f "$BASELINE_FILE" ]]; then
    echo "Test-env-lock gate arm (d): missing baseline ${BASELINE_FILE#"${ROOT}/"}" >&2
    echo "(regenerate with: scripts/check-test-env-lock.sh --update-baseline)" >&2
    exit 1
fi

arm_d_report="$(
    env_mutation_census | awk -v baseline="$BASELINE_FILE" '
    function canonical_key(p,    c) {
        if (p in known) return p
        c = p
        if (sub(/^crates\/[^\/]+\//, "", c) && c in known) return c
        return ""
    }
    BEGIN {
        while ((getline line < baseline) > 0) {
            if (line ~ /^[[:space:]]*(#|$)/) continue
            split(line, F, /[[:space:]]+/)
            bpath = line
            sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+/, "", bpath)
            known[bpath] = 1; base_agent[bpath] = F[1] + 0; base_env[bpath] = F[2] + 0
        }
        close(baseline)
    }
    {
        agent = $1 + 0; env = $2 + 0
        path = $0
        sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+/, "", path)
        key = canonical_key(path)
        if (key == "") {
            print "  NEW OFFENDER  " path " (env mutations=" env ", AI_MEMORY_AGENT_ID installs=" agent ")"
            next
        }
        if (!(key in seen_keys)) {
            seen_keys[key] = 1
            order[++n_keys] = key
        }
        sum_agent[key] += agent
        sum_env[key] += env
        key_label[key] = (key_label[key] != "" ? key_label[key] "," path : path)
    }
    END {
        for (i = 1; i <= n_keys; i++) {
            k = order[i]
            if (sum_agent[k] > base_agent[k])
                print "  AI_MEMORY_AGENT_ID installs INCREASED  " key_label[k] "  " base_agent[k] " -> " sum_agent[k]
            if (sum_env[k] > base_env[k])
                print "  env mutations INCREASED  " key_label[k] "  " base_env[k] " -> " sum_env[k]
        }
    }
    '
)"

if [[ -n "${arm_d_report//[[:space:]]/}" ]]; then
    {
        echo "New process-global env mutation in the LIB TEST BINARY (issue #3475):"
        printf '%s\n' "$arm_d_report"
        echo ""
        echo "src/**/*.rs compiles into ONE test binary whose tests run in"
        echo "PARALLEL THREADS, so std::env::set_var there is unsound AND"
        echo "globally visible: a test that installs AI_MEMORY_AGENT_ID makes"
        echo "every concurrently-running reader resolve a foreign identity, and"
        echo "an unowned row then reads back as not-found (#3475). Serializing"
        echo "the mutators does not fix it -- the victims are the READERS, and"
        echo "they do not take the lock."
        echo ""
        echo "Put the test in its OWN test binary instead (own process):"
        echo ""
        echo "  tests/<name>.rs   -- see tests/mcp_agent_id_env_isolation_3475.rs"
        echo ""
        echo "If this really is a PRODUCTION mutation (not a test), the baseline"
        echo "bump is a deliberate, reviewed widening:"
        echo ""
        echo "  scripts/check-test-env-lock.sh --update-baseline"
        echo ""
    } >&2
    echo "Test-env-lock gate arm (d): FAIL" >&2
    arm_d_fail=1
else
    arm_d_fail=0
    echo "Test-env-lock gate arm (d): PASS (no src/** file gained env mutation over the #3475 baseline)"
fi

# ---------------------------------------------------------------------
# ARM (e) -- issue #3523. Helper-routed env mutation ratchet.
# ---------------------------------------------------------------------

if [[ ! -f "$HELPER_BASELINE_FILE" ]]; then
    echo "Test-env-lock gate arm (e): missing baseline ${HELPER_BASELINE_FILE#"${ROOT}/"}" >&2
    echo "(regenerate with: scripts/check-test-env-lock.sh --update-baseline)" >&2
    exit 1
fi

arm_e_report="$(
    helper_mutation_census | awk -v baseline="$HELPER_BASELINE_FILE" '
    function canonical_key(p,    c) {
        if (p in known) return p
        c = p
        if (sub(/^crates\/[^\/]+\//, "", c) && c in known) return c
        return ""
    }
    BEGIN {
        while ((getline line < baseline) > 0) {
            if (line ~ /^[[:space:]]*(#|$)/) continue
            split(line, F, /[[:space:]]+/)
            bpath = line
            sub(/^[[:space:]]*[0-9]+[[:space:]]+/, "", bpath)
            known[bpath] = 1; base_helper[bpath] = F[1] + 0
        }
        close(baseline)
    }
    {
        helper = $1 + 0
        path = $0
        sub(/^[[:space:]]*[0-9]+[[:space:]]+/, "", path)
        key = canonical_key(path)
        if (key == "") {
            print "  NEW OFFENDER  " path " (helper-routed env mutations=" helper ")"
            next
        }
        if (!(key in seen_keys)) {
            seen_keys[key] = 1
            order[++n_keys] = key
        }
        sum_helper[key] += helper
        key_label[key] = (key_label[key] != "" ? key_label[key] "," path : path)
    }
    END {
        for (i = 1; i <= n_keys; i++) {
            k = order[i]
            if (sum_helper[k] > base_helper[k])
                print "  helper-routed env mutations INCREASED  " key_label[k] "  " base_helper[k] " -> " sum_helper[k]
        }
    }
    '
)"

if [[ -n "${arm_e_report//[[:space:]]/}" ]]; then
    {
        echo "New HELPER-ROUTED env mutation in the LIB TEST BINARY (issue #3523):"
        printf '%s\n' "$arm_e_report"
        echo ""
        echo "Arm (d) counts LITERAL set_var/remove_var lines, so a write routed"
        echo "through a CROSS-FILE helper -- crate::test_support::EnvGuard,"
        echo "identity::agent_id_env_set_guard/_unset_guard, and the two"
        echo "security-posture installers -- leaves the calling file's arm (d)"
        echo "count at zero. That is the bypass this arm closes: the mutation is"
        echo "just as process-global, and every concurrently-running reader in"
        echo "the SAME lib test binary sees it."
        echo ""
        echo "Put the test in its OWN test binary instead (own process):"
        echo ""
        echo "  tests/<name>.rs   -- see tests/mcp_agent_id_env_isolation_3475.rs"
        echo ""
        echo "If this really is a deliberate, reviewed addition, the baseline"
        echo "bump is an explicit widening:"
        echo ""
        echo "  scripts/check-test-env-lock.sh --update-baseline"
        echo ""
    } >&2
    echo "Test-env-lock gate arm (e): FAIL" >&2
    arm_e_fail=1
else
    arm_e_fail=0
    echo "Test-env-lock gate arm (e): PASS (no src/** file gained helper-routed env mutation over the #3523 baseline)"
fi

# ---------------------------------------------------------------------
# ARM (f) -- issue #3539. SQLCipher passphrase-channel serialization.
# See the arm (f) header block for the full rationale, token list and bounds.
# ---------------------------------------------------------------------

# SEED half: anything that writes the passphrase channel (the process-private
# slot or the environment variable) from inside a lib test.
PASSPHRASE_SEED_PATTERN='set_db_passphrase\(|(set_var|remove_var)\([^)]*(ENV_DB_PASSPHRASE|"AI_MEMORY_DB_PASSPHRASE")|EnvGuard::capture\([^)]*(ENV_DB_PASSPHRASE|"AI_MEMORY_DB_PASSPHRASE")'

# READER half: the plain-sqlite daemon boot -- the #3539 victim cohort. Every
# one of these opens sqlite and therefore runs the at-rest boot gate.
PASSPHRASE_READER_PATTERN='bootstrap_serve\('

# COMMA-joined (the #3523 SEPARATOR note on `naked_home_mutations`).
# `env_lock` also matches `test_env_lock` by substring, which is intended:
# they are ONE mutex (#3523). `env_var_lock` does NOT match -- different lock.
PASSPHRASE_GUARD_TOKENS='PassphraseEnvIsolation,no_passphrase_guard,env_lock'

arm_f_report=""
arm_f_detector_fail=0
while IFS= read -r -d '' f; do
    rel="${f#"${ROOT}/"}"
    # Comment-stripped so a `// ... bootstrap_serve(...)` prose mention or a
    # doc-comment reference to `set_db_passphrase(` is not a violation. `sed`
    # emits one output line per input line, so `grep -n` line numbers stay
    # aligned with the real file (which is what the fn-scoped detector keys on).
    f_stripped="$(strip_line_comments "$f")"
    f_hits="$(grep -nE "${PASSPHRASE_SEED_PATTERN}|${PASSPHRASE_READER_PATTERN}" <<< "$f_stripped" || true)"
    [[ -z "${f_hits//[[:space:]]/}" ]] && continue
    f_csv="$(printf '%s\n' "$f_hits" | cut -d: -f1 | paste -sd, -)"
    # Reuses arm (c)'s fn-scoped, `#[test]`-attributed detector verbatim: it is
    # generic over the flagged line numbers and the guard-token list, so the
    # mutation forms stay defined in exactly one place (here).
    f_rc=0
    f_flagged="$(naked_home_mutations "$f" "$PASSPHRASE_GUARD_TOKENS" "$f_csv")" || f_rc=$?
    if (( f_rc != 0 )); then
        echo "Test-env-lock gate arm (f): the fn-scoped detector FAILED on ${rel} (exit ${f_rc}) -- refusing to report a clean arm (f)" >&2
        arm_f_detector_fail=1
    fi
    while IFS= read -r f_line; do
        [[ -z "$f_line" ]] && continue
        arm_f_report+="  ${rel}:${f_line}"$'\n'
    done <<< "$f_flagged"
done < <(find "${SRC_SCAN_ROOTS[@]}" -type f -name '*.rs' -print0 2>/dev/null)

if [[ -n "${arm_f_report//[[:space:]]/}" || "$arm_f_detector_fail" -ne 0 ]]; then
    {
        echo "Unserialized SQLCipher passphrase-channel access in the LIB TEST BINARY (issue #3539):"
        printf '%s' "$arm_f_report"
        echo ""
        echo "storage::connection::refuse_at_rest_requested_without_sqlcipher()"
        echo "runs on EVERY sqlite open and refuses while a passphrase is"
        echo "requested -- reading BOTH AI_MEMORY_DB_PASSPHRASE and the"
        echo "cfg(test) process-global passphrase SLOT. src/**/*.rs compiles"
        echo "into ONE test binary whose tests run in PARALLEL THREADS, so a"
        echo "test that seeds the slot makes every concurrent plain-sqlite"
        echo "open in the process refuse (#3539). Resetting the slot on drop"
        echo "bounds the window; it does not exclude the readers."
        echo ""
        echo "Enter the ONE crate-wide passphrase window instead:"
        echo ""
        echo "  // seeding a passphrase:"
        echo "  let iso = crate::test_support::PassphraseEnvIsolation::enter();"
        echo "  let _pass = crate::storage::connection::DbPassphraseGuard::enter(&iso);"
        echo ""
        echo "  // opening a plain sqlite store / booting a daemon:"
        echo "  let _no_pass = crate::test_support::no_passphrase_guard();"
        echo ""
        echo "Take it ONCE per test body (std::sync::Mutex is not re-entrant)"
        echo "and BEFORE env_var_lock() where both are needed (CONCURRENCY-04)."
        echo ""
    } >&2
    echo "Test-env-lock gate arm (f): FAIL" >&2
    arm_f_fail=1
else
    arm_f_fail=0
    echo "Test-env-lock gate arm (f): PASS (every src/** test that seeds or reads the passphrase channel holds the shared window)"
fi

# ---------------------------------------------------------------------
# ARM (g) -- issue #3577: process-global LINEAGE_DAG / CONSOLIDATE_TOMBSTONE_SOURCES
# seeders must go through `test_support::LineageDagIsolation`.
#
# `set_lineage_dag` / `set_consolidate_tombstone_sources` mutate process-wide
# AtomicBools. A seeder that flips them true without a restore-on-drop guard
# leaks the flag into every concurrent lib test that writes a lineage
# relation (Pass 0 of `validate_link_pre_create` then refuses older→newer
# `reflects_on` edges). The funnel is `LineageDagIsolation` (lock + snapshot
# + restore on drop). Readers hold `no_lineage_dag_guard()`.
#
# This arm greps src/**/*.rs for a QUALIFIED call
# (`config::set_lineage_dag(` / `config::set_consolidate_tombstone_sources(`)
# so a method call on the guard (`g.set_lineage_dag(true)`) is NOT a hit.
# Allowlisted: the funnel (`src/test_support.rs`) and the production boot
# seed (`src/daemon_runtime.rs`, already `#[cfg(not(test))]`).
# `tests/**` is out of scope (own process). Dot-prefixed basenames skipped
# (same as arms (d)/(e)/(f); they are never compiled into the lib test binary).
# ---------------------------------------------------------------------

LINEAGE_SETTER_PATTERN='config::set_lineage_dag\(|config::set_consolidate_tombstone_sources\('
LINEAGE_FUNNEL_ALLOW=(
    "crates/ai-memory-security/src/test_support.rs"
    "src/daemon_runtime.rs"
)

arm_g_fail=0
arm_g_report=""
LINEAGE_FUNNEL_RESOLVED=()
for a in "${LINEAGE_FUNNEL_ALLOW[@]}"; do
    _matches=()
    if [[ "$a" == crates/* ]]; then
        if [[ -f "${ROOT}/${a}" ]]; then
            _matches+=("$a")
        fi
    else
        _sub="${a#*/}"
        for _sroot in "${SRC_SCAN_ROOTS[@]}"; do
            if [[ -f "${_sroot}/${_sub}" ]]; then
                _matches+=("${_sroot#"${ROOT}/"}/${_sub}")
            fi
        done
    fi
    if (( ${#_matches[@]} == 1 )); then
        LINEAGE_FUNNEL_RESOLVED+=("${_matches[0]}")
    elif (( ${#_matches[@]} > 1 )); then
        arm_g_report+="  AMBIGUOUS LINEAGE_FUNNEL_ALLOW duplicate for ${a}: ${_matches[*]}"$'\n'
    fi
done

while IFS= read -r -d '' f; do
    base="${f##*/}"
    case "$base" in .*) continue ;; esac
    rel="${f#"${ROOT}/"}"
    allowed=0
    for a in ${LINEAGE_FUNNEL_RESOLVED[@]+"${LINEAGE_FUNNEL_RESOLVED[@]}"}; do
        if [[ "$rel" == "$a" ]]; then
            allowed=1
            break
        fi
    done
    (( allowed == 1 )) && continue
    stripped="$(strip_line_comments "$f")"
    if grep -nE "$LINEAGE_SETTER_PATTERN" <<< "$stripped" >/dev/null 2>&1; then
        hits="$(grep -nE "$LINEAGE_SETTER_PATTERN" <<< "$stripped" || true)"
        arm_g_report+="  ${rel}"$'\n'
        while IFS= read -r h; do
            [[ -z "$h" ]] && continue
            arm_g_report+="    ${h}"$'\n'
        done <<< "$hits"
    fi
done < <(find "${SRC_SCAN_ROOTS[@]}" -type f -name '*.rs' -print0 2>/dev/null)

if [[ -n "${arm_g_report//[[:space:]]/}" ]]; then
    {
        echo "LINEAGE_DAG setter outside the #3577 funnel (issue #3577):"
        printf '%s' "$arm_g_report"
        echo ""
        echo "set_lineage_dag / set_consolidate_tombstone_sources mutate process-wide"
        echo "atomics. Seeders hold crate::test_support::LineageDagIsolation and call"
        echo "its methods (restore on drop). Readers hold no_lineage_dag_guard()."
        echo "A qualified config::set_lineage_dag( call in src/** outside"
        echo "src/test_support.rs (funnel) and src/daemon_runtime.rs (production"
        echo "boot seed) is a leak of the #3539 class."
    } >&2
    echo "Test-env-lock gate arm (g): FAIL" >&2
    arm_g_fail=1
else
    echo "Test-env-lock gate arm (g): PASS (no src/** file calls config::set_lineage_dag / set_consolidate_tombstone_sources outside the #3577 funnel)"
fi

if [[ ! -f "$READER_BASELINE_FILE" ]]; then
    echo "Test-env-lock gate arm (h): missing baseline ${READER_BASELINE_FILE#"${ROOT}/"}" >&2
    echo "(regenerate with: scripts/check-test-env-lock.sh --update-baseline)" >&2
    exit 1
fi

arm_h_report="$(
    reader_census | awk -v baseline="$READER_BASELINE_FILE" '
    function canonical_key(p,    c) {
        if (p in known) return p
        c = p
        if (sub(/^crates\/[^\/]+\//, "", c) && c in known) return c
        return ""
    }
    BEGIN {
        while ((getline line < baseline) > 0) {
            if (line ~ /^[[:space:]]*(#|$)/) continue
            split(line, F, /[[:space:]]+/)
            bpath = line
            sub(/^[[:space:]]*[0-9]+[[:space:]]+/, "", bpath)
            known[bpath] = 1; base_n[bpath] = F[1] + 0
        }
        close(baseline)
    }
    {
        n = $1 + 0
        path = $0
        sub(/^[[:space:]]*[0-9]+[[:space:]]+/, "", path)
        key = canonical_key(path)
        if (key == "") {
            print "  NEW OFFENDER  " path " (unguarded reader tests=" n ")"
            next
        }
        if (!(key in seen_keys)) {
            seen_keys[key] = 1
            order[++n_keys] = key
        }
        sum_n[key] += n
        key_label[key] = (key_label[key] != "" ? key_label[key] "," path : path)
    }
    END {
        for (i = 1; i <= n_keys; i++) {
            k = order[i]
            if (sum_n[k] > base_n[k])
                print "  unguarded reader tests INCREASED  " key_label[k] "  " base_n[k] " -> " sum_n[k]
        }
    }
    '
)"

if [[ -n "${arm_h_report//[[:space:]]/}" ]]; then
    {
        echo "New UNGUARDED READER of AI_MEMORY_AGENT_ID in the LIB TEST BINARY (issue #3517):"
        printf '%s\n' "$arm_h_report"
        echo ""
        echo "A lib test that reaches an identity-resolving entry point"
        echo "(resolve_agent_id / resolve_governance_subject / resolve_actor /"
        echo "a handle_* of a file that calls one / handle_request) runs in the"
        echo "SAME process as every writer of AI_MEMORY_AGENT_ID. Hold the"
        echo "reader token for the whole test body, as its FIRST statement:"
        echo ""
        echo "  let _agent_id_env_guard = crate::identity::agent_id_env_unset_guard();"
        echo ""
        echo "(or agent_id_env_test_lock() / the test_agent_id:: override)."
        echo "List the offenders: scripts/check-test-env-lock.sh --reader-census"
        echo "A deliberate widening is the explicit baseline bump:"
        echo "  scripts/check-test-env-lock.sh --update-baseline"
        echo ""
    } >&2
    echo "Test-env-lock gate arm (h): FAIL" >&2
    arm_h_fail=1
else
    arm_h_fail=0
    echo "Test-env-lock gate arm (h): PASS (no src/** file gained an unguarded AI_MEMORY_AGENT_ID reader test over the #3517 baseline)"
fi

if (( home_fail != 0 || arm_d_fail != 0 || arm_e_fail != 0 || arm_f_fail != 0 || arm_g_fail != 0 || arm_h_fail != 0 )); then
    echo "" >&2
    echo "Test-env-lock gate: FAIL" >&2
    exit 1
fi

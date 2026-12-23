#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""scripts/ci/test_impact.py

v0.7.0 Task #12 (#1399) - Test-impact selection without the codegraph
runtime dep in CI. Uses `git diff` + a static foundational-fallback
list + token-overlap matching against `tests/*.rs` binary names to
compute the minimum integration-test set that proves the diff.

Ported from the retired shell selector (#8077, fleet rule Python-not-shell).

Changed paths are listed NUL-separated with core.quotePath=false and decoded strictly as UTF-8, so git
never quotes a name (#8077 O1). A decode error, an empty path or a path with a control character is a
`changed-path listing defect` and forces __ALL__.

The consumer (CI yaml) ALWAYS runs `cargo test --lib` regardless of
this script's output - that catches every inline `#[cfg(test)]` mod
tests under src/ in a single compile-once / link-once pass. This
script optimises only the slow `tests/*.rs` integration binaries
(each one compiles + links separately, ~5-15s setup per binary).

Output (writes to $GITHUB_OUTPUT and to stdout, ALL via key=value):
  test_impact=__SKIP__         # docs-only diff (caller short-circuits)
  test_impact=__ALL__          # foundational change OR fallback
  test_impact=<sp-sep names>   # impact-selected (e.g. "memories_query http_form4")
  test_impact_count=<N>        # number of impacted binaries
  test_impact_total=<N>        # total tests/*.rs binary count
  test_impact_reason=<string>  # human-readable explanation

CLI:
  test_impact.py <base-sha> [head-sha] [foundational-base-sha]
  The optional third base spans the whole PR: foundational changes there
  force __ALL__ even when the incremental diff only changes a gate allowlist.

Discipline (mandatory - do NOT relax without operator approval):
  1. PREFER false-positive (run too many tests) over false-negative
     (skip a test that would have caught a bug). Every ambiguous
     case defaults to __ALL__.
  2. Foundational files force __ALL__. The list is intentionally
     broad; trim ONLY when a concrete drift case justifies it.
  3. Parity-test invariants ALWAYS run (route_count_invariant,
     cli_subcommand_count_invariant, memory_link_relation_count_invariant,
     etc.) - they are mechanical, millisecond-fast, and exist
     specifically to catch cross-cutting drift the heuristic might miss.
  4. When the impact set would be empty for a non-docs / non-foundational
     diff, fall back to __ALL__ - empty almost certainly means the
     heuristic missed something.

Self-test:
  test_impact.py --self-test
    (exercises foundational predicates and token overlap)
  python3 scripts/test/test_ci_test_impact.py
    (exercises SKIP/ALL/IMPACT and the actual workflow classifier against
    committed fixture diffs, including incremental PR pushes)
"""

import argparse
import fnmatch
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def _load_workflow_annotation():
    """The shared module at WA_RELATIVE_PATH from this file's real directory, by path only, never through
    sys.path; every name in WA_REQUIRED must be a callable of it (#9365, one shape in every script)."""
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), WA_RELATIVE_PATH))
    loaded = sys.modules.get("workflow_annotation")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        module = loaded
    else:
        spec = importlib.util.spec_from_file_location("workflow_annotation", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)  # absent, unreadable or broken: it raises here, the try below catches it
    missing = [name for name in WA_REQUIRED if not callable(getattr(module, name, None))]
    if missing:
        raise AttributeError("workflow_annotation.py lacks " + ", ".join(missing))
    if loaded is None:
        sys.modules["workflow_annotation"] = module
    return module


WA_PROG = "test_impact"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("annotation", "env_file_value", "log_line")
WA_EXIT_LOAD_REFUSED = 3
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=test_impact refused::test_impact: refused: shared module workflow_annotation.py"
          " next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)

KEY_IMPACT = "test_impact"
KEY_COUNT = "test_impact_count"
KEY_TOTAL = "test_impact_total"
KEY_REASON = "test_impact_reason"
VALUE_ALL = "__ALL__"
VALUE_SKIP = "__SKIP__"
COUNT_ALL = "ALL"
COUNT_NONE = "0"
DEFAULT_HEAD = "HEAD"
SELF_TEST_FLAG = "--self-test"
TESTS_DIR = "tests"
SRC_DIR = "src"
CONSOLIDATION_MAP_REL = "scripts/ci/tests_consolidation_map.json"
MIN_TOKEN_LEN = 3
TOKEN_SEPARATORS = "_./-"
PERCENT = 100
EXIT_OK = 0
EXIT_FAIL = 1
REPO_ROOT_DEPTH = 2
OWNED_GATE_REL = "scripts/ci/manifest_owned_paths.py"
OWNED_SCRATCH_DIR = ".local-runs"
OWNED_EXIT_OK = 0
OWNED_EXIT_MATCH = 1
OWNED_TIMEOUT_SECONDS = 120
OWNED_RUN_MARKER = "run: cargo test --test"
LIST_ARGS = ("-c", "core.quotePath=false", "diff", "--no-renames", "--name-only", "-z")
LISTING_DEFECT_PREFIX = "changed-path listing defect: "
# Always applied with fullmatch: `$` would also pass a trailing newline.
TEST_STEM_PATTERN = re.compile(r"[A-Za-z0-9_]+")
CONTROL_LOW = 0x20
CONTROL_DEL = 0x7F
CONTROL_C1_HIGH = 0x9F
STEM_DEFECT_PREFIX = "test-impact stem defect: "
OWNED_DEFECT_PREFIX = "manifest-owned-paths gate defect: "

DOCS_ONLY_PATTERNS = ("docs/*", "*.md")

# Core MCP dispatch, governance, audit, protocol, schema, and stdio server
# modules. Listed explicitly rather than via a recursive directory glob
# because fnmatch `*` crosses `/` and would match leaf tool handlers under
# MCP_DIR/tools/.
MCP_DIR = "crates/ai-memory-mcp/src"
MCP_CORE_FILES = (
    "lib.rs", "mod.rs", "registry.rs", "profile.rs",
    "tool_schema.rs", "registry_wire.rs",
    "protocol.rs", "audit_bridge.rs",
    "namespace_standard.rs", "governance_gates.rs",
    "signal_hooks.rs", "backfill.rs",
    "read_only_tools.rs", "ack_barrier.rs",
    "dispatch.rs", "dispatch_wrappers.rs",
    "server.rs", "stdio_drain.rs",
    "stdio_guard.rs", "shutdown.rs",
)

# Patterns are shell globs (fnmatch `*` crosses `/`, as bash `case` does).
# Keep this list audited against the architecture surface; every entry is
# load-bearing.
FOUNDATIONAL_PATTERNS = (
    # Build / toolchain / dependency manifests
    "Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml",
    "build.rs", "deny.toml", "rustfmt.toml", "clippy.toml", ".cargo/*",
    # Library / dispatch root + cross-cutting validation
    *(f"src/{rel}" for rel in ("lib.rs", "main.rs", "validate.rs", "validate/*", "profile.rs", "profile/*")),
    *(f"src/{rel}" for rel in ("errors.rs", "errors/*", "identity.rs", "identity/*")),
    # Configuration + boot
    "src/config.rs", "src/config/*", "src/daemon_runtime.rs", "src/daemon_runtime/*",
    "src/bootloader.rs",
    # Schema migrations + the sqlite substrate (every test touching the
    # DB depends on these). #1802 R-05: the storage/mod.rs monolith is
    # being split into src/storage/ submodules - the whole directory
    # stays foundational so the split never weakens the "storage changes
    # force the full suite" invariant.
    "src/storage/*", "crates/ai-memory-store-sqlite/src/storage/*", "migrations/*",
    # SAL trait AND all adapters/submodules touch store consumers. A
    # basename heuristic cannot track cross-backend security contracts.
    "src/store/*",
    # MCP dispatch & core infrastructure surface (touches every MCP tool)
    *(f"{MCP_DIR}/{name}" for name in MCP_CORE_FILES),
    f"{MCP_DIR}/dispatch_wrappers/*",
    *(f"{SRC_DIR}/mcp/{name}" for name in MCP_CORE_FILES if name != "lib.rs"),
    f"{SRC_DIR}/mcp/dispatch_wrappers/*",
    # Core data model (every test depends on Memory shape)
    "src/models/memory.rs", "src/models/memory/*", "src/models/link.rs", "src/models/mod.rs",
    *(
        f"{SRC_DIR}/models/{name}"
        for name in ("mcp_names.rs", "tool_names.rs", "subsystem_consts.rs")
    ),
    f"{SRC_DIR}/models/security_floor_flags.rs",
    f"{SRC_DIR}/models/reflection_cap.rs",
    f"{SRC_DIR}/models/dequarantine.rs",
    # HTTP topology (every handler depends on transport)
    "src/handlers/transport.rs", f"{SRC_DIR}/handlers/transport/*", "src/handlers/mod.rs",
    "src/handlers/http.rs",
    # #3503: binding, authorization and visibility changes must run every
    # acceptance/attestation/pubkey/federation suite, including explicitly
    # named Cargo.toml targets under tests/acceptance/.
    "src/handlers/admin[./]*", "src/handlers/identity_binding[./]*",
    *(f"src/{rel}" for rel in ("visibility.rs", "visibility/*")),
    # Federation RECEIVE authorization surface (#2488/#2491): the two
    # `/sync/push` funnels and the shared verdict they both route through.
    # A refused item is a counter bump inside an HTTP 200, so the token
    # heuristic cannot be trusted to select the federation binaries.
    "src/handlers/federation_receive[./]*",
    "src/handlers/federation_signing_check.rs",
    "src/handlers/federation_signing_check/*",
    # #3503 broadens the receive-auth pin to the entire federation tree.
    "src/federation/*",
    # #10749 Wave 6b: moved HTTP topology/auth/federation receive surfaces.
    "crates/ai-memory-http/src/transport.rs",
    "crates/ai-memory-http/src/transport/*",
    "crates/ai-memory-http/src/lib.rs",
    "crates/ai-memory-http/src/http.rs",
    "crates/ai-memory-http/src/admin[./]*",
    "crates/ai-memory-http/src/identity_binding[./]*",
    "crates/ai-memory-http/src/federation_receive[./]*",
    "crates/ai-memory-http/src/federation_signing_check.rs",
    "crates/ai-memory-http/src/federation_signing_check/*",
    # Workspace-level foundational crates & build scripts (Phase 3C prep)
    "crates/ai-memory-core/*",
    "crates/ai-memory-security/*",
    "crates/ai-memory-sal/*",
    "crates/ai-memory-store-sqlite/*",
    "crates/ai-memory-store-postgres/*",
    "crates/ai-memory-federation/*",
    "crates/ai-memory-workspace-hack/*",
    "crates/*/build.rs",
    # CI + gate scripts (changes to CI itself need full validation)
    ".github/workflows/ci.yml", ".github/workflows/c8-precheck.yml",
    "scripts/check-vendor-literals.sh", "scripts/qc-codegraph-precheck.py",
    "scripts/ci/test_impact.py",
    # #8077 S2: the owned-paths gate decides which pin tests run; a change to
    # it must not be able to drop its own pins.
    "scripts/ci/manifest_owned_paths.py",
    # Authorization bypass approvals need the same full-suite validation
    # as the gate that reads them.
    "scripts/qc-codegraph-allowlists/*",
    # Recall + governance + signed events (cross-cutting subsystems)
    "src/signed_events.rs", "src/signed_events/*",
    *(
        "src/governance/" + name
        for name in (
            "mod.rs", "audit.rs", "audit/*.rs",
            "deferred_audit.rs", "deferred_audit/*.rs",
            "agent_action.rs", "agent_action/*.rs", "rules.rs",
        )
    ),
) + tuple(
    f"{prefix}/{rel}"
    for prefix in ("src", "crates/ai-memory-ml/src")
    for rel in (
        "reranker.rs", "reranker/*",
        "hnsw.rs", "hnsw/*",
        "embeddings.rs", "embeddings/*",
    )
)

# Cheap (millisecond runtime) tests that catch cross-cutting drift the
# heuristic might otherwise miss. Add a test here when it is (a) mechanical,
# (b) fast, (c) load-bearing for a substrate-wide invariant.
ALWAYS_RUN_PARITY_TESTS = (
    "route_count_invariant",
    "cli_subcommand_count_invariant",
    "memory_link_relation_count_invariant",
    "mcp_input_schema_no_false_strict_1052",
    "token_budget_guard",
    "config_precedence",
    # Wave-2 B3 - at-rest content-encryption E2E is a release gate (default
    # build RED when S1 refused ChaCha). Not millisecond-cheap; required.
    "encryption_at_rest",
    # #9730 / #9803 - the key-dir bind guard scans every tracked file, so a
    # change anywhere can make it red; run it on every PR, not only by impact.
    "key_dir_bind_guard_9730",
)

STOPLIST = frozenset((
    "rs", "src", "crates", "lib", "mod", "tests", "test", "the", "and", "for", "use",
    "with", "core", "util", "utils", "main",
))


def emit(key, value):
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as handle:
            handle.write("%s=%s\n" % (key, wa.env_file_value(value)))
    print(wa.log_line("%s=%s" % (key, value)), flush=True)


def note(message):
    if os.environ.get("GITHUB_OUTPUT"):
        print(wa.annotation("notice", message), flush=True)
    else:
        print(wa.log_line("[note] %s" % message), file=sys.stderr)


def emit_all(reason, total=COUNT_ALL):
    emit(KEY_IMPACT, VALUE_ALL)
    emit(KEY_COUNT, COUNT_ALL)
    emit(KEY_TOTAL, total)
    emit(KEY_REASON, reason)


def is_foundational(path):
    return any(fnmatch.fnmatchcase(path, pat) for pat in FOUNDATIONAL_PATTERNS)


def _strip_ext(text):
    index = text.rfind(".")
    return text[:index] if index >= 0 else text


def tokenise(path):
    """Tokens of 3+ chars from the basename and the full path (sorted, unique)."""
    stem = _strip_ext(path.rsplit("/", 1)[-1])
    full = _strip_ext(path.replace("/", "_"))
    tokens = set()
    for text in (stem, full):
        for char in TOKEN_SEPARATORS:
            text = text.replace(char, "\n")
        for fragment in text.split("\n"):
            if len(fragment) >= MIN_TOKEN_LEN and fragment not in STOPLIST:
                tokens.add(fragment.lower())
    return sorted(tokens)


def _load_consolidation_map(repo_root):
    """Return (old_stem -> new_bin, new_bin -> [old_stems]) from tests_consolidation_map.json if present."""
    map_path = Path(repo_root) / CONSOLIDATION_MAP_REL
    if not map_path.is_file():
        return {}, {}
    try:
        raw = json.loads(map_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, {}
    files = raw.get("files")
    if not isinstance(files, dict):
        return {}, {}
    old_to_bin = {}
    bin_to_olds = {}
    for stem, entry in files.items():
        if not isinstance(entry, dict):
            continue
        new_bin = entry.get("new_bin")
        if isinstance(new_bin, str) and new_bin:
            old_to_bin[stem] = new_bin
            bin_to_olds.setdefault(new_bin, []).append(stem)
    return old_to_bin, bin_to_olds


def _list_tests_in_dir(tests_dir):
    """Return test target file names (`foo.rs`) directly under one tests/ dir."""
    try:
        entries = list(tests_dir.iterdir())
    except OSError:
        return []
    names = []
    for p in entries:
        if p.is_file() and p.name.endswith(".rs"):
            names.append(p.name)
        elif p.is_dir() and (p / "main.rs").is_file():
            names.append(p.name + ".rs")
    return names


def _all_test_dirs(repo_root):
    """Return root `tests/` plus any `crates/*/tests/` directories that exist."""
    root = Path(repo_root)
    dirs = [root / TESTS_DIR]
    crates_dir = root / "crates"
    if crates_dir.is_dir():
        try:
            children = sorted(crates_dir.iterdir())
        except OSError:
            children = []
        for child in children:
            candidate = child / TESTS_DIR
            if child.is_dir() and candidate.is_dir():
                dirs.append(candidate)
    return dirs


def list_test_names(repo_root):
    names = set()
    for tests_dir in _all_test_dirs(repo_root):
        names.update(_list_tests_in_dir(tests_dir))
    return sorted(names)


def compute_impact(repo_root, changed):
    tokens = set()
    direct = set()
    test_dirs = _all_test_dirs(repo_root)
    tests_dir = test_dirs[0]
    old_to_bin, bin_to_olds = _load_consolidation_map(repo_root)
    for path in changed:
        if fnmatch.fnmatchcase(path, "tests/*.rs"):
            parts = path.split("/")
            if len(parts) == 2:
                direct.add(_strip_ext(parts[1]))
            elif len(parts) == 3 and (tests_dir / parts[1] / "main.rs").is_file():
                direct.add(parts[1])
            else:
                tokens.update(tokenise(path))
        elif path.startswith("crates/") and path.endswith(".rs"):
            parts = path.split("/")
            if len(parts) >= 4 and parts[2] == TESTS_DIR:
                crate_tests = Path(repo_root) / parts[0] / parts[1] / TESTS_DIR
                if len(parts) == 4:
                    direct.add(_strip_ext(parts[3]))
                elif len(parts) == 5 and (crate_tests / parts[3] / "main.rs").is_file():
                    direct.add(parts[3])
                else:
                    tokens.update(tokenise(path))
            else:
                tokens.update(tokenise(path))
        elif path.startswith("src/") or path.startswith("tests/") or path.startswith("crates/"):
            tokens.update(tokenise(path))
    impacted = set()
    for name in [_strip_ext(n) for n in list_test_names(repo_root)]:
        if name in direct or tokens.intersection(tokenise(name + ".rs")):
            impacted.add(name)
            continue
        for member in bin_to_olds.get(name, ()):
            if member in direct or tokens.intersection(tokenise(member + ".rs")):
                impacted.add(name)
                break
    for name in ALWAYS_RUN_PARITY_TESTS:
        for candidate_dir in test_dirs:
            if (candidate_dir / (name + ".rs")).is_file():
                impacted.add(name)
                break
            mapped_bin = old_to_bin.get(name)
            if mapped_bin and (candidate_dir / mapped_bin / "main.rs").is_file():
                impacted.add(mapped_bin)
                break
    return sorted(impacted)


def run_git(*args):
    return subprocess.run(
        ["git"] + list(args), check=False, capture_output=True, text=True)


def run_git_raw(*args):
    """Run git and return raw bytes (no text decoding, no newline translation)."""
    return subprocess.run(["git"] + list(args), check=False, capture_output=True)


def parse_path_listing(raw):
    """Parse NUL-separated git name-only output (bytes) into (paths, defect).

    Paths are unquoted (core.quotePath=false) so the stem validation sees the real name (#8077 O1).
    A decode error, an empty path, or any path holding a control character (LF, CR, NUL and the rest) is a defect.
    """
    if not raw:
        return [], None
    if not raw.endswith(b"\0"):
        return [], "listing is not NUL-terminated"
    paths = []
    for chunk in raw[:-1].split(b"\0"):
        try:
            path = chunk.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            return [], "path is not valid UTF-8 (%s)" % exc.reason
        if not path:
            return [], "empty path in listing"
        if any(_is_control(char) for char in path):
            return [], "path with a control character: %r" % path
        paths.append(path)
    return paths, None


def _is_control(char):
    code = ord(char)
    return code < CONTROL_LOW or CONTROL_DEL <= code <= CONTROL_C1_HIGH


def parse_gate_stems(stdout):
    """Strictly parse the gate's `run: cargo test --test <stem>` lines.

    Returns (stems, defect). The stem is the LAST token of a line carrying
    the marker (nothing may sit between marker and stem) and must fullmatch TEST_STEM_PATTERN. Lines split on
    a line feed only (never on a carriage return, vertical tab or any other separator str.splitlines honours),
    and a line claiming a stem while carrying any control character is a defect, so nothing is truncated,
    normalised or dropped: any malformed claim is a defect (fail closed).
    """
    stems = []
    for line in stdout.split("\n"):
        if OWNED_RUN_MARKER not in line:
            continue
        bad = [c for c in line if _is_control(c)]
        if bad:
            return [], "control character %r in gate output line %r" % (bad[0], line)
        # Everything after the marker is the stem: a space inside it is a defect.
        stem = line.split(OWNED_RUN_MARKER, 1)[1].strip(" ")
        if not TEST_STEM_PATTERN.fullmatch(stem):
            return [], "invalid stem %r in gate output line %r" % (stem, line)
        if stem not in stems:
            stems.append(stem)
    return stems, None


def owned_paths_gate(repo_root, changed, timeout=OWNED_TIMEOUT_SECONDS):
    """Run the manifest-owned paths gate (#8077).

    Returns (stems, defect): defect is None on exit 0/1, else the reason; any
    unexpected outcome fails closed (Discipline item 1).
    """
    gate = Path(repo_root) / OWNED_GATE_REL
    if not gate.is_file():
        return [], "script missing: %s" % OWNED_GATE_REL
    try:
        scratch = Path(repo_root) / OWNED_SCRATCH_DIR
        scratch.mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(
                "w", dir=str(scratch), suffix=".diff", delete=False, encoding="utf-8") as handle:
            handle.write("\n".join(changed) + "\n")
            diff_file = Path(handle.name)
    except OSError as err:
        return [], "cannot write diff file: %s" % err
    try:
        proc = subprocess.run(
            [sys.executable, "-I", str(gate), "--root", str(repo_root), "--diff-file", str(diff_file)],
            check=False, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as err:
        return [], "gate did not run: %s" % err
    finally:
        try:
            diff_file.unlink()
        except OSError:
            # Best-effort cleanup of the scratch diff file; the gate result is already in hand.
            pass
    if proc.returncode not in (OWNED_EXIT_OK, OWNED_EXIT_MATCH):
        err_text = proc.stderr.decode("utf-8", errors="replace")
        first = (err_text.strip().splitlines() or ["exit %d" % proc.returncode])[0]
        return [], first
    # Bytes, not text mode: universal newlines would turn a lone carriage return into a line break.
    try:
        out_text = proc.stdout.decode("utf-8")
    except UnicodeDecodeError as err:
        return [], "gate output is not valid UTF-8: %s" % err
    stems, defect = parse_gate_stems(out_text)
    if defect is None and proc.returncode == OWNED_EXIT_MATCH and not stems:
        return [], "gate exit 1 (match) but no stem line in its output"
    return stems, defect


def run_self_test():
    repo_root = Path(__file__).resolve().parents[REPO_ROOT_DEPTH]
    counts = {"pass": 0, "fail": 0}

    def check(name, expected, got):
        if expected == got:
            print(wa.log_line("  PASS  %s" % name))
            counts["pass"] += 1
        else:
            print(wa.log_line("  FAIL  %s" % name))
            print(wa.log_line("        expected: %s" % expected))
            print(wa.log_line("        got:      %s" % got))
            counts["fail"] += 1

    def yes_no(value):
        return "yes" if value else "no"

    check("Cargo.toml is foundational", "yes", yes_no(is_foundational("Cargo.toml")))
    check("src/lib.rs is foundational", "yes", yes_no(is_foundational("src/lib.rs")))
    check("src/validate.rs is foundational", "yes", yes_no(is_foundational("src/validate.rs")))
    check("src/validate/identity.rs is foundational", "yes", yes_no(is_foundational("src/validate/identity.rs")))
    check("migrations.rs is foundational", "yes", yes_no(is_foundational("crates/ai-memory-store-sqlite/src/storage/migrations.rs")))
    check("handlers/memories.rs is NOT foundational", "no", yes_no(is_foundational("src/handlers/memories.rs")))
    check("handlers/admin.rs IS foundational", "yes", yes_no(is_foundational("src/handlers/admin.rs")))
    check(
        "handlers/federation_signing_check/verify.rs IS foundational",
        "yes",
        yes_no(is_foundational("src/handlers/federation_signing_check/verify.rs")),
    )
    check("tests/foo.rs is NOT foundational", "no", yes_no(is_foundational("tests/foo.rs")))
    check("crates/ai-memory-core/lib.rs IS foundational", "yes",
          yes_no(is_foundational("crates/ai-memory-core/src/lib.rs")))
    check("crates/ai-memory-workspace-hack/Cargo.toml IS foundational", "yes",
          yes_no(is_foundational("crates/ai-memory-workspace-hack/Cargo.toml")))
    check("crates/ai-memory-ffi/build.rs IS foundational", "yes",
          yes_no(is_foundational("crates/ai-memory-ffi/build.rs")))
    check("crates/ai-memory-http/handlers/memories.rs is NOT foundational", "no",
          yes_no(is_foundational("crates/ai-memory-http/src/handlers/memories.rs")))
    check(".github/workflows/ci.yml IS foundational", "yes", yes_no(is_foundational(".github/workflows/ci.yml")))
    for rel, expected in (
        ("errors/messages.rs", "yes"),
        ("errors_other.rs", "no"),
        ("profile/tool_tables.rs", "yes"),
        ("profile_other.rs", "no"),
        ("visibility/scope_and_title.rs", "yes"),
        ("visibility_other.rs", "no"),
    ):
        check(f"{rel} foundational={expected}", expected, yes_no(is_foundational("src/" + rel)))
    check(
        "handlers/transport/auth_helpers.rs IS foundational",
        "yes",
        yes_no(is_foundational(f"{SRC_DIR}/handlers/transport/auth_helpers.rs")),
    )
    for rel, expected in (
        ("transport.rs", "yes"),
        ("transport/auth_helpers.rs", "yes"),
        ("lib.rs", "yes"),
        ("http.rs", "yes"),
        ("admin.rs", "yes"),
        ("admin/ops.rs", "yes"),
        ("identity_binding/registry.rs", "yes"),
        ("federation_receive.rs", "yes"),
        ("federation_receive/push_memories.rs", "yes"),
        ("federation_signing_check.rs", "yes"),
        ("federation_signing_check/verify.rs", "yes"),
        ("memories.rs", "no"),
    ):
        check(
            f"ai-memory-http {rel} foundational={expected}",
            expected,
            yes_no(is_foundational(f"crates/ai-memory-http/{SRC_DIR}/{rel}")),
        )

    check("tokenise(memories_query) -> split + denoised", "handlers memories query",
          " ".join(tokenise("src/handlers/memories_query.rs")))
    check("tokenise(admin) -> denoised", "admin handlers",
          " ".join(tokenise("src/handlers/admin.rs")))

    if (repo_root / TESTS_DIR).is_dir():
        out = compute_impact(repo_root, ["src/handlers/admin.rs"])
        old_to_bin, bin_to_olds = _load_consolidation_map(repo_root)
        if old_to_bin:
            admin_bins = {b for b, ms in bin_to_olds.items() if any("admin_" in m for m in ms)}
            route_bin = old_to_bin.get("route_count_invariant", "route_count_invariant")
            check("compute_impact(handlers/admin.rs) includes admin_*", "yes",
                  "yes" if admin_bins.intersection(out) else "no - got: %s" % " ".join(out))
            check("compute_impact always includes route_count_invariant", "yes",
                  yes_no(route_bin in out))
        else:
            check("compute_impact(handlers/admin.rs) includes admin_*", "yes",
                  "yes" if any("admin_" in n for n in out) else "no - got: %s" % " ".join(out))
            check("compute_impact always includes route_count_invariant", "yes",
                  yes_no("route_count_invariant" in out))

    check("parse_gate_stems accepts a plain stem", "qual_a",
          " ".join(parse_gate_stems("p  m  run: cargo test --test qual_a\n")[0]))
    check("parse_gate_stems rejects a glob stem", "yes",
          yes_no(parse_gate_stems("p  m  run: cargo test --test qual_a*b\n")[1]))
    check("parse_gate_stems rejects a spaced stem", "yes",
          yes_no(parse_gate_stems("p  m  run: cargo test --test qual_x y\n")[1]))
    check("parse_gate_stems rejects a flag stem", "yes",
          yes_no(parse_gate_stems("p  m  run: cargo test --test --help\n")[1]))
    check("parse_gate_stems rejects a carriage return", "yes",
          yes_no(parse_gate_stems("p  m  run: cargo test --test qual_a\r\n")[1]))
    check("parse_gate_stems rejects an embedded vertical tab", "yes",
          yes_no(parse_gate_stems("p  m  run: cargo test --test qual_a\x0bqual_b\n")[1]))

    print(wa.log_line("[self-test] %d passed / %d failed" % (counts["pass"], counts["fail"])))
    return EXIT_OK if counts["fail"] == 0 else EXIT_FAIL


def build_parser():
    parser = argparse.ArgumentParser(
        prog="test_impact.py",
        usage="test_impact.py <base-sha> [head-sha] [foundational-base-sha] | --self-test")
    parser.add_argument(SELF_TEST_FLAG, action="store_true", dest="self_test")
    parser.add_argument("base_sha", nargs="?", default="")
    parser.add_argument("head_sha", nargs="?", default="")
    parser.add_argument("foundational_base_sha", nargs="?", default="")
    return parser


def main(argv):
    args = build_parser().parse_args(argv)
    if args.self_test:
        return run_self_test()
    base = args.base_sha
    head = args.head_sha or DEFAULT_HEAD
    foundational_base = args.foundational_base_sha or base

    if not base:
        note("no base SHA supplied - running FULL suite")
        emit_all("no-base-sha")
        return EXIT_OK
    if run_git("rev-parse", base).returncode != 0:
        note("base SHA %s not in repo - running FULL suite" % base)
        emit_all("base-unreachable")
        return EXIT_OK

    # #1611 - a git FAILURE must fall back to the FULL suite, not masquerade
    # as an empty diff. Both paths of renames are shown (--no-renames) so a
    # security file moved into docs cannot hide behind the docs-only rule.
    diff = run_git_raw(*LIST_ARGS, base, head)
    if diff.returncode != 0:
        note("git diff %s..%s FAILED - running FULL suite" % (base, head))
        emit_all("git-diff-failed")
        return EXIT_OK
    changed, defect = parse_path_listing(diff.stdout)
    if defect is not None:
        note("changed-path listing defect - running FULL suite: %s" % defect)
        emit_all(LISTING_DEFECT_PREFIX + defect)
        return EXIT_OK
    foundational_paths = list(changed)
    if foundational_base != base:
        pr_diff = run_git_raw(*LIST_ARGS, foundational_base, head)
        if pr_diff.returncode != 0:
            note("foundational diff failed - running FULL suite")
            emit_all("foundational-diff-failed")
            return EXIT_OK
        # Retain incremental paths too: reverting a security change still
        # needs full validation even if it vanishes from the net PR diff.
        pr_paths, defect = parse_path_listing(pr_diff.stdout)
        if defect is not None:
            note("foundational changed-path listing defect - running FULL suite: %s" % defect)
            emit_all(LISTING_DEFECT_PREFIX + defect)
            return EXIT_OK
        foundational_paths = foundational_paths + pr_paths
    if not changed:
        note("no diff vs base - treating as docs-only no-op")
        emit(KEY_IMPACT, VALUE_SKIP)
        emit(KEY_COUNT, COUNT_NONE)
        emit(KEY_TOTAL, COUNT_NONE)
        emit(KEY_REASON, "empty-diff")
        return EXIT_OK

    if all(any(fnmatch.fnmatchcase(p, pat) for pat in DOCS_ONLY_PATTERNS) for p in changed):
        emit(KEY_IMPACT, VALUE_SKIP)
        emit(KEY_COUNT, COUNT_NONE)
        emit(KEY_TOTAL, COUNT_NONE)
        emit(KEY_REASON, "docs-only")
        return EXIT_OK

    for path in foundational_paths:
        if is_foundational(path):
            note("foundational change detected (%s) - running FULL suite" % path)
            emit_all("foundational:%s" % path)
            return EXIT_OK

    top = run_git("rev-parse", "--show-toplevel")
    repo_root = top.stdout.strip() if top.returncode == 0 else "."
    impacted = compute_impact(repo_root, changed)
    total = len(list_test_names(repo_root))

    if not impacted:
        note("empty impact set for non-foundational diff - falling back to FULL suite")
        emit_all("empty-impact-fallback", total=str(total))
        return EXIT_OK

    bad_stems = [n for n in impacted if not TEST_STEM_PATTERN.fullmatch(n)]
    if bad_stems:
        note("invalid test stem %r - running FULL suite" % bad_stems[0])
        emit_all(STEM_DEFECT_PREFIX + "invalid stem %r under tests/" % bad_stems[0], total=str(total))
        return EXIT_OK
    owned, defect = owned_paths_gate(repo_root, changed)
    if defect is not None:
        note("manifest-owned-paths gate defect - running FULL suite: %s" % defect)
        emit_all(OWNED_DEFECT_PREFIX + defect, total=str(total))
        return EXIT_OK
    added = [stem for stem in owned if stem not in impacted]
    impacted = sorted(impacted + added)

    count = len(impacted)
    reduction = int((total - count) * PERCENT / max(total, 1))
    emit(KEY_IMPACT, " ".join(impacted))
    emit(KEY_COUNT, str(count))
    emit(KEY_TOTAL, str(total))
    reason = "impact-selected:%d/%d (%d%%-skip)" % (count, total, reduction)
    if added:
        reason += "; +%d manifest-owned" % len(added)
    emit(KEY_REASON, reason)
    note("test-impact: %d/%d integration binaries (%d%% skip)" % (count, total, reduction))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

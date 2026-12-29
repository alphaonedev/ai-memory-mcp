"""Map a git diff to CI job keys, crates and ordered test targets (#8240).

Usage:
    python3 -I scripts/ci/impact/select.py --db <file> --base <sha> --head <sha> \
        [--repo .] [--advice <json>] [--event pull_request] [--base-ref <name>] \
        [--enforce <CI_IMPACT_ENFORCE>] --out <json> [--github-output <file>]

The GitHub output carries one `<job key>=true|false` line per known job. A key
is `false` only when `--enforce` is the literal `true` and the selection left
that job out; otherwise (and for any full-matrix selection) it is `true`.

Per changed path the first matching rule (lowest priority number) wins and
the selections are unioned. `ALL`, an unclassified path, an empty diff, an
unreadable diff or index, a non-pull_request event and a release-branch base
all select the full matrix. The optional advice file can only ADD known job
keys; an unknown key is rejected with exit status 2 and nothing is written.
"""
import argparse
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set

# >>> sibling-load 9399 (canonical text; scripts/ci/sibling_load.py; test_sibling_load_9399 pins every copy)
class SiblingLoadError(ImportError):
    """A refused sibling load; ``reason`` is one of the fixed words the refusal line prints."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _sibling_path(filename):
    import os
    return os.path.join(os.path.dirname(os.path.realpath(__file__)), filename)


def _load_sibling(filename, module_name):
    import os
    import stat
    import sys
    import types
    here = os.path.dirname(os.path.realpath(__file__))
    try:
        here_st = os.stat(here)
    except OSError:
        raise SiblingLoadError("unreadable") from None
    here_id = (here_st.st_dev, here_st.st_ino)
    path = os.path.realpath(os.path.join(here, filename))
    if os.path.commonpath([here, path]) != here:
        raise SiblingLoadError("symlink leaves the script folder")
    loaded = sys.modules.get(module_name)
    if loaded is not None:
        if os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
            return loaded
        raise SiblingLoadError("module name taken")
    # The script folder opened must have the device and inode the stat above recorded, so a swap of that folder or of
    # any folder above it (for a symlink or by a rename) is refused; each component below it is opened relative to the
    # descriptor before it and never through a symlink; the type check, the read and the compile use one descriptor.
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow
    parts = os.path.relpath(path, here).split(os.sep)
    dir_fd = None
    file_fd = None
    try:
        try:
            dir_fd = os.open(here, dir_flags)
            opened = os.fstat(dir_fd)
            if (opened.st_dev, opened.st_ino) != here_id:
                raise SiblingLoadError("unreadable")
            for part in parts[:-1]:
                child_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = child_fd
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dir_fd)
        except FileNotFoundError:
            raise SiblingLoadError("absent") from None
        except OSError:
            raise SiblingLoadError("unreadable") from None
        try:
            if not stat.S_ISREG(os.fstat(file_fd).st_mode):
                raise SiblingLoadError("not a regular file")
            with os.fdopen(file_fd, "rb", closefd=False) as handle:
                source = handle.read()
        except OSError:
            raise SiblingLoadError("unreadable") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if dir_fd is not None:
            os.close(dir_fd)
    if not source:
        raise SiblingLoadError("empty")
    module = types.ModuleType(module_name)
    module.__file__ = path
    saved_path = list(sys.path)
    sys.modules[module_name] = module
    try:
        exec(compile(source, path, "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    finally:
        sys.path[:] = saved_path
    return module


def _sibling_refusal(prog, filename, exc):
    import sys
    why = exc.reason if isinstance(exc, SiblingLoadError) else type(exc).__name__
    if not why.replace(" ", "_").isidentifier():
        why = "BaseException"
    # The path comes from the checkout, so a control character in a folder name must not start a second output line
    # (a runner reads workflow commands at a line start): every non-printable character is written as its escape.
    shown = "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in _sibling_path(filename))
    print("%s: refused: sibling module %s at %s cannot be loaded (%s)" % (prog, filename, shown, why),
          file=sys.stderr, flush=True)
# <<< sibling-load 9399


SIBLING_PROG = "select"
SIBLING_EXIT_LOAD_REFUSED = 3

try:
    common = _load_sibling("common.py", "impact.common")
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "common.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

GIT_TIMEOUT_S = 120
UNKNOWN_DURATION_S = float("inf")
RESULT_FAILED = "failed"


class AdviceError(ValueError):
    """The advice document is malformed or names an unknown job key."""


def load_path_rules(con: sqlite3.Connection) -> List[dict]:
    """Return rules ordered by priority: [{priority, glob, jobs}]."""
    rules: Dict[int, dict] = {}
    for priority, glob, job in con.execute(
            "select priority, glob, job_key from path_rules order by priority, rowid"):
        rule = rules.setdefault(priority, {"priority": priority, "glob": glob, "jobs": []})
        rule["jobs"].append(job)
    return [rules[p] for p in sorted(rules)]


def owning_crate(path: str, crates: Dict[str, str]) -> Optional[str]:
    """Return the crate whose src_root is the longest prefix of `path`."""
    best, best_len = None, -1
    for name, root in crates.items():
        if root == ".":
            # A root package never owns an unindexed path under `crates/`.
            hit, length = not path.startswith("crates/"), 0
        else:
            hit, length = path == root or path.startswith(root + "/"), len(root)
        if hit and length > best_len:
            best, best_len = name, length
    return best


def _normalise_edge(edge: tuple) -> tuple:
    """Return `(crate, dep, kind)` for either a v1 2-tuple or v2 3-tuple edge."""
    if len(edge) == 2:
        return edge[0], edge[1], common.DEP_KIND_NORMAL
    return edge[0], edge[1], edge[2] or common.DEP_KIND_NORMAL


def load_crate_edges(con: sqlite3.Connection) -> List[tuple]:
    """Read `(crate, dep, kind)` edges from either a v1 or v2 impact index."""
    if common.has_dep_kind_column(con):
        return list(con.execute("select crate, dep, kind from crate_deps"))
    return [(c, d, common.DEP_KIND_NORMAL) for c, d in con.execute("select crate, dep from crate_deps")]


def reverse_closure(seed: Set[str], edges: List[tuple],
                    kinds: Optional[Set[str]] = None,
                    ignored: Optional[Set[str]] = None) -> Set[str]:
    """Return `seed` plus every crate that depends on it, transitively.

    Edges whose dependency is in `ignored` (by default `ai-memory-workspace-hack`)
    are skipped so a hakari workspace-hack crate cannot spuriously poison
    unrelated crate closures. Both v1 `(crate, dep)` and v2 `(crate, dep, kind)`
    tuples are accepted.
    """
    skip = common.IGNORED_CLOSURE_CRATES if ignored is None else ignored
    dependants: Dict[str, Set[str]] = {}
    for raw in edges:
        crate, dep, kind = _normalise_edge(raw)
        if kinds is not None and kind not in kinds:
            continue
        if dep in skip or crate in skip:
            continue
        dependants.setdefault(dep, set()).add(crate)
    closure = set(seed)
    frontier = list(seed)
    while frontier:
        for parent in dependants.get(frontier.pop(), ()):
            if parent not in closure:
                closure.add(parent)
                frontier.append(parent)
    return closure


def prod_and_test_closures(seed: Set[str], edges: List[tuple],
                           ignored: Optional[Set[str]] = None) -> tuple:
    """Return `(prod_closure, test_closure)` for `seed`.

    `prod_closure` walks `normal` and `build` edges transitively.
    `test_closure` adds direct `dev` dependents of `prod_closure` without
    cascading recursively through unrelated dev-dependencies.
    """
    skip = common.IGNORED_CLOSURE_CRATES if ignored is None else ignored
    prod = reverse_closure(seed, edges, kinds=set(common.PROD_DEP_KINDS), ignored=skip)
    test = set(prod)
    for raw in edges:
        crate, dep, kind = _normalise_edge(raw)
        if kind != common.DEP_KIND_DEV:
            continue
        if dep in skip or crate in skip:
            continue
        if dep in prod:
            test.add(crate)
    return prod, test


def format_cargo_pkg_args(crates: List[str], full_workspace: bool) -> str:
    """Render additive `cargo_pkg_args` (`--workspace` or `-p <a> -p <b>`)."""
    if full_workspace or not crates:
        return "--workspace"
    validated = [common.validate_crate_name(name, "crate name") for name in sorted(crates)]
    return " ".join("-p %s" % name for name in validated)


def format_nextest_filter(crates: List[str], full_workspace: bool) -> str:
    """Render additive `nextest_filter` (`''` for full workspace, else `package(...)`)."""
    if full_workspace or not crates:
        return ""
    validated = [common.validate_crate_name(name, "crate name") for name in sorted(crates)]
    return " | ".join("package(%s)" % name for name in validated)


def validate_advice(advice: Optional[list], known: Set[str]) -> List[dict]:
    """Return normalised advice entries or raise AdviceError."""
    if advice is None:
        return []
    if not isinstance(advice, list):
        raise AdviceError("advice must be a JSON list")
    entries = []
    for item in advice:
        if not isinstance(item, dict) or "job_key" not in item or "reason" not in item:
            raise AdviceError("each advice entry needs job_key and reason")
        if item["job_key"] not in known:
            raise AdviceError("unknown job key in advice: %r" % (item["job_key"],))
        entries.append({"job_key": item["job_key"], "reason": str(item["reason"])})
    return entries


def order_tests(con: sqlite3.Connection, crates: Set[str]) -> List[str]:
    """Return test target names for `crates` ordered by history.

    Last result failed first, then flaky count descending, then duration
    ascending (unknown durations last), then name.
    """
    history = {t: (r, f, d) for t, d, r, f in con.execute(
        "select target, duration_s, last_result, flaky_count from history")}
    names = {n for n, c in con.execute(
        "select name, crate from test_targets where kind = 'test'") if c in crates}

    def key(name: str):
        result, flaky, duration = history.get(name, (None, 0, None))
        return (0 if result == RESULT_FAILED else 1, -(flaky or 0),
                UNKNOWN_DURATION_S if duration is None else duration, name)

    return sorted(names, key=key)


def compute_selection(db: Path, changed: List[str], force_all: Optional[str] = None,
                      advice: Optional[list] = None) -> dict:
    """Compute the selection for `changed` paths against the index at `db`."""
    con = common.open_existing_db(Path(db))
    try:
        return _select(con, changed, force_all, advice)
    finally:
        con.close()


def _select(con: sqlite3.Connection, changed: List[str], force_all: Optional[str],
            advice: Optional[list]) -> dict:
    settings = common.load_settings(con)
    known = set(settings["known_jobs"])
    entries = validate_advice(advice, known)
    rules = load_path_rules(con)
    include_files = set(settings.get(common.INCLUDE_FILES_KEY) or [])
    raw_owners = settings.get(common.INCLUDE_OWNERS_KEY)
    include_owners = raw_owners if isinstance(raw_owners, dict) else None
    # A missing key means an index from before the scan existed: fail closed.
    include_unresolved = bool(settings.get(common.INCLUDE_UNRESOLVED_KEY, True))
    crates = dict(con.execute("select name, src_root from crates"))
    for crate_name in crates:
        common.validate_crate_name(crate_name, "index crate name")
    edges = load_crate_edges(con)
    jobs: Set[str] = set(settings["always_on"])
    reasons: Dict[str, str] = {}
    seeds: Set[str] = set()
    rust_unowned = False
    full = False
    cell_hit = False
    for path in changed:
        rule = next((r for r in rules if common.match_glob(r["glob"], path)), None)
        is_included = path in include_files
        if (rule is not None and include_unresolved and rule["jobs"] == [common.DOCS_KEY]
                and path.endswith(".md")):
            # An include the scan could not resolve might read this file.
            reasons[path] = common.REASON_INCLUDE_UNRESOLVED
            full = True
            continue
        if rule is None and not is_included:
            reasons[path] = common.REASON_UNCLASSIFIED
            full = True
            continue
        if rule is not None and common.ALL_KEY in rule["jobs"]:
            reasons[path] = rule["glob"]
            full = True
            continue
        if is_included:
            # Compiled in by include_str!/include_bytes!: union Rust and owner seeds
            # without ever overriding a higher-priority ALL rule (S3).
            reasons[path] = (common.REASON_INCLUDE if rule is None
                             else "%s+%s" % (rule["glob"], common.REASON_INCLUDE))
            jobs.add(common.RUST_KEY)
            if include_owners is None:
                rust_unowned = True
            else:
                owners = include_owners.get(path)
                if not isinstance(owners, list) or not owners:
                    rust_unowned = True
                else:
                    for inc_owner in owners:
                        if not isinstance(inc_owner, str) or inc_owner not in crates:
                            rust_unowned = True
                        else:
                            common.validate_crate_name(inc_owner, "include owner crate")
                            seeds.add(inc_owner)
        else:
            reasons[path] = rule["glob"]
        if rule is not None:
            jobs.update(rule["jobs"])
            if common.RUST_KEY in rule["jobs"]:
                owner = owning_crate(path, crates)
                if owner is None:
                    rust_unowned = True
                else:
                    seeds.add(owner)
        if any(common.match_glob(g, path) for g in settings["cell_globs"]):
            cell_hit = True
    if not changed:
        reasons[common.REASON_KEY] = common.FAIL_CLOSED_EMPTY
        full = True
    if force_all:
        reasons[common.REASON_KEY] = force_all
        full = True
    if seeds & common.IGNORED_CLOSURE_CRATES:
        # Edges touching workspace-hack are excluded from reverse closures; force ALL.
        full = True
    if rust_unowned:
        prod_closure = set(crates)
        test_closure = set(crates)
    else:
        prod_closure, test_closure = prod_and_test_closures(seeds, edges)
    if test_closure & set(settings["cell_crates"]) or cell_hit:
        jobs.add(common.CELLS_KEY)
    for entry in entries:
        jobs.add(entry["job_key"])
    if full:
        jobs = set(known)
        prod_closure = set(crates)
        test_closure = set(crates)
    full_workspace = full or rust_unowned
    selected_crates = sorted(test_closure)
    return {"all": full, "jobs": sorted(jobs), "crates": selected_crates,
            "prod_crates": sorted(prod_closure),
            "cargo_pkg_args": format_cargo_pkg_args(selected_crates, full_workspace),
            "nextest_filter": format_nextest_filter(selected_crates, full_workspace),
            "tests": order_tests(con, test_closure), "reasons": reasons,
            "advice": entries}


def git_changed_paths(repo: Path, base: str, head: str) -> List[str]:
    """Return changed paths between base and head (renames list both sides)."""
    res = subprocess.run(
        ["git", "diff", "--name-only", "-z", "--no-renames", base, head],
        cwd=str(repo), capture_output=True, timeout=GIT_TIMEOUT_S)
    if res.returncode != 0:
        raise RuntimeError("git diff failed: %s"
                           % res.stderr.decode("utf-8", "replace").strip()[-300:])
    return [item.decode("utf-8", "surrogateescape")
            for item in res.stdout.split(common.NUL.encode()) if item]


def force_reason(event: str, base_ref: str, rules: dict) -> Optional[str]:
    """Return why this run must be the full matrix, or None."""
    if event != common.EVENT_PULL_REQUEST:
        return "event:%s" % event
    if base_ref:
        if base_ref in rules["force_all_base_names"]:
            return "base-ref:%s" % base_ref
        if any(base_ref.startswith(p) for p in rules["force_all_base_prefixes"]):
            return "base-ref:%s" % base_ref
    return None


def fail_closed(rules: dict, reason: str) -> dict:
    """The full-matrix result used when the diff or the index is unusable."""
    return {"all": True, "jobs": sorted(rules["known_jobs"]), "crates": [],
            "prod_crates": [], "cargo_pkg_args": "--workspace",
            "nextest_filter": "",
            "tests": [], "reasons": {common.REASON_KEY: reason}, "advice": []}


def domain_outputs(result: dict, known_jobs: List[str], enforce: str) -> Dict[str, str]:
    """Return {domain: 'true'|'false'} for the step outputs.

    Every gated job reads its own domain and may be skipped ONLY on an explicit
    'false'. While enforcement is off (anything but the literal 'true') every
    domain is 'true'; a full-matrix selection is 'true' for every domain.
    """
    enforced = enforce == common.ENFORCE_VALUE
    selected = set(result["jobs"])
    return {job: "true" if (not enforced or result["all"] or job in selected) else "false"
            for job in sorted(known_jobs)}


def write_outputs(result: dict, out: Optional[Path], github_output: Optional[Path],
                  known_jobs: Optional[List[str]] = None, enforce: str = "") -> None:
    """Write the JSON result and the GitHub step-output lines."""
    if out is not None:
        Path(out).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if github_output is not None:
        lines = ["jobs=%s" % ",".join(result["jobs"]),
                 "all=%s" % ("true" if result["all"] else "false"),
                 "crates=%s" % ",".join(result["crates"])]
        domains = domain_outputs(result, known_jobs or result["jobs"], enforce)
        extras = dict(domains)
        if "cargo_pkg_args" in result:
            extras["cargo_pkg_args"] = result["cargo_pkg_args"]
        if "nextest_filter" in result:
            extras["nextest_filter"] = result["nextest_filter"]
        lines += ["%s=%s" % (key, extras[key]) for key in sorted(extras)]
        with open(str(github_output), "a") as handle:
            handle.write("\n".join(common.single_line(line) for line in lines) + "\n")


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--advice", help="JSON list of {job_key, reason}; additive only")
    parser.add_argument("--event", default=common.EVENT_PULL_REQUEST)
    parser.add_argument("--base-ref", default="")
    parser.add_argument("--out", help="write the selection JSON here")
    parser.add_argument("--github-output", help="append jobs=, all=, crates= lines here")
    parser.add_argument("--rules", help="alternative rules.json (fail-closed fallback)")
    parser.add_argument("--enforce", default="",
                        help="the CI_IMPACT_ENFORCE value; only 'true' lets a domain say false")
    args = parser.parse_args(argv)
    rules = common.load_rules(Path(args.rules) if args.rules else None)
    advice = None
    if args.advice:
        try:
            advice = json.loads(Path(args.advice).read_text())
            validate_advice(advice, set(rules["known_jobs"]))
        except (AdviceError, ValueError, OSError) as exc:
            common.log("impact: advice rejected: %s" % exc)
            return common.EXIT_USAGE
    forced = force_reason(args.event, args.base_ref, rules)
    try:
        changed = git_changed_paths(Path(args.repo), args.base, args.head)
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        common.log("impact: %s; selecting the full matrix" % exc)
        write_outputs(fail_closed(rules, common.FAIL_CLOSED_DIFF),
                      Path(args.out) if args.out else None,
                      Path(args.github_output) if args.github_output else None,
                      rules["known_jobs"], args.enforce)
        return common.EXIT_OK
    try:
        result = compute_selection(Path(args.db), changed, forced, advice)
    except (FileNotFoundError, ValueError, sqlite3.Error) as exc:
        common.log("impact: index unusable (%s); selecting the full matrix" % exc)
        result = fail_closed(rules, common.FAIL_CLOSED_INDEX)
    write_outputs(result, Path(args.out) if args.out else None,
                  Path(args.github_output) if args.github_output else None,
                  rules["known_jobs"], args.enforce)
    print("impact selection: all=%s jobs=%s crates=%s"
          % (result["all"], ",".join(result["jobs"]), ",".join(result["crates"])))
    return common.EXIT_OK


if __name__ == "__main__":
    sys.exit(main())

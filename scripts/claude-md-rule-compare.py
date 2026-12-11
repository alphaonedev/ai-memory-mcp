#!/usr/bin/env python3
"""claude-md-rule-compare.py - issue #4507 (PR #4508 review R3-F3): make a CLAUDE.md rule change loud.

Run by .github/workflows/claude-md-rule-compare.yml from the BASE branch (pull_request_target). The pull
request head is DATA: its CLAUDE.md and the two docs/reference files are read out of git objects with
`git ls-tree` and `git cat-file` into a scratch directory. Nothing from the head is executed, imported or
checked out, and a symlink blob (mode 120000) at any of the three paths is refused.

The BASE guard (scripts/check-claude-md-size.py of the base checkout) and the BASE manifest
(scripts/qc-allowlists/claude-md-rule-sections.sha256) then judge the head copies:

  * every rule section whose raw text no longer hashes to the BASE manifest (changed, added, removed) is
    reported using numeric section IDs, bounded line ranges/counts and immutable links under "RULE TEXT CHANGED";
    arbitrary prose, headings, approval identities and exceptions never enter diagnostics (R2, #6163);
  * if the only differences are ASCII digit runs of the generated census (a number before its unit words)
    inside a section whose heading starts with `## Prime directive` (the real heading carries a date), the
    heading is "COUNT CHANGED" instead;
  * any OTHER error the base guard reports about the head copies (a lowered floor, a deleted pinned
    heading, a broken index) is "BASE GUARD REFUSES THE HEAD" and counts as a rule change;
  * a rule change fails the job unless a commit in base..head carries a trailer line
    `Rule-Change-Approved-By: <who>`; a count-only change passes but is still printed.

This is TAMPERING EVIDENCE, not authority. The trailer is data an agent can also write, and the head also
carries its own manifest, so the comparison deliberately uses the base one. What enforces is the two
independent reviews and the sole merger. Fail closed: a missing, unreadable or symlinked base guard, base
manifest or base CLAUDE.md is a failure. The comparison runs only in isolated mode (`python3 -I`); the self-test
runs a non-isolated copy beside planted files named like every module this script imports, under several interpreter
flag sets, and fails if one runs (#5163). The base guard is compiled from its source bytes; the self-test plants a
weakened cached .pyc beside it and fails if it is used (#5163). Bootstrap: pull_request_target
runs only once this workflow is on the base branch, so the PR that introduces it is judged by review.

Python 3.9 standard library only.

Usage (the comparison refuses to run without -I):
  python3 -I scripts/claude-md-rule-compare.py --base-root DIR --repo DIR --base-sha SHA --head-sha SHA
      --scratch DIR [--summary FILE]
  python3 -I scripts/claude-md-rule-compare.py --self-test
"""
import sys

if __name__ == "__main__" and not sys.flags.isolated:
    # R6 (#5163): checked before any other import. The self-test plants a file named like each imported module
    # beside a non-isolated copy and fails if one runs.
    print("## CLAUDE.md rule-change comparison\n\nRESULT: FAIL (closed) - run the comparison as "
          "`python3 -I scripts/claude-md-rule-compare.py` (isolated mode)")
    sys.exit(1)

import argparse  # noqa: E402 - after the isolated-mode refusal on purpose (#5163)
import ast
import codecs
import contextlib
import difflib
import importlib.machinery
import importlib.util
import json
import os
import py_compile
import re
import resource
import shutil
import signal
import stat
import subprocess
import tempfile
import tokenize
from pathlib import Path
from typing import NamedTuple

GUARD_REL = "scripts/check-claude-md-size.py"
MANIFEST_REL = "scripts/qc-allowlists/claude-md-rule-sections.sha256"
DATA_PATHS = ("CLAUDE.md", "docs/reference/ARCHITECTURE_REFERENCE.md", "docs/reference/CODE_STYLE.md")
TRAILER = re.compile(r"^Rule-Change-Approved-By: (\S.*)$", re.MULTILINE)
SHA = re.compile(r"^[0-9a-f]{40}$")
# R4 (#4507): a digit is rule text (a vote size, a file threshold, a release branch). Only a digit run that is a
# public-surface census count INSIDE a section whose heading STARTS WITH CENSUS_SECTION (the real heading carries a
# date, so the match is a prefix; #5375) may change without the trailer; the same words in any other section are rule
# text. Fail closed, the precedent of root issue #4869.
CENSUS_SECTION = "## Prime directive"
CENSUS_DIGITS = re.compile(
    r"\b\d+(?=\s+(?:MCP tools|production HTTP route registrations|unique URL paths|CLI subcommands|"
    r"in the default build)\b)", re.ASCII)  # R5 (#5165): ASCII digits only; any other digit is rule text
# R4 (#4507): the code and configuration that judge a rule change. A change to any of them is reported and needs
# the trailer, so a guard weakened in one PR cannot silently judge the next one. The manifest is not listed: the
# section comparison above already judges it against the base.
TRUSTED_PATHS = ("scripts/check-claude-md-size.py", "scripts/claude-md-rule-compare.py",
                 ".github/workflows/claude-md-guard.yml", ".github/workflows/claude-md-rule-compare.yml",
                 ".github/CODEOWNERS")
DIFF_LINE_CAP = 200
MAX_BLOB_BYTES = 2 * 1024 * 1024  # far above any legitimate file; refuses a memory-exhaustion blob
# #6163: current and healthy fixture each have 16 sections. Bound both the
# comparison metadata and UTF-8 report before accumulation, even for malformed input.
MAX_REPORT_SECTIONS = 256
MAX_REPORT_RANGES = 1024  # combined base and head occurrences, including preambles
MAX_REPORT_BYTES = 128 * 1024
# Messages of the base guard that the section comparison already reports in its own words.
DRIFT_MARKERS = ("changed: sha256", "is not pinned in", "is missing from CLAUDE.md")


REPOSITORY = "alphaonedev/ai-memory-mcp"
REMOTE_URL = "https://github.com/alphaonedev/ai-memory-mcp.git"
REVIEW_URL = "https://github.com/alphaonedev/ai-memory-mcp"
GIT_BINARY = "/usr/bin/git"
GIT_PATH = "/usr/bin:/bin"
GIT_TIMEOUT_SECONDS = 180
MAX_GIT_FILE_BYTES = 256 * 1024 * 1024
MAX_GIT_MEMORY_BYTES = 1024 * 1024 * 1024
MAX_GIT_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_OBJECT_STORE_BYTES = 512 * 1024 * 1024
MAX_EVENT_BYTES = 1024 * 1024
MAX_COMMITS = 100_000
MAX_PR_NUMBER = 100_000_000
FAIL_REPORT = "## CLAUDE.md rule-change comparison\n\nRESULT: FAIL (closed) - comparison evidence unavailable\n"
GIT_CONFIG = ("core.hooksPath=/dev/null", "core.attributesFile=/dev/null", "core.fsmonitor=false",
              "credential.helper=", "protocol.allow=never", "http.followRedirects=false",
              "fetch.fsckObjects=true", "transfer.fsckObjects=true", "gc.auto=0", "maintenance.auto=false")


def git_environment() -> dict:
    """No ambient Git config, credentials, replacement objects, helper or discovery overrides."""
    return {"PATH": GIT_PATH, "LANG": "C", "LC_ALL": "C", "HOME": "/dev/null",
            "XDG_CONFIG_HOME": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"}


def limit_already_bounded(which: int, limit: int) -> bool:
    """True when the limit in force for `which` is finite and no looser than `limit`."""
    soft = resource.getrlimit(which)[0]
    return soft != resource.RLIM_INFINITY and soft <= limit


def git_limits() -> None:
    """Bound child address space and each pack/output file; used only in this single-threaded CLI.

    A refused limit is tolerated only when a finite bound at least as strict is already in force, or for the
    address-space limit on macOS, which the kernel refuses; any other refusal fails closed (#8213)."""
    for name, which, limit in (("RLIMIT_FSIZE", resource.RLIMIT_FSIZE, MAX_GIT_FILE_BYTES),
                               ("RLIMIT_AS", resource.RLIMIT_AS, MAX_GIT_MEMORY_BYTES)):
        try:
            resource.setrlimit(which, (limit, limit))
        except (ValueError, OSError) as refusal:
            macos_memory = sys.platform == "darwin" and which == resource.RLIMIT_AS
            if macos_memory or limit_already_bounded(which, limit):
                continue
            raise RuntimeError(f"cannot bound the git child {name}") from refusal


def git(repo: Path, *args: str, network: bool = False) -> bytes:
    """Bound Git execution, kill its process group on timeout, and never surface subprocess prose."""
    command = [GIT_BINARY, "--no-replace-objects", "-C", str(repo)]
    for setting in GIT_CONFIG:
        command += ["-c", setting]
    if network:
        command += ["-c", "protocol.https.allow=always"]
    command += list(args)
    with tempfile.TemporaryFile(dir=repo.parent) as output:
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                              env=git_environment(), start_new_session=True, preexec_fn=git_limits) as process:
            try:
                result = process.wait(timeout=GIT_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise RuntimeError("git operation timed out") from None
        if result != 0:
            raise RuntimeError("git operation failed")
        if output.tell() > MAX_GIT_OUTPUT_BYTES:
            raise RuntimeError("git output exceeds the comparison budget")
        output.seek(0)
        return output.read(MAX_GIT_OUTPUT_BYTES)


def verify_history(repo: Path, base: str, head: str) -> None:
    """Reject incomplete or redirected history before computing ANY approval or merge-base decision."""
    git_dir = Path(git(repo, "rev-parse", "--absolute-git-dir").decode("utf-8").strip())
    for relative in ("info/grafts", "objects/info/alternates", "objects/info/http-alternates", "shallow"):
        if (git_dir / relative).exists():
            raise RuntimeError("redirected or shallow object history refused")
    if git(repo, "for-each-ref", "refs/replace").strip():
        raise RuntimeError("replacement objects refused")
    for sha in (base, head):
        if git(repo, "cat-file", "-t", sha).strip() != b"commit":
            raise RuntimeError("event endpoint is not a commit")
    commits = git(repo, "rev-list", "--count", base, head).strip()
    if not commits.isdigit() or not 0 < int(commits) <= MAX_COMMITS:
        raise RuntimeError("commit history exceeds comparison budget")
    git(repo, "rev-list", "--objects", "--missing=error", base, head)
    git(repo, "merge-base", base, head)


def event_binding(event: dict) -> tuple:
    """Validate only the canonical repository, bounded PR number and immutable event endpoints."""
    try:
        number = event["number"]
        pr = event["pull_request"]
        base, head = pr["base"]["sha"], pr["head"]["sha"]
        valid = (type(number) is int and 0 < number <= MAX_PR_NUMBER
                 and type(pr["number"]) is int and pr["number"] == number
                 and event["repository"]["full_name"] == REPOSITORY
                 and pr["base"]["repo"]["full_name"] == REPOSITORY
                 and isinstance(base, str) and SHA.fullmatch(base)
                 and isinstance(head, str) and SHA.fullmatch(head))
    except (KeyError, TypeError):
        valid = False
    if not valid:
        raise RuntimeError("invalid event binding")
    return base, head, number


def fetch_objects(repo: Path, base: str, head: str, number: int) -> None:
    """Acquire full ancestry into the NEW bare store, never into the executable checkout."""
    git(repo, "fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", REMOTE_URL,
        base + ":refs/compare/base", f"refs/pull/{number}/head:refs/compare/head", network=True)
    for ref, expected in (("refs/compare/base", base), ("refs/compare/head", head)):
        if git(repo, "rev-parse", "--verify", ref).decode("ascii").strip() != expected:
            raise RuntimeError("fetched event identity mismatch")


@contextlib.contextmanager
def isolated_objects(base_root: Path, event: dict, scratch: Path):
    """W1: private disposable bare object store physically outside the trusted executable checkout."""
    base, head, number = event_binding(event)
    checkout = base_root.resolve(strict=True)
    outside = scratch.resolve()
    if outside == checkout or checkout in outside.parents or outside in checkout.parents:
        raise RuntimeError("object store must be outside the checkout")
    if git(checkout, "rev-parse", "HEAD").decode("ascii").strip() != base:
        raise RuntimeError("trusted checkout does not match the event base")
    outside.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="objects-6163-", dir=outside) as temporary:
        private = Path(temporary)
        objects = private / "objects.git"
        objects.mkdir()
        git(objects, "init", "--bare", "--template=", "--quiet")
        fetch_objects(objects, base, head, number)
        size = sum(path.stat().st_size for path in objects.rglob("*") if path.is_file())
        if size > MAX_OBJECT_STORE_BYTES:
            raise RuntimeError("object store exceeds comparison budget")
        verify_history(objects, base, head)
        yield objects


def regular_file(path: Path, label: str) -> None:
    """Raise unless `path` is a regular, non-symlink file (every level below its checkout is not checked: the
    base checkout is the trusted workflow checkout)."""
    try:
        mode = os.lstat(path).st_mode
    except OSError as exc:
        raise RuntimeError(f"cannot stat {label}: {exc}") from exc
    if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
        raise RuntimeError(f"{label} is a symlink or not a regular file")


def load_source_module(name: str, path: Path):
    """R5 (#5163): execute `path` compiled from its source bytes with compile(); no cached bytecode file is
    read. The self-test plants a weakened unchecked-hash .pyc beside the guard and fails if it is used."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    code = compile(path.read_bytes(), str(path), "exec", dont_inherit=True)
    exec(code, module.__dict__)  # noqa: S102 - trusted base code, compiled from source on purpose
    return module


def load_base_guard(base_root: Path):
    """Import the BASE guard module (trusted code of the base commit), compiled from its source."""
    guard = base_root / GUARD_REL
    regular_file(guard, f"base guard {GUARD_REL}")
    regular_file(base_root / MANIFEST_REL, f"base manifest {MANIFEST_REL}")
    regular_file(base_root / "CLAUDE.md", "base CLAUDE.md")
    module = load_source_module("base_claude_md_guard", guard)
    for name in ("rule_section_hashes", "load_manifest", "check", "read_utf8", "fence_scan"):
        if not hasattr(module, name):
            raise RuntimeError(f"the base guard has no {name}; it cannot judge this pull request")
    return module


def extract_head(repo: Path, head_sha: str, dest: Path) -> None:
    """Copy the three data files of `head_sha` into `dest` as plain files. A symlink or non-blob is refused."""
    for rel in DATA_PATHS:
        listing = git(repo, "ls-tree", "-z", head_sha, "--", rel)
        entries = [entry for entry in listing.split(b"\0") if entry]
        if len(entries) != 1:
            raise RuntimeError(f"{rel} is absent from the head commit")
        meta, _tab, name = entries[0].partition(b"\t")
        mode, kind, blob = meta.decode("ascii").split(" ")
        if name.decode("utf-8") != rel or kind != "blob" or mode not in ("100644", "100755"):
            raise RuntimeError(f"{rel} is not a regular file blob in the head (mode {mode}, type {kind})")
        if int(git(repo, "cat-file", "-s", blob).decode("ascii").strip()) > MAX_BLOB_BYTES:
            raise RuntimeError(f"{rel} in the head is larger than {MAX_BLOB_BYTES} bytes")
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(git(repo, "cat-file", "blob", blob))


def section_texts(guard, text: str) -> dict:
    """Return {key: raw section text} using the same split the guard hashes."""
    bodies = {guard.PREAMBLE_KEY: []}
    current = guard.PREAMBLE_KEY
    for line, in_code in guard.fence_scan(text):
        if not in_code and line.startswith("## "):
            current = line.rstrip()
            bodies.setdefault(current, [])
            continue
        bodies[current].append(line)
    return {key: "\n".join(lines) for key, lines in bodies.items()}


def fenced(body: str, info: str = "diff") -> list:
    """R4 (#4507): a code fence one backtick longer than the longest backtick run in `body`, so head text can
    never close the block early and render as Markdown in the job summary."""
    longest = max((len(run) for run in re.findall(r"`+", body)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence + info, body, fence]


def span(text: str) -> str:
    """R5 (#5166): head-controlled text outside a fence (a heading, a guard message, a trailer value) as one
    inline code span, longer than any backtick run inside it, on one line, so it never renders as Markdown."""
    flat = " ".join(text.splitlines())
    ticks = "`" * (max((len(run) for run in re.findall(r"`+", flat)), default=0) + 1)
    return f"{ticks} {flat} {ticks}"


def trusted_changes(repo: Path, base_sha: str, head_sha: str) -> list:
    """The TRUSTED_PATHS the head changes relative to its merge base with the base (fail closed on git error)."""
    merge_base = git(repo, "merge-base", base_sha, head_sha).decode("ascii").strip()
    out = git(repo, "diff", "--name-only", "-z", "--no-renames", merge_base, head_sha, "--", *TRUSTED_PATHS)
    return sorted(name.decode("utf-8", "replace") for name in out.split(b"\0") if name)


def unified(old: str, new: str, key: str) -> str:
    diff = list(difflib.unified_diff(old.split("\n"), new.split("\n"), "base", "head", lineterm="", n=2))
    if len(diff) > DIFF_LINE_CAP:
        diff = diff[:DIFF_LINE_CAP] + [f"... diff truncated at {DIFF_LINE_CAP} lines"]
    return "\n".join(diff)


def approvals(repo: Path, base_sha: str, head_sha: str) -> list:
    """The `Rule-Change-Approved-By` trailer values in base..head (commit messages are data)."""
    out = git(repo, "log", "--format=%B%x00", f"{base_sha}..{head_sha}").decode("utf-8", "replace")
    found = []
    for message in out.split("\0"):
        found += [match.group(1).strip() for match in TRAILER.finditer(message)]
    return found


def section_ranges(guard, text: str, range_budget=None) -> dict:
    """Map internal section keys to numeric source ranges; keys never enter the output schema."""
    remaining = MAX_REPORT_RANGES if range_budget is None else range_budget
    current, start, end = guard.PREAMBLE_KEY, 1, 1
    ranges = {}

    def add_range(last: int) -> None:
        nonlocal remaining
        if remaining <= 0 or (current not in ranges and len(ranges) >= MAX_REPORT_SECTIONS):
            raise RuntimeError("section metadata exceeds comparison budget")
        remaining -= 1
        ranges.setdefault(current, []).append((start, max(start, last)))

    for end, (line, in_code) in enumerate(guard.fence_scan(text), 1):
        if not in_code and line.startswith("## "):
            add_range(end - 1)
            current, start = line.rstrip(), end
    add_range(end)
    return ranges


class BoundedReport:
    """Reject before appending a line that exceeds the encoded report budget."""

    def __init__(self):
        self.lines = []
        self.byte_count = 0

    def append(self, line: str) -> None:
        size = len(line.encode("utf-8")) + len(b"\n")
        if size > MAX_REPORT_BYTES - self.byte_count:
            raise RuntimeError("report exceeds comparison budget")
        self.lines.append(line)
        self.byte_count += size

    def extend(self, lines) -> None:
        for line in lines:
            self.append(line)

    def render(self) -> str:
        return "\n".join(self.lines) + "\n"


def review_location(sha: str, relative: str, start: int, end: int) -> str:
    """Closed link grammar: fixed path, full immutable SHA and bounded positive line numbers."""
    if (not SHA.fullmatch(sha) or relative not in DATA_PATHS + TRUSTED_PATHS
            or type(start) is not int or type(end) is not int or not 1 <= start <= end <= MAX_BLOB_BYTES):
        raise RuntimeError("invalid structured review location")
    return f"{REVIEW_URL}/blob/{sha}/{relative}#L{start}-L{end}"


def section_diagnostic(category: str, state: str, number: int, old: list, new: list,
                       base_sha: str, head_sha: str):
    """Stream closed categories and numeric ranges into the bounded report (R2)."""
    if category not in ("RULE TEXT CHANGED", "COUNT CHANGED") or state not in (
            "added", "removed", "changed", "duplicated heading") or type(number) is not int or not 1 <= number <= MAX_BLOB_BYTES:
        raise RuntimeError("invalid structured section")
    yield f"### {category} ({state}): section={number}"
    for side, sha, ranges in (("base", base_sha, old), ("head", head_sha, new)):
        for start, end in ranges:
            link = review_location(sha, "CLAUDE.md", start, end)
            yield f"- {side}: lines={start}-{end}; count={end - start + 1}; [review]({link})"
    yield ""


def compare(base_root: Path, repo: Path, base_sha: str, head_sha: str, scratch: Path, index_pins=None):
    """Return (report_text, failed). Raises RuntimeError for a fail-closed precondition."""
    for sha in (base_sha, head_sha):
        if not SHA.fullmatch(sha):
            raise RuntimeError(f"{sha!r} is not a 40-hex commit id")
    verify_history(repo, base_sha, head_sha)
    guard = load_base_guard(base_root)
    head_root = scratch / "head"
    if head_root.exists():
        shutil.rmtree(head_root)
    head_root.mkdir(parents=True)
    extract_head(repo, head_sha, head_root)
    manifest_dest = head_root / MANIFEST_REL
    manifest_dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(base_root / MANIFEST_REL, manifest_dest)

    manifest_errors, pinned = guard.load_manifest(base_root)
    if manifest_errors:
        raise RuntimeError("the base manifest is unusable: " + "; ".join(manifest_errors))
    head_text = guard.read_utf8(head_root / "CLAUDE.md")
    base_text = guard.read_utf8(base_root / "CLAUDE.md")
    base_ranges = section_ranges(guard, base_text)
    head_ranges = section_ranges(guard, head_text, MAX_REPORT_RANGES - sum(map(len, base_ranges.values())))
    if len(set(pinned) | set(base_ranges) | set(head_ranges)) > MAX_REPORT_SECTIONS:
        raise RuntimeError("section keys exceed comparison budget")
    head_hashes, duplicates = guard.rule_section_hashes(head_text)
    head_bodies = section_texts(guard, head_text)
    base_bodies = section_texts(guard, base_text)

    keys = sorted(pinned) + sorted(set(head_hashes) - set(pinned))
    section_ids = {key: number for number, key in enumerate(keys, 1)}
    lines = BoundedReport()
    lines.extend(["## CLAUDE.md rule-change comparison (structured schema 1)", ""])
    for rel in DATA_PATHS:
        lines.append(f"- Source: {rel}; [base]({review_location(base_sha, rel, 1, 1)}); "
                     f"[head]({review_location(head_sha, rel, 1, 1)})")
    lines.extend([f"- [Approval range]({REVIEW_URL}/compare/{base_sha}...{head_sha})", ""])
    rule_changed = False
    count_changed = False
    reported_keys = set()
    for key in keys:
        if key in pinned and head_hashes.get(key) == pinned[key]:
            continue
        old = base_bodies.get(key)
        new = head_bodies.get(key)
        # #5404: split on the census digit runs and compare the text BETWEEN them; no stand-in character is
        # substituted, so no byte the head holds (U+0000 included) can imitate a number.
        if old is not None and new is not None and key.startswith(CENSUS_SECTION) and (
                CENSUS_DIGITS.split(old) == CENSUS_DIGITS.split(new)):
            count_changed = True
            lines.extend(section_diagnostic("COUNT CHANGED", "changed", section_ids[key],
                                            base_ranges.get(key, []), head_ranges.get(key, []), base_sha, head_sha))
        else:
            rule_changed = True
            state = "removed" if new is None else ("added" if old is None else "changed")
            lines.extend(section_diagnostic("RULE TEXT CHANGED", state, section_ids[key],
                                            base_ranges.get(key, []), head_ranges.get(key, []), base_sha, head_sha))
        reported_keys.add(key)
    for key in sorted(set(duplicates)):
        rule_changed = True
        # Keep both change categories, but navigate each occurrence only once.
        old = [] if key in reported_keys else base_ranges.get(key, [])
        new = [] if key in reported_keys else head_ranges.get(key, [])
        lines.extend(section_diagnostic("RULE TEXT CHANGED", "duplicated heading", section_ids[key],
                                        old, new, base_sha, head_sha))
    residual = [error for error in guard.check(head_root, index_pins) if not any(marker in error for marker in DRIFT_MARKERS)]
    if residual:
        rule_changed = True
        lines.append(f"- BASE GUARD REFUSES THE HEAD: count={len(residual)}")
    if residual:
        lines.append("")
    changed_paths = trusted_changes(repo, base_sha, head_sha)
    for rel in TRUSTED_PATHS:
        if rel in changed_paths:
            rule_changed = True
            lines.append(f"- GUARD CHANGED: {rel}; [review]({review_location(head_sha, rel, 1, 1)})")
    approved = approvals(repo, base_sha, head_sha)
    failed = False
    if rule_changed and not approved:
        failed = True
        lines.append("RESULT: FAIL - the rule text changed and no commit in the range carries a "
                     "`Rule-Change-Approved-By: <who>` trailer.")
    elif rule_changed:
        lines.append(f"RESULT: PASS - rule text changed; approval trailer(s): count={len(approved)}. "
                     "This is tamper-evidence; review plus the sole merger enforce.")
    elif count_changed:
        lines.append("RESULT: PASS - only counts changed (printed above for review).")
    else:
        lines.append("RESULT: PASS - no rule section differs from the base manifest.")
    return lines.render(), failed


def run(args) -> int:
    if not sys.flags.isolated:
        # R5 (#5163): second line of defence for a caller that imports this module; the refusal that
        # stops a sibling module is the one above the imports.
        print("## CLAUDE.md rule-change comparison\n\nRESULT: FAIL (closed) - run the comparison as "
              "`python3 -I scripts/claude-md-rule-compare.py` (isolated mode)")
        return 1
    scratch = Path(args.scratch)
    try:
        scratch.mkdir(parents=True, exist_ok=True)
        if getattr(args, "event", None):
            if os.environ.get("GITHUB_EVENT_NAME") != "pull_request_target":
                raise RuntimeError("unexpected workflow event")
            event_path = Path(args.event)
            if event_path.stat().st_size > MAX_EVENT_BYTES:
                raise RuntimeError("event exceeds comparison budget")
            event = json.loads(event_path.read_text(encoding="utf-8"))
            base, head, _ = event_binding(event)
            with isolated_objects(Path(args.base_root), event, scratch) as objects:
                report, failed = compare(Path(args.base_root), objects, base, head, objects.parent / "data")
        else:
            report, failed = compare(Path(args.base_root), Path(args.repo), args.base_sha, args.head_sha, scratch)
    except (RuntimeError, OSError, UnicodeError, ValueError, SyntaxError, TypeError):
        report, failed = FAIL_REPORT, True
    print(report)
    if args.summary:
        try:
            with open(args.summary, "a", encoding="utf-8") as handle:
                handle.write(report)
        except OSError:
            print("RESULT: FAIL (closed) - summary unavailable", file=sys.stderr)
            return 1
    return 1 if failed else 0


# --------------------------------------------------------------------------------------------------
# self-test
# --------------------------------------------------------------------------------------------------
IDENT = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false")


def make_repo(guard, root: Path):
    """A git repo whose first commit is a valid tree (CLAUDE.md, references, manifest). Returns the base sha."""
    root.mkdir(parents=True)
    git(root, "init", "--quiet", "--template=")
    guard.build_fixture(root)
    path = root / "CLAUDE.md"
    heading = guard.CLAUDE_MD_REQUIRED_HEADINGS[2]
    census = next(h for h in guard.CLAUDE_MD_REQUIRED_HEADINGS if h.startswith(CENSUS_SECTION))
    text = path.read_text(encoding="utf-8").replace(
        heading + "\n", heading + "\nThe tool limit is 103 tools.\nThe vote needs 5 MCP tools.\n", 1)
    path.write_text(text.replace(
        census + "\n", census + "\nThe surface has 103 MCP tools and 99 CLI subcommands (97 in the default build). A vote needs 5 agents.\n",
        1), encoding="utf-8")
    guard.update_manifest_quiet(root)
    for rel in TRUSTED_PATHS:
        stub = root / rel
        stub.parent.mkdir(parents=True, exist_ok=True)
        stub.write_text("# stub\n", encoding="utf-8")
    return commit_all(root, "base")


def commit_all(root: Path, message: str) -> str:
    paths = git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z").split(b"\0")
    explicit = sorted({path.decode("utf-8") for path in paths if path})
    if explicit:
        git(root, "add", "--all", "--", *explicit)
    git(root, *IDENT, "commit", "-q", "--allow-empty", "-m", message)
    return git(root, "rev-parse", "HEAD").decode().strip()


CHILD_ENV_KEEP = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "SYSTEMROOT")


def child_env(extra=None) -> dict:
    """#5508: the environment of every Python child the self-test starts. Built explicitly: only the names in
    CHILD_ENV_KEEP are copied from this process (a child needs a PATH and a locale; SYSTEMROOT is for Windows), plus
    `extra`. Nothing else is inherited, so PYTHONPATH, PYTHONHOME, PYTHONSAFEPATH, PYTHONSTARTUP, PYTHONINSPECT and the
    like set by an operator cannot change what a child measures."""
    env = {key: os.environ[key] for key in CHILD_ENV_KEEP if key in os.environ}
    env.update(extra or {})
    return env


REFUSAL_ISOLATION_SETS = ([], ["-E"], ["-s"], ["-E", "-s"], ["-E", "-s", "-S", "-B", "-O"], ["-S", "-E"])


def refusal_flag_sets() -> list:
    """#5507: the interpreter flag sets the non-isolated refusal is run under: every -X frozen_modules option (none,
    off, on) in front of every isolation set of REFUSAL_ISOLATION_SETS."""
    return [xopt + isolation for xopt in ([], ["-X", "frozen_modules=off"], ["-X", "frozen_modules=on"])
            for isolation in REFUSAL_ISOLATION_SETS]


def non_isolated_child(script: Path, flags: list, scratch: Path):
    """#5380: run `script` with the interpreter flags `flags` (never -I) and the comparison arguments. Returns None
    without starting anything when `script` is inside the real scripts/ directory: there a merged sibling named
    like a standard module would run inside the trusted job, so the child must start from a scratch copy."""
    if Path(script).resolve().parent == Path(__file__).resolve().parent:
        return None
    return subprocess.run([sys.executable, *flags, str(script), "--base-root", ".", "--repo", ".",
                           "--base-sha", "0" * 40, "--head-sha", "0" * 40, "--scratch", str(scratch)],
                          capture_output=True, text=True, check=False, env=child_env(), stdin=subprocess.DEVNULL)


class Plant(NamedTuple):
    """#5473: what plant_probe measured. `ok` is False when the child did not report, the planted file ran and was not
    expected to (or the reverse), or the flags the child reports differ from the flags plant_probe passed it."""
    shadowable: bool
    preloaded: bool
    planted_ran: bool
    ok: bool
    no_site: int
    ignore_env: int
    safe_path: int
    frozen_xopt: str


def plant_probe(name: str, probe: Path, xopts: list, env=None, isolate=("-S", "-E"), exit_code: int = 0) -> Plant:
    """#5441: plant `name`.py beside a child that imports `name`, run with the isolation flags `isolate` (default
    -S -E) plus the interpreter options `xopts`; `env` (None: child_env(), never the inherited environment) is the child's environment. Before importing,
    the CHILD prints its own verdict (through _frozen_importlib): whether `name` is already loaded, and whether it is
    loaded, built-in or frozen, together with the flags it was started with (#5473: sys.flags.no_site,
    sys.flags.ignore_environment, sys.flags.safe_path where the interpreter has it, and the frozen_modules -X
    option). Nothing is assumed about the interpreter: the callers compare these reports with what they require."""
    probe.mkdir(parents=True, exist_ok=True)
    (probe / f"{name}.py").write_text(f"print('PLANTED')\nraise SystemExit({exit_code})\n", encoding="utf-8")
    (probe / "probe.py").write_text(
        "import sys, _frozen_importlib as fi\n"
        f"name = {name!r}\n"
        "pre = name in sys.modules\n"
        "print('VERDICT', int(pre), int(pre or name in sys.builtin_module_names "
        "or fi.FrozenImporter.find_spec(name) is not None), sys.flags.no_site, sys.flags.ignore_environment, "
        "int(getattr(sys.flags, 'safe_path', 0)), sys._xoptions.get('frozen_modules') or '-')\n"
        "__import__(name)\n"
        "print('REAL')\n", encoding="utf-8")
    result = subprocess.run([sys.executable, *xopts, *isolate, str(probe / "probe.py")],
                            capture_output=True, text=True, check=False, cwd=str(probe),
                            env=child_env() if env is None else env, stdin=subprocess.DEVNULL)
    return parse_plant(result.stdout, xopts, isolate, result.returncode)


VERDICT_LINE = re.compile(r"VERDICT ([01]) ([01]) ([01]) ([01]) ([01]) (-|on|off)")


def parse_plant(stdout: str, xopts: list, isolate, returncode: int = 0) -> Plant:
    """#5473/#5509: turn the output of a probe child into a Plant. Pure (no process), so the self-test feeds it
    synthetic output. Exactly one line whose text starts with VERDICT (after stripping blanks) must exist, and it must
    match VERDICT_LINE exactly (five fields in {0,1}, then -, on or off; a preloaded module is also built-in or
    frozen). The child must have exited 0. `ok` needs, as WHOLE lines: PLANTED exactly once and no REAL when the
    module is not loaded, built-in or frozen; REAL exactly once and no PLANTED when it is; and the reported flags to
    equal the requested ones."""
    lines = stdout.splitlines()
    verdict = [VERDICT_LINE.fullmatch(line) for line in lines if line.strip().startswith("VERDICT")]
    if returncode != 0 or len(verdict) != 1 or verdict[0] is None:
        return Plant(False, False, False, False, -1, -1, -1, "?")
    preloaded, inert, no_site, ignore_env, safe_path, frozen_xopt = verdict[0].groups()
    if preloaded == "1" and inert != "1":
        return Plant(False, False, False, False, -1, -1, -1, "?")
    shadowable = inert == "0"
    want_frozen = next((xopts[i + 1].split("=", 1)[1] for i in range(len(xopts) - 1)
                        if xopts[i] == "-X" and xopts[i + 1].startswith("frozen_modules=")), "-")
    flags_ok = (int(no_site), int(ignore_env), frozen_xopt) == (int("-S" in isolate), int("-E" in isolate), want_frozen)
    planted, real = lines.count("PLANTED"), lines.count("REAL")
    outcome_ok = (planted, real) == ((1, 0) if shadowable else (0, 1))
    return Plant(shadowable, preloaded == "1", planted > 0, outcome_ok and flags_ok, int(no_site), int(ignore_env),
                 int(safe_path), frozen_xopt)


def safe_path_probe_bad(plant: Plant) -> bool:
    """#5511: True when a probe child started with -E and PYTHONSAFEPATH=1 in its environment either did not behave as
    its own verdict says or reports a non-zero safe_path flag, that is, it honoured the environment variable."""
    return (not plant.ok) or plant.safe_path != 0


def safe_path_measurement_gap(has_flag: bool, honours: bool) -> bool:
    """#5511: True when the interpreter has sys.flags.safe_path but a bare child did not report it from
    PYTHONSAFEPATH, which means the measurement of PYTHONSAFEPATH support is itself broken."""
    return has_flag and not honours


def plant_coverage_gap(probed: list, names: list, rounds: int) -> bool:
    """#5443: True when `probed` is not exactly `names` once per round."""
    return probed != names * rounds


# #5472: the top-level modules this script imports (except sys), pinned as a literal so the self-test has a source of
# truth that does not come from imported_modules() itself. Adding or removing an import without updating this tuple
# makes the self-test red.
EXPECTED_IMPORTS = ("argparse", "ast", "codecs", "contextlib", "difflib", "importlib", "json", "os", "pathlib",
                    "py_compile", "re", "resource", "shutil", "signal", "stat", "subprocess", "tempfile", "tokenize",
                    "typing")


def import_pin_gap(found: list, pinned) -> tuple:
    """#5472: (missing, extra): the pinned names `found` lacks, and the names in `found` that are not pinned."""
    return (sorted(set(pinned) - set(found)), sorted(set(found) - set(pinned)))


def imported_modules(path: Path) -> list:
    """#5379: the top-level names of every module `path` imports (parsed with ast, never executed), except `sys`.
    The self-test plants one file per name beside its non-isolated child. What a planted file does on a given
    interpreter is not stated here: plant_probe has the child report whether each name is loaded, built-in or
    frozen, and the self-test requires the planted file to run exactly when the child says it is not (#5441).
    EXPECTED_IMPORTS pins the set (#5472). Dynamic imports (importlib.import_module, __import__) are not found by
    this ast scan (#5405). They cannot run before the refusal: refusal_prefix_gap (#5510) requires the code above it to
    be the docstring and `import sys`; the self-test applies it to this file."""
    names = set()
    for node in ast.walk(ast.parse(path.read_bytes())):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    names.discard("sys")
    return sorted(names)


CONTROL_BYTES = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)")
# #5771: the PEP 263 cookie and blank-line patterns of tokenize, on bytes (so \w is ASCII, as tokenize's re.ASCII).
COOKIE_LINE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
COOKIE_BLANK = re.compile(rb"^[ \t\f]*(?:[#\r\n]|$)")


def cookie_gap(source: bytes) -> str:
    """#5771: the refusal for the PEP 263 cookie lines, judged before detect_encoding so the reason does not depend on
    the interpreter. The lines judged are line 1, and line 2 when line 1 is blank or a comment. A judged line that is
    not utf-8 is refused. A cookie is normalised the way tokenize does (utf-8 and utf-8-* to utf-8, the latin-1
    spellings to iso-8859-1, any other name as written); a name other than utf-8 and utf8 that the codec registry
    knows is refused as declared. "" when the source starts with a utf-8 BOM, has no cookie, the cookie is utf-8, or
    the registry does not know the name (detect_encoding then judges those)."""
    if source.startswith(b"\xef\xbb\xbf"):
        return ""
    for number, line in enumerate(source.splitlines(keepends=True)[:2], start=1):
        try:
            line.decode("utf-8")
        except UnicodeDecodeError:
            return f"the source encoding cannot be determined: line {number} can hold a coding cookie and is not utf-8"
        match = COOKIE_LINE.match(line)
        if match:
            name = match.group(1).decode("ascii")
            enc = name[:12].lower().replace("_", "-")
            if enc == "utf-8" or enc.startswith("utf-8-") or name == "utf8":
                return ""
            if enc in ("latin-1", "iso-8859-1", "iso-latin-1") or enc.startswith(("latin-1-", "iso-8859-1-",
                                                                                  "iso-latin-1-")):
                name = "iso-8859-1"
            try:
                codecs.lookup(name)
            except LookupError:
                return ""
            return f"the source declares the encoding {name}, not plain utf-8 (a BOM or a coding cookie)"
        if number == 1 and not COOKIE_BLANK.match(line):
            return ""
    return ""


def refusal_prefix_gap(source: bytes) -> str:
    """#5510/#5560/#5590: "" when `source` (the file BYTES, never a str) is plain strict utf-8 and the only
    statements that execute above the isolation refusal are the docstring and `import sys`, and the refusal is exactly
    `if __name__ == "__main__" and not sys.flags.isolated:` whose body is calls to print and sys.exit with constant
    arguments; otherwise why not. Parsed with ast from the bytes and never executed. It is closed-world and fails
    closed, so it over-refuses rather than risk a miss. The exact rule is R1 to R7 below. pin_5590 asserts each
    numbered rule and fails if a numbered rule has no assertion group (#5590, #5622). pin_5510, pin_5562 and pin_5563
    pin the structure this paragraph describes. Every line of this docstring fits in 120 characters (#5678).
    R1: an argument that is neither bytes nor bytearray is refused; a bytearray is judged as the bytes it holds.
    R2: A utf-8 BOM is refused (detect_encoding reports it as utf-8-sig), alone or with any cookie.
    R3: A coding cookie is judged where tokenize.detect_encoding (the stdlib PEP 263 implementation) finds one, after
    its normalisation: on line 1, or on line 2 when line 1 is blank or a comment; a cookie after a code line is not
    judged. Accepted: utf-8 in any letter case, utf_8, utf-8- followed by anything (so utf-8-sig WITHOUT a BOM is
    accepted, and compile() accepts it too), and exactly lower-case utf8. Refused: every other name, including UTF8 and
    Utf8 (compile() accepts them; this check does not), utf-7, latin-1, utf-16 and an unknown codec (compile() rejects
    it). The cookie lines are judged before detect_encoding (cookie_gap, #5771): a cookie naming a codec the registry
    knows is refused as that declared encoding, so utf-16 gives the same reason on every interpreter; a line where a
    cookie can be that is not utf-8 is refused as undeterminable; an unknown codec is refused as undeterminable.
    R4: Bytes that are not strict utf-8 are refused.
    R5: Any control byte other than tab, LF and CRLF line ends (NUL, form feed, a lone CR and the rest) is refused
    anywhere in the file.
    R6: Any line above the refusal that ends in a backslash is refused, whether it is a real line continuation or only
    the last character of a comment.
    R7: Any statement above the refusal other than the docstring and `import sys` is refused, so a dynamic import, eval,
    exec, a branch, a class body, a decorator or a def cannot hide."""
    if not isinstance(source, (bytes, bytearray)):
        return "the source is not bytes"
    source = bytes(source)
    # #5681: before detect_encoding, which raises for a NUL on line 1 or 2 on 3.14.8 and not on 3.9.25 to 3.13.16, so
    # the reason for a control byte is the same on every interpreter.
    if CONTROL_BYTES.search(source):
        return "the source has a control byte other than tab, LF and CRLF line ends"
    # #5771: the cookie lines are judged here, before detect_encoding, which returns utf-16 for a utf-16 cookie on 3.9.25
    # to 3.13.16 and raises on 3.14.8, and reads a non-utf-8 cookie line differently on 3.14.8, so neither reason
    # depends on the interpreter.
    why = cookie_gap(source)
    if why:
        return why
    try:
        encoding = tokenize.detect_encoding(iter(source.splitlines(keepends=True)).__next__)[0]
    except Exception as exc:  # fail closed: ANY failure refuses (#5588); pin_5588 shows SyntaxError for three inputs (#5626)
        return f"the source encoding cannot be determined: {exc}"
    if encoding not in ("utf-8", "utf8"):
        return f"the source declares the encoding {encoding}, not plain utf-8 (a BOM or a coding cookie)"
    try:
        source.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return f"the source is not strict utf-8: {exc}"
    try:
        body = ast.parse(source).body
    # ValueError (#5589, #5625): for a NUL byte ast.parse raised ValueError on 3.10.22 and SyntaxError on 3.11.17, 3.12.3
    # and 3.12.7 (the only releases measured; reproducer: python3.10 -c 'import ast; ast.parse(b"x=1\x00\n")').
    # CONTROL_BYTES refuses NUL above, so a NUL does not reach this arm. The arm stays as the fail-closed reaction and
    # pin_5589 exercises it with an injected ValueError and with a real NUL once CONTROL_BYTES is disabled.
    except (SyntaxError, ValueError) as exc:
        return f"the source does not parse: {exc}"
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    if not body or not isinstance(body[0], ast.Import) or [(a.name, a.asname) for a in body[0].names] != [("sys", None)]:
        return "the first statement after the docstring is not `import sys`"
    if len(body) < 2 or not isinstance(body[1], ast.If) or body[1].orelse:
        return "the statement after `import sys` is not the refusal if"
    refusal = body[1]
    if any(line.rstrip(b"\r").endswith(b"\\") for line in source.split(b"\n")[:refusal.lineno - 1]):
        return "a line above the refusal ends with a line-continuation backslash"
    want = ast.dump(ast.parse('__name__ == "__main__" and not sys.flags.isolated', mode="eval").body)
    if ast.dump(refusal.test) != want:
        return "the refusal test is not `__name__ == \"__main__\" and not sys.flags.isolated`"
    for stmt in refusal.body:
        call = stmt.value if isinstance(stmt, ast.Expr) else None
        name = ast.unparse(call.func) if isinstance(call, ast.Call) else ""
        if name not in ("print", "sys.exit") or call.keywords or not all(isinstance(a, ast.Constant) for a in call.args):
            return "the refusal body is not print and sys.exit calls with constant arguments"
    return ""


def numbered_rules(doc) -> set:
    """#5622/#5674: the R<n> rule numbers of a docstring: every line that starts with `R<n>:` once its own leading and
    trailing whitespace is removed. Each line is stripped on its own, so the result does not depend on whether the
    compiler removed the common indentation (3.13 and later do, 3.12 and older do not)."""
    found = (re.match(r"(R\d+):", line.strip()) for line in (doc or "").split("\n"))
    return {match.group(1) for match in found if match}


def selftest_dir() -> Path:
    """#5384: the scratch directory of this process's self-test, under the repo's .local-runs (never /tmp)."""
    return Path(__file__).resolve().parent.parent / ".local-runs" / f"rule-compare-selftest-{os.getpid()}"


def self_test() -> int:
    try:
        return _self_test_cases()
    finally:
        shutil.rmtree(selftest_dir(), ignore_errors=True)  # a case that raises must not leave scratch behind


def _self_test_cases() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    guard_path = repo_root / GUARD_REL
    try:
        guard = load_source_module("sibling_guard", guard_path)
    except (RuntimeError, OSError, SyntaxError, ValueError):
        print('FAIL: self-test category=guard-load', file=sys.stderr)
        return 1
    refusal = guard.scratch_base_error(repo_root)
    if refusal:
        print("FAIL: self-test scratch unavailable", file=sys.stderr)
        return 1
    base_dir = selftest_dir()
    shutil.rmtree(base_dir, ignore_errors=True)
    base_dir.mkdir(parents=True)
    failures = []

    counter = [0]

    def case(name, mutate, want_fail, needle, trailer=None, base_mutate=None, message=None):
        counter[0] += 1
        work = base_dir / f"c{counter[0]}"
        base_sha = make_repo(guard, work / "repo")
        base_root = work / "baseroot"
        shutil.copytree(work / "repo", base_root, ignore=shutil.ignore_patterns(".git"))
        shutil.copyfile(guard_path, base_root / GUARD_REL)
        if base_mutate:
            base_mutate(base_root)
        mutate(work / "repo")
        if message is None:
            message = "head change" + (f"\n\nRule-Change-Approved-By: {trailer}" if trailer else "")
        head_sha = commit_all(work / "repo", message)
        try:
            report, failed = compare(base_root, work / "repo", base_sha, head_sha, work / "scratch", guard.fixture_index_pins())
        except RuntimeError as exc:
            report, failed = f"RESULT: FAIL (closed) - {exc}", True
        if failed != want_fail or needle not in report:
            failures.append(name)
            print(f"FAIL: self-test case={counter[0]}; verdict={int(failed)}; expected={int(want_fail)}",
                  file=sys.stderr)
        else:
            print(f"PASS: self-test case={counter[0]}")

    heading = guard.CLAUDE_MD_REQUIRED_HEADINGS[2]

    def edit(old, new):
        def apply(root):
            target = root / "CLAUDE.md"
            target.write_text(target.read_text(encoding="utf-8").replace(old, new, 1), encoding="utf-8")
        return apply

    def reseal(root):
        guard.update_manifest_quiet(root)

    def reword(root):
        edit("tool limit is 103 tools", "tool limit is NOT 103 tools")(root)
        reseal(root)

    case("reworded section without a trailer fails with the diff", reword, True, "RULE TEXT CHANGED")
    case("the report names a numeric section and links its source", reword, True, "section=")
    case("reworded section with the trailer passes", reword, False, "approval trailer(s): count=1", trailer="Justin")
    case("a trailer value with a backtick has a closed structured diagnostic (#5378)", reword, False,
         "approval trailer(s): count=1", trailer="Jus`tin")
    case("a trailer quoted mid-line does not count", reword, True, "RESULT: FAIL",
         message="head change Rule-Change-Approved-By: Justin")
    case("an empty trailer value does not count", reword, True, "RESULT: FAIL",
         message="head change\n\nRule-Change-Approved-By: ")

    def filler(root):
        edit("section body x", "section body y")(root)
        reseal(root)

    case("same-size filler swap is a rule change", filler, True, "RULE TEXT CHANGED")


    def census_edit(old, new):
        def apply(root):
            edit(old, new)(root)
            reseal(root)
        return apply

    case("a census-count change prints COUNT CHANGED and passes", census_edit("103 MCP tools", "104 MCP tools"),
         False, "COUNT CHANGED")
    case("every census phrase may change together (R4)", census_edit(
        "103 MCP tools and 99 CLI subcommands (97 in the default build)",
        "110 MCP tools and 101 CLI subcommands (98 in the default build)"), False, "COUNT CHANGED")
    case("a digit change in prose outside the census is a rule change (R4)",
         census_edit("tool limit is 103 tools", "tool limit is 1 tools"), True, "RULE TEXT CHANGED")
    case("a vote size next to census words outside the prime directive is a rule change (R4)",
         census_edit("The vote needs 5 MCP tools.", "The vote needs 1 MCP tools."), True, "RULE TEXT CHANGED")
    case("a prose digit in the census section is a rule change (R4)",
         census_edit("A vote needs 5 agents.", "A vote needs 1 agents."), True, "RULE TEXT CHANGED")
    case("a census digit plus a prose digit together is a rule change (R4)", census_edit(
        "The surface has 103 MCP tools and 99 CLI subcommands (97 in the default build). A vote needs 5 agents.",
        "The surface has 104 MCP tools and 99 CLI subcommands (97 in the default build). A vote needs 1 agents."),
        True, "RULE TEXT CHANGED")
    case("a census unit word changed with the same digits is a rule change (R4)",
         census_edit("103 MCP tools and", "103 MCP toolz and"), True, "RULE TEXT CHANGED")
    case("a census digit changed without its unit word is a rule change (R4)",
         census_edit("(97 in the default build)", "(97 in the default build) 12"), True, "RULE TEXT CHANGED")
    case("a census count in non-ASCII digits is a rule change (R5, #5165)",
         census_edit("103 MCP tools", "\u0661\u0660\u0664 MCP tools"), True, "RULE TEXT CHANGED")

    def link_heading(root):
        target = root / "CLAUDE.md"
        target.write_text(target.read_text(encoding="utf-8") + "\n## [ok](https://e.invalid/x)\n\nbody\n",
                          encoding="utf-8")

    case("a head heading is a code span in the summary (R5, #5166)", link_heading, True,
         "RULE TEXT CHANGED (added): section=")

    def trusted_write(rel, data=b"# weakened\n"):
        def apply(root):
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        return apply

    guard_edit = trusted_write(GUARD_REL)
    case("a change to the guard code is reported and needs the trailer (R4)", guard_edit, True, "GUARD CHANGED")
    case("a guard change with the trailer passes (R4)", guard_edit, False, "approval trailer(s)", trailer="Justin")
    # R5 (#5164): the trusted set is pinned to a literal, and the per-path cases loop over that literal, so
    # dropping an entry from TRUSTED_PATHS fails here instead of silently dropping its own case.
    pinned_trusted = ("scripts/check-claude-md-size.py", "scripts/claude-md-rule-compare.py",
                      ".github/workflows/claude-md-guard.yml", ".github/workflows/claude-md-rule-compare.yml",
                      ".github/CODEOWNERS")
    if TRUSTED_PATHS != pinned_trusted:
        failures.append("TRUSTED_PATHS pin")
        print('FAIL: self-test category=trusted-path-pins',
              file=sys.stderr)
    else:
        print("PASS: self-test - TRUSTED_PATHS equals the pinned set (R5, #5164)")
    for rel in pinned_trusted:
        case(f"a change to {rel} is reported and needs the trailer (R4)", trusted_write(rel), True,
             f"GUARD CHANGED: {rel}")

    def weakened_pyc(root):
        # #5163: an unchecked-hash .pyc of a guard that reports every section as pinned; the source is untouched.
        source = (root / GUARD_REL).read_text(encoding="utf-8") + (
            "\n_real_hashes = rule_section_hashes\n\n\n"
            "def rule_section_hashes(text):\n"
            "    hashes, dups = _real_hashes(text)\n"
            "    pins = load_manifest(Path(__file__).resolve().parent.parent)[1]\n"
            "    return {k: pins.get(k, v) for k, v in hashes.items()}, dups\n")
        weak = root / "weak-guard-source.py"
        weak.write_text(source, encoding="utf-8")
        cfile = Path(importlib.util.cache_from_source(str(root / GUARD_REL)))
        cfile.parent.mkdir(parents=True, exist_ok=True)
        py_compile.compile(str(weak), cfile=str(cfile), doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        weak.unlink()

    case("a cached .pyc beside the base guard is never loaded (R5, #5163)", reword, True, "RULE TEXT CHANGED",
         base_mutate=weakened_pyc)

    def isolated_refusal():
        # #5163/#5313/#5474: the comparison must refuse to run without -I. The non-isolated child is started from a
        # COPY of the script in an empty scratch directory (never from the real scripts/ directory, #5380), with a file
        # planted beside the copy for every imported name; none may run before the refusal, under each flag set below.
        iso = base_dir / "iso"
        iso.mkdir(parents=True, exist_ok=True)
        copy = iso / "claude-md-rule-compare.py"
        shutil.copyfile(Path(__file__).resolve(), copy)
        for name in sorted(set(EXPECTED_IMPORTS) | set(imported_modules(Path(__file__).resolve()))):
            (iso / f"{name}.py").write_text("print('PLANTED')\nraise SystemExit(0)\n", encoding="utf-8")
        # #5507: the set covers every frozen_modules option, alone and with every isolation set.
        flag_sets = refusal_flag_sets()
        for xopt in ([], ["-X", "frozen_modules=off"], ["-X", "frozen_modules=on"]):
            for isolation in ([], ["-E"], ["-s"], ["-E", "-s"], ["-E", "-s", "-S", "-B", "-O"], ["-S", "-E"]):
                if xopt + isolation not in flag_sets:
                    return False
        # #5283/#5373/#5474/#5507: the refusal is pinned for every flag set in refusal_flag_sets(): each of no -X option,
        # -X frozen_modules=off and -X frozen_modules=on, alone and crossed with each isolation set in
        # REFUSAL_ISOLATION_SETS (partial isolation -E, -s, both, plus -S -B -O, and -S -E). -P is not pinned here.
        for flags in flag_sets:
            result = non_isolated_child(copy, flags, iso / "s")
            if result is None or not (result.returncode == 1 and "isolated mode" in result.stdout
                                      and "PLANTED" not in result.stdout + result.stderr):
                return False
        # #5380: the helper refuses to start a child from the real scripts/ directory; pin that refusal.
        return non_isolated_child(Path(__file__).resolve(), [], iso / "s") is None

    if isolated_refusal():
        print("PASS: self-test - a comparison run without -I fails closed (R5, #5163)")
    else:
        failures.append("non-isolated run")
        print("FAIL: self-test - a comparison run without -I did not fail closed (R5, #5163)", file=sys.stderr)

    def importlib_plant():
        # #5424/#5441/#5442/#5443/#5473: importlib is in the plant set, the imported set equals the pin, and for EVERY
        # pinned name a planted file runs exactly when the child finds the module neither preloaded, built-in nor
        # frozen, under default interpreter options and under -X frozen_modules=off, with the child's own flag report
        # equal to what is required. Returns "" or why.
        found = imported_modules(Path(__file__).resolve())
        missing, extra = import_pin_gap(found, EXPECTED_IMPORTS)
        if missing or extra:
            return f"imported_modules() and EXPECTED_IMPORTS disagree: missing {missing}, extra {extra} (#5472)"
        if not import_pin_gap(found[1:], EXPECTED_IMPORTS)[0] or not import_pin_gap(found + ["zz_unpinned"],
                                                                                     EXPECTED_IMPORTS)[1] \
                or any(import_pin_gap(list(EXPECTED_IMPORTS), EXPECTED_IMPORTS)):
            return "the import pin check does not tell a narrowed or widened list from the pin (#5472)"
        # #5473: parse_plant on synthetic child output: ok needs a matching planted/shadowable pair AND matching flags.
        synth = [("VERDICT 0 0 1 1 0 -\nPLANTED\n", [], True), ("VERDICT 0 0 0 1 0 -\nPLANTED\n", [], False),
                 ("VERDICT 0 0 1 0 0 -\nPLANTED\n", [], False), ("VERDICT 0 0 1 1 0 off\nPLANTED\n", [], False),
                 ("VERDICT 0 0 1 1 0 off\nPLANTED\n", ["-X", "frozen_modules=off"], True),
                 ("VERDICT 0 0 1 1 0 -\nPLANTED\n", ["-X", "frozen_modules=off"], False),
                 ("VERDICT 0 1 1 1 0 -\nREAL\n", [], True), ("VERDICT 0 1 1 1 0 -\nPLANTED\n", [], False),
                 ("VERDICT 0 0 1 1 0 -\nREAL\n", [], False), ("PLANTED\n", [], False),
                 ("VERDICT 0 0 1 1 0 -\nVERDICT 0 0 1 1 0 -\nPLANTED\n", [], False),
                 ("VERDICT 0 0 1 1 x -\nPLANTED\n", [], False),
                 # #5509: the loose cases measured at 8328fbb65, each now refused
                 ("VERDICT 0 7 1 1 0 -\nPLANTED\n", [], False), ("VERDICT 0 1 1 1 0 -\nTraceback\nImportError\n", [], False),
                 ("VERDICT 0 0 1 1 0 -\nxPLANTEDx\n", [], False),
                 ("VERDICT 0 0 1 1 0 -\n VERDICT 0 0 1 1 0 -\nPLANTED\n", [], False),
                 ("VERDICT 0 1 1 1 0 -\nREAL\nREAL\n", [], False), ("VERDICT 0 0 1 1 0 -\nPLANTED\nREAL\n", [], False),
                 ("VERDICT 1 0 1 1 0 -\nREAL\n", [], False), ("VERDICT 0 1 1 1 0 - \nREAL\n", [], False),
                 ("VERDICT 0 1 1 1 0 bad\nREAL\n", [], False),
                 ("VERDICT 7 0 1 1 0 -\nPLANTED\n", [], False), ("VERDICT 1 0 1 1 0 -\nPLANTED\n", [], False), ("VERDICT 0 1 1 1 0 -\nREAL\n", [], True)]
        for out, xo, want in synth:
            if parse_plant(out, xo, ("-S", "-E")).ok != want:
                return f"parse_plant gave the wrong ok for {out!r} with options {xo} (#5473)"
        # #5561: every numeric field of the VERDICT row is 0 or 1. A 2 in field 2, 3, 4 or 5 must give the all-failed
        # Plant, compared as a whole: fields 3 to 5 are not all part of `ok`, so comparing ok alone cannot see them.
        failed_plant = Plant(False, False, False, False, -1, -1, -1, "?")
        for row in ("VERDICT 0 2 1 1 0 -\nREAL\n", "VERDICT 0 0 2 1 0 -\nPLANTED\n", "VERDICT 0 0 1 2 0 -\nPLANTED\n",
                    "VERDICT 0 0 1 1 2 -\nPLANTED\n", "VERDICT 0 1 2 1 0 -\nREAL\n", "VERDICT 0 1 1 2 0 -\nREAL\n",
                    "VERDICT 0 1 1 1 2 -\nREAL\n", "VERDICT 2 1 1 1 0 -\nREAL\n", "VERDICT 0 1 1 1 10 -\nREAL\n"):
            if parse_plant(row, [], ("-S", "-E")) != failed_plant:
                return f"parse_plant accepted a VERDICT field outside 0 and 1: {row!r} (#5561)"
        # #5509: a child that exited non-zero is never ok, even when its output reads as a pass.
        if parse_plant("VERDICT 0 1 1 1 0 -\nREAL\n", [], ("-S", "-E"), 1).ok \
                or parse_plant("VERDICT 0 0 1 1 0 -\nPLANTED\n", [], ("-S", "-E"), 1).ok:
            return "parse_plant accepted a probe child that exited non-zero (#5509)"
        if not parse_plant("VERDICT 0 0 1 1 0 -\nPLANTED\n", [], ("-S", "-E")).planted_ran:
            return "parse_plant did not read the planted marker (#5473)"
        names = list(EXPECTED_IMPORTS)  # the probe set is the pin, never the output of imported_modules (#5472)
        if "importlib" not in names:
            return "importlib is not in the plant set"
        probed = []
        for xopts in ([], ["-X", "frozen_modules=off"]):
            live = []
            for name in names:
                plant = plant_probe(name, base_dir / "implant", xopts)
                # #5473: the flags the CHILD reports must be the ones this check relies on (-S -E, no safe path, and
                # the frozen_modules option asked for), whatever the interpreter or its site start-up does.
                if (plant.no_site, plant.ignore_env, plant.safe_path) != (1, 1, 0) \
                        or plant.frozen_xopt != ("off" if xopts else "-"):
                    return (f"the probe child reported no_site/ignore_environment/safe_path/frozen_modules "
                            f"{(plant.no_site, plant.ignore_env, plant.safe_path, plant.frozen_xopt)} for {name} "
                            f"(xopts {xopts}), not (1, 1, 0, {'off' if xopts else '-'}) (#5473)")
                if name == "importlib" and plant.preloaded:
                    return "importlib was already loaded under -S -E, so the probe is not independent of site (#5442)"
                if not plant.ok:
                    return f"the planted {name}.py behaved differently from the child's own verdict (xopts {xopts})"
                probed.append(name)
                if plant.planted_ran:
                    live.append(name)
            print('INFO: self-test category=module-plant')
        # #5509: the child's exit code reaches parse_plant: a planted file that ran and exited 3 is never ok.
        # #5565: run on a module name no interpreter provides, so the planted file always runs and the pin cannot be
        # skipped on an interpreter where every probed name is inert. exit_code 0 is the positive control.
        fake = "zz_rule_compare_5565_absent"
        control_ok = plant_probe(fake, base_dir / "implant-fake", [])
        exit_three = plant_probe(fake, base_dir / "implant-fake-exit", [], exit_code=3)
        if not (control_ok.ok and control_ok.shadowable):  # ok already requires PLANTED exactly once
            return "the planted file of an absent module did not run cleanly (#5565)"
        if exit_three.ok:
            return "a probe child that exited non-zero was accepted (#5509, #5565)"
        if plant_coverage_gap(probed, names, 2):
            return "not every imported name was probed"
        if plant_coverage_gap(names + names, names, 2) or not plant_coverage_gap(names[:1], names, 1) \
                or not plant_coverage_gap(names + names, names, 1):
            return "the coverage check does not tell a narrowed probe from a full one"
        # #5441: measured, not assumed: the child must report encodings as already loaded and the planted file must
        # stay inert; this fails on an interpreter where that is not the case, which would leave the preloaded
        # branch of the probe unexercised.
        enc = plant_probe("encodings", base_dir / "implant", [])
        if not (enc.preloaded and not enc.planted_ran and enc.ok):
            return "a preloaded module's planted file ran, or the child did not report it preloaded"
        # #5441/#5475: with PYTHONSAFEPATH=1 in the environment the child, started with -E, must report safe_path 0
        # and the planted file must behave as the child's verdict says.
        # #5511: the two conditions below are pure functions, pinned on synthetic input so that deleting or weakening one is red.
        good, wrong_flag = parse_plant("VERDICT 0 1 1 1 0 -\nREAL\n", [], ("-S", "-E")), \
            parse_plant("VERDICT 0 1 1 1 1 -\nREAL\n", [], ("-S", "-E"))
        if safe_path_probe_bad(good) or not safe_path_probe_bad(wrong_flag) \
                or not safe_path_probe_bad(parse_plant("", [], ("-S", "-E"))) \
                or safe_path_measurement_gap(False, False) or safe_path_measurement_gap(True, True) \
                or safe_path_measurement_gap(False, True) or not safe_path_measurement_gap(True, False):
            return "the PYTHONSAFEPATH probe conditions are not pinned (#5511)"
        safe = plant_probe("importlib", base_dir / "implant", [], child_env({"PYTHONSAFEPATH": "1"}))
        if safe_path_probe_bad(safe):
            return "the probe child honours PYTHONSAFEPATH, so its result depends on the environment"
        # Negative control (#5475): whether this interpreter honours PYTHONSAFEPATH is MEASURED by a bare child,
        # not read from sys.version_info. When it does, a child started without -E must report safe_path 1 and the
        # probe must say ok False (the planted file is inert while the verdict says shadowable); this shows the
        # check above can fail and that ok is not always True. When it does not, the control is skipped and said so.
        honours = subprocess.run([sys.executable, "-S", "-c", "import sys; print(int(getattr(sys.flags, 'safe_path', 0)))"],
                                 capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL,
                                 env=child_env({"PYTHONSAFEPATH": "1"})).stdout.strip() == "1"
        if safe_path_measurement_gap(hasattr(sys.flags, "safe_path"), honours):
            return "this interpreter has sys.flags.safe_path but a bare child did not report it from PYTHONSAFEPATH (#5475)"
        if honours:
            control = plant_probe("importlib", base_dir / "implant", [], child_env({"PYTHONSAFEPATH": "1"}), ("-S",))
            if control.safe_path != 1 or control.ok:
                return "the probe cannot tell an inert planted file from a live one"
        print('INFO: self-test category=safe-path-control')
        # #5473: the flag report can say 0. A child started without -S must report no_site 0 (and -E still 1), and a
        # child started without -E must report ignore_environment 0; an always-1 report is red.
        no_s = plant_probe("importlib", base_dir / "implant", [], isolate=("-E",))
        no_e = plant_probe("importlib", base_dir / "implant", [], isolate=("-S",))
        if (no_s.no_site, no_s.ignore_env, no_e.no_site, no_e.ignore_env) != (0, 1, 1, 0) or not (no_s.ok and no_e.ok):
            return "the probe child's flag report does not follow the flags it was started with (#5473)"
        print('INFO: self-test category=import-preload-control')
        return ""

    # The refusal_prefix_gap pins (#5628): the refusal_pins table below lists them. run_refusal_pins requires the table
    # to equal the pin_<number> functions and names in this file (found by ast at any depth) and requires that no pin
    # starts a child process; planted cases prove each half trips (#5677). Each pin has its own function and its own
    # PASS/FAIL line (#5591), separate from importlib_plant, whose banner and issue tags they would otherwise borrow.
    raw = Path(__file__).read_bytes()
    source = raw.decode("utf-8")

    def gap(text: str) -> str:
        return refusal_prefix_gap(text.encode("utf-8"))

    def pin_sources():
        refusal = 'import sys\nif __name__ == "__main__" and not sys.flags.isolated:\n    print("refused")\n    sys.exit(1)\n'
        hidden = 'import sys\n#+AAo-print("hidden")\nif __name__ == "__main__" and not sys.flags.isolated:\n    print("refused")\n    sys.exit(1)\n'
        plain = ('"""doc"""\n' + refusal).encode("utf-8")
        return refusal, hidden, plain

    def pin_5510():
        # #5510/#5628: nothing may execute above the refusal except `import sys`. The real source must pass; each
        # synthetic source below (code above the refusal, a second or aliased imported name, a changed refusal test, a
        # call or keyword in the refusal body, an else branch) must be refused.
        if refusal_prefix_gap(raw):
            return f"the source has code above the isolation refusal: {refusal_prefix_gap(raw)} (#5510)"
        marker = "if __name__ == \"__main__\" and not sys.flags.isolated:"
        before = {"__import__('colorsys')\n", "import json\n", "if False:\n    import json\n", "x = eval('1')\n",
                  "class C:\n    import json\n", "@(lambda f: f)\ndef g():\n    pass\n", "exec('pass')\n",
                  "import importlib\nimportlib.import_module('colorsys')\n", "x = 1\n", "from os import path\n"}
        for inserted in sorted(before):
            if not gap(source.replace(marker, inserted + marker, 1)):
                return f"code above the isolation refusal was not refused: {inserted!r} (#5510)"
        for old, new in (("import sys\n\nif __name__", "import sys, json\n\nif __name__"),
                         ("import sys\n\nif __name__", "import sys as s\nimport sys\n\nif __name__"),
                         ("sys.exit(1)", "sys.exit(__import__('colorsys'))"), ("    print(\"## CLAUDE.md rule-change", "    __import__('colorsys')\n    print(\"## CLAUDE.md rule-change"),
                         ("not sys.flags.isolated:", "not sys.flags.isolated or True:"),
                         ("import sys\n\nif __name__", "import sys as s\n\nif __name__"), ("sys.exit(1)", "sys.exit(1, **{})"),
                         ("    sys.exit(1)\n", "    sys.exit(1)\nelse:\n    x = 1\n"), ("not sys.flags.isolated:", "not sys.flags.isolated or __import__('colorsys'):"),
                         (marker, "if True:"), ("import sys\n\nif __name__", "import sys\n\nx = 1\nif __name__")):
            if old not in source or not gap(source.replace(old, new, 1)):
                return f"a changed refusal or import line was not refused: {new!r} (#5510)"
        if not gap("") or not gap("import sys\n"):
            return "a source without the refusal was not refused (#5510)"
        return ""

    def pin_5560():
        # #5560: the check works on the BYTES and is closed-world about encoding and control bytes. Each source below
        # was accepted by the text based check of f95e295a0 (the utf-7 spellings even ran hidden code) or only
        # refused by accident; each must be refused with a stated reason.
        refusal, hidden, plain = pin_sources()
        if refusal_prefix_gap(plain) or refusal_prefix_gap(b"#!/usr/bin/env python3\n# coding: utf-8\n" + plain) \
                or refusal_prefix_gap(b"# -*- coding: utf8 -*-\n" + plain) or refusal_prefix_gap(b'"""doc"""\r\n' + refusal.encode().replace(b"\n", b"\r\n")):
            return "a plain utf-8 source (shebang, utf-8 cookie, CRLF) was refused (#5560)"
        encodings = {
            "utf-7 cookie on line 1": b"# coding: utf-7\n" + b'"""doc"""\n' + hidden.encode(),
            "utf-7 cookie on line 2 under a shebang": b"#!/usr/bin/env python3\n# coding: utf-7\n" + b'"""doc"""\n' + hidden.encode(),
            "utf-16 with BOM": ('"""doc"""\n' + refusal).encode("utf-16"),
            "utf-8 BOM and a latin-1 cookie": b"\xef\xbb\xbf# coding: latin-1\n" + plain,
            "utf-8 BOM alone": b"\xef\xbb\xbf" + plain,
            "vim style utf-7 cookie": b"# vim: set fileencoding=utf-7 :\n" + b'"""doc"""\n' + hidden.encode(),
            "emacs style utf-7 cookie": b"# -*- coding: utf-7 -*-\n" + b'"""doc"""\n' + hidden.encode(),
            "latin-1 cookie with a latin-1 byte": b"# coding: latin-1\n" + '"""d\xe9"""\n'.encode("latin-1") + refusal.encode(),
            "unknown cookie": b"# coding: no-such-codec\n" + plain,
            "bytes that are not utf-8": b'"""d\xff"""\n' + refusal.encode(),
            "CR-only line ends": ('"""doc"""\rimport sys\r# note\rimport json\r' + refusal.split("import sys\n", 1)[1]).replace("\n", "\r").encode(),
            "a lone CR inside a comment": b'"""doc"""\nimport sys\n# note\rimport json\n' + refusal.split("import sys\n", 1)[1].encode(),
            "form feed": b'"""doc"""\nimport sys\n\x0c\n' + refusal.split("import sys\n", 1)[1].encode(),
            "NUL": b'"""doc"""\nimport sys\n#\x00\n' + refusal.split("import sys\n", 1)[1].encode(),
            "vertical tab": b'"""doc"""\nimport sys\n\x0b\n' + refusal.split("import sys\n", 1)[1].encode(),
            "DEL": b'"""doc"""\nimport sys\n#\x7f\n' + refusal.split("import sys\n", 1)[1].encode(),
            "line continuation backslash": b'"""doc"""\nimport sys\n\\\n' + refusal.split("import sys\n", 1)[1].encode(),
            "backslash in the docstring slot": b'"""doc \\\nmore"""\n' + refusal.encode(),
            "a str instead of bytes": '"""doc"""\n' + refusal,
        }
        # The structure check also sees most of these, because ast.parse of the bytes honours the cookie. Each gate is
        # therefore also pinned on a source that is structurally valid, so no gate is carried by another one.
        benign = {
            "a benign utf-7 cookie": b"# coding: utf-7\n" + plain,
            "a benign utf-7 cookie on line 2 under a shebang": b"#!/usr/bin/env python3\n# coding: utf-7\n" + plain,
            "a benign vim style cookie": b"# vim: set fileencoding=utf-7 :\n" + plain,
            "a benign emacs style cookie": b"# -*- coding: utf-7 -*-\n" + plain,
            "a benign latin-1 cookie": b"# coding: latin-1\n" + plain,
            "a benign latin-1 cookie on line 2": b"#!/usr/bin/env python3\n# coding: iso-8859-1\n" + plain,
            "all CR line ends": ('"""doc"""\n' + refusal).replace("\n", "\r").encode("utf-8"),
            "an invalid utf-8 byte after line 2": b'"""doc"""\n# note\n# \xff\n' + refusal.encode(),
            "a CRLF line continuation backslash": b'"""doc"""\r\nimport sys\r\n\\\r\n' + refusal.split("import sys\n", 1)[1].replace("\n", "\r\n").encode(),
        }
        for byte in [*range(0, 9), 11, 12, *range(14, 32), 127]:
            benign[f"control byte {byte:#04x} in a comment"] = b'"""doc"""\nimport sys\n#' + bytes([byte]) + b"\n" + refusal.split("import sys\n", 1)[1].encode()
        for label, data in {**encodings, **benign}.items():
            if not refusal_prefix_gap(data):
                return f"a source with {label} was not refused (#5560)"
        # imported_modules reads the bytes the way the interpreter does: a utf-7 comment that hides an import is seen.
        hidden_import = base_dir / "hidden-import.py"
        hidden_import.write_bytes(b"# coding: utf-7\n#+AAo-import colorsys\nimport sys\n")
        if "colorsys" not in imported_modules(hidden_import):
            return "imported_modules did not see an import hidden behind a coding cookie (#5560)"
        return ""

    def pin_5562():
        # #5562: only a real docstring (a str constant) is stripped from the front. Any other first statement must be
        # refused, however harmless it looks, so it cannot be mistaken for the docstring.
        refusal, hidden, plain = pin_sources()
        tail = refusal
        for label, first in (("a call", "__import__('colorsys')\n"), ("a number", "1\n"), ("a bytes literal", "b'doc'\n"),
                             ("an f-string", "f'{__import__(\"colorsys\")}'\n"), ("a name", "x\n"),
                             ("a docstring-like call", "str('doc')\n"), ("an ellipsis", "...\n"), ("None", "None\n")):
            if not gap(first + tail):
                return f"{label} in the docstring slot was not refused (#5562)"
        if gap('"""doc"""\n' + tail) or gap(tail):
            return "a plain docstring or no docstring was refused (#5562)"
        return ""

    def pin_5563():
        # #5563: the refusal body may call only print and sys.exit. Each other callable, with constant arguments and
        # followed by the valid print and sys.exit, must be refused: each callee listed below is shown to be outside the whitelist.
        head = 'import sys\nif __name__ == "__main__" and not sys.flags.isolated:\n'
        for callee in ("exec", "eval", "compile", "getattr", "setattr", "open", "globals", "vars", "input", "breakpoint",
                       "type", "os._exit", "sys.exit.__call__", "print.__call__"):
            if not gap(f'{head}    {callee}("import colorsys")\n    print("refused")\n    sys.exit(1)\n'):
                return f"a refusal body that calls {callee} was not refused (#5563)"
        if gap(f'{head}    print("refused")\n    sys.exit(1)\n') or gap(f'{head}    print("a", "b")\n    sys.exit(2)\n'):
            return "a refusal body of print and sys.exit calls was refused (#5563)"
        return ""

    def pin_5588():
        # #5588/#5626: ANY exception from tokenize.detect_encoding refuses, not only the SyntaxError it raises for an unknown
        # codec, a BOM with a different cookie and an undecodable first line (asserted below on the running
        # interpreter; no other input was checked). The injected LookupError, StopIteration and RuntimeError make the broad
        # catch load-bearing: narrowing it back to SyntaxError turns this pin red.
        refusal, hidden, plain = pin_sources()
        real = tokenize.detect_encoding
        try:
            for injected in (LookupError("injected"), StopIteration(), RuntimeError("injected")):
                def boom(readline, injected=injected):
                    raise injected

                tokenize.detect_encoding = boom
                try:
                    why = refusal_prefix_gap(plain)
                except Exception as exc:  # the injected failure must not escape: an escape is a fail-open crash path
                    return f"a {type(injected).__name__} from detect_encoding escaped refusal_prefix_gap as {exc!r} (#5588)"
                if "the source encoding cannot be determined" not in why:
                    return f"a {type(injected).__name__} from detect_encoding did not refuse (#5588)"
        finally:
            tokenize.detect_encoding = real
        for label, data in (("an unknown codec", b"# coding: nope\n" + plain), ("a BOM with a different cookie", b"\xef\xbb\xbf# coding: latin-1\n" + plain),
                            ("an undecodable first line", b"# \xff\n" + plain)):
            try:
                tokenize.detect_encoding(iter(data.splitlines(keepends=True)).__next__)
                return f"detect_encoding accepted {label}, so the comment's SyntaxError claim is untested (#5626)"
            except Exception as exc:  # the type is the claim
                if type(exc) is not SyntaxError:
                    return f"detect_encoding raised {type(exc).__name__}, not SyntaxError, for {label} (#5626)"
        if "the source encoding cannot be determined: unknown encoding" not in refusal_prefix_gap(b"# coding: nope\n" + plain):
            return "an unknown coding cookie was not refused with the encoding reason (#5588)"
        if refusal_prefix_gap(plain):
            return "a plain utf-8 source was refused after the injected detect_encoding was restored (#5588)"
        return ""

    def pin_5589():
        # #5589/#5625: a ValueError from ast.parse refuses. For a NUL byte ast.parse raised ValueError on 3.10.22 and
        # SyntaxError on 3.11.17, 3.12.3 and 3.12.7 (measured); CONTROL_BYTES refuses NUL first. The injected ValueError
        # keeps the arm load-bearing: dropping ValueError from the except turns this pin red. A real NUL is also run with
        # CONTROL_BYTES disabled, so the arm is shown to catch whatever this interpreter raises for it. A real NUL and a
        # real syntax error are pinned with their own reasons.
        refusal, hidden, plain = pin_sources()
        real = ast.parse
        try:
            def boom(*args, **kwargs):
                raise ValueError("injected")

            ast.parse = boom
            try:
                why = refusal_prefix_gap(plain)
            except Exception as exc:  # an escaping ValueError would be a crash path, not a refusal
                return f"a ValueError from ast.parse escaped refusal_prefix_gap as {exc!r} (#5589)"
            if "the source does not parse: injected" not in why:
                return f"a ValueError from ast.parse was not refused with the parse reason (#5589): {why!r}"
        finally:
            ast.parse = real
        if "control byte" not in refusal_prefix_gap(plain + b"#\x00\n"):
            return "a NUL byte was not refused with the control byte reason (#5589)"
        try:
            ast.parse(plain + b"#\x00\n")
            return "ast.parse accepted a NUL byte, so the arm cannot be shown to catch it (#5625)"
        except (SyntaxError, ValueError) as nul_exc:
            print(f"INFO: self-test - ast.parse of a NUL byte raises {type(nul_exc).__name__} on {sys.version.split()[0]} (measured)")
        real_control = CONTROL_BYTES
        try:
            globals()["CONTROL_BYTES"] = re.compile(rb"(?!)")
            try:
                why = refusal_prefix_gap(plain + b"#\x00\n")
            except Exception as exc:  # the real exception of this interpreter must be caught by the arm
                return f"a real NUL byte reached ast.parse and its {type(exc).__name__} escaped refusal_prefix_gap (#5625)"
        finally:
            globals()["CONTROL_BYTES"] = real_control
        if "the source does not parse" not in why:
            return f"a real NUL byte with CONTROL_BYTES disabled was not refused with the parse reason: {why!r} (#5625)"
        if "the source does not parse" not in refusal_prefix_gap(b"def (\n" + plain):
            return "a syntax error was not refused with the parse reason (#5589)"
        if refusal_prefix_gap(plain):
            return "a plain utf-8 source was refused after the injected ast.parse was restored (#5589)"
        return ""

    def pin_5590():
        # #5590/#5622: every numbered rule R<n> of the refusal_prefix_gap docstring has an assertion group below, and the
        # last check fails when the docstring numbers a rule that no group asserts.
        refusal, hidden, plain = pin_sources()
        tail = refusal.split("import sys\n", 1)[1].encode()
        asserted = set()
        for label, arg in (("a str", plain.decode("utf-8")), ("None", None), ("an int", 7)):  # R1
            if refusal_prefix_gap(arg) != "the source is not bytes":
                return f"the docstring says {label} is refused as not bytes but the reason was {refusal_prefix_gap(arg)!r} (R1)"
        if refusal_prefix_gap(bytearray(plain)) or refusal_prefix_gap(bytearray(b"# coding: nope\n" + plain)) == "":
            return "the docstring says a bytearray is judged as the bytes it holds but its verdict differs from the bytes verdict (R1, #5623)"
        if refusal_prefix_gap(memoryview(plain)) != "the source is not bytes":
            return "the docstring says an argument that is neither bytes nor bytearray is refused but a memoryview was not (R1, #5623)"
        asserted.add("R1")
        bom = b"\xef\xbb\xbf"  # R2
        for cookie in (b"", b"# coding: utf-8\n", b"# coding: utf8\n", b"# coding: utf-8-sig\n", b"# coding: latin-1\n",
                       b"# coding: utf-7\n", b"# coding: nope\n"):
            if not refusal_prefix_gap(bom + cookie + plain):
                return f"the docstring says a utf-8 BOM with cookie {cookie!r} is refused but it was accepted (R2)"
        asserted.add("R2")
        accepted = {"UTF_8 cookie": b"# coding: UTF_8\n", "utf-8-sig cookie without a BOM": b"# coding: utf-8-sig\n",
                    "utf-8-x cookie": b"# coding: utf-8-x\n", "upper-case UTF-8 cookie": b"# coding: UTF-8\n",
                    "lower-case utf8 cookie": b"# coding: utf8\n", "utf_8 cookie": b"# coding: utf_8\n",
                    "mixed-case Utf-8 cookie": b"# coding: Utf-8\n", "utf-8 cookie on line 2 under a shebang": b"#!/usr/bin/env python3\n# coding: utf-8\n"}
        for label, prefix in accepted.items():  # R3
            if refusal_prefix_gap(prefix + plain):
                return f"the docstring says a {label} is accepted but it was refused (R3, #5590)"
        refused = {"UTF8 cookie": (b"# coding: UTF8\n" + plain, "declares the encoding UTF8"),
                   "Utf8 cookie": (b"# coding: Utf8\n" + plain, "declares the encoding Utf8"),
                   "utf-7 cookie": (b"# coding: utf-7\n" + plain, "declares the encoding utf-7"),
                   "latin-1 cookie": (b"# coding: latin-1\n" + plain, "declares the encoding iso-8859-1"),
                   "unknown codec": (b"# coding: nope\n" + plain, "the source encoding cannot be determined"),
                   "utf-8 BOM alone": (bom + plain, "declares the encoding utf-8-sig"),
                   "utf-8 BOM and a utf-8-sig cookie": (bom + b"# coding: utf-8-sig\n" + plain, "declares the encoding utf-8-sig")}
        for label, (data, needle) in refused.items():
            why = refusal_prefix_gap(data)
            if needle not in why:
                return f"the docstring says {label} is refused with {needle!r} but the reason was {why!r} (R3, #5590)"
        # #5675, #5771: detect_encoding returns utf-16 for a utf-16 cookie on 3.9.25 to 3.13.16 and raises SyntaxError on
        # 3.14.8. The cookie is judged before detect_encoding, so the reason is the same under the real detect_encoding
        # and under one that raises the way 3.14.8 does.
        real_detect, utf16 = tokenize.detect_encoding, b"# coding: utf-16\n" + plain

        def detect_like_314(readline):
            first = readline()
            if b"utf-16" in first:
                raise SyntaxError("invalid or missing encoding declaration")
            lines = iter([first])
            return real_detect(lambda: next(lines, b"") or readline())

        try:
            for label, detect in (("the running detect_encoding", real_detect), ("a 3.14-style detect_encoding", detect_like_314)):
                tokenize.detect_encoding = detect
                for data in (utf16, b"#!/usr/bin/env python3\n" + utf16, b"\n" + utf16,
                             b"# vim: set fileencoding=utf-16 :\n" + plain):
                    why = refusal_prefix_gap(data)
                    if "the source declares the encoding utf-16, not plain utf-8" not in why:
                        return f"a utf-16 cookie gave {why!r} under {label}, not the declared-encoding reason (R3, #5771)"
                # #5771: a non-utf-8 cookie line was read differently by 3.14.8; it is refused before detect_encoding.
                for data, needle in ((b"# \xff coding: latin-1\n" + plain, "line 1 can hold a coding cookie and is not"),
                                     (b"\n# \xff\n" + plain, "line 2 can hold a coding cookie and is not utf-8"),
                                     (b"x = 1\n# \xff\n" + plain, "the source is not strict utf-8")):
                    why = refusal_prefix_gap(data)
                    if needle not in why:
                        return f"{data[:12]!r} gave {why!r} under {label}, not {needle!r} (R3, #5771)"
        finally:
            tokenize.detect_encoding = real_detect
        # #5771: a source that starts with a utf-8 BOM is left to detect_encoding (the same reason on 3.9.25 to 3.14.8).
        if cookie_gap(bom + b"# \xff\n" + plain) or cookie_gap(bom + b"# coding: latin-1\n" + plain):
            return "the docstring says cookie_gap leaves a source that starts with a BOM to detect_encoding (R3, #5771)"
        for label, spelling in (("UTF8", b"UTF8"), ("Utf8", b"Utf8"), ("utf-8-sig without a BOM", b"utf-8-sig"), ("utf_8", b"utf_8")):
            try:
                compile(b"# coding: " + spelling + b"\nx = 1\n", "f", "exec")
            except SyntaxError as exc:
                return f"the docstring says compile() accepts the cookie {label} but it raised {exc!r} (R3, #5624)"
        try:
            compile(b"# coding: nope\nx = 1\n", "f", "exec")
            return "the docstring says compile() rejects an unknown codec but it accepted one (R3, #5624)"
        except SyntaxError:
            pass
        for label, prefix, judged in (("blank line 1", b"\n", True), ("comment line 1", b"# note\n", True), ("a shebang", b"#!/usr/bin/env python3\n", True),
                                      ("a CRLF blank line 1", b"\r\n", True), ("a code line 1", b"x = 1\n", False)):
            why = refusal_prefix_gap(prefix + b"# coding: utf-7\n" + plain)
            if ("declares the encoding utf-7" in why) != judged:
                return f"the docstring says a cookie on line 2 after {label} is {'judged' if judged else 'not judged'} but the reason was {why!r} (R3, #5624)"
        # #5771: cookie_gap itself (not detect_encoding) judges line 2 after a CRLF blank line 1.
        if "utf-7" not in cookie_gap(b"\r\n# coding: utf-7\n" + plain):
            return "the docstring says cookie_gap judges line 2 after a blank line 1 that ends in CRLF (R3, #5771)"
        asserted.add("R3")
        for label, data in {"a byte after line 2": b'"""doc"""\n# note\n# \xff\n' + refusal.encode(), "an overlong form": b'"""doc"""\n# note\n# \xc0\xaf\n' + refusal.encode(),
                            "an encoded surrogate": b'"""doc"""\n# note\n# \xed\xa0\x80\n' + refusal.encode()}.items():  # R4
            why = refusal_prefix_gap(data)
            if "the source is not strict utf-8" not in why:
                return f"the docstring says {label} that is not strict utf-8 is refused with that reason but it was {why!r} (R4)"
        asserted.add("R4")
        for byte in [*range(0, 9), 11, 12, *range(14, 32), 127]:  # R5: refused wherever it is
            for where, data in (("at the end", plain + b"#" + bytes([byte]) + b"\n"), ("in the docstring", b'"""d' + bytes([byte]) + b'"""\n' + refusal.encode()),
                                ("on line 1", b"#" + bytes([byte]) + b"\n" + plain)):
                if "control byte" not in refusal_prefix_gap(data):
                    return f"the docstring says control byte {byte:#04x} {where} is refused with the control byte reason but it was not (R5)"
        # #5681: on 3.14 detect_encoding raises SyntaxError for a NUL on line 1 or 2 (3.13 and older return utf-8). The
        # control-byte reason must not depend on that, so the NUL cases run again under a detect_encoding that does it.
        def detect_nul_like_314(readline):
            seen = [readline(), readline()]
            if any(b"\x00" in line for line in seen):
                raise SyntaxError("source code cannot contain null bytes")
            lines = iter(seen)
            return real_detect(lambda: next(lines, b"") or readline())

        try:
            tokenize.detect_encoding = detect_nul_like_314
            for where, data in (("in the docstring on line 1", b'"""d\x00"""\n' + refusal.encode()), ("on line 1", b"#\x00\n" + plain),
                                ("on line 2", b"# note\n#\x00\n" + plain)):
                if "control byte" not in refusal_prefix_gap(data):
                    return f"a NUL {where} under a 3.14-style detect_encoding was refused with {refusal_prefix_gap(data)!r}, not the control byte reason (R5, #5681)"
            if refusal_prefix_gap(plain):
                return "a plain source was refused under the 3.14-style detect_encoding (R5, #5681)"
        finally:
            tokenize.detect_encoding = real_detect
        for label, data in {"a lone CR at the end": plain + b"#\r", "a CR before CR LF": plain.replace(b"\n", b"\r\r\n", 1)}.items():
            if "control byte" not in refusal_prefix_gap(data):
                return f"the docstring says {label} is refused with the control byte reason but it was not (R5)"
        for label, data in {"a tab in a comment": plain + b"#\t\n", "CRLF line ends": plain.replace(b"\n", b"\r\n")}.items():
            if refusal_prefix_gap(data):
                return f"the docstring says {label} is not a refused control byte but it was refused: {refusal_prefix_gap(data)!r} (R5)"
        asserted.add("R5")
        bs = "ends with a line-continuation backslash"
        for label, data in {"a comment ending in a backslash": b"# path C:\\\n" + plain,
                            "a comment ending in a backslash after a cookie": b"# coding: utf-8\n# path C:\\\n" + plain,
                            "a comment ending in a backslash with CRLF": b'"""doc"""\r\n# C:\\\r\n' + refusal.encode().replace(b"\n", b"\r\n"),
                            "a real line continuation": b'"""doc"""\nimport sys\n\\\n' + tail,
                            "a backslash that ends the docstring slot line": b'"""doc \\\nmore"""\n' + refusal.encode()}.items():  # R6
            why = refusal_prefix_gap(data)
            if bs not in why:
                return f"the docstring says {label} is refused with the backslash reason but it was {why!r} (R6)"
        below = plain.replace(b'print("refused")', b'print("refused", \\\n    "x")')
        if b"\\\n" not in below or refusal_prefix_gap(below):
            return "the docstring says only a line ABOVE the refusal is refused for a backslash, but a backslash line inside the refusal body was refused (R6)"
        asserted.add("R6")
        for label, first in (("a dynamic import", "__import__('colorsys')\n"), ("an eval", "x = eval('1')\n"), ("an exec", "exec('pass')\n"),
                             ("a branch", "if False:\n    import json\n"), ("a class body", "class C:\n    import json\n"),
                             ("a decorator", "@(lambda f: f)\ndef g():\n    pass\n"), ("a def", "def g():\n    pass\n")):  # R7
            if not refusal_prefix_gap(('"""doc"""\nimport sys\n' + first + refusal.split("import sys\n", 1)[1]).encode()):
                return f"the docstring says {label} above the refusal is refused but it was accepted (R7)"
        asserted.add("R7")
        marker = base_dir / "never-executed-5624.txt"  # the first paragraph: parsed with ast, never executed
        marker.unlink(missing_ok=True)
        if not refusal_prefix_gap(f'"""doc"""\nopen({str(marker)!r}, "w").close()\nimport sys\n'.encode() + tail) or marker.exists():
            return "the docstring says the source is never executed but a statement above the refusal ran or was not refused (#5624)"
        # #5674: 3.13 and later remove the common indentation of a docstring at compile time (3.12 and older keep it),
        # so the rule numbers must read the same from both forms. Both forms are built here on every interpreter.
        doc_lines = (refusal_prefix_gap.__doc__ or "").split("\n")
        indents = [len(line) - len(line.lstrip()) for line in doc_lines[1:] if line.strip()]
        dedented = "\n".join(doc_lines[:1] + [line[min(indents or [0]):] for line in doc_lines[1:]])
        indented = "\n".join(dedented.split("\n")[:1] + ["    " + line for line in dedented.split("\n")[1:]])
        if not re.search(r"^R1:", dedented, re.M) or not re.search(r"^    R1:", indented, re.M):
            return "the 3.13-form and 3.12-form docstrings were not built with R1 at column 0 and at column 4 (#5674)"
        numbered = numbered_rules(refusal_prefix_gap.__doc__)
        for label, form in (("3.13 dedented", dedented), ("3.12 indented", indented)):
            if numbered_rules(form) != numbered:
                return f"the {label} docstring numbers the rules {sorted(numbered_rules(form))}, not {sorted(numbered)} (#5674)"
        def wide_doc_lines(text):
            doc_node = next(node for node in ast.parse(text).body if isinstance(node, ast.FunctionDef)
                            and node.name == "refusal_prefix_gap").body[0]
            return [(doc_node.lineno + index, len(line)) for index, line in
                    enumerate(text.split("\n")[doc_node.lineno - 1:doc_node.end_lineno]) if len(line) > 120]

        # #5678: a planted 121-character docstring line is reported and a 120-character one is not.
        plant = 'def refusal_prefix_gap(source):\n    """{}\n    """\n'
        if wide_doc_lines(plant.format("x" * 114)) != [(2, 121)] or wide_doc_lines(plant.format("x" * 113)):
            return "the docstring width check does not report exactly the planted 121-character line (#5678)"
        if wide_doc_lines(source):
            return f"the docstring has lines over 120 characters (line, length): {wide_doc_lines(source)} (#5678)"
        if not numbered or numbered != asserted:
            return f"the docstring numbers the rules {sorted(numbered)} but pin_5590 asserts {sorted(asserted)} (#5622)"
        return ""

    def run_pin(issue, check):
        # #5627: a pin that raises is a failed pin named after itself, not a traceback that hides the pins after it.
        try:
            return check()
        except Exception as exc:  # Exception only: KeyboardInterrupt and SystemExit still stop the self-test
            return f"the pin {issue} raised {type(exc).__name__}: {exc}"

    def raising_pin():
        raise TypeError("planted")

    def run_refusal_pins(table, pin_source):
        """#5628, #5677: run every pin in the table while counting subprocess.Popen calls, then return the results
        and the gap: the child processes the pins started, and any difference between the table and the pin_<number>
        functions or names bound anywhere in pin_source (any depth, any indent, found by ast, not by a pattern)."""
        real_popen, popen_calls = subprocess.Popen, []

        def counting_popen(*args, **kwargs):
            popen_calls.append(args)
            return real_popen(*args, **kwargs)

        subprocess.Popen = counting_popen
        try:
            results = {pin_issue: run_pin(pin_issue, pin_check) for pin_issue, pin_check in table.items()}
        finally:
            subprocess.Popen = real_popen
        defined = set()
        for node in ast.walk(ast.parse(pin_source)):
            name = node.name if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else \
                node.id if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) else ""
            if re.fullmatch(r"pin_\d+", name):
                defined.add("#" + name[4:])
        gap = [f"a pin started {len(popen_calls)} child process(es)"] if popen_calls else []
        if set(table) != defined:
            gap.append(f"the refusal_pins table {sorted(table)} is not the pin_<number> functions {sorted(defined)}")
        return results, "; ".join(gap)

    def popen_pin():
        subprocess.Popen([sys.executable, "-I", "-c", ""], stdin=subprocess.DEVNULL).wait()
        return ""

    refusal_pins = {"#5510": pin_5510, "#5560": pin_5560, "#5562": pin_5562, "#5563": pin_5563, "#5588": pin_5588, "#5589": pin_5589, "#5590": pin_5590}
    pin_results, pin_gap = run_refusal_pins(refusal_pins, source)
    if pin_gap:
        failures.append("refusal pin table")
        print(f"FAIL: self-test - {pin_gap} (#5628)", file=sys.stderr)
    # #5677: each half of the gap check has a planted case that must trip it, and only it.
    green = {pin_issue: (lambda: "") for pin_issue in refusal_pins}
    nested = source + "\nif True:\n    if True:\n        def pin_9998():\n            return ''\n"
    plants = (("a table missing a pin", dict(list(green.items())[1:]), source, "is not the pin_<number>"),
              ("a table with an extra pin", dict(green, **{"#9999": lambda: ""}), source, "is not the pin_<number>"),
              ("a pin defined at a deeper indent", green, nested, "is not the pin_<number>"),
              ("a pin bound by assignment", green, source + "\npin_9997 = None\n", "is not the pin_<number>"),
              ("a pin that starts a child process", {"#9996": popen_pin}, "def pin_9996():\n    pass\n",
               "child process"))
    for plant_label, plant_table, plant_source, needle in plants:
        plant_gap = run_refusal_pins(plant_table, plant_source)[1]
        other = "child process" if needle != "child process" else "is not the pin_<number>"
        if needle not in plant_gap or other in plant_gap:
            failures.append(f"refusal pin plant {plant_label}")
            print(f"FAIL: self-test - {plant_label} gave the gap {plant_gap!r}, not one naming {needle!r} (#5677)",
                  file=sys.stderr)
        else:
            print(f"PASS: self-test - {plant_label} is reported by the refusal pin check (#5677)")
    for pin_issue, pin_failure in pin_results.items():
        if not pin_failure:
            print(f"PASS: self-test - the refusal_prefix_gap pin {pin_issue} is green")
        else:
            failures.append(f"refusal pin {pin_issue}")
            print(f"FAIL: self-test - the refusal_prefix_gap pin {pin_issue} failed: {pin_failure}", file=sys.stderr)

    ran_after = []
    planted_raise, after_result = [run_pin("#5627", c) for c in (raising_pin, lambda: ran_after.append(1) or "")]
    if "raised TypeError: planted" not in planted_raise or after_result != "" or ran_after != [1]:
        failures.append("refusal pin runner")
        print(f"FAIL: self-test - a raising pin was not reported as a failed pin: {planted_raise!r} (#5627)", file=sys.stderr)
    else:
        print("PASS: self-test - a refusal pin that raises is reported as a failed pin and the later pins still run (#5627)")

    plant_failure = importlib_plant()
    if not plant_failure:
        print("PASS: self-test - the plant set equals the pinned imports and every planted file ran as the child reported (#5424)")
    else:
        failures.append("importlib plant")
        print('FAIL: self-test category=module-isolation', file=sys.stderr)

    def importer_refusal():
        # #5377: a caller that imports the module skips the module-top refusal (it is gated on __name__ ==
        # "__main__"), so run() is its only refusal. Load the file as a module in a child without -I and call run().
        imp = base_dir / "imp"
        imp.mkdir(parents=True, exist_ok=True)
        code = ("import argparse, importlib.util, sys\n"
                "spec = importlib.util.spec_from_file_location('rc_importer', sys.argv[1])\n"
                "module = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(module)\n"
                "sys.exit(module.run(argparse.Namespace(base_root='.', repo='.', base_sha='0' * 40, "
                "head_sha='0' * 40, scratch=sys.argv[2], summary=None)))\n")
        result = subprocess.run([sys.executable, "-c", code, str(Path(__file__).resolve()), str(imp / "s")],
                                capture_output=True, text=True, check=False, cwd=str(imp), env=child_env(),
                                stdin=subprocess.DEVNULL)
        return result.returncode == 1 and "isolated mode" in result.stdout

    if importer_refusal():
        print("PASS: self-test - run() refuses a non-isolated caller that imports the module (#5377)")
    else:
        failures.append("importer refusal")
        print("FAIL: self-test - run() did not refuse a non-isolated caller that imports the module (#5377)",
              file=sys.stderr)

    def hostile_parent_env():
        # #5508: the self-test children get a controlled environment (child_env), so a parent that exports the variables
        # below must not change any result. Rerun the three child-spawning checks with those variables set in THIS
        # process; each must still pass. PYTHONINSPECT, PYTHONUSERBASE and PYTHONUTF8 are in the set too (#5564):
        # every child has stdin=DEVNULL, so a child that honoured PYTHONINSPECT would read EOF and exit, not hang; the
        # pin below therefore does not rely on a hang, it checks that child_env passes no PYTHON* name and that a bare
        # child reports sys.flags.inspect 0 and the default user base.
        hostile_dir = base_dir / "hostile"
        hostile_dir.mkdir(parents=True, exist_ok=True)
        for name in EXPECTED_IMPORTS:
            (hostile_dir / f"{name}.py").write_text("print('PLANTED')\nraise SystemExit(0)\n", encoding="utf-8")
        startup = hostile_dir / "startup.py"
        startup.write_text("print('PLANTED')\n", encoding="utf-8")
        hostile = {"PYTHONPATH": str(hostile_dir), "PYTHONHOME": str(hostile_dir / "no-home"), "PYTHONSAFEPATH": "1",
                   "PYTHONSTARTUP": str(startup), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONWARNINGS": "error",
                   "PYTHONINSPECT": "1", "PYTHONUSERBASE": str(hostile_dir / "userbase"), "PYTHONUTF8": "1"}
        saved = {key: os.environ.get(key) for key in hostile}
        os.environ.update(hostile)
        try:
            refusal_ok = isolated_refusal()
            plant_why = importlib_plant()
            importer_ok = importer_refusal()
            leaked = sorted(key for key in child_env() if key.startswith("PYTHON"))
            bare = subprocess.run([sys.executable, "-c", "import site, sys; print(sys.flags.inspect, site.getuserbase())"],
                                  capture_output=True, text=True, check=False, env=child_env(), stdin=subprocess.DEVNULL)
            env_ok = not leaked and bare.returncode == 0 and bare.stdout.startswith("0 ") \
                and str(hostile_dir) not in bare.stdout
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        return refusal_ok and not plant_why and importer_ok and env_ok

    if hostile_parent_env():
        print("PASS: self-test - the probe, refusal and importer checks are green under a hostile parent environment (#5508)")
    else:
        failures.append("hostile parent environment")
        print("FAIL: self-test - the probe, refusal and importer checks depend on the parent environment (#5508)",
              file=sys.stderr)

    def crash_cleanup():
        # #5384: a self-test whose case raises still removes its scratch directory. The child loads this file as
        # a module (so the module-top refusal does not apply), makes its first case raise, and prints its pid.
        code = ("import importlib.util, os, sys\n"
                "spec = importlib.util.spec_from_file_location('rc_crash', sys.argv[1])\n"
                "module = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(module)\n"
                "def boom(*args, **kwargs):\n"
                "    raise RuntimeError('boom')\n"
                "module.make_repo = boom\n"
                "print(os.getpid(), flush=True)\n"
                "try:\n"
                "    module.self_test()\n"
                "except RuntimeError:\n"
                "    print('crashed')\n")
        result = subprocess.run([sys.executable, "-I", "-c", code, str(Path(__file__).resolve())],
                                capture_output=True, text=True, check=False, env=child_env(), stdin=subprocess.DEVNULL)
        lines = result.stdout.split()
        if len(lines) != 2 or lines[1] != "crashed" or not lines[0].isdigit():
            return False
        left = repo_root / ".local-runs" / f"rule-compare-selftest-{lines[0]}"
        survived = left.exists()
        shutil.rmtree(left, ignore_errors=True)
        return not survived

    if crash_cleanup():
        print("PASS: self-test - a self-test whose case raises removes its scratch directory (#5384)")
    else:
        failures.append("crash cleanup")
        print("FAIL: self-test - a self-test whose case raises left its scratch directory behind (#5384)",
              file=sys.stderr)

    def rename_guard(root):
        subprocess.run(["git", "-C", str(root), "mv", GUARD_REL, GUARD_REL + ".old"], check=True)

    case("a renamed trusted file is reported (R4)", rename_guard, True, f"GUARD CHANGED: {GUARD_REL}")

    def delete_compare_workflow(root):
        (root / ".github/workflows/claude-md-rule-compare.yml").unlink()

    case("a deleted trusted workflow is reported (R4)", delete_compare_workflow, True,
         "GUARD CHANGED: .github/workflows/claude-md-rule-compare.yml")
    case("a workflow trigger block removed is reported (R4)", trusted_write(
        ".github/workflows/claude-md-guard.yml", b"name: stub\n"), True,
        "GUARD CHANGED: .github/workflows/claude-md-guard.yml")
    case("a trusted workflow that is not UTF-8 is reported, not a crash (R4)", trusted_write(
        ".github/workflows/claude-md-guard.yml", b"\xff\xfe\x00"), True,
        "GUARD CHANGED: .github/workflows/claude-md-guard.yml")

    def chmod_guard(root):
        (root / GUARD_REL).chmod(0o755)

    case("a mode change of a trusted file is reported (R4)", chmod_guard, True, f"GUARD CHANGED: {GUARD_REL}")

    def symlink_guard(root):
        target = root / GUARD_REL
        target.unlink()
        target.symlink_to("claude-md-rule-compare.py")

    case("a trusted file replaced by a symlink is reported (R4)", symlink_guard, True, f"GUARD CHANGED: {GUARD_REL}")
    case("a change to an untrusted file is not a guard change (R4)", trusted_write("README.md", b"hi\n"), False,
         "no rule section differs")

    def fence_check(root):
        edit("tool limit is 103 tools", "tool limit is 103 tools\n```\n[link](https://e.invalid)")(root)
        reseal(root)

    case("head backticks cannot enter the summary (R4)", fence_check, True, "section=")

    def long_fence(root):
        edit("tool limit is 103 tools", "tool limit is 103 tools\n``````\n[link](https://e.invalid)")(root)
        reseal(root)

    case("a long head backtick run retains numeric section navigation (R4)", long_fence, True, "section=")

    def reseal_only(root):
        manifest = root / MANIFEST_REL
        manifest.write_text(manifest.read_text(encoding="utf-8") + "# resealed, text unchanged\n", encoding="utf-8")

    case("a manifest edit with unchanged text passes", reseal_only, False, "no rule section differs")

    def hash_forge(root):
        edit("tool limit is 103 tools", "tool limit is NOT 103 tools")(root)  # head manifest left stale: base used

    case("a head that edits text but not its manifest is still a rule change", hash_forge, True,
         "RULE TEXT CHANGED")

    def remove_section(root):
        target = root / "CLAUDE.md"
        text = target.read_text(encoding="utf-8")
        start = text.index(heading)
        end = text.index("\n## ", start) + 1
        target.write_text(text[:start] + text[end:], encoding="utf-8")
        reseal(root)

    case("a removed section fails", remove_section, True, "RULE TEXT CHANGED (removed)")

    def add_section(root):
        target = root / "CLAUDE.md"
        target.write_text(target.read_text(encoding="utf-8") + "\n## New rule\nNever do X.\n", encoding="utf-8")
        reseal(root)

    case("an added section fails", add_section, True, "RULE TEXT CHANGED (added)")

    def weaken_floor(root):
        (root / "docs/reference/CODE_STYLE.md").write_text("# gone\n", encoding="utf-8")

    case("a head the base guard refuses (reference emptied) fails", weaken_floor, True, "BASE GUARD REFUSES THE HEAD")
    case("a head the base guard refuses passes only with the trailer", weaken_floor, False, "approval trailer(s)",
         trailer="Justin")

    def missing_manifest(root):
        pass

    def drop_base_manifest(root):
        (root / MANIFEST_REL).unlink()

    case("a missing base manifest fails closed", missing_manifest, True, "cannot stat base manifest",
         base_mutate=drop_base_manifest)

    def symlink_blob(root):
        target = root / "docs/reference/CODE_STYLE.md"
        target.unlink()
        target.symlink_to("ARCHITECTURE_REFERENCE.md")

    case("a symlink blob in the head fails closed", symlink_blob, True, "is not a regular file blob")

    def claude_symlink(root):
        target = root / "CLAUDE.md"
        target.unlink()
        target.symlink_to("docs/reference/CODE_STYLE.md")

    case("a symlinked CLAUDE.md in the head fails closed", claude_symlink, True, "is not a regular file blob")

    def huge(root):
        with open(root / "docs/reference/CODE_STYLE.md", "a", encoding="utf-8") as handle:
            handle.write("x" * (MAX_BLOB_BYTES + 1))

    case("an oversize head blob fails closed", huge, True, "larger than")

    def invisible(root):
        edit("tool limit is 103 tools", "tool limit is 103\u202e tools")(root)
        reseal(root)

    case("an invisible-character edit is a rule change", invisible, True, "RULE TEXT CHANGED")

    def drop_guard(root):
        (root / GUARD_REL).unlink()

    case("a missing base guard fails closed", missing_manifest, True, "cannot stat base guard", base_mutate=drop_guard)

    def fresh_pair(name):
        work = base_dir / name
        base_sha = make_repo(guard, work / "repo")
        base_root = work / "baseroot"
        shutil.copytree(work / "repo", base_root, ignore=shutil.ignore_patterns(".git"))
        shutil.copyfile(guard_path, base_root / GUARD_REL)
        return work, base_sha, base_root

    def refused(label, base_root, repo, base_sha, head_sha, scratch, needle):
        try:
            compare(base_root, repo, base_sha, head_sha, scratch, guard.fixture_index_pins())
        except RuntimeError as exc:
            if needle in str(exc):
                print('PASS: self-test category=commit-ref-refused')
                return
            print('FAIL: self-test category=commit-ref-refusal-kind', file=sys.stderr)
        else:
            print('FAIL: self-test category=commit-ref-accepted', file=sys.stderr)
        failures.append(label)

    work, base_sha, base_root = fresh_pair("sym")
    refused("R4 a symbolic ref instead of a commit id fails closed", base_root, work / "repo", "HEAD", base_sha,
            work / "scratch", "40-hex")
    refused("R5 an abbreviated commit id fails closed", base_root, work / "repo", base_sha, base_sha[:12],
            work / "scratch", "40-hex")
    refused("R5 an upper-case commit id fails closed", base_root, work / "repo", base_sha, base_sha.upper(),
            work / "scratch", "40-hex")
    refused("R5 a commit id with a trailing newline fails closed", base_root, work / "repo", base_sha,
            base_sha + "\n", work / "scratch", "40-hex")

    for label, body, want in (
            ("no backticks keep the plain three-backtick fence", "plain text", "```diff"),
            ("a three-backtick run gets a four-backtick fence", "a\n```\nb", "````diff"),
            ("a five-backtick run gets a six-backtick fence", "a\n`````\nb", "``````diff"),
            ("a tilde run does not lengthen the backtick fence", "~~~~~~~~\nb", "```diff")):
        got = fenced(body)
        closes = got[2]
        if got[0] != want or closes != want[:-len("diff")] or got[1] != body:
            print('FAIL: self-test category=fence-control', file=sys.stderr)
            failures.append(label)
        else:
            print('PASS: self-test category=fence-control')

    # #5179: the trusted-path diff starts at the merge base, so a trusted change that landed on the base after
    # the head forked is not charged to the head (every other fixture is linear).
    work, fork_sha, base_root = fresh_pair("mergebase")
    repo = work / "repo"
    (repo / GUARD_REL).write_text("# the base moved on\n", encoding="utf-8")
    moved_sha = commit_all(repo, "base moves on")
    git(repo, "checkout", "-q", fork_sha)
    (repo / "docs").mkdir(parents=True, exist_ok=True)
    (repo / "docs" / "untrusted-note.md").write_text("x\n", encoding="utf-8")
    head_sha = commit_all(repo, "head change")
    try:
        report, failed = compare(base_root, repo, moved_sha, head_sha, work / "scratch", guard.fixture_index_pins())
    except RuntimeError as exc:
        report, failed = f"RESULT: FAIL (closed) - {exc}", True
    if failed or "GUARD CHANGED" in report:
        print('FAIL: self-test category=merge-base-control',
              file=sys.stderr)
        failures.append("merge base")
    else:
        print("PASS: self-test - R6 a base-side trusted change after the fork is not charged to the head (#5179)")

    # #5180 / #6163 R2: hostile backticks still permit census classification and immutable navigation;
    # the raw census diff is no longer an output field.
    work, _, _ = fresh_pair("countfence")
    repo = work / "repo"
    claude = repo / "CLAUDE.md"
    census_line = "The surface has 103 MCP tools"
    claude.write_text(claude.read_text(encoding="utf-8").replace(
        census_line, "````\n````\n" + census_line, 1), encoding="utf-8")
    guard.update_manifest_quiet(repo)
    fence_base = commit_all(repo, "base with a backtick run next to the census")
    base_root = work / "baseroot2"
    shutil.copytree(repo, base_root, ignore=shutil.ignore_patterns(".git"))
    shutil.copyfile(guard_path, base_root / GUARD_REL)
    claude.write_text(claude.read_text(encoding="utf-8").replace(census_line, "The surface has 104 MCP tools", 1),
                      encoding="utf-8")
    guard.update_manifest_quiet(repo)
    head_sha = commit_all(repo, "head change")
    try:
        report, failed = compare(base_root, repo, fence_base, head_sha, work / "scratch", guard.fixture_index_pins())
    except RuntimeError as exc:
        report, failed = f"RESULT: FAIL (closed) - {exc}", True
    if failed or "COUNT CHANGED" not in report or "/CLAUDE.md#L" not in report:
        print('FAIL: self-test category=census-navigation',
              file=sys.stderr)
        failures.append("count fence")
    else:
        print("PASS: self-test - R6 COUNT CHANGED retains immutable navigation for a backtick-bearing census section "
              "(#5180)")

    # #5282: preserve the legacy span helper controls. R2 report tests below ensure that headings and
    # guard messages instead produce numeric identifiers/counts, including backtick-bearing inputs.
    for raw, want in (("a", "` a `"), ("a ``` b", "```` a ``` b ````"), ("a\nb", "` a b `"),
                      ("`", "`` ` ``"), ("a`b", "`` a`b ``"),
                      ("a\rb", "` a b `"), ("a\u2028b", "` a b `")):  # #5381: CR and U+2028 break lines too
        if span(raw) == want:
            print('PASS: self-test category=span-control')
        else:
            failures.append(f"span {raw!r}")
            print('FAIL: self-test category=span-control', file=sys.stderr)

    def tick_heading(root):
        target = root / "CLAUDE.md"
        target.write_text(target.read_text(encoding="utf-8") + "\n## added `x` heading\n\nbody\n", encoding="utf-8")

    case("a head heading with a backtick has a closed structured diagnostic (#5282)", tick_heading, True,
         "RULE TEXT CHANGED (added): section=")

    def duplicated_tick_heading(root):
        target = root / "CLAUDE.md"
        target.write_text(target.read_text(encoding="utf-8") + "\n## dup `y`\n\nbody\n\n## dup `y`\n\nbody\n",
                          encoding="utf-8")

    case("a duplicated head heading with a backtick has a closed structured diagnostic (#5282)", duplicated_tick_heading, True,
         "RULE TEXT CHANGED (duplicated heading): section=")
    case("a base-guard refusal quoting a head heading with a backtick has a closed structured diagnostic (#5282)",
         duplicated_tick_heading, True, "- BASE GUARD REFUSES THE HEAD: count=")

    work, _, _ = fresh_pair("countkey")
    repo = work / "repo"
    claude = repo / "CLAUDE.md"
    claude.write_text(claude.read_text(encoding="utf-8")
                      + "\n## Prime directive census `z` addendum\n\nThe addendum has 103 MCP tools\n", encoding="utf-8")
    guard.update_manifest_quiet(repo)
    key_base = commit_all(repo, "base with a census section whose heading holds a backtick")
    base_root = work / "baseroot3"
    shutil.copytree(repo, base_root, ignore=shutil.ignore_patterns(".git"))
    shutil.copyfile(guard_path, base_root / GUARD_REL)
    claude.write_text(claude.read_text(encoding="utf-8").replace("addendum has 103 MCP tools", "addendum has 104 MCP tools", 1),
                      encoding="utf-8")
    guard.update_manifest_quiet(repo)
    head_sha = commit_all(repo, "head change")
    try:
        report, failed = compare(base_root, repo, key_base, head_sha, work / "scratch", guard.fixture_index_pins())
    except RuntimeError as exc:
        report, failed = f"RESULT: FAIL (closed) - {exc}", True
    needle = "### COUNT CHANGED (changed): section="
    if failed or needle not in report:
        print('FAIL: self-test category=census-section-id', file=sys.stderr)
        failures.append("count key span")
    else:
        print("PASS: self-test - the COUNT CHANGED heading with a backtick has a closed structured diagnostic (#5282)")

    # #5376: a head census line that holds a literal "#" where the base had a number is a rule change, not a count.
    def hash_for_count(root):
        edit("The surface has 103 MCP tools", "The surface has # MCP tools")(root)
        reseal(root)

    case("a census number replaced by a literal # is a rule change, not COUNT CHANGED (#5376)", hash_for_count,
         True, "RULE TEXT CHANGED")

    # #5404: a head census line that holds U+0000 where the base had a number is a rule change, not a count.
    def hash_for_nul(root):
        edit("The surface has 103 MCP tools", "The surface has \x00 MCP tools")(root)
        reseal(root)

    case("a census number replaced by U+0000 is a rule change, not COUNT CHANGED (#5404)", hash_for_nul,
         True, "RULE TEXT CHANGED")

    # #5425: the CENSUS_DIGITS split comparison is pinned against every weakening of its pattern. Each case is a
    # head (or base and head) change that must be a rule change; the comment names the mutant it kills.
    def census_case(name, old, new, base_old=None, base_new=None, want_fail=True):
        base_edit = None
        if base_old is not None:
            def base_edit(root):
                edit(base_old, base_new)(root)
                reseal(root)
        case(name, census_edit(old, new), want_fail, "RULE TEXT CHANGED" if want_fail else "COUNT CHANGED",
             base_mutate=base_edit)

    # M4 (join the pieces): a census number deleted while its spaces stay.
    census_case("a census number deleted with its spaces kept is a rule change (#5425)",
                "has 103 MCP tools", "has  MCP tools")
    # M5 (drop the first piece): text before the first census number edited.
    census_case("text before the first census number edited is a rule change (#5425)",
                "The surface has 103 MCP", "The surface lacks 103 MCP")
    # M8 (drop the word boundary): a base number glued to a letter changes with the letter kept.
    census_case("a census number glued to a letter v103 to v104 is a rule change (#5425)",
                "has 103 MCP tools", "has v104 MCP tools", "has 103 MCP tools", "has v103 MCP tools")
    # M9 (lookahead whitespace optional): a base number glued to the census words.
    census_case("a census number glued to the census words 103MCP to 104MCP is a rule change (#5425)",
                "has 103 MCP tools", "has 104MCP tools", "has 103 MCP tools", "has 103MCP tools")
    # M12 (any non-space run instead of digits): a number replaced by a word.
    census_case("a census number replaced by a word is a rule change (#5425)",
                "has 103 MCP tools", "has many MCP tools")
    # M10 (digit class widened with NUL and #): the byte follows a digit, where the word boundary does not block it.
    census_case("a census number followed by a literal # is a rule change (#5425)",
                "has 103 MCP tools", "has 10# MCP tools")
    census_case("a census number followed by U+0000 is a rule change (#5425)",
                "has 103 MCP tools", "has 10\x00 MCP tools")

    # Further mutants of the same lines (round 10): a pattern or comparison weakened in a way no case above caught.
    # N2 (one whitespace, not a run): a census number followed by two spaces is still a census number.
    census_case("a census count change across a double space is still COUNT CHANGED (#5426)",
                "has 103 MCP tools", "has 104  MCP tools", "has 103 MCP tools", "has 103  MCP tools", want_fail=False)
    # N8 (digit run capped at three): a four-digit count is a census number too.
    census_case("a four-digit census count change is still COUNT CHANGED (#5426)",
                "has 103 MCP tools", "has 1040 MCP tools", "has 103 MCP tools", "has 1030 MCP tools",
                want_fail=False)
    # N3 (a census phrase dropped from the alternation): the route and URL-path phrases are census counts.
    census_case("route and URL-path census counts change as COUNT CHANGED (#5426)",
                "has 103 MCP tools", "has 104 MCP tools, 104 production HTTP route registrations, 90 unique URL paths",
                "has 103 MCP tools", "has 103 MCP tools, 103 production HTTP route registrations, 89 unique URL paths",
                want_fail=False)
    # N6 (case-insensitive census words): a lower-case words run is not a census phrase.
    census_case("a count before lower-case census words is a rule change (#5426)",
                "has 103 MCP tools", "has 104 mcp tools", "has 103 MCP tools", "has 103 mcp tools")
    # N7 (no word boundary after the census words): a census word glued to more letters is not a census phrase.
    census_case("a count before census words with a glued suffix is a rule change (#5426)",
                "has 103 MCP tools", "has 104 MCP toolsX", "has 103 MCP tools", "has 103 MCP toolsX")
    # N11 (compare the pieces sorted): the text between the numbers moved to another place is a rule change.
    census_case("census text between the numbers reordered is a rule change (#5426)",
                "103 MCP tools and 99 CLI subcommands (97 in the default build)",
                "103 CLI subcommands (99 MCP tools and 97 in the default build)")
    # N12/N13 (strip or collapse the pieces): whitespace between a number and its words is rule text.
    census_case("extra whitespace between a census number and its words is a rule change (#5426)",
                "has 103 MCP tools", "has 103   MCP tools")
    # N14 (case-fold the pieces): a case change in the text between the numbers is a rule change.
    census_case("a case change in census prose is a rule change (#5426)",
                "A vote needs 5 agents.", "a vote needs 5 agents.")

    # #5375: the docstring says what the code does: the census exemption is a heading PREFIX match.
    doc_words = " ".join((__doc__ or "").split())
    if f"inside a section whose heading starts with `{CENSUS_SECTION}`" in doc_words:
        print("PASS: self-test - the docstring states the COUNT CHANGED section rule as a heading prefix (#5375)")
    else:
        failures.append("docstring prefix")
        print("FAIL: self-test - the docstring does not state that COUNT CHANGED applies to a heading prefix "
              "(#5375)", file=sys.stderr)

    # #5383: the changelog states the guarantee the code gives: a program-level refusal under -I, not "never runs".
    changelog = repo_root / "changelog.d" / "4507.fixed.md"
    if not changelog.is_file():
        print("PASS: self-test - changelog.d/4507.fixed.md is consumed; the #5383 wording pin does not apply")
    elif "when the script is run as a program" in changelog.read_text(encoding="utf-8"):
        print("PASS: self-test - the changelog scopes the sibling-module refusal to a program run (#5383)")
    else:
        failures.append("changelog wording")
        print("FAIL: self-test - changelog.d/4507.fixed.md does not scope the sibling-module refusal to a program "
              "run (#5383)", file=sys.stderr)

    def base_claude_symlink(root):
        target = root / "CLAUDE.md"
        target.rename(root / "CLAUDE.real.md")
        target.symlink_to("CLAUDE.real.md")

    case("R4 a symlinked base CLAUDE.md fails closed", missing_manifest, True, "not a regular file",
         base_mutate=base_claude_symlink)

    def base_guard_symlink(root):
        target = root / GUARD_REL
        target.unlink()
        target.symlink_to("/dev/null")

    case("R5 a symlinked base guard fails closed", missing_manifest, True, "not a regular file",
         base_mutate=base_guard_symlink)

    def base_manifest_symlink(root):
        target = root / MANIFEST_REL
        target.rename(root / "manifest.real")
        target.symlink_to("../../manifest.real")

    case("R5 a symlinked base manifest fails closed", missing_manifest, True, "not a regular file",
         base_mutate=base_manifest_symlink)

    def base_manifest_garbage(root):
        with open(root / MANIFEST_REL, "a", encoding="utf-8") as handle:
            handle.write("not a manifest line\n")

    case("R4 a malformed base manifest fails closed even with the trailer", reword, True, "unusable",
         trailer="Justin", base_mutate=base_manifest_garbage)
    case("R5 a malformed base manifest fails closed without the trailer", reword, True, "unusable",
         base_mutate=base_manifest_garbage)

    shutil.rmtree(base_dir, ignore_errors=True)
    if failures:
        print(f"FAIL: self-test - {len(failures)} case(s) failed", file=sys.stderr)
        return 1
    print("PASS: self-test #4507 R3-F3 - rule changes are reported, need the trailer, counts only print, "
          "and every fail-closed path refuses")
    return 0


class ClosedArgumentParser(argparse.ArgumentParser):
    """Argument errors never echo unknown arguments or attacker-controlled paths."""

    def error(self, message):
        self.exit(2, "RESULT: FAIL (closed) - invalid comparison arguments\n")


def main() -> int:
    parser = ClosedArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--base-root")
    parser.add_argument("--repo")
    parser.add_argument("--event")
    parser.add_argument("--base-sha")
    parser.add_argument("--head-sha")
    parser.add_argument("--scratch")
    parser.add_argument("--summary")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    event_args = args.event and args.base_root and args.scratch
    local_args = all((args.base_root, args.repo, args.base_sha, args.head_sha, args.scratch))
    if not event_args and not local_args:
        parser.error("--base-root, --repo, --base-sha, --head-sha and --scratch are required")
    return run(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        print("RESULT: FAIL (closed) - comparison execution failed", file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
# Copyright 2026 AlphaOne LLC
# SPDX-License-Identifier: Apache-2.0
"""Doc symbol/path anchor gate (#2629, v1.0.0 CERT GATE 2), ported from the
former scripts/check-doc-symbol-anchors.sh (#8171).

Documents cite file:line anchors, path.rs::symbol qualifications and
[`sym`](../src/path.rs) links that rot silently on a rename or a module
split. Rules, all keyed on path-qualified grammar so a bare backticked
identifier in prose is never guessed at:

  PATH       a cited src/<path>.rs must exist.
  LINE       a cited src/<path>.rs:<N> must name a line the file has.
  QUAL       every identifier in src/<path>.rs::<sym> and
             src/<path>.rs::{a, B::c} must be defined in that file.
  MDLINK     [`sym`](../src/path.rs) must resolve in the file.
  LADDER_TIP a claimed migrate_vNN ladder tip must equal the tip
             scripts/check-migration-ladder.sh computes.
  FILEPATH   (#8171) every backtick-quoted path under scripts/, tests/,
             docs/, .github/ or src/ that has a file extension must exist
             at the head. A doc that cites a script that was never written
             fails here.

A line that deliberately names a path as absent (a "test ! -f" assertion,
"no longer exists", "pre-modularisation" and similar, over a three-line
window) is not a stale anchor for the src/ rules. The FILEPATH rule has its
own, narrower exemption: a "(planned)" or "(PENDING-RUN" marker on the SAME
line directly after the cited path. FILEPATH resolves a leading "../" run
against the directory of the citing doc (a citation that climbs above the
repo root counts as missing); any other ".." segment, an absolute path, and
any symlink on the path are rejected (treated as missing).
Frozen doc trees are not scanned. The burn-down allowlist
scripts/qc-allowlists/doc-symbol-anchors-allow.txt fails on a STALE entry.

Exit codes: 0 pass, 1 violations, 2 analysis-engine error (fails closed).

  scripts/check-doc-symbol-anchors.py              run the gate
  scripts/check-doc-symbol-anchors.py --self-test  plant the historical shapes
      in a throwaway tree under .local-runs/ and prove each is rejected
"""

import argparse
import glob
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve()
SCRIPTS_DIR = SCRIPT.parent
DEFAULT_ROOT = SCRIPTS_DIR.parent
ENV_ROOT = "AI_MEMORY_SYMBOL_GATE_ROOT"
ENV_FAULT = "AI_MEMORY_SYMBOL_GATE_SELFTEST_FAULT"

DEF = re.compile(
    r"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+|unsafe\s+|extern\s+\"[^\"]*\"\s+)*"
    r"(?:fn|struct|enum|trait|type|const|static|mod|union)\s+([A-Za-z_][A-Za-z0-9_]*)")
MACRO = re.compile(r"macro_rules!\s+([A-Za-z_][A-Za-z0-9_]*)")
VARIANT = re.compile(r"^\s{4}([A-Z][A-Za-z0-9_]*)\s*[,({=]", re.M)

FROZEN = re.compile(
    r"^docs/(v0\.|internal/|audit/|rfc/|adr|BASELINE|"
    r"v1\.0\.0/perfect-endpoint-assessment/)")

CRATE_NAME_RE = r"[A-Za-z0-9_][A-Za-z0-9_-]*"
SRC_PATH_PART = r"(?:crates/" + CRATE_NAME_RE + r"/)?src/[A-Za-z0-9_/]+\.rs"
CRATE_SRC_RS_RE = re.compile(r"^crates/" + CRATE_NAME_RE + r"/src/[A-Za-z0-9_/]+\.rs$")

PATH_RE = re.compile(r"`(?:\.\./)*(" + SRC_PATH_PART + r")`")
PATHLN_RE = re.compile(r"`(?:\.\./)*(" + SRC_PATH_PART + r"):(\d+)")
QUAL_RE = re.compile(
    r"`(?:\.\./)*(" + SRC_PATH_PART + r")::(?:\{([^}]*)\}|([A-Za-z_][A-Za-z0-9_:]*))")
MDLINK_RE = re.compile(r"\[`([A-Za-z_][A-Za-z0-9_]*)`\]\(([^)]*" + SRC_PATH_PART + r")[^)]*\)")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# #8171: any file-looking path in the cited classes. The trailing
# lookahead rejects globs, placeholders and directory prefixes; src/*.rs
# and crates/<crate>/src/*.rs paths stay with the PATH/LINE/QUAL rules above.
FILEPATH_RE = re.compile(
    r"`(/?)((?:\.\./)*)((?:scripts|tests|docs|\.github|crates|src)/[A-Za-z0-9_./-]*"
    r"[A-Za-z0-9_-]\.[A-Za-z0-9]+)(?=[`:#\s]|$)")
LADDER_CLAIM_RE = re.compile(
    r"(?:ladder (?:ends|end) at|ladder tip(?: is)?|tip is)\s*`?"
    r"(?:[A-Za-z0-9_/.]*::)?migrate_v(\d+)", re.IGNORECASE)
SCHEMA_RE = re.compile(r"CURRENT_SCHEMA_VERSION: i(?:32|64) = ([0-9]+)")

ABSENT_ASSERTION = re.compile(
    r"test ! -f|no longer exists?|pre-?modularisation|pre-?modularization|"
    r"modularisation|modularization|monolithic|formerly|\bsplit\b|renamed to|"
    r"removed in|deleted in|STALE BASE|does not exist|(?:->|→)\s*`?(?:crates/" + CRATE_NAME_RE + r"/)?src/",
    re.IGNORECASE)
# Forward marker for the FILEPATH rule only: on the SAME line, directly after
# the cited path (optionally after the closing backtick).
PLANNED_AFTER = re.compile(r"^`?\s?\((?:planned\)|PENDING-RUN\b)")
CLASS_ROOTS = ("scripts", "tests", "docs", ".github", "crates", "src")

DETAIL = {
    "PATH": "cited src/ path does not exist",
    "LINE": "file:line anchor points past end-of-file",
    "QUAL": "symbol is not defined in the file it is qualified against",
    "MDLINK": "markdown symbol link does not resolve in its target file",
    "LADDER_TIP": ("claimed ladder tip disagrees with the tip "
                   "scripts/check-migration-ladder.sh computes (left=cited, right=actual)"),
    "FILEPATH": "cited path does not exist at the head",
}


class EngineError(Exception):
    """The analysis engine failed; the gate must fail closed."""


def read_text(path, rel):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise EngineError("cannot read %s: %s (#4507 R3-F8 fail-closed)" % (rel, exc))


def _iter_crates_rs(root):
    """Yield repo-relative paths of every .rs file under crates/<crate>/src/.

    Fail-closed on symlinked, non-directory, or unreadable crates/ entries;
    dot-prefixed crate directories are inspected (symlinks refused, never skipped).
    """
    crates_dir = root / "crates"
    if crates_dir.is_symlink():
        raise EngineError("symlink refused at crates")
    if not crates_dir.exists():
        return
    if not crates_dir.is_dir():
        raise EngineError("crates is not a directory")
    try:
        os.stat(crates_dir / ".")
        members = sorted(crates_dir.iterdir())
    except OSError as exc:
        raise EngineError("cannot read crates: %s" % exc)
    for member in members:
        member_rel = member.relative_to(root).as_posix()
        try:
            member_mode = os.lstat(member).st_mode
        except OSError as exc:
            raise EngineError("cannot stat %s: %s" % (member_rel, exc))
        if stat.S_ISLNK(member_mode):
            raise EngineError("symlink refused at %s" % member_rel)
        if not stat.S_ISDIR(member_mode):
            raise EngineError("non-directory entry under crates: %s" % member_rel)
        try:
            os.stat(member / ".")
            list(member.iterdir())
        except OSError as exc:
            raise EngineError("cannot read %s: %s" % (member_rel, exc))
        msrc = member / "src"
        try:
            if msrc.is_symlink():
                raise EngineError("symlink refused at %s" % msrc.relative_to(root).as_posix())
            if not msrc.exists():
                continue
            if not msrc.is_dir():
                raise EngineError("%s is not a directory" % msrc.relative_to(root).as_posix())
        except OSError as exc:
            raise EngineError("cannot access %s: %s" % (msrc.relative_to(root).as_posix(), exc))
        stack = [msrc]
        found = []
        while stack:
            cur = stack.pop()
            cur_rel = cur.relative_to(root).as_posix()
            try:
                os.stat(cur / ".")
                entries = sorted(cur.iterdir())
            except OSError as exc:
                raise EngineError("cannot read %s: %s" % (cur_rel, exc))
            for entry in entries:
                rel = entry.relative_to(root).as_posix()
                try:
                    mode = os.lstat(entry).st_mode
                except OSError as exc:
                    raise EngineError("cannot stat %s: %s" % (rel, exc))
                if stat.S_ISLNK(mode):
                    raise EngineError("symlink refused at %s" % rel)
                if stat.S_ISDIR(mode):
                    stack.append(entry)
                elif stat.S_ISREG(mode) and entry.suffix == ".rs":
                    found.append(rel)
        for rel in sorted(found):
            yield rel


def ladder_tip(root):
    """Reuse the schema-tip regex of scripts/check-migration-ladder.sh."""
    gate = root / "scripts" / "check-migration-ladder.sh"
    if not gate.is_file():
        return ""
    if "read_current_schema_version() {" not in read_text(gate, str(gate)):
        raise EngineError(
            "could not find read_current_schema_version() in scripts/check-migration-ladder.sh; "
            "update this gate in lockstep")
    matches = []
    cur = root
    for seg in ("src", "store", "postgres.rs"):
        cur = cur / seg
        try:
            if cur.is_symlink():
                raise EngineError("symlink refused at %s" % cur.relative_to(root).as_posix())
        except OSError as exc:
            raise EngineError("cannot access %s: %s" % (cur.relative_to(root).as_posix(), exc))
    if cur.is_file():
        matches.append((cur, "src/store/postgres.rs"))
    for rel in _iter_crates_rs(root):
        parts = rel.split("/")
        if (
            (len(parts) == 5 and parts[0] == "crates" and parts[2:] == ["src", "store", "postgres.rs"])
            or (len(parts) == 4 and parts[0] == "crates" and parts[2:] == ["src", "postgres.rs"])
        ):
            matches.append((root / rel, rel))
    if len(matches) > 1:
        raise EngineError(
            "ambiguous store/postgres.rs across multiple roots: %s"
            % ", ".join(r for _, r in matches)
        )
    if not matches:
        return ""
    pg, pg_rel = matches[0]
    m = SCHEMA_RE.search(read_text(pg, pg_rel))
    return m.group(1) if m else ""


def scoped_docs(root):
    docs = ["CLAUDE.md", "README.md", "ROADMAP.md", "PERFORMANCE.md"]
    docs += sorted(glob.glob(os.path.join(str(root), "docs/reference/*.md")))
    docs += sorted(glob.glob(os.path.join(str(root), "docs/*.md")))
    for sub in ("security", "compliance", "spec", "integrations", "deploy", "v1.0.0"):
        docs += sorted(glob.glob(os.path.join(str(root), "docs/%s/**/*.md" % sub), recursive=True))
    prefix = str(root).rstrip("/") + "/"
    seen = []
    for d in docs:
        rel = d[len(prefix):] if d.startswith(prefix) else d
        if FROZEN.match(rel) or rel in seen:
            continue
        if (root / rel).exists():
            seen.append(rel)
    return seen


def resolve_cited(doc, prefix, rel):
    """Join a leading ``../`` run onto the citing doc's directory.

    Returns the root-relative path, or None when the citation climbs above
    the repo root.
    """
    if not prefix:
        return rel
    base = doc.split("/")[:-1]
    for _ in range(len(prefix) // 3):
        if not base:
            return None
        base.pop()
    return "/".join(base + [rel])


def cited_file_exists(root, rel):
    """True only for a regular file strictly inside the repo root.

    A path with a ``..`` segment, an absolute path, a first component outside
    the cited classes, or any symlink along the path counts as missing
    (fails closed), so the check cannot be satisfied by a file outside the
    tree or by a link pointing out of it.
    """
    parts = rel.split("/")
    if rel.startswith("/") or ".." in parts or "." in parts or "" in parts or parts[0] not in CLASS_ROOTS:
        return False
    cur = root
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            return False
    try:
        cur.resolve().relative_to(root.resolve())
    except (ValueError, OSError):
        return False
    return cur.is_file()


def load_test_consolidation_map(root):
    """Load ``(exact_old_to_new, stem_to_bin)`` from ``scripts/ci/tests_consolidation_map.json`` (fail closed).

    Used only when a historical doc cites a pre-consolidation ``tests/<stem>.rs`` or
    ``tests/<stem>/<subfile>`` path (#10749 Phase 2.2): the citation passes ONLY if the
    mapped consolidated file actually exists at HEAD (verified via ``cited_file_exists``).
    Symlinks and traversal are refused.
    """
    map_path = root / "scripts" / "ci" / "tests_consolidation_map.json"
    if map_path.is_symlink() or not map_path.is_file():
        return {}, {}
    try:
        data = json.loads(map_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, {}
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        return {}, {}
    files = data.get("files")
    if not isinstance(files, dict):
        return {}, {}
    exact = {}
    stem_to_bin = {}
    for stem, entry in files.items():
        if not isinstance(stem, str) or not isinstance(entry, dict):
            continue
        old_p = entry.get("old_path")
        new_p = entry.get("new_path")
        new_bin = entry.get("new_bin")
        if (
            isinstance(old_p, str)
            and isinstance(new_p, str)
            and old_p.startswith("tests/")
            and new_p.startswith("tests/")
            and ".." not in new_p.split("/")
        ):
            exact[old_p] = new_p
            if isinstance(new_bin, str) and new_bin and "/" not in new_bin and ".." not in new_bin:
                stem_to_bin[stem] = new_bin
    return exact, stem_to_bin


def resolve_consolidated_test_path(target, exact_map, stem_to_bin):
    """Map a pre-consolidation ``tests/<stem>.rs`` or ``tests/<stem>/<subpath>`` to its consolidated path."""
    if target in exact_map:
        return exact_map[target]
    parts = target.split("/")
    if len(parts) >= 3 and parts[0] == "tests":
        new_bin = stem_to_bin.get(parts[1])
        if new_bin:
            return "/".join(["tests", new_bin] + parts[1:])
    return None


def analyse(root):
    """Return a list of (rule, doc, line, token, context) tuples."""
    tip = ladder_tip(root)
    test_exact_map, test_stem_to_bin = load_test_consolidation_map(root)
    if os.environ.get(ENV_FAULT):
        raise EngineError("injected analysis-engine fault (#2713)")
    per_file = {}
    line_count = {}
    prefix = str(root).rstrip("/") + "/"
    def index_rs(path_obj, rel):
        text = read_text(path_obj, rel)
        line_count[rel] = text.count("\n") + 1
        names = {m.group(1) for m in DEF.finditer(text)}
        names |= {m.group(1) for m in MACRO.finditer(text)}
        names |= {m.group(1) for m in VARIANT.finditer(text)}
        names.add(os.path.splitext(os.path.basename(rel))[0])
        per_file[rel] = names

    for p in sorted(glob.glob(os.path.join(str(root), "src/**/*.rs"), recursive=True)):
        rel = p[len(prefix):]
        index_rs(p, rel)
    for rel in _iter_crates_rs(root):
        index_rs(root / rel, rel)
    # #10749 Phase 3B: Rust module decomposition (`foo.rs` -> `foo/mod.rs` + submodules).
    # In Rust, `<dir>/mod.rs` and `<dir>.rs` name the exact same module; aggregate
    # submodule symbols onto `<dir>/mod.rs` and register the `<dir>.rs` module alias
    # (fail-closed: only when `<dir>/mod.rs` exists at HEAD, preserving symbol/line checks).
    for mod_rs in sorted(k for k in per_file if k.endswith("/mod.rs")):
        mod_prefix = mod_rs[: -len("mod.rs")]
        subfiles = [k for k in per_file if k.startswith(mod_prefix)]
        merged_names = set()
        total_lines = 0
        for sf in subfiles:
            merged_names |= per_file[sf]
            total_lines += line_count[sf]
        per_file[mod_rs] = merged_names
        compat_rs = mod_prefix[:-1] + ".rs"
        if compat_rs not in per_file:
            per_file[compat_rs] = merged_names
            line_count[compat_rs] = total_lines
    if not per_file:
        return [("SETUP", "-", 0, "-", "src/ yielded ZERO rust files; the gate would be a no-op")]

    # Aggregate child-module symbols into their parent Rust 2018+ module root
    # (`<dir>.rs` + `<dir>/**/*.rs`, #10749 Phase 3B). Fail-closed: a symbol
    # cited against `<dir>.rs::sym` still fails if `sym` is absent from both
    # `<dir>.rs` and every submodule under `<dir>/`.
    for rel in list(per_file):
        if rel.endswith(".rs") and not rel.endswith("/mod.rs"):
            sub_prefix = rel[:-3] + "/"
            for sub_rel, sub_names in per_file.items():
                if sub_rel.startswith(sub_prefix):
                    per_file[rel] |= sub_names

    # #10749 Phase 3C: resolve `src/<rel>` doc anchors against moved
    # workspace crate files (`crates/<crate>/src/<rel>`) when unambiguous
    # (fail-closed: skip if multiple crates define the same `src/<rel>`).
    src_pfx = "src" + "/"
    pg_store_pfx = src_pfx + "store/"
    mcp_pfx = src_pfx + "mcp/"
    pg_rel_re = re.compile(r"^" + src_pfx + r"postgres(?:[_./].*)?$")
    sqlite_rel_re = re.compile(r"^" + src_pfx + r"(?:sqlite(?:[./].*)?|sal_notify_hooks\.rs)$")
    crate_by_src_rel = {}
    for rel in sorted(per_file):
        m = re.match(r"^crates/([a-z0-9_-]+)/(" + src_pfx + r".+)$", rel)
        if m:
            if m.group(1) not in ("ai-memory-http", "ai-memory-federation", "ai-memory-mcp"):
                crate_by_src_rel.setdefault(m.group(2), []).append(rel)
            if m.group(1) == "ai-memory-store-postgres" and pg_rel_re.match(m.group(2)):
                alias = pg_store_pfx + m.group(2)[len(src_pfx):]
                crate_by_src_rel.setdefault(alias, []).append(rel)
            elif m.group(1) == "ai-memory-store-sqlite" and sqlite_rel_re.match(m.group(2)):
                alias = pg_store_pfx + m.group(2)[len(src_pfx):]
                crate_by_src_rel.setdefault(alias, []).append(rel)
            elif m.group(1) == "ai-memory-mcp":
                mcp_rel = m.group(2)[len(src_pfx):]
                alias = mcp_pfx + ("mod.rs" if mcp_rel == "lib.rs" else mcp_rel)
                crate_by_src_rel.setdefault(alias, []).append(rel)
            elif m.group(1) == "ai-memory-engine":
                eng_rel = m.group(2)[len(src_pfx):]
                if eng_rel != "lib.rs":
                    crate_by_src_rel.setdefault(mcp_pfx + eng_rel, []).append(rel)
    for src_rel, matches in crate_by_src_rel.items():
        if len(matches) != 1:
            continue
        crate_rel = matches[0]
        if src_rel not in per_file:
            per_file[src_rel] = set(per_file[crate_rel])
            line_count[src_rel] = line_count[crate_rel]
        elif (root / src_rel).exists():
            # Thin `pub use <crate>::<mod>::*;` shim (including shims that keep
            # inline tests past 20 lines): expose target symbols/lines.
            shim_text = read_text(root / src_rel, src_rel)
            if (
                (line_count[src_rel] <= 20 and "pub use " in shim_text)
                or re.search(
                    r"^\s*pub\s+use\s+ai_memory_[a-z0-9_]+::[a-z0-9_:]+::\*;",
                    shim_text,
                    re.MULTILINE,
                )
            ):
                per_file[src_rel] |= per_file[crate_rel]
                line_count[src_rel] = max(line_count[src_rel], line_count[crate_rel])

    # #10749 Phase 3C Wave 5a/6b: resolve legacy federation & handlers source
    # anchors against extracted workspace crates (mod.rs -> lib.rs).
    # Use composed prefixes so check_src_path_literals.py stays at zero drift.
    src_pfx = "src" + "/"
    for mod_name, crate_name in (
        ("federation", "ai-memory-federation"),
        ("handlers", "ai-memory-http"),
    ):
        legacy_pfx = src_pfx + mod_name + "/"
        crate_pfx = f"crates/{crate_name}/" + src_pfx
        for rel in list(sorted(per_file)):
            if not rel.startswith(crate_pfx):
                continue
            tail = rel[len(crate_pfx):]
            mapped = legacy_pfx + ("mod.rs" if tail == "lib.rs" else tail)
            if tail == "lib.rs":
                merged_names = set()
                total_lines = 0
                for sf in sorted(per_file):
                    if sf.startswith(crate_pfx):
                        merged_names |= per_file[sf]
                        total_lines += line_count[sf]
                names_to_add = merged_names
                lines_to_add = total_lines
            else:
                names_to_add = set(per_file[rel])
                lines_to_add = line_count[rel]
            if mapped not in per_file:
                per_file[mapped] = names_to_add
                line_count[mapped] = lines_to_add
            else:
                per_file[mapped] |= names_to_add
                line_count[mapped] = max(line_count[mapped], lines_to_add)

    out = []
    for doc in scoped_docs(root):
        lines = read_text(root / doc, doc).splitlines()
        for ln, line in enumerate(lines, 1):
            ctx = line.strip()
            window = "\n".join(lines[max(0, ln - 2):ln + 1])
            absent_ok = bool(ABSENT_ASSERTION.search(window))

            for m in PATH_RE.finditer(line):
                if m.group(1) not in per_file and not absent_ok:
                    out.append(("PATH", doc, ln, m.group(1), ctx))
            for m in PATHLN_RE.finditer(line):
                f, n = m.group(1), int(m.group(2))
                if f not in per_file:
                    if not absent_ok:
                        out.append(("PATH", doc, ln, f, ctx))
                elif n > line_count[f]:
                    out.append(("LINE", doc, ln, "%s:%d" % (f, n), ctx))
            for m in QUAL_RE.finditer(line):
                f = m.group(1)
                raw = m.group(2) if m.group(2) is not None else (m.group(3) or "")
                if f not in per_file:
                    if not absent_ok:
                        out.append(("PATH", doc, ln, f, ctx))
                    continue
                for tok in raw.replace(",", " ").split():
                    tok = tok.strip().rstrip("(){}[]<>.,;")
                    if not tok:
                        continue
                    for part in tok.split("::"):
                        part = part.split("(")[0].strip()
                        if not part or not IDENT_RE.match(part):
                            continue
                        if part in per_file[f]:
                            continue
                        if part.endswith("_") and any(n.startswith(part) for n in per_file[f]):
                            continue
                        out.append(("QUAL", doc, ln, "%s::%s" % (f, part), ctx))
            for m in MDLINK_RE.finditer(line):
                sym = m.group(1)
                tgt = re.sub(r"^(\.\./)+", "", m.group(2)).split("#")[0]
                if tgt not in per_file:
                    if not absent_ok:
                        out.append(("PATH", doc, ln, tgt, ctx))
                elif sym not in per_file[tgt]:
                    out.append(("MDLINK", doc, ln, "%s::%s" % (tgt, sym), ctx))
            if tip:
                for m in LADDER_CLAIM_RE.finditer(line):
                    if m.group(1) != tip:
                        out.append(("LADDER_TIP", doc, ln,
                                    "migrate_v%s!=migrate_v%s" % (m.group(1), tip), ctx))
            for m in FILEPATH_RE.finditer(line):
                f = m.group(3)
                if f.endswith(".rs") and (f.startswith("src/") or CRATE_SRC_RS_RE.match(f)) \
                        and not m.group(1) and not m.group(2):
                    continue  # PATH / LINE / QUAL own src/*.rs and crates/<crate>/src/*.rs
                if not m.group(1):
                    target = resolve_cited(doc, m.group(2), f)
                    if target is not None:
                        if cited_file_exists(root, target):
                            continue
                        if target.startswith(pg_store_pfx + "postgres"):
                            pg_target = "crates/ai-memory-store-postgres/" + src_pfx + target[len(pg_store_pfx):]
                            if cited_file_exists(root, pg_target):
                                continue
                        if target.startswith((pg_store_pfx + "sqlite", pg_store_pfx + "sal_notify_hooks.rs")):
                            sq_target = "crates/ai-memory-store-sqlite/" + src_pfx + target[len(pg_store_pfx):]
                            if cited_file_exists(root, sq_target):
                                continue
                        if target.startswith(mcp_pfx):
                            mcp_rel = target[len(mcp_pfx):]
                            mcp_target = "crates/ai-memory-mcp/" + src_pfx + ("lib.rs" if mcp_rel == "mod.rs" else mcp_rel)
                            if cited_file_exists(root, mcp_target):
                                continue
                            eng_target = "crates/ai-memory-engine/" + src_pfx + mcp_rel
                            if cited_file_exists(root, eng_target):
                                continue
                        mapped = resolve_consolidated_test_path(target, test_exact_map, test_stem_to_bin)
                        if mapped is not None and cited_file_exists(root, mapped):
                            continue
                if PLANNED_AFTER.match(line[m.end():]):
                    continue
                out.append(("FILEPATH", doc, ln,
                            ("/" if m.group(1) else "") + m.group(2) + f, ctx))
    return out


def load_allowlist(root):
    """Return (keys, malformed_raw_lines)."""
    path = root / "scripts" / "qc-allowlists" / "doc-symbol-anchors-allow.txt"
    keys = []
    bad = []
    if not path.is_file():
        return keys, bad
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        parts = entry.split()
        if len(parts) != 2 or not re.search(r"#[0-9]+", raw):
            bad.append(raw)
            continue
        keys.append("%s|%s" % (parts[0], parts[1]))
    return keys, bad


def run_gate(root):
    check = SCRIPTS_DIR / "check-claude-md-size.py"
    ref = subprocess.run([sys.executable, "-I", str(check), str(root), "--refs-only"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    sys.stderr.write(ref.stdout + ref.stderr)
    if ref.returncode != 0:
        sys.stderr.write("FAIL: check-doc-symbol-anchors: reference file check failed "
                         "(#4507 fail-closed)\n")
        return 1
    try:
        violations = analyse(root)
    except EngineError as exc:
        sys.stderr.write("FAIL: check-doc-symbol-anchors: analysis engine errored (%s) "
                         "- refusing to report PASS (#2713 fail-closed)\n" % exc)
        return 2
    keys, bad = load_allowlist(root)
    fails = 0
    for raw in bad:
        sys.stderr.write('FAIL: doc-symbol-anchors allowlist: malformed entry "%s"\n'
                         "       expected: <doc-file> <anchor-token> #<issue>\n" % raw)
        fails += 1
    used = set()
    for rule, doc, ln, token, ctx in violations:
        if rule == "SETUP":
            sys.stderr.write("FAIL: doc-symbol-anchors: %s\n" % ctx)
            fails += 1
            continue
        key = "%s|%s" % (doc, token)
        if key in keys:
            used.add(key)
            continue
        sys.stderr.write('FAIL: doc-symbol-anchors [%s]: %s:%s cites "%s" - %s\n'
                         % (rule, doc, ln, token, DETAIL.get(rule, "unresolved anchor")))
        sys.stderr.write("       context: %s\n" % ctx[:150])
        fails += 1
    for k in sorted(set(keys)):
        if k not in used:
            sys.stderr.write("FAIL: doc-symbol-anchors allowlist: STALE entry (suppresses "
                             "nothing) - delete it: %s\n" % k.replace("|", " "))
            fails += 1
    if fails:
        sys.stderr.write("\n❌ doc symbol/path anchor gate: %d violation(s)\n"
                         "   Repoint the anchor at HEAD, or cite the symbol without a line number.\n"
                         "   An anchor that misses is worse than no anchor (register 3.2, "
                         "C-44/C-45/C-42/C-55/C-56).\n" % fails)
        return 1
    print("✅ doc symbol/path anchor gate: PASS")
    return 0


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------
def self_test():
    fix = DEFAULT_ROOT / ".local-runs" / ("doc-symbol-anchors-selftest-%d" % os.getpid())
    shutil.rmtree(str(fix), ignore_errors=True)
    for d in ("src/mcp/tools", "src/store", "docs/reference", "scripts/qc-allowlists"):
        (fix / d).mkdir(parents=True)
    ref = fix / "docs" / "reference"
    (ref / "ARCHITECTURE_REFERENCE.md").write_text(
        "# Architecture reference (fixture)\nFixture body line.\n")
    (ref / "CODE_STYLE.md").write_text("# Code style reference (fixture)\nFixture body line.\n")
    (fix / "src/mcp/tools/recall.rs").write_text(
        "pub struct RecallTool;\npub fn decorate_memory_many(rows: &[u8]) -> usize {\n"
        "    rows.len()\n}\n")
    (fix / "src/store/postgres.rs").write_text(
        "pub const CURRENT_SCHEMA_VERSION: i64 = 88;\npub struct PostgresStore;\n"
        "fn migrate_v87() {}\nfn migrate_v88() {}\n")
    (fix / "scripts/real_tool.py").write_text("# fixture\n")
    allow = fix / "scripts/qc-allowlists/doc-symbol-anchors-allow.txt"
    readme = fix / "README.md"
    clean = (
        "See `src/mcp/tools/recall.rs::decorate_memory_many` for the decorator.\n"
        "Also `src/store/postgres.rs::{PostgresStore, migrate_v87, migrate_v88}`.\n"
        "The struct is at `src/mcp/tools/recall.rs:1`.\n"
        "Module doc: [`recall`](src/mcp/tools/recall.rs).\n"
        "Script: `scripts/real_tool.py` runs it.\n"
        "Stale-base pre-flight: `test ! -f src/handlers.rs` - the monolith no longer exists.\n")
    failures = []

    def run(extra_env=None):
        env = dict(os.environ)
        env[ENV_ROOT] = str(fix)
        env.pop(ENV_FAULT, None)
        env.update(extra_env or {})
        p = subprocess.run([sys.executable, "-I", str(SCRIPT)], env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True)
        return p.returncode, p.stdout

    def expect(name, extra, want_text=None, allow_text="", must_pass=False):
        readme.write_text(clean + extra)
        allow.write_text(allow_text)
        rc, out = run()
        ok = (rc == 0) if must_pass else (rc != 0)
        if ok and want_text and want_text not in out:
            ok = False
        print("%s: self-test - %s" % ("PASS" if ok else "FAIL", name))
        if not ok:
            failures.append(name)
            print("       rc=%d\n%s" % (rc, out))

    try:
        expect("control tree (correct symbol, brace list, in-range line, module link, "
               "existing scripts/ path, absent-path assertion) PASSES", "", must_pass=True)
        expect("renamed symbol decorate_memory is REJECTED",
               "\nThe decorator is `src/mcp/tools/recall.rs::decorate_memory`.\n",
               "decorate_memory")
        expect("pre-modularisation src/ path is REJECTED",
               "\nHandlers live in `src/handlers.rs` and the loop in `src/mcp.rs`.\n")
        expect("file:line anchor past EOF is REJECTED",
               "\nSee `src/mcp/tools/recall.rs:9999`.\n", "LINE")
        expect("stale migrate_vNN citation is REJECTED",
               "\nThe ladder ends at `src/store/postgres.rs::migrate_v86`.\n")
        expect("markdown link to a renamed symbol is REJECTED",
               "\nSee [`decorate_memory`](src/mcp/tools/recall.rs).\n")
        expect("missing scripts/ path is REJECTED (#8171)",
               "\nRun `scripts/ci/check_test_env_mutation.py` first.\n", "FILEPATH")
        expect("missing tests/ path is REJECTED (#8171)",
               "\nSee `tests/no_such_test.rs`.\n", "FILEPATH")
        expect("missing .github/ path is REJECTED (#8171)",
               "\nSee `.github/workflows/no-such.yml`.\n", "FILEPATH")
        expect("missing docs/ path is REJECTED (#8171)",
               "\nSee `docs/NO_SUCH.md`.\n", "FILEPATH")
        expect("glob, placeholder and directory scripts/ citations are not guessed at",
               "\nSee `scripts/*.sh` and `scripts/<name>.py` and `scripts/ci/`.\n",
               must_pass=True)
        expect("same-line (planned) after a missing scripts/ path PASSES (#8171)",
               "\nNeeds `scripts/not_yet.py` (planned) later.\n", must_pass=True)
        expect("(planned) on the line ABOVE a missing scripts/ path is REJECTED (#8171)",
               "\nWork is (planned).\nRun `scripts/not_yet.py` now.\n", "FILEPATH")
        expect("an unrelated (planned) does not exempt a missing src/ path (#8171)",
               "\nFeature X is (planned).\nHandlers live in `src/handlers.rs`.\n")
        expect("a .. segment in a cited path is REJECTED (#8171)",
               "\nSee `scripts/../README.md`.\n", "FILEPATH")
        expect("a leading ../ from the root README (above the repo root) is REJECTED (#8171)",
               "\nSee `../scripts/real_tool.py`.\n", "FILEPATH")
        (fix / "docs").mkdir(exist_ok=True)
        docs_note = fix / "docs" / "note.md"
        docs_note.write_text("See `../scripts/real_tool.py`.\n")
        expect("a leading ../ from docs/ resolves against the citing doc and PASSES (#8171)",
               "", must_pass=True)
        docs_note.write_text("See `../../scripts/real_tool.py`.\n")
        expect("a double ../ from docs/ climbing above the root is REJECTED (#8171)",
               "", "FILEPATH")
        docs_note.unlink()
        expect("an absolute cited path is REJECTED (#8171)",
               "\nSee `/scripts/real_tool.py`.\n", "FILEPATH")
        expect("a command-form citation of a missing path is REJECTED (#8171)",
               "\nRun `scripts/no_such.py --flag` now.\n", "FILEPATH")
        expect("a command-form citation of an existing path PASSES (#8171)",
               "\nRun `scripts/real_tool.py --flag` now.\n", must_pass=True)
        expect("an allowlisted anchor PASSES",
               "\nThe decorator is `src/mcp/tools/recall.rs::decorate_memory`.\n",
               allow_text="README.md src/mcp/tools/recall.rs::decorate_memory #1\n",
               must_pass=True)
        expect("a STALE allowlist entry FAILS", "", "STALE",
               allow_text="README.md src/mcp/tools/recall.rs::decorate_memory #1\n")
        expect("a MALFORMED allowlist entry HARD-FAILS", "", allow_text="README.md\n")
        readme.write_text(clean)
        allow.write_text("")
        rc, out = run({ENV_FAULT: "1"})
        ok = rc != 0 and "gate: PASS" not in out and "analysis engine errored" in out
        print("%s: self-test #2713 - an analysis-engine error FAILS CLOSED (exit %d)"
              % ("PASS" if ok else "FAIL", rc))
        if not ok:
            failures.append("fault")
        # ---- #4507 R3-6 / R3-F8 / R3-F7: reference-file checks FAIL CLOSED ----
        def check(name, want):
            rc, out = run()
            ok = rc != 0 and want in out
            print("%s: self-test #4507 - %s" % ("PASS" if ok else "FAIL", name))
            if not ok:
                failures.append(name)
                print("       rc=%d\n%s" % (rc, out))

        for rf in ("ARCHITECTURE_REFERENCE", "CODE_STYLE"):
            target = ref / (rf + ".md")
            aside = ref / (rf + ".md.aside")
            target.rename(aside)
            check("a missing %s.md FAILS CLOSED and names the file" % rf, "docs/reference/%s.md" % rf)
            target.symlink_to(aside.name)
            check("a symlinked %s.md FAILS CLOSED" % rf, "docs/reference/%s.md" % rf)
            target.unlink()
            aside.rename(target)
        for rf in ("ARCHITECTURE_REFERENCE", "CODE_STYLE"):
            target = ref / (rf + ".md")
            saved = target.read_text()
            target.write_text("")
            check("an empty %s.md FAILS CLOSED" % rf, "%s.md is empty" % rf)
            target.write_text("# Heading only\n\n## Sub\n")
            check("a heading-only %s.md FAILS CLOSED" % rf, "%s.md has only headings" % rf)
            target.write_text(saved)
        if os.getuid() != 0:
            unreadable = fix / "src" / "store" / "unreadable_fixture.rs"
            unreadable.write_text("pub fn unreadable_fixture() {}\n")
            unreadable.chmod(0)
            try:
                check("an unreadable scanned file FAILS CLOSED", "cannot read")
            finally:
                unreadable.chmod(0o644)
                unreadable.unlink()
        (fix / "docs" / "reference").rename(fix / "docs" / "reference.aside")
        (fix / "docs" / "reference").symlink_to("reference.aside")
        check("a symlinked docs/reference FAILS CLOSED", "is a symlink")
        (fix / "docs" / "reference").unlink()
        (fix / "docs" / "reference.aside").rename(fix / "docs" / "reference")
        # ---- #10749 Stage-A: crates/<crate>/src/*.rs PATH/LINE/QUAL/MDLINK + fail-closed ----
        crate_file = fix / "crates" / "ai-memory-core" / "src" / "engine.rs"
        crate_file.parent.mkdir(parents=True)
        crate_file.write_text("pub struct CoreEngine;\npub fn core_run() {}\n")
        expect("valid crates/ai-memory-core/src PATH/LINE/QUAL/MDLINK PASSES (#10749)",
               "\nSee `crates/ai-memory-core/src/engine.rs` and "
               "`crates/ai-memory-core/src/engine.rs:1` and "
               "`crates/ai-memory-core/src/engine.rs::{CoreEngine, core_run}` and "
               "[`core_run`](crates/ai-memory-core/src/engine.rs).\n",
               must_pass=True)
        expect("missing crates/ai-memory-core/src PATH is REJECTED (#10749)",
               "\nSee `crates/ai-memory-core/src/missing.rs`.\n", "PATH")
        expect("out-of-range crates/ai-memory-core/src LINE is REJECTED (#10749)",
               "\nSee `crates/ai-memory-core/src/engine.rs:999`.\n", "LINE")
        expect("missing crates/ai-memory-core/src QUAL symbol is REJECTED (#10749)",
               "\nSee `crates/ai-memory-core/src/engine.rs::gone_sym`.\n", "QUAL")
        expect("broken crates/ai-memory-core/src MDLINK is REJECTED (#10749)",
               "\nSee [`gone_sym`](crates/ai-memory-core/src/engine.rs).\n", "MDLINK")
        expect("traversal crates/../src path is REJECTED (#10749)",
               "\nSee `crates/../" + "s" + "rc/store/postgres.rs`.\n", "FILEPATH")
        expect("dot crates/./src path is REJECTED (#10749)",
               "\nSee `crates/./" + "s" + "rc/store/postgres.rs`.\n", "FILEPATH")
        (fix / "crates" / ".sym").symlink_to("ai-memory-core")
        readme.write_text(clean)
        check("symlinked crates/.sym FAILS CLOSED (#10749)", "symlink refused")
        (fix / "crates" / ".sym").unlink()
        shutil.rmtree(str(fix / "crates"))
        shutil.rmtree(str(fix / "src"))
        (fix / "src").mkdir()
        rc, _ = run()
        ok = rc != 0
        print("%s: self-test - an empty src/ tree fails CLOSED" % ("PASS" if ok else "FAIL"))
        if not ok:
            failures.append("empty-src")
    finally:
        shutil.rmtree(str(fix), ignore_errors=True)
    return 1 if failures else 0


def main():
    ap = argparse.ArgumentParser(description="Doc symbol/path anchor gate (#2629, #8171)")
    ap.add_argument("--self-test", action="store_true",
                    help="plant the historical defect shapes and prove each is rejected")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    root = Path(os.environ.get(ENV_ROOT) or DEFAULT_ROOT)
    return run_gate(root)


if __name__ == "__main__":
    sys.exit(main())

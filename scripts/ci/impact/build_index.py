"""Build or refresh the impact index (SQLite, WAL) for a repository (#8240).

Usage:
    python3 -I scripts/ci/impact/build_index.py --repo . --db <file> \
        [--junit <file>] [--codegraph <dir>] [--metadata-file <json>] \
        [--metadata-backend auto|cargo|toml]

Tables: crates, crate_deps (with dependency kind), test_targets (from
`cargo metadata` or the pure-Python `tomllib` workspace fallback), path_rules
and settings (from rules.json), history (from a JUnit file when given) and
file_symbols / symbol_edges (read-only import of a codegraph index when it
has the expected schema). Running it twice on the same inputs yields the same
rows; history is kept across runs.
"""
import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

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


SIBLING_PROG = "build_index"
SIBLING_EXIT_LOAD_REFUSED = 3

try:
    common = _load_sibling("common.py", "impact.common")
except (Exception, SystemExit) as exc:  # any failed load ends here with one fixed line (#9399)
    _sibling_refusal(SIBLING_PROG, "common.py", exc)
    sys.exit(SIBLING_EXIT_LOAD_REFUSED)

INCLUDE_SCAN_TOPS = ("src", "tests", "benches")
CRATES_DIR_NAME = "crates"
MANIFEST_NAME = "Cargo.toml"
METADATA_BACKENDS = ("auto", "cargo", "toml")
DEP_SECTIONS = (
    ("dependencies", None),
    ("build-dependencies", "build"),
    ("dev-dependencies", "dev"),
)
INCLUDE_RE = re.compile(r"include_(?:str|bytes)!\s*\(")
LITERAL_RE = re.compile(r'^"([^"\\]*)"$')
MANIFEST_CONCAT_RE = re.compile(
    r'^concat!\(\s*env!\(\s*"CARGO_MANIFEST_DIR"\s*\)\s*,\s*"([^"\\]*)"\s*,?\s*\)$')
WORKSPACE_CONCAT_RE = re.compile(
    r'^concat!\(\s*env!\(\s*"AI_MEMORY_WORKSPACE_ROOT"\s*\)\s*,\s*"(/[^"\\]*)"\s*,?\s*\)$')
CARGO_TIMEOUT_S = 300
MAX_JUNIT_BYTES = 64 * 1024 * 1024
CODEGRAPH_DB_NAME = "codegraph.db"
CODEGRAPH_NODE_COLUMNS = {"id", "kind", "name", "file_path"}
CODEGRAPH_EDGE_COLUMNS = {"source", "target", "kind"}
FAILURE_TAGS = ("failure", "error")
FLAKY_TAGS = ("flakyFailure", "flakyError", "rerunFailure", "rerunError")


def run_cargo_metadata(repo: Path, extra: List[str], timeout_s: int) -> dict:
    """Run `cargo metadata --format-version 1` and return the parsed JSON."""
    cmd = ["cargo", "metadata", "--locked", "--format-version", "1"] + extra
    res = subprocess.run(cmd, cwd=str(repo), capture_output=True, text=True,
                         timeout=timeout_s)
    if res.returncode != 0:
        raise RuntimeError("cargo metadata failed: %s" % res.stderr.strip()[-400:])
    return json.loads(res.stdout)


def relative_to_repo(path: str, repo: Path) -> str:
    """Return `path` relative to the repo root with forward slashes."""
    real_repo = os.path.realpath(str(repo))
    real = os.path.realpath(path)
    rel = os.path.relpath(real, real_repo)
    return Path(rel).as_posix()


def target_kind(kinds: List[str]) -> Optional[str]:
    """Map a cargo target kind list to one of common.TARGET_KINDS (or None)."""
    for kind in ("test", "bench", "bin"):
        if kind in kinds:
            return kind
    if any(k in common.LIB_KINDS for k in kinds):
        return "lib"
    return None


def _assert_inside_repo(path: Path, real_root: str, label: str) -> str:
    """Return `realpath(path)` after verifying it stays inside `real_root`."""
    real = os.path.realpath(str(path))
    try:
        inside = os.path.commonpath([real_root, real]) == real_root
    except ValueError:
        inside = False
    if not inside:
        raise ValueError("%s escapes repository root: %s" % (label, path))
    return real


def _read_toml_file(path: Path, real_root: str) -> dict:
    """Read and parse one TOML manifest, rejecting symlinks outside the repo."""
    real = _assert_inside_repo(path, real_root, "manifest")
    target = Path(real)
    if not target.is_file():
        raise ValueError("manifest not found: %s" % path)
    try:
        raw = target.read_bytes()
        data = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError("invalid manifest %s: %s" % (path, exc)) from exc
    if not isinstance(data, dict):
        raise ValueError("manifest root must be a table: %s" % path)
    return data


def _expand_workspace_members(repo: Path, real_root: str, workspace: dict,
                              has_root_package: bool) -> List[Path]:
    """Expand `[workspace].members` minus `[workspace].exclude` deterministically."""
    raw_members = workspace.get("members", [])
    raw_exclude = workspace.get("exclude", [])
    if not isinstance(raw_members, list) or not all(
            isinstance(m, str) and m.strip() for m in raw_members):
        raise ValueError("[workspace].members must be a list of non-empty strings")
    if not isinstance(raw_exclude, list) or not all(
            isinstance(e, str) for e in raw_exclude):
        raise ValueError("[workspace].exclude must be a list of strings")

    found: Dict[str, Path] = {}
    for entry in raw_members:
        norm = entry.replace("\\", "/")
        if os.path.isabs(norm):
            raise ValueError("workspace member path must be relative: %r" % (entry,))
        parts = [p for p in norm.split("/") if p]
        if ".." in parts:
            raise ValueError("workspace member path must not contain '..': %r" % (entry,))
        if any(ch in norm for ch in "*?["):
            matches = sorted(p for p in repo.glob(norm) if p.is_dir() or p.is_symlink())
            if not matches:
                raise ValueError("workspace member glob matched no directories: %r" % (entry,))
            manifest_count = 0
            for match in matches:
                real = _assert_inside_repo(match, real_root, "workspace member")
                if not Path(real).is_dir():
                    continue
                manifest = Path(real) / MANIFEST_NAME
                if manifest.is_symlink():
                    _assert_inside_repo(manifest, real_root, "workspace member manifest")
                    if not manifest.is_file():
                        raise ValueError("workspace member manifest symlink is dangling: %s" % manifest)
                if not manifest.is_file():
                    continue
                _assert_inside_repo(manifest, real_root, "workspace member manifest")
                rel = Path(os.path.relpath(real, real_root)).as_posix()
                found[rel] = Path(real)
                manifest_count += 1
            if manifest_count == 0:
                raise ValueError("workspace member glob matched no manifests: %r" % (entry,))
        else:
            candidate = repo / norm
            real = _assert_inside_repo(candidate, real_root, "workspace member")
            manifest = Path(real) / MANIFEST_NAME
            if manifest.is_symlink():
                _assert_inside_repo(manifest, real_root, "workspace member manifest")
                if not manifest.is_file():
                    raise ValueError("workspace member manifest symlink is dangling: %s" % manifest)
            if not Path(real).is_dir() or not manifest.is_file():
                raise ValueError("workspace member missing manifest: %r" % (entry,))
            _assert_inside_repo(manifest, real_root, "workspace member manifest")
            rel = Path(os.path.relpath(real, real_root)).as_posix()
            found[rel] = Path(real)

    if has_root_package and "." not in found:
        found["."] = Path(real_root)

    def is_excluded(rel: str) -> bool:
        for pat in raw_exclude:
            pat_norm = pat.replace("\\", "/")
            while pat_norm.startswith("./"):
                pat_norm = pat_norm[2:]
            pat_norm = pat_norm.strip("/")
            if not pat_norm:
                continue
            if pat_norm == rel or (pat_norm != "." and rel.startswith(pat_norm + "/")):
                return True
            if common.match_glob(pat_norm, rel):
                return True
        return False

    members = [found[rel] for rel in sorted(found) if not is_excluded(rel)]
    if not members:
        raise ValueError("workspace has no members")
    return members


def _discover_targets(pkg_dir: Path, pkg_name: str, manifest: dict,
                      real_root: str) -> List[dict]:
    """Derive Cargo-shaped `targets` entries from a package manifest and disk layout."""
    package = manifest.get("package", {})
    autobins = bool(package.get("autobins", True))
    autotests = bool(package.get("autotests", True))
    autobenches = bool(package.get("autobenches", True))
    targets: List[dict] = []
    seen: Set[Tuple[str, str]] = set()
    seen_paths: Set[Tuple[str, str]] = set()

    def add_target(name: str, kind: str, src_path: Path, auto: bool = False) -> None:
        if not isinstance(name, str) or not name:
            raise ValueError("target in %s missing valid name" % pkg_dir)
        key = (kind, name)
        if key in seen:
            return
        real = _assert_inside_repo(src_path, real_root, "target source")
        path_key = (kind, real)
        if auto and path_key in seen_paths:
            return
        if Path(real).is_file():
            seen.add(key)
            seen_paths.add(path_key)
            targets.append({"name": name, "kind": [kind], "src_path": real})

    src_dir = pkg_dir / "src"
    tests_dir = pkg_dir / "tests"
    benches_dir = pkg_dir / "benches"

    lib_cfg = manifest.get("lib")
    if isinstance(lib_cfg, dict):
        lib_name = lib_cfg.get("name") or pkg_name.replace("-", "_")
        if "path" in lib_cfg:
            if not isinstance(lib_cfg["path"], str) or not lib_cfg["path"].strip():
                raise ValueError("[lib].path in %s must be a non-empty string" % pkg_dir)
            lib_rel = lib_cfg["path"]
        else:
            lib_rel = "src/lib.rs"
        add_target(lib_name, "lib", pkg_dir / lib_rel)
    elif (src_dir / "lib.rs").is_file():
        add_target(pkg_name.replace("-", "_"), "lib", src_dir / "lib.rs")

    for section, kind, defaults_fn in (
        ("bin", "bin", lambda name: (
            [src_dir / "main.rs"] if name == pkg_name else []
        ) + [src_dir / "bin" / ("%s.rs" % name), src_dir / "bin" / name / "main.rs"]),
        ("test", "test", lambda name: [
            tests_dir / ("%s.rs" % name), tests_dir / name / "main.rs"]),
        ("bench", "bench", lambda name: [
            benches_dir / ("%s.rs" % name), benches_dir / name / "main.rs"]),
    ):
        entries = manifest.get(section, [])
        if entries and not isinstance(entries, list):
            raise ValueError("[[%s]] in %s must be a list" % (section, pkg_dir))
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise ValueError("[[%s]] entry in %s missing name" % (section, pkg_dir))
            t_name = entry["name"]
            if "path" in entry:
                if not isinstance(entry["path"], str) or not entry["path"].strip():
                    raise ValueError("[[%s]].path in %s must be a non-empty string" % (section, pkg_dir))
                add_target(t_name, kind, pkg_dir / entry["path"])
            else:
                for candidate in defaults_fn(t_name):
                    if candidate.is_file():
                        add_target(t_name, kind, candidate)
                        break

    if autobins:
        if (src_dir / "main.rs").is_file():
            add_target(pkg_name, "bin", src_dir / "main.rs", auto=True)
        bin_dir = src_dir / "bin"
        if bin_dir.is_dir():
            for child in sorted(bin_dir.iterdir()):
                if child.is_file() and child.suffix == ".rs":
                    add_target(child.stem, "bin", child, auto=True)
                elif child.is_dir() and (child / "main.rs").is_file():
                    add_target(child.name, "bin", child / "main.rs", auto=True)

    if autotests and tests_dir.is_dir():
        for child in sorted(tests_dir.iterdir()):
            if child.is_file() and child.suffix == ".rs":
                add_target(child.stem, "test", child, auto=True)
            elif child.is_dir() and (child / "main.rs").is_file():
                add_target(child.name, "test", child / "main.rs", auto=True)

    if autobenches and benches_dir.is_dir():
        for child in sorted(benches_dir.iterdir()):
            if child.is_file() and child.suffix == ".rs":
                add_target(child.stem, "bench", child, auto=True)
            elif child.is_dir() and (child / "main.rs").is_file():
                add_target(child.name, "bench", child / "main.rs", auto=True)

    return targets


def _extract_toml_deps(manifest: dict, pkg_dir: Path, real_root: str,
                       ws_deps: dict, member_by_dir: Dict[str, str]) -> List[dict]:
    """Extract Cargo-shaped dependency entries (with `kind` and `path`)."""
    raw_tables: List[Tuple[dict, Optional[str]]] = []
    for section, kind in DEP_SECTIONS:
        table = manifest.get(section)
        if table is not None:
            if not isinstance(table, dict):
                raise ValueError("[%s] in %s must be a table" % (section, pkg_dir))
            raw_tables.append((table, kind))
    target_cfg = manifest.get("target")
    if target_cfg is not None:
        if not isinstance(target_cfg, dict):
            raise ValueError("[target] in %s must be a table" % pkg_dir)
        for cfg_table in target_cfg.values():
            if not isinstance(cfg_table, dict):
                continue
            for section, kind in DEP_SECTIONS:
                table = cfg_table.get(section)
                if table is not None:
                    if not isinstance(table, dict):
                        raise ValueError("[target.*.%s] in %s must be a table" % (section, pkg_dir))
                    raw_tables.append((table, kind))

    deps: List[dict] = []
    for table, kind in raw_tables:
        for alias, spec in sorted(table.items()):
            dep_name = alias
            dep_path_str: Optional[str] = None
            dep_base_dir = pkg_dir
            if isinstance(spec, str):
                deps.append({"name": dep_name, "kind": kind, "path": None})
                continue
            if not isinstance(spec, dict):
                raise ValueError("dependency %r in %s must be a string or table" % (alias, pkg_dir))
            if spec.get("workspace") is True:
                if alias not in ws_deps:
                    raise ValueError("workspace dependency %r missing in root Cargo.toml" % (alias,))
                ws_spec = ws_deps[alias]
                if not isinstance(ws_spec, (str, dict)):
                    raise ValueError("workspace dependency %r must be a string or table" % (alias,))
                if isinstance(ws_spec, dict):
                    if "package" in ws_spec:
                        if not isinstance(ws_spec["package"], str) or not ws_spec["package"].strip():
                            raise ValueError("workspace dependency %r package must be a non-empty string" % (alias,))
                        dep_name = ws_spec["package"]
                    if "path" in ws_spec:
                        if not isinstance(ws_spec["path"], str) or not ws_spec["path"].strip():
                            raise ValueError("workspace dependency %r path must be a non-empty string" % (alias,))
                        dep_path_str = ws_spec["path"]
                        dep_base_dir = Path(real_root)
            if "package" in spec:
                if not isinstance(spec["package"], str) or not spec["package"].strip():
                    raise ValueError("dependency %r package must be a non-empty string" % (alias,))
                dep_name = spec["package"]
            if "path" in spec:
                if not isinstance(spec["path"], str) or not spec["path"].strip():
                    raise ValueError("dependency %r path must be a non-empty string" % (alias,))
                dep_path_str = spec["path"]
                dep_base_dir = pkg_dir
            resolved_path: Optional[str] = None
            if dep_path_str is not None:
                candidate = dep_base_dir / dep_path_str
                resolved = _assert_inside_repo(candidate, real_root, "dependency path")
                dep_manifest = Path(resolved) / MANIFEST_NAME
                if dep_manifest.is_symlink():
                    _assert_inside_repo(dep_manifest, real_root, "dependency manifest")
                if not Path(resolved).is_dir() or not dep_manifest.is_file():
                    raise ValueError("path dependency %r missing manifest at %s" % (alias, candidate))
                _assert_inside_repo(dep_manifest, real_root, "dependency manifest")
                resolved_path = resolved
                if resolved in member_by_dir:
                    dep_name = member_by_dir[resolved]
            deps.append({"name": dep_name, "kind": kind, "path": resolved_path})
    return deps


def parse_workspace_toml(repo: Path) -> dict:
    """Parse a single-crate or workspace repo using stdlib `tomllib` (zero Cargo).

    Emits the exact same canonical dict shape as `cargo metadata --format-version 1
    --no-deps --offline`, failing closed on missing, corrupt, escaping, or
    duplicate manifests.
    """
    repo = Path(repo)
    real_root = os.path.realpath(str(repo))
    root_manifest = _read_toml_file(repo / MANIFEST_NAME, real_root)
    root_pkg = root_manifest.get("package")
    has_root_pkg = isinstance(root_pkg, dict)
    workspace = root_manifest.get("workspace")
    if workspace is not None:
        if not isinstance(workspace, dict):
            raise ValueError("[workspace] in root Cargo.toml must be a table")
        ws_deps = workspace.get("dependencies", {})
        if not isinstance(ws_deps, dict):
            raise ValueError("[workspace.dependencies] must be a table")
        member_dirs = _expand_workspace_members(repo, real_root, workspace, has_root_pkg)
    else:
        if not has_root_pkg:
            raise ValueError("root Cargo.toml lacks both [workspace] and [package]")
        ws_deps = {}
        member_dirs = [Path(real_root)]

    parsed_members: List[Tuple[Path, str, dict]] = []
    member_by_dir: Dict[str, str] = {}
    seen_names: Set[str] = set()
    for member_dir in member_dirs:
        manifest = root_manifest if str(member_dir) == real_root else _read_toml_file(
            member_dir / MANIFEST_NAME, real_root)
        package = manifest.get("package")
        if not isinstance(package, dict):
            raise ValueError("member manifest missing [package]: %s" % member_dir)
        name = package.get("name")
        common.validate_crate_name(name, "package name in %s" % member_dir)
        if name in seen_names:
            raise ValueError("duplicate workspace package name: %s" % name)
        seen_names.add(name)
        member_by_dir[str(member_dir)] = name
        parsed_members.append((member_dir, name, manifest))

    packages: List[dict] = []
    workspace_members: List[str] = []
    for member_dir, name, manifest in parsed_members:
        pkg_id = "%s 0.0.0 (path+file://%s)" % (name, member_dir)
        workspace_members.append(pkg_id)
        packages.append({
            "id": pkg_id,
            "name": name,
            "manifest_path": str(member_dir / MANIFEST_NAME),
            "dependencies": _extract_toml_deps(
                manifest, member_dir, real_root, ws_deps, member_by_dir),
            "targets": _discover_targets(member_dir, name, manifest, real_root),
        })
    return {
        "workspace_root": real_root,
        "workspace_members": workspace_members,
        "packages": packages,
    }


def dep_kind(raw: Optional[str]) -> str:
    """Normalise a Cargo dependency kind (`None`, `'normal'`, `'build'`, `'dev'`)."""
    if raw is None or raw == "" or raw == common.DEP_KIND_NORMAL:
        return common.DEP_KIND_NORMAL
    if raw == common.DEP_KIND_BUILD:
        return common.DEP_KIND_BUILD
    if raw == common.DEP_KIND_DEV:
        return common.DEP_KIND_DEV
    raise ValueError("unknown dependency kind: %r" % (raw,))


def detect_cycles(edges: Set[Tuple[str, str, str]]) -> Optional[List[str]]:
    """Return one cycle path among normal/build workspace edges, or None."""
    graph: Dict[str, List[str]] = {}
    for src, dst, kind in sorted(edges):
        if kind in common.PROD_DEP_KINDS:
            graph.setdefault(src, []).append(dst)
    color: Dict[str, int] = {}
    stack: List[str] = []

    def dfs(node: str) -> Optional[List[str]]:
        color[node] = 1
        stack.append(node)
        for nxt in graph.get(node, ()):
            state = color.get(nxt, 0)
            if state == 1:
                return stack[stack.index(nxt):] + [nxt]
            if state == 0:
                found = dfs(nxt)
                if found is not None:
                    return found
        stack.pop()
        color[node] = 2
        return None

    for start in sorted(graph):
        if color.get(start, 0) == 0:
            found = dfs(start)
            if found is not None:
                return found
    return None


def resolve_edges(metadata: dict, members: Set[str]) -> Set[Tuple[str, str, str]]:
    """Member-to-member (crate, dep, kind) edges taken from `resolve`, when present."""
    resolve = metadata.get("resolve")
    if not resolve:
        return set()
    names = {p["id"]: p["name"] for p in metadata["packages"]}
    edges: Set[Tuple[str, str, str]] = set()
    for node in resolve.get("nodes", []):
        src = names.get(node["id"])
        for dep in node.get("deps", []):
            dst = names.get(dep["pkg"])
            if src in members and dst in members:
                dep_kinds = dep.get("dep_kinds") or []
                kinds = ([dep_kind(entry.get("kind")) for entry in dep_kinds]
                         if dep_kinds else [common.DEP_KIND_NORMAL])
                for kind in kinds:
                    if src == dst and kind == common.DEP_KIND_DEV:
                        continue
                    edges.add((src, dst, kind))
    return edges


def load_metadata(repo: Path, metadata_file: Optional[Path],
                  backend: str = "auto") -> dict:
    """Return cargo metadata from a file, `cargo metadata --no-deps --offline`, or `tomllib`.

    In `auto` mode, `cargo metadata` runs first; only a missing `cargo` binary
    falls back to `parse_workspace_toml`. A nonzero exit from `cargo` fails
    closed so broken manifests never slip past unnoticed.
    """
    if backend not in METADATA_BACKENDS:
        raise ValueError("unknown metadata backend: %r" % (backend,))
    if metadata_file is not None:
        try:
            data = json.loads(Path(metadata_file).read_text())
        except (OSError, ValueError) as exc:
            raise ValueError("invalid metadata file %s: %s" % (metadata_file, exc)) from exc
        if not isinstance(data, dict):
            raise ValueError("metadata JSON must be an object")
        return data
    if backend == "toml":
        return parse_workspace_toml(repo)
    try:
        return run_cargo_metadata(repo, ["--no-deps", "--offline"], CARGO_TIMEOUT_S)
    except FileNotFoundError:
        if backend == "cargo":
            raise
        return parse_workspace_toml(repo)


def _resolve_meta_path(raw: str, real_root: str) -> Path:
    """Resolve a metadata path against `real_root` when relative."""
    path = Path(raw)
    return path if path.is_absolute() else Path(real_root) / path


def validate_metadata(metadata: dict, repo: Path) -> Tuple[List[dict], Set[Tuple[str, str, str]]]:
    """Validate metadata shape, containment, crate names, and normal/build acyclicity."""
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a dict")
    packages = metadata.get("packages")
    if not isinstance(packages, list) or not packages:
        raise ValueError("metadata has no packages")
    real_root = os.path.realpath(str(repo))
    seen: Set[str] = set()
    for pkg in packages:
        if not isinstance(pkg, dict):
            raise ValueError("metadata package entry must be an object")
        name = common.validate_crate_name(pkg.get("name"), "metadata package name")
        if not isinstance(pkg.get("manifest_path"), str) or not pkg["manifest_path"]:
            raise ValueError("metadata package %s missing manifest_path" % name)
        if name in seen:
            raise ValueError("duplicate package in metadata: %s" % name)
        seen.add(name)
        _assert_inside_repo(_resolve_meta_path(pkg["manifest_path"], real_root),
                            real_root, "package manifest")
        targets = pkg.get("targets", [])
        if not isinstance(targets, list):
            raise ValueError("metadata package %s targets must be a list" % name)
        for target in targets:
            if not isinstance(target, dict):
                raise ValueError("metadata target in %s must be an object" % name)
            if target_kind(target.get("kind", [])) is None:
                continue
            src_path = target.get("src_path")
            if not isinstance(src_path, str) or not src_path:
                raise ValueError("metadata target in %s missing src_path" % name)
            _assert_inside_repo(_resolve_meta_path(src_path, real_root),
                                real_root, "target src_path")
    edges: Set[Tuple[str, str, str]] = set()
    for pkg in packages:
        deps = pkg.get("dependencies", [])
        if not isinstance(deps, list):
            raise ValueError("metadata package %s dependencies must be a list" % pkg["name"])
        for dep in deps:
            if not isinstance(dep, dict):
                raise ValueError("metadata dependency in %s must be an object" % pkg["name"])
            dep_path = dep.get("path")
            if dep_path:
                if not isinstance(dep_path, str):
                    raise ValueError("metadata dependency path in %s must be a string" % pkg["name"])
                _assert_inside_repo(_resolve_meta_path(dep_path, real_root),
                                    real_root, "dependency path")
                if dep.get("name") in seen:
                    kind = dep_kind(dep.get("kind"))
                    if dep["name"] == pkg["name"] and kind == common.DEP_KIND_DEV:
                        continue
                    edges.add((pkg["name"], dep["name"], kind))
    edges |= resolve_edges(metadata, seen)
    cycle = detect_cycles(edges)
    if cycle is not None:
        raise ValueError("cyclic workspace dependency: %s" % " -> ".join(cycle))
    return packages, edges


def write_crates(con: sqlite3.Connection, metadata: dict, repo: Path) -> None:
    """Replace crates, crate_deps and test_targets from metadata."""
    packages, edges = validate_metadata(metadata, repo)
    for table in ("crates", "crate_deps", "test_targets"):
        con.execute("delete from %s" % table)
    for pkg in packages:
        manifest = relative_to_repo(pkg["manifest_path"], repo)
        src_root = Path(manifest).parent.as_posix()
        con.execute("insert into crates values (?,?,?)", (pkg["name"], manifest, src_root))
        for target in pkg.get("targets", []):
            kind = target_kind(target.get("kind", []))
            if kind is None:
                continue
            con.execute("insert or replace into test_targets values (?,?,?,?)",
                        (target["name"], kind, pkg["name"],
                         relative_to_repo(target["src_path"], repo)))
    con.executemany("insert into crate_deps values (?,?,?)", sorted(edges))


def write_rules(con: sqlite3.Connection, rules: dict) -> None:
    """Replace path_rules and settings from rules.json."""
    con.execute("delete from path_rules")
    con.execute("delete from settings")
    for rule in rules["rules"]:
        for job in rule["jobs"]:
            con.execute("insert into path_rules values (?,?,?)",
                        (rule["priority"], rule["glob"], job))
    for key in common.SETTING_KEYS:
        con.execute("insert into settings values (?,?)", (key, json.dumps(rules[key])))


def strip_comment_lines(text: str) -> str:
    """Drop whole-line `//` comments (doc comments included) from Rust text."""
    return "\n".join(ln for ln in text.split("\n") if not ln.lstrip().startswith("//"))


def in_string_literal(text: str, index: int) -> bool:
    """True when `index` sits inside a string literal on its own line."""
    line_start = text.rfind("\n", 0, index) + 1
    return len(re.findall(r'(?<!\\)"', text[line_start:index])) % 2 == 1


def balanced_argument(text: str, start: int) -> str:
    """Return the macro argument text from `start` to its matching `)` (stripped)."""
    depth = 1
    pos = start
    while pos < len(text) and depth:
        char = text[pos]
        depth += (char == "(") - (char == ")")
        pos += 1
    return " ".join(text[start:pos - 1].split()) if depth == 0 else text[start:start + 80]


def _include_scan_roots(
        root: Path,
        crate_roots: Optional[Dict[str, str]] = None,
) -> List[Tuple[Path, Path, Optional[str]]]:
    """Return sorted `(scan_dir, manifest_dir, owner)` triples for workspace crates.

    When `crate_roots` is supplied, ONLY those validated workspace member roots
    are scanned (never excluded or arbitrary `crates/*` directories on disk).
    Most-specific `manifest_dir` comes first when deduplicating so files under
    `crates/<pkg>/{src,tests,benches}` always resolve `CARGO_MANIFEST_DIR` to
    that crate's own manifest directory rather than the repository root.
    """
    real_root = os.path.realpath(str(root))
    manifest_entries: Dict[Path, Optional[str]] = {Path(real_root): None}
    if crate_roots is not None:
        for crate_name, src_root in crate_roots.items():
            common.validate_crate_name(crate_name, "include scan crate name")
            candidate = _resolve_meta_path(src_root, real_root)
            real_candidate = Path(_assert_inside_repo(candidate, real_root, "include scan crate root"))
            if real_candidate.is_dir():
                manifest_entries[real_candidate] = crate_name
    else:
        crates_dir = Path(real_root) / CRATES_DIR_NAME
        if crates_dir.is_symlink() or crates_dir.is_dir():
            real_crates = Path(_assert_inside_repo(crates_dir, real_root, "include scan crates dir"))
            if real_crates.is_dir():
                for child in sorted(real_crates.iterdir()):
                    if child.is_symlink() or child.is_dir():
                        real_child = Path(_assert_inside_repo(child, real_root, "include scan directory"))
                        if real_child.is_dir():
                            manifest_entries[real_child] = None
    pairs: List[Tuple[Path, Path, Optional[str]]] = []
    # Sort deepest manifest directories first so nested crates own their files.
    for manifest_dir in sorted(manifest_entries, key=lambda p: (-len(p.parts), p.as_posix())):
        owner = manifest_entries[manifest_dir]
        for top in INCLUDE_SCAN_TOPS:
            scan_dir = manifest_dir / top
            if scan_dir.is_symlink() or scan_dir.is_dir():
                real_scan = Path(_assert_inside_repo(scan_dir, real_root, "include scan dir"))
                if real_scan.is_dir():
                    pairs.append((real_scan, manifest_dir, owner))
    return pairs


def scan_includes_with_owners(
        repo: Path,
        crate_roots: Optional[Dict[str, str]] = None,
) -> Tuple[Set[str], Dict[str, Optional[List[str]]], List[str]]:
    """Return `(resolved include targets, owner map, unresolved descriptions)`.

    `owner map` records the sorted list of compiling crate names for each
    resolved target path (or `None` when scanned without `crate_roots` so
    ownership is unknown). Every walked directory and `*.rs` file is verified
    to stay inside the repository root before reading.
    """
    real_root = os.path.realpath(str(repo))
    root = Path(real_root)
    files: Set[str] = set()
    owners: Dict[str, Optional[Set[str]]] = {}
    unresolved: List[str] = []
    seen_sources: Set[Path] = set()
    for scan_dir, manifest_dir, owner in _include_scan_roots(root, crate_roots):
        for dirpath, dirnames, filenames in os.walk(str(scan_dir), followlinks=False):
            dirnames.sort()
            cur_dir = Path(dirpath)
            _assert_inside_repo(cur_dir, real_root, "include scan directory")
            for dname in list(dirnames):
                sub = cur_dir / dname
                if sub.is_symlink():
                    _assert_inside_repo(sub, real_root, "include scan symlink directory")
                    dirnames.remove(dname)
            for fname in sorted(filenames):
                if not fname.endswith(".rs"):
                    continue
                source = cur_dir / fname
                resolved_source = Path(_assert_inside_repo(source, real_root, "include scan source"))
                if resolved_source in seen_sources or not resolved_source.is_file():
                    continue
                seen_sources.add(resolved_source)
                text = strip_comment_lines(resolved_source.read_text(errors="replace"))
                where = resolved_source.relative_to(root).as_posix()
                for match in INCLUDE_RE.finditer(text):
                    if in_string_literal(text, match.start()):
                        continue
                    arg = balanced_argument(text, match.end())
                    literal = LITERAL_RE.match(arg)
                    manifest = MANIFEST_CONCAT_RE.match(arg)
                    workspace = WORKSPACE_CONCAT_RE.match(arg)
                    if manifest is not None:
                        raw_target = manifest.group(1)
                        target = (manifest_dir / raw_target.lstrip("/")).resolve()
                    elif workspace is not None:
                        raw_target = workspace.group(1)
                        target = (root / raw_target[1:]).resolve()
                    elif literal is not None:
                        raw_target = literal.group(1)
                        target = (resolved_source.parent / raw_target).resolve()
                    else:
                        unresolved.append("%s: %s" % (where, arg[:80]))
                        continue
                    try:
                        rel = target.relative_to(root).as_posix()
                    except ValueError:
                        unresolved.append("%s: outside repo %s" % (where, raw_target))
                        continue
                    if target.is_file():
                        files.add(rel)
                        if owner is None:
                            owners[rel] = None
                        elif rel not in owners:
                            owners[rel] = {owner}
                        elif owners[rel] is not None:
                            owners[rel].add(owner)
                    else:
                        unresolved.append("%s: missing %s" % (where, rel))
    owners_out: Dict[str, Optional[List[str]]] = {
        rel: None if names is None else sorted(names)
        for rel, names in sorted(owners.items())
    }
    return files, owners_out, unresolved


def scan_includes(repo: Path,
                  crate_roots: Optional[Dict[str, str]] = None) -> Tuple[Set[str], List[str]]:
    """Return `(resolved include targets, unresolved include descriptions)`."""
    files, _, unresolved = scan_includes_with_owners(repo, crate_roots)
    return files, unresolved


def write_includes(con: sqlite3.Connection, repo: Path) -> None:
    """Record the include scan and compiling-crate owner map in the settings table."""
    crate_roots = dict(con.execute("select name, src_root from crates"))
    files, owners, unresolved = scan_includes_with_owners(repo, crate_roots)
    con.execute("insert into settings values (?,?)",
                (common.INCLUDE_FILES_KEY, json.dumps(sorted(files))))
    con.execute("insert into settings values (?,?)",
                (common.INCLUDE_OWNERS_KEY, json.dumps(owners, sort_keys=True)))
    con.execute("insert into settings values (?,?)",
                (common.INCLUDE_UNRESOLVED_KEY, json.dumps(unresolved)))


def testcase_status(case: ET.Element) -> Tuple[bool, int]:
    """Return (failed, flaky_count) for one JUnit testcase element."""
    failed = any(case.find(tag) is not None for tag in FAILURE_TAGS)
    flaky = sum(len(case.findall(tag)) for tag in FLAKY_TAGS)
    return failed, flaky


def ingest_junit(con: sqlite3.Connection, junit: Path) -> int:
    """Fold a cargo nextest / cargo test JUnit file into the history table."""
    if junit.stat().st_size > MAX_JUNIT_BYTES:
        raise ValueError("junit file larger than %d bytes" % MAX_JUNIT_BYTES)
    root = ET.parse(str(junit)).getroot()
    stats: Dict[str, Dict[str, float]] = {}
    for suite in root.iter("testsuite"):
        target = suite.get("name", "").split("::")[-1]
        if not target:
            continue
        entry = stats.setdefault(target, {"time": 0.0, "failed": 0, "flaky": 0})
        for case in suite.iter("testcase"):
            failed, flaky = testcase_status(case)
            entry["time"] += float(case.get("time", "0") or 0)
            entry["failed"] += 1 if failed else 0
            entry["flaky"] += flaky
    now = int(time.time())
    for target, entry in stats.items():
        previous = con.execute("select flaky_count from history where target=?",
                               (target,)).fetchone()
        flaky_total = int(entry["flaky"]) + (previous[0] if previous else 0)
        con.execute("insert or replace into history values (?,?,?,?,?)",
                    (target, entry["time"], "failed" if entry["failed"] else "passed",
                     flaky_total, now))
    return len(stats)


def import_codegraph(con: sqlite3.Connection, codegraph: Path) -> str:
    """Import files and file-level edges from a codegraph index, read-only."""
    db_path = codegraph if codegraph.is_file() else codegraph / CODEGRAPH_DB_NAME
    if not db_path.is_file():
        common.log("impact: codegraph db not found at %s; skipped" % db_path)
        return "skipped: not found"
    src = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True)
    try:
        nodes = {r[1] for r in src.execute("pragma table_info(nodes)")}
        edges = {r[1] for r in src.execute("pragma table_info(edges)")}
        if not (CODEGRAPH_NODE_COLUMNS <= nodes and CODEGRAPH_EDGE_COLUMNS <= edges):
            common.log("impact: codegraph schema differs; skipped (nodes=%s edges=%s)"
                       % (sorted(nodes), sorted(edges)))
            return "skipped: schema differs"
        con.execute("delete from file_symbols")
        con.execute("delete from symbol_edges")
        con.executemany(
            "insert into file_symbols values (?,?,?,?)",
            src.execute("select file_path, id, name, kind from nodes"))
        con.executemany(
            "insert into symbol_edges values (?,?,?)",
            src.execute(
                "select distinct s.file_path, d.file_path, e.kind from edges e "
                "join nodes s on s.id = e.source join nodes d on d.id = e.target "
                "where s.file_path != d.file_path"))
    finally:
        src.close()
    return "imported"


def build_index(repo: Path, db: Path, metadata: Optional[dict] = None,
                rules_path: Optional[Path] = None, junit: Optional[Path] = None,
                codegraph: Optional[Path] = None,
                metadata_file: Optional[Path] = None,
                metadata_backend: str = "auto") -> dict:
    """Create or refresh the index at `db` and return a summary dict."""
    repo = Path(repo)
    db = Path(db)
    rules = common.load_rules(rules_path)
    if metadata is None:
        metadata = load_metadata(repo, metadata_file, backend=metadata_backend)
    # Validate metadata and normal/build acyclicity before creating or mutating db.
    validate_metadata(metadata, repo)
    db.parent.mkdir(parents=True, exist_ok=True)
    con = common.open_db(db)
    summary = {"codegraph": "not requested", "junit_targets": 0}
    try:
        con.execute("delete from schema_version")
        con.execute("insert into schema_version values (?)", (common.SCHEMA_VERSION,))
        write_crates(con, metadata, repo)
        write_rules(con, rules)
        write_includes(con, repo)
        if junit is not None:
            summary["junit_targets"] = ingest_junit(con, Path(junit))
        if codegraph is not None:
            summary["codegraph"] = import_codegraph(con, Path(codegraph))
        con.commit()
        summary["crates"] = con.execute("select count(*) from crates").fetchone()[0]
        summary["targets"] = con.execute("select count(*) from test_targets").fetchone()[0]
    finally:
        con.close()
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=".", help="repository root")
    parser.add_argument("--db", required=True, help="impact db file to create or refresh")
    parser.add_argument("--junit", help="cargo nextest / cargo test JUnit file")
    parser.add_argument("--codegraph", help="a .codegraph directory (read-only import)")
    parser.add_argument("--metadata-file", help="cargo metadata JSON instead of running cargo")
    parser.add_argument("--metadata-backend", choices=METADATA_BACKENDS, default="auto",
                        help="metadata source: auto (cargo, else toml if absent), cargo, or toml")
    parser.add_argument("--rules", help="alternative rules.json")
    args = parser.parse_args(argv)
    try:
        summary = build_index(
            Path(args.repo), Path(args.db),
            rules_path=Path(args.rules) if args.rules else None,
            junit=Path(args.junit) if args.junit else None,
            codegraph=Path(args.codegraph) if args.codegraph else None,
            metadata_file=Path(args.metadata_file) if args.metadata_file else None,
            metadata_backend=args.metadata_backend)
    except (RuntimeError, ValueError, OSError, sqlite3.Error, ET.ParseError,
            subprocess.TimeoutExpired) as exc:
        common.log("impact: build_index failed: %s" % exc)
        return common.EXIT_FAIL
    print("impact index: %s" % json.dumps(summary, sort_keys=True))
    return common.EXIT_OK


if __name__ == "__main__":
    sys.exit(main())

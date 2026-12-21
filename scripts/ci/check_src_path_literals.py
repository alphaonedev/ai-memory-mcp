#!/usr/bin/env python3
"""Ratchet on hard-coded ``src/`` path literals in tests, scripts and workflows (#7260).

A gate or test that names ``src/...`` by literal path silently goes blind when
that tree is moved (the failure class of #7260). This ratchet counts the
literals per file in ``tests/``, ``scripts/`` and ``.github/workflows/`` and
compares them with ``scripts/qc-allowlists/src-path-literals-baseline.txt``.

Exit codes: 0 clean, 1 a file gained a literal (or a new file has one),
2 setup error (missing or moved scan root, missing baseline, bad baseline).
The baseline may only shrink: ``--update-baseline`` lowers counts and drops
cleared files, and refuses an increase or a new file.

Run: python3 scripts/ci/check_src_path_literals.py [--root DIR] [--baseline FILE] [--update-baseline]
"""
import argparse
import os
import re
import stat
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple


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


WA_PROG = "check_src_path_literals"
WA_RELATIVE_PATH = "workflow_annotation.py"
WA_REQUIRED = ("err", "out")
WA_EXIT_LOAD_REFUSED = 2
WA_ERROR_TO_STDERR = False

try:
    wa = _load_workflow_annotation()
except (Exception, SystemExit) as exc:  # any failed load: one fixed line built without the module, then exit
    wa_cause = type(exc).__name__
    print("%s: refused: shared module workflow_annotation.py next to the script cannot be loaded (%s)"
          % (WA_PROG, wa_cause if wa_cause.isidentifier() else "BaseException"), file=sys.stderr, flush=True)
    print("::error title=check_src_path_literals refused::check_src_path_literals: refused: shared module"
          " workflow_annotation.py next to the script cannot be loaded",
          file=sys.stderr if WA_ERROR_TO_STDERR else sys.stdout, flush=True)
    sys.exit(WA_EXIT_LOAD_REFUSED)


def _load_pathpin():
    import importlib.util
    import os
    path = os.path.normpath(os.path.join(os.path.dirname(os.path.realpath(__file__)), "pathpin.py"))
    loaded = sys.modules.get("pathpin")
    if loaded is not None and os.path.realpath(getattr(loaded, "__file__", None) or "") == path:
        return loaded
    spec = importlib.util.spec_from_file_location("pathpin", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load pathpin from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if loaded is None:
        sys.modules["pathpin"] = module
    return module


pathpin = _load_pathpin()

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_RED = 2
BASELINE_REL = 'scripts/qc-allowlists/src-path-literals-baseline.txt'
# (scan root, glob that must match at least one file) pairs; each is pinned.
SCAN_ROOTS = (
    ('tests', '*.rs'),
    ('scripts', '*.py'),
    ('.github/workflows', '*.yml'),
)
SCAN_SUFFIXES = frozenset({'.rs', '.py', '.sh', '.yml', '.yaml', '.awk'})
SKIPPED_PARTS = frozenset({'__pycache__', 'node_modules', 'target'})
# ``src/`` not preceded by a path or word character: ``tsrc/`` and ``a/src/`` do not count.
LITERAL_RE = re.compile(r'(?<![\w./-])src/')
BASELINE_HEADER = (
    '# src-path-literals baseline (#7260): count of hard-coded src/ path literals per file.\n'
    '# A ratchet: it may only shrink. Lower it with\n'
    '#   python3 scripts/ci/check_src_path_literals.py --update-baseline\n'
    '# Format: <count> <repo-relative path>\n'
)


class RatchetError(Exception):
    """A setup or baseline problem (exit 2) or an illegal baseline change."""


def count_literals(text: str) -> int:
    return len(LITERAL_RE.findall(text))


def parse_baseline(text: str) -> Dict[str, int]:
    counts = {}  # type: Dict[str, int]
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        head, _, path = line.partition(' ')
        if not head.isdigit() or not path.strip():
            raise RatchetError(f'baseline line {number} is not "<count> <path>": {raw!r}')
        path = path.strip()
        if path in counts:
            raise RatchetError(f'baseline line {number} repeats {path}')
        counts[path] = int(head)
    return counts


def render_baseline(counts: Dict[str, int]) -> str:
    body = ''.join(f'{counts[path]} {path}\n' for path in sorted(counts))
    return BASELINE_HEADER + body


def compare(current: Dict[str, int], baseline: Dict[str, int]) -> Tuple[List[str], List[str]]:
    """Return (violations, shrinkable) for the current counts against the baseline."""
    violations = []  # type: List[str]
    shrinkable = []  # type: List[str]
    for path in sorted(set(current) | set(baseline)):
        have = current.get(path, 0)
        allowed = baseline.get(path, 0)
        if have > allowed:
            violations.append(f'{path}: {have} src/ path literal(s), baseline allows {allowed}')
        elif have < allowed:
            shrinkable.append(f'{path}: {have} src/ path literal(s), baseline has {allowed}')
    return violations, shrinkable


def lowered_baseline(current: Dict[str, int], baseline: Dict[str, int]) -> Dict[str, int]:
    """The baseline lowered to the current counts; refuses a raise or a new file."""
    violations, _ = compare(current, baseline)
    if violations:
        raise RatchetError('the baseline may only shrink: ' + '; '.join(violations))
    return {path: have for path, have in current.items() if have > 0}


CRATE_SCAN_SUBDIRS = ('tests', 'benches', 'examples')
CRATE_BUILD_SCRIPT = 'build.rs'


def _scan_files(root: Path, rel: str) -> List[Path]:
    base = root / rel
    return sorted(p for p in base.rglob('*')
                  if p.is_file() and p.suffix in SCAN_SUFFIXES
                  and not SKIPPED_PARTS.intersection(p.relative_to(root).parts))


def _walk_crate_subdir(root: Path, subdir: Path) -> List[Path]:
    """Walk a crate test/bench/example directory, failing closed on symlinks or unreadable/non-searchable dirs."""
    out = []  # type: List[Path]
    stack = [subdir]
    while stack:
        current = stack.pop()
        cur_rel = current.relative_to(root).as_posix()
        try:
            os.stat(current / '.')
            entries = sorted(current.iterdir())
        except OSError as err:
            raise RatchetError(f'cannot read {cur_rel}: {err}') from err
        for entry in entries:
            rel = entry.relative_to(root).as_posix()
            try:
                mode = os.lstat(entry).st_mode
            except OSError as err:
                raise RatchetError(f'cannot stat {rel}: {err}') from err
            if stat.S_ISLNK(mode):
                raise RatchetError(f'symlink refused at {rel}')
            if stat.S_ISDIR(mode):
                if entry.name not in SKIPPED_PARTS:
                    stack.append(entry)
            elif stat.S_ISREG(mode) and entry.suffix in SCAN_SUFFIXES:
                out.append(entry)
    return out


def _scan_crates_files(root: Path) -> List[Path]:
    """Scan non-source test/bench/example/build files inside workspace crates when crates/ exists.

    Fail-closed on symlinked, non-directory, or unreadable/non-searchable crates/ or crate entries;
    dot-prefixed crate directories are never skipped.
    """
    crates_dir = root / 'crates'
    if crates_dir.is_symlink():
        raise RatchetError('symlink refused at crates')
    if not crates_dir.exists():
        return []
    if not crates_dir.is_dir():
        raise RatchetError('crates is not a directory')
    try:
        os.stat(crates_dir / '.')
        members = sorted(crates_dir.iterdir())
    except OSError as err:
        raise RatchetError(f'cannot read crates: {err}') from err
    out = []  # type: List[Path]
    for member in members:
        member_rel = member.relative_to(root).as_posix()
        try:
            member_mode = os.lstat(member).st_mode
        except OSError as err:
            raise RatchetError(f'cannot stat {member_rel}: {err}') from err
        if stat.S_ISLNK(member_mode):
            raise RatchetError(f'symlink refused at {member_rel}')
        if not stat.S_ISDIR(member_mode):
            raise RatchetError(f'non-directory entry under crates: {member_rel}')
        try:
            os.stat(member / '.')
            list(member.iterdir())
        except OSError as err:
            raise RatchetError(f'cannot read {member_rel}: {err}') from err
        member_src = member / 'src'
        if member_src.is_symlink():
            raise RatchetError(f'symlink refused at {member_src.relative_to(root).as_posix()}')
        if member_src.exists() and not member_src.is_dir():
            raise RatchetError(f'{member_src.relative_to(root).as_posix()} is not a directory')
        build_rs = member / CRATE_BUILD_SCRIPT
        if build_rs.is_symlink():
            raise RatchetError(f'symlink refused at {build_rs.relative_to(root).as_posix()}')
        if build_rs.exists():
            if not build_rs.is_file():
                raise RatchetError(f'{build_rs.relative_to(root).as_posix()} is not a regular file')
            out.append(build_rs)
        for subdir_name in CRATE_SCAN_SUBDIRS:
            subdir = member / subdir_name
            if subdir.is_symlink():
                raise RatchetError(f'symlink refused at {subdir.relative_to(root).as_posix()}')
            if not subdir.exists():
                continue
            if not subdir.is_dir():
                raise RatchetError(f'{subdir.relative_to(root).as_posix()} is not a directory')
            out.extend(_walk_crate_subdir(root, subdir))
    return sorted(out)


def _read_text_fail_closed(root: Path, path: Path) -> str:
    try:
        return path.read_bytes().decode('utf-8', errors='replace')
    except OSError as err:
        raise RatchetError(f'cannot read {path.relative_to(root).as_posix()}: {err}') from err


def scan(root: Path) -> Dict[str, int]:
    """Pin every scan root, then count literals per file (files with none are omitted)."""
    root = Path(root)
    for rel, glob in SCAN_ROOTS:
        try:
            pathpin.pin_path(root, rel, glob=glob)
        except pathpin.PinError as err:
            raise RatchetError(str(err)) from err
    counts = {}  # type: Dict[str, int]
    for rel, _ in SCAN_ROOTS:
        for path in _scan_files(root, rel):
            hits = count_literals(_read_text_fail_closed(root, path))
            if hits:
                counts[path.relative_to(root).as_posix()] = hits
    for path in _scan_crates_files(root):
        hits = count_literals(_read_text_fail_closed(root, path))
        if hits:
            counts[path.relative_to(root).as_posix()] = hits
    return counts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--root', default=str(Path(__file__).resolve().parents[2]),
                        help='repository root (default: this checkout)')
    parser.add_argument('--baseline', default=None,
                        help=f'baseline file (default: <root>/{BASELINE_REL})')
    parser.add_argument('--update-baseline', action='store_true',
                        help='lower the baseline to the current counts (never raises)')
    return parser


def run(args: argparse.Namespace) -> int:
    root = Path(args.root)
    baseline_path = Path(args.baseline) if args.baseline else root / BASELINE_REL
    if not baseline_path.is_file():
        raise RatchetError(f'missing baseline {baseline_path}')
    baseline = parse_baseline(baseline_path.read_bytes().decode('utf-8'))
    current = scan(root)
    if args.update_baseline:
        try:
            lowered = lowered_baseline(current, baseline)
        except RatchetError as err:
            wa.err(f'src-path-literals: {err}')
            return EXIT_VIOLATION
        baseline_path.write_text(render_baseline(lowered))
        wa.out(f'src-path-literals: baseline written, {len(lowered)} file(s), '
               f'{sum(lowered.values())} literal(s)')
        return EXIT_OK
    violations, shrinkable = compare(current, baseline)
    for line in violations:
        wa.err(f'src-path-literals: RED {line}')
    if violations:
        wa.err('src-path-literals: use pathpin (tests/common/pathpin.rs, scripts/ci/pathpin.py) '
               'or a named constant instead of a new src/ literal')
        return EXIT_VIOLATION
    for line in shrinkable:
        wa.out(f'src-path-literals: shrinkable {line} (run --update-baseline)')
    wa.out(f'src-path-literals: OK files={len(current)} literals={sum(current.values())} '
           f'baseline_files={len(baseline)}')
    return EXIT_OK


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except RatchetError as err:
        wa.err(f'src-path-literals: {err}')
        return EXIT_RED


if __name__ == '__main__':
    sys.exit(main())
